/* Option names of the reference Bash 5.3, as its invocation accepts them. */
#ifndef SHELL_BASH_OPTIONS_INTERNAL_H
#define SHELL_BASH_OPTIONS_INTERNAL_H

#include "shell_contract.h"
#include "shell_status.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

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

/* A literal Bash set word, decoded after quote removal. Initialize with
 * SHELL_SET_WORD_INIT. The validity and change flags describe the option
 * letters up to the first invalid letter; a named operand uses the name
 * candidate mask instead. */
typedef struct {
  size_t position;
  size_t selectors;
  uint32_t names;
  unsigned char sign;
  bool valid, changes, double_dash;
} shell_set_word_t;

#define SHELL_SET_WORD_INIT {.names = UINT32_MAX, .valid = true}

bool shell_set_word_byte(unsigned char byte, void *context) SHELL_NONNULL(2);

/* State of the completed selector name, or INVALID when it is not a name. */
shell_bash_option_state_t
shell_set_word_named_state(const shell_set_word_t *word) SHELL_NONNULL(1);

/* Bash uses '-' to enable and '+' to disable. Unknown and invalid states
 * cannot certify a no-op. */
static inline bool shell_set_preserves_clean(unsigned char sign,
                                             shell_bash_option_state_t state) {
  return (sign == '-' && state == SHELL_BASH_OPTION_ON) ||
         (sign == '+' && state == SHELL_BASH_OPTION_OFF);
}

typedef enum {
  SHELL_SET_SCAN_OPTIONS,
  SHELL_SET_SCAN_POSITIONAL,
  SHELL_SET_SCAN_FAILED,
  SHELL_SET_SCAN_MUTATES,
} shell_set_scan_outcome_t;

typedef struct {
  size_t pending;
  unsigned char sign;
  bool invalid_cluster, report;
} shell_set_request_t;

/* Advance the literal set option scan across one decoded argument. Call only
 * while it accepts options, using zero initialization at the first operand.
 * A pending selector at end-of-argv is also a report. POSITIONAL means that
 * option parsing is over, not that positional parameters are unchanged. */
shell_set_scan_outcome_t shell_set_request_word(shell_set_request_t *request,
                                                const shell_set_word_t *word)
    SHELL_NONNULL(1, 2);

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
  bool bad, impossible_name;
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
  /* A leading dash is never a name, but the set -o namespace admits
   * internal hyphens (interactive-comments). Track other impossible
   * bytes even beyond the bounded name buffer. */
  word->impossible_name |=
      (!i && byte == '-') || byte == '/' || byte == '.' || byte == '=';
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

static inline SHELL_NONNULL(1) bool shell_shopt_word_name_impossible(
    const shell_shopt_word_t *word) {
  return !word->length || word->impossible_name;
}

typedef struct {
  shell_bash_option_state_t option_state;
  bool launch_only;
  uint8_t editor_option;
} shell_shopt_operand_fact_t;

/* A launch-only option reports executor state but a named shopt setting
 * request cannot change it. The set -o namespace has no such entries. */
shell_shopt_operand_fact_t
shell_shopt_operand_fact(const shell_shopt_word_t *word, unsigned flags)
    SHELL_NONNULL(1);

/* Known no-change setting, not a read-only query or a conflicting mode. */
static inline bool
shell_shopt_setting_preserves_clean(shell_shopt_operand_fact_t fact,
                                    unsigned flags) {
  unsigned mutation = flags & SHELL_SHOPT_MUTATE;
  return (mutation == SHELL_SHOPT_UNSET &&
          (fact.launch_only || fact.option_state == SHELL_BASH_OPTION_OFF)) ||
         (mutation == SHELL_SHOPT_SET &&
          (fact.launch_only || fact.option_state == SHELL_BASH_OPTION_ON));
}

/* Only the clean noninteractive executor admits writes to the editor
 * switches. They can still be observed by a query or BASHOPTS; a write
 * is not a no-op, and later code must not assert the initial value. */
static inline bool
shell_shopt_setting_admitted(shell_shopt_operand_fact_t fact, unsigned flags,
                             shell_bash_option_domain_t domain) {
  return shell_shopt_setting_preserves_clean(fact, flags) ||
         (domain == SHELL_BASH_OPTION_CLEAN_DEPENDENCY && fact.editor_option);
}

#endif /* SHELL_BASH_OPTIONS_INTERNAL_H */
