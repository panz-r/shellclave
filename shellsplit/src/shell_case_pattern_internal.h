#ifndef SHELL_CASE_PATTERN_INTERNAL_H
#define SHELL_CASE_PATTERN_INTERNAL_H

#include "shell_tokenizer.h"
#include <stdbool.h>
#include <stddef.h>

/* Ordinary selectors and patterns fit without extending the fixed workspace. */
enum { SHELL_CASE_LOCAL_BYTES = 256 };

/* Literal bytes, or two anchored runs separated by one active star.
 * The runs are adjacent in bytes; the star itself occupies no storage. */
typedef struct {
  const unsigned char *bytes;
  size_t prefix_length, suffix_length;
  bool has_star;
} shell_case_pattern_t;

/* word is one complete, nonempty immutable shell pattern word. storage is
 * disjoint writable storage of at least length bytes. The decoded literal
 * projection never exceeds the source length. On success out borrows
 * storage, which must stay alive and unchanged through every match.
 * Reject expansion, locale-dependent ANSI-C escapes and unsupported active
 * metacharacters. Adjacent active
 * stars collapse, even when separated by empty quoted fragments.
 * On failure out is unchanged and storage may have been written. */
bool shell_case_pattern_compile(const char *word, size_t length,
                                unsigned char *storage,
                                shell_case_pattern_t *out)
    SHELL_NONNULL(1, 3, 4);

/* pattern refers to an unchanged successful compilation. subject is a
 * readable span and may be NULL only if length is zero. Matching examines
 * at most the pattern's literal bytes, regardless of subject length. */
bool shell_case_pattern_matches(const shell_case_pattern_t *pattern,
                                const char *subject, size_t length)
    SHELL_NONNULL(1);

typedef enum {
  SHELL_CASE_NO_MATCH,
  SHELL_CASE_MAY_MATCH,
  SHELL_CASE_MATCH,
  SHELL_CASE_UNSUPPORTED_PATTERN,
  SHELL_CASE_MATCH_LIMIT,
} shell_case_match_t;

/* Known subject, existing clause framing. Resolve a mode-sensitive
 * comparison only when the caller supplied a specific interpretation. */
shell_case_match_t shell_case_clause_profile(const char *source, size_t start,
                                             size_t end, const char *subject,
                                             size_t length, unsigned mode)
    SHELL_NONNULL(1, 4);
/* Test the alternatives of one preframed arm. The immutable source contains
 * the pattern list from start through its closing ')' at end - 1, or one
 * complete alternative through its terminating '|'. NULL subject means an
 * unknown selector, with subject_length zero. Known-value matching uses scratch
 * for one alternative at a time. Separated stars and active question marks use
 * bounded patterns with valid UTF-8 literal runs; an evaluated known subject
 * must be valid UTF-8. The whole arm's alternatives can establish a match in
 * both C/POSIX and UTF-8 modes; a mode-dependent arm yields MAY_MATCH. Every
 * alternative is admitted, even after a match. */
shell_case_match_t shell_case_clause_match(const char *source, size_t start,
                                           size_t end, const char *subject,
                                           size_t subject_length)
    SHELL_NONNULL(1);

typedef struct {
  uint16_t choices; /* Reachable arms plus a possible no-match continuation. */
  uint8_t body_choices; /* Selected nonempty arms, saturated at UINT8_MAX. */
  uint16_t
      first_body; /* First selected arm with a retained body, or UINT16_MAX. */
  /* The borrowed word consists solely of inert quoted bytes and simple
   * scalar holes. This certifies dispatch shape, not the selector value. */
  bool passive_selector;
  bool sequential; /* One resolved path through nonbreaking terminators. */
  /* A suffix of pure command bodies. Every nonfinal body continues into
   * the next one, and pattern dispatch can enter an interior body. */
  bool optional_fallthrough;
  uint8_t optional_prefix; /* Selected bodies that stop before that suffix. */
  bool trailing_empty;     /* A later empty arm resets the returning status. */
  bool empty_success; /* A selected arm is empty, or no pattern may match. */
} shell_case_dispatch_t;

/* Plan dispatch for a case group in an unchanged parse of source. possible
 * has room for case_clause_count entries in source order. subject is NULL for
 * unknown, as above. An optional unresolved_word is its original spelling;
 * unresolved_length is zero without that spelling. Large patterns use
 * operation-local scratch for known-value matching. ETRUNC reports exhaustion;
 * EPARSE reports unsupported case syntax or locale-sensitive dispatch of a
 * known value. On failure, possible and dispatch are unchanged. */
shell_error_t shell_case_select_arms(
    const char *source, const shell_parse_result_t *parsed,
    const shell_group_t *group, const char *subject, size_t subject_length,
    const char *unresolved_word, size_t unresolved_length, bool *possible,
    shell_case_dispatch_t *dispatch) SHELL_NONNULL(1, 2, 3, 8, 9);

#endif
