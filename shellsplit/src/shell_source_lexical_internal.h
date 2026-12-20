#ifndef SHELL_SOURCE_LEXICAL_INTERNAL_H
#define SHELL_SOURCE_LEXICAL_INTERNAL_H

#include "shell_ascii.h"
#include "shell_source_scan_work_internal.h"
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Bash grammar blanks are space/tab; only LF ends a source line. CR, VT and
 * FF remain word bytes. Arithmetic whitespace uses the same space/tab/LF set;
 * builtin numeric operands have their own parsing rules. */
static inline bool shell_source_blank(unsigned char byte) {
  return byte == ' ' || byte == '\t';
}

static inline bool shell_source_space(unsigned char byte) {
  return shell_source_blank(byte) || byte == '\n';
}

/* Search only the affordable prefix of a lexical span, charging through the
 * first match or failed probe. NULL after refusal is not evidence of absence:
 * callers must propagate the sticky resource status before publishing facts. */
static inline const void *shell_source_find_byte(const char *input, int byte,
                                                 size_t length) {
  size_t probe = shell_source_work_probe_limit(length);
  if (!probe)
    return NULL;
  const char *found = (const char *)memchr(input, byte, probe);
  SHELL_SOURCE_WORD_SCAN(found ? (size_t)(found - input) + 1 : probe);
  return shell_source_work_exhausted() ? NULL : found;
}

typedef enum {
  SHELL_SOURCE_IO_NUMBER_NONE,
  SHELL_SOURCE_IO_NUMBER_VALID,
  SHELL_SOURCE_IO_NUMBER_OVERFLOW,
} shell_source_io_number_t;

/* An io_number is adjacent decimal syntax before a redirection operator. Bash
 * accepts descriptors through INT_MAX; larger digit sequences are ordinary
 * word text, not an fd and never the UINT32_MAX no-descriptor sentinel.
 * start <= end, and input provides immutable storage through end. NULL input
 * means an empty span (start == end). Both output destinations are required.
 * On work refusal return NONE with the initial outputs; the sticky resource
 * status distinguishes refusal from a non-number. */
static inline SHELL_NONNULL(4, 5) shell_source_io_number_t
    shell_source_parse_io_number(const char *input, size_t start, size_t end,
                                 size_t *after, uint32_t *descriptor) {
  *after = start;
  *descriptor = 0;
  if (start == end)
    return SHELL_SOURCE_IO_NUMBER_NONE;

  size_t position = start;
  uint64_t value = 0;
  bool overflow = false;
  size_t stop = start + shell_source_work_probe_limit(end - start);
  while (position < stop) {
    /* Escaped physical line endings disappear before IO-number recognition.
     * Horizontal space and ordinary line endings must remain boundaries. */
    if (position > start && input[position] == '\\' && position + 1 < end &&
        input[position + 1] == '\n') {
      position += 2;
      continue;
    }
    if (!shell_ascii_digit((unsigned char)input[position]))
      break;
    uint32_t digit = (uint32_t)(input[position] - '0');
#if INT_MAX <= (UINT64_MAX - 9u) / 10u
    if (!overflow) {
      value = value * 10u + digit;
      overflow = value > (uint64_t)INT_MAX;
    }
#else
    if (!overflow) {
      overflow = value > ((uint64_t)INT_MAX - digit) / 10u;
      if (!overflow)
        value = value * 10u + digit;
    }
#endif
    position++;
  }
  /* Decimal digits and removed continuations are source work even when
   * overflow has already made this candidate an ordinary word. */
  if (position != start)
    SHELL_SOURCE_WORD_SCAN(position - start);
  if (shell_source_work_exhausted())
    return SHELL_SOURCE_IO_NUMBER_NONE;
  *after = position;
  if (position == start)
    return SHELL_SOURCE_IO_NUMBER_NONE;
  if (overflow)
    return SHELL_SOURCE_IO_NUMBER_OVERFLOW;
  *descriptor = (uint32_t)value;
  return SHELL_SOURCE_IO_NUMBER_VALID;
}

/* Source text remains zero-copy throughout Shellsplit.  These helpers only
 * recognize physical line boundaries: callers retain the original bytes,
 * including carriage returns in CRLF document bodies. start <= length.
 * On work refusal a forward offset walker returns the view's end to terminate
 * traversal, not to assert that the intervening source was examined. Check
 * the resource status before interpreting the result as a lexical fact. */
static inline size_t shell_source_line_end(const char *input, size_t length,
                                           size_t start) {
  size_t probe = shell_source_work_probe_limit(length - start);
  if (!probe)
    return length;
  const char *found = (const char *)memchr(input + start, '\n', probe);
  size_t scanned = found ? (size_t)(found - (input + start)) + 1 : probe;
  SHELL_SOURCE_LINE_SCAN(scanned);
  return found && !shell_source_work_exhausted() ? start + scanned - 1 : length;
}

/* A declaration or conditional probe may publish a delimiter only when
 * the bounded line search completed. */
static inline SHELL_NONNULL(1, 4) bool shell_source_scan_line_end(
    const char *input, size_t length, size_t start, size_t *end) {
  size_t position = shell_source_line_end(input, length, start);
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  *end = position;
  return true;
}

static inline size_t shell_source_next_line(const char *input, size_t length,
                                            size_t start) {
  size_t end = shell_source_line_end(input, length, start);
  return end < length ? end + 1 : end;
}

/* Callers establish an unquoted logical word boundary in their forward walk.
 * The preceding physical byte cannot establish it: escaped operators and the
 * closing ')' of an expansion are word content, and continuations disappear.
 * Grammar-only walkers already start at a boundary; byte walkers retain it
 * across continuations and keep quotes/expansions opaque. */
static inline bool shell_source_comment_starts(char byte, bool word_boundary) {
  return byte == '#' && word_boundary;
}

/* Only unquoted, unescaped shell syntax separates words. An opaque word
 * fragment (including a substitution) must leave the boundary false. */
static inline bool shell_source_word_separator(char byte) {
  return shell_source_space((unsigned char)byte) || byte == ';' ||
         byte == '|' || byte == '&' || byte == '<' || byte == '>' ||
         byte == '(' || byte == ')';
}

/* Advance across shell grammar that may separate a pending list connector or
 * `!` pipeline modifier from its next stage: whitespace, comments, and
 * escaped physical line endings. This is intentionally not general word
 * scanning; callers must already be at a list-grammar boundary. */
static inline size_t shell_source_skip_list_trivia(const char *input,
                                                   size_t length,
                                                   size_t position) {
  if (!input || position > length)
    return 0;
  while (position < length) {
    SHELL_SOURCE_LINE_SCAN(1);
    if (shell_source_work_exhausted())
      break;
    if (shell_source_space((unsigned char)input[position])) {
      position++;
      continue;
    }
    if (input[position] == '\\' && position + 1 < length &&
        input[position + 1] == '\n') {
      SHELL_SOURCE_LINE_SCAN(1);
      if (shell_source_work_exhausted())
        break;
      position += 2;
      continue;
    }
    if (shell_source_comment_starts(input[position], true)) {
      position++;
      size_t probe = shell_source_work_probe_limit(length - position);
      const char *lf =
          probe ? (const char *)memchr(input + position, '\n', probe) : NULL;
      size_t scanned = lf ? (size_t)(lf - (input + position)) : probe;
      if (scanned) {
        SHELL_SOURCE_LINE_SCAN(scanned);
        if (shell_source_work_exhausted())
          return position + scanned - 1;
        position += scanned;
      }
      continue;
    }
    break;
  }
  return position;
}

/* Semantic blank bytes, shared with the source grammar.
 * Callers supply a position within the source span. Only Bash's space, tab,
 * LF and erased backslash-LF may disappear here: CR (even before LF), VT and
 * FF are word content, not evidence that a substitution is empty. Return
 * length on work refusal to stop traversal. */
static inline SHELL_NONNULL(1) size_t
    shell_source_skip_blank_continuations(const char *input, size_t length,
                                          size_t position) {
  if (position == length)
    return length;
  char first = input[position];
  if (first != ' ' && first != '\t' && first != '\n' &&
      (first != '\\' || length - position < 2 || input[position + 1] != '\n'))
    return shell_source_work_exhausted() ? length : position;
  size_t start = position;
  size_t stop = position + shell_source_work_probe_limit(length - position);
  while (position < stop) {
    char byte = input[position];
    if (byte == ' ' || byte == '\t' || byte == '\n') {
      position++;
    } else if (byte == '\\' && position + 1 < length &&
               input[position + 1] == '\n') {
      position += 2;
    } else {
      break;
    }
  }
  if (position != start)
    SHELL_SOURCE_PREFIX_SCAN(position - start);
  return shell_source_work_exhausted() ? length : position;
}

/* Complete-source lexical emptiness. The source is a valid byte span; this
 * boundary classifies trivia, not malformed shell grammar. Comments remain
 * distinguishable because Bash gives comment-only backticks a completion
 * status, unlike blank backticks and empty $(). Comments end only at LF; a
 * CR inside a comment remains comment text. NONEMPTY on work refusal
 * declines to establish that the source consists only of trivia. */
typedef enum {
  SHELL_SOURCE_NONEMPTY,
  SHELL_SOURCE_BLANK,
  SHELL_SOURCE_COMMENT,
} shell_source_empty_kind_t;

static inline SHELL_NONNULL(1) shell_source_empty_kind_t
    shell_source_empty_kind(const char *input, size_t length) {
  bool comment = false;
  for (size_t position = 0; position < length;) {
    position = shell_source_skip_blank_continuations(input, length, position);
    if (shell_source_work_exhausted())
      return SHELL_SOURCE_NONEMPTY;
    if (position == length)
      break;
    if (!shell_source_comment_starts(input[position], true))
      return SHELL_SOURCE_NONEMPTY;
    comment = true;
    position = shell_source_line_end(input, length, position);
    if (shell_source_work_exhausted())
      return SHELL_SOURCE_NONEMPTY;
  }
  return comment ? SHELL_SOURCE_COMMENT : SHELL_SOURCE_BLANK;
}

/* True when an interval contains only the shell grammar that may separate a
 * list connector from its next stage. */
static inline bool shell_source_is_list_trivia(const char *input, size_t start,
                                               size_t end) {
  return input && start <= end &&
         shell_source_skip_list_trivia(input, end, start) == end;
}

/* A standalone escaped physical line ending is a lexical continuation, not
 * a shell word. It is intentionally narrower than shell_source_is_list_trivia:
 * ordinary newlines remain visible list separators. */
static inline bool shell_source_is_escaped_line_ending(const char *input,
                                                       size_t start,
                                                       size_t end) {
  if (!input || start >= end)
    return false;
  return input[start] == '\\' && start + 1 < end && input[start + 1] == '\n' &&
         start + 2 == end;
}

/* Advance across horizontal space and escaped physical line endings. Unlike
 * list trivia this deliberately does not cross an ordinary line break or a
 * comment: a caller using it is still examining syntax attached to the same
 * shell grammar token, such as a redirect list following a compound group.
 * On work refusal return length as a traversal-stop sentinel. */
static inline size_t shell_source_skip_inline_continuations(const char *input,
                                                            size_t length,
                                                            size_t position) {
  if (!input || position > length)
    return 0;
  while (position < length) {
    SHELL_SOURCE_PREFIX_SCAN(1);
    if (shell_source_work_exhausted())
      return length;
    if (input[position] == ' ' || input[position] == '\t') {
      position++;
      continue;
    }
    if (input[position] != '\\' || position + 1 >= length)
      break;
    if (input[position + 1] == '\n') {
      position += 2;
      continue;
    }
    break;
  }
  return position;
}

/* Cancellable callers discard the probe, not the exact boundary contract. */
static inline SHELL_NONNULL(1, 4) bool shell_source_scan_inline_continuations(
    const char *input, size_t length, size_t position, size_t *after) {
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  size_t end = shell_source_skip_inline_continuations(input, length, position);
  if (shell_source_work_exhausted())
    return false;
  *after = end;
  return true;
}

/* After a recognized pipeline negator, horizontal whitespace and escaped
 * physical line endings may extend the gap to its stage. A raw physical line
 * ending or comment terminates the modifier. Recognition itself also permits
 * an adjacent redirection (`!>out command`); word-forming adjacency such as
 * `!echo`, `!2>out`, or `!<(producer)` is rejected by the matcher below. */
static inline size_t shell_source_skip_pipeline_negator_gap(const char *input,
                                                            size_t length,
                                                            size_t position) {
  return shell_source_skip_inline_continuations(input, length, position);
}

/* Escaped physical line endings are removed by shell lexical processing, but
 * horizontal whitespace remains significant for syntax that requires lexical
 * adjacency. In particular, Bash accepts `{fd}\\\n>out` as a named-FD
 * redirect and rejects `{fd} >out`. Keep this deliberately narrower than
 * shell_source_skip_inline_continuations(). Return length on work refusal;
 * the skipped span is not a proved continuation-only span in that case. */
static inline size_t shell_source_skip_escaped_line_endings(const char *input,
                                                            size_t length,
                                                            size_t position) {
  if (!input || position > length)
    return 0;
  if (length - position < 2 || input[position] != '\\' ||
      input[position + 1] != '\n')
    return shell_source_work_exhausted() ? length : position;
  size_t start = position;
  size_t stop = position + shell_source_work_probe_limit(length - position);
  while (position < stop && position + 1 < length && input[position] == '\\') {
    if (input[position + 1] == '\n') {
      position += 2;
      continue;
    }
    break;
  }
  if (position != start)
    SHELL_SOURCE_PREFIX_SCAN(position - start);
  return shell_source_work_exhausted() ? length : position;
}

/* A failed semantic probe may discard its cursor. Keep this separate from
 * exact-boundary scans, whose callers may still require the full extent. */
static inline SHELL_NONNULL(1) size_t
    shell_source_skip_escaped_line_endings_cancellable(const char *input,
                                                       size_t length,
                                                       size_t position) {
  if (position >= length || length - position < 2 || input[position] != '\\' ||
      input[position + 1] != '\n')
    return position;

  size_t start = position;
  size_t limit = shell_source_work_probe_limit(length - position);
  /* The first refused pair is charged but not consumed. A zero probe
   * means work was already exhausted when its first pair was seen. */
  if (!limit) {
    SHELL_SOURCE_PREFIX_SCAN(2);
    return position;
  }
  size_t stop = position + limit;
  do {
    position += 2;
  } while (position < stop && length - position >= 2 &&
           input[position] == '\\' && input[position + 1] == '\n');
  SHELL_SOURCE_PREFIX_SCAN(position - start);
  return shell_source_work_exhausted() ? position - 2 : position;
}

/* Reverse counterpart for source ranges that end immediately after logical
 * punctuation.  It strips only physical continuations, never horizontal
 * whitespace, ordinary line breaks or a newline after an escaped backslash.
 * On work refusal retain the original boundary, not a partially stripped run.
 */
static inline size_t shell_source_skip_escaped_line_endings_backward(
    const char *input, size_t length, size_t position) {
  if (!input || position > length)
    return 0;
  size_t original = position;
  while (position >= 2 && input[position - 1] == '\n') {
    /* The final backslash continues the line only when the run of backslashes
     * before the newline is odd; a pair is an escaped backslash. A strip
     * leaves an even run, so the next iteration stops after one byte and the
     * run is never rescanned. */
    size_t probe = shell_source_work_probe_limit(position);
    if (!probe)
      return original;
    size_t run = 0;
    while (run < probe - 1 && input[position - 2 - run] == '\\')
      run++;
    /* Charge the inspected run and LF even if parity prevents stripping. */
    SHELL_SOURCE_PREFIX_SCAN(run + 1);
    if (shell_source_work_exhausted())
      return original;
    if (!(run & 1u))
      break;
    position -= 2;
  }
  return position;
}

/* A preframed range may end between the two bytes of a physical line
 * continuation. Back up over that escape, but not over a literal backslash
 * from an even run. The caller has established unquoted lexical boundaries;
 * end is within the immutable source span. */
static inline size_t shell_source_before_split_continuation(const char *input,
                                                            size_t length,
                                                            size_t end) {
  if (end && end < length && input[end - 1] == '\\' && input[end] == '\n' &&
      shell_source_skip_escaped_line_endings_backward(input, length, end + 1) <
          end + 1)
    return end - 1;
  return end;
}

/* Shell lexical processing removes an unquoted backslash-newline before it
 * recognizes the token which follows.  Keep that logical lookahead separate
 * from span handling: every caller still reports and stores offsets in the
 * original, zero-copy source buffer. */
static inline size_t shell_source_logical_following(const char *input,
                                                    size_t length,
                                                    size_t position) {
  if (!input || position >= length)
    return length;
  return shell_source_skip_escaped_line_endings(input, length, position + 1);
}

static inline bool shell_source_logical_next_is(const char *input,
                                                size_t length, size_t position,
                                                char expected, size_t *next) {
  size_t logical = shell_source_logical_following(input, length, position);
  if (next)
    *next = logical;
  return logical < length && input[logical] == expected;
}

/* A caller that can abandon its result uses bounded logical lookahead. On
 * resource failure next is not published; exact-boundary users keep using
 * shell_source_logical_next_is(). */
static inline SHELL_NONNULL(1) bool shell_source_logical_next_is_cancellable(
    const char *input, size_t length, size_t position, char expected,
    size_t *next) {
  if (position >= length || shell_source_resource_error() != SHELL_OK)
    return false;
  size_t logical = shell_source_skip_escaped_line_endings_cancellable(
      input, length, position + 1);
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  if (next)
    *next = logical;
  return logical < length && input[logical] == expected;
}

/* `$$` is the process-ID special parameter and owns both bytes. A scanner that
 * steps over a lone `$` must consume the pair together: stepping over only the
 * first byte lets the second open `${`, `$(` or `$((`, which Bash never starts
 * after a `$$`, so `echo $${x;y}` would hide the `;` that ends the command.
 * input is an immutable readable span and position < length; after names the
 * byte following the pair, past any removed continuation, and is written only
 * on a match. Any byte but a `$` followed by a `$` is a non-match. */
static inline SHELL_NONNULL(1, 4) bool shell_source_skip_pid_parameter(
    const char *input, size_t length, size_t position, size_t *after) {
  size_t second = 0;
  if (input[position] != '$' ||
      !shell_source_logical_next_is(input, length, position, '$', &second))
    return false;
  *after = second + 1;
  return true;
}

/* Match punctuation after the shell has removed unquoted escaped physical line
 * endings.  `spelling` is an operator spelling (rather than a shell word), so
 * no horizontal whitespace or comment may intervene.  On success `after`
 * names the first raw byte after the final punctuation byte; the returned
 * span therefore still includes every removed continuation for zero-copy
 * tokens, diagnostics, and graph source ranges.  Keep operator recognition
 * here rather than open-coding `position + 1` throughout the parser: Bash
 * recognizes `|\\\n&`, `&\\\n>`, and `>\\\n&` as `|&`, `&>`, and `>&`.
 */
static inline bool shell_source_match_logical_punctuation(const char *input,
                                                          size_t length,
                                                          size_t position,
                                                          const char *spelling,
                                                          size_t *after) {
  if (after)
    *after = position;
  if (!input || !spelling || spelling[0] == '\0' || position >= length)
    return false;
  if (length - position >= 2 && input[position] == spelling[0] &&
      input[position + 1] == spelling[1] && spelling[1] &&
      spelling[1] != '\\' && !spelling[2]) {
    if (shell_source_work_exhausted())
      return false;
    if (after)
      *after = position + 2;
    return true;
  }
  size_t cursor = position;
  for (size_t index = 0; spelling[index] != '\0'; index++) {
    if (cursor >= length || input[cursor] != spelling[index])
      return false;
    if (spelling[index + 1] == '\0') {
      cursor++;
      break;
    }
    cursor = shell_source_logical_following(input, length, cursor);
  }
  if (after)
    *after = cursor;
  return true;
}

/* These predicates describe source-level openers, not complete constructs.
 * The matching scanners below remain responsible for balanced validation. */
static inline bool shell_source_dollar_parentheses_open(const char *input,
                                                        size_t length,
                                                        size_t position,
                                                        size_t *open) {
  if (!input || position >= length || input[position] != '$')
    return false;
  return shell_source_logical_next_is(input, length, position, '(', open);
}

static inline bool shell_source_dollar_arithmetic_open(const char *input,
                                                       size_t length,
                                                       size_t position,
                                                       size_t *open) {
  size_t first = 0;
  if (!shell_source_dollar_parentheses_open(input, length, position, &first))
    return false;
  return shell_source_logical_next_is(input, length, first, '(', open);
}

static inline bool shell_source_process_substitution_open(const char *input,
                                                          size_t length,
                                                          size_t position,
                                                          size_t *open) {
  if (!input || position >= length ||
      (input[position] != '<' && input[position] != '>'))
    return false;
  return shell_source_logical_next_is(input, length, position, '(', open);
}

/* A received final < or > may still become a process-substitution opener,
 * including across removed or unfinished physical line continuations.
 * This is a draft boundary fact, not complete-source punctuation. */
static inline SHELL_NONNULL(1) bool shell_source_pending_process_opener(
    const char *input, size_t length, size_t position) {
  if (position == length || (input[position] != '<' && input[position] != '>'))
    return false;
  size_t next = shell_source_logical_following(input, length, position);
  return !shell_source_work_exhausted() &&
         (next == length || (next + 1 == length && input[next] == '\\'));
}

/* Brace group delimiters, for every parser path. A `{` or `}` is a delimiter
 * only as a whole word, so both of these must hold: the byte before it is a
 * boundary, and the word ends right after it. input[0..length) is immutable
 * and position < length. */

/* The `}` at position follows a space, newline, list operator or parenthesis,
 * ignoring escaped physical line endings in between. */
static SHELL_NONNULL(1) inline bool shell_source_brace_follows_boundary(
    const char *input, size_t length, size_t position) {
  if (position == 0)
    return true;
  size_t before =
      shell_source_skip_escaped_line_endings_backward(input, length, position);
  if (shell_source_work_exhausted() || before == 0)
    return false;
  char preceding = input[before - 1];
  return shell_source_space((unsigned char)preceding) || preceding == ';' ||
         preceding == '|' || preceding == '&' || preceding == '(' ||
         preceding == ')';
}

/* The word of the brace at position ends right after it, as in Bash: the next
 * logical byte, after escaped line endings, ends the input or is a word
 * separator. A process substitution continues the word, so `{x`, `}suffix`,
 * `}2>out` and `{<(cmd)` are words, not delimiters. */
static SHELL_NONNULL(1) inline bool shell_source_brace_word_ends(
    const char *input, size_t length, size_t position) {
  size_t following = shell_source_logical_following(input, length, position);
  size_t open;
  bool ends = following == length ||
              (shell_source_word_separator(input[following]) &&
               !shell_source_process_substitution_open(input, length, following,
                                                       &open));
  return ends && !shell_source_work_exhausted();
}

/* Match one complete, unquoted shell word after removing escaped physical
 * line endings.  Reserved words must use this boundary rather than matching a
 * single lexer fragment: expansion, quote, and process-substitution fragments
 * adjacent to the spelling all form one ordinary shell word.  Redirections
 * and shell operators delimit a reserved word; `<(` and `>(` do not because
 * they are word-forming process substitutions. The caller supplies immutable
 * input[0..end) with position <= end and word[0..word_length). `after` is an
 * optional output, set to position on a mismatch. */
static SHELL_NONNULL(1, 4) inline bool shell_source_match_plain_word(
    const char *input, size_t end, size_t position, const char *word,
    size_t word_length, size_t *after) {
  if (after)
    *after = position;
  size_t cursor = position;
  for (size_t matched = 0; matched < word_length; matched++) {
    cursor = shell_source_skip_escaped_line_endings(input, end, cursor);
    if (cursor >= end || input[cursor] != word[matched])
      return false;
    cursor++;
  }
  cursor = shell_source_skip_escaped_line_endings(input, end, cursor);
  if (cursor < end) {
    unsigned char next = (unsigned char)input[cursor];
    bool redirect_boundary =
        (next == '<' || next == '>') &&
        !shell_source_process_substitution_open(input, end, cursor, NULL);
    bool operator_boundary =
        next == ';' || next == '|' || next == '&' || next == '(' || next == ')';
    if (!shell_source_space(next) && !redirect_boundary && !operator_boundary)
      return false;
  }
  if (shell_source_work_exhausted())
    return false;
  if (after)
    *after = cursor;
  return true;
}

/* The literal command spelling opens declaration-assignment operand context.
 * Quoted/escaped names and runtime wrapper targets do not establish this
 * lexical context. Use the same recognition in grammar and word projection. */
static SHELL_NONNULL(1) inline bool shell_source_plain_declaration_command(
    const char *input, size_t end, size_t position, size_t *after) {
  if (after)
    *after = position;
  if (position >= end)
    return false;
  switch (input[position]) {
  case 'd':
    return shell_source_match_plain_word(input, end, position, "declare", 7,
                                         after);
  case 't':
    return shell_source_match_plain_word(input, end, position, "typeset", 7,
                                         after);
  case 'l':
    return shell_source_match_plain_word(input, end, position, "local", 5,
                                         after);
  case 'e':
    return shell_source_match_plain_word(input, end, position, "export", 6,
                                         after);
  case 'r':
    return shell_source_match_plain_word(input, end, position, "readonly", 8,
                                         after);
  case '\\':
    /* A leading escaped line ending may precede any declaration name. */
    break;
  default:
    return false;
  }
  return shell_source_match_plain_word(input, end, position, "declare", 7,
                                       after) ||
         shell_source_match_plain_word(input, end, position, "typeset", 7,
                                       after) ||
         shell_source_match_plain_word(input, end, position, "local", 5,
                                       after) ||
         shell_source_match_plain_word(input, end, position, "export", 6,
                                       after) ||
         shell_source_match_plain_word(input, end, position, "readonly", 8,
                                       after);
}

/* input supplies length immutable bytes and position < length. Recognition
 * does not establish balanced or supported syntax; the declaration boundary
 * probes that separately. */
static inline SHELL_NONNULL(1) bool shell_source_heredoc_fragment_open(
    const char *input, size_t length, size_t position) {
  if (input[position] != '$')
    return shell_source_process_substitution_open(input, length, position,
                                                  NULL);
  size_t next = shell_source_logical_following(input, length, position);
  return next < length &&
         (input[next] == '{' || input[next] == '(' || input[next] == '[');
}

#endif
