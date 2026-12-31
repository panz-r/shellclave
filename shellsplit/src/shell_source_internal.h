#ifndef SHELL_SOURCE_INTERNAL_H
#define SHELL_SOURCE_INTERNAL_H

#include "shell_ascii.h"
#include "shell_source.h"
#include "shell_source_lexical_internal.h"
#include "shell_source_runtime_internal.h"
#include "shell_source_scan_work_internal.h"
#include "shell_tokenizer_full.h"
#include "shell_word_fragment_internal.h"
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Source framing and context-sensitive word classification live here.
 * Nested delimiter scanners share a traversal loop and structural budget.
 * Nonrecursive quote/escape decoding and literal projections live in
 * shell_word_fragment_internal.h. */
/* The cached scanner boundaries below accept an empty source span (including
 * NULL with length zero) as no match. Nonempty spans require valid immutable
 * storage; their required `after` destination is distinct writable storage.
 * Reject an absent source position before calling the non-null index leaves. */
/* Use the array index width for balanced scanner unwinds. Narrow unsigned
 * wrap can become an oversized TLS relocation when GCC folds those paths.
 * The limit epoch lets every enclosing cache writer distinguish a depth
 * refusal from a negative framing fact. The returned height describes the
 * last completed nested child even at the root of an arithmetic probe.
 * A positive cached height describes its entire frame: a clipped view must
 * be walked within its own extent before applying the structural budget. */
#ifdef __cplusplus
static thread_local size_t shell_source_scan_depth;
static thread_local size_t shell_source_scan_limit_epoch;
static thread_local size_t shell_source_scan_returned_height;
static thread_local size_t shell_source_scan_heights[SHELL_MAX_SUBCOMMANDS];
#else
static _Thread_local size_t shell_source_scan_depth;
static _Thread_local size_t shell_source_scan_limit_epoch;
static _Thread_local size_t shell_source_scan_returned_height;
static _Thread_local size_t shell_source_scan_heights[SHELL_MAX_SUBCOMMANDS];
#endif

static inline void shell_source_scan_refuse(void) {
  ++shell_source_scan_limit_epoch;
  shell_source_structural_fail();
}

static inline bool shell_source_scan_enter(void) {
  if (shell_source_scan_depth >= SHELL_MAX_SUBCOMMANDS) {
    shell_source_scan_refuse();
    return false;
  }
  shell_source_scan_heights[shell_source_scan_depth] = 1;
  shell_source_scan_depth++;
  return true;
}

/* Heights describe source structure, not the C stack used to discover it.
 * Reusing a subtree must consume the same structural budget as walking it. */
static inline void shell_source_scan_child(size_t height) {
  shell_source_scan_returned_height = height;
  if (shell_source_scan_depth &&
      shell_source_scan_heights[shell_source_scan_depth - 1] < height + 1)
    shell_source_scan_heights[shell_source_scan_depth - 1] = height + 1;
}

static inline size_t shell_source_scan_leave(void) {
  size_t height = shell_source_scan_heights[--shell_source_scan_depth];
  shell_source_scan_child(height);
  return height;
}

/* The lexical source scanner must accept every pending heredoc that the fast
 * tokenizer can represent. Dependency-graph document limits remain separate
 * and are enforced only when a graph is built. */
#define SHELL_SOURCE_MAX_PENDING_HEREDOCS SHELL_MAX_SUBCOMMANDS

/* Source scanning is deliberately non-evaluating, but nested arithmetic
 * expansions still add scanner frames. Bound that structure by the same
 * limit used for parsed shell constructs. */
#define SHELL_SOURCE_MAX_ARITHMETIC_NESTING SHELL_MAX_SUBCOMMANDS

/* Executable substitution inspection and dependency graph imports share this
 * semantic nesting budget. Lexical word scopes have their separate budget
 * above; cached lexical facts do not change either limit. */
#define SHELL_SOURCE_MAX_EXECUTABLE_NESTING 16u

/* A complete shell word followed by an empty parenthesized declarator is
 * unsupported function syntax. Bash accepts names beyond C identifiers,
 * including quoted words; name restrictions cannot prove a grammar error.
 * position is the known word end. Blanks/continuations are allowed, not LF. */
static inline SHELL_NONNULL(1) bool shell_source_function_declarator_after(
    const char *input, size_t length, size_t position) {
  position = shell_source_skip_inline_continuations(input, length, position);
  if (position == length || input[position] != '(')
    return false;
  position =
      shell_source_skip_inline_continuations(input, length, position + 1);
  return position < length && input[position] == ')';
}

/* Recognize the reserved pipeline-negation word at one shell word boundary.
 * Shell operators delimit reserved words without requiring whitespace, and
 * escaped physical line endings disappear before that decision.  Keep the
 * word-forming exceptions explicit: `!<(` / `!>(` are ordinary words with a
 * process-substitution suffix, `!(...)` is read as an extglob pattern, and
 * numeric or named descriptor prefixes remain part of their containing word.
 * The executor contract enables extglob, which makes `!(...)` a pattern word,
 * and the graph models it as an ordinary command word. Bash without extglob
 * parses it as a negated subshell, whose effects the analysis would miss. The
 * caller supplies immutable input[0..end) with position <= end. `after` is
 * optional. */
static SHELL_NONNULL(1) inline bool shell_source_match_pipeline_negator(
    const char *input, size_t end, size_t position, size_t *after) {
  if (after)
    *after = position;
  if (position == end || input[position] != '!')
    return false;

  size_t cursor =
      shell_source_skip_escaped_line_endings(input, end, position + 1);
  if (cursor < end) {
    unsigned char next = (unsigned char)input[cursor];
    if (shell_source_space(next)) {
      /* Whitespace always delimits the reserved word. */
    } else if ((next == '<' || next == '>') &&
               !shell_source_process_substitution_open(input, end, cursor,
                                                       NULL)) {
      /* A redirection begins the following (possibly argv-less) command. */
    } else if (next == ';' || next == '|' || next == '&' || next == ')') {
      /* List operators and a containing close are lexical boundaries. Syntax
       * validation decides whether the resulting empty pipeline is legal. */
    } else {
      return false;
    }
  }
  /* A stopped continuation/process-opener probe is not a word boundary. */
  if (shell_source_work_exhausted())
    return false;
  if (after)
    *after = position + 1;
  return true;
}

typedef struct {
  size_t prefix_start;
  size_t modifier_end; /* Physical end of the last accepted modifier. */
  size_t stage_start;
  uint32_t negation_count;
  shell_pipeline_time_mode_t time_mode;
  bool has_modifier;
  bool ends_with_negator;
  bool valid;
} shell_source_pipeline_prefix_t;

/* Semantic state for Bash's reserved pipeline modifiers.  Source scanners and
 * token-oriented parsers deliberately share these transitions: only their
 * boundary recognition differs. */
typedef struct {
  uint32_t negation_count;
  shell_pipeline_time_mode_t time_mode;
  bool time_keyword_allowed;
  bool time_p_allowed;
  bool time_dashdash_allowed;
  bool has_modifier;
  bool ends_with_negator;
  bool valid;
} shell_pipeline_prefix_state_t;

typedef enum {
  SHELL_PIPE_PREFIX_WORD_OTHER = 0,
  SHELL_PIPE_PREFIX_WORD_TIME,
  SHELL_PIPE_PREFIX_WORD_POSIX,
  SHELL_PIPE_PREFIX_WORD_END_OPTIONS,
  SHELL_PIPE_PREFIX_WORD_NEGATE,
} shell_pipeline_prefix_word_t;

typedef enum {
  SHELL_PIPE_PREFIX_NOT_ACCEPTED = 0,
  SHELL_PIPE_PREFIX_ACCEPTED_TIME,
  SHELL_PIPE_PREFIX_ACCEPTED_OPTION,
  SHELL_PIPE_PREFIX_ACCEPTED_NEGATE,
  SHELL_PIPE_PREFIX_OVERFLOW,
} shell_pipeline_prefix_step_t;

static inline shell_pipeline_prefix_state_t
shell_pipeline_prefix_state_initial(bool allow_time_keyword) {
  return (shell_pipeline_prefix_state_t){
      .time_mode = SHELL_PIPE_TIME_NONE,
      .time_keyword_allowed = allow_time_keyword,
      .valid = true,
  };
}

/* state is an initialized prefix state. An invalid state is a sticky syntax
 * failure; NULL has no state-machine meaning. */
static SHELL_NONNULL(1) inline shell_pipeline_prefix_step_t
    shell_pipeline_prefix_step(shell_pipeline_prefix_state_t *state,
                               shell_pipeline_prefix_word_t word) {
  if (!state->valid)
    return SHELL_PIPE_PREFIX_NOT_ACCEPTED;

  if (word == SHELL_PIPE_PREFIX_WORD_NEGATE) {
    if (state->negation_count == UINT32_MAX) {
      state->valid = false;
      return SHELL_PIPE_PREFIX_OVERFLOW;
    }
    state->negation_count++;
    state->time_p_allowed = false;
    state->time_dashdash_allowed = false;
    state->has_modifier = true;
    state->ends_with_negator = true;
    return SHELL_PIPE_PREFIX_ACCEPTED_NEGATE;
  }
  if (word == SHELL_PIPE_PREFIX_WORD_TIME && state->time_keyword_allowed) {
    if (state->time_mode == SHELL_PIPE_TIME_NONE)
      state->time_mode = SHELL_PIPE_TIME_DEFAULT;
    state->time_p_allowed = true;
    state->time_dashdash_allowed = true;
    state->has_modifier = true;
    state->ends_with_negator = false;
    return SHELL_PIPE_PREFIX_ACCEPTED_TIME;
  }
  if (word == SHELL_PIPE_PREFIX_WORD_POSIX &&
      state->time_mode != SHELL_PIPE_TIME_NONE && state->time_p_allowed) {
    state->time_mode = SHELL_PIPE_TIME_POSIX;
    state->time_p_allowed = false;
    state->ends_with_negator = false;
    return SHELL_PIPE_PREFIX_ACCEPTED_OPTION;
  }
  if (word == SHELL_PIPE_PREFIX_WORD_END_OPTIONS &&
      state->time_mode != SHELL_PIPE_TIME_NONE &&
      state->time_dashdash_allowed) {
    state->time_mode = SHELL_PIPE_TIME_POSIX;
    state->time_p_allowed = false;
    state->time_dashdash_allowed = false;
    state->ends_with_negator = false;
    return SHELL_PIPE_PREFIX_ACCEPTED_OPTION;
  }
  return SHELL_PIPE_PREFIX_NOT_ACCEPTED;
}

/* Parse Bash's pipeline-prefix grammar shared by the fast and allocating
 * parsers. Each reserved `time` consumes at most `-p` and then `--`; another
 * `time` starts another (semantically idempotent) prefix. Raw newlines and
 * comments end this prefix scan, while escaped line endings do not. The
 * caller supplies a pipeline-head context; post-connector keyword recognition
 * belongs to the forward lexer and list-grammar boundary, not this span scan.
 * The caller decides whether a prefix without a stage is complete. Bash
 * accepts an empty timed pipeline at top-level EOF (including `time !`) and
 * before a real list terminator, but not merely because a parenthesized
 * substitution or subshell closes. A prefix before a compound-command opener
 * instead modifies that compound stage. */
/* input addresses at least end immutable bytes; start <= end. The caller
 * supplies a list-grammar boundary, even for an empty span. */
static SHELL_NONNULL(1) inline shell_source_pipeline_prefix_t
    shell_source_parse_pipeline_prefix_context(const char *input, size_t start,
                                               size_t end, bool allow_time) {
  shell_source_pipeline_prefix_t result = {
      .prefix_start = start,
      .stage_start = start,
      .time_mode = SHELL_PIPE_TIME_NONE,
      .valid = true,
  };
  for (;;) {
    while (start < end && shell_source_blank((unsigned char)input[start])) {
      SHELL_SOURCE_PREFIX_SCAN(1);
      if (shell_source_work_exhausted())
        goto refused;
      start++;
    }
    size_t continued =
        shell_source_skip_escaped_line_endings(input, end, start);
    if (shell_source_work_exhausted())
      goto refused;
    if (continued == start)
      break;
    start = continued;
  }
  result.prefix_start = start;
  size_t position = start;
  shell_pipeline_prefix_state_t state =
      shell_pipeline_prefix_state_initial(allow_time);
  for (;;) {
    SHELL_SOURCE_PREFIX_SCAN(1);
    if (shell_source_work_exhausted())
      goto refused;
    size_t after = position;
    shell_pipeline_prefix_word_t word = SHELL_PIPE_PREFIX_WORD_OTHER;
    if (shell_source_match_pipeline_negator(input, end, position, &after)) {
      word = SHELL_PIPE_PREFIX_WORD_NEGATE;
    } else if (shell_source_match_plain_word(input, end, position, "time", 4,
                                             &after)) {
      word = SHELL_PIPE_PREFIX_WORD_TIME;
    } else if (shell_source_match_plain_word(input, end, position, "-p", 2,
                                             &after)) {
      word = SHELL_PIPE_PREFIX_WORD_POSIX;
    } else if (shell_source_match_plain_word(input, end, position, "--", 2,
                                             &after)) {
      word = SHELL_PIPE_PREFIX_WORD_END_OPTIONS;
    }

    if (shell_source_work_exhausted())
      goto refused;
    shell_pipeline_prefix_step_t step =
        shell_pipeline_prefix_step(&state, word);
    if (step == SHELL_PIPE_PREFIX_OVERFLOW) {
      result.valid = false;
      return result;
    }
    if (step == SHELL_PIPE_PREFIX_NOT_ACCEPTED)
      break;
    result.modifier_end =
        shell_source_skip_escaped_line_endings(input, end, after);
    position = shell_source_skip_pipeline_negator_gap(input, end, after);
    if (shell_source_work_exhausted())
      goto refused;

    if (position >= end || input[position] == '\n' ||
        shell_source_comment_starts(input[position], true))
      break;
  }
  result.stage_start = position;
  result.negation_count = state.negation_count;
  result.time_mode = state.time_mode;
  result.has_modifier = state.has_modifier;
  result.ends_with_negator = state.ends_with_negator;
  result.valid = state.valid;
  return result;

refused:
  /* A stopped probe cannot establish an empty stage or accepted modifiers. */
  return (shell_source_pipeline_prefix_t){.prefix_start = result.prefix_start,
                                          .stage_start = result.prefix_start};
}

static SHELL_NONNULL(1) inline shell_source_pipeline_prefix_t
    shell_source_parse_pipeline_prefix(const char *input, size_t start,
                                       size_t end) {
  return shell_source_parse_pipeline_prefix_context(input, start, end, true);
}

/* Parse the scalar assignment-word prefix after shell lexical removal of
 * escaped physical line endings. This deliberately recognizes only the
 * identifier forms that can prefix an ordinary assignment: `name=value` and
 * `name+=value`. The returned positions retain the original source spelling
 * so callers can keep zero-copy views without reconstructing the word.
 * input is an immutable readable span, including an empty span; out is
 * required distinct writable storage and is cleared before scanning. */
typedef struct {
  size_t name_end;
  size_t equals;
  bool append;
} shell_source_assignment_word_t;

static inline SHELL_NONNULL(1, 3) bool shell_source_parse_scalar_assignment_word(
    const char *input, size_t length, shell_source_assignment_word_t *out) {
  *out = (shell_source_assignment_word_t){0};
  if (length < 2)
    return false;

  size_t position = 0;
  size_t identifier_length = 0;
  while (position < length) {
    SHELL_SOURCE_WORD_SCAN(1);
    size_t next =
        shell_source_skip_escaped_line_endings(input, length, position);
    if (shell_source_resource_error() != SHELL_OK)
      return false;
    if (next != position) {
      position = next;
      continue;
    }

    unsigned char byte = (unsigned char)input[position];
    if (byte == '=') {
      if (identifier_length == 0)
        return false;
      out->name_end = position;
      out->equals = position;
      return true;
    }
    if (byte == '+' && identifier_length != 0) {
      size_t equals =
          shell_source_skip_escaped_line_endings(input, length, position + 1);
      if (shell_source_resource_error() == SHELL_OK && equals < length &&
          input[equals] == '=') {
        out->name_end = position;
        out->equals = equals;
        out->append = true;
        return true;
      }
      return false;
    }
    if (identifier_length == 0 ? !(shell_ascii_alpha(byte) || byte == '_')
                               : !(shell_ascii_alnum(byte) || byte == '_'))
      return false;
    identifier_length++;
    position++;
  }
  return false;
}

/* Skip one quoted shell fragment, including its opening delimiter. The
 * lexical helpers below deliberately tolerate an unterminated quote: callers
 * that require a complete command validate that separately. */
static inline SHELL_NONNULL(4) bool shell_source_skip_complete_double_quote(
    const char *input, size_t length, size_t position, size_t *after);
static inline SHELL_NONNULL(5) bool shell_source_skip_complete_quoted_text(
    const char *input, size_t length, size_t position, char quote,
    size_t *after);

static inline size_t shell_source_skip_quoted_text(const char *input,
                                                   size_t length,
                                                   size_t position,
                                                   char quote) {
  size_t after = 0;
  return shell_source_skip_complete_quoted_text(input, length, position, quote,
                                                &after)
             ? after
             : length;
}

/* Locate a legacy command substitution's end on one forward cursor. Bash
 * removes backslashes before $, `, \\, and newline before parsing its body;
 * an enclosing double quote also enables removal before ". Inner body quotes
 * do not protect against this outer removal. Optional escape_sensitive receives
 * that semantic fact on completion or received EOF; NULL requests delimiter
 * location only. An interrupted scan leaves the outputs and index unchanged.
 * The borrowed raw body cannot represent the removed layer faithfully, so the
 * supported-source boundary rejects active escape-sensitive forms.
 * input supplies length immutable bytes (NULL only for length zero),
 * position <= length, and after is a required writable offset. */
static inline SHELL_NONNULL(5) bool shell_source_scan_backtick(
    const char *input, size_t length, size_t position, bool double_quoted,
    size_t *after, bool *escape_sensitive) {
  if (position >= length || input[position] != '`')
    return false;
  size_t cached_after, escapes;
  bool complete = shell_source_index_get(input, length, position,
                                         SHELL_SOURCE_INDEX_BACKTICK,
                                         &cached_after, &escapes) &&
                  cached_after <= length;
  if (complete || (shell_source_index_get(input, length, position,
                                          SHELL_SOURCE_INDEX_UNCLOSED_BACKTICK,
                                          &cached_after, &escapes) &&
                   cached_after == length)) {
    if (escape_sensitive)
      *escape_sensitive = (escapes & (double_quoted ? 3u : 1u)) != 0;
    if (complete)
      *after = cached_after;
    return complete;
  }
  /* Cache quote-independent facts, not the caller's quote-dependent answer.
   * The same raw child may first be located by a delimiter-only consumer. */
  escapes = 0;
  for (size_t cursor = position + 1; cursor < length; cursor++) {
    SHELL_SOURCE_WORD_SCAN(1);
    SHELL_SOURCE_DELIMITER_SCAN(input, cursor);
    if (shell_source_work_exhausted())
      return false;
    if (input[cursor] == '\\' && cursor + 1 < length) {
      char next = input[cursor + 1];
      if (next == '$' || next == '`' || next == '\\' || next == '\n')
        escapes |= 1u;
      if (next == '"')
        escapes |= 2u;
      SHELL_SOURCE_WORD_SCAN(1);
      SHELL_SOURCE_DELIMITER_SCAN(input, cursor + 1);
      if (shell_source_work_exhausted())
        return false;
      cursor++;
      continue;
    }
    if (input[cursor] == '`') {
      *after = cursor + 1;
      shell_source_index_put(input, length, position,
                             SHELL_SOURCE_INDEX_BACKTICK, *after, escapes);
      if (escape_sensitive)
        *escape_sensitive = (escapes & (double_quoted ? 3u : 1u)) != 0;
      return true;
    }
  }
  shell_source_index_put(input, length, position,
                         SHELL_SOURCE_INDEX_UNCLOSED_BACKTICK, length, escapes);
  if (escape_sensitive)
    *escape_sensitive = (escapes & (double_quoted ? 3u : 1u)) != 0;
  return false;
}

/* Lexical delimiter consumers do not interpret the nested escape layer. */
static inline SHELL_NONNULL(4) bool shell_source_skip_complete_backtick(
    const char *input, size_t length, size_t position, size_t *after) {
  return shell_source_scan_backtick(input, length, position, false, after,
                                    NULL);
}

/* Scanner frames dispatch double quotes as child frames. This leaf is only
 * for the two quoted forms that need no nested scanner state. */
static inline SHELL_NONNULL(5) bool shell_source_skip_complete_literal_quote(
    const char *input, size_t length, size_t position, char quote,
    size_t *after) {
  if (position >= length || input[position] != quote)
    return false;
  if (quote == '`')
    return shell_source_skip_complete_backtick(input, length, position, after);
  if (quote != '\'')
    return false;
  for (size_t cursor = position + 1; cursor < length; cursor++) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return false;
    if (input[cursor] == '\'') {
      *after = cursor + 1;
      return true;
    }
  }
  return false;
}

typedef struct {
  const char *source;
  size_t matched;
} shell_source_ansi_source_match_t;

/* The shared escape decoder emits no more bytes than its raw escape consumes;
 * source therefore supplies every byte this comparison visits. */
static inline SHELL_NONNULL(2) bool shell_source_ansi_match_source_byte(
    unsigned char byte, void *context) {
  shell_source_ansi_source_match_t *match =
      (shell_source_ansi_source_match_t *)context;
  if (byte != (unsigned char)match->source[match->matched])
    return false;
  match->matched++;
  return true;
}

/* An executable child is parsed independently from its retained raw body.
 * Its complete span must fit the active ANSI-C value, and escape decoding
 * must leave that body byte-identical. Otherwise it requires decoded source.
 * First-level child spans are disjoint: each body is walked once here, not
 * once per nested command. Unknown escapes that preserve both bytes remain
 * representable. input[start..after) is the prechecked complete raw body. */
static inline SHELL_NONNULL(1) bool shell_source_ansi_child_needs_translation(
    const char *input, size_t start, size_t after) {
  for (size_t position = start; position < after;) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return true; /* Byte identity is not established. */
    if (input[position++] != '\\')
      continue;
    size_t escape_start = position - 1;
    shell_source_ansi_source_match_t match = {input + escape_start, 0};
    if (!shell_source_decode_ansi_escape(input, after, &position,
                                         shell_source_ansi_match_source_byte,
                                         &match, NULL) ||
        match.matched != position - escape_start)
      return true;
  }
  return false;
}

typedef enum {
  /* Unclassified delimiter grammar/normalization, not a Bash error proof. */
  SHELL_HEREDOC_WORD_INVALID,
  SHELL_HEREDOC_WORD_COMPLETE,
  SHELL_HEREDOC_WORD_INCOMPLETE,
  /* A received operator/comment/separator commits an absent word. */
  SHELL_HEREDOC_WORD_MISSING,
} shell_source_heredoc_word_status_t;

/* Delimiter-only fragments are balanced and normalized lexically, never
 * evaluated as expansions. position points to a recognized opener. A shared
 * resource failure never qualifies a COMPLETE result; inspect the operation's
 * resource status to distinguish a stopped scan from incomplete syntax. */
shell_source_heredoc_word_status_t
shell_source_heredoc_fragment(const char *input, size_t length,
                              size_t *position) SHELL_NONNULL(1, 3);

static inline SHELL_NONNULL(4) bool shell_source_skip_extglob(const char *input,
                                                              size_t length,
                                                              size_t position,
                                                              size_t *after);

typedef struct {
  size_t position, extglob_end;
  bool quoted;
} shell_source_heredoc_lex_t;

bool shell_source_skip_literal_extglob(const char *input, size_t length,
                                       size_t position, size_t *after)
    SHELL_NONNULL(1, 4);

/* A balanced dollar, process or backtick fragment does not quote the body.
 * Neither do quotes and escapes inside an extglob: remember its boundary
 * while still yielding ANSI-C fragments for lexical translation within it. */
static inline SHELL_NONNULL(1, 3) size_t
    shell_source_next_heredoc_ansi_impl(const char *word, size_t length,
                                        shell_source_heredoc_lex_t *lex,
                                        bool flat) {
  size_t *position = &lex->position;
  char quote = '\0';
  while (*position < length) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted()) {
      *position = length;
      return length;
    }
    size_t cursor = *position;
    char c = word[cursor];
    if (flat && !quote && cursor >= lex->extglob_end && c &&
        strchr("@?+!*", c)) {
      size_t after;
      if (shell_source_skip_literal_extglob(word, length, cursor, &after))
        lex->extglob_end = after;
    }
    if (quote != '\'' &&
        shell_source_skip_pid_parameter(word, length, cursor, position))
      continue;
    if (!flat && quote != '\'' && (!quote || c == '$') &&
        shell_source_heredoc_fragment_open(word, length, cursor)) {
      /* A failed fragment may leave the cursor at its opener (in particular
       * when the first traversal frame could not be allocated). Retrying it
       * here can loop forever under sustained allocation failure. */
      if (shell_source_heredoc_fragment(word, length, position) !=
          SHELL_HEREDOC_WORD_COMPLETE) {
        *position = length;
        return length;
      }
      continue;
    }
    if (quote != '\'' && c == '`') {
      size_t after = length;
      (void)shell_source_skip_complete_backtick(word, length, cursor, &after);
      *position = after;
      continue;
    }
    if (!flat && !quote && cursor >= lex->extglob_end) {
      size_t after;
      if (shell_source_skip_extglob(word, length, cursor, &after))
        lex->extglob_end = after;
    }
    bool outer = cursor >= lex->extglob_end;
    if (!quote && c == '$' &&
        shell_source_logical_next_is(word, length, cursor, '\'', NULL)) {
      lex->quoted |= outer;
      return cursor;
    }
    if (!quote && (c == '\'' || c == '"')) {
      lex->quoted |= outer;
      quote = c;
    } else if (quote && c == quote) {
      quote = '\0';
    } else if (c == '\\' && quote != '\'') {
      size_t continued =
          shell_source_skip_escaped_line_endings(word, length, cursor);
      if (continued != cursor) {
        *position = continued;
        continue;
      }
      /* Graph validation also visits externally supplied delimiter spans,
       * which need not have a byte following a terminal backslash. */
      if (cursor + 1 == length) {
        lex->quoted |= outer;
        *position = length;
        return length;
      }
      if (!quote || word[cursor + 1] == '$' || word[cursor + 1] == '`' ||
          word[cursor + 1] == '"' || word[cursor + 1] == '\\') {
        lex->quoted |= outer;
        (*position)++;
      }
    }
    (*position)++;
  }
  return length;
}

static inline SHELL_NONNULL(1, 3) size_t
    shell_source_next_heredoc_ansi(const char *word, size_t length,
                                   shell_source_heredoc_lex_t *lex) {
  return shell_source_next_heredoc_ansi_impl(word, length, lex, false);
}

/* Flat delimiters exclude grouped command, parameter, arithmetic and process
 * fragments. Use literal extglob framing without entering that machinery. */
static inline SHELL_NONNULL(1, 3) size_t
    shell_source_next_flat_heredoc_ansi(const char *word, size_t length,
                                        shell_source_heredoc_lex_t *lex) {
  return shell_source_next_heredoc_ansi_impl(word, length, lex, true);
}

/* Continue on a copy: an ANSI-C fragment inside an extglob does not settle
 * the whole-word quote flag needed before the emitter's first byte. */
static inline SHELL_NONNULL(1) bool shell_source_flat_heredoc_quoted(
    const char *word, size_t length, shell_source_heredoc_lex_t lex) {
  while (!lex.quoted && lex.position < length) {
    size_t after;
    if (!shell_source_skip_complete_ansi_c_quote(word, length, lex.position,
                                                 &after))
      break;
    lex.position = after;
    (void)shell_source_next_flat_heredoc_ansi(word, length, &lex);
  }
  return lex.quoted;
}

/* The word is lexically complete (it may have unsupported semantics).
 * NULL/zero represents no word. Heredoc delimiters do quote removal but do not
 * expand parameter-like text. Inspect only active ANSI-C quotes, not literal
 * dollars in other quotes or raw backtick fragments. */
static inline bool
shell_source_heredoc_word_has_unsupported_ansi_c(const char *word,
                                                 size_t length) {
  if (!word)
    return false;
  shell_source_heredoc_lex_t lex = {0};
  while (shell_source_next_heredoc_ansi(word, length, &lex) < length) {
    bool has_nul = false;
    bool locale_dependent = false;
    if (!shell_source_ansi_c_quote_facts(word, length, &lex.position, &has_nul,
                                         &locale_dependent))
      return false;
    if (locale_dependent)
      return true;
  }
  return false;
}

/* Encoded expansion metabytes can change the framing of a re-expanded
 * parameter word. Executable children must separately retain byte-identical
 * bodies: their graph nodes borrow raw, contiguous source. Harmless data
 * escapes outside those bodies do not invalidate a raw substitution. */
static inline bool shell_source_ansi_expansion_metabyte(unsigned value) {
  return value == '$' || value == '\\' || value == '`' || value == '<' ||
         value == '>' || value == '(' || value == ')' || value == '{' ||
         value == '}' || value == '\'' || value == '"';
}

typedef struct {
  unsigned count;
  unsigned char byte;
} shell_source_ansi_syntax_byte_t;

static inline SHELL_NONNULL(2) bool shell_source_ansi_syntax_byte(
    unsigned char byte, void *context) {
  shell_source_ansi_syntax_byte_t *decoded =
      (shell_source_ansi_syntax_byte_t *)context;
  decoded->count++;
  decoded->byte = byte;
  return true;
}

/* text[start..after) is a prechecked complete ANSI-C fragment; value_end is
 * its effective source boundary from the shared decoder's facts. isolated means
 * it occupies the whole parameter operand. The raw-facts pass and escape pass
 * each move forward: a backslash run is consumed once, including its pairs.
 * Classify actual decoded bytes, including octal truncation modulo 256.
 * Child-body translation is checked on each executable span by the expansion
 * iterator, not inferred from the presence of a raw opener elsewhere here. */
static inline SHELL_NONNULL(1) bool shell_source_ansi_quote_has_encoded_syntax(
    const char *text, size_t start, size_t after, size_t value_end,
    bool isolated) {
  size_t quote = shell_source_logical_following(text, after, start);
  if (shell_source_work_exhausted())
    return false;
  size_t body_start = quote + 1;
  size_t raw_double_quotes = 0;
  for (size_t i = body_start; i < value_end; i++) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return false;
    if (text[i] == '"')
      raw_double_quotes++;
  }
  if (raw_double_quotes % 2 != 0)
    return true;
  for (size_t position = body_start; position < value_end;) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return false;
    if (text[position] != '\\') {
      position++;
      continue;
    }
    size_t escape_start = position;
    size_t slashes = position;
    while (slashes < value_end && text[slashes] == '\\') {
      SHELL_SOURCE_WORD_SCAN(1);
      if (shell_source_work_exhausted())
        return false;
      slashes++;
    }
    /* Bash pairs backticks while parsing the ANSI-C word. Two or more
     * backslashes before a raw backtick can make that pairing ambiguous
     * across the later parameter-word expansion. */
    if (slashes - position >= 2 && slashes < value_end && text[slashes] == '`')
      return true;
    bool before_raw_opener =
        slashes < value_end &&
        (text[slashes] == '`' ||
         ((text[slashes] == '$' || text[slashes] == '<' ||
           text[slashes] == '>') &&
          shell_source_logical_next_is(text, value_end, slashes, '(', NULL)));
    if (shell_source_work_exhausted())
      return false;
    size_t slash_count = slashes - position;
    if (slash_count >= 2 && !before_raw_opener)
      return true;
    position = slashes;
    if (slash_count % 2 == 0)
      continue;
    if (position == value_end) {
      shell_source_structural_fail();
      return false;
    }
    if (text[position] == '\'' || text[position] == '"')
      return true;
    shell_source_ansi_syntax_byte_t decoded = {0, 0};
    if (!shell_source_decode_ansi_escape(text, value_end, &position,
                                         shell_source_ansi_syntax_byte,
                                         &decoded, NULL))
      return false;
    bool literal_byte = decoded.byte == '$' || decoded.byte == '<' ||
                        decoded.byte == '>' || decoded.byte == '(' ||
                        decoded.byte == ')';
    /* Unknown escapes emit two literal bytes (backslash and character).
     * Numeric escapes and escaped punctuation emit one decoded byte. */
    if (decoded.count == 1 &&
        shell_source_ansi_expansion_metabyte(decoded.byte) &&
        !(isolated && escape_start == body_start && position == value_end &&
          literal_byte))
      return true;
  }
  return false;
}

typedef struct {
  const char *word;
  size_t word_length;
  bool strip_tabs;
} shell_source_pending_heredoc_t;
bool shell_source_literal_heredoc_quoted(
    const shell_source_pending_heredoc_t *pending) SHELL_NONNULL(1);

static inline bool shell_source_extglob_open(const char *input, size_t length,
                                             size_t position, size_t *open) {
  return position < length && input[position] != '\0' &&
         strchr("?*+@!", input[position]) &&
         shell_source_logical_next_is(input, length, position, '(', open);
}

static inline SHELL_NONNULL(1, 4) size_t
    shell_source_heredoc_word_start(const char *input, size_t length,
                                    size_t position, bool *strip_tabs) {
  size_t cursor =
      shell_source_skip_escaped_line_endings(input, length, position);
  *strip_tabs = cursor < length && input[cursor] == '-';
  if (*strip_tabs)
    ++cursor;
  return shell_source_skip_inline_continuations(input, length, cursor);
}

/* A descriptor-shaped delimiter immediately followed by a redirect is
 * a redirector token rather than the WORD required by heredoc grammar.
 * Reuse the ordinary named-FD recognition rule once the word is framed. */
static SHELL_NONNULL(1, 4) inline bool shell_source_parse_named_fd_redirect_at_word_start(
    const char *input, size_t start, size_t end, size_t *operator_position);

static SHELL_NONNULL(1) inline bool shell_source_array_fd_word(
    const char *input, size_t length, size_t start, size_t word_end);

/* Read the delimiter word after a `<<` or `<<-` operator. Grouped fragments
 * undergo lexical normalization, never runtime expansion. Retain the original
 * word, then prepare its normalized delimiter once
 * before comparing body lines. Unchanged flat unquoted spellings remain
 * zero-copy. */
static inline shell_source_heredoc_word_status_t
shell_source_probe_heredoc_delimiter_prefix(
    const char *input, size_t length, size_t *position,
    shell_source_pending_heredoc_t *pending, size_t *classified_end) {
  size_t cursor = shell_source_heredoc_word_start(input, length, *position,
                                                  &pending->strip_tabs);
  pending->word = input + cursor;
  pending->word_length = length - cursor;
  if (classified_end)
    *classified_end = cursor;
  if (cursor == length || shell_source_resource_error() != SHELL_OK)
    return SHELL_HEREDOC_WORD_INCOMPLETE;
  /* The delimiter is a shell word. A raw hash at its start therefore begins a
   * comment, including the `<<-#comment` spelling where the immediately
   * preceding byte is the heredoc operator's optional dash. Quoted and
   * backslash-escaped hashes remain ordinary delimiter bytes below. */
  if (input[cursor] == '#')
    return SHELL_HEREDOC_WORD_MISSING;

  size_t start = cursor;
  char quote = '\0';
  while (cursor < length) {
    /* Preserve the extent of known literal delimiter spelling before a
     * fragment fails. Do not advance it through the unclassified fragment. */
    if (classified_end)
      *classified_end = cursor;
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return SHELL_HEREDOC_WORD_INCOMPLETE;
    char c = input[cursor];
    if (quote == '"' && c == '`') {
      size_t after;
      if (!shell_source_skip_complete_backtick(input, length, cursor, &after))
        return SHELL_HEREDOC_WORD_INCOMPLETE;
      cursor = after;
      continue;
    }
    if (quote != '\'' &&
        shell_source_skip_pid_parameter(input, length, cursor, &cursor))
      continue;
    if (quote != '\'' && (!quote || c == '$') &&
        shell_source_heredoc_fragment_open(input, length, cursor)) {
      shell_source_heredoc_word_status_t status =
          shell_source_heredoc_fragment(input, length, &cursor);
      if (status != SHELL_HEREDOC_WORD_COMPLETE)
        return status;
      continue;
    }
    if (quote != '\0') {
      if (c == quote) {
        quote = '\0';
        cursor++;
        continue;
      }
      if (c == '\\' && quote == '"' && cursor + 1 < length &&
          (input[cursor + 1] == '$' || input[cursor + 1] == '`' ||
           input[cursor + 1] == '"' || input[cursor + 1] == '\\' ||
           input[cursor + 1] == '\n')) {
        size_t continued =
            shell_source_skip_escaped_line_endings(input, length, cursor);
        cursor = continued != cursor ? continued : cursor + 2;
      } else {
        cursor++;
      }
      continue;
    }
    if (c == '\\') {
      if (cursor + 1 >= length)
        return SHELL_HEREDOC_WORD_INCOMPLETE;
      size_t continued =
          shell_source_skip_escaped_line_endings(input, length, cursor);
      cursor = continued != cursor ? continued : cursor + 2;
      continue;
    }
    if (c == '$' &&
        shell_source_logical_next_is(input, length, cursor, '"', NULL))
      return SHELL_HEREDOC_WORD_INVALID; /* Locale-dependent delimiter. */
    if (c == '$' &&
        shell_source_logical_next_is(input, length, cursor, '\'', NULL)) {
      size_t after = 0;
      bool has_nul, locale_dependent;
      after = cursor;
      if (!shell_source_ansi_c_quote_facts(input, length, &after, &has_nul,
                                           &locale_dependent))
        return SHELL_HEREDOC_WORD_INCOMPLETE;
      if (locale_dependent)
        return SHELL_HEREDOC_WORD_INVALID;
      cursor = after;
      continue;
    }
    if (c == '`') {
      /* Backticks are retained literal delimiter spelling, but still group
       * lexical spaces and operators. Do not parse the enclosed text as a
       * command or let its punctuation split the declaration. */
      size_t after;
      if (!shell_source_skip_complete_backtick(input, length, cursor, &after))
        return SHELL_HEREDOC_WORD_INCOMPLETE;
      cursor = after;
      continue;
    }
    if (c == '\'' || c == '"') {
      quote = c;
      cursor++;
      continue;
    }
    /* An extglob pattern is part of the delimiter word, whose value is its
     * spelling: quote removal applies, pathname expansion does not. */
    if (shell_source_extglob_open(input, length, cursor, NULL)) {
      size_t extglob_after;
      if (!shell_source_skip_literal_extglob(input, length, cursor,
                                             &extglob_after))
        return SHELL_HEREDOC_WORD_INCOMPLETE;
      cursor = extglob_after;
      continue;
    }
    if (shell_source_pending_process_opener(input, length, cursor))
      return SHELL_HEREDOC_WORD_INCOMPLETE; /* '(' can still form a word. */
    if (shell_source_space((unsigned char)c) || c == ';' || c == '&' ||
        c == '|' || c == '<' || c == '>' || c == '(' || c == ')')
      break;
    cursor++;
  }
  /* A shell word is required, but quote removal may legitimately produce an
   * empty delimiter: `<<''` and `<<""` terminate on a blank physical line. */
  if (quote != '\0' || shell_source_resource_error() != SHELL_OK)
    return SHELL_HEREDOC_WORD_INCOMPLETE;
  if (cursor == start)
    return SHELL_HEREDOC_WORD_MISSING;
  /* The word scanner stopped at a real redirect (a process substitution
   * would have been consumed above). Bash emits NUMBER or REDIR_WORD here,
   * neither of which can satisfy the heredoc's delimiter operand. Preserve
   * quoted, escaped, overflowing and whitespace-separated word spellings. */
  if (cursor < length && (input[cursor] == '<' || input[cursor] == '>')) {
    size_t after;
    uint32_t descriptor;
    bool redirector = (shell_source_parse_io_number(input, start, cursor,
                                                    &after, &descriptor) ==
                           SHELL_SOURCE_IO_NUMBER_VALID &&
                       after == cursor);
    if (shell_source_resource_error() != SHELL_OK)
      return SHELL_HEREDOC_WORD_INCOMPLETE;
    if (!redirector)
      redirector = shell_source_parse_named_fd_redirect_at_word_start(
                       input, start, length, &after) &&
                   after == cursor;
    if (shell_source_resource_error() != SHELL_OK)
      return SHELL_HEREDOC_WORD_INCOMPLETE;
    if (redirector)
      return SHELL_HEREDOC_WORD_MISSING;
  }
  bool array_fd = shell_source_array_fd_word(input, length, start, cursor);
  if (shell_source_resource_error() != SHELL_OK)
    return SHELL_HEREDOC_WORD_INCOMPLETE;
  if (array_fd)
    return SHELL_HEREDOC_WORD_MISSING;
  if (shell_source_resource_error() != SHELL_OK)
    return SHELL_HEREDOC_WORD_INCOMPLETE;
  pending->word = input + start;
  pending->word_length = cursor - start;
  *position = cursor;
  return SHELL_HEREDOC_WORD_COMPLETE;
}

static inline shell_source_heredoc_word_status_t
shell_source_probe_heredoc_delimiter(const char *input, size_t length,
                                     size_t *position,
                                     shell_source_pending_heredoc_t *pending) {
  return shell_source_probe_heredoc_delimiter_prefix(input, length, position,
                                                     pending, NULL);
}

static inline bool
shell_source_parse_heredoc_delimiter(const char *input, size_t length,
                                     size_t *position,
                                     shell_source_pending_heredoc_t *pending) {
  return shell_source_probe_heredoc_delimiter(
             input, length, position, pending) == SHELL_HEREDOC_WORD_COMPLETE;
}

typedef struct {
  unsigned char *bytes; /* NULL measures the decoded representation. */
  size_t length, capacity;
} shell_source_heredoc_decode_t;

static inline SHELL_NONNULL(2) void shell_source_heredoc_decode_byte(
    unsigned char byte, shell_source_heredoc_decode_t *decoded) {
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shellsplit_test_metadata_charge(SHELLSPLIT_TEST_WORK_HEREDOC_PREPARATION);
#endif
  if (decoded->bytes && decoded->length < decoded->capacity)
    decoded->bytes[decoded->length] = byte;
  decoded->length++;
}

typedef struct {
  shell_source_heredoc_decode_t *decoded;
  bool quoted, escape;
  char quote;
} shell_source_heredoc_remove_t;

/* Consume the virtual lexical spelling, not the raw source. Quotes in a
 * literal backtick may affect this pass but never its lexical quoted flag. */
static inline SHELL_NONNULL(2) void shell_source_heredoc_remove_byte(
    unsigned char byte, shell_source_heredoc_remove_t *remove) {
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shellsplit_test_metadata_charge(SHELLSPLIT_TEST_WORK_HEREDOC_PREPARATION);
#endif
  if (!remove->quoted) {
    shell_source_heredoc_decode_byte(byte, remove->decoded);
    return;
  }
  if (remove->escape) {
    remove->escape = false;
    if (remove->quote == '"' && byte != '$' && byte != '`' && byte != '"' &&
        byte != '\\' && byte != '\n')
      shell_source_heredoc_decode_byte('\\', remove->decoded);
  } else if (remove->quote == '\'') {
    if (byte == '\'') {
      remove->quote = '\0';
      return;
    }
  } else if (byte == '\\') {
    remove->escape = true;
    return;
  } else if (byte == '"') {
    remove->quote = remove->quote ? '\0' : '"';
    return;
  } else if (byte == '\'' && !remove->quote) {
    remove->quote = '\'';
    return;
  }
  shell_source_heredoc_decode_byte(byte, remove->decoded);
}

typedef struct {
  shell_source_heredoc_remove_t *remove;
  unsigned char first;
  bool have_first, started, terminated;
} shell_source_heredoc_ansi_t;

static inline SHELL_NONNULL(2) void shell_source_heredoc_protect_byte(
    unsigned char byte, shell_source_heredoc_remove_t *remove) {
  shell_source_heredoc_remove_byte(byte, remove);
  if (byte == '\'') {
    shell_source_heredoc_remove_byte('\\', remove);
    shell_source_heredoc_remove_byte('\'', remove);
    shell_source_heredoc_remove_byte('\'', remove);
  }
}

/* Bash lexically replaces $'...' with sh_single_quote(decoded). Delay the
 * first byte to implement its singleton-apostrophe spelling (\\') without
 * another scan or an intermediate allocation. NUL ends only this segment. */
static inline SHELL_NONNULL(2) bool shell_source_heredoc_ansi_byte(
    unsigned char byte, void *context) {
  shell_source_heredoc_ansi_t *ansi = (shell_source_heredoc_ansi_t *)context;
  if (ansi->terminated)
    return true;
  if (!byte) {
    ansi->terminated = true;
    return true;
  }
  if (!ansi->have_first) {
    ansi->first = byte;
    ansi->have_first = true;
    return true;
  }
  if (!ansi->started) {
    shell_source_heredoc_remove_byte('\'', ansi->remove);
    shell_source_heredoc_protect_byte(ansi->first, ansi->remove);
    ansi->started = true;
  }
  shell_source_heredoc_protect_byte(byte, ansi->remove);
  return true;
}

/* Measure/fill the same forward stream: lexical continuation removal and
 * protected ANSI-C translation first, then whole-word quote removal. Actual
 * lexical quotes control body expansion independently of the second phase.
 * Return whether the spelling contains an active ANSI-C fragment. */
static inline SHELL_NONNULL(1, 2, 3) bool shell_source_decode_heredoc(
    const shell_source_pending_heredoc_t *pending,
    shell_source_heredoc_decode_t *decoded, bool *quoted) {
  char lexical_quote = '\0';
  shell_source_heredoc_lex_t lex = {0};
  size_t ansi = shell_source_next_flat_heredoc_ansi(pending->word,
                                                    pending->word_length, &lex);
  bool has_ansi = ansi < pending->word_length;
  *quoted = shell_source_flat_heredoc_quoted(pending->word,
                                             pending->word_length, lex);
  shell_source_heredoc_remove_t remove = {decoded, *quoted, false, '\0'};
  size_t backtick_end = 0;
  for (size_t word = 0; word < pending->word_length;) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      break;
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    shellsplit_test_metadata_charge(SHELLSPLIT_TEST_WORK_HEREDOC_PREPARATION);
#endif
    char c = pending->word[word++];
    if (word - 1 == ansi) {
      size_t position = word - 1;
      shell_source_heredoc_ansi_t fragment = {&remove, 0, false, false, false};
      /* The declaration probe admitted this complete fragment; our visitor
       * cannot fail. Do not revalidate syntax in either measure or fill. */
      if (!shell_source_decode_ansi_c_quote(
              pending->word, pending->word_length, &position,
              shell_source_heredoc_ansi_byte, &fragment))
        break;
      if (!fragment.started) {
        if (fragment.have_first && fragment.first == '\'') {
          shell_source_heredoc_remove_byte('\\', &remove);
          shell_source_heredoc_remove_byte('\'', &remove);
        } else {
          shell_source_heredoc_remove_byte('\'', &remove);
          if (fragment.have_first)
            shell_source_heredoc_remove_byte(fragment.first, &remove);
          shell_source_heredoc_remove_byte('\'', &remove);
        }
      } else {
        shell_source_heredoc_remove_byte('\'', &remove);
      }
      word = position;
      lex.position = position;
      ansi = shell_source_next_flat_heredoc_ansi(pending->word,
                                                 pending->word_length, &lex);
      continue;
    }
    if (word > backtick_end && lexical_quote != '\'' && c == '`' &&
        !shell_source_skip_complete_backtick(
            pending->word, pending->word_length, word - 1, &backtick_end))
      break;
    bool in_backtick = word <= backtick_end;
    if (c == '\\' && lexical_quote != '\'') {
      size_t continued = shell_source_skip_escaped_line_endings(
          pending->word, pending->word_length, word - 1);
      if (continued != word - 1) {
        word = continued;
        continue;
      }
      shell_source_heredoc_remove_byte((unsigned char)c, &remove);
      /* A complete word has a following byte for every lexical escape. */
      if (in_backtick || !lexical_quote || pending->word[word] == '$' ||
          pending->word[word] == '`' || pending->word[word] == '"' ||
          pending->word[word] == '\\')
        shell_source_heredoc_remove_byte((unsigned char)pending->word[word++],
                                         &remove);
      continue;
    }
    if (!in_backtick) {
      if (c == lexical_quote)
        lexical_quote = '\0';
      else if (!lexical_quote && (c == '\'' || c == '"'))
        lexical_quote = c;
    }
    shell_source_heredoc_remove_byte((unsigned char)c, &remove);
  }
  return has_ansi;
}

typedef struct {
  const unsigned char *bytes;
  size_t length;
  bool quoted;
} shell_source_heredoc_delimiter_t;

/* Construct normalized spelling from a complete admitted delimiter word.
 * Pieces and bytes use the current operation's borrowed arena and expire
 * when its caller releases the delimiter-preparation scratch mark. */
bool shell_source_prepare_literal_heredoc(
    const shell_source_pending_heredoc_t *pending,
    shell_source_heredoc_delimiter_t *delimiter) SHELL_NONNULL(1, 2);

/* A dollar fragment needs lexical grouping and Bash command printing. */
static inline SHELL_NONNULL(1, 2) bool shell_source_heredoc_needs_printer(
    const shell_source_pending_heredoc_t *pending, bool *grouped) {
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  bool needs_printer = false;
  for (size_t i = 0; i < pending->word_length; i++) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return false;
    if (shell_source_heredoc_fragment_open(pending->word, pending->word_length,
                                           i)) {
      needs_printer = true;
      break;
    }
  }
  /* Recognizing a logical opener can itself consume the last work units. */
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  *grouped = needs_printer;
  return true;
}

/* The admitted delimiter needs no command-fragment printing. As with the
 * literal printer, a failed pass borrows no scratch and publishes no output. */
static inline SHELL_NONNULL(1, 2) bool shell_source_prepare_flat_heredoc(
    const shell_source_pending_heredoc_t *pending,
    shell_source_heredoc_delimiter_t *delimiter) {
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  shell_source_heredoc_decode_t measure = {0};
  bool quoted;
  bool has_ansi = shell_source_decode_heredoc(pending, &measure, &quoted);
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  /* With no quote removal or ANSI-C translation, the flat spelling can
   * only lose continuations. Equal length then proves byte identity. */
  if (!quoted && !has_ansi && measure.length == pending->word_length) {
    *delimiter = (shell_source_heredoc_delimiter_t){
        (const unsigned char *)pending->word, measure.length, false};
    return true;
  }
  size_t mark = shell_source_scratch_mark();
  unsigned char *bytes = shell_source_scratch_take(measure.length);
  if (!bytes)
    return false;
  shell_source_heredoc_decode_t fill = {.bytes = bytes,
                                        .capacity = measure.length};
  bool fill_quoted;
  /* A resource-limited second lexical pass need not match the measure pass.
   * Keep the emitter bounded and never expose an incompletely initialized
   * span. */
  (void)shell_source_decode_heredoc(pending, &fill, &fill_quoted);
  if (shell_source_resource_error() != SHELL_OK ||
      fill.length != measure.length || fill_quoted != quoted) {
    shell_source_scratch_release(mark);
    return false;
  }
  *delimiter =
      (shell_source_heredoc_delimiter_t){bytes, measure.length, quoted};
  return true;
}

/* pending borrows a complete immutable delimiter word admitted by the
 * declaration probe, not an unfinished raw spelling. The operation's scratch
 * remains live through all comparisons using the returned delimiter. */
static inline SHELL_NONNULL(1, 2) bool shell_source_prepare_heredoc(
    const shell_source_pending_heredoc_t *pending,
    shell_source_heredoc_delimiter_t *delimiter) {
  bool grouped;
  return shell_source_heredoc_needs_printer(pending, &grouped) &&
         (grouped ? shell_source_prepare_literal_heredoc(pending, delimiter)
                  : shell_source_prepare_flat_heredoc(pending, delimiter));
}

/* Match one logical body line against an already prepared delimiter.
 * A final unpaired backslash in an unquoted line may acquire LF on append;
 * it cannot yet be committed as a mismatching content byte. */
static inline SHELL_NONNULL(1, 4, 5, 6) bool shell_source_match_prepared_heredoc(
    const char *input, size_t length, size_t line,
    const shell_source_heredoc_delimiter_t *delimiter, size_t *after,
    bool *prefix, bool strip_tabs) {
  *prefix = false;
  if (shell_source_resource_error() != SHELL_OK) {
    *after = length;
    return false;
  }
  /* Bash checks the logical line before stripping tabs as well. If the
   * delimiter starts with a tab, stripping can never produce a match, so
   * only the original leading tabs can terminate the document. */
  strip_tabs =
      strip_tabs && !(delimiter->length && delimiter->bytes[0] == '\t');
  size_t position = line, matched = 0;
  bool mismatch = false, escaped = false, line_start = true;
  while (position < length) {
    SHELL_SOURCE_LINE_SCAN(1);
    if (shell_source_work_exhausted()) {
      /* Do not claim a match or a partial delimiter from a stopped line.
       * The end sentinel also terminates callers' forward line walks. */
      *after = length;
      return false;
    }
    unsigned char byte = (unsigned char)input[position];
    if (byte == '\n')
      break;
    if (!delimiter->quoted && !escaped && byte == '\\') {
      if (position + 1 == length) {
        *after = length;
        *prefix = !mismatch;
        return false;
      }
      if (input[position + 1] == '\n') {
        SHELL_SOURCE_LINE_SCAN(1);
        position += 2;
        continue;
      }
    }
    if (strip_tabs && line_start && byte == '\t') {
      position++;
      continue;
    }
    line_start = false;
    escaped = !delimiter->quoted && !escaped && byte == '\\';
    if (matched == delimiter->length || byte != delimiter->bytes[matched])
      mismatch = true;
    else if (!mismatch)
      matched++;
    position++;
  }
  if (shell_source_work_exhausted()) {
    *after = length;
    return false;
  }
  *after = position < length ? position + 1 : position;
  *prefix = !mismatch && matched < delimiter->length && position == length;
  return !mismatch && matched == delimiter->length;
}

/* Single-line projection used by isolated framing tests. Streaming consumers
 * prepare once for the whole document, not once for each candidate line. */
static inline SHELL_NONNULL(1, 4, 5, 6) bool shell_source_match_heredoc_line(
    const char *input, size_t length, size_t line,
    const shell_source_pending_heredoc_t *pending, size_t *after,
    bool *prefix) {
  size_t mark = shell_source_scratch_mark();
  shell_source_heredoc_delimiter_t delimiter;
  *after = length;
  *prefix = false;
  bool result =
      shell_source_prepare_heredoc(pending, &delimiter) &&
      shell_source_match_prepared_heredoc(input, length, line, &delimiter,
                                          after, prefix, pending->strip_tabs);
  shell_source_scratch_release(mark);
  return result;
}
typedef struct {
  size_t body_start, body_end, confirmed_end;
  size_t delimiter_start, delimiter_end, after;
  bool complete, delimiter_prefix;
} shell_source_heredoc_frame_t;

/* Boolean projection for consumers which do not retain draft framing. */
static inline SHELL_NONNULL(1, 4) bool shell_source_line_is_heredoc_delimiter(
    const char *input, size_t length, size_t line,
    const shell_source_pending_heredoc_t *pending) {
  size_t after;
  bool prefix;
  return shell_source_match_heredoc_line(input, length, line, pending, &after,
                                         &prefix);
}

/* One shared framing walk, retaining raw source spans and the received versus
 * confirmed body prefix. No delimiter is synthesized for unfinished input. */
static inline SHELL_NONNULL(1, 4) shell_source_heredoc_frame_t
    shell_source_frame_heredoc(const char *input, size_t length,
                               size_t body_start,
                               const shell_source_pending_heredoc_t *pending) {
  shell_source_heredoc_frame_t frame = {.body_start = body_start,
                                        .body_end = length,
                                        .confirmed_end = length,
                                        .delimiter_start = length,
                                        .delimiter_end = length,
                                        .after = length};
  if (shell_source_resource_error() != SHELL_OK) {
    frame.confirmed_end = body_start;
    return frame;
  }
  size_t body_end, delimiter_length;
  if (shell_source_heredoc_index_get(input, length, body_start, pending->word,
                                     pending->word_length, pending->strip_tabs,
                                     &body_end, &delimiter_length)) {
    frame.body_end = frame.confirmed_end = frame.delimiter_start = body_end;
    frame.delimiter_end = frame.after = body_end + delimiter_length;
    frame.complete = true;
    return frame;
  }
  size_t mark = shell_source_scratch_mark();
  shell_source_heredoc_delimiter_t delimiter;
  if (!shell_source_prepare_heredoc(pending, &delimiter)) {
    /* The raw received suffix is retained, but without a prepared delimiter
     * none of it has been classified as body rather than closing spelling. */
    frame.confirmed_end = body_start;
    shell_source_scratch_release(mark);
    return frame;
  }
  for (size_t line = body_start; line < length;) {
    size_t after;
    bool prefix;
    if (shell_source_match_prepared_heredoc(input, length, line, &delimiter,
                                            &after, &prefix,
                                            pending->strip_tabs)) {
      frame.body_end = frame.confirmed_end = frame.delimiter_start = line;
      frame.delimiter_end = frame.after = after;
      frame.complete = true;
      shell_source_heredoc_index_put(input, length, body_start, pending->word,
                                     pending->word_length, pending->strip_tabs,
                                     line, after - line);
      break;
    }
    if (shell_source_work_exhausted()) {
      /* Only earlier, fully inspected lines have been confirmed as body. */
      frame.confirmed_end = line;
      break;
    }
    if (prefix) {
      frame.confirmed_end = line;
      frame.delimiter_prefix = true;
    }
    line = after;
  }
  shell_source_scratch_release(mark);
  return frame;
}

/* A quoted delimiter disables expansion of its document body. Derive the
 * lexical flag, not the mere presence of quote-looking text inside literal
 * backticks and extglob patterns. The required descriptor borrows a complete
 * immutable delimiter word[0..word_length). */
static SHELL_NONNULL(1) inline bool shell_source_heredoc_delimiter_is_quoted(
    const shell_source_pending_heredoc_t *pending) {
  return shell_source_literal_heredoc_quoted(pending);
}

static inline SHELL_NONNULL(4) bool shell_source_find_balanced_parentheses(
    const char *input, size_t length, size_t position, size_t *after);
static inline SHELL_NONNULL(4) bool shell_source_skip_arithmetic_expansion(
    const char *input, size_t length, size_t position, size_t *after);

/* Preserve the raw closing boundary when ANSI-C decoding would change the
 * parameter word's syntax. Semantic consumers reject UNSUPPORTED, while the
 * full tokenizer uses its complete span to retain lexical quote state. */
typedef enum {
  SHELL_SOURCE_PARAMETER_FRAME_INCOMPLETE = 0,
  SHELL_SOURCE_PARAMETER_FRAME_COMPLETE,
  SHELL_SOURCE_PARAMETER_FRAME_UNSUPPORTED,
} shell_source_parameter_frame_t;

static inline SHELL_NONNULL(4) shell_source_parameter_frame_t
    shell_source_frame_parameter_expansion(const char *input, size_t length,
                                           size_t position, size_t *after);

static inline SHELL_NONNULL(4) bool shell_source_skip_parameter_expansion(
    const char *input, size_t length, size_t position, size_t *after);

/* Delimiter walks need only the lexical extent. A complete unsupported
 * parameter is still opaque to the surrounding shell grammar. Callers that
 * admit expansion syntax must use the supported-only query or the expansion
 * event validator instead. */
static inline SHELL_NONNULL(4) bool shell_source_skip_framed_parameter(
    const char *input, size_t length, size_t position, size_t *after) {
  return shell_source_frame_parameter_expansion(input, length, position,
                                                after) !=
         SHELL_SOURCE_PARAMETER_FRAME_INCOMPLETE;
}

static inline SHELL_NONNULL(4) bool shell_source_skip_array_subscript(
    const char *input, size_t length, size_t position, size_t *after);
/* Deprecated $[...] arithmetic is outside semantic admission. Its brackets
 * still own whitespace and shell punctuation. This is only a lexical frame. */
static inline SHELL_NONNULL(1, 4) bool shell_source_skip_legacy_arithmetic(
    const char *input, size_t length, size_t position, size_t *after) {
  size_t open;
  return position < length && input[position] == '$' &&
         shell_source_logical_next_is(input, length, position, '[', &open) &&
         shell_source_skip_array_subscript(input, length, open, after);
}

static inline bool shell_source_skip_shell_word(const char *input,
                                                size_t length, size_t position,
                                                size_t *after);

/* A framed leading bracket is an explicit index only if its closing
 * bracket is followed by the assignment operator. */
static inline SHELL_NONNULL(1, 4) bool shell_source_array_element_assignment(
    const char *input, size_t length, size_t after, size_t *value) {
  after = shell_source_skip_escaped_line_endings(input, length, after);
  if (after < length && input[after] == '+')
    after = shell_source_logical_following(input, length, after);
  if (after >= length || input[after] != '=')
    return false;
  *value = after + 1;
  return true;
}

static inline SHELL_NONNULL(1) bool shell_source_compound_array_open(
    const char *input, size_t length, size_t position) {
  size_t before =
      shell_source_skip_escaped_line_endings_backward(input, length, position);
  return position < length && input[position] == '(' && before != 0 &&
         input[before - 1] == '=';
}

/* The delimiter walkers encounter the same contextual NAME[...] words as the
 * lexer. Recognize their first subscript before treating any interior byte as
 * list punctuation. A scalar assignment prefix also leaves the next word
 * eligible. This helper is called only at an established assignment position;
 * it does not grant that position to ordinary arguments or redirect operands.
 */
typedef enum {
  SHELL_SOURCE_PREFIX_WORD_NONE,
  SHELL_SOURCE_PREFIX_WORD_COMPLETE,
  SHELL_SOURCE_PREFIX_WORD_UNFINISHED,
} shell_source_prefix_word_status_t;

static inline size_t shell_source_prefix_identifier_end(const char *input,
                                                        size_t length,
                                                        size_t start) {
  if (start >= length ||
      !(shell_ascii_alpha((unsigned char)input[start]) || input[start] == '_'))
    return start;
  size_t position = start;
  do {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return start;
    position = shell_source_logical_following(input, length, position);
  } while (position < length &&
           (shell_ascii_alnum((unsigned char)input[position]) ||
            input[position] == '_'));
  return shell_source_work_exhausted() ? start : position;
}

static inline SHELL_NONNULL(1, 4, 5) shell_source_prefix_word_status_t
    shell_source_frame_prefix_word(const char *input, size_t length,
                                   size_t start, size_t *after,
                                   bool *assignment);

typedef enum {
  SHELL_SOURCE_DECL_LINE_END = 0,
  SHELL_SOURCE_DECL_FOUND,
  SHELL_SOURCE_DECL_MALFORMED,
} shell_source_declaration_status_t;

typedef enum {
  SHELL_ARITHMETIC_FRAME_NONE,
  SHELL_ARITHMETIC_FRAME_COMPLETE,
  SHELL_ARITHMETIC_FRAME_INCOMPLETE,
} shell_arithmetic_frame_t;

static inline SHELL_NONNULL(1, 4, 5, 6) shell_arithmetic_frame_t
    shell_source_arithmetic_command(const char *input, size_t length,
                                    size_t start, size_t *content,
                                    size_t *content_end, size_t *after);

static inline SHELL_NONNULL(1) size_t
    shell_source_redirect_close_end(const char *input, size_t position,
                                    size_t end);

/* A borrowed lexical redirect header. Offsets refer to the unchanged source;
 * operator_end excludes the operand and any trailing trivia. An unprefixed
 * operator has neither named nor numeric provenance. No descriptor routing or
 * expansion is attempted here. All consumers use the same longest-match
 * operator and prefix decision, including escaped physical continuations. */
typedef struct shell_lex_redirect {
  size_t operator_start, operator_end, name_end;
  uint32_t descriptor;
  shell_token_type_t type;
  bool numeric, named, duplicate;
} shell_lex_redirect_t;

static SHELL_NONNULL(1, 4) inline bool shell_source_redirect_at(
    const char *input, size_t start, size_t end, shell_lex_redirect_t *out);

/* Skip a complete non-document redirect at a leading command-word
 * position. Its operand has ordinary word framing, not contextual subscript
 * framing. A raw descriptor-close operand reopens a word boundary. */
static inline SHELL_NONNULL(1, 5, 6) bool shell_source_prefix_redirect(
    const char *input, size_t length, size_t start, bool later_redirect,
    size_t *after, bool *word_boundary);
static inline SHELL_NONNULL(1, 4, 5, 6) bool shell_source_prefix_document(
    const char *input, size_t length, size_t start,
    shell_source_pending_heredoc_t *pending, size_t *operator_position,
    size_t *after);

/* A raw '-' is a complete operand for <& or >& even when the next word is
 * adjacent (`>&-file`). Bash therefore returns to token-boundary state after
 * the marker, so an adjacent `#` starts a comment. This helper is for lexical
 * walkers that do not otherwise tokenize redirection operands. */
static inline SHELL_NONNULL(1, 4) bool shell_source_descriptor_close_after(
    const char *input, size_t length, size_t position, size_t *after) {
  if (position >= length || (input[position] != '<' && input[position] != '>'))
    return false;
  size_t ampersand = shell_source_logical_following(input, length, position);
  if (ampersand >= length || input[ampersand] != '&')
    return false;
  size_t operand = shell_source_logical_following(input, length, ampersand);
  size_t end = shell_source_redirect_close_end(input, operand, length);
  if (end == operand)
    return false;
  *after = end;
  return true;
}

/* A framed conditional is opaque to declaration discovery. Its complete
 * closing token, like an arithmetic command's closer, permits a following
 * list keyword without an intervening separator. */
SHELL_NONNULL(1, 4)
bool shell_source_conditional_frame_after(const char *input, size_t length,
                                          size_t start, size_t *after);

/* Keep declaration discovery's lexical roles across FIFO declarations and
 * across document bodies. A case pattern is word data, never a group opener. */
typedef enum {
  SHELL_DECL_CASE_NONE,
  SHELL_DECL_CASE_IN,
  SHELL_DECL_CASE_ARM,
} shell_source_declaration_case_phase_t;

typedef struct {
  bool word_boundary, prefix_open, command_start;
  bool prefix_assigned, compound_end;
  bool time_allowed, previous_pipe;
  shell_source_declaration_case_phase_t case_phase;
} shell_source_declaration_cursor_t;

static SHELL_NONNULL(1) inline void shell_source_declaration_newline(
    shell_source_declaration_cursor_t *state) {
  state->word_boundary = state->prefix_open = state->command_start = true;
  state->prefix_assigned = state->compound_end = false;
  state->time_allowed = !state->previous_pipe;
  state->previous_pipe = false;
}

static SHELL_NONNULL(1, 3, 4, 5, 6) inline shell_source_declaration_status_t
    shell_source_next_heredoc_declaration(
        const char *input, size_t length, size_t *cursor,
        shell_source_pending_heredoc_t *pending, size_t *operator_position,
        shell_source_declaration_cursor_t *state, bool pending_documents);

/* Visit one physical body for every FIFO declaration on a shared heredoc
 * line. `body_start` and `body_length` preserve source bytes exactly: a
 * <<- body still includes its leading tabs, because callers may need to apply
 * their own shell-semantic processing before rendering its logical content.
 * The delimiter line itself is excluded. A quoted delimiter makes that body
 * literal. Returning false from the visitor stops pending-body traversal;
 * callers that need to distinguish that from a missing terminator retain the
 * distinction in their visitor context. */
typedef bool (*shell_source_heredoc_body_visitor_t)(const char *input,
                                                    size_t body_start,
                                                    size_t body_length,
                                                    bool delimiter_quoted,
                                                    void *context);

/* Consume the bodies for a FIFO sequence of declarations after their shared
 * declaration line. A missing terminator is reported separately from the
 * sentinel end position so tolerant lexical callers can still treat the
 * remainder as document data, while strict parsers reject it. The caller
 * supplies immutable input[0..length), line <= length, a pending array of
 * pending_count valid declarations, and writable after storage. visitor is
 * optional; context is passed through unchanged and may be NULL. When
 * visit_confirmed_prefix is true, also visit the confirmed bytes of an
 * unfinished body, excluding a tentative delimiter prefix. */
static SHELL_NONNULL(1, 4, 9) inline bool shell_source_visit_pending_heredoc_bodies(
    const char *input, size_t length, size_t line,
    const shell_source_pending_heredoc_t *pending, size_t pending_count,
    shell_source_heredoc_body_visitor_t visitor, void *context,
    bool visit_confirmed_prefix, size_t *after) {
  for (size_t h = 0; h < pending_count; h++) {
    shell_source_heredoc_frame_t frame =
        shell_source_frame_heredoc(input, length, line, &pending[h]);
    if (shell_source_resource_error() != SHELL_OK) {
      *after = length;
      return false;
    }
    if (!frame.complete)
      *after = length;
    if (visitor &&
        (frame.complete ||
         (visit_confirmed_prefix && frame.confirmed_end > frame.body_start))) {
      bool quoted = shell_source_heredoc_delimiter_is_quoted(&pending[h]);
      /* Framing may have succeeded using a cached boundary, but quote-flag
       * inspection has its own resource requirements. Do not hand a visitor
       * incomplete metadata, even on the received-prefix path. */
      if (shell_source_resource_error() != SHELL_OK) {
        *after = length;
        return false;
      }
      size_t end = frame.complete ? frame.body_end : frame.confirmed_end;
      bool next = visitor(input, frame.body_start, end - frame.body_start,
                          quoted, context);
      if (shell_source_resource_error() != SHELL_OK) {
        *after = length;
        return false;
      }
      if (!next)
        return false;
    }
    if (!frame.complete) {
      *after = length;
      return false;
    }
    line = frame.after;
  }
  *after = line;
  return true;
}

static SHELL_NONNULL(1, 4, 6) inline bool shell_source_skip_pending_heredoc_bodies(
    const char *input, size_t length, size_t line,
    const shell_source_pending_heredoc_t *pending, size_t pending_count,
    size_t *after) {
  return shell_source_visit_pending_heredoc_bodies(
      input, length, line, pending, pending_count, NULL, NULL, false, after);
}

/* Skip every pending document declared on one physical line beginning at a
 * here-document operator. The declaration scanner keeps quoted and nested
 * substitutions opaque, then hands the FIFO body matching to the shared
 * routine above. It is deliberately a lexical helper: callers choose whether
 * an unterminated document is tolerated or rejected. The caller supplies an
 * immutable input span, position <= length, and required output storage.
 * The source need not begin with a valid heredoc; this function checks its
 * declarations and delimiters. prefix_open describes whether the lexer has
 * a pending command word with contextual subscript eligibility at this first
 * declaration. visitor/context follow the pending-body visitor contract. */
static SHELL_NONNULL(1, 8, 9) inline bool shell_source_visit_heredoc_sequence(
    const char *input, size_t length, size_t position, bool prefix_open,
    shell_source_heredoc_body_visitor_t visitor, void *context,
    bool visit_confirmed_prefix, size_t *after, bool *complete) {
  if (!shell_source_match_logical_punctuation(input, length, position, "<<",
                                              NULL) ||
      shell_source_match_logical_punctuation(input, length, position, "<<<",
                                             NULL))
    return false;

  shell_source_pending_heredoc_t pending[SHELL_SOURCE_MAX_PENDING_HEREDOCS];
  size_t pending_count = 0, operator_position = 0;
  shell_source_pending_heredoc_t declaration;
  shell_source_declaration_status_t status;
  shell_source_declaration_cursor_t state = {
      .word_boundary = true, .prefix_open = prefix_open, .time_allowed = true};
  while ((status = shell_source_next_heredoc_declaration(
              input, length, &position, &declaration, &operator_position,
              &state, pending_count != 0)) == SHELL_SOURCE_DECL_FOUND) {
    if (pending_count == SHELL_SOURCE_MAX_PENDING_HEREDOCS) {
      shell_source_scan_refuse();
      return false;
    }
    pending[pending_count++] = declaration;
  }
  if (status == SHELL_SOURCE_DECL_MALFORMED || pending_count == 0 ||
      shell_source_resource_error() != SHELL_OK)
    return false;
  size_t bodies = shell_source_next_line(input, length, position);
  *complete = shell_source_visit_pending_heredoc_bodies(
      input, length, bodies, pending, pending_count, visitor, context,
      visit_confirmed_prefix, after);
  /* A received, unterminated body is a valid diagnostic frame. Resource
   * refusal is not: the unexamined suffix supplies no such evidence. */
  return shell_source_resource_error() == SHELL_OK;
}

static SHELL_NONNULL(1, 4, 5) inline bool shell_source_skip_heredoc_sequence(
    const char *input, size_t length, size_t position, size_t *after,
    bool *complete) {
  return shell_source_visit_heredoc_sequence(
      input, length, position, false, NULL, NULL, false, after, complete);
}

/* A $(( prefix is ambiguous until the arithmetic frame is known. Bash
 * falls back to $( with a subshell body when arithmetic framing fails.
 * Do not turn a scanner resource refusal into another grammar attempt. */
static inline SHELL_NONNULL(1, 5) bool shell_source_dollar_parens_fallback(
    const char *input, size_t length, size_t position, size_t epoch,
    size_t *after) {
  size_t open, content, end, frame_after;
  /* Failure within an otherwise framed arithmetic expression does not
   * establish the subshell alternative. In particular, do not reinterpret
   * a rejected parameter operand as a shell command merely because a
   * different scanner can balance its braces. */
  return epoch == shell_source_scan_limit_epoch &&
         !shell_source_work_exhausted() && !shell_source_allocation_failed() &&
         shell_source_dollar_parentheses_open(input, length, position, &open) &&
         shell_source_arithmetic_command(input, length, open, &content, &end,
                                         &frame_after) ==
             SHELL_ARITHMETIC_FRAME_NONE &&
         epoch == shell_source_scan_limit_epoch &&
         shell_source_find_balanced_parentheses(input, length, open, after);
}

static inline SHELL_NONNULL(1, 4) bool shell_source_frame_dollar_parens(
    const char *input, size_t length, size_t position, size_t *after,
    bool *arithmetic) {
  size_t epoch = shell_source_scan_limit_epoch;
  if (shell_source_skip_arithmetic_expansion(input, length, position, after)) {
    if (arithmetic)
      *arithmetic = true;
    return true;
  }
  if (arithmetic)
    *arithmetic = false;
  return shell_source_dollar_parens_fallback(input, length, position, epoch,
                                             after);
}

static inline SHELL_NONNULL(1, 5) bool shell_source_recover_arithmetic_frame(
    const char *input, size_t length, size_t position, size_t epoch,
    size_t *after) {
  size_t open, content, end;
  return epoch == shell_source_scan_limit_epoch &&
         !shell_source_work_exhausted() && !shell_source_allocation_failed() &&
         shell_source_dollar_parentheses_open(input, length, position, &open) &&
         shell_source_arithmetic_command(input, length, open, &content, &end,
                                         after) ==
             SHELL_ARITHMETIC_FRAME_COMPLETE &&
         epoch == shell_source_scan_limit_epoch;
}

/* Delimiter consumers must retain an already framed arithmetic word even
 * when its stricter expansion probe fails. The expansion-event validator
 * checks that probe separately before admitting a complete child. Keep the
 * ordinary ambiguity decision and resource refusals unchanged. */
static inline SHELL_NONNULL(1, 4) bool shell_source_frame_lexical_dollar_parens(
    const char *input, size_t length, size_t position, size_t *after,
    bool *arithmetic) {
  size_t epoch = shell_source_scan_limit_epoch;
  if (shell_source_frame_dollar_parens(input, length, position, after,
                                       arithmetic))
    return true;
  return shell_source_recover_arithmetic_frame(input, length, position, epoch,
                                               after);
}

static inline SHELL_NONNULL(1, 4) bool shell_source_skip_framed_dollar_parens(
    const char *input, size_t length, size_t position, size_t *after) {
  return shell_source_frame_lexical_dollar_parens(input, length, position,
                                                  after, NULL);
}

typedef enum {
  SHELL_SCAN_INCOMPLETE,
  SHELL_SCAN_COMPLETE,
  SHELL_SCAN_UNSUPPORTED,
  SHELL_SCAN_NO_ARITHMETIC,
  SHELL_SCAN_ARITHMETIC_SUBSHELL,
  SHELL_SCAN_NO_PREFIX,
  SHELL_SCAN_ASSIGNMENT,
  SHELL_SCAN_ARITHMETIC,
  SHELL_SCAN_FRAMED_ARITHMETIC,
  SHELL_SCAN_DOUBLE_QUOTE,
  SHELL_SCAN_PARAMETER,
  SHELL_SCAN_PARENS,
  SHELL_SCAN_EXTGLOB,
  SHELL_SCAN_ARRAY,
  SHELL_SCAN_LEGACY_ARRAY,
  SHELL_SCAN_ARITHMETIC_COMMAND,
  SHELL_SCAN_WORD,
  SHELL_SCAN_WORD_ALLOW_PARENS,
  SHELL_SCAN_PATTERN_WORD,
  SHELL_SCAN_HEREDOC_WORD,
  SHELL_SCAN_PREFIX,
} shell_source_scan_step_t;

typedef struct shell_source_scan_frame shell_source_scan_frame_t;
struct shell_source_scan_frame {
  shell_source_scan_frame_t *parent;
  shell_source_stack_mark_t mark;
  size_t start, cursor, depth, arithmetic_nesting, child_epoch;
  size_t child_start, entry_epoch;
  union {
    size_t word_start;
    size_t scratch_mark;
  };
  void *state;
  shell_source_scan_step_t kind, pending, arithmetic_fallback;
  unsigned index_kind, failed_kind;
  bool unsupported, selector_indirect, prefix_assignment;
};

static inline SHELL_NONNULL(1, 5, 6) void shell_source_parentheses_index_kinds(
    const char *input, size_t length, size_t position, bool pattern,
    unsigned *found_kind, unsigned *failed_kind) {
  /* Bash probes adjacent parentheses in a process substitution as an
   * arithmetic-looking prefix. An unpaired case-pattern closer in that
   * probe prevents the fallback to a subshell list from framing correctly. */
  size_t before =
      shell_source_skip_escaped_line_endings_backward(input, length, position);
  bool adjacent_process_openers =
      !pattern && before &&
      (input[before - 1] == '<' || input[before - 1] == '>') &&
      shell_source_logical_next_is(input, length, position, '(', NULL);
  bool compound_array =
      !pattern && shell_source_compound_array_open(input, length, position);
  *found_kind = pattern                    ? SHELL_SOURCE_INDEX_EXTGLOB
                : compound_array           ? SHELL_SOURCE_INDEX_ARRAY_PARENS
                : adjacent_process_openers ? SHELL_SOURCE_INDEX_ADJACENT_PROCESS
                                           : SHELL_SOURCE_INDEX_PARENS;
  *failed_kind = pattern          ? SHELL_SOURCE_INDEX_UNCLOSED_EXTGLOB
                 : compound_array ? SHELL_SOURCE_INDEX_UNCLOSED_ARRAY_PARENS
                 : adjacent_process_openers
                     ? SHELL_SOURCE_INDEX_UNCLOSED_ADJACENT_PROCESS
                     : SHELL_SOURCE_INDEX_UNCLOSED_PARENS;
}

static inline SHELL_NONNULL(1) shell_source_scan_step_t
    shell_source_scan_suspend(shell_source_scan_frame_t *frame,
                              shell_source_scan_step_t child, size_t cursor,
                              size_t start) {
  frame->cursor = cursor;
  frame->child_start = start;
  return child;
}

/* A literal delimiter can contain command words with array subscripts.
 * Yield those lookaheads to this scheduler, which already owns the
 * surrounding command substitution. */
shell_source_scan_step_t shell_source_scan_heredoc_word(
    const char *input, size_t length, shell_source_scan_frame_t *frame,
    bool fresh, bool child_failed, size_t *after) SHELL_NONNULL(1, 3, 6);

static inline SHELL_NONNULL(1) bool shell_source_extglob_is_parameter_tail(
    const char *input, size_t position);

static inline SHELL_NONNULL(1, 3, 5) shell_source_scan_step_t
    shell_source_scan_word_frame(const char *input, size_t length,
                                 shell_source_scan_frame_t *frame,
                                 bool child_failed, size_t *after);

static inline SHELL_NONNULL(1, 3, 5) shell_source_scan_step_t
    shell_source_scan_prefix_frame(const char *input, size_t length,
                                   shell_source_scan_frame_t *frame, bool fresh,
                                   size_t *after);

static inline SHELL_NONNULL(1, 3, 6) shell_source_scan_step_t
    shell_source_scan_parentheses_frame(const char *input, size_t length,
                                        shell_source_scan_frame_t *frame,
                                        bool fresh, bool child_failed,
                                        size_t *after);

static inline SHELL_NONNULL(1, 3, 6) shell_source_scan_step_t
    shell_source_scan_arithmetic_command_frame(const char *input, size_t length,
                                               shell_source_scan_frame_t *frame,
                                               bool fresh, bool child_failed,
                                               size_t *after);

static inline SHELL_NONNULL(1, 3, 6) shell_source_scan_step_t
    shell_source_scan_array_frame(const char *input, size_t length,
                                  shell_source_scan_frame_t *frame, bool fresh,
                                  bool child_failed, size_t *after);

static inline SHELL_NONNULL(1, 3, 5) shell_source_scan_step_t
    shell_source_scan_parameter_frame(const char *input, size_t length,
                                      shell_source_scan_frame_t *frame,
                                      bool fresh, size_t *after);

static inline SHELL_NONNULL(1, 3, 4) shell_source_scan_step_t
    shell_source_scan_arithmetic_frame(const char *input, size_t length,
                                       shell_source_scan_frame_t *frame,
                                       size_t *after) {
  size_t position = frame->cursor, depth = frame->depth;
  for (; position < length; position++) {
    SHELL_SOURCE_DELIMITER_SCAN(input, position);
    if (shell_source_work_exhausted())
      return SHELL_SCAN_INCOMPLETE;
    char c = input[position];
    size_t array_open;
    if (c == '\\' && position + 1 < length) {
      size_t continued =
          shell_source_skip_escaped_line_endings(input, length, position);
      if (continued != position) {
        position = continued - 1;
        continue;
      }
      position++;
    } else if (c == '$' && shell_source_skip_pid_parameter(
                               input, length, position, &position)) {
      --position;
    } else if (c == '$' && shell_source_logical_next_is(input, length, position,
                                                        '\'', NULL)) {
      size_t quoted = 0;
      if (!shell_source_skip_complete_ansi_c_quote(input, length, position,
                                                   &quoted))
        return SHELL_SCAN_INCOMPLETE;
      position = quoted - 1;
    } else if (c == '"') {
      frame->cursor = position;
      frame->depth = depth;
      return SHELL_SCAN_DOUBLE_QUOTE;
    } else if (c == '\'' || c == '`') {
      size_t quoted = 0;
      if (!shell_source_skip_complete_literal_quote(input, length, position, c,
                                                    &quoted))
        return SHELL_SCAN_INCOMPLETE;
      position = quoted - 1;
    } else if (c == '$' && shell_source_logical_next_is(input, length, position,
                                                        '[', &array_open)) {
      frame->depth = depth;
      return shell_source_scan_suspend(frame, SHELL_SCAN_ARRAY, position,
                                       array_open);
    } else if (c == '$' && shell_source_dollar_arithmetic_open(
                               input, length, position, NULL)) {
      frame->cursor = position;
      frame->depth = depth;
      return SHELL_SCAN_ARITHMETIC;
    } else if (c == '$') {
      size_t nested_open = 0;
      if (!shell_source_dollar_parentheses_open(input, length, position,
                                                &nested_open))
        continue;
      frame->depth = depth;
      return shell_source_scan_suspend(frame, SHELL_SCAN_PARENS, position,
                                       nested_open);
    } else if (c == '(') {
      depth++;
    } else if (c == ')') {
      if (depth > 1) {
        depth--;
      } else {
        size_t close = shell_source_logical_following(input, length, position);
        if (close >= length || input[close] != ')')
          return SHELL_SCAN_INCOMPLETE;
        *after = close + 1;
        return SHELL_SCAN_COMPLETE;
      }
    }
  }
  return SHELL_SCAN_INCOMPLETE;
}

/* An expansion inside double quotes has its own quote scope. Consume it
 * before looking for the enclosing `"`; otherwise a quote in `${word}` or
 * `$(command)` can terminate the outer word and expose nested operators. */
static inline SHELL_NONNULL(1, 3, 4) shell_source_scan_step_t
    shell_source_scan_double_quote_frame(const char *input, size_t length,
                                         shell_source_scan_frame_t *frame,
                                         size_t *after) {
  for (size_t cursor = frame->cursor; cursor < length;) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return SHELL_SCAN_INCOMPLETE;
    char c = input[cursor];
    if (c == '\\' && cursor + 1 < length) {
      size_t continued =
          shell_source_skip_escaped_line_endings(input, length, cursor);
      cursor = continued != cursor ? continued : cursor + 2;
      continue;
    }
    if (c == '"') {
      *after = cursor + 1;
      return SHELL_SCAN_COMPLETE;
    }
    size_t nested_after = 0;
    if (shell_source_skip_pid_parameter(input, length, cursor, &nested_after)) {
      cursor = nested_after;
      continue;
    }
    if (c == '`') {
      if (!shell_source_skip_complete_backtick(input, length, cursor,
                                               &nested_after))
        return SHELL_SCAN_INCOMPLETE;
      cursor = nested_after;
      continue;
    }
    if (c == '$') {
      size_t next = shell_source_logical_following(input, length, cursor);
      if (next < length) {
        switch (input[next]) {
        case '{':
          frame->cursor = cursor;
          return SHELL_SCAN_PARAMETER;
        case '[':
          return shell_source_scan_suspend(frame, SHELL_SCAN_ARRAY, cursor,
                                           next);
        case '(':
          if (shell_source_logical_next_is(input, length, next, '(', NULL)) {
            frame->cursor = cursor;
            return SHELL_SCAN_FRAMED_ARITHMETIC;
          }
          return shell_source_scan_suspend(frame, SHELL_SCAN_PARENS, cursor,
                                           next);
        }
      }
    }
    cursor++;
  }
  return SHELL_SCAN_INCOMPLETE;
}

/* Raw brackets and arithmetic parentheses contribute their children's
 * heights. Word and assignment-prefix scans introduce no delimiter scope. */
static inline bool
shell_source_scan_counts_depth(shell_source_scan_step_t kind) {
  switch (kind) {
  case SHELL_SCAN_ARRAY:
  case SHELL_SCAN_LEGACY_ARRAY:
  case SHELL_SCAN_ARITHMETIC_COMMAND:
  case SHELL_SCAN_WORD:
  case SHELL_SCAN_PATTERN_WORD:
  case SHELL_SCAN_WORD_ALLOW_PARENS:
  case SHELL_SCAN_HEREDOC_WORD:
  case SHELL_SCAN_PREFIX:
    return false;
  default:
    return true;
  }
}

/* Suspend a scanner at its child opener, then resume at the child's boundary.
 * Root and child frames share the operation stack, keeping the scanner's
 * largest state off every native caller frame. */
static inline SHELL_NONNULL(4) shell_source_scan_step_t
    shell_source_scan_frames(const char *input, size_t length, size_t position,
                             size_t *after, shell_source_scan_step_t kind) {
  shell_source_scan_frame_t *frame = NULL;
  shell_source_stack_mark_t mark = shell_source_stack_mark();
  size_t boundary = 0;
  size_t arithmetic_nesting = kind == SHELL_SCAN_ARITHMETIC ? 1 : 0;
  for (;;) {
    size_t height, cached;
    bool fresh = false;
    bool arithmetic =
        kind == SHELL_SCAN_ARITHMETIC || kind == SHELL_SCAN_FRAMED_ARITHMETIC;
    unsigned index_kind = arithmetic ? SHELL_SOURCE_INDEX_ARITHMETIC
                          : kind == SHELL_SCAN_PARAMETER
                              ? SHELL_SOURCE_INDEX_PARAMETER
                              : SHELL_SOURCE_INDEX_DOUBLE_QUOTE;
    unsigned failed_kind = 0;
    bool parentheses = kind == SHELL_SCAN_PARENS || kind == SHELL_SCAN_EXTGLOB;
    if (parentheses && position < length)
      shell_source_parentheses_index_kinds(input, length, position,
                                           kind == SHELL_SCAN_EXTGLOB,
                                           &index_kind, &failed_kind);
    shell_source_scan_step_t result = SHELL_SCAN_INCOMPLETE;
    bool array = kind == SHELL_SCAN_ARRAY || kind == SHELL_SCAN_LEGACY_ARRAY;
    bool arithmetic_command = kind == SHELL_SCAN_ARITHMETIC_COMMAND;
    bool word = kind == SHELL_SCAN_WORD ||
                kind == SHELL_SCAN_WORD_ALLOW_PARENS ||
                kind == SHELL_SCAN_PATTERN_WORD;
    bool prefix = kind == SHELL_SCAN_PREFIX;
    bool counts_depth = shell_source_scan_counts_depth(kind);
    if (shell_source_work_exhausted()) {
      /* The parentheses cache key itself requires lexical lookahead. A
       * refused key probe cannot authorize a hit, even on a warm cache. */
    } else if (arithmetic_nesting > SHELL_SOURCE_MAX_ARITHMETIC_NESTING) {
      shell_source_scan_refuse();
    } else if (word && position == length) {
      boundary = position;
      result = SHELL_SCAN_COMPLETE;
    } else if (position < length) {
      if (failed_kind &&
          shell_source_index_get(input, length, position, failed_kind, &cached,
                                 &height) &&
          cached == length &&
          height <= SHELL_MAX_SUBCOMMANDS - shell_source_scan_depth) {
        shell_source_scan_child(height);
      } else if (counts_depth &&
                 shell_source_index_get(input, length, position, index_kind,
                                        &cached, &height) &&
                 cached <= length) {
        if (height > SHELL_MAX_SUBCOMMANDS - shell_source_scan_depth ||
            (arithmetic && height > SHELL_SOURCE_MAX_ARITHMETIC_NESTING -
                                        arithmetic_nesting + 1)) {
          shell_source_scan_refuse();
        } else {
          shell_source_scan_child(height);
          boundary = cached;
          result = SHELL_SCAN_COMPLETE;
        }
      } else if (!counts_depth || shell_source_scan_enter()) {
        size_t open = position;
        bool matched =
            word || prefix || kind == SHELL_SCAN_HEREDOC_WORD ||
            (arithmetic ? shell_source_dollar_arithmetic_open(input, length,
                                                              position, &open)
             : parentheses || arithmetic_command ? input[position] == '('
             : array                             ? input[position] == '['
             : kind == SHELL_SCAN_PARAMETER      ? input[position] == '$'
                                                 : input[position] == '"');
        if (matched) {
          shell_source_stack_mark_t child_mark = shell_source_stack_mark();
          shell_source_scan_frame_t *child = shell_source_stack_push(
              sizeof(*child), _Alignof(shell_source_scan_frame_t));
          if (!child) {
            if (counts_depth)
              (void)shell_source_scan_leave();
            while (frame) {
              if (frame->kind == SHELL_SCAN_ARRAY)
                shell_source_operation_end();
              else if (frame->kind == SHELL_SCAN_HEREDOC_WORD)
                shell_source_scratch_release(frame->scratch_mark);
              else if (shell_source_scan_counts_depth(frame->kind))
                (void)shell_source_scan_leave();
              frame = frame->parent;
            }
            shell_source_stack_rewind(mark);
            return SHELL_SCAN_INCOMPLETE;
          }
          *child = (shell_source_scan_frame_t){
              .parent = frame,
              .mark = child_mark,
              .start = position,
              .cursor = word || prefix || kind == SHELL_SCAN_PARAMETER
                            ? position
                            : open + 1,
              .depth = 1,
              .arithmetic_nesting = arithmetic_nesting,
              .kind = array ? SHELL_SCAN_ARRAY : kind,
              .entry_epoch = shell_source_scan_limit_epoch,
              .index_kind = index_kind,
              .failed_kind = failed_kind};
          if (array)
            shell_source_operation_begin(input, length);
          frame = child;
          fresh = true;
        } else if (counts_depth) {
          (void)shell_source_scan_leave();
        }
      }
    }

    /* A cached result or failed entry returns directly to the waiting
     * parent. Apply the same fallbacks as the caller that requested it. */
    while (frame) {
      if (!fresh && result == SHELL_SCAN_INCOMPLETE &&
          (frame->pending == SHELL_SCAN_ARITHMETIC ||
           frame->pending == SHELL_SCAN_FRAMED_ARITHMETIC) &&
          frame->child_epoch == shell_source_scan_limit_epoch &&
          !shell_source_work_exhausted() && !shell_source_allocation_failed() &&
          shell_source_dollar_parentheses_open(input, length, frame->cursor,
                                               &position)) {
        frame->arithmetic_fallback = frame->pending;
        frame->pending = kind = SHELL_SCAN_ARITHMETIC_COMMAND;
        arithmetic_nesting = 0;
        break;
      }
      if (frame->arithmetic_fallback &&
          frame->pending == SHELL_SCAN_ARITHMETIC_COMMAND) {
        shell_source_scan_step_t fallback = frame->arithmetic_fallback;
        frame->arithmetic_fallback = SHELL_SCAN_INCOMPLETE;
        if ((result == SHELL_SCAN_ARITHMETIC_SUBSHELL ||
             result == SHELL_SCAN_NO_ARITHMETIC) &&
            frame->child_epoch == shell_source_scan_limit_epoch &&
            shell_source_dollar_parentheses_open(input, length, frame->cursor,
                                                 &position)) {
          frame->pending = kind = SHELL_SCAN_PARENS;
          arithmetic_nesting = 0;
          break;
        }
        frame->pending = fallback;
        if (result != SHELL_SCAN_COMPLETE ||
            fallback != SHELL_SCAN_FRAMED_ARITHMETIC ||
            frame->child_epoch != shell_source_scan_limit_epoch)
          result = SHELL_SCAN_INCOMPLETE;
      }
      bool child_failed = !fresh && (result == SHELL_SCAN_INCOMPLETE ||
                                     result == SHELL_SCAN_ARITHMETIC_SUBSHELL ||
                                     result == SHELL_SCAN_NO_ARITHMETIC ||
                                     result == SHELL_SCAN_NO_PREFIX);
      bool resume_failure =
          child_failed && (frame->pending == SHELL_SCAN_EXTGLOB ||
                           frame->pending == SHELL_SCAN_ARITHMETIC_COMMAND ||
                           frame->kind == SHELL_SCAN_ARRAY ||
                           frame->kind == SHELL_SCAN_HEREDOC_WORD ||
                           frame->kind == SHELL_SCAN_ARITHMETIC_COMMAND ||
                           frame->pending == SHELL_SCAN_PREFIX);
      frame->prefix_assignment |= result == SHELL_SCAN_ASSIGNMENT;
      if (fresh || !child_failed || resume_failure) {
        if (!fresh && !child_failed) {
          frame->cursor = boundary;
          frame->unsupported |= result == SHELL_SCAN_UNSUPPORTED;
        }
        frame->child_start = SIZE_MAX;
        switch (frame->kind) {
        case SHELL_SCAN_HEREDOC_WORD:
          result = shell_source_scan_heredoc_word(input, length, frame, fresh,
                                                  child_failed, &boundary);
          break;
        case SHELL_SCAN_WORD:
        case SHELL_SCAN_PATTERN_WORD:
        case SHELL_SCAN_WORD_ALLOW_PARENS:
          result = shell_source_scan_word_frame(input, length, frame,
                                                child_failed, &boundary);
          break;
        case SHELL_SCAN_PREFIX:
          result = shell_source_scan_prefix_frame(input, length, frame, fresh,
                                                  &boundary);
          break;
        case SHELL_SCAN_ARITHMETIC_COMMAND:
          result = shell_source_scan_arithmetic_command_frame(
              input, length, frame, fresh, child_failed, &boundary);
          break;
        case SHELL_SCAN_ARRAY:
          result = shell_source_scan_array_frame(input, length, frame, fresh,
                                                 child_failed, &boundary);
          break;
        case SHELL_SCAN_PARENS:
        case SHELL_SCAN_EXTGLOB:
          if (frame->pending == SHELL_SCAN_PREFIX &&
              result == SHELL_SCAN_INCOMPLETE)
            break;
          result = shell_source_scan_parentheses_frame(
              input, length, frame, fresh, child_failed, &boundary);
          break;
        case SHELL_SCAN_PARAMETER:
          result = shell_source_scan_parameter_frame(input, length, frame,
                                                     fresh, &boundary);
          break;
        case SHELL_SCAN_DOUBLE_QUOTE:
          result = shell_source_scan_double_quote_frame(input, length, frame,
                                                        &boundary);
          break;
        default:
          result = shell_source_scan_arithmetic_frame(input, length, frame,
                                                      &boundary);
          break;
        }
        fresh = false;
        if (result >= SHELL_SCAN_ARITHMETIC) {
          frame->child_epoch = shell_source_scan_limit_epoch;
          frame->pending = kind = result;
          position = frame->child_start == SIZE_MAX ? frame->cursor
                                                    : frame->child_start;
          arithmetic_nesting = result == SHELL_SCAN_ARITHMETIC
                                   ? frame->arithmetic_nesting + 1
                               : result == SHELL_SCAN_FRAMED_ARITHMETIC ? 1
                                                                        : 0;
          break;
        }
      }
      if (shell_source_scan_counts_depth(frame->kind)) {
        height = shell_source_scan_leave();
        if (frame->failed_kind &&
            frame->entry_epoch != shell_source_scan_limit_epoch)
          result = SHELL_SCAN_INCOMPLETE;
        if (result == SHELL_SCAN_COMPLETE)
          shell_source_index_put(input, length, frame->start, frame->index_kind,
                                 boundary, height);
        /* A replay can restore earlier resource limits. A failed scan is
         * an EOF fact only if it actually reached a syntax decision. */
        else if (frame->failed_kind &&
                 frame->entry_epoch == shell_source_scan_limit_epoch &&
                 !shell_source_work_exhausted() &&
                 !shell_source_scratch_exhausted() &&
                 !shell_source_structural_exhausted())
          shell_source_index_put(input, length, frame->start,
                                 frame->failed_kind, length, height);
      }
      bool array_frame = frame->kind == SHELL_SCAN_ARRAY;
      shell_source_scan_frame_t *parent = frame->parent;
      shell_source_stack_rewind(frame->mark);
      if (array_frame)
        shell_source_operation_end();
      frame = parent;
    }
    if (!frame) {
      if (result != SHELL_SCAN_INCOMPLETE &&
          result != SHELL_SCAN_NO_ARITHMETIC && result != SHELL_SCAN_NO_PREFIX)
        *after = boundary;
      return result;
    }
  }
}

static inline SHELL_NONNULL(1, 3, 5) shell_source_scan_step_t
    shell_source_scan_prefix_frame(const char *input, size_t length,
                                   shell_source_scan_frame_t *frame, bool fresh,
                                   size_t *after) {
  size_t position = frame->cursor;
  /* A previous depth refusal does not prevent an independent shallower
   * scan. An exhausted work budget, in contrast, cannot complete replay. */
  if (shell_source_work_exhausted())
    return SHELL_SCAN_INCOMPLETE;
  if (!fresh && frame->pending == SHELL_SCAN_WORD) {
    *after = position;
    return frame->prefix_assignment ? SHELL_SCAN_ASSIGNMENT
                                    : SHELL_SCAN_COMPLETE;
  }
  if (!fresh && frame->pending == SHELL_SCAN_PARENS)
    return shell_source_scan_suspend(frame, SHELL_SCAN_WORD, position,
                                     position);
  if (fresh) {
    position = shell_source_prefix_identifier_end(input, length, position);
    if (shell_source_work_exhausted())
      return SHELL_SCAN_INCOMPLETE;
    if (position == frame->start)
      return SHELL_SCAN_NO_PREFIX;
    if (position < length && input[position] == '[')
      return shell_source_scan_suspend(frame, SHELL_SCAN_ARRAY, position,
                                       position);
  }
  size_t tail = position;
  position = shell_source_skip_escaped_line_endings(input, length, position);
  if (position < length && input[position] == '+')
    position = shell_source_logical_following(input, length, position);
  if (shell_source_work_exhausted())
    return SHELL_SCAN_INCOMPLETE;
  frame->prefix_assignment = position < length && input[position] == '=';
  if (!frame->prefix_assignment && fresh)
    return SHELL_SCAN_NO_PREFIX;
  if (frame->prefix_assignment) {
    tail = shell_source_logical_following(input, length, position);
    if (shell_source_work_exhausted())
      return SHELL_SCAN_INCOMPLETE;
    if (tail < length && input[tail] == '(')
      return shell_source_scan_suspend(frame, SHELL_SCAN_PARENS, tail, tail);
  }
  return shell_source_scan_suspend(frame, SHELL_SCAN_WORD, tail, tail);
}

static inline SHELL_NONNULL(1, 4, 5) shell_source_prefix_word_status_t
    shell_source_frame_prefix_word(const char *input, size_t length,
                                   size_t start, size_t *after,
                                   bool *assignment) {
  if (start >= length) {
    *assignment = false;
    return SHELL_SOURCE_PREFIX_WORD_NONE;
  }
  switch (shell_source_scan_frames(input, length, start, after,
                                   SHELL_SCAN_PREFIX)) {
  case SHELL_SCAN_ASSIGNMENT:
    *assignment = true;
    return SHELL_SOURCE_PREFIX_WORD_COMPLETE;
  case SHELL_SCAN_COMPLETE:
    *assignment = false;
    return SHELL_SOURCE_PREFIX_WORD_COMPLETE;
  case SHELL_SCAN_NO_PREFIX:
    *assignment = false;
    return SHELL_SOURCE_PREFIX_WORD_NONE;
  default:
    *assignment = false;
    return SHELL_SOURCE_PREFIX_WORD_UNFINISHED;
  }
}

/* Skip one arithmetic expansion at its leading `$`.  Arithmetic syntax uses
 * `<<` as an ordinary shift operator, so callers that are looking for shell
 * redirections must keep the complete `$((...))` opaque. Nested command and
 * arithmetic substitutions remain independently balanced. */
static inline bool shell_source_skip_arithmetic_expansion(const char *input,
                                                          size_t length,
                                                          size_t position,
                                                          size_t *after) {
  return shell_source_scan_frames(input, length, position, after,
                                  SHELL_SCAN_ARITHMETIC) == SHELL_SCAN_COMPLETE;
}

static inline bool shell_source_skip_complete_double_quote(const char *input,
                                                           size_t length,
                                                           size_t position,
                                                           size_t *after) {
  return shell_source_scan_frames(input, length, position, after,
                                  SHELL_SCAN_DOUBLE_QUOTE) ==
         SHELL_SCAN_COMPLETE;
}

/* Arithmetic-command interiors are iterative frames, not recursive scanner
 * levels. Cache the maximum height of their nested children without
 * charging an extra level for the raw parentheses. Deep raw parentheses
 * beyond the indexed prefix contribute to the last tracked ancestor. */
static SHELL_NONNULL(1) inline void shell_source_arithmetic_note_height(
    size_t *heights, size_t depth) {
  size_t tracked =
      depth < SHELL_MAX_SUBCOMMANDS ? depth - 1 : SHELL_MAX_SUBCOMMANDS - 1;
  if (heights[tracked] < shell_source_scan_returned_height)
    heights[tracked] = shell_source_scan_returned_height;
}

/* Arithmetic command framing is distinct from shell grouping. Bash falls
 * back to nested subshells when the first balanced interior is not followed
 * immediately by the second closing parenthesis. The bounded lexical index
 * records nested interiors during the same forward walk, so fallback does
 * not repeatedly balance every ancestor's suffix. Source is immutable;
 * outputs are distinct writable offsets. INCOMPLETE owns the received tail.
 * When a balanced interior rules out arithmetic, NONE retains its first
 * closing parenthesis in content_end; a non-opener leaves outputs unchanged.
 * The closing parentheses must be physically adjacent. */
typedef struct {
  size_t opens[SHELL_MAX_SUBCOMMANDS], heights[SHELL_MAX_SUBCOMMANDS], depth;
} shell_source_arithmetic_command_state_t;

static inline SHELL_NONNULL(1, 3, 6) shell_source_scan_step_t
    shell_source_scan_arithmetic_command_frame(const char *input, size_t length,
                                               shell_source_scan_frame_t *frame,
                                               bool fresh, bool child_failed,
                                               size_t *after) {
  shell_source_arithmetic_command_state_t *state;
  size_t height;
  if (fresh) {
    size_t second;
    if (!shell_source_logical_next_is(input, length, frame->start, '(',
                                      &second))
      return shell_source_work_exhausted() ? SHELL_SCAN_INCOMPLETE
                                           : SHELL_SCAN_NO_ARITHMETIC;
    size_t end;
    if (shell_source_index_get(input, length, second,
                               SHELL_SOURCE_INDEX_ARITHMETIC_BODY, &end,
                               &height) &&
        end <= length) {
      if (height > SHELL_MAX_SUBCOMMANDS - shell_source_scan_depth) {
        shell_source_scan_refuse();
        return SHELL_SCAN_INCOMPLETE;
      }
      shell_source_scan_child(height);
      size_t close = end;
      if (close < length && input[close] == ')') {
        *after = close + 1;
        return SHELL_SCAN_COMPLETE;
      }
      if (shell_source_skip_escaped_line_endings(input, length, close) ==
          length)
        return SHELL_SCAN_INCOMPLETE;
      *after = end - 1;
      return SHELL_SCAN_ARITHMETIC_SUBSHELL;
    }
    if (shell_source_index_get(input, length, second,
                               SHELL_SOURCE_INDEX_UNCLOSED_ARITHMETIC_BODY,
                               &end, &height) &&
        end == length &&
        height <= SHELL_MAX_SUBCOMMANDS - shell_source_scan_depth) {
      shell_source_scan_child(height);
      return SHELL_SCAN_INCOMPLETE;
    }
    state = shell_source_stack_push(
        sizeof(*state), _Alignof(shell_source_arithmetic_command_state_t));
    if (!state)
      return SHELL_SCAN_INCOMPLETE;
    *state = (shell_source_arithmetic_command_state_t){.depth = 1};
    state->opens[0] = second;
    shell_source_scan_returned_height = 0;
    frame->state = state;
    frame->cursor = second + 1;
  } else {
    state = (shell_source_arithmetic_command_state_t *)frame->state;
    if (child_failed)
      goto unfinished;
    shell_source_arithmetic_note_height(state->heights, state->depth);
  }
  for (size_t position = frame->cursor; position < length;) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return SHELL_SCAN_INCOMPLETE;
    char c = input[position];
    size_t next = 0;
    shell_source_scan_returned_height = 0;
    if (c == '\\') {
      position += position + 1 < length ? 2 : 1;
      continue;
    }
    if (c == '$' &&
        shell_source_logical_next_is(input, length, position, '\'', NULL)) {
      if (!shell_source_skip_complete_ansi_c_quote(input, length, position,
                                                   &next))
        break;
      position = next;
      continue;
    }
    if (c == '"')
      return shell_source_scan_suspend(frame, SHELL_SCAN_DOUBLE_QUOTE, position,
                                       position);
    if (c == '\'' || c == '`') {
      shell_source_scan_returned_height = 0;
      if (!shell_source_skip_complete_literal_quote(input, length, position, c,
                                                    &next))
        break;
      shell_source_arithmetic_note_height(state->heights, state->depth);
      position = next;
      continue;
    }
    if (c == '$' &&
        shell_source_logical_next_is(input, length, position, '[', &next)) {
      return shell_source_scan_suspend(frame, SHELL_SCAN_ARRAY, position, next);
    }
    if (c == '$' &&
        shell_source_dollar_arithmetic_open(input, length, position, NULL)) {
      return shell_source_scan_suspend(frame, SHELL_SCAN_FRAMED_ARITHMETIC,
                                       position, position);
    }
    if (c == '$') {
      if (shell_source_skip_pid_parameter(input, length, position, &next)) {
        position = next;
        continue;
      }
      size_t open;
      if (shell_source_dollar_parentheses_open(input, length, position,
                                               &open)) {
        return shell_source_scan_suspend(frame, SHELL_SCAN_PARENS, position,
                                         open);
      }
      if (shell_source_logical_next_is(input, length, position, '{', NULL))
        return shell_source_scan_suspend(frame, SHELL_SCAN_PARAMETER, position,
                                         position);
    }
    if (c == '(') {
      if (state->depth < SHELL_MAX_SUBCOMMANDS) {
        state->opens[state->depth] = position;
        state->heights[state->depth] = 0;
      }
      ++state->depth;
    } else if (c == ')') {
      --state->depth;
      if (state->depth < SHELL_MAX_SUBCOMMANDS) {
        height = state->heights[state->depth];
        shell_source_index_put(input, length, state->opens[state->depth],
                               SHELL_SOURCE_INDEX_ARITHMETIC_BODY, position + 1,
                               height);
        if (state->depth && state->heights[state->depth - 1] < height)
          state->heights[state->depth - 1] = height;
      }
      if (!state->depth) {
        shell_source_scan_child(state->heights[0]);
        size_t close = position + 1;
        if (close < length && input[close] == ')') {
          *after = close + 1;
          return SHELL_SCAN_COMPLETE;
        }
        if (shell_source_skip_escaped_line_endings(input, length, close) ==
            length)
          return SHELL_SCAN_INCOMPLETE;
        *after = position;
        return SHELL_SCAN_ARITHMETIC_SUBSHELL;
      }
    }
    ++position;
  }
unfinished:
  /* A resource-limited walk has not established an unclosed body. */
  if (frame->entry_epoch == shell_source_scan_limit_epoch &&
      !shell_source_work_exhausted() && !shell_source_scratch_exhausted() &&
      !shell_source_structural_exhausted()) {
    shell_source_arithmetic_note_height(state->heights, state->depth);
    size_t tracked = state->depth < SHELL_MAX_SUBCOMMANDS
                         ? state->depth
                         : SHELL_MAX_SUBCOMMANDS;
    while (tracked) {
      size_t i = --tracked;
      if (i && state->heights[i - 1] < state->heights[i])
        state->heights[i - 1] = state->heights[i];
      shell_source_index_put(input, length, state->opens[i],
                             SHELL_SOURCE_INDEX_UNCLOSED_ARITHMETIC_BODY,
                             length, state->heights[i]);
    }
    shell_source_scan_child(state->heights[0]);
  }
  return SHELL_SCAN_INCOMPLETE;
}

static inline SHELL_NONNULL(1, 4, 5, 6) shell_arithmetic_frame_t
    shell_source_arithmetic_command(const char *input, size_t length,
                                    size_t start, size_t *content,
                                    size_t *content_end, size_t *after) {
  size_t second;
  if (start >= length || input[start] != '(')
    return SHELL_ARITHMETIC_FRAME_NONE;
  if (!shell_source_logical_next_is(input, length, start, '(', &second)) {
    if (!shell_source_work_exhausted())
      return SHELL_ARITHMETIC_FRAME_NONE;
    /* The opener is unresolved; there is no established content span.
     * INCOMPLETE owns the received tail, with an empty content view. */
    *content = *content_end = *after = length;
    return SHELL_ARITHMETIC_FRAME_INCOMPLETE;
  }
  *content = second + 1;
  *content_end = *after = length;
  size_t boundary;
  switch (shell_source_scan_frames(input, length, start, &boundary,
                                   SHELL_SCAN_ARITHMETIC_COMMAND)) {
  case SHELL_SCAN_COMPLETE:
    *content_end = boundary - 2;
    *after = boundary;
    return SHELL_ARITHMETIC_FRAME_COMPLETE;
  case SHELL_SCAN_ARITHMETIC_SUBSHELL:
    *content_end = boundary;
    return SHELL_ARITHMETIC_FRAME_NONE;
  case SHELL_SCAN_NO_ARITHMETIC:
    return SHELL_ARITHMETIC_FRAME_NONE;
  default:
    return SHELL_ARITHMETIC_FRAME_INCOMPLETE;
  }
}

/* Skip one statically numeric Bash arithmetic literal after lexical
 * continuation removal. This is deliberately shared by semantic validation and
 * fast feature classification: a base literal must not turn its digit letters
 * into identifiers in only one of those paths.
 *
 * Bash accepts decimal, legacy-octal, hexadecimal, and `base#digits` integer
 * constants. A leading zero selects octal (or hexadecimal with x/X), so it
 * cannot prefix the base in `base#digits`; leading zeros in the digits remain
 * valid. Explicit bases range from 2 through 64; for bases up to 36 upper and
 * lower case letters are equivalent, while bases above 36 use lower case,
 * upper case, `@`, and `_` as distinct digits. Invalid spellings are not
 * partially accepted as a shorter number, because their caller must reject
 * rather than reinterpret them as dynamic arithmetic source. */
typedef struct {
  size_t after, digits;
  unsigned base;
} shell_source_arithmetic_number_t;

/* Required source is readable for length bytes. On success, number describes
 * the validated digits and a radix in [2, 64], suitable for value conversion.
 * On failure, after marks the consumed prefix (at least the first byte
 * when starting at a digit); digits/base are unspecified. Feature discovery
 * may skip that prefix to avoid retrying every suffix. Resource refusal ends
 * the scan; semantic consumers must reject the failed spelling rather than
 * treating the prefix as a valid number.
 */
static inline SHELL_NONNULL(1, 4) bool shell_source_scan_arithmetic_number(
    const char *input, size_t length, size_t position,
    shell_source_arithmetic_number_t *number) {
  position = shell_source_skip_escaped_line_endings_cancellable(input, length,
                                                                position);
  number->after = position;
  if (position >= length || !shell_ascii_digit((unsigned char)input[position]))
    return false;

  size_t start = position;
  unsigned char first = (unsigned char)input[position++];
  number->after = position;
  if (shell_source_resource_error() != SHELL_OK)
    return false;

  /* Hexadecimal has priority over the leading-zero legacy-octal spelling. */
  if (first == '0') {
    size_t prefix = shell_source_skip_escaped_line_endings_cancellable(
        input, length, position);
    if (shell_source_work_exhausted())
      return false;
    if (prefix < length && (input[prefix] == 'x' || input[prefix] == 'X')) {
      position = prefix + 1;
      size_t digits_start = position;
      /* Bash accepts a prefix without digits as zero. */
      for (;;) {
        SHELL_SOURCE_WORD_SCAN(1);
        size_t next = shell_source_skip_escaped_line_endings_cancellable(
            input, length, position);
        if (shell_source_work_exhausted()) {
          number->after = position;
          return false;
        }
        if (next >= length || !shell_ascii_xdigit((unsigned char)input[next]))
          break;
        position = next + 1;
      }
      *number = (shell_source_arithmetic_number_t){position, digits_start, 16};
      return true;
    }
  }

  /* Scan the decimal prefix once. It may be a decimal/octal constant or the
   * base part of `base#digits`. Keep the base bounded while scanning, rather
   * than allowing a large source literal to overflow a host integer. */
  unsigned int base = first - (unsigned char)'0';
  bool base_too_large = false;
  bool legacy_octal = first == '0';
  for (;;) {
    SHELL_SOURCE_WORD_SCAN(1);
    size_t next = shell_source_skip_escaped_line_endings_cancellable(
        input, length, position);
    if (shell_source_work_exhausted()) {
      number->after = position;
      return false;
    }
    if (next >= length || !shell_ascii_digit((unsigned char)input[next]))
      break;
    unsigned char digit = (unsigned char)input[next] - (unsigned char)'0';
    if (legacy_octal && digit > 7) {
      number->after = position;
      return false;
    }
    if (base > 64 / 10 || (base == 64 / 10 && digit > 64 % 10))
      base_too_large = true;
    else if (!base_too_large)
      base = base * 10 + digit;
    position = next + 1;
  }

  number->after = position;
  size_t hash = shell_source_skip_escaped_line_endings_cancellable(
      input, length, position);
  if (shell_source_work_exhausted())
    return false;
  if (hash >= length || input[hash] != '#') {
    *number = (shell_source_arithmetic_number_t){position, start,
                                                 legacy_octal ? 8u : 10u};
    return true;
  }
  if (legacy_octal || base_too_large || base < 2 || base > 64)
    return false;

  position = hash + 1;
  size_t digits_start = position;
  size_t digits = 0;
  for (;;) {
    SHELL_SOURCE_WORD_SCAN(1);
    size_t next = shell_source_skip_escaped_line_endings_cancellable(
        input, length, position);
    if (shell_source_work_exhausted()) {
      number->after = position;
      return false;
    }
    if (next >= length)
      break;
    unsigned char byte = (unsigned char)input[next];
    unsigned int value = 0;
    bool valid_digit = true;
    if (shell_ascii_digit(byte))
      value = byte - (unsigned char)'0';
    else if (byte >= 'a' && byte <= 'z')
      value = 10u + byte - (unsigned char)'a';
    else if (byte >= 'A' && byte <= 'Z')
      value = base <= 36 ? 10u + byte - (unsigned char)'A'
                         : 36u + byte - (unsigned char)'A';
    else if (byte == '@')
      value = 62;
    else if (byte == '_')
      value = 63;
    else
      valid_digit = false;
    if (!valid_digit)
      break;
    if (value >= base)
      return false;
    position = next + 1;
    digits++;
  }
  if (digits == 0)
    return false;
  *number = (shell_source_arithmetic_number_t){position, digits_start, base};
  return true;
}

static inline bool shell_source_skip_shell_word(const char *input,
                                                size_t length, size_t position,
                                                size_t *after);

/* Pattern contexts retain unfinished extglobs after special parameters. */
static inline bool shell_source_skip_pattern_context_word(const char *input,
                                                          size_t length,
                                                          size_t position,
                                                          size_t *after);

typedef struct {
  size_t selector_start;
  size_t selector_end;
  size_t document_start;
  size_t end;
  bool selector_complete;
} shell_source_case_header_t;

typedef enum {
  SHELL_SOURCE_CASE_INVALID,
  SHELL_SOURCE_CASE_INCOMPLETE,
  SHELL_SOURCE_CASE_COMPLETE,
} shell_source_case_header_status_t;

/* Read case's selector and in keyword after the iterator emitted case.
 * Drain pending heredoc data if header trivia crosses a physical newline.
 * Always report the received selector span, including on incomplete input. */
shell_source_case_header_status_t
shell_tokenizer_case_header(shell_tokenizer_state_t *state, size_t start,
                            shell_source_case_header_t *header)
    SHELL_NONNULL(1, 3);

static inline SHELL_NONNULL(1, 5) shell_source_case_header_status_t
    shell_source_case_selector_end(const char *input, size_t length,
                                   size_t position, size_t end,
                                   shell_source_case_header_t *header) {
  if (shell_source_pending_process_opener(input, length, end) ||
      shell_source_work_exhausted()) {
    header->selector_end = length;
    return SHELL_SOURCE_CASE_INCOMPLETE;
  }
  if (end == position)
    return SHELL_SOURCE_CASE_INVALID;
  header->selector_end = end;
  header->selector_complete = true;
  return SHELL_SOURCE_CASE_COMPLETE;
}

/* Find the selector span after a reserved-word case. On incomplete input the
 * span retains the received selector, including an unfinished word. */
static inline SHELL_NONNULL(1, 4) shell_source_case_header_status_t
    shell_source_case_read_selector(const char *input, size_t length,
                                    size_t position,
                                    shell_source_case_header_t *header) {
  position = shell_source_skip_inline_continuations(input, length, position);
  *header = (shell_source_case_header_t){
      .selector_start = position, .selector_end = position, .end = length};
  if (position == length)
    return SHELL_SOURCE_CASE_INCOMPLETE;
  if (input[position] == '#')
    return SHELL_SOURCE_CASE_INVALID;
  size_t end;
  if (!shell_source_skip_pattern_context_word(input, length, position, &end)) {
    header->selector_end = length;
    return SHELL_SOURCE_CASE_INCOMPLETE;
  }
  return shell_source_case_selector_end(input, length, position, end, header);
}

/* The next unescaped newline in header trivia releases pending heredocs.
 * Return the first byte of the document data, or zero if a word or EOF
 * precedes that newline. This probe is needed only with a pending document. */
static inline SHELL_NONNULL(1) size_t
    shell_source_case_document_start(const char *input, size_t length,
                                     size_t position) {
  position = shell_source_skip_inline_continuations(input, length, position);
  if (shell_source_resource_error() != SHELL_OK ||
      (position < length && input[position] == '#' &&
       !shell_source_scan_line_end(input, length, position, &position)))
    return 0;
  return position < length && input[position] == '\n' ? position + 1 : 0;
}

/* The caller starts at the end of the selector or after any pending heredocs
 * drained from a newline between the selector and the in keyword. */
static inline SHELL_NONNULL(1, 4) shell_source_case_header_status_t
    shell_source_case_read_in(const char *input, size_t length, size_t position,
                              shell_source_case_header_t *header) {
  size_t keyword = shell_source_skip_list_trivia(input, length, position);
  if (shell_source_work_exhausted())
    return SHELL_SOURCE_CASE_INCOMPLETE;
  size_t after;
  if (shell_source_match_plain_word(input, length, keyword, "in", 2, &after)) {
    header->end = after;
    return SHELL_SOURCE_CASE_COMPLETE;
  }
  if (shell_source_work_exhausted())
    return SHELL_SOURCE_CASE_INCOMPLETE;
  /* A final backslash can still acquire LF before, within, or after the
   * reserved word. Do not accept a mismatching received byte as a prefix. */
  size_t cursor = keyword;
  for (const char *expected = "in"; *expected; ++expected) {
    cursor = shell_source_skip_escaped_line_endings(input, length, cursor);
    if (cursor == length || (cursor + 1 == length && input[cursor] == '\\'))
      return SHELL_SOURCE_CASE_INCOMPLETE;
    if (input[cursor++] != *expected)
      return SHELL_SOURCE_CASE_INVALID;
  }
  cursor = shell_source_skip_escaped_line_endings(input, length, cursor);
  if (shell_source_work_exhausted() ||
      (cursor + 1 == length && input[cursor] == '\\'))
    return SHELL_SOURCE_CASE_INCOMPLETE;
  return SHELL_SOURCE_CASE_INVALID;
}

/* A case arm header consumes optional (, one or more | separated pattern
 * words, and ). At arm start, an unquoted esac closes the case instead.
 * The ordinary word scanner keeps quoting and expansions opaque, so their
 * punctuation cannot terminate a pattern. This scanner frames syntax and
 * leaves static-pattern admission and matching to semantic consumers. */
typedef enum {
  SHELL_SOURCE_CASE_ARM_UNFRAMED,
  SHELL_SOURCE_CASE_ARM_INCOMPLETE,
  SHELL_SOURCE_CASE_ARM_BODY,
  SHELL_SOURCE_CASE_ARM_END,
} shell_source_case_arm_boundary_t;

typedef struct {
  size_t start;
  size_t patterns_start;
  size_t end;
} shell_source_case_arm_t;

static inline SHELL_NONNULL(1, 4) shell_source_case_arm_boundary_t
    shell_source_case_arm_begin(const char *input, size_t length,
                                size_t position, shell_source_case_arm_t *arm) {
  position = shell_source_skip_list_trivia(input, length, position);
  *arm = (shell_source_case_arm_t){position, position, position};
  if (shell_source_work_exhausted())
    return SHELL_SOURCE_CASE_ARM_INCOMPLETE;
  size_t start = position;
  size_t end;
  if (shell_source_match_plain_word(input, length, position, "esac", 4, &end)) {
    *arm = (shell_source_case_arm_t){.start = start, .end = end};
    return SHELL_SOURCE_CASE_ARM_END;
  }
  if (position < length && input[position] == '(')
    position++;
  size_t patterns =
      shell_source_skip_inline_continuations(input, length, position);
  /* On incomplete framing retain the received pattern span for child
   * syntax inspection; a missing ')' does not hide a closed substitution. */
  *arm = (shell_source_case_arm_t){start, patterns, length};
  return shell_source_work_exhausted() ? SHELL_SOURCE_CASE_ARM_INCOMPLETE
                                       : SHELL_SOURCE_CASE_ARM_UNFRAMED;
}

static inline SHELL_NONNULL(1, 5, 6) shell_source_case_arm_boundary_t
    shell_source_case_pattern_end(const char *input, size_t length,
                                  size_t position, size_t end,
                                  shell_source_case_arm_t *arm, size_t *next) {
  *next = SIZE_MAX;
  /* A final < or > can still start or continue a pattern word as a
   * process substitution. Inspect the raw word boundary before skipping
   * blanks: only an adjacent opener can continue a nonempty pattern. */
  if (shell_source_pending_process_opener(input, length, end) ||
      shell_source_work_exhausted())
    return SHELL_SOURCE_CASE_ARM_INCOMPLETE;
  if (end == position)
    return SHELL_SOURCE_CASE_ARM_UNFRAMED;
  position = shell_source_skip_inline_continuations(input, length, end);
  if (position < length && input[position] == ')') {
    arm->end = position + 1;
    return SHELL_SOURCE_CASE_ARM_BODY;
  }
  if (position == length || (position + 1 == length && input[position] == '\\'))
    return SHELL_SOURCE_CASE_ARM_INCOMPLETE;
  if (input[position] != '|')
    return SHELL_SOURCE_CASE_ARM_UNFRAMED;
  size_t following =
      shell_source_skip_inline_continuations(input, length, position + 1);
  if (shell_source_work_exhausted())
    return SHELL_SOURCE_CASE_ARM_INCOMPLETE;
  *next = following;
  return SHELL_SOURCE_CASE_ARM_UNFRAMED;
}

static inline SHELL_NONNULL(1, 4) shell_source_case_arm_boundary_t
    shell_source_case_arm_boundary(const char *input, size_t length,
                                   size_t position,
                                   shell_source_case_arm_t *arm) {
  shell_source_case_arm_boundary_t boundary =
      shell_source_case_arm_begin(input, length, position, arm);
  if (boundary != SHELL_SOURCE_CASE_ARM_UNFRAMED)
    return boundary;
  position = arm->patterns_start;
  for (;;) {
    if (position == length)
      return SHELL_SOURCE_CASE_ARM_INCOMPLETE;
    if (input[position] == '#')
      return SHELL_SOURCE_CASE_ARM_UNFRAMED;
    size_t end;
    if (!shell_source_skip_pattern_context_word(input, length, position, &end))
      return SHELL_SOURCE_CASE_ARM_INCOMPLETE;
    size_t next;
    boundary =
        shell_source_case_pattern_end(input, length, position, end, arm, &next);
    if (next == SIZE_MAX)
      return boundary;
    position = next;
  }
}

/* The short list-loop header `for WORD do` (also select) does not require
 * a separator before do. Bash's grammar permits a general WORD here;
 * identifier validity is a later semantic question. */
static inline SHELL_NONNULL(1) size_t
    shell_source_for_direct_do_start(const char *input, size_t length,
                                     size_t start) {
  size_t end;
  if (start >= length || input[start] == '#' ||
      !shell_source_skip_shell_word(input, length, start, &end) || end == start)
    return length;
  size_t body = shell_source_skip_inline_continuations(input, length, end);
  return body > end && shell_source_match_plain_word(input, length, body, "do",
                                                     2, NULL)
             ? body
             : length;
}

/* A coprocess body starts with a simple command or a compound command,
 * optionally named in the latter case. Share the lookahead with the forward
 * lexer and deferred scanners; do not make an ordinary argument reserved. */
static inline SHELL_NONNULL(1) bool shell_source_compound_command_start(
    const char *input, size_t length, size_t start) {
  if (start >= length)
    return false;
  if (input[start] == '(')
    return true;
  static const char *const compounds[] = {"{",     "[[",  "if",     "while",
                                          "until", "for", "select", "case"};
  for (size_t i = 0; i < sizeof(compounds) / sizeof(*compounds); ++i)
    if (shell_source_match_plain_word(input, length, start, compounds[i],
                                      strlen(compounds[i]), NULL))
      return true;
  return false;
}

/* The first word after COPROC is scanned in assignment position, including
 * a contextual NAME[...] whose subscript can own blanks and punctuation.
 * All lookaheads must use that same boundary before testing for a second
 * reserved word. An assignment itself is never an optional coprocess name. */
static inline SHELL_NONNULL(1, 4) bool shell_source_coproc_name_word(
    const char *input, size_t length, size_t start, size_t *end) {
  bool assignment;
  shell_source_prefix_word_status_t status =
      shell_source_frame_prefix_word(input, length, start, end, &assignment);
  if (status != SHELL_SOURCE_PREFIX_WORD_NONE)
    return status == SHELL_SOURCE_PREFIX_WORD_COMPLETE && !assignment;
  return shell_source_skip_shell_word(input, length, start, end) &&
         *end > start;
}

/* Continue coprocess lookahead after the first word has already been framed.
 * Keeping this decision separate lets the delimiter scheduler obtain that
 * boundary without reentering itself through shell_source_coproc_name_word().
 */
static inline SHELL_NONNULL(1) size_t
    shell_source_coproc_body_after_name(const char *input, size_t length,
                                        size_t start, size_t end) {
  size_t body = shell_source_skip_inline_continuations(input, length, end);
  /* Bash permits reserved and declaration-command recognition after
   * COPROC WORD. Even when that WORD ultimately becomes the simple
   * command name, the following declaration spelling establishes the
   * lexer role for its assignment operands. Keep the WORD in diagnostic
   * source ranges; only its following lexical context is restored. */
  if (shell_source_compound_command_start(input, length, body) ||
      shell_source_plain_declaration_command(input, length, body, NULL))
    return body;
  /* COPROC WORD also gives the next word contextual array framing.
   * Retain indexed words independently of their argument pathname role;
   * compound arrays have their own lexical token. */
  size_t prefix_end = shell_source_prefix_identifier_end(input, length, body);
  if (prefix_end > body && prefix_end < length) {
    bool indexed = input[prefix_end] == '[';
    if (indexed && !shell_source_skip_array_subscript(input, length, prefix_end,
                                                      &prefix_end))
      return start;
    prefix_end =
        shell_source_skip_escaped_line_endings(input, length, prefix_end);
    if (prefix_end < length && input[prefix_end] == '+')
      prefix_end = shell_source_logical_following(input, length, prefix_end);
    if (shell_source_work_exhausted())
      return start;
    if (indexed)
      return body;
    if (prefix_end < length && input[prefix_end] == '=') {
      size_t open = shell_source_logical_following(input, length, prefix_end);
      if (open < length && input[open] == '(')
        return body;
    }
  }
  return start;
}

static inline SHELL_NONNULL(1) size_t
    shell_source_coproc_body_start(const char *input, size_t length,
                                   size_t start) {
  if (start >= length || input[start] == '#' || input[start] == '\n' ||
      input[start] == ';' || input[start] == '&' || input[start] == '|' ||
      input[start] == ')' ||
      shell_source_match_plain_word(input, length, start, "}", 1, NULL))
    return length;
  if (shell_source_compound_command_start(input, length, start))
    return start;
  size_t end;
  if (shell_source_coproc_name_word(input, length, start, &end))
    return shell_source_coproc_body_after_name(input, length, start, end);
  return start;
}

/* A shorthand name is read at command position, unlike a keyword-form
 * name. Preserve contextual subscript boundaries, and reject reserved }. */
static inline SHELL_NONNULL(1, 5) bool shell_source_function_name_word(
    const char *input, size_t length, size_t start, bool keyword_form,
    size_t *end) {
  if (start >= length || input[start] == '#')
    return false;
  if (!keyword_form) {
    if (shell_source_match_plain_word(input, length, start, "}", 1, NULL))
      return false;
    bool assignment;
    shell_source_prefix_word_status_t status =
        shell_source_frame_prefix_word(input, length, start, end, &assignment);
    if (status != SHELL_SOURCE_PREFIX_WORD_NONE)
      return status == SHELL_SOURCE_PREFIX_WORD_COMPLETE && !assignment;
  }
  return shell_source_skip_shell_word(input, length, start, end) &&
         *end > start;
}

static inline SHELL_NONNULL(1) size_t
    shell_source_function_body_after_name(const char *input, size_t length,
                                          size_t end) {
  size_t body = shell_source_skip_inline_continuations(input, length, end);
  if (body < length && input[body] == '(') {
    size_t close =
        shell_source_skip_inline_continuations(input, length, body + 1);
    if (close < length && input[close] == ')')
      body = shell_source_skip_inline_continuations(input, length, close + 1);
  }
  /* An interrupted empty-declarator probe does not establish a subshell
   * body at its first parenthesis. */
  if (shell_source_work_exhausted())
    return length;
  bool compound = shell_source_compound_command_start(input, length, body);
  return compound && !shell_source_work_exhausted() ? body : length;
}

/* A cheap source-dispatch candidate for the exact SAIR declaration lane.
 * This is not grammar admission: the complete structural collector still
 * validates the function, its body and where the declaration is reached. */
static inline SHELL_NONNULL(1) bool shell_source_sair_function_candidate(
    const char *input, size_t length, size_t start) {
  size_t end, name = start;
  bool keyword =
      shell_source_match_plain_word(input, length, start, "function", 8u, &end);
  if (keyword)
    name = shell_source_skip_inline_continuations(input, length, end);
  if (name >= length ||
      !(shell_ascii_alpha((unsigned char)input[name]) || input[name] == '_'))
    return false;
  size_t at = name + 1u;
  while (at < length &&
         (shell_ascii_alnum((unsigned char)input[at]) || input[at] == '_')) {
    if (at - name == 64u)
      return false;
    ++at;
  }
  end = at;
  if (shell_source_function_declarator_after(input, length, at)) {
    size_t open = shell_source_skip_inline_continuations(input, length, at);
    size_t close =
        shell_source_skip_inline_continuations(input, length, open + 1u);
    end = close + 1u;
  } else if (!keyword)
    return false;
  size_t body = shell_source_skip_list_trivia(input, length, end);
  return shell_source_match_plain_word(input, length, body, "{", 1u, NULL);
}

/* The keyword spelling has a name and optional empty declarator. This
 * same-line lookahead must not jump over a pending here-document's LF. A
 * physical newline already restores lexical command position. */
static inline SHELL_NONNULL(1) size_t
    shell_source_function_body_start(const char *input, size_t length,
                                     size_t start, bool keyword_form) {
  size_t end;
  if (!shell_source_function_name_word(input, length, start, keyword_form,
                                       &end))
    return length;
  return shell_source_function_body_after_name(input, length, end);
}

/* Walk one declaration line, retaining case and pipeline context across
 * successive declarations. Quoted and nested words remain opaque. */
static SHELL_NONNULL(1, 3, 4, 5, 6) inline shell_source_declaration_status_t
    shell_source_next_heredoc_declaration_impl(
        const char *input, size_t length, size_t *cursor,
        shell_source_pending_heredoc_t *pending, size_t *operator_position,
        shell_source_declaration_cursor_t *state, bool pending_documents) {
  while (*cursor < length) {
    shell_source_scope_frontier(input, *cursor);
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_resource_error() != SHELL_OK)
      return SHELL_SOURCE_DECL_MALFORMED;
    size_t position = *cursor;
    char c = input[position];
    if (c == '\n')
      return SHELL_SOURCE_DECL_LINE_END;
    if (shell_source_comment_starts(c, state->word_boundary)) {
      return shell_source_scan_line_end(input, length, position, cursor)
                 ? SHELL_SOURCE_DECL_LINE_END
                 : SHELL_SOURCE_DECL_MALFORMED;
    }
    if (state->case_phase != SHELL_DECL_CASE_NONE) {
      size_t line =
          pending_documents
              ? shell_source_case_document_start(input, length, position)
              : 0;
      if (line) {
        *cursor = line - 1;
        return SHELL_SOURCE_DECL_LINE_END;
      }
      if (state->case_phase == SHELL_DECL_CASE_IN) {
        shell_source_case_header_t header = {0};
        if (shell_source_case_read_in(input, length, position, &header) !=
            SHELL_SOURCE_CASE_COMPLETE)
          return SHELL_SOURCE_DECL_MALFORMED;
        *cursor = header.end;
        state->case_phase = SHELL_DECL_CASE_ARM;
      } else {
        shell_source_case_arm_t arm;
        shell_source_case_arm_boundary_t boundary =
            shell_source_case_arm_boundary(input, length, position, &arm);
        if (boundary <= SHELL_SOURCE_CASE_ARM_INCOMPLETE)
          return SHELL_SOURCE_DECL_MALFORMED;
        *cursor = arm.end;
        state->case_phase = SHELL_DECL_CASE_NONE;
        state->command_start = state->prefix_open =
            boundary == SHELL_SOURCE_CASE_ARM_BODY;
        state->compound_end = boundary == SHELL_SOURCE_CASE_ARM_END;
        state->word_boundary = true;
        state->prefix_assigned = false;
        state->time_allowed = true;
        state->previous_pipe = false;
      }
      continue;
    }
    if (c == '\\' && position + 1 < length) {
      size_t continued =
          shell_source_skip_escaped_line_endings(input, length, position);
      *cursor = continued != position ? continued : position + 2;
      if (continued == position) {
        state->word_boundary = state->prefix_open = state->command_start =
            false;
        state->compound_end = false;
        state->previous_pipe = false;
      }
      continue;
    }
    if (!shell_source_blank((unsigned char)c))
      state->previous_pipe = false;
    /* A reserved list opener or pipeline prefix leaves the following command
     * eligible for contextual NAME[...] framing. Unlike assignment eligibility,
     * this role does not survive an ordinary assignment word. */
    if ((state->command_start || state->compound_end) && state->word_boundary) {
      size_t after;
      if (state->command_start && c == '[' &&
          shell_source_conditional_frame_after(input, length, position,
                                               &after)) {
        *cursor = after;
        state->word_boundary = state->compound_end = true;
        state->prefix_open = state->command_start = false;
        continue;
      }
      if (state->command_start &&
          ((c == 'f' && shell_source_match_plain_word(input, length, position,
                                                      "for", 3, &after)) ||
           (c == 's' && shell_source_match_plain_word(input, length, position,
                                                      "select", 6, &after)))) {
        size_t body = shell_source_for_direct_do_start(
            input, length,
            shell_source_skip_inline_continuations(input, length, after));
        if (body < length) {
          *cursor = body;
          continue;
        }
      }
      if (state->command_start &&
          ((c == 'c' && shell_source_match_plain_word(input, length, position,
                                                      "coproc", 6, &after)) ||
           (c == 'f' && shell_source_match_plain_word(
                            input, length, position, "function", 8, &after)))) {
        size_t start =
            shell_source_skip_inline_continuations(input, length, after);
        size_t body =
            c == 'c'
                ? shell_source_coproc_body_start(input, length, start)
                : shell_source_function_body_start(input, length, start, true);
        if (body < length) {
          *cursor = body;
          state->time_allowed = false;
          continue;
        }
      }
      if (state->command_start && c == 'c' &&
          shell_source_match_plain_word(input, length, position, "case", 4,
                                        &after)) {
        shell_source_case_header_t header;
        if (shell_source_case_read_selector(input, length, after, &header) !=
            SHELL_SOURCE_CASE_COMPLETE)
          return SHELL_SOURCE_DECL_MALFORMED;
        *cursor = header.selector_end;
        state->case_phase = SHELL_DECL_CASE_IN;
        state->word_boundary = true;
        continue;
      }
      if (state->command_start && (c == '!' || c == 't')) {
        shell_source_pipeline_prefix_t prefix =
            shell_source_parse_pipeline_prefix_context(input, position, length,
                                                       state->time_allowed);
        if (prefix.valid && prefix.has_modifier) {
          *cursor = prefix.stage_start;
          state->compound_end = false;
          continue;
        }
      }
      static const char *const list_closers[] = {"}", "fi", "esac", "done"};
      size_t closer_after = position;
      for (size_t i = 0; i < sizeof(list_closers) / sizeof(*list_closers);
           ++i) {
        const char *word = list_closers[i];
        if (c == word[0] &&
            shell_source_match_plain_word(input, length, position, word,
                                          strlen(word), &closer_after))
          break;
      }
      if (closer_after != position) {
        *cursor = closer_after;
        state->word_boundary = state->compound_end = true;
        state->prefix_open = state->command_start = false;
        continue;
      }
      /* Only list separators can follow a compound closer directly. */
      static const char *const list_openers[] = {
          "then", "elif", "else", "do", "{", "if", "while", "until"};
      size_t opener_count = state->compound_end
                                ? 4
                                : sizeof(list_openers) / sizeof(*list_openers);
      size_t list_after = position;
      for (size_t i = 0; i < opener_count; ++i) {
        const char *word = list_openers[i];
        if (c == word[0] &&
            shell_source_match_plain_word(input, length, position, word,
                                          strlen(word), &list_after))
          break;
      }
      if (list_after != position) {
        *cursor = list_after;
        state->word_boundary = false;
        state->command_start = state->prefix_open = true;
        state->prefix_assigned = state->compound_end = false;
        state->time_allowed = true;
        state->previous_pipe = false;
        continue;
      }
    }
    if (!shell_source_blank((unsigned char)c))
      state->compound_end = false;
    if (state->prefix_open && state->word_boundary) {
      size_t after;
      if (shell_source_prefix_document(input, length, position, pending,
                                       operator_position, &after)) {
        *cursor = after;
        state->word_boundary = state->command_start = false;
        state->prefix_open = !state->prefix_assigned;
        return SHELL_SOURCE_DECL_FOUND;
      }
      if (shell_source_prefix_redirect(input, length, position,
                                       !state->command_start &&
                                           !state->prefix_assigned,
                                       &after, &state->word_boundary)) {
        *cursor = after;
        state->command_start = false;
        state->prefix_open = !state->prefix_assigned;
        continue;
      }
      bool assignment;
      shell_source_prefix_word_status_t word = shell_source_frame_prefix_word(
          input, length, position, &after, &assignment);
      if (word == SHELL_SOURCE_PREFIX_WORD_UNFINISHED)
        return SHELL_SOURCE_DECL_MALFORMED;
      if (word == SHELL_SOURCE_PREFIX_WORD_COMPLETE) {
        *cursor = after;
        state->word_boundary = false;
        state->prefix_open = state->prefix_assigned = assignment;
        state->command_start = false;
        state->previous_pipe = false;
        continue;
      }
    }
    size_t close_after = 0;
    if ((c == '<' || c == '>') && shell_source_descriptor_close_after(
                                      input, length, position, &close_after)) {
      *cursor = close_after;
      state->word_boundary = true;
      state->command_start = false;
      continue;
    }
    /* A combined redirect, duplication or clobber operator cannot reopen
     * command-word context at its second byte. */
    size_t operator_after;
    if (shell_source_match_logical_punctuation(input, length, position, "&>",
                                               &operator_after) ||
        shell_source_match_logical_punctuation(input, length, position, "<&",
                                               &operator_after) ||
        shell_source_match_logical_punctuation(input, length, position, ">&",
                                               &operator_after) ||
        shell_source_match_logical_punctuation(input, length, position, ">|",
                                               &operator_after)) {
      *cursor = operator_after;
      state->word_boundary = true;
      state->prefix_open = state->command_start = false;
      continue;
    }
    if (c == ';' && (shell_source_match_logical_punctuation(
                         input, length, position, ";;&", &operator_after) ||
                     shell_source_match_logical_punctuation(
                         input, length, position, ";;", &operator_after) ||
                     shell_source_match_logical_punctuation(
                         input, length, position, ";&", &operator_after))) {
      *cursor = operator_after;
      state->case_phase = SHELL_DECL_CASE_ARM;
      state->word_boundary = true;
      continue;
    }
    if (c == '|') {
      bool logical_or = shell_source_match_logical_punctuation(
          input, length, position, "||", &operator_after);
      bool pipe_both =
          !logical_or && shell_source_match_logical_punctuation(
                             input, length, position, "|&", &operator_after);
      *cursor = logical_or || pipe_both ? operator_after : position + 1;
      state->time_allowed = logical_or;
      state->previous_pipe = !logical_or && !pipe_both;
      state->word_boundary = state->prefix_open = state->command_start = true;
      state->prefix_assigned = state->compound_end = false;
      continue;
    }
    if (!shell_source_blank((unsigned char)c)) {
      state->command_start = state->prefix_open =
          c == '(' || c == ')' || c == ';' || c == '|' || c == '&';
      if (state->prefix_open) {
        state->prefix_assigned = false;
        state->time_allowed = true;
        state->previous_pipe = false;
      }
    }
    if (c == '(') {
      size_t content, end, after;
      shell_arithmetic_frame_t frame = shell_source_arithmetic_command(
          input, length, position, &content, &end, &after);
      if (frame != SHELL_ARITHMETIC_FRAME_NONE) {
        *cursor = after;
        state->word_boundary = frame == SHELL_ARITHMETIC_FRAME_COMPLETE;
        state->compound_end = state->word_boundary;
        state->prefix_open = state->command_start = false;
        continue;
      }
    }
    /* Array values do not declare deferred documents in the enclosing list. */
    if (c == '(' && !state->word_boundary &&
        shell_source_compound_array_open(input, length, position)) {
      if (!shell_source_find_balanced_parentheses(input, length, position,
                                                  cursor))
        return SHELL_SOURCE_DECL_MALFORMED;
      /* The compound argument did not open a command list. Do not retain
       * the assignment eligibility provisionally granted at its '('. */
      state->word_boundary = state->prefix_open = state->command_start = false;
      continue;
    }
    state->word_boundary = shell_source_word_separator(c);
    if (shell_source_skip_extglob(input, length, position, cursor))
      continue;
    if (c == '$' &&
        shell_source_logical_next_is(input, length, position, '\'', NULL)) {
      if (!shell_source_skip_complete_ansi_c_quote(input, length, position,
                                                   cursor))
        return SHELL_SOURCE_DECL_MALFORMED;
      continue;
    }
    if (c == '\'' || c == '"' || c == '`') {
      if (!shell_source_skip_complete_quoted_text(input, length, position, c,
                                                  cursor))
        return SHELL_SOURCE_DECL_MALFORMED;
      continue;
    }
    if (shell_source_skip_pid_parameter(input, length, position, cursor))
      continue;
    if (c == '$' &&
        shell_source_logical_next_is(input, length, position, '[', NULL)) {
      if (!shell_source_skip_legacy_arithmetic(input, length, position, cursor))
        return SHELL_SOURCE_DECL_MALFORMED;
      state->word_boundary = state->prefix_open = state->command_start = false;
      continue;
    }
    if (c == '$' &&
        shell_source_logical_next_is(input, length, position, '{', NULL)) {
      if (!shell_source_skip_framed_parameter(input, length, position, cursor))
        return SHELL_SOURCE_DECL_MALFORMED;
      continue;
    }
    if (c == '$' &&
        shell_source_dollar_arithmetic_open(input, length, position, NULL)) {
      if (!shell_source_skip_framed_dollar_parens(input, length, position,
                                                  cursor))
        return SHELL_SOURCE_DECL_MALFORMED;
      continue;
    }
    size_t open = 0;
    if ((c == '$' && shell_source_dollar_parentheses_open(input, length,
                                                          position, &open)) ||
        ((c == '<' || c == '>') && shell_source_process_substitution_open(
                                       input, length, position, &open))) {
      if (!shell_source_find_balanced_parentheses(input, length, open, cursor))
        return SHELL_SOURCE_DECL_MALFORMED;
      state->word_boundary = state->prefix_open = state->command_start = false;
      continue;
    }
    size_t after = 0;
    if (c == '<' && shell_source_match_logical_punctuation(
                        input, length, position, "<<<", &after)) {
      *cursor = after;
      continue;
    }
    if (c == '<' && shell_source_match_logical_punctuation(
                        input, length, position, "<<", &after)) {
      if (!shell_source_parse_heredoc_delimiter(input, length, &after, pending))
        return SHELL_SOURCE_DECL_MALFORMED;
      *operator_position = position;
      *cursor = after;
      state->word_boundary = false;
      return SHELL_SOURCE_DECL_FOUND;
    }
    (*cursor)++;
  }
  return SHELL_SOURCE_DECL_LINE_END;
}

static SHELL_NONNULL(1, 3, 4, 5, 6) inline shell_source_declaration_status_t
    shell_source_next_heredoc_declaration(
        const char *input, size_t length, size_t *cursor,
        shell_source_pending_heredoc_t *pending, size_t *operator_position,
        shell_source_declaration_cursor_t *state, bool pending_documents) {
  /* Lookahead owns its forward cursor independently of the caller. */
  shell_source_scope_t previous = shell_source_scope_begin(input, length);
  shell_source_declaration_status_t status =
      shell_source_next_heredoc_declaration_impl(input, length, cursor, pending,
                                                 operator_position, state,
                                                 pending_documents);
  shell_source_scope_end(previous);
  return shell_source_resource_error() == SHELL_OK
             ? status
             : SHELL_SOURCE_DECL_MALFORMED;
}

/* Find the byte after a balanced shell fragment at an opening `(`. Quoting,
 * escapes, comments, nested substitutions, and deferred heredoc bodies remain
 * opaque while matching parentheses. Returns false for an unterminated or
 * malformed fragment; shell_source_skip_balanced_parentheses() maps that
 * failure to `length` for callers that need a sentinel position.
 *
 * With `pattern`, the parentheses delimit an extglob body: `#` and `<<` are
 * literal pattern bytes there, not a comment or a heredoc, and `(` only
 * nests. Quotes, escapes and every substitution stay active, since Bash
 * expands them inside a pattern. */
typedef enum {
  SHELL_PARENS_LIST,
  SHELL_PARENS_CASE_SELECTOR,
  SHELL_PARENS_CASE_PATTERN,
  SHELL_PARENS_COPROC_PREFIX,
  SHELL_PARENS_COPROC_WORD,
  SHELL_PARENS_COPROC_BODY_ARRAY,
  SHELL_PARENS_FOR_WORD,
  SHELL_PARENS_FUNCTION_WORD,
  SHELL_PARENS_HEREDOC_PREFIX,
  SHELL_PARENS_HEREDOC_INLINE,
  SHELL_PARENS_REDIRECT_ARRAY,
  SHELL_PARENS_REDIRECT_WORD,
} shell_source_paren_phase_t;

typedef struct {
  shell_source_pending_heredoc_t *pending;
  size_t *case_depth;
  size_t depth, pending_count, case_count, array_depth, word_start, keyword_end;
  shell_source_case_arm_t arm;
  shell_source_paren_phase_t phase;
  bool case_arm_pending, command_start, conditional, prefix_open, word_boundary,
      prefix_assigned, time_allowed, previous_pipe, starts_word_before_child;
} shell_source_paren_state_t;

/* The literal walker owns the delimiter boundary. An ordinary word scan
 * would validate parameter selectors that Bash preserves as literal text. */
static inline SHELL_NONNULL(1, 3, 4) shell_source_scan_step_t
    shell_source_paren_document(const char *input, size_t length,
                                shell_source_scan_frame_t *frame,
                                shell_source_paren_state_t *state,
                                size_t operator_end,
                                shell_source_paren_phase_t phase) {
  if (state->pending_count == SHELL_SOURCE_MAX_PENDING_HEREDOCS) {
    shell_source_scan_refuse();
    return SHELL_SCAN_INCOMPLETE;
  }
  bool strip_tabs;
  size_t start =
      shell_source_heredoc_word_start(input, length, operator_end, &strip_tabs);
  if (start == length || shell_source_resource_error() != SHELL_OK ||
      input[start] == '#')
    return SHELL_SCAN_INCOMPLETE;
  if (!state->pending) {
    state->pending = (shell_source_pending_heredoc_t *)shell_source_stack_push(
        SHELL_SOURCE_MAX_PENDING_HEREDOCS * sizeof(*state->pending),
        _Alignof(shell_source_pending_heredoc_t));
    if (!state->pending)
      return SHELL_SCAN_INCOMPLETE;
  }
  state->pending[state->pending_count++] =
      (shell_source_pending_heredoc_t){input + start, 0, strip_tabs};
  state->phase = phase;
  return shell_source_scan_suspend(frame, SHELL_SCAN_HEREDOC_WORD, start,
                                   start);
}

static inline SHELL_NONNULL(1, 3, 6) shell_source_scan_step_t
    shell_source_scan_parentheses_frame(const char *input, size_t length,
                                        shell_source_scan_frame_t *frame,
                                        bool fresh, bool child_failed,
                                        size_t *after) {
  const bool pattern = frame->kind == SHELL_SCAN_EXTGLOB;
  const bool adjacent_process_openers =
      frame->index_kind == SHELL_SOURCE_INDEX_ADJACENT_PROCESS;
  if (fresh) {
    shell_source_paren_state_t *state = shell_source_stack_push(
        sizeof(*state), _Alignof(shell_source_paren_state_t));
    if (!state)
      return SHELL_SCAN_INCOMPLETE;
    *state = (shell_source_paren_state_t){
        .depth = 1,
        .array_depth = frame->index_kind == SHELL_SOURCE_INDEX_ARRAY_PARENS,
        .command_start = true,
        .prefix_open = true,
        .word_boundary = true,
        .time_allowed = true};
    frame->state = state;
  }
  shell_source_paren_state_t *state =
      (shell_source_paren_state_t *)frame->state;
  size_t position = frame->cursor;
  if (state->phase == SHELL_PARENS_COPROC_BODY_ARRAY) {
    position = state->keyword_end;
    frame->pending = SHELL_SCAN_INCOMPLETE;
    state->phase = SHELL_PARENS_LIST;
    state->command_start = state->prefix_open = state->word_boundary = true;
    state->prefix_assigned = state->previous_pipe = false;
    state->time_allowed = false;
  } else if (state->phase == SHELL_PARENS_HEREDOC_PREFIX ||
             state->phase == SHELL_PARENS_HEREDOC_INLINE) {
    shell_source_pending_heredoc_t *document =
        &state->pending[state->pending_count - 1];
    document->word_length = (size_t)(input + position - document->word);
    if (state->phase == SHELL_PARENS_HEREDOC_PREFIX) {
      state->command_start = false;
      state->prefix_open = !state->prefix_assigned;
    }
    state->word_boundary = false;
    state->phase = SHELL_PARENS_LIST;
    frame->pending = SHELL_SCAN_INCOMPLETE;
  } else if (state->phase == SHELL_PARENS_REDIRECT_ARRAY) {
    state->phase = SHELL_PARENS_REDIRECT_WORD;
    return shell_source_scan_suspend(frame, SHELL_SCAN_WORD, position,
                                     position);
  }
  if (state->phase == SHELL_PARENS_REDIRECT_WORD) {
    frame->pending = SHELL_SCAN_INCOMPLETE;
    state->phase = SHELL_PARENS_LIST;
    state->command_start = false;
    state->prefix_open = !state->prefix_assigned;
    state->word_boundary = false;
  } else if (state->phase == SHELL_PARENS_FOR_WORD) {
    size_t body =
        shell_source_skip_inline_continuations(input, length, position);
    frame->pending = SHELL_SCAN_INCOMPLETE;
    state->phase = SHELL_PARENS_LIST;
    state->previous_pipe = false;
    if (body > position &&
        shell_source_match_plain_word(input, length, body, "do", 2, NULL)) {
      position = body;
      state->word_boundary = true;
    } else {
      position = state->keyword_end;
      state->command_start = state->prefix_open = state->word_boundary = false;
      state->prefix_assigned = false;
      state->time_allowed = false;
    }
  } else if (state->phase == SHELL_PARENS_COPROC_PREFIX ||
             state->phase == SHELL_PARENS_COPROC_WORD ||
             state->phase == SHELL_PARENS_FUNCTION_WORD) {
    if (child_failed)
      return SHELL_SCAN_INCOMPLETE;
    size_t body = length;
    if (state->phase == SHELL_PARENS_COPROC_PREFIX && frame->prefix_assignment)
      body = state->word_start;
    else if (state->phase == SHELL_PARENS_COPROC_PREFIX ||
             state->phase == SHELL_PARENS_COPROC_WORD) {
      size_t candidate =
          shell_source_skip_inline_continuations(input, length, position);
      if (shell_source_compound_command_start(input, length, candidate) ||
          shell_source_plain_declaration_command(input, length, candidate,
                                                 NULL)) {
        body = candidate;
      } else {
        size_t prefix_end =
            shell_source_prefix_identifier_end(input, length, candidate);
        if (prefix_end > candidate && prefix_end < length &&
            input[prefix_end] == '[') {
          frame->pending = SHELL_SCAN_INCOMPLETE;
          frame->prefix_assignment = false;
          state->phase = SHELL_PARENS_COPROC_BODY_ARRAY;
          state->keyword_end = candidate;
          return shell_source_scan_suspend(frame, SHELL_SCAN_ARRAY, prefix_end,
                                           prefix_end);
        }
        prefix_end =
            shell_source_skip_escaped_line_endings(input, length, prefix_end);
        if (prefix_end < length && input[prefix_end] == '+')
          prefix_end =
              shell_source_logical_following(input, length, prefix_end);
        size_t open =
            prefix_end < length && input[prefix_end] == '='
                ? shell_source_logical_following(input, length, prefix_end)
                : length;
        body =
            open < length && input[open] == '(' ? candidate : state->word_start;
      }
    } else
      body = shell_source_function_body_after_name(input, length, position);
    frame->pending = SHELL_SCAN_INCOMPLETE;
    frame->prefix_assignment = false;
    state->phase = SHELL_PARENS_LIST;
    state->previous_pipe = false;
    if (body < length) {
      position = body;
      state->command_start = state->prefix_open = state->word_boundary = true;
      state->prefix_assigned = false;
      state->time_allowed = false;
    } else {
      /* An incomplete contextual construct remains an ordinary command word
       * here; syntax admission diagnoses it at the parser boundary. */
      position = state->keyword_end;
      state->command_start = state->prefix_open = state->word_boundary = false;
      state->prefix_assigned = false;
      state->time_allowed = false;
    }
  } else if (state->phase == SHELL_PARENS_CASE_SELECTOR) {
    shell_source_case_header_t header = {.selector_start = state->word_start};
    if (shell_source_case_selector_end(input, length, state->word_start,
                                       position,
                                       &header) != SHELL_SOURCE_CASE_COMPLETE)
      return SHELL_SCAN_INCOMPLETE;
    size_t marker = header.selector_end;
    if (state->pending_count) {
      size_t line = shell_source_case_document_start(input, length, marker);
      if (line) {
        if (!shell_source_skip_pending_heredoc_bodies(
                input, length, line, state->pending, state->pending_count,
                &marker))
          return SHELL_SCAN_INCOMPLETE;
        state->pending_count = 0;
      }
    }
    if (shell_source_case_read_in(input, length, marker, &header) !=
        SHELL_SOURCE_CASE_COMPLETE)
      return SHELL_SCAN_INCOMPLETE;
    if (!state->case_depth) {
      state->case_depth = (size_t *)shell_source_stack_push(
          SHELL_MAX_GROUPS * sizeof(*state->case_depth), _Alignof(size_t));
      if (!state->case_depth)
        return SHELL_SCAN_INCOMPLETE;
    }
    state->case_depth[state->case_count++] = state->depth;
    state->case_arm_pending = state->word_boundary = true;
    position = header.end;
    state->phase = SHELL_PARENS_LIST;
  } else if (state->phase == SHELL_PARENS_CASE_PATTERN) {
    size_t next;
    shell_source_case_arm_boundary_t arm_boundary =
        shell_source_case_pattern_end(input, length, state->word_start,
                                      position, &state->arm, &next);
    if (next != SIZE_MAX) {
      if (next == length || input[next] == '#')
        return SHELL_SCAN_INCOMPLETE;
      state->word_start = next;
      return shell_source_scan_suspend(frame, SHELL_SCAN_PATTERN_WORD, next,
                                       next);
    }
    if (arm_boundary != SHELL_SOURCE_CASE_ARM_BODY ||
        (adjacent_process_openers && input[state->arm.start] != '('))
      return SHELL_SCAN_INCOMPLETE;
    position = state->arm.end;
    state->case_arm_pending = state->prefix_assigned = state->previous_pipe =
        false;
    state->command_start = state->word_boundary = state->time_allowed = true;
    state->phase = SHELL_PARENS_LIST;
  }
  for (; position < length && state->depth > 0; position++) {
    char c = input[position];
    bool starts_word = state->word_boundary;
    size_t keyword_end;
    bool in_case_body;
    size_t open, pid_after;
    if (!fresh && frame->pending == SHELL_SCAN_PREFIX) {
      fresh = true;
      if (!child_failed) {
        starts_word = state->command_start = state->word_boundary = false;
        state->prefix_open = state->prefix_assigned = frame->prefix_assignment;
        state->previous_pipe = false;
      } else {
        child_failed = false;
        starts_word = state->starts_word_before_child;
        in_case_body = state->case_count &&
                       state->case_depth[state->case_count - 1] == state->depth;
        goto after_prefix_word;
      }
    }
    if (child_failed) {
      child_failed = false;
      starts_word = state->starts_word_before_child;
      if (frame->pending == SHELL_SCAN_ARITHMETIC_COMMAND) {
        state->depth++;
        if (!state->array_depth && !starts_word &&
            shell_source_compound_array_open(input, length, position))
          state->array_depth = state->depth;
        continue;
      }
      goto after_extglob;
    }
    SHELL_SOURCE_DELIMITER_SCAN(input, position);
    if (frame->entry_epoch != shell_source_scan_limit_epoch ||
        shell_source_work_exhausted())
      return SHELL_SCAN_INCOMPLETE;
    state->word_boundary = shell_source_word_separator(c);
    if (state->array_depth && starts_word && c == '[') {
      /* The compound-assignment lexer frames an element-leading bracket
       * even if it is not followed by '='. Its interior is never outer
       * array/list punctuation. */
      state->word_boundary = false;
      return shell_source_scan_suspend(frame, SHELL_SCAN_ARRAY, position,
                                       position);
    }
    if (!pattern && !state->array_depth) {
      if (c != '\n' && !shell_source_blank((unsigned char)c) &&
          !shell_source_comment_starts(c, starts_word) &&
          !(c == '\\' && position + 1 < length && input[position + 1] == '\n'))
        state->previous_pipe = false;
      in_case_body = state->case_count &&
                     state->case_depth[state->case_count - 1] == state->depth;
      if (state->case_arm_pending) {
        /* Skip a horizontal/continuation run once. If it reaches a
         * declaration LF, let the ordinary document handler consume it. */
        size_t next =
            shell_source_skip_inline_continuations(input, length, position);
        if (state->pending_count && next != position &&
            (next == length || input[next] == '\n' || input[next] == '#')) {
          position = next - 1;
          state->word_boundary = true;
          continue;
        }
        if (!state->pending_count ||
            (next < length && input[next] != '\n' && input[next] != '#')) {
          shell_source_case_arm_boundary_t boundary =
              shell_source_case_arm_begin(input, length, position, &state->arm);
          if (boundary == SHELL_SOURCE_CASE_ARM_UNFRAMED) {
            size_t start = state->arm.patterns_start;
            if (start == length || input[start] == '#')
              return SHELL_SCAN_INCOMPLETE;
            state->phase = SHELL_PARENS_CASE_PATTERN;
            state->word_start = start;
            return shell_source_scan_suspend(frame, SHELL_SCAN_PATTERN_WORD,
                                             start, start);
          }
          if (boundary != SHELL_SOURCE_CASE_ARM_END)
            return SHELL_SCAN_INCOMPLETE;
          state->case_count--;
          position = state->arm.end - 1;
          state->case_arm_pending = false;
          state->command_start = state->word_boundary = true;
          state->prefix_assigned = false;
          state->time_allowed = true;
          state->previous_pipe = false;
          continue;
        }
      }
      if (state->conditional && starts_word && c == ']' &&
          shell_source_match_plain_word(input, length, position, "]]", 2,
                                        &keyword_end)) {
        state->conditional = false;
        position = keyword_end - 1;
        state->command_start = state->word_boundary = false;
        continue;
      }
      if (!state->conditional && state->command_start && starts_word) {
        if (c == '[' && shell_source_match_plain_word(input, length, position,
                                                      "[[", 2, &keyword_end)) {
          state->conditional = true;
          position = keyword_end - 1;
          state->prefix_open = state->command_start = state->word_boundary =
              false;
          continue;
        }
        if (in_case_body && c == 'e' &&
            shell_source_match_plain_word(input, length, position, "esac", 4,
                                          &keyword_end)) {
          state->case_count--;
          position = keyword_end - 1;
          state->word_boundary = false;
          continue;
        }
        if ((c == 'f' &&
             shell_source_match_plain_word(input, length, position, "for", 3,
                                           &keyword_end)) ||
            (c == 's' &&
             shell_source_match_plain_word(input, length, position, "select", 6,
                                           &keyword_end))) {
          size_t word = shell_source_skip_inline_continuations(input, length,
                                                               keyword_end);
          if (word < length && input[word] != '#') {
            state->phase = SHELL_PARENS_FOR_WORD;
            state->keyword_end = keyword_end;
            return shell_source_scan_suspend(frame, SHELL_SCAN_WORD, word,
                                             word);
          }
        }
        if (c == 'c' &&
            shell_source_match_plain_word(input, length, position, "coproc", 6,
                                          &keyword_end)) {
          size_t start = shell_source_skip_inline_continuations(input, length,
                                                                keyword_end);
          if (start < length &&
              (input[start] == ';' || input[start] == '|' ||
               input[start] == '&' || input[start] == '\n' ||
               input[start] == '#' ||
               shell_source_compound_command_start(input, length, start))) {
            position = start - 1;
            state->word_boundary = true;
            state->time_allowed = false;
            continue;
          }
          if (start < length) {
            size_t prefix_end =
                shell_source_prefix_identifier_end(input, length, start);
            bool prefix = false;
            if (prefix_end > start && prefix_end < length) {
              if (input[prefix_end] == '[') {
                prefix = true;
              } else {
                prefix_end = shell_source_skip_escaped_line_endings(
                    input, length, prefix_end);
                if (prefix_end < length && input[prefix_end] == '+')
                  prefix_end =
                      shell_source_logical_following(input, length, prefix_end);
                prefix = prefix_end < length && input[prefix_end] == '=';
              }
            }
            state->phase =
                prefix ? SHELL_PARENS_COPROC_PREFIX : SHELL_PARENS_COPROC_WORD;
            state->word_start = start;
            state->keyword_end = keyword_end;
            frame->prefix_assignment = false;
            return shell_source_scan_suspend(
                frame, prefix ? SHELL_SCAN_PREFIX : SHELL_SCAN_WORD, start,
                start);
          }
        }
        if (c == 'f' &&
            shell_source_match_plain_word(input, length, position, "function",
                                          8, &keyword_end)) {
          size_t start = shell_source_skip_inline_continuations(input, length,
                                                                keyword_end);
          if (start < length && input[start] != '#') {
            state->phase = SHELL_PARENS_FUNCTION_WORD;
            state->word_start = start;
            state->keyword_end = keyword_end;
            return shell_source_scan_suspend(frame, SHELL_SCAN_WORD, start,
                                             start);
          }
        }
        if (c == 'c' && shell_source_match_plain_word(
                            input, length, position, "case", 4, &keyword_end)) {
          if (state->case_count == SHELL_MAX_GROUPS) {
            shell_source_scan_refuse();
            return SHELL_SCAN_INCOMPLETE;
          }
          size_t selector = shell_source_skip_inline_continuations(
              input, length, keyword_end);
          if (selector == length || input[selector] == '#')
            return SHELL_SCAN_INCOMPLETE;
          state->phase = SHELL_PARENS_CASE_SELECTOR;
          state->word_start = selector;
          return shell_source_scan_suspend(frame, SHELL_SCAN_PATTERN_WORD,
                                           selector, selector);
        }
        if (c == '!' || c == 't') {
          shell_source_pipeline_prefix_t prefix =
              shell_source_parse_pipeline_prefix_context(
                  input, position, length, state->time_allowed);
          if (prefix.valid && prefix.has_modifier) {
            position = prefix.stage_start - 1;
            state->word_boundary = true;
            continue;
          }
        }
        static const char *const list_openers[] = {
            "{",     "if", "then", "elif", "else", "while",
            "until", "do", "fi",   "}",    "done"};
        size_t list_after = position;
        for (size_t i = 0; i < sizeof(list_openers) / sizeof(*list_openers);
             i++) {
          const char *word = list_openers[i];
          if (c == word[0] &&
              shell_source_match_plain_word(input, length, position, word,
                                            strlen(word), &list_after))
            break;
        }
        if (list_after != position) {
          position = list_after - 1;
          state->word_boundary = false;
          state->time_allowed = true;
          state->previous_pipe = false;
          continue;
        }
      }
      if (!state->conditional && starts_word &&
          (state->prefix_open || state->command_start)) {
        shell_lex_redirect_t redirect;
        if (shell_source_redirect_at(input, position, length, &redirect)) {
          if (redirect.type == SHELL_TOKEN_HEREDOC)
            return shell_source_paren_document(input, length, frame, state,
                                               redirect.operator_end,
                                               SHELL_PARENS_HEREDOC_PREFIX);
          size_t operand = shell_source_skip_inline_continuations(
              input, length, redirect.operator_end);
          if (operand < length && input[operand] != '#') {
            if (redirect.duplicate) {
              size_t close =
                  shell_source_redirect_close_end(input, operand, length);
              if (close != operand) {
                position = close - 1;
                state->command_start = false;
                state->prefix_open = !state->prefix_assigned;
                state->word_boundary = true;
                continue;
              }
            }
            size_t tail = operand;
            bool contextual_subscript =
                !state->command_start && !state->prefix_assigned &&
                redirect.type == SHELL_TOKEN_REDIRECT_BOTH_APPEND;
            if (contextual_subscript) {
              size_t open =
                  shell_source_prefix_identifier_end(input, length, operand);
              if (open > operand && open < length && input[open] == '[') {
                state->phase = SHELL_PARENS_REDIRECT_ARRAY;
                state->word_start = operand;
                return shell_source_scan_suspend(frame, SHELL_SCAN_ARRAY, open,
                                                 open);
              }
            }
            state->phase = SHELL_PARENS_REDIRECT_WORD;
            state->word_start = operand;
            return shell_source_scan_suspend(frame, SHELL_SCAN_WORD, tail,
                                             tail);
          }
        }
        state->starts_word_before_child = starts_word;
        frame->prefix_assignment = false;
        return shell_source_scan_suspend(frame, SHELL_SCAN_PREFIX, position,
                                         position);
      }
    after_prefix_word:
      if (!state->conditional && in_case_body && c == ';' &&
          (shell_source_match_logical_punctuation(input, length, position,
                                                  ";;&", &keyword_end) ||
           shell_source_match_logical_punctuation(input, length, position, ";;",
                                                  &keyword_end) ||
           shell_source_match_logical_punctuation(input, length, position, ";&",
                                                  &keyword_end))) {
        position = keyword_end - 1;
        state->case_arm_pending = true;
        state->command_start = state->word_boundary = true;
        state->prefix_assigned = false;
        state->time_allowed = true;
        state->previous_pipe = false;
        continue;
      }
      if (c == '&' && shell_source_match_logical_punctuation(
                          input, length, position, "&>", &keyword_end)) {
        position = keyword_end - 1;
        state->command_start = state->prefix_open = false;
        state->word_boundary = true;
        continue;
      }
      if (!state->conditional && c == '|') {
        size_t pipe_after;
        bool logical_or = shell_source_match_logical_punctuation(
            input, length, position, "||", &pipe_after);
        bool pipe_both =
            !logical_or && shell_source_match_logical_punctuation(
                               input, length, position, "|&", &pipe_after);
        if (logical_or || pipe_both)
          position = pipe_after - 1;
        state->time_allowed = logical_or;
        state->previous_pipe = !logical_or && !pipe_both;
        state->command_start = state->prefix_open = state->word_boundary = true;
        state->prefix_assigned = false;
        continue;
      }
      if (!shell_source_blank((unsigned char)c) &&
          !(c == '\\' && position + 1 < length &&
            input[position + 1] == '\n')) {
        state->prefix_open = state->command_start = c == '(' || c == ')' ||
                                                    c == '\n' || c == ';' ||
                                                    c == '|' || c == '&';
        if (state->prefix_open) {
          state->prefix_assigned = false;
          state->time_allowed = c != '\n' || !state->previous_pipe;
          state->previous_pipe = false;
        }
      }
    }
    if (c == '\\' && position + 1 < length) {
      size_t continued =
          shell_source_skip_escaped_line_endings(input, length, position);
      if (continued != position) {
        state->word_boundary = starts_word;
        position = continued - 1;
        continue;
      }
      position++;
      continue;
    }
    if (shell_source_extglob_open(input, length, position, &open)) {
      state->starts_word_before_child = starts_word;
      return shell_source_scan_suspend(frame, SHELL_SCAN_EXTGLOB, position,
                                       open);
    }
  after_extglob:
    if (shell_source_skip_pid_parameter(input, length, position, &pid_after)) {
      position = pid_after - 1;
    } else if (c == '$' && shell_source_logical_next_is(input, length, position,
                                                        '\'', NULL)) {
      size_t quoted = 0;
      if (!shell_source_skip_complete_ansi_c_quote(input, length, position,
                                                   &quoted))
        return SHELL_SCAN_INCOMPLETE;
      position = quoted - 1;
    } else if (c == '"') {
      return shell_source_scan_suspend(frame, SHELL_SCAN_DOUBLE_QUOTE, position,
                                       position);
    } else if (c == '\'') {
      size_t quoted = 0;
      if (!shell_source_skip_complete_literal_quote(input, length, position, c,
                                                    &quoted))
        return SHELL_SCAN_INCOMPLETE;
      position = quoted - 1;
    } else if (c == '`') {
      size_t quoted = 0;
      if (!shell_source_skip_complete_backtick(input, length, position,
                                               &quoted))
        return SHELL_SCAN_INCOMPLETE;
      position = quoted - 1;
    } else if (!pattern && shell_source_comment_starts(c, starts_word)) {
      /* Leave a newline visible for deferred heredoc-body processing. */
      size_t line_end = shell_source_line_end(input, length, position);
      position = line_end == length ? length - 1 : line_end - 1;
    } else if (c == '$' && shell_source_logical_next_is(input, length, position,
                                                        '[', &open)) {
      return shell_source_scan_suspend(frame, SHELL_SCAN_ARRAY, position, open);
    } else if (c == '$' && shell_source_dollar_arithmetic_open(
                               input, length, position, NULL)) {
      return shell_source_scan_suspend(frame, SHELL_SCAN_FRAMED_ARITHMETIC,
                                       position, position);
    } else if (c == '$' && shell_source_logical_next_is(input, length, position,
                                                        '{', NULL)) {
      return shell_source_scan_suspend(frame, SHELL_SCAN_PARAMETER, position,
                                       position);
    } else if ((c == '$' || c == '<' || c == '>')) {
      size_t close_after = 0;
      if (!pattern && (c == '<' || c == '>') &&
          shell_source_descriptor_close_after(input, length, position,
                                              &close_after)) {
        position = close_after - 1;
        state->word_boundary = true;
        continue;
      }
      size_t open = 0;
      bool substitution = c == '$' ? shell_source_dollar_parentheses_open(
                                         input, length, position, &open)
                                   : shell_source_process_substitution_open(
                                         input, length, position, &open);
      if (substitution) {
        state->word_boundary = false;
        return shell_source_scan_suspend(frame, SHELL_SCAN_PARENS, position,
                                         open);
      }
      if (!pattern && c != '$') {
        size_t next = shell_source_logical_following(input, length, position);
        if (next < length &&
            (input[next] == '&' || (c == '>' && input[next] == '|'))) {
          position = next;
          state->word_boundary = true;
          continue;
        }
      }
      if (c != '<' || pattern)
        continue;
      size_t operator_after = 0;
      if (shell_source_match_logical_punctuation(input, length, position, "<<<",
                                                 &operator_after)) {
        position = operator_after - 1;
      } else if (shell_source_match_logical_punctuation(
                     input, length, position, "<<", &operator_after)) {
        return shell_source_paren_document(input, length, frame, state,
                                           operator_after,
                                           SHELL_PARENS_HEREDOC_INLINE);
      }
    } else if (c == '\n' && state->pending_count > 0) {
      size_t line = 0;
      if (!shell_source_skip_pending_heredoc_bodies(
              input, length, position + 1, state->pending, state->pending_count,
              &line))
        return SHELL_SCAN_INCOMPLETE;
      state->pending_count = 0;
      position = line - 1;
    } else if (c == '(') {
      if (!pattern &&
          shell_source_logical_next_is(input, length, position, '(', NULL)) {
        state->starts_word_before_child = starts_word;
        return shell_source_scan_suspend(frame, SHELL_SCAN_ARITHMETIC_COMMAND,
                                         position, position);
      }
      state->depth++;
      /* Compound assignment parentheses enclose words, not command lists.
       * Executable substitutions in their elements still use this framer. */
      if (!pattern && !state->array_depth && !starts_word &&
          shell_source_compound_array_open(input, length, position))
        state->array_depth = state->depth;
    } else if (c == ')') {
      if (state->case_count &&
          state->case_depth[state->case_count - 1] == state->depth)
        return SHELL_SCAN_INCOMPLETE;
      if (state->array_depth == state->depth) {
        state->array_depth = 0;
        /* An adjacent '#' after a compound assignment is word data, not
         * a comment. A real separating blank can reopen the word boundary. */
        state->word_boundary = state->command_start = state->prefix_open =
            false;
      }
      state->depth--;
    }
  }
  if (state->depth != 0 ||
      frame->entry_epoch != shell_source_scan_limit_epoch ||
      shell_source_work_exhausted())
    return SHELL_SCAN_INCOMPLETE;
  *after = position;
  return SHELL_SCAN_COMPLETE;
}

static inline bool shell_source_find_parentheses_cached(const char *input,
                                                        size_t length,
                                                        size_t position,
                                                        size_t *after,
                                                        bool pattern) {
  return shell_source_scan_frames(input, length, position, after,
                                  pattern ? SHELL_SCAN_EXTGLOB
                                          : SHELL_SCAN_PARENS) ==
         SHELL_SCAN_COMPLETE;
}

static inline bool shell_source_find_balanced_parentheses(const char *input,
                                                          size_t length,
                                                          size_t position,
                                                          size_t *after) {
  return shell_source_find_parentheses_cached(input, length, position, after,
                                              false);
}

static inline size_t shell_source_skip_balanced_parentheses(const char *input,
                                                            size_t length,
                                                            size_t position) {
  size_t after = 0;
  return shell_source_find_balanced_parentheses(input, length, position, &after)
             ? after
             : length;
}

/* Skip an array subscript beginning at an opening `[`. Array expressions are
 * not evaluated by Shellsplit, but their structural delimiters must still be
 * recognized accurately. Quotes and complete parameter, arithmetic, command,
 * and process substitutions own their delimiters; their `[` and `]` bytes
 * cannot affect the enclosing subscript. Unfinished scopes fail this candidate
 * without exposing their interior as outer list syntax. Successful boundaries
 * are reusable within their span; unfinished facts belong to the received EOF.
 * input supplies length immutable bytes; position identifies a known opening
 * `[` in the active workspace's source view, and after is a required writable
 * offset. The span helper below also accepts an empty span as no match. */
static inline SHELL_NONNULL(1, 3, 6) shell_source_scan_step_t
    shell_source_scan_array_frame(const char *input, size_t length,
                                  shell_source_scan_frame_t *frame, bool fresh,
                                  bool child_failed, size_t *after) {
  uintptr_t end = (uintptr_t)(input + length);
  size_t position = frame->cursor, pid_after = 0;
  shell_source_array_boundary_t *top;
  if (fresh) {
    shell_source_array_boundary_t *root =
        shell_source_array_boundary(input + frame->start);
    if (!root)
      return SHELL_SCAN_INCOMPLETE;
    if (root->after && root->after <= end) {
      if (root->height > SHELL_MAX_SUBCOMMANDS - shell_source_scan_depth) {
        shell_source_scan_refuse();
        return SHELL_SCAN_INCOMPLETE;
      }
      shell_source_scan_child(root->height);
      *after = root->after - (uintptr_t)input;
      return SHELL_SCAN_COMPLETE;
    }
    if (root->failed_end == end &&
        root->failed_height <=
            SHELL_MAX_SUBCOMMANDS - shell_source_scan_depth) {
      shell_source_scan_child(root->failed_height);
      return SHELL_SCAN_INCOMPLETE;
    }
    root->parent = NULL;
    root->walk_height = 0;
    top = root;
    shell_source_scan_returned_height = 0;
  } else {
    top = (shell_source_array_boundary_t *)frame->state;
    if (child_failed)
      goto unfinished;
    if (top->walk_height < shell_source_scan_returned_height)
      top->walk_height = shell_source_scan_returned_height;
  }
  for (; position < length; position++) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return SHELL_SCAN_INCOMPLETE;
    char c = input[position];
    shell_source_scan_returned_height = 0;
    if (c == '\\' && position + 1 < length) {
      size_t continued =
          shell_source_skip_escaped_line_endings(input, length, position);
      if (continued != position) {
        position = continued - 1;
        continue;
      }
      position++;
    } else if (c == '$' && shell_source_logical_next_is(input, length, position,
                                                        '\'', NULL)) {
      size_t quoted = 0;
      if (!shell_source_skip_complete_ansi_c_quote(input, length, position,
                                                   &quoted))
        goto unfinished;
      position = quoted - 1;
    } else if (c == '"') {
      frame->state = top;
      return shell_source_scan_suspend(frame, SHELL_SCAN_DOUBLE_QUOTE, position,
                                       position);
    } else if (c == '\'' || c == '`') {
      size_t quoted = 0;
      if (!shell_source_skip_complete_literal_quote(input, length, position, c,
                                                    &quoted))
        goto unfinished;
      position = quoted - 1;
    } else if (shell_source_skip_pid_parameter(input, length, position,
                                               &pid_after)) {
      position = pid_after - 1;
    } else if (c == '$' && shell_source_logical_next_is(input, length, position,
                                                        '{', NULL)) {
      frame->state = top;
      return shell_source_scan_suspend(frame, SHELL_SCAN_PARAMETER, position,
                                       position);
    } else if (c == '$' && shell_source_dollar_arithmetic_open(
                               input, length, position, NULL)) {
      frame->state = top;
      return shell_source_scan_suspend(frame, SHELL_SCAN_FRAMED_ARITHMETIC,
                                       position, position);
    } else if (c == '$' || c == '<' || c == '>') {
      size_t substitution_open = 0;
      bool substitution =
          c == '$'
              ? shell_source_dollar_parentheses_open(input, length, position,
                                                     &substitution_open)
              : shell_source_process_substitution_open(input, length, position,
                                                       &substitution_open);
      if (!substitution)
        continue;
      frame->state = top;
      return shell_source_scan_suspend(frame, SHELL_SCAN_PARENS, position,
                                       substitution_open);
    } else if (c == '[') {
      shell_source_array_boundary_t *child =
          shell_source_array_boundary(input + position);
      if (!child)
        goto unfinished;
      if (child->after && child->after <= end) {
        if (child->height > SHELL_MAX_SUBCOMMANDS - shell_source_scan_depth) {
          shell_source_scan_refuse();
          goto unfinished;
        }
        shell_source_scan_child(child->height);
        position = child->after - (uintptr_t)input - 1;
      } else if (child->failed_end == end &&
                 child->failed_height <=
                     SHELL_MAX_SUBCOMMANDS - shell_source_scan_depth) {
        shell_source_scan_child(child->failed_height);
        goto unfinished;
      } else {
        child->walk_height = 0;
        child->parent = top;
        top = child;
      }
    } else if (c == ']') {
      top->after = (uintptr_t)(input + position + 1);
      size_t height = top->height = top->walk_height;
      top = top->parent;
      if (!top) {
        shell_source_scan_child(height);
        *after = position + 1;
        return SHELL_SCAN_COMPLETE;
      }
      if (top->walk_height < height)
        top->walk_height = height;
    }
    if (top->walk_height < shell_source_scan_returned_height)
      top->walk_height = shell_source_scan_returned_height;
  }
unfinished:
  /* A resource refusal is a budget fact, not a missing source delimiter.
   * A later replay can restore earlier limits, so never cache that failure. */
  if (frame->entry_epoch == shell_source_scan_limit_epoch &&
      !shell_source_work_exhausted() && !shell_source_scratch_exhausted() &&
      !shell_source_structural_exhausted()) {
    if (top->walk_height < shell_source_scan_returned_height)
      top->walk_height = shell_source_scan_returned_height;
    while (top) {
      top->failed_end = end;
      top->failed_height = top->walk_height;
      if (top->parent && top->parent->walk_height < top->walk_height)
        top->parent->walk_height = top->walk_height;
      if (!top->parent) {
        shell_source_scan_child(top->failed_height);
        break;
      }
      top = top->parent;
    }
  }
  return SHELL_SCAN_INCOMPLETE;
}

static inline bool shell_source_skip_array_subscript(const char *input,
                                                     size_t length,
                                                     size_t position,
                                                     size_t *after) {
  return shell_source_scan_frames(input, length, position, after,
                                  SHELL_SCAN_ARRAY) == SHELL_SCAN_COMPLETE;
}

/* Return the opener of a possible command-word subscript, or length. */
static inline size_t shell_source_word_subscript_open(const char *input,
                                                      size_t length,
                                                      size_t start) {
  size_t position = shell_source_prefix_identifier_end(input, length, start);
  return position != start && position < length && input[position] == '['
             ? position
             : length;
}

/* Bash reads an identifier directly followed by a complete `[...]` subscript as
 * part of one word wherever an assignment is acceptable (a command word, or
 * after assignment words), whether or not `=` follows: blanks and shell
 * operators inside the brackets do not end the word, so `a[;] x` is the command
 * `a[;]` with one argument. Only that first subscript counts; `start` is a word
 * start. Raw newlines inside that first bracketed word are members of the
 * subscript too; they do not become outer list separators. On success `open`
 * is the `[` and `after` the byte past its `]`. Both
 * outputs are required. */
static inline SHELL_NONNULL(4, 5) bool shell_source_word_subscript(
    const char *input, size_t length, size_t start, size_t *open,
    size_t *after) {
  size_t position = shell_source_word_subscript_open(input, length, start);
  if (position == length ||
      !shell_source_skip_array_subscript(input, length, position, after))
    return false;
  *open = position;
  return true;
}

/* An already framed word needs a contextual subscript boundary only when
 * ordinary word scanning would treat a byte as a separator. Do not prepare
 * the persistent array index for plain bracket patterns or incomplete
 * ordinary argument brackets. The lexer owns the word's actual boundary. */
static inline SHELL_NONNULL(
    4, 5) bool shell_source_word_subscript_with_separators(const char *input,
                                                           size_t length,
                                                           size_t start,
                                                           size_t *open,
                                                           size_t *after) {
  size_t position = shell_source_word_subscript_open(input, length, start);
  if (position == length)
    return false;
  for (size_t cursor = position + 1; cursor < length; ++cursor) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return false;
    unsigned char byte = (unsigned char)input[cursor];
    if (shell_source_space(byte) || (byte && strchr("|&;<>()", byte))) {
      /* Protected separators (or separators inside a nested expansion) do
       * not require contextual framing of this already bounded word. */
      size_t ordinary_end;
      if (shell_source_skip_shell_word(input, length, start, &ordinary_end) &&
          ordinary_end == length)
        return false;
      if (!shell_source_skip_array_subscript(input, length, position, after))
        return false;
      *open = position;
      return true;
    }
  }
  return false;
}

/* Inside a command-word subscript found by shell_source_word_subscript, blanks
 * and shell operators are bracket members of the word's glob pattern, not word
 * ends. `open` and `after` are zero when the word has no such subscript. */
static inline bool shell_source_subscript_member(size_t position, size_t open,
                                                 size_t after,
                                                 unsigned char byte) {
  return position > open && position < after &&
         (shell_source_space(byte) || (byte != 0 && strchr("|&;<>()", byte)));
}

/* Identify the array-only form of a braced parameter expansion.  A bracket
 * elsewhere in `${parameter-word}` is normally a pattern, not an array
 * subscript, so callers must not use a raw `[` search for this distinction. */
/* Same source-span contract as the subscript skipper. Both output offsets
 * are required, distinct writable destinations. */
static inline SHELL_NONNULL(
    4,
    5) bool shell_source_find_parameter_array_subscript(const char *input,
                                                        size_t length,
                                                        size_t position,
                                                        size_t *after,
                                                        size_t
                                                            *subscript_start) {
  if (position >= length || input[position] != '$')
    return false;

  *subscript_start = 0;
  size_t cursor = shell_source_logical_following(input, length, position);
  if (cursor >= length || input[cursor] != '{')
    return false;
  cursor = shell_source_logical_following(input, length, cursor);
  if (cursor < length && (input[cursor] == '#' || input[cursor] == '!'))
    cursor = shell_source_logical_following(input, length, cursor);
  size_t name_end = shell_source_prefix_identifier_end(input, length, cursor);
  if (name_end == cursor)
    return false;
  cursor = name_end;
  if (cursor >= length || input[cursor] != '[')
    return false;

  *subscript_start = cursor;
  return shell_source_skip_array_subscript(input, length, cursor, after);
}

/* A braced parameter starts with one parameter selector, not an arbitrary
 * shell word. Parse that selector before scanning an optional parameter word:
 * `${name:-${fallback}}` and `${name#x${suffix}}` are valid, whereas
 * `${name${suffix}}`, `${name$other}`, and `${name.other}` are not. This is
 * structural validation only; callers retain responsibility for rejecting
 * syntactically valid but unsupported array semantics. */
static inline bool shell_source_parameter_is_special(unsigned char c) {
  return c == '#' || c == '?' || c == '$' || c == '!' || c == '@' || c == '*' ||
         c == '-';
}

typedef enum {
  SHELL_SOURCE_PARAMETER_COMPLETE,
  SHELL_SOURCE_PARAMETER_INCOMPLETE,
  SHELL_SOURCE_PARAMETER_MALFORMED,
} shell_source_parameter_status_t;

/* At a selector boundary, a final backslash can still acquire a continuation
 * LF. Other invalid bytes cannot be repaired by appending. position <= length;
 * input supplies that immutable span, including at zero length. */
static inline SHELL_NONNULL(1) bool shell_source_parameter_at_eof(
    const char *input, size_t length, size_t position) {
  return position >= length ||
         (input[position] == '\\' && position + 1 == length);
}

/* Consume a scalar base on a forward cursor. Required position is in
 * [0,length] and receives the consumed/terminal offset for every status.
 * COMPLETE means one base, not a complete enclosing ${...} expansion.
 * Resource refusal is MALFORMED with the last inspected boundary; the
 * sticky resource status distinguishes it from malformed syntax. */
static inline SHELL_NONNULL(1, 3) shell_source_parameter_status_t
    shell_source_skip_parameter_base(const char *input, size_t length,
                                     size_t *position) {
  size_t cursor = *position;
  size_t next = shell_source_skip_escaped_line_endings(input, length, cursor);
  if (shell_source_work_exhausted())
    goto refused;
  cursor = next;
  if (shell_source_parameter_at_eof(input, length, cursor)) {
    *position = cursor;
    return SHELL_SOURCE_PARAMETER_INCOMPLETE;
  }
  SHELL_SOURCE_WORD_SCAN(1);
  if (shell_source_work_exhausted())
    goto refused;
  unsigned char c = (unsigned char)input[cursor];
  bool numeric = shell_ascii_digit(c);
  if (numeric || shell_ascii_alpha(c) || c == '_') {
    cursor++;
    while (cursor < length) {
      next = shell_source_skip_escaped_line_endings(input, length, cursor);
      if (shell_source_work_exhausted())
        goto refused;
      cursor = next;
      if (cursor >= length)
        break;
      SHELL_SOURCE_WORD_SCAN(1);
      if (shell_source_work_exhausted())
        goto refused;
      c = (unsigned char)input[cursor];
      if (numeric ? !shell_ascii_digit(c) : !(shell_ascii_alnum(c) || c == '_'))
        break;
      cursor++;
    }
  } else if (shell_source_parameter_is_special(c)) {
    cursor++;
  } else {
    *position = cursor;
    return SHELL_SOURCE_PARAMETER_MALFORMED;
  }

  *position = cursor;
  return cursor < length && shell_source_parameter_at_eof(input, length, cursor)
             ? SHELL_SOURCE_PARAMETER_INCOMPLETE
             : SHELL_SOURCE_PARAMETER_COMPLETE;

refused:
  *position = cursor;
  return SHELL_SOURCE_PARAMETER_MALFORMED;
}

static inline bool shell_source_parameter_indirect_target(unsigned char c) {
  return shell_ascii_alpha(c) || shell_ascii_digit(c) || c == '_' || c == '#' ||
         c == '?' || c == '@' || c == '*';
}

/* Recognize the scalar selector after `${` and report any length or
 * indirection prefix. The word walker consumes subscripts separately.
 * Input and outputs are distinct, position <= length, and after retains
 * forward progress on every status. */
static SHELL_NONNULL(1, 4, 5, 6) inline shell_source_parameter_status_t
    shell_source_skip_parameter_head(const char *input, size_t length,
                                     size_t position, size_t *after,
                                     bool *indirect, bool *length_operator) {
  *indirect = false;
  *length_operator = false;
  position = shell_source_skip_escaped_line_endings(input, length, position);
  *after = position;
  if (shell_source_work_exhausted())
    return SHELL_SOURCE_PARAMETER_MALFORMED;
  if (shell_source_parameter_at_eof(input, length, position))
    return SHELL_SOURCE_PARAMETER_INCOMPLETE;
  if (input[position] == '#') {
    size_t next = shell_source_logical_following(input, length, position);
    *after = next;
    if (shell_source_work_exhausted())
      return SHELL_SOURCE_PARAMETER_MALFORMED;
    if (shell_source_parameter_at_eof(input, length, next))
      return SHELL_SOURCE_PARAMETER_INCOMPLETE;
    if (input[next] == '}') {
      *after = next;
      return SHELL_SOURCE_PARAMETER_COMPLETE;
    }
    /* A special length target has not committed to an operator on $#
     * until a non-closer byte arrives. Preserve the appendable ${#X} form
     * even when X cannot be an operator. */
    unsigned char target = (unsigned char)input[next];
    bool is_length =
        shell_ascii_alpha(target) || shell_ascii_digit(target) || target == '_';
    if (shell_source_parameter_is_special(target)) {
      size_t following = shell_source_logical_following(input, length, next);
      if (shell_source_work_exhausted())
        return SHELL_SOURCE_PARAMETER_MALFORMED;
      if (shell_source_parameter_at_eof(input, length, following)) {
        *after = following;
        return SHELL_SOURCE_PARAMETER_INCOMPLETE;
      }
      is_length = input[following] == '}';
    }
    if (is_length) {
      position = next;
      *length_operator = true;
    }
  } else if (input[position] == '!') {
    size_t next = shell_source_logical_following(input, length, position);
    *after = next;
    if (shell_source_work_exhausted())
      return SHELL_SOURCE_PARAMETER_MALFORMED;
    if (shell_source_parameter_at_eof(input, length, next))
      return SHELL_SOURCE_PARAMETER_INCOMPLETE;
    if (input[next] == '}') {
      *after = next;
      return SHELL_SOURCE_PARAMETER_COMPLETE;
    }
    /* `!` starts indirection only for Bash's legal indirect targets. For any
     * other following byte it remains the special `$!` selector and that byte
     * is parsed as the parameter operator. */
    if (shell_source_parameter_indirect_target((unsigned char)input[next])) {
      position = next;
      *indirect = true;
    }
  }

  shell_source_parameter_status_t status =
      shell_source_skip_parameter_base(input, length, &position);
  *after = position;
  return status;
}

/* input supplies length immutable bytes (NULL only for length zero),
 * position <= length, and after is required distinct writable storage.
 * No match leaves after unchanged. */
static inline SHELL_NONNULL(1) size_t
    shell_source_parameter_selector_tail(const char *input, size_t length,
                                         size_t position, bool indirect) {
  position = shell_source_skip_escaped_line_endings(input, length, position);

  /* A final '*' or '@' belongs to name enumeration. An '@' followed by a
   * transformation code belongs to the operator, as in `${!name@Q}`. */
  if (indirect && position < length &&
      (input[position] == '*' || input[position] == '@')) {
    size_t suffix_after =
        shell_source_logical_following(input, length, position);
    if (suffix_after < length && input[suffix_after] == '}')
      position = suffix_after;
  }

  return position;
}

static inline SHELL_NONNULL(4) shell_source_parameter_status_t
    shell_source_frame_parameter_selector(const char *input, size_t length,
                                          size_t position, size_t *after) {
  if (position >= length)
    return SHELL_SOURCE_PARAMETER_INCOMPLETE;
  bool indirect, length_operator;
  shell_source_parameter_status_t status = shell_source_skip_parameter_head(
      input, length, position, &position, &indirect, &length_operator);
  if (status != SHELL_SOURCE_PARAMETER_COMPLETE)
    return status;
  position = shell_source_skip_escaped_line_endings(input, length, position);
  if (position < length && input[position] == '[') {
    size_t subscript_after = 0;
    if (!shell_source_skip_array_subscript(input, length, position,
                                           &subscript_after))
      return shell_source_work_exhausted() ? SHELL_SOURCE_PARAMETER_MALFORMED
                                           : SHELL_SOURCE_PARAMETER_INCOMPLETE;
    position = subscript_after;
  }

  position =
      shell_source_parameter_selector_tail(input, length, position, indirect);
  if (shell_source_work_exhausted())
    return SHELL_SOURCE_PARAMETER_MALFORMED;

  *after = position;
  return SHELL_SOURCE_PARAMETER_COMPLETE;
}

static inline SHELL_NONNULL(4) bool shell_source_skip_parameter_selector(
    const char *input, size_t length, size_t position, size_t *after) {
  return shell_source_frame_parameter_selector(
             input, length, position, after) == SHELL_SOURCE_PARAMETER_COMPLETE;
}

/* Recognize the structural operators that introduce a parameter word. The
 * scanner does not evaluate those operators; its only job is to know when
 * nested shell syntax belongs to the operand rather than the selector. */
static inline bool shell_source_parameter_word_operator(const char *input,
                                                        size_t length,
                                                        size_t position,
                                                        size_t *word_start) {
  if (!input || !word_start || position >= length)
    return false;

  position = shell_source_skip_escaped_line_endings(input, length, position);
  if (position >= length)
    return false;
  char op = input[position++];
  position = shell_source_skip_escaped_line_endings(input, length, position);
  switch (op) {
  case ':':
    if (position < length &&
        (input[position] == '-' || input[position] == '=' ||
         input[position] == '+' || input[position] == '?')) {
      position++;
      position =
          shell_source_skip_escaped_line_endings(input, length, position);
    }
    break;
  case '#':
  case '%':
  case '^':
  case ',':
    if (position < length && input[position] == op) {
      position++;
      position =
          shell_source_skip_escaped_line_endings(input, length, position);
    }
    break;
  case '/':
    if (position < length &&
        (input[position] == '/' || input[position] == '#' ||
         input[position] == '%')) {
      position++;
      position =
          shell_source_skip_escaped_line_endings(input, length, position);
    }
    break;
  case '-':
  case '=':
  case '+':
  case '?':
  case '@':
    break;
  default:
    return false;
  }

  /* Logical continuation probes return the span end on work refusal. That
   * sentinel is not the beginning of a parameter operand. */
  if (shell_source_work_exhausted())
    return false;
  *word_start = position;
  return true;
}

typedef enum {
  SHELL_SOURCE_PARAMETER_WORD,
  SHELL_SOURCE_PARAMETER_PATTERN,
  SHELL_SOURCE_PARAMETER_SUBSTRING,
} shell_source_parameter_operand_t;

/* position names a recognized parameter operator. Its immediate logical
 * successor distinguishes :- from : -1; whitespace is significant here. */
static SHELL_NONNULL(1) inline shell_source_parameter_operand_t
    shell_source_parameter_operand(const char *input, size_t length,
                                   size_t position) {
  if (shell_ascii_in("#%/^,", input[position]))
    return SHELL_SOURCE_PARAMETER_PATTERN;
  if (input[position] == ':') {
    size_t next = shell_source_logical_following(input, length, position);
    if (next == length || !shell_ascii_in("-=+?", input[next]))
      return SHELL_SOURCE_PARAMETER_SUBSTRING;
  }
  return SHELL_SOURCE_PARAMETER_WORD;
}

/* Skip one complete `${...}` expansion. Escaped physical line endings are
 * removed before recognizing the dollar/brace boundary. The parameter word
 * can contain shell syntax of its own, so list punctuation, redirects, and
 * nested substitutions do not become outer command-list syntax. A raw `{` is
 * an ordinary parameter word byte: only a nested `${...}` changes the
 * closing-brace depth. Keep this scanner shared by the fast source parser and
 * full tokenizer so a valid expansion cannot be accepted by one surface and
 * split by another. */
static inline bool shell_source_skip_parameter_expansion(const char *input,
                                                         size_t length,
                                                         size_t position,
                                                         size_t *after);

static inline SHELL_NONNULL(1, 3, 5) shell_source_scan_step_t
    shell_source_scan_parameter_frame(const char *input, size_t length,
                                      shell_source_scan_frame_t *frame,
                                      bool fresh, size_t *after) {
  size_t position = frame->cursor, word_start = frame->word_start;
  bool unsupported = frame->unsupported;
  if (fresh || frame->pending == SHELL_SCAN_ARRAY) {
    if (fresh) {
      size_t brace =
          shell_source_skip_escaped_line_endings(input, length, position + 1);
      if (brace >= length || input[brace] != '{')
        return SHELL_SCAN_INCOMPLETE;
      size_t selector =
          shell_source_skip_escaped_line_endings(input, length, brace + 1);
      size_t selector_end;
      bool length_operator;
      shell_source_parameter_status_t head = shell_source_skip_parameter_head(
          input, length, selector, &selector_end, &frame->selector_indirect,
          &length_operator);
      if (head == SHELL_SOURCE_PARAMETER_INCOMPLETE)
        return SHELL_SCAN_INCOMPLETE;
      unsupported = head == SHELL_SOURCE_PARAMETER_MALFORMED;
      position = unsupported ? selector : selector_end;
      if (!unsupported) {
        position =
            shell_source_skip_escaped_line_endings(input, length, position);
        if (position < length && input[position] == '[')
          return shell_source_scan_suspend(frame, SHELL_SCAN_ARRAY, position,
                                           position);
      }
    }
    if (!unsupported)
      position = shell_source_parameter_selector_tail(input, length, position,
                                                      frame->selector_indirect);
    position = shell_source_skip_escaped_line_endings(input, length, position);
    if (position == length)
      return SHELL_SCAN_INCOMPLETE;
    if (input[position] == '}') {
      *after = position + 1;
      return unsupported ? SHELL_SCAN_UNSUPPORTED : SHELL_SCAN_COMPLETE;
    }
    shell_source_parameter_operand_t operand = SHELL_SOURCE_PARAMETER_WORD;
    if (!unsupported) {
      operand = shell_source_parameter_operand(input, length, position);
      /* An unrecognized operator cannot establish a supported parameter word,
       * but its received bytes still belong to the braced expansion. Keep
       * scanning for its lexical close, respecting nested expansions/quotes. */
      unsupported = !shell_source_parameter_word_operator(input, length,
                                                          position, &position);
    }
    word_start = position;
    if (operand == SHELL_SOURCE_PARAMETER_SUBSTRING && position < length &&
        input[position] == '}') {
      *after = position + 1;
      return SHELL_SCAN_UNSUPPORTED;
    }
  }
  while (position < length) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return SHELL_SCAN_INCOMPLETE;
    char c = input[position];
    if (c == '}') {
      *after = position + 1;
      return unsupported ? SHELL_SCAN_UNSUPPORTED : SHELL_SCAN_COMPLETE;
    }
    if (c == '\\' && position + 1 < length) {
      size_t continued =
          shell_source_skip_escaped_line_endings(input, length, position);
      if (continued != position) {
        position = continued;
        continue;
      }
      position += 2;
      continue;
    }
    size_t pid_after = 0;
    if (shell_source_skip_pid_parameter(input, length, position, &pid_after)) {
      position = pid_after;
      continue;
    }
    size_t next = shell_source_logical_following(input, length, position);
    if (c == '$' && next < length && input[next] == '\'') {
      size_t quoted = position;
      shell_source_ansi_facts_t facts;
      if (!shell_source_decode_ansi_c_quote_impl(input, length, &quoted, NULL,
                                                 NULL, SHELL_SOURCE_ANSI_WORD,
                                                 &facts))
        return SHELL_SCAN_INCOMPLETE;
      bool isolated =
          position == word_start && quoted < length && input[quoted] == '}';
      if (shell_source_ansi_quote_has_encoded_syntax(input, position, quoted,
                                                     facts.value_end, isolated))
        unsupported = true;
      position = quoted;
      continue;
    }
    if (c == '"') {
      frame->cursor = position;
      frame->word_start = word_start;
      frame->unsupported = unsupported;
      return SHELL_SCAN_DOUBLE_QUOTE;
    }
    if (c == '\'' || c == '`') {
      size_t quoted = 0;
      if (!shell_source_skip_complete_literal_quote(input, length, position, c,
                                                    &quoted))
        return SHELL_SCAN_INCOMPLETE;
      position = quoted;
      continue;
    }
    if (c == '$' && next < length && input[next] == '{') {
      frame->cursor = position;
      frame->word_start = word_start;
      frame->unsupported = unsupported;
      return SHELL_SCAN_PARAMETER;
    }
    if (c == '$' && next < length && input[next] == '[') {
      frame->word_start = word_start;
      frame->unsupported = true;
      return shell_source_scan_suspend(frame, SHELL_SCAN_LEGACY_ARRAY, position,
                                       next);
    }
    if (shell_source_dollar_arithmetic_open(input, length, position, NULL)) {
      frame->cursor = position;
      frame->word_start = word_start;
      frame->unsupported = unsupported;
      return SHELL_SCAN_FRAMED_ARITHMETIC;
    }
    size_t substitution_open = 0;
    if ((c == '$' && shell_source_dollar_parentheses_open(
                         input, length, position, &substitution_open)) ||
        ((c == '<' || c == '>') &&
         shell_source_process_substitution_open(input, length, position,
                                                &substitution_open))) {
      frame->word_start = word_start;
      frame->unsupported = unsupported;
      return shell_source_scan_suspend(frame, SHELL_SCAN_PARENS, position,
                                       substitution_open);
    }
    position++;
  }
  return SHELL_SCAN_INCOMPLETE;
}

static inline shell_source_parameter_frame_t
shell_source_frame_parameter_expansion(const char *input, size_t length,
                                       size_t position, size_t *after) {
  switch (shell_source_scan_frames(input, length, position, after,
                                   SHELL_SCAN_PARAMETER)) {
  case SHELL_SCAN_COMPLETE:
    return SHELL_SOURCE_PARAMETER_FRAME_COMPLETE;
  case SHELL_SCAN_UNSUPPORTED:
    return SHELL_SOURCE_PARAMETER_FRAME_UNSUPPORTED;
  default:
    return SHELL_SOURCE_PARAMETER_FRAME_INCOMPLETE;
  }
}

static inline bool shell_source_skip_parameter_expansion(const char *input,
                                                         size_t length,
                                                         size_t position,
                                                         size_t *after) {
  return shell_source_frame_parameter_expansion(input, length, position,
                                                after) ==
         SHELL_SOURCE_PARAMETER_FRAME_COMPLETE;
}

/* Report whether one byte starts shell expansion inside double quotes and,
 * when it does, return the complete span. `$'...'` and process substitution
 * are not special in that context. input supplies length immutable bytes
 * (NULL only for length zero), position <= length, and both outputs are
 * required distinct writable storage. An empty span leaves outputs unchanged;
 * after is defined only for a complete recognized expansion. */
/* The optional arithmetic result describes the strict arithmetic match,
 * not a recovered lexical frame or the subshell alternative. */
static inline SHELL_NONNULL(
    4, 5) bool shell_source_frame_double_quote_expansion(const char *input,
                                                         size_t length,
                                                         size_t position,
                                                         bool *recognized,
                                                         size_t *after,
                                                         bool *arithmetic) {
  if (position >= length)
    return false;
  *recognized = false;
  if (shell_source_work_exhausted())
    return false;
  if (arithmetic)
    *arithmetic = false;
  char c = input[position];
  if (c == '`') {
    *recognized = true;
    return shell_source_skip_complete_backtick(input, length, position, after);
  }
  if (c != '$')
    return true;
  size_t next = shell_source_logical_following(input, length, position);
  if (shell_source_work_exhausted())
    return false;
  if (next == length)
    return true;
  switch (input[next]) {
  case '[':
    *recognized = true;
    return shell_source_skip_legacy_arithmetic(input, length, position, after);
  case '{':
    *recognized = true;
    return shell_source_skip_parameter_expansion(input, length, position,
                                                 after);
  case '(': {
    *recognized = true;
    size_t second = shell_source_logical_following(input, length, next);
    if (shell_source_work_exhausted())
      return false;
    if (second < length && input[second] == '(')
      return shell_source_frame_lexical_dollar_parens(input, length, position,
                                                      after, arithmetic);
    return shell_source_find_balanced_parentheses(input, length, next, after);
  }
  default:
    break;
  }
  return true;
}

static inline SHELL_NONNULL(4, 5) bool shell_source_skip_double_quote_expansion(
    const char *input, size_t length, size_t position, bool *recognized,
    size_t *after) {
  return shell_source_frame_double_quote_expansion(input, length, position,
                                                   recognized, after, NULL);
}

/* Same immutable/empty-span contract as the quote skippers. position <= length;
 * after is required distinct writable storage, defined for a complete match. */
static inline SHELL_NONNULL(5) bool shell_source_skip_complete_quoted_text(
    const char *input, size_t length, size_t position, char quote,
    size_t *after) {
  if (position >= length || input[position] != quote)
    return false;
  if (quote == '"')
    return shell_source_skip_complete_double_quote(input, length, position,
                                                   after);
  return shell_source_skip_complete_literal_quote(input, length, position,
                                                  quote, after);
}

/* A known logical byte after '$' starts either a single-byte special or
 * positional parameter, or an identifier. Keep the physical end and the
 * optional continuation fact together for the tokenizer's borrowed span. */
typedef enum {
  SHELL_SOURCE_UNBRACED_NONE,
  SHELL_SOURCE_UNBRACED_NAME,
  SHELL_SOURCE_UNBRACED_SPECIAL,
} shell_source_unbraced_parameter_t;

static inline SHELL_NONNULL(4) shell_source_unbraced_parameter_t
    shell_source_scan_unbraced_parameter(const char *input, size_t length,
                                         size_t next, size_t *after,
                                         bool *escaped) {
  if (next >= length || shell_source_resource_error() != SHELL_OK)
    return SHELL_SOURCE_UNBRACED_NONE;
  unsigned char character = (unsigned char)input[next];
  SHELL_SOURCE_WORD_SCAN(1);
  if (shell_source_work_exhausted())
    return SHELL_SOURCE_UNBRACED_NONE;
  if (shell_ascii_digit(character) ||
      shell_source_parameter_is_special(character)) {
    *after = next + 1;
    return SHELL_SOURCE_UNBRACED_SPECIAL;
  }
  if (!(shell_ascii_alpha(character) || character == '_'))
    return SHELL_SOURCE_UNBRACED_NONE;

  bool continued_name = false;
  size_t position = next + 1;
  while (position < length) {
    size_t continued =
        shell_source_skip_escaped_line_endings(input, length, position);
    if (shell_source_resource_error() != SHELL_OK)
      return SHELL_SOURCE_UNBRACED_NONE;
    if (continued != position) {
      continued_name = true;
      position = continued;
      continue;
    }
    if (!(shell_ascii_alnum((unsigned char)input[position]) ||
          input[position] == '_'))
      break;
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return SHELL_SOURCE_UNBRACED_NONE;
    position++;
  }
  *after = position;
  if (escaped)
    *escaped |= continued_name;
  return SHELL_SOURCE_UNBRACED_NAME;
}

/* Skip one parameter expansion that may occur within a larger shell word.
 * This is deliberately narrower than general dollar syntax: command,
 * arithmetic, and ANSI-C substitutions have their own structural scanners.
 * Keeping ordinary and special parameters together prevents `prefix$NAME` or
 * `status-$?` from being split into fictitious argv words. The immutable source
 * may be NULL only for length zero; position <= length. Required distinct
 * after storage is defined for a complete match. */
static inline SHELL_NONNULL(4) bool shell_source_skip_variable_expansion(
    const char *input, size_t length, size_t position, size_t *after) {
  if (position >= length || input[position] != '$')
    return false;
  size_t next = shell_source_logical_following(input, length, position);
  if (next >= length || shell_source_resource_error() != SHELL_OK)
    return false;
  if (input[next] == '{') {
    size_t end;
    if (!shell_source_skip_parameter_expansion(input, length, position, &end) ||
        shell_source_resource_error() != SHELL_OK)
      return false;
    *after = end;
    return true;
  }
  return shell_source_scan_unbraced_parameter(
             input, length, next, after, NULL) != SHELL_SOURCE_UNBRACED_NONE;
}

/* Streaming outer-word fragments. Literal gaps remain borrowed source spans;
 * the quote at each boundary is part of the lexical fact, not inferred from
 * the gap's spelling. Nested expansions are opaque here: the nested
 * expansion walker owns inspection of their operands and executable children.
 * Initialize the cursor to zero. A complete immutable input span (NULL only
 * for length zero) and distinct cursor/output storage are required. No arrays,
 * decoded strings, or source copies are needed. */
typedef enum {
  SHELL_WORD_FRAGMENT_PARAMETER,
  SHELL_WORD_FRAGMENT_COMMAND,
  SHELL_WORD_FRAGMENT_PROCESS,
  SHELL_WORD_FRAGMENT_ARITHMETIC,
  SHELL_WORD_FRAGMENT_ANSI_C,
} shell_word_fragment_kind_t;

typedef struct {
  size_t start, after;
  shell_word_fragment_kind_t kind;
  char quote;
} shell_word_fragment_view_t;

typedef struct {
  size_t position;
  char quote;
  /* Lexical variable queries may inspect the suffix of a complete opaque
   * parameter without publishing that parameter as a supported fragment. */
  bool skip_unsupported_parameter;
  /* Start inside an opening double quote and stop at its closing byte,
   * with position just past that byte and quote cleared. */
  bool stop_at_double_quote_end;
} shell_word_fragment_scan_t;

static inline SHELL_NONNULL(3, 4) bool shell_source_next_word_fragment(
    const char *input, size_t length, shell_word_fragment_scan_t *scan,
    shell_word_fragment_view_t *out) {
  while (scan->position < length) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_resource_error() != SHELL_OK)
      return false;
    size_t position = scan->position;
    char c = input[position];
    if (scan->quote == '\'') {
      if (c == '\'')
        scan->quote = 0;
      scan->position++;
      continue;
    }
    if (c == '\\') {
      size_t after =
          shell_source_skip_escaped_line_endings(input, length, position);
      if (shell_source_work_exhausted())
        return false;
      if (after != position)
        scan->position = after;
      else if (position + 1 < length &&
               (!scan->quote || shell_ascii_in("$`\"\\", input[position + 1])))
        scan->position += 2;
      else
        scan->position++;
      continue;
    }
    if ((!scan->quote && c == '\'') || c == '"') {
      bool stop = scan->stop_at_double_quote_end && scan->quote == '"';
      scan->quote = scan->quote ? 0 : c;
      scan->position++;
      if (stop)
        return false;
      continue;
    }
    size_t after = 0;
    shell_word_fragment_kind_t kind = SHELL_WORD_FRAGMENT_PARAMETER;
    size_t next = c == '$'
                      ? shell_source_logical_following(input, length, position)
                      : length;
    if (shell_source_resource_error() != SHELL_OK)
      return false;
    if (!scan->quote && next < length && input[next] == '\'') {
      /* An unfinished ANSI-C quote still owns its literal suffix. Do not
       * reinterpret an escaped apostrophe as a plain single-quote closer. */
      if (!shell_source_skip_ansi_c_quote_body(input, length, next + 1, &after))
        return false;
      kind = SHELL_WORD_FRAGMENT_ANSI_C;
    } else if (next < length && input[next] == '{') {
      shell_source_parameter_frame_t frame =
          shell_source_frame_parameter_expansion(input, length, position,
                                                 &after);
      if (shell_source_resource_error() != SHELL_OK)
        return false;
      if (frame == SHELL_SOURCE_PARAMETER_FRAME_UNSUPPORTED &&
          scan->skip_unsupported_parameter) {
        scan->position = after;
        continue;
      }
      if (frame != SHELL_SOURCE_PARAMETER_FRAME_COMPLETE)
        return false;
    } else if (next < length && shell_source_scan_unbraced_parameter(
                                    input, length, next, &after, NULL) !=
                                    SHELL_SOURCE_UNBRACED_NONE) {
      /* The complete parameter owns its nested operand. */
    } else {
      bool recognized = false, arithmetic = false;
      if ((c == '$' || c == '`') &&
          !shell_source_frame_double_quote_expansion(
              input, length, position, &recognized, &after, &arithmetic))
        return false;
      if (recognized) {
        kind = arithmetic ? SHELL_WORD_FRAGMENT_ARITHMETIC
                          : SHELL_WORD_FRAGMENT_COMMAND;
      } else {
        size_t open;
        bool process = !scan->quote && (c == '<' || c == '>') &&
                       shell_source_process_substitution_open(input, length,
                                                              position, &open);
        /* An interrupted opener probe is not a literal byte. Leave it at
         * the frontier so a retry can still recognize the substitution. */
        if (shell_source_resource_error() != SHELL_OK)
          return false;
        if (process) {
          if (!shell_source_find_balanced_parentheses(input, length, open,
                                                      &after))
            return false;
          kind = SHELL_WORD_FRAGMENT_PROCESS;
        } else {
          scan->position++;
          continue;
        }
      }
    }
    if (shell_source_resource_error() != SHELL_OK)
      return false;
    *out = (shell_word_fragment_view_t){position, after, kind, scan->quote};
    scan->position = after;
    return true;
  }
  return false;
}

/* Parameter-only projection used by the diagnostic tokenizer and renderer.
 * It shares the same quote state and opaque-child boundaries as abstraction.
 * The outputs remain unchanged on no match, including an empty span. */
typedef shell_word_fragment_scan_t shell_source_variable_scan_t;

static inline SHELL_NONNULL(3, 4, 5) bool shell_source_next_variable_expansion(
    const char *input, size_t length, shell_source_variable_scan_t *scan,
    size_t *start, size_t *after) {
  shell_word_fragment_view_t fragment;
  while (shell_source_next_word_fragment(input, length, scan, &fragment)) {
    if (fragment.kind == SHELL_WORD_FRAGMENT_PARAMETER) {
      *start = fragment.start;
      *after = fragment.after;
      return true;
    }
  }
  return false;
}

/* A bounded-state recognizer for any bracket candidate in a forward word
 * stream. Several candidates can overlap (notably inside an unfinished POSIX
 * class), but equivalent states merge instead of retrying their suffixes.
 * Quoted/escaped bytes are fed as literals and cannot open or close syntax. */
typedef struct {
  unsigned states;
  /* A probe also tracks the candidate at its starting opener, without
   * restarting it at an inner class opener. */
  unsigned anchored_states;
  bool anchored_complete;
} shell_source_glob_scan_t;

static SHELL_NONNULL(1) inline bool shell_source_glob_state_step(
    unsigned *state, unsigned char byte, bool literal, bool new_candidates) {
  enum {
    HEAD = 1u << 0,
    NEGATED = 1u << 1,
    BODY = 1u << 2,
    OPEN = 1u << 3,
    CLASS_COLON = 1u << 4,
    CLASS_DOT = 1u << 5,
    CLASS_EQUAL = 1u << 6,
    CLOSE_COLON = 1u << 7,
    CLOSE_DOT = 1u << 8,
    CLOSE_EQUAL = 1u << 9
  };
  if (literal) {
    unsigned states = *state;
    /* Quoting suppresses delimiters and new candidates. A protected
     * byte advances candidate heads to body and reopens class closers. */
    unsigned classes = CLASS_COLON | CLASS_DOT | CLASS_EQUAL;
    unsigned closes = CLOSE_COLON | CLOSE_DOT | CLOSE_EQUAL;
    *state = (states & classes) | ((states & closes) >> 3) |
             ((states & (HEAD | NEGATED | BODY | OPEN)) ? BODY : 0u);
    return false;
  }
  if (!literal &&
      (shell_source_space(byte) || shell_ascii_in("|&;<>()", byte))) {
    *state = 0;
    return false;
  }
  unsigned states = *state, next = 0;
  bool body = (states & BODY) != 0;
  if (states & (HEAD | NEGATED)) {
    if (!literal && byte == ']')
      next |= BODY; /* A leading ']' is a member, not the terminator. */
    else if (!literal && (byte == '!' || byte == '^') && (states & HEAD)) {
      next |= NEGATED;
      body = body || (states & NEGATED) != 0;
    } else
      body = true;
  }
  if (states & OPEN) {
    if (!literal && byte == ':')
      next |= CLASS_COLON;
    else if (!literal && byte == '.')
      next |= CLASS_DOT;
    else if (!literal && byte == '=')
      next |= CLASS_EQUAL;
    else
      body = true;
  }
  bool complete = body && !literal && byte == ']';
  if (body && !complete)
    next |= !literal && byte == '[' ? OPEN : BODY;
  const unsigned classes[] = {CLASS_COLON, CLASS_DOT, CLASS_EQUAL};
  const unsigned closes[] = {CLOSE_COLON, CLOSE_DOT, CLOSE_EQUAL};
  const unsigned char delimiters[] = {':', '.', '='};
  for (unsigned i = 0; i < 3; i++) {
    if (states & classes[i])
      next |= !literal && byte == delimiters[i] ? closes[i] : classes[i];
    if (states & closes[i])
      next |= !literal && byte == ']'             ? BODY
              : !literal && byte == delimiters[i] ? closes[i]
                                                  : classes[i];
  }
  if (new_candidates && !literal && byte == '[')
    next |= HEAD;
  *state = next;
  return complete;
}

static SHELL_NONNULL(1) inline bool shell_source_glob_scan_step(
    shell_source_glob_scan_t *scan, unsigned char byte, bool literal) {
  SHELL_SOURCE_WORD_SCAN(1);
  if (shell_source_work_exhausted())
    return false;
  if (!scan->states && !scan->anchored_states && (literal || byte != '['))
    return false;
  if (scan->anchored_states)
    scan->anchored_complete |= shell_source_glob_state_step(
        &scan->anchored_states, byte, literal, false);
  return shell_source_glob_state_step(&scan->states, byte, literal, true);
}

typedef struct {
  size_t after; /* Examined endpoint on failure; closing endpoint on success. */
  bool complete;
} shell_source_glob_probe_t;

static SHELL_NONNULL(2) inline bool shell_source_glob_ansi_byte(
    unsigned char byte, void *context) {
  shell_source_glob_scan_step((shell_source_glob_scan_t *)context, byte, true);
  return !shell_source_work_exhausted();
}

/* Shared bracket-member decoding for complete word classifiers and the
 * fast scanner's bounded probes. Nonemitting fragments must not consume
 * the bracket's initial negation/leading-']' position. An opaque dynamic
 * fragment can supply a member, but its interior is not outer syntax.
 * Success with an unchanged cursor means an ordinary unquoted byte. */
static SHELL_NONNULL(1, 3, 4, 5) inline bool shell_source_glob_fragment_step(
    const char *input, size_t length, size_t *cursor, char *quote,
    shell_source_glob_scan_t *brackets) {
  size_t position = *cursor;
  unsigned char byte = (unsigned char)input[position];
  if (*quote == '\'') {
    if (byte == '\'')
      *quote = 0;
    else {
      shell_source_glob_scan_step(brackets, byte, true);
      if (shell_source_resource_error() != SHELL_OK)
        return false;
    }
    ++*cursor;
    return shell_source_resource_error() == SHELL_OK;
  }
  if (byte == '\\') {
    size_t after =
        shell_source_skip_escaped_line_endings(input, length, position);
    if (shell_source_resource_error() != SHELL_OK)
      return false;
    if (after != position) {
      *cursor = after;
      return shell_source_resource_error() == SHELL_OK;
    }
    if (position + 1 == length)
      return false;
    if (*quote == '"' && !shell_ascii_in("$`\"\\", input[position + 1])) {
      shell_source_glob_scan_step(brackets, byte, true);
      after = position + 1;
    } else {
      shell_source_glob_scan_step(brackets, (unsigned char)input[position + 1],
                                  true);
      after = position + 2;
    }
    if (shell_source_resource_error() != SHELL_OK)
      return false;
    *cursor = after;
    return shell_source_resource_error() == SHELL_OK;
  }
  if ((!*quote && byte == '\'') || byte == '"') {
    *quote = *quote ? 0 : (char)byte;
    ++*cursor;
    return shell_source_resource_error() == SHELL_OK;
  }
  size_t next = byte == '$'
                    ? shell_source_logical_following(input, length, position)
                    : length;
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  if (!*quote && next < length && input[next] == '\'') {
    /* The decoder visits bytes before it knows the quote is complete.
     * Publish those transitions only with a complete decoded fragment. */
    shell_source_glob_scan_t candidate = *brackets;
    size_t after = position;
    if (!shell_source_decode_ansi_c_word(
            input, length, &after, shell_source_glob_ansi_byte, &candidate))
      return false;
    *brackets = candidate;
    *cursor = after;
    return shell_source_resource_error() == SHELL_OK;
  }
  bool expansion = false;
  size_t after = 0;
  /* Classification uses lexical ownership, not parameter admission.
   * A closed unsupported parameter is an opaque dynamic member; it must
   * not hide a bracket closer or a subsequent unquoted pattern. */
  if (next < length && input[next] == '{') {
    expansion = true;
    if (!shell_source_skip_framed_parameter(input, length, position, &after))
      return false;
  } else if (!shell_source_skip_double_quote_expansion(input, length, position,
                                                       &expansion, &after)) {
    return false;
  }
  if (!expansion && next < length)
    expansion = shell_source_scan_unbraced_parameter(input, length, next,
                                                     &after, NULL) !=
                SHELL_SOURCE_UNBRACED_NONE;
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  size_t open = 0;
  if (!*quote && (byte == '<' || byte == '>') &&
      shell_source_process_substitution_open(input, length, position, &open)) {
    if (shell_source_empty_process_fragment(input, length, position, &after)) {
      if (shell_source_resource_error() != SHELL_OK)
        return false;
      *cursor = after;
      return shell_source_resource_error() == SHELL_OK;
    }
    expansion = true;
    if (!shell_source_find_balanced_parentheses(input, length, open, &after))
      return false;
  }
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  if (expansion || *quote) {
    shell_source_glob_scan_step(brackets, expansion ? 'x' : byte, true);
    if (shell_source_resource_error() != SHELL_OK)
      return false;
    *cursor = expansion ? after : position + 1;
  }
  return shell_source_resource_error() == SHELL_OK;
}

/* Required source at an opening '['. The probe shares the streaming state
 * machine with complete word classification, including overlapping bracket
 * candidates. A failed probe must not be repeated at another opener before
 * its examined endpoint. Unquoted shell operators delimit the word, except
 * for a complete extglob fragment. */
static SHELL_NONNULL(1) inline shell_source_glob_probe_t
    shell_source_probe_glob_bracket_impl(const char *input, size_t length,
                                         size_t position, bool anchored_only) {
  shell_source_glob_scan_t brackets = {0};
  shell_source_glob_scan_step(&brackets, '[', false);
  brackets.anchored_states = brackets.states;
  char quote = 0;
  size_t cursor = position + 1, match = 0;
  while (cursor < length) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_resource_error() != SHELL_OK)
      return (shell_source_glob_probe_t){length, false};
    size_t previous = cursor;
    if (!shell_source_glob_fragment_step(input, length, &cursor, &quote,
                                         &brackets))
      return match && shell_source_resource_error() == SHELL_OK
                 ? (shell_source_glob_probe_t){match, true}
                 : (shell_source_glob_probe_t){length, false};
    if (shell_source_resource_error() != SHELL_OK)
      return (shell_source_glob_probe_t){length, false};
    if (cursor != previous)
      continue;
    unsigned char byte = (unsigned char)input[cursor];
    /* A framed extglob contributes an opaque member, even when it is the
     * first member of a bracket candidate. For the redirect proof, neither
     * its bytes nor adjacent bracket syntax may be assumed to survive
     * expansion as stable pathname bytes. */
    size_t group;
    if (shell_source_skip_extglob(input, length, cursor, &group)) {
      shell_source_glob_scan_step(&brackets, 'x', true);
      cursor = group;
      continue;
    }
    if (shell_source_resource_error() != SHELL_OK)
      return (shell_source_glob_probe_t){length, false};
    if (shell_source_space(byte) || shell_ascii_in("|&;<>()", byte))
      break;
    bool complete = shell_source_glob_scan_step(&brackets, byte, false);
    if (shell_source_resource_error() != SHELL_OK)
      return (shell_source_glob_probe_t){length, false};
    if (complete && !anchored_only)
      match = cursor + 1;
    /* Preserve the outer endpoint when a complete POSIX class is also
     * an overlapping candidate. The redirect proof must not treat the
     * outer closing bracket as a stable literal byte. */
    if (brackets.anchored_complete)
      return (shell_source_glob_probe_t){cursor + 1, true};
    ++cursor;
  }
  if (shell_source_resource_error() != SHELL_OK)
    return (shell_source_glob_probe_t){length, false};
  return match ? (shell_source_glob_probe_t){match, true}
               : (shell_source_glob_probe_t){cursor, false};
}

static SHELL_NONNULL(1) inline shell_source_glob_probe_t
    shell_source_probe_glob_bracket(const char *input, size_t length,
                                    size_t position) {
  return shell_source_probe_glob_bracket_impl(input, length, position, false);
}

/* Recognize a complete glob bracket expression.  This is a lexical candidate
 * helper, not a shell-list delimiter suppressor: unquoted shell operators in
 * bracket text still delimit the surrounding command.  POSIX character,
 * equivalence, and collating subexpressions have their own closing delimiter
 * before the outer ']'. input supplies length immutable bytes (NULL only for
 * length zero), position <= length, and after is required distinct writable
 * storage. No match leaves after unchanged. */
static inline SHELL_NONNULL(4) bool shell_source_skip_glob_bracket(
    const char *input, size_t length, size_t position, size_t *after) {
  if (position >= length || input[position] != '[')
    return false;
  shell_source_glob_probe_t probe =
      shell_source_probe_glob_bracket_impl(input, length, position, true);
  if (!probe.complete || shell_source_resource_error() != SHELL_OK)
    return false;
  *after = probe.after;
  return true;
}

/* Extglob alternatives are shell-word grammar in the supported Bash dialect.
 * Keep their balanced parentheses and internal `|` bytes opaque to the outer
 * command-list scanner, including when the extglob follows a literal prefix.
 * Same immutable/empty-span contract as the bracket skipper: position <=
 * length, and required distinct after storage is defined for a complete match.
 */
static inline SHELL_NONNULL(4) bool shell_source_skip_extglob(const char *input,
                                                              size_t length,
                                                              size_t position,
                                                              size_t *after) {
  size_t open = 0;
  if (!shell_source_extglob_open(input, length, position, &open))
    return false;
  return shell_source_find_parentheses_cached(input, length, open, after, true);
}

/* Walk left over removed line endings, but not a newline preceded by an
 * escaped backslash. This is used to classify a dollar run before a pattern
 * operator; its logical adjacency need not be physical adjacency. */
static inline size_t shell_source_extglob_previous(const char *input,
                                                   size_t position) {
  return shell_source_skip_escaped_line_endings_backward(input, position,
                                                         position);
}

static inline SHELL_NONNULL(1) bool shell_source_extglob_is_parameter_tail(
    const char *input, size_t position) {
  if (input[position] != '+') {
    size_t first = shell_source_extglob_previous(input, position);
    if (shell_source_work_exhausted())
      return false;
    size_t dollars = 0;
    while (first && input[first - 1] == '$') {
      SHELL_SOURCE_PREFIX_SCAN(1);
      if (shell_source_work_exhausted())
        return false;
      ++dollars;
      first = shell_source_extglob_previous(input, first - 1);
      if (shell_source_work_exhausted())
        return false;
    }
    size_t escapes = 0;
    while (dollars && first && input[first - 1] == '\\') {
      SHELL_SOURCE_PREFIX_SCAN(1);
      if (shell_source_work_exhausted())
        return false;
      ++escapes;
      first = shell_source_extglob_previous(input, first - 1);
      if (shell_source_work_exhausted())
        return false;
    }
    /* Remove a protected first dollar, then consume $$ pairs. Only an
     * unpaired unescaped dollar can bind the punctuation as a parameter. */
    if (dollars && ((dollars - (escapes & 1u)) & 1u))
      return true;
  }
  return false;
}

/* Whether an extglob opener (`@(`, `*(`, ...) starts at position but its
 * closing parenthesis has not arrived. The three outcomes of framing are
 * absent (neither this nor shell_source_skip_extglob holds), complete
 * (shell_source_skip_extglob) and unfinished (this): an unfinished pattern
 * is a word that received input may still complete, not a group operator.
 * A special parameter's pattern tail remains outside this framing, but an
 * immediately preceding dollar may be literal, escaped, or part of $$. */
static inline bool shell_source_extglob_unfinished(const char *input,
                                                   size_t length,
                                                   size_t position) {
  if (!shell_source_extglob_open(input, length, position, NULL))
    return false;
  if (shell_source_extglob_is_parameter_tail(input, position) ||
      shell_source_resource_error() != SHELL_OK)
    return false;
  size_t after = 0;
  return !shell_source_skip_extglob(input, length, position, &after) &&
         shell_source_resource_error() == SHELL_OK;
}

typedef enum {
  SHELL_EXTGLOB_ABSENT,
  SHELL_EXTGLOB_COMPLETE,
  SHELL_EXTGLOB_UNFINISHED,
} shell_source_extglob_frame_t;

/* Tokenizers need all three outcomes at the same source position. Probe the
 * opener and its frame once; a special parameter's tail only excludes the
 * unfinished outcome. Publish the end offset only for a complete match. */
static inline SHELL_NONNULL(4) shell_source_extglob_frame_t
    shell_source_frame_extglob(const char *input, size_t length,
                               size_t position, size_t *after) {
  size_t open, end;
  if (!shell_source_extglob_open(input, length, position, &open) ||
      shell_source_resource_error() != SHELL_OK)
    return SHELL_EXTGLOB_ABSENT;
  if (shell_source_find_parentheses_cached(input, length, open, &end, true)) {
    if (shell_source_resource_error() != SHELL_OK)
      return SHELL_EXTGLOB_ABSENT;
    *after = end;
    return SHELL_EXTGLOB_COMPLETE;
  }
  if (shell_source_resource_error() != SHELL_OK ||
      shell_source_extglob_is_parameter_tail(input, position) ||
      shell_source_resource_error() != SHELL_OK)
    return SHELL_EXTGLOB_ABSENT;
  return SHELL_EXTGLOB_UNFINISHED;
}

/* A dollar byte is literal unless it begins syntax whose result depends on
 * execution.  Keep the legacy `$[...]` arithmetic spelling conservative: it
 * is deprecated Bash syntax, but accepting it as a static pathname would be
 * less safe than declining to resolve it.  ANSI-C quotes are handled by the
 * callers because a complete quote is static while an incomplete one is not.
 * A bare `$`, `$:`, and similar non-parameter spellings remain literal. */
static inline bool
shell_source_dollar_has_dynamic_syntax(const char *input, size_t length,
                                       size_t position, bool in_double_quote) {
  if (!input || position >= length || input[position] != '$')
    return false;

  size_t next_position =
      shell_source_logical_following(input, length, position);
  if (next_position >= length)
    return false;
  char next = input[next_position];
  if (next == '(' || next == '[' || next == '{' ||
      (next == '"' && !in_double_quote))
    return true;

  size_t after = 0;
  return shell_source_skip_variable_expansion(input, length, position, &after);
}

/* Recognize a direct process-substitution operand, not a concatenated word.
 * Only removed physical line endings may follow the matching close. A NULL
 * input is not one. */
static inline SHELL_NONNULL(3, 4) bool shell_source_process_word_extent(
    const char *input, size_t length, size_t *opening, size_t *closing) {
  size_t after = 0, open = 0;
  if (!input ||
      !shell_source_process_substitution_open(input, length, 0, &open) ||
      !shell_source_find_balanced_parentheses(input, length, open, &after) ||
      shell_source_skip_escaped_line_endings(input, length, after) != length ||
      shell_source_work_exhausted())
    return false;
  *opening = open;
  *closing = after;
  return true;
}

static inline bool shell_source_word_is_process_substitution(const char *input,
                                                             size_t length) {
  size_t open, after;
  return shell_source_process_word_extent(input, length, &open, &after);
}

/* Detect executable substitutions in one complete source word. Parameter
 * patterns establish ordinary-word parsing, inherited by nested operands up
 * to an explicit quote. A pattern-derived heredoc phase records both whether
 * the current operand is re-expanded and which phase its next nested operand
 * receives; a pattern entered from a direct heredoc word cannot manufacture
 * that phase. Re-expanded ANSI-C fragments retain their own translation
 * bounds; ordinary ANSI-C words are literal.
 * Numeric escapes creating unrepresentable source openers are rejected by the
 * structural parameter scanner above. Structural failures are distinct from
 * exhaustion: complete-source consumers must not mistake malformed input for
 * no features. */
/* Stateful iterator for executable substitution spans in one complete shell
 * word. Scoped parameter operands and arithmetic expressions are traversed
 * without exposing their punctuation as outer shell syntax. */
typedef enum {
  SHELL_SOURCE_SUBST_COMMAND = 0,
  SHELL_SOURCE_SUBST_BACKTICK,
  SHELL_SOURCE_SUBST_PROCESS_INPUT,
  SHELL_SOURCE_SUBST_PROCESS_OUTPUT,
  /* Only the general word iterator emits this kind. The executable-only
   * adapter below consumes it without exposing it to graph consumers. */
  SHELL_SOURCE_EXPANSION_ARITHMETIC,
  /* A completed substring operand, excluding the selector/operator/brace.
   * The span contains offset and optional length, not a $((...)) wrapper. */
  SHELL_SOURCE_EXPANSION_SUBSTRING,
} shell_source_substitution_kind_t;

typedef enum {
  SHELL_SOURCE_SCAN_DONE = 0,
  SHELL_SOURCE_SCAN_FOUND,
  SHELL_SOURCE_SCAN_MALFORMED,
  SHELL_SOURCE_SCAN_INCOMPLETE,
  /* Complete raw framing whose expansion syntax needs decoded source. This
   * includes executable children with translated bodies and syntax assembled
   * across decoded fragment boundaries. Unlike a clipped framing failure, it
   * is not repaired by discarding a NUL tail. */
  SHELL_SOURCE_SCAN_UNSUPPORTED,
} shell_source_scan_status_t;

/* Heredoc parameter expansion has two distinct routes into nested patterns.
 * A pattern reached directly from the heredoc phase can activate a deferred
 * word-expansion phase. A pattern reached after an ordinary heredoc parameter
 * word cannot reactivate that phase. Keep the provenance explicit so deeper
 * operands do not infer it merely from having a heredoc ancestor. */
typedef enum {
  SHELL_SOURCE_HEREDOC_PHASE_NONE = 0,
  SHELL_SOURCE_HEREDOC_PHASE_ROOT,
  SHELL_SOURCE_HEREDOC_PHASE_WORD,
  SHELL_SOURCE_HEREDOC_PHASE_PATTERN,
  /* Bash alternates these two active states at nested parameter boundaries.
   * Both re-expand their current bytes. PRIMARY lends one active phase to the
   * next operand; NESTED returns a word to PRIMARY but a pattern to PATTERN. */
  SHELL_SOURCE_HEREDOC_PHASE_REEXPANDED_PRIMARY,
  SHELL_SOURCE_HEREDOC_PHASE_REEXPANDED_NESTED,
  SHELL_SOURCE_HEREDOC_PHASE_BLOCKED,
} shell_source_heredoc_phase_t;

static inline bool
shell_source_arithmetic_content(const char *input, size_t length,
                                size_t position, size_t *content_start,
                                size_t *content_length, size_t *after);

typedef struct {
  bool in_single_quote;
  /* Immediate word quoting also applies while traversing a re-expanded
   * ANSI-C value. Its lexical extent is tracked separately by ansi_end. */
  bool in_double_quote;
  /* A parameter word inside double quotes retains expansion semantics even
   * where apostrophes pair structurally to protect its closing brace. This
   * describes the current operand, not its enclosing shell quote. */
  bool inherited_double_quote;
  /* Shell-word patterns retain the enclosing double quote for nested words.
   * Heredoc patterns reset that inheritance: their exact operand phase owns
   * re-expansion, including after an explicitly quoted heredoc operand.
   * A new explicit quote inside the pattern can establish its own context. */
  bool enclosing_double_quote;
  /* A pattern starts ordinary shell-word parsing, even within an enclosing
   * quote. Nested operands inherit that parsing context unless an explicit
   * double quote intervenes. Process substitution follows this context,
   * independently of inherited_double_quote's parameter expansion rules. */
  bool ordinary_word;
  /* Exact heredoc operand provenance. Direct words retain heredoc expansion
   * rules; direct patterns can activate re-expansion in a nested word. Once a
   * direct word enters a pattern, or an explicit quote intervenes, that
   * subtree is blocked from regaining the deferred phase. Scope pops restore
   * the parent value. */
  shell_source_heredoc_phase_t heredoc_phase;
  /* Heredoc roots have literal quote bytes and limited backslash escapes.
   * Their parameter defaults inherit expansion semantics, but not ANSI-C or
   * locale quoting. Pattern operands establish ordinary word quoting. */
  bool heredoc;
  /* Byte admission is independent of quoting: heredoc literal text and its
   * parameter words remain data, even where pattern quoting changes. Math,
   * substring offsets and array subscripts establish code domains. */
  bool data_domain;
  /* Ordinary word roots permit literal bytes regardless of quoting. Parameter
   * operands inherit that permission; names, math, substring arithmetic,
   * subscripts retain restricted code bytes. ANSI-C fragments inherit their
   * containing data/code domain independently of their escape processing. */
  bool word_data;
  /* Inherited double quoting ignores apostrophes for expansion, but the
   * parameter grammar still pairs them when finding its closing brace. */
  char delimiter_quote;
  bool suppress_process;
  bool arithmetic_scope;
  bool substring_scope;
  bool selector_pending;
  bool selector_indirect;
  bool selector_subscript;
  /* Inherited conditional parameter operand: its substitutions may not run.
   * Stored in the scope stack so querying a yielded substitution is O(1). */
  bool conditional;
  /* One-based operand offsets identify conditional execution without a
   * source-prefix rescan. Nonconditional nested scopes inherit this pair. */
  size_t guard_start, guard_parent;
  /* Parameter defaults and deferred heredoc words can expand decoded $'...'
   * text a second time. Keep its source boundary while walking executable
   * substitutions; their quoting still belongs to the immediate operand. */
  size_t ansi_end;
  /* Complete lexical end, including a discarded NUL tail. Re-expanded
   * prefixes stop at ansi_end, then resume at ansi_after without rescanning. */
  size_t ansi_after;
  /* One-based stack slot of the enclosing re-expanded ANSI-C fragment, or
   * zero. Its escape translation survives nested parameter/math scopes,
   * independently of their local quote and closing-delimiter state. The
   * owner's bounds also identify an optional discarded NUL tail. */
  unsigned ansi_owner;
  /* A possible expansion opener at the end of the effective word prefix.
   * translated_prefix is set only after a decoded fragment boundary separates
   * it from the next effective byte. This bounded state prevents reconstructed
   * syntax without retaining or rescanning decoded source. */
  char expansion_prefix;
  bool translated_prefix;
  char closer; /* Zero at root, '}' for parameters, ')' for math, ']' for
                  arrays. */
  size_t parentheses;
  size_t selector_end;
  size_t word_start;
  size_t expansion_start;
} shell_source_expansion_scope_t;

static inline bool
shell_source_heredoc_phase_present(shell_source_heredoc_phase_t phase) {
  return phase != SHELL_SOURCE_HEREDOC_PHASE_NONE;
}

/* BLOCKED retains heredoc ancestry for process-substitution suppression, but
 * no longer lends heredoc word-expansion semantics to a nested parameter. */
static inline bool
shell_source_heredoc_phase_inherits_word(shell_source_heredoc_phase_t phase) {
  return shell_source_heredoc_phase_present(phase) &&
         phase != SHELL_SOURCE_HEREDOC_PHASE_BLOCKED;
}

static inline bool
shell_source_heredoc_phase_reexpanded(shell_source_heredoc_phase_t phase) {
  return phase == SHELL_SOURCE_HEREDOC_PHASE_REEXPANDED_PRIMARY ||
         phase == SHELL_SOURCE_HEREDOC_PHASE_REEXPANDED_NESTED;
}

/* The selector and operator have already been classified. Transition once at
 * the operand boundary; deeper scopes inherit this exact phase in O(1). */
static inline shell_source_heredoc_phase_t
shell_source_heredoc_operand_phase(shell_source_heredoc_phase_t phase,
                                   shell_source_parameter_operand_t operand) {
  if (phase == SHELL_SOURCE_HEREDOC_PHASE_NONE)
    return phase;
  if (operand == SHELL_SOURCE_PARAMETER_SUBSTRING)
    return SHELL_SOURCE_HEREDOC_PHASE_BLOCKED;
  if (operand == SHELL_SOURCE_PARAMETER_PATTERN) {
    if (phase == SHELL_SOURCE_HEREDOC_PHASE_ROOT)
      return SHELL_SOURCE_HEREDOC_PHASE_PATTERN;
    if (phase == SHELL_SOURCE_HEREDOC_PHASE_WORD)
      return SHELL_SOURCE_HEREDOC_PHASE_BLOCKED;
    if (phase == SHELL_SOURCE_HEREDOC_PHASE_REEXPANDED_PRIMARY)
      return SHELL_SOURCE_HEREDOC_PHASE_REEXPANDED_NESTED;
    if (phase == SHELL_SOURCE_HEREDOC_PHASE_REEXPANDED_NESTED)
      return SHELL_SOURCE_HEREDOC_PHASE_PATTERN;
    return phase;
  }
  if (phase == SHELL_SOURCE_HEREDOC_PHASE_ROOT)
    return SHELL_SOURCE_HEREDOC_PHASE_WORD;
  if (phase == SHELL_SOURCE_HEREDOC_PHASE_PATTERN)
    return SHELL_SOURCE_HEREDOC_PHASE_REEXPANDED_PRIMARY;
  if (phase == SHELL_SOURCE_HEREDOC_PHASE_REEXPANDED_PRIMARY)
    return SHELL_SOURCE_HEREDOC_PHASE_REEXPANDED_NESTED;
  if (phase == SHELL_SOURCE_HEREDOC_PHASE_REEXPANDED_NESTED)
    return SHELL_SOURCE_HEREDOC_PHASE_REEXPANDED_PRIMARY;
  return phase;
}

typedef struct {
  size_t position;
  shell_source_expansion_scope_t scope;
  unsigned scope_count;
  bool exhausted; /* Resource refusal, not malformed syntax. */
  /* MALFORMED also covers unsupported translations and legacy expansions.
   * Distinguish invalid received parameter syntax from those lexical-only
   * cases so diagnostic admission need not discard established errors. */
  bool malformed_parameter;
  bool legacy_arithmetic;
  bool diagnostic_opaque_ansi_operand;
  /* Grammar callers also inspect raw process-substitution syntax in
   * parameter operands whose expansion semantics suppress that process.
   * Such an event is validation-only; resume the ordinary semantic walk
   * inside its spelling so nested active expansions are not lost. */
  bool inspect_raw_process, raw_process_only;
  /* First unclosed raw process child. The semantic walk still owns the
   * enclosing parameter word; grammar callers validate this received tail. */
  size_t raw_open_body_start;
  shell_source_expansion_scope_t scopes[SHELL_MAX_SUBCOMMANDS];
  /* Semantic features are independent of which non-overlapping diagnostic
   * element owns the word. Command/process substitution interiors stay opaque.
   */
  bool has_variables;
  bool has_positional;
  bool has_special;
  bool has_list_parameter;
  bool has_arithmetic;
  /* Active expansion failures either abort the current input unit or terminate
   * the noninteractive shell. Nested executable bodies have their own scope.
   * Command/process substitution bodies have their own scope and stay opaque.
   * This is possibility metadata, not evaluation of a runtime value. */
  bool has_expansion_abort;
  bool has_expansion_termination;
  /* Conditional scalar writes cannot be modeled without parameter set/null
   * state and value/attribute semantics. Semantic consumers reject active
   * =/:= operators; lexical consumers still retain their structure. */
  bool has_parameter_write;
  /* Prompt transformations and actual indirect dereferences can evaluate
   * shell syntax stored in a value. Name enumeration is not dereferencing.
   * Semantic consumers reject re-evaluation until its runtime source is
   * modeled; ordinary parameter expansion remains deferred value data. */
  bool has_parameter_reevaluation;
  /* An active legacy backtick body requires escape removal before its nested
   * parse. Reject at the supported-source boundary, not in semantic leaves. */
  bool has_backtick_escapes;
  bool has_arithmetic_variables;
  bool has_arrays;
  bool has_ansi_c;
  /* Unsupported NUL translation: double-quoted defaults, including nested
   * ones, and heredoc ANSI-C prefixes cut inside an expansion. */
  bool has_ansi_nul;
  bool has_ansi_locale;
  bool has_locale_quote;
  unsigned arithmetic_depth;
  /* Optional boundary observer. NULL disables it. Regions are nonempty,
   * ordered, disjoint code spans, excluding executable child bodies (which
   * the boundary visits separately). Completion events never repeat a span.
   * context is borrowed for the iteration and interpreted only by visitor. */
  void (*code_visitor)(const char *source, size_t start, size_t end,
                       void *context);
  void *code_context;
  size_t code_start;
  /* Optional direct scalar observer. Names are raw logical-source spans;
   * executable children and arithmetic scopes retain separate ownership. */
  void (*parameter_visitor)(const char *name, size_t length, void *context);
  void *parameter_context;
  /* Valid only at INCOMPLETE: body_start != 0 identifies an unfinished
   * executable child and its entire received body, without a closing byte.
   * Arithmetic/quote-only EOF has body_start == 0. No rescan is required to
   * distinguish backticks, command substitutions and process substitutions. */
  struct {
    shell_source_substitution_kind_t kind;
    size_t body_start, body_length;
    bool backtick_escapes;
  } unfinished;
} shell_source_substitution_scan_t;

static inline SHELL_NONNULL(2) void shell_source_report_word_code(
    const char *input, shell_source_substitution_scan_t *scan, size_t end) {
  const shell_source_expansion_scope_t *scope = &scan->scope;
  bool literal = scope->word_data && !scope->selector_pending;
  if (scan->code_visitor && !scope->data_domain && !literal &&
      scan->code_start < end && shell_source_resource_error() == SHELL_OK)
    scan->code_visitor(input, scan->code_start, end, scan->code_context);
  scan->code_start = end;
}

/* Borrow the active re-expanded ANSI-C scope, or NULL when absent. Fragment
 * bounds stay on their owner instead of suppressing a child's delimiters.
 * An unfinished lexical quote has no ansi_after and is not a new owner.
 * The pointer remains valid only until the next scope mutation. */
static inline SHELL_NONNULL(1) const shell_source_expansion_scope_t
    *shell_source_active_ansi(const shell_source_substitution_scan_t *scan) {
  const shell_source_expansion_scope_t *scope = &scan->scope;
  if (scope->ansi_end && scope->ansi_after)
    return scope;
  return scope->ansi_owner ? &scan->scopes[scope->ansi_owner - 1] : NULL;
}

/* NUL clipping is independent of the inherited escape translation. */
static inline SHELL_NONNULL(1) const shell_source_expansion_scope_t
    *shell_source_clipped_ansi(const shell_source_substitution_scan_t *scan) {
  const shell_source_expansion_scope_t *ansi = shell_source_active_ansi(scan);
  return ansi && ansi->ansi_after > ansi->ansi_end + 1 ? ansi : NULL;
}

/* A complete raw ANSI-C fragment can own scopes that require translation.
 * Discard only the fragment's scopes and resume at its raw closing quote.
 * Requires an active owner from shell_source_active_ansi(). */
static inline SHELL_NONNULL(1) void shell_source_discard_ansi(
    shell_source_substitution_scan_t *scan) {
  shell_source_expansion_scope_t *scope = &scan->scope;
  unsigned owner = scope->ansi_end && scope->ansi_after ? scan->scope_count
                                                        : scope->ansi_owner - 1;
  while (scan->scope_count > owner) {
    if (scope->closer == ')')
      --scan->arithmetic_depth;
    *scope = scan->scopes[--scan->scope_count];
  }
  scan->position = scope->ansi_after;
  scope->ansi_end = scope->ansi_after = 0;
  scan->unfinished.body_start = 0;
}

/* Requires an active clipped fragment from shell_source_clipped_ansi(). */
static inline SHELL_NONNULL(1) void shell_source_discard_clipped_ansi(
    shell_source_substitution_scan_t *scan) {
  scan->has_ansi_nul = true;
  shell_source_discard_ansi(scan);
}

/* Owner identity for a child about to push the current scope. Translation
 * context is inherited even without NUL; the stack slot is one-based. */
static inline SHELL_NONNULL(1) unsigned shell_source_child_ansi_owner(
    const shell_source_substitution_scan_t *scan) {
  const shell_source_expansion_scope_t *scope = &scan->scope;
  return scope->ansi_end && scope->ansi_after ? scan->scope_count + 1
                                              : scope->ansi_owner;
}

static inline bool shell_source_process_substitution_enabled(
    const shell_source_expansion_scope_t *scope) {
  return !scope->in_double_quote &&
         (scope->ordinary_word ||
          (!scope->inherited_double_quote && !scope->suppress_process)) &&
         !scope->arithmetic_scope;
}

/* Expansion openers assembled across decoded ANSI-C fragment boundaries have
 * no contiguous immutable source span. Detect the bounded two-byte prefixes;
 * complete framing remains available to lexical consumers, while semantic
 * consumers decline source that would otherwise hide an expansion. */
static inline bool
shell_source_translated_expansion_join(char prefix, unsigned char byte,
                                       bool process_enabled) {
  if (prefix == '$')
    return shell_ascii_alpha(byte) || shell_ascii_digit(byte) || byte == '_' ||
           shell_source_parameter_is_special(byte) || byte == '(' ||
           byte == '{' || byte == '[' || byte == '\'' || byte == '"';
  return process_enabled && (prefix == '<' || prefix == '>') && byte == '(';
}

static inline void
shell_source_clear_expansion_prefix(shell_source_expansion_scope_t *scope) {
  scope->expansion_prefix = 0;
  scope->translated_prefix = false;
}

/* A wholly contained executable child requiring ANSI translation is opaque
 * for diagnostic consumers. Its raw quote boundary is known independently
 * of the translated grammar, so the remaining received operand is not lost.
 * Children crossing the fragment boundary still require reconstructed source.
 */
static inline SHELL_NONNULL(1, 2) bool shell_source_resume_translated_ansi_child(
    shell_source_substitution_scan_t *scan,
    const shell_source_expansion_scope_t *ansi, size_t child_after) {
  if (!scan->diagnostic_opaque_ansi_operand || scan->code_visitor ||
      scan->parameter_visitor || child_after > ansi->ansi_end)
    return false;
  shell_source_discard_ansi(scan);
  shell_source_clear_expansion_prefix(&scan->scope);
  scan->code_start = scan->position;
  return true;
}

static inline bool
shell_source_accept_expansion_byte(shell_source_expansion_scope_t *scope,
                                   unsigned char byte, bool process_enabled) {
  if (scope->translated_prefix &&
      shell_source_translated_expansion_join(scope->expansion_prefix, byte,
                                             process_enabled))
    return false;
  scope->expansion_prefix =
      byte == '$' || (process_enabled && (byte == '<' || byte == '>'))
          ? (char)byte
          : 0;
  scope->translated_prefix = false;
  return true;
}

/* The selector has already been structurally recognized. Record its parameter
 * category without copying a name or rescanning its operand. */
static SHELL_NONNULL(1, 4) inline bool shell_source_note_parameter(
    const char *input, size_t length, size_t selector,
    shell_source_substitution_scan_t *scan, bool indirect,
    bool length_operator) {
  if (indirect || length_operator)
    selector = shell_source_logical_following(input, length, selector);
  /* A refused continuation probe returns the span end, not a selector. */
  if (shell_source_resource_error() != SHELL_OK || selector >= length)
    return false;
  if (scan->parameter_visitor && !indirect && !scan->arithmetic_depth &&
      !scan->scope.arithmetic_scope &&
      (shell_ascii_alpha((unsigned char)input[selector]) ||
       input[selector] == '_')) {
    size_t end = selector;
    (void)shell_source_skip_parameter_base(input, length, &end);
    if (shell_source_resource_error() != SHELL_OK)
      return false;
    scan->parameter_visitor(input + selector, end - selector,
                            scan->parameter_context);
  }
  scan->has_variables = true;
  scan->has_positional |=
      shell_ascii_digit((unsigned char)input[selector]) != 0;
  scan->has_special |=
      shell_source_parameter_is_special((unsigned char)input[selector]);
  scan->has_list_parameter |=
      !length_operator && (input[selector] == '@' || input[selector] == '*');
  return true;
}

/* Iterate one immutable lexical word. Initialize scan to zero once and reuse
 * it for that same span through DONE. Input may be NULL only for length zero;
 * scan and all output pointers are required distinct writable storage, not
 * aliasing input. FOUND guarantees a complete nonempty expansion span within
 * input: an executable substitution, an outermost arithmetic expansion, or
 * the operand of a completed substring expansion.
 * Executable substitutions inside math precede its completion event; nested
 * arithmetic is owned by the outer math event and never emitted repeatedly.
 * MALFORMED reports invalid source syntax or resource refusal (exhausted
 * distinguishes the latter); INCOMPLETE reports an unfinished expansion at
 * received EOF. UNSUPPORTED
 * reports a complete raw child whose body or extent needs translated source.
 * All reject strict consumers; draft consumers distinguish incomplete input
 * from unsupported representation. None reports invalid pointer arguments.
 * Consume
 * through DONE before publishing results: a later malformed enclosing scope
 * can follow a complete substitution. Parameter and arithmetic scopes close
 * during forward traversal. Resolve the ambiguous arithmetic opener using
 * the shared cached framing decision before publishing expansion events.
 * Whole-word lexical quote validation belongs to the caller; a classifier may
 * initialize scope.in_double_quote for an already-open containing quote.
 * For an unquoted heredoc body initialize scope.heredoc and
 * scope.suppress_process to true. Its outer quote bytes are data, but nested
 * parameter patterns still establish their own quote contexts.
 */
static inline SHELL_NONNULL(3, 4, 5, 6) shell_source_scan_status_t
    shell_source_next_word_expansion_body(
        const char *input, size_t source_length,
        shell_source_substitution_scan_t *scan, size_t *start, size_t *after,
        shell_source_substitution_kind_t *kind) {
  while (scan->position < source_length) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_resource_error() != SHELL_OK) {
      scan->exhausted = true;
      return SHELL_SOURCE_SCAN_MALFORMED;
    }
    shell_source_expansion_scope_t *scope = &scan->scope;
    size_t position = scan->position;
    const shell_source_expansion_scope_t *ansi = shell_source_active_ansi(scan);
    const shell_source_expansion_scope_t *clipped =
        shell_source_clipped_ansi(scan);
    if (clipped && clipped != scope && position >= clipped->ansi_end) {
      shell_source_discard_clipped_ansi(scan);
      shell_source_report_word_code(input, scan, scan->position);
      continue;
    }
    if (ansi && ansi != scope && position >= ansi->ansi_end)
      return SHELL_SOURCE_SCAN_UNSUPPORTED;
    if (scope->ansi_end && position >= scope->ansi_end) {
      if (scope->expansion_prefix)
        scope->translated_prefix = true;
      scan->position = scope->ansi_after;
      shell_source_report_word_code(input, scan, scan->position);
      scope->ansi_end = scope->ansi_after = 0;
      continue;
    }
    size_t length = clipped ? clipped->ansi_end : source_length;
    if (scope->selector_pending) {
      position =
          shell_source_skip_escaped_line_endings(input, length, position);
      if (shell_source_parameter_at_eof(input, length, position))
        return SHELL_SOURCE_SCAN_INCOMPLETE;
      if (!scope->selector_subscript && input[position] == '[') {
        if (scan->scope_count == SHELL_MAX_SUBCOMMANDS) {
          scan->exhausted = true;
          return SHELL_SOURCE_SCAN_MALFORMED;
        }
        scope->selector_subscript = true;
        scan->has_arrays = true;
        shell_source_report_word_code(input, scan, position + 1);
        shell_source_clear_expansion_prefix(scope);
        unsigned ansi_owner = shell_source_child_ansi_owner(scan);
        scan->scopes[scan->scope_count++] = *scope;
        *scope = (shell_source_expansion_scope_t){
            .suppress_process = true,
            .closer = ']',
            .parentheses = 1,
            .conditional = scope->conditional,
            .guard_start = scope->guard_start,
            .guard_parent = scope->guard_parent,
            .ansi_owner = ansi_owner};
        scan->position = position + 1;
        continue;
      }
      bool name_enumeration = false;
      if (scope->selector_indirect && !scope->selector_subscript &&
          (input[position] == '*' || input[position] == '@')) {
        size_t next = shell_source_logical_following(input, length, position);
        if (shell_source_parameter_at_eof(input, length, next))
          return SHELL_SOURCE_SCAN_INCOMPLETE;
        name_enumeration = input[next] == '}';
        scan->has_list_parameter |= name_enumeration;
        if (name_enumeration)
          position = next;
      }
      position =
          shell_source_skip_escaped_line_endings(input, length, position);
      if (position == length)
        return SHELL_SOURCE_SCAN_INCOMPLETE;
      size_t word_start = position;
      bool has_word = input[position] != '}';
      if (has_word && !shell_source_parameter_word_operator(
                          input, length, position, &word_start)) {
        scan->malformed_parameter = ansi == NULL;
        return SHELL_SOURCE_SCAN_MALFORMED;
      }
      shell_source_parameter_operand_t operand =
          has_word ? shell_source_parameter_operand(input, length, position)
                   : SHELL_SOURCE_PARAMETER_WORD;
      size_t operator_position = position;
      if (input[operator_position] == ':') {
        operator_position =
            shell_source_logical_following(input, length, operator_position);
        /* The operator character may still arrive: the colon is a prefix of
         * `:-`, `:=`, `:+`, `:?` and of a substring offset. */
        if (shell_source_parameter_at_eof(input, length, operator_position))
          return SHELL_SOURCE_SCAN_INCOMPLETE;
      }
      if (has_word && input[operator_position] == '@') {
        static const char transforms[] = "akuAEKLPQU";
        if (shell_source_parameter_at_eof(input, length, word_start))
          return SHELL_SOURCE_SCAN_INCOMPLETE;
        if (!memchr(transforms, input[word_start], sizeof(transforms) - 1)) {
          scan->malformed_parameter = ansi == NULL;
          return SHELL_SOURCE_SCAN_MALFORMED;
        }
        size_t closer =
            shell_source_logical_following(input, length, word_start);
        if (shell_source_parameter_at_eof(input, length, closer))
          return SHELL_SOURCE_SCAN_INCOMPLETE;
        if (input[closer] != '}') {
          scan->malformed_parameter = ansi == NULL;
          return SHELL_SOURCE_SCAN_MALFORMED;
        }
      }
      bool conditional =
          has_word &&
          (operand == SHELL_SOURCE_PARAMETER_PATTERN ||
           input[operator_position] == '-' || input[operator_position] == '+' ||
           input[operator_position] == '=' || input[operator_position] == '?');
      if (conditional) {
        scope->guard_parent = scope->guard_start;
        scope->guard_start = word_start + 1;
      }
      scope->conditional |= conditional;
      scan->has_parameter_write |= has_word && input[operator_position] == '=';
      bool indirect_lookup = scope->selector_indirect && !name_enumeration;
      scan->has_parameter_reevaluation |=
          indirect_lookup || (has_word && input[operator_position] == '@' &&
                              shell_source_logical_next_is(
                                  input, length, operator_position, 'P', NULL));
      scan->has_expansion_abort |=
          indirect_lookup || (has_word && input[operator_position] == '=');
      scan->has_expansion_termination |=
          has_word && input[operator_position] == '?';
      shell_source_report_word_code(input, scan, word_start);
      if (has_word)
        scope->heredoc_phase =
            shell_source_heredoc_operand_phase(scope->heredoc_phase, operand);
      if (operand == SHELL_SOURCE_PARAMETER_PATTERN) {
        /* A heredoc pattern starts fresh word quoting. Do not let a later
         * default recover the preceding quoted operand through a stale
         * enclosing_double_quote, bypassing the saved heredoc phase.
         * Ordinary shell patterns retain their enclosing quote instead. */
        if (shell_source_heredoc_phase_present(scope->heredoc_phase))
          scope->enclosing_double_quote = false;
        scope->inherited_double_quote = false;
        scope->suppress_process = false;
        scope->heredoc = false;
        scope->ordinary_word = true;
      }
      if (operand == SHELL_SOURCE_PARAMETER_SUBSTRING) {
        if (word_start < length && input[word_start] == '}') {
          scan->malformed_parameter = ansi == NULL;
          return SHELL_SOURCE_SCAN_MALFORMED;
        }
        scope->substring_scope = true;
        scope->arithmetic_scope = true;
        scope->data_domain = false;
        scope->word_data = false;
        scope->suppress_process = true;
        scan->has_arithmetic = true;
        scan->has_expansion_abort = true;
      }
      scope->selector_pending = false;
      scope->selector_end = position;
      scope->word_start = word_start;
      scan->position = word_start;
      continue;
    }
    char c = input[position];
    bool heredoc_root = scope->heredoc && scope->closer == 0;
    if (heredoc_root && c == '\\' && position + 1 < length) {
      char next = input[position + 1];
      scan->position +=
          (next == '$' || next == '`' || next == '\\' || next == '\n') ? 2 : 1;
      continue;
    }
    if (ansi && c == '\\') {
      if (position + 1 < ansi->ansi_end && input[position + 1] == '\n') {
        scan->position = position + 2;
        continue;
      }
      shell_source_clear_expansion_prefix(scope);
      size_t escaped = position;
      while (escaped < ansi->ansi_end && input[escaped] == '\\') {
        SHELL_SOURCE_WORD_SCAN(1);
        if (shell_source_work_exhausted()) {
          scan->exhausted = true;
          return SHELL_SOURCE_SCAN_MALFORMED;
        }
        escaped++;
      }
      /* Every pair decodes to one backslash; an unpaired backslash
       * preceding an expansion opener survives ANSI decoding as another
       * backslash. Bash's second expansion sees an unescaped opener for
       * residues 0 and 3, including inside nested parameter operands. */
      if (escaped < ansi->ansi_end &&
          (input[escaped] == '$' || input[escaped] == '`' ||
           input[escaped] == '<' || input[escaped] == '>')) {
        size_t slashes = escaped - position;
        scan->position =
            slashes % 4 == 0 || slashes % 4 == 3 ? escaped : escaped + 1;
      } else {
        scan->position = escaped;
      }
      continue;
    }
    if (!scope->heredoc && !scope->in_single_quote && !scope->in_double_quote &&
        !scope->inherited_double_quote &&
        !shell_source_heredoc_phase_reexpanded(scope->heredoc_phase) &&
        c == '$' &&
        shell_source_logical_next_is(input, length, position, '\'', NULL)) {
      shell_source_report_word_code(input, scan, position);
      size_t ansi_after = position;
      shell_source_ansi_facts_t facts;
      if (!shell_source_decode_ansi_c_quote_impl(
              input, length, &ansi_after, NULL, NULL, SHELL_SOURCE_ANSI_WORD,
              &facts)) {
        scope->ansi_end = length;
        return SHELL_SOURCE_SCAN_INCOMPLETE;
      }
      scan->has_ansi_c = true;
      scan->has_ansi_locale |= facts.locale_dependent;
      if (scope->closer == '}' &&
          shell_source_ansi_quote_has_encoded_syntax(
              input, position, ansi_after, facts.value_end,
              position == scope->word_start && ansi_after < length &&
                  input[ansi_after] == '}')) {
        /* An encoded fragment is opaque to diagnostic source inspection,
         * not the remainder of its raw parameter operand. The received
         * quote boundary is known: continue at that boundary, without
         * lending decoded bytes or expansion prefixes to the next fragment.
         * Semantic consumers must still refuse this translation. */
        if (!scan->diagnostic_opaque_ansi_operand)
          return SHELL_SOURCE_SCAN_MALFORMED;
        shell_source_clear_expansion_prefix(scope);
        scan->position = ansi_after;
        shell_source_report_word_code(input, scan, ansi_after);
        continue;
      }
      /* Flush this opaque fragment in its containing byte domain. ansi_end
       * controls quote/expansion processing, not whether bytes are code. */
      scope->ansi_end = ansi_after - 1;
      shell_source_report_word_code(input, scan, ansi_after);
      scope->ansi_end = 0;
      scan->position = ansi_after;
      continue;
    }
    size_t ansi_open;
    if (!scope->heredoc && !scope->in_single_quote && !scope->in_double_quote &&
        (scope->inherited_double_quote ||
         shell_source_heredoc_phase_reexpanded(scope->heredoc_phase)) &&
        !scope->ansi_end && c == '$' &&
        shell_source_logical_next_is(input, length, position, '\'',
                                     &ansi_open)) {
      size_t ansi_after = position;
      shell_source_ansi_facts_t facts;
      if (!shell_source_decode_ansi_c_quote_impl(
              input, length, &ansi_after, NULL, NULL, SHELL_SOURCE_ANSI_WORD,
              &facts)) {
        shell_source_report_word_code(input, scan, position);
        scope->ansi_end = length;
        return SHELL_SOURCE_SCAN_INCOMPLETE;
      }
      scan->has_ansi_c = true;
      scan->has_ansi_nul |= facts.has_nul && scope->enclosing_double_quote;
      scan->has_ansi_locale |= facts.locale_dependent;
      if (scope->closer == '}' &&
          shell_source_ansi_quote_has_encoded_syntax(
              input, position, ansi_after, facts.value_end,
              position == scope->word_start && ansi_after < length &&
                  input[ansi_after] == '}')) {
        /* An encoded fragment is opaque to diagnostic source inspection,
         * not the remainder of its raw parameter operand. The received
         * quote boundary is known: continue at that boundary, without
         * lending decoded bytes or expansion prefixes to the next fragment.
         * Semantic consumers must still refuse this translation. */
        if (!scan->diagnostic_opaque_ansi_operand)
          return SHELL_SOURCE_SCAN_MALFORMED;
        shell_source_clear_expansion_prefix(scope);
        scan->position = ansi_after;
        shell_source_report_word_code(input, scan, ansi_after);
        continue;
      }
      shell_source_report_word_code(input, scan, position);
      if (scope->expansion_prefix) {
        scope->translated_prefix = true;
        if (facts.has_value &&
            shell_source_translated_expansion_join(
                scope->expansion_prefix, facts.first_byte,
                shell_source_process_substitution_enabled(scope)))
          return SHELL_SOURCE_SCAN_UNSUPPORTED;
        if (facts.has_value)
          shell_source_clear_expansion_prefix(scope);
      }
      if (facts.has_nul && scope->enclosing_double_quote) {
        /* This unsupported translation need not expose partial execution.
         * Raw grammar still consumes the complete fragment. */
        scan->position = ansi_after;
        shell_source_report_word_code(input, scan, ansi_after);
        continue;
      }
      scope->ansi_end = facts.value_end;
      scope->ansi_after = ansi_after;
      scan->position = ansi_open + 1;
      continue;
    }
    if (c == '\\' && !scope->in_single_quote && position + 1 < length) {
      size_t continued =
          shell_source_skip_escaped_line_endings(input, length, position);
      if (continued == position)
        shell_source_clear_expansion_prefix(scope);
      scan->position =
          continued != position ? continued
          : scope->delimiter_quote == '\'' && input[position + 1] == '\''
              ? position + 1
              : position + 2;
      continue;
    }
    /* Empty quotes are transparent in an inherited shell double-quoted
     * default. Ordinary-word and heredoc operands retain the quote boundary,
     * even when it contributes no bytes; their normal quote transition clears
     * a pending reconstructed opener. */
    if (!heredoc_root && !scope->ansi_end && scope->translated_prefix &&
        scope->inherited_double_quote && !scope->ordinary_word &&
        !shell_source_heredoc_phase_present(scope->heredoc_phase) && c == '"') {
      size_t close = shell_source_logical_following(input, length, position);
      if (close < length && input[close] == '"') {
        scan->position = close + 1;
        shell_source_report_word_code(input, scan, scan->position);
        continue;
      }
    }
    if (scope->inherited_double_quote && !scope->ansi_end &&
        (c == '\'' || c == '"')) {
      shell_source_clear_expansion_prefix(scope);
      if (!scope->delimiter_quote)
        scope->delimiter_quote = c;
      else if (scope->delimiter_quote == c)
        scope->delimiter_quote = 0;
    }
    if (!heredoc_root && c == '\'' && !scope->ansi_end &&
        !scope->in_double_quote && !scope->inherited_double_quote) {
      shell_source_clear_expansion_prefix(scope);
      shell_source_report_word_code(input, scan, position);
      scope->in_single_quote = !scope->in_single_quote;
      scan->position++;
      continue;
    }
    if (!heredoc_root && c == '"' && !scope->in_single_quote) {
      shell_source_clear_expansion_prefix(scope);
      shell_source_report_word_code(input, scan, position);
      scope->in_double_quote = !scope->in_double_quote;
      scan->position++;
      continue;
    }
    if (scope->in_single_quote) {
      scan->position++;
      continue;
    }
    bool reexpanded_word =
        ansi || scope->inherited_double_quote ||
        shell_source_heredoc_phase_reexpanded(scope->heredoc_phase);
    bool process_enabled = shell_source_process_substitution_enabled(scope);
    if (reexpanded_word && !shell_source_accept_expansion_byte(
                               scope, (unsigned char)c, process_enabled))
      return SHELL_SOURCE_SCAN_UNSUPPORTED;
    /* Legacy arithmetic has its own bracket grammar. Do not let its spaces
     * and parentheses become outer list syntax or manufacture a syntax-error
     * judgment. Semantic consumers already decline unsupported arithmetic. */
    if (c == '$' &&
        shell_source_logical_next_is(input, length, position, '[', NULL)) {
      scan->legacy_arithmetic = ansi == NULL;
      return SHELL_SOURCE_SCAN_MALFORMED;
    }
    if (scope->arithmetic_scope && c == '[')
      scan->has_arrays = true;
    if (!scope->heredoc && c == '$' && !scope->in_double_quote &&
        scope->delimiter_quote != '\'' &&
        shell_source_logical_next_is(input, length, position, '"', NULL))
      scan->has_locale_quote = true;
    if (c == '`') {
      size_t substitution_after = 0;
      bool escape_sensitive = false;
      bool complete = shell_source_scan_backtick(
          input, length, position,
          scope->in_double_quote || scope->inherited_double_quote,
          &substitution_after, &escape_sensitive);
      scan->has_backtick_escapes |= escape_sensitive;
      shell_source_report_word_code(input, scan, position);
      if (!complete) {
        scan->unfinished.kind = SHELL_SOURCE_SUBST_BACKTICK;
        scan->unfinished.backtick_escapes = escape_sensitive;
        scan->unfinished.body_start = position + 1;
        scan->unfinished.body_length = length - position - 1;
        scan->code_start = length;
        return SHELL_SOURCE_SCAN_INCOMPLETE;
      }
      if (ansi && (substitution_after > ansi->ansi_end ||
                   shell_source_ansi_child_needs_translation(
                       input, position + 1, substitution_after - 1))) {
        if (shell_source_resume_translated_ansi_child(scan, ansi,
                                                      substitution_after))
          continue;
        return SHELL_SOURCE_SCAN_UNSUPPORTED;
      }
      shell_source_clear_expansion_prefix(scope);
      scan->code_start = substitution_after;
      *start = position;
      *after = substitution_after;
      *kind = SHELL_SOURCE_SUBST_BACKTICK;
      scan->position = substitution_after;
      return SHELL_SOURCE_SCAN_FOUND;
    }
    size_t brace;
    if (c == '$' &&
        shell_source_logical_next_is(input, length, position, '{', &brace)) {
      shell_source_report_word_code(input, scan, position);
      if (shell_source_resource_error() != SHELL_OK)
        return SHELL_SOURCE_SCAN_MALFORMED;
      size_t selector =
          shell_source_skip_escaped_line_endings(input, length, brace + 1);
      size_t head_after = 0;
      bool indirect, length_operator;
      shell_source_parameter_status_t head = shell_source_skip_parameter_head(
          input, length, selector, &head_after, &indirect, &length_operator);
      if (head != SHELL_SOURCE_PARAMETER_COMPLETE) {
        scan->position = head_after;
        scan->malformed_parameter =
            head == SHELL_SOURCE_PARAMETER_MALFORMED && ansi == NULL;
        return head == SHELL_SOURCE_PARAMETER_INCOMPLETE
                   ? SHELL_SOURCE_SCAN_INCOMPLETE
                   : SHELL_SOURCE_SCAN_MALFORMED;
      }
      if (scan->scope_count >= SHELL_MAX_SUBCOMMANDS) {
        scan->exhausted = true;
        return SHELL_SOURCE_SCAN_MALFORMED;
      }
      if (!shell_source_note_parameter(input, length, selector, scan, indirect,
                                       length_operator))
        return SHELL_SOURCE_SCAN_MALFORMED;
      shell_source_clear_expansion_prefix(scope);
      unsigned ansi_owner = shell_source_child_ansi_owner(scan);
      scan->scopes[scan->scope_count++] = *scope;
      scan->position = head_after;
      if (heredoc_root)
        scope->heredoc_phase = SHELL_SOURCE_HEREDOC_PHASE_ROOT;
      else if (scope->in_double_quote &&
               shell_source_heredoc_phase_present(scope->heredoc_phase))
        scope->heredoc_phase = SHELL_SOURCE_HEREDOC_PHASE_BLOCKED;
      scope->ordinary_word &= !scope->in_double_quote;
      scope->enclosing_double_quote |= scope->in_double_quote;
      scope->suppress_process =
          scope->suppress_process || scope->enclosing_double_quote ||
          shell_source_heredoc_phase_present(scope->heredoc_phase) ||
          scope->inherited_double_quote;
      scope->inherited_double_quote =
          (scope->inherited_double_quote || scope->enclosing_double_quote ||
           shell_source_heredoc_phase_inherits_word(scope->heredoc_phase));
      scope->in_single_quote = false;
      scope->in_double_quote = false;
      scope->delimiter_quote = 0;
      scope->arithmetic_scope = false;
      scope->substring_scope = false;
      scope->selector_pending = true;
      scope->selector_indirect = indirect;
      scope->selector_subscript = false;
      scope->ansi_end = 0;
      scope->ansi_after = 0;
      scope->ansi_owner = ansi_owner;
      scope->closer = '}';
      scope->expansion_start = position;
      continue;
    }
    size_t open = 0;
    bool arithmetic_prefix = c == '$' && shell_source_dollar_arithmetic_open(
                                             input, length, position, &open);
    bool arithmetic = true;
    size_t framed_after, frame_epoch = shell_source_scan_limit_epoch;
    bool framed = arithmetic_prefix &&
                  shell_source_frame_dollar_parens(input, length, position,
                                                   &framed_after, &arithmetic);
    bool fallback = framed && !arithmetic;
    bool received_subshell = false;
    if (arithmetic_prefix && !framed &&
        frame_epoch == shell_source_scan_limit_epoch &&
        !shell_source_work_exhausted()) {
      size_t command_open, content, frame_after;
      /* The frame reader refuses, without setting it, only when the byte
       * after the first opening parenthesis is not another one, which
       * shell_source_dollar_parentheses_open has ruled out. The start value
       * keeps the later read defined for the compiler. */
      size_t end = 0;
      if (shell_source_dollar_parentheses_open(input, length, position,
                                               &command_open) &&
          shell_source_arithmetic_command(input, length, command_open, &content,
                                          &end, &frame_after) ==
              SHELL_ARITHMETIC_FRAME_NONE &&
          frame_epoch == shell_source_scan_limit_epoch) {
        /* A complete subshell alternative need not have arrived yet. The
         * first balanced interior already rules out arithmetic if its next
         * logical byte cannot become the second closing parenthesis. */
        size_t close = shell_source_logical_following(input, length, end);
        received_subshell = close < length && input[close] != ')' &&
                            !(input[close] == '\\' && close + 1 == length);
      }
    }
    if (arithmetic_prefix && !fallback && !received_subshell) {
      if (scan->scope_count >= SHELL_MAX_SUBCOMMANDS) {
        scan->exhausted = true;
        return SHELL_SOURCE_SCAN_MALFORMED;
      }
      scan->has_arithmetic = true;
      scan->has_expansion_abort = true;
      scan->arithmetic_depth++;
      shell_source_report_word_code(input, scan, open + 1);
      shell_source_clear_expansion_prefix(scope);
      unsigned ansi_owner = shell_source_child_ansi_owner(scan);
      scan->scopes[scan->scope_count++] = *scope;
      scan->position = open + 1;
      *scope =
          (shell_source_expansion_scope_t){.suppress_process = true,
                                           .conditional = scope->conditional,
                                           .guard_start = scope->guard_start,
                                           .guard_parent = scope->guard_parent,
                                           .ansi_owner = ansi_owner,
                                           .arithmetic_scope = true,
                                           .closer = ')',
                                           .expansion_start = position,
                                           .parentheses = 1};
      continue;
    }
    if (c == '$' &&
        shell_source_dollar_parentheses_open(input, length, position, &open)) {
      size_t substitution_after = fallback ? framed_after : 0;
      shell_source_report_word_code(input, scan, position);
      if (!fallback && !shell_source_find_balanced_parentheses(
                           input, length, open, &substitution_after)) {
        scan->unfinished.kind = SHELL_SOURCE_SUBST_COMMAND;
        scan->unfinished.body_start = open + 1;
        scan->unfinished.body_length = length - open - 1;
        scan->code_start = length;
        return SHELL_SOURCE_SCAN_INCOMPLETE;
      }
      if (ansi && (substitution_after > ansi->ansi_end ||
                   shell_source_ansi_child_needs_translation(
                       input, open + 1, substitution_after - 1))) {
        if (shell_source_resume_translated_ansi_child(scan, ansi,
                                                      substitution_after))
          continue;
        return SHELL_SOURCE_SCAN_UNSUPPORTED;
      }
      shell_source_clear_expansion_prefix(scope);
      scan->code_start = substitution_after;
      *start = position;
      *after = substitution_after;
      *kind = SHELL_SOURCE_SUBST_COMMAND;
      scan->position = substitution_after;
      return SHELL_SOURCE_SCAN_FOUND;
    }
    bool raw_process = scan->inspect_raw_process && !process_enabled && !ansi &&
                       !scan->arithmetic_depth && !scope->in_double_quote &&
                       !scope->delimiter_quote &&
                       (scope->closer == ']' || scope->closer == '}');
    if ((process_enabled || raw_process) && (c == '<' || c == '>') &&
        shell_source_process_substitution_open(input, length, position,
                                               &open)) {
      size_t substitution_after = 0;
      shell_source_report_word_code(input, scan, position);
      if (!shell_source_find_balanced_parentheses(input, length, open,
                                                  &substitution_after)) {
        if (raw_process) {
          /* Preserve the received grammar-only child independently of
           * the ordinary expansion walk and its unfinished diagnostics. */
          if (!scan->raw_open_body_start)
            scan->raw_open_body_start = open + 1;
          scan->position++;
          continue;
        }
        scan->unfinished.kind = c == '<' ? SHELL_SOURCE_SUBST_PROCESS_INPUT
                                         : SHELL_SOURCE_SUBST_PROCESS_OUTPUT;
        scan->unfinished.body_start = open + 1;
        scan->unfinished.body_length = length - open - 1;
        scan->code_start = length;
        return SHELL_SOURCE_SCAN_INCOMPLETE;
      }
      if (ansi && (substitution_after > ansi->ansi_end ||
                   shell_source_ansi_child_needs_translation(
                       input, open + 1, substitution_after - 1))) {
        if (shell_source_resume_translated_ansi_child(scan, ansi,
                                                      substitution_after))
          continue;
        return SHELL_SOURCE_SCAN_UNSUPPORTED;
      }
      shell_source_clear_expansion_prefix(scope);
      scan->code_start = substitution_after;
      *start = position;
      *after = substitution_after;
      *kind = c == '<' ? SHELL_SOURCE_SUBST_PROCESS_INPUT
                       : SHELL_SOURCE_SUBST_PROCESS_OUTPUT;
      scan->raw_process_only = raw_process;
      scan->position = raw_process ? position + 1 : substitution_after;
      return SHELL_SOURCE_SCAN_FOUND;
    }
    if (c == '$') {
      size_t variable_after;
      if (shell_source_skip_variable_expansion(input, length, position,
                                               &variable_after)) {
        size_t selector =
            shell_source_logical_following(input, length, position);
        if (!shell_source_note_parameter(input, variable_after, selector, scan,
                                         false, false))
          return SHELL_SOURCE_SCAN_MALFORMED;
        shell_source_clear_expansion_prefix(scope);
        scan->position = variable_after;
        continue;
      }
    }
    if (!scope->ansi_end) {
      bool parameter_unquoted =
          scope->inherited_double_quote
              ? scope->delimiter_quote == 0
              : !scope->in_single_quote && !scope->in_double_quote;
      if (scope->closer == '}' && c == '}' && position >= scope->selector_end &&
          parameter_unquoted) {
        bool substring = scope->substring_scope;
        size_t operand_start = scope->word_start;
        scan->position++;
        shell_source_report_word_code(input, scan, scan->position);
        *scope = scan->scopes[--scan->scope_count];
        if (substring) {
          *start = operand_start;
          *after = position;
          *kind = SHELL_SOURCE_EXPANSION_SUBSTRING;
          return SHELL_SOURCE_SCAN_FOUND;
        }
        continue;
      }
      if (scope->closer == ')' && !scope->in_single_quote &&
          !scope->in_double_quote) {
        if (c == '(')
          scope->parentheses++;
        if (c == ')') {
          if (--scope->parentheses == 0) {
            size_t close =
                shell_source_logical_following(input, length, position);
            if (close >= length ||
                (input[close] == '\\' && close + 1 == length))
              return SHELL_SOURCE_SCAN_INCOMPLETE;
            if (input[close] != ')')
              return SHELL_SOURCE_SCAN_MALFORMED;
            size_t arithmetic_start = scope->expansion_start;
            scan->position = close + 1;
            shell_source_report_word_code(input, scan, scan->position);
            *scope = scan->scopes[--scan->scope_count];
            if (--scan->arithmetic_depth == 0) {
              *start = arithmetic_start;
              *after = scan->position;
              *kind = SHELL_SOURCE_EXPANSION_ARITHMETIC;
              return SHELL_SOURCE_SCAN_FOUND;
            }
            continue;
          }
        }
      }
      if (scope->closer == ']' && !scope->in_single_quote &&
          !scope->in_double_quote) {
        if (c == '[')
          scope->parentheses++;
        if (c == ']' && --scope->parentheses == 0) {
          scan->position++;
          shell_source_report_word_code(input, scan, scan->position);
          *scope = scan->scopes[--scan->scope_count];
          continue;
        }
      }
      if (scope->arithmetic_scope && !scope->in_single_quote &&
          !scope->in_double_quote) {
        if (shell_ascii_digit((unsigned char)c)) {
          shell_source_arithmetic_number_t number;
          shell_source_scan_arithmetic_number(input, length, position, &number);
          /* Rejected spellings still consume a digit prefix. */
          scan->position = number.after;
          continue;
        }
        if (shell_ascii_alpha((unsigned char)c) || c == '_')
          scan->has_arithmetic_variables = true;
      }
    }
    scan->position++;
  }
  return scan->scope_count ? SHELL_SOURCE_SCAN_INCOMPLETE
                           : SHELL_SOURCE_SCAN_DONE;
}

/* A translated child or reconstructed opener has no immutable source span.
 * Diagnostic consumers already tolerate that unsupported operand. Resume only
 * at a proven raw parameter boundary, so independently received suffixes do
 * not disappear with the untranslated child. Semantic scans never use this
 * recovery. Do not recover from resource refusal or an unfinished frame. */
static inline bool
shell_source_resume_opaque_parameter(const char *input, size_t length,
                                     shell_source_substitution_scan_t *scan) {
  for (unsigned depth = scan->scope_count; depth > 0; --depth) {
    const shell_source_expansion_scope_t *scope =
        depth == scan->scope_count ? &scan->scope : &scan->scopes[depth];
    if (scope->closer != '}' || scope->ansi_owner)
      continue;
    /* The ordinary parameter framer does not establish a translated
     * heredoc operand's context. Limit this recovery to shell-word quotes. */
    if (!scope->enclosing_double_quote || scope->heredoc ||
        shell_source_heredoc_phase_present(scope->heredoc_phase))
      return false;
    size_t after;
    size_t limit_epoch = shell_source_scan_limit_epoch;
    if (!shell_source_skip_framed_parameter(input, length,
                                            scope->expansion_start, &after) ||
        limit_epoch != shell_source_scan_limit_epoch || after <= scan->position)
      return false;
    while (scan->scope_count >= depth) {
      if (scan->scope.closer == ')')
        --scan->arithmetic_depth;
      scan->scope = scan->scopes[--scan->scope_count];
    }
    scan->position = after;
    scan->unfinished.body_start = 0;
    shell_source_clear_expansion_prefix(&scan->scope);
    return true;
  }
  return false;
}

/* The observer also sees received code at unfinished arithmetic/quote EOF.
 * An unfinished executable child is opaque to the parent just like a closed
 * child. Its descriptor supplies the boundary's separate nested domain.
 * Initialize scope.data_domain for a literal heredoc root, independently of
 * scope.heredoc's quote rules. Observer-free semantic consumers use the same
 * expansion events and need no byte-domain traversal of their own. */
static inline SHELL_NONNULL(3, 4, 5, 6) shell_source_scan_status_t
    shell_source_next_word_expansion(const char *input, size_t length,
                                     shell_source_substitution_scan_t *scan,
                                     size_t *start, size_t *after,
                                     shell_source_substitution_kind_t *kind) {
  /* The event is published only with FOUND. Keeping it local makes that
   * contract visible, so callers' outputs are written exactly when read. */
  size_t event_start = 0, event_after = 0;
  shell_source_substitution_kind_t event_kind = SHELL_SOURCE_SUBST_COMMAND;
  scan->raw_process_only = false;
  for (;;) {
    size_t limit_epoch = shell_source_scan_limit_epoch;
    scan->malformed_parameter = false;
    scan->legacy_arithmetic = false;
    if (shell_source_resource_error() != SHELL_OK) {
      scan->exhausted = true;
      return SHELL_SOURCE_SCAN_MALFORMED;
    }
    shell_source_scan_status_t status = shell_source_next_word_expansion_body(
        input, length, scan, &event_start, &event_after, &event_kind);
    if (limit_epoch != shell_source_scan_limit_epoch ||
        shell_source_resource_error() != SHELL_OK) {
      scan->exhausted = true;
      status = SHELL_SOURCE_SCAN_MALFORMED;
    }
    if ((status == SHELL_SOURCE_SCAN_INCOMPLETE ||
         status == SHELL_SOURCE_SCAN_MALFORMED) &&
        !scan->exhausted && shell_source_clipped_ansi(scan)) {
      shell_source_discard_clipped_ansi(scan);
      shell_source_report_word_code(input, scan, scan->position);
      continue;
    }
    if (status == SHELL_SOURCE_SCAN_UNSUPPORTED &&
        scan->diagnostic_opaque_ansi_operand && !scan->exhausted &&
        !scan->code_visitor && !scan->parameter_visitor) {
      if (shell_source_resume_opaque_parameter(input, length, scan))
        continue;
      if (limit_epoch != shell_source_scan_limit_epoch) {
        scan->exhausted = true;
        status = SHELL_SOURCE_SCAN_MALFORMED;
      }
    }
    size_t end =
        status == SHELL_SOURCE_SCAN_INCOMPLETE ? length : scan->position;
    shell_source_report_word_code(input, scan, end);
    if (shell_source_resource_error() != SHELL_OK) {
      scan->exhausted = true;
      return SHELL_SOURCE_SCAN_MALFORMED;
    }
    if (status == SHELL_SOURCE_SCAN_FOUND) {
      *start = event_start;
      *after = event_after;
      *kind = event_kind;
    }
    return status;
  }
}

/* Compatibility adapter for consumers that need only executable command or
 * process substitutions. The same stream still gathers semantic features and
 * validates expansion scope boundaries through DONE. */
static inline SHELL_NONNULL(3, 4, 5, 6) shell_source_scan_status_t
    shell_source_next_executable_substitution(
        const char *input, size_t length,
        shell_source_substitution_scan_t *scan, size_t *start, size_t *after,
        shell_source_substitution_kind_t *kind) {
  for (;;) {
    size_t event_start = 0, event_after = 0;
    shell_source_substitution_kind_t event_kind = SHELL_SOURCE_SUBST_COMMAND;
    shell_source_scan_status_t status = shell_source_next_word_expansion(
        input, length, scan, &event_start, &event_after, &event_kind);
    if (status != SHELL_SOURCE_SCAN_FOUND)
      return status;
    if (event_kind != SHELL_SOURCE_EXPANSION_ARITHMETIC &&
        event_kind != SHELL_SOURCE_EXPANSION_SUBSTRING) {
      *start = event_start;
      *after = event_after;
      *kind = event_kind;
      return SHELL_SOURCE_SCAN_FOUND;
    }
  }
}

/* A completed executable event owns its closing delimiter. Replaying a
 * physical opener can still exhaust work (notably across backslash-LF).
 * Check its sentinel before forming a pointer or subtracting a body length.
 * Only a successful result establishes a borrowed, possibly empty span. */
static inline SHELL_NONNULL(1, 6, 7) bool shell_source_executable_body_span(
    const char *input, size_t length, size_t start, size_t after,
    shell_source_substitution_kind_t kind, size_t *body_start,
    size_t *body_length) {
  *body_start = *body_length = 0;
  if (shell_source_resource_error() != SHELL_OK || start >= after ||
      after > length || after - start < 2)
    return false;
  size_t open = start;
  if (kind != SHELL_SOURCE_SUBST_BACKTICK) {
    if (kind != SHELL_SOURCE_SUBST_COMMAND &&
        kind != SHELL_SOURCE_SUBST_PROCESS_INPUT &&
        kind != SHELL_SOURCE_SUBST_PROCESS_OUTPUT)
      return false;
    open = shell_source_logical_following(input, after, start);
  }
  if (shell_source_resource_error() != SHELL_OK || open >= after - 1)
    return false;
  *body_start = open + 1;
  *body_length = after - *body_start - 1;
  return true;
}

/* Classification of a lexically validated word, not a syntax boundary. The
 * first executable span suffices; callers needing rejection of untrusted raw
 * syntax consume the iterator through DONE instead. */
static inline bool
shell_source_word_has_executable_substitution(const char *input,
                                              size_t length) {
  shell_source_substitution_scan_t scan = {0};
  size_t start = 0, after = 0;
  shell_source_substitution_kind_t kind;
  while (shell_source_next_executable_substitution(input, length, &scan, &start,
                                                   &after, &kind) ==
         SHELL_SOURCE_SCAN_FOUND) {
    /* The traversal retains empty process fragments for source consumers,
     * but those fragments supply no pathname and execute no nested stage. */
    if (kind == SHELL_SOURCE_SUBST_PROCESS_INPUT ||
        kind == SHELL_SOURCE_SUBST_PROCESS_OUTPUT) {
      bool empty =
          shell_source_empty_process_word(input + start, after - start);
      if (shell_source_resource_error() != SHELL_OK)
        return false;
      if (empty)
        continue;
    }
    return true;
  }
  return false;
}

/* A positive indexed assignment requires a physical closing bracket followed
 * by logical '=' or '+='. This is only a negative prefilter: the bracket
 * may itself be protected or nested, so a hit still needs real framing. */
static inline SHELL_NONNULL(1) bool shell_source_possible_indexed_assignment(
    const char *input, size_t length, size_t open) {
  for (size_t cursor = open + 1; cursor < length; ++cursor) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_resource_error() != SHELL_OK)
      return false;
    if (input[cursor] != ']')
      continue;
    size_t next = shell_source_logical_following(input, length, cursor);
    if (next < length && input[next] == '+')
      next = shell_source_logical_following(input, length, next);
    if (shell_source_resource_error() != SHELL_OK)
      return false;
    if (next < length && input[next] == '=')
      return true;
  }
  return false;
}

/* Recognize scalar or indexed assignment spelling, including += and logical
 * continuations. This does not establish assignment eligibility or evaluate a
 * subscript. input is an immutable readable span; equals receives the operator
 * offset only on success. */
static inline SHELL_NONNULL(1, 3) bool shell_source_assignment_equals(
    const char *input, size_t length, size_t *equals) {
  size_t position = shell_source_skip_escaped_line_endings(input, length, 0);
  if (shell_source_resource_error() != SHELL_OK || position == length ||
      !(shell_ascii_alpha((unsigned char)input[position]) ||
        input[position] == '_'))
    return false;
  position = shell_source_prefix_identifier_end(input, length, position);
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  if (position < length && input[position] == '[') {
    /* An '=' inside a bracket pattern or a non-assignment suffix is
     * insufficient to justify allocating persistent subscript facts. */
    if (!shell_source_possible_indexed_assignment(input, length, position) ||
        !shell_source_skip_array_subscript(input, length, position, &position))
      return false;
    position = shell_source_skip_escaped_line_endings(input, length, position);
  }
  if (position < length && input[position] == '+')
    position = shell_source_logical_following(input, length, position);
  if (shell_source_resource_error() != SHELL_OK || position == length ||
      input[position] != '=')
    return false;
  *equals = position;
  return true;
}

/* Recognize a compound-array opener, including a received unfinished body.
 * This shape does not establish lexical assignment eligibility: unlike
 * a[0]=word, a=(one two) cannot be an ordinary command or redirect argument. */
static inline SHELL_NONNULL(1) bool shell_source_array_assignment_is_compound(
    const char *input, size_t length) {
  size_t position;
  if (!shell_source_assignment_equals(input, length, &position))
    return false;
  position = shell_source_logical_following(input, length, position);
  return position < length && input[position] == '(';
}

/* Skip one complete shell word while retaining its raw source span. Unquoted
 * parentheses delimit the outer word; quotes and expansion bodies above keep
 * their parentheses opaque. Unlike a
 * redirect operand, this reports an incomplete substitution or quote so
 * callers that need complete syntax can reject it rather than flattening the
 * remainder into ordinary text. */
static inline SHELL_NONNULL(1, 3, 5) shell_source_scan_step_t
    shell_source_scan_word_frame(const char *input, size_t length,
                                 shell_source_scan_frame_t *frame,
                                 bool child_failed, size_t *after) {
  size_t position = frame->cursor;
  if (child_failed) {
    if (frame->kind == SHELL_SCAN_PATTERN_WORD ||
        !shell_source_extglob_is_parameter_tail(input, position))
      return SHELL_SCAN_INCOMPLETE;
    ++position;
  }
  while (position < length) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return SHELL_SCAN_INCOMPLETE;
    char c = input[position];
    size_t pid_after = 0;
    if (shell_source_skip_pid_parameter(input, length, position, &pid_after)) {
      position = pid_after;
      continue;
    }
    if (c == '$' &&
        shell_source_logical_next_is(input, length, position, '{', NULL)) {
      return shell_source_scan_suspend(frame, SHELL_SCAN_PARAMETER, position,
                                       position);
    }
    size_t glob_open;
    if (shell_source_extglob_open(input, length, position, &glob_open))
      return shell_source_scan_suspend(frame, SHELL_SCAN_EXTGLOB, position,
                                       glob_open);
    if (c == '$' &&
        shell_source_logical_next_is(input, length, position, '\'', NULL)) {
      size_t quoted = 0;
      if (!shell_source_skip_complete_ansi_c_quote(input, length, position,
                                                   &quoted))
        return SHELL_SCAN_INCOMPLETE;
      position = quoted;
      continue;
    }
    if (c == '\\') {
      if (position + 1 >= length)
        return SHELL_SCAN_INCOMPLETE;
      position += 2;
      continue;
    }
    if (c == '"')
      return shell_source_scan_suspend(frame, SHELL_SCAN_DOUBLE_QUOTE, position,
                                       position);
    if (c == '\'' || c == '`') {
      size_t quoted = 0;
      if (!shell_source_skip_complete_literal_quote(input, length, position, c,
                                                    &quoted))
        return SHELL_SCAN_INCOMPLETE;
      position = quoted;
      continue;
    }
    size_t array_open;
    if (c == '$' && shell_source_logical_next_is(input, length, position, '[',
                                                 &array_open)) {
      return shell_source_scan_suspend(frame, SHELL_SCAN_ARRAY, position,
                                       array_open);
    }
    if (c == '$' &&
        shell_source_dollar_arithmetic_open(input, length, position, NULL)) {
      return shell_source_scan_suspend(frame, SHELL_SCAN_FRAMED_ARITHMETIC,
                                       position, position);
    }
    size_t open = 0;
    if ((c == '$' && shell_source_dollar_parentheses_open(input, length,
                                                          position, &open)) ||
        ((c == '<' || c == '>') && shell_source_process_substitution_open(
                                       input, length, position, &open))) {
      return shell_source_scan_suspend(frame, SHELL_SCAN_PARENS, position,
                                       open);
    }
    if ((frame->kind != SHELL_SCAN_WORD_ALLOW_PARENS &&
         (c == '(' || c == ')')) ||
        shell_source_space((unsigned char)c) || c == '|' || c == ';' ||
        c == '&' || c == '<' || c == '>' || c == '\n')
      break;
    position++;
  }
  if (shell_source_work_exhausted())
    return SHELL_SCAN_INCOMPLETE;
  *after = position;
  return SHELL_SCAN_COMPLETE;
}

static inline bool shell_source_skip_shell_word_impl(const char *input,
                                                     size_t length,
                                                     size_t position,
                                                     size_t *after,
                                                     bool stop_groups) {
  return input && after && position <= length &&
         shell_source_scan_frames(input, length, position, after,
                                  stop_groups ? SHELL_SCAN_WORD
                                              : SHELL_SCAN_WORD_ALLOW_PARENS) ==
             SHELL_SCAN_COMPLETE;
}

static inline bool shell_source_skip_shell_word(const char *input,
                                                size_t length, size_t position,
                                                size_t *after) {
  return shell_source_skip_shell_word_impl(input, length, position, after,
                                           true);
}

static inline bool shell_source_skip_pattern_context_word(const char *input,
                                                          size_t length,
                                                          size_t position,
                                                          size_t *after) {
  return input && after && position <= length &&
         shell_source_scan_frames(input, length, position, after,
                                  SHELL_SCAN_PATTERN_WORD) ==
             SHELL_SCAN_COMPLETE;
}

/* The word scanner reports a final lone backslash incomplete, since received
 * input may continue it. A complete source ends the word there, and Bash reads
 * the backslash as a literal byte (`test \` has the argument `\`). Skip one
 * word of a complete source, recovering that end when everything before the
 * backslash is a complete word. input is an immutable span, position < length,
 * and after is written only on success. */
static SHELL_NONNULL(1, 4) inline bool shell_source_skip_complete_shell_word(
    const char *input, size_t length, size_t position, size_t *after) {
  if (shell_source_skip_shell_word(input, length, position, after))
    return true;
  size_t body = 0;
  if (shell_source_work_exhausted() || input[length - 1] != '\\' ||
      !shell_source_skip_shell_word(input, length - 1, position, &body) ||
      body != length - 1 || shell_source_work_exhausted())
    return false;
  *after = length;
  return true;
}

/* A compound assignment contains element words, not a command list. Frame
 * an element-leading bracket before scanning its ordinary word suffix.
 * Only [subscript]= or [subscript]+= owns an explicit index. */
typedef struct {
  size_t position;
} shell_source_array_elements_t;

typedef struct {
  size_t start, value, end;
  bool word;
} shell_source_array_element_t;

static inline SHELL_NONNULL(1, 3, 4) bool shell_source_next_array_element(
    const char *input, size_t length, shell_source_array_elements_t *elements,
    shell_source_array_element_t *element) {
  size_t start =
      shell_source_skip_list_trivia(input, length, elements->position);
  if (start >= length || shell_source_resource_error() != SHELL_OK)
    return false;
  shell_source_array_element_t candidate = {
      .start = start, .value = start, .word = true};
  size_t after, tail = start;
  if (input[start] == '[') {
    if (!shell_source_skip_array_subscript(input, length, start, &tail)) {
      candidate.word = false;
      after = length;
      goto publish;
    }
    if (shell_source_array_element_assignment(input, length, tail,
                                              &candidate.value))
      tail = candidate.value;
  }
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  if (tail == length) {
    after = length;
  } else if (!shell_source_skip_complete_shell_word(input, length, tail,
                                                    &after)) {
    /* Preserve diagnostic recovery for unframed elements; the lexical
     * projection does not establish compound-array semantic support. */
    after = length;
    candidate.word = false;
  } else if (after == start) {
    after = start + 1;
    candidate.word = false;
  }
publish:
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  candidate.end = after;
  *element = candidate;
  elements->position = after;
  return true;
}

/* Recognize Bash's file-content substitution from its complete body, not its
 * first byte. A single fd-0 input redirect may have list trivia and one final
 * semicolon. Other commands, descriptors, or redirects are ordinary shell
 * execution. The caller supplies a syntactically validated immutable body;
 * outputs borrow the original operand, with no decoding or allocation. */
static SHELL_NONNULL(1, 3, 4) inline bool shell_source_file_substitution(
    const char *input, size_t length, size_t *operand_start,
    size_t *operand_end) {
  size_t position = shell_source_skip_list_trivia(input, length, 0);
  size_t operator_position = position;
  uint32_t descriptor = 0;
  shell_source_io_number_t number = shell_source_parse_io_number(
      input, position, length, &operator_position, &descriptor);
  if (number == SHELL_SOURCE_IO_NUMBER_OVERFLOW ||
      (number == SHELL_SOURCE_IO_NUMBER_VALID && descriptor != 0))
    return false;
  operator_position =
      shell_source_skip_escaped_line_endings(input, length, operator_position);
  if (operator_position == length || input[operator_position] != '<')
    return false;
  position = shell_source_logical_following(input, length, operator_position);
  if (position < length && (input[position] == '<' || input[position] == '>' ||
                            input[position] == '&' || input[position] == '('))
    return false;
  position = shell_source_skip_inline_continuations(input, length, position);
  size_t after = position;
  if (!shell_source_skip_shell_word(input, length, position, &after) ||
      after == position)
    return false;
  size_t tail = shell_source_skip_list_trivia(input, length, after);
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  if (tail < length && input[tail] == ';')
    tail = shell_source_skip_list_trivia(input, length, tail + 1);
  if (tail != length || shell_source_resource_error() != SHELL_OK)
    return false;
  *operand_start = position;
  *operand_end = after;
  return true;
}

/* Check a word boundary at target <= length in a checked immutable span. */
bool shell_source_token_boundary(const char *input, size_t length,
                                 size_t target) SHELL_NONNULL(1);

/* Determine whether a descriptor starts a whole shell word. Scan opaque word
 * fragments together: the ')' of $(producer) must not behave like a group
 * closer. Physical whitespace and compact descriptor-close boundaries
 * require the actual lexical word roles. */
static inline bool shell_source_word_boundary(const char *input, size_t length,
                                              size_t target) {
  if (!input || target > length)
    return false;
  if (target == 0)
    return true;
  unsigned char previous = (unsigned char)input[target - 1];
  if (shell_source_space(previous) || previous == '-' ||
      (previous && strchr(";|&<>()}", previous)))
    return shell_source_token_boundary(input, length, target);
  return false;
}

typedef enum {
  SHELL_SOURCE_FD_PREFIX_NONE,
  SHELL_SOURCE_FD_PREFIX_CLOSED,
  SHELL_SOURCE_FD_PREFIX_PENDING,
  SHELL_SOURCE_FD_PREFIX_ESCAPE,
} shell_source_fd_prefix_t;

/* One forward recognition of Bash's {name} redirector. A known word start
 * and start <= end are required. CLOSED supplies the offset after '}',
 * PENDING reaches received EOF in an appendable name, and ESCAPE locates
 * its final backslash which can still acquire LF. NONE is not a name prefix.
 * Continuations are removed without copying; quotes/ordinary escapes are
 * not identifier bytes. Complete consumers accept CLOSED only. */
static SHELL_NONNULL(1, 4) inline shell_source_fd_prefix_t
    shell_source_probe_named_fd_at_word_start(const char *input, size_t start,
                                              size_t end, size_t *after) {
  *after = start;
  if (start == end || input[start] != '{')
    return SHELL_SOURCE_FD_PREFIX_NONE;

  size_t position = start + 1;
  bool first = true;
  for (;;) {
    size_t next = shell_source_skip_escaped_line_endings(input, end, position);
    if (shell_source_work_exhausted())
      return SHELL_SOURCE_FD_PREFIX_NONE;
    SHELL_SOURCE_WORD_SCAN(next - position);
    if (shell_source_work_exhausted())
      return SHELL_SOURCE_FD_PREFIX_NONE;
    position = next;
    if (position == end) {
      *after = end;
      return SHELL_SOURCE_FD_PREFIX_PENDING;
    }
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return SHELL_SOURCE_FD_PREFIX_NONE;
    unsigned char c = (unsigned char)input[position];
    if (c == '\\' && position + 1 == end) {
      *after = position;
      return SHELL_SOURCE_FD_PREFIX_ESCAPE;
    }
    if (c == '}') {
      if (first)
        return SHELL_SOURCE_FD_PREFIX_NONE;
      *after = position + 1;
      return SHELL_SOURCE_FD_PREFIX_CLOSED;
    }
    if (first ? !(shell_ascii_alpha(c) || c == '_')
              : !(shell_ascii_alnum(c) || c == '_'))
      return SHELL_SOURCE_FD_PREFIX_NONE;
    first = false;
    position++;
  }
}

/* Complete {name} recognition, with the original no-match offset contract.
 * Known word start, start <= end, and distinct required output storage. */
static SHELL_NONNULL(
    1,
    4) inline bool shell_source_parse_named_fd_at_word_start(const char *input,
                                                             size_t start,
                                                             size_t end,
                                                             size_t *after) {
  size_t parsed;
  bool complete =
      shell_source_probe_named_fd_at_word_start(input, start, end, &parsed) ==
      SHELL_SOURCE_FD_PREFIX_CLOSED;
  *after = complete ? parsed : start;
  return complete;
}

/* Received-tail projection at a nonempty known word start. Only PENDING or
 * ESCAPE can be returned besides NONE; diagnostic receives the redirector's
 * start or its final backslash respectively. Numeric bounds and identifier
 * spelling are the same as complete redirect recognition. This is local
 * lexical work, not a rescan of preceding source or a new public parse mode.
 */
static SHELL_NONNULL(1, 4) inline shell_source_fd_prefix_t
    shell_source_pending_fd_prefix(const char *input, size_t start, size_t end,
                                   size_t *diagnostic) {
  /* A standalone received escape may disappear into a line continuation,
   * leaving the closed compound's grammar unchanged. */
  if (start + 1 == end && input[start] == '\\') {
    *diagnostic = start;
    return SHELL_SOURCE_FD_PREFIX_ESCAPE;
  }
  size_t after;
  if (input[start] == '{') {
    shell_source_fd_prefix_t status =
        shell_source_probe_named_fd_at_word_start(input, start, end, &after);
    if (status == SHELL_SOURCE_FD_PREFIX_NONE)
      return status;
    if (status != SHELL_SOURCE_FD_PREFIX_CLOSED) {
      *diagnostic = status == SHELL_SOURCE_FD_PREFIX_ESCAPE ? after : start;
      return status;
    }
  } else {
    if (!shell_ascii_digit((unsigned char)input[start]))
      return SHELL_SOURCE_FD_PREFIX_NONE;
    uint32_t descriptor;
    shell_source_io_number_t number =
        shell_source_parse_io_number(input, start, end, &after, &descriptor);
    if (shell_source_work_exhausted())
      return SHELL_SOURCE_FD_PREFIX_NONE;
    SHELL_SOURCE_WORD_SCAN(after - start);
    if (shell_source_work_exhausted() || number != SHELL_SOURCE_IO_NUMBER_VALID)
      return SHELL_SOURCE_FD_PREFIX_NONE;
  }
  size_t next = shell_source_skip_escaped_line_endings(input, end, after);
  if (shell_source_work_exhausted())
    return SHELL_SOURCE_FD_PREFIX_NONE;
  SHELL_SOURCE_WORD_SCAN(next - after);
  if (shell_source_work_exhausted())
    return SHELL_SOURCE_FD_PREFIX_NONE;
  after = next;
  if (after == end) {
    *diagnostic = start;
    return SHELL_SOURCE_FD_PREFIX_PENDING;
  }
  if (after + 1 == end && input[after] == '\\') {
    *diagnostic = after;
    return SHELL_SOURCE_FD_PREFIX_ESCAPE;
  }
  return SHELL_SOURCE_FD_PREFIX_NONE;
}

/* Arbitrary-position recognition boundary for consumers which have not yet
 * established lexical word context. Forward token cursors use the prechecked
 * helper above instead; NULL input/output has the existing no-match meaning. */
static inline bool shell_source_parse_named_fd(const char *input, size_t start,
                                               size_t end, size_t *after) {
  if (after)
    *after = start;
  return input && after && start <= end &&
         shell_source_word_boundary(input, end, start) &&
         shell_source_parse_named_fd_at_word_start(input, start, end, after);
}

/* The operator after a complete {name} is a redirection only if it is not the
 * opener of a process substitution: Bash reads `{fd}<(cmd)` and `{fd}>(cmd)`
 * as the literal word `{fd}` joined to the substitution, as it reads `2<(cmd)`.
 * after is the position after any escaped line endings, within input[0..end).
 */
static inline bool shell_source_named_fd_operator(const char *input, size_t end,
                                                  size_t after) {
  size_t open;
  return after < end && (input[after] == '<' || input[after] == '>') &&
         !shell_source_process_substitution_open(input, end, after, &open) &&
         shell_source_resource_error() == SHELL_OK;
}

/* Bash also recognizes {name[subscript]} as REDIR_WORD. Unlike scalar
 * descriptor names, array elements are outside the supported semantic model.
 * Inspect an already framed ordinary word: raw spaces or list operators inside
 * an apparent subscript do not grant it assignment-context word framing.
 * The caller supplies start < word_end <= length at a known word boundary.
 * The literal-word scheduler can frame the subscript as a child rather than
 * recursively entering the shared scanner. */
static SHELL_NONNULL(1) inline size_t
    shell_source_array_fd_subscript_open(const char *input, size_t length,
                                         size_t start, size_t word_end) {
  if (input[start] != '{' ||
      !shell_source_named_fd_operator(input, length, word_end))
    return word_end;
  size_t close = word_end;
  while (close - start >= 2 && input[close - 2] == '\\' &&
         input[close - 1] == '\n') {
    SHELL_SOURCE_WORD_SCAN(2);
    if (shell_source_work_exhausted())
      return word_end;
    close -= 2;
  }
  if (close == start || input[close - 1] != '}')
    return word_end;
  size_t name = shell_source_logical_following(input, word_end, start);
  size_t open = shell_source_prefix_identifier_end(input, word_end, name);
  return open != name && open < word_end && input[open] == '[' ? open
                                                               : word_end;
}

/* The supplied child boundary is complete; it may extend past the ordinary
 * word if the scheduled scanner had a longer received view. */
static SHELL_NONNULL(1) inline bool shell_source_array_fd_after_subscript(
    const char *input, size_t word_end, size_t open, size_t after) {
  if (after > word_end ||
      shell_source_logical_following(input, word_end, open) == after - 1)
    return false;
  after = shell_source_skip_escaped_line_endings(input, word_end, after);
  return after < word_end && input[after] == '}' &&
         shell_source_logical_following(input, word_end, after) == word_end &&
         shell_source_resource_error() == SHELL_OK;
}

static SHELL_NONNULL(1) inline bool shell_source_array_fd_word(
    const char *input, size_t length, size_t start, size_t word_end) {
  size_t open =
      shell_source_array_fd_subscript_open(input, length, start, word_end);
  size_t after;
  return open < word_end &&
         shell_source_skip_array_subscript(input, word_end, open, &after) &&
         shell_source_array_fd_after_subscript(input, word_end, open, after);
}

static SHELL_NONNULL(1, 4) inline bool shell_source_parse_named_fd_redirect_at_word_start(
    const char *input, size_t start, size_t end, size_t *operator_position) {
  size_t after;
  if (!shell_source_parse_named_fd_at_word_start(input, start, end, &after))
    return false;
  after = shell_source_skip_escaped_line_endings(input, end, after);
  if (!shell_source_named_fd_operator(input, end, after))
    return false;
  *operator_position = after;
  return true;
}

/* Recover a complete Bash `{name}` descriptor prefix that is immediately
 * followed by a redirect operator after lexical line-continuation removal.
 * This is the one named-FD recognition boundary used by tokenization and I/O
 * modeling; literal blanks never cross it. */
static inline bool
shell_source_parse_named_fd_redirect(const char *input, size_t start,
                                     size_t end, size_t *operator_position) {
  if (operator_position)
    *operator_position = start;
  if (!input || !operator_position)
    return false;
  size_t after = 0;
  if (!shell_source_parse_named_fd(input, start, end, &after))
    return false;
  after = shell_source_skip_escaped_line_endings(input, end, after);
  if (!shell_source_named_fd_operator(input, end, after))
    return false;
  *operator_position = after;
  return true;
}

/* A move suffix is the last source dash outside a completed quoted fragment.
 * The caller supplies one complete shell word; escaped dashes count too,
 * whereas a dash inside a final quoted fragment does not. Strip only lexical
 * continuations and the suffix escape, retaining the exact operand prefix. */
static inline SHELL_NONNULL(1, 3) bool shell_source_fd_move_prefix(
    const char *input, size_t length, size_t *prefix_length) {
  length =
      shell_source_skip_escaped_line_endings_backward(input, length, length);
  if (shell_source_work_exhausted() || length < 2 || input[length - 1] != '-')
    return false;
  size_t prefix = length - 1, escapes = 0;
  size_t probe = shell_source_work_probe_limit(prefix);
  while (escapes < probe && input[prefix - escapes - 1] == '\\')
    escapes++;
  if (escapes)
    SHELL_SOURCE_PREFIX_SCAN(escapes);
  if (shell_source_work_exhausted())
    return false;
  if (escapes & 1u)
    prefix--;
  if (prefix == 0)
    return false;
  *prefix_length = prefix;
  return true;
}

/* Parse an exact $name or ${name}, optionally double quoted, for a tracked
 * named-FD operand. Escaped physical line endings are removed logically;
 * returned name offsets still borrow the original source spelling. General
 * parameter evaluation and concatenated words are outside this helper. */
static inline bool shell_source_parse_named_fd_parameter(const char *input,
                                                         size_t start,
                                                         size_t end,
                                                         size_t *name_start,
                                                         size_t *name_end) {
  if (name_start)
    *name_start = start;
  if (name_end)
    *name_end = start;
  if (!input || !name_start || !name_end || start >= end)
    return false;

  /* A physical redirect-word span may include removed line endings at either
   * boundary. Do not treat those bytes as concatenation. */
  start = shell_source_skip_escaped_line_endings(input, end, start);
  while (end >= 2 && end - 2 >= start && input[end - 2] == '\\' &&
         input[end - 1] == '\n') {
    SHELL_SOURCE_PREFIX_SCAN(2);
    if (shell_source_work_exhausted())
      return false;
    end -= 2;
  }
  if (start >= end)
    return false;
  if (input[start] == '"') {
    if (end - start < 4 || input[end - 1] != '"')
      return false;
    start++;
    end--;
    /* Continuations at either end of the quoted contents disappear too.
     * In particular, ${name} need not immediately precede the quote in
     * the physical source. Preserve internal spelling in the name span. */
    start = shell_source_skip_escaped_line_endings(input, end, start);
    while (end >= 2 && end - 2 >= start && input[end - 2] == '\\' &&
           input[end - 1] == '\n') {
      SHELL_SOURCE_PREFIX_SCAN(2);
      if (shell_source_work_exhausted())
        return false;
      end -= 2;
    }
  }
  if (start >= end || input[start++] != '$')
    return false;
  start = shell_source_skip_escaped_line_endings(input, end, start);

  bool braced = start < end && input[start] == '{';
  if (braced) {
    start++;
    start = shell_source_skip_escaped_line_endings(input, end, start);
    if (start >= end || input[end - 1] != '}')
      return false;
    end--;
  }
  if (start >= end)
    return false;

  size_t position = start;
  bool first = true;
  while (position < end) {
    size_t next = shell_source_skip_escaped_line_endings(input, end, position);
    if (shell_source_resource_error() != SHELL_OK)
      return false;
    if (next != position) {
      position = next;
      continue;
    }
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return false;
    unsigned char c = (unsigned char)input[position];
    if (first ? !(shell_ascii_alpha(c) || c == '_')
              : !(shell_ascii_alnum(c) || c == '_'))
      return false;
    first = false;
    position++;
  }
  if (first)
    return false;
  *name_start = start;
  *name_end = end;
  return true;
}

/* Walk backward over escaped physical line endings in an already framed
 * lexical region. An even run of backslashes before a newline leaves that
 * newline literal. Share the parity-aware reverse scanner and work accounting
 * with other source-boundary consumers. */
static inline size_t
shell_source_skip_inline_continuations_backward(const char *input,
                                                size_t position) {
  return shell_source_skip_escaped_line_endings_backward(input, position,
                                                         position);
}

/* Return the physical span of an arithmetic expansion's expression. The two
 * closing parentheses may be separated by removed physical line endings, so
 * `after - 2` is not reliably the first closing delimiter. Keep the returned
 * span in the original buffer; consumers retain zero-copy source views and
 * use their ordinary continuation-aware scanners within it. */
static inline bool
shell_source_arithmetic_content(const char *input, size_t length,
                                size_t position, size_t *content_start,
                                size_t *content_length, size_t *after) {
  if (content_start)
    *content_start = 0;
  if (content_length)
    *content_length = 0;
  if (after)
    *after = 0;
  if (!input || !content_start || !content_length || !after)
    return false;

  size_t open = 0;
  if (!shell_source_dollar_arithmetic_open(input, length, position, &open) ||
      !shell_source_skip_arithmetic_expansion(input, length, position, after))
    return false;
  if (*after == 0 || *after > length)
    return false;

  /* The final byte is the second logical `)`. Walk back over any removed
   * continuations to locate the physical first logical `)`. */
  size_t before_second =
      shell_source_skip_inline_continuations_backward(input, *after - 1);
  if (shell_source_resource_error() != SHELL_OK || before_second == 0) {
    *after = 0;
    return false;
  }
  size_t first_close = before_second - 1;
  if (first_close < open + 1)
    return false;
  *content_start = open + 1;
  *content_length = first_close - *content_start;
  return true;
}

/* Skip one redirect operand. Adjacent redirects delimit each other, so this
 * recognizes `>first>second` as two operations rather than one filename.
 * Quotes and all substitution forms are opaque, keeping the result an exact
 * source span even when a substituted value contains separators or spaces. */
static SHELL_NONNULL(1) inline size_t
    shell_source_skip_redirect_word(const char *input, size_t position,
                                    size_t end) {
  position = shell_source_skip_escaped_line_endings(input, end, position);
  if (position == end || shell_source_comment_starts(input[position], true))
    return position;
  size_t after;
  return shell_source_skip_shell_word(input, end, position, &after) ? after
                                                                    : end;
}

/* Brace classification needs no stack: a nested '{' permanently disqualifies
 * its parent's sequence spelling. Only the current innermost sequence and
 * the depth of an outstanding comma need to survive. Once any pair expands,
 * that fact persists even if its outer pair is unmatched. */
typedef struct {
  size_t depth, comma_depth, sequence_depth;
  size_t lengths[3];
  uintmax_t magnitude[3];
  unsigned char letter[2];
  unsigned part;
  bool numeric[3], digits[3], letters[3];
  bool negative[3], overflow[3];
  bool sequence_valid, pending_dot, root_comma, expands, root_expands;
  /* A top-level close before a comma or sequence marker can be a literal
   * inside a later brace expansion, rather than the end of the candidate. */
  bool root_nonempty, root_boundary, root_sequence_marker;
  unsigned root_dots;
  bool multiple;
} shell_source_brace_scan_t;

/* A sequence can expand to exactly one word. Prove multiplicity only for
 * representable bounds and increments; a larger spelling remains dynamic
 * rather than establishing a certain ambiguous redirect. */
static SHELL_NONNULL(1) inline bool shell_source_brace_sequence_multiple(
    const shell_source_brace_scan_t *scan) {
  if (scan->overflow[0] || scan->overflow[1] ||
      (scan->part == 2 && scan->overflow[2]))
    return false;
  uintmax_t distance;
  if (scan->letters[0] && scan->letters[1]) {
    unsigned a = scan->letter[0], b = scan->letter[1];
    distance = a < b ? b - a : a - b;
  } else {
    uintmax_t a = scan->magnitude[0], b = scan->magnitude[1];
    distance = scan->negative[0] != scan->negative[1] ? a + b
                                                      : (a < b ? b - a : a - b);
    if (distance > INTMAX_MAX)
      return false;
  }
  uintmax_t step = scan->part == 2 ? scan->magnitude[2] : 1;
  return distance >= (step ? step : 1);
}

static SHELL_NONNULL(1) inline void shell_source_brace_scan_literal(
    shell_source_brace_scan_t *scan) {
  scan->sequence_valid = false;
  if (scan->depth == 1) {
    scan->root_nonempty = true;
    scan->root_sequence_marker |= scan->root_dots >= 2;
    scan->root_dots = 0;
  }
}

static SHELL_NONNULL(1) inline void shell_source_brace_seed_part(
    shell_source_brace_scan_t *scan, unsigned part) {
  scan->lengths[part] = 0;
  scan->magnitude[part] = 0;
  scan->numeric[part] = scan->letters[part] = true;
  scan->digits[part] = false;
  scan->negative[part] = scan->overflow[part] = false;
}

static SHELL_NONNULL(1) inline bool shell_source_brace_scan_step(
    shell_source_brace_scan_t *scan, unsigned char byte, bool boundary) {
  SHELL_SOURCE_WORD_SCAN(1);
  if (shell_source_work_exhausted())
    return false;
  if (scan->depth == 1) {
    scan->root_sequence_marker |= scan->root_dots >= 2 && byte != '}';
    if (byte == '}' && !scan->root_comma && !scan->root_sequence_marker &&
        (scan->root_nonempty || !scan->root_boundary)) {
      /* Do not discard the candidate in e.g. {a},b} or x{},b}.
       * The ignored close is a literal byte, not part of a sequence. */
      scan->sequence_valid = false;
      scan->root_nonempty = true;
      scan->root_dots = 0;
      return false;
    }
    scan->root_nonempty = true;
    scan->root_dots =
        byte == '.' ? (scan->root_dots < 2 ? scan->root_dots + 1 : 2) : 0;
  }
  if (byte == '{') {
    if (!scan->depth) {
      scan->root_nonempty = false;
      scan->root_boundary = boundary;
      scan->root_sequence_marker = false;
      scan->root_dots = 0;
      scan->root_comma = false;
    }
    scan->depth++;
    scan->sequence_depth = scan->depth;
    scan->part = 0;
    scan->pending_dot = false;
    scan->sequence_valid = true;
    shell_source_brace_seed_part(scan, 0);
    return false;
  }
  if (!scan->depth)
    return false;
  if (byte == ',') {
    scan->comma_depth = scan->depth;
    scan->root_comma = scan->root_comma || scan->depth == 1;
    scan->sequence_valid = false;
  }
  if (byte == '}') {
    bool sequence = scan->sequence_depth == scan->depth &&
                    scan->sequence_valid && !scan->pending_dot &&
                    scan->part >= 1 &&
                    ((scan->numeric[0] && scan->digits[0] && scan->numeric[1] &&
                      scan->digits[1]) ||
                     (scan->letters[0] && scan->lengths[0] == 1 &&
                      scan->letters[1] && scan->lengths[1] == 1)) &&
                    (scan->part == 1 || (scan->numeric[2] && scan->digits[2]));
    bool expands = scan->comma_depth == scan->depth || sequence;
    if (scan->depth == 1)
      scan->root_expands = scan->root_comma || sequence;
    scan->expands = scan->expands || expands;
    scan->multiple = scan->multiple || scan->comma_depth == scan->depth ||
                     (sequence && shell_source_brace_sequence_multiple(scan));
    scan->depth--;
    scan->sequence_valid = false; /* Never restore or rescan a parent's text. */
    return expands;
  }
  if (scan->sequence_depth != scan->depth || !scan->sequence_valid)
    return false;
  if (byte == '.') {
    if (scan->pending_dot) {
      scan->pending_dot = false;
      if (++scan->part > 2)
        scan->sequence_valid = false;
      else
        shell_source_brace_seed_part(scan, scan->part);
    } else
      scan->pending_dot = true;
    return false;
  }
  if (scan->pending_dot) {
    scan->sequence_valid = false;
    return false;
  }
  unsigned part = scan->part;
  bool digit = byte >= '0' && byte <= '9';
  scan->numeric[part] =
      scan->numeric[part] &&
      (digit || (scan->lengths[part] == 0 && (byte == '+' || byte == '-')));
  scan->digits[part] = scan->digits[part] || digit;
  if (scan->numeric[part] && !scan->overflow[part]) {
    if (digit) {
      unsigned value = byte - '0';
      if (scan->magnitude[part] > ((uintmax_t)INTMAX_MAX - value) / 10)
        scan->overflow[part] = true;
      else
        scan->magnitude[part] = scan->magnitude[part] * 10 + value;
    } else
      scan->negative[part] = byte == '-';
  }
  if (part < 2 && scan->lengths[part] == 0)
    scan->letter[part] = byte;
  scan->letters[part] =
      scan->letters[part] && scan->lengths[part] == 0 &&
      ((byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z'));
  scan->lengths[part]++;
  return false;
}

typedef struct {
  size_t after;
  bool complete, expands, own_expands, dynamic, valid, multiple;
  bool empty_alternative;
} shell_source_brace_fragment_t;

/* Kinds of active pathname syntax in a word. An extended pattern group, as in
 * `@(a|b)` or `*(a)`, is reported apart from ordinary `*`, `?` and bracket
 * syntax, and its interior is not scanned again. */
enum { SHELL_SOURCE_GLOB_PLAIN = 1, SHELL_SOURCE_GLOB_EXTENDED = 2 };

/* Recognize active glob syntax in one borrowed shell-word span and return the
 * union of its kinds, or zero. This is classification, not another
 * source-validation boundary: diagnostic callers may supply an unfinished
 * word. Quotes and expansion interiors are opaque to outer pattern syntax.
 * Bracket candidates share a bounded forward state, including literal members
 * supplied by quoted/escaped fragments. The span is scanned once. Resource
 * failure returns zero, not a qualified partial union; inspect the operation
 * status before using a negative classification. */
static SHELL_NONNULL(1) inline unsigned shell_source_word_glob_kinds_impl(
    const char *input, size_t length, bool parameter_value,
    bool array_element) {
  if (shell_source_resource_error() != SHELL_OK)
    return 0;
  shell_source_glob_scan_t brackets = {0};
  unsigned kinds = 0;
  char quote = 0;
  /* A word can begin with a command-word subscript, `NAME[...]`, whose blanks
   * and operators are word bytes (see shell_source_word_subscript). In that
   * span they are bracket members, not word ends. Parameter values are
   * already framed data, not assignment-eligible command words. */
  size_t member_open = 0, member_after = 0;
  if (array_element && length && input[0] == '[') {
    (void)shell_source_skip_array_subscript(input, length, 0, &member_after);
  } else if (parameter_value ||
             !shell_source_word_subscript_with_separators(
                 input, length, 0, &member_open, &member_after)) {
    member_open = member_after = 0;
  }
  for (size_t position = 0; position < length;) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_resource_error() != SHELL_OK)
      return 0;
    unsigned char byte = (unsigned char)input[position];
    size_t previous = position;
    if (!shell_source_glob_fragment_step(input, length, &position, &quote,
                                         &brackets))
      return shell_source_resource_error() == SHELL_OK ? kinds : 0;
    if (position != previous)
      continue;
    if (!quote && shell_ascii_in("*?+@!", byte)) {
      size_t group = 0;
      if (shell_source_logical_next_is(input, length, position, '(', NULL)) {
        kinds |= SHELL_SOURCE_GLOB_EXTENDED;
        if (shell_source_skip_extglob(input, length, position, &group)) {
          shell_source_glob_scan_step(&brackets, 'x', true);
          position = group;
          continue;
        }
      } else if (byte == '*' || byte == '?') {
        kinds |= SHELL_SOURCE_GLOB_PLAIN;
      }
    }
    /* Metacharacters inside a framed parameter value are not shell-word
     * separators. Unquoted whitespace can still undergo field splitting. */
    bool member = shell_source_subscript_member(position, member_open,
                                                member_after, byte) ||
                  (parameter_value && byte && strchr("|&;<>()", byte));
    if (shell_source_glob_scan_step(&brackets, byte, quote != 0 || member))
      kinds |= SHELL_SOURCE_GLOB_PLAIN;
    position++;
  }
  return shell_source_resource_error() == SHELL_OK ? kinds : 0;
}

static SHELL_NONNULL(1) inline unsigned shell_source_word_glob_kinds(
    const char *input, size_t length) {
  return shell_source_word_glob_kinds_impl(input, length, false, false);
}

static SHELL_NONNULL(1) inline bool shell_source_word_has_glob(
    const char *input, size_t length) {
  return shell_source_word_glob_kinds(input, length) != 0;
}

/* The operand of `${X/pattern/replacement}` after its `/` (and after the `/`,
 * `#` or `%` that selects all, prefix or suffix matches): the offset after the
 * separator that ends the pattern, or length when the replacement is absent.
 * An escaped, quoted or nested-expansion `/` belongs to the pattern. input
 * spans length bytes. */
static SHELL_NONNULL(1) inline size_t
    shell_source_replacement_start(const char *input, size_t length) {
  char quote = 0;
  for (size_t position = 0; position < length;) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return length;
    size_t logical =
        shell_source_skip_escaped_line_endings(input, length, position);
    if (shell_source_work_exhausted())
      return length;
    if (logical != position) {
      position = logical;
      continue;
    }
    char byte = input[position];
    if (quote == '\'') {
      quote = byte == '\'' ? 0 : quote;
      position++;
      continue;
    }
    if (byte == '\\') {
      position += position + 1 < length ? 2 : 1;
      continue;
    }
    if (byte == '\'' && !quote) {
      quote = '\'';
      position++;
      continue;
    }
    if (byte == '"') {
      quote = quote ? 0 : '"';
      position++;
      continue;
    }
    if (byte == '/' && !quote)
      return position + 1;
    /* ANSI-C quotes own escaped apostrophes as well as ordinary quoted
     * bytes. A slash after such an apostrophe is still pattern data. */
    size_t ansi_quote;
    if (!quote && byte == '$' &&
        shell_source_logical_next_is(input, length, position, '\'',
                                     &ansi_quote)) {
      size_t after;
      if (!shell_source_skip_ansi_c_quote_body(input, length, ansi_quote + 1,
                                               &after))
        return length;
      position = after;
      continue;
    }
    if (shell_source_work_exhausted())
      return length;
    if (byte == '$' || byte == '`') {
      bool recognized = false;
      size_t after = 0;
      if (byte == '$' &&
          shell_source_skip_pid_parameter(input, length, position, &after)) {
        position = after;
        continue;
      }
      if (!shell_source_skip_double_quote_expansion(input, length, position,
                                                    &recognized, &after))
        return length;
      if (recognized) {
        position = after;
        continue;
      }
    }
    size_t open = 0, after = 0;
    if (!quote && (byte == '<' || byte == '>') &&
        shell_source_process_substitution_open(input, length, position,
                                               &open)) {
      if (!shell_source_find_balanced_parentheses(input, length, open, &after))
        return length;
      position = after;
      continue;
    }
    position++;
  }
  return length;
}

/* Only value-producing operands of unquoted parameter expansions can
 * contribute pathname patterns to the enclosing word. Match patterns and
 * error-message operands do not. This entry receives an already framed
 * expansion, including its closing brace. No descendant command body is
 * scanned as part of its parent's pathname context. Publish the operand and
 * its direct kinds together, only after resource-complete inspection. */
static SHELL_NONNULL(
    1, 4, 5,
    6) inline bool shell_source_parameter_value_glob_operand(const char *input,
                                                             size_t length,
                                                             unsigned depth,
                                                             const char *
                                                                 *operand_input,
                                                             size_t *
                                                                 operand_length,
                                                             unsigned *
                                                                 direct_kinds) {
  size_t open;
  if (shell_source_resource_error() != SHELL_OK ||
      depth >= SHELL_MAX_SUBCOMMANDS ||
      !shell_source_logical_next_is(input, length, 0, '{', &open))
    return false;
  size_t cursor = open + 1;
  if (!shell_source_skip_parameter_selector(input, length, cursor, &cursor))
    return false;
  cursor = shell_source_skip_escaped_line_endings(input, length, cursor);
  bool colon = cursor < length && input[cursor] == ':';
  if (colon)
    cursor = shell_source_logical_following(input, length, cursor);
  if (cursor >= length || cursor + 1 >= length)
    return false;
  size_t operand = shell_source_logical_following(input, length, cursor);
  size_t end = length - 1;
  if (operand >= end)
    return false;
  if (!colon && input[cursor] == '/') {
    if (shell_ascii_in("/#%", input[operand]))
      operand = shell_source_logical_following(input, end, operand);
    operand += shell_source_replacement_start(input + operand, end - operand);
  } else if (!shell_ascii_in("-=+", input[cursor])) {
    return false;
  }
  if (operand >= end)
    return false;
  unsigned kinds = shell_source_word_glob_kinds_impl(
      input + operand, end - operand, true, false);
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  *operand_input = input + operand;
  *operand_length = end - operand;
  *direct_kinds = kinds;
  return true;
}

typedef struct shell_source_parameter_glob_frame {
  struct shell_source_parameter_glob_frame *parent;
  shell_source_stack_mark_t mark;
  const char *input;
  size_t length;
  shell_word_fragment_scan_t scan;
  unsigned depth;
} shell_source_parameter_glob_frame_t;

/* Walk nested parameter operands with operation-local frames so parameter
 * depth does not contribute to the native call stack. */
static SHELL_NONNULL(1) inline unsigned shell_source_parameter_glob_walk(
    const char *input, size_t length, unsigned depth, bool parameter_root) {
  const char *root_input = input;
  size_t root_length = length;
  unsigned kinds = 0;
  if (parameter_root &&
      !shell_source_parameter_value_glob_operand(
          input, length, depth, &root_input, &root_length, &kinds))
    return 0;

  shell_source_stack_mark_t mark = shell_source_stack_mark();
  shell_source_parameter_glob_frame_t root = {
      .input = root_input,
      .length = root_length,
      .depth = depth + (parameter_root ? 1u : 0u),
  };
  shell_source_parameter_glob_frame_t *frame = &root;
  while (frame) {
    if (shell_source_resource_error() != SHELL_OK) {
      shell_source_stack_rewind(mark);
      return 0;
    }
    shell_word_fragment_view_t fragment;
    if (!shell_source_next_word_fragment(frame->input, frame->length,
                                         &frame->scan, &fragment)) {
      shell_source_parameter_glob_frame_t *parent = frame->parent;
      if (parent)
        shell_source_stack_rewind(frame->mark);
      frame = parent;
      continue;
    }
    if (fragment.kind != SHELL_WORD_FRAGMENT_PARAMETER || fragment.quote)
      continue;
    const char *operand_input;
    size_t operand_length;
    unsigned direct_kinds;
    if (!shell_source_parameter_value_glob_operand(
            frame->input + fragment.start, fragment.after - fragment.start,
            frame->depth, &operand_input, &operand_length, &direct_kinds))
      continue;
    kinds |= direct_kinds;
    shell_source_stack_mark_t child_mark = shell_source_stack_mark();
    shell_source_parameter_glob_frame_t *child = shell_source_stack_push(
        sizeof(*child), _Alignof(shell_source_parameter_glob_frame_t));
    if (!child) {
      shell_source_stack_rewind(mark);
      return 0;
    }
    *child = (shell_source_parameter_glob_frame_t){
        .parent = frame,
        .mark = child_mark,
        .input = operand_input,
        .length = operand_length,
        .depth = frame->depth + 1,
    };
    frame = child;
  }
  return shell_source_resource_error() == SHELL_OK ? kinds : 0;
}

/* Returns the union of the SHELL_SOURCE_GLOB_* kinds that the value operand
 * contributes, or zero. */
static SHELL_NONNULL(1) inline unsigned shell_source_parameter_value_glob_kinds(
    const char *input, size_t length, unsigned depth) {
  return shell_source_parameter_glob_walk(input, length, depth, true);
}

/* The parameter-value projection is separate from outer lexical glob tokens:
 * a VARIABLE token retains that identity even when its default has a glob. */
static SHELL_NONNULL(
    1) inline unsigned shell_source_word_parameter_value_glob_kinds(const char
                                                                        *input,
                                                                    size_t
                                                                        length) {
  /* The negative prefilter is itself a bounded source traversal. */
  const char *dollar = shell_source_find_byte(input, '$', length);
  return dollar ? shell_source_parameter_glob_walk(input, length, 0, false) : 0;
}

static SHELL_NONNULL(1) inline bool shell_source_word_has_parameter_value_glob(
    const char *input, size_t length) {
  return shell_source_word_parameter_value_glob_kinds(input, length) != 0;
}

/* Match a whole, unquoted scalar parameter word for a name-only callback.
 * Outputs borrow a contiguous name from input. Compound words, operators,
 * special parameters, and names requiring continuation removal do not match;
 * resolving those requires a different expansion contract, not a copy here. */
static SHELL_NONNULL(1, 3, 4) inline bool shell_source_word_parameter_name(
    const char *input, size_t length, const char **name, size_t *name_length) {
  if (length < 2 || input[0] != '$' ||
      shell_source_resource_error() != SHELL_OK)
    return false;
  bool braced = input[1] == '{';
  if (braced && (length < 4 || input[length - 1] != '}'))
    return false;
  size_t start = braced ? 2 : 1;
  size_t end = braced ? length - 1 : length;
  bool positional = shell_ascii_digit((unsigned char)input[start]) != 0;
  /* An unbraced positional expansion owns exactly one digit. This matcher
   * accepts only contiguous names, not an arbitrary parameter expansion. */
  if (positional && !braced && end - start != 1)
    return false;
  if (!positional &&
      !(shell_ascii_alpha((unsigned char)input[start]) || input[start] == '_'))
    return false;
  for (size_t position = start; position < end; position++) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return false;
    unsigned char byte = (unsigned char)input[position];
    if (positional ? !shell_ascii_digit(byte)
                   : !(shell_ascii_alnum(byte) || byte == '_'))
      return false;
  }
  *name = input + start;
  *name_length = end - start;
  return true;
}

/* Consume a brace fragment once, through its outer close or the word's end.
 * Required source points at an opening '{'. Unmatched literal braces are not
 * malformed. Dynamic fragments are consumed too, never reported with an
 * unchanged cursor. own_expands distinguishes removed outer braces from
 * literal outer braces surrounding a nested expansion. A resource-limited
 * scan never establishes a valid brace fragment. */
static SHELL_NONNULL(1) inline shell_source_brace_fragment_t
    shell_source_scan_brace_fragment(const char *input, size_t length,
                                     size_t open) {
  shell_source_brace_fragment_t result = {.after = length, .valid = true};
  size_t leading = shell_source_skip_escaped_line_endings(input, length, 0);
  shell_source_brace_scan_t braces = {0};
  shell_source_glob_scan_t glob = {0};
  char quote = 0;
  unsigned char previous = 0;
  for (size_t position = open; position < length;) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_resource_error() != SHELL_OK)
      return (shell_source_brace_fragment_t){.after = length};
    unsigned char c = (unsigned char)input[position];
    if (quote == '\'') {
      if (c == '\'')
        quote = 0;
      else
        shell_source_glob_scan_step(&glob, c, true);
      position++;
      continue;
    }
    if (c == '\\') {
      size_t continued =
          shell_source_skip_escaped_line_endings(input, length, position);
      if (continued != position) {
        position = continued;
        continue;
      }
      if (position + 1 == length) {
        result.valid = false;
        return result;
      }
      previous = 'x'; /* An escaped byte is not a brace separator. */
      shell_source_brace_scan_literal(&braces);
      shell_source_glob_scan_step(&glob, (unsigned char)input[position + 1],
                                  true);
      position += 2;
      continue;
    }
    if ((!quote && c == '\'') || c == '"') {
      previous = 'x'; /* Even an empty quoted word is retained. */
      shell_source_brace_scan_literal(&braces);
      quote = quote ? 0 : (char)c;
      position++;
      continue;
    }
    if (!quote && c == '$' &&
        shell_source_logical_next_is(input, length, position, '\'', NULL)) {
      previous = 'x';
      shell_source_brace_scan_literal(&braces);
      if (!shell_source_decode_ansi_c_word(
              input, length, &position, shell_source_glob_ansi_byte, &glob)) {
        result.valid = false;
        return result;
      }
      continue;
    }
    size_t after = 0, substitution_open = 0;
    bool dynamic = false, complete = true;
    if (c == '`') {
      dynamic = true;
      complete =
          shell_source_skip_complete_backtick(input, length, position, &after);
    } else if (c == '$' && shell_source_dollar_arithmetic_open(
                               input, length, position, NULL)) {
      dynamic = true;
      complete = shell_source_frame_dollar_parens(input, length, position,
                                                  &after, NULL);
    } else if ((c == '$' && shell_source_dollar_parentheses_open(
                                input, length, position, &substitution_open)) ||
               (!quote && (c == '<' || c == '>') &&
                shell_source_process_substitution_open(input, length, position,
                                                       &substitution_open))) {
      dynamic = true;
      complete = shell_source_find_balanced_parentheses(
          input, length, substitution_open, &after);
    } else if (c == '$' && shell_source_logical_next_is(input, length, position,
                                                        '{', NULL)) {
      dynamic = true;
      complete = shell_source_skip_parameter_expansion(input, length, position,
                                                       &after);
    } else if (c == '$' && shell_source_skip_variable_expansion(
                               input, length, position, &after)) {
      dynamic = true;
    } else if (!quote && shell_ascii_in("?*+@!", c) &&
               shell_source_logical_next_is(input, length, position, '(',
                                            &substitution_open)) {
      dynamic = true;
      complete = shell_source_skip_extglob(input, length, position, &after);
    }
    if (dynamic) {
      previous = 'x';
      result.dynamic = true;
      shell_source_brace_scan_literal(&braces);
      if (!complete) {
        result.valid = false;
        return result;
      }
      position = after;
      continue;
    }
    if (quote) {
      shell_source_glob_scan_step(&glob, c, true);
      position++;
      continue;
    }
    if (c == '*' || c == '?' ||
        shell_source_dollar_has_dynamic_syntax(input, length, position, false))
      result.dynamic = true;
    result.dynamic =
        shell_source_glob_scan_step(&glob, c, false) || result.dynamic;
    /* Empty unquoted alternatives can disappear during later expansion.
     * Retain a conservative hint without restoring nested sequence state. */
    if ((c == ',' || c == '}') && (previous == '{' || previous == ','))
      result.empty_alternative = true;
    previous = c;
    shell_source_brace_scan_step(&braces, c, position == leading);
    position++;
    if (!braces.depth) {
      result.after = position;
      result.complete = true;
      break;
    }
  }
  if (shell_source_resource_error() != SHELL_OK)
    return (shell_source_brace_fragment_t){.after = length};
  result.valid = result.valid && quote == 0;
  result.expands = braces.expands;
  result.own_expands = braces.root_expands;
  result.multiple = braces.multiple;
  return result;
}

/* Whether a complete shell word needs runtime expansion before it has one
 * static byte spelling in the given context. Quoted and escaped bytes are
 * literal; ANSI-C quotes are decoded statically. Active parameter, command,
 * arithmetic and tilde expansions remain dynamic. Glob syntax and actual
 * brace expansion also remain dynamic outside conditional operands. Semantic
 * consumers classify before quote removal so they cannot promote a
 * runtime-computed word into a builtin, descriptor name or concrete path. */
typedef enum {
  SHELL_SOURCE_WORD_GENERIC,
  SHELL_SOURCE_WORD_ARGUMENT,
  SHELL_SOURCE_WORD_ASSIGNMENT,
  SHELL_SOURCE_WORD_FOR_LIST,
  SHELL_SOURCE_WORD_CONDITIONAL,
  SHELL_SOURCE_WORD_CASE,
  SHELL_SOURCE_WORD_HERESTRING,
  SHELL_SOURCE_WORD_DECLARATION,
} shell_source_word_context_t;

typedef struct {
  /* Runtime expansion in the selected quote scope, other than leading tilde. */
  bool dynamic;
  bool leading_tilde; /* An unquoted, uncancelled leading tilde prefix. */
} shell_source_word_expansion_t;

/* Arguments, for-list words, FILE redirects and conditional operands use
 * Bash's assignment-shaped tilde expansion. Qualify the scalar or indexed
 * assignment spelling once, then track unquoted = and : in the word walk.
 * Scalar assignment values, conditional operands and here-string data
 * suppress pathname and brace expansion.
 * Declaration assignment arguments suppress pathname but not brace expansion.
 * Here-string data also suppresses assignment-shaped tilde expansion. A
 * tilde prefix must remain unquoted through its slash/assignment-colon
 * delimiter or word end.
 * CWD resolution models leading tilde expansion separately, but must still
 * reject any later runtime expansion. Keep scanning after its delimiter.
 * NULL or an empty span denotes an unavailable word and is dynamic; otherwise
 * input is an immutable readable span. leading_tilde is meaningful only when
 * dynamic is false. The private literal_quoted mode skips complete double
 * quotes, classifying only expansions outside quotes. This mode requires
 * CONDITIONAL context; ordinary value classification keeps all runtime
 * expansions dynamic. Both modes share tilde cancellation rules.
 * complete_word marks a word that is the whole of its source, so a final lone
 * backslash is the literal byte Bash reads it as; received draft input may
 * still be extended and reports it dynamic. */
static inline shell_source_word_expansion_t
shell_source_word_expansion_scan_body(const char *input, size_t length,
                                      shell_source_word_context_t context,
                                      bool literal_quoted, bool tilde_only,
                                      bool complete_word) {
  shell_source_word_expansion_t expansion = {0};
  if (!input || length == 0 || shell_source_resource_error() != SHELL_OK)
    return (shell_source_word_expansion_t){.dynamic = true};
  bool in_single_quote = false;
  bool in_double_quote = false;
  bool tilde_start = true, tilde_prefix = false;
  bool leading_prefix = false;
  size_t equals;
  bool assignment = (context == SHELL_SOURCE_WORD_ARGUMENT ||
                     context == SHELL_SOURCE_WORD_FOR_LIST ||
                     context == SHELL_SOURCE_WORD_CONDITIONAL ||
                     context == SHELL_SOURCE_WORD_CASE ||
                     context == SHELL_SOURCE_WORD_DECLARATION) &&
                    shell_source_assignment_equals(input, length, &equals);
  bool seen_equals = false;
  bool suppress_braces = context == SHELL_SOURCE_WORD_ASSIGNMENT ||
                         context == SHELL_SOURCE_WORD_CONDITIONAL ||
                         context == SHELL_SOURCE_WORD_CASE ||
                         context == SHELL_SOURCE_WORD_HERESTRING;
  bool suppress_patterns =
      suppress_braces || context == SHELL_SOURCE_WORD_DECLARATION;
  size_t leading = shell_source_skip_escaped_line_endings(input, length, 0);
  shell_source_brace_scan_t braces = {0};
  shell_source_glob_scan_t glob = {0};
  size_t member_open = 0, member_after = 0;
  if (suppress_patterns ||
      !shell_source_word_subscript_with_separators(input, length, leading,
                                                   &member_open, &member_after))
    member_open = member_after = 0;
  for (size_t position = 0; position < length;) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_resource_error() != SHELL_OK)
      return (shell_source_word_expansion_t){.dynamic = true};
    char c = input[position];
    if (in_single_quote) {
      if (c == '\'')
        in_single_quote = false;
      else
        shell_source_glob_scan_step(&glob, (unsigned char)c, true);
      position++;
      continue;
    }
    if (c == '\\') {
      size_t continued =
          shell_source_skip_escaped_line_endings(input, length, position);
      if (continued != position) {
        position = continued;
        continue;
      }
      /* Received input may continue a final lone backslash, so the word is
       * reported dynamic. A complete source reads it as a literal byte, which
       * shell_source_skip_complete_shell_word accounts for. */
      if (position + 1 >= length) {
        if (!complete_word)
          return (shell_source_word_expansion_t){.dynamic = true};
        tilde_prefix = false;
        shell_source_brace_scan_literal(&braces);
        shell_source_glob_scan_step(&glob, '\\', true);
        position++;
        tilde_start = false;
        continue;
      }
      tilde_prefix = false;
      shell_source_brace_scan_literal(&braces);
      shell_source_glob_scan_step(&glob, (unsigned char)input[position + 1],
                                  true);
      position += 2;
      tilde_start = false;
      continue;
    }
    if (!in_double_quote && c == '\'') {
      shell_source_brace_scan_literal(&braces);
      in_single_quote = true;
      tilde_start = tilde_prefix = false;
      position++;
      continue;
    }
    if (c == '"') {
      shell_source_brace_scan_literal(&braces);
      if (literal_quoted) {
        size_t after;
        if (!shell_source_skip_complete_quoted_text(input, length, position,
                                                    '"', &after))
          return (shell_source_word_expansion_t){.dynamic = true};
        position = after;
        tilde_start = tilde_prefix = false;
        continue;
      }
      in_double_quote = !in_double_quote;
      tilde_start = tilde_prefix = false;
      position++;
      continue;
    }
    if (!in_double_quote && c == '$' &&
        shell_source_logical_next_is(input, length, position, '\'', NULL)) {
      shell_source_brace_scan_literal(&braces);
      size_t after = position;
      if (!shell_source_decode_ansi_c_word(input, length, &after,
                                           shell_source_glob_ansi_byte, &glob))
        return (shell_source_word_expansion_t){.dynamic = true};
      position = after;
      tilde_start = tilde_prefix = false;
      continue;
    }
    if (c == '`' || shell_source_dollar_has_dynamic_syntax(
                        input, length, position, in_double_quote)) {
      if (!tilde_only)
        return (shell_source_word_expansion_t){.dynamic = true};
      /* Opaque expansions cannot hide a completed tilde prefix. Their own
       * quoting belongs to their nested scope, not this word's prefix. */
      size_t after = position, open;
      bool complete =
          c == '`' ? shell_source_skip_complete_backtick(input, length,
                                                         position, &after)
          : shell_source_dollar_arithmetic_open(input, length, position, &open)
              ? shell_source_frame_dollar_parens(input, length, position,
                                                 &after, NULL)
          : shell_source_dollar_parentheses_open(input, length, position, &open)
              ? shell_source_find_balanced_parentheses(input, length, open,
                                                       &after)
              : shell_source_skip_variable_expansion(input, length, position,
                                                     &after);
      if (!complete)
        return expansion;
      position = after;
      tilde_start = false;
      continue;
    }
    if (!in_double_quote) {
      /* Bash marks the whole word as assignment-shaped, then recognizes the
       * first unquoted = and every unquoted colon, including in a subscript.
       * This is string expansion, not an assignment or arithmetic evaluation.
       */
      bool value_start = assignment && c == '=' && !seen_equals;
      seen_equals |= c == '=';
      if (tilde_prefix && (c == '/' || (assignment && c == ':'))) {
        if (tilde_only)
          return (shell_source_word_expansion_t){.leading_tilde = true};
        if (!leading_prefix)
          return (shell_source_word_expansion_t){.dynamic = true};
        expansion.leading_tilde = true;
        tilde_prefix = false;
      }
      size_t process_open;
      if ((c == '<' || c == '>') &&
          shell_source_process_substitution_open(input, length, position,
                                                 &process_open)) {
        if (context == SHELL_SOURCE_WORD_CASE ||
            context == SHELL_SOURCE_WORD_FOR_LIST)
          return (shell_source_word_expansion_t){.dynamic = true};
        size_t after;
        if (tilde_only) {
          if (!shell_source_find_balanced_parentheses(input, length,
                                                      process_open, &after))
            return expansion;
          position = after;
          tilde_start = false;
          continue;
        }
        if (!shell_source_empty_process_fragment(input, length, position,
                                                 &after))
          return (shell_source_word_expansion_t){.dynamic = true};
        position = after;
        tilde_start = tilde_prefix = false;
        continue;
      }
      if (!suppress_patterns) {
        if ((c == '?' || c == '*' || c == '+' || c == '@' || c == '!') &&
            shell_source_logical_next_is(input, length, position, '(', NULL))
          return (shell_source_word_expansion_t){.dynamic = true};
        if (c == '*' || c == '?')
          return (shell_source_word_expansion_t){.dynamic = true};
        if (shell_source_glob_scan_step(
                &glob, (unsigned char)c,
                shell_source_subscript_member(position, member_open,
                                              member_after, (unsigned char)c)))
          return (shell_source_word_expansion_t){.dynamic = true};
      }
      if (c == '~' && tilde_start) {
        tilde_prefix = true;
        leading_prefix = position == leading;
      }
      if (!suppress_braces &&
          shell_source_brace_scan_step(&braces, (unsigned char)c,
                                       position == leading))
        return (shell_source_word_expansion_t){.dynamic = true};
      tilde_start = value_start || (assignment && c == ':');
    } else
      shell_source_glob_scan_step(&glob, (unsigned char)c, true);
    position++;
  }
  expansion.dynamic =
      in_single_quote || in_double_quote || (tilde_prefix && !leading_prefix);
  expansion.leading_tilde |= tilde_prefix && (leading_prefix || tilde_only);
  return expansion;
}

/* A failed classification cannot prove either static bytes or an active
 * tilde prefix. Keep the resource status for the enclosing error boundary. */
static inline shell_source_word_expansion_t shell_source_word_expansion_scan(
    const char *input, size_t length, shell_source_word_context_t context,
    bool literal_quoted, bool tilde_only, bool complete_word) {
  shell_source_word_expansion_t expansion =
      shell_source_word_expansion_scan_body(
          input, length, context, literal_quoted, tilde_only, complete_word);
  return shell_source_resource_error() == SHELL_OK
             ? expansion
             : (shell_source_word_expansion_t){.dynamic = true};
}

/* Ordinary classification retains its early exits. The tilde-only view
 * walks opaque expansions to finish prefix cancellation in an admitted word.
 * Its leading_tilde result denotes any active prefix, including assignments. */
static inline shell_source_word_expansion_t
shell_source_word_expansion_impl(const char *input, size_t length,
                                 shell_source_word_context_t context,
                                 bool literal_quoted) {
  return shell_source_word_expansion_scan(input, length, context,
                                          literal_quoted, false, false);
}

static inline SHELL_NONNULL(
    1) bool shell_source_conditional_has_tilde_expansion(const char *input,
                                                         size_t length) {
  return shell_source_word_expansion_scan(
             input, length, SHELL_SOURCE_WORD_CONDITIONAL, false, true, false)
      .leading_tilde;
}

/* Whether a word that is the whole of its source, such as an isolated word
 * handed to the decoders, has runtime expansion. Unlike a received draft, its
 * final lone backslash is the literal byte it is. */
static inline SHELL_NONNULL(1) bool shell_source_complete_word_is_dynamic(
    const char *input, size_t length) {
  shell_source_word_expansion_t expansion = shell_source_word_expansion_scan(
      input, length, SHELL_SOURCE_WORD_GENERIC, false, false, true);
  return expansion.dynamic || expansion.leading_tilde;
}

/* Value consumers classify all runtime expansions, including quoted ones.
 * The unquoted-only admission view below cannot establish a static value. */
static inline shell_source_word_expansion_t
shell_source_word_expansion(const char *input, size_t length,
                            shell_source_word_context_t context) {
  return shell_source_word_expansion_impl(input, length, context, false);
}

/* Report runtime expansion outside quotes in a complete nonempty conditional
 * word, including active tilde prefixes. This is a source fact, not an RHS
 * admission decision or a static-value proof. Quote framing uses the shared
 * scanner and index, keeping nested executable children opaque. */
static inline SHELL_NONNULL(1) bool shell_source_conditional_unquoted_expansion(
    const char *input, size_t length) {
  shell_source_word_expansion_t expansion = shell_source_word_expansion_impl(
      input, length, SHELL_SOURCE_WORD_CONDITIONAL, true);
  return expansion.dynamic || expansion.leading_tilde;
}

static inline bool shell_source_word_has_dynamic_syntax_in_context(
    const char *input, size_t length, shell_source_word_context_t context) {
  shell_source_word_expansion_t expansion =
      shell_source_word_expansion(input, length, context);
  return expansion.dynamic || expansion.leading_tilde;
}

static inline bool shell_source_word_has_dynamic_syntax(const char *input,
                                                        size_t length) {
  return shell_source_word_has_dynamic_syntax_in_context(
      input, length, SHELL_SOURCE_WORD_GENERIC);
}

static inline SHELL_NONNULL(1) bool shell_source_argument_has_dynamic_syntax(
    const char *input, size_t length) {
  return shell_source_word_has_dynamic_syntax_in_context(
      input, length, SHELL_SOURCE_WORD_ARGUMENT);
}

/* A decoded spelling is not a runtime value. Static consumers first exclude
 * dynamic syntax; option-prefix recognizers may instead inspect the literal
 * projection while retaining their separate unresolved-value state. */
static inline SHELL_NONNULL(1, 3) bool shell_source_visit_static_word_in_context(
    const char *word, size_t word_length, shell_source_byte_visitor_t visitor,
    void *context, shell_source_word_context_t word_context) {
  return !shell_source_word_has_dynamic_syntax_in_context(word, word_length,
                                                          word_context) &&
         shell_source_visit_decoded_word(word, word_length, visitor, context);
}

static inline SHELL_NONNULL(1, 3) bool shell_source_visit_static_word(
    const char *word, size_t word_length, shell_source_byte_visitor_t visitor,
    void *context) {
  return shell_source_visit_static_word_in_context(
      word, word_length, visitor, context, SHELL_SOURCE_WORD_GENERIC);
}

static inline SHELL_NONNULL(1, 3) bool shell_source_visit_static_argument(
    const char *word, size_t word_length, shell_source_byte_visitor_t visitor,
    void *context) {
  return shell_source_visit_static_word_in_context(
      word, word_length, visitor, context, SHELL_SOURCE_WORD_ARGUMENT);
}

typedef enum {
  SHELL_WAIT_WORD_DYNAMIC,
  SHELL_WAIT_WORD_OPERAND,
  SHELL_WAIT_WORD_END_OPTIONS,
  SHELL_WAIT_WORD_FLAGS,
  SHELL_WAIT_WORD_RESULT_NEXT,
  SHELL_WAIT_WORD_RESULT_ATTACHED,
  SHELL_WAIT_WORD_USAGE_ERROR,
} shell_wait_word_kind_t;

enum {
  SHELL_WAIT_FORCE = 1u << 0,
  SHELL_WAIT_NEXT = 1u << 1,
};

typedef struct {
  shell_wait_word_kind_t kind;
  unsigned flags;
} shell_wait_word_t;

typedef struct {
  size_t position;
  shell_wait_word_t word;
} shell_wait_word_scan_t;

static inline SHELL_NONNULL(2) bool shell_wait_word_byte(unsigned char byte,
                                                         void *context) {
  shell_wait_word_scan_t *scan = context;
  size_t at = scan->position++;
  if (!at) {
    scan->word.kind =
        byte == '-' ? SHELL_WAIT_WORD_FLAGS : SHELL_WAIT_WORD_OPERAND;
  } else if (scan->word.kind == SHELL_WAIT_WORD_FLAGS) {
    switch (byte) {
    case '-':
      scan->word.kind =
          at == 1u ? SHELL_WAIT_WORD_END_OPTIONS : SHELL_WAIT_WORD_USAGE_ERROR;
      break;
    case 'p':
      /* The remainder, if any, is the target, not more option letters. */
      scan->word.kind = SHELL_WAIT_WORD_RESULT_NEXT;
      break;
    case 'n':
      scan->word.flags |= SHELL_WAIT_NEXT;
      break;
    case 'f':
      scan->word.flags |= SHELL_WAIT_FORCE;
      break;
    default:
      /* An invalid letter returns before any later -p can take effect. */
      scan->word.kind = SHELL_WAIT_WORD_USAGE_ERROR;
      break;
    }
  } else if (scan->word.kind == SHELL_WAIT_WORD_RESULT_NEXT) {
    scan->word.kind = SHELL_WAIT_WORD_RESULT_ATTACHED;
  } else if (scan->word.kind == SHELL_WAIT_WORD_END_OPTIONS) {
    scan->word.kind = SHELL_WAIT_WORD_USAGE_ERROR;
  }
  return true;
}

/* Classify one option-position word after quote removal, not a value
 * whose expansion happens to start with a dash. Only options reached
 * before the terminating option or error contribute flags. */
static inline SHELL_NONNULL(1) shell_wait_word_t
    shell_wait_option_word(const char *raw, size_t length) {
  shell_wait_word_scan_t scan = {.word.kind = SHELL_WAIT_WORD_OPERAND};
  if (!shell_source_visit_static_argument(raw, length, shell_wait_word_byte,
                                          &scan))
    return (shell_wait_word_t){.kind = SHELL_WAIT_WORD_DYNAMIC};
  if (scan.position == 1u && scan.word.kind == SHELL_WAIT_WORD_FLAGS)
    scan.word.kind = SHELL_WAIT_WORD_OPERAND;
  return scan.word;
}

typedef struct {
  bool seen;
  bool bad;
} shell_wait_target_scan_t;

static inline SHELL_NONNULL(2) bool shell_wait_target_byte(unsigned char byte,
                                                           void *context) {
  shell_wait_target_scan_t *target = context;
  /* Bash can interpret array designators and their subscripts. Do not
   * infer an identifier error from the punctuation of an array operand. */
  if (byte < ' ' || byte > '~' || byte == '[' || byte == ']')
    return false;
  target->bad |= !(shell_ascii_alnum(byte) || byte == '_') ||
                 (!target->seen && shell_ascii_digit(byte));
  target->seen = true;
  return true;
}

/* This proves only that a static plain operand is not an identifier.
 * A valid name is not necessarily a writable ordinary scalar. */
static inline SHELL_NONNULL(1) bool shell_wait_target_invalid(const char *raw,
                                                              size_t length) {
  shell_wait_target_scan_t target = {0};
  return shell_source_visit_static_argument(raw, length, shell_wait_target_byte,
                                            &target) &&
         (target.bad || !target.seen);
}

/* Static decimal transfer levels may have a leading plus and zeroes.
 * A level larger than the span capacity cannot name an enclosing loop. */
typedef struct {
  bool first;
  unsigned level;
} shell_source_level_t;

static inline SHELL_NONNULL(2) bool shell_source_level_byte(unsigned char byte,
                                                            void *context) {
  shell_source_level_t *state = context;
  bool sign = state->first && byte == '+';
  state->first = false;
  if (sign)
    return true;
  if (byte < '0' || byte > '9')
    return false;
  state->level = state->level * 10 + byte - '0';
  return state->level <= SHELL_MAX_GROUPS;
}

static inline SHELL_NONNULL(1) unsigned shell_source_word_loop_level(
    const char *word, size_t length) {
  shell_source_level_t state = {true, 0};
  return shell_source_visit_static_argument(word, length,
                                            shell_source_level_byte, &state)
             ? state.level
             : 0;
}

/* Declaration builtins recognize assignment operands after quote removal and
 * empty process-fragment elision, unlike lexical command-prefix assignments.
 * Inspect only the name: expansion in the value does not make a literal write
 * target dynamic. `source_delimiter` is false when ANSI-C decoding produced the
 * equals sign, because that word cannot be split into borrowed name/value
 * source spans. Callers that need those spans must reject that form. */
typedef struct {
  size_t name_end;
  size_t equals;
  size_t name_length;
  bool append;
  bool source_delimiter;
} shell_source_decoded_assignment_t;

typedef struct {
  shell_source_decoded_assignment_t result;
  shell_source_byte_visitor_t visitor;
  void *context;
  size_t source_position;
  size_t plus_position;
  bool pending_plus;
  bool found;
  bool valid;
} shell_source_assignment_scan_t;

/* Required live assignment accumulator; failure describes operand syntax or
 * visitor rejection, not missing caller storage. */
static inline SHELL_NONNULL(2) bool shell_source_assignment_emit(
    unsigned char byte, void *context) {
  shell_source_assignment_scan_t *scan =
      (shell_source_assignment_scan_t *)context;
  if (!scan->valid || shell_source_resource_error() != SHELL_OK)
    return false;
  if (scan->found)
    return true;
  if (byte == '=') {
    if (scan->result.name_length == 0)
      return scan->valid = false;
    scan->result.append = scan->pending_plus;
    scan->result.name_end =
        scan->pending_plus ? scan->plus_position : scan->source_position;
    scan->result.equals = scan->source_position;
    scan->result.source_delimiter =
        scan->source_position != SIZE_MAX &&
        (!scan->pending_plus || scan->plus_position != SIZE_MAX);
    scan->found = true;
    return true;
  }
  if (byte == '+' && scan->result.name_length != 0 && !scan->pending_plus) {
    scan->pending_plus = true;
    scan->plus_position = scan->source_position;
    return true;
  }
  if (scan->pending_plus || (scan->result.name_length == 0
                                 ? !(shell_ascii_alpha(byte) || byte == '_')
                                 : !(shell_ascii_alnum(byte) || byte == '_')))
    return scan->valid = false;
  if (scan->visitor && !scan->visitor(byte, scan->context))
    return scan->valid = false;
  scan->result.name_length++;
  return true;
}

/* word is a required immutable readable span, even when empty. out is
 * required distinct writable storage, cleared before scanning. visitor may
 * be NULL for classification only; context has the visitor's own contract.
 * Resource failure leaves out cleared and stops further name-byte visits. */
static inline SHELL_NONNULL(1, 5) bool shell_source_scan_decoded_assignment(
    const char *word, size_t word_length, shell_source_byte_visitor_t visitor,
    void *context, shell_source_decoded_assignment_t *out) {
  *out = (shell_source_decoded_assignment_t){0};
  if (word_length == 0 || shell_source_resource_error() != SHELL_OK)
    return false;
  shell_source_assignment_scan_t scan = {
      .visitor = visitor,
      .context = context,
      .valid = true,
  };
  char quote = '\0';
  for (size_t position = 0; position < word_length; position++) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return false;
    char c = word[position];
    size_t empty_after;
    if (!quote && (c == '<' || c == '>') &&
        shell_source_empty_process_fragment(word, word_length, position,
                                            &empty_after)) {
      SHELL_SOURCE_WORD_SCAN(empty_after - position - 1);
      position = empty_after - 1;
      continue;
    }
    if (quote == '\0' && c == '$' &&
        shell_source_logical_next_is(word, word_length, position, '\'', NULL)) {
      size_t after = position;
      scan.source_position = SIZE_MAX;
      if (!shell_source_decode_ansi_c_word(word, word_length, &after,
                                           shell_source_assignment_emit, &scan))
        return false;
      if (scan.found) {
        *out = scan.result;
        return true;
      }
      position = after - 1;
      continue;
    }
    if (quote == '\0' && (c == '\'' || c == '"')) {
      quote = c;
      continue;
    }
    if (quote != '\0' && c == quote) {
      quote = '\0';
      continue;
    }
    if (c == '\\' && quote != '\'' && position + 1 < word_length) {
      char next = word[position + 1];
      if (quote == '\0' || next == '$' || next == '`' || next == '"' ||
          next == '\\' || next == '\n') {
        position++;
        if (next == '\n')
          continue;
        c = next;
      }
    }
    scan.source_position = position;
    if (!shell_source_assignment_emit((unsigned char)c, &scan))
      return false;
    if (scan.found) {
      if (shell_source_resource_error() != SHELL_OK)
        return false;
      *out = scan.result;
      return true;
    }
  }
  return false;
}

typedef struct {
  const char *expected;
  size_t expected_length;
  size_t position;
  bool matches;
} shell_source_static_word_match_t;

/* Required live match accumulator, supplied by word_static_equals. */
static inline SHELL_NONNULL(2) bool shell_source_static_word_match_byte(
    unsigned char byte, void *context) {
  shell_source_static_word_match_t *match =
      (shell_source_static_word_match_t *)context;
  if (match->position >= match->expected_length ||
      byte != (unsigned char)match->expected[match->position])
    match->matches = false;
  match->position++;
  return true;
}

/* Required immutable source span and NUL-terminated expected spelling. */
static inline SHELL_NONNULL(1, 3) bool shell_source_word_static_equals(
    const char *word, size_t word_length, const char *expected) {
  shell_source_static_word_match_t match = {
      .expected = expected,
      .expected_length = strlen(expected),
      .matches = true,
  };
  return shell_source_visit_static_word(
             word, word_length, shell_source_static_word_match_byte, &match) &&
         match.matches && match.position == match.expected_length;
}

/* Current-shell builtins have effects that matter to Shellsplit's strict
 * semantic boundary and named-descriptor model. Keep their identity in this
 * shared source helper: callers may differ in how they walk command words,
 * but must not grow independent spellings for the same builtin. */
typedef enum {
  SHELL_SOURCE_BUILTIN_NONE,
  SHELL_SOURCE_BUILTIN_ALIAS,
  SHELL_SOURCE_BUILTIN_BIND,
  SHELL_SOURCE_BUILTIN_BRACKET,
  SHELL_SOURCE_BUILTIN_COMPGEN,
  SHELL_SOURCE_BUILTIN_COMPLETE,
  SHELL_SOURCE_BUILTIN_COMPOPT,
  SHELL_SOURCE_BUILTIN_DECLARE,
  SHELL_SOURCE_BUILTIN_DOT,
  SHELL_SOURCE_BUILTIN_ENABLE,
  SHELL_SOURCE_BUILTIN_EVAL,
  SHELL_SOURCE_BUILTIN_EXEC,
  SHELL_SOURCE_BUILTIN_EXPORT,
  SHELL_SOURCE_BUILTIN_FC,
  SHELL_SOURCE_BUILTIN_GETOPTS,
  SHELL_SOURCE_BUILTIN_LET,
  SHELL_SOURCE_BUILTIN_LOCAL,
  SHELL_SOURCE_BUILTIN_MAPFILE,
  SHELL_SOURCE_BUILTIN_PRINTF,
  SHELL_SOURCE_BUILTIN_POPD,
  SHELL_SOURCE_BUILTIN_PUSHD,
  SHELL_SOURCE_BUILTIN_READ,
  SHELL_SOURCE_BUILTIN_READARRAY,
  SHELL_SOURCE_BUILTIN_READONLY,
  SHELL_SOURCE_BUILTIN_SET,
  SHELL_SOURCE_BUILTIN_SHOPT,
  SHELL_SOURCE_BUILTIN_SOURCE,
  SHELL_SOURCE_BUILTIN_TRAP,
  SHELL_SOURCE_BUILTIN_TEST,
  SHELL_SOURCE_BUILTIN_TYPESET,
  SHELL_SOURCE_BUILTIN_UNALIAS,
  SHELL_SOURCE_BUILTIN_UNSET,
  SHELL_SOURCE_BUILTIN_WAIT,
} shell_source_builtin_kind_t;

/* Admission and retained-graph certificates share these decoded argv
 * transitions. Only inert explicit EXIT disposition writes are admitted. */
typedef struct {
  shell_source_builtin_kind_t kind;
  bool named, ended, print;
  union {
    uint8_t history_positions; /* fc */
    struct {
      uint8_t trap_modes;
      shell_dep_exit_trap_t trap_edit;
    };
  };
} shell_builtin_registry_query_t;

static inline bool
shell_source_registry_builtin(shell_source_builtin_kind_t kind) {
  return kind == SHELL_SOURCE_BUILTIN_ALIAS ||
         kind == SHELL_SOURCE_BUILTIN_TRAP ||
         kind == SHELL_SOURCE_BUILTIN_ENABLE ||
         kind == SHELL_SOURCE_BUILTIN_COMPLETE ||
         kind == SHELL_SOURCE_BUILTIN_COMPOPT ||
         kind == SHELL_SOURCE_BUILTIN_FC;
}

enum {
  SHELL_REGISTRY_TRAP_SIGNAL_NAMES = 1u,
  SHELL_REGISTRY_TRAP_COMMANDS = 2u,
  SHELL_REGISTRY_TRAP_ACTIONS = 4u,
};

typedef struct {
  unsigned char first[2];
  size_t length;
  bool name, enable_flags, compopt_flags;
  bool fc_flags, fc_listing, fc_ordinal;
  bool trap_options;
  uint8_t trap_modes;
} shell_registry_word_t;

static inline SHELL_NONNULL(2) bool shell_registry_word_byte(unsigned char byte,
                                                             void *ctx) {
  shell_registry_word_t *word = ctx;
  if (word->length < sizeof(word->first))
    word->first[word->length] = byte;
  word->name &= shell_ascii_alnum(byte) || shell_ascii_in("_.+@%", byte) ||
                (word->length != 0 && byte == '-');
  word->enable_flags &=
      word->length ? shell_ascii_in("anps", byte) : byte == '-';
  word->compopt_flags &=
      word->length ? shell_ascii_in("DEI", byte) : byte == '-';
  word->fc_flags &= word->length ? shell_ascii_in("lnr", byte) : byte == '-';
  word->fc_listing |= word->length && byte == 'l';
  word->fc_ordinal &= shell_ascii_digit(byte) || (!word->length && byte == '-');
  if (!word->length)
    word->trap_options = byte == '-';
  else if (word->trap_options) {
    switch (byte) {
    case 'l':
      word->trap_modes |= SHELL_REGISTRY_TRAP_SIGNAL_NAMES;
      break;
    case 'p':
      word->trap_modes |= SHELL_REGISTRY_TRAP_COMMANDS;
      break;
    case 'P':
      word->trap_modes |= SHELL_REGISTRY_TRAP_ACTIONS;
      break;
    default:
      word->trap_options = false;
      break;
    }
  }
  ++word->length;
  return true;
}

static inline SHELL_NONNULL(1, 2) bool shell_builtin_registry_query_word(
    shell_builtin_registry_query_t *query, const char *raw, size_t length) {
  shell_registry_word_t word = {.name = true,
                                .enable_flags = true,
                                .compopt_flags = true,
                                .fc_flags = true,
                                .fc_ordinal = true};
  if (!shell_source_visit_static_argument(raw, length, shell_registry_word_byte,
                                          &word))
    return false;
  if (query->kind == SHELL_SOURCE_BUILTIN_TRAP && query->ended &&
      !query->print) {
    if (query->named)
      return false;
    if (query->trap_edit) {
      query->named = shell_source_word_static_equals(raw, length, "EXIT") ||
                     shell_source_word_static_equals(raw, length, "0");
      return query->named;
    }
    if (!word.length)
      query->trap_edit = SHELL_DEP_EXIT_TRAP_IGNORED;
    else if (word.length == 1u && word.first[0] == '-')
      query->trap_edit = SHELL_DEP_EXIT_TRAP_DEFAULT;
    else
      return false;
    return true;
  }
  if (!word.length)
    return false;
  if (query->kind == SHELL_SOURCE_BUILTIN_FC) {
    if (!query->ended && !query->named) {
      if (word.length == 2 && word.first[0] == '-' && word.first[1] == '-') {
        query->ended = true;
        return true;
      }
      if (word.length > 1 && word.fc_flags) {
        query->print |= word.fc_listing;
        return true;
      }
    }
    query->named = true;
    return query->print && query->history_positions++ < 2u &&
           (word.name || (word.length > 1u && word.fc_ordinal));
  }
  if (query->kind == SHELL_SOURCE_BUILTIN_TRAP && !query->ended &&
      !query->named && word.trap_options && word.trap_modes) {
    query->trap_modes |= word.trap_modes;
    query->print = true;
    const unsigned displays =
        SHELL_REGISTRY_TRAP_COMMANDS | SHELL_REGISTRY_TRAP_ACTIONS;
    return (query->trap_modes & displays) != displays;
  }
  if (!query->ended && !query->named && word.length == 2 &&
      word.first[0] == '-') {
    if (word.first[1] == '-') {
      query->ended = true;
      return true;
    }
    if (word.first[1] == 'p' && query->kind != SHELL_SOURCE_BUILTIN_COMPOPT) {
      query->print = true;
      return true;
    }
  }
  if (query->kind == SHELL_SOURCE_BUILTIN_ENABLE)
    return !query->ended && word.length > 1u && word.enable_flags;
  if (query->kind == SHELL_SOURCE_BUILTIN_COMPOPT) {
    /* -D/-E/-I select a registry entry; only +/-o changes its options. */
    if (!query->ended && !query->named && word.length > 1u &&
        word.compopt_flags)
      return true;
    if (!query->ended && !query->named && word.first[0] == '+')
      return false;
    query->named = true;
    return word.name;
  }
  query->named = true;
  return word.name &&
         (query->kind == SHELL_SOURCE_BUILTIN_ALIAS || query->print);
}

/* fc defaults to editing then executing, even with no operands. Only
 * an explicit listing flag selects the side-effect-free report lane. */
static inline SHELL_NONNULL(1) bool shell_builtin_registry_query_complete(
    const shell_builtin_registry_query_t *query) {
  if (query->kind == SHELL_SOURCE_BUILTIN_TRAP && query->trap_edit)
    return query->named;
  /* Action-only reporting requires an explicit signal; do not admit
   * the missing-argument usage error as a valid report. */
  if (query->kind == SHELL_SOURCE_BUILTIN_TRAP &&
      (query->trap_modes & SHELL_REGISTRY_TRAP_ACTIONS))
    return query->named;
  return query->kind != SHELL_SOURCE_BUILTIN_FC || query->print;
}

typedef struct {
  const char *name;
  size_t length;
  shell_source_builtin_kind_t kind;
} shell_source_builtin_entry_t;

/* One catalog for default Bash dispatch and semantic identity. NONE entries
 * are still builtins; their arguments retain the previous ordinary-word
 * classification. Runtime builtin loading/disabling is unsupported syntax. */
#define SHELL_BUILTIN_ENTRY(name, kind) {name, sizeof(name) - 1, kind}
static const shell_source_builtin_entry_t shell_source_builtins[] = {
    SHELL_BUILTIN_ENTRY("alias", SHELL_SOURCE_BUILTIN_ALIAS),
    SHELL_BUILTIN_ENTRY("bind", SHELL_SOURCE_BUILTIN_BIND),
    SHELL_BUILTIN_ENTRY("[", SHELL_SOURCE_BUILTIN_BRACKET),
    SHELL_BUILTIN_ENTRY("compgen", SHELL_SOURCE_BUILTIN_COMPGEN),
    SHELL_BUILTIN_ENTRY("complete", SHELL_SOURCE_BUILTIN_COMPLETE),
    SHELL_BUILTIN_ENTRY("compopt", SHELL_SOURCE_BUILTIN_COMPOPT),
    SHELL_BUILTIN_ENTRY("declare", SHELL_SOURCE_BUILTIN_DECLARE),
    SHELL_BUILTIN_ENTRY(".", SHELL_SOURCE_BUILTIN_DOT),
    SHELL_BUILTIN_ENTRY("enable", SHELL_SOURCE_BUILTIN_ENABLE),
    SHELL_BUILTIN_ENTRY("eval", SHELL_SOURCE_BUILTIN_EVAL),
    SHELL_BUILTIN_ENTRY("exec", SHELL_SOURCE_BUILTIN_EXEC),
    SHELL_BUILTIN_ENTRY("export", SHELL_SOURCE_BUILTIN_EXPORT),
    SHELL_BUILTIN_ENTRY("fc", SHELL_SOURCE_BUILTIN_FC),
    SHELL_BUILTIN_ENTRY("getopts", SHELL_SOURCE_BUILTIN_GETOPTS),
    SHELL_BUILTIN_ENTRY("let", SHELL_SOURCE_BUILTIN_LET),
    SHELL_BUILTIN_ENTRY("local", SHELL_SOURCE_BUILTIN_LOCAL),
    SHELL_BUILTIN_ENTRY("mapfile", SHELL_SOURCE_BUILTIN_MAPFILE),
    SHELL_BUILTIN_ENTRY("printf", SHELL_SOURCE_BUILTIN_PRINTF),
    SHELL_BUILTIN_ENTRY("popd", SHELL_SOURCE_BUILTIN_POPD),
    SHELL_BUILTIN_ENTRY("pushd", SHELL_SOURCE_BUILTIN_PUSHD),
    SHELL_BUILTIN_ENTRY("read", SHELL_SOURCE_BUILTIN_READ),
    SHELL_BUILTIN_ENTRY("readarray", SHELL_SOURCE_BUILTIN_READARRAY),
    SHELL_BUILTIN_ENTRY("readonly", SHELL_SOURCE_BUILTIN_READONLY),
    SHELL_BUILTIN_ENTRY("set", SHELL_SOURCE_BUILTIN_SET),
    SHELL_BUILTIN_ENTRY("shopt", SHELL_SOURCE_BUILTIN_SHOPT),
    SHELL_BUILTIN_ENTRY("source", SHELL_SOURCE_BUILTIN_SOURCE),
    SHELL_BUILTIN_ENTRY("trap", SHELL_SOURCE_BUILTIN_TRAP),
    SHELL_BUILTIN_ENTRY("test", SHELL_SOURCE_BUILTIN_TEST),
    SHELL_BUILTIN_ENTRY("typeset", SHELL_SOURCE_BUILTIN_TYPESET),
    SHELL_BUILTIN_ENTRY("unalias", SHELL_SOURCE_BUILTIN_UNALIAS),
    SHELL_BUILTIN_ENTRY("unset", SHELL_SOURCE_BUILTIN_UNSET),
    SHELL_BUILTIN_ENTRY("wait", SHELL_SOURCE_BUILTIN_WAIT),
    SHELL_BUILTIN_ENTRY(":", SHELL_SOURCE_BUILTIN_NONE),
    SHELL_BUILTIN_ENTRY("bg", SHELL_SOURCE_BUILTIN_NONE),
    SHELL_BUILTIN_ENTRY("break", SHELL_SOURCE_BUILTIN_NONE),
    SHELL_BUILTIN_ENTRY("builtin", SHELL_SOURCE_BUILTIN_NONE),
    SHELL_BUILTIN_ENTRY("caller", SHELL_SOURCE_BUILTIN_NONE),
    SHELL_BUILTIN_ENTRY("cd", SHELL_SOURCE_BUILTIN_NONE),
    SHELL_BUILTIN_ENTRY("command", SHELL_SOURCE_BUILTIN_NONE),
    SHELL_BUILTIN_ENTRY("continue", SHELL_SOURCE_BUILTIN_NONE),
    SHELL_BUILTIN_ENTRY("dirs", SHELL_SOURCE_BUILTIN_NONE),
    SHELL_BUILTIN_ENTRY("disown", SHELL_SOURCE_BUILTIN_NONE),
    SHELL_BUILTIN_ENTRY("echo", SHELL_SOURCE_BUILTIN_NONE),
    SHELL_BUILTIN_ENTRY("exit", SHELL_SOURCE_BUILTIN_NONE),
    SHELL_BUILTIN_ENTRY("false", SHELL_SOURCE_BUILTIN_NONE),
    SHELL_BUILTIN_ENTRY("fg", SHELL_SOURCE_BUILTIN_NONE),
    SHELL_BUILTIN_ENTRY("hash", SHELL_SOURCE_BUILTIN_NONE),
    SHELL_BUILTIN_ENTRY("help", SHELL_SOURCE_BUILTIN_NONE),
    SHELL_BUILTIN_ENTRY("history", SHELL_SOURCE_BUILTIN_NONE),
    SHELL_BUILTIN_ENTRY("jobs", SHELL_SOURCE_BUILTIN_NONE),
    SHELL_BUILTIN_ENTRY("kill", SHELL_SOURCE_BUILTIN_NONE),
    SHELL_BUILTIN_ENTRY("logout", SHELL_SOURCE_BUILTIN_NONE),
    SHELL_BUILTIN_ENTRY("pwd", SHELL_SOURCE_BUILTIN_NONE),
    SHELL_BUILTIN_ENTRY("return", SHELL_SOURCE_BUILTIN_NONE),
    SHELL_BUILTIN_ENTRY("shift", SHELL_SOURCE_BUILTIN_NONE),
    SHELL_BUILTIN_ENTRY("suspend", SHELL_SOURCE_BUILTIN_NONE),
    SHELL_BUILTIN_ENTRY("times", SHELL_SOURCE_BUILTIN_NONE),
    SHELL_BUILTIN_ENTRY("true", SHELL_SOURCE_BUILTIN_NONE),
    SHELL_BUILTIN_ENTRY("type", SHELL_SOURCE_BUILTIN_NONE),
    SHELL_BUILTIN_ENTRY("ulimit", SHELL_SOURCE_BUILTIN_NONE),
    SHELL_BUILTIN_ENTRY("umask", SHELL_SOURCE_BUILTIN_NONE),
};
#undef SHELL_BUILTIN_ENTRY
enum {
  SHELL_SOURCE_BUILTIN_COUNT =
      sizeof(shell_source_builtins) / sizeof(shell_source_builtins[0])
};
#ifdef __cplusplus
static_assert(SHELL_SOURCE_BUILTIN_COUNT <= 64, "builtin bitmap capacity");
#else
_Static_assert(SHELL_SOURCE_BUILTIN_COUNT <= 64, "builtin bitmap capacity");
#endif

typedef struct {
  uint64_t matches;
  size_t position;
} shell_source_builtin_scan_t;

static inline SHELL_NONNULL(2) bool shell_source_builtin_byte(
    unsigned char byte, void *context) {
  shell_source_builtin_scan_t *scan = (shell_source_builtin_scan_t *)context;
  for (size_t i = 0; i < SHELL_SOURCE_BUILTIN_COUNT; i++)
    if ((scan->matches & (UINT64_C(1) << i)) &&
        (scan->position >= shell_source_builtins[i].length ||
         byte != (unsigned char)shell_source_builtins[i].name[scan->position]))
      scan->matches &= ~(UINT64_C(1) << i);
  scan->position++;
  return true;
}

/* Required immutable word. NULL result means nonstatic or non-builtin.
 * Decode once against the bounded catalog, rather than walking the source
 * separately for every candidate spelling. */
static inline SHELL_NONNULL(1) const
    shell_source_builtin_entry_t *shell_source_builtin_lookup(const char *word,
                                                              size_t length) {
  shell_source_builtin_scan_t scan = {
      UINT64_MAX >> (64 - SHELL_SOURCE_BUILTIN_COUNT), 0};
  if (!shell_source_visit_static_word(word, length, shell_source_builtin_byte,
                                      &scan))
    return NULL;
  for (size_t i = 0; i < SHELL_SOURCE_BUILTIN_COUNT; i++)
    if ((scan.matches & (UINT64_C(1) << i)) &&
        scan.position == shell_source_builtins[i].length)
      return &shell_source_builtins[i];
  return NULL;
}

static inline SHELL_NONNULL(1) shell_source_builtin_kind_t
    shell_source_static_builtin_kind(const char *word, size_t word_length) {
  const shell_source_builtin_entry_t *entry =
      shell_source_builtin_lookup(word, word_length);
  return entry ? entry->kind : SHELL_SOURCE_BUILTIN_NONE;
}

static inline SHELL_NONNULL(1) bool shell_source_word_is_builtin(
    const char *word, size_t word_length) {
  return shell_source_builtin_lookup(word, word_length) != NULL;
}

typedef struct {
  size_t position;
  bool starts_dash;
} shell_source_static_dash_t;

/* Required live dash accumulator; context is not optional here. */
static inline SHELL_NONNULL(2) bool shell_source_static_dash_byte(
    unsigned char byte, void *context) {
  shell_source_static_dash_t *dash = (shell_source_static_dash_t *)context;
  if (dash->position == 0)
    dash->starts_dash = byte == '-';
  dash->position++;
  return true;
}

/* Required immutable source span, including an empty span. */
static inline SHELL_NONNULL(1) bool shell_source_word_static_starts_dash(
    const char *word, size_t word_length) {
  shell_source_static_dash_t dash = {0};
  return shell_source_visit_static_word(word, word_length,
                                        shell_source_static_dash_byte, &dash) &&
         dash.starts_dash;
}

typedef enum {
  SHELL_SOURCE_COMMAND_OPTION_EXECUTES,
  SHELL_SOURCE_COMMAND_OPTION_INSPECTS,
  SHELL_SOURCE_COMMAND_OPTION_INVALID,
} shell_source_command_option_t;

typedef struct {
  size_t position;
  bool valid;
  bool inspection;
} shell_source_command_option_scan_t;

/* Required live option accumulator; context is not optional here. */
static inline SHELL_NONNULL(2) bool shell_source_command_option_byte(
    unsigned char byte, void *context) {
  shell_source_command_option_scan_t *scan =
      (shell_source_command_option_scan_t *)context;
  if (scan->position == 0) {
    scan->valid = byte == '-';
  } else if (byte == 'p') {
    /* `command -p` may be repeated or combined. */
  } else if (byte == 'v' || byte == 'V') {
    scan->inspection = true;
  } else {
    scan->valid = false;
  }
  scan->position++;
  return true;
}

/* The `command` builtin's `-v` and `-V` forms inspect rather than execute
 * their operands.  Retaining that distinction prevents an inspection from
 * being misclassified as a current-shell state mutation. */
static inline SHELL_NONNULL(1) shell_source_command_option_t
    shell_source_classify_command_option(const char *word, size_t word_length) {
  shell_source_command_option_scan_t scan = {0};
  if (!shell_source_visit_static_word(
          word, word_length, shell_source_command_option_byte, &scan) ||
      !scan.valid || scan.position <= 1)
    return SHELL_SOURCE_COMMAND_OPTION_INVALID;
  return scan.inspection ? SHELL_SOURCE_COMMAND_OPTION_INSPECTS
                         : SHELL_SOURCE_COMMAND_OPTION_EXECUTES;
}

typedef enum {
  SHELL_SOURCE_WRAPPER_MORE,
  SHELL_SOURCE_WRAPPER_STATIC_TARGET,
  SHELL_SOURCE_WRAPPER_DYNAMIC_TARGET,
  SHELL_SOURCE_WRAPPER_NONEXECUTING,
} shell_source_wrapper_step_t;

typedef enum {
  SHELL_SOURCE_WRAPPER_NONE,
  SHELL_SOURCE_WRAPPER_COMMAND,
  SHELL_SOURCE_WRAPPER_BUILTIN,
} shell_source_wrapper_kind_t;

typedef struct {
  shell_source_wrapper_kind_t kind;
  bool options;
  /* A redirection attached to `exec` remains in the current shell only when
   * every wrapper in its chain is `command`. `builtin exec` scopes it to the
   * wrapper invocation instead. */
  bool exec_persistent;
  /* The currently selected command wrapper has a literal -p option. */
  bool standard_path_requested;
} shell_source_wrapper_state_t;

static inline SHELL_NONNULL(1) shell_source_wrapper_kind_t
    shell_source_wrapper_kind(const char *word, size_t word_length) {
  if (shell_source_word_static_equals(word, word_length, "command"))
    return SHELL_SOURCE_WRAPPER_COMMAND;
  if (shell_source_word_static_equals(word, word_length, "builtin"))
    return SHELL_SOURCE_WRAPPER_BUILTIN;
  return SHELL_SOURCE_WRAPPER_NONE;
}

/* Required distinct writable state and immutable source span. Empty words
 * are nonexecuting and leave state unchanged; nonempty words initialize it. */
static inline SHELL_NONNULL(1, 2) shell_source_wrapper_step_t
    shell_source_wrapper_start(shell_source_wrapper_state_t *state,
                               const char *word, size_t word_length) {
  if (word_length == 0)
    return SHELL_SOURCE_WRAPPER_NONEXECUTING;
  *state = (shell_source_wrapper_state_t){.exec_persistent = true};
  if (shell_source_word_has_dynamic_syntax(word, word_length) ||
      shell_source_resource_error() != SHELL_OK)
    return SHELL_SOURCE_WRAPPER_DYNAMIC_TARGET;
  state->kind = shell_source_wrapper_kind(word, word_length);
  if (shell_source_resource_error() != SHELL_OK) {
    state->kind = SHELL_SOURCE_WRAPPER_NONE;
    return SHELL_SOURCE_WRAPPER_DYNAMIC_TARGET;
  }
  if (state->kind == SHELL_SOURCE_WRAPPER_NONE)
    return SHELL_SOURCE_WRAPPER_STATIC_TARGET;
  state->options = true;
  state->exec_persistent = state->kind == SHELL_SOURCE_WRAPPER_COMMAND;
  return SHELL_SOURCE_WRAPPER_MORE;
}

/* Resource refusal leaves the target unresolved, not proven static or
 * nonexecuting. The enclosing operation retains the resource error. */
static inline SHELL_NONNULL(1) shell_source_wrapper_step_t
    shell_source_wrapper_unresolved(shell_source_wrapper_state_t *state) {
  state->kind = SHELL_SOURCE_WRAPPER_NONE;
  return SHELL_SOURCE_WRAPPER_DYNAMIC_TARGET;
}

/* Required initialized live state and immutable source span. Empty words or
 * an inactive wrapper are nonexecuting and leave state unchanged. */
static inline SHELL_NONNULL(1, 2) shell_source_wrapper_step_t
    shell_source_wrapper_consume(shell_source_wrapper_state_t *state,
                                 const char *word, size_t word_length) {
  if (state->kind == SHELL_SOURCE_WRAPPER_NONE || word_length == 0)
    return SHELL_SOURCE_WRAPPER_NONEXECUTING;
  if (shell_source_argument_has_dynamic_syntax(word, word_length) ||
      shell_source_resource_error() != SHELL_OK)
    return shell_source_wrapper_unresolved(state);
  bool end_options = state->options &&
                     shell_source_word_static_equals(word, word_length, "--");
  if (shell_source_resource_error() != SHELL_OK)
    return shell_source_wrapper_unresolved(state);
  if (end_options) {
    state->options = false;
    return SHELL_SOURCE_WRAPPER_MORE;
  }
  bool option_prefix =
      state->options && shell_source_word_static_starts_dash(word, word_length);
  if (shell_source_resource_error() != SHELL_OK)
    return shell_source_wrapper_unresolved(state);
  if (option_prefix) {
    if (state->kind != SHELL_SOURCE_WRAPPER_COMMAND) {
      state->kind = SHELL_SOURCE_WRAPPER_NONE;
      return SHELL_SOURCE_WRAPPER_NONEXECUTING;
    }
    shell_source_command_option_t option =
        shell_source_classify_command_option(word, word_length);
    if (shell_source_resource_error() != SHELL_OK)
      return shell_source_wrapper_unresolved(state);
    if (option == SHELL_SOURCE_COMMAND_OPTION_EXECUTES) {
      /* -p is the executing namespace's only admitted named option. */
      state->standard_path_requested = true;
      return SHELL_SOURCE_WRAPPER_MORE;
    }
    state->kind = SHELL_SOURCE_WRAPPER_NONE;
    return SHELL_SOURCE_WRAPPER_NONEXECUTING;
  }

  shell_source_wrapper_kind_t nested =
      shell_source_wrapper_kind(word, word_length);
  if (shell_source_resource_error() != SHELL_OK)
    return shell_source_wrapper_unresolved(state);
  if (nested != SHELL_SOURCE_WRAPPER_NONE) {
    state->kind = nested;
    state->options = true;
    state->standard_path_requested = false;
    state->exec_persistent =
        state->exec_persistent && nested == SHELL_SOURCE_WRAPPER_COMMAND;
    return SHELL_SOURCE_WRAPPER_MORE;
  }
  state->kind = SHELL_SOURCE_WRAPPER_NONE;
  return SHELL_SOURCE_WRAPPER_STATIC_TARGET;
}

/* At a preframed duplication-operand start, recognize Bash's raw close token.
 * Skip inline trivia/continuations before the marker, returning the original
 * position if no raw marker exists. Quotes and escapes are word spelling;
 * a raw '-' consumes just one byte even when another word follows without
 * whitespace. position <= end. */
static inline SHELL_NONNULL(1) size_t
    shell_source_redirect_close_end(const char *input, size_t position,
                                    size_t end) {
  size_t marker = shell_source_skip_inline_continuations(input, end, position);
  return marker < end && input[marker] == '-' ? marker + 1 : position;
}

/* Recognize one complete longest-match redirect operator. position is its
 * first < or >, or the & of an established &> spelling, not an io-number/name
 * prefix. Input is readable through length, with position < length. Removed
 * physical continuations can join punctuation; unrelated operators never join
 * it. Duplication targets and heredoc delimiters have their own lexical
 * scanners. Refusal returns END, the initial offset, and no duplication fact.
 */
static SHELL_NONNULL(1, 4, 5) inline shell_token_type_t
    shell_source_redirect_operator(const char *input, size_t length,
                                   size_t position, size_t *after,
                                   bool *duplicate) {
  *after = position;
  *duplicate = false;
  char first = input[position];
  size_t second = shell_source_logical_following(input, length, position);
  if (shell_source_resource_error() != SHELL_OK)
    return SHELL_TOKEN_END;
  char next = second < length ? input[second] : '\0';
  if (first == '&' || (first == '<' && next == '<')) {
    /* Establish the full longest match before publishing any boundary. */
    size_t third = shell_source_logical_following(input, length, second);
    if (shell_source_resource_error() != SHELL_OK)
      return SHELL_TOKEN_END;
    bool repeated = third < length && input[third] == '>';
    if (first == '<')
      repeated = third < length && input[third] == '<';
    *after = repeated ? third + 1 : second + 1;
    if (first == '&')
      return repeated ? SHELL_TOKEN_REDIRECT_BOTH_APPEND
                      : SHELL_TOKEN_REDIRECT_BOTH;
    return repeated ? SHELL_TOKEN_HERESTRING : SHELL_TOKEN_HEREDOC;
  }
  *after = position + 1;
  if (next == '&') {
    *after = second + 1;
    *duplicate = true;
    return first == '<' ? SHELL_TOKEN_REDIRECT_IN : SHELL_TOKEN_REDIRECT_ERR;
  }
  if (first == '>') {
    if (next == '>' || next == '|') {
      *after = second + 1;
      return next == '>' ? SHELL_TOKEN_REDIRECT_APPEND
                         : SHELL_TOKEN_REDIRECT_CLOBBER;
    }
    return SHELL_TOKEN_REDIRECT_OUT;
  }
  if (next == '>') {
    *after = second + 1;
    return SHELL_TOKEN_REDIRECT_READ_WRITE;
  }
  return SHELL_TOKEN_REDIRECT_IN;
}

/* At a known lexical word boundary, start <= end. On false no header is
 * published. A process substitution, including one after digits or {name},
 * is a word fragment. Combined output never accepts a descriptor prefix. */
static SHELL_NONNULL(1, 4) inline bool shell_source_redirect_at(
    const char *input, size_t start, size_t end, shell_lex_redirect_t *out) {
  if (start == end)
    return false;
  shell_lex_redirect_t redirect = {0};
  size_t operator_start = start;
  if (input[start] == '&') {
    if (!shell_source_logical_next_is(input, end, start, '>', NULL))
      return false;
  } else {
    if (input[start] == '{' && shell_source_parse_named_fd_at_word_start(
                                   input, start, end, &redirect.name_end)) {
      redirect.named = true;
      operator_start = redirect.name_end;
    } else if (shell_ascii_digit((unsigned char)input[start])) {
      shell_source_io_number_t number = shell_source_parse_io_number(
          input, start, end, &operator_start, &redirect.descriptor);
      if (number == SHELL_SOURCE_IO_NUMBER_OVERFLOW)
        return false;
      redirect.numeric = number == SHELL_SOURCE_IO_NUMBER_VALID;
    }
    operator_start =
        shell_source_skip_escaped_line_endings(input, end, operator_start);
    if (operator_start == end ||
        (input[operator_start] != '<' && input[operator_start] != '>') ||
        shell_source_process_substitution_open(input, end, operator_start,
                                               NULL))
      return false;
  }
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  redirect.operator_start = operator_start;
  redirect.type = shell_source_redirect_operator(
      input, end, operator_start, &redirect.operator_end, &redirect.duplicate);
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  *out = redirect;
  return true;
}

/* Leading documents commit simple-command syntax, but leave the command
 * word pending. The caller retains the FIFO declaration. */
static inline SHELL_NONNULL(1, 4, 5, 6) bool shell_source_prefix_document(
    const char *input, size_t length, size_t start,
    shell_source_pending_heredoc_t *pending, size_t *operator_position,
    size_t *after) {
  shell_lex_redirect_t redirect;
  if (!shell_source_redirect_at(input, start, length, &redirect) ||
      redirect.type != SHELL_TOKEN_HEREDOC)
    return false;
  size_t cursor;
  if (!shell_source_match_logical_punctuation(
          input, length, redirect.operator_start, "<<", &cursor) ||
      !shell_source_parse_heredoc_delimiter(input, length, &cursor, pending))
    return false;
  *operator_position = redirect.operator_start;
  *after = cursor;
  return true;
}

static inline SHELL_NONNULL(1, 5, 6) bool shell_source_prefix_redirect(
    const char *input, size_t length, size_t start, bool later_redirect,
    size_t *after, bool *word_boundary) {
  shell_lex_redirect_t redirect;
  if (!shell_source_redirect_at(input, start, length, &redirect) ||
      redirect.type == SHELL_TOKEN_HEREDOC)
    return false;
  size_t operand = shell_source_skip_inline_continuations(
      input, length, redirect.operator_end);
  if (operand == length || input[operand] == '#')
    return false;
  if (redirect.duplicate) {
    size_t close = shell_source_redirect_close_end(input, operand, length);
    if (close != operand) {
      *after = close;
      *word_boundary = true;
      return true;
    }
  }
  /* A later &>> in a redirect-only prefix can own a contextual subscript
   * in its operand; an initial &>> uses ordinary word framing. */
  size_t tail = operand, open, subscript_after;
  if (later_redirect && redirect.type == SHELL_TOKEN_REDIRECT_BOTH_APPEND &&
      shell_source_word_subscript(input, length, operand, &open,
                                  &subscript_after))
    tail = subscript_after;
  size_t end;
  if (!shell_source_skip_shell_word(input, length, tail, &end) ||
      end == operand)
    return false;
  *after = end;
  *word_boundary = false;
  return true;
}

/* The diagnostic lexer may include the whole descriptor operand or heredoc
 * delimiter in its token. Only an operator with no retained operand consumes
 * another word. The isolated token is a complete readable span. */
static inline bool shell_source_redirection_consumes_word(const char *input,
                                                          size_t length) {
  if (!input || length == 0)
    return false;
  shell_lex_redirect_t redirect;
  return shell_source_redirect_at(input, 0, length, &redirect) &&
         shell_source_skip_escaped_line_endings(
             input, length, redirect.operator_end) == length &&
         shell_source_resource_error() == SHELL_OK;
}

/* An unprefixed or explicit fd-1 >& operator may select a combined pathname.
 * This is lexical eligibility only; its operand decides the semantic form. */
static SHELL_NONNULL(1) inline bool shell_source_redirect_legacy_output(
    const char *input, size_t length) {
  shell_lex_redirect_t redirect;
  return shell_source_redirect_at(input, 0, length, &redirect) &&
         redirect.type == SHELL_TOKEN_REDIRECT_ERR && redirect.duplicate &&
         !redirect.named && (!redirect.numeric || redirect.descriptor == 1) &&
         shell_source_skip_escaped_line_endings(
             input, length, redirect.operator_end) == length &&
         shell_source_resource_error() == SHELL_OK;
}

/* Skip the operand of an established redirect. Draft callers can receive an
 * unfinished operand ending at end; their framing boundary qualifies it.
 * Heredoc delimiters own their separate nonexpanding word grammar. */
static SHELL_NONNULL(1, 4) inline size_t
    shell_source_redirect_extent_body(const char *input, size_t position,
                                      size_t end,
                                      const shell_lex_redirect_t *redirect) {
  size_t cursor = redirect->operator_end;
  if (redirect->type == SHELL_TOKEN_HEREDOC) {
    shell_source_pending_heredoc_t pending;
    return shell_source_parse_heredoc_delimiter(input, end, &cursor,
                                                &pending) &&
                   !shell_source_work_exhausted()
               ? cursor
               : position;
  }
  cursor = shell_source_skip_inline_continuations(input, end, cursor);
  if (shell_source_work_exhausted())
    return position;
  size_t operand = cursor;
  if (redirect->duplicate) {
    size_t close_end = shell_source_redirect_close_end(input, cursor, end);
    if (shell_source_work_exhausted())
      return position;
    if (close_end != cursor)
      return close_end;
  }
  /* Preserve the existing adjacent-parentheses recovery used by the draft
   * collector. Ordinary process substitutions are handled by word framing. */
  if (!redirect->duplicate && cursor < end &&
      cursor == redirect->operator_end && input[cursor] == '(') {
    size_t after;
    if (!shell_source_find_balanced_parentheses(input, end, cursor, &after))
      return position;
    if (!shell_source_skip_shell_word(input, end, after, &cursor))
      cursor = end;
  } else if (cursor < end && (input[cursor] == '<' || input[cursor] == '>')) {
    /* The legacy redirect-list probe distinguishes an unfinished direct
     * process substitution from a received ordinary word tail. */
    size_t open, after;
    if (!shell_source_process_substitution_open(input, end, cursor, &open) ||
        !shell_source_find_balanced_parentheses(input, end, open, &after))
      return position;
    if (!shell_source_skip_shell_word(input, end, after, &cursor))
      cursor = end;
  } else {
    cursor = shell_source_skip_redirect_word(input, cursor, end);
  }
  return shell_source_work_exhausted() || operand == cursor ? position : cursor;
}

/* An unfinished received operand may legitimately extend through EOF. Work
 * refusal is not such evidence: no interrupted extent is published. */
static SHELL_NONNULL(1, 4) inline size_t
    shell_source_redirect_extent(const char *input, size_t position, size_t end,
                                 const shell_lex_redirect_t *redirect) {
  if (shell_source_resource_error() != SHELL_OK)
    return position;
  size_t after =
      shell_source_redirect_extent_body(input, position, end, redirect);
  return shell_source_resource_error() == SHELL_OK ? after : position;
}

/* Shared compound-tail / prefix scanner. The caller establishes the word
 * boundary; failure leaves the original offset unchanged. */
static inline size_t shell_source_skip_redirect(const char *input,
                                                size_t position, size_t end) {
  shell_lex_redirect_t redirect;
  if (!input || !shell_source_redirect_at(input, position, end, &redirect))
    return position;
  return shell_source_redirect_extent(input, position, end, &redirect);
}

typedef struct {
  size_t redirect_end;
  size_t next_stage;
  shell_pipe_mode_t pipe_mode;
  bool has_pipeline;
} shell_source_compound_tail_t;

/* Inspect the grammar immediately following a completed compound command.
 * Redirects in this position belong to the compound itself, even though the
 * fast parser may retain them as separate structural ranges. If a pipeline
 * connector follows that redirect list, next_stage names the first
 * non-trivia byte of its following member. Ordinary line endings and list
 * operators stop the scan; only the trivia after an already recognized pipe
 * may cross physical lines. The caller supplies immutable input[0..length)
 * and compound_end <= length from its unchanged parse result. */
static SHELL_NONNULL(1) inline shell_source_compound_tail_t
    shell_source_parse_compound_tail(const char *input, size_t length,
                                     size_t compound_end) {
  const shell_source_compound_tail_t empty = {
      .redirect_end = compound_end,
      .next_stage = compound_end,
      .pipe_mode = SHELL_PIPE_MODE_NONE,
      .has_pipeline = false,
  };
  shell_source_compound_tail_t result = empty;
  size_t position = compound_end;
  for (;;) {
    position = shell_source_skip_inline_continuations(input, length, position);
    size_t after = shell_source_skip_redirect(input, position, length);
    if (shell_source_resource_error() != SHELL_OK)
      return empty;
    if (after == position)
      break;
    result.redirect_end = after;
    position = after;
  }

  position = shell_source_skip_inline_continuations(input, length, position);
  if (shell_source_resource_error() != SHELL_OK)
    return empty;
  size_t after = position;
  if (shell_source_match_logical_punctuation(input, length, position, "|&",
                                             &after)) {
    result.pipe_mode = SHELL_PIPE_MODE_STDOUT_AND_STDERR;
  } else if (shell_source_match_logical_punctuation(input, length, position,
                                                    "|", &after)) {
    size_t logical_next =
        shell_source_skip_escaped_line_endings(input, length, after);
    if (shell_source_resource_error() != SHELL_OK)
      return empty;
    if (logical_next < length && input[logical_next] == '|')
      return result;
    result.pipe_mode = SHELL_PIPE_MODE_STDOUT;
  } else {
    return shell_source_resource_error() != SHELL_OK ? empty : result;
  }

  result.has_pipeline = true;
  result.next_stage = shell_source_skip_list_trivia(input, length, after);
  return shell_source_resource_error() != SHELL_OK ? empty : result;
}

/* Shellclave rejects a complete redirection list immediately before a
 * compound-group delimiter. Keep that policy identical in both tokenizers;
 * this scanner recognizes every redirect spelling accepted by the fast path,
 * including read/write, clobber, and descriptor forms. The caller supplies
 * immutable input[0..end) with start <= end. */
static SHELL_NONNULL(1) inline bool shell_source_redirect_list_before_group(
    const char *input, size_t start, size_t end) {
  size_t position = start;
  bool found = false;
  while (position < end) {
    position = shell_source_skip_inline_continuations(input, end, position);
    if (shell_source_resource_error() != SHELL_OK)
      return false;
    if (position == end)
      return found;
    size_t next = shell_source_skip_redirect(input, position, end);
    if (shell_source_resource_error() != SHELL_OK || next == position)
      return false;
    position = next;
    found = true;
  }
  return found;
}

#endif
