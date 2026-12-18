#ifndef SHELL_WORD_DECODE_INTERNAL_H
#define SHELL_WORD_DECODE_INTERNAL_H

#include "shell_word_fragment_internal.h"
#include "shell_word_internal.h"

/* Inline sinks preserve direct decoding into the final canonical buffer.
 * Allocation and public error adapters live in shell_word.c. */
typedef struct {
  char *destination;
  size_t destination_size;
  size_t output_length;
  shell_decoded_word_visitor_t visitor;
  void *visitor_context;
  bool stopped;
  shell_process_status_t error;
} decoded_word_sink_t;

static inline shell_process_status_t
decoded_word_emit(decoded_word_sink_t *sink, unsigned char value) {
  if (sink->stopped)
    return SHELL_PROCESS_OK;
  if (sink->output_length == SIZE_MAX)
    return SHELL_PROCESS_EOVERFLOW;
  if (sink->destination) {
    if (sink->output_length >= sink->destination_size)
      return SHELL_PROCESS_EOUTPUT_LIMIT;
    sink->destination[sink->output_length] = (char)value;
  }
  size_t offset = sink->output_length++;
  if (sink->visitor && !sink->visitor(value, offset, sink->visitor_context))
    sink->stopped = true;
  return SHELL_PROCESS_OK;
}

static inline bool ansi_decode_emit(unsigned char byte, void *context) {
  decoded_word_sink_t *sink = context;
  sink->error = shell_process_resource_status(shell_source_resource_error());
  if (sink->error != SHELL_PROCESS_OK)
    return false;
  sink->error = decoded_word_emit(sink, byte);
  return sink->error == SHELL_PROCESS_OK && !sink->stopped;
}

/* Byte decoders retain binary payloads; semantic word consumers use Bash's
 * fragment-local NUL truncation. Both modes share escape and framing rules. */
static inline SHELL_NONNULL(1, 3, 4) shell_process_status_t
    ansi_decode_quote(const char *text, size_t length, size_t *position,
                      decoded_word_sink_t *sink,
                      shell_source_ansi_mode_t mode) {
  sink->error = SHELL_PROCESS_OK;
  shell_source_ansi_facts_t facts;
  if (shell_source_decode_ansi_c_quote_policy(
          text, length, position, ansi_decode_emit, sink, mode, true, &facts) &&
      !facts.locale_dependent)
    return SHELL_PROCESS_OK;
  return sink->error == SHELL_PROCESS_OK ? SHELL_PROCESS_EPARSE : sink->error;
}

/* Whether a complete executable substitution (`$(...)`, `$((...))`, a nonempty
 * process substitution or a backtick pair) starts at text[i] outside single
 * quotes, and where it ends. Its source spelling is retained in every decoded
 * form of the word: the bytes belong to another shell's input, so quote
 * removal must not touch them. Parameter patterns and substring expressions
 * also have their own lexical scope: preserve their spelling rather than
 * interpreting their internal quotes as outer-word quote delimiters. Braced
 * expansions in double quotes also own their internal quotation context.
 * Unquoted parameter value operands retain the quote-removal projection.
 * quote is the active quote character or 0. */
static inline SHELL_NONNULL(1, 5) bool shell_word_dynamic_region(
    const char *text, size_t length, size_t i, char quote, size_t *after) {
  char c = text[i];
  *after = i;
  if (quote != '\'' && c == '$' && length - i >= 2 && text[i + 1] == '(' &&
      (length - i == 2 || text[i + 2] != '\\') &&
      !shell_source_work_exhausted()) {
    if (length - i >= 3 && text[i + 2] == '(')
      return shell_source_skip_arithmetic_expansion(text, length, i, after);
    return shell_source_find_balanced_parentheses(text, length, i + 1, after);
  }
  if (quote != '\'' && c == '$' &&
      shell_source_dollar_parentheses_open(text, length, i, NULL)) {
    if (shell_source_dollar_arithmetic_open(text, length, i, NULL))
      return shell_source_skip_arithmetic_expansion(text, length, i, after);
    size_t open = 0;
    return shell_source_dollar_parentheses_open(text, length, i, &open) &&
           shell_source_find_balanced_parentheses(text, length, open, after);
  }
  if (quote != '\'' && c == '$') {
    size_t open, op;
    if (shell_source_logical_next_is(text, length, i, '{', &open)) {
      if (quote == '"')
        return shell_source_skip_parameter_expansion(text, length, i, after);
      size_t selector =
          shell_source_skip_escaped_line_endings(text, length, open + 1);
      if (selector < length &&
          shell_source_skip_parameter_selector(text, length, selector, &op)) {
        op = shell_source_skip_escaped_line_endings(text, length, op);
        if (op < length && text[op] != '}' &&
            shell_source_parameter_operand(text, length, op) !=
                SHELL_SOURCE_PARAMETER_WORD)
          return shell_source_skip_parameter_expansion(text, length, i, after);
      }
    }
  }
  if (quote == '\0' && (c == '<' || c == '>')) {
    size_t open = 0;
    return shell_source_process_substitution_open(text, length, i, &open) &&
           shell_source_find_balanced_parentheses(text, length, open, after);
  }
  if (quote != '\'' && c == '`')
    return shell_source_skip_complete_quoted_text(text, length, i, '`', after);
  return false;
}

static inline SHELL_NONNULL(1, 3) shell_process_status_t
    decode_shell_word_body(const char *text, size_t length,
                           decoded_word_sink_t *sink,
                           shell_source_ansi_mode_t mode) {
  char quote = 0;
  for (size_t i = 0; i < length;) {
    if (!quote && !sink->destination && !sink->visitor && !sink->stopped &&
        length - i >= 32u) {
      size_t limit = shell_source_work_probe_limit(length - i), run = 0;
      while (run < limit) {
        char c = text[i + run];
        if (c == '\'' || c == '"' || c == '\\' || c == '$' || c == '`' ||
            c == '<' || c == '>')
          break;
        ++run;
      }
      if (run && run < SIZE_MAX && run <= SIZE_MAX - sink->output_length &&
          shell_source_work_probe_limit(run + 1) > run) {
        SHELL_SOURCE_WORD_SCAN(run);
        if (shell_source_structural_exhausted() ||
            shell_source_work_exhausted() || shell_source_scratch_exhausted())
          return SHELL_PROCESS_EOUTPUT_LIMIT;
        sink->output_length += run;
        i += run;
        continue;
      }
    }
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return SHELL_PROCESS_EOUTPUT_LIMIT;
    char c = text[i];
    size_t after;
    if (!quote && (c == '<' || c == '>')) {
      bool empty =
          shell_source_probe_empty_process_fragment(text, length, i, &after);
      shell_process_status_t resource =
          shell_process_resource_status(shell_source_resource_error());
      if (resource != SHELL_PROCESS_OK)
        return resource;
      if (empty) {
        i = after;
        continue;
      }
    }
    /* Both dollars belong to the PID parameter. The second cannot open an
     * ANSI-C quote or another expansion. Remove intervening continuations. */
    if (quote != '\'' && c == '$' &&
        shell_source_skip_pid_parameter(text, length, i, &after)) {
      if (shell_source_resource_error() != SHELL_OK)
        return SHELL_PROCESS_EOUTPUT_LIMIT;
      for (unsigned dollar = 0; dollar < 2; ++dollar) {
        shell_process_status_t status = decoded_word_emit(sink, '$');
        if (status != SHELL_PROCESS_OK)
          return status;
        if (sink->stopped)
          return SHELL_PROCESS_OK;
      }
      i = after;
      continue;
    }
    if (!quote && c == '$' &&
        shell_source_logical_next_is(text, length, i, '"', NULL))
      return SHELL_PROCESS_EPARSE;
    if (quote == 0 && c == '$' &&
        shell_source_logical_next_is(text, length, i, '\'', NULL)) {
      size_t position = i;
      shell_process_status_t status =
          ansi_decode_quote(text, length, &position, sink, mode);
      if (sink->stopped)
        return SHELL_PROCESS_OK;
      if (status != SHELL_PROCESS_OK)
        return status;
      i = position;
      continue;
    }
    size_t dynamic_after = i;
    bool dynamic =
        shell_word_dynamic_region(text, length, i, quote, &dynamic_after);
    if (shell_source_structural_exhausted() || shell_source_work_exhausted() ||
        shell_source_scratch_exhausted())
      return SHELL_PROCESS_EOUTPUT_LIMIT;
    if (dynamic) {
      size_t span = dynamic_after - i;
      if (!sink->visitor && !sink->stopped && span >= 32u && span < SIZE_MAX &&
          span <= SIZE_MAX - sink->output_length &&
          shell_source_work_probe_limit(span + 1) > span) {
        char *destination = NULL;
        bool can_copy = !sink->destination;
        if (sink->destination &&
            sink->output_length <= sink->destination_size &&
            span <= sink->destination_size - sink->output_length) {
          destination = sink->destination + sink->output_length;
          uintptr_t source_address = (uintptr_t)(text + i);
          uintptr_t destination_address = (uintptr_t)destination;
          can_copy = source_address > destination_address
                         ? source_address - destination_address >= span
                         : destination_address - source_address >= span;
        }
        if (can_copy) {
          SHELL_SOURCE_WORD_SCAN(span);
          if (shell_source_work_exhausted())
            return SHELL_PROCESS_EOUTPUT_LIMIT;
          if (destination)
            memcpy(destination, text + i, span);
          sink->output_length += span;
          i = dynamic_after;
          continue;
        }
      }
      for (; i < dynamic_after; i++) {
        SHELL_SOURCE_WORD_SCAN(1);
        if (shell_source_work_exhausted())
          return SHELL_PROCESS_EOUTPUT_LIMIT;
        shell_process_status_t status =
            decoded_word_emit(sink, (unsigned char)text[i]);
        if (status != SHELL_PROCESS_OK)
          return status;
        if (sink->stopped)
          return SHELL_PROCESS_OK;
      }
      continue;
    }
    unsigned char byte;
    bool protected_byte;
    if (!shell_word_literal_step(text, length, &i, &quote, &byte,
                                 &protected_byte))
      continue;
    shell_process_status_t status = decoded_word_emit(sink, byte);
    if (status != SHELL_PROCESS_OK)
      return status;
    if (sink->stopped)
      return SHELL_PROCESS_OK;
  }
  /* Bash reports a syntax error for a word that ends inside a quote, so it
   * has no value. A visitor stop returned above is not this end of word. A
   * final unquoted backslash is a literal byte, as in Bash. */
  return quote == 0 ? SHELL_PROCESS_OK : SHELL_PROCESS_EPARSE;
}

/* Every successful exit, including an elided final fragment, a completed
 * ANSI-C quote or a requested visitor stop, must be resource-complete.
 * Internal measure/fill callers must not allocate from a failed measurement. */
static inline SHELL_NONNULL(1, 3) shell_process_status_t
    decode_shell_word(const char *text, size_t length,
                      decoded_word_sink_t *sink,
                      shell_source_ansi_mode_t mode) {
  shell_process_status_t status =
      decode_shell_word_body(text, length, sink, mode);
  shell_process_status_t resource =
      shell_process_resource_status(shell_source_resource_error());
  return resource == SHELL_PROCESS_OK ? status : resource;
}

#endif
