#define _POSIX_C_SOURCE 200809L
#include "shell_transform.h"
#include "alloc.h"
#include "shell_token_traits_internal.h"
#include "shell_tokenizer_full.h"
#include "shell_tokenizer_full_internal.h"
#include "shell_word_view_internal.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static const char *VAR_PLACEHOLDER = "VAR_VALUE";
static const char *GLOB_PLACEHOLDER = "FILE_PATTERN";
static const char *SUBSHELL_PLACEHOLDER = "TEMP_FILE";

static bool transform_scan_exhausted(void) {
  return shell_source_work_exhausted() || shell_source_scratch_exhausted() ||
         shell_source_structural_exhausted();
}

/* A variable may be adjacent to literal bytes within one shell word. Preserve
 * those bytes in the diagnostic display: `--limit=${count}` is one argv item,
 * not two items and not merely a bare generic variable. */
/* token is a live source span; both outputs are distinct writable storage. */
static SHELL_NONNULL(1, 3, 4) shell_transform_status_t
    transform_replace_word_variables(const shell_token_t *token,
                                     size_t output_limit, char **out,
                                     bool *replaced) {
  *out = NULL;
  *replaced = false;

  const char *text = token->start;
  size_t length = token->length;
  size_t output_length = 0;
  size_t literal_start = 0;
  shell_source_variable_scan_t scan = {0};
  size_t variable_start = 0, variable_after = 0;
  while (shell_source_next_variable_expansion(
      text, length, &scan, &variable_start, &variable_after)) {
    if (literal_start > variable_start || variable_start >= variable_after ||
        variable_after > length) {
      shell_source_structural_fail();
      return SHELL_TRANSFORM_EOUTPUT_LIMIT;
    }
    size_t literal_length = variable_start - literal_start;
    if (literal_length > SIZE_MAX - output_length ||
        strlen(VAR_PLACEHOLDER) > SIZE_MAX - output_length - literal_length)
      return SHELL_TRANSFORM_EOVERFLOW;
    output_length += literal_length + strlen(VAR_PLACEHOLDER);
    literal_start = variable_after;
    *replaced = true;
  }
  if (transform_scan_exhausted())
    return SHELL_TRANSFORM_EOUTPUT_LIMIT;
  if (!*replaced)
    return SHELL_TRANSFORM_OK;

  /* Reserve the terminating NUL in the same final bound check. Equality
   * would otherwise let the following `+ 1` wrap. */
  if (length - literal_start >= SIZE_MAX - output_length)
    return SHELL_TRANSFORM_EOVERFLOW;
  output_length += length - literal_start;
  if (output_length > output_limit)
    return SHELL_TRANSFORM_EOUTPUT_LIMIT;

  char *replacement = malloc(output_length + 1);
  if (!replacement)
    return SHELL_TRANSFORM_ENOMEM;
  size_t written = 0;
  literal_start = 0;
  scan = (shell_source_variable_scan_t){0};
  while (shell_source_next_variable_expansion(
      text, length, &scan, &variable_start, &variable_after)) {
    if (literal_start > variable_start || variable_start >= variable_after ||
        variable_after > length) {
      shell_source_structural_fail();
      goto exhausted;
    }
    size_t literal_length = variable_start - literal_start;
    size_t placeholder_length = strlen(VAR_PLACEHOLDER);
    if (literal_length > output_length - written ||
        placeholder_length > output_length - written - literal_length)
      goto exhausted;
    memcpy(replacement + written, text + literal_start, literal_length);
    written += literal_length;
    memcpy(replacement + written, VAR_PLACEHOLDER, placeholder_length);
    written += placeholder_length;
    literal_start = variable_after;
  }
  if (transform_scan_exhausted() ||
      length - literal_start != output_length - written)
    goto exhausted;
  memcpy(replacement + written, text + literal_start, length - literal_start);
  written += length - literal_start;
  replacement[written] = '\0';
  *out = replacement;
  return SHELL_TRANSFORM_OK;

exhausted:
  free(replacement);
  return SHELL_TRANSFORM_EOUTPUT_LIMIT;
}

/* A quoted variable token normally stands for exactly one expansion, such as
 * `"$name"`. Keep its compact display placeholder in that case. Once the
 * shell word also contains literal bytes, it must follow the word-fragment
 * path so the display preserves its one-word structure. */
static SHELL_NONNULL(1) bool token_is_bare_variable_expansion(
    const shell_token_t *token) {
  shell_source_variable_scan_t scan = {0};
  size_t variable_start = 0;
  size_t variable_after = 0;
  if (!shell_source_next_variable_expansion(token->start, token->length, &scan,
                                            &variable_start, &variable_after))
    return false;
  size_t ignored_start = 0;
  size_t ignored_after = 0;
  if (shell_source_next_variable_expansion(token->start, token->length, &scan,
                                           &ignored_start, &ignored_after))
    return false;
  const char *text = token->start;
  size_t length = token->length;
  size_t begin = shell_source_skip_escaped_line_endings(text, length, 0);
  size_t end =
      shell_source_skip_escaped_line_endings(text, length, variable_after);
  if (variable_start == begin && end == length)
    return true;
  /* Erased physical line endings are not literal affixes. A quote may
   * enclose just one parameter even when its source offsets are not adjacent.
   */
  return begin < variable_start && text[begin] == '"' &&
         shell_source_skip_escaped_line_endings(text, length, begin + 1) ==
             variable_start &&
         end < length && text[end] == '"' &&
         shell_source_skip_escaped_line_endings(text, length, end + 1) ==
             length;
}

void shell_transformed_command_free(shell_transformed_command_t *command) {
  if (!command)
    return;
  free((void *)command->original_command);
  free((void *)command->display_text);
  if (command->tokens) {
    for (size_t i = 0; i < command->token_count; i++) {
      /* The strings may alias. Decide ownership before either free. */
      if (command->tokens[i].transformed != command->tokens[i].original)
        free((void *)command->tokens[i].transformed);
      free((void *)command->tokens[i].original);
    }
    free(command->tokens);
  }
  free(command);
}

static SHELL_NONNULL(1, 2) shell_transform_status_t
    measure_transformed_command(const shell_transformed_command_t *command,
                                size_t *total_output) {
  size_t total = 0;
  const char *command_strings[] = {command->original_command,
                                   command->display_text};
  for (size_t i = 0; i < 2; i++) {
    size_t length = strlen(command_strings[i]);
    if (length > SIZE_MAX - total)
      return SHELL_TRANSFORM_EOVERFLOW;
    total += length;
  }
  for (size_t i = 0; i < command->token_count; i++) {
    const char *token_strings[] = {command->tokens[i].original,
                                   command->tokens[i].transformed};
    for (size_t j = 0; j < 2; j++) {
      size_t length = strlen(token_strings[j]);
      if (length > SIZE_MAX - total)
        return SHELL_TRANSFORM_EOVERFLOW;
      total += length;
    }
  }
  *total_output = total;
  return SHELL_TRANSFORM_OK;
}

static SHELL_NONNULL(1, 2) shell_transformed_token_t
    create_transformed_token(const char *original, const char *transformed,
                             shell_transform_type_t type,
                             bool is_shell_construct) {
  shell_transformed_token_t token;
  token.original = original;
  token.transformed = transformed;
  token.type = type;
  token.is_shell_construct = is_shell_construct;
  return token;
}

/* A display scan must use the live token span, never a transformed string:
 * the active operation's persistent array boundaries are indexed by source
 * address. Project parameter replacements while visiting that same span.
 * Preserve nested expansion spelling, whose quotation context is separate
 * from the outer word's. The allocated transformed spelling is an upper
 * bound for the display (only outer backslash-LF bytes are removed). */
static SHELL_NONNULL(1, 6) bool transform_fragment_display_write(
    const char *text, size_t length, bool replace_variables, char *destination,
    size_t capacity, size_t *written_out) {
  char quote = '\0';
  size_t written = 0;
  shell_word_fragment_scan_t scan = {0};
  shell_word_fragment_view_t fragment;
  bool opaque = (replace_variables ||
                 (memchr(text, '\n', length) && memchr(text, '\\', length))) &&
                shell_source_next_word_fragment(text, length, &scan, &fragment);
  for (size_t i = 0; i < length; i++) {
    if (opaque && i == fragment.start) {
      if (fragment.after <= i || fragment.after > length)
        return false;
      if (replace_variables && fragment.kind == SHELL_WORD_FRAGMENT_PARAMETER) {
        size_t count = strlen(VAR_PLACEHOLDER);
        if (count > capacity - written)
          return false;
        if (destination)
          memcpy(destination + written, VAR_PLACEHOLDER, count);
        written += count;
      } else {
        if (fragment.kind == SHELL_WORD_FRAGMENT_ANSI_C) {
          /* Erase continuations between the dollar and its opening quote,
           * not literal escapes within the ANSI-C payload. */
          if (written == capacity)
            return false;
          if (destination)
            destination[written] = '$';
          written++;
          i = shell_source_skip_escaped_line_endings(text, length, i + 1);
          if (transform_scan_exhausted() || i >= fragment.after)
            return false;
        }
        size_t count = fragment.after - i;
        if (count > capacity - written)
          return false;
        if (destination)
          memcpy(destination + written, text + i, count);
        written += count;
      }
      quote = fragment.quote;
      i = fragment.after - 1;
      opaque = shell_source_next_word_fragment(text, length, &scan, &fragment);
      continue;
    }
    char c = text[i];
    if (c == '\\' && quote != '\'' && i + 1 < length && text[i + 1] == '\n') {
      i++;
      continue;
    }
    if (written == capacity)
      return false;
    if (destination)
      destination[written] = c;
    written++;
    if (c == '\\' && quote != '\'' && i + 1 < length) {
      if (written == capacity)
        return false;
      ++i;
      if (destination)
        destination[written] = text[i];
      written++;
      continue;
    }
    if (quote == '\0') {
      if (c == '\'' || c == '"')
        quote = c;
    } else if (c == quote) {
      quote = '\0';
    }
  }
  *written_out = written;
  return !transform_scan_exhausted();
}

/* Use the same projection for sizing and emission. With no destination, the
 * pass only measures; in both cases the actual display must fit capacity.
 * The transformed spelling is an upper bound, since continuations can vanish.
 */
static SHELL_NONNULL(1, 2, 6) bool transform_display_pass(
    const shell_command_t *command, const shell_transformed_token_t *tokens,
    size_t token_count, char *destination, size_t capacity, size_t *written) {
  size_t used = 0;
  for (size_t i = 0; i < token_count; i++) {
    bool separator = i > 0 && !shell_lex_fragments_share_word(
                                  &command->tokens[i - 1], &command->tokens[i]);
    size_t part_capacity = strlen(tokens[i].transformed);
    if (transform_scan_exhausted() || separator > capacity - used)
      return false;
    if (separator) {
      if (destination)
        destination[used] = ' ';
      used++;
    }
    bool unchanged = tokens[i].transformed == tokens[i].original;
    bool replace_variables =
        !unchanged && tokens[i].type == SHELL_TRANSFORM_VARIABLE &&
        strcmp(tokens[i].transformed, VAR_PLACEHOLDER) != 0;
    if (unchanged || replace_variables) {
      const shell_token_t *source = &command->tokens[i];
      size_t length;
      if (part_capacity > capacity - used)
        part_capacity = capacity - used;
      if (!transform_fragment_display_write(
              source->start, source->length, replace_variables,
              destination ? destination + used : NULL, part_capacity, &length))
        return false;
      used += length;
    } else {
      /* A whole-token placeholder contains no shell source. */
      if (part_capacity > capacity - used)
        return false;
      if (destination)
        memcpy(destination + used, tokens[i].transformed, part_capacity);
      used += part_capacity;
    }
  }
  *written = used;
  return true;
}

/* tokens has one transformed entry per source token; status is writable. */
static SHELL_NONNULL(1, 2, 5) char *build_transformed_command(
    const shell_command_t *command, const shell_transformed_token_t *tokens,
    size_t token_count, size_t output_limit, shell_transform_status_t *status) {
  size_t total_length = 0;
  for (size_t i = 0; i < token_count; i++) {
    size_t part_length = strlen(tokens[i].transformed);
    bool separator = i > 0 && !shell_lex_fragments_share_word(
                                  &command->tokens[i - 1], &command->tokens[i]);
    if (part_length > SIZE_MAX - total_length) {
      *status = SHELL_TRANSFORM_EOVERFLOW;
      return NULL;
    }
    total_length += part_length;
    if (separator) {
      if (total_length == SIZE_MAX) {
        *status = SHELL_TRANSFORM_EOVERFLOW;
        return NULL;
      }
      total_length++;
    }
  }
  if (transform_scan_exhausted()) {
    *status = SHELL_TRANSFORM_EOUTPUT_LIMIT;
    return NULL;
  }
  /* A large upper bound does not itself prove a limit violation. Measure the
   * actual display when needed, before allocating a buffer that exceeds the
   * caller's remaining allowance. */
  if (total_length > output_limit &&
      !transform_display_pass(command, tokens, token_count, NULL, output_limit,
                              &total_length)) {
    *status = SHELL_TRANSFORM_EOUTPUT_LIMIT;
    return NULL;
  }
  if (total_length == SIZE_MAX) {
    *status = SHELL_TRANSFORM_EOVERFLOW;
    return NULL;
  }
  if (transform_scan_exhausted() || !shell_source_work_charge(total_length)) {
    *status = SHELL_TRANSFORM_EOUTPUT_LIMIT;
    return NULL;
  }
  char *buffer = malloc(total_length + 1);
  if (!buffer) {
    *status = SHELL_TRANSFORM_ENOMEM;
    return NULL;
  }
  size_t written;
  if (!transform_display_pass(command, tokens, token_count, buffer,
                              total_length, &written)) {
    free(buffer);
    *status = SHELL_TRANSFORM_EOUTPUT_LIMIT;
    return NULL;
  }
  buffer[written] = '\0';
  return buffer;
}

/* Whether an ordinary word holds an arithmetic expansion outside single
 * quotes: double quotes do not disable it, so "$((1))" is shell syntax like
 * $((1)), whatever the diagnostic display keeps of the spelling. */
static bool transform_word_has_arithmetic(const shell_token_t *token,
                                          bool suppress_glob) {
  if (token->type != SHELL_TOKEN_COMMAND &&
      token->type != SHELL_TOKEN_ARGUMENT &&
      token->type != SHELL_TOKEN_VARIABLE_QUOTED &&
      !(suppress_glob && (token->type == SHELL_TOKEN_GLOB ||
                          token->type == SHELL_TOKEN_EXTGLOB)))
    return false;
  shell_source_substitution_scan_t scan = {0};
  size_t start, after;
  shell_source_substitution_kind_t kind;
  shell_source_scan_status_t status;
  while ((status = shell_source_next_executable_substitution(
              token->start, token->length, &scan, &start, &after, &kind)) ==
         SHELL_SOURCE_SCAN_FOUND) {
  }
  return status == SHELL_SOURCE_SCAN_DONE && scan.has_arithmetic;
}

/* The original command and each original token are always returned, even
 * when a replacement is needed. Their lengths give a cheap, unconditional
 * lower bound before reserving lexical workspace or any output storage. */
static shell_transform_status_t
transform_command_preflight(const shell_command_t *cmd,
                            const shell_transform_limits_t *limits,
                            size_t *remaining_out) {
  *remaining_out = SIZE_MAX;
  size_t orig_length = cmd->end_pos - cmd->start_pos;
  if (limits && (orig_length > limits->max_string_bytes ||
                 orig_length > limits->max_total_bytes))
    return SHELL_TRANSFORM_EOUTPUT_LIMIT;
  if (cmd->token_count > SIZE_MAX / sizeof(shell_transformed_token_t))
    return SHELL_TRANSFORM_EOVERFLOW;
  if (limits) {
    size_t remaining = limits->max_total_bytes - orig_length;
    for (size_t i = 0; i < cmd->token_count; ++i) {
      size_t length = cmd->tokens[i].length;
      if (length > limits->max_string_bytes || length > remaining)
        return SHELL_TRANSFORM_EOUTPUT_LIMIT;
      remaining -= length;
    }
    *remaining_out = remaining;
  }
  return SHELL_TRANSFORM_OK;
}

static shell_transform_status_t
transform_command_body(const shell_command_t *cmd,
                       const shell_transform_limits_t *limits, size_t remaining,
                       shell_transformed_command_t **transformed_cmd) {
  *transformed_cmd = NULL;
  size_t orig_length = cmd->end_pos - cmd->start_pos;

  if (transform_scan_exhausted())
    return SHELL_TRANSFORM_EOUTPUT_LIMIT;
  shell_transformed_command_t *tcmd =
      malloc(sizeof(shell_transformed_command_t));
  if (!tcmd)
    return SHELL_TRANSFORM_ENOMEM;

  tcmd->original_command = NULL;
  tcmd->display_text = NULL;
  tcmd->tokens = NULL;
  tcmd->token_count = 0;
  tcmd->has_transformations = false;
  tcmd->has_shell_syntax = cmd->kind != SHELL_COMMAND_SIMPLE ||
                           cmd->has_groups || cmd->group_depth != 0 ||
                           cmd->pipeline_negation_count != 0 ||
                           cmd->pipeline_time_mode != SHELL_PIPE_TIME_NONE;

  const shell_token_t *first_token = &cmd->tokens[0];
  size_t prefix_length = first_token->position - cmd->start_pos;
  const char *orig_start = first_token->start - prefix_length;
  tcmd->original_command = strndup(orig_start, orig_length);
  if (!tcmd->original_command) {
    free(tcmd);
    return SHELL_TRANSFORM_ENOMEM;
  }
  shell_transformed_token_t *tokens =
      malloc(cmd->token_count * sizeof(shell_transformed_token_t));
  if (!tokens) {
    free((void *)tcmd->original_command);
    free(tcmd);
    return SHELL_TRANSFORM_ENOMEM;
  }

  tcmd->tokens = tokens;
  shell_lex_word_iterator_t words;
  shell_lex_word_iterator_init(&words, cmd);
  shell_lex_word_view_t word = {0};
  for (size_t i = 0; i < cmd->token_count; i++) {
    const shell_token_t *tok = &cmd->tokens[i];
    if (i == word.after)
      (void)shell_lex_word_next(&words, &word);
    if (transform_scan_exhausted())
      goto output_limit;
    bool here_string =
        word.role == SHELL_LEX_ROLE_REDIRECT_OPERAND && word.first > 0 &&
        cmd->tokens[word.first - 1].type == SHELL_TOKEN_HERESTRING;
    bool assignment = word.role == SHELL_LEX_ROLE_ASSIGNMENT;
    bool suppress_glob =
        here_string || assignment || word.declaration_assignment;
    shell_transform_type_t type = SHELL_TRANSFORM_NONE;
    const char *replacement = NULL;
    char *word_variable_replacement = NULL;
    size_t token_limit = remaining;
    if (limits && token_limit > limits->max_string_bytes)
      token_limit = limits->max_string_bytes;
    switch (tok->type) {
    case SHELL_TOKEN_VARIABLE:
    case SHELL_TOKEN_SPECIAL_VAR:
      type = SHELL_TRANSFORM_VARIABLE;
      replacement = VAR_PLACEHOLDER;
      break;
    case SHELL_TOKEN_VARIABLE_QUOTED:
      if (token_is_bare_variable_expansion(tok)) {
        type = SHELL_TRANSFORM_VARIABLE;
        replacement = VAR_PLACEHOLDER;
      }
      break;
    case SHELL_TOKEN_GLOB:
    case SHELL_TOKEN_EXTGLOB:
      if (!suppress_glob) {
        type = SHELL_TRANSFORM_GLOB;
        replacement = GLOB_PLACEHOLDER;
      }
      break;
    case SHELL_TOKEN_SUBSHELL:
    case SHELL_TOKEN_PROCESS_SUB:
      type = SHELL_TRANSFORM_SUBSHELL;
      replacement = SUBSHELL_PLACEHOLDER;
      break;
    case SHELL_TOKEN_ARITHMETIC:
    case SHELL_TOKEN_ARITHMETIC_COMMAND:
    case SHELL_TOKEN_CONDITIONAL_COMMAND:
      type = SHELL_TRANSFORM_VARIABLE;
      replacement = VAR_PLACEHOLDER;
      break;
    default:
      break;
    }

    if (transform_scan_exhausted())
      goto output_limit;
    bool has_variable =
        !replacement &&
        (tok->type == SHELL_TOKEN_COMMAND ||
         tok->type == SHELL_TOKEN_ARGUMENT ||
         tok->type == SHELL_TOKEN_VARIABLE_QUOTED ||
         (suppress_glob && (tok->type == SHELL_TOKEN_GLOB ||
                            tok->type == SHELL_TOKEN_EXTGLOB))) &&
        shell_tokenizer_token_has_variable(tok);
    if (transform_scan_exhausted())
      goto output_limit;
    if (has_variable) {
      bool replaced = false;
      shell_transform_status_t replace_status =
          transform_replace_word_variables(
              tok, token_limit, &word_variable_replacement, &replaced);
      if (replace_status != SHELL_TRANSFORM_OK) {
        shell_transformed_command_free(tcmd);
        return replace_status;
      }
      if (replaced) {
        type = SHELL_TRANSFORM_VARIABLE;
        replacement = word_variable_replacement;
      }
    }

    /* Expansion facts belong to the complete lexical word, not to an
     * isolated suffix fragment (which could invent a tilde prefix). Keep
     * display text unchanged for tilde and brace expansions. */
    bool word_construct =
        i == word.first && word.role != SHELL_LEX_ROLE_SYNTAX &&
        (memchr(word.span.start, '~', word.span.length) ||
         memchr(word.span.start, '{', word.span.length)) &&
        shell_source_word_has_dynamic_syntax_in_context(
            word.span.start, word.span.length,
            here_string                   ? SHELL_SOURCE_WORD_HERESTRING
            : word.declaration_assignment ? SHELL_SOURCE_WORD_DECLARATION
                                          : SHELL_SOURCE_WORD_ARGUMENT);
    bool is_shell_construct =
        (assignment && i == word.first) || word_construct || replacement ||
        transform_word_has_arithmetic(tok, suppress_glob) ||
        (shell_token_type_is_syntax(tok->type) ||
         tok->type == SHELL_TOKEN_PROCESS_SUB) ||
        shell_source_word_has_executable_substitution(tok->start, tok->length);
    if (transform_scan_exhausted()) {
      free(word_variable_replacement);
      goto output_limit;
    }
    /* Original spellings were charged by preflight. Charge transformed
     * spellings separately even when they alias their original allocation. */
    size_t token_length = replacement ? strlen(replacement) : tok->length;
    if (token_length > token_limit) {
      free(word_variable_replacement);
      goto output_limit;
    }
    if (limits)
      remaining -= token_length;
    char *original = strndup(tok->start, tok->length);
    if (!original) {
      free(word_variable_replacement);
      shell_transformed_command_free(tcmd);
      return SHELL_TRANSFORM_ENOMEM;
    }
    char *transformed = word_variable_replacement
                            ? word_variable_replacement
                            : (replacement ? strdup(replacement) : original);
    if (!transformed) {
      free(original);
      shell_transformed_command_free(tcmd);
      return SHELL_TRANSFORM_ENOMEM;
    }
    tokens[i] = create_transformed_token(original, transformed, type,
                                         is_shell_construct);
    tcmd->token_count++;
    if (replacement) {
      tcmd->has_transformations = true;
    }
    if (is_shell_construct)
      tcmd->has_shell_syntax = true;
  }

  shell_transform_status_t build_status = SHELL_TRANSFORM_OK;
  size_t display_limit = remaining;
  if (limits && display_limit > limits->max_string_bytes)
    display_limit = limits->max_string_bytes;
  tcmd->display_text = build_transformed_command(cmd, tokens, tcmd->token_count,
                                                 display_limit, &build_status);

  if (!tcmd->display_text) {
    shell_transformed_command_free(tcmd);
    return build_status;
  }

  size_t transformed_length = strlen(tcmd->display_text);
  if (limits && transformed_length > limits->max_string_bytes)
    goto output_limit;
  for (size_t i = 0; i < tcmd->token_count; i++) {
    size_t original_length = strlen(tcmd->tokens[i].original);
    size_t token_length = strlen(tcmd->tokens[i].transformed);
    if (limits && (original_length > limits->max_string_bytes ||
                   token_length > limits->max_string_bytes))
      goto output_limit;
  }
  size_t total_output = 0;
  if (measure_transformed_command(tcmd, &total_output) != SHELL_TRANSFORM_OK)
    goto overflow;
  if (limits && total_output > limits->max_total_bytes)
    goto output_limit;

  *transformed_cmd = tcmd;
  return SHELL_TRANSFORM_OK;

output_limit:
  shell_transformed_command_free(tcmd);
  return SHELL_TRANSFORM_EOUTPUT_LIMIT;
overflow:
  shell_transformed_command_free(tcmd);
  return SHELL_TRANSFORM_EOVERFLOW;
}

shell_transform_status_t
shell_transform_command(const shell_command_t *cmd,
                        const shell_transform_limits_t *limits,
                        shell_transformed_command_t **transformed_cmd) {
  SHELL_SOURCE_INLINE_STORAGE(inline_storage);

  *transformed_cmd = NULL;
  /* Preserve an enclosing operation's already established resource failure. */
  if (shell_source_operation_active() && transform_scan_exhausted())
    return shell_source_allocation_failed() ? SHELL_TRANSFORM_ENOMEM
                                            : SHELL_TRANSFORM_EOUTPUT_LIMIT;
  size_t remaining;
  shell_transform_status_t preflight =
      transform_command_preflight(cmd, limits, &remaining);
  if (preflight != SHELL_TRANSFORM_OK)
    return preflight;
  const shell_token_t *first = &cmd->tokens[0];
  const char *source = first->start - (first->position - cmd->start_pos);
  size_t length = cmd->end_pos - cmd->start_pos;
  shell_error_t begin =
      SHELL_SOURCE_OPERATION_BEGIN_OWNED(inline_storage, source, length);
  if (begin != SHELL_OK)
    return begin == SHELL_ENOMEM ? SHELL_TRANSFORM_ENOMEM
                                 : SHELL_TRANSFORM_EOUTPUT_LIMIT;
  shell_transform_status_t status =
      transform_command_body(cmd, limits, remaining, transformed_cmd);
  bool allocation_failed = shell_source_allocation_failed();
  if (allocation_failed || transform_scan_exhausted()) {
    shell_transformed_command_free(*transformed_cmd);
    *transformed_cmd = NULL;
    status = allocation_failed ? SHELL_TRANSFORM_ENOMEM
                               : SHELL_TRANSFORM_EOUTPUT_LIMIT;
  }
  shell_source_operation_end();
  return status;
}

static SHELL_NONNULL(1, 4, 5) shell_transform_status_t
    transform_command_line(const char *command_line, size_t command_length,
                           const shell_transform_limits_t *limits,
                           shell_transformed_command_t ***transformed_cmds,
                           size_t *transformed_count) {
  *transformed_cmds = NULL;
  *transformed_count = 0;

  shell_command_t *cmds = NULL;
  size_t cmd_count = 0;

  switch (shell_tokenize_supported_commands(command_line, command_length, true,
                                            true, &cmds, &cmd_count, NULL)) {
  case SHELL_TOKENIZE_OK:
    break;
  case SHELL_TOKENIZE_BLANK:
    return SHELL_TRANSFORM_BLANK;
  case SHELL_TOKENIZE_ENOMEM:
    return SHELL_TRANSFORM_ENOMEM;
  case SHELL_TOKENIZE_EOVERFLOW:
    return SHELL_TRANSFORM_EOVERFLOW;
  case SHELL_TOKENIZE_EINPUT:
    return SHELL_TRANSFORM_EINPUT;
  case SHELL_TOKENIZE_EPARSE:
  default:
    return SHELL_TRANSFORM_EPARSE;
  }

  if (cmd_count == 0)
    return SHELL_TRANSFORM_OK;
  if (cmd_count > SIZE_MAX / sizeof(shell_transformed_command_t *)) {
    shell_commands_free(cmds, cmd_count);
    return SHELL_TRANSFORM_EOVERFLOW;
  }
  /* After syntax validation, the mandatory output of the entire list is a
   * known lower bound. Refuse an impossible budget before constructing any
   * transformed commands or their outer vector. */
  if (limits) {
    shell_transform_limits_t remaining = *limits;
    for (size_t i = 0; i < cmd_count; i++) {
      size_t next;
      shell_transform_status_t status =
          transform_command_preflight(&cmds[i], &remaining, &next);
      if (status != SHELL_TRANSFORM_OK) {
        shell_commands_free(cmds, cmd_count);
        return status;
      }
      remaining.max_total_bytes = next;
    }
  }
  shell_transformed_command_t **tcmds =
      malloc(cmd_count * sizeof(shell_transformed_command_t *));
  if (!tcmds) {
    shell_commands_free(cmds, cmd_count);
    return SHELL_TRANSFORM_ENOMEM;
  }

  size_t success_count = 0;
  size_t total_output = 0;
  for (size_t i = 0; i < cmd_count; i++) {
    shell_transform_limits_t remaining;
    if (limits) {
      remaining = *limits;
      remaining.max_total_bytes -= total_output;
    }
    shell_transform_status_t status = shell_transform_command(
        &cmds[i], limits ? &remaining : NULL, &tcmds[i]);
    if (status == SHELL_TRANSFORM_OK) {
      size_t command_output = 0;
      /* The successful single-command transform published an owned object.
       * The analyzer loses that status/output pairing in allocator seams. */
#ifdef __clang_analyzer__
      __attribute__((suppress))
#endif
      status = measure_transformed_command(tcmds[i], &command_output);
      if (status == SHELL_TRANSFORM_OK) {
        if (command_output > SIZE_MAX - total_output) {
          status = SHELL_TRANSFORM_EOVERFLOW;
        } else {
          total_output += command_output;
          if (limits && total_output > limits->max_total_bytes)
            status = SHELL_TRANSFORM_EOUTPUT_LIMIT;
        }
      }
      if (status == SHELL_TRANSFORM_OK) {
        success_count++;
        continue;
      }
      shell_transformed_command_free(tcmds[i]);
    }
    for (size_t j = 0; j < success_count; j++)
      shell_transformed_command_free(tcmds[j]);
    free(tcmds);
    shell_commands_free(cmds, cmd_count);
    return status;
  }

  *transformed_cmds = tcmds;
  *transformed_count = success_count;
  shell_commands_free(cmds, cmd_count);
  return SHELL_TRANSFORM_OK;
}

shell_transform_status_t
shell_transform_command_line(const char *command_line, size_t command_length,
                             const shell_transform_limits_t *limits,
                             shell_transformed_command_t ***transformed_cmds,
                             size_t *transformed_count) {
  SHELL_SOURCE_INLINE_STORAGE(inline_storage);

  *transformed_cmds = NULL;
  *transformed_count = 0;
  shell_error_t begin = SHELL_SOURCE_OPERATION_BEGIN_OWNED(
      inline_storage, command_line, command_length);
  if (begin != SHELL_OK)
    return begin == SHELL_ENOMEM ? SHELL_TRANSFORM_ENOMEM
                                 : SHELL_TRANSFORM_EOUTPUT_LIMIT;
  shell_transform_status_t status =
      transform_command_line(command_line, command_length, limits,
                             transformed_cmds, transformed_count);
  bool allocation_failed = shell_source_allocation_failed();
  if (allocation_failed || transform_scan_exhausted()) {
    shell_transformed_command_list_free(*transformed_cmds, *transformed_count);
    *transformed_cmds = NULL;
    *transformed_count = 0;
    status = allocation_failed ? SHELL_TRANSFORM_ENOMEM
                               : SHELL_TRANSFORM_EOUTPUT_LIMIT;
  }
  shell_source_operation_end();
  return status;
}

void shell_transformed_command_list_free(shell_transformed_command_t **commands,
                                         size_t count) {
  if (!commands)
    return;
  for (size_t i = 0; i < count; i++)
    shell_transformed_command_free(commands[i]);
  free(commands);
}
