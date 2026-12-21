#define _POSIX_C_SOURCE 200809L
#include "shell_processor.h"
#include "alloc.h"
#include "shell_conditional_internal.h"
#include "shell_netstring.h"
#include "shell_pipeline_internal.h"
#include "shell_processor_internal.h"
#include "shell_semantics_internal.h"
#include "shell_sort_internal.h"
#include "shell_source_admission_internal.h"
#include "shell_source_internal.h"
#include "shell_token_regions_internal.h"
#include "shell_token_traits_internal.h"
#include "shell_tokenizer_full.h"
#include "shell_tokenizer_full_internal.h"
#include "shell_word_decode_internal.h"
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
#define PROCESS_METADATA_WORK(kind) shellsplit_test_metadata_charge(kind)
#else
#define PROCESS_METADATA_WORK(kind) ((void)0)
#endif

shell_process_status_t
shell_process_cstring_allocation_size(size_t content_length,
                                      size_t *allocation_size) {
  *allocation_size = 0;

  if (content_length == SIZE_MAX)
    return SHELL_PROCESS_EOVERFLOW;
  *allocation_size = content_length + 1;
  return SHELL_PROCESS_OK;
}

typedef struct {
  uint32_t value;
  size_t length;
  bool all_digits;
  bool exact_dash;
  bool overflow;
} static_fd_target_t;

/* Required context is the live accumulator passed to the decoder visitor. */
static SHELL_NONNULL(3) bool static_fd_target_byte(unsigned char byte,
                                                   size_t offset,
                                                   void *context) {
  static_fd_target_t *target = context;
  target->length++;
  if (offset != 0 || byte != '-')
    target->exact_dash = false;
  if (byte < '0' || byte > '9') {
    target->all_digits = false;
    return true;
  }
  if (target->all_digits && !target->overflow) {
    uint32_t digit = (uint32_t)(byte - '0');
    if (target->value > ((uint32_t)INT_MAX - digit) / 10u)
      target->overflow = true;
    else
      target->value = target->value * 10u + digit;
  }
  return true;
}

shell_process_fd_target_t
shell_process_classify_static_fd_target(const char *text, size_t length,
                                        uint32_t *fd) {
  *fd = SHELL_PROCESS_FD_NONE;
  if (length == 0)
    return SHELL_PROCESS_FD_TARGET_INVALID;

  size_t prefix_length = length;
  bool move = shell_source_fd_move_prefix(text, length, &prefix_length);

  /* Bash decides `>&word` after quote decoding.  Stream the complete word:
   * zero-padded descriptor spellings need not have a bounded source length,
   * while an all-digit spelling that exceeds INT_MAX is a bad descriptor, not
   * Bash's legacy combined-output pathname form. */
  static_fd_target_t target = {
      .all_digits = true,
      .exact_dash = true,
  };
  size_t decoded_length = 0;
  if (shell_process_visit_word_value(text, move ? prefix_length : length,
                                     static_fd_target_byte, &target,
                                     &decoded_length) != SHELL_PROCESS_OK)
    return SHELL_PROCESS_FD_TARGET_INVALID;
  if (target.length == 0)
    return move ? SHELL_PROCESS_FD_TARGET_MOVE_INVALID
                : SHELL_PROCESS_FD_TARGET_PATH;
  if (target.exact_dash)
    return SHELL_PROCESS_FD_TARGET_CLOSE;
  if (!target.all_digits)
    return move ? SHELL_PROCESS_FD_TARGET_MOVE_INVALID
                : SHELL_PROCESS_FD_TARGET_PATH;
  if (target.overflow)
    return SHELL_PROCESS_FD_TARGET_INVALID;
  *fd = target.value;
  return move ? SHELL_PROCESS_FD_TARGET_MOVE : SHELL_PROCESS_FD_TARGET_FD;
}

typedef struct {
  bool path_forcing;
} legacy_output_literal_scan_t;

/* Source admission and effective ANSI-C decoding guarantee a non-NUL byte. */
static SHELL_NONNULL(1) void legacy_output_note_literal(
    legacy_output_literal_scan_t *scan, unsigned char byte) {
  if (byte != '-' && (byte < '0' || byte > '9'))
    scan->path_forcing = true;
}

static SHELL_NONNULL(2) bool legacy_output_note_ansi_literal(unsigned char byte,
                                                             void *context) {
  legacy_output_note_literal(context, byte);
  return true;
}

/* The caller is positioned at a backtick in a valid source span. This helper
 * advances past the substitution when its closing backtick is present. */
static SHELL_NONNULL(1, 3) bool legacy_output_skip_backtick(const char *text,
                                                            size_t length,
                                                            size_t *position) {
  size_t after = 0;
  if (!shell_source_skip_complete_quoted_text(text, length, *position, '`',
                                              &after))
    return false;
  *position = after;
  return true;
}

/* Bash resolves `>&word` after expansion and quote removal.  A literal byte
 * other than a digit or `-` anywhere in that word survives every later
 * expansion, so the result cannot be an FD number or close marker.  Scan
 * source fragments rather than the first raw byte: empty quotes, escaped line
 * continuations, and quoted or escaped literals may precede the proof. */
/* Required, nonempty source word from the redirect-classification boundary. */
static SHELL_NONNULL(1) bool legacy_output_has_path_forcing_literal(
    const char *text, size_t length) {

  legacy_output_literal_scan_t scan = {0};
  bool in_single_quote = false;
  bool in_double_quote = false;
  bool logical_word_start = true;
  size_t bracket_examined = 0;
  for (size_t position = 0; position < length;) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_resource_error() != SHELL_OK)
      return false;
    char current = text[position];
    if (in_single_quote) {
      if (current == '\'') {
        in_single_quote = false;
        position++;
      } else {
        legacy_output_note_literal(&scan, (unsigned char)current);
        position++;
      }
      continue;
    }

    if (in_double_quote) {
      if (current == '"') {
        in_double_quote = false;
        position++;
        continue;
      }
      if (current == '\\') {
        if (position + 1 >= length)
          return false;
        char next = text[position + 1];
        if (next == '$' || next == '`' || next == '"' || next == '\\' ||
            next == '\n') {
          if (next != '\n')
            legacy_output_note_literal(&scan, (unsigned char)next);
          position += 2;
          continue;
        }
        /* A backslash before an ordinary double-quoted byte is literal. */
        legacy_output_note_literal(&scan, (unsigned char)'\\');
        position++;
        continue;
      }
      if (current == '`') {
        if (!legacy_output_skip_backtick(text, length, &position))
          return false;
        continue;
      }
      if (current == '$') {
        size_t after = 0;
        if (shell_source_dollar_arithmetic_open(text, length, position, NULL)) {
          if (!shell_source_skip_arithmetic_expansion(text, length, position,
                                                      &after))
            return false;
          position = after;
          logical_word_start = false;
          continue;
        }
        size_t open = 0;
        if (shell_source_dollar_parentheses_open(text, length, position,
                                                 &open)) {
          if (!shell_source_find_balanced_parentheses(text, length, open,
                                                      &after))
            return false;
          position = after;
          logical_word_start = false;
          continue;
        }
        if (shell_source_skip_variable_expansion(text, length, position,
                                                 &after)) {
          position = after;
          logical_word_start = false;
          continue;
        }
        /* `$'...'` is not ANSI-C quoting inside double quotes. */
        legacy_output_note_literal(&scan, (unsigned char)'$');
        position++;
        logical_word_start = false;
        continue;
      }
      legacy_output_note_literal(&scan, (unsigned char)current);
      position++;
      logical_word_start = false;
      continue;
    }

    if (current == '\\') {
      size_t continued =
          shell_source_skip_escaped_line_endings(text, length, position);
      if (continued != position) {
        position = continued;
        continue;
      }
      if (position + 1 >= length) {
        /* A complete unquoted word may end in a literal backslash. It
         * cannot be a decimal descriptor or a close marker. */
        legacy_output_note_literal(&scan, (unsigned char)'\\');
        break;
      }
      legacy_output_note_literal(&scan, (unsigned char)text[position + 1]);
      position += 2;
      logical_word_start = false;
      continue;
    }
    if (current == '\'') {
      in_single_quote = true;
      position++;
      logical_word_start = false;
      continue;
    }
    if (current == '"') {
      in_double_quote = true;
      position++;
      logical_word_start = false;
      continue;
    }
    if (current == '$' &&
        shell_source_logical_next_is(text, length, position, '\'', NULL)) {
      if (!shell_source_decode_ansi_c_word(
              text, length, &position, legacy_output_note_ansi_literal, &scan))
        return false;
      logical_word_start = false;
      continue;
    }
    if (current == '`') {
      if (!legacy_output_skip_backtick(text, length, &position))
        return false;
      logical_word_start = false;
      continue;
    }
    if (current == '$') {
      size_t after = 0;
      if (shell_source_dollar_arithmetic_open(text, length, position, NULL)) {
        if (!shell_source_skip_arithmetic_expansion(text, length, position,
                                                    &after))
          return false;
        position = after;
        logical_word_start = false;
        continue;
      }
      size_t open = 0;
      if (shell_source_dollar_parentheses_open(text, length, position, &open)) {
        if (!shell_source_find_balanced_parentheses(text, length, open, &after))
          return false;
        position = after;
        logical_word_start = false;
        continue;
      }
      if (shell_source_skip_variable_expansion(text, length, position,
                                               &after)) {
        position = after;
        logical_word_start = false;
        continue;
      }
      legacy_output_note_literal(&scan, (unsigned char)'$');
      position++;
      logical_word_start = false;
      continue;
    }
    size_t open = 0;
    if ((current == '<' || current == '>') &&
        shell_source_process_substitution_open(text, length, position, &open)) {
      size_t after = 0;
      if (!shell_source_find_balanced_parentheses(text, length, open, &after))
        return false;
      position = after;
      logical_word_start = false;
      continue;
    }
    if (current == '~' && logical_word_start) {
      /* Tilde and its optional user name form one expansion prefix. A slash
       * after it is still a stable pathname byte and will be observed below. */
      position++;
      while (position < length && text[position] != '/')
        position++;
      logical_word_start = false;
      continue;
    }
    size_t extglob_after = 0;
    if (shell_source_skip_extglob(text, length, position, &extglob_after)) {
      position = extglob_after;
      logical_word_start = false;
      continue;
    }
    if (current == '*' || current == '?') {
      position++;
      logical_word_start = false;
      continue;
    }
    if (current == '[' && position >= bracket_examined) {
      shell_source_glob_probe_t probe =
          shell_source_probe_glob_bracket(text, length, position);
      bracket_examined = probe.after;
      if (probe.complete) {
        position = probe.after;
        logical_word_start = false;
        continue;
      }
    }
    if (current == '{') {
      shell_source_brace_fragment_t fragment =
          shell_source_scan_brace_fragment(text, length, position);
      if (!fragment.valid)
        return false;
      /* A literal outer brace survives even when an inner pair expands.
       * An unmatched opener is also literal, not a reason to retry its suffix.
       */
      if (!fragment.complete || !fragment.own_expands)
        legacy_output_note_literal(&scan, (unsigned char)'{');
      position = fragment.after;
      logical_word_start = false;
      continue;
    }
    legacy_output_note_literal(&scan, (unsigned char)current);
    position++;
    logical_word_start = false;
  }
  return !in_single_quote && !in_double_quote && scan.path_forcing;
}

static SHELL_NONNULL(1) shell_process_legacy_redirect_target_t
    classify_legacy_output_target(const char *text, size_t length) {
  if (length == 0)
    return SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED;
  /* Process substitution itself has pathname semantics.  The direction only
   * determines whether that pathname is usable as an I/O stream, not whether
   * the legacy `>&word` spelling denotes combined output. */
  if (shell_source_word_is_process_substitution(text, length))
    return SHELL_PROCESS_LEGACY_REDIRECT_PATH;

  size_t name_start = 0;
  size_t name_end = 0;
  if (shell_source_parse_named_fd_parameter(text, 0, length, &name_start,
                                            &name_end))
    return SHELL_PROCESS_LEGACY_REDIRECT_DUPLICATION;
  size_t prefix_length;
  if (shell_source_fd_move_prefix(text, length, &prefix_length))
    return SHELL_PROCESS_LEGACY_REDIRECT_DUPLICATION;

  if (!shell_source_argument_has_dynamic_syntax(text, length)) {
    uint32_t ignored = SHELL_PROCESS_FD_NONE;
    switch (shell_process_classify_static_fd_target(text, length, &ignored)) {
    case SHELL_PROCESS_FD_TARGET_PATH:
      return SHELL_PROCESS_LEGACY_REDIRECT_PATH;
    case SHELL_PROCESS_FD_TARGET_FD:
    case SHELL_PROCESS_FD_TARGET_CLOSE:
    case SHELL_PROCESS_FD_TARGET_MOVE:
      return SHELL_PROCESS_LEGACY_REDIRECT_DUPLICATION;
    case SHELL_PROCESS_FD_TARGET_INVALID:
    default:
      /* Decoding failures and out-of-range descriptors cannot be reinterpreted
       * as combined-output paths. An empty decoded word has pathname
       * classification and is handled above. */
      return SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED;
    }
  }

  /* A literal non-descriptor fragment makes every expanded result a pathname,
   * regardless of whether the remaining dynamic syntax is a parameter,
   * arithmetic expression, substitution, glob, or brace expansion. */
  if (legacy_output_has_path_forcing_literal(text, length))
    return SHELL_PROCESS_LEGACY_REDIRECT_PATH;
  return SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED;
}

shell_process_legacy_redirect_target_t
shell_process_classify_legacy_output_target(const char *text, size_t length) {
  shell_process_legacy_redirect_target_t target =
      classify_legacy_output_target(text, length);
  return shell_source_resource_error() == SHELL_OK
             ? target
             : SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED;
}

/* Whether a redirection operator writes or reads descriptor 2. The leading
 * descriptor number decides, never the operator's token type: `1>out` and
 * `3>out` leave stderr alone, `2>>out`, `2>|out` and `2>&1` do not. `&>` and
 * `&>>` name both output descriptors. A named `{fd}` prefix allocates a
 * descriptor above 9. */
static bool token_redirects_stderr(const shell_token_t *token) {
  if (token->type == SHELL_TOKEN_REDIRECT_BOTH ||
      token->type == SHELL_TOKEN_REDIRECT_BOTH_APPEND)
    return true;
  size_t after = 0;
  uint32_t descriptor = 0;
  return shell_source_parse_io_number(token->start, 0, token->length, &after,
                                      &descriptor) ==
             SHELL_SOURCE_IO_NUMBER_VALID &&
         descriptor == 2;
}

static bool token_is_legacy_output_redirect(const shell_token_t *token) {
  return token && token->type == SHELL_TOKEN_REDIRECT_ERR &&
         shell_source_redirect_legacy_output(token->start, token->length);
}

/* The operand word of the legacy output redirect at command->tokens[index],
 * spanning the tokens that continue it: *length bytes from the returned
 * token's start. NULL when no operand word follows. */
static const shell_token_t *
legacy_output_operand(const shell_command_t *command, size_t index,
                      size_t *length) {
  size_t operand_index = index + 1;
  if (operand_index == command->token_count ||
      !shell_token_type_is_word(command->tokens[operand_index].type))
    return NULL;
  shell_lex_word_view_t view = shell_lex_word_at(command, operand_index);
  *length = view.span.length;
  return &command->tokens[operand_index];
}

/* The full tokenizer preserves `>&word` as descriptor syntax. Decide its
 * legacy pathname interpretation before any canonical API can treat an
 * ambiguous command substitution as an ordinary redirect operand. */
static bool validate_legacy_output_redirects(const shell_command_t *commands,
                                             size_t count) {
  if (!commands)
    return count == 0;
  for (size_t i = 0; i < count; i++) {
    const shell_command_t *command = &commands[i];
    for (size_t token_index = 0; token_index < command->token_count;
         token_index++) {
      if (!token_is_legacy_output_redirect(&command->tokens[token_index]))
        continue;
      size_t length = 0;
      const shell_token_t *operand =
          legacy_output_operand(command, token_index, &length);
      if (!operand ||
          shell_process_classify_legacy_output_target(operand->start, length) ==
              SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED)
        return false;
    }
  }
  return true;
}

static SHELL_NONNULL(1) bool tokenized_commands_have_complete_group(
    const shell_command_t *commands, size_t count) {
  for (size_t i = 0; i < count; i++)
    if (commands[i].ends_group)
      return true;
  return false;
}

static SHELL_NONNULL(1, 3) shell_process_status_t
    consume_group_io_budget(const char *command_line, size_t command_length,
                            size_t *remaining, bool prevalidated);

/* parsed describes this same source after a successful supported parse. */
static SHELL_NONNULL(1, 3, 4) shell_process_status_t
    charge_group_io(const char *command_line, uint32_t command_length,
                    const shell_parse_result_t *parsed, size_t *remaining);

static SHELL_NONNULL(1, 3) shell_process_status_t
    validate_supported_source(const char *command_line, size_t command_length,
                              shell_parse_result_t *parsed) {
  /* Preserve the processor API's input/grammar distinction at its validation
   * boundary. The fast parser deliberately reports every unsupported source
   * byte as a parse failure. */
  shell_source_status_t bytes =
      shell_source_bytes_status(command_line, command_length);
  if (shell_source_allocation_failed())
    return SHELL_PROCESS_ENOMEM;
  if (bytes != SHELL_SOURCE_COMPLETE)
    return bytes == SHELL_SOURCE_TRUNCATED ? SHELL_PROCESS_EOUTPUT_LIMIT
                                           : SHELL_PROCESS_EINPUT;

  shell_limits_t strict_limits = {
      .max_subcommands = SHELL_MAX_SUBCOMMANDS,
      .strict_mode = true,
  };
  shell_error_t error =
      shell_parse_fast(command_line, command_length, &strict_limits, parsed);
  if (error == SHELL_EINPUT)
    return SHELL_PROCESS_EINPUT;
  if (error == SHELL_ENOMEM)
    return SHELL_PROCESS_ENOMEM;
  if (error == SHELL_EPARSE)
    return SHELL_PROCESS_EPARSE;
  if (error == SHELL_ETRUNC && parsed->count == 0)
    return SHELL_PROCESS_EOUTPUT_LIMIT;
  /* Syntax analysis completed before any range-capacity stop. Inspect the
   * entire source so a retained prefix cannot hide unsupported semantics. */
  shell_semantic_result_t finding =
      shell_tokenizer_parsed_semantics(command_line, command_length, parsed);
  if (shell_source_allocation_failed())
    return SHELL_PROCESS_ENOMEM;
  if (shell_source_work_exhausted() || shell_source_scratch_exhausted() ||
      shell_source_structural_exhausted())
    return SHELL_PROCESS_EOUTPUT_LIMIT;
  if (finding == SHELL_SEMANTIC_UNMODELED && error == SHELL_OK)
    return SHELL_PROCESS_EUNMODELED;
  if (finding != SHELL_SEMANTIC_OK)
    return SHELL_PROCESS_EPARSE;
  if (error == SHELL_OK)
    return parsed->count == 0 && parsed->group_count == 0 ? SHELL_PROCESS_BLANK
                                                          : SHELL_PROCESS_OK;
  return error == SHELL_ETRUNC ? SHELL_PROCESS_EOUTPUT_LIMIT
                               : SHELL_PROCESS_EPARSE;
}

/* No caller buffer is live on this branch. */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static SHELL_NONNULL(1) shell_process_status_t
    validate_supported_source_without_result(const char *command_line,
                                             size_t command_length) {
  shell_parse_result_t local = {0};
  return validate_supported_source(command_line, command_length, &local);
}

shell_process_status_t
shell_process_validate_supported_source(const char *command_line,
                                        size_t command_length,
                                        shell_parse_result_t *parsed) {
  /* The strict result stores 32-bit source positions. Reject an impossible
   * extent before byte admission can spend work scanning it. */
  if (!command_length || command_length > UINT32_MAX) {
    if (parsed)
      memset(parsed, 0, sizeof(*parsed));
    return SHELL_PROCESS_EINPUT;
  }
  SHELL_SOURCE_INLINE_STORAGE(inline_storage);

  SHELL_SOURCE_OPERATION_BEGIN(inline_storage, command_line, command_length);
  shell_process_status_t status =
      parsed ? validate_supported_source(command_line, command_length, parsed)
             : validate_supported_source_without_result(command_line,
                                                        command_length);
  shell_source_operation_end();
  return status;
}

/* prevalidated selects construction from an immutable supported list already
 * checked by this operation's root boundary; false retains the diagnostic
 * semantic adapter. group_io_remaining is an optional operation-wide budget:
 * NULL means unbounded, while a pointed-to zero means exhausted. Borrowed
 * source spans are not output strings; byte limits belong to their renderer. */
static SHELL_NONNULL(1, 4, 5) shell_process_status_t
    shell_processed_commands_parse_impl(
        const char *command_line, size_t command_length,
        size_t *group_io_remaining, shell_command_t **commands, size_t *count,
        bool allow_initial_time, bool prevalidated,
        shell_tokenized_compound_events_t *events, bool *closed_group) {
  *commands = NULL;
  *count = 0;
  shell_tokenize_details_t details = {0};

  shell_tokenize_status_t tokenized =
      prevalidated
          ? shell_tokenize_prevalidated_commands(
                command_line, command_length, allow_initial_time, commands,
                count, true, events, &details.closed_group)
          : shell_tokenize_supported_commands(command_line, command_length,
                                              allow_initial_time, false,
                                              commands, count, &details);
  switch (tokenized) {
  case SHELL_TOKENIZE_OK:
  case SHELL_TOKENIZE_BLANK:
    break;
  case SHELL_TOKENIZE_ENOMEM:
    return SHELL_PROCESS_ENOMEM;
  case SHELL_TOKENIZE_EOVERFLOW:
    return SHELL_PROCESS_EOVERFLOW;
  case SHELL_TOKENIZE_EINPUT:
    return SHELL_PROCESS_EINPUT;
  case SHELL_TOKENIZE_EPARSE:
    return details.unmodeled ? SHELL_PROCESS_EUNMODELED : SHELL_PROCESS_EPARSE;
  }
  shell_process_status_t redirects = process_complete_status(
      validate_legacy_output_redirects(*commands, *count)
          ? SHELL_PROCESS_OK
          : SHELL_PROCESS_EPARSE);
  if (redirects != SHELL_PROCESS_OK) {
    shell_commands_free(*commands, *count);
    *commands = NULL;
    *count = 0;
    return redirects;
  }
  if (group_io_remaining &&
      (details.closed_group ||
       (*count != 0 &&
        tokenized_commands_have_complete_group(*commands, *count)))) {
    shell_process_status_t status = consume_group_io_budget(
        command_line, command_length, group_io_remaining, prevalidated);
    if (status != SHELL_PROCESS_OK) {
      shell_commands_free(*commands, *count);
      *commands = NULL;
      *count = 0;
      return status;
    }
  }
  if (closed_group)
    *closed_group = details.closed_group;
  return SHELL_PROCESS_OK;
}

void shell_processed_word_iterator_init(
    shell_processed_word_iterator_t *iterator, const shell_command_t *command) {
  shell_lex_word_iterator_init(iterator, command);
}

bool shell_processed_word_view_next(shell_processed_word_iterator_t *iterator,
                                    shell_lex_word_view_t *word) {
  while (shell_lex_word_next(iterator, word)) {
    if (word->role != SHELL_LEX_ROLE_SYNTAX &&
        word->role != SHELL_LEX_ROLE_REDIRECT_OPERAND && !word->elided &&
        (!iterator->argv_only || word->role != SHELL_LEX_ROLE_ASSIGNMENT))
      return true;
  }
  return false;
}

bool shell_processed_word_iterator_next(
    shell_processed_word_iterator_t *iterator, shell_token_t *word) {
  shell_lex_word_view_t view;
  if (!shell_processed_word_view_next(iterator, &view))
    return false;
  *word = view.span;
  return true;
}

void shell_processed_argv_iterator_init(
    shell_processed_word_iterator_t *iterator, const shell_command_t *command) {
  shell_lex_word_iterator_init(iterator, command);
  iterator->argv_only = true;
}

size_t shell_processed_command_word_count(const shell_command_t *command) {
  shell_processed_word_iterator_t iterator;
  shell_processed_argv_iterator_init(&iterator, command);
  shell_token_t word;
  size_t count = 0;
  while (shell_processed_word_iterator_next(&iterator, &word))
    count++;
  return count;
}

/* The command's syntax is only list and pipeline-modifier structure: no
 * redirect and no pipe. Word tokens are ignored when ignore_words is set. */
static SHELL_NONNULL(1) bool shell_processed_command_is_structure_only(
    const shell_command_t *command, bool ignore_words) {
  for (size_t i = 0; i < command->token_count; i++) {
    if (ignore_words && shell_token_type_is_word(command->tokens[i].type))
      continue;
    switch (command->tokens[i].type) {
    case SHELL_TOKEN_PIPE_TIME:
    case SHELL_TOKEN_PIPE_TIME_OPTION:
    case SHELL_TOKEN_PIPE_NEGATE:
    case SHELL_TOKEN_SEMICOLON:
    case SHELL_TOKEN_AND:
    case SHELL_TOKEN_OR:
    case SHELL_TOKEN_BACKGROUND:
      break;
    default:
      return false;
    }
  }
  return true;
}

/* A bare Bash timing operation is shell structure without executable argv.
 * Keep it distinct from a redirect-only command: the latter performs real I/O
 * and must remain unpolicyable, while the former can be omitted from policy
 * netargv without losing an execution decision. */
static SHELL_NONNULL(1) bool shell_processed_command_is_empty_timing(
    const shell_command_t *command) {
  return command->pipeline_time_mode != SHELL_PIPE_TIME_NONE &&
         shell_processed_command_word_count(command) == 0 &&
         shell_processed_command_is_structure_only(command, false);
}

/* A command of only assignments runs no program and does no I/O, like an
 * arithmetic command it only changes shell state. Policy netargv omits it, and
 * the feature flag reports it: `PATH=/tmp/x; ls` must not look like plain
 * `ls`. A redirect or pipe makes it real I/O, which stays unpolicyable. */
static SHELL_NONNULL(1) bool shell_processed_command_is_assignment_only(
    const shell_command_t *command) {
  shell_processed_word_iterator_t iterator;
  shell_processed_word_iterator_init(&iterator, command);
  shell_token_t word;
  return shell_processed_command_word_count(command) == 0 &&
         shell_processed_word_iterator_next(&iterator, &word) &&
         shell_processed_command_is_structure_only(command, true);
}

/* A simple command the policy netargv omits: it has no argv and is shell
 * structure or shell state rather than real I/O. */
static SHELL_NONNULL(1) bool shell_processed_command_is_omitted(
    const shell_command_t *command) {
  return shell_processed_command_is_empty_timing(command) ||
         shell_processed_command_is_assignment_only(command);
}

/* --- EXECUTION-STAGE COLLECTION ---------------------------------------- */

/* Anomaly sequences model every supported simple command that the shell will
 * execute while evaluating one source command. The flat tokenizer exposes
 * only the immediate list, so source and append tasks traverse executable
 * substitutions depth first and append each enclosing command last. This
 * produces a stable analysis order (children before parent, siblings in
 * source order) without claiming a runtime schedule for pipeline members. */
typedef enum {
  ANOMALY_STAGE_SOURCE,
  ANOMALY_STAGE_APPEND,
} anomaly_stage_task_kind_t;

typedef struct anomaly_stage_task {
  struct anomaly_stage_task *next;
  const char *source;
  size_t source_length;
  shell_command_t command;
  uint32_t depth;
  anomaly_stage_task_kind_t kind;
} anomaly_stage_task_t;

typedef struct {
  anomaly_stage_task_t *discovered_head, *discovered_tail;
  uint32_t current_depth;
} anomaly_stage_work_t;

typedef struct {
  shell_anomaly_stages_t *stages;
  const shell_process_limits_t *limits;
  size_t group_io_remaining;
  size_t stage_capacity;
  anomaly_stage_work_t *work;
  shell_process_status_t status;
} shell_anomaly_stage_collect_t;

/* source is a supported executable body borrowed from the validated root.
 * collect and its stages remain live throughout this traversal. */
static SHELL_NONNULL(1, 3) shell_process_status_t
    anomaly_collect_source(const char *source, size_t source_length,
                           shell_anomaly_stage_collect_t *collect);

static SHELL_NONNULL(1, 3) bool anomaly_schedule_source(
    const char *source, size_t source_length,
    shell_anomaly_stage_collect_t *collect) {
  anomaly_stage_work_t *work = collect->work;
  collect->status = process_complete_status(SHELL_PROCESS_OK);
  if (collect->status != SHELL_PROCESS_OK)
    return false;
  if (work->current_depth >= SHELL_MAX_SUBCOMMANDS) {
    collect->status = SHELL_PROCESS_EOUTPUT_LIMIT;
    return false;
  }
  anomaly_stage_task_t *task =
      shell_source_stack_push(sizeof(*task), _Alignof(anomaly_stage_task_t));
  if (!task) {
    collect->status = SHELL_PROCESS_ENOMEM;
    return false;
  }
  *task = (anomaly_stage_task_t){
      .source = source,
      .source_length = source_length,
      .depth = work->current_depth + 1,
      .kind = ANOMALY_STAGE_SOURCE,
  };
  if (work->discovered_tail)
    work->discovered_tail->next = task;
  else
    work->discovered_head = task;
  work->discovered_tail = task;
  return true;
}

void shell_anomaly_stages_free(shell_anomaly_stages_t *stages) {
  if (!stages)
    return;
  shell_commands_free(stages->commands, stages->count);
  *stages = (shell_anomaly_stages_t){0};
}

/* The stage limit bounds the array, so its byte size always fits size_t. */
_Static_assert(SHELL_MAX_SUBCOMMANDS <= SIZE_MAX / sizeof(shell_command_t),
               "anomaly stage array size must fit size_t");

static SHELL_NONNULL(1, 2) bool anomaly_append_stage(
    shell_anomaly_stage_collect_t *collect, shell_command_t *command) {
  collect->status = process_complete_status(SHELL_PROCESS_OK);
  if (collect->status != SHELL_PROCESS_OK)
    return false;
  if (collect->stages->count >= SHELL_MAX_SUBCOMMANDS) {
    collect->status = SHELL_PROCESS_EOUTPUT_LIMIT;
    return false;
  }
  if (collect->stages->count == collect->stage_capacity) {
    size_t capacity = collect->stage_capacity ? collect->stage_capacity * 2 : 4;
    if (capacity > SHELL_MAX_SUBCOMMANDS)
      capacity = SHELL_MAX_SUBCOMMANDS;
    shell_command_t *grown =
        realloc(collect->stages->commands, capacity * sizeof(*grown));
    if (!grown) {
      collect->status = SHELL_PROCESS_ENOMEM;
      return false;
    }
    collect->stages->commands = grown;
    collect->stage_capacity = capacity;
  }
  collect->stages->commands[collect->stages->count++] = *command;
  *command = (shell_command_t){0};
  return true;
}

/* The containing construct supplies root expansion rules. Executable children
 * schedule fresh command-body tasks on the shared traversal stack. */
static SHELL_NONNULL(1, 5) bool anomaly_collect_expansions(
    const char *source, size_t source_length, bool arithmetic, bool heredoc,
    shell_anomaly_stage_collect_t *collect) {
  shell_source_substitution_scan_t scan = {
      .scope = {.heredoc = heredoc,
                .arithmetic_scope = arithmetic,
                .suppress_process = arithmetic || heredoc}};
  size_t start = 0;
  size_t after = 0;
  shell_source_substitution_kind_t kind;
  shell_source_scan_status_t scan_status;
  while ((scan_status = shell_source_next_executable_substitution(
              source, source_length, &scan, &start, &after, &kind)) ==
         SHELL_SOURCE_SCAN_FOUND) {
    size_t body_start, content_length;
    if (!shell_source_executable_body_span(source, source_length, start, after,
                                           kind, &body_start,
                                           &content_length)) {
      collect->status = process_complete_status(SHELL_PROCESS_EPARSE);
      return false;
    }
    if (!anomaly_schedule_source(source + body_start, content_length, collect))
      return false;
  }
  collect->status = process_complete_status(
      scan_status == SHELL_SOURCE_SCAN_DONE ? SHELL_PROCESS_OK
                                            : SHELL_PROCESS_EPARSE);
  return collect->status == SHELL_PROCESS_OK;
}

static SHELL_NONNULL(1, 4) bool anomaly_collect_substitutions(
    const char *source, size_t source_length, bool arithmetic,
    shell_anomaly_stage_collect_t *collect) {
  return anomaly_collect_expansions(source, source_length, arithmetic, false,
                                    collect);
}

/* Heredoc roots are data, while parameter patterns establish word quoting. */
static SHELL_NONNULL(1, 3) bool anomaly_collect_heredoc_substitutions(
    const char *source, size_t source_length,
    shell_anomaly_stage_collect_t *collect) {
  return anomaly_collect_expansions(source, source_length, false, true,
                                    collect);
}

/* One declaration line can contain redirects belonging to several stages.
 * Frame all of its bodies once, then consume them in declaration order. */
typedef struct {
  struct {
    size_t start, length;
    bool quoted;
  } bodies[SHELL_SOURCE_MAX_PENDING_HEREDOCS];
  size_t after, count, used;
} anomaly_heredoc_queue_t;

static SHELL_NONNULL(1, 5) bool anomaly_note_heredoc_body(const char *input,
                                                          size_t body_start,
                                                          size_t body_length,
                                                          bool delimiter_quoted,
                                                          void *context) {
  (void)input;
  anomaly_heredoc_queue_t *queue = context;
  size_t i = queue->count++;
  queue->bodies[i].start = body_start;
  queue->bodies[i].length = body_length;
  queue->bodies[i].quoted = delimiter_quoted;
  return true;
}

/* token is a heredoc from the current body's borrowed lexical records. */
static SHELL_NONNULL(1, 2) bool anomaly_heredoc_operator_position(
    const shell_token_t *token, size_t *operator_position) {
  for (size_t i = 0; i < token->length; i++) {
    size_t after = 0;
    if (token->start[i] == '<' &&
        shell_source_match_logical_punctuation(token->start, token->length, i,
                                               "<<", &after) &&
        !shell_source_match_logical_punctuation(token->start, token->length, i,
                                                "<<<", NULL)) {
      *operator_position = token->position + i;
      return true;
    }
  }
  return false;
}

/* Consume one document by declaration order, shared by simple commands and
 * the trailing redirects of a case. */
static SHELL_NONNULL(1, 5, 6) bool anomaly_collect_document(
    const char *source, size_t length, size_t position, bool prefix_open,
    shell_anomaly_stage_collect_t *collect, anomaly_heredoc_queue_t *queue) {
  if (position >= queue->after) {
    bool complete = false;
    queue->count = queue->used = 0;
    if (!shell_source_visit_heredoc_sequence(
            source, length, position, prefix_open, anomaly_note_heredoc_body,
            queue, false, &queue->after, &complete) ||
        !complete)
      return false;
  }
  if (queue->used == queue->count)
    return false;
  size_t body = queue->used++;
  return queue->bodies[body].quoted || anomaly_collect_heredoc_substitutions(
                                           source + queue->bodies[body].start,
                                           queue->bodies[body].length, collect);
}

typedef struct {
  const char *source;
  size_t length;
  const shell_tokenized_compound_events_t *events;
  shell_anomaly_stage_collect_t *collect;
  anomaly_heredoc_queue_t heredocs;
  uint32_t selector, closing;
  uint32_t redirect_end;
} anomaly_source_cursor_t;

/* The redirect classifier may publish two operations for the same source
 * word. Expand it once, alongside the other words in lexical order. */
static SHELL_NONNULL(1, 2, 3) shell_process_status_t
    anomaly_collect_compound_redirect(void *context,
                                      const shell_group_io_op_t *op,
                                      const shell_redirect_word_t *word) {
  anomaly_source_cursor_t *cursor = context;
  if (op->source_end <= cursor->redirect_end)
    return SHELL_PROCESS_OK;
  cursor->redirect_end = op->source_end;
  bool success;
  if (op->kind == SHELL_GROUP_IO_HEREDOC) {
    shell_lex_redirect_t redirect;
    success = shell_source_redirect_at(cursor->source, op->source_start,
                                       op->source_end, &redirect) &&
              anomaly_collect_document(cursor->source, cursor->length,
                                       redirect.operator_start, false,
                                       cursor->collect, &cursor->heredocs);
  } else {
    success = anomaly_collect_substitutions(cursor->source + word->start,
                                            word->end - word->start, false,
                                            cursor->collect);
  }
  return success ? SHELL_PROCESS_OK
         : cursor->collect->status == SHELL_PROCESS_OK
             ? SHELL_PROCESS_EPARSE
             : cursor->collect->status;
}

/* Case selectors and compound-owned redirects can appear between retained
 * command tokens, even when a compound has no lexical body command. Merge
 * both ordered inventories into that token stream without re-reading bodies. */
static SHELL_NONNULL(1) bool anomaly_collect_compound_events(
    anomaly_source_cursor_t *cursor, size_t boundary) {
  const shell_tokenized_compound_events_t *events = cursor->events;
  for (;;) {
    size_t opening = cursor->selector < events->count
                         ? events->items[cursor->selector].group_start
                         : SIZE_MAX;
    size_t closing = cursor->closing < events->closing_count
                         ? events->closing_ends[cursor->closing]
                         : SIZE_MAX;
    size_t position = opening < closing ? opening : closing;
    if (position > boundary)
      return true;
    if (opening < closing) {
      const shell_tokenized_case_selector_t *selector =
          &events->items[cursor->selector++];
      if (!anomaly_collect_substitutions(cursor->source + selector->start,
                                         selector->end - selector->start, false,
                                         cursor->collect))
        return false;
    } else {
      cursor->closing++;
      bool found;
      shell_process_status_t status = shell_process_visit_redirects(
          cursor->source, (uint32_t)position, (uint32_t)cursor->length, 0,
          false, anomaly_collect_compound_redirect, cursor, &found);
      if (status != SHELL_PROCESS_OK &&
          (found || status != SHELL_PROCESS_EPARSE)) {
        cursor->collect->status = status;
        return false;
      }
    }
  }
}

/* command's tokens borrow the current cursor's immutable source. */
static SHELL_NONNULL(1, 2) bool anomaly_collect_command_substitutions(
    const shell_command_t *command, anomaly_source_cursor_t *cursor) {
  shell_anomaly_stage_collect_t *collect = cursor->collect;
  shell_lex_word_iterator_t words;
  shell_lex_word_iterator_init(&words, command);
  shell_lex_word_view_t word = {0};
  bool prefix_open = command->kind == SHELL_COMMAND_SIMPLE;
  bool body_seen = false;
  for (size_t i = 0; i < command->token_count; i++) {
    const shell_token_t *token = &command->tokens[i];
    if (i == word.after && shell_lex_word_next(&words, &word) &&
        word.role != SHELL_LEX_ROLE_SYNTAX &&
        word.role != SHELL_LEX_ROLE_REDIRECT_OPERAND)
      prefix_open = false;
    /* A flat command record may retain a compound's trailing redirects.
     * Once the body command has been visited, leave closing events for the
     * next record (or the final event drain). Otherwise a substitution in
     * the compound tail would precede the last body stage, even though it
     * is not a child of that stage. */
    if (body_seen && cursor->closing < cursor->events->closing_count &&
        cursor->events->closing_ends[cursor->closing] <= token->position)
      break;
    if (shell_token_type_is_separator(token->type))
      continue;
    if (!anomaly_collect_compound_events(cursor, token->position))
      return false;
    /* Compound tail events own these redirect operands even when the
     * allocating tokenizer retained them on the final body record. */
    if (token->position < cursor->redirect_end)
      continue;
    body_seen = true;
    if (token->type == SHELL_TOKEN_HEREDOC) {
      size_t operator_position;
      if (!anomaly_heredoc_operator_position(token, &operator_position) ||
          !anomaly_collect_document(cursor->source, cursor->length,
                                    operator_position, prefix_open, collect,
                                    &cursor->heredocs))
        return false;
      continue;
    }
    shell_token_regions_t regions = shell_token_regions(token, true);
    collect->status = process_complete_status(SHELL_PROCESS_OK);
    if (collect->status != SHELL_PROCESS_OK)
      return false;
    for (unsigned i = 0; i < regions.count; ++i) {
      const shell_token_region_t *region = &regions.regions[i];
      if (!anomaly_collect_substitutions(
              region->text, region->length,
              region->context == SHELL_TOKEN_REGION_ARITHMETIC, collect))
        return false;
    }
  }
  return true;
}

static SHELL_NONNULL(1, 2) bool anomaly_schedule_append(
    shell_anomaly_stage_collect_t *collect, shell_command_t *command) {
  anomaly_stage_work_t *work = collect->work;
  collect->status = process_complete_status(SHELL_PROCESS_OK);
  if (collect->status != SHELL_PROCESS_OK)
    return false;
  anomaly_stage_task_t *task =
      shell_source_stack_push(sizeof(*task), _Alignof(anomaly_stage_task_t));
  if (!task) {
    collect->status = SHELL_PROCESS_ENOMEM;
    return false;
  }
  *task = (anomaly_stage_task_t){
      .command = *command,
      .depth = work->current_depth,
      .kind = ANOMALY_STAGE_APPEND,
  };
  *command = (shell_command_t){0};
  if (work->discovered_tail)
    work->discovered_tail->next = task;
  else
    work->discovered_head = task;
  work->discovered_tail = task;
  return true;
}

static SHELL_NONNULL(1, 3) shell_process_status_t
    anomaly_expand_source_task(const char *source, size_t source_length,
                               shell_anomaly_stage_collect_t *collect) {
  PROCESS_METADATA_WORK(SHELLSPLIT_TEST_WORK_ANOMALY_BODIES);
  shell_source_scope_t previous =
      shell_source_scope_begin(source, source_length);
  shell_command_t *commands = NULL;
  size_t count = 0;
  shell_tokenized_compound_events_t events = {0};
  shell_process_status_t status = shell_processed_commands_parse_impl(
      source, source_length,
      collect->limits && collect->limits->max_group_io_ops != 0
          ? &collect->group_io_remaining
          : NULL,
      &commands, &count, true, true, &events, NULL);
  if (status != SHELL_PROCESS_OK)
    goto done;
  anomaly_source_cursor_t cursor = {.source = source,
                                    .length = source_length,
                                    .events = &events,
                                    .collect = collect};
  for (size_t i = 0; i < count; i++) {
    if (!anomaly_collect_command_substitutions(&commands[i], &cursor) ||
        !anomaly_schedule_append(collect, &commands[i])) {
      status = collect->status == SHELL_PROCESS_OK ? SHELL_PROCESS_EPARSE
                                                   : collect->status;
      goto done;
    }
  }
  if (!anomaly_collect_compound_events(&cursor, source_length)) {
    status = collect->status == SHELL_PROCESS_OK ? SHELL_PROCESS_EPARSE
                                                 : collect->status;
    goto done;
  }
  status = SHELL_PROCESS_OK;

done:
  shell_commands_free(commands, count);
  status = process_complete_status(status);
  shell_source_scope_end(previous);
  return status;
}

static void anomaly_discard_tasks(anomaly_stage_task_t *tasks) {
  while (tasks) {
    if (tasks->kind == ANOMALY_STAGE_APPEND)
      free(tasks->command.tokens);
    tasks = tasks->next;
  }
}

static SHELL_NONNULL(1, 3) shell_process_status_t
    anomaly_collect_source(const char *source, size_t source_length,
                           shell_anomaly_stage_collect_t *collect) {
  shell_source_stack_mark_t mark = shell_source_stack_mark();
  anomaly_stage_task_t root = {
      .source = source,
      .source_length = source_length,
      .kind = ANOMALY_STAGE_SOURCE,
  };
  anomaly_stage_task_t *pending = &root;
  anomaly_stage_work_t work = {0};
  collect->work = &work;
  shell_process_status_t status = SHELL_PROCESS_OK;
  while (pending) {
    anomaly_stage_task_t *task = pending;
    pending = task->next;
    task->next = NULL;
    work.discovered_head = work.discovered_tail = NULL;
    work.current_depth = task->depth;
    if (task->kind == ANOMALY_STAGE_APPEND) {
      if (!anomaly_append_stage(collect, &task->command)) {
        free(task->command.tokens);
        task->command = (shell_command_t){0};
        status = collect->status;
      }
    } else {
      status = anomaly_expand_source_task(task->source, task->source_length,
                                          collect);
    }
    if (status != SHELL_PROCESS_OK) {
      if (work.discovered_tail)
        work.discovered_tail->next = pending;
      else
        work.discovered_head = pending;
      anomaly_discard_tasks(work.discovered_head);
      break;
    }
    if (work.discovered_tail) {
      work.discovered_tail->next = pending;
      pending = work.discovered_head;
    }
  }
  collect->work = NULL;
  shell_source_stack_rewind(mark);
  return status;
}

static SHELL_NONNULL(1, 4) shell_process_status_t
    anomaly_stages_collect(const char *command_line, size_t command_length,
                           const shell_process_limits_t *limits,
                           shell_anomaly_stages_t *stages) {
  *stages = (shell_anomaly_stages_t){0};
  shell_anomaly_stage_collect_t collect = {
      .stages = stages,
      .limits = limits,
      .group_io_remaining = limits ? limits->max_group_io_ops : 0,
      .status = SHELL_PROCESS_OK,
  };
  shell_process_status_t status =
      anomaly_collect_source(command_line, command_length, &collect);
  if (status != SHELL_PROCESS_OK) {
    shell_anomaly_stages_free(stages);
    return status;
  }
  return SHELL_PROCESS_OK;
}

shell_process_status_t
shell_anomaly_stages_parse(const char *command_line, size_t command_length,
                           const shell_process_limits_t *limits,
                           shell_anomaly_stages_t *stages) {
  SHELL_SOURCE_INLINE_STORAGE(inline_storage);

  *stages = (shell_anomaly_stages_t){0};
  if (!command_length || command_length > UINT32_MAX)
    return SHELL_PROCESS_EINPUT;
  shell_error_t begin = SHELL_SOURCE_OPERATION_BEGIN_OWNED(
      inline_storage, command_line, command_length);
  if (begin != SHELL_OK)
    return shell_process_resource_status(begin);
  shell_process_status_t status = shell_process_validate_supported_source(
      command_line, command_length, NULL);
  if (status == SHELL_PROCESS_OK)
    status =
        anomaly_stages_collect(command_line, command_length, limits, stages);
  if (shell_source_resource_error() != SHELL_OK) {
    shell_anomaly_stages_free(stages);
    status = process_complete_status(status);
  }
  shell_source_operation_end();
  return status;
}

shell_process_status_t shell_anomaly_stages_collect_prevalidated(
    const char *command_line, size_t command_length,
    const shell_process_limits_t *limits, const shell_limits_t *source_limits,
    shell_anomaly_stages_t *stages) {
  SHELL_SOURCE_INLINE_STORAGE(inline_storage);

  SHELL_SOURCE_OPERATION_BEGIN(inline_storage, command_line, command_length);
  shell_source_operation_prechecked();
  shell_source_workspace_scope_t previous;
  shell_source_workspace_begin(&previous, command_line, command_length,
                               source_limits ? source_limits->workspace : NULL,
                               source_limits ? source_limits->workspace_size
                                             : 0);
  shell_process_status_t status =
      anomaly_stages_collect(command_line, command_length, limits, stages);
  if (shell_source_resource_error() != SHELL_OK) {
    shell_anomaly_stages_free(stages);
    status = process_complete_status(status);
  }
  shell_source_workspace_end(&previous);
  shell_source_operation_end();
  return status;
}

shell_process_status_t
shell_processed_commands_parse(const char *command_line, size_t command_length,
                               const shell_process_limits_t *limits,
                               shell_command_t **commands, size_t *count) {
  SHELL_SOURCE_INLINE_STORAGE(inline_storage);

  size_t remaining = limits ? limits->max_group_io_ops : 0;
  *commands = NULL;
  *count = 0;
  shell_error_t begin = SHELL_SOURCE_OPERATION_BEGIN_OWNED(
      inline_storage, command_line, command_length);
  if (begin != SHELL_OK)
    return shell_process_resource_status(begin);
  shell_process_status_t status = shell_processed_commands_parse_impl(
      command_line, command_length, remaining != 0 ? &remaining : NULL,
      commands, count, true, false, NULL, NULL);
  if (shell_source_resource_error() != SHELL_OK) {
    shell_commands_free(*commands, *count);
    *commands = NULL;
    *count = 0;
    status = process_complete_status(status);
  }
  shell_source_operation_end();
  return status;
}

bool shell_processed_command_has_dangerous_features(
    const shell_command_t *command, bool has_pipe_input) {
  /* Compound prefix tokens are intentionally omitted from flattened records;
   * their retained metadata is authoritative even without a list separator. */
  if (has_pipe_input || command->pipeline_time_mode != SHELL_PIPE_TIME_NONE ||
      command->pipeline_negation_count != 0)
    return true;
  for (size_t i = 0; i < command->token_count; i++) {
    if (shell_token_type_is_syntax(command->tokens[i].type))
      return true;
  }
  shell_lex_word_iterator_t iterator;
  shell_lex_word_iterator_init(&iterator, command);
  while (iterator.token_index < command->token_count) {
    shell_lex_word_view_t word =
        shell_lex_word_at(command, iterator.token_index);
    /* A retained record can be queried outside the operation that built it.
     * Scope each complete word, including its role and elision inspection.
     * A nested query shares the enclosing operation's resource state. */
    if (!shell_source_operation_begin_owned(word.span.start, word.span.length))
      return true; /* Cannot establish absence of dangerous features. */
    word = shell_lex_word_classify(&iterator, word);
    /* Grammar roles precede elision: a surviving assignment-shaped argument
     * is not a shell assignment. */
    bool requires_shell =
        word.role == SHELL_LEX_ROLE_ASSIGNMENT ||
        (!word.elided && shell_source_word_has_executable_substitution(
                             word.span.start, word.span.length));
    requires_shell |= shell_source_resource_error() != SHELL_OK;
    shell_source_operation_end();
    if (requires_shell)
      return true;
  }
  return false;
}

bool shell_processed_command_has_pipe_output(const shell_command_t *command) {
  for (size_t i = 0; i < command->token_count; i++) {
    if (command->tokens[i].type == SHELL_TOKEN_PIPE ||
        command->tokens[i].type == SHELL_TOKEN_PIPE_BOTH)
      return true;
  }
  return false;
}

static SHELL_NONNULL(1, 2) shell_process_status_t
    process_single_command_internal(shell_command_t *basic_cmd,
                                    shell_command_info_t *info);

static SHELL_NONNULL(1, 2) void record_expression_metadata(
    const shell_command_t *basic_cmd, shell_command_info_t *info);

static void clear_command_info(shell_command_info_t *info) {
  free((void *)info->original_command);
  free(info->shell_tokens);
  free(info->command_tokens);
  memset(info, 0, sizeof(*info));
}

/* Parser-produced tokens refer to original_line and lie in the command's
 * [start_pos, end_pos) span. info is fresh required output storage. */
static SHELL_NONNULL(1, 2, 3) shell_process_status_t
    process_single_command(shell_command_t *basic_cmd,
                           const char *original_line,
                           shell_command_info_t *info) {
  memset(info, 0, sizeof(shell_command_info_t));

  size_t orig_length = basic_cmd->end_pos - basic_cmd->start_pos;
  info->original_command =
      strndup(original_line + basic_cmd->start_pos, orig_length);
  if (!info->original_command)
    return SHELL_PROCESS_ENOMEM;

  shell_process_status_t status =
      process_single_command_internal(basic_cmd, info);
  if (status == SHELL_PROCESS_OK) {
    record_expression_metadata(basic_cmd, info);
    status = process_complete_status(status);
  }
  if (status != SHELL_PROCESS_OK)
    clear_command_info(info);
  return status;
}

static SHELL_NONNULL(1, 2) shell_process_status_t
    process_single_command_internal(shell_command_t *basic_cmd,
                                    shell_command_info_t *info) {
  size_t shell_count = 0;
  size_t command_count = 0;
  shell_pipe_mode_t pipe_output_mode = SHELL_PIPE_MODE_NONE;
  uint32_t pipeline_negation_count = basic_cmd->pipeline_negation_count;
  shell_pipeline_time_mode_t pipeline_time_mode = basic_cmd->pipeline_time_mode;
  bool has_redirections = false;
  bool has_error_redirection = false;

  /* Count output categories before allocating. The returned metadata needs
   * exact owned arrays, so allocating full-size staging arrays only to copy
   * them again is unnecessary. */
  shell_lex_word_iterator_t iterator;
  shell_lex_word_iterator_init(&iterator, basic_cmd);
  shell_lex_word_view_t view;
  size_t assignment_prefix_count = 0;
  while (shell_lex_word_next(&iterator, &view)) {
    const shell_token_t *token = &view.span;
    if (view.role == SHELL_LEX_ROLE_SYNTAX) {
      shell_count++;

      switch (token->type) {
      case SHELL_TOKEN_PIPE:
        pipe_output_mode = SHELL_PIPE_MODE_STDOUT;
        break;
      case SHELL_TOKEN_PIPE_BOTH:
        pipe_output_mode = SHELL_PIPE_MODE_STDOUT_AND_STDERR;
        break;
      case SHELL_TOKEN_PIPE_NEGATE:
      case SHELL_TOKEN_PIPE_TIME:
      case SHELL_TOKEN_PIPE_TIME_OPTION:
        break;
      case SHELL_TOKEN_REDIRECT_IN:
      case SHELL_TOKEN_REDIRECT_OUT:
      case SHELL_TOKEN_REDIRECT_APPEND:
      case SHELL_TOKEN_REDIRECT_READ_WRITE:
      case SHELL_TOKEN_REDIRECT_CLOBBER:
      case SHELL_TOKEN_HEREDOC:
      case SHELL_TOKEN_HERESTRING:
      case SHELL_TOKEN_REDIRECT_ERR:
      case SHELL_TOKEN_REDIRECT_BOTH:
      case SHELL_TOKEN_REDIRECT_BOTH_APPEND:
        has_redirections = true;
        has_error_redirection |= token_redirects_stderr(token);
        /* `>&path` and `1>&path` write both output descriptors to the path;
         * the validated descriptor forms leave stderr alone. */
        if (token_is_legacy_output_redirect(token)) {
          size_t length = 0;
          const shell_token_t *operand =
              legacy_output_operand(basic_cmd, view.first, &length);
          has_error_redirection |=
              operand &&
              shell_process_classify_legacy_output_target(
                  operand->start, length) == SHELL_PROCESS_LEGACY_REDIRECT_PATH;
        }
        break;
      default:
        break;
      }
    } else if (view.role != SHELL_LEX_ROLE_REDIRECT_OPERAND) {
      command_count++;
      assignment_prefix_count += view.role == SHELL_LEX_ROLE_ASSIGNMENT;
    }
    shell_process_status_t status = process_complete_status(SHELL_PROCESS_OK);
    if (status != SHELL_PROCESS_OK)
      return status;
  }

  shell_process_status_t status = process_complete_status(SHELL_PROCESS_OK);
  if (status != SHELL_PROCESS_OK)
    return status;
  shell_token_t *shell_tokens = NULL;
  shell_token_t *command_tokens = NULL;
  if (shell_count > 0) {
    if (shell_count > SIZE_MAX / sizeof(shell_token_t))
      return SHELL_PROCESS_EOVERFLOW;
    shell_tokens = malloc(shell_count * sizeof(shell_token_t));
    if (!shell_tokens)
      return SHELL_PROCESS_ENOMEM;
  }

  if (command_count > 0) {
    if (command_count > SIZE_MAX / sizeof(shell_token_t)) {
      free(shell_tokens);
      return SHELL_PROCESS_EOVERFLOW;
    }
    command_tokens = malloc(command_count * sizeof(shell_token_t));
    if (!command_tokens) {
      free(shell_tokens);
      return SHELL_PROCESS_ENOMEM;
    }
  }

  /* Transfer ownership before the fill pass; the caller clears both arrays
   * on failure, including a failed resource-dependent classification. */
  info->shell_tokens = shell_tokens;
  info->command_tokens = command_tokens;
  size_t shell_index = 0;
  size_t command_index = 0;
  shell_lex_word_iterator_init(&iterator, basic_cmd);
  while (shell_lex_word_next(&iterator, &view)) {
    shell_process_status_t status = process_complete_status(SHELL_PROCESS_OK);
    if (status != SHELL_PROCESS_OK)
      return status;
    /* Both passes use the same immutable stage view. Still enforce the
     * actual allocation bounds at this count/fill boundary. */
    shell_token_t owned = view.span;
    owned.position -= basic_cmd->start_pos;
    owned.start = info->original_command + owned.position;
    if (view.role == SHELL_LEX_ROLE_SYNTAX) {
      if (shell_index == shell_count)
        return SHELL_PROCESS_EPARSE;
      shell_tokens[shell_index++] = owned;
    } else if (view.role != SHELL_LEX_ROLE_REDIRECT_OPERAND) {
      if (command_index == command_count)
        return SHELL_PROCESS_EPARSE;
      command_tokens[command_index++] = owned;
    }
  }

  status = process_complete_status(SHELL_PROCESS_OK);
  if (status != SHELL_PROCESS_OK)
    return status;
  if (shell_index != shell_count || command_index != command_count)
    return SHELL_PROCESS_EPARSE;
  info->kind = basic_cmd->kind;
  info->shell_token_count = shell_index;
  info->command_token_count = command_index;
  info->assignment_prefix_count = assignment_prefix_count;
  info->pipe_output_mode = pipe_output_mode;
  info->has_pipe_output = pipe_output_mode != SHELL_PIPE_MODE_NONE;
  info->pipeline_negation_count = pipeline_negation_count;
  info->pipeline_negated = (pipeline_negation_count & UINT32_C(1)) != 0;
  info->pipeline_time_mode = pipeline_time_mode;
  info->has_redirections = has_redirections;
  info->has_error_redirection = has_error_redirection;
  return SHELL_PROCESS_OK;
}

static SHELL_NONNULL(1, 2) void record_expression_metadata(
    const shell_command_t *basic_cmd, shell_command_info_t *info) {
  /* Expression tokens stand alone in the lexical view. Read them in the
   * original source, where the lexical boundary index still applies. */
  if (info->kind == SHELL_COMMAND_CONDITIONAL) {
    for (size_t i = 0; i < basic_cmd->token_count; ++i) {
      const shell_token_t *token = &basic_cmd->tokens[i];
      if (token->type != SHELL_TOKEN_CONDITIONAL_COMMAND)
        continue;
      shell_conditional_t condition =
          shell_conditional_parse(token->start, token->length, 0);
      const char *owned =
          info->original_command + (token->position - basic_cmd->start_pos);
      info->conditional_expression = owned + condition.content;
      info->conditional_expression_length = condition.end - condition.content;
      info->conditional_operand_count = condition.operand_count;
      info->conditional_predicate = condition.predicate;
      info->conditional_negated = condition.negated;
      for (unsigned operand = 0; operand < condition.operand_count; ++operand) {
        info->conditional_operands[operand] =
            owned + condition.operands[operand];
        info->conditional_operand_lengths[operand] =
            condition.operand_lengths[operand];
      }
    }
  }
  if (info->kind == SHELL_COMMAND_ARITHMETIC) {
    for (size_t i = 0; i < basic_cmd->token_count; ++i) {
      const shell_token_t *token = &basic_cmd->tokens[i];
      if (token->type != SHELL_TOKEN_ARITHMETIC_COMMAND)
        continue;
      const char *content;
      shell_tokenizer_arithmetic_content(token, true, &content,
                                         &info->arithmetic_expression_length);
      info->arithmetic_expression = info->original_command +
                                    (token->position - basic_cmd->start_pos) +
                                    (content - token->start);
    }
  }
}

/* Byte limits describe the flat records returned to the caller.  Structural
 * group syntax is intentionally absent from this array, so it must not affect
 * the accounting here. */
static shell_process_status_t
validate_flat_command_limits(const shell_process_limits_t *limits,
                             const shell_command_info_t *infos,
                             size_t info_count) {
  size_t total_output = 0;
  for (size_t i = 0; i < info_count; i++) {
    size_t length = strlen(infos[i].original_command);
    if (limits && length > limits->max_string_bytes)
      return SHELL_PROCESS_EOUTPUT_LIMIT;
    if (length > SIZE_MAX - total_output)
      return SHELL_PROCESS_EOVERFLOW;
    total_output += length;
  }
  if (limits && total_output > limits->max_total_bytes)
    return SHELL_PROCESS_EOUTPUT_LIMIT;
  return SHELL_PROCESS_OK;
}

/* Retain the lexical command array for the caller's selected processing path.
 * Flat byte limits apply after structural syntax has been removed; complete
 * group limits are enforced by the strict structured path. */
static shell_process_status_t
shell_process_command_tokenize(const char *command_line, size_t command_length,
                               shell_command_t **basic_commands,
                               size_t *basic_count, bool allow_initial_time,
                               bool *closed_group) {
  return shell_processed_commands_parse_impl(
      command_line, command_length, NULL, basic_commands, basic_count,
      allow_initial_time, false, NULL, closed_group);
}

/* Consume the tokenized command array. Ownership transfers to this helper on
 * every path, so a caller may select structured processing without repeating
 * the lexical pass for an ordinary source. Records satisfy the full tokenizer
 * contract; basic_commands may be NULL only when basic_count is zero. */
static SHELL_NONNULL(1, 5, 6) shell_process_status_t
    shell_process_command_lexical_from_tokens(
        const char *command_line, const shell_process_limits_t *limits,
        shell_command_t *basic_commands, size_t basic_count,
        shell_command_info_t **command_infos, size_t *command_count) {
  *command_infos = NULL;
  *command_count = 0;

  shell_process_status_t resource = process_complete_status(SHELL_PROCESS_OK);
  if (resource != SHELL_PROCESS_OK) {
    shell_commands_free(basic_commands, basic_count);
    return resource;
  }
  if (basic_count == 0) {
    shell_commands_free(basic_commands, basic_count);
    return SHELL_PROCESS_BLANK;
  }

  if (basic_count > SIZE_MAX / sizeof(shell_command_info_t)) {
    shell_commands_free(basic_commands, basic_count);
    return SHELL_PROCESS_EOVERFLOW;
  }
  shell_command_info_t *infos =
      malloc(basic_count * sizeof(shell_command_info_t));
  if (!infos) {
    shell_commands_free(basic_commands, basic_count);
    *command_count = 0;
    return SHELL_PROCESS_ENOMEM;
  }

  for (size_t i = 0; i < basic_count; i++) {
    shell_process_status_t status =
        process_single_command(&basic_commands[i], command_line, &infos[i]);
    if (status != SHELL_PROCESS_OK) {
      shell_command_infos_free(infos, i);
      shell_commands_free(basic_commands, basic_count);
      return status;
    }
    if (i > 0 && infos[i - 1].has_pipe_output) {
      infos[i].has_pipe_input = true;
    }
  }

  shell_process_status_t status =
      validate_flat_command_limits(limits, infos, basic_count);
  if (status != SHELL_PROCESS_OK) {
    shell_command_infos_free(infos, basic_count);
    shell_commands_free(basic_commands, basic_count);
    return status;
  }

  shell_commands_free(basic_commands, basic_count);
  *command_infos = infos;
  *command_count = basic_count;
  return SHELL_PROCESS_OK;
}

void shell_processed_commands_free(shell_processed_commands_t *result) {
  if (!result)
    return;
  shell_command_infos_free(result->commands, result->command_count);
  free(result->groups);
  free(result->case_clauses);
  free(result->group_io_ops);
  memset(result, 0, sizeof(*result));
}

static bool range_is_structural(const shell_range_t *range) {
  return range->type == SHELL_TYPE_HEREDOC ||
         range->type == SHELL_TYPE_HERESTRING;
}

/* Strict parsing already excludes heredoc bodies from executable ranges.
 * Consume that producer guarantee without rescanning the immutable source. */
static SHELL_NONNULL(1, 2) bool range_is_executable(
    const shell_parse_result_t *parsed, const shell_execution_map_t *execution,
    uint32_t range_index) {
  if (execution->pipeline.trailing_group[range_index] != UINT16_MAX)
    return false;
  return !range_is_structural(&parsed->cmds[range_index]) ||
         shell_execution_document(&parsed->cmds[range_index]);
}

/* Both the metadata producer and the budget-only visitor need the same
 * source-ordered operations. Counting does not require an owned vector.
 * limit is an actual remaining capacity (including zero); SIZE_MAX denotes
 * the unbounded public configuration. */
typedef struct {
  shell_processed_commands_t *result;
  size_t count, capacity, limit;
  uint32_t last_source_end;
} group_redirect_sink_t;

static shell_process_status_t
append_group_io_op(group_redirect_sink_t *sink, const shell_group_io_op_t *op) {
  shell_process_status_t resource = process_complete_status(SHELL_PROCESS_OK);
  if (resource != SHELL_PROCESS_OK)
    return resource;
  if (sink->count >= sink->limit)
    return SHELL_PROCESS_EOUTPUT_LIMIT;
  if (sink->result) {
    shell_processed_commands_t *result = sink->result;
    if (sink->count == sink->capacity) {
      size_t maximum = SIZE_MAX / sizeof(*result->group_io_ops);
      if (sink->capacity == maximum)
        return SHELL_PROCESS_EOVERFLOW;
      if (maximum > sink->limit)
        maximum = sink->limit;
      size_t next = sink->capacity == 0             ? 8
                    : sink->capacity <= maximum / 2 ? sink->capacity * 2
                                                    : maximum;
      if (next > maximum)
        next = maximum;
      shell_group_io_op_t *ops =
          realloc(result->group_io_ops, next * sizeof(*ops));
      if (!ops)
        return SHELL_PROCESS_ENOMEM;
      result->group_io_ops = ops;
      sink->capacity = next;
    }
    result->group_io_ops[sink->count] = *op;
    result->group_io_op_count = sink->count + 1;
  }
  ++sink->count;
  sink->last_source_end = op->source_end;
  return SHELL_PROCESS_OK;
}

static bool parse_group_fd(const char *input, uint32_t start, uint32_t end,
                           uint32_t *fd, uint32_t *after, uint32_t *name_start,
                           uint32_t *name_end) {
  if (name_start)
    *name_start = 0;
  if (name_end)
    *name_end = 0;
  size_t position = 0;
  if (shell_source_parse_named_fd_redirect_at_word_start(input, start, end,
                                                         &position)) {
    size_t name_position = 0;
    if (!shell_source_parse_named_fd_at_word_start(input, start, position,
                                                   &name_position) ||
        name_position < start + 3 || name_position > position ||
        input[name_position - 1] != '}')
      return false;
    *fd = SHELL_PROCESS_FD_NAMED;
    *after = (uint32_t)position;
    if (name_start)
      *name_start = start;
    if (name_end)
      *name_end = (uint32_t)name_position;
    return true;
  }
  uint32_t descriptor = 0;
  shell_source_io_number_t io_number =
      shell_source_parse_io_number(input, start, end, &position, &descriptor);
  if (io_number == SHELL_SOURCE_IO_NUMBER_OVERFLOW)
    return false;
  *fd = io_number == SHELL_SOURCE_IO_NUMBER_VALID ? descriptor
                                                  : SHELL_PROCESS_FD_NONE;
  *after = (uint32_t)position;
  return true;
}

/* A descriptor value stored by Bash's `{name}` allocator is referenced by an
 * ordinary parameter expansion in a duplication redirect.  Keep this helper
 * deliberately narrow: only a complete `$name` or `${name}` word, optionally
 * wrapped in one pair of double quotes, has a statically meaningful identity.
 * General parameter evaluation belongs to a later value-analysis layer. */
static bool parse_group_fd_parameter(const char *input, uint32_t start,
                                     uint32_t end, uint32_t *name_start,
                                     uint32_t *name_end) {
  size_t parsed_start = 0;
  size_t parsed_end = 0;
  if (!shell_source_parse_named_fd_parameter(input, start, end, &parsed_start,
                                             &parsed_end) ||
      parsed_start > UINT32_MAX || parsed_end > UINT32_MAX)
    return false;
  *name_start = (uint32_t)parsed_start;
  *name_end = (uint32_t)parsed_end;
  return true;
}

/* Scan a redirect list without accepting executable words. Adjacent
 * redirections are legal, and every returned operation retains its own source
 * span rather than collapsing the list into flags. */
static SHELL_NONNULL(1, 6, 7, 8) shell_process_status_t
    visit_redirects(const char *input, uint32_t start, uint32_t end,
                    uint16_t group_index, bool lexical,
                    shell_redirect_visitor_t visitor, void *context,
                    bool *found) {
  uint32_t position =
      (uint32_t)shell_source_skip_inline_continuations(input, end, start);
  *found = false;
  while (position < end) {
    uint32_t source_start = position;
    shell_lex_redirect_t redirect;
    if (!shell_source_redirect_at(input, source_start, end, &redirect))
      return *found ? SHELL_PROCESS_OK : SHELL_PROCESS_EPARSE;
    size_t redirect_end =
        shell_source_redirect_extent(input, source_start, end, &redirect);
    if (redirect_end == source_start)
      return *found ? SHELL_PROCESS_OK : SHELL_PROCESS_EPARSE;
    *found = true;

    uint32_t fd = redirect.named     ? SHELL_PROCESS_FD_NAMED
                  : redirect.numeric ? redirect.descriptor
                                     : SHELL_PROCESS_FD_NONE;
    uint32_t fd_name_start = redirect.named ? source_start : 0;
    uint32_t fd_name_end = redirect.named ? (uint32_t)redirect.name_end : 0;
    bool combined_append = redirect.type == SHELL_TOKEN_REDIRECT_BOTH_APPEND;
    bool combined =
        combined_append || redirect.type == SHELL_TOKEN_REDIRECT_BOTH;
    char direction = combined ? '>' : input[redirect.operator_start];
    bool append =
        combined_append || redirect.type == SHELL_TOKEN_REDIRECT_APPEND;
    bool read_write = redirect.type == SHELL_TOKEN_REDIRECT_READ_WRITE;
    bool herestring = redirect.type == SHELL_TOKEN_HERESTRING;
    bool heredoc = herestring || redirect.type == SHELL_TOKEN_HEREDOC;
    /* Duplication classification below still uses the source span starting at
     * '&', but its identity comes from the header, not operand punctuation. */
    position =
        (uint32_t)(redirect.duplicate ? shell_source_logical_following(
                                            input, end, redirect.operator_start)
                                      : redirect.operator_end);
    position =
        (uint32_t)shell_source_skip_escaped_line_endings(input, end, position);
    if (heredoc && !herestring && position < end && input[position] == '-')
      position++;
    uint32_t operand_start =
        (uint32_t)shell_source_skip_inline_continuations(input, end, position);
    uint32_t operand_end = (uint32_t)redirect_end;
    if (operand_start >= operand_end || operand_end > end)
      return SHELL_PROCESS_EPARSE;
    bool duplication = redirect.duplicate;
    uint32_t word_start =
        duplication ? (uint32_t)shell_source_skip_inline_continuations(
                          input, operand_end, operand_start + 1)
                    : operand_start;
    size_t word_end = word_start;
    shell_redirect_word_t word = {
        .start = word_start,
        .end = operand_end,
        .complete = !lexical || (heredoc && !herestring)
                        ? true
                        : word_start < operand_end &&
                              shell_source_skip_shell_word(
                                  input, operand_end, word_start, &word_end)};
    uint32_t legacy_operand_start =
        (uint32_t)shell_source_skip_inline_continuations(input, end,
                                                         operand_start + 1);
    bool legacy_combined =
        duplication && direction == '>' &&
        (fd == SHELL_PROCESS_FD_NONE || fd == 1) &&
        operand_start < operand_end && input[operand_start] == '&' &&
        legacy_operand_start < operand_end && word.complete &&
        shell_process_classify_legacy_output_target(
            input + legacy_operand_start, operand_end - legacy_operand_start) ==
            SHELL_PROCESS_LEGACY_REDIRECT_PATH;
    if (legacy_combined) {
      operand_start = legacy_operand_start;
      combined = true;
    }
    if (!heredoc && (append || read_write) && input[operand_start] == '&')
      return SHELL_PROCESS_EPARSE;

    shell_group_io_op_t op = {
        .group_index = group_index,
        .source_start = source_start,
        .source_end = operand_end,
        .operand_start = operand_start,
        .operand_end = operand_end,
        .fd = fd == SHELL_PROCESS_FD_NONE ? (direction == '<' ? 0 : 1) : fd,
        .target_fd = SHELL_PROCESS_FD_NONE,
        .fd_name_start = fd_name_start,
        .fd_name_end = fd_name_end,
        .target_name_start = 0,
        .target_name_end = 0,
        .kind = read_write
                    ? SHELL_GROUP_IO_READ_WRITE_FILE
                    : (direction == '<' ? SHELL_GROUP_IO_READ_FILE
                                        : (append ? SHELL_GROUP_IO_APPEND_FILE
                                                  : SHELL_GROUP_IO_WRITE_FILE)),
    };
    if (heredoc)
      op.kind = herestring ? SHELL_GROUP_IO_HERESTRING : SHELL_GROUP_IO_HEREDOC;
    if (!heredoc && shell_source_word_is_process_substitution(
                        input + operand_start, operand_end - operand_start)) {
      bool operand_input = input[operand_start] == '<';
      if (read_write)
        op.kind = operand_input ? SHELL_GROUP_IO_PROCESS_SUB_RW_IN
                                : SHELL_GROUP_IO_PROCESS_SUB_RW_OUT;
      else if ((direction == '<') == operand_input)
        op.kind = operand_input ? SHELL_GROUP_IO_PROCESS_SUB_IN
                                : SHELL_GROUP_IO_PROCESS_SUB_OUT;
      else
        op.kind = SHELL_GROUP_IO_PROCESS_SUB_UNROUTED;
    }
    if (duplication && !word.complete) {
      op.operand_start = word_start;
      op.kind = SHELL_GROUP_IO_DUP_FD;
    } else if (duplication && !legacy_combined &&
               operand_end - operand_start >= 2) {
      /* The duplication operand is one shell word after `&`. Horizontal
       * whitespace and escaped physical line endings are lexical trivia here,
       * just as they are after every other redirect operator. The operand
       * span isolates that word; source_start..source_end keeps the whole
       * operation, the `&` included. */
      uint32_t target_start = (uint32_t)shell_source_skip_inline_continuations(
          input, operand_end, (size_t)operand_start + 1);
      if (target_start >= operand_end)
        return SHELL_PROCESS_EPARSE;
      op.operand_start = target_start;
      bool close_target =
          input[target_start] == '-' && target_start + 1 == operand_end;
      size_t move_prefix = 0;
      bool move_target = shell_source_fd_move_prefix(
          input + target_start, operand_end - target_start, &move_prefix);
      bool failed_target = false;
      if (!close_target) {
        uint32_t target_after = 0;
        uint32_t target_fd = SHELL_PROCESS_FD_NONE;
        if (!parse_group_fd(input, target_start, operand_end, &target_fd,
                            &target_after, NULL, NULL) ||
            target_fd == SHELL_PROCESS_FD_NAMED ||
            target_after != operand_end) {
          uint32_t target_name_start = 0;
          uint32_t target_name_end = 0;
          if (parse_group_fd_parameter(input, target_start,
                                       move_target ? target_start +
                                                         (uint32_t)move_prefix
                                                   : operand_end,
                                       &target_name_start, &target_name_end)) {
            op.target_name_start = target_name_start;
            op.target_name_end = target_name_end;
          } else {
            shell_process_fd_target_t target =
                shell_process_classify_static_fd_target(
                    input + target_start, operand_end - target_start,
                    &target_fd);
            if (target == SHELL_PROCESS_FD_TARGET_CLOSE)
              close_target = true;
            else if (target == SHELL_PROCESS_FD_TARGET_FD ||
                     target == SHELL_PROCESS_FD_TARGET_MOVE)
              op.target_fd = target_fd;
            else if ((target == SHELL_PROCESS_FD_TARGET_PATH ||
                      target == SHELL_PROCESS_FD_TARGET_MOVE_INVALID) &&
                     !shell_source_argument_has_dynamic_syntax(
                         input + target_start, operand_end - target_start))
              failed_target = true;
            else if (!lexical)
              return SHELL_PROCESS_EPARSE;
          }
        } else if (target_fd == SHELL_PROCESS_FD_NONE) {
          return SHELL_PROCESS_EPARSE;
        } else {
          op.target_fd = target_fd;
        }
      }
      op.kind = failed_target  ? SHELL_GROUP_IO_FAILED_REDIRECT
                : close_target ? SHELL_GROUP_IO_CLOSE_FD
                : move_target  ? SHELL_GROUP_IO_MOVE_FD
                               : SHELL_GROUP_IO_DUP_FD;
    }
    word.remaining_operations = combined ? 2 : 1;
    shell_process_status_t status = process_complete_status(SHELL_PROCESS_OK);
    if (status != SHELL_PROCESS_OK)
      return status;
    status = process_complete_status(visitor(context, &op, &word));
    if (status != SHELL_PROCESS_OK)
      return status;
    if (combined) {
      word.remaining_operations = 1;
      op.fd = 2;
      status = process_complete_status(visitor(context, &op, &word));
      if (status != SHELL_PROCESS_OK)
        return status;
    }
    position = (uint32_t)shell_source_skip_inline_continuations(input, end,
                                                                operand_end);
  }
  return SHELL_PROCESS_OK;
}

shell_process_status_t
shell_process_visit_redirects(const char *input, uint32_t start, uint32_t end,
                              uint16_t group_index, bool lexical,
                              shell_redirect_visitor_t visitor, void *context,
                              bool *found) {
  return process_complete_status(visit_redirects(
      input, start, end, group_index, lexical, visitor, context, found));
}

static SHELL_NONNULL(1, 2, 3) shell_process_status_t
    group_redirect_append(void *context, const shell_group_io_op_t *op,
                          const shell_redirect_word_t *word) {
  (void)word;
  return append_group_io_op(context, op);
}

static int compare_group_io_ops(const void *left, const void *right) {
  const shell_group_io_op_t *a = left;
  const shell_group_io_op_t *b = right;
  if (a->source_start != b->source_start)
    return a->source_start < b->source_start ? -1 : 1;
  if (a->source_end != b->source_end)
    return a->source_end < b->source_end ? -1 : 1;
  /* A shared pipeline spelling belongs to both neighbouring groups. Its
   * source has no byte-level ordering between the output and input records,
   * but consumers must be able to apply the relation deterministically. */
  unsigned a_relation_order = (a->kind == SHELL_GROUP_IO_PIPE_OUTPUT ||
                               a->kind == SHELL_GROUP_IO_PIPE_OUTPUT_STDERR)
                                  ? 0
                              : a->kind == SHELL_GROUP_IO_PIPE_INPUT ? 1
                                                                     : 2;
  unsigned b_relation_order = (b->kind == SHELL_GROUP_IO_PIPE_OUTPUT ||
                               b->kind == SHELL_GROUP_IO_PIPE_OUTPUT_STDERR)
                                  ? 0
                              : b->kind == SHELL_GROUP_IO_PIPE_INPUT ? 1
                                                                     : 2;
  if (a_relation_order != b_relation_order)
    return a_relation_order < b_relation_order ? -1 : 1;
  /* Combined redirects intentionally share one spelling. Preserve Bash's
   * stdout-then-stderr descriptor order rather than depending on qsort's
   * unspecified order for equal elements. Pipeline pairs differ in relation
   * order; combined redirects differ in fd. No parser-produced pair can still
   * differ in target, kind, or group after those keys compare equal. */
  if (a->fd != b->fd)
    return a->fd < b->fd ? -1 : 1;
  return 0;
}

static shell_process_status_t append_group_relation(group_redirect_sink_t *sink,
                                                    uint16_t group_index,
                                                    shell_group_io_kind_t kind,
                                                    uint32_t source_start,
                                                    uint32_t source_end) {
  const shell_group_io_op_t op = {
      .group_index = group_index,
      .source_start = source_start,
      .source_end = source_end,
      .operand_start = source_end,
      .operand_end = source_end,
      .fd = SHELL_PROCESS_FD_NONE,
      .target_fd = SHELL_PROCESS_FD_NONE,
      .kind = kind,
  };
  return append_group_io_op(sink, &op);
}

static shell_process_status_t
scan_group_io(const char *input, uint32_t length, const shell_group_t *group,
              const shell_pipeline_index_t *pipeline, uint16_t group_index,
              group_redirect_sink_t *sink) {
  if (pipeline->group_connector[group_index] == SHELL_TYPE_PIPELINE) {
    shell_process_status_t status =
        append_group_relation(sink, group_index, SHELL_GROUP_IO_PIPE_INPUT,
                              pipeline->group_connector_start[group_index],
                              pipeline->group_connector_end[group_index]);
    if (status != SHELL_PROCESS_OK)
      return status;
  }
  uint32_t after = (uint32_t)shell_source_skip_inline_continuations(
      input, length, group->end);
  bool found = false;
  shell_process_status_t status =
      shell_process_visit_redirects(input, after, length, group_index, false,
                                    group_redirect_append, sink, &found);
  if (status != SHELL_PROCESS_OK && (found || status != SHELL_PROCESS_EPARSE))
    return status;
  if (status == SHELL_PROCESS_OK && found) {
    after = sink->last_source_end;
    after =
        (uint32_t)shell_source_skip_inline_continuations(input, length, after);
  }
  if (after < length && input[after] == '|') {
    size_t next = shell_source_logical_following(input, length, after);
    status = process_complete_status(SHELL_PROCESS_OK);
    if (status != SHELL_PROCESS_OK)
      return status;
    if (next == length || input[next] != '|') {
      bool pipe_stderr = next < length && input[next] == '&';
      uint32_t pipe_after = pipe_stderr ? (uint32_t)(next + 1) : after + 1;
      status =
          append_group_relation(sink, group_index,
                                pipe_stderr ? SHELL_GROUP_IO_PIPE_OUTPUT_STDERR
                                            : SHELL_GROUP_IO_PIPE_OUTPUT,
                                after, pipe_after);
      if (status != SHELL_PROCESS_OK)
        return status;
      after = pipe_after;
    }
  }
  if (after < length && input[after] == '&' &&
      !shell_source_match_logical_punctuation(input, length, after, "&&", NULL))
    return append_group_relation(sink, group_index, SHELL_GROUP_IO_BACKGROUND,
                                 after, after + 1);
  return process_complete_status(SHELL_PROCESS_OK);
}

/* Charge only the immediate body's group metadata, never descendant
 * substitution bodies: the collector visits those separately. A non-NULL
 * budget may already be exhausted. The count-only sink honors zero directly. */
static SHELL_NONNULL(1, 3) shell_process_status_t
    consume_group_io_budget(const char *command_line, size_t command_length,
                            size_t *remaining, bool prevalidated) {
  if (command_length > UINT32_MAX)
    return SHELL_PROCESS_EINPUT;
  shell_parse_result_t parsed = {0};
  shell_error_t error =
      prevalidated
          ? shell_parse_prevalidated(command_line, command_length, NULL,
                                     &parsed)
          : shell_parse_fast(command_line, command_length, NULL, &parsed);
  if (error != SHELL_OK)
    return error == SHELL_ENOMEM   ? SHELL_PROCESS_ENOMEM
           : error == SHELL_ETRUNC ? SHELL_PROCESS_EOUTPUT_LIMIT
                                   : SHELL_PROCESS_EPARSE;
  return charge_group_io(command_line, (uint32_t)command_length, &parsed,
                         remaining);
}

static SHELL_NONNULL(1, 3, 4) shell_process_status_t
    charge_group_io(const char *command_line, uint32_t command_length,
                    const shell_parse_result_t *parsed, size_t *remaining) {
  if (!parsed->group_count)
    return process_complete_status(SHELL_PROCESS_OK);
  group_redirect_sink_t sink = {.limit = *remaining};
  shell_pipeline_index_t pipeline;
  shell_pipeline_index_build(command_line, command_length, parsed, &pipeline);
  shell_process_status_t resource = process_complete_status(SHELL_PROCESS_OK);
  if (resource != SHELL_PROCESS_OK)
    return resource;
  for (uint32_t i = 0; i < parsed->group_count; i++) {
    shell_process_status_t status =
        scan_group_io(command_line, command_length, &parsed->groups[i],
                      &pipeline, (uint16_t)i, &sink);
    if (status != SHELL_PROCESS_OK)
      return status;
  }
  *remaining -= sink.count;
  return SHELL_PROCESS_OK;
}

/* Complete lexical words retain their source, including wholly elided process
 * words. Determine canonical argument presence without rendering or evaluating
 * runtime expansions; quoted empty words still count as arguments. */
static SHELL_NONNULL(1) bool command_info_has_arguments(
    const shell_command_info_t *info) {
  for (size_t i = info->assignment_prefix_count; i < info->command_token_count;
       i++)
    if (!shell_source_word_is_elided(info->command_tokens[i].start,
                                     info->command_tokens[i].length))
      return true;
  return false;
}

/* The range names one indexed stage in the unchanged successful strict parse
 * of a supported root. info is an empty destination; produced is required
 * writable storage. Construct that stage without revalidating it as a root:
 * after a pipe, an executable `time` must not become a reserved modifier. */
static SHELL_NONNULL(1, 3, 5, 7, 8) shell_process_status_t
    process_fast_range(const char *command_line, size_t command_length,
                       const shell_parse_result_t *parsed, uint32_t range_index,
                       const shell_execution_map_t *execution,
                       bool retain_empty, shell_command_info_t *info,
                       bool *produced) {
  *produced = false;
  shell_range_t stage_range =
      shell_execution_range(parsed, execution, range_index);
  const shell_range_t *range = &stage_range;
  PROCESS_METADATA_WORK(SHELLSPLIT_TEST_WORK_PROCESS_GROUP_BOUNDARIES);
  /* A compound can have no flattened body ranges. Neither range index zero
   * nor opening_group establishes the local list position of this stage. */
  bool has_pipe_input =
      execution->pipeline.range_connector[range_index] == SHELL_TYPE_PIPELINE;
  bool allow_initial_time = !has_pipe_input;
  PROCESS_METADATA_WORK(SHELLSPLIT_TEST_WORK_PROCESS_RANGE_BUILDS);
  shell_command_t *basic_commands = NULL;
  size_t basic_count = 0;
  const char *stage_source = command_line + range->start;
  shell_process_status_t status = shell_processed_commands_parse_impl(
      stage_source, range->len, NULL, &basic_commands, &basic_count,
      allow_initial_time, true, NULL, NULL);
  if (status != SHELL_PROCESS_OK)
    return status;
  if (basic_count == 1) {
    status = process_complete_status(SHELL_PROCESS_OK);
    if (status == SHELL_PROCESS_OK)
      status = process_single_command(&basic_commands[0], stage_source, info);
    shell_commands_free(basic_commands, basic_count);
    if (status != SHELL_PROCESS_OK)
      return status;
  } else {
    shell_command_info_t *one = NULL;
    size_t count = 0;
    status = shell_process_command_lexical_from_tokens(
        stage_source, NULL, basic_commands, basic_count, &one, &count);
    if (status != SHELL_PROCESS_OK)
      return status;
    if (count != 1) {
      shell_command_infos_free(one, count);
      return SHELL_PROCESS_EPARSE;
    }
    *info = one[0];
    free(one);
  }
  bool omit = !retain_empty && info->kind == SHELL_COMMAND_SIMPLE &&
              !command_info_has_arguments(info);
  status = process_complete_status(SHELL_PROCESS_OK);
  if (omit || status != SHELL_PROCESS_OK) {
    clear_command_info(info);
    return status;
  }
  /* The local stage has no enclosing delimiters. Restore the root grammar
   * context on its owned tokens, including redirect operators and operands. */
  for (size_t i = 0; i < info->command_token_count; i++) {
    info->command_tokens[i].group_depth = range->group_depth;
    info->command_tokens[i].group_kinds = range->group_kinds;
  }
  for (size_t i = 0; i < info->shell_token_count; i++) {
    info->shell_tokens[i].group_depth = range->group_depth;
    info->shell_tokens[i].group_kinds = range->group_kinds;
  }
  /* The strict fast parser removes leading `!` modifiers from ordinary ranges
   * and carries their exact count in range metadata. Preserve compatibility
   * with old caller-supplied fast results that have only the modifier bit. */
  info->pipeline_negation_count = range->pipeline_negation_count;
  if (info->pipeline_negation_count == 0 &&
      (range->modifiers & SHELL_CMD_MOD_PIPE_NEGATED) != 0)
    info->pipeline_negation_count = 1;
  info->pipeline_negated = (info->pipeline_negation_count & UINT32_C(1)) != 0;
  info->pipeline_time_mode =
      (shell_pipeline_time_mode_t)range->pipeline_time_mode;
  info->has_pipe_input = has_pipe_input;
  /* SHELL_FEAT_PIPELINE identifies every member of a pipeline, including its
   * final stage. Output exists only when the following range is connected by
   * a pipeline operator; using the feature here falsely gave terminal stages
   * a stdout pipe output. */
  uint32_t cursor = range_index + 1, end = range->start + range->len;
  shell_pipeline_stage_t next;
  info->has_pipe_output = shell_pipeline_next(
      command_line, command_length, parsed, &execution->pipeline,
      shell_pipeline_range_limit(parsed, &execution->pipeline, range_index),
      &cursor, &end, &next);
  if (info->has_pipe_output) {
    info->pipe_output_mode = next.pipe_input_mode;
  }
  status = process_complete_status(SHELL_PROCESS_OK);
  if (status != SHELL_PROCESS_OK) {
    clear_command_info(info);
    return status;
  }
  *produced = true;
  return SHELL_PROCESS_OK;
}

/* Allocate only for retained records: the structured result omits argv-less
 * stages, while the legacy flat adapter retains them in this same pass. */
static SHELL_NONNULL(1, 2, 4) shell_process_status_t
    append_processed_command(shell_processed_commands_t *result,
                             size_t *capacity, size_t maximum,
                             const shell_command_info_t *info) {
  shell_process_status_t status = process_complete_status(SHELL_PROCESS_OK);
  if (status != SHELL_PROCESS_OK)
    return status;
  if (result->command_count == *capacity) {
    size_t next_capacity = *capacity == 0 ? 1 : *capacity;
    if (next_capacity < maximum)
      next_capacity = next_capacity > maximum / 2 ? maximum : next_capacity * 2;
    shell_command_info_t *commands =
        realloc(result->commands, next_capacity * sizeof(*result->commands));
    if (!commands)
      return SHELL_PROCESS_ENOMEM;
    result->commands = commands;
    *capacity = next_capacity;
  }
  /* The caller relinquishes the payload on successful append. */
  result->commands[result->command_count++] = *info;
  return SHELL_PROCESS_OK;
}

/* Consume an unchanged successful strict parse already accepted by the
 * supported-source boundary for these immutable bytes. The caller initializes
 * result; lexical construction supplies word tokens without revalidation.
 * retain_empty selects flat adapter records without rebuilding nonempty ones.
 * Group indexes and byte limits always refer to the selected retained array. */
static SHELL_NONNULL(1, 4, 6) shell_process_status_t
    shell_process_commands_from_parse(const char *command_line,
                                      size_t command_length,
                                      const shell_process_limits_t *limits,
                                      const shell_parse_result_t *parsed,
                                      bool retain_empty,
                                      shell_processed_commands_t *result) {
  /* Project every source-range boundary into the retained command array.
   * Prefix counts also preserve the insertion position of empty groups;
   * group remapping never rescans ranges or reconstructs source membership. */
  uint16_t retained_prefix[SHELL_MAX_SUBCOMMANDS + 1];
  shell_execution_map_t execution;
  shell_execution_map_build(command_line, command_length, parsed, &execution);
  shell_process_status_t resource = process_complete_status(SHELL_PROCESS_OK);
  if (resource != SHELL_PROCESS_OK)
    return resource;
  size_t command_capacity = 0;
  for (uint32_t i = 0; i < parsed->count; i++) {
    PROCESS_METADATA_WORK(SHELLSPLIT_TEST_WORK_PROCESS_GROUP_REMAP);
    retained_prefix[i] = (uint16_t)result->command_count;
    if (execution.owner[i] != i || !execution.stage[i] ||
        !range_is_executable(parsed, &execution, i))
      continue;
    bool produced = false;
    shell_command_info_t info = {0};
    shell_process_status_t status =
        process_fast_range(command_line, command_length, parsed, i, &execution,
                           retain_empty, &info, &produced);
    if (status != SHELL_PROCESS_OK) {
      clear_command_info(&info);
      shell_processed_commands_free(result);
      return status;
    }
    if (produced) {
      status = append_processed_command(result, &command_capacity,
                                        parsed->count, &info);
      if (status != SHELL_PROCESS_OK) {
        clear_command_info(&info);
        shell_processed_commands_free(result);
        return status;
      }
    }
  }
  retained_prefix[parsed->count] = (uint16_t)result->command_count;
  resource = process_complete_status(SHELL_PROCESS_OK);
  if (resource != SHELL_PROCESS_OK) {
    shell_processed_commands_free(result);
    return resource;
  }
  if (parsed->case_clause_count) {
    result->case_clauses =
        malloc(parsed->case_clause_count * sizeof(*result->case_clauses));
    if (!result->case_clauses) {
      shell_processed_commands_free(result);
      return SHELL_PROCESS_ENOMEM;
    }
    result->case_clause_count = parsed->case_clause_count;
    for (uint16_t i = 0; i < parsed->case_clause_count; i++) {
      PROCESS_METADATA_WORK(SHELLSPLIT_TEST_WORK_PROCESS_GROUP_REMAP);
      shell_case_clause_t clause = parsed->case_clauses[i];
      uint32_t first = clause.first_command;
      uint32_t end = first + clause.command_count;
      clause.first_command = retained_prefix[first];
      clause.command_count = retained_prefix[end] - retained_prefix[first];
      result->case_clauses[i] = clause;
    }
  }
  resource = process_complete_status(SHELL_PROCESS_OK);
  if (resource != SHELL_PROCESS_OK) {
    shell_processed_commands_free(result);
    return resource;
  }
  if (parsed->group_count > 0) {
    result->groups = malloc(parsed->group_count * sizeof(*result->groups));
    if (!result->groups) {
      shell_processed_commands_free(result);
      return SHELL_PROCESS_ENOMEM;
    }
    result->group_count = parsed->group_count;
    group_redirect_sink_t sink = {
        .result = result,
        .limit = limits && limits->max_group_io_ops ? limits->max_group_io_ops
                                                    : SIZE_MAX,
    };
    for (uint32_t i = 0; i < parsed->group_count; i++) {
      PROCESS_METADATA_WORK(SHELLSPLIT_TEST_WORK_PROCESS_GROUP_REMAP);
      const shell_group_t *source = &parsed->groups[i];
      shell_group_t *group = &result->groups[i];
      *group = *source;
      uint32_t first = source->first_command;
      uint32_t last = first + source->command_count;
      group->first_command = retained_prefix[first];
      group->command_count = retained_prefix[last] - retained_prefix[first];
      shell_process_status_t status =
          scan_group_io(command_line, (uint32_t)command_length, source,
                        &execution.pipeline, (uint16_t)i, &sink);
      if (status != SHELL_PROCESS_OK) {
        shell_processed_commands_free(result);
        return status;
      }
    }
    if (result->group_io_op_count > 1)
      shell_sort_inplace(result->group_io_ops, result->group_io_op_count,
                         sizeof(*result->group_io_ops), compare_group_io_ops);
  }

  size_t total_output = 0;
  for (size_t i = 0; i < result->command_count; i++) {
    size_t length = strlen(result->commands[i].original_command);
    if (limits && length > limits->max_string_bytes) {
      shell_processed_commands_free(result);
      return SHELL_PROCESS_EOUTPUT_LIMIT;
    }
    if (length > SIZE_MAX - total_output) {
      shell_processed_commands_free(result);
      return SHELL_PROCESS_EOVERFLOW;
    }
    total_output += length;
  }
  if (limits && total_output > limits->max_total_bytes) {
    shell_processed_commands_free(result);
    return SHELL_PROCESS_EOUTPUT_LIMIT;
  }
  return SHELL_PROCESS_OK;
}

static SHELL_NONNULL(1, 4) shell_process_status_t
    process_commands(const char *command_line, size_t command_length,
                     const shell_process_limits_t *limits,
                     shell_processed_commands_t *result) {
  memset(result, 0, sizeof(*result));
  shell_parse_result_t parsed = {0};
  shell_process_status_t status = shell_process_validate_supported_source(
      command_line, command_length, &parsed);
  if (status != SHELL_PROCESS_OK)
    return status;
  return shell_process_commands_from_parse(command_line, command_length, limits,
                                           &parsed, false, result);
}

shell_process_status_t
shell_process_commands(const char *command_line, size_t command_length,
                       const shell_process_limits_t *limits,
                       shell_processed_commands_t *result) {
  SHELL_SOURCE_INLINE_STORAGE(inline_storage);

  memset(result, 0, sizeof(*result));
  if (!command_length || command_length > UINT32_MAX)
    return SHELL_PROCESS_EINPUT;
  shell_error_t begin = SHELL_SOURCE_OPERATION_BEGIN_OWNED(
      inline_storage, command_line, command_length);
  if (begin != SHELL_OK)
    return shell_process_resource_status(begin);
  shell_process_status_t status =
      process_commands(command_line, command_length, limits, result);
  if (shell_source_allocation_failed()) {
    shell_processed_commands_free(result);
    status = SHELL_PROCESS_ENOMEM;
  } else if (shell_source_work_exhausted() ||
             (status == SHELL_PROCESS_OK &&
              (shell_source_scratch_exhausted() ||
               shell_source_structural_exhausted()))) {
    shell_processed_commands_free(result);
    status = SHELL_PROCESS_EOUTPUT_LIMIT;
  }
  shell_source_operation_end();
  return status;
}

/* The flat result has no group-I/O side channel. Preserve its long-standing
 * redirection feature flags on the final enclosed command without putting a
 * group-owned redirect operand back into that command's source or argv. */
static SHELL_NONNULL(1) void flat_apply_group_redirect_flags(
    shell_processed_commands_t *processed) {
  /* Preserve the final argv-bearing member's legacy flags even when the flat
   * array also contains independent argv-less stages. Index that member in a
   * single prefix pass. Lexical empty process words do not supply argv even
   * though their source remains in the flat record. */
  uint16_t last_argv[SHELL_MAX_SUBCOMMANDS + 1];
  last_argv[0] = UINT16_MAX;
  for (size_t i = 0; i < processed->command_count; i++)
    last_argv[i + 1] = command_info_has_arguments(&processed->commands[i])
                           ? (uint16_t)i
                           : last_argv[i];
  for (size_t i = 0; i < processed->group_io_op_count; i++) {
    const shell_group_io_op_t *op = &processed->group_io_ops[i];
    if (op->kind == SHELL_GROUP_IO_PIPE_INPUT ||
        op->kind == SHELL_GROUP_IO_PIPE_OUTPUT ||
        op->kind == SHELL_GROUP_IO_PIPE_OUTPUT_STDERR ||
        op->kind == SHELL_GROUP_IO_BACKGROUND)
      continue;
    const shell_group_t *group = &processed->groups[op->group_index];
    uint16_t last = last_argv[group->first_command + group->command_count];
    if (last == UINT16_MAX || last < group->first_command)
      continue;
    shell_command_info_t *info = &processed->commands[last];
    info->has_redirections = true;
    info->has_error_redirection = info->has_error_redirection || op->fd == 2;
  }
}

static SHELL_NONNULL(1, 4, 5) shell_process_status_t
    process_command(const char *command_line, size_t command_length,
                    const shell_process_limits_t *limits,
                    shell_command_info_t **command_infos,
                    size_t *command_count) {
  *command_infos = NULL;
  *command_count = 0;

  /* Tokenize once before choosing the processing path. A complete group is a
   * single shell execution endpoint, while the old lexical result retains its
   * trailing redirect words in the final body record. Only that shape needs a
   * strict parse; ordinary and deliberately incomplete diagnostic input finish
   * directly from the lexical array. */
  shell_command_t *basic_commands = NULL;
  size_t basic_count = 0;
  bool closed_group = false;
  shell_process_status_t lexical = shell_process_command_tokenize(
      command_line, command_length, &basic_commands, &basic_count, true,
      &closed_group);
  if (lexical != SHELL_PROCESS_OK)
    return lexical;
  if (!closed_group &&
      (basic_count == 0 ||
       !tokenized_commands_have_complete_group(basic_commands, basic_count)))
    return shell_process_command_lexical_from_tokens(
        command_line, limits, basic_commands, basic_count, command_infos,
        command_count);

  shell_parse_result_t parsed = {0};
  PROCESS_METADATA_WORK(SHELLSPLIT_TEST_WORK_PROCESS_STRICT_PARSE);
  shell_process_status_t strict = shell_process_validate_supported_source(
      command_line, command_length, &parsed);
  shell_process_status_t resource = process_complete_status(SHELL_PROCESS_OK);
  if (resource != SHELL_PROCESS_OK || strict == SHELL_PROCESS_ENOMEM ||
      (closed_group && strict == SHELL_PROCESS_EOUTPUT_LIMIT)) {
    shell_commands_free(basic_commands, basic_count);
    return strict == SHELL_PROCESS_ENOMEM ? strict
           : resource != SHELL_PROCESS_OK ? resource
                                          : strict;
  }
  if (strict == SHELL_PROCESS_OK && parsed.group_count != 0) {
    shell_commands_free(basic_commands, basic_count);
    shell_processed_commands_t processed = {0};
    shell_process_status_t status = shell_process_commands_from_parse(
        command_line, command_length, limits, &parsed, true, &processed);
    if (status != SHELL_PROCESS_OK)
      return status;
    flat_apply_group_redirect_flags(&processed);
    *command_infos = processed.commands;
    *command_count = processed.command_count;
    processed.commands = NULL;
    processed.command_count = 0;
    shell_processed_commands_free(&processed);
    return SHELL_PROCESS_OK;
  }

  return shell_process_command_lexical_from_tokens(
      command_line, limits, basic_commands, basic_count, command_infos,
      command_count);
}

shell_process_status_t
shell_process_command(const char *command_line, size_t command_length,
                      const shell_process_limits_t *limits,
                      shell_command_info_t **command_infos,
                      size_t *command_count) {
  SHELL_SOURCE_INLINE_STORAGE(inline_storage);

  *command_infos = NULL;
  *command_count = 0;
  shell_error_t begin = SHELL_SOURCE_OPERATION_BEGIN_OWNED(
      inline_storage, command_line, command_length);
  if (begin != SHELL_OK)
    return shell_process_resource_status(begin);
  shell_process_status_t status = process_command(
      command_line, command_length, limits, command_infos, command_count);
  if (shell_source_allocation_failed()) {
    shell_command_infos_free(*command_infos, *command_count);
    *command_infos = NULL;
    *command_count = 0;
    status = SHELL_PROCESS_ENOMEM;
  } else if (shell_source_work_exhausted() ||
             (status == SHELL_PROCESS_OK &&
              (shell_source_scratch_exhausted() ||
               shell_source_structural_exhausted()))) {
    shell_command_infos_free(*command_infos, *command_count);
    *command_infos = NULL;
    *command_count = 0;
    status = SHELL_PROCESS_EOUTPUT_LIMIT;
  }
  shell_source_operation_end();
  return status;
}

void shell_command_infos_free(shell_command_info_t *infos, size_t count) {
  if (!infos)
    return;

  for (size_t i = 0; i < count; i++) {
    clear_command_info(&infos[i]);
  }
  free(infos);
}

/* The command info owns a copy of the lexical words, independent of the
 * original parse operation. A word can contain a nested document requiring
 * source-sized scratch. Measure and emit under that same backing, and never
 * turn a failed second pass into a shorter successful netstring. */
static shell_process_status_t netargv_word(const shell_token_t *token,
                                           char *destination, size_t capacity,
                                           size_t *written) {
  SHELL_SOURCE_INLINE_STORAGE(inline_storage);
  *written = 0;
  shell_error_t begin = SHELL_SOURCE_OPERATION_BEGIN_OWNED(
      inline_storage, token->start, token->length);
  if (begin != SHELL_OK)
    return shell_process_resource_status(begin);
  shell_process_status_t status = SHELL_PROCESS_OK;
  size_t length = 0, record = 0;
  if (shell_source_word_is_elided(token->start, token->length))
    goto done;
  status =
      shell_process_measure_word_value(token->start, token->length, &length);
  if (status != SHELL_PROCESS_OK)
    goto done;
  if (shell_netstring_encoded_length(length, &record) != SHELL_NETSTRING_OK) {
    status = SHELL_PROCESS_EOVERFLOW;
    goto done;
  }
  if (destination) {
    if (capacity < record) {
      status = SHELL_PROCESS_EOUTPUT_LIMIT;
      goto done;
    }
    size_t prefix = 0, payload = 0;
    if (shell_netstring_write_prefix(destination, capacity, length, &prefix) !=
        SHELL_NETSTRING_OK) {
      status = SHELL_PROCESS_EOUTPUT_LIMIT;
      goto done;
    }
    status = shell_process_write_word_value(
        token->start, token->length, destination + prefix, length, &payload);
    if (status != SHELL_PROCESS_OK)
      goto done;
    if (payload != length) {
      status = SHELL_PROCESS_EPARSE;
      goto done;
    }
    destination[record - 1] = ',';
  }
done:
  status = process_complete_status(status);
  shell_source_operation_end();
  if (status == SHELL_PROCESS_OK)
    *written = record;
  return status;
}

shell_process_status_t shell_measure_netargv(const shell_command_info_t *info,
                                             size_t *total) {
  *total = 0;
  size_t sum = 0;
  for (size_t i = info->assignment_prefix_count; i < info->command_token_count;
       i++) {
    size_t record = 0;
    shell_process_status_t status =
        netargv_word(&info->command_tokens[i], NULL, 0, &record);
    if (status != SHELL_PROCESS_OK)
      return status;
    if (sum > SIZE_MAX - record)
      return SHELL_PROCESS_EOVERFLOW;
    sum += record;
  }
  *total = sum;
  return SHELL_PROCESS_OK;
}

static shell_process_status_t
write_netargv_records(const shell_command_info_t *info, char *destination,
                      size_t total) {
  size_t offset = 0;
  for (size_t i = info->assignment_prefix_count; i < info->command_token_count;
       i++) {
    size_t record = 0;
    shell_process_status_t status =
        netargv_word(&info->command_tokens[i], destination + offset,
                     total - offset, &record);
    if (status != SHELL_PROCESS_OK)
      return status;
    offset += record;
  }
  return offset == total ? SHELL_PROCESS_OK : SHELL_PROCESS_EPARSE;
}

shell_process_status_t shell_write_netargv(const shell_command_info_t *info,
                                           char *destination,
                                           size_t destination_size,
                                           size_t *written) {
  *written = 0;

  size_t total = 0;
  shell_process_status_t status = shell_measure_netargv(info, &total);
  if (status != SHELL_PROCESS_OK)
    return status;
  if (total == SIZE_MAX || destination_size <= total)
    return SHELL_PROCESS_EOUTPUT_LIMIT;
  status = write_netargv_records(info, destination, total);
  if (status != SHELL_PROCESS_OK) {
    destination[0] = '\0';
    return status;
  }
  destination[total] = '\0';
  *written = total;
  return SHELL_PROCESS_OK;
}

static shell_process_status_t
measure_basic_netargv(const shell_command_t *command, size_t *total) {
  *total = 0;
  size_t sum = 0;
  shell_processed_word_iterator_t iterator;
  shell_processed_argv_iterator_init(&iterator, command);
  shell_token_t word;
  while (shell_processed_word_iterator_next(&iterator, &word)) {
    size_t length = 0;
    shell_process_status_t status =
        shell_measure_processed_word(word.start, word.length, &length);
    if (status != SHELL_PROCESS_OK)
      return status;
    size_t record_length = 0;
    if (shell_netstring_encoded_length(length, &record_length) !=
            SHELL_NETSTRING_OK ||
        sum > SIZE_MAX - record_length)
      return SHELL_PROCESS_EOVERFLOW;
    sum += record_length;
  }
  shell_process_status_t status = process_complete_status(SHELL_PROCESS_OK);
  if (status == SHELL_PROCESS_OK)
    *total = sum;
  return status;
}

static SHELL_NONNULL(1, 2) shell_process_status_t
    write_basic_netargv(const shell_command_t *command, char *position,
                        size_t remaining) {
  shell_processed_word_iterator_t iterator;
  shell_processed_argv_iterator_init(&iterator, command);
  shell_token_t word;
  while (shell_processed_word_iterator_next(&iterator, &word)) {
    size_t length = 0, record = 0, prefix = 0, written = 0;
    shell_process_status_t status =
        shell_measure_processed_word(word.start, word.length, &length);
    if (status != SHELL_PROCESS_OK)
      return status;
    if (shell_netstring_encoded_length(length, &record) != SHELL_NETSTRING_OK ||
        record > remaining ||
        shell_netstring_write_prefix(position, record, length, &prefix) !=
            SHELL_NETSTRING_OK)
      return SHELL_PROCESS_EOUTPUT_LIMIT;
    status = shell_write_processed_word(word.start, word.length,
                                        position + prefix, length, &written);
    if (status != SHELL_PROCESS_OK)
      return status;
    if (written != length)
      return SHELL_PROCESS_EPARSE;
    position[record - 1] = ',';
    position += record;
    remaining -= record;
  }
  return remaining || shell_source_work_exhausted() ||
                 shell_source_scratch_exhausted() ||
                 shell_source_structural_exhausted()
             ? SHELL_PROCESS_EOUTPUT_LIMIT
             : SHELL_PROCESS_OK;
}

shell_process_status_t
shell_render_netargv_buffer(const shell_command_info_t *info,
                            const shell_process_limits_t *limits,
                            shell_netstring_buffer_t *buffer) {
  size_t total = 0;
  shell_process_status_t status = shell_measure_netargv(info, &total);
  if (status != SHELL_PROCESS_OK)
    return status;
  if (limits &&
      (total > limits->max_string_bytes || total > limits->max_total_bytes))
    return SHELL_PROCESS_EOUTPUT_LIMIT;
  if (total == SIZE_MAX)
    return SHELL_PROCESS_EOVERFLOW;
  if (!shell_source_work_charge(total))
    return SHELL_PROCESS_EOUTPUT_LIMIT;

  /* Keep a valid base pointer even for an argv with no records. */
  unsigned char *data = malloc(total == 0 ? 1 : total);
  if (!data)
    return SHELL_PROCESS_ENOMEM;
  status = write_netargv_records(info, (char *)data, total);
  if (status != SHELL_PROCESS_OK) {
    free(data);
    return status;
  }
  buffer->data = data;
  buffer->length = total;
  return SHELL_PROCESS_OK;
}

// Check for shell features that require explicit downstream handling.
bool shell_command_info_has_dangerous_features(
    const shell_command_info_t *info) {
  SHELL_SOURCE_INLINE_STORAGE(inline_storage);

  if (info->pipeline_time_mode != SHELL_PIPE_TIME_NONE ||
      info->pipeline_negation_count != 0 || info->shell_token_count != 0 ||
      info->has_pipe_input || info->has_pipe_output || info->has_redirections ||
      info->has_error_redirection || info->assignment_prefix_count != 0)
    return true;

  /* Enclosing groups require shell-aware handling even when their delimiters
   * are not part of this stage. Substitutions remain explicit netargv values.
   * They can execute shell code, so callers must handle them explicitly. */
  for (size_t i = 0; i < info->command_token_count; i++) {
    const shell_token_t *word = &info->command_tokens[i];
    if (word->group_depth != 0)
      return true;
    if (SHELL_SOURCE_OPERATION_BEGIN_OWNED(inline_storage, word->start,
                                           word->length) != SHELL_OK)
      return true; /* Cannot establish the absence of shell constructs. */
    bool requires_shell = shell_source_word_has_executable_substitution(
        word->start, word->length);
    requires_shell |= shell_source_resource_error() != SHELL_OK;
    shell_source_operation_end();
    if (requires_shell)
      return true;
  }
  return false;
}

static SHELL_NONNULL(1, 4, 6, 7) shell_process_status_t
    shell_build_netargv_sequence_body(const char *command_line,
                                      size_t command_length,
                                      const shell_process_limits_t *limits,
                                      char **netargv_sequence,
                                      size_t *netargv_length,
                                      size_t *subcommand_count,
                                      bool *has_shell_features) {
  *netargv_sequence = NULL;
  if (netargv_length)
    *netargv_length = 0;
  *subcommand_count = 0;
  *has_shell_features = false;

  shell_parse_result_t parsed;
  shell_process_status_t status = shell_process_validate_supported_source(
      command_line, command_length, &parsed);
  if (status != SHELL_PROCESS_OK)
    return status;

  shell_command_t *commands = NULL;
  size_t count = 0;
  size_t remaining = limits ? limits->max_group_io_ops : 0;
  if (remaining && parsed.group_count) {
    status = charge_group_io(command_line, (uint32_t)command_length, &parsed,
                             &remaining);
    if (status != SHELL_PROCESS_OK)
      return status;
  }
  status = shell_processed_commands_parse_impl(command_line, command_length,
                                               NULL, &commands, &count, true,
                                               true, NULL, NULL);
  if (status != SHELL_PROCESS_OK)
    return status;

  *has_shell_features = parsed.group_count != 0;
  size_t total = 0;
  size_t rendered_count = 0;
  shell_pipeline_index_t connectors;
  bool indexed = false;
  uint32_t range = 0;
  for (size_t i = 0; i < count; i++) {
    /* Sizing and emission must select the same records, independent of
     * any diagnostic word fragments carried by non-simple commands. */
    if (commands[i].kind != SHELL_COMMAND_SIMPLE ||
        shell_processed_command_is_omitted(&commands[i])) {
      /* The outgoing pipe token prevents assignment-only omission, but an
       * incoming pipe belongs to the preceding stage (which might be an
       * empty compound with no flattened record). Recover the local list
       * connector from the same supported parse, not flattened adjacency. */
      if (commands[i].kind == SHELL_COMMAND_SIMPLE &&
          shell_processed_command_is_assignment_only(&commands[i])) {
        if (!indexed) {
          shell_pipeline_index_connectors(command_line, command_length, &parsed,
                                          &connectors);
          indexed = true;
        }
        shell_processed_word_iterator_t words;
        shell_processed_word_iterator_init(&words, &commands[i]);
        shell_token_t word;
        if (!shell_processed_word_iterator_next(&words, &word)) {
          status = SHELL_PROCESS_EPARSE;
          goto fail_sequence;
        }
        while (range < parsed.count &&
               parsed.cmds[range].start + parsed.cmds[range].len <=
                   word.position)
          range++;
        if (range == parsed.count || parsed.cmds[range].start > word.position ||
            connectors.range_connector[range] == SHELL_TYPE_PIPELINE) {
          status = SHELL_PROCESS_EPARSE;
          goto fail_sequence;
        }
      }
      *has_shell_features = true;
      continue;
    }
    if (shell_processed_command_word_count(&commands[i]) == 0) {
      status = SHELL_PROCESS_EPARSE;
      goto fail_sequence;
    }
    /* Flattened records omit group delimiters, which stay shell syntax of
     * the call: `(a)` has features though its record has no syntax token. */
    if (commands[i].group_depth != 0 ||
        shell_processed_command_has_dangerous_features(
            &commands[i],
            i > 0 && shell_processed_command_has_pipe_output(&commands[i - 1])))
      *has_shell_features = true;
    size_t length = 0;
    status = measure_basic_netargv(&commands[i], &length);
    if (status != SHELL_PROCESS_OK)
      goto fail_sequence;
    size_t record_length = 0;
    if (shell_netstring_encoded_length(length, &record_length) !=
            SHELL_NETSTRING_OK ||
        total > SIZE_MAX - record_length) {
      status = SHELL_PROCESS_EOVERFLOW;
      goto fail_sequence;
    }
    total += record_length;
    rendered_count++;
  }
  if (limits &&
      (total > limits->max_string_bytes || total > limits->max_total_bytes)) {
    status = SHELL_PROCESS_EOUTPUT_LIMIT;
    goto fail_sequence;
  }
  status = process_complete_status(SHELL_PROCESS_OK);
  if (status != SHELL_PROCESS_OK)
    goto fail_sequence;
  size_t allocation_size = 0;
  status = shell_process_cstring_allocation_size(total, &allocation_size);
  if (status != SHELL_PROCESS_OK)
    goto fail_sequence;
  char *encoded = malloc(allocation_size);
  if (!encoded) {
    status = SHELL_PROCESS_ENOMEM;
    goto fail_sequence;
  }
  char *position = encoded;
  size_t remaining_bytes = total;
  for (size_t i = 0; i < count; i++) {
    if (commands[i].kind != SHELL_COMMAND_SIMPLE ||
        shell_processed_command_is_omitted(&commands[i]))
      continue;
    size_t length = 0, record = 0, prefix = 0;
    status = measure_basic_netargv(&commands[i], &length);
    if (status != SHELL_PROCESS_OK)
      goto fail_emission;
    if (shell_netstring_encoded_length(length, &record) != SHELL_NETSTRING_OK ||
        record > remaining_bytes ||
        shell_netstring_write_prefix(position, record, length, &prefix) !=
            SHELL_NETSTRING_OK) {
      status = SHELL_PROCESS_EOUTPUT_LIMIT;
      goto fail_emission;
    }
    status = write_basic_netargv(&commands[i], position + prefix, length);
    if (status != SHELL_PROCESS_OK)
      goto fail_emission;
    position[record - 1] = ',';
    position += record;
    remaining_bytes -= record;
  }
  if (remaining_bytes || shell_source_work_exhausted() ||
      shell_source_scratch_exhausted() || shell_source_structural_exhausted()) {
    status = SHELL_PROCESS_EOUTPUT_LIMIT;
    goto fail_emission;
  }
  *position = '\0';
  shell_commands_free(commands, count);
  *netargv_sequence = encoded;
  if (netargv_length)
    *netargv_length = total;
  *subcommand_count = rendered_count;
  return SHELL_PROCESS_OK;

fail_emission:
  free(encoded);
fail_sequence:
  shell_commands_free(commands, count);
  *has_shell_features = false;
  return status;
}

static SHELL_NONNULL(1, 4, 6, 7) shell_process_status_t
    shell_build_netargv_sequence_impl(const char *command_line,
                                      size_t command_length,
                                      const shell_process_limits_t *limits,
                                      char **netargv_sequence,
                                      size_t *netargv_length,
                                      size_t *subcommand_count,
                                      bool *has_shell_features) {
  SHELL_SOURCE_INLINE_STORAGE(inline_storage);

  *netargv_sequence = NULL;
  if (netargv_length)
    *netargv_length = 0;
  *subcommand_count = 0;
  *has_shell_features = false;
  if (!command_length || command_length > UINT32_MAX)
    return SHELL_PROCESS_EINPUT;
  shell_error_t begin = SHELL_SOURCE_OPERATION_BEGIN_OWNED(
      inline_storage, command_line, command_length);
  if (begin != SHELL_OK)
    return shell_process_resource_status(begin);
  shell_process_status_t status = shell_build_netargv_sequence_body(
      command_line, command_length, limits, netargv_sequence, netargv_length,
      subcommand_count, has_shell_features);
  if (shell_source_allocation_failed()) {
    free(*netargv_sequence);
    *netargv_sequence = NULL;
    if (netargv_length)
      *netargv_length = 0;
    *subcommand_count = 0;
    *has_shell_features = false;
    status = SHELL_PROCESS_ENOMEM;
  } else if (shell_source_work_exhausted() ||
             (status == SHELL_PROCESS_OK &&
              (shell_source_scratch_exhausted() ||
               shell_source_structural_exhausted()))) {
    free(*netargv_sequence);
    *netargv_sequence = NULL;
    if (netargv_length)
      *netargv_length = 0;
    *subcommand_count = 0;
    *has_shell_features = false;
    status = SHELL_PROCESS_EOUTPUT_LIMIT;
  }
  shell_source_operation_end();
  return status;
}

shell_process_status_t shell_build_netargv_sequence_buffer(
    const char *command_line, size_t command_length,
    const shell_process_limits_t *limits, shell_netstring_buffer_t *sequence,
    size_t *subcommand_count, bool *has_shell_features) {
  char *encoded = NULL;
  size_t length = 0;
  shell_process_status_t status = shell_build_netargv_sequence_impl(
      command_line, command_length, limits, &encoded, &length, subcommand_count,
      has_shell_features);
  if (status != SHELL_PROCESS_OK)
    return status;
  sequence->data = (unsigned char *)encoded;
  sequence->length = length;
  return SHELL_PROCESS_OK;
}

/* A retained stage may outlive its collecting source operation. Both
 * renderers establish the same scope before traversing a nonempty stage. */
bool shell_stage_source_operation_begin(const shell_command_t *stage) {
  if (!stage->token_count)
    return false;
  const shell_token_t *first = &stage->tokens[0];
  const char *source = first->start - (first->position - stage->start_pos);
  shell_source_operation_begin(source, stage->end_pos - stage->start_pos);
  return true;
}

shell_process_status_t
shell_stage_source_operation_end(bool active, shell_process_status_t status) {
  status = process_complete_status(status);
  if (active)
    shell_source_operation_end();
  return status;
}

/* The missing argv[0] of a structural stage is an anomaly-only empty record.
 * An actual executable must decode to a nonempty value. Both passes use the
 * same measurement and framing contract, within their stage source scope. */
static SHELL_NONNULL(1, 2, 3, 4, 5) shell_process_status_t
    measure_raw_stage(const shell_command_t *stage, shell_token_t *token,
                      bool *present, size_t *length, size_t *record) {
  shell_processed_word_iterator_t iterator;
  shell_processed_argv_iterator_init(&iterator, stage);
  *present = shell_processed_word_iterator_next(&iterator, token);
  *length = 0;
  shell_process_status_t status = process_complete_status(SHELL_PROCESS_OK);
  if (status != SHELL_PROCESS_OK)
    return status;
  if (*present) {
    status =
        shell_process_measure_word_value(token->start, token->length, length);
    if (status != SHELL_PROCESS_OK)
      return status;
    if (!*length)
      return SHELL_PROCESS_EPARSE;
  }
  return shell_netstring_encoded_length(*length, record) == SHELL_NETSTRING_OK
             ? SHELL_PROCESS_OK
             : SHELL_PROCESS_EOVERFLOW;
}

static SHELL_NONNULL(1, 2, 4) shell_process_status_t
    write_raw_stage(const shell_command_t *stage, char *position,
                    size_t remaining, size_t *record) {
  shell_token_t token;
  bool present;
  size_t length;
  shell_process_status_t status =
      measure_raw_stage(stage, &token, &present, &length, record);
  if (status != SHELL_PROCESS_OK)
    return status;
  if (*record > remaining)
    return SHELL_PROCESS_EOUTPUT_LIMIT;
  size_t prefix = 0;
  (void)shell_netstring_write_prefix(position, *record, length, &prefix);
  if (present) {
    size_t written = 0;
    status = shell_process_write_word_value(
        token.start, token.length, position + prefix, length, &written);
    if (status != SHELL_PROCESS_OK)
      return status;
    if (written != length)
      return SHELL_PROCESS_EPARSE;
  }
  position[*record - 1] = ',';
  return SHELL_PROCESS_OK;
}

shell_process_status_t shell_build_command_netseq_from_stages(
    const shell_anomaly_stages_t *stages, const shell_process_limits_t *limits,
    shell_netstring_buffer_t *sequence, size_t *subcommand_count) {
  *subcommand_count = 0;
  size_t total = 0;
  for (size_t i = 0; i < stages->count; i++) {
    const shell_command_t *stage = &stages->commands[i];
    bool active = shell_stage_source_operation_begin(stage);
    shell_token_t token;
    bool present;
    size_t length, record;
    shell_process_status_t status =
        measure_raw_stage(stage, &token, &present, &length, &record);
    status = shell_stage_source_operation_end(active, status);
    if (status != SHELL_PROCESS_OK)
      return status;
    if (total > SIZE_MAX - record)
      return SHELL_PROCESS_EOVERFLOW;
    total += record;
  }
  if (limits &&
      (total > limits->max_string_bytes || total > limits->max_total_bytes))
    return SHELL_PROCESS_EOUTPUT_LIMIT;
  if (!shell_source_work_charge(total))
    return SHELL_PROCESS_EOUTPUT_LIMIT;
  shell_process_status_t status = process_complete_status(SHELL_PROCESS_OK);
  if (status != SHELL_PROCESS_OK)
    return status;
  size_t allocation_size = 0;
  status = shell_process_cstring_allocation_size(total, &allocation_size);
  if (status != SHELL_PROCESS_OK)
    return status;
  char *encoded = malloc(allocation_size);
  if (!encoded)
    return SHELL_PROCESS_ENOMEM;
  char *position = encoded;
  size_t remaining = total;
  for (size_t i = 0; i < stages->count; i++) {
    const shell_command_t *stage = &stages->commands[i];
    bool active = shell_stage_source_operation_begin(stage);
    size_t record;
    status = write_raw_stage(stage, position, remaining, &record);
    status = shell_stage_source_operation_end(active, status);
    if (status != SHELL_PROCESS_OK)
      goto fail;
    position += record;
    remaining -= record;
  }
  status = process_complete_status(remaining ? SHELL_PROCESS_EOUTPUT_LIMIT
                                             : SHELL_PROCESS_OK);
  if (status != SHELL_PROCESS_OK)
    goto fail;
  *position = '\0';
  sequence->data = (unsigned char *)encoded;
  sequence->length = total;
  *subcommand_count = stages->count;
  return SHELL_PROCESS_OK;

fail:
  free(encoded);
  return status;
}
