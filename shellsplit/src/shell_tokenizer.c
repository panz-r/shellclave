#include "shell_tokenizer.h"
#include "shell_ascii.h"
#include "shell_conditional_internal.h"
#include "shell_keywords_internal.h"
#include "shell_pipeline_internal.h"
#include "shell_semantics_internal.h"
#include "shell_source_internal.h"
#include "shell_token_regions_internal.h"
#include "shell_token_traits_internal.h"
#include "shell_tokenizer_full.h"
#include "shell_tokenizer_full_internal.h"
#include <string.h>

/* --- FAST PARSER IMPLEMENTATION --- */

/**
 * Check if character is a shell separator
 */
static inline bool is_separator(char c) {
  return c == '|' || c == ';' || c == '&' || c == '<' || c == '>' || c == '\n';
}

/* Trim only lexical separator whitespace from a fast-parser range. An
 * unquoted backslash makes horizontal whitespace part of the preceding word,
 * while a backslash plus a physical line ending disappears before token
 * recognition and may be removed with the surrounding separator trivia.
 * Each call walks only the discarded suffix (and at most one retained
 * backslash run), so the parser remains linear across disjoint ranges. */
static SHELL_NONNULL(1) uint32_t
    fast_range_trim_end(const char *cmd, uint32_t start, uint32_t end) {
  while (end > start && shell_source_space((unsigned char)cmd[end - 1])) {
    SHELL_SOURCE_PREFIX_SCAN(1);
    unsigned char byte = (unsigned char)cmd[end - 1];
    if (byte == '\n') {
      size_t continued =
          shell_source_skip_inline_continuations_backward(cmd, end);
      if (continued < end) {
        end = (uint32_t)continued;
        continue;
      }
    }

    uint32_t slash = end - 1;
    while (slash > start && cmd[slash - 1] == '\\') {
      SHELL_SOURCE_PREFIX_SCAN(1);
      slash--;
    }
    if (((end - 1 - slash) & 1u) != 0)
      break;
    end--;
  }
  return end;
}

static SHELL_NONNULL(1) uint32_t
    fast_range_trim_start(const char *cmd, uint32_t start, uint32_t end) {
  while (start < end && shell_source_space((unsigned char)cmd[start])) {
    SHELL_SOURCE_PREFIX_SCAN(1);
    start++;
  }
  return start;
}

/* `{` and `}` are reserved words only when they form a complete word. Keep
 * this separate from parameter-expansion handling: an unquoted `}` in
 * `echo foo}` is ordinary argument text, whereas `foo; }` is an invalid
 * command-position closer. The word ends at the next logical byte: an escaped
 * line ending is removed before parsing, so `}\<newline>;` closes the word
 * and `}\<newline>x` extends it. */
static bool group_word_ends_here(const char *cmd, uint32_t pos,
                                 uint32_t cmd_len) {
  return shell_source_brace_word_ends(cmd, cmd_len, pos);
}

/* Advance across one shell word without splitting a quoted here-string
 * operand at embedded whitespace. This preserves source ranges; shell_word.c
 * and its private fragment/decoder headers own value decoding. */
static uint32_t skip_shell_word(const char *cmd, uint32_t pos,
                                uint32_t cmd_len) {
  size_t after = pos;
  if (pos == cmd_len ||
      !shell_source_skip_complete_shell_word(cmd, cmd_len, pos, &after) ||
      after > UINT32_MAX)
    return pos;
  return (uint32_t)after;
}

static SHELL_NONNULL(1, 5) void detect_expansion_features(
    const char *input, size_t length, bool outer_double_quote,
    bool arithmetic_body, uint32_t *features, bool heredoc);

/* Private feature-walk mode, never returned as a public feature bit.
 * EXTGLOB in the public mask describes syntax, including literal conditional
 * operands. The allocating tokenizer needs active patterns instead. Carry
 * the mode through nested feature tasks and deferred document accumulators. */
#define FAST_FEATURE_ACTIVE_PATTERNS_ONLY (UINT32_C(1) << 31)

/* Retain complete document body/delimiter spans for structural skipping, with
 * expansion features attached to each declaration's source position. Root
 * body bytes are never interpreted as list syntax. An incomplete declaration
 * is tolerated only by the diagnostic parser; strict validation rejects it. */
bool shell_tokenizer_collect_heredoc_body_spans(
    const char *cmd, uint32_t length, shell_heredoc_body_span_t *spans,
    uint32_t capacity, uint32_t *span_count, bool collect_features,
    uint32_t feature_mode, uint32_t *combined_features) {
  shell_source_pending_heredoc_t pending[SHELL_MAX_SUBCOMMANDS];
  size_t pending_positions[SHELL_MAX_SUBCOMMANDS];
  *span_count = 0;
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  size_t position = 0;
  shell_source_declaration_cursor_t cursor = {.word_boundary = true,
                                              .prefix_open = true,
                                              .command_start = true,
                                              .time_allowed = true};
  while (position < length) {
    uint32_t pending_count = 0;
    shell_source_pending_heredoc_t declaration;
    size_t operator_position = 0;
    shell_source_declaration_status_t status;
    for (;;) {
      status = shell_source_next_heredoc_declaration(
          cmd, length, &position, &declaration, &operator_position, &cursor,
          pending_count != 0);
      if (shell_source_resource_error() != SHELL_OK)
        return false;
      if (status != SHELL_SOURCE_DECL_FOUND)
        break;
      if (pending_count == SHELL_MAX_SUBCOMMANDS) {
        shell_source_structural_fail();
        return false;
      }
      pending_positions[pending_count] = operator_position;
      pending[pending_count++] = declaration;
    }
    if (status == SHELL_SOURCE_DECL_MALFORMED)
      return false;
    position = shell_source_next_line(cmd, length, position);
    if (shell_source_resource_error() != SHELL_OK)
      return false;
    shell_source_declaration_newline(&cursor);
    for (uint32_t h = 0; h < pending_count; h++) {
      size_t body_start = position;
      shell_source_heredoc_frame_t frame =
          shell_source_frame_heredoc(cmd, length, body_start, &pending[h]);
      if (shell_source_resource_error() != SHELL_OK)
        return false;
      if (*span_count == capacity) {
        shell_source_structural_fail();
        return false;
      }
      /* A received unfinished body still consumes the rest of the source.
       * Strict callers have already rejected it; diagnostic callers must
       * not reinterpret its punctuation or delimiter prefix as commands. */
      position = frame.after;
      shell_heredoc_body_span_t *span = &spans[(*span_count)++];
      *span = (shell_heredoc_body_span_t){.start = (uint32_t)body_start,
                                          .end = (uint32_t)position,
                                          .operator_position =
                                              (uint32_t)pending_positions[h],
                                          .features = feature_mode,
                                          .body_end = (uint32_t)frame.body_end,
                                          .complete = frame.complete};
      if (collect_features &&
          !shell_source_heredoc_delimiter_is_quoted(&pending[h]))
        detect_expansion_features(
            cmd + body_start, frame.body_end - body_start, false, false,
            combined_features ? combined_features : &span->features, true);
      if (shell_source_resource_error() != SHELL_OK || !frame.complete)
        return false;
    }
  }
  return true;
}

static bool shell_identifier_start(char c) {
  return shell_ascii_alpha((unsigned char)c) || c == '_';
}

/* Recognize assignment syntax that establishes an array without treating the
 * index as a glob or the compound value as a command group. */
/* input is immutable storage of length bytes; all outputs are required,
 * distinct writable offsets. position is a candidate within that span. */
static SHELL_NONNULL(1, 4, 5, 6, 7, 8) bool skip_array_assignment(
    const char *input, uint32_t length, uint32_t position, size_t *after,
    size_t *subscript_start, size_t *subscript_after, size_t *value_start,
    size_t *value_after) {
  if (position >= length || !shell_identifier_start(input[position]))
    return false;

  *subscript_start = 0;
  *subscript_after = 0;
  *value_start = 0;
  *value_after = 0;

  size_t cursor = shell_source_prefix_identifier_end(input, length, position);
  bool indexed = false;
  if (cursor < length && input[cursor] == '[') {
    *subscript_start = cursor;
    if (!shell_source_skip_array_subscript(input, length, cursor, &cursor))
      return false;
    *subscript_after = cursor;
    cursor = shell_source_skip_escaped_line_endings(input, length, cursor);
    indexed = true;
  }
  if (cursor < length && input[cursor] == '+')
    cursor = shell_source_logical_following(input, length, cursor);
  if (cursor >= length || input[cursor] != '=')
    return false;
  cursor = shell_source_logical_following(input, length, cursor);
  if (!indexed && (cursor >= length || input[cursor] != '('))
    return false;

  if (cursor < length && input[cursor] == '(') {
    size_t group_start = cursor;
    if (!shell_source_find_balanced_parentheses(input, length, cursor, &cursor))
      return false;
    *value_start = group_start + 1;
    *value_after = cursor - 1;
  }
  *after = cursor;
  return true;
}

/* The fast scanner is lexical, but an array-shaped assignment is an array
 * assignment only before a command word. Keep this tiny no-allocation view of
 * the full token stream so `echo a[0]=b` remains an ordinary glob-capable
 * argument while `a[0]=b command` is tagged as Bash array syntax. */
typedef struct {
  shell_tokenizer_state_t state;
  shell_token_t token;
  shell_pipeline_prefix_state_t prefix;
  /* Snapshot the stage before the current token. Byte-oriented clients may
   * query its interior, so these facts stay stable until the next token. */
  shell_pipeline_prefix_state_t before_prefix;
  size_t syntax_end, before_syntax_end;
  bool before_prefix_open;
  size_t word_end;
  bool ready;
  bool command_start;
  bool prefix_open;
  bool redirect_operand;
  /* The previous token ended a compound command and no redirect followed it:
   * `then`, `elif`, `else` and `fi` may follow as they follow a command. After
   * a redirect Bash reads them as words. */
  bool compound_end;
  /* The current token follows a compound command that no redirect followed:
   * a keyword or closing brace there ends a list, as it does after a
   * command. */
  bool token_after_compound;
  bool token_loop_introducer;
  bool token_noncommand_paren;
  bool token_pending_command;
  bool token_array_assignment;
  bool token_pathname_suppressed;
  bool declaration_operands;
  /* The reserved word the current token is at command position, or ends the
   * list right after a compound command: `if`, `then`, `elif`, `else` or `fi`;
   * SHELL_KEYWORD_NONE otherwise. */
  shell_keyword_kind_t token_keyword;
} fast_array_context_t;

/* Recognize a complete logical prefix word, never a quoted/escaped spelling
 * or one fragment of time"". Only constant-sized prefix probes are needed. */
static SHELL_NONNULL(1) shell_pipeline_prefix_word_t
    fast_pipeline_prefix_word(const fast_array_context_t *context) {
  const shell_token_t *token = &context->token;
  if (token->type == SHELL_TOKEN_PIPE_NEGATE)
    return SHELL_PIPE_PREFIX_WORD_NEGATE;
  if (shell_source_match_plain_word(context->state.input, context->state.length,
                                    token->position, "time", 4, NULL))
    return SHELL_PIPE_PREFIX_WORD_TIME;
  if (shell_source_match_plain_word(context->state.input, context->state.length,
                                    token->position, "-p", 2, NULL))
    return SHELL_PIPE_PREFIX_WORD_POSIX;
  if (shell_source_match_plain_word(context->state.input, context->state.length,
                                    token->position, "--", 2, NULL))
    return SHELL_PIPE_PREFIX_WORD_END_OPTIONS;
  return SHELL_PIPE_PREFIX_WORD_OTHER;
}

static SHELL_NONNULL(1, 2) void fast_array_context_init(
    fast_array_context_t *context, const char *input, uint32_t length,
    bool allow_initial_time) {
  *context = (fast_array_context_t){
      .prefix = shell_pipeline_prefix_state_initial(allow_initial_time),
      .command_start = true,
      .prefix_open = true,
  };
  shell_tokenizer_init_prechecked(&context->state, input, length);
  if (!allow_initial_time)
    context->state.lexical_prefix &= (uint8_t)~LEXICAL_TIME_MASK;
}

static SHELL_NONNULL(1) bool fast_array_context_next(
    fast_array_context_t *context) {
  bool pending = shell_tokenizer_pending_command(&context->state);
  bool before_command_position = context->state.lexical_command_position ||
                                 context->state.lexical_compound_end || pending;
  context->token_loop_introducer = false;
  context->token_pending_command =
      pending && context->state.lexical_case_phase != LEXICAL_PENDING_COMMAND;
  uint8_t prior_prefix =
      pending ? LEXICAL_ASSIGNMENT_ALLOWED : context->state.lexical_prefix;
  size_t prior_end = context->state.lexical_operand_end;
  bool prior_redirect = context->state.lexical_redirect_operand;
  if (!shell_tokenizer_next_unstructured(&context->state, &context->token))
    return false;
  /* The raw stream retains function-declaration punctuation. An empty
   * parenthesized declarator following a word is not a command group. */
  context->token_noncommand_paren =
      !before_command_position &&
      context->token.type == SHELL_TOKEN_GROUP_START &&
      context->token.start[0] == '(' &&
      shell_source_function_declarator_after(
          context->state.input, context->state.length, context->token.position);
  bool continued_word = prior_end != 0 && shell_tokenizer_token_continues_word(
                                              &context->token, prior_end);
  bool continuation = shell_source_is_escaped_line_ending(
      context->state.input, context->token.position,
      context->token.position + context->token.length);
  shell_source_assignment_word_t scalar;
  context->token_pathname_suppressed =
      !continuation &&
      ((prior_prefix &
        (LEXICAL_ASSIGNMENT_ALLOWED | LEXICAL_DECLARATION_OPERANDS)) ||
       context->declaration_operands) &&
      !continued_word && !(prior_redirect && prior_end == 0) &&
      !shell_token_type_is_syntax(context->token.type) &&
      context->token.type != SHELL_TOKEN_ARRAY_ASSIGNMENT &&
      shell_source_parse_scalar_assignment_word(
          context->token.start, context->state.length - context->token.position,
          &scalar);
  /* A declaration operand has ordinary word boundaries, but a complete
   * indexed assignment spelling still suppresses pathname expansion. */
  if (!continuation && !context->token_pathname_suppressed && !continued_word &&
      !(prior_redirect && prior_end == 0) &&
      ((prior_prefix & LEXICAL_DECLARATION_OPERANDS) ||
       context->declaration_operands) &&
      !shell_token_type_is_syntax(context->token.type) &&
      context->token.type != SHELL_TOKEN_ARRAY_ASSIGNMENT) {
    size_t end, equals;
    /* One-shot source treats a final lone backslash as a literal byte.
     * Keep the token-aware extent first, recovering that complete-source
     * spelling when the received-word scanner reports it incomplete. */
    if ((shell_tokenizer_word_end(context->state.input, context->state.length,
                                  &context->token, &end) ||
         (context->state.input[context->state.length - 1] == '\\' &&
          shell_source_skip_complete_shell_word(
              context->state.input, context->state.length,
              context->token.position, &end) &&
          end >= context->token.position + context->token.length)) &&
        shell_source_find_byte(context->token.start, '=',
                               end - context->token.position) &&
        shell_source_assignment_equals(context->token.start,
                                       end - context->token.position, &equals))
      context->token_pathname_suppressed = true;
  }
  context->ready = true;
  if ((context->token.start[0] == 'd' || context->token.start[0] == 'w' ||
       context->token.start[0] == 'u') &&
      before_command_position && context->state.lexical_command_position &&
      context->state.loop_depth > 0) {
    size_t after;
    const shell_keyword_t *keyword =
        shell_source_keyword(context->state.input, context->state.length,
                             context->token.position, &after);
    context->token_loop_introducer =
        keyword && after == context->token.position + context->token.length &&
        (keyword->kind == SHELL_KEYWORD_DO ||
         keyword->kind == SHELL_KEYWORD_WHILE ||
         keyword->kind == SHELL_KEYWORD_UNTIL);
  }
  if (shell_token_type_is_separator(context->token.type) ||
      shell_token_type_is_expression_command(context->token.type) ||
      context->token.type == SHELL_TOKEN_GROUP_START ||
      context->token.type == SHELL_TOKEN_GROUP_END ||
      context->token.type == SHELL_TOKEN_SUBSHELL_START ||
      context->token.type == SHELL_TOKEN_SUBSHELL_END)
    context->declaration_operands = false;
  else if (context->state.lexical_prefix & LEXICAL_DECLARATION_OPERANDS)
    context->declaration_operands = true;
  context->token_array_assignment = false;
  context->token_keyword = SHELL_KEYWORD_NONE;
  bool was_compound_end = context->compound_end;
  context->token_after_compound = was_compound_end;
  if (context->token_pending_command) {
    context->command_start = context->prefix_open = true;
    context->prefix = shell_pipeline_prefix_state_initial(false);
    context->word_end = 0;
  }
  context->before_prefix = context->prefix;
  context->before_prefix_open = context->prefix_open;
  context->before_syntax_end = context->syntax_end;
  if (continuation)
    return true;
  context->compound_end =
      shell_token_type_is_expression_command(context->token.type);
  context->syntax_end = context->token.position + context->token.length;
  /* Continuation LF does not start a new stage. Lexical time recognition is
   * maintained by the iterator; the list boundary rejects a reserved keyword
   * in a post-pipe stage before this prevalidated feature walk. */
  if (context->command_start && context->prefix_open &&
      context->word_end == 0 && context->token.type == SHELL_TOKEN_SEMICOLON &&
      (context->token.start[0] == '\n'))
    return true;
  if (context->token.type == SHELL_TOKEN_PIPE ||
      context->token.type == SHELL_TOKEN_PIPE_BOTH ||
      context->token.type == SHELL_TOKEN_SEMICOLON ||
      context->token.type == SHELL_TOKEN_AND ||
      context->token.type == SHELL_TOKEN_OR ||
      context->token.type == SHELL_TOKEN_BACKGROUND) {
    context->command_start = true;
    context->prefix_open = true;
    context->prefix = shell_pipeline_prefix_state_initial(
        context->token.type != SHELL_TOKEN_PIPE &&
        context->token.type != SHELL_TOKEN_PIPE_BOTH);
    context->word_end = 0;
    context->redirect_operand = false;
    return true;
  }
  if (context->token.type == SHELL_TOKEN_GROUP_START ||
      context->token.type == SHELL_TOKEN_SUBSHELL_START) {
    context->command_start = true;
    context->prefix_open = true;
    context->prefix = shell_pipeline_prefix_state_initial(true);
    context->word_end = 0;
    context->redirect_operand = false;
    return true;
  }
  if (context->token.type == SHELL_TOKEN_GROUP_END ||
      context->token.type == SHELL_TOKEN_SUBSHELL_END) {
    context->command_start = false;
    context->prefix_open = false;
    context->word_end = 0;
    context->redirect_operand = false;
    context->compound_end = true;
    return true;
  }
  if (shell_token_type_is_redirection(context->token.type)) {
    context->redirect_operand = shell_source_redirection_consumes_word(
        context->token.start, context->token.length);
    context->prefix_open = false;
    context->word_end = 0;
    return true;
  }
  /* Each logical word is classified once. Quoted values, expansions and
   * continued fragments retain that decision without rescanning a prefix or
   * treating a redirect's second fragment as an executable. */
  bool continues =
      context->word_end != 0 &&
      shell_tokenizer_token_continues_word(&context->token, context->word_end);
  context->word_end = context->token.position + context->token.length;
  if (continues)
    return true;
  if (context->redirect_operand) {
    context->redirect_operand = false;
    return true;
  }
  /* The words that introduce another command, or end the compound, are
   * structure at command position: `if` `then` `elif` `else` open a command
   * list like a brace does, `fi` ends the compound like its closer. */
  bool at_command = (context->command_start && context->prefix_open) || pending;
  if (context->token_loop_introducer) {
    context->command_start = context->prefix_open = true;
    context->prefix = shell_pipeline_prefix_state_initial(true);
    context->word_end = 0;
    return true;
  }
  if (at_command || was_compound_end) {
    size_t after = 0;
    const shell_keyword_t *keyword =
        shell_source_keyword(context->state.input, context->state.length,
                             context->token.position, &after);
    if (keyword && after == context->token.position + context->token.length) {
      switch (keyword->kind) {
      case SHELL_KEYWORD_IF:
        if (!at_command)
          break;
        /* fall through */
      case SHELL_KEYWORD_THEN:
      case SHELL_KEYWORD_ELIF:
      case SHELL_KEYWORD_ELSE:
        context->token_keyword = keyword->kind;
        context->command_start = true;
        context->prefix_open = true;
        context->prefix = shell_pipeline_prefix_state_initial(true);
        context->word_end = 0;
        return true;
      case SHELL_KEYWORD_FI:
      case SHELL_KEYWORD_DONE:
      case SHELL_KEYWORD_ESAC:
        context->token_keyword = keyword->kind;
        context->command_start = false;
        context->prefix_open = false;
        context->word_end = 0;
        context->compound_end = true;
        return true;
      case SHELL_KEYWORD_CASE:
        if (at_command) {
          context->token_keyword = keyword->kind;
        }
        break;
      default:
        break;
      }
    }
  }
  if (context->command_start && context->prefix_open &&
      shell_pipeline_prefix_step(&context->prefix,
                                 fast_pipeline_prefix_word(context)) !=
          SHELL_PIPE_PREFIX_NOT_ACCEPTED)
    return true;
  context->prefix_open = false;
  context->token_array_assignment =
      context->token.type == SHELL_TOKEN_ARRAY_ASSIGNMENT &&
      ((prior_prefix & LEXICAL_ASSIGNMENT_ALLOWED) ||
       shell_source_array_assignment_is_compound(context->token.start,
                                                 context->token.length));
  shell_source_assignment_word_t assignment;
  if (context->command_start &&
      (context->token.type == SHELL_TOKEN_ARRAY_ASSIGNMENT ||
       shell_source_parse_scalar_assignment_word(
           context->token.start,
           context->state.length - context->token.position, &assignment)))
    return true;
  context->command_start = false;
  return true;
}

static void fast_case_boundary(fast_array_context_t *context, size_t end,
                               bool starts_body) {
  shell_tokenizer_case_boundary(&context->state, end, starts_body);
  context->ready = false;
  context->command_start = starts_body;
  context->prefix_open = starts_body;
  context->prefix = shell_pipeline_prefix_state_initial(starts_body);
  context->compound_end = !starts_body;
  context->redirect_operand = false;
  context->declaration_operands = false;
  context->word_end = 0;
  context->syntax_end = end;
}

/* Keep the containing token until its end, including when another consumer
 * probes an interior byte for an assignment or delimiter. All probes are
 * ordered, so a literal '#' can be distinguished from a skipped comment
 * without reconstructing any source prefix. */
static SHELL_NONNULL(1) bool fast_lexical_token_contains(
    fast_array_context_t *context, uint32_t position) {
  while ((!context->ready ||
          context->token.position + context->token.length <= position) &&
         fast_array_context_next(context))
    ;
  return context->ready && context->token.position <= position &&
         position < context->token.position + context->token.length;
}

static SHELL_NONNULL(1) bool fast_lexical_token_at(
    fast_array_context_t *context, uint32_t position) {
  return fast_lexical_token_contains(context, position) &&
         context->token.position == position;
}

static SHELL_NONNULL(1) bool fast_array_assignment_at(
    fast_array_context_t *context, uint32_t position) {
  return fast_lexical_token_at(context, position) &&
         context->token_array_assignment;
}

/* The lexical redirect includes its descriptor prefix. Consume the ordered
 * stream once instead of guessing a word boundary from preceding bytes (a
 * descriptor close can be directly adjacent to the next named redirect). */
static SHELL_NONNULL(1) uint32_t
    fast_document_prefix(fast_array_context_t *context, uint32_t marker) {
  while ((!context->ready ||
          context->token.position + context->token.length <= marker) &&
         fast_array_context_next(context))
    ;
  return context->ready && context->token.position <= marker &&
                 (context->token.type == SHELL_TOKEN_HEREDOC ||
                  context->token.type == SHELL_TOKEN_HERESTRING)
             ? (uint32_t)context->token.position
             : marker;
}

typedef enum {
  FAST_FEATURE_WORD,
  FAST_FEATURE_ARRAY_VALUE,
  FAST_FEATURE_CONDITIONAL_WORD,
  FAST_FEATURE_CASE_SELECTOR,
  FAST_FEATURE_CASE_PATTERNS,
  FAST_FEATURE_CASE_CLOSER,
  FAST_FEATURE_COMMAND_BODY,
  /* A range split by a document redirect is not a new command boundary. */
  FAST_FEATURE_COMMAND_TAIL,
} fast_feature_context_t;

typedef struct {
  uint32_t start, length, content_start, content_length;
  fast_feature_context_t context;
} fast_case_feature_span_t;

typedef struct {
  shell_tokenizer_state_t state;
  shell_tokenizer_case_cursor_t cases;
  shell_tokenizer_case_words_t words;
  fast_case_feature_span_t closer;
  bool exhausted;
} fast_case_feature_cursor_t;

static SHELL_NONNULL(1, 4) void detect_features(const char *cmd, uint32_t start,
                                                uint32_t len,
                                                uint32_t *features,
                                                bool allow_initial_time,
                                                fast_feature_context_t context);
static SHELL_NONNULL(1, 4) void detect_features_with_prefix(
    const char *cmd, uint32_t start, uint32_t len, uint32_t *features,
    bool allow_initial_time, fast_feature_context_t context,
    uint8_t tail_prefix);
static SHELL_NONNULL(1, 4) bool detect_control_features(
    const char *cmd, uint32_t start, uint32_t len, uint32_t *features,
    bool allow_initial_time);
static SHELL_NONNULL(1, 4) void detect_features_impl(
    const char *cmd, uint32_t start, uint32_t len, uint32_t *features,
    bool allow_initial_time, fast_feature_context_t context,
    fast_case_feature_cursor_t *cases, uint8_t tail_prefix);

/* A structured lexer step can skip the outer arm header and then read a
 * nested case selector. Yield the two spans in source order. The control
 * pass has already framed this range, so no complete-source table is needed. */
static SHELL_NONNULL(1) fast_case_feature_span_t
    fast_case_feature_next(fast_case_feature_cursor_t *cursor) {
  while (!cursor->words.header.length && !cursor->words.selector.length &&
         !cursor->closer.length) {
    shell_token_t token;
    if (cursor->exhausted ||
        !shell_tokenizer_next_case_structured(&cursor->state, &cursor->cases,
                                              &token, &cursor->words)) {
      cursor->exhausted = true;
      return (fast_case_feature_span_t){0};
    }
    if (cursor->cases.closed_case)
      cursor->closer =
          (fast_case_feature_span_t){.start = (uint32_t)token.position,
                                     .length = (uint32_t)token.length,
                                     .context = FAST_FEATURE_CASE_CLOSER};
  }
  if (cursor->words.header.length) {
    shell_tokenizer_case_word_span_t header = cursor->words.header;
    shell_tokenizer_case_word_span_t patterns = cursor->words.patterns;
    cursor->words.header.length = 0;
    return (fast_case_feature_span_t){
        (uint32_t)header.start, (uint32_t)header.length,
        (uint32_t)patterns.start, (uint32_t)patterns.length,
        FAST_FEATURE_CASE_PATTERNS};
  }
  if (!cursor->words.selector.length) {
    fast_case_feature_span_t closer = cursor->closer;
    cursor->closer.length = 0;
    return closer;
  }
  shell_tokenizer_case_word_span_t selector = cursor->words.selector;
  cursor->words.selector.length = 0;
  return (fast_case_feature_span_t){
      (uint32_t)selector.start, (uint32_t)selector.length,
      (uint32_t)selector.start, (uint32_t)selector.length,
      FAST_FEATURE_CASE_SELECTOR};
}

/* A recognized command-substitution body begins after its opener. Check only
 * that prefix, not quoted source elsewhere in the containing command. */
static SHELL_NONNULL(1, 4) void detect_file_substitution_feature(
    const char *input, size_t length, size_t body_start, uint32_t *features) {
  size_t start, end;
  if (shell_source_file_substitution(input + body_start, length - body_start,
                                     &start, &end))
    *features |= SHELL_FEAT_SUBSHELL_FILE;
}

/* A backtick child shares the file-capture grammar of $(...). Only classify
 * the borrowed body when no outer backtick escape layer needs translation.
 * The completed frame's cached facts retain the enclosing quote distinction. */
static SHELL_NONNULL(1, 5) void detect_backtick_file_substitution_feature(
    const char *input, size_t after, size_t start, bool double_quoted,
    uint32_t *features) {
  size_t framed_after;
  bool escape_sensitive;
  if (shell_source_scan_backtick(input, after, start, double_quoted,
                                 &framed_after, &escape_sensitive) &&
      !escape_sensitive)
    detect_file_substitution_feature(input, framed_after - 1, start + 1,
                                     features);
}

/* Gather a parameter operand, extglob word or arithmetic body in one
 * quote-aware stream.
 * Operand punctuation is not outer shell syntax. Only executable substitution
 * bodies get their separate shell-command walk; heredoc roots are data. */
static SHELL_NONNULL(1, 5) void detect_expansion_features(
    const char *input, size_t length, bool outer_double_quote,
    bool arithmetic_body, uint32_t *features, bool heredoc) {
  shell_source_substitution_scan_t scan = {.scope = {.heredoc = heredoc}};
  scan.scope.in_double_quote = outer_double_quote;
  scan.scope.arithmetic_scope = arithmetic_body;
  scan.scope.suppress_process = arithmetic_body || heredoc;
  size_t start = 0, end = 0;
  shell_source_substitution_kind_t kind = SHELL_SOURCE_SUBST_COMMAND;
  while (shell_source_next_executable_substitution(input, length, &scan, &start,
                                                   &end, &kind) ==
         SHELL_SOURCE_SCAN_FOUND) {
    size_t body_start = start + 1;
    if (kind == SHELL_SOURCE_SUBST_COMMAND) {
      *features |= SHELL_FEAT_SUBSHELL;
      body_start = shell_source_logical_following(input, length, start) + 1;
      detect_file_substitution_feature(input, end - 1, body_start, features);
    } else if (kind == SHELL_SOURCE_SUBST_BACKTICK) {
      *features |= SHELL_FEAT_SUBSHELL;
      detect_backtick_file_substitution_feature(
          input, end, start,
          scan.scope.in_double_quote || scan.scope.inherited_double_quote,
          features);
    } else {
      *features |= SHELL_FEAT_PROCESS_SUB;
      body_start = shell_source_logical_following(input, length, start) + 1;
    }
    if (end > body_start + 1)
      detect_features(input, (uint32_t)body_start,
                      (uint32_t)(end - body_start - 1), features, true,
                      FAST_FEATURE_COMMAND_BODY);
  }
  if (scan.has_variables || scan.has_arithmetic_variables)
    *features |= SHELL_FEAT_VARS;
  if (scan.has_arithmetic)
    *features |= SHELL_FEAT_ARITH;
  if (scan.has_arrays)
    *features |= SHELL_FEAT_ARRAY;
  if (scan.has_ansi_c)
    *features |= SHELL_FEAT_ANSI_C_QUOTE;
}

static SHELL_NONNULL(1, 5) void detect_parameter_features(
    const char *input, size_t position, size_t after, bool outer_double_quote,
    uint32_t *features) {
  detect_expansion_features(input + position, after - position,
                            outer_double_quote, false, features, false);
}

/* Bracket and identifier syntax belongs to arithmetic, not filename globbing.
 */
static SHELL_NONNULL(1, 4) void detect_arithmetic_features(const char *cmd,
                                                           size_t start,
                                                           size_t end,
                                                           uint32_t *features) {
  detect_expansion_features(cmd + start, end - start, false, true, features,
                            false);
}

/* The span holds preframed alternatives without the closing ')'. Classify
 * each word with quote-aware pattern detection. The separating '|' and literal
 * brackets have no command-syntax role. */
static SHELL_NONNULL(1,
                     3) void detect_case_pattern_features(const char *input,
                                                          size_t length,
                                                          uint32_t *features) {
  for (size_t start = 0; start < length;) {
    size_t end;
    if (!shell_source_skip_shell_word(input, length, start, &end))
      return;
    unsigned glob = shell_source_word_glob_kinds(input + start, end - start) |
                    shell_source_word_parameter_value_glob_kinds(input + start,
                                                                 end - start);
    if (glob & SHELL_SOURCE_GLOB_PLAIN)
      *features |= SHELL_FEAT_GLOBS;
    if (glob & SHELL_SOURCE_GLOB_EXTENDED)
      *features |= SHELL_FEAT_EXTGLOB;
    detect_expansion_features(input + start, end - start, false, false,
                              features, false);
    size_t separator =
        shell_source_skip_inline_continuations(input, length, end);
    if (separator == length || shell_source_work_exhausted())
      return;
    start =
        shell_source_skip_inline_continuations(input, length, separator + 1);
  }
}

/* Array element values are words, not commands. An explicit index and its
 * assignment value suppress pathname features; executable substitutions
 * still establish independent command contexts. */
static SHELL_NONNULL(1,
                     3) void detect_array_value_features(const char *input,
                                                         size_t length,
                                                         uint32_t *features) {
  shell_source_array_elements_t elements = {0};
  shell_source_array_element_t element;
  while (shell_source_next_array_element(input, length, &elements, &element)) {
    const char *word = input + element.start;
    size_t word_length = element.end - element.start;
    if (element.start == element.value && element.word) {
      unsigned glob =
          shell_source_word_glob_kinds_impl(word, word_length, false, true) |
          shell_source_word_parameter_value_glob_kinds(word, word_length);
      if (glob & SHELL_SOURCE_GLOB_PLAIN)
        *features |= SHELL_FEAT_GLOBS;
      if (glob & SHELL_SOURCE_GLOB_EXTENDED)
        *features |= SHELL_FEAT_EXTGLOB;
    }
    detect_expansion_features(word, word_length, false, false, features, false);
  }
}

typedef struct fast_feature_task {
  struct fast_feature_task *next;
  const char *cmd;
  uint32_t start, length;
  uint32_t *features;
  size_t depth;
  fast_feature_context_t context;
  uint8_t tail_prefix;
  bool allow_initial_time;
} fast_feature_task_t;

typedef struct fast_feature_work {
  struct fast_feature_work *previous;
  fast_feature_task_t *discovered_head, *discovered_tail;
  fast_feature_task_t *free_tasks;
  size_t depth;
} fast_feature_work_t;

/* Non-null while the feature walk below drains its queue. A queued task
 * outlives the call that discovers it, which rewinds the traversal stack
 * before the walk below runs the task. A task record is therefore a record,
 * not a frame. The mask it carries must outlive the walk as well: a task
 * record's or a caller's, never a C local of a function that returns before
 * the walk ends. body_features() and normalize_result_metadata() pass local
 * masks; they are therefore root-only and must not be reached, directly or
 * through a callback, while a walk is active. */
static _Thread_local fast_feature_work_t *fast_feature_work;

/* Gather features in one immutable source range. Only command-body contexts
 * collect lexical control words; operand contexts still discover executable
 * children and give each child its own command-body context. */
static SHELL_NONNULL(1, 4) void detect_features_one(
    const char *cmd, uint32_t start, uint32_t len, uint32_t *features,
    bool allow_initial_time, fast_feature_context_t context,
    uint8_t tail_prefix) {
  if (context == FAST_FEATURE_CASE_PATTERNS) {
    detect_case_pattern_features(cmd + start, len, features);
  } else if (context == FAST_FEATURE_ARRAY_VALUE) {
    detect_array_value_features(cmd + start, len, features);
  } else if (context == FAST_FEATURE_COMMAND_BODY &&
             detect_control_features(cmd, start, len, features,
                                     allow_initial_time)) {
    fast_case_feature_cursor_t cases = {.cases = {.enabled = true}};
    shell_tokenizer_init_prechecked(&cases.state, cmd + start, len);
    if (!allow_initial_time)
      cases.state.lexical_prefix &= (uint8_t)~LEXICAL_TIME_MASK;
    detect_features_impl(cmd, start, len, features, allow_initial_time, context,
                         &cases, tail_prefix);
  } else {
    detect_features_impl(cmd, start, len, features, allow_initial_time, context,
                         NULL, tail_prefix);
  }
}

static SHELL_NONNULL(1, 4) void detect_features_with_prefix(
    const char *cmd, uint32_t start, uint32_t len, uint32_t *features,
    bool allow_initial_time, fast_feature_context_t context,
    uint8_t tail_prefix) {
  fast_feature_work_t *work = fast_feature_work;
  size_t depth = work ? work->depth + 1 : 0;
  /* The root feature range occupies depth zero. Operand scopes can exceed
   * lexical substitution depth, but remain bounded by the same structural
   * limit. Never publish a partial feature mask as successful analysis. */
  if (depth > SHELL_MAX_SUBCOMMANDS) {
    shell_source_structural_fail();
    return;
  }
  fast_feature_task_t root = {
      .cmd = cmd,
      .start = start,
      .length = len,
      .features = features,
      .depth = depth,
      .context = context,
      .tail_prefix = tail_prefix,
      .allow_initial_time = allow_initial_time,
  };
  if (work) {
    fast_feature_task_t *task = work->free_tasks;
    if (task)
      work->free_tasks = task->next;
    else
      task = shell_source_record_push(sizeof(*task),
                                      _Alignof(fast_feature_task_t));
    if (!task) {
      shell_source_structural_fail();
      return;
    }
    *task = root;
    if (work->discovered_tail)
      work->discovered_tail->next = task;
    else
      work->discovered_head = task;
    work->discovered_tail = task;
    return;
  }

  shell_source_stack_mark_t mark = shell_source_stack_mark();
  shell_source_record_mark_t records = shell_source_record_walk();
  fast_feature_work_t traversal = {.previous = fast_feature_work};
  fast_feature_work = &traversal;
  /* The root task lives in this frame. Once consumed it joins the free list
   * like a record, so it may be reused for a discovered task; it must
   * therefore outlive the loop below. */
  fast_feature_task_t *pending = &root;
  while (pending) {
    fast_feature_task_t *record = pending;
    fast_feature_task_t task = *record;
    pending = task.next;
    record->next = traversal.free_tasks;
    traversal.free_tasks = record;
    traversal.discovered_head = traversal.discovered_tail = NULL;
    traversal.depth = task.depth;
    shell_source_scope_t previous =
        shell_source_scope_begin(task.cmd + task.start, task.length);
    detect_features_one(task.cmd, task.start, task.length, task.features,
                        task.allow_initial_time, task.context,
                        task.tail_prefix);
    shell_source_scope_end(previous);
    if (traversal.discovered_tail) {
      traversal.discovered_tail->next = pending;
      pending = traversal.discovered_head;
    }
  }
  fast_feature_work = traversal.previous;
  shell_source_record_release(records);
  shell_source_stack_rewind(mark);
}

static SHELL_NONNULL(1,
                     4) void detect_features(const char *cmd, uint32_t start,
                                             uint32_t len, uint32_t *features,
                                             bool allow_initial_time,
                                             fast_feature_context_t context) {
  detect_features_with_prefix(cmd, start, len, features, allow_initial_time,
                              context, 0);
}

/* A flattened loop range can begin with a `do` whose opening keyword is
 * outside the range. The forward lexer has already established that role.
 * Restore the body command position without changing the emitted source span.
 */
static SHELL_NONNULL(1, 4) void detect_range_features(
    const char *cmd, uint32_t start, uint32_t len, uint32_t *features,
    bool allow_initial_time, fast_feature_context_t context,
    uint8_t tail_prefix, uint32_t loop_body_start) {
  if (context == FAST_FEATURE_COMMAND_BODY && loop_body_start >= start &&
      loop_body_start - start < len) {
    /* A flattened condition may end in one or more loop closers directly
     * before the enclosing `do`. Those closers carry no word features, but
     * a fresh lexer on this slice cannot infer the enclosing loop depth. */
    size_t opener = start, after;
    while (opener < loop_body_start &&
           shell_source_match_plain_word(cmd, loop_body_start, opener, "done",
                                         4, &after))
      opener =
          shell_source_skip_inline_continuations(cmd, loop_body_start, after);
    if (opener == loop_body_start &&
        shell_source_match_plain_word(cmd, start + len, opener, "do", 2,
                                      &after)) {
      *features |= SHELL_FEAT_LOOPS;
      len -= (uint32_t)(after - start);
      start = (uint32_t)after;
      allow_initial_time = true;
    }
  }
  detect_features_with_prefix(cmd, start, len, features, allow_initial_time,
                              context, tail_prefix);
}

static SHELL_NONNULL(1) uint32_t
    body_features(const char *input, size_t length, uint32_t mode) {
  if (length > UINT32_MAX) {
    shell_source_work_fail();
    return 0;
  }
  uint32_t features = mode;
  detect_features(input, 0, (uint32_t)length, &features, true,
                  FAST_FEATURE_COMMAND_BODY);
  return features & ~FAST_FEATURE_ACTIVE_PATTERNS_ONLY;
}

uint32_t shell_tokenizer_body_features(const char *input, size_t length) {
  return body_features(input, length, 0);
}

uint32_t shell_tokenizer_active_body_features(const char *input,
                                              size_t length) {
  return body_features(input, length, FAST_FEATURE_ACTIVE_PATTERNS_ONLY);
}

/* Keep the fixed-capacity conditional tree and operand projection out of
 * ordinary feature tasks. A nested array subscript or command substitution
 * must not reserve conditional storage at every body level. */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static SHELL_NONNULL(1, 4) uint32_t
    detect_conditional_features(const char *input, uint32_t length,
                                uint32_t start, uint32_t *features) {
  shell_conditional_t condition = shell_conditional_parse(input, length, start);
  *features |= condition.features;
  shell_token_regions_t regions = shell_conditional_regions(input, &condition);
  for (unsigned operand = 0; operand < regions.count; ++operand) {
    const shell_token_region_t *region = &regions.regions[operand];
    if (region->length)
      detect_features(input, (uint32_t)(region->text - input),
                      (uint32_t)region->length, features, true,
                      FAST_FEATURE_CONDITIONAL_WORD);
  }
  return (uint32_t)condition.after;
}

static SHELL_NONNULL(1, 4) void detect_features_impl(
    const char *cmd, uint32_t start, uint32_t len, uint32_t *features,
    bool allow_initial_time, fast_feature_context_t context,
    fast_case_feature_cursor_t *cases, uint8_t tail_prefix) {
  const char *p = cmd + start;
  uint32_t i = 0;
  size_t bracket_examined = 0;
  size_t pathname_suppressed_until = 0;
  bool in_single_quotes = false;
  bool in_double_quotes = false;
  const bool command_context = context == FAST_FEATURE_COMMAND_BODY ||
                               context == FAST_FEATURE_COMMAND_TAIL;
  /* Only the search for a possible declaration is a linear byte scan.
   * Framing a document can itself parse and print nested delimiter words,
   * so it shares the enclosing work budget. */
  shell_heredoc_body_span_t bodies[SHELL_MAX_SUBCOMMANDS];
  uint32_t body_count = 0, next_body = 0;
  /* A later incomplete frame does not invalidate earlier complete bodies. */
  if (command_context && memchr(p, '<', len))
    (void)shell_tokenizer_collect_heredoc_body_spans(
        p, len, bodies, SHELL_MAX_SUBCOMMANDS, &body_count, true,
        *features & FAST_FEATURE_ACTIVE_PATTERNS_ONLY, features);
  fast_array_context_t array_context;
  fast_array_context_init(&array_context, p, len, allow_initial_time);
  bool suppress_word_patterns = context == FAST_FEATURE_CONDITIONAL_WORD ||
                                context == FAST_FEATURE_CASE_SELECTOR;
  if (suppress_word_patterns || context == FAST_FEATURE_COMMAND_TAIL) {
    array_context.prefix_open = false;
    array_context.command_start =
        context == FAST_FEATURE_COMMAND_TAIL &&
        (tail_prefix & LEXICAL_ASSIGNMENT_ALLOWED) != 0;
    array_context.state.lexical_command_position = false;
    array_context.state.lexical_prefix =
        context == FAST_FEATURE_COMMAND_TAIL ? tail_prefix : 0;
    array_context.declaration_operands =
        context == FAST_FEATURE_COMMAND_TAIL &&
        (tail_prefix & LEXICAL_DECLARATION_OPERANDS) != 0;
  }

  fast_case_feature_span_t span =
      cases ? fast_case_feature_next(cases) : (fast_case_feature_span_t){0};
  while (i < len) {
    shell_source_scope_frontier(p, i);
    while (span.length && i >= span.start + span.length)
      span = fast_case_feature_next(cases);
    if (span.length && i == span.start) {
      if (span.context != FAST_FEATURE_CASE_CLOSER)
        detect_features(p, span.content_start, span.content_length, features,
                        false, span.context);
      i = span.start + span.length;
      if (span.context == FAST_FEATURE_CASE_PATTERNS ||
          span.context == FAST_FEATURE_CASE_CLOSER) {
        /* The raw ')' token closes a group in the unstructured iterator,
         * but a case arm header opens a fresh command list. Preserve the
         * lexer state of earlier tokens before crossing that boundary. */
        while (array_context.state.position < span.start &&
               fast_array_context_next(&array_context))
          ;
        /* The structured cursor also proves where the case compound ends.
         * The unstructured stream cannot infer that an esac after a pattern
         * terminator closes a compound, rather than naming a command. */
        fast_case_boundary(&array_context, i,
                           span.context == FAST_FEATURE_CASE_PATTERNS);
      }
      continue;
    }
    while (next_body < body_count && i >= bodies[next_body].end)
      next_body++;
    if (next_body < body_count && i >= bodies[next_body].start) {
      *features |= bodies[next_body].features;
      i = bodies[next_body++].end;
      continue;
    }
    char c = p[i];
    if (!in_single_quotes && !in_double_quotes &&
        (context == FAST_FEATURE_COMMAND_BODY ||
         context == FAST_FEATURE_COMMAND_TAIL) &&
        shell_identifier_start(c) && fast_lexical_token_at(&array_context, i) &&
        array_context.token_pathname_suppressed) {
      size_t after;
      /* A contextual indexed token can own blanks and list punctuation.
       * Use the same token-aware word extent as the role query. */
      if (shell_tokenizer_word_end(p, len, &array_context.token, &after) ||
          (shell_source_skip_complete_shell_word(p, len, i, &after) &&
           after >= array_context.token.position + array_context.token.length))
        pathname_suppressed_until = after;
    }
    if (command_context && !in_single_quotes && !in_double_quotes && c == '[' &&
        fast_lexical_token_at(&array_context, i) &&
        array_context.token.type == SHELL_TOKEN_CONDITIONAL_COMMAND) {
      i = detect_conditional_features(p, len, i, features);
      continue;
    }
    if (command_context && !in_single_quotes && !in_double_quotes && c == '(' &&
        fast_lexical_token_at(&array_context, i) &&
        array_context.token.type == SHELL_TOKEN_ARITHMETIC_COMMAND) {
      *features |= SHELL_FEAT_ARITH;
      const char *content;
      size_t content_length;
      shell_tokenizer_arithmetic_content(&array_context.token,
                                         !array_context.state.in_arithmetic,
                                         &content, &content_length);
      detect_arithmetic_features(content, 0, content_length, features);
      i = (uint32_t)(array_context.token.position + array_context.token.length);
      continue;
    }

    if (command_context && !in_single_quotes && !in_double_quotes && c == '#' &&
        !fast_lexical_token_contains(&array_context, i)) {
      i = (uint32_t)shell_source_line_end(p, len, i);
      continue;
    }
    if (command_context && !in_single_quotes && !in_double_quotes && c == '<') {
      size_t after = 0;
      if (shell_source_match_logical_punctuation(p, len, i, "<<<", &after)) {
        *features |= SHELL_FEAT_HERESTRING;
        size_t operand = shell_source_skip_inline_continuations(p, len, after);
        size_t word_end;
        if (operand < len &&
            shell_source_skip_complete_shell_word(p, len, operand, &word_end) &&
            word_end > operand) {
          /* Here-string words do not undergo pathname expansion. Their
           * executable children still establish normal shell syntax. */
          detect_expansion_features(p + operand, word_end - operand, false,
                                    false, features, false);
          i = (uint32_t)word_end;
        } else {
          i = (uint32_t)after;
        }
        continue;
      }
      if (shell_source_match_logical_punctuation(p, len, i, "<<", &after)) {
        *features |= SHELL_FEAT_HEREDOC;
        shell_source_pending_heredoc_t declaration;
        if (shell_source_parse_heredoc_delimiter(p, len, &after,
                                                 &declaration)) {
          i = (uint32_t)after;
          continue;
        }
      }
    }
    /* Case-clause terminators own their ampersand. In a nested body the
     * feature walk sees the raw punctuation, not a separate list operator. */
    if (command_context && !in_single_quotes && !in_double_quotes && c == ';') {
      size_t after;
      if (shell_source_match_logical_punctuation(p, len, i, ";;&", &after) ||
          shell_source_match_logical_punctuation(p, len, i, ";&", &after)) {
        i = (uint32_t)after;
        continue;
      }
    }
    if (command_context && !in_single_quotes && !in_double_quotes && c == '|') {
      size_t after = shell_source_logical_following(p, len, i);
      if (after == len || p[after] != '|')
        *features |= SHELL_FEAT_PIPELINE;
      i = (uint32_t)(after < len && (p[after] == '|' || p[after] == '&')
                         ? after + 1
                         : after);
      continue;
    }

    // Handle single quotes - no expansion inside
    if (c == '\'' && !in_double_quotes) {
      in_single_quotes = !in_single_quotes;
      i++;
      continue;
    }

    if (in_single_quotes) {
      i++;
      continue;
    }

    // Handle double quotes - variables expand, globs don't
    if (c == '"' && !in_single_quotes) {
      in_double_quotes = !in_double_quotes;
      i++;
      continue;
    }

    // Backslash-LF is lexically removed. Otherwise skip exactly the quoted
    // byte, leaving a following LF to be recognized as source syntax.
    if (c == '\\' && i + 1 < len) {
      size_t continued = shell_source_skip_escaped_line_endings(p, len, i);
      i = (uint32_t)(continued != i ? continued : i + 2);
      continue;
    }

    if (c == '$' && shell_source_logical_next_is(p, len, i, '{', NULL)) {
      size_t after = 0;
      if (shell_source_skip_parameter_expansion(p, len, i, &after)) {
        detect_parameter_features(p, i, after, in_double_quotes, features);
        /* The value operand of an unquoted expansion is globbed where the
         * expansion stands, unless a `[[ ]]` operand matches it as a pattern.
         */
        if (!in_double_quotes && !suppress_word_patterns &&
            i >= pathname_suppressed_until &&
            (*features & (SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB)) !=
                (SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB)) {
          unsigned kinds =
              shell_source_parameter_value_glob_kinds(p + i, after - i, 0);
          if (kinds & SHELL_SOURCE_GLOB_PLAIN)
            *features |= SHELL_FEAT_GLOBS;
          if (kinds & SHELL_SOURCE_GLOB_EXTENDED)
            *features |= SHELL_FEAT_EXTGLOB;
        }
        size_t subscript_start = 0, subscript_after = 0;
        if (shell_source_find_parameter_array_subscript(
                p, len, i, &subscript_after, &subscript_start))
          *features |= SHELL_FEAT_ARRAY;
        i = (uint32_t)after;
        continue;
      }
    }

    // Arithmetic expansions are opaque source units. Recurse into their
    // physical content range so a continuation inside either opener cannot
    // turn the following `(` into an ordinary command group.
    if (c == '$' && shell_source_dollar_arithmetic_open(p, len, i, NULL)) {
      size_t content_start = 0, content_length = 0, arithmetic_after = 0;
      if (shell_source_arithmetic_content(p, len, i, &content_start,
                                          &content_length, &arithmetic_after)) {
        *features |= SHELL_FEAT_ARITH;
        bool has_array = shell_tokenizer_arithmetic_has_array_semantics(
            p + content_start, content_length);
        if (has_array)
          *features |= SHELL_FEAT_ARRAY;
        size_t first = content_start;
        size_t content_end = content_start + content_length;
        while (first < content_end) {
          size_t continued =
              shell_source_skip_escaped_line_endings(p, content_end, first);
          if (continued != first) {
            first = continued;
            continue;
          }
          if (!shell_source_space((unsigned char)p[first]))
            break;
          SHELL_SOURCE_WORD_SCAN(1);
          if (shell_source_work_exhausted())
            return;
          first++;
        }
        if (!has_array && first < content_end &&
            (shell_ascii_alpha((unsigned char)p[first]) || p[first] == '_'))
          *features |= SHELL_FEAT_VARS;
        if (content_length != 0)
          detect_arithmetic_features(p, content_start,
                                     content_start + content_length, features);
        i = (uint32_t)arithmetic_after;
        continue;
      }
      /* A failed arithmetic frame may be a command substitution. */
      bool arithmetic;
      if (shell_source_frame_dollar_parens(p, len, i, &arithmetic_after,
                                           &arithmetic) &&
          !arithmetic) {
        size_t open;
        if (shell_source_dollar_parentheses_open(p, len, i, &open)) {
          *features |= SHELL_FEAT_SUBSHELL;
          detect_features(p, (uint32_t)(open + 1),
                          (uint32_t)(arithmetic_after - open - 2), features,
                          true, FAST_FEATURE_COMMAND_BODY);
          i = (uint32_t)arithmetic_after;
          continue;
        }
      }
      *features |= SHELL_FEAT_ARITH;
      i++;
      continue;
    }
    if (in_double_quotes && (c == '$' || c == '`')) {
      bool recognized = false;
      size_t after = 0;
      if (shell_source_skip_double_quote_expansion(p, len, i, &recognized,
                                                   &after) &&
          recognized) {
        size_t content_start = i + 1;
        if (c == '`') {
          *features |= SHELL_FEAT_SUBSHELL;
          detect_backtick_file_substitution_feature(p, after, i, true,
                                                    features);
        } else if (shell_source_logical_next_is(p, len, i, '{', NULL)) {
          *features |= SHELL_FEAT_VARS;
          /* Revisit the parameter as its own unquoted syntactic scope. This
           * preserves array-subscript detection as well as nested features,
           * without letting its quotes alter the enclosing quote state. */
          detect_features(p, i, (uint32_t)(after - i), features, true,
                          FAST_FEATURE_WORD);
          i = (uint32_t)after;
          continue;
        } else {
          *features |= SHELL_FEAT_SUBSHELL;
          content_start = shell_source_logical_following(p, len, i) + 1;
          detect_file_substitution_feature(p, after - 1, content_start,
                                           features);
        }
        if (after > content_start + 1)
          detect_features(p, (uint32_t)content_start,
                          (uint32_t)(after - content_start - 1), features, true,
                          FAST_FEATURE_COMMAND_BODY);
        i = (uint32_t)after;
        continue;
      }
    }
    // Grammar-only syntax is literal inside double quotes. Parameter, command,
    // and arithmetic expansions below intentionally remain visible there.
    if (!in_double_quotes && shell_identifier_start(c)) {
      size_t after = 0, subscript_start = 0, subscript_after = 0;
      size_t value_start = 0, value_after = 0;
      /* Probe assignment syntax only at a lexical assignment start, never at
       * every suffix of a long identifier. The context advances monotonically.
       */
      if (command_context && fast_array_assignment_at(&array_context, i) &&
          skip_array_assignment(p, len, i, &after, &subscript_start,
                                &subscript_after, &value_start, &value_after)) {
        *features |= SHELL_FEAT_ARRAY;
        if (subscript_after > subscript_start + 1)
          /* Indexed/associative subscript punctuation is not a shell list.
           * Inspect its expansions without inventing operators or patterns. */
          detect_expansion_features(p + subscript_start + 1,
                                    subscript_after - subscript_start - 2,
                                    false, false, features, false);
        if (after < len) {
          /* Both array forms can have adjacent assignment-value fragments. */
          size_t end;
          if (shell_source_skip_complete_shell_word(p, len, after, &end))
            pathname_suppressed_until = end;
        }
        if (value_after > value_start)
          detect_features(p, (uint32_t)value_start,
                          (uint32_t)(value_after - value_start), features, true,
                          FAST_FEATURE_ARRAY_VALUE);
        i = (uint32_t)after;
        continue;
      }
      /* A contextual subscript can own otherwise separating punctuation.
       * Use the lexer's bounded token and retain both pattern kinds. Plain
       * argument brackets need no contextual array framing. */
      size_t word_open = 0, word_after = 0;
      if (fast_lexical_token_at(&array_context, i) &&
          shell_source_word_subscript_with_separators(
              p, array_context.token.position + array_context.token.length, i,
              &word_open, &word_after)) {
        if (!suppress_word_patterns && i >= pathname_suppressed_until) {
          unsigned kinds = shell_source_word_glob_kinds(p + i, word_after - i);
          if (kinds & SHELL_SOURCE_GLOB_PLAIN)
            *features |= SHELL_FEAT_GLOBS;
          if (kinds & SHELL_SOURCE_GLOB_EXTENDED)
            *features |= SHELL_FEAT_EXTGLOB;
        }
        if (word_after > word_open + 1)
          detect_expansion_features(p + word_open + 1,
                                    word_after - word_open - 2, false, false,
                                    features, false);
        i = (uint32_t)word_after;
        continue;
      }
    }
    /* Duplication and clobber redirects own their second punctuation byte,
     * including across escaped line endings. Neither is a list operator. */
    size_t duplication = 0;
    if (command_context && !in_double_quotes && (c == '<' || c == '>') &&
        (shell_source_logical_next_is(p, len, i, '&', &duplication) ||
         (c == '>' &&
          shell_source_logical_next_is(p, len, i, '|', &duplication)))) {
      i = (uint32_t)duplication + 1;
      continue;
    }
    size_t combined_redirect = 0;
    if (command_context && !in_double_quotes && c == '&' &&
        shell_source_logical_next_is(p, len, i, '>', &combined_redirect)) {
      *features |= SHELL_FEAT_COMBINED_REDIRECT;
      size_t after = combined_redirect + 1;
      size_t append = 0;
      if (shell_source_logical_next_is(p, len, combined_redirect, '>', &append))
        after = append + 1;
      i = (uint32_t)after;
      continue;
    }
    if (!in_double_quotes && c == '$' &&
        shell_source_logical_next_is(p, len, i, '\'', NULL)) {
      *features |= SHELL_FEAT_ANSI_C_QUOTE;
      size_t after = 0;
      if (shell_source_skip_complete_ansi_c_quote(p, len, i, &after)) {
        i = (uint32_t)after;
        continue;
      }
    }
    if (!in_double_quotes &&
        (c == '?' || c == '*' || c == '+' || c == '@' || c == '!')) {
      size_t extglob_after = 0;
      if (shell_source_skip_extglob(p, len, i, &extglob_after)) {
        /* Scalar assignment values suppress pathname expansion, but
         * substitutions within them still have their own command context. */
        if (context != FAST_FEATURE_CASE_SELECTOR &&
            i >= pathname_suppressed_until &&
            (!suppress_word_patterns ||
             !(*features & FAST_FEATURE_ACTIVE_PATTERNS_ONLY)))
          *features |= SHELL_FEAT_EXTGLOB;
        detect_expansion_features(p + i, extglob_after - i, false, false,
                                  features, false);
        i = (uint32_t)extglob_after;
        continue;
      }
      /* A diagnostic unfinished pattern owns its remaining source. Its
       * internal punctuation is not a command group or pipeline. */
      if (shell_source_extglob_unfinished(p, len, i)) {
        if (context != FAST_FEATURE_CASE_SELECTOR &&
            i >= pathname_suppressed_until &&
            (!suppress_word_patterns ||
             !(*features & FAST_FEATURE_ACTIVE_PATTERNS_ONLY)))
          *features |= SHELL_FEAT_EXTGLOB;
        detect_expansion_features(p + i, len - i, false, false, features,
                                  false);
        break;
      }
    }
    if (command_context && !in_double_quotes && c == '{') {
      size_t operator_position = 0;
      if (fast_lexical_token_at(&array_context, i) &&
          shell_token_type_is_redirection(array_context.token.type) &&
          shell_source_parse_named_fd_redirect_at_word_start(
              p, i, len, &operator_position))
        *features |= SHELL_FEAT_NAMED_FD;
    }
    size_t process_open = 0;
    if (!in_double_quotes && (c == '<' || c == '>') &&
        shell_source_process_substitution_open(p, len, i, &process_open)) {
      *features |= SHELL_FEAT_PROCESS_SUB;
      size_t after = 0;
      if (shell_source_find_balanced_parentheses(p, len, process_open,
                                                 &after)) {
        if (after > process_open + 1)
          detect_features(p, (uint32_t)process_open + 1,
                          (uint32_t)(after - process_open - 2), features, true,
                          FAST_FEATURE_COMMAND_BODY);
        i = (uint32_t)after;
        continue;
      }
      /* Syntax validation owns the incomplete opener. Feature discovery must
       * still advance past it instead of retrying the same `<(` or `>(`
       * indefinitely on diagnostic input. */
      i = (uint32_t)process_open + 1;
      continue;
    }
    bool arithmetic_paren =
        i > 1 && p[i - 1] == '(' && (p[i - 2] == '$' || p[i - 2] == '(');
    if (command_context && !in_double_quotes && c == '(' && !arithmetic_paren &&
        !(i > 0 && (p[i - 1] == '$' || p[i - 1] == '<' || p[i - 1] == '>')) &&
        !(fast_lexical_token_at(&array_context, i) &&
          array_context.token_noncommand_paren))
      *features |= SHELL_FEAT_GROUP;
    /* A brace opens a group only at a command position, which the lexer
     * decides: in `echo {a,b}` it is word text. Group depth in the result
     * metadata does not see groups nested in executable substitutions, so a
     * body walk reports them here. */
    if (!in_double_quotes && c == '{' && context == FAST_FEATURE_COMMAND_BODY &&
        fast_lexical_token_at(&array_context, i) &&
        array_context.token.type == SHELL_TOKEN_GROUP_START)
      *features |= SHELL_FEAT_GROUP;
    switch (c) {
    case '$':
      // Variables expand in double quotes
      {
        size_t next_position = shell_source_logical_following(p, len, i);
        if (next_position < len) {
          char next = p[next_position];
          if (next == '(') {
            *features |= SHELL_FEAT_SUBSHELL;
            size_t after = 0;
            if (shell_source_find_balanced_parentheses(p, len, next_position,
                                                       &after)) {
              detect_file_substitution_feature(p, after - 1, next_position + 1,
                                               features);
              if (after > next_position + 1)
                detect_features(p, (uint32_t)next_position + 1,
                                (uint32_t)(after - next_position - 2), features,
                                true, FAST_FEATURE_COMMAND_BODY);
              i = (uint32_t)after;
              continue;
            }
          } else if (next == '`') {
            *features |= SHELL_FEAT_SUBSHELL;
          } else if (next == '{') {
            *features |= SHELL_FEAT_VARS;
            size_t after = 0, subscript_start = 0;
            if (shell_source_find_parameter_array_subscript(p, len, i, &after,
                                                            &subscript_start)) {
              *features |= SHELL_FEAT_ARRAY;
              if (after > subscript_start + 1)
                detect_features(p, (uint32_t)subscript_start + 1,
                                (uint32_t)(after - subscript_start - 2),
                                features, true, FAST_FEATURE_WORD);
              i = (uint32_t)after;
              continue;
            }
          } else if (shell_ascii_digit((unsigned char)next) || next == '#' ||
                     next == '?' || next == '$' || next == '!' || next == '@' ||
                     next == '*' || next == '-') {
            *features |= SHELL_FEAT_VARS;
            /* A special parameter owns its name byte. Resume after it so `?`
             * and `*` are not read again as pathname patterns. */
            i = (uint32_t)next_position + 1;
            continue;
          } else if (shell_ascii_alpha((unsigned char)next) || next == '_') {
            *features |= SHELL_FEAT_VARS;
          }
        }
      }
      break;
    case '`':
      *features |= SHELL_FEAT_SUBSHELL;
      {
        size_t after = 0;
        if (shell_source_skip_complete_backtick(p, len, i, &after)) {
          detect_backtick_file_substitution_feature(p, after, i,
                                                    in_double_quotes, features);
          if (after > i + 2)
            detect_features(p, i + 1, (uint32_t)(after - i - 2), features, true,
                            FAST_FEATURE_COMMAND_BODY);
          i = (uint32_t)after;
          continue;
        }
      }
      break;
    case '&':
      if (command_context && !in_double_quotes) {
        // `&&` is one operator, including across escaped line endings, so
        // neither of its bytes is a background operator.
        size_t after = 0;
        if (shell_source_match_logical_punctuation(p, len, i, "&&", &after)) {
          i = (uint32_t)after;
          continue;
        }
        *features |= SHELL_FEAT_BACKGROUND;
      }
      break;
    case '*':
    case '?':
      // Globs do NOT expand in double quotes
      if (!in_double_quotes && !suppress_word_patterns &&
          i >= pathname_suppressed_until) {
        *features |= SHELL_FEAT_GLOBS;
      }
      break;
    case '[':
      // Globs do NOT expand in double quotes, nor in a `[[ ]]` operand, where
      // a pattern is matched rather than expanded. A bracket is a pattern
      // only with a closing bracket in the same word, so `echo [` and the `[`
      // test command are not globs. A failed probe has examined its word, so
      // no opener inside that span repeats it.
      if (!in_double_quotes && !suppress_word_patterns &&
          !(*features & SHELL_FEAT_GLOBS) && i >= bracket_examined &&
          i >= pathname_suppressed_until) {
        shell_source_glob_probe_t probe =
            shell_source_probe_glob_bracket(p, len, i);
        bracket_examined = probe.after;
        if (probe.complete)
          *features |= SHELL_FEAT_GLOBS;
      }
      break;
    default:
      break;
    }

    i++;
  }
}

/* Read reserved-word roles from the lexer. Framing case headers keeps their
 * selector and patterns out of the command-body walk. Executable substitutions
 * have their own feature walk. The raw iterator also describes unfinished
 * constructs in diagnostic ranges. */
static SHELL_NONNULL(1, 4) bool detect_control_features(
    const char *cmd, uint32_t start, uint32_t len, uint32_t *features,
    bool allow_initial_time) {
  const char *input = cmd + start;
  for (unsigned pass = 0; pass < 2; ++pass) {
    bool structured = pass == 0;
    shell_tokenizer_state_t state;
    shell_tokenizer_init_prechecked(&state, input, len);
    if (!allow_initial_time)
      state.lexical_prefix &= (uint8_t)~LEXICAL_TIME_MASK;
    shell_tokenizer_case_cursor_t cases = {.enabled = structured};
    uint32_t found = 0;
    shell_token_t token;
    for (;;) {
      bool have_token =
          structured ? shell_tokenizer_next_case_structured(&state, &cases,
                                                            &token, NULL)
                     : shell_tokenizer_next_unstructured(&state, &token);
      if (!have_token)
        break;
      if (state.loop_depth)
        found |= SHELL_FEAT_LOOPS;
      if (state.if_depth)
        found |= SHELL_FEAT_IF | SHELL_FEAT_GROUP;
      if (token.type == SHELL_TOKEN_CONDITIONAL_COMMAND)
        found |= SHELL_FEAT_CONDITIONALS;
      if (!structured && state.case_depth)
        found |= SHELL_FEAT_CASE;
    }
    if (structured && (cases.failed || cases.depth))
      continue;
    if (cases.saw_case)
      found |= SHELL_FEAT_CASE | SHELL_FEAT_GROUP;
    *features |= found;
    return cases.saw_case;
  }
  return false;
}

/* Deferred bodies and declaration operators have the same source order.
 * Merge only into retained declaration ranges, in one monotonic sweep; a
 * truncated parse need not have retained a later document's declaration. */
static SHELL_NONNULL(1, 2) void merge_heredoc_features(
    shell_parse_result_t *result, const shell_heredoc_body_span_t *bodies,
    uint32_t body_count) {
  uint32_t range = 0;
  for (uint32_t h = 0; h < body_count; h++) {
    uint32_t position = bodies[h].operator_position;
    while (range < result->count &&
           result->cmds[range].start + result->cmds[range].len <= position)
      range++;
    if (range == result->count)
      break;
    if (result->cmds[range].start <= position)
      result->cmds[range].features |= bodies[h].features;
  }
}

/* Body records are sorted by declaration offset. Their data spans may lie
 * much later in the source; ownership is determined by the operator. */
static SHELL_NONNULL(1) uint32_t
    heredoc_features_between(const shell_heredoc_body_span_t *bodies,
                             uint32_t body_count, uint32_t start,
                             uint32_t end) {
  uint32_t lo = 0, hi = body_count;
  while (lo < hi) {
    SHELL_SOURCE_PREFIX_SCAN(1);
    uint32_t mid = lo + (hi - lo) / 2;
    if (bodies[mid].operator_position < start)
      lo = mid + 1;
    else
      hi = mid;
  }
  uint32_t features = 0;
  for (; lo < body_count && bodies[lo].operator_position < end; ++lo) {
    SHELL_SOURCE_PREFIX_SCAN(1);
    features |= bodies[lo].features;
  }
  return features;
}

/* Complete metadata that depends on the full set of recorded ranges. This is
 * also used on truncation so retained ranges have the same metadata as they
 * would in an otherwise identical complete parse. */
static SHELL_NONNULL(1, 3, 4, 6) void normalize_result_metadata(
    const char *cmd, size_t cmd_len, shell_parse_result_t *result,
    const shell_heredoc_body_span_t *bodies, uint32_t body_count,
    const bool *compound_background) {
  shell_execution_map_t execution;
  shell_execution_map_build(cmd, cmd_len, result, &execution);
  merge_heredoc_features(result, bodies, body_count);
  for (uint32_t i = 0; i < result->count; i++) {
    /* A document suffix remains ordinary argument syntax. */
    if (execution.owner[i] == i && execution.stage[i]) {
      shell_tokenizer_state_t lexer;
      shell_tokenizer_init_prechecked(&lexer, cmd + result->cmds[i].start,
                                      result->cmds[i].len);
      shell_token_t token;
      if (shell_tokenizer_next_unstructured(&lexer, &token)) {
        if (token.type == SHELL_TOKEN_ARITHMETIC_COMMAND) {
          result->cmds[i].kind = SHELL_COMMAND_ARITHMETIC;
          result->cmds[i].features |= SHELL_FEAT_ARITH;
        } else if (token.type == SHELL_TOKEN_CONDITIONAL_COMMAND) {
          result->cmds[i].kind = SHELL_COMMAND_CONDITIONAL;
          result->cmds[i].features |= SHELL_FEAT_CONDITIONALS;
        }
      }
    }
    if (result->cmds[i].type == SHELL_TYPE_SIMPLE &&
        (result->cmds[i].features & SHELL_FEAT_SUBSHELL)) {
      result->cmds[i].type = SHELL_TYPE_SUBSTITUTION;
    }
    if (result->cmds[i].type == SHELL_TYPE_PIPELINE &&
        result->cmds[i].pipe_input_mode == SHELL_PIPE_MODE_NONE)
      result->cmds[i].pipe_input_mode = SHELL_PIPE_MODE_STDOUT;
  }

  for (uint32_t i = 0; i < result->group_count; i++) {
    shell_group_t *group = &result->groups[i];
    if (!group->end)
      continue;
    group->features |= SHELL_FEAT_GROUP;
    uint32_t tail_end = (uint32_t)execution.pipeline.group_tail[i].redirect_end;
    if (tail_end > group->end) {
      detect_features(cmd, group->end, tail_end - group->end, &group->features,
                      false, FAST_FEATURE_COMMAND_TAIL);
      /* The redirect list belongs to this completed compound even when the
       * bounded range table has no slot for one of its declarations. Body
       * spans are ordered by declaration offset, not by their deferred data
       * position. Locate this tail's bodies directly from its source span. */
      group->features |=
          heredoc_features_between(bodies, body_count, group->end, tail_end);
    }
    if (group->kind == SHELL_GROUP_IF)
      group->features |= SHELL_FEAT_IF;
    if (execution.pipeline.group_connector[i] == SHELL_TYPE_PIPELINE ||
        execution.pipeline.group_tail[i].has_pipeline)
      group->features |= SHELL_FEAT_PIPELINE;
    if (execution.pipeline.group_successor[i] == SHELL_TYPE_BACKGROUND)
      group->features |= SHELL_FEAT_BACKGROUND;
  }
  for (uint32_t i = 0; i < result->count; i++) {
    if (result->cmds[i].group_depth > 0)
      result->cmds[i].features |= SHELL_FEAT_GROUP;
    if (result->cmds[i].group_kinds & SHELL_GROUP_CASE)
      result->cmds[i].features |= SHELL_FEAT_CASE;
    if (result->cmds[i].pipe_input_mode != SHELL_PIPE_MODE_NONE)
      result->cmds[i].features |= SHELL_FEAT_PIPELINE;
    if (execution.owner[i] == i && execution.stage[i]) {
      uint32_t cursor = i + 1;
      uint32_t end = execution.end[i];
      shell_pipeline_stage_t stage;
      if (shell_pipeline_next(
              cmd, cmd_len, result, &execution.pipeline,
              shell_pipeline_range_limit(result, &execution.pipeline, i),
              &cursor, &end, &stage)) {
        result->cmds[i].features |= SHELL_FEAT_PIPELINE;
        if (stage.range != UINT32_MAX)
          result->cmds[stage.range].features |= SHELL_FEAT_PIPELINE;
        /* A pipeline ending in an empty compound has no final command
         * range to carry its background connector. Keep that connector on
         * the preceding real pipeline member, not on an unrelated range. */
        uint32_t limit =
            shell_pipeline_range_limit(result, &execution.pipeline, i);
        while (stage.group && stage.range == UINT32_MAX) {
          if (stage.group->features & SHELL_FEAT_BACKGROUND) {
            result->cmds[i].features |= SHELL_FEAT_BACKGROUND;
            break;
          }
          if (!shell_pipeline_next(cmd, cmd_len, result, &execution.pipeline,
                                   limit, &cursor, &end, &stage))
            break;
        }
      }
    }
    /* The lexical connector sweep sees the full source even if the bounded
     * range table stops before a resumed document argument or right-hand
     * pipeline member. Keep the known outgoing relation on its retained
     * stage rather than requiring the missing range to establish it. */
    if ((result->status & SHELL_STATUS_TRUNCATED) && execution.owner[i] == i &&
        execution.stage[i]) {
      if (execution.pipeline.range_successor[i] == SHELL_TYPE_PIPELINE)
        result->cmds[i].features |= SHELL_FEAT_PIPELINE;
      if (execution.pipeline.range_successor[i] == SHELL_TYPE_BACKGROUND)
        result->cmds[i].features |= SHELL_FEAT_BACKGROUND;
    }
    if (execution.pipeline.local_background[i])
      result->cmds[i].features |= SHELL_FEAT_BACKGROUND;
  }
  /* A retained stage can extend beyond the range table through redirects
   * or resumed argv. Scan the omitted fragments up to the lexical stage
   * boundary for command-wide background syntax. */
  if ((result->status & SHELL_STATUS_TRUNCATED) && result->count) {
    uint32_t last = result->count - 1;
    uint32_t root = execution.owner[last];
    uint32_t start = result->cmds[last].start + result->cmds[last].len;
    uint32_t end = execution.end[root];
    if (execution.pipeline.last_stage_end > end)
      end = execution.pipeline.last_stage_end;
    if (execution.stage[root] && start < end &&
        !(result->cmds[root].features & SHELL_FEAT_BACKGROUND)) {
      uint32_t features =
          heredoc_features_between(bodies, body_count, start, end);
      if (!(features & SHELL_FEAT_BACKGROUND))
        detect_features(cmd, start, end - start, &features, false,
                        FAST_FEATURE_COMMAND_TAIL);
      result->cmds[root].features |= features & SHELL_FEAT_BACKGROUND;
    }
  }
  for (uint32_t root = 0; root < result->count; root++) {
    if (execution.owner[root] != root || !execution.stage[root])
      continue;
    bool backgrounded = shell_execution_backgrounded(result, &execution, root);
    for (uint32_t member = root;
         member < result->count && execution.owner[member] == root; member++) {
      result->cmds[member].features |=
          result->cmds[root].features & SHELL_FEAT_PIPELINE;
      if (backgrounded)
        result->cmds[member].features |= SHELL_FEAT_BACKGROUND;
    }
  }
  /* The flattened view carries the compound's outgoing `&` on its final
   * record. This is not a feature of that record's own simple stage. Add
   * the projection only after merging command-local document fragments;
   * otherwise an outer connector leaks backward to earlier body fragments
   * and the same retained range changes when the capacity is increased. */
  for (uint32_t i = 0; i < result->count; ++i)
    if (compound_background[i])
      result->cmds[i].features |= SHELL_FEAT_BACKGROUND;
}

/* A flattened range that begins a compound can represent that compound as an
 * outer pipeline member. The prebuilt index selects its outermost descriptor,
 * so modifier metadata belongs to the GROUP rather than its first inner word.
 */
static void apply_pipeline_modifiers(shell_parse_result_t *result,
                                     const shell_pipeline_stage_t *stage,
                                     uint32_t negation_count,
                                     shell_pipeline_time_mode_t time_mode) {
  if (stage->group) {
    shell_group_t *group = &result->groups[stage->group - result->groups];
    if (negation_count != 0) {
      group->modifiers |= SHELL_CMD_MOD_PIPE_NEGATED;
      group->pipeline_negation_count = negation_count;
    }
    if (time_mode != SHELL_PIPE_TIME_NONE) {
      group->modifiers |= SHELL_CMD_MOD_PIPE_TIMED;
      group->pipeline_time_mode = (uint8_t)time_mode;
    }
    return;
  }

  shell_range_t *range = &result->cmds[stage->range];
  if (negation_count != 0) {
    range->modifiers |= SHELL_CMD_MOD_PIPE_NEGATED;
    range->pipeline_negation_count = negation_count;
  }
  if (time_mode != SHELL_PIPE_TIME_NONE) {
    range->modifiers |= SHELL_CMD_MOD_PIPE_TIMED;
    range->pipeline_time_mode = (uint8_t)time_mode;
  }
}

/* Propagate one outer pipeline's modifiers through flattened ranges. A
 * compound member owns all of its enclosed ranges and any trailing redirect
 * list, so jump over that complete member before looking for the next pipe
 * stage. */
static void propagate_pipeline_modifiers(const char *cmd, size_t cmd_len,
                                         shell_parse_result_t *result,
                                         const shell_pipeline_index_t *index,
                                         uint32_t member, uint32_t member_limit,
                                         uint32_t end, uint32_t negation_count,
                                         shell_pipeline_time_mode_t time_mode) {
  shell_pipeline_stage_t stage;
  while (shell_pipeline_next(cmd, cmd_len, result, index, member_limit, &member,
                             &end, &stage))
    apply_pipeline_modifiers(result, &stage, negation_count, time_mode);
}

/* `!` is a reserved pipeline modifier, not an executable command word. The
 * range tokenizer keeps it inside the first range so it never becomes a
 * generic separator; remove that prefix here and attach one explicit modifier
 * to every range in the syntactic pipeline. */
static bool normalize_pipeline_modifiers(const char *cmd, size_t cmd_len,
                                         shell_parse_result_t *result) {
  /* Inline documents split one simple command into several lexical ranges.
   * Build stage ownership before stripping any modifier-looking words: `time`
   * and `!` after a leading << / <<< redirect are ordinary command words, and
   * removing them here would make the later ownership pass see a phantom
   * command boundary. */
  shell_execution_map_t execution;
  shell_execution_map_build(cmd, cmd_len, result, &execution);

  /* Redirect-only stages have no word range from which to strip `!`.  The
   * marker records the modifier directly; propagate it through its pipeline
   * just as a word-bearing first stage would. */
  for (uint32_t i = 0; i < result->count; i++) {
    shell_range_t *first = &result->cmds[i];
    if ((first->modifiers &
         (SHELL_CMD_MOD_PIPE_NEGATED | SHELL_CMD_MOD_PIPE_TIMED)) == 0)
      continue;
    if ((first->modifiers & SHELL_CMD_MOD_PIPE_NEGATED) != 0 &&
        first->pipeline_negation_count == 0)
      return false;
    if (execution.pipeline.range_connector[i] == SHELL_TYPE_PIPELINE)
      continue;
    propagate_pipeline_modifiers(
        cmd, cmd_len, result, &execution.pipeline, i + 1,
        shell_pipeline_range_limit(result, &execution.pipeline, i),
        first->start + first->len,
        (first->modifiers & SHELL_CMD_MOD_PIPE_NEGATED) != 0
            ? first->pipeline_negation_count
            : 0,
        (first->modifiers & SHELL_CMD_MOD_PIPE_TIMED) != 0
            ? (shell_pipeline_time_mode_t)first->pipeline_time_mode
            : SHELL_PIPE_TIME_NONE);
  }
  for (uint32_t i = 0; i < result->count; i++) {
    shell_range_t *first = &result->cmds[i];
    if (execution.owner[i] != i)
      continue;
    uint32_t offset = 0;
    while (offset < first->len &&
           shell_source_space((unsigned char)cmd[first->start + offset]))
      offset++;
    if (offset >= first->len)
      continue;
    uint32_t range_end = first->start + first->len;
    uint32_t stage_end = execution.end[i];
    shell_source_pipeline_prefix_t prefix = shell_source_parse_pipeline_prefix(
        cmd, first->start + offset, stage_end);
    uint32_t stage_start = (uint32_t)prefix.stage_start;
    if (!prefix.valid)
      return false;
    if (!prefix.has_modifier) {
      /* `!literal` is an ordinary command word, while a delimited but
       * incomplete negator is malformed source. */
      if (cmd[first->start + offset] == '!' &&
          (first->start + offset + 1 == range_end ||
           shell_source_space((unsigned char)cmd[first->start + offset + 1])))
        return false;
      continue;
    }
    /* Reserved modifiers begin a pipeline, never a later stage. `cmd | ! x`
     * and `cmd | time x` execute no supported modifier in that position. */
    /* The connector belongs to the range's local list. An enclosing
     * compound can start at the same flattened index, especially when an
     * earlier stage is an empty case; that does not make this a first stage. */
    if (execution.pipeline.range_connector[i] == SHELL_TYPE_PIPELINE) {
      if (prefix.time_mode != SHELL_PIPE_TIME_NONE)
        continue;
      return false;
    }
    if (stage_start == stage_end && prefix.ends_with_negator &&
        prefix.time_mode == SHELL_PIPE_TIME_NONE)
      return false;
    /* Preserve a nonempty source span for Bash's valid empty timed pipeline.
     * The allocating processor will retain its syntax tokens and zero argv. */
    if (stage_start != stage_end) {
      /* Document prefixes are attached to their document by the scanner.
       * Never reinterpret a prefix-only fragment as empty timing merely
       * because its execution stage continues in another lexical range. */
      if (stage_start >= range_end)
        return false;
      first->len = range_end - stage_start;
      first->start = stage_start;
    }
    if (prefix.negation_count != 0) {
      first->modifiers |= SHELL_CMD_MOD_PIPE_NEGATED;
      first->pipeline_negation_count = prefix.negation_count;
    }
    if (prefix.time_mode != SHELL_PIPE_TIME_NONE) {
      first->modifiers |= SHELL_CMD_MOD_PIPE_TIMED;
      first->pipeline_time_mode = (uint8_t)prefix.time_mode;
      first->pipeline_time_direct = true;
    }
    uint32_t member_limit =
        shell_pipeline_range_limit(result, &execution.pipeline, i);
    propagate_pipeline_modifiers(cmd, cmd_len, result, &execution.pipeline,
                                 i + 1, member_limit, first->start + first->len,
                                 prefix.negation_count, prefix.time_mode);
  }

  /* A group opener removes its delimiter and prefix from the inner command
   * range, so `! { list; } | cmd` has no range beginning with `!`. Retain the
   * modifier on the GROUP descriptor and apply it to later pipe stages. */
  for (uint32_t group_index = 0; group_index < result->group_count;
       group_index++) {
    shell_group_t *group = &result->groups[group_index];
    /* An unfinished descriptor has no source endpoint from which to walk
     * the outer pipeline. In particular, zero is not its closing offset. */
    if (!group->end || (group->modifiers & (SHELL_CMD_MOD_PIPE_NEGATED |
                                            SHELL_CMD_MOD_PIPE_TIMED)) == 0)
      continue;
    if ((group->modifiers & SHELL_CMD_MOD_PIPE_NEGATED) != 0 &&
        group->pipeline_negation_count == 0)
      group->pipeline_negation_count = 1;
    uint32_t member_limit = result->count;
    if (group->parent != UINT16_MAX && group->parent < result->group_count) {
      const shell_group_t *parent = &result->groups[group->parent];
      /* The scanner stops at the range limit before closing the parent.
       * Its retained body extends to the end of the range table, not to
       * the zero-initialized command_count of its unfinished descriptor. */
      if (parent->end)
        member_limit = (uint32_t)parent->first_command + parent->command_count;
    }
    propagate_pipeline_modifiers(
        cmd, cmd_len, result, &execution.pipeline,
        (uint32_t)group->first_command + group->command_count, member_limit,
        group->end,
        (group->modifiers & SHELL_CMD_MOD_PIPE_NEGATED) != 0
            ? group->pipeline_negation_count
            : 0,
        (group->modifiers & SHELL_CMD_MOD_PIPE_TIMED) != 0
            ? (shell_pipeline_time_mode_t)group->pipeline_time_mode
            : SHELL_PIPE_TIME_NONE);
  }
  return true;
}

/* Comment scanning records the first comment that belongs to the current
 * candidate subcommand. A comment may begin at that range's first byte (for
 * example after a newline or semicolon), in which case it contributes no
 * executable range. Keep every emission path on the same boundary rule so
 * feature detection never sees comment text as shell syntax. */
static uint32_t range_end_before_comment(uint32_t start, uint32_t end,
                                         uint32_t comment_start) {
  return comment_start != UINT32_MAX && comment_start >= start &&
                 comment_start < end
             ? comment_start
             : end;
}

/* Group descriptors are emitted in opening order. An unfinished group owns
 * all following descriptors, even when some descendants have closed. Keep
 * only the complete prefix, including its case clauses. Ranges remain useful
 * diagnostic records without requiring a complete enclosing group. */
static void discard_open_group_suffix(shell_parse_result_t *result) {
  for (uint32_t g = 0; g < result->group_count; ++g) {
    if (result->groups[g].end != 0)
      continue;
    uint32_t start = result->groups[g].start;
    result->group_count = g;
    while (result->case_clause_count &&
           result->case_clauses[result->case_clause_count - 1].start >= start)
      result->case_clause_count--;
    break;
  }
}

/**
 * Fast shell command parser - zero-copy, bounded
 */
static shell_error_t shell_parse_fast_impl(const char *cmd, size_t cmd_len,
                                           const shell_limits_t *limits,
                                           shell_parse_result_t *result,
                                           bool prevalidated) {
  // Initialize result, so every return leaves it readable.
  memset(result, 0, sizeof(shell_parse_result_t));

  /* Ranges store byte offsets in uint32_t, so larger inputs are not
   * representable by this API.  Reject before any traversal can narrow a
   * position or range length. */
  if (cmd_len > UINT32_MAX || cmd_len == 0) {
    result->status = SHELL_STATUS_ERROR;
    return SHELL_EINPUT;
  }

  // Use default limits if not provided
  shell_limits_t local_limits;
  if (!limits) {
    local_limits = SHELL_LIMITS_DEFAULT;
    limits = &local_limits;
  }

  /* Whole-source syntax validation owns the byte-domain check as well. It
   * checks every byte before any lexical path can skip or reinterpret it,
   * and before bounded range/group collection can stop. A malformed suffix
   * must never become a valid truncated prefix. Nested consumers reuse the
   * established byte-domain guarantee within this source operation. */
  if (!prevalidated) {
    shell_error_t syntax =
        shell_tokenizer_syntax_status(cmd, cmd_len, limits->strict_mode);
    if (syntax != SHELL_OK) {
      result->status =
          syntax == SHELL_ETRUNC ? SHELL_STATUS_TRUNCATED : SHELL_STATUS_ERROR;
      return syntax;
    }
  }

  /* The fast parser preserves lexical ranges for control compounds so the
   * higher-level semantic boundary can report them as unsupported syntax.
   * In particular, a `case` pattern closes with `)`, which is not a subshell
   * delimiter. Do not mistake that token for an unmatched parenthesized
   * group while scanning a source that the control classifier already owns. */
  bool has_unsupported_control =
      !prevalidated && shell_tokenizer_has_unsupported_control(cmd, cmd_len);
  bool collect_case = prevalidated || limits->strict_mode;
  bool case_structure_checked = collect_case;

  uint32_t max_cmds = limits->max_subcommands;
  if (max_cmds > SHELL_MAX_SUBCOMMANDS) {
    max_cmds = SHELL_MAX_SUBCOMMANDS;
  }

  shell_heredoc_body_span_t heredoc_bodies[SHELL_MAX_SUBCOMMANDS];
  uint32_t heredoc_body_count = 0;
  if (!shell_tokenizer_collect_heredoc_body_spans(
          cmd, (uint32_t)cmd_len, heredoc_bodies, SHELL_MAX_SUBCOMMANDS,
          &heredoc_body_count, true, 0, NULL)) {
    shell_error_t resource = shell_source_resource_error();
    if (resource != SHELL_OK)
      return resource;
    /* Keep completed bodies even on the tolerant diagnostic path. */
  }
  uint32_t next_heredoc_body = 0;
  fast_array_context_t documents = {
      .prefix = shell_pipeline_prefix_state_initial(true),
      .command_start = true,
      .prefix_open = true,
  };
  shell_tokenizer_init_prechecked(&documents.state, cmd, cmd_len);

  /* The `if` list being read: per group, the section its keywords moved it to.
   * A range or group takes the section of its immediately enclosing group when
   * that is an `if`. */
  uint8_t if_role[SHELL_MAX_GROUPS] = {0};
  uint8_t if_arm[SHELL_MAX_GROUPS] = {0};
  uint16_t if_group_depth = 0;
  uint16_t case_group_depth = 0;
  bool retained_case = false;
  uint16_t last_case_clause[SHELL_MAX_GROUPS];
  bool case_body[SHELL_MAX_GROUPS] = {false};
  uint16_t group_descriptor_depth = 0;
  uint16_t group_descriptor_stack[SHELL_MAX_GROUPS];
#define CURRENT_SECTION(role_out, arm_out)                                     \
  do {                                                                         \
    uint16_t _top = group_descriptor_depth                                     \
                        ? group_descriptor_stack[group_descriptor_depth - 1]   \
                        : UINT16_MAX;                                          \
    bool _in_if =                                                              \
        _top != UINT16_MAX && result->groups[_top].kind == SHELL_GROUP_IF;     \
    bool _in_case =                                                            \
        _top != UINT16_MAX && result->groups[_top].kind == SHELL_GROUP_CASE;   \
    (role_out) = _in_if     ? if_role[_top]                                    \
                 : _in_case ? SHELL_RANGE_ROLE_CASE                            \
                            : SHELL_RANGE_ROLE_NONE;                           \
    (arm_out) = _in_if     ? if_arm[_top]                                      \
                : _in_case ? result->groups[_top].case_clause_count - 1        \
                           : 0;                                                \
  } while (0)

/* Only a received list boundary reopens reserved-word recognition. The
 * original forward iterator has already committed the document's stage. */
#define DETECT_RANGE_FEATURES(s, len, features)                                \
  detect_range_features(cmd, (s), (len), (features), execution_pipeline_start, \
                        subcmd_start == fragment_start                         \
                            ? FAST_FEATURE_COMMAND_TAIL                        \
                            : FAST_FEATURE_COMMAND_BODY,                       \
                        fragment_prefix, loop_body_start)

  // Helper to trim outer whitespace and emit one parsed subcommand record.
#define RECORD_SUBCMD(s, e, type_val)                                          \
  do {                                                                         \
    uint32_t _s = (s);                                                         \
    uint32_t _e = range_end_before_comment(_s, (e), comment_start);            \
    _s = fast_range_trim_start(cmd, _s, _e);                                   \
    _e = fast_range_trim_end(cmd, _s, _e);                                     \
    if (_s < _e && subcmd_idx < max_cmds) {                                    \
      result->cmds[subcmd_idx].start = _s;                                     \
      result->cmds[subcmd_idx].len = _e - _s;                                  \
      result->cmds[subcmd_idx].type = (type_val);                              \
      result->cmds[subcmd_idx].pipe_input_mode = current_pipe_input_mode;      \
      result->cmds[subcmd_idx].features = 0;                                   \
      result->cmds[subcmd_idx].group_depth = group_depth;                      \
      result->cmds[subcmd_idx].group_kinds = group_kinds;                      \
      CURRENT_SECTION(result->cmds[subcmd_idx].role,                           \
                      result->cmds[subcmd_idx].arm);                           \
      DETECT_RANGE_FEATURES(_s, _e - _s, &result->cmds[subcmd_idx].features);  \
      if (group_kinds & SHELL_GROUP_IF)                                        \
        result->cmds[subcmd_idx].features |= SHELL_FEAT_IF;                    \
      subcmd_idx++;                                                            \
    } else if (_s < _e && subcmd_idx >= max_cmds) {                            \
      result->status = SHELL_STATUS_TRUNCATED;                                 \
      result->count = subcmd_idx;                                              \
      goto truncated;                                                          \
    }                                                                          \
  } while (0)

/* End the command that began at subcmd_start and stops before pos. */
#define FLUSH_PENDING_RANGE()                                                  \
  do {                                                                         \
    uint32_t _s = fast_range_trim_start(cmd, subcmd_start, pos);               \
    uint32_t _e = fast_range_trim_end(cmd, _s, pos);                           \
    if (_s < _e) {                                                             \
      if (subcmd_idx >= max_cmds) {                                            \
        result->status = SHELL_STATUS_TRUNCATED;                               \
        result->count = subcmd_idx;                                            \
        goto truncated;                                                        \
      }                                                                        \
      result->cmds[subcmd_idx].start = _s;                                     \
      result->cmds[subcmd_idx].len = _e - _s;                                  \
      result->cmds[subcmd_idx].type = current_type;                            \
      result->cmds[subcmd_idx].pipe_input_mode = current_pipe_input_mode;      \
      result->cmds[subcmd_idx].features = 0;                                   \
      result->cmds[subcmd_idx].group_depth = group_depth;                      \
      result->cmds[subcmd_idx].group_kinds = group_kinds;                      \
      CURRENT_SECTION(result->cmds[subcmd_idx].role,                           \
                      result->cmds[subcmd_idx].arm);                           \
      if (group_kinds & SHELL_GROUP_IF)                                        \
        result->cmds[subcmd_idx].features |= SHELL_FEAT_IF;                    \
      DETECT_RANGE_FEATURES(_s, _e - _s, &result->cmds[subcmd_idx].features);  \
      subcmd_idx++;                                                            \
    }                                                                          \
  } while (0)

#define OPEN_GROUP(kind_val, start_val, modifiers_val, negation_count_val,     \
                   time_mode_val)                                              \
  do {                                                                         \
    if (result->group_count >= SHELL_MAX_GROUPS ||                             \
        group_descriptor_depth >= SHELL_MAX_GROUPS) {                          \
      result->status = SHELL_STATUS_TRUNCATED;                                 \
      result->count = subcmd_idx;                                              \
      goto truncated;                                                          \
    }                                                                          \
    shell_group_t *_group = &result->groups[result->group_count];              \
    _group->start = (start_val);                                               \
    _group->end = 0;                                                           \
    _group->first_command = (uint16_t)subcmd_idx;                              \
    _group->command_count = 0;                                                 \
    _group->parent = group_descriptor_depth                                    \
                         ? group_descriptor_stack[group_descriptor_depth - 1]  \
                         : UINT16_MAX;                                         \
    _group->kind = (kind_val);                                                 \
    CURRENT_SECTION(_group->role, _group->arm);                                \
    _group->modifiers = (modifiers_val);                                       \
    _group->pipeline_negation_count = (negation_count_val);                    \
    _group->pipeline_time_mode = (uint8_t)(time_mode_val);                     \
    _group->pipeline_time_direct = (time_mode_val) != SHELL_PIPE_TIME_NONE;    \
    group_descriptor_stack[group_descriptor_depth++] =                         \
        (uint16_t)result->group_count++;                                       \
  } while (0)

#define CLOSE_GROUP(kind_val, end_val)                                         \
  do {                                                                         \
    if (group_descriptor_depth == 0 ||                                         \
        result->groups[group_descriptor_stack[group_descriptor_depth - 1]]     \
                .kind != (kind_val)) {                                         \
      result->status = SHELL_STATUS_ERROR;                                     \
      result->count = subcmd_idx;                                              \
      return SHELL_EPARSE;                                                     \
    }                                                                          \
    shell_group_t *_group =                                                    \
        &result->groups[group_descriptor_stack[--group_descriptor_depth]];     \
    _group->end = (end_val);                                                   \
    _group->command_count = (uint16_t)(subcmd_idx - _group->first_command);    \
    last_closed_group_first_command = _group->first_command;                   \
  } while (0)

#define CLOSE_CASE(start_val, end_val)                                         \
  do {                                                                         \
    result->groups[case_group].case_end_start = (start_val);                   \
    CLOSE_GROUP(SHELL_GROUP_CASE, (end_val));                                  \
    if (result->groups[case_group].command_count == 0) {                       \
      current_type = SHELL_TYPE_SIMPLE;                                        \
      current_pipe_input_mode = SHELL_PIPE_MODE_NONE;                          \
    }                                                                          \
    if (--case_group_depth == 0)                                               \
      group_kinds &= (uint8_t)~SHELL_GROUP_CASE;                               \
    group_depth--;                                                             \
    last_closed_group_end = (end_val);                                         \
    pos = subcmd_start = (end_val);                                            \
    fast_case_boundary(&documents, pos, false);                                \
  } while (0)

  uint32_t pos = 0;
  uint32_t subcmd_start = 0;
  uint32_t fragment_start = UINT32_MAX;
  uint32_t loop_body_start = UINT32_MAX;
  uint32_t loop_list_start = UINT32_MAX;
  uint8_t fragment_prefix = 0;
  /* Emitted fragments are not stage boundaries. Keep their grammar context
   * across inline documents; prefix facts come from the forward iterator. */
  bool execution_pipeline_start = true;
  uint32_t subcmd_idx = 0;
  uint16_t current_type = SHELL_TYPE_SIMPLE;
  uint8_t current_pipe_input_mode = SHELL_PIPE_MODE_NONE;
  uint16_t group_depth = 0;
  uint8_t group_kinds = SHELL_GROUP_NONE;
  uint16_t brace_group_depth = 0;
  uint8_t brace_group_stack[SHELL_MAX_SUBCOMMANDS];
  uint16_t brace_group_stack_depth = 0;
  uint32_t comment_start = UINT32_MAX;
  bool in_quotes = false;
  bool unfinished_fragment = false;
  char quote_char = 0;
  uint32_t last_closed_group_end = UINT32_MAX;
  uint32_t last_closed_group_first_command = 0;
  bool compound_background[SHELL_MAX_SUBCOMMANDS] = {false};
  uint32_t function_paren_close = UINT32_MAX;
  uint32_t heredoc_prefix_start = UINT32_MAX;
  int paren_depth = 0;              // Track all non-arithmetic parentheses
  int group_paren_depth = 0;        // Track ordinary parenthesized groups
  int substitution_paren_depth = 0; // $(), <(), and >() delimiters
  int arith_depth = 0;              // Track when inside $((...))

  // Scan the command one byte at a time, maintaining quote and feature state.
  while (pos < cmd_len) {
    shell_source_scope_frontier(cmd, pos);
    while (next_heredoc_body < heredoc_body_count &&
           pos >= heredoc_bodies[next_heredoc_body].end)
      next_heredoc_body++;
    if (next_heredoc_body < heredoc_body_count &&
        pos >= heredoc_bodies[next_heredoc_body].start) {
      pos = heredoc_bodies[next_heredoc_body].end;
      subcmd_start = pos;
      execution_pipeline_start = true;
      comment_start = UINT32_MAX;
      continue;
    }
    char c = cmd[pos];
    uint16_t case_group = UINT16_MAX;
    if (case_group_depth && group_descriptor_depth) {
      uint16_t top = group_descriptor_stack[group_descriptor_depth - 1];
      if (result->groups[top].kind == SHELL_GROUP_CASE)
        case_group = top;
    }
    if (case_group != UINT16_MAX && !case_body[case_group]) {
      size_t start = shell_source_skip_inline_continuations(cmd, cmd_len, pos);
      if (documents.state.pending_heredoc_count && start < cmd_len &&
          (cmd[start] == '\n' || cmd[start] == '#')) {
        /* Let the ordinary iterator consume the declaration line and data. */
        while (documents.state.pending_heredoc_count &&
               fast_array_context_next(&documents))
          ;
        pos = subcmd_start = (uint32_t)documents.state.position;
        continue;
      }
      shell_source_case_arm_t arm;
      shell_source_case_arm_boundary_t boundary =
          shell_source_case_arm_boundary(cmd, cmd_len, start, &arm);
      if (boundary <= SHELL_SOURCE_CASE_ARM_INCOMPLETE)
        goto invalid_case;
      if (boundary == SHELL_SOURCE_CASE_ARM_END) {
        CLOSE_CASE((uint32_t)arm.start, (uint32_t)arm.end);
        continue;
      }
      if (result->case_clause_count == SHELL_MAX_CASE_CLAUSES) {
        result->status = SHELL_STATUS_TRUNCATED;
        goto truncated;
      }
      shell_group_t *group = &result->groups[case_group];
      detect_features(cmd, (uint32_t)arm.patterns_start,
                      (uint32_t)(arm.end - 1 - arm.patterns_start),
                      &group->features, false, FAST_FEATURE_CASE_PATTERNS);
      uint16_t clause = result->case_clause_count++;
      if (group->case_clause_count == 0)
        group->case_first_clause = clause;
      else
        result->case_clauses[last_case_clause[case_group]].next = clause;
      group->case_clause_count++;
      last_case_clause[case_group] = clause;
      case_body[case_group] = true;
      result->case_clauses[clause] = (shell_case_clause_t){
          .start = (uint32_t)arm.start,
          .patterns_start = (uint32_t)arm.patterns_start,
          .body_start = (uint32_t)arm.end,
          .first_command = (uint16_t)subcmd_idx,
          .first_group = (uint16_t)result->group_count,
          .next = UINT16_MAX,
      };
      pos = subcmd_start = (uint32_t)arm.end;
      execution_pipeline_start = true;
      fast_case_boundary(&documents, pos, true);
      continue;
    }
    if (!in_quotes && (c == 'd' || c == 'w' || c == 'u') &&
        fast_lexical_token_at(&documents, pos) &&
        documents.token_loop_introducer) {
      loop_list_start = pos;
      if (c == 'd')
        loop_body_start = pos;
    }
    if (!in_quotes && (c == '(' || c == '[') &&
        fast_lexical_token_at(&documents, pos) &&
        (documents.token.type == SHELL_TOKEN_ARITHMETIC_COMMAND ||
         documents.token.type == SHELL_TOKEN_CONDITIONAL_COMMAND)) {
      pos = (uint32_t)(documents.token.position + documents.token.length);
      continue;
    }
    /* The forward lexer has already established assignment eligibility and
     * its exact prefix span. Subscript operators and parentheses belong to
     * that word, not this enclosing command list. Reuse the token boundary;
     * feature collection inspects the subscript separately. */
    if (!in_quotes && shell_identifier_start(c) &&
        fast_array_assignment_at(&documents, pos)) {
      pos = (uint32_t)(documents.token.position + documents.token.length);
      continue;
    }
    /* At a command word the lexer reads `NAME[...]` as one word piece, even
     * without an `=`, so `a[;] x` is the command `a[;]`. Its token extends
     * past the subscript exactly then; in an argument it stops at the `[` and
     * the operators inside split as usual. */
    if (!in_quotes && shell_identifier_start(c) &&
        fast_lexical_token_at(&documents, pos)) {
      size_t subscript_open = 0, subscript_after = 0;
      if (shell_source_word_subscript_with_separators(
              cmd, documents.token.position + documents.token.length, pos,
              &subscript_open, &subscript_after)) {
        pos = (uint32_t)subscript_after;
        continue;
      }
    }
    /* `$$` owns both bytes, so the second `$` cannot open `${` or `$(`. */
    size_t pid_after = 0;
    if (!(in_quotes && quote_char == '\'') &&
        shell_source_skip_pid_parameter(cmd, cmd_len, pos, &pid_after)) {
      pos = (uint32_t)pid_after;
      continue;
    }
    /* A nested expansion owns its quotes even inside an outer double-quoted
     * word. Consume its whole span before the outer quote state sees any
     * delimiter or command-list operator from its body. */
    if (in_quotes && quote_char == '"' && (c == '$' || c == '`')) {
      size_t after = 0;
      bool recognized = false;
      bool complete = shell_source_skip_double_quote_expansion(
          cmd, cmd_len, pos, &recognized, &after);
      if (recognized) {
        if ((!complete && (c != '`' || limits->strict_mode)) ||
            (complete && after > UINT32_MAX)) {
          result->status = SHELL_STATUS_ERROR;
          result->count = subcmd_idx;
          return SHELL_EPARSE;
        }
        pos = complete ? (uint32_t)after : cmd_len;
        continue;
      }
    }
    /* ANSI-C quoting is one shell-word fragment, even when its body contains
     * escaped quotes or delimiter-looking bytes. Consume it before generic
     * quote and delimiter handling so it remains opaque to this structural
     * parser. */
    if (!in_quotes && c == '$' &&
        shell_source_logical_next_is(cmd, cmd_len, pos, '\'', NULL)) {
      size_t after = 0;
      if (!shell_source_skip_complete_ansi_c_quote(cmd, cmd_len, pos, &after) ||
          after > UINT32_MAX) {
        if (limits->strict_mode) {
          result->status = SHELL_STATUS_ERROR;
          result->count = subcmd_idx;
          return SHELL_EPARSE;
        }
        unfinished_fragment = true;
        pos = cmd_len;
        continue;
      } else {
        pos = (uint32_t)after;
        continue;
      }
    }
    /* A balanced parameter expansion is one shell-word fragment. Its default,
     * pattern, or replacement word may contain bytes that are operators at
     * the enclosing command-list level. */
    if (!in_quotes && c == '$') {
      size_t next =
          shell_source_skip_escaped_line_endings(cmd, cmd_len, pos + 1);
      if (next < cmd_len && cmd[next] == '{') {
        size_t after = 0;
        if (!shell_source_skip_parameter_expansion(cmd, cmd_len, pos, &after) ||
            after > UINT32_MAX) {
          /* A braced parameter expansion is syntactically complete or it is
           * invalid source; permissive range recovery must not turn `${}` or an
           * unterminated expansion into an unrelated ordinary brace word. */
          result->status = SHELL_STATUS_ERROR;
          result->count = subcmd_idx;
          return SHELL_EPARSE;
        }
        pos = (uint32_t)after;
        continue;
      }
    }
    /* Command substitutions are one shell-word component at this layer. The
     * shared scanner owns their matching parentheses and deferred heredoc
     * bodies, so syntax in the nested command cannot split the outer range.
     * Arithmetic expansion remains on its dedicated depth-tracking path. */
    size_t substitution_open = 0;
    if (!in_quotes && c == '$' &&
        shell_source_dollar_parentheses_open(cmd, cmd_len, pos,
                                             &substitution_open) &&
        !shell_source_dollar_arithmetic_open(cmd, cmd_len, pos, NULL)) {
      size_t after = 0;
      if (!shell_source_find_balanced_parentheses(cmd, cmd_len,
                                                  substitution_open, &after) ||
          after > UINT32_MAX) {
        result->status = SHELL_STATUS_ERROR;
        result->count = subcmd_idx;
        return SHELL_EPARSE;
      }
      pos = (uint32_t)after;
      continue;
    }
    /* Process substitutions have the same balanced command-list body as
     * `$()`, but their leading redirection byte can be separated from `(` by
     * an escaped physical line ending. Consume the whole source fragment here
     * rather than relying on the immediately preceding physical byte when the
     * opening parenthesis is reached. */
    if (!in_quotes && (c == '<' || c == '>') &&
        shell_source_process_substitution_open(cmd, cmd_len, pos,
                                               &substitution_open)) {
      size_t after = 0;
      if (!shell_source_find_balanced_parentheses(cmd, cmd_len,
                                                  substitution_open, &after) ||
          after > UINT32_MAX) {
        result->status = SHELL_STATUS_ERROR;
        result->count = subcmd_idx;
        return SHELL_EPARSE;
      }
      if (current_type == SHELL_TYPE_SIMPLE)
        current_type = SHELL_TYPE_SUBSTITUTION;
      pos = (uint32_t)after;
      continue;
    }
    /* This parser's established lexical dialect treats `\$(...)` as an
     * escaped literal word component. Keep the complete parenthesized suffix
     * opaque so strict group validation cannot reinterpret it as a subshell
     * command. */
    /* pos is uint32_t, and the public API admits UINT32_MAX source bytes.
     * Test the remaining length before adding to the position. */
    if (!in_quotes && c == '\\' && cmd_len - pos > 2 && cmd[pos + 1] == '$' &&
        cmd[pos + 2] == '(') {
      size_t after = 0;
      if (!shell_source_find_balanced_parentheses(cmd, cmd_len, pos + 2,
                                                  &after) ||
          after > UINT32_MAX) {
        result->status = SHELL_STATUS_ERROR;
        result->count = subcmd_idx;
        return SHELL_EPARSE;
      }
      pos = (uint32_t)after;
      continue;
    }
    if (!in_quotes && arith_depth == 0 && substitution_paren_depth == 0) {
      size_t after = 0;
      if (shell_source_skip_extglob(cmd, cmd_len, pos, &after) &&
          after <= UINT32_MAX) {
        pos = (uint32_t)after;
        continue;
      }
      if (shell_source_extglob_unfinished(cmd, cmd_len, pos)) {
        if (limits->strict_mode) {
          result->status = SHELL_STATUS_ERROR;
          result->count = subcmd_idx;
          return SHELL_EPARSE;
        }
        unfinished_fragment = true;
        pos = (uint32_t)cmd_len;
        continue;
      }
    }
    size_t declarator_close =
        c == '(' ? shell_source_skip_inline_continuations(cmd, cmd_len, pos + 1)
                 : cmd_len;
    bool function_paren = c == '(' && !in_quotes && arith_depth == 0 &&
                          substitution_paren_depth == 0 &&
                          declarator_close < cmd_len &&
                          cmd[declarator_close] == ')' &&
                          fast_lexical_token_at(&documents, pos) &&
                          documents.before_syntax_end > subcmd_start;
    bool closes_function_paren = c == ')' && pos == function_paren_close;
    bool closes_group = c == ')' && !closes_function_paren &&
                        arith_depth == 0 && substitution_paren_depth == 0 &&
                        group_paren_depth > 0;
    bool closes_arithmetic = c == ')' && arith_depth > 0;

    /* POSIX brace groups use reserved words, not ordinary argv words. The
     * delimiters must be separated from their list by shell whitespace or an
     * operator. Parameter expansion braces remain handled below. */
    bool brace_open = c == '{' && !in_quotes && arith_depth == 0 &&
                      substitution_paren_depth == 0 &&
                      fast_lexical_token_at(&documents, pos) &&
                      documents.token.type == SHELL_TOKEN_GROUP_START;
    bool brace_close_redirect = false;
    if (c == '}' && pos + 1 < cmd_len &&
        shell_ascii_digit((unsigned char)cmd[pos + 1])) {
      size_t redirect = 0;
      uint32_t descriptor = 0;
      shell_source_io_number_t io_number = shell_source_parse_io_number(
          cmd, pos + 1, cmd_len, &redirect, &descriptor);
      brace_close_redirect = io_number == SHELL_SOURCE_IO_NUMBER_VALID &&
                             redirect < cmd_len &&
                             (cmd[redirect] == '<' || cmd[redirect] == '>');
    }
    bool brace_close =
        c == '}' && brace_group_depth > 0 &&
        shell_source_brace_follows_boundary(cmd, cmd_len, pos) &&
        (group_word_ends_here(cmd, pos, cmd_len) || brace_close_redirect);
    /* One forward token stream supplies trivia and prefix facts. Neither a
     * literal brace nor a continuation may restart at the stage's source
     * origin: many literal braces after one long gap would be quadratic. */
    bool check_group_boundary =
        !in_quotes && arith_depth == 0 && substitution_paren_depth == 0 &&
        (brace_open || brace_close || c == '(' ||
         ((c == '{' || c == '}') &&
          (pos == 0 || shell_source_space((unsigned char)cmd[pos - 1]) ||
           is_separator(cmd[pos - 1]) || cmd[pos - 1] == ')') &&
          group_word_ends_here(cmd, pos, cmd_len)));
    bool delimiter_token =
        check_group_boundary && fast_lexical_token_at(&documents, pos);
    bool only_whitespace_before_delimiter =
        delimiter_token && documents.before_syntax_end <= subcmd_start;
    bool directly_after_closed_group =
        delimiter_token && last_closed_group_end != UINT32_MAX &&
        documents.before_syntax_end <= last_closed_group_end;
    /* Fragment emission does not reopen command grammar. The forward lexer
     * has already classified literal braces after a document as word data. */
    bool structural_delimiter =
        delimiter_token &&
        (documents.token.type == SHELL_TOKEN_GROUP_START ||
         documents.token.type == SHELL_TOKEN_GROUP_END ||
         documents.token.type == SHELL_TOKEN_SUBSHELL_START ||
         documents.token.type == SHELL_TOKEN_SUBSHELL_END);
    bool loop_list_prefix =
        loop_list_start != UINT32_MAX && loop_list_start >= subcmd_start &&
        loop_list_start < pos && documents.before_prefix_open;
    bool command_boundary =
        delimiter_token &&
        (structural_delimiter || documents.before_prefix_open) &&
        (only_whitespace_before_delimiter || documents.token_pending_command ||
         loop_list_prefix ||
         (execution_pipeline_start && documents.before_prefix_open)) &&
        (!directly_after_closed_group || documents.token_pending_command);
    /* When a compound is itself a later pipeline member, its first inner
     * command shares the flattened PIPELINE range type used to connect the
     * outer source to the group. That inherited type must not make an inner
     * `time (...)` or `time {...}` look like forbidden post-pipe modifier
     * syntax. */
    bool inherited_group_pipeline =
        current_type == SHELL_TYPE_PIPELINE && group_descriptor_depth != 0 &&
        result->groups[group_descriptor_stack[group_descriptor_depth - 1]]
                .first_command == subcmd_idx;

    if (!in_quotes && arith_depth == 0 && substitution_paren_depth == 0 &&
        (c == 'c' || (case_group != UINT16_MAX && (c == 'e' || c == ';'))) &&
        fast_lexical_token_at(&documents, pos)) {
      shell_keyword_kind_t keyword = documents.token_keyword;
      if (keyword == SHELL_KEYWORD_CASE && !case_structure_checked) {
        /* Diagnostic mode keeps unfinished or malformed case spellings
         * lexical. A complete case uses the same structure as strict mode. */
        case_structure_checked = true;
        shell_error_t syntax =
            shell_tokenizer_syntax_status(cmd, cmd_len, true);
        if (syntax == SHELL_ENOMEM)
          return SHELL_ENOMEM;
        if (syntax == SHELL_ETRUNC) {
          memset(result, 0, sizeof(*result));
          result->status = SHELL_STATUS_TRUNCATED;
          return SHELL_ETRUNC;
        }
        collect_case = syntax == SHELL_OK ||
                       shell_tokenizer_closed_case_control(cmd, cmd_len);
      }
      if (keyword == SHELL_KEYWORD_CASE && collect_case) {
        /* Preserve unsupported coproc prefixes and unseparated loop headers
         * when the following case acquires its own structural descriptor. */
        if ((documents.token_pending_command ||
             (loop_list_start != UINT32_MAX && loop_list_start < pos &&
              loop_list_start >= subcmd_start)) &&
            subcmd_start < pos)
          FLUSH_PENDING_RANGE();
        shell_source_case_header_t header;
        if (shell_tokenizer_case_header(&documents.state,
                                        documents.token.position +
                                            documents.token.length,
                                        &header) != SHELL_SOURCE_CASE_COMPLETE)
          goto invalid_case;
        shell_pipeline_prefix_state_t prefix = documents.before_prefix;
        uint16_t modifiers = 0;
        if (prefix.negation_count)
          modifiers |= SHELL_CMD_MOD_PIPE_NEGATED;
        if (prefix.time_mode != SHELL_PIPE_TIME_NONE)
          modifiers |= SHELL_CMD_MOD_PIPE_TIMED;
        OPEN_GROUP(SHELL_GROUP_CASE, pos, modifiers, prefix.negation_count,
                   prefix.time_mode);
        uint16_t opened = group_descriptor_stack[group_descriptor_depth - 1];
        shell_group_t *group = &result->groups[opened];
        group->case_selector_start = (uint32_t)header.selector_start;
        group->case_selector_length =
            (uint32_t)(header.selector_end - header.selector_start);
        group->features = SHELL_FEAT_CASE;
        detect_features(cmd, group->case_selector_start,
                        group->case_selector_length, &group->features, false,
                        FAST_FEATURE_CASE_SELECTOR);
        group->case_first_clause = UINT16_MAX;
        case_group_depth++;
        retained_case = true;
        group_depth++;
        group_kinds |= SHELL_GROUP_CASE;
        pos = subcmd_start = (uint32_t)header.end;
        fast_case_boundary(&documents, pos, true);
        continue;
      }
      shell_token_type_t type = documents.token.type;
      if (case_group != UINT16_MAX && (keyword == SHELL_KEYWORD_ESAC ||
                                       type == SHELL_TOKEN_CASE_TERMINATE ||
                                       type == SHELL_TOKEN_CASE_FALLTHROUGH ||
                                       type == SHELL_TOKEN_CASE_TEST_NEXT)) {
        if (subcmd_start < pos)
          FLUSH_PENDING_RANGE();
        shell_case_clause_t *clause =
            &result->case_clauses[last_case_clause[case_group]];
        clause->body_end = pos;
        clause->command_count = (uint16_t)(subcmd_idx - clause->first_command);
        clause->group_count =
            (uint16_t)(result->group_count - clause->first_group);
        uint32_t end = pos + (uint32_t)documents.token.length;
        if (keyword == SHELL_KEYWORD_ESAC) {
          CLOSE_CASE(pos, end);
        } else {
          clause->terminator = type == SHELL_TOKEN_CASE_TERMINATE
                                   ? SHELL_CASE_END_BREAK
                               : type == SHELL_TOKEN_CASE_FALLTHROUGH
                                   ? SHELL_CASE_END_FALLTHROUGH
                                   : SHELL_CASE_END_TEST_NEXT;
          case_body[case_group] = false;
          pos = subcmd_start = end;
          current_type = SHELL_TYPE_SIMPLE;
          current_pipe_input_mode = SHELL_PIPE_MODE_NONE;
          comment_start = UINT32_MAX;
          fast_case_boundary(&documents, pos, true);
        }
        continue;
      }
    }

    /* `if` opens a group that runs to its `fi`; `then`, `elif` and `else`
     * start its next list. The keywords are structure: they belong to no
     * range, as the braces of a brace group do not. A keyword with no `if`
     * around it is a syntax error. */
    if (!in_quotes && arith_depth == 0 && substitution_paren_depth == 0 &&
        (c == 'i' || c == 't' || c == 'e' || c == 'f') &&
        fast_lexical_token_at(&documents, pos) &&
        documents.token_keyword != SHELL_KEYWORD_NONE &&
        documents.token_keyword != SHELL_KEYWORD_ESAC &&
        (documents.before_syntax_end <= subcmd_start ||
         documents.token_after_compound || loop_list_prefix ||
         (execution_pipeline_start && documents.before_prefix_open))) {
      shell_keyword_kind_t keyword = documents.token_keyword;
      /* A conditional or arithmetic command still pending ends at the keyword
       * that follows it directly. */
      if ((documents.token_after_compound || documents.token_pending_command ||
           loop_list_prefix) &&
          subcmd_start < pos)
        FLUSH_PENDING_RANGE();
      uint32_t keyword_end =
          (uint32_t)(documents.token.position + documents.token.length);
      uint16_t top = group_descriptor_depth
                         ? group_descriptor_stack[group_descriptor_depth - 1]
                         : UINT16_MAX;
      bool in_if =
          top != UINT16_MAX && result->groups[top].kind == SHELL_GROUP_IF;
      if (keyword == SHELL_KEYWORD_IF) {
        if (brace_group_stack_depth == SHELL_MAX_SUBCOMMANDS) {
          result->status = SHELL_STATUS_ERROR;
          result->count = subcmd_idx;
          return SHELL_EPARSE;
        }
        brace_group_stack[brace_group_stack_depth++] = SHELL_GROUP_IF;
        shell_pipeline_prefix_state_t group_prefix = documents.before_prefix;
        if (group_prefix.has_modifier && current_type == SHELL_TYPE_PIPELINE &&
            !inherited_group_pipeline) {
          result->status = SHELL_STATUS_ERROR;
          result->count = subcmd_idx;
          return SHELL_EPARSE;
        }
        uint16_t group_modifiers = 0;
        if (group_prefix.negation_count != 0)
          group_modifiers |= SHELL_CMD_MOD_PIPE_NEGATED;
        if (group_prefix.time_mode != SHELL_PIPE_TIME_NONE)
          group_modifiers |= SHELL_CMD_MOD_PIPE_TIMED;
        OPEN_GROUP(SHELL_GROUP_IF, pos, group_modifiers,
                   group_prefix.negation_count, group_prefix.time_mode);
        uint16_t opened = group_descriptor_stack[group_descriptor_depth - 1];
        if_role[opened] = SHELL_RANGE_ROLE_CONDITION;
        if_arm[opened] = 0;
        group_depth++;
        group_kinds |= SHELL_GROUP_IF;
        if_group_depth++;
        subcmd_start = keyword_end;
        execution_pipeline_start = true;
        pos = keyword_end;
        continue;
      }
      if (!in_if) {
        /* `then`, `elif`, `else` and `fi` at command position without an `if`
         * around them are a syntax error, not a command of that name. */
        result->status = SHELL_STATUS_ERROR;
        result->count = subcmd_idx;
        return SHELL_EPARSE;
      }
      {
        bool valid = false;
        if (keyword == SHELL_KEYWORD_THEN &&
            if_role[top] == SHELL_RANGE_ROLE_CONDITION) {
          if_role[top] = SHELL_RANGE_ROLE_THEN;
          valid = true;
        } else if (keyword == SHELL_KEYWORD_ELIF &&
                   if_role[top] == SHELL_RANGE_ROLE_THEN) {
          if_role[top] = SHELL_RANGE_ROLE_CONDITION;
          if_arm[top]++;
          valid = true;
        } else if (keyword == SHELL_KEYWORD_ELSE &&
                   if_role[top] == SHELL_RANGE_ROLE_THEN) {
          if_role[top] = SHELL_RANGE_ROLE_ELSE;
          if_arm[top]++;
          valid = true;
        } else if (keyword == SHELL_KEYWORD_FI &&
                   (if_role[top] == SHELL_RANGE_ROLE_THEN ||
                    if_role[top] == SHELL_RANGE_ROLE_ELSE)) {
          valid = true;
        }
        if (!valid) {
          result->status = SHELL_STATUS_ERROR;
          result->count = subcmd_idx;
          return SHELL_EPARSE;
        }
        if (keyword == SHELL_KEYWORD_FI) {
          brace_group_stack_depth--;
          group_depth--;
          CLOSE_GROUP(SHELL_GROUP_IF, keyword_end);
          if (--if_group_depth == 0)
            group_kinds &= (uint8_t)~SHELL_GROUP_IF;
          last_closed_group_end = keyword_end;
          pos = keyword_end;
          subcmd_start = pos;
          continue;
        }
        subcmd_start = keyword_end;
        execution_pipeline_start = true;
        current_type = SHELL_TYPE_SIMPLE;
        pos = keyword_end;
        continue;
      }
    }

    bool redirect_prefix =
        check_group_boundary && brace_open &&
        (shell_source_redirect_list_before_group(cmd, subcmd_start, pos) ||
         (heredoc_prefix_start != UINT32_MAX &&
          shell_source_redirect_list_before_group(cmd, heredoc_prefix_start,
                                                  pos)));
    if (!in_quotes && arith_depth == 0 && substitution_paren_depth == 0 &&
        brace_open && redirect_prefix) {
      result->status = SHELL_STATUS_ERROR;
      result->count = subcmd_idx;
      return SHELL_EPARSE;
    }
    if (!in_quotes && arith_depth == 0 && substitution_paren_depth == 0 &&
        brace_open && command_boundary) {
      if ((documents.token_pending_command || loop_list_prefix) &&
          subcmd_start < pos)
        FLUSH_PENDING_RANGE();
      if (brace_group_stack_depth == SHELL_MAX_SUBCOMMANDS) {
        result->status = SHELL_STATUS_ERROR;
        result->count = subcmd_idx;
        return SHELL_EPARSE;
      }
      brace_group_stack[brace_group_stack_depth++] = SHELL_GROUP_BRACE;
      shell_pipeline_prefix_state_t group_prefix = documents.before_prefix;
      if (group_prefix.has_modifier && current_type == SHELL_TYPE_PIPELINE &&
          !inherited_group_pipeline) {
        result->status = SHELL_STATUS_ERROR;
        result->count = subcmd_idx;
        return SHELL_EPARSE;
      }
      uint16_t group_modifiers = 0;
      if (group_prefix.negation_count != 0)
        group_modifiers |= SHELL_CMD_MOD_PIPE_NEGATED;
      if (group_prefix.time_mode != SHELL_PIPE_TIME_NONE)
        group_modifiers |= SHELL_CMD_MOD_PIPE_TIMED;
      OPEN_GROUP(SHELL_GROUP_BRACE, pos, group_modifiers,
                 group_prefix.negation_count, group_prefix.time_mode);
      brace_group_depth++;
      group_depth++;
      group_kinds |= SHELL_GROUP_BRACE;
      subcmd_start = pos + 1;
      execution_pipeline_start = true;
      pos++;
      continue;
    }
    if (!in_quotes && limits->strict_mode && arith_depth == 0 &&
        substitution_paren_depth == 0 && command_boundary && c == '{' &&
        group_word_ends_here(cmd, pos, cmd_len)) {
      /* A standalone opening brace needs an argument-list separator after it.
       * Otherwise it is neither a group delimiter nor an ordinary word. */
      result->status = SHELL_STATUS_ERROR;
      result->count = subcmd_idx;
      return SHELL_EPARSE;
    }
    if (!in_quotes && arith_depth == 0 && substitution_paren_depth == 0 &&
        brace_close && structural_delimiter &&
        (only_whitespace_before_delimiter || directly_after_closed_group ||
         documents.token_after_compound)) {
      /* A conditional or arithmetic command still pending ends at the brace
       * that follows it directly. */
      if (documents.token_after_compound && subcmd_start < pos) {
        FLUSH_PENDING_RANGE();
        subcmd_start = pos;
      }
      if (brace_group_stack_depth == 0 ||
          brace_group_stack[brace_group_stack_depth - 1] != SHELL_GROUP_BRACE) {
        result->status = SHELL_STATUS_ERROR;
        result->count = subcmd_idx;
        return SHELL_EPARSE;
      }
      uint32_t probe = subcmd_start;
      while (probe < pos && shell_source_space((unsigned char)cmd[probe]))
        probe++;
      if (probe != pos) {
        result->status = SHELL_STATUS_ERROR;
        result->count = subcmd_idx;
        return SHELL_EPARSE;
      }
      brace_group_depth--;
      brace_group_stack_depth--;
      group_depth--;
      CLOSE_GROUP(SHELL_GROUP_BRACE, pos + 1);
      last_closed_group_end = pos + 1;
      if (brace_group_depth == 0)
        group_kinds &= (uint8_t)~SHELL_GROUP_BRACE;
      pos++;
      subcmd_start = pos;
      continue;
    }
    if (!in_quotes && limits->strict_mode && arith_depth == 0 &&
        substitution_paren_depth == 0 && command_boundary && c == '}' &&
        (group_word_ends_here(cmd, pos, cmd_len) || brace_close_redirect)) {
      result->status = SHELL_STATUS_ERROR;
      result->count = subcmd_idx;
      return SHELL_EPARSE;
    }

    /* A comment starts at a word boundary and extends to the next line. It
     * is data-free shell syntax, so operators in the comment must not split
     * the command range. */
    if (!in_quotes && c == '#' &&
        !fast_lexical_token_contains(&documents, pos)) {
      if (comment_start == UINT32_MAX)
        comment_start = pos;
      pos = (uint32_t)shell_source_line_end(cmd, cmd_len, pos);
      continue;
    }

    /* An unquoted escaped physical line ending is removed before list
     * grammar is evaluated. In particular, it cannot become the missing
     * right-hand stage of a pipeline or AND/OR list. */
    if (!in_quotes && c == '\\' && pos + 1 < cmd_len && cmd[pos + 1] == '\n') {
      uint32_t after = pos + 2;
      /* A group closer, a pending list operator, or a redirect list may have
       * left `subcmd_start` at source trivia. Do not emit a phantom command
       * for a continuation that shell removes before parsing the next token. */
      bool standalone = fast_lexical_token_at(&documents, pos) &&
                        shell_source_is_escaped_line_ending(
                            cmd, documents.token.position,
                            documents.token.position + documents.token.length);
      if (standalone && documents.before_syntax_end <= subcmd_start) {
        subcmd_start = after;
        comment_start = UINT32_MAX;
      } else if (documents.prefix_open) {
        /* Keep pending pipeline modifiers with their following stage.
         * Normalization strips them after the complete range is emitted. */
        comment_start = UINT32_MAX;
      }
      pos = after;
      continue;
    }

    // Handle quotes
    if (!in_quotes && (c == '"' || c == '\'')) {
      in_quotes = true;
      quote_char = c;
      pos++;
      continue;
    }

    // Skip content inside quotes
    if (in_quotes) {
      if (quote_char == '\'') {
        // Single quotes: no escapes, everything is literal until closing '
        if (c == '\'') {
          in_quotes = false;
          quote_char = 0;
        }
        pos++;
      } else {
        // Double quotes: handle escapes for ", \, $, `
        if (c == '\\' && pos + 1 < cmd_len) {
          pos += 2; // Skip escaped char
        } else if (c == '"') {
          in_quotes = false;
          quote_char = 0;
          pos++;
        } else {
          pos++;
        }
      }
      continue;
    }

    // Track arithmetic expansion $(( ... )) and (( ... ))
    // Note: $(( opens TWO parens - handle specially to avoid double counting
    if (c == '$' &&
        shell_source_dollar_arithmetic_open(cmd, cmd_len, pos, NULL)) {
      size_t after = 0;
      bool arithmetic;
      if (!shell_source_frame_dollar_parens(cmd, cmd_len, pos, &after,
                                            &arithmetic) ||
          after > UINT32_MAX) {
        result->status = SHELL_STATUS_ERROR;
        result->count = subcmd_idx;
        return SHELL_EPARSE;
      }
      if (!arithmetic && current_type == SHELL_TYPE_SIMPLE)
        current_type = SHELL_TYPE_SUBSTITUTION;
      pos = (uint32_t)after;
      continue;
    }
    // Physical continuations are removed before syntax recognition, so use
    // the same logical punctuation matcher as the full lexer.
    size_t arithmetic_command_after = 0;
    /* An opening `((` is arithmetic only when its balanced interior is
     * followed immediately by `))`. Otherwise Bash opens two subshells, as in
     * `((cat file) 3>&1)`. The full lexer decides with the same framing
     * helper. Inside arithmetic, each parenthesis is counted on its own. */
    size_t arithmetic_content, arithmetic_content_end, arithmetic_framed_after;
    if (c == '(' &&
        shell_source_match_logical_punctuation(cmd, cmd_len, pos, "((",
                                               &arithmetic_command_after) &&
        (arith_depth > 0 ||
         shell_source_arithmetic_command(
             cmd, cmd_len, pos, &arithmetic_content, &arithmetic_content_end,
             &arithmetic_framed_after) != SHELL_ARITHMETIC_FRAME_NONE)) {
      /* `(( ... ))` is a shell arithmetic command only at a command
       * boundary. In argument position it is invalid shell syntax, not a
       * simple command containing literal parentheses. */
      if (limits->strict_mode && arith_depth == 0 && !command_boundary) {
        result->status = SHELL_STATUS_ERROR;
        result->count = subcmd_idx;
        return SHELL_EPARSE;
      }
      // This is ((...)) - arithmetic
      arith_depth += 2;
      pos = (uint32_t)arithmetic_command_after; // Skip logical ((
      continue;
    }
    /* Arithmetic parentheses can nest ordinary grouping parentheses as well
     * as nested `$((...))` forms. Track those opens so their matching close
     * cannot be mistaken for the end of the surrounding expansion. */
    if (c == '(' && arith_depth > 0) {
      arith_depth++;
      pos++;
      continue;
    }
    if (c == ')' && arith_depth > 0) {
      arith_depth--;
    }

    // Track regular parentheses () for subshell detection
    // But not inside arithmetic $(( )) or process substitution <( )
    // Only track when NOT inside arithmetic expansion
    if (arith_depth == 0) {
      if (c == '(' && !function_paren) {
        /* Extglob alternatives and array values are words, not command
         * groups. Their interior may contain spaces, pipes, or parentheses,
         * all of which are opaque to the command-list parser. */
        if (pos > 0 && (cmd[pos - 1] == '=' || cmd[pos - 1] == '?' ||
                        cmd[pos - 1] == '*' || cmd[pos - 1] == '+' ||
                        cmd[pos - 1] == '@' || cmd[pos - 1] == '!')) {
          size_t after = 0;
          if (!shell_source_find_balanced_parentheses(cmd, cmd_len, pos,
                                                      &after) ||
              after > UINT32_MAX) {
            if (limits->strict_mode) {
              result->status = SHELL_STATUS_ERROR;
              result->count = subcmd_idx;
              return SHELL_EPARSE;
            }
          } else {
            pos = (uint32_t)after;
            continue;
          }
        }
        /* A parenthesized group is a command, not a word expansion. `$(` and
         * `<(`/`>(` were consumed above by their dedicated scanners. */
        if (limits->strict_mode && !command_boundary) {
          result->status = SHELL_STATUS_ERROR;
          result->count = subcmd_idx;
          return SHELL_EPARSE;
        }
        if ((documents.token_pending_command || loop_list_prefix) &&
            subcmd_start < pos)
          FLUSH_PENDING_RANGE();
        paren_depth++;
        if (pos > 0 && (cmd[pos - 1] == '$' || cmd[pos - 1] == '<' ||
                        cmd[pos - 1] == '>')) {
          substitution_paren_depth++;
        } else {
          if (brace_group_depth > 0) {
            if (brace_group_stack_depth == SHELL_MAX_SUBCOMMANDS) {
              result->status = SHELL_STATUS_ERROR;
              result->count = subcmd_idx;
              return SHELL_EPARSE;
            }
            brace_group_stack[brace_group_stack_depth++] = SHELL_GROUP_SUBSHELL;
          }
          shell_pipeline_prefix_state_t group_prefix = documents.before_prefix;
          if (group_prefix.has_modifier &&
              current_type == SHELL_TYPE_PIPELINE &&
              !inherited_group_pipeline) {
            result->status = SHELL_STATUS_ERROR;
            result->count = subcmd_idx;
            return SHELL_EPARSE;
          }
          uint16_t group_modifiers = 0;
          if (group_prefix.negation_count != 0)
            group_modifiers |= SHELL_CMD_MOD_PIPE_NEGATED;
          if (group_prefix.time_mode != SHELL_PIPE_TIME_NONE)
            group_modifiers |= SHELL_CMD_MOD_PIPE_TIMED;
          OPEN_GROUP(SHELL_GROUP_SUBSHELL, pos, group_modifiers,
                     group_prefix.negation_count, group_prefix.time_mode);
          execution_pipeline_start = true;
          group_depth++, group_paren_depth++;
          group_kinds |= SHELL_GROUP_SUBSHELL;
          /* A group delimiter is syntax, not part of its first command. */
          if (shell_source_redirect_list_before_group(cmd, subcmd_start, pos) ||
              (heredoc_prefix_start != UINT32_MAX &&
               shell_source_redirect_list_before_group(
                   cmd, heredoc_prefix_start, pos))) {
            result->status = SHELL_STATUS_ERROR;
            result->count = subcmd_idx;
            return SHELL_EPARSE;
          }
          if (only_whitespace_before_delimiter || documents.before_prefix_open)
            subcmd_start = pos + 1;
        }
      } else if (function_paren) {
        function_paren_close = (uint32_t)declarator_close;
      } else if (c == ')' && !closes_function_paren && paren_depth > 0) {
        paren_depth--;
        if (substitution_paren_depth > 0) {
          substitution_paren_depth--;
        } else if (group_paren_depth > 0 && !closes_group) {
          if (brace_group_depth > 0) {
            if (brace_group_stack_depth == 0 ||
                brace_group_stack[brace_group_stack_depth - 1] !=
                    SHELL_GROUP_SUBSHELL) {
              result->status = SHELL_STATUS_ERROR;
              result->count = subcmd_idx;
              return SHELL_EPARSE;
            }
            brace_group_stack_depth--;
          }
          group_paren_depth--;
          group_depth--;
          if (group_paren_depth == 0)
            group_kinds &= (uint8_t)~SHELL_GROUP_SUBSHELL;
        }
      }
    }

    if (limits->strict_mode && c == ')' && !closes_arithmetic &&
        arith_depth == 0 && substitution_paren_depth == 0 && !closes_group &&
        !closes_function_paren && !has_unsupported_control) {
      result->status = SHELL_STATUS_ERROR;
      result->count = subcmd_idx;
      return SHELL_EPARSE;
    }
    if (closes_function_paren)
      function_paren_close = UINT32_MAX;

    /* A dollar not starting one of the complete expansion forms handled
     * above is a literal shell-word byte. In particular, Bash accepts `$`,
     * `$:`, and `path$` as pathnames. `${...}`, `$'...'`, and `$(...)` already
     * have structural validation at their respective scanners, so a brace
     * here is an ordinary word byte, including after `$$` or an escaped `\$`.
     */

    /* Bash combines stdout and stderr with &>word / &>>word. It is one
     * redirect, not a background separator followed by an ordinary word. */
    size_t combined_redirect = 0;
    if (!in_quotes && c == '&' &&
        shell_source_logical_next_is(cmd, cmd_len, pos, '>',
                                     &combined_redirect)) {
      size_t operator_end = combined_redirect + 1;
      size_t append = 0;
      if (shell_source_logical_next_is(cmd, cmd_len, combined_redirect, '>',
                                       &append))
        operator_end = append + 1;
      uint32_t operand = (uint32_t)operator_end;
      while (operand < cmd_len &&
             shell_source_space((unsigned char)cmd[operand])) {
        SHELL_SOURCE_WORD_SCAN(1);
        if (shell_source_work_exhausted())
          return SHELL_ETRUNC;
        operand++;
      }
      size_t after = operand;
      if (operand == cmd_len ||
          !shell_source_skip_complete_shell_word(cmd, cmd_len, operand,
                                                 &after) ||
          after == operand || after > UINT32_MAX) {
        result->status = SHELL_STATUS_ERROR;
        result->count = subcmd_idx;
        return SHELL_EPARSE;
      }
      pos = (uint32_t)after;
      continue;
    }

    /* Command and backtick substitutions compose multiple processes. Keep
     * their concrete syntax in the feature mask and classify a standalone
     * subcommand with the substitution operator type. */
    if (current_type == SHELL_TYPE_SIMPLE &&
        ((c == '$' &&
          shell_source_dollar_parentheses_open(cmd, cmd_len, pos, NULL) &&
          !shell_source_dollar_arithmetic_open(cmd, cmd_len, pos, NULL)) ||
         (c == '`' && !(in_quotes && quote_char == '\'')))) {
      current_type = SHELL_TYPE_SUBSTITUTION;
    }

    /* A legacy substitution is one shell-word fragment. Operators inside it
     * belong to its nested command, never to this command list. */
    if (!in_quotes && c == '`') {
      size_t after = 0;
      if (!shell_source_skip_complete_backtick(cmd, cmd_len, pos, &after) ||
          after > UINT32_MAX) {
        if (limits->strict_mode) {
          result->status = SHELL_STATUS_ERROR;
          result->count = subcmd_idx;
          return SHELL_EPARSE;
        }
        unfinished_fragment = true;
        pos = cmd_len;
      } else {
        pos = (uint32_t)after;
      }
      continue;
    }

    // Handle escapes outside quotes
    if (c == '\\' && pos + 1 < cmd_len) {
      pos += 2;
      continue;
    }

    // Check for HERESTRING <<< (here-string) - must check before << and NOT
    // inside arithmetic
    size_t here_string_after = 0;
    if (arith_depth == 0 && c == '<' &&
        shell_source_match_logical_punctuation(cmd, cmd_len, pos, "<<<",
                                               &here_string_after)) {
      /* Frame the operand before committing a range. An unfinished here-string
       * is not a heredoc or a pair of ordinary redirects; retrying it after
       * publishing the prefix would emit overlapping ranges. */
      uint32_t herestring_start = pos;
      uint32_t string_start = (uint32_t)shell_source_skip_inline_continuations(
          cmd, cmd_len, here_string_after);
      uint32_t string_end = skip_shell_word(cmd, string_start, cmd_len);
      if (string_end == string_start) {
        result->status = SHELL_STATUS_ERROR;
        result->count = subcmd_idx;
        return SHELL_EPARSE;
      }
      uint32_t string_len = string_end - string_start;
      uint32_t redirect_prefix_start = fast_document_prefix(&documents, pos);
      shell_pipeline_prefix_state_t document_prefix = documents.before_prefix;
      bool modified_document_stage =
          document_prefix.valid && document_prefix.has_modifier &&
          documents.before_prefix_open && execution_pipeline_start;
      bool trailing_group_redirect =
          last_closed_group_end != UINT32_MAX &&
          shell_source_skip_inline_continuations(cmd, pos,
                                                 last_closed_group_end) == pos;
      if (!trailing_group_redirect && last_closed_group_end != UINT32_MAX &&
          redirect_prefix_start > last_closed_group_end)
        trailing_group_redirect =
            shell_source_skip_inline_continuations(cmd, redirect_prefix_start,
                                                   last_closed_group_end) ==
            redirect_prefix_start;
      if (!trailing_group_redirect && subcmd_start == last_closed_group_end &&
          redirect_prefix_start >= subcmd_start)
        trailing_group_redirect = shell_source_redirect_list_before_group(
            cmd, subcmd_start, redirect_prefix_start);
      // End current subcommand if it has content (trim whitespace)
      if (!modified_document_stage && subcmd_start < pos) {
        uint32_t s = subcmd_start;
        uint32_t e =
            redirect_prefix_start >= subcmd_start ? redirect_prefix_start : pos;
        s = fast_range_trim_start(cmd, s, e);
        e = fast_range_trim_end(cmd, s, e);
        if (s < e) {
          /* A trailing compound here-string consumes no range itself, but
           * the preceding ordinary redirect still does. Do not silently
           * discard that range when the caller's table is full. */
          if (subcmd_idx >= max_cmds)
            goto truncated;
          result->cmds[subcmd_idx].start = s;
          result->cmds[subcmd_idx].len = e - s;
          result->cmds[subcmd_idx].type = current_type;
          result->cmds[subcmd_idx].pipe_input_mode = current_pipe_input_mode;
          result->cmds[subcmd_idx].features = 0;
          result->cmds[subcmd_idx].group_depth = group_depth;
          result->cmds[subcmd_idx].group_kinds = group_kinds;
          CURRENT_SECTION(result->cmds[subcmd_idx].role,
                          result->cmds[subcmd_idx].arm);
          if (group_kinds & SHELL_GROUP_IF)
            result->cmds[subcmd_idx].features |= SHELL_FEAT_IF;
          DETECT_RANGE_FEATURES(s, e - s, &result->cmds[subcmd_idx].features);
          subcmd_idx++;
          /* The incoming pipe belongs to the command stage, not to each
           * subsequently emitted redirect fragment. */
          current_pipe_input_mode = SHELL_PIPE_MODE_NONE;
        }
      }

      // Only a retained here-string range consumes a command slot.
      if (!trailing_group_redirect && subcmd_idx >= max_cmds) {
        result->status = SHELL_STATUS_TRUNCATED;
        result->count = subcmd_idx;
        goto truncated;
      }

      pos = string_end;
      if (trailing_group_redirect) {
        /* A here-string after a compound group is a redirection on that
         * group, not a synthetic executable stage. */
        last_closed_group_end = pos;
        fragment_start = subcmd_start = pos;
        fragment_prefix =
            documents.state.lexical_prefix |
            (documents.declaration_operands ? LEXICAL_DECLARATION_OPERANDS : 0);
        current_type = SHELL_TYPE_SIMPLE;
        continue;
      }
      // Record herestring subcommand: <<< + string
      result->cmds[subcmd_idx].start = herestring_start;
      result->cmds[subcmd_idx].len = (pos - herestring_start);
      result->cmds[subcmd_idx].type = SHELL_TYPE_HERESTRING;
      result->cmds[subcmd_idx].pipe_input_mode = current_pipe_input_mode;
      result->cmds[subcmd_idx].features = SHELL_FEAT_HERESTRING;
      if (redirect_prefix_start < herestring_start &&
          cmd[redirect_prefix_start] == '{')
        result->cmds[subcmd_idx].features |= SHELL_FEAT_NAMED_FD;
      /* The operand is data, not a control-flow command, but its variable,
       * command and process expansions belong to this execution stage. */
      detect_expansion_features(cmd + string_start, string_len, false, false,
                                &result->cmds[subcmd_idx].features, false);
      result->cmds[subcmd_idx].group_depth = group_depth;
      result->cmds[subcmd_idx].group_kinds = group_kinds;
      CURRENT_SECTION(result->cmds[subcmd_idx].role,
                      result->cmds[subcmd_idx].arm);
      if (group_kinds & SHELL_GROUP_IF)
        result->cmds[subcmd_idx].features |= SHELL_FEAT_IF;
      result->cmds[subcmd_idx].modifiers =
          modified_document_stage && document_prefix.negation_count != 0
              ? SHELL_CMD_MOD_PIPE_NEGATED
              : 0;
      result->cmds[subcmd_idx].pipeline_negation_count =
          modified_document_stage ? document_prefix.negation_count : 0;
      if (modified_document_stage &&
          document_prefix.time_mode != SHELL_PIPE_TIME_NONE) {
        result->cmds[subcmd_idx].modifiers |= SHELL_CMD_MOD_PIPE_TIMED;
        result->cmds[subcmd_idx].pipeline_time_mode =
            (uint8_t)document_prefix.time_mode;
        result->cmds[subcmd_idx].pipeline_time_direct = true;
      }
      subcmd_idx++;

      // Start next fragment of the same command.
      fragment_start = subcmd_start = pos;
      fragment_prefix =
          documents.state.lexical_prefix |
          (documents.declaration_operands ? LEXICAL_DECLARATION_OPERANDS : 0);
      current_type = SHELL_TYPE_SIMPLE;
      current_pipe_input_mode = SHELL_PIPE_MODE_NONE;

      /* Real line endings terminate the stage; only inline trivia and
       * escaped line endings may be consumed here. */
      pos = (uint32_t)shell_source_skip_inline_continuations(cmd, cmd_len, pos);
      continue;
    }

    // Check for HEREDOC << (heredoc) - only if not <<< and NOT inside
    // arithmetic
    size_t heredoc_operator_after = 0;
    if (arith_depth == 0 && c == '<' &&
        shell_source_match_logical_punctuation(cmd, cmd_len, pos, "<<",
                                               &heredoc_operator_after)) {
      uint32_t redirect_prefix_start = fast_document_prefix(&documents, pos);
      shell_pipeline_prefix_state_t document_prefix = documents.before_prefix;
      bool modified_document_stage =
          document_prefix.valid && document_prefix.has_modifier &&
          documents.before_prefix_open && execution_pipeline_start;
      /* A trailing group redirection may carry an io_number immediately
       * before `<<`.  It is still a redirect on the completed group, not a
       * synthetic command containing that number. */
      bool trailing_group_redirect =
          last_closed_group_end != UINT32_MAX &&
          shell_source_skip_inline_continuations(cmd, pos,
                                                 last_closed_group_end) == pos;
      if (!trailing_group_redirect) {
        size_t descriptor_after = 0;
        uint32_t descriptor = 0;
        bool numeric_prefix =
            shell_source_parse_io_number(cmd, redirect_prefix_start, pos,
                                         &descriptor_after, &descriptor) ==
                SHELL_SOURCE_IO_NUMBER_VALID &&
            descriptor_after == pos;
        trailing_group_redirect =
            last_closed_group_end != UINT32_MAX &&
            redirect_prefix_start > last_closed_group_end &&
            shell_source_skip_inline_continuations(cmd, redirect_prefix_start,
                                                   last_closed_group_end) ==
                redirect_prefix_start &&
            (numeric_prefix || redirect_prefix_start != pos);
      }
      /* A preceding ordinary redirect still has its own structural range,
       * but does not end the group's trailing redirect list. */
      bool group_tail = trailing_group_redirect ||
                        (subcmd_start == last_closed_group_end &&
                         redirect_prefix_start >= subcmd_start &&
                         shell_source_redirect_list_before_group(
                             cmd, subcmd_start, redirect_prefix_start));
      // End current subcommand if it has content (trim whitespace)
      if (!trailing_group_redirect && !modified_document_stage &&
          subcmd_idx < max_cmds && subcmd_start < pos) {
        uint32_t s = subcmd_start;
        uint32_t e =
            redirect_prefix_start >= subcmd_start ? redirect_prefix_start : pos;
        s = fast_range_trim_start(cmd, s, e);
        e = fast_range_trim_end(cmd, s, e);
        if (s < e) {
          result->cmds[subcmd_idx].start = s;
          result->cmds[subcmd_idx].len = e - s;
          result->cmds[subcmd_idx].type = current_type;
          result->cmds[subcmd_idx].pipe_input_mode = current_pipe_input_mode;
          result->cmds[subcmd_idx].features = 0;
          result->cmds[subcmd_idx].group_depth = group_depth;
          result->cmds[subcmd_idx].group_kinds = group_kinds;
          CURRENT_SECTION(result->cmds[subcmd_idx].role,
                          result->cmds[subcmd_idx].arm);
          if (group_kinds & SHELL_GROUP_IF)
            result->cmds[subcmd_idx].features |= SHELL_FEAT_IF;
          DETECT_RANGE_FEATURES(s, e - s, &result->cmds[subcmd_idx].features);
          subcmd_idx++;
          current_pipe_input_mode = SHELL_PIPE_MODE_NONE;
        }
      }

      // Start heredoc as new subcommand
      if (subcmd_idx >= max_cmds) {
        result->status = SHELL_STATUS_TRUNCATED;
        result->count = subcmd_idx;
        goto truncated;
      }

      // Find heredoc delimiter (word after <<).  This is a shell word rather
      // than a whitespace-delimited string: quotes and backslash escapes may
      // be part of its spelling.  Keep this in lockstep with the body scanner
      // so the marker range ends after the complete raw delimiter word.
      uint32_t heredoc_start = pos;
      if (!trailing_group_redirect)
        heredoc_prefix_start = redirect_prefix_start;
      size_t delimiter_position = heredoc_operator_after;
      shell_source_pending_heredoc_t pending;
      bool delimiter_valid = shell_source_parse_heredoc_delimiter(
          cmd, cmd_len, &delimiter_position, &pending);

      if (!delimiter_valid) {
        size_t delimiter_start = heredoc_operator_after;
        if (delimiter_start < cmd_len && cmd[delimiter_start] == '-')
          delimiter_start++;
        while (delimiter_start < cmd_len &&
               (cmd[delimiter_start] == ' ' || cmd[delimiter_start] == '\t'))
          delimiter_start++;
        if (delimiter_start < cmd_len &&
            (cmd[delimiter_start] == '(' || cmd[delimiter_start] == ')')) {
          /* An unquoted parenthesis is shell syntax, not a heredoc delimiter.
           * In particular, `<< (word)` cannot become a redirect followed by
           * a command group. */
          result->status = SHELL_STATUS_ERROR;
          result->count = subcmd_idx;
          return SHELL_EPARSE;
        }
        // No delimiter found - treat as less-than
        pos = heredoc_start + 1;
      } else {
        pos = (uint32_t)delimiter_position;
        // Record heredoc subcommand: include << and delimiter
        result->cmds[subcmd_idx].start = heredoc_start;
        result->cmds[subcmd_idx].len = (pos - heredoc_start); // << + delimiter
        result->cmds[subcmd_idx].type = SHELL_TYPE_HEREDOC;
        result->cmds[subcmd_idx].pipe_input_mode = current_pipe_input_mode;
        result->cmds[subcmd_idx].features = SHELL_FEAT_HEREDOC;
        if (redirect_prefix_start < heredoc_start &&
            cmd[redirect_prefix_start] == '{')
          result->cmds[subcmd_idx].features |= SHELL_FEAT_NAMED_FD;
        result->cmds[subcmd_idx].group_depth = group_depth;
        result->cmds[subcmd_idx].group_kinds = group_kinds;
        CURRENT_SECTION(result->cmds[subcmd_idx].role,
                        result->cmds[subcmd_idx].arm);
        if (group_kinds & SHELL_GROUP_IF)
          result->cmds[subcmd_idx].features |= SHELL_FEAT_IF;
        result->cmds[subcmd_idx].modifiers =
            modified_document_stage && document_prefix.negation_count != 0
                ? SHELL_CMD_MOD_PIPE_NEGATED
                : 0;
        result->cmds[subcmd_idx].pipeline_negation_count =
            modified_document_stage ? document_prefix.negation_count : 0;
        if (modified_document_stage &&
            document_prefix.time_mode != SHELL_PIPE_TIME_NONE) {
          result->cmds[subcmd_idx].modifiers |= SHELL_CMD_MOD_PIPE_TIMED;
          result->cmds[subcmd_idx].pipeline_time_mode =
              (uint8_t)document_prefix.time_mode;
          result->cmds[subcmd_idx].pipeline_time_direct = true;
        }
        subcmd_idx++;

        // Start next fragment of the same command after the delimiter.
        if (group_tail)
          last_closed_group_end = pos;
        fragment_start = subcmd_start = pos;
        fragment_prefix =
            documents.state.lexical_prefix |
            (documents.declaration_operands ? LEXICAL_DECLARATION_OPERANDS : 0);
        current_type = SHELL_TYPE_SIMPLE;
        current_pipe_input_mode = SHELL_PIPE_MODE_NONE;

        pos =
            (uint32_t)shell_source_skip_inline_continuations(cmd, cmd_len, pos);
        continue;
      }
    }

    /* Close an ordinary parenthesized group after recording its final
     * command.  The group itself is represented by group_depth metadata. */
    if (closes_group) {
      if (brace_group_depth > 0) {
        if (brace_group_stack_depth == 0 ||
            brace_group_stack[brace_group_stack_depth - 1] !=
                SHELL_GROUP_SUBSHELL) {
          result->status = SHELL_STATUS_ERROR;
          result->count = subcmd_idx;
          return SHELL_EPARSE;
        }
        brace_group_stack_depth--;
      }
      if (subcmd_start < pos)
        RECORD_SUBCMD(subcmd_start, pos, current_type);
      CLOSE_GROUP(SHELL_GROUP_SUBSHELL, pos + 1);
      last_closed_group_end = pos + 1;
      group_paren_depth--;
      group_depth--;
      if (group_paren_depth == 0)
        group_kinds &= (uint8_t)~SHELL_GROUP_SUBSHELL;
      pos++;
      subcmd_start = pos;
      current_type = SHELL_TYPE_SIMPLE;
      comment_start = UINT32_MAX;
      continue;
    }

    // Check for separators (but not if inside arithmetic - there < > are
    // operators)
    if (arith_depth == 0 && substitution_paren_depth == 0 && is_separator(c)) {
      /* A lone '&' backgrounds the preceding command and starts a new
       * execution unit. It is distinct from logical AND (&&). */
      size_t operator_after = pos;
      bool logical_and =
          c == '&' && shell_source_match_logical_punctuation(
                          cmd, cmd_len, pos, "&&", &operator_after);
      bool logical_or =
          c == '|' && shell_source_match_logical_punctuation(
                          cmd, cmd_len, pos, "||", &operator_after);
      if (c == '&' && !logical_and) {
        if (subcmd_start < pos)
          RECORD_SUBCMD(subcmd_start, pos, current_type);
        if (subcmd_idx > 0) {
          if (last_closed_group_end == UINT32_MAX)
            result->cmds[subcmd_idx - 1].features |= SHELL_FEAT_BACKGROUND;
          else if (subcmd_idx > last_closed_group_first_command)
            compound_background[subcmd_idx - 1] = true;
        }
        pos++;
        subcmd_start = pos;
        current_type = SHELL_TYPE_BACKGROUND;
        execution_pipeline_start = true;
        current_pipe_input_mode = SHELL_PIPE_MODE_NONE;
        comment_start = UINT32_MAX;
        last_closed_group_end = UINT32_MAX;
        continue;
      }

      // Handle &&
      if (logical_and) {
        // End current subcommand (trim whitespace)
        if (subcmd_start < pos) {
          uint32_t s = subcmd_start;
          uint32_t e = range_end_before_comment(s, pos, comment_start);
          s = fast_range_trim_start(cmd, s, e);
          e = fast_range_trim_end(cmd, s, e);
          if (s < e) {
            if (subcmd_idx >= max_cmds) {
              result->status = SHELL_STATUS_TRUNCATED;
              result->count = subcmd_idx;
              goto truncated;
            }
            result->cmds[subcmd_idx].start = s;
            result->cmds[subcmd_idx].len = e - s;
            result->cmds[subcmd_idx].type = current_type;
            result->cmds[subcmd_idx].pipe_input_mode = current_pipe_input_mode;
            result->cmds[subcmd_idx].features = 0;
            result->cmds[subcmd_idx].group_depth = group_depth;
            result->cmds[subcmd_idx].group_kinds = group_kinds;
            CURRENT_SECTION(result->cmds[subcmd_idx].role,
                            result->cmds[subcmd_idx].arm);
            if (group_kinds & SHELL_GROUP_IF)
              result->cmds[subcmd_idx].features |= SHELL_FEAT_IF;
            DETECT_RANGE_FEATURES(s, e - s, &result->cmds[subcmd_idx].features);
            subcmd_idx++;
          }
        }

        // Start new subcommand with AND type
        pos = (uint32_t)operator_after;
        subcmd_start = pos;
        current_type = SHELL_TYPE_AND;
        execution_pipeline_start = true;
        current_pipe_input_mode = SHELL_PIPE_MODE_NONE;
        last_closed_group_end = UINT32_MAX;
        continue;
      }

      // Handle ||
      if (logical_or) {
        // End current subcommand (trim whitespace)
        if (subcmd_start < pos) {
          uint32_t s = subcmd_start;
          uint32_t e = pos;
          s = fast_range_trim_start(cmd, s, e);
          e = fast_range_trim_end(cmd, s, e);
          if (s < e) {
            if (subcmd_idx >= max_cmds) {
              result->status = SHELL_STATUS_TRUNCATED;
              result->count = subcmd_idx;
              goto truncated;
            }
            result->cmds[subcmd_idx].start = s;
            result->cmds[subcmd_idx].len = e - s;
            result->cmds[subcmd_idx].type = current_type;
            result->cmds[subcmd_idx].pipe_input_mode = current_pipe_input_mode;
            result->cmds[subcmd_idx].features = 0;
            result->cmds[subcmd_idx].group_depth = group_depth;
            result->cmds[subcmd_idx].group_kinds = group_kinds;
            CURRENT_SECTION(result->cmds[subcmd_idx].role,
                            result->cmds[subcmd_idx].arm);
            if (group_kinds & SHELL_GROUP_IF)
              result->cmds[subcmd_idx].features |= SHELL_FEAT_IF;
            DETECT_RANGE_FEATURES(s, e - s, &result->cmds[subcmd_idx].features);
            subcmd_idx++;
          }
        }

        // Start new subcommand with OR type
        pos = (uint32_t)operator_after;
        subcmd_start = pos;
        current_type = SHELL_TYPE_OR;
        execution_pipeline_start = true;
        current_pipe_input_mode = SHELL_PIPE_MODE_NONE;
        last_closed_group_end = UINT32_MAX;
        continue;
      }

      // Handle |
      if (c == '|') {
        // End current subcommand (trim whitespace)
        if (subcmd_start < pos) {
          uint32_t s = subcmd_start;
          uint32_t e = pos;
          s = fast_range_trim_start(cmd, s, e);
          e = fast_range_trim_end(cmd, s, e);
          if (s < e) {
            if (subcmd_idx >= max_cmds) {
              result->status = SHELL_STATUS_TRUNCATED;
              result->count = subcmd_idx;
              goto truncated;
            }
            result->cmds[subcmd_idx].start = s;
            result->cmds[subcmd_idx].len = e - s;
            result->cmds[subcmd_idx].type = current_type;
            result->cmds[subcmd_idx].pipe_input_mode = current_pipe_input_mode;
            result->cmds[subcmd_idx].features = 0;
            result->cmds[subcmd_idx].group_depth = group_depth;
            result->cmds[subcmd_idx].group_kinds = group_kinds;
            CURRENT_SECTION(result->cmds[subcmd_idx].role,
                            result->cmds[subcmd_idx].arm);
            if (group_kinds & SHELL_GROUP_IF)
              result->cmds[subcmd_idx].features |= SHELL_FEAT_IF;
            DETECT_RANGE_FEATURES(s, e - s, &result->cmds[subcmd_idx].features);
            subcmd_idx++;
          }
        }

        // Start new subcommand with PIPELINE type
        if (subcmd_idx > 0 && (last_closed_group_end == UINT32_MAX ||
                               subcmd_idx > last_closed_group_first_command))
          result->cmds[subcmd_idx - 1].features |= SHELL_FEAT_PIPELINE;
        size_t pipe_after = pos + 1;
        bool pipe_stderr = shell_source_match_logical_punctuation(
            cmd, cmd_len, pos, "|&", &pipe_after);
        /* A failed multi-byte match deliberately leaves `pipe_after` at the
         * first byte.  Ordinary `|` must still consume itself; otherwise the
         * fast parser revisits the same source offset forever. */
        pos = (uint32_t)(pipe_stderr ? pipe_after : (size_t)pos + 1);
        subcmd_start = pos;
        current_type = SHELL_TYPE_PIPELINE;
        execution_pipeline_start = false;
        current_pipe_input_mode = pipe_stderr
                                      ? SHELL_PIPE_MODE_STDOUT_AND_STDERR
                                      : SHELL_PIPE_MODE_STDOUT;
        last_closed_group_end = UINT32_MAX;
        continue;
      }

      // Handle ; and newlines as command separators
      if (c == ';' || c == '\n') {
        bool separator_token = fast_lexical_token_at(&documents, pos);
        // End current subcommand (trim whitespace)
        bool pending_list_continuation =
            (current_type == SHELL_TYPE_PIPELINE ||
             current_type == SHELL_TYPE_AND || current_type == SHELL_TYPE_OR) &&
            separator_token && documents.before_syntax_end <= subcmd_start;
        /* A bare negator cannot continue across LF. The shared grammar
         * boundary owns that diagnosis; no source-prefix rescan is needed. */
        if (subcmd_start < pos) {
          uint32_t s = subcmd_start;
          uint32_t e = range_end_before_comment(s, pos, comment_start);
          s = fast_range_trim_start(cmd, s, e);
          e = fast_range_trim_end(cmd, s, e);
          /* POSIX linebreaks after a pending pipeline or AND/OR connector
           * continue the next stage. The full tokenizer already recognizes
           * this grammar; retain the fast parser's connector metadata rather
           * than silently turning it into a semicolon relation. */
          if (s < e && !pending_list_continuation) {
            if (subcmd_idx >= max_cmds) {
              result->status = SHELL_STATUS_TRUNCATED;
              result->count = subcmd_idx;
              goto truncated;
            }
            result->cmds[subcmd_idx].start = s;
            result->cmds[subcmd_idx].len = e - s;
            result->cmds[subcmd_idx].type = current_type;
            result->cmds[subcmd_idx].pipe_input_mode = current_pipe_input_mode;
            result->cmds[subcmd_idx].features = 0;
            result->cmds[subcmd_idx].group_depth = group_depth;
            result->cmds[subcmd_idx].group_kinds = group_kinds;
            CURRENT_SECTION(result->cmds[subcmd_idx].role,
                            result->cmds[subcmd_idx].arm);
            if (group_kinds & SHELL_GROUP_IF)
              result->cmds[subcmd_idx].features |= SHELL_FEAT_IF;
            DETECT_RANGE_FEATURES(s, e - s, &result->cmds[subcmd_idx].features);
            subcmd_idx++;
          }
        }

        if (pending_list_continuation) {
          pos++;
          subcmd_start = pos;
          comment_start = UINT32_MAX;
          continue;
        }
        // Start new subcommand with SEMICOLON type
        pos++;
        subcmd_start = pos;
        current_type = SHELL_TYPE_SEMICOLON;
        execution_pipeline_start = true;
        current_pipe_input_mode = SHELL_PIPE_MODE_NONE;
        comment_start = UINT32_MAX;
        last_closed_group_end = UINT32_MAX;
        continue;
      }

      // Handle < and > (redirects) - skip but don't break subcommand
      // But NOT if inside arithmetic - there they're operators, not redirects
      if ((c == '<' || c == '>') && arith_depth == 0) {
        // Check for process substitution: >(cmd) or <(cmd)
        size_t process_open = 0;
        if (shell_source_process_substitution_open(cmd, cmd_len, pos,
                                                   &process_open)) {
          size_t after = 0;
          if (!shell_source_find_balanced_parentheses(cmd, cmd_len,
                                                      process_open, &after) ||
              after > UINT32_MAX) {
            result->status = SHELL_STATUS_ERROR;
            result->count = subcmd_idx;
            return SHELL_EPARSE;
          }
          pos = (uint32_t)after;
          if (current_type == SHELL_TYPE_SIMPLE) {
            current_type = SHELL_TYPE_SUBSTITUTION;
          }
          continue;
        }
        /* Recognize redirect operators beginning with '<' or '>': <<, >>, <>,
         * >|, <& and >&. Combined &> and &>> redirects are handled
         * separately. */
        bool is_double_redirect = false;
        bool is_extended_redirect = false;
        bool is_fd_redirect = false; // >& or <& (file descriptor redirect)
        size_t redirect_after = (size_t)pos + 1;
        size_t redirect_next =
            shell_source_logical_following(cmd, cmd_len, pos);
        if (redirect_next < cmd_len) {
          if (cmd[redirect_next] == c) {
            // >>, <<
            is_double_redirect = true;
            redirect_after = redirect_next + 1;
          } else if ((c == '>' && cmd[redirect_next] == '|') ||
                     (c == '<' && cmd[redirect_next] == '>')) {
            is_extended_redirect = true;
            redirect_after = redirect_next + 1;
          } else if (cmd[redirect_next] == '&') {
            // >& or <& (fd redirect)
            is_fd_redirect = true;
            redirect_after = redirect_next + 1;
          }
        }
        pos = (uint32_t)redirect_after;
        /* Digits right after the operator are its target file name: `>2` and
         * `>22` are valid. Digits that touch another redirect operator are
         * instead that operator's IO number, which leaves this one without a
         * target: Bash rejects `>2>x` and `>2<x`. `>2>(cmd)` is a process
         * substitution word, so it stays a valid target. */
        if (!is_double_redirect && !is_fd_redirect && !is_extended_redirect) {
          size_t target_after = 0;
          uint32_t descriptor = 0;
          if (shell_source_parse_io_number(cmd, pos, cmd_len, &target_after,
                                           &descriptor) ==
              SHELL_SOURCE_IO_NUMBER_VALID) {
            size_t touching = shell_source_skip_escaped_line_endings(
                cmd, cmd_len, target_after);
            if (touching < cmd_len &&
                (cmd[touching] == '<' || cmd[touching] == '>') &&
                !shell_source_process_substitution_open(cmd, cmd_len, touching,
                                                        NULL)) {
              result->status = SHELL_STATUS_ERROR;
              result->count = subcmd_idx;
              return SHELL_EPARSE;
            }
          }
        }
        pos =
            (uint32_t)shell_source_skip_inline_continuations(cmd, cmd_len, pos);
        // Validate: redirect must be followed by a valid target
        // Check for end of input or invalid next character
        if (pos >= cmd_len) {
          // No target after redirect - invalid
          result->status = SHELL_STATUS_ERROR;
          result->count = subcmd_idx;
          return SHELL_EPARSE;
        }

        // The operand follows the operator, including the descriptor forms
        // above (>&1, 2>&1). The checks below reject an operand that begins
        // with an operator, comment or newline.
        char next_ch = cmd[pos];
        /* A process substitution may be the target of an ordinary redirect:
         * `2> >(consumer)` and `0< <(producer)`. Leave its opener for the
         * normal process-substitution scanner on the next iteration. */
        bool process_sub_target =
            (next_ch == '<' || next_ch == '>') &&
            shell_source_process_substitution_open(cmd, cmd_len, pos, NULL);
        /* Process substitution is one shell word. The opener must be
         * contiguous with `<` or `>`: `> (command)` is a syntax error, not a
         * redirect to a parenthesized command group. The same spelling is not
         * a valid unquoted heredoc delimiter either. */
        bool bare_group_operand = next_ch == '(';
        if (bare_group_operand) {
          result->status = SHELL_STATUS_ERROR;
          result->count = subcmd_idx;
          return SHELL_EPARSE;
        }
        // Redirect target can't be an operator or an unquoted comment,
        // except process substitution.  Inline continuations have already
        // been removed; an ordinary physical line break remains an error.
        if (!process_sub_target &&
            (next_ch == '<' || next_ch == '>' || next_ch == '|' ||
             next_ch == ';' || next_ch == '&' || next_ch == '#' ||
             next_ch == '\n')) {
          result->status = SHELL_STATUS_ERROR;
          result->count = subcmd_idx;
          return SHELL_EPARSE;
        }
        continue;
      }
    }

    pos++;
  }

  if (case_group_depth || brace_group_depth != 0 ||
      brace_group_stack_depth != 0) {
  invalid_case:
    result->status = SHELL_STATUS_ERROR;
    result->count = subcmd_idx;
    return SHELL_EPARSE;
  }
  /* Diagnostic parenthesized prefixes retain their private descriptors
   * through normalization. Dropping the open parent here also drops closed
   * children whose pipeline boundaries are needed by retained ranges. */
  if (group_descriptor_depth != 0 && limits->strict_mode) {
    result->status = SHELL_STATUS_ERROR;
    result->count = subcmd_idx;
    return SHELL_EPARSE;
  }

  // End final subcommand
  if (subcmd_start < pos) {
    // Trim only separator trivia; escaped whitespace remains word content.
    uint32_t start_pos = subcmd_start;
    uint32_t end_pos = range_end_before_comment(start_pos, pos, comment_start);
    start_pos = fast_range_trim_start(cmd, start_pos, end_pos);
    /* In a diagnostic unfinished quote/substitution, EOF whitespace is
     * part of the unfinished word, not list separator trivia. */
    if (!in_quotes && !unfinished_fragment)
      end_pos = fast_range_trim_end(cmd, start_pos, end_pos);

    if (start_pos < end_pos) {
      if (subcmd_idx == max_cmds) {
        result->status = SHELL_STATUS_TRUNCATED;
        result->count = subcmd_idx;
        goto truncated;
      }
      result->cmds[subcmd_idx].start = start_pos;
      result->cmds[subcmd_idx].len = end_pos - start_pos;
      result->cmds[subcmd_idx].type = current_type;
      result->cmds[subcmd_idx].pipe_input_mode = current_pipe_input_mode;
      result->cmds[subcmd_idx].features = 0;
      result->cmds[subcmd_idx].group_depth = group_depth;
      result->cmds[subcmd_idx].group_kinds = group_kinds;
      CURRENT_SECTION(result->cmds[subcmd_idx].role,
                      result->cmds[subcmd_idx].arm);
      if (group_kinds & SHELL_GROUP_IF)
        result->cmds[subcmd_idx].features |= SHELL_FEAT_IF;
      DETECT_RANGE_FEATURES(start_pos, end_pos - start_pos,
                            &result->cmds[subcmd_idx].features);
      subcmd_idx++;
    }
  }

  /* The diagnostic path still relies on the control scan for compounds it
   * has not represented. Strict case parses already checked complete grammar.
   */
  if (!retained_case && shell_tokenizer_control_syntax(cmd, cmd_len) ==
                            SHELL_CONTROL_SYNTAX_INCOMPLETE) {
    result->status = SHELL_STATUS_ERROR;
    result->count = subcmd_idx;
    return SHELL_EPARSE;
  }

  /* Nonempty trivia-only source is valid but has no executable range. Redirects
   * without an operand and incomplete list operators have already returned
   * from the structural scan above, so no second raw-byte operator pass is
   * needed here. */
  if (subcmd_idx == 0) {
    if (retained_case ||
        shell_source_empty_kind(cmd, cmd_len) != SHELL_SOURCE_NONEMPTY) {
      result->count = 0;
      if (retained_case &&
          !normalize_pipeline_modifiers(cmd, cmd_len, result)) {
        result->status = SHELL_STATUS_ERROR;
        return SHELL_EPARSE;
      }
      normalize_result_metadata(cmd, cmd_len, result, heredoc_bodies,
                                heredoc_body_count, compound_background);
      discard_open_group_suffix(result);
      result->status = SHELL_STATUS_OK;
      return SHELL_OK;
    }
    result->status = SHELL_STATUS_ERROR;
    result->count = 0;
    return SHELL_EPARSE;
  }

  // Ensure each parsed subcommand has real content beyond redirect/separator
  // syntax.
  bool has_command_content = false;
  for (uint32_t i = 0; i < subcmd_idx; i++) {
    uint32_t start = result->cmds[i].start;
    uint32_t len = result->cmds[i].len;

    // Check if this subcommand has actual content (not just redirect chars)
    for (uint32_t j = 0; j < len; j++) {
      char ch = cmd[start + j];
      // Skip redirect operators and separators
      if (ch == '<' || ch == '>' || ch == ';' || ch == '|' || ch == '&') {
        continue;
      }
      // Skip whitespace
      if (shell_source_space((unsigned char)ch)) {
        continue;
      }
      // This subcommand has actual command content
      has_command_content = true;
      break;
    }
    if (has_command_content)
      break;
  }

  if (!has_command_content) {
    result->status = SHELL_STATUS_ERROR;
    result->count = 0;
    return SHELL_EPARSE;
  }

  /* A literal final '|', ';', or '&' may be quoted or escaped. The scanner's
   * pending list state, rather than a raw source-byte check, is authoritative
   * for an actual trailing operator. */
  if (subcmd_start >= cmd_len && subcmd_idx > 0) {
    // The last thing we saw was a separator - check what type
    // If current_type is PIPELINE/SEMICOLON/AND/OR, we have a trailing
    // separator
    if (current_type == SHELL_TYPE_PIPELINE || current_type == SHELL_TYPE_AND ||
        current_type == SHELL_TYPE_OR) {
      result->status = SHELL_STATUS_ERROR;
      result->count = subcmd_idx;
      return SHELL_EPARSE;
    }
  }

  result->count = subcmd_idx;
  /* An open diagnostic group reaches the received EOF. Its private range
   * interval is known now, although its closing source offset is not. */
  for (uint32_t g = 0; g < result->group_count; ++g) {
    shell_group_t *group = &result->groups[g];
    if (!group->end)
      group->command_count = (uint16_t)(result->count - group->first_command);
  }
  if (!normalize_pipeline_modifiers(cmd, cmd_len, result)) {
    result->status = SHELL_STATUS_ERROR;
    return SHELL_EPARSE;
  }
  normalize_result_metadata(cmd, cmd_len, result, heredoc_bodies,
                            heredoc_body_count, compound_background);
  discard_open_group_suffix(result);
  result->status = SHELL_STATUS_OK;
  return SHELL_OK;

truncated:
  result->status = SHELL_STATUS_TRUNCATED;
  result->count = subcmd_idx;
  if (!normalize_pipeline_modifiers(cmd, cmd_len, result)) {
    result->status = SHELL_STATUS_ERROR;
    return SHELL_EPARSE;
  }
  normalize_result_metadata(cmd, cmd_len, result, heredoc_bodies,
                            heredoc_body_count, compound_background);
  discard_open_group_suffix(result);
  result->status = SHELL_STATUS_TRUNCATED;
  return SHELL_ETRUNC;
}

/* Neither validated grammar nor collected ranges qualify a resource-limited
 * metadata pass. Preserve the ordinary bounded range result only when no
 * shared resource failed. */
static SHELL_NONNULL(2) shell_error_t
    finish_fast_parse(shell_error_t error, shell_parse_result_t *result) {
  shell_error_t resource = shell_source_resource_error();
  if (resource != SHELL_OK) {
    memset(result, 0, sizeof(*result));
    result->status =
        resource == SHELL_ENOMEM ? SHELL_STATUS_ERROR : SHELL_STATUS_TRUNCATED;
    if (resource == SHELL_ETRUNC && shell_source_work_exhausted())
      result->status |= SHELL_STATUS_WORK_LIMIT;
    return resource;
  }
  return error;
}

shell_error_t shell_parse_fast(const char *cmd, size_t cmd_len,
                               const shell_limits_t *limits,
                               shell_parse_result_t *result) {
  SHELL_SOURCE_INLINE_STORAGE(inline_storage);

  SHELL_SOURCE_OPERATION_BEGIN(inline_storage, cmd, cmd_len);
  shell_source_workspace_scope_t previous;
  shell_source_workspace_begin(&previous, cmd, cmd_len,
                               limits ? limits->workspace : NULL,
                               limits ? limits->workspace_size : 0);
  shell_error_t error =
      shell_parse_fast_impl(cmd, cmd_len, limits, result, false);
  if (error != SHELL_OK)
    discard_open_group_suffix(result);
  error = finish_fast_parse(error, result);
  shell_source_workspace_end(&previous);
  shell_source_operation_end();
  return error;
}

shell_error_t shell_parse_prevalidated(const char *cmd, size_t cmd_len,
                                       const shell_limits_t *limits,
                                       shell_parse_result_t *result) {
  shell_error_t error =
      shell_parse_fast_impl(cmd, cmd_len, limits, result, true);
  return finish_fast_parse(error, result);
}

/**
 * Copy subcommand to buffer (null-terminated)
 */
size_t shell_subcommand_copy(const char *cmd, const shell_range_t *range,
                             char *buf, size_t buf_len) {
  if (buf_len == 0) {
    return 0;
  }

  if (range->len == 0) {
    buf[0] = '\0';
    return 0;
  }

  size_t copy_len = range->len;
  if (copy_len >= buf_len) {
    copy_len = buf_len - 1;
  }

  memmove(buf, cmd + range->start, copy_len);
  buf[copy_len] = '\0';
  return copy_len;
}

/**
 * Get subcommand pointer (not null-terminated)
 */
const char *shell_subcommand_view(const char *cmd, const shell_range_t *range,
                                  size_t *out_len) {
  if (out_len)
    *out_len = range->len;
  return cmd + range->start;
}

const char *shell_error_string(shell_error_t err) {
  switch (err) {
  case SHELL_OK:
    return "OK";
  case SHELL_EINPUT:
    return "Invalid input";
  case SHELL_ETRUNC:
    return "Truncated (limits exceeded)";
  case SHELL_EPARSE:
    return "Parse error";
  case SHELL_ENOMEM:
    return "Temporary parser allocation failed";
  default:
    return "Unknown error";
  }
}

void shell_feature_flags_from_bits(uint32_t features,
                                   shell_feature_flags_t *flags) {
  if (!flags)
    return;
  flags->has_vars = (features & SHELL_FEAT_VARS) != 0;
  flags->has_globs = (features & SHELL_FEAT_GLOBS) != 0;
  flags->has_subshell = (features & SHELL_FEAT_SUBSHELL) != 0;
  flags->has_arith = (features & SHELL_FEAT_ARITH) != 0;
  flags->has_heredoc = (features & SHELL_FEAT_HEREDOC) != 0;
  flags->has_herestring = (features & SHELL_FEAT_HERESTRING) != 0;
  flags->has_process_sub = (features & SHELL_FEAT_PROCESS_SUB) != 0;
  flags->has_loops = (features & SHELL_FEAT_LOOPS) != 0;
  flags->has_conditionals = (features & SHELL_FEAT_CONDITIONALS) != 0;
  flags->has_if = (features & SHELL_FEAT_IF) != 0;
  flags->has_case = (features & SHELL_FEAT_CASE) != 0;
  flags->has_subshell_file = (features & SHELL_FEAT_SUBSHELL_FILE) != 0;
  flags->has_pipeline = (features & SHELL_FEAT_PIPELINE) != 0;
  flags->has_group = (features & SHELL_FEAT_GROUP) != 0;
  flags->has_background = (features & SHELL_FEAT_BACKGROUND) != 0;
  flags->has_extglob = (features & SHELL_FEAT_EXTGLOB) != 0;
  flags->has_ansi_c_quote = (features & SHELL_FEAT_ANSI_C_QUOTE) != 0;
  flags->has_array = (features & SHELL_FEAT_ARRAY) != 0;
  flags->has_named_fd = (features & SHELL_FEAT_NAMED_FD) != 0;
  flags->has_combined_redirect = (features & SHELL_FEAT_COMBINED_REDIRECT) != 0;
}
