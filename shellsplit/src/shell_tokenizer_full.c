/* Lexical iteration, control/list/draft grammar and borrowed command records.
 * Supported-operation inspection is implemented by shell_semantics.c. */
#include "shell_tokenizer_full.h"
#include "alloc.h"
#include "shell_ascii.h"
#include "shell_conditional_internal.h"
#include "shell_keywords_internal.h"
#include "shell_semantics_internal.h"
#include "shell_source_admission_internal.h"
#include "shell_source_draft_internal.h"
#include "shell_source_internal.h"
#include "shell_token_context_internal.h"
#include "shell_token_regions_internal.h"
#include "shell_token_traits_internal.h"
#include "shell_tokenizer_full_internal.h"
#include "shell_word_view_internal.h"
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

void shell_tokenizer_arithmetic_content(const shell_token_t *token,
                                        bool complete, const char **content,
                                        size_t *content_length) {
  *content = token->start;
  *content_length = 0;
  size_t end = token->length;
  size_t open = shell_source_logical_following(token->start, end, 0);
  if (token->type == SHELL_TOKEN_ARITHMETIC)
    open = shell_source_logical_following(token->start, end, open);
  if (shell_source_resource_error() != SHELL_OK)
    return;
  if (complete) {
    size_t before_second =
        shell_source_skip_inline_continuations_backward(token->start, end - 1);
    if (shell_source_resource_error() != SHELL_OK)
      return;
    end = before_second - 1;
  }
  *content = token->start + open + 1;
  *content_length = end - open - 1;
}

/* Input is a required, domain-checked span. No grammar validation is needed
 * merely to initialize or rewind an iterator over that immutable span. */
void shell_tokenizer_init_prechecked(shell_tokenizer_state_t *state,
                                     const char *input, size_t input_length) {
  memset(state, 0, sizeof(*state));
  state->input = input;
  state->length = input_length;
  state->lexical_command_position = true;
  state->lexical_prefix = LEXICAL_TIME_ALLOWED | LEXICAL_ASSIGNMENT_ALLOWED;
}

bool shell_tokenizer_init(shell_tokenizer_state_t *state, const char *input,
                          size_t input_length, const shell_limits_t *limits) {
  shell_tokenizer_init_prechecked(state, input ? input : "", 0);
  if (limits) {
    state->workspace = limits->workspace;
    state->workspace_size = limits->workspace_size;
  }
  if (!input && input_length != 0)
    return false;
  SHELL_SOURCE_INLINE_STORAGE(storage);
  shell_source_iterator_scope_t previous;
  shell_source_iterator_begin(&previous, state->input, input_length,
                              &state->workspace, &state->workspace_size, true,
                              storage, sizeof storage / sizeof *storage);
  bool valid = shell_source_bytes_valid(state->input, input_length) &&
               !shell_source_work_exhausted() &&
               !shell_source_scratch_exhausted() &&
               !shell_source_structural_exhausted();
  shell_source_iterator_end(&previous, state->workspace, state->workspace_size);
  if (valid)
    state->length = input_length;
  return valid;
}

/* Public lexical iteration accepts size_t-sized inputs without the bounded
 * strict parser's group stack. Never let a source-controlled signed depth
 * wrap before reporting resource exhaustion. */
static SHELL_NONNULL(1) bool lexical_depth_push(int *depth) {
  if (*depth == INT_MAX) {
    shell_source_structural_fail();
    return false;
  }
  ++*depth;
  return true;
}

/* The iterator has established that this word occupies a reserved position. */
static SHELL_NONNULL(1, 2) bool check_keyword(shell_tokenizer_state_t *state,
                                              const shell_keyword_t *keyword) {
  int *depth;
  switch (keyword->depth) {
  case SHELL_KEYWORD_DEPTH_CONDITIONAL:
    depth = &state->if_depth;
    break;
  case SHELL_KEYWORD_DEPTH_LOOP:
    depth = &state->loop_depth;
    break;
  case SHELL_KEYWORD_DEPTH_CASE:
    depth = &state->case_depth;
    break;
  default:
    return true;
  }
  if (keyword->delta > 0)
    return lexical_depth_push(depth);
  if (*depth > 0)
    *depth += keyword->delta;
  return true;
}

static bool is_shell_operator(char c) {
  return c == '|' || c == '>' || c == '<' || c == '&' || c == ';' || c == '(' ||
         c == ')' || c == '{' || c == '}' || c == '$' || c == '`' || c == '[';
}

/* A dollar sign that opens no expansion is an ordinary word byte: `$/foo` and
 * `x$` are single words. Only `$(` and `$((` still end the word here, as they
 * begin a substitution of their own. State holds its input, and position is
 * within it. */
static SHELL_NONNULL(1) bool is_literal_dollar(
    const shell_tokenizer_state_t *state, size_t position) {
  size_t open = 0;
  return state->input[position] == '$' &&
         !shell_source_dollar_parentheses_open(state->input, state->length,
                                               position, &open) &&
         !shell_source_dollar_arithmetic_open(state->input, state->length,
                                              position, &open);
}

/* next() retains the end of the preceding logical word fragment. Operators
 * clear it, including compact close redirects, so adjacency after `>&-` is
 * different from adjacency after an ordinary dash in a word. */
static SHELL_NONNULL(1) bool token_starts_word(
    const shell_tokenizer_state_t *state) {
  return state->lexical_operand_end == 0 ||
         shell_source_skip_escaped_line_endings(state->input, state->length,
                                                state->lexical_operand_end) !=
             state->position;
}

/* Only a leading indexed assignment can absorb unquoted subscript blanks.
 * Declaration operands retain ordinary word boundaries; their special syntax
 * is the compound-array opener, not arbitrary assignment-looking operands.
 * end owns the assignment prefix through '=' or the compound body's '('. */
SHELL_NONNULL(1, 5)
array_word_t shell_tokenizer_array_assignment_probe(const char *input,
                                                    size_t length, size_t start,
                                                    bool leading, size_t *end) {
  if (!(shell_ascii_alpha((unsigned char)input[start]) || input[start] == '_'))
    return ARRAY_WORD_NONE;
  size_t limit = length;
  if (!leading && !shell_source_skip_shell_word(input, length, start, &limit))
    return ARRAY_WORD_NONE;
  size_t position = shell_source_prefix_identifier_end(input, length, start);
  if (shell_source_resource_error() != SHELL_OK)
    return ARRAY_WORD_NONE;
  bool indexed = false;
  if (position < length && input[position] == '[') {
    indexed = true;
    size_t close = 0;
    /* A declaration's ordinary word cannot acquire its closing bracket from
     * a later operand. Avoid preparing array facts for this negative shape. */
    if (!leading &&
        !shell_source_possible_indexed_assignment(input, limit, position))
      return ARRAY_WORD_NONE;
    if (!shell_source_skip_array_subscript(input, limit, position, &close))
      return leading && shell_source_resource_error() == SHELL_OK
                 ? ARRAY_WORD_UNCLASSIFIED
                 : ARRAY_WORD_NONE;
    position = shell_source_skip_escaped_line_endings(input, length, close);
  }
  if (position < length && input[position] == '+')
    position = shell_source_logical_following(input, length, position);
  if (shell_source_resource_error() != SHELL_OK)
    return ARRAY_WORD_NONE;
  if (position >= limit || input[position] != '=') {
    /* A final backslash can still become a removed LF before '=' or '+='.
     * Do not expose subscript parentheses as list syntax at that prefix. */
    bool pending = position == length ||
                   (position + 1 == length && input[position] == '\\');
    return leading && indexed && pending ? ARRAY_WORD_UNCLASSIFIED
                                         : ARRAY_WORD_NONE;
  }
  size_t rhs = shell_source_logical_following(input, length, position);
  if (shell_source_resource_error() != SHELL_OK)
    return ARRAY_WORD_NONE;
  if (rhs == length || input[rhs] != '(') {
    /* a[0]=value and map[key]+=value are still array syntax even though the
     * RHS is not a compound assignment. The semantic layer rejects them. */
    if (!indexed || !leading)
      return ARRAY_WORD_NONE;
    *end = position + 1;
    return ARRAY_WORD_INDEXED;
  }
  *end = rhs;
  return ARRAY_WORD_COMPOUND;
}

/* A redirect after an assignment blocks contextual subscript ownership.
 * Retain ordinary indexed-assignment prefixes, but require their entire
 * spelling through '=' to fit in one ordinary word. Compound assignments
 * cannot be recognized in this blocked role. Do not scan the RHS here:
 * an unfinished value must not erase a complete diagnostic prefix. */
static SHELL_NONNULL(1, 6) array_word_t
    array_assignment_in_role(const char *input, size_t length, size_t start,
                             bool leading, bool blocked, size_t *end) {
  array_word_t array = shell_tokenizer_array_assignment_probe(
      input, length, start, leading, end);
  if (!blocked)
    return array;
  if (array != ARRAY_WORD_INDEXED)
    return ARRAY_WORD_NONE;
  size_t word_end;
  return shell_source_skip_shell_word(input, *end, start, &word_end) &&
                 word_end == *end
             ? ARRAY_WORD_INDEXED
             : ARRAY_WORD_NONE;
}

bool shell_tokenizer_word_end(const char *source, size_t length,
                              const shell_token_t *token, size_t *end) {
  size_t start = token->position;
  size_t token_end = token->position + token->length;
  if (token->type == SHELL_TOKEN_ARRAY_ASSIGNMENT)
    start += token->length;
  if (!shell_source_skip_shell_word(source, length, start, end))
    return false;
  /* A leading NAME[...] at command position can contain shell punctuation
   * and whitespace. Resume after the contextual token if the generic scan
   * stopped inside it, so adjacent expansions and quotes stay in the word. */
  if (*end < token_end)
    return shell_source_skip_shell_word(source, length, token_end, end);
  return true;
}

static bool is_brace_group_delimiter(const shell_tokenizer_state_t *state,
                                     bool opening) {
  size_t p = state->position;
  if (p >= state->length)
    return false;
  bool operand = state->lexical_redirect_operand &&
                 (state->lexical_operand_end == 0 ||
                  shell_source_skip_escaped_line_endings(
                      state->input, p, state->lexical_operand_end) == p);
  /* A closing brace may also follow a conditional or arithmetic command
   * directly, as it follows a group. */
  bool compound_end = !opening && state->lexical_compound_end;
  if ((!state->lexical_command_position && !compound_end) || operand)
    return false;
  if (!opening && state->brace_group_depth == 0)
    return false;
  if (!opening &&
      !shell_source_brace_follows_boundary(state->input, state->length, p))
    return false;
  return shell_source_brace_word_ends(state->input, state->length, p);
}

static size_t
shell_tokenizer_group_depth(const shell_tokenizer_state_t *state) {
  return (size_t)state->paren_depth + (size_t)state->brace_group_depth +
         (size_t)state->if_group_depth;
}

static void shell_token_set_group_context(shell_token_t *token,
                                          size_t group_depth,
                                          uint8_t group_kinds) {
  token->group_depth = group_depth;
  token->group_kinds = group_kinds;
}

static bool
shell_token_return_current_group_context(const shell_tokenizer_state_t *state,
                                         shell_token_t *token) {
  shell_token_set_group_context(token, shell_tokenizer_group_depth(state),
                                state->group_kinds);
  return true;
}

static void skip_whitespace(shell_tokenizer_state_t *state) {
  while (state->position < state->length &&
         shell_source_blank((unsigned char)state->input[state->position])) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return;
    state->position++;
  }
}

static bool handle_quotes(shell_tokenizer_state_t *state) {
  char c = state->input[state->position];

  if (c == '"' || c == '\'') {
    if (!state->in_quotes) {
      state->in_quotes = true;
      state->quote_char = c;
      state->position++;
      return true;
    } else if (c == state->quote_char) {
      state->in_quotes = false;
      state->quote_char = '\0';
      state->position++;
      return true;
    }
  }

  /* Backslashes are literal in ordinary single quotes. In double quotes,
   * only the shell's five escapable bytes suppress the next byte's syntax.
   * ANSI-C quotes are consumed by their dedicated scanner. */
  if (c == '\\' && state->position + 1 < state->length &&
      (!state->in_quotes ||
       (state->quote_char == '"' &&
        strchr("$`\"\\\n", state->input[state->position + 1])))) {
    state->position += 2;
    return true;
  }

  return false;
}

/* Metadata for a recognized expansion's outer introducer and scalar
 * selector. Nested executable and arithmetic bodies own their own escapes;
 * neither a literal backslash nor an escape in such a body is an outer
 * word escape. The caller has already established the complete expansion. */
static bool expansion_header_has_escape(const char *input, size_t start,
                                        size_t after) {
  if (input[start] != '$')
    return false;
  size_t next = shell_source_logical_following(input, after, start);
  if (next != start + 1)
    return true;
  size_t open = 0;
  if (shell_source_dollar_arithmetic_open(input, after, start, &open))
    return open != start + 2 || shell_source_skip_inline_continuations_backward(
                                    input, after - 1) != after - 1;
  if (next < after && input[next] == '{') {
    size_t end = next + 1;
    bool indirect, length_operator;
    if (shell_source_skip_parameter_head(input, after, end, &end, &indirect,
                                         &length_operator) ==
        SHELL_SOURCE_PARAMETER_COMPLETE) {
      (void)length_operator;
      end = shell_source_skip_escaped_line_endings(input, after, end);
      if (shell_source_find_byte(input + next + 1, '\\', end - next - 1))
        return true;
      if (end < after && input[end] == '[') {
        size_t subscript_after;
        if (!shell_source_skip_array_subscript(input, after, end,
                                               &subscript_after))
          return false;
        end = shell_source_skip_escaped_line_endings(input, after,
                                                     subscript_after);
        if (end != subscript_after)
          return true;
      }
      if (indirect && end < after && (input[end] == '@' || input[end] == '*')) {
        size_t suffix = shell_source_logical_following(input, after, end);
        if (suffix < after && input[suffix] == '}' && suffix != end + 1)
          return true;
      }
    }
  }
  return false;
}

/* For an unfinished opaque expansion only its recognized introducer belongs
 * to the outer word. Never examine a possible closing delimiter or nested
 * body as if the expansion had been completely framed. */
static bool unfinished_expansion_has_escape(const char *input, size_t start,
                                            size_t end) {
  size_t open;
  if (shell_source_dollar_arithmetic_open(input, end, start, &open))
    return open != start + 2;
  if (shell_source_process_substitution_open(input, end, start, &open))
    return open != start + 1;
  return input[start] == '$' &&
         shell_source_logical_following(input, end, start) != start + 1;
}

/* The surrounding word owns the escapes in a pattern or parameter operand,
 * but not those in a nested executable or arithmetic body. The caller has
 * already framed the region. Use the same lexical quote/expansion boundaries
 * for standalone fragments and fragments joined to a literal word. */
static bool word_region_has_escape(const char *input, size_t start, size_t end,
                                   bool inherited_double, bool parameter_word,
                                   bool heredoc, unsigned depth);

typedef struct word_region_metadata_task {
  struct word_region_metadata_task *next;
  const char *input;
  size_t start, end;
  /* An array body walks one element per worklist turn and re-queues itself
   * with this resume state. previous also marks a resumed cursor: a walked
   * element always ends at a positive offset. */
  shell_source_array_elements_t elements;
  size_t previous;
  unsigned depth, requested;
  bool inherited_double, parameter_word, heredoc, array_body;
} word_region_metadata_task_t;

/* Reuse the local root within this walk. Additional tasks must survive
 * frame rewinds and can serve successive words in the enclosing walk. */
typedef struct word_region_metadata_work {
  word_region_metadata_task_t *discovered_head, *discovered_tail;
  word_region_metadata_task_t *local;
  word_region_metadata_task_t **free_tasks;
} word_region_metadata_work_t;

static _Thread_local word_region_metadata_work_t *word_metadata_work;

static SHELL_NONNULL(1) word_region_metadata_task_t *word_metadata_take_task(
    word_region_metadata_work_t *work) {
  if (shell_source_resource_error() != SHELL_OK)
    return NULL;
  word_region_metadata_task_t *task = work->local;
  if (task) {
    work->local = NULL;
    return task;
  }
  if (!work->free_tasks)
    work->free_tasks = shell_source_metadata_free_list();
  task = *work->free_tasks;
  if (task) {
    *work->free_tasks = task->next;
    return task;
  }
  return shell_source_record_push(sizeof(*task),
                                  _Alignof(word_region_metadata_task_t));
}

static SHELL_NONNULL(1, 2, 3) void word_metadata_recycle_task(
    word_region_metadata_work_t *work, word_region_metadata_task_t *task,
    word_region_metadata_task_t *root) {
  if (task == root) {
    work->local = root;
    return;
  }
  task->next = *work->free_tasks;
  *work->free_tasks = task;
}

static unsigned word_region_metadata(const char *input, size_t start,
                                     size_t end, bool inherited_double,
                                     bool parameter_word, bool heredoc,
                                     unsigned depth, unsigned requested,
                                     bool array_body);

static bool expansion_has_escape(const char *input, size_t start, size_t after,
                                 bool in_double, unsigned depth) {
  if (!shell_source_find_byte(input + start, '\\', after - start))
    return false;
  if (expansion_header_has_escape(input, start, after))
    return true;
  if (input[start] != '$' || depth >= SHELL_MAX_SUBCOMMANDS)
    return false;
  size_t brace;
  if (!shell_source_logical_next_is(input, after, start, '{', &brace)) {
    size_t scalar_after;
    return shell_source_skip_variable_expansion(input, after, start,
                                                &scalar_after) &&
           scalar_after == after;
  }
  size_t op, operand;
  if (!shell_source_skip_parameter_selector(input, after, brace + 1, &op) ||
      op >= after - 1 ||
      !shell_source_parameter_word_operator(input, after, op, &operand))
    return false;
  if (shell_source_find_byte(input + op, '\\', operand - op))
    return true;
  shell_source_parameter_operand_t kind =
      shell_source_parameter_operand(input, after, op);
  if (kind == SHELL_SOURCE_PARAMETER_SUBSTRING)
    return false; /* Arithmetic owns the substring expression. */
  return word_region_has_escape(
      input, operand, after - 1,
      in_double && kind == SHELL_SOURCE_PARAMETER_WORD, true, false, depth + 1);
}

/* A command-word subscript is scanned as one framed region. Recover its
 * quote and escape flags without interpreting the contents of child
 * expansions as outer-word syntax. Escape-only callers can still stop at
 * the first escape (and skip a region containing no backslashes). */
enum { WORD_REGION_ESCAPED = 1, WORD_REGION_QUOTED = 2 };

static bool parameter_operand_has_quote(const char *input, size_t start,
                                        size_t after, bool in_double,
                                        unsigned depth);

static SHELL_NONNULL(1) unsigned unfinished_parameter_metadata(
    const char *input, size_t start, size_t end, bool in_double, unsigned depth,
    unsigned requested);

static unsigned word_region_metadata_one(
    const char *input, size_t start, size_t end, bool inherited_double,
    bool parameter_word, bool heredoc, unsigned depth, unsigned requested,
    bool array_body, shell_source_array_elements_t elements, size_t previous) {
  if (start >= end || shell_source_resource_error() != SHELL_OK)
    return 0;
  /* An array body has no backslash to find: its request is reduced by the
   * driver, which also owns the walk's stopping condition. */
  if (!array_body && (requested & WORD_REGION_ESCAPED) &&
      !shell_source_find_byte(input + start, '\\', end - start))
    requested &= ~WORD_REGION_ESCAPED;
  if (!requested || shell_source_resource_error() != SHELL_OK)
    return 0;
  if (shell_source_work_exhausted())
    return 0;
  unsigned flags = 0;
  if (array_body) {
    /* The element walker distinguishes an index's literal '#' from a
     * comment between words. Only the latter is omitted from metadata.
     * One element per turn lets the driver's accumulated flags end the
     * walk where the former recursion stopped, instead of queuing every
     * remaining element after the request is already satisfied. */
    const char *body = input + start;
    size_t length = end - start;
    shell_source_array_element_t element;
    bool have_element =
        shell_source_next_array_element(body, length, &elements, &element);
    if (shell_source_resource_error() != SHELL_OK)
      return flags;
    size_t trivia_end = have_element ? element.start : length;
    /* Erased continuations between elements belong to the outer token,
     * but backslashes inside actual comments do not. */
    for (size_t pos = previous; pos < trivia_end;) {
      SHELL_SOURCE_WORD_SCAN(1);
      if (shell_source_work_exhausted())
        return flags;
      if (body[pos] == '#') {
        pos = shell_source_line_end(body, trivia_end, pos);
      } else if (body[pos] == '\\' && pos + 1 < trivia_end &&
                 body[pos + 1] == '\n') {
        flags |= WORD_REGION_ESCAPED;
        pos += 2;
      } else {
        pos++;
      }
    }
    if (!have_element || shell_source_work_exhausted())
      return flags;
    flags |=
        word_region_metadata(body, element.start, element.end, false, false,
                             false, depth, requested & ~flags, false);
    /* The cursor follows this element's discovered tasks, preserving the
     * depth-first order. The driver owns the active traversal. */
    word_region_metadata_work_t *active = word_metadata_work;
    word_region_metadata_task_t *cursor = word_metadata_take_task(active);
    if (!cursor)
      return flags;
    *cursor = (word_region_metadata_task_t){
        .input = input,
        .start = start,
        .end = end,
        .elements = elements,
        .previous = element.end,
        .depth = depth,
        .requested = requested,
        .inherited_double = inherited_double,
        .parameter_word = parameter_word,
        .heredoc = heredoc,
        .array_body = true,
    };
    if (active->discovered_tail)
      active->discovered_tail->next = cursor;
    else
      active->discovered_head = cursor;
    active->discovered_tail = cursor;
    return flags;
  }
  char quote = 0;
  size_t heredoc_extglob_end = 0;
  for (size_t pos = start; pos < end && (flags & requested) != requested;) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return flags;
    char c = input[pos];
    if (quote == '\'') {
      if (c == '\'')
        quote = 0;
      pos++;
      continue;
    }
    bool in_double = inherited_double || quote == '"';
    /* The delimiter grammar consumes $$ as a pair, even though its value
     * is literal. Its second dollar cannot introduce an ANSI-C quote or
     * another grouped delimiter fragment. */
    size_t after;
    if (heredoc && c == '$' &&
        shell_source_skip_pid_parameter(input, end, pos, &after)) {
      if (after != pos + 2)
        flags |= WORD_REGION_ESCAPED;
      pos = after;
      continue;
    }
    /* As in complete-delimiter quote classification, quote syntax inside an
     * extglob does not quote the document. For a received delimiter retain
     * that ownership even when the pattern's closer has not arrived. */
    if (heredoc && !in_double && pos >= heredoc_extglob_end &&
        shell_source_extglob_open(input, end, pos, NULL)) {
      if (shell_source_skip_literal_extglob(input, end, pos, &after))
        heredoc_extglob_end = after;
      else
        heredoc_extglob_end = end;
    }
    bool outer_quote = !heredoc || pos >= heredoc_extglob_end;
    /* The literal delimiter grammar does not parse unquoted $(...), ${...}
     * or <(...) inside a pattern as expansion children. Their escapes belong
     * to the pattern itself, even if they resemble executable shell syntax. */
    bool plain_heredoc_pattern = !outer_quote && !in_double;
    if (heredoc && c == '\\' && pos + 1 == end && !in_double)
      flags |= WORD_REGION_ESCAPED; /* Received pending escape. */
    if (c == '\\' && pos + 1 < end) {
      char next = input[pos + 1];
      if (!in_double || strchr("$`\"\\\n", next) ||
          (parameter_word && next == '}')) {
        flags |= WORD_REGION_ESCAPED;
        if (heredoc && outer_quote && next != '\n')
          flags |= WORD_REGION_QUOTED;
        pos += 2;
        continue;
      }
    }
    if (c == '"') {
      if (outer_quote)
        flags |= WORD_REGION_QUOTED;
      quote = quote == '"' ? 0 : '"';
      pos++;
      continue;
    }
    if (c == '\'' && !in_double) {
      if (outer_quote)
        flags |= WORD_REGION_QUOTED;
      quote = '\'';
      pos++;
      continue;
    }
    if (heredoc && !plain_heredoc_pattern && (!in_double || c == '$') &&
        shell_source_heredoc_fragment_open(input, end, pos)) {
      after = pos;
      if (shell_source_heredoc_fragment(input, end, &after) ==
          SHELL_HEREDOC_WORD_COMPLETE) {
        if (shell_source_logical_following(input, after, pos) != pos + 1 ||
            expansion_header_has_escape(input, pos, after))
          flags |= WORD_REGION_ESCAPED;
        pos = after;
        continue;
      }
      /* An unfinished delimiter fragment owns the rest of the prefix. */
      if (unfinished_expansion_has_escape(input, pos, end))
        flags |= WORD_REGION_ESCAPED;
      break;
    }
    if (!quote && c == '$' && (!inherited_double || parameter_word) &&
        shell_source_logical_next_is(input, end, pos, '\'', NULL)) {
      if (!shell_source_skip_complete_ansi_c_quote(input, end, pos, &after))
        after = end;
      if (outer_quote)
        flags |= WORD_REGION_QUOTED;
      if ((requested & WORD_REGION_ESCAPED) &&
          shell_source_find_byte(input + pos, '\\', after - pos))
        flags |= WORD_REGION_ESCAPED;
      pos = after;
      continue;
    }
    /* Metadata follows lexical ownership, including a complete parameter
     * frame whose grammar is unsupported. Do not lose later quotes or
     * escapes in this word merely because admission will reject it. */
    if (!heredoc && c == '$' &&
        (shell_source_logical_next_is(input, end, pos, '{', NULL)
             ? shell_source_skip_framed_parameter(input, end, pos, &after)
             : shell_source_skip_variable_expansion(input, end, pos, &after))) {
      if ((requested & WORD_REGION_ESCAPED) &&
          expansion_has_escape(input, pos, after, in_double, depth))
        flags |= WORD_REGION_ESCAPED;
      if ((requested & WORD_REGION_QUOTED) &&
          parameter_operand_has_quote(input, pos, after, in_double, depth))
        flags |= WORD_REGION_QUOTED;
      pos = after;
      continue;
    }
    if (!heredoc && c == '$' &&
        shell_source_logical_next_is(input, end, pos, '{', NULL)) {
      flags |= unfinished_parameter_metadata(input, pos, end, in_double, depth,
                                             requested & ~flags);
      break;
    }
    bool recognized = false;
    if ((c == '$' && !plain_heredoc_pattern) || c == '`') {
      bool complete = shell_source_skip_double_quote_expansion(
          input, end, pos, &recognized, &after);
      if (recognized) {
        if (!complete) {
          if (unfinished_expansion_has_escape(input, pos, end))
            flags |= WORD_REGION_ESCAPED;
          break;
        }
        if (expansion_header_has_escape(input, pos, after))
          flags |= WORD_REGION_ESCAPED;
        pos = after;
        continue;
      }
    }
    size_t open;
    if (!in_double && !plain_heredoc_pattern && (c == '<' || c == '>') &&
        shell_source_process_substitution_open(input, end, pos, &open)) {
      if (open != pos + 1)
        flags |= WORD_REGION_ESCAPED;
      if (!shell_source_find_balanced_parentheses(input, end, open, &after))
        break;
      pos = after;
      continue;
    }
    pos++;
  }
  return flags;
}

static unsigned word_region_metadata(const char *input, size_t start,
                                     size_t end, bool inherited_double,
                                     bool parameter_word, bool heredoc,
                                     unsigned depth, unsigned requested,
                                     bool array_body) {
  if (start >= end || requested == 0 ||
      shell_source_resource_error() != SHELL_OK)
    return 0;
  word_region_metadata_work_t *active = word_metadata_work;
  if (active) {
    word_region_metadata_task_t *task = word_metadata_take_task(active);
    if (!task)
      return 0;
    *task = (word_region_metadata_task_t){
        .input = input,
        .start = start,
        .end = end,
        .depth = depth,
        .requested = requested,
        .inherited_double = inherited_double,
        .parameter_word = parameter_word,
        .heredoc = heredoc,
        .array_body = array_body,
    };
    if (active->discovered_tail)
      active->discovered_tail->next = task;
    else
      active->discovered_head = task;
    active->discovered_tail = task;
    return 0;
  }

  shell_source_stack_mark_t mark = shell_source_stack_mark();
  shell_source_record_mark_t records = shell_source_record_walk();
  word_region_metadata_task_t root = {
      .input = input,
      .start = start,
      .end = end,
      .depth = depth,
      .requested = requested,
      .inherited_double = inherited_double,
      .parameter_word = parameter_word,
      .heredoc = heredoc,
      .array_body = array_body,
  };
  word_region_metadata_task_t *pending = &root;
  word_region_metadata_work_t work = {0};
  word_metadata_work = &work;
  /* The stopping condition uses the request an array body can still satisfy.
   * Without a backslash anywhere in it, no element can supply the escape. */
  unsigned required = requested;
  if (array_body && (required & WORD_REGION_ESCAPED) &&
      !shell_source_find_byte(input + start, '\\', end - start))
    required &= ~WORD_REGION_ESCAPED;
  unsigned flags = 0;
  while (pending && (flags & required) != required &&
         shell_source_resource_error() == SHELL_OK) {
    word_region_metadata_task_t *record = pending;
    word_region_metadata_task_t task = *record;
    pending = task.next;
    word_metadata_recycle_task(&work, record, &root);
    work.discovered_head = work.discovered_tail = NULL;
    unsigned remaining = task.requested & ~flags & required;
    if (remaining)
      flags |= word_region_metadata_one(
          task.input, task.start, task.end, task.inherited_double,
          task.parameter_word, task.heredoc, task.depth, remaining,
          task.array_body, task.elements, task.previous);
    if (work.discovered_tail) {
      work.discovered_tail->next = pending;
      pending = work.discovered_head;
    }
  }
  /* Finding all requested flags can leave operands and array cursors queued. */
  while (pending) {
    word_region_metadata_task_t *record = pending;
    pending = record->next;
    word_metadata_recycle_task(&work, record, &root);
  }
  word_metadata_work = NULL;
  shell_source_record_release(records);
  shell_source_stack_rewind(mark);
  return flags;
}

/* An unfinished parameter is not an opaque executable or arithmetic child.
 * Retain metadata from its classified selector and word operand, stopping
 * at unclassified syntax and leaving subscript/substring bodies opaque. */
static SHELL_NONNULL(1) unsigned unfinished_parameter_metadata(
    const char *input, size_t start, size_t end, bool in_double, unsigned depth,
    unsigned requested) {
  /* The caller has established the dollar/brace introducer. Avoid walking
   * selectors or nested operands when no requested syntax byte is present. */
  if ((requested & WORD_REGION_ESCAPED) &&
      !shell_source_find_byte(input + start, '\\', end - start))
    requested &= ~WORD_REGION_ESCAPED;
  if ((requested & WORD_REGION_QUOTED) &&
      !shell_source_find_byte(input + start, '\'', end - start) &&
      !shell_source_find_byte(input + start, '"', end - start))
    requested &= ~WORD_REGION_QUOTED;
  if (!requested || shell_source_resource_error() != SHELL_OK)
    return 0;
  size_t brace = shell_source_logical_following(input, end, start);
  if (shell_source_resource_error() != SHELL_OK || brace >= end)
    return 0;
  /* The caller recognized an opener, but metadata uses its own charged
   * replay. A stopped replay cannot supply a selector start. */
  if (shell_source_resource_error() != SHELL_OK || brace >= end)
    return 0;
  unsigned flags = 0;
  if ((requested & WORD_REGION_ESCAPED) && brace != start + 1)
    flags |= WORD_REGION_ESCAPED;
  if (depth >= SHELL_MAX_SUBCOMMANDS || (flags & requested) == requested)
    return flags;
  size_t head;
  bool indirect, length_operator;
  shell_source_parameter_status_t status = shell_source_skip_parameter_head(
      input, end, brace + 1, &head, &indirect, &length_operator);
  if (shell_source_resource_error() != SHELL_OK)
    return flags;
  if (shell_source_resource_error() != SHELL_OK)
    return 0;
  if ((requested & WORD_REGION_ESCAPED) &&
      shell_source_find_byte(input + brace + 1, '\\', head - brace - 1))
    flags |= WORD_REGION_ESCAPED;
  if (status != SHELL_SOURCE_PARAMETER_COMPLETE)
    return flags;
  size_t op = shell_source_skip_escaped_line_endings(input, end, head);
  if (op != head)
    flags |= requested & WORD_REGION_ESCAPED;
  if (op < end && input[op] == '[') {
    size_t after;
    if (!shell_source_skip_array_subscript(input, end, op, &after))
      return flags;
    op = shell_source_skip_escaped_line_endings(input, end, after);
    if (op != after)
      flags |= requested & WORD_REGION_ESCAPED;
  }
  if (op == end || (flags & requested) == requested)
    return flags;
  size_t operand;
  if (!shell_source_parameter_word_operator(input, end, op, &operand)) {
    /* An unfinished indirect name enumeration has no word operand. */
    if (indirect && input[op] == '*' &&
        shell_source_logical_following(input, end, op) == end && op + 1 != end)
      flags |= requested & WORD_REGION_ESCAPED;
    return flags;
  }
  if ((requested & WORD_REGION_ESCAPED) &&
      shell_source_find_byte(input + op, '\\', operand - op))
    flags |= WORD_REGION_ESCAPED;
  shell_source_parameter_operand_t kind =
      shell_source_parameter_operand(input, end, op);
  if (kind != SHELL_SOURCE_PARAMETER_SUBSTRING)
    flags |= word_region_metadata(
        input, operand, end, in_double && kind == SHELL_SOURCE_PARAMETER_WORD,
        true, false, depth + 1, requested & ~flags, false);
  return flags;
}

static bool word_region_has_escape(const char *input, size_t start, size_t end,
                                   bool inherited_double, bool parameter_word,
                                   bool heredoc, unsigned depth) {
  return (word_region_metadata(input, start, end, inherited_double,
                               parameter_word, heredoc, depth,
                               WORD_REGION_ESCAPED, false) &
          WORD_REGION_ESCAPED) != 0;
}

/* Quotes in parameter word operands belong to the outer lexical word. */
static bool parameter_operand_has_quote(const char *input, size_t start,
                                        size_t after, bool in_double,
                                        unsigned depth) {
  if (input[start] != '$' || depth >= SHELL_MAX_SUBCOMMANDS ||
      (!shell_source_find_byte(input + start, '\'', after - start) &&
       !shell_source_find_byte(input + start, '"', after - start)))
    return false;
  size_t brace, op, operand;
  if (!shell_source_logical_next_is(input, after, start, '{', &brace) ||
      !shell_source_skip_parameter_selector(input, after, brace + 1, &op) ||
      op >= after - 1 ||
      !shell_source_parameter_word_operator(input, after, op, &operand))
    return false;
  shell_source_parameter_operand_t kind =
      shell_source_parameter_operand(input, after, op);
  return kind != SHELL_SOURCE_PARAMETER_SUBSTRING &&
         (word_region_metadata(input, operand, after - 1,
                               in_double && kind == SHELL_SOURCE_PARAMETER_WORD,
                               true, false, depth + 1, WORD_REGION_QUOTED,
                               false) &
          WORD_REGION_QUOTED) != 0;
}

/* Between established operands the conditional grammar owns punctuation and
 * trivia. Continuations there belong to the token, but comment bytes do not. */
static bool conditional_gap_has_escape(const char *input, size_t start,
                                       size_t end) {
  if (!shell_source_find_byte(input + start, '\\', end - start))
    return false;
  for (size_t pos = start; pos < end;) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return false;
    if (input[pos] == '#')
      pos = shell_source_line_end(input, end, pos);
    else if (input[pos] == '\\' && pos + 1 < end && input[pos + 1] == '\n')
      return true;
    else
      ++pos;
  }
  return false;
}

/* The conditional token owns its operand spellings, just as a compound
 * array token owns its elements. Use the already parsed primary spans rather
 * than treating the entire expression (including comments) as one word. */
static unsigned conditional_word_metadata(const char *input,
                                          const shell_conditional_t *condition,
                                          size_t classified_end) {
  const unsigned requested = WORD_REGION_ESCAPED | WORD_REGION_QUOTED;
  unsigned flags = 0;
  size_t previous = condition->content;
  shell_token_regions_t regions = shell_conditional_regions(input, condition);
  for (unsigned i = 0; i < regions.count && flags != requested &&
                       shell_source_resource_error() == SHELL_OK;
       ++i) {
    const shell_token_region_t *region = &regions.regions[i];
    size_t start = (size_t)(region->text - input);
    if (!(flags & WORD_REGION_ESCAPED) && previous < start &&
        conditional_gap_has_escape(input, previous, start))
      flags |= WORD_REGION_ESCAPED;
    flags |= word_region_metadata(input, start, start + region->length, false,
                                  false, false, 0, requested & ~flags, false);
    previous = start + region->length;
  }
  /* A received prefix can end in classified grammar trivia even though no
   * closing delimiter has arrived. Do not scan beyond that frontier into
   * unclassified syntax (or beyond the closing delimiter of a full frame). */
  size_t grammar_end =
      condition->end < classified_end ? condition->end : classified_end;
  if (shell_source_resource_error() == SHELL_OK &&
      condition->frame != SHELL_CONDITIONAL_LIMIT &&
      !(flags & WORD_REGION_ESCAPED) && previous < grammar_end &&
      conditional_gap_has_escape(input, previous, grammar_end))
    flags |= WORD_REGION_ESCAPED;
  return flags;
}

/* Probe with a local cursor. A failed recognition leaves the lexer at the
 * original dollar so the ordinary-word path can consume it. */
static SHELL_NONNULL(1, 2) bool parse_variable(shell_tokenizer_state_t *state,
                                               shell_token_t *token,
                                               size_t position,
                                               bool public_diagnostics) {
  size_t start = state->position;
  if (start >= state->length || state->input[start] != '$')
    return false;

  const char *input = state->input;
  size_t length = state->length;
  bool is_quoted = state->in_quotes;
  bool escaped = position != start + 1;
  shell_token_type_t type =
      is_quoted ? SHELL_TOKEN_VARIABLE_QUOTED : SHELL_TOKEN_VARIABLE;

  if (position < length && input[position] == '{') {
    size_t after = 0;
    /* The public lexical iterator may recover a closed frame that semantic
     * admission rejects. Only an unframed prefix owns the remaining source. */
    shell_source_parameter_frame_t frame =
        shell_source_frame_parameter_expansion(input, length, start, &after);
    if (frame == SHELL_SOURCE_PARAMETER_FRAME_INCOMPLETE ||
        (!public_diagnostics &&
         frame == SHELL_SOURCE_PARAMETER_FRAME_UNSUPPORTED))
      return false;
    position = after;
    is_quoted = is_quoted ||
                parameter_operand_has_quote(input, start, after, is_quoted, 0);
    escaped = escaped ||
              expansion_has_escape(input, start, after, state->in_quotes, 0);
  } else {
    shell_source_unbraced_parameter_t parameter =
        shell_source_scan_unbraced_parameter(input, length, position, &position,
                                             &escaped);
    if (parameter == SHELL_SOURCE_UNBRACED_NONE)
      return false;
    if (parameter == SHELL_SOURCE_UNBRACED_SPECIAL && !is_quoted)
      type = SHELL_TOKEN_SPECIAL_VAR;
  }
  if (shell_source_work_exhausted())
    return false;

  *token = (shell_token_t){.type = type,
                           .start = input + start,
                           .length = position - start,
                           .position = start,
                           .is_quoted = is_quoted,
                           .is_escaped = escaped};
  state->position = position;
  return true;
}

bool shell_tokenizer_token_has_variable(const shell_token_t *token) {
  if (token->length == 0)
    return false;
  shell_source_variable_scan_t scan = {.skip_unsupported_parameter = true};
  size_t start = 0, after = 0;
  return shell_source_next_variable_expansion(token->start, token->length,
                                              &scan, &start, &after);
}

static bool quoted_token_has_variable(const shell_token_t *token) {
  return token && token->is_quoted && token->length >= 2 &&
         token->start[0] == '"' && shell_tokenizer_token_has_variable(token);
}

static bool parse_process_substitution(shell_tokenizer_state_t *state,
                                       shell_token_t *token, size_t start_pos,
                                       bool is_quoted, bool retain_unfinished) {
  size_t open = 0;
  if (!shell_source_process_substitution_open(state->input, state->length,
                                              start_pos, &open))
    return false;

  size_t position = 0;
  bool complete = shell_source_find_balanced_parentheses(
      state->input, state->length, open, &position);
  if (!complete) {
    /* The public lexical iterator retains the received child as opaque data.
     * Internal list admission keeps its existing redirect/group error path. */
    if (!retain_unfinished)
      return false;
    position = state->length;
  }

  token->type = complete ? SHELL_TOKEN_PROCESS_SUB : SHELL_TOKEN_ARGUMENT;
  token->start = state->input + start_pos;
  token->length = position - start_pos;
  token->position = start_pos;
  token->is_quoted = is_quoted;
  token->is_escaped = open != start_pos + 1;
  state->position = position;
  return true;
}

static size_t pending_heredocs_end(const shell_tokenizer_state_t *state,
                                   size_t line) {
  shell_source_pending_heredoc_t pending[SHELL_MAX_SUBCOMMANDS];
  for (size_t h = 0; h < state->pending_heredoc_count; h++) {
    const shell_pending_heredoc_t *raw = &state->pending_heredocs[h];
    pending[h] = (shell_source_pending_heredoc_t){
        .word = state->input + raw->delimiter_position,
        .word_length = raw->delimiter_length,
        .strip_tabs = raw->strip_tabs,
    };
  }
  size_t after = state->length;
  (void)shell_source_skip_pending_heredoc_bodies(
      state->input, state->length, line, pending, state->pending_heredoc_count,
      &after);
  return after;
}

static SHELL_NONNULL(1) void skip_pending_heredocs(
    shell_tokenizer_state_t *state) {
  /* An unterminated heredoc consumes the remaining received source as data. */
  size_t after = pending_heredocs_end(state, state->position);
  state->position = after;
  state->pending_heredoc_count = 0;
}

shell_source_case_header_status_t
shell_tokenizer_case_header(shell_tokenizer_state_t *state, size_t start,
                            shell_source_case_header_t *header) {
  shell_source_case_header_status_t status = shell_source_case_read_selector(
      state->input, state->length, start, header);
  if (status != SHELL_SOURCE_CASE_COMPLETE)
    return status;
  size_t marker = header->selector_end;
  if (state->pending_heredoc_count) {
    header->document_start =
        shell_source_case_document_start(state->input, state->length, marker);
    if (header->document_start) {
      state->position = header->document_start;
      skip_pending_heredocs(state);
      marker = state->position;
    }
  }
  return shell_source_case_read_in(state->input, state->length, marker, header);
}

/* The caller has already recognized the heredoc operator, including any
 * physical continuations between its two '<' bytes. */
static SHELL_NONNULL(1, 2) bool parse_heredoc(shell_tokenizer_state_t *state,
                                              shell_token_t *token,
                                              size_t start_pos,
                                              size_t operator_after) {
  size_t position = operator_after;
  shell_source_pending_heredoc_t parsed = {0};
  shell_source_heredoc_word_status_t delimiter_status =
      shell_source_probe_heredoc_delimiter(state->input, state->length,
                                           &position, &parsed);
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  bool delimiter_valid = delimiter_status == SHELL_HEREDOC_WORD_COMPLETE;
  /* An unfinished declaration is one received lexical token. Its remaining
   * quotes, parentheses and operators are delimiter data, not later command
   * grammar. In particular an open $[...] must not expose '(' as a group. */
  if (delimiter_status == SHELL_HEREDOC_WORD_INCOMPLETE)
    position = state->length;
  else if (!delimiter_valid && parsed.strip_tabs) {
    /* The optional dash is part of the operator even when the delimiter
     * is missing or unsupported. In particular <<-# starts a comment at
     * the delimiter boundary, not an ordinary word beginning with '-'. */
    size_t dash = shell_source_skip_escaped_line_endings(
        state->input, state->length, operator_after);
    if (shell_source_resource_error() != SHELL_OK)
      return false;
    if (dash >= state->length || state->input[dash] != '-') {
      shell_source_structural_fail();
      return false;
    }
    position = dash + 1;
  }
  token->type = SHELL_TOKEN_HEREDOC;
  token->start = state->input + start_pos;
  token->length = position - start_pos;
  token->position = start_pos;
  token->is_quoted =
      delimiter_valid && shell_source_heredoc_delimiter_is_quoted(&parsed);
  if (delimiter_valid) {
    size_t delimiter_start = (size_t)(parsed.word - state->input);
    token->is_escaped =
        shell_source_find_byte(token->start, '\\',
                               delimiter_start - start_pos) != NULL ||
        word_region_has_escape(state->input, delimiter_start,
                               delimiter_start + parsed.word_length, false,
                               false, true, 0);
  } else if (delimiter_status == SHELL_HEREDOC_WORD_INCOMPLETE) {
    size_t delimiter_start = (size_t)(parsed.word - state->input);
    unsigned metadata = word_region_metadata(
        state->input, delimiter_start, position, false, false, true, 0,
        WORD_REGION_ESCAPED | WORD_REGION_QUOTED, false);
    token->is_quoted |= (metadata & WORD_REGION_QUOTED) != 0;
    token->is_escaped =
        shell_source_find_byte(token->start, '\\',
                               delimiter_start - start_pos) != NULL ||
        (metadata & WORD_REGION_ESCAPED) != 0;
  } else {
    token->is_escaped =
        shell_source_find_byte(token->start, '\\', token->length) != NULL;
  }
  if (delimiter_valid && state->pending_heredoc_count >= SHELL_MAX_SUBCOMMANDS)
    shell_source_structural_fail();
  if (!delimiter_valid ||
      state->pending_heredoc_count >= SHELL_MAX_SUBCOMMANDS) {
    state->heredoc_error = true;
  } else {
    shell_pending_heredoc_t *pending =
        &state->pending_heredocs[state->pending_heredoc_count++];
    pending->delimiter_position = (size_t)(parsed.word - state->input);
    pending->delimiter_length = parsed.word_length;
    pending->strip_tabs = parsed.strip_tabs;
  }
  state->position = position;
  return true;
}

static bool parse_subshell(shell_tokenizer_state_t *state,
                           shell_token_t *token) {
  if (state->position >= state->length)
    return false;

  size_t start = state->position;
  bool is_quoted = state->in_quotes;

  // Parse command substitution: `$(...)`.
  size_t open = 0;
  if (shell_source_dollar_parentheses_open(state->input, state->length,
                                           state->position, &open)) {
    size_t after = 0;
    if (!shell_source_find_balanced_parentheses(state->input, state->length,
                                                open, &after)) {
      /* The allocating lexer retains incomplete words for diagnostics. Keep
       * the whole unfinished substitution as one ordinary token; strict
       * processor and graph APIs reject it before producing canonical data. */
      token->type = SHELL_TOKEN_ARGUMENT;
      token->start = state->input + start;
      token->length = state->length - start;
      token->position = start;
      token->is_quoted = is_quoted;
      token->is_escaped =
          unfinished_expansion_has_escape(state->input, start, state->length);
      state->position = state->length;
      return true;
    }
    token->type = SHELL_TOKEN_SUBSHELL;
    token->start = state->input + start;
    token->length = after - start;
    token->position = start;
    token->is_quoted = is_quoted;
    token->is_escaped = open != start + 1;
    state->position = after;
    return true;
  }

  // Parse legacy backtick command substitution (`...`).
  if (state->input[state->position] == '`') {
    size_t after = 0;
    bool complete = shell_source_skip_complete_backtick(
        state->input, state->length, state->position, &after);
    /* As with an unfinished $(...), nested list punctuation cannot become
     * outer grammar merely because the closing delimiter was not received. */
    if (!complete)
      after = state->length;
    token->type = complete ? SHELL_TOKEN_SUBSHELL : SHELL_TOKEN_ARGUMENT;
    token->start = state->input + start;
    token->length = after - start;
    token->position = start;
    token->is_quoted = is_quoted;
    token->is_escaped = false;
    state->position = after;
    return true;
  }

  return false;
}

static SHELL_NONNULL(1) size_t
    scan_descriptor_target(const char *input, size_t position, size_t length) {
  if (position >= length)
    return position;
  /* A physical continuation is removed before Bash interprets a duplicate
   * target. Keep it inside the redirect token's raw span even when the target
   * is an ordinary word that remains available to the word tokenizer. */
  size_t target_start =
      shell_source_skip_escaped_line_endings(input, length, position);
  if (target_start == length)
    return position;
  /* A raw dash is the lexical close marker, even when a following word is
   * adjacent: `>&-file` and `>& -file` are `>&-` followed by argv `file`.
   * Horizontal space may precede it, and the redirect token spans that space.
   * Quoted or escaped dashes still use complete-word classification below. */
  size_t close_end =
      shell_source_redirect_close_end(input, target_start, length);
  if (close_end != target_start)
    return close_end;
  /* Preserve the established compact token spelling for an exact numeric
   * target, but only after finding the complete shell word. A numeric prefix
   * in `>&123file` is a legacy combined-output pathname, so leave its operand
   * for normal word tokenization rather than splitting it into a descriptor
   * duplicate followed by argv. */
  /* A NUMBER following >& or <& is their operand even when it touches
   * another redirect: `>& 2>&1` duplicates 2 and then duplicates 1.
   * Without this lookahead the next lexer call steals the 2 as an IO number.
   * Keep the established split-token representation for ordinary spaced
   * numeric operands; only retain a spaced operand here when needed to
   * disambiguate an immediately following operator. */
  size_t word_start =
      shell_source_skip_inline_continuations(input, length, target_start);
  size_t target_end =
      shell_source_skip_redirect_word(input, word_start, length);
  if (target_end == word_start)
    return position;
  size_t parsed_end = 0;
  uint32_t descriptor = 0;
  bool numeric = shell_source_parse_io_number(input, word_start, target_end,
                                              &parsed_end, &descriptor) ==
                     SHELL_SOURCE_IO_NUMBER_VALID &&
                 parsed_end == target_end;
  if (numeric && (word_start == target_start ||
                  (target_end < length &&
                   (input[target_end] == '<' || input[target_end] == '>'))))
    return target_end;
  return target_start;
}

/* start..operator_position is an already-recognized optional descriptor.
 * Bare, numeric and named spellings use the same operator boundary. */
static SHELL_NONNULL(1, 2) bool full_redirect_token(
    shell_tokenizer_state_t *state, shell_token_t *token, size_t start,
    size_t operator_position, bool numeric) {
  size_t after;
  bool duplicate;
  shell_token_type_t type = shell_source_redirect_operator(
      state->input, state->length, operator_position, &after, &duplicate);
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  if (type == SHELL_TOKEN_HEREDOC) {
    if (!parse_heredoc(state, token, start, after))
      return false;
    return shell_token_return_current_group_context(state, token);
  }
  if (duplicate)
    after = scan_descriptor_target(state->input, after, state->length);
  if (numeric && type == SHELL_TOKEN_REDIRECT_OUT)
    type = SHELL_TOKEN_REDIRECT_ERR;
  *token = (shell_token_t){
      .type = type,
      .start = state->input + start,
      .position = start,
      .length = after - start,
      .is_escaped = shell_source_find_byte(state->input + start, '\\',
                                           after - start) != NULL};
  state->position = after;
  return shell_token_return_current_group_context(state, token);
}

/* A recognized but unfinished expansion cannot close its surrounding double
 * quote. Keep the remaining source in that expansion's scope and leave the
 * outer quote open for the allocating tokenizer's completion check. */
static bool consume_quoted_expansion(shell_tokenizer_state_t *state,
                                     bool *escaped) {
  bool recognized = false;
  size_t after = 0;
  bool complete;
  bool parameter = state->input[state->position] == '$' &&
                   shell_source_logical_next_is(state->input, state->length,
                                                state->position, '{', NULL);
  if (parameter) {
    recognized = true;
    complete = shell_source_frame_parameter_expansion(
                   state->input, state->length, state->position, &after) !=
               SHELL_SOURCE_PARAMETER_FRAME_INCOMPLETE;
  } else {
    complete = shell_source_skip_double_quote_expansion(
        state->input, state->length, state->position, &recognized, &after);
  }
  if (!recognized)
    return false;
  if (complete) {
    *escaped |=
        expansion_has_escape(state->input, state->position, after, true, 0);
    state->position = after;
  } else {
    if (parameter)
      *escaped |= (unfinished_parameter_metadata(state->input, state->position,
                                                 state->length, true, 0,
                                                 WORD_REGION_ESCAPED) &
                   WORD_REGION_ESCAPED) != 0;
    else
      *escaped |= unfinished_expansion_has_escape(state->input, state->position,
                                                  state->length);
    state->position = state->length;
  }
  return true;
}

/* Advance one byte or one complete expansion in an open quote. Both the
 * leading-quote and ordinary-word scanners share the same ownership rules. */
static SHELL_NONNULL(1, 2) void consume_quoted_word_byte(
    shell_tokenizer_state_t *state, bool *escaped) {
  if (state->quote_char == '"') {
    char c = state->input[state->position];
    size_t pid_after;
    if (shell_source_skip_pid_parameter(state->input, state->length,
                                        state->position, &pid_after)) {
      *escaped |= pid_after - state->position != 2;
      state->position = pid_after;
      return;
    }
    if ((c == '$' || c == '`') && consume_quoted_expansion(state, escaped))
      return;
    if (c == '\\' && state->position + 1 < state->length &&
        strchr("$`\"\\\n", state->input[state->position + 1]))
      *escaped = true;
  }
  if (!handle_quotes(state))
    state->position++;
}

/* The case grammar already framed this special-parameter spelling as word
 * data. Its extglob-shaped tail is not a separate command list, even though
 * the parameter owns the pattern operator byte. Ordinary command words
 * retain the existing unsupported special-parameter-tail admission policy. */
static bool case_special_parameter_tail(const shell_tokenizer_state_t *state,
                                        size_t position, size_t *after) {
  size_t end = state->lexical_case_data_end;
  if (position >= end || state->input[position] != '$')
    return false;
  size_t sigil = shell_source_logical_following(state->input, end, position);
  if (sigil >= end || !strchr("@*?!", state->input[sigil]) ||
      !shell_source_extglob_open(state->input, end, sigil, NULL))
    return false;
  if (!shell_source_skip_extglob(state->input, end, sigil, after))
    *after = end;
  return true;
}

static SHELL_NONNULL(1, 2) bool shell_tokenizer_next_raw(
    shell_tokenizer_state_t *state, shell_token_t *token,
    bool public_diagnostics, bool coproc_operand, bool case_data) {
  memset(token, 0, sizeof(*token));
  token->type = SHELL_TOKEN_END;
  if ((state->input == NULL) || (state->position >= state->length)) {
    return false;
  }

  for (;;) {
    if (state->position >= state->length)
      return false;
    if (!state->in_quotes && state->input[state->position] == '\n') {
      size_t newline = state->position++;
      size_t newline_length = state->position - newline;
      if (state->pending_heredoc_count != 0)
        skip_pending_heredocs(state);
      token->type = SHELL_TOKEN_SEMICOLON;
      token->start = state->input + newline;
      token->length = newline_length;
      token->position = newline;
      return shell_token_return_current_group_context(state, token);
    }
    skip_whitespace(state);
    if (shell_source_work_exhausted() || state->position >= state->length)
      return false;
    /* `skip_whitespace()` also consumes horizontal space before a physical
     * line ending. Loop back so that ending is emitted as a list separator
     * rather than falling through into the word scanner. Apart from fixing
     * ordinary `word \n next` boundaries, this keeps a pending `!` from
     * silently crossing a raw newline. */
    if (!state->in_quotes && state->input[state->position] == '\n')
      continue;
    if (!state->in_quotes && state->input[state->position] == '#' &&
        token_starts_word(state)) {
      while (state->position < state->length &&
             state->input[state->position] != '\n') {
        SHELL_SOURCE_WORD_SCAN(1);
        if (shell_source_work_exhausted())
          return false;
        state->position++;
      }
      continue;
    }
    break;
  }

  size_t start_pos = state->position;
  char current_char = state->input[start_pos];
  bool is_quoted = state->in_quotes;
  bool word_had_quotes = false;
  bool word_had_escapes = false;
  /* Set when the word begins `NAME[...]` where Bash reads that subscript as
   * part of the word; the scan below steps over it. Zero means none. */
  size_t word_subscript_open = 0, word_subscript_after = 0;

  /* A physical line continuation at a token boundary is grammar, not the
   * prefix of the next lexical operator.  In particular, retaining its old
   * start position while recognizing a following `<<<` made one malformed
   * HERESTRING token span `\\\n<<`.  Emit the continuation by itself so the
   * list and source validators can discard it while the next call starts at
   * the real operator. Continuations embedded in an ordinary word are still
   * consumed by the word scanner below. */
  if (!state->in_quotes && current_char == '\\' &&
      start_pos + 1 < state->length && state->input[start_pos + 1] == '\n') {
    state->position = start_pos + 2;
    token->type = SHELL_TOKEN_ARGUMENT;
    token->start = state->input + start_pos;
    token->length = state->position - start_pos;
    token->position = start_pos;
    token->is_quoted = false;
    token->is_escaped = true;
    return shell_token_return_current_group_context(state, token);
  }

  // Invalid bytes are rejected before tokenization, so this tokenizer never
  // yields a partial stream for malformed byte sequences.

  // Handle quotes first
  char opening_quote = current_char;
  if (handle_quotes(state)) {
    word_had_quotes = true;
    if (state->in_quotes) {
      while (state->position < state->length) {
        SHELL_SOURCE_WORD_SCAN(1);
        if (shell_source_work_exhausted())
          return false;
        consume_quoted_word_byte(state, &word_had_escapes);
        if (!state->in_quotes)
          break;
      }

      /* The quoted word ends where the logical source shows a delimiter: an
       * escaped line ending after the closing quote is erased, so it neither
       * ends nor continues the word. */
      size_t word_end = shell_source_skip_escaped_line_endings(
          state->input, state->length, state->position);
      if (word_end == state->length ||
          shell_source_space((unsigned char)state->input[word_end]) ||
          is_shell_operator(state->input[word_end])) {
        token->type = SHELL_TOKEN_ARGUMENT;
        token->start = state->input + start_pos;
        token->length = state->position - start_pos;
        token->position = start_pos;
        token->is_quoted = true;
        token->is_escaped = word_had_escapes;
        /* Variables expand anywhere inside double quotes. Classifying the
         * whole shell word as variable-bearing lets downstream transformation
         * remain conservative without splitting one argument into several. */
        if (opening_quote == '"' && quoted_token_has_variable(token))
          token->type = SHELL_TOKEN_VARIABLE_QUOTED;
        return shell_token_return_current_group_context(state, token);
      }
    }
    if (state->position >= state->length) {
      /* A final escaped byte is a complete literal word. In particular,
       * bounded nested parses may end at `\\)`, whose closing parenthesis
       * belongs to the enclosing substitution and is outside this slice. */
      token->type = SHELL_TOKEN_ARGUMENT;
      token->start = state->input + start_pos;
      token->length = state->position - start_pos;
      token->position = start_pos;
      token->is_quoted = is_quoted;
      token->is_escaped = current_char == '\\';
      return shell_token_return_current_group_context(state, token);
    }
    /* An escaped byte already started an ordinary word. Finish that word
     * before recognizing a following operator or expansion; otherwise `\\V&`
     * emits only '&' and silently loses the argument. */
    if (current_char == '\\') {
      word_had_escapes = true;
      word_had_quotes = false;
      char following = state->input[state->position];
      size_t substitution_open = 0;
      if (following == '$' || following == '`' ||
          ((following == '<' || following == '>') &&
           shell_source_process_substitution_open(state->input, state->length,
                                                  state->position,
                                                  &substitution_open))) {
        /* Preserve the prefix as a word fragment. The next call recognizes
         * the expansion without overwriting the already consumed bytes. */
        token->type = SHELL_TOKEN_ARGUMENT;
        token->start = state->input + start_pos;
        token->length = state->position - start_pos;
        token->position = start_pos;
        token->is_quoted = false;
        token->is_escaped = true;
        return shell_token_return_current_group_context(state, token);
      }
      goto ordinary_word;
    }
    /* A quote already contributed bytes to this word. Start-only probes
     * (notably a bare pipeline negator) cannot claim its following suffix
     * and discard that prefix. Finish the same word, as for an escaped
     * prefix above. */
    goto ordinary_word;
  }

  // Parse arithmetic expansion: `$((...))` first.
  if (current_char == '$' && !state->in_quotes) {
    size_t pattern_after;
    if (case_data &&
        case_special_parameter_tail(state, state->position, &pattern_after))
      goto ordinary_word;
    size_t dollar_next = shell_source_logical_following(
        state->input, state->length, state->position);
    if (dollar_next < state->length && state->input[dollar_next] == '{') {
      if (parse_variable(state, token, dollar_next, public_diagnostics)) {
        return shell_token_return_current_group_context(state, token);
      }
      goto ordinary_word;
    }
    if (dollar_next < state->length && state->input[dollar_next] == '(' &&
        shell_source_logical_next_is(state->input, state->length, dollar_next,
                                     '(', NULL)) {
      size_t start = state->position;
      int saved_arith_depth = state->arith_depth;
      bool saved_in_arithmetic = state->in_arithmetic;
      state->arith_depth = saved_arith_depth + 1;
      state->in_arithmetic = true;
      size_t after = 0;
      size_t epoch = shell_source_scan_limit_epoch;
      if (shell_source_skip_arithmetic_expansion(state->input, state->length,
                                                 start, &after) ||
          shell_source_recover_arithmetic_frame(state->input, state->length,
                                                start, epoch, &after)) {
        token->type = SHELL_TOKEN_ARITHMETIC;
        token->start = state->input + start;
        token->length = after - start;
        token->position = start;
        token->is_quoted = false;
        token->is_escaped =
            expansion_header_has_escape(state->input, start, after);
        state->position = after;
        state->arith_depth = saved_arith_depth;
        state->in_arithmetic = saved_in_arithmetic;
        return shell_token_return_current_group_context(state, token);
      }
      // Restore state on failure
      state->arith_depth = saved_arith_depth;
      state->in_arithmetic = saved_in_arithmetic;
      state->position = start;
    }

    // Only parse variable if not in arithmetic
    if (!state->in_arithmetic) {
      if (parse_variable(state, token, dollar_next, public_diagnostics)) {
        return shell_token_return_current_group_context(state, token);
      }
    }
  }

  // Check for subshells (but not if inside arithmetic - they're handled there)
  if ((current_char == '$' || current_char == '`') && !state->in_quotes &&
      !state->in_arithmetic) {
    if (parse_subshell(state, token)) {
      return shell_token_return_current_group_context(state, token);
    }
    current_char = state->input[state->position];
  }

  if (!state->in_quotes && state->lexical_command_position &&
      current_char == '[') {
    size_t classified_end;
    shell_conditional_t condition = shell_conditional_parse_prefix(
        state->input, state->length, state->position, &classified_end);
    /* The complete-list validators consume the partial conditional record to
     * retain diagnostic operands. Public iteration has no such limit token:
     * report the same exhaustion as other bounded lexical scanners. */
    if (public_diagnostics && condition.frame == SHELL_CONDITIONAL_LIMIT) {
      /* A parse that stopped for lack of traversal storage is a resource
       * stop, reported through its own flag; it is no structural limit. */
      if (!shell_source_allocation_failed())
        shell_source_structural_fail();
      return false;
    }
    if (condition.frame != SHELL_CONDITIONAL_NONE) {
      unsigned metadata =
          conditional_word_metadata(state->input, &condition, classified_end);
      *token = (shell_token_t){
          .type = SHELL_TOKEN_CONDITIONAL_COMMAND,
          .start = state->input + state->position,
          .position = state->position,
          .length = condition.after - state->position,
          .is_quoted = (metadata & WORD_REGION_QUOTED) != 0,
          .is_escaped = (metadata & WORD_REGION_ESCAPED) != 0 ||
                        condition.content != state->position + 2 ||
                        condition.after - condition.end > 2};
      state->position = condition.after;
      /* Unsupported predicate semantics are independent of whether the
       * conditional's closing delimiter has been established. An unframed
       * unsupported expression owns the received tail, not a closed command. */
      state->in_conditional =
          condition.frame == SHELL_CONDITIONAL_INCOMPLETE ||
          (condition.frame == SHELL_CONDITIONAL_UNSUPPORTED &&
           condition.end == state->length);
      state->conditional_invalid = condition.frame == SHELL_CONDITIONAL_INVALID;
      return shell_token_return_current_group_context(state, token);
    }
  }

  if (!state->in_quotes && state->lexical_command_position &&
      current_char == '(') {
    size_t content, end, after;
    shell_arithmetic_frame_t frame = shell_source_arithmetic_command(
        state->input, state->length, state->position, &content, &end, &after);
    if (frame != SHELL_ARITHMETIC_FRAME_NONE) {
      token->type = SHELL_TOKEN_ARITHMETIC_COMMAND;
      token->start = state->input + state->position;
      token->position = state->position;
      token->length = after - state->position;
      token->is_quoted = false;
      token->is_escaped = content != state->position + 2;
      state->position = after;
      state->in_arithmetic = frame == SHELL_ARITHMETIC_FRAME_INCOMPLETE;
      return shell_token_return_current_group_context(state, token);
    }
  }

  /* Use the logical word boundary maintained by the forward lexer, including
   * compact redirects and removed physical line endings. The contextual pass
   * demotes a negator-shaped redirect operand or argument to word data. */
  if (!state->in_quotes && current_char == '!' && token_starts_word(state) &&
      shell_source_match_pipeline_negator(state->input, state->length,
                                          state->position, NULL)) {
    token->type = SHELL_TOKEN_PIPE_NEGATE;
    token->start = state->input + state->position;
    token->length = 1;
    token->position = state->position;
    token->is_quoted = false;
    token->is_escaped = false;
    state->position++;
    return shell_token_return_current_group_context(state, token);
  }

  if (!state->in_quotes && current_char == '$' &&
      shell_source_logical_next_is(state->input, state->length, state->position,
                                   '\'', NULL)) {
    size_t after = 0;
    if (shell_source_skip_complete_ansi_c_quote(state->input, state->length,
                                                state->position, &after)) {
      token->type = SHELL_TOKEN_ANSI_C_QUOTED;
      token->start = state->input + state->position;
      token->length = after - state->position;
      token->position = state->position;
      token->is_quoted = true;
      token->is_escaped =
          shell_source_find_byte(token->start, '\\', token->length) != NULL;
      state->position = after;
      return shell_token_return_current_group_context(state, token);
    }
  }

  if (!state->in_quotes) {
    size_t after = 0;
    shell_source_extglob_frame_t pattern = shell_source_frame_extglob(
        state->input, state->length, state->position, &after);
    if (pattern == SHELL_EXTGLOB_UNFINISHED)
      goto ordinary_word;
    if (pattern == SHELL_EXTGLOB_COMPLETE) {
      token->type = SHELL_TOKEN_EXTGLOB;
      token->start = state->input + state->position;
      token->length = after - state->position;
      token->position = state->position;
      unsigned metadata = word_region_metadata(
          state->input, state->position, after, false, false, false, 0,
          WORD_REGION_ESCAPED | WORD_REGION_QUOTED, false);
      token->is_quoted = (metadata & WORD_REGION_QUOTED) != 0;
      token->is_escaped = (metadata & WORD_REGION_ESCAPED) != 0;
      state->position = after;
      return shell_token_return_current_group_context(state, token);
    }
  }

  bool pending_redirect_word =
      state->lexical_redirect_operand &&
      (state->lexical_operand_end == 0 ||
       shell_source_skip_escaped_line_endings(state->input, state->length,
                                              state->lexical_operand_end) ==
           state->position);
  if (!state->in_quotes && !pending_redirect_word && token_starts_word(state) &&
      (state->lexical_prefix &
       (LEXICAL_ASSIGNMENT_ALLOWED | LEXICAL_DECLARATION_OPERANDS))) {
    size_t after = 0;
    array_word_t array = array_assignment_in_role(
        state->input, state->length, state->position,
        (state->lexical_prefix & LEXICAL_ASSIGNMENT_ALLOWED) != 0,
        (state->lexical_prefix & LEXICAL_SUBSCRIPT_BLOCKED) != 0, &after);
    if (shell_source_resource_error() != SHELL_OK)
      return false;
    size_t compound_open = after;
    bool compound_complete = true;
    if (array == ARRAY_WORD_COMPOUND &&
        !shell_source_find_balanced_parentheses(state->input, state->length,
                                                after, &after)) {
      if (public_diagnostics) {
        /* The assignment role and opening parenthesis are established even
         * when its closing delimiter has not arrived. Keep the received
         * array body opaque to outer command-group and list grammar. The
         * unstructured validator still owns incomplete-array admission. */
        after = state->length;
        compound_complete = false;
      } else {
        array = ARRAY_WORD_UNCLASSIFIED;
      }
    }
    /* COPROC WORD gives an indexed argument contextual word framing,
     * not the pathname-suppression role of an assignment prefix. Compound
     * arrays still need their own token. */
    if ((array == ARRAY_WORD_INDEXED && !coproc_operand) ||
        array == ARRAY_WORD_COMPOUND) {
      token->type = SHELL_TOKEN_ARRAY_ASSIGNMENT;
      token->start = state->input + state->position;
      token->length = after - state->position;
      token->position = state->position;
      /* The array token owns its index and element spellings, including
       * their quote syntax. Child executable/arithmetic regions and comments
       * remain opaque, just as they do for escape metadata. */
      unsigned metadata = word_region_metadata(
          state->input, state->position,
          array == ARRAY_WORD_COMPOUND ? compound_open : after, false, false,
          false, 0, WORD_REGION_ESCAPED | WORD_REGION_QUOTED, false);
      if (array == ARRAY_WORD_COMPOUND &&
          metadata != (WORD_REGION_ESCAPED | WORD_REGION_QUOTED))
        metadata |= word_region_metadata(
            state->input, compound_open + 1,
            compound_complete ? after - 1 : after, false, false, false, 0,
            (WORD_REGION_ESCAPED | WORD_REGION_QUOTED) & ~metadata, true);
      token->is_quoted = (metadata & WORD_REGION_QUOTED) != 0;
      token->is_escaped = (metadata & WORD_REGION_ESCAPED) != 0;
      state->position = after;
      return shell_token_return_current_group_context(state, token);
    }
    /* Without an `=`, an assignment-shaped prefix is still one word piece at
     * a command word: `a[;] x` runs `a[;]`, not `a[` and `] x`. The list
     * validator keeps classifying unfinished array syntax as it did. */
    if ((state->lexical_prefix & LEXICAL_ASSIGNMENT_ALLOWED) &&
        !(state->lexical_prefix & LEXICAL_SUBSCRIPT_BLOCKED))
      (void)shell_source_word_subscript(state->input, state->length,
                                        state->position, &word_subscript_open,
                                        &word_subscript_after);
  }

  if (!state->in_quotes && current_char == '{' && token_starts_word(state)) {
    size_t redirect = 0;
    if (shell_source_parse_named_fd_redirect_at_word_start(
            state->input, state->position, state->length, &redirect)) {
      return full_redirect_token(state, token, state->position, redirect,
                                 false);
    }
  }

  // Check for shell operators
  if (!state->in_quotes && (current_char == '{' || current_char == '}') &&
      !is_brace_group_delimiter(state, current_char == '{')) {
    /* Braces outside reserved-word positions are ordinary word bytes. */
  } else if (!state->in_quotes && is_shell_operator(current_char) &&
             !is_literal_dollar(state, state->position)) {
    size_t logical_next = shell_source_logical_following(
        state->input, state->length, state->position);
    if (current_char == '<' || current_char == '>') {
      if (parse_process_substitution(state, token, start_pos, is_quoted,
                                     public_diagnostics))
        return shell_token_return_current_group_context(state, token);
      return full_redirect_token(state, token, start_pos, start_pos, false);
    }
    if (current_char == '&' && logical_next < state->length &&
        state->input[logical_next] == '>')
      return full_redirect_token(state, token, start_pos, start_pos, false);
    if (logical_next < state->length) {
      char next_char = state->input[logical_next];

      if (current_char == '|' && next_char == '|') {
        token->type = SHELL_TOKEN_OR;
        token->start = state->input + state->position;
        token->position = state->position;
        token->is_quoted = false;
        state->position = logical_next + 1;
        token->length = state->position - token->position;
        token->is_escaped = token->length != 2;
        return shell_token_return_current_group_context(state, token);
      } else if (current_char == '&' && next_char == '&') {
        token->type = SHELL_TOKEN_AND;
        token->start = state->input + state->position;
        token->position = state->position;
        token->is_quoted = false;
        state->position = logical_next + 1;
        token->length = state->position - token->position;
        token->is_escaped = token->length != 2;
        return shell_token_return_current_group_context(state, token);
      }
    }

    size_t token_group_depth = shell_tokenizer_group_depth(state);
    uint8_t token_group_kinds = state->group_kinds;
    size_t operator_length = 1;
    switch (current_char) {
    case '|':
      if (shell_source_match_logical_punctuation(state->input, state->length,
                                                 state->position, "|&",
                                                 &logical_next)) {
        token->type = SHELL_TOKEN_PIPE_BOTH;
        operator_length = logical_next - state->position;
      } else {
        token->type = SHELL_TOKEN_PIPE;
      }
      break;
    case '&':
      token->type = SHELL_TOKEN_BACKGROUND;
      break;
    case ';':
      if (shell_source_match_logical_punctuation(state->input, state->length,
                                                 state->position, ";;&",
                                                 &logical_next)) {
        token->type = SHELL_TOKEN_CASE_TEST_NEXT;
        operator_length = logical_next - state->position;
      } else if (shell_source_match_logical_punctuation(
                     state->input, state->length, state->position, ";&",
                     &logical_next)) {
        token->type = SHELL_TOKEN_CASE_FALLTHROUGH;
        operator_length = logical_next - state->position;
      } else if (shell_source_match_logical_punctuation(
                     state->input, state->length, state->position, ";;",
                     &logical_next)) {
        token->type = SHELL_TOKEN_CASE_TERMINATE;
        operator_length = logical_next - state->position;
      } else {
        token->type = SHELL_TOKEN_SEMICOLON;
      }
      break;
    case '(':
      token->type = SHELL_TOKEN_GROUP_START;
      if (!lexical_depth_push(&state->paren_depth))
        return false;
      state->in_subshell = true;
      state->group_kinds |= SHELL_GROUP_SUBSHELL;
      token_group_depth = shell_tokenizer_group_depth(state);
      token_group_kinds = state->group_kinds;
      break;
    case '{':
      token->type = SHELL_TOKEN_GROUP_START;
      if (!lexical_depth_push(&state->brace_group_depth))
        return false;
      state->group_kinds |= SHELL_GROUP_BRACE;
      token_group_depth = shell_tokenizer_group_depth(state);
      token_group_kinds = state->group_kinds;
      break;
    case '}':
      token->type = SHELL_TOKEN_GROUP_END;
      token_group_depth = shell_tokenizer_group_depth(state);
      token_group_kinds = state->group_kinds;
      state->brace_group_depth--;
      if (state->brace_group_depth == 0)
        state->group_kinds &= (uint8_t)~SHELL_GROUP_BRACE;
      break;
    case ')':
      token->type = SHELL_TOKEN_GROUP_END;
      token_group_depth = shell_tokenizer_group_depth(state);
      token_group_kinds = state->group_kinds;
      if (state->paren_depth > 0)
        state->paren_depth--;
      if (state->paren_depth == 0)
        state->in_subshell = false;
      if (state->paren_depth == 0)
        state->group_kinds &= (uint8_t)~SHELL_GROUP_SUBSHELL;
      break;
    case '[':
      /* Quotes/expansions can supply bracket members. Classify the complete
       * word once instead of probing each unfinished bracket suffix. */
      goto ordinary_word;
    default:
      token->type = SHELL_TOKEN_ARGUMENT;
      break;
    }

    token->start = state->input + state->position;
    token->length = operator_length;
    token->position = state->position;
    token->is_quoted = false;
    token->is_escaped =
        shell_source_find_byte(token->start, '\\', token->length) != NULL;
    state->position += token->length;
    shell_token_set_group_context(token, token_group_depth, token_group_kinds);
    return true;
  }

  // An IO number must touch its operator. Whitespace leaves a numeric argv
  // word, and a physical newline starts a separate command.
  if (!state->in_quotes && shell_ascii_digit((unsigned char)current_char) &&
      token_starts_word(state)) {
    size_t check_pos = 0;
    uint32_t descriptor = 0;
    shell_source_io_number_t io_number = shell_source_parse_io_number(
        state->input, state->position, state->length, &check_pos, &descriptor);
    if (shell_source_work_exhausted())
      return false;
    if (io_number == SHELL_SOURCE_IO_NUMBER_OVERFLOW)
      goto ordinary_word;
    if (check_pos < state->length) {
      char after_digit = state->input[check_pos];
      /* `2>(cmd)` is a word holding a process substitution, as in Bash
       * (`echo 2>(:)` prints `2/dev/fd/63`), not a descriptor redirect. */
      size_t substitution_open;
      if ((after_digit == '>' || after_digit == '<') &&
          !shell_source_process_substitution_open(
              state->input, state->length, check_pos, &substitution_open)) {
        return full_redirect_token(state, token, state->position, check_pos,
                                   true);
      }
    }
  }

ordinary_word:
  while (state->position < state->length) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return false;
    char c = state->input[state->position];

    if (state->position == word_subscript_open && word_subscript_after != 0) {
      unsigned metadata = word_region_metadata(
          state->input, state->position, word_subscript_after, false, false,
          false, 0, WORD_REGION_ESCAPED | WORD_REGION_QUOTED, false);
      word_had_escapes |= (metadata & WORD_REGION_ESCAPED) != 0;
      word_had_quotes |= (metadata & WORD_REGION_QUOTED) != 0;
      state->position = word_subscript_after;
      continue;
    }

    if (state->in_quotes) {
      consume_quoted_word_byte(state, &word_had_escapes);
    } else {
      if (c == '\\' && state->position + 1 < state->length) {
        /* An escape protects its next byte only. In unquoted \$(name),
         * the dollar is literal but the parentheses remain shell syntax. */
        word_had_escapes = true;
        state->position += 2;
        continue;
      }
      if (c == '\'' || c == '"') {
        word_had_quotes = true;
        (void)handle_quotes(state);
        continue;
      }
      if (c == '$') {
        size_t after = 0;
        if (case_data &&
            case_special_parameter_tail(state, state->position, &after)) {
          unsigned metadata = word_region_metadata(
              state->input, state->position, after, false, false, false, 0,
              WORD_REGION_ESCAPED | WORD_REGION_QUOTED, false);
          word_had_escapes |= (metadata & WORD_REGION_ESCAPED) != 0;
          word_had_quotes |= (metadata & WORD_REGION_QUOTED) != 0;
          state->position = after;
          continue;
        }
        if (shell_source_logical_next_is(state->input, state->length,
                                         state->position, '[', NULL)) {
          if (!shell_source_skip_legacy_arithmetic(state->input, state->length,
                                                   state->position, &after))
            after = state->length;
          word_had_escapes |= expansion_has_escape(
              state->input, state->position, after, false, 0);
          state->position = after;
          continue;
        }
        if (shell_source_logical_next_is(state->input, state->length,
                                         state->position, '\'', NULL)) {
          if (!shell_source_skip_complete_ansi_c_quote(
                  state->input, state->length, state->position, &after)) {
            /* Do not reinterpret an escaped apostrophe as the closing byte
             * of an ordinary single quote in an unfinished ANSI-C word. */
            after = state->length;
            state->in_quotes = true;
            state->quote_char = '\'';
          }
          word_had_quotes = true;
          word_had_escapes |=
              shell_source_find_byte(state->input + state->position, '\\',
                                     after - state->position) != NULL;
          state->position = after;
          continue;
        }
        if (shell_source_skip_variable_expansion(state->input, state->length,
                                                 state->position, &after) ||
            (public_diagnostics &&
             shell_source_logical_next_is(state->input, state->length,
                                          state->position, '{', NULL) &&
             shell_source_frame_parameter_expansion(state->input, state->length,
                                                    state->position, &after) ==
                 SHELL_SOURCE_PARAMETER_FRAME_UNSUPPORTED)) {
          word_had_escapes |= expansion_has_escape(
              state->input, state->position, after, false, 0);
          word_had_quotes |= parameter_operand_has_quote(
              state->input, state->position, after, false, 0);
          state->position = after;
          continue;
        }
        if (shell_source_logical_next_is(state->input, state->length,
                                         state->position, '{', NULL)) {
          /* An unfinished braced expansion owns the remaining source. Its
           * operand cannot supply outer operators or complete outer quotes. */
          unsigned metadata = unfinished_parameter_metadata(
              state->input, state->position, state->length, false, 0,
              WORD_REGION_ESCAPED | WORD_REGION_QUOTED);
          word_had_escapes |= (metadata & WORD_REGION_ESCAPED) != 0;
          word_had_quotes |= (metadata & WORD_REGION_QUOTED) != 0;
          state->brace_depth++;
          state->position = state->length;
          break;
        }
      }
      size_t extglob_after = 0;
      shell_source_extglob_frame_t pattern = shell_source_frame_extglob(
          state->input, state->length, state->position, &extglob_after);
      if (pattern == SHELL_EXTGLOB_COMPLETE) {
        unsigned metadata = word_region_metadata(
            state->input, state->position, extglob_after, false, false, false,
            0, WORD_REGION_ESCAPED | WORD_REGION_QUOTED, false);
        word_had_escapes |= (metadata & WORD_REGION_ESCAPED) != 0;
        word_had_quotes |= (metadata & WORD_REGION_QUOTED) != 0;
        state->position = extglob_after;
        continue;
      }
      /* The pattern's closing parenthesis has not arrived: the rest of the
       * received input is its unfinished word. */
      if (pattern == SHELL_EXTGLOB_UNFINISHED) {
        unsigned metadata = word_region_metadata(
            state->input, state->position, state->length, false, false, false,
            0, WORD_REGION_ESCAPED | WORD_REGION_QUOTED, false);
        word_had_escapes |= (metadata & WORD_REGION_ESCAPED) != 0;
        word_had_quotes |= (metadata & WORD_REGION_QUOTED) != 0;
        state->position = state->length;
        state->unfinished_pattern = true;
        break;
      }
      if (shell_source_space((unsigned char)c) ||
          (is_shell_operator(c) && c != '{' && c != '}' && c != '[' &&
           !is_literal_dollar(state, state->position))) {
        break;
      }
      state->position++;
    }
  }

  if (shell_source_resource_error() != SHELL_OK)
    return false;
  size_t token_length = state->position - start_pos;
  const char *token_text = state->input + start_pos;

  if (shell_source_word_has_glob(token_text, token_length)) {
    token->type = SHELL_TOKEN_GLOB;
  } else {
    token->type = SHELL_TOKEN_COMMAND;
  }

  token->start = state->input + start_pos;
  token->length = token_length;
  token->position = start_pos;
  token->is_quoted = word_had_quotes;
  token->is_escaped = word_had_escapes;
  shell_token_set_group_context(token, shell_tokenizer_group_depth(state),
                                state->group_kinds);

  return true;
}

static bool full_redirection_consumes_next(const shell_token_t *token) {
  return token &&
         shell_source_redirection_consumes_word(token->start, token->length);
}

/* The raw iterator emits a separate token for each boundary continuation.
 * Look through only the blanks that the next raw step actually consumes. */
static size_t next_raw_position(const shell_tokenizer_state_t *state) {
  size_t position = state->position;
  while (position < state->length &&
         shell_source_blank((unsigned char)state->input[position])) {
    SHELL_SOURCE_PREFIX_SCAN(1);
    if (shell_source_work_exhausted())
      return position;
    position++;
  }
  return position;
}

bool shell_tokenizer_pending_command(const shell_tokenizer_state_t *state) {
  return (state->lexical_case_phase == LEXICAL_PENDING_COMMAND ||
          state->lexical_case_phase == LEXICAL_PENDING_COPROC_BODY ||
          state->lexical_case_phase ==
              LEXICAL_PENDING_COPROC_INDEXED_ARGUMENT ||
          state->lexical_case_phase == LEXICAL_PENDING_FUNCTION_BODY) &&
         next_raw_position(state) == state->lexical_case_data_end &&
         !shell_source_work_exhausted();
}

/* A deferred document may begin after a run of continuation tokens. Avoid
 * repeatedly inspecting the entire unconsumed run to find the declaration LF.
 */
static bool case_arm_defers_document(const shell_tokenizer_state_t *state) {
  if (!state->pending_heredoc_count)
    return false;
  size_t start = next_raw_position(state);
  return !shell_source_work_exhausted() && start < state->length &&
         (state->input[start] == '\n' || state->input[start] == '#' ||
          (state->input[start] == '\\' && start + 1 < state->length &&
           state->input[start + 1] == '\n'));
}

/* The public iterator retains each raw token, but uses the same case-word
 * framing helpers as structured consumers to suppress command roles inside
 * headers and patterns. A pending heredoc is consumed by the ordinary scanner
 * at LF, not exposed as case pattern source. */
static bool lexical_case_data(shell_tokenizer_state_t *state) {
  if (state->lexical_case_phase == LEXICAL_CASE_ARM) {
    if (case_arm_defers_document(state) || shell_source_work_exhausted())
      return false;
    size_t start = shell_source_skip_inline_continuations(
        state->input, state->length, state->position);
    shell_source_case_arm_t arm;
    shell_source_case_arm_boundary_t boundary = shell_source_case_arm_boundary(
        state->input, state->length, start, &arm);
    if (boundary == SHELL_SOURCE_CASE_ARM_END) {
      state->lexical_case_phase = LEXICAL_CASE_NONE;
      state->lexical_command_position = true;
      state->lexical_compound_end = false;
      state->lexical_operand_end = 0;
      return false;
    }
    if (boundary == SHELL_SOURCE_CASE_ARM_BODY ||
        boundary == SHELL_SOURCE_CASE_ARM_INCOMPLETE) {
      /* The received pattern is already in a case-word role, even before
       * its closing ')' arrives. Keep its punctuation and reserved-looking
       * words from inventing command groups in the public lexical stream. */
      state->lexical_case_phase = LEXICAL_CASE_PATTERN;
      state->lexical_case_data_end = arm.end;
    } else {
      /* Resume ordinary forward lexical roles after definitively malformed
       * case syntax, so an enclosing group closer remains structural. */
      state->lexical_case_phase = LEXICAL_CASE_NONE;
      state->lexical_case_data_end = 0;
    }
    state->lexical_operand_end = 0;
  }
  return state->lexical_case_phase == LEXICAL_CASE_HEADER ||
         state->lexical_case_phase == LEXICAL_CASE_PATTERN;
}

/* Probe the header without committing the heredoc skip: the public iterator
 * still emits its intervening LF and consumes the document at that step. */
static void lexical_case_open(shell_tokenizer_state_t *state) {
  size_t position = state->position;
  size_t pending = state->pending_heredoc_count;
  shell_source_case_header_t header;
  shell_source_case_header_status_t status =
      shell_tokenizer_case_header(state, position, &header);
  state->position = position;
  state->pending_heredoc_count = pending;
  /* Even before `in` arrives, the selector owns its received word bytes.
   * Do not give its pattern punctuation ordinary command-list roles. */
  state->lexical_case_phase = status != SHELL_SOURCE_CASE_INVALID
                                  ? LEXICAL_CASE_HEADER
                                  : LEXICAL_CASE_NONE;
  state->lexical_case_data_end =
      status != SHELL_SOURCE_CASE_INVALID ? header.end : 0;
  state->lexical_command_position = false;
  state->lexical_prefix = 0;
}

/* A same-line body probe deliberately stops at an ordinary LF. Retain the
 * declaration punctuation's own extent when the compound body follows later,
 * without looking across that LF or changing pending-document ownership. */
static void lexical_pending_function_declarator(shell_tokenizer_state_t *state,
                                                size_t name,
                                                bool keyword_form) {
  size_t end;
  if (!shell_source_function_name_word(state->input, state->length, name,
                                       keyword_form, &end) ||
      !shell_source_function_declarator_after(state->input, state->length, end))
    return;
  size_t open =
      shell_source_skip_inline_continuations(state->input, state->length, end);
  size_t close = shell_source_skip_inline_continuations(
      state->input, state->length, open + 1);
  state->lexical_case_phase = LEXICAL_PENDING_FUNCTION_DECLARATOR;
  state->lexical_case_data_end = close + 1;
}

static SHELL_NONNULL(1, 3) bool control_pending_function_declarator(
    const char *input, size_t length, const shell_token_t *token);

/* The raw scanner preserves diagnostic lexical tokens. This small forward
 * state machine preserves reserved-word, assignment and declaration roles,
 * so literal braces never trigger a scan of preceding source. Prefix words
 * are complete logical words, not fragments such as time"". */
static bool shell_tokenizer_next_body(shell_tokenizer_state_t *state,
                                      shell_token_t *token, bool frame_cases) {
  shell_source_scope_frontier(state->input, state->position);
  bool pending = shell_tokenizer_pending_command(state);
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  bool coproc_operand = pending && state->lexical_case_phase ==
                                       LEXICAL_PENDING_COPROC_INDEXED_ARGUMENT;
  bool coproc_pending =
      coproc_operand ||
      (pending && state->lexical_case_phase == LEXICAL_PENDING_COPROC_BODY);
  bool coproc_declaration_operand =
      coproc_operand && (state->lexical_prefix & LEXICAL_DECLARATION_OPERANDS);
  if (pending) {
    state->lexical_command_position = true;
    state->lexical_operand_end = 0;
    state->lexical_prefix = LEXICAL_ASSIGNMENT_ALLOWED;
    if (coproc_declaration_operand)
      state->lexical_prefix |= LEXICAL_DECLARATION_OPERANDS;
    if (state->lexical_case_phase == LEXICAL_PENDING_COMMAND)
      state->lexical_prefix |= LEXICAL_TIME_ALLOWED;
  }
  bool case_data = frame_cases && lexical_case_data(state);
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  int paren_depth = state->paren_depth;
  uint8_t group_kinds = state->group_kinds;
  bool in_subshell = state->in_subshell;
  if (case_data) {
    state->lexical_command_position = false;
    state->lexical_compound_end = false;
    state->lexical_redirect_operand = false;
    state->lexical_prefix = 0;
  }
  if (!shell_tokenizer_next_raw(state, token, frame_cases, coproc_operand,
                                case_data) ||
      shell_source_resource_error() != SHELL_OK)
    return false;
  /* A diagnostic continuation token may precede the pending command. Keep
   * the role until its actual source byte has been consumed. */
  if ((state->lexical_case_phase == LEXICAL_PENDING_COMMAND ||
       state->lexical_case_phase == LEXICAL_PENDING_COPROC_BODY ||
       state->lexical_case_phase == LEXICAL_PENDING_COPROC_INDEXED_ARGUMENT ||
       state->lexical_case_phase == LEXICAL_PENDING_FUNCTION_BODY) &&
      state->position > state->lexical_case_data_end) {
    state->lexical_case_phase = LEXICAL_CASE_NONE;
    state->lexical_case_data_end = 0;
  }
  SHELL_SOURCE_WORD_SCAN(1);
  if (shell_source_work_exhausted())
    return false;
  if (frame_cases && !pending &&
      (state->lexical_case_phase == LEXICAL_PENDING_FUNCTION_BODY ||
       state->lexical_case_phase == LEXICAL_PENDING_FUNCTION_DECLARATOR) &&
      (token->type == SHELL_TOKEN_GROUP_START ||
       token->type == SHELL_TOKEN_GROUP_END) &&
      (token->start[0] == '(' || token->start[0] == ')')) {
    /* Declaration punctuation is retained, but is not an enclosing group. */
    state->paren_depth = paren_depth;
    state->group_kinds = group_kinds;
    state->in_subshell = in_subshell;
    shell_token_return_current_group_context(state, token);
  }
  if (state->lexical_case_phase == LEXICAL_PENDING_FUNCTION_DECLARATOR &&
      state->position >= state->lexical_case_data_end) {
    state->lexical_case_phase = LEXICAL_CASE_NONE;
    state->lexical_case_data_end = 0;
  }
  if (case_data) {
    /* Preserve the diagnostic punctuation tokens, but a pattern's optional
     * '(' and required ')' do not open/close a subshell. */
    state->paren_depth = paren_depth;
    state->group_kinds = group_kinds;
    state->in_subshell = in_subshell;
    shell_token_return_current_group_context(state, token);
    if (token->type == SHELL_TOKEN_PIPE_NEGATE)
      token->type = SHELL_TOKEN_ARGUMENT;
    if (token->type == SHELL_TOKEN_PIPE ||
        token->type == SHELL_TOKEN_SEMICOLON ||
        token->type == SHELL_TOKEN_GROUP_START ||
        token->type == SHELL_TOKEN_GROUP_END)
      state->lexical_operand_end = 0;
    else if (!shell_source_is_escaped_line_ending(state->input, token->position,
                                                  token->position +
                                                      token->length) ||
             (state->lexical_operand_end != 0 &&
              state->lexical_operand_end == token->position))
      state->lexical_operand_end = token->position + token->length;
    if (state->position >= state->lexical_case_data_end) {
      if (state->lexical_case_phase == LEXICAL_CASE_HEADER) {
        state->lexical_case_phase = LEXICAL_CASE_ARM;
      } else if (state->lexical_case_phase == LEXICAL_CASE_PATTERN) {
        state->lexical_case_phase = LEXICAL_CASE_NONE;
        state->lexical_command_position = true;
        state->lexical_prefix =
            LEXICAL_TIME_ALLOWED | LEXICAL_ASSIGNMENT_ALLOWED;
        state->lexical_operand_end = 0;
      }
    }
    return true;
  }
  if (shell_source_is_escaped_line_ending(state->input, token->position,
                                          token->position + token->length)) {
    if (state->lexical_operand_end != 0 &&
        state->lexical_operand_end == token->position)
      state->lexical_operand_end = token->position + token->length;
    return true;
  }
  bool after_compound = state->lexical_compound_end;
  state->lexical_compound_end = false;
  if (frame_cases && state->case_depth > 0 &&
      shell_token_type_is_case_terminator(token->type)) {
    state->lexical_case_phase = LEXICAL_CASE_ARM;
    state->lexical_command_position = true;
    state->lexical_redirect_operand = false;
    state->lexical_operand_end = 0;
    state->lexical_prefix = LEXICAL_TIME_ALLOWED | LEXICAL_ASSIGNMENT_ALLOWED;
    return true;
  }
  switch (token->type) {
  case SHELL_TOKEN_PIPE:
  case SHELL_TOKEN_PIPE_BOTH:
  case SHELL_TOKEN_SEMICOLON:
  case SHELL_TOKEN_AND:
  case SHELL_TOKEN_OR:
  case SHELL_TOKEN_BACKGROUND:
  /* Even an unstructured/received case walk must recognize the word
   * boundary after a clause terminator. Otherwise an adjacent comment
   * becomes an ordinary word (and may introduce a fabricated redirect). */
  case SHELL_TOKEN_CASE_TERMINATE:
  case SHELL_TOKEN_CASE_FALLTHROUGH:
  case SHELL_TOKEN_CASE_TEST_NEXT:
  case SHELL_TOKEN_GROUP_END:
    state->lexical_command_position = true;
    state->lexical_compound_end = token->type == SHELL_TOKEN_GROUP_END;
    state->lexical_redirect_operand = false;
    state->lexical_operand_end = 0;
    /* Bash's time_command_acceptable() excludes a plain pipe immediately
     * before LF, but not |&. A second LF changes that two-token history.
     * Comments leave their LF visible; removed continuations do not update
     * this state. Keep lexical recognition separate from stage grammar. */
    if (token->type == SHELL_TOKEN_PIPE)
      state->lexical_prefix =
          LEXICAL_PREVIOUS_PIPE | LEXICAL_ASSIGNMENT_ALLOWED;
    else if (token->type == SHELL_TOKEN_PIPE_BOTH ||
             (token->type == SHELL_TOKEN_SEMICOLON &&
              (state->lexical_prefix & LEXICAL_PREVIOUS_PIPE)))
      state->lexical_prefix = LEXICAL_ASSIGNMENT_ALLOWED;
    else
      state->lexical_prefix = LEXICAL_TIME_ALLOWED | LEXICAL_ASSIGNMENT_ALLOWED;
    return true;
  case SHELL_TOKEN_GROUP_START:
    /* A diagnostic `(` after an ordinary word does not begin a command list.
     * Preserve the punctuation token and raw nesting state, but keep later
     * reserved words in the current simple-command context. The matching `)`
     * may still reopen command position for unsupported function syntax. */
    if (!state->lexical_command_position) {
      state->lexical_compound_end = false;
      state->lexical_redirect_operand = false;
      state->lexical_operand_end = 0;
      state->lexical_prefix = 0;
      return true;
    }
    state->lexical_command_position = true;
    state->lexical_compound_end = false;
    state->lexical_redirect_operand = false;
    state->lexical_operand_end = 0;
    state->lexical_prefix = LEXICAL_TIME_ALLOWED | LEXICAL_ASSIGNMENT_ALLOWED;
    return true;
  default:
    break;
  }
  if (token->type == SHELL_TOKEN_ARITHMETIC_COMMAND ||
      token->type == SHELL_TOKEN_CONDITIONAL_COMMAND) {
    state->lexical_command_position = false;
    state->lexical_redirect_operand = false;
    state->lexical_compound_end = true;
    /* `))` ends the arithmetic command, so a descriptor redirect, `{name}`
     * redirect or comment may follow it directly. `]]` instead must be
     * followed by a delimiter: Bash rejects `[[ a ]]2>out` and `[[ a ]]#c`,
     * so a conditional keeps its word boundary. */
    state->lexical_operand_end = token->type == SHELL_TOKEN_ARITHMETIC_COMMAND
                                     ? 0
                                     : token->position + token->length;
    state->lexical_prefix = 0;
    return true;
  }
  if (shell_token_type_is_redirection(token->type)) {
    /* A redirect commits simple-command syntax even while argv[0] is still
     * pending. Later braces are ordinary words, not reserved group openers. */
    state->lexical_command_position = false;
    state->lexical_redirect_operand = full_redirection_consumes_next(token);
    state->lexical_operand_end = 0;
    bool assigned = (state->lexical_prefix & LEXICAL_ASSIGNED) != 0;
    state->lexical_prefix &= LEXICAL_ASSIGNMENT_ALLOWED | LEXICAL_ASSIGNED |
                             LEXICAL_SUBSCRIPT_BLOCKED;
    if (assigned)
      state->lexical_prefix |= LEXICAL_SUBSCRIPT_BLOCKED;
    return true;
  }
  if (state->lexical_redirect_operand) {
    if (state->lexical_operand_end == 0 ||
        shell_tokenizer_token_continues_word(token,
                                             state->lexical_operand_end)) {
      state->lexical_operand_end = token->position + token->length;
      /* Reserved-looking bytes are word data in a redirect operand. Publish
       * that role once, before any consumer interprets pipeline modifiers. */
      if (token->type == SHELL_TOKEN_PIPE_NEGATE)
        token->type = SHELL_TOKEN_ARGUMENT;
      return true;
    }
    state->lexical_redirect_operand = false;
  }
  bool continues =
      state->lexical_operand_end != 0 &&
      shell_tokenizer_token_continues_word(token, state->lexical_operand_end);
  state->lexical_operand_end = token->position + token->length;
  if (continues)
    return true;
  size_t after = 0;
  bool at_command = state->lexical_command_position;
  if (frame_cases && !at_command && token->type == SHELL_TOKEN_PIPE_NEGATE)
    token->type = SHELL_TOKEN_ARGUMENT;
  if (at_command || after_compound) {
    const shell_keyword_t *keyword = shell_source_keyword(
        state->input, state->length, token->position, &after);
    if (keyword && after == token->position + token->length) {
      if ((at_command || keyword->delta < 0) && !check_keyword(state, keyword))
        return false;
      if (frame_cases && at_command && keyword->kind == SHELL_KEYWORD_IF) {
        if (!lexical_depth_push(&state->if_group_depth))
          return false;
        state->group_kinds |= SHELL_GROUP_IF;
        shell_token_return_current_group_context(state, token);
      } else if (frame_cases && keyword->kind == SHELL_KEYWORD_FI &&
                 state->if_group_depth > 0) {
        /* A closing keyword still belongs to the group it closes. */
        shell_token_return_current_group_context(state, token);
        if (--state->if_group_depth == 0)
          state->group_kinds &= (uint8_t)~SHELL_GROUP_IF;
      }
      if (at_command && (keyword->kind == SHELL_KEYWORD_COPROC ||
                         keyword->kind == SHELL_KEYWORD_FUNCTION)) {
        size_t start = shell_source_skip_inline_continuations(
            state->input, state->length, after);
        size_t body = keyword->kind == SHELL_KEYWORD_COPROC
                          ? shell_source_coproc_body_start(state->input,
                                                           state->length, start)
                          : shell_source_function_body_start(
                                state->input, state->length, start, true);
        if (body < state->length) {
          state->lexical_case_phase = keyword->kind == SHELL_KEYWORD_COPROC
                                          ? LEXICAL_PENDING_COPROC_BODY
                                          : LEXICAL_PENDING_FUNCTION_BODY;
          state->lexical_case_data_end = body;
          if (keyword->kind == SHELL_KEYWORD_COPROC && body > start) {
            size_t end, subscript_open, subscript_after;
            array_word_t array = shell_tokenizer_array_assignment_probe(
                state->input, state->length, body, true, &end);
            if (array == ARRAY_WORD_INDEXED ||
                (array != ARRAY_WORD_COMPOUND &&
                 shell_source_word_subscript(state->input, state->length, body,
                                             &subscript_open,
                                             &subscript_after)))
              state->lexical_case_phase =
                  LEXICAL_PENDING_COPROC_INDEXED_ARGUMENT;
            /* The optional WORD before a compound body still has the
             * contextual subscript role of the first word after COPROC.
             * Do not give the name reserved-word or timing roles. */
            state->lexical_command_position = false;
            state->lexical_prefix = LEXICAL_ASSIGNMENT_ALLOWED;
            return true;
          }
        } else if (frame_cases && keyword->kind == SHELL_KEYWORD_FUNCTION) {
          lexical_pending_function_declarator(state, start, true);
        }
      }
      if (at_command && (keyword->kind == SHELL_KEYWORD_FOR ||
                         keyword->kind == SHELL_KEYWORD_SELECT)) {
        size_t body = shell_source_skip_inline_continuations(
            state->input, state->length, after);
        size_t content, end, frame_after;
        bool arithmetic = keyword->kind == SHELL_KEYWORD_FOR &&
                          body < state->length && state->input[body] == '(' &&
                          shell_source_arithmetic_command(
                              state->input, state->length, body, &content, &end,
                              &frame_after) != SHELL_ARITHMETIC_FRAME_NONE;
        if (!arithmetic)
          body = shell_source_for_direct_do_start(state->input, state->length,
                                                  body);
        if (body < state->length) {
          state->lexical_case_phase = LEXICAL_PENDING_COMMAND;
          state->lexical_case_data_end = body;
        }
      }
      if (frame_cases && at_command && keyword->kind == SHELL_KEYWORD_CASE) {
        lexical_case_open(state);
        return true;
      }
      /* A closer may end a compound immediately before an enclosing list
       * delimiter. Introducers leave the lexer at the start of a new list. */
      if (keyword->kind == SHELL_KEYWORD_FI ||
          keyword->kind == SHELL_KEYWORD_DONE ||
          (frame_cases && keyword->kind == SHELL_KEYWORD_ESAC)) {
        state->lexical_command_position = false;
        state->lexical_compound_end = true;
        state->lexical_redirect_operand = false;
        state->lexical_operand_end = 0;
        state->lexical_prefix = 0;
        return true;
      }
      if ((at_command && (keyword->kind == SHELL_KEYWORD_IF ||
                          keyword->kind == SHELL_KEYWORD_WHILE ||
                          keyword->kind == SHELL_KEYWORD_UNTIL)) ||
          keyword->kind == SHELL_KEYWORD_THEN ||
          keyword->kind == SHELL_KEYWORD_ELIF ||
          keyword->kind == SHELL_KEYWORD_ELSE ||
          (keyword->kind == SHELL_KEYWORD_DO && state->loop_depth > 0)) {
        state->lexical_command_position = true;
        state->lexical_redirect_operand = false;
        state->lexical_prefix =
            LEXICAL_TIME_ALLOWED | LEXICAL_ASSIGNMENT_ALLOWED;
        return true;
      }
    }
  }
  if (state->lexical_command_position) {
    after = 0;
    if (token->type == SHELL_TOKEN_PIPE_NEGATE) {
      state->lexical_prefix &=
          LEXICAL_TIME_ALLOWED | LEXICAL_ASSIGNMENT_ALLOWED;
      return true;
    }
    if ((state->lexical_prefix & LEXICAL_TIME_ALLOWED) &&
        shell_source_match_plain_word(state->input, state->length,
                                      token->position, "time", 4, &after)) {
      state->lexical_prefix = LEXICAL_TIME_ALLOWED | LEXICAL_TIME_P_ALLOWED |
                              LEXICAL_TIME_DASH_ALLOWED |
                              LEXICAL_ASSIGNMENT_ALLOWED;
      return true;
    }
    if ((state->lexical_prefix & LEXICAL_TIME_P_ALLOWED) &&
        shell_source_match_plain_word(state->input, state->length,
                                      token->position, "-p", 2, &after)) {
      state->lexical_prefix &= (uint8_t)~LEXICAL_TIME_P_ALLOWED;
      return true;
    }
    if ((state->lexical_prefix & LEXICAL_TIME_DASH_ALLOWED) &&
        shell_source_match_plain_word(state->input, state->length,
                                      token->position, "--", 2, &after)) {
      state->lexical_prefix &=
          LEXICAL_TIME_ALLOWED | LEXICAL_ASSIGNMENT_ALLOWED;
      return true;
    }
  }
  bool assignment_open = state->lexical_prefix & LEXICAL_ASSIGNMENT_ALLOWED;
  shell_source_assignment_word_t assignment;
  bool assignment_word =
      assignment_open &&
      (token->type == SHELL_TOKEN_ARRAY_ASSIGNMENT ||
       shell_source_parse_scalar_assignment_word(
           token->start, state->length - token->position, &assignment));
  if (coproc_operand && assignment_open && !assignment_word) {
    size_t end;
    assignment_word = shell_tokenizer_array_assignment_probe(
                          state->input, state->length, token->position, true,
                          &end) == ARRAY_WORD_INDEXED;
  }
  /* A shorthand declarator requires a word in the function-name role. */
  if (at_command && !assignment_word && !coproc_pending &&
      state->lexical_case_phase == LEXICAL_CASE_NONE) {
    if (control_token_starts_function_definition(token, state->input,
                                                 state->length)) {
      size_t body = shell_source_function_body_start(
          state->input, state->length, token->position, false);
      if (body < state->length) {
        state->lexical_case_phase = LEXICAL_PENDING_FUNCTION_BODY;
        state->lexical_case_data_end = body;
      } else if (frame_cases) {
        lexical_pending_function_declarator(state, token->position, false);
      }
    } else if (frame_cases && control_pending_function_declarator(
                                  state->input, state->length, token)) {
      /* The grammar already recognizes this shorthand declarator prefix.
       * Its opening '(' is not a subshell, even before ')' is received.
       * Keyword-form functions can omit () and have a subshell body; do
       * not apply this recovery to that ambiguous prefix. */
      state->lexical_case_phase = LEXICAL_PENDING_FUNCTION_DECLARATOR;
      state->lexical_case_data_end = state->length;
    }
  }
  bool declaration = assignment_open && !assignment_word &&
                     shell_source_plain_declaration_command(
                         state->input, state->length, token->position, NULL);
  state->lexical_command_position = false;
  state->lexical_prefix =
      assignment_word ? LEXICAL_ASSIGNMENT_ALLOWED | LEXICAL_ASSIGNED |
                            (state->lexical_prefix & LEXICAL_SUBSCRIPT_BLOCKED)
      : declaration ? LEXICAL_DECLARATION_OPERANDS
                    : state->lexical_prefix & LEXICAL_DECLARATION_OPERANDS;
  return true;
}

static bool shell_tokenizer_next_impl(shell_tokenizer_state_t *state,
                                      shell_token_t *token, bool frame_cases) {
  SHELL_SOURCE_INLINE_STORAGE(storage);
  shell_source_iterator_scope_t previous;
  shell_source_iterator_begin(&previous, state->input, state->length,
                              &state->workspace, &state->workspace_size, false,
                              storage, sizeof storage / sizeof *storage);
  int case_depth_before = state->case_depth;
  bool found = !shell_source_work_exhausted() &&
               shell_tokenizer_next_body(state, token, frame_cases);
  if (found && frame_cases) {
    /* Case framing deliberately leaves raw token types unchanged. Include
     * the case being opened or closed in the keyword's own group context. */
    int depth = state->case_depth > case_depth_before ? state->case_depth
                                                      : case_depth_before;
    if (depth > 0) {
      token->group_depth += (size_t)depth;
      token->group_kinds |= SHELL_GROUP_CASE;
    }
    if (state->case_depth > 0)
      state->group_kinds |= SHELL_GROUP_CASE;
    else
      state->group_kinds &= (uint8_t)~SHELL_GROUP_CASE;
  }
  if (shell_source_work_exhausted() || shell_source_scratch_exhausted() ||
      shell_source_structural_exhausted()) {
    state->heredoc_error = true;
    state->position = state->length;
    memset(token, 0, sizeof(*token));
    token->type = SHELL_TOKEN_END;
    found = false;
  }
  shell_source_iterator_end(&previous, state->workspace, state->workspace_size);
  return found;
}

bool shell_tokenizer_next(shell_tokenizer_state_t *state,
                          shell_token_t *token) {
  return shell_tokenizer_next_impl(state, token, true);
}

bool shell_tokenizer_next_unstructured(shell_tokenizer_state_t *state,
                                       shell_token_t *token) {
  return shell_tokenizer_next_impl(state, token, false);
}

/* This is the arbitrary-position adapter, not the prechecked descriptor
 * recognizer used by next() itself. Use actual word roles instead of raw
 * whitespace/punctuation guesses. */
bool shell_source_token_boundary(const char *input, size_t length,
                                 size_t target) {
  SHELL_SOURCE_INLINE_STORAGE(inline_storage);

  if (!target)
    return true;
  SHELL_SOURCE_OPERATION_BEGIN(inline_storage, input, length);
  shell_tokenizer_state_t state;
  shell_tokenizer_init_prechecked(&state, input, length);
  shell_token_t token;
  bool boundary = false;
  for (;;) {
    size_t preceding = state.lexical_operand_end;
    if (!shell_tokenizer_next(&state, &token)) {
      if (target == length && !state.heredoc_error)
        boundary = !preceding || shell_source_skip_escaped_line_endings(
                                     input, length, preceding) != length;
      break;
    }
    if (token.position >= target) {
      boundary = token.position == target &&
                 (!preceding ||
                  !shell_tokenizer_token_continues_word(&token, preceding));
      break;
    }
    if (token.position + token.length > target)
      break;
  }
  boundary = boundary && shell_source_resource_error() == SHELL_OK;
  shell_source_operation_end();
  return boundary;
}

/* Function syntax is unsupported semantically, but strict syntax admission
 * must still reject a simple command where Bash requires a compound body.
 * This is only a first-token predicate; the existing structural scanners own
 * the compound's detailed framing. */
static SHELL_NONNULL(1) bool control_starts_compound(const char *input,
                                                     size_t input_length,
                                                     size_t position) {
  if (position >= input_length)
    return false;
  if (input[position] == '(' ||
      shell_source_match_plain_word(input, input_length, position, "{", 1,
                                    NULL) ||
      shell_source_match_plain_word(input, input_length, position, "[[", 2,
                                    NULL))
    return true;
  const shell_keyword_t *keyword =
      shell_source_keyword(input, input_length, position, NULL);
  if (!keyword)
    return false;
  return keyword->kind == SHELL_KEYWORD_IF ||
         keyword->kind == SHELL_KEYWORD_WHILE ||
         keyword->kind == SHELL_KEYWORD_UNTIL ||
         keyword->kind == SHELL_KEYWORD_FOR ||
         keyword->kind == SHELL_KEYWORD_SELECT ||
         keyword->kind == SHELL_KEYWORD_CASE;
}

/* Return the end of the function introducer/name/declarator, without
 * consuming following list trivia. The empty parentheses belong to the
 * declaration, not to an executable empty group. */
static SHELL_NONNULL(1, 3) size_t
    control_function_header_end(const char *input, size_t length,
                                const shell_token_t *token, bool keyword_form) {
  size_t name = token->position;
  if (keyword_form) {
    name = shell_source_skip_inline_continuations(
        input, length, token->position + token->length);
    if (name == length || input[name] == '#')
      return 0;
  }
  size_t end;
  if (!shell_source_function_name_word(input, length, name, keyword_form, &end))
    return 0;
  if (shell_source_function_declarator_after(input, length, end)) {
    size_t equals;
    if (!keyword_form &&
        shell_source_assignment_equals(input + name, end - name, &equals))
      return 0;
    size_t open = shell_source_skip_inline_continuations(input, length, end);
    return shell_source_skip_inline_continuations(input, length, open + 1) + 1;
  }
  return keyword_form ? end : 0;
}

/* Grammar lookahead may cross a declaration-line LF that releases earlier
 * pending heredocs. Look past their opaque data without consuming iterator
 * state: the ordinary lexical walk still owns the newline and FIFO skip. */
static size_t control_list_start(const shell_tokenizer_state_t *state,
                                 size_t start) {
  if (state->pending_heredoc_count) {
    size_t line =
        shell_source_case_document_start(state->input, state->length, start);
    if (line)
      start = pending_heredocs_end(state, line);
  }
  return start;
}

/* An eligible shorthand name followed by a received opening parenthesis
 * may acquire its empty declarator. Do not apply this recovery to a closed
 * executable child, assignment word, or argument position. */
static SHELL_NONNULL(1, 3) bool control_pending_function_declarator(
    const char *input, size_t length, const shell_token_t *token) {
  /* The received declarator can end only at its opener or in inline
   * trivia. Reject other final bytes before probing the name. */
  unsigned char last = (unsigned char)input[length - 1];
  if (!shell_source_blank(last) && last != '(' && last != '\\' && last != '\n')
    return false;
  size_t end, equals;
  if (!control_token_is_function_word(token) ||
      !shell_source_function_name_word(input, length, token->position, false,
                                       &end))
    return false;
  size_t open = shell_source_skip_inline_continuations(input, length, end);
  if (open == length || input[open] != '(')
    return false;
  size_t close =
      shell_source_skip_inline_continuations(input, length, open + 1);
  return (close == length || (close + 1 == length && input[close] == '\\')) &&
         !shell_source_assignment_equals(input + token->position,
                                         end - token->position, &equals);
}

/* A final received word can still grow into a compound introducer. Compare
 * logical bytes so a split physical line has the same recovery behavior. */
static SHELL_NONNULL(1) bool control_pending_compound(const char *input,
                                                      size_t length,
                                                      size_t start) {
  static const char *const words[] = {"{",     "[[",  "if",     "while",
                                      "until", "for", "select", "case"};
  for (size_t i = 0; i < sizeof(words) / sizeof(*words); ++i) {
    size_t cursor = start, matched = 0;
    for (; words[i][matched]; ++matched) {
      cursor = shell_source_skip_escaped_line_endings(input, length, cursor);
      if (cursor == length || (cursor + 1 == length && input[cursor] == '\\'))
        return true;
      if (input[cursor] != words[i][matched])
        break;
      ++cursor;
    }
  }
  return start == length;
}

/* A punctuation prefix can still gain a logical byte, including across a
 * final escaped physical line ending or an unfinished continuation. */
static SHELL_NONNULL(1) bool control_pending_punctuation(const char *input,
                                                         size_t length,
                                                         size_t at) {
  size_t next = shell_source_logical_following(input, length, at);
  return next == length || (next + 1 == length && input[next] == '\\');
}

/* A reserved function introducer cannot be followed by list punctuation in
 * place of its name. An open word, including a process substitution, can
 * still be completed by further input. */
static SHELL_NONNULL(1, 3) bool control_missing_function_name_invalid(
    const char *input, size_t length, const shell_token_t *token) {
  size_t name = shell_source_skip_inline_continuations(
      input, length, token->position + token->length);
  if (name == length)
    return false;
  if (input[name] == '#')
    return true;
  if ((input[name] == '<' || input[name] == '>') &&
      (control_pending_punctuation(input, length, name) ||
       shell_source_process_substitution_open(input, length, name, NULL)))
    return false;
  return shell_source_word_separator(input[name]);
}

/* A coprocess needs a command on its own list, and its optional name does
 * not make a reserved non-compound word a legal command. At received EOF a
 * final reserved word may still acquire a suffix and become ordinary data. */
static SHELL_NONNULL(1, 3) bool control_coproc_received_invalid(
    const char *input, size_t length, const shell_token_t *token) {
  size_t first = shell_source_skip_inline_continuations(
      input, length, token->position + token->length);
  if (first == length)
    return false;
  if (input[first] == '\n' || input[first] == '#' || input[first] == ';' ||
      input[first] == ')' || input[first] == '|' ||
      (input[first] == '&' &&
       !shell_source_logical_next_is(input, length, first, '>', NULL) &&
       !control_pending_punctuation(input, length, first)))
    return true;
  size_t at = first;
  for (unsigned word = 0; word < 2; ++word) {
    if (shell_source_compound_command_start(input, length, at))
      return false;
    size_t end;
    const shell_keyword_t *keyword =
        shell_source_keyword(input, length, at, &end);
    if (keyword ||
        shell_source_match_pipeline_negator(input, length, at, &end) ||
        shell_source_match_plain_word(input, length, at, "}", 1, &end))
      return end < length;
    if (word || !shell_source_coproc_name_word(input, length, at, &end))
      break;
    at = shell_source_skip_inline_continuations(input, length, end);
  }
  return false;
}

typedef enum {
  CONTROL_FRAME_LOOP,
  CONTROL_FRAME_CASE,
} control_frame_t;

typedef struct {
  control_frame_t type;
  bool body_started;
  bool case_selector_seen;
  bool word_list_loop;
  bool misplaced_marker;
  size_t list_start;
} control_frame_state_t;

/* A required loop list must contain more than comments, blank lines, or an
 * orphan leading semicolon. This is lexical validation, not loop evaluation. */
static SHELL_NONNULL(1) bool control_required_list_nonempty(const char *input,
                                                            size_t start,
                                                            size_t end) {
  size_t first = shell_source_skip_list_trivia(input, end, start);
  return first < end && input[first] != ';';
}

static SHELL_NONNULL(1, 3,
                     4) bool token_is_plain_word(const char *input,
                                                 size_t input_length,
                                                 const shell_token_t *token,
                                                 const char *word) {
  if (token->type != SHELL_TOKEN_COMMAND && token->type != SHELL_TOKEN_ARGUMENT)
    return false;
  /* Boundary continuations are diagnostic tokens, never reserved words.
   * Matching through one would rescan the entire remaining continuation run
   * on every structured iterator step. */
  if (token->length && input[token->position] != '\\' &&
      input[token->position] != word[0])
    return false;
  if (shell_source_is_escaped_line_ending(input, token->position,
                                          token->position + token->length))
    return false;
  size_t after = token->position;
  return shell_source_match_plain_word(input, input_length, token->position,
                                       word, strlen(word), &after) &&
         after == token->position + token->length;
}

static SHELL_NONNULL(1) shell_control_syntax_t
    control_syntax_scan_impl(const char *input, size_t input_length,
                             bool list_parses_case, bool *parsed_case) {
  shell_tokenizer_state_t state;
  if (!shell_tokenizer_init(&state, input, input_length, NULL))
    return SHELL_CONTROL_SYNTAX_NONE;

  /* Reserved-word eligibility only; this walk does not locate argv[0] after
   * assignments and redirects as the semantic builtin classifier does. */
  bool command_start = true;
  semantic_pipeline_prefix_t pipeline_prefix =
      semantic_pipeline_prefix_initial();
  size_t redirect_operand_end = 0, function_body = 0;
  bool saw_control = false;
  control_frame_state_t frames[SHELL_MAX_SUBCOMMANDS];
  size_t frame_count = 0;
  shell_tokenizer_case_cursor_t cases = {.enabled = list_parses_case};
  shell_token_t token;
  for (;;) {
    /* Capture the iterator's forward adjacency history before it publishes
     * this token's end. A token can be just one fragment of a shell word. */
    bool pending_command = shell_tokenizer_pending_command(&state);
    size_t preceding_word_end = pending_command ? 0 : state.lexical_operand_end;
    bool after_compound = state.lexical_compound_end;
    bool pending_coproc = pending_command && state.lexical_case_phase ==
                                                 LEXICAL_PENDING_COPROC_BODY;
    size_t prior_case_depth = cases.depth;
    if (!shell_tokenizer_next_case_structured(&state, &cases, &token, NULL))
      break;
    if (function_body) {
      if (token.position < function_body)
        continue;
      function_body = 0;
      command_start = true;
      pipeline_prefix = semantic_pipeline_prefix_initial();
    }
    if (pending_coproc &&
        (token.type == SHELL_TOKEN_GROUP_START ||
         token.type == SHELL_TOKEN_SUBSHELL_START) &&
        cases.depth == prior_case_depth) {
      size_t first = shell_source_skip_list_trivia(
          input, input_length,
          control_list_start(&state, token.position + token.length));
      if (first == input_length || input[first] == ';' || input[first] == ')' ||
          shell_source_match_plain_word(input, input_length, first, "}", 1,
                                        NULL))
        return SHELL_CONTROL_SYNTAX_INCOMPLETE;
    }
    /* A continued physical line belongs to the surrounding lexical source
     * word. It cannot consume the command-start position between a function
     * name and its declarator. */
    if (shell_source_is_escaped_line_ending(input, token.position,
                                            token.position + token.length))
      continue;
    bool continues =
        preceding_word_end != 0 &&
        shell_tokenizer_token_continues_word(&token, preceding_word_end);
    /* Neither a suffix fragment nor a keyword-shaped prefix followed by an
     * expansion is a reserved word. Use the original source boundary; token
     * EOF is not word EOF. Keyword lookahead leaves nested bodies opaque. */
    const shell_keyword_t *facts =
        !continues && control_token_is_word(&token)
            ? shell_source_keyword(input, input_length, token.position, NULL)
            : NULL;
    shell_keyword_kind_t keyword = facts ? facts->kind : SHELL_KEYWORD_NONE;
    /* Retain the connector's prefix eligibility across physical newlines,
     * exactly as in the unsupported-semantics stream above. */
    if (command_start && !pipeline_prefix.scanned &&
        !pipeline_prefix.has_stage && token.type == SHELL_TOKEN_SEMICOLON &&
        (token.start[0] == '\n'))
      continue;
    if (pending_command && !continues && keyword != SHELL_KEYWORD_DO) {
      command_start = true;
      pipeline_prefix = semantic_pipeline_prefix_initial();
      pipeline_prefix.eligible = false;
    }
    if (command_start && semantic_token_is_pipeline_prefix(
                             input, input_length, &token, &pipeline_prefix))
      continue;
    if (command_start)
      pipeline_prefix.has_stage = true;
    if (redirect_operand_end != 0 && token.position < redirect_operand_end)
      continue;
    redirect_operand_end = 0;
    if (token.type == SHELL_TOKEN_PIPE || token.type == SHELL_TOKEN_PIPE_BOTH ||
        token.type == SHELL_TOKEN_SEMICOLON ||
        shell_token_type_is_case_terminator(token.type) ||
        token.type == SHELL_TOKEN_AND || token.type == SHELL_TOKEN_OR ||
        token.type == SHELL_TOKEN_BACKGROUND) {
      command_start = true;
      pipeline_prefix = semantic_pipeline_prefix_initial();
      if (token.type == SHELL_TOKEN_PIPE || token.type == SHELL_TOKEN_PIPE_BOTH)
        pipeline_prefix.eligible = false;
      continue;
    }
    if (token.type == SHELL_TOKEN_GROUP_START ||
        token.type == SHELL_TOKEN_SUBSHELL_START) {
      command_start = true;
      pipeline_prefix = semantic_pipeline_prefix_initial();
      continue;
    }
    if (token.type == SHELL_TOKEN_GROUP_END ||
        token.type == SHELL_TOKEN_SUBSHELL_END) {
      command_start = false;
      pipeline_prefix = (semantic_pipeline_prefix_t){0};
      continue;
    }
    if (shell_token_type_is_redirection(token.type)) {
      redirect_operand_end = full_redirect_end(input, input_length, &token);
      command_start = false;
      continue;
    }

    /* `if` is modeled: its words are command-list structure checked by the
     * list grammar, not control syntax. The introducers leave the next word
     * at command position, and `fi` ends the compound. */
    if ((command_start && keyword == SHELL_KEYWORD_IF) ||
        ((command_start || after_compound) &&
         (keyword == SHELL_KEYWORD_THEN || keyword == SHELL_KEYWORD_ELIF ||
          keyword == SHELL_KEYWORD_ELSE))) {
      command_start = true;
      pipeline_prefix = semantic_pipeline_prefix_initial();
      continue;
    }
    if ((command_start || after_compound) && keyword == SHELL_KEYWORD_FI) {
      command_start = false;
      continue;
    }

    if (frame_count != 0) {
      control_frame_state_t *frame = &frames[frame_count - 1];
      if (frame->type == CONTROL_FRAME_CASE && !frame->body_started &&
          !frame->case_selector_seen) {
        /* `case WORD in` reserves its first `in` only after the selector.
         * In particular, `case in in` has `in` as both selector and marker.
         * A selector may be an expansion token rather than a plain word. */
        frame->case_selector_seen = true;
        command_start = false;
        continue;
      }
      if (frame->type == CONTROL_FRAME_CASE && !frame->body_started &&
          frame->case_selector_seen && keyword == SHELL_KEYWORD_IN) {
        frame->body_started = true;
        saw_control = true;
        continue;
      }
      /* A newline after the loop variable does not terminate a list-loop
       * header. The strict header validator establishes whether `in` is
       * eligible; this classifier must not treat it as an orphan keyword. */
      if (frame->type == CONTROL_FRAME_LOOP && frame->word_list_loop &&
          !frame->body_started && keyword == SHELL_KEYWORD_IN) {
        command_start = false;
        continue;
      }
      bool loop_marker =
          frame->type == CONTROL_FRAME_LOOP &&
          (keyword == SHELL_KEYWORD_DO || keyword == SHELL_KEYWORD_DONE);
      if (!command_start &&
          !(loop_marker && (after_compound || pending_command))) {
        if (!frame->body_started && frame->type == CONTROL_FRAME_LOOP &&
            keyword == SHELL_KEYWORD_DO)
          frame->misplaced_marker = true;
        continue;
      }
      if (frame->type == CONTROL_FRAME_LOOP && keyword == SHELL_KEYWORD_DO) {
        if (frame->body_started ||
            !control_required_list_nonempty(input, frame->list_start,
                                            token.position))
          return SHELL_CONTROL_SYNTAX_INCOMPLETE;
        frame->body_started = true;
        frame->list_start =
            control_list_start(&state, token.position + token.length);
        frame->misplaced_marker = false;
        saw_control = true;
        command_start = true;
        pipeline_prefix = semantic_pipeline_prefix_initial();
        continue;
      }
      if ((frame->type == CONTROL_FRAME_LOOP &&
           keyword == SHELL_KEYWORD_DONE) ||
          (frame->type == CONTROL_FRAME_CASE &&
           keyword == SHELL_KEYWORD_ESAC)) {
        if (frame->type == CONTROL_FRAME_LOOP &&
            (!frame->body_started ||
             !control_required_list_nonempty(input, frame->list_start,
                                             token.position)))
          return SHELL_CONTROL_SYNTAX_INCOMPLETE;
        frame_count--;
        saw_control = true;
        command_start = false;
        continue;
      }
    }
    if (!command_start)
      continue;

    if (!list_parses_case && keyword == SHELL_KEYWORD_NONE &&
        !(state.lexical_prefix & LEXICAL_ASSIGNED) &&
        control_pending_function_declarator(input, input_length, &token))
      return SHELL_CONTROL_SYNTAX_PREFIX;

    if (keyword == SHELL_KEYWORD_FUNCTION ||
        (keyword == SHELL_KEYWORD_NONE &&
         !(state.lexical_prefix & LEXICAL_ASSIGNED) &&
         control_token_starts_function_definition(&token, input,
                                                  input_length))) {
      bool keyword_form = keyword == SHELL_KEYWORD_FUNCTION;
      size_t header_end = control_function_header_end(input, input_length,
                                                      &token, keyword_form);
      if (!header_end)
        return SHELL_CONTROL_SYNTAX_PREFIX;
      size_t body = shell_source_skip_list_trivia(
          input, input_length, control_list_start(&state, header_end));
      if (!control_starts_compound(input, input_length, body)) {
        /* A delimited word cannot grow into a compound introducer. */
        size_t end;
        if (body < input_length &&
            shell_source_skip_shell_word(input, input_length, body, &end) &&
            end < input_length)
          return SHELL_CONTROL_SYNTAX_INVALID;
        return SHELL_CONTROL_SYNTAX_PREFIX;
      }
      if (!list_parses_case)
        return SHELL_CONTROL_SYNTAX_COMPLETE;
      /* A framed introducer proves neither its body's completion nor that
       * the enclosing source is complete. Retain the pending loop frames
       * and continue strict classification at the body. */
      saw_control = true;
      cases.enabled = true;
      function_body = body;
      command_start = false;
      continue;
    }

    control_frame_t frame;
    bool push_frame = false;
    if (keyword == SHELL_KEYWORD_WHILE || keyword == SHELL_KEYWORD_UNTIL ||
        keyword == SHELL_KEYWORD_FOR || keyword == SHELL_KEYWORD_SELECT) {
      frame = CONTROL_FRAME_LOOP;
      push_frame = true;
      /* Once strict classification has committed to an unsupported loop,
       * consume subsequent cases through their structured boundaries. Raw
       * selector/pattern words must not be reinterpreted as loop markers. */
      if (list_parses_case)
        cases.enabled = true;
    } else if (keyword == SHELL_KEYWORD_COPROC) {
      /* Bash coprocesses introduce a concurrently executing command and a
       * pair of implicit descriptors. The semantic command model does not
       * represent either yet, but a bare introducer is still incomplete Bash
       * syntax. Only classify it complete when same-list source remains for
       * the coprocess command; newline/comment terminators do not supply one.
       */
      size_t after = shell_source_skip_inline_continuations(
          input, input_length, token.position + token.length);
      size_t negator_after = after;
      if (after >= input_length || input[after] == '\n' ||
          input[after] == '#' || input[after] == ';' ||
          (input[after] == '&' && !shell_source_logical_next_is(
                                      input, input_length, after, '>', NULL)) ||
          input[after] == '|' || input[after] == ')' ||
          shell_source_match_plain_word(input, input_length, after, "}", 1,
                                        NULL) ||
          shell_source_match_pipeline_negator(input, input_length, after,
                                              &negator_after))
        return SHELL_CONTROL_SYNTAX_PREFIX;
      /* COPROC accepts a simple command or a shell compound, not another
       * coprocess or a function definition. After a WORD Bash also permits
       * a reserved compound introducer for a named coprocess; a reserved
       * non-compound word there cannot instead be an argument. */
      if (list_parses_case) {
        const shell_keyword_t *first =
            shell_source_keyword(input, input_length, after, NULL);
        if (first &&
            !shell_source_compound_command_start(input, input_length, after))
          return SHELL_CONTROL_SYNTAX_INCOMPLETE;
        if (!shell_source_compound_command_start(input, input_length, after)) {
          size_t word_end;
          if (shell_source_coproc_name_word(input, input_length, after,
                                            &word_end)) {
            size_t second = shell_source_skip_inline_continuations(
                input, input_length, word_end);
            const shell_keyword_t *next =
                shell_source_keyword(input, input_length, second, NULL);
            if ((next ||
                 shell_source_match_pipeline_negator(input, input_length,
                                                     second, NULL) ||
                 shell_source_match_plain_word(input, input_length, second, "}",
                                               1, NULL)) &&
                !shell_source_compound_command_start(input, input_length,
                                                     second))
              return SHELL_CONTROL_SYNTAX_INCOMPLETE;
          }
        }
      }
      /* The diagnostic classifier historically treats a compound coprocess
       * as unsupported immediately. Strict validation uses framed cases and
       * must continue through its body and any following lists. */
      if (!list_parses_case &&
          shell_source_compound_command_start(
              input, input_length,
              shell_source_coproc_body_start(input, input_length, after)))
        return SHELL_CONTROL_SYNTAX_COMPLETE;
      if (list_parses_case)
        cases.enabled = true;
      /* A coprocess introduces a command, not the end of the enclosing
       * source. The forward iterator supplies its pending body position.
       * Keep all pending loop frames and examine subsequent lists. */
      saw_control = true;
      command_start = false;
      continue;
    } else if (keyword == SHELL_KEYWORD_CASE) {
      if (list_parses_case) {
        command_start = true;
        continue;
      }
      frame = CONTROL_FRAME_CASE;
      push_frame = true;
    } else if (keyword == SHELL_KEYWORD_DO || keyword == SHELL_KEYWORD_DONE ||
               keyword == SHELL_KEYWORD_IN || keyword == SHELL_KEYWORD_ESAC) {
      return SHELL_CONTROL_SYNTAX_INCOMPLETE;
    }

    if (push_frame) {
      if (frame_count == sizeof(frames) / sizeof(frames[0]))
        return SHELL_CONTROL_SYNTAX_INCOMPLETE;
      frames[frame_count++] = (control_frame_state_t){
          .type = frame,
          .body_started = false,
          .case_selector_seen = false,
          .word_list_loop =
              keyword == SHELL_KEYWORD_FOR || keyword == SHELL_KEYWORD_SELECT,
          .misplaced_marker = false,
          .list_start =
              control_list_start(&state, token.position + token.length),
      };
      saw_control = true;
      if (keyword == SHELL_KEYWORD_WHILE || keyword == SHELL_KEYWORD_UNTIL)
        pipeline_prefix = semantic_pipeline_prefix_initial();
      else if (keyword == SHELL_KEYWORD_FOR || keyword == SHELL_KEYWORD_SELECT)
        /* The header's first WORD is data, even if it is named do or done.
         * The forward iterator reopens the direct-do role at its boundary. */
        command_start = false;
      continue;
    }
    /* Any first simple-command word, including an assignment prefix, consumes
     * reserved-word eligibility. This diagnostic walk has no argv[0] duties. */
    command_start = false;
  }
  /* Any retained loop/case frame is syntactically unfinished, including the
   * introducer-only forms where no `do`/`in` marker was reached yet. Strict
   * validation must not treat `while`, `for`, `select`, or `case` at EOF as a
   * complete unsupported command. */
  if (cases.failed || cases.depth || function_body)
    return SHELL_CONTROL_SYNTAX_INCOMPLETE;
  for (size_t i = 0; i < frame_count; i++)
    if (frames[i].body_started || frames[i].misplaced_marker)
      return SHELL_CONTROL_SYNTAX_INCOMPLETE;
  if (frame_count != 0)
    return SHELL_CONTROL_SYNTAX_PREFIX;
  /* The caller can retain structured case records only after a complete
   * strict control walk has established their boundaries. */
  if (cases.saw_case && parsed_case)
    *parsed_case = true;
  return saw_control ? SHELL_CONTROL_SYNTAX_COMPLETE
                     : SHELL_CONTROL_SYNTAX_NONE;
}

/* Shellsplit does not model loop, `case`, `select`, `coproc` or function
 * execution. Use the full
 * lexical tokenizer instead of raw source scans so words in comments, quoted
 * text, escapes, redirect operands, adjacent word fragments, and ordinary
 * argument positions are not mistaken for reserved control words. */
shell_control_syntax_t shell_tokenizer_control_syntax(const char *input,
                                                      size_t input_length) {
  if (!input)
    return SHELL_CONTROL_SYNTAX_NONE;
  shell_source_scope_t previous = shell_source_scope_begin(input, input_length);
  shell_control_syntax_t result =
      control_syntax_scan_impl(input, input_length, false, NULL);
  shell_source_scope_end(previous);
  return result;
}

/* A diagnostic list can have a complete case and an unrelated unfinished
 * word or parenthesized group. The structured control walk proves the case
 * boundaries without requiring those unrelated constructs to be complete.
 * Do not enable this projection for unfinished loop/control syntax. */
bool shell_tokenizer_closed_case_control(const char *input, size_t length) {
  shell_source_scope_t previous = shell_source_scope_begin(input, length);
  bool parsed_case = false;
  shell_control_syntax_t status =
      control_syntax_scan_impl(input, length, true, &parsed_case);
  shell_source_scope_end(previous);
  return parsed_case && (status == SHELL_CONTROL_SYNTAX_NONE ||
                         status == SHELL_CONTROL_SYNTAX_COMPLETE);
}

typedef struct {
  bool needs_stage;
  bool pipeline_start;
  shell_pipeline_prefix_state_t prefix;
  /* Lexical assignment eligibility differs from reserved-word eligibility:
   * leading assignments/redirects still leave the command name pending.
   * Declaration syntax requires a literal unquoted command spelling, not a
   * runtime or quote-removed builtin identity. Each word is classified once. */
  bool assignment_prefix_open, declaration_operands;
  bool assignment_word_seen;
  size_t word_end;
  /* True only after a real list terminator completed the preceding stage.
   * An otherwise empty `time` prefix may end at top-level EOF, but it may not
   * use a containing `)` as an implicit terminator. */
  bool may_end;
  /* A redirect's operand is one shell word. Only inline whitespace and an
   * escaped physical line ending may intervene; an ordinary newline or
   * comment starts a new list context instead of supplying that word. */
  bool redirect_operand;
  /* Bash's lexer preserves assignment-word recognition for the operand of a
   * later &>> while a redirect-only command still has no command word. */
  bool redirect_both_append_after_leading_redirect;
  size_t redirect_operator_end;
  /* A compound command is a complete pipeline stage, but POSIX permits a
   * trailing redirect list before the next list operator.  Keep that narrow
   * grammar state separate from an ordinary completed command: an unquoted
   * word after `}` or `)` is not a new command without a separator. */
  bool after_group;
  bool group_redirect_operand;
  bool group_redirect_word_open;
  size_t group_redirect_word_end;
  size_t group_redirect_operator_end;
} shell_list_state_t;

typedef enum {
  LIST_CASE_NONE,
  LIST_CASE_ARM,
  LIST_CASE_BODY,
} list_case_phase_t;

typedef struct {
  shell_list_state_t parent;
  shell_token_type_t opening_type;
  size_t opening_position;
  /* Nonzero for an `if`: the list it is reading, a shell_range_role_t. */
  uint8_t if_role;
  list_case_phase_t case_phase;
  bool loop, loop_body;
} shell_list_group_state_t;

void shell_tokenizer_case_boundary(shell_tokenizer_state_t *tokenizer,
                                   size_t end, bool starts_body) {
  tokenizer->position = end;
  tokenizer->lexical_command_position = starts_body;
  tokenizer->lexical_compound_end = !starts_body;
  tokenizer->lexical_redirect_operand = false;
  tokenizer->lexical_operand_end = 0;
  tokenizer->lexical_prefix =
      starts_body ? LEXICAL_TIME_ALLOWED | LEXICAL_ASSIGNMENT_ALLOWED : 0;
}

/* Whether token is `then`, `elif`, `else` or `fi` at the end of the list the
 * innermost group, an `if`, is reading: valid right after a compound command
 * (`if { :; } then :; fi`). */
static bool list_token_ends_if_list(const shell_token_t *token,
                                    const char *input, size_t input_length,
                                    const shell_list_group_state_t *groups,
                                    size_t group_count) {
  if (!group_count || !groups[group_count - 1].if_role ||
      !control_token_is_word(token))
    return false;
  const shell_keyword_t *keyword =
      shell_source_keyword(input, input_length, token->position, &(size_t){0});
  return keyword && (keyword->kind == SHELL_KEYWORD_THEN ||
                     keyword->kind == SHELL_KEYWORD_ELIF ||
                     keyword->kind == SHELL_KEYWORD_ELSE ||
                     keyword->kind == SHELL_KEYWORD_FI);
}

/* The state after a compound command ends: its trailing redirects, pipe or
 * connector may follow, and no new word of the parent's command may start. */
static shell_list_state_t
shell_list_state_after_compound(const shell_list_state_t *parent) {
  shell_list_state_t state = *parent;
  state.needs_stage = false;
  state.pipeline_start = false;
  state.prefix = shell_pipeline_prefix_state_initial(false);
  state.may_end = false;
  state.redirect_operand = false;
  state.redirect_operator_end = 0;
  state.after_group = true;
  state.group_redirect_operand = false;
  state.group_redirect_word_open = false;
  state.group_redirect_word_end = 0;
  state.group_redirect_operator_end = 0;
  state.assignment_prefix_open = false;
  state.declaration_operands = false;
  state.word_end = 0;
  return state;
}

static shell_list_state_t shell_list_state_initial(void) {
  return (shell_list_state_t){
      .needs_stage = true,
      .pipeline_start = true,
      .assignment_prefix_open = true,
      .prefix = shell_pipeline_prefix_state_initial(true),
      .may_end = false,
      .redirect_operand = false,
      .redirect_operator_end = 0,
      .after_group = false,
      .group_redirect_operand = false,
      .group_redirect_word_open = false,
      .group_redirect_word_end = 0,
      .group_redirect_operator_end = 0,
  };
}

static bool shell_list_token_is_newline(const shell_token_t *token) {
  return token->type == SHELL_TOKEN_SEMICOLON && token->length != 0 &&
         (token->start[0] == '\n');
}

static shell_pipeline_prefix_word_t
full_pipeline_prefix_word(const char *input, size_t input_length,
                          const shell_token_t *token) {
  if (token->type == SHELL_TOKEN_PIPE_NEGATE)
    return SHELL_PIPE_PREFIX_WORD_NEGATE;
  if (token_is_plain_word(input, input_length, token, "time"))
    return SHELL_PIPE_PREFIX_WORD_TIME;
  if (token_is_plain_word(input, input_length, token, "-p"))
    return SHELL_PIPE_PREFIX_WORD_POSIX;
  if (token_is_plain_word(input, input_length, token, "--"))
    return SHELL_PIPE_PREFIX_WORD_END_OPTIONS;
  return SHELL_PIPE_PREFIX_WORD_OTHER;
}

bool shell_tokenizer_compound_prefix_span(const char *input,
                                          size_t input_length, size_t start,
                                          size_t *prefix_end) {
  if (prefix_end)
    *prefix_end = 0;
  if (!input || !prefix_end || start > input_length)
    return false;
  shell_source_pipeline_prefix_t prefix =
      shell_source_parse_pipeline_prefix(input, start, input_length);
  if (!prefix.valid || !prefix.has_modifier || prefix.prefix_start != start ||
      prefix.stage_start >= input_length)
    return false;
  size_t stage = prefix.stage_start;
  const shell_keyword_t *keyword =
      shell_source_keyword(input, input_length, stage, NULL);
  if (input[stage] != '(' &&
      !(input[stage] == '{' &&
        shell_source_brace_word_ends(input, input_length, stage)) &&
      !(keyword && keyword->kind == SHELL_KEYWORD_IF))
    return false;
  *prefix_end = stage;
  return true;
}

/* Escapes belong to the token which consumed them. In particular, a raw LF
 * emitted after a skipped comment is structural even if the comment ends in
 * backslash. Continuation-only escapes do not quote an operator. */
static SHELL_NONNULL(1) bool shell_list_token_has_noncontinuation_escape(
    const shell_token_t *token) {
  for (size_t position = 0; position < token->length;) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return true; /* Do not reinterpret a refused probe as reserved syntax. */
    if (token->start[position] != '\\') {
      position++;
      continue;
    }
    size_t continued = shell_source_skip_escaped_line_endings(
        token->start, token->length, position);
    if (continued == position)
      return true;
    position = continued;
  }
  return false;
}

bool shell_token_is_literal(const shell_token_t *token) {
  /* A heredoc token owns both its structural operator and its delimiter
   * word. Quoting or escaping the delimiter never quotes the operator. */
  if (token->type == SHELL_TOKEN_HEREDOC)
    return false;
  return token->is_quoted ||
         (token->is_escaped &&
          shell_list_token_has_noncontinuation_escape(token));
}

/* A structural delimiter or another redirect cannot extend a redirect
 * operand's shell word. Case terminators are checked in their own grammar
 * context; a process substitution remains a word rather than a group. */
static bool full_redirect_word_boundary(shell_token_type_t type) {
  return shell_token_type_is_redirection(type) ||
         shell_token_type_is_separator(type) ||
         type == SHELL_TOKEN_GROUP_START || type == SHELL_TOKEN_GROUP_END ||
         type == SHELL_TOKEN_SUBSHELL_START || type == SHELL_TOKEN_SUBSHELL_END;
}

/* Control-compound detection deliberately tolerates incomplete syntax so a
 * semantic caller can report it as unsupported. It must not bypass the shell
 * grammar rule for redirect operands: only horizontal whitespace and escaped
 * physical line endings can separate an operator from its shell word. */
static bool full_redirect_operands_have_inline_boundaries(const char *input,
                                                          size_t input_length,
                                                          bool open_child) {
  shell_tokenizer_state_t tokenizer;
  if (!shell_tokenizer_init(&tokenizer, input, input_length, NULL))
    return false;

  bool operand_pending = false;
  size_t operator_end = 0;
  shell_token_t token;
  while (shell_tokenizer_next_unstructured(&tokenizer, &token)) {
    bool literal_token = shell_token_is_literal(&token);
    if (shell_source_is_escaped_line_ending(input, token.position,
                                            token.position + token.length))
      continue;

    if (operand_pending) {
      if (shell_list_token_is_newline(&token) ||
          (token.position != operator_end &&
           shell_source_skip_inline_continuations(
               input, token.position, operator_end) != token.position))
        return false;
      if (!literal_token && (full_redirect_word_boundary(token.type) ||
                             shell_token_type_is_case_terminator(token.type)))
        return false;
      operand_pending = false;
    }

    if (!literal_token && shell_token_type_is_redirection(token.type)) {
      operand_pending = full_redirection_consumes_next(&token);
      operator_end = token.position + token.length;
    }
  }
  /* The lexer retains a malformed heredoc token for diagnostics, but the
   * shared syntax boundary must not let its following bytes impersonate a
   * separate shell word. This is observable for `<<-#comment`: the optional
   * dash is part of the operator, so the raw hash still starts a comment. */
  if (open_child)
    return !operand_pending ||
           shell_source_skip_inline_continuations(input, input_length,
                                                  operator_end) == input_length;
  return !operand_pending && !tokenizer.heredoc_error;
}

/* This validates only the token-level list grammar shared by Shellsplit's
 * public parsers. Redirections count as a complete simple-command stage,
 * because a redirect-only command is valid shell syntax. */
typedef enum {
  SHELL_LIST_END_TOP_LEVEL,
  SHELL_LIST_END_PARENTHESIZED,
  SHELL_LIST_END_RECEIVED,
  SHELL_LIST_END_RECEIVED_CHILD,
} shell_list_end_context_t;

typedef struct {
  shell_loop_span_t *spans;
  size_t capacity, count;
  size_t open_indices[SHELL_MAX_SUBCOMMANDS];
  size_t if_indices[SHELL_MAX_GROUPS], brace_indices[SHELL_MAX_GROUPS];
  size_t case_indices[SHELL_MAX_GROUPS], arm_indices[SHELL_MAX_GROUPS];
  size_t child_indices[SHELL_MAX_GROUPS];
  bool analysis, collect_cases, collect_children, has_heredoc;
} shell_loop_spans_t;

typedef enum {
  SHELL_LIST_VALIDATE_SYNTAX,
  SHELL_LIST_VALIDATE_RECEIVED_CHILD,
  SHELL_LIST_VALIDATE_ERROR,
} shell_list_validation_kind_t;

typedef struct shell_list_validation_task {
  struct shell_list_validation_task *next;
  const char *input;
  size_t length, depth;
  shell_list_end_context_t end_context;
  shell_loop_spans_t *loops;
  bool *parsed_case;
  shell_error_t error;
  shell_list_validation_kind_t kind;
  bool require_complete;
  /* The limits when the parent queued this task; the work its parent and
   * every ancestor did after that, the limits they reached after that and its
   * queue order. Depth-first, all of that follows it. */
  shell_source_limits_t queued;
  size_t later, order;
  unsigned char later_limits;
} shell_list_validation_task_t;

typedef struct shell_list_validation_work {
  struct shell_list_validation_work *previous;
  shell_list_validation_task_t *discovered_head, *discovered_tail;
  shell_list_validation_task_t *free_tasks;
  /* Rises with every task queued. */
  size_t queued;
} shell_list_validation_work_t;

static _Thread_local shell_list_validation_work_t *shell_list_validation_work;

static shell_error_t shell_tokenizer_list_syntax_status_impl(
    const char *input, size_t input_length,
    shell_list_end_context_t end_context, size_t nesting_depth,
    bool require_complete, bool *parsed_case, shell_loop_spans_t *loops);

static shell_error_t shell_list_validation_schedule(
    const char *input, size_t length, shell_list_end_context_t end_context,
    size_t depth, bool require_complete, shell_list_validation_kind_t kind);

static shell_error_t shell_list_validation_run(
    const char *input, size_t length, shell_list_end_context_t end_context,
    size_t depth, bool require_complete, bool *parsed_case,
    shell_loop_spans_t *loops, shell_list_validation_kind_t kind);

static shell_error_t shell_list_validation_schedule(
    const char *input, size_t length, shell_list_end_context_t end_context,
    size_t depth, bool require_complete, shell_list_validation_kind_t kind) {
  shell_list_validation_work_t *work = shell_list_validation_work;
  if (!work)
    return shell_list_validation_run(input, length, end_context, depth,
                                     require_complete, NULL, NULL, kind);
  shell_list_validation_task_t *task = work->free_tasks;
  if (task)
    work->free_tasks = task->next;
  else
    task = shell_source_record_push(sizeof(*task),
                                    _Alignof(shell_list_validation_task_t));
  if (!task)
    return SHELL_ENOMEM;
  *task = (shell_list_validation_task_t){
      .input = input,
      .length = length,
      .depth = depth,
      .end_context = end_context,
      .kind = kind,
      .require_complete = require_complete,
      .queued = shell_source_limits_save(),
      .order = ++work->queued,
  };
  if (work->discovered_tail)
    work->discovered_tail->next = task;
  else
    work->discovered_head = task;
  work->discovered_tail = task;
  return SHELL_OK;
}

static shell_error_t shell_list_validate_substitutions(
    const char *input, size_t input_length, size_t nesting_depth,
    bool require_complete, bool validate_received_structure,
    shell_list_end_context_t end_context, shell_loop_spans_t *loops,
    bool *framed_cases);

static shell_error_t shell_list_validate_substitution_content(
    const char *input, size_t input_length, size_t start, size_t after,
    shell_source_substitution_kind_t kind, size_t nesting_depth) {
  if (!input || start >= after || after > input_length)
    return SHELL_EPARSE;
  size_t content_start = start + 1;
  if (kind != SHELL_SOURCE_SUBST_BACKTICK) {
    size_t open = 0;
    bool valid = (kind == SHELL_SOURCE_SUBST_COMMAND &&
                  shell_source_dollar_parentheses_open(input, input_length,
                                                       start, &open)) ||
                 ((kind == SHELL_SOURCE_SUBST_PROCESS_INPUT ||
                   kind == SHELL_SOURCE_SUBST_PROCESS_OUTPUT) &&
                  shell_source_process_substitution_open(input, input_length,
                                                         start, &open));
    if (!valid)
      return SHELL_EPARSE;
    content_start = open + 1;
  }
  if (content_start >= after)
    return SHELL_EPARSE;
  size_t content_length = after - content_start - 1;
  shell_list_end_context_t nested_context = kind == SHELL_SOURCE_SUBST_BACKTICK
                                                ? SHELL_LIST_END_TOP_LEVEL
                                                : SHELL_LIST_END_PARENTHESIZED;
  return shell_list_validation_schedule(input + content_start, content_length,
                                        nested_context, nesting_depth + 1, true,
                                        SHELL_LIST_VALIDATE_SYNTAX);
}

shell_error_t
shell_tokenizer_closed_process_syntax_status(const char *input, size_t length,
                                             size_t nesting_depth) {
  shell_error_t error = shell_tokenizer_list_syntax_status_impl(
      input, length, SHELL_LIST_END_PARENTHESIZED, nesting_depth, true, NULL,
      NULL);
  shell_error_t resource = shell_source_resource_error();
  return resource == SHELL_OK ? error : resource;
}

static shell_error_t
shell_tokenizer_received_child_fallback_one(const char *body, size_t length,
                                            size_t depth) {
  shell_source_scope_t previous = shell_source_scope_begin(body, length);
  shell_error_t error = shell_list_validate_substitutions(
      body, length, depth, false, true, SHELL_LIST_END_RECEIVED_CHILD, NULL,
      NULL);
  if (error == SHELL_OK &&
      !full_redirect_operands_have_inline_boundaries(body, length, true))
    error = SHELL_EPARSE;
  shell_error_t resource = shell_source_resource_error();
  shell_source_scope_end(previous);
  return resource == SHELL_OK ? error : resource;
}

shell_error_t shell_tokenizer_received_child_fallback(const char *body,
                                                      size_t length,
                                                      size_t depth) {
  return shell_list_validation_schedule(
      body, length, SHELL_LIST_END_RECEIVED_CHILD, depth, false,
      SHELL_LIST_VALIDATE_RECEIVED_CHILD);
}

static SHELL_NONNULL(1) shell_error_t
    shell_list_validate_received_child(const char *body, size_t length,
                                       size_t nesting_depth) {
  shell_source_status_t child =
      shell_source_received_child_status(body, length, nesting_depth + 1);
  shell_error_t resource = shell_source_resource_error();
  if (resource != SHELL_OK)
    return resource;
  if (child == SHELL_SOURCE_TRUNCATED)
    return SHELL_ETRUNC;
  if (child == SHELL_SOURCE_INVALID)
    return SHELL_EPARSE;
  if (child == SHELL_SOURCE_UNSUPPORTED) {
    /* The draft may stop before a malformed control header or body.
     * Validate received structural roles, without requiring the open
     * child to finish its last command or compound. */
    return shell_list_validation_schedule(
        body, length, SHELL_LIST_END_RECEIVED_CHILD, nesting_depth + 1, false,
        SHELL_LIST_VALIDATE_RECEIVED_CHILD);
  }
  return SHELL_OK;
}

static SHELL_NONNULL(1) shell_error_t
    shell_list_validate_expansion_span(const char *input, size_t input_length,
                                       size_t nesting_depth,
                                       bool require_complete, bool heredoc,
                                       bool arithmetic,
                                       bool inspect_open_child) {
  if (nesting_depth >= SHELL_MAX_SUBCOMMANDS)
    return SHELL_ETRUNC;
  shell_source_substitution_scan_t scan = {
      .scope = {.heredoc = heredoc,
                .suppress_process = heredoc || arithmetic,
                .arithmetic_scope = arithmetic},
      .inspect_raw_process = !heredoc && !arithmetic,
      .diagnostic_opaque_ansi_operand = !require_complete};
  size_t start = 0;
  size_t after = 0;
  shell_source_substitution_kind_t kind;
  shell_source_scan_status_t scan_status;
  while ((scan_status = shell_source_next_word_expansion(
              input, input_length, &scan, &start, &after, &kind)) ==
         SHELL_SOURCE_SCAN_FOUND) {
    if (kind == SHELL_SOURCE_EXPANSION_ARITHMETIC) {
      /* The expansion event stream tracks semantic scopes. A complete
       * event is not proof that the lexical arithmetic frame was admitted.
       * In particular, diagnostic tokenization may have used its fallback
       * substitution framing after a failed arithmetic probe. */
      size_t framed_after;
      if (!shell_source_skip_arithmetic_expansion(input, input_length, start,
                                                  &framed_after) ||
          framed_after != after)
        return SHELL_EPARSE;
      continue;
    }
    if (kind == SHELL_SOURCE_EXPANSION_SUBSTRING)
      continue;
    shell_error_t error = shell_list_validate_substitution_content(
        input, input_length, start, after, kind, nesting_depth);
    if (error != SHELL_OK)
      return error;
  }
  /* Diagnostic iteration deliberately tolerates unfinished source words. */
  if (scan.exhausted)
    return SHELL_ETRUNC;
  /* An invalid received parameter is not an unfinished word. Keep the
   * diagnostic-only allowance for encoded source needing translation. */
  if (scan_status == SHELL_SOURCE_SCAN_MALFORMED &&
      (scan.malformed_parameter || scan.legacy_arithmetic))
    return SHELL_EPARSE;
  /* The draft collector already projects open children. Diagnostic lexical
   * parsing must not accept a grammar error just because the child has no
   * closing delimiter yet. A truncated projection has not inspected the
   * whole received child; do not turn that resource failure into success. */
  if (!require_complete && inspect_open_child &&
      (scan_status == SHELL_SOURCE_SCAN_INCOMPLETE ||
       scan_status == SHELL_SOURCE_SCAN_DONE) &&
      scan.raw_open_body_start && !scan.has_backtick_escapes) {
    shell_error_t error = shell_list_validate_received_child(
        input + scan.raw_open_body_start,
        input_length - scan.raw_open_body_start, nesting_depth);
    if (error != SHELL_OK)
      return error;
  }
  if (!require_complete && inspect_open_child &&
      scan_status == SHELL_SOURCE_SCAN_INCOMPLETE &&
      scan.unfinished.body_start && !scan.unfinished.backtick_escapes) {
    shell_error_t error = shell_list_validate_received_child(
        input + scan.unfinished.body_start, scan.unfinished.body_length,
        nesting_depth);
    if (error != SHELL_OK)
      return error;
  }
  return !require_complete || scan_status == SHELL_SOURCE_SCAN_DONE
             ? SHELL_OK
             : SHELL_EPARSE;
}

static SHELL_NONNULL(1) shell_error_t
    shell_list_validate_substitution_span(const char *input,
                                          size_t input_length,
                                          size_t nesting_depth,
                                          bool require_complete) {
  return shell_list_validate_expansion_span(
      input, input_length, nesting_depth, require_complete, false, false, true);
}

/* Only the root quoting policy differs; nested operands retain scoped syntax.
 * No complete parameter suffix is balanced and then traversed again. */
static SHELL_NONNULL(1) shell_error_t
    shell_list_validate_heredoc_body_substitutions(const char *input,
                                                   size_t input_length,
                                                   size_t nesting_depth,
                                                   bool require_complete) {
  return shell_list_validate_expansion_span(
      input, input_length, nesting_depth, require_complete, true, false, true);
}

typedef struct {
  size_t nesting_depth;
  bool require_complete;
  shell_error_t error;
} shell_list_heredoc_validation_t;

static bool shell_list_validate_heredoc_body(const char *input,
                                             size_t body_start,
                                             size_t body_length,
                                             bool delimiter_quoted,
                                             void *context) {
  shell_list_heredoc_validation_t *validation = context;
  if (!input || !validation)
    return false;
  if (delimiter_quoted)
    return true;
  validation->error = shell_list_validate_heredoc_body_substitutions(
      input + body_start, body_length, validation->nesting_depth,
      validation->require_complete);
  return validation->error == SHELL_OK;
}

/* A compound assignment contains element words and comments, not one
 * expansion word. Validate each region in the context that framed it. An
 * open body may retain an unfinished final element, but not conceal a
 * definitively malformed executable child in that element. */
static SHELL_NONNULL(1) shell_error_t
    shell_list_validate_array_body(const char *body, size_t length,
                                   size_t depth, bool complete,
                                   bool require_complete) {
  shell_source_array_elements_t elements = {0};
  shell_source_array_element_t element;
  while (shell_source_next_array_element(body, length, &elements, &element)) {
    if (!element.word && complete)
      return shell_source_work_exhausted() ? SHELL_ETRUNC : SHELL_EPARSE;
    /* An unquoted element-leading '[' owns a bracket frame even without
     * a following assignment operator. A complete-source validator cannot
     * treat an unmatched opener as an ordinary array element. */
    if (require_complete && body[element.start] == '[' &&
        element.value == element.start) {
      size_t after;
      if (!shell_source_skip_array_subscript(body, length, element.start,
                                             &after))
        return shell_source_work_exhausted() ? SHELL_ETRUNC : SHELL_EPARSE;
    }
    shell_error_t error = shell_list_validate_substitution_span(
        body + element.start, element.end - element.start, depth,
        require_complete);
    if (error != SHELL_OK)
      return error;
  }
  return shell_source_work_exhausted() ? SHELL_ETRUNC : SHELL_OK;
}

static SHELL_NONNULL(1) shell_error_t
    shell_list_validate_array_substitutions(const shell_token_t *token,
                                            size_t depth,
                                            bool require_complete) {
  size_t equals;
  if (!shell_source_assignment_equals(token->start, token->length, &equals))
    return shell_list_validate_substitution_span(token->start, token->length,
                                                 depth, require_complete);
  size_t open =
      shell_source_logical_following(token->start, token->length, equals);
  if (open >= token->length || token->start[open] != '(' ||
      token->start[token->length - 1] != ')')
    return shell_list_validate_substitution_span(token->start, token->length,
                                                 depth, require_complete);
  shell_error_t error = shell_list_validate_substitution_span(
      token->start, open, depth, require_complete);
  if (error != SHELL_OK)
    return error;
  return shell_list_validate_array_body(token->start + open + 1,
                                        token->length - open - 2, depth, true,
                                        require_complete);
}

/* Adjacent list operators cannot manufacture a missing pipeline stage.
 * Diagnostic iteration may retain open words/groups, but not an impossible
 * operator chain. A continuation LF is transparent only after a connector.
 * Case-pattern separators are deliberately excluded by the structured cursor.
 */
static bool list_binary_connector(shell_token_type_t type) {
  return type == SHELL_TOKEN_PIPE || type == SHELL_TOKEN_PIPE_BOTH ||
         type == SHELL_TOKEN_AND || type == SHELL_TOKEN_OR;
}

/* List-loop headers are not command lists. Keep their WORD/in/terminator
 * transitions distinct from the ordinary connector state. Physical newlines
 * come from the iterator (which has already skipped any queued here-input). */
typedef enum {
  LIST_FOR_NONE,
  LIST_FOR_NAME,
  LIST_FOR_AFTER_NAME,
  LIST_FOR_NAME_NEWLINE,
  LIST_FOR_WORDS,
  LIST_FOR_AFTER_ARITHMETIC,
  LIST_FOR_BODY
} list_for_phase_t;

static bool list_for_word(shell_token_type_t type) {
  /* Case terminators and END are not syntax in the simple-word view,
   * but neither can satisfy a loop header WORD production. */
  return shell_token_type_is_word(type) || type == SHELL_TOKEN_PIPE_NEGATE;
}

/* Only a logical prefix of a legal next keyword can be repaired by
 * appending bytes. Quoting, extra letters and unrelated final words cannot
 * turn into reserved `in` or `do` tokens. */
static bool list_for_pending_keyword(const char *input, size_t length,
                                     size_t start, list_for_phase_t phase) {
  const char *const words[] = {"do", "in"};
  size_t count =
      phase == LIST_FOR_AFTER_NAME || phase == LIST_FOR_NAME_NEWLINE ? 2 : 1;
  for (size_t i = 0; i < count; ++i) {
    size_t cursor = start, matched = 0;
    while (words[i][matched]) {
      cursor = shell_source_skip_escaped_line_endings(input, length, cursor);
      if (cursor == length || (cursor + 1 == length && input[cursor] == '\\'))
        return true;
      if (input[cursor] != words[i][matched])
        break;
      ++cursor;
      ++matched;
    }
    if (!words[i][matched]) {
      cursor = shell_source_skip_escaped_line_endings(input, length, cursor);
      if (cursor == length || (cursor + 1 == length && input[cursor] == '\\'))
        return true;
    }
  }
  return false;
}

/* Bash's arithmetic-for grammar splits the received expression at two
 * semicolons, skipping quoted text and expansions. This is framing, not
 * arithmetic expression evaluation; ordinary parentheses do not hide a
 * separator from that grammar. */
bool shell_tokenizer_arithmetic_for_fields(const char *input, size_t length,
                                           shell_arithmetic_for_fields_t *out) {
  shell_arithmetic_for_fields_t fields = {0};
  unsigned separators = 0;
  for (size_t i = 0; i < length;) {
    if (!shell_source_work_charge(1))
      return false;
    char c = input[i];
    size_t after;
    if (c == '\\') {
      i += i + 1 < length ? 2 : 1;
      continue;
    }
    if (c == '$' && shell_source_skip_pid_parameter(input, length, i, &after)) {
      i = after;
      continue;
    }
    if (c == '$' &&
        shell_source_logical_next_is(input, length, i, '\'', NULL)) {
      if (!shell_source_skip_complete_ansi_c_quote(input, length, i, &after))
        return false;
      i = after;
      continue;
    }
    if (c == '\'' || c == '"' || c == '`') {
      if (!shell_source_skip_complete_quoted_text(input, length, i, c, &after))
        return false;
      i = after;
      continue;
    }
    if (c == '$') {
      bool recognized;
      if (!shell_source_skip_double_quote_expansion(input, length, i,
                                                    &recognized, &after))
        return false;
      if (recognized) {
        i = after;
        continue;
      }
    }
    if (c == ';') {
      if (separators == 2u)
        return false;
      fields.lengths[separators] = i - fields.starts[separators];
      fields.starts[++separators] = i + 1u;
    }
    ++i;
  }
  if (separators != 2u)
    return false;
  fields.lengths[2] = length - fields.starts[2];
  *out = fields;
  return true;
}

bool shell_tokenizer_arithmetic_for_source(const char *source, size_t length,
                                           size_t for_start,
                                           shell_arithmetic_for_source_t *out) {
  if (for_start >= length)
    return false;
  size_t after = for_start;
  const shell_keyword_t *keyword =
      shell_source_keyword(source, length, for_start, &after);
  if (!keyword || keyword->kind != SHELL_KEYWORD_FOR)
    return false;
  size_t start = shell_source_skip_inline_continuations(source, length, after);
  size_t content, end, finish;
  if (shell_source_arithmetic_command(source, length, start, &content, &end,
                                      &finish) !=
      SHELL_ARITHMETIC_FRAME_COMPLETE)
    return false;
  shell_arithmetic_for_source_t result = {.header_start = start,
                                          .header_end = finish};
  if (!shell_tokenizer_arithmetic_for_fields(source + content, end - content,
                                             &result.fields))
    return false;
  for (unsigned j = 0; j < 3u; ++j)
    result.fields.starts[j] += content;
  *out = result;
  return true;
}

static SHELL_NONNULL(1) bool list_arithmetic_for_separators(
    const shell_token_t *token) {
  const char *input;
  size_t length;
  shell_tokenizer_arithmetic_content(token, true, &input, &length);
  shell_arithmetic_for_fields_t fields;
  return shell_tokenizer_arithmetic_for_fields(input, length, &fields);
}

static SHELL_NONNULL(1, 3) bool list_for_header_step(
    list_for_phase_t *phase, bool arithmetic_ok, const shell_token_t *token,
    shell_keyword_kind_t keyword, bool continues) {
  bool newline = shell_list_token_is_newline(token);
  bool separator = token->type == SHELL_TOKEN_SEMICOLON;
  if (continues && list_for_word(token->type) &&
      (*phase == LIST_FOR_AFTER_NAME || *phase == LIST_FOR_WORDS))
    return true;
  switch (*phase) {
  case LIST_FOR_NAME:
    if (arithmetic_ok && token->type == SHELL_TOKEN_ARITHMETIC_COMMAND) {
      *phase = LIST_FOR_AFTER_ARITHMETIC;
      return true;
    }
    /* Bash parses a word here and checks its identifier spelling at
     * execution. Loop lowering checks the name before binding it. */
    if (!list_for_word(token->type))
      return false;
    *phase = LIST_FOR_AFTER_NAME;
    return true;
  case LIST_FOR_AFTER_NAME:
  case LIST_FOR_NAME_NEWLINE:
    if (keyword == SHELL_KEYWORD_IN) {
      *phase = LIST_FOR_WORDS;
      return true;
    }
    if (newline) {
      *phase = LIST_FOR_NAME_NEWLINE;
      return true;
    }
    if (separator && *phase == LIST_FOR_AFTER_NAME) {
      *phase = LIST_FOR_BODY;
      return true;
    }
    break;
  case LIST_FOR_WORDS:
    if (separator) {
      *phase = LIST_FOR_BODY;
      return true;
    }
    return list_for_word(token->type);
  case LIST_FOR_AFTER_ARITHMETIC:
    if (separator) {
      *phase = LIST_FOR_BODY;
      return true;
    }
    break;
  case LIST_FOR_BODY:
    if (newline)
      return true;
    break;
  case LIST_FOR_NONE:
    return true;
  }
  /* Brace-bodied for loops are not framed by the control validator. Do
   * not consume a brace as a header terminator and then let a later do/done
   * incorrectly close the same loop. */
  if (keyword == SHELL_KEYWORD_DO) {
    *phase = LIST_FOR_NONE;
    return true;
  }
  return false;
}

static SHELL_NONNULL(1, 2) shell_source_status_t
    draft_for_header(shell_tokenizer_state_t *lexer, shell_loop_span_t *header,
                     size_t *document_start, bool case_open) {
  *header = (shell_loop_span_t){0};
  if (document_start)
    *document_start = 0;
  const char *input = lexer->input;
  size_t length = lexer->length;
  list_for_phase_t phase = LIST_FOR_NAME;
  bool first_for_word = false;
  size_t word_end = 0;
  shell_token_t token;
  for (;;) {
    bool pending_documents = lexer->pending_heredoc_count != 0;
    if (!shell_tokenizer_next_unstructured(lexer, &token))
      break;
    size_t end = token.position + token.length;
    if (document_start && pending_documents &&
        shell_list_token_is_newline(&token))
      *document_start = end;
    if (shell_source_is_escaped_line_ending(input, token.position, end))
      continue;
    if (phase == LIST_FOR_NAME) {
      if (token.type == SHELL_TOKEN_ARITHMETIC_COMMAND)
        return SHELL_SOURCE_UNSUPPORTED;
      if (end == length && token.type == SHELL_TOKEN_GROUP_START &&
          token.start[0] == '(')
        return SHELL_SOURCE_INCOMPLETE;
    }
    size_t keyword_end;
    const shell_keyword_t *keyword =
        shell_source_keyword(input, length, token.position, &keyword_end);
    /* Bash recognizes a bare esac immediately after IN whenever a case
     * is open, including IN in a nested for header. A received-final word
     * can still grow into an ordinary list word. */
    if (case_open && first_for_word && keyword &&
        keyword->kind == SHELL_KEYWORD_ESAC && keyword_end != length &&
        !shell_source_pending_process_opener(input, length, keyword_end))
      return SHELL_SOURCE_INVALID;
    bool continues =
        word_end && shell_tokenizer_token_continues_word(&token, word_end);
    list_for_phase_t prior = phase;
    if (!list_for_header_step(&phase, false, &token,
                              keyword ? keyword->kind : SHELL_KEYWORD_NONE,
                              continues)) {
      /* Bash also permits a brace-delimited body after the header's list
       * terminator (or a newline following the name). We do not model that
       * production: do not claim a proven grammar error for it. Keep the
       * strict/allocating grammar's rejection of unmodeled body forms. */
      if ((prior == LIST_FOR_NAME_NEWLINE || prior == LIST_FOR_BODY) &&
          shell_source_match_plain_word(input, length, token.position, "{", 1,
                                        NULL))
        return SHELL_SOURCE_UNSUPPORTED;
      if (list_for_word(token.type) &&
          list_for_pending_keyword(input, length, token.position, prior))
        return SHELL_SOURCE_INCOMPLETE;
      /* The unstructured iterator may provisionally return a redirect for
       * a received process-substitution opener. In a for-word role the
       * punctuation can still form a word, including after an I/O prefix.
       * Preserve the entire received word for child grammar inspection. */
      shell_lex_redirect_t redirect;
      bool name_tail = prior == LIST_FOR_AFTER_NAME && word_end &&
                       shell_source_skip_escaped_line_endings(
                           input, length, word_end) == token.position;
      if ((prior == LIST_FOR_NAME || name_tail || prior == LIST_FOR_WORDS) &&
          shell_source_redirect_at(input, token.position, end, &redirect) &&
          !redirect.duplicate &&
          (redirect.type == SHELL_TOKEN_REDIRECT_IN ||
           redirect.type == SHELL_TOKEN_REDIRECT_OUT) &&
          (shell_source_pending_process_opener(input, length,
                                               redirect.operator_start) ||
           shell_source_process_substitution_open(
               input, length, redirect.operator_start, NULL))) {
        if (prior == LIST_FOR_WORDS) {
          header->words_end = length;
        } else {
          if (prior == LIST_FOR_NAME)
            header->name_start = token.position;
          header->name_end = length;
        }
        return SHELL_SOURCE_INCOMPLETE;
      }
      return SHELL_SOURCE_INVALID;
    }
    first_for_word = prior != LIST_FOR_WORDS && phase == LIST_FOR_WORDS;
    if (phase == LIST_FOR_NONE) {
      header->body_start = end;
      return SHELL_SOURCE_COMPLETE;
    }
    if (prior == LIST_FOR_NAME && phase == LIST_FOR_AFTER_NAME) {
      header->name_start = token.position;
      header->name_end = end;
    } else if (prior == LIST_FOR_AFTER_NAME && continues &&
               phase == LIST_FOR_AFTER_NAME) {
      header->name_end = end;
    }
    if (phase == LIST_FOR_WORDS) {
      if (prior != LIST_FOR_WORDS)
        header->words_start = end;
      header->words_end = end;
    }
    if (prior == LIST_FOR_WORDS && phase == LIST_FOR_BODY)
      header->words_end = token.position;
    word_end = list_for_word(token.type) ? end : 0;
  }
  return SHELL_SOURCE_INCOMPLETE;
}

shell_source_status_t
shell_source_draft_for_header(shell_tokenizer_state_t *lexer,
                              shell_loop_span_t *header, size_t *document_start,
                              bool case_open) {
  shell_source_status_t status =
      draft_for_header(lexer, header, document_start, case_open);
  if (shell_source_resource_error() != SHELL_OK) {
    *header = (shell_loop_span_t){0};
    if (document_start)
      *document_start = 0;
    return SHELL_SOURCE_TRUNCATED;
  }
  return status;
}

/* Loop markers must remain in the lexical group that opened their loop.
 * The strict case cursor has already removed pattern parentheses, so these
 * depths describe actual enclosing compounds, not pattern punctuation. */
typedef struct {
  int paren, brace, conditional;
  size_t cases;
} loop_lexical_scope_t;

static bool loop_scope_equal(loop_lexical_scope_t a, loop_lexical_scope_t b) {
  return a.paren == b.paren && a.brace == b.brace &&
         a.conditional == b.conditional && a.cases == b.cases;
}

/* The validated list ends at its first unquoted LF or semicolon. A comment
 * beginning between words therefore consumes the rest of the list span. */
bool shell_tokenizer_for_list_word(const char *input, size_t words_end,
                                   size_t cursor, size_t *start, size_t *end) {
  size_t word =
      shell_source_skip_inline_continuations(input, words_end, cursor);
  if (word == words_end || input[word] == '#') {
    *start = *end = words_end;
    return true;
  }
  *start = word;
  return shell_source_skip_shell_word(input, words_end, word, end) &&
         *end > word;
}

static SHELL_NONNULL(1, 2) bool for_list_literal(const char *input,
                                                 shell_loop_span_t *span) {
  if (!span->words_start)
    return false;
  for (size_t cursor = span->words_start; cursor < span->words_end;) {
    size_t start, end;
    if (!shell_tokenizer_for_list_word(input, span->words_end, cursor, &start,
                                       &end))
      return false;
    if (start == end)
      break;
    if (shell_source_word_has_dynamic_syntax_in_context(
            input + start, end - start, SHELL_SOURCE_WORD_FOR_LIST))
      return false;
    ++span->literal_word_count;
    cursor = end;
  }
  return true;
}

/* The lexer can classify a later &>> target as an assignment word when
 * the simple command so far consists only of redirects. Inspect its source
 * spelling, not whole-token quote metadata: a quoted value or subscript does
 * not quote the outer assignment. Both list walks must reject an assignment
 * operand and refuse subscripts whose interior our redirect framing cannot own.
 */
static SHELL_NONNULL(1, 3) shell_source_status_t
    later_combined_append_operand_status(const char *input, size_t length,
                                         const shell_token_t *token,
                                         bool can_append) {
  shell_source_assignment_word_t assignment;
  size_t array_end, subscript_open, subscript_after;
  array_word_t array = shell_tokenizer_array_assignment_probe(
      input, length, token->position, true, &array_end);
  bool complete_subscript = shell_source_word_subscript(
      input, length, token->position, &subscript_open, &subscript_after);
  if (array == ARRAY_WORD_INDEXED || array == ARRAY_WORD_COMPOUND ||
      shell_source_parse_scalar_assignment_word(input + token->position,
                                                token->length, &assignment))
    return SHELL_SOURCE_INVALID;
  if (array == ARRAY_WORD_UNCLASSIFIED && !complete_subscript)
    return can_append ? SHELL_SOURCE_UNSUPPORTED : SHELL_SOURCE_INVALID;
  if (complete_subscript) {
    size_t ordinary_end;
    if (!shell_source_skip_shell_word(input, subscript_after, token->position,
                                      &ordinary_end) ||
        ordinary_end != subscript_after)
      return SHELL_SOURCE_UNSUPPORTED;
  }
  return SHELL_SOURCE_COMPLETE;
}

/* Keep conditional-only storage out of ordinary list preflight. Otherwise
 * every nested substitution retains a full conditional tree and operand array
 * even when no conditional syntax occurs in the source. */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static SHELL_NONNULL(1) shell_error_t
    shell_list_validate_conditional(const char *input, size_t input_length,
                                    size_t position, size_t nesting_depth,
                                    bool require_complete,
                                    bool validate_operands,
                                    bool inspect_open_child,
                                    shell_conditional_primary_t *summary) {
  /* The compound token includes grammar and comments. Only its operands
   * are word-expansion spans; conditional parsing owns the trivia. */
  shell_conditional_projection_t projection;
  shell_conditional_project(input, input_length, position, &projection);
  const shell_conditional_primary_t *condition = &projection.summary;
  if (summary)
    *summary = *condition;
  if (condition->frame == SHELL_CONDITIONAL_LIMIT)
    return SHELL_ETRUNC;
  if (condition->frame == SHELL_CONDITIONAL_INVALID)
    return SHELL_EPARSE;
  /* Do not publish a successful range list if an unsupported conditional
   * could not be framed. In particular its received tail is not a proven
   * single command, even in diagnostic mode. */
  if (condition->frame == SHELL_CONDITIONAL_UNSUPPORTED &&
      condition->end == input_length)
    return SHELL_EPARSE;
  if (!validate_operands ||
      (!inspect_open_child && condition->frame != SHELL_CONDITIONAL_COMPLETE))
    return SHELL_OK;
  for (unsigned operand = 0; operand < projection.regions.count; ++operand) {
    const shell_token_region_t *region = &projection.regions.regions[operand];
    if (region->length) {
      shell_error_t error = shell_list_validate_expansion_span(
          region->text, region->length, nesting_depth, require_complete, false,
          false, inspect_open_child);
      if (error != SHELL_OK)
        return error;
    }
  }
  return SHELL_OK;
}

static shell_error_t shell_list_validate_substitutions(
    const char *input, size_t input_length, size_t nesting_depth,
    bool require_complete, bool validate_received_structure,
    shell_list_end_context_t end_context, shell_loop_spans_t *loops,
    bool *framed_cases) {
  if (!input)
    return SHELL_EPARSE;
  if (nesting_depth >= SHELL_MAX_SUBCOMMANDS)
    return SHELL_ETRUNC;
  shell_tokenizer_state_t tokenizer;
  if (!shell_tokenizer_init(&tokenizer, input, input_length, NULL))
    return SHELL_EPARSE;
  bool validate_structure = require_complete || validate_received_structure;
  /* An open child's draft may have stopped before its nested expansions.
   * Only a second walk of the same top-level source can omit these checks. */
  bool validate_expansions = !validate_received_structure ||
                             end_context == SHELL_LIST_END_RECEIVED_CHILD;
  /* Even the preliminary diagnostic walk must distinguish case header
   * punctuation from executable list operators in an arm's body. */
  shell_tokenizer_case_cursor_t cases = {.enabled = true};
  size_t heredoc_sequence_after = 0;
  loop_lexical_scope_t loop_scopes[SHELL_MAX_SUBCOMMANDS];
  /* Received while/until lists need phase information as well as lexical
   * depth: a matching done does not prove that do or a body occurred. */
  struct {
    size_t list_start;
    bool check_markers, body_started;
  } loop_lists[SHELL_MAX_SUBCOMMANDS];
  size_t loop_count = 0;
  bool operator_boundary = true, pending_connector = false;
  bool pending_pipe = false;
  bool later_combined_append_operand = false;
  bool prefix_only = false;
  bool group_needs_content = false, compound_tail = false;
  size_t tail_redirect_end = 0, function_header_end = 0;
  size_t sair_function_start = 0, sair_function_name_start = 0,
         sair_function_name_end = 0, sair_function_brace = SIZE_MAX;
  enum { IF_CONDITION, IF_BODY, IF_ELSE_BODY } if_phase[SHELL_MAX_GROUPS];
  bool if_list_content[SHELL_MAX_GROUPS];
  loop_lexical_scope_t if_scopes[SHELL_MAX_GROUPS],
      case_scopes[SHELL_MAX_GROUPS], brace_scopes[SHELL_MAX_GROUPS];
  int if_loop_depths[SHELL_MAX_GROUPS];
  char group_closers[SHELL_MAX_GROUPS];
  size_t if_count = 0, group_depth = 0;
  list_for_phase_t for_phase = LIST_FOR_NONE;
  shell_loop_span_t for_header_span = {0};
  bool arithmetic_for = false, first_for_word = false;
  shell_token_t token;
  for (;;) {
    shell_tokenizer_case_words_t words = {0};
    int prior_loop_depth = tokenizer.loop_depth;
    int prior_if_depth = tokenizer.if_depth;
    int prior_brace_depth = tokenizer.brace_group_depth;
    size_t prior_case_depth = cases.depth;
    bool pending_command = shell_tokenizer_pending_command(&tokenizer);
    bool pending_coproc =
        pending_command &&
        (tokenizer.lexical_case_phase == LEXICAL_PENDING_COPROC_BODY ||
         tokenizer.lexical_case_phase ==
             LEXICAL_PENDING_COPROC_INDEXED_ARGUMENT);
    bool prior_command = tokenizer.lexical_command_position || pending_command;
    bool prior_compound = tokenizer.lexical_compound_end;
    int prior_paren_depth = tokenizer.paren_depth;
    uint8_t prior_prefix =
        pending_command ? LEXICAL_ASSIGNMENT_ALLOWED : tokenizer.lexical_prefix;
    /* The lexer resets adjacency at a pending body boundary, even when
     * its opening '(' immediately follows the function/coprocess name. */
    size_t prior_word_end = pending_command ? 0 : tokenizer.lexical_operand_end;
    bool prior_redirect = tokenizer.lexical_redirect_operand;
    bool have_token = shell_tokenizer_next_case_structured(&tokenizer, &cases,
                                                           &token, &words);
    /* The structured cursor can consume an arm header and reset its lexical
     * state before returning the first body token. Use that boundary rather
     * than the previous arm's command/redirect state. */
    if (words.header.length) {
      prior_command = true;
      prior_compound = false;
      prior_redirect = false;
      prior_word_end = 0;
      prior_prefix = LEXICAL_TIME_ALLOWED | LEXICAL_ASSIGNMENT_ALLOWED;
    }
    /* A pattern list and a selector are word source, even when their bytes
     * would open groups or introduce operators in the command stream. */
    const shell_tokenizer_case_word_span_t spans[] = {words.patterns,
                                                      words.selector};
    for (size_t i = 0; i < sizeof(spans) / sizeof(*spans); ++i) {
      if (!validate_expansions || !spans[i].length)
        continue;
      shell_error_t error = shell_list_validate_substitution_span(
          input + spans[i].start, spans[i].length, nesting_depth,
          require_complete);
      if (error != SHELL_OK)
        return error;
    }
    /* A received case header can carry word source without yielding a body
     * token. Validate those spans before honoring end of iteration. */
    if (!have_token)
      break;
    if (loops && token.type == SHELL_TOKEN_HEREDOC)
      loops->has_heredoc = true;
    /* Record source-ordered case and arm spans from the same structural
     * cursor that owns their delimiters. A step can open an arm AND a nested
     * case; the arm must precede that child in the span inventory. */
    if (loops && loops->collect_cases) {
      if (words.header.length) {
        if (!prior_case_depth || loops->count == loops->capacity)
          return SHELL_ETRUNC;
        size_t owner = prior_case_depth - 1;
        loops->arm_indices[owner] = loops->count;
        loops->spans[loops->count++] = (shell_loop_span_t){
            .start = words.header.start,
            .kind = SHELL_LOOP_CASE_ARM,
            .words_start = words.patterns.start,
            .words_end = words.patterns.start + words.patterns.length,
            .body_start = words.header.start + words.header.length,
            .case_parent = loops->case_indices[owner] + 1};
      }
      if (cases.case_terminator || cases.closed_case) {
        if (!prior_case_depth)
          return SHELL_EPARSE;
        size_t owner = prior_case_depth - 1;
        size_t arm = loops->arm_indices[owner];
        if (arm != SIZE_MAX) {
          shell_loop_span_t *span = &loops->spans[arm];
          span->body_end = token.position;
          span->end = cases.closed_case ? token.position
                                        : token.position + token.length;
          size_t token_end = token.position + token.length;
          size_t second = shell_source_skip_inline_continuations(
              input, token_end, token.position + 1);
          span->case_terminated =
              cases.closed_case ||
              (cases.case_terminator && input[token.position] == ';' &&
               second < token_end && input[second] == ';' &&
               shell_source_skip_inline_continuations(input, token_end,
                                                      second + 1) == token_end);
          span->case_fallthrough =
              cases.case_terminator && input[token.position] == ';' &&
              second < token_end && input[second] == '&' &&
              shell_source_skip_inline_continuations(input, token_end,
                                                     second + 1) == token_end;
          size_t third = shell_source_skip_inline_continuations(
              input, token_end, second < token_end ? second + 1 : second);
          span->case_retest =
              cases.case_terminator && input[token.position] == ';' &&
              second < token_end && input[second] == ';' && third < token_end &&
              input[third] == '&' &&
              shell_source_skip_inline_continuations(input, token_end,
                                                     third + 1) == token_end;
          loops->arm_indices[owner] = SIZE_MAX;
        }
        if (cases.closed_case) {
          shell_loop_span_t *span = &loops->spans[loops->case_indices[owner]];
          span->body_end = token.position;
          span->end = token.position + token.length;
        }
      }
      if (words.selector.length) {
        if (cases.depth != prior_case_depth + 1 ||
            loops->count == loops->capacity)
          return SHELL_ETRUNC;
        loops->case_indices[prior_case_depth] = loops->count;
        loops->arm_indices[prior_case_depth] = SIZE_MAX;
        loops->spans[loops->count++] = (shell_loop_span_t){
            .start = token.position,
            .kind = SHELL_LOOP_CASE,
            .words_start = words.selector.start,
            .words_end = words.selector.start + words.selector.length,
            .body_start = tokenizer.position};
      }
    }
    if (token.position > input_length ||
        token.length > input_length - token.position)
      return SHELL_EPARSE;
    bool continuation_token = shell_source_is_escaped_line_ending(
        input, token.position, token.position + token.length);
    bool list_introducer = false, pipeline_prefix_word = false;
    /* Preliminary validation can recover an unmatched case marker later.
     * Preserve the lexically established modifier role even on that path:
     * a bare ! or time prefix cannot supply the left side of a connector. */
    if (!validate_structure && !continuation_token && prior_command &&
        !prior_redirect &&
        (!prior_word_end ||
         !shell_tokenizer_token_continues_word(&token, prior_word_end))) {
      pipeline_prefix_word =
          token.type == SHELL_TOKEN_PIPE_NEGATE ||
          ((prior_prefix & LEXICAL_TIME_ALLOWED) &&
           token_is_plain_word(input, input_length, &token, "time")) ||
          ((prior_prefix & LEXICAL_TIME_P_ALLOWED) &&
           token_is_plain_word(input, input_length, &token, "-p")) ||
          ((prior_prefix & LEXICAL_TIME_DASH_ALLOWED) &&
           token_is_plain_word(input, input_length, &token, "--"));
    }
    /* A real command-position group opener requires some list content.
     * Function declarator parentheses and array assignment fragments are
     * not command-position groups. Check the preliminary walk as well,
     * since case-marker recovery may skip the full structural validator. */
    if (!validate_structure && !continuation_token) {
      if (group_needs_content && !shell_list_token_is_newline(&token)) {
        if (token.type == SHELL_TOKEN_GROUP_END ||
            shell_token_type_is_separator(token.type))
          return SHELL_EPARSE;
        group_needs_content = false;
      }
      if (prior_command && !prior_redirect &&
          token.type == SHELL_TOKEN_GROUP_START &&
          (token.start[0] == '(' || token.start[0] == '{'))
        group_needs_content = true;
    }
    bool loop_body_opener = false;
    shell_loop_kind_t guard_kind = SHELL_LOOP_FOR_LIST;
    if (validate_structure && !continuation_token) {
      if (later_combined_append_operand &&
          later_combined_append_operand_status(input, input_length, &token,
                                               false) != SHELL_SOURCE_COMPLETE)
        return SHELL_EPARSE;
      later_combined_append_operand =
          token.type == SHELL_TOKEN_REDIRECT_BOTH_APPEND && !prior_command &&
          !compound_tail && (prior_prefix & LEXICAL_ASSIGNMENT_ALLOWED) &&
          !(prior_prefix & LEXICAL_ASSIGNED);
      bool continues = prior_word_end && shell_tokenizer_token_continues_word(
                                             &token, prior_word_end);
      bool at_command = (prior_command || words.header.length) && !continues &&
                        !prior_redirect;
      size_t keyword_end = token.position;
      const shell_keyword_t *facts =
          control_token_is_word(&token)
              ? shell_source_keyword(input, input_length, token.position,
                                     &keyword_end)
              : NULL;
      shell_keyword_kind_t word = facts ? facts->kind : SHELL_KEYWORD_NONE;
      shell_keyword_kind_t reserved =
          at_command || (prior_compound && !continues && !prior_redirect)
              ? word
              : SHELL_KEYWORD_NONE;
      bool if_marker =
          reserved == SHELL_KEYWORD_THEN || reserved == SHELL_KEYWORD_ELIF ||
          reserved == SHELL_KEYWORD_ELSE || reserved == SHELL_KEYWORD_FI;
      bool loop_marker =
          reserved == SHELL_KEYWORD_DO || reserved == SHELL_KEYWORD_DONE;
      loop_body_opener = reserved == SHELL_KEYWORD_DO;
      if (reserved == SHELL_KEYWORD_WHILE)
        guard_kind = SHELL_LOOP_WHILE;
      else if (reserved == SHELL_KEYWORD_UNTIL)
        guard_kind = SHELL_LOOP_UNTIL;
      bool newline = shell_list_token_is_newline(&token);
      bool group_open = token.type == SHELL_TOKEN_GROUP_START &&
                        (token.start[0] == '(' || token.start[0] == '{');
      bool group_close = token.type == SHELL_TOKEN_GROUP_END;
      bool redirect = shell_token_type_is_redirection(token.type);
      bool separator = shell_token_type_is_separator(token.type);
      bool for_header = for_phase != LIST_FOR_NONE;
      list_for_phase_t previous_for_phase = for_phase;
      if (loops && loops->analysis) {
        if (tokenizer.brace_group_depth > prior_brace_depth) {
          if (prior_brace_depth >= SHELL_MAX_GROUPS ||
              loops->count == loops->capacity)
            return SHELL_ETRUNC;
          loops->brace_indices[prior_brace_depth] = loops->count;
          brace_scopes[prior_brace_depth] = (loop_lexical_scope_t){
              tokenizer.paren_depth, tokenizer.brace_group_depth,
              tokenizer.if_depth, cases.depth};
          bool function = token.position == sair_function_brace;
          loops->spans[loops->count++] = (shell_loop_span_t){
              .start = function ? sair_function_start : token.position,
              .kind = function ? SHELL_LOOP_FUNCTION : SHELL_LOOP_BRACE,
              .name_start = function ? sair_function_name_start : 0u,
              .name_end = function ? sair_function_name_end : 0u,
              .body_start = token.position + token.length};
          if (function)
            sair_function_brace = SIZE_MAX;
        } else if (tokenizer.brace_group_depth < prior_brace_depth) {
          shell_loop_span_t *brace =
              &loops->spans[loops->brace_indices[prior_brace_depth - 1]];
          brace->body_end = token.position;
          brace->end = token.position + token.length;
        }
      }
      /* A subshell has its own loop context. Refuse transfers before
       * reachability or an outer loop can hide the scope boundary. */
      if (loops && loops->analysis && prior_paren_depth && at_command &&
          !for_header && !prefix_only && control_token_is_word(&token)) {
        size_t after;
        if (shell_source_skip_shell_word(input, input_length, token.position,
                                         &after) &&
            (shell_source_word_static_equals(input + token.position,
                                             after - token.position, "break") ||
             shell_source_word_static_equals(
                 input + token.position, after - token.position, "continue")))
          return SHELL_EINPUT;
      }
      /* Record the first direct transfer in its owning loop or if list.
       * Do not cut across an intervening group, case, pipeline or guard. */
      if (loops && loops->analysis && loop_count && !for_header && at_command &&
          !pending_connector && !prefix_only &&
          loops->open_indices[loop_count - 1] != SIZE_MAX) {
        loop_lexical_scope_t scope = {prior_paren_depth, prior_brace_depth,
                                      prior_if_depth, prior_case_depth};
        shell_loop_span_t *owner =
            &loops->spans[loops->open_indices[loop_count - 1]];
        size_t *break_end = NULL, *continue_end = NULL;
        if (owner->body_start &&
            loop_scope_equal(loop_scopes[loop_count - 1], scope)) {
          break_end = &owner->break_end;
          continue_end = &owner->continue_end;
        } else if (owner->body_start && if_count &&
                   if_loop_depths[if_count - 1] == prior_loop_depth &&
                   loop_scope_equal(if_scopes[if_count - 1], scope) &&
                   if_phase[if_count - 1] != IF_CONDITION) {
          shell_loop_span_t *branch =
              &loops->spans[loops->if_indices[if_count - 1]];
          bool otherwise = if_phase[if_count - 1] == IF_ELSE_BODY;
          break_end = otherwise ? &branch->else_break_end : &branch->break_end;
          continue_end =
              otherwise ? &branch->else_continue_end : &branch->continue_end;
        } else if (loops->collect_cases && owner->body_start &&
                   prior_case_depth &&
                   loop_scope_equal(case_scopes[prior_case_depth - 1], scope) &&
                   loops->arm_indices[prior_case_depth - 1] != SIZE_MAX) {
          shell_loop_span_t *arm =
              &loops->spans[loops->arm_indices[prior_case_depth - 1]];
          break_end = &arm->break_end;
          continue_end = &arm->continue_end;
        }
        if (!break_end && owner->body_start && prior_brace_depth &&
            loop_scope_equal(brace_scopes[prior_brace_depth - 1], scope)) {
          shell_loop_span_t *brace =
              &loops->spans[loops->brace_indices[prior_brace_depth - 1]];
          break_end = &brace->break_end;
          continue_end = &brace->continue_end;
        }
        if (break_end && !*break_end && !*continue_end) {
          size_t after;
          bool word = control_token_is_word(&token) &&
                      shell_source_skip_shell_word(input, input_length,
                                                   token.position, &after) &&
                      after > token.position;
          bool is_break = word && shell_source_word_static_equals(
                                      input + token.position,
                                      after - token.position, "break");
          bool is_continue =
              word && !is_break &&
              shell_source_word_static_equals(
                  input + token.position, after - token.position, "continue");
          if (is_break || is_continue) {
            size_t separator = shell_source_skip_inline_continuations(
                input, input_length, after);
            /* The list ends here even when the transfer targets an outer
             * loop. Lowering checks the depth of reached transfers. */
            size_t level_end;
            if (separator < input_length && input[separator] != ';' &&
                input[separator] != '\n' && input[separator] != '#' &&
                shell_source_skip_shell_word(input, input_length, separator,
                                             &level_end) &&
                level_end > separator &&
                shell_source_word_loop_level(input + separator,
                                             level_end - separator)) {
              after = level_end;
              separator = shell_source_skip_inline_continuations(
                  input, input_length, after);
            }
            if (separator < input_length &&
                (input[separator] == ';' || input[separator] == '\n' ||
                 input[separator] == '#')) {
              if (is_break)
                *break_end = after;
              else
                *continue_end = after;
            }
          }
        }
      }
      if (end_context == SHELL_LIST_END_RECEIVED_CHILD && !for_header &&
          !prior_redirect && !continues && control_token_is_word(&token) &&
          (prior_prefix &
           (LEXICAL_ASSIGNMENT_ALLOWED | LEXICAL_DECLARATION_OPERANDS))) {
        size_t open, after;
        bool leading = (prior_prefix & LEXICAL_ASSIGNMENT_ALLOWED) != 0;
        bool blocked = (prior_prefix & LEXICAL_SUBSCRIPT_BLOCKED) != 0;
        if (array_assignment_in_role(input, input_length, token.position,
                                     leading, blocked,
                                     &open) == ARRAY_WORD_COMPOUND) {
          if (!shell_source_find_balanced_parentheses(input, input_length, open,
                                                      &after)) {
            shell_error_t error = shell_list_validate_substitution_span(
                input + token.position, open - token.position, nesting_depth,
                false);
            if (error == SHELL_OK)
              error = shell_list_validate_array_body(
                  input + open + 1, input_length - open - 1, nesting_depth,
                  false, false);
            if (error != SHELL_OK)
              return error;
            break;
          }
        }
      }
      if (for_header && for_phase == LIST_FOR_NAME && arithmetic_for &&
          token.type == SHELL_TOKEN_ARITHMETIC_COMMAND &&
          !tokenizer.in_arithmetic && !list_arithmetic_for_separators(&token))
        return shell_source_work_exhausted() ? SHELL_ETRUNC : SHELL_EPARSE;
      /* A plain esac after IN is reserved while a case is open, even
       * when the IN belongs to a nested for/select list. Later list
       * words and quoted spellings are ordinary words. */
      if (for_header && first_for_word && prior_case_depth &&
          word == SHELL_KEYWORD_ESAC &&
          (!validate_received_structure ||
           (keyword_end != input_length &&
            !shell_source_pending_process_opener(input, input_length,
                                                 keyword_end))))
        return SHELL_EPARSE;
      if (for_header && !list_for_header_step(&for_phase, arithmetic_for,
                                              &token, word, continues)) {
        if (validate_received_structure &&
            ((list_for_word(token.type) &&
              list_for_pending_keyword(input, input_length, token.position,
                                       previous_for_phase)) ||
             (arithmetic_for && previous_for_phase == LIST_FOR_NAME &&
              group_open && token.start[0] == '(' &&
              token.position + token.length == input_length)))
          break;
        return SHELL_EPARSE;
      }
      first_for_word =
          previous_for_phase != LIST_FOR_WORDS && for_phase == LIST_FOR_WORDS;
      if (validate_received_structure && for_header &&
          for_phase == LIST_FOR_NONE && word == SHELL_KEYWORD_DO &&
          loop_count) {
        loop_lists[loop_count - 1].check_markers = true;
        loop_lists[loop_count - 1].body_started = true;
        loop_lists[loop_count - 1].list_start =
            control_list_start(&tokenizer, token.position + token.length);
      }
      if (loops && arithmetic_for && loop_count) {
        if (loops->analysis && previous_for_phase == LIST_FOR_NAME &&
            for_phase == LIST_FOR_AFTER_ARITHMETIC) {
          for_header_span.kind = SHELL_LOOP_FOR_ARITHMETIC;
          for_header_span.guard_start = token.position;
          for_header_span.guard_end = token.position + token.length;
        } else if (previous_for_phase == LIST_FOR_NAME &&
                   for_phase == LIST_FOR_AFTER_NAME) {
          for_header_span.name_start = token.position;
          for_header_span.name_end = token.position + token.length;
        } else if (previous_for_phase == LIST_FOR_AFTER_NAME && continues &&
                   for_phase == LIST_FOR_AFTER_NAME) {
          for_header_span.name_end = token.position + token.length;
        } else if (for_phase == LIST_FOR_WORDS &&
                   previous_for_phase != LIST_FOR_WORDS) {
          for_header_span.words_start = token.position + token.length;
        } else if (previous_for_phase == LIST_FOR_WORDS &&
                   for_phase == LIST_FOR_BODY) {
          for_header_span.words_end = token.position;
        } else if (for_header && for_phase == LIST_FOR_NONE &&
                   (for_header_span.name_end ||
                    for_header_span.kind == SHELL_LOOP_FOR_ARITHMETIC) &&
                   word == SHELL_KEYWORD_DO) {
          if (loops->count == loops->capacity)
            return SHELL_ETRUNC;
          for_header_span.body_start = token.position + token.length;
          for_header_span.literal =
              for_header_span.kind == SHELL_LOOP_FOR_LIST &&
              for_list_literal(input, &for_header_span);
          loops->open_indices[loop_count - 1] = loops->count;
          loops->spans[loops->count++] = for_header_span;
        }
      }
      if (tokenizer.loop_depth > prior_loop_depth &&
          (reserved == SHELL_KEYWORD_FOR || reserved == SHELL_KEYWORD_SELECT)) {
        for_phase = LIST_FOR_NAME;
        arithmetic_for = reserved == SHELL_KEYWORD_FOR;
        if (loops)
          for_header_span = (shell_loop_span_t){.start = token.position};
      }
      bool declarator =
          function_header_end && token.position < function_header_end;
      /* The diagnostic lexer leaves a received-final [[ as an ordinary
       * word. Strict control validation may bypass the modeled list walk,
       * so reject that reserved opener here as well. */
      if (require_complete && at_command && !for_header && !declarator &&
          reserved == SHELL_KEYWORD_TEST_OPEN &&
          token.type != SHELL_TOKEN_CONDITIONAL_COMMAND)
        return SHELL_EPARSE;
      /* As in the modeled list walk, a complete source cannot use an
       * unmatched reserved conditional closer at a command boundary. */
      if (require_complete && !for_header && !declarator &&
          reserved == SHELL_KEYWORD_TEST_CLOSE)
        return SHELL_EPARSE;
      pipeline_prefix_word =
          at_command && !for_header && !declarator &&
          (token.type == SHELL_TOKEN_PIPE_NEGATE ||
           ((prior_prefix & LEXICAL_TIME_ALLOWED) &&
            token_is_plain_word(input, input_length, &token, "time")) ||
           ((prior_prefix & LEXICAL_TIME_P_ALLOWED) &&
            token_is_plain_word(input, input_length, &token, "-p")) ||
           ((prior_prefix & LEXICAL_TIME_DASH_ALLOWED) &&
            token_is_plain_word(input, input_length, &token, "--")));
      /* List markers and timing prefixes leave the opening parenthesis
       * available to the subshell grammar. */
      if (at_command && !for_header && !declarator && !pipeline_prefix_word &&
          !(tokenizer.lexical_prefix & LEXICAL_ASSIGNED) &&
          control_token_is_function_word(&token) &&
          (reserved == SHELL_KEYWORD_NONE ||
           reserved == SHELL_KEYWORD_FUNCTION)) {
        size_t header_end = control_function_header_end(
            input, input_length, &token, reserved == SHELL_KEYWORD_FUNCTION);
        /* The contextual word following COPROC WORD can have declaration
         * or subscript framing, but cannot introduce a function definition.
         * COPROC accepts a simple command or a compound command, not a
         * function declarator in either body position. */
        if (pending_coproc && header_end)
          return SHELL_EPARSE;
        if (validate_received_structure) {
          if (!header_end && reserved == SHELL_KEYWORD_NONE &&
              control_pending_function_declarator(input, input_length, &token))
            header_end = input_length;
          if (!header_end && reserved == SHELL_KEYWORD_FUNCTION &&
              control_missing_function_name_invalid(input, input_length,
                                                    &token))
            return SHELL_EPARSE;
          if (header_end) {
            size_t body = shell_source_skip_list_trivia(
                input, input_length,
                control_list_start(&tokenizer, header_end));
            if (!control_starts_compound(input, input_length, body) &&
                !control_pending_compound(input, input_length, body))
              return SHELL_EPARSE;
          }
        }
        if (header_end) {
          if (loops && loops->analysis) {
            /* Only statically named root declarations with brace bodies.
             * The ordinary parser's lexical admission remains unchanged.
             * Dynamic definitions/conditional setup are not silently
             * converted to an ordinary brace execution. */
            bool keyword_form = reserved == SHELL_KEYWORD_FUNCTION;
            size_t name_start =
                keyword_form
                    ? shell_source_skip_inline_continuations(
                          input, input_length, token.position + token.length)
                    : token.position;
            size_t name_end, body = shell_source_skip_list_trivia(
                                 input, input_length,
                                 control_list_start(&tokenizer, header_end));
            if ((reserved != SHELL_KEYWORD_NONE && !keyword_form) ||
                prior_brace_depth || prior_paren_depth || prior_loop_depth ||
                prior_if_depth || prior_case_depth || pending_connector ||
                prefix_only ||
                !shell_source_function_name_word(
                    input, input_length, name_start, keyword_form, &name_end) ||
                name_end - name_start > 64u ||
                !shell_source_match_plain_word(input, input_length, body, "{",
                                               1, NULL))
              return SHELL_EINPUT;
            for (size_t n = name_start; n < name_end; ++n)
              if (!(shell_ascii_alpha((unsigned char)input[n]) ||
                    input[n] == '_' ||
                    (n > name_start &&
                     shell_ascii_digit((unsigned char)input[n]))))
                return SHELL_EINPUT;
            if (shell_source_word_is_builtin(input + name_start,
                                             name_end - name_start))
              return SHELL_EINPUT; /* no builtin shadowing until call dispatch
                                      proves it */
            sair_function_start = token.position;
            sair_function_name_start = name_start;
            sair_function_name_end = name_end;
            sair_function_brace = body;
          }
          function_header_end = header_end;
          declarator = true;
        }
      }
      if (validate_received_structure && !declarator && !for_header) {
        if (at_command && reserved == SHELL_KEYWORD_COPROC &&
            control_coproc_received_invalid(input, input_length, &token))
          return SHELL_EPARSE;
        size_t word_end = token.position + token.length;
        if (word_end < input_length &&
            ((!loop_count && loop_marker) || reserved == SHELL_KEYWORD_IN ||
             (reserved == SHELL_KEYWORD_ESAC && !cases.closed_case)))
          return SHELL_EPARSE;
        if (loop_marker && loop_count && word_end < input_length &&
            loop_lists[loop_count - 1].check_markers) {
          size_t current = loop_count - 1;
          if (!control_required_list_nonempty(
                  input, loop_lists[current].list_start, token.position) ||
              (reserved == SHELL_KEYWORD_DO) ==
                  loop_lists[current].body_started)
            return SHELL_EPARSE;
          if (reserved == SHELL_KEYWORD_DO) {
            loop_lists[current].body_started = true;
            loop_lists[current].list_start =
                control_list_start(&tokenizer, word_end);
          }
        }
      }
      /* A grammar marker cannot satisfy a pending executable operand.
       * The operator's continuation LF does not change that requirement. */
      if (pending_connector && !for_header && !declarator &&
          (if_marker || loop_marker))
        return SHELL_EPARSE;
      if (pending_pipe && at_command && !declarator && !for_header &&
          (token.type == SHELL_TOKEN_PIPE_NEGATE ||
           (pipeline_prefix_word &&
            token_is_plain_word(input, input_length, &token, "time"))))
        return SHELL_EPARSE;
      if (prior_brace_depth == 0 && !for_header && !declarator &&
          ((group_close && token.start[0] == '}') ||
           (at_command &&
            token_is_plain_word(input, input_length, &token, "}"))))
        return SHELL_EPARSE;
      /* Unlike a semicolon or LF, a structural closer cannot complete an
       * empty timed pipeline. Nor can it complete a bare negation. */
      if (prefix_only && !declarator && !for_header &&
          (group_close || if_marker || loop_marker || cases.case_terminator))
        return SHELL_EPARSE;
      /* A compound accepts a redirect list or a grammatical list boundary,
       * never a new argv word. Retain this fact over redirect fragments. */
      if (compound_tail && token.position >= tail_redirect_end) {
        if (redirect) {
          tail_redirect_end = full_redirect_end(input, input_length, &token);
        } else if (separator || group_close ||
                   (((if_marker && if_count) || (loop_marker && loop_count)) &&
                    !tail_redirect_end) ||
                   (for_header && group_open && arithmetic_for)) {
          compound_tail = false;
          tail_redirect_end = 0;
        } else {
          return SHELL_EPARSE;
        }
      }
      if (!declarator &&
          (group_close || shell_token_type_is_expression_command(token.type) ||
           reserved == SHELL_KEYWORD_FI || reserved == SHELL_KEYWORD_DONE)) {
        compound_tail = true;
        tail_redirect_end = 0;
      }
      if (group_needs_content && !newline) {
        if (group_close || separator)
          return SHELL_EPARSE;
        group_needs_content = false;
      }
      if (group_open && !declarator) {
        /* Only the lexer can recognize a compound assignment. A group
         * opener after a simple command cannot stand in for one. */
        if (!at_command)
          return SHELL_EPARSE;
        if (group_depth == SHELL_MAX_GROUPS)
          return SHELL_ETRUNC;
        if (loops && loops->collect_children && token.start[0] == '(') {
          if (loops->count == loops->capacity)
            return SHELL_ETRUNC;
          loops->child_indices[group_depth] = loops->count;
          loops->spans[loops->count++] =
              (shell_loop_span_t){.kind = SHELL_LOOP_CHILD,
                                  .start = token.position,
                                  .body_start = token.position + token.length};
        }
        group_closers[group_depth++] = token.start[0] == '(' ? ')' : '}';
        group_needs_content = true;
      } else if (group_close && !declarator && !cases.closed_case &&
                 (token.start[0] == ')' || token.start[0] == '}')) {
        if (!group_depth || group_closers[group_depth - 1] != token.start[0])
          return SHELL_EPARSE;
        --group_depth;
        if (loops && loops->collect_children && token.start[0] == ')') {
          shell_loop_span_t *child =
              &loops->spans[loops->child_indices[group_depth]];
          child->body_end = token.position;
          child->end = token.position + token.length;
        }
      }
      if (if_marker && !for_header && !declarator) {
        if (!if_count || !if_list_content[if_count - 1])
          return SHELL_EPARSE;
        size_t current = if_count - 1;
        loop_lexical_scope_t scope = {prior_paren_depth, prior_brace_depth,
                                      prior_if_depth, prior_case_depth};
        if (!loop_scope_equal(if_scopes[current], scope) ||
            if_loop_depths[current] != prior_loop_depth)
          return SHELL_EPARSE;
        if (reserved == SHELL_KEYWORD_THEN) {
          if (if_phase[current] != IF_CONDITION)
            return SHELL_EPARSE;
          if_phase[current] = IF_BODY;
        } else if (reserved == SHELL_KEYWORD_FI) {
          if (if_phase[current] == IF_CONDITION)
            return SHELL_EPARSE;
          --if_count;
        } else {
          if (if_phase[current] != IF_BODY)
            return SHELL_EPARSE;
          if_phase[current] =
              reserved == SHELL_KEYWORD_ELIF ? IF_CONDITION : IF_ELSE_BODY;
        }
        if (loops && loops->analysis) {
          shell_loop_span_t *span = &loops->spans[loops->if_indices[current]];
          if (reserved == SHELL_KEYWORD_THEN) {
            span->guard_end = token.position;
            span->body_start = token.position + token.length;
          } else if (reserved == SHELL_KEYWORD_ELIF) {
            if (loops->count == loops->capacity)
              return SHELL_ETRUNC;
            span->has_elif = true;
            span->body_end = span->else_start = token.position;
            size_t parent = loops->if_indices[current];
            loops->if_indices[current] = loops->count;
            loops->spans[loops->count++] = (shell_loop_span_t){
                .start = token.position,
                .kind = SHELL_LOOP_IF,
                .guard_start = token.position + token.length,
                .elif_parent = parent + 1};
          } else if (reserved == SHELL_KEYWORD_ELSE) {
            span->body_end = token.position;
            span->else_start = token.position + token.length;
          } else if (reserved == SHELL_KEYWORD_FI) {
            if (!span->else_start)
              span->body_end = token.position;
            else
              span->else_end = token.position;
            span->end = token.position + token.length;
            /* An elif is a nested alternative with the same closing fi.
             * Complete every parent without rescanning the clause list. */
            while (span->elif_parent) {
              span = &loops->spans[span->elif_parent - 1];
              span->end = span->else_end = token.position + token.length;
            }
          }
        }
        if_list_content[current] = false;
      } else if (if_count && !newline && !separator && !group_close) {
        if_list_content[if_count - 1] = true;
      }
      if (tokenizer.if_depth > prior_if_depth) {
        if (if_count == SHELL_MAX_GROUPS)
          return SHELL_ETRUNC;
        if (loops && loops->analysis) {
          if (loops->count == loops->capacity)
            return SHELL_ETRUNC;
          loops->if_indices[if_count] = loops->count;
          loops->spans[loops->count++] =
              (shell_loop_span_t){.start = token.position,
                                  .kind = SHELL_LOOP_IF,
                                  .guard_start = token.position + token.length};
        }
        if_scopes[if_count] = (loop_lexical_scope_t){
            tokenizer.paren_depth, tokenizer.brace_group_depth,
            tokenizer.if_depth, cases.depth};
        if_loop_depths[if_count] = tokenizer.loop_depth;
        if_phase[if_count] = IF_CONDITION;
        if_list_content[if_count++] = false;
      }
      /* A case arm may not abandon a still-open compound at the same
       * case depth. The cursor has already consumed pattern parentheses. */
      if (cases.depth > prior_case_depth)
        case_scopes[cases.depth - 1] = (loop_lexical_scope_t){
            tokenizer.paren_depth, tokenizer.brace_group_depth,
            tokenizer.if_depth, cases.depth};
      if (cases.case_terminator || cases.closed_case) {
        size_t owner = cases.closed_case ? prior_case_depth : cases.depth;
        loop_lexical_scope_t scope = {tokenizer.paren_depth,
                                      tokenizer.brace_group_depth,
                                      tokenizer.if_depth, owner};
        if (!owner || !loop_scope_equal(case_scopes[owner - 1], scope))
          return SHELL_EPARSE;
      }
      list_introducer =
          !for_header &&
          (reserved == SHELL_KEYWORD_IF || reserved == SHELL_KEYWORD_THEN ||
           reserved == SHELL_KEYWORD_ELIF || reserved == SHELL_KEYWORD_ELSE ||
           reserved == SHELL_KEYWORD_WHILE || reserved == SHELL_KEYWORD_UNTIL ||
           reserved == SHELL_KEYWORD_DO);
      if (for_header && for_phase == LIST_FOR_NONE && word == SHELL_KEYWORD_DO)
        list_introducer = true;
      if (loop_count && ((cases.case_terminator &&
                          loop_scopes[loop_count - 1].cases == cases.depth) ||
                         (cases.closed_case &&
                          loop_scopes[loop_count - 1].cases > cases.depth)))
        return SHELL_EPARSE;
    }
    if (!continuation_token) {
      if (list_binary_connector(token.type)) {
        if (operator_boundary || pending_connector || prefix_only)
          return SHELL_EPARSE;
        pending_connector = operator_boundary = true;
        pending_pipe = token.type == SHELL_TOKEN_PIPE ||
                       token.type == SHELL_TOKEN_PIPE_BOTH;
      } else if (token.type == SHELL_TOKEN_SEMICOLON ||
                 token.type == SHELL_TOKEN_BACKGROUND ||
                 token.type == SHELL_TOKEN_GROUP_END) {
        bool continuation =
            shell_list_token_is_newline(&token) && pending_connector;
        if (operator_boundary && !cases.case_terminator &&
            (token.type == SHELL_TOKEN_BACKGROUND ||
             (token.type == SHELL_TOKEN_SEMICOLON &&
              !shell_list_token_is_newline(&token))))
          return SHELL_EPARSE;
        if (pending_connector && !continuation)
          return SHELL_EPARSE;
        if (!continuation) {
          operator_boundary = token.type != SHELL_TOKEN_GROUP_END;
          prefix_only = pending_pipe = false;
        }
      } else {
        pending_connector = pending_pipe = false;
        prefix_only = pipeline_prefix_word;
        operator_boundary =
            token.type == SHELL_TOKEN_GROUP_START || list_introducer;
      }
    }
    if (validate_structure) {
      loop_lexical_scope_t scope = {tokenizer.paren_depth,
                                    tokenizer.brace_group_depth,
                                    tokenizer.if_depth, cases.depth};
      if (tokenizer.loop_depth > prior_loop_depth) {
        if (loop_count == SHELL_MAX_SUBCOMMANDS)
          return SHELL_ETRUNC;
        if (loops) {
          loops->open_indices[loop_count] = SIZE_MAX;
          if (guard_kind != SHELL_LOOP_FOR_LIST) {
            if (loops->count == loops->capacity)
              return SHELL_ETRUNC;
            loops->open_indices[loop_count] = loops->count;
            loops->spans[loops->count++] = (shell_loop_span_t){
                .start = token.position,
                .kind = guard_kind,
                .guard_start = token.position + token.length};
          }
        }
        loop_scopes[loop_count] = scope;
        loop_lists[loop_count].list_start =
            control_list_start(&tokenizer, token.position + token.length);
        loop_lists[loop_count].body_started = false;
        loop_lists[loop_count].check_markers =
            guard_kind != SHELL_LOOP_FOR_LIST;
        ++loop_count;
      } else if (tokenizer.loop_depth < prior_loop_depth) {
        if (!loop_count ||
            !loop_scope_equal(loop_scopes[loop_count - 1], scope))
          return SHELL_EPARSE;
        --loop_count;
        if (loops && loops->open_indices[loop_count] != SIZE_MAX) {
          shell_loop_span_t *span =
              &loops->spans[loops->open_indices[loop_count]];
          span->body_end = token.position;
          span->end = token.position + token.length;
        }
      } else if (loop_count && tokenizer.lexical_command_position &&
                 token_is_plain_word(input, input_length, &token, "do")) {
        if (!loop_scope_equal(loop_scopes[loop_count - 1], scope))
          return SHELL_EPARSE;
        if (loop_body_opener && loops &&
            loops->open_indices[loop_count - 1] != SIZE_MAX) {
          shell_loop_span_t *span =
              &loops->spans[loops->open_indices[loop_count - 1]];
          if (span->kind != SHELL_LOOP_FOR_LIST && !span->body_start) {
            span->guard_end = token.position;
            span->body_start = token.position + token.length;
          }
        }
      }
    }
    /* Unsupported control compounds bypass the full list grammar. They
     * cannot make an unmatched lexical closer or a bare clause terminator
     * valid. The structured case iterator has already consumed arm headers
     * and converted owned clause terminators to ordinary list separators. */
    if ((token.type == SHELL_TOKEN_GROUP_END && token.start[0] == ')' &&
         prior_paren_depth == 0) ||
        shell_token_type_is_case_terminator(token.type))
      return SHELL_EPARSE;
    /* A leading NAME[ can own structural punctuation only when the
     * forward lexer authorizes that role. A failed subscript frame must
     * not fall back to an ordinary word in the unsupported-control path. */
    if (require_complete && control_token_is_word(&token) &&
        (prior_prefix & LEXICAL_ASSIGNMENT_ALLOWED) &&
        !(prior_prefix & LEXICAL_SUBSCRIPT_BLOCKED) &&
        !(prior_redirect && prior_word_end == 0) &&
        (!prior_word_end ||
         !shell_tokenizer_token_continues_word(&token, prior_word_end))) {
      size_t open = shell_source_prefix_identifier_end(input, input_length,
                                                       token.position);
      size_t after;
      if (open > token.position && open < input_length && input[open] == '[' &&
          !shell_source_skip_array_subscript(input, input_length, open, &after))
        return shell_source_work_exhausted() ? SHELL_ETRUNC : SHELL_EPARSE;
    }
    /* A second walk of the same top-level source need not repeat expansion
     * validation. An open-child fallback must inspect the remaining source. */
    if (!validate_expansions)
      continue;
    if (token.type == SHELL_TOKEN_CONDITIONAL_COMMAND) {
      shell_error_t error = shell_list_validate_conditional(
          input, input_length, token.position, nesting_depth, require_complete,
          true, true, NULL);
      if (error != SHELL_OK)
        return error;
      continue;
    }
    if (token.type == SHELL_TOKEN_ARITHMETIC_COMMAND) {
      const char *content;
      size_t content_length;
      shell_tokenizer_arithmetic_content(&token, !tokenizer.in_arithmetic,
                                         &content, &content_length);
      shell_error_t error = shell_list_validate_expansion_span(
          content, content_length, nesting_depth, require_complete, false, true,
          true);
      if (error != SHELL_OK)
        return error;
      continue;
    }
    if (token.type == SHELL_TOKEN_ARRAY_ASSIGNMENT) {
      shell_error_t error = shell_list_validate_array_substitutions(
          &token, nesting_depth, require_complete);
      if (error != SHELL_OK)
        return error;
      continue;
    }
    if (token.type != SHELL_TOKEN_HEREDOC) {
      shell_error_t error = shell_list_validate_substitution_span(
          token.start, token.length, nesting_depth, require_complete);
      if (error != SHELL_OK)
        return error;
      continue;
    }
    if (token.position < heredoc_sequence_after)
      continue;
    size_t operator_position = 0;
    size_t after = input_length;
    bool complete = false;
    shell_list_heredoc_validation_t validation = {
        .nesting_depth = nesting_depth,
        .require_complete = require_complete,
        .error = SHELL_OK,
    };
    if (!heredoc_token_operator_position(&token, &operator_position))
      return SHELL_EPARSE;
    if (end_context == SHELL_LIST_END_RECEIVED_CHILD &&
        tokenizer.heredoc_error) {
      shell_lex_redirect_t redirect;
      if (shell_source_redirect_at(input, operator_position, input_length,
                                   &redirect)) {
        size_t delimiter = redirect.operator_end;
        shell_source_pending_heredoc_t pending;
        if (shell_source_probe_heredoc_delimiter(input, input_length,
                                                 &delimiter, &pending) ==
            SHELL_HEREDOC_WORD_INCOMPLETE)
          break;
      }
    }
    bool framed = shell_source_visit_heredoc_sequence(
        input, input_length, operator_position,
        shell_tokenizer_contextual_prefix(&tokenizer),
        shell_list_validate_heredoc_body, &validation, !require_complete,
        &after, &complete);
    if (validation.error != SHELL_OK)
      return validation.error;
    if (!framed || (require_complete && !complete))
      return SHELL_EPARSE;
    /* Only diagnostic iteration may retain an unfinished document at EOF. */
    heredoc_sequence_after = after;
  }
  if (cases.invalid ||
      (pending_connector && end_context != SHELL_LIST_END_RECEIVED_CHILD) ||
      (require_complete &&
       (for_phase != LIST_FOR_NONE || if_count || group_depth ||
        (prefix_only && end_context == SHELL_LIST_END_PARENTHESIZED))))
    return SHELL_EPARSE;
  /* The diagnostic collector can preserve structurally closed cases even
   * when unrelated syntax prevents a complete-source grammar walk. Do not
   * switch to the structured projection if any case needs recovery. */
  if (framed_cases)
    *framed_cases = cases.saw_case && !cases.failed && !cases.depth;
  return !require_complete ||
                 !(cases.failed || tokenizer.in_quotes ||
                   tokenizer.unfinished_pattern || tokenizer.in_subshell ||
                   tokenizer.paren_depth || tokenizer.brace_depth ||
                   tokenizer.brace_group_depth || tokenizer.in_arithmetic ||
                   tokenizer.in_conditional || tokenizer.conditional_invalid ||
                   tokenizer.arith_depth || tokenizer.heredoc_error)
             ? SHELL_OK
             : SHELL_EPARSE;
}

/* Both ordinary terminators and an empty timed newline complete a list unit.
 * Never qualify a partial binary list, enclosing group, or pending document. */
static void shell_list_draft_checkpoint(shell_source_draft_state_t *draft,
                                        size_t group_count, bool may_end,
                                        size_t pending_documents,
                                        size_t position) {
  if (draft && group_count == 0 && may_end && pending_documents == 0 &&
      (draft->need == SHELL_SOURCE_NEEDS_NONE ||
       position <= draft->incomplete_at))
    draft->prefix_length = (uint32_t)position;
}

/* Reject with a grammar error and, for a draft, remember which token proved
 * it. This runs only on the failure path, so accepted input never pays for the
 * hint. The position is relative to this body's source. */
static shell_error_t list_invalid_at(shell_source_draft_state_t *draft,
                                     size_t position) {
  if (draft && !draft->invalid_located) {
    draft->invalid_at = (uint32_t)position;
    draft->invalid_located = true;
  }
  return SHELL_EPARSE;
}

/* The tokenizer reads `$!`, `$?`, `$@` and `$*` as a complete special
 * parameter, but with extglob Bash reads `$` and then an extglob group that
 * starts at the same punctuation byte: `$!(foo)` is the parameter followed by
 * the literal text `(foo)`. `open` is a `(` group-start token; report whether
 * it begins such a group. The tokenizer splits that word at the `(`, so it is
 * Bash syntax the lexer cannot model, not a grammar error. */
static SHELL_NONNULL(1) bool special_parameter_extglob_tail(const char *input,
                                                            size_t input_length,
                                                            size_t open) {
  size_t punctuation_after = shell_source_extglob_previous(input, open);
  if (punctuation_after == 0)
    return false;
  size_t punctuation_position = punctuation_after - 1;
  char punctuation = input[punctuation_position];
  size_t dollar_after =
      shell_source_extglob_previous(input, punctuation_position);
  if (dollar_after == 0 || input[dollar_after - 1] != '$')
    return false;
  size_t after = 0;
  return (punctuation == '!' || punctuation == '?' || punctuation == '@' ||
          punctuation == '*') &&
         shell_source_skip_extglob(input, input_length, punctuation_position,
                                   &after);
}

/* Unmatched if markers are intentionally retained in unfinished case bodies
 * by the diagnostic API. A closed owning case has no such recovery contract.
 * Use the structured cursor rather than searching for a raw `esac` spelling
 * (which could be quoted, an argument, or close a nested case). */
static SHELL_NONNULL(1) bool diagnostic_recovery_case_rejected(
    const char *input, size_t length, size_t invalid_at) {
  shell_tokenizer_state_t state;
  shell_tokenizer_init_prechecked(&state, input, length);
  shell_tokenizer_case_cursor_t cases = {.enabled = true};
  size_t owner = 0;
  shell_token_t token;
  while (shell_tokenizer_next_case_structured(&state, &cases, &token, NULL)) {
    if (!owner && token.position >= invalid_at)
      owner = cases.depth;
    else if (owner && cases.depth < owner)
      return true;
  }
  /* A committed malformed header also ends this narrow recovery path. An
   * incomplete header, unlike an invalid one, may still be appended to. */
  return cases.invalid;
}

/* Keep fixed-capacity list/group frames out of nested-substitution preflight.
 * The syntax walk needs them only after that preflight completes. */
static SHELL_NONNULL(1) shell_error_t shell_tokenizer_list_syntax_walk(
    const char *input, size_t input_length,
    shell_list_end_context_t end_context, size_t nesting_depth,
    bool require_complete, bool validate_operands,
    shell_source_draft_state_t *draft, bool *parsed_case) {
  bool can_append = end_context == SHELL_LIST_END_RECEIVED ||
                    end_context == SHELL_LIST_END_RECEIVED_CHILD;
  shell_tokenizer_state_t tokenizer;
  if (!shell_tokenizer_init(&tokenizer, input, input_length, NULL))
    return SHELL_EPARSE;

  shell_list_state_t state = shell_list_state_initial();
  shell_list_group_state_t groups[SHELL_MAX_GROUPS];
  size_t group_count = 0;
  bool saw_token = false;
  size_t last_position = 0;
  shell_token_t token;
  for (;;) {
    shell_list_group_state_t *frame =
        group_count ? &groups[group_count - 1] : NULL;
    if (frame && frame->case_phase == LIST_CASE_ARM &&
        tokenizer.position < input_length) {
      /* The raw iterator consumes boundary continuations one at a time.
       * Do not repeatedly scan their suffix while waiting for a document. */
      if (!case_arm_defers_document(&tokenizer)) {
        size_t start = shell_source_skip_inline_continuations(
            input, input_length, tokenizer.position);
        shell_source_case_arm_t arm;
        shell_source_case_arm_boundary_t boundary =
            shell_source_case_arm_boundary(input, input_length, start, &arm);
        if (boundary == SHELL_SOURCE_CASE_ARM_INCOMPLETE && draft &&
            can_append) {
          if (draft->need == SHELL_SOURCE_NEEDS_NONE) {
            draft->need = SHELL_SOURCE_NEEDS_GROUP;
            draft->incomplete_at = (uint32_t)frame->opening_position;
          }
          break;
        }
        if (boundary <= SHELL_SOURCE_CASE_ARM_INCOMPLETE)
          return list_invalid_at(draft, start);
        if (boundary == SHELL_SOURCE_CASE_ARM_END) {
          state = shell_list_state_after_compound(&frame->parent);
          group_count--;
        } else {
          frame->case_phase = LIST_CASE_BODY;
          state = shell_list_state_initial();
          state.may_end = true; /* An arm body can be empty. */
        }
        shell_tokenizer_case_boundary(&tokenizer, arm.end,
                                      boundary == SHELL_SOURCE_CASE_ARM_BODY);
        continue;
      }
    }
    bool at_command = tokenizer.lexical_command_position;
    bool subscript_blocked =
        (tokenizer.lexical_prefix & LEXICAL_SUBSCRIPT_BLOCKED) != 0;
    int loop_depth_before = tokenizer.loop_depth;
    if (!shell_tokenizer_next_unstructured(&tokenizer, &token))
      break;
    /* An unfinished word suspends grammar only where a word is permitted.
     * A fresh compound tail must first prove a redirector role; a quote or
     * substitution cannot hide an otherwise impossible ordinary argument. */
    if (draft && token.position >= draft->incomplete_at &&
        (draft->need == SHELL_SOURCE_NEEDS_QUOTE ||
         draft->need == SHELL_SOURCE_NEEDS_ESCAPE ||
         draft->need == SHELL_SOURCE_NEEDS_SUBSTITUTION) &&
        (!state.after_group || state.group_redirect_operand ||
         (state.group_redirect_word_open &&
          token.position ==
              shell_source_skip_escaped_line_endings(
                  input, input_length, state.group_redirect_word_end))))
      break;
    /* The iterator retains standalone continuations for diagnostics, but
     * none of the list grammar's word/keyword/assignment probes applies to
     * them. Skip them before looking through their entire logical suffix. */
    if (shell_source_is_escaped_line_ending(input, token.position,
                                            token.position + token.length))
      continue;
    bool literal_token = shell_token_is_literal(&token);

    if (!literal_token && token.type == SHELL_TOKEN_GROUP_START &&
        special_parameter_extglob_tail(input, input_length, token.position)) {
      if (draft)
        draft->failure = SHELL_SOURCE_UNSUPPORTED;
      return list_invalid_at(draft, token.position);
    }

    /* Reuse subscript boundaries only where this lexical role can own an
     * assignment. Ordinary words must not trigger whole-suffix lookahead. */
    bool array_candidate =
        !state.after_group && !state.redirect_operand &&
        token.position >= state.word_end && control_token_is_word(&token) &&
        (state.assignment_prefix_open || state.declaration_operands);
    size_t array_end = 0;
    /* Escapes inside a subscript/body do not quote its outer assignment
     * spelling. Recognize that spelling rather than using a whole-token flag.
     */
    array_word_t array =
        array_candidate
            ? array_assignment_in_role(input, input_length, token.position,
                                       state.assignment_prefix_open,
                                       subscript_blocked, &array_end)
            : ARRAY_WORD_NONE;
    if (array == ARRAY_WORD_COMPOUND || array == ARRAY_WORD_UNCLASSIFIED) {
      /* Array recovery is not modeled. An unresolved subscript cannot prove
       * an outer group/list error, and cannot qualify a recovery prefix. A
       * complete command-position NAME[...] word without '=' remains ordinary
       * strict input, but an unfinished NAME[ is Bash-invalid and must not
       * silently fall back to an ordinary command word. */
      if (draft)
        draft->failure = SHELL_SOURCE_UNSUPPORTED;
      bool unfinished_subscript = false;
      if (array == ARRAY_WORD_UNCLASSIFIED) {
        size_t identifier_end = shell_source_prefix_identifier_end(
            input, input_length, token.position);
        size_t subscript_end = 0;
        unfinished_subscript =
            identifier_end < input_length && input[identifier_end] == '[' &&
            !shell_source_skip_array_subscript(input, input_length,
                                               identifier_end, &subscript_end);
      }
      if (draft || unfinished_subscript)
        return list_invalid_at(draft, token.position);
    }
    bool redirect_word = state.redirect_operand;

    /* The final punctuation may become a word-forming process substitution.
     * In a received stage, a keyword immediately before it is not committed
     * to reserved syntax yet. A closed child cannot acquire that opener. */
    if (draft && can_append && state.needs_stage && at_command &&
        !literal_token) {
      size_t word_end = token.position + token.length;
      const shell_keyword_t *keyword =
          shell_source_keyword(input, input_length, token.position, &word_end);
      bool reserved = keyword && keyword->kind != SHELL_KEYWORD_TEST_OPEN;
      if (!reserved && token_is_plain_word(input, input_length, &token, "}")) {
        word_end =
            shell_source_logical_following(input, input_length, token.position);
        reserved = true;
      }
      if (reserved &&
          shell_source_pending_process_opener(input, input_length, word_end)) {
        size_t next =
            shell_source_logical_following(input, input_length, word_end);
        bool escape = next != input_length;
        draft->need = escape ? SHELL_SOURCE_NEEDS_ESCAPE
                             : SHELL_SOURCE_NEEDS_SUBSTITUTION;
        draft->incomplete_at = (uint32_t)(escape ? next : word_end);
        return SHELL_OK;
      }
    }

    /* Diagnostic lexing keeps an unmatched '}' as a word, including in
     * unsupported function syntax. In modeled list grammar its reserved
     * command-position role nevertheless proves an unmatched close. */
    if (!literal_token && state.needs_stage &&
        token_is_plain_word(input, input_length, &token, "}")) {
      /* At received EOF the brace can still grow into an ordinary word (`}x`).
       * A committed separator settles the unmatched closer and remains invalid.
       */
      if (draft && can_append &&
          token.position + token.length == input_length) {
        draft->need = SHELL_SOURCE_NEEDS_COMMAND;
        draft->incomplete_at = (uint32_t)token.position;
        return SHELL_OK;
      }
      return list_invalid_at(draft, token.position);
    }

    /* At received EOF the lexer deliberately leaves a bare [[ as a word
     * fragment: more bytes might make it an ordinary word. A complete-source
     * walk cannot rely on that diagnostic fallback at reserved command
     * position. Redirect and assignment prefixes remove this eligibility. */
    if (!draft && require_complete && !literal_token && state.needs_stage &&
        at_command &&
        token_starts_bash_compound_command(&token, input, input_length))
      return list_invalid_at(draft, token.position);

    /* The strict control probe defers modeled case syntax to this walk.
     * That must not turn orphan loop markers in a case body into commands.
     * Legitimate unsupported loops remain diagnostic constructs; their
     * markers are not orphaned. Case selectors and patterns are consumed
     * above, and an ordinary argument named in/do/done is not reserved. */
    if (!draft && require_complete && !literal_token && state.needs_stage &&
        at_command && loop_depth_before == 0 &&
        (token_is_plain_word(input, input_length, &token, "in") ||
         token_is_plain_word(input, input_length, &token, "do") ||
         token_is_plain_word(input, input_length, &token, "done")))
      return list_invalid_at(draft, token.position);

    /* A loop owns its guard and body lists. Read a `for` word list through
     * the header grammar before returning to ordinary command positions. */
    if (draft && !literal_token && control_token_is_word(&token) &&
        !state.redirect_operand &&
        ((state.needs_stage && at_command) ||
         (state.after_group && state.group_redirect_operator_end == 0))) {
      size_t end;
      const shell_keyword_t *keyword =
          shell_source_keyword(input, input_length, token.position, &end);
      if (keyword && state.needs_stage && at_command &&
          (!can_append || end != input_length) &&
          (keyword->kind == SHELL_KEYWORD_FOR ||
           keyword->kind == SHELL_KEYWORD_WHILE ||
           keyword->kind == SHELL_KEYWORD_UNTIL)) {
        if (group_count == SHELL_MAX_GROUPS)
          return SHELL_ETRUNC;
        bool for_list = keyword->kind == SHELL_KEYWORD_FOR;
        groups[group_count++] =
            (shell_list_group_state_t){.parent = state,
                                       .opening_position = token.position,
                                       .loop = true,
                                       .loop_body = for_list};
        state = shell_list_state_initial();
        saw_token = true;
        if (for_list) {
          shell_loop_span_t header;
          bool case_open = false;
          for (size_t i = 0; i < group_count; ++i)
            case_open |= groups[i].case_phase != LIST_CASE_NONE;
          shell_source_status_t status = shell_source_draft_for_header(
              &tokenizer, &header, NULL, case_open);
          if (status == SHELL_SOURCE_INCOMPLETE)
            break;
          if (status != SHELL_SOURCE_COMPLETE) {
            draft->failure = status;
            return list_invalid_at(draft, token.position);
          }
        }
        continue;
      }
      if (keyword && frame && frame->loop &&
          (keyword->kind == SHELL_KEYWORD_DO ||
           keyword->kind == SHELL_KEYWORD_DONE)) {
        bool closing = keyword->kind == SHELL_KEYWORD_DONE;
        if (frame->loop_body != closing ||
            (state.needs_stage && !state.may_end)) {
          if (can_append && end == input_length) {
            draft->need = SHELL_SOURCE_NEEDS_GROUP;
            draft->incomplete_at = (uint32_t)frame->opening_position;
            return SHELL_OK;
          }
          return list_invalid_at(draft, token.position);
        }
        if (closing) {
          state = shell_list_state_after_compound(&frame->parent);
          group_count--;
          shell_tokenizer_case_boundary(&tokenizer, end, false);
        } else {
          frame->loop_body = true;
          state = shell_list_state_initial();
        }
        continue;
      }
    }
    /* Preserve the unsupported classification for other compound openers. */
    if (draft && !literal_token && state.needs_stage &&
        token_starts_bash_compound_command(&token, input, input_length) &&
        !token_is_plain_word(input, input_length, &token, "case")) {
      size_t word_end;
      bool pending_keyword = can_append &&
                             shell_source_keyword(input, input_length,
                                                  token.position, &word_end) &&
                             word_end == input_length;
      if (!pending_keyword) {
        draft->failure = SHELL_SOURCE_UNSUPPORTED;
        return list_invalid_at(draft, token.position);
      }
    }
    if (!literal_token && shell_token_type_is_case_terminator(token.type)) {
      if (!frame || frame->case_phase != LIST_CASE_BODY ||
          state.redirect_operand || state.group_redirect_operand ||
          (state.needs_stage && !state.may_end))
        return list_invalid_at(draft, token.position);
      frame->case_phase = LIST_CASE_ARM;
      state = shell_list_state_initial();
      state.may_end = true;
      continue;
    }

    if (!literal_token && control_token_is_word(&token)) {
      bool case_end_position =
          (state.needs_stage && at_command) ||
          (state.after_group && state.group_redirect_operator_end == 0);
      if (case_end_position &&
          (!draft || (frame && frame->case_phase == LIST_CASE_BODY)) &&
          token_is_plain_word(input, input_length, &token, "esac")) {
        if (!frame || frame->case_phase != LIST_CASE_BODY ||
            (state.needs_stage && !state.may_end)) {
          size_t word_end;
          if (draft && can_append && frame &&
              frame->case_phase == LIST_CASE_BODY &&
              shell_source_keyword(input, input_length, token.position,
                                   &word_end) &&
              word_end == input_length) {
            /* The received final word can still grow into the missing
             * command instead of closing its case arm. */
            draft->need = SHELL_SOURCE_NEEDS_GROUP;
            draft->incomplete_at = (uint32_t)frame->opening_position;
            return SHELL_OK;
          }
          return list_invalid_at(draft, token.position);
        }
        state = shell_list_state_after_compound(&frame->parent);
        group_count--;
        shell_tokenizer_case_boundary(&tokenizer, tokenizer.position, false);
        continue;
      }
      if (state.needs_stage && at_command &&
          !(draft && can_append &&
            token.position + token.length == input_length) &&
          token_is_plain_word(input, input_length, &token, "case")) {
        shell_source_case_header_t header;
        shell_source_case_header_status_t status = shell_tokenizer_case_header(
            &tokenizer, token.position + token.length, &header);
        if (status == SHELL_SOURCE_CASE_INCOMPLETE && draft && can_append) {
          if (draft->need == SHELL_SOURCE_NEEDS_NONE) {
            draft->need = SHELL_SOURCE_NEEDS_GROUP;
            draft->incomplete_at = (uint32_t)token.position;
          }
          break;
        }
        if (status != SHELL_SOURCE_CASE_COMPLETE)
          return list_invalid_at(draft, token.position);
        if (group_count == SHELL_MAX_GROUPS)
          return SHELL_ETRUNC;
        groups[group_count++] = (shell_list_group_state_t){
            .parent = state,
            .opening_position = token.position,
            .case_phase = LIST_CASE_ARM,
        };
        if (parsed_case && require_complete)
          *parsed_case = true;
        state = shell_list_state_initial();
        state.may_end = true;
        saw_token = true;
        shell_tokenizer_case_boundary(&tokenizer, header.end, true);
        continue;
      }
    }

    /* Removed continuations cannot replace the pending operator's diagnostic
     * location when EOF arrives before its operand. */
    last_position = token.position;
    /* Leading/newline-only trivia is not a pending stage. In particular an
     * empty substitution body may contain line endings without making its
     * closing parenthesis satisfy a missing command after &&, |, or !. */
    saw_token |= !shell_list_token_is_newline(&token);

    /* Simple and compound-tail redirects share this received-word boundary:
     * a final logical < or > can still become <(...) or >(...) by appending
     * `(`. This applies even when the diagnostic lexer has provisionally read
     * digits or {name} as an I/O descriptor prefix: in operand position,
     * appending `(` reclassifies the same bytes as one process-substitution
     * word (for example `> 2>()`). Longer redirect operators cannot do so.
     * Removed continuations preserve that possibility; a final backslash can
     * still acquire LF. Blanks after the punctuation rule it out. */
    if (draft && (state.redirect_operand || state.group_redirect_operand) &&
        !literal_token) {
      shell_lex_redirect_t pending_word;
      size_t token_end = token.position + token.length;
      if (token_end <= input_length &&
          shell_source_redirect_at(input, token.position, token_end,
                                   &pending_word) &&
          !pending_word.duplicate &&
          (pending_word.type == SHELL_TOKEN_REDIRECT_IN ||
           pending_word.type == SHELL_TOKEN_REDIRECT_OUT)) {
        size_t punctuation = pending_word.operator_start;
        size_t following =
            shell_source_logical_following(input, input_length, punctuation);
        if (following == input_length) {
          draft->need = SHELL_SOURCE_NEEDS_SUBSTITUTION;
          draft->incomplete_at = (uint32_t)punctuation;
          break;
        }
        if (following == input_length - 1 && input[following] == '\\') {
          draft->need = SHELL_SOURCE_NEEDS_ESCAPE;
          draft->incomplete_at = (uint32_t)following;
          break;
        }
      }
    }
    if (state.redirect_operand) {
      if (state.redirect_both_append_after_leading_redirect) {
        shell_source_status_t status = later_combined_append_operand_status(
            input, input_length, &token, can_append);
        if (status != SHELL_SOURCE_COMPLETE) {
          if (draft && status == SHELL_SOURCE_UNSUPPORTED)
            draft->failure = status;
          return list_invalid_at(draft, token.position);
        }
      }
      state.redirect_both_append_after_leading_redirect = false;
      /* The next lexer token begins exactly at the operator end for a raw
       * line break, so a gap-only check cannot distinguish it from an
       * adjacent operand.  A physical line ending terminates the command; it
       * never supplies a redirect word. Escaped line endings were consumed
       * above and therefore remain valid continuations. */
      if (shell_list_token_is_newline(&token))
        return list_invalid_at(draft, token.position);
      if (token.position != state.redirect_operator_end &&
          shell_source_skip_inline_continuations(input, token.position,
                                                 state.redirect_operator_end) !=
              token.position)
        return list_invalid_at(draft, token.position);
      /* Operators are complete longest-match tokens. An adjacent operator
       * cannot replace this operator's missing shell-word operand. */
      if (!literal_token && full_redirect_word_boundary(token.type))
        return list_invalid_at(draft, token.position);
      state.redirect_operand = false;
      state.redirect_operator_end = 0;
    }

    /* After a brace group or subshell, accept only its redirect list, a list
     * separator, or a containing-group close.  In particular, reject the
     * otherwise tempting but invalid `{ echo; } echo` spelling. */
    if (state.after_group) {
      /* A removed escaped line ending joins fragments of one logical word. */
      if (state.group_redirect_word_open &&
          token.position !=
              shell_source_skip_escaped_line_endings(
                  input, input_length, state.group_redirect_word_end))
        state.group_redirect_word_open = false;
      if (state.group_redirect_word_open &&
          !full_redirect_word_boundary(token.type)) {
        state.group_redirect_word_end = token.position + token.length;
        continue;
      }
      if (state.group_redirect_operand) {
        if (!literal_token && full_redirect_word_boundary(token.type))
          return list_invalid_at(draft, token.position);
        state.group_redirect_operand = false;
        state.group_redirect_word_open = true;
        state.group_redirect_word_end = token.position + token.length;
        continue;
      }
      if (shell_token_type_is_redirection(token.type)) {
        state.group_redirect_operand = full_redirection_consumes_next(&token);
        state.group_redirect_word_open = false;
        state.group_redirect_operator_end = token.position + token.length;
        continue;
      }
      /* Received EOF has not committed a new redirector's lexical role.
       * Closed children cannot gain an operator outside their delimiter. */
      if (draft && can_append) {
        bool keyword_escape;
        if (state.group_redirect_operator_end == 0 && group_count &&
            control_token_is_word(&token) &&
            shell_source_pending_list_keyword(
                input, input_length, token.position,
                groups[group_count - 1].loop
                    ? (groups[group_count - 1].loop_body
                           ? SHELL_RANGE_ROLE_NONE
                           : SHELL_RANGE_ROLE_CONDITION)
                : groups[group_count - 1].case_phase == LIST_CASE_BODY
                    ? SHELL_RANGE_ROLE_CASE
                    : groups[group_count - 1].if_role,
                groups[group_count - 1].loop, &keyword_escape)) {
          draft->need = keyword_escape ? SHELL_SOURCE_NEEDS_ESCAPE
                                       : SHELL_SOURCE_NEEDS_GROUP;
          draft->incomplete_at =
              (uint32_t)(keyword_escape ? input_length - 1
                                        : groups[0].opening_position);
          break;
        }
        size_t at;
        shell_source_fd_prefix_t prefix = shell_source_pending_fd_prefix(
            input, token.position, input_length, &at);
        if (prefix != SHELL_SOURCE_FD_PREFIX_NONE) {
          draft->need = prefix == SHELL_SOURCE_FD_PREFIX_ESCAPE
                            ? SHELL_SOURCE_NEEDS_ESCAPE
                            : SHELL_SOURCE_NEEDS_REDIRECT;
          draft->incomplete_at = (uint32_t)at;
          break;
        }
      }
      if ((literal_token ||
           (token.type != SHELL_TOKEN_GROUP_END &&
            token.type != SHELL_TOKEN_SUBSHELL_END &&
            token.type != SHELL_TOKEN_PIPE &&
            token.type != SHELL_TOKEN_PIPE_BOTH &&
            token.type != SHELL_TOKEN_AND && token.type != SHELL_TOKEN_OR &&
            token.type != SHELL_TOKEN_SEMICOLON &&
            token.type != SHELL_TOKEN_BACKGROUND)) &&
          !(state.group_redirect_operator_end == 0 &&
            list_token_ends_if_list(&token, input, input_length, groups,
                                    group_count)))
        return list_invalid_at(draft, token.position);
      /* A containing-group closer is handled below.  Separators clear this
       * state through their ordinary transition, and an `if` keyword that ends
       * the list of the enclosing `if` is handled with the other keywords. */
    }
    if (token.type == SHELL_TOKEN_CONDITIONAL_COMMAND) {
      if (!state.needs_stage || state.redirect_operand)
        return list_invalid_at(draft, token.position);
      shell_conditional_primary_t condition;
      shell_error_t operand_error = shell_list_validate_conditional(
          input, input_length, token.position, nesting_depth, require_complete,
          validate_operands, false, &condition);
      if (condition.frame == SHELL_CONDITIONAL_LIMIT) {
        if (draft)
          draft->failure = SHELL_SOURCE_TRUNCATED;
        return SHELL_ETRUNC;
      }
      if (condition.frame == SHELL_CONDITIONAL_UNSUPPORTED) {
        if (draft) {
          draft->failure = SHELL_SOURCE_UNSUPPORTED;
          return list_invalid_at(draft, token.position);
        }
        if (condition.end == input_length)
          return list_invalid_at(draft, token.position);
      }
      if (condition.frame == SHELL_CONDITIONAL_INVALID)
        return list_invalid_at(draft, token.position);
      if (condition.frame == SHELL_CONDITIONAL_INCOMPLETE) {
        if (!draft)
          return !require_complete ? SHELL_OK : SHELL_EPARSE;
        /* A received bare opener can still grow into an ordinary word.
         * Complete child grammar cannot acquire a suffix outside its frame. */
        if (condition.content == input_length) {
          if (!can_append) {
            draft->failure = SHELL_SOURCE_UNSUPPORTED;
            return list_invalid_at(draft, token.position);
          }
          draft->need = SHELL_SOURCE_NEEDS_COMMAND;
        } else {
          draft->need = SHELL_SOURCE_NEEDS_CONDITIONAL;
        }
        draft->incomplete_at = (uint32_t)token.position;
        break;
      }
      if (operand_error != SHELL_OK)
        return operand_error;
      state.needs_stage = false;
      state.pipeline_start = false;
      state.assignment_prefix_open = false;
      state.after_group = true;
      continue;
    }
    if (token.type == SHELL_TOKEN_ARITHMETIC_COMMAND) {
      if (!state.needs_stage || state.redirect_operand)
        return list_invalid_at(draft, token.position);
      if (tokenizer.in_arithmetic) {
        /* Diagnostics tolerate the unfinished expression, but it consumes
         * the rest of the source, so an open brace group cannot close. */
        if (!draft)
          return !require_complete && tokenizer.brace_group_depth == 0
                     ? SHELL_OK
                     : SHELL_EPARSE;
        draft->need = SHELL_SOURCE_NEEDS_ARITHMETIC;
        draft->incomplete_at = (uint32_t)token.position;
        break;
      }
      if (validate_operands) {
        const char *content;
        size_t content_length;
        shell_tokenizer_arithmetic_content(&token, true, &content,
                                           &content_length);
        shell_error_t error = shell_list_validate_expansion_span(
            content, content_length, nesting_depth, require_complete, false,
            true, !draft);
        if (error != SHELL_OK)
          return error;
      }
      state.needs_stage = false;
      state.pipeline_start = false;
      state.assignment_prefix_open = false;
      state.after_group = true;
      continue;
    }
    if (!literal_token && (token.type == SHELL_TOKEN_GROUP_START ||
                           token.type == SHELL_TOKEN_SUBSHELL_START)) {
      /* A compound command begins a pipeline stage; it cannot be appended to
       * an already complete simple command (`echo (cmd)`). Command
       * substitutions are opaque word tokens. A raw preceding '$' does not
       * prove substitution: it may have been escaped. */
      if (!state.needs_stage)
        return list_invalid_at(draft, token.position);
      if (group_count == SHELL_MAX_GROUPS) {
        if (draft)
          draft->failure = SHELL_SOURCE_TRUNCATED;
        return SHELL_ETRUNC;
      }
      groups[group_count++] = (shell_list_group_state_t){
          .parent = state,
          .opening_type = token.type,
          .opening_position = token.position,
      };
      state = shell_list_state_initial();
      continue;
    }

    if (!literal_token && (token.type == SHELL_TOKEN_GROUP_END ||
                           token.type == SHELL_TOKEN_SUBSHELL_END)) {
      if (group_count == 0)
        return list_invalid_at(draft, token.position);
      shell_list_group_state_t group = groups[group_count - 1];
      bool wrong_closer =
          group.loop || group.if_role || group.case_phase != LIST_CASE_NONE ||
          (input[group.opening_position] == '(' && token.start[0] != ')') ||
          (input[group.opening_position] == '{' && token.start[0] != '}');
      /* `name()` is a function declaration marker, not an empty subshell.
       * Preserve its lexical classification while control-flow/function
       * semantics remain outside the canonical model. */
      bool empty_function_marker =
          group.opening_type == SHELL_TOKEN_GROUP_START &&
          group.opening_position + 1 == token.position &&
          !group.parent.needs_stage;
      if (wrong_closer ||
          (state.needs_stage && !state.may_end && !empty_function_marker)) {
        /* A diagnostic GROUP_END for a received-final brace is provisional:
         * an appended word byte (or process opener) can still supply the
         * required stage. Unlike a ')' or a committed '}', it has not proved
         * an invalid close. Keep the actual innermost container open. */
        if (draft && can_append && state.needs_stage && !state.after_group &&
            token.start[0] == '}') {
          size_t following = shell_source_logical_following(input, input_length,
                                                            token.position);
          if (following == input_length ||
              shell_source_pending_process_opener(input, input_length,
                                                  following)) {
            draft->need = SHELL_SOURCE_NEEDS_GROUP;
            draft->incomplete_at = (uint32_t)group.opening_position;
            return SHELL_OK;
          }
        }
        return list_invalid_at(draft, token.position);
      }
      group_count--;
      state = shell_list_state_after_compound(&group.parent);
      continue;
    }

    /* Outside a pending stage, ! follows the ordinary-word role transition
     * below. In particular a redirect/assignment prefix can leave argv[0]
     * pending while already excluding reserved pipeline syntax. */
    if (!literal_token && token.type == SHELL_TOKEN_PIPE_NEGATE &&
        state.needs_stage) {
      if (!state.pipeline_start) {
        /* After a pipe, a received-final `!` is not committed to Bash's
         * reserved negation role yet: appending a word byte makes `!x` an
         * ordinary command word. Escaped physical line endings are removed
         * before that word-boundary decision. A blank/newline instead commits
         * the standalone `!` and remains an error in this position. */
        size_t logical_end = shell_source_skip_escaped_line_endings(
            input, input_length, token.position + token.length);
        if (draft && can_append &&
            (logical_end == input_length ||
             shell_source_pending_process_opener(input, input_length,
                                                 logical_end))) {
          draft->need = SHELL_SOURCE_NEEDS_COMMAND;
          draft->incomplete_at = (uint32_t)token.position;
          return SHELL_OK;
        }
        return list_invalid_at(draft, token.position);
      }
      if (shell_pipeline_prefix_step(&state.prefix,
                                     SHELL_PIPE_PREFIX_WORD_NEGATE) ==
          SHELL_PIPE_PREFIX_OVERFLOW)
        return SHELL_ETRUNC;
      /* Consuming a prefix starts a new pipeline. A preceding list separator
       * no longer permits EOF; empty timing has its own completion rule. */
      state.may_end = false;
      continue;
    }

    /* Lexical time recognition can return after continuation LF even while
     * the grammar still needs a post-pipe stage. That reserved word is not
     * an executable command named time, and Bash rejects it here. */
    if (!literal_token && state.needs_stage && !state.pipeline_start &&
        tokenizer.lexical_command_position &&
        token_is_plain_word(input, input_length, &token, "time")) {
      size_t end = shell_source_skip_escaped_line_endings(
          input, input_length, token.position + token.length);
      if (draft && can_append &&
          (end == input_length ||
           shell_source_pending_process_opener(input, input_length, end))) {
        draft->need = SHELL_SOURCE_NEEDS_COMMAND;
        draft->incomplete_at = (uint32_t)token.position;
        return SHELL_OK;
      }
      return list_invalid_at(draft, token.position);
    }

    if (!literal_token && state.needs_stage && state.pipeline_start) {
      shell_pipeline_prefix_step_t step = shell_pipeline_prefix_step(
          &state.prefix,
          full_pipeline_prefix_word(input, input_length, &token));
      if (step == SHELL_PIPE_PREFIX_OVERFLOW)
        return SHELL_ETRUNC;
      if (step != SHELL_PIPE_PREFIX_NOT_ACCEPTED) {
        state.may_end = false;
        continue;
      }
    }

    if (!literal_token && token.type == SHELL_TOKEN_SEMICOLON &&
        shell_list_token_is_newline(&token) && state.needs_stage) {
      /* A binary connector continues across LF. Bash also admits a standalone
       * negation terminated by LF; that empty pipeline is not modeled. */
      if (state.prefix.negation_count != 0 &&
          state.prefix.time_mode == SHELL_PIPE_TIME_NONE) {
        if (draft)
          draft->failure = SHELL_SOURCE_UNSUPPORTED;
        return list_invalid_at(draft, token.position);
      }
      if (state.prefix.time_mode != SHELL_PIPE_TIME_NONE) {
        state = shell_list_state_initial();
        state.may_end = true;
      }
      shell_list_draft_checkpoint(draft, group_count, state.may_end,
                                  tokenizer.pending_heredoc_count,
                                  tokenizer.position);
      continue;
    }

    if (!literal_token &&
        (token.type == SHELL_TOKEN_PIPE ||
         token.type == SHELL_TOKEN_PIPE_BOTH || token.type == SHELL_TOKEN_AND ||
         token.type == SHELL_TOKEN_OR || token.type == SHELL_TOKEN_SEMICOLON ||
         token.type == SHELL_TOKEN_BACKGROUND)) {
      bool ends_empty_timed_pipeline =
          state.needs_stage && state.prefix.time_mode != SHELL_PIPE_TIME_NONE &&
          (token.type == SHELL_TOKEN_SEMICOLON ||
           token.type == SHELL_TOKEN_BACKGROUND);
      if (state.needs_stage && !ends_empty_timed_pipeline) {
        /* In a case arm, a final semicolon may grow into `;;` or `;&`.
         * This remains true when a preceding heredoc has completed at LF
         * and the arm body now expects the next command. */
        if (draft && can_append && frame &&
            frame->case_phase == LIST_CASE_BODY && state.may_end &&
            !state.redirect_operand && !state.group_redirect_operand &&
            token.type == SHELL_TOKEN_SEMICOLON &&
            !shell_list_token_is_newline(&token)) {
          size_t following = shell_source_logical_following(input, input_length,
                                                            token.position);
          if (following == input_length ||
              (following + 1 == input_length && input[following] == '\\')) {
            bool escape = following != input_length;
            draft->need =
                escape ? SHELL_SOURCE_NEEDS_ESCAPE : SHELL_SOURCE_NEEDS_GROUP;
            draft->incomplete_at =
                (uint32_t)(escape ? following : frame->opening_position);
            break;
          }
        }
        /* At received EOF a lone & can still become &> or &>>.  A
         * committed background operator cannot supply a missing stage. */
        if (draft && can_append && state.prefix.negation_count == 0 &&
            token.type == SHELL_TOKEN_BACKGROUND) {
          size_t following = shell_source_logical_following(input, input_length,
                                                            token.position);
          if (following == input_length ||
              (following + 1 == input_length && input[following] == '\\')) {
            bool escape = following != input_length;
            draft->need = escape ? SHELL_SOURCE_NEEDS_ESCAPE
                                 : SHELL_SOURCE_NEEDS_REDIRECT;
            draft->incomplete_at =
                (uint32_t)(escape ? following : token.position);
            break;
          }
        }
        if (draft && state.prefix.negation_count != 0 &&
            (token.type == SHELL_TOKEN_SEMICOLON ||
             token.type == SHELL_TOKEN_BACKGROUND))
          draft->failure = SHELL_SOURCE_UNSUPPORTED;
        return list_invalid_at(draft, token.position);
      }
      state.needs_stage = true;
      state.pipeline_start =
          token.type != SHELL_TOKEN_PIPE && token.type != SHELL_TOKEN_PIPE_BOTH;
      state.prefix = shell_pipeline_prefix_state_initial(state.pipeline_start);
      state.may_end = token.type == SHELL_TOKEN_SEMICOLON ||
                      token.type == SHELL_TOKEN_BACKGROUND;
      shell_list_draft_checkpoint(draft, group_count, state.may_end,
                                  tokenizer.pending_heredoc_count,
                                  tokenizer.position);
      state.redirect_operand = false;
      state.redirect_operator_end = 0;
      state.after_group = false;
      state.group_redirect_operand = false;
      state.group_redirect_word_open = false;
      state.group_redirect_word_end = 0;
      state.group_redirect_operator_end = 0;
      state.assignment_prefix_open = true;
      state.assignment_word_seen = false;
      state.declaration_operands = false;
      state.word_end = 0;
      continue;
    }

    /* `if` opens a list that `then`, `elif` and `else` move to the next of, and
     * `fi` closes. A word still open at the end of a received draft may yet
     * grow into another word: leave it to the pending-word case below. */
    if (!literal_token &&
        (state.needs_stage ||
         (state.after_group && state.group_redirect_operator_end == 0)) &&
        control_token_is_word(&token)) {
      size_t word_end;
      const shell_keyword_t *keyword =
          shell_source_keyword(input, input_length, token.position, &word_end);
      /* After a compound command only a keyword that ends the list follows. */
      if (keyword && !state.needs_stage && keyword->kind == SHELL_KEYWORD_IF)
        keyword = NULL;
      /* Check `fi` at received EOF as it may already close a complete
       * compound. Without a matching list it remains an appendable word. */
      bool settled = !(draft && can_append && word_end == input_length) ||
                     (keyword && keyword->kind == SHELL_KEYWORD_FI);
      /* A complete source has no use for a `]]` where a command starts: no
       * conditional is open. A draft keeps it as an unsupported word. */
      if (keyword && !draft && keyword->kind == SHELL_KEYWORD_TEST_CLOSE)
        return list_invalid_at(draft, token.position);
      if (keyword && settled &&
          (keyword->kind == SHELL_KEYWORD_IF ||
           keyword->kind == SHELL_KEYWORD_THEN ||
           keyword->kind == SHELL_KEYWORD_ELIF ||
           keyword->kind == SHELL_KEYWORD_ELSE ||
           keyword->kind == SHELL_KEYWORD_FI)) {
        if (keyword->kind == SHELL_KEYWORD_IF) {
          if (group_count == SHELL_MAX_GROUPS) {
            if (draft)
              draft->failure = SHELL_SOURCE_TRUNCATED;
            return SHELL_ETRUNC;
          }
          groups[group_count++] = (shell_list_group_state_t){
              .parent = state,
              .opening_position = token.position,
              .if_role = SHELL_RANGE_ROLE_CONDITION,
          };
          state = shell_list_state_initial();
          continue;
        }
        /* The list before the keyword must hold a command. */
        shell_list_group_state_t *frame =
            group_count ? &groups[group_count - 1] : NULL;
        bool valid =
            frame && frame->if_role && !(state.needs_stage && !state.may_end);
        if (valid && keyword->kind == SHELL_KEYWORD_THEN)
          valid = frame->if_role == SHELL_RANGE_ROLE_CONDITION;
        else if (valid && (keyword->kind == SHELL_KEYWORD_ELIF ||
                           keyword->kind == SHELL_KEYWORD_ELSE))
          valid = frame->if_role == SHELL_RANGE_ROLE_THEN;
        else if (valid)
          valid = frame->if_role == SHELL_RANGE_ROLE_THEN ||
                  frame->if_role == SHELL_RANGE_ROLE_ELSE;
        if (!valid) {
          /* An unmatched `fi` at received EOF is still a prefix of an ordinary
           * word such as `fix`. Once a separator is received it is committed
           * reserved syntax and the same input is invalid. */
          if (draft && can_append && keyword->kind == SHELL_KEYWORD_FI &&
              word_end == input_length) {
            draft->need = SHELL_SOURCE_NEEDS_COMMAND;
            draft->incomplete_at = (uint32_t)token.position;
            return SHELL_OK;
          }
          /* Keep the established lexical recovery contract for unmatched
           * if markers inside a raw case body. The draft itself remains
           * invalid; only diagnostic token collection uses this hint. */
          if (draft && frame && frame->case_phase == LIST_CASE_BODY)
            draft->case_reserved_recovery = true;
          return list_invalid_at(draft, token.position);
        }
        if (keyword->kind == SHELL_KEYWORD_FI) {
          state =
              shell_list_state_after_compound(&groups[--group_count].parent);
          continue;
        }
        frame->if_role =
            keyword->kind == SHELL_KEYWORD_THEN   ? SHELL_RANGE_ROLE_THEN
            : keyword->kind == SHELL_KEYWORD_ELIF ? SHELL_RANGE_ROLE_CONDITION
                                                  : SHELL_RANGE_ROLE_ELSE;
        state = shell_list_state_initial();
        continue;
      }
    }

    if (draft && can_append && state.needs_stage && at_command &&
        !shell_source_keyword(input, input_length, token.position, NULL) &&
        control_pending_function_declarator(input, input_length, &token)) {
      draft->failure = SHELL_SOURCE_UNSUPPORTED;
      return list_invalid_at(draft, token.position);
    }

    if (draft && !literal_token && state.needs_stage &&
        !shell_token_type_is_redirection(token.type)) {
      size_t word_end;
      if (shell_source_keyword(input, input_length, token.position,
                               &word_end)) {
        if (word_end != input_length || !can_append) {
          draft->failure = SHELL_SOURCE_UNSUPPORTED;
          return list_invalid_at(draft, token.position);
        }
        draft->need = SHELL_SOURCE_NEEDS_COMMAND;
        draft->incomplete_at = (uint32_t)token.position;
        return SHELL_OK;
      }
    }
    /* Quoting prevents reserved-word recognition, not a WORD's function
     * declarator role. Keep quoted/escaped shorthand names unsupported just
     * like unquoted ones, rather than treating their () as an empty group. */
    if (draft && state.needs_stage && at_command &&
        control_token_starts_function_definition(&token, input, input_length)) {
      draft->failure = SHELL_SOURCE_UNSUPPORTED;
      return list_invalid_at(draft, token.position);
    }
    if (!shell_token_type_is_redirection(token.type) &&
        token.position >= state.word_end) {
      size_t word_end;
      /* Array-assignment tokens can have adjacent value fragments. Retain
       * their assignment role through the complete shell word. */
      if (!shell_tokenizer_word_end(input, input_length, &token, &word_end))
        /* Diagnostic tokenization may retain an unfinished word. Its
         * remaining fragments still consume one lexical role; completeness
         * belongs to the existing strict/draft validation boundaries. */
        word_end = input_length;
      state.word_end = word_end;
      if (!redirect_word && state.assignment_prefix_open) {
        shell_source_assignment_word_t assignment;
        bool assignment_word =
            token.type == SHELL_TOKEN_ARRAY_ASSIGNMENT ||
            shell_source_parse_scalar_assignment_word(
                input + token.position, word_end - token.position, &assignment);
        if (!assignment_word) {
          size_t declaration_end;
          state.declaration_operands =
              (token.type == SHELL_TOKEN_COMMAND ||
               token.type == SHELL_TOKEN_ARGUMENT) &&
              shell_source_plain_declaration_command(
                  input, input_length, token.position, &declaration_end) &&
              declaration_end == token.position + token.length;
          state.assignment_prefix_open = false;
        } else {
          state.assignment_word_seen = true;
        }
      }
    }
    /* Bash's lexical declaration-operand eligibility ends at a redirection.
     * A leading redirect still leaves the first command word pending. */
    if (shell_token_type_is_redirection(token.type))
      state.declaration_operands = false;
    bool was_needs_stage = state.needs_stage;
    state.needs_stage = false;
    state.pipeline_start = false;
    state.prefix = shell_pipeline_prefix_state_initial(false);
    state.may_end = false;
    if (!literal_token && shell_token_type_is_redirection(token.type)) {
      bool later_both_append =
          token.type == SHELL_TOKEN_REDIRECT_BOTH_APPEND && !was_needs_stage &&
          state.assignment_prefix_open && !state.assignment_word_seen;
      state.redirect_operand = full_redirection_consumes_next(&token);
      state.redirect_both_append_after_leading_redirect = later_both_append;
      state.redirect_operator_end = token.position + token.length;
    }
    state.after_group = false;
    state.group_redirect_operand = false;
    state.group_redirect_word_open = false;
    state.group_redirect_word_end = 0;
    state.group_redirect_operator_end = 0;
  }

  if (draft) {
    /* A pending document must not hide a separately proven grammar error in
     * a closed child. EOF may terminate its body, not a group or connector. */
    if (draft->heredoc_eof && !can_append &&
        (group_count || tokenizer.in_quotes || state.redirect_operand ||
         state.group_redirect_operand ||
         (saw_token && state.needs_stage && !state.may_end &&
          state.prefix.time_mode == SHELL_PIPE_TIME_NONE &&
          (state.prefix.negation_count == 0 ||
           end_context != SHELL_LIST_END_TOP_LEVEL))))
      return SHELL_EPARSE;
    /* A deferred document cannot supply a missing redirect operand. Check
     * a committed comment independently of the earlier recovery hint. */
    if (state.redirect_operand || state.group_redirect_operand) {
      size_t operator_end = state.redirect_operand
                                ? state.redirect_operator_end
                                : state.group_redirect_operator_end;
      size_t operand = shell_source_skip_inline_continuations(
          input, input_length, operator_end);
      if (operand < input_length && input[operand] == '#')
        return list_invalid_at(draft, operand);
    }
    /* A complete delimiter merely awaits the declaration's LF. Diagnose
     * missing grammar on that line before falling back to the document. */
    if (draft->need == SHELL_SOURCE_NEEDS_NONE ||
        (draft->need == SHELL_SOURCE_NEEDS_HEREDOC_HEADER &&
         draft->heredoc_eof && !tokenizer.heredoc_error &&
         (state.redirect_operand || state.group_redirect_operand))) {
      if (tokenizer.heredoc_error) {
        draft->need = SHELL_SOURCE_NEEDS_HEREDOC_HEADER;
        draft->incomplete_at = (uint32_t)last_position;
      } else if (tokenizer.in_quotes) {
        draft->need = SHELL_SOURCE_NEEDS_QUOTE;
        draft->incomplete_at = (uint32_t)last_position;
      } else if (state.redirect_operand || state.group_redirect_operand) {
        draft->need = SHELL_SOURCE_NEEDS_REDIRECT;
        draft->incomplete_at = (uint32_t)last_position;
      } else if (group_count) {
        draft->need = SHELL_SOURCE_NEEDS_GROUP;
        draft->incomplete_at = (uint32_t)groups[0].opening_position;
      } else if (saw_token && state.needs_stage && !state.may_end &&
                 state.prefix.time_mode == SHELL_PIPE_TIME_NONE) {
        if (state.prefix.negation_count != 0 &&
            (end_context == SHELL_LIST_END_RECEIVED ||
             end_context == SHELL_LIST_END_TOP_LEVEL)) {
          draft->failure = SHELL_SOURCE_UNSUPPORTED;
          return SHELL_EPARSE;
        }
        draft->need = SHELL_SOURCE_NEEDS_COMMAND;
        draft->incomplete_at = (uint32_t)last_position;
      }
    }
    return SHELL_OK;
  }
  /* An unclosed brace group is a syntax error even for the tolerant lexical
   * API, unlike an incomplete parenthesized prefix, which diagnostics keep. */
  if (tokenizer.brace_group_depth != 0)
    return SHELL_EPARSE;
  if (require_complete &&
      (group_count != 0 || tokenizer.in_quotes ||
       tokenizer.unfinished_pattern || tokenizer.in_subshell ||
       tokenizer.paren_depth != 0 || tokenizer.brace_depth != 0 ||
       tokenizer.brace_group_depth != 0 || tokenizer.in_arithmetic ||
       tokenizer.in_conditional || tokenizer.conditional_invalid ||
       tokenizer.arith_depth != 0 || tokenizer.heredoc_error))
    return SHELL_EPARSE;
  /* The lexical API intentionally retains incomplete parenthesized prefixes
   * for diagnostics. Strict semantic callers reject them at this boundary. */
  if (!saw_token || group_count != 0)
    return SHELL_OK;
  if (state.redirect_operand || state.group_redirect_operand)
    return SHELL_EPARSE;
  if (!state.needs_stage || state.may_end)
    return SHELL_OK;
  return end_context == SHELL_LIST_END_TOP_LEVEL &&
                 state.prefix.time_mode != SHELL_PIPE_TIME_NONE
             ? SHELL_OK
             : SHELL_EPARSE;
}

static SHELL_NONNULL(1) shell_error_t shell_tokenizer_list_syntax_status_body(
    const char *input, size_t input_length,
    shell_list_end_context_t end_context, size_t nesting_depth,
    bool require_complete, shell_source_draft_state_t *draft, bool *parsed_case,
    shell_loop_spans_t *loops) {
  if (!draft) {
    shell_error_t error = shell_list_validate_substitutions(
        input, input_length, nesting_depth, require_complete, false,
        end_context, loops, require_complete ? NULL : parsed_case);
    if (error != SHELL_OK)
      return error;
  }

  if (!draft && !full_redirect_operands_have_inline_boundaries(
                    input, input_length, false))
    return SHELL_EPARSE;
  /* The diagnostic tokenizer still retains ranges for unsupported control
   * compounds. In strict mode the list grammar reads case clauses itself. */
  /* Drafts classify reserved words in the walk below: received EOF can still
   * extend `if` to `ifx`, whereas a closed child has a committed final word. */
  shell_control_syntax_t control =
      draft ? SHELL_CONTROL_SYNTAX_NONE
            : control_syntax_scan_impl(input, input_length, require_complete,
                                       require_complete ? parsed_case : NULL);
  if (control == SHELL_CONTROL_SYNTAX_INVALID)
    return SHELL_EPARSE;
  if (control != SHELL_CONTROL_SYNTAX_NONE) {
    if (require_complete)
      return control == SHELL_CONTROL_SYNTAX_COMPLETE ? SHELL_OK : SHELL_EPARSE;
    shell_source_draft_state_t diagnostic = {0};
    shell_error_t error = shell_tokenizer_list_syntax_walk(
        input, input_length, SHELL_LIST_END_RECEIVED, nesting_depth, false,
        false, &diagnostic, NULL);
    if (error == SHELL_ETRUNC || diagnostic.failure == SHELL_SOURCE_TRUNCATED)
      return SHELL_ETRUNC;
    if (diagnostic.failure == SHELL_SOURCE_UNSUPPORTED ||
        (error == SHELL_OK && diagnostic.need != SHELL_SOURCE_NEEDS_NONE))
      return shell_list_validate_substitutions(input, input_length,
                                               nesting_depth, false, true,
                                               end_context, NULL, NULL);
    return diagnostic.case_reserved_recovery &&
                   !diagnostic_recovery_case_rejected(input, input_length,
                                                      diagnostic.invalid_at)
               ? SHELL_OK
               : error;
  }
  /* The inline-boundary preflight rejects a group as a redirect operand;
   * the list walk below rejects a group after a completed simple stage,
   * including a redirect-only stage. No separate prefix census is needed.
   * The preflight already inspected conditional and arithmetic operands.
   * Descending again from the large list/group frame repeats the entire
   * nested validation and can exhaust the application stack. Only the draft
   * grammar walk has not run that preflight. */
  return shell_tokenizer_list_syntax_walk(input, input_length, end_context,
                                          nesting_depth, require_complete,
                                          draft != NULL, draft, parsed_case);
}

static shell_error_t shell_tokenizer_list_syntax_status_one(
    const char *input, size_t input_length,
    shell_list_end_context_t end_context, size_t nesting_depth,
    bool require_complete, bool *parsed_case, shell_loop_spans_t *loops) {
  if (!input)
    return SHELL_EPARSE;
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shellsplit_test_metadata_charge(SHELLSPLIT_TEST_WORK_SYNTAX_BODIES);
#endif
  shell_source_scope_t previous = shell_source_scope_begin(input, input_length);
  shell_error_t error = shell_tokenizer_list_syntax_status_body(
      input, input_length, end_context, nesting_depth, require_complete, NULL,
      parsed_case, loops);
  shell_source_scope_end(previous);
  return error;
}

/* Validation tasks discovered while walking one body run before its later
 * siblings. This preserves the former depth-first error order without using
 * the native call stack for nested command and process substitutions.
 *
 * A parent finishes its scan before any child runs. Each child still runs on
 * the limits a depth-first walk would have given it: the work up to its queue
 * point, without the later scan of its parent and ancestors. A child's syntax
 * error therefore keeps its place ahead of a limit that later scan reaches,
 * the child's own scan stops where a depth-first walk's would, and the walk
 * leaves behind the limits of the point where it stops.
 *
 * A task record is a record, not a frame. A body's draft collector and the
 * walks inside it queue tasks from within their own frames and then rewind
 * past them, so the records live in record storage, which no rewind
 * releases, until the outermost walk ends. */
static shell_error_t shell_list_validation_run(
    const char *input, size_t length, shell_list_end_context_t end_context,
    size_t depth, bool require_complete, bool *parsed_case,
    shell_loop_spans_t *loops, shell_list_validation_kind_t kind) {
  shell_source_stack_mark_t mark = shell_source_stack_mark();
  shell_source_record_mark_t records = shell_source_record_walk();
  shell_source_limits_t limits = shell_source_limits_save();
  shell_list_validation_task_t root = {
      .input = input,
      .length = length,
      .depth = depth,
      .end_context = end_context,
      .loops = loops,
      .parsed_case = parsed_case,
      .kind = kind,
      .require_complete = require_complete,
      .queued = limits,
      .order = 1,
  };
  shell_list_validation_task_t *pending = &root;
  shell_list_validation_work_t work = {
      .previous = shell_list_validation_work,
      .queued = 1,
  };
  shell_list_validation_work = &work;
  size_t budget = limits.work_remaining;
  /* Work of every body run so far on the depth-first walk this order keeps.
   * A body's `later` is the only part of it that follows a queued child. */
  size_t used = 0;
  /* Queue order of the first body whose scan exhausted the budget, 0 while
   * none has. A depth-first walk stops inside that body, after every task
   * queued before it. */
  size_t stop_order = 0;
  /* The walk's limits where no queued child precedes it: the limits every body
   * reached, and the work of all of them. */
  shell_source_limits_t walk = limits;
  shell_error_t error = SHELL_OK;
  while (pending) {
    shell_list_validation_task_t *record = pending;
    shell_list_validation_task_t task = *record;
    pending = task.next;
    record->next = work.free_tasks;
    work.free_tasks = record;
    work.discovered_head = work.discovered_tail = NULL;
    /* Work and limits before this task on the depth-first walk. */
    size_t before = used - task.later;
    bool exhausted = task.queued.work_exhausted || task.order < stop_order ||
                     before > budget;
    shell_source_limits_t start = task.queued;
    start.work_remaining = exhausted ? 0 : budget - before;
    start.work_exhausted = exhausted;
    start.limits = walk.limits & (unsigned char)~task.later_limits;
    shell_source_limits_restore(start);
    shell_source_limits_t after;
    if (task.kind == SHELL_LIST_VALIDATE_ERROR) {
      /* A depth-first walk would have exhausted the budget before the
       * parent's scan reached its failure. The walk stops at the failure. */
      error = exhausted ? SHELL_ETRUNC : task.error;
      walk = start;
      break;
    }
    if (task.kind == SHELL_LIST_VALIDATE_RECEIVED_CHILD)
      error = shell_tokenizer_received_child_fallback_one(
          task.input, task.length, task.depth);
    else
      error = shell_tokenizer_list_syntax_status_one(
          task.input, task.length, task.end_context, task.depth,
          task.require_complete, task.parsed_case, task.loops);
    after = shell_source_limits_save();
    walk.limits |= after.limits;
    /* What this body scanned, and the limits it reached, after queueing a
     * child follow that child's own scan on a depth-first walk. */
    for (shell_list_validation_task_t *child = work.discovered_head; child;
         child = child->next) {
      /* An exhausted scan did at least all that remained at the queue point. */
      size_t scanned_after =
          after.work_exhausted
              ? child->queued.work_remaining + 1
              : child->queued.work_remaining - after.work_remaining;
      child->later += task.later + scanned_after;
      child->later_limits |=
          task.later_limits |
          (unsigned char)(after.limits & ~child->queued.limits);
    }
    if (after.work_exhausted) {
      used += start.work_remaining + 1;
      if (!stop_order || task.order < stop_order)
        stop_order = task.order;
    } else
      used += start.work_remaining - after.work_remaining;
    walk.work_remaining = used > budget ? 0 : budget - used;
    walk.work_exhausted = used > budget;
    if (error != SHELL_OK && work.discovered_tail) {
      shell_list_validation_task_t *failure = work.free_tasks;
      if (failure)
        work.free_tasks = failure->next;
      else
        failure = shell_source_record_push(
            sizeof(*failure), _Alignof(shell_list_validation_task_t));
      if (!failure) {
        /* The body's error waits behind its discovered siblings, so without
         * the marker only the allocation failure itself can be reported. */
        error = SHELL_ENOMEM;
        break;
      }
      /* The record keeps the body's own depth-first position: what its
       * ancestors did after queueing it follows its failure as well. */
      *failure =
          (shell_list_validation_task_t){.error = error,
                                         .kind = SHELL_LIST_VALIDATE_ERROR,
                                         .queued = task.queued,
                                         .later = task.later,
                                         .order = task.order,
                                         .later_limits = task.later_limits};
      work.discovered_tail->next = failure;
      work.discovered_tail = failure;
      error = SHELL_OK;
    }
    if (error != SHELL_OK) {
      /* The walk stops inside this body, on the limits it reached. */
      walk = after;
      break;
    }
    if (work.discovered_tail) {
      work.discovered_tail->next = pending;
      pending = work.discovered_head;
    }
  }
  shell_list_validation_work = work.previous;
  shell_source_record_release(records);
  shell_source_stack_rewind(mark);
  shell_source_limits_restore(walk);
  return shell_source_allocation_failed() ? SHELL_ENOMEM : error;
}

static shell_error_t shell_tokenizer_list_syntax_status_impl(
    const char *input, size_t input_length,
    shell_list_end_context_t end_context, size_t nesting_depth,
    bool require_complete, bool *parsed_case, shell_loop_spans_t *loops) {
  return shell_list_validation_run(input, input_length, end_context,
                                   nesting_depth, require_complete, parsed_case,
                                   loops, SHELL_LIST_VALIDATE_SYNTAX);
}

shell_source_status_t
shell_source_draft_grammar(const char *source, size_t length,
                           shell_source_draft_end_t end_context,
                           shell_source_draft_state_t *result) {
  shell_source_scope_t previous = shell_source_scope_begin(source, length);
  shell_error_t error = shell_tokenizer_list_syntax_status_body(
      source, length,
      end_context == SHELL_SOURCE_END_RECEIVED ? SHELL_LIST_END_RECEIVED
      : end_context == SHELL_SOURCE_END_OPEN_CHILD
          ? SHELL_LIST_END_RECEIVED_CHILD
      : end_context == SHELL_SOURCE_END_BACKTICK ? SHELL_LIST_END_TOP_LEVEL
                                                 : SHELL_LIST_END_PARENTHESIZED,
      0, false, result, NULL, NULL);
  shell_source_scope_end(previous);
  if (error == SHELL_ETRUNC || error == SHELL_ENOMEM ||
      shell_source_resource_error() != SHELL_OK)
    return SHELL_SOURCE_TRUNCATED;
  if (error != SHELL_OK)
    return result->failure == SHELL_SOURCE_COMPLETE ? SHELL_SOURCE_INVALID
                                                    : result->failure;
  return result->need == SHELL_SOURCE_NEEDS_NONE ? SHELL_SOURCE_COMPLETE
                                                 : SHELL_SOURCE_INCOMPLETE;
}

/* Preserve resource exhaustion across nested validation. Boolean adapters
 * below deliberately discard the distinction for bounded acceptance queries. */
static shell_error_t tokenizer_syntax_status(const char *input,
                                             size_t input_length,
                                             bool require_complete,
                                             bool *parsed_case,
                                             shell_loop_spans_t *loops) {
  SHELL_SOURCE_INLINE_STORAGE(inline_storage);

  SHELL_SOURCE_OPERATION_BEGIN(inline_storage, input ? input : "",
                               input_length);
  shell_error_t error = SHELL_EPARSE;
  if (input) {
    shell_source_status_t bytes =
        shell_source_bytes_status(input, input_length);
    if (bytes == SHELL_SOURCE_TRUNCATED)
      error = SHELL_ETRUNC;
    else if (bytes == SHELL_SOURCE_COMPLETE)
      error = shell_tokenizer_list_syntax_status_impl(
          input, input_length, SHELL_LIST_END_TOP_LEVEL, 0, require_complete,
          parsed_case, loops);
  }
  shell_error_t resource = shell_source_resource_error();
  shell_source_operation_end();
  return resource == SHELL_OK ? error : resource;
}

shell_error_t shell_tokenizer_syntax_status(const char *input,
                                            size_t input_length,
                                            bool require_complete) {
  return tokenizer_syntax_status(input, input_length, require_complete, NULL,
                                 NULL);
}

shell_error_t shell_tokenizer_loop_spans(const char *input, size_t input_length,
                                         shell_loop_span_t *spans,
                                         size_t capacity, size_t *count) {
  shell_loop_spans_t lists = {.spans = spans, .capacity = capacity};
  shell_error_t error =
      tokenizer_syntax_status(input, input_length, true, NULL, &lists);
  *count = error == SHELL_OK ? lists.count : 0;
  return error;
}

shell_error_t shell_tokenizer_analysis_spans(
    const char *input, size_t input_length, shell_loop_span_t *spans,
    size_t capacity, size_t *count, bool *has_heredoc, bool collect_cases) {
  shell_loop_spans_t lists = {.spans = spans,
                              .capacity = capacity,
                              .analysis = true,
                              .collect_cases = collect_cases};
  shell_error_t error =
      tokenizer_syntax_status(input, input_length, true, NULL, &lists);
  *count = error == SHELL_OK ? lists.count : 0;
  *has_heredoc = error == SHELL_OK && lists.has_heredoc;
  return error;
}

shell_error_t shell_tokenizer_activation_spans(const char *input, size_t length,
                                               shell_loop_span_t *spans,
                                               size_t capacity, size_t *count,
                                               bool *doc) {
  shell_loop_spans_t lists = {.spans = spans,
                              .capacity = capacity,
                              .analysis = true,
                              .collect_cases = true,
                              .collect_children = true};
  shell_error_t err =
      tokenizer_syntax_status(input, length, true, NULL, &lists);
  *count = err == SHELL_OK ? lists.count : 0;
  *doc = err == SHELL_OK && lists.has_heredoc;
  return err;
}
bool shell_tokenizer_list_syntax_valid(const char *input, size_t input_length) {
  return shell_tokenizer_syntax_status(input, input_length, false) == SHELL_OK;
}

bool shell_tokenizer_complete_syntax_valid(const char *input,
                                           size_t input_length) {
  return shell_tokenizer_syntax_status(input, input_length, true) == SHELL_OK;
}

/* Project shared parser failures into the allocating tokenizer's status
 * domain. Direct allocation failures are already reported by its callers. */
static shell_tokenize_status_t tokenizer_resource_status(void) {
  shell_error_t resource = shell_source_resource_error();
  return resource == SHELL_ENOMEM   ? SHELL_TOKENIZE_ENOMEM
         : resource == SHELL_ETRUNC ? SHELL_TOKENIZE_EOVERFLOW
                                    : SHELL_TOKENIZE_OK;
}

/* The census is a reservation hint. Grow geometrically on underestimates
 * rather than copying all previous records for each extra slot. Every slot
 * remains initialized so all failure paths can release owned token buffers. */
static SHELL_NONNULL(1, 2) shell_tokenize_status_t
    full_commands_grow(shell_command_t **commands, size_t *capacity) {
  size_t maximum = SIZE_MAX / sizeof(**commands);
  if (*capacity == maximum)
    return SHELL_TOKENIZE_EOVERFLOW;
  size_t next = *capacity <= maximum / 2 ? *capacity * 2 : maximum;
  shell_command_t *grown = realloc(*commands, next * sizeof(**commands));
  if (!grown)
    return SHELL_TOKENIZE_ENOMEM;
  *commands = grown;
  *capacity = next;
  return SHELL_TOKENIZE_OK;
}

/* The reattachment path derives the minimum capacity of an existing token
 * buffer from this same initial size and doubling rule. */
enum { FULL_INITIAL_TOKEN_CAPACITY = 16 };

/* Start a successor before retaining any of its syntax or words. The counting
 * pass is only a reservation hint: diagnostic group records can require an
 * additional slot. Allocate before advancing so failure leaves every owned
 * token buffer reachable through the existing records. */
static SHELL_NONNULL(1, 2, 3, 4) shell_tokenize_status_t
    full_commands_start_record(shell_command_t **commands, size_t *capacity,
                               size_t *index,
                               const shell_tokenizer_state_t *state,
                               size_t start, uint32_t negation_count,
                               shell_pipeline_time_mode_t time_mode) {
  /* Lookahead and feature scans in the fill pass can exhaust source work
   * after the iterator emitted a token. Do not allocate a successor then. */
  shell_tokenize_status_t resource = tokenizer_resource_status();
  if (resource != SHELL_TOKENIZE_OK)
    return resource;
  shell_token_t *tokens = malloc(FULL_INITIAL_TOKEN_CAPACITY * sizeof(*tokens));
  if (!tokens)
    return SHELL_TOKENIZE_ENOMEM;
  if (*index + 1 >= *capacity) {
    shell_tokenize_status_t status = full_commands_grow(commands, capacity);
    if (status != SHELL_TOKENIZE_OK) {
      free(tokens);
      return status;
    }
  }
  shell_command_t *command = &(*commands)[++*index];
  size_t group_depth = shell_tokenizer_group_depth(state);
  *command = (shell_command_t){
      .tokens = tokens,
      .start_pos = start,
      .end_pos = start,
      .group_depth = group_depth,
      .group_kinds = state->group_kinds,
      .has_groups = group_depth != 0,
      .pipeline_negation_count = negation_count,
      .pipeline_negated = (negation_count & UINT32_C(1)) != 0,
      .pipeline_time_mode = time_mode,
  };
  return SHELL_TOKENIZE_OK;
}

/* The complete case projection is needed only after a semantic finding.
 * Do not retain its fixed-capacity result during ordinary nested syntax
 * validation, particularly the received-child recovery walk. */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static SHELL_NONNULL(1) shell_tokenize_status_t
    full_semantic_preflight_status(const char *input, size_t input_length,
                                   shell_semantic_preflight_t preflight,
                                   shell_tokenize_details_t *details) {
  shell_parse_result_t parsed;
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  shell_error_t error = shell_parse_fast(input, input_length, &strict, &parsed);
  if (error == SHELL_ENOMEM)
    return SHELL_TOKENIZE_ENOMEM;
  if (error == SHELL_ETRUNC)
    return preflight == SHELL_SEMANTIC_PREFLIGHT_UNSUPPORTED
               ? SHELL_TOKENIZE_EPARSE
               : SHELL_TOKENIZE_EOVERFLOW;
  if (error != SHELL_OK)
    return SHELL_TOKENIZE_EPARSE;
  shell_semantic_result_t finding =
      shell_tokenizer_parsed_semantics(input, input_length, &parsed);
  if (details)
    details->unmodeled = finding == SHELL_SEMANTIC_UNMODELED;
  return finding == SHELL_SEMANTIC_OK ? SHELL_TOKENIZE_OK
                                      : SHELL_TOKENIZE_EPARSE;
}

/* Required output storage and a borrowed input span are caller preconditions.
 * This boundary still validates the external byte domain and list grammar. */
static SHELL_NONNULL(1, 3, 4) shell_tokenize_status_t
    shell_tokenize_commands_impl(const char *input, size_t input_length,
                                 shell_command_t **commands,
                                 size_t *command_count, bool allow_initial_time,
                                 bool require_complete, bool reject_unsupported,
                                 shell_tokenize_details_t *details,
                                 bool *semantic_rejected) {
  *commands = NULL;
  *command_count = 0;
  if (semantic_rejected)
    *semantic_rejected = false;
  shell_source_status_t bytes = shell_source_bytes_status(input, input_length);
  if (bytes != SHELL_SOURCE_COMPLETE)
    return bytes == SHELL_SOURCE_TRUNCATED ? SHELL_TOKENIZE_EOVERFLOW
                                           : SHELL_TOKENIZE_EINPUT;
  bool structure_case = false;
  /* Inspect semantics before the bounded grammar walk. The latter can exhaust
   * the source-operation budget, at which point a later semantic pass cannot
   * prove unsupported syntax that lies beyond the retained prefix. */
  shell_semantic_preflight_t preflight =
      reject_unsupported
          ? shell_tokenizer_semantic_preflight(input, input_length)
          : SHELL_SEMANTIC_PREFLIGHT_NO_FINDING;
  if (semantic_rejected)
    *semantic_rejected = preflight == SHELL_SEMANTIC_PREFLIGHT_UNSUPPORTED;
  shell_error_t syntax;
  if (reject_unsupported) {
    syntax =
        shell_tokenizer_syntax_status(input, input_length, require_complete);
  } else {
    /* Use the complete list grammar for structural records. The diagnostic
     * boundary still accepts received prefixes that the strict walk rejects. */
    syntax = tokenizer_syntax_status(input, input_length, true, &structure_case,
                                     NULL);
    if (syntax == SHELL_EPARSE) {
      structure_case = false;
      syntax = tokenizer_syntax_status(input, input_length, false,
                                       &structure_case, NULL);
    }
  }
  if (syntax != SHELL_OK) {
    if (syntax == SHELL_ENOMEM)
      return SHELL_TOKENIZE_ENOMEM;
    /* A fixed-range syntax walk can stop before later unsupported semantics.
     * Unsupported source is a semantic rejection, not an arithmetic overflow;
     * preserve that classification even when grammar metadata hit capacity. */
    if (preflight == SHELL_SEMANTIC_PREFLIGHT_UNSUPPORTED &&
        syntax == SHELL_ETRUNC)
      return SHELL_TOKENIZE_EPARSE;
    return syntax == SHELL_ETRUNC ? SHELL_TOKENIZE_EOVERFLOW
                                  : SHELL_TOKENIZE_EPARSE;
  }
  if (preflight != SHELL_SEMANTIC_PREFLIGHT_NO_FINDING) {
    shell_tokenize_status_t status =
        full_semantic_preflight_status(input, input_length, preflight, details);
    if (status != SHELL_TOKENIZE_OK)
      return status;
    structure_case = true;
  }

  return shell_tokenize_prevalidated_commands(
      input, input_length, allow_initial_time, commands, command_count,
      structure_case, NULL, details ? &details->closed_group : NULL);
}

/* A complete word token may contain several expansion forms regardless of its
 * primary classification: a glob can embed a variable, and a quoted argument
 * can embed a substitution. Heredoc delimiters and bodies are not words here;
 * a delimiter is never expanded. */
static bool token_is_expandable_word(shell_token_type_t type) {
  return type == SHELL_TOKEN_COMMAND || type == SHELL_TOKEN_ARGUMENT ||
         type == SHELL_TOKEN_GLOB || type == SHELL_TOKEN_EXTGLOB ||
         type == SHELL_TOKEN_ARRAY_ASSIGNMENT || type == SHELL_TOKEN_VARIABLE ||
         type == SHELL_TOKEN_VARIABLE_QUOTED || type == SHELL_TOKEN_ARITHMETIC;
}

/* Shared bit projections for executable children, compound arrays and
 * deferred document bodies. Active extglobs count as pathname patterns here;
 * literal conditional pattern syntax is excluded by the active-body walk. */
#define FULL_CONTROL_FEATURES                                                  \
  (SHELL_FEAT_LOOPS | SHELL_FEAT_CONDITIONALS | SHELL_FEAT_IF | SHELL_FEAT_CASE)

static SHELL_NONNULL(1) void note_command_features(shell_command_t *command,
                                                   uint32_t features) {
  command->has_subshells |= (features & SHELL_FEAT_SUBSHELL) != 0;
  command->has_variables |= (features & SHELL_FEAT_VARS) != 0;
  command->has_arithmetic |= (features & SHELL_FEAT_ARITH) != 0;
  command->has_globs |=
      (features & (SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB)) != 0;
  command->has_background |= (features & SHELL_FEAT_BACKGROUND) != 0;
  command->has_groups |= (features & SHELL_FEAT_GROUP) != 0;
}

/* Scan the quote-aware expansions of text[0..length) in the given scope and
 * collect their features. Report executable child features as found. For
 * heredoc bodies, retain variables and arithmetic already scanned before an
 * incomplete expansion. For ordinary words, require a complete scan before
 * reporting those flags. Returns whether the scan completed. text spans length
 * bytes; features starts zeroed. */
static SHELL_NONNULL(1, 3) bool scan_expansion_features(
    const char *text, size_t length, uint32_t *features,
    shell_source_expansion_scope_t scope) {
  shell_source_substitution_scan_t scan = {
      .scope = scope, .diagnostic_opaque_ansi_operand = true};
  size_t start, after;
  shell_source_substitution_kind_t kind;
  shell_source_scan_status_t status;
  while ((status = shell_source_next_executable_substitution(
              text, length, &scan, &start, &after, &kind)) ==
         SHELL_SOURCE_SCAN_FOUND) {
    if (kind == SHELL_SOURCE_SUBST_COMMAND ||
        kind == SHELL_SOURCE_SUBST_BACKTICK)
      *features |= SHELL_FEAT_SUBSHELL;
    size_t body, body_length;
    if (!shell_source_executable_body_span(text, length, start, after, kind,
                                           &body, &body_length))
      return false;
    if (body_length) {
      *features |=
          shell_tokenizer_active_body_features(text + body, body_length);
    }
  }
  if (status == SHELL_SOURCE_SCAN_DONE ||
      (scope.heredoc && status == SHELL_SOURCE_SCAN_INCOMPLETE)) {
    if (scan.has_variables || scan.has_arithmetic_variables)
      *features |= SHELL_FEAT_VARS;
    if (scan.has_arithmetic)
      *features |= SHELL_FEAT_ARITH;
  }
  return status == SHELL_SOURCE_SCAN_DONE;
}

/* Record the quote-aware expansions inside one word token. An arithmetic
 * body is scanned in arithmetic scope: its bare names are variables. */
static SHELL_NONNULL(1, 2, 5) bool note_expansions(shell_command_t *command,
                                                   const char *text,
                                                   size_t length,
                                                   bool arithmetic_body,
                                                   uint32_t *controls) {
  uint32_t features = 0;
  bool complete = scan_expansion_features(
      text, length, &features,
      (shell_source_expansion_scope_t){.arithmetic_scope = arithmetic_body,
                                       .suppress_process = arithmetic_body});
  note_command_features(command, features);
  *controls |= features & FULL_CONTROL_FEATURES;
  return complete;
}

static SHELL_NONNULL(1, 2,
                     3) void note_word_expansions(shell_command_t *command,
                                                  const shell_token_t *token,
                                                  uint32_t *controls) {
  if (token->type == SHELL_TOKEN_ARRAY_ASSIGNMENT &&
      shell_source_array_assignment_is_compound(token->start, token->length)) {
    /* The fast lexical projection already distinguishes array element words,
     * indices, comments and executable children. Do not rescan this token as
     * a single word: that would give comments quote and expansion semantics. */
    uint32_t features =
        shell_tokenizer_active_body_features(token->start, token->length);
    note_command_features(command, features);
    *controls |= features & FULL_CONTROL_FEATURES;
    return;
  }
  if (note_expansions(command, token->start, token->length, false, controls))
    command->has_variables |= shell_tokenizer_token_has_variable(token);
}

/* Loop keywords remain in the diagnostic token records, unlike if/case
 * structure. Replay the forward lexical roles once across those records;
 * neither an ordinary argument named "do" nor a quoted "while" opens a
 * command prefix. No semantic support for loops is implied. */
typedef struct {
  shell_tokenizer_state_t state;
  shell_tokenizer_case_cursor_t cases;
  shell_token_t token;
  bool ready, exhausted;
} pathname_loop_cursor_t;

/* Loop introducers remain diagnostic words, but the following command
 * starts a fresh list and must not inherit their argv or pipeline role. */
static SHELL_NONNULL(1, 2) bool full_loop_introducer(
    const shell_tokenizer_state_t *state, const shell_token_t *token) {
  if (!state->lexical_command_position || state->loop_depth <= 0 ||
      !control_token_is_word(token) ||
      (token->start[0] != 'w' && token->start[0] != 'u' &&
       token->start[0] != 'd'))
    return false;
  size_t after;
  const shell_keyword_t *keyword = shell_source_keyword(
      state->input, state->length, token->position, &after);
  return keyword && after == token->position + token->length &&
         (keyword->kind == SHELL_KEYWORD_WHILE ||
          keyword->kind == SHELL_KEYWORD_UNTIL ||
          keyword->kind == SHELL_KEYWORD_DO);
}

static SHELL_NONNULL(2) bool pathname_loop_introducer(
    pathname_loop_cursor_t *cursor, const shell_lex_word_view_t *word) {
  if (!cursor || cursor->exhausted ||
      (cursor->state.lexical_case_phase != LEXICAL_PENDING_COPROC_BODY &&
       word->span.start[0] != 'w' && word->span.start[0] != 'u' &&
       word->span.start[0] != 'd' && word->span.start[0] != 'c'))
    return false;
  while (!cursor->ready || cursor->token.position < word->span.position) {
    shell_tokenizer_case_words_t skipped = {0};
    if (!shell_tokenizer_next_case_structured(&cursor->state, &cursor->cases,
                                              &cursor->token, &skipped)) {
      cursor->exhausted = true;
      return false;
    }
    cursor->ready = true;
  }
  if (cursor->token.position != word->span.position ||
      cursor->token.length != word->span.length)
    return false;
  /* An indexed operand can keep the coproc phase alive past the body
   * command name. Restore command position after the introducer, but do
   * not reset declaration-operand roles at the indexed argument itself. */
  if ((cursor->state.lexical_case_phase == LEXICAL_PENDING_COPROC_BODY ||
       (cursor->state.lexical_case_phase ==
            LEXICAL_PENDING_COPROC_INDEXED_ARGUMENT &&
        token_is_plain_word(cursor->state.input, cursor->state.length,
                            &cursor->token, "coproc"))) &&
      cursor->token.position < cursor->state.lexical_case_data_end)
    return true;
  return full_loop_introducer(&cursor->state, &cursor->token);
}

/* Pathname expansion depends on the complete word's grammar role. */
static SHELL_NONNULL(1) void note_pathname_features(
    shell_command_t *command, pathname_loop_cursor_t *loop_cursor) {
  shell_lex_word_iterator_t words;
  shell_lex_word_iterator_init(&words, command);
  shell_lex_word_view_t word;
  bool here_string = false;
  while (!command->has_globs && shell_source_resource_error() == SHELL_OK &&
         shell_lex_word_next(&words, &word)) {
    if (word.role == SHELL_LEX_ROLE_SYNTAX) {
      here_string = word.span.type == SHELL_TOKEN_HERESTRING;
      continue;
    }
    if (pathname_loop_introducer(loop_cursor, &word)) {
      words.prefix_open = true;
      words.declaration_operands = false;
      words.redirect_pending = false;
      /* The WORD preceding a coprocess declaration may itself contain
       * patterns. Restore the next word's role without hiding this one. */
    }
    if (shell_lex_word_suppresses_pathname(&word) ||
        (here_string && word.role == SHELL_LEX_ROLE_REDIRECT_OPERAND))
      continue;
    const uint64_t patterns = (UINT64_C(1) << SHELL_TOKEN_GLOB) |
                              (UINT64_C(1) << SHELL_TOKEN_EXTGLOB);
    command->has_globs =
        (word.fragment_kinds & patterns) != 0 ||
        (word.after > word.first + 1 &&
         word.span.type != SHELL_TOKEN_ARRAY_ASSIGNMENT &&
         shell_source_word_has_glob(word.span.start, word.span.length)) ||
        shell_source_word_has_parameter_value_glob(word.span.start,
                                                   word.span.length);
  }
}

/* Compound-owned words may be omitted from ordinary argv metadata, but
 * not from sequence controls. */
static SHELL_NONNULL(1) uint32_t
    word_control_features(const char *text, size_t length) {
  uint32_t features = 0;
  (void)scan_expansion_features(text, length, &features,
                                (shell_source_expansion_scope_t){0});
  return features & FULL_CONTROL_FEATURES;
}

/* Diagnostic recovery keeps reserved words inside an unfinished case body as
 * command data unless an `if` opened inside that case owns them. Remember the
 * lexical `if` depth at each case opener so an enclosing `if` cannot claim
 * them. */
typedef struct {
  int case_entry_if_depths[SHELL_MAX_GROUPS];
  size_t case_count;
  int if_depth_before;
} full_if_keyword_context_t;

static SHELL_NONNULL(1) bool full_if_keyword_context_advance(
    full_if_keyword_context_t *context, int case_depth_before,
    int case_depth_after, int if_depth_before) {
  while (case_depth_before < case_depth_after) {
    if (context->case_count == SHELL_MAX_GROUPS)
      return false;
    context->case_entry_if_depths[context->case_count++] = if_depth_before;
    case_depth_before++;
  }
  while (case_depth_before > case_depth_after) {
    context->case_count--;
    case_depth_before--;
  }
  context->if_depth_before = if_depth_before;
  return true;
}

/* At command position the words of an `if` are structure, not command words:
 * `if` and `fi` open and close a group like `{` and `}`, and `then`, `elif`
 * and `else` start the next list as a separator does. Rewrites such a token
 * to the syntax it stands for (a group delimiter, or a separator already
 * implied by the list before it) and returns whether it is one of those
 * separator words, which the caller skips. */
static SHELL_NONNULL(1, 3, 4, 5) bool full_if_keyword_syntax(
    const char *input, size_t input_length, shell_token_t *token,
    shell_tokenizer_state_t *state, const full_if_keyword_context_t *context) {
  size_t after;
  const shell_keyword_t *keyword;
  if (!control_token_is_word(token) ||
      !(keyword = shell_source_keyword(input, input_length, token->position,
                                       &after)) ||
      after != token->position + token->length)
    return false;
  switch (keyword->kind) {
  case SHELL_KEYWORD_IF:
    /* The list is a group like a brace group: its words lie one level deeper
     * and the opener already reports the new context. */
    token->type = SHELL_TOKEN_GROUP_START;
    if (!lexical_depth_push(&state->if_group_depth))
      return false;
    state->group_kinds |= SHELL_GROUP_IF;
    shell_token_set_group_context(token, shell_tokenizer_group_depth(state),
                                  state->group_kinds);
    return false;
  case SHELL_KEYWORD_FI:
    /* The closer still reports the context it closes. */
    token->type = SHELL_TOKEN_GROUP_END;
    shell_token_set_group_context(token, shell_tokenizer_group_depth(state),
                                  state->group_kinds);
    if (state->if_group_depth > 0 && --state->if_group_depth == 0)
      state->group_kinds &= (uint8_t)~SHELL_GROUP_IF;
    return false;
  case SHELL_KEYWORD_THEN:
  case SHELL_KEYWORD_ELIF:
  case SHELL_KEYWORD_ELSE:
    return state->if_group_depth != 0 &&
           (context->case_count == 0 ||
            context->if_depth_before >
                context->case_entry_if_depths[context->case_count - 1]);
  default:
    return false;
  }
}

/* The expansion features of each expandable heredoc body of one declaration
 * line, in declaration order. A quoted delimiter leaves its entry empty.
 * An unfinished document contributes only confirmed body bytes. The bodies
 * are data for the list grammar, so their features reach the command that
 * declared them. */
typedef struct {
  uint32_t features[SHELL_SOURCE_MAX_PENDING_HEREDOCS];
  size_t count;
} heredoc_body_features_t;

static bool note_heredoc_body_features(const char *input, size_t body_start,
                                       size_t body_length,
                                       bool delimiter_quoted, void *context) {
  heredoc_body_features_t *notes = context;
  if (notes->count == SHELL_SOURCE_MAX_PENDING_HEREDOCS)
    return false;
  uint32_t features = 0;
  if (!delimiter_quoted)
    (void)scan_expansion_features(
        input + body_start, body_length, &features,
        (shell_source_expansion_scope_t){.heredoc = true,
                                         .suppress_process = true});
  notes->features[notes->count++] = features;
  return true;
}

/* Give reserved case syntax list roles. When requested, report the selector
 * and pattern spans skipped by this step in caller-zeroed words. */
bool shell_tokenizer_next_case_structured(shell_tokenizer_state_t *state,
                                          shell_tokenizer_case_cursor_t *cursor,
                                          shell_token_t *token,
                                          shell_tokenizer_case_words_t *words) {
  if (!cursor->enabled)
    return shell_tokenizer_next_unstructured(state, token);

  const char *input = state->input;
  size_t length = state->length;
  bool closing = false;
  cursor->case_terminator = false;
  if (cursor->arm_pending) {
    if (!case_arm_defers_document(state)) {
      size_t start = shell_source_skip_inline_continuations(input, length,
                                                            state->position);
      shell_source_case_arm_t arm;
      shell_source_case_arm_boundary_t boundary =
          shell_source_case_arm_boundary(input, length, start, &arm);
      if (boundary <= SHELL_SOURCE_CASE_ARM_INCOMPLETE) {
        if (words && boundary == SHELL_SOURCE_CASE_ARM_INCOMPLETE)
          words->patterns = (shell_tokenizer_case_word_span_t){
              arm.patterns_start, arm.end - arm.patterns_start};
        cursor->invalid = boundary == SHELL_SOURCE_CASE_ARM_UNFRAMED;
        cursor->failed = true;
        return false;
      }
      closing = boundary == SHELL_SOURCE_CASE_ARM_END;
      shell_tokenizer_case_boundary(state, arm.end, !closing);
      cursor->arm_pending = false;
      if (closing) {
        *token = (shell_token_t){.type = SHELL_TOKEN_GROUP_END,
                                 .start = input + arm.start,
                                 .length = arm.end - arm.start,
                                 .position = arm.start};
        shell_token_return_current_group_context(state, token);
      } else if (words) {
        words->header =
            (shell_tokenizer_case_word_span_t){arm.start, arm.end - arm.start};
        words->patterns = (shell_tokenizer_case_word_span_t){
            arm.patterns_start, arm.end - 1 - arm.patterns_start};
      }
    }
  }

  if (!closing) {
    bool at_command = state->lexical_command_position ||
                      shell_tokenizer_pending_command(state);
    bool after_compound = state->lexical_compound_end;
    if (!shell_tokenizer_next_unstructured(state, token))
      return false;
    if (at_command && token_is_plain_word(input, length, token, "case")) {
      shell_source_case_header_t header;
      size_t end = token->position + token->length;
      if (cursor->depth == SHELL_MAX_GROUPS) {
        shell_source_structural_fail();
        cursor->failed = true;
        return false;
      }
      shell_source_case_header_status_t status =
          shell_tokenizer_case_header(state, end, &header);
      if (words)
        words->selector = (shell_tokenizer_case_word_span_t){
            header.selector_start, header.selector_end - header.selector_start};
      if (status != SHELL_SOURCE_CASE_COMPLETE) {
        cursor->invalid = status == SHELL_SOURCE_CASE_INVALID;
        cursor->failed = true;
        return false;
      }
      if (cursor->selectors) {
        shell_tokenized_compound_events_t *selectors = cursor->selectors;
        if (selectors->count == SHELL_MAX_GROUPS) {
          shell_source_structural_fail();
          cursor->failed = true;
          return false;
        }
        selectors->items[selectors->count++] =
            (shell_tokenized_case_selector_t){
                token->position, header.selector_start, header.selector_end};
      }
      cursor->depth++;
      cursor->saw_case = cursor->arm_pending = true;
      token->type = SHELL_TOKEN_GROUP_START;
      shell_tokenizer_case_boundary(state, header.end, true);
    } else if (cursor->depth) {
      if ((at_command || after_compound) &&
          token_is_plain_word(input, length, token, "esac")) {
        token->type = SHELL_TOKEN_GROUP_END;
        shell_tokenizer_case_boundary(state, state->position, false);
        closing = true;
      } else if (shell_token_type_is_case_terminator(token->type)) {
        token->type = SHELL_TOKEN_SEMICOLON;
        cursor->case_terminator = true;
        cursor->arm_pending = true;
      }
    }
  }

  if (cursor->depth) {
    token->group_depth += cursor->depth;
    token->group_kinds |= SHELL_GROUP_CASE;
  }
  if (closing && cursor->selectors) {
    shell_tokenized_compound_events_t *selectors = cursor->selectors;
    if (selectors->closing_count == SHELL_MAX_GROUPS) {
      shell_source_structural_fail();
      cursor->failed = true;
      return false;
    }
    selectors->closing_ends[selectors->closing_count++] =
        token->position + token->length;
  }
  cursor->closed_case = closing;
  cursor->depth -= closing;
  return true;
}

/* The raw iterator exposes declarator parentheses as diagnostic group tokens.
 * An empty parenthesis pair after a word, outside command position, is
 * declaration punctuation in a validated list. Track its exact closer so
 * it cannot affect the collector's group or pipeline context. This also
 * works when the body follows a newline or a comment. */
static bool full_function_declarator_punctuation(const char *input,
                                                 size_t length,
                                                 const shell_token_t *token,
                                                 bool at_command,
                                                 size_t *closer) {
  if (token->type == SHELL_TOKEN_GROUP_END && token->start[0] == ')' &&
      token->position == *closer) {
    *closer = 0;
    return true;
  }
  if (token->type != SHELL_TOKEN_GROUP_START || token->start[0] != '(' ||
      at_command)
    return false;
  size_t end = shell_source_skip_inline_continuations(
      input, length, token->position + token->length);
  if (end == length || input[end] != ')')
    return false;
  *closer = end;
  return true;
}

/* Both census-only results and populated records obey the same diagnostic
 * lexical contract. Incomplete parentheses are intentionally tolerated;
 * open quotes, patterns, braces and documents are not. */
static SHELL_NONNULL(1, 2) bool full_lexical_rejected(
    const shell_tokenizer_state_t *state,
    const shell_tokenizer_case_cursor_t *cases) {
  return cases->failed || cases->depth || state->in_quotes ||
         state->unfinished_pattern || state->brace_depth > 0 ||
         state->brace_group_depth > 0 || state->heredoc_error;
}

static SHELL_NONNULL(1, 4, 5) shell_tokenize_status_t
    tokenize_prevalidated_commands(const char *input, size_t input_length,
                                   bool allow_initial_time,
                                   shell_command_t **commands,
                                   size_t *command_count, bool structure_case,
                                   shell_tokenized_compound_events_t *selectors,
                                   bool *closed_group) {
  if (closed_group)
    *closed_group = false;
  *commands = NULL;
  *command_count = 0;

  shell_tokenizer_state_t state;
  shell_tokenizer_init_prechecked(&state, input, input_length);
  /* Sliced post-pipe stages retain their root parse's ordinary-word role.
   * Prefix metadata alone is insufficient: lexical brace recognition must
   * see that an initial executable named time already commits the command. */
  if (!allow_initial_time)
    state.lexical_prefix &= (uint8_t)~LEXICAL_TIME_MASK;

  size_t count = 0;
  bool expect_command = true;
  bool pipeline_start = true;
  bool loop_header_pending = false;
  /* Whether the source holds any token beyond line structure. */
  bool visible = false;
  shell_pipeline_prefix_state_t pipeline_prefix =
      shell_pipeline_prefix_state_initial(allow_initial_time);

  shell_tokenizer_case_cursor_t cases = {.enabled = structure_case,
                                         .selectors = selectors};
  full_if_keyword_context_t if_context = {0};
  shell_token_t token;
  size_t declarator_closer = 0;

  for (;;) {
    bool at_command = state.lexical_command_position ||
                      shell_tokenizer_pending_command(&state);
    bool after_compound = state.lexical_compound_end;
    bool compound_body =
        (state.lexical_case_phase == LEXICAL_PENDING_FUNCTION_BODY ||
         state.lexical_case_phase == LEXICAL_PENDING_COPROC_BODY) &&
        shell_tokenizer_pending_command(&state);
    int case_depth_before =
        structure_case ? (int)cases.depth : state.case_depth;
    int if_depth_before = state.if_depth;
    if (!shell_tokenizer_next_case_structured(&state, &cases, &token, NULL))
      break;
    int case_depth_after = structure_case ? (int)cases.depth : state.case_depth;
    if (!full_if_keyword_context_advance(&if_context, case_depth_before,
                                         case_depth_after, if_depth_before))
      return SHELL_TOKENIZE_EOVERFLOW;
    /* The zero-copy iterator keeps escaped physical line endings in the
     * source stream. A standalone continuation never contributes a command
     * token or list separator. */
    if (shell_source_is_escaped_line_ending(input, token.position,
                                            token.position + token.length))
      continue;
    if (full_function_declarator_punctuation(input, input_length, &token,
                                             at_command, &declarator_closer))
      continue;
    /* A newline continues a pending binary connector, but terminates an
     * empty modifier-only pipeline. The diagnostic control walk can admit
     * bare negation even though the modeled list grammar rejects it. */
    if (expect_command && shell_list_token_is_newline(&token)) {
      if (pipeline_prefix.time_mode == SHELL_PIPE_TIME_NONE &&
          pipeline_prefix.negation_count == 0)
        continue;
    }
    visible = true;
    if (compound_body && (token.type == SHELL_TOKEN_ARITHMETIC_COMMAND ||
                          token.type == SHELL_TOKEN_CONDITIONAL_COMMAND))
      expect_command = true;
    /* A loop's do following a completed compound starts a new list even
     * without a separator token. Do not retain it in the condition record. */
    if (after_compound && full_loop_introducer(&state, &token)) {
      expect_command = true;
      loop_header_pending = false;
      pipeline_start = true;
      pipeline_prefix = shell_pipeline_prefix_state_initial(true);
    }
    if ((expect_command || after_compound || compound_body) &&
        full_if_keyword_syntax(input, input_length, &token, &state,
                               &if_context)) {
      expect_command = true;
      pipeline_start = true;
      pipeline_prefix = shell_pipeline_prefix_state_initial(true);
      continue;
    }
    if (pipeline_start) {
      shell_pipeline_prefix_step_t prefix_step = shell_pipeline_prefix_step(
          &pipeline_prefix,
          full_pipeline_prefix_word(input, input_length, &token));
      if (prefix_step == SHELL_PIPE_PREFIX_OVERFLOW)
        return SHELL_TOKENIZE_EOVERFLOW;
      if (prefix_step != SHELL_PIPE_PREFIX_NOT_ACCEPTED)
        continue;
    }
    if (token.type == SHELL_TOKEN_PIPE_NEGATE)
      continue;
    /* A closing group completes the compound command even when the preceding
     * list ended in a separator. Its following redirects bind to that group;
     * they must not be counted as a new redirect-only command. */
    if (token.type == SHELL_TOKEN_GROUP_END) {
      if (closed_group)
        *closed_group = true;
      if (selectors && !cases.closed_case) {
        if (selectors->closing_count == SHELL_MAX_GROUPS)
          return SHELL_TOKENIZE_EOVERFLOW;
        selectors->closing_ends[selectors->closing_count++] =
            token.position + token.length;
      }
      expect_command = false;
      pipeline_start = false;
      pipeline_prefix = shell_pipeline_prefix_state_initial(false);
      continue;
    }
    if (token.type == SHELL_TOKEN_GROUP_START) {
      loop_header_pending = false;
      /* The outer modifier sequence belongs to the compound, not to an
       * empty timed pipeline inside it. Count the body in its own context. */
      expect_command = true;
      pipeline_start = true;
      pipeline_prefix = shell_pipeline_prefix_state_initial(true);
      continue;
    }
    if (expect_command &&
        (shell_token_type_is_redirection(token.type) ||
         shell_token_type_is_word(token.type) ||
         shell_token_type_is_expression_command(token.type))) {
      if (!loop_header_pending)
        count++;
      loop_header_pending = false;
      expect_command = false;
      pipeline_start = false;
      pipeline_prefix = shell_pipeline_prefix_state_initial(false);
    }

    if ((at_command || after_compound) &&
        full_loop_introducer(&state, &token)) {
      loop_header_pending = true;
      expect_command = true;
      pipeline_start = true;
      pipeline_prefix = shell_pipeline_prefix_state_initial(true);
    }

    if (shell_token_type_is_separator(token.type)) {
      if (!loop_header_pending && expect_command &&
          (pipeline_prefix.time_mode != SHELL_PIPE_TIME_NONE ||
           pipeline_prefix.negation_count != 0) &&
          (token.type == SHELL_TOKEN_SEMICOLON ||
           token.type == SHELL_TOKEN_BACKGROUND))
        count++;
      loop_header_pending = false;
      expect_command = true;
      pipeline_start =
          token.type != SHELL_TOKEN_PIPE && token.type != SHELL_TOKEN_PIPE_BOTH;
      pipeline_prefix = shell_pipeline_prefix_state_initial(pipeline_start);
    }
  }

  /* A stopped iterator is not necessarily at EOF. Never reserve from an
   * incomplete census, or turn a resource-limited empty prefix into BLANK. */
  shell_tokenize_status_t resource = tokenizer_resource_status();
  if (resource != SHELL_TOKENIZE_OK)
    return resource;
  if (cases.failed || cases.depth)
    return SHELL_TOKENIZE_EPARSE;
  /* Diagnostic control validation can admit a modifier-only pipeline at
   * EOF. Reserve its record when the fill pass is already eligible to run;
   * otherwise an earlier empty case can make the census return before the
   * fill pass retains the negation tokens. Do not extend the zero-record
   * exception to a different unfinished construct (for example `if !`). */
  if (!loop_header_pending && expect_command &&
      (pipeline_prefix.time_mode != SHELL_PIPE_TIME_NONE ||
       ((count != 0 || cases.saw_case) && pipeline_prefix.negation_count != 0)))
    count++;

  /* Validation keeps an unfinished group for diagnostics. Only a source of
   * line structure alone is blank; a group opener or negation without any
   * command is malformed, as it is for Bash. */
  if (count == 0) {
    if (full_lexical_rejected(&state, &cases))
      return SHELL_TOKENIZE_EPARSE;
    return cases.saw_case ? SHELL_TOKENIZE_OK
           : visible      ? SHELL_TOKENIZE_EPARSE
                          : SHELL_TOKENIZE_BLANK;
  }

  if (count > SIZE_MAX / sizeof(shell_command_t))
    return SHELL_TOKENIZE_EOVERFLOW;
  *commands = malloc(count * sizeof(shell_command_t));
  if (*commands == NULL) {
    return SHELL_TOKENIZE_ENOMEM;
  }

  shell_tokenizer_init_prechecked(&state, input, input_length);
  cases = (shell_tokenizer_case_cursor_t){.enabled = structure_case};
  if_context = (full_if_keyword_context_t){0};
  if (!allow_initial_time)
    state.lexical_prefix &= (uint8_t)~LEXICAL_TIME_MASK;
  size_t current_command = 0;
  shell_command_t *current_cmd = &(*commands)[current_command];

  shell_token_t *initial_tokens =
      malloc(FULL_INITIAL_TOKEN_CAPACITY * sizeof(*initial_tokens));
  if (initial_tokens == NULL) {
    free(*commands);
    *commands = NULL;
    return SHELL_TOKENIZE_ENOMEM;
  }
  size_t token_capacity = FULL_INITIAL_TOKEN_CAPACITY;

  *current_cmd = (shell_command_t){
      .tokens = initial_tokens,
      .start_pos = state.position,
      .end_pos = state.position,
  };

  expect_command = true;
  pipeline_start = true;
  pipeline_prefix = shell_pipeline_prefix_state_initial(allow_initial_time);
  size_t pipeline_modifier_token_count = 0;
  /* A flattened pipeline can end with an empty compound. Remember the last
   * retained stage by index, since growing the command array can move it. */
  size_t pipeline_predecessor = SIZE_MAX;
  shell_pipeline_time_mode_t pipeline_scope_time_mode = SHELL_PIPE_TIME_NONE;
  uint32_t pipeline_scope_negation_count = 0;
  shell_pipeline_time_mode_t inherited_time_mode = SHELL_PIPE_TIME_NONE;
  typedef struct {
    shell_pipeline_time_mode_t pipeline_scope_time_mode;
    uint32_t pipeline_scope_negation_count;
    shell_pipeline_time_mode_t inherited_time_mode;
    size_t pipeline_predecessor;
    size_t first_record;
  } shell_modifier_group_state_t;
  shell_modifier_group_state_t modifier_group_stack[SHELL_MAX_GROUPS];
  size_t modifier_group_depth = 0;
  /* Loop keywords remain in the flattened projection, but loops have the
   * same compound-pipeline ownership as groups. Their inner list separators
   * must not erase the outer pipeline's modifiers. */
  shell_modifier_group_state_t modifier_loop_stack[SHELL_MAX_SUBCOMMANDS];
  size_t modifier_loop_depth = 0;
  uint32_t nested_controls = 0;
  bool saw_loop = false;
  bool saw_coproc = false;
  bool saw_conditional = false;
  bool saw_if = false;
  bool saw_case = false;
  bool closed_group_at_end = false;
  bool group_tail_active = false;
  bool detached_tail_active = false;
  size_t detached_redirect_end = 0;
  /* Source advances monotonically. Frame each retained redirect once,
   * including all fragments of its operand, rather than searching backward
   * and reframing the same operand for every subsequent token. */
  size_t record_redirect_end = 0;
  loop_header_pending = false;
  heredoc_body_features_t heredoc_notes = {.count = 0};
  size_t heredoc_notes_after = 0, heredoc_notes_used = 0;

  declarator_closer = 0;
  for (;;) {
    bool at_command = state.lexical_command_position ||
                      shell_tokenizer_pending_command(&state);
    bool after_compound = state.lexical_compound_end;
    bool compound_body =
        (state.lexical_case_phase == LEXICAL_PENDING_FUNCTION_BODY ||
         state.lexical_case_phase == LEXICAL_PENDING_COPROC_BODY) &&
        shell_tokenizer_pending_command(&state);
    int case_depth_before =
        structure_case ? (int)cases.depth : state.case_depth;
    int if_depth_before = state.if_depth;
    int loop_depth_before = state.loop_depth;
    shell_tokenizer_case_words_t words = {0};
    if (!shell_tokenizer_next_case_structured(&state, &cases, &token, &words))
      break;
    bool loop_open = state.loop_depth > loop_depth_before;
    bool loop_close = state.loop_depth < loop_depth_before;
    int case_depth_after = structure_case ? (int)cases.depth : state.case_depth;
    if (!full_if_keyword_context_advance(&if_context, case_depth_before,
                                         case_depth_after, if_depth_before)) {
      shell_commands_free(*commands, current_command + 1);
      *commands = NULL;
      *command_count = 0;
      return SHELL_TOKENIZE_EOVERFLOW;
    }
    if (loop_open) {
      if (modifier_loop_depth == SHELL_MAX_SUBCOMMANDS) {
        shell_commands_free(*commands, current_command + 1);
        *commands = NULL;
        return SHELL_TOKENIZE_EOVERFLOW;
      }
      modifier_loop_stack[modifier_loop_depth++] =
          (shell_modifier_group_state_t){
              .pipeline_scope_time_mode = pipeline_scope_time_mode,
              .pipeline_scope_negation_count = pipeline_scope_negation_count,
              .inherited_time_mode = inherited_time_mode,
          };
      pipeline_predecessor = SIZE_MAX;
      if (pipeline_scope_time_mode != SHELL_PIPE_TIME_NONE)
        inherited_time_mode = pipeline_scope_time_mode;
    }
    if (words.selector.length)
      nested_controls |= word_control_features(input + words.selector.start,
                                               words.selector.length);
    if (words.patterns.length)
      nested_controls |= word_control_features(input + words.patterns.start,
                                               words.patterns.length);
    if (shell_source_is_escaped_line_ending(input, token.position,
                                            token.position + token.length))
      continue;
    if (full_function_declarator_punctuation(input, input_length, &token,
                                             at_command, &declarator_closer)) {
      current_cmd->end_pos = token.position + token.length;
      continue;
    }
    if (compound_body && (token.type == SHELL_TOKEN_ARITHMETIC_COMMAND ||
                          token.type == SHELL_TOKEN_CONDITIONAL_COMMAND))
      expect_command = true;
    if (after_compound && full_loop_introducer(&state, &token)) {
      expect_command = true;
      loop_header_pending = false;
      pipeline_start = true;
      pipeline_predecessor = SIZE_MAX;
      pipeline_prefix = shell_pipeline_prefix_state_initial(true);
      pipeline_scope_time_mode = SHELL_PIPE_TIME_NONE;
      pipeline_scope_negation_count = 0;
      pipeline_modifier_token_count = 0;
      group_tail_active = false;
      detached_tail_active = false;
    }
    uint32_t heredoc_features = 0;
    if (token.type == SHELL_TOKEN_HEREDOC) {
      /* The first declaration of a line frames every body of that line. */
      size_t operator_position = 0;
      if (token.position >= heredoc_notes_after &&
          heredoc_token_operator_position(&token, &operator_position)) {
        size_t after = input_length;
        bool complete = false;
        heredoc_notes.count = 0;
        heredoc_notes_used = 0;
        if (shell_source_visit_heredoc_sequence(
                input, input_length, operator_position,
                shell_tokenizer_contextual_prefix(&state),
                note_heredoc_body_features, &heredoc_notes, true, &after,
                &complete))
          heredoc_notes_after = after;
      }
      if (heredoc_notes_used < heredoc_notes.count) {
        heredoc_features = heredoc_notes.features[heredoc_notes_used];
        nested_controls |= heredoc_features & FULL_CONTROL_FEATURES;
      }
      heredoc_notes_used++;
    }
    /* A case or a compound with no current body record owns its redirects.
     * Frame operands and heredoc data without creating a synthetic record. */
    if (detached_tail_active && token.position < detached_redirect_end) {
      if (token_is_expandable_word(token.type) ||
          token.type == SHELL_TOKEN_SUBSHELL ||
          token.type == SHELL_TOKEN_PROCESS_SUB)
        nested_controls |= word_control_features(token.start, token.length);
      expect_command = false;
      continue;
    }
    /* A terminator separates arms without creating a record for an empty
     * list. A preceding command can already have its own list separator. */
    if ((cases.case_terminator &&
         (expect_command || current_cmd->token_count == 0)) ||
        (detached_tail_active && current_cmd->token_count == 0 &&
         shell_token_type_is_separator(token.type))) {
      expect_command = true;
      pipeline_start =
          token.type != SHELL_TOKEN_PIPE && token.type != SHELL_TOKEN_PIPE_BOTH;
      pipeline_prefix = shell_pipeline_prefix_state_initial(pipeline_start);
      if (token.type == SHELL_TOKEN_BACKGROUND &&
          pipeline_predecessor != SIZE_MAX && current_cmd->token_count == 0)
        (*commands)[pipeline_predecessor].has_background = true;
      if (pipeline_start) {
        pipeline_predecessor = SIZE_MAX;
        pipeline_scope_time_mode = SHELL_PIPE_TIME_NONE;
        pipeline_scope_negation_count = 0;
      }
      if (current_cmd->token_count == 0) {
        current_cmd->start_pos = token.position + token.length;
        current_cmd->end_pos = current_cmd->start_pos;
      }
      pipeline_modifier_token_count = 0;
      group_tail_active = detached_tail_active = false;
      continue;
    }
    if (expect_command && shell_list_token_is_newline(&token)) {
      if (group_tail_active) {
        /* The body may already own a separator, so this outer LF need not
         * become a second token. It nevertheless ends the compound pipeline
         * and restores the reserved-word roles of a new list. */
        pipeline_start = true;
        pipeline_predecessor = SIZE_MAX;
        pipeline_prefix = shell_pipeline_prefix_state_initial(true);
        pipeline_scope_time_mode = SHELL_PIPE_TIME_NONE;
        pipeline_scope_negation_count = 0;
        pipeline_modifier_token_count = 0;
      }
      group_tail_active = false;
      detached_tail_active = false;
      /* Do not attach an empty negation to a command on the next line.
       * Retain its terminator just as for an empty timed pipeline. */
      if (pipeline_prefix.time_mode == SHELL_PIPE_TIME_NONE &&
          pipeline_prefix.negation_count == 0)
        continue;
    }
    if ((expect_command || after_compound || compound_body) &&
        full_if_keyword_syntax(input, input_length, &token, &state,
                               &if_context)) {
      /* List-introducing keywords are implicit separators after compound
       * commands. They also begin a fresh pipeline-prefix context after a
       * closing group, whether or not its body ended with a semicolon. */
      expect_command = true;
      pipeline_start = true;
      pipeline_predecessor = SIZE_MAX;
      pipeline_prefix = shell_pipeline_prefix_state_initial(true);
      pipeline_scope_time_mode = SHELL_PIPE_TIME_NONE;
      pipeline_scope_negation_count = 0;
      pipeline_modifier_token_count = 0;
      group_tail_active = false;
      detached_tail_active = false;
      closed_group_at_end = false;
      continue;
    }
    closed_group_at_end = token.type == SHELL_TOKEN_GROUP_END;
    saw_loop = saw_loop || state.loop_depth > 0;
    saw_coproc |=
        state.lexical_case_phase == LEXICAL_PENDING_COPROC_BODY ||
        state.lexical_case_phase == LEXICAL_PENDING_COPROC_INDEXED_ARGUMENT;
    saw_if = saw_if || state.if_depth > 0;
    saw_conditional =
        saw_conditional || token.type == SHELL_TOKEN_CONDITIONAL_COMMAND;
    saw_case = saw_case || state.case_depth > 0 || cases.saw_case;
    if (token.type == SHELL_TOKEN_GROUP_START ||
        token.type == SHELL_TOKEN_GROUP_END) {
      loop_header_pending = false;
      group_tail_active = token.type == SHELL_TOKEN_GROUP_END;
      /* A trailing empty compound can leave a prospective slot after a
       * real body record. Close the enclosing compound on its last retained
       * record, not on that slot. The opening index prevents an empty
       * compound from acquiring a record outside its own body. */
      if (structure_case && group_tail_active && modifier_group_depth != 0 &&
          current_cmd->token_count == 0 &&
          current_command >
              modifier_group_stack[modifier_group_depth - 1].first_record) {
        free(current_cmd->tokens);
        memset(current_cmd, 0, sizeof(*current_cmd));
        current_cmd = &(*commands)[--current_command];
        /* Record buffers start at 16 tokens and grow geometrically. Recover
         * a lower bound on the retained buffer's capacity without shrinking
         * it or forcing an allocation for every reattached tail. */
        token_capacity = FULL_INITIAL_TOKEN_CAPACITY;
        while (token_capacity < current_cmd->token_count)
          token_capacity *= 2;
        record_redirect_end = 0;
      }
      detached_tail_active =
          cases.closed_case || (structure_case && group_tail_active &&
                                current_cmd->token_count == 0);
      if (detached_tail_active)
        detached_redirect_end =
            shell_source_parse_compound_tail(input, input_length,
                                             token.position + token.length)
                .redirect_end;
      bool group_starts_command =
          token.type == SHELL_TOKEN_GROUP_START &&
          (expect_command || compound_body) && current_cmd->token_count != 0 &&
          current_cmd->token_count != pipeline_modifier_token_count;
      if (group_starts_command) {
        current_cmd->end_pos = token.position;
        shell_tokenize_status_t start_status = full_commands_start_record(
            commands, &count, &current_command, &state,
            token.position + token.length, pipeline_scope_negation_count,
            pipeline_scope_time_mode != SHELL_PIPE_TIME_NONE
                ? pipeline_scope_time_mode
                : inherited_time_mode);
        if (start_status != SHELL_TOKENIZE_OK) {
          shell_commands_free(*commands, current_command + 1);
          *commands = NULL;
          return start_status;
        }
        current_cmd = &(*commands)[current_command];
        token_capacity = FULL_INITIAL_TOKEN_CAPACITY;
        record_redirect_end = 0;
        expect_command = true;
      }
      current_cmd->has_groups = true;
      if (token.group_depth > current_cmd->group_depth)
        current_cmd->group_depth = token.group_depth;
      current_cmd->group_kinds |= token.group_kinds;
      if (token.type == SHELL_TOKEN_GROUP_START &&
          current_cmd->token_count == 0) {
        current_cmd->start_pos = token.position + token.length;
      } else if (token.type == SHELL_TOKEN_GROUP_END) {
        current_cmd->end_pos = token.position;
        current_cmd->ends_group = true;
      }
      if (token.type == SHELL_TOKEN_GROUP_START) {
        /* The syntax validator rejects one-more-than-capacity nesting first;
         * retain this independent guard beside the fixed-size state stack. */
        if (modifier_group_depth == SHELL_MAX_GROUPS) {
          shell_commands_free(*commands, current_command + 1);
          *commands = NULL;
          *command_count = 0;
          return SHELL_TOKENIZE_EOVERFLOW;
        }
        modifier_group_stack[modifier_group_depth++] =
            (shell_modifier_group_state_t){
                .pipeline_scope_time_mode = pipeline_scope_time_mode,
                .pipeline_scope_negation_count = pipeline_scope_negation_count,
                .inherited_time_mode = inherited_time_mode,
                .pipeline_predecessor = pipeline_predecessor,
                .first_record = current_command,
            };
        if (pipeline_scope_time_mode != SHELL_PIPE_TIME_NONE)
          inherited_time_mode = pipeline_scope_time_mode;
        if (current_cmd->pipeline_time_mode == SHELL_PIPE_TIME_NONE)
          current_cmd->pipeline_time_mode = inherited_time_mode;
        /* Prefix syntax belongs to this compound pipeline, not to its first
         * flattened inner simple command. Metadata above retains its meaning;
         * discard the lexical prefix tokens so every exposed token remains
         * inside the command record's declared source span. */
        if (pipeline_modifier_token_count != 0 &&
            current_cmd->token_count == pipeline_modifier_token_count) {
          current_cmd->token_count = 0;
          record_redirect_end = 0;
          current_cmd->start_pos = token.position + token.length;
        }
        /* Negation belongs to the compound pipeline result, not to the first
         * simple command executed inside the compound. The record may have
         * inherited it from an earlier stage, as in `! a | { b; }`, so this
         * does not depend on modifier tokens in the record. */
        if (current_cmd->token_count == 0) {
          current_cmd->pipeline_negation_count = 0;
          current_cmd->pipeline_negated = false;
        }
        pipeline_scope_time_mode = SHELL_PIPE_TIME_NONE;
        pipeline_scope_negation_count = 0;
        pipeline_start = true;
        pipeline_predecessor = SIZE_MAX;
        pipeline_prefix = shell_pipeline_prefix_state_initial(true);
        /* Entering a group starts a new pipeline-prefix context. Ordinary
         * words retained by diagnostic parsing (such as `for` before `((`)
         * are not modifier tokens and must never be discarded by a nested
         * opening delimiter's modifier-only check. */
        pipeline_modifier_token_count = 0;
      } else if (modifier_group_depth != 0) {
        pipeline_scope_time_mode =
            modifier_group_stack[modifier_group_depth - 1]
                .pipeline_scope_time_mode;
        pipeline_scope_negation_count =
            modifier_group_stack[modifier_group_depth - 1]
                .pipeline_scope_negation_count;
        inherited_time_mode =
            modifier_group_stack[modifier_group_depth - 1].inherited_time_mode;
        /* Do not attribute an inner list's separator to an outer stage.
         * Only a compound with no retained body can fall back to that stage. */
        pipeline_predecessor =
            modifier_group_stack[modifier_group_depth - 1].first_record ==
                        current_command &&
                    current_cmd->token_count == 0
                ? modifier_group_stack[modifier_group_depth - 1]
                      .pipeline_predecessor
                : SIZE_MAX;
        modifier_group_depth--;
        pipeline_start = false;
        pipeline_prefix = shell_pipeline_prefix_state_initial(false);
        pipeline_modifier_token_count = 0;
        if (current_cmd->token_count == 0) {
          /* An empty case has no flattened body record. Its prospective slot
           * must describe the next command's context, not the closed case. */
          current_cmd->group_depth =
              shell_tokenizer_group_depth(&state) + cases.depth;
          current_cmd->group_kinds =
              state.group_kinds |
              (cases.depth ? SHELL_GROUP_CASE : SHELL_GROUP_NONE);
          current_cmd->has_groups = current_cmd->group_depth != 0;
          current_cmd->ends_group = false;
          current_cmd->start_pos = token.position + token.length;
          current_cmd->end_pos = current_cmd->start_pos;
          current_cmd->pipeline_time_mode = SHELL_PIPE_TIME_NONE;
          current_cmd->pipeline_negation_count = 0;
          current_cmd->pipeline_negated = false;
        }
      }
      continue;
    }
    /* The newline that starts pending-heredoc body consumption is a list
     * separator, not part of an argv-less document operation.  Retaining it
     * in the structured record made the allocating tokenizer disagree with
     * the lexical iterator, whose heredoc token already owns the complete
     * declaration and body. */
    if (shell_list_token_is_newline(&token) && current_cmd->token_count != 0) {
      bool document_only = false;
      for (size_t index = 0; index < current_cmd->token_count; index++) {
        const shell_token_t *prior = &current_cmd->tokens[index];
        if (prior->type == SHELL_TOKEN_HEREDOC)
          document_only = true;
        else if (!shell_token_type_is_redirection(prior->type)) {
          document_only = false;
          break;
        }
      }
      if (document_only) {
        expect_command = true;
        pipeline_start = true;
        current_cmd->end_pos = token.position + token.length;
        pipeline_predecessor = SIZE_MAX;
        pipeline_prefix = shell_pipeline_prefix_state_initial(true);
        pipeline_scope_time_mode = SHELL_PIPE_TIME_NONE;
        pipeline_scope_negation_count = 0;
        pipeline_modifier_token_count = 0;
        continue;
      }
    }
    bool redirect_operand = token.position < record_redirect_end;
    shell_pipeline_prefix_step_t prefix_step = SHELL_PIPE_PREFIX_NOT_ACCEPTED;
    if (pipeline_start)
      prefix_step = shell_pipeline_prefix_step(
          &pipeline_prefix,
          full_pipeline_prefix_word(input, input_length, &token));
    if (prefix_step == SHELL_PIPE_PREFIX_OVERFLOW) {
      shell_commands_free(*commands, current_command + 1);
      *commands = NULL;
      *command_count = 0;
      return SHELL_TOKENIZE_EOVERFLOW;
    }
    if (prefix_step != SHELL_PIPE_PREFIX_NOT_ACCEPTED &&
        pipeline_modifier_token_count == 0 && current_cmd->token_count != 0 &&
        !loop_header_pending) {
      /* A completed record still owns its list separator. The new prefix
       * belongs to the successor, including an argv-less timing operation. */
      shell_tokenize_status_t start_status = full_commands_start_record(
          commands, &count, &current_command, &state, token.position,
          pipeline_scope_negation_count,
          pipeline_scope_time_mode != SHELL_PIPE_TIME_NONE
              ? pipeline_scope_time_mode
              : inherited_time_mode);
      if (start_status != SHELL_TOKENIZE_OK) {
        shell_commands_free(*commands, current_command + 1);
        *commands = NULL;
        return start_status;
      }
      current_cmd = &(*commands)[current_command];
      token_capacity = FULL_INITIAL_TOKEN_CAPACITY;
      record_redirect_end = 0;
    }
    if (prefix_step == SHELL_PIPE_PREFIX_ACCEPTED_TIME) {
      token.type = SHELL_TOKEN_PIPE_TIME;
      if (pipeline_scope_time_mode == SHELL_PIPE_TIME_NONE)
        pipeline_scope_time_mode = SHELL_PIPE_TIME_DEFAULT;
      current_cmd->pipeline_time_mode = pipeline_prefix.time_mode;
      pipeline_modifier_token_count++;
    } else if (prefix_step == SHELL_PIPE_PREFIX_ACCEPTED_OPTION) {
      token.type = SHELL_TOKEN_PIPE_TIME_OPTION;
      pipeline_scope_time_mode = SHELL_PIPE_TIME_POSIX;
      current_cmd->pipeline_time_mode = pipeline_prefix.time_mode;
      pipeline_modifier_token_count++;
    }
    if (token.type == SHELL_TOKEN_PIPE_NEGATE && !pipeline_start) {
      /* `!` is ordinary word data after a command. It cannot begin a later
       * pipeline stage either; reject that form rather than dropping it. */
      if (current_cmd->token_count > 0 &&
          (current_cmd->tokens[current_cmd->token_count - 1].type ==
               SHELL_TOKEN_PIPE ||
           current_cmd->tokens[current_cmd->token_count - 1].type ==
               SHELL_TOKEN_PIPE_BOTH)) {
        shell_commands_free(*commands, current_command + 1);
        *commands = NULL;
        *command_count = 0;
        return SHELL_TOKENIZE_EPARSE;
      }
      token.type = SHELL_TOKEN_ARGUMENT;
    }
    if (token.type == SHELL_TOKEN_PIPE_NEGATE) {
      /* This is a modifier of the following pipeline, never an argv word.
       * Bash accepts repeated modifiers; retain their exact count and expose
       * the effective inversion through its parity. */
      pipeline_modifier_token_count++;
      pipeline_scope_negation_count = pipeline_prefix.negation_count;
      current_cmd->pipeline_negation_count = pipeline_prefix.negation_count;
      current_cmd->pipeline_negated =
          (pipeline_prefix.negation_count & UINT32_C(1)) != 0;
    }
    /* A group-owned redirect is not a new flattened record, but it does
     * make the current outer stage nonempty. In particular a declaration's
     * physical LF must remain visible after a compound-tail heredoc. */
    if (group_tail_active && shell_token_type_is_redirection(token.type))
      expect_command = false;
    if (expect_command &&
        ((shell_token_type_is_redirection(token.type) && !group_tail_active) ||
         shell_token_type_is_word(token.type) ||
         shell_token_type_is_expression_command(token.type))) {
      /* The leading `!` is retained as the pipeline's syntax token, but it
       * does not occupy a simple-command slot. The first following word must
       * join that same record rather than create a phantom `!` command. */
      bool has_only_pipeline_modifiers =
          pipeline_modifier_token_count != 0 &&
          current_cmd->token_count == pipeline_modifier_token_count;
      if (current_cmd->token_count > 0 && !redirect_operand &&
          !has_only_pipeline_modifiers && !loop_header_pending) {
        shell_tokenize_status_t start_status = full_commands_start_record(
            commands, &count, &current_command, &state, token.position,
            pipeline_scope_negation_count,
            pipeline_scope_time_mode != SHELL_PIPE_TIME_NONE
                ? pipeline_scope_time_mode
                : inherited_time_mode);
        if (start_status != SHELL_TOKENIZE_OK) {
          shell_commands_free(*commands, current_command + 1);
          *commands = NULL;
          return start_status;
        }
        current_cmd = &(*commands)[current_command];
        token_capacity = FULL_INITIAL_TOKEN_CAPACITY;
        record_redirect_end = 0;
      }
      loop_header_pending = false;
      expect_command = false;
      pipeline_start = false;
      pipeline_prefix.time_keyword_allowed = false;
      if (current_cmd->pipeline_time_mode == SHELL_PIPE_TIME_NONE)
        current_cmd->pipeline_time_mode =
            pipeline_scope_time_mode != SHELL_PIPE_TIME_NONE
                ? pipeline_scope_time_mode
                : inherited_time_mode;
      if (current_cmd->pipeline_negation_count == 0) {
        current_cmd->pipeline_negation_count = pipeline_scope_negation_count;
        current_cmd->pipeline_negated =
            (pipeline_scope_negation_count & UINT32_C(1)) != 0;
      }
    }

    if (current_cmd->token_count >= token_capacity) {
      resource = tokenizer_resource_status();
      if (resource != SHELL_TOKENIZE_OK) {
        shell_commands_free(*commands, current_command + 1);
        *commands = NULL;
        return resource;
      }
      if (token_capacity > SIZE_MAX / 2 ||
          token_capacity * 2 > SIZE_MAX / sizeof(shell_token_t)) {
        shell_commands_free(*commands, current_command + 1);
        *commands = NULL;
        *command_count = 0;
        return SHELL_TOKENIZE_EOVERFLOW;
      }
      size_t new_capacity = token_capacity * 2;
      shell_token_t *new_tokens =
          realloc(current_cmd->tokens, new_capacity * sizeof(shell_token_t));
      if (new_tokens == NULL) {
        shell_commands_free(*commands, current_command + 1);
        *commands = NULL;
        *command_count = 0;
        return SHELL_TOKENIZE_ENOMEM;
      }
      current_cmd->tokens = new_tokens;
      token_capacity = new_capacity;
    }

    /* Group delimiters are structural and are not retained in flattened
     * simple-command records. Pin a new group-body record to its first
     * retained token, whether that token is a pipeline modifier, redirect, or
     * argv word. Once a token is retained the record start must never advance:
     * every consumer relies on all token spans lying within the record span. */
    if (current_cmd->has_groups && current_cmd->token_count == 0)
      current_cmd->start_pos = token.position;
    if (token.group_kinds & SHELL_GROUP_CASE) {
      if (token.group_depth > current_cmd->group_depth)
        current_cmd->group_depth = token.group_depth;
      current_cmd->group_kinds |= token.group_kinds;
      current_cmd->has_groups = true;
    }
    current_cmd->tokens[current_cmd->token_count++] = token;
    if (shell_token_type_is_redirection(token.type))
      record_redirect_end = full_redirect_end(input, input_length, &token);
    /* Compound tails may append redirects after the closing delimiter. A
     * heredoc's declaration newline can be consumed without a separator token,
     * so a later record must not be required to finalize this record's span.
     * Establish token containment here, once as each token is appended. */
    size_t token_end = token.position + token.length;
    if (token_end > current_cmd->end_pos)
      current_cmd->end_pos = token_end;
    if (shell_token_type_is_word(token.type) && !redirect_operand)
      current_cmd->ends_group = false;

    switch (token.type) {
    case SHELL_TOKEN_VARIABLE:
    case SHELL_TOKEN_VARIABLE_QUOTED:
    case SHELL_TOKEN_SPECIAL_VAR:
      current_cmd->has_variables = true;
      break;
    case SHELL_TOKEN_SUBSHELL:
      current_cmd->has_subshells = true;
      break;
    case SHELL_TOKEN_HEREDOC:
      note_command_features(current_cmd, heredoc_features);
      break;
    case SHELL_TOKEN_GROUP_START:
    case SHELL_TOKEN_GROUP_END:
      current_cmd->has_groups = true;
      break;
    case SHELL_TOKEN_BACKGROUND:
      current_cmd->has_background = true;
      break;
    case SHELL_TOKEN_PIPE:
      current_cmd->pipe_output_mode = SHELL_PIPE_MODE_STDOUT;
      break;
    case SHELL_TOKEN_PIPE_BOTH:
      current_cmd->pipe_output_mode = SHELL_PIPE_MODE_STDOUT_AND_STDERR;
      break;
    case SHELL_TOKEN_CONDITIONAL_COMMAND: {
      current_cmd->kind = SHELL_COMMAND_CONDITIONAL;
      current_cmd->ends_group = !state.in_conditional;
      shell_conditional_t condition =
          shell_conditional_parse(token.start, token.length, 0);
      current_cmd->has_globs |=
          (condition.features & (SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB)) != 0;
      shell_token_regions_t regions =
          shell_conditional_regions(token.start, &condition);
      for (unsigned operand = 0; operand < regions.count; ++operand) {
        const shell_token_region_t *region = &regions.regions[operand];
        note_expansions(current_cmd, region->text, region->length, false,
                        &nested_controls);
      }
      break;
    }
    case SHELL_TOKEN_ARITHMETIC_COMMAND:
      current_cmd->kind = SHELL_COMMAND_ARITHMETIC;
      current_cmd->ends_group = !state.in_arithmetic;
      /* Received arithmetic expressions also own already framed children.
       * Only a completed token has closing parentheses to remove. */
      {
        const char *content;
        size_t content_length;
        shell_tokenizer_arithmetic_content(&token, !state.in_arithmetic,
                                           &content, &content_length);
        note_expansions(current_cmd, content, content_length, true,
                        &nested_controls);
      }
      /* fall through */
    case SHELL_TOKEN_ARITHMETIC:
      current_cmd->has_arithmetic = true;
      break;
    default:
      break;
    }
    if (token_is_expandable_word(token.type))
      note_word_expansions(current_cmd, &token, &nested_controls);
    else if (token.type == SHELL_TOKEN_SUBSHELL ||
             token.type == SHELL_TOKEN_PROCESS_SUB)
      note_expansions(current_cmd, token.start, token.length, false,
                      &nested_controls);

    if ((at_command || after_compound) &&
        full_loop_introducer(&state, &token)) {
      /* Retain the header with an ordinary following command, as before.
       * Real group delimiters still start a separate body record. */
      loop_header_pending = true;
      expect_command = true;
      pipeline_start = true;
      pipeline_predecessor = SIZE_MAX;
      pipeline_prefix = shell_pipeline_prefix_state_initial(true);
      pipeline_scope_time_mode = SHELL_PIPE_TIME_NONE;
      pipeline_scope_negation_count = 0;
      pipeline_modifier_token_count = 0;
      group_tail_active = false;
      detached_tail_active = false;
    }

    if (loop_close && modifier_loop_depth != 0) {
      shell_modifier_group_state_t outer =
          modifier_loop_stack[--modifier_loop_depth];
      pipeline_scope_time_mode = outer.pipeline_scope_time_mode;
      pipeline_scope_negation_count = outer.pipeline_scope_negation_count;
      inherited_time_mode = outer.inherited_time_mode;
      pipeline_predecessor = SIZE_MAX;
      pipeline_start = false;
      pipeline_prefix = shell_pipeline_prefix_state_initial(false);
      pipeline_modifier_token_count = 0;
    }

    if (shell_token_type_is_separator(token.type)) {
      loop_header_pending = false;
      expect_command = true;
      pipeline_start =
          token.type != SHELL_TOKEN_PIPE && token.type != SHELL_TOKEN_PIPE_BOTH;
      current_cmd->end_pos = token.position + token.length;
      pipeline_predecessor = pipeline_start ? SIZE_MAX : current_command;
      pipeline_prefix = shell_pipeline_prefix_state_initial(pipeline_start);
      if (token.type != SHELL_TOKEN_PIPE &&
          token.type != SHELL_TOKEN_PIPE_BOTH) {
        pipeline_scope_time_mode = SHELL_PIPE_TIME_NONE;
        pipeline_scope_negation_count = 0;
      }
      pipeline_modifier_token_count = 0;
      group_tail_active = false;
      detached_tail_active = false;
    }
  }

  /* Only the prefix through current_command owns initialized records. */
  resource = tokenizer_resource_status();
  if (resource != SHELL_TOKENIZE_OK) {
    shell_commands_free(*commands, current_command + 1);
    *commands = NULL;
    return resource;
  }

  if (current_command < count) {
    if (!closed_group_at_end)
      (*commands)[current_command].end_pos = state.position;
  }

  /* A permissively accepted unfinished group may have allocated a new command
   * slot after a list operator (for example, `one && (`) without producing a
   * lexical token for that slot.  Do not expose that allocation as an empty
   * command record.  Earlier completed commands remain useful to diagnostic
   * callers under the tokenizer's tolerant-parenthesis contract. */
  if (current_command < count && current_cmd->token_count == 0) {
    free(current_cmd->tokens);
    current_cmd->tokens = NULL;
    count = current_command;
  } else
    count = current_command + 1;

  /* Unclosed quotes and braces are unusable even for lexical diagnostics. The
   * allocating tokenizer deliberately retains incomplete parenthesized input
   * such as `( git`; complete-command consumers apply the strict shared source
   * validator before relying on this tolerant representation. */
  if (full_lexical_rejected(&state, &cases)) {
    shell_commands_free(*commands, count);
    *commands = NULL;
    return SHELL_TOKENIZE_EPARSE;
  }

  // Compound constructs normally close before tokenization finishes, so their
  // final nesting depth is zero. Preserve whether each construct occurred
  // while scanning and expose it on every command in the compound sequence.
  if (count > 0) {
    saw_loop |= (nested_controls & SHELL_FEAT_LOOPS) != 0;
    saw_conditional |= (nested_controls & SHELL_FEAT_CONDITIONALS) != 0;
    saw_if |= (nested_controls & SHELL_FEAT_IF) != 0;
    saw_case |= (nested_controls & SHELL_FEAT_CASE) != 0;
    pathname_loop_cursor_t loop_cursor;
    if (saw_loop || saw_coproc) {
      shell_tokenizer_init_prechecked(&loop_cursor.state, input, input_length);
      loop_cursor.cases =
          (shell_tokenizer_case_cursor_t){.enabled = structure_case};
      loop_cursor.ready = false;
      loop_cursor.exhausted = false;
      if (!allow_initial_time)
        loop_cursor.state.lexical_prefix &= (uint8_t)~LEXICAL_TIME_MASK;
    }
    for (size_t i = 0; i < count; i++) {
      note_pathname_features(&(*commands)[i],
                             (saw_loop || saw_coproc) ? &loop_cursor : NULL);
      if (shell_source_resource_error() != SHELL_OK)
        break;
      (*commands)[i].has_loops = saw_loop;
      (*commands)[i].has_conditionals = saw_conditional;
      (*commands)[i].has_if = saw_if;
      (*commands)[i].has_case = saw_case;
      (*commands)[i].pipeline_negated =
          ((*commands)[i].pipeline_negation_count & UINT32_C(1)) != 0;
    }
  }

  /* Feature projection also visits source and can stop after successful
   * lexical construction. Publish records only after that pass finishes. */
  resource = tokenizer_resource_status();
  if (resource != SHELL_TOKENIZE_OK) {
    shell_commands_free(*commands, count);
    *commands = NULL;
    return resource;
  }
  if (count == 0) {
    free(*commands);
    *commands = NULL;
    return SHELL_TOKENIZE_EPARSE;
  }
  *command_count = count;
  return SHELL_TOKENIZE_OK;
}

static SHELL_NONNULL(3, 4) shell_tokenize_status_t
    normalize_tokenizer_result(shell_tokenize_status_t status,
                               bool semantic_rejected,
                               shell_command_t **commands,
                               size_t *command_count) {
  shell_tokenize_status_t resource = tokenizer_resource_status();
  if (resource != SHELL_TOKENIZE_OK) {
    shell_commands_free(*commands, *command_count);
    *commands = NULL;
    *command_count = 0;
    /* A definitive semantic rejection outranks syntax-work exhaustion, but
     * neither it nor a resource limit supersedes an allocation failure. */
    if (status == SHELL_TOKENIZE_ENOMEM || resource == SHELL_TOKENIZE_ENOMEM)
      status = SHELL_TOKENIZE_ENOMEM;
    else if (status != SHELL_TOKENIZE_EPARSE || !semantic_rejected)
      status = resource;
  }
  return status;
}

shell_tokenize_status_t shell_tokenize_prevalidated_commands(
    const char *input, size_t input_length, bool allow_initial_time,
    shell_command_t **commands, size_t *command_count, bool structure_case,
    shell_tokenized_compound_events_t *selectors, bool *closed_group) {
  shell_tokenize_status_t status = tokenize_prevalidated_commands(
      input, input_length, allow_initial_time, commands, command_count,
      structure_case, selectors, closed_group);
  /* Early exits within either pass also belong to this result boundary. */
  return normalize_tokenizer_result(status, false, commands, command_count);
}

shell_tokenize_status_t shell_tokenize_commands(const char *input,
                                                size_t input_length,
                                                shell_command_t **commands,
                                                size_t *command_count) {
  SHELL_SOURCE_INLINE_STORAGE(inline_storage);

  shell_error_t begin =
      SHELL_SOURCE_OPERATION_BEGIN_OWNED(inline_storage, input, input_length);
  if (begin != SHELL_OK) {
    *commands = NULL;
    *command_count = 0;
    return begin == SHELL_ENOMEM ? SHELL_TOKENIZE_ENOMEM
                                 : SHELL_TOKENIZE_EOVERFLOW;
  }
  shell_tokenize_status_t status =
      shell_tokenize_commands_impl(input, input_length, commands, command_count,
                                   true, false, false, NULL, NULL);
  status = normalize_tokenizer_result(status, false, commands, command_count);
  shell_source_operation_end();
  return status;
}

shell_tokenize_status_t shell_tokenize_supported_commands(
    const char *input, size_t input_length, bool allow_initial_time,
    bool require_complete, shell_command_t **commands, size_t *command_count,
    shell_tokenize_details_t *details) {
  if (details)
    *details = (shell_tokenize_details_t){0};
  SHELL_SOURCE_INLINE_STORAGE(inline_storage);

  shell_error_t begin =
      SHELL_SOURCE_OPERATION_BEGIN_OWNED(inline_storage, input, input_length);
  if (begin != SHELL_OK) {
    *commands = NULL;
    *command_count = 0;
    return begin == SHELL_ENOMEM ? SHELL_TOKENIZE_ENOMEM
                                 : SHELL_TOKENIZE_EOVERFLOW;
  }
  bool semantic_rejected;
  shell_tokenize_status_t status = shell_tokenize_commands_impl(
      input, input_length, commands, command_count, allow_initial_time,
      require_complete, true, details, &semantic_rejected);
  status = normalize_tokenizer_result(status, semantic_rejected, commands,
                                      command_count);
  shell_source_operation_end();
  return status;
}

// Free tokenized commands
void shell_commands_free(shell_command_t *commands, size_t command_count) {
  if (commands == NULL)
    return;

  for (size_t i = 0; i < command_count; i++) {
    if (commands[i].tokens != NULL) {
      free(commands[i].tokens);
    }
  }
  free(commands);
}

// Get human-readable token type name
const char *shell_token_type_name(shell_token_type_t type) {
  switch (type) {
  case SHELL_TOKEN_COMMAND:
    return "COMMAND";
  case SHELL_TOKEN_ARGUMENT:
    return "ARGUMENT";
  case SHELL_TOKEN_PIPE:
    return "PIPE";
  case SHELL_TOKEN_PIPE_BOTH:
    return "PIPE_BOTH";
  case SHELL_TOKEN_PIPE_TIME:
    return "PIPE_TIME";
  case SHELL_TOKEN_PIPE_TIME_OPTION:
    return "PIPE_TIME_OPTION";
  case SHELL_TOKEN_ARITHMETIC_COMMAND:
    return "ARITHMETIC_COMMAND";
  case SHELL_TOKEN_CONDITIONAL_COMMAND:
    return "CONDITIONAL_COMMAND";
  case SHELL_TOKEN_REDIRECT_IN:
    return "REDIRECT_IN";
  case SHELL_TOKEN_REDIRECT_OUT:
    return "REDIRECT_OUT";
  case SHELL_TOKEN_REDIRECT_ERR:
    return "REDIRECT_ERR";
  case SHELL_TOKEN_REDIRECT_APPEND:
    return "REDIRECT_APPEND";
  case SHELL_TOKEN_REDIRECT_READ_WRITE:
    return "REDIRECT_READ_WRITE";
  case SHELL_TOKEN_REDIRECT_CLOBBER:
    return "REDIRECT_CLOBBER";
  case SHELL_TOKEN_PIPE_NEGATE:
    return "PIPE_NEGATE";
  case SHELL_TOKEN_REDIRECT_BOTH:
    return "REDIRECT_BOTH";
  case SHELL_TOKEN_REDIRECT_BOTH_APPEND:
    return "REDIRECT_BOTH_APPEND";
  case SHELL_TOKEN_SEMICOLON:
    return "SEMICOLON";
  case SHELL_TOKEN_AND:
    return "AND";
  case SHELL_TOKEN_BACKGROUND:
    return "BACKGROUND";
  case SHELL_TOKEN_OR:
    return "OR";
  case SHELL_TOKEN_SUBSHELL_START:
    return "SUBSHELL_START";
  case SHELL_TOKEN_SUBSHELL_END:
    return "SUBSHELL_END";
  case SHELL_TOKEN_GROUP_START:
    return "GROUP_START";
  case SHELL_TOKEN_GROUP_END:
    return "GROUP_END";
  case SHELL_TOKEN_VARIABLE:
    return "VARIABLE";
  case SHELL_TOKEN_VARIABLE_QUOTED:
    return "VARIABLE_QUOTED";
  case SHELL_TOKEN_SPECIAL_VAR:
    return "SPECIAL_VAR";
  case SHELL_TOKEN_GLOB:
    return "GLOB";
  case SHELL_TOKEN_ANSI_C_QUOTED:
    return "ANSI_C_QUOTED";
  case SHELL_TOKEN_EXTGLOB:
    return "EXTGLOB";
  case SHELL_TOKEN_ARRAY_ASSIGNMENT:
    return "ARRAY_ASSIGNMENT";
  case SHELL_TOKEN_SUBSHELL:
    return "SUBSHELL";
  case SHELL_TOKEN_ARITHMETIC:
    return "ARITHMETIC";
  case SHELL_TOKEN_PROCESS_SUB:
    return "PROCESS_SUB";
  case SHELL_TOKEN_HEREDOC:
    return "HEREDOC";
  case SHELL_TOKEN_HERESTRING:
    return "HERESTRING";
  case SHELL_TOKEN_CASE_TERMINATE:
    return "CASE_TERMINATE";
  case SHELL_TOKEN_CASE_FALLTHROUGH:
    return "CASE_FALLTHROUGH";
  case SHELL_TOKEN_CASE_TEST_NEXT:
    return "CASE_TEST_NEXT";
  case SHELL_TOKEN_END:
    return "END";
  default:
    return "UNKNOWN";
  }
}
