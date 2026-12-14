#ifndef SHELL_WORD_VIEW_INTERNAL_H
#define SHELL_WORD_VIEW_INTERNAL_H

#include "shell_source_internal.h"
#include "shell_token_traits_internal.h"
#include "shell_tokenizer_full_internal.h"

/* A stage-local, borrowed logical word. The span's token type is a legacy
 * diagnostic projection, not the word's complete feature set. first..after
 * indexes the unchanged lexer fragments; their kind set is accumulated without
 * rereading source. Roles are established before elision. The same cursor is
 * usable for exact output sizing and direct emission, with O(1) storage. */
typedef enum {
  SHELL_LEX_ROLE_SYNTAX,
  SHELL_LEX_ROLE_REDIRECT_OPERAND,
  SHELL_LEX_ROLE_ASSIGNMENT,
  SHELL_LEX_ROLE_COMMAND_POSITION,
  SHELL_LEX_ROLE_ARGUMENT,
} shell_lex_word_role_t;

typedef struct {
  shell_token_t span;
  size_t first, after;
  uint64_t fragment_kinds;
  shell_lex_word_role_t role;
  bool elided;
  /* An assignment-shaped declaration argument still belongs to argv, but
   * its value does not undergo pathname expansion. */
  bool declaration_assignment;
} shell_lex_word_view_t;

/* Grammar context, not the legacy fragment kind, decides pathname expansion. */
static SHELL_NONNULL(1) inline bool shell_lex_word_suppresses_pathname(
    const shell_lex_word_view_t *word) {
  return word->role == SHELL_LEX_ROLE_ASSIGNMENT ||
         word->declaration_assignment;
}

_Static_assert(SHELL_TOKEN_TYPE_COUNT <= 64, "fragment kinds fit a bitset");

/* A diagnostic token is a complete readable span in the command's immutable
 * source. Adjacent nonsyntax fragments are one word, including a continuation
 * gap. No allocation, source copying, or syntax validation occurs here. */
static SHELL_NONNULL(1, 2) inline bool shell_lex_fragments_share_word(
    const shell_token_t *left, const shell_token_t *right) {
  return !shell_token_type_is_syntax(left->type) &&
         !shell_token_type_is_syntax(right->type) &&
         shell_tokenizer_token_continues_word(right,
                                              left->position + left->length);
}

/* first names an existing token. Syntax items stand alone. For a word, retain
 * its entire physical extent and union of fragment traits. */
static SHELL_NONNULL(1) inline shell_lex_word_view_t
    shell_lex_word_at(const shell_command_t *command, size_t first) {
  const shell_token_t *token = &command->tokens[first];
  shell_lex_word_view_t view = {.span = *token,
                                .first = first,
                                .after = first + 1,
                                .fragment_kinds = UINT64_C(1) << token->type,
                                .role = SHELL_LEX_ROLE_ARGUMENT};
  if (shell_token_type_is_syntax(token->type)) {
    view.role = SHELL_LEX_ROLE_SYNTAX;
    return view;
  }
  while (view.after < command->token_count) {
    const shell_token_t *next = &command->tokens[view.after];
    if (!shell_lex_fragments_share_word(&view.span, next))
      break;
    /* A nonempty gap was proved to contain only erased continuations. */
    view.span.is_escaped |=
        next->position != view.span.position + view.span.length;
    view.span.length = next->position + next->length - view.span.position;
    view.span.is_quoted |= next->is_quoted;
    view.span.is_escaped |= next->is_escaped;
    view.fragment_kinds |= UINT64_C(1) << next->type;
    view.after++;
  }
  return view;
}

/* The command and its source stay immutable through iteration. A NULL command
 * is an exhausted cursor. argv_only is a projection selector for the processor,
 * not a change to lexical roles. */
typedef struct {
  const shell_command_t *command;
  size_t token_index;
  bool prefix_open, redirect_pending, argv_only, declaration_operands;
} shell_lex_word_iterator_t;

static SHELL_NONNULL(1) inline void shell_lex_word_iterator_init(
    shell_lex_word_iterator_t *iterator, const shell_command_t *command) {
  *iterator =
      (shell_lex_word_iterator_t){.command = command, .prefix_open = true};
}

/* Classify the next framed word and advance its iterator. Separating framing
 * from classification lets standalone readers establish a word-local source
 * operation before invoking the scanners below. */
static SHELL_NONNULL(1) inline shell_lex_word_view_t
    shell_lex_word_classify(shell_lex_word_iterator_t *iterator,
                            shell_lex_word_view_t view) {
  iterator->token_index = view.after;
  if (view.role == SHELL_LEX_ROLE_SYNTAX) {
    /* Redirections do not terminate scalar declaration-assignment context.
     * Compound array grammar has its own, narrower eligibility rules. */
    iterator->redirect_pending =
        shell_token_type_is_redirection(view.span.type) &&
        shell_source_redirection_consumes_word(view.span.start,
                                               view.span.length);
  } else if (iterator->redirect_pending) {
    view.role = SHELL_LEX_ROLE_REDIRECT_OPERAND;
    iterator->redirect_pending = false;
  } else {
    view.elided =
        shell_source_word_is_elided(view.span.start, view.span.length);
    shell_source_assignment_word_t assignment;
    if (iterator->prefix_open && !view.elided &&
        (view.span.type == SHELL_TOKEN_ARRAY_ASSIGNMENT ||
         shell_source_parse_scalar_assignment_word(
             view.span.start, view.span.length, &assignment))) {
      view.role = SHELL_LEX_ROLE_ASSIGNMENT;
    } else {
      view.role = iterator->prefix_open ? SHELL_LEX_ROLE_COMMAND_POSITION
                                        : SHELL_LEX_ROLE_ARGUMENT;
      if (iterator->prefix_open) {
        size_t after;
        iterator->declaration_operands =
            !view.elided &&
            shell_source_plain_declaration_command(
                view.span.start, view.span.length, 0, &after) &&
            after == view.span.length;
      } else if (iterator->declaration_operands) {
        size_t equals;
        view.declaration_assignment = shell_source_assignment_equals(
            view.span.start, view.span.length, &equals);
      }
      iterator->prefix_open = false;
    }
  }
  return view;
}

/* Yields syntax, operands, assignments, and command/argument words in source
 * order, including a word that later disappears from argv. Assignment-shaped
 * arguments cannot reopen the prefix. This is a simple-stage projection of
 * the existing list grammar; it does not recognize reserved words anew. */
static SHELL_NONNULL(1, 2) inline bool shell_lex_word_next(
    shell_lex_word_iterator_t *iterator, shell_lex_word_view_t *out) {
  const shell_command_t *command = iterator->command;
  if (!command || iterator->token_index == command->token_count)
    return false;
  *out = shell_lex_word_classify(
      iterator, shell_lex_word_at(command, iterator->token_index));
  return true;
}

#endif
