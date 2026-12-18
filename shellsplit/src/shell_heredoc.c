/* Lexical spelling of delimiter-only dollar fragments. These fragments are
 * parsed, but not expanded or executed. In particular Bash prints a parsed
 * $(...) back into the delimiter word before applying quote removal. */
#include "shell_heredoc_storage_internal.h"
#include "shell_keywords_internal.h"
#include "shell_source_internal.h"
#include <stdio.h>

typedef struct {
  unsigned char previous, last;
  bool nul;
} literal_tail_t;

typedef struct {
  literal_piece_t *first, *last;
  bool any;
  literal_tail_t tail;
} literal_rope_t;

typedef struct literal_document literal_document_t;
struct literal_document {
  literal_document_t *next;
  shell_source_heredoc_delimiter_t delimiter;
  literal_piece_t *body;
  bool strip_tabs;
};
_Static_assert(sizeof(literal_document_t) + _Alignof(literal_document_t) - 1 <=
                   SHELL_HEREDOC_PENDING_FACTOR,
               "literal document queue must fit the source workspace bound");

typedef struct {
  const char *input;
  size_t length, position;
  unsigned depth, max_depth;
  bool build;
  shell_source_heredoc_word_status_t status;
  literal_document_t *pending_first, *pending_last;
  size_t pending_count;
} literal_parser_t;

typedef struct {
  literal_rope_t spelling;
  size_t start, end;
  bool quoted, array_fd;
} literal_word_t;

typedef void (*literal_byte_t)(unsigned char byte, void *context);
typedef struct {
  literal_byte_t byte;
  void *context;
} literal_output_t;

static bool literal_emit(literal_piece_t *piece, literal_output_t output);
static bool literal_emit_word(literal_piece_t *piece, literal_output_t output);

/* Resource exhaustion is terminal for this private walk. Exact-boundary
 * lexical helpers may still report a boundary; never consume it after failure.
 */
static SHELL_NONNULL(1) bool literal_cancelled(literal_parser_t *parser) {
  if (shell_source_resource_error() == SHELL_OK)
    return false;
  if (parser->status == SHELL_HEREDOC_WORD_COMPLETE)
    parser->status = shell_source_work_exhausted()
                         ? SHELL_HEREDOC_WORD_INCOMPLETE
                         : SHELL_HEREDOC_WORD_INVALID;
  return true;
}

static SHELL_NONNULL(1) literal_piece_t *literal_piece(literal_parser_t *parser,
                                                       literal_kind_t kind,
                                                       const char *text,
                                                       size_t length) {
  if (!parser->build || literal_cancelled(parser))
    return NULL;
  literal_piece_t *piece = shell_source_scratch_take_array(
      1, sizeof(*piece), _Alignof(literal_piece_t));
  if (!piece) {
    parser->status = SHELL_HEREDOC_WORD_INVALID;
    return NULL;
  }
  *piece = (literal_piece_t){.kind = kind, .text = text, .length = length};
  return piece;
}

/* Composable lexical facts, not a second traversal of nested word trees.
 * Raw NUL freezes the enclosing word's tail; a LIT_WORD contains that effect.
 */
static SHELL_NONNULL(1) void literal_tail_join(literal_tail_t *tail,
                                               literal_tail_t suffix) {
  if (!tail->nul) {
    if (suffix.last) {
      tail->previous = suffix.previous ? suffix.previous : tail->last;
      tail->last = suffix.last;
    }
    tail->nul = suffix.nul;
  }
}

static SHELL_NONNULL(2) void literal_tail_byte(unsigned char byte,
                                               void *context) {
  literal_tail_t *tail = context;
  if (!tail->nul) {
    if (!byte)
      tail->nul = true;
    else {
      tail->previous = tail->last;
      tail->last = byte;
    }
  }
}

static SHELL_NONNULL(1, 2) void literal_append(literal_parser_t *parser,
                                               literal_rope_t *rope,
                                               literal_piece_t *piece) {
  rope->any = true;
  if (!piece)
    return;
  literal_tail_t tail = {0};
  /* Leaves are visited once here; composites merge the facts below. The
   * quoted child is one already-decoded delimiter, never a command subtree.
   * Pending document bodies acquire text later and are followed by their
   * delimiter/newline, so they cannot determine a command's final bytes. */
  if (piece->kind != LIT_CHILD && piece->kind != LIT_WORD &&
      piece->kind != LIT_DOCUMENT &&
      !literal_emit(piece, (literal_output_t){literal_tail_byte, &tail})) {
    parser->status = SHELL_HEREDOC_WORD_INVALID;
    return;
  }
  if (rope->last)
    rope->last->next = piece;
  else
    rope->first = piece;
  rope->last = piece;
  literal_tail_join(&rope->tail, tail);
}

static SHELL_NONNULL(1) void literal_join(literal_rope_t *rope,
                                          literal_rope_t suffix) {
  if (!suffix.any)
    return;
  rope->any = true;
  literal_tail_join(&rope->tail, suffix.tail);
  if (!suffix.first)
    return;
  if (rope->last)
    rope->last->next = suffix.first;
  else
    rope->first = suffix.first;
  rope->last = suffix.last;
}

static SHELL_NONNULL(1, 2, 3) void literal_text(literal_parser_t *parser,
                                                literal_rope_t *rope,
                                                const char *text) {
  if (!parser->build) {
    rope->any = true;
    return;
  }
  literal_append(parser, rope,
                 literal_piece(parser, LIT_BYTES, text, strlen(text)));
}

static SHELL_NONNULL(1, 2) void literal_raw(literal_parser_t *parser,
                                            literal_rope_t *rope, size_t start,
                                            size_t end, bool single) {
  if (start != end)
    literal_append(parser, rope,
                   literal_piece(parser, single ? LIT_SINGLE_BYTES : LIT_BYTES,
                                 parser->input + start, end - start));
}

static SHELL_NONNULL(1, 2) void literal_child(literal_parser_t *parser,
                                              literal_rope_t *rope,
                                              literal_rope_t child) {
  literal_piece_t *piece = literal_piece(parser, LIT_CHILD, NULL, 0);
  if (piece)
    piece->child = child.first;
  literal_append(parser, rope, piece);
  literal_tail_join(&rope->tail, child.tail);
}

/* Unlike a matched-pair child, a parsed shell word is a C-string boundary in
 * Bash. A raw translated NUL ends this word, not following command structure.
 * Keep that boundary in the private rope rather than copying its spelling. */
static SHELL_NONNULL(1, 2) void literal_word_child(literal_parser_t *parser,
                                                   literal_rope_t *rope,
                                                   literal_rope_t word) {
  literal_piece_t *piece = literal_piece(parser, LIT_WORD, NULL, 0);
  if (piece)
    piece->child = word.first;
  literal_append(parser, rope, piece);
  word.tail.nul = false;
  literal_tail_join(&rope->tail, word.tail);
}

static SHELL_NONNULL(1) bool literal_enter(literal_parser_t *parser) {
  if (parser->depth >= SHELL_MAX_SUBCOMMANDS - 1) {
    shell_source_structural_fail();
    parser->status = SHELL_HEREDOC_WORD_INVALID;
    return false;
  }
  ++parser->depth;
  if (parser->max_depth < parser->depth)
    parser->max_depth = parser->depth;
  return true;
}

static SHELL_NONNULL(2) void literal_remove_byte(unsigned char byte,
                                                 void *context) {
  shell_source_heredoc_remove_byte(byte, context);
}

static shell_source_heredoc_delimiter_t
literal_prepare_word(literal_word_t word) {
  size_t mark = shell_source_scratch_mark();
  shell_source_heredoc_decode_t measure = {0};
  shell_source_heredoc_remove_t remove = {&measure, word.quoted, false, '\0'};
  if (!literal_emit_word(word.spelling.first,
                         (literal_output_t){literal_remove_byte, &remove}))
    goto failed;
  unsigned char *bytes = shell_source_scratch_take(measure.length);
  if (!bytes)
    goto failed;
  shell_source_heredoc_decode_t fill = {.bytes = bytes,
                                        .capacity = measure.length};
  remove = (shell_source_heredoc_remove_t){&fill, word.quoted, false, '\0'};
  if (!literal_emit_word(word.spelling.first,
                         (literal_output_t){literal_remove_byte, &remove}) ||
      fill.length != measure.length)
    goto failed;
  return (shell_source_heredoc_delimiter_t){bytes, measure.length, word.quoted};
failed:
  shell_source_scratch_release(mark);
  return (shell_source_heredoc_delimiter_t){.quoted = word.quoted};
}

static SHELL_NONNULL(1) bool literal_inline_gap(literal_parser_t *parser) {
  if (parser->status != SHELL_HEREDOC_WORD_COMPLETE ||
      literal_cancelled(parser))
    return false;
  if (!shell_source_scan_inline_continuations(
          parser->input, parser->length, parser->position, &parser->position)) {
    (void)literal_cancelled(parser);
    return false;
  }
  return true;
}

static SHELL_NONNULL(1) bool literal_gap(literal_parser_t *parser) {
  if (!literal_inline_gap(parser))
    return false;
  if (parser->position < parser->length &&
      parser->input[parser->position] == '#' &&
      !shell_source_scan_line_end(parser->input, parser->length,
                                  parser->position, &parser->position)) {
    (void)literal_cancelled(parser);
    return false;
  }
  return true;
}

static SHELL_NONNULL(1) void literal_bodies(literal_parser_t *parser) {
  for (literal_document_t *doc = parser->pending_first; doc; doc = doc->next) {
    if (literal_cancelled(parser))
      return;
    size_t start = parser->position, line = start, after = start;
    bool prefix = false, complete = false;
    while (line < parser->length) {
      if (shell_source_match_prepared_heredoc(parser->input, parser->length,
                                              line, &doc->delimiter, &after,
                                              &prefix, doc->strip_tabs)) {
        complete = true;
        break;
      }
      if (literal_cancelled(parser))
        return;
      line = after;
    }
    if (!complete) {
      parser->position = parser->length;
      parser->status = SHELL_HEREDOC_WORD_INCOMPLETE;
      return;
    }
    if (doc->body) {
      doc->body->text = parser->input + start;
      doc->body->length = line - start;
      doc->body->strip_tabs = doc->strip_tabs;
      doc->body->join_lines = !doc->delimiter.quoted;
    }
    parser->position = after;
  }
  parser->pending_first = parser->pending_last = NULL;
  parser->pending_count = 0;
}

static SHELL_NONNULL(1, 2) bool literal_punctuation(literal_parser_t *parser,
                                                    const char *text) {
  size_t after;
  if (!shell_source_match_logical_punctuation(parser->input, parser->length,
                                              parser->position, text, &after))
    return false;
  parser->position = after;
  return true;
}

static SHELL_NONNULL(1) bool literal_reserved(const literal_parser_t *parser,
                                              size_t start, size_t end) {
  return shell_source_keyword(parser->input, end, start, NULL) ||
         shell_source_match_plain_word(parser->input, end, start, "!", 1,
                                       NULL) ||
         shell_source_match_plain_word(parser->input, end, start, "}", 1, NULL);
}

static SHELL_NONNULL(1, 2, 3) void literal_flush(literal_parser_t *parser,
                                                 literal_rope_t *result,
                                                 literal_rope_t *documents) {
  if (!documents->any)
    return;
  literal_text(parser, result, "\n");
  literal_join(result, *documents);
  *documents = (literal_rope_t){0};
}

static SHELL_NONNULL(1) bool literal_at_closer(const literal_parser_t *parser,
                                               char closing) {
  return parser->position < parser->length &&
         parser->input[parser->position] == closing &&
         (closing != '}' ||
          shell_source_match_plain_word(parser->input, parser->length,
                                        parser->position, "}", 1, NULL));
}

typedef enum {
  LITERAL_WALK_WORD,
  LITERAL_WALK_FRAGMENT,
  LITERAL_WALK_LIST,
  LITERAL_WALK_STAGE,
  LITERAL_WALK_REDIRECT,
  LITERAL_WALK_PREPARE,
} literal_walk_step_t;

typedef struct literal_walk_frame literal_walk_frame_t;
struct literal_walk_frame {
  literal_walk_frame_t *parent;
  literal_parser_t *parser;
  shell_source_stack_mark_t mark;
  literal_walk_step_t step;
  bool parked;
};

/* Each unit publishes its result in the register named for it. The unit that
 * asked for it consumes that register before it runs another unit of the same
 * kind. */
typedef struct {
  literal_walk_frame_t *top;
  literal_parser_t *root;
  literal_word_t word;
  literal_rope_t rope;
  shell_source_heredoc_delimiter_t delimiter;
  /* Nonzero while the delimiter scheduler frames a command subscript. */
  size_t subscript;
  bool boolean, failed, scheduled;
} literal_walk_t;

typedef struct {
  literal_walk_frame_t base;
  literal_word_t word;
  size_t raw, subscript_open, subscript_after, array_fd_open;
  char closing, quote;
  enum { PARAMETER_PART, OPERATOR_PART, WORD_PART, PATTERN_PART } parameter;
  bool parameter_byte, inherited_double, arithmetic;
  enum {
    WORD_PREFIX,
    WORD_SCANNING,
    WORD_AFTER_FRAGMENT,
    WORD_AFTER_BALANCED,
    WORD_AFTER_ARRAY_FD
  } resume;
} literal_walk_word_t;

typedef struct {
  literal_walk_frame_t base;
  literal_rope_t result;
  literal_parser_t child;
  size_t start;
  unsigned previous_max;
  bool inherited_double;
  enum { FRAGMENT_START, FRAGMENT_AFTER_WORD, FRAGMENT_AFTER_LIST } resume;
} literal_walk_fragment_t;

typedef struct {
  literal_walk_frame_t base;
  literal_rope_t result, documents;
  char closing;
  bool need_command, pipeline_start, ended;
  bool prefix_time;
  enum { LIST_SCANNING, LIST_AFTER_STAGE } resume;
} literal_walk_list_t;

/* A stage keeps its redirects; the list that runs it keeps the pending
 * documents they declare. */
typedef struct {
  literal_walk_frame_t base;
  literal_walk_list_t *list;
  literal_rope_t words, redirects, array_fd_prefix;
  /* Where the word being scanned began; it decides reserved-word rejection. */
  size_t word_start;
  bool compound, brace, assignment_prefix, subscript_blocked;
  enum {
    STAGE_START,
    STAGE_SCANNING,
    STAGE_AFTER_GROUP,
    STAGE_AFTER_REDIRECT,
    STAGE_AFTER_WORD
  } resume;
} literal_walk_stage_t;

typedef struct {
  literal_walk_frame_t base;
  literal_walk_stage_t *stage;
  literal_walk_list_t *list;
  literal_word_t word;
  size_t start, fd_name_end, word_start, close_end;
  const char *operator;
  uint32_t fd;
  shell_source_io_number_t number;
  bool named, combined, document, strip_tabs, duplicate, input;
  bool contextual_target;
  literal_document_t *pending_document;
  enum { REDIRECT_START, REDIRECT_AFTER_WORD, REDIRECT_AFTER_PREPARE } resume;
} literal_walk_redirect_t;

typedef struct {
  literal_walk_frame_t base;
  literal_parser_t child;
  enum { PREPARE_START, PREPARE_AFTER_WORD } resume;
} literal_walk_prepare_t;

/* A failed push marks the parser that owns the root. The frame it could not
 * allocate may belong to a substitution with its own parser. */
static SHELL_NONNULL(1) void literal_walk_fail(literal_walk_t *walk) {
  walk->root->status = SHELL_HEREDOC_WORD_INVALID;
  walk->failed = true;
}

/* A stage, its redirect and its word run as ordinary calls from the frame that
 * asked for them. They are linked into the walk above their parent but live in
 * that caller's locals, so flat source never touches the traversal stack. They
 * reach it only when one of them pushes a child: the unparked chain is copied
 * below that child, outermost first. A parked redirect is owned by the parked
 * stage directly below it. */
static SHELL_NONNULL(1) bool literal_walk_park(literal_walk_t *walk) {
  if (literal_cancelled(walk->root)) {
    walk->failed = true;
    return false;
  }
  literal_walk_frame_t *local[3];
  size_t count = 0;
  while (walk->top && !walk->top->parked) {
    local[count++] = walk->top;
    walk->top = walk->top->parent;
  }
  while (count) {
    literal_walk_frame_t *frame = local[--count];
    size_t size, alignment;
    switch (frame->step) {
    case LITERAL_WALK_STAGE:
      size = sizeof(literal_walk_stage_t);
      alignment = _Alignof(literal_walk_stage_t);
      break;
    case LITERAL_WALK_REDIRECT:
      size = sizeof(literal_walk_redirect_t);
      alignment = _Alignof(literal_walk_redirect_t);
      break;
    default: /* The only other local step is a word scan. */
      size = sizeof(literal_walk_word_t);
      alignment = _Alignof(literal_walk_word_t);
      break;
    }
    shell_source_stack_mark_t mark = shell_source_stack_mark();
    literal_walk_frame_t *parked = shell_source_stack_push(size, alignment);
    if (!parked) {
      literal_walk_fail(walk);
      return false;
    }
    memcpy(parked, frame, size);
    parked->parent = walk->top;
    parked->mark = mark;
    parked->parked = true;
    if (frame->step == LITERAL_WALK_REDIRECT)
      ((literal_walk_redirect_t *)parked)->stage =
          (literal_walk_stage_t *)walk->top;
    walk->top = parked;
  }
  return true;
}

static SHELL_NONNULL(1, 2) void *literal_walk_push(literal_walk_t *walk,
                                                   literal_parser_t *parser,
                                                   literal_walk_step_t step,
                                                   size_t size,
                                                   size_t alignment) {
  if (!literal_walk_park(walk))
    return NULL;
  shell_source_stack_mark_t mark = shell_source_stack_mark();
  literal_walk_frame_t *frame = shell_source_stack_push(size, alignment);
  if (!frame) {
    literal_walk_fail(walk);
    return NULL;
  }
  /* Word frames receive a complete initializer from literal_word_start.
   * Other push helpers initialize only selected members after the base. */
  if (step != LITERAL_WALK_WORD)
    memset(frame, 0, size);
  *frame = (literal_walk_frame_t){walk->top, parser, mark, step, true};
  walk->top = frame;
  return frame;
}

#define LITERAL_WALK_PUSH(walk, parser, step, type)                            \
  literal_walk_push(walk, parser, step, sizeof(type), _Alignof(type))

/* Links a unit's locals above its parent, which also supplies the parser. */
static SHELL_NONNULL(1, 2,
                     3) void literal_walk_link(literal_walk_t *walk,
                                               literal_walk_frame_t *local,
                                               literal_walk_frame_t *parent,
                                               literal_walk_step_t step) {
  *local = (literal_walk_frame_t){
      .parent = parent, .parser = parent->parser, .step = step};
  walk->top = local;
}

/* A directly called unit either finished, leaving the walk at its parent, or
 * pushed a child after parking itself. In the second case the caller's own
 * locals are no longer the live state and it must return to the walk loop. */
static SHELL_NONNULL(1, 2) bool literal_walk_finished(
    literal_walk_t *walk, const literal_walk_frame_t *parent) {
  return !walk->failed && walk->top == parent;
}

static SHELL_NONNULL(1, 2) void literal_walk_pop(
    literal_walk_t *walk, const literal_walk_frame_t *frame) {
  literal_walk_frame_t *parent = frame->parent;
  shell_source_stack_mark_t mark = frame->mark;
  walk->top = parent;
  if (frame->parked)
    shell_source_stack_rewind(mark);
}

/* Fills a word unit. The caller supplies its base by pushing or linking it. */
static SHELL_NONNULL(1, 2) void literal_word_start(
    literal_walk_word_t *frame, literal_parser_t *parser, char closing,
    bool inherited_double, bool arithmetic, bool subscript_context) {
  *frame = (literal_walk_word_t){.word = {.start = parser->position},
                                 .raw = parser->position,
                                 .closing = closing,
                                 .inherited_double = inherited_double,
                                 .arithmetic = arithmetic,
                                 .resume = subscript_context ? WORD_PREFIX
                                                             : WORD_SCANNING,
                                 .parameter = PARAMETER_PART};
}

static SHELL_NONNULL(1, 2) bool literal_walk_push_word(
    literal_walk_t *walk, literal_parser_t *parser, char closing,
    bool inherited_double, bool arithmetic, bool subscript_context) {
  literal_walk_word_t *frame =
      LITERAL_WALK_PUSH(walk, parser, LITERAL_WALK_WORD, literal_walk_word_t);
  if (!frame)
    return false;
  literal_walk_frame_t base = frame->base;
  literal_word_start(frame, parser, closing, inherited_double, arithmetic,
                     subscript_context);
  frame->base = base;
  return true;
}

static SHELL_NONNULL(1, 2) bool literal_walk_push_fragment(
    literal_walk_t *walk, literal_parser_t *parser, bool inherited_double) {
  literal_walk_fragment_t *frame = LITERAL_WALK_PUSH(
      walk, parser, LITERAL_WALK_FRAGMENT, literal_walk_fragment_t);
  if (!frame)
    return false;
  frame->start = parser->position;
  frame->inherited_double = inherited_double;
  frame->resume = FRAGMENT_START;
  return true;
}

static SHELL_NONNULL(1, 2) bool literal_walk_push_list(literal_walk_t *walk,
                                                       literal_parser_t *parser,
                                                       char closing) {
  literal_walk_list_t *frame =
      LITERAL_WALK_PUSH(walk, parser, LITERAL_WALK_LIST, literal_walk_list_t);
  if (!frame)
    return false;
  frame->closing = closing;
  frame->pipeline_start = true;
  frame->resume = LIST_SCANNING;
  return true;
}

/* Fills a redirect unit of the stage that is scanning it. */
static SHELL_NONNULL(1, 2) void literal_redirect_start(
    literal_walk_redirect_t *frame, literal_walk_stage_t *stage) {
  *frame = (literal_walk_redirect_t){
      .stage = stage, .list = stage->list, .resume = REDIRECT_START};
}

/* Fills the stage unit of the list that is scanning it. */
static SHELL_NONNULL(1, 2) void literal_stage_start(literal_walk_stage_t *frame,
                                                    literal_walk_list_t *list) {
  *frame = (literal_walk_stage_t){
      .list = list, .assignment_prefix = true, .resume = STAGE_START};
}

static SHELL_NONNULL(1, 2, 3) bool literal_walk_push_prepare(
    literal_walk_t *walk, literal_parser_t *parser,
    const shell_source_pending_heredoc_t *pending) {
  literal_walk_prepare_t *frame = LITERAL_WALK_PUSH(
      walk, parser, LITERAL_WALK_PREPARE, literal_walk_prepare_t);
  if (!frame)
    return false;
  frame->child = (literal_parser_t){.input = pending->word,
                                    .length = pending->word_length,
                                    .build = true,
                                    .status = SHELL_HEREDOC_WORD_COMPLETE};
  frame->resume = PREPARE_START;
  return true;
}

static SHELL_NONNULL(1, 2) void literal_walk_finish_word(
    literal_walk_t *walk, literal_walk_word_t *frame) {
  literal_parser_t *parser = frame->base.parser;
  literal_raw(parser, &frame->word.spelling, frame->raw, parser->position,
              frame->quote == '\'');
  if (frame->quote && parser->status == SHELL_HEREDOC_WORD_COMPLETE)
    parser->status = SHELL_HEREDOC_WORD_INCOMPLETE;
  frame->word.end = parser->position;
  if (!frame->closing && parser->status == SHELL_HEREDOC_WORD_COMPLETE &&
      frame->word.start < frame->word.end) {
    size_t open = shell_source_array_fd_subscript_open(
        parser->input, parser->length, frame->word.start, frame->word.end);
    if (open < frame->word.end) {
      if (walk->scheduled && parser->input == walk->root->input) {
        frame->array_fd_open = open;
        frame->resume = WORD_AFTER_ARRAY_FD;
        if (literal_walk_park(walk))
          walk->subscript = open;
        return;
      }
      size_t after;
      frame->word.array_fd =
          shell_source_skip_array_subscript(parser->input, frame->word.end,
                                            open, &after) &&
          shell_source_array_fd_after_subscript(parser->input, frame->word.end,
                                                open, after);
    }
  }
  walk->word = frame->word;
  literal_walk_pop(walk, &frame->base);
}

static SHELL_NONNULL(1, 2) void literal_walk_finish_balanced(
    literal_walk_t *walk, literal_walk_word_t *frame) {
  literal_parser_t *parser = frame->base.parser;
  literal_join(&frame->word.spelling, walk->word.spelling);
  if (parser->status == SHELL_HEREDOC_WORD_COMPLETE) {
    if (parser->position == parser->length)
      parser->status = SHELL_HEREDOC_WORD_INCOMPLETE;
    else {
      literal_raw(parser, &frame->word.spelling, parser->position,
                  parser->position + 1, false);
      parser->position++;
    }
  }
  parser->depth--;
  frame->raw = parser->position;
  frame->resume = WORD_SCANNING;
}

/* Bash uses different lexical rules for ordinary words, quoted strings,
 * parameter matched pairs, arithmetic matched pairs and extglob patterns.
 * In a plain pattern, unquoted substitution-like bytes only participate in
 * parenthesis balancing. Arithmetic pairs recognize command substitutions,
 * but ordinary ${ and $[ do not open independent matched pairs there. */
static SHELL_NONNULL(1, 2) bool literal_word_fragment_open(
    const literal_walk_word_t *frame, const literal_parser_t *parser,
    size_t position) {
  const char *input = parser->input;
  size_t length = parser->length;
  char c = input[position];
  if (frame->quote)
    return c == '$' &&
           shell_source_heredoc_fragment_open(input, length, position);
  if (!frame->closing || frame->closing == '}')
    return shell_source_heredoc_fragment_open(input, length, position);
  if (!frame->arithmetic || c != '$')
    return false;
  size_t next = shell_source_logical_following(input, length, position);
  if (next == length)
    return false;
  if (input[next] == '(')
    return true;
  if (input[next] != '{')
    return false;
  /* Keep the explicit unsupported current-shell substitution check. */
  size_t first =
      shell_source_skip_escaped_line_endings(input, length, next + 1);
  return first < length && (shell_source_space((unsigned char)input[first]) ||
                            input[first] == '|');
}

static SHELL_NONNULL(1, 2) void literal_walk_word(literal_walk_t *walk,
                                                  literal_walk_word_t *frame) {
  literal_parser_t *parser = frame->base.parser;
  if (frame->resume == WORD_AFTER_ARRAY_FD) {
    walk->word = frame->word;
    literal_walk_pop(walk, &frame->base);
    return;
  }
  if (frame->resume == WORD_PREFIX) {
    frame->resume = WORD_SCANNING;
    if (walk->scheduled && parser->input == walk->root->input) {
      size_t open = shell_source_word_subscript_open(
          parser->input, parser->length, parser->position);
      if (open < parser->length) {
        frame->subscript_open = open;
        if (literal_walk_park(walk))
          walk->subscript = open;
        return;
      }
    } else if (!shell_source_word_subscript(
                   parser->input, parser->length, parser->position,
                   &frame->subscript_open, &frame->subscript_after))
      frame->subscript_open = frame->subscript_after = 0;
  }
  if (frame->resume == WORD_AFTER_FRAGMENT) {
    literal_join(&frame->word.spelling, walk->rope);
    frame->raw = parser->position;
    frame->resume = WORD_SCANNING;
  } else if (frame->resume == WORD_AFTER_BALANCED) {
    literal_walk_finish_balanced(walk, frame);
  }
  while (parser->position < parser->length &&
         parser->status == SHELL_HEREDOC_WORD_COMPLETE) {
    size_t position = parser->position;
    SHELL_SOURCE_WORD_SCAN(1);
    SHELL_SOURCE_DELIMITER_SCAN(parser->input, position);
    if (shell_source_work_exhausted()) {
      parser->status = SHELL_HEREDOC_WORD_INCOMPLETE;
      break;
    }
    char c = parser->input[position];
    /* Removed physical continuations are not parameter bytes. In particular,
     * a leading continuation must not turn ${#name...} into a pattern and
     * change ANSI-C protection (and the terminating line) inside quotes. */
    if (c == '\\' && frame->quote != '\'' && position + 1 < parser->length &&
        parser->input[position + 1] == '\n') {
      parser->position += 2;
      continue;
    }
    /* Bash's matched-pair lexer changes ANSI-C protection in double-quoted
     * parameter patterns. Record that state during this walk, not by
     * rescanning a selector (which may itself contain a large nested
     * fragment). */
    if (frame->closing == '}' && !frame->quote) {
      if (frame->parameter == PARAMETER_PART && frame->parameter_byte &&
          shell_ascii_in("#%/^,", c))
        frame->parameter = PATTERN_PART;
      else if (frame->parameter == PARAMETER_PART &&
               shell_ascii_in("#%^,~:-=?+/", c))
        frame->parameter = OPERATOR_PART;
      else if (frame->parameter == OPERATOR_PART &&
               !shell_ascii_in("#%^,~:-=?+/", c))
        frame->parameter = WORD_PART;
      frame->parameter_byte = true;
    }
    if (c == '\\' && frame->quote != '\'') {
      if (position + 1 == parser->length) {
        parser->status = SHELL_HEREDOC_WORD_INCOMPLETE;
        break;
      }
      if (!frame->quote && !frame->closing &&
          parser->input[position + 1] != '\n')
        frame->word.quoted = true;
      parser->position += 2;
      continue;
    }
    if (frame->quote == '\'') {
      parser->position++;
      if (c == '\'') {
        literal_raw(parser, &frame->word.spelling, frame->raw, parser->position,
                    true);
        frame->raw = parser->position;
        frame->quote = '\0';
      }
      continue;
    }
    if (shell_source_skip_pid_parameter(parser->input, parser->length, position,
                                        &parser->position))
      continue;
    if (literal_word_fragment_open(frame, parser, position)) {
      literal_raw(parser, &frame->word.spelling, frame->raw, position, false);
      frame->resume = WORD_AFTER_FRAGMENT;
      (void)literal_walk_push_fragment(
          walk, parser, frame->inherited_double || frame->quote == '"');
      return;
    }
    if (!frame->quote && c == '$' &&
        shell_source_logical_next_is(parser->input, parser->length, position,
                                     '"', NULL)) {
      parser->status = SHELL_HEREDOC_WORD_INVALID;
      break;
    }
    if (!frame->quote && c == '$' &&
        shell_source_logical_next_is(parser->input, parser->length, position,
                                     '\'', NULL)) {
      size_t after = position;
      if (parser->build) {
        /* The declaration admitted this complete quote already. Construction
         * needs its extent, not another unsupported-feature validation. */
        if (!shell_source_skip_complete_ansi_c_quote(
                parser->input, parser->length, position, &after)) {
          parser->status = SHELL_HEREDOC_WORD_INCOMPLETE;
          break;
        }
      } else {
        bool has_nul, locale_dependent;
        if (!shell_source_ansi_c_quote_facts(parser->input, parser->length,
                                             &after, &has_nul,
                                             &locale_dependent)) {
          parser->status = SHELL_HEREDOC_WORD_INCOMPLETE;
          break;
        }
        if (locale_dependent) {
          parser->status = SHELL_HEREDOC_WORD_INVALID;
          break;
        }
      }
      literal_raw(parser, &frame->word.spelling, frame->raw, position, false);
      literal_append(parser, &frame->word.spelling,
                     literal_piece(parser,
                                   frame->inherited_double &&
                                           frame->parameter != PATTERN_PART
                                       ? LIT_ANSI_RAW
                                       : LIT_ANSI,
                                   parser->input + position, after - position));
      if (!frame->closing)
        frame->word.quoted = true;
      parser->position = frame->raw = after;
      continue;
    }
    if (c == '`') {
      size_t after = position;
      if (!shell_source_skip_complete_backtick(parser->input, parser->length,
                                               position, &after)) {
        parser->status = SHELL_HEREDOC_WORD_INCOMPLETE;
        break;
      }
      parser->position = after;
      continue;
    }
    size_t extglob_open;
    if (!frame->closing && !frame->quote && shell_ascii_in("@?+!*", c) &&
        shell_source_logical_next_is(parser->input, parser->length, position,
                                     '(', &extglob_open)) {
      /* Enter first: on refusal the unfinished span closes the word once. */
      if (!literal_enter(parser))
        break;
      literal_raw(parser, &frame->word.spelling, frame->raw, extglob_open + 1,
                  false);
      parser->position = extglob_open + 1;
      frame->resume = WORD_AFTER_BALANCED;
      (void)literal_walk_push_word(walk, parser, ')', frame->inherited_double,
                                   frame->arithmetic, false);
      return;
    }
    if (c == '\'' && !frame->quote) {
      literal_raw(parser, &frame->word.spelling, frame->raw, position, false);
      if (!frame->closing)
        frame->word.quoted = true;
      frame->quote = c;
      frame->raw = position;
    } else if (c == '"') {
      if (!frame->closing)
        frame->word.quoted = true;
      frame->quote = frame->quote ? '\0' : '"';
    } else if (!frame->quote && frame->closing && c == frame->closing) {
      break;
    } else if (!frame->quote && ((frame->closing == ')' && c == '(') ||
                                 (frame->closing == ']' && c == '['))) {
      /* Enter first: on refusal the unfinished span closes the word once. */
      if (!literal_enter(parser))
        break;
      literal_raw(parser, &frame->word.spelling, frame->raw, position + 1,
                  false);
      parser->position++;
      frame->resume = WORD_AFTER_BALANCED;
      (void)literal_walk_push_word(walk, parser, frame->closing,
                                   frame->inherited_double, frame->arithmetic,
                                   false);
      return;
    } else if (!frame->quote && !frame->closing &&
               !shell_source_subscript_member(position, frame->subscript_open,
                                              frame->subscript_after,
                                              (unsigned char)c) &&
               (shell_source_space((unsigned char)c) ||
                shell_ascii_in(";&|<>()", c))) {
      if (shell_source_pending_process_opener(parser->input, parser->length,
                                              position)) {
        parser->position = parser->length;
        parser->status = SHELL_HEREDOC_WORD_INCOMPLETE;
      }
      break;
    }
    parser->position++;
  }
  literal_walk_finish_word(walk, frame);
}

static SHELL_NONNULL(1, 2) void literal_walk_finish_fragment(
    literal_walk_t *walk, literal_walk_fragment_t *frame) {
  literal_parser_t *parser = frame->base.parser;
  if (parser->status == SHELL_HEREDOC_WORD_COMPLETE &&
      shell_source_resource_error() == SHELL_OK)
    shell_source_index_put(parser->input, parser->length, frame->start,
                           SHELL_SOURCE_INDEX_LITERAL_FRAGMENT,
                           parser->position, parser->max_depth - parser->depth);
  if (parser->max_depth < frame->previous_max)
    parser->max_depth = frame->previous_max;
  walk->rope = frame->result;
  literal_walk_pop(walk, &frame->base);
}

static SHELL_NONNULL(1, 2) void literal_walk_fragment(
    literal_walk_t *walk, literal_walk_fragment_t *frame) {
  literal_parser_t *parser = frame->base.parser;
  if (frame->resume == FRAGMENT_AFTER_WORD) {
    literal_join(&frame->result, walk->word.spelling);
    if (parser->status == SHELL_HEREDOC_WORD_COMPLETE) {
      if (parser->position == parser->length)
        parser->status = SHELL_HEREDOC_WORD_INCOMPLETE;
      else {
        literal_raw(parser, &frame->result, parser->position,
                    parser->position + 1, false);
        parser->position++;
      }
    }
    parser->depth--;
    literal_walk_finish_fragment(walk, frame);
    return;
  }
  if (frame->resume == FRAGMENT_AFTER_LIST) {
    literal_rope_t body = walk->rope;
    /* Only the substitution owns this queue. A nested group may close
     * before the header newline which introduces its pending bodies. */
    if (frame->child.pending_count &&
        frame->child.status == SHELL_HEREDOC_WORD_COMPLETE)
      frame->child.status = SHELL_HEREDOC_WORD_INVALID;
    parser->position = frame->child.position;
    parser->status = frame->child.status;
    if (parser->max_depth < frame->child.max_depth)
      parser->max_depth = frame->child.max_depth;
    parser->depth--;
    /* parse_comsub separates a leading subshell from the dollar opener so
     * its printed spelling cannot turn into arithmetic on the next parse. */
    if (body.first && body.first->text && body.first->length &&
        body.first->text[0] == '(')
      literal_text(parser, &frame->result, " ");
    literal_join(&frame->result, body);
    literal_text(parser, &frame->result, ")");
    literal_walk_finish_fragment(walk, frame);
    return;
  }
  size_t after, height;
  /* A cached boundary is reusable only with the full source extent and the
   * same remaining structural budget as a fresh matched-pair walk. */
  if (!parser->build &&
      shell_source_index_get(parser->input, parser->length, frame->start,
                             SHELL_SOURCE_INDEX_LITERAL_FRAGMENT, &after,
                             &height) &&
      after <= parser->length) {
    if (height >= SHELL_MAX_SUBCOMMANDS - parser->depth) {
      shell_source_structural_fail();
      parser->status = SHELL_HEREDOC_WORD_INVALID;
    } else {
      if (parser->max_depth < parser->depth + height)
        parser->max_depth = parser->depth + (unsigned)height;
      parser->position = after;
      frame->result.any = true;
    }
    walk->rope = frame->result;
    literal_walk_pop(walk, &frame->base);
    return;
  }
  size_t open = shell_source_logical_following(parser->input, parser->length,
                                               frame->start);
  /* A stopped continuation replay returns the end sentinel, not an opener.
   * This frame has not entered a child or changed max_depth yet. */
  if (open >= parser->length || shell_source_resource_error() != SHELL_OK) {
    parser->status = SHELL_HEREDOC_WORD_INCOMPLETE;
    walk->rope = frame->result;
    literal_walk_pop(walk, &frame->base);
    return;
  }
  char kind = parser->input[open];
  parser->position = open + 1;
  size_t first = shell_source_skip_escaped_line_endings(
      parser->input, parser->length, parser->position);
  if (kind == '{' && first < parser->length &&
      (shell_source_space((unsigned char)parser->input[first]) ||
       parser->input[first] == '|')) {
    /* Bash 5.3 current-shell substitutions require their own command
     * semantics and printer. They are not ordinary literal parameters. */
    parser->status = SHELL_HEREDOC_WORD_INVALID;
    walk->rope = frame->result;
    literal_walk_pop(walk, &frame->base);
    return;
  }
  frame->previous_max = parser->max_depth;
  parser->max_depth = parser->depth;
  literal_raw(parser, &frame->result, frame->start, parser->position, false);
  /* parse_comsub delegates an immediate second '(' to matched-pair lexing,
   * even if execution would later select a subshell fallback. Preserve that
   * balanced spelling; do not speculate about execution grammar or print it
   * as a parsed command tree. */
  if (kind == '{' || kind == '[' ||
      shell_source_logical_next_is(parser->input, parser->length, open, '(',
                                   NULL)) {
    /* Literal word grouping deliberately does not validate a parameter
     * selector or evaluate an arithmetic expression. Bash does neither for
     * delimiters. */
    char close = kind == '{' ? '}' : kind == '[' ? ']' : ')';
    bool arithmetic = kind != '{';
    bool inherited = arithmetic ? false : frame->inherited_double;
    if (!literal_enter(parser)) {
      literal_walk_finish_fragment(walk, frame);
      return;
    }
    frame->resume = FRAGMENT_AFTER_WORD;
    (void)literal_walk_push_word(walk, parser, close, inherited, arithmetic,
                                 false);
    return;
  }
  if (!literal_enter(parser)) {
    literal_walk_finish_fragment(walk, frame);
    return;
  }
  /* A recursive substitution has its own pending heredoc queue. Parentheses
   * used only for grouping a list keep the enclosing queue instead. Queue
   * nodes are reserved in source scratch only when a document is declared:
   * a nested substitution with no heredocs must not reserve a full queue. */
  frame->child = (literal_parser_t){
      .input = parser->input,
      .length = parser->length,
      .position = parser->position,
      .depth = parser->depth,
      .max_depth = parser->depth,
      .build = parser->build,
      .status = SHELL_HEREDOC_WORD_COMPLETE,
  };
  frame->resume = FRAGMENT_AFTER_LIST;
  (void)literal_walk_push_list(walk, &frame->child, ')');
}

static SHELL_NONNULL(1, 2) void literal_walk_finish_redirect(
    literal_walk_t *walk, literal_walk_redirect_t *frame) {
  walk->boolean = true;
  literal_walk_pop(walk, &frame->base);
}

static SHELL_NONNULL(1, 2) void literal_walk_prepare(
    literal_walk_t *walk, literal_walk_prepare_t *frame) {
  if (frame->resume == PREPARE_START) {
    frame->resume = PREPARE_AFTER_WORD;
    (void)literal_walk_push_word(walk, &frame->child, '\0', false, false,
                                 false);
    return;
  }
  literal_parser_t *parser = frame->base.parser;
  if (frame->child.status == SHELL_HEREDOC_WORD_COMPLETE)
    walk->delimiter = literal_prepare_word(walk->word);
  else
    walk->delimiter = (shell_source_heredoc_delimiter_t){0};
  if (!walk->delimiter.bytes)
    parser->status = SHELL_HEREDOC_WORD_INVALID;
  literal_walk_pop(walk, &frame->base);
}

static SHELL_NONNULL(1, 2) void literal_walk_redirect(
    literal_walk_t *walk, literal_walk_redirect_t *frame) {
  literal_parser_t *parser = frame->base.parser;
  literal_rope_t *redirects = &frame->stage->redirects;
  literal_rope_t *documents = &frame->list->documents;
  literal_document_t *doc = frame->pending_document;
  if (frame->resume == REDIRECT_AFTER_PREPARE) {
    doc->delimiter = walk->delimiter;
    goto document_ready;
  }
  if (frame->resume == REDIRECT_START) {
    size_t op;
    frame->start = op = parser->position;
    frame->named =
        frame->stage->array_fd_prefix.any ||
        shell_source_parse_named_fd_at_word_start(
            parser->input, frame->start, parser->length, &frame->fd_name_end);
    frame->number = SHELL_SOURCE_IO_NUMBER_NONE;
    if (frame->stage->array_fd_prefix.any)
      op = frame->start;
    else if (frame->named)
      op = frame->fd_name_end;
    else
      frame->number = shell_source_parse_io_number(
          parser->input, frame->start, parser->length, &op, &frame->fd);
    if (literal_cancelled(parser)) {
      literal_walk_finish_redirect(walk, frame);
      return;
    }
    op = shell_source_skip_escaped_line_endings(parser->input, parser->length,
                                                op);
    if (op == parser->length ||
        (parser->input[op] != '<' && parser->input[op] != '>' &&
         !(parser->input[op] == '&' &&
           shell_source_logical_next_is(parser->input, parser->length, op, '>',
                                        NULL))) ||
        shell_source_process_substitution_open(parser->input, parser->length,
                                               op, NULL) ||
        /* The number is an ordinary preceding word, as in Bash. */
        frame->number == SHELL_SOURCE_IO_NUMBER_OVERFLOW ||
        /* Combined output has no numeric/named redirector form. */
        (op != frame->start && parser->input[op] == '&')) {
      walk->boolean = false;
      literal_walk_pop(walk, &frame->base);
      return;
    }
    parser->position = op;
    frame->input = parser->input[op] == '<';
    if (literal_punctuation(parser, "&>>")) {
      frame->operator = "&>> ";
      frame->combined = true;
      frame->contextual_target =
          !frame->stage->words.any && frame->stage->redirects.any;
    } else if (literal_punctuation(parser, "&>")) {
      frame->operator = "&> ";
      frame->combined = true;
    } else if (literal_punctuation(parser, "<<<"))
      frame->operator = "<<< ";
    else if (literal_punctuation(parser, "<<-")) {
      frame->operator = "<<-";
      frame->document = frame->strip_tabs = true;
    } else if (literal_punctuation(parser, "<<")) {
      frame->operator = "<<";
      frame->document = true;
    } else if (literal_punctuation(parser, ">>"))
      frame->operator = ">> ";
    else if (literal_punctuation(parser, ">|"))
      frame->operator = ">| ";
    else if (literal_punctuation(parser, "<>"))
      frame->operator = "<> ";
    else if (literal_punctuation(parser, "<&")) {
      frame->operator = "<&";
      frame->duplicate = true;
    } else if (literal_punctuation(parser, ">&")) {
      frame->operator = ">&";
      frame->duplicate = true;
    } else {
      parser->position++;
      frame->operator = frame->input ? "< " : "> ";
    }
    if (!literal_inline_gap(parser)) {
      literal_walk_finish_redirect(walk, frame);
      return;
    }
    frame->word_start = parser->position;
    /* A comment commits the missing-operand error, even when its text
     * contains an apparent substitution closer or a document delimiter. */
    if (frame->word_start < parser->length &&
        parser->input[frame->word_start] == '#') {
      parser->status = SHELL_HEREDOC_WORD_INVALID;
      literal_walk_finish_redirect(walk, frame);
      return;
    }
    frame->close_end =
        frame->duplicate ? shell_source_redirect_close_end(
                               parser->input, frame->word_start, parser->length)
                         : frame->word_start;
    if (frame->close_end != frame->word_start) {
      frame->word =
          (literal_word_t){.start = frame->word_start, .end = frame->close_end};
      literal_raw(parser, &frame->word.spelling, frame->word_start,
                  frame->close_end, false);
      parser->position = frame->close_end;
    } else {
      frame->resume = REDIRECT_AFTER_WORD;
      literal_walk_word_t word;
      literal_word_start(&word, parser, '\0', false, false,
                         frame->contextual_target);
      literal_walk_link(walk, &word.base, &frame->base, LITERAL_WALK_WORD);
      literal_walk_word(walk, &word);
      if (!literal_walk_finished(walk, &frame->base))
        return;
      frame->word = walk->word;
    }
  } else
    frame->word = walk->word;

  literal_word_t word = frame->word;
  bool close_target = frame->close_end != frame->word_start;
  if (word.end == word.start || parser->status != SHELL_HEREDOC_WORD_COMPLETE) {
    if (word.end == parser->length)
      parser->status = SHELL_HEREDOC_WORD_INCOMPLETE;
    else if (parser->status == SHELL_HEREDOC_WORD_COMPLETE)
      parser->status = SHELL_HEREDOC_WORD_INVALID;
    literal_walk_finish_redirect(walk, frame);
    return;
  }
  /* The delimiter-only command printer must still enforce redirect operand
   * token classes. A number or {name} adjacent to a real redirect is a
   * redirector, not a WORD. Only <& and >& also accept NUMBER operands. */
  if (word.end < parser->length &&
      (parser->input[word.end] == '<' || parser->input[word.end] == '>')) {
    shell_lex_redirect_t next;
    if (word.array_fd ||
        (shell_source_redirect_at(parser->input, word.start, parser->length,
                                  &next) &&
         next.operator_start == word.end &&
         (next.named || (next.numeric && !frame->duplicate)))) {
      parser->status = SHELL_HEREDOC_WORD_INVALID;
      literal_walk_finish_redirect(walk, frame);
      return;
    }
  }
  size_t equals;
  if (frame->contextual_target &&
      shell_source_assignment_equals(parser->input + word.start,
                                     word.end - word.start, &equals)) {
    parser->status = SHELL_HEREDOC_WORD_INVALID;
    literal_walk_finish_redirect(walk, frame);
    return;
  }
  if (redirects->any)
    literal_text(parser, redirects, " ");
  uint32_t target_fd = 0;
  size_t target_after = word.start;
  bool digits = frame->duplicate &&
                shell_source_parse_io_number(
                    parser->input, word.start, word.end, &target_after,
                    &target_fd) == SHELL_SOURCE_IO_NUMBER_VALID;
  if (literal_cancelled(parser)) {
    literal_walk_finish_redirect(walk, frame);
    return;
  }
  bool numeric_target = digits && target_after == word.end;
  /* Bash selects word-form moves from lexical spelling, even for quoted,
   * escaped or overflowing fd prefixes. The cached tail already accounts for
   * continuation removal and raw translated NUL at this word boundary. */
  bool move =
      frame->duplicate && !close_target && word.spelling.tail.last == '-';
  bool numeric_move =
      move && digits && target_after < word.end &&
      parser->input[target_after] == '-' &&
      shell_source_skip_escaped_line_endings(parser->input, word.end,
                                             target_after + 1) == word.end;
  if (frame->stage->array_fd_prefix.any)
    literal_word_child(parser, redirects, frame->stage->array_fd_prefix);
  else if (frame->named)
    literal_raw(parser, redirects, frame->start, frame->fd_name_end, false);
  else if (!frame->combined &&
           ((frame->number == SHELL_SOURCE_IO_NUMBER_VALID &&
             frame->fd != (frame->input ? 0u : 1u)) ||
            numeric_target || move || close_target)) {
    if (frame->number == SHELL_SOURCE_IO_NUMBER_VALID) {
      /* Decimal IO_NUMBER spelling is normalized by Bash's parser. */
      char digits_text[16];
      int count = snprintf(digits_text, sizeof(digits_text), "%u", frame->fd);
      char *bytes =
          parser->build ? shell_source_scratch_take((size_t)count) : NULL;
      if (bytes)
        memcpy(bytes, digits_text, (size_t)count);
      literal_append(
          parser, redirects,
          literal_piece(parser, LIT_SINGLE_BYTES, bytes, (size_t)count));
    } else
      literal_text(parser, redirects, frame->input ? "0" : "1");
  }
  literal_text(parser, redirects, close_target ? ">&" : frame->operator);
  if (!frame->document) {
    if (numeric_target || numeric_move) {
      char digits_text[16];
      int count = snprintf(digits_text, sizeof(digits_text), "%u", target_fd);
      char *bytes =
          parser->build ? shell_source_scratch_take((size_t)count) : NULL;
      if (bytes)
        memcpy(bytes, digits_text, (size_t)count);
      literal_append(
          parser, redirects,
          literal_piece(parser, LIT_SINGLE_BYTES, bytes, (size_t)count));
      if (numeric_move)
        literal_text(parser, redirects, "-");
    } else
      literal_word_child(parser, redirects, word.spelling);
    literal_walk_finish_redirect(walk, frame);
    return;
  }
  if (parser->pending_count == SHELL_MAX_SUBCOMMANDS) {
    shell_source_structural_fail();
    parser->status = SHELL_HEREDOC_WORD_INVALID;
    literal_walk_finish_redirect(walk, frame);
    return;
  }
  doc = shell_source_scratch_take_array(1, sizeof(*doc),
                                        _Alignof(literal_document_t));
  if (!doc) {
    parser->status = SHELL_HEREDOC_WORD_INVALID;
    literal_walk_finish_redirect(walk, frame);
    return;
  }
  frame->pending_document = doc;
  *doc = (literal_document_t){.strip_tabs = frame->strip_tabs};
  if (parser->build)
    doc->delimiter = literal_prepare_word(word);
  else {
    const shell_source_pending_heredoc_t pending = {
        parser->input + word.start, word.end - word.start, frame->strip_tabs};
    /* Validation spells the delimiter without building a rope. A word
     * without command fragments decodes flat, as construction does. A word
     * with them needs the printed spelling of the literal walker, which
     * builds in the child's own arena, so that both modes match the same
     * closing delimiter. */
    bool grouped;
    if (!shell_source_heredoc_needs_printer(&pending, &grouped)) {
      parser->status = SHELL_HEREDOC_WORD_INVALID;
      literal_walk_finish_redirect(walk, frame);
      return;
    }
    if (!grouped) {
      if (!shell_source_prepare_flat_heredoc(&pending, &doc->delimiter)) {
        parser->status = SHELL_HEREDOC_WORD_INVALID;
        literal_walk_finish_redirect(walk, frame);
        return;
      }
      goto document_ready;
    }
    frame->resume = REDIRECT_AFTER_PREPARE;
    (void)literal_walk_push_prepare(walk, parser, &pending);
    return;
  }
document_ready:
  if (!doc->delimiter.bytes) {
    parser->status = SHELL_HEREDOC_WORD_INVALID;
    literal_walk_finish_redirect(walk, frame);
    return;
  }
  if (parser->pending_last)
    parser->pending_last->next = doc;
  else
    parser->pending_first = doc;
  parser->pending_last = doc;
  parser->pending_count++;
  literal_piece_t *delimiter =
      literal_piece(parser, LIT_SINGLE_BYTES,
                    (const char *)doc->delimiter.bytes, doc->delimiter.length);
  literal_rope_t delimiter_rope = {0};
  literal_append(parser, &delimiter_rope, delimiter);
  if (doc->delimiter.quoted) {
    literal_piece_t *quoted = literal_piece(parser, LIT_QUOTED_CHILD, NULL, 0);
    if (quoted)
      quoted->child = delimiter;
    literal_append(parser, redirects, quoted);
  } else
    literal_child(parser, redirects, delimiter_rope);
  doc->body = literal_piece(parser, LIT_DOCUMENT, NULL, 0);
  literal_append(parser, documents, doc->body);
  literal_child(parser, documents, delimiter_rope);
  literal_text(parser, documents, "\n");
  literal_walk_finish_redirect(walk, frame);
}

static SHELL_NONNULL(1, 2) void literal_walk_finish_stage(
    literal_walk_t *walk, literal_walk_stage_t *frame) {
  literal_parser_t *parser = frame->base.parser;
  literal_rope_t result = {0};
  if (frame->words.any || frame->redirects.any) {
    literal_join(&result, frame->words);
    if (frame->words.any && frame->redirects.any)
      literal_text(parser, &result, " ");
    literal_join(&result, frame->redirects);
  }
  walk->rope = result;
  literal_walk_pop(walk, &frame->base);
}

/* The list calls a stage, and a stage calls its redirect and its words. A call
 * returns to the walk loop as soon as the callee pushes a child. */
static SHELL_NONNULL(1,
                     2) void literal_walk_stage(literal_walk_t *walk,
                                                literal_walk_stage_t *frame) {
  literal_parser_t *parser = frame->base.parser;
  for (;;) {
    if (literal_cancelled(parser))
      break;
    if (frame->resume == STAGE_START) {
      if (!literal_gap(parser) || parser->position == parser->length)
        break;
      size_t start = parser->position;
      frame->brace = shell_source_match_plain_word(
          parser->input, parser->length, start, "{", 1, NULL);
      if (parser->input[start] == '(' &&
          shell_source_logical_next_is(parser->input, parser->length, start,
                                       '(', NULL)) {
        /* Command-position ((...)) is outside the supported grammar. Do not
         * silently print it as nested subshells and choose a different
         * delimiter. */
        parser->status = SHELL_HEREDOC_WORD_INVALID;
        break;
      }
      if (parser->input[start] == '(' || frame->brace) {
        if (!literal_enter(parser))
          break;
        frame->compound = true;
        parser->position++;
        literal_text(parser, &frame->words, frame->brace ? "{ " : "( ");
        frame->resume = STAGE_AFTER_GROUP;
        (void)literal_walk_push_list(walk, parser, frame->brace ? '}' : ')');
        return;
      }
      frame->resume = STAGE_SCANNING;
    } else if (frame->resume == STAGE_AFTER_GROUP) {
      literal_rope_t body = walk->rope;
      if (!body.any && parser->status == SHELL_HEREDOC_WORD_COMPLETE)
        parser->status = SHELL_HEREDOC_WORD_INVALID;
      bool terminated = body.tail.last == '\n' ||
                        (body.tail.previous == ' ' && body.tail.last == '&');
      literal_join(&frame->words, body);
      literal_text(parser, &frame->words,
                   frame->brace ? (terminated ? " }" : "; }") : " )");
      parser->depth--;
      frame->resume = STAGE_SCANNING;
    } else if (frame->resume == STAGE_AFTER_REDIRECT) {
      if (walk->boolean) {
        frame->array_fd_prefix = (literal_rope_t){0};
        /* A redirect after an assignment ends command-word bracket framing.
         * A leading redirect, before any assignment, does not. */
        if (frame->assignment_prefix && frame->words.any)
          frame->subscript_blocked = true;
        frame->resume = STAGE_SCANNING;
      } else {
        size_t start = parser->position;
        if (start == parser->length ||
            shell_ascii_in(";&|()", parser->input[start]) ||
            parser->input[start] == '\n')
          break;
        bool possible_array_fd = false;
        if (frame->compound && parser->input[start] == '{') {
          size_t name = shell_source_logical_following(parser->input,
                                                       parser->length, start);
          size_t bracket = shell_source_prefix_identifier_end(
              parser->input, parser->length, name);
          possible_array_fd = bracket != name && bracket < parser->length &&
                              parser->input[bracket] == '[';
        }
        if (frame->compound && !possible_array_fd) {
          /* A descriptor prefix or final escape can still precede a redirect.
           */
          size_t diagnostic;
          parser->status = shell_source_pending_fd_prefix(
                               parser->input, start, parser->length,
                               &diagnostic) != SHELL_SOURCE_FD_PREFIX_NONE
                               ? SHELL_HEREDOC_WORD_INCOMPLETE
                               : SHELL_HEREDOC_WORD_INVALID;
          break;
        }
        frame->word_start = start;
        frame->resume = STAGE_AFTER_WORD;
        literal_walk_word_t word;
        literal_word_start(&word, parser, '\0', false, false,
                           frame->assignment_prefix &&
                               !frame->subscript_blocked);
        literal_walk_link(walk, &word.base, &frame->base, LITERAL_WALK_WORD);
        literal_walk_word(walk, &word);
        if (!literal_walk_finished(walk, &frame->base))
          return;
        continue;
      }
    } else {
      /* An unfinished word need not have consumed any bytes (a final escape,
       * for example), and its received spelling may look like a reserved word.
       * Neither observation overrides the word scanner's result. */
      literal_word_t word = walk->word;
      size_t start = frame->word_start;
      if (parser->status != SHELL_HEREDOC_WORD_COMPLETE)
        break;
      /* At received EOF this word can still gain a suffix, so an apparent
       * reserved word is not yet an unsupported construct. The substitution
       * itself also still needs its closing delimiter. */
      if (word.end == parser->length) {
        parser->status = SHELL_HEREDOC_WORD_INCOMPLETE;
        break;
      }
      if (word.array_fd) {
        /* A REDIR_WORD belongs to the redirect list, not argv. The ordinary
         * word walk has already produced its normalized lexical spelling. */
        frame->array_fd_prefix = word.spelling;
      } else {
        if (frame->compound || word.end == start ||
            (!frame->words.any && !frame->redirects.any &&
             literal_reserved(parser, start, word.end))) {
          parser->status = SHELL_HEREDOC_WORD_INVALID;
          break;
        }
        if (frame->assignment_prefix) {
          size_t equals;
          frame->assignment_prefix = shell_source_assignment_equals(
              parser->input + start, word.end - start, &equals);
        }
        if (frame->words.any)
          literal_text(parser, &frame->words, " ");
        literal_word_child(parser, &frame->words, word.spelling);
      }
      frame->resume = STAGE_SCANNING;
    }
    if (parser->status != SHELL_HEREDOC_WORD_COMPLETE)
      break;
    if (!literal_gap(parser))
      break;
    frame->resume = STAGE_AFTER_REDIRECT;
    literal_walk_redirect_t redirect;
    literal_redirect_start(&redirect, frame);
    literal_walk_link(walk, &redirect.base, &frame->base,
                      LITERAL_WALK_REDIRECT);
    literal_walk_redirect(walk, &redirect);
    if (!literal_walk_finished(walk, &frame->base))
      return;
  }
  literal_walk_finish_stage(walk, frame);
}

static SHELL_NONNULL(1, 2) void literal_walk_finish_list(
    literal_walk_t *walk, literal_walk_list_t *frame) {
  literal_flush(frame->base.parser, &frame->result, &frame->documents);
  walk->rope = frame->result;
  literal_walk_pop(walk, &frame->base);
}

static SHELL_NONNULL(1, 2) void literal_walk_list(literal_walk_t *walk,
                                                  literal_walk_list_t *frame) {
  literal_parser_t *parser = frame->base.parser;
  while (parser->status == SHELL_HEREDOC_WORD_COMPLETE &&
         !literal_cancelled(parser)) {
    if (frame->resume == LIST_AFTER_STAGE) {
      /* A failed stage is final. Its status decides between unfinished and
       * invalid source; no connector or comment is examined after it. */
      if (parser->status != SHELL_HEREDOC_WORD_COMPLETE)
        break;
      literal_rope_t stage = walk->rope;
      /* Bash 5.3's nullcmd_terminator also admits a background connector.
       * A literal empty timed pipeline must use the same grammar here as in
       * the ordinary tokenizer. */
      if (!stage.any && frame->prefix_time &&
          parser->position < parser->length &&
          (parser->input[parser->position] == ';' ||
           parser->input[parser->position] == '\n' ||
           (parser->input[parser->position] == '&' &&
            !shell_source_logical_next_is(parser->input, parser->length,
                                          parser->position, '&', NULL))))
        stage.any = true;
      if (!stage.any) {
        bool pending = parser->position == parser->length;
        if (!pending && parser->input[parser->position] == '&') {
          /* An isolated ampersand can still become a combined redirector. */
          size_t following = shell_source_logical_following(
              parser->input, parser->length, parser->position);
          pending =
              following == parser->length || (following + 1 == parser->length &&
                                              parser->input[following] == '\\');
        }
        parser->status = pending ? SHELL_HEREDOC_WORD_INCOMPLETE
                                 : SHELL_HEREDOC_WORD_INVALID;
        break;
      }
      literal_join(&frame->result, stage);
      frame->need_command = false;
      frame->ended = false;
      if (!literal_gap(parser))
        break;
      if (parser->position == parser->length) {
        parser->status = SHELL_HEREDOC_WORD_INCOMPLETE;
        break;
      }
      if (literal_at_closer(parser, frame->closing)) {
        frame->resume = LIST_SCANNING;
        continue;
      }
      const char *connector;
      bool pipe = false;
      if (literal_punctuation(parser, "|&")) {
        literal_text(parser, &frame->result, " 2>&1");
        connector = " |";
        pipe = true;
      } else if (literal_punctuation(parser, "&&"))
        connector = " &&";
      else if (literal_punctuation(parser, "||"))
        connector = " ||";
      else if (literal_punctuation(parser, "|")) {
        connector = " |";
        pipe = true;
      } else if (literal_punctuation(parser, ";")) {
        connector = ";";
        frame->ended = true;
      } else if (literal_punctuation(parser, "&")) {
        connector = " &";
        frame->ended = true;
      } else if (parser->input[parser->position] == '\n') {
        parser->position++;
        literal_bodies(parser);
        connector = "\n";
        frame->ended = true;
      } else {
        parser->status = SHELL_HEREDOC_WORD_INVALID;
        break;
      }
      /* Consume physical header newlines and their FIFO bodies exactly once
       * before deciding whether this connector has a following command. Raw
       * trivia lookahead would mistake a pending body for that command. */
      if (!literal_gap(parser))
        break;
      while (parser->position < parser->length &&
             parser->input[parser->position] == '\n' &&
             parser->status == SHELL_HEREDOC_WORD_COMPLETE) {
        SHELL_SOURCE_WORD_SCAN(1);
        if (shell_source_work_exhausted()) {
          parser->status = SHELL_HEREDOC_WORD_INCOMPLETE;
          break;
        }
        parser->position++;
        literal_bodies(parser);
        if (!literal_gap(parser))
          break;
      }
      if (parser->status != SHELL_HEREDOC_WORD_COMPLETE)
        break;
      bool terminal = literal_at_closer(parser, frame->closing);
      if (terminal && frame->ended && connector[0] != '&' &&
          connector[1] != '&') {
        /* A trailing semicolon/newline belongs to grammar, not a connection. */
        literal_flush(parser, &frame->result, &frame->documents);
        frame->resume = LIST_SCANNING;
        continue;
      }
      bool had_documents = frame->documents.any;
      if (!(had_documents && (connector[0] == ';' || connector[0] == '\n')))
        literal_text(parser, &frame->result, connector);
      if (had_documents && !pipe && !frame->ended)
        literal_text(parser, &frame->result, " ");
      literal_flush(parser, &frame->result, &frame->documents);
      if (had_documents && connector[0] == '\n')
        literal_text(parser, &frame->result, "\n");
      /* Bash prints a space after the deferred bodies of both `|' and `&'
       * connections. This is independent of the additional separator before
       * the next stage; even a terminal background connector owns that space.
       */
      if (had_documents &&
          (pipe || (connector[0] == ' ' && connector[1] == '&' &&
                    connector[2] == '\0')))
        literal_text(parser, &frame->result, " ");
      if (connector[0] != '\n' && !terminal)
        literal_text(parser, &frame->result, " ");
      frame->need_command = !frame->ended;
      frame->pipeline_start = !pipe;
      frame->resume = LIST_SCANNING;
      continue;
    }

    if (!literal_gap(parser))
      break;
    while (parser->position < parser->length &&
           parser->input[parser->position] == '\n' &&
           parser->status == SHELL_HEREDOC_WORD_COMPLETE) {
      SHELL_SOURCE_WORD_SCAN(1);
      if (shell_source_work_exhausted()) {
        parser->status = SHELL_HEREDOC_WORD_INCOMPLETE;
        break;
      }
      parser->position++;
      literal_bodies(parser);
      if (!literal_gap(parser))
        break;
    }
    if (parser->status != SHELL_HEREDOC_WORD_COMPLETE)
      break;
    if (parser->position == parser->length) {
      parser->status = SHELL_HEREDOC_WORD_INCOMPLETE;
      break;
    }
    if (literal_at_closer(parser, frame->closing)) {
      if (frame->need_command || (frame->closing == '}' && !frame->ended)) {
        size_t following = shell_source_logical_following(
            parser->input, parser->length, parser->position);
        /* A brace at a still-open word boundary may acquire a suffix and
         * become the required command rather than a group closer. */
        bool pending_brace = frame->closing == '}' &&
                             (following == parser->length ||
                              shell_source_pending_process_opener(
                                  parser->input, parser->length, following));
        parser->status = pending_brace ? SHELL_HEREDOC_WORD_INCOMPLETE
                                       : SHELL_HEREDOC_WORD_INVALID;
      } else
        parser->position++;
      break;
    }
    shell_source_pipeline_prefix_t prefix = {0};
    if (frame->pipeline_start) {
      prefix = shell_source_parse_pipeline_prefix(
          parser->input, parser->position, parser->length);
      if (!prefix.valid) {
        parser->status = SHELL_HEREDOC_WORD_INVALID;
        break;
      }
      parser->position = prefix.stage_start;
      if (prefix.time_mode != SHELL_PIPE_TIME_NONE)
        literal_text(parser, &frame->result,
                     prefix.time_mode == SHELL_PIPE_TIME_POSIX ? "time -p "
                                                               : "time ");
      if (prefix.negation_count & 1)
        literal_text(parser, &frame->result, "! ");
    }
    frame->prefix_time = prefix.time_mode != SHELL_PIPE_TIME_NONE;
    frame->resume = LIST_AFTER_STAGE;
    literal_walk_stage_t stage;
    literal_stage_start(&stage, frame);
    literal_walk_link(walk, &stage.base, &frame->base, LITERAL_WALK_STAGE);
    literal_walk_stage(walk, &stage);
    if (!literal_walk_finished(walk, &frame->base))
      return;
  }
  literal_walk_finish_list(walk, frame);
}

static SHELL_NONNULL(1) void literal_walk_run(literal_walk_t *walk) {
  while (walk->top && !walk->failed && !walk->subscript &&
         !literal_cancelled(walk->root)) {
    switch (walk->top->step) {
    case LITERAL_WALK_WORD:
      literal_walk_word(walk, (literal_walk_word_t *)walk->top);
      break;
    case LITERAL_WALK_FRAGMENT:
      literal_walk_fragment(walk, (literal_walk_fragment_t *)walk->top);
      break;
    case LITERAL_WALK_LIST:
      literal_walk_list(walk, (literal_walk_list_t *)walk->top);
      break;
    case LITERAL_WALK_STAGE:
      literal_walk_stage(walk, (literal_walk_stage_t *)walk->top);
      break;
    case LITERAL_WALK_REDIRECT:
      literal_walk_redirect(walk, (literal_walk_redirect_t *)walk->top);
      break;
    case LITERAL_WALK_PREPARE:
      literal_walk_prepare(walk, (literal_walk_prepare_t *)walk->top);
      break;
    }
  }
  if (literal_cancelled(walk->root))
    walk->failed = true;
}

/* Park only the lexical lookahead. A missing bracket leaves an ordinary
 * word. The literal walk still owns quoting and the delimiter's extent. */
shell_source_scan_step_t
shell_source_scan_heredoc_word(const char *input, size_t length,
                               shell_source_scan_frame_t *frame, bool fresh,
                               bool child_failed, size_t *after) {
  typedef struct {
    literal_parser_t parser;
    literal_walk_t walk;
  } literal_scan_t;
  literal_scan_t *scan = frame->state;
  if (fresh) {
    frame->scratch_mark = shell_source_scratch_mark();
    scan = shell_source_stack_push(sizeof(*scan), _Alignof(literal_scan_t));
    if (!scan)
      return SHELL_SCAN_INCOMPLETE;
    frame->state = scan;
    scan->parser = (literal_parser_t){.input = input,
                                      .length = length,
                                      .position = frame->start,
                                      .status = SHELL_HEREDOC_WORD_COMPLETE};
    scan->walk = (literal_walk_t){.root = &scan->parser, .scheduled = true};
    (void)literal_walk_push_word(&scan->walk, &scan->parser, '\0', false, false,
                                 false);
  } else {
    literal_walk_word_t *word = (literal_walk_word_t *)scan->walk.top;
    if (word->resume == WORD_AFTER_ARRAY_FD) {
      word->word.array_fd =
          !child_failed &&
          shell_source_array_fd_after_subscript(
              input, word->word.end, word->array_fd_open, frame->cursor);
    } else if (child_failed)
      word->subscript_open = 0;
    else
      word->subscript_after = frame->cursor;
    scan->walk.subscript = 0;
  }
  literal_walk_run(&scan->walk);
  if (scan->walk.subscript && !scan->walk.failed)
    return shell_source_scan_suspend(frame, SHELL_SCAN_ARRAY, frame->start,
                                     scan->walk.subscript);
  shell_source_scratch_release(frame->scratch_mark);
  if (scan->walk.failed || scan->parser.status != SHELL_HEREDOC_WORD_COMPLETE ||
      scan->walk.word.array_fd || scan->parser.position == frame->start)
    return SHELL_SCAN_INCOMPLETE;
  *after = scan->parser.position;
  return SHELL_SCAN_COMPLETE;
}

static SHELL_NONNULL(1) literal_word_t
    literal_walk_root_word(literal_parser_t *parser) {
  shell_source_stack_mark_t mark = shell_source_stack_mark();
  literal_walk_t walk = {.root = parser};
  (void)literal_walk_push_word(&walk, parser, '\0', false, false, false);
  literal_walk_run(&walk);
  shell_source_stack_rewind(mark);
  return walk.word;
}

bool shell_source_literal_heredoc_quoted(
    const shell_source_pending_heredoc_t *pending) {
  literal_parser_t parser = {.input = pending->word,
                             .length = pending->word_length,
                             .status = SHELL_HEREDOC_WORD_COMPLETE};
  size_t mark = shell_source_scratch_mark();
  bool quoted = literal_walk_root_word(&parser).quoted;
  /* Nested documents reserve transient records even in validation mode.
   * A Boolean result borrows none of those records. */
  shell_source_scratch_release(mark);
  return quoted;
}

bool shell_source_skip_literal_extglob(const char *input, size_t length,
                                       size_t position, size_t *after) {
  size_t open;
  if (!shell_source_extglob_open(input, length, position, &open))
    return false;
  shell_source_stack_mark_t mark = shell_source_stack_mark();
  size_t scratch = shell_source_scratch_mark();
  literal_parser_t parser = {.input = input,
                             .length = length,
                             .position = open + 1,
                             .depth = 1,
                             .max_depth = 1,
                             .status = SHELL_HEREDOC_WORD_COMPLETE};
  literal_walk_t walk = {.root = &parser};
  (void)literal_walk_push_word(&walk, &parser, ')', false, false, false);
  literal_walk_run(&walk);
  bool complete = parser.status == SHELL_HEREDOC_WORD_COMPLETE &&
                  shell_source_resource_error() == SHELL_OK &&
                  parser.position < length && input[parser.position] == ')';
  if (complete)
    *after = parser.position + 1;
  shell_source_stack_rewind(mark);
  /* Only the boundary survives, not the nested document queue. */
  shell_source_scratch_release(scratch);
  return complete;
}

static SHELL_NONNULL(1) literal_rope_t
    literal_walk_root_fragment(literal_parser_t *parser,
                               bool inherited_double) {
  shell_source_stack_mark_t mark = shell_source_stack_mark();
  literal_walk_t walk = {.root = parser};
  (void)literal_walk_push_fragment(&walk, parser, inherited_double);
  literal_walk_run(&walk);
  shell_source_stack_rewind(mark);
  return walk.rope;
}

/* bytes may be NULL only for an empty span. A NULL piece is an empty rope;
 * allocated pieces and the output visitor remain live through emission. */
static void literal_output_bytes(literal_output_t output, const char *bytes,
                                 size_t length) {
  for (size_t i = 0; i < length; i++)
    output.byte((unsigned char)bytes[i], output.context);
}

typedef struct {
  literal_output_t output;
  unsigned char first;
  bool have_first, started, terminated, raw;
} literal_ansi_t;

static void literal_protect(literal_output_t output, unsigned char byte) {
  output.byte(byte, output.context);
  if (byte == '\'')
    literal_output_bytes(output, "\\''", 3);
}

static SHELL_NONNULL(2) bool literal_ansi_byte(unsigned char byte,
                                               void *context) {
  literal_ansi_t *ansi = context;
  if (ansi->terminated)
    return true;
  if (!byte) {
    ansi->terminated = true;
    /* Protected translation is sh_single_quote(C-string), which truncates
     * only its segment. Raw matched-pair translation preserves the NUL until
     * its owning lexical word is consumed by Bash's C-string machinery. */
    if (ansi->raw)
      ansi->output.byte(0, ansi->output.context);
    return true;
  }
  if (ansi->raw) {
    ansi->output.byte(byte, ansi->output.context);
    return true;
  }
  if (!ansi->have_first) {
    ansi->first = byte;
    ansi->have_first = true;
    return true;
  }
  if (!ansi->started) {
    ansi->output.byte('\'', ansi->output.context);
    literal_protect(ansi->output, ansi->first);
    ansi->started = true;
  }
  literal_protect(ansi->output, byte);
  return true;
}

typedef struct {
  literal_output_t output;
  unsigned char first;
  bool have_first, started;
} literal_quote_t;

static void literal_finish_quote(literal_quote_t quote) {
  if (quote.started)
    quote.output.byte('\'', quote.output.context);
  else if (quote.have_first && quote.first == '\'')
    literal_output_bytes(quote.output, "\\'", 2);
  else {
    quote.output.byte('\'', quote.output.context);
    if (quote.have_first)
      quote.output.byte(quote.first, quote.output.context);
    quote.output.byte('\'', quote.output.context);
  }
}

typedef enum {
  LITERAL_FILTER_WORD,
  LITERAL_FILTER_QUOTE
} literal_filter_kind_t;
typedef struct literal_emit_filter literal_emit_filter_t;
struct literal_emit_filter {
  literal_emit_filter_t *parent;
  literal_filter_kind_t kind;
  unsigned char first;
  bool have_first, started, terminated;
};

typedef struct literal_emit_frame literal_emit_frame_t;
struct literal_emit_frame {
  literal_emit_frame_t *parent;
  literal_piece_t *piece;
  literal_emit_filter_t *filter;
  literal_emit_filter_t owned_filter;
  shell_source_stack_mark_t mark;
  bool owns_filter;
};

enum { LITERAL_QUOTED_BYTES = 9 };

typedef struct literal_emit_pending literal_emit_pending_t;
struct literal_emit_pending {
  literal_emit_pending_t *parent;
  literal_emit_filter_t *filter;
  unsigned char bytes[LITERAL_QUOTED_BYTES];
  size_t next, count;
};

typedef struct {
  literal_output_t output;
  bool failed;
} literal_emitter_t;

static SHELL_NONNULL(1) literal_emit_pending_t *literal_emit_pending_push(
    literal_emit_pending_t **top, literal_emit_filter_t *filter,
    const unsigned char *bytes, size_t count) {
  if (!shell_source_work_charge(1))
    return NULL;
  literal_emit_pending_t *pending = shell_source_stack_push(
      sizeof(*pending), _Alignof(literal_emit_pending_t));
  if (!pending)
    return NULL;
  *pending = (literal_emit_pending_t){
      .parent = *top, .filter = filter, .count = count};
  memcpy(pending->bytes, bytes, count);
  *top = pending;
  return pending;
}

/* Forwards one byte, then each pending output byte, through the filters that
 * enclose its piece. A word filter passes the byte along; a quote filter
 * protects it and hands the result to its parent. Only that handoff needs the
 * traversal stack: it holds the output bytes whose continuation waits for the
 * first one to pass the remaining filters. Each filter step is charged, so the
 * budget includes the forwarding work on top of the byte's own scan charge. */
static SHELL_NONNULL(1) bool literal_emit_byte_filtered(
    literal_emitter_t *emitter, literal_emit_filter_t *filter,
    unsigned char byte) {
  literal_emit_pending_t *top = NULL;
  shell_source_stack_mark_t base = {0};
  for (;;) {
    if (shell_source_resource_error() != SHELL_OK)
      goto failed;
    if (!filter) {
      emitter->output.byte(byte, emitter->output.context);
    } else if (filter->kind == LITERAL_FILTER_WORD) {
      if (!shell_source_work_charge(1))
        goto failed;
      if (!filter->terminated && byte) {
        filter = filter->parent;
        continue;
      }
      filter->terminated = true;
    } else if (!filter->have_first) {
      if (!shell_source_work_charge(1))
        goto failed;
      filter->first = byte;
      filter->have_first = true;
    } else {
      if (!shell_source_work_charge(1))
        goto failed;
      unsigned char quoted[LITERAL_QUOTED_BYTES];
      size_t count = 0;
      if (!filter->started) {
        quoted[count++] = '\'';
        quoted[count++] = filter->first;
        if (filter->first == '\'') {
          quoted[count++] = '\\';
          quoted[count++] = '\'';
          quoted[count++] = '\'';
        }
        filter->started = true;
      }
      quoted[count++] = byte;
      if (byte == '\'') {
        quoted[count++] = '\\';
        quoted[count++] = '\'';
        quoted[count++] = '\'';
      }
      filter = filter->parent;
      if (count > 1) {
        /* The base is read once per handoff chain, not once per byte. */
        if (!top)
          base = shell_source_stack_mark();
        if (!literal_emit_pending_push(&top, filter, quoted + 1, count - 1))
          goto failed;
      }
      byte = quoted[0];
      continue;
    }
    if (!top)
      return true;
    filter = top->filter;
    byte = top->bytes[top->next++];
    if (top->next == top->count) {
      /* Inner records end first. The chain's storage is released only once
       * the outermost record is drained, since one mark covers them all. */
      top = top->parent;
      if (!top)
        shell_source_stack_rewind(base);
    }
  }
failed:
  emitter->failed = true;
  if (top)
    shell_source_stack_rewind(base);
  return false;
}

static SHELL_NONNULL(1, 2) bool literal_emit_finish_filter(
    literal_emitter_t *emitter, literal_emit_filter_t *filter) {
  if (filter->kind != LITERAL_FILTER_QUOTE)
    return true;
  unsigned char bytes[3];
  size_t count = 0;
  if (filter->started)
    bytes[count++] = '\'';
  else if (filter->have_first && filter->first == '\'') {
    bytes[count++] = '\\';
    bytes[count++] = '\'';
  } else {
    bytes[count++] = '\'';
    if (filter->have_first)
      bytes[count++] = filter->first;
    bytes[count++] = '\'';
  }
  for (size_t i = 0; i < count; ++i) {
    if (!literal_emit_byte_filtered(emitter, filter->parent, bytes[i]))
      return false;
  }
  return true;
}

typedef struct {
  literal_emitter_t *emitter;
  literal_emit_filter_t *filter;
} literal_filtered_output_t;

static SHELL_NONNULL(2) void literal_filtered_byte(unsigned char byte,
                                                   void *context) {
  literal_filtered_output_t *filtered = context;
  if (!filtered->emitter->failed)
    (void)literal_emit_byte_filtered(filtered->emitter, filtered->filter, byte);
}

static SHELL_NONNULL(1) literal_emit_frame_t *literal_emit_frame_push(
    literal_emit_frame_t **top, literal_piece_t *piece,
    literal_emit_filter_t *filter, literal_filter_kind_t kind,
    bool owns_filter) {
  shell_source_stack_mark_t mark = shell_source_stack_mark();
  literal_emit_frame_t *frame =
      shell_source_stack_push(sizeof(*frame), _Alignof(literal_emit_frame_t));
  if (!frame)
    return NULL;
  *frame = (literal_emit_frame_t){.parent = *top,
                                  .piece = piece,
                                  .filter = filter,
                                  .mark = mark,
                                  .owns_filter = owns_filter};
  if (owns_filter) {
    frame->owned_filter =
        (literal_emit_filter_t){.parent = filter, .kind = kind};
    frame->filter = &frame->owned_filter;
  }
  *top = frame;
  return frame;
}

/* Emits one leaf piece: its bytes, or the translation of an ANSI-C quote. A
 * leaf holds no children, so it needs no frame. */
static SHELL_NONNULL(1, 3) void literal_emit_leaf(literal_piece_t *current,
                                                  literal_emit_filter_t *filter,
                                                  literal_emitter_t *emitter) {
  if (current->kind == LIT_ANSI || current->kind == LIT_ANSI_RAW) {
    size_t position = 0;
    literal_filtered_output_t filtered = {emitter, filter};
    literal_output_t ansi_output = {literal_filtered_byte, &filtered};
    literal_ansi_t ansi = {.output = ansi_output,
                           .raw = current->kind == LIT_ANSI_RAW};
    if (!shell_source_decode_ansi_c_quote(current->text, current->length,
                                          &position, literal_ansi_byte,
                                          &ansi) ||
        emitter->failed || shell_source_resource_error() != SHELL_OK) {
      emitter->failed = true;
      return;
    }
    if (!ansi.raw)
      literal_finish_quote((literal_quote_t){ansi_output, ansi.first,
                                             ansi.have_first, ansi.started});
    return;
  }
  bool line_start = true;
  for (size_t i = 0; i < current->length && !emitter->failed; i++) {
    SHELL_SOURCE_WORD_SCAN(1);
    SHELL_SOURCE_DELIMITER_SCAN(current->text, i);
    if (shell_source_resource_error() != SHELL_OK) {
      emitter->failed = true;
      break;
    }
    unsigned char byte = (unsigned char)current->text[i];
    if ((current->kind == LIT_BYTES ||
         (current->kind == LIT_DOCUMENT && current->join_lines)) &&
        byte == '\\' && i + 1 < current->length) {
      if (current->text[i + 1] == '\n') {
        i++;
        continue;
      }
      (void)literal_emit_byte_filtered(emitter, filter, byte);
      (void)literal_emit_byte_filtered(emitter, filter,
                                       (unsigned char)current->text[++i]);
      line_start = false;
      continue;
    }
    if (current->kind == LIT_DOCUMENT && current->strip_tabs && line_start &&
        byte == '\t')
      continue;
    line_start = byte == '\n';
    if (filter)
      (void)literal_emit_byte_filtered(emitter, filter, byte);
    else
      emitter->output.byte(byte, emitter->output.context);
  }
}

static SHELL_NONNULL(1) bool literal_piece_is_leaf(
    const literal_piece_t *piece) {
  return piece->kind != LIT_CHILD && piece->kind != LIT_WORD &&
         piece->kind != LIT_QUOTED_CHILD;
}

/* Walks the piece tree. A frame holds the rest of one child list and the
 * filter that encloses it; a LIT_WORD or LIT_QUOTED_CHILD frame owns its
 * filter. piece is NULL for an empty tree, as it is when nothing was built;
 * filter is NULL for an unfiltered tree. False means traversal did not
 * finish; callers must not allocate from a partial measurement. */
static bool literal_emit_filtered(literal_piece_t *piece,
                                  literal_output_t output,
                                  literal_emit_filter_t *filter) {
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  if (!piece)
    return true;
  /* Most trees are one appended leaf. Its bytes need no list frame, and the
   * tail facts that literal_append computes are read from that leaf alone. */
  if (!piece->next && literal_piece_is_leaf(piece)) {
    literal_emitter_t emitter = {.output = output};
    literal_emit_leaf(piece, filter, &emitter);
    return !emitter.failed && shell_source_resource_error() == SHELL_OK;
  }
  shell_source_stack_mark_t mark = shell_source_stack_mark();
  literal_emitter_t emitter = {.output = output};
  literal_emit_frame_t *top = NULL;
  if (!literal_emit_frame_push(&top, piece, filter, LITERAL_FILTER_WORD, false))
    goto done;
  while (top && !emitter.failed && shell_source_resource_error() == SHELL_OK) {
    if (!top->piece) {
      literal_emit_frame_t *frame = top;
      literal_emit_frame_t *parent = frame->parent;
      shell_source_stack_mark_t frame_mark = frame->mark;
      if (frame->owns_filter &&
          !literal_emit_finish_filter(&emitter, &frame->owned_filter))
        break;
      top = parent;
      shell_source_stack_rewind(frame_mark);
      continue;
    }
    literal_piece_t *current = top->piece;
    top->piece = current->next;
    if (current->kind == LIT_CHILD) {
      if (!literal_emit_frame_push(&top, current->child, top->filter,
                                   LITERAL_FILTER_WORD, false))
        break;
    } else if (current->kind == LIT_WORD) {
      if (!literal_emit_frame_push(&top, current->child, top->filter,
                                   LITERAL_FILTER_WORD, true))
        break;
    } else if (current->kind == LIT_QUOTED_CHILD) {
      if (!literal_emit_frame_push(&top, current->child, top->filter,
                                   LITERAL_FILTER_QUOTE, true))
        break;
    } else
      literal_emit_leaf(current, top->filter, &emitter);
  }
done:;
  bool complete =
      !top && !emitter.failed && shell_source_resource_error() == SHELL_OK;
  shell_source_stack_rewind(mark);
  return complete;
}

/* piece may be NULL: an empty tree emits nothing. */
static bool literal_emit_word(literal_piece_t *piece, literal_output_t output) {
  literal_emit_filter_t word = {.kind = LITERAL_FILTER_WORD};
  return literal_emit_filtered(piece, output, &word);
}

static bool literal_emit(literal_piece_t *piece, literal_output_t output) {
  return literal_emit_filtered(piece, output, NULL);
}

shell_source_heredoc_word_status_t
shell_source_heredoc_fragment(const char *input, size_t length,
                              size_t *position) {
  size_t start = *position, mark = shell_source_scratch_mark();
  literal_parser_t parser = {.input = input,
                             .length = length,
                             .position = start,
                             .status = SHELL_HEREDOC_WORD_COMPLETE};
  (void)literal_walk_root_fragment(&parser, false);
  *position = parser.position;
  shell_source_scratch_release(mark);
  return parser.status == SHELL_HEREDOC_WORD_COMPLETE &&
                 shell_source_resource_error() != SHELL_OK
             ? SHELL_HEREDOC_WORD_INCOMPLETE
             : parser.status;
}

bool shell_source_prepare_literal_heredoc(
    const shell_source_pending_heredoc_t *pending,
    shell_source_heredoc_delimiter_t *delimiter) {
  size_t mark = shell_source_scratch_mark();
  literal_parser_t parser = {.input = pending->word,
                             .length = pending->word_length,
                             .build = true,
                             .status = SHELL_HEREDOC_WORD_COMPLETE};
  literal_word_t word = literal_walk_root_word(&parser);
  if (parser.status == SHELL_HEREDOC_WORD_COMPLETE) {
    shell_source_heredoc_delimiter_t prepared = literal_prepare_word(word);
    if (prepared.bytes) {
      *delimiter = prepared;
      return true;
    }
  }
  shell_source_scratch_release(mark);
  return false;
}
