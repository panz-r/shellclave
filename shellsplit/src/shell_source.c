#include "shell_source.h"
#include "shell_case_pattern_internal.h"
#include "shell_conditional_internal.h"
#include "shell_keywords_internal.h"
#include "shell_processor_internal.h"
#include "shell_source_admission_internal.h"
#include "shell_source_draft_internal.h"
#include "shell_source_internal.h"
#include "shell_token_context_internal.h"
#include "shell_token_regions_internal.h"
#include "shell_token_traits_internal.h"
#include "shell_tokenizer_full_internal.h"
#include <string.h>

typedef struct {
  const char *source;
  shell_source_header_t *headers;
  shell_source_redirect_t *redirects; /* NULL for status-only collection. */
  shell_source_heredoc_t *heredocs;
  uint32_t header_count, redirect_count, heredoc_count;
  uint32_t header;
  uint32_t last_redirect[SHELL_SOURCE_MAX_HEADERS];
  shell_redirect_word_t redirect_word;
  shell_source_status_t failure;
  /* Root-relative position of the first token that proved a grammar error. */
  uint32_t invalid_at;
  bool invalid_located;
} source_collector_t;

/* One lexical body's recovery facts. Record spans remain root-relative;
 * grammar diagnostics are relative to this body, never inherited from a
 * parent's unfinished word. Only the root frame is published to callers. */
typedef struct {
  size_t base;
  shell_source_draft_state_t grammar;
} source_body_t;

typedef struct {
  shell_source_header_t headers[SHELL_SOURCE_MAX_HEADERS];
  shell_source_heredoc_t heredocs[SHELL_SOURCE_MAX_HEREDOCS];
  source_body_t root;
} source_child_collection_storage_t;

/* at is a root-relative position inside this body's source span. Collection
 * and projection preserve its first unfinished construct independently of
 * any child body's more local recovery needs. */
static SHELL_NONNULL(1) void need(source_body_t *body, shell_source_need_t kind,
                                  size_t at) {
  if (body->grammar.need == SHELL_SOURCE_NEEDS_NONE) {
    body->grammar.need = kind;
    body->grammar.incomplete_at = (uint32_t)(at - body->base);
  }
}

/* Record the innermost located error: a child body reports first. at is
 * root-relative. */
static SHELL_NONNULL(1) void invalid(source_collector_t *collector, size_t at) {
  if (!collector->invalid_located) {
    collector->invalid_at = (uint32_t)at;
    collector->invalid_located = true;
  }
}

static SHELL_NONNULL(1) uint32_t
    header_new(source_collector_t *collector, size_t start, size_t depth,
               bool compound) {
  if (collector->header_count == SHELL_SOURCE_MAX_HEADERS) {
    collector->failure = SHELL_SOURCE_TRUNCATED;
    return UINT32_MAX;
  }
  uint32_t id = collector->header_count++;
  collector->headers[id] = (shell_source_header_t){
      .source = {(uint32_t)start, 0},
      .first_redirect = UINT32_MAX,
      .group_depth = (uint16_t)depth,
      .complete = true,
      .compound = compound,
      .kind = compound ? SHELL_COMMAND_GROUP : SHELL_COMMAND_SIMPLE};
  collector->last_redirect[id] = UINT32_MAX;
  return id;
}

static SHELL_NONNULL(1, 2, 3) shell_process_status_t
    redirect_append(void *context, const shell_group_io_op_t *op,
                    const shell_redirect_word_t *word) {
  source_collector_t *collector = context;
  collector->redirect_word = *word;
  if (word->remaining_operations >
          SHELL_SOURCE_MAX_REDIRECTS - collector->redirect_count ||
      (op->kind == SHELL_GROUP_IO_HEREDOC &&
       collector->heredoc_count == SHELL_SOURCE_MAX_HEREDOCS)) {
    collector->failure = SHELL_SOURCE_TRUNCATED;
    return SHELL_PROCESS_EOUTPUT_LIMIT;
  }
  uint32_t id = collector->redirect_count++;
  shell_source_header_t *header = &collector->headers[collector->header];
  if (collector->redirects) {
    collector->redirects[id] =
        (shell_source_redirect_t){.io = *op,
                                  .header = collector->header,
                                  .next = UINT32_MAX,
                                  .heredoc = UINT32_MAX};
    if (header->redirect_count)
      collector->redirects[collector->last_redirect[collector->header]].next =
          id;
    else
      header->first_redirect = id;
    collector->last_redirect[collector->header] = id;
  }
  header->redirect_count++;
  if (op->kind == SHELL_GROUP_IO_HEREDOC) {
    uint32_t doc = collector->heredoc_count++;
    if (collector->redirects)
      collector->redirects[id].heredoc = doc;
    collector->heredocs[doc] = (shell_source_heredoc_t){
        .header = collector->header,
        .redirect = id,
        .declaration = {op->source_start, op->source_end - op->source_start},
        .delimiter_word = {op->operand_start,
                           op->operand_end - op->operand_start},
        .content = {.kind = SHELL_DOC_HEREDOC}};
  }
  return SHELL_PROCESS_OK;
}

static SHELL_NONNULL(1, 2) shell_source_status_t
    collect(source_collector_t *collector, source_body_t *body, size_t length,
            size_t depth, shell_source_draft_end_t end_context);

/* Keep one ordered iterator for complete and unfinished words alike. Closed
 * children retain their records and must have classified grammar even when a
 * later quote or substitution has not arrived. The executable-only adapter
 * consumes arithmetic completion events without collecting their children
 * twice. Heredoc roots use their own quoting and EOF diagnostics. */
typedef enum {
  SOURCE_EXPANSION_WORD,
  SOURCE_EXPANSION_HEREDOC,
  SOURCE_EXPANSION_ARITHMETIC,
  SOURCE_EXPANSION_CASE_SELECTOR,
} source_expansion_context_t;

typedef enum {
  SOURCE_EXPANSION_WALK_IDLE,
  SOURCE_EXPANSION_WALK_SCAN,
  SOURCE_EXPANSION_WALK_CLOSED_CHILD,
  SOURCE_EXPANSION_WALK_RAW_OPEN_CHILD,
  SOURCE_EXPANSION_WALK_OPEN_CHILD,
  SOURCE_EXPANSION_WALK_DONE,
  SOURCE_EXPANSION_WALK_FAILED,
} source_expansion_walk_phase_t;

typedef struct {
  shell_source_substitution_scan_t scan;
  source_body_t child;
  source_body_t *owner;
  size_t base, length, depth;
  size_t child_length;
  shell_source_draft_end_t child_end;
  source_expansion_context_t context;
  source_expansion_walk_phase_t phase;
  shell_source_scan_status_t terminal;
  shell_source_status_t child_status;
  uint32_t headers, redirects, heredocs, header;
  shell_redirect_word_t redirect_word;
  shell_source_status_t previous_failure;
  uint32_t previous_invalid_at;
  bool previous_invalid_located;
  bool unfinished, child_ready, raw_process_only;
} source_expansion_walk_t;

typedef enum {
  SOURCE_EXPANSION_STEP_DONE,
  SOURCE_EXPANSION_STEP_CHILD,
  SOURCE_EXPANSION_STEP_FAILED,
} source_expansion_step_t;

typedef struct {
  source_body_t *body;
  size_t length, depth;
  shell_source_draft_end_t end_context;
} source_collect_child_t;

static SHELL_NONNULL(1, 2) void source_expansion_walk_begin(
    source_expansion_walk_t *walk, source_body_t *owner, size_t base,
    size_t length, size_t depth, source_expansion_context_t context,
    bool unfinished) {
  memset(walk, 0, sizeof(*walk));
  bool heredoc = context == SOURCE_EXPANSION_HEREDOC;
  bool arithmetic = context == SOURCE_EXPANSION_ARITHMETIC;
  walk->scan.scope.heredoc = heredoc;
  walk->scan.scope.suppress_process = heredoc || arithmetic;
  walk->scan.scope.arithmetic_scope = arithmetic;
  walk->scan.inspect_raw_process = !heredoc && !arithmetic;
  walk->base = base;
  walk->length = length;
  walk->depth = depth;
  walk->owner = owner;
  walk->context = context;
  walk->unfinished = unfinished;
  walk->phase = SOURCE_EXPANSION_WALK_SCAN;
}

static SHELL_NONNULL(1, 2) void source_expansion_snapshot(
    source_expansion_walk_t *walk, const source_collector_t *collector) {
  walk->headers = collector->header_count;
  walk->redirects = collector->redirect_count;
  walk->heredocs = collector->heredoc_count;
  walk->header = collector->header;
  walk->redirect_word = collector->redirect_word;
  walk->previous_failure = collector->failure;
  walk->previous_invalid_located = collector->invalid_located;
  walk->previous_invalid_at = collector->invalid_at;
}

static SHELL_NONNULL(1, 2) void source_expansion_restore_records(
    const source_expansion_walk_t *walk, source_collector_t *collector) {
  collector->header_count = walk->headers;
  collector->redirect_count = walk->redirects;
  collector->heredoc_count = walk->heredocs;
  collector->header = walk->header;
  collector->redirect_word = walk->redirect_word;
}

static SHELL_NONNULL(1, 2, 3) source_expansion_step_t
    source_expansion_walk_step(source_expansion_walk_t *walk,
                               source_collector_t *collector,
                               source_collect_child_t *request) {
  bool heredoc = walk->context == SOURCE_EXPANSION_HEREDOC;
  const char *word = collector->source + walk->base;
  for (;;) {
    if (walk->phase == SOURCE_EXPANSION_WALK_CLOSED_CHILD) {
      if (!walk->child_ready)
        return SOURCE_EXPANSION_STEP_CHILD;
      shell_source_status_t status = walk->child_status;
      walk->child_ready = false;
      if (walk->raw_process_only) {
        source_expansion_restore_records(walk, collector);
        if (status == SHELL_SOURCE_UNSUPPORTED) {
          shell_error_t syntax = shell_tokenizer_closed_process_syntax_status(
              word + (walk->child.base - walk->base), walk->child_length,
              walk->depth + 1);
          if (syntax == SHELL_OK)
            status = SHELL_SOURCE_COMPLETE;
          else if (syntax == SHELL_ETRUNC || syntax == SHELL_ENOMEM)
            status = SHELL_SOURCE_TRUNCATED;
        }
        if (status == SHELL_SOURCE_COMPLETE) {
          collector->failure = walk->previous_failure;
          collector->invalid_located = walk->previous_invalid_located;
          collector->invalid_at = walk->previous_invalid_at;
        }
      }
      if (status != SHELL_SOURCE_COMPLETE) {
        collector->failure = status;
        if (status == SHELL_SOURCE_INVALID &&
            walk->child.grammar.invalid_located)
          invalid(collector, walk->child.base + walk->child.grammar.invalid_at);
        walk->phase = SOURCE_EXPANSION_WALK_FAILED;
        return SOURCE_EXPANSION_STEP_FAILED;
      }
      walk->phase = SOURCE_EXPANSION_WALK_SCAN;
    } else if (walk->phase == SOURCE_EXPANSION_WALK_RAW_OPEN_CHILD) {
      if (!walk->child_ready)
        return SOURCE_EXPANSION_STEP_CHILD;
      shell_source_status_t status = walk->child_status;
      walk->child_ready = false;
      source_expansion_restore_records(walk, collector);
      if (status == SHELL_SOURCE_UNSUPPORTED) {
        size_t body = walk->child.base - walk->base;
        shell_error_t syntax = shell_tokenizer_received_child_fallback(
            word + body, walk->child_length, walk->depth + 1);
        /* A resource stop is never a verdict about the grammar. */
        if (syntax != SHELL_OK) {
          collector->failure = syntax == SHELL_ETRUNC || syntax == SHELL_ENOMEM
                                   ? SHELL_SOURCE_TRUNCATED
                                   : SHELL_SOURCE_UNSUPPORTED;
          walk->phase = SOURCE_EXPANSION_WALK_FAILED;
          return SOURCE_EXPANSION_STEP_FAILED;
        }
      }
      if (status == SHELL_SOURCE_INVALID || status == SHELL_SOURCE_TRUNCATED) {
        collector->failure = status;
        if (status == SHELL_SOURCE_INVALID &&
            walk->child.grammar.invalid_located)
          invalid(collector, walk->child.base + walk->child.grammar.invalid_at);
        walk->phase = SOURCE_EXPANSION_WALK_FAILED;
        return SOURCE_EXPANSION_STEP_FAILED;
      }
      collector->failure = walk->previous_failure;
      collector->invalid_located = walk->previous_invalid_located;
      collector->invalid_at = walk->previous_invalid_at;
      walk->scan.raw_open_body_start = 0;
      goto terminal_checks;
    } else if (walk->phase == SOURCE_EXPANSION_WALK_OPEN_CHILD) {
      if (!walk->child_ready)
        return SOURCE_EXPANSION_STEP_CHILD;
      shell_source_status_t status = walk->child_status;
      walk->child_ready = false;
      if (status != SHELL_SOURCE_COMPLETE &&
          status != SHELL_SOURCE_INCOMPLETE) {
        collector->failure = status;
        if (status == SHELL_SOURCE_INVALID &&
            walk->child.grammar.invalid_located)
          invalid(collector, walk->child.base + walk->child.grammar.invalid_at);
        walk->phase = SOURCE_EXPANSION_WALK_FAILED;
        return SOURCE_EXPANSION_STEP_FAILED;
      }
      walk->phase = SOURCE_EXPANSION_WALK_DONE;
      return SOURCE_EXPANSION_STEP_DONE;
    }

    size_t start = 0, after = 0;
    shell_source_substitution_kind_t kind;
    shell_source_scan_status_t terminal;
    while ((terminal = shell_source_next_executable_substitution(
                word, walk->length, &walk->scan, &start, &after, &kind)) ==
           SHELL_SOURCE_SCAN_FOUND) {
      if (walk->scan.has_backtick_escapes) {
        walk->phase = SOURCE_EXPANSION_WALK_FAILED;
        return SOURCE_EXPANSION_STEP_FAILED;
      }
      size_t body = start + 1, open = 0;
      if (kind != SHELL_SOURCE_SUBST_BACKTICK) {
        if (kind == SHELL_SOURCE_SUBST_COMMAND)
          shell_source_dollar_parentheses_open(word, walk->length, start,
                                               &open);
        else
          shell_source_process_substitution_open(word, walk->length, start,
                                                 &open);
        body = open + 1;
      }
      memset(&walk->child, 0, sizeof(walk->child));
      walk->child.base = walk->base + body;
      walk->child_length = after - body - 1;
      walk->child_end = kind == SHELL_SOURCE_SUBST_BACKTICK
                            ? SHELL_SOURCE_END_BACKTICK
                            : SHELL_SOURCE_END_PARENTHESIZED;
      source_expansion_snapshot(walk, collector);
      walk->raw_process_only = walk->scan.raw_process_only;
      walk->phase = SOURCE_EXPANSION_WALK_CLOSED_CHILD;
      *request = (source_collect_child_t){&walk->child, walk->child_length,
                                          walk->depth + 1, walk->child_end};
      return SOURCE_EXPANSION_STEP_CHILD;
    }
    walk->terminal = terminal;
  terminal_checks:
    if (walk->scan.exhausted) {
      collector->failure = SHELL_SOURCE_TRUNCATED;
      walk->phase = SOURCE_EXPANSION_WALK_FAILED;
      return SOURCE_EXPANSION_STEP_FAILED;
    }
    if (walk->unfinished && walk->scan.raw_open_body_start &&
        !walk->scan.has_backtick_escapes &&
        (walk->terminal == SHELL_SOURCE_SCAN_INCOMPLETE ||
         walk->terminal == SHELL_SOURCE_SCAN_DONE)) {
      size_t body = walk->scan.raw_open_body_start;
      memset(&walk->child, 0, sizeof(walk->child));
      walk->child.base = walk->base + body;
      walk->child_length = walk->length - body;
      walk->child_end = SHELL_SOURCE_END_OPEN_CHILD;
      source_expansion_snapshot(walk, collector);
      walk->phase = SOURCE_EXPANSION_WALK_RAW_OPEN_CHILD;
      *request = (source_collect_child_t){&walk->child, walk->child_length,
                                          walk->depth + 1, walk->child_end};
      return SOURCE_EXPANSION_STEP_CHILD;
    }
    if (walk->terminal == SHELL_SOURCE_SCAN_MALFORMED ||
        walk->terminal == SHELL_SOURCE_SCAN_UNSUPPORTED ||
        walk->scan.has_backtick_escapes ||
        (walk->context == SOURCE_EXPANSION_CASE_SELECTOR && !walk->unfinished &&
         (walk->scan.has_arrays || walk->scan.has_list_parameter))) {
      walk->phase = SOURCE_EXPANSION_WALK_FAILED;
      return SOURCE_EXPANSION_STEP_FAILED;
    }
    if (walk->unfinished) {
      bool quoted = walk->scan.scope.in_single_quote ||
                    walk->scan.scope.in_double_quote ||
                    (walk->scan.position < walk->length &&
                     word[walk->scan.position] == '$' &&
                     shell_source_logical_next_is(
                         word, walk->length, walk->scan.position, '\'', NULL));
      need(walk->owner,
           quoted ? SHELL_SOURCE_NEEDS_QUOTE
           : walk->length && word[walk->length - 1] == '\\'
               ? SHELL_SOURCE_NEEDS_ESCAPE
               : SHELL_SOURCE_NEEDS_SUBSTITUTION,
           walk->base);
    } else if (!heredoc && walk->terminal != SHELL_SOURCE_SCAN_DONE) {
      walk->phase = SOURCE_EXPANSION_WALK_FAILED;
      return SOURCE_EXPANSION_STEP_FAILED;
    }
    if (walk->scan.unfinished.body_start) {
      size_t body = walk->scan.unfinished.body_start;
      memset(&walk->child, 0, sizeof(walk->child));
      walk->child.base = walk->base + body;
      walk->child_length = walk->scan.unfinished.body_length;
      walk->child_end = SHELL_SOURCE_END_OPEN_CHILD;
      walk->phase = SOURCE_EXPANSION_WALK_OPEN_CHILD;
      *request = (source_collect_child_t){&walk->child, walk->child_length,
                                          walk->depth + 1, walk->child_end};
      return SOURCE_EXPANSION_STEP_CHILD;
    }
    walk->phase = SOURCE_EXPANSION_WALK_DONE;
    return SOURCE_EXPANSION_STEP_DONE;
  }
}

typedef enum {
  SOURCE_BODY_SCAN,
  SOURCE_BODY_CASE_PATTERN,
  SOURCE_BODY_LOOP_NAME,
  SOURCE_BODY_LOOP_WORD,
  SOURCE_BODY_LOOP_OPEN_WORD,
  SOURCE_BODY_CASE_SELECTOR,
  SOURCE_BODY_ARITHMETIC,
  SOURCE_BODY_REDIRECT_OPEN_WORD,
  SOURCE_BODY_REDIRECT_WORD,
  SOURCE_BODY_OPEN_WORD,
  SOURCE_BODY_WORD,
  SOURCE_BODY_CONDITIONAL,
  SOURCE_BODY_HEREDOC,
} source_body_phase_t;

typedef enum {
  SOURCE_HEREDOC_RESUME_SCAN,
  SOURCE_HEREDOC_RESUME_LOOP_HEADER,
  SOURCE_HEREDOC_RESUME_CASE_HEADER,
} source_heredoc_resume_t;

/* Fixed-capacity state belongs to the source traversal, not to the native
 * call stack. The operation stack keeps nested body collection from retaining
 * tokenizer, group and heredoc arrays in native frames. */
typedef struct {
  shell_tokenizer_state_t lexer;
  uint32_t groups[SHELL_MAX_GROUPS];
  uint32_t documents[SHELL_SOURCE_MAX_HEREDOCS];
  uint8_t group_kind[SHELL_MAX_GROUPS];
  bool case_pending[SHELL_MAX_GROUPS];
  uint16_t case_arms[SHELL_MAX_GROUPS];
  bool group_has_stage[SHELL_MAX_GROUPS];
  uint8_t group_role[SHELL_MAX_GROUPS];
  uint8_t group_arm[SHELL_MAX_GROUPS];
  uint32_t current;
  size_t group_count, document_count, covered;
  size_t pending_redirect_operand;
  size_t empty_time_start, empty_time_end, pending_prefix_stage;
  bool allow_prefix, continuation, empty_time;
  shell_token_t token;
  source_expansion_walk_t expansion;
  source_body_phase_t phase;
  source_collect_child_t child_request;
  source_body_t pattern_body;
  shell_source_case_arm_t case_arm;
  shell_source_case_arm_boundary_t case_boundary;
  shell_source_case_header_t case_header;
  shell_source_case_header_status_t case_status;
  shell_loop_span_t loop_header;
  shell_source_status_t loop_status;
  shell_conditional_projection_t *conditional;
  shell_source_stack_mark_t conditional_mark;
  size_t conditional_start, conditional_depth;
  unsigned conditional_region;
  uint32_t conditional_header;
  size_t heredoc_index, heredoc_body_start, heredoc_after;
  size_t case_top, loop_cursor, resume_end;
  uint32_t loop_header_id;
  source_heredoc_resume_t heredoc_resume;
  bool heredoc_complete;
  bool initialized, yielded;
} source_body_storage_t;

static SHELL_NONNULL(1) void header_finish(source_collector_t *collector,
                                           uint32_t id, size_t end) {
  if (id == UINT32_MAX)
    return;
  shell_source_header_t *header = &collector->headers[id];
  header->source.length = (uint32_t)end - header->source.start;
}

/* Grammar validation can fail after lexical collection has retained useful
 * diagnostic records before an open header is closed, or after a compound's
 * initial delimiter span was fixed but trailing redirects were attached. Keep
 * every header large enough to own the source records already attached to it.
 * This only extends spans; heredoc body bytes remain intentionally outside the
 * declaring command. */
static SHELL_NONNULL(1) void header_retain_received_extents(
    source_collector_t *collector, uint32_t first_header,
    uint32_t first_heredoc) {
  for (uint32_t id = first_header; id < collector->header_count; id++) {
    shell_source_header_t *header = &collector->headers[id];
    uint32_t end = header->source.start + header->source.length;
    uint32_t selector_end =
        header->case_selector.start + header->case_selector.length;
    if (selector_end > end)
      end = selector_end;
    for (uint32_t word = 0; word < header->word_count; word++) {
      uint32_t word_end =
          header->words[word].start + header->words[word].length;
      if (word_end > end)
        end = word_end;
    }
    uint32_t expression_end = header->arithmetic_expression.start +
                              header->arithmetic_expression.length;
    if (expression_end > end)
      end = expression_end;
    expression_end = header->conditional_expression.start +
                     header->conditional_expression.length;
    if (expression_end > end)
      end = expression_end;
    for (uint32_t operand = 0; operand < header->conditional_operand_count;
         operand++) {
      uint32_t operand_end = header->conditional_operands[operand].start +
                             header->conditional_operands[operand].length;
      if (operand_end > end)
        end = operand_end;
    }
    for (uint32_t redirect = header->first_redirect; redirect != UINT32_MAX;
         redirect = collector->redirects[redirect].next) {
      const shell_source_redirect_t *record = &collector->redirects[redirect];
      if (record->io.source_end > end)
        end = record->io.source_end;
    }
    header->source.length = end - header->source.start;
  }
  for (uint32_t id = first_heredoc; id < collector->heredoc_count; id++) {
    const shell_source_heredoc_t *record = &collector->heredocs[id];
    shell_source_header_t *header = &collector->headers[record->header];
    uint32_t end = header->source.start + header->source.length;
    uint32_t declaration_end =
        record->declaration.start + record->declaration.length;
    uint32_t delimiter_end =
        record->delimiter_word.start + record->delimiter_word.length;
    if (declaration_end > end)
      end = declaration_end;
    if (delimiter_end > end)
      end = delimiter_end;
    header->source.length = end - header->source.start;
  }
}

static SHELL_NONNULL(1, 2,
                     5) bool collect_body_run(source_collector_t *collector,
                                              source_body_t *body,
                                              size_t length, size_t depth,
                                              source_body_storage_t *storage);

static SHELL_NONNULL(1, 2,
                     5) bool collect_body_run(source_collector_t *collector,
                                              source_body_t *body,
                                              size_t length, size_t depth,
                                              source_body_storage_t *storage) {
  size_t base = body->base;
  const char *source = collector->source + base;
  shell_tokenizer_state_t *lexer = &storage->lexer;
  if (!storage->initialized) {
    shell_tokenizer_init_prechecked(lexer, source, length);
    storage->initialized = true;
  }
  uint32_t *groups = storage->groups;
  /* Per open group: which reserved-word compound owns its current list. */
  enum { SOURCE_GROUP_LOOP = SHELL_GROUP_CASE << 1 };
  uint8_t *group_kind = storage->group_kind;
  bool *case_pending = storage->case_pending;
  uint16_t *case_arms = storage->case_arms;
  bool *group_has_stage = storage->group_has_stage;
  uint8_t *group_role = storage->group_role;
  uint8_t *group_arm = storage->group_arm;
  uint32_t *documents = storage->documents;
#define current storage->current
#define group_count storage->group_count
#define document_count storage->document_count
#define covered storage->covered
#define pending_redirect_operand storage->pending_redirect_operand
#define allow_prefix storage->allow_prefix
#define continuation storage->continuation
#define empty_time storage->empty_time
#define empty_time_start storage->empty_time_start
#define empty_time_end storage->empty_time_end
#define pending_prefix_stage storage->pending_prefix_stage
#define token storage->token
  /* A timed pipeline that has no command yet retains its modifier text, which
   * becomes the source of its argv-less header if no command follows. */
  /* A new header inherits its enclosing group's list role. */
#define PLACE_IN_LIST(id)                                                      \
  do {                                                                         \
    if ((id) != UINT32_MAX && group_count) {                                   \
      group_has_stage[group_count - 1] = true;                                 \
      if (group_role[group_count - 1]) {                                       \
        collector->headers[(id)].role = group_role[group_count - 1];           \
        collector->headers[(id)].arm = group_arm[group_count - 1];             \
      }                                                                        \
    }                                                                          \
  } while (0)
  /* An argv-less timed stage keeps a header with no words. */
#define FLUSH_EMPTY_TIME()                                                     \
  do {                                                                         \
    if (empty_time && current == UINT32_MAX) {                                 \
      uint32_t stage = header_new(collector, base + empty_time_start,          \
                                  depth + group_count, false);                 \
      if (stage == UINT32_MAX)                                                 \
        return false;                                                          \
      PLACE_IN_LIST(stage);                                                    \
      header_finish(collector, stage, base + empty_time_end);                  \
    }                                                                          \
    empty_time = false;                                                        \
  } while (0)
  for (;;) {
    if (storage->phase != SOURCE_BODY_SCAN) {
      source_body_phase_t completed = storage->phase;
      source_expansion_step_t step = source_expansion_walk_step(
          &storage->expansion, collector, &storage->child_request);
      if (step == SOURCE_EXPANSION_STEP_CHILD) {
        storage->yielded = true;
        return false;
      }
      if (step == SOURCE_EXPANSION_STEP_FAILED) {
        if (completed == SOURCE_BODY_ARITHMETIC)
          header_finish(collector, current, base + storage->resume_end);
        if (completed == SOURCE_BODY_CONDITIONAL) {
          const shell_conditional_primary_t *condition =
              &storage->conditional->summary;
          header_finish(collector, storage->conditional_header,
                        base + condition->after);
          if (condition->frame == SHELL_CONDITIONAL_INVALID &&
              collector->failure != SHELL_SOURCE_TRUNCATED &&
              collector->failure != SHELL_SOURCE_INVALID) {
            collector->failure = SHELL_SOURCE_INVALID;
            invalid(collector, base + storage->conditional_start);
          }
          shell_source_stack_rewind(storage->conditional_mark);
          storage->conditional = NULL;
        }
        return false;
      }
      storage->phase = SOURCE_BODY_SCAN;
      switch (completed) {
      case SOURCE_BODY_CASE_PATTERN:
        goto case_pattern_complete;
      case SOURCE_BODY_LOOP_NAME:
        goto loop_words;
      case SOURCE_BODY_LOOP_WORD:
        goto loop_words;
      case SOURCE_BODY_LOOP_OPEN_WORD:
        goto loop_header_complete;
      case SOURCE_BODY_CASE_SELECTOR:
        goto case_selector_complete;
      case SOURCE_BODY_ARITHMETIC:
      case SOURCE_BODY_REDIRECT_WORD:
      case SOURCE_BODY_WORD:
        covered = storage->resume_end;
        continue;
      case SOURCE_BODY_REDIRECT_OPEN_WORD:
      case SOURCE_BODY_OPEN_WORD:
        goto scan_done;
      case SOURCE_BODY_CONDITIONAL:
        storage->conditional_region++;
        goto conditional_next_region;
      case SOURCE_BODY_HEREDOC:
        goto heredoc_advance;
      default:
        return false;
      }
    }
    goto scan_phase;

  case_pattern_complete: {
    size_t top = storage->case_top;
    shell_source_case_arm_t arm = storage->case_arm;
    shell_source_case_arm_boundary_t boundary = storage->case_boundary;
    if (boundary <= SHELL_SOURCE_CASE_ARM_INCOMPLETE)
      goto scan_done; /* List grammar classifies the unclosed header. */
    if (boundary == SHELL_SOURCE_CASE_ARM_END) {
      current = groups[--group_count];
      header_finish(collector, current, base + arm.end);
    } else {
      shell_case_match_t match =
          shell_case_clause_match(source, arm.patterns_start, arm.end, NULL, 0);
      if (match == SHELL_CASE_MATCH_LIMIT)
        collector->failure = SHELL_SOURCE_TRUNCATED;
      if (match == SHELL_CASE_UNSUPPORTED_PATTERN ||
          match == SHELL_CASE_MATCH_LIMIT)
        return false;
      if (case_arms[top] == SHELL_MAX_CASE_CLAUSES) {
        collector->failure = SHELL_SOURCE_TRUNCATED;
        return false;
      }
      group_role[top] = SHELL_RANGE_ROLE_CASE;
      group_arm[top] = (uint8_t)case_arms[top]++;
      case_pending[top] = false;
    }
    bool starts_body = boundary == SHELL_SOURCE_CASE_ARM_BODY;
    covered = arm.end;
    shell_tokenizer_case_boundary(lexer, covered, starts_body);
    allow_prefix = starts_body;
    continuation = false;
    continue;
  }

  conditional_next_region: {
    shell_conditional_projection_t *projection = storage->conditional;
    const shell_conditional_primary_t *condition = &projection->summary;
    while (storage->conditional_region < projection->regions.count) {
      const shell_token_region_t *region =
          &projection->regions.regions[storage->conditional_region];
      if (!region->length) {
        storage->conditional_region++;
        continue;
      }
      source_expansion_walk_begin(
          &storage->expansion, body, base + (size_t)(region->text - source),
          region->length, storage->conditional_depth, SOURCE_EXPANSION_WORD,
          condition->frame == SHELL_CONDITIONAL_INCOMPLETE ||
              (condition->frame == SHELL_CONDITIONAL_UNSUPPORTED &&
               projection->pending_frame == SHELL_CONDITIONAL_INCOMPLETE));
      storage->phase = SOURCE_BODY_CONDITIONAL;
      break;
    }
    if (storage->phase == SOURCE_BODY_CONDITIONAL)
      continue;
    if (condition->frame == SHELL_CONDITIONAL_INVALID ||
        condition->frame == SHELL_CONDITIONAL_UNSUPPORTED) {
      header_finish(collector, storage->conditional_header,
                    base + condition->after);
      collector->failure = condition->frame == SHELL_CONDITIONAL_INVALID
                               ? SHELL_SOURCE_INVALID
                               : SHELL_SOURCE_UNSUPPORTED;
      if (condition->frame == SHELL_CONDITIONAL_INVALID)
        invalid(collector, base + storage->conditional_start);
      shell_source_stack_rewind(storage->conditional_mark);
      storage->conditional = NULL;
      return false;
    }
    covered = condition->after;
    shell_source_stack_rewind(storage->conditional_mark);
    storage->conditional = NULL;
    continue;
  }

  loop_header_expansions: {
    shell_loop_span_t *header = &storage->loop_header;
    collector->header = storage->loop_header_id;
    storage->loop_cursor = header->words_start;
    /* Bash's grammar permits a word in the name slot, even if execution
     * would reject its spelling. Inspect its executable children, too. */
    if (header->name_end > header->name_start) {
      size_t end;
      bool unfinished = storage->loop_status == SHELL_SOURCE_INCOMPLETE &&
                        header->name_end == length &&
                        (!shell_source_skip_shell_word(
                             source, length, header->name_start, &end) ||
                         end != header->name_end);
      source_expansion_walk_begin(
          &storage->expansion, body, base + header->name_start,
          header->name_end - header->name_start, depth + group_count - 1,
          SOURCE_EXPANSION_WORD, unfinished);
      storage->phase = SOURCE_BODY_LOOP_NAME;
      continue;
    }
  }
  loop_words: {
    shell_loop_span_t *header = &storage->loop_header;
    size_t cursor = storage->loop_cursor;
    if (cursor >= header->words_end)
      goto loop_header_complete;
    size_t word = cursor, word_end = cursor;
    if (!shell_tokenizer_for_list_word(source, header->words_end, cursor, &word,
                                       &word_end)) {
      /* A received unfinished list word can already contain closed or open
       * executable children. Inspect that tail just as we do for unfinished
       * argv and case selector words. */
      if (storage->loop_status == SHELL_SOURCE_INCOMPLETE &&
          header->words_end == length) {
        source_expansion_walk_begin(&storage->expansion, body, base + word,
                                    length - word, depth + group_count - 1,
                                    SOURCE_EXPANSION_WORD, true);
        storage->phase = SOURCE_BODY_LOOP_OPEN_WORD;
        continue;
      }
      goto loop_header_complete;
    }
    if (word == word_end)
      goto loop_header_complete;
    storage->loop_cursor = word_end;
    source_expansion_walk_begin(
        &storage->expansion, body, base + word, word_end - word,
        depth + group_count - 1, SOURCE_EXPANSION_WORD,
        storage->loop_status == SHELL_SOURCE_INCOMPLETE && word_end == length);
    storage->phase = SOURCE_BODY_LOOP_WORD;
    continue;
  }
  loop_header_complete:
    if (storage->loop_status != SHELL_SOURCE_COMPLETE)
      goto scan_done; /* List grammar classifies the received header. */
    covered = storage->loop_header.body_start;
    continue;

  case_selector_complete:
    if (storage->case_header.document_start && document_count) {
      for (size_t h = 0; h < document_count; h++)
        collector->heredocs[documents[h]].header_complete = true;
      storage->heredoc_index = 0;
      storage->heredoc_body_start = storage->case_header.document_start;
      storage->heredoc_resume = SOURCE_HEREDOC_RESUME_CASE_HEADER;
      goto heredoc_next;
    }
  case_header_complete:
    if (storage->case_status == SHELL_SOURCE_CASE_INCOMPLETE)
      goto scan_done;
    covered = storage->case_header.end;
    shell_tokenizer_case_boundary(lexer, covered, true);
    continue;

  heredoc_advance:
    storage->heredoc_body_start = storage->heredoc_after;
    storage->heredoc_index++;
    if (!storage->heredoc_complete)
      storage->heredoc_index = document_count;
  heredoc_next:
    if (storage->heredoc_index == document_count) {
      document_count = 0;
      switch (storage->heredoc_resume) {
      case SOURCE_HEREDOC_RESUME_SCAN:
        continue;
      case SOURCE_HEREDOC_RESUME_LOOP_HEADER:
        goto loop_header_expansions;
      case SOURCE_HEREDOC_RESUME_CASE_HEADER:
        goto case_header_complete;
      }
      return false;
    }
    {
      shell_source_heredoc_t *doc =
          &collector->heredocs[documents[storage->heredoc_index]];
      shell_source_pending_heredoc_t pending = {
          .word = collector->source + doc->delimiter_word.start,
          .word_length = doc->delimiter_word.length,
          .strip_tabs = (doc->content.flags &
                         SHELL_DEP_DOC_FLAG_HEREDOC_STRIP_TABS) != 0};
      size_t body_start = storage->heredoc_body_start;
      doc->body_started = true;
      shell_source_heredoc_frame_t frame =
          shell_source_frame_heredoc(source, length, body_start, &pending);
      doc->body_start = (uint32_t)(base + body_start);
      doc->content.value = source + body_start;
      doc->content.value_len = (uint32_t)(frame.body_end - body_start);
      doc->confirmed_length = (uint32_t)(frame.confirmed_end - body_start);
      doc->complete = frame.complete;
      doc->delimiter_prefix = frame.delimiter_prefix;
      storage->heredoc_after = frame.after;
      storage->heredoc_complete = frame.complete;
      if (frame.complete)
        doc->closing_delimiter = (shell_source_span_t){
            (uint32_t)(base + frame.delimiter_start),
            (uint32_t)(frame.delimiter_end - frame.delimiter_start)};
      else {
        body->grammar.heredoc_eof = true;
        need(body, SHELL_SOURCE_NEEDS_HEREDOC_BODY, doc->declaration.start);
      }
      /* Keep raw received content above, but publish children only from
       * confirmed data. Appending may finish the candidate delimiter. The
       * body arrives after its owner, so its substitutions use the owning
       * header's depth rather than the groups open when the body arrives. */
      if (!(doc->content.flags & SHELL_DEP_DOC_FLAG_HEREDOC_LITERAL)) {
        source_expansion_walk_begin(&storage->expansion, body,
                                    base + body_start,
                                    frame.confirmed_end - body_start,
                                    collector->headers[doc->header].group_depth,
                                    SOURCE_EXPANSION_HEREDOC, false);
        storage->phase = SOURCE_BODY_HEREDOC;
        continue;
      }
      goto heredoc_advance;
    }

  scan_phase:;
    size_t top = group_count ? group_count - 1 : 0;
    bool inside_case = group_count && group_kind[top] == SHELL_GROUP_CASE;
    if (inside_case && case_pending[top] && lexer->position < length) {
      size_t position = shell_source_skip_inline_continuations(source, length,
                                                               lexer->position);
      bool awaits_document =
          document_count && position < length &&
          (source[position] == '\n' || source[position] == '#');
      if (!awaits_document) {
        storage->case_boundary = shell_source_case_arm_boundary(
            source, length, position, &storage->case_arm);
        shell_source_case_arm_boundary_t boundary = storage->case_boundary;
        shell_source_case_arm_t arm = storage->case_arm;
        if (boundary == SHELL_SOURCE_CASE_ARM_BODY ||
            boundary == SHELL_SOURCE_CASE_ARM_INCOMPLETE) {
          /* Static pattern admission is separate from child grammar. Inspect
           * the received patterns before an unsupported-pattern result or a
           * missing closer can hide malformed executable children. Keep
           * pattern-local recovery separate from the owning case diagnostic. */
          bool unfinished = boundary == SHELL_SOURCE_CASE_ARM_INCOMPLETE;
          size_t pattern_end = arm.end - (unfinished ? 0 : 1);
          if (pattern_end > arm.patterns_start) {
            storage->pattern_body = (source_body_t){.base = base};
            storage->case_top = top;
            source_expansion_walk_begin(
                &storage->expansion, &storage->pattern_body,
                base + arm.patterns_start, pattern_end - arm.patterns_start,
                depth + group_count - 1, SOURCE_EXPANSION_WORD, unfinished);
            storage->phase = SOURCE_BODY_CASE_PATTERN;
            continue;
          }
        }
        storage->case_top = top;
        goto case_pattern_complete;
      }
    }
    /* Save the forward lexical role before next() consumes the word. A
     * command-position subscript may own punctuation which the diagnostic
     * iterator emits as separate tokens when its closing bracket is absent. */
    bool pending_command = shell_tokenizer_pending_command(lexer);
    bool contextual_subscript =
        pending_command || shell_tokenizer_contextual_prefix(lexer);
    bool redirect_operand = !pending_command && lexer->lexical_redirect_operand;
    size_t previous_word = pending_command ? 0 : lexer->lexical_operand_end;
    if (!shell_tokenizer_next_unstructured(lexer, &token))
      break;
    size_t start = token.position, end = start + token.length;
    if (start < covered)
      continue;
    /* A closed compound owns a still-appendable redirector, not an ordinary
     * word or another '{' group. Leave its existing redirects and children
     * untouched until an operator actually arrives. Closed child grammar
     * separately commits this local EOF and rejects an unfinished redirector.
     */
    if (current != UINT32_MAX && collector->headers[current].compound) {
      size_t at;
      shell_source_fd_prefix_t prefix =
          shell_source_pending_fd_prefix(source, start, length, &at);
      if (prefix != SHELL_SOURCE_FD_PREFIX_NONE) {
        collector->headers[current].complete = false;
        need(body,
             prefix == SHELL_SOURCE_FD_PREFIX_ESCAPE
                 ? SHELL_SOURCE_NEEDS_ESCAPE
                 : SHELL_SOURCE_NEEDS_REDIRECT,
             base + at);
        break;
      }
    }
    /* A received-final brace can still grow into a command word when the
     * innermost list needs a stage. Do not pop the diagnostic container in
     * that case: the list grammar's appendable-closer path keeps it open. */
    bool structural = !shell_token_is_literal(&token);
    if (structural && token.type == SHELL_TOKEN_GROUP_END &&
        source[start] == '}' && group_count && current == UINT32_MAX &&
        (group_kind[top] != SHELL_GROUP_NONE ||
         source[collector->headers[groups[top]].source.start - base] != '{' ||
         !group_has_stage[top] || continuation ||
         pending_prefix_stage == start)) {
      size_t following = shell_source_logical_following(source, length, start);
      if (following == length ||
          shell_source_pending_process_opener(source, length, following))
        structural = false;
    }
    bool newline = token.type == SHELL_TOKEN_SEMICOLON && token.length == 1 &&
                   token.start[0] == '\n';
    if (structural && (token.type == SHELL_TOKEN_GROUP_START ||
                       token.type == SHELL_TOKEN_SUBSHELL_START)) {
      if (group_count == SHELL_MAX_GROUPS) {
        collector->failure = SHELL_SOURCE_TRUNCATED;
        return false;
      }
      empty_time = false;
      current = header_new(collector, base + start, depth + group_count, true);
      if (current == UINT32_MAX)
        return false;
      PLACE_IN_LIST(current);
      group_kind[group_count] = SHELL_GROUP_NONE;
      group_has_stage[group_count] = false;
      group_role[group_count] = SHELL_RANGE_ROLE_NONE;
      /* Until a closer is collected, the open container owns the received
       * suffix, even if a nested parse fails before the normal EOF cleanup. */
      header_finish(collector, current, base + length);
      groups[group_count++] = current;
      current = UINT32_MAX;
      allow_prefix = true;
      continuation = false;
      continue;
    }
    if (structural && (token.type == SHELL_TOKEN_GROUP_END ||
                       token.type == SHELL_TOKEN_SUBSHELL_END)) {
      FLUSH_EMPTY_TIME();
      header_finish(collector, current, base + start);
      if (!group_count) {
        collector->failure = SHELL_SOURCE_INVALID;
        invalid(collector, base + start);
        return false;
      }
      current = groups[--group_count];
      header_finish(collector, current, base + end);
      continue;
    }
    if (structural && inside_case &&
        (token.type == SHELL_TOKEN_CASE_TERMINATE ||
         token.type == SHELL_TOKEN_CASE_FALLTHROUGH ||
         token.type == SHELL_TOKEN_CASE_TEST_NEXT)) {
      if (token.type != SHELL_TOKEN_CASE_TERMINATE)
        return false;
      FLUSH_EMPTY_TIME();
      header_finish(collector, current, base + start);
      current = UINT32_MAX;
      case_pending[top] = true;
      continue;
    }
    if (structural &&
        (token.type == SHELL_TOKEN_SEMICOLON ||
         token.type == SHELL_TOKEN_BACKGROUND ||
         token.type == SHELL_TOKEN_PIPE ||
         token.type == SHELL_TOKEN_PIPE_BOTH || token.type == SHELL_TOKEN_AND ||
         token.type == SHELL_TOKEN_OR)) {
      bool timed_empty_stage = empty_time;
      FLUSH_EMPTY_TIME();
      header_finish(collector, current, base + start);
      if (!newline || current != UINT32_MAX || !continuation ||
          timed_empty_stage) {
        allow_prefix = token.type != SHELL_TOKEN_PIPE &&
                       token.type != SHELL_TOKEN_PIPE_BOTH;
        continuation = token.type == SHELL_TOKEN_PIPE ||
                       token.type == SHELL_TOKEN_PIPE_BOTH ||
                       token.type == SHELL_TOKEN_AND ||
                       token.type == SHELL_TOKEN_OR;
      }
      current = UINT32_MAX;
      if (newline && document_count) {
        for (size_t h = 0; h < document_count; h++)
          collector->heredocs[documents[h]].header_complete = true;
        storage->heredoc_index = 0;
        storage->heredoc_body_start = end;
        storage->heredoc_resume = SOURCE_HEREDOC_RESUME_SCAN;
        goto heredoc_next;
      }
      continue;
    }
    if (shell_source_is_escaped_line_ending(source, start, end)) {
      continue;
    }
    if (current == UINT32_MAX) {
      if (allow_prefix) {
        shell_source_pipeline_prefix_t prefix =
            shell_source_parse_pipeline_prefix(source, start, length);
        allow_prefix = false;
        if (prefix.has_modifier && prefix.stage_start > start) {
          covered = prefix.stage_start;
          pending_prefix_stage = prefix.stage_start;
          if (prefix.time_mode != SHELL_PIPE_TIME_NONE) {
            empty_time = true;
            empty_time_start = start;
            /* The gap can contain removed backslash-LF pairs. Trimming
             * raw whitespace would cut such a pair in half. */
            empty_time_end = prefix.modifier_end;
          }
          continue;
        }
      }
    }
    /* The words of an `if` that structure the list are no command: they open
     * or close its container and sections, the grammar having placed them. A
     * word still open at the end of a draft may grow, and stays a word. After
     * a closed compound without redirects, the words that end a list do too. */
    size_t keyword_end = 0;
    const shell_keyword_t *structure =
        (token.type == SHELL_TOKEN_COMMAND ||
         token.type == SHELL_TOKEN_ARGUMENT) &&
                (current == UINT32_MAX ||
                 (collector->headers[current].compound &&
                  collector->headers[current].redirect_count == 0))
            ? shell_source_keyword(source, length, start, &keyword_end)
            : NULL;
    if (structure && current == UINT32_MAX &&
        shell_source_pending_process_opener(source, length, keyword_end))
      structure = NULL;
    if (structure && current != UINT32_MAX &&
        (structure->kind == SHELL_KEYWORD_IF ||
         structure->kind == SHELL_KEYWORD_CASE))
      structure = NULL;
    bool inside_loop = group_count && group_kind[top] == SOURCE_GROUP_LOOP;
    if (structure && current == UINT32_MAX && keyword_end != length &&
        (structure->kind == SHELL_KEYWORD_FOR ||
         structure->kind == SHELL_KEYWORD_WHILE ||
         structure->kind == SHELL_KEYWORD_UNTIL)) {
      if (group_count == SHELL_MAX_GROUPS) {
        collector->failure = SHELL_SOURCE_TRUNCATED;
        return false;
      }
      bool for_list = structure->kind == SHELL_KEYWORD_FOR;
      uint32_t id =
          header_new(collector, base + start, depth + group_count, true);
      if (id == UINT32_MAX)
        return false;
      PLACE_IN_LIST(id);
      empty_time = false;
      group_kind[group_count] = SOURCE_GROUP_LOOP;
      group_has_stage[group_count] = false;
      group_role[group_count] =
          for_list ? SHELL_RANGE_ROLE_NONE : SHELL_RANGE_ROLE_CONDITION;
      group_arm[group_count] = 0;
      header_finish(collector, id, base + length);
      groups[group_count++] = id;
      covered = keyword_end;
      allow_prefix = true;
      continuation = false;
      if (!for_list)
        continue;

      size_t document_start;
      bool case_open = false;
      for (size_t i = 0; i < group_count; ++i)
        case_open |= group_kind[i] == SHELL_GROUP_CASE;
      storage->loop_status = shell_source_draft_for_header(
          lexer, &storage->loop_header, &document_start, case_open);
      storage->loop_header_id = id;
      if (document_start && document_count) {
        for (size_t h = 0; h < document_count; h++)
          collector->heredocs[documents[h]].header_complete = true;
        storage->heredoc_index = 0;
        storage->heredoc_body_start = document_start;
        storage->heredoc_resume = SOURCE_HEREDOC_RESUME_LOOP_HEADER;
        goto heredoc_next;
      }
      goto loop_header_expansions;
    }
    if (structure && inside_loop &&
        (structure->kind == SHELL_KEYWORD_DO ||
         structure->kind == SHELL_KEYWORD_DONE) &&
        /* A received-final marker in the wrong phase or at a missing stage
         * can still acquire a suffix and become an ordinary command word. */
        !(keyword_end == length && current == UINT32_MAX &&
          ((structure->kind == SHELL_KEYWORD_DONE) !=
               (group_role[top] == SHELL_RANGE_ROLE_NONE) ||
           !group_has_stage[top] || continuation ||
           pending_prefix_stage == start))) {
      bool closing = structure->kind == SHELL_KEYWORD_DONE;
      FLUSH_EMPTY_TIME();
      header_finish(collector, current, base + start);
      current = UINT32_MAX;
      if (closing) {
        current = groups[--group_count];
        header_finish(collector, current, base + keyword_end);
      } else {
        group_role[top] = SHELL_RANGE_ROLE_NONE;
        group_has_stage[top] = false;
      }
      covered = keyword_end;
      shell_tokenizer_case_boundary(lexer, covered, !closing);
      allow_prefix = true;
      continuation = false;
      continue;
    }
    if (structure && inside_case && structure->kind == SHELL_KEYWORD_ESAC &&
        !(keyword_end == length && current == UINT32_MAX &&
          (continuation || pending_prefix_stage == start))) {
      FLUSH_EMPTY_TIME();
      header_finish(collector, current, base + start);
      current = groups[--group_count];
      header_finish(collector, current, base + keyword_end);
      covered = keyword_end;
      shell_tokenizer_case_boundary(lexer, covered, false);
      continue;
    }
    if (structure && structure->kind == SHELL_KEYWORD_CASE &&
        keyword_end != length) {
      if (group_count == SHELL_MAX_GROUPS) {
        collector->failure = SHELL_SOURCE_TRUNCATED;
        return false;
      }
      storage->case_status = shell_tokenizer_case_header(lexer, keyword_end,
                                                         &storage->case_header);
      if (storage->case_status == SHELL_SOURCE_CASE_INVALID)
        break;
      uint32_t id =
          header_new(collector, base + start, depth + group_count, true);
      if (id == UINT32_MAX)
        return false;
      PLACE_IN_LIST(id);
      empty_time = false;
      group_kind[group_count] = SHELL_GROUP_CASE;
      group_role[group_count] = SHELL_RANGE_ROLE_NONE;
      case_pending[group_count] = true;
      case_arms[group_count] = 0;
      header_finish(collector, id, base + length);
      groups[group_count++] = id;
      collector->header = id;
      if (storage->case_header.selector_end !=
          storage->case_header.selector_start) {
        size_t selector = base + storage->case_header.selector_start;
        size_t size = storage->case_header.selector_end -
                      storage->case_header.selector_start;
        collector->headers[id].case_selector =
            (shell_source_span_t){(uint32_t)selector, (uint32_t)size};
        source_expansion_walk_begin(&storage->expansion, body, selector, size,
                                    depth + group_count - 1,
                                    SOURCE_EXPANSION_CASE_SELECTOR,
                                    !storage->case_header.selector_complete);
        storage->phase = SOURCE_BODY_CASE_SELECTOR;
        continue;
      }
      goto case_selector_complete;
    }
    bool keyword_escape;
    if (current != UINT32_MAX && collector->headers[current].compound &&
        collector->headers[current].redirect_count == 0 && group_count &&
        (group_kind[group_count - 1] == SHELL_GROUP_IF ||
         group_kind[group_count - 1] == SHELL_GROUP_CASE ||
         group_kind[group_count - 1] == SOURCE_GROUP_LOOP) &&
        (token.type == SHELL_TOKEN_COMMAND ||
         token.type == SHELL_TOKEN_ARGUMENT) &&
        shell_source_pending_list_keyword(
            source, length, start, group_role[group_count - 1],
            group_kind[group_count - 1] == SOURCE_GROUP_LOOP,
            &keyword_escape)) {
      /* The unfinished keyword belongs to the enclosing list, not to the
       * completed compound's argv or trailing redirection list. */
      if (!collector->headers[current].source.length)
        header_finish(collector, current, base + start);
      current = UINT32_MAX;
      need(body,
           keyword_escape ? SHELL_SOURCE_NEEDS_ESCAPE
                          : SHELL_SOURCE_NEEDS_GROUP,
           keyword_escape ? base + length - 1
                          : collector->headers[groups[0]].source.start);
      break;
    }
    bool inside_if =
        group_count && group_kind[group_count - 1] == SHELL_GROUP_IF;
    bool eof_fi_closes =
        structure && structure->kind == SHELL_KEYWORD_FI &&
        keyword_end == length && inside_if &&
        group_has_stage[group_count - 1] && !continuation &&
        pending_prefix_stage != start &&
        (group_role[group_count - 1] == SHELL_RANGE_ROLE_THEN ||
         group_role[group_count - 1] == SHELL_RANGE_ROLE_ELSE);
    if (structure &&
        ((structure->kind == SHELL_KEYWORD_FI &&
          (keyword_end != length || eof_fi_closes)) ||
         (keyword_end != length && (structure->kind == SHELL_KEYWORD_IF ||
                                    structure->kind == SHELL_KEYWORD_THEN ||
                                    structure->kind == SHELL_KEYWORD_ELIF ||
                                    structure->kind == SHELL_KEYWORD_ELSE)))) {
      /* A closed arithmetic or conditional command before the keyword ends
       * here, as it would at a separator; a group closed its own extent. */
      if (current != UINT32_MAX &&
          collector->headers[current].source.length == 0)
        header_finish(collector, current, base + start);
      current = UINT32_MAX;
      if (structure->kind == SHELL_KEYWORD_IF) {
        if (group_count == SHELL_MAX_GROUPS) {
          collector->failure = SHELL_SOURCE_TRUNCATED;
          return false;
        }
        empty_time = false;
        current =
            header_new(collector, base + start, depth + group_count, true);
        if (current == UINT32_MAX)
          return false;
        PLACE_IN_LIST(current);
        group_kind[group_count] = SHELL_GROUP_IF;
        group_has_stage[group_count] = false;
        group_role[group_count] = SHELL_RANGE_ROLE_CONDITION;
        group_arm[group_count] = 0;
        header_finish(collector, current, base + length);
        groups[group_count++] = current;
        current = UINT32_MAX;
      } else if (structure->kind == SHELL_KEYWORD_FI) {
        if (!inside_if) {
          collector->failure = SHELL_SOURCE_INVALID;
          invalid(collector, base + start);
          return false;
        }
        current = groups[--group_count];
        header_finish(collector, current, base + keyword_end);
      } else if (inside_if) {
        if (structure->kind == SHELL_KEYWORD_THEN) {
          group_role[top] = SHELL_RANGE_ROLE_THEN;
        } else {
          group_role[top] = structure->kind == SHELL_KEYWORD_ELIF
                                ? SHELL_RANGE_ROLE_CONDITION
                                : SHELL_RANGE_ROLE_ELSE;
          group_arm[top]++;
        }
        group_has_stage[top] = false;
      }
      covered = keyword_end;
      allow_prefix = true;
      continuation = false;
      continue;
    }
    /* An arithmetic or conditional command starts a distinct header. Even
     * if malformed preceding syntax left a simple or incomplete compound
     * record current, do not overwrite its kind or keep its argv in the new
     * compound. List grammar diagnoses a missing separator independently. */
    if (current != UINT32_MAX &&
        (token.type == SHELL_TOKEN_CONDITIONAL_COMMAND ||
         token.type == SHELL_TOKEN_ARITHMETIC_COMMAND)) {
      header_finish(collector, current, base + start);
      current = UINT32_MAX;
    }
    if (current == UINT32_MAX) {
      empty_time = false;
      current = header_new(collector, base + start, depth + group_count, false);
      if (current == UINT32_MAX)
        return false;
      PLACE_IN_LIST(current);
      continuation = false;
    }
    collector->header = current;
    if (token.type == SHELL_TOKEN_CONDITIONAL_COMMAND) {
      storage->conditional_mark = shell_source_stack_mark();
      storage->conditional =
          shell_source_stack_push(sizeof(*storage->conditional),
                                  _Alignof(shell_conditional_projection_t));
      if (!storage->conditional) {
        collector->failure = SHELL_SOURCE_TRUNCATED;
        return false;
      }
      shell_conditional_project(source, length, start, storage->conditional);
      const shell_conditional_primary_t *condition =
          &storage->conditional->summary;
      shell_source_header_t *header = &collector->headers[current];
      header->kind = SHELL_COMMAND_CONDITIONAL;
      header->compound = true;
      if (condition->frame == SHELL_CONDITIONAL_LIMIT) {
        header_finish(collector, current, base + condition->after);
        collector->failure = SHELL_SOURCE_TRUNCATED;
        shell_source_stack_rewind(storage->conditional_mark);
        storage->conditional = NULL;
        return false;
      }
      /* Rejected expressions can still have received operand spans and
       * completed executable children. Retain them before returning their
       * grammar outcome, just as for other malformed compound commands. */
      header->conditional_expression = (shell_source_span_t){
          (uint32_t)(base + condition->content),
          (uint32_t)(condition->end - condition->content)};
      header->conditional_operand_count = condition->operand_count;
      header->conditional_predicate = condition->predicate;
      header->conditional_negated = condition->negated;
      for (unsigned operand = 0; operand < condition->operand_count; ++operand)
        header->conditional_operands[operand] = (shell_source_span_t){
            (uint32_t)(base + condition->operands[operand]),
            (uint32_t)condition->operand_lengths[operand]};
      if (condition->frame == SHELL_CONDITIONAL_INCOMPLETE) {
        header->complete = false;
        need(body,
             condition->content == length ? SHELL_SOURCE_NEEDS_COMMAND
                                          : SHELL_SOURCE_NEEDS_CONDITIONAL,
             base + start);
      }
      storage->conditional_start = start;
      storage->conditional_depth = depth + group_count;
      storage->conditional_region = 0;
      storage->conditional_header = current;
      goto conditional_next_region;
    }
    if (token.type == SHELL_TOKEN_ARITHMETIC_COMMAND) {
      const char *expression;
      size_t expression_length;
      shell_tokenizer_arithmetic_content(&token, !lexer->in_arithmetic,
                                         &expression, &expression_length);
      size_t content = (size_t)(expression - source);
      size_t after = start + token.length;
      collector->headers[current].kind = SHELL_COMMAND_ARITHMETIC;
      collector->headers[current].compound = true;
      collector->headers[current].arithmetic_expression = (shell_source_span_t){
          (uint32_t)(base + content), (uint32_t)expression_length};
      if (lexer->in_arithmetic) {
        collector->headers[current].complete = false;
        need(body, SHELL_SOURCE_NEEDS_ARITHMETIC, base + start);
      }
      source_expansion_walk_begin(&storage->expansion, body, base + content,
                                  expression_length, depth + group_count,
                                  SOURCE_EXPANSION_ARITHMETIC,
                                  lexer->in_arithmetic);
      storage->phase = SOURCE_BODY_ARITHMETIC;
      storage->resume_end = after;
      continue;
    }
    /* A leading process substitution is a word fragment, not a redirect.
     * Its following quote/expansion belongs to that same word. */
    bool process_word =
        shell_source_process_substitution_open(source, length, start, NULL);
    size_t redirect_end =
        process_word ? start
                     : shell_source_skip_redirect(source, start, length);
    /* The complete operator still has a redirect role without its word.
     * Preserve that role for numeric/named prefixes as well as bare forms;
     * later grammar, not an invented argv word, diagnoses the missing word. */
    if (!process_word && redirect_end == start &&
        token.type != SHELL_TOKEN_HEREDOC &&
        shell_token_type_is_redirection(token.type)) {
      collector->headers[current].complete = false;
      pending_redirect_operand =
          shell_source_skip_inline_continuations(source, length, end);
      covered = end;
      continue;
    }
    if (redirect_end != start) {
      uint32_t old_docs = collector->heredoc_count;
      bool found;
      shell_process_status_t status = shell_process_visit_redirects(
          collector->source, (uint32_t)(base + start),
          (uint32_t)(base + redirect_end), UINT16_MAX, true, redirect_append,
          collector, &found);
      if (status != SHELL_PROCESS_OK) {
        if (status == SHELL_PROCESS_EOUTPUT_LIMIT)
          collector->failure = SHELL_SOURCE_TRUNCATED;
        return false;
      }
      for (uint32_t id = old_docs; id < collector->heredoc_count; id++) {
        shell_source_heredoc_t *doc = &collector->heredocs[id];
        size_t position = start;
        while (position < redirect_end && source[position] != '<') {
          SHELL_SOURCE_WORD_SCAN(1);
          if (shell_source_work_exhausted()) {
            collector->failure = SHELL_SOURCE_TRUNCATED;
            return false;
          }
          position++;
        }
        size_t operator_after = 0;
        shell_source_match_logical_punctuation(source, length, position, "<<",
                                               &operator_after);
        shell_source_pending_heredoc_t pending;
        /* The redirect visitor already established the operand span. A
         * failed delimiter parse leaves pending.word_length at received EOF,
         * not the extent of the admitted word. Do not publish that spelling
         * or pass it to the complete-word quote scanner. */
        if (!shell_source_parse_heredoc_delimiter(source, length,
                                                  &operator_after, &pending))
          return false;
        doc->delimiter_word = (shell_source_span_t){
            (uint32_t)(base + (size_t)(pending.word - source)),
            (uint32_t)pending.word_length};
        if (pending.strip_tabs)
          doc->content.flags |= SHELL_DEP_DOC_FLAG_HEREDOC_STRIP_TABS;
        if (shell_source_heredoc_delimiter_is_quoted(&pending))
          doc->content.flags |= SHELL_DEP_DOC_FLAG_HEREDOC_LITERAL;
        documents[document_count++] = id;
      }
      if (old_docs == collector->heredoc_count) {
        shell_redirect_word_t word = collector->redirect_word;
        if (!word.complete) {
          collector->headers[current].complete = false;
          /* An empty operand is grammar, not an open expansion. Keep walking
           * so a separator/comment cannot hide behind a fabricated unfinished
           * substitution; EOF alone can still acquire its redirect word. */
          if (word.start != word.end) {
            source_expansion_walk_begin(
                &storage->expansion, body, word.start, word.end - word.start,
                depth + group_count, SOURCE_EXPANSION_WORD, true);
            storage->phase = SOURCE_BODY_REDIRECT_OPEN_WORD;
            continue;
          }
        } else {
          source_expansion_walk_begin(
              &storage->expansion, body, word.start, word.end - word.start,
              depth + group_count, SOURCE_EXPANSION_WORD, false);
          storage->phase = SOURCE_BODY_REDIRECT_WORD;
          storage->resume_end = redirect_end;
          continue;
        }
      }
      covered = redirect_end;
      continue;
    }
    if (token.type == SHELL_TOKEN_HEREDOC) {
      size_t op = start, after_operator;
      while (op < length && source[op] != '<') {
        SHELL_SOURCE_WORD_SCAN(1);
        if (shell_source_work_exhausted()) {
          collector->failure = SHELL_SOURCE_TRUNCATED;
          return false;
        }
        op++;
      }
      shell_source_match_logical_punctuation(source, length, op, "<<",
                                             &after_operator);
      shell_source_pending_heredoc_t partial;
      shell_source_heredoc_word_status_t delimiter_status =
          shell_source_probe_heredoc_delimiter(source, length, &after_operator,
                                               &partial);
      if (delimiter_status != SHELL_HEREDOC_WORD_INCOMPLETE) {
        if (delimiter_status == SHELL_HEREDOC_WORD_MISSING) {
          collector->failure = SHELL_SOURCE_INVALID;
          invalid(collector, base + start);
        } else if (delimiter_status == SHELL_HEREDOC_WORD_COMPLETE &&
                   lexer->heredoc_error &&
                   lexer->pending_heredoc_count == SHELL_MAX_SUBCOMMANDS)
          collector->failure = SHELL_SOURCE_TRUNCATED;
        return false;
      }
      if (collector->heredoc_count == SHELL_SOURCE_MAX_HEREDOCS) {
        collector->failure = SHELL_SOURCE_TRUNCATED;
        return false;
      }
      collector
          ->heredocs[collector->heredoc_count++] = (shell_source_heredoc_t){
          .header = current,
          .redirect = UINT32_MAX,
          .declaration = {(uint32_t)(base + start), (uint32_t)(length - start)},
          .delimiter_word = {(uint32_t)(base + (size_t)(partial.word - source)),
                             (uint32_t)partial.word_length},
          .content = {.kind = SHELL_DOC_HEREDOC,
                      .flags = partial.strip_tabs
                                   ? SHELL_DEP_DOC_FLAG_HEREDOC_STRIP_TABS
                                   : 0}};
      need(body, SHELL_SOURCE_NEEDS_HEREDOC_HEADER, base + start);
      collector->headers[current].complete = false;
      break;
    }
    size_t word_end = start;
    bool word_complete =
        shell_tokenizer_word_end(source, length, &token, &word_end);
    if (word_complete && word_end == start) {
      /* Missing redirect operand: grammar owns need. */
      collector->headers[current].complete = false;
      continue;
    }
    /* An ordinary word after a compound is not its argv, even when a missing
     * redirect operand has cleared completeness. Trailing redirects were
     * consumed above; list grammar diagnoses the malformed tail. An unfinished
     * process-substitution operand of a pending redirect still belongs to the
     * compound, even though its typed operation has not been framed yet. */
    if (collector->headers[current].compound &&
        (word_complete || start != pending_redirect_operand)) {
      header_finish(collector, current, base + start);
      current = header_new(collector, base + start, depth + group_count, false);
      if (current == UINT32_MAX)
        return false;
      PLACE_IN_LIST(current);
      collector->header = current;
    }
    shell_source_header_t *header = &collector->headers[current];
    /* Stop before projecting an unresolved contextual subscript as ordinary
     * list syntax. In particular a separator may reset the current header,
     * or an apparent heredoc may fail before the list grammar sees the
     * indexed candidate. Preserve the received extent, but leave the
     * unclassified word and its punctuation to the existing grammar pass.
     * Ordinary arguments, redirect operands and blocked assignment positions
     * must still be diagnosed using their ordinary boundaries. */
    if (word_complete && word_end < length && !header->compound &&
        contextual_subscript && control_token_is_word(&token) &&
        (!previous_word ||
         !shell_tokenizer_token_continues_word(&token, previous_word)) &&
        !(redirect_operand && !previous_word)) {
      size_t ignored;
      if (shell_tokenizer_array_assignment_probe(source, length, start, true,
                                                 &ignored) ==
          ARRAY_WORD_UNCLASSIFIED) {
        header->complete = false;
        break;
      }
    }
    if (!word_complete) {
      header->complete = false;
      /* Retain the received spelling before inspecting children: a malformed
       * closed substitution can abort collection before the EOF finalizer. */
      header_finish(collector, current, base + length);
      source_expansion_walk_begin(&storage->expansion, body, base + start,
                                  length - start, depth + group_count,
                                  SOURCE_EXPANSION_WORD, true);
      storage->phase = SOURCE_BODY_OPEN_WORD;
      continue;
    }
    if (header->word_count == 0 && header->redirect_count == 0 &&
        shell_source_function_declarator_after(source, length, word_end))
      return false;
    /* The grammar diagnoses this appendable tail. Project that same word
     * fact here while its owning header is available; closed child sources
     * will be declined by their grammar instead of claiming completeness. */
    const shell_keyword_t *keyword =
        header->word_count == 0 && header->redirect_count == 0
            ? shell_source_keyword(source, length, start, NULL)
            : NULL;
    bool pending_unmatched_brace =
        header->word_count == 0 && header->redirect_count == 0 &&
        word_end == length && source[start] == '}' &&
        !shell_token_is_literal(&token) &&
        shell_source_logical_following(source, length, start) == length;
    if (keyword || pending_unmatched_brace) {
      /* The `if` family is structure and was placed above, unless it is the
       * word still open at the end of a draft. Every other reserved word is
       * unsupported once complete. A lone unmatched `}` has the same draft
       * property: an appended suffix can still make it an ordinary word. */
      if (keyword && word_end != length &&
          !shell_source_pending_process_opener(source, length, word_end))
        return false;
      header->complete = false;
    }
    if (header->word_count == SHELL_DEP_MAX_TOKENS) {
      collector->failure = SHELL_SOURCE_TRUNCATED;
      return false;
    }
    shell_source_assignment_word_t assignment;
    if (header->assignment_count == header->word_count &&
        (token.type == SHELL_TOKEN_ARRAY_ASSIGNMENT ||
         shell_source_parse_scalar_assignment_word(
             source + start, word_end - start, &assignment)))
      header->assignment_count++;
    header->words[header->word_count++] = (shell_source_span_t){
        (uint32_t)(base + start), (uint32_t)(word_end - start)};
    source_expansion_walk_begin(&storage->expansion, body, base + start,
                                word_end - start, depth + group_count,
                                SOURCE_EXPANSION_WORD, false);
    storage->phase = SOURCE_BODY_WORD;
    storage->resume_end = word_end;
    continue;
  }
scan_done:
  for (size_t h = 0; h < document_count; h++) {
    body->grammar.heredoc_eof = true;
    need(body, SHELL_SOURCE_NEEDS_HEREDOC_HEADER,
         collector->heredocs[documents[h]].declaration.start);
  }
  FLUSH_EMPTY_TIME();
  header_finish(collector, current, base + length);
  /* Received extents remain useful even when the enclosing delimiter has not
   * arrived. Completeness belongs to that header, not its closed descendants.
   */
  while (group_count) {
    uint32_t group = groups[--group_count];
    header_finish(collector, group, base + length);
    collector->headers[group].complete = false;
  }
  return true;
}
#undef current
#undef group_count
#undef document_count
#undef covered
#undef pending_redirect_operand
#undef allow_prefix
#undef continuation
#undef empty_time
#undef empty_time_start
#undef empty_time_end
#undef pending_prefix_stage
#undef token

/* Every body follows the same collection/projection path exactly once.
 * Closed children commit their final word: local recovery information still
 * explains the grammar boundary, but cannot authorize appending outside it.
 * body has its source base and zero-initialized grammar on entry; it is
 * distinct from the enclosing body's frame throughout this invocation. */
static SHELL_NONNULL(1, 2) shell_source_status_t
    collect_body_status(source_collector_t *collector, source_body_t *body,
                        size_t length, shell_source_draft_end_t end_context,
                        uint32_t first_header, uint32_t first_heredoc,
                        bool body_complete) {
  const char *source = collector->source + body->base;
  shell_source_status_t status;
  if (body_complete) {
    status =
        shell_source_draft_grammar(source, length, end_context, &body->grammar);
  } else {
    status = collector->failure;
  }
  /* Collection can finish before list grammar discovers a malformed token.
   * Preserve coherent diagnostic ownership on that late-failure path too; a
   * complete parse already has final extents and must not be rewritten. */
  if (status != SHELL_SOURCE_COMPLETE && collector->redirects)
    header_retain_received_extents(collector, first_header, first_heredoc);
  if (status == SHELL_SOURCE_INCOMPLETE &&
      (body->grammar.need == SHELL_SOURCE_NEEDS_GROUP ||
       body->grammar.need == SHELL_SOURCE_NEEDS_COMMAND)) {
    /* A received final keyword can look like a closer or a complete word
     * during collection even though grammar still requires a stage. */
    size_t opening = body->base + body->grammar.incomplete_at;
    bool compound = body->grammar.need == SHELL_SOURCE_NEEDS_GROUP;
    for (uint32_t h = first_header; h < collector->header_count; ++h) {
      shell_source_header_t *header = &collector->headers[h];
      if (header->compound == compound && header->source.start == opening) {
        header->complete = false;
        break;
      }
    }
  }
  if (end_context != SHELL_SOURCE_END_RECEIVED &&
      end_context != SHELL_SOURCE_END_OPEN_CHILD &&
      status == SHELL_SOURCE_INCOMPLETE)
    /* Bash accepts implicit document termination at child EOF with warnings.
     * Its framing is not modeled; inability to append is not a syntax proof. */
    status = body->grammar.heredoc_eof ? SHELL_SOURCE_UNSUPPORTED
                                       : SHELL_SOURCE_INVALID;
  return status;
}

typedef struct source_collect_frame {
  struct source_collect_frame *parent;
  shell_source_stack_mark_t mark;
  shell_source_scope_t previous_scope;
  source_body_storage_t storage;
  source_body_t *body;
  size_t length, depth;
  shell_source_draft_end_t end_context;
  uint32_t first_header, first_heredoc;
} source_collect_frame_t;

static SHELL_NONNULL(1, 3) void source_collect_frame_init(
    source_collect_frame_t *frame, source_collect_frame_t *parent,
    source_body_t *body, size_t length, size_t depth,
    shell_source_draft_end_t end_context, source_collector_t *collector,
    shell_source_stack_mark_t mark) {
  memset(frame, 0, sizeof(*frame));
  frame->parent = parent;
  frame->mark = mark;
  frame->body = body;
  frame->length = length;
  frame->depth = depth;
  frame->end_context = end_context;
  frame->first_header = collector->header_count;
  frame->first_heredoc = collector->heredoc_count;
  frame->storage.current = UINT32_MAX;
  frame->storage.pending_redirect_operand = SIZE_MAX;
  frame->storage.allow_prefix = true;
  frame->storage.pending_prefix_stage = SIZE_MAX;
  frame->previous_scope =
      shell_source_scope_begin(collector->source + body->base, length);
}

static SHELL_NONNULL(1, 2) shell_source_status_t
    collect(source_collector_t *collector, source_body_t *body, size_t length,
            size_t depth, shell_source_draft_end_t end_context) {
  shell_source_stack_mark_t root_mark = shell_source_stack_mark();
  source_collect_frame_t *frame =
      shell_source_stack_push(sizeof(*frame), _Alignof(source_collect_frame_t));
  if (!frame) {
    collector->failure = SHELL_SOURCE_TRUNCATED;
    return collector->failure;
  }
  source_collect_frame_init(frame, NULL, body, length, depth, end_context,
                            collector, root_mark);
  for (;;) {
    frame->storage.yielded = false;
    bool complete = false;
    if (frame->depth >= SHELL_MAX_GROUPS)
      collector->failure = SHELL_SOURCE_TRUNCATED;
    else
      complete = collect_body_run(collector, frame->body, frame->length,
                                  frame->depth, &frame->storage);
    if (frame->storage.yielded) {
      source_collect_child_t child = frame->storage.child_request;
      shell_source_stack_mark_t child_mark = shell_source_stack_mark();
      source_collect_frame_t *nested = shell_source_stack_push(
          sizeof(*nested), _Alignof(source_collect_frame_t));
      if (!nested) {
        collector->failure = SHELL_SOURCE_TRUNCATED;
        complete = false;
      } else {
        source_collect_frame_init(nested, frame, child.body, child.length,
                                  child.depth, child.end_context, collector,
                                  child_mark);
        frame = nested;
        continue;
      }
    }
    shell_source_status_t status = collect_body_status(
        collector, frame->body, frame->length, frame->end_context,
        frame->first_header, frame->first_heredoc, complete);
    shell_source_scope_end(frame->previous_scope);
    source_collect_frame_t *parent = frame->parent;
    shell_source_stack_mark_t frame_mark = frame->mark;
    shell_source_stack_rewind(frame_mark);
    if (!parent)
      return status;
    parent->storage.expansion.child_status = status;
    parent->storage.expansion.child_ready = true;
    frame = parent;
  }
}

/* Only the tolerant allocating parser uses this additional projection. The
 * draft collector itself already visits open children, so it must not start
 * another projection while collecting one. */
shell_source_status_t shell_source_received_child_status(const char *source,
                                                         size_t length,
                                                         size_t depth) {
  if (length > UINT32_MAX)
    return SHELL_SOURCE_TRUNCATED;
  /* A status-only walk still needs header and pending-document state, but
   * never publishes redirect records or a fast-prefix result. Do not put
   * those large fixed-capacity arrays on the caller's stack. Both fast and
   * allocating syntax validation can use this path without allocating. */
  shell_source_stack_mark_t mark = shell_source_stack_mark();
  source_child_collection_storage_t *storage = shell_source_stack_push(
      sizeof(*storage), _Alignof(source_child_collection_storage_t));
  if (!storage)
    return SHELL_SOURCE_TRUNCATED;
  source_collector_t collector = {.source = source,
                                  .headers = storage->headers,
                                  .heredocs = storage->heredocs,
                                  .failure = SHELL_SOURCE_UNSUPPORTED};
  memset(&storage->root, 0, sizeof(storage->root));
  shell_source_status_t status = collect(&collector, &storage->root, length,
                                         depth, SHELL_SOURCE_END_OPEN_CHILD);
  shell_source_stack_rewind(mark);
  return shell_source_resource_error() == SHELL_OK ? status
                                                   : SHELL_SOURCE_TRUNCATED;
}

shell_source_status_t shell_parse_draft(const char *source, size_t length,
                                        const shell_limits_t *limits,
                                        shell_source_result_t *out) {
  SHELL_SOURCE_INLINE_STORAGE(inline_storage);

  memset(out, 0, sizeof(*out));
  out->invalid_at = UINT32_MAX;
  if (length > UINT32_MAX)
    return SHELL_SOURCE_TRUNCATED;
  SHELL_SOURCE_OPERATION_BEGIN(inline_storage, source, length);
  shell_source_workspace_scope_t previous;
  shell_source_workspace_begin(&previous, source, length,
                               limits ? limits->workspace : NULL,
                               limits ? limits->workspace_size : 0);
  shell_source_status_t status = shell_source_bytes_status(source, length);
  if (status != SHELL_SOURCE_COMPLETE)
    goto done;
  source_collector_t collector = {.source = source,
                                  .headers = out->headers,
                                  .redirects = out->redirects,
                                  .heredocs = out->heredocs,
                                  .failure = SHELL_SOURCE_UNSUPPORTED};
  source_body_t root = {0};
  status = collect(&collector, &root, length, 0, SHELL_SOURCE_END_RECEIVED);
  out->header_count = collector.header_count;
  out->redirect_count = collector.redirect_count;
  out->heredoc_count = collector.heredoc_count;
  out->prefix_length = root.grammar.prefix_length;
  out->incomplete_at = root.grammar.incomplete_at;
  out->need = root.grammar.need;
  if (status == SHELL_SOURCE_INVALID) {
    if (collector.invalid_located)
      out->invalid_at = collector.invalid_at;
    else if (root.grammar.invalid_located)
      out->invalid_at = root.grammar.invalid_at;
  }
  if (status == SHELL_SOURCE_COMPLETE)
    out->prefix_length = (uint32_t)length;
  if (status != SHELL_SOURCE_COMPLETE && status != SHELL_SOURCE_INCOMPLETE)
    goto done;
  if (out->prefix_length) {
    shell_error_t syntax =
        shell_tokenizer_syntax_status(source, out->prefix_length, true);
    if (syntax != SHELL_OK) {
      /* The diagnostic grammar already classified every modeled context.
       * Failure of this coarser strict boundary is not a new syntax proof.
       * Traversal storage that could not be allocated is a resource stop,
       * never a grammar judgment. */
      status = syntax == SHELL_EPARSE ? SHELL_SOURCE_UNSUPPORTED
                                      : SHELL_SOURCE_TRUNCATED;
      goto done;
    }
    shell_limits_t strict = limits ? *limits : SHELL_LIMITS_DEFAULT;
    strict.strict_mode = true;
    shell_error_t error = shell_parse_prevalidated(source, out->prefix_length,
                                                   &strict, &out->prefix);
    if (error != SHELL_OK) {
      status = error == SHELL_EPARSE ? SHELL_SOURCE_UNSUPPORTED
                                     : SHELL_SOURCE_TRUNCATED;
      goto done;
    }
  }
  out->tail_start = out->prefix_length;
done:
  out->work_limit_exceeded = shell_source_work_exhausted();
  if (shell_source_resource_error() != SHELL_OK)
    status = SHELL_SOURCE_TRUNCATED;
  if (status != SHELL_SOURCE_INVALID)
    out->invalid_at = UINT32_MAX;
  if (status != SHELL_SOURCE_COMPLETE && status != SHELL_SOURCE_INCOMPLETE) {
    memset(&out->prefix, 0, sizeof(out->prefix));
    out->prefix_length = out->tail_start = 0;
    for (uint32_t h = 0; h < out->header_count; h++)
      out->headers[h].complete = false;
  }
  shell_source_workspace_end(&previous);
  shell_source_operation_end();
  return status;
}
