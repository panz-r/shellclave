#include "shell_conditional_internal.h"
#include "shell_source_admission_internal.h"
#include "shell_source_internal.h"
#include "shell_token_regions_internal.h"
#include "shell_tokenizer_full_internal.h"

static SHELL_NONNULL(1) bool ascii_span(const char *source, size_t start,
                                        size_t end) {
  for (size_t i = start; i < end; i++) {
    if (end - i >= sizeof(uint64_t) &&
        shell_source_work_probe_limit(sizeof(uint64_t)) == sizeof(uint64_t)) {
      uint64_t word;
      memcpy(&word, source + i, sizeof(word));
      if (!(word & UINT64_C(0x8080808080808080))) {
        SHELL_SOURCE_WORD_SCAN(sizeof(word));
        if (shell_source_work_exhausted())
          return false;
        i += sizeof(word) - 1;
        continue;
      }
    }
    if (!shell_source_word_scan_ok(1))
      return false;
    if ((unsigned char)source[i] >= 0x80)
      return false;
  }
  return true;
}

static SHELL_NONNULL(1, 4) void code_bytes(const char *source, size_t start,
                                           size_t end, void *context) {
  bool *valid = context;
  *valid = *valid && ascii_span(source, start, end);
}

typedef enum {
  ADMISSION_SOURCE,
  ADMISSION_WORD,
  ADMISSION_ARRAY,
  ADMISSION_CONDITIONAL,
} admission_task_kind_t;

typedef struct admission_task {
  struct admission_task *parent;
  shell_source_stack_mark_t mark;
  shell_source_status_t status, child_status;
  admission_task_kind_t kind;
  size_t depth;
} admission_task_t;

typedef struct {
  admission_task_t task;
  const char *word;
  size_t length;
  shell_source_substitution_scan_t scan;
  /* The caller has already found a byte outside ASCII, so the word step does
   * not repeat that scan. */
  bool non_ascii;
  bool initialized, valid, terminal_child;
} admission_word_task_t;

typedef enum {
  ADMISSION_ARRAY_START,
  ADMISSION_ARRAY_PREFIX,
  ADMISSION_ARRAY_INDEX,
  ADMISSION_ARRAY_VALUE,
  ADMISSION_ARRAY_TERMINAL,
} admission_array_phase_t;

typedef struct {
  admission_task_t task;
  const char *body;
  size_t body_length;
  shell_source_array_elements_t elements;
  shell_source_array_element_t element;
  admission_array_phase_t phase;
  bool full_word, received, word_data;
} admission_array_task_t;

/* Keep the conditional parser's fixed-capacity tree and operand array out of
 * ordinary source-body frames. Those frames stay live while the word
 * substitutions they contain are admitted as nested tasks, even in sources
 * without [[. */
typedef struct {
  admission_task_t task;
  const char *source;
  size_t length, position;
  shell_conditional_projection_t projection;
  unsigned operand;
  bool initialized;
} admission_conditional_task_t;

typedef enum {
  ADMISSION_SOURCE_SCAN,
  ADMISSION_SOURCE_CHILD,
  ADMISSION_SOURCE_ARRAY_PREFIX,
  ADMISSION_SOURCE_HEREDOC,
  ADMISSION_SOURCE_TERMINAL,
} admission_source_phase_t;

typedef struct {
  admission_task_t task;
  const char *source;
  size_t length;
  shell_source_scope_t previous_scope;
  shell_tokenizer_state_t lexer;
  shell_source_pending_heredoc_t pending[SHELL_MAX_SUBCOMMANDS];
  shell_token_t token;
  size_t pending_count, array_open, heredoc_index, heredoc_body_start;
  size_t heredoc_after;
  admission_source_phase_t phase;
  bool initialized, heredoc_stop;
} admission_source_task_t;

typedef enum {
  ADMISSION_TASK_DONE,
  ADMISSION_TASK_YIELD,
} admission_task_step_t;

static admission_task_step_t
admission_source_step(admission_source_task_t *source,
                      admission_task_t **current) SHELL_NONNULL(1, 2);

static bool admission_push_source(admission_task_t **current,
                                  admission_task_t *parent, const char *source,
                                  size_t length, size_t depth) {
  shell_source_stack_mark_t mark = shell_source_stack_mark();
  admission_source_task_t *task =
      shell_source_stack_push(sizeof(*task), _Alignof(admission_source_task_t));
  if (!task)
    return false;
  task->task = (admission_task_t){
      .parent = parent,
      .mark = mark,
      .status = SHELL_SOURCE_COMPLETE,
      .child_status = SHELL_SOURCE_COMPLETE,
      .kind = ADMISSION_SOURCE,
      .depth = depth,
  };
  task->source = source;
  task->length = length;
  /* The first step initializes the lexer; pending rows are filled on demand. */
  task->pending_count = 0;
  task->initialized = false;
  task->phase = ADMISSION_SOURCE_SCAN;
  *current = &task->task;
  return true;
}

/* The containing construct establishes the root byte and expansion rules.
 * Executable substitutions establish independent source contexts, including
 * inside arithmetic, quotes or an expandable document. Indexed assignment
 * prefixes keep their subscript code domain; their separately tokenized values
 * use ordinary word data. */
static bool admission_push_word(admission_task_t **current,
                                admission_task_t *parent, const char *word,
                                size_t length, size_t depth, bool heredoc,
                                bool word_data, bool arithmetic) {
  shell_source_stack_mark_t mark = shell_source_stack_mark();
  admission_word_task_t *task =
      shell_source_stack_push(sizeof(*task), _Alignof(admission_word_task_t));
  if (!task)
    return false;
  *task = (admission_word_task_t){
      .task = {.parent = parent,
               .mark = mark,
               .status = SHELL_SOURCE_COMPLETE,
               .child_status = SHELL_SOURCE_COMPLETE,
               .kind = ADMISSION_WORD,
               .depth = depth},
      .word = word,
      .length = length,
      .scan = {.scope = {.heredoc = heredoc,
                         .suppress_process = heredoc || arithmetic,
                         .arithmetic_scope = arithmetic,
                         .data_domain = heredoc,
                         .word_data = word_data},
               .code_visitor = code_bytes},
      .valid = true,
  };
  task->scan.code_context = &task->valid;
  *current = &task->task;
  return true;
}

/* A received compound-array body has the same element/index byte domains
 * whether or not its closing parenthesis has arrived. */
static bool admission_push_array(admission_task_t **current,
                                 admission_task_t *parent, const char *body,
                                 size_t length, size_t depth, bool full_word,
                                 bool received) {
  shell_source_stack_mark_t mark = shell_source_stack_mark();
  admission_array_task_t *task =
      shell_source_stack_push(sizeof(*task), _Alignof(admission_array_task_t));
  if (!task)
    return false;
  *task = (admission_array_task_t){
      .task = {.parent = parent,
               .mark = mark,
               .status = SHELL_SOURCE_COMPLETE,
               .child_status = SHELL_SOURCE_COMPLETE,
               .kind = ADMISSION_ARRAY,
               .depth = depth},
      .body = body,
      .body_length = length,
      .full_word = full_word,
      .received = received,
  };
  *current = &task->task;
  return true;
}

static bool admission_push_conditional(admission_task_t **current,
                                       admission_task_t *parent,
                                       const char *source, size_t length,
                                       size_t position, size_t depth) {
  shell_source_stack_mark_t mark = shell_source_stack_mark();
  admission_conditional_task_t *task = shell_source_stack_push(
      sizeof(*task), _Alignof(admission_conditional_task_t));
  if (!task)
    return false;
  *task = (admission_conditional_task_t){
      .task = {.parent = parent,
               .mark = mark,
               .status = SHELL_SOURCE_COMPLETE,
               .child_status = SHELL_SOURCE_COMPLETE,
               .kind = ADMISSION_CONDITIONAL,
               .depth = depth},
      .source = source,
      .length = length,
      .position = position,
  };
  *current = &task->task;
  return true;
}

static admission_task_step_t admission_word_step(admission_word_task_t *task,
                                                 admission_task_t **current) {
  if (task->task.child_status != SHELL_SOURCE_COMPLETE) {
    task->task.status = task->task.child_status;
    return ADMISSION_TASK_DONE;
  }
  if (task->terminal_child)
    return ADMISSION_TASK_DONE;
  if (!task->initialized) {
    task->initialized = true;
    /* ASCII-only islands have no byte-domain question to resolve. In
     * particular, an unrelated high byte in a comment must not cause this
     * admission pass to replace the grammar collector's diagnostic. */
    if (!task->non_ascii && ascii_span(task->word, 0, task->length)) {
      return ADMISSION_TASK_DONE;
    }
    if (shell_source_work_exhausted()) {
      task->task.status = SHELL_SOURCE_TRUNCATED;
      return ADMISSION_TASK_DONE;
    }
  }
  size_t start, after;
  shell_source_substitution_kind_t kind;
  shell_source_scan_status_t status;
  while ((status = shell_source_next_word_expansion(
              task->word, task->length, &task->scan, &start, &after, &kind)) ==
         SHELL_SOURCE_SCAN_FOUND) {
    if (!task->valid || task->scan.has_backtick_escapes) {
      task->task.status = SHELL_SOURCE_UNSUPPORTED;
      return ADMISSION_TASK_DONE;
    }
    if (kind == SHELL_SOURCE_EXPANSION_ARITHMETIC ||
        kind == SHELL_SOURCE_EXPANSION_SUBSTRING)
      continue;
    size_t body, body_length;
    if (!shell_source_executable_body_span(task->word, task->length, start,
                                           after, kind, &body, &body_length)) {
      task->task.status = SHELL_SOURCE_TRUNCATED;
      return ADMISSION_TASK_DONE;
    }
    task->task.child_status = SHELL_SOURCE_COMPLETE;
    if (!admission_push_source(current, &task->task, task->word + body,
                               body_length, task->task.depth + 1)) {
      task->task.status = SHELL_SOURCE_TRUNCATED;
      return ADMISSION_TASK_DONE;
    }
    return ADMISSION_TASK_YIELD;
  }
  if (task->scan.exhausted)
    task->task.status = SHELL_SOURCE_TRUNCATED;
  else if (!task->valid || task->scan.has_backtick_escapes ||
           status == SHELL_SOURCE_SCAN_UNSUPPORTED)
    task->task.status = SHELL_SOURCE_UNSUPPORTED;
  /* A grammar failure does not invalidate already classified literal data.
   * The scanner has reported code through its failure cursor; only an ASCII
   * remainder can be left to the grammar consumer without further byte
   * classification. */
  else if (status == SHELL_SOURCE_SCAN_MALFORMED)
    task->task.status =
        ascii_span(task->word, task->scan.position, task->length)
            ? SHELL_SOURCE_COMPLETE
            : SHELL_SOURCE_UNSUPPORTED;
  else if (task->scan.unfinished.body_start) {
    task->terminal_child = true;
    task->task.child_status = SHELL_SOURCE_COMPLETE;
    if (!admission_push_source(
            current, &task->task, task->word + task->scan.unfinished.body_start,
            task->scan.unfinished.body_length, task->task.depth + 1)) {
      task->task.status = SHELL_SOURCE_TRUNCATED;
      return ADMISSION_TASK_DONE;
    }
    return ADMISSION_TASK_YIELD;
  }
  return ADMISSION_TASK_DONE;
}

/* A compound-array token frames both an assignment prefix and element data.
 * Qualify explicit indices as code, but ordinary element values as words.
 * Comments belong to neither island. */
static admission_task_step_t admission_array_step(admission_array_task_t *task,
                                                  admission_task_t **current) {
  if (task->task.child_status != SHELL_SOURCE_COMPLETE) {
    task->task.status = task->task.child_status;
    return ADMISSION_TASK_DONE;
  }
  if (task->phase == ADMISSION_ARRAY_TERMINAL)
    return ADMISSION_TASK_DONE;
  if (task->phase == ADMISSION_ARRAY_START && task->full_word) {
    if (ascii_span(task->body, 0, task->body_length)) {
      return ADMISSION_TASK_DONE;
    }
    if (shell_source_work_exhausted()) {
      task->task.status = SHELL_SOURCE_TRUNCATED;
      return ADMISSION_TASK_DONE;
    }
    size_t equals;
    if (!shell_source_assignment_equals(task->body, task->body_length,
                                        &equals)) {
      task->phase = ADMISSION_ARRAY_TERMINAL;
      if (!admission_push_word(current, &task->task, task->body,
                               task->body_length, task->task.depth, false,
                               false, false))
        task->task.status = SHELL_SOURCE_TRUNCATED;
      return task->task.status == SHELL_SOURCE_COMPLETE ? ADMISSION_TASK_YIELD
                                                        : ADMISSION_TASK_DONE;
    }
    size_t open =
        shell_source_logical_following(task->body, task->body_length, equals);
    if (open == task->body_length || task->body[open] != '(') {
      task->phase = ADMISSION_ARRAY_TERMINAL;
      if (!admission_push_word(current, &task->task, task->body,
                               task->body_length, task->task.depth, false,
                               false, false))
        task->task.status = SHELL_SOURCE_TRUNCATED;
      return task->task.status == SHELL_SOURCE_COMPLETE ? ADMISSION_TASK_YIELD
                                                        : ADMISSION_TASK_DONE;
    }
    task->phase = ADMISSION_ARRAY_PREFIX;
    if (!admission_push_word(current, &task->task, task->body, open + 1,
                             task->task.depth, false, false, false)) {
      task->task.status = SHELL_SOURCE_TRUNCATED;
      return ADMISSION_TASK_DONE;
    }
    /* The last byte can close a nested construct. Use the same framing
     * decision as the lexer to find the outer array's close. */
    size_t after;
    bool complete = shell_source_find_balanced_parentheses(
                        task->body, task->body_length, open, &after) &&
                    after == task->body_length;
    task->received = !complete;
    task->elements = (shell_source_array_elements_t){0};
    task->body += open + 1;
    task->body_length -= open + 1 + (size_t)complete;
    return ADMISSION_TASK_YIELD;
  }
  if (task->phase == ADMISSION_ARRAY_INDEX) {
    task->phase = ADMISSION_ARRAY_VALUE;
    if (!admission_push_word(current, &task->task,
                             task->body + task->element.value,
                             task->element.end - task->element.value,
                             task->task.depth, false, task->word_data, false)) {
      task->task.status = SHELL_SOURCE_TRUNCATED;
      return ADMISSION_TASK_DONE;
    }
    return ADMISSION_TASK_YIELD;
  }
  task->phase = ADMISSION_ARRAY_VALUE;
  while (shell_source_next_array_element(task->body, task->body_length,
                                         &task->elements, &task->element)) {
    task->word_data =
        task->element.word ||
        (task->received && task->element.end == task->body_length);
    if (task->element.value != task->element.start) {
      task->phase = ADMISSION_ARRAY_INDEX;
      if (!admission_push_word(current, &task->task,
                               task->body + task->element.start,
                               task->element.value - task->element.start,
                               task->task.depth, false, false, false)) {
        task->task.status = SHELL_SOURCE_TRUNCATED;
        return ADMISSION_TASK_DONE;
      }
      return ADMISSION_TASK_YIELD;
    }
    if (!admission_push_word(current, &task->task,
                             task->body + task->element.value,
                             task->element.end - task->element.value,
                             task->task.depth, false, task->word_data, false)) {
      task->task.status = SHELL_SOURCE_TRUNCATED;
      return ADMISSION_TASK_DONE;
    }
    return ADMISSION_TASK_YIELD;
  }
  task->task.status = shell_source_work_exhausted() ? SHELL_SOURCE_TRUNCATED
                                                    : SHELL_SOURCE_COMPLETE;
  return ADMISSION_TASK_DONE;
}

static admission_task_step_t
admission_conditional_step(admission_conditional_task_t *task,
                           admission_task_t **current) {
  if (task->task.child_status != SHELL_SOURCE_COMPLETE) {
    task->task.status = task->task.child_status;
    return ADMISSION_TASK_DONE;
  }
  if (!task->initialized) {
    shell_conditional_project(task->source, task->length, task->position,
                              &task->projection);
    task->initialized = true;
  } else {
    task->operand++;
  }
  while (task->operand < task->projection.regions.count) {
    const shell_token_region_t *region =
        &task->projection.regions.regions[task->operand];
    if (!region->length) {
      task->operand++;
      continue;
    }
    if (!admission_push_word(current, &task->task, region->text, region->length,
                             task->task.depth, false, true, false)) {
      task->task.status = SHELL_SOURCE_TRUNCATED;
      return ADMISSION_TASK_DONE;
    }
    return ADMISSION_TASK_YIELD;
  }
  /* The diagnostic token can extend to EOF even if the conditional
   * grammar stopped earlier. Only previously classified operands and
   * trivia have a data-domain guarantee. */
  const shell_conditional_primary_t *condition = &task->projection.summary;
  if (condition->end == task->length &&
      !ascii_span(task->source, task->projection.classified_end, task->length))
    task->task.status = SHELL_SOURCE_UNSUPPORTED;
  return ADMISSION_TASK_DONE;
}

static admission_task_step_t
admission_source_step(admission_source_task_t *task,
                      admission_task_t **current) {
  if (!task->initialized) {
    if (task->task.depth >= SHELL_MAX_SUBCOMMANDS) {
      task->task.status = SHELL_SOURCE_TRUNCATED;
      return ADMISSION_TASK_DONE;
    }
    task->previous_scope = shell_source_scope_begin(task->source, task->length);
    task->initialized = true;
    shell_tokenizer_init_prechecked(&task->lexer, task->source, task->length);
  } else if (task->task.child_status != SHELL_SOURCE_COMPLETE) {
    task->task.status = task->task.child_status;
    return ADMISSION_TASK_DONE;
  }
  switch (task->phase) {
  case ADMISSION_SOURCE_ARRAY_PREFIX:
    task->phase = ADMISSION_SOURCE_TERMINAL;
    if (!admission_push_array(current, &task->task,
                              task->source + task->array_open + 1,
                              task->length - task->array_open - 1,
                              task->task.depth, false, true)) {
      task->task.status = SHELL_SOURCE_TRUNCATED;
      return ADMISSION_TASK_DONE;
    }
    return ADMISSION_TASK_YIELD;
  case ADMISSION_SOURCE_TERMINAL:
    return ADMISSION_TASK_DONE;
  case ADMISSION_SOURCE_HEREDOC:
    task->heredoc_body_start = task->heredoc_after;
    if (task->heredoc_stop) {
      task->pending_count = 0;
      task->phase = ADMISSION_SOURCE_SCAN;
      break;
    }
    task->heredoc_index++;
    goto admission_heredocs;
  case ADMISSION_SOURCE_CHILD:
    task->phase = ADMISSION_SOURCE_SCAN;
    goto admission_after_token;
  case ADMISSION_SOURCE_SCAN:
    break;
  }
  /* The lexer owns comment/trivia classification, including trailing comments
   * at EOF. Those skipped spans admit literal high bytes; emitted words keep
   * their scoped code checks. Deferred bodies are qualified separately below.
   * The root boundary already checked NUL and prohibited control/DEL bytes
   * everywhere, including skipped data. */
  for (;;) {
    bool pending_command = shell_tokenizer_pending_command(&task->lexer);
    uint8_t prefix = pending_command ? LEXICAL_ASSIGNMENT_ALLOWED
                                     : task->lexer.lexical_prefix;
    bool redirect = task->lexer.lexical_redirect_operand && !pending_command;
    size_t previous_word =
        pending_command ? 0 : task->lexer.lexical_operand_end;
    if (!shell_tokenizer_next(&task->lexer, &task->token))
      break;
    /* The lexer emits ordinary tokens when a compound assignment has no
     * closing parenthesis. They are not independent shell commands: an
     * explicit index is still restricted code, and element comments/data
     * still belong to the received array body. Use the same assignment-role
     * probe as the lexer before those provisional tokens lose their roles. */
    if (task->token.type != SHELL_TOKEN_ARRAY_ASSIGNMENT &&
        !(redirect &&
          (!previous_word || shell_source_skip_escaped_line_endings(
                                 task->source, task->length, previous_word) ==
                                 task->token.position)) &&
        (!previous_word ||
         !shell_tokenizer_token_continues_word(&task->token, previous_word)) &&
        (prefix &
         (LEXICAL_ASSIGNMENT_ALLOWED | LEXICAL_DECLARATION_OPERANDS)) &&
        !(prefix & LEXICAL_SUBSCRIPT_BLOCKED)) {
      size_t after;
      if (shell_tokenizer_array_assignment_probe(
              task->source, task->length, task->token.position,
              (prefix & LEXICAL_ASSIGNMENT_ALLOWED) != 0,
              &task->array_open) == ARRAY_WORD_COMPOUND &&
          !shell_source_find_balanced_parentheses(task->source, task->length,
                                                  task->array_open, &after)) {
        task->phase = ADMISSION_SOURCE_ARRAY_PREFIX;
        if (!admission_push_word(current, &task->task,
                                 task->source + task->token.position,
                                 task->array_open - task->token.position,
                                 task->task.depth, false, false, false)) {
          task->task.status = SHELL_SOURCE_TRUNCATED;
          return ADMISSION_TASK_DONE;
        }
        return ADMISSION_TASK_YIELD;
      }
    }
    if (task->token.type == SHELL_TOKEN_HEREDOC) {
      if (task->lexer.heredoc_error) {
        size_t op = task->token.position, after_operator;
        while (op < task->length && task->source[op] != '<') {
          if (!shell_source_word_scan_ok(1)) {
            task->task.status = SHELL_SOURCE_TRUNCATED;
            return ADMISSION_TASK_DONE;
          }
          op++;
        }
        if (!shell_source_match_logical_punctuation(
                task->source, task->length, op, "<<", &after_operator)) {
          task->task.status = shell_source_work_exhausted()
                                  ? SHELL_SOURCE_TRUNCATED
                                  : SHELL_SOURCE_UNSUPPORTED;
          return ADMISSION_TASK_DONE;
        }
        shell_source_pending_heredoc_t partial;
        size_t classified_end;
        shell_source_heredoc_word_status_t status =
            shell_source_probe_heredoc_delimiter_prefix(
                task->source, task->length, &after_operator, &partial,
                &classified_end);
        if (status == SHELL_HEREDOC_WORD_INCOMPLETE)
          return ADMISSION_TASK_DONE;
        if (status == SHELL_HEREDOC_WORD_INVALID) {
          /* Previously framed delimiter spelling is literal data. An
           * unframeable fragment makes subsequent roles unknown, but an
           * ASCII-only remainder poses no byte-domain question. Leave
           * that grammar diagnosis to the parser. */
          task->task.status =
              ascii_span(task->source, classified_end, task->length)
                  ? SHELL_SOURCE_COMPLETE
                  : SHELL_SOURCE_UNSUPPORTED;
          return ADMISSION_TASK_DONE;
        }
        /* Byte admission does not diagnose this grammar error or invent a
         * body. Keep checking later code/data islands; the collector will
         * report INVALID once the whole byte domain has been admitted. */
        if (status == SHELL_HEREDOC_WORD_MISSING)
          continue;
        /* A complete word which could not join a full pending queue is a
         * resource stop. A previous missing word can leave heredoc_error
         * sticky, so a successfully appended declaration still proceeds. */
        if (task->lexer.pending_heredoc_count == task->pending_count &&
            task->pending_count == SHELL_MAX_SUBCOMMANDS) {
          task->task.status = SHELL_SOURCE_TRUNCATED;
          return ADMISSION_TASK_DONE;
        }
      }
      if (task->lexer.pending_heredoc_count > task->pending_count) {
        const shell_pending_heredoc_t *raw =
            &task->lexer
                 .pending_heredocs[task->lexer.pending_heredoc_count - 1];
        task->pending[task->pending_count++] = (shell_source_pending_heredoc_t){
            .word = task->source + raw->delimiter_position,
            .word_length = raw->delimiter_length,
            .strip_tabs = raw->strip_tabs};
      }
      /* An unfinished quoted delimiter is still a data island. Syntax
       * validation, not byte admission, decides whether it is complete. */
    } else {
      task->phase = ADMISSION_SOURCE_CHILD;
      bool pushed;
      if (task->token.type == SHELL_TOKEN_CONDITIONAL_COMMAND) {
        pushed = admission_push_conditional(current, &task->task, task->source,
                                            task->length, task->token.position,
                                            task->task.depth);
      } else if (task->token.type == SHELL_TOKEN_ARITHMETIC_COMMAND) {
        const char *expression;
        size_t expression_length;
        shell_tokenizer_arithmetic_content(&task->token,
                                           !task->lexer.in_arithmetic,
                                           &expression, &expression_length);
        pushed = admission_push_word(current, &task->task, expression,
                                     expression_length, task->task.depth, false,
                                     false, true);
      } else if (task->token.type == SHELL_TOKEN_ARRAY_ASSIGNMENT) {
        pushed = admission_push_array(current, &task->task, task->token.start,
                                      task->token.length, task->task.depth,
                                      true, false);
      } else {
        /* ASCII-only islands have no byte-domain question to resolve. In
         * particular, an unrelated high byte in a comment must not cause this
         * admission pass to replace the grammar collector's diagnostic. */
        if (ascii_span(task->token.start, 0, task->token.length)) {
          if (shell_source_work_exhausted()) {
            task->task.status = SHELL_SOURCE_TRUNCATED;
            return ADMISSION_TASK_DONE;
          }
          goto admission_after_token;
        }
        pushed = admission_push_word(current, &task->task, task->token.start,
                                     task->token.length, task->task.depth,
                                     false, true, false);
        if (pushed)
          /* The fast path above scanned this token up to its non-ASCII
           * byte. */
          ((admission_word_task_t *)*current)->non_ascii = true;
      }
      if (!pushed) {
        task->task.status = SHELL_SOURCE_TRUNCATED;
        return ADMISSION_TASK_DONE;
      }
      return ADMISSION_TASK_YIELD;
    }
  admission_after_token:
    if (task->token.type == SHELL_TOKEN_SEMICOLON && task->token.length == 1 &&
        task->token.start[0] == '\n' && task->pending_count) {
      task->heredoc_body_start = task->token.position + task->token.length;
      task->heredoc_index = 0;
    admission_heredocs:
      while (task->heredoc_index < task->pending_count) {
        shell_source_heredoc_frame_t frame = shell_source_frame_heredoc(
            task->source, task->length, task->heredoc_body_start,
            &task->pending[task->heredoc_index]);
        task->heredoc_after = frame.after;
        task->heredoc_stop = !frame.complete;
        /* A tentative closing line is not executable body data. Its raw
         * bytes remain available in framing, without assuming an expansion. */
        if (!shell_source_heredoc_delimiter_is_quoted(
                &task->pending[task->heredoc_index])) {
          task->phase = ADMISSION_SOURCE_HEREDOC;
          if (!admission_push_word(
                  current, &task->task, task->source + task->heredoc_body_start,
                  frame.confirmed_end - task->heredoc_body_start,
                  task->task.depth, true, true, false)) {
            task->task.status = SHELL_SOURCE_TRUNCATED;
            return ADMISSION_TASK_DONE;
          }
          return ADMISSION_TASK_YIELD;
        }
        task->heredoc_body_start = frame.after;
        task->heredoc_index++;
        if (!frame.complete)
          break;
      }
      task->pending_count = 0;
      task->phase = ADMISSION_SOURCE_SCAN;
    }
  }
  /* The lexer stops without a token when its work runs out. */
  task->task.status =
      shell_source_scratch_exhausted() || shell_source_work_exhausted()
          ? SHELL_SOURCE_TRUNCATED
          : SHELL_SOURCE_COMPLETE;
  return ADMISSION_TASK_DONE;
}

/* A step either leaves the current task to be unwound or publishes its
 * child. Resource failure completes the current task without stepping it. */
static SHELL_NONNULL(1) admission_task_step_t
    admission_step(admission_task_t **current) {
  admission_task_t *task = *current;
  if (shell_source_resource_error() == SHELL_OK) {
    switch (task->kind) {
    case ADMISSION_SOURCE:
      return admission_source_step((admission_source_task_t *)task, current);
    case ADMISSION_WORD:
      return admission_word_step((admission_word_task_t *)task, current);
    case ADMISSION_ARRAY:
      return admission_array_step((admission_array_task_t *)task, current);
    case ADMISSION_CONDITIONAL:
      return admission_conditional_step((admission_conditional_task_t *)task,
                                        current);
    }
  }
  task->status = SHELL_SOURCE_TRUNCATED;
  return ADMISSION_TASK_DONE;
}

static shell_source_status_t admission_run(admission_task_t *root) {
  admission_task_t *current = root;
  shell_source_status_t status = SHELL_SOURCE_TRUNCATED;
  while (current) {
    if (admission_step(&current) == ADMISSION_TASK_YIELD)
      continue;
    admission_task_t *completed = current;
    admission_task_t *parent = completed->parent;
    shell_source_status_t result = completed->status;
    if (completed->kind == ADMISSION_SOURCE) {
      admission_source_task_t *source = (admission_source_task_t *)completed;
      if (source->initialized)
        shell_source_scope_end(source->previous_scope);
    }
    shell_source_stack_mark_t mark = completed->mark;
    shell_source_stack_rewind(mark);
    current = parent;
    if (parent)
      parent->child_status = result;
    else
      status = result;
  }
  return status;
}

static SHELL_NONNULL(1) shell_source_status_t
    source_byte_islands(const char *source, size_t length, size_t depth) {
  admission_task_t *root = NULL;
  if (!admission_push_source(&root, NULL, source, length, depth))
    return SHELL_SOURCE_TRUNCATED;
  return admission_run(root);
}

/* Source-byte admission is not word separation: CR, VT and FF are readable
 * text, but only space/tab/LF separate Bash words. Reject other control bytes,
 * DEL before exposing a partial stream. High bytes belong to ordinary word
 * literals, comments and scoped heredoc data, with byte offsets and no
 * decoding.
 */
shell_source_status_t shell_source_bytes_status(const char *input,
                                                size_t length) {
  if (shell_source_work_exhausted() || shell_source_scratch_exhausted() ||
      shell_source_structural_exhausted())
    return SHELL_SOURCE_TRUNCATED;
  if (shell_source_operation_bytes_admitted(input, length))
    return SHELL_SOURCE_COMPLETE;
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shellsplit_test_metadata_charge(SHELLSPLIT_TEST_WORK_BYTE_VALIDATION_PASSES);
#endif
  bool high_bytes = false;
  bool unsupported = false;
  for (size_t i = 0; i < length; i++) {
    /* Printable ASCII needs no classification. Keep scalar order in a
     * mixed word so NUL still takes precedence over unsupported bytes. */
    if (length - i >= sizeof(uint64_t) &&
        shell_source_work_probe_limit(sizeof(uint64_t)) == sizeof(uint64_t)) {
      uint64_t word;
      memcpy(&word, input + i, sizeof(word));
      const uint64_t high = UINT64_C(0x8080808080808080);
      uint64_t low_control = word & UINT64_C(0xe0e0e0e0e0e0e0e0);
      uint64_t del = word ^ UINT64_C(0x7f7f7f7f7f7f7f7f);
      const uint64_t ones = UINT64_C(0x0101010101010101);
      if (!((word | ((low_control - ones) & ~low_control) |
             ((del - ones) & ~del)) &
            high)) {
        SHELL_SOURCE_WORD_SCAN(sizeof(word));
        if (shell_source_work_exhausted())
          return SHELL_SOURCE_TRUNCATED;
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
        for (size_t byte = 0; byte < sizeof(word); ++byte)
          shellsplit_test_metadata_charge(
              SHELLSPLIT_TEST_WORK_BYTE_VALIDATION_BYTES);
#endif
        i += sizeof(word) - 1;
        continue;
      }
    }
    if (!shell_source_word_scan_ok(1))
      return SHELL_SOURCE_TRUNCATED;
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    shellsplit_test_metadata_charge(SHELLSPLIT_TEST_WORK_BYTE_VALIDATION_BYTES);
#endif
    unsigned char byte = (unsigned char)input[i];
    if (byte == '\0')
      return SHELL_SOURCE_INVALID_INPUT;
    unsupported |= (byte < 0x20 && !shell_ascii_space(byte)) || byte == 0x7F;
    high_bytes |= byte >= 0x80;
  }
  if (shell_source_work_exhausted())
    return SHELL_SOURCE_TRUNCATED;
  if (unsupported)
    return SHELL_SOURCE_UNSUPPORTED;
  if (high_bytes) {
    shell_source_status_t status = source_byte_islands(input, length, 0);
    if (shell_source_work_exhausted() || shell_source_scratch_exhausted() ||
        shell_source_structural_exhausted())
      return SHELL_SOURCE_TRUNCATED;
    if (status != SHELL_SOURCE_COMPLETE)
      return status;
  }
  shell_source_operation_note_admitted(input, length);
  return SHELL_SOURCE_COMPLETE;
}

bool shell_source_bytes_valid(const char *input, size_t length) {
  return shell_source_bytes_status(input, length) == SHELL_SOURCE_COMPLETE;
}
