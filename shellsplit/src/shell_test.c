#include "shell_bits_internal.h"
#include "shell_builtin_internal.h"
#include "shell_builtin_word_internal.h"
#include "shell_dep_metadata_internal.h"
#include "shell_scalar_pattern_internal.h"
#include "shell_source_internal.h"
#include "shell_source_runtime_internal.h"
#include "shell_status_internal.h"
#include "shell_test_internal.h"
#include "shell_word_internal.h"
#include <limits.h>
#include <string.h>

// clang-format off
enum {
  TEST_FALSE,
  TEST_TRUE,
  TEST_NONEMPTY,
  TEST_EMPTY,
  TEST_EQUAL,
  TEST_NOT_EQUAL,
  TEST_STRICT_ORDER,
#define FILE_COMPARISON_OPERATION(kind, name, ordinal, spelling)               \
  TEST_FILE_##kind,
  SHELL_FILE_COMPARISONS(FILE_COMPARISON_OPERATION)
#undef FILE_COMPARISON_OPERATION
#define NUMERIC_OPERATION(kind, spelling) TEST_NUMERIC_##kind,
  SHELL_NUMERIC_COMPARISONS(NUMERIC_OPERATION)
#undef NUMERIC_OPERATION
  TEST_PRESENT,
  TEST_POSITIONAL,
#define FILE_OPERATION(kind, name, ordinal, spelling, alias) TEST_FILE_##kind,
  SHELL_FILE_PREDICATES(FILE_OPERATION)
#undef FILE_OPERATION
  TEST_TERMINAL,
  TEST_OPTION_QUERY,
  TEST_OPTION_FALSE,
  TEST_OPTION_TRUE,
  TEST_OPAQUE,
  TEST_OPAQUE_ERROR,
  TEST_ERROR,
  TEST_NOT,
  TEST_AND,
  TEST_OR
};
// clang-format on

/* Retain the shift-based conversion without coupling independently edited
 * enum sequences. New predicates must fit the existing role and edge fields. */
#define FILE_MAPPING(kind, name, ordinal, spelling, alias)                     \
  _Static_assert(TEST_FILE_##kind == TEST_FILE_EXISTS + ordinal,               \
                 "builtin filesystem predicate ordinal");                      \
  _Static_assert(SHELL_DEP_EDGE_FLAG_FILE_TEST_##kind ==                       \
                     (SHELL_DEP_EDGE_FLAG_FILE_TEST_EXISTS << ordinal),        \
                 "filesystem edge flag mapping");                              \
  _Static_assert(SHELL_TEST_FILE_##kind ==                                     \
                     (SHELL_TEST_FILE_EXISTS << ordinal),                      \
                 "filesystem role mapping");
SHELL_FILE_PREDICATES(FILE_MAPPING)
#undef FILE_MAPPING
#define COMPARISON_MAPPING(kind, name, ordinal, spelling)                      \
  _Static_assert(TEST_FILE_##kind == TEST_FILE_NEWER + ordinal,                \
                 "builtin comparison ordinal");                                \
  _Static_assert(SHELL_FILE_COMPARE_##kind ==                                  \
                     (SHELL_FILE_COMPARE_NEWER << ordinal),                    \
                 "binary comparison graph kind mapping");
SHELL_FILE_COMPARISONS(COMPARISON_MAPPING)
#undef COMPARISON_MAPPING
#define NUMERIC_MAPPING(kind, spelling)                                        \
  _Static_assert(TEST_NUMERIC_##kind == TEST_NUMERIC_EQUAL +                   \
                                            SHELL_NUMERIC_##kind -             \
                                            SHELL_NUMERIC_EQUAL,               \
                 "builtin numeric comparison mapping");
SHELL_NUMERIC_COMPARISONS(NUMERIC_MAPPING)
#undef NUMERIC_MAPPING
_Static_assert((SHELL_TEST_FILE_ROLES &
                (SHELL_TEST_AND_JOIN | SHELL_TEST_OR_JOIN)) == 0,
               "filesystem roles do not overlap Boolean connectors");

_Static_assert(SHELL_DEP_MAX_TOKENS * 2u + 2u <= UINT16_MAX,
               "test expression ordinals fit retained private nodes");
_Static_assert(SHELL_CONDITIONAL_MAX_NODES <= SHELL_DEP_MAX_TOKENS * 2u + 2u,
               "conditional evaluation fits the shared bounded stacks");
_Static_assert(sizeof(shell_test_value_t) + 2 * sizeof(shell_test_node_t) +
                       sizeof(shell_test_roles_t) + 8 +
                       2 * (SHELL_DEP_MAX_TOKENS + 1) *
                           (SHELL_DEP_MAX_TOKENS + 1) / SHELL_DEP_MAX_TOKENS +
                       2 <=
                   SHELL_SOURCE_VALUE_SCRATCH_FACTOR,
               "test values, nodes and bounded projection fit source scratch");
_Static_assert(SHELL_DEP_MAX_TOKENS < 63,
               "projected parenthesis depths fit the bounded bitset");

bool shell_test_prepare_value(const char *source, size_t length,
                              shell_test_value_t *value) {
  *value = (shell_test_value_t){.source = source, .length = length};
  bool dynamic = shell_source_argument_has_dynamic_syntax(source, length);
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  if (dynamic)
    return true;
  size_t bytes;
  if (shell_process_measure_word_value(source, length, &bytes) !=
      SHELL_PROCESS_OK)
    return shell_source_resource_error() == SHELL_OK;
  size_t mark = shell_source_scratch_mark();
  char *data = shell_source_scratch_take(bytes + 1);
  if (!data)
    return false;
  size_t written;
  if (shell_process_write_word_value(source, length, data, bytes, &written) !=
          SHELL_PROCESS_OK ||
      written != bytes) {
    /* A failed second pass publishes no borrowed value. Do not retain its
     * reservation or reinterpret a resource failure as a dynamic argument. */
    shell_source_scratch_release(mark);
    return shell_source_resource_error() == SHELL_OK;
  }
  data[bytes] = 0;
  if (!shell_test_set_value(value, data, bytes)) {
    shell_source_scratch_release(mark);
    *value = (shell_test_value_t){.source = source, .length = length};
    return false;
  }
  return true;
}

static SHELL_NONNULL(1, 3) bool is_word(const shell_test_program_t *p,
                                        size_t word, const char *text) {
  const shell_test_value_t *v = &p->words[word];
  return v->known && v->value_length == strlen(text) &&
         !memcmp(v->value, text, v->value_length);
}

static SHELL_NONNULL(1) uint16_t
    node(shell_test_program_t *p, unsigned op, unsigned left, unsigned right) {
  unsigned index = p->count++;
  p->nodes[index] =
      (shell_test_node_t){(uint16_t)left, (uint16_t)right, (uint8_t)op};
  return (uint16_t)index;
}

static SHELL_NONNULL(1) bool unary(const shell_test_program_t *p, size_t i) {
  const shell_test_value_t *v = &p->words[i];
  return v->known && (shell_test_static_roles(v->value, v->value_length) &
                      SHELL_TEST_UNARY);
}

static SHELL_NONNULL(1) bool binary(const shell_test_program_t *p, size_t i) {
  const shell_test_value_t *v = &p->words[i];
  shell_test_roles_t roles =
      v->known ? shell_test_static_roles(v->value, v->value_length) : 0;
  return shell_test_lookahead(roles, !v->known) == SHELL_TEST_LOOKAHEAD_BINARY;
}

/* Fold only the options actually selected by test's argument-count grammar.
 * Unresolved bytes and callback values containing NUL are not shell argv. */
static SHELL_NONNULL(1) unsigned test_option_operation(
    const shell_test_value_t *value, bool clean) {
  if (!value->known ||
      (value->value_length && memchr(value->value, 0, value->value_length)))
    return TEST_OPTION_QUERY;
  if (!value->value_length)
    return TEST_OPTION_FALSE;
  shell_bash_option_state_t state =
      shell_bash_option_state(value->value, value->value_length, true,
                              clean ? SHELL_BASH_OPTION_CLEAN_DEPENDENCY
                                    : SHELL_BASH_OPTION_UNSPECIFIED);
  switch (state) {
  case SHELL_BASH_OPTION_ON:
    return TEST_OPTION_TRUE;
  case SHELL_BASH_OPTION_UNKNOWN:
    return TEST_OPTION_QUERY;
  default:
    return TEST_OPTION_FALSE;
  }
}

static SHELL_NONNULL(1) uint16_t primary(shell_test_program_t *p, size_t op,
                                         size_t left, size_t right, bool two) {
  unsigned kind = TEST_OPAQUE;
  if (two) {
    if (is_word(p, op, "=") || is_word(p, op, "=="))
      kind = TEST_EQUAL;
    else if (is_word(p, op, "!="))
      kind = TEST_NOT_EQUAL;
    else if (is_word(p, op, "<") || is_word(p, op, ">"))
      kind = TEST_STRICT_ORDER;
#define FILE_COMPARISON_PRIMARY(suffix, name, ordinal, spelling)               \
  else if (is_word(p, op, spelling)) {                                         \
    kind = TEST_FILE_##suffix;                                                 \
  }
    SHELL_FILE_COMPARISONS(FILE_COMPARISON_PRIMARY)
#undef FILE_COMPARISON_PRIMARY
#define NUMERIC_PRIMARY(suffix, spelling)                                      \
  if (is_word(p, op, spelling))                                                \
    kind = TEST_NUMERIC_##suffix;
    SHELL_NUMERIC_COMPARISONS(NUMERIC_PRIMARY)
#undef NUMERIC_PRIMARY
  } else if (is_word(p, op, "-o")) {
    kind = test_option_operation(&p->words[left], p->clean_options);
  } else if (is_word(p, op, "-v")) {
    kind = p->words[left].number ? TEST_POSITIONAL : TEST_PRESENT;
  }
#define FILE_PRIMARY(kind_name, name, ordinal, spelling, alias)                \
  else if (is_word(p, op, spelling) ||                                         \
           (spelling[1] != alias[1] && is_word(p, op, alias))) {               \
    kind = TEST_FILE_##kind_name;                                              \
  }
  SHELL_FILE_PREDICATES(FILE_PRIMARY)
#undef FILE_PRIMARY
  else if (is_word(p, op, "-t")) {
    kind = TEST_TERMINAL;
  }
  else if (is_word(p, op, "-n")) {
    kind = TEST_NONEMPTY;
  }
  else if (is_word(p, op, "-z")) {
    kind = TEST_EMPTY;
  }
  return node(p, kind, left, right);
}

typedef struct {
  shell_test_program_t *program;
  /* For a "(" at i: the first ")" at or after i + 2 that Bash's 1..4-argument
   * dispatch scan would stop at, or UINT16_MAX. */
  uint16_t boundary[SHELL_DEP_MAX_TOKENS];
  uint16_t unknown[SHELL_DEP_MAX_TOKENS + 1];
  size_t total_count;
  bool uncertain, failed;
} parser_t;

static SHELL_NONNULL(1) uint16_t parse_error(parser_t *parser) {
  parser->failed = true;
  return node(parser->program, TEST_ERROR, 0, 0);
}

static SHELL_NONNULL(1, 2) uint16_t
    term(parser_t *parser, size_t *position, size_t end) {
  shell_test_program_t *p = parser->program;
  size_t i = (*position)++;
  if (i == end) {
    *position = end;
    return parse_error(parser);
  }
  if (!p->words[i].known) {
    parser->uncertain = true;
    *position = end;
    return node(p, TEST_OPAQUE_ERROR, 0, 0);
  }
  if (i + 2 < end && binary(p, i + 1)) {
    *position = i + 3;
    return primary(p, i + 1, i, i + 2, true);
  }
  if (i + 2 < end && !p->words[i + 1].known)
    parser->uncertain = true;
  if (i + 1 < end && unary(p, i)) {
    if (is_word(p, i, "-t")) {
      const shell_test_value_t *argument = &p->words[i + 1];
      shell_test_roles_t roles =
          argument->known
              ? shell_test_static_roles(argument->value, argument->value_length)
              : 0;
      shell_test_terminal_operand_t operand = shell_test_terminal_operand(
          roles, argument->known, argument->number, parser->total_count >= 4);
      if (operand == SHELL_TEST_TERMINAL_IMPLICIT)
        return node(p, TEST_OPAQUE, 0, 0);
      if (operand == SHELL_TEST_TERMINAL_UNKNOWN)
        parser->uncertain =
            true; /* A connector can change the remaining grammar. */
    }
    *position = i + 2;
    return primary(p, i, i + 1, 0, false);
  }
  if (i + 1 < end && !p->words[i + 1].known) {
    parser->uncertain = true;
    *position = end;
    return node(p, TEST_OPAQUE_ERROR, 0, 0);
  }
  return node(p, TEST_NONEMPTY, i, 0);
}

/* Shortcuts consume their counted span. UINT16_MAX selects the general grammar
 * without moving the cursor. Valid node ordinals are below that sentinel. */
static SHELL_NONNULL(1, 2) uint16_t
    counted(parser_t *parser, size_t *position, size_t end) {
  shell_test_program_t *p = parser->program;
  size_t begin = *position;
  size_t count = end - begin;
  shell_builtin_test_word_t words[4];
  for (size_t i = 0; i < count && i < 4; ++i) {
    const shell_test_value_t *value = &p->words[begin + i];
    words[i] = (shell_builtin_test_word_t){
        .roles = value->known ? shell_test_static_roles(value->value,
                                                        value->value_length)
                              : 0,
        .dynamic = !value->known,
        .number = value->number};
  }
  shell_test_dispatch_t dispatch =
      shell_test_dispatch(words, count, parser->total_count >= 4);
  size_t local = begin + dispatch.first;
  uint16_t result;
  switch (dispatch.kind) {
  case SHELL_TEST_DISPATCH_FALSE:
    result = node(p, TEST_FALSE, 0, 0);
    break;
  case SHELL_TEST_DISPATCH_GLOBAL_STRING:
    result = node(p, TEST_NONEMPTY, 0, 0);
    break;
  case SHELL_TEST_DISPATCH_LOCAL_STRING:
    result = node(p, TEST_NONEMPTY, local, 0);
    break;
  case SHELL_TEST_DISPATCH_UNARY:
    result = primary(p, local, local + 1, 0, false);
    break;
  case SHELL_TEST_DISPATCH_BINARY:
    result = primary(p, local + 1, local, local + 2, true);
    break;
  case SHELL_TEST_DISPATCH_JOIN: {
    uint16_t left = node(p, TEST_NONEMPTY, local, 0);
    uint16_t right = node(p, TEST_NONEMPTY, local + 2, 0);
    result =
        node(p, is_word(p, local + 1, "-a") ? TEST_AND : TEST_OR, left, right);
    break;
  }
  case SHELL_TEST_DISPATCH_UNKNOWN:
    parser->uncertain = true;
    result = node(p, TEST_OPAQUE_ERROR, 0, 0);
    break;
  case SHELL_TEST_DISPATCH_ERROR:
    return parse_error(parser);
  case SHELL_TEST_DISPATCH_GENERAL:
    return UINT16_MAX;
  }
  *position = end;
  /* Every shell_test_dispatch_kind_t enumerator either assigns result or
   * returns above, and a switch without default keeps -Wswitch checking new
   * kinds. GCC cannot rule out an out-of-range enum value, so it reports
   * result as possibly uninitialized; the warning is too conservative here. */
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
#endif
  return dispatch.negated ? node(p, TEST_NOT, result, 0) : result;
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif
}

typedef struct test_expression_frame {
  struct test_expression_frame *parent;
  shell_source_stack_mark_t mark;
  uint16_t conjunction, disjunction;
  unsigned negations;
} test_expression_frame_t;

/* At one list level a pair of accumulators suffices for -a and -o.
 * Only a general parenthesized expression suspends the enclosing level. */
static SHELL_NONNULL(1, 2) uint16_t
    expression(parser_t *parser, size_t *position, size_t end) {
  shell_test_program_t *p = parser->program;
  const uint16_t none = UINT16_MAX;
  test_expression_frame_t root = {.conjunction = none, .disjunction = none};
  test_expression_frame_t *frame = &root;
  shell_source_stack_mark_t root_mark = shell_source_stack_mark();
  uint16_t result;
  for (;;) {
    while (*position < end && is_word(p, *position, "!")) {
      frame->negations++;
      ++*position;
    }
    if (*position < end && is_word(p, *position, "(")) {
      size_t open = (*position)++;
      size_t boundary = parser->boundary[open];
      size_t inspected_end = boundary < end ? boundary : end;
      if (open + 2 < inspected_end &&
          parser->unknown[inspected_end] != parser->unknown[open + 2])
        parser->uncertain = true;
      result = boundary < end && boundary - open - 1 <= 4
                   ? counted(parser, position, boundary)
                   : none;
      if (result == none) {
        shell_source_stack_mark_t mark = shell_source_stack_mark();
        test_expression_frame_t *child = shell_source_stack_push(
            sizeof(*child), _Alignof(test_expression_frame_t));
        if (!child)
          break;
        *child = (test_expression_frame_t){.parent = frame,
                                           .mark = mark,
                                           .conjunction = none,
                                           .disjunction = none};
        frame = child;
        continue;
      }
      goto close_group;
    }
    result = term(parser, position, end);
    while (!parser->failed) {
      for (unsigned i = frame->negations; i > 0; --i)
        result = node(p, TEST_NOT, result, 0);
      frame->negations = 0;
      if (frame->conjunction != none)
        result = node(p, TEST_AND, frame->conjunction, result);
      if (*position < end && is_word(p, *position, "-a")) {
        frame->conjunction = result;
        ++*position;
        break;
      }
      if (frame->disjunction != none)
        result = node(p, TEST_OR, frame->disjunction, result);
      if (*position < end && is_word(p, *position, "-o")) {
        frame->conjunction = none;
        frame->disjunction = result;
        ++*position;
        break;
      }
      if (!frame->parent) {
        shell_source_stack_rewind(root_mark);
        return result;
      }
      shell_source_stack_mark_t mark = frame->mark;
      frame = frame->parent;
      shell_source_stack_rewind(mark);
    close_group:
      if (parser->failed)
        break;
      if (*position == end || !is_word(p, *position, ")")) {
        /* General fallback can advance beyond the counted candidate closer.
         * Its actual closer may be unresolved even if the bounded candidate
         * scan saw only known words. Do not prove an argument error yet. */
        if (*position < end && !p->words[*position].known)
          parser->uncertain = true;
        result = parse_error(parser);
        break;
      }
      ++*position;
    }
    if (parser->failed)
      break;
  }
  shell_source_stack_rewind(root_mark);
  return result;
}

#include "shell_test_projection_impl.h"

bool shell_test_refresh(shell_test_program_t *program) {
  if (shell_source_resource_error() != SHELL_OK ||
      !shell_source_work_charge((size_t)program->word_count + 1u))
    return false;
  shell_test_value_t *words = program->words;
  size_t count = program->word_count;
  program->count = 0;
  program->proven_error = program->admission_error;
  program->uncertain = false;
  if (count)
    memset(program->operand_roles, 0, count * sizeof(*program->operand_roles));
  if (count)
    memset(program->file_comparisons, 0, count);
  if (program->bracket) {
    if (!count || !is_word(program, count - 1, "]")) {
      program->uncertain = count && !words[count - 1].known;
      program->root = node(program,
                           count && !words[count - 1].known ? TEST_OPAQUE_ERROR
                                                            : TEST_ERROR,
                           0, 0);
      return shell_source_resource_error() == SHELL_OK;
    }
    --count;
  }
  parser_t parser = {.program = program, .total_count = count};
  uint16_t stack[SHELL_DEP_MAX_TOKENS];
  uint16_t pair[SHELL_DEP_MAX_TOKENS];
  size_t depth = 0;
  for (size_t i = 0; i < count; ++i) {
    pair[i] = UINT16_MAX;
    if (is_word(program, i, "("))
      stack[depth++] = (uint16_t)i;
    else if (depth && is_word(program, i, ")"))
      pair[stack[--depth]] = (uint16_t)i;
  }
  /* Bash 5.3 scans from the second word inside a group when selecting
   * its 1..4-argument dispatch. Precompute that exact boundary in linear work
   * from the structural pairing; general expressions still consume their
   * closing token through grammar. */
  uint16_t next[SHELL_DEP_MAX_TOKENS + 1];
  next[count] = UINT16_MAX;
  for (size_t i = count; i-- > 0;) {
    if (is_word(program, i, ")"))
      next[i] = (uint16_t)i;
    else if (is_word(program, i, "("))
      next[i] = pair[i] == UINT16_MAX ? UINT16_MAX : next[pair[i] + 1];
    else
      next[i] = next[i + 1];
  }
  for (size_t i = 0; i < count; ++i) {
    parser.boundary[i] = i + 2 <= count ? next[i + 2] : UINT16_MAX;
    parser.unknown[i + 1] = parser.unknown[i] + !words[i].known;
  }
  size_t position = 0;
  uint16_t root = counted(&parser, &position, count);
  if (root == UINT16_MAX)
    root = expression(&parser, &position, count);
  if (root == UINT16_MAX)
    return false;
  program->root = root;
  if (!parser.failed && position != count) {
    for (size_t i = position; i < count; ++i)
      if (!words[i].known)
        parser.uncertain = true;
    program->root = parse_error(&parser);
  }
  if (parser.uncertain)
    program->root = node(program, TEST_OPAQUE_ERROR, 0, 0);
  program->uncertain = parser.uncertain;
  return (!program->uncertain || project_program(program, count)) &&
         shell_source_resource_error() == SHELL_OK;
}

/* Nothing in a failed initial compilation borrows the reserved scratch.
 * Refresh operates on already retained storage and does not use this rollback.
 */
static SHELL_NONNULL(1) bool test_compile_abort(shell_test_program_t *program,
                                                size_t mark) {
  shell_source_scratch_release(mark);
  *program = (shell_test_program_t){0};
  return false;
}

bool shell_test_compile(shell_test_value_t *words, size_t count, bool bracket,
                        shell_test_program_t *program,
                        shell_bash_option_domain_t option_domain) {
  size_t mark = shell_source_scratch_mark();
  *program = (shell_test_program_t){
      .words = words,
      .word_count = (uint16_t)count,
      .active = true,
      .bracket = bracket,
      .clean_options = option_domain == SHELL_BASH_OPTION_CLEAN_DEPENDENCY};
  /* Each term consumes source words once; successful operators add at most
   * one combining node per word. Definite errors propagate without wrapping
   * or replay. Two extra nodes cover terminal and uncertain-result roots. */
  program->nodes = shell_source_scratch_take_array(
      count * 2 + 2, sizeof(*program->nodes), _Alignof(shell_test_node_t));
  program->operand_roles = shell_source_scratch_take_array(
      count, sizeof(*program->operand_roles), _Alignof(shell_test_roles_t));
  program->file_comparisons = shell_source_scratch_take(count);
  if (!program->nodes || !program->operand_roles ||
      !program->file_comparisons || !shell_test_refresh(program))
    return test_compile_abort(program, mark);
  return true;
}

void shell_test_set_condition_result(shell_test_program_t *program,
                                     unsigned index, bool known, bool truth) {
  if (program->nodes[index].operation != TEST_PRESENT)
    program->nodes[index].operation =
        known ? truth ? TEST_TRUE : TEST_FALSE : TEST_OPAQUE;
}

bool shell_test_compile_conditional(const char *source,
                                    const shell_conditional_t *condition,
                                    shell_test_program_t *program,
                                    shell_bash_option_domain_t option_domain) {
  size_t mark = shell_source_scratch_mark();
  *program = (shell_test_program_t){.count = condition->count,
                                    .word_count = condition->count,
                                    .root = condition->root,
                                    .active = true};
  program->words = shell_source_scratch_take_array(
      condition->count, sizeof(*program->words), _Alignof(shell_test_value_t));
  program->nodes = shell_source_scratch_take_array(
      condition->count, sizeof(*program->nodes), _Alignof(shell_test_node_t));
  if (!program->words || !program->nodes)
    return test_compile_abort(program, mark);
  memset(program->words, 0, condition->count * sizeof(*program->words));
  for (unsigned i = 0; i < condition->count; ++i) {
    const shell_condition_node_t *node = &condition->nodes[i];
    unsigned operation = node->operation == SHELL_CONDITION_NOT   ? TEST_NOT
                         : node->operation == SHELL_CONDITION_AND ? TEST_AND
                         : node->operation == SHELL_CONDITION_OR  ? TEST_OR
                                                                  : TEST_OPAQUE;
    program->nodes[i] =
        (shell_test_node_t){node->left, node->right, (uint8_t)operation};
    if (node->operation != SHELL_CONDITION_PRIMARY)
      continue;
    program->nodes[i].left = (uint16_t)i;
    if (shell_conditional_name_query(node->primary.predicate)) {
      if (!shell_test_prepare_value(source + node->primary.operands[0],
                                    node->primary.operand_lengths[0],
                                    &program->words[i]))
        return test_compile_abort(program, mark);
      /* A nameref query observes the name but neither proves presence nor
       * permits a presence assumption on either continuation. */
      if (node->primary.predicate == SHELL_CONDITIONAL_VARIABLE_SET)
        program->nodes[i].operation = TEST_PRESENT;
    } else {
      shell_conditional_value_t unknown[2] = {0};
      bool truth = false;
      bool known = shell_conditional_evaluate(source, &node->primary, unknown,
                                              &truth, option_domain);
      /* Unknown runtime truth is a legitimate leaf; a resource-failed
       * evaluation is not a successfully compiled conditional program. */
      if (shell_source_resource_error() != SHELL_OK)
        return test_compile_abort(program, mark);
      shell_test_set_condition_result(program, i, known, truth);
    }
  }
  return true;
}

void shell_test_prove_error(shell_test_program_t *program) {
  program->admission_error = true;
  program->proven_error = true;
}

/* All spans are already validated by the scalar planner. Compare only the
 * relevant bytes, charging them even for an impossible equality proof. */
static bool test_span_equal(const char *a, const char *b, size_t length) {
  return !length || (shell_source_work_charge(length) && !memcmp(a, b, length));
}

static bool test_literal_equal(shell_dep_scalar_literal_t a,
                               shell_dep_scalar_literal_t b) {
  return a.value_len == b.value_len &&
         test_span_equal(a.value, b.value, a.value_len);
}

/* A finite selector contributes either its literal or the empty string.
 * For '-' the finite proof is available only in the NULLISH domain. */
static bool test_selector_literal(char transform, unsigned state) {
  switch (transform) {
  case '+':
    return state != SHELL_TEST_SCALAR_ABSENT;
  case 'A':
  case 'R': /* Finite whole-nonempty replacement. */
    return state == SHELL_TEST_SCALAR_NONEMPTY;
  case '-':
    return state == SHELL_TEST_SCALAR_ABSENT;
  default:
    return false;
  }
}

static unsigned
test_selector_outcomes(const shell_test_abstract_constraint_t *c) {
  unsigned result = 0;
  for (unsigned state = 1; state <= SHELL_TEST_SCALAR_NONEMPTY; state <<= 1)
    if (c->finite_states & state)
      result |= test_selector_literal(c->transform, state) ? SHELL_TEST_TRUE
                                                           : SHELL_TEST_FALSE;
  return result;
}

/* A selected category may prove an empty middle without supplying bytes.
 * Affixes remain independently known, including for composed expressions. */
static bool
test_constraint_empty_middle(const shell_test_abstract_constraint_t *c) {
  return c->scalar_states && !(c->scalar_states & c->maybe_nonempty_states);
}

static bool
test_constraint_nonempty_middle(const shell_test_abstract_constraint_t *c) {
  return c->middle_nonempty ||
         (c->scalar_states && !(c->scalar_states & ~c->surely_nonempty_states));
}

/* A literal removal/replacement changes only complete occurrences of
 * the admitted pattern. The inverse enumerates necessary byte strings;
 * ASCII patterns and valid UTF-8 candidates allow exact replay, while
 * malformed candidates of UTF-8 patterns remain possible. Work and
 * capacity failures return false (no proof), never a truncated inventory. */
static bool test_preimage_add(shell_test_preimages_t *out, const char *bytes,
                              size_t length) {
  if (!length) {
    out->empty = true;
    return true;
  }
  if (length > SHELL_TEST_INVERSE_BYTES)
    return false;
  for (size_t i = 0; i < out->count; ++i)
    if (out->lengths[i] == length &&
        test_span_equal(out->bytes[i], bytes, length))
      return true;
  if (out->count == SHELL_DEP_SCALAR_MAX_EXCLUSIONS ||
      !shell_source_work_charge(length))
    return false;
  memcpy(out->bytes[out->count], bytes, length);
  out->lengths[out->count++] = (uint32_t)length;
  return true;
}

/* Find the match selected by the admitted single literal operation. Use
 * only where byte replay is valid for this candidate. */
static size_t test_inverse_match(const shell_test_literal_inverse_t *inverse,
                                 const char *bytes, size_t length) {
  size_t width = inverse->pattern.value_len;
  if (width > length)
    return SIZE_MAX;
  if (inverse->mode == SHELL_TEST_INVERSE_FIRST && width == 1) {
    size_t probe = shell_source_work_probe_limit(length);
    if (!probe)
      return SIZE_MAX;
    const char *hit =
        memchr(bytes, (unsigned char)inverse->pattern.value[0], probe);
    size_t tested = hit ? (size_t)(hit - bytes) + 1 : probe;
    if (!shell_source_work_charge(tested))
      return SIZE_MAX;
    return hit ? tested - 1 : SIZE_MAX;
  }
  size_t last = length - width;
  size_t at = inverse->mode == SHELL_TEST_INVERSE_SUFFIX ? last : 0;
  if (inverse->mode == SHELL_TEST_INVERSE_PREFIX)
    last = 0;
  for (; at <= last; ++at) {
    if (!shell_source_work_charge(width + 1u))
      return SIZE_MAX;
    if (!memcmp(bytes + at, inverse->pattern.value, width))
      return at;
  }
  return SIZE_MAX;
}

/* A valid UTF-8 pattern can only be replayed as bytes on a strictly
 * valid subject. On malformed subjects keep every necessary candidate,
 * rather than relying on Bash's fallback character segmentation. */
static SHELL_NONNULL(2) bool test_inverse_replayable(bool high_pattern,
                                                     const char *bytes,
                                                     size_t length) {
  return !high_pattern || shell_scalar_valid_literal_utf8(bytes, length);
}

static bool test_inverse_member_at(const char *const *members, size_t count,
                                   size_t width, const char *input) {
  for (size_t j = 0; j < count; ++j) {
    if (!shell_source_work_charge(width))
      return false;
    if (!memcmp(input, members[j], width))
      return true;
  }
  return false;
}

static size_t test_inverse_set_match(unsigned mode, const char *const *members,
                                     size_t count, size_t width,
                                     const char *input, size_t length) {
  if (width > length)
    return SIZE_MAX;
  size_t last = length - width;
  size_t at = mode == SHELL_TEST_INVERSE_SET_SUFFIX_REPLACE ? last : 0;
  if (mode == SHELL_TEST_INVERSE_SET_PREFIX_REPLACE)
    last = 0;
  for (; at <= last; ++at) {
    if (!shell_source_work_charge(1))
      return SIZE_MAX;
    if (test_inverse_member_at(members, count, width, input + at))
      return at;
    if (shell_source_work_exhausted())
      return SIZE_MAX;
  }
  return SIZE_MAX;
}

/* A global nondeleting literal or finite-set substitution maps each input
 * segment either to one unchanged byte or to the complete replacement.
 * Enumerate both possibilities, then replay greedy nonoverlapping matching
 * on the candidate.
 * Replay removes spurious candidates where the byte match is exact:
 * a reconstructed match can start across segment boundaries, before
 * the match guessed during inversion. For malformed UTF-8 candidates
 * keep the superset. No resource failure can masquerade as an empty
 * preimage. */
static SHELL_NONNULL(1, 2, 4, 6) bool test_global_forward_equal(
    const shell_test_literal_inverse_t *inverse, const char *input,
    size_t input_length, const char *target, size_t length,
    const char *const *members, size_t member_count, size_t width) {
  size_t at = 0, out = 0;
  size_t p = width, r = inverse->replacement.value_len;
  while (at < input_length) {
    if (!shell_source_work_charge((p + 1u) * member_count))
      return false;
    bool match = false;
    if (p <= input_length - at)
      for (size_t j = 0; j < member_count; ++j)
        if (!memcmp(input + at, members[j], p)) {
          match = true;
          break;
        }
    size_t n = match ? r : 1;
    const char *part = match ? inverse->replacement.value : input + at;
    if (n > length - out || !test_span_equal(part, target + out, n))
      return false;
    out += n;
    at += match ? p : 1;
  }
  return out == length;
}

typedef struct {
  const shell_test_literal_inverse_t *inverse;
  const char *target;
  size_t length;
  shell_test_preimages_t *out;
  char input[SHELL_TEST_INVERSE_BYTES];
  unsigned visits;
  bool high_pattern;
  const char *members[SHELL_DEP_SCALAR_MAX_EXCLUSIONS];
  size_t member_count, width;
} test_global_inverse_t;

static SHELL_NONNULL(1) bool test_global_inverse_walk(
    test_global_inverse_t *search, size_t at, size_t used) {
  /* Each descent consumes >=1 output byte. The independent visit cap
   * bounds ambiguous segmentations even with a very large source budget. */
  if (++search->visits > 4096 || !shell_source_work_charge(1))
    return false;
  if (at == search->length) {
    if ((!test_inverse_replayable(search->high_pattern, search->input, used) ||
         test_global_forward_equal(search->inverse, search->input, used,
                                   search->target, search->length,
                                   search->members, search->member_count,
                                   search->width)) &&
        !test_preimage_add(search->out, search->input, used))
      return false;
    return !shell_source_work_exhausted();
  }
  if (used == sizeof(search->input))
    return false;
  search->input[used] = search->target[at];
  if (!test_global_inverse_walk(search, at + 1, used + 1))
    return false;
  size_t p = search->width;
  size_t r = search->inverse->replacement.value_len;
  if (r <= search->length - at &&
      test_span_equal(search->inverse->replacement.value, search->target + at,
                      r)) {
    if (p > sizeof(search->input) - used)
      return false;
    for (size_t j = 0; j < search->member_count; ++j) {
      if (!shell_source_work_charge(p))
        return false;
      memcpy(search->input + used, search->members[j], p);
      if (!test_global_inverse_walk(search, at + r, used + p))
        return false;
    }
  }
  return !shell_source_work_exhausted();
}

/* Can a star absorb more input up to an occurrence of the fixed
 * free-end portion? For longest prefix matching, inspect the atoms after
 * the last star; for longest suffix (or an earlier start of a trailing-star
 * match), inspect those before the first star. Callers establish character
 * boundaries when any of these atoms is character-sensitive. */
static SHELL_NONNULL(1, 4, 6) bool test_pattern_can_extend(
    const shell_scalar_pattern_atom_t *atoms, size_t count, bool prefix,
    const char *target, size_t length, bool *can_extend) {
  *can_extend = false;
  size_t fixed = 0;
  while (fixed < count &&
         atoms[prefix ? count - 1u - fixed : fixed].kind != '*')
    ++fixed;
  if (fixed == count || fixed > length)
    return true;
  for (size_t at = 0; at <= length - fixed; ++at) {
    if (!shell_source_work_charge(1))
      return false;
    bool match = true;
    for (size_t j = 0; j < fixed; ++j) {
      const shell_scalar_pattern_atom_t *a =
          &atoms[(prefix ? count - fixed : 0u) + j];
      if (!shell_source_work_charge(a->set_length + 1u))
        return false;
      if (!shell_scalar_pattern_atom_matches(a,
                                             (unsigned char)target[at + j])) {
        match = false;
        break;
      }
    }
    if (match) {
      *can_extend = true;
      return true;
    }
  }
  return true;
}

/* A successful nondeleting substitution emits its complete replacement
 * as a contiguous byte span. For an anchored substitution that span
 * must be at the corresponding edge. A leading star in an unanchored
 * pattern forces the first match to start at zero. Its longest match
 * also precludes any subsequent match (the initial star could absorb
 * the previous match and any intervening bytes). A trailing star
 * consumes the whole suffix, so there is no subsequent match either.
 * If both edges are forced, any match consumes the entire scalar.
 *
 * For one forced edge, the copied remainder cannot contain the fixed
 * free-end portion of a star pattern: it would permit a longer prefix
 * or suffix match, or an earlier start for an unanchored trailing-star
 * pattern. This remains necessary even for deleting substitutions.
 * Restrict that extension check to ASCII atoms and remainder bytes.
 * An output impossible after a match has at most one preimage: the
 * unchanged target. Replay only on ASCII targets; keep other targets
 * as necessary candidates. */
static bool
test_set_replacement_unchanged(const shell_test_literal_inverse_t *inverse,
                               const shell_scalar_pattern_atom_t *atoms,
                               size_t count, const char *target, size_t length,
                               shell_test_preimages_t *out, bool *decided) {
  *decided = false;
  size_t r = inverse->replacement.value_len;
  bool anchored_prefix = inverse->mode == SHELL_TEST_INVERSE_SET_PREFIX_REPLACE;
  bool anchored_suffix = inverse->mode == SHELL_TEST_INVERSE_SET_SUFFIX_REPLACE;
  bool unanchored = !anchored_prefix && !anchored_suffix;
  bool prefix =
      anchored_prefix || (unanchored && count && atoms[0].kind == '*');
  bool suffix =
      anchored_suffix || (unanchored && count && atoms[count - 1u].kind == '*');
  bool whole = count && ((prefix && atoms[count - 1u].kind == '*') ||
                         (suffix && atoms[0].kind == '*'));
  bool can_emit = false;
  if (whole) {
    can_emit =
        r == length && test_span_equal(target, inverse->replacement.value, r);
  } else if (prefix || suffix) {
    if (r <= length) {
      size_t at = prefix ? 0u : length - r;
      can_emit = test_span_equal(target + at, inverse->replacement.value, r);
      if (can_emit) {
        /* An empty copied remainder imposes no maximality constraint. */
        const char *rest = target + (prefix ? r : 0u);
        size_t remaining = length - r;
        bool ascii = remaining != 0;
        for (size_t j = 0; j < count; ++j) {
          if (!shell_source_work_charge(1))
            return false;
          ascii &= atoms[j].kind || atoms[j].literal < 128u;
        }
        if (!shell_source_work_charge(remaining))
          return false;
        for (size_t i = 0; i < remaining; ++i)
          ascii &= (unsigned char)rest[i] < 128u;
        bool extend;
        if (ascii) {
          if (!test_pattern_can_extend(atoms, count, prefix, rest, remaining,
                                       &extend))
            return false;
          can_emit = !extend;
        }
      }
    }
  } else if (!r) {
    return true; /* Invisible, unanchored matches do not constrain placement. */
  } else if (r <= length) {
    size_t last = length - r;
    for (size_t i = 0; i <= last; ++i) {
      if (!shell_source_work_charge(r + 1u))
        return false;
      if (test_span_equal(target + i, inverse->replacement.value, r)) {
        can_emit = true;
        break;
      }
    }
  }
  if (can_emit)
    return true;
  *decided = true;
  for (size_t i = 0; i < length; ++i) {
    if (!shell_source_work_charge(1))
      return false;
    if ((unsigned char)target[i] >= 128)
      return test_preimage_add(out, target, length);
  }
  /* The wildcard grammar excludes the special all-star substitution
   * from this inverse. Every remaining match consumes nonempty input.
   * Replay the original mode, not a derived placement constraint. */
  for (size_t i = 0; i < length; ++i) {
    const char *rest = target + (anchored_suffix ? 0 : i);
    size_t before = anchored_suffix ? length : length - i, remaining = before;
    if (!shell_scalar_pattern_match(atoms, count, !anchored_suffix, true, false,
                                    &rest, &remaining, NULL))
      return false;
    if (remaining < before)
      return true; /* A match cannot produce this target. */
    if (!unanchored)
      break;
  }
  return test_preimage_add(out, target, length) &&
         !shell_source_work_exhausted();
}

/* For global single-character matching, output is a concatenation of
 * unchanged nonmatching units and whole replacement strings. Lift this
 * language to bytes, allowing ANY high byte as an unchanged unit: that
 * overapproximation avoids assuming a character segmentation of malformed
 * input, or of output assembled from several input units. A matched ASCII
 * byte cannot be copied. Test reachability of output byte boundaries,
 * rather than merely checking the alphabet of the output. */
static bool
test_global_character_output_possible(const shell_scalar_pattern_atom_t *atom,
                                      shell_dep_scalar_literal_t replacement,
                                      const char *target, size_t length,
                                      bool *possible) {
  bool reachable[SHELL_TEST_INVERSE_BYTES + 1u] = {true};
  size_t r = replacement.value_len;
  for (size_t i = 0; i < length; ++i) {
    if (!shell_source_work_charge(1))
      return false;
    if (!reachable[i])
      continue;
    unsigned char c = (unsigned char)target[i];
    if (!shell_source_work_charge(atom->set_length + 1u))
      return false;
    if (c >= 128 || !shell_scalar_pattern_atom_matches(atom, c))
      reachable[i + 1u] = true;
    if (r && r <= length - i) {
      if (!shell_source_work_charge(r))
        return false;
      if (test_span_equal(target + i, replacement.value, r))
        reachable[i + r] = true;
    }
  }
  *possible = reachable[length];
  return !shell_source_work_exhausted();
}

/* A copied run before a first match, or between global matches, cannot
 * contain a complete match wholly within the run. For nondeleting
 * substitution the output therefore belongs to a necessary language of
 * match-free runs separated by whole replacement tokens. The final run
 * of a first-only substitution is unrestricted. A target may belong to
 * this language without being attainable (greedy matches can cross run
 * boundaries in the input). Only failed membership is a proof.
 *
 * Restrict this argument to ASCII patterns and targets: every copied
 * byte then constitutes one character in both admitted locale modes,
 * even if deleted input contains high bytes. A nonempty replacement is
 * essential because otherwise an invisible match could separate any
 * two copied bytes. The inverse already excludes all-star patterns. */
static SHELL_NONNULL(1, 4, 7) bool test_replacement_copy_runs_possible(
    const shell_scalar_pattern_atom_t *atoms, size_t count,
    shell_dep_scalar_literal_t replacement, const char *target, size_t length,
    bool global, bool *possible) {
  *possible = true;
  size_t r = replacement.value_len;
  if (!r || (global && count == 1u))
    return true; /* The single-character global proof already ran. */
  for (size_t j = 0; j < count; ++j) {
    if (!shell_source_work_charge(1))
      return false;
    if (!atoms[j].kind && atoms[j].literal >= 128u)
      return true;
  }
  for (size_t i = 0; i < length; ++i) {
    if (!shell_source_work_charge(1))
      return false;
    if ((unsigned char)target[i] >= 128u)
      return true;
  }
  /* first_end[i] is the earliest end of any nonempty match starting at
   * or after i. A copied run [i,j) may only end before that boundary.
   * The shortest anchored match suffices to find it. */
  size_t first_end[SHELL_TEST_INVERSE_BYTES + 1u];
  first_end[length] = length + 1u;
  for (size_t i = length; i-- > 0;) {
    if (!shell_source_work_charge(1))
      return false;
    const char *rest = target + i;
    size_t before = length - i, remaining = before;
    if (!shell_scalar_pattern_match(atoms, count, true, false, false, &rest,
                                    &remaining, NULL))
      return false;
    size_t end = length - remaining;
    first_end[i] =
        remaining < before && end < first_end[i + 1u] ? end : first_end[i + 1u];
  }
  /* A reachable boundary follows zero or more complete replacements.
   * From it, copy a match-free run and then emit another replacement,
   * or finish. In first-only mode any suffix after the first token is
   * possible, so success can return immediately. */
  bool reachable[SHELL_TEST_INVERSE_BYTES + 1u] = {true};
  for (size_t i = 0; i <= length; ++i) {
    if (!shell_source_work_charge(1))
      return false;
    if (!reachable[i])
      continue;
    if (first_end[i] > length)
      return true;
    for (size_t j = i; j < first_end[i] && r <= length - j; ++j) {
      if (!shell_source_work_charge(r + 1u))
        return false;
      if (!test_span_equal(target + j, replacement.value, r))
        continue;
      if (!global)
        return true;
      reachable[j + r] = true;
    }
  }
  *possible = false;
  return !shell_source_work_exhausted();
}

static SHELL_NONNULL(1, 2, 4) bool test_literal_preimages(
    const shell_test_literal_inverse_t *inverse, const char *target,
    size_t length, shell_test_preimages_t *out) {
  size_t pattern = inverse->pattern.value_len;
  size_t replacement = inverse->replacement.value_len;
  if (!inverse->mode || length > SHELL_TEST_INVERSE_BYTES ||
      pattern > SHELL_TEST_INVERSE_BYTES ||
      replacement > SHELL_TEST_INVERSE_BYTES ||
      !shell_source_work_charge(length + pattern + replacement + 1u))
    return false;
  if (memchr(target, '\0', length))
    return false;
  bool high_pattern = false;
  for (size_t i = 0; i < pattern; ++i)
    high_pattern |= (unsigned char)inverse->pattern.value[i] >= 128;
  if (inverse->mode == SHELL_TEST_INVERSE_PREFIX_SLICE ||
      inverse->mode == SHELL_TEST_INVERSE_TAIL_SLICE) {
    shell_scalar_character_bounds_t bounds;
    if (!shell_scalar_character_bounds(target, length, &bounds))
      return false;
    /* Compare the requested character width with conservative lower and
     * upper bounds on the target's characters. A target at the slice
     * width in any locale can have infinitely many preimages. */
    if (inverse->mode == SHELL_TEST_INVERSE_PREFIX_SLICE) {
      if (bounds.lower > inverse->width)
        return true;
      if (length < inverse->width)
        return test_preimage_add(out, target, length) &&
               !shell_source_work_exhausted();
      return false;
    }
    /* A negative offset either starts out of range (empty), or leaves a
     * fixed number of characters. A matching nonempty output of that width
     * can have an arbitrary preceding input, so it has no finite inverse. */
    return length && (length < inverse->width || bounds.lower > inverse->width);
  }
  if (inverse->mode == SHELL_TEST_INVERSE_LONGEST_PREFIX ||
      inverse->mode == SHELL_TEST_INVERSE_LONGEST_SUFFIX) {
    /* The pattern has a star and ASCII atoms. For character-sensitive
     * atoms require an ASCII target, so the extending match below uses
     * whole characters in both admitted locale modes.
     * After a successful removal, that star could absorb additional input
     * up to ANY occurrence of the fixed free-end portion in the remaining
     * value. Such a target cannot be the result of a nonempty longest
     * removal. The empty free-end portion (a free-end star) always gives
     * this contradiction for a nonempty target. Only an unchanged target
     * can then be a preimage, and only if it has no nonempty anchored match.
     * This is a sufficient condition for a finite inverse; other targets
     * retain their unbounded domain. */
    if (!length || !pattern)
      return false;
    shell_scalar_pattern_atom_t atoms[SHELL_SCALAR_PATTERN_BYTES];
    size_t count =
        shell_scalar_pattern_atoms(inverse->pattern.value, pattern, atoms);
    bool sensitive = false;
    for (size_t j = 0; j < count; ++j)
      sensitive |= atoms[j].kind == '?' || atoms[j].negate;
    if (sensitive) {
      if (!shell_source_work_charge(length))
        return false;
      for (size_t i = 0; i < length; ++i)
        if ((unsigned char)target[i] >= 128u)
          return false;
    }
    bool prefix = inverse->mode == SHELL_TEST_INVERSE_LONGEST_PREFIX;
    bool can_extend;
    if (!test_pattern_can_extend(atoms, count, prefix, target, length,
                                 &can_extend) ||
        !can_extend)
      return false;
    const char *rest = target;
    size_t remaining = length;
    if (!shell_scalar_pattern_match(atoms, count, prefix, true, false, &rest,
                                    &remaining, NULL))
      return false;
    return (remaining != length || test_preimage_add(out, target, length)) &&
           !shell_source_work_exhausted();
  }
  if (inverse->mode == SHELL_TEST_INVERSE_SET_GLOBAL_REPLACE) {
    if (!pattern)
      return false;
    shell_scalar_pattern_atom_t atoms[SHELL_SCALAR_PATTERN_BYTES];
    char members[SHELL_DEP_SCALAR_MAX_EXCLUSIONS][SHELL_SCALAR_PATTERN_BYTES];
    size_t width =
        shell_scalar_pattern_atoms(inverse->pattern.value, pattern, atoms);
    if (width == 1 && (atoms[0].kind == '[' || atoms[0].kind == '?')) {
      bool possible;
      if (!test_global_character_output_possible(atoms, inverse->replacement,
                                                 target, length, &possible))
        return false;
      if (!possible)
        return true;
    }
    size_t count = shell_scalar_pattern_finite_literals(atoms, width, members);
    if (!count || !width) {
      bool decided;
      if (!test_set_replacement_unchanged(inverse, atoms, width, target, length,
                                          out, &decided))
        return false;
      if (decided)
        return !shell_source_work_exhausted();
      bool possible;
      return test_replacement_copy_runs_possible(atoms, width,
                                                 inverse->replacement, target,
                                                 length, true, &possible) &&
             !possible && !shell_source_work_exhausted();
    }
    if (!replacement)
      return false; /* Possible outputs can have unbounded preimages. */
    test_global_inverse_t search = {.inverse = inverse,
                                    .target = target,
                                    .length = length,
                                    .out = out,
                                    .member_count = count,
                                    .width = width,
                                    .high_pattern = high_pattern};
    for (size_t j = 0; j < count; ++j)
      search.members[j] = members[j];
    return test_global_inverse_walk(&search, 0, 0);
  }
  if (inverse->mode == SHELL_TEST_INVERSE_SET_FIRST_REPLACE ||
      inverse->mode == SHELL_TEST_INVERSE_SET_PREFIX_REPLACE ||
      inverse->mode == SHELL_TEST_INVERSE_SET_SUFFIX_REPLACE) {
    /* Invert a single match of any member, but retain only candidates
     * consistent with the first/anchored match of the entire pattern.
     * Per-member replay alone would retain candidates whose earlier match
     * belongs to a different member and could exhaust the exclusion cap.
     * On malformed UTF-8 candidates keep the necessary superset. */
    if (!pattern)
      return false;
    shell_scalar_pattern_atom_t atoms[SHELL_SCALAR_PATTERN_BYTES];
    char storage[SHELL_DEP_SCALAR_MAX_EXCLUSIONS][SHELL_SCALAR_PATTERN_BYTES];
    size_t width =
        shell_scalar_pattern_atoms(inverse->pattern.value, pattern, atoms);
    size_t count = shell_scalar_pattern_finite_literals(atoms, width, storage);
    if (!count || !width) {
      bool decided;
      if (!test_set_replacement_unchanged(inverse, atoms, width, target, length,
                                          out, &decided))
        return false;
      if (decided)
        return !shell_source_work_exhausted();
      bool possible;
      return inverse->mode == SHELL_TEST_INVERSE_SET_FIRST_REPLACE &&
             test_replacement_copy_runs_possible(atoms, width,
                                                 inverse->replacement, target,
                                                 length, false, &possible) &&
             !possible && !shell_source_work_exhausted();
    }
    const char *members[SHELL_DEP_SCALAR_MAX_EXCLUSIONS];
    for (size_t j = 0; j < count; ++j)
      members[j] = storage[j];
    if ((!test_inverse_replayable(high_pattern, target, length) ||
         test_inverse_set_match(inverse->mode, members, count, width, target,
                                length) == SIZE_MAX) &&
        !test_preimage_add(out, target, length))
      return false;
    if (replacement <= length) {
      size_t last = length - replacement;
      size_t at =
          inverse->mode == SHELL_TEST_INVERSE_SET_SUFFIX_REPLACE ? last : 0;
      if (inverse->mode == SHELL_TEST_INVERSE_SET_PREFIX_REPLACE)
        last = 0;
      char bytes[SHELL_TEST_INVERSE_BYTES];
      for (; at <= last; ++at) {
        if (!shell_source_work_charge(replacement + 1u))
          return false;
        if (replacement &&
            memcmp(target + at, inverse->replacement.value, replacement))
          continue;
        size_t size = length - replacement + width;
        if (size > sizeof(bytes) || !shell_source_work_charge(size + 1u))
          return false;
        memcpy(bytes, target, at);
        memcpy(bytes + at + width, target + at + replacement,
               length - at - replacement);
        for (size_t j = 0; j < count; ++j) {
          if (!shell_source_work_charge(width))
            return false;
          memcpy(bytes + at, members[j], width);
          if ((!test_inverse_replayable(high_pattern, bytes, size) ||
               test_inverse_set_match(inverse->mode, members, count, width,
                                      bytes, size) == at) &&
              !test_preimage_add(out, bytes, size))
            return false;
        }
      }
    }
    return !shell_source_work_exhausted();
  }
  if (inverse->mode == SHELL_TEST_INVERSE_SET_PREFIX ||
      inverse->mode == SHELL_TEST_INVERSE_SET_SUFFIX) {
    /* Every admitted finite trim member has one fixed byte width.
     * For a replayable subject, an unchanged target is possible only if
     * NONE of the members match its anchored end. Otherwise retain it.
     * Each member concatenated with the target is a necessary candidate. */
    if (!pattern)
      return false;
    shell_scalar_pattern_atom_t atoms[SHELL_SCALAR_PATTERN_BYTES];
    char members[SHELL_DEP_SCALAR_MAX_EXCLUSIONS][SHELL_SCALAR_PATTERN_BYTES];
    size_t width =
        shell_scalar_pattern_atoms(inverse->pattern.value, pattern, atoms);
    size_t count = shell_scalar_pattern_finite_literals(atoms, width, members);
    if (!count || !width)
      return false;
    bool prefix = inverse->mode == SHELL_TEST_INVERSE_SET_PREFIX;
    bool matched = false;
    if (width <= length)
      for (size_t i = 0; i < count; ++i)
        matched |= test_span_equal(
            members[i], target + (prefix ? 0 : length - width), width);
    if ((!matched || !test_inverse_replayable(high_pattern, target, length)) &&
        !test_preimage_add(out, target, length))
      return false;
    char bytes[SHELL_TEST_INVERSE_BYTES];
    if (width > sizeof(bytes) - length)
      return false;
    for (size_t i = 0; i < count; ++i) {
      if (!shell_source_work_charge(width + length))
        return false;
      memcpy(bytes + (prefix ? 0 : length), members[i], width);
      memcpy(bytes + (prefix ? width : 0), target, length);
      if (!test_preimage_add(out, bytes, width + length))
        return false;
    }
    return !shell_source_work_exhausted();
  }
  if (!pattern) {
    if (inverse->mode != SHELL_TEST_INVERSE_PREFIX &&
        inverse->mode != SHELL_TEST_INVERSE_SUFFIX)
      return false;
    /* Empty anchored replacement always inserts, even on empty input.
     * There is at most one preimage; no-match identity is impossible. */
    if (replacement > length)
      return true;
    bool prefix = inverse->mode == SHELL_TEST_INVERSE_PREFIX;
    size_t at = prefix ? 0 : length - replacement;
    if (replacement &&
        memcmp(target + at, inverse->replacement.value, replacement))
      return true;
    return test_preimage_add(out, target + (prefix ? replacement : 0),
                             length - replacement) &&
           !shell_source_work_exhausted();
  }
  if (test_literal_equal(inverse->pattern, inverse->replacement))
    return test_preimage_add(out, target, length) &&
           !shell_source_work_exhausted();
  char bytes[SHELL_TEST_INVERSE_BYTES];
  if (inverse->mode == SHELL_TEST_INVERSE_GLOBAL) {
    if (pattern == 1) {
      /* Every occurrence of this byte is consumed, including for deletion.
       * If replacement contains it, it can of course reappear in output. */
      if ((!replacement || !memchr(inverse->replacement.value,
                                   inverse->pattern.value[0], replacement)) &&
          memchr(target, inverse->pattern.value[0], length))
        return true;
    }
    if (!replacement)
      return false; /* A possible output has arbitrarily many erased inputs. */
    if (pattern == 1 && replacement == 1) {
      /* Preserve the small byte-to-byte fast path and its existing hint
       * ordering. The impossibility check above precedes the capacity cap. */
      size_t positions[2], n = 0;
      for (size_t i = 0; i < length; ++i)
        if (target[i] == inverse->replacement.value[0]) {
          if (n == sizeof(positions) / sizeof(positions[0]))
            return false;
          positions[n++] = i;
        }
      for (unsigned mask = 0; mask < (1u << n); ++mask) {
        if (!shell_source_work_charge(length + 1u))
          return false;
        if (!mask)
          memcpy(bytes, target, length);
        else
          /* Only the marked replacement positions vary by candidate. */
          for (size_t j = 0; j < n; ++j)
            bytes[positions[j]] = (mask & (1u << j))
                                      ? inverse->pattern.value[0]
                                      : inverse->replacement.value[0];
        if (!test_preimage_add(out, bytes, length))
          return false;
      }
      return !shell_source_work_exhausted();
    }
    test_global_inverse_t search = {.inverse = inverse,
                                    .target = target,
                                    .length = length,
                                    .out = out,
                                    .high_pattern = high_pattern,
                                    .members = {inverse->pattern.value},
                                    .member_count = 1,
                                    .width = pattern};
    return test_global_inverse_walk(&search, 0, 0);
  }
  if (inverse->mode != SHELL_TEST_INVERSE_FIRST &&
      inverse->mode != SHELL_TEST_INVERSE_PREFIX &&
      inverse->mode != SHELL_TEST_INVERSE_SUFFIX)
    return false;
  /* No match means the input was already the target. Otherwise replace
   * one occurrence of the output replacement by the original pattern.
   * For deletion, every byte boundary is a potential insertion point,
   * even inside a multibyte output character: deleting an intervening
   * ASCII match can join malformed runs into a valid UTF-8 sequence.
   * Filter candidates using the original first/anchored match rule only
   * where replay is valid. */
  if ((!test_inverse_replayable(high_pattern, target, length) ||
       test_inverse_match(inverse, target, length) == SIZE_MAX) &&
      !test_preimage_add(out, target, length))
    return false;
  if (replacement <= length) {
    size_t last = length - replacement;
    size_t at = inverse->mode == SHELL_TEST_INVERSE_SUFFIX ? last : 0;
    if (inverse->mode == SHELL_TEST_INVERSE_PREFIX)
      last = 0;
    for (; at <= last; ++at) {
      if (!shell_source_work_charge(replacement + 1u))
        return false;
      if (replacement &&
          memcmp(target + at, inverse->replacement.value, replacement))
        continue;
      size_t size = length - replacement + pattern;
      if (size > sizeof(bytes) || !shell_source_work_charge(size + 1u))
        return false;
      memcpy(bytes, target, at);
      memcpy(bytes + at, inverse->pattern.value, pattern);
      memcpy(bytes + at + pattern, target + at + replacement,
             length - at - replacement);
      if ((!test_inverse_replayable(high_pattern, bytes, size) ||
           test_inverse_match(inverse, bytes, size) == at) &&
          !test_preimage_add(out, bytes, size))
        return false;
    }
  }
  return !shell_source_work_exhausted();
}

/* An unsuccessful enumeration is not a finite inverse. Keep partial
 * candidates private until the complete proof has succeeded. */
bool shell_test_literal_preimages(const shell_test_literal_inverse_t *inverse,
                                  const char *target, size_t length,
                                  shell_test_preimages_t *out) {
  *out = (shell_test_preimages_t){0};
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  shell_test_preimages_t pending = {0};
  if (!test_literal_preimages(inverse, target, length, &pending) ||
      shell_source_resource_error() != SHELL_OK)
    return false;
  *out = pending;
  return true;
}

static bool test_inverse_input_excluded(const shell_dep_entry_scalar_t *fact,
                                        shell_dep_scalar_literal_t input) {
  if (!fact)
    return false;
  if (test_literal_equal(
          input, (shell_dep_scalar_literal_t){fact->value, fact->value_len}))
    return true;
  for (size_t i = 0; i < fact->additional_exclusion_count; ++i)
    if (test_literal_equal(input, fact->additional_exclusions[i]))
      return true;
  return false;
}

static bool test_inverse_may_equal(const shell_test_abstract_constraint_t *c,
                                   shell_dep_scalar_literal_t target) {
  shell_test_preimages_t inputs;
  if (!shell_test_literal_preimages(&c->inverse, target.value, target.value_len,
                                    &inputs))
    return true;
  if (inputs.empty && (c->scalar_states & SHELL_TEST_SCALAR_EMPTY))
    return true;
  if (c->scalar_states & SHELL_TEST_SCALAR_NONEMPTY)
    for (size_t i = 0; i < inputs.count; ++i)
      if (!test_inverse_input_excluded(
              c->inverse_fact,
              (shell_dep_scalar_literal_t){inputs.bytes[i], inputs.lengths[i]}))
        return true;
  return shell_source_work_exhausted();
}

/* A repeated middle has length n*m + sum(gaps). Thus its only possible
 * repeated contribution has a uniquely determined byte length. Compare
 * each occurrence and each intervening gap; no UTF-8 character arithmetic
 * is needed. Failure under a work limit is not a disjointness proof. */
bool shell_test_repeat_middle(const shell_test_repeat_t *repeat,
                              shell_dep_scalar_literal_t *middle) {
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  size_t length = middle->value_len;
  if (length < repeat->gap_bytes ||
      (length - repeat->gap_bytes) % repeat->count)
    return false;
  size_t width = (length - repeat->gap_bytes) / repeat->count;
  size_t at = width;
  for (unsigned i = 1; i < repeat->count; ++i) {
    size_t gap = repeat->starts[i] - repeat->ends[i - 1];
    if (!test_span_equal(repeat->source + repeat->ends[i - 1],
                         middle->value + at, gap))
      return false;
    at += gap;
    if (!test_span_equal(middle->value, middle->value + at, width))
      return false;
    at += width;
  }
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  middle->value_len = (uint32_t)width;
  return true;
}

/* Slots are literal bytes; occurrence positions share one unknown byte
 * sequence. Templates borrow immutable source or proof-lifetime scratch. */
static shell_dep_scalar_literal_t
test_equation_slot(const shell_test_repeat_t *r,
                   shell_dep_scalar_literal_t prefix,
                   shell_dep_scalar_literal_t suffix, unsigned slot) {
  if (!slot)
    return prefix;
  if (slot == r->count)
    return suffix;
  return (shell_dep_scalar_literal_t){
      r->source + r->ends[slot - 1],
      (uint32_t)(r->starts[slot] - r->ends[slot - 1])};
}

typedef struct {
  const shell_test_repeat_t *repeat;
  shell_dep_scalar_literal_t prefix, suffix;
  size_t width, offset;
  unsigned piece; /* Even: literal slot. Odd: variable occurrence. */
} test_equation_cursor_t;

/* Return literal byte 1..255 or variable position 256+i. The caller has
 * established equal total lengths, so zero means both words ended. */
static unsigned test_equation_next(test_equation_cursor_t *c) {
  while (c->piece <= 2u * c->repeat->count) {
    if (c->piece & 1u) {
      if (c->offset < c->width)
        return 256u + (unsigned)c->offset++;
    } else {
      shell_dep_scalar_literal_t s =
          test_equation_slot(c->repeat, c->prefix, c->suffix, c->piece / 2u);
      if (c->offset < s.value_len)
        return (unsigned char)s.value[c->offset++];
    }
    ++c->piece;
    c->offset = 0;
  }
  return 0;
}

static unsigned test_equation_root(unsigned char *parents, unsigned i) {
  while (parents[i] != i) {
    if (!shell_source_work_charge(1))
      return i;
    parents[i] = parents[parents[i]];
    i = parents[i];
  }
  return i;
}

/* Literal byte inventories provide an alignment-independent necessary
 * condition. Each occurrence of the shared contribution contributes the
 * same histogram. Its multiplicity for each byte must be a nonnegative
 * integer satisfying the difference between the two literal inventories.
 * This can prove disjointness even if slots do not align or width is too
 * large for the position solver. It cannot prove equality. */
static bool test_equation_inventory_disjoint(const shell_test_repeat_t *a,
                                             shell_dep_scalar_literal_t ap,
                                             shell_dep_scalar_literal_t as,
                                             const shell_test_repeat_t *b,
                                             shell_dep_scalar_literal_t bp,
                                             shell_dep_scalar_literal_t bs) {
  int32_t inventory[256] = {0};
  for (unsigned side = 0; side < 2; ++side) {
    const shell_test_repeat_t *r = side ? b : a;
    for (unsigned i = 0; i <= r->count; ++i) {
      shell_dep_scalar_literal_t slot =
          test_equation_slot(r, side ? bp : ap, side ? bs : as, i);
      if (!shell_source_work_charge((size_t)slot.value_len + 1u))
        return false;
      for (size_t j = 0; j < slot.value_len; ++j)
        inventory[(unsigned char)slot.value[j]] += side ? -1 : 1;
    }
  }
  if (!shell_source_work_charge(256))
    return false;
  int32_t delta = (int32_t)b->count - (int32_t)a->count;
  for (unsigned i = 0; i < 256; ++i)
    if (delta ? inventory[i] % delta || inventory[i] / delta < 0
              : inventory[i] != 0)
      return true;
  return false;
}

void shell_test_word_equation(const shell_test_repeat_t *a,
                              shell_dep_scalar_literal_t ap,
                              shell_dep_scalar_literal_t as,
                              const shell_test_repeat_t *b,
                              shell_dep_scalar_literal_t bp,
                              shell_dep_scalar_literal_t bs,
                              shell_test_word_equation_t *out) {
  *out = (shell_test_word_equation_t){0};
  if (shell_source_resource_error() != SHELL_OK || !a->count || !b->count)
    return;
  size_t al = (size_t)ap.value_len + as.value_len + a->gap_bytes;
  size_t bl = (size_t)bp.value_len + bs.value_len + b->gap_bytes;
  if (a->count == b->count) {
    if (al != bl) {
      out->kind = SHELL_TEST_EQUATION_DISJOINT;
      return;
    }
    if (!shell_source_work_charge(a->count + 1u))
      return;
    bool identical = true;
    for (unsigned i = 0; i <= a->count; ++i) {
      shell_dep_scalar_literal_t x = test_equation_slot(a, ap, as, i);
      shell_dep_scalar_literal_t y = test_equation_slot(b, bp, bs, i);
      /* Equal slot lengths align all literals for ANY contribution width.
       * Do not interpret misaligned slots as contradictions. */
      if (x.value_len != y.value_len) {
        if (test_equation_inventory_disjoint(a, ap, as, b, bp, bs))
          out->kind = SHELL_TEST_EQUATION_DISJOINT;
        return;
      }
      identical &= test_literal_equal(x, y);
    }
    if (!shell_source_work_exhausted())
      out->kind = identical ? SHELL_TEST_EQUATION_IDENTICAL
                            : SHELL_TEST_EQUATION_DISJOINT;
    return;
  }
  /* nA*w+literalA == nB*w+literalB. Avoid signed size conversions. */
  unsigned delta =
      a->count > b->count ? a->count - b->count : b->count - a->count;
  bool left_more = a->count > b->count;
  if ((left_more && al > bl) || (!left_more && bl > al)) {
    out->kind = SHELL_TEST_EQUATION_DISJOINT;
    return;
  }
  size_t diff = left_more ? bl - al : al - bl;
  if (diff % delta) {
    out->kind = SHELL_TEST_EQUATION_DISJOINT;
    return;
  }
  size_t width = diff / delta;
  if (width > SHELL_TEST_INVERSE_BYTES) {
    if (test_equation_inventory_disjoint(a, ap, as, b, bp, bs))
      out->kind = SHELL_TEST_EQUATION_DISJOINT;
    return;
  }
  if (!shell_source_work_charge(al + bl + (a->count + b->count) * width +
                                2u * (a->count + b->count) + 2u * width + 1u))
    return;
  unsigned char parents[SHELL_TEST_INVERSE_BYTES];
  unsigned char fixed[SHELL_TEST_INVERSE_BYTES] = {0};
  for (size_t i = 0; i < width; ++i)
    parents[i] = (unsigned char)i;
  test_equation_cursor_t ac = {a, ap, as, width, 0, 0};
  test_equation_cursor_t bc = {b, bp, bs, width, 0, 0};
  for (;;) {
    unsigned x = test_equation_next(&ac), y = test_equation_next(&bc);
    if (!x || !y) {
      if (x != y)
        return; /* Defensive; admitted lengths always agree. */
      break;
    }
    if (x < 256 && y < 256) {
      if (x != y)
        goto contradiction;
    } else if (x >= 256 && y >= 256) {
      unsigned l = test_equation_root(parents, x - 256);
      unsigned r = test_equation_root(parents, y - 256);
      if (shell_source_work_exhausted())
        return;
      if (fixed[l] && fixed[r] && fixed[l] != fixed[r])
        goto contradiction;
      parents[r] = (unsigned char)l;
      if (!fixed[l])
        fixed[l] = fixed[r];
    } else {
      unsigned v = x >= 256 ? x : y, literal = x < 256 ? x : y;
      unsigned root = test_equation_root(parents, v - 256);
      if (shell_source_work_exhausted())
        return;
      if (fixed[root] && fixed[root] != literal)
        goto contradiction;
      fixed[root] = (unsigned char)literal;
    }
  }
  out->width = width;
  out->kind = SHELL_TEST_EQUATION_FIXED;
  for (size_t i = 0; i < width; ++i) {
    out->bytes[i] = (char)fixed[test_equation_root(parents, (unsigned)i)];
    if (!out->bytes[i])
      out->kind = SHELL_TEST_EQUATION_WIDTH;
  }
  if (shell_source_work_exhausted())
    out->kind = SHELL_TEST_EQUATION_UNKNOWN;
  return;
contradiction:
  out->kind = SHELL_TEST_EQUATION_DISJOINT;
}

/* The domain of a single contribution remains distinct from the shape of
 * the entire composed word. Retain decimal, character-count, nullness and
 * finite-selector properties after the repetition equation extracts it. */
static bool
test_middle_shape_may_equal(const shell_test_abstract_constraint_t *c,
                            shell_dep_scalar_literal_t middle) {
  if ((test_constraint_nonempty_middle(c) && !middle.value_len) ||
      (test_constraint_empty_middle(c) && middle.value_len))
    return false;
  if (c->middle_max_chars && middle.value_len > c->middle_max_chars) {
    /* The target's own character lower bound applies to any contiguous
     * substring yielding these bytes. Do not equate its byte length with
     * character count, including on malformed multibyte input. */
    shell_scalar_character_bounds_t bounds;
    if (!shell_scalar_character_bounds(middle.value, middle.value_len, &bounds))
      return true;
    if (bounds.lower > c->middle_max_chars)
      return false;
  }
  if (c->transform == 'L') {
    /* Character count is locale-dependent, but its canonical decimal
     * spelling is not. Never claim its exact magnitude from presence. */
    if (!middle.value_len || (middle.value[0] == '0' &&
                              (c->decimal_nonzero || middle.value_len != 1)))
      return false;
    if (!shell_source_work_charge(middle.value_len))
      return true;
    shell_test_number_t number = {0};
    for (size_t i = 0; i < middle.value_len; ++i) {
      unsigned char byte = (unsigned char)middle.value[i];
      if (!shell_ascii_digit(byte))
        return false;
      shell_test_number_byte(&number, byte);
    }
    /* Bash emits an intmax_t length. Exact input bytes additionally bound
     * the number of characters, even without choosing an executor locale. */
    if (number.invalid || number.magnitude < c->length_chars_lower ||
        (c->length_bytes_upper && number.magnitude > c->length_bytes_upper) ||
        (c->length_two_modes && number.magnitude != c->length_chars_lower &&
         number.magnitude != c->length_bytes_upper))
      return false;
  }
  if (c->finite) {
    unsigned possible = test_selector_outcomes(c);
    return ((possible & SHELL_TEST_TRUE) &&
            test_literal_equal(middle, c->alternate)) ||
           ((possible & SHELL_TEST_FALSE) && !middle.value_len);
  }
  return true;
}

static bool test_repeat_applies(const shell_test_abstract_constraint_t *c) {
  return !c->repeat.nonempty_only ||
         c->scalar_states == SHELL_TEST_SCALAR_NONEMPTY;
}

static bool
test_repeat_part_may_equal(const shell_test_abstract_constraint_t *c,
                           shell_dep_scalar_literal_t part) {
  const shell_test_repeat_t *r = &c->repeat;
  shell_test_abstract_constraint_t shape = {
      .scalar_states = c->scalar_states,
      .maybe_nonempty_states = r->maybe_nonempty_states,
      .surely_nonempty_states = r->surely_nonempty_states,
      .middle_max_chars = r->max_chars,
      .length_bytes_upper = r->length_bytes_upper,
      .length_chars_lower = r->length_chars_lower,
      .length_two_modes = r->length_two_modes,
      .transform = r->transform,
      .decimal_nonzero =
          r->transform == 'L' && c->scalar_states == SHELL_TEST_SCALAR_NONEMPTY,
      .finite = r->finite,
      .finite_states = c->scalar_states,
      .alternate = r->alternate};
  return test_middle_shape_may_equal(&shape, part);
}

/* A literal can equal a composed value only if its affixes match, and its
 * middle is in the operand's abstract domain. In a default expression the
 * fallback is an additional possible middle, not an excluded value. */
static SHELL_NONNULL(1, 2) bool test_constraint_may_equal(
    const shell_test_abstract_constraint_t *c,
    const shell_test_value_t *literal) {
  size_t length = literal->value_length;
  if (c->locale_values) {
    const shell_test_locale_values_t *v = c->locale_values;
    for (unsigned mode = 0; mode < 2; ++mode)
      if (length == v->lengths[mode] &&
          test_span_equal(v->bytes[mode], literal->value, length))
        return true;
    return shell_source_work_exhausted();
  }
  if (c->prefix.value_len > length ||
      c->suffix.value_len > length - c->prefix.value_len ||
      !test_span_equal(c->prefix.value, literal->value, c->prefix.value_len) ||
      !test_span_equal(c->suffix.value,
                       literal->value + length - c->suffix.value_len,
                       c->suffix.value_len))
    return false;
  const shell_test_category_affix_t *a = c->projected_affix;
  if (a &&
      (a->min_bytes > length ||
       (size_t)a->prefix_length + a->suffix_length + a->middle_nonempty >
           length ||
       !test_span_equal(a->prefix, literal->value, a->prefix_length) ||
       !test_span_equal(a->suffix, literal->value + length - a->suffix_length,
                        a->suffix_length)))
    return false;
  size_t middle_length = length - c->prefix.value_len - c->suffix.value_len;
  /* The proof adapter limits concrete operands to its argv budget. */
  if (middle_length > UINT32_MAX)
    return true;
  shell_dep_scalar_literal_t middle = {literal->value + c->prefix.value_len,
                                       (uint32_t)middle_length};
  if (!test_middle_shape_may_equal(c, middle))
    return false;
  if (c->finite)
    return true;
  if (c->repeat.count > 1) {
    /* Mixed identities can differ in absent/empty states. Never use
     * their nonempty-axis repetition relation before that refinement. */
    if (test_repeat_applies(c)) {
      shell_dep_scalar_literal_t part = middle;
      if (!shell_test_repeat_middle(&c->repeat, &part))
        return shell_source_work_exhausted();
      if (!test_repeat_part_may_equal(c, part))
        return false;
      /* The original transform's exclusions apply to ONE contribution,
       * never to the full repeated string. A default is an identity only
       * on the nonempty category; absent/empty are separately projected. */
      if (c->inverse.mode && !test_inverse_may_equal(c, part))
        return false;
      if (c->repeat.input_identity &&
          c->scalar_states == SHELL_TEST_SCALAR_NONEMPTY &&
          (!part.value_len ||
           test_inverse_input_excluded(c->inverse_fact, part)))
        return shell_source_work_exhausted();
    }
  } else if (c->inverse.mode && !test_inverse_may_equal(c, middle))
    return false;
  if (c->alternate.value && test_literal_equal(middle, c->alternate))
    return true;
  if (c->exclusions) {
    const shell_dep_entry_scalar_t *fact = c->exclusions;
    if (test_literal_equal(
            middle, (shell_dep_scalar_literal_t){fact->value, fact->value_len}))
      return false;
    for (size_t i = 0; i < fact->additional_exclusion_count; ++i)
      if (test_literal_equal(middle, fact->additional_exclusions[i]))
        return false;
  }
  return true;
}

bool shell_test_abstract_may_equal_literal(
    const shell_test_abstract_constraint_t *constraint, const char *bytes,
    size_t length) {
  shell_test_value_t literal = {
      .value = bytes, .value_length = length, .known = true};
  return test_constraint_may_equal(constraint, &literal);
}

/* The planner has established a complete field in each mode, or the
 * source template has established total, repeated length contributions.
 * Keep these exact outputs local to a selected locale proof. */
bool shell_test_locale_word(const shell_test_abstract_constraint_t *c,
                            bool utf8,
                            char bytes[SHELL_TEST_CATEGORY_VALUE_BYTES],
                            size_t *length) {
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  if (c->locale_values) {
    unsigned mode = utf8 ? 1u : 0u;
    size_t n = c->locale_values->lengths[mode];
    if (!shell_source_work_charge(n))
      return false;
    memcpy(bytes, c->locale_values->bytes[mode], n);
    *length = n;
    return true;
  }
  const shell_test_repeat_t *r = &c->repeat;
  bool repeated = c->stable_word.value_len && r->count > 1;
  if (repeated ? (!r->length_two_modes || r->transform != 'L')
               : (!c->length_two_modes || c->transform != 'L' ||
                  c->stable_word.value_len))
    return false;
  size_t count = repeated
                     ? (utf8 ? r->length_chars_lower : r->length_bytes_upper)
                     : (utf8 ? c->length_chars_lower : c->length_bytes_upper);
  char decimal[3 * sizeof(size_t) + 1];
  char *start = decimal + sizeof(decimal);
  do {
    *--start = (char)('0' + count % 10);
    count /= 10;
  } while (count);
  size_t digits = (size_t)(decimal + sizeof(decimal) - start);
  unsigned copies = repeated ? r->count : 1;
  size_t middle = copies * digits + (repeated ? r->gap_bytes : 0);
  const size_t cap = SHELL_TEST_CATEGORY_VALUE_BYTES;
  if (middle > cap || c->prefix.value_len > cap - middle ||
      c->suffix.value_len > cap - middle - c->prefix.value_len)
    return false;
  size_t total = middle + c->prefix.value_len + c->suffix.value_len;
  if (!shell_source_work_charge(total + copies))
    return false;
  char *out = bytes;
  if (c->prefix.value_len) {
    memcpy(out, c->prefix.value, c->prefix.value_len);
    out += c->prefix.value_len;
  }
  for (unsigned i = 0; i < copies; ++i) {
    if (i) {
      size_t gap = r->starts[i] - r->ends[i - 1];
      memcpy(out, r->source + r->ends[i - 1], gap);
      out += gap;
    }
    memcpy(out, start, digits);
    out += digits;
  }
  if (c->suffix.value_len)
    memcpy(out, c->suffix.value, c->suffix.value_len);
  *length = total;
  return true;
}

/* Every operator in the shared test vocabulary is one ASCII byte, a
 * two-byte dash word (or ==/!=), or a listed three-byte comparison.
 * Excluding every such spelling proves that an abstract field cannot
 * change a counted/grouped/recursive grammar. This is a necessary-value
 * proof, not sampling: all possible values remain abstract. */
bool shell_test_abstract_data_only(const shell_test_abstract_constraint_t *c) {
  char word[2] = {'-', 0};
  if (!shell_source_work_charge(256))
    return false;
  /* No operator has room for these required nonoverlapping affixes.
   * Exact locale projections take precedence over the abstract affixes. */
  if (!c->locale_values &&
      (uint64_t)c->prefix.value_len + c->suffix.value_len > 3u)
    return true;
  for (unsigned ch = 1; ch < 128; ++ch) {
    word[1] = (char)ch;
    if ((shell_test_static_roles(word + 1, 1) &&
         shell_test_abstract_may_equal_literal(c, word + 1, 1)) ||
        (shell_test_static_roles(word, 2) &&
         shell_test_abstract_may_equal_literal(c, word, 2)))
      return false;
  }
  static const char *const other_roles[] = {
      "==", "!=",
#define NUMERIC_ROLE(kind, spelling) spelling,
      SHELL_NUMERIC_COMPARISONS(NUMERIC_ROLE)
#undef NUMERIC_ROLE
#define FILE_COMPARISON_ROLE(kind, name, ordinal, spelling) spelling,
          SHELL_FILE_COMPARISONS(FILE_COMPARISON_ROLE)
#undef FILE_COMPARISON_ROLE
  };
  for (size_t i = 0; i < sizeof(other_roles) / sizeof(*other_roles); ++i)
    if (shell_test_abstract_may_equal_literal(c, other_roles[i],
                                              strlen(other_roles[i])))
      return false;
  return !shell_source_work_exhausted();
}

/* A scalar length is a canonical, nonnegative Bash intmax_t. Optional
 * literal leading whitespace, a sign, zero padding and trailing whitespace
 * cannot increase its magnitude or introduce an argument error. Appending
 * digits, nonzero leading digits, and concatenating lengths are deliberately
 * excluded: the resulting decimal value could overflow. */
static bool test_number_space(unsigned char c) {
  return c == ' ' || (c >= '\t' && c <= '\r');
}

typedef struct {
  intmax_t low, high;
  int sign; /* +/-1 for the underlying length, zero for concrete operands. */
} test_integer_range_t;

static bool test_length_magnitude(const shell_test_abstract_constraint_t *c,
                                  intmax_t *low, intmax_t *high) {
  if (c->transform != 'L' || c->stable_word.value_len || !c->scalar_states ||
      (c->scalar_states & SHELL_TEST_SCALAR_ABSENT))
    return false;
  *low = (c->decimal_nonzero || c->scalar_states == SHELL_TEST_SCALAR_NONEMPTY)
             ? 1
             : 0;
  *high = c->scalar_states == SHELL_TEST_SCALAR_EMPTY ? 0 : INTMAX_MAX;
  if (c->length_chars_lower > (uintmax_t)*low)
    *low = (intmax_t)c->length_chars_lower;
  if (c->length_bytes_upper && (uintmax_t)*high > c->length_bytes_upper)
    *high = (intmax_t)c->length_bytes_upper;
  return *low <= *high;
}

static bool test_length_range(const shell_test_abstract_constraint_t *c,
                              test_integer_range_t *range) {
  intmax_t low, high;
  if (!test_length_magnitude(c, &low, &high))
    return false;
  if (!shell_source_work_charge((size_t)c->prefix.value_len +
                                c->suffix.value_len))
    return false;
  size_t i = 0;
  const char *prefix = c->prefix.value;
  while (i < c->prefix.value_len && test_number_space((unsigned char)prefix[i]))
    ++i;
  int sign = 1;
  if (i < c->prefix.value_len && (prefix[i] == '-' || prefix[i] == '+'))
    sign = prefix[i++] == '-' ? -1 : 1;
  for (; i < c->prefix.value_len; ++i)
    if (prefix[i] != '0')
      return false;
  for (i = 0; i < c->suffix.value_len; ++i)
    if (!test_number_space((unsigned char)c->suffix.value[i]))
      return false;
  *range = sign > 0 ? (test_integer_range_t){low, high, sign}
                    : (test_integer_range_t){-high, -low, sign};
  return true;
}

bool shell_test_abstract_integer(const shell_test_abstract_constraint_t *c) {
  test_integer_range_t range;
  if (test_length_range(c, &range))
    return true;
  char bytes[SHELL_TEST_CATEGORY_VALUE_BYTES];
  size_t length;
  for (unsigned mode = 0; mode < 2; ++mode) {
    if (!shell_test_locale_word(c, mode != 0, bytes, &length))
      return false;
    shell_test_value_t value = {0};
    if (!shell_source_work_charge(length))
      return false;
    if (!shell_test_set_value(&value, bytes, length) || !value.number)
      return false;
  }
  return true;
}

static bool
test_constraint_same_scalar(const shell_test_abstract_constraint_t *a,
                            const shell_test_abstract_constraint_t *b) {
  return a->scalar_name.value_len &&
         test_literal_equal(a->scalar_name, b->scalar_name);
}

static bool
test_constraint_same_middle(const shell_test_abstract_constraint_t *a,
                            const shell_test_abstract_constraint_t *b) {
  /* A composed expression may retain a scalar category axis, but that
   * does not give its middle the identity of the underlying scalar. */
  return !a->stable_word.value_len && !b->stable_word.value_len &&
         ((a->identity && a->identity == b->identity) ||
          (a->transform == b->transform && test_constraint_same_scalar(a, b) &&
           test_literal_equal(a->transform_operand, b->transform_operand)));
}

static SHELL_NONNULL(1, 2) bool test_constraint_same(
    const shell_test_abstract_constraint_t *a,
    const shell_test_abstract_constraint_t *b) {
  return (a->stable_word.value_len &&
          test_literal_equal(a->stable_word, b->stable_word)) ||
         (test_constraint_same_middle(a, b) &&
          test_literal_equal(a->prefix, b->prefix) &&
          test_literal_equal(a->suffix, b->suffix));
}

/* Compare the two possible finite-selector outputs without allocating or
 * materializing either composed value. Empty pieces are skipped before any
 * pointer arithmetic. Source-template size bounds all three piece lengths. */
static bool test_finite_equal(const shell_test_abstract_constraint_t *a,
                              bool av,
                              const shell_test_abstract_constraint_t *b,
                              bool bv) {
  shell_dep_scalar_literal_t left[] = {
      a->prefix, av ? a->alternate : (shell_dep_scalar_literal_t){0},
      a->suffix};
  shell_dep_scalar_literal_t right[] = {
      b->prefix, bv ? b->alternate : (shell_dep_scalar_literal_t){0},
      b->suffix};
  unsigned l = 0, r = 0;
  size_t lo = 0, ro = 0;
  while (true) {
    while (l < 3 && lo == left[l].value_len) {
      ++l;
      lo = 0;
    }
    while (r < 3 && ro == right[r].value_len) {
      ++r;
      ro = 0;
    }
    if (l == 3 || r == 3)
      return l == 3 && r == 3;
    size_t n = left[l].value_len - lo;
    if (right[r].value_len - ro < n)
      n = right[r].value_len - ro;
    if (!test_span_equal(left[l].value + lo, right[r].value + ro, n))
      return false;
    lo += n;
    ro += n;
  }
}

/* Independent selectors use the Cartesian product of feasible scalar
 * categories. For the same stable scalar, enumerate only shared categories,
 * even when the selection operators differ (presence vs nonemptiness vs
 * a NULLISH default). Never equate the raw selector outcome bits. */
static unsigned
test_finite_relation(const shell_test_abstract_constraint_t *a,
                     const shell_test_abstract_constraint_t *b) {
  if (!a->finite || !b->finite)
    return SHELL_TEST_FALSE | SHELL_TEST_TRUE;
  bool correlated = test_constraint_same_scalar(a, b);
  unsigned outcomes = 0;
  for (unsigned left = a->finite_states & SHELL_TEST_SCALAR_ANY; left;
       left &= left - 1u) {
    unsigned av = left & (0u - left);
    unsigned right =
        b->finite_states & (correlated ? av : SHELL_TEST_SCALAR_ANY);
    for (; right; right &= right - 1u) {
      unsigned bv = right & (0u - right);
      outcomes |= test_finite_equal(a, test_selector_literal(a->transform, av),
                                    b, test_selector_literal(b->transform, bv))
                      ? SHELL_TEST_TRUE
                      : SHELL_TEST_FALSE;
    }
  }
  return outcomes ? outcomes : SHELL_TEST_ERROR_RESULT;
}

/* Distinct overlapping literal prefixes (or suffixes) cannot occur on
 * the same string, even when the underlying scalar identities differ. */
static SHELL_NONNULL(1, 2) bool test_constraint_conflict(
    const shell_test_abstract_constraint_t *a,
    const shell_test_abstract_constraint_t *b) {
  shell_dep_scalar_literal_t ap = a->prefix, as = a->suffix;
  shell_dep_scalar_literal_t bp = b->prefix, bs = b->suffix;
  const shell_test_category_affix_t *aa = a->projected_affix;
  const shell_test_category_affix_t *ba = b->projected_affix;
  if (aa && aa->prefix_length > ap.value_len)
    ap = (shell_dep_scalar_literal_t){aa->prefix, aa->prefix_length};
  if (aa && aa->suffix_length > as.value_len)
    as = (shell_dep_scalar_literal_t){aa->suffix, aa->suffix_length};
  if (ba && ba->prefix_length > bp.value_len)
    bp = (shell_dep_scalar_literal_t){ba->prefix, ba->prefix_length};
  if (ba && ba->suffix_length > bs.value_len)
    bs = (shell_dep_scalar_literal_t){ba->suffix, ba->suffix_length};
  size_t prefix = ap.value_len < bp.value_len ? ap.value_len : bp.value_len;
  size_t suffix = as.value_len < bs.value_len ? as.value_len : bs.value_len;
  return !test_span_equal(ap.value, bp.value, prefix) ||
         (suffix && !test_span_equal(as.value + as.value_len - suffix,
                                     bs.value + bs.value_len - suffix, suffix));
}

/* Identical spelling in the same current scalar state denotes the same
 * contribution. Nonempty defaults and admitted identity transforms also
 * coincide with a direct read, but not on the absent/empty categories. */
static bool
test_equation_same_contribution(const shell_test_abstract_constraint_t *a,
                                const shell_test_abstract_constraint_t *b) {
  const shell_test_repeat_t *ar = &a->repeat, *br = &b->repeat;
  if (!ar->count || !br->count || !test_constraint_same_scalar(a, b) ||
      !test_repeat_applies(a) || !test_repeat_applies(b))
    return false;
  return (ar->direct && br->direct) ||
         (ar->input_identity && br->input_identity &&
          a->scalar_states == SHELL_TEST_SCALAR_NONEMPTY &&
          b->scalar_states == SHELL_TEST_SCALAR_NONEMPTY) ||
         test_literal_equal(
             (shell_dep_scalar_literal_t){
                 ar->source + ar->starts[0],
                 (uint32_t)(ar->ends[0] - ar->starts[0])},
             (shell_dep_scalar_literal_t){
                 br->source + br->starts[0],
                 (uint32_t)(br->ends[0] - br->starts[0])});
}

/* A fixed solution is a necessary contribution, not a concrete input.
 * Check its complete rendered word with the existing constraint/inverse
 * machinery. Rendering is bounded by the admitted template and width. */
static bool test_equation_possible(const shell_test_abstract_constraint_t *c,
                                   const shell_test_word_equation_t *eq) {
  size_t middle = c->repeat.count * eq->width + c->repeat.gap_bytes;
  size_t length = middle + c->prefix.value_len + c->suffix.value_len;
  if ((test_constraint_nonempty_middle(c) && !middle) ||
      (test_constraint_empty_middle(c) && middle) ||
      (c->projected_affix && c->projected_affix->min_bytes > length))
    return false;
  if (eq->kind != SHELL_TEST_EQUATION_FIXED)
    return true;
  char bytes[SHELL_TEST_REPEAT_SOURCE_BYTES +
             SHELL_TEST_REPEAT_LIMIT * SHELL_TEST_INVERSE_BYTES];
  if (length > sizeof(bytes) || !shell_source_work_charge(length + 1u))
    return true;
  size_t at = 0;
  for (unsigned i = 0; i <= c->repeat.count; ++i) {
    shell_dep_scalar_literal_t slot =
        test_equation_slot(&c->repeat, c->prefix, c->suffix, i);
    if (slot.value_len) {
      memcpy(bytes + at, slot.value, slot.value_len);
      at += slot.value_len;
    }
    if (i < c->repeat.count && eq->width) {
      memcpy(bytes + at, eq->bytes, eq->width);
      at += eq->width;
    }
  }
  return shell_test_abstract_may_equal_literal(c, bytes, at);
}

static unsigned
test_equation_relation(const shell_test_abstract_constraint_t *a,
                       const shell_test_abstract_constraint_t *b) {
  if (!test_equation_same_contribution(a, b))
    return SHELL_TEST_TRUE | SHELL_TEST_FALSE;
  shell_test_word_equation_t eq;
  shell_test_word_equation(&a->repeat, a->prefix, a->suffix, &b->repeat,
                           b->prefix, b->suffix, &eq);
  if (eq.kind == SHELL_TEST_EQUATION_IDENTICAL)
    return SHELL_TEST_TRUE;
  if (eq.kind == SHELL_TEST_EQUATION_DISJOINT ||
      ((eq.kind == SHELL_TEST_EQUATION_FIXED ||
        eq.kind == SHELL_TEST_EQUATION_WIDTH) &&
       (!test_equation_possible(a, &eq) || !test_equation_possible(b, &eq))))
    return SHELL_TEST_FALSE;
  return SHELL_TEST_TRUE | SHELL_TEST_FALSE;
}

/* Ordered cells are proof domains, never substituted argv or ENV bytes.
 * Within one non-singleton cell, ranks enumerate all weak orders of the
 * participating magnitudes. Distinct cells are already ordered. */
#define TEST_LENGTH_AXES 3u
#define TEST_LENGTH_CUTS (SHELL_DEP_MAX_TOKENS + 2 * TEST_LENGTH_AXES + 1)
#define TEST_LENGTH_CELLS (2 * TEST_LENGTH_CUTS - 1)
#define TEST_LENGTH_VISITS 512u
typedef struct {
  intmax_t low, high;
  unsigned rank;
} test_length_cell_t;
typedef struct {
  unsigned axis_of[SHELL_DEP_MAX_TOKENS]; /* 1-based, zero means unrefined. */
  test_length_cell_t selected[TEST_LENGTH_AXES];
} test_length_order_t;

static const test_length_cell_t *
test_length_selected(const test_length_order_t *order, unsigned word) {
  return order && order->axis_of[word]
             ? &order->selected[order->axis_of[word] - 1]
             : NULL;
}

static void test_length_narrow(test_integer_range_t *r,
                               const test_length_cell_t *c) {
  if (c && r->sign) {
    r->low = r->sign > 0 ? c->low : -c->high;
    r->high = r->sign > 0 ? c->high : -c->low;
  }
}

/* A string comparison with a single canonical length and literal affixes
 * can match at most one magnitude. Check the source-independent bytes of
 * the known operand, not a decimal spelling synthesized from a rank. */
static bool
test_length_literal_target(const shell_test_abstract_constraint_t *c,
                           const shell_test_value_t *v, intmax_t *target) {
  intmax_t low, high;
  if (!v->known || !test_length_magnitude(c, &low, &high) ||
      c->prefix.value_len > v->value_length ||
      c->suffix.value_len >= v->value_length - c->prefix.value_len ||
      !shell_source_work_charge(v->value_length) ||
      !test_span_equal(c->prefix.value, v->value, c->prefix.value_len) ||
      !test_span_equal(c->suffix.value,
                       v->value + v->value_length - c->suffix.value_len,
                       c->suffix.value_len))
    return false;
  size_t length = v->value_length - c->prefix.value_len - c->suffix.value_len;
  const char *bytes = v->value + c->prefix.value_len;
  if (bytes[0] == '0' && length != 1)
    return false;
  shell_test_number_t number = {0};
  for (size_t i = 0; i < length; ++i) {
    if (!shell_ascii_digit((unsigned char)bytes[i]))
      return false;
    shell_test_number_byte(&number, (unsigned char)bytes[i]);
  }
  if (number.invalid)
    return false;
  *target = (intmax_t)number.magnitude;
  return true;
}

static bool
test_length_same_affixes(const shell_test_abstract_constraint_t *a,
                         const shell_test_abstract_constraint_t *b) {
  return test_literal_equal(a->prefix, b->prefix) &&
         test_literal_equal(a->suffix, b->suffix);
}

static unsigned test_length_cell_equality(const test_length_cell_t *a,
                                          const test_length_cell_t *b) {
  if (a->low != b->low || a->high != b->high || a->rank != b->rank)
    return SHELL_TEST_FALSE;
  return SHELL_TEST_TRUE;
}

/* Only consume the selected domains for a string equality whose result
 * is completely determined by the canonical length(s). Other string
 * predicates keep their existing conservative outcome sets. */
static unsigned test_length_string_relation(
    const shell_test_value_t *a, const shell_test_value_t *b,
    const shell_test_abstract_constraint_t *ca,
    const shell_test_abstract_constraint_t *cb, const test_length_cell_t *ac,
    const test_length_cell_t *bc) {
  if (ac && bc && test_length_same_affixes(ca, cb))
    return test_length_cell_equality(ac, bc);
  intmax_t target;
  const test_length_cell_t *cell = ac ? ac : bc;
  if (!cell || !test_length_literal_target(ac ? ca : cb, ac ? b : a, &target))
    return SHELL_TEST_FALSE | SHELL_TEST_TRUE;
  if (target < cell->low || target > cell->high)
    return SHELL_TEST_FALSE;
  if (cell->low == cell->high)
    return SHELL_TEST_TRUE;
  return SHELL_TEST_FALSE | SHELL_TEST_TRUE;
}

/* Use interval order only for independently established valid integers.
 * Two views of the same stable length with the same sign are correlated,
 * even when their literal padding differs. No concrete witness is needed. */
static unsigned test_numeric_range_relation(
    shell_numeric_comparison_t comparison, const shell_test_value_t *a,
    const shell_test_value_t *b, const shell_test_abstract_constraint_t *ca,
    const shell_test_abstract_constraint_t *cb, const test_length_cell_t *ac,
    const test_length_cell_t *bc) {
  test_integer_range_t ar = {a->integer, a->integer, 0};
  test_integer_range_t br = {b->integer, b->integer, 0};
  if ((!a->known && !test_length_range(ca, &ar)) ||
      (!b->known && !test_length_range(cb, &br)))
    return SHELL_TEST_FALSE | SHELL_TEST_TRUE | SHELL_TEST_ERROR_RESULT;
  if (ar.sign && ar.sign == br.sign && test_constraint_same_scalar(ca, cb))
    return shell_numeric_compare(comparison, 0, 0) ? SHELL_TEST_TRUE
                                                   : SHELL_TEST_FALSE;
  if (ac && bc && ar.sign && ar.sign == br.sign && ac->low == bc->low &&
      ac->high == bc->high)
    return shell_numeric_compare(comparison, (intmax_t)ac->rank * ar.sign,
                                 (intmax_t)bc->rank * br.sign)
               ? SHELL_TEST_TRUE
               : SHELL_TEST_FALSE;
  test_length_narrow(&ar, ac);
  test_length_narrow(&br, bc);
  if (comparison == SHELL_NUMERIC_EQUAL ||
      comparison == SHELL_NUMERIC_NOT_EQUAL) {
    unsigned equal = ar.high < br.low || br.high < ar.low ? SHELL_TEST_FALSE
                     : ar.low == ar.high && br.low == br.high
                         ? SHELL_TEST_TRUE
                         : SHELL_TEST_FALSE | SHELL_TEST_TRUE;
    return comparison == SHELL_NUMERIC_EQUAL
               ? equal
               : ((equal & SHELL_TEST_FALSE) << 1) |
                     ((equal & SHELL_TEST_TRUE) >> 1);
  }
  /* Monotone ordered comparisons attain their extrema at opposite corners. */
  bool first = shell_numeric_compare(comparison, ar.low, br.high);
  bool last = shell_numeric_compare(comparison, ar.high, br.low);
  return first == last ? (first ? SHELL_TEST_TRUE : SHELL_TEST_FALSE)
                       : SHELL_TEST_FALSE | SHELL_TEST_TRUE;
}

/* Only TEST_PRESENT uses lookup and context. Both may be NULL when the
 * caller has excluded that operation, as in literal return analysis. */
static SHELL_NONNULL(1, 4) unsigned evaluate(
    const shell_test_program_t *p, shell_test_lookup_t lookup, void *context,
    unsigned *results, uint64_t nonempty,
    const shell_test_abstract_constraint_t *constraints,
    const test_length_order_t *order) {
  if (shell_source_resource_error() != SHELL_OK)
    return SHELL_TEST_ERROR_RESULT;
  for (unsigned i = 0; i < p->count; ++i) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return SHELL_TEST_ERROR_RESULT;
    shell_test_node_t n = p->nodes[i];
    unsigned result = 0;
    const shell_test_value_t *a =
        n.operation >= TEST_NONEMPTY && n.operation <= TEST_TERMINAL
            ? &p->words[n.left]
            : NULL;
    switch (n.operation) {
    case TEST_OPTION_TRUE:
    case TEST_TRUE:
      result = SHELL_TEST_TRUE;
      break;
    case TEST_OPTION_FALSE:
    case TEST_FALSE:
      result = SHELL_TEST_FALSE;
      break;
    case TEST_NONEMPTY:
    case TEST_EMPTY:
      result = !a->known && !(nonempty & (UINT64_C(1) << n.left)) ? 3u
               : ((!a->known || a->value_length != 0) ==
                  (n.operation == TEST_NONEMPTY))
                   ? SHELL_TEST_TRUE
                   : SHELL_TEST_FALSE;
      if (!a->known && constraints && constraints[n.left].scalar_states &&
          !(nonempty & (UINT64_C(1) << n.left))) {
        const shell_test_abstract_constraint_t *c = &constraints[n.left];
        result = 0;
        if (c->scalar_states & c->maybe_nonempty_states)
          result |= SHELL_TEST_TRUE;
        if (c->scalar_states & ~c->surely_nonempty_states)
          result |= SHELL_TEST_FALSE;
        if (n.operation == TEST_EMPTY)
          result = ((result & SHELL_TEST_TRUE) >> 1) |
                   ((result & SHELL_TEST_FALSE) << 1);
      }
      break;
    case TEST_EQUAL:
    case TEST_NOT_EQUAL: {
      const shell_test_value_t *b = &p->words[n.right];
      uint64_t operands = (UINT64_C(1) << n.left) | (UINT64_C(1) << n.right);
      bool equal =
          a->known && b->known && a->value_length == b->value_length &&
          (p->span_equal && (p->immutable_words & operands) == operands
               ? p->span_equal(a->value, b->value, a->value_length,
                               p->span_equal_context)
               : shell_test_span_equal(a->value, b->value, a->value_length));
      if (shell_source_work_exhausted())
        return SHELL_TEST_ERROR_RESULT;
      bool unequal_empty = ((nonempty & (UINT64_C(1) << n.left)) && b->known &&
                            !b->value_length) ||
                           ((nonempty & (UINT64_C(1) << n.right)) && a->known &&
                            !a->value_length);
      /* Relational proofs never supply concrete operand bytes. */
      bool same = false, excluded = false;
      if (constraints) {
        const shell_test_abstract_constraint_t *ca = &constraints[n.left];
        const shell_test_abstract_constraint_t *cb = &constraints[n.right];
        if (!a->known && !b->known) {
          same = test_constraint_same(ca, cb);
          excluded = test_constraint_conflict(ca, cb) ||
                     (test_constraint_same_middle(ca, cb) &&
                      (size_t)ca->prefix.value_len + ca->suffix.value_len !=
                          (size_t)cb->prefix.value_len + cb->suffix.value_len);
          if (!same && !excluded) {
            unsigned relation = test_equation_relation(ca, cb);
            same = relation == SHELL_TEST_TRUE;
            excluded = relation == SHELL_TEST_FALSE;
          }
          if (!same && !excluded) {
            unsigned finite = test_finite_relation(ca, cb);
            same = finite == SHELL_TEST_TRUE;
            excluded = finite == SHELL_TEST_FALSE;
          }
        } else if (!a->known && b->known) {
          excluded = !test_constraint_may_equal(ca, b);
          unsigned choices = ca->finite ? test_selector_outcomes(ca) : 0;
          same = !excluded &&
                 (test_constraint_empty_middle(ca) ||
                  choices == SHELL_TEST_TRUE || choices == SHELL_TEST_FALSE);
        } else if (a->known && !b->known) {
          excluded = !test_constraint_may_equal(cb, a);
          unsigned choices = cb->finite ? test_selector_outcomes(cb) : 0;
          same = !excluded &&
                 (test_constraint_empty_middle(cb) ||
                  choices == SHELL_TEST_TRUE || choices == SHELL_TEST_FALSE);
        }
        if (order && !same && !excluded) {
          unsigned relation = test_length_string_relation(
              a, b, ca, cb, test_length_selected(order, n.left),
              test_length_selected(order, n.right));
          same = relation == SHELL_TEST_TRUE;
          excluded = relation == SHELL_TEST_FALSE;
        }
        if (shell_source_work_exhausted())
          return SHELL_TEST_ERROR_RESULT;
      }
      result =
          same
              ? (n.operation == TEST_EQUAL ? SHELL_TEST_TRUE : SHELL_TEST_FALSE)
          : unequal_empty || excluded
              ? (n.operation == TEST_EQUAL ? SHELL_TEST_FALSE : SHELL_TEST_TRUE)
          : !a->known || !b->known               ? 3u
          : equal == (n.operation == TEST_EQUAL) ? SHELL_TEST_TRUE
                                                 : SHELL_TEST_FALSE;
      break;
    }
    case TEST_STRICT_ORDER: {
      const shell_test_value_t *b = &p->words[n.right];
      /* A counted test may use byte order or locale collation. Identical
       * valid text has neither strict order in either interpretation. */
      bool identical =
          a->known && b->known && a->value_length == b->value_length &&
          shell_test_span_equal(a->value, b->value, a->value_length) &&
          shell_scalar_valid_literal_utf8(a->value, a->value_length);
      result =
          identical ? SHELL_TEST_FALSE : SHELL_TEST_FALSE | SHELL_TEST_TRUE;
      break;
    }
    case TEST_POSITIONAL:
      result = shell_test_positional_status(a->integer);
      break;
    case TEST_PRESENT: {
      bool name = a->known && shell_word_scalar_name(a->value, a->value_length);
      if (shell_source_resource_error() != SHELL_OK)
        return SHELL_TEST_ERROR_RESULT;
      result = name ? lookup(a->value, a->value_length, context) : 3u;
      break;
    }
#define FILE_EVALUATE(kind, name, ordinal, spelling, alias)                    \
  case TEST_FILE_##kind:
      SHELL_FILE_PREDICATES(FILE_EVALUATE)
#undef FILE_EVALUATE
      result = a->known && !a->value_length ? SHELL_TEST_FALSE : 3u;
      break;
    case TEST_TERMINAL:
      result = !a->known    ? 7u
               : !a->number ? SHELL_TEST_ERROR_RESULT
               : a->integer < 0 || a->integer > INT_MAX ? SHELL_TEST_FALSE
                                                        : 3u;
      break;
    case TEST_OPTION_QUERY:
    case TEST_OPAQUE:
      result = 3u;
      break;
    case TEST_FILE_NEWER:
    case TEST_FILE_OLDER:
    case TEST_FILE_SAME: {
      bool empty_left = a->known && !a->value_length;
      const shell_test_value_t *b = &p->words[n.right];
      bool empty_right = b->known && !b->value_length;
      bool known_false = n.operation == TEST_FILE_SAME
                             ? empty_left || empty_right
                         : n.operation == TEST_FILE_NEWER ? empty_left
                                                          : empty_right;
      result = known_false ? SHELL_TEST_FALSE : 3u;
      break;
    }
#define NUMERIC_EVALUATE(kind, spelling) case TEST_NUMERIC_##kind:
      SHELL_NUMERIC_COMPARISONS(NUMERIC_EVALUATE)
#undef NUMERIC_EVALUATE
      {
        const shell_test_value_t *b = &p->words[n.right];
        if ((a->known && !a->number) || (b->known && !b->number))
          result = SHELL_TEST_ERROR_RESULT;
        else {
          shell_numeric_comparison_t comparison =
              (shell_numeric_comparison_t)(SHELL_NUMERIC_EQUAL + n.operation -
                                           TEST_NUMERIC_EQUAL);
          if (a->known && b->known)
            result = shell_numeric_compare(comparison, a->integer, b->integer)
                         ? SHELL_TEST_TRUE
                         : SHELL_TEST_FALSE;
          else if (constraints)
            result = test_numeric_range_relation(
                comparison, a, b, &constraints[n.left], &constraints[n.right],
                test_length_selected(order, n.left),
                test_length_selected(order, n.right));
          else
            result =
                SHELL_TEST_FALSE | SHELL_TEST_TRUE | SHELL_TEST_ERROR_RESULT;
        }
        break;
      }
    case TEST_OPAQUE_ERROR:
      result = 7u;
      break;
    case TEST_ERROR:
      result = SHELL_TEST_ERROR_RESULT;
      break;
    case TEST_NOT:
      result = ((results[n.left] & 1u) << 1) | ((results[n.left] & 2u) >> 1) |
               (results[n.left] & SHELL_TEST_ERROR_RESULT);
      break;
    case TEST_AND:
    case TEST_OR: {
      unsigned left = results[n.left], right = results[n.right];
      result = left & SHELL_TEST_ERROR_RESULT;
      if (left & 3u) {
        result |= right & SHELL_TEST_ERROR_RESULT;
        for (unsigned l = 1; l <= 2; ++l)
          for (unsigned r = 1; r <= 2; ++r)
            if ((left & l) && (right & r)) {
              bool truth =
                  n.operation == TEST_AND ? l == 2 && r == 2 : l == 2 || r == 2;
              result |= truth ? SHELL_TEST_TRUE : SHELL_TEST_FALSE;
            }
      }
      break;
    }
    }
    if (shell_source_resource_error() != SHELL_OK)
      return SHELL_TEST_ERROR_RESULT;
    results[i] = result;
  }
  return p->proven_error ? SHELL_TEST_ERROR_RESULT : results[p->root];
}

void shell_test_forget_condition_presence(shell_test_program_t *program) {
  for (unsigned i = 0; i < program->count; ++i)
    if (program->nodes[i].operation == TEST_PRESENT)
      program->nodes[i].operation = TEST_OPAQUE;
}

/* A counted shortcut inside a general group can interpret a connector or
 * parenthesis-looking data word differently from the outer grammar. Do not
 * use such an ambiguous parse to prove exact SAIR reachability. This is a
 * conservative restriction on the new static slice, not source admission. */
static bool pure_scalar_data(const shell_test_value_t *word) {
  return word->known &&
         !shell_test_static_roles(word->value, word->value_length);
}

static bool pure_scalar_program(const shell_test_program_t *program,
                                uint64_t abstract, uint64_t numeric) {
  if (shell_source_resource_error() != SHELL_OK || program->uncertain ||
      program->proven_error)
    return false;
  uint64_t used = 0;
  for (uint16_t i = 0; i < program->count; ++i) {
    shell_test_node_t n = program->nodes[i];
    switch (n.operation) {
    case TEST_PRESENT:
      if (!program->words[n.left].known ||
          !shell_word_scalar_name(program->words[n.left].value,
                                  program->words[n.left].value_length))
        return false;
      break;
    case TEST_NONEMPTY:
    case TEST_EMPTY: {
      uint64_t bit = UINT64_C(1) << n.left;
      if (abstract & bit)
        used |= bit;
      else if (!pure_scalar_data(&program->words[n.left]))
        return false;
      break;
    }
    case TEST_EQUAL:
    case TEST_NOT_EQUAL: {
      uint16_t operands[] = {n.left, n.right};
      for (unsigned j = 0; j < 2; ++j) {
        uint64_t bit = UINT64_C(1) << operands[j];
        if (abstract & bit)
          used |= bit;
        else if (!pure_scalar_data(&program->words[operands[j]]))
          return false;
      }
      break;
    }
#define SCALAR_NUMERIC(kind, spelling) case TEST_NUMERIC_##kind:
      SHELL_NUMERIC_COMPARISONS(SCALAR_NUMERIC)
#undef SCALAR_NUMERIC
      {
        uint16_t operands[] = {n.left, n.right};
        for (unsigned j = 0; j < 2; ++j) {
          uint64_t bit = UINT64_C(1) << operands[j];
          if (abstract & bit) {
            if (!(numeric & bit))
              return false;
            used |= bit;
          } else if (!pure_scalar_data(&program->words[operands[j]]))
            return false;
        }
        break;
      }
    case TEST_FALSE:
    case TEST_TRUE:
    case TEST_NOT:
    case TEST_AND:
    case TEST_OR:
      break;
    default:
      return false;
    }
  }
  return used == abstract && shell_source_resource_error() == SHELL_OK;
}

uint64_t shell_test_numeric_operand_mask(const shell_test_program_t *program) {
  uint64_t mask = 0;
  for (uint16_t i = 0; i < program->count; ++i) {
    const shell_test_node_t *node = &program->nodes[i];
    if (node->operation >= TEST_NUMERIC_EQUAL &&
        node->operation <= TEST_NUMERIC_GREATER_EQUAL)
      mask |= (UINT64_C(1) << node->left) | (UINT64_C(1) << node->right);
  }
  return mask;
}

bool shell_test_is_pure_scalar(const shell_test_program_t *program) {
  return pure_scalar_program(program, 0, 0);
}

/* Presence leaves in an admitted predicate read the same stable scalar state.
 * Ordinary graph evaluation has a different state contract; this bounded
 * refinement is deliberately private to SAIR. A finite selector of that same
 * name shares the selected category. */
#define TEST_SCALAR_STATE_AXES 3u
typedef struct {
  shell_dep_scalar_literal_t name;
  unsigned states, selected;
} test_scalar_state_axis_t;

typedef struct {
  shell_test_lookup_t lookup;
  void *context;
  test_scalar_state_axis_t axes[TEST_SCALAR_STATE_AXES];
  unsigned count;
  bool overflow;
} test_correlated_state_t;

static unsigned test_correlated_state_axis(test_correlated_state_t *state,
                                           shell_dep_scalar_literal_t name,
                                           unsigned states) {
  if (state->overflow)
    return 0;
  for (unsigned i = 0; i < state->count; ++i)
    if (test_literal_equal(name, state->axes[i].name)) {
      state->axes[i].states &= states;
      return i + 1;
    }
  if (state->count == TEST_SCALAR_STATE_AXES) {
    state->overflow = true;
    return 0;
  }
  unsigned index = state->count++;
  state->axes[index] = (test_scalar_state_axis_t){name, states, 0};
  return index + 1;
}

static void test_correlated_state_collect(const char *name, size_t length,
                                          void *context) {
  test_correlated_state_t *state = context;
  if (shell_source_resource_error() != SHELL_OK)
    return;
  unsigned presence = state->lookup(name, length, state->context);
  if (shell_source_resource_error() == SHELL_OK &&
      presence == (SHELL_TEST_FALSE | SHELL_TEST_TRUE))
    test_correlated_state_axis(
        state, (shell_dep_scalar_literal_t){name, (uint32_t)length},
        SHELL_TEST_SCALAR_ANY);
}

static unsigned test_correlated_state_lookup(const char *name, size_t length,
                                             void *context) {
  test_correlated_state_t *state = context;
  for (unsigned i = 0; i < state->count; ++i)
    if (test_literal_equal((shell_dep_scalar_literal_t){name, (uint32_t)length},
                           state->axes[i].name))
      return state->axes[i].selected == SHELL_TEST_SCALAR_ABSENT
                 ? SHELL_TEST_FALSE
                 : SHELL_TEST_TRUE;
  if (shell_source_resource_error() != SHELL_OK)
    return SHELL_TEST_ERROR_RESULT;
  return state->lookup(name, length, state->context);
}

/* Add a magnitude cut point in sorted order. Equal cuts need no new cell. */
static bool test_length_cut(intmax_t *cuts, unsigned *count, intmax_t value) {
  unsigned i = 0, end = *count;
  while (i < end) {
    if (!shell_source_work_charge(1))
      return false;
    unsigned mid = i + (end - i) / 2u;
    if (cuts[mid] < value)
      i = mid + 1u;
    else
      end = mid;
  }
  if (i < *count && cuts[i] == value)
    return true;
  if (*count == TEST_LENGTH_CUTS || !shell_source_work_charge(*count - i + 1))
    return false;
  memmove(cuts + i + 1, cuts + i, (*count - i) * sizeof(*cuts));
  cuts[i] = value;
  ++*count;
  return true;
}

/* Partition all participating lengths at the exact comparison magnitudes
 * and the endpoints of their admitted ranges. Each cell has the same
 * relationship to every concrete threshold. Within a shared cell, enumerate
 * up to one rank per independent scalar, respecting its finite cardinality.
 * Any feasible assignment has a corresponding tuple and weak order. The
 * extra (possibly infeasible) tuples are an overapproximation, never a proof
 * by representative input or by treating unresolved bytes as concrete. */
static unsigned test_evaluate_length_order(
    const shell_test_program_t *p, shell_test_lookup_t lookup, void *context,
    unsigned *results, uint64_t nonempty,
    const shell_test_abstract_constraint_t *constraints, unsigned initial) {
  if (!constraints || initial != (SHELL_TEST_FALSE | SHELL_TEST_TRUE))
    return initial;
  test_length_order_t order = {0};
  test_length_cell_t ranges[TEST_LENGTH_AXES];
  shell_dep_scalar_literal_t names[TEST_LENGTH_AXES];
  unsigned axes = 0, nc = 0, comparisons = 0;
  intmax_t cuts[TEST_LENGTH_CUTS];
  if (!test_length_cut(cuts, &nc, 0))
    return initial;
  for (unsigned i = 0; i < p->count; ++i) {
    const shell_test_node_t *n = &p->nodes[i];
    bool numeric = n->operation >= TEST_NUMERIC_EQUAL &&
                   n->operation <= TEST_NUMERIC_GREATER_EQUAL;
    bool string = n->operation == TEST_EQUAL || n->operation == TEST_NOT_EQUAL;
    if (!numeric && !string)
      continue;
    unsigned operands[] = {n->left, n->right};
    bool has_length = false;
    for (unsigned j = 0; j < 2; ++j) {
      unsigned w = operands[j];
      const shell_test_value_t *v = &p->words[w];
      const shell_test_abstract_constraint_t *c = &constraints[w];
      if (v->known) {
        if (numeric && !v->number)
          return initial;
        if (numeric && v->integer != INTMAX_MIN &&
            !test_length_cut(cuts, &nc,
                             v->integer < 0 ? -v->integer : v->integer))
          return initial;
        continue;
      }
      intmax_t low, high;
      test_integer_range_t signed_range;
      if (!test_length_magnitude(c, &low, &high) ||
          (numeric && !test_length_range(c, &signed_range))) {
        if (numeric)
          return initial;
        continue;
      }
      has_length = true;
      unsigned axis = 0;
      while (axis < axes && !test_literal_equal(names[axis], c->scalar_name))
        ++axis;
      if (axis == axes) {
        if (axes == TEST_LENGTH_AXES)
          return initial;
        names[axes] = c->scalar_name;
        ranges[axes++] = (test_length_cell_t){low, high, 0};
      } else {
        if (low > ranges[axis].low)
          ranges[axis].low = low;
        if (high < ranges[axis].high)
          ranges[axis].high = high;
        if (ranges[axis].low > ranges[axis].high)
          return initial;
      }
      order.axis_of[w] = axis + 1;
      intmax_t target;
      if (string &&
          test_length_literal_target(c, &p->words[operands[1 - j]], &target) &&
          !test_length_cut(cuts, &nc, target))
        return initial;
    }
    comparisons += has_length;
  }
  /* A single comparison has already received the interval proof. */
  if (!axes || comparisons < 2 || shell_source_resource_error() != SHELL_OK)
    return initial;
  for (unsigned i = 0; i < axes; ++i)
    if (!test_length_cut(cuts, &nc, ranges[i].low) ||
        !test_length_cut(cuts, &nc, ranges[i].high))
      return initial;
  test_length_cell_t cells[TEST_LENGTH_CELLS];
  unsigned count = 0;
  for (unsigned i = 0; i < nc; ++i) {
    if (i && cuts[i] - cuts[i - 1] > 1)
      cells[count++] = (test_length_cell_t){cuts[i - 1] + 1, cuts[i] - 1, 0};
    cells[count++] = (test_length_cell_t){cuts[i], cuts[i], 0};
  }
  /* Each axis enumerates its own feasible cell/rank pairs. Include at most
   * `axes` ranks in a cell, or its actual cardinality when smaller. */
  struct {
    uint16_t cell;
    uint8_t rank;
  } choices[TEST_LENGTH_AXES][TEST_LENGTH_CELLS * TEST_LENGTH_AXES];
  unsigned counts[TEST_LENGTH_AXES] = {0};
  unsigned visits = 1;
  for (unsigned a = 0; a < axes; ++a) {
    /* Both cell endpoints increase monotonically; covered cells form one
     * contiguous interval. */
    unsigned first = 0, end = count;
    while (first < end) {
      if (!shell_source_work_charge(1))
        return initial;
      unsigned mid = first + (end - first) / 2u;
      if (cells[mid].low < ranges[a].low)
        first = mid + 1u;
      else
        end = mid;
    }
    for (unsigned i = first; i < count && cells[i].high <= ranges[a].high;
         ++i) {
      if (!shell_source_work_charge(1))
        return initial;
      intmax_t span = cells[i].high - cells[i].low;
      unsigned ranks = span >= (intmax_t)axes - 1 ? axes : (unsigned)span + 1;
      for (unsigned r = 0; r < ranks; ++r) {
        unsigned at = counts[a]++;
        choices[a][at].cell = (uint16_t)i;
        choices[a][at].rank = (uint8_t)r;
      }
    }
    if (!counts[a] || counts[a] > TEST_LENGTH_VISITS / visits)
      return initial;
    visits *= counts[a];
  }
  unsigned outcomes = 0;
  unsigned ranks[TEST_LENGTH_AXES] = {0};
  for (unsigned v = 0; v < visits; ++v) {
    if (!shell_source_work_charge(p->count + axes))
      return SHELL_TEST_ERROR_RESULT;
    for (unsigned a = 0; a < axes; ++a) {
      unsigned selected = ranks[a];
      order.selected[a] = cells[choices[a][selected].cell];
      order.selected[a].rank = choices[a][selected].rank;
    }
    outcomes |=
        evaluate(p, lookup, context, results, nonempty, constraints, &order);
    if (shell_source_resource_error() != SHELL_OK)
      return SHELL_TEST_ERROR_RESULT;
    if (outcomes != SHELL_TEST_TRUE && outcomes != SHELL_TEST_FALSE)
      return initial; /* No universal Boolean proof. */
    /* Advance in the original mixed-radix order, least axis first. */
    for (unsigned a = 0; a < axes; ++a) {
      if (++ranks[a] < counts[a])
        break;
      ranks[a] = 0;
    }
  }
  return outcomes ? outcomes : initial;
}

static unsigned test_evaluate_correlated_states(
    const shell_test_program_t *program, uint64_t nonempty,
    const shell_test_abstract_constraint_t *constraints,
    const shell_test_category_values_t *projections, shell_test_lookup_t lookup,
    void *context, bool utf8) {
  unsigned results[SHELL_DEP_MAX_TOKENS * 2 + 2];
  unsigned initial =
      evaluate(program, lookup, context, results, nonempty, constraints, NULL);
  if (initial == SHELL_TEST_TRUE || initial == SHELL_TEST_FALSE ||
      initial == SHELL_TEST_ERROR_RESULT)
    return initial;
  test_correlated_state_t state = {.lookup = lookup, .context = context};
  shell_test_observe_presence(program, test_correlated_state_collect, &state);
  if (shell_source_resource_error() != SHELL_OK)
    return SHELL_TEST_ERROR_RESULT;
  /* Associate category-dependent operands with their scalar, even when
   * there is no explicit -v predicate. All choices remain abstract; a
   * selected category is not a representative string. */
  bool project_words = false;
  unsigned axis_of[SHELL_DEP_MAX_TOKENS] = {0};
  unsigned grid_axis[SHELL_DEP_MAX_TOKENS][SHELL_TEST_CATEGORY_VALUE_AXES] = {
      0};
  if (constraints)
    for (unsigned w = 0; w < program->word_count; ++w) {
      const shell_test_abstract_constraint_t *c = &constraints[w];
      if (c->scalar_states)
        axis_of[w] = test_correlated_state_axis(&state, c->scalar_name,
                                                c->scalar_states);
      const shell_test_category_values_t *v = &projections[w];
      project_words |= !program->words[w].known && v->axis_count != 0;
      for (unsigned i = 0; i < v->axis_count; ++i)
        grid_axis[w][i] =
            test_correlated_state_axis(&state, v->names[i], v->categories[i]);
    }
  if (shell_source_resource_error() != SHELL_OK)
    return SHELL_TEST_ERROR_RESULT;
  if (state.overflow || !state.count)
    return initial;
  shell_test_abstract_constraint_t refined[SHELL_DEP_MAX_TOKENS];
  bool refined_initialized = false;
  unsigned outcomes = 0, stride = 1, domain = 1;
  for (unsigned i = 0; i < state.count; ++i) {
    unsigned categories = state.axes[i].states;
    domain = ((categories & 1u) ? domain : 0u) |
             ((categories & 2u) ? domain << stride : 0u) |
             ((categories & 4u) ? domain << (2u * stride) : 0u);
    stride *= 3u;
  }
  /* Enumerate only feasible tuples in the original ascending rank order. */
  for (unsigned pending = domain; pending; pending &= pending - 1u) {
    unsigned rank = (unsigned)shell_ctz32(pending);
    for (unsigned i = 0; i < state.count; ++i) {
      state.axes[i].selected = 1u << (rank % 3u);
      rank /= 3u;
    }
    if (!shell_source_work_charge(program->count))
      return SHELL_TEST_ERROR_RESULT;
    shell_test_value_t words[SHELL_DEP_MAX_TOKENS];
    shell_test_program_t selected_program = *program;
    uint64_t selected_nonempty = nonempty;
    if (constraints) {
      if (!refined_initialized) {
        memcpy(refined, constraints, program->word_count * sizeof(*refined));
        refined_initialized = true;
      }
      if (project_words) {
        memcpy(words, program->words, program->word_count * sizeof(*words));
        selected_program.words = words;
      }
      for (unsigned w = 0; w < program->word_count; ++w) {
        if (axis_of[w]) {
          /* These are the only constraint fields derived from the tuple. */
          refined[w].decimal_nonzero = constraints[w].decimal_nonzero;
          refined[w].scalar_states = state.axes[axis_of[w] - 1].selected;
          if (refined[w].finite)
            refined[w].finite_states = refined[w].scalar_states;
          if (refined[w].transform == 'L' &&
              refined[w].scalar_states == SHELL_TEST_SCALAR_NONEMPTY)
            refined[w].decimal_nonzero = true;
        }
        const shell_test_category_values_t *v = &projections[w];
        if (!program->words[w].known && v->axis_count) {
          unsigned slot = 0, stride = 1;
          for (unsigned i = 0; i < v->axis_count; ++i) {
            unsigned selected = state.axes[grid_axis[w][i] - 1].selected;
            slot += stride * (selected == SHELL_TEST_SCALAR_ABSENT  ? 0u
                              : selected == SHELL_TEST_SCALAR_EMPTY ? 1u
                                                                    : 2u);
            stride *= 3;
          }
          unsigned output = shell_test_category_slot(v, slot, utf8);
          if ((v->nonempty & (1u << slot)) || v->affixes[output].min_bytes)
            selected_nonempty |= UINT64_C(1) << w;
          refined[w].projected_affix = &v->affixes[output];
          if (shell_test_category_output_exact(v, slot, utf8)) {
            if (!shell_source_work_charge(v->lengths[output]))
              return SHELL_TEST_ERROR_RESULT;
            /* Exact output for this shared tuple and mode, not a witness input.
             */
            if (!shell_test_set_value(&words[w], v->bytes[output],
                                      v->lengths[output]))
              return SHELL_TEST_ERROR_RESULT;
          }
        }
      }
    }
    unsigned selected_outcomes = evaluate(
        &selected_program, test_correlated_state_lookup, &state, results,
        selected_nonempty, constraints ? refined : NULL, NULL);
    outcomes |= test_evaluate_length_order(
        &selected_program, test_correlated_state_lookup, &state, results,
        selected_nonempty, constraints ? refined : NULL, selected_outcomes);
    if (shell_source_resource_error() != SHELL_OK)
      return SHELL_TEST_ERROR_RESULT;
    if (outcomes & SHELL_TEST_ERROR_RESULT || outcomes == 3u)
      return outcomes;
  }
  return outcomes ? outcomes : SHELL_TEST_ERROR_RESULT;
}

unsigned shell_test_evaluate_stable_scalars(const shell_test_program_t *program,
                                            shell_test_lookup_t lookup,
                                            void *context) {
  if (!pure_scalar_program(program, 0, 0))
    return SHELL_TEST_ERROR_RESULT;
  return test_evaluate_correlated_states(program, 0, NULL, NULL, lookup,
                                         context, false);
}

unsigned shell_test_evaluate_abstract(
    const shell_test_program_t *program, uint64_t abstract, uint64_t nonempty,
    const shell_test_abstract_constraint_t *constraints,
    const shell_test_category_values_t *projections, shell_test_lookup_t lookup,
    void *context) {
  if (shell_source_resource_error() != SHELL_OK || !abstract ||
      (nonempty & ~abstract) || (abstract >> program->word_count))
    return SHELL_TEST_ERROR_RESULT;
  /* Numeric operands need either complete category projections or a
   * proved integer range. A nonnumeric output in any feasible category
   * is still an argument error, never a false predicate. */
  uint64_t numeric = 0;
  bool locale_words = false;
  for (uint64_t pending = abstract; pending; pending &= pending - 1) {
    unsigned w = (unsigned)shell_ctz64(pending);
    const shell_test_abstract_constraint_t *c = &constraints[w];
    if (shell_test_category_complete(&projections[w]) ||
        shell_test_abstract_integer(c))
      numeric |= UINT64_C(1) << w;
    locale_words |= c->locale_values || c->length_two_modes ||
                    c->repeat.length_two_modes || projections[w].locale_paired;
  }
  if (!pure_scalar_program(program, abstract, numeric))
    return SHELL_TEST_ERROR_RESULT;
  /* The executor locale is shared by all operands, not an independent
   * per-scalar choice. Use the existing category evaluator under each
   * interpretation; other ENV values remain abstract. */
  if (!locale_words)
    return test_evaluate_correlated_states(program, nonempty, constraints,
                                           projections, lookup, context, false);
  unsigned outcomes = 0;
  for (unsigned mode = 0; mode < 2; ++mode) {
    shell_test_value_t words[SHELL_DEP_MAX_TOKENS];
    char bytes[SHELL_DEP_MAX_TOKENS][SHELL_TEST_CATEGORY_VALUE_BYTES];
    memcpy(words, program->words, program->word_count * sizeof(*words));
    shell_test_program_t selected = *program;
    selected.words = words;
    for (uint64_t pending = abstract; pending; pending &= pending - 1) {
      unsigned w = (unsigned)shell_ctz64(pending);
      size_t length;
      if (shell_test_locale_word(&constraints[w], mode != 0, bytes[w],
                                 &length)) {
        if (!shell_source_work_charge(length))
          return SHELL_TEST_ERROR_RESULT;
        if (!shell_test_set_value(&words[w], bytes[w], length))
          return SHELL_TEST_ERROR_RESULT;
      }
    }
    outcomes |= test_evaluate_correlated_states(&selected, nonempty,
                                                constraints, projections,
                                                lookup, context, mode != 0);
    if (shell_source_resource_error() != SHELL_OK ||
        (outcomes & SHELL_TEST_ERROR_RESULT))
      return SHELL_TEST_ERROR_RESULT;
    if (outcomes == (SHELL_TEST_TRUE | SHELL_TEST_FALSE))
      break;
  }
  return outcomes;
}

unsigned shell_test_evaluate(const shell_test_program_t *program,
                             shell_test_lookup_t lookup, void *context) {
  unsigned results[SHELL_DEP_MAX_TOKENS * 2 + 2];
  return evaluate(program, lookup, context, results, 0, NULL, NULL);
}

/* A unique nonempty metadata primary may be surrounded by negations
 * and Boolean siblings that are neutral on every modeled outcome. All
 * original operations still run; never erase a sibling metadata role.
 * Reuse the per-node truth from the raw-return evaluation. */
static SHELL_NONNULL(1, 2, 3) int8_t
    test_literal_file_polarity(const shell_test_program_t *p,
                               const unsigned *results, bool *multiple) {
  *multiple = false;
  unsigned primary = p->count;
  int8_t kind = 0;
  for (unsigned i = 0; i < p->count; ++i) {
    shell_test_node_t n = p->nodes[i];
    bool unary = n.operation >= TEST_FILE_EXISTS &&
                 n.operation < TEST_FILE_EXISTS + SHELL_FILE_PREDICATE_COUNT;
    bool binary =
        n.operation >= TEST_FILE_NEWER && n.operation <= TEST_FILE_SAME;
    if (!unary && !binary)
      continue;
    if (!p->words[n.left].value_length ||
        (binary && !p->words[n.right].value_length))
      return 0;
    if (kind) {
      *multiple = true;
      return 0;
    }
    primary = i;
    kind = unary ? SHELL_DEP_TEST_FILE_UNARY : SHELL_DEP_TEST_FILE_COMPARISON;
  }
  if (!kind)
    return 0;
  unsigned i = p->root;
  while (i != primary) {
    shell_test_node_t n = p->nodes[i];
    if (n.operation == TEST_NOT) {
      kind = -kind;
      i = n.left;
      continue;
    }
    unsigned neutral = n.operation == TEST_AND  ? SHELL_TEST_TRUE
                       : n.operation == TEST_OR ? SHELL_TEST_FALSE
                                                : 0;
    if (!neutral)
      return 0;
    if (results[n.right] == neutral)
      i = n.left;
    else if (results[n.left] == neutral)
      i = n.right;
    else
      return 0;
  }
  return kind;
}

typedef struct {
  bool observed;
  uint8_t all_true, all_false;
} test_literal_metadata_t;

/* The reference test expression evaluates both operands of -a and -o.
 * Use only a lane in which the Boolean result fixes both child outcomes;
 * unlike a passive conditional, no descriptor setup is part of argv. */
static SHELL_NONNULL(1) int8_t
    test_literal_metadata_group(const shell_test_program_t *p) {
  test_literal_metadata_t facts[SHELL_DEP_MAX_TOKENS * 2 + 2];
  unsigned observed = 0;
  for (uint16_t i = 0; i < p->count; ++i) {
    shell_test_node_t n = p->nodes[i];
    bool unary = n.operation >= TEST_FILE_EXISTS &&
                 n.operation < TEST_FILE_EXISTS + SHELL_FILE_PREDICATE_COUNT;
    bool binary =
        n.operation >= TEST_FILE_NEWER && n.operation <= TEST_FILE_SAME;
    facts[i] = (test_literal_metadata_t){0};
    if (unary || binary) {
      if (!p->words[n.left].value_length ||
          (binary && !p->words[n.right].value_length))
        return 0;
      ++observed;
      facts[i] = (test_literal_metadata_t){
          .observed = true,
          .all_true = SHELL_STATUS_SUCCESS,
          .all_false = SHELL_STATUS_FAILURE,
      };
    } else if (n.operation == TEST_NOT) {
      facts[i] = facts[n.left];
      facts[i].all_true = shell_status_invert(facts[i].all_true);
      facts[i].all_false = shell_status_invert(facts[i].all_false);
    } else if (n.operation == TEST_AND || n.operation == TEST_OR) {
      test_literal_metadata_t left = facts[n.left], right = facts[n.right];
      uint8_t lane =
          n.operation == TEST_AND ? SHELL_STATUS_SUCCESS : SHELL_STATUS_FAILURE;
      facts[i] = (test_literal_metadata_t){
          .observed = left.observed || right.observed,
          .all_true = shell_dep_metadata_joint_lane(
              left.observed, left.all_true, right.observed, right.all_true,
              lane),
          .all_false = shell_dep_metadata_joint_lane(
              left.observed, left.all_false, right.observed, right.all_false,
              lane),
      };
    }
  }
  if (observed < 2)
    return 0;
  test_literal_metadata_t root = facts[p->root];
  int8_t tag = root.all_true ? SHELL_DEP_TEST_FILE_ALL_TRUE
                             : SHELL_DEP_TEST_FILE_ALL_FALSE;
  uint8_t lane = root.all_true ? root.all_true : root.all_false;
  return lane == SHELL_STATUS_SUCCESS   ? tag
         : lane == SHELL_STATUS_FAILURE ? -tag
                                        : 0;
}

static uint8_t test_result_lane(unsigned result) {
  return (result & SHELL_TEST_TRUE ? SHELL_STATUS_SUCCESS : 0u) |
         (result & SHELL_TEST_FALSE ? SHELL_STATUS_FAILURE : 0u);
}

_Static_assert(4u * SHELL_TEST_STATIC_RETURN_WORDS <= 64u,
               "literal test metadata lane width");

static SHELL_NONNULL(1, 2) uint64_t
    test_literal_metadata_lanes(const shell_test_program_t *p,
                                const unsigned *results) {
  uint8_t lanes[2][SHELL_DEP_MAX_TOKENS * 2 + 2] = {{0}};
  lanes[0][p->root] = test_result_lane(results[p->root]) & SHELL_STATUS_SUCCESS;
  lanes[1][p->root] = test_result_lane(results[p->root]) & SHELL_STATUS_FAILURE;
  uint64_t retained = 0;
  for (uint16_t i = p->count; i-- > 0;) {
    shell_test_node_t n = p->nodes[i];
    bool unary = n.operation >= TEST_FILE_EXISTS &&
                 n.operation < TEST_FILE_EXISTS + SHELL_FILE_PREDICATE_COUNT;
    bool binary =
        n.operation >= TEST_FILE_NEWER && n.operation <= TEST_FILE_SAME;
    for (unsigned lane = 0; lane < 2; ++lane) {
      uint8_t allowed = lanes[lane][i];
      if (n.operation == TEST_NOT) {
        lanes[lane][n.left] = shell_status_invert(allowed);
      } else if (n.operation == TEST_AND || n.operation == TEST_OR) {
        uint8_t enter = n.operation == TEST_AND ? SHELL_STATUS_SUCCESS
                                                : SHELL_STATUS_FAILURE;
        shell_metadata_child_lanes(allowed, enter,
                                   test_result_lane(results[n.left]),
                                   test_result_lane(results[n.right]), true,
                                   &lanes[lane][n.left], &lanes[lane][n.right]);
      } else if ((unary || binary) && p->words[n.left].value_length &&
                 (!binary || p->words[n.right].value_length) &&
                 (allowed == SHELL_STATUS_SUCCESS ||
                  allowed == SHELL_STATUS_FAILURE)) {
        retained |= (uint64_t)allowed << (4u * n.left + 2u * lane);
      }
    }
  }
  return retained;
}

static SHELL_NONNULL(1,
                     2) bool test_source_equals(const shell_test_value_t *word,
                                                const char *literal) {
  return word->source &&
         shell_source_word_static_equals(word->source, word->length, literal);
}

/* A quote pair around a bare ordinary identifier still exposes a single
 * contiguous source span. Do not decode arrays, arithmetic subscripts, or
 * compound/dynamic name construction into an ordinary binding proof. */
bool shell_test_static_presence_name(const char **word, size_t *width) {
  if (*word && *width >= 2u && ((*word)[0] == '\'' || (*word)[0] == '"') &&
      (*word)[*width - 1u] == (*word)[0]) {
    ++*word;
    *width -= 2u;
  }
  return *word && *width && shell_word_scalar_name(*word, *width) &&
         shell_builtin_plain_scalar_name(*word, *width);
}

static bool test_presence_shape(const shell_test_value_t *words, size_t count,
                                bool bracket, const char **name, size_t *length,
                                bool *set_on_success, bool positional) {
  if (!count || count > 4u ||
      (bracket && !test_source_equals(&words[count - 1u], "]")))
    return false;
  size_t end = count - bracket;
  unsigned first = end == 3u && test_source_equals(&words[0], "!") ? 1u : 0u;
  if (end != first + 2u || !test_source_equals(&words[first], "-v"))
    return false;
  const char *word = words[first + 1u].source;
  size_t width = words[first + 1u].length;
  if (positional ? (!word || shell_word_static_name_kind(word, width) !=
                                 SHELL_WORD_NAME_POSITIONAL)
                 : !shell_test_static_presence_name(&word, &width))
    return false;
  *name = word;
  *length = width;
  *set_on_success = !first;
  return true;
}

bool shell_test_scalar_presence(const shell_test_value_t *words, size_t count,
                                bool bracket, const char **name, size_t *length,
                                bool *set_on_success) {
  return test_presence_shape(words, count, bracket, name, length,
                             set_on_success, false);
}
bool shell_test_positional_presence(const shell_test_value_t *words,
                                    size_t count, bool bracket,
                                    const char **name, size_t *length,
                                    bool *set_on_success) {
  return test_presence_shape(words, count, bracket, name, length,
                             set_on_success, true);
}

bool shell_test_counted_string_equality_words(const shell_test_value_t *words,
                                              size_t count, bool bracket,
                                              unsigned operands[2],
                                              bool *equal_on_success) {
  if (!count || count > 5u ||
      (bracket && !test_source_equals(&words[count - 1u], "]")))
    return false;
  size_t end = count - bracket;
  unsigned first = end == 4u && test_source_equals(&words[0], "!") ? 1u : 0u;
  if (end != first + 3u)
    return false;
  bool equal = test_source_equals(&words[first + 1u], "=") ||
               test_source_equals(&words[first + 1u], "==");
  if (!equal && !test_source_equals(&words[first + 1u], "!="))
    return false;
  operands[0] = first;
  operands[1] = first + 2u;
  *equal_on_success = equal != !!first;
  return true;
}

bool shell_test_mixed_scalar_references(const shell_test_value_t *words,
                                        const unsigned operands[2],
                                        unsigned *index, const char **name,
                                        size_t *length, bool *positional_left) {
  for (unsigned side = 0; side < 2u; ++side) {
    const shell_test_value_t *position = &words[operands[side]];
    const shell_test_value_t *named = &words[operands[side ^ 1u]];
    if (!position->source || !named->source ||
        !shell_word_quoted_positional_reference(position->source,
                                                position->length, index) ||
        !shell_word_quoted_named_parameter(named->source, named->length, name,
                                           length) ||
        !shell_builtin_plain_scalar_name(*name, *length))
      continue;
    *positional_left = side == 0u;
    return true;
  }
  return false;
}

bool shell_test_positional_pair(const shell_test_value_t *words, size_t count,
                                bool bracket, unsigned indices[2],
                                unsigned operands[2], bool *equal_on_success) {
  if (!shell_test_counted_string_equality_words(words, count, bracket, operands,
                                                equal_on_success))
    return false;
  for (unsigned side = 0; side < 2u; ++side) {
    const shell_test_value_t *word = &words[operands[side]];
    if (!word->source || !shell_word_quoted_positional_reference(
                             word->source, word->length, &indices[side]))
      return false;
  }
  return true;
}

bool shell_test_positional_string(const shell_test_value_t *words, size_t count,
                                  bool bracket, unsigned *index,
                                  unsigned *operand, unsigned *literal,
                                  bool *equal_on_success) {
  if (!count || count > 5u ||
      (bracket && !test_source_equals(&words[count - 1u], "]")))
    return false;
  size_t end = count - bracket;
  unsigned first = end > 1u && test_source_equals(&words[0], "!") ? 1u : 0u;
  size_t arity = end - first;
  if (arity == 1u || arity == 2u) {
    unsigned at = first;
    bool empty = false;
    if (arity == 2u) {
      empty = test_source_equals(&words[first], "-z");
      if (!empty && !test_source_equals(&words[first], "-n"))
        return false;
      ++at;
    }
    if (!words[at].source || !shell_word_quoted_positional_reference(
                                 words[at].source, words[at].length, index))
      return false;
    *operand = at;
    *literal = UINT_MAX;
    *equal_on_success = empty != !!first;
    return true;
  }
  unsigned operands[2];
  if (!shell_test_counted_string_equality_words(words, count, bracket, operands,
                                                equal_on_success))
    return false;
  for (unsigned side = 0; side < 2u; ++side) {
    const shell_test_value_t *word = &words[operands[side]];
    const shell_test_value_t *other = &words[operands[side ^ 1u]];
    size_t width;
    if (word->source && other->source &&
        shell_word_quoted_positional_reference(word->source, word->length,
                                               index) &&
        shell_word_visit_static_argument(other->source, other->length, NULL,
                                         NULL, &width)) {
      *operand = operands[side];
      *literal = operands[side ^ 1u];
      return true;
    }
  }
  return false;
}

bool shell_test_scalar_string_recipe(const shell_test_value_t *words,
                                     size_t count, bool bracket,
                                     shell_test_scalar_string_recipe_t *out) {
  if (!count || count > 5u ||
      (bracket && !test_source_equals(&words[count - 1u], "]")))
    return false;
  size_t end = count - bracket;
  unsigned first = 0u;
  bool invert = false;
  if (end > 1u && test_source_equals(&words[0], "!")) {
    invert = true;
    ++first;
  }
  size_t arity = end - first;
  unsigned selected = first, literal = UINT_MAX;
  bool empty = false, distinguishes_empty = true;
  if (arity == 2u) {
    if (test_source_equals(&words[first], "-z"))
      empty = true;
    else if (!test_source_equals(&words[first], "-n"))
      return false;
    selected = first + 1u;
  } else if (arity == 3u) {
    /* The three-argument shortcut (or four arguments beginning with !)
     * tests string equality, not patterns and not the possibly
     * operator-looking scalar value. A nonempty literal remains a
     * passive test but neither result exclusively establishes emptiness. */
    unsigned operands[2];
    bool equal_on_success;
    if (!shell_test_counted_string_equality_words(words, count, bracket,
                                                  operands, &equal_on_success))
      return false;
    bool equal = equal_on_success != invert;
    const char *name;
    size_t width;
    if (!words[first].source ||
        !shell_word_quoted_named_parameter(words[first].source,
                                           words[first].length, &name, &width))
      selected = first + 2u;
    literal = selected == first ? first + 2u : first;
    size_t bytes;
    if (!words[literal].source ||
        !shell_word_visit_static_argument(
            words[literal].source, words[literal].length, NULL, NULL, &bytes))
      return false;
    distinguishes_empty = !bytes;
    empty = equal;
  } else if (arity != 1u) {
    return false;
  }
  const shell_test_value_t *word = &words[selected];
  const char *name;
  size_t length;
  if (!word->source ||
      !shell_word_quoted_named_parameter(word->source, word->length, &name,
                                         &length) ||
      !shell_wait_result_plain_name(name, length))
    return false;
  *out = (shell_test_scalar_string_recipe_t){
      .operand = selected,
      .literal = literal,
      .match_success = empty != invert,
      .test = {name, length,
               !distinguishes_empty ? SHELL_DEP_RETURN_UNPROVED
               : empty != invert    ? SHELL_DEP_RETURN_SUCCESS
                                    : SHELL_DEP_RETURN_FAILURE}};
  return true;
}

bool shell_test_scalar_affix_witness(const shell_test_value_t *words,
                                     unsigned count, bool bracket,
                                     shell_dep_scalar_equality_witness_t *test,
                                     char *bytes, size_t capacity,
                                     size_t *written, unsigned *operand) {
  unsigned operands[2];
  bool equal_on_success;
  if (!shell_test_counted_string_equality_words(words, count, bracket, operands,
                                                &equal_on_success))
    return false;
  for (unsigned side = 0; side < 2; ++side) {
    const shell_test_value_t *literal = &words[operands[side ^ 1u]];
    const shell_test_value_t *affix = &words[operands[side]];
    size_t length, width, value_length;
    const char *name, *value;
    if (!literal->source || !affix->source ||
        !shell_word_write_static_argument(literal->source, literal->length,
                                          bytes, capacity, &length) ||
        !shell_word_inverse_quoted_scalar_affix(affix->source, affix->length,
                                                bytes, length, &name, &width,
                                                &value, &value_length))
      continue;
    memmove(bytes, value, value_length);
    *test =
        (shell_dep_scalar_equality_witness_t){name, width, equal_on_success};
    *written = value_length;
    if (operand)
      *operand = operands[side];
    return true;
  }
  return false;
}

bool shell_test_scalar_observation(const shell_test_value_t *words,
                                   size_t count, bool bracket,
                                   shell_dep_scalar_string_test_t *out,
                                   unsigned *operand) {
  shell_test_scalar_string_recipe_t recipe;
  if (!shell_test_scalar_string_recipe(words, count, bracket, &recipe)) {
    unsigned operands[2];
    bool ignored_polarity;
    if (!shell_test_counted_string_equality_words(words, count, bracket,
                                                  operands, &ignored_polarity))
      return false;
    for (unsigned side = 0; side < 2; ++side) {
      const shell_test_value_t *literal = &words[operands[side ^ 1u]];
      const shell_test_value_t *affix = &words[operands[side]];
      const char *name;
      size_t width, bytes;
      if (!literal->source || !affix->source ||
          !shell_word_visit_static_argument(literal->source, literal->length,
                                            NULL, NULL, &bytes) ||
          !shell_word_quoted_scalar_affix_name(affix->source, affix->length,
                                               &name, &width))
        continue;
      if (operand)
        *operand = operands[side];
      *out = (shell_dep_scalar_string_test_t){name, width,
                                              SHELL_DEP_RETURN_UNPROVED};
      return true;
    }
    return false;
  }
  *out = recipe.test;
  if (operand)
    *operand = recipe.operand;
  return true;
}

static SHELL_NONNULL(1, 2, 3) bool test_comparison_reference(
    const shell_test_value_t *word, const char **name, size_t *length) {
  if (!word->source)
    return false;
  if (shell_word_special_reference(word->source, word->length, "!", true)) {
    *name = NULL;
    *length = 0u;
    return true;
  }
  return shell_word_quoted_named_parameter(word->source, word->length, name,
                                           length) &&
         shell_wait_result_plain_name(*name, *length);
}

bool shell_test_scalar_comparison(const shell_test_value_t *words, size_t count,
                                  bool bracket,
                                  shell_dep_scalar_comparison_t *out,
                                  unsigned operands[2]) {
  unsigned roles[2];
  bool equal_on_success;
  if (!shell_test_counted_string_equality_words(words, count, bracket, roles,
                                                &equal_on_success))
    return false;
  unsigned first = roles[0];
  shell_dep_scalar_comparison_t test = {.unequal = !equal_on_success};
  if (!test_comparison_reference(&words[first], &test.left,
                                 &test.left_length) ||
      !test_comparison_reference(&words[first + 2u], &test.right,
                                 &test.right_length))
    return false;
  *out = test;
  if (operands) {
    operands[0] = first;
    operands[1] = first + 2u;
  }
  return true;
}

static SHELL_NONNULL(3) bool test_bound_digit(unsigned char byte,
                                              size_t position, void *context) {
  (void)position;
  shell_test_number_byte(context, byte);
  return true;
}

/* Both counted scalar numeric recipes share the exact operator/arity
 * recognition, including the final bracket and builtin negation. */
static SHELL_NONNULL(1, 4, 5) bool test_scalar_numeric_shape(
    const shell_test_value_t *words, size_t count, bool bracket,
    unsigned *first, shell_numeric_comparison_t *comparison) {
  if (!count || count > 5u ||
      (bracket && !test_source_equals(&words[count - 1u], "]")))
    return false;
  size_t end = count - bracket;
  *first = end == 4u && test_source_equals(&words[0], "!") ? 1u : 0u;
  if (end != *first + 3u)
    return false;
  *comparison = SHELL_NUMERIC_NONE;
#define MATCH_SCALAR_OPERATOR(kind, spelling)                                  \
  if (test_source_equals(&words[*first + 1u], spelling))                       \
    *comparison = SHELL_NUMERIC_##kind;
  SHELL_NUMERIC_COMPARISONS(MATCH_SCALAR_OPERATOR)
#undef MATCH_SCALAR_OPERATOR
  return *comparison != SHELL_NUMERIC_NONE;
}

bool shell_test_scalar_numeric(const shell_test_value_t *words, size_t count,
                               bool bracket,
                               shell_dep_scalar_numeric_test_t *out,
                               unsigned *operand) {
  unsigned first;
  shell_numeric_comparison_t comparison;
  if (!test_scalar_numeric_shape(words, count, bracket, &first, &comparison))
    return false;
  for (unsigned side = 0u; side < 2u; ++side) {
    unsigned at = first + 2u * side;
    const shell_test_value_t *word = &words[at];
    const char *name;
    size_t width;
    if (!word->source ||
        !shell_word_quoted_named_parameter(word->source, word->length, &name,
                                           &width) ||
        !shell_wait_result_plain_name(name, width))
      continue;
    const shell_test_value_t *bound = &words[first + 2u * (side ^ 1u)];
    const char *peer;
    size_t peer_width;
    if (side == 0u && bound->source &&
        shell_word_quoted_named_parameter(bound->source, bound->length, &peer,
                                          &peer_width) &&
        shell_wait_result_plain_name(peer, peer_width)) {
      *out = (shell_dep_scalar_numeric_test_t){
          .name = name,
          .name_length = width,
          .peer = peer,
          .peer_length = peer_width,
          .predicate =
              (shell_conditional_predicate_t)(SHELL_CONDITIONAL_NUMERIC_EQUAL +
                                              comparison - SHELL_NUMERIC_EQUAL),
          .scalar_on_left = true,
          .negated = first != 0u};
      if (operand)
        *operand = at;
      return true;
    }
    shell_test_number_t number = {0};
    size_t decoded;
    if (!bound->source ||
        !shell_word_visit_static_argument(bound->source, bound->length,
                                          test_bound_digit, &number,
                                          &decoded) ||
        !number.digits || number.invalid)
      return false;
    *out = (shell_dep_scalar_numeric_test_t){
        .name = name,
        .name_length = width,
        .bound = shell_test_number_value(number),
        .predicate =
            (shell_conditional_predicate_t)(SHELL_CONDITIONAL_NUMERIC_EQUAL +
                                            comparison - SHELL_NUMERIC_EQUAL),
        .scalar_on_left = side == 0u,
        .negated = first != 0u};
    if (operand)
      *operand = at;
    return true;
  }
  return false;
}

bool shell_test_mixed_scalar_numeric(const shell_test_value_t *words,
                                     size_t count, bool bracket,
                                     shell_dep_scalar_numeric_test_t *out,
                                     unsigned operands[2], unsigned *index) {
  unsigned first;
  shell_numeric_comparison_t comparison;
  if (!test_scalar_numeric_shape(words, count, bracket, &first, &comparison))
    return false;
  operands[0] = first;
  operands[1] = first + 2u;
  const char *name;
  size_t width;
  bool positional_left;
  if (!shell_test_mixed_scalar_references(words, operands, index, &name, &width,
                                          &positional_left))
    return false;
  *out = (shell_dep_scalar_numeric_test_t){
      .name = name,
      .name_length = width,
      .predicate =
          (shell_conditional_predicate_t)(SHELL_CONDITIONAL_NUMERIC_EQUAL +
                                          comparison - SHELL_NUMERIC_EQUAL),
      .scalar_on_left = positional_left,
      .negated = first != 0u};
  return true;
}

bool shell_test_positional_numeric_pair(const shell_test_value_t *words,
                                        size_t count, bool bracket,
                                        shell_dep_scalar_numeric_test_t *out,
                                        unsigned operands[2],
                                        unsigned indices[2]) {
  unsigned first;
  shell_numeric_comparison_t comparison;
  if (!test_scalar_numeric_shape(words, count, bracket, &first, &comparison))
    return false;
  for (unsigned side = 0; side < 2u; ++side) {
    unsigned at = first + 2u * side;
    if (!words[at].source ||
        !shell_word_quoted_positional_reference(
            words[at].source, words[at].length, &indices[side]))
      return false;
    operands[side] = at;
  }
  *out = (shell_dep_scalar_numeric_test_t){
      .predicate =
          (shell_conditional_predicate_t)(SHELL_CONDITIONAL_NUMERIC_EQUAL +
                                          comparison - SHELL_NUMERIC_EQUAL),
      .scalar_on_left = true,
      .negated = first != 0u};
  return true;
}

bool shell_test_positional_numeric(const shell_test_value_t *words,
                                   size_t count, bool bracket,
                                   shell_dep_scalar_numeric_test_t *out,
                                   unsigned *operand, unsigned *index) {
  unsigned first;
  shell_numeric_comparison_t comparison;
  if (!test_scalar_numeric_shape(words, count, bracket, &first, &comparison))
    return false;
  for (unsigned side = 0; side < 2u; ++side) {
    unsigned at = first + 2u * side;
    const shell_test_value_t *word = &words[at];
    if (!word->source || !shell_word_quoted_positional_reference(
                             word->source, word->length, index))
      continue;
    const shell_test_value_t *bound = &words[first + 2u * (side ^ 1u)];
    shell_test_number_t number = {0};
    size_t decoded;
    if (!bound->source ||
        !shell_word_visit_static_argument(bound->source, bound->length,
                                          test_bound_digit, &number,
                                          &decoded) ||
        !number.digits || number.invalid)
      return false;
    *out = (shell_dep_scalar_numeric_test_t){
        .bound = shell_test_number_value(number),
        .predicate =
            (shell_conditional_predicate_t)(SHELL_CONDITIONAL_NUMERIC_EQUAL +
                                            comparison - SHELL_NUMERIC_EQUAL),
        .scalar_on_left = side == 0u,
        .negated = first != 0u};
    if (operand)
      *operand = at;
    return true;
  }
  return false;
}

static bool test_scalar_length_mode(const shell_test_value_t *words,
                                    size_t count, bool bracket,
                                    shell_dep_scalar_length_test_t *out,
                                    unsigned *operand, unsigned *index) {
  unsigned first;
  shell_numeric_comparison_t comparison;
  if (!test_scalar_numeric_shape(words, count, bracket, &first, &comparison))
    return false;
  for (unsigned side = 0; side < 2u; ++side) {
    unsigned at = first + 2u * side;
    const shell_test_value_t *word = &words[at];
    if (!word->source)
      continue;
    const char *name = NULL;
    size_t width = 0u;
    if (index &&
        shell_word_special_reference(word->source, word->length, "#", true))
      *index = 0u;
    else {
      if (word->length < 7u || memcmp(word->source, "\"${#", 4u) ||
          memcmp(word->source + word->length - 2u, "}\"", 2u))
        continue;
      name = word->source + 4u;
      width = word->length - 6u;
      if (index ? !shell_word_positional_length_reference(word->source,
                                                          word->length, index)
                : !shell_wait_result_plain_name(name, width))
        return false;
    }
    const shell_test_value_t *bound = &words[first + 2u * (side ^ 1u)];
    shell_test_number_t number = {0};
    size_t decoded;
    if (!bound->source ||
        !shell_word_visit_static_argument(bound->source, bound->length,
                                          test_bound_digit, &number,
                                          &decoded) ||
        !number.digits || number.invalid || number.negative)
      return false;
    *out = (shell_dep_scalar_length_test_t){
        .name = name,
        .name_length = width,
        .limit = number.magnitude,
        .predicate =
            (shell_conditional_predicate_t)(SHELL_CONDITIONAL_NUMERIC_EQUAL +
                                            comparison - SHELL_NUMERIC_EQUAL),
        .length_on_left = side == 0u,
        .negated = first != 0u};
    if (operand)
      *operand = at;
    return true;
  }
  return false;
}

bool shell_test_scalar_length(const shell_test_value_t *words, size_t count,
                              bool bracket, shell_dep_scalar_length_test_t *out,
                              unsigned *operand) {
  return test_scalar_length_mode(words, count, bracket, out, operand, NULL);
}

bool shell_test_positional_length_pair(const shell_test_value_t *words,
                                       size_t count, bool bracket,
                                       shell_dep_scalar_length_test_t *out,
                                       unsigned operands[2],
                                       unsigned indices[2]) {
  unsigned first;
  shell_numeric_comparison_t comparison;
  if (!test_scalar_numeric_shape(words, count, bracket, &first, &comparison))
    return false;
  for (unsigned side = 0; side < 2u; ++side) {
    unsigned at = first + 2u * side;
    if (!words[at].source || words[at].length < 2u ||
        words[at].source[0] != '"' ||
        words[at].source[words[at].length - 1u] != '"' ||
        !shell_word_positional_length_reference(
            words[at].source, words[at].length, &indices[side]))
      return false;
    operands[side] = at;
  }
  *out = (shell_dep_scalar_length_test_t){
      .predicate =
          (shell_conditional_predicate_t)(SHELL_CONDITIONAL_NUMERIC_EQUAL +
                                          comparison - SHELL_NUMERIC_EQUAL),
      .length_on_left = true,
      .negated = first != 0u};
  return true;
}

bool shell_test_positional_length(const shell_test_value_t *words, size_t count,
                                  bool bracket,
                                  shell_dep_scalar_length_test_t *out,
                                  unsigned *operand, unsigned *index) {
  return test_scalar_length_mode(words, count, bracket, out, operand, index);
}

/* Reconstruct the same independent contradiction from retained source,
 * including its raw result polarity. Both operands must be completely
 * classified, rather than relying on a retained status assertion. */
unsigned shell_test_affix_contradiction(const shell_test_value_t *words,
                                        unsigned count, bool bracket) {
  unsigned sides[2];
  bool equal_on_success;
  if (!shell_test_counted_string_equality_words(words, count, bracket, sides,
                                                &equal_on_success))
    return 0u;
  for (unsigned side = 0; side < 2; ++side) {
    const shell_test_value_t *literal = &words[sides[side ^ 1u]];
    const shell_test_value_t *affix = &words[sides[side]];
    char bytes[SHELL_SCALAR_OPERAND_BYTES];
    size_t width;
    if (literal->source && affix->source &&
        shell_word_write_static_argument(literal->source, literal->length,
                                         bytes, sizeof bytes, &width) &&
        shell_word_quoted_scalar_affix_cannot_equal(
            affix->source, affix->length, bytes, width))
      return equal_on_success ? SHELL_TEST_FALSE : SHELL_TEST_TRUE;
  }
  return 0u;
}

unsigned shell_test_literal_return(const shell_test_program_t *program,
                                   int8_t *file_polarity,
                                   uint64_t *metadata_lanes) {
  *file_polarity = 0;
  if (metadata_lanes)
    *metadata_lanes = 0;
  const char *presence;
  size_t presence_length;
  bool set_on_success;
  if (program->word_count && !program->admission_error &&
      shell_test_scalar_presence(program->words, program->word_count,
                                 program->bracket, &presence, &presence_length,
                                 &set_on_success))
    return SHELL_TEST_FALSE | SHELL_TEST_TRUE;
  shell_dep_scalar_string_test_t scalar;
  unsigned operand;
  if (program->word_count && !program->admission_error &&
      shell_test_scalar_observation(program->words, program->word_count,
                                    program->bracket, &scalar, &operand) &&
      !program->words[operand].known) {
    unsigned contradiction = shell_test_affix_contradiction(
        program->words, program->word_count, program->bracket);
    return contradiction ? contradiction : SHELL_TEST_FALSE | SHELL_TEST_TRUE;
  }
  unsigned positional, literal;
  bool equal_on_success;
  if (program->word_count && !program->admission_error &&
      shell_test_positional_string(program->words, program->word_count,
                                   program->bracket, &positional, &operand,
                                   &literal, &equal_on_success) &&
      !program->words[operand].known)
    return SHELL_TEST_FALSE | SHELL_TEST_TRUE;
  shell_dep_scalar_comparison_t comparison;
  unsigned operands[2];
  if (program->word_count && !program->admission_error &&
      shell_test_scalar_comparison(program->words, program->word_count,
                                   program->bracket, &comparison, operands) &&
      (!program->words[operands[0]].known ||
       !program->words[operands[1]].known))
    return SHELL_TEST_FALSE | SHELL_TEST_TRUE;
  unsigned indices[2];
  bool positional_equal, positional_left;
  const char *mixed_name;
  size_t mixed_length;
  if (program->word_count && !program->admission_error &&
      shell_test_counted_string_equality_words(
          program->words, program->word_count, program->bracket, operands,
          &positional_equal) &&
      shell_test_mixed_scalar_references(program->words, operands, &positional,
                                         &mixed_name, &mixed_length,
                                         &positional_left) &&
      (!program->words[operands[0]].known ||
       !program->words[operands[1]].known))
    return SHELL_TEST_FALSE | SHELL_TEST_TRUE;
  if (program->word_count && !program->admission_error &&
      shell_test_positional_pair(program->words, program->word_count,
                                 program->bracket, indices, operands,
                                 &positional_equal) &&
      (!program->words[operands[0]].known ||
       !program->words[operands[1]].known))
    return SHELL_TEST_FALSE | SHELL_TEST_TRUE;
  shell_dep_scalar_numeric_test_t numeric;
  if (program->word_count && !program->admission_error &&
      shell_test_scalar_numeric(program->words, program->word_count,
                                program->bracket, &numeric, &operand) &&
      (!program->words[operand].known ||
       (numeric.peer && !program->words[operand + 2u].known)))
    return SHELL_TEST_FALSE | SHELL_TEST_TRUE;
  unsigned positional_indices[2];
  if (program->word_count && !program->admission_error &&
      shell_test_mixed_scalar_numeric(program->words, program->word_count,
                                      program->bracket, &numeric, operands,
                                      &positional) &&
      (!program->words[operands[0]].known ||
       !program->words[operands[1]].known))
    return SHELL_TEST_FALSE | SHELL_TEST_TRUE;
  if (program->word_count && !program->admission_error &&
      shell_test_positional_numeric_pair(program->words, program->word_count,
                                         program->bracket, &numeric, operands,
                                         positional_indices) &&
      (!program->words[operands[0]].known ||
       !program->words[operands[1]].known))
    return SHELL_TEST_FALSE | SHELL_TEST_TRUE;
  unsigned positional_index;
  if (program->word_count && !program->admission_error &&
      shell_test_positional_numeric(program->words, program->word_count,
                                    program->bracket, &numeric, &operand,
                                    &positional_index) &&
      !program->words[operand].known)
    return SHELL_TEST_FALSE | SHELL_TEST_TRUE;
  shell_dep_scalar_length_test_t length;
  if (program->word_count && !program->admission_error &&
      shell_test_positional_length_pair(program->words, program->word_count,
                                        program->bracket, &length, operands,
                                        positional_indices) &&
      (!program->words[operands[0]].known ||
       !program->words[operands[1]].known))
    return SHELL_TEST_FALSE | SHELL_TEST_TRUE;
  if (program->word_count && !program->admission_error &&
      (shell_test_scalar_length(program->words, program->word_count,
                                program->bracket, &length, &operand) ||
       shell_test_positional_length(program->words, program->word_count,
                                    program->bracket, &length, &operand,
                                    &positional_index)) &&
      !program->words[operand].known)
    return SHELL_TEST_FALSE | SHELL_TEST_TRUE;
  if (program->uncertain || program->proven_error ||
      program->word_count > SHELL_TEST_STATIC_RETURN_WORDS)
    return 0;
  size_t remaining = SHELL_TEST_STATIC_RETURN_BYTES;
  for (uint16_t i = 0; i < program->word_count; ++i) {
    const shell_test_value_t *word = &program->words[i];
    if (!word->known || word->length > remaining)
      return 0;
    remaining -= word->length;
  }
  for (uint16_t i = 0; i < program->count; ++i) {
    switch (program->nodes[i].operation) {
#define LITERAL_NUMERIC(kind, spelling) case TEST_NUMERIC_##kind:
      SHELL_NUMERIC_COMPARISONS(LITERAL_NUMERIC)
#undef LITERAL_NUMERIC
    case TEST_OPTION_QUERY:
#define LITERAL_FILE(kind, name, ordinal, spelling, alias)                     \
  case TEST_FILE_##kind:
      SHELL_FILE_PREDICATES(LITERAL_FILE)
#undef LITERAL_FILE
#define LITERAL_FILE_COMPARISON(kind, name, ordinal, spelling)                 \
  case TEST_FILE_##kind:
      SHELL_FILE_COMPARISONS(LITERAL_FILE_COMPARISON)
#undef LITERAL_FILE_COMPARISON
    case TEST_TERMINAL:
    case TEST_FALSE:
    case TEST_TRUE:
    case TEST_NONEMPTY:
    case TEST_EMPTY:
    case TEST_EQUAL:
    case TEST_NOT_EQUAL:
    case TEST_STRICT_ORDER:
    case TEST_POSITIONAL:
    case TEST_OPTION_FALSE:
    case TEST_OPTION_TRUE:
    case TEST_NOT:
    case TEST_AND:
    case TEST_OR:
      break;
    default:
      return 0;
    }
  }
  unsigned results[SHELL_DEP_MAX_TOKENS * 2 + 2];
  unsigned outcome = evaluate(program, NULL, NULL, results, 0, NULL, NULL);
  if (!outcome || (outcome & ~(SHELL_TEST_FALSE | SHELL_TEST_TRUE)))
    return 0;
  bool multiple;
  *file_polarity = test_literal_file_polarity(program, results, &multiple);
  if (multiple)
    *file_polarity = test_literal_metadata_group(program);
  if (metadata_lanes && !*file_polarity)
    *metadata_lanes = test_literal_metadata_lanes(program, results);
  return outcome;
}

void shell_test_observe_files(const shell_test_program_t *program,
                              shell_test_file_observer_t observer,
                              void *context) {
  if (program->proven_error || shell_source_resource_error() != SHELL_OK)
    return;
  if (program->uncertain) {
    for (size_t i = 0; i < program->word_count; ++i) {
      if (shell_source_resource_error() != SHELL_OK)
        return;
      shell_test_roles_t roles =
          program->operand_roles[i] & SHELL_TEST_FILE_ROLES;
      if (roles)
        observer(&program->words[i],
                 (roles / SHELL_TEST_FILE_EXISTS) *
                     SHELL_DEP_EDGE_FLAG_FILE_TEST_EXISTS,
                 context);
    }
    return;
  }
  uint16_t stack[SHELL_DEP_MAX_TOKENS * 2 + 2];
  size_t count = 0;
  stack[count++] = program->root;
  while (count) {
    if (shell_source_resource_error() != SHELL_OK)
      return;
    shell_test_node_t n = program->nodes[stack[--count]];
    if (n.operation >= TEST_FILE_EXISTS &&
        n.operation < TEST_FILE_EXISTS + SHELL_FILE_PREDICATE_COUNT)
      observer(&program->words[n.left],
               SHELL_DEP_EDGE_FLAG_FILE_TEST_EXISTS
                   << (n.operation - TEST_FILE_EXISTS),
               context);
    else if (n.operation == TEST_NOT)
      stack[count++] = n.left;
    else if (n.operation == TEST_AND || n.operation == TEST_OR) {
      stack[count++] = n.right;
      stack[count++] = n.left;
    }
  }
}

void shell_test_observe_comparisons(const shell_test_program_t *program,
                                    shell_test_comparison_observer_t observer,
                                    void *context) {
  if (program->proven_error || shell_source_resource_error() != SHELL_OK)
    return;
  if (program->uncertain) {
    for (size_t i = 1; i + 1 < program->word_count; ++i) {
      if (shell_source_resource_error() != SHELL_OK)
        return;
      if (program->file_comparisons[i])
        observer(&program->words[i - 1], &program->words[i + 1],
                 program->file_comparisons[i], context);
    }
    return;
  }
  uint16_t stack[SHELL_DEP_MAX_TOKENS * 2 + 2];
  size_t count = 1;
  stack[0] = program->root;
  while (count) {
    if (shell_source_resource_error() != SHELL_OK)
      return;
    shell_test_node_t n = program->nodes[stack[--count]];
    if (n.operation >= TEST_FILE_NEWER && n.operation <= TEST_FILE_SAME)
      observer(&program->words[n.left], &program->words[n.right],
               SHELL_FILE_COMPARE_NEWER << (n.operation - TEST_FILE_NEWER),
               context);
    else if (n.operation == TEST_NOT)
      stack[count++] = n.left;
    else if (n.operation == TEST_AND || n.operation == TEST_OR) {
      stack[count++] = n.right;
      stack[count++] = n.left;
    }
  }
}

void shell_test_observe_string_equalities(
    const shell_test_program_t *program,
    void (*observer)(const shell_test_value_t *, const shell_test_value_t *,
                     void *),
    void *context) {
  if (!shell_test_is_pure_scalar(program))
    return;
  for (uint16_t i = 0; i < program->count; ++i) {
    if (shell_source_resource_error() != SHELL_OK)
      return;
    shell_test_node_t n = program->nodes[i];
    if (n.operation == TEST_EQUAL || n.operation == TEST_NOT_EQUAL)
      observer(&program->words[n.left], &program->words[n.right], context);
  }
}

void shell_test_observe_string_nullness(
    const shell_test_program_t *program,
    void (*observer)(const shell_test_value_t *, void *), void *context) {
  if (!shell_test_is_pure_scalar(program))
    return;
  for (uint16_t i = 0; i < program->count; ++i) {
    if (shell_source_resource_error() != SHELL_OK)
      return;
    shell_test_node_t n = program->nodes[i];
    if (n.operation == TEST_NONEMPTY || n.operation == TEST_EMPTY)
      observer(&program->words[n.left], context);
  }
}

void shell_test_observe_presence(const shell_test_program_t *program,
                                 shell_test_presence_observer_t observer,
                                 void *context) {
  if (program->proven_error || shell_source_resource_error() != SHELL_OK)
    return;
  if (program->uncertain) {
    for (size_t i = 0; i < program->word_count; ++i) {
      if (shell_source_resource_error() != SHELL_OK)
        return;
      const shell_test_value_t *word = &program->words[i];
      if ((program->operand_roles[i] & SHELL_TEST_LOOKUP) && word->known &&
          shell_word_scalar_name(word->value, word->value_length))
        observer(word->value, word->value_length, context);
    }
    return;
  }
  uint16_t pending[SHELL_DEP_MAX_TOKENS * 2 + 2];
  unsigned count = 1;
  pending[0] = program->root;
  while (count) {
    if (shell_source_resource_error() != SHELL_OK)
      return;
    shell_test_node_t n = program->nodes[pending[--count]];
    if (n.operation == TEST_PRESENT) {
      const shell_test_value_t *v = &program->words[n.left];
      if (v->known && shell_word_scalar_name(v->value, v->value_length))
        observer(v->value, v->value_length, context);
    } else if (n.operation == TEST_NOT) {
      pending[count++] = n.left;
    } else if (n.operation == TEST_AND || n.operation == TEST_OR) {
      pending[count++] = n.left;
      pending[count++] = n.right;
    }
  }
}

bool shell_test_require(const shell_test_program_t *program, unsigned desired,
                        shell_test_lookup_t lookup, shell_test_assume_t assume,
                        void *context) {
  unsigned results[SHELL_DEP_MAX_TOKENS * 2 + 2];
  unsigned all = evaluate(program, lookup, context, results, 0, NULL, NULL);
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  if (!(all & desired))
    return true;
  if (desired == SHELL_TEST_FALSE && (all & SHELL_TEST_ERROR_RESULT))
    return true;
  struct {
    uint16_t node;
    unsigned wanted;
  } pending[SHELL_DEP_MAX_TOKENS * 2 + 2];
  unsigned count = 1;
  pending[0].node = program->root;
  pending[0].wanted = desired;
  while (count) {
    if (shell_source_resource_error() != SHELL_OK)
      return false;
    unsigned index = pending[--count].node, wanted = pending[count].wanted;
    shell_test_node_t n = program->nodes[index];
    if (n.operation == TEST_PRESENT) {
      const shell_test_value_t *v = &program->words[n.left];
      if (v->known && shell_word_scalar_name(v->value, v->value_length) &&
          !assume(v->value, v->value_length, wanted, context))
        return false;
    } else if (n.operation == TEST_NOT) {
      pending[count].node = n.left;
      pending[count++].wanted = wanted == 1 ? 2 : 1;
    } else if (n.operation == TEST_AND || n.operation == TEST_OR) {
      bool both = (n.operation == TEST_AND && wanted == 2) ||
                  (n.operation == TEST_OR && wanted == 1);
      for (unsigned side = 0; side < 2; ++side) {
        unsigned child = side ? n.right : n.left,
                 other = side ? n.left : n.right;
        unsigned neutral = n.operation == TEST_AND ? 2 : 1;
        if (both || results[other] == neutral) {
          pending[count].node = (uint16_t)child;
          pending[count++].wanted = wanted;
        }
      }
    }
  }
  return shell_source_resource_error() == SHELL_OK;
}
