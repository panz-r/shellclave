/* Word semantics: the processing of words and commands into their abstract
 * form, public word resolution and the semantic production of whole sources. */
#define _XOPEN_SOURCE 700
#define _POSIX_C_SOURCE 200809L
#include "../src/shell_builtin_internal.h"
#include "../src/shell_processor_internal.h"
#include "../src/shell_semantics_internal.h"
#include "../src/shell_source_admission_internal.h"
#include "../src/shell_source_internal.h"
#include "../src/shell_tokenizer_full_internal.h"
#include "../src/shell_word_internal.h"
#include "depgraph_invariants.h"
#include "depgraph_test_workspace.h"
#include "graph_fixture.h"
#include "malformed_source_cases.h"
#include "shell_abstract.h"
#include "shell_depgraph.h"
#include "shell_netstring.h"
#include "shell_processor.h"
#include "shell_sequence.h"
#include "shell_tokenizer.h"
#include "shell_tokenizer_full.h"
#include "shell_transform.h"
#include "syntax_boundary_cases.h"
#include "test_allocator.h"
#include "word_expansion_cases.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* --- semantics (from production_semantics_test.c) --- */
static int semantics_failures;

typedef struct {
  unsigned char bytes[64];
  size_t length;
  size_t stop_after;
} semantics_source_capture_t;

static bool semantics_capture_decoded_byte(unsigned char byte, size_t offset,
                                           void *context) {
  semantics_source_capture_t *capture = context;
  (void)offset;
  if (capture->length == sizeof(capture->bytes))
    return false;
  capture->bytes[capture->length++] = byte;
  return capture->stop_after == 0 || capture->length < capture->stop_after;
}

#define CHECK(condition)                                                       \
  do {                                                                         \
    if (!(condition)) {                                                        \
      fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__,         \
              #condition);                                                     \
      semantics_failures++;                                                    \
      exit(EXIT_FAILURE);                                                      \
    }                                                                          \
  } while (0)

typedef struct {
  const char *names[3];
  size_t lengths[3], count;
} quoted_visit_log_t;

static void collect_quoted_visit(const char *text, size_t length, void *ctx) {
  quoted_visit_log_t *log = ctx;
  CHECK(log->count < 3u);
  log->names[log->count] = text;
  log->lengths[log->count++] = length;
}

static void semantics_test_quoted_reference_visitor(void) {
  const char valid[] = "tag\"${SECOND}:$FIRST:${SECOND}\"";
  quoted_visit_log_t log = {0};
  CHECK(shell_word_visit_quoted_references(valid, sizeof valid - 1u,
                                           collect_quoted_visit, &log));
  CHECK(log.count == 3 && log.lengths[0] == 6 && log.lengths[1] == 5 &&
        log.lengths[2] == 6);
  CHECK(!memcmp(log.names[0], "SECOND", 6) &&
        !memcmp(log.names[1], "FIRST", 5) &&
        !memcmp(log.names[2], "SECOND", 6));
  const char invalid[] = "\"$FIRST\"$SECOND";
  log.count = 0;
  CHECK(!shell_word_visit_quoted_references(invalid, sizeof invalid - 1u,
                                            collect_quoted_visit, &log));
}

static void semantics_test_quoted_scalar_provenance(void) {
  static const struct {
    const char *word;
    bool uses;
  } cases[] = {
      {"\"$SECRET\"", true},
      {"\"id=${SECRET}:$OTHER\"", true},
      {"\"$OTHER-${SECRET}x\"", true},
      {"\"\\\"p=${SECRET}\"", true},
      {"\"tag=\\\\$SECRET\"", true},
      {"\"tag=\\$SECRET\"", false},
      {"\"$SECRET_SUFFIX\"", false},
      {"\"$OTHER\"", false},
      {"'${SECRET}'", false},
      {"$SECRET", false},
      {"\"${SECRET:+placeholder}\"", false},
      {"\"${!SECRET}\"", false},
      {"\"${SECRET:1}\"", false},
      {"\"${SECRET}:${OTHER:-fallback}\"", false},
      {"\"${SECRET}:$@\"", false},
      {"\"$(printf %s \"$SECRET\")\"", false},
      {"\"$SECRET\"'literal'\"\"", true},
      {"\"$SECRET\\\"", false},
      {"literal\"$SECRET\"suffix", true},
      {"--label=\"${SECRET}\"", true},
      {"'a'\"$SECRET\"'b'\"$OTHER\"", true},
      {"$'\x61'\"$SECRET\"", true},
      {"tag=\\$SECRET", false},
      {"literal\"\\$SECRET\"", false},
      {"$'${SECRET}'\"$OTHER\"", false},
      {"tag\"$SECRET_SUFFIX\"-end", false},
      {"\"$SECRET\"$TAIL", false},
      {"\"$SECRET\"*", false},
      {"{a,b}\"$SECRET\"", false},
      {"~\"$SECRET\"", false},
      {"\"$SECRET\"<()", false},
      {"\"$SECRET\"\"$(printf x)\"", false},
      {"\"$SECRET\"\"$((1 + 2))\"", false},
  };
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i)
    CHECK(shell_word_quoted_scalar_uses(cases[i].word, strlen(cases[i].word),
                                        "SECRET", 6) == cases[i].uses);
  static const char refs[] = "tag\"${SECOND}:$FIRST:${SECOND}\"";
  shell_word_reference_set_t set;
  CHECK(shell_word_collect_quoted_references(refs, sizeof refs - 1u, &set) ==
        SHELL_WORD_REFERENCES_COMPLETE);
  CHECK(set.count == 2);
  CHECK(set.spans[0].length == 6 &&
        !memcmp(refs + set.spans[0].offset, "SECOND", 6));
  CHECK(set.spans[1].length == 5 &&
        !memcmp(refs + set.spans[1].offset, "FIRST", 5));
  CHECK(shell_word_collect_quoted_references("'$FIRST'", 8, &set) ==
        SHELL_WORD_REFERENCES_COMPLETE);
  CHECK(set.count == 0);
  static const char wide[] = "\"$A:$B:$C:$D:$E:$F:$G:$H:$SECRET\"";
  CHECK(shell_word_collect_quoted_references(wide, sizeof wide - 1u, &set) ==
        SHELL_WORD_REFERENCES_OVERFLOW);
  CHECK(shell_word_quoted_scalar_uses(wide, sizeof wide - 1u, "SECRET", 6));
  static const char opaque[] = "\"$A:$B:$C:$D:$E:$F:$G:$H:$SECRET\"*";
  CHECK(
      shell_word_collect_quoted_references(opaque, sizeof opaque - 1u, &set) ==
      SHELL_WORD_REFERENCES_UNPROVED);
  CHECK(
      !shell_word_quoted_scalar_uses(opaque, sizeof opaque - 1u, "SECRET", 6));
  const char *name;
  size_t len;
  CHECK(shell_word_quoted_named_parameter("\"${SECRET}\"", 11, &name, &len));
  CHECK(len == 6 && !memcmp(name, "SECRET", len));
  CHECK(!shell_word_quoted_named_parameter("\"id=$SECRET\"", 12, &name, &len));
  CHECK(shell_word_bare_named_parameter("${SECRET}", 9u, &name, &len));
  CHECK(len == 6u && !memcmp(name, "SECRET", 6u));
  CHECK(!shell_word_bare_named_parameter("\"$SECRET\"", 9u, &name, &len));
  CHECK(!shell_word_bare_named_parameter("${SECRET:-x}", 12u, &name, &len));
  CHECK(!shell_word_bare_named_parameter("$1", 2u, &name, &len));
  CHECK(!shell_word_bare_named_parameter("$SECRET/end", 11u, &name, &len));
}

/* A scan that already framed an executable event does not guarantee that a
 * subsequent physical-opener replay has enough work left. In particular its
 * end-of-span stop sentinel is not an opening parenthesis. */
static void semantics_test_checked_executable_body_spans(void) {
  static const struct {
    const char *text;
    shell_source_substitution_kind_t kind;
    size_t body, length;
  } cases[] = {
      {"$\\\n(echo hi)", SHELL_SOURCE_SUBST_COMMAND, 4, 7},
      {"<\\\n(echo hi)", SHELL_SOURCE_SUBST_PROCESS_INPUT, 4, 7},
      {">\\\n(echo hi)", SHELL_SOURCE_SUBST_PROCESS_OUTPUT, 4, 7},
      {"`echo hi`", SHELL_SOURCE_SUBST_BACKTICK, 1, 7},
      {"$()", SHELL_SOURCE_SUBST_COMMAND, 2, 0},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    const char *text = cases[i].text;
    size_t length = strlen(text), body, body_length;
    shell_source_operation_begin(text, length);
    CHECK(shell_source_executable_body_span(
        text, length, 0, length, cases[i].kind, &body, &body_length));
    CHECK(body == cases[i].body && body_length == cases[i].length);
    CHECK(!shell_source_executable_body_span(
        text, length, length, length, cases[i].kind, &body, &body_length));
    CHECK(!body && !body_length);
    CHECK(!shell_source_executable_body_span(
        text, length, 0, length + 1, cases[i].kind, &body, &body_length));
    CHECK(!body && !body_length);
    shell_source_operation_end();
  }
  /* Frame the real event, then refuse just its two-byte continuation replay. */
  const char source[] = "$\\\n(echo hi)";
  const size_t length = sizeof(source) - 1;
  for (size_t budget = 0; budget < 2; ++budget) {
    shell_source_operation_begin(source, length);
    shell_source_substitution_scan_t scan = {0};
    size_t start, after, body = SIZE_MAX, body_length = SIZE_MAX;
    shell_source_substitution_kind_t kind;
    CHECK(shell_source_next_executable_substitution(source, length, &scan,
                                                    &start, &after, &kind) ==
          SHELL_SOURCE_SCAN_FOUND);
    shell_source_work_limit(budget);
    CHECK(!shell_source_executable_body_span(source, length, start, after, kind,
                                             &body, &body_length));
    CHECK(shell_source_work_exhausted() && !body && !body_length);
    shell_source_operation_end();
  }
}

static void semantics_test_source_scratch_array_reservations(void) {
  static const struct {
    size_t count, element_size, alignment;
  } cases[] = {
      {SIZE_MAX / sizeof(size_t) + 1, sizeof(size_t), _Alignof(size_t)},
      {SIZE_MAX, 1, 8},
      {512, 1, 1},
  };
  const char source[] = "x";
  _Alignas(max_align_t) unsigned char workspace[513];
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    shell_source_operation_begin(source, 1);
    shell_source_workspace_scope_t scope;
    shell_source_workspace_begin(&scope, source, 1, workspace + 1,
                                 sizeof(workspace) - 1);
    CHECK(!shell_source_scratch_exhausted());
    CHECK(shell_source_scratch_take(1) != NULL);
    size_t *values =
        shell_source_scratch_take_array(3, sizeof(size_t), _Alignof(size_t));
    CHECK(values != NULL && (uintptr_t)values % _Alignof(size_t) == 0);
    for (size_t j = 0; j < 3; ++j)
      values[j] = j + 17;
    size_t mark = shell_source_scratch_mark();
    CHECK(shell_source_scratch_take_array(0, sizeof(size_t), 1) != NULL);
    CHECK(shell_source_scratch_mark() == mark);
    void *empty = shell_source_scratch_take_array(0, sizeof(size_t), 8);
    CHECK(empty != NULL && (uintptr_t)empty % 8 == 0);
    CHECK(shell_source_scratch_mark() ==
          mark + ((-(uintptr_t)(workspace + 1 + mark)) & 7));
    CHECK(!shell_source_scratch_exhausted());
    mark = shell_source_scratch_mark();
    CHECK(shell_source_scratch_take_array(cases[i].count, cases[i].element_size,
                                          cases[i].alignment) == NULL);
    CHECK(shell_source_scratch_mark() == mark);
    CHECK(shell_source_scratch_exhausted());
    for (size_t j = 0; j < 3; ++j)
      CHECK(values[j] == j + 17);
    shell_source_scratch_release(0);
    CHECK(shell_source_scratch_mark() == 0);
    CHECK(shell_source_scratch_exhausted());
    shell_source_workspace_end(&scope);
    shell_source_operation_end();
  }
  shell_source_operation_begin(source, 1);
  shell_source_workspace_scope_t scope;
  shell_source_workspace_begin(&scope, source, 1, workspace + 1,
                               sizeof(workspace) - 1);
  CHECK(!shell_source_scratch_exhausted());
  CHECK(shell_source_scratch_take(sizeof(workspace) - 1) != NULL);
  size_t mark = shell_source_scratch_mark();
  CHECK(shell_source_scratch_take_array(0, 1, 1) ==
        workspace + sizeof(workspace));
  CHECK(shell_source_scratch_mark() == mark);
  CHECK(shell_source_scratch_take_array(0, 1, 8) == NULL);
  CHECK(shell_source_scratch_mark() == mark);
  CHECK(shell_source_scratch_exhausted());
  shell_source_workspace_end(&scope);
  shell_source_operation_end();
}

static void semantics_test_owned_conditional_workspace(void) {
  static const struct {
    const char *prefix, *opening, *tail;
    int spaces;
  } cases[] = {
      /* Eight/nine raw brackets straddle the inline index capacity. The
       * trailing command's bracket candidate prepares that persistent index. */
      {"printf '[[[['; ", "[[", "echo tail[[", 0},
      {"printf '[[[[['; ", "[[", "echo tail[[", 0},
      /* A long operand also needs value scratch without a spilled index. */
      {"printf before; ", "[[", "tail", 512},
      {"printf '[[[[['; ", "[[", "echo tail[[", 512},
      {"printf before; ", "[\\\n[", "tail", 512},
  };
  for (size_t c = 0; c < sizeof(cases) / sizeof(*cases); ++c) {
    char source[1024];
    int n = snprintf(source, sizeof(source), "%s%s '%*s1' -eq 1 ]]; %s",
                     cases[c].prefix, cases[c].opening, cases[c].spaces, "",
                     cases[c].tail);
    CHECK(n > 0 && (size_t)n < sizeof(source));
    size_t complete = (size_t)n;
    for (unsigned malformed = 0; malformed < 2; ++malformed) {
      if (malformed)
        strcat(source, "; printf \"$(unfinished");
      size_t length = strlen(source);
      shell_process_status_t expected =
          malformed ? SHELL_PROCESS_EPARSE : SHELL_PROCESS_OK;
      shell_command_info_t *flat = NULL;
      size_t flat_count = 0;
      CHECK(shell_process_command(source, length, NULL, &flat, &flat_count) ==
            expected);
      CHECK(flat_count == (malformed ? 0u : 3u));
      CHECK(malformed ? flat == NULL : flat != NULL);
      shell_command_infos_free(flat, flat_count);
      shell_processed_commands_t processed = {0};
      CHECK(shell_process_commands(source, length, NULL, &processed) ==
            expected);
      CHECK(processed.command_count == (malformed ? 0u : 3u));
      CHECK(malformed ? processed.commands == NULL
                      : processed.commands != NULL);
      shell_processed_commands_free(&processed);
      shell_netstring_buffer_t sequence = {0};
      size_t count = 0;
      bool features = false;
      CHECK(shell_build_netargv_sequence_buffer(source, length, NULL, &sequence,
                                                &count, &features) == expected);
      CHECK(count == (malformed ? 0u : 2u));
      CHECK(malformed ? sequence.data == NULL : sequence.data != NULL);
      CHECK(features == !malformed);
      shell_netstring_buffer_free(&sequence);
      source[complete] = 0;
    }
  }
}

/* An unsuccessful lookup must not return an adjacent cache entry or the
 * one-past-end pointer, even for the inline backing. */
static void semantics_test_array_boundary_exact_key(void) {
  const char source[] = "[x] [y]";
  for (unsigned foreign = 0; foreign < 2; ++foreign) {
    shell_source_operation_begin(source, sizeof(source) - 1);
    shell_source_array_boundary_t *first = shell_source_array_boundary(source);
    CHECK(first && first->key == (uintptr_t)source);
    const char *missing = source + (foreign ? sizeof(source) - 2 : 1);
    CHECK(shell_source_array_boundary(missing) == NULL);
    CHECK(shell_source_scratch_exhausted());
    shell_source_operation_end();
  }
}

/* Conditional operands borrow the retained command, not the original input.
 * Exercise both inline and spilled bracket indexes, with a preceding command
 * to verify rebasing from a nonzero command offset. */
static void semantics_test_owned_conditional_subscripts(void) {
  static const char *const cases[] = {
      "[[ $(a[x]) == x ]]",
      "[[ $(a[[[[[[[[[x]]]]]]]]]) == x ]]",
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    for (unsigned flat = 0; flat < 2; ++flat) {
      size_t length = strlen(cases[i]);
      const char prefix[] = "echo before; ";
      size_t prefix_length = sizeof(prefix) - 1;
      char *source = malloc(prefix_length + length);
      CHECK(source != NULL);
      memcpy(source, prefix, prefix_length);
      memcpy(source + prefix_length, cases[i], length);
      shell_processed_commands_t processed = {0};
      shell_command_info_t *commands = NULL;
      size_t count = 0;
      if (flat) {
        CHECK(shell_process_command(source, prefix_length + length, NULL,
                                    &commands, &count) == SHELL_PROCESS_OK);
      } else {
        CHECK(shell_process_commands(source, prefix_length + length, NULL,
                                     &processed) == SHELL_PROCESS_OK);
        commands = processed.commands;
        count = processed.command_count;
      }
      free(source);
      CHECK(count == 2);
      const shell_command_info_t *condition = &commands[1];
      CHECK(condition->kind == SHELL_COMMAND_CONDITIONAL);
      CHECK(strcmp(condition->original_command, cases[i]) == 0);
      CHECK(condition->conditional_expression ==
            condition->original_command + 2);
      CHECK(condition->conditional_expression_length == length - 4);
      CHECK(condition->conditional_operand_count == 2);
      const char *op = strstr(cases[i], " == ");
      CHECK(op != NULL);
      CHECK(condition->conditional_operands[0] ==
            condition->original_command + 3);
      CHECK(condition->conditional_operand_lengths[0] ==
            (size_t)(op - cases[i] - 3));
      CHECK(memcmp(condition->conditional_operands[0], cases[i] + 3,
                   condition->conditional_operand_lengths[0]) == 0);
      CHECK(condition->conditional_operand_lengths[1] == 1 &&
            condition->conditional_operands[1][0] == 'x');
      if (flat)
        shell_command_infos_free(commands, count);
      else
        shell_processed_commands_free(&processed);
    }
  }
}

static void semantics_test_logical_comment_boundaries(void) {
  const shell_limits_t strict = {.max_subcommands = SHELL_MAX_SUBCOMMANDS,
                                 .strict_mode = true};
  for (size_t i = 0; i < sizeof(shellsplit_test_comment_words) /
                             sizeof(shellsplit_test_comment_words[0]);
       i++) {
    const char *source = shellsplit_test_comment_words[i].source;
    size_t length = strlen(source);
    shell_parse_result_t parsed = {0};
    shell_processed_commands_t processed = {0};
    shell_netstring_buffer_t sequence = {0};
    size_t count = 0;
    bool features = false;
    CHECK(shell_parse_fast(source, length, &strict, &parsed) == SHELL_OK);
    CHECK(parsed.count == 1 &&
          parsed.cmds[0].features == shellsplit_test_comment_words[i].features);
    shell_process_status_t status =
        shell_process_commands(source, length, NULL, &processed);
    if (status != SHELL_PROCESS_OK || processed.command_count != 1)
      fprintf(stderr, "comment boundary processor: %s status=%d count=%zu\n",
              source, status, processed.command_count);
    CHECK(status == SHELL_PROCESS_OK && processed.command_count == 1);
    CHECK(shell_build_netargv_sequence_buffer(source, length, NULL, &sequence,
                                              &count,
                                              &features) == SHELL_PROCESS_OK &&
          count == 1);
    shell_netstring_iter_t records;
    shell_netstring_view_t record = {0};
    CHECK(shell_netstring_iter_init(&records, sequence.data, sequence.length) ==
          SHELL_NETSTRING_OK);
    CHECK(shell_netstring_iter_next(&records, &record) == SHELL_NETSTRING_OK);
    if (processed.command_count == 1) {
      shell_netstring_buffer_t argv = {0};
      CHECK(shell_render_netargv_buffer(&processed.commands[0], NULL, &argv) ==
            SHELL_PROCESS_OK);
      const char *expected = shellsplit_test_comment_words[i].netargv;
      bool matches = argv.length == strlen(expected) &&
                     memcmp(argv.data, expected, argv.length) == 0;
      if (!matches)
        fprintf(stderr, "comment boundary argv: %s actual=%.*s expected=%s\n",
                source, (int)argv.length, argv.data, expected);
      CHECK(matches);
      CHECK(argv.length == record.payload_length &&
            memcmp(argv.data, record.payload, argv.length) == 0);
      shell_netstring_buffer_free(&argv);
    }
    CHECK(shell_netstring_iter_next(&records, &record) == SHELL_NETSTRING_DONE);
    shell_netstring_buffer_free(&sequence);
    shell_processed_commands_free(&processed);
    shell_dep_graph_t graph = {0};
    CHECK(shell_dep_graph_parse(source, length, "/", NULL, &graph) ==
          SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
  }
}

static void semantics_test_builtin_option_semantics(void) {
  static const struct {
    const char *prefix;
    const char *suffix;
  } contexts[] = {
      {"", ""},         {"command ", ""},
      {"builtin ", ""}, {"command builtin ", ""},
      {"time -p ", ""}, {"{ ", "; }"},
      {"( ", " )"},     {"printf \"$(", ")\""},
  };
  for (size_t c = 0; c < sizeof(contexts) / sizeof(contexts[0]); c++) {
    for (size_t i = 0; i < sizeof(shellsplit_test_builtin_options) /
                               sizeof(shellsplit_test_builtin_options[0]);
         i++) {
      char source[1024];
      int length = snprintf(
          source, sizeof(source), "%s%s%s", contexts[c].prefix,
          shellsplit_test_builtin_options[i].source, contexts[c].suffix);
      CHECK(length > 0 && (size_t)length < sizeof(source));
      bool supported = shellsplit_test_builtin_options[i].supported;
      bool syntax_supported =
          supported || shellsplit_test_builtin_options[i].stateful;
      if (shell_tokenizer_has_unsupported_semantics(source, (size_t)length) !=
          !syntax_supported)
        fprintf(stderr, "builtin option classification mismatch: %s\n", source);
      CHECK(shell_tokenizer_has_unsupported_semantics(source, (size_t)length) ==
            !syntax_supported);
      shell_process_status_t refusal =
          shellsplit_test_builtin_options[i].unmodeled
              ? SHELL_PROCESS_EUNMODELED
              : SHELL_PROCESS_EPARSE;
      shell_processed_commands_t processed = {0};
      CHECK(shell_process_commands(source, (size_t)length, NULL, &processed) ==
            (syntax_supported ? SHELL_PROCESS_OK : refusal));
      if (!syntax_supported)
        CHECK(processed.commands == NULL && processed.command_count == 0 &&
              processed.groups == NULL && processed.group_count == 0);
      shell_processed_commands_free(&processed);
      shell_dep_graph_t graph = {0};
      shell_dep_error_t graph_status =
          shell_dep_graph_parse(source, (size_t)length, NULL, NULL, &graph);
      bool unmodeled = shellsplit_test_builtin_options[i].unmodeled;
      shell_dep_error_t expected = unmodeled   ? SHELL_DEP_EUNMODELED
                                   : supported ? SHELL_DEP_OK
                                               : SHELL_DEP_EPARSE;
      if (graph_status != expected)
        fprintf(stderr,
                "builtin option graph classification mismatch: %s "
                "status=%d expected=%d\n",
                source, graph_status, expected);
      CHECK(graph_status == expected);
      if (expected == SHELL_DEP_OK)
        CHECK(shell_dep_graph_validate(&graph).valid);
      else
        CHECK(graph.node_count == 0 && graph.edge_count == 0);
      shell_netstring_buffer_t sequence = {0};
      size_t count = 0;
      bool features = false;
      /* A stage of only assignments and a redirect does real I/O without
       * argv, so netargv rejects it as it does a bare redirect, unless a
       * command substitution nests it outside the immediate list. */
      bool redirect_only = strstr(source, "OPTIND='fd=2' >/dev/null") != NULL &&
                           strchr(contexts[c].prefix, '$') == NULL;
      CHECK(shell_build_netargv_sequence_buffer(source, (size_t)length, NULL,
                                                &sequence, &count, &features) ==
            (syntax_supported && !redirect_only ? SHELL_PROCESS_OK : refusal));
      if (!syntax_supported || redirect_only)
        CHECK(sequence.data == NULL && sequence.length == 0 && count == 0 &&
              !features);
      shell_netstring_buffer_free(&sequence);
      shell_netstring_buffer_t raw = {0}, type = {0};
      CHECK(shell_build_anomaly_netseqs_buffer(source, (size_t)length, NULL,
                                               &raw, &type, &count) ==
            (syntax_supported ? SHELL_PROCESS_OK : refusal));
      if (!syntax_supported)
        CHECK(raw.data == NULL && type.data == NULL && count == 0);
      shell_netstring_buffer_free(&raw);
      shell_netstring_buffer_free(&type);
      shell_transformed_command_t **transformed = NULL;
      size_t transformed_count = 0;
      CHECK(shell_transform_command_line(source, (size_t)length, NULL,
                                         &transformed, &transformed_count) ==
            (syntax_supported ? SHELL_TRANSFORM_OK : SHELL_TRANSFORM_EPARSE));
      if (!syntax_supported)
        CHECK(transformed == NULL && transformed_count == 0);
      shell_transformed_command_list_free(transformed, transformed_count);
      shell_abstract_command_t *abstract = NULL;
      CHECK(shell_abstract_command_parse(source, (size_t)length, &abstract) ==
            (syntax_supported ? SHELL_ABSTRACT_OK : SHELL_ABSTRACT_EPARSE));
      if (!syntax_supported)
        CHECK(abstract == NULL);
      shell_abstract_command_free(abstract);
    }
  }
}

static void semantics_test_raw_token_classification(void) {
  static const struct {
    const char *text;
    shell_token_type_t expected;
  } cases[] = {
      {"\"quoted\"", SHELL_TOKEN_ARGUMENT},
      {"'quoted'", SHELL_TOKEN_ARGUMENT},
      {"$((1 + 2))", SHELL_TOKEN_ARITHMETIC},
      {"$(printf value)", SHELL_TOKEN_SUBSHELL},
      {"`printf value`", SHELL_TOKEN_SUBSHELL},
      /* An escaped line ending inside an opener leaves the same opener. */
      {"$\\\n(printf value)", SHELL_TOKEN_SUBSHELL},
      {"$(\\\n(1 + 2))", SHELL_TOKEN_ARITHMETIC},
      {"$((1 + 2)\\\n)", SHELL_TOKEN_ARITHMETIC},
      {"$1", SHELL_TOKEN_SPECIAL_VAR},
      {"${10}", SHELL_TOKEN_SPECIAL_VAR},
      {"$?", SHELL_TOKEN_SPECIAL_VAR},
      {"$-", SHELL_TOKEN_SPECIAL_VAR},
      {"$HOME", SHELL_TOKEN_VARIABLE},
      {"${HOME}", SHELL_TOKEN_VARIABLE},
      {"$(", SHELL_TOKEN_ARGUMENT},
      {"/etc/passwd", SHELL_TOKEN_ARGUMENT},
      {"./local", SHELL_TOKEN_ARGUMENT},
      {"../parent", SHELL_TOKEN_ARGUMENT},
      {".", SHELL_TOKEN_ARGUMENT},
      {"~", SHELL_TOKEN_ARGUMENT},
      {"~/child", SHELL_TOKEN_ARGUMENT},
      {"~user", SHELL_TOKEN_ARGUMENT},
      {"~1", SHELL_TOKEN_ARGUMENT},
      {"*.c", SHELL_TOKEN_GLOB},
      {"[ab].c", SHELL_TOKEN_GLOB},
      {"[", SHELL_TOKEN_ARGUMENT},
      {"--option", SHELL_TOKEN_ARGUMENT},
      {"-x", SHELL_TOKEN_ARGUMENT},
      {"-1", SHELL_TOKEN_ARGUMENT},
      {"---", SHELL_TOKEN_ARGUMENT},
      {"plain", SHELL_TOKEN_ARGUMENT},
  };

  CHECK(shell_classify_raw_token("", 0) == SHELL_TOKEN_END);
  /* The signature and raw classifier agree for option-shaped words whose
   * glob is supplied by an unquoted parameter value operand. */
  static const struct {
    const char *word;
    shell_token_type_t expected;
  } parameter_patterns[] = {
      {"-${X:-*}", SHELL_TOKEN_GLOB},
      {"--${1:+?}", SHELL_TOKEN_GLOB},
      {"-${X:-${Y:-*}}", SHELL_TOKEN_GLOB},
      {"-${X:-\"*\"}", SHELL_TOKEN_ARGUMENT},
      {"-\"${X:-*}\"", SHELL_TOKEN_ARGUMENT},
      {"-${X#*}", SHELL_TOKEN_ARGUMENT},
      {"${X:-*}", SHELL_TOKEN_VARIABLE},
      {"--dir/${X:-*}", SHELL_TOKEN_ARGUMENT},
  };
  for (size_t i = 0;
       i < sizeof(parameter_patterns) / sizeof(parameter_patterns[0]); i++) {
    CHECK(shell_classify_raw_token(parameter_patterns[i].word,
                                   strlen(parameter_patterns[i].word)) ==
          parameter_patterns[i].expected);
  }
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_token_type_t actual =
        shell_classify_raw_token(cases[i].text, strlen(cases[i].text));
    if (actual != cases[i].expected) {
      fprintf(stderr, "classification mismatch for %s: got %d, expected %d\n",
              cases[i].text, actual, cases[i].expected);
      semantics_failures++;
    }
  }
}

static shell_abstract_command_t *semantics_parse_abstract(const char *source) {
  shell_abstract_command_t *command = NULL;
  CHECK(shell_abstract_command_parse(source, strlen(source), &command) ==
        SHELL_ABSTRACT_OK);
  return command;
}

/* An operator on # or ! does not change the selected parameter name. */
static void semantics_test_special_parameter_metadata(void) {
  static const struct {
    const char *source, *name;
  } cases[] = {
      {"printf ${#:-fallback}", "#"},
      {"printf ${!:-fallback}", "!"},
      {"printf ${#-fallback}", "#"},
      {"printf ${#%suffix}", "#"},
      {"printf ${#?message}", "#"},
      {"printf ${#@Q}", "#"},
      {"printf \"${!:-fallback}\"", "!"},
      {"printf ${#?}", "?"},
      {"printf ${#}", "#"},
      {"printf ${!}", "!"},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_abstract_command_t *result = NULL;
    CHECK(shell_abstract_command_parse(cases[i].source, strlen(cases[i].source),
                                       &result) == SHELL_ABSTRACT_OK);
    CHECK(result && result->element_count == 1 && result->has_special_vars);
    const shell_abstract_element_t *element = result->elements[0];
    CHECK(element->type == SHELL_ABSTRACT_SV && element->data.var.is_braced &&
          element->data.var.name &&
          strcmp(element->data.var.name, cases[i].name) == 0);
    shell_abstract_command_free(result);
  }
}

/* Positional and special parameters are shell state, supplied by callback. */
static bool semantics_abstraction_parameter(shell_abstract_type_t type,
                                            const char *name, void *context,
                                            const char **value,
                                            size_t *value_length) {
  (void)context;
  if (type == SHELL_ABSTRACT_PV && strcmp(name, "1") == 0) {
    *value = "first";
  } else if (type == SHELL_ABSTRACT_SV && strcmp(name, "?") == 0) {
    *value = "status";
  } else {
    return false;
  }
  *value_length = strlen(*value);
  return true;
}

static void semantics_test_abstraction_expansion(void) {
  static const char *const environment[] = {"HOME=/home/test", "USER=alice",
                                            NULL};
  const shell_runtime_context_t context = {.env = environment,
                                           .cwd = "/workspace",
                                           .resolve_symlinks = false,
                                           .parameters =
                                               semantics_abstraction_parameter};
  shell_abstract_command_t *command = semantics_parse_abstract(
      "printf \"$USER\" ~/child ~other ./relative /absolute $1 $?");
  /* `~other` names another user's home, which the context cannot supply:
   * the command is incomplete, and every other element still resolves. */
  CHECK(command && !shell_abstract_command_expand(command, &context));
  bool saw_user = false;
  bool saw_home = false;
  bool saw_other_home = false;
  bool saw_relative = false;
  bool saw_absolute = false;
  bool saw_position = false;
  bool saw_special = false;
  for (size_t i = 0; command && i < command->element_count; i++) {
    shell_abstract_element_t *element = command->elements[i];
    if (element->type == SHELL_ABSTRACT_EV && element->data.var.name &&
        strcmp(element->data.var.name, "USER") == 0) {
      saw_user = element->expanded && strcmp(element->expanded, "alice") == 0;
    } else if (element->type == SHELL_ABSTRACT_HP &&
               strcmp(element->original, "~/child") == 0) {
      saw_home = element->expanded &&
                 strcmp(element->expanded, "/home/test/child") == 0;
    } else if (element->type == SHELL_ABSTRACT_HP &&
               strcmp(element->original, "~other") == 0) {
      saw_other_home = element->expanded == NULL;
    } else if (element->type == SHELL_ABSTRACT_RP) {
      saw_relative = element->expanded &&
                     strcmp(element->expanded, "/workspace/./relative") == 0;
    } else if (element->type == SHELL_ABSTRACT_AP) {
      saw_absolute =
          element->expanded && strcmp(element->expanded, "/absolute") == 0;
    } else if (element->type == SHELL_ABSTRACT_PV) {
      saw_position =
          element->expanded && strcmp(element->expanded, "first") == 0;
    } else if (element->type == SHELL_ABSTRACT_SV) {
      saw_special =
          element->expanded && strcmp(element->expanded, "status") == 0;
    }
  }
  CHECK(saw_user && saw_home && saw_other_home && saw_relative &&
        saw_absolute && saw_position && saw_special);
  CHECK(shell_abstract_command_find_element(command, "$MISSING_1") == NULL);

  shell_abstract_command_free(command);

  const shell_runtime_context_t no_environment = {
      .env = NULL, .cwd = NULL, .resolve_symlinks = false};
  char home_spelling[] = "~";
  char absolute_spelling[] = "/missing";
  shell_abstract_element_t missing_home = {.type = SHELL_ABSTRACT_HP,
                                           .original = home_spelling,
                                           .data.path.path = "~"};
  shell_abstract_element_t missing_home_path = {.type = SHELL_ABSTRACT_HP,
                                                .original = home_spelling,
                                                .data.path.path = NULL};
  shell_abstract_element_t missing_path = {.type = SHELL_ABSTRACT_AP,
                                           .original = absolute_spelling,
                                           .data.path.path = NULL};
  CHECK(shell_abstract_element_expand(&missing_home, &no_environment) == NULL);
  CHECK(shell_abstract_element_expand(&missing_home_path, &context) == NULL);
  CHECK(shell_abstract_element_expand(&missing_path, &context) == NULL);

  shell_abstract_command_t *resolvable =
      semantics_parse_abstract("printf /tmp");
  const shell_runtime_context_t resolve_context = {
      .env = environment, .cwd = "/workspace/", .resolve_symlinks = true};
  CHECK(resolvable &&
        shell_abstract_command_expand(resolvable, &resolve_context));
  shell_abstract_command_free(resolvable);

  /* The logical spelling decides a tilde prefix and the `>&` operator, so an
   * escaped line ending inside either changes nothing. An active brace
   * expansion is several words and resolves to none; escaped and quoted
   * braces are literal. */
  static const struct {
    const char *source;
    shell_abstract_type_t type;
    const char *expanded; /* NULL: unresolved */
  } logical_cases[] = {
      {"echo ~/x", SHELL_ABSTRACT_HP, "/home/test/x"},
      {"echo ~_apt/file", SHELL_ABSTRACT_HP, NULL},
      {"echo ~0a/file", SHELL_ABSTRACT_HP, NULL},
      {"echo ~\\\n/x", SHELL_ABSTRACT_HP, "/home/test/x"},
      {"echo ~\\\n", SHELL_ABSTRACT_HP, "/home/test"},
      {"echo /tmp/{a,b}", SHELL_ABSTRACT_AP, NULL},
      {"echo /tmp/{1..2}", SHELL_ABSTRACT_AP, NULL},
      {"echo /tmp/{1..1}", SHELL_ABSTRACT_AP, NULL},
      {"echo /tmp/\\{a,b\\}", SHELL_ABSTRACT_AP, "/tmp/{a,b}"},
      {"echo /tmp/'{a,b}'", SHELL_ABSTRACT_AP, "/tmp/{a,b}"},
  };
  for (size_t i = 0; i < sizeof(logical_cases) / sizeof(logical_cases[0]);
       i++) {
    shell_abstract_command_t *logical =
        semantics_parse_abstract(logical_cases[i].source);
    CHECK(logical && logical->element_count == 1 &&
          logical->elements[0]->type == logical_cases[i].type);
    if (!logical || logical->element_count != 1)
      continue;
    bool complete = shell_abstract_command_expand(logical, &context);
    const char *expanded = logical->elements[0]->expanded;
    CHECK(complete == (logical_cases[i].expanded != NULL));
    CHECK(logical_cases[i].expanded
              ? expanded && !strcmp(expanded, logical_cases[i].expanded)
              : expanded == NULL);
    shell_abstract_command_free(logical);
  }

  /* A literal span of a double-quoted word is read inside the quotes: the
   * tilde stays literal and a backslash survives before any byte but `$`,
   * a backtick, `"` and itself. */
  static const struct {
    const char *source;
    shell_abstract_type_t type;
    const char *expanded;
  } quoted_cases[] = {
      {"echo \"~/$X\"", SHELL_ABSTRACT_RP, "/workspace/~/"},
      {"echo \"x\\q/$X\"", SHELL_ABSTRACT_RP, "/workspace/x\\q/"},
      {"echo \"\\$/a/$X\"", SHELL_ABSTRACT_RP, "/workspace/$/a/"},
      {"echo \"/a\\\\b/$X\"", SHELL_ABSTRACT_AP, "/a\\b/"},
      {"echo \"a\\\n/b/$X\"", SHELL_ABSTRACT_RP, "/workspace/a/b/"},
      {"echo ~/$X", SHELL_ABSTRACT_HP, "/home/test/"},
      {"echo x\\q/$X", SHELL_ABSTRACT_RP, "/workspace/xq/"},
  };
  static const char *const quoted_environment[] = {"HOME=/home/test", "X=xyz",
                                                   NULL};
  const shell_runtime_context_t quoted_context = {.env = quoted_environment,
                                                  .cwd = "/workspace"};
  for (size_t i = 0; i < sizeof(quoted_cases) / sizeof(quoted_cases[0]); i++) {
    shell_abstract_command_t *quoted =
        semantics_parse_abstract(quoted_cases[i].source);
    CHECK(quoted && quoted->element_count == 2 &&
          quoted->elements[0]->type == quoted_cases[i].type);
    if (!quoted || quoted->element_count != 2)
      continue;
    CHECK(shell_abstract_command_expand(quoted, &quoted_context));
    CHECK(quoted->elements[0]->expanded &&
          !strcmp(quoted->elements[0]->expanded, quoted_cases[i].expanded));
    shell_abstract_command_free(quoted);
  }

  /* Executable substitutions of an expandable heredoc body belong to the
   * command that declared it: a quoted delimiter or plain text has none. */
  static const struct {
    const char *source;
    size_t commands;
    bool subshells[2]; /* has_subshells per command */
  } heredoc_cases[] = {
      {"cat <<EOF\n$(echo x)\nEOF", 1, {true}},
      {"cat <<EOF\n`echo x`\nEOF", 1, {true}},
      {"cat <<EOF\n${y:-$(echo x)}\nEOF", 1, {true}},
      {"cat <<'EOF'\n$(echo x)\nEOF", 1, {false}},
      {"cat <<EOF\n$((1 + 2))\nplain\nEOF", 1, {false}},
      {"cat <<A; cat <<B\n$(id)\nA\nplain\nB", 2, {true, false}},
      {"cat <<A; cat <<B\nplain\nA\n$(id)\nB", 2, {false, true}},
      {"cat <<A; cat <<'B'\n$(id)\nA\n$(id)\nB", 2, {true, false}},
      {"cat <<EOF\n$(echo x)\nEOF\ncat <<EOF\nplain\nEOF", 2, {true, false}},
  };
  for (size_t i = 0; i < sizeof(heredoc_cases) / sizeof(heredoc_cases[0]);
       i++) {
    const char *source = heredoc_cases[i].source;
    shell_command_t *commands = NULL;
    size_t command_count = 0;
    bool any = false;
    CHECK(shell_tokenize_commands(source, strlen(source), &commands,
                                  &command_count) == SHELL_TOKENIZE_OK &&
          command_count == heredoc_cases[i].commands);
    for (size_t c = 0; c < command_count && c < 2; c++) {
      CHECK(commands[c].has_subshells == heredoc_cases[i].subshells[c]);
      any |= heredoc_cases[i].subshells[c];
    }
    shell_commands_free(commands, command_count);
    shell_abstract_command_t *heredoc = semantics_parse_abstract(source);
    CHECK(heredoc && heredoc->has_cmd_subst == any);
    shell_abstract_command_free(heredoc);
  }

  /* A brace pair inside double quotes is literal, whichever side of an
   * expansion its fragment lies on. */
  static const char *const quoted_braces[] = {"echo \"$X~/{a,b}\"",
                                              "echo \"~/{a,b}$X\""};
  for (size_t i = 0; i < sizeof(quoted_braces) / sizeof(quoted_braces[0]);
       i++) {
    shell_abstract_command_t *braces =
        semantics_parse_abstract(quoted_braces[i]);
    CHECK(braces && shell_abstract_command_expand(braces, &quoted_context));
    bool found = false;
    for (size_t e = 0; braces && e < braces->element_count; e++)
      found |= braces->elements[e]->type == SHELL_ABSTRACT_RP &&
               braces->elements[e]->expanded &&
               !strcmp(braces->elements[e]->expanded, "/workspace/~/{a,b}");
    CHECK(found);
    shell_abstract_command_free(braces);
  }

  /* A directory-stack selector and an assignment-shaped tilde depend on state
   * or expand inside the word: neither is a literal path. */
  static const char *const unresolved_tildes[] = {
      "echo ~0/x", "echo ~+0/x",   "echo ~-0/x",
      "echo ~1/x", "echo x=~/foo", "echo x=a:~/foo",
  };
  for (size_t i = 0;
       i < sizeof(unresolved_tildes) / sizeof(unresolved_tildes[0]); i++) {
    shell_abstract_command_t *tilde =
        semantics_parse_abstract(unresolved_tildes[i]);
    CHECK(tilde && tilde->element_count == 1 &&
          !shell_abstract_command_expand(tilde, &quoted_context) &&
          tilde->elements[0]->expanded == NULL);
    shell_abstract_command_free(tilde);
  }

  /* The default or alternative operand of an unquoted parameter expansion is
   * globbed where the expansion is; patterns, enumeration, quoted operands
   * and quoted expansions are not pathname patterns. */
  static const struct {
    const char *source;
    bool globs;
  } default_globs[] = {
      {"echo ${X:-*}", true},
      {"echo ${X:-a*b}", true},
      {"echo ${X+a?}", true},
      {"echo ${X:-${Y:-*}}", true},
      {"echo pre${X:-*}post", true},
      {"echo \"${X:-*}\"", false},
      {"echo ${X:-\"*\"}", false},
      {"echo ${X:-\\*}", false},
      {"echo ${X#*}", false},
      {"echo ${X/a*/b}", false},
      /* The same expansion with escaped line endings, a special parameter as
       * the name, and a quoted expansion in an executable child. */
      {"echo $\\\n{X:-*.txt}", true},
      {"echo ${X\\\n:-*.txt}", true},
      {"echo ${X:\\\n-*.txt}", true},
      {"echo ${@:-*.txt}", true},
      {"echo ${*:-*.txt}", true},
      {"echo ${@:-\"*.txt\"}", false},
      {"echo \"$(echo \"${X:-*.txt}\")\"", false},
      {"echo ${X:-$(echo \"*\")}", false},
      /* The replacement of a pattern substitution is a word: its pattern and
       * the message of an error operator are not. */
      {"echo ${X/a/*.txt}", true},
      {"echo ${X//a/*.txt}", true},
      {"echo ${X/#a/*.txt}", true},
      {"echo ${X/%a/*.txt}", true},
      {"echo \"${X/a/*.txt}\"", false},
      {"echo ${X/a/\"*\"}", false},
      {"echo ${X/a\\/*/b}", false},
      {"echo ${X/a}", false},
      {"echo ${X:?*.txt}", false},
      {"echo ${X?*.txt}", false},
      {"echo ${X:?${Y:-*}}", false},
      {"echo ${X:+*.txt}", true},
      {"echo ${!X*}", false},
      {"echo ${X:-plain}", false},
  };
  for (size_t i = 0; i < sizeof(default_globs) / sizeof(default_globs[0]);
       i++) {
    shell_abstract_command_t *globbed =
        semantics_parse_abstract(default_globs[i].source);
    CHECK(globbed && globbed->has_globs == default_globs[i].globs);
    shell_abstract_command_free(globbed);
  }

  /* An explicit descriptor 1 is the same combined redirection as none. */
  static const char *const combined_output[] = {"echo >&/tmp/out",
                                                "echo 1>&/tmp/out"};
  for (size_t i = 0; i < sizeof(combined_output) / sizeof(combined_output[0]);
       i++) {
    shell_abstract_command_t *combined =
        semantics_parse_abstract(combined_output[i]);
    CHECK(combined && combined->has_redirects && !combined->has_abs_paths &&
          combined->element_count == 1 &&
          combined->elements[0]->type == SHELL_ABSTRACT_REDIR);
    shell_abstract_command_free(combined);
  }
  shell_abstract_command_t *duplicated =
      semantics_parse_abstract("echo 2>&/tmp/out");
  CHECK(duplicated && duplicated->has_abs_paths);
  shell_abstract_command_free(duplicated);

  /* A relative HOME names a directory below the context's CWD, never below
   * the analyzing process's own. */
  static const char *const relative_home[] = {"HOME=home", NULL};
  static const struct {
    const char *cwd;
    bool resolve;
    const char *expanded; /* NULL: unresolved */
  } home_cases[] = {
      {"/workspace", false, "/workspace/home/child"},
      {NULL, false, "home/child"},
      {NULL, true, NULL},
  };
  for (size_t i = 0; i < sizeof(home_cases) / sizeof(home_cases[0]); i++) {
    shell_abstract_command_t *home = semantics_parse_abstract("echo ~/child");
    shell_runtime_context_t home_context = {.env = relative_home,
                                            .cwd = home_cases[i].cwd,
                                            .resolve_symlinks =
                                                home_cases[i].resolve};
    CHECK(home && home->element_count == 1);
    bool complete = home && shell_abstract_command_expand(home, &home_context);
    CHECK(complete == (home_cases[i].expanded != NULL));
    CHECK(home &&
          (home_cases[i].expanded ? home->elements[0]->expanded &&
                                        !strcmp(home->elements[0]->expanded,
                                                home_cases[i].expanded)
                                  : home->elements[0]->expanded == NULL));
    shell_abstract_command_free(home);
  }
  /* A relative path with symlink resolution needs the context's CWD:
   * realpath would otherwise resolve it against the analyzer's directory. */
  shell_abstract_command_t *relative = semantics_parse_abstract("echo ./child");
  shell_runtime_context_t no_cwd = {.resolve_symlinks = true};
  CHECK(relative && !shell_abstract_command_expand(relative, &no_cwd) &&
        relative->elements[0]->expanded == NULL);
  shell_abstract_command_free(relative);

  shell_abstract_command_t *root_home = semantics_parse_abstract("echo ~");
  shell_runtime_context_t root_context = {
      .env = (const char *const[]){"HOME=tmp", NULL},
      .cwd = "/",
      .resolve_symlinks = true};
  char *canonical_tmp = realpath("/tmp", NULL);
  CHECK(root_home && canonical_tmp &&
        shell_abstract_command_expand(root_home, &root_context) &&
        root_home->elements[0]->expanded &&
        !strcmp(root_home->elements[0]->expanded, canonical_tmp));
  free(canonical_tmp);
  shell_abstract_command_free(root_home);

  /* The quote state of each expansion is its own, not the word's. */
  static const struct {
    const char *source;
    bool x_quoted, y_quoted;
  } quote_cases[] = {
      {"echo x\"$X\"$Y", true, false}, {"echo x$X\"$Y\"", false, true},
      {"echo \"$X\"$Y", true, false},  {"echo $X\"a$Y\"", false, true},
      {"echo \"a$X$Y\"", true, true},  {"echo $X$Y", false, false},
  };
  for (size_t i = 0; i < sizeof(quote_cases) / sizeof(quote_cases[0]); i++) {
    shell_abstract_command_t *quoted_word =
        semantics_parse_abstract(quote_cases[i].source);
    CHECK(quoted_word && quoted_word->element_count == 2);
    for (size_t e = 0; quoted_word && e < quoted_word->element_count; e++) {
      const shell_abstract_element_t *element = quoted_word->elements[e];
      bool expected = element->data.var.name[0] == 'X'
                          ? quote_cases[i].x_quoted
                          : quote_cases[i].y_quoted;
      CHECK(element->data.var.is_quoted == expected);
    }
    shell_abstract_command_free(quoted_word);
  }

  static const char *const legacy_operators[] = {
      "echo >& /tmp/out", "echo >\\\n& /tmp/out", "echo >&\\\n /tmp/out"};
  for (size_t i = 0; i < sizeof(legacy_operators) / sizeof(legacy_operators[0]);
       i++) {
    shell_abstract_command_t *legacy =
        semantics_parse_abstract(legacy_operators[i]);
    CHECK(legacy && legacy->has_redirects && !legacy->has_abs_paths &&
          legacy->element_count == 1 &&
          legacy->elements[0]->type == SHELL_ABSTRACT_REDIR);
    shell_abstract_command_free(legacy);
  }
}

/* The fragments of one shell word, as the abstraction reports them. A quote
 * delimiter bordering a literal fragment is not part of its value; a tilde
 * that does not start the word is literal, and a dollar sign that opens no
 * expansion belongs to its word. Each source lists its path elements, in
 * order, as type and decoded value; "$" stands for an expansion element. */
static void semantics_test_word_fragments(void) {
  static const struct {
    const char *source;
    const char *elements[4];
  } cases[] = {
      {"echo /foo\"$x\"", {"AP /foo", "$", NULL}},
      {"echo \"$x\"/foo", {"$", "AP /foo", NULL}},
      {"echo a/\"$x\"/b", {"RP a/", "$", "AP /b", NULL}},
      {"echo 'a'/\"$x\"'b'", {"RP a/", "$", NULL}},
      {"echo a\\\"b/\"$x\"", {"RP a\"b/", "$", NULL}},
      {"echo ${x}~/file", {"$", "RP ~/file", NULL}},
      {"echo $x~", {"$", NULL}},
      {"echo $'x'~/file", {"$", "RP ~/file", NULL}},
      {"echo $((1))~/file", {"$", "RP ~/file", NULL}},
      {"echo $x\\\n~/file", {"$", "RP ~/file", NULL}},
      {"echo ~/$x", {"HP ~/", "$", NULL}},
      {"echo $x ~/y", {"$", "HP ~/y", NULL}},
      {"echo $/foo", {"RP $/foo", NULL}},
      {"echo x$/foo", {"RP x$/foo", NULL}},
      {"echo $~/file", {"RP $~/file", NULL}},
      {"echo \\$/foo", {"RP $/foo", NULL}},
      {"echo $x$/foo", {"$", "RP $/foo", NULL}},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_abstract_command_t *command =
        semantics_parse_abstract(cases[i].source);
    size_t expected = 0;
    while (cases[i].elements[expected])
      expected++;
    CHECK(command && command->element_count == expected);
    for (size_t e = 0; command && e < expected && e < command->element_count;
         e++) {
      const shell_abstract_element_t *element = command->elements[e];
      char actual[64] = "$";
      if (element->type == SHELL_ABSTRACT_AP ||
          element->type == SHELL_ABSTRACT_RP ||
          element->type == SHELL_ABSTRACT_HP)
        snprintf(actual, sizeof(actual), "%s %s",
                 element->type == SHELL_ABSTRACT_AP   ? "AP"
                 : element->type == SHELL_ABSTRACT_RP ? "RP"
                                                      : "HP",
                 element->data.path.path ? element->data.path.path : "(null)");
      CHECK(strcmp(actual, cases[i].elements[e]) == 0);
    }
    shell_abstract_command_free(command);
  }
}

/* The logical spelling decides a word's typed signature: an escaped line ending
 * is erased, so it changes neither the end of a quoted word nor the length of
 * an option, and a glob in a later fragment of a word still outranks an option.
 */
static void semantics_test_logical_spelling_signatures(void) {
  static const struct {
    const char *plain, *continued;
  } pairs[] = {
      {"echo \"$x\"", "echo \"$x\"\\\n"},
      {"echo \"$x\" a", "echo \"$x\"\\\n a"},
      {"echo \"$@\"", "echo \"$@\"\\\n"},
      {"echo -", "echo -\\\n"},
      {"echo - a", "echo -\\\n a"},
  };
  for (size_t i = 0; i < sizeof(pairs) / sizeof(pairs[0]); i++) {
    shell_netstring_buffer_t plain = {0}, continued = {0};
    size_t count = 0;
    CHECK(shell_build_type_netseq_buffer(pairs[i].plain, strlen(pairs[i].plain),
                                         NULL, &plain,
                                         &count) == SHELL_PROCESS_OK &&
          shell_build_type_netseq_buffer(
              pairs[i].continued, strlen(pairs[i].continued), NULL, &continued,
              &count) == SHELL_PROCESS_OK &&
          plain.length == continued.length &&
          !memcmp(plain.data, continued.data, plain.length));
    shell_netstring_buffer_free(&plain);
    shell_netstring_buffer_free(&continued);
  }
  static const struct {
    const char *source, *record;
  } globs[] = {
      {"echo -a*", "12:4:echo,2:GB,,"},
      {"echo -${x}*", "12:4:echo,2:GB,,"},
      {"echo -$((1))*", "12:4:echo,2:GB,,"},
      {"echo -$((1))\\*", "13:4:echo,3:OPT,,"},
      {"echo -$((1))", "13:4:echo,3:OPT,,"},
      /* The value operand of an unquoted expansion is globbed where the
       * expansion stands, as both tokenizers report; quoting or escaping the
       * pattern, the ${x:?word} message and pattern removal are not. */
      {"echo -${x:-*}", "12:4:echo,2:GB,,"},
      {"echo -${x:-@(a|b)}", "12:4:echo,2:GB,,"},
      {"echo -${x/a/*}", "12:4:echo,2:GB,,"},
      {"echo -${x:-\"*\"}", "13:4:echo,3:OPT,,"},
      {"echo -${x:-\\*}", "13:4:echo,3:OPT,,"},
      {"echo -${x:?*}", "13:4:echo,3:OPT,,"},
      {"echo -${x#*}", "13:4:echo,3:OPT,,"},
      {"echo ${x:-*}", "12:4:echo,2:EV,,"},
  };
  for (size_t i = 0; i < sizeof(globs) / sizeof(globs[0]); i++) {
    shell_netstring_buffer_t type = {0};
    size_t count = 0;
    CHECK(shell_build_type_netseq_buffer(globs[i].source,
                                         strlen(globs[i].source), NULL, &type,
                                         &count) == SHELL_PROCESS_OK &&
          type.length == strlen(globs[i].record) &&
          !memcmp(type.data, globs[i].record, type.length));
    shell_netstring_buffer_free(&type);
  }
  /* A variable-name enumeration selects several names, whatever its spelling:
   * none is a static name. */
  static const char *const enumerations[] = {
      "echo ${!prefix*}", "echo ${!prefix*\\\n}", "echo ${!prefix\\\n*}",
      "echo ${!prefix@}", "echo \"${!prefix@\\\n}\""};
  for (size_t i = 0; i < sizeof(enumerations) / sizeof(enumerations[0]); i++) {
    shell_abstract_command_t *command =
        semantics_parse_abstract(enumerations[i]);
    CHECK(command && command->element_count == 1 &&
          command->elements[0]->type == SHELL_ABSTRACT_EV &&
          command->elements[0]->data.var.name == NULL);
    shell_abstract_command_free(command);
  }
}

static void semantics_test_canonical_sequences(void) {
  static const char input[] =
      "printf \"$HOME\" $1 $? /absolute ./relative ~/home *.c "
      "$(printf nested) $((1 + 2)) --option; { printf child; }";
  shell_netstring_buffer_t type_netseq = {0};
  shell_netstring_buffer_t command_netseq = {0};
  shell_netstring_buffer_t anomaly_type_netseq = {0};
  size_t count = 0;
  size_t type_count = 0;
  size_t record_count = 0;
  CHECK(shell_build_type_netseq_buffer(input, strlen(input), NULL, &type_netseq,
                                       &type_count) == SHELL_PROCESS_OK);
  /* The command substitution is an execution stage in addition to the
   * enclosing command and the brace-group child. */
  CHECK(type_netseq.data && type_count == 3 &&
        shell_netstring_validate(type_netseq.data, type_netseq.length,
                                 &record_count) == SHELL_NETSTRING_OK &&
        record_count == type_count);
  CHECK(shell_build_anomaly_netseqs_buffer(
            input, strlen(input), NULL, &command_netseq, &anomaly_type_netseq,
            &count) == SHELL_PROCESS_OK);
  CHECK(command_netseq.data && anomaly_type_netseq.data &&
        count == type_count &&
        shell_netstring_validate(command_netseq.data, command_netseq.length,
                                 NULL) == SHELL_NETSTRING_OK &&
        shell_netstring_validate(anomaly_type_netseq.data,
                                 anomaly_type_netseq.length,
                                 NULL) == SHELL_NETSTRING_OK);
  shell_netstring_buffer_free(&type_netseq);
  shell_netstring_buffer_free(&command_netseq);
  shell_netstring_buffer_free(&anomaly_type_netseq);

  const shell_process_limits_t tiny = {1, SIZE_MAX, 0};
  type_netseq = (shell_netstring_buffer_t){0};
  count = 0;
  CHECK(shell_build_type_netseq_buffer("echo value", strlen("echo value"),
                                       &tiny, &type_netseq,
                                       &count) == SHELL_PROCESS_EOUTPUT_LIMIT);
  CHECK(type_netseq.data == NULL && count == 0);
  command_netseq = (shell_netstring_buffer_t){0};
  anomaly_type_netseq = (shell_netstring_buffer_t){0};
  CHECK(shell_build_anomaly_netseqs_buffer(
            "while true; do :; done", strlen("while true; do :; done"), NULL,
            &command_netseq, &anomaly_type_netseq,
            &count) == SHELL_PROCESS_EUNMODELED);
  CHECK(command_netseq.data == NULL && anomaly_type_netseq.data == NULL &&
        count == 0);
}

/* Leading assignments change the command's environment but are not argv:
 * argv[0] is the executable, and the assignments are reported as a shell
 * feature instead of being rendered as words. */
static void semantics_test_assignment_prefix_is_not_argv(void) {
  static const struct {
    const char *source;
    shell_process_status_t status;
    const char *netargv; /* NUL-free expected sequence, if status is OK */
    size_t count;
    bool features;
  } cases[] = {
      {"x=1 echo hi", SHELL_PROCESS_OK, "12:4:echo,2:hi,,", 1, true},
      {"FOO=1 BAR+=2 ls -l", SHELL_PROCESS_OK, "10:2:ls,2:-l,,", 1, true},
      {"x=$(echo a) echo b", SHELL_PROCESS_OK, "11:4:echo,1:b,,", 1, true},
      {"x='a b' y=\"$z\" cmd", SHELL_PROCESS_OK, "6:3:cmd,,", 1, true},
      /* Only leading words are assignments. */
      {"echo x=1", SHELL_PROCESS_OK, "13:4:echo,3:x=1,,", 1, false},
      {"env x=1 echo", SHELL_PROCESS_OK, "19:3:env,3:x=1,4:echo,,", 1, false},
      {"\"x\"=1 echo", SHELL_PROCESS_OK, "13:3:x=1,4:echo,,", 1, false},
      /* A stage of only assignments runs nothing: no record, but flagged. */
      {"x=1", SHELL_PROCESS_OK, "", 0, true},
      {"x=1 y=2", SHELL_PROCESS_OK, "", 0, true},
      {"PATH=/tmp/x; ls", SHELL_PROCESS_OK, "5:2:ls,,", 1, true},
      {"x=1 & ls", SHELL_PROCESS_OK, "5:2:ls,,", 1, true},
      /* Assignment plus a redirect or pipe is real I/O without argv. */
      {"x=1 >f", SHELL_PROCESS_EPARSE, NULL, 0, false},
      {"x=1 | cat", SHELL_PROCESS_EPARSE, NULL, 0, false},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_netstring_buffer_t sequence = {0};
    size_t count = 0;
    bool features = false;
    shell_process_status_t status = shell_build_netargv_sequence_buffer(
        cases[i].source, strlen(cases[i].source), NULL, &sequence, &count,
        &features);
    if (status != cases[i].status)
      fprintf(stderr, "assignment prefix: %s status=%d\n", cases[i].source,
              status);
    CHECK(status == cases[i].status);
    if (status == SHELL_PROCESS_OK) {
      size_t expected = strlen(cases[i].netargv);
      if (sequence.length != expected ||
          (expected && memcmp(sequence.data, cases[i].netargv, expected) != 0))
        fprintf(stderr, "assignment prefix: %s rendered %.*s\n",
                cases[i].source, (int)sequence.length,
                (const char *)sequence.data);
      CHECK(sequence.length == expected &&
            (expected == 0 ||
             memcmp(sequence.data, cases[i].netargv, expected) == 0));
      CHECK(count == cases[i].count && features == cases[i].features);
    }
    shell_netstring_buffer_free(&sequence);
  }

  /* The per-command record keeps every word and says how many lead. */
  shell_processed_commands_t processed = {0};
  static const char source[] = "A=1 B=2 ls -l";
  CHECK(shell_process_commands(source, strlen(source), NULL, &processed) ==
        SHELL_PROCESS_OK);
  CHECK(processed.command_count == 1);
  const shell_command_info_t *info = &processed.commands[0];
  CHECK(info->command_token_count == 4 && info->assignment_prefix_count == 2);
  CHECK(shell_command_info_has_dangerous_features(info));
  shell_netstring_buffer_t rendered = {0};
  CHECK(shell_render_netargv_buffer(info, NULL, &rendered) == SHELL_PROCESS_OK);
  CHECK(rendered.length == strlen("2:ls,2:-l,") &&
        memcmp(rendered.data, "2:ls,2:-l,", rendered.length) == 0);
  shell_netstring_buffer_free(&rendered);
  shell_processed_commands_free(&processed);
  static const char plain[] = "echo A=1";
  CHECK(shell_process_commands(plain, strlen(plain), NULL, &processed) ==
        SHELL_PROCESS_OK);
  CHECK(processed.commands[0].assignment_prefix_count == 0 &&
        !shell_command_info_has_dangerous_features(&processed.commands[0]));
  shell_processed_commands_free(&processed);

  /* Anomaly sequences name the executable too, and keep an assignment-only
   * stage as an explicit stage with the empty sentinel. */
  shell_netstring_buffer_t raw = {0}, type = {0};
  size_t count = 0;
  static const char anomaly[] = "FOO=1 ls; x=2";
  CHECK(shell_build_anomaly_netseqs_buffer(anomaly, strlen(anomaly), NULL, &raw,
                                           &type, &count) == SHELL_PROCESS_OK);
  CHECK(count == 2 && raw.length == strlen("2:ls,0:,") &&
        memcmp(raw.data, "2:ls,0:,", raw.length) == 0);
  shell_netstring_buffer_free(&raw);
  shell_netstring_buffer_free(&type);
}

static void semantics_test_netstring_error_boundaries(void) {
  FILE *stream = tmpfile();
  unsigned char *record = NULL;
  size_t record_length = 0;
  bool stream_rejected = false;
  CHECK(shell_netstring_validate("1", 1, NULL) == SHELL_NETSTRING_EFORMAT);
  CHECK(shell_netstring_validate("1:a", 3, NULL) == SHELL_NETSTRING_EFORMAT);
  if (stream) {
    stream_rejected = fwrite("1:aX", 1, 4, stream) == 4;
    rewind(stream);
    stream_rejected =
        stream_rejected &&
        shell_netstring_read_stream(stream, 0, &record, &record_length) ==
            SHELL_NETSTRING_EFORMAT &&
        record == NULL && record_length == 0;
  }
  CHECK(stream_rejected);
  if (stream)
    fclose(stream);
}

/* Producer-owned compound tails belong to the final body record, whereas a
 * redirect-only command after a list boundary owns a real execution stage.
 * Exercise actual records, never synthetic out-of-span marker objects. This
 * suite runs against both the test-instrumented and shipping implementations.
 */
static void semantics_test_compound_record_boundaries(void) {
  static const struct {
    const char *source;
    const char *argv[3];
    const char *anomaly;
    const char *tail;
    size_t tail_record;
  } cases[] = {
      {"{ echo ok; } >out", {"4:echo,2:ok,"}, "4:echo,", ">out", 0},
      {"(echo ok) >out", {"4:echo,2:ok,"}, "4:echo,", ">out", 0},
      {"({ echo ok; }) >out", {"4:echo,2:ok,"}, "4:echo,", ">out", 0},
      {"({(echo ok)}) >out", {"4:echo,2:ok,"}, "4:echo,", ">out", 0},
      {"time ({ echo ok; }) >out", {"4:echo,2:ok,"}, "4:echo,", ">out", 0},
      {"time ({(echo ok)})", {"4:echo,2:ok,"}, "4:echo,", NULL, 0},
      {"({ echo a; echo b; }) | cat",
       {"4:echo,1:a,", "4:echo,1:b,", "3:cat,"},
       "4:echo,4:echo,3:cat,",
       NULL,
       0},
      {"time -p { echo ok; } >out", {"4:echo,2:ok,"}, "4:echo,", ">out", 0},
      {"time -p (echo ok) >out", {"4:echo,2:ok,"}, "4:echo,", ">out", 0},
      {"{ time cat; }", {"3:cat,"}, "3:cat,", NULL, 0},
      {"(time -p cat)", {"3:cat,"}, "3:cat,", NULL, 0},
      {"(cat <<<body)", {"3:cat,"}, "3:cat,", NULL, 0},
      {"time (cat <<<body)", {"3:cat,"}, "3:cat,", NULL, 0},
      {"(time -p (cat <<<body))", {"3:cat,"}, "3:cat,", NULL, 0},
      {"(cat <<<'a)b')", {"3:cat,"}, "3:cat,", NULL, 0},
      {"(cat <<<a\\)b)", {"3:cat,"}, "3:cat,", NULL, 0},
      {"(cat <<<$'a)b')", {"3:cat,"}, "3:cat,", NULL, 0},
      {"(cat <<<body |& cat)", {"3:cat,", "3:cat,"}, "3:cat,3:cat,", NULL, 0},
      {"{ ! cat; }", {"3:cat,"}, "3:cat,", NULL, 0},
      {"{ ! time -p cat; }", {"3:cat,"}, "3:cat,", NULL, 0},
      {"{ { ! time -p cat; }; }", {"3:cat,"}, "3:cat,", NULL, 0},
      {"{ time cat | printf x; }",
       {"3:cat,", "6:printf,1:x,"},
       "3:cat,6:printf,",
       NULL,
       0},
      {"{ time cat <<'EOF'; } |& cat\nliteral $(ignored)\nEOF\n",
       {"3:cat,", "3:cat,"},
       "3:cat,3:cat,",
       NULL,
       0},
      {"{ { echo ok; } >inner; } >outer",
       {"4:echo,2:ok,"},
       "4:echo,",
       ">outer",
       0},
      {"{ echo a; echo b; } >out",
       {"4:echo,1:a,", "4:echo,1:b,"},
       "4:echo,4:echo,",
       ">out",
       1},
      {"{ echo ok; } \\\n>out", {"4:echo,2:ok,"}, "4:echo,", ">out", 0},
      {"{ echo ok; } >'two words'",
       {"4:echo,2:ok,"},
       "4:echo,",
       ">'two words'",
       0},
      {"{ echo ok; } {fd}>out", {"4:echo,2:ok,"}, "4:echo,", "{fd}>out", 0},
      {"{ echo ok; } |& cat",
       {"4:echo,2:ok,", "3:cat,"},
       "4:echo,3:cat,",
       NULL,
       0},
      {"{ echo ok; } <<'EOF'\nliteral\nEOF\n",
       {"4:echo,2:ok,"},
       "4:echo,",
       "<<'EOF'",
       0},
      {"{ cat; } <<EOF\n$(printf body)\nEOF\n",
       {"3:cat,"},
       "3:cat,6:printf,",
       "<<EOF",
       0},
      {"{ { cat; } <<'INNER'\none\nINNER\n} <<'OUTER'\ntwo\nOUTER\n",
       {"3:cat,"},
       "3:cat,",
       "<<'OUTER'",
       0},
      {"{ echo ok; } >out; >next",
       {"4:echo,2:ok,", ""},
       "4:echo,0:,",
       ">out",
       0},
      {"{ echo ok; } >out\n>next",
       {"4:echo,2:ok,", ""},
       "4:echo,0:,",
       ">out",
       0},
      {"time { echo ok; } >out && >next",
       {"4:echo,2:ok,", ""},
       "4:echo,0:,",
       ">out",
       0},
      {"{ echo ok; } >out | >next",
       {"4:echo,2:ok,", ""},
       "4:echo,0:,",
       ">out",
       0},
      {"{ echo ok; } >out & >next",
       {"4:echo,2:ok,", ""},
       "4:echo,0:,",
       ">out",
       0},
      {"{ echo ok; } <<'EOF'\nbody\nEOF\n>next",
       {"4:echo,2:ok,", ""},
       "4:echo,0:,",
       "<<'EOF'",
       0},
      {"time -p { echo ok; } <<'EOF'\nbody\nEOF\n>next",
       {"4:echo,2:ok,", ""},
       "4:echo,0:,",
       "<<'EOF'",
       0},
      {"(echo ok) <<'EOF'\nbody\nEOF\n>next",
       {"4:echo,2:ok,", ""},
       "4:echo,0:,",
       "<<'EOF'",
       0},
      {"{ { echo ok; } <<'EOF'\nbody\nEOF\n} >out\n>next",
       {"4:echo,2:ok,", ""},
       "4:echo,0:,",
       ">out",
       0},
      {"{ >inside; } >out", {""}, "0:,", ">out", 0},
      {"time { >inside; } >out", {""}, "0:,", ">out", 0},
  };
  for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
    const char *source = cases[c].source;
    size_t length = strlen(source);
    size_t expected_count = 0;
    bool policyable = true;
    while (expected_count < 3 && cases[c].argv[expected_count]) {
      policyable = policyable && cases[c].argv[expected_count][0] != '\0';
      expected_count++;
    }
    for (unsigned producer = 0; producer < 2; producer++) {
      shell_command_t *commands = NULL;
      size_t count = 0;
      bool parsed =
          producer == 0
              ? shell_tokenize_commands(source, length, &commands, &count) ==
                    SHELL_TOKENIZE_OK
              : shell_processed_commands_parse(source, length, NULL, &commands,
                                               &count) == SHELL_PROCESS_OK;
      CHECK(parsed && count == expected_count);
      bool tail_found = cases[c].tail == NULL;
      size_t tail_position =
          cases[c].tail ? (size_t)(strstr(source, cases[c].tail) - source) : 0;
      for (size_t i = 0; i < count && i < expected_count; i++) {
        const shell_command_t *command = &commands[i];
        CHECK(command->token_count != 0 && command->tokens != NULL &&
              command->start_pos <= command->end_pos &&
              command->end_pos <= length);
        size_t words = 0;
        CHECK(shell_netstring_validate(cases[c].argv[i],
                                       strlen(cases[c].argv[i]),
                                       &words) == SHELL_NETSTRING_OK);
        CHECK(shell_processed_command_word_count(command) == words);
        for (size_t t = 0; t < command->token_count; t++) {
          const shell_token_t *token = &command->tokens[t];
          bool contained =
              token->position >= command->start_pos &&
              token->position <= command->end_pos &&
              token->length <= command->end_pos - token->position &&
              token->start == source + token->position;
          if (!contained)
            fprintf(stderr,
                    "compound record span mismatch: %s producer=%u record=%zu "
                    "span=%zu..%zu token=%zu..%zu\n",
                    source, producer, i, command->start_pos, command->end_pos,
                    token->position, token->position + token->length);
          CHECK(contained);
          if (cases[c].tail && token->position == tail_position) {
            CHECK(i == cases[c].tail_record && command->ends_group);
            tail_found = true;
          }
        }
        shell_transformed_command_t *transformed = NULL;
        CHECK(shell_transform_command(command, NULL, &transformed) ==
                  SHELL_TRANSFORM_OK &&
              transformed != NULL &&
              transformed->token_count == command->token_count &&
              strlen(transformed->original_command) ==
                  command->end_pos - command->start_pos &&
              memcmp(transformed->original_command, source + command->start_pos,
                     command->end_pos - command->start_pos) == 0);
        shell_transformed_command_free(transformed);
      }
      CHECK(tail_found);
      shell_commands_free(commands, count);
    }

    shell_command_info_t *flat = NULL;
    size_t count = 0;
    CHECK(shell_process_command(source, length, NULL, &flat, &count) ==
              SHELL_PROCESS_OK &&
          count == expected_count);
    for (size_t i = 0; i < count && i < expected_count; i++) {
      shell_netstring_buffer_t argv = {0};
      CHECK(shell_render_netargv_buffer(&flat[i], NULL, &argv) ==
                SHELL_PROCESS_OK &&
            argv.length == strlen(cases[c].argv[i]) &&
            memcmp(argv.data, cases[c].argv[i], argv.length) == 0);
      shell_netstring_buffer_free(&argv);
    }
    shell_command_infos_free(flat, count);

    shell_netstring_buffer_t policy = {0}, raw = {0}, typed = {0};
    bool features = false;
    shell_process_status_t status = shell_build_netargv_sequence_buffer(
        source, length, NULL, &policy, &count, &features);
    if (policyable) {
      if (status != SHELL_PROCESS_OK || count != expected_count || !features)
        fprintf(stderr,
                "compound policy sequence: %s status=%d count=%zu "
                "expected=%zu features=%d\n",
                source, status, count, expected_count, features);
      CHECK(status == SHELL_PROCESS_OK && count == expected_count && features);
      shell_netstring_iter_t iter;
      shell_netstring_view_t record;
      CHECK(shell_netstring_iter_init(&iter, policy.data, policy.length) ==
            SHELL_NETSTRING_OK);
      for (size_t i = 0; i < expected_count; i++)
        CHECK(shell_netstring_iter_next(&iter, &record) == SHELL_NETSTRING_OK &&
              record.payload_length == strlen(cases[c].argv[i]) &&
              memcmp(record.payload, cases[c].argv[i], record.payload_length) ==
                  0);
      CHECK(shell_netstring_iter_next(&iter, &record) == SHELL_NETSTRING_DONE);
    } else {
      CHECK(status == SHELL_PROCESS_EPARSE && policy.data == NULL &&
            policy.length == 0 && count == 0 && !features);
    }
    CHECK(shell_build_anomaly_netseqs_buffer(source, length, NULL, &raw, &typed,
                                             &count) == SHELL_PROCESS_OK &&
          raw.length == strlen(cases[c].anomaly) &&
          memcmp(raw.data, cases[c].anomaly, raw.length) == 0);
    size_t raw_count = 0, typed_count = 0;
    CHECK(shell_netstring_validate(raw.data, raw.length, &raw_count) ==
              SHELL_NETSTRING_OK &&
          shell_netstring_validate(typed.data, typed.length, &typed_count) ==
              SHELL_NETSTRING_OK &&
          raw_count == count && typed_count == count);
    shell_netstring_iter_t raw_iter, typed_iter;
    shell_netstring_view_t raw_record, typed_record;
    CHECK(shell_netstring_iter_init(&raw_iter, raw.data, raw.length) ==
              SHELL_NETSTRING_OK &&
          shell_netstring_iter_init(&typed_iter, typed.data, typed.length) ==
              SHELL_NETSTRING_OK);
    while (shell_netstring_iter_next(&raw_iter, &raw_record) ==
           SHELL_NETSTRING_OK) {
      bool has_typed = shell_netstring_iter_next(&typed_iter, &typed_record) ==
                       SHELL_NETSTRING_OK;
      CHECK(has_typed);
      if (has_typed && raw_record.payload_length == 0)
        CHECK(typed_record.payload_length == 3 &&
              memcmp(typed_record.payload, "0:,", 3) == 0);
    }
    CHECK(shell_netstring_iter_next(&typed_iter, &typed_record) ==
          SHELL_NETSTRING_DONE);
    shell_netstring_buffer_free(&policy);
    shell_netstring_buffer_free(&raw);
    shell_netstring_buffer_free(&typed);
  }
}

static void semantics_test_processed_command_conveniences(void) {
  static const char input[] = "printf 'two words' > /tmp/out";
  shell_command_info_t *infos = NULL;
  size_t info_count = 0;
  size_t netargv_length = 0;
  size_t written = 0;
  char netargv[64] = {0};
  shell_netstring_buffer_t rendered = {0};
  CHECK(shell_process_command(input, sizeof(input) - 1, NULL, &infos,
                              &info_count) == SHELL_PROCESS_OK);
  CHECK(infos && info_count == 1 && infos[0].has_redirections &&
        shell_measure_netargv(&infos[0], &netargv_length) == SHELL_PROCESS_OK &&
        netargv_length < sizeof(netargv) &&
        shell_write_netargv(&infos[0], netargv, netargv_length + 1, &written) ==
            SHELL_PROCESS_OK &&
        written == netargv_length &&
        shell_netstring_validate(netargv, written, NULL) ==
            SHELL_NETSTRING_OK &&
        shell_render_netargv_buffer(&infos[0], NULL, &rendered) ==
            SHELL_PROCESS_OK &&
        (strlen(netargv) != rendered.length ||
         memcmp(netargv, rendered.data, strlen(netargv))) == 0);
  shell_netstring_buffer_free(&rendered);

  const shell_process_limits_t tiny = {1, SIZE_MAX, 0};
  CHECK(shell_write_netargv(&infos[0], netargv, netargv_length, &written) ==
            SHELL_PROCESS_EOUTPUT_LIMIT &&
        shell_render_netargv_buffer(&infos[0], &tiny, &rendered) ==
            SHELL_PROCESS_EOUTPUT_LIMIT &&
        rendered.data == NULL);
  shell_command_infos_free(infos, info_count);

  infos = NULL;
  info_count = 0;
  CHECK(shell_process_command("echo value", strlen("echo value"), &tiny, &infos,
                              &info_count) == SHELL_PROCESS_EOUTPUT_LIMIT &&
        infos == NULL && info_count == 0);

  infos = NULL;
  info_count = 0;
  rendered = (shell_netstring_buffer_t){0};
  netargv_length = SIZE_MAX;
  CHECK(shell_process_command("> /tmp/out", strlen("> /tmp/out"), NULL, &infos,
                              &info_count) == SHELL_PROCESS_OK &&
        infos != NULL && info_count == 1 && infos[0].command_token_count == 0 &&
        infos[0].has_redirections &&
        shell_measure_netargv(&infos[0], &netargv_length) == SHELL_PROCESS_OK &&
        netargv_length == 0 &&
        shell_render_netargv_buffer(&infos[0], NULL, &rendered) ==
            SHELL_PROCESS_OK &&
        rendered.data != NULL &&
        (rendered.length != sizeof("") - 1 ||
         memcmp(rendered.data, "", rendered.length)) == 0);
  shell_netstring_buffer_free(&rendered);
  shell_command_infos_free(infos, info_count);

  /* Source words use fragment truncation; directly supplied canonical argv
   * continues to preserve its binary payload. */
  static const char binary_source[] = "printf $'a\\0b'";
  shell_token_t binary_tokens[] = {
      {.type = SHELL_TOKEN_COMMAND, .start = "printf", .length = 6},
      {.type = SHELL_TOKEN_ARGUMENT, .start = "a\0b", .length = 3},
  };
  shell_command_info_t binary_info = {
      .command_tokens = binary_tokens,
      .command_token_count = 2,
  };
  shell_netstring_buffer_t binary_argv = {0};
  shell_netstring_buffer_t binary_sequence = {0};
  size_t records = 0;
  size_t sequence_count = 0;
  bool has_features = true;
  infos = NULL;
  info_count = 0;
  CHECK(shell_process_command(binary_source, sizeof(binary_source) - 1, NULL,
                              &infos, &info_count) == SHELL_PROCESS_OK &&
        infos != NULL && info_count == 1 &&
        shell_render_netargv_buffer(&binary_info, NULL, &binary_argv) ==
            SHELL_PROCESS_OK &&
        shell_netstring_validate(binary_argv.data, binary_argv.length,
                                 &records) == SHELL_NETSTRING_OK &&
        records == 2 && memchr(binary_argv.data, '\0', binary_argv.length) &&
        shell_build_netargv_sequence_buffer(
            binary_source, sizeof(binary_source) - 1, NULL, &binary_sequence,
            &sequence_count, &has_features) == SHELL_PROCESS_OK &&
        sequence_count == 1 && !has_features &&
        binary_sequence.length == strlen("13:6:printf,1:a,,") &&
        !memcmp(binary_sequence.data, "13:6:printf,1:a,,",
                binary_sequence.length));
  shell_command_infos_free(infos, info_count);
  shell_netstring_buffer_free(&binary_sequence);
  shell_netstring_buffer_free(&binary_argv);

  /* The measure/write and visitor forms are the allocation-free boundary for
   * callers that need decoded bytes. In particular, a visitor may stop after
   * a useful prefix without turning a valid ANSI-C or escaped word into an
   * error. */
  semantics_source_capture_t decoded = {.stop_after = 2};
  size_t decoded_length = SIZE_MAX;
  CHECK(shell_visit_decoded_word("$'a\\0b'", strlen("$'a\\0b'"),
                                 semantics_capture_decoded_byte, &decoded,
                                 &decoded_length) == SHELL_PROCESS_OK &&
        decoded_length == 2 && decoded.length == 2 && decoded.bytes[0] == 'a' &&
        decoded.bytes[1] == '\0');
  decoded = (semantics_source_capture_t){.stop_after = 2};
  decoded_length = SIZE_MAX;
  CHECK(shell_visit_decoded_word("a\\ bc", strlen("a\\ bc"),
                                 semantics_capture_decoded_byte, &decoded,
                                 &decoded_length) == SHELL_PROCESS_OK &&
        decoded_length == 2 && decoded.length == 2 && decoded.bytes[0] == 'a' &&
        decoded.bytes[1] == ' ');
  /* The second dollar in $$ is already owned by a special parameter. A
   * following ordinary quote must not acquire ANSI-C semantics. */
  static const struct {
    const char *word;
    const char *expected;
  } pid_words[] = {
      {"$$'\\n'", "$$\\n"},       {"$$'\\e'", "$$\\e"},
      {"$$'\\x00'", "$$\\x00"},   {"$$'\\u00e9'", "$$\\u00e9"},
      {"$\\\n$'\\n'", "$$\\n"},   {"$$$'\\n'", "$$\n"},
      {"\\$$'\\n'", "$\n"},       {"\"$$'\\n'\"", "$$'\\n'"},
      {"$$\"a\\\"b\"", "$$a\"b"},
  };
  for (size_t i = 0; i < sizeof(pid_words) / sizeof(pid_words[0]); ++i) {
    const char *word = pid_words[i].word;
    size_t length = strlen(word), expected = strlen(pid_words[i].expected);
    char bytes[64];
    size_t measured = 0, written = 0;
    CHECK(shell_measure_decoded_word(word, length, &measured) ==
              SHELL_PROCESS_OK &&
          measured == expected);
    CHECK(shell_write_decoded_word(word, length, bytes, sizeof(bytes),
                                   &written) == SHELL_PROCESS_OK &&
          written == expected &&
          !memcmp(bytes, pid_words[i].expected, written));
    CHECK(shell_measure_processed_word(word, length, &measured) ==
              SHELL_PROCESS_OK &&
          measured == expected);
    CHECK(shell_write_processed_word(word, length, bytes, sizeof(bytes),
                                     &written) == SHELL_PROCESS_OK &&
          written == expected &&
          !memcmp(bytes, pid_words[i].expected, written));
    CHECK(shell_process_write_word_value(word, length, bytes, sizeof(bytes),
                                         &written) == SHELL_PROCESS_OK &&
          written == expected &&
          !memcmp(bytes, pid_words[i].expected, written));
    decoded = (semantics_source_capture_t){0};
    CHECK(shell_visit_decoded_word(word, length, semantics_capture_decoded_byte,
                                   &decoded,
                                   &decoded_length) == SHELL_PROCESS_OK &&
          decoded_length == expected && decoded.length == expected &&
          !memcmp(decoded.bytes, pid_words[i].expected, expected));
  }
  decoded = (semantics_source_capture_t){.stop_after = 1};
  CHECK(shell_visit_decoded_word("$$'\\n'", strlen("$$'\\n'"),
                                 semantics_capture_decoded_byte, &decoded,
                                 &decoded_length) == SHELL_PROCESS_OK &&
        decoded_length == 1 && decoded.length == 1 && decoded.bytes[0] == '$');
  /* Bash treats a word ending inside a quote as a syntax error, so it has no
   * value; a final unquoted backslash is a literal byte. A visitor that
   * stops before the end never reaches the open quote. */
  static const char *const open_quote_words[] = {"'open", "\"open", "a'b\"c",
                                                 "\"open\\"};
  for (size_t i = 0; i < sizeof(open_quote_words) / sizeof(open_quote_words[0]);
       ++i) {
    size_t measured = 0;
    CHECK(shell_measure_decoded_word(open_quote_words[i],
                                     strlen(open_quote_words[i]),
                                     &measured) == SHELL_PROCESS_EPARSE);
    CHECK(shell_process_measure_word_value(open_quote_words[i],
                                           strlen(open_quote_words[i]),
                                           &measured) == SHELL_PROCESS_EPARSE);
    CHECK(shell_measure_processed_word(open_quote_words[i],
                                       strlen(open_quote_words[i]),
                                       &measured) == SHELL_PROCESS_EPARSE);
  }
  decoded = (semantics_source_capture_t){.stop_after = 1};
  decoded_length = SIZE_MAX;
  CHECK(shell_visit_decoded_word("'open", strlen("'open"),
                                 semantics_capture_decoded_byte, &decoded,
                                 &decoded_length) == SHELL_PROCESS_OK &&
        decoded_length == 1 && decoded.bytes[0] == 'o');
  decoded_length = SIZE_MAX;
  CHECK(shell_measure_decoded_word("abc\\", 4, &decoded_length) ==
            SHELL_PROCESS_OK &&
        decoded_length == 4);
  /* A backtick that nothing closes starts no substitution: its escapes are
   * removed as in the other words, not kept as a copied span. */
  {
    char unclosed[8];
    size_t written = 0;
    CHECK(shell_measure_processed_word("`a\\`", 4, &decoded_length) ==
              SHELL_PROCESS_OK &&
          decoded_length == 3);
    CHECK(shell_write_processed_word("`a\\`", 4, unclosed, 3, &written) ==
              SHELL_PROCESS_OK &&
          written == 3 && !memcmp(unclosed, "`a`", 3));
  }

  static const char *const control_words[] = {"$'\\c\\\\X'", "$'\\c\\'X'"};
  for (size_t i = 0; i < sizeof(control_words) / sizeof(control_words[0]);
       ++i) {
    decoded = (semantics_source_capture_t){.stop_after = 1};
    decoded_length = SIZE_MAX;
    CHECK(shell_visit_decoded_word(control_words[i], strlen(control_words[i]),
                                   semantics_capture_decoded_byte, &decoded,
                                   &decoded_length) == SHELL_PROCESS_OK &&
          decoded_length == 1 && decoded.length == 1 &&
          decoded.bytes[0] == 0x1c);
  }

  /* Semantic word projection leaves expansion unevaluated, but it can change
   * its spelling. Exact syntax remains in the caller's source span. */
  {
    static const char source[] = "${v:-$'a\\0b'}";
    static const char expected[] = "${v:-a}";
    semantics_source_capture_t projection = {0};
    size_t visited = SIZE_MAX, measured = SIZE_MAX, filled = SIZE_MAX;
    char bytes[sizeof(expected) - 1];
    CHECK(shell_process_visit_word_value(
              source, sizeof(source) - 1, semantics_capture_decoded_byte,
              &projection, &visited) == SHELL_PROCESS_OK &&
          visited == sizeof(expected) - 1 && projection.length == visited &&
          !memcmp(projection.bytes, expected, visited));
    CHECK(shell_process_measure_word_value(source, sizeof(source) - 1,
                                           &measured) == SHELL_PROCESS_OK &&
          measured == visited);
    CHECK(shell_process_write_word_value(source, sizeof(source) - 1, bytes,
                                         sizeof(bytes),
                                         &filled) == SHELL_PROCESS_OK &&
          filled == measured && !memcmp(bytes, expected, filled));
  }

  /* A canonical policy argv requires a program word. Redirect-only source is
   * still a real anomaly stage, but deliberately cannot become a netargv
   * command. Compound-tail redirects must likewise remain structural rather
   * than becoming a phantom second argv record. */
  shell_netstring_buffer_t no_argv = {0};
  size_t no_argv_count = SIZE_MAX;
  bool no_argv_features = true;
  shell_processed_commands_t redirect_only = {0};
  shell_netstring_buffer_t grouped_sequence = {0};
  size_t grouped_count = 0;
  bool grouped_features = false;
  CHECK(shell_build_netargv_sequence_buffer(
            ">out", strlen(">out"), NULL, &no_argv, &no_argv_count,
            &no_argv_features) == SHELL_PROCESS_EPARSE &&
        no_argv.data == NULL && no_argv_count == 0 && !no_argv_features &&
        shell_process_commands(">out", strlen(">out"), NULL, &redirect_only) ==
            SHELL_PROCESS_OK &&
        redirect_only.commands == NULL && redirect_only.command_count == 0 &&
        shell_build_netargv_sequence_buffer(
            "{ printf child; } >out", strlen("{ printf child; } >out"), NULL,
            &grouped_sequence, &grouped_count,
            &grouped_features) == SHELL_PROCESS_OK &&
        grouped_count == 1 && grouped_features &&
        shell_netstring_validate(grouped_sequence.data, grouped_sequence.length,
                                 NULL) == SHELL_NETSTRING_OK);
  shell_netstring_buffer_free(&grouped_sequence);
  shell_processed_commands_free(&redirect_only);

  /* Empty timing is a real shell operation but has no executable argv for a
   * policy to classify. Both canonical sequence forms omit that record,
   * retain the shell-feature signal, and continue with later list members.
   * A timed redirect-only stage remains unpolicyable rather than disappearing
   * with its observable I/O effect. */
  shell_netstring_buffer_t timed_sequence = {0};
  size_t timed_count = SIZE_MAX;
  bool timed_features = false;
  shell_netstring_buffer_t timed_buffer = {0};
  CHECK(shell_build_netargv_sequence_buffer(
            "time", strlen("time"), NULL, &timed_sequence, &timed_count,
            &timed_features) == SHELL_PROCESS_OK &&
        timed_sequence.data != NULL && timed_sequence.data[0] == '\0' &&
        timed_count == 0 && timed_features);
  shell_netstring_buffer_free(&timed_sequence);
  timed_sequence = (shell_netstring_buffer_t){0};
  timed_count = SIZE_MAX;
  timed_features = false;
  CHECK(shell_build_netargv_sequence_buffer(
            "time !; echo x", strlen("time !; echo x"), NULL, &timed_buffer,
            &timed_count, &timed_features) == SHELL_PROCESS_OK &&
        timed_buffer.data != NULL && timed_buffer.length == 15 &&
        memcmp(timed_buffer.data, "11:4:echo,1:x,,", 15) == 0 &&
        timed_count == 1 && timed_features);
  shell_netstring_buffer_free(&timed_buffer);
  timed_count = SIZE_MAX;
  timed_features = true;
  CHECK(shell_build_netargv_sequence_buffer(
            "time >/tmp/timing", strlen("time >/tmp/timing"), NULL,
            &timed_buffer, &timed_count,
            &timed_features) == SHELL_PROCESS_EPARSE &&
        timed_buffer.data == NULL && timed_buffer.length == 0 &&
        timed_count == 0 && !timed_features);

  /* Producer outputs are initialized empty and released before reuse. */
  shell_netstring_buffer_t rendered_buffer = {0};
  infos = NULL;
  info_count = 0;
  CHECK(shell_process_command("echo value", strlen("echo value"), NULL, &infos,
                              &info_count) == SHELL_PROCESS_OK &&
        infos != NULL && info_count == 1 &&
        shell_render_netargv_buffer(&infos[0], NULL, &rendered_buffer) ==
            SHELL_PROCESS_OK &&
        rendered_buffer.data != NULL && rendered_buffer.length != 0);
  shell_netstring_buffer_free(&rendered_buffer);
  CHECK(((&rendered_buffer)->data == NULL && (&rendered_buffer)->length == 0));
  shell_command_infos_free(infos, info_count);

  static const char unsupported_byte[] = {'e', 'c', 'h', 'o', '\0', 'x'};
  infos = (shell_command_info_t *)(uintptr_t)1;
  info_count = SIZE_MAX;
  CHECK(shell_process_command(unsupported_byte, sizeof(unsupported_byte), NULL,
                              &infos, &info_count) == SHELL_PROCESS_EINPUT &&
        infos == NULL && info_count == 0);
}

/* Descriptor targets are classified after Bash word decoding. Exercise the
 * shipping library's direct, group-owned, and graph-facing paths together so
 * leading zeroes, quoted values, legacy combined output, and overflow cannot
 * drift into different interpretations. */
static void semantics_test_production_fd_target_contract(void) {
  static const struct {
    const char *word;
    shell_process_fd_target_t kind;
    uint32_t descriptor;
  } target_cases[] = {
      {"0000000000000000000000000000000000000001", SHELL_PROCESS_FD_TARGET_FD,
       1},
      {"$'0000000000000000000000000000000000000001'",
       SHELL_PROCESS_FD_TARGET_FD, 1},
      {"2147483647", SHELL_PROCESS_FD_TARGET_FD, 2147483647u},
      {"-", SHELL_PROCESS_FD_TARGET_CLOSE, SHELL_PROCESS_FD_NONE},
      {"target123", SHELL_PROCESS_FD_TARGET_PATH, SHELL_PROCESS_FD_NONE},
      {"2147483648", SHELL_PROCESS_FD_TARGET_INVALID, SHELL_PROCESS_FD_NONE},
      {"00000000000000000000000000000000002147483648",
       SHELL_PROCESS_FD_TARGET_INVALID, SHELL_PROCESS_FD_NONE},
      {"$'a\\0b'", SHELL_PROCESS_FD_TARGET_PATH, SHELL_PROCESS_FD_NONE},
  };
  for (size_t i = 0; i < sizeof(target_cases) / sizeof(target_cases[0]); i++) {
    uint32_t descriptor = UINT32_MAX;
    CHECK(shell_process_classify_static_fd_target(
              target_cases[i].word, strlen(target_cases[i].word),
              &descriptor) == target_cases[i].kind &&
          descriptor == target_cases[i].descriptor);
  }

  /* `>&word` has one shared classifier for the group collector and the
   * depgraph. Exercise its three outcomes directly so ordinary pathnames,
   * descriptor syntax, and deferred command substitutions cannot drift. */
  static const struct {
    const char *word;
    shell_process_legacy_redirect_target_t kind;
  } legacy_cases[] = {
      {"file", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"$", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"$:", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"[", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"[]", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"file[part", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"{literal$}", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"123", SHELL_PROCESS_LEGACY_REDIRECT_DUPLICATION},
      {"-", SHELL_PROCESS_LEGACY_REDIRECT_DUPLICATION},
      {"$fd", SHELL_PROCESS_LEGACY_REDIRECT_DUPLICATION},
      {"<(producer)", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {">(consumer)", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"path-$(printf value)", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"\"path\"$(printf value)", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"literal$var", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"literal${var}", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"literal$((1 + 2))", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"\"\"literal$(printf value)", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"\\\nliteral$(printf value)", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"'literal'$var", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"\\literal$var", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"$'literal'$var", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"\"$var\"literal", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"\"\\$\"$var", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"\"\\x\"$var", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"literal$:$var", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"\"$:$var\"", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"\"$((1 + 2))\"literal", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"\"$(printf value)\"literal", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"\"`printf value`\"literal", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"prefix<(producer)", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"~user/literal$var", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"literal[ab]$var", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"literal*.log", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"literal{one,two}", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"literal@(one|two)", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"$(printf 2)", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"`printf 2`", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"$((1 + 2))", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"*.log", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"*", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"[12]$var", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"[[:digit:]]", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"[[=a=]]", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"[[.a.]]", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"[12$var", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"[$fd", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"[]$fd", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"file[[:digit:]]", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"\\", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"\"\\", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"\"\\\n\"$var", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"$'unterminated$var", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"prefix<(unterminated", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"{one,two}", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"@(one|two)", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"$value", SHELL_PROCESS_LEGACY_REDIRECT_DUPLICATION},
      {"2147483648", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"00000000000000000000000000000000002147483648",
       SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"\"\"", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"$'a\\0b'", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"$'a\\0b'$var", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"$'path\\0ignored'$var", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"$'123\\0path'$var", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"$'\\0ignored'path$var", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"$'\\0ignored'$var", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"$'\\0ignored'", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
  };
  for (size_t i = 0; i < sizeof(legacy_cases) / sizeof(legacy_cases[0]); i++)
    CHECK(shell_process_classify_legacy_output_target(
              legacy_cases[i].word, strlen(legacy_cases[i].word)) ==
          legacy_cases[i].kind);
  CHECK(shell_process_classify_legacy_output_target("", 0) ==
        SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED);

  /* Every accepted dynamic pathname stays a redirect operand rather than
   * leaking into argv. Exercise structured, flat, and canonical sequence
   * producers together so the shared classifier cannot diverge at an API
   * boundary. */
  static const char *const prefixed_dynamic_direct[] = {
      "printf x >&literal$var",
      "printf x >&literal${var}",
      "printf x >&literal$((1 + 2))",
      "printf x >&\"\"literal$(printf value)",
      "printf x >&\\\nliteral$(printf value)",
  };
  for (size_t i = 0;
       i < sizeof(prefixed_dynamic_direct) / sizeof(prefixed_dynamic_direct[0]);
       i++) {
    shell_processed_commands_t processed = {0};
    shell_command_info_t *flat = NULL;
    size_t flat_count = 0;
    shell_netstring_buffer_t netargv_sequence = {0};
    size_t netargv_count = 0;
    bool has_features = false;
    size_t input_length = strlen(prefixed_dynamic_direct[i]);
    CHECK(shell_process_commands(prefixed_dynamic_direct[i], input_length, NULL,
                                 &processed) == SHELL_PROCESS_OK &&
          processed.command_count == 1 &&
          processed.commands[0].command_token_count == 2 &&
          shell_process_command(prefixed_dynamic_direct[i], input_length, NULL,
                                &flat, &flat_count) == SHELL_PROCESS_OK &&
          flat_count == 1 && flat[0].command_token_count == 2 &&
          shell_build_netargv_sequence_buffer(
              prefixed_dynamic_direct[i], input_length, NULL, &netargv_sequence,
              &netargv_count, &has_features) == SHELL_PROCESS_OK &&
          netargv_sequence.data != NULL && netargv_count == 1);
    shell_netstring_buffer_free(&netargv_sequence);
    shell_command_infos_free(flat, flat_count);
    shell_processed_commands_free(&processed);
  }

  /* The operator may be continued across physical lines: its logical
   * spelling is the same ambiguous legacy redirection. */
  static const char *const ambiguous_direct[] = {
      "printf x >&$(printf 2)",      "printf x >&`printf 2`",
      "printf x >\\\n&$(printf 2)",  "printf x >&\\\n$(printf 2)",
      "printf x 1>\\\n&$(printf 2)",
  };
  for (size_t i = 0; i < sizeof(ambiguous_direct) / sizeof(ambiguous_direct[0]);
       i++) {
    shell_processed_commands_t processed = {
        .commands = (shell_command_info_t *)(uintptr_t)1,
        .command_count = SIZE_MAX,
    };
    shell_command_info_t *flat = (shell_command_info_t *)(uintptr_t)1;
    size_t flat_count = SIZE_MAX;
    CHECK(shell_process_commands(ambiguous_direct[i],
                                 strlen(ambiguous_direct[i]), NULL,
                                 &processed) == SHELL_PROCESS_EPARSE &&
          processed.commands == NULL && processed.command_count == 0 &&
          shell_process_command(ambiguous_direct[i],
                                strlen(ambiguous_direct[i]), NULL, &flat,
                                &flat_count) == SHELL_PROCESS_EPARSE &&
          flat == NULL && flat_count == 0);
    shell_processed_commands_free(&processed);
    shell_command_infos_free(flat, flat_count);
  }

  /* Static targets that cannot name a descriptor, close marker, or pathname
   * are rejected before every canonical producer can build a partial result.
   * The graph already rejects these forms; keep direct processor, flat, and
   * netsequence APIs on that same fail-closed contract. */
  static const char *const invalid_static_direct[] = {
      "printf x >&2147483648",
      "printf x >&00000000000000000000000000000000002147483648",
  };
  for (size_t i = 0;
       i < sizeof(invalid_static_direct) / sizeof(invalid_static_direct[0]);
       i++) {
    shell_processed_commands_t processed = {
        .commands = (shell_command_info_t *)(uintptr_t)1,
        .command_count = SIZE_MAX,
    };
    shell_command_info_t *flat = (shell_command_info_t *)(uintptr_t)1;
    size_t flat_count = SIZE_MAX;
    shell_netstring_buffer_t netargv_sequence = {0};
    size_t netargv_count = SIZE_MAX;
    bool has_features = true;
    shell_netstring_buffer_t command_netseq = {0};
    size_t command_netseq_count = SIZE_MAX;
    shell_anomaly_stages_t stages = {
        .commands = (shell_command_t *)(uintptr_t)1,
        .count = SIZE_MAX,
    };
    size_t input_length = strlen(invalid_static_direct[i]);
    CHECK(shell_process_commands(invalid_static_direct[i], input_length, NULL,
                                 &processed) == SHELL_PROCESS_EPARSE &&
          processed.commands == NULL && processed.command_count == 0 &&
          shell_process_command(invalid_static_direct[i], input_length, NULL,
                                &flat, &flat_count) == SHELL_PROCESS_EPARSE &&
          flat == NULL && flat_count == 0 &&
          shell_build_netargv_sequence_buffer(
              invalid_static_direct[i], input_length, NULL, &netargv_sequence,
              &netargv_count, &has_features) == SHELL_PROCESS_EPARSE &&
          netargv_sequence.data == NULL && netargv_count == 0 &&
          !has_features &&
          shell_build_command_netseq_buffer(
              invalid_static_direct[i], input_length, NULL, &command_netseq,
              &command_netseq_count) == SHELL_PROCESS_EPARSE &&
          command_netseq.data == NULL && command_netseq_count == 0 &&
          shell_anomaly_stages_parse(invalid_static_direct[i], input_length,
                                     NULL, &stages) == SHELL_PROCESS_EPARSE &&
          stages.commands == NULL && stages.count == 0);
  }

  /* A quoted empty legacy operand is valid syntax. Bash reaches redirect
   * setup, fails to open the empty pathname, and suppresses command execution;
   * every syntax/canonical producer must therefore preserve the command. */
  static const char empty_legacy[] = "printf x >&\"\"";
  shell_processed_commands_t empty_processed = {0};
  shell_command_info_t *empty_flat = NULL;
  size_t empty_flat_count = 0;
  shell_netstring_buffer_t empty_netargv = {0};
  size_t empty_netargv_count = 0;
  bool empty_features = false;
  shell_netstring_buffer_t empty_commands = {0};
  size_t empty_command_count = 0;
  shell_anomaly_stages_t empty_stages = {0};
  CHECK(shell_process_commands(empty_legacy, sizeof(empty_legacy) - 1, NULL,
                               &empty_processed) == SHELL_PROCESS_OK &&
        empty_processed.command_count == 1 &&
        shell_process_command(empty_legacy, sizeof(empty_legacy) - 1, NULL,
                              &empty_flat,
                              &empty_flat_count) == SHELL_PROCESS_OK &&
        empty_flat_count == 1 &&
        shell_build_netargv_sequence_buffer(
            empty_legacy, sizeof(empty_legacy) - 1, NULL, &empty_netargv,
            &empty_netargv_count, &empty_features) == SHELL_PROCESS_OK &&
        empty_netargv_count == 1 &&
        shell_build_command_netseq_buffer(
            empty_legacy, sizeof(empty_legacy) - 1, NULL, &empty_commands,
            &empty_command_count) == SHELL_PROCESS_OK &&
        empty_command_count == 1 &&
        shell_anomaly_stages_parse(empty_legacy, sizeof(empty_legacy) - 1, NULL,
                                   &empty_stages) == SHELL_PROCESS_OK &&
        empty_stages.count == 1);
  shell_anomaly_stages_free(&empty_stages);
  shell_netstring_buffer_free(&empty_commands);
  shell_netstring_buffer_free(&empty_netargv);
  shell_command_infos_free(empty_flat, empty_flat_count);
  shell_processed_commands_free(&empty_processed);

  /* The shared low-level validator must stop the redirect operand at a list
   * separator.  Otherwise the trailing semicolon becomes part of `$fd`,
   * spuriously turning a valid named-descriptor redirect into unsupported
   * dynamic syntax.  Anomaly staging exercises that full-token path. */
  static const char named_fd_sequence[] = "exec {fd}>/tmp/out; printf x >&$fd";
  shell_anomaly_stages_t named_fd_stages = {0};
  CHECK(shell_anomaly_stages_parse(named_fd_sequence,
                                   sizeof(named_fd_sequence) - 1, NULL,
                                   &named_fd_stages) == SHELL_PROCESS_OK &&
        named_fd_stages.count == 2);
  shell_anomaly_stages_free(&named_fd_stages);

  static const char *const direct_cases[] = {
      "printf x >&0000000000000000000000000000000000000001",
      "printf x >&$'0000000000000000000000000000000000000001'",
      "printf x >&123file",
      "printf x 1>&123file",
      "printf x >&-file",
      "printf x >&\"-\"file",
      "printf x >&\\-file",
      "printf x >&$'-'file",
      "printf x >&\"quoted combined\"",
      "printf x >&$'a\\0b'",
      "printf x {sink}>out >&\"${sink}\"",
      "printf x 0<&1 3>&-",
  };
  for (size_t i = 0; i < sizeof(direct_cases) / sizeof(direct_cases[0]); i++) {
    shell_command_info_t *infos = NULL;
    size_t info_count = 0;
    shell_dep_graph_t graph = {0};
    CHECK(shell_process_command(direct_cases[i], strlen(direct_cases[i]), NULL,
                                &infos, &info_count) == SHELL_PROCESS_OK &&
          info_count == 1 && infos != NULL &&
          shell_dep_graph_parse(direct_cases[i], strlen(direct_cases[i]), ".",
                                NULL, &graph) == SHELL_DEP_OK &&
          shell_dep_graph_validate(&graph).valid);
    shell_command_infos_free(infos, info_count);
  }

  shell_command_info_t *close_suffix_infos = NULL;
  size_t close_suffix_count = 0;
  shell_netstring_buffer_t close_suffix_netargv = {0};
  shell_dep_graph_t close_suffix_graph = {0};
  const char close_suffix[] = "printf x >&-file";
  CHECK(shell_process_command(close_suffix, sizeof(close_suffix) - 1, NULL,
                              &close_suffix_infos,
                              &close_suffix_count) == SHELL_PROCESS_OK &&
        close_suffix_count == 1 && close_suffix_infos != NULL &&
        shell_render_netargv_buffer(&close_suffix_infos[0], NULL,
                                    &close_suffix_netargv) ==
            SHELL_PROCESS_OK &&
        (close_suffix_netargv.length != sizeof("6:printf,1:x,4:file,") - 1 ||
         memcmp(close_suffix_netargv.data, "6:printf,1:x,4:file,",
                close_suffix_netargv.length)) == 0 &&
        shell_dep_graph_parse(close_suffix, sizeof(close_suffix) - 1, ".", NULL,
                              &close_suffix_graph) == SHELL_DEP_OK &&
        shell_dep_graph_validate(&close_suffix_graph).valid);
  shell_netstring_buffer_free(&close_suffix_netargv);
  shell_command_infos_free(close_suffix_infos, close_suffix_count);

  static const char *const group_cases[] = {
      "{ printf x; } >&0000000000000000000000000000000000000001",
      "{ printf x; } >&$'0000000000000000000000000000000000000001'",
      "{ printf x; } >&123file",
      "{ printf x; } >&$'a\\0b'",
      "{ printf x; } {sink}>out >& \"${sink}\"",
  };
  for (size_t i = 0; i < sizeof(group_cases) / sizeof(group_cases[0]); i++) {
    shell_processed_commands_t processed = {0};
    shell_dep_graph_t graph = {0};
    shell_process_status_t process_status = shell_process_commands(
        group_cases[i], strlen(group_cases[i]), NULL, &processed);
    shell_dep_error_t graph_status = shell_dep_graph_parse(
        group_cases[i], strlen(group_cases[i]), ".", NULL, &graph);
    bool valid =
        process_status == SHELL_PROCESS_OK && processed.command_count == 1 &&
        processed.group_count == 1 && processed.group_io_op_count >= 1 &&
        graph_status == SHELL_DEP_OK && shell_dep_graph_validate(&graph).valid;
    if (!valid) {
      fprintf(stderr,
              "group descriptor case failed: %s (process=%d commands=%zu "
              "groups=%zu io=%zu graph=%d nodes=%u edges=%u)\n",
              group_cases[i], process_status, processed.command_count,
              processed.group_count, processed.group_io_op_count, graph_status,
              graph.node_count, graph.edge_count);
    }
    CHECK(valid);
    shell_processed_commands_free(&processed);
  }

  /* A literal path prefix makes this legacy combined-output target
   * unambiguously pathname-valued. The processor keeps the group-owned
   * descriptor operations explicit; the graph later adds the producer ->
   * dynamic pathname relation. */
  static const char dynamic_group[] =
      "{ printf x; } >&path-$(printf /tmp/brace-group)";
  shell_processed_commands_t dynamic_processed = {0};
  shell_dep_graph_t dynamic_graph = {0};
  shell_process_status_t dynamic_process_status = shell_process_commands(
      dynamic_group, sizeof(dynamic_group) - 1, NULL, &dynamic_processed);
  shell_dep_error_t dynamic_graph_status = shell_dep_graph_parse(
      dynamic_group, sizeof(dynamic_group) - 1, ".", NULL, &dynamic_graph);
  bool dynamic_group_ok =
      dynamic_process_status == SHELL_PROCESS_OK &&
      dynamic_processed.group_count == 1 &&
      dynamic_processed.group_io_op_count == 2 &&
      dynamic_processed.group_io_ops[0].kind == SHELL_GROUP_IO_WRITE_FILE &&
      dynamic_processed.group_io_ops[0].fd == 1 &&
      dynamic_processed.group_io_ops[1].kind == SHELL_GROUP_IO_WRITE_FILE &&
      dynamic_processed.group_io_ops[1].fd == 2 &&
      dynamic_graph_status == SHELL_DEP_OK &&
      shell_dep_graph_validate(&dynamic_graph).valid;
  if (!dynamic_group_ok) {
    fprintf(stderr,
            "dynamic group descriptor case failed (process=%d commands=%zu "
            "groups=%zu io=%zu graph=%d nodes=%u edges=%u)\n",
            dynamic_process_status, dynamic_processed.command_count,
            dynamic_processed.group_count, dynamic_processed.group_io_op_count,
            dynamic_graph_status, dynamic_graph.node_count,
            dynamic_graph.edge_count);
  }
  CHECK(dynamic_group_ok);
  shell_processed_commands_free(&dynamic_processed);

  static const char *const rejected_groups[] = {
      "{ printf x; } >&2147483648",
      "{ printf x; } >&00000000000000000000000000000000002147483648",
      "{ printf x; } >&$'2147483648'",
      "{ printf x; } >&-file",
      "{ printf x; } >&",
  };
  for (size_t i = 0; i < sizeof(rejected_groups) / sizeof(rejected_groups[0]);
       i++) {
    shell_processed_commands_t processed = {0};
    shell_dep_graph_t graph = {0};
    CHECK(shell_process_commands(rejected_groups[i], strlen(rejected_groups[i]),
                                 NULL, &processed) == SHELL_PROCESS_EPARSE &&
          processed.commands == NULL && processed.command_count == 0 &&
          processed.groups == NULL && processed.group_count == 0 &&
          shell_dep_graph_parse(rejected_groups[i], strlen(rejected_groups[i]),
                                ".", NULL, &graph) == SHELL_DEP_EPARSE &&
          graph.node_count == 0 && graph.edge_count == 0);
  }
}

/* Keep the shipping-library contract explicit at the boundary between the
 * small Bash extensions Shellsplit models and the extensions it deliberately
 * recognizes but does not flatten into an executable command sequence. */
static void semantics_test_modern_shell_syntax_boundaries(void) {
  static const char *const modeled[] = {
      "printf x |& cat",
      "! ! printf x |& cat",
      "! \\\nprintf x |& cat",
      "! \\\nprintf x |& cat",
      "printf x 2>/tmp/err |& cat",
      "printf x 3>/tmp/trace |& cat",
      "{ printf x; } |& { cat; }",
      "printf x |& cat | sort",
  };
  for (size_t i = 0; i < sizeof(modeled) / sizeof(modeled[0]); i++) {
    const char *input = modeled[i];
    shell_parse_result_t fast = {0};
    shell_command_t *commands = NULL;
    size_t command_count = 0;
    shell_processed_commands_t processed = {0};
    shell_dep_graph_t graph = {0};
    bool valid =
        shell_parse_fast(input, strlen(input), NULL, &fast) == SHELL_OK &&
        fast.count >= 2 &&
        shell_tokenize_commands(input, strlen(input), &commands,
                                &command_count) == SHELL_TOKENIZE_OK &&
        command_count >= 2 &&
        shell_process_commands(input, strlen(input), NULL, &processed) ==
            SHELL_PROCESS_OK &&
        processed.command_count >= 2 &&
        shell_dep_graph_parse(input, strlen(input), ".", NULL, &graph) ==
            SHELL_DEP_OK &&
        shell_dep_graph_validate(&graph).valid;
    uint32_t pipe_edges = 0;
    bool has_stderr_pipe = false;
    for (uint32_t edge = 0; edge < graph.edge_count; edge++) {
      if (graph.edges[edge].type != SHELL_EDGE_PIPE)
        continue;
      pipe_edges++;
      has_stderr_pipe = has_stderr_pipe || graph.edges[edge].source_fd == 2;
    }
    CHECK(valid && pipe_edges >= 2 && has_stderr_pipe);
    shell_commands_free(commands, command_count);
    shell_processed_commands_free(&processed);
  }

  /* Bash applies the implicit `2>&1` in `|&` after explicit redirections.
   * Check the resolved public graph rather than the provisional parser edge:
   * redirected stderr is still piped, while a redirected stdout replaces both
   * output routes. */
  static const struct {
    const char *input;
    uint32_t pipes;
    uint32_t writes;
  } resolved_pipe_routes[] = {
      {"printf x 2>/tmp/err |& cat", 2, 0},
      {"printf x >/tmp/out |& cat", 0, 2},
      {"printf x 3>/tmp/trace |& cat", 2, 1},
  };
  for (size_t i = 0;
       i < sizeof(resolved_pipe_routes) / sizeof(resolved_pipe_routes[0]);
       i++) {
    shell_dep_graph_t graph = {0};
    uint32_t pipes = 0;
    uint32_t writes = 0;
    bool stderr_pipe = false;
    CHECK(shell_dep_graph_parse(resolved_pipe_routes[i].input,
                                strlen(resolved_pipe_routes[i].input), ".",
                                NULL, &graph) == SHELL_DEP_OK &&
          shell_dep_graph_validate(&graph).valid);
    for (uint32_t edge = 0; edge < graph.edge_count; edge++) {
      pipes += graph.edges[edge].type == SHELL_EDGE_PIPE;
      writes += graph.edges[edge].type == SHELL_EDGE_WRITE &&
                graph.nodes[graph.edges[edge].to].type != SHELL_NODE_FD;
      stderr_pipe = stderr_pipe || (graph.edges[edge].type == SHELL_EDGE_PIPE &&
                                    graph.edges[edge].source_fd == 2 &&
                                    graph.edges[edge].target_fd == 0);
    }
    CHECK(pipes == resolved_pipe_routes[i].pipes &&
          writes == resolved_pipe_routes[i].writes &&
          (pipes == 0 || stderr_pipe));
  }

  /* These spellings retain their literal shell meaning in one-shot command
   * execution; they do not introduce control flow or an unmodelled execution
   * edge, so all canonical surfaces preserve them. */
  static const char *const literal_extensions[] = {
      "printf $'x'",
      "printf $((1 + 2))",
      "printf @(left|right)",
      "printf prefix@(left|right)suffix",
      "printf x >out@(left|right)",
      "printf x &>out",
      "printf x &>>out",
      "printf x {fd}>out",
      "printf x {fd}>out >&\"$fd\"",
      "command time echo x",
      "\"time\" echo x",
      "echo time",
      "echo '$\"localized\"'",
      "echo $'$\"localized\"'",
      "echo \\$\"localized\"",
      "echo x # $\"localized\"",
      "cat <<'EOF'\n$\"localized\"\nEOF",
  };
  for (size_t i = 0;
       i < sizeof(literal_extensions) / sizeof(literal_extensions[0]); i++) {
    const char *input = literal_extensions[i];
    shell_processed_commands_t processed = {0};
    shell_transformed_command_t **transformed = NULL;
    size_t transformed_count = 0;
    shell_abstract_command_t *abstract = NULL;
    shell_dep_graph_t graph = {0};
    bool preserved =
        shell_process_commands(input, strlen(input), NULL, &processed) ==
            SHELL_PROCESS_OK &&
        processed.command_count == 1 &&
        shell_transform_command_line(input, strlen(input), NULL, &transformed,
                                     &transformed_count) ==
            SHELL_TRANSFORM_OK &&
        transformed_count == 1 &&
        shell_abstract_command_parse(input, strlen(input), &abstract) ==
            SHELL_ABSTRACT_OK &&
        abstract != NULL &&
        shell_dep_graph_parse(input, strlen(input), ".", NULL, &graph) ==
            SHELL_DEP_OK &&
        shell_dep_graph_validate(&graph).valid;
    CHECK(preserved);
    shell_processed_commands_free(&processed);
    shell_transformed_command_list_free(transformed, transformed_count);
    shell_abstract_command_free(abstract);
  }

  /* Braces and bracket text do not quote a list operator. An extglob redirect
   * operand does. An explicit stdout redirect also correctly replaces the
   * pipeline's data route rather than adding a false PIPE edge. */
  static const char *const structural_redirects[] = {
      "printf x >out{left|right}",
      "printf x >out[left|right]",
  };
  for (size_t i = 0;
       i < sizeof(structural_redirects) / sizeof(structural_redirects[0]);
       i++) {
    shell_processed_commands_t processed = {0};
    shell_dep_graph_t graph = {0};
    uint32_t pipes = 0;
    CHECK(shell_process_commands(structural_redirects[i],
                                 strlen(structural_redirects[i]), NULL,
                                 &processed) == SHELL_PROCESS_OK &&
          processed.command_count == 2 &&
          shell_dep_graph_parse(structural_redirects[i],
                                strlen(structural_redirects[i]), ".", NULL,
                                &graph) == SHELL_DEP_OK &&
          shell_dep_graph_validate(&graph).valid);
    for (uint32_t edge = 0; edge < graph.edge_count; edge++)
      pipes += graph.edges[edge].type == SHELL_EDGE_PIPE;
    CHECK(pipes == 0);
    shell_processed_commands_free(&processed);
  }

  const shell_process_limits_t short_string = {
      .max_string_bytes = 1,
      .max_total_bytes = SIZE_MAX,
  };
  const shell_process_limits_t short_total = {
      .max_string_bytes = SIZE_MAX,
      .max_total_bytes = 1,
  };
  shell_processed_commands_t limited = {0};
  CHECK(shell_process_commands("echo value", strlen("echo value"),
                               &short_string,
                               &limited) == SHELL_PROCESS_EOUTPUT_LIMIT &&
        limited.commands == NULL && limited.command_count == 0);
  CHECK(shell_process_commands("echo one; echo two",
                               strlen("echo one; echo two"), &short_total,
                               &limited) == SHELL_PROCESS_EOUTPUT_LIMIT &&
        limited.commands == NULL && limited.command_count == 0);

  static const char long_group_redirect[] =
      "{ echo ok; } >/tmp/shellsplit-structural-redirect-operand-that-is-not-"
      "returned-output";
  const shell_process_limits_t returned_only_limit = {
      .max_string_bytes = 32,
      .max_total_bytes = 32,
  };
  CHECK(shell_process_commands(
            long_group_redirect, sizeof(long_group_redirect) - 1,
            &returned_only_limit, &limited) == SHELL_PROCESS_OK &&
        limited.command_count == 1 && limited.commands != NULL &&
        strcmp(limited.commands[0].original_command, "echo ok") == 0);
  shell_processed_commands_free(&limited);

  shell_command_info_t *flat_limited = NULL;
  size_t flat_limited_count = 0;
  CHECK(shell_process_command(long_group_redirect,
                              sizeof(long_group_redirect) - 1,
                              &returned_only_limit, &flat_limited,
                              &flat_limited_count) == SHELL_PROCESS_OK &&
        flat_limited_count == 1 && flat_limited != NULL &&
        strcmp(flat_limited[0].original_command, "echo ok") == 0);
  shell_command_infos_free(flat_limited, flat_limited_count);

  /* A trailing group redirect is structural, but a later redirect-only list
   * member is an actual flat stage. Keep its empty argv record while applying
   * limits only to the two records the caller receives. */
  static const char group_then_redirect[] =
      "{ echo ok; } >/tmp/shellsplit-structural-redirect-operand-that-is-not-"
      "returned-output; >/tmp/independent";
  flat_limited = NULL;
  flat_limited_count = 0;
  CHECK(shell_process_command(group_then_redirect,
                              sizeof(group_then_redirect) - 1,
                              &returned_only_limit, &flat_limited,
                              &flat_limited_count) == SHELL_PROCESS_OK &&
        flat_limited_count == 2 && flat_limited != NULL &&
        strcmp(flat_limited[0].original_command, "echo ok") == 0 &&
        flat_limited[1].command_token_count == 0 &&
        strcmp(flat_limited[1].original_command, ">/tmp/independent") == 0);
  shell_command_infos_free(flat_limited, flat_limited_count);

  /* A redirect-only stage after the group is returned to flat callers, unlike
   * the group-owned redirect above, and therefore must consume flat limits. */
  static const char long_independent_redirect[] =
      "{ echo ok; } >/tmp/group-owned; >/tmp/shellsplit-returned-redirect-"
      "operand-that-exceeds-the-flat-record-limit";
  flat_limited = (shell_command_info_t *)(uintptr_t)1;
  flat_limited_count = SIZE_MAX;
  CHECK(shell_process_command(
            long_independent_redirect, sizeof(long_independent_redirect) - 1,
            &returned_only_limit, &flat_limited,
            &flat_limited_count) == SHELL_PROCESS_EOUTPUT_LIMIT &&
        flat_limited == NULL && flat_limited_count == 0);

  const shell_process_limits_t aggregate_flat_limit = {
      .max_string_bytes = SIZE_MAX,
      .max_total_bytes = strlen("echo ok") + strlen(">/tmp/independent") - 1,
  };
  flat_limited = (shell_command_info_t *)(uintptr_t)1;
  flat_limited_count = SIZE_MAX;
  CHECK(shell_process_command(
            group_then_redirect, sizeof(group_then_redirect) - 1,
            &aggregate_flat_limit, &flat_limited,
            &flat_limited_count) == SHELL_PROCESS_EOUTPUT_LIMIT &&
        flat_limited == NULL && flat_limited_count == 0);

  /* The flat compatibility result retains independent redirect-only stages
   * beside a group, but their source must be their exact fast-parser range.
   * In particular, no group close or group-owned tail redirect may leak into
   * either a preceding list member or an inner redirect-only stage. */
  static const char leading_redirect_before_group[] = ">first; { :; } >out";
  flat_limited = NULL;
  flat_limited_count = 0;
  CHECK(shell_process_command(leading_redirect_before_group,
                              sizeof(leading_redirect_before_group) - 1, NULL,
                              &flat_limited,
                              &flat_limited_count) == SHELL_PROCESS_OK &&
        flat_limited != NULL && flat_limited_count == 2 &&
        flat_limited[0].command_token_count == 0 &&
        flat_limited[0].has_redirections &&
        strcmp(flat_limited[0].original_command, ">first") == 0 &&
        strcmp(flat_limited[1].original_command, ":") == 0 &&
        flat_limited[1].has_redirections);
  shell_command_infos_free(flat_limited, flat_limited_count);

  static const char inner_redirect_before_group_close[] = "{ :; >inner; } >out";
  flat_limited = NULL;
  flat_limited_count = 0;
  CHECK(shell_process_command(inner_redirect_before_group_close,
                              sizeof(inner_redirect_before_group_close) - 1,
                              NULL, &flat_limited,
                              &flat_limited_count) == SHELL_PROCESS_OK &&
        flat_limited != NULL && flat_limited_count == 2 &&
        strcmp(flat_limited[0].original_command, ":") == 0 &&
        flat_limited[0].has_redirections &&
        flat_limited[1].command_token_count == 0 &&
        flat_limited[1].has_redirections &&
        strcmp(flat_limited[1].original_command, ">inner") == 0);
  shell_command_infos_free(flat_limited, flat_limited_count);

  const shell_process_limits_t exact_flat_redirect_limits = {
      .max_string_bytes = strlen(">first"),
      .max_total_bytes = strlen(":") + strlen(">first"),
  };
  flat_limited = NULL;
  flat_limited_count = 0;
  CHECK(shell_process_command(leading_redirect_before_group,
                              sizeof(leading_redirect_before_group) - 1,
                              &exact_flat_redirect_limits, &flat_limited,
                              &flat_limited_count) == SHELL_PROCESS_OK &&
        flat_limited != NULL && flat_limited_count == 2);
  shell_command_infos_free(flat_limited, flat_limited_count);

  shell_process_limits_t below_flat_redirect_limits =
      exact_flat_redirect_limits;
  below_flat_redirect_limits.max_string_bytes--;
  flat_limited = (shell_command_info_t *)(uintptr_t)1;
  flat_limited_count = SIZE_MAX;
  CHECK(shell_process_command(leading_redirect_before_group,
                              sizeof(leading_redirect_before_group) - 1,
                              &below_flat_redirect_limits, &flat_limited,
                              &flat_limited_count) ==
            SHELL_PROCESS_EOUTPUT_LIMIT &&
        flat_limited == NULL && flat_limited_count == 0);
  below_flat_redirect_limits = exact_flat_redirect_limits;
  below_flat_redirect_limits.max_total_bytes--;
  flat_limited = (shell_command_info_t *)(uintptr_t)1;
  flat_limited_count = SIZE_MAX;
  CHECK(shell_process_command(leading_redirect_before_group,
                              sizeof(leading_redirect_before_group) - 1,
                              &below_flat_redirect_limits, &flat_limited,
                              &flat_limited_count) ==
            SHELL_PROCESS_EOUTPUT_LIMIT &&
        flat_limited == NULL && flat_limited_count == 0);

  const shell_process_limits_t one_group_io_op = {
      .max_string_bytes = SIZE_MAX,
      .max_total_bytes = SIZE_MAX,
      .max_group_io_ops = 1,
  };
  CHECK(shell_process_commands(
            "{ echo ok; } >one >two", strlen("{ echo ok; } >one >two"),
            &one_group_io_op, &limited) == SHELL_PROCESS_EOUTPUT_LIMIT &&
        limited.commands == NULL && limited.command_count == 0);
  flat_limited = (shell_command_info_t *)(uintptr_t)1;
  flat_limited_count = SIZE_MAX;
  CHECK(shell_process_command(
            "{ echo ok; } >one >two", strlen("{ echo ok; } >one >two"),
            &one_group_io_op, &flat_limited,
            &flat_limited_count) == SHELL_PROCESS_EOUTPUT_LIMIT &&
        flat_limited == NULL && flat_limited_count == 0);

  static const struct {
    const char *input;
    size_t executable_count;
  } valid_list_forms[] = {
      {"! printf x |& cat", 2},
      {"time -p printf x | cat", 2},
      {"time { echo ok; } | cat", 2},
      {"{ time { echo nested; }; echo outer; }", 2},
      {"time { time { echo nested; }; echo outer; }", 2},
      {"time { echo ok; } 2>/tmp/err | cat", 2},
      {"{ echo ok; } >/tmp/out", 1},
      {"cat <<EOF\nbody\nEOF\n", 1},
      {"cat < <(printf x)", 1},
      {"printf x &> >(cat)", 1},
      {"exec {fd}>out; printf x >&\"${fd}\"", 2},
      /* Prefixes commit a simple command, not reserved control syntax. */
      {"VALUE=x [[ $VALUE == x ]]", 1},
      {">out [[ x ]]", 1},
      /* A `]]` that closes nothing is an ordinary word after a command word. */
      {"echo ]]", 1},
      {"echo ']]'", 1},
      {"VALUE=x then", 1},
      {">out then", 1},
  };
  /* The fast parser preserves structural group and heredoc ranges beside
   * executable commands. Processed and canonical outputs deliberately expose
   * only executable simple-command records, so they have the narrower count.
   */
  for (size_t i = 0; i < sizeof(valid_list_forms) / sizeof(valid_list_forms[0]);
       i++) {
    const char *input = valid_list_forms[i].input;
    size_t input_length = strlen(input);
    shell_parse_result_t parsed = {0};
    shell_processed_commands_t processed = {0};
    shell_netstring_buffer_t sequence = {0};
    size_t sequence_count = 0;
    bool has_features = false;
    CHECK(shell_tokenizer_list_syntax_valid(input, input_length));
    CHECK(shell_process_validate_supported_source(input, input_length,
                                                  &parsed) == SHELL_PROCESS_OK);
    CHECK(parsed.count >= valid_list_forms[i].executable_count);
    CHECK(shell_process_commands(input, input_length, NULL, &processed) ==
          SHELL_PROCESS_OK);
    CHECK(processed.command_count == valid_list_forms[i].executable_count);
    shell_process_status_t sequence_status =
        shell_build_netargv_sequence_buffer(input, input_length, NULL,
                                            &sequence, &sequence_count,
                                            &has_features);
    if (sequence_status != SHELL_PROCESS_OK ||
        sequence_count != valid_list_forms[i].executable_count)
      fprintf(stderr, "list-form sequence mismatch: %s status=%d count=%zu\n",
              input, (int)sequence_status, sequence_count);
    CHECK(sequence_status == SHELL_PROCESS_OK);
    CHECK(sequence_count == valid_list_forms[i].executable_count);
    CHECK(shell_netstring_validate(sequence.data, sequence.length, NULL) ==
          SHELL_NETSTRING_OK);
    shell_netstring_buffer_free(&sequence);
    shell_processed_commands_free(&processed);
  }
  static const char *const invalid_list_forms[] = {
      ";;",
      ";&",
      ";;&",
      "echo one ;; echo two",
      "echo one ;& echo two",
      "echo one ;;& echo two",
      "echo ok |",
      "echo ok >\n",
      "echo ok { cat; }",
      "{ echo; } echo",
      /* A `]]` at command position closes no conditional. */
      "]]",
      ": | ]]",
      ": && ]]",
      "! ]]",
      "echo one; ]]",
      "{ ]]; }",
      "[[ 1 ]] ]]",
  };
  for (size_t i = 0;
       i < sizeof(invalid_list_forms) / sizeof(invalid_list_forms[0]); i++) {
    limited.commands = (shell_command_info_t *)(uintptr_t)1;
    limited.command_count = SIZE_MAX;
    CHECK(!shell_tokenizer_list_syntax_valid(invalid_list_forms[i],
                                             strlen(invalid_list_forms[i])) &&
          shell_process_validate_supported_source(
              invalid_list_forms[i], strlen(invalid_list_forms[i]), NULL) ==
              SHELL_PROCESS_EPARSE &&
          shell_process_commands(invalid_list_forms[i],
                                 strlen(invalid_list_forms[i]), NULL,
                                 &limited) == SHELL_PROCESS_EPARSE &&
          limited.commands == NULL && limited.command_count == 0);
  }

  static const char *const unmodeled[] = {
      "time shopt -s varredir_close",
      "time command declare -a values",
      "declare -a values",
      "command -p -- declare -a values",
      "\"declare\" -a values",
      "d\\eclare -a values",
      "$'declare' -a values",
      "de$'clare' -a values",
      "command \"declare\" -a values",
      "command \"-p\" \"declare\" \"-a\" values",
      "command -$'p' de$'clare' -a values",
      "builtin d\\eclare -a values",
      "declare \"-a\" values",
      "declare \\-a values",
      "declare -$'a' values",
  };
  static const char continued_name[] = "worker\\\n() { :; }";
  static const char *const declarations[] = {
      "worker () { :; }",
      "worker ( ) { :; }",
      "function worker () { :; }",
  };
  static const char *const rejected[] = {
      "items=(one two)",
      "echo \"$( (time;) )\"",
      "echo \"$(time (time;))\"",
      "echo \"$( (time;); : )\"",
      "echo \"$({ (time;); })\"",
      "cat <( (time;) )",
      "printf x > >( (time;) )",
      "items[0]=one",
      "select item in one; do :; done",
      "coproc worker { echo ok; }",
      "case value in [a-z]) :;; esac",
      "case value in [[:ascii:]]) :;; esac",
      SHELLSPLIT_TEST_UNMODELED_BINARY_CONDITION("/tmp/x"),
      "{ " SHELLSPLIT_TEST_UNMODELED_BINARY_CONDITION("value") "; }",
      "echo $( " SHELLSPLIT_TEST_UNMODELED_BINARY_CONDITION("/tmp/x") " )",
      "(( count += 1 ))",
      "! (( count ))",
      "{ (( count )); }",
      "time eval echo hidden",
      "time coproc echo hidden",
      "time " SHELLSPLIT_TEST_UNMODELED_BINARY_CONDITION("/tmp/x"),
      "time (( count += 1 ))",
      "echo \"$(time eval echo hidden)\"",
      "printf '%s' $\"localized\"",
      "printf '%s' prefix$\"localized\"suffix",
      "printf '%s' ${VALUE:-$\"fallback\"}",
      "echo \"${VALUE:-$\"localized\"}\"",
      "echo one; }",
      "echo one | )",
      "echo one { literal; }",
      "echo one (cat)",
      "echo one ((1))",
      "worker\t(\t) ( : )",
      "function worker ( ) ( : )",
      continued_name,
      "declare arr[0]",
      "declare 'arr[0]'",
      "declare arr\\[0\\]",
      "declare arr$'[0]'",
      "declare \"arr[0]=value\"",
      "readonly \"map[key]+=value\"",
      "typeset map[key]",
      "command -- declare \"arr[$(printf 0)]\"",
      "printf '%s' \"${values[0]}\"",
  };
  const size_t count_unmodeled = sizeof(unmodeled) / sizeof(*unmodeled);
  const size_t count_rejected = sizeof(rejected) / sizeof(*rejected);
  const size_t count_definitions = sizeof(declarations) / sizeof(*declarations);
  for (size_t i = 0; i < count_unmodeled + count_rejected + count_definitions;
       i++) {
    bool unmodeled_case = i < count_unmodeled;
    bool definition = i >= count_unmodeled + count_rejected;
    const char *input = unmodeled_case ? unmodeled[i]
                        : definition
                            ? declarations[i - count_unmodeled - count_rejected]
                            : rejected[i - count_unmodeled];
    shell_process_status_t expected =
        unmodeled_case ? SHELL_PROCESS_EUNMODELED : SHELL_PROCESS_EPARSE;
    shell_parse_result_t fast = {0};
    shell_processed_commands_t processed = {0};
    shell_command_info_t *flat = NULL;
    size_t flat_count = 0;
    shell_transformed_command_t **transformed = NULL;
    size_t transformed_count = 0;
    shell_abstract_command_t *abstract = NULL;
    shell_dep_graph_t graph = {0};
    shell_error_t fast_status =
        shell_parse_fast(input, strlen(input), NULL, &fast);
    shell_process_status_t process_status =
        shell_process_commands(input, strlen(input), NULL, &processed);
    shell_process_status_t flat_status =
        shell_process_command(input, strlen(input), NULL, &flat, &flat_count);
    shell_transform_status_t transform_status = shell_transform_command_line(
        input, strlen(input), NULL, &transformed, &transformed_count);
    shell_abstract_status_t abstract_status =
        shell_abstract_command_parse(input, strlen(input), &abstract);
    shell_dep_error_t graph_status =
        shell_dep_graph_parse(input, strlen(input), ".", NULL, &graph);
    bool expected_results =
        process_status == expected && processed.commands == NULL &&
        processed.command_count == 0 && flat_status == expected &&
        flat == NULL && flat_count == 0 &&
        transform_status == SHELL_TRANSFORM_EPARSE && transformed == NULL &&
        transformed_count == 0 && abstract_status == SHELL_ABSTRACT_EPARSE &&
        abstract == NULL &&
        graph_status == (definition ? SHELL_DEP_OK
                         : (unmodeled_case || input == continued_name)
                             ? SHELL_DEP_EUNMODELED
                             : SHELL_DEP_EPARSE) &&
        graph.node_count == 0 && graph.edge_count == 0 &&
        (fast_status == SHELL_OK || fast_status == SHELL_EPARSE);
    if (!expected_results)
      fprintf(stderr,
              "adapter status mismatch for %s: fast=%d process=%d flat=%d "
              "transform=%d abstract=%d graph=%d\n",
              input, (int)fast_status, (int)process_status, (int)flat_status,
              (int)transform_status, (int)abstract_status, (int)graph_status);
    CHECK(expected_results);
    shell_command_infos_free(flat, flat_count);
    shell_processed_commands_free(&processed);
    shell_transformed_command_list_free(transformed, transformed_count);
    shell_abstract_command_free(abstract);

    /* A refused source stays refused wherever a command may start, including
     * after a keyword that follows a compound command directly. */
    static const char *const command_positions[] = {
        "if :; then ",
        "if { :; } then ",
        "if [[ 1 ]] then ",
        "if :; then :; elif (( 1 )) then ",
        "if :; then { :; } else ",
    };
    for (size_t position = 0;
         position < sizeof(command_positions) / sizeof(command_positions[0]);
         position++) {
      char embedded[512];
      int written = snprintf(embedded, sizeof(embedded), "%s%s\nfi",
                             command_positions[position], input);
      shell_processed_commands_t nested = {0};
      bool refused = written > 0 && (size_t)written < sizeof(embedded) &&
                     shell_process_commands(embedded, (size_t)written, NULL,
                                            &nested) == expected;
      if (!refused)
        fprintf(stderr, "accepted after a command position: %s\n", embedded);
      CHECK(refused);
      shell_processed_commands_free(&nested);
    }
  }

  static const char *const neighboring_time_forms[] = {
      "time (time;)",
      "echo \"$(time { time; })\"",
      "echo \"$(time (time; :))\"",
      "echo \"$(time (time &))\"",
      "cat <( (time; :) )",
      "printf x > >( (time &) )",
  };
  for (size_t i = 0;
       i < sizeof(neighboring_time_forms) / sizeof(neighboring_time_forms[0]);
       i++) {
    const char *input = neighboring_time_forms[i];
    shell_processed_commands_t processed = {0};
    shell_transformed_command_t **transformed = NULL;
    size_t transformed_count = 0;
    shell_abstract_command_t *abstract = NULL;
    shell_dep_graph_t graph = {0};
    CHECK(shell_process_commands(input, strlen(input), NULL, &processed) ==
          SHELL_PROCESS_OK);
    CHECK(shell_transform_command_line(input, strlen(input), NULL, &transformed,
                                       &transformed_count) ==
          SHELL_TRANSFORM_OK);
    CHECK(shell_abstract_command_parse(input, strlen(input), &abstract) ==
          SHELL_ABSTRACT_OK);
    CHECK(shell_dep_graph_parse(input, strlen(input), ".", NULL, &graph) ==
              SHELL_DEP_OK &&
          shell_dep_graph_validate(&graph).valid);
    shell_processed_commands_free(&processed);
    shell_transformed_command_list_free(transformed, transformed_count);
    shell_abstract_command_free(abstract);
  }
}

static void semantics_test_processor_modifier_feature_agreement(void) {
  static const struct {
    const char *source;
    bool feature;
  } cases[] = {
      {"time true", true},      {"time -p true", true},     {"! true", true},
      {"! ! true", true},       {"! time -- ! true", true}, {"true", false},
      {"\"time\" true", false}, {"timeword true", false},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_command_info_t *infos = NULL;
    size_t count = 0;
    shell_processed_commands_t structured = {0};
    CHECK(shell_process_command(cases[i].source, strlen(cases[i].source), NULL,
                                &infos, &count) == SHELL_PROCESS_OK &&
          count == 1 && infos != NULL);
    CHECK(shell_process_commands(cases[i].source, strlen(cases[i].source), NULL,
                                 &structured) == SHELL_PROCESS_OK &&
          structured.command_count == 1 && structured.commands != NULL);
    CHECK(shell_command_info_has_dangerous_features(&infos[0]) ==
              cases[i].feature &&
          shell_command_info_has_dangerous_features(&structured.commands[0]) ==
              cases[i].feature);
    shell_command_infos_free(infos, count);
    shell_processed_commands_free(&structured);
  }
}

static void semantics_test_pipeline_prefix_record_boundaries(void) {
  static const struct {
    const char *source;
    size_t count;
    shell_pipeline_time_mode_t modes[3];
    uint32_t negations[3];
    size_t words[3];
    const char *command_sequence;
  } cases[] = {
      {"echo a; time echo b",
       2,
       {0, SHELL_PIPE_TIME_DEFAULT},
       {0},
       {2, 2},
       "4:echo,4:echo,"},
      {"echo a && time -p echo b",
       2,
       {0, SHELL_PIPE_TIME_POSIX},
       {0},
       {2, 2},
       "4:echo,4:echo,"},
      {"echo a || time -- echo b",
       2,
       {0, SHELL_PIPE_TIME_POSIX},
       {0},
       {2, 2},
       "4:echo,4:echo,"},
      {"echo a & time echo b",
       2,
       {0, SHELL_PIPE_TIME_DEFAULT},
       {0},
       {2, 2},
       "4:echo,4:echo,"},
      {"echo a\ntime echo b",
       2,
       {0, SHELL_PIPE_TIME_DEFAULT},
       {0},
       {2, 2},
       "4:echo,4:echo,"},
      {"time echo a; time -p echo b",
       2,
       {SHELL_PIPE_TIME_DEFAULT, SHELL_PIPE_TIME_POSIX},
       {0},
       {2, 2},
       "4:echo,4:echo,"},
      {"echo a; ! echo b", 2, {0}, {0, 1}, {2, 2}, "4:echo,4:echo,"},
      {"echo a; ! time -p ! echo b",
       2,
       {0, SHELL_PIPE_TIME_POSIX},
       {0, 2},
       {2, 2},
       "4:echo,4:echo,"},
      {"echo a; time",
       2,
       {0, SHELL_PIPE_TIME_DEFAULT},
       {0},
       {2, 0},
       "4:echo,0:,"},
      {"echo a && time",
       2,
       {0, SHELL_PIPE_TIME_DEFAULT},
       {0},
       {2, 0},
       "4:echo,0:,"},
      {"echo a; time; echo b",
       3,
       {0, SHELL_PIPE_TIME_DEFAULT, 0},
       {0},
       {2, 0, 2},
       "4:echo,0:,4:echo,"},
      {"time; echo a; time -p",
       3,
       {SHELL_PIPE_TIME_DEFAULT, 0, SHELL_PIPE_TIME_POSIX},
       {0},
       {0, 2, 0},
       "0:,4:echo,0:,"},
      {"echo a; time { echo b; }",
       2,
       {0, SHELL_PIPE_TIME_DEFAULT},
       {0},
       {2, 2},
       "4:echo,4:echo,"},
      {"echo a; time (echo b)",
       2,
       {0, SHELL_PIPE_TIME_DEFAULT},
       {0},
       {2, 2},
       "4:echo,4:echo,"},
      {"echo a | time cat", 2, {0}, {0}, {2, 2}, "4:echo,4:time,"},
      {"time true | time",
       2,
       {SHELL_PIPE_TIME_DEFAULT, SHELL_PIPE_TIME_DEFAULT},
       {0},
       {1, 1},
       "4:true,4:time,"},
      {"time true | time -p",
       2,
       {SHELL_PIPE_TIME_DEFAULT, SHELL_PIPE_TIME_DEFAULT},
       {0},
       {1, 2},
       "4:true,4:time,"},
      {"time true | time --",
       2,
       {SHELL_PIPE_TIME_DEFAULT, SHELL_PIPE_TIME_DEFAULT},
       {0},
       {1, 2},
       "4:true,4:time,"},
      {"time true | time !",
       2,
       {SHELL_PIPE_TIME_DEFAULT, SHELL_PIPE_TIME_DEFAULT},
       {0},
       {1, 2},
       "4:true,4:time,"},
      {"time -p true | time",
       2,
       {SHELL_PIPE_TIME_POSIX, SHELL_PIPE_TIME_POSIX},
       {0},
       {1, 1},
       "4:true,4:time,"},
      {"time true |& time",
       2,
       {SHELL_PIPE_TIME_DEFAULT, SHELL_PIPE_TIME_DEFAULT},
       {0},
       {1, 1},
       "4:true,4:time,"},
      {"time true | time | cat",
       3,
       {SHELL_PIPE_TIME_DEFAULT, SHELL_PIPE_TIME_DEFAULT,
        SHELL_PIPE_TIME_DEFAULT},
       {0},
       {1, 1, 1},
       "4:true,4:time,3:cat,"},
      {"time true | \"time\"",
       2,
       {SHELL_PIPE_TIME_DEFAULT, SHELL_PIPE_TIME_DEFAULT},
       {0},
       {1, 1},
       "4:true,4:time,"},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(source, length, &commands, &count) ==
              SHELL_TOKENIZE_OK &&
          count == cases[i].count);
    size_t executable_count = 0;
    for (size_t record = 0; record < count; record++) {
      const shell_command_t *command = &commands[record];
      CHECK(command->token_count != 0 && command->tokens != NULL &&
            command->start_pos <= command->end_pos &&
            command->end_pos <= length);
      CHECK(command->pipeline_time_mode == cases[i].modes[record] &&
            command->pipeline_negation_count == cases[i].negations[record] &&
            shell_processed_command_word_count(command) ==
                cases[i].words[record]);
      executable_count += cases[i].words[record] != 0;
      for (size_t token = 0; token < command->token_count; token++) {
        const shell_token_t *item = &command->tokens[token];
        CHECK(item->position >= command->start_pos &&
              item->position <= command->end_pos &&
              item->length <= command->end_pos - item->position);
      }
    }
    shell_commands_free(commands, count);

    shell_processed_commands_t processed = {0};
    CHECK(shell_process_commands(source, length, NULL, &processed) ==
              SHELL_PROCESS_OK &&
          processed.command_count == executable_count);
    shell_processed_commands_free(&processed);

    shell_transformed_command_t **transformed = NULL;
    count = 0;
    CHECK(shell_transform_command_line(source, length, NULL, &transformed,
                                       &count) == SHELL_TRANSFORM_OK &&
          count == cases[i].count);
    shell_transformed_command_list_free(transformed, count);

    shell_netstring_buffer_t raw = {0}, typed = {0}, policy = {0};
    count = 0;
    CHECK(shell_build_anomaly_netseqs_buffer(source, length, NULL, &raw, &typed,
                                             &count) == SHELL_PROCESS_OK &&
          count == cases[i].count &&
          raw.length == strlen(cases[i].command_sequence) &&
          memcmp(raw.data, cases[i].command_sequence, raw.length) == 0);
    size_t typed_count = 0;
    CHECK(shell_netstring_validate(typed.data, typed.length, &typed_count) ==
              SHELL_NETSTRING_OK &&
          typed_count == cases[i].count);
    bool features = false;
    CHECK(shell_build_netargv_sequence_buffer(source, length, NULL, &policy,
                                              &count,
                                              &features) == SHELL_PROCESS_OK &&
          count == executable_count && features);
    shell_netstring_buffer_free(&raw);
    shell_netstring_buffer_free(&typed);
    shell_netstring_buffer_free(&policy);
  }
}

static void semantics_test_document_prefix_boundaries(void) {
  static const struct {
    const char *source;
    const char *argv[2];
    shell_pipeline_time_mode_t modes[2];
    unsigned negations[2];
    unsigned timers;
    bool split_documents;
  } cases[] = {
      {"<<<one time <<<two cat", {"4:time,3:cat,"}, {0}, {0}, 0, false},
      {"<<<one ! <<<two cat", {"1:!,3:cat,"}, {0}, {0}, 0, false},
      {"<<<one time -p 3<<<two cat <&3",
       {"4:time,2:-p,3:cat,"},
       {0},
       {0},
       0,
       false},
      {"<<EOF time <<<two cat\none\nEOF\n",
       {"4:time,3:cat,"},
       {0},
       {0},
       0,
       false},
      {"<<<one time <<EOF cat\ntwo\nEOF\n",
       {"4:time,3:cat,"},
       {0},
       {0},
       0,
       false},
      {"true | <<<one time <<<two cat",
       {"4:true,", "4:time,3:cat,"},
       {0},
       {0},
       0,
       false},
      {"time true | <<<one time <<<two cat",
       {"4:true,", "4:time,3:cat,"},
       {SHELL_PIPE_TIME_DEFAULT, SHELL_PIPE_TIME_DEFAULT},
       {0},
       1,
       false},
      {"time <<<one time <<<two cat",
       {"4:time,3:cat,"},
       {SHELL_PIPE_TIME_DEFAULT},
       {0},
       1,
       false},
      {"<<<one time \\\n<<<two cat", {"4:time,3:cat,"}, {0}, {0}, 0, false},
      {"printf one <<<one\ntime <<<two cat",
       {"6:printf,3:one,", "3:cat,"},
       {SHELL_PIPE_TIME_NONE, SHELL_PIPE_TIME_DEFAULT},
       {0},
       1,
       true},
      {"printf one <<<one\n! <<<two cat",
       {"6:printf,3:one,", "3:cat,"},
       {0},
       {0, 1},
       0,
       true},
      {"printf one <<<one\r\ntime -p <<<two cat",
       {"6:printf,3:one,", "3:cat,"},
       {SHELL_PIPE_TIME_NONE, SHELL_PIPE_TIME_POSIX},
       {0},
       1,
       true},
      {"time { <<<one time <<<two cat; }",
       {"4:time,3:cat,"},
       {0},
       {0},
       1,
       false},
      {"{ printf one <<<one\ntime <<<two cat; }",
       {"6:printf,3:one,", "3:cat,"},
       {SHELL_PIPE_TIME_NONE, SHELL_PIPE_TIME_DEFAULT},
       {0},
       1,
       true},
      {"<<<one time {fd}<<<two cat <&$fd",
       {"4:time,3:cat,"},
       {0},
       {0},
       0,
       false},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    const char *source = cases[i].source;
    size_t count = cases[i].argv[1] ? 2 : 1;
    shell_processed_commands_t processed = {0};
    shell_netstring_buffer_t sequence = {0};
    size_t sequence_count = 0;
    bool features = false;
    CHECK(shell_process_commands(source, strlen(source), NULL, &processed) ==
          SHELL_PROCESS_OK);
    CHECK(shell_build_netargv_sequence_buffer(source, strlen(source), NULL,
                                              &sequence, &sequence_count,
                                              &features) == SHELL_PROCESS_OK);
    CHECK(processed.command_count == count && sequence_count == count &&
          features);
    shell_netstring_iter_t records;
    shell_netstring_view_t record;
    CHECK(shell_netstring_iter_init(&records, sequence.data, sequence.length) ==
          SHELL_NETSTRING_OK);
    for (size_t command = 0; command < count; command++) {
      size_t expected = strlen(cases[i].argv[command]);
      CHECK(shell_netstring_iter_next(&records, &record) ==
                SHELL_NETSTRING_OK &&
            record.payload_length == expected &&
            memcmp(record.payload, cases[i].argv[command], expected) == 0);
      if (command < processed.command_count) {
        shell_netstring_buffer_t argv = {0};
        CHECK(shell_render_netargv_buffer(&processed.commands[command], NULL,
                                          &argv) == SHELL_PROCESS_OK &&
              argv.length == expected &&
              memcmp(argv.data, cases[i].argv[command], expected) == 0);
        CHECK(processed.commands[command].pipeline_time_mode ==
                  cases[i].modes[command] &&
              processed.commands[command].pipeline_negation_count ==
                  cases[i].negations[command]);
        shell_netstring_buffer_free(&argv);
      }
    }
    CHECK(shell_netstring_iter_next(&records, &record) == SHELL_NETSTRING_DONE);
    shell_netstring_buffer_free(&sequence);
    shell_processed_commands_free(&processed);

    shell_dep_graph_t graph = {0};
    shell_dep_error_t error =
        shell_dep_graph_parse(source, strlen(source), "/", NULL, &graph);
    if (error != SHELL_DEP_OK)
      fprintf(stderr, "document prefix graph: %s (error %d)\n", source, error);
    CHECK(error == SHELL_DEP_OK && shell_dep_graph_validate(&graph).valid);
    unsigned commands = 0, timers = 0, documents = 0;
    uint32_t command_nodes[2] = {UINT32_MAX, UINT32_MAX};
    for (uint32_t node = 0; node < graph.node_count; node++) {
      timers += graph.nodes[node].type == SHELL_NODE_TIME;
      if (graph.nodes[node].type != SHELL_NODE_CMD)
        continue;
      CHECK(commands < count);
      if (commands < count) {
        command_nodes[commands] = node;
        const shell_dep_cmd_t *cmd = &graph.nodes[node].cmd;
        CHECK(cmd->pipeline_time_mode == cases[i].modes[commands] &&
              cmd->pipeline_negation_count == cases[i].negations[commands]);
        shell_netstring_iter_t words;
        shell_netstring_view_t word;
        shell_netstring_iter_init(&words, cases[i].argv[commands],
                                  strlen(cases[i].argv[commands]));
        unsigned token = 0;
        while (shell_netstring_iter_next(&words, &word) == SHELL_NETSTRING_OK) {
          CHECK(token < cmd->token_count);
          if (token < cmd->token_count)
            CHECK(cmd->token_lens[token] == word.payload_length &&
                  memcmp(cmd->tokens[token], word.payload,
                         word.payload_length) == 0);
          token++;
        }
        CHECK(token == cmd->token_count);
      }
      commands++;
    }
    CHECK(commands == count && timers == cases[i].timers);
    for (uint32_t node = 0; node < graph.node_count; node++) {
      if (graph.nodes[node].type != SHELL_NODE_DOC ||
          graph.nodes[node].doc.kind == SHELL_DOC_FILE)
        continue;
      documents++;
      const shell_dep_doc_t *doc = &graph.nodes[node].doc;
      char content[16];
      size_t content_length;
      CHECK(shell_dep_doc_write_content(doc, content, sizeof(content),
                                        &content_length));
      bool first = (content_length == 3 && !memcmp(content, "one", 3)) ||
                   (content_length == 4 && !memcmp(content, "one\r", 4)) ||
                   (content_length == 4 && !memcmp(content, "one\n", 4)) ||
                   (content_length == 5 && !memcmp(content, "one\r\n", 5));
      uint32_t owner =
          command_nodes[cases[i].split_documents && first ? 0 : count - 1];
      uint32_t read_fds = 0;
      for (uint32_t edge = 0; edge < graph.edge_count; edge++) {
        if (graph.edges[edge].from == node &&
            (graph.edges[edge].type == SHELL_EDGE_READ ||
             graph.edges[edge].type == SHELL_EDGE_FD_OPEN)) {
          CHECK(graph.edges[edge].to == owner);
          if (graph.edges[edge].type == SHELL_EDGE_READ &&
              graph.edges[edge].target_fd < 32)
            read_fds |= UINT32_C(1) << graph.edges[edge].target_fd;
        }
      }
      CHECK((read_fds & UINT32_C(1)) ==
            (first && !cases[i].split_documents ? 0 : 1));
      if (!first && strstr(source, "3<<<two"))
        CHECK(read_fds & (UINT32_C(1) << 3));
    }
    CHECK(documents == 2);
  }
}

static void semantics_check_byte_validation_work(size_t passes, size_t bytes) {
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  if (shellsplit_test_metadata_work(
          SHELLSPLIT_TEST_WORK_BYTE_VALIDATION_BYTES) != bytes)
    fprintf(stderr, "byte boundary: expected %zu bytes, visited %zu\n", bytes,
            shellsplit_test_metadata_work(
                SHELLSPLIT_TEST_WORK_BYTE_VALIDATION_BYTES));
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_BYTE_VALIDATION_PASSES) == passes);
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_BYTE_VALIDATION_BYTES) == bytes);
#else
  (void)passes;
  (void)bytes;
#endif
}

static void semantics_reset_byte_validation_work(void) {
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shellsplit_test_source_scan_reset();
#endif
}

static void semantics_test_single_byte_validation_boundary(void) {
  static const char *const sources[] = {
      "time true",
      "time { printf '%s' \"$(printf '%s' \"$(printf nested)\")\"; } | cat",
      "cat <<EOF\n${value:-$(printf body)}\nEOF\n",
      "# comment with 'unfinished $(syntax\nprintf done",
  };
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); i++) {
    const char *source = sources[i];
    size_t length = strlen(source);
    for (unsigned strict = 0; strict < 2; strict++) {
      shell_limits_t limits = SHELL_LIMITS_DEFAULT;
      limits.strict_mode = strict != 0;
      /* Reusing the same address in a later operation must validate afresh. */
      semantics_reset_byte_validation_work();
      for (unsigned repeat = 1; repeat <= 2; repeat++) {
        shell_parse_result_t parsed;
        CHECK(shell_parse_fast(source, length, &limits, &parsed) == SHELL_OK);
        CHECK(parsed.status == SHELL_STATUS_OK && parsed.count != 0);
        semantics_check_byte_validation_work(repeat, repeat * length);
      }
    }
    semantics_reset_byte_validation_work();
    CHECK(shell_tokenizer_complete_syntax_valid(source, length));
    semantics_check_byte_validation_work(1, length);
    semantics_reset_byte_validation_work();
    CHECK(shell_tokenizer_list_syntax_valid(source, length));
    semantics_check_byte_validation_work(1, length);
  }

  /* The root guarantee belongs only to contained immutable source spans.
   * An unrelated iterator within that operation still validates its bytes. */
  const char root[] = "printf \"$(printf nested)\"";
  const char unrelated[] = "printf unrelated";
  const char invalid[] = {'x', '\x01'};
  semantics_reset_byte_validation_work();
  shell_source_operation_begin(root, sizeof(root) - 1);
  CHECK(shell_tokenizer_complete_syntax_valid(root, sizeof(root) - 1));
  shell_tokenizer_state_t state;
  CHECK(shell_tokenizer_init(&state, root + 10, 13, NULL));
  semantics_check_byte_validation_work(1, sizeof(root) - 1);
  CHECK(shell_tokenizer_init(&state, unrelated, sizeof(unrelated) - 1, NULL));
  semantics_check_byte_validation_work(2, sizeof(root) + sizeof(unrelated) - 2);
  CHECK(!shell_tokenizer_init(&state, invalid, sizeof(invalid), NULL));
  semantics_check_byte_validation_work(3, sizeof(root) + sizeof(unrelated));
  shell_source_operation_end();

  /* Empty byte spans remain meaningful at the lexical boundary. */
  semantics_reset_byte_validation_work();
  CHECK(shell_tokenizer_init(&state, NULL, 0, NULL));
  semantics_check_byte_validation_work(1, 0);

  char source[16384];
  size_t length = 0;
  CHECK(shellsplit_test_source_with_tail(source, sizeof(source),
                                         SHELL_MAX_SUBCOMMANDS + 1,
                                         "printf tail", &length));
  for (unsigned strict = 0; strict < 2; strict++) {
    shell_limits_t limits = {.max_subcommands = 1, .strict_mode = strict != 0};
    shell_parse_result_t parsed;
    semantics_reset_byte_validation_work();
    CHECK(shell_parse_fast(source, length, &limits, &parsed) == SHELL_ETRUNC);
    CHECK(parsed.count == 1 && parsed.status == SHELL_STATUS_TRUNCATED);
    semantics_check_byte_validation_work(1, length);
  }

  /* Prohibited bytes inside opaque syntax or past the range capacity still
   * fail admission. Word literal/comment/heredoc high bytes remain admitted
   * data; the command capacity then determines the truncation outcome. */
  static const struct {
    const char *source;
    size_t position;
    bool literal_data;
  } tails[] = {
      {"printf tail", 8, true},
      {"# comment", 4, true},
      {"printf 'quoted'", 9, true},
      {"printf $(printf nested)", 17, true},
      {"cat <<'EOF'\nbody\nEOF\n", 13, true},
      {"printf $((1))", 10, false},
      {"printf $'ansi'", 10, true},
  };
  static const unsigned char bytes[] = {0, 1, 31, 127, 128, 255};
  for (size_t i = 0; i < sizeof(tails) / sizeof(tails[0]); i++) {
    CHECK(shellsplit_test_source_with_tail(source, sizeof(source),
                                           SHELL_MAX_SUBCOMMANDS + 1,
                                           tails[i].source, &length));
    size_t invalid_position =
        length - strlen(tails[i].source) + tails[i].position;
    char saved = source[invalid_position];
    for (size_t b = 0; b < sizeof(bytes) / sizeof(bytes[0]); b++) {
      source[invalid_position] = (char)bytes[b];
      for (unsigned strict = 0; strict < 2; strict++) {
        shell_limits_t limits = {.max_subcommands = 1,
                                 .strict_mode = strict != 0};
        shell_parse_result_t parsed;
        memset(&parsed, 0xff, sizeof(parsed));
        semantics_reset_byte_validation_work();
        bool literal_data = tails[i].literal_data && bytes[b] >= 128;
        CHECK(shell_parse_fast(source, length, &limits, &parsed) ==
              (literal_data ? SHELL_ETRUNC : SHELL_EPARSE));
        if (!literal_data)
          CHECK(!parsed.count && !parsed.group_count &&
                parsed.status == SHELL_STATUS_ERROR);
        /* NUL is inadmissible representation. Other byte restrictions scan
         * the complete span so a later NUL cannot become mere unsupported
         * input; this remains one linear boundary pass. */
        semantics_check_byte_validation_work(
            1, bytes[b] == 0 ? invalid_position + 1 : length);
      }
    }
    source[invalid_position] = saved;
  }
}

/* Exercise both transport forms through the same semantic boundary. Buffers
 * start empty; C-string results are adopted here only for test comparison. */
static shell_process_status_t semantics_build_limited_sequences(
    unsigned operation, bool cstring, const char *source,
    const shell_process_limits_t *limits, shell_netstring_buffer_t *first,
    shell_netstring_buffer_t *second, size_t *count) {
  size_t length = strlen(source);
  bool features = false;
  if (!cstring) {
    switch (operation) {
    case 0:
      return shell_build_netargv_sequence_buffer(source, length, limits, first,
                                                 count, &features);
    case 1:
      return shell_build_command_netseq_buffer(source, length, limits, first,
                                               count);
    case 2:
      return shell_build_type_netseq_buffer(source, length, limits, first,
                                            count);
    default:
      return shell_build_anomaly_netseqs_buffer(source, length, limits, first,
                                                second, count);
    }
  }
  shell_netstring_buffer_t raw = {0};
  shell_netstring_buffer_t typed = {0};
  shell_process_status_t status;
  switch (operation) {
  case 0:
    status = shell_build_netargv_sequence_buffer(source, length, limits, &raw,
                                                 count, &features);
    break;
  case 1:
    status =
        shell_build_command_netseq_buffer(source, length, limits, &raw, count);
    break;
  case 2:
    status =
        shell_build_type_netseq_buffer(source, length, limits, &raw, count);
    break;
  default:
    status = shell_build_anomaly_netseqs_buffer(source, length, limits, &raw,
                                                &typed, count);
    break;
  }
  first->data = (unsigned char *)raw.data;
  first->length = raw.data ? raw.length : 0;
  second->data = (unsigned char *)typed.data;
  second->length = typed.data ? typed.length : 0;
  return status;
}

static void semantics_test_sequence_encoded_byte_limits(void) {
  static const struct {
    const char *source;
    bool has_netargv;
  } sources[] = {
      {"printf 012345678901234567890123456789", true},
      {"p''r''i''n''t''f value", true},
      {"printf value >'a long output path that is not returned'", true},
      {"printf value <<'EOF'\na long ignored heredoc body\nEOF\n", true},
      {"printf $(printf verylongargument) $(printf otherlongargument)", true},
      {"cat <<EOF\n$(printf verylongargument)\nEOF\n", true},
      {"{ printf value; } >'a long group output path that is not returned'",
       true},
      {">'a long redirect-only path that is not returned'", false},
      {"echo ok; >'a long redirect-only path that is not returned'", false},
      {"time >'a long redirect-only path that is not returned'", false},
  };
  for (size_t s = 0; s < sizeof(sources) / sizeof(sources[0]); s++) {
    for (unsigned operation = 0; operation < 4; operation++) {
      if (operation == 0 && !sources[s].has_netargv)
        continue;
      shell_netstring_buffer_t expected = {0}, expected_second = {0};
      size_t expected_count = 0;
      shell_process_status_t status = semantics_build_limited_sequences(
          operation, false, sources[s].source, NULL, &expected,
          &expected_second, &expected_count);
      CHECK(status == SHELL_PROCESS_OK);
      if (status != SHELL_PROCESS_OK)
        continue;
      if (s == 0 && operation == 1) {
        CHECK(expected.length == 9 && expected_count == 1);
        CHECK(expected.length == 9 &&
              memcmp(expected.data, "6:printf,", 9) == 0);
      }
      if (s == 0 && operation == 2)
        CHECK(expected.length == 19 && expected_count == 1);
      size_t exact = expected.length > expected_second.length
                         ? expected.length
                         : expected_second.length;
      for (unsigned transport = 0; transport < 2; transport++) {
        for (unsigned cap = 0; cap < 3; cap++) {
          shell_process_limits_t limits = {
              cap == 1 ? SIZE_MAX : exact,
              cap == 0 ? SIZE_MAX : exact,
              0,
          };
          shell_netstring_buffer_t first = {0}, second = {0};
          size_t count = SIZE_MAX;
          CHECK(semantics_build_limited_sequences(
                    operation, transport != 0, sources[s].source, &limits,
                    &first, &second, &count) == SHELL_PROCESS_OK);
          CHECK(count == expected_count && first.length == expected.length &&
                second.length == expected_second.length);
          CHECK(first.length == expected.length &&
                memcmp(first.data, expected.data, expected.length) == 0);
          if (expected_second.length != 0)
            CHECK(second.length == expected_second.length &&
                  memcmp(second.data, expected_second.data,
                         expected_second.length) == 0);
          shell_netstring_buffer_free(&first);
          shell_netstring_buffer_free(&second);
          if (cap != 1)
            limits.max_string_bytes--;
          if (cap != 0)
            limits.max_total_bytes--;
          count = SIZE_MAX;
          CHECK(semantics_build_limited_sequences(
                    operation, transport != 0, sources[s].source, &limits,
                    &first, &second, &count) == SHELL_PROCESS_EOUTPUT_LIMIT);
          CHECK(first.data == NULL && first.length == 0 &&
                second.data == NULL && second.length == 0 && count == 0);
          shell_netstring_buffer_free(&first);
          shell_netstring_buffer_free(&second);
        }
      }
      shell_netstring_buffer_free(&expected);
      shell_netstring_buffer_free(&expected_second);
    }
  }
}

static void semantics_test_anomaly_cumulative_group_budget(void) {
  static const struct {
    const char *source;
    size_t operations;
    size_t stages;
  } cases[] = {
      {"outer $( { inner; } >one ) $( { inner; } >two )", 2, 3},
      {"outer $( { middle $( { inner; } >two ); } >one )", 2, 3},
      {"outer ` { inner; } >one ` $( { inner; } >two )", 2, 3},
      {"cat <<EOF\n$( { inner; } >one ) $( { inner; } >two )\nEOF\n", 2, 3},
      {"outer <( { inner; } >one ) >( { inner; } >two )", 2, 3},
      {"{ outer $( { inner; } >two ); } >one", 2, 2},
      {"outer $( { inner; } &>one ) $( { inner; } >two )", 3, 3},
      {"outer $( { inner; } | { other; } ) $( { child; } >two )", 3, 4},
      {"outer $( { inner; } >one ) $( { other; } )", 1, 3},
      {"cat <<'EOF'\n$( { inner; } >one )\nEOF\n", 0, 1},
  };
  for (size_t s = 0; s < sizeof(cases) / sizeof(cases[0]); s++) {
    for (unsigned operation = 1; operation < 4; operation++) {
      for (unsigned transport = 0; transport < 2; transport++) {
        /* Zero remains the documented unbounded setting. A zero-operation
         * source must also fit a finite budget without charging literal data.
         */
        size_t budgets[] = {0, cases[s].operations ? cases[s].operations : 1,
                            cases[s].operations > 1 ? cases[s].operations - 1
                                                    : 1};
        for (size_t b = 0; b < sizeof(budgets) / sizeof(budgets[0]); b++) {
          shell_process_limits_t limits = {SIZE_MAX, SIZE_MAX, budgets[b]};
          shell_netstring_buffer_t first = {0}, second = {0};
          size_t count = SIZE_MAX;
          shell_process_status_t expected =
              budgets[b] != 0 && budgets[b] < cases[s].operations
                  ? SHELL_PROCESS_EOUTPUT_LIMIT
                  : SHELL_PROCESS_OK;
          shell_process_status_t status = semantics_build_limited_sequences(
              operation, transport != 0, cases[s].source, &limits, &first,
              &second, &count);
          if (status != expected)
            fprintf(stderr,
                    "group budget source=%s budget=%zu op=%u status=%d\n",
                    cases[s].source, budgets[b], operation, status);
          CHECK(status == expected);
          if (expected == SHELL_PROCESS_OK)
            CHECK(count == cases[s].stages);
          else
            CHECK(count == 0 && first.data == NULL && first.length == 0 &&
                  second.data == NULL && second.length == 0);
          shell_netstring_buffer_free(&first);
          shell_netstring_buffer_free(&second);
        }
      }
    }
  }
  /* Immediate-list producers do not collect substitution stages or their
   * metadata; do not silently change their budget scope with the anomaly API.
   */
  shell_process_limits_t limits = {SIZE_MAX, SIZE_MAX, 1};
  shell_netstring_buffer_t first = {0}, second = {0};
  size_t count = 0;
  CHECK(semantics_build_limited_sequences(0, false, cases[0].source, &limits,
                                          &first, &second,
                                          &count) == SHELL_PROCESS_OK);
  CHECK(count == 1);
  shell_netstring_buffer_free(&first);
  shell_processed_commands_t processed = {0};
  CHECK(shell_process_commands(cases[0].source, strlen(cases[0].source),
                               &limits, &processed) == SHELL_PROCESS_OK);
  CHECK(processed.command_count == 1 && processed.group_io_op_count == 0);
  shell_processed_commands_free(&processed);
}

static void semantics_test_complete_source_before_capacity(void) {
  const shell_limits_t strict[] = {
      {.max_subcommands = SHELL_MAX_SUBCOMMANDS, .strict_mode = true},
      {.max_subcommands = 1, .strict_mode = true},
      {.max_subcommands = 0, .strict_mode = true},
  };
  const size_t prefixes[] = {0, SHELL_MAX_SUBCOMMANDS + 1};
  for (size_t p = 0; p < sizeof(prefixes) / sizeof(prefixes[0]); p++) {
    for (size_t i = 0; i < sizeof(shellsplit_test_malformed_tails) /
                               sizeof(shellsplit_test_malformed_tails[0]);
         i++) {
      char input[4096];
      size_t length = 0;
      CHECK(shellsplit_test_source_with_tail(input, sizeof(input), prefixes[p],
                                             shellsplit_test_malformed_tails[i],
                                             &length));
      CHECK(!shell_tokenizer_complete_syntax_valid(input, length));
      for (size_t l = 0; l < sizeof(strict) / sizeof(strict[0]); l++) {
        shell_parse_result_t fast;
        memset(&fast, 0xff, sizeof(fast));
        CHECK(shell_parse_fast(input, length, &strict[l], &fast) ==
              SHELL_EPARSE);
        CHECK(fast.count == 0 && fast.group_count == 0 &&
              fast.status == SHELL_STATUS_ERROR);
      }
      shell_processed_commands_t processed = {0};
      CHECK(shell_process_commands(input, length, NULL, &processed) ==
            SHELL_PROCESS_EPARSE);
      CHECK(!processed.commands && !processed.command_count &&
            !processed.groups && !processed.group_count &&
            !processed.group_io_ops && !processed.group_io_op_count);
      shell_processed_commands_free(&processed);
      shell_netstring_buffer_t sequence = {0};
      size_t count = SIZE_MAX;
      bool features = true;
      CHECK(shell_build_netargv_sequence_buffer(input, length, NULL, &sequence,
                                                &count, &features) ==
            SHELL_PROCESS_EPARSE);
      CHECK(!sequence.data && !count && !features);
      shell_netstring_buffer_free(&sequence);
      shell_transformed_command_t **transformed = NULL;
      size_t transformed_count = 0;
      CHECK(shell_transform_command_line(input, length, NULL, &transformed,
                                         &transformed_count) ==
            SHELL_TRANSFORM_EPARSE);
      CHECK(!transformed && !transformed_count);
      shell_transformed_command_list_free(transformed, transformed_count);
      shell_abstract_command_t *abstract = NULL;
      CHECK(shell_abstract_command_parse(input, length, &abstract) ==
            SHELL_ABSTRACT_EPARSE);
      CHECK(!abstract);
      shell_abstract_command_free(abstract);
      shell_dep_graph_t graph = {0};
      CHECK(shell_dep_graph_parse(input, length, ".", NULL, &graph) ==
            SHELL_DEP_EPARSE);
      CHECK(graph.status == SHELL_DEP_STATUS_ERROR && !graph.node_count &&
            !graph.edge_count && !graph.cwd_buf.len);
    }
  }
  /* Valid capacity exhaustion remains distinct from malformed source. */
  char valid[4096];
  size_t length = 0;
  CHECK(shellsplit_test_source_with_tail(valid, sizeof(valid),
                                         SHELL_MAX_SUBCOMMANDS + 1,
                                         "echo $(printf done)", &length));
  shell_parse_result_t fast;
  CHECK(shell_parse_fast(valid, length, &strict[0], &fast) == SHELL_ETRUNC &&
        fast.count == SHELL_MAX_SUBCOMMANDS);
  /* A supplied permissive prefix is structural metadata, not a waiver for
   * complete-source semantic inspection. Reject translated syntax after the
   * retained prefix instead of publishing a partial graph. */
  static const char translated_after_prefix[] =
      "printf first; echo \"${0:+$'$(printf ch\\x69ld >&2)'}\"";
  const shell_limits_t one = {.max_subcommands = 1};
  shell_parse_result_t prefix = {0};
  CHECK(shell_parse_fast(translated_after_prefix,
                         sizeof(translated_after_prefix) - 1, &one,
                         &prefix) == SHELL_ETRUNC);
  CHECK(prefix.count == 1 && (prefix.status & SHELL_STATUS_TRUNCATED));
  shell_dep_graph_t rejected = {0};
  CHECK(shell_dep_graph_parse_with_fast(
            translated_after_prefix, sizeof(translated_after_prefix) - 1, ".",
            NULL, &prefix, &rejected) == SHELL_DEP_EPARSE);
  CHECK(rejected.status == SHELL_DEP_STATUS_ERROR && !rejected.node_count &&
        !rejected.edge_count && !rejected.cwd_buf.len);
  static const char *const complete[] = {
      "cat <<'EOF'\n$(unfinished ' ${\nEOF\n",
      "echo ${value:-$(printf done)}",
      "cat <<EOF\n${value:-$(printf done)}\nEOF\n",
      "if true; then echo done; fi",
  };
  for (size_t i = 0; i < sizeof(complete) / sizeof(complete[0]); i++)
    CHECK(shell_tokenizer_complete_syntax_valid(complete[i],
                                                strlen(complete[i])));
}

static void semantics_test_forward_word_scanners(void) {
  CHECK(!shell_source_word_has_dynamic_syntax_in_context(
      "a{1,2}", 6, SHELL_SOURCE_WORD_ASSIGNMENT));
  CHECK(shell_source_word_has_dynamic_syntax_in_context(
      "x=a{1,2}", 8, SHELL_SOURCE_WORD_DECLARATION));
  CHECK(shell_source_word_has_dynamic_syntax_in_context(
      "a{1,2}", 6, SHELL_SOURCE_WORD_ARGUMENT));
  static const struct {
    const char *word;
    bool dynamic;
  } cases[] = {
      {"{{a,b}", true},        {"{a,{literal}}", true}, {"{{1..3}}", true},
      {"{1..3..}", false},     {"{1..3..-2}", true},    {"{a..Z..2}", true},
      {"{1..a}", false},       {"{-..2}", false},       {"{bar..baz}", false},
      {"{1..\"2\"}", false},   {"{1..\\2}", false},     {"{1..\\\n2}", true},
      {"{1..2..3..4}", false}, {"{{\"x\"}}", false},    {"{[unmatched}", false},
      {"[[:broken[ab]", true}, {"['a']", true},         {"['']", false},
      {"[\\]]", true},         {"\\[ab]", false},       {"\"[ab]\"", false},
      {"[[.x.]]", true},       {"[[=x=]]", true},       {"[]a]", true},
      {"[!ab]", true},         {"[^^]", true},          {"[[:broken", false},
      {"{literal$}", false},   {"{${value}}", true},    {"[$'a']", true},
      {"[$'']", false},        {"[$'\\x61']", true},    {"[$'\\0']", false},
      {"[$'\\n']", true},      {"$'[a]'", false},       {"[$'ab']", true},
      {"[$']']", true},        {"[$'[]']", true},       {"{[$'a']}", true},
      {"{[$'']}", false},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    bool actual = shell_source_word_has_dynamic_syntax(cases[i].word,
                                                       strlen(cases[i].word));
    if (actual != cases[i].dynamic)
      fprintf(stderr, "forward word mismatch: %s\n", cases[i].word);
    CHECK(actual == cases[i].dynamic);
  }
  static const struct {
    const char *word;
    shell_process_legacy_redirect_target_t expected;
  } redirects[] = {
      {"2", SHELL_PROCESS_LEGACY_REDIRECT_DUPLICATION},
      {"-", SHELL_PROCESS_LEGACY_REDIRECT_DUPLICATION},
      {"$destination", SHELL_PROCESS_LEGACY_REDIRECT_DUPLICATION},
      {"<(printf 1)", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {">(cat)", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"'literal'", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"\"literal\"", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"\"$(printf target)\"", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"literal\"$(printf target)\"", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"`printf target`", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"literal`printf target`", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"$((1 + 2))", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"literal$((1 + 2))", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"$", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"~", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"~/file", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"@(one|two)", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"literal@(one|two)", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"[ab]", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"literal[ab]", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"{$value}", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"{${value}}", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"{$(printf 1)}", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"{`printf 1`}", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"{<(printf 1)}", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"{>(cat)}", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"{$((1+2))}", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"{@(one|two)}", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"{[ab]}", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"{*}", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"{{1,2}}", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"{{1,2}", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"{", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"{1..${value}}", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"{1,2}", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"{1..3}", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"{1..\\\n3}", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"{1,'2'}", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"{$'a\\0b'}", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"{$'unterminated}", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"{$(broken}", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"{\\", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"{\"broken}", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"{prefix\\$value}", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"{prefix$'literal'}", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"{[$'a']}", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"{[$'']}", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"{[$'\\0']}", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"{`broken}", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"{$((broken}", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"{<(broken}", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"{>(broken}", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"{@(broken}", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
  };
  for (size_t i = 0; i < sizeof(redirects) / sizeof(redirects[0]); i++) {
    shell_process_legacy_redirect_target_t actual =
        shell_process_classify_legacy_output_target(redirects[i].word,
                                                    strlen(redirects[i].word));
    if (actual != redirects[i].expected)
      fprintf(stderr, "forward redirect mismatch: %s\n", redirects[i].word);
    CHECK(actual == redirects[i].expected);
  }

  /* Every family scales independently of delimiter count and literal depth.
   * The work counter includes candidate probes, not just top-level progress. */
  for (unsigned family = 0; family < 7; family++) {
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    size_t previous_work = 0;
#endif
    for (size_t count = 64; count <= 16384; count *= 2) {
      char *word = malloc(2 * count + 16);
      CHECK(word != NULL);
      if (!word)
        return;
      size_t length = 0;
      if (family != 2 && family != 3 && family != 6)
        word[length++] = 'x';
      char opener = family == 2 || family == 3 || family == 6 ? '[' : '{';
      memset(word + length, opener, count);
      length += count;
      const char *inner = family == 3   ? ":broken"
                          : family == 4 ? "a,b}"
                          : family == 5 ? "1..3"
                          : family == 6 ? "ab]"
                                        : "literal";
      memcpy(word + length, inner, strlen(inner));
      length += strlen(inner);
      if (family == 1 || family == 5) {
        memset(word + length, '}', count);
        length += count;
      }
      word[length] = '\0';
      bool dynamic = family >= 4;
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
      shellsplit_test_source_scan_reset();
#endif
      CHECK(shell_source_word_has_dynamic_syntax(word, length) == dynamic);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
      CHECK(shellsplit_test_source_scan_work() <= 8 * length + 32);
      shellsplit_test_source_scan_reset();
#endif
      CHECK(shell_process_classify_legacy_output_target(word, length) ==
            (family == 6 ? SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED
                         : SHELL_PROCESS_LEGACY_REDIRECT_PATH));
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
      CHECK(shellsplit_test_source_scan_work() <= 16 * length + 64);
#endif

      /* Static long words remain ordinary arguments across semantic APIs.
       * No group-depth limit is appropriate for literal brace characters. */
      if (!dynamic) {
        char *source = malloc(length + 8);
        CHECK(source != NULL);
        if (!source) {
          free(word);
          return;
        }
        memcpy(source, "printf ", 7);
        memcpy(source + 7, word, length + 1);
        shell_processed_commands_t processed = {0};
        shell_dep_graph_t graph;
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
        shellsplit_test_source_scan_reset();
#endif
        CHECK(shell_process_commands(source, length + 7, NULL, &processed) ==
                  SHELL_PROCESS_OK &&
              processed.command_count == 1);
        CHECK(shell_dep_graph_parse(source, length + 7, ".", NULL, &graph) ==
                  SHELL_DEP_OK &&
              shell_dep_graph_validate(&graph).valid);
        shell_netstring_buffer_t sequence = {0};
        size_t records = 0;
        bool features = false;
        CHECK(shell_build_netargv_sequence_buffer(
                  source, length + 7, NULL, &sequence, &records, &features) ==
                  SHELL_PROCESS_OK &&
              records == 1);
        if (sequence.data) {
          shell_netstring_iter_t outer, argv;
          shell_netstring_view_t record, arg;
          CHECK(shell_netstring_iter_init(&outer, sequence.data,
                                          sequence.length) ==
                    SHELL_NETSTRING_OK &&
                shell_netstring_iter_next(&outer, &record) ==
                    SHELL_NETSTRING_OK &&
                shell_netstring_iter_init(&argv, record.payload,
                                          record.payload_length) ==
                    SHELL_NETSTRING_OK &&
                shell_netstring_iter_next(&argv, &arg) == SHELL_NETSTRING_OK &&
                shell_netstring_iter_next(&argv, &arg) == SHELL_NETSTRING_OK &&
                arg.payload_length == length &&
                memcmp(arg.payload, word, length) == 0 &&
                shell_netstring_iter_next(&argv, &arg) == SHELL_NETSTRING_DONE);
        }
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
        /* Three independent APIs perform multiple parsing/classification
         * passes. Bound their aggregate work and its growth when input doubles;
         * the standalone scanner bounds above remain much tighter. */
        size_t work = shellsplit_test_source_scan_work();
        /* Complete lexical and graph operation passes are now charged too.
         * The measured worst-case coefficient is 262 transitions per byte;
         * keep a bounded margin without relaxing the doubling-growth check. */
        CHECK(work <= 288 * (length + 7) + 4096);
        CHECK(previous_work == 0 || work <= 2 * previous_work + 4096);
        previous_work = work;
#endif
        shell_netstring_buffer_free(&sequence);
        shell_processed_commands_free(&processed);
        free(source);
      }
      free(word);
    }
  }
}

static void semantics_test_quoted_arithmetic_boundaries(void) {
  for (size_t i = 0; i < sizeof(shellsplit_test_quoted_arithmetic) /
                             sizeof(shellsplit_test_quoted_arithmetic[0]);
       i++) {
    const char *source = shellsplit_test_quoted_arithmetic[i].source;
    bool supported = shellsplit_test_quoted_arithmetic[i].supported;
    size_t length = strlen(source);
    shell_parse_result_t parsed;
    CHECK(shell_parse_fast(source, length, NULL, &parsed) == SHELL_OK);
    CHECK(((parsed.cmds[0].features & SHELL_FEAT_ARITH) != 0) ==
          shellsplit_test_quoted_arithmetic[i].arithmetic);
    CHECK(shell_tokenizer_has_unsupported_semantics(source, length) ==
          !supported);
    shell_processed_commands_t processed = {0};
    CHECK(shell_process_commands(source, length, NULL, &processed) ==
          (supported ? SHELL_PROCESS_OK : SHELL_PROCESS_EPARSE));
    CHECK(supported ? processed.command_count == 1
                    : processed.command_count == 0 && !processed.commands);
    shell_processed_commands_free(&processed);
    shell_netstring_buffer_t raw = {0}, type = {0};
    size_t count = SIZE_MAX;
    CHECK(shell_build_anomaly_netseqs_buffer(source, length, NULL, &raw, &type,
                                             &count) ==
          (supported ? SHELL_PROCESS_OK : SHELL_PROCESS_EPARSE));
    CHECK(supported ? count == 1
                    : count == 0 && raw.length == 0 && type.length == 0);
    shell_netstring_buffer_free(&raw);
    shell_netstring_buffer_free(&type);
    shell_dep_graph_t graph;
    CHECK(shell_dep_graph_parse(source, length, ".", NULL, &graph) ==
          (supported ? SHELL_DEP_OK : SHELL_DEP_EPARSE));
    CHECK(supported ? shell_dep_graph_validate(&graph).valid
                    : graph.node_count == 0 && graph.edge_count == 0);
    shell_abstract_command_t *abstract = NULL;
    CHECK(shell_abstract_command_parse(source, length, &abstract) ==
          (supported ? SHELL_ABSTRACT_OK : SHELL_ABSTRACT_EPARSE));
    CHECK(supported
              ? abstract && abstract->has_arithmetic ==
                                shellsplit_test_quoted_arithmetic[i].arithmetic
              : !abstract);
    shell_abstract_command_free(abstract);
    shell_transformed_command_t **transformed = NULL;
    count = SIZE_MAX;
    CHECK(shell_transform_command_line(source, length, NULL, &transformed,
                                       &count) ==
          (supported ? SHELL_TRANSFORM_OK : SHELL_TRANSFORM_EPARSE));
    CHECK(supported ? count == 1 : count == 0 && !transformed);
    shell_transformed_command_list_free(transformed, count);
  }
}

/* Diagnostic parsing retains its deliberately tolerant quote/subshell forms;
 * that must never relax the complete-source boundary used by semantic APIs.
 * All inputs here are external source, not edited internal parse objects. */
static void semantics_test_diagnostic_source_boundary(void) {
  static const struct {
    const char *source;
    shell_error_t diagnostic_status;
    unsigned diagnostic_count;
  } cases[] = {
      {"echo `unfinished", SHELL_OK, 1},
      {"echo 'unfinished", SHELL_OK, 1},
      {"echo \"unfinished", SHELL_OK, 1},
      {"(echo unfinished", SHELL_OK, 1},
      {"cat <<EOF\nunfinished\n", SHELL_OK, 2},
      {"echo $(unfinished", SHELL_EPARSE, 0},
      {"echo $((1", SHELL_EPARSE, 0},
      {"echo ${unfinished", SHELL_EPARSE, 0},
      {"echo <(unfinished", SHELL_EPARSE, 0},
      {"echo >(unfinished", SHELL_EPARSE, 0},
      {"echo &>", SHELL_EPARSE, 0},
      {"echo >", SHELL_EPARSE, 0},
      {"echo > (cmd)", SHELL_EPARSE, 0},
      {"echo > #comment", SHELL_EPARSE, 0},
      {"echo > ;", SHELL_EPARSE, 0},
      {"echo > | x", SHELL_EPARSE, 0},
      {"cmd | ! x", SHELL_EPARSE, 0},
      {"cmd |&", SHELL_EPARSE, 0},
      {"cmd ||| x", SHELL_EPARSE, 0},
      {"cmd && )", SHELL_EPARSE, 0},
      {"{ echo unfinished;", SHELL_EPARSE, 0},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    size_t length = strlen(cases[i].source);
    shell_limits_t limits = SHELL_LIMITS_DEFAULT;
    limits.strict_mode = false;
    shell_parse_result_t parsed;
    CHECK(shell_parse_fast(cases[i].source, length, &limits, &parsed) ==
              cases[i].diagnostic_status &&
          parsed.count == cases[i].diagnostic_count);
    CHECK(parsed.status == (cases[i].diagnostic_status == SHELL_OK
                                ? SHELL_STATUS_OK
                                : SHELL_STATUS_ERROR));
    for (unsigned range = 0; range < parsed.count; range++)
      CHECK(parsed.cmds[range].start <= length &&
            parsed.cmds[range].len <= length - parsed.cmds[range].start);
    limits.strict_mode = true;
    CHECK(shell_parse_fast(cases[i].source, length, &limits, &parsed) ==
              SHELL_EPARSE &&
          parsed.count == 0 && parsed.group_count == 0 &&
          parsed.status == SHELL_STATUS_ERROR);
    shell_processed_commands_t processed = {0};
    CHECK(shell_process_commands(cases[i].source, length, NULL, &processed) ==
              SHELL_PROCESS_EPARSE &&
          processed.commands == NULL && processed.command_count == 0);
    shell_processed_commands_free(&processed);
  }
}

static void semantics_test_scoped_heredoc_expansions(void) {
  for (size_t i = 0; i < sizeof(shellsplit_test_scoped_expansions) /
                             sizeof(shellsplit_test_scoped_expansions[0]);
       i++) {
    const shellsplit_test_expansion_case_t *fixture =
        &shellsplit_test_scoped_expansions[i];
    size_t length = strlen(fixture->source);
    shell_parse_result_t parsed;
    shell_limits_t limits = {.max_subcommands = 64, .strict_mode = true};
    bool valid =
        shell_parse_fast(fixture->source, length, &limits, &parsed) == SHELL_OK;
    uint32_t features = 0;
    for (uint32_t j = 0; j < parsed.count; j++)
      features |= parsed.cmds[j].features;
    if (!valid || (features & shellsplit_test_expansion_feature_mask) !=
                      fixture->features)
      fprintf(stderr, "heredoc feature mismatch: %s flags=%x expected=%x\n",
              fixture->source, features, fixture->features);
    CHECK(valid && (features & shellsplit_test_expansion_feature_mask) ==
                       fixture->features);
    CHECK(shell_tokenizer_has_unsupported_semantics(fixture->source, length) ==
          !fixture->supported);
    shell_processed_commands_t processed = {0};
    CHECK(shell_process_commands(fixture->source, length, NULL, &processed) ==
          (fixture->supported ? SHELL_PROCESS_OK : SHELL_PROCESS_EPARSE));
    shell_processed_commands_free(&processed);
    shell_netstring_buffer_t raw = {0}, type = {0};
    size_t stages = SIZE_MAX;
    shell_process_status_t status = shell_build_anomaly_netseqs_buffer(
        fixture->source, length, NULL, &raw, &type, &stages);
    if (!fixture->supported) {
      CHECK(raw.data == NULL && type.data == NULL && stages == 0);
      shell_netstring_buffer_t independent = {0};
      size_t independent_count = SIZE_MAX;
      bool features = true;
      CHECK(shell_build_command_netseq_buffer(
                fixture->source, length, NULL, &independent,
                &independent_count) == SHELL_PROCESS_EPARSE);
      CHECK(independent.data == NULL && independent.length == 0 &&
            independent_count == 0);
      CHECK(shell_build_type_netseq_buffer(fixture->source, length, NULL,
                                           &independent, &independent_count) ==
            SHELL_PROCESS_EPARSE);
      CHECK(independent.data == NULL && independent.length == 0 &&
            independent_count == 0);
      CHECK(shell_build_netargv_sequence_buffer(
                fixture->source, length, NULL, &independent, &independent_count,
                &features) == SHELL_PROCESS_EPARSE);
      CHECK(independent.data == NULL && independent.length == 0 &&
            independent_count == 0 && !features);
      shell_netstring_buffer_free(&independent);
    }
    if (status !=
            (fixture->supported ? SHELL_PROCESS_OK : SHELL_PROCESS_EPARSE) ||
        stages != fixture->stages)
      fprintf(stderr, "heredoc stages mismatch: %s status=%d stages=%zu\n",
              fixture->source, status, stages);
    CHECK(status ==
              (fixture->supported ? SHELL_PROCESS_OK : SHELL_PROCESS_EPARSE) &&
          stages == fixture->stages);
    size_t raw_count = 0, type_count = 0;
    CHECK(shell_netstring_validate(raw.data, raw.length, &raw_count) ==
              SHELL_NETSTRING_OK &&
          raw_count == stages);
    CHECK(shell_netstring_validate(type.data, type.length, &type_count) ==
              SHELL_NETSTRING_OK &&
          type_count == stages);
    shell_netstring_buffer_free(&raw);
    shell_netstring_buffer_free(&type);
    shell_dep_graph_t graph;
    CHECK(shell_dep_graph_parse(fixture->source, length, ".", NULL, &graph) ==
          (fixture->supported ? SHELL_DEP_OK : SHELL_DEP_EPARSE));
    size_t commands = 0;
    for (uint32_t j = 0; j < graph.node_count; j++)
      commands += graph.nodes[j].type == SHELL_NODE_CMD;
    /* File-read shortcut fixtures contain one argv-less anomaly stage;
     * their graph represents that stage directly as a FILE document. */
    CHECK(commands + fixture->file_stages == fixture->stages);
    if (fixture->supported && !shell_dep_graph_validate(&graph).valid)
      fprintf(stderr, "heredoc graph mismatch: %s\n", fixture->source);
    CHECK(fixture->supported ? shell_dep_graph_validate(&graph).valid
                             : graph.node_count == 0 && graph.edge_count == 0);
    shell_abstract_command_t *abstract = NULL;
    CHECK(shell_abstract_command_parse(fixture->source, length, &abstract) ==
          (fixture->supported ? SHELL_ABSTRACT_OK : SHELL_ABSTRACT_EPARSE));
    CHECK(fixture->supported || abstract == NULL);
    shell_abstract_command_free(abstract);
    shell_transformed_command_t **transformed = NULL;
    size_t count = 0;
    CHECK(shell_transform_command_line(fixture->source, length, NULL,
                                       &transformed, &count) ==
          (fixture->supported ? SHELL_TRANSFORM_OK : SHELL_TRANSFORM_EPARSE));
    CHECK(fixture->supported || (transformed == NULL && count == 0));
    shell_transformed_command_list_free(transformed, count);
  }
}

static void semantics_test_forward_declarations_and_substrings(void) {
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  for (size_t operation = 0; operation < 2; operation++) {
    size_t previous_work = 0, previous_length = 0;
    for (size_t depth = 4; depth <= 32; depth *= 2) {
      char source[2048];
      size_t length = 0;
      const char *prefix = operation == 0 ? "cat <<EOF " : "printf ${text:";
      memcpy(source, prefix, strlen(prefix));
      length += strlen(prefix);
      for (size_t i = 0; i < depth; i++) {
        const char *scope = operation == 0 ? "${v:-" : "(";
        memcpy(source + length, scope, strlen(scope));
        length += strlen(scope);
      }
      const char *leaf = operation == 0 ? "<<BOGUS" : "1";
      memcpy(source + length, leaf, strlen(leaf));
      length += strlen(leaf);
      memset(source + length, operation == 0 ? 'x' : '0', 1024);
      length += 1024;
      for (size_t i = 0; i < depth; i++)
        source[length++] = operation == 0 ? '}' : ')';
      const char *suffix = operation == 0 ? "\nbody\nEOF" : "}";
      memcpy(source + length, suffix, strlen(suffix));
      length += strlen(suffix);
      shellsplit_test_source_scan_reset();
      shell_parse_result_t parsed;
      shell_limits_t limits = {.max_subcommands = 64, .strict_mode = true};
      CHECK(shell_parse_fast(source, length, &limits, &parsed) == SHELL_OK);
      CHECK(!shell_tokenizer_has_unsupported_semantics(source, length));
      size_t work = shellsplit_test_source_scan_work();
      CHECK(work <= 128 * length + 1024);
      if (previous_work &&
          work > previous_work + 128 * (length - previous_length) + 1024)
        fprintf(stderr, "nonlinear scoped scan: op=%zu depth=%zu work=%zu\n",
                operation, depth, work);
      CHECK(previous_work == 0 ||
            work <= previous_work + 128 * (length - previous_length) + 1024);
      previous_work = work;
      previous_length = length;
    }
  }
#endif
}

static void semantics_test_lexical_index_lifetime(void) {
  char source[64];
  static const char *const cases[] = {
      "printf $(printf ok)",
      "printf $(echo &&)",
      "printf $(printf ${v:-)})",
      "printf $(printf ok)",
  };
  for (size_t round = 0; round < 2; round++)
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
      strcpy(source, cases[i]);
      CHECK(shell_tokenizer_complete_syntax_valid(source, strlen(source)) ==
            (i != 1));
      shell_parse_result_t parsed;
      shell_limits_t limits = {.max_subcommands = 64, .strict_mode = true};
      CHECK(shell_parse_fast(source, strlen(source), &limits, &parsed) ==
            (i == 1 ? SHELL_EPARSE : SHELL_OK));
    }
  /* A wide source must not turn index capacity into a syntax restriction or
   * leave a full table disabling reuse for all subsequent nested subtrees. */
  const size_t repetitions = 2304;
  const char *word = "$(printf $(printf ok)) ";
  size_t word_length = strlen(word);
  size_t length = 7 + repetitions * word_length;
  char *wide = malloc(length);
  CHECK(wide != NULL);
  if (!wide)
    return;
  memcpy(wide, "printf ", 7);
  for (size_t i = 0; i < repetitions; i++)
    memcpy(wide + 7 + i * word_length, word, word_length);
  CHECK(shell_tokenizer_complete_syntax_valid(wide, length));
  CHECK(!shell_tokenizer_has_unsupported_semantics(wide, length));
  free(wide);
}

static void semantics_test_fast_range_escaped_space_boundaries(void) {
  /* An escaped horizontal whitespace byte is word content even when a list
   * operator or the source boundary follows immediately. The fast parser's
   * zero-copy range must retain it so structured and flat canonical argv
   * cannot disagree about the final byte. */
  static const struct {
    const char *source;
    bool retains_space;
  } cases[] = {
      {"printf x\\ | cat", true},
      {"printf x\\ && cat", true},
      {"printf x\\ || cat", true},
      {"printf x\\ ; cat", true},
      {"printf x\\ & cat", true},
      {"printf x\\ \ncat", true},
      {"printf x\\ ", true},
      {"(printf '%s\\e 'non\\ | sed 's/o do' | sort)", true},
      /* An even backslash run leaves the space unescaped, so the same trim
       * must discard it while preserving both literal backslashes. */
      {"printf x\\\\ ", false},
  };
  for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
    const char *source = cases[c].source;
    size_t length = strlen(source);
    shell_parse_result_t parsed = {0};
    shell_limits_t strict = SHELL_LIMITS_DEFAULT;
    strict.strict_mode = true;
    CHECK(shell_parse_fast(source, length, &strict, &parsed) == SHELL_OK);
    CHECK(parsed.count != 0 && parsed.cmds[0].len >= 2);
    if (parsed.count != 0 && parsed.cmds[0].len >= 2) {
      size_t end = parsed.cmds[0].start + parsed.cmds[0].len;
      if (cases[c].retains_space)
        CHECK(source[end - 2] == '\\' && source[end - 1] == ' ');
      else
        CHECK(source[end - 1] == '\\' && source[end] == ' ');
    }

    shell_processed_commands_t processed = {0};
    shell_netstring_buffer_t sequence = {0};
    size_t sequence_count = 0;
    bool features = false;
    shell_process_status_t processed_status =
        shell_process_commands(source, length, NULL, &processed);
    shell_process_status_t sequence_status =
        shell_build_netargv_sequence_buffer(source, length, NULL, &sequence,
                                            &sequence_count, &features);
    CHECK(processed_status == SHELL_PROCESS_OK);
    CHECK(sequence_status == SHELL_PROCESS_OK);
    CHECK(processed.command_count == sequence_count);
    if (processed_status == SHELL_PROCESS_OK &&
        sequence_status == SHELL_PROCESS_OK &&
        processed.command_count == sequence_count) {
      shell_netstring_iter_t records;
      shell_netstring_view_t record = {0};
      CHECK(shell_netstring_iter_init(&records, sequence.data,
                                      sequence.length) == SHELL_NETSTRING_OK);
      for (size_t i = 0; i < processed.command_count; i++) {
        shell_netstring_buffer_t argv = {0};
        CHECK(shell_netstring_iter_next(&records, &record) ==
              SHELL_NETSTRING_OK);
        CHECK(shell_render_netargv_buffer(&processed.commands[i], NULL,
                                          &argv) == SHELL_PROCESS_OK);
        CHECK(argv.length == record.payload_length &&
              memcmp(argv.data, record.payload, argv.length) == 0);
        shell_netstring_buffer_free(&argv);
      }
      CHECK(shell_netstring_iter_next(&records, &record) ==
            SHELL_NETSTRING_DONE);
    }
    shell_netstring_buffer_free(&sequence);
    shell_processed_commands_free(&processed);
  }
}

static void semantics_test_processor_heredoc_work(void) {
  /* Bodies are data, not executable ranges. Grow the number of later groups
   * without growing the body, catching a per-command revisit of that body.
   * Line work counts the bytes actually traversed by physical-line helpers. */
  const size_t body_length = 65536;
  char *source = malloc(body_length + 4096);
  CHECK(source != NULL);
  if (!source)
    return;
  for (unsigned flat_output = 0; flat_output < 2; flat_output++) {
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    size_t previous_work = 0, previous_length = 0, previous_lines = 0;
#endif
    for (size_t groups = 4; groups <= 32; groups *= 2) {
      const char *prefix = flat_output ? "(cat <<'EOF'\n" : "cat <<'EOF'\n";
      size_t length = strlen(prefix);
      memcpy(source, prefix, length);
      memset(source + length, 'x', body_length);
      static const char data[] =
          "time false |& cat; { echo; }; $(printf bad)\n";
      memcpy(source + length, data, sizeof(data) - 1);
      length += body_length;
      const char *end = flat_output ? "\nEOF\n); " : "\nEOF\n";
      memcpy(source + length, end, strlen(end));
      length += strlen(end);
      for (size_t i = 0; i < groups; i++) {
        static const char command[] = "{ printf x; }; ";
        memcpy(source + length, command, sizeof(command) - 1);
        length += sizeof(command) - 1;
      }
      source[length] = '\0';
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
      shellsplit_test_source_scan_reset();
#endif
      if (flat_output) {
        shell_command_info_t *flat = NULL;
        size_t count = 0;
        CHECK(shell_process_command(source, length, NULL, &flat, &count) ==
                  SHELL_PROCESS_OK &&
              count == groups + 1);
        shell_command_infos_free(flat, count);
      } else {
        shell_processed_commands_t processed = {0};
        CHECK(shell_process_commands(source, length, NULL, &processed) ==
                  SHELL_PROCESS_OK &&
              processed.command_count == groups + 1 &&
              processed.group_count == groups);
        shell_processed_commands_free(&processed);
      }
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
      size_t work = shellsplit_test_source_scan_work();
      CHECK(shellsplit_test_line_scan_work() >= body_length);
      CHECK(work <= 128 * length + 1024);
      if (previous_work != 0 &&
          work > previous_work + 256 * (length - previous_length) + 4096)
        fprintf(stderr,
                "heredoc work flat=%u groups=%zu source=%zu total=%zu line=%zu "
                "previous=%zu\n",
                flat_output, groups, length, work,
                shellsplit_test_line_scan_work(), previous_work);
      CHECK(previous_work == 0 ||
            work <= previous_work + 256 * (length - previous_length) + 4096);
      size_t lines = shellsplit_test_line_scan_work();
      CHECK(previous_lines == 0 ||
            lines <= previous_lines + 256 * (length - previous_length) + 4096);
      CHECK(shellsplit_test_metadata_work(
                SHELLSPLIT_TEST_WORK_PROCESS_RANGE_BUILDS) == groups + 1);
      CHECK(shellsplit_test_metadata_work(
                SHELLSPLIT_TEST_WORK_PROCESS_GROUP_BOUNDARIES) == groups + 1);
      previous_work = work;
      previous_length = length;
      previous_lines = lines;
#endif
    }
  }
  free(source);
}

/* The shared cursor exposes lexical roles before any argv projection and
 * keeps physical spans, including continuations, without allocating strings. */
static void semantics_test_shared_lexical_views(void) {
  static const char source[] = "A=1 2>out <() x=1 -$((1))*";
  shell_command_t *commands = NULL;
  size_t count = 0;
  CHECK(shell_tokenize_commands(source, sizeof(source) - 1, &commands,
                                &count) == SHELL_TOKENIZE_OK &&
        count == 1);
  shell_lex_word_iterator_t words;
  shell_lex_word_iterator_init(&words, &commands[0]);
  static const struct {
    const char *spelling;
    shell_lex_word_role_t role;
    bool elided;
  } expected[] = {
      {"A=1", SHELL_LEX_ROLE_ASSIGNMENT, false},
      {"2>", SHELL_LEX_ROLE_SYNTAX, false},
      {"out", SHELL_LEX_ROLE_REDIRECT_OPERAND, false},
      {"<()", SHELL_LEX_ROLE_COMMAND_POSITION, true},
      {"x=1", SHELL_LEX_ROLE_ARGUMENT, false},
      {"-$((1))*", SHELL_LEX_ROLE_ARGUMENT, false},
  };
  shell_lex_word_view_t word;
  for (size_t i = 0; i < sizeof(expected) / sizeof(expected[0]); i++) {
    CHECK(shell_lex_word_next(&words, &word));
    CHECK(word.role == expected[i].role && word.elided == expected[i].elided);
    CHECK(word.span.start == source + word.span.position);
    CHECK(word.span.length == strlen(expected[i].spelling) &&
          memcmp(word.span.start, expected[i].spelling, word.span.length) == 0);
  }
  CHECK((word.fragment_kinds & (UINT64_C(1) << SHELL_TOKEN_ARITHMETIC)) &&
        (word.fragment_kinds & (UINT64_C(1) << SHELL_TOKEN_GLOB)));
  CHECK(!shell_lex_word_next(&words, &word));
  shell_processed_argv_iterator_init(&words, &commands[0]);
  CHECK(shell_processed_word_view_next(&words, &word) &&
        word.span.length == 3 && memcmp(word.span.start, "x=1", 3) == 0);
  shell_commands_free(commands, count);

  static const char redirect[] = "3<>\\\n<(:)";
  shell_lex_redirect_t header;
  CHECK(shell_source_redirect_at(redirect, 0, sizeof(redirect) - 1, &header));
  CHECK(header.numeric && header.descriptor == 3 && !header.duplicate &&
        header.type == SHELL_TOKEN_REDIRECT_READ_WRITE &&
        header.operator_end == 3);
  CHECK(shell_source_redirect_extent(redirect, 0, sizeof(redirect) - 1,
                                     &header) == sizeof(redirect) - 1);
  CHECK(shell_source_redirect_legacy_output("1>\\\n&", 5));
  CHECK(!shell_source_redirect_legacy_output("2>\\\n&", 5));

  static const char fragment_source[] = "pre\"$x\"$((1))~/file";
  size_t length = sizeof(fragment_source) - 1;
  char *exact = malloc(length);
  CHECK(exact);
  memcpy(exact, fragment_source, length);
  shell_word_fragment_scan_t scan = {0};
  shell_word_fragment_view_t fragment;
  CHECK(shell_source_next_word_fragment(exact, length, &scan, &fragment) &&
        fragment.kind == SHELL_WORD_FRAGMENT_PARAMETER &&
        fragment.quote == '"' && fragment.start == 4 && fragment.after == 6);
  CHECK(shell_source_next_word_fragment(exact, length, &scan, &fragment) &&
        fragment.kind == SHELL_WORD_FRAGMENT_ARITHMETIC &&
        fragment.quote == 0 && fragment.start == 7);
  CHECK(!shell_source_next_word_fragment(exact, length, &scan, &fragment));
  free(exact);

  static const struct {
    const char *source;
    bool pattern;
  } features[] = {
      {"echo ${x:-*.txt}", true},  {"echo ${x:-${y:-*}}", true},
      {"echo ${x/a/*.txt}", true}, {"echo ${x/a/\"*\"}", false},
      {"echo \"${x:-*}\"", false}, {"echo ${x:?*.txt}", false},
      {"echo ${x#*.txt}", false},  {"echo <[ab]", true},
      {"echo < [ab]", true},
  };
  for (size_t i = 0; i < sizeof(features) / sizeof(features[0]); i++) {
    length = strlen(features[i].source);
    shell_parse_result_t fast = {0};
    CHECK(shell_parse_fast(features[i].source, length, NULL, &fast) ==
          SHELL_OK);
    CHECK(fast.count == 1 && ((fast.cmds[0].features & SHELL_FEAT_GLOBS) !=
                              0) == features[i].pattern);
    commands = NULL;
    count = 0;
    CHECK(shell_tokenize_commands(features[i].source, length, &commands,
                                  &count) == SHELL_TOKENIZE_OK &&
          count == 1);
    CHECK(commands[0].has_globs == features[i].pattern);
    shell_commands_free(commands, count);
  }
}

/* Received case syntax keeps its raw punctuation, unlike a complete case's
 * normalized arm separators. That diagnostic choice must not turn punctuation
 * into argv, a redirect operand, or an ordinary transformed token. */
static void semantics_test_received_case_word_boundaries(void) {
  static const char *const terminators[] = {";;", ";&", ";;&", ";\\\n;"};
  static const struct {
    const char *body;
    const char *last_word;
    size_t argv_count;
    shell_lex_word_role_t last_role;
  } bodies[] = {
      {"a", "a", 5, SHELL_LEX_ROLE_ARGUMENT},
      {"a ", "a", 5, SHELL_LEX_ROLE_ARGUMENT},
      {"a \\\n", "a", 5, SHELL_LEX_ROLE_ARGUMENT},
      {">out", "out", 4, SHELL_LEX_ROLE_REDIRECT_OPERAND},
      {"echo ';;'", "';;'", 6, SHELL_LEX_ROLE_ARGUMENT},
  };
  for (size_t t = 0; t < sizeof(terminators) / sizeof(*terminators); ++t) {
    for (size_t b = 0; b < sizeof(bodies) / sizeof(*bodies); ++b) {
      char source[128];
      int n = snprintf(source, sizeof(source), "case x in x) %s%s# unfinished",
                       bodies[b].body, terminators[t]);
      CHECK(n > 0 && (size_t)n < sizeof(source));
      shell_command_t *commands = NULL;
      size_t count = 0;
      CHECK(shell_tokenize_commands(source, (size_t)n, &commands, &count) ==
                SHELL_TOKENIZE_OK &&
            count == 1);
      shell_lex_word_iterator_t words;
      shell_lex_word_iterator_init(&words, commands);
      shell_lex_word_view_t word = {0}, previous = {0};
      while (shell_lex_word_next(&words, &word)) {
        if (word.after == commands[0].token_count)
          break;
        previous = word;
      }
      CHECK(word.role == SHELL_LEX_ROLE_SYNTAX &&
            shell_token_type_is_case_terminator(word.span.type) &&
            word.span.length == strlen(terminators[t]) &&
            word.after == word.first + 1);
      CHECK(previous.role == bodies[b].last_role &&
            previous.span.length == strlen(bodies[b].last_word) &&
            !memcmp(previous.span.start, bodies[b].last_word,
                    previous.span.length));
      CHECK(shell_processed_command_word_count(commands) ==
            bodies[b].argv_count);
      CHECK(shell_processed_command_has_dangerous_features(commands, false));
      shell_transformed_command_t *transformed = NULL;
      CHECK(shell_transform_command(commands, NULL, &transformed) ==
            SHELL_TRANSFORM_OK);
      CHECK(transformed->tokens[transformed->token_count - 1]
                .is_shell_construct &&
            transformed->has_shell_syntax);
      shell_transformed_command_free(transformed);
      shell_commands_free(commands, count);
    }
  }
}

/* Recovery keeps unmatched reserved words visible to diagnostic consumers. */
static void semantics_test_malformed_reserved_word_projection(void) {
  static const struct {
    const char *source;
    const char *word;
    bool retained;
  } cases[] = {
      {"case \"$x\" in a) echo one;; b|c) echo other;; *) echo bad; "
       "else echo no; fi",
       "else", true},
      {"if :; then case x in x) :; then :; fi", "then", true},
      {"if :; then case x in x) :; elif :; then :; fi", "elif", true},
      {"if :; then case x in x) :; else :; fi", "else", true},
      {"if :; then case x in x) if :; then :; fi", "then", false},
  };
  for (size_t index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
    const char *case_word = strstr(cases[index].source, "case");
    const char *reserved =
        case_word ? strstr(case_word, cases[index].word) : NULL;
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(reserved != NULL &&
          shell_tokenize_commands(cases[index].source,
                                  strlen(cases[index].source), &commands,
                                  &count) == SHELL_TOKENIZE_OK);
    bool retained = false;
    for (size_t command = 0; command < count; ++command)
      for (size_t token = 0; token < commands[command].token_count; ++token) {
        const shell_token_t *item = &commands[command].tokens[token];
        retained |=
            item->position == (size_t)(reserved - cases[index].source) &&
            item->length == strlen(cases[index].word);
      }
    CHECK(retained == cases[index].retained);
    shell_commands_free(commands, count);
  }
}

/* Shared recognition must survive projection into every public word product. */
static void semantics_test_lexical_projection_regressions(void) {
  static const struct {
    const char *word, *decoded;
  } patterns[] = {
      {"\"${x#'\"'}\"", "${x#'\"'}"},
      {"\"${x%'\"'}\"", "${x%'\"'}"},
      {"\"${x/'\"'/a}\"", "${x/'\"'/a}"},
      {"\"${y:-${x#'\"'}}\"", "${y:-${x#'\"'}}"},
      {"\"${x:-'\"'}\"", "${x:-'\"'}"},
  };
  for (size_t i = 0; i < sizeof(patterns) / sizeof(patterns[0]); i++) {
    const char *word = patterns[i].word;
    size_t length = strlen(word), measured = 0, written = 0;
    char *exact = malloc(length);
    CHECK(exact);
    memcpy(exact, word, length);
    char decoded[64];
    CHECK(shell_measure_decoded_word(exact, length, &measured) ==
              SHELL_PROCESS_OK &&
          measured == strlen(patterns[i].decoded));
    CHECK(shell_write_decoded_word(exact, length, decoded, sizeof(decoded),
                                   &written) == SHELL_PROCESS_OK &&
          written == measured &&
          memcmp(decoded, patterns[i].decoded, written) == 0);
    free(exact);
    char source[80], expected[100];
    int n = snprintf(source, sizeof(source), "echo %s", word);
    CHECK(n > 0 && (size_t)n < sizeof(source));
    char argv[80];
    int payload = snprintf(argv, sizeof(argv), "4:echo,%zu:%s,", measured,
                           patterns[i].decoded);
    CHECK(payload > 0 && (size_t)payload < sizeof(argv));
    int encoded = snprintf(expected, sizeof(expected), "%d:%s,", payload, argv);
    CHECK(encoded > 0 && (size_t)encoded < sizeof(expected));
    shell_netstring_buffer_t sequence = {0};
    size_t count = 0;
    bool features = false;
    CHECK(shell_build_netargv_sequence_buffer(source, (size_t)n, NULL,
                                              &sequence, &count,
                                              &features) == SHELL_PROCESS_OK &&
          count == 1 && sequence.length == (size_t)encoded &&
          memcmp(sequence.data, expected, sequence.length) == 0);
    shell_netstring_buffer_free(&sequence);
  }

  static const struct {
    const char *word;
    bool literal;
  } incomplete[] = {
      {"${", false},   {"${x", false},  {"\"${x\"", false},  {"$\\\n{x", false},
      {"\\${x", true}, {"'${x'", true}, {"\"\\${x\"", true}, {"${x}", false},
  };
  for (size_t i = 0; i < sizeof(incomplete) / sizeof(incomplete[0]); i++) {
    size_t length = strlen(incomplete[i].word), measured = SIZE_MAX;
    char *exact = malloc(length);
    CHECK(exact);
    memcpy(exact, incomplete[i].word, length);
    CHECK(shell_visit_static_word(exact, length, NULL, NULL, &measured) ==
          incomplete[i].literal);
    CHECK(measured == (incomplete[i].literal ? 3u : 0u));
    free(exact);
  }

  static const struct {
    const char *source;
    bool pattern;
  } here_strings[] = {
      {"cat <<<*", false},        {"cat <<<[ab]", false},
      {"cat <<<${x:-*}", false},  {"cat <<<${x/a/*}", false},
      {"cat <<<${x:-*} *", true}, {"cat * <<<${x:-*}", true},
      {"cat <${x:-*}", true},
  };
  for (size_t i = 0; i < sizeof(here_strings) / sizeof(here_strings[0]); i++) {
    const char *source = here_strings[i].source;
    size_t length = strlen(source), count = 0;
    shell_parse_result_t fast = {0};
    CHECK(shell_parse_fast(source, length, NULL, &fast) == SHELL_OK);
    bool glob = false;
    for (size_t j = 0; j < fast.count; j++)
      glob |= (fast.cmds[j].features & SHELL_FEAT_GLOBS) != 0;
    CHECK(glob == here_strings[i].pattern);
    shell_command_t *commands = NULL;
    CHECK(shell_tokenize_commands(source, length, &commands, &count) ==
              SHELL_TOKENIZE_OK &&
          count == 1);
    CHECK(commands[0].has_globs == here_strings[i].pattern);
    if (strstr(source, "${x"))
      CHECK(commands[0].has_variables);
    shell_commands_free(commands, count);
  }

  static const struct {
    const char *source;
    bool expansion;
  } transforms[] = {
      {"echo ~", true},      {"echo ~/file", true},
      {"echo {a,b}", true},  {"echo a{1..3}", true},
      {"echo \"~\"", false}, {"echo \"{a,b}\"", false},
      {"echo a~", false},    {"echo '{a,b}'", false},
      {"echo \\~", false},   {"echo ~''/file", false},
      {"echo x=~", true},    {"echo {literal}", false},
  };
  for (size_t i = 0; i < sizeof(transforms) / sizeof(transforms[0]); i++) {
    const char *source = transforms[i].source;
    shell_transformed_command_t **commands = NULL;
    size_t count = 0;
    CHECK(shell_transform_command_line(source, strlen(source), NULL, &commands,
                                       &count) == SHELL_TRANSFORM_OK &&
          count == 1);
    CHECK(commands[0]->token_count == 2 &&
          commands[0]->has_shell_syntax == transforms[i].expansion &&
          commands[0]->tokens[1].is_shell_construct ==
              transforms[i].expansion &&
          !commands[0]->has_transformations);
    shell_transformed_command_list_free(commands, count);
  }

  static const char *const closes[] = {
      "cmd >&-file",
      "cmd >& -file",
      "cmd >& \\\n-file",
      "cmd >&\\\n-file",
  };
  static const char close_argv[] = "13:3:cmd,4:file,,";
  for (size_t i = 0; i < sizeof(closes) / sizeof(closes[0]); i++) {
    shell_netstring_buffer_t sequence = {0};
    size_t count = 0;
    bool features = false;
    CHECK(shell_build_netargv_sequence_buffer(closes[i], strlen(closes[i]),
                                              NULL, &sequence, &count,
                                              &features) == SHELL_PROCESS_OK &&
          count == 1 && sequence.length == sizeof(close_argv) - 1 &&
          memcmp(sequence.data, close_argv, sequence.length) == 0);
    shell_netstring_buffer_free(&sequence);
  }
}

/* Compound commands can end an if list without an explicit semicolon. All
 * canonical products must retain exactly the same stages as the explicit
 * separator spelling, with no keyword words or unfilled payload bytes. */
static void semantics_test_implicit_if_boundaries(void) {
  static const struct {
    const char *implicit, *explicit;
  } cases[] = {
      {"if [[ x ]] then :; fi", "if [[ x ]]; then :; fi"},
      {"if ((1)) then ((2)) fi", "if ((1)); then ((2)); fi"},
      {"if :; then [[ y ]] else :; fi", "if :; then [[ y ]]; else :; fi"},
      {"if :; then [[ x ]] fi; echo x", "if :; then [[ x ]]; fi; echo x"},
      {"if [[ x ]] \\\nthen :; fi", "if [[ x ]]; then :; fi"},
      {"if ((1))\\\n then :; fi", "if ((1)); then :; fi"},
      {"if if :; then :; fi then [[ x ]]; fi",
       "if if :; then :; fi; then [[ x ]]; fi"},
      {"if { :; } then time :; fi", "if { :; }; then time :; fi"},
      {"if [[ x ]] then ! :; fi", "if [[ x ]]; then ! :; fi"},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    const char *a = cases[i].implicit, *b = cases[i].explicit;
    shell_netstring_buffer_t first = {0}, second = {0};
    size_t ac = 0, bc = 0;
    bool af = false, bf = false;
    CHECK(shell_build_netargv_sequence_buffer(a, strlen(a), NULL, &first, &ac,
                                              &af) == SHELL_PROCESS_OK);
    CHECK(shell_build_netargv_sequence_buffer(b, strlen(b), NULL, &second, &bc,
                                              &bf) == SHELL_PROCESS_OK);
    CHECK(ac == bc && af == bf && first.length == second.length &&
          !memcmp(first.data, second.data, first.length));
    shell_netstring_buffer_free(&first);
    shell_netstring_buffer_free(&second);
    CHECK(shell_build_command_netseq_buffer(a, strlen(a), NULL, &first, &ac) ==
          SHELL_PROCESS_OK);
    CHECK(shell_build_command_netseq_buffer(b, strlen(b), NULL, &second, &bc) ==
          SHELL_PROCESS_OK);
    CHECK(ac == bc && first.length == second.length &&
          !memcmp(first.data, second.data, first.length));
    shell_netstring_buffer_free(&first);
    shell_netstring_buffer_free(&second);
    CHECK(shell_build_type_netseq_buffer(a, strlen(a), NULL, &first, &ac) ==
          SHELL_PROCESS_OK);
    CHECK(shell_build_type_netseq_buffer(b, strlen(b), NULL, &second, &bc) ==
          SHELL_PROCESS_OK);
    CHECK(ac == bc && first.length == second.length &&
          !memcmp(first.data, second.data, first.length));
    shell_netstring_buffer_free(&first);
    shell_netstring_buffer_free(&second);
    shell_command_t *actual = NULL, *expected = NULL;
    CHECK(shell_tokenize_commands(a, strlen(a), &actual, &ac) ==
          SHELL_TOKENIZE_OK);
    CHECK(shell_tokenize_commands(b, strlen(b), &expected, &bc) ==
          SHELL_TOKENIZE_OK);
    CHECK(ac == bc);
    for (size_t j = 0; j < ac; j++) {
      CHECK(actual[j].kind == expected[j].kind &&
            actual[j].pipeline_time_mode == expected[j].pipeline_time_mode &&
            actual[j].pipeline_negation_count ==
                expected[j].pipeline_negation_count &&
            actual[j].group_depth == expected[j].group_depth);
    }
    shell_commands_free(actual, ac);
    shell_commands_free(expected, bc);
  }
}

static void semantics_test_transform_redirect_context(void) {
  static const struct {
    const char *source;
    bool expansion, placeholder;
  } cases[] = {
      {"cat <<<*", false, false},
      {"cat <<<[ab]", false, false},
      {"cat <<<{a,b}", false, false},
      {"cat <<<~", true, false},
      {"cat <<<name=~", false, false},
      {"cat >name=~", true, false},
      {"cat <<<*$x", true, true},
      {"cat <<<[ab]$x", true, true},
      {"cat <<<[ab]\"$((1))\"", true, false},
      {"cat >~/file", true, false},
      {"cat >{a,b}", true, false},
      {"cat >*", true, true},
      {"cat <<<${x:-*}", true, true},
      {"cat >'~/file'", false, false},
      {"cat >'{a,b}'", false, false},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_transformed_command_t **commands = NULL;
    size_t count = 0;
    const char *source = cases[i].source;
    CHECK(shell_transform_command_line(source, strlen(source), NULL, &commands,
                                       &count) == SHELL_TRANSFORM_OK &&
          count == 1);
    CHECK(commands[0]->token_count == 3 &&
          commands[0]->tokens[2].is_shell_construct == cases[i].expansion &&
          commands[0]->has_transformations == cases[i].placeholder &&
          commands[0]->has_shell_syntax);
    shell_transformed_command_list_free(commands, count);
  }
}

static void semantics_test_transform_assignment_context(void) {
  static const struct {
    const char *source;
    size_t index;
    bool construct, transformed;
  } cases[] = {
      {"A=1 echo hi", 0, true, false}, {"A=* echo hi", 0, true, false},
      {"A=*", 0, true, false},         {"echo A=1", 1, false, false},
      {"echo A=*", 1, true, true},     {"A=$x* echo hi", 0, true, true},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_transformed_command_t **commands = NULL;
    size_t count = 0;
    const char *source = cases[i].source;
    CHECK(shell_transform_command_line(source, strlen(source), NULL, &commands,
                                       &count) == SHELL_TRANSFORM_OK &&
          count == 1);
    CHECK(commands[0]->token_count > cases[i].index);
    const shell_transformed_token_t *token =
        &commands[0]->tokens[cases[i].index];
    CHECK(token->is_shell_construct == cases[i].construct &&
          commands[0]->has_transformations == cases[i].transformed);
    if (!cases[i].transformed)
      CHECK(strcmp(token->transformed, token->original) == 0);
    shell_transformed_command_list_free(commands, count);
  }
}

/* Declaration operands retain argv membership but suppress pathname expansion.
 * Do not apply that lexical context to a quoted runtime builtin name. */
static void semantics_test_transform_declaration_context(void) {
  static const struct {
    const char *source, *display;
    bool replaced;
  } cases[] = {
      {"declare x=*", "declare x=*", false},
      {"declare >/dev/null x=*", "declare > /dev/null x=*", false},
      {"declare x=* >/dev/null y=*", "declare x=* > /dev/null y=*", false},
      {"export >/dev/null x=*", "export > /dev/null x=*", false},
      {"echo >/dev/null x=*", "echo > /dev/null FILE_PATTERN", true},
      {"\"declare\" >/dev/null x=*", "\"declare\" > /dev/null FILE_PATTERN",
       true},
      {"export x=*", "export x=*", false},
      {"typeset -p x=*", "typeset -p x=*", false},
      {"declare x=@(a|b)", "declare x=@(a|b)", false},
      {"declare x=*$y", "declare x=*VAR_VALUE", true},
      {"\"declare\" x=*", "\"declare\" FILE_PATTERN", true},
      {"echo x=*", "echo FILE_PATTERN", true},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    const char *source = cases[i].source;
    shell_transformed_command_t **commands = NULL;
    size_t count = 0;
    CHECK(shell_transform_command_line(source, strlen(source), NULL, &commands,
                                       &count) == SHELL_TRANSFORM_OK &&
          count == 1);
    CHECK(strcmp(commands[0]->display_text, cases[i].display) == 0 &&
          commands[0]->has_transformations == cases[i].replaced);
    shell_transformed_command_list_free(commands, count);
  }
}

/* Pattern bytes in assignment values are literal, while embedded variable
 * expansions remain visible. Declaration operands still permit brace and
 * tilde expansion. */
static void semantics_test_assignment_expansion_projections(void) {
  static const struct {
    const char *source;
    bool globs, variables;
  } abstract_cases[] = {
      {"A=* echo hi", false, false},
      {"declare x=*", false, false},
      {"declare >/dev/null x=*", false, false},
      {"A=${x:-*} echo hi", false, true},
      {"declare x=*$y", false, true},
      {"echo x=*", true, false},
      {"\"declare\" x=*", true, false},
  };
  for (size_t i = 0; i < sizeof(abstract_cases) / sizeof(abstract_cases[0]);
       i++) {
    shell_abstract_command_t *abstract = NULL;
    const char *source = abstract_cases[i].source;
    CHECK(shell_abstract_command_parse(source, strlen(source), &abstract) ==
          SHELL_ABSTRACT_OK);
    CHECK(abstract->has_globs == abstract_cases[i].globs &&
          abstract->has_variables == abstract_cases[i].variables);
    if (!abstract_cases[i].globs)
      for (size_t j = 0; j < abstract->element_count; j++)
        CHECK(abstract->elements[j]->type != SHELL_ABSTRACT_GB);
    if (strcmp(source, "declare x=*$y") == 0) {
      CHECK(abstract->element_count == 1 &&
            abstract->elements[0]->type == SHELL_ABSTRACT_EV &&
            strcmp(abstract->elements[0]->original, "$y") == 0);
    }
    shell_abstract_command_free(abstract);
  }
  static const struct {
    const char *source;
    bool active;
  } transform_cases[] = {
      {"declare x=\\{*", false}, {"declare x=*~", false},
      {"declare x={a,*", false}, {"declare x={a,b}", true},
      {"declare x=~", true},     {"echo x=\\{*", true},
  };
  for (size_t i = 0; i < sizeof(transform_cases) / sizeof(transform_cases[0]);
       i++) {
    shell_transformed_command_t **commands = NULL;
    size_t count = 0;
    const char *source = transform_cases[i].source;
    CHECK(shell_transform_command_line(source, strlen(source), NULL, &commands,
                                       &count) == SHELL_TRANSFORM_OK &&
          count == 1);
    CHECK(commands[0]->tokens[1].is_shell_construct ==
              transform_cases[i].active &&
          commands[0]->has_shell_syntax == transform_cases[i].active);
    shell_transformed_command_list_free(commands, count);
  }
}

static void semantics_test_transform_nested_display(void) {
  static const struct {
    const char *source, *display;
  } cases[] = {
      {"echo \"x$(printf '%s' 'a\\\nb')\"",
       "echo \"x$(printf '%s' 'a\\\nb')\""},
      {"echo \"x$(printf '%s' 'a\\\nb')y\"",
       "echo \"x$(printf '%s' 'a\\\nb')y\""},
      {"echo 'a\\\nb'", "echo 'a\\\nb'"},
      {"echo a\\\nb", "echo ab"},
      /* A continuation is not a literal affix of a bare parameter. */
      {"echo \"\\\n$x\"", "echo VAR_VALUE"},
      {"echo \"$?\\\n\"", "echo VAR_VALUE"},
      {"echo \"\\\n${x}\\\n\"", "echo VAR_VALUE"},
      {"echo \"\\\n$1\"", "echo VAR_VALUE"},
      {"echo \"$$\\\n\"", "echo VAR_VALUE"},
      {"echo \"\\\n$@\\\n\"", "echo VAR_VALUE"},
      {"echo \"x\\\n$x\"", "echo \"xVAR_VALUE\""},
      {"echo \"$?\\\n-x\"", "echo \"VAR_VALUE-x\""},
      {"echo \"$x\"\"\"", "echo \"VAR_VALUE\"\"\""},
      /* ANSI-C opener continuations disappear; the payload stays opaque. */
      {"echo $\\\n'a\\'b'", "echo $'a\\'b'"},
      {"echo $\\\n\\\n'a'", "echo $'a'"},
      {"echo pre$\\\n'a'post", "echo pre$'a'post"},
      {"echo $\\\n'a\\\nb'", "echo $'a\\\nb'"},
      {"echo $'a\\\nb'", "echo $'a\\\nb'"},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_transformed_command_t **commands = NULL;
    size_t count = 0;
    const char *source = cases[i].source;
    CHECK(shell_transform_command_line(source, strlen(source), NULL, &commands,
                                       &count) == SHELL_TRANSFORM_OK &&
          count == 1);
    CHECK(strcmp(commands[0]->display_text, cases[i].display) == 0);
    shell_transformed_command_list_free(commands, count);
  }
}

/* Composite path elements retain the quote context of their source. */
static void semantics_test_composite_path_classification(void) {
  static const struct {
    const char *source;
    size_t index;
    shell_abstract_type_t type;
    const char *path;
  } cases[] = {
      {"echo \"/a/$x\"/b", 0, SHELL_ABSTRACT_AP, "/a/"},
      {"echo a/$x\"/b\"", 2, SHELL_ABSTRACT_AP, "/b"},
      {"echo a/$x'./b'", 2, SHELL_ABSTRACT_RP, "./b"},
      {"echo /a/\"b/$x\"/c", 0, SHELL_ABSTRACT_AP, "/a/b/"},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    shell_abstract_command_t *command =
        semantics_parse_abstract(cases[i].source);
    CHECK(command && command->element_count == 3);
    shell_abstract_element_t *element = command->elements[cases[i].index];
    CHECK(element->type == cases[i].type);
    CHECK(!strcmp(element->data.path.path, cases[i].path));
    CHECK(element->data.path.is_absolute ==
          (cases[i].type == SHELL_ABSTRACT_AP));
    shell_abstract_command_free(command);
  }
}

static void semantics_test_composite_escaped_quote_value(void) {
  shell_abstract_command_t *command =
      semantics_parse_abstract("echo \"$x/a\\\"/b\"");
  CHECK(command && command->element_count == 2);
  shell_abstract_element_t *path = command->elements[1];
  CHECK(path->type == SHELL_ABSTRACT_AP && path->data.path.in_double_quotes);
  CHECK(!strcmp(path->data.path.path, "/a\"/b"));
  CHECK(!strcmp(path->original, "/a\\\"/b"));
  shell_abstract_command_free(command);
}

static void semantics_test_mixed_quote_fragment_expansion(void) {
  static const struct {
    const char *source;
    size_t index;
    const char *expected;
  } cases[] = {
      {"echo a/\"b/$x\"/c", 0, "/base/a/b/"},
      {"echo \"$x/b\"/c", 1, "/b/c"},
      {"echo a/\"{b,c}/$x\"/d", 0, "/base/a/{b,c}/"},
      {"echo a/{b,c}/\"d/$x\"/e", 0, NULL},
  };
  const char *const env[] = {"x=value", NULL};
  const shell_runtime_context_t context = {.env = env, .cwd = "/base"};
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    shell_abstract_command_t *command =
        semantics_parse_abstract(cases[i].source);
    CHECK(command && command->element_count > cases[i].index);
    shell_abstract_element_t *path = command->elements[cases[i].index];
    CHECK(path->type == SHELL_ABSTRACT_AP || path->type == SHELL_ABSTRACT_RP);
    char *expanded = shell_abstract_element_expand(path, &context);
    CHECK(cases[i].expected ? expanded && !strcmp(expanded, cases[i].expected)
                            : !expanded);
    free(expanded);
    shell_abstract_command_free(command);
  }
}

static void semantics_test_complete_path_final_backslash(void) {
  static const struct {
    const char *source, *expected;
  } cases[] = {
      {"echo /tmp/\\", "/tmp/\\"},
      {"echo ./\\", "/base/./\\"},
      {"echo /tmp/\\\\", "/tmp/\\"},
  };
  const shell_runtime_context_t context = {.cwd = "/base"};
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    shell_abstract_command_t *command =
        semantics_parse_abstract(cases[i].source);
    CHECK(command && command->element_count == 1);
    CHECK(shell_abstract_command_expand(command, &context));
    CHECK(!strcmp(command->elements[0]->expanded, cases[i].expected));
    shell_abstract_command_free(command);
  }
}

static void semantics_test_anomaly_heredoc_fifo(void) {
  static const struct {
    const char *source, *raw;
    size_t count;
  } cases[] = {
      {"cat <<A; cat <<B\n$(one)\nA\n$(two)\nB\n", "3:one,3:cat,3:two,3:cat,",
       4},
      {"cat <<A $(mid) <<B\n$(one)\nA\n$(two)\nB\n", "3:one,3:mid,3:two,3:cat,",
       4},
      {"cat <<'A' | cat <<B\n$(one)\nA\n$(two)\nB\n", "3:cat,3:two,3:cat,", 3},
      {"cat <<A; cat <<'B'\n$(one)\nA\n$(two)\nB\n", "3:one,3:cat,3:cat,", 3},
      {"cat <<A\n$(one)\nA\ncat <<B\n$(two)\nB\n", "3:one,3:cat,3:two,3:cat,",
       4},
      {"cat <<A; cat <<B\n$(echo $(one))\nA\n$(two)\nB\n",
       "3:one,4:echo,3:cat,3:two,3:cat,", 5},
      {"{ cat <<A; cat <<B; }\n$(one)\nA\n$(two)\nB\n",
       "3:one,3:cat,3:two,3:cat,", 4},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_netstring_buffer_t raw = {0}, typed = {0}, independent = {0};
    size_t count = 0, typed_count = 0, independent_count = 0;
    const char *source = cases[i].source;
    CHECK(shell_build_anomaly_netseqs_buffer(source, strlen(source), NULL, &raw,
                                             &typed,
                                             &count) == SHELL_PROCESS_OK);
    CHECK(count == cases[i].count && raw.length == strlen(cases[i].raw) &&
          memcmp(raw.data, cases[i].raw, raw.length) == 0);
    CHECK(shell_netstring_validate(typed.data, typed.length, &typed_count) ==
              SHELL_NETSTRING_OK &&
          typed_count == count);
    CHECK(shell_build_command_netseq_buffer(source, strlen(source), NULL,
                                            &independent, &independent_count) ==
              SHELL_PROCESS_OK &&
          independent_count == count && independent.length == raw.length &&
          memcmp(independent.data, raw.data, raw.length) == 0);
    shell_netstring_buffer_free(&independent);
    CHECK(shell_build_type_netseq_buffer(source, strlen(source), NULL,
                                         &independent, &independent_count) ==
              SHELL_PROCESS_OK &&
          independent_count == count && independent.length == typed.length &&
          memcmp(independent.data, typed.data, typed.length) == 0);
    shell_netstring_buffer_free(&independent);
    shell_netstring_buffer_free(&raw);
    shell_netstring_buffer_free(&typed);
  }
}

static void semantics_test_tilde_prefix(void) {
  static const char *const literal[] = {"echo ~\"$x\"",  "echo ~${x}/p",
                                        "echo ~$(one)",  "echo ~user\"$x\"/p",
                                        "echo ~+\"$x\"", "echo ~-\"$x\""};
  for (size_t i = 0; i < sizeof(literal) / sizeof(literal[0]); ++i) {
    shell_abstract_command_t *result = NULL;
    CHECK(shell_abstract_command_parse(literal[i], strlen(literal[i]),
                                       &result) == SHELL_ABSTRACT_OK);
    CHECK(!result->has_home_paths);
    for (size_t j = 0; j < result->element_count; ++j)
      CHECK(result->elements[j]->type != SHELL_ABSTRACT_HP);
    shell_abstract_command_free(result);
  }
  static const char *const active[] = {"echo ~/$x", "echo ~/\"$x\"",
                                       "echo ~/$(one)"};
  for (size_t i = 0; i < sizeof(active) / sizeof(active[0]); ++i) {
    shell_abstract_command_t *result = NULL;
    CHECK(shell_abstract_command_parse(active[i], strlen(active[i]), &result) ==
          SHELL_ABSTRACT_OK);
    CHECK(result->has_home_paths);
    CHECK(result->elements[0]->type == SHELL_ABSTRACT_HP);
    shell_abstract_command_free(result);
  }
}

/* Tilde expansion depends on the complete word, not the beginning of an
 * individual lexical fragment. Literal tilde suffixes without a slash are
 * not paths. */
static void semantics_test_literal_tilde_suffixes(void) {
  static const struct {
    const char *source;
    shell_abstract_type_t first;
    bool relative, home;
    size_t count;
  } cases[] = {
      {"echo $HOME~", SHELL_ABSTRACT_EV, false, false, 1},
      {"echo $HOME~root", SHELL_ABSTRACT_EV, false, false, 1},
      {"echo \"$HOME\"~", SHELL_ABSTRACT_EV, false, false, 1},
      {"echo \"$HOME\"~root", SHELL_ABSTRACT_EV, false, false, 1},
      {"echo $( :)~", SHELL_ABSTRACT_CS, false, false, 1},
      {"echo $((1))~", SHELL_ABSTRACT_AR, false, false, 1},
      {"echo ${x}~root", SHELL_ABSTRACT_EV, false, false, 1},
      {"case \"$x\"~root in *) :;; esac", SHELL_ABSTRACT_EV, false, false, 1},
      {"echo $HOME~/a", SHELL_ABSTRACT_EV, true, false, 2},
      {"echo \"$HOME\"~/a", SHELL_ABSTRACT_EV, true, false, 2},
      {"echo ~root", SHELL_ABSTRACT_HP, false, true, 1},
      {"echo ~/a", SHELL_ABSTRACT_HP, false, true, 1},
      {"echo ~root\"\"/a", SHELL_ABSTRACT_RP, true, false, 1},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    shell_abstract_command_t *a = NULL;
    const char *source = cases[i].source;
    bool ok = shell_abstract_command_parse(source, strlen(source), &a) ==
                  SHELL_ABSTRACT_OK &&
              a && a->element_count == cases[i].count &&
              a->elements[0]->type == cases[i].first && !a->has_abs_paths &&
              a->has_rel_paths == cases[i].relative &&
              a->has_home_paths == cases[i].home &&
              a->has_paths == (cases[i].relative || cases[i].home);
    if (!ok) {
      fprintf(stderr, "tilde suffix regression: %s\n", source);
      semantics_failures++;
    }
    shell_abstract_command_free(a);
  }
}

/* Physical line continuations after composite quoted words are erased, but
 * element source coordinates must continue to refer to physical bytes. */
static void semantics_test_composite_quote_continuations(void) {
  static const char *const plain[] = {
      "echo \"foo\"\"bar\"",
      "echo 'foo''bar'",
      "echo \"\"/x\"\"",
      "echo \"a\"\"/x\"",
      "echo \"$( :)\"\"a\"",
      "echo \"/x\"\"$( :)\"",
      "echo \"$( :)\"\"$( :)\"",
      "echo \"$x\"\"/x\"",
      "echo \"$?\"\"/x\"",
      "echo \"/x\"\"$1\"",
      "echo \"$x\"/a/\"\"",
      "echo \"foo\"",
      "echo 'foo'",
  };
  for (size_t i = 0; i < sizeof(plain) / sizeof(plain[0]); ++i) {
    char continued[128];
    snprintf(continued, sizeof(continued), "%s\\\n\\\n", plain[i]);
    shell_abstract_command_t *a = NULL, *b = NULL;
    bool ok =
        shell_abstract_command_parse(plain[i], strlen(plain[i]), &a) ==
            SHELL_ABSTRACT_OK &&
        shell_abstract_command_parse(continued, strlen(continued), &b) ==
            SHELL_ABSTRACT_OK &&
        a && b && a->element_count == b->element_count &&
        a->has_strings == b->has_strings && a->has_paths == b->has_paths &&
        a->has_abs_paths == b->has_abs_paths &&
        a->has_rel_paths == b->has_rel_paths &&
        a->has_home_paths == b->has_home_paths &&
        a->has_variables == b->has_variables &&
        a->has_pos_vars == b->has_pos_vars &&
        a->has_special_vars == b->has_special_vars &&
        a->has_cmd_subst == b->has_cmd_subst &&
        a->has_arithmetic == b->has_arithmetic && a->has_globs == b->has_globs;
    for (size_t j = 0, end = 0; ok && j < b->element_count; ++j) {
      const shell_abstract_element_t *e = b->elements[j];
      const shell_abstract_element_t *expected = a->elements[j];
      ok = e->type == expected->type && e->start >= end && e->end > e->start &&
           e->end <= strlen(continued) &&
           strlen(e->original) == e->end - e->start &&
           !memcmp(e->original, continued + e->start, e->end - e->start);
      if (ok && (e->type == SHELL_ABSTRACT_STR || e->type == SHELL_ABSTRACT_CS))
        ok = e->data.cmd_subst.content && expected->data.cmd_subst.content &&
             !strcmp(e->data.cmd_subst.content,
                     expected->data.cmd_subst.content);
      end = e->end;
    }
    if (!ok) {
      fprintf(stderr, "quoted abstraction regression: %s\n", plain[i]);
      semantics_failures++;
    }
    shell_abstract_command_free(a);
    shell_abstract_command_free(b);

    shell_netstring_buffer_t first = {0}, second = {0};
    shell_netstring_buffer_t raw = {0}, typed = {0};
    size_t ac = 0, bc = 0, cc = 0;
    ok = shell_build_type_netseq_buffer(plain[i], strlen(plain[i]), NULL,
                                        &first, &ac) == SHELL_PROCESS_OK &&
         shell_build_type_netseq_buffer(continued, strlen(continued), NULL,
                                        &second, &bc) == SHELL_PROCESS_OK &&
         shell_build_anomaly_netseqs_buffer(continued, strlen(continued), NULL,
                                            &raw, &typed,
                                            &cc) == SHELL_PROCESS_OK &&
         ac == bc && bc == cc && first.length == second.length &&
         first.length == typed.length &&
         !memcmp(first.data, second.data, first.length) &&
         !memcmp(first.data, typed.data, first.length);
    if (!ok) {
      fprintf(stderr, "quoted signature regression: %s\n", plain[i]);
      semantics_failures++;
    }
    shell_netstring_buffer_free(&first);
    shell_netstring_buffer_free(&second);
    shell_netstring_buffer_free(&raw);
    shell_netstring_buffer_free(&typed);
  }
}

static void semantics_test_raw_process_substitution(void) {
  static const char *const direct[] = {"<(printf x)", ">(cat)", "<(echo *.txt)",
                                       "<(echo /tmp/x)", "<\\\n(cat)"};
  for (size_t i = 0; i < sizeof(direct) / sizeof(direct[0]); ++i)
    CHECK(shell_classify_raw_token(direct[i], strlen(direct[i])) ==
          SHELL_TOKEN_PROCESS_SUB);
  static const char *const literal[] = {"'<(cat)'", "\\<(cat\\)",
                                        "<(cat)suffix", "<(cat"};
  for (size_t i = 0; i < sizeof(literal) / sizeof(literal[0]); ++i)
    CHECK(shell_classify_raw_token(literal[i], strlen(literal[i])) ==
          SHELL_TOKEN_ARGUMENT);
}

static void semantics_test_raw_composite_expansions(void) {
  static const struct {
    const char *word;
    shell_token_type_t expected;
  } cases[] = {
      {"$(a)$(b)", SHELL_TOKEN_ARGUMENT},
      {"$((1))$((2))", SHELL_TOKEN_ARGUMENT},
      {"`a``b`", SHELL_TOKEN_ARGUMENT},
      {"$(a)", SHELL_TOKEN_SUBSHELL},
      {"$(a $(b))", SHELL_TOKEN_SUBSHELL},
      {"$((1+2))", SHELL_TOKEN_ARITHMETIC},
      {"`a`", SHELL_TOKEN_SUBSHELL},
      {"$12", SHELL_TOKEN_ARGUMENT},
      {"${x}${y}", SHELL_TOKEN_ARGUMENT},
      {"${x}suffix${y}", SHELL_TOKEN_ARGUMENT},
      {"${12}", SHELL_TOKEN_SPECIAL_VAR},
      {"$1", SHELL_TOKEN_SPECIAL_VAR},
      {"${x:-${y}}", SHELL_TOKEN_VARIABLE},
      {"$name", SHELL_TOKEN_VARIABLE},
      {"$(a)\\\n", SHELL_TOKEN_SUBSHELL},
      {"$((1))\\\n", SHELL_TOKEN_ARITHMETIC},
      {"`a`\\\n", SHELL_TOKEN_SUBSHELL},
      {"\\\n$(a)", SHELL_TOKEN_SUBSHELL},
      {"\\\n$((1))", SHELL_TOKEN_ARITHMETIC},
      {"$(a)\\\nother", SHELL_TOKEN_ARGUMENT},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
    CHECK(shell_classify_raw_token(cases[i].word, strlen(cases[i].word)) ==
          cases[i].expected);

  const char *source = "echo prefix\"$(a)\"suffix";
  shell_abstract_command_t *a = NULL;
  CHECK(shell_abstract_command_parse(source, strlen(source), &a) ==
        SHELL_ABSTRACT_OK);
  CHECK(a->has_cmd_subst && a->element_count == 1);
  CHECK(a->elements[0]->type == SHELL_ABSTRACT_CS);
  CHECK(strcmp(a->elements[0]->original, "$(a)") == 0);
  CHECK(strcmp(a->display_text, "echo prefix\"$CS_1\"suffix") == 0);
  shell_abstract_command_free(a);

  source = "echo \"$(a)\"";
  CHECK(shell_abstract_command_parse(source, strlen(source), &a) ==
        SHELL_ABSTRACT_OK);
  CHECK(a->element_count == 1 && a->elements[0]->type == SHELL_ABSTRACT_STR);
  shell_abstract_command_free(a);

  static const char *const ansi_cases[] = {
      "$'abc'", "$'a\\'b'", "$'*'", "$''", "$\\\n'abc'", "\\\n$'a'\\\n"};
  for (size_t i = 0; i < sizeof(ansi_cases) / sizeof(ansi_cases[0]); ++i)
    CHECK(shell_classify_raw_token(ansi_cases[i], strlen(ansi_cases[i])) ==
          SHELL_TOKEN_ANSI_C_QUOTED);
  CHECK(shell_classify_raw_token("$'a'$'b'", 8) == SHELL_TOKEN_ARGUMENT);
  CHECK(shell_classify_raw_token("$'a", 3) == SHELL_TOKEN_ARGUMENT);

  source = "echo ~ ~/child";
  CHECK(shell_abstract_command_parse(source, strlen(source), &a) ==
        SHELL_ABSTRACT_OK);
  const char *const empty_home_env[] = {"HOME=", NULL};
  shell_runtime_context_t ctx = {.env = empty_home_env, .cwd = "/base"};
  CHECK(a->element_count == 2 && a->elements[0]->type == SHELL_ABSTRACT_HP);
  char *bare = shell_abstract_element_expand(a->elements[0], &ctx);
  CHECK(bare && strcmp(bare, "") == 0);
  free(bare);
  char *child = shell_abstract_element_expand(a->elements[1], &ctx);
  CHECK(child && strcmp(child, "/child") == 0);
  free(child);
  ctx.resolve_symlinks = true;
  CHECK(!shell_abstract_element_expand(a->elements[0], &ctx));
  ctx.resolve_symlinks = false;
  const char *const rel_home_env[] = {"HOME=home", NULL};
  ctx.env = rel_home_env;
  bare = shell_abstract_element_expand(a->elements[0], &ctx);
  CHECK(bare && strcmp(bare, "/base/home") == 0);
  free(bare);
  shell_abstract_command_free(a);

  source = "echo /./etc/passwd";
  CHECK(shell_abstract_command_parse(source, strlen(source), &a) ==
        SHELL_ABSTRACT_OK);
  CHECK(a->element_count == 1);
  shell_runtime_context_t dot_ctx = {.cwd = "/base"};
  CHECK(shell_abstract_command_expand(a, &dot_ctx));
  CHECK(strcmp(a->elements[0]->expanded, "/./etc/passwd") == 0);
  CHECK(shell_path_category_from_path(a->elements[0]->expanded) ==
        SHELL_PATH_ETC);
  shell_abstract_command_free(a);
  CHECK(shell_path_category_from_path("/./etc/passwd") == SHELL_PATH_ETC);
  CHECK(shell_path_category_from_path("///.//./tmp/x") == SHELL_PATH_TMP);
  CHECK(shell_path_category_from_path("/.") == SHELL_PATH_ROOT);
  CHECK(shell_path_category_from_path("/.snapshots/x") == SHELL_PATH_SNAPSHOT);
  CHECK(shell_path_category_from_path("/../etc/x") == SHELL_PATH_ETC);
  CHECK(shell_path_category_from_path("//.././../etc") == SHELL_PATH_ETC);
  CHECK(shell_path_category_from_path("/./../..") == SHELL_PATH_ROOT);
  CHECK(shell_path_category_from_path("/.../etc") == SHELL_PATH_OTHER);
  CHECK(shell_path_category_from_path("../etc") == SHELL_PATH_OTHER);
  CHECK(shell_path_category_from_path("/etc/../tmp") == SHELL_PATH_ETC);
}

static void semantics_test_standalone_word_metadata(void) {
  static const struct {
    const char *source;
    shell_token_type_t type;
    bool escaped;
  } cases[] = {
      {"echo !", SHELL_TOKEN_ARGUMENT, false},
      {"x=y !", SHELL_TOKEN_ARGUMENT, false},
      {"! !", SHELL_TOKEN_PIPE_NEGATE, false},
      {"echo \"a\\\"b\"", SHELL_TOKEN_ARGUMENT, true},
      {"echo \"a\\\\b\"", SHELL_TOKEN_ARGUMENT, true},
      {"echo \"a\\b\"", SHELL_TOKEN_ARGUMENT, false},
      {"echo 'a\\b'", SHELL_TOKEN_ARGUMENT, false},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, cases[i].source, strlen(cases[i].source),
                               NULL));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(token.type == cases[i].type && token.is_escaped == cases[i].escaped);
  }
  static const char continued[] = "echo \"a\"\\\n$x";
  shell_command_info_t *infos = NULL;
  size_t count = 0;
  CHECK(shell_process_command(continued, sizeof(continued) - 1, NULL, &infos,
                              &count) == SHELL_PROCESS_OK);
  CHECK(count == 1 && infos[0].command_token_count == 2 &&
        infos[0].command_tokens[1].is_escaped);
  shell_command_infos_free(infos, count);

  size_t length = 99;
  semantics_source_capture_t capture = {0};
  CHECK(!shell_visit_static_word("a\0b", 3, semantics_capture_decoded_byte,
                                 &capture, &length));
  CHECK(length == 0 && capture.length == 0);
  CHECK(shell_visit_static_word("$'a\\0b'", strlen("$'a\\0b'"),
                                semantics_capture_decoded_byte, &capture,
                                &length));
  CHECK(length == 1 && capture.length == 1 && capture.bytes[0] == 'a');
}

/* Escape facts belong to the bytes consumed by each lexical branch. A
 * continuation in an expansion introducer is not literal nested body data. */
static void semantics_test_expansion_escape_metadata(void) {
  static const struct {
    const char *word;
    shell_token_type_t type;
    bool escaped;
  } cases[] = {
      {"${FOO}", SHELL_TOKEN_VARIABLE, false},
      {"${F\\\nOO}", SHELL_TOKEN_VARIABLE, true},
      {"${?\\\n}", SHELL_TOKEN_VARIABLE, true},
      {"\"$$\"", SHELL_TOKEN_VARIABLE_QUOTED, false},
      {"\"$\\\n$\"", SHELL_TOKEN_VARIABLE_QUOTED, true},
      {"\"${F\\\nOO}\"", SHELL_TOKEN_VARIABLE_QUOTED, true},
      {"\"$\\\n(printf x)\"", SHELL_TOKEN_ARGUMENT, true},
      {"\"$(\\\n(1))\"", SHELL_TOKEN_ARGUMENT, true},
      {"\"$(printf 'a\\b')\"", SHELL_TOKEN_ARGUMENT, false},
      {"a\"$(printf 'a\\b')\"", SHELL_TOKEN_COMMAND, false},
      {"a\"$(printf a\\ b)\"", SHELL_TOKEN_COMMAND, false},
      {"a\"$\\\n(printf x)\"", SHELL_TOKEN_COMMAND, true},
      {"$FOO", SHELL_TOKEN_VARIABLE, false},
      {"$\\\nFOO", SHELL_TOKEN_VARIABLE, true},
      {"$F\\\nOO", SHELL_TOKEN_VARIABLE, true},
      {"$\\\n1", SHELL_TOKEN_SPECIAL_VAR, true},
      {"$\\\n{FOO}", SHELL_TOKEN_VARIABLE, true},
      {"a'\\b'", SHELL_TOKEN_COMMAND, false},
      {"a\"\\q\"", SHELL_TOKEN_COMMAND, false},
      {"a\"\\\"q\"", SHELL_TOKEN_COMMAND, true},
      {"\"a\\\"q\"b", SHELL_TOKEN_COMMAND, true},
      {"\\ab", SHELL_TOKEN_COMMAND, true},
      {"$'plain'", SHELL_TOKEN_ANSI_C_QUOTED, false},
      {"$'a\\n'", SHELL_TOKEN_ANSI_C_QUOTED, true},
      {"$\\\n'a'", SHELL_TOKEN_ANSI_C_QUOTED, true},
      {"$(printf x)", SHELL_TOKEN_SUBSHELL, false},
      {"$\\\n(printf x)", SHELL_TOKEN_SUBSHELL, true},
      {"<\\\n(printf x)", SHELL_TOKEN_PROCESS_SUB, true},
      {">\\\n(cat)", SHELL_TOKEN_PROCESS_SUB, true},
      {"$(\\\n(1))", SHELL_TOKEN_ARITHMETIC, true},
      {"$\\\n((1))", SHELL_TOKEN_ARITHMETIC, true},
      {"$((1))", SHELL_TOKEN_ARITHMETIC, false},
      {"$((1)\\\n)", SHELL_TOKEN_ARITHMETIC, true},
      {"\"$((1)\\\n)\"", SHELL_TOKEN_ARGUMENT, true},
      {"\"$((1+2))\"", SHELL_TOKEN_ARGUMENT, false},
      {"@(a\\*|b)", SHELL_TOKEN_EXTGLOB, true},
      {"@\\\n(a|b)", SHELL_TOKEN_EXTGLOB, true},
      {"@('a\\b'|c)", SHELL_TOKEN_EXTGLOB, false},
      {"@(\"a\\q\"|c)", SHELL_TOKEN_EXTGLOB, false},
      {"x@(a\\*|b)", SHELL_TOKEN_GLOB, true},
      {"x@('a\\b'|c)", SHELL_TOKEN_GLOB, false},
      {"x@(\"a\\q\"|c)", SHELL_TOKEN_GLOB, false},
      {"x@($(printf a\\ b)|c)", SHELL_TOKEN_GLOB, false},
      {"${x:-a\\ b}", SHELL_TOKEN_VARIABLE, true},
      {"${x:\\\n-y}", SHELL_TOKEN_VARIABLE, true},
      {"${x:-'a\\b'}", SHELL_TOKEN_VARIABLE, false},
      {"${x:-$(printf a\\ b)}", SHELL_TOKEN_VARIABLE, false},
      {"\"${x:-a\\\\b}\"", SHELL_TOKEN_VARIABLE_QUOTED, true},
      {"\"${x:-a\\b}\"", SHELL_TOKEN_VARIABLE_QUOTED, false},
      {"\"${x:-${y:-a\\\\b}}\"", SHELL_TOKEN_VARIABLE_QUOTED, true},
      {"a${x:-'a\\b'}", SHELL_TOKEN_COMMAND, false},
      {"a${x:-$(printf a\\ b)}", SHELL_TOKEN_COMMAND, false},
      {"a${x:-a\\ b}", SHELL_TOKEN_COMMAND, true},
      {"a\"${x:-a\\b}\"", SHELL_TOKEN_COMMAND, false},
      {"a\"${x:-$(printf a\\ b)}\"", SHELL_TOKEN_COMMAND, false},
      {"a\"${x:-a\\\\b}\"", SHELL_TOKEN_COMMAND, true},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    char source[128];
    int n = snprintf(source, sizeof(source), "echo %s", cases[i].word);
    CHECK(n > 0 && (size_t)n < sizeof(source));
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, (size_t)n, NULL));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(token.position == 5 && token.length == strlen(cases[i].word) &&
          token.type == cases[i].type && token.is_escaped == cases[i].escaped);
    CHECK(!shell_tokenizer_next(&state, &token));
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(source, (size_t)n, &commands, &count) ==
              SHELL_TOKENIZE_OK &&
          count == 1 && commands[0].token_count == 2);
    CHECK(commands[0].tokens[1].type == cases[i].type &&
          commands[0].tokens[1].is_escaped == cases[i].escaped);
    shell_commands_free(commands, count);
  }
}

/* An extglob is part of the outer word, unlike an executable child. Both
 * the standalone and composite token paths retain its quote syntax. */
static void semantics_test_pattern_quote_metadata(void) {
  static const struct {
    const char *word;
    shell_token_type_t type;
    bool quoted, escaped;
  } cases[] = {
      {"@(a|b)", SHELL_TOKEN_EXTGLOB, false, false},
      {"@('a'|b)", SHELL_TOKEN_EXTGLOB, true, false},
      {"@(\"a\"|b)", SHELL_TOKEN_EXTGLOB, true, false},
      {"@($'a\\n'|b)", SHELL_TOKEN_EXTGLOB, true, true},
      {"@(a\\*|b)", SHELL_TOKEN_EXTGLOB, false, true},
      {"@($(printf 'a')|b)", SHELL_TOKEN_EXTGLOB, false, false},
      {"x@(a|b)", SHELL_TOKEN_GLOB, false, false},
      {"x@('a'|b)", SHELL_TOKEN_GLOB, true, false},
      {"x@(\"a\"|b)", SHELL_TOKEN_GLOB, true, false},
      {"x@($'a\\n'|b)", SHELL_TOKEN_GLOB, true, true},
      {"x@(a\\*|b)", SHELL_TOKEN_GLOB, false, true},
      {"x@($(printf 'a')|b)", SHELL_TOKEN_GLOB, false, false},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    char source[128];
    int length = snprintf(source, sizeof(source), "echo %s", cases[i].word);
    CHECK(length > 0 && (size_t)length < sizeof(source));
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, (size_t)length, NULL));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(token.position == 5 && token.length == strlen(cases[i].word) &&
          token.type == cases[i].type && token.is_quoted == cases[i].quoted &&
          token.is_escaped == cases[i].escaped);
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(source, (size_t)length, &commands, &count) ==
              SHELL_TOKENIZE_OK &&
          count == 1 && commands[0].token_count == 2);
    const shell_token_t *retained = &commands[0].tokens[1];
    CHECK(retained->position == token.position &&
          retained->length == token.length && retained->type == token.type &&
          retained->is_quoted == token.is_quoted &&
          retained->is_escaped == token.is_escaped);
    shell_commands_free(commands, count);
  }
}

/* Received prefixes must retain their lexical scope and metadata. In
 * particular a nested quote cannot make an incomplete outer word complete. */
static void semantics_test_unfinished_word_metadata(void) {
  static const struct {
    const char *word;
    bool quoted, escaped, open_quote, open_pattern, heredoc;
  } cases[] = {
      {"$'a\\'", true, true, true, false, false},
      {"x$'a\\'", true, true, true, false, false},
      {"$'a\\n", true, true, true, false, false},
      {"$\\\n'a", true, true, true, false, false},
      {"$'plain", true, false, true, false, false},
      {"\"$(printf \"", true, false, true, false, false},
      {"x\"$(printf \"", true, false, true, false, false},
      {"\"`printf \"", true, false, true, false, false},
      {"\"${x:-\"", true, false, true, false, false},
      {"\"$((1 + \"", true, false, true, false, false},
      {"\"$\\\n(printf \"", true, true, true, false, false},
      {"\"$(printf \\\"", true, false, true, false, false},
      {"@(a\\*", false, true, false, true, false},
      {"x@(a\\*", false, true, false, true, false},
      {"@('a'", true, false, false, true, false},
      {"x@(\"a\\q\"", true, false, false, true, false},
      {"@($'a\\n", true, true, false, true, false},
      {"@($(printf 'a\\b'", false, false, false, true, false},
      {"@(<(printf 'a\\b'", false, false, false, true, false},
      {"@(a", false, false, false, true, false},
      {"<<'A\\B", true, false, false, false, true},
      {"<<\"A\\q", true, false, false, false, true},
      {"<<\"A\\\"B", true, true, false, false, true},
      {"<<A\\B'", true, true, false, false, true},
      {"<<$'A\\n", true, true, false, false, true},
      {"<<$(printf 'a\\b'", false, false, false, false, true},
      {"<<", false, false, false, false, true},
      {"<<\\", false, true, false, false, true},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    char source[128];
    int n = snprintf(source, sizeof(source), "echo %s", cases[i].word);
    CHECK(n > 0 && (size_t)n < sizeof(source));
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, (size_t)n, NULL));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(token.position == 5 && token.length == strlen(cases[i].word));
    CHECK(token.is_quoted == cases[i].quoted &&
          token.is_escaped == cases[i].escaped);
    CHECK(state.in_quotes == cases[i].open_quote &&
          state.unfinished_pattern == cases[i].open_pattern &&
          state.heredoc_error == cases[i].heredoc);
    CHECK(!shell_tokenizer_next(&state, &token));
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(source, (size_t)n, &commands, &count) ==
          SHELL_TOKENIZE_EPARSE);
    CHECK(commands == NULL && count == 0);
  }
  /* An escaped apostrophe followed by a real closing quote is complete, as
   * are quoted words with fully framed nested expansions. */
  static const char *const complete[] = {
      "echo $'a\\''",
      "echo x$'a\\''",
      "echo \"$(printf \"x\")\"",
      "echo x\"$(printf \"x\")\"",
      "echo \"`printf \"x\"`\"",
      "echo \"${x:-\"x\"}\"",
      "echo \"$((1 + 2))\"",
      "echo \"${x:-$'\\\\'$(printf X)}\"",
      "echo \"${x:-$'\\\"$(printf X)'}\"",
      "echo @('a'|b)",
      "cat <<'A\\B'\nbody\nA\\B\n",
  };
  for (size_t i = 0; i < sizeof(complete) / sizeof(complete[0]); ++i) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(complete[i], strlen(complete[i]), &commands,
                                  &count) == SHELL_TOKENIZE_OK);
    shell_commands_free(commands, count);
  }
}

/* Received expansions own their nested source even without a closing byte.
 * Diagnostic tokenization must not promote a nested separator or redirect
 * into the outer list. The allocating API still rejects incomplete parameters
 * and process substitutions, but tolerates opaque backtick/$() prefixes. */
static void semantics_test_unfinished_expansion_scope(void) {
  static const struct {
    const char *word;
    bool quoted, escaped, open_parameter;
    shell_tokenize_status_t status;
  } cases[] = {
      {"`printf x; echo y", false, false, false, SHELL_TOKENIZE_OK},
      {"`printf x | cat", false, false, false, SHELL_TOKENIZE_OK},
      {"`printf x\necho y", false, false, false, SHELL_TOKENIZE_OK},
      {"$(printf x; echo y", false, false, false, SHELL_TOKENIZE_OK},
      {"$(\\\n(1", false, true, false, SHELL_TOKENIZE_OK},
      {"$((1", false, false, false, SHELL_TOKENIZE_OK},
      {"<(printf x; echo y", false, false, false, SHELL_TOKENIZE_EPARSE},
      {">(printf x | cat", false, false, false, SHELL_TOKENIZE_EPARSE},
      {"<\\\n(printf x; echo y", false, true, false, SHELL_TOKENIZE_EPARSE},
      {"${v:-a; echo y", false, false, true, SHELL_TOKENIZE_EPARSE},
      {"x${v:-a; echo y", false, false, true, SHELL_TOKENIZE_EPARSE},
      {"x${v:-\"a\"", true, false, true, SHELL_TOKENIZE_EPARSE},
      {"x$\\\n{v:-a; echo y", false, true, true, SHELL_TOKENIZE_EPARSE},
      {"${v:-a | cat", false, false, true, SHELL_TOKENIZE_EPARSE},
  };
  const shell_limits_t strict = {.max_subcommands = SHELL_MAX_SUBCOMMANDS,
                                 .strict_mode = true};
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    char source[128];
    int n = snprintf(source, sizeof(source), "echo %s", cases[i].word);
    CHECK(n > 0 && (size_t)n < sizeof(source));
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, (size_t)n, NULL));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(token.position == 5 && token.length == strlen(cases[i].word));
    CHECK(token.is_quoted == cases[i].quoted &&
          token.is_escaped == cases[i].escaped && token.group_depth == 0 &&
          state.paren_depth == 0 &&
          (state.brace_depth != 0) == cases[i].open_parameter);
    CHECK(!shell_tokenizer_next(&state, &token));
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(source, (size_t)n, &commands, &count) ==
          cases[i].status);
    if (cases[i].status == SHELL_TOKENIZE_OK) {
      CHECK(count == 1 && commands[0].token_count == 2);
      CHECK(commands[0].tokens[1].position == 5 &&
            commands[0].tokens[1].length == strlen(cases[i].word) &&
            commands[0].tokens[1].is_escaped == cases[i].escaped);
    } else {
      CHECK(commands == NULL && count == 0);
    }
    shell_commands_free(commands, count);
    shell_parse_result_t fast = {0};
    CHECK(shell_parse_fast(source, (size_t)n, &strict, &fast) == SHELL_EPARSE);
    shell_processed_commands_t processed = {0};
    CHECK(shell_process_commands(source, (size_t)n, NULL, &processed) ==
              SHELL_PROCESS_EPARSE &&
          processed.commands == NULL && processed.command_count == 0);
    shell_processed_commands_free(&processed);
  }
  static const char *const complete[] = {
      "echo `printf x; echo y`",
      "echo $(printf x; echo y)",
      "echo $((1))",
      "echo <(printf x; echo y)",
      "echo >(printf x)",
      "echo ${v:-a; echo y}",
      "echo x${v:-a; echo y}",
  };
  for (size_t i = 0; i < sizeof(complete) / sizeof(complete[0]); ++i) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(complete[i], strlen(complete[i]), &commands,
                                  &count) == SHELL_TOKENIZE_OK);
    CHECK(count == 1 && commands[0].token_count == 2);
    shell_commands_free(commands, count);
  }
}

/* A parameter's word operand owns its quote syntax; an executable or
 * arithmetic child remains opaque. Apply the same rule to every token path. */
static void semantics_test_parameter_operand_quotes(void) {
  static const struct {
    const char *word;
    bool quoted, escaped;
  } cases[] = {
      {"${v:-plain}", false, false},
      {"${v:-'q'}", true, false},
      {"${v:-\"q\"}", true, false},
      {"${v:-$'q\\n'}", true, true},
      {"${v:-\\\"q}", false, true},
      {"${v:-$(printf 'q')}", false, false},
      {"${v:-${u:-'q'}}", true, false},
      {"${v#'q'}", true, false},
      {"x${v:-plain}", false, false},
      {"x${v:-'q'}", true, false},
      {"x${v:-\"q\"}", true, false},
      {"x${v:-$(printf 'q')}", false, false},
      {"x${v:-${u:-'q'}}", true, false},
      {"@(${v:-\"q\"}|b)", true, false},
      {"@(${v:-$(printf 'q')}|b)", false, false},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    char source[128];
    int n = snprintf(source, sizeof(source), "echo %s", cases[i].word);
    CHECK(n > 0 && (size_t)n < sizeof(source));
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, (size_t)n, NULL));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(token.position == 5 && token.length == strlen(cases[i].word) &&
          token.is_quoted == cases[i].quoted &&
          token.is_escaped == cases[i].escaped);
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(source, (size_t)n, &commands, &count) ==
              SHELL_TOKENIZE_OK &&
          count == 1 && commands[0].token_count == 2);
    const shell_token_t *retained = &commands[0].tokens[1];
    CHECK(retained->position == token.position &&
          retained->length == token.length && retained->type == token.type &&
          retained->is_quoted == token.is_quoted &&
          retained->is_escaped == token.is_escaped);
    shell_commands_free(commands, count);
  }
}

/* The byte boundary must not certify input or initialize a public iterator
 * after its operation's work allowance has been consumed. */
static void semantics_test_admission_work_limit(void) {
  static const char *const inputs[] = {"echo ok", "echo 'é'"};
  for (size_t i = 0; i < sizeof(inputs) / sizeof(inputs[0]); ++i) {
    const char *source = inputs[i];
    size_t length = strlen(source);
    shell_source_operation_begin(source, length);
    shell_source_work_limit(0);
    CHECK(shell_source_bytes_status(source, length) == SHELL_SOURCE_TRUNCATED);
    CHECK(!shell_source_operation_bytes_admitted(source, length));
    CHECK(shell_source_work_exhausted());
    shell_source_operation_end();
    shell_source_work_begin(length);
    shell_source_work_limit(0);
    shell_tokenizer_state_t state;
    CHECK(!shell_tokenizer_init(&state, source, length, NULL));
    CHECK(state.length == 0 && shell_source_work_exhausted());
    shell_source_work_end();
    CHECK(shell_tokenizer_init(&state, source, length, NULL));

    shell_source_operation_begin(source, length);
    CHECK(shell_source_bytes_status(source, length) == SHELL_SOURCE_COMPLETE);
    CHECK(shell_source_operation_bytes_admitted(source, length));
    shell_source_work_fail();
    CHECK(shell_source_bytes_status(source, length) == SHELL_SOURCE_TRUNCATED);
    shell_source_operation_end();
  }
}

/* Both continued punctuation and literal backslashes in a document
 * declaration are properties of the physical token, not of its body. */
static void semantics_test_framed_escape_metadata(void) {
  static const struct {
    const char *source;
    size_t position;
    shell_token_type_t type;
    bool escaped;
  } cases[] = {
      {"[[ x == x ]]", 0, SHELL_TOKEN_CONDITIONAL_COMMAND, false},
      {"[\\\n[ x == x ]]", 0, SHELL_TOKEN_CONDITIONAL_COMMAND, true},
      {"[[ x == x ]\\\n]", 0, SHELL_TOKEN_CONDITIONAL_COMMAND, true},
      {"[[ 'a\\b' == x ]]", 0, SHELL_TOKEN_CONDITIONAL_COMMAND, false},
      {"cat <<'A\\B'\nbody\nA\\B\n", 4, SHELL_TOKEN_HEREDOC, false},
      {"cat <<\"A\\q\"\nbody\nA\\q\n", 4, SHELL_TOKEN_HEREDOC, false},
      {"cat <<A\\B\nbody\nAB\n", 4, SHELL_TOKEN_HEREDOC, true},
      {"cat <<\"A\\\\B\"\nbody\nA\\B\n", 4, SHELL_TOKEN_HEREDOC, true},
      {"cat <\\\n<EOF\nbody\nEOF\n", 4, SHELL_TOKEN_HEREDOC, true},
      {"cat <<A\\\nB\nbody\nAB\n", 4, SHELL_TOKEN_HEREDOC, true},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, length, NULL));
    CHECK(shell_tokenizer_next(&state, &token));
    if (cases[i].position)
      CHECK(shell_tokenizer_next(&state, &token));
    CHECK(token.position == cases[i].position && token.type == cases[i].type &&
          token.is_escaped == cases[i].escaped);
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(source, length, &commands, &count) ==
              SHELL_TOKENIZE_OK &&
          count == 1);
    size_t index = cases[i].position != 0;
    CHECK(commands[0].token_count > index &&
          commands[0].tokens[index].position == token.position &&
          commands[0].tokens[index].length == token.length &&
          commands[0].tokens[index].type == token.type &&
          commands[0].tokens[index].is_escaped == cases[i].escaped);
    shell_commands_free(commands, count);
  }
}

/* Array syntax is exposed by the lexical APIs even when the semantic
 * admission boundary rejects array assignments. A command-position bracket
 * word is not an assignment and follows ordinary quote/escape rules. */
static void semantics_test_array_region_metadata(void) {
  static const struct {
    const char *source;
    const char *word;
    shell_token_type_t type;
    bool quoted, escaped;
  } cases[] = {
      {"a=('a\\b')", "a=('a\\b')", SHELL_TOKEN_ARRAY_ASSIGNMENT, true, false},
      {"a=(\"a\\q\")", "a=(\"a\\q\")", SHELL_TOKEN_ARRAY_ASSIGNMENT, true,
       false},
      {"a=(a\\ b)", "a=(a\\ b)", SHELL_TOKEN_ARRAY_ASSIGNMENT, false, true},
      {"a=( # '\n a\\ b\n)", "a=( # '\n a\\ b\n)", SHELL_TOKEN_ARRAY_ASSIGNMENT,
       false, true},
      {"a=( # \\\n x\n)", "a=( # \\\n x\n)", SHELL_TOKEN_ARRAY_ASSIGNMENT,
       false, false},
      {"a=(x#\\y)", "a=(x#\\y)", SHELL_TOKEN_ARRAY_ASSIGNMENT, false, true},
      {"a=($(printf a\\ b))", "a=($(printf a\\ b))",
       SHELL_TOKEN_ARRAY_ASSIGNMENT, false, false},
      {"a['a\\b']=x", "a['a\\b']=", SHELL_TOKEN_ARRAY_ASSIGNMENT, true, false},
      {"a[a\\ b]=x", "a[a\\ b]=", SHELL_TOKEN_ARRAY_ASSIGNMENT, false, true},
      {"a['b'] x", "a['b']", SHELL_TOKEN_GLOB, true, false},
      {"a[\"b\"] x", "a[\"b\"]", SHELL_TOKEN_GLOB, true, false},
      {"a['a\\b'] x", "a['a\\b']", SHELL_TOKEN_GLOB, true, false},
      {"a[\"a\\q\"] x", "a[\"a\\q\"]", SHELL_TOKEN_GLOB, true, false},
      {"a[a\\ b] x", "a[a\\ b]", SHELL_TOKEN_GLOB, false, true},
      {"a[a\\ b'c'] x", "a[a\\ b'c']", SHELL_TOKEN_GLOB, true, true},
      {"a[$(printf 'a\\b')] x", "a[$(printf 'a\\b')]", SHELL_TOKEN_GLOB, false,
       false},
      {"a[$'a\\n'] x", "a[$'a\\n']", SHELL_TOKEN_GLOB, true, true},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, length, NULL));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(token.position == 0 && token.length == strlen(cases[i].word) &&
          token.type == cases[i].type && token.is_quoted == cases[i].quoted &&
          token.is_escaped == cases[i].escaped);
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(source, length, &commands, &count) ==
              SHELL_TOKENIZE_OK &&
          count == 1 && commands[0].token_count);
    const shell_token_t *retained = &commands[0].tokens[0];
    CHECK(retained->position == token.position &&
          retained->length == strlen(cases[i].word) &&
          retained->type == cases[i].type &&
          retained->is_quoted == cases[i].quoted &&
          retained->is_escaped == cases[i].escaped);
    shell_commands_free(commands, count);
  }
}

static void semantics_test_static_word_boundaries(void) {
  static const char *const invalid[] = {
      "a b",    "a;b", "a|b",     "a>b",      "a(b)",         "a)",
      " a",     "a\n", "\"a\" b", "a\\ b c",  "\"a\";b",      "a&&b",
      "a<file", "a&b", "#",       "#comment", "\\\n#comment",
  };
  for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
    semantics_source_capture_t capture = {0};
    size_t length = SIZE_MAX;
    CHECK(!shell_visit_static_word(invalid[i], strlen(invalid[i]),
                                   semantics_capture_decoded_byte, &capture,
                                   &length));
    CHECK(length == 0 && capture.length == 0);
  }
  static const struct {
    const char *word, *value;
  } valid[] = {{"'a b'", "a b"},
               {"a\\ b", "a b"},
               {"a\\;b", "a;b"},
               {"'a(b)'", "a(b)"},
               {"a\\", "a\\"},
               {"\\", "\\"},
               {"''", ""},
               {"\\\n", ""},
               {"'#comment'", "#comment"},
               {"\\#comment", "#comment"},
               {"a#comment", "a#comment"},
               {"''#comment", "#comment"}};
  for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); ++i) {
    semantics_source_capture_t capture = {0};
    size_t length = SIZE_MAX;
    CHECK(shell_visit_static_word(valid[i].word, strlen(valid[i].word),
                                  semantics_capture_decoded_byte, &capture,
                                  &length));
    CHECK(length == strlen(valid[i].value) && capture.length == length &&
          memcmp(capture.bytes, valid[i].value, length) == 0);
  }
}

/* A continuation in the arithmetic command opener is part of the outer
 * token's escape syntax, not the opaque arithmetic expression. */
static void semantics_test_arithmetic_command_escape(void) {
  static const char *const cases[] = {"((1))", "(\\\n(1))"};
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    size_t length = strlen(cases[i]);
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, cases[i], length, NULL));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(token.type == SHELL_TOKEN_ARITHMETIC_COMMAND &&
          token.length == length && token.is_escaped == (i != 0));
    CHECK(!shell_tokenizer_next(&state, &token));
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(cases[i], length, &commands, &count) ==
              SHELL_TOKENIZE_OK &&
          count == 1 && commands[0].token_count == 1);
    CHECK(commands[0].tokens[0].is_escaped == (i != 0));
    shell_commands_free(commands, count);
  }
}

/* The external integrity validator and ENVVAR name adapters must reject
 * invalid raw bytes even if lexical boundaries have not changed. Corrupt
 * already constructed borrowed spans solely for this negative test. */
static void semantics_test_graph_source_byte_domain(void) {
  static const char *const cases[] = {
      "echo aXb", "x=aXb echo ok", "cat <<<aXb", "echo >aXb", "cat /aXb",
  };
  static const unsigned char invalid[] = {0, 1, 0x7f};
  shellsplit_graph_fixture_t fixture;
  CHECK(shellsplit_graph_fixture_init(&fixture, SHELLSPLIT_FIXTURE_SOURCE, 128,
                                      1, false, 0));
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    char source[128];
    strcpy(source, cases[i]);
    size_t length = strlen(source);
    char *bad = strchr(source, 'X');
    shell_dep_graph_t *graph = fixture.graph[0];
    CHECK(shell_dep_graph_parse(source, length, "/tmp", &fixture.limits,
                                graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(graph).valid);
    const shell_dep_doc_t *env = NULL;
    for (uint32_t j = 0; j < graph->node_count; ++j)
      if (graph->nodes[j].type == SHELL_NODE_DOC &&
          graph->nodes[j].doc.kind == SHELL_DOC_ENVVAR &&
          graph->nodes[j].doc.value)
        env = &graph->nodes[j].doc;
    CHECK((env != NULL) == (i == 1));
    if (env)
      CHECK(shell_dep_doc_env_name_equals(env, "x", 1));
    for (size_t j = 0; j < sizeof(invalid); ++j) {
      *bad = (char)invalid[j];
      CHECK(!shell_dep_graph_validate(graph).valid);
      if (env) {
        char destination = 'Z';
        size_t measured = SIZE_MAX, written = SIZE_MAX;
        CHECK(!shell_dep_doc_env_name_length(env, &measured) && measured == 0);
        CHECK(!shell_dep_doc_write_env_name(env, &destination, 1, &written) &&
              written == 0 && destination == 'Z');
        CHECK(!shell_dep_doc_env_name_equals(env, "x", 1));
      }
    }
    *bad = 'X';
    CHECK(shell_dep_graph_validate(graph).valid);
  }
  shellsplit_graph_fixture_destroy(&fixture);
}

/* Retained source spans must describe words that actually survive lexical
 * framing, and argv must exclude wholly elided process-substitution words.
 * Mutate only graph metadata; the original source storage remains immutable. */
static void semantics_test_graph_word_roles(void) {
  static const struct {
    const char *source, *trivia;
    int doc_kind; /* -1 selects argv[1]. */
  } cases[] = {{"echo x #comment", "#comment", -1},
               {"echo x \\\n#comment", "\\\n#comment", -1},
               {"echo x \\\n", "\\\n", -1},
               {"echo x <()", "<()", -1},
               {"echo x <()<()", "<()<()", -1},
               {"echo >out #comment", "#comment", SHELL_DOC_FILE},
               {"cat <<<x #comment", "#comment", SHELL_DOC_HERESTRING}};
  shellsplit_graph_fixture_t fixture;
  CHECK(shellsplit_graph_fixture_init(&fixture, SHELLSPLIT_FIXTURE_SOURCE, 128,
                                      1, false, 0));
  shell_dep_graph_t *graph = fixture.graph[0];
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    const char *source = cases[i].source;
    const char *trivia = strstr(source, cases[i].trivia);
    uint32_t length = (uint32_t)strlen(cases[i].trivia);
    CHECK(trivia != NULL);
    CHECK(shell_dep_graph_parse(source, strlen(source), "/tmp", &fixture.limits,
                                graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(graph).valid);
    bool changed = false;
    for (uint32_t j = 0; j < graph->node_count; ++j) {
      shell_dep_node_t *node = &graph->nodes[j];
      if (cases[i].doc_kind == -1 && node->type == SHELL_NODE_CMD) {
        CHECK(node->cmd.token_count == 2);
        node->cmd.tokens[1] = trivia;
        node->cmd.token_lens[1] = length;
        changed = true;
        break;
      }
      if (node->type == SHELL_NODE_DOC &&
          (int)node->doc.kind == cases[i].doc_kind) {
        if (node->doc.kind == SHELL_DOC_FILE) {
          node->doc.path = trivia;
          node->doc.path_len = length;
        } else {
          node->doc.value = trivia;
          node->doc.value_len = length;
        }
        changed = true;
        break;
      }
    }
    CHECK(changed && !shell_dep_graph_validate(graph).valid);
    graph->status |= SHELL_DEP_STATUS_TRUNCATED;
    CHECK(!shell_dep_graph_validate(graph).valid);
  }
  /* Quoting, escaping and nonempty literal fragments establish a word. */
  static const char *const valid[] = {"echo '#comment'",
                                      "echo \\#comment",
                                      "echo ''#comment",
                                      "echo a#b",
                                      "echo ''",
                                      "echo <()''",
                                      "echo a<()",
                                      "echo >'#comment'",
                                      "cat <<<\\#comment",
                                      "cat <<<''",
                                      "case x in x) :;; esac",
                                      "case \"$x\" in x) :;; esac",
                                      "case '*' in x) :;; esac"};
  for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); ++i) {
    CHECK(shell_dep_graph_parse(valid[i], strlen(valid[i]), "/tmp",
                                &fixture.limits, graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(graph).valid);
  }
  const char selector[] = "case x in x) :;; esac";
  CHECK(shell_dep_graph_parse(selector, sizeof(selector) - 1, "/tmp",
                              &fixture.limits, graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(graph).valid);
  bool changed = false;
  for (uint32_t j = 0; j < graph->node_count; ++j) {
    shell_dep_node_t *node = &graph->nodes[j];
    if (node->type != SHELL_NODE_GROUP || node->group.kind != SHELL_GROUP_CASE)
      continue;
    CHECK(!node->group.case_selector_unresolved);
    node->group.case_selector_unresolved = true;
    CHECK(!shell_dep_graph_validate(graph).valid);
    node->group.case_selection_approximate = true;
    CHECK(!shell_dep_graph_validate(graph).valid);
    changed = true;
    break;
  }
  CHECK(changed);
  shellsplit_graph_fixture_destroy(&fixture);
}

/* The constructor's work-limit result is an empty, structurally valid
 * truncated graph, not an unknown status or a partially qualified prefix. */
static void semantics_test_graph_work_limit_validation(void) {
  const char source[] = "echo ok";
  size_t length = sizeof(source) - 1;
  shellsplit_graph_fixture_t fixture;
  CHECK(shellsplit_graph_fixture_init(&fixture, SHELLSPLIT_FIXTURE_SOURCE,
                                      length, 1, false, 0));
  shell_dep_graph_t *graph = fixture.graph[0];
  shell_source_work_begin(length);
  shell_source_work_limit(0);
  shell_dep_error_t error =
      shell_dep_graph_parse(source, length, "/tmp", &fixture.limits, graph);
  shell_source_work_end();
  CHECK(error == SHELL_DEP_ETRUNC);
  CHECK(graph->status ==
        (SHELL_DEP_STATUS_TRUNCATED | SHELL_DEP_STATUS_WORK_LIMIT));
  CHECK(graph->node_count == 0 && graph->edge_count == 0 &&
        graph->cwd_buf.len == 0);
  CHECK(shell_dep_graph_validate(graph).valid);
  CHECK(shellsplit_test_depgraph_invariants(source, length, error, graph,
                                            &fixture.limits));
  graph->status = SHELL_DEP_STATUS_WORK_LIMIT;
  CHECK(!shell_dep_graph_validate(graph).valid);
  CHECK(shell_dep_graph_parse(source, length, "/tmp", &fixture.limits, graph) ==
        SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(graph).valid);
  graph->status |= SHELL_DEP_STATUS_TRUNCATED | SHELL_DEP_STATUS_WORK_LIMIT;
  CHECK(!shell_dep_graph_validate(graph).valid);
  shellsplit_graph_fixture_destroy(&fixture);
}

/* The static predicate must establish the complete value even when an
 * application requests only a prefix. A low-level decoded visitor retains
 * its deliberately weaker successful-prefix contract. */
static void semantics_test_static_prefix_admission(void) {
  static const char *const invalid[] = {
      "a$'\\u00e9'",
      "a$'\\U00110000'",
      "$'a\\u00e9'",
  };
  for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
    size_t length = SIZE_MAX;
    CHECK(!shell_visit_static_word(invalid[i], strlen(invalid[i]), NULL, NULL,
                                   &length) &&
          length == 0);
    semantics_source_capture_t capture = {.stop_after = 1};
    CHECK(!shell_visit_static_word(invalid[i], strlen(invalid[i]),
                                   semantics_capture_decoded_byte, &capture,
                                   &length));
    CHECK(length == 0 && capture.length == 0);
  }
  const char valid[] = "a$'\\u0042'c";
  semantics_source_capture_t capture = {.stop_after = 1};
  size_t length = SIZE_MAX;
  CHECK(shell_visit_static_word(valid, sizeof(valid) - 1,
                                semantics_capture_decoded_byte, &capture,
                                &length));
  CHECK(length == 1 && capture.length == 1 && capture.bytes[0] == 'a');
  const char unsupported[] = "a$'\\u00e9'";
  capture = (semantics_source_capture_t){.stop_after = 1};
  CHECK(shell_visit_decoded_word(unsupported, sizeof(unsupported) - 1,
                                 semantics_capture_decoded_byte, &capture,
                                 &length) == SHELL_PROCESS_OK);
  CHECK(length == 1 && capture.length == 1 && capture.bytes[0] == 'a');
}

/* The byte visitor may stop before an unsupported escape, but must never
 * accept or deliver locale-dependent synthetic bytes as a successful prefix. */
static void semantics_test_ansi_visitor_boundary(void) {
  static const struct {
    const char *word;
    size_t stop_after;
    size_t prefix;
  } invalid[] = {
      {"$'\\u00e9'", 1, 0},
      {"$'a\\u00e9'", 2, 1},
      {"$'\\Uffffffffa'", 1, 0},
      {"$'a\\U0001f600'", 2, 1},
  };
  for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
    semantics_source_capture_t capture = {.stop_after = invalid[i].stop_after};
    size_t length = SIZE_MAX;
    CHECK(shell_visit_decoded_word(invalid[i].word, strlen(invalid[i].word),
                                   semantics_capture_decoded_byte, &capture,
                                   &length) == SHELL_PROCESS_EPARSE);
    CHECK(length == 0 && capture.length == invalid[i].prefix);
  }
  const char before[] = "$'a\\u00e9'";
  semantics_source_capture_t capture = {.stop_after = 1};
  size_t length = SIZE_MAX;
  CHECK(shell_visit_decoded_word(before, sizeof(before) - 1,
                                 semantics_capture_decoded_byte, &capture,
                                 &length) == SHELL_PROCESS_OK);
  CHECK(length == 1 && capture.length == 1 && capture.bytes[0] == 'a');
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  /* Compare real scanner work, not timing. The suffix is not needed once
   * the first byte has been delivered. */
  char word[4096];
  memset(word, 'a', sizeof(word));
  word[0] = '$';
  word[1] = '\'';
  word[sizeof(word) - 1] = '\'';
  capture = (semantics_source_capture_t){.stop_after = 1};
  shellsplit_test_source_scan_reset();
  CHECK(shell_visit_decoded_word(word, sizeof(word),
                                 semantics_capture_decoded_byte, &capture,
                                 &length) == SHELL_PROCESS_OK);
  CHECK(length == 1 && capture.length == 1 && capture.bytes[0] == 'a');
  CHECK(shellsplit_test_source_scan_work() <= sizeof(word) + 32);
#endif
}

/* Construction has source-sized scratch, whereas external validation uses
 * bounded private storage. Long nested heredoc delimiters must not be
 * mistaken for absent expansion or malformed case selectors. */
static void semantics_test_graph_nested_document_validation(void) {
  static const char *const formats[] = {
      "echo $%s",
      "echo >$%s",
      "cat <<<$%s",
      "cat <<EOF\n$%s\nEOF\n",
      "cat <%s",
      "[[ $%s == x ]]",
      "case $%s in x) :;; esac",
      "echo $(echo short) $%s$(<file)",
  };
  shellsplit_graph_fixture_t fixture;
  CHECK(shellsplit_graph_fixture_init(&fixture, SHELLSPLIT_FIXTURE_SOURCE, 4096,
                                      1, false, 0));
  for (size_t n = 10; n <= 300; n += 290) {
    char delimiter[301];
    memset(delimiter, 'D', n);
    delimiter[n] = '\0';
    char body[640];
    int body_length = snprintf(body, sizeof(body), "(cat <<'%s'\nhi\n%s\n)",
                               delimiter, delimiter);
    CHECK(body_length > 0 && (size_t)body_length < sizeof(body));
    for (size_t i = 0; i < sizeof(formats) / sizeof(formats[0]); ++i) {
      char source[768];
      int length = snprintf(source, sizeof(source), formats[i], body);
      CHECK(length > 0 && (size_t)length < sizeof(source));
      shell_dep_graph_t *graph = fixture.graph[0];
      CHECK(shell_dep_graph_parse(source, (size_t)length, "/tmp",
                                  &fixture.limits, graph) == SHELL_DEP_OK);
      shell_dep_graph_validation_t validation = shell_dep_graph_validate(graph);
      if (!validation.valid)
        fprintf(stderr, "nested document validation case %zu length %zu: %s\n",
                i, n, validation.errors[0].msg);
      CHECK(validation.valid && validation.error_count == 0);
      /* Retained source metadata is still checked when replay succeeds. */
      if (i == 6) {
        CHECK(graph->nodes[0].type == SHELL_NODE_GROUP);
        graph->nodes[0].group.case_selector_length--;
        CHECK(!shell_dep_graph_validate(graph).valid);
        graph->nodes[0].group.case_selector_length++;
      }
    }
  }
  shellsplit_graph_fixture_destroy(&fixture);
}

static void semantics_test_nested_background_metadata(void) {
  static const struct {
    const char *source;
    bool background;
  } cases[] = {
      {"echo $(echo x &); echo y", true},
      {"echo \"$(echo x &)\"; echo y", true},
      {"echo `echo x &`; echo y", true},
      {"echo ${x:-$(echo y &)}; echo y", true},
      {"echo <(echo x &); echo y", true},
      {"cat <<E\n$(echo x &)\nE\necho y", true},
      {"echo '$(echo x &)'; echo y", false},
      {"echo $(echo 'x &'); echo y", false},
      {"cat <<'E'\n$(echo x &)\nE\necho y", false},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    size_t length = strlen(cases[i].source), count = 0;
    shell_parse_result_t fast;
    CHECK(shell_parse_fast(cases[i].source, length, NULL, &fast) == SHELL_OK &&
          fast.count >= 2 &&
          !!(fast.cmds[0].features & SHELL_FEAT_BACKGROUND) ==
              cases[i].background &&
          !(fast.cmds[fast.count - 1].features & SHELL_FEAT_BACKGROUND));
    shell_command_t *commands = NULL;
    CHECK(shell_tokenize_commands(cases[i].source, length, &commands, &count) ==
              SHELL_TOKENIZE_OK &&
          count == 2);
    CHECK(commands[0].has_background == cases[i].background &&
          !commands[1].has_background);
    shell_commands_free(commands, count);
  }
}

static void semantics_test_static_word_source_bytes(void) {
  static const char *const invalid[] = {
      "a\x01"
      "b",
      "'a\x1b"
      "b'",
      "a\x7f"
      "b",
      "a\\\x02"
      "b",
  };
  for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
    semantics_source_capture_t capture = {0};
    size_t length = SIZE_MAX;
    CHECK(!shell_visit_static_word(invalid[i], strlen(invalid[i]),
                                   semantics_capture_decoded_byte, &capture,
                                   &length));
    CHECK(length == 0 && capture.length == 0);
  }
  static const struct {
    const char *word, *value;
  } valid[] = {
      {"$'\\x01'", "\x01"},       {"$'\\x7f'", "\x7f"},     {"a\rb", "a\rb"},
      {"'\xc3\xa9'", "\xc3\xa9"}, {"\xc3\xa9", "\xc3\xa9"},
  };
  for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); ++i) {
    semantics_source_capture_t capture = {0};
    size_t length = SIZE_MAX;
    CHECK(shell_visit_static_word(valid[i].word, strlen(valid[i].word),
                                  semantics_capture_decoded_byte, &capture,
                                  &length));
    CHECK(length == strlen(valid[i].value) && capture.length == length &&
          memcmp(capture.bytes, valid[i].value, length) == 0);
  }
}

static void semantics_test_nested_group_metadata(void) {
  static const struct {
    const char *source;
    bool groups;
  } cases[] = {
      {"echo $({ :; }); echo y", true},
      {"echo \"$({ :; })\"; echo y", true},
      {"echo ` { :; } `; echo y", true},
      {"echo <({ :; }); echo y", true},
      {"echo ${x:-$({ :; })}; echo y", true},
      {"cat <<E\n$({ :; })\nE\necho y", true},
      {"echo $(case x in esac); echo y", true},
      {"echo '$({ :; })'; echo y", false},
      {"echo $(echo '{ :; }'); echo y", false},
      {"cat <<'E'\n$({ :; })\nE\necho y", false},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    size_t length = strlen(cases[i].source), count = 0;
    shell_parse_result_t fast;
    CHECK(shell_parse_fast(cases[i].source, length, NULL, &fast) == SHELL_OK &&
          fast.count >= 2 &&
          !(fast.cmds[fast.count - 1].features & SHELL_FEAT_GROUP));
    bool fast_groups = false;
    for (uint32_t r = 0; r + 1 < fast.count; ++r)
      fast_groups |= (fast.cmds[r].features & SHELL_FEAT_GROUP) != 0;
    CHECK(fast_groups == cases[i].groups);
    shell_command_t *commands = NULL;
    CHECK(shell_tokenize_commands(cases[i].source, length, &commands, &count) ==
              SHELL_TOKENIZE_OK &&
          count == 2);
    CHECK(commands[0].has_groups == cases[i].groups &&
          commands[0].group_depth == 0 && !commands[0].ends_group &&
          !commands[1].has_groups);
    shell_commands_free(commands, count);
  }
}

static void semantics_test_raw_token_nested_document(void) {
  char delimiter[301], word[800];
  memset(delimiter, 'X', sizeof(delimiter) - 1);
  delimiter[sizeof(delimiter) - 1] = '\0';
  static const struct {
    char opener;
    shell_token_type_t type;
  } cases[] = {{'$', SHELL_TOKEN_SUBSHELL},
               {'<', SHELL_TOKEN_PROCESS_SUB},
               {'>', SHELL_TOKEN_PROCESS_SUB}};
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    int n = snprintf(word, sizeof(word), "%c(cat <<'%s'\nhi\n%s\n)",
                     cases[i].opener, delimiter, delimiter);
    CHECK(n > 0 && (size_t)n < sizeof(word));
    /* The API accepts a nonterminated span. An adjacent suffix must not
     * change the classification of the preceding complete expansion. */
    word[n] = 'x';
    CHECK(shell_classify_raw_token(word, (size_t)n) == cases[i].type);
    CHECK(shell_classify_raw_token(word, (size_t)n + 1) ==
          SHELL_TOKEN_ARGUMENT);
  }
}

static bool semantics_reenter_word_visitor(unsigned char byte, size_t offset,
                                           void *context) {
  size_t *calls = context;
  CHECK(byte == 'a' + offset);
  shell_parse_result_t result;
  CHECK(shell_parse_fast("echo yes", strlen("echo yes"), NULL, &result) ==
            SHELL_OK &&
        result.count == 1);
  ++*calls;
  return true;
}

static void semantics_test_standalone_nested_document(void) {
  char delimiter[301];
  memset(delimiter, 'X', sizeof(delimiter) - 1);
  delimiter[sizeof(delimiter) - 1] = '\0';
  char word[800], source[850], output[900];
  int n = snprintf(word, sizeof(word), "$(cat <<'%s'\nhi\n%s\n)", delimiter,
                   delimiter);
  CHECK(n > 0 && (size_t)n < sizeof(word));
  size_t length = (size_t)n, written = 0;
  CHECK(shell_measure_decoded_word(word, length, &written) ==
            SHELL_PROCESS_OK &&
        written == length);
  CHECK(shell_write_decoded_word(word, length, output, sizeof(output),
                                 &written) == SHELL_PROCESS_OK &&
        written == length && memcmp(output, word, length) == 0);
  CHECK(shell_measure_processed_word(word, length, &written) ==
            SHELL_PROCESS_OK &&
        written == length);
  CHECK(shell_write_processed_word(word, length, output, sizeof(output),
                                   &written) == SHELL_PROCESS_OK &&
        written == length && memcmp(output, word, length) == 0);
  char *owned = NULL;
  CHECK(shell_decode_word(word, length, &owned, &written) == SHELL_PROCESS_OK &&
        written == length && memcmp(owned, word, length) == 0 &&
        owned[length] == '\0');
  free(owned);
  size_t calls = 0;
  CHECK(shell_visit_decoded_word("abc", 3, semantics_reenter_word_visitor,
                                 &calls, &written) == SHELL_PROCESS_OK &&
        written == 3 && calls == 3);

  n = snprintf(source, sizeof(source), "echo %s", word);
  CHECK(n > 0 && (size_t)n < sizeof(source));
  shell_command_info_t *infos = NULL;
  size_t count = 0;
  CHECK(shell_process_command(source, (size_t)n, NULL, &infos, &count) ==
            SHELL_PROCESS_OK &&
        count == 1);
  CHECK(shell_command_info_has_dangerous_features(&infos[0]));
  shell_netstring_buffer_t buffer = {0};
  CHECK(shell_render_netargv_buffer(&infos[0], NULL, &buffer) ==
        SHELL_PROCESS_OK);
  shell_netstring_iter_t iter;
  shell_netstring_view_t view;
  CHECK(shell_netstring_iter_init(&iter, buffer.data, buffer.length) ==
        SHELL_NETSTRING_OK);
  CHECK(shell_netstring_iter_next(&iter, &view) == SHELL_NETSTRING_OK &&
        view.payload_length == 4 && memcmp(view.payload, "echo", 4) == 0);
  CHECK(shell_netstring_iter_next(&iter, &view) == SHELL_NETSTRING_OK &&
        view.payload_length == length &&
        memcmp(view.payload, word, length) == 0);
  CHECK(shell_netstring_iter_next(&iter, &view) == SHELL_NETSTRING_DONE);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shellsplit_test_alloc_reset();
#endif
  CHECK(shell_write_netargv(&infos[0], output, sizeof(output), &written) ==
            SHELL_PROCESS_OK &&
        written == buffer.length && memcmp(output, buffer.data, written) == 0);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  size_t allocations = shellsplit_test_alloc_count();
  for (size_t fail_at = 1; fail_at <= allocations; ++fail_at) {
    output[0] = '\0';
    written = 1;
    shellsplit_test_alloc_fail_at(fail_at);
    shell_process_status_t status =
        shell_write_netargv(&infos[0], output, sizeof(output), &written);
    shellsplit_test_alloc_reset();
    CHECK(status == SHELL_PROCESS_ENOMEM && written == 0 && output[0] == '\0');
  }
#endif
  shell_netstring_buffer_free(&buffer);
  shell_command_infos_free(infos, count);

  n = snprintf(source, sizeof(source), "echo \"%s\"", word);
  CHECK(n > 0 && (size_t)n < sizeof(source));
  shell_command_t *commands = NULL;
  CHECK(shell_tokenize_commands(source, (size_t)n, &commands, &count) ==
            SHELL_TOKENIZE_OK &&
        count == 1);
  shell_transformed_command_t *transformed = NULL;
  CHECK(shell_transform_command(commands, NULL, &transformed) ==
            SHELL_TRANSFORM_OK &&
        transformed->has_shell_syntax &&
        transformed->tokens[1].is_shell_construct);
  shell_transformed_command_free(transformed);
  shell_commands_free(commands, count);
}

/* Empty compounds remain grammar endpoints even without a flattened command. */
static void semantics_test_empty_compound_adapter(void) {
  static const char *const empty[] = {
      "case x in esac",
      "case x in x) ;; esac",
      "{ case x in esac; }",
      "case x in esac >out",
  };
  for (size_t i = 0; i < sizeof(empty) / sizeof(empty[0]); i++) {
    shell_command_info_t *infos = NULL;
    size_t count = SIZE_MAX;
    CHECK(shell_process_command(empty[i], strlen(empty[i]), NULL, &infos,
                                &count) == SHELL_PROCESS_OK &&
          infos == NULL && count == 0);
  }
  shell_command_info_t *infos = NULL;
  size_t count = SIZE_MAX;
  static const char blank[] = " # comment\n\\\n";
  CHECK(shell_process_command(blank, sizeof(blank) - 1, NULL, &infos, &count) ==
            SHELL_PROCESS_BLANK &&
        infos == NULL && count == 0);
  const shell_process_limits_t limits = {
      .max_string_bytes = SIZE_MAX,
      .max_total_bytes = SIZE_MAX,
      .max_group_io_ops = 1,
  };
  static const char *const limited[] = {
      "case x in esac >a >b",
      "echo x; case x in esac >a >b",
      "case x in esac >a >b; echo x",
      "echo x | case x in esac | cat",
  };
  for (size_t i = 0; i < sizeof(limited) / sizeof(limited[0]); i++) {
    CHECK(shell_process_command(limited[i], strlen(limited[i]), &limits, &infos,
                                &count) == SHELL_PROCESS_EOUTPUT_LIMIT &&
          infos == NULL && count == 0);
    shell_command_t *basic = NULL;
    CHECK(shell_processed_commands_parse(limited[i], strlen(limited[i]),
                                         &limits, &basic, &count) ==
              SHELL_PROCESS_EOUTPUT_LIMIT &&
          basic == NULL && count == 0);
  }
  static const char *const pipelines[] = {
      "case x in esac | cat",
      "case x in esac |& cat",
      "{ case x in esac; } | cat",
  };
  for (size_t i = 0; i < sizeof(pipelines) / sizeof(pipelines[0]); i++) {
    CHECK(shell_process_command(pipelines[i], strlen(pipelines[i]), NULL,
                                &infos, &count) == SHELL_PROCESS_OK &&
          count == 1 && infos[0].has_pipe_input && !infos[0].has_pipe_output &&
          shell_command_info_has_dangerous_features(&infos[0]));
    shell_command_infos_free(infos, count);
  }
  static const char unrelated[] = "echo x; case x in esac >out";
  CHECK(shell_process_command(unrelated, sizeof(unrelated) - 1, &limits, &infos,
                              &count) == SHELL_PROCESS_OK &&
        count == 1 && !infos[0].has_redirections &&
        !shell_command_info_has_dangerous_features(&infos[0]));
  shell_command_infos_free(infos, count);
}

/* Rebuilding a stage from an isolated source slice must preserve its root
 * command-group context on both arrays of owned tokens. */
static void semantics_test_processed_group_context(void) {
  static const struct {
    const char *source;
    size_t depth;
    uint8_t kinds;
  } cases[] = {
      {"{ echo x >out; }", 1, SHELL_GROUP_BRACE},
      {"(echo x >out)", 1, SHELL_GROUP_SUBSHELL},
      {"if :; then echo x >out; fi", 1, SHELL_GROUP_IF},
      {"case x in x) { echo x >out; };; esac", 2,
       SHELL_GROUP_CASE | SHELL_GROUP_BRACE},
      {"{ (echo x >out); }", 2, SHELL_GROUP_BRACE | SHELL_GROUP_SUBSHELL},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_processed_commands_t structured = {0};
    shell_command_info_t *flat = NULL;
    size_t count = 0, len = strlen(cases[i].source);
    CHECK(shell_process_commands(cases[i].source, len, NULL, &structured) ==
          SHELL_PROCESS_OK);
    CHECK(shell_process_command(cases[i].source, len, NULL, &flat, &count) ==
              SHELL_PROCESS_OK &&
          count == structured.command_count && count > 0);
    const shell_command_info_t *infos[] = {
        &flat[count - 1],
        &structured.commands[count - 1],
    };
    for (size_t j = 0; j < sizeof(infos) / sizeof(infos[0]); j++) {
      const shell_command_info_t *info = infos[j];
      CHECK(info->command_token_count == 2 && info->shell_token_count > 0);
      for (size_t k = 0; k < info->command_token_count; k++) {
        CHECK(info->command_tokens[k].group_depth == cases[i].depth &&
              info->command_tokens[k].group_kinds == cases[i].kinds);
      }
      for (size_t k = 0; k < info->shell_token_count; k++) {
        CHECK(info->shell_tokens[k].group_depth == cases[i].depth &&
              info->shell_tokens[k].group_kinds == cases[i].kinds);
      }
    }
    shell_command_infos_free(flat, count);
    shell_processed_commands_free(&structured);
  }
  static const char *const modifiers[] = {
      "(echo x); echo y",
      "{ echo x; }; echo y",
      "! (echo x); echo y",
      "time (echo x); echo y",
  };
  for (size_t i = 0; i < sizeof(modifiers) / sizeof(modifiers[0]); i++) {
    shell_command_info_t *flat = NULL;
    size_t count = 0;
    shell_processed_commands_t structured = {0};
    size_t len = strlen(modifiers[i]);
    CHECK(shell_process_command(modifiers[i], len, NULL, &flat, &count) ==
              SHELL_PROCESS_OK &&
          count == 2);
    CHECK(shell_process_commands(modifiers[i], len, NULL, &structured) ==
              SHELL_PROCESS_OK &&
          structured.command_count == 2);
    CHECK(shell_command_info_has_dangerous_features(&flat[0]) &&
          !shell_command_info_has_dangerous_features(&flat[1]) &&
          shell_command_info_has_dangerous_features(&structured.commands[0]) &&
          !shell_command_info_has_dangerous_features(&structured.commands[1]));
    shell_command_infos_free(flat, count);
    shell_processed_commands_free(&structured);
  }
}

/* A descriptor operand has the same ordinary-word abstraction whether or
 * not the enclosing compound contributes a flattened lexical record. */
static void semantics_test_detached_descriptor_abstraction(void) {
  static const struct {
    const char *operand;
    shell_abstract_type_t type;
  } cases[] = {{"\"$fd\"", SHELL_ABSTRACT_EV}, {"$1", SHELL_ABSTRACT_PV},
               {"$?", SHELL_ABSTRACT_SV},      {"$(echo 1)", SHELL_ABSTRACT_CS},
               {"$((1))", SHELL_ABSTRACT_AR},  {"\"1\"", SHELL_ABSTRACT_STR},
               {"*", SHELL_ABSTRACT_GB},       {"/tmp/a", SHELL_ABSTRACT_AP},
               {"./a", SHELL_ABSTRACT_RP},     {"~/a", SHELL_ABSTRACT_HP}};
  static const char *const prefixes[] = {
      "case x in esac ", "case x in x) :;; esac ", "{ case x in esac; } ",
      "{ echo x; } "};
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    char simple[128], grouped[128];
    snprintf(simple, sizeof(simple), "echo 2>&%s", cases[i].operand);
    shell_abstract_command_t *expected = semantics_parse_abstract(simple);
    CHECK(expected->element_count == 1 &&
          expected->elements[0]->type == cases[i].type);
    for (size_t j = 0; j < sizeof(prefixes) / sizeof(prefixes[0]); ++j) {
      snprintf(grouped, sizeof(grouped), "%s2>&%s", prefixes[j],
               cases[i].operand);
      shell_abstract_command_t *actual = semantics_parse_abstract(grouped);
      CHECK(actual->element_count == 1 &&
            actual->elements[0]->type == cases[i].type &&
            strcmp(actual->elements[0]->original, cases[i].operand) == 0 &&
            actual->elements[0]->start == strlen(prefixes[j]) + 3 &&
            actual->elements[0]->end == strlen(grouped) &&
            strcmp(actual->elements[0]->abstraction,
                   expected->elements[0]->abstraction) == 0 &&
            actual->has_variables == expected->has_variables &&
            actual->has_pos_vars == expected->has_pos_vars &&
            actual->has_special_vars == expected->has_special_vars &&
            actual->has_cmd_subst == expected->has_cmd_subst &&
            actual->has_arithmetic == expected->has_arithmetic &&
            actual->has_strings == expected->has_strings &&
            actual->has_globs == expected->has_globs &&
            actual->has_paths == expected->has_paths &&
            actual->has_abs_paths == expected->has_abs_paths &&
            actual->has_rel_paths == expected->has_rel_paths &&
            actual->has_home_paths == expected->has_home_paths &&
            actual->has_redirects);
      shell_abstract_command_free(actual);
    }
    shell_abstract_command_free(expected);
  }
  shell_abstract_command_t *ordered =
      semantics_parse_abstract("case x in esac >&$fd; echo \"$x\" >out");
  CHECK(ordered->element_count == 3 &&
        strcmp(ordered->display_text,
               "case x in esac >&$EV_1; echo $EV_2 >$RD_1") == 0);
  shell_abstract_command_free(ordered);
  shell_abstract_command_t *path =
      semantics_parse_abstract("case x in esac >&/tmp/a");
  CHECK(path->element_count == 1 &&
        path->elements[0]->type == SHELL_ABSTRACT_REDIR && !path->has_paths);
  shell_abstract_command_free(path);
}

/* The precollected renderers are also used directly by the gate. They must
 * reject exhaustion themselves, not rely on the public sequence wrappers. */
static void semantics_test_stage_render_work_budget(void) {
  const char source[] = "echo /tmp/a /tmp/b /tmp/c";
  size_t length = sizeof(source) - 1;
  shell_anomaly_stages_t stages = {0};
  CHECK(shell_anomaly_stages_parse(source, length, NULL, &stages) ==
        SHELL_PROCESS_OK);
  for (unsigned paired = 0; paired < 2; ++paired) {
    bool success = false, exhausted = false;
    for (size_t budget = 0; budget < 512; ++budget) {
      shell_netstring_buffer_t raw = {0}, typed = {0};
      size_t count = SIZE_MAX;
      CHECK(shell_source_operation_begin_owned(source, length));
      shell_source_work_limit(budget);
      shell_process_status_t status =
          paired ? shell_build_anomaly_netseqs_from_stages(&stages, NULL, &raw,
                                                           &typed, &count)
                 : shell_build_command_netseq_from_stages(&stages, NULL, &raw,
                                                          &count);
      bool failed =
          shell_source_work_exhausted() || shell_source_scratch_exhausted();
      shell_source_operation_end();
      if (failed) {
        exhausted = true;
        CHECK(status == SHELL_PROCESS_EOUTPUT_LIMIT && !raw.data &&
              !raw.length && !typed.data && !typed.length && count == 0);
      } else if (status == SHELL_PROCESS_OK) {
        CHECK(count == 1 && raw.length == sizeof("4:echo,") - 1 &&
              memcmp(raw.data, "4:echo,", raw.length) == 0);
        if (paired)
          CHECK(typed.length == sizeof("22:4:echo,2:AP,2:AP,2:AP,,") - 1 &&
                memcmp(typed.data, "22:4:echo,2:AP,2:AP,2:AP,,",
                       typed.length) == 0);
        success = true;
      }
      shell_netstring_buffer_free(&raw);
      shell_netstring_buffer_free(&typed);
      if (success)
        break;
    }
    CHECK(success && exhausted);
  }
  shell_anomaly_stages_free(&stages);
}

/* Empty compound stages do not occupy flattened command slots. A later
 * simple stage still has its local pipeline connector and argv identity. */
static void semantics_test_empty_compound_pipeline_identity(void) {
  static const struct {
    const char *source, *range, *argv, *command;
  } cases[] = {
      {"case x in esac | time", "time", "4:time,", "time"},
      {"case x in esac | time :", "time :", "4:time,1::,", "time"},
      {"case x in esac |& time :", "time :", "4:time,1::,", "time"},
      {"{ case x in esac | time :; }", "time :", "4:time,1::,", "time"},
      {"(case x in esac | time :)", "time :", "4:time,1::,", "time"},
      {"case x in x) case y in esac | time :;; esac", "time :", "4:time,1::,",
       "time"},
      {"{ case x in esac | cat; }", "cat", "3:cat,", "cat"},
      {"{ case x in esac |& cat; }", "cat", "3:cat,", "cat"},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    shell_parse_result_t fast;
    shell_limits_t strict = SHELL_LIMITS_DEFAULT;
    strict.strict_mode = true;
    CHECK(shell_parse_fast(source, length, &strict, &fast) == SHELL_OK &&
          fast.count == 1);
    CHECK(fast.cmds[0].len == strlen(cases[i].range) &&
          memcmp(source + fast.cmds[0].start, cases[i].range,
                 fast.cmds[0].len) == 0 &&
          fast.cmds[0].pipeline_time_mode == SHELL_PIPE_TIME_NONE &&
          !fast.cmds[0].pipeline_time_direct);
    shell_processed_commands_t structured = {0};
    shell_command_info_t *flat = NULL;
    size_t count = 0;
    CHECK(shell_process_command(source, length, NULL, &flat, &count) ==
              SHELL_PROCESS_OK &&
          count == 1);
    CHECK(shell_process_commands(source, length, NULL, &structured) ==
              SHELL_PROCESS_OK &&
          structured.command_count == 1);
    const shell_command_info_t *infos[] = {flat, structured.commands};
    for (size_t j = 0; j < sizeof(infos) / sizeof(infos[0]); ++j) {
      shell_netstring_buffer_t argv = {0};
      CHECK(infos[j]->has_pipe_input && !infos[j]->has_pipe_output &&
            infos[j]->pipeline_time_mode == SHELL_PIPE_TIME_NONE);
      CHECK(shell_render_netargv_buffer(infos[j], NULL, &argv) ==
                SHELL_PROCESS_OK &&
            argv.length == strlen(cases[i].argv) &&
            memcmp(argv.data, cases[i].argv, argv.length) == 0);
      shell_netstring_buffer_free(&argv);
    }
    shell_command_infos_free(flat, count);
    shell_processed_commands_free(&structured);
    shellsplit_graph_fixture_t fixture;
    CHECK(shellsplit_graph_fixture_init(&fixture, SHELLSPLIT_FIXTURE_SOURCE,
                                        length, 1, false, 0));
    shell_dep_graph_t *graph = fixture.graph[0];
    CHECK(shell_dep_graph_parse(source, length, "/tmp", &fixture.limits,
                                graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(graph).valid);
    size_t commands = 0;
    for (uint32_t j = 0; j < graph->node_count; ++j) {
      CHECK(graph->nodes[j].type != SHELL_NODE_TIME);
      if (graph->nodes[j].type != SHELL_NODE_CMD)
        continue;
      const shell_dep_cmd_t *cmd = &graph->nodes[j].cmd;
      CHECK(cmd->token_count > 0 &&
            cmd->token_lens[0] == strlen(cases[i].command) &&
            memcmp(cmd->tokens[0], cases[i].command, cmd->token_lens[0]) == 0);
      ++commands;
    }
    CHECK(commands == 1);
    shellsplit_graph_fixture_destroy(&fixture);
  }
  /* A true compound pipeline member gets its pipe at the group boundary,
   * while a reserved time prefix inside its body remains a local modifier. */
  const char control[] = "echo x | { time :; }";
  shell_processed_commands_t structured = {0};
  CHECK(shell_process_commands(control, sizeof(control) - 1, NULL,
                               &structured) == SHELL_PROCESS_OK &&
        structured.command_count == 2);
  CHECK(!structured.commands[1].has_pipe_input &&
        structured.commands[1].pipeline_time_mode == SHELL_PIPE_TIME_DEFAULT);
  shell_processed_commands_free(&structured);
}

/* The enclosing brace shares the first retained range index with the empty
 * case's successor, but is not a member of its nested syntactic pipeline. */
static void semantics_test_empty_compound_pipeline_modifiers(void) {
  static const struct {
    const char *source, *timed_span;
    size_t members;
    shell_pipeline_time_mode_t mode;
    uint32_t negation;
  } cases[] = {
      {"{ time case x in esac | cat; echo unrelated; }", "case x in esac | cat",
       1, SHELL_PIPE_TIME_DEFAULT, 0},
      {"{ time case x in esac | cat | echo x; }",
       "case x in esac | cat | echo x", 2, SHELL_PIPE_TIME_DEFAULT, 0},
      {"{ ! case x in esac | cat; echo unrelated; }", NULL, 1,
       SHELL_PIPE_TIME_NONE, 1},
      {"{ ! case x in esac | cat | echo x; }", NULL, 2, SHELL_PIPE_TIME_NONE,
       1},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    shell_parse_result_t fast;
    shell_limits_t strict = SHELL_LIMITS_DEFAULT;
    strict.strict_mode = true;
    CHECK(shell_parse_fast(source, length, &strict, &fast) == SHELL_OK &&
          fast.count == 2 && fast.group_count == 2);
    CHECK(fast.groups[0].pipeline_time_mode == SHELL_PIPE_TIME_NONE &&
          fast.groups[0].pipeline_negation_count == 0);
    CHECK(fast.groups[1].pipeline_time_mode == cases[i].mode &&
          fast.groups[1].pipeline_negation_count == cases[i].negation);
    for (uint32_t j = 0; j < fast.count; ++j) {
      bool member = j < cases[i].members;
      CHECK(fast.cmds[j].pipeline_time_mode ==
                (member ? cases[i].mode : SHELL_PIPE_TIME_NONE) &&
            fast.cmds[j].pipeline_negation_count ==
                (member ? cases[i].negation : 0));
    }
    shellsplit_graph_fixture_t fixture;
    CHECK(shellsplit_graph_fixture_init(&fixture, SHELLSPLIT_FIXTURE_SOURCE,
                                        length, 1, false, 0));
    shell_dep_graph_t *graph = fixture.graph[0];
    CHECK(shell_dep_graph_parse(source, length, "/tmp", &fixture.limits,
                                graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(graph).valid);
    uint32_t owner = 0;
    for (uint32_t j = 0; j < graph->node_count; ++j) {
      if (graph->nodes[j].type != SHELL_NODE_TIME)
        continue;
      CHECK(cases[i].timed_span != NULL && owner == 0);
      const shell_dep_time_t *time = &graph->nodes[j].time;
      CHECK(time->length == strlen(cases[i].timed_span) &&
            memcmp(time->start, cases[i].timed_span, time->length) == 0);
      owner = j + 1;
    }
    CHECK((owner != 0) == (cases[i].timed_span != NULL));
    size_t commands = 0, groups = 0;
    for (uint32_t j = 0; j < graph->node_count; ++j) {
      const shell_dep_node_t *node = &graph->nodes[j];
      if (node->type == SHELL_NODE_GROUP) {
        bool member = node->group.kind == SHELL_GROUP_CASE;
        CHECK(node->group.pipeline_time_id == (member ? owner : 0) &&
              node->group.pipeline_negation_count ==
                  (member ? cases[i].negation : 0));
        ++groups;
      } else if (node->type == SHELL_NODE_CMD) {
        bool member = commands < cases[i].members;
        CHECK(node->cmd.pipeline_time_id == (member ? owner : 0) &&
              node->cmd.pipeline_negation_count ==
                  (member ? cases[i].negation : 0));
        ++commands;
      }
    }
    CHECK(commands == 2 && groups == 2);
    shellsplit_graph_fixture_destroy(&fixture);
  }
}

static void semantics_test_processed_collector_work_budget(void) {
  const char source[] = "echo a; case x in esac >a >b";
  const shell_process_limits_t limits = {
      .max_string_bytes = SIZE_MAX,
      .max_total_bytes = SIZE_MAX,
      .max_group_io_ops = 100,
  };
  bool success = false, exhausted = false;
  for (size_t budget = 0; budget <= 8192; budget += 8) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_source_work_begin(sizeof(source) - 1);
    shell_source_work_limit(budget);
    shell_process_status_t status = shell_processed_commands_parse(
        source, sizeof(source) - 1, &limits, &commands, &count);
    bool hit_limit = shell_source_work_exhausted();
    shell_source_work_end();
    if (hit_limit) {
      CHECK(status == SHELL_PROCESS_EOUTPUT_LIMIT && commands == NULL &&
            count == 0);
      exhausted = true;
    } else if (status == SHELL_PROCESS_OK) {
      CHECK(count == 1 && commands != NULL);
      success = true;
    }
    shell_commands_free(commands, count);
    if (success)
      break;
  }
  CHECK(success && exhausted);
}

static int run_semantics(int argc, char **argv) {
  (void)argc;
  (void)argv;
  semantics_test_empty_compound_pipeline_identity();
  semantics_test_empty_compound_pipeline_modifiers();
  semantics_test_processed_collector_work_budget();
  semantics_test_detached_descriptor_abstraction();
  semantics_test_stage_render_work_budget();
  semantics_test_empty_compound_adapter();
  semantics_test_processed_group_context();
  semantics_test_standalone_word_metadata();
  semantics_test_expansion_escape_metadata();
  semantics_test_framed_escape_metadata();
  semantics_test_pattern_quote_metadata();
  semantics_test_unfinished_word_metadata();
  semantics_test_unfinished_expansion_scope();
  semantics_test_parameter_operand_quotes();
  semantics_test_admission_work_limit();
  semantics_test_array_region_metadata();
  semantics_test_static_word_boundaries();
  semantics_test_arithmetic_command_escape();
  semantics_test_graph_source_byte_domain();
  semantics_test_graph_word_roles();
  semantics_test_graph_work_limit_validation();
  semantics_test_static_prefix_admission();
  semantics_test_ansi_visitor_boundary();
  semantics_test_graph_nested_document_validation();
  semantics_test_nested_background_metadata();
  semantics_test_nested_group_metadata();
  semantics_test_static_word_source_bytes();
  semantics_test_raw_token_nested_document();
  semantics_test_standalone_nested_document();
  semantics_test_shared_lexical_views();
  semantics_test_received_case_word_boundaries();
  semantics_test_malformed_reserved_word_projection();
  semantics_test_lexical_projection_regressions();
  semantics_test_implicit_if_boundaries();
  semantics_test_transform_redirect_context();
  semantics_test_transform_assignment_context();
  semantics_test_transform_declaration_context();
  semantics_test_assignment_expansion_projections();
  semantics_test_transform_nested_display();
  semantics_test_source_scratch_array_reservations();
  semantics_test_checked_executable_body_spans();
  semantics_test_owned_conditional_workspace();
  semantics_test_owned_conditional_subscripts();
  semantics_test_array_boundary_exact_key();
  semantics_test_logical_comment_boundaries();
  semantics_test_builtin_option_semantics();
  semantics_test_assignment_prefix_is_not_argv();
  semantics_test_fast_range_escaped_space_boundaries();
  semantics_test_processor_heredoc_work();
  semantics_test_sequence_encoded_byte_limits();
  semantics_test_anomaly_cumulative_group_budget();
  semantics_test_single_byte_validation_boundary();
  semantics_test_lexical_index_lifetime();
  semantics_test_scoped_heredoc_expansions();
  semantics_test_forward_declarations_and_substrings();
  semantics_test_quoted_arithmetic_boundaries();
  semantics_test_forward_word_scanners();
  semantics_test_diagnostic_source_boundary();
  semantics_test_complete_source_before_capacity();
  semantics_test_document_prefix_boundaries();
  semantics_test_special_parameter_metadata();
  semantics_test_raw_token_classification();
  semantics_test_abstraction_expansion();
  semantics_test_word_fragments();
  semantics_test_quoted_scalar_provenance();
  semantics_test_quoted_reference_visitor();
  semantics_test_composite_path_classification();
  semantics_test_composite_escaped_quote_value();
  semantics_test_mixed_quote_fragment_expansion();
  semantics_test_complete_path_final_backslash();
  semantics_test_anomaly_heredoc_fifo();
  semantics_test_tilde_prefix();
  semantics_test_literal_tilde_suffixes();
  semantics_test_composite_quote_continuations();
  semantics_test_raw_process_substitution();
  semantics_test_raw_composite_expansions();
  semantics_test_logical_spelling_signatures();
  semantics_test_canonical_sequences();
  semantics_test_netstring_error_boundaries();
  semantics_test_compound_record_boundaries();
  semantics_test_processed_command_conveniences();
  semantics_test_production_fd_target_contract();
  semantics_test_modern_shell_syntax_boundaries();
  semantics_test_processor_modifier_feature_agreement();
  semantics_test_pipeline_prefix_record_boundaries();
  return semantics_failures == 0 ? 0 : 1;
}
#undef CHECK

/* The abstract form's allocation-failure checks use the test library's fault
 * injection, which the production variant does not link. */
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
/* --- abstract (from abstract_test.c) --- */
static int abstract_passed;
static int abstract_failed;

static shell_abstract_command_t *abstract_parse_command(const char *input) {
  shell_abstract_command_t *command = NULL;
  return input && shell_abstract_command_parse(input, strlen(input),
                                               &command) == SHELL_ABSTRACT_OK
             ? command
             : NULL;
}

#define TEST(name, condition)                                                  \
  do {                                                                         \
    if (condition) {                                                           \
      printf("  [PASS] %s\n", name);                                           \
      abstract_passed++;                                                       \
    } else {                                                                   \
      printf("  [FAIL] %s\n", name);                                           \
      abstract_failed++;                                                       \
    }                                                                          \
  } while (0)

/* A final lone backslash is a literal word of a complete source, also as a
 * redirect operand. Its word ends at the end of input; abstraction must not
 * scan past it. The sources are copied without a terminator so that a read
 * beyond the span is caught under sanitizers. */
static void abstract_test_final_backslash_redirect_operand(void) {
  static const char *const sources[] = {"<\\", "cat <\\", "cat >\\"};
  bool valid = true;
  for (size_t i = 0; valid && i < sizeof(sources) / sizeof(sources[0]); i++) {
    size_t length = strlen(sources[i]);
    char *copy = malloc(length);
    valid = copy != NULL;
    if (!valid)
      break;
    memcpy(copy, sources[i], length);
    shell_abstract_command_t *result = NULL;
    valid = shell_abstract_command_parse(copy, length, &result) ==
                SHELL_ABSTRACT_OK &&
            result != NULL;
    shell_abstract_command_free(result);
    free(copy);
  }
  TEST("A final backslash redirect operand ends at the end of input", valid);
}

static void abstract_test_compound_variable_quote_boundaries(void) {
  static const struct {
    const char *source;
    const char *display;
    size_t element_count;
    bool has_ansi_c_string;
  } cases[] = {
      {"printf prefix'$literal'${NAME}", "printf prefix'$literal'$EV_1", 1,
       false},
      {"printf prefix$'don\\'t $literal'${NAME}", "printf prefix$STR_1$EV_1", 2,
       true},
  };
  bool valid = true;
  for (size_t i = 0; valid && i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_abstract_command_t *result = abstract_parse_command(cases[i].source);
    size_t count = 0;
    const shell_abstract_element_t *const *elements =
        result ? shell_abstract_command_get_elements(result, &count) : NULL;
    valid = result && strcmp(result->display_text, cases[i].display) == 0 &&
            count == cases[i].element_count && elements != NULL &&
            elements[count - 1] != NULL &&
            elements[count - 1]->type == SHELL_ABSTRACT_EV &&
            strcmp(elements[count - 1]->original, "${NAME}") == 0 &&
            elements[count - 1]->data.var.name != NULL &&
            strcmp(elements[count - 1]->data.var.name, "NAME") == 0 &&
            result->has_strings == cases[i].has_ansi_c_string &&
            (!cases[i].has_ansi_c_string ||
             (elements[0] && elements[0]->type == SHELL_ABSTRACT_STR &&
              strcmp(elements[0]->original, "$'don\\'t $literal'") == 0));
    shell_abstract_command_free(result);
  }
  TEST("compound variables preserve quoted and ANSI-C literal boundaries",
       valid);

  static const char *const string_words[] = {
      "prefix$'literal'",
      "prefix$'don\\'t $literal'",
      "prefix$\\\n'literal'",
  };
  valid = true;
  for (size_t i = 0;
       valid && i < sizeof(string_words) / sizeof(string_words[0]); i++) {
    char source[128];
    int length = snprintf(source, sizeof(source), "printf %s", string_words[i]);
    shell_abstract_command_t *result = abstract_parse_command(source);
    size_t count = 0;
    const shell_abstract_element_t *const *elements =
        result ? shell_abstract_command_get_elements(result, &count) : NULL;
    valid = length > 0 && (size_t)length < sizeof(source) && result &&
            strcmp(result->display_text, "printf prefix$STR_1") == 0 &&
            result->has_strings && !result->has_variables && count == 1 &&
            elements && elements[0] &&
            elements[0]->type == SHELL_ABSTRACT_STR &&
            strcmp(elements[0]->original, string_words[i] + 6) == 0 &&
            strcmp(elements[0]->data.cmd_subst.content,
                   i == 1 ? "don\\'t $literal" : "literal") == 0;
    shell_abstract_command_free(result);
  }
  TEST("composite ANSI-C strings retain source and payload metadata", valid);

  shell_abstract_command_t *continued =
      abstract_parse_command("printf ${NA\\\nME}");
  size_t count = 0;
  const shell_abstract_element_t *const *elements =
      continued ? shell_abstract_command_get_elements(continued, &count) : NULL;
  valid = continued && elements && count == 1 && elements[0] &&
          elements[0]->type == SHELL_ABSTRACT_EV &&
          strcmp(continued->display_text, "printf $EV_1") == 0 &&
          strcmp(elements[0]->original, "${NA\\\nME}") == 0 &&
          elements[0]->data.var.name &&
          strcmp(elements[0]->data.var.name, "NAME") == 0;
  shell_abstract_command_free(continued);
  TEST("continued static variable names retain canonical metadata", valid);
}

static void abstract_test_parameter_expansion_metadata(void) {
  static const struct {
    const char *source;
    shell_abstract_type_t type;
    const char *name;
  } cases[] = {
      {"printf ${VALUE:-fallback}", SHELL_ABSTRACT_EV, "VALUE"},
      {"printf ${VALUE#prefix}", SHELL_ABSTRACT_EV, "VALUE"},
      {"printf ${VALUE%%suffix}", SHELL_ABSTRACT_EV, "VALUE"},
      {"printf ${#VALUE}", SHELL_ABSTRACT_EV, "VALUE"},
      {"printf ${10}", SHELL_ABSTRACT_PV, "10"},
      {"printf ${?}", SHELL_ABSTRACT_SV, "?"},
      {"printf ${#}", SHELL_ABSTRACT_SV, "#"},
      {"printf ${!}", SHELL_ABSTRACT_SV, "!"},
      {"printf $\\\n{#}", SHELL_ABSTRACT_SV, "#"},
      {"printf $\\\n{!}", SHELL_ABSTRACT_SV, "!"},
      {"printf \"$\\\n{#}\"", SHELL_ABSTRACT_SV, "#"},
      {"printf ${#:-fallback}", SHELL_ABSTRACT_SV, "#"},
      {"printf ${!:-fallback}", SHELL_ABSTRACT_SV, "!"},
      {"printf ${#%suffix}", SHELL_ABSTRACT_SV, "#"},
      {"printf ${!%suffix}", SHELL_ABSTRACT_SV, "!"},
      {"printf ${#-fallback}", SHELL_ABSTRACT_SV, "#"},
      {"printf ${!-fallback}", SHELL_ABSTRACT_SV, "!"},
      {"printf ${#?message}", SHELL_ABSTRACT_SV, "#"},
      {"printf ${#@Q}", SHELL_ABSTRACT_SV, "#"},
      {"printf ${#:1}", SHELL_ABSTRACT_SV, "#"},
      {"printf ${!:1}", SHELL_ABSTRACT_SV, "!"},
      {"printf ${#:+word}", SHELL_ABSTRACT_SV, "#"},
      {"printf ${!:+word}", SHELL_ABSTRACT_SV, "!"},
      {"printf \"${!:-word}\"", SHELL_ABSTRACT_SV, "!"},
      {"printf pre${#:-word}post", SHELL_ABSTRACT_SV, "#"},
      {"printf ${#\\\n:-word}", SHELL_ABSTRACT_SV, "#"},
      {"printf ${#?}", SHELL_ABSTRACT_SV, "?"},
      {"printf ${!prefix*}", SHELL_ABSTRACT_EV, NULL},
      {"printf ${!prefix@}", SHELL_ABSTRACT_EV, NULL},
  };
  bool valid = true;
  for (size_t i = 0; valid && i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_abstract_command_t *result = abstract_parse_command(cases[i].source);
    size_t count = 0;
    const shell_abstract_element_t *const *elements =
        result ? shell_abstract_command_get_elements(result, &count) : NULL;
    valid = result && count == 1 && elements && elements[0] &&
            elements[0]->type == cases[i].type &&
            elements[0]->data.var.is_braced &&
            ((cases[i].name == NULL && elements[0]->data.var.name == NULL) ||
             (cases[i].name != NULL && elements[0]->data.var.name != NULL &&
              strcmp(elements[0]->data.var.name, cases[i].name) == 0));
    shell_abstract_command_free(result);
  }
  TEST("parameter expansion metadata names only static parameters", valid);
  static const char *const indirect[] = {"printf ${!name}", "printf ${!1}"};
  for (size_t i = 0; i < sizeof(indirect) / sizeof(indirect[0]); i++) {
    shell_abstract_command_t *result = NULL;
    valid &= shell_abstract_command_parse(indirect[i], strlen(indirect[i]),
                                          &result) == SHELL_ABSTRACT_EPARSE &&
             result == NULL;
    shell_abstract_command_free(result);
  }
  TEST("indirect expansions reject unmodeled value re-evaluation", valid);
}

enum {
  abstract_FLAG_VARIABLES = 1u << 0,
  abstract_FLAG_POS_VARS = 1u << 1,
  abstract_FLAG_SPECIAL_VARS = 1u << 2,
  abstract_FLAG_GLOBS = 1u << 3,
  abstract_FLAG_PATHS = 1u << 4,
  abstract_FLAG_ABS_PATHS = 1u << 5,
  abstract_FLAG_REL_PATHS = 1u << 6,
  abstract_FLAG_HOME_PATHS = 1u << 7,
  abstract_FLAG_CMD_SUBST = 1u << 8,
  abstract_FLAG_ARITHMETIC = 1u << 9,
  abstract_FLAG_STRINGS = 1u << 10,
  abstract_FLAG_REDIRECTS = 1u << 11,
};

static unsigned abstract_feature_mask(shell_abstract_command_t *command) {
  return (command->has_variables ? abstract_FLAG_VARIABLES : 0) |
         (command->has_pos_vars ? abstract_FLAG_POS_VARS : 0) |
         (command->has_special_vars ? abstract_FLAG_SPECIAL_VARS : 0) |
         (command->has_globs ? abstract_FLAG_GLOBS : 0) |
         (command->has_paths ? abstract_FLAG_PATHS : 0) |
         (command->has_abs_paths ? abstract_FLAG_ABS_PATHS : 0) |
         (command->has_rel_paths ? abstract_FLAG_REL_PATHS : 0) |
         (command->has_home_paths ? abstract_FLAG_HOME_PATHS : 0) |
         (command->has_cmd_subst ? abstract_FLAG_CMD_SUBST : 0) |
         (command->has_arithmetic ? abstract_FLAG_ARITHMETIC : 0) |
         (command->has_strings ? abstract_FLAG_STRINGS : 0) |
         (command->has_redirects ? abstract_FLAG_REDIRECTS : 0);
}

static bool abstract_validate_elements(const char *input,
                                       shell_abstract_command_t *result) {
  size_t count = 0;
  const shell_abstract_element_t *const *elements =
      shell_abstract_command_get_elements(result, &count);
  size_t mutable_count = 0;
  shell_abstract_element_t *const *mutable_elements =
      shell_abstract_command_get_mutable_elements(result, &mutable_count);
  bool valid =
      count == result->element_count &&
      elements == (const shell_abstract_element_t *const *)result->elements &&
      mutable_count == count && mutable_elements == result->elements &&
      shell_abstract_command_get_element(result, count) == NULL;
  size_t input_len = strlen(input);

  for (size_t i = 0; valid && i < count; i++) {
    const shell_abstract_element_t *element = elements[i];
    valid =
        element && element == shell_abstract_command_get_element(result, i) &&
        element ==
            shell_abstract_command_find_element(result, element->abstraction) &&
        element->start < element->end && element->end <= input_len &&
        strlen(element->original) == element->end - element->start &&
        memcmp(element->original, input + element->start,
               element->end - element->start) == 0 &&
        (i == 0 || elements[i - 1]->start <= element->start);
  }
  return valid;
}

static void abstract_test_case_structural_features(void) {
  static const struct {
    const char *source, *display;
    unsigned flags;
    size_t elements;
  } cases[] = {
      {"case x in esac", "case x in esac", 0, 0},
      {"case \"$x\" in x) :;; esac", "case $EV_1 in x) :;; esac",
       abstract_FLAG_VARIABLES, 1},
      {"case \"$1$?\" in esac", "case \"$PV_1$SV_1\" in esac",
       abstract_FLAG_VARIABLES | abstract_FLAG_POS_VARS |
           abstract_FLAG_SPECIAL_VARS,
       2},
      {"case $(echo $x) in x) :;; esac", "case $CS_1 in x) :;; esac",
       abstract_FLAG_CMD_SUBST, 1},
      {"case $((1)) in 1) :;; esac", "case $AR_1 in 1) :;; esac",
       abstract_FLAG_ARITHMETIC, 1},
      {"case '$x' in esac", "case $STR_1 in esac", abstract_FLAG_STRINGS, 1},
      {"case * in x) :;; esac", "case * in x) :;; esac", 0, 0},
      {"case ${x:-*} in esac", "case $EV_1 in esac", abstract_FLAG_VARIABLES,
       1},
      {"case $x* in x) echo \"$y\";; esac",
       "case $EV_1* in x) echo $EV_2;; esac", abstract_FLAG_VARIABLES, 2},
      {"case x in (x | y*) :;; esac", "case x in (x | y*) :;; esac",
       abstract_FLAG_GLOBS, 0},
      {"case x in \"x*\"|x\\*) :;; esac", "case x in \"x*\"|x\\*) :;; esac", 0,
       0},
      {"case x in x) :;; esac >out", "case x in x) :;; esac >$RD_1",
       abstract_FLAG_REDIRECTS, 1},
      {"case x in esac >$(echo x)", "case x in esac >$RD_1",
       abstract_FLAG_REDIRECTS | abstract_FLAG_CMD_SUBST, 1},
      {"case x in esac >$x", "case x in esac >$RD_1", abstract_FLAG_REDIRECTS,
       1},
      {"case x in esac >&$fd", "case x in esac >&$EV_1",
       abstract_FLAG_REDIRECTS | abstract_FLAG_VARIABLES, 1},
      {"case x in esac 2>&1", "case x in esac 2>&1", abstract_FLAG_REDIRECTS,
       0},
      {"case x in esac <<E\n$(echo x)\nE\n",
       "case x in esac <<E\n$(echo x)\nE\n",
       abstract_FLAG_REDIRECTS | abstract_FLAG_CMD_SUBST, 0},
      {"case x in esac <<'E'\n$(echo x)\nE\n",
       "case x in esac <<'E'\n$(echo x)\nE\n", abstract_FLAG_REDIRECTS, 0},
      {"case x in esac <<<$(echo x)", "case x in esac <<<$RD_1",
       abstract_FLAG_REDIRECTS | abstract_FLAG_CMD_SUBST, 1},
      {"case x in esac ><(echo x)", "case x in esac >$RD_1",
       abstract_FLAG_REDIRECTS | abstract_FLAG_CMD_SUBST, 1},
      {"case x in esac &>out", "case x in esac &>$RD_1",
       abstract_FLAG_REDIRECTS, 1},
      {"case x in esac >&out", "case x in esac >&$RD_1",
       abstract_FLAG_REDIRECTS, 1},
      {"{ case x in esac; } >out", "{ case x in esac; } >$RD_1",
       abstract_FLAG_REDIRECTS, 1},
      {"{ echo x; } >out", "{ echo x; } >$RD_1", abstract_FLAG_REDIRECTS, 1},
      {"case x in esac >a; echo >b", "case x in esac >$RD_1; echo >$RD_2",
       abstract_FLAG_REDIRECTS, 2},
      {"case x in x) case y in esac >a;; esac >b",
       "case x in x) case y in esac >$RD_1;; esac >$RD_2",
       abstract_FLAG_REDIRECTS, 2},
      {"case \"$x\" in x) case \"$y\" in esac >&$fd;; esac; echo \"$z\"",
       "case $EV_1 in x) case $EV_2 in esac >&$EV_3;; esac; echo $EV_4",
       abstract_FLAG_VARIABLES | abstract_FLAG_REDIRECTS, 4},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    shell_abstract_command_t *result = abstract_parse_command(cases[i].source);
    bool valid = result && result->display_text &&
                 strcmp(result->display_text, cases[i].display) == 0 &&
                 result->element_count == cases[i].elements &&
                 abstract_feature_mask(result) == cases[i].flags &&
                 abstract_validate_elements(cases[i].source, result);
    TEST(cases[i].source, valid);
    shell_abstract_command_free(result);
  }
}

static void abstract_test_abstraction_matrix(void) {
  printf("\n=== Exact Abstraction Matrix ===\n");

  static const struct {
    const char *name;
    const char *input;
    const char *expected;
    size_t elements;
    unsigned flags;
  } cases[] = {
      {"literal command", "ls -la", "ls -la", 0, 0},
      {"environment variable", "echo $PATH", "echo $EV_1", 1,
       abstract_FLAG_VARIABLES},
      {"absolute path", "cat /etc/passwd", "cat $AP_1", 1,
       abstract_FLAG_PATHS | abstract_FLAG_ABS_PATHS},
      {"relative path", "cat ./foo.txt", "cat $RP_1", 1,
       abstract_FLAG_PATHS | abstract_FLAG_REL_PATHS},
      {"parent-relative path", "cat ../foo.txt", "cat $RP_1", 1,
       abstract_FLAG_PATHS | abstract_FLAG_REL_PATHS},
      {"home path", "ls ~/documents", "ls $HP_1", 1,
       abstract_FLAG_PATHS | abstract_FLAG_HOME_PATHS},
      {"glob", "ls *.txt", "ls $GB_1", 1, abstract_FLAG_GLOBS},
      {"positional parameter boundaries", "echo $1 $10 ${10}",
       "echo $PV_1 $PV_20 $PV_3", 3,
       abstract_FLAG_VARIABLES | abstract_FLAG_POS_VARS},
      {"special parameter family", "echo $? $$ $# $! $@ $* $-",
       "echo $SV_1 $SV_2 $SV_3 $SV_4 $SV_5 $SV_6 $SV_7", 7,
       abstract_FLAG_VARIABLES | abstract_FLAG_SPECIAL_VARS},
      {"quoted special parameter family", "printf '%s\\n' \"$- $@ $* $!\"\n",
       "printf $STR_1 \"$SV_1 $SV_2 $SV_3 $SV_4\"\n", 5,
       abstract_FLAG_VARIABLES | abstract_FLAG_SPECIAL_VARS |
           abstract_FLAG_STRINGS},
      {"timed quoted compound variables", "time printf \"$HOME $1 $?\"",
       "time printf \"$EV_1 $PV_1 $SV_1\"", 3,
       abstract_FLAG_VARIABLES | abstract_FLAG_POS_VARS |
           abstract_FLAG_SPECIAL_VARS},
      {"quoted compound path fragments", "time printf \"/a/$USER/b/$HOME/c\"",
       "time printf \"$AP_1$EV_1$AP_2$EV_2$AP_3\"", 5,
       abstract_FLAG_VARIABLES | abstract_FLAG_PATHS | abstract_FLAG_ABS_PATHS},
      {"command substitution", "cat $(cat file.txt)", "cat $CS_1", 1,
       abstract_FLAG_CMD_SUBST},
      {"backtick substitution", "echo `date`", "echo $CS_1", 1,
       abstract_FLAG_CMD_SUBST},
      {"arithmetic expansion", "echo $((1+2))", "echo $AR_1", 1,
       abstract_FLAG_ARITHMETIC},
      {"quoted string", "echo \"hello world\"", "echo $STR_1", 1,
       abstract_FLAG_STRINGS},
      {"quoted variable", "echo \"$USER\"", "echo $EV_1", 1,
       abstract_FLAG_VARIABLES},
      {"embedded quoted variable", "echo \"prefix ${NAME} suffix\"",
       "echo \"prefix $EV_1 suffix\"", 1, abstract_FLAG_VARIABLES},
      {"multiple variables", "grep $USER $HOME/file $PATH",
       "grep $EV_1 $EV_2$AP_1 $EV_3", 4,
       abstract_FLAG_VARIABLES | abstract_FLAG_PATHS | abstract_FLAG_ABS_PATHS},
      {"mixed variables and globs", "grep -i $PATTERN /etc/*.conf ~user/*.txt",
       "grep -i $EV_1 $GB_1 $GB_2", 3,
       abstract_FLAG_VARIABLES | abstract_FLAG_GLOBS},
      {"path glob", "ls /var/log/*.log", "ls $GB_1", 1, abstract_FLAG_GLOBS},
      {"find expression", "find /var -name *.log -mtime +7",
       "find $AP_1 -name $GB_1 -mtime +7", 2,
       abstract_FLAG_PATHS | abstract_FLAG_ABS_PATHS | abstract_FLAG_GLOBS},
      {"pipeline with adjacent abstractions",
       "tail -f /var/log/$APP.log | grep -i error | head -n 100",
       "tail -f $AP_1$EV_1.log | grep -i error | head -n 100", 2,
       abstract_FLAG_VARIABLES | abstract_FLAG_PATHS | abstract_FLAG_ABS_PATHS},
      {"trailing path fragments in one variable word", "printf /a/$X/b/$Y/c",
       "printf $AP_1$EV_1$AP_2$EV_2$AP_3", 5,
       abstract_FLAG_VARIABLES | abstract_FLAG_PATHS | abstract_FLAG_ABS_PATHS},
      {"compound word abstraction families",
       "printf ./$REL/tail ~/$HOME/tail arg-$1 status-$?",
       "printf $RP_1$EV_1$AP_1 $HP_1$EV_2$AP_2 arg-$PV_1 status-$SV_1", 8,
       abstract_FLAG_VARIABLES | abstract_FLAG_PATHS | abstract_FLAG_ABS_PATHS |
           abstract_FLAG_REL_PATHS | abstract_FLAG_HOME_PATHS |
           abstract_FLAG_POS_VARS | abstract_FLAG_SPECIAL_VARS},
      {"later sequence stages are abstracted",
       "echo ok && cat /etc/$FILE || diff <(left) >(right)",
       "echo ok && cat $AP_1$EV_1 || diff $CS_1 $CS_2", 4,
       abstract_FLAG_VARIABLES | abstract_FLAG_PATHS | abstract_FLAG_ABS_PATHS |
           abstract_FLAG_CMD_SUBST},
      {"redirection targets", "cat < /tmp/in >out 2>> err 2>&1",
       "cat < $RD_1 >$RD_2 2>> $RD_3 2>&1", 3, abstract_FLAG_REDIRECTS},
      {"here-string target", "cat <<< \"$VALUE\"", "cat <<< $RD_1", 1,
       abstract_FLAG_REDIRECTS},
      {"clobber redirect target", "echo x >| /tmp/clobber", "echo x >| $RD_1",
       1, abstract_FLAG_REDIRECTS},
      {"numbered clobber redirect target", "echo x 2>| /tmp/clobber",
       "echo x 2>| $RD_1", 1, abstract_FLAG_REDIRECTS},
      /* Bare >& takes a pathname as a target for stdout and stderr; a
       * descriptor, - or an explicit descriptor prefix duplicates or closes. */
      {"output duplication pathname target", "echo ok >& /tmp/out",
       "echo ok >& $RD_1", 1, abstract_FLAG_REDIRECTS},
      {"adjacent output duplication pathname", "echo ok >&/tmp/out",
       "echo ok >&$RD_1", 1, abstract_FLAG_REDIRECTS},
      {"relative output duplication pathname", "echo ok >& out",
       "echo ok >& $RD_1", 1, abstract_FLAG_REDIRECTS},
      {"spaced numeric duplication", "echo ok 2>& 1", "echo ok 2>& 1", 0,
       abstract_FLAG_REDIRECTS},
      {"spaced numeric input duplication", "cat <& 0", "cat <& 0", 0,
       abstract_FLAG_REDIRECTS},
      {"spaced close", "echo ok >& -", "echo ok >& -", 0,
       abstract_FLAG_REDIRECTS},
      {"attached close", "echo ok >&-", "echo ok >&-", 0,
       abstract_FLAG_REDIRECTS},
      {"named descriptor duplication", "echo ok {fd}>& 1", "echo ok {fd}>& 1",
       0, abstract_FLAG_REDIRECTS},
      {"descriptor move", "echo ok >&1-", "echo ok >&1-", 0,
       abstract_FLAG_REDIRECTS},
      {"explicit descriptor keeps duplication", "echo ok 2>&out",
       "echo ok 2>&out", 0, abstract_FLAG_REDIRECTS},
      {"dynamic duplication operand", "echo ok >& $FD", "echo ok >& $EV_1", 1,
       abstract_FLAG_REDIRECTS | abstract_FLAG_VARIABLES},
      /* An active tilde prefix is a home or working-directory path. Quoting
       * or an invalid prefix body leaves a literal relative path. */
      {"tilde plus path", "cat ~+/child", "cat $HP_1", 1,
       abstract_FLAG_PATHS | abstract_FLAG_HOME_PATHS},
      {"tilde minus path", "cat ~-/child", "cat $HP_1", 1,
       abstract_FLAG_PATHS | abstract_FLAG_HOME_PATHS},
      {"user home path", "cat ~root/child", "cat $HP_1", 1,
       abstract_FLAG_PATHS | abstract_FLAG_HOME_PATHS},
      {"quote-cancelled tilde is relative", "cat ~''/child", "cat $RP_1", 1,
       abstract_FLAG_PATHS | abstract_FLAG_REL_PATHS},
      {"quote-cancelled user is relative", "cat ~root''/child", "cat $RP_1", 1,
       abstract_FLAG_PATHS | abstract_FLAG_REL_PATHS},
      {"directory stack tilde is a home path", "cat ~1/x", "cat $HP_1", 1,
       abstract_FLAG_PATHS | abstract_FLAG_HOME_PATHS},
      {"signed directory stack tilde is a home path", "cat ~-0/x", "cat $HP_1",
       1, abstract_FLAG_PATHS | abstract_FLAG_HOME_PATHS},
      /* The account database is not the analyzed environment: a prefix that
       * may name a login name, whatever its first character, is a home path. */
      {"digits then letters may be a login name", "cat ~0a/x", "cat $HP_1", 1,
       abstract_FLAG_PATHS | abstract_FLAG_HOME_PATHS},
      {"leading underscore may be a login name", "cat ~_apt/x", "cat $HP_1", 1,
       abstract_FLAG_PATHS | abstract_FLAG_HOME_PATHS},
      {"leading hyphen may be a login name", "cat ~-x/y", "cat $HP_1", 1,
       abstract_FLAG_PATHS | abstract_FLAG_HOME_PATHS},
      {"tilde plus suffix is relative", "cat ~+x/y", "cat $RP_1", 1,
       abstract_FLAG_PATHS | abstract_FLAG_REL_PATHS},
      {"heredoc is redirection", "cat <<EOF\npayload\nEOF",
       "cat <<EOF\npayload\nEOF", 0, abstract_FLAG_REDIRECTS},
  };

  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_abstract_command_t *result = abstract_parse_command(cases[i].input);
    bool ok = result != NULL;
    bool valid = ok && result &&
                 strcmp(result->original, cases[i].input) == 0 &&
                 strcmp(result->display_text, cases[i].expected) == 0 &&
                 result->element_count == cases[i].elements &&
                 abstract_feature_mask(result) == cases[i].flags &&
                 abstract_validate_elements(cases[i].input, result);
    if (!valid && result)
      printf("    got '%s', elements=%zu, flags=0x%x\n", result->display_text,
             result->element_count, abstract_feature_mask(result));
    TEST(cases[i].name, valid);
    shell_abstract_command_free(result);
  }
}

static void abstract_test_empty_case_display(void) {
  static const char *const inputs[] = {"case x in esac",
                                       "case x in x) ;; esac"};
  for (size_t i = 0; i < sizeof(inputs) / sizeof(inputs[0]); i++) {
    shellsplit_test_alloc_reset();
    shell_abstract_command_t *result = NULL;
    shell_abstract_status_t status =
        shell_abstract_command_parse(inputs[i], strlen(inputs[i]), &result);
    size_t allocations = shellsplit_test_alloc_count();
    TEST("empty case retains owned diagnostic text",
         status == SHELL_ABSTRACT_OK && result && result->display_text &&
             strcmp(result->display_text, inputs[i]) == 0 &&
             result->element_count == 0);
    shell_abstract_command_free(result);
    for (size_t fail_at = 1; fail_at <= allocations; fail_at++) {
      shellsplit_test_alloc_fail_at(fail_at);
      result = NULL;
      status =
          shell_abstract_command_parse(inputs[i], strlen(inputs[i]), &result);
      shellsplit_test_alloc_reset();
      TEST("empty case allocation failure is atomic",
           status == SHELL_ABSTRACT_ENOMEM && result == NULL);
      shell_abstract_command_free(result);
    }
  }
}

static void abstract_test_abstraction_allocation_failures(void) {
  static const char input[] =
      "echo /var/log/$APP.log ./$REL ~/$HOME arg-$1 status-$? *.txt $(date) "
      "$((1+2)) /a/$X/b ${VALUE:-$(date)} ${!prefix*} ${?} "
      "\"$OUTER$(printf '\"$INNER')$AFTER\" "
      "\"$OUTER`printf '$INNER'`$AFTER\" "
      "\"$(printf '$INNER')\" >output";
  shellsplit_test_alloc_reset();
  shell_abstract_command_t *probe = abstract_parse_command(input);
  TEST("allocation probe succeeds", probe != NULL);
  size_t allocations = shellsplit_test_alloc_count();
  TEST("allocation probe exercises multiple allocations", allocations > 4);
  shell_abstract_command_free(probe);

  for (size_t fail_at = 1; fail_at <= allocations; fail_at++) {
    shellsplit_test_alloc_fail_at(fail_at);
    shell_abstract_command_t *result = (shell_abstract_command_t *)(void *)1;
    shell_abstract_status_t status =
        shell_abstract_command_parse(input, strlen(input), &result);
    shellsplit_test_alloc_reset();
    TEST("abstraction allocation failure leaves no result",
         status == SHELL_ABSTRACT_ENOMEM && result == NULL);
    shell_abstract_command_free(result);
  }

  /* Complete-command validation now accepts timing prefixes and compound
   * timing scopes. Exercise the same failure-atomic allocation boundary on
   * that path rather than only on an ordinary simple command. */
  static const char *const timed_inputs[] = {
      "time { printf %s /tmp/${VALUE}; time -p printf %s ~/nested; }",
      "time ({ printf %s /tmp/${VALUE}; })",
      "time ({(printf %s ~/nested)})",
      "time printf %s ./prefix$VALUE$(time printf child)/suffix",
      "time printf %s $VALUE`printf child`/suffix",
      "time { printf %s $VALUE<(printf child)>suffix; } >report",
      "time printf '%s\\n' \"$- $@ $* $!\"",
      "time { printf \"$HOME$(printf child) $1 $?\"; }",
      "time printf prefix$'don\\'t $literal'${NAME}",
      "time printf prefix$'literal'",
      "time printf $\\\n'abc'",
      "time printf pre$\\\n'abc'$VALUE",
      "time printf \"pre$\\\n(id)$VALUE\"",
      "time printf \"$VALUE$((1 + 2))\"",
      "time printf pre$((1))$((2))$VALUE",
      "time printf $\\\n(\\\n(1 + 2)\\\n)$VALUE",
      "time printf x${VALUE:-$((1 + 2))}*",
      "time printf >x$VALUE$((1))",
      "case x in esac >a; echo >b",
      "case x in x) case y in esac >a;; esac >b",
  };
  bool timed_atomic = true;
  for (size_t i = 0;
       timed_atomic && i < sizeof(timed_inputs) / sizeof(timed_inputs[0]);
       i++) {
    shellsplit_test_alloc_reset();
    probe = abstract_parse_command(timed_inputs[i]);
    allocations = shellsplit_test_alloc_count();
    timed_atomic = probe != NULL && allocations > 4;
    shell_abstract_command_free(probe);
    for (size_t fail_at = 1; timed_atomic && fail_at <= allocations;
         fail_at++) {
      shellsplit_test_alloc_fail_at(fail_at);
      shell_abstract_command_t *result = NULL;
      shell_abstract_status_t timed_status = shell_abstract_command_parse(
          timed_inputs[i], strlen(timed_inputs[i]), &result);
      shellsplit_test_alloc_reset();
      timed_atomic = timed_status == SHELL_ABSTRACT_ENOMEM && result == NULL;
      if (!timed_atomic)
        fprintf(stderr,
                "timed abstraction failure: source=%s fail_at=%zu "
                "status=%d\n",
                timed_inputs[i], fail_at, timed_status);
      shell_abstract_command_free(result);
    }
  }
  shellsplit_test_alloc_reset();
  TEST("Timed command abstraction allocation failures are atomic",
       timed_atomic);

  shell_netstring_buffer_t netseq = {0};
  size_t count = 0;
  shellsplit_test_alloc_reset();
  shell_process_status_t status = shell_build_type_netseq_buffer(
      input, strlen(input), NULL, &netseq, &count);
  allocations = shellsplit_test_alloc_count();
  /* Two date substitutions and three scoped printf substitutions precede the
   * enclosing echo. Keep the allocation probe on all six execution stages. */
  TEST("type-netsequence allocation probe succeeds",
       status == SHELL_PROCESS_OK && netseq.data && count == 6);
  shell_netstring_buffer_free(&netseq);

  bool atomic = true;
  for (size_t fail_at = 1; fail_at <= allocations; fail_at++) {
    netseq = (shell_netstring_buffer_t){0};
    count = SIZE_MAX;
    shellsplit_test_alloc_fail_at(fail_at);
    status = shell_build_type_netseq_buffer(input, strlen(input), NULL, &netseq,
                                            &count);
    shellsplit_test_alloc_reset();
    if (status != SHELL_PROCESS_ENOMEM || netseq.data != NULL || count != 0) {
      atomic = false;
      shell_netstring_buffer_free(&netseq);
      break;
    }
  }
  TEST("type-netsequence allocation failures are atomic", atomic);
}

static void abstract_test_fragment_payload_metadata(void) {
  static const struct {
    const char *name;
    const char *input;
    shell_abstract_type_t type;
    const char *original;
    const char *content;
  } cases[] = {
      {"empty backtick payload", "echo ``", SHELL_ABSTRACT_CS, "``", ""},
      {"one-character backtick payload", "echo `x`", SHELL_ABSTRACT_CS, "`x`",
       "x"},
      {"empty dollar substitution payload", "echo $()", SHELL_ABSTRACT_CS,
       "$()", ""},
      {"one-character dollar substitution payload", "echo $(x)",
       SHELL_ABSTRACT_CS, "$(x)", "x"},
      {"empty process input payload", "echo <()", SHELL_ABSTRACT_CS, "<()", ""},
      {"empty process output payload", "echo >()", SHELL_ABSTRACT_CS, ">()",
       ""},
      {"one-character process payload", "echo <(x)", SHELL_ABSTRACT_CS, "<(x)",
       "x"},
      {"adjacent short substitution payload", "echo pre`x`suffix",
       SHELL_ABSTRACT_CS, "`x`", "x"},
      {"variable-adjacent short substitution payload", "echo $VALUE`x`",
       SHELL_ABSTRACT_CS, "`x`", "x"},
      {"quoted composite short substitution payload", "echo \"$VALUE`x`\"",
       SHELL_ABSTRACT_CS, "`x`", "x"},
      {"quoted composite empty substitution payload", "echo \"$VALUE$()\"",
       SHELL_ABSTRACT_CS, "$()", ""},
      {"timed short substitution payload", "time -p echo `x`",
       SHELL_ABSTRACT_CS, "`x`", "x"},
      {"timed group empty substitution payload", "time { echo $(); }",
       SHELL_ABSTRACT_CS, "$()", ""},
      {"substitution payload preserves continuations", "echo $(x\\\ny)",
       SHELL_ABSTRACT_CS, "$(x\\\ny)", "x\\\ny"},
      {"continued opener empty payload", "echo $\\\n()", SHELL_ABSTRACT_CS,
       "$\\\n()", ""},
      {"empty single-quoted payload", "echo ''", SHELL_ABSTRACT_STR, "''", ""},
      {"empty double-quoted payload", "echo \"\"", SHELL_ABSTRACT_STR, "\"\"",
       ""},
      {"empty ANSI-C payload", "echo $''", SHELL_ABSTRACT_STR, "$''", ""},
      {"composite empty ANSI-C payload", "echo pre$''$VALUE",
       SHELL_ABSTRACT_STR, "$''", ""},
      {"single-quoted payload preserves continuations", "echo '\\\n'",
       SHELL_ABSTRACT_STR, "'\\\n'", "\\\n"},
      {"double-quoted payload preserves continuations", "echo \"\\\n\"",
       SHELL_ABSTRACT_STR, "\"\\\n\"", "\\\n"},
      {"empty arithmetic payload", "echo $(())", SHELL_ABSTRACT_AR, "$(())",
       ""},
      {"composite empty arithmetic payload", "echo pre$(())$VALUE",
       SHELL_ABSTRACT_AR, "$(())", ""},
      {"arithmetic payload", "echo $((1))", SHELL_ABSTRACT_AR, "$((1))", "1"},
      {"composite arithmetic payload", "echo pre$((1))$VALUE",
       SHELL_ABSTRACT_AR, "$((1))", "1"},
  };

  bool atomic = true;
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shellsplit_test_alloc_reset();
    shell_abstract_command_t *result = abstract_parse_command(cases[i].input);
    size_t allocations = shellsplit_test_alloc_count();
    const char *key = cases[i].type == SHELL_ABSTRACT_CS   ? "$CS_1"
                      : cases[i].type == SHELL_ABSTRACT_AR ? "$AR_1"
                                                           : "$STR_1";
    shell_abstract_element_t *element =
        result ? shell_abstract_command_find_element(result, key) : NULL;
    size_t start =
        (size_t)(strstr(cases[i].input, cases[i].original) - cases[i].input);
    bool valid =
        result && element && element->type == cases[i].type &&
        element->data.cmd_subst.content &&
        strcmp(element->data.cmd_subst.content, cases[i].content) == 0 &&
        strcmp(element->original, cases[i].original) == 0 &&
        element->start == start &&
        element->end == start + strlen(cases[i].original) &&
        abstract_validate_elements(cases[i].input, result);
    TEST(cases[i].name, valid);
    atomic = atomic && result != NULL;
    shell_abstract_command_free(result);

    for (size_t fail_at = 1; atomic && fail_at <= allocations; fail_at++) {
      shellsplit_test_alloc_fail_at(fail_at);
      result = NULL;
      shell_abstract_status_t status = shell_abstract_command_parse(
          cases[i].input, strlen(cases[i].input), &result);
      shellsplit_test_alloc_reset();
      atomic = status == SHELL_ABSTRACT_ENOMEM && result == NULL;
      if (!atomic)
        fprintf(stderr, "fragment payload allocation failure: %s at %zu\n",
                cases[i].name, fail_at);
      shell_abstract_command_free(result);
    }
  }
  shellsplit_test_alloc_reset();
  TEST("fragment payload allocation failures leave no partial result", atomic);
}

static void abstract_test_classification_matrix(void) {
  printf("\n=== Raw Token Classification Matrix ===\n");

  static const struct {
    const char *text;
    shell_token_type_t expected;
  } cases[] = {{"", SHELL_TOKEN_END},
               {"$HOME", SHELL_TOKEN_VARIABLE},
               {"${HOME}", SHELL_TOKEN_VARIABLE},
               {"$1", SHELL_TOKEN_SPECIAL_VAR},
               {"$10", SHELL_TOKEN_ARGUMENT},
               {"${10}", SHELL_TOKEN_SPECIAL_VAR},
               {"$?", SHELL_TOKEN_SPECIAL_VAR},
               {"$$", SHELL_TOKEN_SPECIAL_VAR},
               {"$#", SHELL_TOKEN_SPECIAL_VAR},
               {"$!", SHELL_TOKEN_SPECIAL_VAR},
               {"$@", SHELL_TOKEN_SPECIAL_VAR},
               {"$*", SHELL_TOKEN_SPECIAL_VAR},
               {"$-", SHELL_TOKEN_SPECIAL_VAR},
               {"$!x", SHELL_TOKEN_ARGUMENT},
               {"$@x", SHELL_TOKEN_ARGUMENT},
               {"$*x", SHELL_TOKEN_ARGUMENT},
               {"$", SHELL_TOKEN_ARGUMENT},
               {"${", SHELL_TOKEN_ARGUMENT},
               {"${%word}", SHELL_TOKEN_ARGUMENT},
               {"${!}", SHELL_TOKEN_SPECIAL_VAR},
               {"${#?}", SHELL_TOKEN_SPECIAL_VAR},
               {"${!1}", SHELL_TOKEN_SPECIAL_VAR},
               {"$()", SHELL_TOKEN_SUBSHELL},
               {"$(x)", SHELL_TOKEN_SUBSHELL},
               {"$(date)", SHELL_TOKEN_SUBSHELL},
               {"``", SHELL_TOKEN_SUBSHELL},
               {"`x`", SHELL_TOKEN_SUBSHELL},
               {"`date`", SHELL_TOKEN_SUBSHELL},
               {"`", SHELL_TOKEN_ARGUMENT},
               {"$(", SHELL_TOKEN_ARGUMENT},
               {"$((1+2))", SHELL_TOKEN_ARITHMETIC},
               {"*.txt", SHELL_TOKEN_GLOB},
               {"--foo*", SHELL_TOKEN_GLOB},
               {"-x?", SHELL_TOKEN_GLOB},
               {"--[ab]", SHELL_TOKEN_GLOB},
               {"-@(left|right)", SHELL_TOKEN_GLOB},
               {"--foo\\*", SHELL_TOKEN_ARGUMENT},
               {"\"-x?\"", SHELL_TOKEN_ARGUMENT},
               {"--dir/*.txt", SHELL_TOKEN_ARGUMENT},
               {"/tmp/*.txt", SHELL_TOKEN_ARGUMENT},
               {"dir/*.txt", SHELL_TOKEN_ARGUMENT},
               {"/etc/passwd", SHELL_TOKEN_ARGUMENT},
               {"./local", SHELL_TOKEN_ARGUMENT},
               {"../parent", SHELL_TOKEN_ARGUMENT},
               {".", SHELL_TOKEN_ARGUMENT},
               {"..", SHELL_TOKEN_ARGUMENT},
               {"dir/file", SHELL_TOKEN_ARGUMENT},
               {"~", SHELL_TOKEN_ARGUMENT},
               {"~user", SHELL_TOKEN_ARGUMENT},
               {"~9", SHELL_TOKEN_ARGUMENT},
               {"-x", SHELL_TOKEN_ARGUMENT},
               {"-1", SHELL_TOKEN_ARGUMENT},
               {"--long", SHELL_TOKEN_ARGUMENT},
               {"---", SHELL_TOKEN_ARGUMENT},
               {"\"text\"", SHELL_TOKEN_ARGUMENT},
               {"plain", SHELL_TOKEN_ARGUMENT}};

  bool valid = shell_classify_raw_token("", 0) == SHELL_TOKEN_END;
  for (size_t i = 0; valid && i < sizeof(cases) / sizeof(cases[0]); i++)
    valid = shell_classify_raw_token(cases[i].text, strlen(cases[i].text)) ==
            cases[i].expected;
  TEST("all public raw-token classifications", valid);
}

static void abstract_test_path_and_name_matrices(void) {
  printf("\n=== Path and Name Matrices ===\n");

  static const struct {
    const char *path;
    shell_path_category_t category;
  } paths[] = {{"/", SHELL_PATH_ROOT},
               {"//", SHELL_PATH_ROOT},
               {"///etc/passwd", SHELL_PATH_ETC},
               {"//tmp", SHELL_PATH_TMP},
               {"/etc/passwd", SHELL_PATH_ETC},
               {"/var/log", SHELL_PATH_VAR},
               {"/usr/bin", SHELL_PATH_USR},
               {"/home/user", SHELL_PATH_HOME},
               {"/root", SHELL_PATH_HOME},
               {"/tmp/file", SHELL_PATH_TMP},
               {"/proc/self", SHELL_PATH_PROC},
               {"/sys/kernel", SHELL_PATH_SYS},
               {"/dev/null", SHELL_PATH_DEV},
               {"/opt/app", SHELL_PATH_OPT},
               {"/srv/data", SHELL_PATH_SRV},
               {"/run/service", SHELL_PATH_RUN},
               {"/sysroot/etc", SHELL_PATH_SYSROOT},
               {"/boot/vmlinuz", SHELL_PATH_BOOT},
               {"/mnt/disk", SHELL_PATH_MNT},
               {"/media/disk", SHELL_PATH_MEDIA},
               {"/.snapshots/1", SHELL_PATH_SNAPSHOT},
               {"/etcetera", SHELL_PATH_OTHER},
               {"/runway", SHELL_PATH_OTHER},
               {"/snapshots/1", SHELL_PATH_OTHER},
               {"/unknown", SHELL_PATH_OTHER},
               {"relative", SHELL_PATH_OTHER},
               {"", SHELL_PATH_OTHER},
               {"", SHELL_PATH_OTHER}};
  static const char *abstract_names[] = {"EV", "PV", "SV", "AP",  "RP", "HP",
                                         "GB", "CS", "AR", "STR", "RD"};
  static const char *path_names[] = {
      "ROOT",    "ETC",  "VAR", "USR",   "HOME",     "TMP",
      "PROC",    "SYS",  "DEV", "OPT",   "SRV",      "RUN",
      "SYSROOT", "BOOT", "MNT", "MEDIA", "SNAPSHOT", "OTHER"};

  bool valid = true;
  for (size_t i = 0; valid && i < sizeof(paths) / sizeof(paths[0]); i++)
    valid = shell_path_category_from_path(paths[i].path) == paths[i].category;
  TEST("all path categories and boundary forms", valid);

  valid = true;
  for (size_t i = 0;
       valid && i < sizeof(abstract_names) / sizeof(abstract_names[0]); i++)
    valid = strcmp(shell_abstract_type_name((shell_abstract_type_t)i),
                   abstract_names[i]) == 0;
  valid = valid && strcmp(shell_abstract_type_name((shell_abstract_type_t)-1),
                          "UNKNOWN") == 0;
  TEST("all abstract type names", valid);

  valid = true;
  for (size_t i = 0; valid && i < sizeof(path_names) / sizeof(path_names[0]);
       i++)
    valid = strcmp(shell_path_category_name((shell_path_category_t)i),
                   path_names[i]) == 0;
  valid = valid && strcmp(shell_path_category_name((shell_path_category_t)-1),
                          "UNKNOWN") == 0;
  TEST("all path category names", valid);
}

static void abstract_test_runtime_expansion(void) {
  printf("\n=== Runtime Expansion Matrix ===\n");

  const char *environment[] = {"HOME=/home/testuser", "USER=testuser", NULL};
  shell_runtime_context_t context = {
      .env = environment, .cwd = "/home/testuser", .resolve_symlinks = false};
  static const struct {
    const char *input;
    const char *key;
    const char *expected;
    const char *cwd;
  } cases[] = {{"echo $USER", "$EV_1", "testuser", NULL},
               {"echo \"$USER\"", "$EV_1", "testuser", NULL},
               {"echo $HOME", "$EV_1", "/home/testuser", NULL},
               {"ls ~/documents", "$HP_1", "/home/testuser/documents", NULL},
               {"ls ~", "$HP_1", "/home/testuser", NULL},
               {"cat /etc/passwd", "$AP_1", "/etc/passwd", NULL},
               {"cat ./file", "$RP_1", "/tmp/./file", "/tmp/"},
               {"echo $MISSING", "$EV_1", NULL, NULL},
               {"echo \"prefix $USER\"", "$EV_1", "testuser", NULL},
               {"echo \"literal\"", "$STR_1", NULL, NULL},
               {"echo \"${USER}\"", "$EV_1", "testuser", NULL},
               {"echo \"${USER:-safe}\"", "$EV_1", NULL, NULL},
               {"echo \"${MISSING:-safe}\"", "$EV_1", NULL, NULL},
               {"echo \"${USER:+other}\"", "$EV_1", NULL, NULL},
               {"echo \"${#USER}\"", "$EV_1", NULL, NULL},
               {"echo \"${!USER}\"", "$EV_1", NULL, NULL},
               {"echo \"${USER:1:2}\"", "$EV_1", NULL, NULL},
               {"echo \"${USER#test}\"", "$EV_1", NULL, NULL},
               {"echo \"${USER[0]}\"", "$EV_1", NULL, NULL},
               {"echo \\/etc/passwd", "$AP_1", "/etc/passwd", NULL},
               {"echo \"\"/etc/passwd", "$AP_1", "/etc/passwd", NULL},
               {"echo /tmp/hello\\ world", "$AP_1", "/tmp/hello world", NULL},
               {"echo ./a\\ b", "$RP_1", "/tmp/./a b", "/tmp/"},
               {"echo \\~/note", "$RP_1", "/tmp/~/note", "/tmp/"},
               {"echo ~", "$HP_1", "/home/testuser", NULL},
               {"echo ~/note", "$HP_1", "/home/testuser/note", NULL},
               {"echo ~root", "$HP_1", NULL, NULL},
               {"echo ~root/note", "$HP_1", NULL, NULL},
               {"echo ~nosuchuser", "$HP_1", NULL, NULL}};

  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_abstract_command_t *result = abstract_parse_command(cases[i].input);
    bool valid = result != NULL;
    shell_abstract_element_t *element =
        valid ? shell_abstract_command_find_element(result, cases[i].key)
              : NULL;
    context.cwd = cases[i].cwd ? (char *)cases[i].cwd : "/home/testuser";
    char *expanded =
        element ? shell_abstract_element_expand(element, &context) : NULL;
    valid = cases[i].expected
                ? expanded && strcmp(expanded, cases[i].expected) == 0
                : expanded == NULL;
    TEST(cases[i].input, valid);
    free(expanded);
    shell_abstract_command_free(result);
  }

  context.cwd = "/home/testuser";

  context.resolve_symlinks = true;
  shell_abstract_command_t *path_result =
      abstract_parse_command("cat /tmp/../tmp");
  bool valid = path_result != NULL;
  shell_abstract_element_t *path =
      valid ? shell_abstract_command_find_element(path_result, "$AP_1") : NULL;
  char *resolved = path ? shell_abstract_element_expand(path, &context) : NULL;
  valid = valid && resolved && strcmp(resolved, "/tmp") == 0;
  TEST("path expansion optionally resolves canonical paths", valid);
  free(resolved);
  shell_abstract_command_free(path_result);
  context.resolve_symlinks = false;

  shell_abstract_command_t *result = abstract_parse_command("echo $USER $HOME");
  valid = result && shell_abstract_command_expand(result, &context);
  shell_abstract_element_t *user =
      valid ? shell_abstract_command_find_element(result, "$EV_1") : NULL;
  shell_abstract_element_t *home =
      valid ? shell_abstract_command_find_element(result, "$EV_2") : NULL;
  valid = valid && user && user->expanded && home && home->expanded &&
          strcmp(user->expanded, "testuser") == 0 &&
          strcmp(home->expanded, "/home/testuser") == 0;
  TEST("expand all elements stores every result", valid);

  const char *empty_environment[] = {NULL};
  context.env = empty_environment;
  valid = !shell_abstract_command_expand(result, &context) && user && home &&
          user->expanded == NULL && home->expanded == NULL;
  TEST("re-expansion clears stale values and reports unresolved", valid);
  shell_abstract_command_free(result);

  /* Elements without a runtime value do not make expansion incomplete. */
  context.env = environment;
  result = abstract_parse_command("echo \"literal\" *.txt $USER $(true)");
  valid = result && shell_abstract_command_expand(result, &context);
  user = valid ? shell_abstract_command_find_element(result, "$EV_1") : NULL;
  valid = valid && user && user->expanded &&
          strcmp(user->expanded, "testuser") == 0;
  for (size_t i = 0; valid && i < result->element_count; i++)
    valid = result->elements[i] == user || !result->elements[i]->expanded;
  TEST("expansion ignores elements without runtime values", valid);
  shell_abstract_command_free(result);

  /* One unresolved element reports false but keeps the resolved ones. */
  result = abstract_parse_command("echo $USER $MISSING \"${HOME:-x}\"");
  valid = result && !shell_abstract_command_expand(result, &context);
  user = valid ? shell_abstract_command_find_element(result, "$EV_1") : NULL;
  shell_abstract_element_t *missing =
      valid ? shell_abstract_command_find_element(result, "$EV_2") : NULL;
  shell_abstract_element_t *operator =
      valid ? shell_abstract_command_find_element(result, "$EV_3") : NULL;
  valid = valid && user && user->expanded &&
          strcmp(user->expanded, "testuser") == 0 && missing &&
          !missing->expanded && operator && !operator->expanded;
  TEST("partial expansion keeps resolved values", valid);
  shell_abstract_command_free(result);

  /* Classification follows the decoded value of the word. */
  static const struct {
    const char *input;
    const char *key;
    bool absolute;
    bool relative;
  } paths[] = {{"echo \\/etc/passwd", "$AP_1", true, false},
               {"echo \"\"/etc/passwd", "$AP_1", true, false},
               {"echo /tmp/hello\\ world", "$AP_1", true, false},
               {"echo \\~/note", "$RP_1", false, true}};
  for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
    result = abstract_parse_command(paths[i].input);
    shell_abstract_element_t *path =
        result ? shell_abstract_command_find_element(result, paths[i].key)
               : NULL;
    valid = path && result->has_abs_paths == paths[i].absolute &&
            result->has_rel_paths == paths[i].relative;
    TEST(paths[i].input, valid);
    shell_abstract_command_free(result);
  }
}

typedef struct {
  const char *name;
  const char *value;
  unsigned calls;
} abstract_parameter_fixture_t;

static bool abstract_fixture_parameter(shell_abstract_type_t type,
                                       const char *name, void *context,
                                       const char **value,
                                       size_t *value_length) {
  abstract_parameter_fixture_t *fixture = context;
  fixture->calls++;
  if ((type != SHELL_ABSTRACT_PV && type != SHELL_ABSTRACT_SV) ||
      strcmp(name, fixture->name) != 0)
    return false;
  *value = fixture->value;
  *value_length = strlen(fixture->value);
  return true;
}

/* A true result with a zero count leaves `*value` unused: the callback need
 * not set it. */
static bool abstract_unused_value_parameter(shell_abstract_type_t type,
                                            const char *name, void *context,
                                            const char **value,
                                            size_t *value_length) {
  (void)type;
  (void)name;
  (void)context;
  (void)value;
  *value_length = 0;
  return true;
}

static char *abstract_expand_first(const char *input, const char *key,
                                   const shell_runtime_context_t *context) {
  shell_abstract_command_t *result = abstract_parse_command(input);
  shell_abstract_element_t *element =
      result ? shell_abstract_command_find_element(result, key) : NULL;
  char *expanded =
      element ? shell_abstract_element_expand(element, context) : NULL;
  shell_abstract_command_free(result);
  return expanded;
}

/* Bash never reads `$1` or `$?` from the environment, so entries with those
 * names must not resolve them; only the caller's callback can. */
static void abstract_test_parameters_are_not_environment(void) {
  printf("\n=== Positional And Special Parameters ===\n");
  const char *environment[] = {"1=spoof", "?=spoof",       "10=spoof",
                               "@=spoof", "USER=testuser", NULL};
  static const struct {
    const char *input;
    const char *key;
  } cases[] = {{"echo $1", "$PV_1"},
               {"echo ${1}", "$PV_1"},
               {"echo ${10}", "$PV_1"},
               {"echo $?", "$SV_1"},
               {"echo ${?}", "$SV_1"}};
  shell_runtime_context_t no_callback = {
      .env = environment, .cwd = "/tmp", .resolve_symlinks = false};
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_abstract_command_t *result = abstract_parse_command(cases[i].input);
    shell_abstract_element_t *element =
        result ? shell_abstract_command_find_element(result, cases[i].key)
               : NULL;
    char *expanded =
        element ? shell_abstract_element_expand(element, &no_callback) : NULL;
    TEST(cases[i].input, element != NULL && expanded == NULL);
    free(expanded);
    shell_abstract_command_free(result);
  }

  abstract_parameter_fixture_t fixture = {"1", "actual", 0};
  shell_runtime_context_t with_callback = {.env = environment,
                                           .cwd = "/tmp",
                                           .resolve_symlinks = false,
                                           .parameters =
                                               abstract_fixture_parameter,
                                           .parameters_context = &fixture};
  char *positional = abstract_expand_first("echo $1", "$PV_1", &with_callback);
  TEST("callback supplies a positional parameter",
       positional && strcmp(positional, "actual") == 0 && fixture.calls == 1);
  free(positional);
  positional = abstract_expand_first("echo ${1}", "$PV_1", &with_callback);
  TEST("braced positional parameter uses the callback",
       positional && strcmp(positional, "actual") == 0);
  free(positional);

  fixture = (abstract_parameter_fixture_t){"?", "0", 0};
  char *status = abstract_expand_first("echo $?", "$SV_1", &with_callback);
  TEST("callback supplies a special parameter",
       status && strcmp(status, "0") == 0);
  free(status);

  fixture = (abstract_parameter_fixture_t){"1", "", 0};
  char *empty = abstract_expand_first("echo $1", "$PV_1", &with_callback);
  TEST("an empty callback value resolves to an empty string",
       empty && empty[0] == '\0');
  free(empty);

  shell_runtime_context_t unused_value = with_callback;
  unused_value.parameters = abstract_unused_value_parameter;
  char *unset_pointer =
      abstract_expand_first("echo $1", "$PV_1", &unused_value);
  TEST("a zero count does not read the value pointer",
       unset_pointer && unset_pointer[0] == '\0');
  free(unset_pointer);

  fixture = (abstract_parameter_fixture_t){"2", "other", 0};
  char *unknown = abstract_expand_first("echo $1", "$PV_1", &with_callback);
  TEST("a callback that declines leaves the parameter unresolved",
       unknown == NULL && fixture.calls == 1);
  free(unknown);

  /* The callback is for parameters only, and operators stay unresolved. */
  fixture = (abstract_parameter_fixture_t){"1", "actual", 0};
  char *variable = abstract_expand_first("echo $USER", "$EV_1", &with_callback);
  TEST("named variables ignore the callback",
       variable && strcmp(variable, "testuser") == 0 && fixture.calls == 0);
  free(variable);
  char *operator =
      abstract_expand_first("echo ${1:-x}", "$PV_1", &with_callback);
  TEST("a parameter operator never reaches the callback",
       operator == NULL && fixture.calls == 0);
  free(operator);
}

/* Active glob syntax takes precedence over option spelling in the anomaly type
 * signature, as in shell_classify_raw_token(): a word is OPT only when it is an
 * ordinary option-shaped word. Quoted and escaped glob punctuation is literal.
 */
static void abstract_test_type_sequence_hyphen_globs(void) {
  printf("\n=== Type Sequence Hyphen Globs ===\n");
  static const struct {
    const char *command;
    const char *expected;
  } cases[] = {
      {"ls *.txt", "10:2:ls,2:GB,,"},
      {"ls -*.txt", "10:2:ls,2:GB,,"},
      {"ls -[ab].txt", "10:2:ls,2:GB,,"},
      {"ls --*", "10:2:ls,2:GB,,"},
      {"ls -?", "10:2:ls,2:GB,,"},
      {"ls -@(a|b)", "10:2:ls,2:GB,,"},
      {"ls -!(a)", "10:2:ls,2:GB,,"},
      {"ls -a*\"b\"", "10:2:ls,2:GB,,"},
      {"ls -\"a\"*", "10:2:ls,2:GB,,"},
      {"ls -- -*.c", "16:2:ls,3:OPT,2:GB,,"},
      {"ls -${X:-*}", "10:2:ls,2:GB,,"},
      {"ls --${1:+?}", "10:2:ls,2:GB,,"},
      {"ls -${X#*}", "11:2:ls,3:OPT,,"},
      {"ls -x", "11:2:ls,3:OPT,,"},
      {"ls --long", "11:2:ls,3:OPT,,"},
      {"ls -1", "11:2:ls,3:OPT,,"},
      {"ls -[a", "11:2:ls,3:OPT,,"},
      {"ls -\\*.txt", "11:2:ls,3:OPT,,"},
      {"ls -\\[ab].txt", "11:2:ls,3:OPT,,"},
      {"ls '-*.txt'", "11:2:ls,3:STR,,"},
      {"ls \"-*.txt\"", "11:2:ls,3:STR,,"},
      {"ls -", "11:2:ls,3:STR,,"},
      {"ls -\"\"", "11:2:ls,3:STR,,"},
      {"ls -''", "11:2:ls,3:STR,,"},
      {"ls -<()", "11:2:ls,3:STR,,"},
      {"ls -$'\\0'", "11:2:ls,3:STR,,"},
      {"ls -\"x\"", "11:2:ls,3:OPT,,"},
      {"declare x=*", "16:7:declare,3:STR,,"},
      {"declare x=@(a|b)", "16:7:declare,3:STR,,"},
      {"declare >/dev/null x=*", "16:7:declare,3:STR,,"},
      {"echo x=*", "12:4:echo,2:GB,,"},
  };
  bool valid = true;
  for (size_t i = 0; valid && i < sizeof(cases) / sizeof(cases[0]); i++) {
    size_t length = strlen(cases[i].command);
    size_t expected = strlen(cases[i].expected);
    size_t count = 0, anomaly_count = 0;
    shell_netstring_buffer_t direct = {0}, command = {0}, type = {0};
    valid =
        shell_build_type_netseq_buffer(cases[i].command, length, NULL, &direct,
                                       &count) == SHELL_PROCESS_OK &&
        shell_build_anomaly_netseqs_buffer(cases[i].command, length, NULL,
                                           &command, &type, &anomaly_count) ==
            SHELL_PROCESS_OK &&
        direct.length == expected && type.length == expected &&
        memcmp(direct.data, cases[i].expected, expected) == 0 &&
        memcmp(type.data, cases[i].expected, expected) == 0;
    if (!valid)
      fprintf(stderr, "type signature mismatch: %s\n", cases[i].command);
    shell_netstring_buffer_free(&direct);
    shell_netstring_buffer_free(&command);
    shell_netstring_buffer_free(&type);
  }
  TEST("hyphen-prefixed active globs keep the glob type in signatures", valid);
}

static int run_abstract(int argc, char **argv) {
  (void)argc;
  (void)argv;
  printf("=== Shell Abstraction Tests ===\n");

  abstract_test_abstraction_matrix();
  abstract_test_case_structural_features();
  abstract_test_final_backslash_redirect_operand();
  abstract_test_compound_variable_quote_boundaries();
  abstract_test_parameter_expansion_metadata();
  abstract_test_empty_case_display();
  abstract_test_abstraction_allocation_failures();
  abstract_test_fragment_payload_metadata();
  abstract_test_classification_matrix();
  abstract_test_path_and_name_matrices();
  abstract_test_runtime_expansion();
  abstract_test_parameters_are_not_environment();
  abstract_test_type_sequence_hyphen_globs();

  printf("\n=== Summary ===\n");
  printf("Passed: %d\nFailed: %d\nTotal:  %d\n", abstract_passed,
         abstract_failed, abstract_passed + abstract_failed);
  return abstract_failed > 0 ? 1 : 0;
}
#undef TEST
#endif

/* --- expand (from expand_test.c) --- */
#define CHECK(condition)                                                       \
  do {                                                                         \
    if (!(condition)) {                                                        \
      fprintf(stderr, "failed: %s at %d\n", #condition, __LINE__);             \
      exit(EXIT_FAILURE);                                                      \
    }                                                                          \
  } while (0)

typedef struct {
  const char *source;
  const char *payload;
  size_t payload_length;
  shell_expand_status_t status;
  size_t calls, arguments, redirects, files;
  bool seen[256];
  bool expect_absolute_cwd;
} expand_fixture_t;

static shell_expand_status_t
expand_expand_word(const shell_expand_word_request_t *request,
                   const char **netargv, size_t *length, void *context) {
  expand_fixture_t *fixture = context;
  CHECK(request->source == fixture->source);
  CHECK(request->source_length == strlen(fixture->source));
  CHECK(request->word_offset < request->source_length &&
        request->word_length <= request->source_length - request->word_offset);
  CHECK(request->owner_offset <= request->word_offset &&
        request->owner_length <=
            request->source_length - request->owner_offset);
  CHECK(request->word_offset < sizeof(fixture->seen));
  CHECK(!fixture->seen[request->word_offset]);
  fixture->seen[request->word_offset] = true;
  fixture->calls++;
  fixture->arguments += request->purpose == SHELL_EXPAND_WORD_ARGUMENT;
  fixture->redirects += request->purpose == SHELL_EXPAND_WORD_REDIRECT_PATH;
  fixture->files +=
      request->purpose == SHELL_EXPAND_WORD_FILE_SUBSTITUTION_PATH;
  if (fixture->expect_absolute_cwd)
    CHECK(request->cwd_known && request->cwd_absolute &&
          strcmp(request->cwd, "/workspace") == 0);
  *netargv = fixture->payload;
  *length = fixture->payload_length;
  return fixture->status;
}

static bool expand_equal_span(const char *left, size_t left_length,
                              const char *right, size_t right_length) {
  return left_length == right_length &&
         (left_length == 0 || memcmp(left, right, left_length) == 0);
}

static void
expand_check_unresolved_equivalence(const shell_dep_graph_t *plain,
                                    const shell_dep_graph_t *resolved) {
  CHECK(plain->node_count == resolved->node_count &&
        plain->edge_count == resolved->edge_count);
  CHECK(expand_equal_span(plain->cwd_buf.data, plain->cwd_buf.len,
                          resolved->cwd_buf.data, resolved->cwd_buf.len));
  for (uint32_t i = 0; i < plain->node_count; i++) {
    const shell_dep_node_t *a = &plain->nodes[i], *b = &resolved->nodes[i];
    CHECK(a->type == b->type);
    if (a->type == SHELL_NODE_CMD) {
      CHECK(a->cmd.token_count == b->cmd.token_count &&
            a->cmd.effective_command_known == b->cmd.effective_command_known &&
            a->cmd.effective_command_token == b->cmd.effective_command_token &&
            a->cmd.effective_command_wrapper ==
                b->cmd.effective_command_wrapper &&
            a->cmd.cwd_offset == b->cmd.cwd_offset &&
            a->cmd.cwd_known == b->cmd.cwd_known &&
            a->cmd.cwd_absolute == b->cmd.cwd_absolute &&
            a->cmd.group_depth == b->cmd.group_depth &&
            a->cmd.group_kinds == b->cmd.group_kinds &&
            a->cmd.backgrounded == b->cmd.backgrounded &&
            a->cmd.pipeline_negation_count == b->cmd.pipeline_negation_count &&
            a->cmd.pipeline_negated == b->cmd.pipeline_negated &&
            a->cmd.pipeline_time_mode == b->cmd.pipeline_time_mode &&
            a->cmd.pipeline_time_id == b->cmd.pipeline_time_id &&
            a->cmd.pipe_stdin_source == b->cmd.pipe_stdin_source &&
            a->cmd.pipe_stdin_target == b->cmd.pipe_stdin_target &&
            a->cmd.pipe_stdout_source == b->cmd.pipe_stdout_source &&
            a->cmd.pipe_stdout_target == b->cmd.pipe_stdout_target);
      for (uint32_t j = 0; j < a->cmd.token_count; j++)
        CHECK(expand_equal_span(a->cmd.tokens[j], a->cmd.token_lens[j],
                                b->cmd.tokens[j], b->cmd.token_lens[j]));
    } else if (a->type == SHELL_NODE_DOC) {
      CHECK(a->doc.kind == b->doc.kind && a->doc.flags == b->doc.flags &&
            a->doc.cwd_offset == b->doc.cwd_offset &&
            a->doc.cwd_known == b->doc.cwd_known &&
            a->doc.cwd_absolute == b->doc.cwd_absolute);
      CHECK(expand_equal_span(a->doc.path, a->doc.path_len, b->doc.path,
                              b->doc.path_len));
      CHECK(expand_equal_span(a->doc.name, a->doc.name_len, b->doc.name,
                              b->doc.name_len));
      CHECK(expand_equal_span(a->doc.value, a->doc.value_len, b->doc.value,
                              b->doc.value_len));
    } else if (a->type == SHELL_NODE_GROUP) {
      CHECK(expand_equal_span(a->group.start, a->group.length, b->group.start,
                              b->group.length));
      CHECK(a->group.parent == b->group.parent &&
            a->group.kind == b->group.kind &&
            a->group.pipeline_negation_count ==
                b->group.pipeline_negation_count &&
            a->group.pipeline_negated == b->group.pipeline_negated &&
            a->group.pipeline_time_mode == b->group.pipeline_time_mode &&
            a->group.pipeline_time_id == b->group.pipeline_time_id);
    }
  }
  for (uint32_t i = 0; i < plain->edge_count; i++) {
    const shell_dep_edge_t *a = &plain->edges[i], *b = &resolved->edges[i];
    CHECK(a->from == b->from && a->to == b->to && a->type == b->type &&
          a->dir == b->dir && a->flags == b->flags &&
          a->source_fd == b->source_fd && a->target_fd == b->target_fd);
    CHECK(expand_equal_span(a->source_fd_name, a->source_fd_name_len,
                            b->source_fd_name, b->source_fd_name_len));
    CHECK(expand_equal_span(a->target_fd_name, a->target_fd_name_len,
                            b->target_fd_name, b->target_fd_name_len));
  }
}

/* graph and plain are distinct fixture-owned outputs. limits borrows writable
 * workspace shared by their sequential graph builds. */
static SHELL_NONNULL(1, 2, 3) void test_nested_and_conditional_resolution(
    shell_dep_limits_t *limits, shell_dep_graph_t *graph,
    shell_dep_graph_t *plain) {
  static const struct {
    const char *source;
    size_t arguments, redirects, files;
    size_t unresolved;
    bool substitution;
  } cases[] = {
      {"false && cat <\"$IN\"", 0, 0, 0, 0, false},
      {"true || cat <\"$IN\"", 0, 0, 0, 0, false},
      {"maybe && cat <\"$IN\"", 0, 1, 0, 1, false},
      {"echo \"$(cat <\"$IN\")\"", 1, 1, 0, 1, true},
      {"{ { cat; }; } <\"$IN\"", 0, 1, 0, 1, false},
      {"cat $(<\"$IN\") | cat", 1, 0, 1, 1, true},
      {"cat < <(cat <\"$IN\")", 0, 1, 0, 1, true},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    uint8_t unresolved[SHELL_DEP_MAX_NODES];
    for (unsigned mode = 0; mode < 3; mode++) {
      expand_fixture_t fixture = {.source = source,
                                  .payload = "9:/tmp/path,",
                                  .payload_length = 12,
                                  .status = mode == 2
                                                ? SHELL_EXPAND_RESOLVED
                                                : SHELL_EXPAND_UNRESOLVED};
      memset(unresolved, 0xff, sizeof(unresolved));
      shell_dep_error_t error = shell_dep_graph_parse_resolved(
          source, length, NULL, limits, graph, mode ? expand_expand_word : NULL,
          &fixture, unresolved);
      CHECK(error == SHELL_DEP_OK);
      CHECK(shellsplit_test_depgraph_invariants(source, length, error, graph,
                                                limits));
      CHECK(fixture.arguments == (mode ? cases[i].arguments : 0) &&
            fixture.redirects == (mode ? cases[i].redirects : 0) &&
            fixture.files == (mode ? cases[i].files : 0));
      size_t flags = 0;
      bool substitution = false, borrowed = false;
      for (uint32_t node = 0; node < SHELL_DEP_MAX_NODES; node++) {
        CHECK(unresolved[node] <= 1);
        if (node >= graph->node_count)
          CHECK(unresolved[node] == 0);
        flags += unresolved[node];
        if (node < graph->node_count &&
            graph->nodes[node].type == SHELL_NODE_DOC &&
            (graph->nodes[node].doc.flags & SHELL_DEP_DOC_FLAG_RESOLVED_PATH)) {
          CHECK(graph->nodes[node].doc.value == fixture.payload + 2 &&
                graph->nodes[node].doc.value_len == 9);
          borrowed = true;
        }
      }
      CHECK(flags == (mode == 2 ? 0 : cases[i].unresolved));
      CHECK(borrowed == (mode == 2 && (cases[i].redirects || cases[i].files)));
      for (uint32_t edge = 0; edge < graph->edge_count; edge++)
        substitution |= graph->edges[edge].type == SHELL_EDGE_SUBST;
      CHECK(substitution == cases[i].substitution);
      if (mode < 2) {
        CHECK(shell_dep_graph_parse(source, length, NULL, limits, plain) ==
              SHELL_DEP_OK);
        expand_check_unresolved_equivalence(plain, graph);
      }
    }
  }
}

/* A valid scalar arithmetic resolution can exhaust work during validation
 * of the callback payload itself. That is a parser resource failure, not a
 * malformed callback result. Sweep all budgets through successful completion.
 */
static void test_arithmetic_resolution_work_limit(shell_dep_limits_t *limits,
                                                  shell_dep_graph_t *graph) {
  const char source[] = "[[ $x -eq 1 ]]";
  const size_t length = sizeof(source) - 1;
  uint8_t unresolved[SHELL_DEP_MAX_NODES];
  bool completed = false, callback_exhausted = false;
  for (size_t budget = 0; budget < 10000; ++budget) {
    expand_fixture_t fixture = {.source = source,
                                .payload = "1:1,",
                                .payload_length = 4,
                                .status = SHELL_EXPAND_RESOLVED};
    memset(unresolved, 0xff, sizeof(unresolved));
    shell_source_work_begin(length);
    shell_source_work_limit(budget);
    shell_dep_error_t error = shell_dep_graph_parse_resolved(
        source, length, NULL, limits, graph, expand_expand_word, &fixture,
        unresolved);
    bool exhausted = shell_source_work_exhausted();
    shell_source_work_end();
    if (!exhausted) {
      CHECK(error == SHELL_DEP_OK && fixture.calls == 1);
      CHECK(shell_dep_graph_validate(graph).valid);
      completed = true;
      break;
    }
    callback_exhausted |= fixture.calls != 0;
    CHECK(error == SHELL_DEP_ETRUNC);
    CHECK(graph->status ==
          (SHELL_DEP_STATUS_TRUNCATED | SHELL_DEP_STATUS_WORK_LIMIT));
    CHECK(graph->node_count == 0 && graph->edge_count == 0 &&
          graph->cwd_buf.len == 0 && graph->scalar_assignment_count == 0 &&
          graph->scalar_assignments == NULL);
    for (size_t node = 0; node < sizeof(unresolved); ++node)
      CHECK(unresolved[node] == 0);
  }
  CHECK(completed && callback_exhausted);
  expand_fixture_t malformed = {.source = source,
                                .payload = "1:+,",
                                .payload_length = 4,
                                .status = SHELL_EXPAND_RESOLVED};
  CHECK(shell_dep_graph_parse_resolved(source, length, NULL, limits, graph,
                                       expand_expand_word, &malformed,
                                       unresolved) == SHELL_DEP_EEXPAND);
  CHECK(malformed.calls == 1 && graph->node_count == 0 &&
        graph->edge_count == 0);
}

static int run_expand(int argc, char **argv) {
  (void)argc;
  (void)argv;
  shellsplit_graph_fixture_t graph_fixture;
  CHECK(shellsplit_graph_fixture_init(&graph_fixture,
                                      SHELLSPLIT_FIXTURE_RESOLVED, 256, 2,
                                      false, shell_dep_workspace_alignment()));
  shell_dep_limits_t limits = graph_fixture.limits;
  void *workspace = graph_fixture.workspace;
  shell_dep_graph_t *graph = graph_fixture.graph[0];
  size_t required;
  CHECK(shell_dep_resolved_workspace_size(256, NULL, &required));
  limits.workspace_size = required;
  test_nested_and_conditional_resolution(&limits, graph,
                                         graph_fixture.graph[1]);
  test_arithmetic_resolution_work_limit(&limits, graph);
  uint8_t unresolved[SHELL_DEP_MAX_NODES];
  static const struct {
    const char *source;
    size_t arguments, redirects, files;
    bool absolute_cwd;
  } cases[] = {
      {"echo \"$V\"", 1, 0, 0, false},
      {"cd /workspace && { echo \"$V\"; } >\"$OUT\"", 1, 1, 0, true},
      {"cat $(<\"$IN\")", 1, 0, 1, false},
      {"exec \"$V\"", 0, 0, 0, false},
      {"cd \"$V\"", 0, 0, 0, false},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    expand_fixture_t fixture = {.source = cases[i].source,
                                .payload = "15:/tmp/value file,",
                                .payload_length = 19,
                                .status = SHELL_EXPAND_RESOLVED,
                                .expect_absolute_cwd = cases[i].absolute_cwd};
    CHECK(shell_dep_graph_parse_resolved(
              fixture.source, strlen(fixture.source), NULL, &limits, graph,
              expand_expand_word, &fixture, unresolved) == SHELL_DEP_OK);
    CHECK(fixture.arguments == cases[i].arguments &&
          fixture.redirects == cases[i].redirects &&
          fixture.files == cases[i].files);
    CHECK(shell_dep_graph_validate(graph).valid);
    for (size_t node = 0; node < SHELL_DEP_MAX_NODES; node++)
      CHECK(unresolved[node] == 0);
    if (cases[i].redirects || cases[i].files) {
      bool borrowed_path = false;
      for (uint32_t node = 0; node < graph->node_count; node++)
        if (graph->nodes[node].type == SHELL_NODE_DOC &&
            graph->nodes[node].doc.value == fixture.payload + 3)
          borrowed_path = true;
      CHECK(borrowed_path);
    }
  }

  const char *source = "echo \"$V\"";
  static const char binary[] = {'3', ':', 'a', 0, 'b', ','};
  static const struct {
    shell_expand_status_t status;
    const char *data;
    size_t length;
    shell_dep_error_t expected;
  } values[] = {
      {SHELL_EXPAND_RESOLVED, binary, sizeof(binary), SHELL_DEP_OK},
      {SHELL_EXPAND_RESOLVED, NULL, 0, SHELL_DEP_OK},
      {SHELL_EXPAND_RESOLVED, "0:,", 3, SHELL_DEP_OK},
      {SHELL_EXPAND_UNRESOLVED, NULL, 100, SHELL_DEP_OK},
      {SHELL_EXPAND_FAILED, NULL, 0, SHELL_DEP_EEXPAND},
      {SHELL_EXPAND_RESOLVED, "01:x,", 5, SHELL_DEP_EEXPAND},
      {SHELL_EXPAND_RESOLVED, "2:x,", 4, SHELL_DEP_EEXPAND},
      {SHELL_EXPAND_RESOLVED, NULL, 1, SHELL_DEP_EEXPAND},
      {(shell_expand_status_t)7, NULL, 0, SHELL_DEP_EEXPAND},
  };
  for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
    expand_fixture_t fixture = {.source = source,
                                .payload = values[i].data,
                                .payload_length = values[i].length,
                                .status = values[i].status};
    memset(unresolved, 0xff, sizeof(unresolved));
    CHECK(shell_dep_graph_parse_resolved(source, strlen(source), NULL, &limits,
                                         graph, expand_expand_word, &fixture,
                                         unresolved) == values[i].expected);
    CHECK(fixture.calls == 1);
    if (values[i].expected != SHELL_DEP_OK)
      CHECK(graph->node_count == 0 && graph->edge_count == 0);
    for (size_t node = 0; node < sizeof(unresolved); node++)
      CHECK(unresolved[node] == 0);
  }

  source = "{ echo ok; } >\"$OUT\"";
  CHECK(shell_dep_graph_parse_resolved(source, strlen(source), NULL, &limits,
                                       graph, NULL, NULL,
                                       unresolved) == SHELL_DEP_OK);
  size_t flags = 0;
  for (size_t node = 0; node < sizeof(unresolved); node++)
    flags += unresolved[node] != 0;
  CHECK(flags == 1);
  expand_fixture_t fixture = {.source = source,
                              .payload = binary,
                              .payload_length = sizeof(binary),
                              .status = SHELL_EXPAND_RESOLVED};
  CHECK(shell_dep_graph_parse_resolved(source, strlen(source), NULL, &limits,
                                       graph, expand_expand_word, &fixture,
                                       NULL) == SHELL_DEP_EEXPAND);
  fixture =
      (expand_fixture_t){.source = source, .status = SHELL_EXPAND_RESOLVED};
  CHECK(shell_dep_graph_parse_resolved(source, strlen(source), NULL, &limits,
                                       graph, expand_expand_word, &fixture,
                                       NULL) ==
        SHELL_DEP_EUNMODELED); /* An empty redirect path certainly fails. */
  CHECK(graph->node_count == 0 && graph->edge_count == 0);

  source = "echo \"$V\"; while true; do echo no; done";
  fixture =
      (expand_fixture_t){.source = source, .status = SHELL_EXPAND_UNRESOLVED};
  CHECK(shell_dep_graph_parse_resolved(source, strlen(source), NULL, &limits,
                                       graph, expand_expand_word, &fixture,
                                       unresolved) == SHELL_DEP_EUNMODELED);
  CHECK(fixture.calls == 0);
  source = "echo \"$V\"";
  CHECK(shell_dep_resolved_workspace_size(strlen(source), &limits, &required));
  limits.workspace_size = required;
  CHECK(shell_dep_graph_parse_resolved(source, strlen(source), NULL, &limits,
                                       graph, NULL, NULL,
                                       unresolved) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(graph).valid);
  limits.max_nodes = 1;
  source = "echo \"$V\" | cat";
  CHECK(shell_dep_resolved_workspace_size(strlen(source), &limits, &required));
  limits.workspace_size = required;
  memset(unresolved, 0xff, sizeof(unresolved));
  CHECK(shell_dep_graph_parse_resolved(source, strlen(source), NULL, &limits,
                                       graph, NULL, NULL,
                                       unresolved) == SHELL_DEP_ETRUNC);
  CHECK(graph->node_count <= 1);
  CHECK(shellsplit_test_depgraph_invariants(source, strlen(source),
                                            SHELL_DEP_ETRUNC, graph, &limits));
  for (size_t node = 0; node < sizeof(unresolved); node++) {
    CHECK(unresolved[node] <= 1);
    if (node >= graph->node_count)
      CHECK(unresolved[node] == 0);
  }
  limits.max_nodes = SHELL_DEP_LIMITS_DEFAULT.max_nodes;
  source = "cat <\"$IN\"";
  fixture = (expand_fixture_t){.source = source,
                               .payload = "1:a,1:b,",
                               .payload_length = 8,
                               .status = SHELL_EXPAND_RESOLVED};
  CHECK(shell_dep_resolved_workspace_size(strlen(source), &limits, &required));
  limits.workspace_size = required;
  /* Two resolved words make an ambiguous redirect: a certain shell error. */
  CHECK(shell_dep_graph_parse_resolved(source, strlen(source), NULL, &limits,
                                       graph, expand_expand_word, &fixture,
                                       unresolved) == SHELL_DEP_EUNMODELED);
  CHECK(fixture.calls == 1);
  CHECK(shell_dep_graph_parse_resolved("", 0, NULL, &limits, graph, NULL, NULL,
                                       unresolved) == SHELL_DEP_EINPUT);
  CHECK(graph->node_count == 0 && graph->edge_count == 0);
  CHECK(shell_dep_graph_parse_resolved(source, strlen(source), NULL, NULL,
                                       graph, NULL, NULL,
                                       unresolved) == SHELL_DEP_EWORKSPACE);
  limits.workspace_size = required - 1;
  CHECK(shell_dep_graph_parse_resolved(source, strlen(source), NULL, &limits,
                                       graph, NULL, NULL,
                                       NULL) == SHELL_DEP_EWORKSPACE);
  limits.workspace_size = required;
  limits.workspace = (char *)workspace + 1;
  CHECK(shell_dep_graph_parse_resolved(source, strlen(source), NULL, &limits,
                                       graph, NULL, NULL,
                                       NULL) == SHELL_DEP_EWORKSPACE);
  limits.workspace = NULL;
  CHECK(shell_dep_graph_parse_resolved(source, strlen(source), NULL, &limits,
                                       graph, NULL, NULL,
                                       NULL) == SHELL_DEP_EWORKSPACE);
  CHECK(!shell_dep_resolved_workspace_size(SIZE_MAX, NULL, &required));
  CHECK(required == 0);
  CHECK(strcmp(shell_dep_error_string(SHELL_DEP_EEXPAND),
               "Word resolution failed") == 0);
  shellsplit_graph_fixture_destroy(&graph_fixture);
  puts("public word resolution tests passed");
  return 0;
}
static int run_literal_env_prefixes(void) {
  static const struct {
    const char *source, *expected;
  } cases[] = {
      {"SORT_LOCALE=C compile_unit", "C"},
      {"SORT_LOCALE='C'.UTF-8 compile_unit", "C.UTF-8"},
      {"SORT_LOCALE= compile_unit", ""},
      {"SORT_LOCALE=\"\" compile_unit", ""},
      {"SORT_LOCALE=$locale compile_unit", NULL},
      {"SORT_LOCALE+=C compile_unit", NULL},
      {"SORT_LOCALE=dir:~ compile_unit", NULL},
  };
  static shell_dep_graph_t graph;
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    CHECK(shellsplit_test_dep_graph_parse(cases[t].source,
                                          strlen(cases[t].source), "/project",
                                          NULL, &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    const shell_dep_doc_t *doc = NULL;
    for (uint32_t e = 0; e < graph.edge_count; ++e)
      if (graph.edges[e].flags == SHELL_DEP_EDGE_FLAG_ENV_PREFIX &&
          graph.edges[e].type == SHELL_EDGE_ENV)
        doc = &graph.nodes[graph.edges[e].from].doc;
    CHECK(doc != NULL);
    char out[32];
    size_t written;
    bool ok =
        shell_dep_doc_write_literal_prefix(doc, out, sizeof out, &written);
    CHECK(ok == (cases[t].expected != NULL));
    if (ok) {
      CHECK(written == strlen(cases[t].expected));
      CHECK(!memcmp(out, cases[t].expected, written));
      if (written) {
        CHECK(!shell_dep_doc_write_literal_prefix(doc, out, written - 1,
                                                  &written));
        CHECK(written == 0);
      }
    } else {
      CHECK(written == 0);
    }
  }
  return 0;
}
static void invert_one_quoted_scalar_affix(void) {
  static const struct {
    const char *source, *observed, *expected;
  } cases[] = {
      {"pre:\"$value\"", "pre:abc", "abc"},
      {"\"$value\".txt", "abc.txt", "abc"},
      {"\"x:${value}:y\"", "x:abc:y", "abc"},
      {"$'\\t'\"$value\"'-x'", "\tabc-x", "abc"},
      {"pre:\"$value\"", "wrong:abc", NULL},
      {"pre:\"$value\"-x", "pre:abc-y", NULL},
      {"pre:\"$value\"", "pre:", NULL},
      {"pre:\"$value\"\"$value\"", "pre:abcabc", NULL},
      {"pre:$value", "pre:abc", NULL},
      {"\"${value:-x}\".txt", "abc.txt", NULL},
      {"*\"$value\"", "*abc", NULL},
      {"\"$RANDOM\".txt", "1.txt", NULL},
  };
  for (size_t j = 0; j < sizeof cases / sizeof *cases; ++j) {
    const char *name = NULL, *value = NULL;
    size_t width = 99, length = 99;
    bool passive = shell_word_quoted_scalar_affix_name(
        cases[j].source, strlen(cases[j].source), &name, &width);
    CHECK(passive == (j <= 6u));
    CHECK(shell_word_quoted_scalar_affix_cannot_equal(
              cases[j].source, strlen(cases[j].source), cases[j].observed,
              strlen(cases[j].observed)) == (j == 4u || j == 5u));
    name = NULL;
    width = 99u;
    bool result = shell_word_inverse_quoted_scalar_affix(
        cases[j].source, strlen(cases[j].source), cases[j].observed,
        strlen(cases[j].observed), &name, &width, &value, &length);
    CHECK(result == (cases[j].expected != NULL));
    if (result) {
      CHECK(width == 5 && !memcmp(name, "value", 5));
      CHECK(length == strlen(cases[j].expected) &&
            !memcmp(value, cases[j].expected, length));
    } else
      CHECK(!name && !value && width == 99 && length == 99);
  }
}

static shell_word_scalar_binding_t known_binding(const char *name, size_t width,
                                                 const char **value,
                                                 size_t *length,
                                                 void *context) {
  (void)context;
  if (width == 1u && name[0] == 'u')
    return SHELL_WORD_SCALAR_UNSET;
  if (width == 1u && name[0] == 'e') {
    *value = "";
    *length = 0u;
    return SHELL_WORD_SCALAR_SET;
  }
  if (width == 1u && name[0] == 's') {
    *value = "yes";
    *length = 3u;
    return SHELL_WORD_SCALAR_SET;
  }
  return SHELL_WORD_SCALAR_UNKNOWN;
}

static void
unset_binding_selects_default_and_alternate_without_empty_guess(void) {
  static const struct {
    const char *text, *value;
    bool assignment;
    uint8_t refs;
  } cases[] = {
      {"\"${u:-fallback}\"", "fallback", false, 0},
      {"${u-fallback}", "fallback", true, 0},
      {"${u:+alternate}", "", true, 0},
      {"\"${u+alternate}\"", "", false, 0},
      {"${e-fallback}", "", true, 1},
      {"\"${e:-fallback}\"", "fallback", false, 0},
      {"${e+alternate}", "alternate", true, 0},
      {"${s:-fallback}", "yes", true, 1},
      {"\"${z:-fallback}\"", NULL, false, 0},
      {"$u", NULL, true, 0},
      {"${u:1}", NULL, true, 0},
  };
  for (size_t j = 0; j < sizeof cases / sizeof *cases; ++j) {
    char bytes[64];
    size_t width = 99;
    shell_word_reference_set_t refs;
    shell_word_references_status_t status =
        shell_word_collect_bound_binding_references(
            cases[j].text, strlen(cases[j].text), known_binding, NULL,
            SHELL_DEP_ENTRY_CHARACTERS_C_POSIX, cases[j].assignment, bytes,
            sizeof bytes, &width, &refs);
    CHECK((status == SHELL_WORD_REFERENCES_COMPLETE) ==
          (cases[j].value != NULL));
    if (cases[j].value) {
      CHECK(width == strlen(cases[j].value) &&
            !memcmp(bytes, cases[j].value, width));
      CHECK(refs.count == cases[j].refs);
    } else
      CHECK(width == 99);
  }
}

static bool known_scalar(const char *name, size_t width, const char **value,
                         size_t *length, void *context) {
  return known_binding(name, width, value, length, context) ==
         SHELL_WORD_SCALAR_SET;
}

static void bound_word_origins(void) {
  char bytes[16];
  size_t width;
  shell_word_reference_set_t refs;
  const char quoted[] = "\"a${s}\"", assignment[] = "a${s}";
  const shell_dep_entry_character_mode_t mode =
      SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  CHECK(shell_word_write_bound_binding_value(quoted, strlen(quoted),
                                             known_binding, NULL, mode, false,
                                             bytes, sizeof bytes, &width));
  CHECK(width == 4 && !memcmp(bytes, "ayes", width));
  CHECK(shell_word_collect_bound_quoted_references(
            quoted, strlen(quoted), known_scalar, NULL, mode, bytes,
            sizeof bytes, &width, &refs) == SHELL_WORD_REFERENCES_COMPLETE);
  CHECK(refs.count == 1 && refs.spans[0].offset == 4 &&
        refs.spans[0].length == 1);
  CHECK(shell_word_collect_bound_assignment_references(
            assignment, strlen(assignment), known_scalar, NULL, mode, bytes,
            sizeof bytes, &width, &refs) == SHELL_WORD_REFERENCES_COMPLETE);
  CHECK(refs.count == 1 && refs.spans[0].offset == 3 &&
        refs.spans[0].length == 1);
  CHECK(shell_word_assignment_uses_scalar(assignment, strlen(assignment), "s",
                                          1));
  CHECK(!shell_word_assignment_uses_scalar(assignment, strlen(assignment), "a",
                                           1));
}

static void positional_word_boundaries(void) {
  const char word[] = "\"$1\"abcde";
  char suffix[3];
  size_t written;
  CHECK(shell_word_passive_literal_suffix(word, strlen(word), suffix,
                                          sizeof suffix, &written));
  CHECK(written == sizeof suffix && !memcmp(suffix, "cde", written));

  static const struct {
    const char *source;
    shell_positional_word_t kind;
  } cases[] = {
      {"\"$@\"", SHELL_POSITIONAL_WORD_VECTOR},
      {"\"${@}\"", SHELL_POSITIONAL_WORD_VECTOR},
      {"\"$*\"", SHELL_POSITIONAL_WORD_JOINED},
      {"\"${*}\"", SHELL_POSITIONAL_WORD_JOINED},
      {"$@", SHELL_POSITIONAL_WORD_OTHER},
      {"'$@'", SHELL_POSITIONAL_WORD_OTHER},
      {"\"\\$@\"", SHELL_POSITIONAL_WORD_OTHER},
      {"prefix\"$@\"", SHELL_POSITIONAL_WORD_OTHER},
      {"\"$@\"suffix", SHELL_POSITIONAL_WORD_OTHER},
      {"\"${@:1}\"", SHELL_POSITIONAL_WORD_OTHER},
      {"\"${other[@]}\"", SHELL_POSITIONAL_WORD_OTHER},
      {"\"$@\"\"$@\"", SHELL_POSITIONAL_WORD_OTHER},
      {"\"$?\"", SHELL_POSITIONAL_WORD_OTHER},
  };
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i)
    CHECK(shell_expand_positional_word(
              cases[i].source, strlen(cases[i].source)) == cases[i].kind);
}
#undef CHECK

int main(int argc, char **argv) {
  unset_binding_selects_default_and_alternate_without_empty_guess();
  bound_word_origins();
  positional_word_boundaries();
  invert_one_quoted_scalar_affix();
  int status = 0;
  status |= run_semantics(argc, argv);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  status |= run_abstract(argc, argv);
#endif
  status |= run_expand(argc, argv);
  status |= run_literal_env_prefixes();
  return status != 0;
}
