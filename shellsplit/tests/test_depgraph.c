#include "../src/shell_builtin_internal.h"
#include "../src/shell_depgraph_internal.h"
#include "../src/shell_source_runtime_internal.h"
#include "depgraph_compare.h"
#include "depgraph_invariants.h"
#include "depgraph_test_workspace.h"
#include "shell_depgraph.h"
#include "shell_processor.h"
#include "shell_sequence.h"
#include "shell_source.h"
#include "shell_tokenizer.h"
#include "syntax_boundary_cases.h"
#include "word_expansion_cases.h"
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
#include "test_source_scans.h"
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The shared test adapter intentionally supplies workspace. Keep raw entry
 * points available for the public ownership/error contract itself. */
#undef shell_dep_graph_parse
#undef shell_dep_graph_parse_with_fast
static shell_dep_error_t raw_dep_graph_parse(const char *cmd, size_t cmd_len,
                                             const char *initial_cwd,
                                             const shell_dep_limits_t *limits,
                                             shell_dep_graph_t *out) {
  return shell_dep_graph_parse(cmd, cmd_len, initial_cwd, limits, out);
}
static shell_dep_error_t raw_dep_graph_parse_with_fast(
    const char *cmd, size_t cmd_len, const char *initial_cwd,
    const shell_dep_limits_t *limits, const shell_parse_result_t *fast,
    shell_dep_graph_t *out) {
  return shell_dep_graph_parse_with_fast(cmd, cmd_len, initial_cwd, limits,
                                         fast, out);
}
#define shell_dep_graph_parse shellsplit_test_dep_graph_parse
#define shell_dep_graph_parse_with_fast                                        \
  shellsplit_test_dep_graph_parse_with_fast

static int pass_count = 0;
static int fail_count = 0;
static bool verbose = false;

#define ASSERT(cond)                                                           \
  do {                                                                         \
    if (!(cond)) {                                                             \
      printf("    FAIL: %s at %s:%d\n", #cond, __FILE__, __LINE__);            \
      fail_count++;                                                            \
      exit(EXIT_FAILURE);                                                      \
    }                                                                          \
  } while (0)

#define ASSERT_STR_EQ(a, b)                                                    \
  do {                                                                         \
    if (strcmp((a), (b)) != 0) {                                               \
      printf("    FAIL: expected '%s', got '%s' at %s:%d\n", (b), (a),         \
             __FILE__, __LINE__);                                              \
      fail_count++;                                                            \
      exit(EXIT_FAILURE);                                                      \
    }                                                                          \
  } while (0)

#define ASSERT_STRN_EQ(s, slen, expected)                                      \
  do {                                                                         \
    const char *_e = (expected);                                               \
    uint32_t _elen = (uint32_t)strlen(_e);                                     \
    if ((slen) != _elen || memcmp((s), _e, _elen) != 0) {                      \
      printf(                                                                  \
          "    FAIL: expected '%s' (len %u), got '%.*s' (len %u) at %s:%d\n",  \
          _e, _elen, (slen), (s), (slen), __FILE__, __LINE__);                 \
      fail_count++;                                                            \
      exit(EXIT_FAILURE);                                                      \
    }                                                                          \
  } while (0)

/* SHELLCLAVE_TEST_ONLY=name runs only the case of that name; a name that
 * matches no case is a failure, not an empty green run. */
static unsigned selected_count;
static bool selected(const char *name) {
  const char *only = getenv("SHELLCLAVE_TEST_ONLY");
  bool match = !only || strcmp(only, name) == 0;
  selected_count += match;
  return match;
}
static bool selection_matched_nothing(void) {
  if (getenv("SHELLCLAVE_TEST_ONLY") && selected_count == 0) {
    fprintf(stderr, "SHELLCLAVE_TEST_ONLY=%s matches no test\n",
            getenv("SHELLCLAVE_TEST_ONLY"));
    return true;
  }
  return false;
}

/* Keep each graph-heavy case in its own stack frame. Optimized sanitizer
 * builds can otherwise inline enough cases into main to exceed its stack. */
#define TEST(name) static __attribute__((noinline)) void test_##name(void)
#define RUN(name)                                                              \
  if (selected(#name))                                                         \
    do {                                                                       \
      printf("  %s ... ", #name);                                              \
      int _previous_fail_count = fail_count;                                   \
      test_##name();                                                           \
      if (fail_count == _previous_fail_count) {                                \
        printf("PASS\n");                                                      \
      }                                                                        \
  } while (0)

/* --- HELPERS --- */

static SHELL_NONNULL(1,
                     2) bool internal_relation(const shell_dep_graph_t *graph,
                                               const shell_dep_edge_t *edge) {
  return graph->nodes[edge->from].type != SHELL_NODE_FD &&
         graph->nodes[edge->to].type != SHELL_NODE_FD;
}

/* Existing topology fixtures count in-graph relations independently of the
 * newly explicit external boundary. The boundary suite checks complete counts
 * and destinations; every suite still validates the complete returned graph. */
static uint32_t count_internal_nodes(const shell_dep_graph_t *g) {
  uint32_t count = 0;
  for (uint32_t i = 0; i < g->node_count; i++)
    count += g->nodes[i].type != SHELL_NODE_FD;
  return count;
}

static uint32_t count_internal_edges(const shell_dep_graph_t *g) {
  uint32_t count = 0;
  for (uint32_t i = 0; i < g->edge_count; i++)
    count += g->nodes[g->edges[i].from].type != SHELL_NODE_FD &&
             g->nodes[g->edges[i].to].type != SHELL_NODE_FD;
  return count;
}

static uint32_t count_type(const shell_dep_graph_t *g,
                           shell_dep_node_type_t type) {
  uint32_t c = 0;
  for (uint32_t i = 0; i < g->node_count; i++)
    if (g->nodes[i].type == type)
      c++;
  return c;
}

static uint32_t count_edge_type(const shell_dep_graph_t *g,
                                shell_dep_edge_type_t type) {
  uint32_t c = 0;
  for (uint32_t i = 0; i < g->edge_count; i++)
    if (g->edges[i].type == type &&
        g->nodes[g->edges[i].from].type != SHELL_NODE_FD &&
        g->nodes[g->edges[i].to].type != SHELL_NODE_FD)
      c++;
  return c;
}

static bool has_edge(const shell_dep_graph_t *g, shell_dep_edge_type_t type,
                     uint32_t from, uint32_t to) {
  for (uint32_t i = 0; i < g->edge_count; i++)
    if (g->edges[i].type == type && g->edges[i].from == from &&
        g->edges[i].to == to)
      return true;
  return false;
}

/* Compares the identities' fields. The structs carry padding, which an
 * assignment or a callee need not copy, so a byte comparison is not defined. */
static bool file_identity_equal(const shell_dep_file_identity_t *a,
                                const shell_dep_file_identity_t *b) {
  return a->length == b->length && a->absolute == b->absolute &&
         a->requires_directory == b->requires_directory;
}

static bool has_edge_fds(const shell_dep_graph_t *g, shell_dep_edge_type_t type,
                         uint32_t from, uint32_t to, uint32_t source_fd,
                         uint32_t target_fd) {
  for (uint32_t i = 0; i < g->edge_count; i++)
    if (g->edges[i].type == type && g->edges[i].from == from &&
        g->edges[i].to == to && g->edges[i].source_fd == source_fd &&
        g->edges[i].target_fd == target_fd)
      return true;
  return false;
}

static uint32_t count_doc_kind(const shell_dep_graph_t *g,
                               shell_dep_doc_kind_t kind) {
  uint32_t c = 0;
  for (uint32_t i = 0; i < g->node_count; i++)
    if (g->nodes[i].type == SHELL_NODE_DOC && g->nodes[i].doc.kind == kind)
      c++;
  return c;
}

static int find_first_cmd(const shell_dep_graph_t *g) {
  for (uint32_t i = 0; i < g->node_count; i++)
    if (g->nodes[i].type == SHELL_NODE_CMD)
      return (int)i;
  return -1;
}

static int find_nth_cmd(const shell_dep_graph_t *g, uint32_t ordinal) {
  for (uint32_t i = 0; i < g->node_count; i++) {
    if (g->nodes[i].type != SHELL_NODE_CMD)
      continue;
    if (ordinal-- == 0)
      return (int)i;
  }
  return -1;
}

static int find_cmd_tokens(const shell_dep_graph_t *g, const char *first,
                           const char *second) {
  if (!first)
    return -1;
  size_t first_len = strlen(first);
  size_t second_len = second ? strlen(second) : 0;
  for (uint32_t i = 0; i < g->node_count; i++) {
    const shell_dep_node_t *node = &g->nodes[i];
    if (node->type != SHELL_NODE_CMD || node->cmd.token_count == 0 ||
        node->cmd.token_lens[0] != first_len ||
        memcmp(node->cmd.tokens[0], first, first_len) != 0)
      continue;
    if (!second)
      return (int)i;
    if (node->cmd.token_count > 1 && node->cmd.token_lens[1] == second_len &&
        memcmp(node->cmd.tokens[1], second, second_len) == 0)
      return (int)i;
  }
  return -1;
}

static int find_group(const shell_dep_graph_t *g, uint8_t kind,
                      uint32_t parent) {
  for (uint32_t i = 0; i < g->node_count; i++)
    if (g->nodes[i].type == SHELL_NODE_GROUP &&
        g->nodes[i].group.kind == kind && g->nodes[i].group.parent == parent)
      return (int)i;
  return -1;
}

static int find_endpoint(const shell_dep_graph_t *g) {
  for (uint32_t i = 0; i < g->node_count; i++)
    if (g->nodes[i].type == SHELL_NODE_ENDPOINT)
      return (int)i;
  return -1;
}

static int find_time(const shell_dep_graph_t *g) {
  for (uint32_t i = 0; i < g->node_count; i++)
    if (g->nodes[i].type == SHELL_NODE_TIME)
      return (int)i;
  return -1;
}

static bool time_has_external_fd(const shell_dep_graph_t *g, int timer,
                                 uint32_t fd) {
  if (!g || timer < 0 || (uint32_t)timer >= g->node_count ||
      g->nodes[timer].type != SHELL_NODE_TIME)
    return false;
  for (uint32_t i = 0; i < g->nodes[timer].time.report_external_fd_count; i++)
    if (g->nodes[timer].time.report_external_fds[i] == fd)
      return true;
  return false;
}

static int find_doc(const shell_dep_graph_t *g, shell_dep_doc_kind_t kind) {
  for (uint32_t i = 0; i < g->node_count; i++)
    if (g->nodes[i].type == SHELL_NODE_DOC && g->nodes[i].doc.kind == kind)
      return (int)i;
  return -1;
}

static int find_file_doc(const shell_dep_graph_t *g, const char *path) {
  if (!path)
    return -1;
  size_t length = strlen(path);
  for (uint32_t i = 0; i < g->node_count; i++)
    if (g->nodes[i].type == SHELL_NODE_DOC &&
        g->nodes[i].doc.kind == SHELL_DOC_FILE &&
        g->nodes[i].doc.path_len == length &&
        memcmp(g->nodes[i].doc.path, path, length) == 0)
      return (int)i;
  return -1;
}

static shell_dep_error_t parse(const char *cmd, shell_dep_graph_t *g) {
  memset(g, 0, sizeof(*g));
  return shell_dep_graph_parse(cmd, strlen(cmd), ".", NULL, g);
}

static shell_dep_error_t parse_cwd(const char *cmd, const char *cwd,
                                   shell_dep_graph_t *g) {
  memset(g, 0, sizeof(*g));
  return shell_dep_graph_parse(cmd, strlen(cmd), cwd, NULL, g);
}

static const char *get_cwd_str(const shell_dep_graph_t *g,
                               uint32_t cwd_offset) {
  if (cwd_offset >= g->cwd_buf.len)
    return ".";
  return g->cwd_buf.data + cwd_offset;
}

/* --- BASIC COMMANDS --- */

TEST(supplied_fast_parser_contract) {
  const char *command = "cd /tmp && printf 'two words' >out | sed s/x/y/";
  const shell_limits_t strict = {.max_subcommands = SHELL_MAX_SUBCOMMANDS,
                                 .strict_mode = true};
  shell_parse_result_t fast = {0};
  ASSERT(shell_parse_fast(command, strlen(command), &strict, &fast) ==
         SHELL_OK);
  shell_parse_result_t original;
  memcpy(&original, &fast, sizeof(original));

  shell_dep_graph_t regular;
  shell_dep_graph_t supplied;
  ASSERT(parse(command, &regular) == SHELL_DEP_OK);
  memset(&supplied, 0, sizeof(supplied));
  ASSERT(shell_dep_graph_parse_with_fast(command, strlen(command), ".", NULL,
                                         &fast, &supplied) == SHELL_DEP_OK);
  ASSERT(supplied.node_count == regular.node_count);
  ASSERT(supplied.edge_count == regular.edge_count);
  ASSERT(supplied.status == regular.status);
  ASSERT(shell_dep_graph_validate(&supplied).valid);
  ASSERT(memcmp(&fast, &original, sizeof(fast)) == 0);

  /* Exercise real parser truncation rather than inventing partial metadata. */
  const shell_limits_t short_limits = {.max_subcommands = 1,
                                       .strict_mode = true};
  ASSERT(shell_parse_fast(command, strlen(command), &short_limits, &fast) ==
         SHELL_ETRUNC);
  memset(&supplied, 0, sizeof(supplied));
  ASSERT(shell_dep_graph_parse_with_fast(command, strlen(command), ".", NULL,
                                         &fast, &supplied) == SHELL_DEP_ETRUNC);
  ASSERT(supplied.status & SHELL_DEP_STATUS_TRUNCATED);
  ASSERT(shell_dep_graph_validate(&supplied).valid);

  const char *invalid = "echo 'unterminated";
  ASSERT(shell_parse_fast(invalid, strlen(invalid), &strict, &fast) ==
         SHELL_EPARSE);
  memset(&supplied, 0, sizeof(supplied));
  ASSERT(shell_dep_graph_parse_with_fast(invalid, strlen(invalid), ".", NULL,
                                         &fast, &supplied) == SHELL_DEP_EPARSE);
  ASSERT(supplied.status == SHELL_DEP_STATUS_ERROR &&
         supplied.node_count == 0 && supplied.edge_count == 0);

  memset(&supplied, 0, sizeof(supplied));
  ASSERT(shell_dep_graph_parse_with_fast(command, strlen(command), ".", NULL,
                                         NULL, &supplied) == SHELL_DEP_OK);
  ASSERT(supplied.node_count == regular.node_count &&
         supplied.edge_count == regular.edge_count);

  /* Unsupported source semantics are still rejected, even if lexical parsing
   * succeeds. Source support is separate from the trusted parse/source pair. */
  static const char *const unsupported[] = {
      SHELLSPLIT_TEST_UNMODELED_BINARY_CONDITION("/tmp/x"),
      "(( count += 1 ))",
      "printf '%s' $\"localized\"",
      "echo $( " SHELLSPLIT_TEST_UNMODELED_BINARY_CONDITION("/tmp/x") " )",
      "{ (( count )); }",
  };
  for (size_t i = 0; i < sizeof(unsupported) / sizeof(unsupported[0]); i++) {
    const char *source = unsupported[i];
    shell_error_t status =
        shell_parse_fast(source, strlen(source), &strict, &fast);
    ASSERT(status == SHELL_OK || status == SHELL_EPARSE);
    memset(&supplied, 0, sizeof(supplied));
    ASSERT(shell_dep_graph_parse_with_fast(source, strlen(source), ".", NULL,
                                           &fast,
                                           &supplied) == SHELL_DEP_EPARSE);
    ASSERT(supplied.status == SHELL_DEP_STATUS_ERROR &&
           supplied.node_count == 0 && supplied.edge_count == 0);
  }

  /* Keep the public recursive-analysis depth limit covered independently of
   * supplied metadata. */
  char deep_substitution[96] = "echo ";
  size_t deep_length = strlen(deep_substitution);
  for (size_t i = 0; i < 17; i++) {
    deep_substitution[deep_length++] = '$';
    deep_substitution[deep_length++] = '(';
  }
  deep_substitution[deep_length++] = ':';
  for (size_t i = 0; i < 17; i++)
    deep_substitution[deep_length++] = ')';
  deep_substitution[deep_length] = '\0';
  ASSERT(shell_dep_graph_parse(deep_substitution, deep_length, ".", NULL,
                               &supplied) == SHELL_DEP_EPARSE);
  ASSERT(supplied.status == SHELL_DEP_STATUS_ERROR &&
         supplied.node_count == 0 && supplied.edge_count == 0);
  pass_count++;
}

/* Every validation failure must leave a stored explanation, and a corrupt
 * graph with more faults than the fixed diagnostic array holds must saturate
 * it rather than overflow. */
TEST(validation_diagnostic_invariants) {
  shell_dep_graph_t graph;
  ASSERT(parse("a;b;c;d;e;f;g;h;i;j;k;l;m;n;o;p;q;r;s;t", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(graph.node_count > SHELL_DEP_MAX_VALIDATE_ERRORS);
  for (uint32_t i = 0; i < graph.node_count; i++)
    graph.nodes[i].type = (shell_dep_node_type_t)250;
  shell_dep_graph_validation_t saturated = shell_dep_graph_validate(&graph);
  ASSERT(!saturated.valid);
  ASSERT(saturated.error_count == SHELL_DEP_MAX_VALIDATE_ERRORS);
  for (uint32_t i = 0; i < saturated.error_count; i++) {
    size_t length =
        strnlen(saturated.errors[i].msg, sizeof(saturated.errors[i].msg));
    ASSERT(length != 0 && length < sizeof(saturated.errors[i].msg));
  }

  /* Invalid and explained are the same fact for single faults of each kind. */
  for (unsigned fault = 0; fault < 4; fault++) {
    ASSERT(parse("! true", &graph) == SHELL_DEP_OK);
    uint32_t command = UINT32_MAX;
    for (uint32_t i = 0; i < graph.node_count; i++)
      if (graph.nodes[i].type == SHELL_NODE_CMD)
        command = i;
    ASSERT(command != UINT32_MAX);
    if (fault == 0)
      graph.nodes[command].cmd.pipeline_negated =
          !graph.nodes[command].cmd.pipeline_negated;
    else if (fault == 1)
      graph.nodes[command].cmd.token_count = SHELL_DEP_MAX_TOKENS + 1;
    else if (fault == 2)
      graph.cwd_buf.len = SHELL_DEP_CWD_BUF_SIZE + 1;
    else
      graph.node_count = SHELL_DEP_MAX_NODES + 1;
    shell_dep_graph_validation_t validation = shell_dep_graph_validate(&graph);
    ASSERT(!validation.valid && validation.error_count == 1);
  }

  /* An edge fault records which edge, distinct from node diagnostics. */
  ASSERT(parse("a | b | c", &graph) == SHELL_DEP_OK);
  ASSERT(graph.edge_count > 1);
  uint32_t edge = graph.edge_count - 1;
  graph.edges[edge].from = graph.node_count + 1;
  shell_dep_graph_validation_t edge_fault = shell_dep_graph_validate(&graph);
  ASSERT(!edge_fault.valid && edge_fault.error_count == 1);
  ASSERT(edge_fault.errors[0].edge_idx == edge);
  pass_count++;
}

TEST(graph_pipeline_negation_parity) {
  static const char *const sources[] = {"true", "{ true; }"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); i++) {
    shell_dep_graph_t graph;
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    uint32_t index = UINT32_MAX;
    for (uint32_t n = 0; n < graph.node_count; n++)
      if (graph.nodes[n].type == (i ? SHELL_NODE_GROUP : SHELL_NODE_CMD)) {
        index = n;
        break;
      }
    ASSERT(index != UINT32_MAX);
    for (unsigned truncated = 0; truncated < 2; truncated++) {
      graph.status =
          truncated ? SHELL_DEP_STATUS_TRUNCATED : SHELL_DEP_STATUS_OK;
      for (uint32_t count = 0; count <= 2; count++) {
        if (i) {
          graph.nodes[index].group.pipeline_negation_count = count;
          graph.nodes[index].group.pipeline_negated = (count & 1u) != 0;
        } else {
          graph.nodes[index].cmd.pipeline_negation_count = count;
          graph.nodes[index].cmd.pipeline_negated = (count & 1u) != 0;
        }
        ASSERT(shell_dep_graph_validate(&graph).valid);
        if (i)
          graph.nodes[index].group.pipeline_negated = (count & 1u) == 0;
        else
          graph.nodes[index].cmd.pipeline_negated = (count & 1u) == 0;
        shell_dep_graph_validation_t validation =
            shell_dep_graph_validate(&graph);
        ASSERT(!validation.valid && validation.error_count != 0);
      }
    }
  }
  pass_count++;
}

/* --- OPERATORS --- */

/* --- REDIRECTS --- */

TEST(legacy_combined_output_redirects) {
  static const char *const accepted[] = {
      "cmd >&combined",
      "cmd >&$",
      "cmd >&$:",
      "cmd >&[",
      "cmd >&[]",
      "cmd >&file[part",
      "cmd >&{literal$}",
      "cmd 1>&combined",
      "cmd >&123file",
      "cmd >&\"quoted combined\"",
      "cmd >&\"-\"file",
      "cmd >&\\-file",
      "cmd >&$'-'file",
      "cmd >&foo{bar}",
      "cmd >&literal$destination",
      "cmd >&literal${destination}",
      "cmd >&literal$((1 + 2))",
      "cmd >&literal*.log",
      "cmd >&literal@(one|two)",
      "cmd >&*.log",
      "{ cmd; } >&combined",
  };
  for (uint32_t i = 0; i < sizeof(accepted) / sizeof(accepted[0]); i++) {
    shell_dep_graph_t graph = {0};
    ASSERT(parse(accepted[i], &graph) == SHELL_DEP_OK);
    int document = find_doc(&graph, SHELL_DOC_FILE);
    ASSERT(document >= 0);
    bool stdout_seen = false;
    bool stderr_seen = false;
    for (uint32_t edge = 0; edge < graph.edge_count; edge++) {
      const shell_dep_edge_t *item = &graph.edges[edge];
      if (!internal_relation(&graph, item))
        continue;
      if ((item->type == SHELL_EDGE_WRITE || item->type == SHELL_EDGE_APPEND) &&
          item->to == (uint32_t)document) {
        stdout_seen = stdout_seen || item->source_fd == 1;
        stderr_seen = stderr_seen || item->source_fd == 2;
      }
    }
    ASSERT(stdout_seen && stderr_seen &&
           shell_dep_graph_validate(&graph).valid);
  }

  /* Brace expansion yields several words, an "ambiguous redirect" (reference
   * Bash), which no graph models. */
  static const char *const ambiguous[] = {"cmd >&foo{one,two}",
                                          "cmd >&foo{1..2}"};
  for (uint32_t i = 0; i < sizeof(ambiguous) / sizeof(ambiguous[0]); i++) {
    shell_dep_graph_t graph = {0};
    ASSERT(parse(ambiguous[i], &graph) == SHELL_DEP_EUNMODELED);
  }

  shell_dep_graph_t graph = {0};
  static const char *const descriptor_targets[] = {
      "cmd >&2",
      "cmd >&0000000000000000000000000000000000000001",
      "cmd >&$'0000000000000000000000000000000000000001'",
      "cmd >&-",
      "cmd >&\"2\"",
      "cmd >&$'2'",
      "cmd >&\"-\"",
  };
  for (uint32_t i = 0;
       i < sizeof(descriptor_targets) / sizeof(descriptor_targets[0]); i++) {
    ASSERT(parse(descriptor_targets[i], &graph) == SHELL_DEP_OK);
    ASSERT(count_doc_kind(&graph, SHELL_DOC_FILE) == 0 &&
           shell_dep_graph_validate(&graph).valid);
  }

  static const char *const close_suffix[] = {
      "cmd >&-file",
      "cmd >& -file",
      "cmd >& \\\n-file",
      "cmd >&\\\n-file",
  };
  for (size_t i = 0; i < sizeof(close_suffix) / sizeof(close_suffix[0]); i++) {
    ASSERT(parse(close_suffix[i], &graph) == SHELL_DEP_OK);
    int close_command = find_first_cmd(&graph);
    ASSERT(close_command >= 0 &&
           graph.nodes[close_command].cmd.token_count == 2 &&
           graph.nodes[close_command].cmd.token_lens[0] == 3 &&
           memcmp(graph.nodes[close_command].cmd.tokens[0], "cmd", 3) == 0 &&
           graph.nodes[close_command].cmd.token_lens[1] == 4 &&
           memcmp(graph.nodes[close_command].cmd.tokens[1], "file", 4) == 0 &&
           count_doc_kind(&graph, SHELL_DOC_FILE) == 0 &&
           has_edge_fds(&graph, SHELL_EDGE_FD_CLOSE, (uint32_t)close_command,
                        (uint32_t)close_command, 1, SHELL_DEP_FD_NONE) &&
           shell_dep_graph_validate(&graph).valid);
  }
  /* A suffix after a raw close marker is a word, not part of a redirection.
   * Compound tails cannot contain such a word. Never create an ownerless
   * execution event from it. */
  static const char *const invalid_compound[] = {
      "{ :; } >& -foo",
      "{ :; } 2>& -suffix",
      "( : ) <& -foo",
      "{ :; } >& \\\n-foo",
  };
  for (size_t i = 0; i < sizeof(invalid_compound) / sizeof(invalid_compound[0]);
       i++)
    ASSERT(parse(invalid_compound[i], &graph) == SHELL_DEP_EPARSE);
  ASSERT(parse("{ :; } >& -", &graph) == SHELL_DEP_OK &&
         shell_dep_graph_validate(&graph).valid);

  static const char long_path[] = "abcdefghijklmnopqrstuvwxyzabcdefghi";
  char long_legacy[sizeof("cmd >&") + sizeof(long_path)] = "cmd >&";
  strcat(long_legacy, long_path);
  ASSERT(parse(long_legacy, &graph) == SHELL_DEP_OK);
  ASSERT(find_file_doc(&graph, long_path) >= 0 &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("cmd >&foo{bar}", &graph) == SHELL_DEP_OK);
  ASSERT(find_file_doc(&graph, "foo{bar}") >= 0 &&
         shell_dep_graph_validate(&graph).valid);

  /* A bare dollar and unmatched bracket are literal pathname bytes. They must
   * not be promoted into dynamic filename nodes or descriptor duplication. */
  static const char *const literal_targets[] = {
      "$", "$:", "[", "[]", "file[part", "{literal$}",
  };
  for (uint32_t i = 0; i < sizeof(literal_targets) / sizeof(literal_targets[0]);
       i++) {
    char command_text[64];
    int written = snprintf(command_text, sizeof(command_text), "cmd >&%s",
                           literal_targets[i]);
    ASSERT(written > 0 && (size_t)written < sizeof(command_text));
    ASSERT(parse(command_text, &graph) == SHELL_DEP_OK);
    int literal_document = find_file_doc(&graph, literal_targets[i]);
    int literal_command = find_first_cmd(&graph);
    ASSERT(literal_document >= 0 && literal_command >= 0 &&
           (graph.nodes[literal_document].doc.flags &
            SHELL_DEP_DOC_FLAG_DYNAMIC_NAME) == 0 &&
           has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)literal_command,
                        (uint32_t)literal_document, 1, SHELL_DEP_FD_NONE) &&
           has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)literal_command,
                        (uint32_t)literal_document, 2, SHELL_DEP_FD_NONE) &&
           shell_dep_graph_validate(&graph).valid);
  }

  /* An unmatched bracket is a literal pathname byte even when the remaining
   * word has runtime expansion. A complete bracket glob, by contrast, could
   * become a descriptor number and is rejected below. */
  static const char *const dynamic_literal_targets[] = {
      "[$fd",
      "[]$fd",
      "file[[:digit:]]",
  };
  for (uint32_t i = 0;
       i < sizeof(dynamic_literal_targets) / sizeof(dynamic_literal_targets[0]);
       i++) {
    char command_text[64];
    int written = snprintf(command_text, sizeof(command_text), "cmd >&%s",
                           dynamic_literal_targets[i]);
    ASSERT(written > 0 && (size_t)written < sizeof(command_text));
    ASSERT(parse(command_text, &graph) == SHELL_DEP_OK);
    int dynamic_document = find_file_doc(&graph, dynamic_literal_targets[i]);
    int dynamic_command = find_first_cmd(&graph);
    ASSERT(dynamic_document >= 0 && dynamic_command >= 0 &&
           (graph.nodes[dynamic_document].doc.flags &
            SHELL_DEP_DOC_FLAG_DYNAMIC_NAME) != 0 &&
           has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)dynamic_command,
                        (uint32_t)dynamic_document, 1, SHELL_DEP_FD_NONE) &&
           has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)dynamic_command,
                        (uint32_t)dynamic_document, 2, SHELL_DEP_FD_NONE) &&
           shell_dep_graph_validate(&graph).valid);
  }

  ASSERT(parse("cmd >& >(consumer)", &graph) == SHELL_DEP_OK);
  int endpoint = find_endpoint(&graph);
  int command = find_first_cmd(&graph);
  ASSERT(endpoint >= 0 && command >= 0 &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)command,
                      (uint32_t)endpoint, 1, SHELL_DEP_FD_NONE) &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)command,
                      (uint32_t)endpoint, 2, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);

  /* Both process-substitution directions yield a pathname.  Writing through
   * the pathname produced by `<(...)` is cross-directional, so retain the
   * producer but do not invent a byte-flow route to it. */
  static const char *const cross_direction_process_substitutions[] = {
      "cmd >& <(producer)",
      "cmd >&<(producer)",
      "{ cmd; } >& <(producer)",
  };
  for (uint32_t i = 0; i < sizeof(cross_direction_process_substitutions) /
                               sizeof(cross_direction_process_substitutions[0]);
       i++) {
    ASSERT(parse(cross_direction_process_substitutions[i], &graph) ==
           SHELL_DEP_OK);
    bool byte_route = false;
    int outer = find_first_cmd(&graph);
    int nested = find_nth_cmd(&graph, 1);
    for (uint32_t edge = 0; edge < graph.edge_count; edge++)
      byte_route = byte_route || (graph.edges[edge].from == (uint32_t)outer &&
                                  graph.edges[edge].to == (uint32_t)nested);
    ASSERT(count_type(&graph, SHELL_NODE_CMD) == 2 &&
           count_type(&graph, SHELL_NODE_ENDPOINT) == 1 &&
           count_doc_kind(&graph, SHELL_DOC_FILE) == 0 && !byte_route &&
           shell_dep_graph_validate(&graph).valid);
  }

  static const char *const rejected[] = {
      "cmd >&$destination",
      "cmd >&~",
      "cmd >&*",
      "cmd >&[[:digit:]]",
      "cmd >&[[=a=]]",
      "cmd >&[[.a.]]",
      "cmd >&?(one|two)",
      "cmd >&*(one|two)",
      "cmd >&+(one|two)",
      "cmd >&@(one|two)",
      "cmd >&!(one|two)",
      "cmd >&\\\n~",
      "cmd >&2147483648",
      "cmd >&00000000000000000000000000000000002147483648",
      "cmd >&$'2147483648'",
      /* A command substitution may produce a descriptor number, `-`, or a
       * pathname. Do not claim the legacy combined-output topology for it. */
      "cmd >&$(printf 2)",
      "cmd >&`printf 2`",
      "cmd >&",
  };
  for (uint32_t i = 0; i < sizeof(rejected) / sizeof(rejected[0]); i++) {
    ASSERT(parse(rejected[i], &graph) == SHELL_DEP_EPARSE);
    ASSERT(graph.node_count == 0 && graph.edge_count == 0 &&
           graph.status == SHELL_DEP_STATUS_ERROR);
  }
  /* An empty combined-output pathname certainly fails: a shell-level error
   * which no dependency graph models. */
  static const char *const failed_empty[] = {
      "cmd >&''",
      "{ cmd; } >&\"\"",
  };
  for (uint32_t i = 0; i < sizeof(failed_empty) / sizeof(failed_empty[0]); i++)
    ASSERT(parse(failed_empty[i], &graph) == SHELL_DEP_EUNMODELED);
  pass_count++;
}

/* A named process-substitution descriptor remains a valid Bash descriptor
 * even if the nested command redirected away the stream it inherited from the
 * process-substitution pipe. Retain that pipe as setup-only endpoint state;
 * the later exact descriptor use is the first actual byte-flow relation. */
TEST(named_fd_unconnected_process_substitution_routes) {
  shell_dep_graph_t graph = {0};
  ASSERT(parse("exec {source}< <(printf payload >/tmp/named-source); "
               "cat <&\"$source\"",
               &graph) == SHELL_DEP_OK);
  int setup_owner = find_cmd_tokens(&graph, "exec", NULL);
  int payload = find_cmd_tokens(&graph, "printf", "payload");
  int consumer = find_cmd_tokens(&graph, "cat", NULL);
  int endpoint = find_endpoint(&graph);
  bool setup = false;
  bool flow = false;
  for (uint32_t edge = 0; edge < graph.edge_count; edge++) {
    const shell_dep_edge_t *item = &graph.edges[edge];
    if (!internal_relation(&graph, item))
      continue;
    setup = setup || (item->type == SHELL_EDGE_FD_OPEN &&
                      item->from == (uint32_t)endpoint &&
                      item->to == (uint32_t)setup_owner &&
                      item->source_fd == SHELL_DEP_FD_NONE &&
                      item->target_fd == SHELL_DEP_FD_NAMED &&
                      item->target_fd_name_len == 6 &&
                      memcmp(item->target_fd_name, "source", 6) == 0);
    flow =
        flow ||
        (item->type == SHELL_EDGE_SUBST && item->from == (uint32_t)endpoint &&
         item->to == (uint32_t)consumer &&
         item->source_fd == SHELL_DEP_FD_NONE && item->target_fd == 0);
  }
  ASSERT(setup_owner >= 0 && payload >= 0 && consumer >= 0 && endpoint >= 0 &&
         graph.nodes[endpoint].endpoint.reserved != 0 && setup && flow &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("exec {sink}> >(cat </tmp/named-sink); "
               "printf payload >&\"$sink\"",
               &graph) == SHELL_DEP_OK);
  setup_owner = find_cmd_tokens(&graph, "exec", NULL);
  int nested_consumer = find_cmd_tokens(&graph, "cat", NULL);
  int writer = find_cmd_tokens(&graph, "printf", "payload");
  endpoint = find_endpoint(&graph);
  setup = false;
  flow = false;
  uint32_t setup_edge = UINT32_MAX;
  for (uint32_t edge = 0; edge < graph.edge_count; edge++) {
    const shell_dep_edge_t *item = &graph.edges[edge];
    if (!internal_relation(&graph, item))
      continue;
    bool is_setup = item->type == SHELL_EDGE_FD_OPEN &&
                    item->from == (uint32_t)setup_owner &&
                    item->to == (uint32_t)endpoint &&
                    item->source_fd == SHELL_DEP_FD_NAMED &&
                    item->source_fd_name_len == 4 &&
                    memcmp(item->source_fd_name, "sink", 4) == 0 &&
                    item->target_fd == SHELL_DEP_FD_NONE;
    setup = setup || is_setup;
    if (is_setup)
      setup_edge = edge;
    flow = flow ||
           (item->type == SHELL_EDGE_WRITE && item->from == (uint32_t)writer &&
            item->to == (uint32_t)endpoint && item->source_fd == 1 &&
            item->target_fd == SHELL_DEP_FD_NONE);
  }
  ASSERT(setup_owner >= 0 && nested_consumer >= 0 && writer >= 0 &&
         endpoint >= 0 && graph.nodes[endpoint].endpoint.reserved != 0 &&
         setup && flow && shell_dep_graph_validate(&graph).valid);

  shell_dep_graph_t malformed = graph;
  ASSERT(setup_edge != UINT32_MAX);
  malformed.edges[setup_edge].type = SHELL_EDGE_WRITE;
  ASSERT(!shell_dep_graph_validate(&malformed).valid);

  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.max_nodes = 2;
  shell_dep_graph_t limited = {0};
  const char *limited_input =
      "exec {source}< <(printf payload >/tmp/named-source)";
  ASSERT(shell_dep_graph_parse(limited_input, strlen(limited_input), ".",
                               &limits, &limited) == SHELL_DEP_ETRUNC);
  ASSERT((limited.status & SHELL_DEP_STATUS_TRUNCATED) != 0 &&
         limited.node_count <= limits.max_nodes &&
         shell_dep_graph_validate(&limited).valid);
  pass_count++;
}

#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
#endif

TEST(named_fd_ifs_expansion_routes) {
  for (size_t i = 0; i < sizeof(shellsplit_test_ifs_routes) /
                             sizeof(shellsplit_test_ifs_routes[0]);
       i++) {
    const shellsplit_test_ifs_route_case_t *fixture =
        &shellsplit_test_ifs_routes[i];
    shell_dep_graph_t graph = {0};
    shell_dep_error_t status = parse(fixture->source, &graph);
    if (fixture->unmodeled) {
      ASSERT(status == SHELL_DEP_EUNMODELED);
      continue;
    }
    if (status != (fixture->supported ? SHELL_DEP_OK : SHELL_DEP_EPARSE))
      fprintf(stderr, "IFS route case %zu: %s (%d)\n", i, fixture->source,
              status);
    ASSERT(status == (fixture->supported ? SHELL_DEP_OK : SHELL_DEP_EPARSE));
    if (!fixture->supported) {
      ASSERT(graph.node_count == 0 && graph.edge_count == 0);
      continue;
    }
    int writer = find_cmd_tokens(&graph, "printf", "payload");
    int document = find_file_doc(&graph, "out");
    ASSERT(writer >= 0 && document >= 0);
    bool writes = has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)writer,
                               (uint32_t)document, 1, SHELL_DEP_FD_NONE);
    if (writes != fixture->writes)
      fprintf(stderr, "IFS route mismatch %zu: %s\n", i, fixture->source);
    ASSERT(writes == fixture->writes && shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

/* Nested shell evaluations receive the descriptor environment that the shell
 * would have at that exact expansion point.  In particular, ordinary command
 * words expand before their command's redirect list, while a redirect operand
 * and an expandable heredoc see only preceding entries in that list. */
TEST(named_fd_recursive_snapshot_timing) {
  shell_dep_graph_t graph = {0};

  static const char *const rejected[] = {
      "printf '%s' {fd}</tmp/in \"$(cat <&$fd)\"",
      "printf '%s' \"$(cat <&$fd)\" {fd}</tmp/in",
      "false && exec {fd}</tmp/in; printf '%s' \"$(cat <&$fd)\"",
      "true || exec {fd}</tmp/in && printf '%s' \"$(cat <&$fd)\"",
      "printf > >(cat <&$fd) {fd}</tmp/in",
      "cat <<EOF {fd}</tmp/in\n$(cat <&$fd)\nEOF\n",
  };
  for (uint32_t i = 0; i < sizeof(rejected) / sizeof(rejected[0]); i++) {
    ASSERT(parse(rejected[i], &graph) == SHELL_DEP_EPARSE);
    ASSERT(graph.status == SHELL_DEP_STATUS_ERROR && graph.node_count == 0 &&
           graph.edge_count == 0);
  }

  /* Reading a closed allocation is a certain descriptor error: no model. */
  ASSERT(parse("exec {fd}</tmp/in; exec {fd}<&-; printf '%s' \"$(cat <&$fd)\"",
               &graph) == SHELL_DEP_EUNMODELED);

  /* A preceding ordinary command persists its named allocation under the
   * default `varredir_close` setting. Its later command substitution receives
   * the exact descriptor state, rather than rediscovering raw source text. */
  ASSERT(parse("printf '%s' {fd}</tmp/in; printf '%s' \"$(cat <&$fd)\"",
               &graph) == SHELL_DEP_OK);
  int document = find_file_doc(&graph, "/tmp/in");
  int nested_cat = find_nth_cmd(&graph, 2);
  ASSERT(document >= 0 && nested_cat >= 0 &&
         has_edge_fds(&graph, SHELL_EDGE_READ, (uint32_t)document,
                      (uint32_t)nested_cat, SHELL_DEP_FD_NONE, 0) &&
         shell_dep_graph_validate(&graph).valid);

  /* Recursive parsing asks for a snapshot before the enclosing graph has
   * emitted every control edge. A right-hand substitution still receives the
   * proven AND-success descriptor state, while an OR bypass above is rejected
   * by the matrix before this case. */
  ASSERT(parse("exec {fd}</tmp/and-in && printf '%s' \"$(cat <&$fd)\"",
               &graph) == SHELL_DEP_OK);
  document = find_file_doc(&graph, "/tmp/and-in");
  nested_cat = find_nth_cmd(&graph, 2);
  ASSERT(document >= 0 && nested_cat >= 0 &&
         has_edge_fds(&graph, SHELL_EDGE_READ, (uint32_t)document,
                      (uint32_t)nested_cat, SHELL_DEP_FD_NONE, 0) &&
         shell_dep_graph_validate(&graph).valid);

  /* Duplicating an inherited numeric descriptor is a valid named binding,
   * even though it has no document endpoint to materialize in this graph. */
  static const char *const inherited_numeric[] = {
      "exec {fd}<&0; printf '%s' \"$(cat <&$fd)\"",
      "exec {fd}>&1; printf '%s' \"$(printf bytes >&$fd)\"",
  };
  for (uint32_t i = 0;
       i < sizeof(inherited_numeric) / sizeof(inherited_numeric[0]); i++) {
    ASSERT(parse(inherited_numeric[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }

  ASSERT(parse("exec {source}</tmp/in; exec {copy}<&$source; printf '%s' "
               "\"$(cat <&$copy)\"",
               &graph) == SHELL_DEP_OK);
  document = find_file_doc(&graph, "/tmp/in");
  nested_cat = find_nth_cmd(&graph, 3);
  ASSERT(document >= 0 && nested_cat >= 0 &&
         has_edge_fds(&graph, SHELL_EDGE_READ, (uint32_t)document,
                      (uint32_t)nested_cat, SHELL_DEP_FD_NONE, 0) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("exec {source}>/tmp/out; exec {copy}<&$source; printf '%s' "
               "\"$(printf bytes >&$copy)\"",
               &graph) == SHELL_DEP_OK);
  document = find_file_doc(&graph, "/tmp/out");
  int nested_printf = find_nth_cmd(&graph, 3);
  ASSERT(document >= 0 && nested_printf >= 0 &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)nested_printf,
                      (uint32_t)document, 1, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("printf {fd}</tmp/in > >(cat <&$fd)", &graph) == SHELL_DEP_OK);
  document = find_file_doc(&graph, "/tmp/in");
  ASSERT(document >= 0 && shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("cat {fd}</tmp/in <<EOF\n$(cat <&$fd)\nEOF\n", &graph) ==
         SHELL_DEP_OK);
  document = find_file_doc(&graph, "/tmp/in");
  ASSERT(document >= 0 && shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(decoded_assignment_targets_and_env_docs) {
  shell_dep_graph_t graph = {0};
  static const char *const spellings[] = {
      "export \"NAME=$(printf data)\"",
      "export NA\"ME\"=value",
      "export $'NA\\x4dE'=value",
      "export N\\AME=value",
      "export 'NAME=value'",
      "export \"NAME+=value\"",
  };
  for (size_t i = 0; i < sizeof(spellings) / sizeof(spellings[0]); i++) {
    ASSERT(parse(spellings[i], &graph) == SHELL_DEP_OK);
    const shell_dep_doc_t *env = NULL;
    for (uint32_t node = 0; node < graph.node_count; node++)
      if (graph.nodes[node].type == SHELL_NODE_DOC &&
          graph.nodes[node].doc.kind == SHELL_DOC_ENVVAR)
        env = &graph.nodes[node].doc;
    ASSERT(env != NULL && count_doc_kind(&graph, SHELL_DOC_ENVVAR) == 1);
    ASSERT(((env->flags & SHELL_DEP_DOC_FLAG_ENVVAR_APPEND) != 0) == (i == 5));
    size_t length = 0;
    size_t written = SIZE_MAX;
    char name[8] = {0};
    ASSERT(shell_dep_doc_env_name_length(env, &length) && length == 4 &&
           shell_dep_doc_write_env_name(env, name, sizeof(name), &written) &&
           written == 4 && memcmp(name, "NAME", 4) == 0 &&
           shell_dep_doc_env_name_equals(env, "NAME", 4) &&
           !shell_dep_doc_env_name_equals(env, "OTHER", 5));
    written = SIZE_MAX;
    ASSERT(!shell_dep_doc_write_env_name(env, name, 3, &written) &&
           written == 0 && memcmp(name, "NAME", 4) == 0);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    if (i == 0) {
      int command = find_cmd_tokens(&graph, "export", NULL);
      int producer = find_cmd_tokens(&graph, "printf", NULL);
      ASSERT(command >= 0 && producer >= 0 &&
             has_edge(&graph, SHELL_EDGE_SUBST, (uint32_t)producer,
                      (uint32_t)command));
    }
  }
  shell_dep_doc_t non_env = {.kind = SHELL_DOC_FILE};
  size_t rejected_length = SIZE_MAX;
  size_t rejected_written = SIZE_MAX;
  char rejected_name[10] = "untouched";
  ASSERT(!shell_dep_doc_env_name_length(&non_env, &rejected_length) &&
         rejected_length == 0 &&
         !shell_dep_doc_write_env_name(&non_env, rejected_name,
                                       sizeof(rejected_name),
                                       &rejected_written) &&
         rejected_written == 0 &&
         memcmp(rejected_name, "untouched", sizeof(rejected_name)) == 0 &&
         !shell_dep_doc_env_name_equals(&non_env, "NAME", 4));
  ASSERT(parse("NAME+=value command", &graph) == SHELL_DEP_OK);
  bool leading_append = false;
  for (uint32_t node = 0; node < graph.node_count; node++)
    if (graph.nodes[node].type == SHELL_NODE_DOC &&
        graph.nodes[node].doc.kind == SHELL_DOC_ENVVAR)
      leading_append =
          (graph.nodes[node].doc.flags & SHELL_DEP_DOC_FLAG_ENVVAR_APPEND) != 0;
  ASSERT(leading_append && shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("exec {fd}>/tmp/route; export OTHER=$(printf data); "
               "printf x >&$fd",
               &graph) == SHELL_DEP_OK);
  int document = find_file_doc(&graph, "/tmp/route");
  int writer = find_nth_cmd(&graph, count_type(&graph, SHELL_NODE_CMD) - 1);
  ASSERT(document >= 0 && writer >= 0 &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)writer,
                      (uint32_t)document, 1, SHELL_DEP_FD_NONE));
  ASSERT(parse("exec {fd}>/tmp/route; export \"OTHER=$(printf data)\"; "
               "printf x >&$fd",
               &graph) == SHELL_DEP_OK);
  document = find_file_doc(&graph, "/tmp/route");
  writer = find_nth_cmd(&graph, count_type(&graph, SHELL_NODE_CMD) - 1);
  ASSERT(document >= 0 && writer >= 0 &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)writer,
                      (uint32_t)document, 1, SHELL_DEP_FD_NONE));
  ASSERT(parse("exec {fd}>/tmp/route; declare OTHER=\"$(printf data)\"; "
               "printf x >&$fd",
               &graph) == SHELL_DEP_OK);
  int declaration = find_cmd_tokens(&graph, "declare", NULL);
  int producer = find_cmd_tokens(&graph, "printf", NULL);
  ASSERT(declaration >= 0 && producer >= 0 &&
         has_edge(&graph, SHELL_EDGE_SUBST, (uint32_t)producer,
                  (uint32_t)declaration));
  ASSERT(parse("exec {fd}>/tmp/route; export fd=$(printf data); "
               "printf x >&$fd",
               &graph) == SHELL_DEP_EPARSE);
  ASSERT(parse("exec {fd}>/tmp/route; export \"fd=$(printf data)\"; "
               "printf x >&$fd",
               &graph) == SHELL_DEP_EPARSE);
  ASSERT(parse("exec {left}>/tmp/left; exec {right}>/tmp/right; "
               "export \"left=$(printf data)\"; printf x >&$right",
               &graph) == SHELL_DEP_OK);
  document = find_file_doc(&graph, "/tmp/right");
  writer = find_nth_cmd(&graph, count_type(&graph, SHELL_NODE_CMD) - 1);
  ASSERT(document >= 0 && writer >= 0 &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)writer,
                      (uint32_t)document, 1, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

/* Keep the persistent named-FD resolver exercised across the forms that share
 * one logical descriptor while changing quoting, direction, scope, and
 * declaration semantics. These are parser-only fixtures: every accepted row
 * must yield an internally consistent effective-I/O graph. */
TEST(named_fd_route_cross_product_matrix) {
  static const struct {
    const char *command;
    shell_dep_error_t expected;
  } cases[] = {
      {"exec {out}>/tmp/out; printf x >&${out}", SHELL_DEP_OK},
      {"exec {out}>/tmp/out; printf x >&\"$out\"", SHELL_DEP_OK},
      {"exec {out}>>/tmp/out; printf x >&$out", SHELL_DEP_OK},
      {"exec {in}</tmp/in; exec {copy}<&$in; cat <&$copy", SHELL_DEP_OK},
      {"exec {both}<>/tmp/rw; cat <&$both; printf x >&$both", SHELL_DEP_OK},
      {"exec {out}>/tmp/out; exec {copy}>&$out; printf x >&$copy",
       SHELL_DEP_OK},
      {"exec {out}>/tmp/out; { printf x; } >&$out; printf y >&$out",
       SHELL_DEP_OK},
      {"exec {out}>/tmp/out; ( printf x >&$out ); printf y >&$out",
       SHELL_DEP_OK},
      {"exec {out}>/tmp/out; { printf x; } | cat; printf y >&$out",
       SHELL_DEP_OK},
      {"exec {out}>/tmp/out; printf x >&$out | cat; printf y >&$out",
       SHELL_DEP_OK},
      {"exec {out}>/tmp/out; printf \"$(printf nested >&$out)\"", SHELL_DEP_OK},
      {"exec {in}</tmp/in; printf \"$(cat <&$in)\"", SHELL_DEP_OK},
      {"exec {sink}> >(cat); printf \"$(printf nested >&$sink)\"",
       SHELL_DEP_OK},
      {"{ printf root; } > >(printf one; printf two)", SHELL_DEP_OK},
      {"{ printf root; } < <(printf one; printf two)", SHELL_DEP_OK},
      {"exec {out}>/tmp/out; unset -f 'out'; printf x >&$out", SHELL_DEP_OK},
      {"exec {out}>/tmp/out; unset -n 'out'; printf x >&$out", SHELL_DEP_OK},
      {"exec {out}>/tmp/out; command -p unset -f out; printf x >&$out",
       SHELL_DEP_OK},
      {"exec {out}>/tmp/out; builtin unset -f out; printf x >&$out",
       SHELL_DEP_OK},
      {"exec {out}>/tmp/out; command -V unset; printf x >&$out", SHELL_DEP_OK},
      {"exec {out}>/tmp/out; command -v unset; printf x >&$out", SHELL_DEP_OK},
      {"exec {out}>/tmp/out; command -p -- unset -f out; printf x >&$out",
       SHELL_DEP_OK},
      {"exec {out}>/tmp/out; command >/tmp/log -- unset -f out; "
       "printf x >&$out",
       SHELL_DEP_OK},
      {"exec {out}>/tmp/out; builtin -p unset; printf x >&$out", SHELL_DEP_OK},
      {"exec {out}>/tmp/out; declare 'out'; printf x >&$out", SHELL_DEP_OK},
      {"exec {out}>/tmp/out; out=99 export out; printf x >&$out",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/out; out=99 command export out; printf x >&$out",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/out; out=99 builtin export out; printf x >&$out",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/out; out=99 export o'u't; printf x >&$out",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/out; ou\\\nt=99 export ou\\\nt; printf x >&$out",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/out; out=99 declare -x out; printf x >&$out",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/out; out=99 typeset +x -x out; printf x >&$out",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/out; out=99 export -n out; printf x >&$out",
       SHELL_DEP_OK},
      {"exec {out}>/tmp/out; out=99 declare -p -x out; printf x >&$out",
       SHELL_DEP_OK},
      {"exec {out}>/tmp/out; readonly -p; printf x >&$out", SHELL_DEP_OK},
      {"exec {out}>/tmp/out; exec {copy}>&$out; unset copy; "
       "printf x >&$out",
       SHELL_DEP_OK},
      {"exec {out}>/tmp/out; exec {copy}>&$out; unset out; "
       "printf x >&$copy",
       SHELL_DEP_OK},
      {"exec {in}</tmp/in; exec {copy}<&$in; unset in; cat <&$copy",
       SHELL_DEP_OK},
      {"exec {out}>/tmp/out; exec {out}>&$out; printf x >&$out", SHELL_DEP_OK},
      {"exec {out}>/tmp/out; { exec {copy}>&$out; printf x >&$copy; }; "
       "printf y >&$copy",
       SHELL_DEP_OK},
      {"exec {out}>/tmp/out; ( exec {copy}>&$out; printf x >&$copy ); "
       "printf y >&$out",
       SHELL_DEP_OK},
      {"exec {out}>/tmp/out; printf \"$(exec {copy}>&$out; "
       "printf x >&$copy)\"",
       SHELL_DEP_OK},
      {"exec {out}>/tmp/out; exec {sink}> >(cat); printf x >&$sink",
       SHELL_DEP_OK},
      {"exec {out}>/tmp/out; printf '%s' -v out; printf x >&$out",
       SHELL_DEP_OK},
      {"exec {out}>/tmp/out; printf -- -v out; printf x >&$out", SHELL_DEP_OK},
      {"exec {left}>/tmp/left; exec {right}>/tmp/right; printf -vleft value; "
       "printf x >&$right",
       SHELL_DEP_OK},
      {"exec {out}>/tmp/out; unset -- 'out'; printf x >&$out",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/out; printf -v out value; printf x >&$out",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/out; printf -vout value; printf x >&$out",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/out; printf -v'o'ut value; printf x >&$out",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/out; printf > /tmp/log -v out value; printf x >&$out",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/out; printf \"$format\"; printf x >&$out",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/out; declare -n ref=out; ref=1; printf x >&$out",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/first; readonly out; exec {out}>/tmp/second; "
       "printf x >&$out",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/first; declare -r out; exec {out}>/tmp/second; "
       "printf x >&$out",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/first; typeset -r out; exec {out}>/tmp/second; "
       "printf x >&$out",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/first; command -p readonly out; "
       "exec {out}>/tmp/second; printf x >&$out",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/out; set -o posix; out=1 export marker=1; "
       "printf x >&$out",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/out; export out=value; printf x >&$out",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/out; command -p unset out; printf x >&$out",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/out; builtin unset out; printf x >&$out",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/out; command -p printf -v out value; printf x >&$out",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/out; builtin export out=value; printf x >&$out",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/out; command unset \"$target\"; printf x >&$out",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/out; command -- unset out; printf x >&$out",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/out; builtin -- unset out; printf x >&$out",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/out; { exec {copy}>&$out; printf x >&$copy; } | cat; "
       "printf y >&$copy",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/out; ( exec {copy}>&$out; printf x >&$copy ); "
       "printf y >&$copy",
       SHELL_DEP_EPARSE},
      {"exec {out}>/tmp/out; exec {missing}>&-; printf x >&$out",
       SHELL_DEP_EPARSE},
      /* Writing a closed allocation is a certain descriptor error. */
      {"exec {out}>/tmp/out; exec {out}>&-; printf x >&$out",
       SHELL_DEP_EUNMODELED},
  };
  shell_dep_graph_t graph = {0};
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_dep_error_t parsed = parse(cases[i].command, &graph);
    if (parsed != cases[i].expected)
      fprintf(stderr, "named FD matrix row %zu returned %d, expected %d: %s\n",
              i, parsed, cases[i].expected, cases[i].command);
    ASSERT(parsed == cases[i].expected);
    if (cases[i].expected == SHELL_DEP_OK) {
      shell_dep_graph_validation_t validation =
          shell_dep_graph_validate(&graph);
      if (!validation.valid)
        fprintf(stderr, "named FD matrix invalid row %zu: %s (%s)\n", i,
                cases[i].command, validation.errors[0].msg);
      ASSERT(validation.valid);
      if (strcmp(cases[i].command, "exec {out}>>/tmp/out; printf x >&$out") ==
          0) {
        bool append_setup = false;
        bool materialized_append = false;
        for (uint32_t edge = 0; edge < graph.edge_count; edge++) {
          const shell_dep_edge_t *current = &graph.edges[edge];
          if (!internal_relation(&graph, current))
            continue;
          append_setup =
              append_setup ||
              (current->type == SHELL_EDGE_FD_OPEN &&
               (current->flags & SHELL_DEP_EDGE_FLAG_FD_OPEN_APPEND) != 0);
          /* The unhandled open must succeed for `>&$out` to be valid. */
          materialized_append =
              materialized_append ||
              (current->type == SHELL_EDGE_APPEND &&
               current->flags == SHELL_DEP_EDGE_FLAG_REQUIRED);
        }
        ASSERT(append_setup && materialized_append);
      }
    } else
      ASSERT(graph.status == SHELL_DEP_STATUS_ERROR && graph.node_count == 0 &&
             graph.edge_count == 0);
  }
  pass_count++;
}

/* --- CWD TRACKING --- */

TEST(cwd_matrix) {
  static const struct {
    const char *command;
    const char *initial_cwd;
    const char *expected_cwd;
  } cases[] = {
      {"cd ../foo && ls", "/home/user", NULL},
      {"cd /tmp && ls", "/home/user", "/tmp"},
      {"cd && ls", "/home/user", NULL},
      {"cd .. && pwd", "/home/user/docs", "/home/user"},
      {"cd ./foo && ls", "/home/user", "/home/user/foo"},
      {"cd ../../foo && ls", "/home/user", NULL},
      {"cd /../../foo && pwd", "/home/user", "/foo"},
      {"cd /tmp//nested/../final && ls", "/home/user", NULL},
      {"cd .. && pwd", ".", ".."},
      {"cd ../../foo && pwd", ".", NULL},
      {"cd ./a/../.. && pwd", ".", NULL},
      {"cd ./a/.. && pwd", ".", NULL},
      {"ls", ".", "."},
  };

  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_dep_graph_t g;
    ASSERT(parse_cwd(cases[i].command, cases[i].initial_cwd, &g) ==
           SHELL_DEP_OK);
    uint32_t expected_commands =
        i + 1 == sizeof(cases) / sizeof(cases[0]) ? 1u : 2u;
    ASSERT(count_type(&g, SHELL_NODE_CMD) == expected_commands);
    int command_index = find_nth_cmd(&g, expected_commands - 1);
    ASSERT(command_index >= 0);
    ASSERT(g.nodes[command_index].cmd.cwd_known ==
           (cases[i].expected_cwd != NULL));
    if (cases[i].expected_cwd)
      ASSERT_STR_EQ(get_cwd_str(&g, g.nodes[command_index].cmd.cwd_offset),
                    cases[i].expected_cwd);
    shell_dep_graph_validation_t validation = shell_dep_graph_validate(&g);
    ASSERT(validation.valid);
    ASSERT(validation.error_count == 0);
  }
  pass_count++;
}

TEST(cwd_decoded_operand_matrix) {
  static const struct {
    const char *command;
    const char *initial_cwd;
    const char *expected_cwd;
  } static_cases[] = {
      {"cd \"/tmp\" && pwd", "/home/user", "/tmp"},
      {"c'd' '/tmp' && pwd", "/home/user", "/tmp"},
      {"cd /tmp\\ dir && pwd", "/home/user", "/tmp dir"},
      {"cd /tmp$ && pwd", "/home/user", "/tmp$"},
      {"cd /tmp[part && pwd", "/home/user", "/tmp[part"},
      {"cd /tmp{part} && pwd", "/home/user", "/tmp{part}"},
      {"cd $'\\x2ftmp' && pwd", "/home/user", "/tmp"},
      {"cd -e /tmp && pwd", "/home/user", "/tmp"},
      {"cd -PL /tmp && pwd", "/home/user", "/tmp"},
      {"cd /tmp > log && pwd", "/home/user", "/tmp"},
      {"cd /tmp >&log && pwd", "/home/user", "/tmp"},
      {"command cd /tmp && pwd", "/home/user", "/tmp"},
      {"command -p cd /tmp && pwd", "/home/user", "/tmp"},
      {"builtin cd /tmp && pwd", "/home/user", "/tmp"},
      {"command builtin cd /tmp && pwd", "/home/user", "/tmp"},
      {"CDPREFIX=1 command cd /tmp && pwd", "/home/user", "/tmp"},
  };
  for (size_t i = 0; i < sizeof(static_cases) / sizeof(static_cases[0]); i++) {
    shell_dep_graph_t graph;
    ASSERT(parse_cwd(static_cases[i].command, static_cases[i].initial_cwd,
                     &graph) == SHELL_DEP_OK);
    int pwd = find_nth_cmd(&graph, count_type(&graph, SHELL_NODE_CMD) - 1);
    ASSERT(pwd >= 0);
    ASSERT(graph.nodes[pwd].cmd.cwd_known);
    ASSERT_STR_EQ(get_cwd_str(&graph, graph.nodes[pwd].cmd.cwd_offset),
                  static_cases[i].expected_cwd);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }

  static const char *const dynamic_cases[] = {
      "cd ~ && pwd",
      "cd ~/project && pwd",
      "cd && pwd",
      "cd $HOME; pwd",
      "cd ${HOME}; pwd",
      "cd \"$HOME\"; pwd",
      "cd $(pwd); pwd",
      "cd `pwd`; pwd",
      "cd *.d; pwd",
      "cd /tmp[ab]; pwd",
      "cd /tmp{left,right}; pwd",
      "cd /tmp@(left|right); pwd",
      "cd ~other; pwd",
      "cd <(pwd); pwd",
      "cd -; pwd",
      "cd -P -; pwd",
      "cd - $MAYBE; pwd",
      "cd - \"$@\"; pwd",
      "cd - >output.txt; pwd",
      "cd -P /tmp; pwd",
      "cd -LP /tmp; pwd",
      "cd -Pe /tmp; pwd",
      "cd -@ /tmp; pwd",
      "cd \"$option\" /tmp; pwd",
      "cd project; pwd",
      "cd project/subdir; pwd",
      "cd relative\\ dir; pwd",
      "cd foo//bar; pwd",
      "cd -- -; pwd",
      "cd '$HOME'; pwd",
      "cd '$HOME/project'; pwd",
      "cd '$HOME-suffix'; pwd",
      "cd \\$HOME; pwd",
      "cd $'\\044HOME/project'; pwd",
  };
  for (size_t i = 0; i < sizeof(dynamic_cases) / sizeof(dynamic_cases[0]);
       i++) {
    shell_dep_graph_t graph;
    ASSERT(parse_cwd(dynamic_cases[i], "/home/user", &graph) == SHELL_DEP_OK);
    int pwd = find_nth_cmd(&graph, count_type(&graph, SHELL_NODE_CMD) - 1);
    ASSERT(pwd >= 0);
    ASSERT(!graph.nodes[pwd].cmd.cwd_known);
    ASSERT_STR_EQ(get_cwd_str(&graph, graph.nodes[pwd].cmd.cwd_offset),
                  "/home/user");
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }

  static const char *const failed_cd_cases[] = {
      "cd - extra; pwd", "cd - \"$MAYBE\"; pwd", "cd /tmp extra; pwd",
      "cd /tmp -P; pwd", "cd /tmp --; pwd",      "cd -x; pwd",
      "cd ''; pwd",      "cd -- ''; pwd",        "cd --help; pwd",
  };
  for (size_t i = 0; i < sizeof(failed_cd_cases) / sizeof(failed_cd_cases[0]);
       i++) {
    shell_dep_graph_t graph;
    ASSERT(parse_cwd(failed_cd_cases[i], "/home/user", &graph) == SHELL_DEP_OK);
    int pwd = find_cmd_tokens(&graph, "pwd", NULL);
    ASSERT(pwd >= 0);
    ASSERT(graph.nodes[pwd].cmd.cwd_known);
    ASSERT_STR_EQ(get_cwd_str(&graph, graph.nodes[pwd].cmd.cwd_offset),
                  "/home/user");
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }

  shell_dep_graph_t graph;
  shell_dep_limits_t small_cwd_limits = SHELL_DEP_LIMITS_DEFAULT;
  small_cwd_limits.cwd_buf_size = 12;
  memset(&graph, 0, sizeof(graph));
  ASSERT(shell_dep_graph_parse("cd /tmp; pwd", strlen("cd /tmp; pwd"),
                               "/home/user", &small_cwd_limits,
                               &graph) == SHELL_DEP_ETRUNC);
  int pwd = find_cmd_tokens(&graph, "pwd", NULL);
  ASSERT(pwd >= 0);
  ASSERT(!graph.nodes[pwd].cmd.cwd_known);
  ASSERT((graph.status & SHELL_DEP_STATUS_TRUNCATED) != 0);

  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  memset(&graph, 0, sizeof(graph));
  ASSERT(shell_dep_graph_parse("cd $'\\x2ftmp'; pwd",
                               strlen("cd $'\\x2ftmp'; pwd"), "/home/user",
                               &limits, &graph) == SHELL_DEP_OK);
  int document = find_doc(&graph, SHELL_DOC_FILE);
  ASSERT(document >= 0);
  ASSERT_STRN_EQ(graph.nodes[document].doc.path,
                 graph.nodes[document].doc.path_len, "$'\\x2ftmp'");
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

/* Every cd is a command. Its redirect setup and nested commands execute in
 * the incoming directory, before the tracked CWD transition. */
TEST(cd_graph_visible_effects) {
  shell_dep_graph_t graph = {0};
  ASSERT(parse_cwd("cd /tmp", "/home/user", &graph) == SHELL_DEP_OK);
  ASSERT(count_type(&graph, SHELL_NODE_CMD) == 1 &&
         count_edge_type(&graph, SHELL_EDGE_CWD) == 1);

  ASSERT(parse_cwd("printf before; cd /tmp >/tmp/redirect; pwd", "/home/user",
                   &graph) == SHELL_DEP_OK);
  int before = find_cmd_tokens(&graph, "printf", NULL);
  int cd = find_cmd_tokens(&graph, "cd", NULL);
  int pwd = find_cmd_tokens(&graph, "pwd", NULL);
  int redirect = find_file_doc(&graph, "/tmp/redirect");
  ASSERT(before >= 0 && cd >= 0 && pwd >= 0 && redirect >= 0);
  ASSERT(has_edge(&graph, SHELL_EDGE_SEQ, (uint32_t)before, (uint32_t)cd) &&
         has_edge(&graph, SHELL_EDGE_SEQ, (uint32_t)cd, (uint32_t)pwd) &&
         has_edge(&graph, SHELL_EDGE_WRITE, (uint32_t)cd, (uint32_t)redirect) &&
         !has_edge(&graph, SHELL_EDGE_ARG, (uint32_t)cd, (uint32_t)redirect));
  ASSERT_STR_EQ(get_cwd_str(&graph, graph.nodes[cd].cmd.cwd_offset),
                "/home/user");
  ASSERT_STR_EQ(get_cwd_str(&graph, graph.nodes[pwd].cmd.cwd_offset), "/tmp");
  ASSERT(shell_dep_graph_validate(&graph).valid);

  ASSERT(parse_cwd("printf before; cd /tmp \\\n>out; pwd", "/home/user",
                   &graph) == SHELL_DEP_OK);
  cd = find_cmd_tokens(&graph, "cd", NULL);
  pwd = find_cmd_tokens(&graph, "pwd", NULL);
  redirect = find_file_doc(&graph, "out");
  ASSERT(cd >= 0 && pwd >= 0 && redirect >= 0 &&
         has_edge(&graph, SHELL_EDGE_WRITE, (uint32_t)cd, (uint32_t)redirect) &&
         !has_edge(&graph, SHELL_EDGE_ARG, (uint32_t)cd, (uint32_t)redirect));
  ASSERT_STR_EQ(get_cwd_str(&graph, graph.nodes[cd].cmd.cwd_offset),
                "/home/user");
  ASSERT_STR_EQ(get_cwd_str(&graph, graph.nodes[pwd].cmd.cwd_offset), "/tmp");
  ASSERT(shell_dep_graph_validate(&graph).valid);

  ASSERT(parse_cwd("cd \"$(printf /tmp)\"; pwd", "/home/user", &graph) ==
         SHELL_DEP_OK);
  cd = find_cmd_tokens(&graph, "cd", NULL);
  int producer = find_cmd_tokens(&graph, "printf", NULL);
  pwd = find_cmd_tokens(&graph, "pwd", NULL);
  ASSERT(cd >= 0 && producer >= 0 && pwd >= 0 &&
         has_edge(&graph, SHELL_EDGE_SUBST, (uint32_t)producer, (uint32_t)cd) &&
         !graph.nodes[pwd].cmd.cwd_known &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse_cwd("cd /tmp > >(cat); pwd", "/home/user", &graph) ==
         SHELL_DEP_OK);
  cd = find_cmd_tokens(&graph, "cd", NULL);
  int consumer = find_cmd_tokens(&graph, "cat", NULL);
  ASSERT(cd >= 0 && consumer >= 0 &&
         count_edge_type(&graph, SHELL_EDGE_SUBST) != 0 &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse_cwd("cd /tmp {fd}>out; printf x >&$fd", "/home/user", &graph) ==
         SHELL_DEP_OK);
  cd = find_cmd_tokens(&graph, "cd", NULL);
  int writer = find_cmd_tokens(&graph, "printf", NULL);
  redirect = find_file_doc(&graph, "out");
  ASSERT(cd >= 0 && writer >= 0 && redirect >= 0 &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)writer,
                      (uint32_t)redirect, 1, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);
  ASSERT_STR_EQ(get_cwd_str(&graph, graph.nodes[cd].cmd.cwd_offset),
                "/home/user");
  ASSERT_STR_EQ(get_cwd_str(&graph, graph.nodes[writer].cmd.cwd_offset),
                "/tmp");

  /* Redirect setup fails before `cd` executes. A certain failure is a
   * shell-level error which no dependency graph models; where the setup may
   * fail, the following command runs in either directory, so neither the
   * precomputed target nor the incoming directory is committed. */
  ASSERT(parse_cwd("cd /tmp 4>\"\"; printf x >out", "/home/user", &graph) ==
         SHELL_DEP_EUNMODELED);
  ASSERT(parse_cwd("cd /tmp 4>/missing/x; printf x >out", "/home/user",
                   &graph) == SHELL_DEP_OK);
  cd = find_cmd_tokens(&graph, "cd", NULL);
  writer = find_cmd_tokens(&graph, "printf", NULL);
  redirect = find_file_doc(&graph, "out");
  ASSERT(cd >= 0 && writer >= 0 && redirect >= 0 &&
         !graph.nodes[writer].cmd.cwd_known &&
         shell_dep_graph_validate(&graph).valid);

  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  ASSERT(shell_dep_graph_parse("cd /tmp >/tmp/redirect",
                               strlen("cd /tmp >/tmp/redirect"), "/home/user",
                               &limits, &graph) == SHELL_DEP_OK);
  cd = find_cmd_tokens(&graph, "cd", NULL);
  redirect = find_file_doc(&graph, "/tmp/redirect");
  ASSERT(cd >= 0 && redirect >= 0 &&
         has_edge(&graph, SHELL_EDGE_WRITE, (uint32_t)cd, (uint32_t)redirect) &&
         !has_edge(&graph, SHELL_EDGE_ARG, (uint32_t)cd, (uint32_t)redirect) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(shell_dep_graph_parse("printf before; cd /tmp; pwd",
                               strlen("printf before; cd /tmp; pwd"),
                               "/home/user", &limits, &graph) == SHELL_DEP_OK);
  before = find_cmd_tokens(&graph, "printf", NULL);
  cd = find_cmd_tokens(&graph, "cd", NULL);
  pwd = find_cmd_tokens(&graph, "pwd", NULL);
  ASSERT(before >= 0 && cd >= 0 && pwd >= 0 &&
         has_edge(&graph, SHELL_EDGE_SEQ, (uint32_t)before, (uint32_t)cd) &&
         has_edge(&graph, SHELL_EDGE_SEQ, (uint32_t)cd, (uint32_t)pwd) &&
         shell_dep_graph_validate(&graph).valid);

  /* The incoming PWD binding supplies cd's own redirect. Its implicit write
   * happens later and must not erase that command's already installed I/O. */
  ASSERT(parse_cwd("exec {PWD}>/tmp/cd-route; cd / 1>&$PWD; printf x",
                   "/workspace", &graph) == SHELL_DEP_OK);
  cd = find_cmd_tokens(&graph, "cd", NULL);
  redirect = find_file_doc(&graph, "/tmp/cd-route");
  writer = find_cmd_tokens(&graph, "printf", NULL);
  ASSERT(cd >= 0 && redirect >= 0 && writer >= 0 &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)cd,
                      (uint32_t)redirect, 1, SHELL_DEP_FD_NONE) &&
         !has_edge(&graph, SHELL_EDGE_WRITE, (uint32_t)writer,
                   (uint32_t)redirect));
  ASSERT_STR_EQ(get_cwd_str(&graph, graph.nodes[cd].cmd.cwd_offset),
                "/workspace");
  ASSERT_STR_EQ(get_cwd_str(&graph, graph.nodes[writer].cmd.cwd_offset), "/");
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

/* A finished source operation must not poison independent consumers of
 * previously retained graph metadata, even if its scratch was exhausted. */
TEST(file_identity_after_source_scratch_exhaustion) {
  shell_dep_graph_t graph;
  ASSERT(parse_cwd("cat <foo", "/", &graph) == SHELL_DEP_OK);
  int file = find_file_doc(&graph, "foo");
  ASSERT(file >= 0);
  const shell_dep_doc_t *doc = &graph.nodes[file].doc;
  char text[16];
  shell_dep_file_identity_t identity;
  ASSERT(shell_dep_doc_file_identity_write(&graph, doc, text, sizeof(text),
                                           &identity));
  ASSERT_STR_EQ(text, "/foo");

  /* More indexed candidates than the default inline bracket storage. The
   * fast parser intentionally has no external workspace in this call. */
  static const char source[] =
      "a[1]=a b[1]=a c[1]=a d[1]=a e[1]=a f[1]=a g[1]=a h[1]=a i[1]=a";
  shell_parse_result_t result;
  ASSERT(shell_parse_fast(source, sizeof(source) - 1, NULL, &result) ==
         SHELL_ETRUNC);
  ASSERT(result.status == SHELL_STATUS_TRUNCATED && result.count == 0);
  ASSERT(shell_dep_doc_file_identity_write(&graph, doc, text, sizeof(text),
                                           &identity));
  ASSERT_STR_EQ(text, "/foo");
  ASSERT(identity.length == 4 && identity.absolute &&
         !identity.requires_directory);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

/* Empty comparison operands require an exact semantic-word measurement.
 * Validator results, like FILE identities, must not depend on an unrelated
 * earlier operation's resource failure. */
TEST(graph_validation_after_source_scratch_exhaustion) {
  static const char *const cases[] = {"[[ '' -nt file ]]", "cat <foo",
                                      "echo x | cat", "echo /a"};
  static const char source[] =
      "a[1]=a b[1]=a c[1]=a d[1]=a e[1]=a f[1]=a g[1]=a h[1]=a i[1]=a";
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    ASSERT(parse_cwd(cases[i], "/", &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    shell_parse_result_t result;
    ASSERT(shell_parse_fast(source, sizeof(source) - 1, NULL, &result) ==
           SHELL_ETRUNC);
    ASSERT(result.status == SHELL_STATUS_TRUNCATED && result.count == 0);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

/* A trailing separator or terminal `.` keeps one lexical identity but makes
 * the lookup require a directory; the identity bytes must not change. */
TEST(file_identity_requires_directory) {
  static const struct {
    const char *source;
    const char *word;
    bool requires_directory;
  } cases[] = {
      {": >regular", "regular", false},
      {": >regular/", "regular/", true},
      {": >regular/.", "regular/.", true},
      {": >regular//", "regular//", true},
      {": >.", ".", true},
      {": >a/./b", "a/./b", false},
      {": >a/..", "a/..", false},
      {": >a..", "a..", false},
      {": >a.", "a.", false},
      {": >'a/'", "'a/'", true},
      {": >\\a\\/", "\\a\\/", true},
      {": >/", "/", true},
      {": >/tmp/regular//", "/tmp/regular//", true},
  };
  char baseline[SHELL_DEP_CWD_BUF_SIZE];
  shell_dep_file_identity_t base_identity;
  shell_dep_graph_t graph;
  ASSERT(parse_cwd(": >regular", "/tmp", &graph) == SHELL_DEP_OK);
  int plain = find_file_doc(&graph, "regular");
  ASSERT(plain >= 0 && shell_dep_doc_file_identity_write(
                           &graph, &graph.nodes[plain].doc, baseline,
                           sizeof(baseline), &base_identity));
  ASSERT(!base_identity.requires_directory && base_identity.absolute);
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    ASSERT(parse_cwd(cases[i].source, "/tmp", &graph) == SHELL_DEP_OK);
    int file = find_file_doc(&graph, cases[i].word);
    ASSERT(file >= 0);
    char text[SHELL_DEP_CWD_BUF_SIZE];
    shell_dep_file_identity_t identity;
    ASSERT(shell_dep_doc_file_identity_write(&graph, &graph.nodes[file].doc,
                                             text, sizeof(text), &identity));
    ASSERT(identity.requires_directory == cases[i].requires_directory);
    ASSERT(identity.length == strlen(text));
  }
  /* The three spellings of one name still share one identity. */
  static const char *const same[] = {": >regular/", ": >regular/.",
                                     ": >/tmp/regular//"};
  for (size_t i = 0; i < sizeof(same) / sizeof(same[0]); i++) {
    ASSERT(parse_cwd(same[i], "/tmp", &graph) == SHELL_DEP_OK);
    int file = -1;
    for (uint32_t n = 0; n < graph.node_count; n++)
      if (graph.nodes[n].type == SHELL_NODE_DOC &&
          graph.nodes[n].doc.kind == SHELL_DOC_FILE)
        file = (int)n;
    ASSERT(file >= 0);
    char text[SHELL_DEP_CWD_BUF_SIZE];
    shell_dep_file_identity_t identity;
    ASSERT(shell_dep_doc_file_identity_write(&graph, &graph.nodes[file].doc,
                                             text, sizeof(text), &identity));
    ASSERT(identity.length == base_identity.length &&
           memcmp(text, baseline, identity.length) == 0 &&
           identity.absolute == base_identity.absolute &&
           identity.requires_directory);
  }
  /* Dynamic paths have no identity, so no facts either. */
  ASSERT(parse_cwd(": >$target/", "/tmp", &graph) == SHELL_DEP_OK);
  for (uint32_t n = 0; n < graph.node_count; n++) {
    char text[SHELL_DEP_CWD_BUF_SIZE];
    shell_dep_file_identity_t identity = {1, true, true};
    if (graph.nodes[n].type == SHELL_NODE_DOC &&
        graph.nodes[n].doc.kind == SHELL_DOC_FILE)
      ASSERT(!shell_dep_doc_file_identity_write(
                 &graph, &graph.nodes[n].doc, text, sizeof(text), &identity) &&
             identity.length == 0 && !identity.absolute &&
             !identity.requires_directory);
  }
  pass_count++;
}

/* The word after `>&` or `<&` is the NUMBER operand, so the operator that
 * touches it starts a fresh redirect: `2>&1>f` is `2>&1` and then `>f`, just as
 * with a space before `>f`. Reading `1>` as a descriptor prefix leaves `f` an
 * argument and, for a test builtin name, a command nothing inventoried. */
TEST(duplication_operand_does_not_take_the_next_redirect) {
  static const struct {
    const char *joined, *spaced;
  } pairs[] = {
      {"echo hi 2>&1>/dev/null", "echo hi 2>&1 >/dev/null"},
      {"echo hi >&2>f z", "echo hi >&2 >f z"},
      {"echo hi >&2>>f", "echo hi >&2 >>f"},
      {"echo hi <&0>f", "echo hi <&0 >f"},
      {"echo hi >&2<f", "echo hi >&2 <f"},
      {"echo hi >&1>f 2>g", "echo hi >&1 >f 2>g"},
      {"echo hi >&2>f>g", "echo hi >&2 >f >g"},
      {"echo hi >&2>&1>f", "echo hi >&2 >&1 >f"},
      {"echo hi 2>&1|cat", "echo hi 2>&1 |cat"},
      {">&2>x", ">&2 >x"},
      {">&2>test", ">&2 >test"},
      {">&2>[", ">&2 >["},
      {">&2>[ x ]", ">&2 >[ x ]"},
      {"2>&1>test", "2>&1 >test"},
      {"{ echo hi 2>&1>f; }", "{ echo hi 2>&1 >f; }"},
  };
  for (size_t i = 0; i < sizeof(pairs) / sizeof(pairs[0]); i++) {
    shell_dep_graph_t joined, spaced;
    ASSERT(parse(pairs[i].joined, &joined) == SHELL_DEP_OK);
    ASSERT(parse(pairs[i].spaced, &spaced) == SHELL_DEP_OK);
    bool same = joined.node_count == spaced.node_count &&
                joined.edge_count == spaced.edge_count;
    uint32_t commands = count_type(&joined, SHELL_NODE_CMD);
    same = same && commands == count_type(&spaced, SHELL_NODE_CMD);
    for (uint32_t c = 0; same && c < commands; c++) {
      const shell_dep_cmd_t *a = &joined.nodes[find_nth_cmd(&joined, c)].cmd;
      const shell_dep_cmd_t *b = &spaced.nodes[find_nth_cmd(&spaced, c)].cmd;
      same = a->token_count == b->token_count;
      for (uint32_t t = 0; same && t < a->token_count; t++)
        same = a->token_lens[t] == b->token_lens[t] &&
               !memcmp(a->tokens[t], b->tokens[t], a->token_lens[t]);
    }
    if (!same)
      printf("    %s differs from %s (nodes %u/%u, edges %u/%u)\n",
             pairs[i].joined, pairs[i].spaced, joined.node_count,
             spaced.node_count, joined.edge_count, spaced.edge_count);
    ASSERT(same);
  }
  /* The target is a redirect operand, not an argument or a command. */
  shell_dep_graph_t g;
  ASSERT(parse("echo hi 2>&1>/dev/null", &g) == SHELL_DEP_OK);
  ASSERT(g.nodes[find_nth_cmd(&g, 0)].cmd.token_count == 2);
  ASSERT(parse(">&2>test", &g) == SHELL_DEP_OK);
  ASSERT(g.nodes[find_nth_cmd(&g, 0)].cmd.token_count == 0);
  ASSERT(parse("echo $(echo hi 2>&1>f)", &g) == SHELL_DEP_OK);
  ASSERT(count_type(&g, SHELL_NODE_CMD) == 2);
  ASSERT(g.nodes[find_nth_cmd(&g, 1)].cmd.token_count == 2);
  pass_count++;
}

/* The route journal sweeps change nodes nothing pins. A descriptor state that
 * is still read after a call which can collect must be a root of that call: the
 * failure outcomes and continuations of `read` setup, the pre-application state
 * a setup operation is materialized against, the versions a per-mode setup
 * selects from, and the roots a descriptor operation still has to apply.
 * Reading a swept node used to index the journal at -1. The sources below are
 * valid Bash that drive the journal into collection while such a state is live.
 */
TEST(live_route_states_survive_journal_collection) {
  static const struct {
    const char *source;
    uint32_t commands;
  } cases[] = {
      /* Descriptors above 2 start closed: each shape first opens the
       * descriptors its copies read. */
      {"exec 12<f; read >&-93>&-3<f<&12", 2},
      {"exec 12<f; read >&- 93>&- 3<f <&12", 2},
      {"exec 12<f; read >&-93>&-3<}<&12", 2},
      /* The here-document ends the second command; the redirects after it
       * are a third, wordless command. */
      {"exec 64>f 255>f; : 10>>f {x}>&64 >f <<E\nx\nE\n 10>&255- >f", 3},
      /* More shapes of the same fault, found by fuzzing read setup. */
      {"exec 63>f; read 9>>f3>>f4>&63 x", 2},
      {"exec 93<f; read>&0 {x}<f 9<&93 x", 2},
      {"read {x}<f 3>&- >f 12<f x", 1},
      {"command read <f 1000>>f 10<>f 1000>&- {x}>f x", 1},
      {"exec 3<f 4<f 64>f; read -u 3 >f <&4 {x}>&64 <<E\nx\nE\n {x}<f -z x", 3},
  };
  /* The original fuzzer shapes copy descriptors that are not open: certain
   * descriptor errors, rejected before route resolution. */
  static const char *const violations[] = {
      "read >&-93>&-3<f<&12",
      "read >&- 93>&- 3<f <&12",
      "read >&-93>&-3<}<&12",
      ": 10>>f {x}>&64 >f <<E\nx\nE\n 10>&255- >f",
      "read 9>>f3>>f4>&63 x",
      "read>&0 {x}<f 9<&93 x",
      "read 1000<&64 1000<<<y {x}<&64 &>f {x}>&12 -n",
      "read -u 3 >f <&4 {x}>&64 <<E\nx\nE\n {x}<f -z x",
  };
  for (size_t i = 0; i < sizeof(violations) / sizeof(violations[0]); i++) {
    shell_dep_graph_t g;
    ASSERT(parse(violations[i], &g) == SHELL_DEP_EUNMODELED);
  }
  /* With its descriptors open, this shape still ends in `-n` without an
   * operand: a reported read error with no dependency model. */
  shell_dep_graph_t missing_operand;
  ASSERT(parse("exec 64<f 12>f; read 1000<&64 1000<<<y {x}<&64 &>f "
               "{x}>&12 -n",
               &missing_operand) == SHELL_DEP_EUNMODELED);
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_dep_graph_t g;
    if (parse(cases[i].source, &g) != SHELL_DEP_OK)
      printf("    not accepted: %s\n", cases[i].source);
    ASSERT(parse(cases[i].source, &g) == SHELL_DEP_OK);
    if (count_type(&g, SHELL_NODE_CMD) != cases[i].commands)
      printf("    %s: %u commands, expected %u\n", cases[i].source,
             count_type(&g, SHELL_NODE_CMD), cases[i].commands);
    ASSERT(count_type(&g, SHELL_NODE_CMD) == cases[i].commands);
  }
  pass_count++;
}

/* A complete source may end in a lone backslash, which is the literal word
 * `\`: `test \` is a one-argument test and true. The semantic traversal that
 * inventories test programs must read that word like any other, or the graph
 * looks up a program nothing recorded. The same word after a state-changing
 * builtin gets the verdict an ordinary operand gets. */
TEST(final_backslash_is_a_literal_word) {
  static const struct {
    const char *source;
    uint32_t tokens; /* argv words of the first command */
  } accepted[] = {
      {"test \\", 2},         {"[ \\", 2},         {"test a \\", 3},
      {"test ! \\", 3},       {"[ a \\", 3},       {"test -n \\", 3},
      {"test a = \\", 4},     {"test \\\\ \\", 3}, {"echo \\", 2},
      {"echo a; test \\", 2},
  };
  for (size_t i = 0; i < sizeof(accepted) / sizeof(accepted[0]); i++) {
    shell_dep_graph_t g;
    if (parse(accepted[i].source, &g) != SHELL_DEP_OK)
      printf("    not accepted: %s\n", accepted[i].source);
    ASSERT(parse(accepted[i].source, &g) == SHELL_DEP_OK);
    uint32_t last = count_type(&g, SHELL_NODE_CMD) - 1;
    uint32_t tokens = g.nodes[find_nth_cmd(&g, last)].cmd.token_count;
    if (tokens != accepted[i].tokens)
      printf("    %s: %u tokens, expected %u\n", accepted[i].source, tokens,
             accepted[i].tokens);
    ASSERT(tokens == accepted[i].tokens);
  }
  /* The backslash word is an operand like `x`, not a way past the check. */
  static const char *const operands[][2] = {
      {"declare -i \\", "declare -i x"},
      {"readonly \\", "readonly x"},
      {"set -e \\", "set -e x"},
      {"shopt -s nullglob \\", "shopt -s nullglob x"},
      {"eval \\", "eval x"},
      /* An indexed array assignment is unsupported whatever its value. */
      {"a[1]=\\", "a[1]=x"},
      {"a[1]=,\\", "a[1]=,x"},
  };
  for (size_t i = 0; i < sizeof(operands) / sizeof(operands[0]); i++) {
    shell_dep_graph_t with_backslash, with_word;
    shell_dep_error_t a = parse(operands[i][0], &with_backslash);
    shell_dep_error_t b = parse(operands[i][1], &with_word);
    if (a != b)
      printf("    %s -> %d but %s -> %d\n", operands[i][0], a, operands[i][1],
             b);
    ASSERT(a == b);
  }
  pass_count++;
}

/* `N<(cmd)` and `N>(cmd)` are one word holding a process substitution, as in
 * `echo 2>(:)` printing `2/dev/fd/63`; they are not a descriptor redirect
 * whose operand is `(cmd)`. Reading them as a redirect hid the substitution's
 * command from the graph even though Bash runs it. */
/* Whether the executed command reads its stdin as shell code follows the
 * reference Bash's invocation grammar (verified per case against the pinned
 * Bash by piping `echo` into each invocation). */
/* A command whose location is no longer known does not show the initial one:
 * offset zero would select it. */
/* A declaration with -g binds the global variable even where a command prefix
 * shadows the name; without it the shadow takes the assignment. export takes
 * the array options of readonly, and both leave the supported scalar model.
 * Each row was checked against the reference Bash: x is set afterwards or not.
 */
TEST(global_declaration_and_export_array_options) {
  static const struct {
    const char *source;
    shell_conditional_truth_t truth;
  } cases[] = {
      {"unset x; x=tmp declare x=; [[ -v x ]]", SHELL_CONDITIONAL_FALSE},
      {"unset x; x=tmp declare -g x=; [[ -v x ]]", SHELL_CONDITIONAL_TRUE},
      {"unset x; x=tmp typeset -g x=; [[ -v x ]]", SHELL_CONDITIONAL_TRUE},
      {"unset x; x=tmp declare +g x=; [[ -v x ]]", SHELL_CONDITIONAL_FALSE},
      {"unset x; export x=; [[ -v x ]]", SHELL_CONDITIONAL_TRUE},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_dep_graph_t graph;
    ASSERT(parse(cases[i].source, &graph) == SHELL_DEP_OK);
    shell_conditional_truth_t truth = SHELL_CONDITIONAL_UNKNOWN;
    for (uint32_t n = 0; n < graph.node_count; n++)
      if (graph.nodes[n].type == SHELL_NODE_CMD &&
          graph.nodes[n].cmd.kind == SHELL_COMMAND_CONDITIONAL)
        truth = graph.nodes[n].cmd.conditional_truth;
    ASSERT(truth == cases[i].truth);
  }
  static const char *const arrays[] = {"unset x; export -a x=; [[ -v x ]]",
                                       "unset x; export -A x=; [[ -v x ]]",
                                       "unset x; readonly -a x=; [[ -v x ]]"};
  for (size_t i = 0; i < sizeof(arrays) / sizeof(arrays[0]); i++) {
    shell_dep_graph_t graph;
    ASSERT(parse(arrays[i], &graph) != SHELL_DEP_OK);
  }
  pass_count++;
}

/* An escaped line ending between `&` and the close marker leaves the same
 * redirection: the graph of the continued spelling has the nodes, edges and
 * arguments of the plain one. */
/* A named descriptor takes the clobber operator like any other: `{fd}>|out`
 * opens the file and allocates the descriptor, so the command keeps only its
 * own word and no argv word stands for the redirect. */
/* A raw `-` after `>&` closes the descriptor even after horizontal space and
 * even when word bytes follow it: `>& -foo` is `>& -` and argv `foo`. After a
 * compound command that word is a syntax error, as in Bash. */
TEST(spaced_close_marker_ends_the_redirect) {
  shell_dep_graph_t graph = {0};
  ASSERT(parse("{ :; } >& -foo", &graph) == SHELL_DEP_EPARSE);
  ASSERT(parse("( : ) >& -foo", &graph) == SHELL_DEP_EPARSE);
  ASSERT(parse("{ :; } >& -", &graph) == SHELL_DEP_OK);
  ASSERT(parse("printf '%s\\n' hi 2>& -suffix", &graph) == SHELL_DEP_OK);
  int command = find_cmd_tokens(&graph, "printf", NULL);
  ASSERT(command >= 0 && graph.nodes[command].cmd.token_count == 4);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(named_descriptor_clobber_redirect) {
  static const char *const sources[] = {": {fd}>|out", ": {fd}>\\\n|out",
                                        ": {fd}>>out"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); i++) {
    shell_dep_graph_t graph = {0};
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    int command = find_cmd_tokens(&graph, ":", NULL);
    ASSERT(command >= 0 && graph.nodes[command].cmd.token_count == 1);
    ASSERT(find_file_doc(&graph, "out") >= 0);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(continued_descriptor_close_marker) {
  static const char *const pairs[][2] = {
      {": >&-file", ": >&\\\n-file"},
      {"echo hi 2>&-suffix", "echo hi 2>&\\\n-suffix"},
      {": <&-file", ": <&\\\n-file"},
      {"echo hi 3>&-foo", "echo hi 3>&\\\n-foo"},
      {"echo hi 2>&-", "echo hi 2>&\\\n-"},
  };
  for (size_t i = 0; i < sizeof(pairs) / sizeof(pairs[0]); i++) {
    shell_dep_graph_t plain, continued;
    ASSERT(parse(pairs[i][0], &plain) == SHELL_DEP_OK);
    ASSERT(parse(pairs[i][1], &continued) == SHELL_DEP_OK);
    ASSERT(plain.node_count == continued.node_count &&
           plain.edge_count == continued.edge_count);
    for (uint32_t n = 0; n < plain.node_count; n++)
      ASSERT(plain.nodes[n].type == continued.nodes[n].type &&
             (plain.nodes[n].type != SHELL_NODE_CMD ||
              plain.nodes[n].cmd.token_count ==
                  continued.nodes[n].cmd.token_count));
    for (uint32_t e = 0; e < plain.edge_count; e++)
      ASSERT(plain.edges[e].type == continued.edges[e].type &&
             plain.edges[e].from == continued.edges[e].from &&
             plain.edges[e].to == continued.edges[e].to);
  }
  pass_count++;
}

TEST(dump_shows_an_unknown_cwd) {
  shell_dep_graph_t graph;
  ASSERT(parse_cwd("cd \"$X\"; echo hi >out", "/tmp", &graph) == SHELL_DEP_OK);
  ASSERT(graph.node_count > 1 && graph.nodes[0].cmd.cwd_known &&
         !graph.nodes[1].cmd.cwd_known);
  FILE *output = tmpfile();
  ASSERT(output != NULL);
  shell_dep_graph_dump(&graph, output);
  ASSERT(fflush(output) == 0 && fseek(output, 0, SEEK_SET) == 0);
  char text[8192];
  size_t length = fread(text, 1, sizeof(text) - 1, output);
  fclose(output);
  text[length] = '\0';
  ASSERT(strstr(text, "[0] CMD cwd=\"/tmp\"") != NULL);
  ASSERT(strstr(text, "[1] CMD cwd=unknown") != NULL);
  pass_count++;
}

TEST(bash_stdin_code_alias_dot_components) {
  static const struct {
    const char *input;
    shell_dep_stdin_code_t expected;
  } cases[] = {
      {"bash /dev/./stdin", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash /dev//stdin", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash /dev/fd/./0", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash /dev/fd//0", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash /proc/self/fd/./0", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash /proc/self/fd//0", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --rcfile /dev/./stdin -i -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --init-file /dev/fd/./0 -i -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=/dev/./stdin bash -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"ENV=/dev//stdin bash --posix -i -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      /* Do not remove `..` across potential symlinks or a terminal slash. */
      {"bash /dev/stdin/.", SHELL_DEP_STDIN_CODE_NONE},
      {"bash /dev/../stdin", SHELL_DEP_STDIN_CODE_NONE},
      {"bash --rcfile /dev/./stdin -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    shell_dep_graph_t graph;
    ASSERT(parse(cases[i].input, &graph) == SHELL_DEP_OK);
    int command = find_first_cmd(&graph);
    ASSERT(command >= 0);
    ASSERT(graph.nodes[command].cmd.stdin_code == cases[i].expected);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

/* Do not resolve '..' through an executor filesystem in the parser. For a
 * may-consume-stdin fact, though, lexical parent components can reveal a
 * possible conventional descriptor alias. A definite NONE is unsound for
 * paths such as /dev/../dev/stdin (the known Linux layout reads fd zero). */
TEST(bash_stdin_code_parent_components_may_alias) {
  static const struct {
    const char *input;
    shell_dep_stdin_code_t expected;
  } cases[] = {
      {"bash /dev/../dev/stdin", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash /tmp/../dev/stdin", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash /etc/../dev/stdin", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash /dev/../dev/fd/0", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash /proc/self/fd/../fd/0", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash /proc/thread-self/fd/../fd/0", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash /proc/./self/fd/../fd/0", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash /dev/./../dev/stdin", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash /dev/../../dev/stdin", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash ../dev/stdin", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash ../../dev/stdin", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash ../dev/fd/0", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=../dev/stdin bash -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --rcfile ../dev/stdin -i -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=/dev/../dev/stdin bash -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"ENV=/dev/../dev/stdin bash --posix -i -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --rcfile /dev/../dev/stdin -i -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --init-file /dev/../dev/fd/0 -i -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      /* Parent-component evidence must survive the 32-byte decoded head.
       * Quoted spellings and startup operands share this path classifier. */
      {"bash ../../../../../../../../../../dev/stdin",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash /dev/../dev/../dev/../dev/../dev/../dev/stdin",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash '/proc/self/../self/../self/../self/fd/0'",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=../../../../../../../../../../dev/stdin bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=../../../../../../../../../../dev/stdin; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --rcfile /dev/../dev/../dev/../dev/../dev/../dev/stdin -i -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash ../../../../../../../../../../dev/null",
       SHELL_DEP_STDIN_CODE_NONE},
      {"bash ../../../../../../../../../../dev/stdin/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"bash /ordinary/long/directory/name/without/parents/stdin",
       SHELL_DEP_STDIN_CODE_NONE},
      {"bash /ordinary/long/directory/not-a-parent.../stdin",
       SHELL_DEP_STDIN_CODE_NONE},
      /* Do not merely look for a suffix: these paths do not lexically
       * reduce to any descriptor-zero alias. */
      {"bash /dev/../stdin", SHELL_DEP_STDIN_CODE_NONE},
      {"bash /dev/stdin/..", SHELL_DEP_STDIN_CODE_NONE},
      {"bash /dev/../dev/stdin/..", SHELL_DEP_STDIN_CODE_NONE},
      {"bash /tmp/../dev/null", SHELL_DEP_STDIN_CODE_NONE},
      {"BASH_ENV=/dev/../stdin bash -c :", SHELL_DEP_STDIN_CODE_NONE},
      {"bash ../dev/null", SHELL_DEP_STDIN_CODE_NONE},
      {"bash ../ordinary.sh", SHELL_DEP_STDIN_CODE_NONE},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    shell_dep_graph_t graph;
    ASSERT(parse(cases[i].input, &graph) == SHELL_DEP_OK);
    int last_command = -1;
    for (uint32_t j = 0; j < graph.node_count; ++j)
      if (graph.nodes[j].type == SHELL_NODE_CMD)
        last_command = (int)j;
    ASSERT(last_command >= 0);
    if (graph.nodes[last_command].cmd.stdin_code != cases[i].expected)
      printf("\n    parent alias: %s => %d\n", cases[i].input,
             graph.nodes[last_command].cmd.stdin_code);
    ASSERT(graph.nodes[last_command].cmd.stdin_code == cases[i].expected);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(bash_stdin_code_prior_exported_startup_files) {
  static const struct {
    const char *input;
    shell_dep_stdin_code_t expected;
  } cases[] = {
      {"export BASH_ENV=/dev/stdin; bash -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"declare -x BASH_ENV=/dev/stdin; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"typeset -x BASH_ENV=/dev/stdin; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=/dev/stdin; export BASH_ENV; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/stdin && bash -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export ENV=/dev/stdin; bash --posix -i -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/fd/0; bash /dev/null",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export ENV=/dev/fd/0; bash -o posix -i /dev/null",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"command export BASH_ENV=/dev/stdin; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"builtin export BASH_ENV=/dev/stdin; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/stdin; exec bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      /* Negative controls preserve definite absence when the startup file
       * is ordinary or when that particular variable is ignored. */
      {"export BASH_ENV=/dev/null; bash -c :", SHELL_DEP_STDIN_CODE_NONE},
      {"export ENV=/dev/stdin; bash -c :", SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/stdin; bash -i -c :", SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/stdin; bash --help", SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/stdin; echo not-a-shell",
       SHELL_DEP_STDIN_CODE_NONE},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    shell_dep_graph_t graph;
    ASSERT(parse(cases[i].input, &graph) == SHELL_DEP_OK);
    int command = -1;
    for (uint32_t j = 0; j < graph.node_count; j++)
      if (graph.nodes[j].type == SHELL_NODE_CMD)
        command = (int)j;
    ASSERT(command >= 0);
    ASSERT(graph.nodes[command].cmd.stdin_code == cases[i].expected);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

/* Quoting the entire operand is legal for the export/declare builtin, even
 * though it is not a shell assignment prefix. The retained CMD words must be
 * decoded before the exported startup-file name can be classified. */
TEST(bash_stdin_code_quoted_export_operands) {
  static const struct {
    const char *input;
    shell_dep_stdin_code_t expected;
  } cases[] = {
      {"export 'BASH_ENV=/dev/stdin'; bash -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export \"BASH_ENV=/dev/stdin\"; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV\\=/dev/stdin; bash -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export \"BASH_ENV\"=/dev/stdin; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"declare -x \"BASH_ENV=/dev/stdin\"; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"typeset -x 'BASH_ENV=/dev/stdin'; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export 'ENV=/dev/stdin'; bash --posix -i -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export \"BASH_ENV=$X\"; bash -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export 'BASH_ENV=/dev/null'; bash -c :", SHELL_DEP_STDIN_CODE_NONE},
      {"declare -x 'BASH_ENV=/dev/null'; bash -c :", SHELL_DEP_STDIN_CODE_NONE},
      {"export 'ENV=/dev/stdin'; bash -c :", SHELL_DEP_STDIN_CODE_NONE},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    shell_dep_graph_t graph;
    ASSERT(parse(cases[i].input, &graph) == SHELL_DEP_OK);
    int last_command = -1;
    for (uint32_t j = 0; j < graph.node_count; j++)
      if (graph.nodes[j].type == SHELL_NODE_CMD)
        last_command = (int)j;
    ASSERT(last_command >= 0);
    ASSERT(graph.nodes[last_command].cmd.stdin_code == cases[i].expected);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(bash_stdin_code_inherited_export_attribute) {
  static const char *const cases[] = {
      "BASH_ENV=/dev/stdin; bash -c :",
      "ENV=/dev/stdin; bash --posix -i -c :",
      "BASH_ENV=/dev/null export -n BASH_ENV=/dev/stdin; bash -c :",
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    shell_dep_graph_t graph;
    ASSERT(parse(cases[i], &graph) == SHELL_DEP_OK);
    int last = -1;
    for (uint32_t n = 0; n < graph.node_count; ++n)
      if (graph.nodes[n].type == SHELL_NODE_CMD)
        last = (int)n;
    ASSERT(last >= 0 &&
           graph.nodes[last].cmd.stdin_code == SHELL_DEP_STDIN_CODE_UNKNOWN);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    graph.nodes[last].cmd.stdin_code = SHELL_DEP_STDIN_CODE_NONE;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

/* The export attribute persists on the variable when a later command writes
 * its value. This differs from a temporary assignment on the Bash command. */
TEST(bash_stdin_code_mutated_exported_startup_files) {
  static const struct {
    const char *input;
    shell_dep_stdin_code_t expected;
  } cases[] = {
      {"export BASH_ENV=/dev/null; BASH_ENV=/dev/stdin; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; declare BASH_ENV=/dev/stdin; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; typeset BASH_ENV=/dev/stdin; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; printf -v BASH_ENV %s /dev/stdin; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; read BASH_ENV <<< /dev/stdin; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; read -r BASH_ENV <<< /dev/stdin; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export ENV=/dev/null; ENV=/dev/stdin; bash --posix -i -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export ENV=/dev/null; read ENV <<< /dev/stdin; bash --posix -i -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      /* Do not convert a still-known, safe startup name into UNKNOWN. */
      {"export BASH_ENV=/dev/null; BASH_ENV=/dev/null; bash -c :",
       SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/null; declare BASH_ENV=/dev/null; bash -c :",
       SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/null; printf -v OTHER %s /dev/stdin; bash -c :",
       SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/null; read OTHER <<< /dev/stdin; bash -c :",
       SHELL_DEP_STDIN_CODE_NONE},
      {"BASH_ENV=/dev/stdin; bash -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"ENV=/dev/stdin; bash --posix -i -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"declare BASH_ENV=/dev/stdin; bash -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"read BASH_ENV <<< /dev/stdin; bash -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    shell_dep_graph_t graph;
    ASSERT(parse(cases[i].input, &graph) == SHELL_DEP_OK);
    int last_command = -1;
    for (uint32_t j = 0; j < graph.node_count; j++)
      if (graph.nodes[j].type == SHELL_NODE_CMD)
        last_command = (int)j;
    ASSERT(last_command >= 0);
    ASSERT(graph.nodes[last_command].cmd.stdin_code == cases[i].expected);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

/* Static descriptor-zero paths can be relative to a known or executor-supplied
 * CWD, and Linux also exposes the current thread's descriptors under
 * /proc/thread-self/fd. Neither route proves a successful open, but neither
 * permits a definite claim of no stdin-backed shell source. */
TEST(bash_stdin_code_relative_and_thread_aliases) {
  static const struct {
    const char *input;
    shell_dep_stdin_code_t expected;
  } cases[] = {
      {"bash /proc/thread-self/fd/0", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash /proc/thread-self/fd/./0", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash /proc/thread-self/fd//0", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash ./dev/stdin", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash dev/stdin", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash ./dev/fd/0", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash ./proc/self/fd/0", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=/proc/thread-self/fd/0 bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=./dev/stdin bash -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --rcfile /proc/thread-self/fd/0 -i -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash /proc/thread-self/fd/01", SHELL_DEP_STDIN_CODE_NONE},
      {"bash /dev/fd/1", SHELL_DEP_STDIN_CODE_NONE},
      {"bash /dev/stdin/.", SHELL_DEP_STDIN_CODE_NONE},
      {"bash /dev/../stdin", SHELL_DEP_STDIN_CODE_NONE},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    shell_dep_graph_t graph;
    ASSERT(parse(cases[i].input, &graph) == SHELL_DEP_OK);
    int last_command = -1;
    for (uint32_t j = 0; j < graph.node_count; ++j)
      if (graph.nodes[j].type == SHELL_NODE_CMD)
        last_command = (int)j;
    ASSERT(last_command >= 0);
    ASSERT(graph.nodes[last_command].cmd.stdin_code == cases[i].expected);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

/* Bash declaration builtins bundle their flags, and options are subject to
 * shell quote removal. A prior export is not needed for `declare -gx` to
 * make BASH_ENV visible to a later Bash process. */
TEST(bash_stdin_code_combined_declaration_flags) {
  static const struct {
    const char *input;
    shell_dep_stdin_code_t expected;
  } cases[] = {
      {"declare -gx BASH_ENV=/dev/stdin; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"declare -xg BASH_ENV=/dev/stdin; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"declare '-gx' BASH_ENV=/dev/stdin; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"declare \"-xg\" BASH_ENV=/dev/stdin; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"typeset -gx BASH_ENV=/dev/stdin; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"typeset -xg BASH_ENV=/dev/stdin; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"declare -lx BASH_ENV=/dev/stdin; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"declare -xl BASH_ENV=/dev/stdin; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"declare -tx BASH_ENV=/dev/stdin; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"declare -gx ENV=/dev/stdin; bash --posix -i -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"declare -g BASH_ENV=/dev/stdin; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"declare +x BASH_ENV=/dev/stdin; bash -c :", SHELL_DEP_STDIN_CODE_NONE},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    shell_dep_graph_t graph;
    ASSERT(parse(cases[i].input, &graph) == SHELL_DEP_OK);
    int last_command = -1;
    for (uint32_t j = 0; j < graph.node_count; ++j)
      if (graph.nodes[j].type == SHELL_NODE_CMD)
        last_command = (int)j;
    ASSERT(last_command >= 0);
    ASSERT(graph.nodes[last_command].cmd.stdin_code == cases[i].expected);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

/* A one-word script name also aliases fd zero when the known CWD is /dev
 * or /proc/.../fd. After a cd which may fail, the execution CWD is unknown;
 * neither `stdin` nor `0` can then prove absence of stdin shell source. */
TEST(bash_stdin_code_cwd_descriptor_aliases) {
  static const struct {
    const char *input;
    const char *cwd;
    shell_dep_stdin_code_t expected;
  } cases[] = {
      {"bash stdin", "/dev", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash 0", "/dev/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash 0", "/proc/self/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash 0", "/proc/thread-self/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash -- stdin", "/dev", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash ./stdin", "/dev", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash ././stdin", "/dev", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash -- ./stdin", "/dev", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash ./0", "/proc/self/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash -n stdin", "/dev", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --rcfile stdin -i -c :", "/dev", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"cd /dev; bash stdin", "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"cd /proc/self/fd; bash 0", "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash stdin", "/tmp", SHELL_DEP_STDIN_CODE_NONE},
      {"bash -c : stdin", "/dev", SHELL_DEP_STDIN_CODE_NONE},
      {"bash -c : ./stdin", "/dev", SHELL_DEP_STDIN_CODE_NONE},
      {"bash --rcfile stdin -c :", "/dev", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"cd /dev; bash ordinary.sh", "/", SHELL_DEP_STDIN_CODE_NONE},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    shell_dep_graph_t graph;
    ASSERT(parse_cwd(cases[i].input, cases[i].cwd, &graph) == SHELL_DEP_OK);
    int last_command = -1;
    for (uint32_t j = 0; j < graph.node_count; ++j)
      if (graph.nodes[j].type == SHELL_NODE_CMD)
        last_command = (int)j;
    ASSERT(last_command >= 0);
    ASSERT(graph.nodes[last_command].cmd.stdin_code == cases[i].expected);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

/* Startup-file variables are filenames resolved by the future Bash process,
 * not by the command that exported them. Under /dev, a bare "stdin" or
 * leading-./ spelling reads fd zero even if -c supplies the main command.
 * Unknown future cwd also cannot prove that the name is safe. */
TEST(bash_stdin_code_startup_relative_names) {
  static const struct {
    const char *input;
    const char *cwd;
    shell_dep_stdin_code_t expected;
  } cases[] = {
      {"BASH_ENV=stdin bash -c :", "/dev", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"ENV=stdin bash --posix -i -c :", "/dev", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=stdin; bash -c :", "/dev",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export ENV=stdin; bash --posix -i -c :", "/dev",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=./stdin bash -c :", "/dev", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=./stdin; bash -c :", "/dev",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=0 bash -c :", "/dev/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=./0; bash -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"ENV=stdin bash -c :", "/dev", SHELL_DEP_STDIN_CODE_NONE},
      {"BASH_ENV=stdin bash -i -c :", "/dev", SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/null; bash -c :", "/dev",
       SHELL_DEP_STDIN_CODE_NONE},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    shell_dep_graph_t graph;
    ASSERT(parse_cwd(cases[i].input, cases[i].cwd, &graph) == SHELL_DEP_OK);
    int last_command = -1;
    for (uint32_t j = 0; j < graph.node_count; ++j)
      if (graph.nodes[j].type == SHELL_NODE_CMD)
        last_command = (int)j;
    ASSERT(last_command >= 0);
    ASSERT(graph.nodes[last_command].cmd.stdin_code == cases[i].expected);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

/* Bash processes BASH_ENV/ENV *again* when the child starts, after the
 * parent has removed quoting from the assigned value. The static spelling
 * of '$FILE', '$(...)', backticks or '~/...' does not prove a safe filename.
 * These cases are accepted shell commands, not requests to execute anything
 * in the inspection frontend. */
TEST(bash_stdin_code_startup_value_reexpansion) {
  static const struct {
    const char *input;
    shell_dep_stdin_code_t expected;
  } cases[] = {
      {"TARGET=/dev/stdin BASH_ENV='$TARGET' bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV='${TARGET}' TARGET=/dev/stdin bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV='${TARGET:-/dev/stdin}' bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"TARGET=on BASH_ENV='${TARGET:+/dev/stdin}' bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV='$(printf /dev/stdin)' bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV='`printf /dev/stdin`' bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"HOME=/dev BASH_ENV='~/stdin' bash -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"HOME=/dev BASH_ENV='~/fd/0' bash -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV='${TARGET:-/dev/fd/0}' bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV='$(printf /dev/stdin)'; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"declare -x 'BASH_ENV=$(printf /dev/stdin)'; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export TARGET=/dev/stdin; export BASH_ENV='$TARGET'; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; BASH_ENV='$(printf /dev/stdin)'; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; declare BASH_ENV='$(printf /dev/stdin)'; "
       "bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV='~/stdin' HOME=/dev; bash -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"ENV='$(printf /dev/stdin)' bash --posix -i -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"ENV='`printf /dev/stdin`' bash --posix -i -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"ENV='${TARGET:-/dev/stdin}' bash --posix -i -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"HOME=/dev ENV='~/stdin' bash --posix -i -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export ENV='$(printf /dev/stdin)'; bash --posix -i -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export ENV='~/stdin' HOME=/dev; bash --posix -i -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      /* Bash does not source BASH_ENV in an interactive shell, nor ENV in a
       * non-POSIX invocation. Literal non-expanding names remain safe. */
      {"BASH_ENV='$(printf /dev/stdin)' bash -i -c :",
       SHELL_DEP_STDIN_CODE_NONE},
      {"ENV='$(printf /dev/stdin)' bash -c :", SHELL_DEP_STDIN_CODE_NONE},
      {"BASH_ENV='/dev/null' bash -c :", SHELL_DEP_STDIN_CODE_NONE},
      {"BASH_ENV='$(printf /dev/stdin)' bash --help",
       SHELL_DEP_STDIN_CODE_NONE},
      {"HOME=/dev BASH_ENV='/tmp/has~tilde' bash -c :",
       SHELL_DEP_STDIN_CODE_NONE},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    shell_dep_graph_t graph;
    ASSERT(parse(cases[i].input, &graph) == SHELL_DEP_OK);
    int last_command = -1;
    for (uint32_t j = 0; j < graph.node_count; ++j)
      if (graph.nodes[j].type == SHELL_NODE_CMD)
        last_command = (int)j;
    ASSERT(last_command >= 0);
    if (graph.nodes[last_command].cmd.stdin_code != cases[i].expected)
      printf("\n    reexpanded startup: %s => %d\n", cases[i].input,
             graph.nodes[last_command].cmd.stdin_code);
    ASSERT(graph.nodes[last_command].cmd.stdin_code == cases[i].expected);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

/* Every row exercises the accepted source-to-graph path, not a private
 * invocation helper. The validator must accept the corrected metadata too. */
TEST(bash_stdin_code_startup_regressions) {
  static const struct {
    const char *input;
    const char *cwd;
    shell_dep_stdin_code_t expected;
  } cases[] = {
      /* Assignment names borrow physical source spans with continuations. */
      {"BA\\\nSH_ENV=/dev/stdin bash -c :", "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"E\\\nNV=/dev/stdin bash --posix -i -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=/dev/stdin BA\\\nSH_ENV=/dev/null bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"BASH_ENV=/dev/null BA\\\nSH_ENV=/dev/stdin bash -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      /* Relative suffixes, redundant separators, and parent components. */
      {"bash fd/0", "/dev", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash ./fd//./0", "/dev", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash self/fd/0", "/proc", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash thread-self/fd/0", "/proc", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash fd/0", "/proc/self", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash fd/0", "/tmp", SHELL_DEP_STDIN_CODE_NONE},
      {"bash fd/1", "/dev", SHELL_DEP_STDIN_CODE_NONE},
      {"bash .//stdin", "/dev", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash .//./0", "/proc/self/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash .//stdin", "/tmp", SHELL_DEP_STDIN_CODE_NONE},
      {"bash ./shm/../stdin", "/dev", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash ../fd/0", "/dev/shm", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash ./shm/../stdin", "/tmp", SHELL_DEP_STDIN_CODE_NONE},
      {"bash ./shm/../stdin/", "/dev", SHELL_DEP_STDIN_CODE_NONE},
      {"bash ./././././././././././././././././././regular-file", "/tmp",
       SHELL_DEP_STDIN_CODE_NONE},
      {"bash --rcfile fd/0 -i -c :", "/dev", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --init-file .//stdin -i -c :", "/dev",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --rcfile ./shm/../stdin -i -c :", "/dev",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --rcfile fd/0 -c :", "/dev", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash -c : fd/0", "/dev", SHELL_DEP_STDIN_CODE_NONE},
      {"BASH_ENV=fd/0 bash -c :", "/dev", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=.//stdin bash -c :", "/dev", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=./shm/../stdin bash -c :", "/dev",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export ENV=fd/0; bash --posix -i -c :", "/dev",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      /* An empty unquoted assignment has the same value as a quoted one. */
      {"BASH_ENV= bash -c :", "/", SHELL_DEP_STDIN_CODE_NONE},
      {"BASH_ENV=/dev/stdin BASH_ENV= bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/null; BASH_ENV=; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      /* Attached and repeated printf targets are recognized before format
       * processing. Ordinary format operands are not variable names. */
      {"export BASH_ENV=/dev/null; printf -vBASH_ENV /dev/stdin; bash -c :",
       "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; printf -v'BASH_ENV' /dev/stdin; bash -c :",
       "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; printf -v OTHER -v BASH_ENV /dev/stdin; "
       "bash -c :",
       "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export ENV=/dev/null; printf -vOTHER -vENV /dev/stdin; "
       "bash --posix -i -c :",
       "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; printf -v BASH_ENV -v OTHER /dev/stdin; "
       "bash -c :",
       "/", SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/null; printf -- -v BASH_ENV; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/null; printf %s -v BASH_ENV; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      /* Lowercase attributes affect declaration operands and later writes. */
      {"export BASH_ENV=/dev/null; declare -l BASH_ENV=/DEV/STDIN; bash -c :",
       "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"declare -lx BASH_ENV=/DEV/STDIN; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/DEV/STDIN; declare -l BASH_ENV; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/null; typeset -l BASH_ENV; "
       "BASH_ENV=/DEV/STDIN; bash -c :",
       "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"declare -l BASH_ENV; export BASH_ENV=/DEV/STDIN; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"declare -lx BASH_ENV=/DEV/NULL; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"declare -l BASH_ENV=/DEV/STDIN; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      /* Read option operands and non-writing polls cannot modify the name. */
      {"export BASH_ENV=/dev/null; read -p BASH_ENV OTHER; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/null; read -d BASH_ENV OTHER; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/null; read -t 0 BASH_ENV; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/null; read -p prompt BASH_ENV; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=/dev/stdin; export BASH_ENV=/dev/null; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    shell_dep_graph_t graph;
    ASSERT(parse_cwd(cases[i].input, cases[i].cwd, &graph) == SHELL_DEP_OK);
    int last_command = -1;
    for (uint32_t j = 0; j < graph.node_count; ++j)
      if (graph.nodes[j].type == SHELL_NODE_CMD)
        last_command = (int)j;
    ASSERT(last_command >= 0);
    if (graph.nodes[last_command].cmd.stdin_code != cases[i].expected)
      printf("\n    stdin code: %s => %d (expected %d)\n", cases[i].input,
             graph.nodes[last_command].cmd.stdin_code, cases[i].expected);
    ASSERT(graph.nodes[last_command].cmd.stdin_code == cases[i].expected);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(declaration_option_bundles) {
  static const struct {
    const char *word;
    shell_source_builtin_kind_t kind;
    unsigned char sign;
    bool valid, end, query, unexports, export_flag, lowercase_flag;
  } cases[] = {
      {"--", SHELL_SOURCE_BUILTIN_EXPORT, '-', true, true, false, false, false,
       false},
      {"-pn", SHELL_SOURCE_BUILTIN_EXPORT, '-', true, false, false, true, false,
       false},
      {"-p", SHELL_SOURCE_BUILTIN_EXPORT, '-', true, false, false, false, false,
       false},
      {"-Z", SHELL_SOURCE_BUILTIN_EXPORT, '-', false, false, false, false,
       false, false},
      {"-xp", SHELL_SOURCE_BUILTIN_TYPESET, '-', true, false, true, false, true,
       false},
      {"'-ggggggggggggggggggggggggggggggggggggggggx'",
       SHELL_SOURCE_BUILTIN_DECLARE, '-', true, false, false, false, true,
       false},
      {"-llllllllllllllllllllllllllllllllllllllllx",
       SHELL_SOURCE_BUILTIN_DECLARE, '-', true, false, false, false, true,
       true},
      {"+xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
       SHELL_SOURCE_BUILTIN_DECLARE, '+', true, false, false, false, true,
       false},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    shell_builtin_declaration_option_t option = {.kind = cases[i].kind,
                                                 .valid = true};
    ASSERT(shell_source_visit_static_argument(
        cases[i].word, strlen(cases[i].word),
        shell_builtin_declaration_option_byte, &option));
    ASSERT(option.option && option.sign == cases[i].sign &&
           option.valid == cases[i].valid && option.end == cases[i].end &&
           option.query == cases[i].query &&
           option.unexports == cases[i].unexports &&
           option.export_flag == cases[i].export_flag &&
           option.lowercase_flag == cases[i].lowercase_flag);
  }
  pass_count++;
}

TEST(bash_stdin_code_benign_declaration_options) {
  static const char *const cases[] = {
      "export BASH_ENV=/dev/null -n; bash -c :",
      "export -- BASH_ENV=/dev/null '-n'; bash -c :",
      "export -p BASH_ENV=/dev/null; bash -c :",
      "declare -xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx BASH_ENV=/dev/null; "
      "bash -c :",
      "declare -x +xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx "
      "BASH_ENV=/dev/null; bash -c :",
      "typeset -xp ENV=/dev/null; bash --posix -i -c :",
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    shell_dep_graph_t graph;
    ASSERT(parse(cases[i], &graph) == SHELL_DEP_OK);
    int command = find_nth_cmd(&graph, 1);
    ASSERT(command >= 0);
    ASSERT(graph.nodes[command].cmd.stdin_code == SHELL_DEP_STDIN_CODE_NONE);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(bash_stdin_code_exec_invocation_name) {
  static const struct {
    const char *input;
    shell_dep_stdin_code_t expected;
  } cases[] = {
      {"ENV=/dev/null exec -a sh bash -i -c :", SHELL_DEP_STDIN_CODE_NONE},
      {"ENV=/dev/null exec -ash bash -i -c :", SHELL_DEP_STDIN_CODE_NONE},
      {"ENV=/dev/null command exec -a -sh bash -i -c :",
       SHELL_DEP_STDIN_CODE_NONE},
      {"export ENV=/dev/null; exec -a sh bash -i -c :",
       SHELL_DEP_STDIN_CODE_NONE},
      {"exec -a sh bash -s", SHELL_DEP_STDIN_CODE_EXECUTES},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    shell_dep_graph_t graph;
    ASSERT(parse(cases[i].input, &graph) == SHELL_DEP_OK);
    int last = -1;
    for (uint32_t j = 0; j < graph.node_count; ++j)
      if (graph.nodes[j].type == SHELL_NODE_CMD)
        last = (int)j;
    ASSERT(last >= 0);
    if (graph.nodes[last].cmd.stdin_code != cases[i].expected)
      printf("\n    invocation name: %s => %d (expected %d)\n", cases[i].input,
             graph.nodes[last].cmd.stdin_code, cases[i].expected);
    ASSERT(graph.nodes[last].cmd.stdin_code == cases[i].expected);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

typedef struct {
  const char *input;
  const char *cwd;
  shell_dep_stdin_code_t expected;
} startup_filename_case_t;
static void check_startup_filename_cases(const startup_filename_case_t *cases,
                                         size_t count) {
  for (size_t i = 0; i < count; i++) {
    shell_dep_graph_t graph;
    ASSERT(parse_cwd(cases[i].input, cases[i].cwd, &graph) == SHELL_DEP_OK);
    int last_command = -1;
    for (uint32_t j = 0; j < graph.node_count; ++j)
      if (graph.nodes[j].type == SHELL_NODE_CMD)
        last_command = (int)j;
    ASSERT(last_command >= 0);
    if (graph.nodes[last_command].cmd.stdin_code != cases[i].expected)
      printf("\n    startup filename: %s => %d (expected %d)\n", cases[i].input,
             graph.nodes[last_command].cmd.stdin_code, cases[i].expected);
    ASSERT(graph.nodes[last_command].cmd.stdin_code == cases[i].expected);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
}
TEST(bash_stdin_code_explicit_script_path_search) {
  static const startup_filename_case_t cases[] = {
      {"PATH=/dev /bin/bash stdin", "/tmp", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"PATH=/dev/fd /bin/bash 0", "/tmp", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"PATH=/dev; /bin/bash stdin", "/tmp", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export PATH=/dev/fd; /bin/bash 0", "/tmp",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"PATH=; read PATH <<<'/dev'; /bin/bash stdin", "/tmp",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"PATH=; printf -v PATH /dev; /bin/bash stdin", "/tmp",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"PATH=; PATH=/tmp read PATH <<<'/dev'; /bin/bash stdin", "/tmp",
       SHELL_DEP_STDIN_CODE_NONE},
      {"PATH=; PATH=/tmp builtin read PATH <<<'/dev'; /bin/bash stdin", "/tmp",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"PATH=/dev /bin/bash ./stdin", "/tmp", SHELL_DEP_STDIN_CODE_NONE},
      {"PATH=/dev /bin/bash -c : stdin", "/tmp", SHELL_DEP_STDIN_CODE_NONE},
      {"PATH=/dev exec -c /bin/bash stdin", "/tmp", SHELL_DEP_STDIN_CODE_NONE},
      {"export PATH=/dev; PATH= /bin/bash stdin", "/tmp",
       SHELL_DEP_STDIN_CODE_NONE},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  shell_dep_graph_t graph;
  ASSERT(parse_cwd(cases[0].input, cases[0].cwd, &graph) == SHELL_DEP_OK);
  int command = find_nth_cmd(&graph, 0);
  ASSERT(command >= 0);
  graph.nodes[command].cmd.stdin_code = SHELL_DEP_STDIN_CODE_NONE;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}
TEST(bash_stdin_code_path_writes) {
  static const startup_filename_case_t cases[] = {
      {"read PATH <<< /dev; /bin/bash stdin", "/tmp",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"printf -v PATH /dev; /bin/bash stdin", "/tmp",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"printf -vPATH /dev; /bin/bash stdin", "/tmp",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"printf -v PATH /dev; PATH= /bin/bash stdin", "/tmp",
       SHELL_DEP_STDIN_CODE_NONE},
      {"PATH=/tmp read PATH <<< /dev; /bin/bash stdin", "/tmp",
       SHELL_DEP_STDIN_CODE_NONE},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  shell_dep_graph_t graph;
  ASSERT(parse_cwd(cases[0].input, cases[0].cwd, &graph) == SHELL_DEP_OK);
  int command = find_nth_cmd(&graph, 1);
  ASSERT(command >= 0);
  graph.nodes[command].cmd.stdin_code = SHELL_DEP_STDIN_CODE_NONE;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(bash_stdin_code_prefix_assignment_substitution) {
  static const startup_filename_case_t cases[] = {
      {"PATH=/dev x=$(/bin/bash stdin) :", "/tmp",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=/dev/stdin x=$(bash -c :) :", "/tmp",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"PATH=/dev x=$(/bin/bash stdin >/dev/null) :", "/tmp",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"PATH=/dev x=$( { /bin/bash stdin; } ) :", "/tmp",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"PATH=/dev x=$(/bin/bash stdin) PATH= :", "/tmp",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"PATH=/dev printf %s \"$(/bin/bash stdin)\"", "/tmp",
       SHELL_DEP_STDIN_CODE_NONE},
      {"PATH=/dev x=$(PATH= /bin/bash stdin) :", "/tmp",
       SHELL_DEP_STDIN_CODE_NONE},
      {"PATH=/dev x=$(:) :; /bin/bash stdin", "/tmp",
       SHELL_DEP_STDIN_CODE_NONE},
      {"PATH=/dev x=$(:) :; PATH=/dev y=$(/bin/bash stdin) :", "/tmp",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"PATH=/dev x=$(PATH=/dev y=$(/bin/bash stdin) :) :", "/tmp",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"PATH=/dev x=$(:) :; PATH=/dev y=$(:) :; /bin/bash stdin", "/tmp",
       SHELL_DEP_STDIN_CODE_NONE},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  shell_dep_graph_t graph;
  ASSERT(parse_cwd(cases[0].input, cases[0].cwd, &graph) == SHELL_DEP_OK);
  int command = find_nth_cmd(&graph, 1);
  ASSERT(command >= 0);
  graph.nodes[command].cmd.stdin_code = SHELL_DEP_STDIN_CODE_NONE;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(bash_stdin_code_dynamic_export_dispatch) {
  static const startup_filename_case_t cases[] = {
      {"cmd=export; \"$cmd\" BASH_ENV=/dev/stdin; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"cmd=export; \"$cmd\" ENV=/dev/stdin; bash --posix -ic :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"cmd=export; \"$cmd\" BASH_ENV=/dev/stdin; BASH_ENV=/dev/null bash -c :",
       "/", SHELL_DEP_STDIN_CODE_NONE},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}
TEST(bash_stdin_code_dynamic_printf_target) {
  static const startup_filename_case_t cases[] = {
      {"export BASH_ENV=/safe; cmd=printf; \"$cmd\" -vBASH_ENV /dev/stdin; "
       "bash -c :",
       "/tmp", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export ENV=/safe; cmd=printf; \"$cmd\" -vENV /dev/stdin; bash --posix "
       "-ic :",
       "/tmp", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/safe; cmd=printf; \"$cmd\" -vBASH_ENV /dev/stdin; "
       "BASH_ENV=/dev/null bash -c :",
       "/tmp", SHELL_DEP_STDIN_CODE_NONE},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}
TEST(bash_stdin_code_dynamic_lowercase_export) {
  static const startup_filename_case_t cases[] = {
      {"cmd=declare; \"$cmd\" -lx BASH_ENV=/DEV/STDIN; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"cmd=typeset; \"$cmd\" -lx ENV=/DEV/STDIN; bash --posix -ic :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"cmd=declare; \"$cmd\" -lx BASH_ENV=/DEV/STDIN; BASH_ENV=/dev/null bash "
       "-c :",
       "/", SHELL_DEP_STDIN_CODE_NONE},
      {"cmd=export; \"$cmd\" BASH_ENV=/DEV/STDIN; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}
TEST(bash_stdin_code_expanded_export_operand) {
  static const startup_filename_case_t cases[] = {
      {"cmd=export; name=BASH_ENV; \"$cmd\" \"$name=/dev/stdin\"; bash -c :",
       "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"cmd=export; name=BASH_ENV; \"$cmd\" \"$name\"; "
       "BASH_ENV=/dev/stdin; bash -c :",
       "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"cmd=export; name=ENV; \"$cmd\" \"$name=/dev/stdin\"; bash --posix -ic "
       ":",
       "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"cmd=export; name=BASH_ENV; \"$cmd\" \"$name=/dev/stdin\"; "
       "BASH_ENV=/dev/null bash -c :",
       "/", SHELL_DEP_STDIN_CODE_NONE},
      {"cmd=echo; \"$cmd\"; bash -c :", "/", SHELL_DEP_STDIN_CODE_NONE},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}
TEST(bash_stdin_code_printf_count_startup_filename) {
  static const startup_filename_case_t cases[] = {
      {"export BASH_ENV=/dev/null; printf '%n' BASH_ENV; bash -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export ENV=/dev/null; printf '%n' ENV; bash --posix -i -c :",
       "/proc/self/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; printf '%n' OTHER; bash -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/null; printf '%s' BASH_ENV; bash -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/null; printf '%b%n' '\\c' BASH_ENV; bash -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_NONE},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}
TEST(bash_stdin_code_printf_opaque_startup_write) {
  static const startup_filename_case_t cases[] = {
      {"export BASH_ENV=/dev/null; printf \"$fmt\" BASH_ENV; bash -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export ENV=/dev/null; printf -v OTHER \"$fmt\" ENV; "
       "bash --posix -i -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; printf '%s' BASH_ENV; bash -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_NONE},
      {"printf \"$fmt\" BASH_ENV; bash -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}
TEST(bash_stdin_code_getopts_startup_write) {
  static const startup_filename_case_t cases[] = {
      {"export BASH_ENV=/dev/null; getopts 0 BASH_ENV -0; bash -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export ENV=/dev/null; getopts -- 0 ENV -0; bash --posix -i -c :",
       "/proc/self/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; getopts 0 OTHER -0 BASH_ENV; bash -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/null; getopts -Z 0 BASH_ENV -0; bash -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_NONE},
      {"getopts 0 BASH_ENV -0; bash -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}
TEST(bash_stdin_code_missing_command_string) {
  static const startup_filename_case_t cases[] = {
      {"BASH_ENV=/dev/stdin bash -c", "/", SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/stdin; bash -c --", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"ENV=/dev/stdin bash --posix -ic", "/", SHELL_DEP_STDIN_CODE_NONE},
      {"bash --rcfile /dev/stdin -i -c >out", "/", SHELL_DEP_STDIN_CODE_NONE},
      {"BASH_ENV=/dev/stdin bash -c ''", "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=/dev/stdin bash -c -- ''", "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}
TEST(bash_stdin_code_exec_external_target_not_builtin) {
  static const startup_filename_case_t cases[] = {
      {"exec export BASH_ENV=/dev/stdin; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"command exec declare -x BASH_ENV=/dev/stdin; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/null; exec printf -v BASH_ENV /dev/stdin; "
       "bash -c :",
       "/", SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/null; builtin exec read BASH_ENV; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"command export BASH_ENV=/dev/stdin; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; builtin printf -v BASH_ENV /dev/stdin; "
       "bash -c :",
       "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}
TEST(bash_stdin_code_privileged_startup) {
  static const startup_filename_case_t cases[] = {
      {"BASH_ENV=/dev/stdin bash -p -c :", "/", SHELL_DEP_STDIN_CODE_NONE},
      {"BASH_ENV=/dev/stdin bash -o privileged -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/stdin; bash -pc :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"ENV=/dev/stdin bash --posix -ip -c :", "/", SHELL_DEP_STDIN_CODE_NONE},
      {"ENV=/dev/stdin exec -a sh bash -ip -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"BASH_ENV=/dev/stdin bash -p +p -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=/dev/stdin bash -o privileged +o privileged -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"ENV=/dev/stdin bash --posix -ip +o privileged -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --rcfile /dev/stdin -ip -c :", "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash -p -s", "/", SHELL_DEP_STDIN_CODE_EXECUTES},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}
TEST(bash_stdin_code_exec_clear_environment) {
  static const startup_filename_case_t cases[] = {
      {"BASH_ENV=/dev/stdin exec -c bash -c :", "/", SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/stdin; exec -c bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"ENV=/dev/stdin command exec -ca sh bash -i -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"BASH_ENV=/dev/stdin builtin exec '-c' -- bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"BASH_ENV=/dev/stdin exec -a -c bash -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=/dev/stdin exec -a c bash -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"exec -c bash --rcfile /dev/stdin -i -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"exec -c bash /dev/stdin", "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"exec -c bash -s", "/", SHELL_DEP_STDIN_CODE_EXECUTES},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}
TEST(bash_stdin_code_login_rcfile) {
  static const startup_filename_case_t cases[] = {
      {"bash --noprofile --rcfile /dev/stdin -li -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"bash --noprofile --login --rcfile /dev/stdin -i -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"bash --noprofile --rcfile /dev/stdin +l -i -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"exec -l bash --noprofile --rcfile /dev/stdin -i -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"exec -a -bash bash --noprofile --rcfile /dev/stdin -i -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"exec -a -bash -a bash bash --noprofile --rcfile /dev/stdin -i -c :",
       "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"exec -la bash bash --noprofile --rcfile /dev/stdin -i -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"BASH_ENV=/dev/stdin bash --noprofile -l -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"ENV=/dev/stdin bash --noprofile --posix -li -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --noprofile --rcfile /dev/stdin -i -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}
TEST(bash_stdin_code_static_sh_startup_modes) {
  static const startup_filename_case_t cases[] = {
      {"BASH_ENV=/dev/stdin exec -a sh bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"exec -a /bin/sh bash --rcfile /dev/stdin -i -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/stdin; exec -a sh bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"BASH_ENV=/dev/stdin exec -a bash bash -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"ENV=/dev/stdin exec -a sh bash -i -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"ENV=/dev/stdin exec -l -a -sh bash -i -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"ENV=/dev/stdin exec -l -a sh bash -i -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=/dev/stdin exec -a sh -a bash bash -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=/dev/stdin exec -a \"$name\" bash -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"exec -a sh bash /dev/stdin", "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"exec -a sh bash -s", "/", SHELL_DEP_STDIN_CODE_EXECUTES},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}
TEST(bash_stdin_code_dynamic_exec_alias_operand) {
  static const startup_filename_case_t cases[] = {
      {"BASH_ENV=/dev/stdin exec -a \"$name\" -c bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/stdin; exec -a \"$name\" -c bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"exec -a \"$name\" -l bash --rcfile /dev/stdin -i -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"ENV=/dev/stdin exec -a \"$name\" -a bash bash -i -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"ENV=/dev/stdin exec -a \"$name\" -a sh bash -i -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=/dev/stdin exec -a \"$name\" bash -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"ENV=/dev/stdin exec -a \"$name\" bash -i -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=/dev/stdin exec -a\"$name\" -c bash -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=/dev/stdin exec -aX\"$name\" -c bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}
TEST(bash_stdin_code_long_parent_alias) {
  static const startup_filename_case_t cases[] = {
      {"bash /tmp/././././././././././././././././../dev/stdin", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=/tmp/././././././././././././././././../dev/stdin bash -c :",
       "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash /tmp/././././././././././././././././.../dev/stdin", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"bash /tmp/././././././././././././././././../dev/stdin/", "/",
       SHELL_DEP_STDIN_CODE_NONE},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}
TEST(bash_stdin_code_alias_requires_directory) {
  static const startup_filename_case_t cases[] = {
      {"bash /dev/../dev/stdin/", "/", SHELL_DEP_STDIN_CODE_NONE},
      {"bash /dev/../dev/stdin/.", "/", SHELL_DEP_STDIN_CODE_NONE},
      {"bash /dev/stdin/x/..", "/", SHELL_DEP_STDIN_CODE_NONE},
      {"bash stdin/x/..", "/dev", SHELL_DEP_STDIN_CODE_NONE},
      {"BASH_ENV=/dev/../dev/stdin/ bash -c :", "/", SHELL_DEP_STDIN_CODE_NONE},
      {"bash --rcfile /dev/../dev/stdin/. -i -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"bash /dev/../dev/stdin", "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash ./shm/../stdin", "/dev", SHELL_DEP_STDIN_CODE_UNKNOWN},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}
TEST(bash_stdin_code_declaration_unexport_assignment) {
  static const startup_filename_case_t cases[] = {
      {"export BASH_ENV=/dev/null; declare +x BASH_ENV=/dev/stdin; bash -c :",
       "/", SHELL_DEP_STDIN_CODE_NONE},
      {"export ENV=/dev/null; typeset +x ENV=/dev/stdin; bash --posix -i -c :",
       "/", SHELL_DEP_STDIN_CODE_NONE},
      {"declare +x -x BASH_ENV=/dev/stdin; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"declare -x +x BASH_ENV=/dev/stdin; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/null; declare BASH_ENV=/dev/stdin; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/stdin; declare +x BASH_ENV=/dev/null; bash -c :",
       "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"declare +x BASH_ENV=/dev/stdin; export BASH_ENV; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; "
       "BASH_ENV=/dev/null export -n BASH_ENV=/dev/stdin; bash -c :",
       "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; "
       "BASH_ENV=/dev/null builtin export -n BASH_ENV=/dev/stdin; bash -c :",
       "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export ENV=/dev/null; "
       "ENV=/dev/null command export -n -- ENV=/dev/stdin; bash --posix -i -c "
       ":",
       "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; "
       "BASH_ENV=/dev/null declare -x +x BASH_ENV=/dev/stdin; bash -c :",
       "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; "
       "BASH_ENV=/dev/null typeset +x -x BASH_ENV=/dev/stdin; bash -c :",
       "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; export -n BASH_ENV=/dev/stdin; bash -c :",
       "/", SHELL_DEP_STDIN_CODE_NONE},
      {"BASH_ENV=/dev/null export -n BASH_ENV=/dev/stdin; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; BASH_ENV=/dev/null export -n BASH_ENV; "
       "bash -c :",
       "/", SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/null; "
       "BASH_ENV=/dev/null declare +x BASH_ENV=/dev/stdin; bash -c :",
       "/", SHELL_DEP_STDIN_CODE_NONE},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}
TEST(bash_stdin_code_full_argv_startup_replay) {
  static const struct {
    const char *prefix;
    unsigned initial_argv;
    shell_dep_stdin_code_t expected;
  } cases[] = {
      {"export BASH_ENV=/dev/stdin; bash -p -c :", 4,
       SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/stdin; exec -c bash -c :", 5,
       SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/stdin; bash --help", 2, SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/stdin; bash -c :", 3,
       SHELL_DEP_STDIN_CODE_UNKNOWN},
  };
  for (size_t c = 0; c < sizeof(cases) / sizeof(*cases); ++c) {
    char input[512];
    size_t len = strlen(cases[c].prefix);
    memcpy(input, cases[c].prefix, len);
    for (unsigned i = cases[c].initial_argv; i < SHELL_DEP_MAX_TOKENS; ++i) {
      memcpy(input + len, " x", 2);
      len += 2;
    }
    input[len] = '\0';
    shell_dep_graph_t graph;
    ASSERT(parse_cwd(input, "/", &graph) == SHELL_DEP_OK);
    int last_command = -1;
    for (uint32_t j = 0; j < graph.node_count; ++j)
      if (graph.nodes[j].type == SHELL_NODE_CMD)
        last_command = (int)j;
    ASSERT(last_command >= 0);
    ASSERT(graph.nodes[last_command].cmd.token_count == SHELL_DEP_MAX_TOKENS);
    ASSERT(!(graph.status & SHELL_DEP_STATUS_TRUNCATED));
    ASSERT(graph.nodes[last_command].cmd.stdin_code == cases[c].expected);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}
TEST(bash_stdin_code_dynamic_rcfile_operand) {
  static const startup_filename_case_t cases[] = {
      {"bash --rcfile \"$file\" --norc -i -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"bash --rcfile \"$file\" --rcfile /dev/null -i -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"bash --init-file \"$file\" -c :", "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --rcfile \"$file\" -li -c :", "/", SHELL_DEP_STDIN_CODE_NONE},
      {"bash --rcfile \"$file\" --help", "/", SHELL_DEP_STDIN_CODE_NONE},
      {"bash --rcfile \"$file\" -i -c :", "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --rcfile $file --norc -i -c :", "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --rcfile \"$@\" --norc -i -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --rcfile /dev/null --rcfile \"$file\" -i -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}
TEST(bash_stdin_code_retained_prefix_assignment) {
  static const startup_filename_case_t cases[] = {
      {"export BASH_ENV=/dev/stdin; BASH_ENV=/dev/null bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"export ENV=/dev/stdin; ENV= bash --posix -i -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/stdin; BASH_ENV=/dev/stdin BASH_ENV=/dev/null "
       "command bash -c :",
       "/", SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/stdin; BASH_ENV=/dev/null BASH_ENV=/dev/stdin "
       "bash -c :",
       "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/stdin; ENV=/dev/null bash -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export ENV=/dev/stdin; BASH_ENV=/dev/null bash --posix -i -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/stdin; BASH_ENV=/dev/null bash -c :; bash -c :",
       "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  /* Validation must also replay the retained prefix without a prior export. */
  shell_dep_graph_t graph;
  ASSERT(parse_cwd("BASH_ENV=/dev/stdin bash -c :", "/", &graph) ==
         SHELL_DEP_OK);
  ASSERT(graph.nodes[0].type == SHELL_NODE_CMD);
  ASSERT(graph.nodes[0].cmd.stdin_code == SHELL_DEP_STDIN_CODE_UNKNOWN);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  graph.nodes[0].cmd.stdin_code = SHELL_DEP_STDIN_CODE_NONE;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(bash_stdin_code_assignment_doc_ownership) {
  static const startup_filename_case_t cases[] = {
      {"export BASH_ENV=/dev/null; A=$(echo x) BASH_ENV=/dev/stdin; bash "
       "-c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export ENV=/dev/null; A=$(echo x) ENV=/dev/stdin; bash --posix -i "
       "-c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; BASH_ENV=/dev/stdin A=$(echo x); bash "
       "-c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; A=$(X=1) BASH_ENV=/dev/stdin echo hi; "
       "bash -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/null; A=$(echo x) BASH_ENV=/dev/null; bash -c "
       ":",
       "/dev/fd", SHELL_DEP_STDIN_CODE_NONE},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}
TEST(bash_stdin_code_read_prefix_scope) {
  static const startup_filename_case_t cases[] = {
      {"unset SUFFIX; export BASH_ENV=/dev/null; read -r BASH_ENV\"$SUFFIX\" "
       "<<< /dev/stdin; bash -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"unset SUFFIX; export ENV=/dev/null; read -r ENV\"$SUFFIX\" "
       "<<< /dev/stdin; bash --posix -i -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"unset SUFFIX; export BASH_ENV=/dev/null; BASH_ENV=/dev/null "
       "read -r BASH_ENV\"$SUFFIX\" <<< /dev/stdin; bash -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/null; BASH_ENV=/dev/null builtin read BASH_ENV "
       "<<< /dev/stdin; bash -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export ENV=/dev/null; ENV=/dev/null command builtin read ENV "
       "<<< /dev/stdin; bash --posix -i -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; BASH_ENV=/dev/null builtin command read "
       "BASH_ENV <<< /dev/stdin; bash -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/null; BASH_ENV=/dev/null read BASH_ENV; bash "
       "-c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_NONE},
      {"export ENV=/dev/null; ENV=/dev/null command read ENV; bash --posix "
       "-i -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/null; OTHER=x read BASH_ENV; bash -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; BASH_ENV=/dev/null read OTHER BASH_ENV; "
       "bash -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/null; BASH_ENV=/dev/null printf -v BASH_ENV "
       "/dev/stdin; bash -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}
TEST(bash_stdin_code_declaration_prefix_scope) {
  static const startup_filename_case_t cases[] = {
      {"export BASH_ENV=/dev/null; BASH_ENV=/dev/null declare "
       "BASH_ENV=/dev/stdin; bash -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_NONE},
      {"export ENV=/dev/null; ENV=/dev/null typeset ENV=/dev/stdin; bash "
       "--posix -i -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/null; BASH_ENV=/dev/null declare -g "
       "BASH_ENV=/dev/stdin; bash -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; BASH_ENV=/dev/null declare -x "
       "BASH_ENV=/dev/stdin; bash -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; OTHER=x declare BASH_ENV=/dev/stdin; "
       "bash -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; BASH_ENV=/dev/null export "
       "BASH_ENV=/dev/stdin; bash -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}
TEST(bash_stdin_code_export_prefix_promotion) {
  static const startup_filename_case_t cases[] = {
      {"BASH_ENV=/dev/null export BASH_ENV; bash -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_NONE},
      {"BASH_ENV=/dev/null declare -x BASH_ENV; bash -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_NONE},
      {"ENV=/dev/null typeset -x ENV; bash --posix -i -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_NONE},
      {"BASH_ENV=/dev/stdin export BASH_ENV; bash -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=\"$file\" export BASH_ENV; bash -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=/dev/null BASH_ENV=/dev/stdin export BASH_ENV; bash -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=/dev/stdin BASH_ENV=/dev/null export BASH_ENV; bash -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV; bash -c :", "/dev/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=/dev/null export BASH_ENV=/dev/stdin; bash -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}
TEST(bash_stdin_code_login_alias_basename) {
  static const startup_filename_case_t cases[] = {
      {"ENV=/dev/stdin exec -l -a /bin/-sh bash -i -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"ENV=/dev/stdin exec -a -/bin/-sh bash -i -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=/dev/stdin exec -l -a /bin/-sh bash --noprofile -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_NONE},
      {"ENV=/dev/stdin exec -a /bin/-sh bash -i -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"ENV=/dev/stdin exec -l -a -sh bash -i -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"ENV=/dev/stdin exec -l -a /bin/sh bash -i -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"ENV=/dev/stdin exec -l -a /bin/-sh -a bash bash -i -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}
TEST(bash_stdin_code_su_login_startup) {
  static const startup_filename_case_t cases[] = {
      {"BASH_ENV=/dev/stdin exec -a -su bash --noprofile -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_NONE},
      {"BASH_ENV=/dev/stdin exec -a su bash --noprofile -l -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_NONE},
      {"BASH_ENV=/dev/stdin exec -l -a /bin/-su bash --noprofile -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_NONE},
      {"BASH_ENV=/dev/stdin exec -a su bash -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=/dev/stdin exec -a /bin/-su bash --noprofile -l -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=/dev/stdin exec -l -a -su bash --noprofile -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=/dev/stdin exec -l -a bash bash --noprofile -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=/dev/stdin exec -a \"$name\" bash --noprofile -l -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/stdin; exec -a -su bash --noprofile -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_NONE},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}
TEST(bash_stdin_code_printf_last_opaque_format) {
  static const startup_filename_case_t cases[] = {
      {"export BASH_ENV=/dev/null; printf \"$fmt\"; bash -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_NONE},
      {"export ENV=/dev/null; printf -- \"$fmt\"; bash --posix -i -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/null; printf -v OTHER \"$fmt\"; bash -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/null; printf -v BASH_ENV \"$fmt\"; bash -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; printf \"$fmt\" BASH_ENV; bash -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; printf $fmt; bash -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; printf \"$@\"; bash -c :", "/dev/fd",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}

/* ANSI-C quoting can preserve the backslash and newline in an environment
 * value. Bash's startup expansion then removes the pair. Do not confuse
 * that re-expansion with ordinary script pathname lookup. */
TEST(bash_stdin_code_startup_escaped_newline) {
  static const startup_filename_case_t cases[] = {
      {"BASH_ENV=$'/dev/std\\\\\\nin' bash -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"ENV=$'/dev/f\\\\\\nd/0' bash --posix -i -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=$'/dev/std\\\\\\nin'; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; BASH_ENV=$'/dev/std\\\\\\nin'; bash -c :",
       "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=$'/dev/std\\\\\\nin' bash -p -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"bash $'/dev/std\\\\\\nin'", "/", SHELL_DEP_STDIN_CODE_NONE},
      {"bash --rcfile $'/dev/std\\\\\\nin' -i -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"BASH_ENV=$'/dev/std\\nin' bash -c :", "/", SHELL_DEP_STDIN_CODE_NONE},
      {"BASH_ENV=$'/dev/std\\\\in' bash -c :", "/", SHELL_DEP_STDIN_CODE_NONE},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}

/* The invocation parser cannot turn off a restricted flag already selected
 * by -r or --restricted. The basename rbash alone does not set that flag
 * until after option processing. */
TEST(bash_stdin_code_restricted_option_error) {
  static const startup_filename_case_t cases[] = {
      {"bash -r +r", "/", SHELL_DEP_STDIN_CODE_NONE},
      {"bash --restricted +r -s --", "/", SHELL_DEP_STDIN_CODE_NONE},
      {"bash -restricted +r", "/", SHELL_DEP_STDIN_CODE_NONE},
      {"bash -nr +r", "/", SHELL_DEP_STDIN_CODE_NONE},
      {"BASH_ENV=/dev/stdin bash -r +r -c :", "/", SHELL_DEP_STDIN_CODE_NONE},
      {"export BASH_ENV=/dev/stdin; bash -r +r -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"bash -r +O restricted_shell +r", "/", SHELL_DEP_STDIN_CODE_NONE},
      {"bash +r", "/", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash +r -r", "/", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash -r +n", "/", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"rbash +r", "/", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash -r -- +r", "/", SHELL_DEP_STDIN_CODE_NONE},
      {"bash -r -s -- +r", "/", SHELL_DEP_STDIN_CODE_EXECUTES},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}

/* Bash applies the declaration's accumulated attribute removals after its
 * additions. Both +l and -u cancel a requested lowercase attribute. */
TEST(bash_stdin_code_lowercase_attribute_conflict) {
  static const startup_filename_case_t cases[] = {
      {"declare +l -lx BASH_ENV=/DEV/STDIN; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"declare -l +l -x BASH_ENV=/DEV/STDIN; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"declare -lux BASH_ENV=/DEV/STDIN; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"declare -ulx BASH_ENV=/DEV/STDIN; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"typeset -u -l -x ENV=/DEV/STDIN; bash --posix -i -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"declare -l -u +u -x BASH_ENV=/DEV/STDIN; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"declare -l +l -x BASH_ENV=/dev/null; BASH_ENV=/DEV/STDIN; bash -c :",
       "/", SHELL_DEP_STDIN_CODE_NONE},
      {"declare -lx BASH_ENV=/DEV/STDIN; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"declare +u -lx BASH_ENV=/DEV/STDIN; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"declare +l -lx BASH_ENV=/dev/stdin; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"declare -lx BASH_ENV=/dev/null; BASH_ENV=/DEV/STDIN; bash -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}

TEST(stdin_code_kornshell_names) {
  static const startup_filename_case_t cases[] = {
      {"ksh93", "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"/usr/bin/ksh93", "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"command ksh93 -c :", "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"exec rksh93", "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"'/bin/rksh93'", "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"ksh93-helper", "/", SHELL_DEP_STDIN_CODE_NONE},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}

TEST(round6_dynamic_startup_write_through) {
  static const startup_filename_case_t cases[] = {
      {"export BASH_ENV=/dev/null; BASH_ENV=/dev/null \"$cmd\" "
       "-vBASH_ENV /dev/stdin; bash -c :",
       "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; BASH_ENV=/dev/null \"$cmd\" "
       "-v BASH_ENV /dev/stdin; bash -c :",
       "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/null; BASH_ENV=/dev/null \"$cmd\" "
       "0 BASH_ENV -0; bash -c :",
       "/dev/fd", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export ENV=/dev/null; ENV=/dev/null \"$cmd\" "
       "-vENV /dev/stdin; bash --posix -i -c :",
       "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}

TEST(round6_automatic_noexec) {
  static const startup_filename_case_t cases[] = {
      {"bash -n", "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash -n -s -- x", "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash -i -n +i", "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash -D", "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --dump-po-strings", "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash -i -n", "/", SHELL_DEP_STDIN_CODE_PARSES},
      {"bash --dump-strings -i", "/", SHELL_DEP_STDIN_CODE_PARSES},
      {"bash -n +n", "/", SHELL_DEP_STDIN_CODE_EXECUTES},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}

TEST(round6_cwd_alias_matching) {
  static const startup_filename_case_t cases[] = {
      {"bash script alpha beta gamma", "/dev", SHELL_DEP_STDIN_CODE_NONE},
      {"bash stdin", "/dev", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash stdin", "/dev/other", SHELL_DEP_STDIN_CODE_NONE},
      {"bash ../stdin", "/dev/other", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash ../../fd/0", "/dev/a/b", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash fd/0", "/dev", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash dev/stdin", "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}

/* Bash's maybe_execute_file expands a leading tilde in a startup filename,
 * independently of quote removal by the invoking shell. */
TEST(round6_rcfile_tilde) {
  static const startup_filename_case_t cases[] = {
      {"HOME=/dev bash --rcfile '~/stdin' -i -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"HOME=/dev/fd bash --init-file '~/0' -i -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"HOME=/dev bash --rcfile '~/stdin' -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --rcfile '~/stdin' --norc -i -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"bash --rcfile '~/stdin' --rcfile /dev/null -i -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"bash --rcfile '~/stdin/' -i -c :", "/", SHELL_DEP_STDIN_CODE_NONE},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  pass_count++;
}

/* Startup rcfiles can be selected by noninteractive remote-shell startup.
 * Do not assume -i is the only way to read an explicitly supplied rcfile. */
TEST(bash_stdin_code_remote_rcfile) {
  static const startup_filename_case_t cases[] = {
      {"SSH_CLIENT=x SHLVL=0 bash --rcfile /dev/stdin -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"SSH2_CLIENT=x SHLVL=0 bash --init-file /dev/fd/0 -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --posix --rcfile /dev/stdin -c :", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --rcfile /dev/stdin -p -c :", "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --norc --rcfile /dev/stdin -c :", "/", SHELL_DEP_STDIN_CODE_NONE},
      {"bash --rcfile /dev/stdin --rcfile /dev/null -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
      {"exec -a sh bash --rcfile /dev/stdin -c :", "/",
       SHELL_DEP_STDIN_CODE_NONE},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  shell_dep_graph_t graph;
  ASSERT(parse(cases[0].input, &graph) == SHELL_DEP_OK);
  for (uint32_t i = 0; i < graph.node_count; i++)
    if (graph.nodes[i].type == SHELL_NODE_CMD)
      graph.nodes[i].cmd.stdin_code = SHELL_DEP_STDIN_CODE_NONE;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

/* Bash can run startup code before pretty-print mode takes effect, and a
 * terminal can disable pretty-print mode without a source-level -i. */
TEST(bash_stdin_code_pretty_print_execution) {
  static const startup_filename_case_t cases[] = {
      {"BASH_ENV=/dev/stdin bash --pretty-print", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"export BASH_ENV=/dev/stdin; bash --pretty-print", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --pretty-print -s", "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --pretty-print +i", "/", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --pretty-print -i", "/", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"BASH_ENV=/dev/stdin bash --pretty-print -n", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=/dev/stdin bash --pretty-print -D", "/",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
  };
  check_startup_filename_cases(cases, sizeof(cases) / sizeof(*cases));
  shell_dep_graph_t graph;
  ASSERT(parse(cases[0].input, &graph) == SHELL_DEP_OK);
  for (uint32_t i = 0; i < graph.node_count; i++)
    if (graph.nodes[i].type == SHELL_NODE_CMD)
      graph.nodes[i].cmd.stdin_code = SHELL_DEP_STDIN_CODE_PARSES;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(bash_stdin_code_invocation_grammar) {
  static const struct {
    const char *invocation;
    shell_dep_stdin_code_t code;
  } cases[] = {
      {"bash", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash --", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash -", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash -r", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash -is", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash -s", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash -x", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash +s", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash -o posix", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash -ox posix", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash +O extglob", SHELL_DEP_STDIN_CODE_EXECUTES},
      /* Without its operand, -o lists the options and still reads stdin. */
      {"bash -o", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash --norc -x", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash --rcfile /dev/null", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash -s sfile", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash -s -- a b", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"/bin/bash", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"rbash", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"command bash", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"exec bash", SHELL_DEP_STDIN_CODE_EXECUTES},
      /* bash is no builtin: the lookup fails and nothing starts. */
      {"builtin bash", SHELL_DEP_STDIN_CODE_NONE},
      {"builtin /bin/bash", SHELL_DEP_STDIN_CODE_NONE},
      {"builtin builtin bash", SHELL_DEP_STDIN_CODE_NONE},
      {"builtin exec bash", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash -O extglob", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash -n +n", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash -n +o noexec", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash +o noexec", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash -o noexec +o noexec", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash -n", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash -o noexec", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash +n -o noexec", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash -o noexec -n", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash -D", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash +D", SHELL_DEP_STDIN_CODE_UNKNOWN},
      /* `s` reads stdin whatever its sign; a lone `+` is an empty bundle, and
       * does not end options as a lone `-` does. */
      {"bash +s /dev/null", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash +", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash + -s /dev/null", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash + -n", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash -n +", SHELL_DEP_STDIN_CODE_UNKNOWN},
      /* Long options take one hyphen as well as two. */
      {"bash -norc", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash -noprofile", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash -rcfile /dev/null", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash -rcfile", SHELL_DEP_STDIN_CODE_NONE},
      {"bash --nosuch", SHELL_DEP_STDIN_CODE_NONE},
      {"bash -nosuch", SHELL_DEP_STDIN_CODE_NONE},
      {"bash -dump-strings", SHELL_DEP_STDIN_CODE_UNKNOWN},
      /* A dynamic operand may be no argument or several. */
      {"bash --rcfile $x /dev/null", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --init-file $x /dev/null", SHELL_DEP_STDIN_CODE_UNKNOWN},
      /* Without forced interactivity, pretty-print mode is not definite. */
      {"bash --pretty-print", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --pretty-print -i", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash --pretty-print -i -n", SHELL_DEP_STDIN_CODE_PARSES},
      {"bash --pretty-print -i +i", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --dump-strings -i", SHELL_DEP_STDIN_CODE_PARSES},
      {"bash -D +n", SHELL_DEP_STDIN_CODE_UNKNOWN},
      /* Without a name, -o and -O list the options, then read stdin. */
      {"bash -o", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash +O", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash -n -o", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --dump-strings", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --pretty-print", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash -c 'echo hello'", SHELL_DEP_STDIN_CODE_NONE},
      {"bash -ic 'echo C'", SHELL_DEP_STDIN_CODE_NONE},
      {"bash -sc 'echo C'", SHELL_DEP_STDIN_CODE_NONE},
      {"bash -s -c 'echo C'", SHELL_DEP_STDIN_CODE_NONE},
      {"bash -c \"$cmd\"", SHELL_DEP_STDIN_CODE_NONE},
      {"bash -- script.sh", SHELL_DEP_STDIN_CODE_NONE},
      /* File arguments can name the process's input descriptor. In that case
       * Bash reads or parses stdin as its script, depending on -n and other
       * options. The resource aliases are not guaranteed on every executor,
       * so the safe answer is UNKNOWN rather than NONE. */
      {"bash /dev/stdin", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash -- /dev/stdin", SHELL_DEP_STDIN_CODE_UNKNOWN},
      /* Bash can also source an explicit interactive startup file from fd 0,
       * even when a -c command or separate script supplies its main code. */
      {"bash --rcfile /dev/stdin -i -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --init-file /dev/fd/0 -i -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --rcfile /dev/stdin -i /dev/null", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --rcfile /dev/stdin -i -n -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      /* A noninteractive -c can use an rcfile via remote-shell startup. */
      {"bash --rcfile /dev/stdin -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --norc --rcfile /dev/stdin -i -c :", SHELL_DEP_STDIN_CODE_NONE},
      {"bash --rcfile /dev/stdin -i +i -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash --rcfile /dev/stdin --rcfile /dev/null -i -c :",
       SHELL_DEP_STDIN_CODE_NONE},
      {"bash --rcfile /dev/stdin -i -s", SHELL_DEP_STDIN_CODE_EXECUTES},
      /* Noninteractive Bash also sources BASH_ENV before -c or a script. */
      {"BASH_ENV=/dev/stdin bash -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=/dev/fd/0 bash /dev/null", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=\"/dev/stdin\" bash -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=$startup bash -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=/dev/stdin bash -c \"$cmd\"", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"BASH_ENV=/dev/stdin bash -s", SHELL_DEP_STDIN_CODE_EXECUTES},
      {"BASH_ENV=/dev/null bash -c :", SHELL_DEP_STDIN_CODE_NONE},
      {"BASH_ENV=/dev/stdin BASH_ENV=/dev/null bash -c :",
       SHELL_DEP_STDIN_CODE_NONE},
      {"BASH_ENV=/dev/stdin bash -i -c :", SHELL_DEP_STDIN_CODE_NONE},
      /* In interactive POSIX mode Bash reads ENV instead of BASH_ENV. */
      {"ENV=/dev/stdin bash --posix -i -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"ENV=/dev/fd/0 bash -o posix -i /dev/null",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"ENV=$startup bash --posix -i -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"ENV=/dev/stdin bash --posix -c :", SHELL_DEP_STDIN_CODE_NONE},
      {"ENV=/dev/stdin bash -i -c :", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"ENV=/dev/stdin bash --posix -i +o posix -c :",
       SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"ENV=/dev/stdin ENV=/dev/null bash --posix -i -c :",
       SHELL_DEP_STDIN_CODE_NONE},
      {"bash -n /dev/stdin", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash /dev/fd/0", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash /proc/self/fd/0", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"exec bash /dev/stdin", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"command bash /dev/stdin", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash script.sh", SHELL_DEP_STDIN_CODE_NONE},
      {"bash - script.sh", SHELL_DEP_STDIN_CODE_NONE},
      {"bash -n script.sh", SHELL_DEP_STDIN_CODE_NONE},
      {"bash -- -s", SHELL_DEP_STDIN_CODE_NONE},
      /* Option errors and --help/--version exit before reading. */
      {"bash -x --norc", SHELL_DEP_STDIN_CODE_NONE},
      {"bash --rcfile", SHELL_DEP_STDIN_CODE_NONE},
      {"bash --rcfile=/dev/null", SHELL_DEP_STDIN_CODE_NONE},
      {"bash -o definitely_invalid_option", SHELL_DEP_STDIN_CODE_NONE},
      {"bash -O definitely_invalid_option", SHELL_DEP_STDIN_CODE_NONE},
      {"bash +o definitely_invalid_option", SHELL_DEP_STDIN_CODE_NONE},
      {"bash -Z", SHELL_DEP_STDIN_CODE_NONE},
      {"bash -abc", SHELL_DEP_STDIN_CODE_NONE},
      {"bash --help", SHELL_DEP_STDIN_CODE_NONE},
      {"bash --version", SHELL_DEP_STDIN_CODE_NONE},
      {"cat", SHELL_DEP_STDIN_CODE_NONE},
      {"mybash", SHELL_DEP_STDIN_CODE_NONE},
      /* Only the reference Bash is modeled; dynamic words may change the
       * grammar's decision. */
      {"sh", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"/bin/sh -s", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"zsh", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"\"$shell\"", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash \"$script\"", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash $opts", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash -o \"$opt\"", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash -O \"$opt\"", SHELL_DEP_STDIN_CODE_UNKNOWN},
      {"bash -s \"$arg\"", SHELL_DEP_STDIN_CODE_UNKNOWN},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    char source[256];
    int length =
        snprintf(source, sizeof(source), "curl https://example.com/s | %s",
                 cases[i].invocation);
    ASSERT(length > 0 && (size_t)length < sizeof(source));
    shell_dep_graph_t graph;
    ASSERT(parse(source, &graph) == SHELL_DEP_OK);
    int consumer = -1;
    for (uint32_t node = 0; node < graph.node_count; node++)
      if (graph.nodes[node].type == SHELL_NODE_CMD)
        consumer = (int)node;
    ASSERT(consumer >= 0);
    if (graph.nodes[consumer].cmd.stdin_code != cases[i].code)
      printf("\n    stdin code: %s => %d\n", source,
             graph.nodes[consumer].cmd.stdin_code);
    ASSERT(graph.nodes[consumer].cmd.stdin_code == cases[i].code);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    ASSERT(graph.nodes[0].type != SHELL_NODE_CMD ||
           graph.nodes[0].cmd.stdin_code == SHELL_DEP_STDIN_CODE_NONE ||
           consumer == 0);
  }

  /* A failed builtin lookup has no effective target, but the attempted name
   * stays among the tokens. */
  shell_dep_graph_t failed;
  ASSERT(parse("builtin bash", &failed) == SHELL_DEP_OK);
  ASSERT(failed.node_count > 0 && failed.nodes[0].type == SHELL_NODE_CMD &&
         !failed.nodes[0].cmd.effective_command_known &&
         failed.nodes[0].cmd.token_count == 2 &&
         failed.nodes[0].cmd.token_lens[1] == 4 &&
         !memcmp(failed.nodes[0].cmd.tokens[1], "bash", 4));
  pass_count++;
}

TEST(named_fd_prefixed_process_substitution_is_a_word) {
  /* Bash reads `{fd}<(cmd)` as the literal word `{fd}` joined to the process
   * substitution (`echo {fd}<(:)` prints `{fd}/dev/fd/63`); a named
   * descriptor needs a redirect operator that is not `<(` or `>(`. */
  static const struct {
    const char *source;
    uint32_t commands;      /* command nodes, nested ones included */
    uint32_t first_tokens;  /* argv words of the first command */
    uint32_t second_tokens; /* argv words of the substitution's command */
  } words[] = {
      {"echo {fd}<(touch y)z", 2, 2, 2},
      {"echo {fd}>(touch y)z", 2, 2, 2},
      {"echo {fd}<(touch y)", 2, 2, 2},
      {"echo {fd}>(touch y)", 2, 2, 2},
      {"cat {fd}<(touch y)", 2, 2, 2},
      {"echo a {fd}<(touch y) b", 2, 4, 2},
      {"echo {_a1}>(touch y)", 2, 2, 2},
      {"echo $(echo {fd}<(touch y))", 3, 2, 2},
      {"echo {fd}<\\\n(touch y)", 2, 2, 2},
  };
  for (size_t i = 0; i < sizeof(words) / sizeof(words[0]); i++) {
    shell_parse_result_t fast;
    shell_dep_graph_t g;
    if (shell_parse_fast(words[i].source, strlen(words[i].source), NULL,
                         &fast) != SHELL_OK)
      printf("    fast parse rejects: %s\n", words[i].source);
    ASSERT(shell_parse_fast(words[i].source, strlen(words[i].source), NULL,
                            &fast) == SHELL_OK);
    shell_dep_error_t status = parse(words[i].source, &g);
    if (status != SHELL_DEP_OK)
      printf("    not accepted: %s\n", words[i].source);
    ASSERT(status == SHELL_DEP_OK);
    uint32_t commands = count_type(&g, SHELL_NODE_CMD);
    if (commands != words[i].commands)
      printf("    %s: %u commands, expected %u\n", words[i].source, commands,
             words[i].commands);
    ASSERT(commands == words[i].commands);
    ASSERT(g.nodes[find_nth_cmd(&g, 0)].cmd.token_count ==
           words[i].first_tokens);
    ASSERT(g.nodes[find_nth_cmd(&g, 1)].cmd.token_count ==
           words[i].second_tokens);
  }
  /* A named descriptor before any other redirect operator is still one. */
  static const char *const redirects[] = {
      "echo {fd}>f",       "echo {fd}<f",  "echo {fd}>>f",
      "echo {fd}<<<x",     "echo {fd}<>f", "echo {fd}<&0",
      "echo {fd}>&2",      "exec {fd}>f",  "echo {fd}<<E\nx\nE\n",
      "echo {fd}<\\\n<<x",
  };
  for (size_t i = 0; i < sizeof(redirects) / sizeof(redirects[0]); i++) {
    shell_dep_graph_t g;
    shell_dep_error_t status = parse(redirects[i], &g);
    if (status != SHELL_DEP_OK)
      printf("    not accepted: %s\n", redirects[i]);
    ASSERT(status == SHELL_DEP_OK);
    ASSERT(count_type(&g, SHELL_NODE_CMD) == 1);
    if (g.nodes[find_nth_cmd(&g, 0)].cmd.token_count != 1)
      printf("    %s: %u argv words, expected 1\n", redirects[i],
             (unsigned)g.nodes[find_nth_cmd(&g, 0)].cmd.token_count);
    ASSERT(g.nodes[find_nth_cmd(&g, 0)].cmd.token_count == 1);
  }
  pass_count++;
}

TEST(posix_brace_group_input_and_redirect) {
  const char *command =
      "./source | { read line; printf '%s\\n' \"$line\"; } > /tmp/out";
  shell_dep_graph_t g = {0};
  ASSERT(parse(command, &g) == SHELL_DEP_OK);
  ASSERT(count_type(&g, SHELL_NODE_CMD) == 3);
  ASSERT(count_edge_type(&g, SHELL_EDGE_PIPE) == 1);
  ASSERT(count_edge_type(&g, SHELL_EDGE_WRITE) == 1);
  int group = find_group(&g, SHELL_GROUP_BRACE, UINT32_MAX);
  int source = find_nth_cmd(&g, 0);
  int read_cmd = find_nth_cmd(&g, 1);
  int printf_cmd = find_nth_cmd(&g, 2);
  ASSERT(read_cmd >= 0 && printf_cmd >= 0 && source >= 0 && group >= 0);
  ASSERT(has_edge(&g, SHELL_EDGE_PIPE, (uint32_t)source, (uint32_t)group));
  ASSERT(g.nodes[read_cmd].cmd.group_kinds == SHELL_GROUP_BRACE);
  ASSERT(g.nodes[printf_cmd].cmd.group_kinds == SHELL_GROUP_BRACE);
}

TEST(predecoded_file_identity) {
  static const char *const sources[] = {
      "printf x >\"out\"",
      "printf x >/tmp//./out",
      "printf x >link/../out",
      "printf x >$'/tmp/se\\x63ret'",
      "cd \"$where\"; printf x >out",
  };
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); i++) {
    shell_dep_graph_t graph;
    ASSERT(shell_dep_graph_parse(sources[i], strlen(sources[i]), "/workspace",
                                 NULL, &graph) == SHELL_DEP_OK);
    for (uint32_t node = 0; node < graph.node_count; node++) {
      const shell_dep_node_t *item = &graph.nodes[node];
      if (item->type != SHELL_NODE_DOC || item->doc.kind != SHELL_DOC_FILE)
        continue;
      const shell_dep_doc_t *doc = &item->doc;
      char reference[128], decoded[128], identity[128];
      size_t decoded_length;
      shell_dep_file_identity_t reference_identity, decoded_identity;
      ASSERT(shell_write_decoded_word(doc->path, doc->path_len, decoded,
                                      sizeof(decoded),
                                      &decoded_length) == SHELL_PROCESS_OK);
      bool known = shell_dep_doc_file_identity_write(
          &graph, doc, reference, sizeof(reference), &reference_identity);
      memset(identity, 'x', sizeof(identity));
      ASSERT(shell_dep_doc_file_identity_from_decoded(
                 &graph, doc, decoded, decoded_length, identity,
                 sizeof(identity), &decoded_identity) == known);
      ASSERT(file_identity_equal(&decoded_identity, &reference_identity));
      if (known) {
        ASSERT(strcmp(identity, reference) == 0);
        /* Preflight must leave every byte unchanged on insufficient storage. */
        memset(identity, 'x', sizeof(identity));
        ASSERT(!shell_dep_doc_file_identity_from_decoded(
            &graph, doc, decoded, decoded_length, identity, 1,
            &decoded_identity));
        ASSERT(decoded_identity.length == 0 && !decoded_identity.absolute &&
               !decoded_identity.requires_directory);
        for (size_t j = 0; j < sizeof(identity); j++)
          ASSERT(identity[j] == 'x');
        /* In-place CWD insertion must not overwrite the decoded operand. */
        memcpy(identity, decoded, decoded_length);
        ASSERT(shell_dep_doc_file_identity_from_decoded(
            &graph, doc, identity, decoded_length, identity, sizeof(identity),
            &decoded_identity));
        ASSERT(strcmp(identity, reference) == 0 &&
               file_identity_equal(&decoded_identity, &reference_identity));
      } else {
        for (size_t j = 0; j < sizeof(identity); j++)
          ASSERT(identity[j] == 'x');
      }
    }
  }
  pass_count++;
}

/* Only the normalized output needs to fit. Include arbitrary overlap in
 * both directions and a crossover from right-shifted to left-shifted bytes. */
TEST(predecoded_compact_file_identity) {
  static const char *const paths[] = {
      "././a//./b/./", "a/././././././b/../c", "/./a//b/.",  "././.",
      "/././",         "./a/.././b//",         "a/././././b"};
  static const char *const cwds[] = {"",    ".",    "/",    "/workspace",
                                     "a/b", "../x", "../.."};
  /* Exhaust all nonempty paths of up to four bytes over dot, separator,
   * and ordinary-component characters in addition to the longer fixtures.
   * Keep the fixed cases for longer displacement crossovers. */
  const size_t fixed_count = sizeof(paths) / sizeof(*paths);
  const size_t generated_count = 3 + 9 + 27 + 81;
  for (size_t c = 0; c < sizeof(cwds) / sizeof(*cwds); ++c)
    for (size_t p = 0; p < fixed_count + generated_count; ++p) {
      char generated[5];
      const char *path;
      if (p < fixed_count) {
        path = paths[p];
      } else {
        size_t ordinal = p - fixed_count;
        size_t length = 1, combinations = 3;
        while (ordinal >= combinations) {
          ordinal -= combinations;
          ++length;
          combinations *= 3;
        }
        for (size_t i = 0; i < length; ++i) {
          generated[i] = "a./"[ordinal % 3];
          ordinal /= 3;
        }
        generated[length] = '\0';
        path = generated;
      }
      char source[128];
      snprintf(source, sizeof(source), "cat <%s", path);
      shell_dep_graph_t graph;
      ASSERT(parse_cwd(source, cwds[c], &graph) == SHELL_DEP_OK);
      int d = find_file_doc(&graph, path);
      ASSERT(d >= 0);
      const shell_dep_doc_t *doc = &graph.nodes[d].doc;
      char expected[128];
      shell_dep_file_identity_t ref, got;
      ASSERT(shell_dep_doc_file_identity_write(&graph, doc, expected,
                                               sizeof(expected), &ref));
      size_t bytes = strlen(path);
      for (size_t offset = 0; offset < 48; ++offset) {
        char buffer[128], before[128];
        memset(buffer, 'x', sizeof(buffer));
        memcpy(buffer + 24, path, bytes);
        memcpy(before, buffer, sizeof(buffer));
        ASSERT(!shell_dep_doc_file_identity_from_decoded(
            &graph, doc, buffer + 24, bytes, buffer + offset, ref.length,
            &got));
        ASSERT(!memcmp(buffer, before, sizeof(buffer)));
        ASSERT(got.length == 0 && !got.absolute && !got.requires_directory);
        ASSERT(shell_dep_doc_file_identity_from_decoded(
            &graph, doc, buffer + 24, bytes, buffer + offset, ref.length + 1,
            &got));
        ASSERT(file_identity_equal(&ref, &got));
        ASSERT(!strcmp(expected, buffer + offset));
        ASSERT(!memcmp(before, buffer, offset));
        ASSERT(!memcmp(before + offset + ref.length + 1,
                       buffer + offset + ref.length + 1,
                       sizeof(buffer) - offset - ref.length - 1));
      }
    }
  pass_count++;
}

TEST(static_file_identity_and_effective_group_pipe_routes) {
  shell_dep_graph_t graph = {0};
  ASSERT(parse("cd /tmp/first && printf x >\"out\" && cat ./out && "
               "cd /tmp/second && cat ./out",
               &graph) == SHELL_DEP_OK);
  char identities[3][128] = {{0}};
  shell_dep_file_identity_t facts[3] = {{0}};
  shell_dep_file_identity_t file_identity = {.length = SIZE_MAX};
  uint32_t count = 0;
  for (uint32_t node = 0; node < graph.node_count; node++) {
    if (graph.nodes[node].type != SHELL_NODE_DOC ||
        graph.nodes[node].doc.kind != SHELL_DOC_FILE ||
        graph.nodes[node].doc.path_len != 5 ||
        (memcmp(graph.nodes[node].doc.path, "\"out\"", 5) != 0 &&
         memcmp(graph.nodes[node].doc.path, "./out", 5) != 0))
      continue;
    ASSERT(count < 3);
    ASSERT(shell_dep_doc_file_identity_write(
        &graph, &graph.nodes[node].doc, identities[count],
        sizeof(identities[count]), &facts[count]));
    ASSERT(facts[count].absolute);
    count++;
  }
  ASSERT(count == 3 && strcmp(identities[0], "/tmp/first/out") == 0 &&
         strcmp(identities[1], identities[0]) == 0 &&
         strcmp(identities[2], "/tmp/second/out") == 0);

  ASSERT(parse("printf x >out; cd / && cat ./out", &graph) == SHELL_DEP_OK);
  uint32_t origin_count = 0;
  for (uint32_t node = 0; node < graph.node_count; node++) {
    if (graph.nodes[node].type != SHELL_NODE_DOC ||
        graph.nodes[node].doc.kind != SHELL_DOC_FILE ||
        !((graph.nodes[node].doc.path_len == 3 &&
           memcmp(graph.nodes[node].doc.path, "out", 3) == 0) ||
          (graph.nodes[node].doc.path_len == 5 &&
           memcmp(graph.nodes[node].doc.path, "./out", 5) == 0)))
      continue;
    ASSERT(origin_count < 2);
    ASSERT(shell_dep_doc_file_identity_write(
        &graph, &graph.nodes[node].doc, identities[origin_count],
        sizeof(identities[origin_count]), &facts[origin_count]));
    origin_count++;
  }
  ASSERT(origin_count == 2 && !facts[0].absolute && facts[1].absolute &&
         strcmp(identities[0], "out") == 0 &&
         strcmp(identities[1], "/out") == 0);

  ASSERT(parse("printf x >../out; cat ./out", &graph) == SHELL_DEP_OK);
  int parent_file = find_file_doc(&graph, "../out");
  int local_file = find_file_doc(&graph, "./out");
  ASSERT(parent_file >= 0 && local_file >= 0);
  ASSERT(shell_dep_doc_file_identity_write(
             &graph, &graph.nodes[parent_file].doc, identities[0],
             sizeof(identities[0]), &facts[0]) &&
         !facts[0].absolute && strcmp(identities[0], "../out") == 0);
  ASSERT(shell_dep_doc_file_identity_write(&graph, &graph.nodes[local_file].doc,
                                           identities[1], sizeof(identities[1]),
                                           &facts[1]) &&
         !facts[1].absolute && strcmp(identities[1], "out") == 0);

  ASSERT(parse("printf x >/var/run/../tmp/out; cat /var/tmp/out", &graph) ==
         SHELL_DEP_OK);
  parent_file = find_file_doc(&graph, "/var/run/../tmp/out");
  local_file = find_file_doc(&graph, "/var/tmp/out");
  ASSERT(parent_file >= 0 && local_file >= 0);
  ASSERT(
      shell_dep_doc_file_identity_write(&graph, &graph.nodes[parent_file].doc,
                                        identities[0], sizeof(identities[0]),
                                        &facts[0]) &&
      facts[0].absolute && strcmp(identities[0], "/var/run/../tmp/out") == 0);
  ASSERT(shell_dep_doc_file_identity_write(&graph, &graph.nodes[local_file].doc,
                                           identities[1], sizeof(identities[1]),
                                           &facts[1]) &&
         facts[1].absolute && strcmp(identities[1], "/var/tmp/out") == 0);

  ASSERT(parse("printf x >link/../out; cat ./out", &graph) == SHELL_DEP_OK);
  parent_file = find_file_doc(&graph, "link/../out");
  local_file = find_file_doc(&graph, "./out");
  ASSERT(parent_file >= 0 && local_file >= 0);
  ASSERT(shell_dep_doc_file_identity_write(
             &graph, &graph.nodes[parent_file].doc, identities[0],
             sizeof(identities[0]), &facts[0]) &&
         !facts[0].absolute && strcmp(identities[0], "link/../out") == 0);
  ASSERT(shell_dep_doc_file_identity_write(&graph, &graph.nodes[local_file].doc,
                                           identities[1], sizeof(identities[1]),
                                           &facts[1]) &&
         !facts[1].absolute && strcmp(identities[1], "out") == 0);

  ASSERT(parse("cd /tmp/first; printf x >\"out\"; cat ./out; "
               "cd /tmp/second; cat ./out",
               &graph) == SHELL_DEP_OK);
  char too_small[4] = {'x', 'x', 'x', 'x'};

  int file = find_file_doc(&graph, "\"out\"");
  ASSERT(file >= 0 &&
         !shell_dep_doc_file_identity_write(&graph, &graph.nodes[file].doc,
                                            too_small, sizeof(too_small),
                                            &file_identity) &&
         file_identity.length == 0 && too_small[0] == 'x');

  shell_dep_doc_t uncertain = graph.nodes[file].doc;
  uncertain.cwd_known = false;
  file_identity.length = SIZE_MAX;
  ASSERT(!shell_dep_doc_file_identity_write(&graph, &uncertain, identities[0],
                                            sizeof(identities[0]),
                                            &file_identity) &&
         file_identity.length == 0);
  uncertain.path = "/tmp/absolute";
  uncertain.path_len = (uint32_t)strlen(uncertain.path);
  ASSERT(shell_dep_doc_file_identity_write(&graph, &uncertain, identities[0],
                                           sizeof(identities[0]),
                                           &file_identity) &&
         file_identity.absolute && strcmp(identities[0], "/tmp/absolute") == 0);
  uncertain.path = "$runtime";
  uncertain.path_len = (uint32_t)strlen(uncertain.path);
  ASSERT(!shell_dep_doc_file_identity_write(&graph, &uncertain, identities[0],
                                            sizeof(identities[0]),
                                            &file_identity) &&
         file_identity.length == 0);
  uncertain.path = "$'\\x00x'";
  uncertain.path_len = (uint32_t)strlen(uncertain.path);
  ASSERT(!shell_dep_doc_file_identity_write(&graph, &uncertain, identities[0],
                                            sizeof(identities[0]),
                                            &file_identity) &&
         file_identity.length == 0);

  ASSERT(parse("cd /tmp/group && { printf x; } >out", &graph) == SHELL_DEP_OK);
  file = find_file_doc(&graph, "out");
  ASSERT(file >= 0 &&
         shell_dep_doc_file_identity_write(&graph, &graph.nodes[file].doc,
                                           identities[0], sizeof(identities[0]),
                                           &file_identity) &&
         file_identity.absolute &&
         strcmp(identities[0], "/tmp/group/out") == 0);

  ASSERT(parse("echo $(cd /tmp/nested && cat ./file)", &graph) == SHELL_DEP_OK);
  file = find_file_doc(&graph, "./file");
  ASSERT(file >= 0 &&
         shell_dep_doc_file_identity_write(&graph, &graph.nodes[file].doc,
                                           identities[0], sizeof(identities[0]),
                                           &file_identity) &&
         file_identity.absolute &&
         strcmp(identities[0], "/tmp/nested/file") == 0);

  ASSERT(parse("{ curl URL; } | { sh; }", &graph) == SHELL_DEP_OK);
  int curl = find_nth_cmd(&graph, 0);
  int sh = find_nth_cmd(&graph, 1);
  ASSERT(curl >= 0 && sh >= 0);
  uint32_t source_group = UINT32_MAX, target_group = UINT32_MAX;
  for (uint32_t edge = 0; edge < graph.edge_count; edge++)
    if (graph.edges[edge].type == SHELL_EDGE_PIPE) {
      source_group = graph.edges[edge].from;
      target_group = graph.edges[edge].to;
    }
  ASSERT(source_group != UINT32_MAX && target_group != UINT32_MAX &&
         graph.nodes[curl].cmd.pipe_stdout_target == target_group &&
         graph.nodes[sh].cmd.pipe_stdin_source == source_group &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("{ curl URL >/tmp/out; } | { sh </dev/null; }", &graph) ==
         SHELL_DEP_OK);
  curl = find_nth_cmd(&graph, 0);
  sh = find_nth_cmd(&graph, 1);
  ASSERT(curl >= 0 && sh >= 0 &&
         graph.nodes[curl].cmd.pipe_stdout_target == UINT32_MAX &&
         graph.nodes[sh].cmd.pipe_stdin_source == UINT32_MAX &&
         shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(ambiguous_async_stdin_is_not_definite_pipe) {
  static shell_dep_graph_t graph;
  const char *source = "cat | { if x; then :; else cat & :; fi >out; }";
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  int command = find_nth_cmd(&graph, 3);
  ASSERT(command >= 0);
  ASSERT_STRN_EQ(graph.nodes[command].cmd.tokens[0],
                 graph.nodes[command].cmd.token_lens[0], "cat");
  ASSERT(graph.nodes[command].cmd.pipe_stdin_source == UINT32_MAX &&
         graph.nodes[command].cmd.pipe_stdin_target == UINT32_MAX);
  int null_doc = find_file_doc(&graph, "/dev/null");
  ASSERT(null_doc >= 0 &&
         (graph.nodes[null_doc].doc.flags & SHELL_DEP_DOC_FLAG_IMPLICIT));
  bool possible_read = false;
  for (uint32_t i = 0; i < graph.edge_count; ++i) {
    const shell_dep_edge_t *edge = &graph.edges[i];
    if (edge->type == SHELL_EDGE_READ && edge->from == (uint32_t)null_doc &&
        edge->to == (uint32_t)command && edge->target_fd == 0) {
      ASSERT(!(edge->flags & SHELL_DEP_EDGE_FLAG_REQUIRED));
      possible_read = true;
    }
  }
  ASSERT(possible_read);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(exec_prepared_outcome_contract) {
  for (size_t i = 0; i < sizeof(shellsplit_test_exec_continuations) /
                             sizeof(shellsplit_test_exec_continuations[0]);
       i++) {
    shell_dep_graph_t graph = {0};
    const char *source = shellsplit_test_exec_continuations[i].source;
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    shellsplit_test_source_scan_reset();
#endif
    ASSERT(parse(source, &graph) == SHELL_DEP_OK);
    int writer = find_cmd_tokens(&graph, "printf", "payload");
    int file = find_file_doc(&graph, "out");
    ASSERT(writer >= 0 && file >= 0);
    bool writes = has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)writer,
                               (uint32_t)file, 1, SHELL_DEP_FD_NONE);
    if (writes != shellsplit_test_exec_continuations[i].writes)
      printf("    exec source: %s (writes %d)\n", source, writes);
    ASSERT(writes == shellsplit_test_exec_continuations[i].writes);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    /* Construction prepares the exec roles once. Validation of the public
     * result is a separate operation and can independently check the roles. */
    ASSERT(shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_EXEC_ANALYSIS) ==
           1);
#endif
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  static const struct {
    const char *source;
    const char *file;
  } routes[] = {
      {"exec 3>base; exec -z 3>new; printf payload >&3", "base"},
      {"exec 3>base; exec -a 3>new; printf payload >&3", "base"},
      {"exec 3>base; command exec -z 3>new || printf payload >&3", "base"},
      {"exec 3>base; builtin exec 3>new; printf payload >&3", "base"},
      {"exec 3>base; exec $target 3>new && printf payload >&3", "new"},
      {"exec 3>base; exec $target 3>new || printf payload >&3", "base"},
      {"exec {fd}>base && fd=99 read fd {fd}>new <<<x && printf payload >&$fd",
       "new"},
  };
  for (size_t i = 0; i < sizeof(routes) / sizeof(routes[0]); i++) {
    shell_dep_graph_t graph = {0};
    ASSERT(parse(routes[i].source, &graph) == SHELL_DEP_OK);
    int writer = find_cmd_tokens(&graph, "printf", "payload");
    int file = find_file_doc(&graph, routes[i].file);
    ASSERT(writer >= 0 && file >= 0 &&
           has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)writer,
                        (uint32_t)file, 1, SHELL_DEP_FD_NONE));
    for (uint32_t e = 0; e < graph.edge_count; e++)
      ASSERT((graph.edges[e].type != SHELL_EDGE_WRITE ||
              !internal_relation(&graph, &graph.edges[e])) ||
             graph.edges[e].from != (uint32_t)writer ||
             graph.edges[e].source_fd != 1 ||
             graph.edges[e].to == (uint32_t)file);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(prefix_binding_index_scaling) {
  for (unsigned count = 4; count <= 12; count += 4) {
    char source[2048];
    size_t used =
        (size_t)snprintf(source, sizeof(source), "exec {fd}>base; fd=99 ");
    for (unsigned i = 0; i < count; i++)
      used += (size_t)snprintf(source + used, sizeof(source) - used,
                               "key%u=99 ", i);
    used += (size_t)snprintf(source + used, sizeof(source) - used, "read fd ");
    for (unsigned i = 0; i < count; i++)
      used +=
          (size_t)snprintf(source + used, sizeof(source) - used, "k'ey'%u ", i);
    snprintf(source + used, sizeof(source) - used,
             "<<<x; printf payload >&$fd");
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    shellsplit_test_source_scan_reset();
#endif
    shell_dep_graph_t graph = {0};
    ASSERT(parse(source, &graph) == SHELL_DEP_OK);
    int writer = find_cmd_tokens(&graph, "printf", "payload");
    int file = find_file_doc(&graph, "base");
    ASSERT(writer >= 0 && file >= 0 &&
           has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)writer,
                        (uint32_t)file, 1, SHELL_DEP_FD_NONE));
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    unsigned height = 1;
    for (unsigned names = count + 1; names; names >>= 1)
      height++;
    size_t work =
        shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_PREFIX_LOOKUP);
    ASSERT(work > 0 && work <= 2u * (count + 1) * height);
#endif
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(canonical_heredoc_delimiter_contract) {
  static const struct {
    const char *command;
    uint32_t documents;
    uint32_t literals;
    const char *first_delimiter;
  } cases[] = {
      {"{ cat; } << EOF\nbody\nEOF\n", 1, 0, "EOF"},
      {"{ cat; } <<\"E\\qF\"\nbody\nE\\qF\n", 1, 1, "E\\qF"},
      {"{ cat; } <<$'EO\\x46'\nbody\nEOF\n", 1, 1, "$'EO\\x46'"},
      {"{ cat; } <<''\n\n", 1, 1, ""},
      {"{ cat; } << EOF <<-\"F\"\r\none\r\nEOF\n\ttwo\r\n\tF\r\n", 2, 1, "EOF"},
  };

  for (uint32_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_dep_graph_t graph = {0};
    ASSERT(parse(cases[i].command, &graph) == SHELL_DEP_OK);
    int group = find_group(&graph, SHELL_GROUP_BRACE, UINT32_MAX);
    ASSERT(group >= 0 && count_type(&graph, SHELL_NODE_CMD) == 1 &&
           count_doc_kind(&graph, SHELL_DOC_HEREDOC) == cases[i].documents);

    uint32_t documents = 0;
    uint32_t literals = 0;
    uint32_t reads = 0;
    const shell_dep_doc_t *first = NULL;
    for (uint32_t node = 0; node < graph.node_count; node++) {
      const shell_dep_node_t *current = &graph.nodes[node];
      if (current->type != SHELL_NODE_DOC ||
          current->doc.kind != SHELL_DOC_HEREDOC)
        continue;
      if (!first)
        first = &current->doc;
      documents++;
      literals +=
          (current->doc.flags & SHELL_DEP_DOC_FLAG_HEREDOC_LITERAL) != 0;
    }
    for (uint32_t edge = 0; edge < graph.edge_count; edge++)
      if ((graph.edges[edge].type == SHELL_EDGE_READ &&
           internal_relation(&graph, &graph.edges[edge]))) {
        ASSERT(graph.edges[edge].to == (uint32_t)group);
        reads++;
      }
    ASSERT(documents == cases[i].documents && literals == cases[i].literals &&
           reads > 0 && first != NULL);
    ASSERT_STRN_EQ(first->name, first->name_len, cases[i].first_delimiter);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(adjacent_substitution_consumers) {
  static const struct {
    const char *source;
    bool dynamic_name;
  } cases[] = {
      {"VALUE=\"$(printf a)${value:-$(printf b)}\" echo ok", false},
      {"cat >\"$(printf a)${value:-$(printf b)}\"", true},
      {"{ cat; } >\"$(printf a)${value:-$(printf b)}\"", true},
      {"cat <<<\"$(printf a)${value:-$(printf b)}\"", false},
      {"cat <<EOF\n'$(printf a)'${value:-$(printf b)}\nEOF", false},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_dep_graph_t graph = {0};
    ASSERT(parse(cases[i].source, &graph) == SHELL_DEP_OK);
    ASSERT(count_type(&graph, SHELL_NODE_CMD) == 3);
    ASSERT(count_edge_type(&graph, SHELL_EDGE_SUBST) == 2);
    int first = find_cmd_tokens(&graph, "printf", "a");
    int second = find_cmd_tokens(&graph, "printf", "b");
    ASSERT(first >= 0 && second >= 0 && first != second);
    unsigned producers = 0;
    for (uint32_t edge = 0; edge < graph.edge_count; edge++) {
      const shell_dep_edge_t *flow = &graph.edges[edge];
      if (!internal_relation(&graph, flow))
        continue;
      if (flow->type != SHELL_EDGE_SUBST)
        continue;
      ASSERT(flow->source_fd == 1);
      ASSERT(((flow->flags & SHELL_DEP_EDGE_FLAG_SUBST_DYNAMIC_NAME) != 0) ==
             cases[i].dynamic_name);
      if (flow->from == (uint32_t)first)
        producers |= 1;
      if (flow->from == (uint32_t)second)
        producers |= 2;
    }
    ASSERT(producers == 3 && shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

/* --- ENVIRONMENT VARIABLES --- */

/* --- FILE ARGUMENTS --- */

TEST(file_argument_positions) {
  static const struct {
    const char *source;
    const char *arguments[2];
  } cases[] = {
      {"/bin/echo hello", {NULL, NULL}},
      {"<() /bin/echo hello", {NULL, NULL}},
      {"X=x /bin/echo hello", {NULL, NULL}},
      {"</dev/null /bin/echo hello", {NULL, NULL}},
      {"X=x </dev/null <()>() /bin/echo hello", {NULL, NULL}},
      {"<(# comment\n) >() <() /bin/echo hello", {NULL, NULL}},
      {"/bin/echo /tmp/input", {"/tmp/input", NULL}},
      {"<() /bin/echo /tmp/input", {"/tmp/input", NULL}},
      {"X=x /bin/echo /tmp/input", {"/tmp/input", NULL}},
      {"</dev/null /bin/echo /tmp/input", {"/tmp/input", NULL}},
      {"X=x </dev/null <()>() /bin/echo /tmp/input", {"/tmp/input", NULL}},
      {"/bin/<()echo /tmp/input", {"/tmp/input", NULL}},
      {"\"$program\" /bin/echo /tmp/input", {"/bin/echo", "/tmp/input"}},
      {"$(printf program) /bin/echo /tmp/input", {"/bin/echo", "/tmp/input"}},
      {"\"$(printf program)\" /tmp/input", {"/tmp/input", NULL}},
      {"<(printf program) /tmp/input", {"/tmp/input", NULL}},
      {"command /bin/echo /tmp/input", {"/bin/echo", "/tmp/input"}},
      {"command <() /bin/echo /tmp/input", {"/bin/echo", "/tmp/input"}},
      {"builtin printf /tmp/input", {"/tmp/input", NULL}},
      {"exec <() /bin/echo /tmp/input", {"/bin/echo", "/tmp/input"}},
  };
  /* A statically empty command name certainly fails its lookup, a
   * shell-level error which no dependency graph models. */
  static const char *const empty_names[] = {
      "'' /bin/echo /tmp/input",
      "''<() /bin/echo /tmp/input",
  };
  for (size_t i = 0; i < sizeof(empty_names) / sizeof(empty_names[0]); i++) {
    shell_dep_graph_t graph = {0};
    ASSERT(parse(empty_names[i], &graph) == SHELL_DEP_EUNMODELED);
  }
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_dep_graph_t graph = {0};
    ASSERT(parse(cases[i].source, &graph) == SHELL_DEP_OK);
    unsigned seen = 0;
    for (uint32_t e = 0; e < graph.edge_count; e++) {
      const shell_dep_edge_t *edge = &graph.edges[e];
      if (edge->type != SHELL_EDGE_ARG)
        continue;
      ASSERT(seen < 2 && cases[i].arguments[seen] != NULL);
      ASSERT(edge->dir == SHELL_DIR_UNDIR &&
             graph.nodes[edge->to].type == SHELL_NODE_DOC &&
             graph.nodes[edge->to].doc.kind == SHELL_DOC_FILE);
      const shell_dep_doc_t *doc = &graph.nodes[edge->to].doc;
      ASSERT_STRN_EQ(doc->path, doc->path_len, cases[i].arguments[seen]);
      seen++;
    }
    ASSERT(seen == (unsigned)(cases[i].arguments[0] != NULL) +
                       (unsigned)(cases[i].arguments[1] != NULL));
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }

  /* Token truncation cannot turn argv[0] into an argument or hide a later
   * pathname merely because its source word could not enter the public array.
   */
  static const uint32_t capacities[][3] = {{2, 2, 1}, {3, 3, 1},  {6, 5, 1},
                                           {6, 6, 2}, {8, 12, 1}, {8, 12, 3}};
  const char *source = "X=x </dev/null <() /bin/echo /tmp/input";
  for (size_t i = 0; i < sizeof(capacities) / sizeof(capacities[0]); i++) {
    shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
    limits.max_nodes = capacities[i][0];
    limits.max_edges = capacities[i][1];
    limits.max_tokens_per_cmd = capacities[i][2];
    shell_dep_graph_t graph = {0};
    shell_dep_error_t error = shell_dep_graph_parse(
        source, strlen(source), "/workspace", &limits, &graph);
    ASSERT(error == SHELL_DEP_OK || error == SHELL_DEP_ETRUNC);
    ASSERT(graph.node_count <= limits.max_nodes &&
           graph.edge_count <= limits.max_edges &&
           find_file_doc(&graph, "/bin/echo") < 0 &&
           shell_dep_graph_validate(&graph).valid);
    if (i >= 4)
      ASSERT(find_file_doc(&graph, "/tmp/input") >= 0);
  }
  pass_count++;
}

/* --- SUBSHELLS --- */

/* --- HEREDOCS AND HERESTRINGS --- */

TEST(document_content_api_error_contract) {
  size_t length = SIZE_MAX;
  size_t written = SIZE_MAX;
  char output[32] = {0};
  shell_dep_doc_t empty = {0};
  shell_dep_doc_t malformed_value = {.value = NULL, .value_len = 1};
  shell_dep_doc_t malformed_flags = {
      .value = "value", .value_len = 5, .flags = UINT8_MAX};
  static const char physical[] = "\tone\n\t\ttwo\nthree";
  shell_dep_doc_t stripped = {
      .value = physical,
      .value_len = sizeof(physical) - 1,
      .flags = SHELL_DEP_DOC_FLAG_HEREDOC_STRIP_TABS,
  };

  ASSERT(!shell_dep_doc_content_length(&malformed_value, &length) &&
         length == 0);
  ASSERT(!shell_dep_doc_content_length(&malformed_flags, &length) &&
         length == 0);
  ASSERT(shell_dep_doc_content_length(&empty, &length) && length == 0);

  written = SIZE_MAX;
  ASSERT(shell_dep_doc_write_content(&empty, NULL, 0, &written) &&
         written == 0);
  written = SIZE_MAX;
  ASSERT(
      !shell_dep_doc_write_content(&stripped, NULL, sizeof(output), &written) &&
      written == 0);
  written = SIZE_MAX;
  ASSERT(!shell_dep_doc_write_content(&stripped, output, 12, &written) &&
         written == 0);
  ASSERT(shell_dep_doc_content_length(&stripped, &length) && length == 13);
  ASSERT(shell_dep_doc_write_content(&stripped, output, sizeof(output),
                                     &written) &&
         written == length);
  ASSERT_STRN_EQ(output, (uint32_t)written, "one\ntwo\nthree");
  pass_count++;
}

TEST(expandable_heredoc_substitution_matrix) {
  shell_dep_graph_t graph;

  ASSERT(parse("cat <<EOF\n$(id)\nEOF", &graph) == SHELL_DEP_OK);
  ASSERT(count_type(&graph, SHELL_NODE_CMD) == 2 &&
         count_edge_type(&graph, SHELL_EDGE_SUBST) == 1);
  int document = -1;
  int producer = find_nth_cmd(&graph, 1);
  for (uint32_t node = 0; node < graph.node_count; node++)
    if (graph.nodes[node].type == SHELL_NODE_DOC &&
        graph.nodes[node].doc.kind == SHELL_DOC_HEREDOC)
      document = (int)node;
  ASSERT(document >= 0 && producer >= 0);
  bool dynamic_document = false;
  for (uint32_t edge = 0; edge < graph.edge_count; edge++) {
    const shell_dep_edge_t *item = &graph.edges[edge];
    if (!internal_relation(&graph, item))
      continue;
    dynamic_document =
        dynamic_document ||
        (item->type == SHELL_EDGE_SUBST && item->from == (uint32_t)producer &&
         item->to == (uint32_t)document && item->source_fd == 1 &&
         item->target_fd == SHELL_DEP_FD_NONE);
  }
  ASSERT(dynamic_document && shell_dep_graph_validate(&graph).valid);

  /* `<<-` is still expandable and accepts CRLF line endings.  The document
   * helpers own tab removal; substitution discovery must retain the physical
   * source bytes and remain independent of that presentation detail. */
  ASSERT(parse("cat <<-EOF\r\n\t$(id)\r\n\tEOF\r\n", &graph) == SHELL_DEP_OK);
  ASSERT(count_type(&graph, SHELL_NODE_CMD) == 2 &&
         count_edge_type(&graph, SHELL_EDGE_SUBST) == 1);
  document = -1;
  for (uint32_t node = 0; node < graph.node_count; node++)
    if (graph.nodes[node].type == SHELL_NODE_DOC &&
        graph.nodes[node].doc.kind == SHELL_DOC_HEREDOC) {
      document = (int)node;
      ASSERT(graph.nodes[node].doc.flags &
             SHELL_DEP_DOC_FLAG_HEREDOC_STRIP_TABS);
    }
  ASSERT(document >= 0 && shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("cat <<'EOF'\n$(id)\nEOF", &graph) == SHELL_DEP_OK);
  ASSERT(count_type(&graph, SHELL_NODE_CMD) == 1 &&
         count_edge_type(&graph, SHELL_EDGE_SUBST) == 0);
  document = -1;
  for (uint32_t node = 0; node < graph.node_count; node++)
    if (graph.nodes[node].type == SHELL_NODE_DOC &&
        graph.nodes[node].doc.kind == SHELL_DOC_HEREDOC) {
      document = (int)node;
      ASSERT(graph.nodes[node].doc.flags & SHELL_DEP_DOC_FLAG_HEREDOC_LITERAL);
    }
  ASSERT(document >= 0 && shell_dep_graph_validate(&graph).valid);

  static const char *const literal_delimiters[] = {
      "cat <<\\EOF\n$(id)\nEOF", "cat <<E\"OF\"\n$(id)\nEOF",
      "cat <<$'EOF'\n$(id)\nEOF", "cat <<$'EO\\x46'\n$(id)\nEOF"};
  for (size_t i = 0;
       i < sizeof(literal_delimiters) / sizeof(literal_delimiters[0]); i++) {
    ASSERT(parse(literal_delimiters[i], &graph) == SHELL_DEP_OK);
    ASSERT(count_type(&graph, SHELL_NODE_CMD) == 1 &&
           count_edge_type(&graph, SHELL_EDGE_SUBST) == 0);
    bool literal = false;
    for (uint32_t node = 0; node < graph.node_count; node++)
      literal =
          literal ||
          (graph.nodes[node].type == SHELL_NODE_DOC &&
           graph.nodes[node].doc.kind == SHELL_DOC_HEREDOC &&
           (graph.nodes[node].doc.flags & SHELL_DEP_DOC_FLAG_HEREDOC_LITERAL));
    ASSERT(literal && shell_dep_graph_validate(&graph).valid);
  }

  ASSERT(parse("cat <<EOF </dev/null\n$(id)\nEOF", &graph) == SHELL_DEP_OK);
  document = -1;
  for (uint32_t node = 0; node < graph.node_count; node++)
    if (graph.nodes[node].type == SHELL_NODE_DOC &&
        graph.nodes[node].doc.kind == SHELL_DOC_HEREDOC)
      document = (int)node;
  ASSERT(document >= 0 &&
         (graph.nodes[document].doc.flags & SHELL_DEP_DOC_FLAG_TRANSIENT));
  bool heredoc_read = false;
  bool heredoc_subst = false;
  for (uint32_t edge = 0; edge < graph.edge_count; edge++) {
    heredoc_read =
        heredoc_read || ((graph.edges[edge].type == SHELL_EDGE_READ &&
                          internal_relation(&graph, &graph.edges[edge])) &&
                         graph.edges[edge].from == (uint32_t)document);
    heredoc_subst =
        heredoc_subst || (graph.edges[edge].type == SHELL_EDGE_SUBST &&
                          graph.edges[edge].to == (uint32_t)document);
  }
  ASSERT(!heredoc_read && heredoc_subst &&
         shell_dep_graph_validate(&graph).valid);

  /* Quotes in an unquoted heredoc body are data, not syntax that disables
   * command substitution. Both POSIX substitution spellings remain live. */
  ASSERT(parse("cat <<EOF\n\"$(id)\" '$(pwd)' `date`\nEOF", &graph) ==
         SHELL_DEP_OK);
  ASSERT(count_type(&graph, SHELL_NODE_CMD) == 4 &&
         count_edge_type(&graph, SHELL_EDGE_SUBST) == 3 &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("cat <<EOF\n\\$(id)\nEOF", &graph) == SHELL_DEP_OK);
  ASSERT(count_type(&graph, SHELL_NODE_CMD) == 1 &&
         count_edge_type(&graph, SHELL_EDGE_SUBST) == 0);

  ASSERT(parse("cat <<EOF\n\\$(id) \\`date\\`\nEOF", &graph) == SHELL_DEP_OK);
  ASSERT(count_type(&graph, SHELL_NODE_CMD) == 1 &&
         count_edge_type(&graph, SHELL_EDGE_SUBST) == 0 &&
         shell_dep_graph_validate(&graph).valid);

  /* Static arithmetic is active in an unquoted heredoc without creating a
   * data-flow edge. Dynamic arithmetic retains the library-wide unsupported
   * semantic classification and fails closed. */
  ASSERT(parse("cat <<EOF\n$((1 + 2))\nEOF", &graph) == SHELL_DEP_OK);
  ASSERT(count_type(&graph, SHELL_NODE_CMD) == 1 &&
         count_edge_type(&graph, SHELL_EDGE_SUBST) == 0 &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("cat <<EOF\n$((1 + $(id)))\nEOF", &graph) == SHELL_DEP_EPARSE);
  ASSERT(graph.status == SHELL_DEP_STATUS_ERROR && graph.node_count == 0 &&
         graph.edge_count == 0);

  ASSERT(parse("cat <<EOF\n$((1 + 2)\nEOF", &graph) == SHELL_DEP_EPARSE);
  ASSERT(graph.status == SHELL_DEP_STATUS_ERROR && graph.node_count == 0 &&
         graph.edge_count == 0);

  /* Empty substitutions are syntactically valid and contribute no producer;
   * scanning must continue to a following live substitution. A
   * backslash-newline is likewise one escaped heredoc byte rather than an
   * expansion boundary. */
  ASSERT(parse("cat <<EOF\n$()$(id)\\\n$(pwd)\nEOF", &graph) == SHELL_DEP_OK);
  ASSERT(count_type(&graph, SHELL_NODE_CMD) == 3 &&
         count_edge_type(&graph, SHELL_EDGE_SUBST) == 2 &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("cat <<EOF\n`id\nEOF", &graph) == SHELL_DEP_EPARSE);
  ASSERT(graph.status == SHELL_DEP_STATUS_ERROR && graph.node_count == 0 &&
         graph.edge_count == 0);

  /* Heredocs are read in lexical order even when a later input redirect
   * replaces fd 0. The second document's substitution inherits the first
   * document as stdin; the final document alone feeds the outer command. */
  ASSERT(parse("cat <<A <<-B\n$(id)\nA\n\t$(pwd)\n\tB\n", &graph) ==
         SHELL_DEP_OK);
  ASSERT(count_type(&graph, SHELL_NODE_CMD) == 3 &&
         count_doc_kind(&graph, SHELL_DOC_HEREDOC) == 2 &&
         count_edge_type(&graph, SHELL_EDGE_SUBST) == 2 &&
         count_edge_type(&graph, SHELL_EDGE_READ) == 2);
  uint32_t transient_count = 0;
  uint32_t strip_tabs_count = 0;
  for (uint32_t node = 0; node < graph.node_count; node++) {
    if (graph.nodes[node].type != SHELL_NODE_DOC ||
        graph.nodes[node].doc.kind != SHELL_DOC_HEREDOC)
      continue;
    transient_count +=
        (graph.nodes[node].doc.flags & SHELL_DEP_DOC_FLAG_TRANSIENT) != 0;
    strip_tabs_count += (graph.nodes[node].doc.flags &
                         SHELL_DEP_DOC_FLAG_HEREDOC_STRIP_TABS) != 0;
  }
  ASSERT(transient_count == 0 && strip_tabs_count == 1 &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("cat <<EOF\n$(</tmp/heredoc-input)\nEOF", &graph) ==
         SHELL_DEP_OK);
  ASSERT(count_type(&graph, SHELL_NODE_CMD) == 1 &&
         count_doc_kind(&graph, SHELL_DOC_FILE) == 1 &&
         count_edge_type(&graph, SHELL_EDGE_SUBST) == 1);
  bool file_to_document = false;
  for (uint32_t edge = 0; edge < graph.edge_count; edge++) {
    const shell_dep_edge_t *item = &graph.edges[edge];
    if (!internal_relation(&graph, item))
      continue;
    file_to_document = file_to_document ||
                       (item->type == SHELL_EDGE_SUBST &&
                        graph.nodes[item->from].type == SHELL_NODE_DOC &&
                        graph.nodes[item->from].doc.kind == SHELL_DOC_FILE &&
                        graph.nodes[item->to].doc.kind == SHELL_DOC_HEREDOC &&
                        item->source_fd == SHELL_DEP_FD_NONE &&
                        item->target_fd == SHELL_DEP_FD_NONE);
  }
  ASSERT(file_to_document && shell_dep_graph_validate(&graph).valid);

  /* Multiple producers have no false direct relation.  Their stdout first
   * converges at an explicit endpoint, which is the sole document source. */
  ASSERT(parse("cat <<EOF\n$(printf one; printf two)\nEOF", &graph) ==
         SHELL_DEP_OK);
  ASSERT(count_type(&graph, SHELL_NODE_CMD) == 3 &&
         count_type(&graph, SHELL_NODE_ENDPOINT) == 1 &&
         count_edge_type(&graph, SHELL_EDGE_SUBST) == 1);
  int endpoint = find_endpoint(&graph);
  document = -1;
  for (uint32_t node = 0; node < graph.node_count; node++)
    if (graph.nodes[node].type == SHELL_NODE_DOC &&
        graph.nodes[node].doc.kind == SHELL_DOC_HEREDOC)
      document = (int)node;
  ASSERT(endpoint >= 0 && document >= 0 &&
         has_edge(&graph, SHELL_EDGE_SUBST, (uint32_t)endpoint,
                  (uint32_t)document) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("cat <<EOF\n$( { sleep 2; printf q; } | ./clock )\nEOF",
               &graph) == SHELL_DEP_OK);
  ASSERT(count_type(&graph, SHELL_NODE_CMD) == 4 &&
         count_type(&graph, SHELL_NODE_GROUP) == 1 &&
         count_edge_type(&graph, SHELL_EDGE_SUBST) == 1 &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("cat <<EOF\n$(id\nEOF", &graph) == SHELL_DEP_EPARSE);
  ASSERT(graph.status == SHELL_DEP_STATUS_ERROR && graph.node_count == 0 &&
         graph.edge_count == 0);
  pass_count++;
}

TEST(composite_process_substitution_redirects) {
  static const struct {
    const char *command;
    unsigned commands;
    unsigned substitutions;
  } cases[] = {
      {"cat < prefix<(echo)", 2, 0},
      {"cat > >(echo)suffix", 2, 0},
      {"cat >> prefix>(echo)", 2, 0},
      {"cat <> <(echo)suffix", 2, 0},
      {"cat &> prefix>(echo)", 2, 0},
      {"cat &>> >(echo)suffix", 2, 0},
      {"cat < <(echo)<(printf)", 3, 0},
      {"{ cat; } < prefix<(echo)", 2, 0},
      {"{ cat; } > >(echo)suffix", 2, 0},
      {"{ cat; } <> <(echo)suffix", 2, 0},
      {"echo $(<prefix<(printf))", 2, 1},
      {"echo $(< <(printf)suffix)", 2, 1},
      {"cat < prefix<(echo)$(printf path)", 3, 1},
      {"cat 3> >(echo)suffix 3>&-", 2, 0},
      {"{ cat; } > >(echo)suffix |& cat", 3, 0},
      {"cat >| >(echo)suffix", 2, 0},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_dep_graph_t graph = {0};
    ASSERT(parse(cases[i].command, &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    ASSERT(count_type(&graph, SHELL_NODE_CMD) == cases[i].commands);
    ASSERT(count_edge_type(&graph, SHELL_EDGE_SUBST) == cases[i].substitutions);
    bool dynamic_file = false;
    uint32_t document = UINT32_MAX;
    for (uint32_t n = 0; n < graph.node_count; n++)
      if (graph.nodes[n].type == SHELL_NODE_DOC &&
          graph.nodes[n].doc.kind == SHELL_DOC_FILE &&
          (graph.nodes[n].doc.flags & SHELL_DEP_DOC_FLAG_DYNAMIC_NAME)) {
        dynamic_file = true;
        document = n;
      }
    ASSERT(dynamic_file);
    for (uint32_t e = 0; e < graph.edge_count; e++)
      if (graph.edges[e].type == SHELL_EDGE_SUBST)
        ASSERT(graph.edges[e].flags != SHELL_DEP_EDGE_FLAG_NONE);
    if (i == 0 || i == 1) {
      int owner = find_nth_cmd(&graph, 0);
      ASSERT(owner >= 0);
      ASSERT(has_edge(&graph, i == 0 ? SHELL_EDGE_READ : SHELL_EDGE_WRITE,
                      i == 0 ? document : (uint32_t)owner,
                      i == 0 ? (uint32_t)owner : document));
      ASSERT_STRN_EQ(graph.nodes[document].doc.path,
                     graph.nodes[document].doc.path_len,
                     i == 0 ? "prefix<(echo)" : ">(echo)suffix");
    }
  }
  shell_dep_graph_t limited = {0};
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.max_nodes = 2;
  const char *input = "cat < prefix<(echo)";
  ASSERT(shell_dep_graph_parse(input, strlen(input), ".", &limits, &limited) ==
         SHELL_DEP_ETRUNC);
  ASSERT(shell_dep_graph_validate(&limited).valid);
  char nested[1024] = "cat";
  for (unsigned depth = 0; depth < 17; depth++) {
    char next[sizeof(nested)];
    int length = snprintf(next, sizeof(next), "cat < prefix<(%s)", nested);
    ASSERT(length > 0 && (size_t)length < sizeof(next));
    memcpy(nested, next, (size_t)length + 1);
    shell_dep_error_t status = parse(nested, &limited);
    ASSERT(status == (depth < 16 ? SHELL_DEP_OK : SHELL_DEP_EPARSE));
    if (depth < 16)
      ASSERT(shell_dep_graph_validate(&limited).valid);
    else
      ASSERT(limited.node_count == 0 && limited.edge_count == 0 &&
             limited.cwd_buf.len == 0);
  }
  pass_count++;
}

TEST(process_substitution_stream_topology) {
  shell_dep_graph_t graph;

  /* A process substitution used as an argument is not an fd-0 redirect. The
   * producer relation is dynamic, but its target descriptor stays unspecified
   * because the receiving program decides whether it opens that path. */
  ASSERT(parse("cat <(printf config)", &graph) == SHELL_DEP_OK);
  int consumer = find_nth_cmd(&graph, 0);
  int producer = find_nth_cmd(&graph, 1);
  ASSERT(consumer >= 0 && producer >= 0 &&
         count_type(&graph, SHELL_NODE_ENDPOINT) == 0 &&
         has_edge_fds(&graph, SHELL_EDGE_SUBST, (uint32_t)producer,
                      (uint32_t)consumer, 1, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);

  /* `>(consumer)` as an argument similarly supplies a path, but the shell
   * cannot claim that the outer program writes any descriptor to it. Retain
   * the nested command without a fabricated dynamic I/O edge. */
  ASSERT(parse("printf >(sh)", &graph) == SHELL_DEP_OK);
  consumer = find_nth_cmd(&graph, 0);
  producer = find_nth_cmd(&graph, 1);
  ASSERT(consumer >= 0 && producer >= 0 &&
         count_type(&graph, SHELL_NODE_ENDPOINT) == 0 &&
         count_edge_type(&graph, SHELL_EDGE_SUBST) == 0 &&
         shell_dep_graph_validate(&graph).valid);

  /* Only GROUP edges define structural membership. The nested brace group is
   * an independently parsed word substitution even though its source lies
   * inside the outer group's byte range. Its stdout is already consumed by
   * the enclosing echo and must not be added as a second outer producer. */
  ASSERT(parse("echo $({ echo $({ printf nested; }); })", &graph) ==
         SHELL_DEP_OK);
  int outer_consumer = find_nth_cmd(&graph, 0);
  consumer = find_nth_cmd(&graph, 1);
  ASSERT(outer_consumer >= 0 && consumer >= 0 &&
         count_type(&graph, SHELL_NODE_GROUP) == 2 &&
         count_type(&graph, SHELL_NODE_ENDPOINT) == 0 &&
         count_edge_type(&graph, SHELL_EDGE_WRITE) == 0 &&
         count_edge_type(&graph, SHELL_EDGE_SUBST) == 2 &&
         shell_dep_graph_validate(&graph).valid);
  bool outer_group_stream = false;
  bool nested_group_stream = false;
  for (uint32_t edge = 0; edge < graph.edge_count; edge++) {
    const shell_dep_edge_t *current = &graph.edges[edge];
    if (!internal_relation(&graph, current))
      continue;
    if (current->type != SHELL_EDGE_SUBST || current->source_fd != 1 ||
        current->target_fd != SHELL_DEP_FD_NONE ||
        graph.nodes[current->from].type != SHELL_NODE_GROUP)
      continue;
    outer_group_stream =
        outer_group_stream || current->to == (uint32_t)outer_consumer;
    nested_group_stream =
        nested_group_stream || current->to == (uint32_t)consumer;
  }
  ASSERT(outer_group_stream && nested_group_stream);

  /* `< <(...)` redirects the receiving command's stdin from the nested
   * producer. The producer's bytes are dynamic input; whether `sh` treats
   * them as source is deliberately outside the shell grammar. */
  ASSERT(parse("sh < <(printf 'printf nested\\n')", &graph) == SHELL_DEP_OK);
  consumer = find_nth_cmd(&graph, 0);
  producer = find_nth_cmd(&graph, 1);
  ASSERT(consumer >= 0 && producer >= 0 &&
         count_type(&graph, SHELL_NODE_ENDPOINT) == 0 &&
         count_edge_type(&graph, SHELL_EDGE_SUBST) == 1 &&
         has_edge_fds(&graph, SHELL_EDGE_SUBST, (uint32_t)producer,
                      (uint32_t)consumer, 1, 0) &&
         shell_dep_graph_validate(&graph).valid);

  /* `> >(...)` routes the writer's chosen descriptor through a collector to
   * the nested consumer's stdin. Keep the collector instead of fabricating a
   * direct command edge: it represents the distinct redirection endpoint. */
  ASSERT(parse("cat log > >(sh)", &graph) == SHELL_DEP_OK);
  int writer = find_nth_cmd(&graph, 0);
  consumer = find_nth_cmd(&graph, 1);
  int endpoint = find_endpoint(&graph);
  int group = -1;
  ASSERT(writer >= 0 && consumer >= 0 && endpoint >= 0 &&
         count_doc_kind(&graph, SHELL_DOC_FILE) == 0 &&
         count_edge_type(&graph, SHELL_EDGE_SUBST) == 1 &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)writer,
                      (uint32_t)endpoint, 1, SHELL_DEP_FD_NONE) &&
         has_edge_fds(&graph, SHELL_EDGE_SUBST, (uint32_t)endpoint,
                      (uint32_t)consumer, SHELL_DEP_FD_NONE, 0) &&
         shell_dep_graph_validate(&graph).valid);

  /* Append-mode process substitutions use the same descriptor route as
   * output substitutions. `>>` must not leave an APPEND edge to a fake file
   * named `>(sh)`. */
  ASSERT(parse("cat log 2>> >(sh)", &graph) == SHELL_DEP_OK);
  writer = find_nth_cmd(&graph, 0);
  consumer = find_nth_cmd(&graph, 1);
  endpoint = find_endpoint(&graph);
  ASSERT(writer >= 0 && consumer >= 0 && endpoint >= 0 &&
         count_doc_kind(&graph, SHELL_DOC_FILE) == 0 &&
         count_edge_type(&graph, SHELL_EDGE_APPEND) == 0 &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)writer,
                      (uint32_t)endpoint, 2, SHELL_DEP_FD_NONE) &&
         has_edge_fds(&graph, SHELL_EDGE_SUBST, (uint32_t)endpoint,
                      (uint32_t)consumer, SHELL_DEP_FD_NONE, 0) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("cat log &> >(sh)", &graph) == SHELL_DEP_OK);
  bool stdout_to_endpoint = false;
  bool stderr_to_endpoint = false;
  for (uint32_t i = 0; i < graph.edge_count; i++) {
    const shell_dep_edge_t *edge = &graph.edges[i];
    if (!internal_relation(&graph, edge))
      continue;
    if (edge->type != SHELL_EDGE_WRITE ||
        graph.nodes[edge->to].type != SHELL_NODE_ENDPOINT)
      continue;
    stdout_to_endpoint = stdout_to_endpoint || edge->source_fd == 1;
    stderr_to_endpoint = stderr_to_endpoint || edge->source_fd == 2;
  }
  ASSERT(stdout_to_endpoint && stderr_to_endpoint);
  ASSERT(shell_dep_graph_validate(&graph).valid);

  /* A combined process-output redirect still creates independent fd routes.
   * Later redirects replace only the descriptor they name; retaining the
   * initial stdout collector edge here would falsely duplicate `log` into
   * the nested shell. */
  ASSERT(parse("cat log &> >(sh) >out", &graph) == SHELL_DEP_OK);
  writer = find_nth_cmd(&graph, 0);
  endpoint = find_endpoint(&graph);
  int out_file = find_file_doc(&graph, "out");
  ASSERT(writer >= 0 && endpoint >= 0 && out_file >= 0 &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)writer,
                      (uint32_t)out_file, 1, SHELL_DEP_FD_NONE) &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)writer,
                      (uint32_t)endpoint, 2, SHELL_DEP_FD_NONE) &&
         !has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)writer,
                       (uint32_t)endpoint, 1, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("cat log &>> >(sh) 2>>err", &graph) == SHELL_DEP_OK);
  writer = find_nth_cmd(&graph, 0);
  endpoint = find_endpoint(&graph);
  int err_file = find_file_doc(&graph, "err");
  ASSERT(writer >= 0 && endpoint >= 0 && err_file >= 0 &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)writer,
                      (uint32_t)endpoint, 1, SHELL_DEP_FD_NONE) &&
         has_edge_fds(&graph, SHELL_EDGE_APPEND, (uint32_t)writer,
                      (uint32_t)err_file, 2, SHELL_DEP_FD_NONE) &&
         /* The later stderr open can fail into the existing substitution. */
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)writer,
                      (uint32_t)endpoint, 2, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("cat log >& >(sh) 2>&-", &graph) == SHELL_DEP_OK);
  writer = find_nth_cmd(&graph, 0);
  endpoint = find_endpoint(&graph);
  ASSERT(writer >= 0 && endpoint >= 0 &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)writer,
                      (uint32_t)endpoint, 1, SHELL_DEP_FD_NONE) &&
         !has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)writer,
                       (uint32_t)endpoint, 2, SHELL_DEP_FD_NONE) &&
         has_edge_fds(&graph, SHELL_EDGE_FD_CLOSE, (uint32_t)writer,
                      (uint32_t)writer, 2, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("cat log &> >(sh) >out 2>&1", &graph) == SHELL_DEP_OK);
  writer = find_nth_cmd(&graph, 0);
  out_file = find_file_doc(&graph, "out");
  bool stale_collector_route = false;
  for (uint32_t i = 0; i < graph.edge_count; i++) {
    const shell_dep_edge_t *edge = &graph.edges[i];
    if (!internal_relation(&graph, edge))
      continue;
    stale_collector_route =
        stale_collector_route ||
        (edge->type == SHELL_EDGE_WRITE && edge->from == (uint32_t)writer &&
         graph.nodes[edge->to].type == SHELL_NODE_ENDPOINT &&
         edge->source_fd == 1);
  }
  ASSERT(writer >= 0 && out_file >= 0 &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)writer,
                      (uint32_t)out_file, 1, SHELL_DEP_FD_NONE) &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)writer,
                      (uint32_t)out_file, 2, SHELL_DEP_FD_NONE) &&
         /* stdout is replaced; setup failure still emits stderr to the
          * existing collector before reaching the later 2>&1. */
         !stale_collector_route && shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("{ cat log; } &> >(sh) >out", &graph) == SHELL_DEP_OK);
  group = find_group(&graph, SHELL_GROUP_BRACE, UINT32_MAX);
  endpoint = find_endpoint(&graph);
  out_file = find_file_doc(&graph, "out");
  ASSERT(group >= 0 && endpoint >= 0 && out_file >= 0 &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)group,
                      (uint32_t)out_file, 1, SHELL_DEP_FD_NONE) &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)group,
                      (uint32_t)endpoint, 2, SHELL_DEP_FD_NONE) &&
         !has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)group,
                       (uint32_t)endpoint, 1, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);

  /* Combined output process substitutions need both descriptor edges. A
   * one-edge-short graph must report truncation rather than retaining only
   * stdout and appearing complete. */
  shell_dep_graph_t combined_complete = {0};
  ASSERT(shell_dep_graph_parse("cat log &> >(sh)", strlen("cat log &> >(sh)"),
                               ".", NULL, &combined_complete) == SHELL_DEP_OK);
  shell_dep_limits_t combined_limits = SHELL_DEP_LIMITS_DEFAULT;
  ASSERT(combined_complete.edge_count > 0);
  combined_limits.max_edges = combined_complete.edge_count - 1;
  shell_dep_graph_t combined_limited = {0};
  ASSERT(shell_dep_graph_parse("cat log &> >(sh)", strlen("cat log &> >(sh)"),
                               ".", &combined_limits,
                               &combined_limited) == SHELL_DEP_ETRUNC);
  ASSERT(combined_limited.status & SHELL_DEP_STATUS_TRUNCATED);
  ASSERT(combined_limited.edge_count <= combined_limits.max_edges);
  ASSERT(shell_dep_graph_validate(&combined_limited).valid);

  ASSERT(parse("{ printf payload; } 3>> >(cat)", &graph) == SHELL_DEP_OK);
  group = find_group(&graph, SHELL_GROUP_BRACE, UINT32_MAX);
  endpoint = find_endpoint(&graph);
  consumer = find_cmd_tokens(&graph, "cat", NULL);
  ASSERT(group >= 0 && endpoint >= 0 && consumer >= 0 &&
         count_doc_kind(&graph, SHELL_DOC_FILE) == 0 &&
         count_edge_type(&graph, SHELL_EDGE_APPEND) == 0 &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)group,
                      (uint32_t)endpoint, 3, SHELL_DEP_FD_NONE) &&
         has_edge_fds(&graph, SHELL_EDGE_SUBST, (uint32_t)endpoint,
                      (uint32_t)consumer, SHELL_DEP_FD_NONE, 0) &&
         shell_dep_graph_validate(&graph).valid);

  /* A nested compound consumer remains an explicit group boundary. The
   * collector feeds that boundary; it must not fabricate an endpoint-to-sh
   * edge simply because `sh` is the group's only current member. */
  ASSERT(parse("printf payload > >({ sh; })", &graph) == SHELL_DEP_OK);
  writer = find_nth_cmd(&graph, 0);
  consumer = find_nth_cmd(&graph, 1);
  endpoint = find_endpoint(&graph);
  group = find_group(&graph, SHELL_GROUP_BRACE, UINT32_MAX);
  ASSERT(writer >= 0 && consumer >= 0 && endpoint >= 0 && group >= 0 &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)writer,
                      (uint32_t)endpoint, 1, SHELL_DEP_FD_NONE) &&
         has_edge_fds(&graph, SHELL_EDGE_SUBST, (uint32_t)endpoint,
                      (uint32_t)group, SHELL_DEP_FD_NONE, 0) &&
         !has_edge(&graph, SHELL_EDGE_SUBST, (uint32_t)endpoint,
                   (uint32_t)consumer) &&
         shell_dep_graph_validate(&graph).valid);

  /* Cross-direction opens install a shared pipe with two readers or writers,
   * not a transfer between those peers. Do not invert that relation
   * or manufacture a file named after the process-substitution spelling. */
  ASSERT(parse("cat < >(sh)", &graph) == SHELL_DEP_OK);
  consumer = find_nth_cmd(&graph, 0);
  producer = find_nth_cmd(&graph, 1);
  endpoint = find_endpoint(&graph);
  ASSERT(consumer >= 0 && producer >= 0 &&
         count_type(&graph, SHELL_NODE_ENDPOINT) == 1 &&
         count_doc_kind(&graph, SHELL_DOC_FILE) == 0 &&
         count_edge_type(&graph, SHELL_EDGE_SUBST) == 2 &&
         has_edge_fds(&graph, SHELL_EDGE_SUBST, (uint32_t)endpoint,
                      (uint32_t)consumer, SHELL_DEP_FD_NONE, 0) &&
         has_edge_fds(&graph, SHELL_EDGE_SUBST, (uint32_t)endpoint,
                      (uint32_t)producer, SHELL_DEP_FD_NONE, 0) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("cat > <(printf input)", &graph) == SHELL_DEP_OK);
  consumer = find_nth_cmd(&graph, 0);
  producer = find_nth_cmd(&graph, 1);
  endpoint = find_endpoint(&graph);
  ASSERT(consumer >= 0 && producer >= 0 &&
         count_type(&graph, SHELL_NODE_ENDPOINT) == 1 &&
         count_doc_kind(&graph, SHELL_DOC_FILE) == 0 &&
         count_edge_type(&graph, SHELL_EDGE_SUBST) == 0 &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)consumer,
                      (uint32_t)endpoint, 1, SHELL_DEP_FD_NONE) &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)producer,
                      (uint32_t)endpoint, 1, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);

  /* A redirect need not be separated from its process-substitution operand.
   * `><(` is a compact cross-direction spelling, not the `<>` read/write
   * operator, and therefore creates no fabricated stream. */
  ASSERT(parse("cat><(printf input)", &graph) == SHELL_DEP_OK);
  consumer = find_nth_cmd(&graph, 0);
  producer = find_nth_cmd(&graph, 1);
  ASSERT(consumer >= 0 && producer >= 0 &&
         count_type(&graph, SHELL_NODE_ENDPOINT) == 1 &&
         count_doc_kind(&graph, SHELL_DOC_FILE) == 0 &&
         count_edge_type(&graph, SHELL_EDGE_SUBST) == 0 &&
         shell_dep_graph_validate(&graph).valid);

  /* `<>` has distinct input and output semantics. With an input process
   * substitution it has a real dynamic input route; with an output process
   * substitution its write side feeds the nested consumer. Neither form
   * manufactures the unknown opposite direction. */
  ASSERT(parse("cat <> <(printf input)", &graph) == SHELL_DEP_OK);
  consumer = find_nth_cmd(&graph, 0);
  producer = find_nth_cmd(&graph, 1);
  endpoint = find_endpoint(&graph);
  ASSERT(consumer >= 0 && producer >= 0 &&
         count_type(&graph, SHELL_NODE_ENDPOINT) == 1 &&
         count_doc_kind(&graph, SHELL_DOC_FILE) == 0 &&
         count_edge_type(&graph, SHELL_EDGE_SUBST) == 1 &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)producer,
                      (uint32_t)endpoint, 1, SHELL_DEP_FD_NONE) &&
         has_edge_fds(&graph, SHELL_EDGE_SUBST, (uint32_t)endpoint,
                      (uint32_t)consumer, SHELL_DEP_FD_NONE, 0) &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)consumer,
                      (uint32_t)endpoint, 0, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("cat <> >(sh)", &graph) == SHELL_DEP_OK);
  consumer = find_nth_cmd(&graph, 0);
  producer = find_nth_cmd(&graph, 1);
  endpoint = find_endpoint(&graph);
  ASSERT(consumer >= 0 && producer >= 0 && endpoint >= 0 &&
         count_type(&graph, SHELL_NODE_ENDPOINT) == 1 &&
         count_doc_kind(&graph, SHELL_DOC_FILE) == 0 &&
         count_edge_type(&graph, SHELL_EDGE_SUBST) == 2 &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)consumer,
                      (uint32_t)endpoint, 0, SHELL_DEP_FD_NONE) &&
         has_edge_fds(&graph, SHELL_EDGE_SUBST, (uint32_t)endpoint,
                      (uint32_t)producer, SHELL_DEP_FD_NONE, 0) &&
         shell_dep_graph_validate(&graph).valid);

  /* The graph preserves an explicitly selected descriptor even though the
   * outer command may or may not write it at runtime. */
  ASSERT(parse("cat 3<> >(sh)", &graph) == SHELL_DEP_OK);
  consumer = find_nth_cmd(&graph, 0);
  producer = find_nth_cmd(&graph, 1);
  endpoint = find_endpoint(&graph);
  ASSERT(consumer >= 0 && producer >= 0 && endpoint >= 0 &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)consumer,
                      (uint32_t)endpoint, 3, SHELL_DEP_FD_NONE) &&
         has_edge_fds(&graph, SHELL_EDGE_SUBST, (uint32_t)endpoint,
                      (uint32_t)producer, SHELL_DEP_FD_NONE, 0) &&
         shell_dep_graph_validate(&graph).valid);

  /* Source-order routing can replace an output process substitution. The
   * nested command still exists, but an endpoint that receives no outer data
   * must not retain a stale SUBST edge or make the graph invalid. */
  ASSERT(parse("cat log > >(sh) > /tmp/final.out", &graph) == SHELL_DEP_OK);
  writer = find_nth_cmd(&graph, 0);
  consumer = find_nth_cmd(&graph, 1);
  bool final_file_write = false;
  for (uint32_t edge = 0; edge < graph.edge_count; edge++) {
    const shell_dep_edge_t *current = &graph.edges[edge];
    if (!internal_relation(&graph, current))
      continue;
    final_file_write =
        final_file_write ||
        (current->type == SHELL_EDGE_WRITE &&
         current->from == (uint32_t)writer && current->source_fd == 1 &&
         graph.nodes[current->to].type == SHELL_NODE_DOC &&
         graph.nodes[current->to].doc.kind == SHELL_DOC_FILE);
  }
  ASSERT(writer >= 0 && consumer >= 0 && final_file_write &&
         count_type(&graph, SHELL_NODE_ENDPOINT) == 0 &&
         count_edge_type(&graph, SHELL_EDGE_SUBST) == 0 &&
         count_doc_kind(&graph, SHELL_DOC_FILE) == 1 &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("cat log <> >(sh) 0> /tmp/final.out", &graph) == SHELL_DEP_OK);
  writer = find_nth_cmd(&graph, 0);
  consumer = find_nth_cmd(&graph, 1);
  final_file_write = false;
  for (uint32_t edge = 0; edge < graph.edge_count; edge++) {
    const shell_dep_edge_t *current = &graph.edges[edge];
    if (!internal_relation(&graph, current))
      continue;
    final_file_write =
        final_file_write ||
        (current->type == SHELL_EDGE_WRITE &&
         current->from == (uint32_t)writer && current->source_fd == 0 &&
         graph.nodes[current->to].type == SHELL_NODE_DOC &&
         graph.nodes[current->to].doc.kind == SHELL_DOC_FILE);
  }
  ASSERT(writer >= 0 && consumer >= 0 && final_file_write &&
         count_type(&graph, SHELL_NODE_ENDPOINT) == 1 &&
         count_edge_type(&graph, SHELL_EDGE_SUBST) == 1 &&
         !has_edge(&graph, SHELL_EDGE_WRITE, (uint32_t)writer,
                   (uint32_t)find_endpoint(&graph)) &&
         count_doc_kind(&graph, SHELL_DOC_FILE) == 1 &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("cat log > >(sh) 1>&-", &graph) == SHELL_DEP_OK);
  writer = find_nth_cmd(&graph, 0);
  consumer = find_nth_cmd(&graph, 1);
  ASSERT(writer >= 0 && consumer >= 0 &&
         count_type(&graph, SHELL_NODE_ENDPOINT) == 0 &&
         count_edge_type(&graph, SHELL_EDGE_SUBST) == 0 &&
         count_doc_kind(&graph, SHELL_DOC_FILE) == 0 &&
         shell_dep_graph_validate(&graph).valid);

  /* The same source-order replacement applies to a group-owned descriptor. */
  ASSERT(parse("{ printf payload; } > >(sh) > /tmp/final.out", &graph) ==
         SHELL_DEP_OK);
  group = find_group(&graph, SHELL_GROUP_BRACE, UINT32_MAX);
  consumer = find_nth_cmd(&graph, 1);
  final_file_write = false;
  for (uint32_t edge = 0; edge < graph.edge_count; edge++) {
    const shell_dep_edge_t *current = &graph.edges[edge];
    if (!internal_relation(&graph, current))
      continue;
    final_file_write =
        final_file_write ||
        (current->type == SHELL_EDGE_WRITE &&
         current->from == (uint32_t)group && current->source_fd == 1 &&
         graph.nodes[current->to].type == SHELL_NODE_DOC &&
         graph.nodes[current->to].doc.kind == SHELL_DOC_FILE);
  }
  ASSERT(group >= 0 && consumer >= 0 && final_file_write &&
         count_type(&graph, SHELL_NODE_ENDPOINT) == 0 &&
         count_edge_type(&graph, SHELL_EDGE_SUBST) == 0 &&
         shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

/* Recursive descriptor imports retain child-node indices until the parent
 * graph is assembled. Pruning an overridden process-output collector must
 * remap those indices before a later child redirect materializes its route. */
TEST(recursive_fd_import_final_routes) {
  static const struct {
    const char *source;
    const char *command;
    const char *argument;
    const char *path;
    shell_dep_edge_type_t type;
    uint32_t fd;
    bool present;
  } cases[] = {
      {"exec 0<input; echo \"$(cat)\"", "cat", NULL, "input", SHELL_EDGE_READ,
       0, true},
      {"exec 2>errors; echo \"$(child)\"", "child", NULL, "errors",
       SHELL_EDGE_WRITE, 2, true},
      {"exec 3>old; echo \"$(printf child >&3 >new)\"", "printf", "child",
       "old", SHELL_EDGE_WRITE, 1, false},
      {"exec 3>old; echo \"$(printf child >&3 1>&-)\"", "printf", "child",
       "old", SHELL_EDGE_WRITE, 1, false},
      {"exec 3<input; echo \"$(cat <&3 <new)\"", "cat", NULL, "input",
       SHELL_EDGE_READ, 0, false},
      {"exec 3>old; echo \"$(exec 1>&3; printf child)\"", "printf", "child",
       "old", SHELL_EDGE_WRITE, 1, true},
      {"exec 3<input; echo \"$(exec 0<&3; cat)\"", "cat", NULL, "input",
       SHELL_EDGE_READ, 0, true},
      {"exec {fd}<>both; echo \"$(exec 0<&$fd 1>&$fd; child)\"", "child", NULL,
       "both", SHELL_EDGE_READ, 0, true},
      {"exec {fd}<>both; echo \"$(exec 0<&$fd 1>&$fd; child)\"", "child", NULL,
       "both", SHELL_EDGE_WRITE, 1, true},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_dep_graph_t graph = {0};
    ASSERT(parse(cases[i].source, &graph) == SHELL_DEP_OK);
    int command = find_cmd_tokens(&graph, cases[i].command, cases[i].argument);
    int document = find_file_doc(&graph, cases[i].path);
    ASSERT(command >= 0 && document >= 0);
    bool present =
        cases[i].type == SHELL_EDGE_READ
            ? has_edge_fds(&graph, cases[i].type, (uint32_t)document,
                           (uint32_t)command, SHELL_DEP_FD_NONE, cases[i].fd)
            : has_edge_fds(&graph, cases[i].type, (uint32_t)command,
                           (uint32_t)document, cases[i].fd, SHELL_DEP_FD_NONE);
    if (present != cases[i].present)
      printf("\n    import final-route case: %s\n", cases[i].source);
    ASSERT(present == cases[i].present &&
           shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(pipeline_group_scope_state) {
  static const char *const timed_sources[] = {
      "printf x | { exec 2>err && time true; }",
      "printf x |& { exec 2>err && time true; }",
      "printf x |\\\n{ exec 2>err && time true; }",
      "printf x |\n# next stage\n{ exec 2>err && time true; }",
      "printf x | { { exec 2>err; } && time true; }",
      "printf x | { exec 2>err && echo \"$(time true)\"; }",
      "printf x | { exec {fd}>err && exec 2>&$fd && time true; }",
      "printf x | { exec 2>err && time true; } | cat",
      "printf x |& { exec 2>err && time true; } |& cat",
      "{ exec 2>err && time true; } | cat",
      "printf x | { exec 2>err && time true; } &",
      "printf x | { exec 2>err && time true; } <<EOF\nbody\nEOF\n",
      "printf x | { <<EOF; exec 2>err && time true; }\nbody\nEOF\n",
  };
  for (size_t i = 0; i < sizeof(timed_sources) / sizeof(timed_sources[0]);
       i++) {
    shell_dep_graph_t graph;
    shell_dep_error_t status = parse(timed_sources[i], &graph);
    if (status != SHELL_DEP_OK)
      printf("\n    pipeline scope: %s status=%d\n", timed_sources[i], status);
    ASSERT(status == SHELL_DEP_OK && shell_dep_graph_validate(&graph).valid);
    int timer = find_time(&graph), document = find_file_doc(&graph, "err");
    ASSERT(timer >= 0 && document >= 0);
    ASSERT(graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_GRAPH);
    ASSERT(has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                        (uint32_t)document, 2, SHELL_DEP_FD_NONE));
  }

  static const char *const alias_sources[] = {
      "printf x | { exec 3<&0 && echo \"$(cat <&3)\"; }",
      "printf x | { exec 3<&0 && exec <input && echo \"$(cat <&3)\"; }",
      "printf x | { exec {fd}<&0 && echo \"$(cat <&$fd)\"; }",
      "printf x |& { exec {fd}<&0 && echo \"$(cat <&$fd)\"; }",
      "printf x | { { exec 3<&0; }; echo \"$(cat <&3)\"; }",
  };
  for (size_t i = 0; i < sizeof(alias_sources) / sizeof(alias_sources[0]);
       i++) {
    shell_dep_graph_t graph;
    ASSERT(parse(alias_sources[i], &graph) == SHELL_DEP_OK);
    int producer = find_cmd_tokens(&graph, "printf", "x");
    int consumer = find_cmd_tokens(&graph, "cat", NULL);
    ASSERT(producer >= 0 && consumer >= 0);
    ASSERT(has_edge_fds(&graph, SHELL_EDGE_PIPE, (uint32_t)producer,
                        (uint32_t)consumer, 1, 0));
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }

  static const char *const cwd_sources[] = {
      "printf x | { cd /tmp; echo inside; }; echo outside",
      "printf x | { true; cd /tmp; echo inside; }; echo outside",
      "printf x | { { cd /tmp; }; echo inside; }; echo outside",
      "printf x |& { cd /tmp; echo inside; }; echo outside",
      "printf x | { cd /tmp; echo inside; } | cat; echo outside",
      "{ cd /tmp; echo inside; } | cat; echo outside",
      "printf x | { cd /tmp; echo inside; } & echo outside",
  };
  for (size_t i = 0; i < sizeof(cwd_sources) / sizeof(cwd_sources[0]); i++) {
    shell_dep_graph_t graph;
    ASSERT(parse_cwd(cwd_sources[i], "/workspace", &graph) == SHELL_DEP_OK);
    int inside = find_cmd_tokens(&graph, "echo", "inside");
    int outside = find_cmd_tokens(&graph, "echo", "outside");
    ASSERT(inside >= 0 && outside >= 0);
    ASSERT_STR_EQ(get_cwd_str(&graph, graph.nodes[inside].cmd.cwd_offset),
                  "/tmp");
    ASSERT_STR_EQ(get_cwd_str(&graph, graph.nodes[outside].cmd.cwd_offset),
                  "/workspace");
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }

  /* Syntactic pipeline membership, not a live PIPE edge, defines isolation.
   * Conversely, an inner pipeline must not isolate its enclosing brace. */
  shell_dep_graph_t graph;
  ASSERT(parse("printf x | { exec {fd}>err && printf value >&$fd; }; "
               "printf later >&$fd",
               &graph) == SHELL_DEP_EPARSE);
  ASSERT(graph.node_count == 0 && graph.edge_count == 0);
  ASSERT(parse_cwd("{ printf x | cat; cd /tmp; }; echo outside", "/workspace",
                   &graph) == SHELL_DEP_OK);
  int outside = find_cmd_tokens(&graph, "echo", "outside");
  ASSERT(outside >= 0);
  ASSERT_STR_EQ(get_cwd_str(&graph, graph.nodes[outside].cmd.cwd_offset),
                "/tmp");
  ASSERT(parse_cwd("printf x | { cd /tmp; } <input; echo outside", "/workspace",
                   &graph) == SHELL_DEP_OK);
  outside = find_cmd_tokens(&graph, "echo", "outside");
  ASSERT(outside >= 0);
  ASSERT_STR_EQ(get_cwd_str(&graph, graph.nodes[outside].cmd.cwd_offset),
                "/workspace");
  pass_count++;
}

TEST(unconnected_process_redirect_replaces_descriptor) {
  static const struct {
    const char *source;
    const char *command;
    const char *argument;
    bool input;
    uint32_t fd;
    bool group;
  } cases[] = {
      {"cat outer <input < <(printf ignored >/dev/null)", "cat", "outer", true,
       0, false},
      {"cat outer <input < <(printf ignored >/dev/null) 3<&0 <&3", "cat",
       "outer", true, 0, false},
      {"cat outer <input < <(printf ignored >/dev/null) <<<\"$(cat nested)\"",
       "cat", "nested", true, 0, false},
      {"exec 0<input && exec 0< <(printf ignored >/dev/null) && cat outer",
       "cat", "outer", true, 0, false},
      {"exec {fd}<input && exec {fd}< <(printf ignored >/dev/null) && cat "
       "outer "
       "<&$fd",
       "cat", "outer", true, 0, false},
      {"{ cat outer; } <input < <(printf ignored >/dev/null)", "cat", "outer",
       true, 0, true},
      {"printf value >out > >(true </dev/null)", "printf", "value", false, 1,
       false},
      {"printf value >out > >(true 0<&-)", "printf", "value", false, 1, false},
      {"printf value >out > >(true </dev/null) 3>&1 >&3", "printf", "value",
       false, 1, false},
      {"printf value >out &> >(true </dev/null)", "printf", "value", false, 1,
       false},
      {"printf value >out &>> >(true </dev/null)", "printf", "value", false, 2,
       false},
      {"exec 1>out && exec 1> >(true </dev/null) && printf value", "printf",
       "value", false, 1, false},
      {"exec {fd}>out && exec {fd}> >(true </dev/null) && printf value >&$fd",
       "printf", "value", false, 1, false},
      {"{ printf value; } >out > >(true </dev/null)", "printf", "value", false,
       1, true},
      {"exec 2>out && exec 2> >(true </dev/null) && time true", NULL, NULL,
       false, 2, false},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_dep_graph_t graph;
    shell_dep_error_t status = parse(cases[i].source, &graph);
    if (status != SHELL_DEP_OK)
      fprintf(stderr, "unconnected redirect parse: %s status=%d\n",
              cases[i].source, status);
    ASSERT(status == SHELL_DEP_OK);
    int owner =
        cases[i].group ? find_group(&graph, SHELL_GROUP_BRACE, UINT32_MAX)
        : cases[i].command
            ? find_cmd_tokens(&graph, cases[i].command, cases[i].argument)
            : find_time(&graph);
    int previous = find_file_doc(&graph, cases[i].input ? "input" : "out");
    bool installed = false;
    for (uint32_t edge = 0; edge < graph.edge_count; edge++) {
      const shell_dep_edge_t *item = &graph.edges[edge];
      if (!internal_relation(&graph, item))
        continue;
      uint32_t endpoint = cases[i].input ? item->from : item->to;
      bool route = cases[i].input ? item->type == SHELL_EDGE_SUBST &&
                                        item->to == (uint32_t)owner &&
                                        item->target_fd == cases[i].fd
                                  : item->type == SHELL_EDGE_WRITE &&
                                        item->from == (uint32_t)owner &&
                                        item->source_fd == cases[i].fd;
      installed |= route && graph.nodes[endpoint].type == SHELL_NODE_ENDPOINT &&
                   graph.nodes[endpoint].endpoint.reserved == 2;
    }
    if (!installed)
      fprintf(stderr, "unconnected redirect: %s\n", cases[i].source);
    ASSERT(owner >= 0 && previous >= 0 && installed);
    ASSERT(cases[i].input
               ? !has_edge_fds(&graph, SHELL_EDGE_READ, (uint32_t)previous,
                               (uint32_t)owner, SHELL_DEP_FD_NONE, cases[i].fd)
               : !has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)owner,
                               (uint32_t)previous, cases[i].fd,
                               SHELL_DEP_FD_NONE));
    shell_dep_graph_validation_t validation = shell_dep_graph_validate(&graph);
    if (!validation.valid) {
      fprintf(stderr, "invalid unconnected route: %s\n", cases[i].source);
      shell_dep_graph_dump(&graph, stderr);
      for (uint32_t error = 0; error < validation.error_count; error++)
        fprintf(stderr, "%s\n", validation.errors[error].msg);
    }
    ASSERT(validation.valid);
  }
  shell_dep_graph_t graph;
  ASSERT(parse("cat < <(printf old) < <(printf ignored >/dev/null)", &graph) ==
         SHELL_DEP_OK);
  int previous = find_cmd_tokens(&graph, "printf", "old");
  int owner = find_cmd_tokens(&graph, "cat", NULL);
  ASSERT(previous >= 0 && owner >= 0 &&
         !has_edge_fds(&graph, SHELL_EDGE_SUBST, (uint32_t)previous,
                       (uint32_t)owner, 1, 0) &&
         shell_dep_graph_validate(&graph).valid);

  /* Both a connected pipe and an unconnected replacement reserve their entire
   * topology before joining. Truncated graphs must never promise a half-route.
   */
  static const char *const bounded[] = {
      "cat <input < <(printf ignored >/dev/null)",
      "printf value >out &> >(true </dev/null)",
      "exec 2>out && exec 2> >(true </dev/null) && time true",
  };
  for (size_t i = 0; i < sizeof(bounded) / sizeof(bounded[0]); i++) {
    shell_dep_graph_t full;
    ASSERT(parse(bounded[i], &full) == SHELL_DEP_OK);
    for (unsigned dimension = 0; dimension < 2; dimension++) {
      uint32_t count = dimension == 0 ? full.node_count : full.edge_count;
      for (uint32_t capacity = 0; capacity <= count; capacity++) {
        shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
        if (dimension == 0)
          limits.max_nodes = capacity;
        else
          limits.max_edges = capacity;
        shell_dep_error_t status = shell_dep_graph_parse(
            bounded[i], strlen(bounded[i]), ".", &limits, &graph);
        ASSERT(status == SHELL_DEP_OK || status == SHELL_DEP_ETRUNC);
        ASSERT(shellsplit_test_depgraph_invariants(
            bounded[i], strlen(bounded[i]), status, &graph, &limits));
      }
    }
  }
  pass_count++;
}

TEST(process_pipe_descriptor_installation) {
  static const struct {
    const char *source;
    const char *old_path;
    bool write;
    uint32_t fd;
    bool group;
    bool timer;
  } cases[] = {
      {"cat outer <input < >(true </dev/null)", "input", false, 0, false,
       false},
      {"printf value >out > <(printf ignored >/dev/null)", "out", true, 1,
       false, false},
      {"printf value >out &> <(printf ignored >/dev/null)", "out", true, 1,
       false, false},
      {"printf value >out &>> <(printf ignored >/dev/null)", "out", true, 2,
       false, false},
      {"exec 0<input && exec 0< >(true </dev/null) && cat outer", "input",
       false, 0, false, false},
      {"exec 1>out && exec 1> <(printf ignored >/dev/null) && printf value",
       "out", true, 1, false, false},
      {"{ cat outer; } <input < >(true </dev/null)", "input", false, 0, true,
       false},
      {"{ printf value; } >out > <(printf ignored >/dev/null)", "out", true, 1,
       true, false},
      {"exec {fd}< >(true </dev/null) && cat outer <&$fd", NULL, false, 0,
       false, false},
      {"exec {fd}> <(printf ignored >/dev/null) && printf value >&$fd", NULL,
       true, 1, false, false},
      {"exec {fd}<> <(printf input) && printf value >&$fd", NULL, true, 1,
       false, false},
      {"exec {fd}<> >(true </dev/null) && cat outer <&$fd", NULL, false, 0,
       false, false},
      {"exec {fd}<> <(printf input) && exec 3>&$fd && exec {fd}>&- && "
       "printf value >&3",
       NULL, true, 1, false, false},
      {"exec 2>out && exec 2> <(printf ignored >/dev/null) && time true", "out",
       true, 2, false, true},
      {"exec {fd}> <(printf ignored >/dev/null) && echo \"$(printf value "
       ">&$fd)\"",
       NULL, true, 1, false, false},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_dep_graph_t graph;
    shell_dep_error_t status = parse(cases[i].source, &graph);
    if (status != SHELL_DEP_OK)
      fprintf(stderr, "process pipe case %zu: status=%d source=%s\n", i, status,
              cases[i].source);
    ASSERT(status == SHELL_DEP_OK && shell_dep_graph_validate(&graph).valid);
    int owner = cases[i].group
                    ? find_group(&graph, SHELL_GROUP_BRACE, UINT32_MAX)
                : cases[i].timer ? find_time(&graph)
                : cases[i].write ? find_cmd_tokens(&graph, "printf", "value")
                                 : find_cmd_tokens(&graph, "cat", "outer");
    int pipe = find_endpoint(&graph);
    ASSERT(owner >= 0 && pipe >= 0);
    shell_dep_edge_type_t type =
        cases[i].write ? SHELL_EDGE_WRITE : SHELL_EDGE_SUBST;
    ASSERT(has_edge_fds(&graph, type, (uint32_t)(cases[i].write ? owner : pipe),
                        (uint32_t)(cases[i].write ? pipe : owner),
                        cases[i].write ? cases[i].fd : SHELL_DEP_FD_NONE,
                        cases[i].write ? SHELL_DEP_FD_NONE : cases[i].fd));
    if (cases[i].old_path) {
      int old = find_file_doc(&graph, cases[i].old_path);
      if (old >= 0) {
        ASSERT(
            !has_edge(&graph, SHELL_EDGE_READ, (uint32_t)old, (uint32_t)owner));
        ASSERT(!has_edge(&graph, SHELL_EDGE_WRITE, (uint32_t)owner,
                         (uint32_t)old));
        ASSERT(!has_edge(&graph, SHELL_EDGE_APPEND, (uint32_t)owner,
                         (uint32_t)old));
      }
    }
    /* A shared pipe is not a direct transfer between same-direction peers. */
    for (uint32_t edge = 0; edge < graph.edge_count; edge++) {
      const shell_dep_edge_t *item = &graph.edges[edge];
      if (!internal_relation(&graph, item))
        continue;
      if (item->type == SHELL_EDGE_SUBST && item->to == (uint32_t)owner &&
          item->target_fd == cases[i].fd)
        ASSERT(item->from == (uint32_t)pipe);
    }
    for (unsigned dimension = 0; dimension < 2; dimension++) {
      uint32_t count = dimension ? graph.edge_count : graph.node_count;
      for (uint32_t capacity = 0; capacity <= count; capacity++) {
        shell_dep_graph_t bounded;
        shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
        if (dimension)
          limits.max_edges = capacity;
        else
          limits.max_nodes = capacity;
        shell_dep_error_t error = shell_dep_graph_parse(
            cases[i].source, strlen(cases[i].source), ".", &limits, &bounded);
        ASSERT(error == SHELL_DEP_OK || error == SHELL_DEP_ETRUNC ||
               error == SHELL_DEP_EPARSE);
        bool valid = shellsplit_test_depgraph_invariants(
            cases[i].source, strlen(cases[i].source), error, &bounded, &limits);
        if (!valid) {
          fprintf(
              stderr,
              "process pipe capacity: %s dimension=%u capacity=%u status=%d\n",
              cases[i].source, dimension, capacity, error);
          shell_dep_graph_dump(&bounded, stderr);
        }
        ASSERT(valid);
      }
    }
  }
  pass_count++;
}

TEST(pipe_publication_respects_edge_budget) {
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  const char *source =
      "cat 3>&1 4>&1 5>&1 6>&1 7>&1 8>&1 9>&1 10>&1 11>&1 12>&1 13>&1 14>&1"
      " | cat 3<&0 4<&0 5<&0 6<&0 7<&0 8<&0 9<&0 10<&0 11<&0 12<&0 13<&0 14<&0";
  shell_dep_graph_t graph = {0};
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  /* Thirteen source and thirteen target descriptors: all 169 edges are
   * necessary in a complete graph. A bounded graph needs only its retained
   * edges and at most one rejected attempt per source. */
  shellsplit_test_source_scan_reset();
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  ASSERT(count_edge_type(&graph, SHELL_EDGE_PIPE) == 169);
  ASSERT(shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_PIPE_PUBLICATION) ==
         169);
  ASSERT(shell_dep_graph_validate(&graph).valid);

  limits.max_edges = 32;
  shellsplit_test_source_scan_reset();
  ASSERT(shell_dep_graph_parse(source, strlen(source), "/workspace", &limits,
                               &graph) == SHELL_DEP_ETRUNC);
  ASSERT(graph.status & SHELL_DEP_STATUS_TRUNCATED);
  ASSERT(graph.edge_count == limits.max_edges);
  ASSERT(count_edge_type(&graph, SHELL_EDGE_PIPE) == limits.max_edges);
  size_t work =
      shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_PIPE_PUBLICATION);
  ASSERT(work >= limits.max_edges && work <= limits.max_edges + 13);
  ASSERT(shell_dep_graph_validate(&graph).valid);
#endif
  pass_count++;
}

TEST(descriptor_metadata_scaling) {
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  static const struct {
    const char *prefix;
    const char *unit;
    const char *suffix;
    shellsplit_test_metadata_kind_t kind;
    size_t maximum;
  } families[] = {
      {"", "cat < <(printf x); ", "", SHELLSPLIT_TEST_WORK_PROCESS_ROUTES, 32},
      {"", "cat < <(printf ignored >/dev/null); ", "",
       SHELLSPLIT_TEST_WORK_PROCESS_ROUTES, 16},
      {"", "cat < <(printf x) < <(printf ignored >/dev/null); ", "",
       SHELLSPLIT_TEST_WORK_PROCESS_ROUTES, 16},
      {"", "cat < <(printf x) <a; ", "",
       SHELLSPLIT_TEST_WORK_ENDPOINT_COMPACTION, 16},
      {"", "time true; ", "", SHELLSPLIT_TEST_WORK_TIME_BOUNDARIES, 32},
      {"", "time { true; }; ", "", SHELLSPLIT_TEST_WORK_TIME_BOUNDARIES, 32},
      {"", "time exec 2>&1; ", "", SHELLSPLIT_TEST_WORK_TIME_BOUNDARIES, 32},
      {"", "true && time true; ", "", SHELLSPLIT_TEST_WORK_TIME_BOUNDARIES, 16},
      {"", "true && time exec 2>&1; ", "", SHELLSPLIT_TEST_WORK_TIME_BOUNDARIES,
       16},
      {"exec 2>err; echo \"$(", "true; ", ")\"",
       SHELLSPLIT_TEST_WORK_IMPORT_USES, 32},
      {"exec 2>err; echo \"$(echo \"$(", "true; ", ")\")\"",
       SHELLSPLIT_TEST_WORK_IMPORT_USES, 32},
      {"echo \"$({ ", "true; ", "})\"", SHELLSPLIT_TEST_WORK_IMPORT_USES, 32},
      {"", "echo \"$(true)\" | ", "true", SHELLSPLIT_TEST_WORK_IMPORT_USES, 16},
      {"echo \"$(", "time true; ", ")\"", SHELLSPLIT_TEST_WORK_TIME_BOUNDARIES,
       32},
  };
  for (size_t family = 0; family < sizeof(families) / sizeof(families[0]);
       family++) {
    size_t previous = 0;
    for (size_t count = 4; count <= families[family].maximum; count *= 2) {
      char source[4096];
      size_t used = strlen(families[family].prefix);
      memcpy(source, families[family].prefix, used);
      for (size_t i = 0; i < count; i++) {
        size_t length = strlen(families[family].unit);
        memcpy(source + used, families[family].unit, length);
        used += length;
      }
      size_t length = strlen(families[family].suffix);
      memcpy(source + used, families[family].suffix, length + 1);
      shellsplit_test_source_scan_reset();
      shell_dep_graph_t graph;
      shell_dep_error_t status = parse(source, &graph);
      size_t work = shellsplit_test_metadata_work(families[family].kind);
      bool valid = status == SHELL_DEP_OK && work != 0 && work <= 80 * count &&
                   (previous == 0 || work <= 3 * previous) &&
                   shell_dep_graph_validate(&graph).valid;
      if (!valid)
        fprintf(stderr,
                "metadata scaling: family=%zu count=%zu status=%d work=%zu "
                "previous=%zu\n",
                family, count, status, work, previous);
      previous = work;
      ASSERT(valid);
    }
  }
#endif
  pass_count++;
}

/* Every stage below does real construction work even when no new persistent
 * map fact is written. Do not rely on a nominal per-command charge to cover
 * variable-sized index operations, sorting, or recursive copies. */
TEST(construction_stage_work_accounting) {
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  static const struct {
    const char *source;
    shellsplit_test_metadata_kind_t kind;
    size_t minimum;
  } cases[] = {
      {"if test -n \"$a\"; then :; fi; if test -n \"$b\"; then :; fi",
       SHELLSPLIT_TEST_WORK_TEST_PROGRAM_INDEX, 4},
      {"exec 4>f; exec 3>g; : >&4; : >&3",
       SHELLSPLIT_TEST_WORK_DESCRIPTOR_INVENTORY, 2},
      {"{ :; :; } 3>f 4>g; :; :", SHELLSPLIT_TEST_WORK_EVENT_ORDER, 1},
      {"echo \"$(echo x; echo y)\"", SHELLSPLIT_TEST_WORK_SUBGRAPH_COPY, 2},
      {": 5>f 4>g 3>h", SHELLSPLIT_TEST_WORK_OWNER_USE_INDEX, 3},
  };
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    shellsplit_test_source_scan_reset();
    ASSERT(parse(cases[i].source, &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    ASSERT(shellsplit_test_metadata_work(cases[i].kind) >= cases[i].minimum);
  }
#endif
  pass_count++;
}

TEST(endpoint_compaction_work_accounting) {
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shell_dep_graph_t graph;
  shellsplit_test_source_scan_reset();
  ASSERT(parse("echo x > >(cat) >out", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(shellsplit_test_metadata_work(
             SHELLSPLIT_TEST_WORK_ENDPOINT_COMPACTION) > 0);
#endif
  pass_count++;
}

TEST(capture_endpoint_work_accounting) {
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shell_dep_graph_t graph;
  shellsplit_test_source_scan_reset();
  ASSERT(parse("echo \"$(echo x; echo y)\"", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_CAPTURE_ENDPOINTS) >
         0);
#endif
  pass_count++;
}

TEST(nested_capture_publication_scaling) {
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  static const char *units[] = {"true; ", "exec 3>&1; ", "unset unused; "};
  for (size_t family = 0; family < sizeof(units) / sizeof(units[0]); family++) {
    size_t previous_source = 0, previous_imports = 0, previous_publication = 0;
    for (unsigned count = 4; count <= 32; count *= 2) {
      char source[4096] = "echo \"$(";
      size_t used = strlen(source);
      for (unsigned i = 0; i < count; i++) {
        memcpy(source + used, "{ ", 2);
        used += 2;
      }
      for (unsigned i = 0; i < count; i++) {
        size_t length = strlen(units[family]);
        memcpy(source + used, units[family], length);
        used += length;
      }
      for (unsigned i = 0; i < count; i++) {
        memcpy(source + used, "}; ", 3);
        used += 3;
      }
      memcpy(source + used, ")\"", 3);
      used += 2;
      shellsplit_test_source_scan_reset();
      shell_dep_graph_t graph;
      shell_dep_error_t status = parse(source, &graph);
      size_t source_work = shellsplit_test_source_scan_work();
      size_t imports =
          shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_IMPORT_USES);
      size_t publication =
          shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_ROUTE_PUBLICATION);
      bool valid =
          status == SHELL_DEP_OK && shell_dep_graph_validate(&graph).valid &&
          source_work <= 512 * used && imports <= 128 * count &&
          publication <= 32 * count &&
          (!previous_source || source_work <= 3 * previous_source) &&
          (!previous_imports || imports <= 3 * previous_imports) &&
          (!previous_publication || publication <= 3 * previous_publication);
      if (!valid)
        fprintf(stderr,
                "nested scaling: family=%zu count=%u status=%d source=%zu "
                "imports=%zu publication=%zu previous=%zu/%zu/%zu\n",
                family, count, status, source_work, imports, publication,
                previous_source, previous_imports, previous_publication);
      ASSERT(valid);
      previous_source = source_work;
      previous_imports = imports;
      previous_publication = publication;
    }
  }
#endif
  pass_count++;
}

TEST(indexed_named_route_mutations) {
  static const char *mutations[] = {
      "unset 'f2' f0 f3; export 'f4=1'; printf -vf6 '%s' value; ",
      ("probe gate && { unset f2 f0 f3; export 'f4=1'; printf -vf6 '%s' value; "
       "}; "),
      "( unset f2 f0 f3; export 'f4=1'; printf -vf6 '%s' value ); ",
  };
  for (unsigned reverse = 0; reverse < 2; reverse++) {
    for (size_t variant = 0; variant < sizeof(mutations) / sizeof(mutations[0]);
         variant++) {
      char source[4096];
      size_t used = 0;
      for (unsigned i = 0; i < 8; i++) {
        unsigned fd = reverse ? 7 - i : i;
        int written = snprintf(source + used, sizeof(source) - used,
                               "exec {f%u}>base%u && ", fd, fd);
        ASSERT(written > 0 && (size_t)written < sizeof(source) - used);
        used += (size_t)written;
      }
      int written = snprintf(
          source + used, sizeof(source) - used,
          "{ %s exec {f0}>new0 {f2}>new2 {f3}>new3 {f4}>new4 {f6}>new6 && "
          "{ echo \"$(probe child >&$f7)\"; probe parent >&$f7; "
          "probe rebound >&$f2; }; }",
          mutations[variant]);
      ASSERT(written > 0 && (size_t)written < sizeof(source) - used);
      shell_dep_graph_t graph;
      ASSERT(parse(source, &graph) == SHELL_DEP_OK);
      int untouched = find_file_doc(&graph, "base7");
      int rebound = find_file_doc(&graph, "new2");
      int old = find_file_doc(&graph, "base2");
      ASSERT(untouched >= 0 && rebound >= 0 && old >= 0);
      static const char *labels[] = {"child", "parent", "rebound"};
      for (size_t i = 0; i < sizeof(labels) / sizeof(labels[0]); i++) {
        int owner = find_cmd_tokens(&graph, "probe", labels[i]);
        ASSERT(owner >= 0 &&
               has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)owner,
                            (uint32_t)(i == 2 ? rebound : untouched), 1,
                            SHELL_DEP_FD_NONE));
        ASSERT(!has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)owner,
                             (uint32_t)old, 1, SHELL_DEP_FD_NONE));
      }
      ASSERT(shell_dep_graph_validate(&graph).valid);
    }
  }
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  size_t previous_delta = 0;
  for (unsigned count = 3; count <= 12; count *= 2) {
    size_t work[2] = {0};
    for (unsigned with_mutations = 0; with_mutations < 2; with_mutations++) {
      char source[4096] = "exec ";
      size_t used = strlen(source);
      for (unsigned i = 0; i < count; i++) {
        int written =
            snprintf(source + used, sizeof(source) - used, "{f%u}>base ", i);
        ASSERT(written > 0 && (size_t)written < sizeof(source) - used);
        used += (size_t)written;
      }
      memcpy(source + used, "|| exit; ", 9);
      used += 9;
      if (with_mutations)
        for (unsigned i = 0; i < count; i++) {
          memcpy(source + used, "unset unused; ", 14);
          used += 14;
        }
      memcpy(source + used, "true", 5);
      shellsplit_test_source_scan_reset();
      shell_dep_graph_t graph;
      ASSERT(parse(source, &graph) == SHELL_DEP_OK);
      ASSERT(shell_dep_graph_validate(&graph).valid);
      work[with_mutations] =
          shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_ROUTE_LOOKUP);
    }
    ASSERT(work[1] >= work[0]);
    size_t delta = work[1] - work[0];
    /* Each absent static target takes one indexed lookup in each outcome
     * journal. It must not visit every inherited descriptor binding. */
    /* IFS target recognition and the boundary key/emission projections add
     * constant-many indexed lookups, not a scan of inherited bindings. Include
     * the logarithmic comparison depth of both owner and proof-domain maps. */
    unsigned depth = 0;
    for (unsigned width = count; width; width >>= 1)
      depth++;
    size_t budget = 64u * count * (depth + 1);
    if (verbose || delta > budget ||
        (previous_delta && delta > 3 * previous_delta))
      printf("\n    indexed mutations: count=%u delta=%zu budget=%zu", count,
             delta, budget);
    ASSERT(delta <= budget && (!previous_delta || delta <= 3 * previous_delta));
    previous_delta = delta;
  }
#endif
  pass_count++;
}

TEST(conditional_named_binding_invalidation) {
  static const char *const rejected[] = {
      "exec 7>seven && exec {fd}>base && fd=7; "
      "{ exec {fd}>out && true; } >setup; printf payload >&$fd",
      "exec {fd}>base && unset fd; { exec {fd}>out && true; } >setup; "
      "echo \"$(printf payload >&$fd)\"",
      "exec {fd}>base && probe && unset fd; probe after >&$fd",
      "exec {fd}>base && probe || unset fd; probe after >&$fd",
      "exec {fd}>base && probe && { unset fd; }; probe after >&$fd",
      "exec {fd}>base && probe && { { unset fd; }; }; probe after >&$fd",
      "exec {fd}>base && probe && { probe && unset fd; }; probe after >&$fd",
      "exec {fd}>base && probe && fd=1; probe after >&$fd",
      "exec {fd}>base && probe && { fd=1; }; probe after >&$fd",
      "exec {fd}>base && probe && printf -v fd 1; probe after >&$fd",
      "exec {fd}>base && probe && builtin unset 'fd'; probe after >&$fd",
      "exec {fd}>base && probe && unset \"$target\"; probe after >&$fd",
      "exec {fd}<base && probe && { unset fd; }; echo \"$(probe after <&$fd)\"",
      "exec {fd}>base && probe && { unset fd; }; exec 2>&$fd && time true",
      "exec {fd}>base && true && { unset fd; }; probe after >&$fd",
  };
  for (size_t i = 0; i < sizeof(rejected) / sizeof(rejected[0]); i++) {
    shell_dep_graph_t graph;
    ASSERT(parse(rejected[i], &graph) == SHELL_DEP_EPARSE);
    ASSERT(graph.node_count == 0 && graph.edge_count == 0 &&
           graph.status == SHELL_DEP_STATUS_ERROR);
  }
  /* Where the open fails, the `||` branch unsets the name, which leaves the
   * operand empty. The analysis does not attribute that miss to the failed
   * open, so it conservatively reports no model. */
  shell_dep_graph_t unset_graph;
  ASSERT(parse("exec {fd}>base && true || { unset fd; }; probe after >&$fd",
               &unset_graph) == SHELL_DEP_EUNMODELED);
  static const struct {
    const char *source;
    const char *expected;
  } retained[] = {
      {"exec {fd}>base && false && { unset fd; }; probe after >&$fd", "base"},
      {"exec {fd}>base && probe && unset other; probe after >&$fd", "base"},
      {"exec {fd}>base && probe && { unset other; }; probe after >&$fd",
       "base"},
      {"exec {fd}>base && probe && (unset fd); probe after >&$fd", "base"},
      {"exec {fd}>base && probe && { unset fd; }; exec {fd}>new && probe after "
       ">&$fd",
       "new"},
      {"exec {fd}>base && probe && { unset fd; exec {fd}>new; }; exec "
       "{fd}>final && "
       "probe after >&$fd",
       "final"},
      {"exec {fd}>base && probe && { unset fd; }; exec {fd}>new && echo "
       "\"$(probe after >&$fd)\"",
       "new"},
      {"exec {fd}>base && probe && { unset fd; } && exec {fd}>new && probe "
       "after "
       ">&$fd",
       "new"},
  };
  for (size_t i = 0; i < sizeof(retained) / sizeof(retained[0]); i++) {
    shell_dep_graph_t graph;
    ASSERT(parse(retained[i].source, &graph) == SHELL_DEP_OK);
    int after = find_cmd_tokens(&graph, "probe", "after");
    int file = find_file_doc(&graph, retained[i].expected);
    ASSERT(after >= 0 && file >= 0 &&
           has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)after,
                        (uint32_t)file, 1, SHELL_DEP_FD_NONE));
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(descriptor_import_identity_scaling) {
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  for (unsigned reverse = 0; reverse < 2; reverse++) {
    size_t previous = 0;
    for (unsigned count = 4; count <= 16; count *= 2) {
      char source[8192] = "";
      size_t used = 0;
      for (unsigned i = 0; i < count; i++) {
        unsigned fd = 3 + (reverse ? count - i - 1 : i);
        used += (size_t)snprintf(source + used, sizeof(source) - used,
                                 "exec %u>resource%u && ", fd, fd);
      }
      used += (size_t)snprintf(source + used, sizeof(source) - used,
                               "echo \"$(echo \"$(");
      for (unsigned i = 0; i < count; i++) {
        unsigned fd = 3 + (reverse ? count - i - 1 : i);
        used += (size_t)snprintf(source + used, sizeof(source) - used,
                                 "probe resource%u %u>&%u; ", fd, fd, fd);
      }
      snprintf(source + used, sizeof(source) - used, ")\")\"");
      shellsplit_test_source_scan_reset();
      shell_dep_graph_t graph;
      shell_dep_error_t status = parse(source, &graph);
      size_t work =
          shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_IMPORT_USES);
      if (status != SHELL_DEP_OK || work > 160 * count ||
          (previous && work > 3 * previous))
        fprintf(stderr,
                "import identity scaling: reverse=%u count=%u status=%d "
                "work=%zu previous=%zu\n",
                reverse, count, status, work, previous);
      ASSERT(status == SHELL_DEP_OK && work > 0 && work <= 160 * count &&
             (!previous || work <= 3 * previous) &&
             shell_dep_graph_validate(&graph).valid);
      previous = work;
      for (unsigned i = 0; i < count; i++) {
        char path[32];
        snprintf(path, sizeof(path), "resource%u", i + 3);
        int document = find_file_doc(&graph, path);
        int probe = find_cmd_tokens(&graph, "probe", path);
        ASSERT(document >= 0 && probe >= 0 &&
               has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)probe,
                            (uint32_t)document, i + 3, SHELL_DEP_FD_NONE));
      }
    }
  }
#endif
  pass_count++;
}

/* A node limit cuts the innermost of nested graphs first, and the sibling
 * after the truncated graph starts on the storage its walk used. Every limit
 * must publish the start of the complete graph, never anything else, and
 * publish it again behind the truncated parses of the other sources. */
TEST(nested_node_limit_contract) {
  static const char *const sources[] = {
      "echo \"$(echo \"$(cat a; cat b; cat c; cat d; cat e)\" \"$(cat g)\")\"",
      "cat <(cat <(cat <(cat a; cat b; cat c; cat d; cat e)))",
      ("echo \"$(cd /outer && printf outer \"$(cd /inner && printf inner "
       "\"$(cd /deep && cat ./x)\")\" \"$(cat ./c)\")\""),
  };
  typedef struct {
    shell_dep_error_t status;
    uint32_t nodes, edges;
  } result_t;
  result_t results[sizeof(sources) / sizeof(sources[0])][64];
  shell_dep_graph_t *graph = malloc(sizeof(*graph));
  shell_dep_graph_t *whole = malloc(sizeof(*whole));
  ASSERT(graph && whole);
  for (unsigned pass = 0; pass < 2; pass++) {
    for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); i++) {
      const char *source = sources[i];
      size_t length = strlen(source);
      shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
      memset(whole, 0, sizeof(*whole));
      ASSERT(shell_dep_graph_parse(source, length, ".", &limits, whole) ==
             SHELL_DEP_OK);
      uint32_t full = whole->node_count;
      ASSERT(full < 64);
      for (uint32_t step = 0; step <= full; step++) {
        uint32_t limit = pass ? full - step : step;
        shell_dep_limits_t small = SHELL_DEP_LIMITS_DEFAULT;
        small.max_nodes = limit;
        memset(graph, 0, sizeof(*graph));
        shell_dep_error_t status =
            shell_dep_graph_parse(source, length, ".", &small, graph);
        ASSERT(status == (limit < full ? SHELL_DEP_ETRUNC : SHELL_DEP_OK));
        ASSERT(graph->node_count <= limit &&
               graph->edge_count <= small.max_edges);
        ASSERT(shell_dep_graph_validate(graph).valid);
        for (uint32_t n = 0; n < graph->node_count; n++)
          ASSERT(shellsplit_test_node_difference(whole->nodes + n,
                                                 graph->nodes + n) == NULL);
        if (limit == full)
          ASSERT(shellsplit_test_graph_equal(graph, whole));
        if (!pass)
          results[i][limit] =
              (result_t){status, graph->node_count, graph->edge_count};
        else
          ASSERT(results[i][limit].status == status &&
                 results[i][limit].nodes == graph->node_count &&
                 results[i][limit].edges == graph->edge_count);
      }
    }
  }
  free(graph);
  free(whole);
  pass_count++;
}

TEST(stream_resource_limit_contract) {
  static const char *const sources[] = {
      "echo \"$(exec 3>&1 >out; probe && exec >&3; printf value)\"",
      "{ echo \"$(time true)\"; } |& cat 3<&0",
      "printf source > >(printf '%s' \"$(cat)\")",
      "{ echo \"$(time true)\"; } |& cat <input",
      "echo \"$(exec 3>&1; echo \"$(time exec 2>&3)\")\"",
  };
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); i++) {
    shell_dep_graph_t graph;
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    uint32_t full_nodes = graph.node_count, full_edges = graph.edge_count;
    for (unsigned dimension = 0; dimension < 2; dimension++) {
      uint32_t full = dimension == 0 ? full_nodes : full_edges;
      for (uint32_t limit = 0; limit <= full; limit++) {
        shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
        if (dimension == 0)
          limits.max_nodes = limit;
        else
          limits.max_edges = limit;
        shell_dep_error_t status = shell_dep_graph_parse(
            sources[i], strlen(sources[i]), ".", &limits, &graph);
        bool accepted = status == SHELL_DEP_OK || status == SHELL_DEP_ETRUNC;
        bool valid = accepted && shell_dep_graph_validate(&graph).valid;
        if (!valid) {
          printf("\n    stream limit: %s, dimension=%u limit=%u status=%d\n",
                 sources[i], dimension, limit, status);
          shell_dep_graph_dump(&graph, stdout);
          shell_dep_graph_validation_t validation =
              shell_dep_graph_validate(&graph);
          for (uint32_t error = 0; error < validation.error_count; error++)
            printf("    validation: %s\n", validation.errors[error].msg);
        }
        ASSERT(valid);
        ASSERT(graph.node_count <= limits.max_nodes &&
               graph.edge_count <= limits.max_edges);
      }
    }
  }
  pass_count++;
}

TEST(recursive_fd_import_survives_endpoint_pruning) {
  static const struct {
    const char *command;
    const char *path;
    const char *final_command;
    const char *final_argument;
    shell_dep_edge_type_t edge_type;
    uint32_t source_fd;
    uint32_t target_fd;
  } cases[] = {
      {"exec {fd}>/tmp/import-out; printf \"$(printf x > >(sink) "
       ">/tmp/replaced; printf y >&$fd)\"",
       "/tmp/import-out", "printf", "y", SHELL_EDGE_WRITE, 1,
       SHELL_DEP_FD_NONE},
      {"exec 3>/tmp/import-out; printf \"$(printf x > >(sink) "
       ">/tmp/replaced; printf y >&3)\"",
       "/tmp/import-out", "printf", "y", SHELL_EDGE_WRITE, 1,
       SHELL_DEP_FD_NONE},
      {"exec {fd}</tmp/import-in; printf \"$(printf x > >(sink) "
       ">/tmp/replaced; cat <&$fd)\"",
       "/tmp/import-in", "cat", NULL, SHELL_EDGE_READ, SHELL_DEP_FD_NONE, 0},
      {"exec 3</tmp/import-in; printf \"$(printf x > >(sink) "
       ">/tmp/replaced; cat <&3)\"",
       "/tmp/import-in", "cat", NULL, SHELL_EDGE_READ, SHELL_DEP_FD_NONE, 0},
  };

  for (uint32_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_dep_graph_t graph = {0};
    ASSERT(parse(cases[i].command, &graph) == SHELL_DEP_OK);
    int document = find_file_doc(&graph, cases[i].path);
    int final = find_cmd_tokens(&graph, cases[i].final_command,
                                cases[i].final_argument);
    int sink = find_cmd_tokens(&graph, "sink", NULL);
    bool stale_collector_substitution = false;
    for (uint32_t edge = 0; edge < graph.edge_count; edge++) {
      const shell_dep_edge_t *current = &graph.edges[edge];
      if (!internal_relation(&graph, current))
        continue;
      stale_collector_substitution =
          stale_collector_substitution ||
          (current->type == SHELL_EDGE_SUBST && current->to == (uint32_t)sink);
    }
    ASSERT(document >= 0);
    ASSERT(final >= 0);
    ASSERT(sink >= 0);
    ASSERT(graph.status == SHELL_DEP_STATUS_OK);
    ASSERT(!stale_collector_substitution);
    if (cases[i].edge_type == SHELL_EDGE_READ)
      ASSERT(has_edge_fds(&graph, cases[i].edge_type, (uint32_t)document,
                          (uint32_t) final, cases[i].source_fd,
                          cases[i].target_fd));
    else
      ASSERT(has_edge_fds(&graph, cases[i].edge_type, (uint32_t) final,
                          (uint32_t)document, cases[i].source_fd,
                          cases[i].target_fd));
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(brace_group_process_substitution_recursion_limit) {
  char command[512] = "sh";
  for (uint32_t depth = 0; depth < 16; depth++) {
    char nested[sizeof(command)];
    int written = snprintf(nested, sizeof(nested), "{ sh; } < <(%s)", command);
    ASSERT(written > 0 && (size_t)written < sizeof(nested));
    memcpy(command, nested, (size_t)written + 1);
  }

  shell_dep_graph_t graph = {0};
  ASSERT(parse(command, &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);

  char over_limit[sizeof(command)];
  int written =
      snprintf(over_limit, sizeof(over_limit), "{ sh; } < <(%s)", command);
  ASSERT(written > 0 && (size_t)written < sizeof(over_limit));
  ASSERT(parse(over_limit, &graph) == SHELL_DEP_EPARSE);
  ASSERT(graph.status == SHELL_DEP_STATUS_ERROR && graph.node_count == 0 &&
         graph.edge_count == 0 && graph.cwd_buf.len == 0);
  pass_count++;
}

/* --- ERROR HANDLING --- */

TEST(null_input) {
  shell_dep_graph_t g;
  memset(&g, 0xA5, sizeof(g));
  shell_dep_error_t err = shell_dep_graph_parse("", 0, ".", NULL, &g);
  ASSERT(err == SHELL_DEP_EINPUT);
  ASSERT(g.node_count == 0 && g.edge_count == 0 && g.cwd_buf.len == 0);
  ASSERT(g.status == SHELL_DEP_STATUS_ERROR);
  pass_count++;
}

TEST(resolver_workspace_contract) {
  size_t required = 0;
  size_t alignment = shell_dep_workspace_alignment();
  ASSERT(alignment != 0 && (alignment & (alignment - 1)) == 0);

  ASSERT(shell_dep_workspace_size(NULL, &required));
  ASSERT(required != 0 && required <= sizeof(shellsplit_test_dep_workspace));
  shell_dep_limits_t small_limits = SHELL_DEP_LIMITS_DEFAULT;
  small_limits.max_nodes = 1;
  small_limits.max_edges = 1;
  small_limits.max_tokens_per_cmd = 1;
  size_t small_required = 0;
  ASSERT(shell_dep_workspace_size(&small_limits, &small_required));
  shell_dep_limits_t maximum_limits = SHELL_DEP_LIMITS_DEFAULT;
  size_t maximum_required = 0;
  ASSERT(shell_dep_workspace_size(&maximum_limits, &maximum_required));
  ASSERT(small_required == required && maximum_required == required);

  shell_dep_graph_t graph;
  memset(&graph, 0xA5, sizeof(graph));
  ASSERT(raw_dep_graph_parse("printf x", strlen("printf x"), ".", NULL,
                             &graph) == SHELL_DEP_EWORKSPACE);
  ASSERT(graph.node_count == 0 && graph.edge_count == 0 &&
         graph.cwd_buf.len == 0 && graph.status == SHELL_DEP_STATUS_ERROR);

  ASSERT(raw_dep_graph_parse("echo $(id)", strlen("echo $(id)"), ".", NULL,
                             &graph) == SHELL_DEP_EWORKSPACE);
  ASSERT(graph.node_count == 0 && graph.edge_count == 0 &&
         graph.cwd_buf.len == 0 && graph.status == SHELL_DEP_STATUS_ERROR);

  /* cd is a real execution stage and requires the normal route workspace. */
  ASSERT(raw_dep_graph_parse("cd /tmp", strlen("cd /tmp"), ".", NULL, &graph) ==
         SHELL_DEP_EWORKSPACE);
  ASSERT(graph.node_count == 0 && graph.edge_count == 0 &&
         graph.cwd_buf.len == 0 && graph.status == SHELL_DEP_STATUS_ERROR);

  static const char group_substitution[] = "{ echo $(id); } > /tmp/group.out";
  ASSERT(raw_dep_graph_parse(group_substitution, strlen(group_substitution),
                             ".", NULL, &graph) == SHELL_DEP_EWORKSPACE);
  ASSERT(graph.node_count == 0 && graph.edge_count == 0 &&
         graph.cwd_buf.len == 0 && graph.status == SHELL_DEP_STATUS_ERROR);

  ASSERT(raw_dep_graph_parse("echo \"", strlen("echo \""), ".", NULL, &graph) ==
         SHELL_DEP_EPARSE);
  ASSERT(graph.node_count == 0 && graph.edge_count == 0 &&
         graph.cwd_buf.len == 0 && graph.status == SHELL_DEP_STATUS_ERROR);

  ASSERT(raw_dep_graph_parse(" \t\n", strlen(" \t\n"), ".", NULL, &graph) ==
         SHELL_DEP_OK);
  ASSERT(graph.node_count == 0 && graph.edge_count == 0 &&
         graph.cwd_buf.len == 0 && graph.status == SHELL_DEP_STATUS_OK);

  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.workspace = shellsplit_test_dep_workspace;
  limits.workspace_size = required - 1;
  memset(&graph, 0xA5, sizeof(graph));
  ASSERT(raw_dep_graph_parse("printf x", strlen("printf x"), ".", &limits,
                             &graph) == SHELL_DEP_EWORKSPACE);
  ASSERT(graph.node_count == 0 && graph.edge_count == 0 &&
         graph.cwd_buf.len == 0 && graph.status == SHELL_DEP_STATUS_ERROR);

  limits.workspace = shellsplit_test_dep_workspace + 1;
  limits.workspace_size = sizeof(shellsplit_test_dep_workspace) - 1;
  memset(&graph, 0xA5, sizeof(graph));
  ASSERT(raw_dep_graph_parse("printf x", strlen("printf x"), ".", &limits,
                             &graph) == SHELL_DEP_EWORKSPACE);
  ASSERT(graph.node_count == 0 && graph.edge_count == 0 &&
         graph.cwd_buf.len == 0 && graph.status == SHELL_DEP_STATUS_ERROR);

  limits.workspace = shellsplit_test_dep_workspace;
  limits.workspace_size = sizeof(shellsplit_test_dep_workspace);
  ASSERT(raw_dep_graph_parse("printf x", strlen("printf x"), ".", &limits,
                             &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);

  shell_parse_result_t fast;
  ASSERT(shell_parse_fast("printf x", strlen("printf x"), NULL, &fast) ==
         SHELL_OK);
  limits.workspace = NULL;
  limits.workspace_size = 0;
  ASSERT(raw_dep_graph_parse_with_fast("printf x", strlen("printf x"), ".",
                                       &limits, &fast,
                                       &graph) == SHELL_DEP_EWORKSPACE);
  ASSERT(graph.node_count == 0 && graph.edge_count == 0 &&
         graph.cwd_buf.len == 0 && graph.status == SHELL_DEP_STATUS_ERROR);
  pass_count++;
}

TEST(adversarial_limits) {
  shell_dep_graph_t g;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.cwd_buf_size = 1;
  memset(&g, 0xA5, sizeof(g));
  ASSERT(shell_dep_graph_parse("x", 1, ".", &limits, &g) == SHELL_DEP_EINPUT);
  ASSERT(g.node_count == 0 && g.edge_count == 0 &&
         g.status == SHELL_DEP_STATUS_ERROR && g.cwd_buf.len == 0);
#if SIZE_MAX > UINT32_MAX
  memset(&g, 0xA5, sizeof(g));
  ASSERT(shell_dep_graph_parse("x", (size_t)UINT32_MAX + 1, ".", NULL, &g) ==
         SHELL_DEP_EINPUT);
  ASSERT(g.node_count == 0 && g.edge_count == 0 &&
         g.status == SHELL_DEP_STATUS_ERROR && g.cwd_buf.len == 0);
#endif
  pass_count++;
}

/* The lists of an `if` are alternatives. `then` runs on the condition's
 * success and `else` on its failure, so the graph relates each list to the
 * condition, never one list to the other. */
TEST(if_lists_are_alternatives_of_the_condition) {
  shell_dep_graph_t graph;
  ASSERT(parse("if test -f file; then echo yes; else echo no; fi", &graph) ==
         SHELL_DEP_OK);
  ASSERT(graph.status == SHELL_DEP_STATUS_OK &&
         shell_dep_graph_validate(&graph).valid);
  int group = find_group(&graph, SHELL_GROUP_IF, UINT32_MAX);
  int condition = find_cmd_tokens(&graph, "test", "-f");
  int yes = find_cmd_tokens(&graph, "echo", "yes");
  int no = find_cmd_tokens(&graph, "echo", "no");
  ASSERT(group >= 0 && condition >= 0 && yes >= 0 && no >= 0);
  ASSERT(has_edge(&graph, SHELL_EDGE_AND, (uint32_t)condition, (uint32_t)yes));
  ASSERT(has_edge(&graph, SHELL_EDGE_OR, (uint32_t)condition, (uint32_t)no));
  for (shell_dep_edge_type_t type = SHELL_EDGE_SEQ; type <= SHELL_EDGE_OR;
       type++)
    ASSERT(!has_edge(&graph, type, (uint32_t)yes, (uint32_t)no) &&
           !has_edge(&graph, type, (uint32_t)no, (uint32_t)yes));

  /* An `elif` condition runs on the failure of the one before it. */
  ASSERT(parse("if a; then b; elif c; then d; else e; fi", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int a = find_cmd_tokens(&graph, "a", NULL),
      b = find_cmd_tokens(&graph, "b", NULL),
      c = find_cmd_tokens(&graph, "c", NULL),
      d = find_cmd_tokens(&graph, "d", NULL),
      e = find_cmd_tokens(&graph, "e", NULL);
  ASSERT(a >= 0 && b >= 0 && c >= 0 && d >= 0 && e >= 0);
  ASSERT(has_edge(&graph, SHELL_EDGE_AND, (uint32_t)a, (uint32_t)b));
  ASSERT(has_edge(&graph, SHELL_EDGE_OR, (uint32_t)a, (uint32_t)c));
  ASSERT(has_edge(&graph, SHELL_EDGE_AND, (uint32_t)c, (uint32_t)d));
  ASSERT(has_edge(&graph, SHELL_EDGE_OR, (uint32_t)c, (uint32_t)e));
  for (shell_dep_edge_type_t type = SHELL_EDGE_SEQ; type <= SHELL_EDGE_OR;
       type++)
    ASSERT(!has_edge(&graph, type, (uint32_t)b, (uint32_t)c));

  static const char *const accepted[] = {
      "if true; then :; elif false; then :; fi",
      "{ if test -f file; then echo yes; fi; }",
      "echo ok; if true; then :; fi; echo after",
      "if a; then if b; then c; else d; fi; else e; fi",
      "if a | b; then c; fi | d",
      "if a; then b; fi > out",
      "! if a; then b; fi",
  };
  for (size_t i = 0; i < sizeof(accepted) / sizeof(accepted[0]); i++) {
    ASSERT(parse(accepted[i], &graph) == SHELL_DEP_OK);
    ASSERT(graph.status == SHELL_DEP_STATUS_OK &&
           shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
/* The union memo may be too small for a source. The analysis then fails closed
 * as truncation, like an exhausted pool, and never decides differently: a
 * source with a smaller memo gets the answer of the full memo or ETRUNC. In
 * particular it is never admitted where the full memo refuses it. The last
 * two sources read fd 11 after seven opens and a named allocation: keeping
 * the exhausted merges' versions apart would admit them (soundly, and
 * correctly for Bash, given the opens succeed), which the full memo's merged
 * version refuses. */
TEST(union_memo_exhaustion_fails_closed) {
  static const char *const sources[] = {
      "if test -n \"$a\"; then exec 3<f; else exec 4<g; fi; cat <&3",
      "if exec 3<a; then if exec 4<b; then cat <&4; fi; cat <&3; fi",
      "exec 3<a; { exec 4<b; cat <&3; } || { exec 4<c; cat <&4; }",
      "exec 3<>/dev/null 4<>/dev/null 5<>/dev/null 6<>/dev/null 7<>/dev/null "
      "8<>/dev/null 9<>/dev/null 10<&- 11<&-; read -u11 value {fd}</dev/null",
      "exec 3<>/dev/null 4<>/dev/null 5<>/dev/null 6<>/dev/null 7<>/dev/null "
      "8<>/dev/null 9<>/dev/null 10<&- 11<&-; : {fd}<<<payload; read -u11 v",
      /* Named descriptors: the merge compares maps of overrides. */
      "if test -n \"$c\"; then exec {a}>f; else exec {b}>g; fi; cat <&$a",
      "if test -n \"$c\"; then exec {a}>f {b}>g; else exec {b}>h; fi; cat <&$b",
      "exec {a}>f; if test -n \"$c\"; then exec {b}>g; fi; exec {c}>h; cat "
      "<&$a",
  };
  static const uint32_t sizes[] = {2, 3, 8, 16, 64, 256, 1024};
  bool refused = false;
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); i++) {
    static shell_dep_graph_t full, small;
    shellsplit_test_set_union_memo_limit(0);
    shell_dep_error_t expected = parse(sources[i], &full);
    for (size_t j = 0; j < sizeof(sizes) / sizeof(sizes[0]); j++) {
      shellsplit_test_set_union_memo_limit(sizes[j]);
      shell_dep_error_t got = parse(sources[i], &small);
      shellsplit_test_set_union_memo_limit(0);
      ASSERT(got == expected || got == SHELL_DEP_ETRUNC);
      refused |= got != expected;
      if (got != expected || got != SHELL_DEP_OK)
        continue;
      ASSERT(small.node_count == full.node_count &&
             small.edge_count == full.edge_count);
      for (uint32_t e = 0; e < full.edge_count; e++)
        ASSERT(small.edges[e].from == full.edges[e].from &&
               small.edges[e].to == full.edges[e].to &&
               small.edges[e].type == full.edges[e].type &&
               small.edges[e].flags == full.edges[e].flags &&
               small.edges[e].source_fd == full.edges[e].source_fd &&
               small.edges[e].target_fd == full.edges[e].target_fd);
    }
  }
  /* The sizes include ones no analysis fits in. */
  ASSERT(refused);
  pass_count++;
}
#endif

/* A source with more compounds than the parser keeps ranges for cannot be
 * given a graph: the parser disables the compounds it cut off, and each needs
 * an endpoint. It reports truncation, as it does for too many commands. */
TEST(compounds_past_the_parser_capacity_truncate) {
  static const char *const forms[] = {"{ c%u; echo a; }; ",
                                      "if c%u; then echo a; else echo b; fi; "};
  for (size_t form = 0; form < sizeof(forms) / sizeof(forms[0]); form++) {
    char source[8192];
    size_t length = 0;
    for (unsigned i = 0; i < 100; i++)
      length += (size_t)snprintf(source + length, sizeof(source) - length,
                                 forms[form], i);
    shell_dep_graph_t graph;
    ASSERT(parse(source, &graph) == SHELL_DEP_ETRUNC);
    ASSERT(graph.status & SHELL_DEP_STATUS_TRUNCATED);
  }
  pass_count++;
}

TEST(limit_matrix) {
  static const struct {
    const char *command;
    shell_dep_limits_t limits;
    shell_dep_error_t error;
    uint32_t node_count;
    uint32_t edge_count;
    uint32_t command_tokens;
  } cases[] = {
      {"cmd1 ; cmd2", {1, 8, 8, 0, NULL, 0}, SHELL_DEP_ETRUNC, 0, 0, 0},
      {"((1)) >out; cmd2", {2, 4, 2, 0, NULL, 0}, SHELL_DEP_ETRUNC, 0, 0, 0},
      {"[[ -n x ]] <in >>out; cmd2",
       {3, 4, 2, 0, NULL, 0},
       SHELL_DEP_ETRUNC,
       0,
       0,
       0},
      {"echo hi > out.txt", {8, 0, 8, 0, NULL, 0}, SHELL_DEP_ETRUNC, 0, 0, 0},
      {"echo hello", {8, 8, 1, 0, NULL, 0}, SHELL_DEP_ETRUNC, 1, 0, 1},
      {"cd /tmp && ls", {8, 8, 8, 4, NULL, 0}, SHELL_DEP_ETRUNC, 3, 3, 2},
      {"echo $(cat /etc/hosts)",
       {2, 8, 8, 0, NULL, 0},
       SHELL_DEP_ETRUNC,
       0,
       0,
       0},
      {"c 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 "
       "24 25 26 27 28 29 30 31 32 33",
       {64, 64, 32, 0, NULL, 0},
       SHELL_DEP_ETRUNC,
       1,
       0,
       32},
      {"echo hello",
       {UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX, NULL, 0},
       SHELL_DEP_OK,
       1,
       0,
       2},
  };

  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_dep_graph_t g;
    memset(&g, 0, sizeof(g));
    shell_dep_error_t error = shell_dep_graph_parse(
        cases[i].command, strlen(cases[i].command), ".", &cases[i].limits, &g);
    if (error != cases[i].error)
      printf("    limit case %zu: got %s, expected %s\n", i,
             shell_dep_error_string(error),
             shell_dep_error_string(cases[i].error));
    ASSERT(error == cases[i].error);
    if (count_internal_nodes(&g) != cases[i].node_count ||
        count_internal_edges(&g) != cases[i].edge_count)
      fprintf(stderr, "limit case %zu nodes=%u edges=%u first-tokens=%u\n", i,
              g.node_count, g.edge_count, g.nodes[0].cmd.token_count);
    ASSERT(count_internal_nodes(&g) == cases[i].node_count);
    ASSERT(count_internal_edges(&g) == cases[i].edge_count);
    if (error == SHELL_DEP_ETRUNC)
      ASSERT(g.status & SHELL_DEP_STATUS_TRUNCATED);
    if (error == SHELL_DEP_EPARSE)
      ASSERT(g.status == SHELL_DEP_STATUS_ERROR);
    if (cases[i].node_count > 0 && g.nodes[0].type == SHELL_NODE_CMD)
      ASSERT(g.nodes[0].cmd.token_count == cases[i].command_tokens);
    ASSERT(shell_dep_graph_validate(&g).valid);
  }

  shell_dep_limits_t cd_limits = SHELL_DEP_LIMITS_DEFAULT;
  shell_dep_graph_t g;
  ASSERT(shell_dep_graph_parse("cd /tmp && pwd", 14, "/home/user", &cd_limits,
                               &g) == SHELL_DEP_OK);
  ASSERT(count_type(&g, SHELL_NODE_CMD) == 2);
  ASSERT(count_edge_type(&g, SHELL_EDGE_CWD) == 1);
  ASSERT(count_edge_type(&g, SHELL_EDGE_ARG) == 1);
  ASSERT(count_edge_type(&g, SHELL_EDGE_AND) == 1);
  ASSERT_STR_EQ(get_cwd_str(&g, g.nodes[2].cmd.cwd_offset), "/tmp");
  ASSERT(shell_dep_graph_validate(&g).valid);
  pass_count++;
}

/* --- GRAPH INTEGRITY --- */

TEST(validation_matrix) {
  static const char *valid_commands[] = {
      "ls -la",
      "cmd1 | cmd2",
      "echo hello > out.txt",
      "FOO=bar cmd",
      "echo $(whoami)",
      "echo $(<file)",
      "cat <<EOF\nhello\nEOF",
      "cat <<< ''",
      "FOO= cmd",
      "cat /etc/passwd | grep root > /tmp/result.txt",
  };

  for (size_t i = 0; i < sizeof(valid_commands) / sizeof(valid_commands[0]);
       i++) {
    shell_dep_graph_t g;
    ASSERT(parse(valid_commands[i], &g) == SHELL_DEP_OK);
    shell_dep_graph_validation_t validation = shell_dep_graph_validate(&g);
    ASSERT(validation.valid);
    ASSERT(validation.error_count == 0);
  }

  shell_dep_graph_t g;
  ASSERT(parse("cmd1 | cmd2", &g) == SHELL_DEP_OK);
  ASSERT(g.edge_count > 0);
  g.edges[0].to = g.node_count;
  shell_dep_graph_validation_t validation = shell_dep_graph_validate(&g);
  ASSERT(!validation.valid);
  ASSERT(validation.error_count == 1);
  ASSERT(validation.errors[0].edge_idx == 0);
  ASSERT(strstr(validation.errors[0].msg, "OOB") != NULL);

  /* An environment read is no assignment, and an append assignment has a
   * value. */
  ASSERT(parse("[[ count -eq 0 ]]", &g) == SHELL_DEP_OK);
  uint32_t variable = UINT32_MAX;
  for (uint32_t n = 0; n < g.node_count; n++)
    if (g.nodes[n].type == SHELL_NODE_DOC &&
        g.nodes[n].doc.kind == SHELL_DOC_ENVVAR)
      variable = n;
  ASSERT(variable != UINT32_MAX && shell_dep_graph_validate(&g).valid);
  g.nodes[variable].doc.flags |= SHELL_DEP_DOC_FLAG_ENVVAR_APPEND;
  ASSERT(!shell_dep_graph_validate(&g).valid);
  ASSERT(parse("x+=1 true", &g) == SHELL_DEP_OK);
  variable = UINT32_MAX;
  for (uint32_t n = 0; n < g.node_count; n++)
    if (g.nodes[n].type == SHELL_NODE_DOC &&
        g.nodes[n].doc.kind == SHELL_DOC_ENVVAR)
      variable = n;
  ASSERT(variable != UINT32_MAX && shell_dep_graph_validate(&g).valid);
  g.nodes[variable].doc.value = NULL;
  g.nodes[variable].doc.value_len = 0;
  ASSERT(!shell_dep_graph_validate(&g).valid);

  /* A transient document keeps setup and no effective bytes. */
  ASSERT(parse("echo ok >out", &g) == SHELL_DEP_OK);
  uint32_t file = UINT32_MAX;
  for (uint32_t n = 0; n < g.node_count; n++)
    if (g.nodes[n].type == SHELL_NODE_DOC &&
        g.nodes[n].doc.kind == SHELL_DOC_FILE)
      file = n;
  ASSERT(file != UINT32_MAX && shell_dep_graph_validate(&g).valid);
  g.nodes[file].doc.flags |= SHELL_DEP_DOC_FLAG_TRANSIENT;
  ASSERT(!shell_dep_graph_validate(&g).valid);
  ASSERT(parse("exec 3>out; exec 3>&-", &g) == SHELL_DEP_OK);
  file = UINT32_MAX;
  for (uint32_t n = 0; n < g.node_count; n++)
    if (g.nodes[n].type == SHELL_NODE_DOC &&
        g.nodes[n].doc.kind == SHELL_DOC_FILE)
      file = n;
  ASSERT(file != UINT32_MAX && shell_dep_graph_validate(&g).valid);
  ASSERT(g.nodes[file].doc.flags & SHELL_DEP_DOC_FLAG_TRANSIENT);
  for (uint32_t e = 0; e < g.edge_count; e++)
    if (g.edges[e].type == SHELL_EDGE_FD_OPEN) {
      g.edges[e].type = SHELL_EDGE_SEQ;
      break;
    }
  validation = shell_dep_graph_validate(&g);
  bool document_error = false;
  for (uint32_t e = 0; e < validation.error_count; e++)
    document_error |= strstr(validation.errors[e].msg, "DOC node") != NULL;
  ASSERT(!validation.valid && document_error);

  /* Status bits are defined, and a pipeline joins two different stages. */
  ASSERT(parse("echo x", &g) == SHELL_DEP_OK);
  g.status |= UINT32_C(0x80000000);
  validation = shell_dep_graph_validate(&g);
  ASSERT(!validation.valid &&
         strstr(validation.errors[0].msg, "undefined bits") != NULL);
  g.status &= ~UINT32_C(0x80000000);
  ASSERT(shell_dep_graph_validate(&g).valid);
  g.nodes[0].cmd.pipe_stdin_source = 0;
  g.nodes[0].cmd.pipe_stdin_target = 0;
  validation = shell_dep_graph_validate(&g);
  ASSERT(!validation.valid &&
         strstr(validation.errors[0].msg, "pipe owner") != NULL);
  g.nodes[0].cmd.pipe_stdin_source = g.nodes[0].cmd.pipe_stdin_target =
      UINT32_MAX;

  /* A CWD offset starts a pool entry, group kinds are defined bits, and a
   * known-empty comparison operand has no resolved path. */
  ASSERT(parse("echo hi", &g) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&g).valid);
  g.nodes[0].cmd.group_kinds = 0x80;
  ASSERT(!shell_dep_graph_validate(&g).valid);
  g.nodes[0].cmd.group_kinds = 0;
  /* Depth and kinds follow the containment ancestry. */
  ASSERT(parse("{ ( echo x ); }", &g) == SHELL_DEP_OK);
  uint32_t nested = UINT32_MAX;
  for (uint32_t n = 0; n < g.node_count; n++)
    if (g.nodes[n].type == SHELL_NODE_CMD)
      nested = n;
  ASSERT(nested != UINT32_MAX && g.nodes[nested].cmd.group_depth == 2 &&
         g.nodes[nested].cmd.group_kinds ==
             (SHELL_GROUP_BRACE | SHELL_GROUP_SUBSHELL) &&
         shell_dep_graph_validate(&g).valid);
  g.nodes[nested].cmd.group_depth = 0;
  g.nodes[nested].cmd.group_kinds = 0;
  validation = shell_dep_graph_validate(&g);
  ASSERT(!validation.valid &&
         strstr(validation.errors[0].msg, "contradict containment") != NULL);
  ASSERT(parse_cwd("echo hi >out", "/tmp", &g) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&g).valid && g.nodes[0].cmd.cwd_known);
  g.nodes[0].cmd.cwd_offset++;
  validation = shell_dep_graph_validate(&g);
  ASSERT(!validation.valid &&
         strstr(validation.errors[0].msg, "inside a pool entry") != NULL);
  g.nodes[0].cmd.cwd_offset--;
  ASSERT(parse("[[ a -nt /tmp/b ]]", &g) == SHELL_DEP_OK);
  uint32_t comparison = UINT32_MAX, left = UINT32_MAX;
  for (uint32_t n = 0; n < g.node_count; n++)
    if (g.nodes[n].type == SHELL_NODE_FILE_COMPARISON)
      comparison = n;
  for (uint32_t e = 0; e < g.edge_count; e++)
    if (g.edges[e].type == SHELL_EDGE_FILE_LEFT)
      left = g.edges[e].to;
  ASSERT(comparison != UINT32_MAX && left != UINT32_MAX &&
         shell_dep_graph_validate(&g).valid);
  g.nodes[comparison].file_comparison.empty_operands = 1;
  ASSERT(!shell_dep_graph_validate(&g).valid);
  g.nodes[comparison].file_comparison.empty_operands = 0;
  g.nodes[left].doc.flags |= SHELL_DEP_DOC_FLAG_EXPANSION_FAILED;
  ASSERT(!shell_dep_graph_validate(&g).valid);
  g.nodes[left].doc.flags &= ~SHELL_DEP_DOC_FLAG_EXPANSION_FAILED;
  ASSERT(shell_dep_graph_validate(&g).valid);
  g.nodes[left].doc.flags |= SHELL_DEP_DOC_FLAG_RESOLVED_PATH;
  g.nodes[left].doc.value = "a";
  g.nodes[left].doc.value_len = 1;
  ASSERT(shell_dep_graph_validate(&g).valid);
  g.nodes[comparison].file_comparison.empty_operands = 1;
  validation = shell_dep_graph_validate(&g);
  ASSERT(!validation.valid &&
         strstr(validation.errors[0].msg, "empty operand") != NULL);

  ASSERT(parse("[[ '' -ef b ]]", &g) == SHELL_DEP_OK &&
         shell_dep_graph_validate(&g).valid);

  /* An absolute CWD classification needs an absolute entry. */
  ASSERT(parse_cwd("echo >out", "relative", &g) == SHELL_DEP_OK);
  uint32_t relative_file = UINT32_MAX;
  for (uint32_t n = 0; n < g.node_count; n++)
    if (g.nodes[n].type == SHELL_NODE_DOC &&
        g.nodes[n].doc.kind == SHELL_DOC_FILE)
      relative_file = n;
  ASSERT(relative_file != UINT32_MAX && g.nodes[relative_file].doc.cwd_known &&
         !g.nodes[relative_file].doc.cwd_absolute &&
         shell_dep_graph_validate(&g).valid);
  g.nodes[relative_file].doc.cwd_absolute = true;
  validation = shell_dep_graph_validate(&g);
  ASSERT(!validation.valid &&
         strstr(validation.errors[0].msg, "file CWD") != NULL);
  g.nodes[relative_file].doc.cwd_absolute = false;
  g.nodes[0].cmd.cwd_absolute = true;
  validation = shell_dep_graph_validate(&g);
  ASSERT(!validation.valid &&
         strstr(validation.errors[0].msg, "CWD entry is relative") != NULL);
  g.nodes[0].cmd.cwd_absolute = false;

  /* Only descriptors 0, 1 and 2 are inherited. */
  ASSERT(parse("echo x", &g) == SHELL_DEP_OK);
  uint32_t inherited = UINT32_MAX;
  for (uint32_t n = 0; n < g.node_count; n++)
    if (g.nodes[n].type == SHELL_NODE_FD && g.nodes[n].fd.number == 1)
      inherited = n;
  ASSERT(inherited != UINT32_MAX && shell_dep_graph_validate(&g).valid);
  g.nodes[inherited].fd.number = 3;
  validation = shell_dep_graph_validate(&g);
  ASSERT(!validation.valid &&
         strstr(validation.errors[0].msg, "inherited descriptor") != NULL);

  /* A command has one immediate container. */
  ASSERT(parse("{ :; }; { :; }", &g) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&g).valid);
  uint32_t first_group = UINT32_MAX, last_command = UINT32_MAX;
  for (uint32_t n = 0; n < g.node_count; n++) {
    if (g.nodes[n].type == SHELL_NODE_GROUP && first_group == UINT32_MAX)
      first_group = n;
    if (g.nodes[n].type == SHELL_NODE_CMD)
      last_command = n;
  }
  ASSERT(first_group != UINT32_MAX && last_command != UINT32_MAX);
  g.edges[g.edge_count++] = (shell_dep_edge_t){.type = SHELL_EDGE_GROUP,
                                               .dir = SHELL_DIR_FORWARD,
                                               .from = first_group,
                                               .to = last_command,
                                               .source_fd = SHELL_DEP_FD_NONE,
                                               .target_fd = SHELL_DEP_FD_NONE};
  validation = shell_dep_graph_validate(&g);
  ASSERT(!validation.valid);
  bool multiple_parents = false;
  for (uint32_t e = 0; e < validation.error_count; e++)
    multiple_parents |= strstr(validation.errors[e].msg,
                               "more than one containing group") != NULL;
  ASSERT(multiple_parents);

  /* A file whose name failed to expand was never opened. */
  ASSERT(parse("printf x >out", &g) == SHELL_DEP_OK);
  uint32_t output = UINT32_MAX;
  for (uint32_t n = 0; n < g.node_count; n++)
    if (g.nodes[n].type == SHELL_NODE_DOC &&
        g.nodes[n].doc.kind == SHELL_DOC_FILE)
      output = n;
  ASSERT(output != UINT32_MAX && shell_dep_graph_validate(&g).valid);
  g.nodes[output].doc.flags |= SHELL_DEP_DOC_FLAG_EXPANSION_FAILED;
  ASSERT(!shell_dep_graph_validate(&g).valid);

  /* A heredoc and a here-string are input resources: no output edge may end
   * at them. */
  static const char *const inputs[] = {"cat <<<x", "cat <<EOF\nx\nEOF\n"};
  for (size_t i = 0; i < sizeof(inputs) / sizeof(inputs[0]); i++) {
    ASSERT(parse(inputs[i], &g) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&g).valid);
    uint32_t read = UINT32_MAX;
    for (uint32_t e = 0; e < g.edge_count; e++)
      if (g.edges[e].type == SHELL_EDGE_READ &&
          g.nodes[g.edges[e].from].type == SHELL_NODE_DOC)
        read = e;
    ASSERT(read != UINT32_MAX);
    shell_dep_edge_t original = g.edges[read];
    for (int append = 0; append < 2; append++) {
      g.edges[read] = (shell_dep_edge_t){.type = append ? SHELL_EDGE_APPEND
                                                        : SHELL_EDGE_WRITE,
                                         .dir = SHELL_DIR_FORWARD,
                                         .from = original.to,
                                         .to = original.from,
                                         .source_fd = 1,
                                         .target_fd = SHELL_DEP_FD_NONE};
      ASSERT(!shell_dep_graph_validate(&g).valid);
    }
  }

  /* An environment assignment is no input resource: no READ or FD_OPEN edge
   * leaves it, and no FD_OPEN edge opens a heredoc for output. */
  ASSERT(parse("x=1", &g) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&g).valid);
  uint32_t env_edge = UINT32_MAX;
  for (uint32_t e = 0; e < g.edge_count; e++)
    if (g.nodes[g.edges[e].from].type == SHELL_NODE_DOC &&
        g.nodes[g.edges[e].from].doc.kind == SHELL_DOC_ENVVAR)
      env_edge = e;
  ASSERT(env_edge != UINT32_MAX);
  shell_dep_edge_t environment = g.edges[env_edge];
  static const shell_dep_edge_type_t input_types[] = {SHELL_EDGE_READ,
                                                      SHELL_EDGE_FD_OPEN};
  for (size_t i = 0; i < sizeof(input_types) / sizeof(input_types[0]); i++) {
    g.edges[env_edge] = (shell_dep_edge_t){.type = input_types[i],
                                           .dir = SHELL_DIR_FORWARD,
                                           .from = environment.from,
                                           .to = environment.to,
                                           .source_fd = SHELL_DEP_FD_NONE,
                                           .target_fd = 0};
    ASSERT(!shell_dep_graph_validate(&g).valid);
  }
  ASSERT(parse("cat <<<x", &g) == SHELL_DEP_OK);
  uint32_t string_read = UINT32_MAX;
  for (uint32_t e = 0; e < g.edge_count; e++)
    if (g.edges[e].type == SHELL_EDGE_READ &&
        g.nodes[g.edges[e].from].type == SHELL_NODE_DOC)
      string_read = e;
  ASSERT(string_read != UINT32_MAX);
  shell_dep_edge_t here = g.edges[string_read];
  g.edges[string_read] = (shell_dep_edge_t){.type = SHELL_EDGE_FD_OPEN,
                                            .dir = SHELL_DIR_FORWARD,
                                            .from = here.to,
                                            .to = here.from,
                                            .source_fd = 1,
                                            .target_fd = SHELL_DEP_FD_NONE};
  ASSERT(!shell_dep_graph_validate(&g).valid);

  /* A document of an unreachable compound redirect keeps no setup edge, so it
   * is no transient document and the graph validates. */
  static const char *const unreachable[] = {
      "false && { :; } {x}>/dev/null",
      "false && ( : ) {x}>/dev/null",
      "false && if :; then :; fi {x}>/dev/null",
  };
  for (size_t i = 0; i < sizeof(unreachable) / sizeof(unreachable[0]); i++) {
    ASSERT(parse(unreachable[i], &g) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&g).valid);
  }

  /* The stdin code is one of the four classifications. */
  ASSERT(parse("echo ok", &g) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&g).valid);
  g.nodes[0].cmd.stdin_code = (shell_dep_stdin_code_t)255;
  validation = shell_dep_graph_validate(&g);
  ASSERT(!validation.valid);
  ASSERT(validation.error_count == 1);
  ASSERT(strstr(validation.errors[0].msg, "stdin code") != NULL);

  ASSERT(parse("echo hello > out.txt", &g) == SHELL_DEP_OK);
  ASSERT(g.edge_count > 0);
  g.edges[0].type = SHELL_EDGE_READ;
  validation = shell_dep_graph_validate(&g);
  ASSERT(!validation.valid);
  ASSERT(validation.error_count == 1);
  ASSERT(strstr(validation.errors[0].msg, "type mismatch") != NULL);

  ASSERT(parse("echo $(<file)", &g) == SHELL_DEP_OK);
  ASSERT(count_internal_edges(&g) == 1);
  g.edges[0].source_fd = 0;
  g.edges[0].target_fd = SHELL_DEP_FD_NONE;
  validation = shell_dep_graph_validate(&g);
  ASSERT(!validation.valid);
  ASSERT(validation.error_count == 1);
  ASSERT(strstr(validation.errors[0].msg, "type mismatch") != NULL);

  ASSERT(parse("echo $(id)", &g) == SHELL_DEP_OK);
  ASSERT(count_internal_edges(&g) == 1);
  g.edges[0].flags = SHELL_DEP_EDGE_FLAG_SUBST_DYNAMIC_NAME;
  validation = shell_dep_graph_validate(&g);
  ASSERT(!validation.valid);
  ASSERT(validation.error_count == 1);
  ASSERT(strstr(validation.errors[0].msg, "type mismatch") != NULL);

  ASSERT(parse("echo $(id)", &g) == SHELL_DEP_OK);
  ASSERT(count_internal_edges(&g) == 1);
  g.edges[0].target_fd = 0;
  validation = shell_dep_graph_validate(&g);
  ASSERT(!validation.valid);
  ASSERT(validation.error_count == 1);
  ASSERT(strstr(validation.errors[0].msg, "type mismatch") != NULL);

  ASSERT(parse("cat <<EOF\n$(id)\nEOF", &g) == SHELL_DEP_OK);
  ASSERT(g.edge_count >= 2);
  uint32_t inline_substitution = UINT32_MAX;
  for (uint32_t edge = 0; edge < g.edge_count; edge++)
    if (g.edges[edge].type == SHELL_EDGE_SUBST &&
        (g.edges[edge].flags & SHELL_DEP_EDGE_FLAG_SUBST_SHELL_WORD) != 0 &&
        g.nodes[g.edges[edge].to].type == SHELL_NODE_DOC)
      inline_substitution = edge;
  ASSERT(inline_substitution != UINT32_MAX);
  g.edges[inline_substitution].flags = SHELL_DEP_EDGE_FLAG_NONE;
  validation = shell_dep_graph_validate(&g);
  ASSERT(!validation.valid);
  ASSERT(validation.error_count == 1);
  ASSERT(strstr(validation.errors[0].msg, "type mismatch") != NULL);

  ASSERT(parse("cmd1 | cmd2", &g) == SHELL_DEP_OK);
  ASSERT(count_internal_edges(&g) == 1);
  g.edges[0].source_fd = SHELL_DEP_FD_MAX + 1u;
  validation = shell_dep_graph_validate(&g);
  ASSERT(!validation.valid);
  ASSERT(validation.error_count == 1);
  ASSERT(strstr(validation.errors[0].msg, "descriptor outside") != NULL);

  ASSERT(parse("cat < /tmp/input", &g) == SHELL_DEP_OK);
  ASSERT(count_internal_edges(&g) == 1);
  g.edges[0].target_fd = SHELL_DEP_FD_MAX + 1u;
  validation = shell_dep_graph_validate(&g);
  ASSERT(!validation.valid);
  ASSERT(validation.error_count == 1);
  ASSERT(strstr(validation.errors[0].msg, "descriptor outside") != NULL);

  ASSERT(parse("ls", &g) == SHELL_DEP_OK);
  int command_index = find_first_cmd(&g);
  ASSERT(command_index >= 0);
  g.nodes[command_index].cmd.cwd_offset = (uint32_t)g.cwd_buf.len;
  validation = shell_dep_graph_validate(&g);
  ASSERT(!validation.valid);
  ASSERT(validation.error_count == 1);
  ASSERT(strstr(validation.errors[0].msg, "cwd_offset") != NULL);

  memset(&g, 0, sizeof(g));
  g.node_count = 1;
  g.nodes[0].type = SHELL_NODE_CMD;
  g.nodes[0].cmd.pipe_stdin_source = g.nodes[0].cmd.pipe_stdin_target =
      g.nodes[0].cmd.pipe_stdout_source = g.nodes[0].cmd.pipe_stdout_target =
          UINT32_MAX;
  g.cwd_buf.data[0] = 'x';
  g.cwd_buf.len = 1;
  validation = shell_dep_graph_validate(&g);
  ASSERT(!validation.valid && validation.error_count == 1);
  ASSERT(strstr(validation.errors[0].msg, "NUL-terminated") != NULL);

  ASSERT(parse("cmd1 | cmd2", &g) == SHELL_DEP_OK);
  g.edges[0].type = (shell_dep_edge_type_t)UINT32_MAX;
  validation = shell_dep_graph_validate(&g);
  ASSERT(!validation.valid);
  ASSERT(validation.error_count == 1);
  ASSERT(strstr(validation.errors[0].msg, "invalid edge type") != NULL);
  pass_count++;
}

/* ARG associates a command with a possible pathname and therefore only FILE
 * documents are valid endpoints. Preserve its intentionally undirected
 * orientation without permitting other document kinds to acquire path
 * semantics in a caller-supplied graph. */
TEST(validation_rejects_non_file_argument_documents) {
  static const struct {
    const char *source;
    shell_dep_doc_kind_t kind;
  } invalid[] = {
      {"NAME=value cmd", SHELL_DOC_ENVVAR},
      {"cat <<<payload", SHELL_DOC_HERESTRING},
      {"cat <<EOF\npayload\nEOF\n", SHELL_DOC_HEREDOC},
  };

  for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
    shell_dep_graph_t graph = {0};
    ASSERT(parse(invalid[i].source, &graph) == SHELL_DEP_OK);
    int command = find_first_cmd(&graph);
    int document = find_doc(&graph, invalid[i].kind);
    ASSERT(command >= 0 && document >= 0 &&
           graph.edge_count < SHELL_DEP_MAX_EDGES &&
           shell_dep_graph_validate(&graph).valid);
    for (unsigned reversed = 0; reversed < 2; reversed++) {
      shell_dep_graph_t malformed = graph;
      malformed.edges[malformed.edge_count++] = (shell_dep_edge_t){
          .type = SHELL_EDGE_ARG,
          .dir = SHELL_DIR_UNDIR,
          .from = reversed ? (uint32_t)document : (uint32_t)command,
          .to = reversed ? (uint32_t)command : (uint32_t)document,
          .source_fd = SHELL_DEP_FD_NONE,
          .target_fd = SHELL_DEP_FD_NONE,
      };
      shell_dep_graph_validation_t validation =
          shell_dep_graph_validate(&malformed);
      ASSERT(!validation.valid && validation.error_count >= 1);
    }
  }

  shell_dep_graph_t graph = {0};
  ASSERT(parse("cmd /tmp/argument", &graph) == SHELL_DEP_OK);
  uint32_t argument = UINT32_MAX;
  for (uint32_t edge = 0; edge < graph.edge_count; edge++)
    if (graph.edges[edge].type == SHELL_EDGE_ARG) {
      argument = edge;
      break;
    }
  ASSERT(argument != UINT32_MAX && shell_dep_graph_validate(&graph).valid);
  uint32_t from = graph.edges[argument].from;
  graph.edges[argument].from = graph.edges[argument].to;
  graph.edges[argument].to = from;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

/* Named descriptor identity is carried beside the public sentinel. Validate
 * both sides of that contract explicitly, including the close edge emitted
 * when an allocated descriptor is released. These guards prevent a malformed
 * caller-owned graph from silently conflating unrelated named descriptors. */
TEST(validation_rejects_malformed_named_fd_metadata) {
  shell_dep_graph_t graph = {0};
  ASSERT(parse("exec {out}>/tmp/out; printf bytes >&$out", &graph) ==
         SHELL_DEP_OK);
  uint32_t named_edge = UINT32_MAX;
  bool source_name = false;
  for (uint32_t edge = 0; edge < graph.edge_count; edge++) {
    if (graph.edges[edge].source_fd == SHELL_DEP_FD_NAMED) {
      named_edge = edge;
      source_name = true;
      break;
    }
    if (graph.edges[edge].target_fd == SHELL_DEP_FD_NAMED) {
      named_edge = edge;
      break;
    }
  }
  ASSERT(named_edge != UINT32_MAX);
  if (source_name) {
    graph.edges[named_edge].source_fd_name = NULL;
    graph.edges[named_edge].source_fd_name_len = 0;
  } else {
    graph.edges[named_edge].target_fd_name = NULL;
    graph.edges[named_edge].target_fd_name_len = 0;
  }
  shell_dep_graph_validation_t validation = shell_dep_graph_validate(&graph);
  ASSERT(!validation.valid && validation.error_count == 1);
  ASSERT(strstr(validation.errors[0].msg, "named descriptor") != NULL);

  /* The name is the identifier alone, never its braces or dollar. */
  ASSERT(parse("exec {out}>/tmp/out; printf bytes >&$out", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  bool widened = false;
  for (uint32_t edge = 0; edge < graph.edge_count && !widened; edge++) {
    shell_dep_edge_t *e = &graph.edges[edge];
    if (e->source_fd == SHELL_DEP_FD_NAMED) {
      e->source_fd_name--;
      e->source_fd_name_len += 2;
      widened = true;
    } else if (e->target_fd == SHELL_DEP_FD_NAMED) {
      e->target_fd_name--;
      e->target_fd_name_len += 2;
      widened = true;
    }
  }
  ASSERT(widened);
  validation = shell_dep_graph_validate(&graph);
  ASSERT(!validation.valid && validation.error_count == 1);
  ASSERT(strstr(validation.errors[0].msg, "malformed") != NULL);

  ASSERT(parse("exec {out}>/tmp/out; exec {out}>&-", &graph) == SHELL_DEP_OK);
  uint32_t close_edge = UINT32_MAX;
  for (uint32_t edge = 0; edge < graph.edge_count; edge++)
    if (graph.edges[edge].type == SHELL_EDGE_FD_CLOSE) {
      close_edge = edge;
      break;
    }
  ASSERT(close_edge != UINT32_MAX);
  graph.edges[close_edge].target_fd = 0;
  validation = shell_dep_graph_validate(&graph);
  ASSERT(!validation.valid && validation.error_count == 1);
  ASSERT(strstr(validation.errors[0].msg, "type mismatch") != NULL);
  pass_count++;
}

TEST(validation_rejects_ambiguous_fd_open_forms) {
  /* Every ordinary setup topology must reject the duplication marker. The
   * marker changes how Shellgate interprets the relation, so accepting it on
   * a document or process-substitution edge would be contradictory. */
  static const char *const ordinary_setups[] = {
      "exec 3>/tmp/fd-open-output",
      "exec 3</tmp/fd-open-input",
      "exec 3> >(cat)",
      "exec 3< <(printf bytes)",
  };
  for (uint32_t i = 0; i < sizeof(ordinary_setups) / sizeof(ordinary_setups[0]);
       i++) {
    shell_dep_graph_t graph = {0};
    ASSERT(parse(ordinary_setups[i], &graph) == SHELL_DEP_OK);
    uint32_t setup = UINT32_MAX;
    for (uint32_t edge = 0; edge < graph.edge_count; edge++)
      if (graph.edges[edge].type == SHELL_EDGE_FD_OPEN &&
          (graph.edges[edge].flags & SHELL_DEP_EDGE_FLAG_FD_OPEN_DUP) == 0) {
        setup = edge;
        break;
      }
    ASSERT(setup != UINT32_MAX);
    graph.edges[setup].flags |= SHELL_DEP_EDGE_FLAG_FD_OPEN_DUP;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }

  shell_dep_graph_t graph = {0};
  ASSERT(parse("exec 3>/tmp/fd-open-dup; exec 4>&3", &graph) == SHELL_DEP_OK);
  uint32_t duplicate = UINT32_MAX;
  for (uint32_t edge = 0; edge < graph.edge_count; edge++)
    if (graph.edges[edge].type == SHELL_EDGE_FD_OPEN &&
        (graph.edges[edge].flags & SHELL_DEP_EDGE_FLAG_FD_OPEN_DUP) != 0) {
      duplicate = edge;
      break;
    }
  ASSERT(duplicate != UINT32_MAX);
  graph.edges[duplicate].flags = SHELL_DEP_EDGE_FLAG_NONE;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_corrupt_counts_documents_and_endpoint_shapes) {
  shell_dep_graph_t graph = {0};
  shell_dep_graph_validation_t validation;

  graph.node_count = SHELL_DEP_MAX_NODES + 1u;
  validation = shell_dep_graph_validate(&graph);
  ASSERT(!validation.valid && validation.error_count == 1);
  ASSERT(strstr(validation.errors[0].msg, "node_count") != NULL);

  memset(&graph, 0, sizeof(graph));
  graph.edge_count = SHELL_DEP_MAX_EDGES + 1u;
  validation = shell_dep_graph_validate(&graph);
  ASSERT(!validation.valid && validation.error_count == 1);
  ASSERT(strstr(validation.errors[0].msg, "edge_count") != NULL);

  memset(&graph, 0, sizeof(graph));
  graph.cwd_buf.len = SHELL_DEP_CWD_BUF_SIZE + 1u;
  validation = shell_dep_graph_validate(&graph);
  ASSERT(!validation.valid && validation.error_count == 1);
  ASSERT(strstr(validation.errors[0].msg, "cwd_buf.len") != NULL);

  ASSERT(parse("cat < /tmp/input", &graph) == SHELL_DEP_OK);
  int document = find_doc(&graph, SHELL_DOC_FILE);
  ASSERT(document >= 0);
  graph.nodes[document].doc.kind = (shell_dep_doc_kind_t)UINT8_MAX;
  validation = shell_dep_graph_validate(&graph);
  ASSERT(!validation.valid && strstr(validation.errors[0].msg, "DOC node"));

  ASSERT(parse("cat < /tmp/input", &graph) == SHELL_DEP_OK);
  document = find_doc(&graph, SHELL_DOC_FILE);
  ASSERT(document >= 0);
  graph.nodes[document].doc.flags = SHELL_DEP_DOC_FLAG_HEREDOC_LITERAL;
  validation = shell_dep_graph_validate(&graph);
  ASSERT(!validation.valid && strstr(validation.errors[0].msg, "DOC node"));

  ASSERT(parse("cat < /tmp/input", &graph) == SHELL_DEP_OK);
  document = find_doc(&graph, SHELL_DOC_FILE);
  ASSERT(document >= 0);
  graph.nodes[document].doc.path = NULL;
  graph.nodes[document].doc.path_len = 1;
  validation = shell_dep_graph_validate(&graph);
  ASSERT(!validation.valid && strstr(validation.errors[0].msg, "DOC node"));

  ASSERT(parse("cat <<EOF\nbody\nEOF", &graph) == SHELL_DEP_OK);
  document = find_doc(&graph, SHELL_DOC_HEREDOC);
  ASSERT(document >= 0);
  graph.nodes[document].doc.flags |= SHELL_DEP_DOC_FLAG_DYNAMIC_NAME;
  validation = shell_dep_graph_validate(&graph);
  ASSERT(!validation.valid && strstr(validation.errors[0].msg, "DOC node"));

  ASSERT(parse("printf x > >(sh)", &graph) == SHELL_DEP_OK);
  int collector = find_endpoint(&graph);
  ASSERT(collector >= 0 && graph.nodes[collector].endpoint.reserved == 0);
  for (uint32_t edge = 0; edge < graph.edge_count; edge++)
    if (graph.edges[edge].to == (uint32_t)collector)
      graph.edges[edge].type = SHELL_EDGE_PIPE;
  validation = shell_dep_graph_validate(&graph);
  ASSERT(!validation.valid && strstr(validation.errors[0].msg, "ENDPOINT"));

  /* A redirected pipeline reader retains the producer through a terminal
   * endpoint. It accepts only incoming PIPE edges and no consumers. */
  ASSERT(parse("printf x | { cat; } < /tmp/input", &graph) == SHELL_DEP_OK);
  int terminal = -1;
  for (uint32_t i = 0; i < graph.node_count; i++)
    if (graph.nodes[i].type == SHELL_NODE_ENDPOINT &&
        graph.nodes[i].endpoint.reserved != 0)
      terminal = (int)i;
  ASSERT(terminal >= 0 && shell_dep_graph_validate(&graph).valid);
  for (uint32_t edge = 0; edge < graph.edge_count; edge++)
    if (graph.edges[edge].to == (uint32_t)terminal)
      graph.edges[edge].type = SHELL_EDGE_WRITE;
  validation = shell_dep_graph_validate(&graph);
  ASSERT(!validation.valid && strstr(validation.errors[0].msg, "ENDPOINT"));

  ASSERT(parse("printf x | { cat; } < /tmp/input", &graph) == SHELL_DEP_OK);
  terminal = -1;
  for (uint32_t i = 0; i < graph.node_count; i++)
    if (graph.nodes[i].type == SHELL_NODE_ENDPOINT &&
        graph.nodes[i].endpoint.reserved != 0)
      terminal = (int)i;
  ASSERT(terminal >= 0 && graph.edge_count < SHELL_DEP_MAX_EDGES);
  graph.edges[graph.edge_count++] = (shell_dep_edge_t){
      .from = (uint32_t)terminal,
      .to = 0,
      .type = SHELL_EDGE_SUBST,
      .dir = SHELL_DIR_FORWARD,
      .flags = SHELL_DEP_EDGE_FLAG_NONE,
      .source_fd = SHELL_DEP_FD_NONE,
      .target_fd = SHELL_DEP_FD_NONE,
  };
  validation = shell_dep_graph_validate(&graph);
  ASSERT(!validation.valid && strstr(validation.errors[0].msg, "ENDPOINT"));
  pass_count++;
}

TEST(validation_rejects_inconsistent_public_metadata) {
  shell_dep_graph_t graph;
  ASSERT(parse("echo x", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  graph.status = SHELL_DEP_STATUS_ERROR;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  memset(&graph, 0, sizeof(graph));
  graph.status = SHELL_DEP_STATUS_ERROR;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("echo x", &graph) == SHELL_DEP_OK);
  ASSERT(graph.cwd_buf.len < SHELL_DEP_CWD_BUF_SIZE);
  graph.cwd_buf.data[graph.cwd_buf.len++] = 'x';
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("echo x", &graph) == SHELL_DEP_OK);
  const char *original = graph.nodes[0].cmd.tokens[0];
  graph.nodes[0].cmd.tokens[0] = NULL;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.nodes[0].cmd.tokens[0] = original;
  graph.nodes[0].cmd.token_lens[0] = 0;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("echo ''", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);

  static const char *const expressions[] = {"((1))", "[[ x ]]"};
  for (size_t i = 0; i < sizeof(expressions) / sizeof(expressions[0]); i++) {
    ASSERT(parse(expressions[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    graph.nodes[0].cmd.stdin_code = SHELL_DEP_STDIN_CODE_EXECUTES;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }

  ASSERT(parse("[[ 'x+1' -eq 0 ]]", &graph) == SHELL_DEP_OK);
  int env = find_doc(&graph, SHELL_DOC_ENVVAR);
  ASSERT(env >= 0 && shell_dep_graph_validate(&graph).valid);
  static const char *const names[] = {"bad-name", "1name", "x\\\ny"};
  for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
    graph.nodes[env].doc.name = names[i];
    graph.nodes[env].doc.name_len = (uint32_t)strlen(names[i]);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_mismatched_expression_and_document_roles) {
  shell_dep_graph_t graph;
  ASSERT(parse("echo x", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  graph.nodes[0].cmd.arithmetic_expression = "1";
  graph.nodes[0].cmd.arithmetic_expression_length = 1;
  graph.nodes[0].cmd.arithmetic_truth = SHELL_ARITHMETIC_NONZERO;
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("((1))", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  graph.nodes[0].cmd.conditional_expression = "x";
  graph.nodes[0].cmd.conditional_expression_length = 1;
  graph.nodes[0].cmd.conditional_truth = SHELL_CONDITIONAL_TRUE;
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("[[ x ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(graph.nodes[0].cmd.conditional_operand_count == 1);
  graph.nodes[0].cmd.conditional_operands[1] = "unused";
  graph.nodes[0].cmd.conditional_operand_lengths[1] = 6;
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  static const struct {
    const char *source;
    shell_dep_doc_kind_t kind;
  } nonfiles[] = {{"cat <<<x", SHELL_DOC_HERESTRING},
                  {"cat <<EOF\nx\nEOF\n", SHELL_DOC_HEREDOC},
                  {"x=1", SHELL_DOC_ENVVAR}};
  for (size_t i = 0; i < sizeof(nonfiles) / sizeof(nonfiles[0]); i++) {
    /* The caller can reuse graph storage. Poison the otherwise-unused CWD
     * fields to ensure each document constructor initializes its payload. */
    for (uint32_t j = 0; j < SHELL_DEP_MAX_NODES; j++) {
      graph.nodes[j].doc.cwd_known = true;
      graph.nodes[j].doc.cwd_absolute = true;
      graph.nodes[j].doc.cwd_offset = 123;
    }
    ASSERT(parse(nonfiles[i].source, &graph) == SHELL_DEP_OK);
    int doc = find_doc(&graph, nonfiles[i].kind);
    ASSERT(doc >= 0 && shell_dep_graph_validate(&graph).valid);
    graph.nodes[doc].doc.cwd_known = true;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }

  ASSERT(parse("[[ -e a ]]", &graph) == SHELL_DEP_OK);
  int file = find_doc(&graph, SHELL_DOC_FILE);
  ASSERT(file >= 0 && shell_dep_graph_validate(&graph).valid);
  graph.nodes[file].doc.flags |= SHELL_DEP_DOC_FLAG_EXPANSION_FAILED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.nodes[file].doc.flags &= ~SHELL_DEP_DOC_FLAG_EXPANSION_FAILED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t relation = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].type == SHELL_EDGE_FILE_TEST) {
      relation = i;
      break;
    }
  ASSERT(relation != UINT32_MAX);
  shell_dep_edge_t *edge = &graph.edges[relation];
  edge->type = SHELL_EDGE_ARG;
  edge->dir = SHELL_DIR_UNDIR;
  edge->flags = 0;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  uint32_t from = edge->from;
  edge->from = edge->to;
  edge->to = from;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_duplicate_group_and_expression_effects) {
  shell_dep_graph_t graph;
  ASSERT(parse("{ { :; }; }", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t containment = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].type == SHELL_EDGE_GROUP &&
        graph.nodes[graph.edges[i].to].type == SHELL_NODE_GROUP)
      containment = i;
  ASSERT(containment != UINT32_MAX && graph.edge_count < SHELL_DEP_MAX_EDGES);
  graph.edges[graph.edge_count++] = graph.edges[containment];
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("x=1; ((1)); [[ -e a ]]; [[ a -ef b ]]", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t arithmetic = UINT32_MAX, conditional = UINT32_MAX;
  for (uint32_t i = 0; i < graph.node_count; i++) {
    if (graph.nodes[i].type != SHELL_NODE_CMD)
      continue;
    if (graph.nodes[i].cmd.kind == SHELL_COMMAND_ARITHMETIC)
      arithmetic = i;
    if (graph.nodes[i].cmd.kind == SHELL_COMMAND_CONDITIONAL)
      conditional = i;
  }
  ASSERT(arithmetic != UINT32_MAX && conditional != UINT32_MAX);
  unsigned checked = 0;
  for (uint32_t i = 0; i < graph.edge_count; i++) {
    shell_dep_edge_t original = graph.edges[i];
    if (original.type == SHELL_EDGE_FILE_TEST ||
        original.type == SHELL_EDGE_FILE_COMPARE) {
      graph.edges[i].from = arithmetic;
      ASSERT(!shell_dep_graph_validate(&graph).valid);
    } else if (original.type == SHELL_EDGE_ENV && original.flags == 0) {
      graph.edges[i].to = arithmetic;
      ASSERT(!shell_dep_graph_validate(&graph).valid);
      graph.edges[i].to = conditional;
      ASSERT(!shell_dep_graph_validate(&graph).valid);
    } else {
      continue;
    }
    checked++;
    graph.edges[i] = original;
  }
  ASSERT(checked == 3 && shell_dep_graph_validate(&graph).valid);

  /* An expression command reads no stdin, writes no stdout and does not change
   * the directory: its only byte output is the stderr of its own expansion
   * diagnostics, and its redirections only set descriptors up. */
  ASSERT(parse("cat <input; ((1)); [[ -n x ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t expressions[2] = {UINT32_MAX, UINT32_MAX};
  for (uint32_t i = 0; i < graph.node_count; i++) {
    if (graph.nodes[i].type != SHELL_NODE_CMD)
      continue;
    if (graph.nodes[i].cmd.kind == SHELL_COMMAND_ARITHMETIC)
      expressions[0] = i;
    if (graph.nodes[i].cmd.kind == SHELL_COMMAND_CONDITIONAL)
      expressions[1] = i;
  }
  ASSERT(expressions[0] != UINT32_MAX && expressions[1] != UINT32_MAX);
  unsigned stdin_reads = 0, stdout_writes = 0, stderr_writes = 0;
  for (uint32_t i = 0; i < graph.edge_count; i++) {
    shell_dep_edge_t original = graph.edges[i];
    for (unsigned k = 0; k < 2; k++) {
      if (original.type == SHELL_EDGE_READ) {
        graph.edges[i].to = expressions[k];
        ASSERT(!shell_dep_graph_validate(&graph).valid);
        stdin_reads += k == 0;
      } else if (original.type == SHELL_EDGE_WRITE && original.source_fd == 1) {
        graph.edges[i].from = expressions[k];
        ASSERT(!shell_dep_graph_validate(&graph).valid);
        stdout_writes += k == 0;
      } else if (original.type == SHELL_EDGE_WRITE && original.source_fd == 2) {
        /* Its diagnostics remain legitimate byte output. */
        graph.edges[i].from = expressions[k];
        ASSERT(shell_dep_graph_validate(&graph).valid);
        stderr_writes += k == 0;
      }
      graph.edges[i] = original;
    }
  }
  ASSERT(stdin_reads == 1 && stdout_writes == 1 && stderr_writes == 1);

  /* A CWD edge is the self-edge of a cd: neither an expression command nor a
   * link between two commands can carry one. */
  ASSERT(parse("cd /tmp; ((1)); [[ -n x ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  unsigned cwd_edges = 0;
  for (uint32_t i = 0; i < graph.edge_count; i++) {
    shell_dep_edge_t original = graph.edges[i];
    if (original.type != SHELL_EDGE_CWD)
      continue;
    ASSERT(original.from == original.to);
    for (unsigned k = 0; k < 2; k++) {
      graph.edges[i].from = graph.edges[i].to = expressions[k];
      ASSERT(!shell_dep_graph_validate(&graph).valid);
      graph.edges[i] = original;
    }
    graph.edges[i].to = expressions[0];
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    graph.edges[i] = original;
    cwd_edges++;
  }
  ASSERT(cwd_edges == 1 && shell_dep_graph_validate(&graph).valid);

  /* A literal arithmetic command cannot read a variable, whereas a conditional
   * expression can. */
  ASSERT(parse("[[ \"$x\" -eq 1 ]]; ((1))", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  unsigned variable_reads = 0;
  for (uint32_t i = 0; i < graph.edge_count; i++) {
    shell_dep_edge_t original = graph.edges[i];
    if (original.type != SHELL_EDGE_ENV ||
        original.flags != SHELL_DEP_EDGE_FLAG_ENV_READ)
      continue;
    for (uint32_t n = 0; n < graph.node_count; n++) {
      if (graph.nodes[n].type != SHELL_NODE_CMD)
        continue;
      graph.edges[i].to = n;
      bool arithmetic = graph.nodes[n].cmd.kind == SHELL_COMMAND_ARITHMETIC;
      ASSERT(shell_dep_graph_validate(&graph).valid == !arithmetic);
    }
    graph.edges[i] = original;
    variable_reads++;
  }
  ASSERT(variable_reads == 1 && shell_dep_graph_validate(&graph).valid);
  /* A conditional expression may still read scalar variables. */
  ASSERT(parse("((1)); [[ x -eq 1 ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_contradictory_conditional_summaries) {
  shell_dep_graph_t graph;
  ASSERT(parse("[[ -e path ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  unsigned checked = 0;
  for (uint32_t i = 0; i < graph.edge_count; i++) {
    if (graph.edges[i].type != SHELL_EDGE_FILE_TEST)
      continue;
    uint32_t saved = graph.edges[i].flags;
    graph.edges[i].flags = SHELL_DEP_EDGE_FLAG_FILE_TEST_DIRECTORY;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    graph.edges[i].flags = saved;
    checked++;
  }
  ASSERT(checked == 1 && shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("[[ a -nt b ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  checked = 0;
  for (uint32_t i = 0; i < graph.node_count; i++) {
    if (graph.nodes[i].type != SHELL_NODE_FILE_COMPARISON)
      continue;
    graph.nodes[i].file_comparison.predicates = SHELL_FILE_COMPARE_SAME;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    graph.nodes[i].file_comparison.predicates = SHELL_FILE_COMPARE_NEWER;
    checked++;
  }
  ASSERT(checked == 1 && shell_dep_graph_validate(&graph).valid);

  static const char *const empties[] = {"[[ '' -nt b ]]", "[[ a -ef '' ]]",
                                        "test '' -ot b"};
  for (size_t j = 0; j < sizeof(empties) / sizeof(empties[0]); j++) {
    ASSERT(parse(empties[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    checked = 0;
    for (uint32_t i = 0; i < graph.node_count; i++) {
      if (graph.nodes[i].type != SHELL_NODE_FILE_COMPARISON)
        continue;
      uint8_t saved = graph.nodes[i].file_comparison.empty_operands;
      ASSERT(saved != 0);
      graph.nodes[i].file_comparison.empty_operands = 0;
      ASSERT(!shell_dep_graph_validate(&graph).valid);
      graph.nodes[i].file_comparison.empty_operands = saved;
      checked++;
    }
    ASSERT(checked == 1 && shell_dep_graph_validate(&graph).valid);
  }

  ASSERT(parse("[[ x && y ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(graph.nodes[0].cmd.conditional_operand_count == 0);
  graph.nodes[0].cmd.conditional_negated = true;
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  /* Multi-primary expressions have no single-predicate summary. */
  ASSERT(parse("[[ -e a && b -nt c ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ ! -e a ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_expansion_of_literal_heredoc) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat <<EOF\n$(printf x)\nEOF\n", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int doc = find_doc(&graph, SHELL_DOC_HEREDOC);
  ASSERT(doc >= 0);
  bool expands = false;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    expands |= graph.edges[i].to == (uint32_t)doc &&
               graph.edges[i].type == SHELL_EDGE_SUBST &&
               graph.edges[i].flags == SHELL_DEP_EDGE_FLAG_SUBST_SHELL_WORD;
  ASSERT(expands);
  graph.nodes[doc].doc.flags |= SHELL_DEP_DOC_FLAG_HEREDOC_LITERAL;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat <<'EOF'\n$(printf x)\nEOF\n", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_dup_without_redirect_metadata) {
  shell_dep_graph_t graph;
  ASSERT(parse("exec 3>&1", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t owner = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].type == SHELL_EDGE_FD_OPEN &&
        graph.edges[i].flags == SHELL_DEP_EDGE_FLAG_FD_OPEN_DUP)
      owner = graph.edges[i].from;
  ASSERT(owner != UINT32_MAX && graph.nodes[owner].cmd.has_redirections);
  graph.nodes[owner].cmd.has_redirections = false;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_empty_unary_file_observation) {
  shell_dep_graph_t graph;
  ASSERT(parse("[[ -e path ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int doc = find_doc(&graph, SHELL_DOC_FILE);
  ASSERT(doc >= 0);
  graph.nodes[doc].doc.path = "''";
  graph.nodes[doc].doc.path_len = 2;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ -e '' ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ -e $path ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_word_expansion_into_arithmetic) {
  shell_dep_graph_t graph;
  ASSERT(parse("echo $(printf x); ((1))", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t arithmetic = UINT32_MAX, subst = UINT32_MAX;
  for (uint32_t i = 0; i < graph.node_count; i++)
    if (graph.nodes[i].type == SHELL_NODE_CMD &&
        graph.nodes[i].cmd.kind == SHELL_COMMAND_ARITHMETIC)
      arithmetic = i;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].type == SHELL_EDGE_SUBST &&
        graph.edges[i].flags == SHELL_DEP_EDGE_FLAG_SUBST_SHELL_WORD)
      subst = i;
  ASSERT(arithmetic != UINT32_MAX && subst != UINT32_MAX &&
         !graph.nodes[arithmetic].cmd.has_redirections);
  graph.edges[subst].to = arithmetic;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("((1)) >\"$(printf path)\"", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("((1)) <<<\"$(printf x)\"", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_malformed_unlinked_env_reference) {
  shell_dep_graph_t graph;
  ASSERT(parse("[[ \"$x\" -eq 1 ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int doc = find_doc(&graph, SHELL_DOC_ENVVAR);
  ASSERT(doc >= 0 && !graph.nodes[doc].doc.value);
  uint32_t read = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].from == (uint32_t)doc &&
        graph.edges[i].type == SHELL_EDGE_ENV &&
        graph.edges[i].flags == SHELL_DEP_EDGE_FLAG_ENV_READ)
      read = i;
  ASSERT(read != UINT32_MAX);
  graph.edges[read] = graph.edges[--graph.edge_count];
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  static const char *const names[] = {"bad-name", "1name", "x\\\ny"};
  for (size_t i = 0; i < sizeof(names) / sizeof(*names); i++) {
    graph.nodes[doc].doc.name = names[i];
    graph.nodes[doc].doc.name_len = (uint32_t)strlen(names[i]);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_substitution_from_failed_file) {
  shell_dep_graph_t graph;
  ASSERT(parse("echo $(<path)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int doc = find_doc(&graph, SHELL_DOC_FILE);
  ASSERT(doc >= 0);
  bool flow = false;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    flow |= graph.edges[i].from == (uint32_t)doc &&
            graph.edges[i].type == SHELL_EDGE_SUBST &&
            graph.edges[i].flags == SHELL_DEP_EDGE_FLAG_SUBST_SHELL_WORD;
  ASSERT(flow);
  graph.nodes[doc].doc.flags |= SHELL_DEP_DOC_FLAG_EXPANSION_FAILED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  /* Ordinary dynamic pathname substitutions remain valid. */
  ASSERT(parse("echo $(<\"$(echo x)\")", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_file_content_as_descriptor_route) {
  shell_dep_graph_t graph;
  ASSERT(parse("echo $(<path)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t subst = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].type == SHELL_EDGE_SUBST &&
        graph.nodes[graph.edges[i].from].type == SHELL_NODE_DOC)
      subst = i;
  ASSERT(subst != UINT32_MAX &&
         graph.edges[subst].flags == SHELL_DEP_EDGE_FLAG_SUBST_SHELL_WORD);
  graph.edges[subst].flags = SHELL_DEP_EDGE_FLAG_NONE;
  graph.edges[subst].target_fd = 0;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat < <(printf x)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_content_from_transient_file) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat <file <other; echo $(<path)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t transient = UINT32_MAX, subst = UINT32_MAX;
  for (uint32_t i = 0; i < graph.node_count; i++)
    if (graph.nodes[i].type == SHELL_NODE_DOC &&
        graph.nodes[i].doc.kind == SHELL_DOC_FILE &&
        (graph.nodes[i].doc.flags & SHELL_DEP_DOC_FLAG_TRANSIENT))
      transient = i;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].type == SHELL_EDGE_SUBST &&
        graph.nodes[graph.edges[i].from].type == SHELL_NODE_DOC)
      subst = i;
  ASSERT(transient != UINT32_MAX && subst != UINT32_MAX);
  graph.edges[subst].from = transient;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  /* A transient redirect can still receive pathname-selection bytes. */
  ASSERT(parse("cat >\"$(printf path)\" >other", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_filename_expansion_cycles) {
  shell_dep_graph_t graph;
  ASSERT(parse("echo $(<\"$(printf x)\")", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t name_edge = UINT32_MAX, word_edge = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++) {
    if (graph.edges[i].type != SHELL_EDGE_SUBST)
      continue;
    if (graph.edges[i].flags == SHELL_DEP_EDGE_FLAG_SUBST_DYNAMIC_NAME)
      name_edge = i;
    if (graph.edges[i].flags == SHELL_DEP_EDGE_FLAG_SUBST_SHELL_WORD &&
        graph.nodes[graph.edges[i].from].type == SHELL_NODE_DOC)
      word_edge = i;
  }
  ASSERT(name_edge != UINT32_MAX && word_edge != UINT32_MAX);
  ASSERT(graph.edges[name_edge].to == graph.edges[word_edge].from);
  shell_dep_edge_t original = graph.edges[name_edge];
  graph.edges[name_edge].from = original.to;
  graph.edges[name_edge].source_fd = SHELL_DEP_FD_NONE;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.edges[name_edge] = original;
  /* A cycle crossing the two flagged SUBST kinds is also impossible. */
  graph.edges[name_edge].from = graph.edges[word_edge].to;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.edges[name_edge] = original;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_synchronous_background_source) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat & cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t source = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].type == SHELL_EDGE_BACKGROUND)
      source = graph.edges[i].from;
  ASSERT(source != UINT32_MAX && graph.nodes[source].type == SHELL_NODE_CMD &&
         graph.nodes[source].cmd.backgrounded);
  graph.nodes[source].cmd.backgrounded = false;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat | cat & cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat && cat & cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("{ cat; } & cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_ambiguous_conditional_primary_operator) {
  shell_dep_graph_t graph;
  ASSERT(parse("[[ -e a && -d b ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t unary = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].type == SHELL_EDGE_FILE_TEST)
      unary = i;
  ASSERT(unary != UINT32_MAX);
  ASSERT(graph.nodes[graph.edges[unary].from].cmd.conditional_operand_count ==
         0);
  graph.edges[unary].flags |= SHELL_DEP_EDGE_FLAG_FILE_TEST_EXECUTABLE;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ a -nt b && c -ot d ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t comparison = UINT32_MAX;
  for (uint32_t i = 0; i < graph.node_count; i++)
    if (graph.nodes[i].type == SHELL_NODE_FILE_COMPARISON)
      comparison = i;
  ASSERT(comparison != UINT32_MAX);
  graph.nodes[comparison].file_comparison.predicates |= SHELL_FILE_COMPARE_SAME;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  /* The operator can actually be ambiguous in an argv-based test. */
  ASSERT(parse("test \"$op\" path", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("test a \"$op\" b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_multiple_environment_owners) {
  shell_dep_graph_t graph;
  ASSERT(parse("x=1; cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t env = UINT32_MAX, other = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].type == SHELL_EDGE_ENV)
      env = i;
  ASSERT(env != UINT32_MAX && graph.nodes[graph.edges[env].from].doc.value);
  for (uint32_t i = 0; i < graph.node_count; i++)
    if (graph.nodes[i].type == SHELL_NODE_CMD && i != graph.edges[env].to)
      other = i;
  ASSERT(other != UINT32_MAX && graph.edge_count < SHELL_DEP_MAX_EDGES);
  graph.edges[graph.edge_count] = graph.edges[env];
  graph.edges[graph.edge_count++].to = other;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.edge_count--;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("false && x=1; x=2; x=3", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ \"$x\" -eq 1 ]]; [[ \"$x\" -eq 2 ]]", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_wrappers_on_expression_commands) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {"((1))", "[[ x ]]"};
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); j++) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    ASSERT(graph.nodes[0].type == SHELL_NODE_CMD &&
           graph.nodes[0].cmd.kind != SHELL_COMMAND_SIMPLE);
    ASSERT(!graph.nodes[0].cmd.effective_command_known);
    graph.nodes[0].cmd.effective_command_wrapper = SHELL_DEP_COMMAND_EXEC;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    graph.nodes[0].cmd.effective_command_wrapper = SHELL_DEP_COMMAND_DIRECT;
    graph.nodes[0].cmd.effective_command_token = 1;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("command echo x; builtin :; exec cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(implicit_pipeline_duplication_validates) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {"exec |& cat", "command exec |& cat",
                                        "exec |& (cat)", "exec 1>out |& cat"};
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); j++) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    bool found = false;
    for (uint32_t i = 0; i < graph.edge_count; i++)
      found |= graph.edges[i].type == SHELL_EDGE_FD_OPEN &&
               graph.edges[i].flags == SHELL_DEP_EDGE_FLAG_FD_OPEN_DUP &&
               graph.edges[i].source_fd == 1 && graph.edges[i].target_fd == 2;
    ASSERT(found);
  }
  pass_count++;
}

TEST(validation_rejects_empty_file_open) {
  static const char *const sources[] = {"cat <path", "cat >path", "exec 3<path",
                                        "echo $(<path)"};
  shell_dep_graph_t graph;
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); j++) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int doc = find_doc(&graph, SHELL_DOC_FILE);
    ASSERT(doc >= 0);
    graph.nodes[doc].doc.path = "''";
    graph.nodes[doc].doc.path_len = 2;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("[[ '' -nt b ]]; false && cat <''", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_shared_comparison_operand) {
  shell_dep_graph_t graph;
  ASSERT(parse("[[ a -nt b ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t left = UINT32_MAX, right = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++) {
    if (graph.edges[i].type == SHELL_EDGE_FILE_LEFT)
      left = i;
    if (graph.edges[i].type == SHELL_EDGE_FILE_RIGHT)
      right = i;
  }
  ASSERT(left != UINT32_MAX && right != UINT32_MAX &&
         graph.edges[left].to != graph.edges[right].to);
  graph.edges[right].to = graph.edges[left].to;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ a -ef a ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_argument_cwd_contradiction) {
  shell_dep_graph_t graph;
  ASSERT(parse_cwd("cd /tmp && cat ./arg", "/base", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t owner = UINT32_MAX, document = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++) {
    const shell_dep_edge_t *edge = &graph.edges[i];
    if (edge->type == SHELL_EDGE_ARG &&
        graph.nodes[edge->to].doc.path_len == 5 &&
        memcmp(graph.nodes[edge->to].doc.path, "./arg", 5) == 0) {
      owner = edge->from;
      document = edge->to;
    }
  }
  ASSERT(owner != UINT32_MAX && document != UINT32_MAX);
  ASSERT(graph.nodes[owner].cmd.cwd_known &&
         graph.nodes[document].doc.cwd_known &&
         graph.nodes[document].doc.cwd_offset != graph.nodes[0].cmd.cwd_offset);
  graph.nodes[document].doc.cwd_offset = graph.nodes[0].cmd.cwd_offset;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_argument_document_byte_flow) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat ./arg <input", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t arg = UINT32_MAX, read = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++) {
    if (graph.edges[i].type == SHELL_EDGE_ARG)
      arg = i;
    if (graph.edges[i].type == SHELL_EDGE_READ &&
        graph.nodes[graph.edges[i].from].type == SHELL_NODE_DOC)
      read = i;
  }
  ASSERT(arg != UINT32_MAX && read != UINT32_MAX &&
         graph.edges[arg].to != graph.edges[read].from);
  graph.edges[read].from = graph.edges[arg].to;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat ./file <./file", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("test -e ./file", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_competing_list_connectors) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat && cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t connector = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].type == SHELL_EDGE_AND)
      connector = i;
  ASSERT(connector != UINT32_MAX && graph.edge_count < SHELL_DEP_MAX_EDGES);
  graph.edges[graph.edge_count] = graph.edges[connector];
  graph.edges[graph.edge_count++].type = SHELL_EDGE_OR;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat && cat || cat; { cat; } & cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_claimed_filesystem_truth) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {"[[ -e path ]]", "[[ ! -d path ]]",
                                        "[[ a -nt b ]]", "[[ a -ef a ]]"};
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); j++) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    ASSERT(graph.nodes[0].cmd.conditional_truth == SHELL_CONDITIONAL_UNKNOWN);
    graph.nodes[0].cmd.conditional_truth = SHELL_CONDITIONAL_TRUE;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    graph.nodes[0].cmd.conditional_truth = SHELL_CONDITIONAL_FALSE;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("[[ -e '' ]]; [[ -e path || x ]]; [[ '' -ef '' ]]", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_collected_expansion_cycle) {
  shell_dep_graph_t graph;
  ASSERT(parse("echo $(cat; cat)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t subst = UINT32_MAX, producer = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].type == SHELL_EDGE_SUBST &&
        graph.nodes[graph.edges[i].from].type == SHELL_NODE_ENDPOINT)
      subst = i;
  ASSERT(subst != UINT32_MAX);
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].type == SHELL_EDGE_WRITE &&
        graph.edges[i].to == graph.edges[subst].from)
      producer = graph.edges[i].from;
  ASSERT(producer != UINT32_MAX && producer != graph.edges[subst].to);
  graph.edges[subst].to = producer;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("echo $(cat; cat $(cat; cat))", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_shared_argument_document) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat ./arg; cat ./other", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t first = UINT32_MAX, second = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++) {
    if (graph.edges[i].type != SHELL_EDGE_ARG)
      continue;
    if (first == UINT32_MAX)
      first = i;
    else
      second = i;
  }
  ASSERT(first != UINT32_MAX && second != UINT32_MAX &&
         graph.edges[first].to != graph.edges[second].to);
  graph.edges[second].to = graph.edges[first].to;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat ./arg ./arg; cat ./arg", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_predicate_cwd_contradiction) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {"cd /tmp && [[ -e path ]]",
                                        "cd /tmp && [[ a -nt b ]]",
                                        "cd /tmp && test -e path"};
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); j++) {
    ASSERT(parse_cwd(sources[j], "/base", &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t doc = UINT32_MAX;
    for (uint32_t i = 0; i < graph.edge_count; i++)
      if (graph.edges[i].type == SHELL_EDGE_FILE_TEST ||
          graph.edges[i].type == SHELL_EDGE_FILE_LEFT)
        doc = graph.edges[i].to;
    ASSERT(doc != UINT32_MAX && graph.nodes[doc].doc.cwd_known &&
           graph.nodes[doc].doc.cwd_offset != graph.nodes[0].cmd.cwd_offset);
    graph.nodes[doc].doc.cwd_offset = graph.nodes[0].cmd.cwd_offset;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_predicate_document_byte_flow) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {"[[ -e probe ]]; cat <input",
                                        "[[ a -nt b ]]; cat <input"};
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); j++) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t doc = UINT32_MAX, read = UINT32_MAX;
    for (uint32_t i = 0; i < graph.edge_count; i++) {
      if (graph.edges[i].type == SHELL_EDGE_FILE_TEST ||
          graph.edges[i].type == SHELL_EDGE_FILE_RIGHT)
        doc = graph.edges[i].to;
      if (graph.edges[i].type == SHELL_EDGE_READ &&
          graph.nodes[graph.edges[i].from].type == SHELL_NODE_DOC)
        read = i;
    }
    ASSERT(doc != UINT32_MAX && read != UINT32_MAX &&
           doc != graph.edges[read].from);
    graph.edges[read].from = doc;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("[[ -e path ]]; cat <path", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_cross_group_list_connector) {
  shell_dep_graph_t graph;
  ASSERT(parse("{ cat; cat; }; cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t outer = UINT32_MAX, child = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++) {
    if (graph.edges[i].type == SHELL_EDGE_SEQ &&
        graph.nodes[graph.edges[i].from].type == SHELL_NODE_GROUP)
      outer = i;
    if (graph.edges[i].type == SHELL_EDGE_GROUP)
      child = graph.edges[i].to;
  }
  ASSERT(outer != UINT32_MAX && child != UINT32_MAX &&
         child != graph.edges[outer].to);
  graph.edges[outer].from = child;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("{ cat; { cat; }; }; (cat && cat)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_incorrect_empty_comparison_truth) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {"[[ '' -ef b ]]", "[[ ! '' -ef b ]]",
                                        "[[ '' -nt b ]]", "[[ a -ot '' ]]",
                                        "[[ a -nt '' ]]", "[[ '' -ot b ]]"};
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); j++) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    shell_conditional_truth_t truth = j == 1  ? SHELL_CONDITIONAL_TRUE
                                      : j < 4 ? SHELL_CONDITIONAL_FALSE
                                              : SHELL_CONDITIONAL_UNKNOWN;
    ASSERT(graph.nodes[0].cmd.conditional_truth == truth);
    graph.nodes[0].cmd.conditional_truth = truth == SHELL_CONDITIONAL_TRUE
                                               ? SHELL_CONDITIONAL_FALSE
                                               : SHELL_CONDITIONAL_TRUE;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    if (truth == SHELL_CONDITIONAL_UNKNOWN) {
      graph.nodes[0].cmd.conditional_truth = SHELL_CONDITIONAL_FALSE;
      ASSERT(!shell_dep_graph_validate(&graph).valid);
    }
  }
  pass_count++;
}

TEST(spaced_duplicate_followed_by_redirect) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {": >& 2>&1", "( : ) <& 0>&1",
                                        "echo hi >& 2>file"};
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); j++) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  int file = find_doc(&graph, SHELL_DOC_FILE);
  ASSERT(file >= 0);
  bool stdout_file = false;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    stdout_file |= graph.edges[i].type == SHELL_EDGE_WRITE &&
                   graph.edges[i].to == (uint32_t)file &&
                   graph.edges[i].source_fd == 1;
  ASSERT(stdout_file);
  pass_count++;
}

TEST(group_herestring_final_backslash) {
  static const struct {
    const char *source, *operand;
  } cases[] = {{"{ :; } <<<abc\\", "abc\\"},
               {"{ :; } <<<\\", "\\"},
               {"{ :; } <<<abc", "abc"}};
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    shell_dep_graph_t graph;
    ASSERT(parse(cases[i].source, &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    ASSERT(count_doc_kind(&graph, SHELL_DOC_HERESTRING) == 1);
    int doc = find_doc(&graph, SHELL_DOC_HERESTRING);
    ASSERT(doc >= 0);
    ASSERT_STRN_EQ(graph.nodes[doc].doc.value, graph.nodes[doc].doc.value_len,
                   cases[i].operand);
  }
  pass_count++;
}

TEST(validation_rejects_missing_here_string_word) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat <<<payload", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int doc = find_doc(&graph, SHELL_DOC_HERESTRING);
  ASSERT(doc >= 0 && graph.nodes[doc].doc.value_len > 0);
  graph.nodes[doc].doc.value_len = 0;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.nodes[doc].doc.value = NULL;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat <<<''", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_empty_measured_command_span) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {"time ((1))", "time [[ x ]]",
                                        "time >out"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int timer = find_time(&graph);
    ASSERT(timer >= 0 && graph.nodes[timer].time.length > 0);
    graph.nodes[timer].time.length = 0;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("time", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_close_without_redirect_metadata) {
  shell_dep_graph_t graph;
  ASSERT(parse("exec 3>&-", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t owner = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].type == SHELL_EDGE_FD_CLOSE)
      owner = graph.edges[i].from;
  ASSERT(owner != UINT32_MAX && graph.nodes[owner].cmd.has_redirections);
  graph.nodes[owner].cmd.has_redirections = false;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_inconsistent_effective_command_position) {
  shell_dep_graph_t graph;
  ASSERT(parse("echo x", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int cmd = find_first_cmd(&graph);
  ASSERT(cmd >= 0 && graph.nodes[cmd].cmd.effective_command_known);
  ASSERT(graph.nodes[cmd].cmd.effective_command_wrapper ==
         SHELL_DEP_COMMAND_DIRECT);
  graph.nodes[cmd].cmd.effective_command_token = 1;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("command echo x", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  cmd = find_first_cmd(&graph);
  ASSERT(cmd >= 0 && graph.nodes[cmd].cmd.effective_command_known &&
         graph.nodes[cmd].cmd.effective_command_token > 0);
  graph.nodes[cmd].cmd.effective_command_token = 0;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_duplicate_single_primary_observations) {
  shell_dep_graph_t graph;
  ASSERT(parse("[[ -e path ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t test = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].type == SHELL_EDGE_FILE_TEST)
      test = i;
  ASSERT(test != UINT32_MAX && graph.edge_count < SHELL_DEP_MAX_EDGES);
  graph.edges[graph.edge_count++] = graph.edges[test];
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("[[ a -nt b ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t comparison = UINT32_MAX;
  for (uint32_t i = 0; i < graph.node_count; i++)
    if (graph.nodes[i].type == SHELL_NODE_FILE_COMPARISON)
      comparison = i;
  ASSERT(comparison != UINT32_MAX && graph.node_count < SHELL_DEP_MAX_NODES &&
         graph.edge_count <= SHELL_DEP_MAX_EDGES - 3);
  uint32_t copy = graph.node_count++;
  graph.nodes[copy] = graph.nodes[comparison];
  uint32_t count = graph.edge_count;
  for (uint32_t i = 0; i < count; i++) {
    shell_dep_edge_t relation = graph.edges[i];
    if (relation.from == comparison) {
      relation.from = copy;
      graph.edges[graph.edge_count++] = relation;
    } else if (relation.to == comparison) {
      relation.to = copy;
      graph.edges[graph.edge_count++] = relation;
    }
  }
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ -e a && b -nt c ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_invalid_terminal_pipe_reader) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat | cat <in", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t pipe = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].type == SHELL_EDGE_PIPE &&
        graph.nodes[graph.edges[i].to].type == SHELL_NODE_ENDPOINT)
      pipe = i;
  ASSERT(pipe != UINT32_MAX && graph.edges[pipe].target_fd == 0);
  graph.edges[pipe].target_fd = 1;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_missing_operand_and_effect_facts) {
  shell_dep_graph_t graph;
  ASSERT(parse("[[ '' ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  graph.nodes[0].cmd.conditional_operand_lengths[0] = 0;
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("[[ x == y ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  graph.nodes[0].cmd.conditional_operand_lengths[1] = 0;
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("[[ x ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  graph.nodes[0].cmd.conditional_expression_length = 0;
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("[[ x -eq 1 ]]", &graph) == SHELL_DEP_OK);
  ASSERT(graph.nodes[0].cmd.conditional_arithmetic_unresolved &&
         (graph.status & SHELL_DEP_STATUS_UNRESOLVED_ARITHMETIC));
  ASSERT(shell_dep_graph_validate(&graph).valid);
  graph.status &= ~SHELL_DEP_STATUS_UNRESOLVED_ARITHMETIC;
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("echo /file", &graph) == SHELL_DEP_OK);
  int file = find_file_doc(&graph, "/file");
  ASSERT(file >= 0 && shell_dep_graph_validate(&graph).valid);
  graph.nodes[file].doc.flags |= SHELL_DEP_DOC_FLAG_EXPANSION_FAILED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  for (uint32_t i = 0; i < graph.edge_count; i++) {
    if (graph.edges[i].type == SHELL_EDGE_ARG) {
      uint32_t from = graph.edges[i].from;
      graph.edges[i].from = graph.edges[i].to;
      graph.edges[i].to = from;
    }
  }
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("x+=1", &graph) == SHELL_DEP_OK);
  int env = find_doc(&graph, SHELL_DOC_ENVVAR);
  ASSERT(env >= 0 && shell_dep_graph_validate(&graph).valid);
  graph.nodes[env].doc.flags &= ~SHELL_DEP_DOC_FLAG_ENVVAR_APPEND;
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("x=1", &graph) == SHELL_DEP_OK);
  env = find_doc(&graph, SHELL_DOC_ENVVAR);
  ASSERT(env >= 0 && shell_dep_graph_validate(&graph).valid);
  graph.nodes[env].doc.flags |= SHELL_DEP_DOC_FLAG_ENVVAR_APPEND;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.nodes[env].doc.flags &= ~SHELL_DEP_DOC_FLAG_ENVVAR_APPEND;
  static const char malformed[] = "bad-name=1";
  shell_dep_doc_t *doc = &graph.nodes[env].doc;
  doc->name = malformed;
  doc->name_len = 8;
  doc->value = malformed + 9;
  doc->value_len = 1;
  size_t name_length = 0;
  ASSERT(!shell_dep_doc_env_name_length(doc, &name_length));
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_inactive_command_identity) {
  shell_dep_graph_t graph;
  ASSERT(parse("((1))", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int cmd = find_first_cmd(&graph);
  ASSERT(cmd >= 0 && !graph.nodes[cmd].cmd.effective_command_known);
  graph.nodes[cmd].cmd.effective_command_wrapper = SHELL_DEP_COMMAND_EXEC;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.nodes[cmd].cmd.effective_command_wrapper = SHELL_DEP_COMMAND_DIRECT;
  graph.nodes[cmd].cmd.effective_command_token = 1;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("command -v echo", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(cwd_capacity_never_invents_identity) {
  shell_dep_graph_t graph;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  static const struct {
    const char *source, *cwd;
    uint32_t capacity;
  } cases[] = {
      {"cat ./out /absolute", "/long/base", 5},
      {"cd /a/long/dir && cd /another/long/dir && cat ./out /absolute", "/base",
       7},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    limits.cwd_buf_size = cases[i].capacity;
    ASSERT(shell_dep_graph_parse(cases[i].source, strlen(cases[i].source),
                                 cases[i].cwd, &limits,
                                 &graph) == SHELL_DEP_ETRUNC);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int cat = find_cmd_tokens(&graph, "cat", "./out");
    int relative = find_file_doc(&graph, "./out");
    int absolute = find_file_doc(&graph, "/absolute");
    ASSERT(cat >= 0 && relative >= 0 && absolute >= 0);
    ASSERT(!graph.nodes[cat].cmd.cwd_known &&
           !graph.nodes[cat].cmd.cwd_absolute &&
           !graph.nodes[relative].doc.cwd_known);
    char identity[32] = "unchanged";
    shell_dep_file_identity_t facts = {0};
    ASSERT(
        !shell_dep_doc_file_identity_write(&graph, &graph.nodes[relative].doc,
                                           identity, sizeof(identity), &facts));
    ASSERT_STR_EQ(identity, "unchanged");
    ASSERT(shell_dep_doc_file_identity_write(&graph, &graph.nodes[absolute].doc,
                                             identity, sizeof(identity),
                                             &facts));
    ASSERT(facts.absolute && strcmp(identity, "/absolute") == 0);
  }
  /* A later successful insertion must still recover certainty, even when
   * an earlier operation exhausted the pool for a longer pathname. */
  static const char recover[] = "cd /too/long && cd / && cat ./out";
  limits.cwd_buf_size = 8;
  ASSERT(shell_dep_graph_parse(recover, sizeof(recover) - 1, "/base", &limits,
                               &graph) == SHELL_DEP_ETRUNC);
  int relative = find_file_doc(&graph, "./out");
  ASSERT(relative >= 0 && shell_dep_graph_validate(&graph).valid);
  char identity[32];
  shell_dep_file_identity_t facts = {0};
  ASSERT(shell_dep_doc_file_identity_write(&graph, &graph.nodes[relative].doc,
                                           identity, sizeof(identity), &facts));
  ASSERT(facts.absolute && strcmp(identity, "/out") == 0);
  pass_count++;
}

TEST(command_token_capacity) {
  static const unsigned counts[] = {32, 33, 47, 48, 49};
  shell_dep_graph_t *graph = malloc(sizeof(*graph));
  shell_source_result_t *draft = malloc(sizeof(*draft));
  ASSERT(graph && draft);
  for (unsigned c = 0; c < sizeof(counts) / sizeof(*counts); ++c) {
    char source[256] = "cmd";
    size_t length = 3;
    for (unsigned i = 1; i < counts[c]; ++i) {
      memcpy(source + length, " a", 2);
      length += 2;
    }
    source[length] = 0;
    bool fits = counts[c] <= SHELL_DEP_MAX_TOKENS;
    ASSERT(parse(source, graph) == (fits ? SHELL_DEP_OK : SHELL_DEP_ETRUNC));
    ASSERT(shell_dep_graph_validate(graph).valid);
    if (fits)
      ASSERT(graph->nodes[0].cmd.token_count == counts[c]);
    else
      ASSERT(graph->node_count == 0 && graph->edge_count == 0 &&
             graph->cwd_buf.len == 0);
    ASSERT(shell_parse_draft(source, length, NULL, draft) ==
           (fits ? SHELL_SOURCE_COMPLETE : SHELL_SOURCE_TRUNCATED));
    if (fits)
      ASSERT(draft->headers[0].word_count == counts[c]);
    shell_dep_limits_t smaller = SHELL_DEP_LIMITS_DEFAULT;
    smaller.max_tokens_per_cmd = 32;
    ASSERT(shell_dep_graph_parse(source, length, ".", &smaller, graph) ==
           (counts[c] == 32 ? SHELL_DEP_OK : SHELL_DEP_ETRUNC));
  }
  free(draft);
  free(graph);
  pass_count++;
}

/* Each mutation starts with a graph accepted from supported source syntax. */
static uint32_t validation_find_edge(const shell_dep_graph_t *graph,
                                     shell_dep_edge_type_t type) {
  for (uint32_t i = 0; i < graph->edge_count; ++i)
    if (graph->edges[i].type == type)
      return i;
  return UINT32_MAX;
}

TEST(validation_rejects_open_without_redirect_metadata) {
  static const char *const sources[] = {"exec 3>out", "exec 3<input",
                                        "exec 3>&1"};
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = validation_find_edge(&graph, SHELL_EDGE_FD_OPEN);
    ASSERT(edge != UINT32_MAX);
    int owner = find_first_cmd(&graph);
    ASSERT(owner >= 0 && graph.nodes[owner].cmd.has_redirections);
    graph.nodes[owner].cmd.has_redirections = false;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_orphan_environment_read) {
  shell_dep_graph_t graph;
  ASSERT(parse("[[ x -eq 1 ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = validation_find_edge(&graph, SHELL_EDGE_ENV);
  ASSERT(edge != UINT32_MAX);
  ASSERT(graph.edges[edge].flags == SHELL_DEP_EDGE_FLAG_ENV_READ);
  uint32_t doc = graph.edges[edge].from;
  /* A read observation belongs to exactly one command. */
  ASSERT(graph.edge_count < SHELL_DEP_MAX_EDGES);
  graph.edges[graph.edge_count] = graph.edges[edge];
  graph.edge_count++;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.edge_count--;
  memmove(&graph.edges[edge], &graph.edges[edge + 1],
          (graph.edge_count - edge - 1) * sizeof(graph.edges[0]));
  graph.edge_count--;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  /* Even an incomplete graph cannot carry a malformed logical name. */
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  graph.nodes[doc].doc.name = "1bad";
  graph.nodes[doc].doc.name_len = 4;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_invalid_conditional_operand_spans) {
  shell_dep_graph_t graph;
  ASSERT(parse("[[ x == y ]]; [[ z ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int first = find_nth_cmd(&graph, 0), second = find_nth_cmd(&graph, 1);
  ASSERT(first >= 0 && second >= 0);
  shell_dep_cmd_t *cmd = &graph.nodes[first].cmd;
  ASSERT(cmd->conditional_operand_count == 2);
  const char *left = cmd->conditional_operands[0];
  const char *right = cmd->conditional_operands[1];
  ASSERT(cmd->conditional_operand_lengths[0] == 1 &&
         cmd->conditional_operand_lengths[1] == 1);
  cmd->conditional_operands[0] = right;
  cmd->conditional_operands[1] = left;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  cmd->conditional_operands[1] = right;
  cmd->conditional_operands[0] =
      graph.nodes[second].cmd.conditional_operands[0];
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  cmd->conditional_operands[0] = left;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_mismatched_conditional_file_test) {
  shell_dep_graph_t graph;
  ASSERT(parse("[[ -e a ]]; [[ -n b ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = validation_find_edge(&graph, SHELL_EDGE_FILE_TEST);
  ASSERT(edge != UINT32_MAX);
  ASSERT(graph.edges[edge].flags == SHELL_DEP_EDGE_FLAG_FILE_TEST_EXISTS);
  graph.edges[edge].flags = SHELL_DEP_EDGE_FLAG_FILE_TEST_DIRECTORY;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.edges[edge].flags = SHELL_DEP_EDGE_FLAG_FILE_TEST_EXISTS;
  int second = find_nth_cmd(&graph, 1);
  ASSERT(second >= 0);
  graph.edges[edge].from = (uint32_t)second;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_mismatched_conditional_file_comparison) {
  shell_dep_graph_t graph;
  ASSERT(parse("[[ a -nt b ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = validation_find_edge(&graph, SHELL_EDGE_FILE_COMPARE);
  ASSERT(edge != UINT32_MAX);
  uint32_t node = graph.edges[edge].to;
  ASSERT(graph.nodes[node].file_comparison.predicates ==
         SHELL_FILE_COMPARE_NEWER);
  graph.nodes[node].file_comparison.predicates = SHELL_FILE_COMPARE_OLDER;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.nodes[node].file_comparison.predicates = SHELL_FILE_COMPARE_NEWER;
  uint32_t left = validation_find_edge(&graph, SHELL_EDGE_FILE_LEFT);
  uint32_t right = validation_find_edge(&graph, SHELL_EDGE_FILE_RIGHT);
  ASSERT(left != UINT32_MAX && right != UINT32_MAX);
  uint32_t left_doc = graph.edges[left].to;
  graph.edges[left].to = graph.edges[right].to;
  graph.edges[right].to = left_doc;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_nonnumeric_conditional_arithmetic_status) {
  shell_dep_graph_t graph;
  ASSERT(parse("[[ x ]]; [[ y -eq 1 ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(graph.status & SHELL_DEP_STATUS_UNRESOLVED_ARITHMETIC);
  int first = find_first_cmd(&graph);
  ASSERT(first >= 0 &&
         !graph.nodes[first].cmd.conditional_arithmetic_unresolved);
  graph.nodes[first].cmd.conditional_arithmetic_unresolved = true;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_malformed_group_metadata) {
  shell_dep_graph_t graph = {0};
  ASSERT(parse("{ { echo inner; }; }", &graph) == SHELL_DEP_OK);
  int outer = find_group(&graph, SHELL_GROUP_BRACE, UINT32_MAX);
  int inner =
      outer >= 0 ? find_group(&graph, SHELL_GROUP_BRACE, (uint32_t)outer) : -1;
  ASSERT(outer >= 0 && inner >= 0);
  graph.nodes[inner].group.parent = (uint32_t)inner;
  shell_dep_graph_validation_t validation = shell_dep_graph_validate(&graph);
  ASSERT(!validation.valid && validation.error_count > 0);
  ASSERT(strstr(validation.errors[0].msg, "GROUP node") != NULL);

  static const uint8_t invalid_kinds[] = {
      0,
      SHELL_GROUP_BRACE | SHELL_GROUP_SUBSHELL,
      UINT8_MAX,
  };
  for (uint32_t kind = 0;
       kind < sizeof(invalid_kinds) / sizeof(invalid_kinds[0]); kind++) {
    ASSERT(parse("{ echo inner; }", &graph) == SHELL_DEP_OK);
    outer = find_group(&graph, SHELL_GROUP_BRACE, UINT32_MAX);
    ASSERT(outer >= 0);
    graph.nodes[outer].group.kind = invalid_kinds[kind];
    validation = shell_dep_graph_validate(&graph);
    ASSERT(!validation.valid && validation.error_count == 1);
    ASSERT(strstr(validation.errors[0].msg, "invalid kind") != NULL);
  }

  ASSERT(parse("{ echo inner; }", &graph) == SHELL_DEP_OK);
  outer = find_group(&graph, SHELL_GROUP_BRACE, UINT32_MAX);
  int command = find_first_cmd(&graph);
  ASSERT(outer >= 0 && command >= 0);
  uint32_t member_edge = UINT32_MAX;
  for (uint32_t edge = 0; edge < graph.edge_count; edge++)
    if (graph.edges[edge].type == SHELL_EDGE_GROUP &&
        graph.edges[edge].from == (uint32_t)outer &&
        graph.edges[edge].to == (uint32_t)command)
      member_edge = edge;
  ASSERT(member_edge != UINT32_MAX);
  graph.edges[member_edge].dir = SHELL_DIR_UNDIR;
  validation = shell_dep_graph_validate(&graph);
  ASSERT(!validation.valid && validation.error_count == 1);
  ASSERT(strstr(validation.errors[0].msg, "invalid direction") != NULL);

  ASSERT(parse("{ echo inner; }", &graph) == SHELL_DEP_OK);
  outer = find_group(&graph, SHELL_GROUP_BRACE, UINT32_MAX);
  command = find_first_cmd(&graph);
  ASSERT(outer >= 0 && command >= 0);
  member_edge = UINT32_MAX;
  for (uint32_t edge = 0; edge < graph.edge_count; edge++)
    if (graph.edges[edge].type == SHELL_EDGE_GROUP &&
        graph.edges[edge].from == (uint32_t)outer &&
        graph.edges[edge].to == (uint32_t)command)
      member_edge = edge;
  ASSERT(member_edge != UINT32_MAX);
  graph.edges[member_edge].source_fd = 1;
  validation = shell_dep_graph_validate(&graph);
  ASSERT(!validation.valid && validation.error_count == 1);
  ASSERT(strstr(validation.errors[0].msg, "type mismatch") != NULL);
  pass_count++;
}

TEST(validation_rejects_oob_branching_group_parent) {
  static const struct {
    const char *source;
    uint8_t kind;
  } cases[] = {
      {"if { a; }; then b; else c; fi", SHELL_GROUP_BRACE},
      {"if (a); then b; else c; fi", SHELL_GROUP_SUBSHELL},
  };
  shell_dep_graph_t graph = {0};
  for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
    ASSERT(parse(cases[c].source, &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int parent = find_group(&graph, SHELL_GROUP_IF, UINT32_MAX);
    ASSERT(parent >= 0);
    int group = find_group(&graph, cases[c].kind, (uint32_t)parent);
    ASSERT(group >= 0);
    bool has_and = false, has_or = false;
    for (uint32_t e = 0; e < graph.edge_count; e++) {
      if (graph.edges[e].from == (uint32_t)group) {
        has_and |= graph.edges[e].type == SHELL_EDGE_AND;
        has_or |= graph.edges[e].type == SHELL_EDGE_OR;
      }
    }
    ASSERT(has_and && has_or);

    const uint32_t invalid_parents[] = {
        graph.node_count, SHELL_DEP_MAX_NODES, SHELL_DEP_MAX_NODES + 1u,
        0x7fffffffu,      UINT32_MAX - 1u,
    };
    for (size_t i = 0; i < sizeof(invalid_parents) / sizeof(invalid_parents[0]);
         i++) {
      graph.nodes[group].group.parent = invalid_parents[i];
      shell_dep_graph_validation_t validation =
          shell_dep_graph_validate(&graph);
      bool saw_parent = false;
      for (uint32_t e = 0; e < validation.error_count; e++)
        saw_parent |=
            strstr(validation.errors[e].msg, "invalid parent") != NULL;
      ASSERT(!validation.valid && saw_parent);
    }
    graph.nodes[group].group.parent = (uint32_t)parent;
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

/* Validation accepts caller-populated fixed graph storage specifically so it
 * can reject corruption safely. Endpoint topology must never dereference an
 * edge until both endpoints have passed the bounds boundary, and the control
 * topology consumed by Shellgate must remain acyclic. */
TEST(validation_rejects_oob_topology_and_control_cycles) {
  shell_dep_graph_t graph = {0};
  ASSERT(parse("printf value > >(true </dev/null)", &graph) == SHELL_DEP_OK);
  uint32_t process_endpoint = UINT32_MAX;
  uint32_t incoming = UINT32_MAX;
  for (uint32_t node = 0; node < graph.node_count; node++)
    if (graph.nodes[node].type == SHELL_NODE_ENDPOINT &&
        graph.nodes[node].endpoint.reserved == 2)
      process_endpoint = node;
  for (uint32_t edge = 0; edge < graph.edge_count; edge++)
    if (graph.edges[edge].to == process_endpoint &&
        (graph.edges[edge].type == SHELL_EDGE_WRITE &&
         internal_relation(&graph, &graph.edges[edge])))
      incoming = edge;
  ASSERT(process_endpoint != UINT32_MAX && incoming != UINT32_MAX);
  graph.edges[incoming].from = graph.node_count;
  shell_dep_graph_validation_t validation = shell_dep_graph_validate(&graph);
  bool saw_oob = false;
  for (uint32_t error = 0; error < validation.error_count; error++)
    saw_oob = saw_oob || strstr(validation.errors[error].msg, "OOB") != NULL;
  ASSERT(!validation.valid && saw_oob);

  ASSERT(parse("true; false", &graph) == SHELL_DEP_OK);
  int first = find_nth_cmd(&graph, 0);
  int second = find_nth_cmd(&graph, 1);
  ASSERT(first >= 0 && second >= 0 && graph.edge_count < SHELL_DEP_MAX_EDGES);
  graph.edges[graph.edge_count++] = (shell_dep_edge_t){
      .type = SHELL_EDGE_SEQ,
      .dir = SHELL_DIR_FORWARD,
      .from = (uint32_t)second,
      .to = (uint32_t)first,
      .source_fd = SHELL_DEP_FD_NONE,
      .target_fd = SHELL_DEP_FD_NONE,
  };
  validation = shell_dep_graph_validate(&graph);
  bool saw_cycle = false;
  for (uint32_t error = 0; error < validation.error_count; error++)
    saw_cycle =
        saw_cycle || strstr(validation.errors[error].msg, "cycle") != NULL;
  ASSERT(!validation.valid && saw_cycle);

  ASSERT(parse("echo $(echo x)", &graph) == SHELL_DEP_OK &&
         shell_dep_graph_validate(&graph).valid);
  uint32_t subst = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].type == SHELL_EDGE_SUBST &&
        (graph.edges[i].flags & SHELL_DEP_EDGE_FLAG_SUBST_SHELL_WORD)) {
      subst = i;
      break;
    }
  ASSERT(subst != UINT32_MAX && graph.edge_count < SHELL_DEP_MAX_EDGES);
  shell_dep_edge_t reverse = graph.edges[subst];
  reverse.from = graph.edges[subst].to;
  reverse.to = graph.edges[subst].from;
  graph.edges[graph.edge_count++] = reverse;
  validation = shell_dep_graph_validate(&graph);
  saw_cycle = false;
  for (uint32_t error = 0; error < validation.error_count; error++)
    saw_cycle |= strstr(validation.errors[error].msg,
                        "substitution ancestry contains a cycle") != NULL;
  ASSERT(!validation.valid && saw_cycle);
  pass_count++;
}

/* --- COMPLEX COMMANDS --- */

TEST(graph_dump_contract) {
  FILE *output = tmpfile();
  ASSERT(output != NULL);
  shell_dep_graph_t g;
  ASSERT(parse("FOO=bar cat file.txt | sort > out.txt", &g) == SHELL_DEP_OK);
  shell_dep_graph_dump(&g, output);
  ASSERT(parse("cat <<EOF\nhello\nEOF", &g) == SHELL_DEP_OK);
  shell_dep_graph_dump(&g, output);
  ASSERT(parse("cat <<< hello", &g) == SHELL_DEP_OK);
  shell_dep_graph_dump(&g, output);
  ASSERT(parse("echo $(id)", &g) == SHELL_DEP_OK);
  shell_dep_graph_dump(&g, output);
  ASSERT(parse("! { printf x; } > >(cat)", &g) == SHELL_DEP_OK);
  shell_dep_graph_dump(&g, output);
  ASSERT(parse("! ! false | cat", &g) == SHELL_DEP_OK);
  shell_dep_graph_dump(&g, output);
  ASSERT(parse("exec {sink}> >(cat) && printf bytes >&\"$sink\"", &g) ==
         SHELL_DEP_OK);
  shell_dep_graph_dump(&g, output);
  ASSERT(parse("exec {source}< <(printf bytes >/tmp/dump-source) && "
               "cat <&\"$source\"",
               &g) == SHELL_DEP_OK);
  shell_dep_graph_dump(&g, output);
  ASSERT(parse("exec {f\\\nd}> out && printf bytes >&$f\\\nd", &g) ==
         SHELL_DEP_OK);
  shell_dep_graph_dump(&g, output);
  ASSERT(parse("time { printf x;\n} 2>err | cat", &g) == SHELL_DEP_OK);
  shell_dep_graph_dump(&g, output);
  ASSERT(parse("probe && exec 2>maybe; time -p true", &g) == SHELL_DEP_OK);
  shell_dep_graph_dump(&g, output);
  ASSERT(parse("exec 2>&- && time true", &g) == SHELL_DEP_OK);
  shell_dep_graph_dump(&g, output);
  ASSERT(parse("exec 2>old && exec 2<input && time true", &g) == SHELL_DEP_OK);
  shell_dep_graph_dump(&g, output);

  static const char escaped_token[] = "\\\"\n\r\x01";
  static const char diagnostic_group[] = "{ diagnostic; }";
  g = (shell_dep_graph_t){0};
  memcpy(g.cwd_buf.data, ".", 2);
  g.cwd_buf.len = 2;
  g.node_count = 4;
  g.nodes[0] = (shell_dep_node_t){
      .type = SHELL_NODE_CMD,
      .cmd = {.cwd_offset = 0,
              .token_count = 1,
              .tokens = {escaped_token},
              .token_lens = {sizeof(escaped_token) - 1},
              .pipeline_negation_count = 1,
              .pipeline_negated = true,
              .pipeline_time_mode = SHELL_PIPE_TIME_POSIX},
  };
  g.nodes[1] = (shell_dep_node_t){
      .type = SHELL_NODE_GROUP,
      .group = {.start = diagnostic_group,
                .length = sizeof(diagnostic_group) - 1,
                .parent = UINT32_MAX,
                .kind = SHELL_GROUP_BRACE,
                .pipeline_negation_count = 2,
                .pipeline_time_mode = SHELL_PIPE_TIME_DEFAULT},
  };
  g.nodes[2] = (shell_dep_node_t){
      .type = SHELL_NODE_ENDPOINT,
      .endpoint = {.reserved = 1},
  };
  g.nodes[3] = (shell_dep_node_t){
      .type = SHELL_NODE_TIME,
      .time = {.start = diagnostic_group,
               .length = sizeof(diagnostic_group) - 1,
               .mode = SHELL_PIPE_TIME_DEFAULT,
               .report_fd = 2,
               .report_route = (shell_dep_time_report_route_t)99},
  };
  shell_dep_graph_dump(&g, output);

  ASSERT(fflush(output) == 0);
  ASSERT(fseek(output, 0, SEEK_SET) == 0);
  char text[16384];
  size_t length = fread(text, 1, sizeof(text) - 1, output);
  ASSERT(!ferror(output));
  text[length] = '\0';
  ASSERT(strstr(text, "Graph:") != NULL);
  ASSERT(strstr(text, "CMD cwd=\".\"") != NULL);
  ASSERT(strstr(text, "DOC ENVVAR name=\"FOO\" value=\"bar\"") != NULL);
  ASSERT(strstr(text, "DOC FILE path=\"file.txt\"") != NULL);
  ASSERT(strstr(text, "DOC HEREDOC delim=\"EOF\" content=\"hello\\n\"") !=
         NULL);
  ASSERT(strstr(text, "DOC HERESTRING content=\"hello\"") != NULL);
  ASSERT(strstr(text, "PIPE[1:0]") != NULL);
  ASSERT(strstr(text, "ARG[4294967295:4294967295] <>") != NULL);
  ASSERT(strstr(text, "SUBST[1:4294967295]") != NULL);
  ASSERT(strstr(text, "flags=0x1") != NULL);
  ASSERT(strstr(text, "GROUP span=\"{ printf x; }\"") != NULL);
  ASSERT(strstr(text, "source-name=\"sink\"") != NULL);
  ASSERT(strstr(text, "source-name=\"f"
                      "\\\\"
                      "\\"
                      "nd\"") != NULL);
  ASSERT(strstr(text, "GROUP[") != NULL);
  ASSERT(strstr(text, "ENDPOINT") != NULL);
  ASSERT(strstr(text, "process-substitution-pipe") != NULL);
  ASSERT(strstr(text, "negation-count=2") != NULL);
  ASSERT(strstr(text, " negated") != NULL);
  ASSERT(strstr(text, "TIME mode=default report-fd=2 route=external "
                      "target-fd=2 span=\"{ printf "
                      "x;\\n} 2>err | cat\"") != NULL);
  ASSERT(strstr(text, "TIME mode=posix report-fd=2 route=multiple "
                      "route-flags=0x3 external-fds=2 span=\"true\"") != NULL);
  ASSERT(strstr(text,
                "TIME mode=default report-fd=2 route=closed span=\"true\"") !=
         NULL);
  ASSERT(strstr(text, "TIME mode=default report-fd=2 route=unavailable "
                      "span=\"true\"") != NULL);
  ASSERT(strstr(text, "GROUP span=\"{ printf x;\\n}\"") != NULL);
  ASSERT(strstr(text, "tokens=[\"\\\\\\\"\\n\\r\\x01\"]") != NULL);
  ASSERT(strstr(text, "time-node=missing") != NULL);
  ASSERT(strstr(text, " terminal-pipe") != NULL);
  ASSERT(strstr(text, "route=invalid") != NULL);
  ASSERT(fclose(output) == 0);
  pass_count++;
}

TEST(name_helpers) {
  static const char *edge_names[] = {"READ",  "WRITE",    "APPEND",
                                     "PIPE",  "ARG",      "ENV",
                                     "SUBST", "SEQ",      "AND",
                                     "OR",    "CWD",      "BACKGROUND",
                                     "GROUP", "FD_OPEN",  "FD_CLOSE",
                                     "TIME",  "FILE_TEST"},
                    *node_names[] = {"CMD", "DOC", "GROUP", "ENDPOINT", "TIME"},
                    *doc_names[] = {"FILE", "HEREDOC", "HERESTRING", "ENVVAR"},
                    *error_names[] = {
                        "OK", "Invalid input", "Truncated (limits exceeded)",
                        "Parse error", "Dependency workspace unavailable"};
  for (size_t i = 0; i < sizeof(edge_names) / sizeof(edge_names[0]); i++)
    ASSERT_STR_EQ(shell_dep_edge_type_name((shell_dep_edge_type_t)i),
                  edge_names[i]);
  for (size_t i = 0; i < sizeof(node_names) / sizeof(node_names[0]); i++)
    ASSERT_STR_EQ(shell_dep_node_type_name((shell_dep_node_type_t)i),
                  node_names[i]);
  for (size_t i = 0; i < sizeof(doc_names) / sizeof(doc_names[0]); i++)
    ASSERT_STR_EQ(shell_dep_doc_kind_name((shell_dep_doc_kind_t)i),
                  doc_names[i]);
  for (size_t i = 0; i < sizeof(error_names) / sizeof(error_names[0]); i++)
    ASSERT_STR_EQ(shell_dep_error_string((shell_dep_error_t) - (int)i),
                  error_names[i]);
  ASSERT_STR_EQ(shell_dep_edge_type_name((shell_dep_edge_type_t)-1), "UNKNOWN");
  ASSERT_STR_EQ(shell_dep_edge_type_name((shell_dep_edge_type_t)99), "UNKNOWN");
  ASSERT_STR_EQ(shell_dep_node_type_name((shell_dep_node_type_t)-1), "UNKNOWN");
  ASSERT_STR_EQ(shell_dep_node_type_name((shell_dep_node_type_t)99), "UNKNOWN");
  ASSERT_STR_EQ(shell_dep_doc_kind_name((shell_dep_doc_kind_t)-1), "UNKNOWN");
  ASSERT_STR_EQ(shell_dep_doc_kind_name((shell_dep_doc_kind_t)99), "UNKNOWN");
  ASSERT_STR_EQ(shell_dep_error_string((shell_dep_error_t)99), "Unknown error");
  pass_count++;
}

TEST(named_fd_allocation_cleanup) {
  const shellsplit_test_named_cleanup_case_t *cases =
      shellsplit_test_named_cleanup;
  for (size_t i = 0; i < sizeof(shellsplit_test_named_cleanup) /
                             sizeof(shellsplit_test_named_cleanup[0]);
       i++) {
    shell_dep_graph_t graph;
    shell_dep_error_t error = parse(cases[i].source, &graph);
    if (error != SHELL_DEP_OK)
      printf("    allocation source: %s (error %d)\n", cases[i].source, error);
    ASSERT(error == SHELL_DEP_OK);
    int writer = cases[i].timer
                     ? find_time(&graph)
                     : find_cmd_tokens(&graph, cases[i].read ? "cat" : "printf",
                                       cases[i].argument);
    int target = find_file_doc(&graph, cases[i].file);
    int alternative = find_file_doc(&graph, cases[i].alternative_file);
    ASSERT(writer >= 0 && target >= 0 &&
           (!cases[i].alternative_file || alternative >= 0));
    unsigned writes = 0;
    for (uint32_t edge = 0; edge < graph.edge_count; edge++)
      if ((cases[i].read ? graph.edges[edge].to : graph.edges[edge].from) ==
              (uint32_t)writer &&
          graph.edges[edge].type ==
              (cases[i].read ? SHELL_EDGE_READ : SHELL_EDGE_WRITE) &&
          graph.nodes[cases[i].read ? graph.edges[edge].from
                                    : graph.edges[edge].to]
                  .type == SHELL_NODE_DOC) {
        uint32_t endpoint =
            cases[i].read ? graph.edges[edge].from : graph.edges[edge].to;
        if (endpoint != (uint32_t)target && endpoint != (uint32_t)alternative)
          printf("    allocation source: %s (unexpected target %u, wanted "
                 "%d/%d: %.*s)\n",
                 cases[i].source, endpoint, target, alternative,
                 (int)graph.nodes[endpoint].doc.path_len,
                 graph.nodes[endpoint].doc.path);
        ASSERT(endpoint == (uint32_t)target ||
               endpoint == (uint32_t)alternative);
        ASSERT((cases[i].read
                    ? graph.edges[edge].target_fd
                    : graph.edges[edge].source_fd) == (cases[i].timer  ? 2u
                                                       : cases[i].read ? 0u
                                                                       : 1u));
        writes++;
      }
    if (writes != 1u + (cases[i].alternative_file != NULL))
      printf("    allocation count case %zu (%s): %u\n", i,
             cases[i].argument ? cases[i].argument : "timer", writes);
    ASSERT(writes == 1u + (cases[i].alternative_file != NULL) &&
           shell_dep_graph_validate(&graph).valid);
  }
  /* Descriptor setup and close transitions are not byte use. Reusing the
   * closed numeric identity for a later named allocation must not invent an
   * owner READ/WRITE edge through that auxiliary descriptor. */
  shell_dep_graph_t setup;
  ASSERT(parse("exec 10>&-; true 10>&- {a}>one", &setup) == SHELL_DEP_OK);
  int setup_owner = find_cmd_tokens(&setup, "true", NULL);
  int setup_file = find_file_doc(&setup, "one");
  ASSERT(setup_owner >= 0 && setup_file >= 0 &&
         has_edge(&setup, SHELL_EDGE_FD_OPEN, (uint32_t)setup_owner,
                  (uint32_t)setup_file) &&
         !has_edge(&setup, SHELL_EDGE_WRITE, (uint32_t)setup_owner,
                   (uint32_t)setup_file));

  ASSERT(parse("exec 10<base || exit; cat 10<&- {a}<one", &setup) ==
         SHELL_DEP_OK);
  setup_owner = find_cmd_tokens(&setup, "cat", NULL);
  setup_file = find_file_doc(&setup, "one");
  ASSERT(setup_owner >= 0 && setup_file >= 0 &&
         has_edge(&setup, SHELL_EDGE_FD_OPEN, (uint32_t)setup_file,
                  (uint32_t)setup_owner) &&
         !has_edge(&setup, SHELL_EDGE_READ, (uint32_t)setup_file,
                   (uint32_t)setup_owner));

  ASSERT(parse("exec 10>&-; true 10>&- {a}> >(cat)", &setup) == SHELL_DEP_OK);
  setup_owner = find_cmd_tokens(&setup, "true", NULL);
  int consumer = find_cmd_tokens(&setup, "cat", NULL);
  int endpoint = find_endpoint(&setup);
  ASSERT(setup_owner >= 0 && consumer >= 0 && endpoint >= 0 &&
         !has_edge(&setup, SHELL_EDGE_WRITE, (uint32_t)setup_owner,
                   (uint32_t)endpoint) &&
         has_edge(&setup, SHELL_EDGE_SUBST, (uint32_t)endpoint,
                  (uint32_t)consumer) &&
         shell_dep_graph_validate(&setup).valid);
  const char *streams[] = {
      "{ exec 10>&-; true {a}>&1 && printf payload >&$a; } | cat",
      "exec 10>&-; true {a}> >(cat) && printf payload >&$a",
      "exec 10>&-; true {a}< <(printf input) && cat <&$a",
  };
  for (size_t i = 0; i < sizeof(streams) / sizeof(streams[0]); i++) {
    shell_dep_graph_t graph;
    ASSERT(parse(streams[i], &graph) == SHELL_DEP_OK);
    bool used = false;
    for (uint32_t e = 0; e < graph.edge_count; e++) {
      const shell_dep_edge_t *edge = &graph.edges[e];
      if (!internal_relation(&graph, edge))
        continue;
      if (edge->type != SHELL_EDGE_PIPE && edge->type != SHELL_EDGE_WRITE &&
          edge->type != SHELL_EDGE_SUBST)
        continue;
      /* Only standard-stream duplication uses the allocated route; its
       * inferred fd 10 is never an additional byte-flow source or target. */
      ASSERT(edge->source_fd <= 2 || edge->source_fd == SHELL_DEP_FD_NONE);
      ASSERT(edge->target_fd <= 2 || edge->target_fd == SHELL_DEP_FD_NONE);
      used = true;
    }
    ASSERT(used && shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(scope_termination_descriptor_continuations) {
  for (size_t i = 0; i < sizeof(shellsplit_test_descriptor_outcomes) /
                             sizeof(shellsplit_test_descriptor_outcomes[0]);
       i++) {
    const char *source = shellsplit_test_descriptor_outcomes[i].source;
    shell_dep_graph_t graph = {0};
    shell_dep_error_t error = parse(source, &graph);
    if (error != SHELL_DEP_OK)
      printf("    descriptor outcome source: %s (error %d)\n", source, error);
    ASSERT(error == SHELL_DEP_OK);
    int writer = find_cmd_tokens(&graph, "printf", "payload");
    ASSERT(writer >= 0);
    bool base = false, out = false;
    unsigned writes = 0;
    for (uint32_t e = 0; e < graph.edge_count; e++) {
      const shell_dep_edge_t *edge = &graph.edges[e];
      if (!internal_relation(&graph, edge))
        continue;
      if (edge->from != (uint32_t)writer || edge->type != SHELL_EDGE_WRITE ||
          edge->source_fd != 1 || graph.nodes[edge->to].type == SHELL_NODE_FD)
        continue;
      writes++;
      base |= (int)edge->to == find_file_doc(&graph, "base");
      out |= (int)edge->to == find_file_doc(&graph, "out");
    }
    if (base != shellsplit_test_descriptor_outcomes[i].base ||
        out != shellsplit_test_descriptor_outcomes[i].out)
      printf("    descriptor outcome source: %s (base %d out %d)\n", source,
             base, out);
    ASSERT(base == shellsplit_test_descriptor_outcomes[i].base &&
           out == shellsplit_test_descriptor_outcomes[i].out &&
           writes == (unsigned)base + (unsigned)out &&
           shell_dep_graph_validate(&graph).valid);
  }
  for (size_t i = 0; i < sizeof(shellsplit_test_scope_outcomes) /
                             sizeof(shellsplit_test_scope_outcomes[0]);
       i++) {
    const char *source = shellsplit_test_scope_outcomes[i].source;
    shell_dep_graph_t graph = {0};
    shell_dep_error_t error = parse(source, &graph);
    if (error != SHELL_DEP_OK)
      printf("    scope outcome source: %s (error %d)\n", source, error);
    ASSERT(error == SHELL_DEP_OK);
    int writer = find_cmd_tokens(&graph, "printf", "payload");
    int file = find_file_doc(&graph, "out");
    ASSERT(writer >= 0 && file >= 0);
    bool writes = has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)writer,
                               (uint32_t)file, 1, SHELL_DEP_FD_NONE);
    if (writes != shellsplit_test_scope_outcomes[i].writes_to_out)
      printf("    outcome source: %s (writes %d)\n", source, writes);
    ASSERT(writes == shellsplit_test_scope_outcomes[i].writes_to_out &&
           shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(redirect_setup_outcome_substitutions) {
  static const struct {
    const char *prefix;
    bool executes;
  } cases[] = {
      {"false >setup &&", false},
      {"{ false; } >setup &&", false},
      {"{ exit 0; } >setup &&", false},
      {"! { false; } >setup ||", true},
      {"{ { false; }; } >setup &&", false},
      {"(exit 0) >setup ||", true},
      {"{ true; } >setup ||", true},
      {"! { exit 0; } >setup &&", false},
      {"! { true; } >setup &&", false},
      {"! (exit 0) >setup &&", false},
      /* A statically failing setup returns before a compound's `!` applies,
       * but a simple command's returning failure is negated. */
      {"! true >\"\" ||", false},
      {"! false >\"\" &&", true},
      {"! { :; } >\"\" ||", true},
      {"! ((1)) >\"\" ||", true},
      {"! ((0)) >\"\" &&", false},
      {"! [[ a ]] >\"\" ||", true},
      {"! [[ -z a ]] >\"\" &&", false},
      /* A pipeline stage runs in a child, so its failed setup is that stage's
       * exit status, which is the pipeline status for the last stage. The
       * child's status is inverted by `!` for every command kind. */
      {"true | : >\"\" ||", true},
      {"true | : >\"\" &&", false},
      {"true | : <\"\" ||", true},
      {"true | : 2>&bogus ||", true},
      {"true | true >\"\" ||", true},
      {"true | ((1)) >\"\" ||", true},
      {"true | { :; } >\"\" ||", true},
      {"! true | : >\"\" &&", true},
      {"! true | : >\"\" ||", false},
      {"! true | ((0)) >\"\" &&", true},
      {"! true | [[ a ]] >\"\" ||", false},
      {"true | : >\"\" | true ||", false},
      {": >\"\" | cat >\"\" ||", true},
      /* The same holds for a group stage, but a group in the current shell
       * returns its setup failure before its own `!` applies. */
      {"true | (:) >\"\" ||", true},
      {"true | { :; } >\"\" &&", false},
      {"! true | (:) >\"\" &&", true},
      {"! true | (:) >\"\" ||", false},
      {"! true | { :; } >\"\" &&", true},
      {"(:) >\"\" | true ||", false},
      {"! (:) >\"\" | true &&", false},
      {"! (:) >\"\" ||", true},
      {"! (:) >\"\" &&", false},
  };
  static const struct {
    const char *certain, *possible;
  } failing[] = {
      {">\"\"", ">/missing/x"},
      {"<\"\"", "</missing/x"},
      {"2>&bogus", "2>/missing/x"},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    /* A certainly failing setup is a shell-level error which no dependency
     * graph models. Its status flow is checked on an open that may fail
     * instead: the successor runs when the failure path (`executes`) or the
     * success path, the same command without that setup, reaches it. */
    const char *body = " echo \"$(printf payload >out; printf marker)\"";
    char certain[256], possible[256] = "", succeeding[256] = "";
    snprintf(certain, sizeof(certain), "%s%s", cases[i].prefix, body);
    bool found = false;
    for (const char *at = cases[i].prefix; *at;) {
      size_t kind = 0;
      while (kind < sizeof(failing) / sizeof(failing[0]) &&
             strncmp(at, failing[kind].certain, strlen(failing[kind].certain)))
        kind++;
      if (kind == sizeof(failing) / sizeof(failing[0])) {
        strncat(possible, at, 1);
        strncat(succeeding, at++, 1);
        continue;
      }
      found = true;
      strcat(possible, failing[kind].possible);
      at += strlen(failing[kind].certain);
    }
    strcat(possible, body);
    strcat(succeeding, body);
    bool success_executes = false;
    if (found) {
      shell_dep_graph_t graph = {0};
      ASSERT(parse(certain, &graph) == SHELL_DEP_EUNMODELED);
      ASSERT(parse(succeeding, &graph) == SHELL_DEP_OK);
      int writer = find_cmd_tokens(&graph, "printf", "payload");
      int file = find_file_doc(&graph, "out");
      ASSERT(writer >= 0 && file >= 0);
      success_executes =
          has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)writer,
                       (uint32_t)file, 1, SHELL_DEP_FD_NONE);
    }
    bool executes = cases[i].executes || success_executes;
    char source[256];
    int length = snprintf(source, sizeof(source), "%s", possible);
    ASSERT(length > 0 && (size_t)length < sizeof(source));
    shell_dep_graph_t graph = {0};
    ASSERT(parse(source, &graph) == SHELL_DEP_OK);
    int writer = find_cmd_tokens(&graph, "printf", "payload");
    int file = find_file_doc(&graph, "out");
    ASSERT(writer >= 0 && file >= 0 &&
           find_cmd_tokens(&graph, "printf", "marker") >= 0);
    if (has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)writer, (uint32_t)file,
                     1, SHELL_DEP_FD_NONE) != executes)
      printf("    setup outcome: %s\n", source);
    ASSERT(has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)writer,
                        (uint32_t)file, 1, SHELL_DEP_FD_NONE) == executes);
    ASSERT(count_edge_type(&graph, SHELL_EDGE_SUBST) == (executes ? 1u : 0u));
    ASSERT(shell_dep_graph_validate(&graph).valid);
    shell_parse_result_t fast = {0};
    shell_limits_t strict = {.max_subcommands = SHELL_MAX_SUBCOMMANDS,
                             .strict_mode = true};
    ASSERT(shell_parse_fast(source, (size_t)length, &strict, &fast) ==
           SHELL_OK);
    shell_dep_graph_t supplied = {0};
    ASSERT(shell_dep_graph_parse_with_fast(source, (size_t)length, ".", NULL,
                                           &fast, &supplied) == SHELL_DEP_OK);
    ASSERT(supplied.node_count == graph.node_count &&
           supplied.edge_count == graph.edge_count &&
           shellsplit_test_graph_equal(&supplied, &graph));
  }
  pass_count++;
}

TEST(reachability_cwd_transitions) {
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  for (size_t i = 0; i < sizeof(shellsplit_test_cwd_reachability) /
                             sizeof(shellsplit_test_cwd_reachability[0]);
       i++) {
    const char *source = shellsplit_test_cwd_reachability[i].source;
    const char *expected = shellsplit_test_cwd_reachability[i].identity;
    shell_dep_graph_t graph = {0};
    ASSERT(shell_dep_graph_parse(source, strlen(source), "/workspace", &limits,
                                 &graph) == SHELL_DEP_OK);
    int file = find_file_doc(&graph, shellsplit_test_cwd_reachability[i].file);
    ASSERT(file >= 0);
    char identity[512];
    shell_dep_file_identity_t file_identity = {.length = 0, .absolute = false};

    bool known = shell_dep_doc_file_identity_write(
        &graph, &graph.nodes[file].doc, identity, sizeof(identity),
        &file_identity);
    if (known != (expected != NULL) ||
        (known && strcmp(identity, expected) != 0))
      printf("    CWD case %zu: %s (identity %s)\n", i, source,
             known ? identity : "unknown");
    ASSERT(known == (expected != NULL));
    if (known)
      ASSERT(file_identity.absolute &&
             file_identity.length == strlen(expected) &&
             strcmp(identity, expected) == 0);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    shell_parse_result_t fast = {0};
    shell_limits_t strict = {.max_subcommands = SHELL_MAX_SUBCOMMANDS,
                             .strict_mode = true};
    ASSERT(shell_parse_fast(source, strlen(source), &strict, &fast) ==
           SHELL_OK);
    shell_dep_graph_t supplied = {0};
    ASSERT(shell_dep_graph_parse_with_fast(source, strlen(source), "/workspace",
                                           &limits, &fast,
                                           &supplied) == SHELL_DEP_OK);
    ASSERT(supplied.node_count == graph.node_count &&
           supplied.edge_count == graph.edge_count &&
           supplied.cwd_buf.len == graph.cwd_buf.len &&
           memcmp(supplied.cwd_buf.data, graph.cwd_buf.data,
                  graph.cwd_buf.len) == 0 &&
           shellsplit_test_graph_equal(&supplied, &graph));
  }
  limits.cwd_buf_size = sizeof("/workspace");
  static const char unreachable[] =
      "UID=0; cd /a/long/unreachable/destination\nprintf payload >out";
  shell_dep_graph_t graph = {0};
  ASSERT(shell_dep_graph_parse(unreachable, sizeof(unreachable) - 1,
                               "/workspace", &limits, &graph) == SHELL_DEP_OK);
  ASSERT(graph.cwd_buf.len == sizeof("/workspace") &&
         shell_dep_graph_validate(&graph).valid);
  static const char recovery[] = "cd \"$dir\"; cd / && printf payload >out";
  ASSERT(shell_dep_graph_parse(recovery, sizeof(recovery) - 1, "/workspace",
                               &limits, &graph) == SHELL_DEP_ETRUNC);
  ASSERT((graph.status & SHELL_DEP_STATUS_TRUNCATED) != 0);
  limits.cwd_buf_size += sizeof("/");
  ASSERT(shell_dep_graph_parse(recovery, sizeof(recovery) - 1, "/workspace",
                               &limits, &graph) == SHELL_DEP_OK);
  int file = find_file_doc(&graph, "out");
  ASSERT(file >= 0);
  char identity[32];
  shell_dep_file_identity_t file_identity = {0};

  ASSERT(shell_dep_doc_file_identity_write(&graph, &graph.nodes[file].doc,
                                           identity, sizeof(identity),
                                           &file_identity));
  ASSERT(file_identity.absolute && strcmp(identity, "/out") == 0);
  pass_count++;
}

TEST(skipped_duplication_operand_syntax) {
  for (size_t i = 0; i < sizeof(shellsplit_test_skipped_dup_operands) /
                             sizeof(shellsplit_test_skipped_dup_operands[0]);
       i++) {
    const char *source = shellsplit_test_skipped_dup_operands[i].source;
    shell_dep_graph_t graph = {0};
    ASSERT(parse(source, &graph) == SHELL_DEP_OK);
    ASSERT(count_type(&graph, SHELL_NODE_CMD) ==
           shellsplit_test_skipped_dup_operands[i].commands);
    ASSERT(find_cmd_tokens(&graph, "printf", "payload") >= 0);
    ASSERT(count_type(&graph, SHELL_NODE_ENDPOINT) == 0);
    ASSERT(count_edge_type(&graph, SHELL_EDGE_WRITE) == 0 &&
           count_edge_type(&graph, SHELL_EDGE_READ) == 0 &&
           count_edge_type(&graph, SHELL_EDGE_APPEND) == 0 &&
           count_edge_type(&graph, SHELL_EDGE_SUBST) == 0 &&
           count_edge_type(&graph, SHELL_EDGE_FD_OPEN) == 0 &&
           count_edge_type(&graph, SHELL_EDGE_FD_CLOSE) == 0);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    shell_parse_result_t fast = {0};
    shell_limits_t strict = {.max_subcommands = SHELL_MAX_SUBCOMMANDS,
                             .strict_mode = true};
    ASSERT(shell_parse_fast(source, strlen(source), &strict, &fast) ==
           SHELL_OK);
    shell_dep_graph_t supplied = {0};
    ASSERT(shell_dep_graph_parse_with_fast(source, strlen(source), ".", NULL,
                                           &fast, &supplied) == SHELL_DEP_OK);
    ASSERT(supplied.node_count == graph.node_count &&
           supplied.edge_count == graph.edge_count &&
           shellsplit_test_graph_equal(&supplied, &graph));
  }
  static const char *const invalid[] = {
      "false && : >&$(echo \"unfinished)",
      "false && { :; } 2>&$(while true; do echo bad; done)",
      ": >&$(printf 1)",
      "{ :; } 2>&$(printf 1)",
  };
  for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
    shell_dep_graph_t graph = {0};
    ASSERT(parse(invalid[i], &graph) == SHELL_DEP_EPARSE);
    ASSERT(graph.node_count == 0 && graph.edge_count == 0);
  }
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.max_nodes = 2;
  shell_dep_graph_t graph = {0};
  static const char capacity[] = "false && : >&$(printf payload >out)";
  ASSERT(shell_dep_graph_parse(capacity, sizeof(capacity) - 1, ".", &limits,
                               &graph) == SHELL_DEP_ETRUNC);
  ASSERT((graph.status & SHELL_DEP_STATUS_TRUNCATED) != 0);
  pass_count++;
}

/* The internal report routes of a timer are counted by identity: an edge that
 * repeats a route is no second destination, so it cannot make a GRAPH route
 * invalid and a MULTIPLE route valid at once. */
TEST(validation_rejects_duplicate_time_report_routes) {
  static const char *const sources[] = {"exec 2>file && time echo x",
                                        "time exec 2>new"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); i++) {
    shell_dep_graph_t graph = {0};
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int timer = find_time(&graph);
    ASSERT(timer >= 0);
    uint32_t report = UINT32_MAX;
    for (uint32_t e = 0; e < graph.edge_count; e++)
      if (graph.edges[e].type == SHELL_EDGE_WRITE &&
          graph.edges[e].from == (uint32_t)timer &&
          graph.nodes[graph.edges[e].to].type == SHELL_NODE_DOC)
        report = e;
    ASSERT(report != UINT32_MAX);
    graph.edges[report].source_fd_name = "x";
    graph.edges[report].source_fd_name_len = 1;
    graph.edges[graph.edge_count++] = graph.edges[report];
    graph.edges[graph.edge_count - 1].source_fd_name = NULL;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    graph.edges[report].source_fd_name = NULL;
    graph.edges[report].source_fd_name_len = 0;
    graph.edges[graph.edge_count - 1].source_fd_name_len = 0;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    /* Without the repeat, the route classification is what it was. */
    graph.edge_count--;
    graph.nodes[timer].time.report_route = SHELL_TIME_REPORT_MULTIPLE;
    graph.edges[graph.edge_count++] = graph.edges[report];
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(bash_pipeline_time_external_count_validation) {
  static const char source[] =
      "if x; then exec 2>&0; elif x; then exec 2>&1; fi; time true";
  shell_dep_graph_t graph = {0};
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  int timer = find_time(&graph);
  ASSERT(timer >= 0);
  /* Obtain genuine alternative inherited routes from descriptor state,
   * rather than fabricating impossible aliases on a redirect-free command. */
  enum { INHERITED = 3 };
  ASSERT(graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_MULTIPLE);
  ASSERT(graph.nodes[timer].time.report_target_fd == SHELL_DEP_FD_NONE);
  ASSERT(graph.nodes[timer].time.report_external_fd_count == INHERITED);
  for (uint32_t fd = 0; fd < INHERITED; ++fd)
    ASSERT(graph.nodes[timer].time.report_external_fds[fd] == fd);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(shellsplit_test_depgraph_invariants(source, sizeof(source) - 1,
                                             SHELL_DEP_OK, &graph, &limits));
  static const uint32_t bad_counts[] = {SHELL_DEP_TIME_MAX_EXTERNAL_FDS + 1,
                                        UINT32_MAX};
  for (size_t i = 0; i < sizeof(bad_counts) / sizeof(bad_counts[0]); i++) {
    graph.nodes[timer].time.report_external_fd_count = bad_counts[i];
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    ASSERT(!shellsplit_test_depgraph_invariants(source, sizeof(source) - 1,
                                                SHELL_DEP_OK, &graph, &limits));
  }
  graph.nodes[timer].time.report_external_fd_count = INHERITED;
  graph.nodes[timer].time.report_external_fds[INHERITED - 1] =
      SHELL_DEP_FD_MAX + 1;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.nodes[timer].time.report_external_fds[INHERITED - 1] = 0;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(bash_pipeline_time_document_stages) {
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  static const struct {
    const char *source;
    const char *span;
    unsigned commands;
    unsigned groups;
  } cases[] = {
      {"time cat <<<body | cat", "cat <<<body | cat", 2, 0},
      {"time cat <<<body argument | cat", "cat <<<body argument | cat", 2, 0},
      {"time cat <<EOF | cat\nbody\nEOF\n", "cat <<EOF | cat", 2, 0},
      {"time cat <<<one 3<<<two | cat", "cat <<<one 3<<<two | cat", 2, 0},
      {"time cat <<<body |& cat", "cat <<<body |& cat", 2, 0},
      {"time cat | <<<body", "cat | <<<body", 2, 0},
      {"time cat | <<EOF\nbody\nEOF\n", "cat | <<EOF", 2, 0},
      {"time cat <<<body | { cat; }", "cat <<<body | { cat; }", 1, 1},
      {"time { cat; } | <<<body", "{ cat; } | <<<body", 1, 1},
      {"time <<<body | cat", "<<<body | cat", 2, 0},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_dep_graph_t graph = {0};
    shell_dep_error_t error = parse(cases[i].source, &graph);
    if (error != SHELL_DEP_OK)
      printf("\n    document case: %s (error %d)\n", cases[i].source, error);
    ASSERT(error == SHELL_DEP_OK);
    int timer = find_time(&graph);
    ASSERT(timer >= 0 && count_type(&graph, SHELL_NODE_TIME) == 1);
    ASSERT_STRN_EQ(graph.nodes[timer].time.start,
                   graph.nodes[timer].time.length, cases[i].span);
    unsigned commands = 0, groups = 0;
    for (uint32_t node = 0; node < graph.node_count; node++) {
      if (graph.nodes[node].type == SHELL_NODE_CMD &&
          graph.nodes[node].cmd.pipeline_time_mode != SHELL_PIPE_TIME_NONE) {
        commands++;
        ASSERT(graph.nodes[node].cmd.pipeline_time_id == (uint32_t)timer + 1);
      }
      if (graph.nodes[node].type == SHELL_NODE_GROUP &&
          graph.nodes[node].group.pipeline_time_mode != SHELL_PIPE_TIME_NONE) {
        groups++;
        ASSERT(graph.nodes[node].group.pipeline_time_id == (uint32_t)timer + 1);
      }
    }
    ASSERT(commands == cases[i].commands && groups == cases[i].groups);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    ASSERT(shellsplit_test_depgraph_invariants(
        cases[i].source, strlen(cases[i].source), error, &graph, &limits));
  }

  /* The document is a redirect adjunct, not a stage boundary: a piped exec
   * runs privately even though the fast parser exposes an intervening range. */
  static const char *const private_exec[] = {
      "time exec 2>new <<<body | cat; time true",
      "time exec 2>new <<EOF | cat\nbody\nEOF\ntime true",
      "time exec 2>new <<<body |& cat; time true",
      "{ time exec 2>new <<<body | cat; time true; }",
  };
  for (size_t i = 0; i < sizeof(private_exec) / sizeof(private_exec[0]); i++) {
    shell_dep_graph_t graph = {0};
    ASSERT(parse(private_exec[i], &graph) == SHELL_DEP_OK);
    int file = find_file_doc(&graph, "new");
    ASSERT(file >= 0 && count_type(&graph, SHELL_NODE_TIME) == 2);
    for (uint32_t node = 0; node < graph.node_count; node++)
      if (graph.nodes[node].type == SHELL_NODE_TIME) {
        ASSERT(time_has_external_fd(&graph, (int)node, 2));
        ASSERT(!has_edge(&graph, SHELL_EDGE_WRITE, node, (uint32_t)file));
      }
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
}

typedef struct {
  const char *word;
  shell_dep_word_value_t failure;
  size_t calls;
  bool valid;
} dep_expansion_failure_t;

typedef struct {
  const char *word;
  shell_dep_word_value_t value;
  size_t calls;
} dep_argument_fixture_t;

/* A later explicit duplication of an exec-installed numeric descriptor is
 * a potential byte route, including when its destination is auxiliary. */
TEST(persistent_auxiliary_duplication_routes) {
  static const struct {
    const char *source, *path;
    shell_dep_edge_type_t type;
    bool reading;
  } cases[] = {
      {"exec 3>out; cat 4>&3", "out", SHELL_EDGE_WRITE, false},
      {"exec 3<in; cat 4<&3", "in", SHELL_EDGE_READ, true},
      {"exec 3>>out; cat 4>&3", "out", SHELL_EDGE_APPEND, false},
      {"exec 3>out && cat 4>&3", "out", SHELL_EDGE_WRITE, false},
      {"exec 3>out; { cat 4>&3; }", "out", SHELL_EDGE_WRITE, false},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    shell_dep_graph_t graph;
    ASSERT(parse(cases[i].source, &graph) == SHELL_DEP_OK);
    int doc = find_file_doc(&graph, cases[i].path);
    int owner = -1;
    for (uint32_t n = 0; n < graph.node_count; ++n)
      if (graph.nodes[n].type == SHELL_NODE_CMD &&
          graph.nodes[n].cmd.token_count &&
          graph.nodes[n].cmd.token_lens[0] == 3 &&
          !memcmp(graph.nodes[n].cmd.tokens[0], "cat", 3))
        owner = (int)n;
    ASSERT(owner >= 0 && doc >= 0);
    ASSERT(has_edge_fds(&graph, cases[i].type, cases[i].reading ? doc : owner,
                        cases[i].reading ? owner : doc,
                        cases[i].reading ? SHELL_DEP_FD_NONE : 4,
                        cases[i].reading ? 4 : SHELL_DEP_FD_NONE));
    ASSERT(!(graph.nodes[doc].doc.flags & SHELL_DEP_DOC_FLAG_TRANSIENT));
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  /* The same route expansion must preserve process-substitution endpoints,
   * but a second descriptor-only exec must remain setup rather than I/O. */
  shell_dep_graph_t graph;
  ASSERT(parse("exec 3> >(cat); cat 4>&3", &graph) == SHELL_DEP_OK);
  bool output = false;
  for (uint32_t e = 0; e < graph.edge_count; ++e)
    output |= graph.edges[e].type == SHELL_EDGE_WRITE &&
              graph.edges[e].source_fd == 4 &&
              graph.nodes[graph.edges[e].to].type == SHELL_NODE_ENDPOINT;
  ASSERT(output && shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("exec 3< <(cat); cat 4<&3", &graph) == SHELL_DEP_OK);
  bool input = false;
  for (uint32_t e = 0; e < graph.edge_count; ++e)
    input |= graph.edges[e].type == SHELL_EDGE_SUBST &&
             graph.edges[e].source_fd == 1 && graph.edges[e].target_fd == 4;
  ASSERT(input && shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("exec 3>out; exec 4>&3", &graph) == SHELL_DEP_OK);
  int doc = find_file_doc(&graph, "out");
  ASSERT(doc >= 0);
  for (uint32_t e = 0; e < graph.edge_count; ++e)
    ASSERT(graph.edges[e].type != SHELL_EDGE_WRITE ||
           graph.edges[e].to != (uint32_t)doc);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

/* The executor contract opens only 0, 1 and 2. A safe input never fails for
 * want of a descriptor: every copy/move source and `read -u` descriptor must
 * exist on every path reaching it (SHELL_DEP_EUNMODELED otherwise). */
TEST(descriptor_contract) {
  static const char *const violations[] = {
      "cat <&3",
      "true >f 6<&23",
      "exec 2>&-; echo x >&2",
      "exec 5<&4-",
      "read -u3 x",
      "cat <&3 | :",
      "x=$(cat <&3)",
      "exec 3<f; exec 3<&-; cat <&3",
      "probe && exec 3>&-; true && time exec 2>&3",
      "exec 2>base && exec 3>out && { probe && exec 3>&-; time exec 2>&3; }",
      /* Also a certain arithmetic error. */
      "(X=$((1/0)) true) || exec 3>out; printf \"$(printf payload >&3)\"",
      "exec 0<&- 10>base; printf payload >&10",
      "exec 3>base; exec 3>&- 4>&3 2>out && time true",
      "exec 3>&-; true \"$(printf early)\" 4>&3 && printf body >bodyout",
      /* An unhandled failing open, control flow, a conditional process
       * substitution or a possibly unbound name leaves one path without it. */
      "probe && exec 3>maybe; exec 2>&3",
      ("exec 2>old || exit; probe && exec 3>new; echo \"$(exec 2>&3; time "
       "true)\""),
      ": ${choice:+<(printf p)} \"$(read -u63 x)\"",
  };
  static const char *const valid[] = {
      /* A failed open is the only way to lose the source: it is required. */
      "exec 3<f; cat <&3",
      "exec 3<f; read -u3 x",
      "exec 3>&1 >f; echo x >&3",
      "exec {x}<f; cat <&$x",
      "exec 3<f || exit; cat <&3",
      "exec 3<f && cat <&3",
      "exec 3<&0; cat <&3",
      "cat 3>&-",
      "exec 3>f; exec 3>&-; exec 3>&-",
      "exec 10>f; exec 10>&-; exec 10>&-",
      "true 2>&1 >f",
      "exec 4<f || exit; exec 5<&4-; cat <&5",
      "exec 3<f || exit; read -u3 x",
      "exec {x}<f || exit; cat <&$x",
      "x=$(exec 3<f || exit; cat <&3)",
      "exec 3<f || exit; x=$(cat <&3)",
      "{ cat <&3; } 3<g",
      "{ exec 11>&-; echo in; } >g",
      "true >f 10>&-",
      "cat 3<f 4<&3",
      "echo x >&2",
      /* A close before a named allocation does not orphan the failed-open
       * cause: the guarded use still requires only the fallible opens. */
      "true 10>&- {f}>out 4>/missing/x || printf value >&$f",
      "true 11>&- {f}>out 4>/missing/x || printf value >&$f",
  };
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  for (size_t i = 0; i < sizeof(violations) / sizeof(violations[0]); i++) {
    shell_dep_graph_t graph = {0};
    shell_dep_error_t error = parse(violations[i], &graph);
    if (error != SHELL_DEP_EUNMODELED)
      printf("    violation: %s (error %d)\n", violations[i], error);
    ASSERT(error == SHELL_DEP_EUNMODELED &&
           shellsplit_test_depgraph_invariants(
               violations[i], strlen(violations[i]), error, &graph, &limits));
  }
  for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); i++) {
    shell_dep_graph_t graph = {0};
    shell_dep_error_t error = parse(valid[i], &graph);
    if (error != SHELL_DEP_OK)
      printf("    within contract: %s (error %d)\n", valid[i], error);
    ASSERT(error == SHELL_DEP_OK &&
           shellsplit_test_depgraph_invariants(valid[i], strlen(valid[i]),
                                               error, &graph, &limits));
  }
  /* Graph capacity can omit the setup which opened a descriptor. A violation
   * cannot be established from that incomplete state. */
  static const char opened_before_capacity[] =
      "exec 11>b || exit; : \"$(echo next >&11)\"";
  shell_dep_limits_t limited = limits;
  limited.max_edges = 1;
  shell_dep_graph_t graph = {0};
  ASSERT(shell_dep_graph_parse(opened_before_capacity,
                               sizeof(opened_before_capacity) - 1, "/",
                               &limited, &graph) == SHELL_DEP_ETRUNC);
  ASSERT(parse(opened_before_capacity, &graph) == SHELL_DEP_OK);
  /* Requirements: the open whose failure would leave the source missing, and
   * only that one. A handled failure needs no requirement. */
  static const struct {
    const char *source;
    unsigned required;
  } requirements[] = {
      {"exec 3<f; cat <&3", 1},
      {"exec 3<f || exit; cat <&3", 0},
      {"exec 3<f; cat <g", 0},
      {"exec 3<f 4<g; cat <&3", 2},
      {"true 10>&- {f}>out 4>/missing/x || printf value >&$f", 2},
      {"true 11>&- {f}>out 4>/missing/x || printf value >&$f", 2},
  };
  for (size_t i = 0; i < sizeof(requirements) / sizeof(requirements[0]); i++) {
    shell_dep_graph_t graph = {0};
    ASSERT(parse(requirements[i].source, &graph) == SHELL_DEP_OK);
    unsigned required = 0;
    /* Count the documents whose open is required. */
    for (uint32_t node = 0; node < graph.node_count; node++) {
      bool flagged = false;
      for (uint32_t edge = 0; edge < graph.edge_count; edge++)
        flagged |=
            graph.nodes[node].type == SHELL_NODE_DOC &&
            (graph.edges[edge].from == node || graph.edges[edge].to == node) &&
            (graph.edges[edge].flags & SHELL_DEP_EDGE_FLAG_REQUIRED);
      required += flagged;
    }
    if (required != requirements[i].required)
      printf("    requirements: %s (%u)\n", requirements[i].source, required);
    ASSERT(required == requirements[i].required &&
           shell_dep_graph_validate(&graph).valid);
  }
  /* After the failed setup, Bash keeps f=10. Undoing `10>&-` closes that
   * descriptor, so `>&$f` fails and printf never runs (verified: "$f: Bad
   * file descriptor"); undoing `11>&-` leaves it open on out, which printf
   * writes. */
  {
    shell_dep_graph_t closed = {0}, open = {0};
    ASSERT(parse(requirements[4].source, &closed) == SHELL_DEP_OK);
    int printf_node = find_cmd_tokens(&closed, "printf", "value");
    ASSERT(printf_node >= 0);
    for (uint32_t edge = 0; edge < closed.edge_count; edge++)
      ASSERT(closed.edges[edge].from != (uint32_t)printf_node ||
             closed.edges[edge].source_fd != 1);
    ASSERT(parse(requirements[5].source, &open) == SHELL_DEP_OK);
    printf_node = find_cmd_tokens(&open, "printf", "value");
    int out = find_file_doc(&open, "out");
    ASSERT(printf_node >= 0 && out >= 0 &&
           has_edge_fds(&open, SHELL_EDGE_WRITE, (uint32_t)printf_node,
                        (uint32_t)out, 1, SHELL_DEP_FD_NONE));
  }
  ASSERT(strcmp(shell_dep_error_string(SHELL_DEP_EUNMODELED),
                "No safe dependency model") == 0);
}

TEST(exit_operand_and_status_transfer) {
  static const struct {
    const char *exit_command;
    bool success;
  } numeric[] = {
      {"exit 2", false},
      {"exit -1", false},
      {"exit +0", true},
      {"exit 256", true},
      {"exit 000256", true},
      {"exit -256", true},
      {"exit 257", false},
      {"exit -- 256", true},
      {"command exit 2", false},
      {"command -p exit +0", true},
      {"builtin ex'it' -- -256", true},
      {"exit ' 256 '\t", true},
      {"exit $'\\t-256\\n'", true},
      {"exit 2\\\n56", true},
      {"exit 9223372036854775807", false},
      {"exit -9223372036854775808", true},
  };
  for (size_t i = 0; i < sizeof(numeric) / sizeof(numeric[0]); i++) {
    char source[256];
    shell_dep_graph_t graph;
    snprintf(source, sizeof(source), "%s; time true", numeric[i].exit_command);
    ASSERT(parse(source, &graph) == SHELL_DEP_OK);
    int timer = find_time(&graph);
    ASSERT(timer >= 0 && graph.nodes[timer].time.report_route ==
                             SHELL_TIME_REPORT_UNAVAILABLE);
    snprintf(source, sizeof(source), "(%s) %s time true",
             numeric[i].exit_command, numeric[i].success ? "||" : "&&");
    ASSERT(parse(source, &graph) == SHELL_DEP_OK);
    timer = find_time(&graph);
    ASSERT(timer >= 0 && graph.nodes[timer].time.report_route ==
                             SHELL_TIME_REPORT_UNAVAILABLE);
    snprintf(source, sizeof(source), "(%s) %s time true",
             numeric[i].exit_command, numeric[i].success ? "&&" : "||");
    ASSERT(parse(source, &graph) == SHELL_DEP_OK);
    timer = find_time(&graph);
    ASSERT(timer >= 0 &&
           graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_EXTERNAL &&
           shell_dep_graph_validate(&graph).valid);
  }

  static const char *const skipped[] = {
      "(false; exit) && time true",
      "(true; exit) || time true",
      "(false; exit --) && time true",
      "(true; command exit) || time true",
      "(false; builtin exit) && time true",
      "(true; ! exit) || time true",
      "(false || exit) && time true",
      "(true && exit) || time true",
      "(probe && exit; true) || time true",
      "(probe || exit; false) && time true",
      "false; (exit) && time true",
      "true; (exit --) || time true",
      "false; ( { exit; } ) && time true",
      "false; ({ exit; }) && time true",
      "true; ({(exit)}) || time true",
      "(false; exit <<< <(printf '%s' \"$(true)\")) && time true",
      "(true; exit <<< <(printf '%s' \"$(false)\")) || time true",
      "(false; exit <<< <(printf '%s' `true`)) && time true",
      "(true; exit <<< >(cat <<<\"$(false)\")) || time true",
      "(false; exit <<<prefix<(printf '%s' \"$(true)\")suffix) && time true",
      "(true; <<< <(printf '%s' \"$(false)\") exit) || time true",
      "true; ( (exit) ) || time true",
      "false; ! (exit) || time true",
      "true; ! { exit; }; time true",
      "(exit -- 2 2>&1) && time true",
  };
  for (size_t i = 0; i < sizeof(skipped) / sizeof(skipped[0]); i++) {
    shell_dep_graph_t graph;
    shell_dep_error_t error = parse(skipped[i], &graph);
    if (error != SHELL_DEP_OK)
      printf("\n    inherited exit parse: %s (error %d)\n", skipped[i], error);
    ASSERT(error == SHELL_DEP_OK);
    int timer = find_time(&graph);
    if (timer < 0 ||
        graph.nodes[timer].time.report_route != SHELL_TIME_REPORT_UNAVAILABLE)
      printf("\n    inherited exit case: %s\n", skipped[i]);
    ASSERT(timer >= 0 &&
           graph.nodes[timer].time.report_route ==
               SHELL_TIME_REPORT_UNAVAILABLE &&
           shell_dep_graph_validate(&graph).valid);
  }

  /* Redirects are not exit operands. An open/setup failure may still return,
   * but its failure cannot turn a successful subshell into an AND successor.
   */
  shell_dep_graph_t graph;
  ASSERT(parse("(exit 2 >out) && time true", &graph) == SHELL_DEP_OK);
  int timer = find_time(&graph);
  ASSERT(timer >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_UNAVAILABLE);
  ASSERT(parse("exit 2 2>/missing/x; time true", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  ASSERT(timer >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_EXTERNAL);

  static const char *const unreachable[] = {
      "exit 2; printf x >out",
      "command exit -- 256; printf x >out",
      "exit -1; printf x >&\"$fd\"",
      "exit 2; echo \"$(printf nested)\"",
      "(false; exit) && echo \"$(printf nested)\"",
      "false; (exit) && printf x >&\"$fd\"",
  };
  for (size_t i = 0; i < sizeof(unreachable) / sizeof(unreachable[0]); i++) {
    ASSERT(parse(unreachable[i], &graph) == SHELL_DEP_OK);
    ASSERT(count_edge_type(&graph, SHELL_EDGE_WRITE) == 0 &&
           count_edge_type(&graph, SHELL_EDGE_SUBST) == 0 &&
           shell_dep_graph_validate(&graph).valid);
  }

  ASSERT(parse("(true; exit <<< <(printf '%s' \"$(false)\")) || printf x >out",
               &graph) == SHELL_DEP_OK);
  int skipped_writer = find_cmd_tokens(&graph, "printf", "x");
  ASSERT(skipped_writer >= 0 &&
         count_edge_type(&graph, SHELL_EDGE_WRITE) == 0 &&
         count_edge_type(&graph, SHELL_EDGE_SUBST) == 1 &&
         shell_dep_graph_validate(&graph).valid);
  for (uint32_t edge = 0; edge < graph.edge_count; edge++)
    if (graph.edges[edge].type == SHELL_EDGE_SUBST)
      ASSERT(graph.edges[edge].to != (uint32_t)skipped_writer);

  static const char *const retained[] = {
      "(false; exit) &&",         "(true; exit) ||",
      "(probe && exit; true) ||", "(probe || exit; false) &&",
      "false; (exit) &&",         "true; (exit) ||",
      "(exit -- 256) ||",         "(exit -1) &&",
  };
  for (size_t i = 0; i < sizeof(retained) / sizeof(retained[0]); i++) {
    char source[256];
    snprintf(source, sizeof(source),
             "exec {fd}>out || exit; %s unset fd; printf x >&\"$fd\"",
             retained[i]);
    ASSERT(parse(source, &graph) == SHELL_DEP_OK);
    int output = find_file_doc(&graph, "out");
    int writer = find_cmd_tokens(&graph, "printf", "x");
    ASSERT(output >= 0 && writer >= 0 &&
           has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)writer,
                        (uint32_t)output, 1, SHELL_DEP_FD_NONE));

    snprintf(source, sizeof(source),
             "exec 2>base || exit; %s exec 2>other; time true", retained[i]);
    ASSERT(parse(source, &graph) == SHELL_DEP_OK);
    timer = find_time(&graph);
    int base = find_file_doc(&graph, "base");
    int other = find_file_doc(&graph, "other");
    ASSERT(
        timer >= 0 && base >= 0 && other >= 0 &&
        graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_GRAPH &&
        has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer, (uint32_t)base,
                     2, SHELL_DEP_FD_NONE) &&
        !has_edge(&graph, SHELL_EDGE_WRITE, (uint32_t)timer, (uint32_t)other));

    snprintf(source, sizeof(source), "%s cd /private; cat ./file", retained[i]);
    ASSERT(parse(source, &graph) == SHELL_DEP_OK);
    int reader = find_cmd_tokens(&graph, "cat", "./file");
    ASSERT(reader >= 0 && graph.nodes[reader].cmd.cwd_known &&
           strcmp(graph.cwd_buf.data + graph.nodes[reader].cmd.cwd_offset,
                  ".") == 0 &&
           shell_dep_graph_validate(&graph).valid);
  }

  /* Error behavior differs between Bash releases. Keep genuine returning
   * errors and dynamic argv separate from the statically numeric proof. */
  static const char *const uncertain[] = {
      "exit ''",
      "exit nonsense",
      "exit +",
      "exit 9223372036854775808",
      "exit -9223372036854775809",
      "exit 0 1",
      "exit -- --",
      "exit \"$status\"",
      "exit $status",
      "exit 256 $extra",
      "exit -- 256 $extra",
      "exit --help",
  };
  for (size_t i = 0; i < sizeof(uncertain) / sizeof(uncertain[0]); i++) {
    char source[256];
    snprintf(source, sizeof(source), "%s; time true", uncertain[i]);
    ASSERT(parse(source, &graph) == SHELL_DEP_OK);
    timer = find_time(&graph);
    ASSERT(timer >= 0 &&
           graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_EXTERNAL &&
           shell_dep_graph_validate(&graph).valid);
  }
  /* `exit --help` prints help and returns EX_USAGE: the list continues as it
   * does after `false`, and only `||` reaches its right side. */
  static const char *const help_lists[][2] = {
      {"exit --help && echo a >f", "false && echo a >f"},
      {"exit --help || echo a >f", "false || echo a >f"},
  };
  for (size_t i = 0; i < sizeof(help_lists) / sizeof(help_lists[0]); i++) {
    shell_dep_graph_t reference = {0};
    ASSERT(parse(help_lists[i][1], &reference) == SHELL_DEP_OK);
    uint32_t reference_edges = reference.edge_count;
    ASSERT(parse(help_lists[i][0], &graph) == SHELL_DEP_OK);
    ASSERT(graph.edge_count == reference_edges);
  }
  static const char *const expansion_status[] = {
      "(true; exit >\"$(printf /dev/null; false)\") || time true",
      "true; ( { exit; } >\"$(printf /dev/null; false)\" ) || time true",
      "false; ( { exit; } >\"$(printf /dev/null; true)\" ) && time true",
      "(true; X=\"$(false)\" exit) || time true",
      "(true; exit <<<\"$(false)\") || time true",
      "(true; <<<\"$(false)\" exit) || time true",
      "(true; exit <<<\"`false`\") || time true",
      "(true; exit <<< <(printf '%s' \"$(true)\") <<<\"$(false)\") || time "
      "true",
      "(true; exit <<<\"$(false)\" <<< <(printf '%s' \"$(true)\")) || time "
      "true",
      "(true; exit <<EOF\n$(false)\nEOF\n) || time true",
      ("false; ( { exit; } > >(cat) >\"$(printf /dev/null; true)\" ) && time "
       "true"),
  };
  for (size_t i = 0; i < sizeof(expansion_status) / sizeof(expansion_status[0]);
       i++) {
    ASSERT(parse(expansion_status[i], &graph) == SHELL_DEP_OK);
    timer = find_time(&graph);
    if (timer < 0 ||
        graph.nodes[timer].time.report_route != SHELL_TIME_REPORT_EXTERNAL)
      printf("\n    expanded exit status: %s\n", expansion_status[i]);
    ASSERT(timer >= 0 &&
           graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_EXTERNAL &&
           shell_dep_graph_validate(&graph).valid);
  }
  /* A compound's document setup can fail before its body runs. That ordinary
   * failure remains possible regardless of substitutions in a process child;
   * adding the child must not change the parent's possible report routes. */
  static const char *const group_setup[] = {
      "true; ({ exit; } <<< <(printf x)) || time true",
      "true; ({ exit; } <<< <(printf '%s' \"$(false)\")) || time true",
  };
  for (size_t i = 0; i < sizeof(group_setup) / sizeof(group_setup[0]); i++) {
    ASSERT(parse(group_setup[i], &graph) == SHELL_DEP_OK);
    timer = find_time(&graph);
    ASSERT(timer >= 0 &&
           graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_EXTERNAL &&
           shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(timing_report_document_liveness) {
  static const struct {
    const char *source;
    shell_dep_edge_type_t type;
  } cases[] = {
      {"exec 2>out && time : 2>&-", SHELL_EDGE_WRITE},
      {"time exec 2>out", SHELL_EDGE_WRITE},
      {"exec 2>out; time : 2>&-", SHELL_EDGE_WRITE},
      {"exec 2>>out && time : 2>&-", SHELL_EDGE_APPEND},
      {"exec {fd}>out; exec 2>&$fd; exec {fd}>&-; time : 2>&-",
       SHELL_EDGE_WRITE},
  };
  shell_dep_graph_t graph = {0};
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    ASSERT(parse(cases[i].source, &graph) == SHELL_DEP_OK);
    int timer = find_time(&graph);
    int file = find_file_doc(&graph, "out");
    ASSERT(timer >= 0 && file >= 0);
    ASSERT(has_edge_fds(&graph, cases[i].type, (uint32_t)timer, (uint32_t)file,
                        2, SHELL_DEP_FD_NONE));
    ASSERT(!(graph.nodes[file].doc.flags & SHELL_DEP_DOC_FLAG_TRANSIENT));
    ASSERT(shell_dep_graph_validate(&graph).valid);
    graph.nodes[file].doc.flags |= SHELL_DEP_DOC_FLAG_TRANSIENT;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  /* A setup-only document must still be transient without the report. */
  ASSERT(parse("exec 2>out && : 2>&-", &graph) == SHELL_DEP_OK);
  int file = find_file_doc(&graph, "out");
  ASSERT(file >= 0 &&
         (graph.nodes[file].doc.flags & SHELL_DEP_DOC_FLAG_TRANSIENT) &&
         shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(bash_pipeline_time_report_routes) {
  shell_dep_graph_t graph = {0};
  /* Name enumeration is not indirect dereferencing and cannot contribute an
   * expansion-abort branch. A following unconditional exec owns the complete
   * timing-report route, including when enumeration is nested or in I/O. */
  for (size_t i = 0; i < sizeof(shellsplit_test_enumeration_time_routes) /
                             sizeof(shellsplit_test_enumeration_time_routes[0]);
       i++) {
    ASSERT(parse(shellsplit_test_enumeration_time_routes[i], &graph) ==
           SHELL_DEP_OK);
    unsigned timers = 0;
    for (uint32_t node = 0; node < graph.node_count; node++) {
      if (graph.nodes[node].type != SHELL_NODE_TIME)
        continue;
      const shell_dep_time_t *time = &graph.nodes[node].time;
      ASSERT(time->report_route == SHELL_TIME_REPORT_EXTERNAL &&
             time->report_target_fd == 1 &&
             time->report_route_flags == SHELL_TIME_REPORT_ROUTE_EXTERNAL &&
             !time_has_external_fd(&graph, (int)node, 2));
      timers++;
    }
    ASSERT(timers > 0 && shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("time true", &graph) == SHELL_DEP_OK);
  int timer = find_time(&graph);
  ASSERT(timer >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_EXTERNAL &&
         graph.nodes[timer].time.report_target_fd == 2 &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("time>/tmp/timing printf value", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  int source = find_first_cmd(&graph);
  int timing = find_file_doc(&graph, "/tmp/timing");
  ASSERT(
      timer >= 0 && source >= 0 && timing >= 0 &&
      graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_EXTERNAL &&
      graph.nodes[timer].time.report_target_fd == 2 &&
      has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)source, (uint32_t)timing,
                   1, SHELL_DEP_FD_NONE) &&
      !has_edge(&graph, SHELL_EDGE_WRITE, (uint32_t)timer, (uint32_t)timing) &&
      shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("time true 2>local", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  int local = find_file_doc(&graph, "local");
  ASSERT(
      timer >= 0 && local >= 0 &&
      graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_EXTERNAL &&
      graph.nodes[timer].time.report_target_fd == 2 &&
      !has_edge(&graph, SHELL_EDGE_WRITE, (uint32_t)timer, (uint32_t)local) &&
      shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("time true 2>&-", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  ASSERT(timer >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_EXTERNAL &&
         graph.nodes[timer].time.report_target_fd == 2 &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("exec 2>persistent || exit; time { printf x >&2; } 2>local",
               &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  int persistent = find_file_doc(&graph, "persistent");
  local = find_file_doc(&graph, "local");
  ASSERT(
      timer >= 0 && persistent >= 0 && local >= 0 &&
      graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_GRAPH &&
      has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                   (uint32_t)persistent, 2, SHELL_DEP_FD_NONE) &&
      !has_edge(&graph, SHELL_EDGE_WRITE, (uint32_t)timer, (uint32_t)local) &&
      shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("{ time true; } 2>outer", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  int outer = find_file_doc(&graph, "outer");
  ASSERT(timer >= 0 && outer >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_GRAPH &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                      (uint32_t)outer, 2, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("time exec 2>new", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  int replacement = find_file_doc(&graph, "new");
  ASSERT(
      timer >= 0 && replacement >= 0 &&
      graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_MULTIPLE &&
      time_has_external_fd(&graph, timer, 2) &&
      graph.nodes[timer].time.report_route_flags ==
          (SHELL_TIME_REPORT_ROUTE_GRAPH | SHELL_TIME_REPORT_ROUTE_EXTERNAL) &&
      has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                   (uint32_t)replacement, 2, SHELL_DEP_FD_NONE) &&
      shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("time exec 2>new && true", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  replacement = find_file_doc(&graph, "new");
  ASSERT(
      timer >= 0 && replacement >= 0 &&
      graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_MULTIPLE &&
      time_has_external_fd(&graph, timer, 2) &&
      graph.nodes[timer].time.report_route_flags ==
          (SHELL_TIME_REPORT_ROUTE_GRAPH | SHELL_TIME_REPORT_ROUTE_EXTERNAL) &&
      has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                   (uint32_t)replacement, 2, SHELL_DEP_FD_NONE) &&
      shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("time { exec 2>new; }", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  replacement = find_file_doc(&graph, "new");
  ASSERT(
      timer >= 0 && replacement >= 0 &&
      graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_MULTIPLE &&
      time_has_external_fd(&graph, timer, 2) &&
      graph.nodes[timer].time.report_route_flags ==
          (SHELL_TIME_REPORT_ROUTE_GRAPH | SHELL_TIME_REPORT_ROUTE_EXTERNAL) &&
      has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                   (uint32_t)replacement, 2, SHELL_DEP_FD_NONE) &&
      shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("time (exec 2>new)", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  replacement = find_file_doc(&graph, "new");
  ASSERT(
      timer >= 0 && replacement >= 0 &&
      graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_MULTIPLE &&
      time_has_external_fd(&graph, timer, 2) &&
      graph.nodes[timer].time.report_route_flags ==
          (SHELL_TIME_REPORT_ROUTE_GRAPH | SHELL_TIME_REPORT_ROUTE_EXTERNAL) &&
      has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                   (uint32_t)replacement, 2, SHELL_DEP_FD_NONE) &&
      shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("time exec 2>new | cat", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  replacement = find_file_doc(&graph, "new");
  ASSERT(timer >= 0 && replacement >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_EXTERNAL &&
         !has_edge(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                   (uint32_t)replacement) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("exec 2>>log && time true", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  int log = find_file_doc(&graph, "log");
  ASSERT(timer >= 0 && log >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_GRAPH &&
         has_edge_fds(&graph, SHELL_EDGE_APPEND, (uint32_t)timer, (uint32_t)log,
                      2, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("exec {log}>>named || exit; exec 2>&$log; time true", &graph) ==
         SHELL_DEP_OK);
  timer = find_time(&graph);
  int named = find_file_doc(&graph, "named");
  ASSERT(timer >= 0 && named >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_GRAPH &&
         has_edge_fds(&graph, SHELL_EDGE_APPEND, (uint32_t)timer,
                      (uint32_t)named, 2, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("exec {log}>named || exit; time true 2>&$log", &graph) ==
         SHELL_DEP_OK);
  timer = find_time(&graph);
  named = find_file_doc(&graph, "named");
  ASSERT(
      timer >= 0 && named >= 0 &&
      graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_EXTERNAL &&
      graph.nodes[timer].time.report_target_fd == 2 &&
      !has_edge(&graph, SHELL_EDGE_WRITE, (uint32_t)timer, (uint32_t)named) &&
      shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("exec {log}>named || exit; time exec 2>&$log", &graph) ==
         SHELL_DEP_OK);
  timer = find_time(&graph);
  named = find_file_doc(&graph, "named");
  ASSERT(timer >= 0 && named >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_GRAPH &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                      (uint32_t)named, 2, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("exec 2>$(printf error-name) && time true", &graph) ==
         SHELL_DEP_OK);
  timer = find_time(&graph);
  int dynamic = find_file_doc(&graph, "$(printf error-name)");
  ASSERT(timer >= 0 && dynamic >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_GRAPH &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                      (uint32_t)dynamic, 2, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("exec 2>&1; time true", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  ASSERT(timer >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_EXTERNAL &&
         graph.nodes[timer].time.report_target_fd == 1 &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("exec 2>&-; time true", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  ASSERT(timer >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_CLOSED &&
         graph.nodes[timer].time.report_target_fd == SHELL_DEP_FD_NONE &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("time exec 2>&-", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  ASSERT(timer >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_CLOSED &&
         graph.nodes[timer].time.report_target_fd == SHELL_DEP_FD_NONE &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("exec 2>old || exit; exec 2<input && time true", &graph) ==
         SHELL_DEP_OK);
  timer = find_time(&graph);
  ASSERT(timer >= 0 &&
         graph.nodes[timer].time.report_route ==
             SHELL_TIME_REPORT_UNAVAILABLE &&
         graph.nodes[timer].time.report_route_flags ==
             SHELL_TIME_REPORT_ROUTE_UNAVAILABLE &&
         graph.nodes[timer].time.report_target_fd == SHELL_DEP_FD_NONE &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("exec 2>old || exit; probe && exec 2<input; time true",
               &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  int old = find_file_doc(&graph, "old");
  ASSERT(timer >= 0 && old >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_MULTIPLE &&
         graph.nodes[timer].time.report_route_flags ==
             (SHELL_TIME_REPORT_ROUTE_GRAPH |
              SHELL_TIME_REPORT_ROUTE_UNAVAILABLE) &&
         graph.nodes[timer].time.report_external_fd_count == 0 &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer, (uint32_t)old,
                      2, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("! false && exec 2>negated && time true", &graph) ==
         SHELL_DEP_OK);
  timer = find_time(&graph);
  int negated = find_file_doc(&graph, "negated");
  ASSERT(timer >= 0 && negated >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_GRAPH &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                      (uint32_t)negated, 2, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("! true && exec 2>skipped; time true", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  int skipped = find_file_doc(&graph, "skipped");
  ASSERT(
      timer >= 0 && skipped >= 0 &&
      graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_EXTERNAL &&
      graph.nodes[timer].time.report_target_fd == 2 &&
      !has_edge(&graph, SHELL_EDGE_WRITE, (uint32_t)timer, (uint32_t)skipped) &&
      shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("{ time true; } |& cat", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  int cat = find_cmd_tokens(&graph, "cat", NULL);
  ASSERT(timer >= 0 && cat >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_GRAPH &&
         has_edge_fds(&graph, SHELL_EDGE_PIPE, (uint32_t)timer, (uint32_t)cat,
                      2, 0) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("{ time true; } 2> >(cat)", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  int endpoint = find_endpoint(&graph);
  ASSERT(timer >= 0 && endpoint >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_GRAPH &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                      (uint32_t)endpoint, 2, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("exec 2>err && echo \"$(time true)\"", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  int error_file = find_file_doc(&graph, "err");
  ASSERT(timer >= 0 && error_file >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_GRAPH &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                      (uint32_t)error_file, 2, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("echo \"$(exec 2>&1; time true)\"", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  int echo = find_cmd_tokens(&graph, "echo", NULL);
  bool timed_word_flow = false;
  for (uint32_t endpoint_node = 0; endpoint_node < graph.node_count;
       endpoint_node++) {
    if (graph.nodes[endpoint_node].type != SHELL_NODE_ENDPOINT)
      continue;
    timed_word_flow =
        timed_word_flow ||
        (has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer, endpoint_node,
                      2, SHELL_DEP_FD_NONE) &&
         has_edge(&graph, SHELL_EDGE_SUBST, endpoint_node, (uint32_t)echo));
  }
  ASSERT(timer >= 0 && echo >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_GRAPH &&
         !time_has_external_fd(&graph, timer, 1) && timed_word_flow &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("cat <(exec 2>&1; time true)", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  int cat_subst = find_cmd_tokens(&graph, "cat", NULL);
  bool timed_process_flow = false;
  for (uint32_t endpoint_node = 0; endpoint_node < graph.node_count;
       endpoint_node++) {
    if (graph.nodes[endpoint_node].type != SHELL_NODE_ENDPOINT)
      continue;
    timed_process_flow =
        timed_process_flow ||
        (has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer, endpoint_node,
                      2, SHELL_DEP_FD_NONE) &&
         has_edge_fds(&graph, SHELL_EDGE_SUBST, endpoint_node,
                      (uint32_t)cat_subst, SHELL_DEP_FD_NONE,
                      SHELL_DEP_FD_NONE));
  }
  ASSERT(timer >= 0 && cat_subst >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_GRAPH &&
         !time_has_external_fd(&graph, timer, 1) && timed_process_flow &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("time true; exec 2>later", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  int later = find_file_doc(&graph, "later");
  ASSERT(
      timer >= 0 && later >= 0 &&
      graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_EXTERNAL &&
      graph.nodes[timer].time.report_target_fd == 2 &&
      !has_edge(&graph, SHELL_EDGE_WRITE, (uint32_t)timer, (uint32_t)later) &&
      shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("time (true) 2>local", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  local = find_file_doc(&graph, "local");
  ASSERT(timer >= 0 && local >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_GRAPH &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                      (uint32_t)local, 2, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("time { true; } 2>local", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  local = find_file_doc(&graph, "local");
  ASSERT(
      timer >= 0 && local >= 0 &&
      graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_EXTERNAL &&
      time_has_external_fd(&graph, timer, 2) &&
      !has_edge(&graph, SHELL_EDGE_WRITE, (uint32_t)timer, (uint32_t)local) &&
      shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("time (true) 2>local | cat", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  local = find_file_doc(&graph, "local");
  ASSERT(
      timer >= 0 && local >= 0 &&
      graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_EXTERNAL &&
      !has_edge(&graph, SHELL_EDGE_WRITE, (uint32_t)timer, (uint32_t)local) &&
      shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("time true 2>local &", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  local = find_file_doc(&graph, "local");
  ASSERT(
      timer >= 0 && local >= 0 &&
      graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_EXTERNAL &&
      !has_edge(&graph, SHELL_EDGE_WRITE, (uint32_t)timer, (uint32_t)local) &&
      shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("time { true; } 2>local &", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  local = find_file_doc(&graph, "local");
  ASSERT(timer >= 0 && local >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_GRAPH &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                      (uint32_t)local, 2, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("time exec 2>new &", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  replacement = find_file_doc(&graph, "new");
  ASSERT(
      timer >= 0 && replacement >= 0 &&
      graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_MULTIPLE &&
      time_has_external_fd(&graph, timer, 2) &&
      graph.nodes[timer].time.report_route_flags ==
          (SHELL_TIME_REPORT_ROUTE_GRAPH | SHELL_TIME_REPORT_ROUTE_EXTERNAL) &&
      has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                   (uint32_t)replacement, 2, SHELL_DEP_FD_NONE) &&
      shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("time { exec 2>new; } &", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  replacement = find_file_doc(&graph, "new");
  ASSERT(
      timer >= 0 && replacement >= 0 &&
      graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_MULTIPLE &&
      time_has_external_fd(&graph, timer, 2) &&
      graph.nodes[timer].time.report_route_flags ==
          (SHELL_TIME_REPORT_ROUTE_GRAPH | SHELL_TIME_REPORT_ROUTE_EXTERNAL) &&
      has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                   (uint32_t)replacement, 2, SHELL_DEP_FD_NONE) &&
      shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("time (exec 2>new) | cat", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  replacement = find_file_doc(&graph, "new");
  ASSERT(timer >= 0 && replacement >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_EXTERNAL &&
         !has_edge(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                   (uint32_t)replacement) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("time { exec 2>new; } | cat", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  replacement = find_file_doc(&graph, "new");
  ASSERT(timer >= 0 && replacement >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_EXTERNAL &&
         !has_edge(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                   (uint32_t)replacement) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("probe && exec 2>new; time true", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  replacement = find_file_doc(&graph, "new");
  ASSERT(
      timer >= 0 && replacement >= 0 &&
      graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_MULTIPLE &&
      graph.nodes[timer].time.report_route_flags ==
          (SHELL_TIME_REPORT_ROUTE_EXTERNAL | SHELL_TIME_REPORT_ROUTE_GRAPH) &&
      time_has_external_fd(&graph, timer, 2) &&
      has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                   (uint32_t)replacement, 2, SHELL_DEP_FD_NONE) &&
      shell_dep_graph_validate(&graph).valid);

  /* `||` has the same unknown-status descriptor alternatives as `&&`: the
   * branch either preserves fd 2 or persistently replaces it before timing. */
  ASSERT(parse("probe || exec 2>or-new; time true", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  int or_replacement = find_file_doc(&graph, "or-new");
  ASSERT(
      timer >= 0 && or_replacement >= 0 &&
      graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_MULTIPLE &&
      graph.nodes[timer].time.report_route_flags ==
          (SHELL_TIME_REPORT_ROUTE_EXTERNAL | SHELL_TIME_REPORT_ROUTE_GRAPH) &&
      time_has_external_fd(&graph, timer, 2) &&
      has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                   (uint32_t)or_replacement, 2, SHELL_DEP_FD_NONE) &&
      shell_dep_graph_validate(&graph).valid);

  /* A later unconditional close resolves every prior OR alternative. */
  ASSERT(parse("probe || exec 2>or-closed; exec 2>&-; time true", &graph) ==
         SHELL_DEP_OK);
  timer = find_time(&graph);
  int or_closed = find_file_doc(&graph, "or-closed");
  ASSERT(timer >= 0 && or_closed >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_CLOSED &&
         !has_edge(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                   (uint32_t)or_closed) &&
         shell_dep_graph_validate(&graph).valid);

  /* `&&` and `||` are left-associative. Either descriptor-changing branch
   * can be the final state of this mixed list. A redirect setup can itself
   * fail, so preserve the unchanged external fallback as well. */
  ASSERT(parse("probe && exec 2>and-new || exec 2>or-new; time true", &graph) ==
         SHELL_DEP_OK);
  timer = find_time(&graph);
  int and_replacement = find_file_doc(&graph, "and-new");
  or_replacement = find_file_doc(&graph, "or-new");
  ASSERT(
      timer >= 0 && and_replacement >= 0 && or_replacement >= 0 &&
      graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_MULTIPLE &&
      graph.nodes[timer].time.report_route_flags ==
          (SHELL_TIME_REPORT_ROUTE_EXTERNAL | SHELL_TIME_REPORT_ROUTE_GRAPH) &&
      time_has_external_fd(&graph, timer, 2) &&
      has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                   (uint32_t)and_replacement, 2, SHELL_DEP_FD_NONE) &&
      has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                   (uint32_t)or_replacement, 2, SHELL_DEP_FD_NONE) &&
      shell_dep_graph_validate(&graph).valid);

  /* The copied descriptor must exist on every path: each branch replaces the
   * base open, and the copy never falls back to the external stderr. */
  ASSERT(parse("exec 3>base3 || exit; probe && exec 3>first3; "
               "probe && exec 3>second3; exec 2>&3; time true",
               &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  int first3 = find_file_doc(&graph, "first3");
  int second3 = find_file_doc(&graph, "second3");
  ASSERT(timer >= 0 && first3 >= 0 && second3 >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_MULTIPLE &&
         graph.nodes[timer].time.report_external_fd_count == 0 &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                      (uint32_t)find_file_doc(&graph, "base3"), 2,
                      SHELL_DEP_FD_NONE) &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                      (uint32_t)first3, 2, SHELL_DEP_FD_NONE) &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                      (uint32_t)second3, 2, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("exec 3>base3 || exit; probe || exec 3>or-indirect; "
               "exec 2>&3; time true",
               &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  int or_indirect = find_file_doc(&graph, "or-indirect");
  ASSERT(timer >= 0 && or_indirect >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_MULTIPLE &&
         graph.nodes[timer].time.report_route_flags ==
             SHELL_TIME_REPORT_ROUTE_GRAPH &&
         graph.nodes[timer].time.report_external_fd_count == 0 &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                      (uint32_t)find_file_doc(&graph, "base3"), 2,
                      SHELL_DEP_FD_NONE) &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                      (uint32_t)or_indirect, 2, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("exec 3>base3 || exit; probe && exec 3>shadowed3 3>final3; "
               "exec 2>&3; time true",
               &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  int shadowed3 = find_file_doc(&graph, "shadowed3");
  int final3 = find_file_doc(&graph, "final3");
  ASSERT(timer >= 0 && shadowed3 >= 0 && final3 >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_MULTIPLE &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                      (uint32_t)find_file_doc(&graph, "base3"), 2,
                      SHELL_DEP_FD_NONE) &&
         !has_edge(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                   (uint32_t)shadowed3) &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                      (uint32_t)final3, 2, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);

#define MANY_CONDITIONAL_DESCRIPTORS                                           \
  "probe && exec 3>f3; probe && exec 4>f4; "                                   \
  "probe && exec 5>f5; probe && exec 6>f6; "                                   \
  "probe && exec 7>f7; probe && exec 8>f8; "                                   \
  "probe && exec 9>f9; probe && exec 10>f10; "                                 \
  "probe && exec 11>f11; probe && exec 12>f12; "                               \
  "probe && exec 13>f13; probe && exec 14>f14; "                               \
  "probe && exec 15>f15; probe && exec 16>f16; "                               \
  "probe && exec 17>f17; probe && exec 18>f18; "                               \
  "probe && exec 19>f19; "
  ASSERT(parse(MANY_CONDITIONAL_DESCRIPTORS "time true", &graph) ==
         SHELL_DEP_OK);
  timer = find_time(&graph);
  ASSERT(timer >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_EXTERNAL &&
         graph.nodes[timer].time.report_target_fd == 2 &&
         time_has_external_fd(&graph, timer, 2) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("exec 19>base19 || exit; " MANY_CONDITIONAL_DESCRIPTORS
               "exec 2>&19; time true",
               &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  int nineteenth = find_file_doc(&graph, "f19");
  ASSERT(timer >= 0 && nineteenth >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_MULTIPLE &&
         graph.nodes[timer].time.report_route_flags ==
             SHELL_TIME_REPORT_ROUTE_GRAPH &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                      (uint32_t)find_file_doc(&graph, "base19"), 2,
                      SHELL_DEP_FD_NONE) &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                      (uint32_t)nineteenth, 2, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse(MANY_CONDITIONAL_DESCRIPTORS
               "exec 19>final19 && exec 2>&19 && time true",
               &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  int final_nineteenth = find_file_doc(&graph, "final19");
  ASSERT(timer >= 0 && final_nineteenth >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_GRAPH &&
         !time_has_external_fd(&graph, timer, 19) &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                      (uint32_t)final_nineteenth, 2, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);
#undef MANY_CONDITIONAL_DESCRIPTORS

  /* Exercise the same overflow journal through OR alternatives.  Descriptor
   * choices beyond the inline route set must survive the later fd 2 import. */
#define MANY_OR_CONDITIONAL_DESCRIPTORS                                        \
  "probe || exec 3>o3; probe || exec 4>o4; "                                   \
  "probe || exec 5>o5; probe || exec 6>o6; "                                   \
  "probe || exec 7>o7; probe || exec 8>o8; "                                   \
  "probe || exec 9>o9; probe || exec 10>o10; "                                 \
  "probe || exec 11>o11; probe || exec 12>o12; "                               \
  "probe || exec 13>o13; probe || exec 14>o14; "                               \
  "probe || exec 15>o15; probe || exec 16>o16; "                               \
  "probe || exec 17>o17; probe || exec 18>o18; "                               \
  "probe || exec 19>o19; "
  ASSERT(parse("exec 19>base19 || exit; " MANY_OR_CONDITIONAL_DESCRIPTORS
               "exec 2>&19; time true",
               &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  nineteenth = find_file_doc(&graph, "o19");
  ASSERT(timer >= 0 && nineteenth >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_MULTIPLE &&
         graph.nodes[timer].time.report_route_flags ==
             SHELL_TIME_REPORT_ROUTE_GRAPH &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                      (uint32_t)find_file_doc(&graph, "base19"), 2,
                      SHELL_DEP_FD_NONE) &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                      (uint32_t)nineteenth, 2, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);
#undef MANY_OR_CONDITIONAL_DESCRIPTORS

  ASSERT(parse("exec 3>base3 || exit; probe && exec 3>first; "
               "exec 4>&3 3>second || exit; exec 2>&4; time true",
               &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  int first = find_file_doc(&graph, "first");
  int second = find_file_doc(&graph, "second");
  ASSERT(
      timer >= 0 && first >= 0 && second >= 0 &&
      graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_MULTIPLE &&
      has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                   (uint32_t)find_file_doc(&graph, "base3"), 2,
                   SHELL_DEP_FD_NONE) &&
      has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer, (uint32_t)first,
                   2, SHELL_DEP_FD_NONE) &&
      !has_edge(&graph, SHELL_EDGE_WRITE, (uint32_t)timer, (uint32_t)second) &&
      shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("exec 3>base3 || exit; probe && exec 3>new; exec 2>&3; "
               "time true",
               &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  replacement = find_file_doc(&graph, "new");
  ASSERT(timer >= 0 && replacement >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_MULTIPLE &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                      (uint32_t)find_file_doc(&graph, "base3"), 2,
                      SHELL_DEP_FD_NONE) &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                      (uint32_t)replacement, 2, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("probe && exec 2>new && time true", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  replacement = find_file_doc(&graph, "new");
  ASSERT(timer >= 0 && replacement >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_GRAPH &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                      (uint32_t)replacement, 2, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("probe && exec 3>new && time exec 2>&3", &graph) ==
         SHELL_DEP_OK);
  timer = find_time(&graph);
  replacement = find_file_doc(&graph, "new");
  ASSERT(timer >= 0 && replacement >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_GRAPH &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                      (uint32_t)replacement, 2, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("probe && time { exec 2>new; true; }", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  replacement = find_file_doc(&graph, "new");
  ASSERT(
      timer >= 0 && replacement >= 0 &&
      graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_MULTIPLE &&
      time_has_external_fd(&graph, timer, 2) &&
      graph.nodes[timer].time.report_route_flags ==
          (SHELL_TIME_REPORT_ROUTE_GRAPH | SHELL_TIME_REPORT_ROUTE_EXTERNAL) &&
      has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                   (uint32_t)replacement, 2, SHELL_DEP_FD_NONE) &&
      shell_dep_graph_validate(&graph).valid);

  /* A descriptor-changing exec inside the timed foreground brace may be
   * skipped independently of the brace itself. The report belongs to the
   * containing shell, so retain both the unchanged and changed routes. */
  ASSERT(parse("time { probe && exec 2>new; true; }", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  replacement = find_file_doc(&graph, "new");
  ASSERT(
      timer >= 0 && replacement >= 0 &&
      graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_MULTIPLE &&
      graph.nodes[timer].time.report_route_flags ==
          (SHELL_TIME_REPORT_ROUTE_EXTERNAL | SHELL_TIME_REPORT_ROUTE_GRAPH) &&
      time_has_external_fd(&graph, timer, 2) &&
      has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                   (uint32_t)replacement, 2, SHELL_DEP_FD_NONE) &&
      shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("probe && exec 2>&-; time true", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  ASSERT(
      timer >= 0 &&
      graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_MULTIPLE &&
      graph.nodes[timer].time.report_route_flags ==
          (SHELL_TIME_REPORT_ROUTE_EXTERNAL | SHELL_TIME_REPORT_ROUTE_CLOSED) &&
      time_has_external_fd(&graph, timer, 2) &&
      shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("probe && exec 2>&1; time true", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  ASSERT(timer >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_MULTIPLE &&
         graph.nodes[timer].time.report_route_flags ==
             SHELL_TIME_REPORT_ROUTE_EXTERNAL &&
         time_has_external_fd(&graph, timer, 1) &&
         time_has_external_fd(&graph, timer, 2) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("probe && exec 2>maybe; exec 2>final && time true", &graph) ==
         SHELL_DEP_OK);
  timer = find_time(&graph);
  int final = find_file_doc(&graph, "final");
  ASSERT(timer >= 0 && final >= 0 &&
         graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_GRAPH &&
         has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                      (uint32_t) final, 2, SHELL_DEP_FD_NONE) &&
         shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("probe && time exec 2>new", &graph) == SHELL_DEP_OK);
  timer = find_time(&graph);
  replacement = find_file_doc(&graph, "new");
  ASSERT(
      timer >= 0 && replacement >= 0 &&
      graph.nodes[timer].time.report_route == SHELL_TIME_REPORT_MULTIPLE &&
      time_has_external_fd(&graph, timer, 2) &&
      graph.nodes[timer].time.report_route_flags ==
          (SHELL_TIME_REPORT_ROUTE_GRAPH | SHELL_TIME_REPORT_ROUTE_EXTERNAL) &&
      has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)timer,
                   (uint32_t)replacement, 2, SHELL_DEP_FD_NONE) &&
      shell_dep_graph_validate(&graph).valid);

  static const char *const bounded_routes[] = {
      "{ time true; } 2>outer",
      "{ time true; } |& cat",
      "exec 2>err && echo \"$(time true)\"",
      "exec 3>base3 || exit; probe && exec 3>new; exec 2>&3; time true",
      "exec 2>base; probe && exec 2>new; time true",
  };
  for (size_t route = 0;
       route < sizeof(bounded_routes) / sizeof(bounded_routes[0]); route++) {
    ASSERT(parse(bounded_routes[route], &graph) == SHELL_DEP_OK);
    uint32_t full_edge_count = graph.edge_count;
    for (uint32_t edge_limit = 0; edge_limit <= full_edge_count; edge_limit++) {
      shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
      limits.max_edges = edge_limit;
      shell_dep_error_t status = shell_dep_graph_parse(
          bounded_routes[route], strlen(bounded_routes[route]), ".", &limits,
          &graph);
      ASSERT((status == SHELL_DEP_OK || status == SHELL_DEP_ETRUNC) &&
             shell_dep_graph_validate(&graph).valid);
    }
  }
  pass_count++;
}

/* The validation API is also a corruption-safe diagnostic boundary. Exercise
 * each public shape class with deliberately malformed, bounded graphs so a
 * caller can rely on it before inspecting any node or edge payload. */
TEST(validation_defensive_diagnostics_matrix) {
  static const char group_span[] = "{ x; }";
  bool valid = true;
  shell_dep_graph_validation_t validation;

  shell_dep_graph_t graph = {0};
  graph.node_count = SHELL_DEP_MAX_NODES + 1;
  graph.edge_count = SHELL_DEP_MAX_EDGES + 1;
  graph.cwd_buf.len = SHELL_DEP_CWD_BUF_SIZE + 1;
  validation = shell_dep_graph_validate(&graph);
  valid = valid && !validation.valid && validation.error_count == 3;

  graph = (shell_dep_graph_t){0};
  graph.cwd_buf.data[0] = '.';
  graph.cwd_buf.data[1] = '\0';
  graph.cwd_buf.len = 2;
  graph.node_count = 2;
  graph.nodes[0].type = SHELL_NODE_CMD;
  graph.nodes[1].type = SHELL_NODE_CMD;
  graph.nodes[0].cmd.cwd_offset = 0;
  graph.nodes[1].cmd.cwd_offset = 0;
  /* No pipeline: a zero endpoint would name node 0 on both ends. */
  for (int command = 0; command < 2; command++)
    graph.nodes[command].cmd.pipe_stdin_source =
        graph.nodes[command].cmd.pipe_stdin_target =
            graph.nodes[command].cmd.pipe_stdout_source =
                graph.nodes[command].cmd.pipe_stdout_target = UINT32_MAX;

  shell_dep_graph_t malformed = graph;
  malformed.nodes[0].type = (shell_dep_node_type_t)99;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed = graph;
  malformed.nodes[0].cmd.cwd_offset = 2;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed = graph;
  malformed.cwd_buf.data[1] = '.';
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed = graph;
  malformed.nodes[0].type = SHELL_NODE_DOC;
  malformed.nodes[0].doc.kind = SHELL_DOC_FILE;
  malformed.nodes[0].doc.path_len = 1;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed = graph;
  malformed.nodes[0].type = SHELL_NODE_GROUP;
  malformed.nodes[0].group.kind = 99;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed = graph;
  malformed.nodes[0].type = SHELL_NODE_GROUP;
  malformed.nodes[0].group.kind = SHELL_GROUP_BRACE;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed = graph;
  malformed.nodes[0].type = SHELL_NODE_GROUP;
  malformed.nodes[0].group.kind = SHELL_GROUP_BRACE;
  malformed.nodes[0].group.start = group_span;
  malformed.nodes[0].group.length = sizeof(group_span) - 1;
  malformed.nodes[0].group.parent = 1;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed = graph;
  malformed.nodes[0].type = SHELL_NODE_ENDPOINT;
  malformed.nodes[0].endpoint.reserved = UINT8_MAX;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed = graph;
  malformed.nodes[0].type = SHELL_NODE_ENDPOINT;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;

  malformed = graph;
  malformed.nodes[0].cmd.pipeline_time_mode =
      (shell_pipeline_time_mode_t)(SHELL_PIPE_TIME_POSIX + 1);
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed = graph;
  malformed.nodes[0].cmd.pipeline_time_id = 1;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed = graph;
  malformed.nodes[0].type = SHELL_NODE_GROUP;
  malformed.nodes[0].group.pipeline_time_mode =
      (shell_pipeline_time_mode_t)(SHELL_PIPE_TIME_POSIX + 1);
  valid = valid && !shell_dep_graph_validate(&malformed).valid;

  shell_dep_graph_t timed = graph;
  timed.node_count = 4;
  timed.nodes[0].cmd.pipeline_time_mode = SHELL_PIPE_TIME_DEFAULT;
  timed.nodes[0].cmd.pipeline_time_id = 3;
  timed.nodes[2] = (shell_dep_node_t){
      .type = SHELL_NODE_TIME,
      .time = {.start = group_span,
               .length = sizeof(group_span) - 1,
               .mode = SHELL_PIPE_TIME_DEFAULT,
               .report_fd = 2,
               .report_target_fd = 2,
               .report_route = SHELL_TIME_REPORT_EXTERNAL,
               .report_route_flags = SHELL_TIME_REPORT_ROUTE_EXTERNAL,
               .report_external_fd_count = 1,
               .report_external_fds = {2}},
  };
  timed.nodes[3] =
      (shell_dep_node_t){.type = SHELL_NODE_FD, .fd = {.number = 2}};
  timed.edge_count = 2;
  timed.edges[1] = (shell_dep_edge_t){.type = SHELL_EDGE_WRITE,
                                      .dir = SHELL_DIR_FORWARD,
                                      .from = 2,
                                      .to = 3,
                                      .source_fd = 2,
                                      .target_fd = SHELL_DEP_FD_NONE};
  timed.edges[0] = (shell_dep_edge_t){
      .type = SHELL_EDGE_TIME,
      .dir = SHELL_DIR_FORWARD,
      .from = 2,
      .to = 0,
      .source_fd = SHELL_DEP_FD_NONE,
      .target_fd = SHELL_DEP_FD_NONE,
  };
  valid = valid && shell_dep_graph_validate(&timed).valid;
  malformed = graph;
  malformed.nodes[0].cmd.pipeline_time_mode = SHELL_PIPE_TIME_DEFAULT;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed.status = SHELL_DEP_STATUS_TRUNCATED;
  valid = valid && shell_dep_graph_validate(&malformed).valid;
  malformed = timed;
  malformed.nodes[0].cmd.pipeline_time_id = 2;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  shell_dep_graph_t timed_group = timed;
  timed_group.nodes[0] = (shell_dep_node_t){
      .type = SHELL_NODE_GROUP,
      .group = {.start = group_span,
                .length = sizeof(group_span) - 1,
                .parent = UINT32_MAX,
                .kind = SHELL_GROUP_BRACE,
                .pipeline_time_mode = SHELL_PIPE_TIME_DEFAULT,
                .pipeline_time_id = 3},
  };
  valid = valid && shell_dep_graph_validate(&timed_group).valid;
  malformed = timed_group;
  malformed.nodes[0].group.pipeline_time_id = 0;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed = timed;
  malformed.nodes[2].time.mode = SHELL_PIPE_TIME_NONE;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed = timed;
  malformed.nodes[2].time.report_fd = 1;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed = timed;
  malformed.nodes[2].time.report_target_fd = SHELL_DEP_FD_NONE;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed = timed;
  malformed.nodes[2].time.report_route = SHELL_TIME_REPORT_CLOSED;
  malformed.nodes[2].time.report_target_fd = 2;
  malformed.nodes[2].time.report_route_flags = SHELL_TIME_REPORT_ROUTE_CLOSED;
  malformed.nodes[2].time.report_external_fd_count = 0;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  shell_dep_graph_t unavailable_time = timed;
  unavailable_time.nodes[2].time.report_route = SHELL_TIME_REPORT_UNAVAILABLE;
  unavailable_time.nodes[2].time.report_target_fd = SHELL_DEP_FD_NONE;
  unavailable_time.nodes[2].time.report_route_flags =
      SHELL_TIME_REPORT_ROUTE_UNAVAILABLE;
  unavailable_time.nodes[2].time.report_external_fd_count = 0;
  unavailable_time.node_count = 3;
  unavailable_time.edge_count = 1;
  valid = valid && shell_dep_graph_validate(&unavailable_time).valid;
  malformed = unavailable_time;
  malformed.nodes[2].time.report_route_flags = SHELL_TIME_REPORT_ROUTE_CLOSED;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed = timed;
  malformed.nodes[2].time.report_route = SHELL_TIME_REPORT_UNKNOWN;
  malformed.nodes[2].time.report_target_fd = SHELL_DEP_FD_NONE;
  malformed.nodes[2].time.report_route_flags = SHELL_TIME_REPORT_ROUTE_UNKNOWN;
  malformed.nodes[2].time.report_external_fd_count = 0;
  malformed.node_count = 3;
  malformed.edge_count = 1;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed.status = SHELL_DEP_STATUS_TRUNCATED;
  valid = valid && shell_dep_graph_validate(&malformed).valid;
  malformed = timed;
  malformed.nodes[2].time.report_route = SHELL_TIME_REPORT_GRAPH;
  malformed.nodes[2].time.report_target_fd = SHELL_DEP_FD_NONE;
  malformed.nodes[2].time.report_route_flags = SHELL_TIME_REPORT_ROUTE_GRAPH;
  malformed.nodes[2].time.report_external_fd_count = 0;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  shell_dep_graph_t multiple_time = timed;
  multiple_time.nodes[2].time.report_route = SHELL_TIME_REPORT_MULTIPLE;
  multiple_time.nodes[2].time.report_target_fd = SHELL_DEP_FD_NONE;
  multiple_time.nodes[2].time.report_route_flags =
      SHELL_TIME_REPORT_ROUTE_EXTERNAL | SHELL_TIME_REPORT_ROUTE_CLOSED;
  multiple_time.nodes[2].time.report_external_fd_count = 1;
  multiple_time.nodes[2].time.report_external_fds[0] = 2;
  valid = valid && shell_dep_graph_validate(&multiple_time).valid;
  malformed = multiple_time;
  malformed.nodes[2].time.report_external_fd_count = 2;
  malformed.nodes[2].time.report_external_fds[1] = 2;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed = multiple_time;
  malformed.nodes[2].time.report_route_flags = SHELL_TIME_REPORT_ROUTE_EXTERNAL;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed = timed;
  malformed.nodes[2].time.report_route =
      (shell_dep_time_report_route_t)(SHELL_TIME_REPORT_MULTIPLE + 1);
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed = timed;
  malformed.nodes[0].cmd.pipeline_time_mode = SHELL_PIPE_TIME_POSIX;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed = timed;
  malformed.edge_count = 0;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed = timed;
  malformed.edges[0].dir = SHELL_DIR_UNDIR;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed = timed;
  malformed.edges[0].flags = SHELL_DEP_EDGE_FLAG_SUBST_SHELL_WORD;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed = timed;
  malformed.edge_count = 2;
  malformed.edges[1] = malformed.edges[0];
  malformed.edges[1].to = 1;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  /* TIME nodes are sources only: no timing edge may target a timer. */
  malformed = timed;
  malformed.node_count = 4;
  malformed.nodes[3] = malformed.nodes[2];
  malformed.edge_count = 2;
  malformed.edges[1] = malformed.edges[0];
  malformed.edges[1].from = 3;
  malformed.edges[1].to = 2;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  /* Two independent timers cannot own one measured pipeline target. */
  malformed = timed;
  malformed.node_count = 4;
  malformed.nodes[3] = malformed.nodes[2];
  malformed.edge_count = 2;
  malformed.edges[1] = malformed.edges[0];
  malformed.edges[1].from = 3;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed = timed;
  malformed.edge_count = 2;
  malformed.edges[1] = (shell_dep_edge_t){
      .type = SHELL_EDGE_SEQ,
      .dir = SHELL_DIR_FORWARD,
      .from = 0,
      .to = 2,
      .source_fd = SHELL_DEP_FD_NONE,
      .target_fd = SHELL_DEP_FD_NONE,
  };
  valid = valid && !shell_dep_graph_validate(&malformed).valid;

  malformed = graph;
  malformed.edge_count = 1;
  malformed.edges[0] = (shell_dep_edge_t){
      .type = SHELL_EDGE_SEQ,
      .dir = SHELL_DIR_FORWARD,
      .from = 2,
      .to = 0,
      .source_fd = SHELL_DEP_FD_NONE,
      .target_fd = SHELL_DEP_FD_NONE,
  };
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed.edges[0].from = 0;
  malformed.edges[0].to = 1;
  malformed.edges[0].type = (shell_dep_edge_type_t)99;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed.edges[0].type = SHELL_EDGE_SEQ;
  malformed.edges[0].dir = (shell_dep_edge_dir_t)99;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed.edges[0].dir = SHELL_DIR_FORWARD;
  malformed.edges[0].source_fd = SHELL_DEP_FD_MAX + 1u;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;
  malformed.edges[0].source_fd = SHELL_DEP_FD_NONE;
  malformed.edges[0].flags = UINT8_MAX;
  valid = valid && !shell_dep_graph_validate(&malformed).valid;

  static const shell_dep_edge_type_t edge_types[] = {
      SHELL_EDGE_READ,  SHELL_EDGE_WRITE,   SHELL_EDGE_APPEND,
      SHELL_EDGE_PIPE,  SHELL_EDGE_ARG,     SHELL_EDGE_ENV,
      SHELL_EDGE_SUBST, SHELL_EDGE_SEQ,     SHELL_EDGE_AND,
      SHELL_EDGE_OR,    SHELL_EDGE_CWD,     SHELL_EDGE_BACKGROUND,
      SHELL_EDGE_GROUP, SHELL_EDGE_FD_OPEN,
  };
  for (size_t i = 0; i < sizeof(edge_types) / sizeof(edge_types[0]); i++) {
    malformed = graph;
    malformed.edge_count = 1;
    malformed.edges[0] = (shell_dep_edge_t){
        .type = edge_types[i],
        .dir = edge_types[i] == SHELL_EDGE_ARG ? SHELL_DIR_UNDIR
                                               : SHELL_DIR_FORWARD,
        .from = 0,
        .to = 1,
        .source_fd = edge_types[i] == SHELL_EDGE_PIPE ||
                             edge_types[i] == SHELL_EDGE_WRITE ||
                             edge_types[i] == SHELL_EDGE_APPEND ||
                             edge_types[i] == SHELL_EDGE_SUBST ||
                             edge_types[i] == SHELL_EDGE_FD_OPEN
                         ? 1
                         : SHELL_DEP_FD_NONE,
        .target_fd =
            edge_types[i] == SHELL_EDGE_PIPE || edge_types[i] == SHELL_EDGE_READ
                ? 0
                : SHELL_DEP_FD_NONE,
    };
    validation = shell_dep_graph_validate(&malformed);
    /* CMD→CMD legitimately represents pipeline and control flow. This
     * fixture has no process-substitution word to support a descriptor-free
     * SUBST. A CWD edge is only the self-edge of a cd, never a link between two
     * commands. BACKGROUND requires an asynchronous source, which this
     * synchronous fixture lacks. Other classes need a typed diagnostic. */
    bool expected_valid =
        edge_types[i] == SHELL_EDGE_PIPE || edge_types[i] == SHELL_EDGE_SEQ ||
        edge_types[i] == SHELL_EDGE_AND || edge_types[i] == SHELL_EDGE_OR;
    valid = valid && validation.valid == expected_valid;
  }
  ASSERT(valid);
  pass_count++;
}

/* Exercise every storage budget against the syntax families that compete for
 * graph resources. A truncated graph is still required to be internally
 * consistent, regardless of which producer, document, endpoint, or group was
 * the first item that could not be retained. */
TEST(resource_limit_cross_product_matrix) {
  static const char *const commands[] = {
      "VAR=$(printf value) cmd ./path >out 2>>err <in",
      "{ producer; } |& { consumer; } > >(sink)",
      "cmd $(producer) < <(input) > >(output)",
      "export A=$(one) B=$(two); cmd <<EOF\n$(body)\nEOF\n",
      "cd /workspace/very/long/path; cmd ../relative /absolute",
      "exec 2>err; echo \"$(time true)\"",
      "time -p { producer; consumer; } |& sink",
      "time { cmd <<<\"$(producer)\"; } 2>report",
      "time { cat; } <<EOF\n$(producer)\nEOF\n",
      "time { cmd; } <<<\"$(producer)\" >\"$(path)\"",
      "time (time producer | consumer) >out 2>report",
      "time { >out; cmd; } | time sink",
      "time { producer; } > >(time sink)",
      "time { consumer; } < <(time producer)",
      "exec {fd}>out; time { cmd >&$fd; } 2>&$fd; exec {fd}>&-",
      "time true || { exec 2>fallback; }; time cmd",
      "time unknown && { exec 2>one; } || { exec 2>two; }; time cmd",
  };
  static const uint32_t limits[] = {1, 2, 3, 4};
  for (size_t command = 0; command < sizeof(commands) / sizeof(commands[0]);
       command++) {
    shell_dep_graph_t baseline = {0};
    ASSERT(shell_dep_graph_parse(commands[command], strlen(commands[command]),
                                 "/work/base", NULL,
                                 &baseline) == SHELL_DEP_OK &&
           shell_dep_graph_validate(&baseline).valid);
    for (size_t bound = 0; bound < sizeof(limits) / sizeof(limits[0]);
         bound++) {
      shell_dep_limits_t configured = SHELL_DEP_LIMITS_DEFAULT;
      configured.max_nodes = limits[bound];
      configured.max_edges = limits[bound];
      configured.max_tokens_per_cmd = limits[bound];
      configured.cwd_buf_size = limits[bound] == 1 ? 2 : 12;
      shell_dep_graph_t graph = {0};
      shell_dep_error_t status =
          shell_dep_graph_parse(commands[command], strlen(commands[command]),
                                "/work/base", &configured, &graph);
      ASSERT(status == SHELL_DEP_OK || status == SHELL_DEP_ETRUNC);
      ASSERT((status == SHELL_DEP_ETRUNC) ==
             ((graph.status & SHELL_DEP_STATUS_TRUNCATED) != 0));
      ASSERT((graph.status & SHELL_DEP_STATUS_ERROR) == 0);
      ASSERT(shell_dep_graph_validate(&graph).valid);
    }
    /* Constrain one budget at a time: an early node truncation must not hide
     * the independent edge, token, and CWD boundaries later in construction. */
    static const uint32_t independent[] = {1, 2, 3, 4, 8, 16, 24};
    for (unsigned budget = 0; budget < 4; budget++) {
      for (size_t bound = 0;
           bound < sizeof(independent) / sizeof(independent[0]); bound++) {
        shell_dep_limits_t configured = SHELL_DEP_LIMITS_DEFAULT;
        uint32_t value = independent[bound];
        if (budget == 0)
          configured.max_nodes = value;
        else if (budget == 1)
          configured.max_edges = value;
        else if (budget == 2)
          configured.max_tokens_per_cmd = value;
        else
          configured.cwd_buf_size = value == 1 ? 2 : value;
        shell_dep_graph_t graph = {0};
        shell_dep_error_t status =
            shell_dep_graph_parse(commands[command], strlen(commands[command]),
                                  "/work/base", &configured, &graph);
        ASSERT(status == SHELL_DEP_OK || status == SHELL_DEP_ETRUNC);
        ASSERT((status == SHELL_DEP_ETRUNC) ==
               ((graph.status & SHELL_DEP_STATUS_TRUNCATED) != 0));
        ASSERT((graph.status & SHELL_DEP_STATUS_ERROR) == 0);
        ASSERT(graph.node_count <= configured.max_nodes &&
               graph.edge_count <= configured.max_edges);
        ASSERT(shell_dep_graph_validate(&graph).valid);
      }
    }
  }
  pass_count++;
}

/* Document readers and CWD tracking expose bounded, caller-visible state.
 * Cover tab stripping and the resource boundaries through the public graph
 * contract rather than depending on incidental parser storage. */
/* A document is transient when its setup was evaluated and no byte flows
 * through it. A command that never executes evaluates nothing and keeps no
 * setup edge, so its documents carry no flag. */
TEST(unreached_documents_are_not_transient) {
  static const struct {
    const char *source;
    bool transient;
  } cases[] = {
      {"exec 3<<<x", true},
      {"exec 3<<EOF\nx\nEOF", true},
      {"exec {fd}<<<x; exec {fd}<&-", true},
      {"true && exec 3<<<x", true},
      {"false && exec 3<<<x", false},
      {"false && exec 3<<EOF\nx\nEOF", false},
      {"false && cat <<EOF\nx\nEOF", false},
      {"true || cat <<<x", false},
      {"false && exec {fd}<<<x", false},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_dep_graph_t graph;
    ASSERT(parse(cases[i].source, &graph) == SHELL_DEP_OK);
    uint32_t documents = 0, transient = 0;
    for (uint32_t node = 0; node < graph.node_count; node++) {
      if (graph.nodes[node].type != SHELL_NODE_DOC ||
          (graph.nodes[node].doc.kind != SHELL_DOC_HEREDOC &&
           graph.nodes[node].doc.kind != SHELL_DOC_HERESTRING))
        continue;
      documents++;
      transient +=
          (graph.nodes[node].doc.flags & SHELL_DEP_DOC_FLAG_TRANSIENT) != 0;
    }
    ASSERT(documents == 1 && transient == (cases[i].transient ? 1u : 0u));
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
}

TEST(document_and_cwd_boundary_contract) {
  static const char content[] = "\tfirst\n\tsecond\n";
  shell_dep_doc_t document = {
      .kind = SHELL_DOC_HEREDOC,
      .value = content,
      .value_len = sizeof(content) - 1,
      .flags = SHELL_DEP_DOC_FLAG_HEREDOC_STRIP_TABS,
  };
  char stripped[sizeof(content)] = {0};
  size_t length = 0;
  bool valid =
      shell_dep_doc_content_length(&document, &length) &&
      length == strlen("first\nsecond\n") &&
      shell_dep_doc_write_content(&document, stripped, length, &length) &&
      length == strlen("first\nsecond\n") &&
      memcmp(stripped, "first\nsecond\n", length) == 0;
  document.value = NULL;
  document.value_len = 1;
  valid = valid && !shell_dep_doc_content_length(&document, &length) &&
          length == 0 &&
          !shell_dep_doc_write_content(&document, stripped, sizeof(stripped),
                                       &length) &&
          length == 0;

  shell_dep_graph_t normalized = {0};
  shell_dep_error_t normalized_status =
      shell_dep_graph_parse("pwd", 3, "a/..", NULL, &normalized);
  valid = valid && normalized_status == SHELL_DEP_OK &&
          count_internal_nodes(&normalized) == 1 &&
          normalized.cwd_buf.len == 2 &&
          strcmp(normalized.cwd_buf.data, ".") == 0 &&
          shell_dep_graph_validate(&normalized).valid;

  shell_dep_graph_t empty_initial_cwd = {0};
  valid = valid &&
          shell_dep_graph_parse("pwd", 3, "", NULL, &empty_initial_cwd) ==
              SHELL_DEP_OK &&
          empty_initial_cwd.cwd_buf.len == 1 &&
          empty_initial_cwd.cwd_buf.data[0] == '\0' &&
          shell_dep_graph_validate(&empty_initial_cwd).valid;

  char long_cd[320] = "cd /";
  size_t long_cd_prefix = strlen(long_cd);
  memset(long_cd + long_cd_prefix, 'x', sizeof(long_cd) - long_cd_prefix - 1);
  long_cd[sizeof(long_cd) - 1] = '\0';
  shell_dep_limits_t limited = SHELL_DEP_LIMITS_DEFAULT;
  limited.max_nodes = 2;
  limited.max_edges = 1;
  limited.max_tokens_per_cmd = 1;
  shell_dep_graph_t bounded = {0};
  shell_dep_error_t bounded_status =
      shell_dep_graph_parse(long_cd, strlen(long_cd), ".", &limited, &bounded);
  valid = valid && bounded_status == SHELL_DEP_ETRUNC &&
          (bounded.status & SHELL_DEP_STATUS_TRUNCATED) != 0 &&
          shell_dep_graph_validate(&bounded).valid;

  shell_dep_limits_t tiny_cwd = SHELL_DEP_LIMITS_DEFAULT;
  tiny_cwd.cwd_buf_size = 4;
  shell_dep_graph_t home_limited = {0};
  shell_dep_graph_t relative_limited = {0};
  valid = valid &&
          shell_dep_graph_parse("cd ~/x; pwd", strlen("cd ~/x; pwd"), ".",
                                &tiny_cwd, &home_limited) == SHELL_DEP_OK &&
          !home_limited.nodes[find_cmd_tokens(&home_limited, "pwd", NULL)]
               .cmd.cwd_known &&
          shell_dep_graph_validate(&home_limited).valid &&
          shell_dep_graph_parse("cd ./relative; pwd",
                                strlen("cd ./relative; pwd"), ".", &tiny_cwd,
                                &relative_limited) == SHELL_DEP_ETRUNC &&
          shell_dep_graph_validate(&relative_limited).valid;

  shell_dep_graph_t deduplicated = {0};
  valid =
      valid &&
      shell_dep_graph_parse("cd /tmp && cd /tmp && pwd",
                            strlen("cd /tmp && cd /tmp && pwd"), ".", NULL,
                            &deduplicated) == SHELL_DEP_OK &&
      count_type(&deduplicated, SHELL_NODE_CMD) == 3 &&
      strcmp(deduplicated.cwd_buf.data +
                 deduplicated.nodes[find_cmd_tokens(&deduplicated, "pwd", NULL)]
                     .cmd.cwd_offset,
             "/tmp") == 0 &&
      shell_dep_graph_validate(&deduplicated).valid;

  shell_dep_graph_t dynamic_cwd = {0};
  shell_dep_graph_t cd_dash = {0};
  shell_dep_graph_t named_home = {0};
  shell_dep_graph_t invalid_cd = {0};
  shell_dep_graph_t dynamic_then_operand = {0};
  valid =
      valid &&
      shell_dep_graph_parse("cd \"$HOME\"; pwd", strlen("cd \"$HOME\"; pwd"),
                            ".", NULL, &dynamic_cwd) == SHELL_DEP_OK &&
      count_type(&dynamic_cwd, SHELL_NODE_CMD) == 2 &&
      !dynamic_cwd.nodes[find_cmd_tokens(&dynamic_cwd, "pwd", NULL)]
           .cmd.cwd_known &&
      shell_dep_graph_validate(&dynamic_cwd).valid &&
      shell_dep_graph_parse("cd -; pwd", strlen("cd -; pwd"), ".", NULL,
                            &cd_dash) == SHELL_DEP_OK &&
      count_type(&cd_dash, SHELL_NODE_CMD) == 2 &&
      !cd_dash.nodes[find_cmd_tokens(&cd_dash, "pwd", NULL)].cmd.cwd_known &&
      shell_dep_graph_validate(&cd_dash).valid &&
      shell_dep_graph_parse("cd ~other; pwd", strlen("cd ~other; pwd"), ".",
                            NULL, &named_home) == SHELL_DEP_OK &&
      count_type(&named_home, SHELL_NODE_CMD) == 2 &&
      !named_home.nodes[find_cmd_tokens(&named_home, "pwd", NULL)]
           .cmd.cwd_known &&
      shell_dep_graph_validate(&named_home).valid &&
      shell_dep_graph_parse("cd /tmp -; pwd", strlen("cd /tmp -; pwd"), ".",
                            NULL, &invalid_cd) == SHELL_DEP_OK &&
      count_type(&invalid_cd, SHELL_NODE_CMD) == 2 &&
      invalid_cd.nodes[0].cmd.cwd_known &&
      strcmp(invalid_cd.cwd_buf.data + invalid_cd.nodes[0].cmd.cwd_offset,
             ".") == 0 &&
      shell_dep_graph_validate(&invalid_cd).valid &&
      shell_dep_graph_parse("cd - /tmp; pwd", strlen("cd - /tmp; pwd"), ".",
                            NULL, &dynamic_then_operand) == SHELL_DEP_OK &&
      count_type(&dynamic_then_operand, SHELL_NODE_CMD) == 2 &&
      dynamic_then_operand.nodes[0].cmd.cwd_known &&
      strcmp(dynamic_then_operand.cwd_buf.data +
                 dynamic_then_operand.nodes[0].cmd.cwd_offset,
             ".") == 0 &&
      shell_dep_graph_validate(&dynamic_then_operand).valid;

  shell_dep_limits_t group_edges = SHELL_DEP_LIMITS_DEFAULT;
  group_edges.max_edges = 1;
  shell_dep_graph_t nested = {0};
  shell_dep_error_t nested_status =
      shell_dep_graph_parse("{ { { :; }; }; }", strlen("{ { { :; }; }; }"), ".",
                            &group_edges, &nested);
  valid = valid && nested_status == SHELL_DEP_ETRUNC &&
          (nested.status & SHELL_DEP_STATUS_TRUNCATED) != 0 &&
          shell_dep_graph_validate(&nested).valid;
  ASSERT(valid);
  pass_count++;
}

/* --- MAIN --- */

/* Direct source regressions and malformed metadata at the public boundary. */
static uint32_t round3_find_edge(const shell_dep_graph_t *graph,
                                 shell_dep_edge_type_t type) {
  for (uint32_t i = 0; i < graph->edge_count; i++)
    if (graph->edges[i].type == type)
      return i;
  return UINT32_MAX;
}

TEST(background_metadata_covers_complete_async_list) {
  static const struct {
    const char *source;
    unsigned count, background_mask;
  } cases[] = {
      {"a | b &", 2, 3},
      {"a && b &", 2, 3},
      {"a || b | c & d", 4, 7},
      {"a; b && c & d", 4, 6},
      {"{ a; b; } | c & d", 4, 7},
      {"a | { b; c; } & d", 4, 7},
      {"if :; then a && b & else c; fi", 4, 6},
      {"{ a; b; } && c & d", 4, 7},
      {"echo $(a &) ; b", 3, 2},
      {"a && b; c | d", 4, 0},
      {"a | b >/out &", 2, 3},
      {"a |\n b &", 2, 3},
      {"a &&\n b &", 2, 3},
  };
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    ASSERT(parse(cases[i].source, &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    ASSERT(count_type(&graph, SHELL_NODE_CMD) == cases[i].count);
    for (unsigned j = 0; j < cases[i].count; j++) {
      int command = find_nth_cmd(&graph, j);
      ASSERT(command >= 0);
      if (graph.nodes[command].cmd.backgrounded !=
          ((cases[i].background_mask & (1u << j)) != 0))
        fprintf(stderr, "background metadata: %s, command %u\n",
                cases[i].source, j);
      ASSERT(graph.nodes[command].cmd.backgrounded ==
             ((cases[i].background_mask & (1u << j)) != 0));
    }
  }
  pass_count++;
}

TEST(validation_rejects_static_empty_file_use) {
  shell_dep_graph_t graph;
  ASSERT(parse("test -e x; [[ a -nt '' ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int empty = find_file_doc(&graph, "''");
  uint32_t test = round3_find_edge(&graph, SHELL_EDGE_FILE_TEST);
  ASSERT(empty >= 0 && test != UINT32_MAX);
  graph.edges[test].to = (uint32_t)empty;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("echo x >out; [[ a -nt '' ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  empty = find_file_doc(&graph, "''");
  int out = find_file_doc(&graph, "out");
  ASSERT(empty >= 0 && out >= 0);
  bool found = false;
  for (uint32_t edge = 0; edge < graph.edge_count; edge++) {
    if (graph.edges[edge].type != SHELL_EDGE_WRITE ||
        graph.edges[edge].to != (uint32_t)out)
      continue;
    graph.edges[edge].to = (uint32_t)empty;
    found = true;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    break;
  }
  ASSERT(found);
  /* An argument document is a path use as well. */
  ASSERT(parse("cat ./arg", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int argument = find_file_doc(&graph, "./arg");
  ASSERT(argument >= 0);
  graph.nodes[argument].doc.path = "''";
  graph.nodes[argument].doc.path_len = 2;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  /* An unreached empty redirection is retained without claiming file use. */
  ASSERT(parse("false && : >''", &graph) == SHELL_DEP_OK);
  ASSERT(find_file_doc(&graph, "''") >= 0);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_noncontained_group_span) {
  shell_dep_graph_t graph;
  ASSERT(parse("{ { :; }; }; { :; }", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int outer = find_group(&graph, SHELL_GROUP_BRACE, UINT32_MAX);
  int inner = find_group(&graph, SHELL_GROUP_BRACE, (uint32_t)outer);
  ASSERT(outer >= 0 && inner >= 0);
  const char *start = graph.nodes[inner].group.start;
  graph.nodes[inner].group.start = graph.nodes[outer].group.start;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.nodes[inner].group.start = start;
  graph.nodes[inner].group.length = graph.nodes[outer].group.length;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_mismatched_timed_group_span) {
  shell_dep_graph_t graph;
  ASSERT(parse("time { :; }; { :; }", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int timer = find_time(&graph);
  uint32_t edge = round3_find_edge(&graph, SHELL_EDGE_TIME);
  ASSERT(timer >= 0 && edge != UINT32_MAX);
  uint32_t group = graph.edges[edge].to;
  ASSERT(graph.nodes[group].type == SHELL_NODE_GROUP);
  const char *start = graph.nodes[timer].time.start;
  graph.nodes[timer].time.start++;
  graph.nodes[timer].time.length--;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.nodes[timer].time.start = start;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("time { :; } | cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_failed_transient_file) {
  shell_dep_graph_t graph;
  ASSERT(parse("false && : >''", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int file = find_file_doc(&graph, "''");
  ASSERT(file >= 0);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  graph.nodes[file].doc.flags |= SHELL_DEP_DOC_FLAG_EXPANSION_FAILED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  graph.nodes[file].doc.flags |= SHELL_DEP_DOC_FLAG_TRANSIENT;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_arithmetic_shell_word_substitution) {
  shell_dep_graph_t graph;
  ASSERT(parse("((1)); echo $(id)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round3_find_edge(&graph, SHELL_EDGE_SUBST);
  int arithmetic = find_first_cmd(&graph);
  ASSERT(edge != UINT32_MAX && arithmetic >= 0);
  ASSERT(graph.nodes[arithmetic].cmd.kind == SHELL_COMMAND_ARITHMETIC);
  ASSERT(graph.edges[edge].flags == SHELL_DEP_EDGE_FLAG_SUBST_SHELL_WORD);
  graph.edges[edge].to = (uint32_t)arithmetic;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  /* Arithmetic redirects may themselves contain substitutions, but their
   * data belongs to the redirect document rather than the pure expression. */
  ASSERT(parse("((1)) <<<$(id)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

/* A two-edge combined redirect must fail as a capacity truncation, not
 * publish success without its FILE or reject otherwise valid source. */
TEST(combined_redirect_capacity_status) {
  static const char *const sources[] = {"&>a",        "&>>a",        "exec &>a",
                                        "((1)) &>a",  "[[ x ]] &>a", ">&a",
                                        "{ :; } &>a", "{ :; } &>>a"};
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); j++) {
    shell_dep_graph_t graph;
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    ASSERT(find_file_doc(&graph, "a") >= 0);
    shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
    limits.max_edges = 1;
    ASSERT(shell_dep_graph_parse(sources[j], strlen(sources[j]), ".", &limits,
                                 &graph) == SHELL_DEP_ETRUNC);
    ASSERT(graph.status & SHELL_DEP_STATUS_TRUNCATED);
    ASSERT(graph.edge_count <= limits.max_edges);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_redirect_setup_cwd_contradiction) {
  shell_dep_graph_t graph;
  ASSERT(parse_cwd("cd /tmp && exec 3>a", "/base", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int file = find_file_doc(&graph, "a");
  int command = find_nth_cmd(&graph, 1);
  ASSERT(file >= 0 && command >= 0 && graph.nodes[file].doc.cwd_known &&
         graph.nodes[file].doc.cwd_offset != 0 &&
         graph.nodes[file].doc.cwd_offset ==
             graph.nodes[command].cmd.cwd_offset);
  graph.nodes[file].doc.cwd_offset = 0;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  /* Later use need not occur in the CWD of the original open. */
  ASSERT(parse_cwd("exec 3>a; cd /tmp && cat >&3", "/base", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_endpoint_setup_without_redirect) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {"exec 3> >(cat)",
                                        "exec 3< <(cat; cat)"};
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); j++) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int owner = find_first_cmd(&graph);
    ASSERT(owner >= 0 && graph.nodes[owner].cmd.has_redirections);
    bool setup = false;
    for (uint32_t i = 0; i < graph.edge_count; i++) {
      const shell_dep_edge_t *edge = &graph.edges[i];
      setup |= edge->type == SHELL_EDGE_FD_OPEN &&
               ((edge->from == (uint32_t)owner &&
                 graph.nodes[edge->to].type == SHELL_NODE_ENDPOINT) ||
                (edge->to == (uint32_t)owner &&
                 graph.nodes[edge->from].type == SHELL_NODE_ENDPOINT));
    }
    ASSERT(setup);
    graph.nodes[owner].cmd.has_redirections = false;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_append_read_access) {
  shell_dep_graph_t graph;
  ASSERT(parse("exec 3>>a; cat >&3", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int file = find_file_doc(&graph, "a"), command = find_nth_cmd(&graph, 1);
  ASSERT(file >= 0 && command >= 0 && graph.edge_count < SHELL_DEP_MAX_EDGES);
  uint32_t flags = 0;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].type == SHELL_EDGE_APPEND &&
        graph.edges[i].to == (uint32_t)file)
      flags = graph.edges[i].flags;
  graph.edges[graph.edge_count++] =
      (shell_dep_edge_t){.type = SHELL_EDGE_READ,
                         .dir = SHELL_DIR_FORWARD,
                         .from = (uint32_t)file,
                         .to = (uint32_t)command,
                         .source_fd = SHELL_DEP_FD_NONE,
                         .target_fd = 0,
                         .flags = flags};
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("exec 3<>a; cat <&3 >&3", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat <a >>a", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_split_setup_descriptor) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {"exec 3<>a; cat <&3 >&3",
                                        "exec {fd}<>a; cat <&$fd >&$fd"};
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); j++) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int file = find_file_doc(&graph, "a");
    ASSERT(file >= 0);
    uint32_t input = UINT32_MAX;
    for (uint32_t i = 0; i < graph.edge_count; i++)
      if (graph.edges[i].type == SHELL_EDGE_FD_OPEN &&
          graph.edges[i].from == (uint32_t)file)
        input = i;
    ASSERT(input != UINT32_MAX);
    if (j == 0)
      graph.edges[input].target_fd = 4;
    else {
      graph.edges[input].target_fd_name = "other";
      graph.edges[input].target_fd_name_len = 5;
    }
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("exec &>a", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_unmarked_transient_input_documents) {
  static const struct {
    const char *source;
    shell_dep_doc_kind_t kind;
  } cases[] = {{"cat <<<x <<<y", SHELL_DOC_HERESTRING},
               {"cat <<EOF <other\nx\nEOF\n", SHELL_DOC_HEREDOC}};
  shell_dep_graph_t graph;
  for (size_t j = 0; j < sizeof(cases) / sizeof(*cases); j++) {
    ASSERT(parse(cases[j].source, &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int document = find_doc(&graph, cases[j].kind);
    ASSERT(document >= 0 &&
           (graph.nodes[document].doc.flags & SHELL_DEP_DOC_FLAG_TRANSIENT));
    graph.nodes[document].doc.flags &= ~SHELL_DEP_DOC_FLAG_TRANSIENT;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(overwritten_process_input_retains_raw_pipe) {
  static const char *const sources[] = {"cat < <(cat;cat) <a",
                                        "cat < <(cat 2>&1) 0<&-",
                                        "{ cat; } < <(cat;cat) <a"};
  shell_dep_graph_t graph;
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); j++) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    unsigned writes = 0;
    for (uint32_t i = 0; i < graph.edge_count; i++) {
      const shell_dep_edge_t *edge = &graph.edges[i];
      if (edge->type == SHELL_EDGE_WRITE &&
          graph.nodes[edge->to].type == SHELL_NODE_ENDPOINT)
        writes++;
      ASSERT(edge->type != SHELL_EDGE_SUBST);
    }
    ASSERT(writes == 2);
  }
  static const char limited[] = "cat < <(cat;cat); exec 3>&-";
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.max_edges = 5;
  ASSERT(shell_dep_graph_parse(limited, strlen(limited), ".", &limits,
                               &graph) == SHELL_DEP_ETRUNC);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(replaced_process_redirect_retains_child_pipe) {
  static const char *const sources[] = {"cat < <(printf x) <a",
                                        "cat < <(printf x) 0<&-",
                                        "{ cat; } < <(printf x) <a"};
  shell_dep_graph_t graph;
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); j++) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int endpoint = find_endpoint(&graph);
    ASSERT(endpoint >= 0 && count_type(&graph, SHELL_NODE_ENDPOINT) == 1 &&
           graph.nodes[endpoint].endpoint.reserved == 2);
    int child = find_cmd_tokens(&graph, "printf", "x");
    ASSERT(child >= 0 &&
           has_edge_fds(&graph, SHELL_EDGE_WRITE, (uint32_t)child,
                        (uint32_t)endpoint, 1, SHELL_DEP_FD_NONE));
    unsigned uses = 0;
    for (uint32_t i = 0; i < graph.edge_count; i++) {
      const shell_dep_edge_t *edge = &graph.edges[i];
      if (edge->from == (uint32_t)endpoint || edge->to == (uint32_t)endpoint)
        uses++;
    }
    ASSERT(uses == 1 && count_edge_type(&graph, SHELL_EDGE_SUBST) == 0);
  }
  /* An alias can keep a single direct producer's pipe live. Do not invent a
   * second raw pipe when the original fd has been replaced. */
  ASSERT(parse("cat < <(cat) 3<&0 <a", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(count_type(&graph, SHELL_NODE_ENDPOINT) == 0);
  int parent = find_nth_cmd(&graph, 0), child = find_nth_cmd(&graph, 1);
  ASSERT(parent >= 0 && child >= 0 &&
         has_edge_fds(&graph, SHELL_EDGE_SUBST, (uint32_t)child,
                      (uint32_t)parent, 1, 3));
  /* A capacity stop must never publish an invalid orphaned collector. */
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.max_nodes = 3;
  ASSERT(shell_dep_graph_parse(sources[0], strlen(sources[0]), "/workspace",
                               &limits, &graph) == SHELL_DEP_ETRUNC);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(raw_process_pipe_named_reader_validates) {
  static const char *const sources[] = {
      "exec {fd}<> <(cat); read -u \"$fd\" x",
      "exec {fd}< <(cat </dev/null >/dev/null); read -u \"$fd\" x"};
  shell_dep_graph_t graph;
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); j++) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    bool named = false;
    for (uint32_t i = 0; i < graph.edge_count; i++) {
      const shell_dep_edge_t *edge = &graph.edges[i];
      if (edge->type == SHELL_EDGE_SUBST &&
          graph.nodes[edge->from].type == SHELL_NODE_ENDPOINT &&
          edge->target_fd == SHELL_DEP_FD_NAMED) {
        ASSERT_STRN_EQ(edge->target_fd_name, edge->target_fd_name_len, "fd");
        named = true;
      }
    }
    ASSERT(named);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(resolved_input_error_clears_previous_status) {
  shell_dep_graph_t graph;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.max_edges = 1;
  ASSERT(shell_dep_graph_parse("cat", 3, ".", &limits, &graph) ==
         SHELL_DEP_ETRUNC);
  ASSERT(graph.status & SHELL_DEP_STATUS_TRUNCATED);
  ASSERT(shellsplit_test_dep_limits(&limits, &limits));
  uint8_t unresolved[SHELL_DEP_MAX_NODES];
  memset(unresolved, 1, sizeof(unresolved));
  ASSERT(shell_dep_graph_parse_resolved("", 0, ".", &limits, &graph, NULL, NULL,
                                        unresolved) == SHELL_DEP_EINPUT);
  ASSERT(graph.node_count == 0 && graph.edge_count == 0 &&
         graph.cwd_buf.len == 0 && graph.status == SHELL_DEP_STATUS_ERROR);
  for (size_t i = 0; i < sizeof(unresolved); i++)
    ASSERT(unresolved[i] == 0);
  pass_count++;
}

TEST(validation_rejects_duplicate_document_setup_directions) {
  shell_dep_graph_t graph;
  ASSERT(parse("exec 3<>a; cat <&3 >&3", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int file = find_file_doc(&graph, "a");
  ASSERT(file >= 0 && graph.edge_count < SHELL_DEP_MAX_EDGES);
  uint32_t input = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].type == SHELL_EDGE_FD_OPEN &&
        graph.edges[i].from == (uint32_t)file)
      input = i;
  ASSERT(input != UINT32_MAX);
  graph.edges[graph.edge_count++] = graph.edges[input];
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("exec &>a", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  file = find_file_doc(&graph, "a");
  ASSERT(file >= 0);
  uint32_t output = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].type == SHELL_EDGE_FD_OPEN &&
        graph.edges[i].to == (uint32_t)file && graph.edges[i].source_fd == 2)
      output = i;
  ASSERT(output != UINT32_MAX);
  graph.edges[output].source_fd = 3;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_direct_process_setup_without_redirect) {
  shell_dep_graph_t graph;
  ASSERT(parse("exec 3< <(cat)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int owner = find_first_cmd(&graph);
  ASSERT(owner >= 0 && graph.nodes[owner].cmd.has_redirections);
  bool direct = false;
  for (uint32_t i = 0; i < graph.edge_count; i++) {
    const shell_dep_edge_t *edge = &graph.edges[i];
    direct |= edge->type == SHELL_EDGE_FD_OPEN && edge->to == (uint32_t)owner &&
              edge->from != edge->to &&
              graph.nodes[edge->from].type == SHELL_NODE_CMD;
  }
  ASSERT(direct);
  graph.nodes[owner].cmd.has_redirections = false;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_setup_only_expansion_collector) {
  shell_dep_graph_t graph;
  ASSERT(parse("echo $(cat <a;cat <b)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t collector = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].type == SHELL_EDGE_SUBST &&
        graph.nodes[graph.edges[i].from].type == SHELL_NODE_ENDPOINT &&
        (graph.edges[i].flags & SHELL_DEP_EDGE_FLAG_SUBST_SHELL_WORD))
      collector = graph.edges[i].from;
  ASSERT(collector != UINT32_MAX);
  unsigned replaced = 0;
  for (uint32_t i = 0; i < graph.edge_count; i++) {
    shell_dep_edge_t *edge = &graph.edges[i];
    if (edge->type == SHELL_EDGE_WRITE && edge->to == collector) {
      edge->type = SHELL_EDGE_FD_OPEN;
      ASSERT(graph.nodes[edge->from].cmd.has_redirections);
      replaced++;
    }
  }
  ASSERT(replaced == 2);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(bash_single_hyphen_information_options) {
  static const char *const sources[] = {"bash -help",       "bash -version",
                                        "bash -norc -help", "bash --help",
                                        "bash --version",   "bash -x -help"};
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    int owner = find_first_cmd(&graph);
    ASSERT(owner >= 0);
    ASSERT(
        graph.nodes[owner].cmd.stdin_code ==
        (i == 5 ? SHELL_DEP_STDIN_CODE_EXECUTES : SHELL_DEP_STDIN_CODE_NONE));
  }
  pass_count++;
}

TEST(empty_process_substitution_feature_consistency) {
  static const struct {
    const char *source;
    bool features;
  } cases[] = {{"cat <()", false},           {"cat >()", false},
               {"cat <( )", false},          {"cat a<()b", false},
               {"cat <()>( )", false},       {"cat <()$(printf x)", true},
               {"cat <(cat)", true},         {"cat \"<()\"", false},
               {"cat <(# comment\n)", false}};
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    const char *source = cases[i].source;
    shell_command_info_t *infos = NULL;
    size_t count = 0;
    ASSERT(shell_process_command(source, strlen(source), NULL, &infos,
                                 &count) == SHELL_PROCESS_OK);
    ASSERT(count == 1);
    bool flat = shell_command_info_has_dangerous_features(&infos[0]);
    shell_command_infos_free(infos, count);
    shell_netstring_buffer_t sequence = {0};
    bool features = false;
    ASSERT(shell_build_netargv_sequence_buffer(source, strlen(source), NULL,
                                               &sequence, &count,
                                               &features) == SHELL_PROCESS_OK);
    shell_netstring_buffer_free(&sequence);
    ASSERT(count == 1 && flat == cases[i].features && features == flat);
  }
  pass_count++;
}

TEST(validation_rejects_substitution_into_static_here_string) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat <<<text; echo $(cat)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int document = find_doc(&graph, SHELL_DOC_HERESTRING);
  ASSERT(document >= 0);
  uint32_t substitution = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].type == SHELL_EDGE_SUBST &&
        (graph.edges[i].flags & SHELL_DEP_EDGE_FLAG_SUBST_SHELL_WORD))
      substitution = i;
  ASSERT(substitution != UINT32_MAX);
  graph.edges[substitution].to = (uint32_t)document;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat <<<\"$(printf x)\"", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_argument_spelling_mismatch) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat ./arg", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int file = find_file_doc(&graph, "./arg");
  ASSERT(file >= 0);
  graph.nodes[file].doc.path = "./bad";
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat './arg' ./other", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_unresolved_file_claiming_static_name) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat <\"$p\"", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int file = find_file_doc(&graph, "\"$p\"");
  ASSERT(file >= 0 &&
         (graph.nodes[file].doc.flags & SHELL_DEP_DOC_FLAG_DYNAMIC_NAME));
  graph.nodes[file].doc.flags &= ~SHELL_DEP_DOC_FLAG_DYNAMIC_NAME;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat <'$p'", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_dynamic_effective_target_claim) {
  shell_dep_graph_t graph;
  ASSERT(parse("\"$cmd\" arg", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int owner = find_first_cmd(&graph);
  ASSERT(owner >= 0 && !graph.nodes[owner].cmd.effective_command_known);
  graph.nodes[owner].cmd.effective_command_known = true;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("command \"$cmd\" arg", &graph) == SHELL_DEP_OK);
  owner = find_first_cmd(&graph);
  ASSERT(owner >= 0 && !graph.nodes[owner].cmd.effective_command_known);
  graph.nodes[owner].cmd.effective_command_known = true;
  graph.nodes[owner].cmd.effective_command_token = 1;
  graph.nodes[owner].cmd.effective_command_wrapper = SHELL_DEP_COMMAND_SEARCH;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("command 'cat' ./arg", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_incompatible_list_successor_kinds) {
  shell_dep_graph_t graph;
  ASSERT(parse(":; :; :", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t first = UINT32_MAX, second = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].type == SHELL_EDGE_SEQ) {
      if (first == UINT32_MAX)
        first = i;
      else
        second = i;
    }
  ASSERT(first != UINT32_MAX && second != UINT32_MAX);
  graph.edges[second].from = graph.edges[first].from;
  graph.edges[second].type = SHELL_EDGE_AND;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("if :; then :; else :; fi", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(compound_named_redirect_trailing_continuation) {
  static const char *const sources[] = {
      "{ :; } >& \"$fd\"\\\n", "( : ) >& ${fd}\\\n",
      "if :; then :; fi >& \"${fd}\"\\\n\\\n"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    shell_command_info_t *infos = NULL;
    size_t count = 0;
    const char *source = sources[i];
    ASSERT(shell_process_command(source, strlen(source), NULL, &infos,
                                 &count) == SHELL_PROCESS_OK);
    ASSERT(count > 0);
    shell_command_infos_free(infos, count);
  }
  pass_count++;
}

TEST(compound_process_redirect_trailing_continuation) {
  static const char *const sources[] = {"{ :; } >& >(:)\\\n",
                                        "( : ) >& >(:)\\\n\\\n",
                                        "if :; then :; fi >& >(:)\\\n"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    shell_command_info_t *infos = NULL;
    size_t count = 0;
    const char *source = sources[i];
    ASSERT(shell_process_command(source, strlen(source), NULL, &infos,
                                 &count) == SHELL_PROCESS_OK);
    ASSERT(count > 0);
    shell_command_infos_free(infos, count);
  }
  pass_count++;
}

TEST(validation_rejects_resolved_literal_redirect) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat <a", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int file = find_file_doc(&graph, "a");
  ASSERT(file >= 0);
  graph.nodes[file].doc.flags |= SHELL_DEP_DOC_FLAG_RESOLVED_PATH;
  graph.nodes[file].doc.value = "b";
  graph.nodes[file].doc.value_len = 1;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat ./arg", &graph) == SHELL_DEP_OK);
  file = find_file_doc(&graph, "./arg");
  ASSERT(file >= 0 && shell_dep_graph_validate(&graph).valid);
  graph.nodes[file].doc.flags |= SHELL_DEP_DOC_FLAG_RESOLVED_PATH;
  graph.nodes[file].doc.value = "./bad";
  graph.nodes[file].doc.value_len = 5;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_filename_dependency_without_substitution) {
  shell_dep_graph_t graph;
  ASSERT(parse("echo $(cat); cat <\"$p\"", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int file = find_file_doc(&graph, "\"$p\"");
  ASSERT(file >= 0);
  uint32_t substitution = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].type == SHELL_EDGE_SUBST &&
        (graph.edges[i].flags & SHELL_DEP_EDGE_FLAG_SUBST_SHELL_WORD))
      substitution = i;
  ASSERT(substitution != UINT32_MAX);
  graph.edges[substitution].to = (uint32_t)file;
  graph.edges[substitution].flags = SHELL_DEP_EDGE_FLAG_SUBST_DYNAMIC_NAME;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat <\"$(printf x)\"", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("echo $(<\"$(printf x)\")", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_non_shell_stdin_code) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {"cat", "command cat", "exec cat"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int owner = find_first_cmd(&graph);
    ASSERT(owner >= 0 && graph.nodes[owner].cmd.effective_command_known);
    ASSERT(graph.nodes[owner].cmd.stdin_code == SHELL_DEP_STDIN_CODE_NONE);
    graph.nodes[owner].cmd.stdin_code = SHELL_DEP_STDIN_CODE_EXECUTES;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_incorrect_arithmetic_truth) {
  shell_dep_graph_t graph;
  ASSERT(parse("((1))", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int owner = find_first_cmd(&graph);
  ASSERT(owner >= 0 &&
         graph.nodes[owner].cmd.arithmetic_truth == SHELL_ARITHMETIC_NONZERO);
  graph.nodes[owner].cmd.arithmetic_truth = SHELL_ARITHMETIC_ZERO;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("((0))", &graph) == SHELL_DEP_OK);
  owner = find_first_cmd(&graph);
  ASSERT(owner >= 0 &&
         graph.nodes[owner].cmd.arithmetic_truth == SHELL_ARITHMETIC_ZERO);
  graph.nodes[owner].cmd.arithmetic_truth = SHELL_ARITHMETIC_NONZERO;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(compound_named_redirect_inner_continuations) {
  static const char *const sources[] = {
      "{ :; } >& \"\\\n$fd\"", "( : ) 2>& \"${fd}\\\n\"",
      "if :; then :; fi >& \"\\\n${f\\\nd}\\\n\"", "{ :; } >& \"\\\n$fd\"-"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    shell_processed_commands_t processed = {0};
    const char *source = sources[i];
    ASSERT(shell_process_commands(source, strlen(source), NULL, &processed) ==
           SHELL_PROCESS_OK);
    ASSERT(processed.group_count == 1 && processed.group_io_op_count == 1);
    shell_processed_commands_free(&processed);
    shell_command_info_t *infos = NULL;
    size_t count = 0;
    ASSERT(shell_process_command(source, strlen(source), NULL, &infos,
                                 &count) == SHELL_PROCESS_OK);
    ASSERT(count > 0);
    shell_command_infos_free(infos, count);
  }
  pass_count++;
}

TEST(env_reference_accessors_reject_malformed_names) {
  shell_dep_graph_t graph;
  ASSERT(parse("[[ \"$x\" -eq 1 ]]", &graph) == SHELL_DEP_OK);
  int env = find_doc(&graph, SHELL_DOC_ENVVAR);
  ASSERT(env >= 0 && shell_dep_graph_validate(&graph).valid);
  shell_dep_doc_t doc = graph.nodes[env].doc;
  char name[16] = "unchanged";
  size_t written = 0, length = 0;
  ASSERT(shell_dep_doc_env_name_length(&doc, &length) && length == 1);
  ASSERT(shell_dep_doc_write_env_name(&doc, name, sizeof(name), &written) &&
         written == 1 && name[0] == 'x');
  ASSERT(shell_dep_doc_env_name_equals(&doc, "x", 1));
  static const char *const bad[] = {"bad-name", "1name", "", "x\\\ny"};
  for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
    doc.name = bad[i];
    doc.name_len = strlen(bad[i]);
    length = written = SIZE_MAX;
    memcpy(name, "unchanged", 10);
    ASSERT(!shell_dep_doc_env_name_length(&doc, &length) && length == 0);
    ASSERT(!shell_dep_doc_write_env_name(&doc, name, sizeof(name), &written) &&
           written == 0);
    ASSERT(!memcmp(name, "unchanged", 10));
    ASSERT(!shell_dep_doc_env_name_equals(&doc, bad[i], strlen(bad[i])));
  }
  doc.name = NULL;
  doc.name_len = 1;
  ASSERT(!shell_dep_doc_env_name_length(&doc, &length));
  ASSERT(!shell_dep_doc_write_env_name(&doc, name, sizeof(name), &written));
  ASSERT(!shell_dep_doc_env_name_equals(&doc, "x", 1));
  pass_count++;
}

TEST(validation_rejects_bash_invocation_truth_mismatch) {
  static const struct {
    const char *source;
    shell_dep_stdin_code_t expected, wrong;
  } cases[] = {
      {"bash -c 'echo x'", SHELL_DEP_STDIN_CODE_NONE,
       SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash -in", SHELL_DEP_STDIN_CODE_PARSES, SHELL_DEP_STDIN_CODE_EXECUTES},
      {"exec bash -s", SHELL_DEP_STDIN_CODE_EXECUTES,
       SHELL_DEP_STDIN_CODE_NONE},
      {"command bash $opts", SHELL_DEP_STDIN_CODE_UNKNOWN,
       SHELL_DEP_STDIN_CODE_PARSES},
      {"bash -s <input", SHELL_DEP_STDIN_CODE_EXECUTES,
       SHELL_DEP_STDIN_CODE_PARSES}};
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    ASSERT(parse(cases[i].source, &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int owner = find_first_cmd(&graph);
    ASSERT(owner >= 0 &&
           graph.nodes[owner].cmd.stdin_code == cases[i].expected);
    graph.nodes[owner].cmd.stdin_code = cases[i].wrong;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_incorrect_literal_string_truth) {
  static const char *const sources[] = {"[[ x ]]", "[[ -z '' ]]",
                                        "[[ ! -n x ]]", "[[ -n '' ]]"};
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int owner = find_first_cmd(&graph);
    ASSERT(owner >= 0);
    shell_dep_cmd_t *cmd = &graph.nodes[owner].cmd;
    ASSERT(cmd->conditional_truth != SHELL_CONDITIONAL_UNKNOWN);
    cmd->conditional_truth = cmd->conditional_truth == SHELL_CONDITIONAL_TRUE
                                 ? SHELL_CONDITIONAL_FALSE
                                 : SHELL_CONDITIONAL_TRUE;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("[[ -n \"$p\" ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_missing_conditional_dynamic_name) {
  static const char *const sources[] = {"[[ -e \"$p\" ]]", "[[ \"$p\" -nt a ]]",
                                        "[[ -e \"$p\" && -d a ]]"};
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int file = find_file_doc(&graph, "\"$p\"");
    ASSERT(file >= 0 &&
           (graph.nodes[file].doc.flags & SHELL_DEP_DOC_FLAG_DYNAMIC_NAME));
    graph.nodes[file].doc.flags &= ~SHELL_DEP_DOC_FLAG_DYNAMIC_NAME;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("[[ -e a* ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_persistent_file_access_direction) {
  static const char *const sources[] = {"exec 3<a; cat <&3",
                                        "exec 3>a; cat >&3"};
  shell_dep_graph_t graph;
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); j++) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int file = find_file_doc(&graph, "a");
    int consumer = find_cmd_tokens(&graph, "cat", NULL);
    ASSERT(file >= 0 && consumer >= 0);
    uint32_t flow = UINT32_MAX;
    for (uint32_t i = 0; i < graph.edge_count; i++)
      if ((j == 0 && graph.edges[i].type == SHELL_EDGE_READ &&
           graph.edges[i].from == (uint32_t)file) ||
          (j == 1 && graph.edges[i].type == SHELL_EDGE_WRITE &&
           graph.edges[i].to == (uint32_t)file))
        flow = i;
    ASSERT(flow != UINT32_MAX && graph.edge_count < SHELL_DEP_MAX_EDGES);
    shell_dep_edge_t wrong = graph.edges[flow];
    wrong.type = j == 0 ? SHELL_EDGE_WRITE : SHELL_EDGE_READ;
    wrong.from = j == 0 ? (uint32_t)consumer : (uint32_t)file;
    wrong.to = j == 0 ? (uint32_t)file : (uint32_t)consumer;
    wrong.source_fd = j == 0 ? 1 : SHELL_DEP_FD_NONE;
    wrong.target_fd = j == 0 ? SHELL_DEP_FD_NONE : 0;
    graph.edges[graph.edge_count++] = wrong;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("exec 3<>a; cat <&3 >&3", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_resolved_literal_conditional) {
  shell_dep_graph_t graph;
  const char *sources[] = {"[[ -e a ]]", "[[ a -nt b ]]"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int file = find_file_doc(&graph, "a");
    ASSERT(file >= 0);
    graph.nodes[file].doc.flags |= SHELL_DEP_DOC_FLAG_RESOLVED_PATH;
    graph.nodes[file].doc.value = "z";
    graph.nodes[file].doc.value_len = 1;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_incorrect_numeric_truth) {
  shell_dep_graph_t graph;
  const char *sources[] = {"[[ 1 -eq 1 ]]", "[[ ! 1 -lt 2 ]]",
                           "[[ '2+3' -ge 5 ]]"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int owner = find_first_cmd(&graph);
    ASSERT(owner >= 0);
    shell_dep_cmd_t *cmd = &graph.nodes[owner].cmd;
    ASSERT(cmd->conditional_truth != SHELL_CONDITIONAL_UNKNOWN);
    cmd->conditional_truth = cmd->conditional_truth == SHELL_CONDITIONAL_TRUE
                                 ? SHELL_CONDITIONAL_FALSE
                                 : SHELL_CONDITIONAL_TRUE;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_definite_unknown_stdin_target) {
  shell_dep_graph_t graph;
  const char *sources[] = {"\"$cmd\" arg", "command \"$cmd\" arg",
                           "exec \"$cmd\""};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int owner = find_first_cmd(&graph);
    ASSERT(owner >= 0 && !graph.nodes[owner].cmd.effective_command_known);
    ASSERT(graph.nodes[owner].cmd.stdin_code == SHELL_DEP_STDIN_CODE_UNKNOWN);
    graph.nodes[owner].cmd.stdin_code = SHELL_DEP_STDIN_CODE_EXECUTES;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    graph.nodes[owner].cmd.stdin_code = SHELL_DEP_STDIN_CODE_PARSES;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_wrong_wrapper_identity) {
  shell_dep_graph_t graph;
  ASSERT(parse("command cat arg", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int owner = find_first_cmd(&graph);
  ASSERT(owner >= 0 && graph.nodes[owner].cmd.effective_command_known &&
         graph.nodes[owner].cmd.effective_command_token == 1);
  graph.nodes[owner].cmd.effective_command_token = 2;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.nodes[owner].cmd.effective_command_token = 1;
  graph.nodes[owner].cmd.effective_command_wrapper = SHELL_DEP_COMMAND_BUILTIN;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("exec -a alias cat arg", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  owner = find_first_cmd(&graph);
  ASSERT(owner >= 0 && graph.nodes[owner].cmd.effective_command_known &&
         graph.nodes[owner].cmd.effective_command_token == 3);
  graph.nodes[owner].cmd.effective_command_token = 2;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_nonpredicate_file_observer) {
  shell_dep_graph_t graph;
  const char *sources[] = {"test -e a; cat", "test a -nt b; cat"};
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); j++) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int cat = find_cmd_tokens(&graph, "cat", NULL);
    ASSERT(cat >= 0);
    uint32_t edge = UINT32_MAX;
    for (uint32_t i = 0; i < graph.edge_count; i++)
      if (graph.edges[i].type ==
          (j ? SHELL_EDGE_FILE_COMPARE : SHELL_EDGE_FILE_TEST))
        edge = i;
    ASSERT(edge != UINT32_MAX);
    graph.edges[edge].from = cat;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_expandable_quoted_delimiter) {
  shell_dep_graph_t graph;
  const char *sources[] = {"cat <<E\\OF\nbody\nEOF\n", "cat <<''\nbody\n\n"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int doc = find_doc(&graph, SHELL_DOC_HEREDOC);
    ASSERT(doc >= 0 &&
           (graph.nodes[doc].doc.flags & SHELL_DEP_DOC_FLAG_HEREDOC_LITERAL));
    graph.nodes[doc].doc.flags &= ~SHELL_DEP_DOC_FLAG_HEREDOC_LITERAL;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(mixed_heredoc_delimiter_preserves_source) {
  shell_dep_graph_t graph;
  const char *sources[] = {
      "cat <<'A'B'C'\nbody\nABC\n", "cat <<\"A\"B\"C\"\nbody\nABC\n",
      "cat <<'A''B'\nbody\nAB\n", "cat <<\"A\\\"B\"\nbody\nA\"B\n",
      "cat <<'ABC'\nbody\nABC\n"};
  const char *names[] = {"'A'B'C'", "\"A\"B\"C\"", "'A''B'", "A\\\"B", "ABC"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int doc = find_doc(&graph, SHELL_DOC_HEREDOC);
    ASSERT(doc >= 0);
    ASSERT(graph.nodes[doc].doc.flags & SHELL_DEP_DOC_FLAG_HEREDOC_LITERAL);
    ASSERT_STRN_EQ(graph.nodes[doc].doc.name, graph.nodes[doc].doc.name_len,
                   names[i]);
    ASSERT_STRN_EQ(graph.nodes[doc].doc.value, graph.nodes[doc].doc.value_len,
                   "body\n");
  }
  pass_count++;
}

TEST(validation_rejects_excess_static_argument_occurrences) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat ./a ./b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int a = find_file_doc(&graph, "./a");
  int b = find_file_doc(&graph, "./b");
  ASSERT(a >= 0 && b >= 0 && a != b);
  graph.nodes[b].doc.path = graph.nodes[a].doc.path;
  graph.nodes[b].doc.path_len = graph.nodes[a].doc.path_len;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat ./a ./a", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_impossible_static_expansion_failure) {
  shell_dep_graph_t graph;
  ASSERT(parse("false && cat <a", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int a = find_file_doc(&graph, "a");
  ASSERT(a >= 0 && graph.nodes[a].doc.flags == 0);
  graph.nodes[a].doc.flags |= SHELL_DEP_DOC_FLAG_EXPANSION_FAILED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("false && cat <''", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_incorrect_binary_string_truth) {
  shell_dep_graph_t graph;
  const char *sources[] = {"[[ x == y ]]", "[[ x != x ]]", "[[ abc == a* ]]",
                           "[[ ! abc != a* ]]", "[[ abc == 'a*' ]]"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int owner = find_first_cmd(&graph);
    ASSERT(owner >= 0);
    shell_dep_cmd_t *cmd = &graph.nodes[owner].cmd;
    ASSERT(cmd->conditional_truth != SHELL_CONDITIONAL_UNKNOWN);
    cmd->conditional_truth = cmd->conditional_truth == SHELL_CONDITIONAL_TRUE
                                 ? SHELL_CONDITIONAL_FALSE
                                 : SHELL_CONDITIONAL_TRUE;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_impossible_empty_file_truth) {
  shell_dep_graph_t graph;
  const char *sources[] = {"[[ -e '' ]]", "[[ ! -d '' ]]"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int owner = find_first_cmd(&graph);
    ASSERT(owner >= 0);
    shell_dep_cmd_t *cmd = &graph.nodes[owner].cmd;
    ASSERT(cmd->conditional_truth != SHELL_CONDITIONAL_UNKNOWN);
    cmd->conditional_truth = cmd->conditional_truth == SHELL_CONDITIONAL_TRUE
                                 ? SHELL_CONDITIONAL_FALSE
                                 : SHELL_CONDITIONAL_TRUE;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_cross_scope_time_owner) {
  shell_dep_graph_t graph;
  ASSERT(parse("time { cat; }", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int command = find_first_cmd(&graph);
  int timer = -1;
  for (uint32_t i = 0; i < graph.node_count; i++)
    if (graph.nodes[i].type == SHELL_NODE_TIME)
      timer = (int)i;
  ASSERT(command >= 0 && timer >= 0);
  ASSERT(graph.nodes[command].cmd.pipeline_time_id == 0);
  graph.nodes[command].cmd.pipeline_time_id = (uint32_t)timer + 1;
  graph.nodes[command].cmd.pipeline_time_mode = graph.nodes[timer].time.mode;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("time cat | { time cat; }", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_static_command_expansion_consumer) {
  shell_dep_graph_t graph;
  ASSERT(parse("echo $(cat); echo literal", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int target = find_cmd_tokens(&graph, "echo", "literal");
  ASSERT(target >= 0);
  uint32_t edge = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].type == SHELL_EDGE_SUBST &&
        graph.edges[i].flags == SHELL_DEP_EDGE_FLAG_SUBST_SHELL_WORD)
      edge = i;
  ASSERT(edge != UINT32_MAX);
  graph.edges[edge].to = (uint32_t)target;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("x=$(cat) echo literal", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("echo literal >\"$(cat)\"", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(empty_initial_cwd_preserves_relative_identity) {
  shell_dep_graph_t graph;
  static const struct {
    const char *source, *operand, *expected;
    bool directory;
  } cases[] = {{"cat ./arg", "./arg", "arg", false},
               {"cat <.", ".", ".", true},
               {"cd ./sub && cat ./arg", "./arg", "sub/arg", false},
               {"echo $(cat ./arg)", "./arg", "arg", false},
               {"cd .. && cat ./arg", "./arg", "../arg", false},
               {"cat </arg", "/arg", "/arg", false}};
  for (size_t j = 0; j < sizeof(cases) / sizeof(*cases); j++) {
    ASSERT(parse_cwd(cases[j].source, "", &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int doc = find_file_doc(&graph, cases[j].operand);
    ASSERT(doc >= 0);
    char identity[128];
    shell_dep_file_identity_t facts;
    ASSERT(shell_dep_doc_file_identity_write(
        &graph, &graph.nodes[doc].doc, identity, sizeof(identity), &facts));
    ASSERT_STR_EQ(identity, cases[j].expected);
    ASSERT(facts.absolute == (cases[j].expected[0] == '/'));
    ASSERT(facts.requires_directory == cases[j].directory);
    ASSERT(facts.length == strlen(cases[j].expected));
    /* The predecoded path helper uses the same relative-base layout. */
    strcpy(identity, cases[j].operand);
    ASSERT(shell_dep_doc_file_identity_from_decoded(
        &graph, &graph.nodes[doc].doc, identity, strlen(identity), identity,
        sizeof(identity), &facts));
    ASSERT_STR_EQ(identity, cases[j].expected);
    ASSERT(facts.absolute == (cases[j].expected[0] == '/'));
    ASSERT(facts.requires_directory == cases[j].directory);
  }
  pass_count++;
}

TEST(validation_rejects_reused_unary_operand) {
  shell_dep_graph_t graph;
  ASSERT(parse("[[ -e a ]]; [[ -e b ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t first = UINT32_MAX, second = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++) {
    if (graph.edges[i].type != SHELL_EDGE_FILE_TEST)
      continue;
    if (first == UINT32_MAX)
      first = i;
    else
      second = i;
  }
  ASSERT(first != UINT32_MAX && second != UINT32_MAX &&
         graph.edges[first].to != graph.edges[second].to);
  graph.edges[second].to = graph.edges[first].to;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("test -e ./a", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  first = second = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++) {
    if (graph.edges[i].type == SHELL_EDGE_ARG)
      first = i;
    if (graph.edges[i].type == SHELL_EDGE_FILE_TEST)
      second = i;
  }
  ASSERT(first != UINT32_MAX && second != UINT32_MAX &&
         graph.edges[first].to != graph.edges[second].to);
  graph.edges[second].to = graph.edges[first].to;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ -e a && -d a ]]; [[ a -nt a ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_shared_file_capture) {
  shell_dep_graph_t graph;
  ASSERT(parse("echo $(<a); cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int consumer = find_nth_cmd(&graph, 1);
  ASSERT(consumer >= 0);
  uint32_t edge = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].type == SHELL_EDGE_SUBST &&
        graph.nodes[graph.edges[i].from].type == SHELL_NODE_DOC)
      edge = i;
  ASSERT(edge != UINT32_MAX && graph.edge_count < SHELL_DEP_MAX_EDGES &&
         graph.edges[edge].to != (uint32_t)consumer);
  graph.edges[graph.edge_count] = graph.edges[edge];
  graph.edges[graph.edge_count++].to = (uint32_t)consumer;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("echo $(<a) $(<a)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("echo $(<\"$(<a)\")", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(nested_file_pathname_expansion) {
  static const struct {
    const char *source;
    unsigned pathname_links;
    bool skips_file;
  } cases[] = {
      {"echo $(<\"$(<a)\") $(<b)", 1, false},
      {"echo $(<\"$(<\"$(<a)\")\") $(<b)", 2, false},
      {"[[ $(<\"$(<\"$(<a)\")\") && ( '' && $(<skip) ) ]]; echo $(<b)", 2,
       true},
  };
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    ASSERT(parse(cases[i].source, &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int from = find_file_doc(&graph, "a");
    int sibling = find_file_doc(&graph, "b");
    int skipped = find_file_doc(&graph, "skip");
    ASSERT(from >= 0 && sibling >= 0);
    ASSERT((skipped >= 0) == cases[i].skips_file);
    for (unsigned link = 0; link <= cases[i].pathname_links; ++link) {
      const shell_dep_edge_t *capture = NULL;
      for (uint32_t e = 0; e < graph.edge_count; ++e)
        if (graph.edges[e].from == (uint32_t)from &&
            graph.edges[e].type == SHELL_EDGE_SUBST) {
          ASSERT(!capture);
          capture = &graph.edges[e];
        }
      ASSERT(capture);
      bool pathname = link < cases[i].pathname_links;
      ASSERT(capture->flags == (pathname
                                    ? SHELL_DEP_EDGE_FLAG_SUBST_DYNAMIC_NAME
                                    : SHELL_DEP_EDGE_FLAG_SUBST_SHELL_WORD));
      ASSERT(graph.nodes[capture->to].type ==
             (pathname ? SHELL_NODE_DOC : SHELL_NODE_CMD));
      from = (int)capture->to;
    }
    unsigned sibling_captures = 0;
    for (uint32_t e = 0; e < graph.edge_count; ++e)
      if (graph.edges[e].type == SHELL_EDGE_SUBST) {
        if (skipped >= 0)
          ASSERT(graph.edges[e].from != (uint32_t)skipped);
        sibling_captures += graph.edges[e].from == (uint32_t)sibling;
      }
    ASSERT(sibling_captures == 1);
  }
  pass_count++;
}

TEST(validation_rejects_multiple_list_successors) {
  shell_dep_graph_t graph;
  ASSERT(parse(":; :; :", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t first = UINT32_MAX, second = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++) {
    if (graph.edges[i].type != SHELL_EDGE_SEQ)
      continue;
    if (first == UINT32_MAX)
      first = i;
    else
      second = i;
  }
  ASSERT(first != UINT32_MAX && second != UINT32_MAX &&
         graph.edges[first].to == graph.edges[second].from);
  graph.edges[second].from = graph.edges[first].from;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("if a; then b; elif c; then d; else e; fi", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_argument_without_argument_word) {
  shell_dep_graph_t graph;
  ASSERT(parse(":; cat ./arg", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int command = find_nth_cmd(&graph, 0);
  ASSERT(command >= 0 && graph.nodes[command].cmd.token_count == 1);
  uint32_t edge = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].type == SHELL_EDGE_ARG)
      edge = i;
  ASSERT(edge != UINT32_MAX && graph.edges[edge].from != (uint32_t)command);
  graph.edges[edge].from = (uint32_t)command;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_null_command_stdin_code) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {"x=1", ">out", "time"};
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); j++) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int command = find_nth_cmd(&graph, 0);
    ASSERT(command >= 0 && graph.nodes[command].cmd.token_count == 0 &&
           graph.nodes[command].cmd.stdin_code == SHELL_DEP_STDIN_CODE_NONE);
    graph.nodes[command].cmd.stdin_code = SHELL_DEP_STDIN_CODE_EXECUTES;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    graph.nodes[command].cmd.stdin_code = SHELL_DEP_STDIN_CODE_PARSES;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_capture_as_redirect_resource) {
  shell_dep_graph_t graph;
  ASSERT(parse("echo $(<a); cat <b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t capture = UINT32_MAX, read = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++) {
    const shell_dep_edge_t *edge = &graph.edges[i];
    if (edge->type == SHELL_EDGE_SUBST &&
        graph.nodes[edge->from].type == SHELL_NODE_DOC)
      capture = edge->from;
    if (edge->type == SHELL_EDGE_READ &&
        graph.nodes[edge->from].type == SHELL_NODE_DOC)
      read = i;
  }
  ASSERT(capture != UINT32_MAX && read != UINT32_MAX);
  graph.edges[read].from = capture;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("echo $(<a); cat <a", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_shared_expansion_collector) {
  shell_dep_graph_t graph;
  ASSERT(parse("echo $(cat; cat); cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t capture = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].type == SHELL_EDGE_SUBST &&
        graph.nodes[graph.edges[i].from].type == SHELL_NODE_ENDPOINT)
      capture = i;
  int other = find_nth_cmd(&graph, 3);
  ASSERT(capture != UINT32_MAX && other >= 0 &&
         graph.edge_count < SHELL_DEP_MAX_EDGES);
  graph.edges[graph.edge_count] = graph.edges[capture];
  graph.edges[graph.edge_count++].to = (uint32_t)other;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("echo $(cat; cat) $(cat; cat)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat > >(cat; cat)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_unmarked_numeric_setup) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat <a <b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int doc = find_doc(&graph, SHELL_DOC_FILE);
  ASSERT(doc >= 0 &&
         (graph.nodes[doc].doc.flags & SHELL_DEP_DOC_FLAG_TRANSIENT));
  graph.nodes[doc].doc.flags &= ~SHELL_DEP_DOC_FLAG_TRANSIENT;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("exec {fd}<a", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_mixed_append_modes) {
  shell_dep_graph_t graph;
  ASSERT(parse("exec 3>>out; cat >&3", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t append = UINT32_MAX, setup = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++) {
    if (graph.edges[i].type == SHELL_EDGE_APPEND)
      append = i;
    if (graph.edges[i].type == SHELL_EDGE_FD_OPEN &&
        (graph.edges[i].flags & SHELL_DEP_EDGE_FLAG_FD_OPEN_APPEND))
      setup = i;
  }
  ASSERT(append != UINT32_MAX && setup != UINT32_MAX &&
         graph.edges[append].to == graph.edges[setup].to);
  graph.edges[append].type = SHELL_EDGE_WRITE;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.edges[append].type = SHELL_EDGE_APPEND;
  graph.edges[setup].flags &= ~SHELL_DEP_EDGE_FLAG_FD_OPEN_APPEND;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat >>out; cat >out", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("exec 3<>out; cat <&3 >&3", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_inconsistent_required_open) {
  shell_dep_graph_t graph;
  ASSERT(parse("exec 3>out; cat >&3", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t use = UINT32_MAX, setup = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++) {
    if (graph.edges[i].type == SHELL_EDGE_FD_OPEN &&
        (graph.edges[i].flags & SHELL_DEP_EDGE_FLAG_REQUIRED))
      setup = i;
    if (graph.edges[i].type == SHELL_EDGE_WRITE &&
        (graph.edges[i].flags & SHELL_DEP_EDGE_FLAG_REQUIRED))
      use = i;
  }
  ASSERT(use != UINT32_MAX && setup != UINT32_MAX &&
         graph.edges[use].to == graph.edges[setup].to);
  graph.edges[setup].flags &= ~SHELL_DEP_EDGE_FLAG_REQUIRED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.edges[setup].flags |= SHELL_DEP_EDGE_FLAG_REQUIRED;
  graph.edges[use].flags &= ~SHELL_DEP_EDGE_FLAG_REQUIRED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("exec 3>out || exit; cat >&3", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("exec 3>out; echo $(cat >&3)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_split_document_open_owners) {
  shell_dep_graph_t graph;
  ASSERT(parse("exec 3<>a; cat <&3 >&3", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t input = UINT32_MAX, output = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; i++) {
    if (graph.edges[i].type != SHELL_EDGE_FD_OPEN)
      continue;
    if (graph.nodes[graph.edges[i].from].type == SHELL_NODE_DOC)
      input = i;
    if (graph.nodes[graph.edges[i].to].type == SHELL_NODE_DOC)
      output = i;
  }
  int other = find_nth_cmd(&graph, 1);
  ASSERT(input != UINT32_MAX && output != UINT32_MAX && other >= 0 &&
         graph.nodes[other].cmd.has_redirections &&
         graph.edges[input].from == graph.edges[output].to);
  graph.edges[output].from = (uint32_t)other;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("exec {fd}<>a; cat <&$fd >&$fd", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

static uint32_t round4_edge(const shell_dep_graph_t *graph,
                            shell_dep_edge_type_t type) {
  for (uint32_t i = 0; i < graph->edge_count; ++i)
    if (graph->edges[i].type == type)
      return i;
  return UINT32_MAX;
}

TEST(env_name_api_rejects_malformed_read) {
  shell_dep_graph_t graph;
  ASSERT(parse("[[ x -eq 1 ]]", &graph) == SHELL_DEP_OK);
  int env = find_doc(&graph, SHELL_DOC_ENVVAR);
  ASSERT(env >= 0 && shell_dep_graph_validate(&graph).valid);
  shell_dep_doc_t doc = graph.nodes[env].doc;
  size_t length = 0, written = 0;
  char destination[16];
  ASSERT(shell_dep_doc_env_name_length(&doc, &length) && length == 1);
  ASSERT(shell_dep_doc_env_name_equals(&doc, "x", 1));
  ASSERT(shell_dep_doc_write_env_name(&doc, destination, sizeof(destination),
                                      &written) &&
         written == 1);
  static const char *const bad[] = {"1bad", "bad-name", "x\\\ny", ""};
  for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
    shell_dep_doc_t malformed = doc;
    malformed.name = bad[i];
    malformed.name_len = (uint32_t)strlen(bad[i]);
    length = written = 99;
    memset(destination, '#', sizeof(destination));
    ASSERT(!shell_dep_doc_env_name_length(&malformed, &length) && !length);
    ASSERT(!shell_dep_doc_env_name_equals(&malformed, bad[i], strlen(bad[i])));
    ASSERT(!shell_dep_doc_write_env_name(&malformed, destination,
                                         sizeof(destination), &written) &&
           !written && destination[0] == '#');
  }
  doc.value_len = 1;
  ASSERT(!shell_dep_doc_env_name_length(&doc, &length));
  doc.value_len = 0;
  doc.flags = SHELL_DEP_DOC_FLAG_ENVVAR_APPEND;
  ASSERT(!shell_dep_doc_env_name_length(&doc, &length));
  pass_count++;
}

TEST(validation_rejects_argument_source_role) {
  shell_dep_graph_t graph;
  ASSERT(parse("/bin/echo /a; echo /b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_ARG);
  ASSERT(edge != UINT32_MAX);
  shell_dep_doc_t *doc = &graph.nodes[graph.edges[edge].to].doc;
  shell_dep_cmd_t *command = &graph.nodes[graph.edges[edge].from].cmd;
  shell_dep_doc_t saved = *doc;
  doc->path = command->tokens[0];
  doc->path_len = command->token_lens[0];
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.status &= ~SHELL_DEP_STATUS_TRUNCATED;
  *doc = saved;
  int second = find_nth_cmd(&graph, 1);
  ASSERT(second >= 0);
  graph.edges[edge].from = (uint32_t)second;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  /* A wrapper's target is an argument of the outer command. */
  ASSERT(parse("command /bin/echo /a", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_incomplete_timed_command_span) {
  static const char *const cases[] = {"time echo payload", "time ((123))",
                                      "time [[ xyz ]]"};
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    ASSERT(parse(cases[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int timer = find_time(&graph);
    ASSERT(timer >= 0 && graph.nodes[timer].time.length > 1);
    graph.nodes[timer].time.length = 1;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("time echo a | cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("time", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_command_outside_group_span) {
  shell_dep_graph_t graph;
  ASSERT(parse("{ :; }; echo", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int inside_id = find_nth_cmd(&graph, 0);
  int outside_id = find_nth_cmd(&graph, 1);
  ASSERT(inside_id >= 0 && outside_id >= 0);
  shell_dep_cmd_t *inside = &graph.nodes[inside_id].cmd;
  shell_dep_cmd_t *outside = &graph.nodes[outside_id].cmd;
  ASSERT(inside->token_count == 1 && outside->token_count == 1);
  inside->tokens[0] = outside->tokens[0];
  inside->token_lens[0] = outside->token_lens[0];
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("{ ((1)); }; ((2))", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  inside_id = find_nth_cmd(&graph, 0);
  outside_id = find_nth_cmd(&graph, 1);
  ASSERT(inside_id >= 0 && outside_id >= 0);
  inside = &graph.nodes[inside_id].cmd;
  outside = &graph.nodes[outside_id].cmd;
  ASSERT(inside->kind == SHELL_COMMAND_ARITHMETIC);
  inside->arithmetic_expression = outside->arithmetic_expression;
  inside->arithmetic_expression_length = outside->arithmetic_expression_length;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("{ [[ x ]]; }; [[ y ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  inside_id = find_nth_cmd(&graph, 0);
  outside_id = find_nth_cmd(&graph, 1);
  ASSERT(inside_id >= 0 && outside_id >= 0);
  inside = &graph.nodes[inside_id].cmd;
  outside = &graph.nodes[outside_id].cmd;
  ASSERT(inside->kind == SHELL_COMMAND_CONDITIONAL);
  inside->conditional_expression = outside->conditional_expression;
  inside->conditional_expression_length =
      outside->conditional_expression_length;
  inside->conditional_operands[0] = outside->conditional_operands[0];
  inside->conditional_operand_lengths[0] =
      outside->conditional_operand_lengths[0];
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_unordered_argv_spans) {
  shell_dep_graph_t graph;
  ASSERT(parse("echo alpha beta", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int cmd_id = find_first_cmd(&graph);
  ASSERT(cmd_id >= 0);
  shell_dep_cmd_t *cmd = &graph.nodes[cmd_id].cmd;
  ASSERT(cmd->token_count == 3);
  const char *saved = cmd->tokens[1];
  uint32_t length = cmd->token_lens[1];
  cmd->tokens[1] = cmd->tokens[2];
  cmd->token_lens[1] = cmd->token_lens[2];
  cmd->tokens[2] = saved;
  cmd->token_lens[2] = length;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("echo alpha beta", &graph) == SHELL_DEP_OK);
  cmd_id = find_first_cmd(&graph);
  ASSERT(cmd_id >= 0);
  cmd = &graph.nodes[cmd_id].cmd;
  cmd->tokens[2] = cmd->tokens[1];
  cmd->token_lens[2] = cmd->token_lens[1];
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_required_implicit_read) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat &", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int doc = find_doc(&graph, SHELL_DOC_FILE);
  ASSERT(doc >= 0 && graph.nodes[doc].doc.flags == SHELL_DEP_DOC_FLAG_IMPLICIT);
  bool found = false;
  for (uint32_t i = 0; i < graph.edge_count; i++)
    if (graph.edges[i].from == (uint32_t)doc &&
        graph.edges[i].type == SHELL_EDGE_READ) {
      ASSERT(graph.edges[i].flags == 0);
      graph.edges[i].flags = SHELL_DEP_EDGE_FLAG_REQUIRED;
      found = true;
      break;
    }
  ASSERT(found);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(recursive_cwd_pool_dedup) {
  shell_dep_graph_t graph;
  static const char *const cases[] = {"echo $(a) $(b)", "echo >(a)",
                                      "cat <> <(a)", "echo $(echo $(a))"};
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    ASSERT(parse_cwd(cases[i], "/base", &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    ASSERT(graph.cwd_buf.len == sizeof("/base"));
    limits.cwd_buf_size = sizeof("/base");
    ASSERT(shell_dep_graph_parse(cases[i], strlen(cases[i]), "/base", &limits,
                                 &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    ASSERT(graph.cwd_buf.len == sizeof("/base"));
    for (uint32_t n = 0; n < graph.node_count; ++n)
      if (graph.nodes[n].type == SHELL_NODE_CMD)
        ASSERT(graph.nodes[n].cmd.cwd_offset == 0);
  }
  limits.cwd_buf_size = sizeof("/base") + sizeof("/child");
  const char *two_children =
      "echo $(cd /child && echo ./x) $(cd /child && echo ./y)";
  ASSERT(shell_dep_graph_parse(two_children, strlen(two_children), "/base",
                               &limits, &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(graph.cwd_buf.len == limits.cwd_buf_size);
  unsigned checked = 0;
  for (uint32_t n = 0; n < graph.node_count; ++n) {
    const shell_dep_node_t *node = &graph.nodes[n];
    if (node->type != SHELL_NODE_DOC || node->doc.kind != SHELL_DOC_FILE ||
        node->doc.path_len != 3 || memcmp(node->doc.path, "./", 2))
      continue;
    char path[64];
    shell_dep_file_identity_t identity;
    ASSERT(shell_dep_doc_file_identity_write(&graph, &node->doc, path,
                                             sizeof(path), &identity));
    ASSERT(identity.absolute && !strncmp(path, "/child/", 7));
    ++checked;
  }
  ASSERT(checked == 2);
  pass_count++;
}

TEST(validation_rejects_non_cd_cwd_edge) {
  shell_dep_graph_t graph;
  ASSERT(parse("cd /tmp; echo x", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t cwd = round4_edge(&graph, SHELL_EDGE_CWD);
  int echo_cmd = find_cmd_tokens(&graph, "echo", NULL);
  ASSERT(cwd != UINT32_MAX && echo_cmd >= 0);
  graph.edges[cwd].from = graph.edges[cwd].to = (uint32_t)echo_cmd;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cd /tmp; exec cd /tmp", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  cwd = round4_edge(&graph, SHELL_EDGE_CWD);
  int exec_cmd = find_cmd_tokens(&graph, "exec", NULL);
  ASSERT(cwd != UINT32_MAX && exec_cmd >= 0);
  graph.edges[cwd].from = graph.edges[cwd].to = (uint32_t)exec_cmd;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("command cd /tmp && pwd", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("builtin cd /tmp && pwd", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("'c'd /tmp && pwd", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(cwd_logical_physical_fallback) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {
      "cd ./link/../target && cat >out", "cd /base/link/../target && cat >out",
      "cd './link/../target' && cat >out", "cd ./child/.. && cat >out"};
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    if (i == sizeof(sources) / sizeof(sources[0]) - 1)
      limits.cwd_buf_size = sizeof("/base");
    ASSERT(shell_dep_graph_parse(sources[i], strlen(sources[i]), "/base",
                                 &limits, &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int cat = find_cmd_tokens(&graph, "cat", NULL);
    int file = find_file_doc(&graph, "out");
    ASSERT(cat >= 0 && !graph.nodes[cat].cmd.cwd_known);
    ASSERT(file >= 0 && !graph.nodes[file].doc.cwd_known);
    char identity[32] = "unchanged";
    shell_dep_file_identity_t facts;
    ASSERT(!shell_dep_doc_file_identity_write(
        &graph, &graph.nodes[file].doc, identity, sizeof(identity), &facts));
    ASSERT(strcmp(identity, "unchanged") == 0 && facts.length == 0);
    ASSERT(graph.cwd_buf.len == sizeof("/base"));
  }
  pass_count++;
}

TEST(normalized_cwd_capacity) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {
      "cd . && cat ./x", "cd /base/. && cat ./x", "cd /base// && cat ./x"};
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.cwd_buf_size = sizeof("/base");
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    ASSERT(shell_dep_graph_parse(sources[i], strlen(sources[i]), "/base",
                                 &limits, &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    ASSERT(graph.cwd_buf.len == sizeof("/base"));
    shell_dep_doc_t *doc = NULL;
    for (uint32_t n = 0; n < graph.node_count; ++n)
      if (graph.nodes[n].type == SHELL_NODE_DOC &&
          graph.nodes[n].doc.kind == SHELL_DOC_FILE &&
          graph.nodes[n].doc.path_len == 3 &&
          memcmp(graph.nodes[n].doc.path, "./x", 3) == 0)
        doc = &graph.nodes[n].doc;
    ASSERT(doc && doc->cwd_known && doc->cwd_absolute);
    char identity[32];
    shell_dep_file_identity_t facts;
    ASSERT(shell_dep_doc_file_identity_write(&graph, doc, identity,
                                             sizeof(identity), &facts));
    ASSERT(strcmp(identity, "/base/x") == 0 && facts.absolute);
  }
  ASSERT(shell_dep_graph_parse("cat ./x", 7, "/base/.", &limits, &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(graph.cwd_buf.len == sizeof("/base"));
  uint32_t arg = round4_edge(&graph, SHELL_EDGE_ARG);
  ASSERT(arg != UINT32_MAX && graph.nodes[graph.edges[arg].from].cmd.cwd_known);
  /* Raw spelling can exceed 255 bytes and still fit after normalization. */
  char redundant[512] = "cd /base/";
  for (unsigned i = 0; i < 150; ++i)
    strcat(redundant, "./");
  strcat(redundant, " && cat ./x");
  ASSERT(shell_dep_graph_parse(redundant, strlen(redundant), "/base", &limits,
                               &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(graph.cwd_buf.len == sizeof("/base"));
  arg = round4_edge(&graph, SHELL_EDGE_ARG);
  ASSERT(arg != UINT32_MAX && graph.nodes[graph.edges[arg].from].cmd.cwd_known);
  /* A genuinely new, non-fitting directory still loses certainty. */
  static const char different[] = "cd /other && cat ./x";
  ASSERT(shell_dep_graph_parse(different, sizeof(different) - 1, "/base",
                               &limits, &graph) == SHELL_DEP_ETRUNC);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(cwd_root_separator_capacity) {
  shell_dep_graph_t graph;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.cwd_buf_size = sizeof("/");
  /* Exactly fits the raw join buffer, provided the root's existing slash
   * is not duplicated. The normalized identity needs only two bytes. */
  char source[SHELL_DEP_CWD_BUF_SIZE + 32] = "cd ";
  size_t end = 3;
  for (size_t i = 0; i < (SHELL_DEP_CWD_BUF_SIZE - 2) / 2; i++) {
    source[end++] = '.';
    source[end++] = '/';
  }
  strcpy(source + end, " && cat ./x");
  ASSERT(shell_dep_graph_parse(source, strlen(source), "/", &limits, &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(graph.cwd_buf.len == sizeof("/") && !strcmp(graph.cwd_buf.data, "/"));
  uint32_t arg = round4_edge(&graph, SHELL_EDGE_ARG);
  ASSERT(arg != UINT32_MAX && graph.nodes[graph.edges[arg].from].cmd.cwd_known);
  pass_count++;
}

TEST(cwd_combined_spelling_capacity) {
  shell_dep_graph_t graph;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.cwd_buf_size = sizeof("/base");
  char source[SHELL_DEP_CWD_BUF_SIZE + 32] = "cd ";
  size_t end = 3;
  for (size_t i = 0; i < (SHELL_DEP_CWD_BUF_SIZE - 2) / 2; ++i) {
    source[end++] = '.';
    source[end++] = '/';
  }
  strcpy(source + end, " && cat ./x");
  ASSERT(shell_dep_graph_parse(source, strlen(source), "/base", &limits,
                               &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(graph.cwd_buf.len == sizeof("/base") &&
         !strcmp(graph.cwd_buf.data, "/base"));
  uint32_t arg = round4_edge(&graph, SHELL_EDGE_ARG);
  ASSERT(arg != UINT32_MAX && graph.nodes[graph.edges[arg].from].cmd.cwd_known);
  pass_count++;
}

TEST(initial_cwd_long_spelling_capacity) {
  shell_dep_graph_t graph;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.cwd_buf_size = sizeof("/base");
  char cwd[SHELL_DEP_CWD_BUF_SIZE + 32] = "/base/";
  size_t end = strlen(cwd);
  for (size_t i = 0; i < SHELL_DEP_CWD_BUF_SIZE / 2; ++i) {
    cwd[end++] = '.';
    cwd[end++] = '/';
  }
  cwd[end] = '\0';
  static const char source[] = "cat ./x";
  ASSERT(shell_dep_graph_parse(source, sizeof(source) - 1, cwd, &limits,
                               &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(graph.cwd_buf.len == sizeof("/base") &&
         !strcmp(graph.cwd_buf.data, "/base"));
  uint32_t arg = round4_edge(&graph, SHELL_EDGE_ARG);
  ASSERT(arg != UINT32_MAX && graph.nodes[graph.edges[arg].from].cmd.cwd_known);
  /* A short source must not exhaust its work budget solely because the
   * caller's independent initial CWD spelling is long. */
  ASSERT(shell_dep_graph_parse(":", 1, cwd, &limits, &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(!strcmp(graph.cwd_buf.data, "/base"));
  ASSERT(graph.nodes[find_nth_cmd(&graph, 0)].cmd.cwd_known);
  static const char loop[] = "for i in a b c d; do :; done";
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shellsplit_test_source_scan_reset();
#endif
  ASSERT(shell_dep_graph_parse(loop, sizeof(loop) - 1, cwd, &limits, &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(!strcmp(graph.cwd_buf.data, "/base"));
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  ASSERT(shellsplit_test_metadata_work(
             SHELLSPLIT_TEST_WORK_PATH_NORMALIZATION) < 2 * end);
#endif
  /* A single oversized component canceled by its parent must also fit. */
  strcpy(cwd, "/base/");
  memset(cwd + 6, 'x', SHELL_DEP_CWD_BUF_SIZE);
  strcpy(cwd + 6 + SHELL_DEP_CWD_BUF_SIZE, "/..");
  ASSERT(shell_dep_graph_parse(source, sizeof(source) - 1, cwd, &limits,
                               &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(!strcmp(graph.cwd_buf.data, "/base"));
  /* An actually oversized retained component must still fail closed. */
  cwd[6 + SHELL_DEP_CWD_BUF_SIZE] = '\0';
  ASSERT(shell_dep_graph_parse(source, sizeof(source) - 1, cwd, &limits,
                               &graph) == SHELL_DEP_ETRUNC);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(cwd_oversized_operand_normalization) {
  shell_dep_graph_t graph;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.cwd_buf_size = sizeof("/base");
  char source[2 * SHELL_DEP_CWD_BUF_SIZE + 64] = "cd ";
  for (size_t count = SHELL_DEP_CWD_BUF_SIZE / 2;
       count <= SHELL_DEP_CWD_BUF_SIZE; count *= 2) {
    size_t end = 3;
    for (size_t i = 0; i < count; i++) {
      source[end++] = '.';
      source[end++] = '/';
    }
    strcpy(source + end, " && cat ./x");
    ASSERT(shell_dep_graph_parse(source, strlen(source), "/base", &limits,
                                 &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    ASSERT(graph.cwd_buf.len == sizeof("/base") &&
           !strcmp(graph.cwd_buf.data, "/base"));
    uint32_t arg = round4_edge(&graph, SHELL_EDGE_ARG);
    ASSERT(arg != UINT32_MAX &&
           graph.nodes[graph.edges[arg].from].cmd.cwd_known);
  }
  strcpy(source, "cd /base/");
  memset(source + 9, 'x', SHELL_DEP_CWD_BUF_SIZE);
  strcpy(source + 9 + SHELL_DEP_CWD_BUF_SIZE, "/..");
  ASSERT(shell_dep_graph_parse(source, strlen(source), "/base", &limits,
                               &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  source[9 + SHELL_DEP_CWD_BUF_SIZE] = '\0';
  ASSERT(shell_dep_graph_parse(source, strlen(source), "/base", &limits,
                               &graph) == SHELL_DEP_ETRUNC);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(journal_restore_work_accounting) {
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shell_dep_graph_t graph;
  shellsplit_test_source_scan_reset();
  ASSERT(parse("echo \"$(exec 3>out; echo x >&3)\"", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_JOURNAL_RESTORE) >
         0);
#endif
  pass_count++;
}

TEST(guard_bookkeeping_work_accounting) {
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shell_dep_graph_t graph;
  shellsplit_test_source_scan_reset();
  ASSERT(parse("echo \"${value:-$(printf b)}\"", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_GUARD_BOOKKEEPING) >
         0);
#endif
  pass_count++;
}

TEST(publication_census_work_accounting) {
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shell_dep_graph_t graph;
  shellsplit_test_source_scan_reset();
  ASSERT(parse("time :; :", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(shellsplit_test_metadata_work(
             SHELLSPLIT_TEST_WORK_PUBLICATION_CENSUS) >= graph.node_count);
#endif
  pass_count++;
}

TEST(prior_assignment_lookup_work_accounting) {
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shell_dep_graph_t graph;
  shellsplit_test_source_scan_reset();
  ASSERT(parse("a=one b=$(echo x) c=$(echo y) :", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(shellsplit_test_metadata_work(
             SHELLSPLIT_TEST_WORK_PRIOR_ASSIGNMENT_LOOKUP) > 0);
#endif
  pass_count++;
}

TEST(observation_transfer_work_accounting) {
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shell_dep_graph_t graph;
  shellsplit_test_source_scan_reset();
  ASSERT(parse("x=$(test -v a); :", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(shellsplit_test_metadata_work(
             SHELLSPLIT_TEST_WORK_OBSERVATION_TRANSFER) >= 5);
#endif
  pass_count++;
}

TEST(validation_rejects_numeric_self_dup) {
  shell_dep_graph_t graph;
  ASSERT(parse("exec 3>out; exec 4>&3", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  shell_dep_edge_t *dup = NULL;
  for (uint32_t i = 0; i < graph.edge_count; ++i)
    if (graph.edges[i].type == SHELL_EDGE_FD_OPEN &&
        (graph.edges[i].flags & SHELL_DEP_EDGE_FLAG_FD_OPEN_DUP))
      dup = &graph.edges[i];
  ASSERT(dup && dup->source_fd == 3 && dup->target_fd == 4);
  dup->target_fd = dup->source_fd;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("exec 3>out; exec 3>&3", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  /* Named allocation with the same spelling is not a numeric self-copy. */
  ASSERT(parse("exec {fd}>out; exec {fd}>&$fd", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_duplicate_cwd_transition) {
  shell_dep_graph_t graph;
  ASSERT(parse("cd /tmp; cd /tmp", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t cwd = round4_edge(&graph, SHELL_EDGE_CWD);
  ASSERT(cwd != UINT32_MAX && graph.edge_count < SHELL_DEP_MAX_EDGES);
  graph.edges[graph.edge_count++] = graph.edges[cwd];
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_non_if_branching_list_successors) {
  shell_dep_graph_t graph;
  ASSERT(parse("a && b || c", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t and_edge = round4_edge(&graph, SHELL_EDGE_AND);
  uint32_t or_edge = round4_edge(&graph, SHELL_EDGE_OR);
  ASSERT(and_edge != UINT32_MAX && or_edge != UINT32_MAX);
  graph.edges[or_edge].from = graph.edges[and_edge].from;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("if a; then b; elif c; then d; else e; fi; f", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_effective_command_and_exec_target) {
  shell_dep_graph_t graph;
  ASSERT(parse("\"$cmd\"", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  shell_dep_cmd_t *cmd = NULL;
  for (uint32_t i = 0; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_CMD) {
      cmd = &graph.nodes[i].cmd;
      break;
    }
  ASSERT(cmd && !cmd->effective_command_known);
  cmd->effective_command_known = true;
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("command \"$cmd\"", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  cmd = NULL;
  for (uint32_t i = 0; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_CMD) {
      cmd = &graph.nodes[i].cmd;
      break;
    }
  ASSERT(cmd && !cmd->effective_command_known);
  cmd->effective_command_known = true;
  cmd->effective_command_token = 1;
  cmd->effective_command_wrapper = SHELL_DEP_COMMAND_SEARCH;
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("exec \"$cmd\"", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  cmd = NULL;
  for (uint32_t i = 0; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_CMD) {
      cmd = &graph.nodes[i].cmd;
      break;
    }
  ASSERT(cmd && !cmd->effective_command_known);
  cmd->effective_command_known = true;
  cmd->effective_command_token = 1;
  cmd->effective_command_wrapper = SHELL_DEP_COMMAND_EXEC;
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("'ec'ho x; command echo x; exec /bin/echo x", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("exec /bin/echo\\", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_predicate_dynamic_path_and_false_wrapper) {
  shell_dep_graph_t graph;
  static const char *const cases[] = {"[[ -e \"$x\" ]]", "[[ \"$x\" -nt b ]]",
                                      "test -e \"$x\"", "test \"$x\" -nt b"};
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    ASSERT(parse(cases[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    shell_dep_doc_t *doc = NULL;
    for (uint32_t n = 0; n < graph.node_count; ++n)
      if (graph.nodes[n].type == SHELL_NODE_DOC &&
          graph.nodes[n].doc.kind == SHELL_DOC_FILE &&
          (graph.nodes[n].doc.flags & SHELL_DEP_DOC_FLAG_DYNAMIC_NAME))
        doc = &graph.nodes[n].doc;
    ASSERT(doc != NULL);
    doc->flags &= ~SHELL_DEP_DOC_FLAG_DYNAMIC_NAME;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("[[ -e a/* ]]; [[ a/{b,c} -nt b ]]; test -e 'a/*'", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("echo x", &graph) == SHELL_DEP_OK);
  shell_dep_cmd_t *cmd = NULL;
  for (uint32_t i = 0; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_CMD) {
      cmd = &graph.nodes[i].cmd;
      break;
    }
  ASSERT(cmd != NULL);
  cmd->effective_command_token = 1;
  cmd->effective_command_wrapper = SHELL_DEP_COMMAND_SEARCH;
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("command -v echo", &graph) == SHELL_DEP_OK);
  cmd = NULL;
  for (uint32_t i = 0; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_CMD) {
      cmd = &graph.nodes[i].cmd;
      break;
    }
  ASSERT(cmd && !cmd->effective_command_known);
  cmd->effective_command_known = true;
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("command echo x", &graph) == SHELL_DEP_OK);
  cmd = NULL;
  for (uint32_t i = 0; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_CMD) {
      cmd = &graph.nodes[i].cmd;
      break;
    }
  ASSERT(cmd != NULL);
  cmd->effective_command_wrapper = SHELL_DEP_COMMAND_BUILTIN;
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("command -p echo x; builtin printf x; command builtin printf "
               "x; command -v echo; exec echo x",
               &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_inconsistent_conditional_coverage) {
  shell_dep_graph_t graph;
  ASSERT(parse("[[ x -eq 1 ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  shell_dep_cmd_t *cmd = NULL;
  for (uint32_t i = 0; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_CMD) {
      cmd = &graph.nodes[i].cmd;
      break;
    }
  ASSERT(cmd && cmd->conditional_arithmetic_unresolved &&
         cmd->conditional_truth == SHELL_CONDITIONAL_UNKNOWN);
  cmd->conditional_truth = SHELL_CONDITIONAL_TRUE;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ 1 -eq 1 ]]; [[ x -eq 1 || yes ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("[[ -v x ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  cmd = NULL;
  for (uint32_t i = 0; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_CMD) {
      cmd = &graph.nodes[i].cmd;
      break;
    }
  ASSERT(cmd && !cmd->conditional_unresolved);
  cmd->conditional_unresolved = true;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("x=1; [[ -v x ]]; [[ -v x || $y ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(root_identity_exact_capacity) {
  shell_dep_graph_t graph;
  ASSERT(shell_dep_graph_parse("cat <x", 6, "/", NULL, &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  shell_dep_doc_t *doc = NULL;
  for (uint32_t i = 0; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_DOC &&
        graph.nodes[i].doc.kind == SHELL_DOC_FILE)
      doc = &graph.nodes[i].doc;
  ASSERT(doc != NULL);
  shell_dep_file_identity_t id;
  char out[3] = "xx";
  ASSERT(!shell_dep_doc_file_identity_write(&graph, doc, out, 2, &id));
  ASSERT(strcmp(out, "xx") == 0 && id.length == 0);
  ASSERT(shell_dep_doc_file_identity_write(&graph, doc, out, sizeof(out), &id));
  ASSERT(strcmp(out, "/x") == 0 && id.length == 2 && id.absolute &&
         !id.requires_directory);

  ASSERT(shell_dep_graph_parse("cat <x", 6, "/base", NULL, &graph) ==
         SHELL_DEP_OK);
  doc = NULL;
  for (uint32_t i = 0; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_DOC &&
        graph.nodes[i].doc.kind == SHELL_DOC_FILE)
      doc = &graph.nodes[i].doc;
  ASSERT(doc != NULL);
  char relative[sizeof("/base/x")];
  ASSERT(shell_dep_doc_file_identity_write(&graph, doc, relative,
                                           sizeof(relative), &id));
  ASSERT(strcmp(relative, "/base/x") == 0);
  pass_count++;
}

TEST(validation_rejects_unresolved_string_and_orphan_arithmetic) {
  shell_dep_graph_t graph;
  static const char *const cases[] = {"[[ -n \"$x\" ]]", "[[ -z \"$x\" ]]",
                                      "[[ \"$x\" == y ]]",
                                      "[[ \"$x\" == a* ]]"};
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    ASSERT(parse(cases[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    shell_dep_cmd_t *cmd = NULL;
    for (uint32_t n = 0; n < graph.node_count; ++n)
      if (graph.nodes[n].type == SHELL_NODE_CMD) {
        cmd = &graph.nodes[n].cmd;
        break;
      }
    ASSERT(cmd && cmd->conditional_unresolved &&
           cmd->conditional_truth == SHELL_CONDITIONAL_UNKNOWN);
    cmd->conditional_truth = SHELL_CONDITIONAL_TRUE;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("[[ \"$x\" || yes ]]; [[ x == x ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("echo x", &graph) == SHELL_DEP_OK);
  graph.status |= SHELL_DEP_STATUS_UNRESOLVED_ARITHMETIC;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("[[ x -eq 1 ]]", &graph) == SHELL_DEP_OK);
  ASSERT(graph.status & SHELL_DEP_STATUS_UNRESOLVED_ARITHMETIC);
  for (uint32_t n = 0; n < graph.node_count; ++n)
    if (graph.nodes[n].type == SHELL_NODE_CMD) {
      graph.nodes[n].cmd.conditional_arithmetic_unresolved = false;
      break;
    }
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("echo $( [[ x -eq 1 ]] )", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_duplicate_flow_and_mismatched_time_negation) {
  shell_dep_graph_t graph;
  static const char *const flow_cases[] = {
      "cat <in", "echo x >out", "echo x >>out", "a | b", "echo $(a)"};
  static const shell_dep_edge_type_t kinds[] = {
      SHELL_EDGE_READ, SHELL_EDGE_WRITE, SHELL_EDGE_APPEND, SHELL_EDGE_PIPE,
      SHELL_EDGE_SUBST};
  for (size_t i = 0; i < sizeof(flow_cases) / sizeof(flow_cases[0]); ++i) {
    ASSERT(parse(flow_cases[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = round4_edge(&graph, kinds[i]);
    ASSERT(edge != UINT32_MAX && graph.edge_count < SHELL_DEP_MAX_EDGES);
    graph.edges[graph.edge_count++] = graph.edges[edge];
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("exec 3>out; echo x >&3; echo y >&3; a 2>&1 |& b; : 3>&- 3>&-",
               &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("time ! a | b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t time_edge = round4_edge(&graph, SHELL_EDGE_TIME);
  ASSERT(time_edge != UINT32_MAX);
  uint32_t target = graph.edges[time_edge].to;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    if (i == target || graph.nodes[i].type != SHELL_NODE_CMD)
      continue;
    shell_dep_cmd_t *cmd = &graph.nodes[i].cmd;
    ASSERT(cmd->pipeline_negation_count == 1);
    cmd->pipeline_negation_count = 0;
    cmd->pipeline_negated = false;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("time ! a | { b; }", &graph) == SHELL_DEP_OK);
  for (uint32_t i = 0; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_GROUP) {
      ASSERT(graph.nodes[i].group.pipeline_negation_count == 1);
      graph.nodes[i].group.pipeline_negation_count = 3;
      ASSERT(!shell_dep_graph_validate(&graph).valid);
      break;
    }
  ASSERT(parse("! time { a; } | b; time c | d", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_non_predicate_env_read_owner) {
  shell_dep_graph_t graph;
  ASSERT(parse("test \"$x\" = y; echo z", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t env_edge = round4_edge(&graph, SHELL_EDGE_ENV);
  uint32_t seq_edge = round4_edge(&graph, SHELL_EDGE_SEQ);
  ASSERT(env_edge != UINT32_MAX && seq_edge != UINT32_MAX);
  ASSERT(graph.edges[env_edge].flags == SHELL_DEP_EDGE_FLAG_ENV_READ);
  graph.edges[env_edge].to = graph.edges[seq_edge].to;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("command test \"$x\" = y; builtin [ \"$y\" ]; [[ z -eq 1 ]]",
               &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_extra_primary_obs_reversed_compare_and_plain_arg) {
  shell_dep_graph_t graph;
  /* Named fd with leading/trailing continuations. */
  static const char *const named_cases[] = {
      "exec {fd}>out; { :; } >&\\\n\"$fd\"",
      "exec {fd}>out; { :; } >&\"$fd\"\\\n",
      "exec {fd}>out; { :; } >&${fd}\\\n",
      "exec {fd}>out; { :; } >&\"${fd}\\\n\"",
      "exec {fd}>out; { :; } >&\"\\\n$fd\"",
  };
  for (size_t i = 0; i < sizeof(named_cases) / sizeof(named_cases[0]); ++i) {
    ASSERT(parse(named_cases[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }

  /* Single conditional primary cannot have multiple observations. */
  ASSERT(parse("[[ -e a ]]", &graph) == SHELL_DEP_OK);
  uint32_t ft = round4_edge(&graph, SHELL_EDGE_FILE_TEST);
  ASSERT(ft != UINT32_MAX && graph.node_count < SHELL_DEP_MAX_NODES &&
         graph.edge_count < SHELL_DEP_MAX_EDGES);
  shell_dep_edge_t copy = graph.edges[ft];
  graph.nodes[graph.node_count] = graph.nodes[copy.to];
  copy.to = graph.node_count++;
  graph.edges[graph.edge_count++] = copy;
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("[[ a -nt b ]]", &graph) == SHELL_DEP_OK);
  uint32_t fc = round4_edge(&graph, SHELL_EDGE_FILE_COMPARE);
  uint32_t fl = round4_edge(&graph, SHELL_EDGE_FILE_LEFT);
  uint32_t fr = round4_edge(&graph, SHELL_EDGE_FILE_RIGHT);
  ASSERT(fc != UINT32_MAX && fl != UINT32_MAX && fr != UINT32_MAX);
  shell_dep_edge_t owner = graph.edges[fc];
  shell_dep_edge_t left = graph.edges[fl];
  shell_dep_edge_t right = graph.edges[fr];
  graph.nodes[graph.node_count] = graph.nodes[owner.to];
  owner.to = graph.node_count++;
  left.from = right.from = owner.to;
  graph.nodes[graph.node_count] = graph.nodes[left.to];
  left.to = graph.node_count++;
  graph.nodes[graph.node_count] = graph.nodes[right.to];
  right.to = graph.node_count++;
  graph.edges[graph.edge_count++] = owner;
  graph.edges[graph.edge_count++] = left;
  graph.edges[graph.edge_count++] = right;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ -e a && -d b ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);

  /* Reversed static FILE_COMPARISON operands are rejected. */
  ASSERT(parse("test a -nt b", &graph) == SHELL_DEP_OK);
  fl = round4_edge(&graph, SHELL_EDGE_FILE_LEFT);
  fr = round4_edge(&graph, SHELL_EDGE_FILE_RIGHT);
  ASSERT(fl != UINT32_MAX && fr != UINT32_MAX);
  uint32_t tmp = graph.edges[fl].to;
  graph.edges[fl].to = graph.edges[fr].to;
  graph.edges[fr].to = tmp;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("test a -ef a", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);

  /* Non-path ARG document spelling is rejected. */
  ASSERT(parse("echo /a plain", &graph) == SHELL_DEP_OK);
  uint32_t arg = round4_edge(&graph, SHELL_EDGE_ARG);
  ASSERT(arg != UINT32_MAX);
  shell_dep_doc_t *doc = &graph.nodes[graph.edges[arg].to].doc;
  shell_dep_cmd_t *cmd = &graph.nodes[graph.edges[arg].from].cmd;
  doc->path = cmd->tokens[2];
  doc->path_len = cmd->token_lens[2];
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("echo 'a/b' ./x", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(arithmetic_frame_continuations) {
  shell_dep_graph_t graph;
  static const char *const cases[] = {"((1+2))", "(\\\n(1+2))"};
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    ASSERT(parse(cases[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    ASSERT(graph.node_count == 1 && graph.nodes[0].type == SHELL_NODE_CMD);
    ASSERT(graph.nodes[0].cmd.kind == SHELL_COMMAND_ARITHMETIC);
    ASSERT(graph.nodes[0].cmd.arithmetic_truth == SHELL_ARITHMETIC_NONZERO);
    ASSERT(graph.nodes[0].cmd.arithmetic_expression_length == 3);
    ASSERT(memcmp(graph.nodes[0].cmd.arithmetic_expression, "1+2", 3) == 0);
  }
  static const char *const subshells[] = {"((:)\\\n)", "(\\\n(:)\\\n\\\n)"};
  for (size_t i = 0; i < sizeof(subshells) / sizeof(subshells[0]); ++i) {
    ASSERT(parse(subshells[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    ASSERT(count_type(&graph, SHELL_NODE_GROUP) == 2);
    int command = find_first_cmd(&graph);
    ASSERT(command >= 0);
    ASSERT(graph.nodes[command].cmd.kind == SHELL_COMMAND_SIMPLE);
    ASSERT(graph.nodes[command].cmd.token_count == 1 &&
           graph.nodes[command].cmd.token_lens[0] == 1 &&
           graph.nodes[command].cmd.tokens[0][0] == ':');
  }
  ASSERT(parse("((a) 3>&1)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(graph.node_count > 1);
  pass_count++;
}

TEST(normalized_file_identity_output_capacity) {
  shell_dep_graph_t graph;
  static const struct {
    const char *source, *word, *expected;
    bool directory;
  } cases[] = {
      {"cat </a//./b/.", "/a//./b/.", "/a/b", true},
      {"cat <././x//", "././x//", "/base/x", true},
      {"cat <'/a//../b'", "'/a//../b'", "/a/../b", false},
      {"cat <///./", "///./", "/", true},
      {"cat <$'/a//b'", "$'/a//b'", "/a/b", false},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    ASSERT(shell_dep_graph_parse(cases[i].source, strlen(cases[i].source),
                                 "/base", NULL, &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    const shell_dep_doc_t *doc = NULL;
    for (uint32_t n = 0; n < graph.node_count; ++n)
      if (graph.nodes[n].type == SHELL_NODE_DOC &&
          graph.nodes[n].doc.kind == SHELL_DOC_FILE &&
          graph.nodes[n].doc.path_len == strlen(cases[i].word) &&
          memcmp(graph.nodes[n].doc.path, cases[i].word,
                 graph.nodes[n].doc.path_len) == 0)
        doc = &graph.nodes[n].doc;
    ASSERT(doc != NULL);
    shell_dep_file_identity_t facts = {0};
    char buf[64];
    size_t length = strlen(cases[i].expected);
    memset(buf, '!', sizeof(buf));
    ASSERT(shell_dep_doc_file_identity_write(&graph, doc, buf, length + 1,
                                             &facts));
    ASSERT(strcmp(buf, cases[i].expected) == 0 && facts.length == length &&
           facts.absolute && facts.requires_directory == cases[i].directory &&
           buf[length + 1] == '!');
    memset(buf, '!', sizeof(buf));
    ASSERT(
        !shell_dep_doc_file_identity_write(&graph, doc, buf, length, &facts));
    ASSERT(!facts.length && !facts.absolute && !facts.requires_directory);
    for (size_t j = 0; j < sizeof(buf); ++j)
      ASSERT(buf[j] == '!');
  }

  ASSERT(shell_dep_graph_parse("cat </a", 7, "/base", NULL, &graph) ==
         SHELL_DEP_OK);
  shell_dep_doc_t resolved = {0};
  for (uint32_t n = 0; n < graph.node_count; ++n)
    if (graph.nodes[n].type == SHELL_NODE_DOC &&
        graph.nodes[n].doc.kind == SHELL_DOC_FILE)
      resolved = graph.nodes[n].doc;
  resolved.flags |= SHELL_DEP_DOC_FLAG_RESOLVED_PATH;
  resolved.value = "/a//./b/.";
  resolved.value_len = strlen(resolved.value);
  shell_dep_file_identity_t facts = {0};
  char buf[8];
  memset(buf, '!', sizeof(buf));
  ASSERT(shell_dep_doc_file_identity_write(&graph, &resolved, buf, 5, &facts));
  ASSERT(strcmp(buf, "/a/b") == 0 && facts.length == 4 &&
         facts.requires_directory && buf[5] == '!');
  pass_count++;
}

TEST(validation_rejects_structural_ancestry_cycles_and_process_self) {
  shell_dep_graph_t graph;
  /* Timing report ancestry cycle. */
  ASSERT(parse("echo $(exec 2>&1; time : >&- 2>&-)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t capture = round4_edge(&graph, SHELL_EDGE_SUBST);
  uint32_t timed = round4_edge(&graph, SHELL_EDGE_TIME);
  ASSERT(capture != UINT32_MAX && timed != UINT32_MAX);
  ASSERT(graph.edges[capture].from == graph.edges[timed].from);
  graph.edges[capture].to = graph.edges[timed].to;
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  /* Group containment ancestry cycle. */
  ASSERT(parse("echo $({ a; })", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t s = round4_edge(&graph, SHELL_EDGE_SUBST);
  uint32_t g = round4_edge(&graph, SHELL_EDGE_GROUP);
  ASSERT(s != UINT32_MAX && g != UINT32_MAX);
  ASSERT(graph.edges[s].from == graph.edges[g].from);
  graph.edges[s].to = graph.edges[g].to;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("{ echo $(a); }", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);

  /* Unflagged process-substitution self-edge without target_fd. */
  ASSERT(parse("echo <(a)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  s = round4_edge(&graph, SHELL_EDGE_SUBST);
  ASSERT(s != UINT32_MAX && graph.edges[s].flags == 0 &&
         graph.edges[s].target_fd == SHELL_DEP_FD_NONE);
  graph.edges[s].to = graph.edges[s].from;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat < <(a)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("exec 3< <(a); cat <&3", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(brace_redirect_and_capture_multiplicity) {
  shell_dep_graph_t graph;
  /* Braces inside process substitutions and ANSI-C quotes are opaque. */
  ASSERT(parse("cat >prefix<(echo {a,b})suffix", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat >x>(echo {a,b})", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("{ :; } >prefix<(echo {a,b})suffix", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat >prefix<(echo a){b,c}", &graph) == SHELL_DEP_EUNMODELED);
  ASSERT(parse("cat >x$(echo {a,b})", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);

  static const char ansi_word[] = "$'a\\'{b,c}'";
  static const char ansi_src[] = "cat >$'a\\'{b,c}'";
  ASSERT(shell_dep_graph_parse(ansi_src, sizeof(ansi_src) - 1, "/base", NULL,
                               &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  bool found = false;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    const shell_dep_node_t *n = &graph.nodes[i];
    if (n->type == SHELL_NODE_DOC && n->doc.kind == SHELL_DOC_FILE &&
        n->doc.path_len == sizeof(ansi_word) - 1 &&
        memcmp(n->doc.path, ansi_word, n->doc.path_len) == 0) {
      char identity[32];
      shell_dep_file_identity_t facts;
      ASSERT(shell_dep_doc_file_identity_write(&graph, &n->doc, identity,
                                               sizeof(identity), &facts));
      ASSERT(strcmp(identity, "/base/a'{b,c}") == 0);
      found = true;
    }
  }
  ASSERT(found);
  ASSERT(parse("cat >$'a\\'b'{c,d}", &graph) == SHELL_DEP_EUNMODELED);
  ASSERT(parse("cat >$'a{b,c}'", &graph) == SHELL_DEP_OK);

  /* Singleton sequences remain dynamic; multi-element sequences fail. */
  static const char *const single[] = {
      "cat >{1..1}",       "cat >{01..01}",   "cat >{a..a}",  "cat >{1..3..9}",
      "cat >{-2..-3..-9}", "cat >{z..a..99}", "cat >{{2..2}}"};
  for (size_t i = 0; i < sizeof(single) / sizeof(single[0]); ++i) {
    ASSERT(parse(single[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    bool dynamic_file = false;
    for (uint32_t j = 0; j < graph.node_count; ++j) {
      const shell_dep_node_t *n = &graph.nodes[j];
      if (n->type == SHELL_NODE_DOC && n->doc.kind == SHELL_DOC_FILE) {
        ASSERT(n->doc.flags & SHELL_DEP_DOC_FLAG_DYNAMIC_NAME);
        ASSERT(!(n->doc.flags & SHELL_DEP_DOC_FLAG_EXPANSION_FAILED));
        dynamic_file = true;
      }
    }
    ASSERT(dynamic_file);
  }
  static const char *const multiple[] = {
      "cat >{1..3}", "cat >{-2..2..-4}", "cat >{3..1..0}",  "cat >{a..z..25}",
      "cat >{a,a}",  "cat >{{1..2}}",    "cat >{1..1}{a,b}"};
  for (size_t i = 0; i < sizeof(multiple) / sizeof(multiple[0]); ++i)
    ASSERT(parse(multiple[i], &graph) == SHELL_DEP_EUNMODELED);

  /* File-command substitution braces with non-eliding vs eliding alternatives.
   */
  ASSERT(parse("echo $(<{a,b})", &graph) == SHELL_DEP_EUNMODELED);
  ASSERT(parse("echo $(<{1..3})", &graph) == SHELL_DEP_EUNMODELED);
  ASSERT(parse("echo $(<{1..1})", &graph) == SHELL_DEP_OK);
  ASSERT(parse("echo $(<'{a,b}')", &graph) == SHELL_DEP_OK);
  ASSERT(parse("echo $(<{a,})", &graph) == SHELL_DEP_OK);
  ASSERT(parse("echo $(<{a,$unset})", &graph) == SHELL_DEP_OK);
  ASSERT(parse("echo $(<{a,\\\n})", &graph) == SHELL_DEP_OK);
  ASSERT(parse("false && echo $(<{a,b})", &graph) == SHELL_DEP_OK);
  pass_count++;
}

TEST(validation_rejects_invalid_process_word_collector) {
  shell_dep_graph_t graph;
  /* Setup-only process word collector without WRITE producer. */
  ASSERT(parse("echo <(a; b); :", &graph) == SHELL_DEP_OK);
  uint32_t word_idx = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; ++i) {
    shell_dep_edge_t *e = &graph.edges[i];
    if (e->type == SHELL_EDGE_SUBST && e->flags == SHELL_DEP_EDGE_FLAG_NONE &&
        e->target_fd == SHELL_DEP_FD_NONE &&
        graph.nodes[e->from].type == SHELL_NODE_ENDPOINT)
      word_idx = i;
  }
  ASSERT(word_idx != UINT32_MAX);
  uint32_t collector = graph.edges[word_idx].from;
  unsigned changed = 0;
  for (uint32_t i = 0; i < graph.edge_count; ++i)
    if (graph.edges[i].type == SHELL_EDGE_WRITE &&
        graph.edges[i].to == collector) {
      graph.edges[i].type = SHELL_EDGE_FD_OPEN;
      changed++;
    }
  ASSERT(changed == 2 && !shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("echo <(a >&-)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat < <(a >&-)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);

  /* Multiple consumers on one process word collector. */
  ASSERT(parse("echo <(a; b); :", &graph) == SHELL_DEP_OK);
  word_idx = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; ++i) {
    shell_dep_edge_t *e = &graph.edges[i];
    if (e->type == SHELL_EDGE_SUBST && e->flags == SHELL_DEP_EDGE_FLAG_NONE &&
        e->target_fd == SHELL_DEP_FD_NONE &&
        graph.nodes[e->from].type == SHELL_NODE_ENDPOINT)
      word_idx = i;
  }
  ASSERT(word_idx != UINT32_MAX);
  shell_dep_edge_t copy = graph.edges[word_idx];
  bool found = false;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    const shell_dep_node_t *n = &graph.nodes[i];
    if (n->type == SHELL_NODE_CMD && n->cmd.token_count == 1 &&
        n->cmd.token_lens[0] == 1 && n->cmd.tokens[0][0] == ':') {
      copy.to = i;
      found = true;
    }
  }
  ASSERT(found && graph.edge_count < SHELL_DEP_MAX_EDGES);
  graph.edges[graph.edge_count++] = copy;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("echo <(a; b) <(c; d)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat < <(a; b) 3<&0", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);

  /* Producer cannot also own the process word supplied by its collector. */
  ASSERT(parse("echo <(a; b); :", &graph) == SHELL_DEP_OK);
  word_idx = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; ++i) {
    shell_dep_edge_t *e = &graph.edges[i];
    if (e->type == SHELL_EDGE_SUBST && e->flags == SHELL_DEP_EDGE_FLAG_NONE &&
        e->target_fd == SHELL_DEP_FD_NONE &&
        graph.nodes[e->from].type == SHELL_NODE_ENDPOINT)
      word_idx = i;
  }
  ASSERT(word_idx != UINT32_MAX);
  found = false;
  for (uint32_t i = 0; i < graph.edge_count; ++i) {
    if (graph.edges[i].type == SHELL_EDGE_WRITE &&
        graph.edges[i].to == graph.edges[word_idx].from) {
      graph.edges[word_idx].to = graph.edges[i].from;
      found = true;
      break;
    }
  }
  ASSERT(found && !shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("echo <(a; echo <(b; c))", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(merged_descriptor_routes_are_unique) {
  static const char *const sources[] = {"{ exec 2>&1 3>f; a 4>&2; } &>out",
                                        "{ time exec 2>&1 3>f; } &>out"};
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(!(graph.status & SHELL_DEP_STATUS_TRUNCATED));
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_duplicate_logical_named_route) {
  static const char source[] =
      "exec {fd}<> <(cat); read -u \"$fd\" x; echo f\\\nd";
  shell_dep_graph_t graph;
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t subst = round4_edge(&graph, SHELL_EDGE_SUBST);
  ASSERT(subst != UINT32_MAX && graph.edge_count < SHELL_DEP_MAX_EDGES);
  shell_dep_edge_t copy = graph.edges[subst];
  ASSERT(copy.target_fd == SHELL_DEP_FD_NAMED);
  copy.target_fd_name = strstr(source, "f\\\nd");
  copy.target_fd_name_len = 4;
  ASSERT(copy.target_fd_name != NULL);
  graph.edges[graph.edge_count++] = copy;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_expression_pipe_and_subst_bytes) {
  static const char *const sources[] = {"a; ((1))", "a; [[ x ]]", "((1)); a",
                                        "[[ x ]]; a"};
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    for (unsigned pipe = 0; pipe < 2; pipe++) {
      ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
      ASSERT(shell_dep_graph_validate(&graph).valid);
      uint32_t seq = round4_edge(&graph, SHELL_EDGE_SEQ);
      ASSERT(seq != UINT32_MAX && graph.edge_count < SHELL_DEP_MAX_EDGES);
      shell_dep_edge_t edge = graph.edges[seq];
      edge.type = pipe ? SHELL_EDGE_PIPE : SHELL_EDGE_SUBST;
      edge.source_fd = 1;
      edge.target_fd = 0;
      graph.edges[graph.edge_count++] = edge;
      ASSERT(!shell_dep_graph_validate(&graph).valid);
    }
  }
  pass_count++;
}

TEST(validation_rejects_unproven_arithmetic_truth) {
  static const char *const sources[] = {"((1/0))",
                                        "((9223372036854775807 + 1))"};
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int owner = find_first_cmd(&graph);
    ASSERT(owner >= 0 &&
           graph.nodes[owner].cmd.arithmetic_truth == SHELL_ARITHMETIC_UNKNOWN);
    graph.nodes[owner].cmd.arithmetic_truth = SHELL_ARITHMETIC_NONZERO;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    graph.nodes[owner].cmd.arithmetic_truth = SHELL_ARITHMETIC_ZERO;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_truncated_known_nonpredicate_observer) {
  static const char *const sources[] = {"test -e a; cat", "test a -nt b; cat",
                                        "test \"$x\" = y; cat"};
  const shell_dep_edge_type_t types[] = {
      SHELL_EDGE_FILE_TEST, SHELL_EDGE_FILE_COMPARE, SHELL_EDGE_ENV};
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    int cat = find_cmd_tokens(&graph, "cat", NULL);
    uint32_t edge = round4_edge(&graph, types[i]);
    ASSERT(cat >= 0 && edge != UINT32_MAX);
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(shell_dep_graph_validate(&graph).valid);
    if (types[i] == SHELL_EDGE_ENV)
      graph.edges[edge].to = cat;
    else
      graph.edges[edge].from = cat;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_unknown_complete_cwd_owner) {
  shell_dep_graph_t graph;
  ASSERT(parse("cd /tmp; \"$cmd\"", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t cwd = round4_edge(&graph, SHELL_EDGE_CWD);
  uint32_t seq = round4_edge(&graph, SHELL_EDGE_SEQ);
  ASSERT(cwd != UINT32_MAX && seq != UINT32_MAX);
  uint32_t owner = graph.edges[seq].to;
  ASSERT(!graph.nodes[owner].cmd.effective_command_known);
  graph.edges[cwd].from = graph.edges[cwd].to = owner;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_duplicate_unresolved_argument_occurrence) {
  shell_dep_graph_t graph;
  ASSERT(parse("echo ./$X", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t arg = round4_edge(&graph, SHELL_EDGE_ARG);
  ASSERT(arg != UINT32_MAX && graph.node_count < SHELL_DEP_MAX_NODES &&
         graph.edge_count < SHELL_DEP_MAX_EDGES);
  shell_dep_edge_t copy = graph.edges[arg];
  graph.nodes[graph.node_count] = graph.nodes[copy.to];
  copy.to = graph.node_count++;
  graph.edges[graph.edge_count++] = copy;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("echo ./$X ./$X", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(redirect_brace_elision) {
  shell_dep_graph_t graph;
  /* Redirect braces with empty or dynamic alternatives stay dynamic. */
  static const char *const eliding[] = {"cat >{a,}", "cat >{a,$unset}",
                                        "cat >{a,\\\n}"};
  for (size_t i = 0; i < sizeof(eliding) / sizeof(eliding[0]); ++i) {
    ASSERT(parse(eliding[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    bool found = false;
    for (uint32_t n = 0; n < graph.node_count; ++n) {
      if (graph.nodes[n].type != SHELL_NODE_DOC ||
          graph.nodes[n].doc.kind != SHELL_DOC_FILE)
        continue;
      ASSERT(graph.nodes[n].doc.flags & SHELL_DEP_DOC_FLAG_DYNAMIC_NAME);
      ASSERT(!(graph.nodes[n].doc.flags & SHELL_DEP_DOC_FLAG_EXPANSION_FAILED));
      found = true;
    }
    ASSERT(found);
  }
  ASSERT(parse("cat >{a,b}", &graph) == SHELL_DEP_EUNMODELED);
  ASSERT(parse("cat >{a,''}", &graph) == SHELL_DEP_EUNMODELED);
  pass_count++;
}

TEST(validation_rejects_process_word_cycles) {
  shell_dep_graph_t graph;
  /* Descriptor-free process words participate in expansion ancestry cycles. */
  ASSERT(parse("echo <({ a; })", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t echo_cmd = UINT32_MAX, a_cmd = UINT32_MAX;
  for (uint32_t i = 0; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_CMD &&
        graph.nodes[i].cmd.token_count) {
      if (graph.nodes[i].cmd.token_lens[0] == 4 &&
          memcmp(graph.nodes[i].cmd.tokens[0], "echo", 4) == 0)
        echo_cmd = i;
      else if (graph.nodes[i].cmd.token_lens[0] == 1 &&
               graph.nodes[i].cmd.tokens[0][0] == 'a')
        a_cmd = i;
    }
  ASSERT(echo_cmd != UINT32_MAX && a_cmd != UINT32_MAX);
  uint32_t subst = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; ++i)
    if (graph.edges[i].type == SHELL_EDGE_SUBST &&
        graph.edges[i].to == echo_cmd)
      subst = i;
  ASSERT(subst != UINT32_MAX &&
         graph.nodes[graph.edges[subst].from].type == SHELL_NODE_GROUP);
  graph.edges[subst].to = a_cmd;
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("echo <(a <(b))", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t b_cmd = UINT32_MAX;
  echo_cmd = a_cmd = UINT32_MAX;
  for (uint32_t i = 0; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_CMD &&
        graph.nodes[i].cmd.token_count) {
      if (graph.nodes[i].cmd.token_lens[0] == 4 &&
          memcmp(graph.nodes[i].cmd.tokens[0], "echo", 4) == 0)
        echo_cmd = i;
      else if (graph.nodes[i].cmd.token_lens[0] == 1 &&
               graph.nodes[i].cmd.tokens[0][0] == 'a')
        a_cmd = i;
      else if (graph.nodes[i].cmd.token_lens[0] == 1 &&
               graph.nodes[i].cmd.tokens[0][0] == 'b')
        b_cmd = i;
    }
  ASSERT(echo_cmd != UINT32_MAX && a_cmd != UINT32_MAX && b_cmd != UINT32_MAX);
  subst = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; ++i)
    if (graph.edges[i].type == SHELL_EDGE_SUBST &&
        graph.edges[i].from == a_cmd && graph.edges[i].to == echo_cmd)
      subst = i;
  ASSERT(subst != UINT32_MAX);
  graph.edges[subst].to = b_cmd;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_invalid_pipe_scope_negation_and_conflicts) {
  shell_dep_graph_t graph;
  /* Pipe endpoint pair must share containment scope. */
  ASSERT(parse("a | { b; }", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t a_cmd = UINT32_MAX, b_cmd = UINT32_MAX;
  for (uint32_t i = 0; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_CMD &&
        graph.nodes[i].cmd.token_count) {
      if (graph.nodes[i].cmd.tokens[0][0] == 'a')
        a_cmd = i;
      else if (graph.nodes[i].cmd.tokens[0][0] == 'b')
        b_cmd = i;
    }
  ASSERT(a_cmd != UINT32_MAX && b_cmd != UINT32_MAX);
  graph.nodes[a_cmd].cmd.pipe_stdout_target = b_cmd;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("{ a | b; } | c", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("a | { ! b | c; }", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);

  /* Pipe endpoint pair must share pipeline_negation_count. */
  ASSERT(parse("! a | b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  b_cmd = UINT32_MAX;
  for (uint32_t i = 0; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_CMD &&
        graph.nodes[i].cmd.token_count &&
        graph.nodes[i].cmd.tokens[0][0] == 'b')
      b_cmd = i;
  ASSERT(b_cmd != UINT32_MAX &&
         graph.nodes[b_cmd].cmd.pipeline_negation_count == 1);
  graph.nodes[b_cmd].cmd.pipeline_negation_count = 0;
  graph.nodes[b_cmd].cmd.pipeline_negated = false;
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  /* Definite pipe binding conflicts with non-pipe byte route on fd 0/1. */
  ASSERT(parse("a | b; cat <f", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  b_cmd = UINT32_MAX;
  for (uint32_t i = 0; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_CMD &&
        graph.nodes[i].cmd.token_count &&
        graph.nodes[i].cmd.tokens[0][0] == 'b')
      b_cmd = i;
  uint32_t rd = round4_edge(&graph, SHELL_EDGE_READ);
  ASSERT(b_cmd != UINT32_MAX && rd != UINT32_MAX &&
         graph.edges[rd].target_fd == 0);
  graph.edges[rd].to = b_cmd;
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("a | b; echo x >f", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  a_cmd = UINT32_MAX;
  for (uint32_t i = 0; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_CMD &&
        graph.nodes[i].cmd.token_count &&
        graph.nodes[i].cmd.tokens[0][0] == 'a')
      a_cmd = i;
  uint32_t wr = round4_edge(&graph, SHELL_EDGE_WRITE);
  ASSERT(a_cmd != UINT32_MAX && wr != UINT32_MAX &&
         graph.edges[wr].source_fd == 1);
  graph.edges[wr].from = a_cmd;
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("a | b <f", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("a >f | b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("a | b 3<&0 <f", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("{ exec 3< <(a >&-); } 3<>rw", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("{ exec 3<in; } 3<>rw", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(imported_descriptor_routes_are_unique) {
  static const char *const sources[] = {
      "{ exec {fd}>f 2>&1; cat > >(a) 1>&2; } &>f",
      "{ exec {fd}>f 2>&1; cat > >(time a) 1>&2; } &>f"};
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(!(graph.status & SHELL_DEP_STATUS_TRUNCATED));
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_unobserved_literal_filesystem_truth) {
  static const char *const sources[] = {
      "false && [[ -e a ]]", "false && [[ a -ef b ]]", "false && [[ a -nt b ]]",
      "false && [[ a -ot b ]]"};
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = round4_edge(&graph, SHELL_EDGE_AND);
    ASSERT(edge != UINT32_MAX);
    shell_dep_cmd_t *cmd = &graph.nodes[graph.edges[edge].to].cmd;
    ASSERT(cmd->conditional_truth == SHELL_CONDITIONAL_UNKNOWN);
    cmd->conditional_truth = SHELL_CONDITIONAL_TRUE;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    cmd->conditional_truth = SHELL_CONDITIONAL_FALSE;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

/* Add one otherwise well-formed shell-word dependency. Source spans remain
 * borrowed from the original parser input. */
static void round3_add_word_flow(shell_dep_graph_t *graph, uint32_t from,
                                 uint32_t to) {
  ASSERT(graph->edge_count < SHELL_DEP_MAX_EDGES);
  graph->edges[graph->edge_count++] =
      (shell_dep_edge_t){.from = from,
                         .to = to,
                         .type = SHELL_EDGE_SUBST,
                         .dir = SHELL_DIR_FORWARD,
                         .source_fd = 1,
                         .target_fd = SHELL_DEP_FD_NONE,
                         .flags = SHELL_DEP_EDGE_FLAG_SUBST_SHELL_WORD};
}

TEST(validation_rejects_static_conditional_expansion_consumer) {
  shell_dep_graph_t graph;
  ASSERT(parse("a; [[ x ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t seq = round4_edge(&graph, SHELL_EDGE_SEQ);
  ASSERT(seq != UINT32_MAX);
  round3_add_word_flow(&graph, graph.edges[seq].from, graph.edges[seq].to);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ \"$(a)\" == x ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_static_heredoc_expansion_consumer) {
  shell_dep_graph_t graph;
  ASSERT(parse("a; cat <<EOF\nplain\nEOF\n", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t doc = UINT32_MAX;
  for (uint32_t i = 0; i < graph.node_count; i++)
    if (graph.nodes[i].type == SHELL_NODE_DOC &&
        graph.nodes[i].doc.kind == SHELL_DOC_HEREDOC)
      doc = i;
  int owner = find_first_cmd(&graph);
  ASSERT(doc != UINT32_MAX && owner >= 0);
  round3_add_word_flow(&graph, (uint32_t)owner, doc);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat <<EOF\n'$(a)'\nEOF\n", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("a; cat <<EOF\n\\$(a)\nEOF\n", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  doc = UINT32_MAX;
  for (uint32_t i = 0; i < graph.node_count; i++)
    if (graph.nodes[i].type == SHELL_NODE_DOC &&
        graph.nodes[i].doc.kind == SHELL_DOC_HEREDOC)
      doc = i;
  owner = find_first_cmd(&graph);
  ASSERT(doc != UINT32_MAX && owner >= 0);
  round3_add_word_flow(&graph, (uint32_t)owner, doc);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_unestablished_exec_target) {
  static const char *const sources[] = {"\"$X\" echo", "command -v echo"};
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int owner = find_first_cmd(&graph);
    ASSERT(owner >= 0);
    shell_dep_cmd_t *cmd = &graph.nodes[owner].cmd;
    ASSERT(!cmd->effective_command_known && cmd->token_count >= 2);
    cmd->effective_command_known = true;
    cmd->effective_command_token = cmd->token_count - 1;
    cmd->effective_command_wrapper = SHELL_DEP_COMMAND_EXEC;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("builtin bash", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int owner = find_first_cmd(&graph);
  ASSERT(owner >= 0 && !graph.nodes[owner].cmd.effective_command_known);
  graph.nodes[owner].cmd.effective_command_known = true;
  graph.nodes[owner].cmd.effective_command_token = 1;
  graph.nodes[owner].cmd.effective_command_wrapper = SHELL_DEP_COMMAND_BUILTIN;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_resolved_nonpath_argument) {
  shell_dep_graph_t graph;
  ASSERT(parse("echo ./$X", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t arg = round4_edge(&graph, SHELL_EDGE_ARG);
  ASSERT(arg != UINT32_MAX);
  shell_dep_doc_t *doc = &graph.nodes[graph.edges[arg].to].doc;
  doc->flags &= ~SHELL_DEP_DOC_FLAG_DYNAMIC_NAME;
  doc->flags |= SHELL_DEP_DOC_FLAG_RESOLVED_PATH;
  doc->value = "./path";
  doc->value_len = 6;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  doc->value = "plain";
  doc->value_len = 5;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_unknown_complete_predicate_owner) {
  static const char *const sources[] = {
      "test -e a; \"$X\"", "test a -nt b; \"$X\"", "test \"$x\" = y; \"$X\""};
  const shell_dep_edge_type_t types[] = {
      SHELL_EDGE_FILE_TEST, SHELL_EDGE_FILE_COMPARE, SHELL_EDGE_ENV};
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t seq = round4_edge(&graph, SHELL_EDGE_SEQ);
    uint32_t obs = round4_edge(&graph, types[i]);
    ASSERT(seq != UINT32_MAX && obs != UINT32_MAX);
    uint32_t owner = graph.edges[seq].to;
    ASSERT(!graph.nodes[owner].cmd.effective_command_known);
    if (types[i] == SHELL_EDGE_ENV)
      graph.edges[obs].to = owner;
    else
      graph.edges[obs].from = owner;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_outside_timed_pipeline) {
  shell_dep_graph_t graph;
  ASSERT(parse("a; time b | c; d", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int measured = find_nth_cmd(&graph, 1);
  int outside = find_nth_cmd(&graph, 3);
  ASSERT(measured >= 0 && outside >= 0);
  ASSERT(graph.nodes[measured].cmd.pipeline_time_id != 0);
  graph.nodes[outside].cmd.pipeline_time_id =
      graph.nodes[measured].cmd.pipeline_time_id;
  graph.nodes[outside].cmd.pipeline_time_mode =
      graph.nodes[measured].cmd.pipeline_time_mode;
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("time a | { b; }; { c; }", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t timed_group = UINT32_MAX, untimed_group = UINT32_MAX;
  for (uint32_t i = 0; i < graph.node_count; i++) {
    if (graph.nodes[i].type != SHELL_NODE_GROUP)
      continue;
    if (graph.nodes[i].group.pipeline_time_id)
      timed_group = i;
    else
      untimed_group = i;
  }
  ASSERT(timed_group != UINT32_MAX && untimed_group != UINT32_MAX);
  graph.nodes[untimed_group].group.pipeline_time_id =
      graph.nodes[timed_group].group.pipeline_time_id;
  graph.nodes[untimed_group].group.pipeline_time_mode =
      graph.nodes[timed_group].group.pipeline_time_mode;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_truncated_contradictory_group_ancestry) {
  shell_dep_graph_t graph;
  ASSERT(parse("{ a; }", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int owner = find_first_cmd(&graph);
  ASSERT(owner >= 0 && graph.nodes[owner].cmd.group_depth == 1);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  graph.nodes[owner].cmd.group_depth = 0;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.nodes[owner].cmd.group_depth = 1;
  graph.nodes[owner].cmd.group_kinds = 0;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_renamed_literal_test_path) {
  shell_dep_graph_t graph;
  const char *sources[] = {"test -e a", "test a -nt b"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int file = find_file_doc(&graph, "a");
    ASSERT(file >= 0);
    graph.nodes[file].doc.flags |= SHELL_DEP_DOC_FLAG_RESOLVED_PATH;
    graph.nodes[file].doc.value = "a";
    graph.nodes[file].doc.value_len = 1;
    ASSERT(shell_dep_graph_validate(&graph).valid);
    graph.nodes[file].doc.value = "z";
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_incorrect_terminal_truth) {
  shell_dep_graph_t graph;
  const char *sources[] = {"[[ -t bad ]]", "[[ ! -t bad ]]"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int owner = find_first_cmd(&graph);
    ASSERT(owner >= 0);
    shell_dep_cmd_t *cmd = &graph.nodes[owner].cmd;
    ASSERT(cmd->conditional_truth != SHELL_CONDITIONAL_UNKNOWN);
    cmd->conditional_truth = cmd->conditional_truth == SHELL_CONDITIONAL_TRUE
                                 ? SHELL_CONDITIONAL_FALSE
                                 : SHELL_CONDITIONAL_TRUE;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("[[ -t 0 ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int owner = find_first_cmd(&graph);
  ASSERT(owner >= 0);
  ASSERT(graph.nodes[owner].cmd.conditional_truth == SHELL_CONDITIONAL_UNKNOWN);
  pass_count++;
}

TEST(validation_rejects_unproven_numeric_comparison) {
  shell_dep_graph_t graph;
  const char *sources[] = {"[[ 1/0 -eq 1 ]]",
                           "[[ 9223372036854775807+1 -eq 0 ]]"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int owner = find_first_cmd(&graph);
    ASSERT(owner >= 0);
    ASSERT(graph.nodes[owner].cmd.conditional_truth ==
           SHELL_CONDITIONAL_UNKNOWN);
    graph.nodes[owner].cmd.conditional_truth = SHELL_CONDITIONAL_TRUE;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    graph.nodes[owner].cmd.conditional_truth = SHELL_CONDITIONAL_FALSE;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_nonnumeric_conditional_env_read) {
  shell_dep_graph_t graph;
  ASSERT(parse("[[ x ]]; [[ x -eq 1 ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_ENV);
  int target = find_first_cmd(&graph);
  ASSERT(edge != UINT32_MAX && target >= 0);
  ASSERT(graph.edges[edge].flags == SHELL_DEP_EDGE_FLAG_ENV_READ);
  graph.edges[edge].to = (uint32_t)target;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ -t \"$X\" ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(round4_edge(&graph, SHELL_EDGE_ENV) != UINT32_MAX);
  pass_count++;
}

TEST(validation_rejects_static_process_word_consumer) {
  shell_dep_graph_t graph;
  ASSERT(parse("a; b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t seq = round4_edge(&graph, SHELL_EDGE_SEQ);
  ASSERT(seq != UINT32_MAX);
  round3_add_word_flow(&graph, graph.edges[seq].from, graph.edges[seq].to);
  graph.edges[graph.edge_count - 1].flags = 0;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("echo <(a)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(truncated_expression_process_redirects_are_setup) {
  static const char *const sources[] = {
      "((1)) < <(a); b",
      "[[ x ]] 3< <(a); b",
      "((1)) > >(a); b",
      "[[ x ]] <> <(a); b",
  };
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
    limits.max_nodes = 2;
    shell_dep_graph_t graph = {0};
    ASSERT(shell_dep_graph_parse(sources[i], strlen(sources[i]), ".", &limits,
                                 &graph) == SHELL_DEP_ETRUNC);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_hidden_static_command_target) {
  static const char *const sources[] = {"echo x", "command echo x",
                                        "builtin echo x", "exec echo x"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    shell_dep_graph_t graph;
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    shell_dep_cmd_t *cmd = &graph.nodes[find_first_cmd(&graph)].cmd;
    ASSERT(cmd->effective_command_known);
    cmd->effective_command_known = false;
    cmd->effective_command_token = 0;
    cmd->effective_command_wrapper = SHELL_DEP_COMMAND_DIRECT;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_unproven_stdin_code_absence) {
  static const char *const sources[] = {"sh", "command /bin/dash", "exec zsh"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    shell_dep_graph_t graph;
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    shell_dep_cmd_t *cmd = &graph.nodes[find_first_cmd(&graph)].cmd;
    ASSERT(cmd->stdin_code == SHELL_DEP_STDIN_CODE_UNKNOWN);
    cmd->stdin_code = SHELL_DEP_STDIN_CODE_NONE;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_reversed_dynamic_comparison_operands) {
  shell_dep_graph_t graph;
  ASSERT(parse("test \"$left\" -nt \"$right\"", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t left = round4_edge(&graph, SHELL_EDGE_FILE_LEFT);
  uint32_t right = round4_edge(&graph, SHELL_EDGE_FILE_RIGHT);
  ASSERT(left != UINT32_MAX && right != UINT32_MAX);
  uint32_t node = graph.edges[left].to;
  graph.edges[left].to = graph.edges[right].to;
  graph.edges[right].to = node;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_foreign_test_operand_span) {
  static const char *const sources[] = {"test -e a; echo z",
                                        "test a -nt b; echo z"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    shell_dep_graph_t graph;
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge =
        round4_edge(&graph, i ? SHELL_EDGE_FILE_RIGHT : SHELL_EDGE_FILE_TEST);
    ASSERT(edge != UINT32_MAX);
    shell_dep_doc_t *doc = &graph.nodes[graph.edges[edge].to].doc;
    doc->path = strrchr(sources[i], 'z');
    doc->path_len = 1;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_transient_operand_documents) {
  static const char *const sources[] = {"echo ./x", "test -e a",
                                        "test a -nt b"};
  static const shell_dep_edge_type_t types[] = {
      SHELL_EDGE_ARG, SHELL_EDGE_FILE_TEST, SHELL_EDGE_FILE_LEFT};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    shell_dep_graph_t graph;
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = round4_edge(&graph, types[i]);
    ASSERT(edge != UINT32_MAX);
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    graph.nodes[graph.edges[edge].to].doc.flags |= SHELL_DEP_DOC_FLAG_TRANSIENT;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_false_dynamic_ordinary_path) {
  static const char *const sources[] = {"cat <in", "echo ./out", "echo $(<in)"};
  static const shell_dep_edge_type_t types[] = {SHELL_EDGE_READ, SHELL_EDGE_ARG,
                                                SHELL_EDGE_SUBST};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    shell_dep_graph_t graph;
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = UINT32_MAX;
    uint32_t node = UINT32_MAX;
    for (uint32_t j = 0; j < graph.edge_count; ++j) {
      uint32_t operand = i == 1 ? graph.edges[j].to : graph.edges[j].from;
      if (graph.edges[j].type == types[i] &&
          graph.nodes[operand].type == SHELL_NODE_DOC) {
        edge = j;
        node = operand;
        break;
      }
    }
    ASSERT(edge != UINT32_MAX && node < graph.node_count);
    shell_dep_doc_t *doc = &graph.nodes[node].doc;
    ASSERT(!(doc->flags & SHELL_DEP_DOC_FLAG_DYNAMIC_NAME));
    doc->flags |= SHELL_DEP_DOC_FLAG_DYNAMIC_NAME;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(nested_descriptor_route_never_invents_inherited_fd) {
  shell_dep_graph_t graph;
  const char *source =
      "{ { exec 3>f; a; } {x}>f || exec 3>f 3> >(a); a 1>&3; } >f";
  shell_dep_error_t status = parse(source, &graph);
  ASSERT(status == SHELL_DEP_OK || status == SHELL_DEP_EUNMODELED);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  if (status == SHELL_DEP_EUNMODELED)
    ASSERT(graph.node_count == 0 && graph.edge_count == 0);
  pass_count++;
}

TEST(validation_rejects_false_dynamic_predicate_path) {
  static const char *const sources[] = {"[[ -e a* ]]", "test -e a",
                                        "test a -nt b", "[[ a -nt b ]]"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    shell_dep_graph_t graph;
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = round4_edge(&graph, i < 2 ? SHELL_EDGE_FILE_TEST
                                              : SHELL_EDGE_FILE_LEFT);
    ASSERT(edge != UINT32_MAX);
    shell_dep_doc_t *doc = &graph.nodes[graph.edges[edge].to].doc;
    ASSERT(!(doc->flags & SHELL_DEP_DOC_FLAG_DYNAMIC_NAME));
    doc->flags |= SHELL_DEP_DOC_FLAG_DYNAMIC_NAME;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_wrong_literal_test_predicate) {
  shell_dep_graph_t graph;
  ASSERT(parse("test -e a", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_FILE_TEST);
  ASSERT(edge != UINT32_MAX);
  graph.edges[edge].flags = SHELL_DEP_EDGE_FLAG_FILE_TEST_REGULAR;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("test -e a", &graph) == SHELL_DEP_OK);
  edge = round4_edge(&graph, SHELL_EDGE_FILE_TEST);
  const shell_dep_cmd_t *cmd = &graph.nodes[graph.edges[edge].from].cmd;
  shell_dep_doc_t *doc = &graph.nodes[graph.edges[edge].to].doc;
  doc->path = cmd->tokens[1];
  doc->path_len = cmd->token_lens[1];
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("test a -nt b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  edge = round4_edge(&graph, SHELL_EDGE_FILE_COMPARE);
  ASSERT(edge != UINT32_MAX);
  graph.nodes[graph.edges[edge].to].file_comparison.predicates =
      SHELL_FILE_COMPARE_OLDER;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_fabricated_literal_arithmetic_read) {
  shell_dep_graph_t graph;
  const char *source = "[[ x -eq 1 ]]; echo z";
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_ENV);
  ASSERT(edge != UINT32_MAX &&
         graph.edges[edge].flags == SHELL_DEP_EDGE_FLAG_ENV_READ);
  shell_dep_doc_t *doc = &graph.nodes[graph.edges[edge].from].doc;
  ASSERT(doc->name_len == 1 && doc->name[0] == 'x');
  doc->name = strrchr(source, 'z');
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

/* The invocation validator must use the context that construction used,
 * rather than accepting a forged NONE based on argv alone. */
TEST(validation_rejects_contextual_stdin_absence) {
  static const struct {
    const char *input;
    const char *cwd;
  } cases[] = {
      {"bash stdin", "/dev"},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    shell_dep_graph_t graph;
    ASSERT(parse_cwd(cases[i].input, cases[i].cwd, &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int last_command = -1;
    for (uint32_t j = 0; j < graph.node_count; ++j)
      if (graph.nodes[j].type == SHELL_NODE_CMD)
        last_command = (int)j;
    ASSERT(last_command >= 0);
    shell_dep_cmd_t *cmd = &graph.nodes[last_command].cmd;
    ASSERT(cmd->stdin_code == SHELL_DEP_STDIN_CODE_UNKNOWN);
    cmd->stdin_code = SHELL_DEP_STDIN_CODE_NONE;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_dynamic_target_stdin_none) {
  const char *sources[] = {"\"$X\"", "command \"$X\"", "exec \"$X\""};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    shell_dep_graph_t graph;
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    shell_dep_cmd_t *cmd = &graph.nodes[find_first_cmd(&graph)].cmd;
    ASSERT(cmd->stdin_code == SHELL_DEP_STDIN_CODE_UNKNOWN);
    cmd->stdin_code = SHELL_DEP_STDIN_CODE_NONE;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_descriptor_process_self_route) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat < <(a)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_SUBST);
  ASSERT(edge != UINT32_MAX && graph.edges[edge].target_fd == 0);
  graph.edges[edge].to = graph.edges[edge].from;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_impossible_group_summary) {
  shell_dep_graph_t graph;
  ASSERT(parse("a", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  shell_dep_cmd_t *cmd = &graph.nodes[find_first_cmd(&graph)].cmd;
  cmd->group_depth = 0;
  cmd->group_kinds = SHELL_GROUP_BRACE;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  cmd->group_depth = 1;
  cmd->group_kinds = SHELL_GROUP_BRACE | SHELL_GROUP_SUBSHELL;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  cmd->group_kinds = 0;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_duplicate_static_test_observation) {
  shell_dep_graph_t graph;
  ASSERT(parse("test -e a", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_FILE_TEST);
  ASSERT(edge != UINT32_MAX);
  uint32_t doc = graph.node_count++;
  graph.nodes[doc] = graph.nodes[graph.edges[edge].to];
  graph.edges[graph.edge_count] = graph.edges[edge];
  graph.edges[graph.edge_count++].to = doc;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("test a -nt b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t cmpedge = round4_edge(&graph, SHELL_EDGE_FILE_COMPARE);
  uint32_t left = round4_edge(&graph, SHELL_EDGE_FILE_LEFT);
  uint32_t right = round4_edge(&graph, SHELL_EDGE_FILE_RIGHT);
  ASSERT(cmpedge != UINT32_MAX && left != UINT32_MAX && right != UINT32_MAX);
  uint32_t cmp = graph.node_count++;
  graph.nodes[cmp] = graph.nodes[graph.edges[cmpedge].to];
  graph.edges[graph.edge_count] = graph.edges[cmpedge];
  graph.edges[graph.edge_count++].to = cmp;
  uint32_t ldoc = graph.node_count++, rdoc = graph.node_count++;
  graph.nodes[ldoc] = graph.nodes[graph.edges[left].to];
  graph.nodes[rdoc] = graph.nodes[graph.edges[right].to];
  graph.edges[graph.edge_count] = graph.edges[left];
  graph.edges[graph.edge_count].from = cmp;
  graph.edges[graph.edge_count++].to = ldoc;
  graph.edges[graph.edge_count] = graph.edges[right];
  graph.edges[graph.edge_count].from = cmp;
  graph.edges[graph.edge_count++].to = rdoc;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_foreign_test_parameter_read) {
  shell_dep_graph_t graph;
  const char *source = "test \"$x\" = y; test -e z";
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_ENV);
  ASSERT(edge != UINT32_MAX &&
         graph.edges[edge].flags == SHELL_DEP_EDGE_FLAG_ENV_READ);
  graph.nodes[graph.edges[edge].from].doc.name = strrchr(source, 'z');
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  edge = round4_edge(&graph, SHELL_EDGE_ENV);
  graph.edges[edge].to = find_nth_cmd(&graph, 1);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_foreign_case_parameter_read) {
  shell_dep_graph_t graph;
  const char *source = "case \"$x\" in *) : ;; esac; echo z";
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_ENV);
  ASSERT(edge != UINT32_MAX &&
         graph.edges[edge].flags == SHELL_DEP_EDGE_FLAG_ENV_READ &&
         graph.nodes[graph.edges[edge].to].type == SHELL_NODE_GROUP);
  graph.nodes[graph.edges[edge].from].doc.name = strrchr(source, 'z');
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_foreign_terminal_parameter_read) {
  shell_dep_graph_t graph;
  const char *source = "[[ -t $x ]]; echo z";
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_ENV);
  ASSERT(edge != UINT32_MAX &&
         graph.edges[edge].flags == SHELL_DEP_EDGE_FLAG_ENV_READ);
  graph.nodes[graph.edges[edge].from].doc.name = strrchr(source, 'z');
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_assignment_after_unrelated_argv) {
  shell_dep_graph_t graph;
  ASSERT(parse("b; x=1 a", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_ENV);
  ASSERT(edge != UINT32_MAX && graph.edges[edge].flags == 0);
  graph.edges[edge].to = find_nth_cmd(&graph, 0);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("x=1 export y=2; command export z=3", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_static_expansion_uncertainty) {
  shell_dep_graph_t graph;
  const char *sources[] = {"[[ x ]]", "[[ -e a ]]", "[[ -t 1 ]]",
                           "[[ a == a* ]]"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    shell_dep_cmd_t *cmd = &graph.nodes[find_first_cmd(&graph)].cmd;
    ASSERT(!cmd->conditional_unresolved);
    cmd->conditional_unresolved = true;
    cmd->conditional_truth = SHELL_CONDITIONAL_UNKNOWN;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_proved_numeric_coverage_barrier) {
  shell_dep_graph_t graph;
  ASSERT(parse("[[ 1 -eq 1 ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  shell_dep_cmd_t *cmd = &graph.nodes[find_first_cmd(&graph)].cmd;
  ASSERT(!cmd->conditional_arithmetic_unresolved);
  cmd->conditional_arithmetic_unresolved = true;
  cmd->conditional_truth = SHELL_CONDITIONAL_UNKNOWN;
  graph.status |= SHELL_DEP_STATUS_UNRESOLVED_ARITHMETIC;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_truncated_foreground_background_connector) {
  shell_dep_graph_t graph;
  ASSERT(parse("a & b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_BACKGROUND);
  ASSERT(edge != UINT32_MAX &&
         graph.nodes[graph.edges[edge].from].cmd.backgrounded);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  graph.nodes[graph.edges[edge].from].cmd.backgrounded = false;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_forged_conditional_summary) {
  shell_dep_graph_t graph;
  ASSERT(parse("[[ -n x ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  shell_dep_cmd_t *cmd = &graph.nodes[find_first_cmd(&graph)].cmd;
  cmd->conditional_predicate = SHELL_CONDITIONAL_STRING_EMPTY;
  cmd->conditional_truth = SHELL_CONDITIONAL_FALSE;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ -n x ]]", &graph) == SHELL_DEP_OK);
  cmd = &graph.nodes[find_first_cmd(&graph)].cmd;
  cmd->conditional_negated = true;
  cmd->conditional_truth = SHELL_CONDITIONAL_FALSE;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ ( ! -n x ) ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ x && y ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  cmd = &graph.nodes[find_first_cmd(&graph)].cmd;
  cmd->conditional_operand_count = 1;
  cmd->conditional_predicate = SHELL_CONDITIONAL_STRING_NONEMPTY;
  cmd->conditional_operands[0] = cmd->conditional_expression + 1;
  cmd->conditional_operand_lengths[0] = 1;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_definite_literal_terminal_state) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {"[[ -t 1 ]]", "[[ ! -t ' +01 ' ]]"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    shell_dep_cmd_t *cmd = &graph.nodes[find_first_cmd(&graph)].cmd;
    ASSERT(cmd->conditional_truth == SHELL_CONDITIONAL_UNKNOWN);
    cmd->conditional_truth = SHELL_CONDITIONAL_TRUE;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    cmd->conditional_truth = SHELL_CONDITIONAL_FALSE;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("[[ -t bad ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_proved_numeric_expansion_uncertainty) {
  shell_dep_graph_t graph;
  ASSERT(parse("[[ 1 -eq 1 ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  shell_dep_cmd_t *cmd = &graph.nodes[find_first_cmd(&graph)].cmd;
  ASSERT(!cmd->conditional_unresolved);
  cmd->conditional_unresolved = true;
  cmd->conditional_truth = SHELL_CONDITIONAL_UNKNOWN;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ $x -eq 1 ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_duplicate_assignment_occurrence) {
  shell_dep_graph_t graph;
  ASSERT(parse("x=1 a", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_ENV);
  ASSERT(edge != UINT32_MAX && graph.edges[edge].flags == 0);
  uint32_t duplicate = graph.node_count++;
  graph.nodes[duplicate] = graph.nodes[graph.edges[edge].from];
  graph.edges[graph.edge_count] = graph.edges[edge];
  graph.edges[graph.edge_count++].from = duplicate;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("x=1 a; x=1 b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_duplicate_open_occurrence) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat <f", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; ++i)
    if (graph.edges[i].type == SHELL_EDGE_READ &&
        graph.nodes[graph.edges[i].from].type == SHELL_NODE_DOC)
      edge = i;
  ASSERT(edge != UINT32_MAX);
  uint32_t duplicate = graph.node_count++;
  graph.nodes[duplicate] = graph.nodes[graph.edges[edge].from];
  graph.edges[graph.edge_count] = graph.edges[edge];
  graph.edges[graph.edge_count++].from = duplicate;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat <f; cat <f", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("exec 3<>f; a 4>&3", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_unowned_static_dynamic_name) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {"false && cat <''", "false && cat <f"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int doc = find_doc(&graph, SHELL_DOC_FILE);
    ASSERT(doc >= 0 && !graph.nodes[doc].doc.flags);
    graph.nodes[doc].doc.flags |= SHELL_DEP_DOC_FLAG_DYNAMIC_NAME;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("false && cat <$x", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_wrong_group_opener_kind) {
  shell_dep_graph_t graph;
  ASSERT(parse("{ a; }", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_GROUP);
  ASSERT(edge != UINT32_MAX);
  graph.nodes[graph.edges[edge].from].group.kind = SHELL_GROUP_SUBSHELL;
  graph.nodes[graph.edges[edge].to].cmd.group_kinds = SHELL_GROUP_SUBSHELL;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("i\\\nf a; then ( b ); fi", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_process_word_collector_setup) {
  shell_dep_graph_t graph;
  ASSERT(parse("echo <(a; b) >out", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t word = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; ++i) {
    const shell_dep_edge_t *edge = &graph.edges[i];
    if (edge->type == SHELL_EDGE_SUBST && !edge->flags &&
        edge->target_fd == SHELL_DEP_FD_NONE &&
        graph.nodes[edge->from].type == SHELL_NODE_ENDPOINT)
      word = i;
  }
  ASSERT(word != UINT32_MAX);
  graph.edges[graph.edge_count++] =
      (shell_dep_edge_t){.type = SHELL_EDGE_FD_OPEN,
                         .dir = SHELL_DIR_FORWARD,
                         .from = graph.edges[word].to,
                         .to = graph.edges[word].from,
                         .source_fd = 3,
                         .target_fd = SHELL_DEP_FD_NONE};
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("exec 3< <(a; b); cat 0<&3", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(truncated_recursive_expression_diagnostics_are_flow) {
  static const struct {
    const char *source;
    uint32_t nodes;
    shell_dep_edge_type_t flow;
  } cases[] = {
      {"echo $([[ co$((1)) -eq 1 ]] 2>>f); a", 4, SHELL_EDGE_APPEND},
      {"echo $(a; [[ co$((1)) -eq 1 ]] 2>&1; a); b", 6, SHELL_EDGE_WRITE},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
    limits.max_nodes = cases[i].nodes;
    limits.max_edges = 32;
    shell_dep_graph_t graph = {0};
    ASSERT(shell_dep_graph_parse(cases[i].source, strlen(cases[i].source), ".",
                                 &limits, &graph) == SHELL_DEP_ETRUNC);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    ASSERT(graph.node_count == 0 && graph.edge_count == 0 &&
           graph.cwd_buf.len == 0);
    /* The complete graph still distinguishes child diagnostics from setup. */
    ASSERT(parse(cases[i].source, &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    bool diagnostic = false;
    for (uint32_t j = 0; j < graph.edge_count; ++j) {
      const shell_dep_edge_t *edge = &graph.edges[j];
      diagnostic |=
          edge->type == cases[i].flow && edge->source_fd == 2 &&
          graph.nodes[edge->from].type == SHELL_NODE_CMD &&
          graph.nodes[edge->from].cmd.kind == SHELL_COMMAND_CONDITIONAL;
    }
    ASSERT(diagnostic);
  }
  pass_count++;
}

TEST(validation_rejects_missing_group_closer) {
  static const char *const sources[] = {"{ a; }", "( a )", "if a; then b; fi",
                                        "i\\\nf a; then b; f\\\ni"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    shell_dep_graph_t graph;
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = round4_edge(&graph, SHELL_EDGE_GROUP);
    ASSERT(edge != UINT32_MAX);
    --graph.nodes[graph.edges[edge].from].group.length;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  shell_dep_graph_t graph;
  ASSERT(parse("if a; then b; fi\\\n", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_duplicate_here_input_occurrence) {
  static const char *const sources[] = {"cat <<<x", "cat <<EOF\nx\nEOF\n"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    shell_dep_graph_t graph;
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = UINT32_MAX;
    for (uint32_t j = 0; j < graph.edge_count; ++j)
      if (graph.edges[j].type == SHELL_EDGE_READ &&
          graph.nodes[graph.edges[j].from].type == SHELL_NODE_DOC)
        edge = j;
    ASSERT(edge != UINT32_MAX);
    uint32_t duplicate = graph.node_count++;
    graph.nodes[duplicate] = graph.nodes[graph.edges[edge].from];
    graph.edges[graph.edge_count] = graph.edges[edge];
    graph.edges[graph.edge_count++].from = duplicate;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  shell_dep_graph_t graph;
  ASSERT(parse("cat <<<x; cat <<<x", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat <<EOF\nx\nEOF\ncat <<EOF\nx\nEOF\n", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_truncated_cross_group_list_connector) {
  shell_dep_graph_t graph;
  ASSERT(parse("{ a; }; { b; }", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t seq = round4_edge(&graph, SHELL_EDGE_SEQ);
  ASSERT(seq != UINT32_MAX);
  uint32_t from = graph.edges[seq].from, to = graph.edges[seq].to;
  for (uint32_t i = 0; i < graph.edge_count; ++i) {
    if (graph.edges[i].type != SHELL_EDGE_GROUP)
      continue;
    if (graph.edges[i].from == from)
      graph.edges[seq].from = graph.edges[i].to;
    if (graph.edges[i].from == to)
      graph.edges[seq].to = graph.edges[i].to;
  }
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_unresolved_terminal_truth) {
  shell_dep_graph_t graph;
  ASSERT(parse("[[ -t $x ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int owner = find_first_cmd(&graph);
  ASSERT(owner >= 0 && graph.nodes[owner].cmd.conditional_unresolved);
  graph.nodes[owner].cmd.conditional_truth = SHELL_CONDITIONAL_TRUE;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ ! -t \"$x\" ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  owner = find_first_cmd(&graph);
  ASSERT(owner >= 0 && graph.nodes[owner].cmd.conditional_unresolved);
  graph.nodes[owner].cmd.conditional_truth = SHELL_CONDITIONAL_FALSE;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_static_compound_substitution_consumer) {
  shell_dep_graph_t graph;
  ASSERT(parse("a; [[ x && y ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int producer = find_first_cmd(&graph), consumer = find_nth_cmd(&graph, 1);
  ASSERT(producer >= 0 && consumer >= 0);
  round3_add_word_flow(&graph, (uint32_t)producer, (uint32_t)consumer);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.edges[graph.edge_count - 1].flags = SHELL_DEP_EDGE_FLAG_NONE;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ x && $(a) ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ x && <(a) ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_wrong_compound_file_predicate) {
  shell_dep_graph_t graph;
  ASSERT(parse("[[ -e a && x ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t obs = round4_edge(&graph, SHELL_EDGE_FILE_TEST);
  ASSERT(obs != UINT32_MAX);
  graph.edges[obs].flags = SHELL_DEP_EDGE_FLAG_FILE_TEST_REGULAR;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ a -nt b && x ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  obs = round4_edge(&graph, SHELL_EDGE_FILE_COMPARE);
  ASSERT(obs != UINT32_MAX);
  graph.nodes[graph.edges[obs].to].file_comparison.predicates =
      SHELL_FILE_COMPARE_OLDER;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ -e a && -f b || c -ot d ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_duplicate_truncated_list_successors) {
  shell_dep_graph_t graph;
  ASSERT(parse("a; b; c", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t first = round4_edge(&graph, SHELL_EDGE_SEQ);
  ASSERT(first != UINT32_MAX);
  uint32_t second = UINT32_MAX;
  for (uint32_t i = first + 1; i < graph.edge_count; ++i)
    if (graph.edges[i].type == SHELL_EDGE_SEQ)
      second = i;
  ASSERT(second != UINT32_MAX);
  graph.edges[second].from = graph.edges[first].from;
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.edges[second].type = SHELL_EDGE_OR;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("if a; then b; else c; fi", &graph) == SHELL_DEP_OK);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_duplicate_command_occurrence) {
  shell_dep_graph_t graph;
  ASSERT(parse("a; a", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int first = find_first_cmd(&graph), second = find_nth_cmd(&graph, 1);
  ASSERT(first >= 0 && second >= 0 && first != second);
  ASSERT(graph.nodes[first].cmd.tokens[0] != graph.nodes[second].cmd.tokens[0]);
  graph.nodes[second].cmd.tokens[0] = graph.nodes[first].cmd.tokens[0];
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("a; echo $(a); echo <(a); a", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_multiword_herestring_span) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat <<<x y", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int input = find_doc(&graph, SHELL_DOC_HERESTRING);
  ASSERT(input >= 0 && graph.nodes[input].doc.value_len == 1);
  graph.nodes[input].doc.value_len = 3; /* x y, all within the source */
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  const char *sources[] = {"cat <<<'x y'", "cat <<<x\\ y", "cat <<<$(a)",
                           "cat <<<''",    "cat <<<\\",    "cat <<<x\\\ny"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_truncated_fictitious_exec_target) {
  shell_dep_graph_t graph;
  const char *sources[] = {"a b", "builtin echo x"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int owner = find_first_cmd(&graph);
    ASSERT(owner >= 0);
    graph.nodes[owner].cmd.effective_command_token = 1;
    graph.nodes[owner].cmd.effective_command_wrapper = SHELL_DEP_COMMAND_EXEC;
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("builtin exec -a alias /bin/bash -s", &graph) == SHELL_DEP_OK);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_wrong_compound_truth) {
  shell_dep_graph_t graph;
  const char *sources[] = {"[[ x && y ]]", "[[ ! ( x && y ) ]]",
                           "[[ '' || 2 -gt 1 ]]", "[[ x || -t 1 ]]"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int owner = find_first_cmd(&graph);
    ASSERT(owner >= 0);
    shell_dep_cmd_t *cmd = &graph.nodes[owner].cmd;
    ASSERT(cmd->conditional_operand_count == 0);
    ASSERT(cmd->conditional_truth != SHELL_CONDITIONAL_UNKNOWN);
    cmd->conditional_truth = cmd->conditional_truth == SHELL_CONDITIONAL_TRUE
                                 ? SHELL_CONDITIONAL_FALSE
                                 : SHELL_CONDITIONAL_TRUE;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("[[ -e a && x ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("false && [[ x && y ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_foreign_compound_env_read) {
  shell_dep_graph_t graph;
  const char *sources[] = {"[[ x -eq 1 && y ]]", "[[ -t $x || y ]]"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t e = round4_edge(&graph, SHELL_EDGE_ENV);
    ASSERT(e != UINT32_MAX &&
           graph.edges[e].flags == SHELL_DEP_EDGE_FLAG_ENV_READ);
    shell_dep_doc_t *doc = &graph.nodes[graph.edges[e].from].doc;
    ASSERT(doc->name_len == 1 && doc->name[0] == 'x');
    doc->name = strrchr(sources[i], 'y');
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("[[ -t $x && y -eq 1 ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_duplicate_compound_observation) {
  shell_dep_graph_t graph;
  ASSERT(parse("[[ -e a && x ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_FILE_TEST);
  ASSERT(edge != UINT32_MAX);
  uint32_t doc = graph.node_count++;
  graph.nodes[doc] = graph.nodes[graph.edges[edge].to];
  graph.edges[graph.edge_count] = graph.edges[edge];
  graph.edges[graph.edge_count++].to = doc;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ a -nt b && x ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t cmpedge = round4_edge(&graph, SHELL_EDGE_FILE_COMPARE);
  uint32_t left = round4_edge(&graph, SHELL_EDGE_FILE_LEFT);
  uint32_t right = round4_edge(&graph, SHELL_EDGE_FILE_RIGHT);
  ASSERT(cmpedge != UINT32_MAX && left != UINT32_MAX && right != UINT32_MAX);
  uint32_t cmp = graph.node_count++;
  graph.nodes[cmp] = graph.nodes[graph.edges[cmpedge].to];
  graph.edges[graph.edge_count] = graph.edges[cmpedge];
  graph.edges[graph.edge_count++].to = cmp;
  uint32_t ldoc = graph.node_count++, rdoc = graph.node_count++;
  graph.nodes[ldoc] = graph.nodes[graph.edges[left].to];
  graph.nodes[rdoc] = graph.nodes[graph.edges[right].to];
  graph.edges[graph.edge_count] = graph.edges[left];
  graph.edges[graph.edge_count].from = cmp;
  graph.edges[graph.edge_count++].to = ldoc;
  graph.edges[graph.edge_count] = graph.edges[right];
  graph.edges[graph.edge_count].from = cmp;
  graph.edges[graph.edge_count++].to = rdoc;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ -e a && -e a || a -nt b || a -nt b ]]", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_duplicate_expression_occurrence) {
  shell_dep_graph_t graph;
  ASSERT(parse("((1)); ((1))", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int a = find_first_cmd(&graph), b = find_nth_cmd(&graph, 1);
  ASSERT(a >= 0 && b >= 0);
  graph.nodes[b].cmd.arithmetic_expression =
      graph.nodes[a].cmd.arithmetic_expression;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ x ]]; [[ x ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  a = find_first_cmd(&graph);
  b = find_nth_cmd(&graph, 1);
  ASSERT(a >= 0 && b >= 0);
  graph.nodes[b].cmd.conditional_expression =
      graph.nodes[a].cmd.conditional_expression;
  graph.nodes[b].cmd.conditional_operands[0] =
      graph.nodes[a].cmd.conditional_operands[0];
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ $(a) ]]; echo $(((1))); ((1)); [[ x ]]", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_truncated_non_if_alternatives) {
  shell_dep_graph_t graph;
  const char *sources[] = {"{ a; b; c; }", "( a; b; c )"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t first = round4_edge(&graph, SHELL_EDGE_SEQ);
    ASSERT(first != UINT32_MAX);
    uint32_t second = UINT32_MAX;
    for (uint32_t j = first + 1; j < graph.edge_count; ++j)
      if (graph.edges[j].type == SHELL_EDGE_SEQ)
        second = j;
    ASSERT(second != UINT32_MAX);
    graph.edges[second].from = graph.edges[first].from;
    graph.edges[first].type = SHELL_EDGE_AND;
    graph.edges[second].type = SHELL_EDGE_OR;
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("if a; then b; else c; fi", &graph) == SHELL_DEP_OK);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_truncated_nonbuiltin_target) {
  shell_dep_graph_t graph;
  ASSERT(parse("builtin bash", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int owner = find_first_cmd(&graph);
  ASSERT(owner >= 0 && !graph.nodes[owner].cmd.effective_command_known);
  graph.nodes[owner].cmd.effective_command_known = true;
  graph.nodes[owner].cmd.effective_command_token = 1;
  graph.nodes[owner].cmd.effective_command_wrapper = SHELL_DEP_COMMAND_BUILTIN;
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("builtin echo x", &graph) == SHELL_DEP_OK);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_truncated_outside_timer) {
  shell_dep_graph_t graph;
  ASSERT(parse("time a; b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int a = find_first_cmd(&graph), b = find_nth_cmd(&graph, 1);
  ASSERT(a >= 0 && b >= 0 && graph.nodes[a].cmd.pipeline_time_id);
  graph.nodes[b].cmd.pipeline_time_id = graph.nodes[a].cmd.pipeline_time_id;
  graph.nodes[b].cmd.pipeline_time_mode = graph.nodes[a].cmd.pipeline_time_mode;
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("time ! a | b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  b = find_nth_cmd(&graph, 1);
  ASSERT(b >= 0);
  graph.nodes[b].cmd.pipeline_negation_count ^= 1;
  graph.nodes[b].cmd.pipeline_negated = !graph.nodes[b].cmd.pipeline_negated;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_duplicate_group_occurrence) {
  shell_dep_graph_t graph;
  const char *sources[] = {"{ a; }; { b; }", "( a ); ( b )",
                           "if a; then b; fi"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t group = 0;
    while (group < graph.node_count &&
           graph.nodes[group].type != SHELL_NODE_GROUP)
      ++group;
    ASSERT(group < graph.node_count && graph.node_count < SHELL_DEP_MAX_NODES);
    graph.nodes[graph.node_count++] = graph.nodes[group];
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("{ { a; }; { a; }; }; echo $({ a; })", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_short_circuited_filesystem_observation) {
  shell_dep_graph_t graph;
  const char *sources[] = {"[[ x || -e a ]]; [[ -e b ]]",
                           "[[ '' && -e a ]]; [[ -e b ]]",
                           "[[ ! ( '' || '' ) || -e a ]]; [[ -e b ]]"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t observation = round4_edge(&graph, SHELL_EDGE_FILE_TEST);
    int owner = find_first_cmd(&graph), other = find_nth_cmd(&graph, 1);
    ASSERT(observation != UINT32_MAX && owner >= 0 && other >= 0);
    ASSERT(graph.edges[observation].from == (uint32_t)other);
    shell_dep_doc_t *doc = &graph.nodes[graph.edges[observation].to].doc;
    doc->path = strstr(sources[i], "-e a") + 3;
    doc->path_len = 1;
    graph.edges[observation].from = (uint32_t)owner;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("[[ $x || -e a ]]; [[ '' || a -nt b ]]", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_fabricated_compound_coverage) {
  shell_dep_graph_t graph;
  const char *sources[] = {"[[ x && y ]]", "[[ 1 -eq 1 && x ]]",
                           "[[ x || $x -eq 1 ]]"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int owner = find_first_cmd(&graph);
    ASSERT(owner >= 0);
    shell_dep_cmd_t *cmd = &graph.nodes[owner].cmd;
    ASSERT(!cmd->conditional_unresolved &&
           !cmd->conditional_arithmetic_unresolved);
    cmd->conditional_unresolved = true;
    cmd->conditional_truth = SHELL_CONDITIONAL_UNKNOWN;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    cmd->conditional_unresolved = false;
    cmd->conditional_arithmetic_unresolved = true;
    graph.status |= SHELL_DEP_STATUS_UNRESOLVED_ARITHMETIC;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("[[ $x && y ]]; [[ x -eq 1 && y ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_truncated_assignment_owner_contradiction) {
  shell_dep_graph_t graph;
  ASSERT(parse("b; x=1 a", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t assignment = round4_edge(&graph, SHELL_EDGE_ENV);
  int first = find_first_cmd(&graph);
  ASSERT(assignment != UINT32_MAX && first >= 0);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  graph.edges[assignment].to = (uint32_t)first;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("x=1 a; command export y=2", &graph) == SHELL_DEP_OK);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_unowned_fabricated_resolved_path) {
  shell_dep_graph_t graph;
  const char *sources[] = {"false && cat <f", "false && cat <'f'"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int file = find_doc(&graph, SHELL_DOC_FILE);
    ASSERT(file >= 0 && graph.nodes[file].doc.flags == 0);
    shell_dep_doc_t *doc = &graph.nodes[file].doc;
    doc->flags |= SHELL_DEP_DOC_FLAG_RESOLVED_PATH;
    doc->value = "z";
    doc->value_len = 1;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    doc->value = "f";
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_wrapped_exec_wrong_open_direction) {
  shell_dep_graph_t graph;
  const char *sources[] = {"command exec 3>f; a >&3", "exec -- 3>f; a >&3"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int file = find_doc(&graph, SHELL_DOC_FILE), cmd = find_nth_cmd(&graph, 1);
    ASSERT(file >= 0 && cmd >= 0 && graph.edge_count < SHELL_DEP_MAX_EDGES);
    uint32_t output = UINT32_MAX;
    for (uint32_t j = 0; j < graph.edge_count; ++j)
      if (graph.edges[j].type == SHELL_EDGE_WRITE &&
          graph.edges[j].to == (uint32_t)file)
        output = j;
    ASSERT(output != UINT32_MAX);
    graph.edges[graph.edge_count++] =
        (shell_dep_edge_t){.from = (uint32_t)file,
                           .to = (uint32_t)cmd,
                           .type = SHELL_EDGE_READ,
                           .dir = SHELL_DIR_FORWARD,
                           .source_fd = SHELL_DEP_FD_NONE,
                           .target_fd = 0,
                           .flags = graph.edges[output].flags};
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("command exec 3<>f; a <&3 >&3", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_truncated_bash_stdin_prefix_contradiction) {
  shell_dep_graph_t graph;
  const char *sources[] = {"bash -c x", "bash script.sh", "command bash --help",
                           "exec /bin/bash -c x"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int cmd = find_first_cmd(&graph);
    ASSERT(cmd >= 0 &&
           graph.nodes[cmd].cmd.stdin_code == SHELL_DEP_STDIN_CODE_NONE);
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    graph.nodes[cmd].cmd.stdin_code = SHELL_DEP_STDIN_CODE_EXECUTES;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    graph.nodes[cmd].cmd.stdin_code = SHELL_DEP_STDIN_CODE_PARSES;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  /* An omitted option or option operand may change the result. */
  ASSERT(parse("bash --rcfile f -s", &graph) == SHELL_DEP_OK);
  int cmd = find_first_cmd(&graph);
  ASSERT(cmd >= 0);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  graph.nodes[cmd].cmd.token_count = 2;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_skipped_conditional_dependencies) {
  shell_dep_graph_t graph;
  ASSERT(parse("[[ x || y -eq 1 ]]; [[ y -eq 1 ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_ENV);
  ASSERT(edge != UINT32_MAX &&
         graph.edges[edge].flags == SHELL_DEP_EDGE_FLAG_ENV_READ);
  graph.edges[edge].to = (uint32_t)find_first_cmd(&graph);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("a; [[ x || $(b) ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int consumer = find_nth_cmd(&graph, 1), producer = find_nth_cmd(&graph, 2);
  ASSERT(consumer >= 0 && producer >= 0);
  round3_add_word_flow(&graph, (uint32_t)producer, (uint32_t)consumer);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ $x || y -eq 1 ]]; [[ $x || $(b) ]]", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_unresolved_unary_file_truth) {
  shell_dep_graph_t graph;
  const char *sources[] = {"[[ -e $x ]]", "[[ ! -e \"$x\" ]]"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int owner = find_first_cmd(&graph);
    ASSERT(owner >= 0 && graph.nodes[owner].cmd.conditional_unresolved);
    uint32_t observation = round4_edge(&graph, SHELL_EDGE_FILE_TEST);
    ASSERT(observation != UINT32_MAX);
    graph.edges[observation] = graph.edges[--graph.edge_count];
    graph.nodes[owner].cmd.conditional_truth = SHELL_CONDITIONAL_TRUE;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_missing_numeric_expansion_coverage) {
  shell_dep_graph_t graph;
  ASSERT(parse("[[ $x -eq 1 ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int owner = find_first_cmd(&graph);
  ASSERT(owner >= 0);
  shell_dep_cmd_t *cmd = &graph.nodes[owner].cmd;
  ASSERT(cmd->conditional_unresolved && cmd->conditional_arithmetic_unresolved);
  cmd->conditional_arithmetic_unresolved = false;
  graph.status &= ~SHELL_DEP_STATUS_UNRESOLVED_ARITHMETIC;
  cmd->conditional_truth = SHELL_CONDITIONAL_TRUE;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  cmd->conditional_truth = SHELL_CONDITIONAL_UNKNOWN;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_multiword_argument_and_file_spans) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat <f g", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int doc = find_doc(&graph, SHELL_DOC_FILE);
  ASSERT(doc >= 0 && graph.nodes[doc].doc.path_len == 1);
  graph.nodes[doc].doc.path_len = 3;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("echo a b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int owner = find_first_cmd(&graph);
  ASSERT(owner >= 0 && graph.nodes[owner].cmd.token_count == 3);
  graph.nodes[owner].cmd.token_lens[1] = 3;
  --graph.nodes[owner].cmd.token_count;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat <'f g' \"a b\" x\\ y; echo $(a) <(b)", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_duplicate_open_with_changed_length) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat <foo", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; ++i)
    if (graph.edges[i].type == SHELL_EDGE_READ &&
        graph.nodes[graph.edges[i].from].type == SHELL_NODE_DOC)
      edge = i;
  ASSERT(edge != UINT32_MAX);
  uint32_t duplicate = graph.node_count++;
  graph.nodes[duplicate] = graph.nodes[graph.edges[edge].from];
  graph.nodes[duplicate].doc.path_len = 1;
  graph.edges[graph.edge_count] = graph.edges[edge];
  graph.edges[graph.edge_count++].from = duplicate;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat <foo; cat <foo", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_assignment_crossing_predecessor) {
  shell_dep_graph_t graph;
  ASSERT(parse("x=1 a; b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_ENV);
  ASSERT(edge != UINT32_MAX);
  int owner = find_nth_cmd(&graph, 1);
  ASSERT(owner >= 0);
  graph.edges[edge].to = (uint32_t)owner;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("a; x=1 b; x=$(a) c; command export y=2", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_truncated_foreign_terminal_read) {
  shell_dep_graph_t graph;
  const char *source = "[[ -t $x ]]; echo z";
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_ENV);
  ASSERT(edge != UINT32_MAX &&
         graph.edges[edge].flags == SHELL_DEP_EDGE_FLAG_ENV_READ);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  graph.nodes[graph.edges[edge].from].doc.name = strrchr(source, 'z');
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_wrong_decisive_compound_truth) {
  shell_dep_graph_t graph;
  const char *sources[] = {"[[ -e a && '' ]]", "[[ -e a || x ]]"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int owner = find_first_cmd(&graph);
    ASSERT(owner >= 0);
    shell_dep_cmd_t *cmd = &graph.nodes[owner].cmd;
    ASSERT(cmd->conditional_truth ==
           (i ? SHELL_CONDITIONAL_TRUE : SHELL_CONDITIONAL_FALSE));
    cmd->conditional_truth =
        i ? SHELL_CONDITIONAL_FALSE : SHELL_CONDITIONAL_TRUE;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("[[ -e a && x ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_missing_compound_numeric_coverage) {
  shell_dep_graph_t graph;
  ASSERT(parse("[[ $x -eq 1 || y ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int owner = find_first_cmd(&graph);
  ASSERT(owner >= 0);
  shell_dep_cmd_t *cmd = &graph.nodes[owner].cmd;
  ASSERT(cmd->conditional_unresolved && cmd->conditional_arithmetic_unresolved);
  cmd->conditional_arithmetic_unresolved = false;
  graph.status &= ~SHELL_DEP_STATUS_UNRESOLVED_ARITHMETIC;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  /* A nonnumeric unresolved operand does not require arithmetic coverage,
   * nor does an unreachable numeric primary. */
  ASSERT(parse("[[ $x && y ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ x || $x -eq 1 ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_reversed_list_source_order) {
  shell_dep_graph_t graph;
  const char *sources[] = {"a; b", "a && b", "a || b"};
  const shell_dep_edge_type_t types[] = {SHELL_EDGE_SEQ, SHELL_EDGE_AND,
                                         SHELL_EDGE_OR};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = round4_edge(&graph, types[i]);
    ASSERT(edge != UINT32_MAX);
    uint32_t from = graph.edges[edge].from;
    graph.edges[edge].from = graph.edges[edge].to;
    graph.edges[edge].to = from;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("if a; then b; else c; fi; d", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_reversed_effective_pipe_pair) {
  shell_dep_graph_t graph;
  ASSERT(parse("a | b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int a = find_first_cmd(&graph), b = find_nth_cmd(&graph, 1);
  ASSERT(a >= 0 && b >= 0);
  shell_dep_cmd_t *producer = &graph.nodes[a].cmd;
  ASSERT(producer->pipe_stdout_source == (uint32_t)a &&
         producer->pipe_stdout_target == (uint32_t)b);
  producer->pipe_stdout_source = (uint32_t)b;
  producer->pipe_stdout_target = (uint32_t)a;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  producer->pipe_stdout_source = (uint32_t)a;
  producer->pipe_stdout_target = (uint32_t)b;
  shell_dep_cmd_t *consumer = &graph.nodes[b].cmd;
  ASSERT(consumer->pipe_stdin_source == (uint32_t)a &&
         consumer->pipe_stdin_target == (uint32_t)b);
  consumer->pipe_stdin_source = (uint32_t)b;
  consumer->pipe_stdin_target = (uint32_t)a;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("a >out | b <in", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_duplicate_unopened_here_input) {
  shell_dep_graph_t graph;
  const char *sources[] = {"false && cat <<<x", "false && cat <<EOF\nx\nEOF\n"};
  const shell_dep_doc_kind_t kinds[] = {SHELL_DOC_HERESTRING,
                                        SHELL_DOC_HEREDOC};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int doc = find_doc(&graph, kinds[i]);
    ASSERT(doc >= 0);
    for (uint32_t edge = 0; edge < graph.edge_count; ++edge)
      ASSERT(graph.edges[edge].from != (uint32_t)doc &&
             graph.edges[edge].to != (uint32_t)doc);
    graph.nodes[graph.node_count++] = graph.nodes[doc];
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("false && cat <<<x; false && cat <<<x", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_truncated_operand_preceding_owner) {
  shell_dep_graph_t graph;
  ASSERT(parse("echo ./a; b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_ARG);
  int a = find_first_cmd(&graph), b = find_nth_cmd(&graph, 1);
  ASSERT(edge != UINT32_MAX && a >= 0 && b >= 0);
  if (graph.edges[edge].from == (uint32_t)a)
    graph.edges[edge].from = (uint32_t)b;
  else {
    ASSERT(graph.edges[edge].to == (uint32_t)a);
    graph.edges[edge].to = (uint32_t)b;
  }
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("test -e a; test -e b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  edge = round4_edge(&graph, SHELL_EDGE_FILE_TEST);
  a = find_first_cmd(&graph);
  b = find_nth_cmd(&graph, 1);
  ASSERT(edge != UINT32_MAX && a >= 0 && b >= 0 &&
         graph.edges[edge].from == (uint32_t)a);
  graph.edges[edge].from = (uint32_t)b;
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("command test -e a; echo ./b", &graph) == SHELL_DEP_OK);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(env_name_api_rejects_multiword_assignment_span) {
  shell_dep_graph_t graph;
  ASSERT(parse("x=1 y", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int index = find_doc(&graph, SHELL_DOC_ENVVAR);
  ASSERT(index >= 0);
  shell_dep_doc_t doc = graph.nodes[index].doc;
  size_t length = 99, written = 99;
  char name[16];
  ASSERT(shell_dep_doc_env_name_length(&doc, &length) && length == 1);
  ASSERT(shell_dep_doc_env_name_equals(&doc, "x", 1));
  doc.value_len = 3;
  length = 99;
  memset(name, '#', sizeof(name));
  ASSERT(!shell_dep_doc_env_name_length(&doc, &length) && length == 0);
  ASSERT(!shell_dep_doc_env_name_equals(&doc, "x", 1));
  ASSERT(!shell_dep_doc_write_env_name(&doc, name, sizeof(name), &written) &&
         written == 0);
  for (size_t i = 0; i < sizeof(name); ++i)
    ASSERT(name[i] == '#');
  ASSERT(parse("x='one two' y", &graph) == SHELL_DEP_OK);
  index = find_doc(&graph, SHELL_DOC_ENVVAR);
  ASSERT(index >= 0 && shell_dep_graph_validate(&graph).valid);
  ASSERT(shell_dep_doc_env_name_equals(&graph.nodes[index].doc, "x", 1));
  ASSERT(parse("export 'x=one two'", &graph) == SHELL_DEP_OK);
  index = find_doc(&graph, SHELL_DOC_ENVVAR);
  ASSERT(index >= 0 && shell_dep_graph_validate(&graph).valid);
  ASSERT(shell_dep_doc_env_name_equals(&graph.nodes[index].doc, "x", 1));
  pass_count++;
}

TEST(validation_rejects_foreground_background_group_body) {
  static const char *const sources[] = {"{ a; { b; }; } & c", "( a; b ) & c",
                                        "if a; then b; fi & c"};
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int body = find_nth_cmd(&graph, 1);
    ASSERT(body >= 0 && graph.nodes[body].cmd.backgrounded);
    graph.nodes[body].cmd.backgrounded = false;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("{ a; b; }; c", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_hidden_contradictory_builtin_owner) {
  shell_dep_graph_t graph;
  ASSERT(parse("b; cd /tmp", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_CWD);
  int first = find_first_cmd(&graph);
  ASSERT(edge != UINT32_MAX && first >= 0);
  graph.edges[edge].from = graph.edges[edge].to = (uint32_t)first;
  graph.nodes[first].cmd.effective_command_known = false;
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  static const char *const sources[] = {"test -e a; echo z",
                                        "test -e a; command echo z"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    edge = round4_edge(&graph, SHELL_EDGE_FILE_TEST);
    int owner = find_nth_cmd(&graph, 1);
    ASSERT(edge != UINT32_MAX && owner >= 0);
    shell_dep_cmd_t *cmd = &graph.nodes[owner].cmd;
    graph.edges[edge].from = (uint32_t)owner;
    graph.nodes[graph.edges[edge].to].doc.path =
        cmd->tokens[cmd->token_count - 1];
    cmd->effective_command_known = false;
    cmd->effective_command_token = 0;
    cmd->effective_command_wrapper = SHELL_DEP_COMMAND_DIRECT;
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("command cd /tmp", &graph) == SHELL_DEP_OK);
  first = find_first_cmd(&graph);
  ASSERT(first >= 0);
  graph.nodes[first].cmd.effective_command_known = false;
  graph.nodes[first].cmd.effective_command_token = 0;
  graph.nodes[first].cmd.effective_command_wrapper = SHELL_DEP_COMMAND_DIRECT;
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_truncated_operand_crossing_successor) {
  shell_dep_graph_t graph;
  ASSERT(parse("echo ./a; echo ./b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_ARG);
  int first = find_first_cmd(&graph), second = find_nth_cmd(&graph, 1);
  ASSERT(edge != UINT32_MAX && first >= 0 && second >= 0);
  uint32_t doc = graph.edges[edge].from == (uint32_t)first
                     ? graph.edges[edge].to
                     : graph.edges[edge].from;
  ASSERT(graph.nodes[doc].type == SHELL_NODE_DOC);
  graph.nodes[doc].doc.path = graph.nodes[second].cmd.tokens[1];
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("test -e a; test -e b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  edge = round4_edge(&graph, SHELL_EDGE_FILE_TEST);
  second = find_nth_cmd(&graph, 1);
  ASSERT(edge != UINT32_MAX && second >= 0);
  graph.nodes[graph.edges[edge].to].doc.path =
      graph.nodes[second].cmd.tokens[2];
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("test a -nt b; echo c", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  edge = round4_edge(&graph, SHELL_EDGE_FILE_RIGHT);
  second = find_nth_cmd(&graph, 1);
  ASSERT(edge != UINT32_MAX && second >= 0);
  graph.nodes[graph.edges[edge].to].doc.path =
      graph.nodes[second].cmd.tokens[1];
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("test a -nt b; echo ./c", &graph) == SHELL_DEP_OK);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_truncated_duplicate_retained_argument) {
  static const char *const sources[] = {"echo ./a", "echo ./$X"};
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = round4_edge(&graph, SHELL_EDGE_ARG);
    ASSERT(edge != UINT32_MAX && graph.node_count < SHELL_DEP_MAX_NODES &&
           graph.edge_count < SHELL_DEP_MAX_EDGES);
    shell_dep_edge_t copy = graph.edges[edge];
    if (graph.nodes[copy.from].type == SHELL_NODE_DOC) {
      graph.nodes[graph.node_count] = graph.nodes[copy.from];
      copy.from = graph.node_count++;
    } else {
      ASSERT(graph.nodes[copy.to].type == SHELL_NODE_DOC);
      graph.nodes[graph.node_count] = graph.nodes[copy.to];
      copy.to = graph.node_count++;
    }
    graph.edges[graph.edge_count++] = copy;
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("echo ./a ./a ./$X ./$X", &graph) == SHELL_DEP_OK);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_duplicate_unopened_literal_file) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {"false && cat <f", "false && cat >'f'"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int doc = find_doc(&graph, SHELL_DOC_FILE);
    ASSERT(doc >= 0 && graph.node_count < SHELL_DEP_MAX_NODES);
    for (uint32_t edge = 0; edge < graph.edge_count; ++edge)
      ASSERT(graph.edges[edge].from != (uint32_t)doc &&
             graph.edges[edge].to != (uint32_t)doc);
    graph.nodes[graph.node_count++] = graph.nodes[doc];
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("false && cat <f <f; cat <f", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_unowned_dynamic_path_claiming_static) {
  static const char *const sources[] = {"false && cat <$x",
                                        "false && cat >\"${x}\""};
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int doc = find_doc(&graph, SHELL_DOC_FILE);
    ASSERT(doc >= 0 &&
           (graph.nodes[doc].doc.flags & SHELL_DEP_DOC_FLAG_DYNAMIC_NAME));
    graph.nodes[doc].doc.flags &= ~SHELL_DEP_DOC_FLAG_DYNAMIC_NAME;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("false && cat <'$x'", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ -e a* ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_duplicate_cwd_pool_entries) {
  shell_dep_graph_t graph;
  ASSERT(parse_cwd("a; b", "/base", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int second = find_nth_cmd(&graph, 1);
  ASSERT(second >= 0 && graph.cwd_buf.len == sizeof("/base"));
  size_t duplicate = graph.cwd_buf.len;
  memcpy(graph.cwd_buf.data + duplicate, graph.cwd_buf.data, duplicate);
  graph.cwd_buf.len += duplicate;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.nodes[second].cmd.cwd_offset = (uint32_t)duplicate;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse_cwd("cd /child && a; cd /base && b", "/base", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(test_path_continuation_matches_retained_argv) {
  static const char *const sources[] = {
      "test -e a\\\n",         "test a -nt b\\\n", "test -e \"$x\"\\\n",
      "echo $(test -e a\\\n)", "[ -e a ]\\\n",     "command test a -ot b\\\n",
      "test -e a\\\n; b",      "test -e a\\\nlong"};
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    ASSERT(find_doc(&graph, SHELL_DOC_FILE) >= 0);
  }
  pass_count++;
}

TEST(validation_rejects_unowned_multiword_file) {
  shell_dep_graph_t graph;
  ASSERT(parse("false && cat <f g", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int file = find_file_doc(&graph, "f");
  ASSERT(file >= 0);
  graph.nodes[file].doc.path_len = 3;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("false && cat <'f g'", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_overlapping_list_groups) {
  shell_dep_graph_t graph;
  ASSERT(parse("{ a; }; { b; }", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t first = UINT32_MAX, second = UINT32_MAX;
  for (uint32_t i = 0; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_GROUP) {
      if (first == UINT32_MAX)
        first = i;
      else
        second = i;
    }
  ASSERT(first != UINT32_MAX && second != UINT32_MAX);
  shell_dep_group_t *a = &graph.nodes[first].group;
  const shell_dep_group_t *b = &graph.nodes[second].group;
  a->length = (uint32_t)(b->start - a->start) + b->length;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("{ a; } | { b; }", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_duplicate_timing_occurrence) {
  shell_dep_graph_t graph;
  ASSERT(parse("time a; time b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int first = find_time(&graph), second = -1;
  ASSERT(first >= 0);
  for (uint32_t i = (uint32_t)first + 1; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_TIME)
      second = (int)i;
  ASSERT(second >= 0);
  const shell_dep_time_t *a = &graph.nodes[first].time;
  shell_dep_time_t *b = &graph.nodes[second].time;
  b->length += (uint32_t)(b->start - a->start);
  b->start = a->start;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("time { time a; }; time b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_timing_crossing_list_connector) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {
      "time a; b",     "time a && b",      "time a || b",
      "time a & b",    "time a; b; c",     "time a && b || c",
      "time a & b; c", "time a; x=1; c",   "time a; >out; c",
      "time a; b | c", "{ time a; b; c; }"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int first = find_first_cmd(&graph);
    int last = find_nth_cmd(&graph, count_type(&graph, SHELL_NODE_CMD) - 1);
    int timer = find_time(&graph);
    ASSERT(first >= 0 && last >= 0 && timer >= 0 && first != last);
    const shell_dep_cmd_t *a = &graph.nodes[first].cmd;
    shell_dep_cmd_t *b = &graph.nodes[last].cmd;
    shell_dep_time_t *t = &graph.nodes[timer].time;
    t->length = (uint32_t)(b->tokens[0] - t->start) + b->token_lens[0];
    b->pipeline_time_id = a->pipeline_time_id;
    b->pipeline_time_mode = a->pipeline_time_mode;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  /* The successor bounds the TIME span even without claiming membership. */
  ASSERT(parse("time a; b", &graph) == SHELL_DEP_OK);
  int successor = find_nth_cmd(&graph, 1);
  int timer = find_time(&graph);
  ASSERT(successor >= 0 && timer >= 0);
  shell_dep_time_t *time = &graph.nodes[timer].time;
  time->length = (uint32_t)(graph.nodes[successor].cmd.tokens[0] - time->start);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ++time->length;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("time a | b; time c", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_late_timing_target) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {
      "time a | b",     "time a >out | b <in", "time { a; } | b",
      "time ((1)) | b", "{ time a | b; }",     "time a | b | c",
      "time a | >out",  "time a | x=1",        "time x=1 | b",
      "time >out | b"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int last = find_nth_cmd(&graph, count_type(&graph, SHELL_NODE_CMD) - 1);
    int timer = find_time(&graph);
    uint32_t edge = round4_edge(&graph, SHELL_EDGE_TIME);
    ASSERT(last >= 0 && timer >= 0 && edge != UINT32_MAX);
    ASSERT(graph.edges[edge].from == (uint32_t)timer &&
           graph.edges[edge].to != (uint32_t)last &&
           graph.nodes[last].cmd.pipeline_time_id == (uint32_t)timer + 1);
    graph.edges[edge].to = (uint32_t)last;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  /* Valid pipelines can lack argv at the direct target or lose their byte
   * route between stages. Inner commands have independent timing scopes. */
  static const char *const valid[] = {"time >out | b",
                                      "time x=1 | b",
                                      "time a | >out",
                                      "time a | x=1",
                                      "time a >out | b <in; c",
                                      "time { time a; } | b; c",
                                      "time; b",
                                      "time cat <<EOF; b\nbody\nEOF\n"};
  for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); ++i) {
    ASSERT(parse(valid[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_conflicting_pipeline_negation) {
  shell_dep_graph_t graph;
  ASSERT(parse("! a | b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int second = find_nth_cmd(&graph, 1);
  ASSERT(second >= 0 && graph.nodes[second].cmd.pipeline_negation_count == 1);
  graph.nodes[second].cmd.pipeline_negation_count = 0;
  graph.nodes[second].cmd.pipeline_negated = false;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("! a | { b; }", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_conflicting_pipeline_background) {
  shell_dep_graph_t graph;
  ASSERT(parse("a | b & c", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int first = find_first_cmd(&graph);
  ASSERT(first >= 0 && graph.nodes[first].cmd.backgrounded);
  graph.nodes[first].cmd.backgrounded = false;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("a | b; c", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_fabricated_implicit_duplication) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {"a", "command echo x", "((1))"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int owner = find_first_cmd(&graph);
    ASSERT(owner >= 0 && !graph.nodes[owner].cmd.has_redirections);
    graph.edges[graph.edge_count++] =
        (shell_dep_edge_t){.from = (uint32_t)owner,
                           .to = (uint32_t)owner,
                           .type = SHELL_EDGE_FD_OPEN,
                           .dir = SHELL_DIR_FORWARD,
                           .flags = SHELL_DEP_EDGE_FLAG_FD_OPEN_DUP,
                           .source_fd = 1,
                           .target_fd = 2};
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("command exec |& cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_truncated_cross_scope_pipe_pair) {
  shell_dep_graph_t graph;
  ASSERT(parse("{ a | b; }; { c | d; }", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int a = find_first_cmd(&graph), c = find_nth_cmd(&graph, 2);
  ASSERT(a >= 0 && c >= 0);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  graph.nodes[a].cmd.pipe_stdout_target = (uint32_t)c;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_pipe_pair_at_list_boundary) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {"a | b; c | d", "a | b && c | d",
                                        "a | b || c | d"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int a = find_first_cmd(&graph), b = find_nth_cmd(&graph, 1);
    int c = find_nth_cmd(&graph, 2), d = find_nth_cmd(&graph, 3);
    ASSERT(a >= 0 && b >= 0 && c >= 0 && d >= 0);
    graph.nodes[a].cmd.pipe_stdout_target = (uint32_t)c;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    graph.nodes[a].cmd.pipe_stdout_target = (uint32_t)b;
    graph.nodes[d].cmd.pipe_stdin_source = (uint32_t)b;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_truncated_pipe_boundary_route_conflict) {
  shell_dep_graph_t graph;
  ASSERT(parse("a | b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int a = find_first_cmd(&graph), b = find_nth_cmd(&graph, 1);
  ASSERT(a >= 0 && b >= 0);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t read = round4_edge(&graph, SHELL_EDGE_READ);
  ASSERT(read != UINT32_MAX && graph.edges[read].to == (uint32_t)a);
  graph.edges[graph.edge_count] = graph.edges[read];
  graph.edges[graph.edge_count++].to = (uint32_t)b;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.edge_count--;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t write = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; ++i)
    if (graph.edges[i].type == SHELL_EDGE_WRITE &&
        graph.edges[i].source_fd == 1 && graph.edges[i].from == (uint32_t)b)
      write = i;
  ASSERT(write != UINT32_MAX);
  graph.edges[graph.edge_count] = graph.edges[write];
  graph.edges[graph.edge_count++].from = (uint32_t)a;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_conflicting_pipeline_timing) {
  shell_dep_graph_t graph;
  ASSERT(parse("time a | b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int b = find_nth_cmd(&graph, 1);
  ASSERT(b >= 0 && graph.nodes[b].cmd.pipeline_time_id);
  graph.nodes[b].cmd.pipeline_time_id = 0;
  graph.nodes[b].cmd.pipeline_time_mode = SHELL_PIPE_TIME_NONE;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  /* A dropped timing owner is different from a contradictory local mode. */
  graph.nodes[b].cmd.pipeline_time_mode =
      graph.nodes[find_first_cmd(&graph)].cmd.pipeline_time_mode;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_assignment_inside_predecessor) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {"export x=1; echo x",
                                        "{ export x=1; }; echo x"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t env = round4_edge(&graph, SHELL_EDGE_ENV);
    int owner = find_nth_cmd(&graph, 1);
    ASSERT(env != UINT32_MAX && owner >= 0);
    graph.edges[env].to = (uint32_t)owner;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("export x=1; y=2 echo x; { :; }; z=3 echo y", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_shared_static_comparison_span) {
  shell_dep_graph_t graph;
  ASSERT(parse("test /abc -nt /b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t left = round4_edge(&graph, SHELL_EDGE_FILE_LEFT);
  uint32_t right = round4_edge(&graph, SHELL_EDGE_FILE_RIGHT);
  ASSERT(left != UINT32_MAX && right != UINT32_MAX);
  const shell_dep_doc_t *a = &graph.nodes[graph.edges[left].to].doc;
  shell_dep_doc_t *b = &graph.nodes[graph.edges[right].to].doc;
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  b->path = a->path;
  b->path_len = a->path_len;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("test /abc -nt /abc", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_partial_retained_test_operand) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {"test -f /abc", "test /abc -nt /b"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge =
        round4_edge(&graph, i ? SHELL_EDGE_FILE_LEFT : SHELL_EDGE_FILE_TEST);
    ASSERT(edge != UINT32_MAX);
    shell_dep_doc_t *doc = &graph.nodes[graph.edges[edge].to].doc;
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(shell_dep_graph_validate(&graph).valid);
    doc->path_len--;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(truncated_group_redirect_prepass_is_not_published) {
  shell_dep_graph_t graph;
  static const struct {
    const char *source;
    uint32_t nodes, edges;
  } cases[] = {{"a; { :; } <\"\"", 2, SHELL_DEP_MAX_EDGES},
               {"a; ( : ) <\"\"", 2, SHELL_DEP_MAX_EDGES},
               {"a; case x in x) :;; esac <\"\"", 2, SHELL_DEP_MAX_EDGES},
               {"a; { :; } <<'EOF'\nbody\nEOF\n", 2, SHELL_DEP_MAX_EDGES},
               {"a; { :; } <\"\" <f", SHELL_DEP_MAX_NODES, 1},
               {"a; { :; } <f <<<x", SHELL_DEP_MAX_NODES, 1},
               {"a; { :; } <f <<EOF\nbody\nEOF\n", SHELL_DEP_MAX_NODES, 1}};
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
    limits.max_nodes = cases[i].nodes;
    limits.max_edges = cases[i].edges;
    ASSERT(shell_dep_graph_parse(cases[i].source, strlen(cases[i].source), ".",
                                 &limits, &graph) == SHELL_DEP_ETRUNC);
    ASSERT(graph.status & SHELL_DEP_STATUS_TRUNCATED);
    ASSERT(!(graph.status & SHELL_DEP_STATUS_ERROR));
    ASSERT(shell_dep_graph_validate(&graph).valid);
    ASSERT(graph.node_count == 0 && graph.edge_count == 0 &&
           graph.cwd_buf.len == 0);
  }
  pass_count++;
}

/* ARG spelling equality cannot substitute for physical source identity. */
TEST(validation_rejects_duplicate_physical_argument) {
  shell_dep_graph_t graph;
  ASSERT(parse("echo /a /a", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t first = UINT32_MAX, second = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; ++i) {
    if (graph.edges[i].type != SHELL_EDGE_ARG)
      continue;
    uint32_t doc = graph.nodes[graph.edges[i].to].type == SHELL_NODE_DOC
                       ? graph.edges[i].to
                       : graph.edges[i].from;
    if (first == UINT32_MAX)
      first = doc;
    else
      second = doc;
  }
  ASSERT(first != UINT32_MAX && second != UINT32_MAX);
  ASSERT(graph.nodes[first].doc.path != graph.nodes[second].doc.path);
  graph.nodes[second].doc.path = graph.nodes[first].doc.path;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_partial_retained_argument) {
  shell_dep_graph_t graph;
  ASSERT(parse("echo /abc", &graph) == SHELL_DEP_OK);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_ARG);
  ASSERT(edge != UINT32_MAX);
  shell_dep_doc_t *doc =
      &graph
           .nodes[graph.nodes[graph.edges[edge].to].type == SHELL_NODE_DOC
                      ? graph.edges[edge].to
                      : graph.edges[edge].from]
           .doc;
  doc->path_len--;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_overlapping_execution_spans) {
  static const char *const sources[] = {"echo x; echo y", "echo x && echo y",
                                        "echo x || echo y", "echo x | echo y",
                                        "echo x & echo y"};
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int a = find_first_cmd(&graph), b = find_nth_cmd(&graph, 1);
    ASSERT(a >= 0 && b >= 0);
    shell_dep_cmd_t *first = &graph.nodes[a].cmd;
    const shell_dep_cmd_t *second = &graph.nodes[b].cmd;
    ASSERT(first->token_count == 2 && second->token_count == 2);
    first->tokens[1] = second->tokens[0];
    first->token_lens[1] = second->token_lens[0];
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_concealed_bash_stdin_prefix) {
  static const char *const sources[] = {"bash -c x", "command bash script",
                                        "exec /bin/bash --help", "cat"};
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    int owner = find_first_cmd(&graph);
    ASSERT(owner >= 0 && shell_dep_graph_validate(&graph).valid);
    shell_dep_cmd_t *cmd = &graph.nodes[owner].cmd;
    ASSERT(cmd->stdin_code == SHELL_DEP_STDIN_CODE_NONE);
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    cmd->effective_command_known = false;
    cmd->effective_command_token = 0;
    cmd->effective_command_wrapper = SHELL_DEP_COMMAND_DIRECT;
    ASSERT(shell_dep_graph_validate(&graph).valid);
    cmd->stdin_code = SHELL_DEP_STDIN_CODE_EXECUTES;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    cmd->stdin_code = SHELL_DEP_STDIN_CODE_PARSES;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  /* A missing suffix can supply options or operands that change the mode. */
  ASSERT(parse("bash -n", &graph) == SHELL_DEP_OK);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_truncated_unknown_stdin_none) {
  static const char *const sources[] = {"\"$X\"",      "command \"$X\"",
                                        "exec \"$X\"", "sh",
                                        "command zsh", "exec sh"};
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    int owner = find_first_cmd(&graph);
    ASSERT(owner >= 0 && shell_dep_graph_validate(&graph).valid);
    shell_dep_cmd_t *cmd = &graph.nodes[owner].cmd;
    ASSERT(cmd->stdin_code == SHELL_DEP_STDIN_CODE_UNKNOWN);
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(shell_dep_graph_validate(&graph).valid);
    cmd->stdin_code = SHELL_DEP_STDIN_CODE_NONE;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  /* Do not treat an omitted wrapper operand as a known dynamic target. */
  ASSERT(parse("command", &graph) == SHELL_DEP_OK);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_cross_pipe_descriptor_route) {
  shell_dep_graph_t graph;
  ASSERT(parse("a | b; c | d", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t first = UINT32_MAX, second = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; ++i) {
    if (graph.edges[i].type != SHELL_EDGE_PIPE)
      continue;
    if (first == UINT32_MAX)
      first = i;
    else
      second = i;
  }
  ASSERT(first != UINT32_MAX && second != UINT32_MAX);
  ASSERT(graph.edges[first].source_fd == 1 &&
         graph.edges[first].target_fd == 0);
  graph.edges[first].to = graph.edges[second].to;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("{ a; b; } | { c; d; }", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_assignment_beyond_successor) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {"export x=1; export y=2",
                                        "export x=1 && export y=2"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int first = find_first_cmd(&graph), second = find_nth_cmd(&graph, 1);
    ASSERT(first >= 0 && second >= 0);
    uint32_t edge = UINT32_MAX;
    for (uint32_t j = 0; j < graph.edge_count; ++j)
      if (graph.edges[j].type == SHELL_EDGE_ENV &&
          graph.edges[j].to == (uint32_t)second) {
        edge = j;
        break;
      }
    ASSERT(edge != UINT32_MAX);
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(shell_dep_graph_validate(&graph).valid);
    graph.edges[edge].to = (uint32_t)first;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_partial_export_assignment) {
  shell_dep_graph_t graph;
  ASSERT(parse("export x=123", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_ENV);
  ASSERT(edge != UINT32_MAX);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  graph.nodes[graph.edges[edge].from].doc.value_len--;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("x=1 export y=", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_concealed_nonexport_assignment) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {
      "x=1 echo x=123", "x=1 command echo x=123", "x=1 exec echo x=123"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    uint32_t edge = round4_edge(&graph, SHELL_EDGE_ENV);
    ASSERT(edge != UINT32_MAX && shell_dep_graph_validate(&graph).valid);
    shell_dep_cmd_t *owner = &graph.nodes[graph.edges[edge].to].cmd;
    shell_dep_doc_t *doc = &graph.nodes[graph.edges[edge].from].doc;
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    owner->effective_command_known = false;
    owner->effective_command_token = 0;
    owner->effective_command_wrapper = SHELL_DEP_COMMAND_DIRECT;
    ASSERT(shell_dep_graph_validate(&graph).valid);
    doc->name = owner->tokens[owner->token_count - 1];
    doc->value = doc->name + 2;
    doc->value_len = 3;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("command export x=1", &graph) == SHELL_DEP_OK);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_ENV);
  ASSERT(edge != UINT32_MAX);
  shell_dep_cmd_t *owner = &graph.nodes[graph.edges[edge].to].cmd;
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  owner->effective_command_known = false;
  owner->effective_command_token = 0;
  owner->effective_command_wrapper = SHELL_DEP_COMMAND_DIRECT;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  /* A complete export word may be missing from the retained argv. */
  owner->token_count--;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_cross_group_assignment) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {"{ x=1 a; }; { b; }", "(x=1 a); (b)"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = round4_edge(&graph, SHELL_EDGE_ENV);
    int owner = find_nth_cmd(&graph, 1);
    ASSERT(edge != UINT32_MAX && owner >= 0);
    graph.edges[edge].to = (uint32_t)owner;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("{ x=1 a; { export y=; }; }", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_nonpersistent_exec_implicit_dup) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {
      "exec cat |& b", "command exec -c cat |& b", "exec -- cat |& b"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int owner = find_first_cmd(&graph);
    ASSERT(owner >= 0 && graph.edge_count < SHELL_DEP_MAX_EDGES);
    graph.edges[graph.edge_count++] =
        (shell_dep_edge_t){.from = (uint32_t)owner,
                           .to = (uint32_t)owner,
                           .type = SHELL_EDGE_FD_OPEN,
                           .dir = SHELL_DIR_FORWARD,
                           .source_fd = 1,
                           .target_fd = 2,
                           .flags = SHELL_DEP_EDGE_FLAG_FD_OPEN_DUP};
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  static const char *const valid[] = {"exec |& b", "exec -c |& b",
                                      "command exec |& b", "exec $x |& b"};
  for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); ++i) {
    ASSERT(parse(valid[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    ASSERT(round4_edge(&graph, SHELL_EDGE_FD_OPEN) != UINT32_MAX);
  }
  pass_count++;
}

TEST(validation_rejects_duplicate_static_file_test) {
  shell_dep_graph_t graph;
  ASSERT(parse("test -f /p", &graph) == SHELL_DEP_OK);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_FILE_TEST);
  ASSERT(edge != UINT32_MAX && shell_dep_graph_validate(&graph).valid);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(graph.node_count < SHELL_DEP_MAX_NODES &&
         graph.edge_count < SHELL_DEP_MAX_EDGES);
  graph.nodes[graph.node_count] = graph.nodes[graph.edges[edge].to];
  graph.edges[graph.edge_count] = graph.edges[edge];
  graph.edges[graph.edge_count++].to = graph.node_count++;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("test -f /p -a -f /p", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_process_route_against_local_pipe) {
  shell_dep_graph_t graph;
  ASSERT(parse("a | b; c > >(d)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int owner = find_first_cmd(&graph);
  ASSERT(owner >= 0);
  uint32_t edge;
  for (edge = 0; edge < graph.edge_count; ++edge)
    if (graph.edges[edge].type == SHELL_EDGE_WRITE &&
        graph.nodes[graph.edges[edge].to].type == SHELL_NODE_ENDPOINT)
      break;
  ASSERT(edge < graph.edge_count);
  graph.edges[edge].from = (uint32_t)owner;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("a | b; c < <(d)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  owner = find_nth_cmd(&graph, 1);
  ASSERT(owner >= 0);
  for (edge = 0; edge < graph.edge_count; ++edge)
    if (graph.edges[edge].type == SHELL_EDGE_SUBST &&
        graph.edges[edge].target_fd == 0)
      break;
  ASSERT(edge < graph.edge_count);
  graph.edges[edge].to = (uint32_t)owner;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  static const char *const valid[] = {"a > >(b) | c", "a | b < <(c)",
                                      "{ a; b; } > >(c) | d"};
  for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); ++i) {
    ASSERT(parse(valid[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_mixed_argument_resolution) {
  shell_dep_graph_t graph;
  ASSERT(parse("echo /$x", &graph) == SHELL_DEP_OK);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_ARG);
  ASSERT(edge != UINT32_MAX && shell_dep_graph_validate(&graph).valid);
  ASSERT(graph.node_count < SHELL_DEP_MAX_NODES &&
         graph.edge_count < SHELL_DEP_MAX_EDGES);
  shell_dep_doc_t *original = &graph.nodes[graph.edges[edge].to].doc;
  uint32_t copy = graph.node_count++;
  graph.nodes[copy] = graph.nodes[graph.edges[edge].to];
  shell_dep_doc_t *resolved = &graph.nodes[copy].doc;
  resolved->flags &= ~SHELL_DEP_DOC_FLAG_DYNAMIC_NAME;
  resolved->flags |= SHELL_DEP_DOC_FLAG_RESOLVED_PATH;
  resolved->value = "/a";
  resolved->value_len = 2;
  uint32_t copy_edge = graph.edge_count++;
  graph.edges[copy_edge] = graph.edges[edge];
  graph.edges[copy_edge].to = copy;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  shell_dep_edge_t tmp = graph.edges[edge];
  graph.edges[edge] = graph.edges[copy_edge];
  graph.edges[copy_edge] = tmp;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  /* Multiple resolved fields may legitimately share the same source word. */
  original->flags = resolved->flags;
  original->value = "/b";
  original->value_len = 2;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  graph.status &= ~SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_file_operands_crossing_pipe) {
  shell_dep_graph_t graph;
  static const struct {
    const char *source;
    shell_dep_edge_type_t type;
    unsigned occurrence;
  } cases[] = {{"a | echo /b", SHELL_EDGE_ARG, 0},
               {"test -f /a | test -f /b", SHELL_EDGE_FILE_TEST, 1},
               {"test /a -nt /b | test /c -nt /d", SHELL_EDGE_FILE_COMPARE, 1},
               {"a >out | echo /b", SHELL_EDGE_ARG, 0}};
  for (unsigned k = 0; k < sizeof(cases) / sizeof(cases[0]); ++k) {
    ASSERT(parse(cases[k].source, &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    unsigned occurrence = cases[k].occurrence;
    uint32_t edge;
    for (edge = 0; edge < graph.edge_count; ++edge)
      if (graph.edges[edge].type == cases[k].type && occurrence-- == 0)
        break;
    int owner = find_first_cmd(&graph);
    ASSERT(edge < graph.edge_count && owner >= 0);
    ASSERT(graph.edges[edge].from != (uint32_t)owner);
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(shell_dep_graph_validate(&graph).valid);
    graph.edges[edge].from = (uint32_t)owner;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_foreign_herestring_setup) {
  shell_dep_graph_t graph;
  const char *source = "a <<<x y <<<z; b <<<w";
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_FD_OPEN);
  int first = find_first_cmd(&graph), second = find_nth_cmd(&graph, 1);
  ASSERT(edge != UINT32_MAX && first >= 0 && second >= 0);
  ASSERT(graph.edges[edge].to == (uint32_t)first);
  shell_dep_doc_t *doc = &graph.nodes[graph.edges[edge].from].doc;
  ASSERT(doc->kind == SHELL_DOC_HERESTRING && doc->value_len == 1);
  ASSERT(graph.nodes[first].cmd.token_count == 2);
  const char *original = doc->value;
  doc->value = graph.nodes[first].cmd.tokens[1];
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  doc->value = original;
  graph.edges[edge].to = (uint32_t)second;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("a <<<x x <<<z", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_foreign_group_setup) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {"{ a; } >f >g; { b; } >h",
                                        "(a) <f <g; (b) <h",
                                        "{ a; } <<<x <<<z; { b; } <<<w"};
  for (unsigned k = 0; k < sizeof(sources) / sizeof(sources[0]); ++k) {
    ASSERT(parse(sources[k], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = round4_edge(&graph, SHELL_EDGE_FD_OPEN);
    ASSERT(edge != UINT32_MAX);
    uint32_t *owner =
        graph.nodes[graph.edges[edge].from].type == SHELL_NODE_GROUP
            ? &graph.edges[edge].from
            : &graph.edges[edge].to;
    ASSERT(graph.nodes[*owner].type == SHELL_NODE_GROUP);
    uint32_t other;
    for (other = 0; other < graph.node_count; ++other)
      if (graph.nodes[other].type == SHELL_NODE_GROUP && other != *owner)
        break;
    ASSERT(other < graph.node_count);
    *owner = other;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  static const char *const valid[] = {
      "{ { a; } >f >g; } >h >i", "if :; then a; fi >f >g", "(a) >f >g | b"};
  for (unsigned k = 0; k < sizeof(valid) / sizeof(valid[0]); ++k) {
    ASSERT(parse(valid[k], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_expression_body_as_setup_operand) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {"((1)) <f <g", "[[ x ]] <f <g",
                                        "((1)) <<<x <<<z", "[[ x ]] <<<f <<<g"};
  for (unsigned k = 0; k < sizeof(sources) / sizeof(sources[0]); ++k) {
    ASSERT(parse(sources[k], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = round4_edge(&graph, SHELL_EDGE_FD_OPEN);
    int owner = find_first_cmd(&graph);
    ASSERT(edge != UINT32_MAX && owner >= 0);
    ASSERT(graph.edges[edge].to == (uint32_t)owner);
    shell_dep_doc_t *doc = &graph.nodes[graph.edges[edge].from].doc;
    const shell_dep_cmd_t *cmd = &graph.nodes[owner].cmd;
    const char *word = cmd->kind == SHELL_COMMAND_ARITHMETIC
                           ? cmd->arithmetic_expression
                           : cmd->conditional_operands[0];
    if (doc->kind == SHELL_DOC_FILE) {
      doc->path = word;
      doc->path_len = 1;
    } else {
      ASSERT(doc->kind == SHELL_DOC_HERESTRING);
      doc->value = word;
      doc->value_len = 1;
    }
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_required_bash_stdin_absence) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {"bash -s --", "bash -ins --",
                                        "command bash -s argument",
                                        "exec bash -s --"};
  for (unsigned k = 0; k < sizeof(sources) / sizeof(sources[0]); ++k) {
    ASSERT(parse(sources[k], &graph) == SHELL_DEP_OK);
    int owner = find_first_cmd(&graph);
    ASSERT(owner >= 0 && shell_dep_graph_validate(&graph).valid);
    shell_dep_cmd_t *cmd = &graph.nodes[owner].cmd;
    ASSERT(cmd->stdin_code == SHELL_DEP_STDIN_CODE_EXECUTES ||
           cmd->stdin_code == SHELL_DEP_STDIN_CODE_PARSES);
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(shell_dep_graph_validate(&graph).valid);
    cmd->stdin_code = SHELL_DEP_STDIN_CODE_NONE;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    cmd->stdin_code = strstr(sources[k], "-ins") ? SHELL_DEP_STDIN_CODE_EXECUTES
                                                 : SHELL_DEP_STDIN_CODE_PARSES;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  /* Without -s a missing script operand can change stdin consumption. */
  ASSERT(parse("bash -- script", &graph) == SHELL_DEP_OK);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  graph.nodes[find_first_cmd(&graph)].cmd.token_count = 2;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  /* An unfinished option prefix may still acquire -c. */
  ASSERT(parse("bash -s -c x", &graph) == SHELL_DEP_OK);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  graph.nodes[find_first_cmd(&graph)].cmd.token_count = 2;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_inspection_wrapper_stdin_code) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {"command -v bash", "command -V bash",
                                        "command -p -v bash",
                                        "builtin command -v bash"};
  for (unsigned k = 0; k < sizeof(sources) / sizeof(sources[0]); ++k) {
    ASSERT(parse(sources[k], &graph) == SHELL_DEP_OK);
    int owner = find_first_cmd(&graph);
    ASSERT(owner >= 0 && shell_dep_graph_validate(&graph).valid);
    shell_dep_cmd_t *cmd = &graph.nodes[owner].cmd;
    ASSERT(cmd->stdin_code == SHELL_DEP_STDIN_CODE_NONE);
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(shell_dep_graph_validate(&graph).valid);
    cmd->stdin_code = SHELL_DEP_STDIN_CODE_EXECUTES;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    cmd->stdin_code = SHELL_DEP_STDIN_CODE_PARSES;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  /* A retained wrapper with no target is not necessarily inspection-only. */
  ASSERT(parse("command bash", &graph) == SHELL_DEP_OK);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  shell_dep_cmd_t *cmd = &graph.nodes[find_first_cmd(&graph)].cmd;
  cmd->token_count = 1;
  cmd->effective_command_known = false;
  cmd->effective_command_token = 0;
  cmd->effective_command_wrapper = SHELL_DEP_COMMAND_DIRECT;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_foreign_file_capture_operand) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {"echo $(<f); echo g", "echo $(<f) g",
                                        "[[ $(<f) == x ]]; echo g"};
  for (unsigned k = 0; k < sizeof(sources) / sizeof(sources[0]); ++k) {
    ASSERT(parse(sources[k], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = round4_edge(&graph, SHELL_EDGE_SUBST);
    ASSERT(edge != UINT32_MAX);
    ASSERT(graph.nodes[graph.edges[edge].from].type == SHELL_NODE_DOC &&
           graph.nodes[graph.edges[edge].to].type == SHELL_NODE_CMD);
    shell_dep_doc_t *doc = &graph.nodes[graph.edges[edge].from].doc;
    ASSERT(doc->kind == SHELL_DOC_FILE && doc->path_len == 1);
    doc->path = strrchr(sources[k], 'g');
    ASSERT(doc->path);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  static const char *const valid[] = {"echo $(<f) $(<f)", "echo \"$(<f)\"",
                                      "[[ $(<f) == x ]]", "x=$(<f) echo x",
                                      "echo >$(<f)"};
  for (unsigned k = 0; k < sizeof(valid) / sizeof(valid[0]); ++k) {
    ASSERT(parse(valid[k], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_branching_syntactic_pipe_pairs) {
  shell_dep_graph_t graph;
  for (unsigned join = 0; join < 2; ++join) {
    ASSERT(parse("a | b | c", &graph) == SHELL_DEP_OK);
    int a = find_nth_cmd(&graph, 0), b = find_nth_cmd(&graph, 1);
    int c = find_nth_cmd(&graph, 2);
    ASSERT(a >= 0 && b >= 0 && c >= 0);
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(shell_dep_graph_validate(&graph).valid);
    /* Remove a routed edge, not its retained peer's source metadata. */
    uint32_t edge = UINT32_MAX;
    for (uint32_t i = 0; i < graph.edge_count; ++i)
      if (graph.edges[i].type == SHELL_EDGE_PIPE &&
          graph.edges[i].from == (uint32_t)(join ? a : b)) {
        edge = i;
        break;
      }
    ASSERT(edge != UINT32_MAX);
    memmove(&graph.edges[edge], &graph.edges[edge + 1],
            (graph.edge_count - edge - 1) * sizeof(graph.edges[0]));
    --graph.edge_count;
    if (join) {
      graph.nodes[b].cmd.pipe_stdin_source = UINT32_MAX;
      graph.nodes[b].cmd.pipe_stdin_target = UINT32_MAX;
      ASSERT(shell_dep_graph_validate(&graph).valid);
      graph.nodes[a].cmd.pipe_stdout_target = (uint32_t)c;
    } else {
      graph.nodes[b].cmd.pipe_stdout_source = UINT32_MAX;
      graph.nodes[b].cmd.pipe_stdout_target = UINT32_MAX;
      ASSERT(shell_dep_graph_validate(&graph).valid);
      graph.nodes[c].cmd.pipe_stdin_source = (uint32_t)a;
    }
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  /* Multiple effective bindings may legitimately identify the same pair. */
  ASSERT(parse("a | { b; c; }", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("a >out | b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_cross_pipe_assignment) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {"export x=1 | b", "export x=1 >out | b",
                                        "export x=1 | export y=2"};
  for (unsigned k = 0; k < sizeof(sources) / sizeof(sources[0]); ++k) {
    ASSERT(parse(sources[k], &graph) == SHELL_DEP_OK);
    int first = find_nth_cmd(&graph, 0), second = find_nth_cmd(&graph, 1);
    ASSERT(first >= 0 && second >= 0);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = UINT32_MAX;
    for (uint32_t i = 0; i < graph.edge_count; ++i)
      if (graph.edges[i].type == SHELL_EDGE_ENV &&
          graph.edges[i].to == (uint32_t)(k == 2 ? second : first)) {
        edge = i;
        break;
      }
    ASSERT(edge != UINT32_MAX);
    if (k == 2)
      graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    graph.edges[edge].to = (uint32_t)(k == 2 ? first : second);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("x=1 a | y=2 b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_cross_group_file_operands) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {
      "{ echo /a; }; { echo /b; }", "(test -f /a); (test -f /b)",
      "{ test /a -nt /b; }; { test /c -nt /d; }"};
  static const shell_dep_edge_type_t types[] = {
      SHELL_EDGE_ARG, SHELL_EDGE_FILE_TEST, SHELL_EDGE_FILE_COMPARE};
  for (unsigned k = 0; k < sizeof(types) / sizeof(types[0]); ++k) {
    ASSERT(parse(sources[k], &graph) == SHELL_DEP_OK);
    int first = find_nth_cmd(&graph, 0), second = find_nth_cmd(&graph, 1);
    ASSERT(first >= 0 && second >= 0);
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = UINT32_MAX;
    for (uint32_t i = 0; i < graph.edge_count; ++i)
      if (graph.edges[i].type == types[k] &&
          graph.edges[i].from == (uint32_t)second) {
        edge = i;
        break;
      }
    ASSERT(edge != UINT32_MAX);
    graph.edges[edge].from = (uint32_t)first;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_duplicate_static_file_comparison) {
  shell_dep_graph_t graph;
  ASSERT(parse("test /a -nt /b", &graph) == SHELL_DEP_OK);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t compare = round4_edge(&graph, SHELL_EDGE_FILE_COMPARE);
  uint32_t left = round4_edge(&graph, SHELL_EDGE_FILE_LEFT);
  uint32_t right = round4_edge(&graph, SHELL_EDGE_FILE_RIGHT);
  ASSERT(compare != UINT32_MAX && left != UINT32_MAX && right != UINT32_MAX);
  ASSERT(graph.node_count <= SHELL_DEP_MAX_NODES - 3 &&
         graph.edge_count <= SHELL_DEP_MAX_EDGES - 3);
  uint32_t comparison_copy = graph.node_count++;
  uint32_t left_copy = graph.node_count++, right_copy = graph.node_count++;
  graph.nodes[comparison_copy] = graph.nodes[graph.edges[compare].to];
  graph.nodes[left_copy] = graph.nodes[graph.edges[left].to];
  graph.nodes[right_copy] = graph.nodes[graph.edges[right].to];
  graph.edges[graph.edge_count] = graph.edges[compare];
  graph.edges[graph.edge_count++].to = comparison_copy;
  graph.edges[graph.edge_count] = graph.edges[left];
  graph.edges[graph.edge_count].from = comparison_copy;
  graph.edges[graph.edge_count++].to = left_copy;
  graph.edges[graph.edge_count] = graph.edges[right];
  graph.edges[graph.edge_count].from = comparison_copy;
  graph.edges[graph.edge_count++].to = right_copy;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("test /a -nt /b -a /a -nt /b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_fixed_bash_stdin_mode_conflict) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {
      "bash -ins --", "command bash -i -n -s --", "exec bash -s --",
      "bash -is -o noexec argument", "bash -s -n +n --"};
  static const shell_dep_stdin_code_t modes[] = {
      SHELL_DEP_STDIN_CODE_PARSES, SHELL_DEP_STDIN_CODE_PARSES,
      SHELL_DEP_STDIN_CODE_EXECUTES, SHELL_DEP_STDIN_CODE_PARSES,
      SHELL_DEP_STDIN_CODE_EXECUTES};
  for (unsigned k = 0; k < sizeof(modes) / sizeof(modes[0]); ++k) {
    ASSERT(parse(sources[k], &graph) == SHELL_DEP_OK);
    int owner = find_first_cmd(&graph);
    ASSERT(owner >= 0 && graph.nodes[owner].cmd.stdin_code == modes[k]);
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(shell_dep_graph_validate(&graph).valid);
    graph.nodes[owner].cmd.stdin_code = modes[k] == SHELL_DEP_STDIN_CODE_PARSES
                                            ? SHELL_DEP_STDIN_CODE_EXECUTES
                                            : SHELL_DEP_STDIN_CODE_PARSES;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  /* Before option processing ends, an omitted +n or -n can change mode. */
  ASSERT(parse("bash -ns", &graph) == SHELL_DEP_OK);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  graph.nodes[find_first_cmd(&graph)].cmd.stdin_code =
      SHELL_DEP_STDIN_CODE_EXECUTES;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

/* Use actual argv truncation, then alter just the claimed consumption mode. */
static shell_dep_cmd_t *truncated_stdin_command(shell_dep_graph_t *graph,
                                                const char *source,
                                                unsigned retained) {
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.max_tokens_per_cmd = retained;
  ASSERT(shell_dep_graph_parse(source, strlen(source), "/", &limits, graph) ==
         SHELL_DEP_ETRUNC);
  ASSERT(graph->status & SHELL_DEP_STATUS_TRUNCATED);
  ASSERT(shell_dep_graph_validate(graph).valid);
  int owner = find_first_cmd(graph);
  ASSERT(owner >= 0);
  ASSERT(graph->nodes[owner].cmd.token_count == retained);
  return &graph->nodes[owner].cmd;
}

TEST(validation_rejects_retained_exec_option_error) {
  shell_dep_graph_t graph;
  static const struct {
    const char *source;
    unsigned retained;
  } cases[] = {
      {"exec -Z bash", 2},
      {"command exec -Z bash", 3},
      {"builtin exec -c -Z bash", 4},
      {"exec -a name -Z bash", 4},
  };
  for (unsigned k = 0; k < sizeof(cases) / sizeof(*cases); ++k) {
    shell_dep_cmd_t *cmd =
        truncated_stdin_command(&graph, cases[k].source, cases[k].retained);
    ASSERT(cmd->stdin_code == SHELL_DEP_STDIN_CODE_NONE);
    cmd->effective_command_known = false;
    cmd->effective_command_token = 0;
    cmd->effective_command_wrapper = SHELL_DEP_COMMAND_DIRECT;
    ASSERT(shell_dep_graph_validate(&graph).valid);
    cmd->stdin_code = SHELL_DEP_STDIN_CODE_EXECUTES;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    cmd->stdin_code = SHELL_DEP_STDIN_CODE_PARSES;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  /* An alias operand missing from the retained argv is not a terminal error. */
  shell_dep_cmd_t *cmd =
      truncated_stdin_command(&graph, "exec -a name bash", 2);
  cmd->effective_command_known = false;
  cmd->effective_command_token = 0;
  cmd->effective_command_wrapper = SHELL_DEP_COMMAND_DIRECT;
  ASSERT(cmd->stdin_code == SHELL_DEP_STDIN_CODE_EXECUTES);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_retained_exec_error_implicit_dup) {
  shell_dep_graph_t graph;
  shell_dep_cmd_t *cmd = truncated_stdin_command(&graph, "exec -Z arg |& b", 2);
  ASSERT(!cmd->has_redirections);
  int owner = find_first_cmd(&graph);
  ASSERT(owner >= 0 && graph.edge_count < SHELL_DEP_MAX_EDGES);
  ASSERT(round4_edge(&graph, SHELL_EDGE_FD_OPEN) == UINT32_MAX);
  graph.edges[graph.edge_count++] =
      (shell_dep_edge_t){.from = (uint32_t)owner,
                         .to = (uint32_t)owner,
                         .type = SHELL_EDGE_FD_OPEN,
                         .dir = SHELL_DIR_FORWARD,
                         .source_fd = 1,
                         .target_fd = 2,
                         .flags = SHELL_DEP_EDGE_FLAG_FD_OPEN_DUP};
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  /* An incomplete -a can still become a descriptor-only exec. */
  cmd = truncated_stdin_command(&graph, "exec -a name |& b", 2);
  ASSERT(!cmd->has_redirections);
  ASSERT(round4_edge(&graph, SHELL_EDGE_FD_OPEN) != UINT32_MAX);
  pass_count++;
}

TEST(validation_rejects_retained_command_string_stdin) {
  shell_dep_graph_t graph;
  static const struct {
    const char *source;
    unsigned retained;
  } cases[] = {
      {"bash -c :", 2},
      {"command bash -c :", 3},
      {"exec -a name bash -c :", 5},
      {"bash -c -- :", 3},
      {"bash -Dc :", 2},
  };
  for (unsigned k = 0; k < sizeof(cases) / sizeof(*cases); ++k) {
    shell_dep_cmd_t *cmd =
        truncated_stdin_command(&graph, cases[k].source, cases[k].retained);
    ASSERT(cmd->stdin_code == SHELL_DEP_STDIN_CODE_NONE);
    cmd->stdin_code = SHELL_DEP_STDIN_CODE_EXECUTES;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    cmd->stdin_code = SHELL_DEP_STDIN_CODE_PARSES;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_accepts_automatic_interactivity_after_dump_prefix) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {
      "bash -D -s --",
      "bash +D -s --",
      "bash --dump-strings -s --",
      "bash --dump-po-strings -s --",
      "bash -D +n -s --",
  };
  for (unsigned k = 0; k < sizeof(sources) / sizeof(*sources); ++k) {
    shell_dep_cmd_t *cmd = truncated_stdin_command(&graph, sources[k], 2);
    ASSERT(cmd->stdin_code == SHELL_DEP_STDIN_CODE_UNKNOWN);
    cmd->stdin_code = SHELL_DEP_STDIN_CODE_EXECUTES;
    ASSERT(shell_dep_graph_validate(&graph).valid);
    cmd->stdin_code = SHELL_DEP_STDIN_CODE_NONE;
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_retained_alias_mode_conflict) {
  shell_dep_graph_t graph;
  static const struct {
    const char *source;
    unsigned retained;
    shell_dep_stdin_code_t mode;
  } cases[] = {
      {"bash -n -- /dev/stdin a", 4, SHELL_DEP_STDIN_CODE_PARSES},
      {"bash /dev/stdin a", 2, SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash -n /dev/fd/0 a", 3, SHELL_DEP_STDIN_CODE_PARSES},
      {"bash -- \"$script\" a", 3, SHELL_DEP_STDIN_CODE_EXECUTES},
      {"bash --dump-strings -- /dev/stdin a", 4, SHELL_DEP_STDIN_CODE_PARSES},
  };
  for (unsigned k = 0; k < sizeof(cases) / sizeof(*cases); ++k) {
    shell_dep_cmd_t *cmd =
        truncated_stdin_command(&graph, cases[k].source, cases[k].retained);
    ASSERT(cmd->stdin_code == SHELL_DEP_STDIN_CODE_UNKNOWN);
    cmd->stdin_code = cases[k].mode;
    ASSERT(shell_dep_graph_validate(&graph).valid);
    cmd->stdin_code = cases[k].mode == SHELL_DEP_STDIN_CODE_PARSES
                          ? SHELL_DEP_STDIN_CODE_EXECUTES
                          : SHELL_DEP_STDIN_CODE_PARSES;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_foreign_file_setup_operand) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {"{ a >f x >g; }; { b >h; }",
                                        "a >f x >g; b >h", "a <f x <g; b <h",
                                        "a >f x >g | b >h"};
  for (unsigned k = 0; k < sizeof(sources) / sizeof(sources[0]); ++k) {
    ASSERT(parse(sources[k], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int second = find_nth_cmd(&graph, 1);
    uint32_t edge = round4_edge(&graph, SHELL_EDGE_FD_OPEN);
    ASSERT(second >= 0 && edge != UINT32_MAX);
    if (graph.nodes[graph.edges[edge].from].type == SHELL_NODE_CMD)
      graph.edges[edge].from = (uint32_t)second;
    else
      graph.edges[edge].to = (uint32_t)second;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("exec 3>f; a >&3; b >&3", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_argv_as_file_setup_operand) {
  shell_dep_graph_t graph;
  static const char *const sources[] = {"a >f x >g", "a <f x <g"};
  for (unsigned k = 0; k < sizeof(sources) / sizeof(sources[0]); ++k) {
    ASSERT(parse(sources[k], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int owner = find_first_cmd(&graph);
    uint32_t edge = round4_edge(&graph, SHELL_EDGE_FD_OPEN);
    ASSERT(owner >= 0 && edge != UINT32_MAX);
    uint32_t document = graph.edges[edge].from == (uint32_t)owner
                            ? graph.edges[edge].to
                            : graph.edges[edge].from;
    ASSERT(graph.nodes[document].type == SHELL_NODE_DOC &&
           graph.nodes[owner].cmd.token_count == 2);
    graph.nodes[document].doc.path = graph.nodes[owner].cmd.tokens[1];
    graph.nodes[document].doc.path_len = graph.nodes[owner].cmd.token_lens[1];
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    graph.status |= SHELL_DEP_STATUS_TRUNCATED;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  /* An identical spelling at a distinct source occurrence is legitimate. */
  ASSERT(parse("a >x x >g", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(timed_empty_stage_connector_scope) {
  static const char *const sources[] = {
      ": & time\nnext",
      ": && time\nnext",
      ": || time\nnext",
  };
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    shell_dep_graph_t graph = {0};
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int next = find_cmd_tokens(&graph, "next", NULL);
    ASSERT(next >= 0);
    for (uint32_t e = 0; e < graph.edge_count; e++) {
      const shell_dep_edge_t *edge = &graph.edges[e];
      if (edge->to == (uint32_t)next)
        ASSERT(edge->type != SHELL_EDGE_AND && edge->type != SHELL_EDGE_OR &&
               edge->type != SHELL_EDGE_BACKGROUND);
    }
  }
  pass_count++;
}

TEST(document_prefix_preserves_conditional_looking_argv) {
  static const struct {
    const char *source;
    uint32_t count;
  } cases[] = {
      {"<<<x [[ y ]] tail", 4},
      {"<<E [[ y ]]\nx\nE", 3},
      {">f [[ y ]]", 3},
  };
  static const char *const expected[] = {"[[", "y", "]]", "tail"};
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    shell_dep_graph_t graph = {0};
    ASSERT(parse(cases[i].source, &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int id = find_first_cmd(&graph);
    ASSERT(id >= 0);
    const shell_dep_cmd_t *cmd = &graph.nodes[id].cmd;
    ASSERT(cmd->kind == SHELL_COMMAND_SIMPLE);
    ASSERT(cmd->token_count == cases[i].count);
    for (uint32_t arg = 0; arg < cmd->token_count; arg++)
      ASSERT_STRN_EQ(cmd->tokens[arg], cmd->token_lens[arg], expected[arg]);
  }
  pass_count++;
}

TEST(truncated_case_selector_diagnostic) {
  static const char *const sources[] = {
      "case $((1)) in *) :;; esac",
      "case $((1/0)) in *) :;; esac",
      "case ${x:?} in *) :;; esac",
  };
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.cwd_buf_size = 3;
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    shell_dep_graph_t graph;
    ASSERT(shell_dep_graph_parse(sources[i], strlen(sources[i]), "/base",
                                 &limits, &graph) == SHELL_DEP_ETRUNC);
    ASSERT(graph.status & SHELL_DEP_STATUS_TRUNCATED);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(cwd_leading_parent_physical_fallback) {
  static const char *const sources[] = {
      "cd ../target && cat >out",
      "cd ./../target && cat >out",
      "cd '../../target' && cat >out",
      "cd /base/link && cd ../target && cat >out",
  };
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    shell_dep_graph_t graph;
    ASSERT(parse_cwd(sources[i], "/base/link", &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int cat = find_cmd_tokens(&graph, "cat", NULL);
    int file = find_file_doc(&graph, "out");
    ASSERT(cat >= 0 && !graph.nodes[cat].cmd.cwd_known);
    ASSERT(file >= 0 && !graph.nodes[file].doc.cwd_known);
    char identity[32] = "unchanged";
    shell_dep_file_identity_t facts;
    ASSERT(!shell_dep_doc_file_identity_write(
        &graph, &graph.nodes[file].doc, identity, sizeof(identity), &facts));
    ASSERT(strcmp(identity, "unchanged") == 0 && facts.length == 0);
  }
  pass_count++;
}

TEST(bash_stdin_code_inherited_posix_mode) {
  static const char *const sources[] = {
      "ENV=/dev/stdin bash -ic :",
      "export ENV=/dev/stdin; bash -ic :",
      "ENV=/dev/stdin bash +o posix -ic :",
  };
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    shell_dep_graph_t graph;
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int cmd = find_cmd_tokens(&graph, "bash", NULL);
    ASSERT(cmd >= 0);
    ASSERT(graph.nodes[cmd].cmd.stdin_code == SHELL_DEP_STDIN_CODE_UNKNOWN);
    graph.nodes[cmd].cmd.stdin_code = SHELL_DEP_STDIN_CODE_NONE;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_assignment_only_crossing_predecessor) {
  shell_dep_graph_t graph;
  ASSERT(parse("x=1; echo hi; y=2", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_ENV);
  int cmd = find_nth_cmd(&graph, 2);
  ASSERT(edge != UINT32_MAX && cmd >= 0);
  ASSERT(graph.edges[edge].to != (uint32_t)cmd);
  graph.edges[edge].to = (uint32_t)cmd;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_false_file_capture_operand) {
  const char *source = "echo \"$(<in)\" \"$(echo xx)\"";
  shell_dep_graph_t graph;
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int file = find_file_doc(&graph, "in");
  ASSERT(file >= 0);
  graph.nodes[file].doc.path = strstr(source, "xx");
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_file_capture_cwd_mismatch) {
  shell_dep_graph_t graph;
  ASSERT(parse_cwd("echo $(<in); cd /tmp && echo ok", "/base", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int file = find_file_doc(&graph, "in");
  ASSERT(file >= 0 && graph.nodes[file].doc.cwd_known);
  uint32_t offset = UINT32_MAX;
  for (uint32_t i = 0; i < graph.cwd_buf.len; ++i)
    if (!strcmp(graph.cwd_buf.data + i, "/tmp")) {
      offset = i;
      break;
    }
  ASSERT(offset != UINT32_MAX && offset != graph.nodes[file].doc.cwd_offset);
  graph.nodes[file].doc.cwd_offset = offset;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_nonselector_group_capture) {
  shell_dep_graph_t graph;
  ASSERT(parse("echo $(echo x); { :; }", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_SUBST);
  ASSERT(edge != UINT32_MAX);
  uint32_t group = 0;
  while (group < graph.node_count &&
         graph.nodes[group].type != SHELL_NODE_GROUP)
    ++group;
  ASSERT(group < graph.node_count && graph.edges[edge].to != group);
  graph.edges[edge].to = group;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_list_sibling_capture) {
  shell_dep_graph_t graph;
  ASSERT(parse("echo a; echo $(echo b)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_SUBST);
  int sibling = find_nth_cmd(&graph, 0);
  ASSERT(edge != UINT32_MAX && sibling >= 0);
  ASSERT(graph.edges[edge].from != (uint32_t)sibling);
  graph.edges[edge].from = (uint32_t)sibling;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(backtick_file_capture) {
  static const char *sources[] = {"echo \"`<in`\"", "cat <<<\"`<in`\"",
                                  "cat >\"`<in`\"", "cat <<EOF\n`<in`\nEOF\n",
                                  "case `0<in` in *) :;; esac"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    shell_dep_graph_t graph;
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int file = find_file_doc(&graph, "in");
    ASSERT(file >= 0);
    bool captured = false;
    for (uint32_t e = 0; e < graph.edge_count; ++e)
      captured |=
          graph.edges[e].from == (uint32_t)file &&
          graph.edges[e].type == SHELL_EDGE_SUBST &&
          (graph.edges[e].flags & (SHELL_DEP_EDGE_FLAG_SUBST_SHELL_WORD |
                                   SHELL_DEP_EDGE_FLAG_SUBST_DYNAMIC_NAME));
    ASSERT(captured);
  }
  pass_count++;
}

TEST(validation_rejects_retained_pipe_cycle_without_flow) {
  shell_dep_graph_t graph;
  ASSERT(parse("1>&- 2>&- | 0<&- 2>&-", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int a = find_nth_cmd(&graph, 0), b = find_nth_cmd(&graph, 1);
  ASSERT(a >= 0 && b >= 0);
  ASSERT(round4_edge(&graph, SHELL_EDGE_PIPE) == UINT32_MAX);
  graph.nodes[a].cmd.pipe_stdin_source = b;
  graph.nodes[a].cmd.pipe_stdin_target = a;
  graph.nodes[a].cmd.pipe_stdout_source = a;
  graph.nodes[a].cmd.pipe_stdout_target = b;
  graph.nodes[b].cmd.pipe_stdin_source = a;
  graph.nodes[b].cmd.pipe_stdin_target = b;
  graph.nodes[b].cmd.pipe_stdout_source = b;
  graph.nodes[b].cmd.pipe_stdout_target = a;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_false_document_capture_operand) {
  static const char *sources[] = {"cat >\"$(<in)$(echo xx)\"",
                                  "cat <<<\"$(<in)$(echo xx)\"",
                                  "cat <<EOF\n$(<in)$(echo xx)\nEOF\n"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    shell_dep_graph_t graph;
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int file = find_file_doc(&graph, "in");
    ASSERT(file >= 0);
    graph.nodes[file].doc.path = strstr(sources[i], "xx");
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_unreached_conditional_file_capture) {
  shell_dep_graph_t graph;
  ASSERT(parse("[[ $(<in) && ( \"\" && $(<xx) ) ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int reached = find_file_doc(&graph, "in");
  int skipped = find_file_doc(&graph, "xx");
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_SUBST);
  ASSERT(reached >= 0 && skipped >= 0 && edge != UINT32_MAX);
  ASSERT(graph.edges[edge].from == (uint32_t)reached);
  graph.edges[edge].from = (uint32_t)skipped;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ $(<in) && $(echo xx) ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_missing_direct_file_open_owner) {
  shell_dep_graph_t graph;
  const char *source = "cat >out";
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int file = find_file_doc(&graph, "out");
  ASSERT(file >= 0 && round4_edge(&graph, SHELL_EDGE_FD_OPEN) == UINT32_MAX);
  graph.nodes[file].doc.path = source;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat >out; cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  file = find_file_doc(&graph, "out");
  int owner = find_nth_cmd(&graph, 1);
  ASSERT(file >= 0 && owner >= 0);
  for (uint32_t i = 0; i < graph.edge_count; ++i)
    if (graph.edges[i].type == SHELL_EDGE_WRITE &&
        graph.edges[i].to == (uint32_t)file)
      graph.edges[i].from = (uint32_t)owner;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse_cwd("cat >out; cd /tmp && echo ok", "/base", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  file = find_file_doc(&graph, "out");
  owner = find_nth_cmd(&graph, 2);
  ASSERT(file >= 0 && owner >= 0);
  ASSERT(graph.nodes[owner].cmd.cwd_offset != graph.nodes[file].doc.cwd_offset);
  graph.nodes[file].doc.cwd_offset = graph.nodes[owner].cmd.cwd_offset;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_nonneighbor_word_capture) {
  shell_dep_graph_t graph;
  ASSERT(parse("echo $(echo a); echo b; echo c", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_SUBST);
  int unrelated = find_nth_cmd(&graph, 3);
  ASSERT(edge != UINT32_MAX && unrelated >= 0);
  graph.edges[edge].from = (uint32_t)unrelated;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_implicit_input_without_async_stage) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat &", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int command = find_first_cmd(&graph);
  int document = find_file_doc(&graph, "/dev/null");
  ASSERT(command >= 0 && document >= 0);
  ASSERT(graph.nodes[command].cmd.backgrounded);
  ASSERT(graph.nodes[document].doc.flags & SHELL_DEP_DOC_FLAG_IMPLICIT);
  graph.nodes[command].cmd.backgrounded = false;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("echo $(cat &)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("case $(cat) in x) :;; esac &", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

/* An inline input without separate setup must still have an opening owner. */
TEST(validation_rejects_missing_inline_input_owner) {
  static const char *sources[] = {"cat <<<word; cat",
                                  "cat <<EOF\nword\nEOF\ncat"};
  shell_dep_graph_t graph;
  for (size_t s = 0; s < sizeof(sources) / sizeof(sources[0]); ++s) {
    ASSERT(parse(sources[s], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = round4_edge(&graph, SHELL_EDGE_READ);
    int later = find_nth_cmd(&graph, 1);
    ASSERT(edge != UINT32_MAX && later >= 0);
    ASSERT(graph.nodes[graph.edges[edge].from].type == SHELL_NODE_DOC);
    ASSERT(round4_edge(&graph, SHELL_EDGE_FD_OPEN) == UINT32_MAX);
    graph.edges[edge].to = (uint32_t)later;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_filename_capture_cwd_mismatch) {
  shell_dep_graph_t graph;
  ASSERT(parse_cwd("cat >\"$(<in)\"; cd /tmp && :", "/base", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int file = find_file_doc(&graph, "in");
  int later = find_nth_cmd(&graph, 2);
  ASSERT(file >= 0 && later >= 0);
  ASSERT(graph.nodes[file].doc.cwd_known && graph.nodes[later].cmd.cwd_known);
  ASSERT(graph.nodes[file].doc.cwd_offset != graph.nodes[later].cmd.cwd_offset);
  graph.nodes[file].doc.cwd_offset = graph.nodes[later].cmd.cwd_offset;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_unrelated_filename_producer) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat >\"$(echo a)\"; echo b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_SUBST);
  int later = find_nth_cmd(&graph, 2);
  ASSERT(edge != UINT32_MAX && later >= 0);
  ASSERT(graph.edges[edge].flags == SHELL_DEP_EDGE_FLAG_SUBST_DYNAMIC_NAME);
  graph.edges[edge].from = (uint32_t)later;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_unrelated_process_word_producer) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat <(echo a); echo b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_SUBST);
  int later = find_nth_cmd(&graph, 2);
  ASSERT(edge != UINT32_MAX && later >= 0);
  ASSERT(graph.edges[edge].flags == 0 &&
         graph.edges[edge].target_fd == SHELL_DEP_FD_NONE);
  graph.edges[edge].from = (uint32_t)later;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_unrelated_selector_producer) {
  shell_dep_graph_t graph;
  ASSERT(parse("case $(echo a) in x) :;; esac; echo b; echo c", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_SUBST);
  int later = find_nth_cmd(&graph, 3);
  ASSERT(edge != UINT32_MAX && later >= 0);
  ASSERT(graph.nodes[graph.edges[edge].to].type == SHELL_NODE_GROUP);
  graph.edges[edge].from = (uint32_t)later;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_unrelated_collector_producer) {
  shell_dep_graph_t graph;
  ASSERT(parse("echo \"$(echo a; echo b)\"; echo c", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t capture = round4_edge(&graph, SHELL_EDGE_SUBST);
  int later = find_nth_cmd(&graph, 3);
  ASSERT(capture != UINT32_MAX && later >= 0);
  uint32_t collector = graph.edges[capture].from;
  ASSERT(graph.nodes[collector].type == SHELL_NODE_ENDPOINT);
  uint32_t producer = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; ++i)
    if (graph.edges[i].type == SHELL_EDGE_WRITE &&
        graph.edges[i].to == collector) {
      producer = i;
      break;
    }
  ASSERT(producer != UINT32_MAX);
  graph.edges[producer].from = (uint32_t)later;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_foreground_async_input) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat & cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int file = find_file_doc(&graph, "/dev/null");
  int later = find_nth_cmd(&graph, 1);
  ASSERT(file >= 0 && later >= 0 && !graph.nodes[later].cmd.backgrounded);
  uint32_t edge = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; ++i)
    if (graph.edges[i].type == SHELL_EDGE_READ &&
        graph.edges[i].from == (uint32_t)file) {
      edge = i;
      break;
    }
  ASSERT(edge != UINT32_MAX);
  graph.edges[edge].to = (uint32_t)later;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("echo \"$(cat)\" & cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
/* Twelve possible persistent stdout opens, all reaching one later command. */
TEST(resolved_route_publication_work_bound) {
  shell_dep_graph_t graph;
  char source[1024];
  size_t used = 0;
  for (unsigned i = 0; i < 11; ++i)
    used += (size_t)snprintf(source + used, sizeof(source) - used,
                             "%s x; then exec >f%u; ", i ? "elif" : "if", i);
  snprintf(source + used, sizeof(source) - used, "else exec >f11; fi; cat");
  shellsplit_test_source_scan_reset();
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  ASSERT(!(graph.status & SHELL_DEP_STATUS_TRUNCATED));
  ASSERT(shellsplit_test_metadata_work(
             SHELLSPLIT_TEST_WORK_RESOLVED_EDGE_SCAN) <= 40);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  unsigned routes = 0;
  for (uint32_t i = 0; i < graph.edge_count; ++i) {
    const shell_dep_edge_t *edge = &graph.edges[i];
    if (edge->type == SHELL_EDGE_WRITE && edge->source_fd == 1 &&
        graph.nodes[edge->to].type == SHELL_NODE_DOC &&
        graph.nodes[edge->from].type == SHELL_NODE_CMD) {
      const shell_dep_cmd_t *cmd = &graph.nodes[edge->from].cmd;
      if (cmd->token_count && cmd->token_lens[0] == 3 &&
          memcmp(cmd->tokens[0], "cat", 3) == 0)
        ++routes;
    }
  }
  ASSERT(routes == 12);
  pass_count++;
}
#endif

TEST(validation_rejects_conditional_capture_provenance) {
  shell_dep_graph_t graph;
  const char *sources[] = {"[[ $(echo a) ]]; echo b; echo c",
                           "[[ $(echo a) && ( \"\" && $(echo b) ) ]]"};
  for (unsigned i = 0; i < 2; ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = round4_edge(&graph, SHELL_EDGE_SUBST);
    int unrelated = find_nth_cmd(&graph, i ? 2 : 3);
    ASSERT(edge != UINT32_MAX && unrelated >= 0 &&
           graph.edges[edge].from != (uint32_t)unrelated);
    graph.edges[edge].from = (uint32_t)unrelated;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("[[ $(echo a; echo b) ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_inline_capture_cwd_mismatch) {
  shell_dep_graph_t graph;
  const char *sources[] = {
      "cat <<<\"$(<in)\"; cd /tmp && :", "cat <<EOF\n$(<in)\nEOF\ncd /tmp && :",
      "exec 3<<<\"$(<in)\"; cd /tmp && :"};
  for (unsigned i = 0; i < 3; ++i) {
    ASSERT(parse_cwd(sources[i], "/base", &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int file = find_file_doc(&graph, "in");
    int later = find_nth_cmd(&graph, 2);
    ASSERT(file >= 0 && later >= 0);
    ASSERT(graph.nodes[file].doc.cwd_known && graph.nodes[later].cmd.cwd_known);
    ASSERT(graph.nodes[file].doc.cwd_offset !=
           graph.nodes[later].cmd.cwd_offset);
    graph.nodes[file].doc.cwd_offset = graph.nodes[later].cmd.cwd_offset;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_descriptor_exec_body_io) {
  shell_dep_graph_t graph;
  const char *sources[] = {"exec >out", "exec <in", "command exec >out"};
  for (unsigned i = 0; i < 3; ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int file = find_file_doc(&graph, i == 1 ? "in" : "out");
    uint32_t setup = round4_edge(&graph, SHELL_EDGE_FD_OPEN);
    ASSERT(file >= 0 && setup != UINT32_MAX &&
           graph.edge_count < SHELL_DEP_MAX_EDGES);
    ASSERT(graph.nodes[file].doc.flags & SHELL_DEP_DOC_FLAG_TRANSIENT);
    graph.nodes[file].doc.flags &= ~SHELL_DEP_DOC_FLAG_TRANSIENT;
    graph.edges[graph.edge_count] = graph.edges[setup];
    graph.edges[graph.edge_count++].type =
        i == 1 ? SHELL_EDGE_READ : SHELL_EDGE_WRITE;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("builtin exec >out", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("exec >out; cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_pipe_binding_across_list) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat | cat; cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int first = find_nth_cmd(&graph, 0), second = find_nth_cmd(&graph, 1);
  int later = find_nth_cmd(&graph, 2);
  ASSERT(first >= 0 && second >= 0 && later >= 0);
  graph.nodes[later].cmd.pipe_stdin_source = (uint32_t)first;
  graph.nodes[later].cmd.pipe_stdin_target = (uint32_t)second;
  uint32_t read = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; ++i)
    if (graph.edges[i].type == SHELL_EDGE_READ &&
        graph.edges[i].to == (uint32_t)later && graph.edges[i].target_fd == 0) {
      read = i;
      break;
    }
  ASSERT(read != UINT32_MAX);
  graph.edges[read] = graph.edges[--graph.edge_count];
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

static uint32_t round10_fd(const shell_dep_graph_t *graph, unsigned number) {
  for (uint32_t i = 0; i < graph->node_count; ++i)
    if (graph->nodes[i].type == SHELL_NODE_FD &&
        graph->nodes[i].fd.number == number)
      return i;
  return UINT32_MAX;
}

static void round10_append(shell_dep_graph_t *graph, shell_dep_edge_type_t type,
                           uint32_t from, uint32_t to, uint32_t source_fd,
                           uint32_t target_fd) {
  ASSERT(from < graph->node_count && to < graph->node_count &&
         graph->edge_count < SHELL_DEP_MAX_EDGES);
  graph->edges[graph->edge_count++] =
      (shell_dep_edge_t){.type = type,
                         .from = from,
                         .to = to,
                         .source_fd = source_fd,
                         .target_fd = target_fd,
                         .dir = SHELL_DIR_FORWARD};
}

TEST(validation_rejects_missing_local_pipe_binding) {
  shell_dep_graph_t graph;
  for (unsigned side = 0; side < 2; ++side) {
    ASSERT(parse("cat | cat", &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int a = find_nth_cmd(&graph, 0), b = find_nth_cmd(&graph, 1);
    ASSERT(a >= 0 && b >= 0 &&
           round4_edge(&graph, SHELL_EDGE_PIPE) != UINT32_MAX);
    shell_dep_cmd_t *cmd = &graph.nodes[side ? b : a].cmd;
    if (side) {
      ASSERT(cmd->pipe_stdin_source == (uint32_t)a &&
             cmd->pipe_stdin_target == (uint32_t)b);
      cmd->pipe_stdin_source = cmd->pipe_stdin_target = UINT32_MAX;
    } else {
      ASSERT(cmd->pipe_stdout_source == (uint32_t)a &&
             cmd->pipe_stdout_target == (uint32_t)b);
      cmd->pipe_stdout_source = cmd->pipe_stdout_target = UINT32_MAX;
    }
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_wrong_side_of_local_pipe) {
  shell_dep_graph_t graph;
  for (unsigned side = 0; side < 2; ++side) {
    ASSERT(parse("cat | cat; cat", &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int a = find_nth_cmd(&graph, 0), b = find_nth_cmd(&graph, 1);
    ASSERT(a >= 0 && b >= 0);
    uint32_t boundary = round10_fd(&graph, side ? 1 : 0);
    ASSERT(boundary != UINT32_MAX);
    uint32_t edge = UINT32_MAX;
    for (uint32_t i = 0; i < graph.edge_count; ++i) {
      const shell_dep_edge_t *e = &graph.edges[i];
      if ((!side && e->type == SHELL_EDGE_READ && e->from == boundary &&
           e->to == (uint32_t)a) ||
          (side && e->type == SHELL_EDGE_WRITE && e->from == (uint32_t)b &&
           e->to == boundary)) {
        edge = i;
        break;
      }
    }
    ASSERT(edge != UINT32_MAX);
    graph.edges[edge] = graph.edges[--graph.edge_count];
    if (side) {
      graph.nodes[b].cmd.pipe_stdout_source = (uint32_t)a;
      graph.nodes[b].cmd.pipe_stdout_target = (uint32_t)b;
    } else {
      graph.nodes[a].cmd.pipe_stdin_source = (uint32_t)a;
      graph.nodes[a].cmd.pipe_stdin_target = (uint32_t)b;
    }
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_list_neighbor_pipe_flow) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat; cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int a = find_nth_cmd(&graph, 0), b = find_nth_cmd(&graph, 1);
  ASSERT(a >= 0 && b >= 0);
  round10_append(&graph, SHELL_EDGE_PIPE, a, b, 1, 0);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_descriptor_exec_pipe_flow) {
  shell_dep_graph_t graph;
  const char *sources[] = {"exec | cat", "cat | exec"};
  for (unsigned i = 0; i < 2; ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int a = find_nth_cmd(&graph, 0), b = find_nth_cmd(&graph, 1);
    ASSERT(a >= 0 && b >= 0);
    round10_append(&graph, SHELL_EDGE_PIPE, a, b, 1, 0);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_argvless_default_io) {
  shell_dep_graph_t graph;
  for (unsigned side = 0; side < 2; ++side) {
    ASSERT(parse("x=1; cat", &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int a = find_nth_cmd(&graph, 0);
    ASSERT(a >= 0 && !graph.nodes[a].cmd.token_count);
    uint32_t fd = round10_fd(&graph, side ? 1 : 0);
    ASSERT(fd != UINT32_MAX);
    if (side)
      round10_append(&graph, SHELL_EDGE_WRITE, a, fd, 1, SHELL_DEP_FD_NONE);
    else
      round10_append(&graph, SHELL_EDGE_READ, fd, a, SHELL_DEP_FD_NONE, 0);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("x=1 | cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse(">out", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_unselected_auxiliary_route) {
  shell_dep_graph_t graph;
  ASSERT(parse("exec 3>out; cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int file = find_file_doc(&graph, "out"), cat = find_nth_cmd(&graph, 1);
  ASSERT(file >= 0 && cat >= 0);
  graph.nodes[file].doc.flags &= ~SHELL_DEP_DOC_FLAG_TRANSIENT;
  round10_append(&graph, SHELL_EDGE_WRITE, cat, file, 4, SHELL_DEP_FD_NONE);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat; cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  cat = find_nth_cmd(&graph, 0);
  ASSERT(cat >= 0);
  round10_append(&graph, SHELL_EDGE_WRITE, cat, round10_fd(&graph, 1), 3,
                 SHELL_DEP_FD_NONE);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("exec 3>out; cat 4>&3", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("exec 3<in; read -u3 x", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_nonpersistent_open_escape) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat >out; cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int file = find_file_doc(&graph, "out"), cat = find_nth_cmd(&graph, 1);
  ASSERT(file >= 0 && cat >= 0);
  round10_append(&graph, SHELL_EDGE_WRITE, cat, file, 1, SHELL_DEP_FD_NONE);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("exec >out; cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("true 11>&- {f}>out 4>/missing/x || printf value >&$f",
               &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("exec {fd}>old || exit; : 3>new {fd}>&3 && exec 2>&$fd && "
               "time true",
               &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_process_route_list_scope) {
  shell_dep_graph_t graph;
  const char *sources[] = {"cat; exec 3< <(cat)", "cat; cat < <(cat)"};
  for (unsigned i = 0; i < 2; ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge =
        round4_edge(&graph, i ? SHELL_EDGE_SUBST : SHELL_EDGE_FD_OPEN);
    int first = find_nth_cmd(&graph, 0);
    ASSERT(edge != UINT32_MAX && first >= 0 &&
           graph.edges[edge].from != (uint32_t)first);
    graph.edges[edge].from = first;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("exec 3< <(cat); cat <&3", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_missing_both_pipe_bindings) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat | cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int a = find_nth_cmd(&graph, 0), b = find_nth_cmd(&graph, 1);
  ASSERT(a >= 0 && b >= 0 &&
         round4_edge(&graph, SHELL_EDGE_PIPE) != UINT32_MAX);
  graph.nodes[a].cmd.pipe_stdout_source =
      graph.nodes[a].cmd.pipe_stdout_target = UINT32_MAX;
  graph.nodes[b].cmd.pipe_stdin_source = graph.nodes[b].cmd.pipe_stdin_target =
      UINT32_MAX;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_plain_pipe_nonstdin_reader) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat | cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_PIPE);
  ASSERT(edge != UINT32_MAX && graph.edge_count < SHELL_DEP_MAX_EDGES);
  shell_dep_edge_t copy = graph.edges[edge];
  copy.target_fd = 1;
  graph.edges[graph.edge_count++] = copy;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat | cat 1<&0", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_conflicting_plain_stderr_routes) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat | cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_PIPE);
  ASSERT(edge != UINT32_MAX && graph.edge_count < SHELL_DEP_MAX_EDGES);
  shell_dep_edge_t copy = graph.edges[edge];
  copy.source_fd = 2;
  graph.edges[graph.edge_count++] = copy;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat |& cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("true |& wc -c & wait", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("echo ${x:?} |& cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_elided_document_scope_escape) {
  shell_dep_graph_t graph;
  const char *sources[] = {"cat <<<x; cat", "cat >out; cat; cat",
                           "cat <<EOF\nx\nEOF\ncat"};
  for (unsigned i = 0; i < 3; ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int first = find_nth_cmd(&graph, 0),
        later = find_nth_cmd(&graph, i == 1 ? 2 : 1);
    ASSERT(first >= 0 && later >= 0 && graph.edge_count < SHELL_DEP_MAX_EDGES);
    uint32_t edge = UINT32_MAX;
    for (uint32_t j = 0; j < graph.edge_count; ++j) {
      shell_dep_edge_t *e = &graph.edges[j];
      if ((i == 1 && e->type == SHELL_EDGE_WRITE &&
           e->from == (uint32_t)first &&
           graph.nodes[e->to].type == SHELL_NODE_DOC) ||
          (i != 1 && e->type == SHELL_EDGE_READ && e->to == (uint32_t)first &&
           graph.nodes[e->from].type == SHELL_NODE_DOC)) {
        edge = j;
        break;
      }
    }
    ASSERT(edge != UINT32_MAX);
    shell_dep_edge_t copy = graph.edges[edge];
    if (i == 1)
      copy.from = later;
    else
      copy.to = later;
    graph.edges[graph.edge_count++] = copy;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("exec <in; cat; cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("exec <<<x; cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("true <<<x >\"$(printf redirect >redirect-out; printf target)\"",
               &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_plain_closed_timing_report) {
  shell_dep_graph_t graph;
  ASSERT(parse("time cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int t = find_time(&graph);
  ASSERT(t >= 0);
  uint32_t edge = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; ++i)
    if (graph.edges[i].type == SHELL_EDGE_WRITE &&
        graph.edges[i].from == (uint32_t)t) {
      edge = i;
      break;
    }
  ASSERT(edge != UINT32_MAX);
  graph.edges[edge] = graph.edges[--graph.edge_count];
  graph.nodes[t].time.report_route = SHELL_TIME_REPORT_CLOSED;
  graph.nodes[t].time.report_route_flags = SHELL_TIME_REPORT_ROUTE_CLOSED;
  graph.nodes[t].time.report_target_fd = SHELL_DEP_FD_NONE;
  graph.nodes[t].time.report_external_fd_count = 0;
  memset(graph.nodes[t].time.report_external_fds, 0,
         sizeof(graph.nodes[t].time.report_external_fds));
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("exec 2>&-; time cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_excess_case_parameter_reads) {
  shell_dep_graph_t graph;
  ASSERT(parse("case \"$x\" in *) :;; esac", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_ENV);
  ASSERT(edge != UINT32_MAX && graph.edge_count < SHELL_DEP_MAX_EDGES &&
         graph.node_count < SHELL_DEP_MAX_NODES);
  shell_dep_edge_t copy = graph.edges[edge];
  ASSERT(copy.flags == SHELL_DEP_EDGE_FLAG_ENV_READ);
  graph.nodes[graph.node_count] = graph.nodes[copy.from];
  copy.from = graph.node_count++;
  graph.edges[graph.edge_count++] = copy;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("case \"$x$x\" in *) :;; esac", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_plain_wrong_inherited_anchor) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  for (uint32_t i = 0; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_FD && graph.nodes[i].fd.number != 0)
      graph.nodes[i].fd.number = 3 - graph.nodes[i].fd.number;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat 2>&1", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_plain_wrong_timing_route) {
  shell_dep_graph_t graph;
  ASSERT(parse("time cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int t = find_time(&graph);
  ASSERT(t >= 0);
  uint32_t report = UINT32_MAX, stdout_node = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; ++i)
    if (graph.edges[i].type == SHELL_EDGE_WRITE &&
        graph.edges[i].from == (uint32_t)t)
      report = i;
  for (uint32_t i = 0; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_FD && graph.nodes[i].fd.number == 1)
      stdout_node = i;
  ASSERT(report != UINT32_MAX && stdout_node != UINT32_MAX);
  graph.edges[report].to = stdout_node;
  graph.nodes[t].time.report_target_fd = 1;
  graph.nodes[t].time.report_external_fds[0] = 1;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("time cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  graph.edges[report] = graph.edges[--graph.edge_count];
  graph.nodes[t].time.report_route = SHELL_TIME_REPORT_UNAVAILABLE;
  graph.nodes[t].time.report_route_flags = SHELL_TIME_REPORT_ROUTE_UNAVAILABLE;
  graph.nodes[t].time.report_target_fd = SHELL_DEP_FD_NONE;
  graph.nodes[t].time.report_external_fd_count = 0;
  memset(graph.nodes[t].time.report_external_fds, 0,
         sizeof(graph.nodes[t].time.report_external_fds));
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("exec 2>&1; time cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("false && time cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_plain_wrong_async_descriptor) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat &", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t read = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; ++i)
    if (graph.edges[i].type == SHELL_EDGE_READ &&
        graph.nodes[graph.edges[i].from].type == SHELL_NODE_DOC &&
        (graph.nodes[graph.edges[i].from].doc.flags &
         SHELL_DEP_DOC_FLAG_IMPLICIT))
      read = i;
  ASSERT(read != UINT32_MAX);
  graph.edges[read].target_fd = 1;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat 3<&0 &", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_case_parameter_name_overcount) {
  shell_dep_graph_t graph;
  ASSERT(parse("case \"$x$y\" in *) :;; esac", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int x = -1, y = -1;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    shell_dep_node_t *node = &graph.nodes[i];
    if (node->type != SHELL_NODE_DOC || node->doc.kind != SHELL_DOC_ENVVAR)
      continue;
    if (node->doc.name_len == 1 && node->doc.name[0] == 'x')
      x = i;
    if (node->doc.name_len == 1 && node->doc.name[0] == 'y')
      y = i;
  }
  ASSERT(x >= 0 && y >= 0);
  graph.nodes[y].doc.name = graph.nodes[x].doc.name;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("case \"$x$x$y\" in *) :;; esac", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_plain_cwd_disagreement) {
  shell_dep_graph_t graph;
  ASSERT(parse_cwd("cat; cat", "/base", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int second = find_nth_cmd(&graph, 1);
  ASSERT(second >= 0 &&
         graph.cwd_buf.len + sizeof("/other") <= SHELL_DEP_CWD_BUF_SIZE);
  graph.nodes[second].cmd.cwd_offset = graph.cwd_buf.len;
  memcpy(graph.cwd_buf.data + graph.cwd_buf.len, "/other", sizeof("/other"));
  graph.cwd_buf.len += sizeof("/other");
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse_cwd("cd /tmp && cat", "/base", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_missing_reached_cd_transition) {
  shell_dep_graph_t graph;
  ASSERT(parse("cd /tmp", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_CWD);
  ASSERT(edge != UINT32_MAX);
  graph.edges[edge] = graph.edges[--graph.edge_count];
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("false && cd /tmp", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("exec cd /tmp", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_provably_skipped_plain_stage_flow) {
  shell_dep_graph_t graph;
  const char *sources[] = {"false && cat", "true || cat", "! true && cat"};
  for (unsigned i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int first = find_nth_cmd(&graph, 0), second = find_nth_cmd(&graph, 1);
    ASSERT(first >= 0 && second >= 0 && graph.edge_count < SHELL_DEP_MAX_EDGES);
    uint32_t edge = UINT32_MAX;
    for (uint32_t j = 0; j < graph.edge_count; ++j)
      if (graph.edges[j].type == SHELL_EDGE_WRITE &&
          graph.edges[j].from == (uint32_t)first &&
          graph.edges[j].source_fd == 1)
        edge = j;
    ASSERT(edge != UINT32_MAX);
    shell_dep_edge_t copy = graph.edges[edge];
    copy.from = second;
    graph.edges[graph.edge_count++] = copy;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("false || cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("false && true || cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_timing_reachability_conflict) {
  shell_dep_graph_t graph;
  ASSERT(parse("false && time cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int t = find_time(&graph);
  ASSERT(t >= 0);
  graph.nodes[t].time.report_route = SHELL_TIME_REPORT_EXTERNAL;
  graph.nodes[t].time.report_route_flags = SHELL_TIME_REPORT_ROUTE_EXTERNAL;
  graph.nodes[t].time.report_target_fd = 2;
  graph.nodes[t].time.report_external_fd_count = 1;
  graph.nodes[t].time.report_external_fds[0] = 2;
  round10_append(&graph, SHELL_EDGE_WRITE, t, round10_fd(&graph, 2), 2,
                 SHELL_DEP_FD_NONE);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat; time cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  t = find_time(&graph);
  ASSERT(t >= 0);
  uint32_t report = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; ++i)
    if (graph.edges[i].type == SHELL_EDGE_WRITE &&
        graph.edges[i].from == (uint32_t)t)
      report = i;
  ASSERT(report != UINT32_MAX);
  graph.edges[report] = graph.edges[--graph.edge_count];
  graph.nodes[t].time.report_route = SHELL_TIME_REPORT_UNAVAILABLE;
  graph.nodes[t].time.report_route_flags = SHELL_TIME_REPORT_ROUTE_UNAVAILABLE;
  graph.nodes[t].time.report_target_fd = SHELL_DEP_FD_NONE;
  graph.nodes[t].time.report_external_fd_count = 0;
  memset(graph.nodes[t].time.report_external_fds, 0,
         sizeof(graph.nodes[t].time.report_external_fds));
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat && time cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("false || time cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_missing_reached_plain_pipe_flow) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat | cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_PIPE);
  ASSERT(edge != UINT32_MAX);
  graph.edges[edge] = graph.edges[--graph.edge_count];
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  const char *valid[] = {"false && cat | cat", "cat | exec", "cat | read -n0 x",
                         "cat | cat <in", "cat |& cat"};
  for (unsigned i = 0; i < sizeof(valid) / sizeof(valid[0]); ++i) {
    ASSERT(parse(valid[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_skipped_cd_transition) {
  shell_dep_graph_t graph;
  ASSERT(parse("false && cd /tmp", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int cd = find_nth_cmd(&graph, 1);
  ASSERT(cd >= 0);
  round10_append(&graph, SHELL_EDGE_CWD, cd, cd, SHELL_DEP_FD_NONE,
                 SHELL_DEP_FD_NONE);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("false || cd /tmp", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("false |& cd . &", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_plain_cwd_certainty_loss) {
  shell_dep_graph_t graph;
  ASSERT(parse_cwd("cat; cat", "/base", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int second = find_nth_cmd(&graph, 1);
  ASSERT(second >= 0 && graph.nodes[second].cmd.cwd_known);
  graph.nodes[second].cmd.cwd_known = false;
  graph.nodes[second].cmd.cwd_absolute = false;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse_cwd("cd /tmp; cat", "/base", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat; cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_nonadjacent_process_list_route) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat < <(cat); cat; cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_SUBST);
  int later = find_nth_cmd(&graph, 3);
  ASSERT(edge != UINT32_MAX && later >= 0);
  graph.edges[edge].from = later;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat; cat; exec 3< <(cat)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  edge = round4_edge(&graph, SHELL_EDGE_FD_OPEN);
  int first = find_nth_cmd(&graph, 0);
  ASSERT(edge != UINT32_MAX && first >= 0);
  graph.edges[edge].from = first;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("exec 3< <(cat); cat <&3", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_excess_direct_command_parameter_reads) {
  shell_dep_graph_t graph;
  const char *sources[] = {"[[ x -eq 1 ]]", "test \"$x\" -eq 1",
                           "[[ -t \"$x\" ]]"};
  for (unsigned i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = round4_edge(&graph, SHELL_EDGE_ENV);
    ASSERT(edge != UINT32_MAX && graph.edge_count < SHELL_DEP_MAX_EDGES &&
           graph.node_count < SHELL_DEP_MAX_NODES);
    shell_dep_edge_t copy = graph.edges[edge];
    ASSERT(copy.flags == SHELL_DEP_EDGE_FLAG_ENV_READ);
    graph.nodes[graph.node_count] = graph.nodes[copy.from];
    copy.from = graph.node_count++;
    graph.edges[graph.edge_count++] = copy;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  const char *valid[] = {"[[ x+x -eq 0 ]]", "test \"$x\" = \"$x\"",
                         "[[ -t \"$x$x\" ]]", "[[ x -eq x ]]"};
  for (unsigned i = 0; i < sizeof(valid) / sizeof(valid[0]); ++i) {
    ASSERT(parse(valid[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_missing_plain_group_member) {
  shell_dep_graph_t graph;
  const char *sources[] = {"{ cat; }", "( cat )"};
  for (unsigned i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = round4_edge(&graph, SHELL_EDGE_GROUP);
    int child = find_nth_cmd(&graph, 0);
    ASSERT(edge != UINT32_MAX && child >= 0);
    graph.edges[edge] = graph.edges[--graph.edge_count];
    graph.nodes[child].cmd.group_depth = 0;
    graph.nodes[child].cmd.group_kinds = 0;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  const char *valid[] = {"cat; { cat; }", "{ echo $(cat); }", "{ cat; } >out",
                         "( cat; cat )", "{ cat; } | cat"};
  for (unsigned i = 0; i < sizeof(valid) / sizeof(valid[0]); ++i) {
    ASSERT(parse(valid[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

/* The public API accepts caller-owned output storage; it does not require
 * the caller to clear fields from an earlier parse. Poison only the ordinal
 * to avoid depending on invalid representations of unrelated fields. */
TEST(document_constructors_reset_execution_ordinal) {
  shell_dep_graph_t graph = {0};
  const char *sources[] = {
      "X=y cat",    "x=1",       "cat <<<hi",    "cat <<EOF\nhi\nEOF\n",
      "[[ -f a ]]", "test -f a", "test a -nt b", "[[ a -nt b ]]"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    for (uint32_t j = 0; j < SHELL_DEP_MAX_NODES; ++j)
      graph.nodes[j].execution_ordinal = UINT32_MAX;
    ASSERT(shell_dep_graph_parse(sources[i], strlen(sources[i]), ".", NULL,
                                 &graph) == SHELL_DEP_OK);
    ASSERT(count_type(&graph, SHELL_NODE_DOC) != 0);
    for (uint32_t j = 0; j < graph.node_count; ++j)
      ASSERT(graph.nodes[j].execution_ordinal == 0);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  /* Also exercise reuse of real graph storage, including in-range stale
   * ordinals that a simple upper-bound check would not detect. */
  const char *loop = "for x in /a /b; do cat \"$x\"; done";
  ASSERT(parse(loop, &graph) == SHELL_DEP_OK);
  ASSERT(graph.scalar_assignment_count == 2);
  ASSERT(shell_dep_graph_parse("X=y cat", 7, ".", NULL, &graph) ==
         SHELL_DEP_OK);
  ASSERT(graph.scalar_assignments == NULL && !graph.scalar_assignment_count);
  for (uint32_t j = 0; j < graph.node_count; ++j)
    ASSERT(graph.nodes[j].execution_ordinal == 0);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(loop_invalid_cwd_capacity_is_input_error) {
  shell_dep_graph_t graph;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.cwd_buf_size = 1;
  ASSERT(shellsplit_test_dep_limits(&limits, &limits));
  const char *sources[] = {":", "for x in a; do echo \"$x\"; done",
                           "while true; do break; done"};
  const shell_limits_t strict = {.max_subcommands = SHELL_MAX_SUBCOMMANDS,
                                 .strict_mode = true};
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    const char *source = sources[i];
    size_t length = strlen(source);
    ASSERT(parse("cat", &graph) == SHELL_DEP_OK);
    ASSERT(raw_dep_graph_parse(source, length, ".", &limits, &graph) ==
           SHELL_DEP_EINPUT);
    ASSERT(graph.status == SHELL_DEP_STATUS_ERROR && !graph.node_count &&
           !graph.edge_count && !graph.cwd_buf.len &&
           !graph.scalar_assignment_count && !graph.scalar_assignments);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    shell_parse_result_t fast = {0};
    ASSERT(shell_parse_fast(source, length, &strict, &fast) == SHELL_OK);
    ASSERT(raw_dep_graph_parse_with_fast(source, length, ".", &limits, &fast,
                                         &graph) == SHELL_DEP_EINPUT);
    uint8_t unresolved[SHELL_DEP_MAX_NODES];
    memset(unresolved, 1, sizeof(unresolved));
    ASSERT(shell_dep_graph_parse_resolved(source, length, ".", &limits, &graph,
                                          NULL, NULL,
                                          unresolved) == SHELL_DEP_EINPUT);
    ASSERT(graph.status == SHELL_DEP_STATUS_ERROR && !graph.node_count &&
           !graph.edge_count && !graph.cwd_buf.len &&
           !graph.scalar_assignment_count && !graph.scalar_assignments);
    for (size_t j = 0; j < sizeof(unresolved); ++j)
      ASSERT(unresolved[j] == 0);
  }
  pass_count++;
}

/* Use a genuine constructed loop graph for each mutation. Restore each
 * field so the subsequent rejection is independent of the preceding one. */
TEST(validation_rejects_malformed_scalar_assignments) {
  shell_dep_graph_t graph;
  ASSERT(parse("for x in /a /b; do cat \"$x\"; done; "
               "for y in /c; do cat \"$y\"; done",
               &graph) == SHELL_DEP_OK);
  ASSERT(graph.scalar_assignment_count == 3);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  shell_dep_scalar_assignment_t entries[3];
  memcpy(entries, graph.scalar_assignments, sizeof(entries));
  graph.scalar_assignments = entries;
  ASSERT(entries[0].variable_index == entries[1].variable_index &&
         entries[0].variable_index != entries[2].variable_index);

  uint32_t saved = entries[1].variable_index;
  entries[1].variable_index = entries[2].variable_index;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  entries[1].variable_index = saved;

  saved = entries[2].variable_index;
  entries[2].variable_index = entries[0].variable_index;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  entries[2].variable_index = saved;

  const char *name = entries[2].name;
  entries[2].name = "!";
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  entries[2].name = name;

  const char *value = entries[2].value;
  ASSERT(entries[2].value_len == 2);
  entries[2].value = "a\0";
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  entries[2].value = value;

  saved = entries[2].before_ordinal;
  ASSERT(saved == 3);
  entries[2].before_ordinal = 5;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  /* A final assignment can be retained through script exit, but it
   * cannot be moved after a command that used its value. */
  entries[2].before_ordinal = 4;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  entries[2].before_ordinal = saved;
  ASSERT(shell_dep_graph_validate(&graph).valid);

  /* Byte-identical names need not share backing storage. */
  name = entries[1].name;
  entries[1].name = "x";
  ASSERT(shell_dep_graph_validate(&graph).valid);
  entries[1].name = name;

  /* A genuine assignment after the last stage remains valid. */
  ASSERT(parse("for x in a; do :; done; for y in b; do "
               "for z in; do :; done; done",
               &graph) == SHELL_DEP_OK);
  ASSERT(graph.scalar_assignment_count == 2 &&
         graph.scalar_assignments[1].before_ordinal == 2);
  ASSERT(shell_dep_graph_validate(&graph).valid);

  /* Empty decoded scalar values are valid. */
  ASSERT(parse("for x in '' /a; do cat \"$x\"; done", &graph) == SHELL_DEP_OK);
  ASSERT(graph.scalar_assignment_count == 2 &&
         graph.scalar_assignments[0].value_len == 0);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_cross_occurrence_argument_document) {
  shell_dep_graph_t graph;
  ASSERT(parse("for x in /a /b; do cat \"$x\"; done", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_ARG);
  ASSERT(edge != UINT32_MAX);
  uint32_t doc = graph.edges[edge].from;
  if (graph.nodes[doc].type != SHELL_NODE_DOC)
    doc = graph.edges[edge].to;
  ASSERT(graph.nodes[doc].type == SHELL_NODE_DOC);
  uint32_t ordinal = graph.nodes[doc].execution_ordinal;
  ASSERT(ordinal == 1 || ordinal == 2);
  graph.nodes[doc].execution_ordinal = 0;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.nodes[doc].execution_ordinal = 3 - ordinal;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.nodes[doc].execution_ordinal = ordinal;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(heredoc_logical_header_framing) {
  shell_dep_graph_t graph;
  const char *sources[] = {"cat <<EOF \\\n $(echo hi)\nbody\nEOF\n",
                           "cat <<EOF \"foo\nbar\"\nbody\nEOF\n",
                           "cat <<EOF \\\n <<BAR\nbody\nEOF\nsecond\nBAR\n",
                           "{ cat; } <<EOF \\\n 2>err\nbody\nEOF\n"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    unsigned documents = 0;
    for (uint32_t j = 0; j < graph.node_count; ++j) {
      const shell_dep_node_t *node = &graph.nodes[j];
      if (node->type != SHELL_NODE_DOC || node->doc.kind != SHELL_DOC_HEREDOC)
        continue;
      if (node->doc.name_len == 3 && !memcmp(node->doc.name, "BAR", 3)) {
        ASSERT_STRN_EQ(node->doc.value, node->doc.value_len, "second\n");
      } else {
        ASSERT_STRN_EQ(node->doc.value, node->doc.value_len, "body\n");
      }
      documents++;
    }
    ASSERT(documents == (i == 2 ? 2u : 1u));
  }
  /* A delimiter-looking header line must not hide a real body dependency. */
  ASSERT(parse("cat <<EOF \"x\nEOF\ny\"\n$(cat <secret)\nEOF\n", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int body = find_doc(&graph, SHELL_DOC_HEREDOC);
  ASSERT(body >= 0 && find_file_doc(&graph, "secret") >= 0);
  ASSERT_STRN_EQ(graph.nodes[body].doc.value, graph.nodes[body].doc.value_len,
                 "$(cat <secret)\n");
  pass_count++;
}

static shell_expand_status_t
oversized_graph_resolution(const shell_expand_word_request_t *request,
                           const char **netargv, size_t *length,
                           void *context) {
  (void)request;
  unsigned *calls = context;
  ++*calls;
  static char payload[2006];
  memcpy(payload, "2000:", 5);
  memset(payload + 5, 'a', 2000);
  payload[2005] = ',';
  *netargv = payload;
  *length = sizeof(payload);
  return SHELL_EXPAND_RESOLVED;
}

TEST(resolved_graph_preserves_work_limit_status) {
  shell_dep_graph_t graph;
  shell_dep_limits_t limits;
  ASSERT(shellsplit_test_dep_limits(NULL, &limits));
  unsigned calls = 0;
  uint8_t unresolved[SHELL_DEP_MAX_NODES];
  const char *source = "echo \"$x\"";
  ASSERT(shell_dep_graph_parse_resolved(source, strlen(source), "/", &limits,
                                        &graph, oversized_graph_resolution,
                                        &calls,
                                        unresolved) == SHELL_DEP_ETRUNC);
  ASSERT(calls == 1);
  ASSERT(graph.status ==
         (SHELL_DEP_STATUS_TRUNCATED | SHELL_DEP_STATUS_WORK_LIMIT));
  ASSERT(!graph.node_count && !graph.edge_count && !graph.cwd_buf.len);
  ASSERT(!graph.scalar_assignments && !graph.scalar_assignment_count);
  for (size_t i = 0; i < sizeof(unresolved); ++i)
    ASSERT(unresolved[i] == 0);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

static void long_inherited_cwd(char *cwd, size_t length) {
  cwd[0] = '/';
  memset(cwd + 1, 'a', length - 1);
  cwd[length] = '\0';
}

TEST(dot_only_cd_reuses_cwd_identity) {
  shell_dep_graph_t graph;
  char cwd[16001];
  long_inherited_cwd(cwd, sizeof(cwd) - 1);
  const char *sources[] = {"cd .", "cd ././", "cd \"./\""};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse_cwd(sources[i], cwd, &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    ASSERT(graph.cwd_buf.len == sizeof(cwd));
    ASSERT(!strcmp(graph.cwd_buf.data, cwd));
  }
  pass_count++;
}

TEST(child_cwd_initialization_reuses_normalized_identity) {
  shell_dep_graph_t graph;
  char cwd[16001];
  long_inherited_cwd(cwd, sizeof(cwd) - 1);
  const char *sources[] = {"x=$(:)", "echo $(:) $(:)", "echo $(: $(:))"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse_cwd(sources[i], cwd, &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    ASSERT(graph.cwd_buf.len == sizeof(cwd));
    ASSERT(!strcmp(graph.cwd_buf.data, cwd));
    for (uint32_t j = 0; j < graph.node_count; ++j)
      if (graph.nodes[j].type == SHELL_NODE_CMD)
        ASSERT(graph.nodes[j].cmd.cwd_known &&
               graph.nodes[j].cmd.cwd_absolute &&
               graph.nodes[j].cmd.cwd_offset == 0);
  }
  pass_count++;
}

TEST(child_join_maps_inherited_cwd_directly) {
  shell_dep_graph_t graph;
  char cwd[SHELL_DEP_CWD_BUF_SIZE - 2];
  long_inherited_cwd(cwd, sizeof(cwd) - 1);
  const char *sources[] = {"$(:)", "`:`"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse_cwd(sources[i], cwd, &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    ASSERT(graph.cwd_buf.len == sizeof(cwd));
    ASSERT(!strcmp(graph.cwd_buf.data, cwd));
  }
  /* A child may inherit a nonzero offset, and may add new identities. */
  ASSERT(parse_cwd("cd /a && echo $(cd /b && cat <in)", "/root", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int file = find_file_doc(&graph, "in");
  ASSERT(file >= 0 && graph.nodes[file].doc.cwd_known);
  ASSERT_STR_EQ(graph.cwd_buf.data + graph.nodes[file].doc.cwd_offset, "/b");
  pass_count++;
}

typedef struct {
  unsigned calls;
  bool known, absolute;
  const char *expected_cwd;
  shell_expand_word_purpose_t purpose;
} group_cwd_request_expectation_t;

static shell_expand_status_t
check_group_cwd_request(const shell_expand_word_request_t *request,
                        const char **netargv, size_t *length, void *context) {
  (void)netargv;
  (void)length;
  group_cwd_request_expectation_t *expected = context;
  expected->calls++;
  ASSERT(request->purpose == expected->purpose);
  ASSERT(request->cwd_known == expected->known);
  ASSERT(request->cwd_absolute == expected->absolute);
  ASSERT((request->cwd != NULL) == expected->known);
  if (expected->known)
    ASSERT_STR_EQ(request->cwd, expected->expected_cwd);
  return SHELL_EXPAND_UNRESOLVED;
}

TEST(group_resolution_qualifies_absolute_cwd) {
  shell_dep_graph_t graph;
  shell_dep_limits_t limits;
  ASSERT(shellsplit_test_dep_limits(NULL, &limits));
  const char *sources[] = {"cd foo && { :; } >\"$p\"",
                           "cd foo && case \"$x\" in x) :;; esac",
                           "cd /a && { :; } >\"$p\""};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    group_cwd_request_expectation_t expected = {
        .known = i == 2,
        .absolute = i == 2,
        .expected_cwd = "/a",
        .purpose = i == 1 ? SHELL_EXPAND_WORD_CASE_SUBJECT
                          : SHELL_EXPAND_WORD_REDIRECT_PATH};
    ASSERT(shell_dep_graph_parse_resolved(
               sources[i], strlen(sources[i]), "/", &limits, &graph,
               check_group_cwd_request, &expected, NULL) == SHELL_DEP_OK);
    ASSERT(expected.calls == 1);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(nested_loop_join_reuses_root_cwd) {
  shell_dep_graph_t graph;
  char cwd[16002];
  long_inherited_cwd(cwd, sizeof(cwd) - 1);
  const char *source = "for i in a a a a a a a a; do "
                       "for j in b b b b b b b b; do :; done; done";
  ASSERT(parse_cwd(source, cwd, &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(graph.cwd_buf.len == sizeof(cwd));
  ASSERT(!strcmp(graph.cwd_buf.data, cwd));
  unsigned commands = 0;
  for (uint32_t j = 0; j < graph.node_count; ++j)
    if (graph.nodes[j].type == SHELL_NODE_CMD) {
      ASSERT(graph.nodes[j].execution_ordinal == ++commands);
      ASSERT(graph.nodes[j].cmd.cwd_known && graph.nodes[j].cmd.cwd_absolute &&
             graph.nodes[j].cmd.cwd_offset == 0);
    }
  ASSERT(commands == 64);
  pass_count++;
}

TEST(parent_cd_reuses_installed_prefix) {
  shell_dep_graph_t graph;
  char cwd[16002];
  long_inherited_cwd(cwd, sizeof(cwd) - 1);
  ASSERT(parse_cwd("cd ..", cwd, &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(graph.cwd_buf.len == sizeof(cwd) + 2);
  ASSERT_STR_EQ(graph.cwd_buf.data + sizeof(cwd), "/");
  const char *initial[] = {"/base/child", "../child", "..", "/", "child"};
  const char *parent[] = {"/base", "..", "../..", "/", "."};
  for (size_t i = 0; i < sizeof(initial) / sizeof(*initial); ++i) {
    ASSERT(parse_cwd("cd .. && :", initial[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int next = find_nth_cmd(&graph, 1);
    ASSERT(next >= 0);
    ASSERT(graph.nodes[next].cmd.cwd_known);
    ASSERT_STR_EQ(get_cwd_str(&graph, graph.nodes[next].cmd.cwd_offset),
                  parent[i]);
  }
  pass_count++;
}

#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
TEST(loop_lowering_normalizes_initial_cwd_once) {
  shell_dep_graph_t graph;
  char cwd[16002];
  long_inherited_cwd(cwd, sizeof(cwd) - 1);
  const char *source = "for i in a a a a a a a a; do "
                       "for j in b b b b b b b b; do :; done; done";
  shellsplit_test_source_scan_reset();
  ASSERT(parse_cwd(source, cwd, &graph) == SHELL_DEP_OK);
  size_t work =
      shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_PATH_NORMALIZATION);
  if (verbose)
    printf("CWD normalization visits: %zu; ", work);
  ASSERT(work <= 2 * strlen(cwd));
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}
#endif
TEST(validation_rejects_process_route_as_word_capture) {
  shell_dep_graph_t graph;
  const char *sources[] = {"cat <(echo a)", "cat <(echo a; echo b)",
                           "[[ x && <(echo a) ]]"};
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); ++j) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    unsigned found = 0;
    for (uint32_t i = 0; i < graph.edge_count; ++i) {
      shell_dep_edge_t *edge = &graph.edges[i];
      if (edge->type != SHELL_EDGE_SUBST ||
          edge->flags != SHELL_DEP_EDGE_FLAG_NONE ||
          edge->target_fd != SHELL_DEP_FD_NONE)
        continue;
      edge->flags = SHELL_DEP_EDGE_FLAG_SUBST_SHELL_WORD;
      ASSERT(!shell_dep_graph_validate(&graph).valid);
      edge->flags = SHELL_DEP_EDGE_FLAG_NONE;
      ++found;
    }
    ASSERT(found);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("cat $(echo a) <(echo b)", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}
TEST(validation_rejects_orphan_env_read_ordinals) {
  shell_dep_graph_t graph;
  const char *sources[] = {"x=1; [[ -v x ]] && cat", "test -v x",
                           "case \"$x\" in a) cat;; esac"};
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); ++j) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    unsigned found = 0;
    for (uint32_t i = 0; i < graph.edge_count; ++i) {
      shell_dep_edge_t *edge = &graph.edges[i];
      if (edge->type != SHELL_EDGE_ENV ||
          edge->flags != SHELL_DEP_EDGE_FLAG_ENV_READ)
        continue;
      shell_dep_node_t *node = &graph.nodes[edge->from];
      uint32_t saved = node->execution_ordinal;
      ASSERT(saved == graph.nodes[edge->to].execution_ordinal);
      node->execution_ordinal = saved + 1;
      ASSERT(!shell_dep_graph_validate(&graph).valid);
      node->execution_ordinal = saved;
      ++found;
    }
    ASSERT(found);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_ordinals_on_shared_resources) {
  shell_dep_graph_t graph;
  const char *sources[] = {"cat",      "X=y cat",    "cat <<<hi",   "{ cat; }",
                           "time cat", "[[ -f a ]]", "test a -nt b"};
  unsigned tested = 0;
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); ++j) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    for (uint32_t i = 0; i < graph.node_count; ++i) {
      shell_dep_node_t *node = &graph.nodes[i];
      if (node->type == SHELL_NODE_CMD)
        continue;
      ASSERT(node->execution_ordinal == 0);
      node->execution_ordinal = 1;
      ASSERT(!shell_dep_graph_validate(&graph).valid);
      node->execution_ordinal = 0;
      ++tested;
    }
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(tested);
  pass_count++;
}

TEST(validation_rejects_gaps_in_lowered_guard_ordinals) {
  shell_dep_graph_t graph;
  ASSERT(parse("while true; do :; break; done", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(graph.scalar_assignment_count == 0);
  int first = find_nth_cmd(&graph, 0);
  ASSERT(first >= 0 && graph.nodes[first].execution_ordinal == 1);
  graph.nodes[first].execution_ordinal = 2;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_noncanonical_cwd_pool) {
  shell_dep_graph_t graph;
  const char *invalid[] = {"/a/../b", "//base", "/base/.", "/base/", "a/../b"};
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    const char *initial = invalid[i][0] == '/' ? "/base" : "base";
    ASSERT(parse_cwd("cat ./x", initial, &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    strcpy(graph.cwd_buf.data, invalid[i]);
    graph.cwd_buf.len = strlen(invalid[i]) + 1;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  const char *valid[] = {"/", ".", "../..", "../../base", "base"};
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); ++i) {
    ASSERT(parse_cwd("cat", valid[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_lost_initial_cwd_certainty) {
  shell_dep_graph_t graph;
  ASSERT(parse_cwd("cat", "/base", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int command = find_nth_cmd(&graph, 0);
  ASSERT(command >= 0 && graph.nodes[command].cmd.cwd_known);
  graph.nodes[command].cmd.cwd_known = false;
  graph.nodes[command].cmd.cwd_absolute = false;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_missing_standalone_async_input) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat &", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int command = find_nth_cmd(&graph, 0);
  ASSERT(command >= 0 && !graph.nodes[command].cmd.backgrounded);
  graph.nodes[command].cmd.backgrounded = true;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

/* Reuse poisoned caller-owned storage to exercise active, inactive and
 * nested recursive parses, including a previous populated import table. */
TEST(recursive_stream_frame_reinitialization) {
  shell_dep_graph_t graph;
  memset(shellsplit_test_dep_workspace, 0xa5,
         sizeof(shellsplit_test_dep_workspace));
  const char *sources[] = {
      "exec 3>out; echo $(cat >&3)", "false && echo $(cat <in)",
      "echo $(echo $(cat <in))", "cat <(cat <in)", "cat < <(cat <in)"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

static void round5_remove_edge(shell_dep_graph_t *graph, uint32_t edge) {
  ASSERT(edge < graph->edge_count);
  --graph->edge_count;
  memmove(graph->edges + edge, graph->edges + edge + 1,
          (graph->edge_count - edge) * sizeof(graph->edges[0]));
}

TEST(validation_rejects_truncated_lowered_guard) {
  shell_dep_graph_t graph;
  ASSERT(parse("while true; do :; break; done", &graph) == SHELL_DEP_OK);
  ASSERT(graph.scalar_assignment_count == 0);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  graph.status |= SHELL_DEP_STATUS_TRUNCATED;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_missing_lowered_bridge) {
  shell_dep_graph_t graph;
  const char *sources[] = {"for x in a b; do cat; done",
                           "while true; do :; break; done",
                           "for x in a b; do cat | cat; done"};
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); ++j) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t bridge = UINT32_MAX;
    for (uint32_t e = 0; e < graph.edge_count; ++e) {
      const shell_dep_edge_t *edge = &graph.edges[e];
      if (edge->type == SHELL_EDGE_SEQ &&
          graph.nodes[edge->from].execution_ordinal !=
              graph.nodes[edge->to].execution_ordinal) {
        bridge = e;
        break;
      }
    }
    round5_remove_edge(&graph, bridge);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_backgrounded_lowered_stage) {
  shell_dep_graph_t graph;
  ASSERT(parse("for x in a b; do cat; done", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int command = find_nth_cmd(&graph, 1);
  ASSERT(command >= 0);
  graph.nodes[command].cmd.backgrounded = true;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_plain_cwd_absolute_disagreement) {
  shell_dep_graph_t graph;
  ASSERT(parse_cwd("cat; cat", "/base", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int command = find_nth_cmd(&graph, 1);
  ASSERT(command >= 0 && graph.nodes[command].cmd.cwd_absolute);
  graph.nodes[command].cmd.cwd_absolute = false;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse_cwd("cat; cat", "base", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_missing_static_file_observation) {
  shell_dep_graph_t graph;
  ASSERT(parse("[[ -f a ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  round5_remove_edge(&graph, round4_edge(&graph, SHELL_EDGE_FILE_TEST));
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ a -nt b ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(graph.nodes[0].type == SHELL_NODE_CMD);
  graph.node_count = 1;
  graph.edge_count = 0;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  const char *controls[] = {"[[ -f '' ]]", "[[ -f $x ]]", "false && [[ -f a ]]",
                            "[[ '' -nt b ]]"};
  for (size_t i = 0; i < sizeof(controls) / sizeof(*controls); ++i) {
    ASSERT(parse(controls[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_missing_plain_standard_routes) {
  shell_dep_graph_t graph;
  for (uint32_t fd = 0; fd < 3; ++fd) {
    ASSERT(parse("cat; cat", &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t removed = UINT32_MAX;
    int command = find_nth_cmd(&graph, 1);
    ASSERT(command >= 0);
    for (uint32_t e = 0; e < graph.edge_count; ++e) {
      const shell_dep_edge_t *edge = &graph.edges[e];
      if ((fd == 0 && edge->type == SHELL_EDGE_READ &&
           edge->to == (uint32_t)command && edge->target_fd == 0) ||
          (fd != 0 && edge->type == SHELL_EDGE_WRITE &&
           edge->from == (uint32_t)command && edge->source_fd == fd)) {
        removed = e;
        break;
      }
    }
    round5_remove_edge(&graph, removed);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  const char *controls[] = {"false && cat", "cat | cat",     "cat & cat",
                            "cat <in; cat", "exec cat; cat", "command cat"};
  for (size_t i = 0; i < sizeof(controls) / sizeof(*controls); ++i) {
    ASSERT(parse(controls[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

/* Recursive frames and the output graph are caller-owned scratch. Only
 * retained graph metadata, not inactive union bytes, must be initialized. */
TEST(graph_initialization_without_bulk_clear) {
  static shell_dep_graph_t a, b;
  const char *sources[] = {"echo $(cat <in)",
                           "echo $(echo $(cat <in))",
                           "echo $(X=y cat)",
                           "echo $(test a -nt b)",
                           "echo $(cat <<<hi)",
                           "false && echo $(cat <in)",
                           "cat <(cat <in)",
                           "time echo $(cat <in)",
                           "echo $(cd /child && cat <in); cat <out",
                           "for x in a b; do cat \"$x\"; done"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    const char *source = sources[i];
    memset(shellsplit_test_dep_workspace, 0,
           sizeof(shellsplit_test_dep_workspace));
    memset(&a, 0, sizeof(a));
    ASSERT(shell_dep_graph_parse(source, strlen(source), "/base", NULL, &a) ==
           SHELL_DEP_OK);
    /* The loop assignment table borrows workspace, so compare loop
     * occurrences with the ordinary validator rather than reusing a's table. */
    ASSERT(shell_dep_graph_validate(&a).valid);
    memset(shellsplit_test_dep_workspace, 0xa5,
           sizeof(shellsplit_test_dep_workspace));
    memset(&b, 0xa5, sizeof(b));
    ASSERT(shell_dep_graph_parse(source, strlen(source), "/base", NULL, &b) ==
           SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&b).valid);
    if (!a.scalar_assignment_count)
      ASSERT(shellsplit_test_graph_equal(&a, &b));
  }
  pass_count++;
}

/* Contextual stdin facts must still be replayed through every kind of
 * graph join, even when no other command in the root needs that replay. */
TEST(startup_candidate_join_propagation) {
  const char *sources[] = {"export BASH_ENV=/dev/stdin; echo $(bash -c :)",
                           "export BASH_ENV=/dev/stdin; cat <(bash -c :)",
                           "echo $(bash stdin)",
                           "for i in a b; do bash stdin; done"};
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse_cwd(sources[i], "/dev", &graph) == SHELL_DEP_OK);
    unsigned count = 0;
    for (uint32_t j = 0; j < graph.node_count; ++j) {
      const shell_dep_node_t *node = &graph.nodes[j];
      if (node->type == SHELL_NODE_CMD && node->cmd.token_count &&
          node->cmd.token_lens[0] == 4 &&
          !memcmp(node->cmd.tokens[0], "bash", 4)) {
        ASSERT(node->cmd.stdin_code == SHELL_DEP_STDIN_CODE_UNKNOWN);
        ++count;
      }
    }
    ASSERT(count == (i == 3 ? 2u : 1u));
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
TEST(startup_replay_skipped_without_candidates) {
  const char *sources[] = {"export X=y; cat <in; echo $(cat)",
                           "for i in a b; do cat; done", "bash -s"};
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    shellsplit_test_source_scan_reset();
    ASSERT(parse_cwd(sources[i], "/base", &graph) == SHELL_DEP_OK);
    size_t work =
        shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_STARTUP_REPLAY);
    if (verbose)
      printf("startup replay visits: %zu; ", work);
    ASSERT(work == 0);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(nonalias_operands_skip_path_normalization) {
  shell_dep_graph_t graph;
  const char *source = "bash script alpha beta gamma path/to/file";
  shellsplit_test_source_scan_reset();
  ASSERT(parse_cwd(source, "/base", &graph) == SHELL_DEP_OK);
  size_t work =
      shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_PATH_NORMALIZATION);
  if (verbose)
    printf("path normalization visits: %zu; ", work);
  ASSERT(work == strlen("/base"));
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

/* Ancestor-prefix scans depend on unique retained CWD bytes, not on how
 * many Bash operands refer to the same directory. Count both the initial
 * length scan and the backward traversal so hidden work is not ignored. */
TEST(startup_parent_alias_scaling) {
  shell_dep_graph_t graph;
  char cwd[12006] = "/dev/", source[512] = "";
  memset(cwd + 5, 'a', sizeof(cwd) - 6);
  cwd[sizeof(cwd) - 1] = '\0';
  size_t previous = 0;
  for (unsigned count = 1; count <= 32; count *= 2) {
    source[0] = '\0';
    for (unsigned i = 0; i < count; ++i)
      strcat(source, "bash ../fd/0; ");
    shellsplit_test_source_scan_reset();
    ASSERT(parse_cwd(source, cwd, &graph) == SHELL_DEP_OK);
    size_t work =
        shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_PATH_NORMALIZATION);
    if (verbose)
      printf("%u commands: %zu path visits; ", count, work);
    ASSERT(work >= 2 * (sizeof(cwd) - 1));
    ASSERT(work <= 3 * (sizeof(cwd) - 1) + strlen(source));
    if (previous)
      ASSERT(work <= previous + strlen(source));
    previous = work;
    ASSERT(count_type(&graph, SHELL_NODE_CMD) == count);
    for (unsigned i = 0; i < count; ++i) {
      int node = find_nth_cmd(&graph, i);
      ASSERT(node >= 0);
      ASSERT(graph.nodes[node].cmd.stdin_code == SHELL_DEP_STDIN_CODE_UNKNOWN);
    }
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  /* A second parent query extends an entry lazily; changing CWD creates a
   * different key. Returning to the original CWD reuses the first entry. */
  ASSERT(parse_cwd("bash ../fd/0 && bash ../../fd/0 && cd /tmp/a && "
                   "bash ../fd/0 && cd /dev/a/b && bash ../../fd/0",
                   "/dev/a/b", &graph) == SHELL_DEP_OK);
  const unsigned ordinals[] = {0, 1, 3, 5};
  for (unsigned i = 0; i < sizeof(ordinals) / sizeof(*ordinals); ++i) {
    int node = find_nth_cmd(&graph, ordinals[i]);
    ASSERT(node >= 0 && graph.nodes[node].cmd.cwd_known);
    ASSERT(graph.nodes[node].cmd.stdin_code ==
           (i % 2 ? SHELL_DEP_STDIN_CODE_UNKNOWN : SHELL_DEP_STDIN_CODE_NONE));
  }
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

#endif

/* Remove a node and its edges from the isolated fixtures below. These
 * fixtures have no group, time, or pipe endpoint indices to remap. */
static void round8_remove_node(shell_dep_graph_t *graph, uint32_t node) {
  ASSERT(node < graph->node_count);
  for (uint32_t i = 0; i < graph->edge_count;) {
    shell_dep_edge_t *edge = &graph->edges[i];
    if (edge->from == node || edge->to == node) {
      round5_remove_edge(graph, i);
      continue;
    }
    if (edge->from > node)
      --edge->from;
    if (edge->to > node)
      --edge->to;
    ++i;
  }
  --graph->node_count;
  memmove(graph->nodes + node, graph->nodes + node + 1,
          (graph->node_count - node) * sizeof(graph->nodes[0]));
}

/* An execution ordinal requires the command topology produced by bounded
 * lowering. Start from
 * genuine graphs and alter only the externally supplied ordinal metadata. */
TEST(validation_rejects_ordinals_on_ordinary_topology) {
  static const char *const sources[] = {
      "cd /tmp",
      "read x",
      "$x foo",
      "x=1",
      "echo $(true)",
      "false && echo ok",
      "false || echo ok",
      "break 2",
      "break; echo ok",
      "X=y echo ok",
      "continue 2",
      "continue; echo ok",
      "echo a | continue",
      "continue | echo a",
  };
  shell_dep_graph_t graph;
  for (size_t k = 0; k < sizeof(sources) / sizeof(*sources); ++k) {
    ASSERT(parse(sources[k], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    for (uint32_t i = 0; i < graph.node_count; ++i) {
      shell_dep_node_t *node = &graph.nodes[i];
      if (node->type == SHELL_NODE_CMD ||
          (node->type == SHELL_NODE_DOC && node->doc.kind == SHELL_DOC_FILE))
        node->execution_ordinal = 1;
    }
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_missing_lowered_links) {
  shell_dep_graph_t graph;
  static const struct {
    const char *source;
    shell_dep_edge_type_t edge;
  } cases[] = {{"for i in a; do echo a; echo b; done", SHELL_EDGE_SEQ},
               {"for i in a; do : | true; done", SHELL_EDGE_PIPE}};
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    ASSERT(parse(cases[i].source, &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = round4_edge(&graph, cases[i].edge);
    ASSERT(edge != UINT32_MAX);
    round5_remove_edge(&graph, edge);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

/* A combined pipe has two byte routes, but one control predecessor.
 * Removing either route must not be mistaken for a valid graph of lowered
 * commands. */
TEST(validation_checks_combined_pipe_in_lowered_loop) {
  shell_dep_graph_t graph;
  const char *source = "for i in /a /b; do cat \"$i\" |& cat; done";
  for (uint32_t fd = 1; fd <= 2; ++fd) {
    ASSERT(parse(source, &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = UINT32_MAX;
    for (uint32_t i = 0; i < graph.edge_count; ++i)
      if (graph.edges[i].type == SHELL_EDGE_PIPE &&
          graph.edges[i].source_fd == fd) {
        edge = i;
        break;
      }
    ASSERT(edge != UINT32_MAX);
    round5_remove_edge(&graph, edge);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

/* A dynamic argument must not disable validation of invariant shell state.
 * Append a real normalized CWD entry, then change only one lowered command. */
TEST(validation_lowered_commands_preserve_cwd) {
  shell_dep_graph_t graph;
  ASSERT(parse("for i in a b; do echo \"$i\"; done", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t cmd = UINT32_MAX;
  for (uint32_t i = 0; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_CMD &&
        graph.nodes[i].execution_ordinal == 2)
      cmd = i;
  ASSERT(cmd != UINT32_MAX);
  shell_dep_cmd_t saved = graph.nodes[cmd].cmd;
  size_t end = graph.cwd_buf.len;
  const char other[] = "/different-sair-cwd";
  ASSERT(end + sizeof(other) <= sizeof(graph.cwd_buf.data));
  memcpy(graph.cwd_buf.data + end, other, sizeof(other));
  graph.cwd_buf.len += sizeof(other);
  graph.nodes[cmd].cmd.cwd_offset = (uint32_t)end;
  graph.nodes[cmd].cmd.cwd_absolute = true;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.cwd_buf.len = end;
  graph.nodes[cmd].cmd = saved;
  graph.nodes[cmd].cmd.cwd_known = false;
  graph.nodes[cmd].cmd.cwd_absolute = false;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.nodes[cmd].cmd = saved;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_requires_standard_routes_for_lowered_commands) {
  shell_dep_graph_t graph;
  const char *source = "for i in a b; do echo \"$i\"; done";
  for (uint32_t fd = 0; fd <= 2; ++fd) {
    ASSERT(parse(source, &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = UINT32_MAX;
    for (uint32_t i = 0; i < graph.edge_count; ++i) {
      const shell_dep_edge_t *e = &graph.edges[i];
      if ((fd == 0 && e->type == SHELL_EDGE_READ && e->target_fd == 0) ||
          (fd != 0 && e->type == SHELL_EDGE_WRITE && e->source_fd == fd)) {
        edge = i;
        break;
      }
    }
    ASSERT(edge != UINT32_MAX);
    /* The other iteration still references the boundary FD node. */
    round5_remove_edge(&graph, edge);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

static uint32_t lowered_argument_file(const shell_dep_graph_t *graph,
                                      uint32_t ordinal) {
  for (uint32_t n = 0; n < graph->node_count; ++n)
    if (graph->nodes[n].type == SHELL_NODE_DOC &&
        graph->nodes[n].doc.kind == SHELL_DOC_FILE &&
        graph->nodes[n].execution_ordinal == ordinal)
      return n;
  return UINT32_MAX;
}

TEST(lowered_substrings_and_star_trims) {
  static const struct {
    const char *expression;
    const char *expected;
  } cases[] = {
      {"${x: -2}", "p/de"},  {"${x:2:-1}", "p/cd"},   {"${x: +1:+2}", "p/bc"},
      {"${x: -9:-1}", "p/"}, {"${x: -0}", "p/abcde"}, {"${x#a*}", "p/bcde"},
      {"${x##a*}", "p/"},    {"${x%*e}", "p/abcd"},   {"${x%%*e}", "p/"},
  };
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    char source[128];
    int length =
        snprintf(source, sizeof(source),
                 "for x in abcde; do cat \"p/%s\"; done", cases[i].expression);
    ASSERT(length > 0 && (size_t)length < sizeof(source));
    ASSERT(parse(source, &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t file = lowered_argument_file(&graph, 1);
    ASSERT(file != UINT32_MAX);
    ASSERT_STRN_EQ(graph.nodes[file].doc.value, graph.nodes[file].doc.value_len,
                   cases[i].expected);
  }
  pass_count++;
}

TEST(validation_rejects_stale_lowered_path) {
  shell_dep_graph_t graph;
  ASSERT(parse("for x in a b; do cat \"p/$x\"; done", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t a = lowered_argument_file(&graph, 1),
           b = lowered_argument_file(&graph, 2);
  ASSERT(a != UINT32_MAX && b != UINT32_MAX);
  graph.nodes[b].doc.value = graph.nodes[a].doc.value;
  graph.nodes[b].doc.value_len = graph.nodes[a].doc.value_len;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_requires_lowered_path_arguments) {
  shell_dep_graph_t graph;
  const char *sources[] = {"for x in a b; do cat \"p/$x\"; done",
                           "for x in a b; do cat p/a; done"};
  for (size_t k = 0; k < sizeof(sources) / sizeof(*sources); ++k) {
    ASSERT(parse(sources[k], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t doc = lowered_argument_file(&graph, 2);
    ASSERT(doc != UINT32_MAX);
    round8_remove_node(&graph, doc);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_requires_bound_lowered_arguments) {
  shell_dep_graph_t graph;
  ASSERT(parse("for x in a b; do echo \"$x\"; done", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(graph.scalar_assignment_count == 2);
  shell_dep_scalar_assignment_t assignments[2];
  memcpy(assignments, graph.scalar_assignments, sizeof(assignments));
  graph.scalar_assignments = assignments;
  for (size_t i = 0; i < 2; ++i) {
    assignments[i].name = "z";
    assignments[i].name_len = 1;
  }
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_unresolved_lowered_path) {
  shell_dep_graph_t graph;
  ASSERT(parse("for x in a b; do cat \"p/$x\"; done", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t doc = lowered_argument_file(&graph, 2);
  ASSERT(doc != UINT32_MAX);
  graph.nodes[doc].doc.flags = SHELL_DEP_DOC_FLAG_DYNAMIC_NAME;
  graph.nodes[doc].doc.value = NULL;
  graph.nodes[doc].doc.value_len = 0;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

/* Several stages can share an ordinal; the ordinal bound alone cannot
 * establish the global limit on lowered stages. */
TEST(validation_rejects_excess_lowered_stages) {
  char source[512];
  char *cursor = source;
  cursor += sprintf(cursor, "for i in a; do :");
  for (unsigned k = 1; k < DEP_SCRIPT_UNROLL_LIMIT - 1; ++k)
    cursor += sprintf(cursor, " | :");
  cursor += sprintf(cursor, "; done; while false; do ");
  const char *extra = cursor;
  sprintf(cursor, ":; done");
  shell_dep_graph_t graph;
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int last = find_nth_cmd(&graph, DEP_SCRIPT_UNROLL_LIMIT - 1);
  ASSERT(last >= 0);
  ASSERT(find_nth_cmd(&graph, DEP_SCRIPT_UNROLL_LIMIT) < 0);
  uint32_t bridge = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; ++i)
    if (graph.edges[i].type == SHELL_EDGE_SEQ &&
        graph.edges[i].to == (uint32_t)last)
      bridge = i;
  ASSERT(bridge != UINT32_MAX);
  ASSERT(graph.node_count < SHELL_DEP_MAX_NODES);
  uint32_t next = graph.node_count++;
  graph.nodes[next] = graph.nodes[last];
  graph.nodes[next].cmd.tokens[0] = extra;
  graph.nodes[next].cmd.token_lens[0] = 1;
  uint32_t edges = graph.edge_count;
  for (uint32_t i = 0; i < edges; ++i) {
    shell_dep_edge_t edge = graph.edges[i];
    if (edge.from == (uint32_t)last && edge.type == SHELL_EDGE_WRITE)
      edge.from = next;
    else if (edge.to == (uint32_t)last && edge.type == SHELL_EDGE_READ)
      edge.to = next;
    else
      continue;
    ASSERT(graph.edge_count < SHELL_DEP_MAX_EDGES);
    graph.edges[graph.edge_count++] = edge;
  }
  shell_dep_edge_t seq = graph.edges[bridge];
  seq.from = (uint32_t)last;
  seq.to = next;
  ASSERT(graph.edge_count < SHELL_DEP_MAX_EDGES);
  graph.edges[graph.edge_count++] = seq;
  ASSERT(graph.nodes[next].execution_ordinal ==
         graph.nodes[last].execution_ordinal);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_special_names_in_loop_assignments) {
  shell_dep_graph_t graph;
  ASSERT(parse("for i in a; do echo \"$i\"; done", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(graph.scalar_assignment_count == 1);
  shell_dep_scalar_assignment_t assignment = graph.scalar_assignments[0];
  graph.scalar_assignments = &assignment;
  static const char *const names[] = {
      "PATH", "IFS", "_", "EXECIGNORE", "HISTFILESIZE", "BASH_ARGV0"};
  for (size_t i = 0; i < sizeof(names) / sizeof(*names); ++i) {
    assignment.name = names[i];
    assignment.name_len = strlen(names[i]);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_missing_builtin_file_observation) {
  shell_dep_graph_t graph;
  const char *sources[] = {"test -f a", "[ -f a ]", "test -f a -a -f b"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    round5_remove_edge(&graph, round4_edge(&graph, SHELL_EDGE_FILE_TEST));
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("test a -nt b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_FILE_COMPARE);
  ASSERT(edge != UINT32_MAX);
  round8_remove_node(&graph, graph.edges[edge].to);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("test -f ''", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_missing_compound_file_observation) {
  shell_dep_graph_t graph;
  const char *sources[] = {"[[ -f a && -f b ]]", "[[ -f a || -f b ]]",
                           "[[ a -nt b && -f c ]]"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    round5_remove_edge(&graph, round4_edge(&graph, SHELL_EDGE_FILE_TEST));
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  const char *controls[] = {"[[ -f '' && -f b ]]", "[[ '' -nt b && -f c ]]",
                            "[[ -f $x && -f b ]]",
                            "false && [[ -f a && -f b ]]"};
  for (size_t i = 0; i < sizeof(controls) / sizeof(*controls); ++i) {
    ASSERT(parse(controls[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_missing_numeric_read) {
  shell_dep_graph_t graph;
  const char *sources[] = {"[[ x -eq 1 ]]", "[[ x+x -eq 1 ]]"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = round4_edge(&graph, SHELL_EDGE_ENV);
    ASSERT(edge != UINT32_MAX);
    round8_remove_node(&graph, graph.edges[edge].from);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_missing_terminal_read) {
  shell_dep_graph_t graph;
  const char *sources[] = {"[[ -t \"$fd\" ]]", "[[ -t \"${fd}${fd}\" ]]"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = round4_edge(&graph, SHELL_EDGE_ENV);
    ASSERT(edge != UINT32_MAX);
    round8_remove_node(&graph, graph.edges[edge].from);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_missing_literal_argument) {
  shell_dep_graph_t graph;
  const char *sources[] = {"cat /a", "cat /a /a", "cat './a'"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    round5_remove_edge(&graph, round4_edge(&graph, SHELL_EDGE_ARG));
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("export X=/a", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_missing_empty_operand_comparison) {
  shell_dep_graph_t graph;
  const char *sources[] = {"[[ a -nt '' ]]", "[[ '' -ot b ]]"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    ASSERT(graph.nodes[0].cmd.conditional_truth == SHELL_CONDITIONAL_UNKNOWN);
    graph.node_count = 1;
    graph.edge_count = 0;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_empty_noninitial_cwd) {
  shell_dep_graph_t graph;
  ASSERT(parse_cwd("cd /a && cat", "/base", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int command = find_nth_cmd(&graph, 1);
  ASSERT(command >= 0);
  shell_dep_cmd_t *cmd = &graph.nodes[command].cmd;
  ASSERT(cmd->cwd_known && cmd->cwd_offset > 0);
  graph.cwd_buf.data[cmd->cwd_offset] = 0;
  graph.cwd_buf.len = cmd->cwd_offset + 1;
  cmd->cwd_absolute = false;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse_cwd("cat", "", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_forbidden_scalar_assignment_names) {
  shell_dep_graph_t graph;
  ASSERT(parse("for x in a; do :; done", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  shell_dep_scalar_assignment_t assignment = *graph.scalar_assignments;
  const char *original_name = assignment.name;
  uint32_t original_name_len = assignment.name_len;
  graph.scalar_assignments = &assignment;
  const char *names[] = {"IFS", "PATH", "ENV", "BASH_ENV", "RANDOM", "UID"};
  for (size_t i = 0; i < sizeof(names) / sizeof(*names); ++i) {
    assignment.name = names[i];
    assignment.name_len = (uint32_t)strlen(names[i]);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  assignment.name = original_name;
  assignment.name_len = original_name_len;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_inadmissible_lowered_builtin) {
  shell_dep_graph_t graph;
  ASSERT(parse("cd .", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  for (uint32_t i = 0; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_CMD ||
        graph.nodes[i].type == SHELL_NODE_DOC)
      graph.nodes[i].execution_ordinal = 1;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("while true; do :; break; done", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_conditional_connectors_in_lowered_graph) {
  shell_dep_graph_t graph;
  ASSERT(parse("for x in a; do cat; cat; done", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_SEQ);
  ASSERT(edge != UINT32_MAX);
  ASSERT(graph.nodes[graph.edges[edge].from].execution_ordinal ==
         graph.nodes[graph.edges[edge].to].execution_ordinal);
  graph.edges[edge].type = SHELL_EDGE_AND;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.edges[edge].type = SHELL_EDGE_OR;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.edges[edge].type = SHELL_EDGE_SEQ;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_incorrect_lowered_argument_value) {
  shell_dep_graph_t graph;
  const char *sources[] = {"for x in /a /b; do cat \"$x\"; done",
                           "for x in /a /b; do cat ${x}; done"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = round4_edge(&graph, SHELL_EDGE_ARG);
    shell_dep_doc_t *doc = &graph.nodes[graph.edges[edge].to].doc;
    ASSERT(doc->value_len == 2);
    const char *value = doc->value;
    doc->value = "/z";
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    doc->value = value;
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  /* Distinct iterations use the latest binding, including nested updates
   * of the same name. Affixed and empty values remain valid. */
  ASSERT(parse("for x in /a /b; do for x in /c; do cat \"$x\"; done; "
               "cat \"$x\" \"./$x\"; done",
               &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("for x in '' plain /a; do cat \"$x\"; done", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_duplicate_single_field_lowered_argument) {
  shell_dep_graph_t graph;
  ASSERT(parse("for x in /a /b; do cat \"$x\"; done", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_ARG);
  ASSERT(graph.node_count < SHELL_DEP_MAX_NODES &&
         graph.edge_count < SHELL_DEP_MAX_EDGES);
  graph.nodes[graph.node_count] = graph.nodes[graph.edges[edge].to];
  graph.edges[graph.edge_count] = graph.edges[edge];
  graph.edges[graph.edge_count++].to = graph.node_count++;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("for x in /a; do cat \"$x\" \"$x\"; done", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_missing_lowered_argument) {
  shell_dep_graph_t graph;
  ASSERT(parse("for x in /a /b; do cat \"$x\"; done", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_ARG);
  round8_remove_node(&graph, graph.edges[edge].to);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("for x in plain; do cat \"$x\"; done", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_all_missing_plain_standard_routes) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat; cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t cmd = graph.edges[round4_edge(&graph, SHELL_EDGE_SEQ)].to;
  unsigned removed = 0;
  for (uint32_t i = graph.edge_count; i--;) {
    const shell_dep_edge_t *edge = &graph.edges[i];
    if ((edge->type == SHELL_EDGE_READ && edge->to == cmd) ||
        (edge->type == SHELL_EDGE_WRITE && edge->from == cmd)) {
      round5_remove_edge(&graph, i);
      ++removed;
    }
  }
  ASSERT(removed == 3);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  /* Do not infer this proof across a conditional connector or exit. */
  ASSERT(parse("false && cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat && cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("exit; cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_cwd_certainty_after_cd_failure) {
  shell_dep_graph_t graph;
  ASSERT(parse_cwd("cd /a && cat", "/base", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_AND);
  ASSERT(edge != UINT32_MAX);
  graph.edges[edge].type = SHELL_EDGE_SEQ;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  graph.edges[edge].type = SHELL_EDGE_OR;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse_cwd("cd /a; cat", "/base", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(parse_cwd("cd /a || cat", "/base", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
static void check_long_cwd_parent_work(bool index_work) {
  shell_dep_graph_t graph;
  char cwd[6004];
  cwd[0] = '/';
  memset(cwd + 1, 'a', 6000);
  memcpy(cwd + 6001, "/b", 3);
  shellsplit_test_source_scan_reset();
  ASSERT(parse_cwd("cd .. && cat", cwd, &graph) == SHELL_DEP_OK);
  size_t work = shellsplit_test_metadata_work(
      index_work ? SHELLSPLIT_TEST_WORK_CWD_INDEX
                 : SHELLSPLIT_TEST_WORK_PATH_NORMALIZATION);
  if (verbose)
    printf("CWD %s visits: %zu; ", index_work ? "index" : "normalization",
           work);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int command = find_nth_cmd(&graph, 1);
  ASSERT(command >= 0 && graph.nodes[command].cmd.cwd_known);
  const char *parent = get_cwd_str(&graph, graph.nodes[command].cmd.cwd_offset);
  ASSERT(strlen(parent) == 6001 && !memcmp(parent, cwd, 6001));
  ASSERT(work <= (index_work ? 32u : strlen(cwd) + 16));
  pass_count++;
}

TEST(cwd_index_skips_unequal_length_prefix) {
  check_long_cwd_parent_work(true);
}

TEST(cwd_parent_scans_only_final_component) {
  check_long_cwd_parent_work(false);
}
#endif

TEST(cwd_index_lengths_survive_child_joins) {
  shell_dep_graph_t graph;
  const char *sources[] = {"cd /bb && echo $(cd /aa && cat <in) && cat <out",
                           "cd /bb && echo $(cd /long && cat <in) && cat <out"};
  const char *directories[] = {"/aa", "/long"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse_cwd(sources[i], "/aa", &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int in = find_file_doc(&graph, "in"), out = find_file_doc(&graph, "out");
    ASSERT(in >= 0 && out >= 0);
    ASSERT(graph.nodes[in].doc.cwd_known && graph.nodes[out].doc.cwd_known);
    ASSERT_STR_EQ(get_cwd_str(&graph, graph.nodes[in].doc.cwd_offset),
                  directories[i]);
    ASSERT_STR_EQ(get_cwd_str(&graph, graph.nodes[out].doc.cwd_offset), "/bb");
    ASSERT(graph.cwd_buf.len == (i ? 14u : 8u));
  }
  /* The child pool fits, but not all of its new entries fit in the parent. */
  shell_dep_limits_t limits;
  ASSERT(shellsplit_test_dep_limits(NULL, &limits));
  limits.cwd_buf_size = 16;
  const char *source = "cd /a && echo $(cd /b && cd /cccc && :)";
  ASSERT(shell_dep_graph_parse(source, strlen(source), "/base", &limits,
                               &graph) == SHELL_DEP_ETRUNC);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(resolved_identity_preserves_layout) {
  shell_dep_graph_t graph;
  ASSERT(parse_cwd("for x in ./x//.; do cat \"$x\"; done", "/base", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  unsigned tested = 0;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    const shell_dep_node_t *node = &graph.nodes[i];
    if (node->type != SHELL_NODE_DOC || node->doc.kind != SHELL_DOC_FILE ||
        !(node->doc.flags & SHELL_DEP_DOC_FLAG_RESOLVED_PATH))
      continue;
    for (size_t capacity = 1; capacity <= 32; ++capacity) {
      char buf[32], reference[32];
      memset(buf, '!', sizeof(buf));
      memset(reference, '!', sizeof(reference));
      shell_dep_file_identity_t actual, expected;
      bool ok = shell_dep_doc_file_identity_write(&graph, &node->doc, buf,
                                                  capacity, &actual);
      ASSERT(ok == shell_dep_doc_file_identity_from_decoded(
                       &graph, &node->doc, node->doc.value, node->doc.value_len,
                       reference, capacity, &expected));
      ASSERT(!memcmp(buf, reference, sizeof(buf)) ||
             (ok && !strcmp(buf, reference)));
      ASSERT(actual.length == expected.length &&
             actual.absolute == expected.absolute &&
             actual.requires_directory == expected.requires_directory);
      if (ok) {
        ASSERT_STR_EQ(buf, "/base/x");
        ASSERT(actual.requires_directory && actual.absolute);
      }
    }
    ++tested;
  }
  ASSERT(tested == 1);
  pass_count++;
}

TEST(validation_rejects_wrong_initial_cwd_absoluteness) {
  shell_dep_graph_t graph;
  ASSERT(parse_cwd("cat", "/base", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  graph.nodes[0].cmd.cwd_absolute = false;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  const char *bases[] = {".", "relative/base", "", "/", "/base"};
  for (size_t i = 0; i < sizeof(bases) / sizeof(*bases); ++i) {
    ASSERT(parse_cwd("cat", bases[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_wrong_successful_cd_identity) {
  shell_dep_graph_t graph;
  ASSERT(parse_cwd("cd /a && cat", "/base", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int command = find_nth_cmd(&graph, 1);
  ASSERT(command >= 0 && graph.nodes[command].cmd.cwd_offset != 0);
  shell_dep_cmd_t *cmd = &graph.nodes[command].cmd;
  cmd->cwd_offset = 0;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  cmd->cwd_known = cmd->cwd_absolute = false;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  const char *controls[] = {"cd /a//./ && cat", "cd /a/../b && cat",
                            "cd /a || cat", "cd /a; cat", "cd / && cat"};
  for (size_t i = 0; i < sizeof(controls) / sizeof(*controls); ++i) {
    ASSERT(parse_cwd(controls[i], "/base", &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_disconnected_static_list) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat; cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  round5_remove_edge(&graph, round4_edge(&graph, SHELL_EDGE_SEQ));
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  /* A longer intact list remains valid. */
  ASSERT(parse("cat; cat; cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_missing_pipeline_stderr) {
  shell_dep_graph_t graph;
  const char *sources[] = {"cat | cat", "cat |& cat"};
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); ++j) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t first = (uint32_t)find_nth_cmd(&graph, 0);
    uint32_t removed = UINT32_MAX;
    for (uint32_t e = 0; e < graph.edge_count; ++e) {
      const shell_dep_edge_t *edge = &graph.edges[e];
      if (edge->from == first && edge->source_fd == 2 &&
          (edge->type == SHELL_EDGE_WRITE || edge->type == SHELL_EDGE_PIPE)) {
        removed = e;
        break;
      }
    }
    ASSERT(removed != UINT32_MAX);
    round5_remove_edge(&graph, removed);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_missing_pipeline_stage_flow) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat | cat; cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t second = (uint32_t)find_nth_cmd(&graph, 1);
  unsigned removed = 0;
  for (uint32_t i = graph.edge_count; i--;) {
    const shell_dep_edge_t *edge = &graph.edges[i];
    if ((edge->type == SHELL_EDGE_PIPE && edge->to == second) ||
        (edge->type == SHELL_EDGE_WRITE && edge->from == second)) {
      round5_remove_edge(&graph, i);
      ++removed;
    }
  }
  ASSERT(removed == 3);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  const char *controls[] = {"cat | cat | cat", "cat |& cat; cat",
                            "false && cat | cat", "cat | cat & cat"};
  for (size_t i = 0; i < sizeof(controls) / sizeof(*controls); ++i) {
    ASSERT(parse(controls[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

/* Pathname argument observations are not descriptor opens. They must not
 * suppress the flat static stream proofs for an otherwise identical graph. */
TEST(validation_static_streams_with_argument_documents) {
  shell_dep_graph_t graph;
  const char *source = "cat /a | cat /b; cat /c";
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t removed = 0;
  for (uint32_t i = 0; i < graph.edge_count; ++i) {
    shell_dep_edge_type_t type = graph.edges[i].type;
    if (type != SHELL_EDGE_SEQ && type != SHELL_EDGE_PIPE &&
        type != SHELL_EDGE_READ && type != SHELL_EDGE_WRITE)
      continue;
    round5_remove_edge(&graph, i);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    ++removed;
    ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  }
  ASSERT(removed == 9);

  ASSERT(parse("cat /a |& cat /b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; ++i) {
    if (graph.edges[i].type == SHELL_EDGE_PIPE &&
        graph.edges[i].source_fd == 2) {
      edge = i;
      break;
    }
  }
  ASSERT(edge != UINT32_MAX);
  round5_remove_edge(&graph, edge);
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  ASSERT(parse("cat /a & cat /b &", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  edge = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; ++i) {
    const shell_dep_edge_t *candidate = &graph.edges[i];
    const shell_dep_node_t *from = &graph.nodes[candidate->from];
    if (candidate->type == SHELL_EDGE_READ && from->type == SHELL_NODE_DOC &&
        (from->doc.flags & SHELL_DEP_DOC_FLAG_IMPLICIT)) {
      edge = i;
      break;
    }
  }
  ASSERT(edge != UINT32_MAX);
  round5_remove_edge(&graph, edge);
  ASSERT(!shell_dep_graph_validate(&graph).valid);

  const char *controls[] = {
      "cat /a | cat /b | cat /c", "false && cat /a | cat /b",
      "cat /a | cat /b & cat /c", "time cat /a | cat /b",
      "cat /a | read value",      "cd /a | cat /b"};
  for (size_t i = 0; i < sizeof(controls) / sizeof(*controls); ++i) {
    ASSERT(parse(controls[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_missing_multi_async_input) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat & cat &", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t first = (uint32_t)find_nth_cmd(&graph, 0);
  uint32_t removed = UINT32_MAX;
  for (uint32_t e = 0; e < graph.edge_count; ++e) {
    const shell_dep_edge_t *edge = &graph.edges[e];
    if (edge->type == SHELL_EDGE_READ && edge->to == first &&
        graph.nodes[edge->from].type == SHELL_NODE_DOC &&
        (graph.nodes[edge->from].doc.flags & SHELL_DEP_DOC_FLAG_IMPLICIT)) {
      removed = e;
      break;
    }
  }
  ASSERT(removed != UINT32_MAX);
  round5_remove_edge(&graph, removed);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_missing_list_argument) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat; cat /a", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_ARG);
  ASSERT(edge != UINT32_MAX);
  uint32_t doc = graph.edges[edge].to;
  if (graph.nodes[doc].type != SHELL_NODE_DOC)
    doc = graph.edges[edge].from;
  ASSERT(graph.nodes[doc].type == SHELL_NODE_DOC);
  round8_remove_node(&graph, doc);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("cat; cat /a", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_orphaned_static_argument) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat /a; cat /b", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  round5_remove_edge(&graph, round4_edge(&graph, SHELL_EDGE_ARG));
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_missing_timed_observation) {
  shell_dep_graph_t graph;
  const char *sources[] = {"time test -e /a", "time [[ -f a ]]",
                           "time [[ -e a && -e b ]]"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    round5_remove_edge(&graph, round4_edge(&graph, SHELL_EDGE_FILE_TEST));
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_missing_async_entry_read) {
  shell_dep_graph_t graph;
  const char *sources[] = {"cat &", "cat & cat &"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t first = (uint32_t)find_nth_cmd(&graph, 0);
    uint32_t removed = UINT32_MAX;
    for (uint32_t e = 0; e < graph.edge_count; ++e) {
      const shell_dep_edge_t *edge = &graph.edges[e];
      if (edge->type == SHELL_EDGE_READ && edge->to == first &&
          edge->target_fd == 0 &&
          graph.nodes[edge->from].type == SHELL_NODE_FD) {
        removed = e;
        break;
      }
    }
    ASSERT(removed != UINT32_MAX);
    round5_remove_edge(&graph, removed);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("cat & cat &", &graph) == SHELL_DEP_OK);
  uint32_t first = (uint32_t)find_nth_cmd(&graph, 0);
  unsigned removed = 0;
  for (uint32_t e = graph.edge_count; e--;) {
    const shell_dep_edge_t *edge = &graph.edges[e];
    if (edge->type == SHELL_EDGE_READ && edge->to == first &&
        edge->target_fd == 0) {
      round5_remove_edge(&graph, e);
      ++removed;
    }
  }
  ASSERT(removed == 2);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_missing_group_member_with_argument) {
  shell_dep_graph_t graph;
  const char *sources[] = {"{ cat /a; }", "( cat /a )"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = round4_edge(&graph, SHELL_EDGE_GROUP);
    uint32_t cmd = graph.edges[edge].to;
    round5_remove_edge(&graph, edge);
    graph.nodes[cmd].cmd.group_depth = 0;
    graph.nodes[cmd].cmd.group_kinds = 0;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_missing_literal_lowered_argument) {
  shell_dep_graph_t graph;
  ASSERT(parse("for x in a b; do cat /a \"$x\"; done", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  round8_remove_node(&graph,
                     graph.edges[round4_edge(&graph, SHELL_EDGE_ARG)].to);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_lowered_binding_without_one_field) {
  shell_dep_graph_t graph;
  const char *invalid[] = {"/a b", "/a*", "/a?", "/a[bc]"};
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    ASSERT(parse("for x in /a; do cat $x; done", &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    shell_dep_scalar_assignment_t assignment = *graph.scalar_assignments;
    graph.scalar_assignments = &assignment;
    shell_dep_doc_t *doc =
        &graph.nodes[graph.edges[round4_edge(&graph, SHELL_EDGE_ARG)].to].doc;
    assignment.value = doc->value = invalid[i];
    assignment.value_len = doc->value_len = (uint32_t)strlen(invalid[i]);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("for x in plain; do cat $x; done", &graph) == SHELL_DEP_OK);
  shell_dep_scalar_assignment_t assignment = *graph.scalar_assignments;
  graph.scalar_assignments = &assignment;
  assignment.value = "";
  assignment.value_len = 0;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("for x in '/a b' '/a*' ''; do cat \"$x\"; done", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_inadmissible_composed_argument_in_lowered_loop) {
  shell_dep_graph_t graph;
  const char *invalid[] = {"cat $(id)", "cat $x*", "cat \"prefix$y\"",
                           "cat $x$y"};
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    ASSERT(parse("for x in a; do cat plain; done", &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    shell_dep_cmd_t *cmd = &graph.nodes[find_nth_cmd(&graph, 0)].cmd;
    cmd->tokens[0] = invalid[i];
    cmd->tokens[1] = invalid[i] + 4;
    cmd->token_lens[1] = (uint32_t)strlen(cmd->tokens[1]);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  const char *valid[] = {"for x in a; do cat \"$x$x\"; done",
                         "for x in a; do cat \"./$x\"; done",
                         "for x in ''; do cat ${x}a; done"};
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); ++i) {
    ASSERT(parse(valid[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_incorrect_composed_path_in_lowered_loop) {
  shell_dep_graph_t graph;
  const char *sources[] = {"for x in a; do cat \"./$x\"; done",
                           "for x in a; do cat ./${x}; done",
                           "for x in a; do cat \"./$x$x\"; done",
                           "for x in a; do cat \".\\\"/$x\"; done",
                           "for x in a; do cat \"./${x}\\\n\"; done"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t doc = graph.edges[round4_edge(&graph, SHELL_EDGE_ARG)].to;
    graph.nodes[doc].doc.value = "./wrong";
    graph.nodes[doc].doc.value_len = 7;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    round8_remove_node(&graph,
                       graph.edges[round4_edge(&graph, SHELL_EDGE_ARG)].to);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  /* A fabricated pathname is equally invalid for a nonpath composition. */
  ASSERT(parse("for x in a; do cat \"./$x\"; done", &graph) == SHELL_DEP_OK);
  static const char nonpath[] = "cat \"ab$x\"";
  shell_dep_cmd_t *cmd = &graph.nodes[find_nth_cmd(&graph, 0)].cmd;
  cmd->tokens[0] = nonpath;
  cmd->tokens[1] = nonpath + 4;
  shell_dep_doc_t *doc =
      &graph.nodes[graph.edges[round4_edge(&graph, SHELL_EDGE_ARG)].to].doc;
  doc->path = cmd->tokens[1];
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_group_closer_word_suffix) {
  shell_dep_graph_t graph;
  const char *sources[] = {"{ cat; }", "if true; then cat; fi",
                           "case a in a) cat;; esac"};
  const char *invalid[] = {"{ cat; x}", "if true; then cat; xfi",
                           "case a in a) cat;; xesac"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ASSERT(parse(sources[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    /* Preserve all source-relative spans; only the closer is changed. */
    for (uint32_t n = 0; n < graph.node_count; ++n) {
      shell_dep_node_t *node = &graph.nodes[n];
      if (node->type == SHELL_NODE_GROUP) {
        node->group.start = invalid[i];
        node->group.length = strlen(invalid[i]);
        if (node->group.case_selector)
          node->group.case_selector =
              invalid[i] + (node->group.case_selector - sources[i]);
      } else if (node->type == SHELL_NODE_CMD) {
        for (uint32_t w = 0; w < node->cmd.token_count; ++w)
          node->cmd.tokens[w] = invalid[i] + (node->cmd.tokens[w] - sources[i]);
      }
    }
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  const char *valid[] = {"{ cat;}", "{ cat; #comment\n}",
                         "if true; then cat; f\\\ni", "case a in a) cat;;esac",
                         "{ cat; \\\n}"};
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); ++i) {
    ASSERT(parse(valid[i], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

/* Do not publish descriptor/CWD/argv conclusions from an incomplete stage.
 * These tests use genuine strict fast-parser results and caller capacities. */
static void assert_empty_capacity_stop(const shell_dep_graph_t *graph) {
  ASSERT(graph->status & SHELL_DEP_STATUS_TRUNCATED);
  ASSERT(!(graph->status & SHELL_DEP_STATUS_ERROR));
  ASSERT(graph->node_count == 0 && graph->edge_count == 0 &&
         graph->cwd_buf.len == 0);
  ASSERT(shell_dep_graph_validate(graph).valid);
}

static void check_fast_capacity_stop(const char *source, uint32_t capacity) {
  shell_dep_graph_t graph;
  shell_parse_result_t fast = {0};
  shell_limits_t limits = {.max_subcommands = capacity, .strict_mode = true};
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(shell_parse_fast(source, strlen(source), &limits, &fast) ==
         SHELL_ETRUNC);
  ASSERT(shell_dep_graph_parse_with_fast(source, strlen(source), "/base", NULL,
                                         &fast, &graph) == SHELL_DEP_ETRUNC);
  assert_empty_capacity_stop(&graph);
}

TEST(truncation_missing_compound_scope) {
  check_fast_capacity_stop("time cat | if true; then cat; else echo x; fi", 2);
  check_fast_capacity_stop("time cat | { cat; cat; }", 2);
  check_fast_capacity_stop("! cat | if true; then cat; fi", 2);
  /* A complete stage followed by an omitted stage remains a useful prefix. */
  shell_dep_graph_t graph;
  shell_parse_result_t fast = {0};
  shell_limits_t limits = {.max_subcommands = 1, .strict_mode = true};
  const char *source = "cat; echo value";
  ASSERT(shell_parse_fast(source, strlen(source), &limits, &fast) ==
         SHELL_ETRUNC);
  ASSERT(shell_dep_graph_parse_with_fast(source, strlen(source), "/base", NULL,
                                         &fast, &graph) == SHELL_DEP_ETRUNC);
  ASSERT(graph.node_count > 0 && shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(truncation_incomplete_simple_stage) {
  check_fast_capacity_stop("cat <<<hi", 1);
  check_fast_capacity_stop("echo <<<x /a", 2);
  check_fast_capacity_stop("bash <<<x -c :", 1);
  check_fast_capacity_stop("cat <<<hi <<<second", 2);
  check_fast_capacity_stop("cat <<EOF\nbody\nEOF\n", 1);
  pass_count++;
}

TEST(truncation_missing_compound_redirect) {
  check_fast_capacity_stop("{ cat; } <<EOF\na\nEOF\n", 1);
  check_fast_capacity_stop("{ cat; } <in", 1);
  check_fast_capacity_stop("{ cat; } <<<hi <in", 1);
  pass_count++;
}

TEST(truncation_heredoc_inventory) {
  shell_dep_graph_t graph;
  char source[512];
  for (unsigned count = 8; count <= 9; ++count) {
    size_t pos = (size_t)snprintf(source, sizeof(source), "cat");
    for (unsigned i = 0; i < count; ++i)
      pos += (size_t)snprintf(source + pos, sizeof(source) - pos, " <<D%u", i);
    pos += (size_t)snprintf(source + pos, sizeof(source) - pos, "\n");
    for (unsigned i = 0; i < count; ++i)
      pos += (size_t)snprintf(source + pos, sizeof(source) - pos, "%u\nD%u\n",
                              i, i);
    ASSERT(pos < sizeof(source));
    ASSERT(parse(source, &graph) ==
           (count == 8 ? SHELL_DEP_OK : SHELL_DEP_ETRUNC));
    if (count == 8)
      ASSERT(shell_dep_graph_validate(&graph).valid);
    else
      assert_empty_capacity_stop(&graph);
  }
  pass_count++;
}

static void check_document_capacity_stop(const char *source, uint32_t nodes,
                                         uint32_t edges) {
  shell_dep_graph_t graph;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  limits.max_nodes = nodes;
  limits.max_edges = edges;
  ASSERT(shell_dep_graph_parse(source, strlen(source), "/base", &limits,
                               &graph) == SHELL_DEP_ETRUNC);
  assert_empty_capacity_stop(&graph);
}

TEST(truncation_inline_document_allocation) {
  check_document_capacity_stop("cat <<<hi <<<second", 2, SHELL_DEP_MAX_EDGES);
  check_document_capacity_stop("cat <<<hi <<<second", SHELL_DEP_MAX_NODES, 1);
  pass_count++;
}

TEST(truncation_redirect_document_allocation) {
  check_document_capacity_stop("cat <a <b", 2, SHELL_DEP_MAX_EDGES);
  check_document_capacity_stop("cat >a >b", SHELL_DEP_MAX_NODES, 1);
  check_document_capacity_stop("cat <<<hi <b", 2, SHELL_DEP_MAX_EDGES);
  pass_count++;
}

TEST(truncation_assignment_document_allocation) {
  check_document_capacity_stop(
      "BASH_ENV=/dev/stdin; bash -c :", SHELL_DEP_MAX_NODES, 0);
  check_document_capacity_stop(
      "export BASH_ENV=/dev/stdin; bash -c :", SHELL_DEP_MAX_NODES, 0);
  pass_count++;
}

TEST(truncation_internal_token_inventory) {
  shell_dep_graph_t graph;
  char source[256] = "cat <a";
  for (unsigned i = 0; i < SHELL_DEP_MAX_TOKENS; ++i)
    strcat(source, " a");
  strcat(source, " <b");
  ASSERT(parse(source, &graph) == SHELL_DEP_ETRUNC);
  assert_empty_capacity_stop(&graph);
  pass_count++;
}

/* An argv publication limit must not change descriptor resolution. Compare
 * the complete and limited graph's retained topology, not its token spans. */
static void check_zero_argv_routes(const char *source) {
  shell_dep_graph_t full, limited;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  ASSERT(parse(source, &full) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&full).valid);
  limits.max_tokens_per_cmd = 0;
  ASSERT(shell_dep_graph_parse(source, strlen(source), ".", &limits,
                               &limited) == SHELL_DEP_ETRUNC);
  ASSERT(shell_dep_graph_validate(&limited).valid);
  ASSERT(limited.node_count == full.node_count);
  ASSERT(limited.edge_count == full.edge_count);
  for (uint32_t i = 0; i < limited.node_count; ++i) {
    ASSERT(limited.nodes[i].type == full.nodes[i].type);
    if (limited.nodes[i].type == SHELL_NODE_CMD) {
      ASSERT(limited.nodes[i].cmd.token_count == 0);
      ASSERT(!limited.nodes[i].cmd.effective_command_known);
    }
  }
  for (uint32_t i = 0; i < limited.edge_count; ++i) {
    const shell_dep_edge_t *a = &limited.edges[i], *b = &full.edges[i];
    ASSERT(a->from == b->from && a->to == b->to && a->type == b->type &&
           a->dir == b->dir && a->flags == b->flags &&
           a->source_fd == b->source_fd && a->target_fd == b->target_fd &&
           a->source_fd_name == b->source_fd_name &&
           a->source_fd_name_len == b->source_fd_name_len &&
           a->target_fd_name == b->target_fd_name &&
           a->target_fd_name_len == b->target_fd_name_len);
  }
}

TEST(truncation_zero_argv_body_routes) {
  check_zero_argv_routes("cat");
  check_zero_argv_routes("cat <in");
  check_zero_argv_routes("cat | cat");
  pass_count++;
}

TEST(truncation_zero_argv_named_binding) {
  check_zero_argv_routes("true {fd}>out; cat >&$fd");
  check_zero_argv_routes("exec {fd}>out; cat >&$fd");
  pass_count++;
}

static void check_limited_startup(const char *source, const char *cwd) {
  shell_dep_graph_t graph;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  ASSERT(shell_dep_graph_parse(source, strlen(source), cwd, &limits, &graph) ==
         SHELL_DEP_OK);
  int bash = find_cmd_tokens(&graph, "bash", NULL);
  ASSERT(bash >= 0 &&
         graph.nodes[bash].cmd.stdin_code == SHELL_DEP_STDIN_CODE_UNKNOWN);
  limits.max_tokens_per_cmd = 1;
  ASSERT(shell_dep_graph_parse(source, strlen(source), cwd, &limits, &graph) ==
         SHELL_DEP_ETRUNC);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  bash = find_cmd_tokens(&graph, "bash", NULL);
  ASSERT(bash >= 0 && graph.nodes[bash].cmd.token_count == 1 &&
         graph.nodes[bash].cmd.stdin_code == SHELL_DEP_STDIN_CODE_UNKNOWN);
}

TEST(truncation_argv_startup_replay) {
  check_limited_startup("export BASH_ENV=/dev/stdin; bash -c :", "/base");
  check_limited_startup("printf -v BASH_ENV /dev/stdin; bash -c :", "/base");
  pass_count++;
}

TEST(truncation_argv_startup_cwd_alias) {
  check_limited_startup("bash stdin", "/dev");
  check_limited_startup("bash --rcfile stdin -i -c :", "/dev");
  pass_count++;
}

TEST(truncation_unreconciled_prefix_routes) {
  check_document_capacity_stop("cat <a <b; cat", 3, SHELL_DEP_MAX_EDGES);
  check_document_capacity_stop("cat <a 0<&-; cat", 2, SHELL_DEP_MAX_EDGES);
  check_document_capacity_stop("cat >a 1>&-; cat", 2, SHELL_DEP_MAX_EDGES);
  pass_count++;
}

TEST(truncation_incomplete_pipeline_unit) {
  check_fast_capacity_stop("time cat | cat", 1);
  check_fast_capacity_stop("cat | cat &", 1);
  pass_count++;
}

TEST(truncation_incomplete_and_or_unit) {
  check_fast_capacity_stop("cat && cat &", 1);
  check_fast_capacity_stop("cat || cat &", 1);
  pass_count++;
}

/* Duplicate operands consume events even when they share graph endpoints.
 * Do not silently drop a later executable operand after the table fills. */
static void check_group_event_inventory(const char *tail) {
  shell_dep_graph_t graph;
  char source[4096];
  static const unsigned duplicate_counts[] = {253, 256, 257};
  for (size_t test = 0;
       test < sizeof(duplicate_counts) / sizeof(duplicate_counts[0]); ++test) {
    source[0] = 0;
    unsigned remaining = duplicate_counts[test];
    while (remaining) {
      unsigned count = remaining < 23 ? remaining : 23;
      strcat(source, "{ :; }");
      for (unsigned dup = 0; dup < count; ++dup)
        strcat(source, " 2>&1");
      strcat(source, "; ");
      remaining -= count;
    }
    strcat(source, tail);
    ASSERT(strlen(source) < sizeof(source));
    /* At 256 duplicate events the tail append itself fails; at 257 a
     * preceding duplicate append fails. Exercise both capacity stops. */
    ASSERT(parse(source, &graph) ==
           (test == 0 ? SHELL_DEP_OK : SHELL_DEP_ETRUNC));
    ASSERT(shell_dep_graph_validate(&graph).valid);
    if (test != 0) {
      assert_empty_capacity_stop(&graph);
    } else {
      bool marker = false;
      for (uint32_t i = 0; i < graph.node_count; ++i)
        if (graph.nodes[i].type == SHELL_NODE_DOC &&
            graph.nodes[i].doc.kind == SHELL_DOC_FILE &&
            graph.nodes[i].doc.path_len == 6 &&
            memcmp(graph.nodes[i].doc.path, "marker", 6) == 0)
          marker = true;
      ASSERT(marker);
    }
  }
}

TEST(truncation_group_redirect_events) {
  check_group_event_inventory("{ cat; } <\"$(cat <marker)\"");
  pass_count++;
}

TEST(truncation_group_inline_document_events) {
  check_group_event_inventory("{ cat; } <<<\"$(cat <marker)\"");
  check_group_event_inventory("{ cat; } <<EOF\n$(cat <marker)\nEOF\n");
  pass_count++;
}

/* The public argv budget applies only to published argv, not the private
 * token inventory used to construct assignments and descriptor setup. */
static void check_fitting_argv_budget(const char *source, uint32_t capacity) {
  shell_dep_graph_t full, bounded;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  ASSERT(parse(source, &full) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&full).valid);
  limits.max_tokens_per_cmd = capacity;
  ASSERT(shell_dep_graph_parse(source, strlen(source), ".", &limits,
                               &bounded) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&bounded).valid);
  ASSERT(shellsplit_test_graph_equal(&full, &bounded));
  for (uint32_t i = 0; i < bounded.node_count; i++)
    if (bounded.nodes[i].type == SHELL_NODE_CMD)
      ASSERT(bounded.nodes[i].cmd.token_count <= capacity);
}

TEST(argv_budget_excludes_redirects) {
  check_fitting_argv_budget("cat <in", 1);
  check_fitting_argv_budget("cat 2>&1", 1);
  check_fitting_argv_budget("cat >out 2>>err", 1);
  check_fitting_argv_budget("cat <<<hi", 1);
  pass_count++;
}

TEST(argv_budget_excludes_prefix_assignments) {
  check_fitting_argv_budget("X=y cat", 1);
  check_fitting_argv_budget("X=y Z=w cat", 1);
  pass_count++;
}

TEST(argv_budget_allows_empty_argv) {
  check_fitting_argv_budget("X=y", 0);
  check_fitting_argv_budget(">out", 0);
  check_fitting_argv_budget("X=y >out", 0);
  pass_count++;
}

TEST(argv_budget_preserves_recursive_graphs) {
  check_fitting_argv_budget("echo $(cat <in)", 2);
  check_fitting_argv_budget("cat < <(echo x >out)", 2);
  check_fitting_argv_budget("echo $(echo $(cat <in))", 2);
  pass_count++;
}

/* Documents have separate lexical ranges and do not consume scanner slots.
 * Exercise both exact fit and a genuine excess token after the document. */
static void check_inline_document_at_token_limit(const char *tail,
                                                 shell_dep_doc_kind_t kind) {
  shell_dep_graph_t graph;
  char source[256] = "cat";
  for (unsigned i = 1; i < SHELL_DEP_MAX_TOKENS; i++)
    strcat(source, " a");
  strcat(source, tail);
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int command = find_first_cmd(&graph);
  ASSERT(command >= 0 &&
         graph.nodes[command].cmd.token_count == SHELL_DEP_MAX_TOKENS);
  ASSERT(find_doc(&graph, kind) >= 0);
  /* Insert one real word before the document. */
  size_t end = strlen(source) - strlen(tail);
  memmove(source + end + 2, source + end, strlen(tail) + 1);
  memcpy(source + end, " a", 2);
  ASSERT(parse(source, &graph) == SHELL_DEP_ETRUNC);
  assert_empty_capacity_stop(&graph);
}

TEST(herestring_after_exact_token_inventory) {
  check_inline_document_at_token_limit(" <<<hi", SHELL_DOC_HERESTRING);
  pass_count++;
}

TEST(heredoc_after_exact_token_inventory) {
  check_inline_document_at_token_limit(" <<EOF\nhi\nEOF\n", SHELL_DOC_HEREDOC);
  pass_count++;
}

TEST(group_tail_token_capacity_is_truncation) {
  shell_dep_graph_t graph;
  char source[512] = "{ cat; }";
  for (unsigned i = 0; i < SHELL_DEP_MAX_TOKENS / 2; i++)
    strcat(source, " 2>&1");
  /* A complete tail at the private token bound is allowed. */
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  strcat(source, " <in");
  ASSERT(parse(source, &graph) == SHELL_DEP_ETRUNC);
  assert_empty_capacity_stop(&graph);
  /* Inline documents split the lexical range inventory, but not the
   * aggregate group setup. The snapshot must propagate the same error. */
  strcpy(source, "{ cat; }");
  for (unsigned i = 0; i < SHELL_DEP_MAX_TOKENS / 4; i++)
    strcat(source, " 2>&1");
  strcat(source, " <<<hi");
  for (unsigned i = 0; i <= SHELL_DEP_MAX_TOKENS / 4; i++)
    strcat(source, " 2>&1");
  ASSERT(parse(source, &graph) == SHELL_DEP_ETRUNC);
  assert_empty_capacity_stop(&graph);
  pass_count++;
}

TEST(group_document_after_exact_token_inventory) {
  shell_dep_graph_t graph;
  char source[512] = "{ cat; }";
  for (unsigned i = 0; i < SHELL_DEP_MAX_TOKENS / 2; i++)
    strcat(source, " 2>&1");
  strcat(source, " <<<hi");
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  ASSERT(find_doc(&graph, SHELL_DOC_HERESTRING) >= 0);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(loop_body_token_capacity_is_truncation) {
  shell_dep_graph_t graph;
  char source[256] = "for x in a; do cat";
  for (unsigned i = 1; i < SHELL_DEP_MAX_TOKENS; i++)
    strcat(source, " a");
  size_t end = strlen(source);
  strcat(source, "; done");
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  strcpy(source + end, " a; done");
  ASSERT(parse(source, &graph) == SHELL_DEP_ETRUNC);
  assert_empty_capacity_stop(&graph);
  pass_count++;
}

TEST(group_inventory_exhaustion_clears_unprepared_owners) {
  shell_dep_graph_t graph;
  const char *source = "case \"$x\" in a) cat;; esac; { cat; }";
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  ASSERT(graph.nodes[0].type == SHELL_NODE_GROUP &&
         graph.nodes[0].group.case_selector_unresolved);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.max_nodes = 1;
  ASSERT(shell_dep_graph_parse(source, strlen(source), ".", &limits, &graph) ==
         SHELL_DEP_ETRUNC);
  /* A preallocated group with the default selector flags is not a completed
   * semantic owner. No earlier body has been evaluated at this point. */
  assert_empty_capacity_stop(&graph);
  limits.max_nodes = 0;
  ASSERT(shell_dep_graph_parse(source, strlen(source), ".", &limits, &graph) ==
         SHELL_DEP_ETRUNC);
  assert_empty_capacity_stop(&graph);
  pass_count++;
}

/* Without node capacity no node is retained and the stream tables are never
 * allocated. The optional unresolved-path output is still published. */
TEST(zero_node_capacity_publishes_empty_unresolved_paths) {
  shell_dep_limits_t limits;
  ASSERT(shellsplit_test_dep_limits(NULL, &limits));
  limits.max_nodes = 0;
  static const struct {
    const char *source;
    shell_dep_error_t status;
  } cases[] = {{"# comment", SHELL_DEP_OK}, {"cat a", SHELL_DEP_ETRUNC}};
  const shell_limits_t strict = {.max_subcommands = SHELL_MAX_SUBCOMMANDS,
                                 .strict_mode = true};
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    shell_parse_result_t fast = {0};
    ASSERT(shell_parse_fast(source, length, &strict, &fast) == SHELL_OK);
    shell_dep_graph_t graph;
    uint8_t unresolved[SHELL_DEP_MAX_NODES];
    memset(unresolved, 0xAA, sizeof(unresolved));
    ASSERT(shell_dep_graph_parse_resolved(source, length, ".", &limits, &graph,
                                          NULL, NULL,
                                          unresolved) == cases[i].status);
    ASSERT(!graph.node_count);
    for (size_t j = 0; j < sizeof(unresolved); ++j)
      ASSERT(unresolved[j] == 0);
    memset(unresolved, 0xAA, sizeof(unresolved));
    ASSERT(shell_dep_graph_parse_with_fast_resolver(
               source, length, ".", &limits, &fast, &graph, NULL, unresolved,
               NULL) == cases[i].status);
    ASSERT(!graph.node_count);
    for (size_t j = 0; j < sizeof(unresolved); ++j)
      ASSERT(unresolved[j] == 0);
  }
  pass_count++;
}

/* Descending through three substitutions reuses the outer result buffer.
 * Each sibling must still see its own directory and its original consumer. */
TEST(nested_substitution_directories) {
  static const char source[] =
      "echo $(cd /outer && printf outer $(cd /inner && printf inner "
      "$(cat ./a) $(cat ./b)) $(cat ./c))";
  shell_dep_graph_t graph;
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  static const struct {
    const char *file, *identity, *consumer;
  } cases[] = {{"./a", "/inner/a", "inner"},
               {"./b", "/inner/b", "inner"},
               {"./c", "/outer/c", "outer"}};
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    int file = find_file_doc(&graph, cases[i].file);
    int cat = find_cmd_tokens(&graph, "cat", cases[i].file);
    int consumer = find_cmd_tokens(&graph, "printf", cases[i].consumer);
    ASSERT(file >= 0 && cat >= 0 && consumer >= 0);
    ASSERT(has_edge(&graph, SHELL_EDGE_SUBST, cat, consumer));
    char name[64];
    shell_dep_file_identity_t identity;
    ASSERT(shell_dep_doc_file_identity_write(&graph, &graph.nodes[file].doc,
                                             name, sizeof(name), &identity));
    ASSERT(identity.absolute && strcmp(name, cases[i].identity) == 0);
  }
  pass_count++;
}

/* A here-string can need a nested graph of its own. The command walk then
 * resumes after that document, with its token state only in the saved command
 * frame, before the conditional's operand yields as well. */
TEST(conditional_here_string_resumes_before_yielding_operand) {
  shell_dep_graph_t graph;
  static const char source[] = "[[ -n \"$(cat f)\" ]] <<< \"$(cat g)\"";
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int operand = find_cmd_tokens(&graph, "cat", "f");
  int here_string = find_cmd_tokens(&graph, "cat", "g");
  int input = find_doc(&graph, SHELL_DOC_HERESTRING);
  ASSERT(operand >= 0 && here_string >= 0 && input >= 0);
  ASSERT(count_doc_kind(&graph, SHELL_DOC_HERESTRING) == 1);
  int conditional = -1;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    if (graph.nodes[i].type != SHELL_NODE_CMD || (int)i == operand ||
        (int)i == here_string)
      continue;
    ASSERT(conditional == -1);
    conditional = (int)i;
  }
  ASSERT(conditional >= 0 &&
         graph.nodes[conditional].cmd.kind == SHELL_COMMAND_CONDITIONAL);
  /* The operand's output is text the conditional reads, and the here-string
   * opens on its standard input. */
  ASSERT(has_edge(&graph, SHELL_EDGE_SUBST, operand, conditional));
  ASSERT(has_edge(&graph, SHELL_EDGE_SUBST, here_string, input));
  ASSERT(has_edge(&graph, SHELL_EDGE_FD_OPEN, input, conditional));
  pass_count++;
}

/* Each fixture starts with a complete constructor-produced graph. */
TEST(validation_rejects_missing_async_pipeline_entry) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat | cat &", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int null_doc = find_file_doc(&graph, "/dev/null");
  ASSERT(null_doc >= 0 && (uint32_t)null_doc == graph.node_count - 1);
  round8_remove_node(&graph, (uint32_t)null_doc);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_missing_mixed_async_routes) {
  shell_dep_graph_t graph;
  const char *sources[] = {"cat & cat | cat", "cat | cat &"};
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); ++j) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t owner = (uint32_t)find_nth_cmd(&graph, j ? 0 : 1);
    uint32_t removed = UINT32_MAX;
    for (uint32_t e = 0; e < graph.edge_count; ++e) {
      const shell_dep_edge_t *edge = &graph.edges[e];
      if ((!j && edge->type == SHELL_EDGE_READ && edge->target_fd == 0 &&
           edge->to == owner &&
           graph.nodes[edge->from].type == SHELL_NODE_FD) ||
          (j && edge->type == SHELL_EDGE_WRITE && edge->source_fd == 2 &&
           edge->from == owner)) {
        removed = e;
        break;
      }
    }
    ASSERT(removed != UINT32_MAX);
    round5_remove_edge(&graph, removed);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_missing_redirected_argument) {
  shell_dep_graph_t graph;
  const char *sources[] = {"cat /a >x", "X=1 cat /a", "false && cat /a >x",
                           "cat /a 1>&-"};
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); ++j) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    round5_remove_edge(&graph, round4_edge(&graph, SHELL_EDGE_ARG));
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_missing_wrapper_argument) {
  shell_dep_graph_t graph;
  ASSERT(parse("command /bin/cat /a", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  round5_remove_edge(&graph, round4_edge(&graph, SHELL_EDGE_ARG));
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  const char *controls[] = {"command export X=/a", "builtin export X=/a",
                            "false && command /bin/cat /a", "exec /bin/cat"};
  for (size_t j = 0; j < sizeof(controls) / sizeof(*controls); ++j) {
    ASSERT(parse(controls[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_rejects_missing_entry_observation) {
  shell_dep_graph_t graph;
  const char *sources[] = {"test -e /a; cat", "[[ -e a ]]; cat",
                           "[[ -e a && -e b ]]; cat"};
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); ++j) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    round5_remove_edge(&graph, round4_edge(&graph, SHELL_EDGE_FILE_TEST));
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("false && test -e /a; cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_impossible_timed_test_route) {
  shell_dep_graph_t graph;
  ASSERT(parse("time test -e /a", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t timer = graph.edges[round4_edge(&graph, SHELL_EDGE_TIME)].from;
  shell_dep_time_t *time = &graph.nodes[timer].time;
  time->report_route = SHELL_TIME_REPORT_CLOSED;
  time->report_route_flags = SHELL_TIME_REPORT_ROUTE_CLOSED;
  time->report_target_fd = SHELL_DEP_FD_NONE;
  time->report_external_fd_count = 0;
  uint32_t removed = UINT32_MAX;
  for (uint32_t e = 0; e < graph.edge_count; ++e)
    if (graph.edges[e].from == timer &&
        graph.edges[e].type == SHELL_EDGE_WRITE) {
      removed = e;
      break;
    }
  ASSERT(removed != UINT32_MAX);
  round5_remove_edge(&graph, removed);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_missing_nested_containment) {
  shell_dep_graph_t graph;
  const char *sources[] = {"{ { cat /a; }; }", "( { cat /a; } )"};
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); ++j) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t owner = (uint32_t)find_nth_cmd(&graph, 0), removed = UINT32_MAX;
    for (uint32_t e = 0; e < graph.edge_count; ++e)
      if (graph.edges[e].to == owner &&
          graph.edges[e].type == SHELL_EDGE_GROUP) {
        removed = e;
        break;
      }
    ASSERT(removed != UINT32_MAX);
    round5_remove_edge(&graph, removed);
    graph.nodes[owner].cmd.group_depth = 0;
    graph.nodes[owner].cmd.group_kinds = 0;
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  const char *controls[] = {"{ cat /a; }; { cat /b; }", "{ { cat; }; cat; }",
                            "cat; ( { cat; } ); cat", "false && { { cat; }; }"};
  for (size_t j = 0; j < sizeof(controls) / sizeof(*controls); ++j) {
    ASSERT(parse(controls[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_preserves_ambient_source_work) {
  shell_dep_graph_t graph;
  ASSERT(parse("for x in /a; do cat $x; done", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  static const char other[] = "abc";
  shell_source_operation_begin(other, sizeof(other) - 1);
  shell_source_work_limit(0);
  bool valid = shell_dep_graph_validate(&graph).valid;
  bool exhausted = shell_source_work_exhausted();
  shell_source_operation_end();
  ASSERT(valid && !exhausted);
  pass_count++;
}

TEST(file_identity_preserves_ambient_source_work) {
  shell_dep_graph_t graph;
  const char source[] = "cat /a/./b";
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  int file = find_file_doc(&graph, "/a/./b");
  ASSERT(file >= 0);
  const size_t capacities[] = {5, 16};
  for (size_t i = 0; i < sizeof(capacities) / sizeof(*capacities); ++i) {
    for (size_t budget = 0; budget < 32; ++budget) {
      char destination[16];
      memset(destination, 'Z', sizeof(destination));
      shell_dep_file_identity_t identity;
      shell_source_operation_begin(source, sizeof(source) - 1);
      shell_source_work_limit(budget);
      bool ok = shell_dep_doc_file_identity_write(
          &graph, &graph.nodes[file].doc, destination, capacities[i],
          &identity);
      bool exhausted = shell_source_work_exhausted();
      shell_source_operation_end();
      ASSERT(ok && !exhausted && identity.absolute && identity.length == 4 &&
             !identity.requires_directory && !strcmp(destination, "/a/b"));
    }
  }
  pass_count++;
}

TEST(validation_rejects_nonadjacent_pipe_list_escape) {
  shell_dep_graph_t graph;
  ASSERT(parse("cat | cat; cat; cat >a", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  int a = find_nth_cmd(&graph, 0), b = find_nth_cmd(&graph, 1);
  int owner = find_nth_cmd(&graph, 3);
  ASSERT(a >= 0 && b >= 0 && owner >= 0);
  graph.nodes[owner].cmd.pipe_stdin_source = (uint32_t)a;
  graph.nodes[owner].cmd.pipe_stdin_target = (uint32_t)b;
  uint32_t removed = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; ++i) {
    if (graph.edges[i].type == SHELL_EDGE_READ &&
        graph.edges[i].to == (uint32_t)owner && graph.edges[i].target_fd == 0) {
      removed = i;
      break;
    }
  }
  ASSERT(removed != UINT32_MAX);
  round5_remove_edge(&graph, removed);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(loop_scalar_binding_lookup_scaling) {
  const unsigned variables = 32, references = 40;
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  size_t work[2];
#endif
  for (unsigned variant = 0; variant < 2; ++variant) {
    char source[4096];
    size_t used = 0;
    for (unsigned i = 0; i < variables; ++i) {
      int n = snprintf(source + used, sizeof(source) - used,
                       "for v%02u in value; do :; done; ", i);
      ASSERT(n > 0 && (size_t)n < sizeof(source) - used);
      used += (size_t)n;
    }
    memcpy(source + used, "echo", 5);
    used += 4;
    for (unsigned i = 0; i < references; ++i) {
      int n = snprintf(source + used, sizeof(source) - used, " $v%02u",
                       variant ? variables - 1 : 0);
      ASSERT(n > 0 && (size_t)n < sizeof(source) - used);
      used += (size_t)n;
    }
    shell_dep_graph_t graph;
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    shellsplit_test_source_scan_reset();
#endif
    ASSERT(parse(source, &graph) == SHELL_DEP_OK);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    work[variant] =
        shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_ROUTE_LOOKUP);
#endif
    ASSERT(graph.scalar_assignment_count == variables);
    for (unsigned i = 0; i < variables; ++i) {
      ASSERT(graph.scalar_assignments[i].variable_index == i);
      ASSERT_STRN_EQ(graph.scalar_assignments[i].value,
                     graph.scalar_assignments[i].value_len, "value");
    }
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  size_t delta = work[0] > work[1] ? work[0] - work[1] : work[1] - work[0];
  /* A generous allowance for the difference between AVL lookup depths. */
  ASSERT(delta <= 7 * references);
#endif
  pass_count++;
}

/* Different scalar bindings must still produce distinct per-visit graph
 * occurrences, without rebuilding the same immutable lexical plan. */
TEST(loop_reuses_immutable_segment_plans) {
  shell_dep_graph_t graph;
  const char *sources[] = {"for x in /a /b /c /d; do cat \"$x\"; done",
                           "for x in /a /b; do cat \"$x\"; for y in /c /d; do "
                           "cat \"$y\"; done; done"};
  const size_t preparations[] = {1, 2};
  const size_t commands[] = {4, 6};
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); ++j) {
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    shellsplit_test_source_scan_reset();
#endif
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    ASSERT(shellsplit_test_metadata_work(
               SHELLSPLIT_TEST_WORK_LOOP_BODY_PREPARATION) == preparations[j]);
#else
    (void)preparations;
#endif
    size_t seen = 0;
    for (uint32_t i = 0; i < graph.node_count; ++i)
      if (graph.nodes[i].type == SHELL_NODE_CMD)
        ASSERT(graph.nodes[i].execution_ordinal == ++seen);
    ASSERT(seen == commands[j]);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  char source[1024] = "for x in a; do ";
  for (size_t n = 0; n < 17; ++n)
    strcat(source, "if true; then cat; fi; ");
  strcat(source, "done");
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  size_t seen = 0;
  for (uint32_t i = 0; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_CMD)
      ASSERT(graph.nodes[i].execution_ordinal == ++seen);
  ASSERT(seen == 34 && shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

/* A shared directory is checked at the pool boundary; each reference must
 * still identify an in-bounds entry, even on a truncated graph. */
TEST(validation_shared_cwd_reference_bounds) {
  static shell_dep_graph_t graph;
  char cwd[12006];
  cwd[0] = '/';
  memset(cwd + 1, 'a', sizeof(cwd) - 2);
  cwd[sizeof(cwd) - 1] = 0;
  ASSERT(parse_cwd("cat /a; cat /b; cat /c", cwd, &graph) == SHELL_DEP_OK);
  ASSERT(graph.status == 0 && graph.cwd_buf.len == sizeof(cwd));
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t cmd = UINT32_MAX, file = UINT32_MAX;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    if (graph.nodes[i].type == SHELL_NODE_CMD)
      cmd = i;
    if (graph.nodes[i].type == SHELL_NODE_DOC &&
        graph.nodes[i].doc.kind == SHELL_DOC_FILE)
      file = i;
  }
  ASSERT(cmd != UINT32_MAX && file != UINT32_MAX);
  ASSERT(graph.nodes[cmd].cmd.cwd_offset == 0 &&
         graph.nodes[file].doc.cwd_known &&
         graph.nodes[file].doc.cwd_offset == 0);
  for (unsigned truncated = 0; truncated < 2; ++truncated) {
    graph.status = truncated ? SHELL_DEP_STATUS_TRUNCATED : 0;
    ASSERT(shell_dep_graph_validate(&graph).valid);
    const uint32_t invalid[] = {1, (uint32_t)graph.cwd_buf.len - 1,
                                (uint32_t)graph.cwd_buf.len, UINT32_MAX};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
      graph.nodes[cmd].cmd.cwd_offset = invalid[i];
      ASSERT(!shell_dep_graph_validate(&graph).valid);
      graph.nodes[cmd].cmd.cwd_offset = 0;
      graph.nodes[file].doc.cwd_offset = invalid[i];
      ASSERT(!shell_dep_graph_validate(&graph).valid);
      graph.nodes[file].doc.cwd_offset = 0;
    }
    graph.cwd_buf.data[graph.cwd_buf.len - 1] = 'x';
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    graph.cwd_buf.data[graph.cwd_buf.len - 1] = 0;
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

/* Repeated isolated groups enter with the same retained directory. Multi-
 * parent transitions must not normalize the same prefix for each group. */
/* A dot-prefixed relative child never cancels a base component. Repeated
 * equivalent targets must neither normalize nor compare the inherited long
 * prefix for every isolated cd. Alternate source spellings to require a
 * canonical transition key rather than a source-pointer cache. */
TEST(cwd_relative_child_transition_scaling) {
  static shell_dep_graph_t graph;
  char cwd[6002];
  cwd[0] = '/';
  memset(cwd + 1, 'a', 6000);
  cwd[6001] = 0;
  char source[512] = "";
  for (unsigned i = 0; i < 16; ++i)
    strcat(source, i % 2 ? "(cd ././child && cat); " : "(cd ./child && cat); ");
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shellsplit_test_source_scan_reset();
#endif
  ASSERT(parse_cwd(source, cwd, &graph) == SHELL_DEP_OK);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  ASSERT(shellsplit_test_metadata_work(
             SHELLSPLIT_TEST_WORK_PATH_NORMALIZATION) <= strlen(cwd) + 512);
  ASSERT(shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_CWD_INDEX) <= 256);
#endif
  ASSERT(graph.status == 0 && graph.cwd_buf.len == 12010);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  unsigned cats = 0;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    const shell_dep_node_t *node = &graph.nodes[i];
    if (node->type != SHELL_NODE_CMD || node->cmd.token_lens[0] != 3 ||
        memcmp(node->cmd.tokens[0], "cat", 3))
      continue;
    ASSERT(node->cmd.cwd_known && node->cmd.cwd_absolute);
    const char *target = get_cwd_str(&graph, node->cmd.cwd_offset);
    ASSERT(!memcmp(target, cwd, 6001) && !strcmp(target + 6001, "/child"));
    ++cats;
  }
  ASSERT(cats == 16);
  const struct {
    const char *base, *target;
  } cases[] = {
      {"/", "/child"},    {".", "child"},       {"", "child"},
      {"..", "../child"}, {"a/b", "a/b/child"},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    ASSERT(parse_cwd("cd ./child && cat", cases[i].base, &graph) ==
           SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int cat = find_nth_cmd(&graph, 1);
    ASSERT(cat >= 0 && graph.nodes[cat].cmd.cwd_known);
    ASSERT_STR_EQ(get_cwd_str(&graph, graph.nodes[cat].cmd.cwd_offset),
                  cases[i].target);
  }
  /* Parent transitions and relative child keys share the same private tree. */
  ASSERT(parse_cwd("(cd ../.. && cat); (cd ./x && cat); "
                   "(cd ../.. && cat); (cd ././x && cat)",
                   "/a/b/c", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(cwd_multiple_parent_transition_scaling) {
  static shell_dep_graph_t graph;
  char cwd[6006];
  cwd[0] = '/';
  memset(cwd + 1, 'a', 6000);
  memcpy(cwd + 6001, "/b/c", 5);
  char source[512] = "";
  for (unsigned i = 0; i < 16; ++i)
    strcat(source, "(cd ../.. && cat); ");
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shellsplit_test_source_scan_reset();
#endif
  ASSERT(parse_cwd(source, cwd, &graph) == SHELL_DEP_OK);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  size_t path_work =
      shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_PATH_NORMALIZATION);
  size_t index_work =
      shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_CWD_INDEX);
  ASSERT(path_work <= strlen(cwd) + 320);
  ASSERT(index_work <= 128);
#endif
  ASSERT(graph.status == 0 && graph.cwd_buf.len == 12008);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  unsigned cats = 0;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    const shell_dep_node_t *node = &graph.nodes[i];
    if (node->type != SHELL_NODE_CMD || node->cmd.token_lens[0] != 3 ||
        memcmp(node->cmd.tokens[0], "cat", 3))
      continue;
    ASSERT(node->cmd.cwd_known && node->cmd.cwd_absolute);
    const char *parent = get_cwd_str(&graph, node->cmd.cwd_offset);
    ASSERT(strlen(parent) == 6001 && !memcmp(parent, cwd, 6001));
    ++cats;
  }
  ASSERT(cats == 16);

  /* Preserve root clamping, dot components and relative-path fallback. */
  const struct {
    const char *base, *operand, *expected;
  } cases[] = {
      {"/a/b/c", "./.././..", "/a"}, {"/a/b/c", "../../..", "/"},
      {"/a/b", "../../..", "/"},     {"/", "../..", "/"},
      {"a/b", "../..", "."},         {"../a/b", "../..", ".."},
      {"a", "../..", ".."},          {".", "../..", "../.."},
      {"../a", "../..", "../.."},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    snprintf(source, sizeof(source), "cd %s && cat", cases[i].operand);
    ASSERT(parse_cwd(source, cases[i].base, &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    int command = find_nth_cmd(&graph, 1);
    ASSERT(command >= 0 && graph.nodes[command].cmd.cwd_known);
    ASSERT_STR_EQ(get_cwd_str(&graph, graph.nodes[command].cmd.cwd_offset),
                  cases[i].expected);
  }
  /* Intermediate prefixes are not public entries and need not fit. */
  shell_dep_limits_t limits;
  ASSERT(shellsplit_test_dep_limits(NULL, &limits));
  limits.cwd_buf_size = 10;
  const char *script = "cd ../.. && cat";
  ASSERT(shell_dep_graph_parse(script, strlen(script), "/a/b/c", &limits,
                               &graph) == SHELL_DEP_OK);
  ASSERT(graph.cwd_buf.len == 10);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT_STR_EQ(
      get_cwd_str(&graph, graph.nodes[find_nth_cmd(&graph, 1)].cmd.cwd_offset),
      "/a");
  pass_count++;
}

typedef struct {
  char payload[4500];
  size_t length, word_length;
  unsigned calls;
} many_resolved_paths_t;

static shell_expand_status_t
resolve_many_graph_paths(const shell_expand_word_request_t *request,
                         const char **netargv, size_t *length, void *context) {
  many_resolved_paths_t *paths = context;
  ASSERT(request->purpose == SHELL_EXPAND_WORD_ARGUMENT);
  ASSERT(request->word_length == paths->word_length);
  ++paths->calls;
  *netargv = paths->payload;
  *length = paths->length;
  return SHELL_EXPAND_RESOLVED;
}

/* The resolver classifies the original word once. Its immutable source span
 * must not be reclassified independently for every resolved pathname. */
TEST(resolved_argument_field_publication_scaling) {
  static shell_dep_graph_t graph;
  char source[4103];
  memcpy(source, "cat ", 4);
  memset(source + 4, 'a', 4096);
  memcpy(source + 4100, "$x", 3);
  many_resolved_paths_t paths = {.word_length = 4098};
  shell_dep_limits_t limits;
  ASSERT(shellsplit_test_dep_limits(NULL, &limits));
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  size_t first_work = 0;
#endif
  for (unsigned fields = 1; fields <= 64; fields *= 64) {
    size_t at = 0;
    memcpy(paths.payload + at, "4098:", 5);
    at += 5;
    memset(paths.payload + at, 'a', 4096);
    at += 4096;
    memcpy(paths.payload + at, "/a,", 3);
    at += 3;
    for (unsigned i = 1; i < fields; ++i) {
      memcpy(paths.payload + at, "2:/b,", 5);
      at += 5;
    }
    paths.length = at;
    paths.calls = 0;
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    shellsplit_test_source_scan_reset();
#endif
    ASSERT(shell_dep_graph_parse_resolved(
               source, strlen(source), "/base", &limits, &graph,
               resolve_many_graph_paths, &paths, NULL) == SHELL_DEP_OK);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    size_t work = shellsplit_test_source_scan_work();
    if (fields == 1)
      first_work = work;
    else
      ASSERT(work <= first_work + 4096);
#endif
    ASSERT(paths.calls == 1 && graph.status == 0);
    unsigned seen = 0, args = 0;
    for (uint32_t i = 0; i < graph.node_count; ++i) {
      const shell_dep_node_t *node = &graph.nodes[i];
      if (node->type != SHELL_NODE_DOC || node->doc.kind != SHELL_DOC_FILE)
        continue;
      ASSERT(node->doc.flags & SHELL_DEP_DOC_FLAG_RESOLVED_PATH);
      ASSERT(!(node->doc.flags & SHELL_DEP_DOC_FLAG_DYNAMIC_NAME));
      ASSERT(node->doc.path == source + 4 && node->doc.path_len == 4098);
      ASSERT(node->doc.cwd_known && node->doc.cwd_absolute);
      ASSERT_STR_EQ(get_cwd_str(&graph, node->doc.cwd_offset), "/base");
      if (seen == 0) {
        ASSERT(node->doc.value == paths.payload + 5);
        ASSERT(node->doc.value_len == 4098);
      } else {
        ASSERT_STRN_EQ(node->doc.value, node->doc.value_len, "/b");
      }
      ++seen;
    }
    for (uint32_t i = 0; i < graph.edge_count; ++i)
      args += graph.edges[i].type == SHELL_EDGE_ARG;
    ASSERT(seen == fields && args == fields);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

static void make_shared_argument_source(char *source, unsigned refs) {
  size_t at = 9;
  memcpy(source, "for x in ", at);
  memset(source + at, 'a', 8192);
  source[at + 8191] = '/';
  at += 8192;
  memcpy(source + at, "; do cat", 8);
  at += 8;
  for (unsigned r = 0; r < refs; ++r) {
    memcpy(source + at, " \"$x\"", 5);
    at += 5;
  }
  memcpy(source + at, "; done", 7);
}

TEST(loop_shared_argument_path_classification) {
  static shell_dep_graph_t graph;
  char source[9216];
  for (unsigned refs = 1; refs <= 32; refs *= 32) {
    make_shared_argument_source(source, refs);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    shellsplit_test_source_scan_reset();
#endif
    ASSERT(parse(source, &graph) == SHELL_DEP_OK && graph.status == 0);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    ASSERT(shellsplit_test_metadata_work(
               SHELLSPLIT_TEST_WORK_ARGUMENT_PATH_CLASSIFICATION) == 1);
#endif
    unsigned files = 0;
    for (uint32_t i = 0; i < graph.node_count; ++i) {
      const shell_dep_node_t *node = &graph.nodes[i];
      if (node->type != SHELL_NODE_DOC || node->doc.kind != SHELL_DOC_FILE)
        continue;
      ASSERT(node->doc.value == graph.scalar_assignments[0].value);
      ASSERT(node->doc.value_len == 8192);
      ++files;
    }
    ASSERT(files == refs && shell_dep_graph_validate(&graph).valid);
  }
  /* Dot, empty, whitespace, and ANSI-C truncation retain their original
   * pathname classification. Composed values also use the prepared fact. */
  const char *literal =
      "for x in . '' 'a b' $'a\\0/b' /a; do cat \"$x\" \"pre$x\"; done";
  ASSERT(parse(literal, &graph) == SHELL_DEP_OK);
  unsigned files = 0;
  for (uint32_t i = 0; i < graph.node_count; ++i)
    files += graph.nodes[i].type == SHELL_NODE_DOC &&
             graph.nodes[i].doc.kind == SHELL_DOC_FILE;
  ASSERT(files == 4 && shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_shared_resolved_payload_scaling) {
  static shell_dep_graph_t graph;
  char source[9216];
  for (unsigned refs = 1; refs <= 32; refs *= 32) {
    make_shared_argument_source(source, refs);
    ASSERT(parse(source, &graph) == SHELL_DEP_OK);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    shellsplit_test_source_scan_reset();
#endif
    ASSERT(shell_dep_graph_validate(&graph).valid);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    ASSERT(shellsplit_test_metadata_work(
               SHELLSPLIT_TEST_WORK_VALIDATION_VALUE_SCAN) == 2);
#endif
  }
  pass_count++;
}

TEST(validation_shared_source_word_scaling) {
  static shell_dep_graph_t graph;
  char source[2055];
  memcpy(source, "cat ", 4);
  memset(source + 4, 'a', 2048);
  memcpy(source + 2052, "$x", 3);
  many_resolved_paths_t paths = {.word_length = 2050};
  shell_dep_limits_t limits;
  ASSERT(shellsplit_test_dep_limits(NULL, &limits));
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  size_t first_work = 0;
#endif
  for (unsigned fields = 1; fields <= 64; fields *= 64) {
    for (unsigned i = 0; i < fields; ++i)
      memcpy(paths.payload + 5 * i, "2:a/,", 5);
    paths.length = 5 * fields;
    ASSERT(shell_dep_graph_parse_resolved(
               source, strlen(source), "/base", &limits, &graph,
               resolve_many_graph_paths, &paths, NULL) == SHELL_DEP_OK);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    shellsplit_test_source_scan_reset();
#endif
    ASSERT(shell_dep_graph_validate(&graph).valid);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    size_t work = shellsplit_test_source_scan_work();
    if (fields == 1)
      first_work = work;
    else
      ASSERT(work <= first_work + 4096);
#endif
  }
  /* Same address, different lengths must not inherit the same payload
   * or source-span proof. Ordinary callback fields may share bytes. */
  int first = -1, second = -1;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    if (graph.nodes[i].type != SHELL_NODE_DOC ||
        graph.nodes[i].doc.kind != SHELL_DOC_FILE)
      continue;
    if (first < 0)
      first = i;
    else {
      second = i;
      break;
    }
  }
  ASSERT(first >= 0 && second >= 0);
  shell_dep_doc_t *a = &graph.nodes[first].doc;
  shell_dep_doc_t *b = &graph.nodes[second].doc;
  b->value = a->value;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  b->value_len = 1;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  b->value_len = 2;
  static const char with_nul[] = "a/\0";
  a->value = b->value = with_nul;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  b->value_len = 3;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  b->value_len = 2;
  ASSERT(shell_dep_graph_validate(&graph).valid);
  b->path_len -= 2;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
static void check_validation_work(shell_dep_graph_t *graph,
                                  shellsplit_test_metadata_kind_t kind,
                                  size_t expected) {
  shellsplit_test_source_scan_reset();
  ASSERT(shell_dep_graph_validate(graph).valid);
  size_t work = shellsplit_test_metadata_work(kind);
  if (verbose)
    printf("validation work: %zu (expected %zu)\n", work, expected);
  ASSERT(work == expected);
}
#endif

TEST(validation_cwd_uniqueness_uses_lengths) {
  static shell_dep_graph_t graph;
  char source[8192], prefix[513];
  memset(prefix, 'a', sizeof(prefix) - 1);
  prefix[sizeof(prefix) - 1] = '\0';
  size_t used = 0;
  for (unsigned i = 1; i <= 8; ++i) {
    int n =
        snprintf(source + used, sizeof(source) - used, "%s(cd /%.*s && cat)",
                 i == 1 ? "" : "; ", (int)(500 + i), prefix);
    ASSERT(n > 0 && (size_t)n < sizeof(source) - used);
    used += (size_t)n;
  }
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  unsigned entries = 0;
  for (size_t i = 0; i < graph.cwd_buf.len; ++i)
    entries += graph.cwd_buf.data[i] == 0;
  ASSERT(entries == 9);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  check_validation_work(&graph, SHELLSPLIT_TEST_WORK_CWD_PAYLOAD_COMPARE, 0);
#else
  ASSERT(shell_dep_graph_validate(&graph).valid);
#endif
  /* A duplicate still requires the equal-length byte comparison. */
  uint32_t offset = 0;
  const char *last = graph.cwd_buf.data;
  while (offset < graph.cwd_buf.len) {
    last = graph.cwd_buf.data + offset;
    offset += (uint32_t)strlen(last) + 1;
  }
  size_t length = strlen(last) + 1;
  ASSERT(length <= sizeof(graph.cwd_buf.data) - graph.cwd_buf.len);
  memcpy(graph.cwd_buf.data + graph.cwd_buf.len, last, length);
  graph.cwd_buf.len += (uint32_t)length;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_memoizes_group_ancestry) {
  static shell_dep_graph_t graph;
  const char *source =
      "{ { { { cat; cat; cat; cat; cat; cat; cat; cat; }; }; }; }";
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  unsigned commands = 0, groups = 0;
  uint32_t last = UINT32_MAX;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    if (graph.nodes[i].type == SHELL_NODE_CMD) {
      ++commands;
      ASSERT(graph.nodes[i].cmd.group_depth == 4);
      last = i;
    }
    groups += graph.nodes[i].type == SHELL_NODE_GROUP;
  }
  ASSERT(commands == 8 && groups == 4);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  check_validation_work(&graph, SHELLSPLIT_TEST_WORK_GROUP_ANCESTRY_STEP, 4);
#else
  ASSERT(shell_dep_graph_validate(&graph).valid);
#endif
  graph.nodes[last].cmd.group_depth = 3;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_reuses_lowered_path_checks) {
  static shell_dep_graph_t graph;
  ASSERT(parse("for x in a b c d e f g h; do cat /some/long/path \"$x\"; done",
               &graph) == SHELL_DEP_OK);
  unsigned files = 0;
  for (uint32_t i = 0; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_DOC &&
        graph.nodes[i].doc.kind == SHELL_DOC_FILE) {
      ASSERT(graph.nodes[i].execution_ordinal != 0);
      ++files;
    }
  ASSERT(files == 8);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  check_validation_work(&graph, SHELLSPLIT_TEST_WORK_LOWERED_PATH_CHECK, 2);
#else
  ASSERT(shell_dep_graph_validate(&graph).valid);
#endif
  pass_count++;
}

TEST(validation_reuses_substitution_consumer_admission) {
  static shell_dep_graph_t graph;
  ASSERT(parse("echo \"$(cat)$(cat)$(cat)$(cat)\"", &graph) == SHELL_DEP_OK);
  unsigned captures = 0;
  for (uint32_t i = 0; i < graph.edge_count; ++i)
    if (graph.edges[i].type == SHELL_EDGE_SUBST &&
        graph.edges[i].flags & SHELL_DEP_EDGE_FLAG_SUBST_SHELL_WORD)
      ++captures;
  ASSERT(captures == 4);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  check_validation_work(&graph, SHELLSPLIT_TEST_WORK_SUBST_CONSUMER_PREPARATION,
                        1);
#else
  ASSERT(shell_dep_graph_validate(&graph).valid);
#endif
  /* A source with no executable substitution is not admitted on a fresh
   * validation call, even if its owner index was previously admitted. */
  ASSERT(parse("echo plain", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_indexes_file_capture_word) {
  static shell_dep_graph_t graph;
  const char *source = "echo \"z$(<a)$(<b)$(<c)$(<d)\"";
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  uint32_t last = UINT32_MAX;
  unsigned captures = 0;
  for (uint32_t i = 0; i < graph.edge_count; ++i)
    if (graph.edges[i].type == SHELL_EDGE_SUBST &&
        graph.nodes[graph.edges[i].from].type == SHELL_NODE_DOC) {
      ++captures;
      last = graph.edges[i].from;
    }
  ASSERT(captures == 4 && last != UINT32_MAX);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  check_validation_work(&graph, SHELLSPLIT_TEST_WORK_FILE_CAPTURE_SCAN, 1);
#else
  ASSERT(shell_dep_graph_validate(&graph).valid);
#endif
  graph.nodes[last].doc.path = strchr(source, 'z');
  ASSERT(graph.nodes[last].doc.path_len == 1);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_checks_compound_read_inventory_once) {
  static shell_dep_graph_t graph;
  ASSERT(parse("[[ -t \"$x\" && -t \"$y\" && -t \"$z\" && -t \"$w\" ]]",
               &graph) == SHELL_DEP_OK);
  unsigned reads = 0;
  uint32_t last = UINT32_MAX;
  for (uint32_t i = 0; i < graph.edge_count; ++i)
    if (graph.edges[i].type == SHELL_EDGE_ENV &&
        graph.edges[i].flags == SHELL_DEP_EDGE_FLAG_ENV_READ) {
      ++reads;
      last = graph.edges[i].from;
    }
  ASSERT(reads == 4 && last != UINT32_MAX);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  check_validation_work(&graph, SHELLSPLIT_TEST_WORK_COMPOUND_READ_CHECK, 1);
#else
  ASSERT(shell_dep_graph_validate(&graph).valid);
#endif
  graph.nodes[last].doc.name = "q";
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(construction_reuses_unchanged_composed_bindings) {
  static shell_dep_graph_t graph;
  const char *sources[] = {
      "for x in a; do for y in 1 2 3 4 5 6 7 8; do cat \"./$x\"; done; done",
      "for x in a; do for y in 1 2 3 4 5 6 7 8; do cat \"./$x/${x}\"; done; "
      "done",
  };
  const char *paths[] = {"./a", "./a/a"};
  for (unsigned j = 0; j < 2; ++j) {
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    shellsplit_test_source_scan_reset();
#endif
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    size_t work = shellsplit_test_metadata_work(
        SHELLSPLIT_TEST_WORK_LOOP_ARGUMENT_PREPARATION);
    if (verbose)
      printf("loop argument preparations: %zu\n", work);
    ASSERT(work == 1);
#endif
    ASSERT(shell_dep_graph_validate(&graph).valid);
    unsigned seen = 0;
    for (uint32_t i = 0; i < graph.node_count; ++i)
      if (graph.nodes[i].type == SHELL_NODE_DOC &&
          graph.nodes[i].doc.kind == SHELL_DOC_FILE) {
        ASSERT(graph.nodes[i].doc.value_len == strlen(paths[j]) &&
               !memcmp(graph.nodes[i].doc.value, paths[j], strlen(paths[j])));
        ++seen;
      }
    ASSERT(seen == 8);
  }
  ASSERT(
      parse("for x in a b; do for y in 1 2; do cat \"./$x/${x}\"; done; done",
            &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  unsigned seen = 0;
  for (uint32_t i = 0; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_DOC &&
        graph.nodes[i].doc.kind == SHELL_DOC_FILE) {
      const char *path = seen < 2 ? "./a/a" : "./b/b";
      ASSERT(graph.nodes[i].doc.value_len == 5 &&
             !memcmp(graph.nodes[i].doc.value, path, 5));
      ++seen;
    }
  ASSERT(seen == 4);
  ASSERT(parse("for x in a b; do for y in 1 2; do cat ./$x/$y; done; done",
               &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  seen = 0;
  for (uint32_t i = 0; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_DOC &&
        graph.nodes[i].doc.kind == SHELL_DOC_FILE) {
      const char expected[] = {'.', '/', (char)('a' + seen / 2), '/',
                               (char)('1' + seen % 2)};
      ASSERT(graph.nodes[i].doc.value_len == sizeof(expected) &&
             !memcmp(graph.nodes[i].doc.value, expected, sizeof(expected)));
      ++seen;
    }
  ASSERT(seen == 4);
  ASSERT(parse("for x in a 'bad field'; do cat ./$x/$x; done", &graph) ==
         SHELL_DEP_EPARSE);
  pass_count++;
}

TEST(validation_compound_initial_file_independent) {
  static shell_dep_graph_t graph;
  const char *sources[] = {
      "[[ -e a && \"$x\" -eq 1 ]]",
      "[[ -e a && -t \"$x\" ]]",
      "[[ ! -e a || \"$x\" -eq 1 ]]",
  };
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); ++j) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = round4_edge(&graph, SHELL_EDGE_FILE_TEST);
    ASSERT(edge != UINT32_MAX);
    round8_remove_node(&graph, graph.edges[edge].to);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("[[ a -nt b && \"$x\" -eq 1 ]]", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  uint32_t compare = round4_edge(&graph, SHELL_EDGE_FILE_COMPARE);
  ASSERT(compare != UINT32_MAX);
  uint32_t comparison = graph.edges[compare].to;
  uint32_t left = round4_edge(&graph, SHELL_EDGE_FILE_LEFT);
  uint32_t right = round4_edge(&graph, SHELL_EDGE_FILE_RIGHT);
  ASSERT(left != UINT32_MAX && right != UINT32_MAX);
  uint32_t a = graph.edges[left].to, b = graph.edges[right].to;
  ASSERT(comparison < a && a < b);
  round8_remove_node(&graph, b);
  round8_remove_node(&graph, a);
  round8_remove_node(&graph, comparison);
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  ASSERT(parse("[[ -e '' && \"$x\" -eq 1 ]]", &graph) == SHELL_DEP_OK);
  ASSERT(round4_edge(&graph, SHELL_EDGE_FILE_TEST) == UINT32_MAX);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_static_total_predicates_preserve_file_inventory) {
  static shell_dep_graph_t graph;
  const char *sources[] = {
      "[[ a = a && -e /x ]]", "[[ a = b || -e /x ]]", "[[ 1 -eq 1 && -e /x ]]",
      "[[ -t 0 && -e /x ]]",  "[[ -v x && -e /x ]]",
  };
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); ++j) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = round4_edge(&graph, SHELL_EDGE_FILE_TEST);
    ASSERT(edge != UINT32_MAX);
    round8_remove_node(&graph, graph.edges[edge].to);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  const char *skipped[] = {"[[ a = b && -e /x ]]", "[[ 1 -eq 1 || -e /x ]]",
                           "[[ x -eq 1 && -e /x ]]"};
  for (size_t j = 0; j < sizeof(skipped) / sizeof(*skipped); ++j) {
    ASSERT(parse(skipped[j], &graph) == SHELL_DEP_OK);
    ASSERT(round4_edge(&graph, SHELL_EDGE_FILE_TEST) == UINT32_MAX);
    ASSERT(shell_dep_graph_validate(&graph).valid);
  }
  pass_count++;
}

TEST(validation_reuses_conditional_node_grammar) {
  static shell_dep_graph_t graph;
  const char *sources[] = {"[[ x && y ]]", "[[ x -eq 1 && -t 1 ]]"};
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); ++j) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    check_validation_work(&graph, SHELLSPLIT_TEST_WORK_CONDITIONAL_NODE_GRAMMAR,
                          1);
#endif
  }
  ASSERT(parse("[[ x && y ]]", &graph) == SHELL_DEP_OK);
  graph.nodes[0].cmd.conditional_truth = SHELL_CONDITIONAL_FALSE;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_compound_initial_read_independent) {
  static shell_dep_graph_t graph;
  const char *sources[] = {
      "[[ -t \"$x\" && \"$y\" -eq 1 ]]",
      "[[ x -eq 1 && -t 1 ]]",
      "[[ x -eq 1 && \"$y\" -eq 1 ]]",
      "[[ -t \"$x\" && ( 2 -eq 1 || \"$y\" -eq 1 ) ]]",
  };
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); ++j) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = round4_edge(&graph, SHELL_EDGE_ENV);
    ASSERT(edge != UINT32_MAX);
    ASSERT(graph.nodes[graph.edges[edge].from].doc.name[0] == 'x');
    round8_remove_node(&graph, graph.edges[edge].from);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("[[ '' && x -eq 1 ]]", &graph) == SHELL_DEP_OK);
  ASSERT(round4_edge(&graph, SHELL_EDGE_ENV) == UINT32_MAX);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_reached_case_selector_read_completeness) {
  static shell_dep_graph_t graph;
  const char *sources[] = {
      "case \"$x\" in a) cat;; esac",
      "case \"$x$x\" in a) cat;; esac",
  };
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); ++j) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = round4_edge(&graph, SHELL_EDGE_ENV);
    ASSERT(edge != UINT32_MAX);
    ASSERT(graph.nodes[graph.edges[edge].to].group.case_selector_unresolved);
    /* The fixture has no nested group or timing indices to remap. */
    round8_remove_node(&graph, graph.edges[edge].from);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("false && case \"$x\" in a) cat;; esac", &graph) ==
         SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_redirected_test_argument_reads) {
  static shell_dep_graph_t graph;
  const char *sources[] = {
      "test -t \"$x\" >a",
      "test -t \"$x\" 2>&-",
      "[ -n \"$x\" ] 3>&-",
      "test \"$x\" = \"$y\" <a",
  };
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); ++j) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = round4_edge(&graph, SHELL_EDGE_ENV);
    ASSERT(edge != UINT32_MAX);
    round8_remove_node(&graph, graph.edges[edge].from);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  /* Compound conditional operands are not ordinary argv. */
  ASSERT(parse("false && [[ -t \"$x\" ]] >a", &graph) == SHELL_DEP_OK);
  ASSERT(round4_edge(&graph, SHELL_EDGE_ENV) == UINT32_MAX);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_indexes_compound_primary_matches) {
  static shell_dep_graph_t graph;
  const char *source =
      "[[ -e a && -e b && (-e c || -f d) && e -nt f && -e g && -e h && -e i && "
      "-e j && -e k && -e l && -e m && -e n && -e o && -e p && -e q ]]";
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(round4_edge(&graph, SHELL_EDGE_FILE_COMPARE) != UINT32_MAX);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shellsplit_test_source_scan_reset();
  ASSERT(shell_dep_graph_validate(&graph).valid);
  size_t work = shellsplit_test_metadata_work(
      SHELLSPLIT_TEST_WORK_COMPOUND_PRIMARY_MATCH);
  ASSERT(work != 0 && work <= 16 * 7);
#endif
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_FILE_TEST);
  ASSERT(edge != UINT32_MAX);
  graph.edges[edge].flags = SHELL_DEP_EDGE_FLAG_FILE_TEST_EXISTS << 1;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_indexes_static_test_matches) {
  static shell_dep_graph_t graph;
  const char *source = "test -e a -a -e b -a -e c -a -e d -a e -nt f -a -e g "
                       "-a -e h -a -e i -a -e j -a -e k -a -e l -a -e m";
  ASSERT(parse(source, &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(round4_edge(&graph, SHELL_EDGE_FILE_COMPARE) != UINT32_MAX);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shellsplit_test_source_scan_reset();
  ASSERT(shell_dep_graph_validate(&graph).valid);
  size_t work =
      shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_STATIC_TEST_MATCH);
  ASSERT(work != 0 && work <= 12);
#endif
  uint32_t edge = round4_edge(&graph, SHELL_EDGE_FILE_TEST);
  ASSERT(edge != UINT32_MAX);
  graph.edges[edge].flags = SHELL_DEP_EDGE_FLAG_FILE_TEST_EXISTS << 1;
  ASSERT(!shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_rejects_pipe_across_redirected_list_stages) {
  static shell_dep_graph_t graph;
  const char *sources[] = {"cat >a; cat <b", "cat >a; cat; cat <b"};
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); ++j) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t from = find_nth_cmd(&graph, 0), to = find_nth_cmd(&graph, j + 1);
    ASSERT(from < graph.node_count && to < graph.node_count);
    ASSERT(graph.edge_count < SHELL_DEP_MAX_EDGES);
    graph.edges[graph.edge_count++] =
        (shell_dep_edge_t){.from = from,
                           .to = to,
                           .type = SHELL_EDGE_PIPE,
                           .dir = SHELL_DIR_FORWARD,
                           .source_fd = 1,
                           .target_fd = 0};
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("cat | { cat; cat; }; cat", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

TEST(validation_numeric_direct_reads_despite_uncertainty) {
  static shell_dep_graph_t graph;
  const char *sources[] = {
      "[[ \"$x\" -eq 1 ]]",
      "[[ 1 -eq \"$x\" ]]",
      "[[ \"$x\" -eq 1 && -t 1 ]]",
      "[[ \"$x\" -eq 1 && -t \"$y\" ]]",
  };
  for (size_t j = 0; j < sizeof(sources) / sizeof(*sources); ++j) {
    ASSERT(parse(sources[j], &graph) == SHELL_DEP_OK);
    ASSERT(shell_dep_graph_validate(&graph).valid);
    uint32_t edge = round4_edge(&graph, SHELL_EDGE_ENV);
    ASSERT(edge != UINT32_MAX);
    uint32_t doc = graph.edges[edge].from;
    ASSERT(graph.nodes[doc].doc.name_len == 1 &&
           graph.nodes[doc].doc.name[0] == 'x');
    graph.nodes[doc].doc.name = "z";
    ASSERT(!shell_dep_graph_validate(&graph).valid);
    graph.nodes[doc].doc.name = "x";
    ASSERT(shell_dep_graph_validate(&graph).valid);
    round8_remove_node(&graph, doc);
    ASSERT(!shell_dep_graph_validate(&graph).valid);
  }
  ASSERT(parse("[[ '' && \"$x\" -eq 1 ]]", &graph) == SHELL_DEP_OK);
  ASSERT(round4_edge(&graph, SHELL_EDGE_ENV) == UINT32_MAX);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  pass_count++;
}

/* Removing both the graph occurrence and its matching SAIR record must
 * not hide a reached command in an otherwise well-formed lowered list. */
TEST(validation_rejects_missing_lowered_list_command) {
  shell_dep_graph_t graph;
  ASSERT(parse("for x in a; do cat; cat; done", &graph) == SHELL_DEP_OK);
  ASSERT(shell_dep_graph_validate(&graph).valid);
  ASSERT(graph.sair_operation_count == 3);
  int second = find_nth_cmd(&graph, 1);
  ASSERT(second >= 0);
  ASSERT(graph.sair_operations[2].kind == SHELL_SAIR_COMMAND_OCCURRENCE &&
         graph.sair_operations[2].index == (uint32_t)second);
  round8_remove_node(&graph, (uint32_t)second);
  --graph.sair_operation_count;
  shell_dep_graph_validation_t validation = shell_dep_graph_validate(&graph);
  ASSERT(!validation.valid && validation.error_count != 0);
  ASSERT(strstr(validation.errors[0].msg,
                "SAIR journal does not follow source lists") != NULL);
  pass_count++;
}

int main(int argc, char **argv) {
  if (argc > 1 && strcmp(argv[1], "-v") == 0)
    verbose = true;

  printf("Running depgraph tests...\n\n");

  printf("Basic Commands:\n");
  RUN(validation_rejects_missing_lowered_list_command);
  RUN(validation_compound_initial_file_independent);
  RUN(validation_static_total_predicates_preserve_file_inventory);
  RUN(validation_reuses_conditional_node_grammar);
  RUN(validation_indexes_compound_primary_matches);
  RUN(validation_indexes_static_test_matches);
  RUN(validation_rejects_pipe_across_redirected_list_stages);
  RUN(validation_compound_initial_read_independent);
  RUN(validation_numeric_direct_reads_despite_uncertainty);
  RUN(validation_reached_case_selector_read_completeness);
  RUN(validation_redirected_test_argument_reads);
  RUN(construction_reuses_unchanged_composed_bindings);
  RUN(validation_checks_compound_read_inventory_once);
  RUN(validation_indexes_file_capture_word);
  RUN(validation_reuses_substitution_consumer_admission);
  RUN(validation_reuses_lowered_path_checks);
  RUN(validation_memoizes_group_ancestry);
  RUN(validation_cwd_uniqueness_uses_lengths);
  RUN(validation_rejects_missing_async_pipeline_entry);
  RUN(validation_rejects_missing_mixed_async_routes);
  RUN(validation_rejects_missing_redirected_argument);
  RUN(validation_rejects_missing_wrapper_argument);
  RUN(validation_rejects_missing_entry_observation);
  RUN(validation_rejects_impossible_timed_test_route);
  RUN(validation_rejects_missing_nested_containment);
  RUN(validation_preserves_ambient_source_work);
  RUN(file_identity_preserves_ambient_source_work);
  RUN(validation_rejects_nonadjacent_pipe_list_escape);
  RUN(loop_scalar_binding_lookup_scaling);
  RUN(loop_reuses_immutable_segment_plans);
  RUN(validation_shared_cwd_reference_bounds);
  RUN(cwd_relative_child_transition_scaling);
  RUN(cwd_multiple_parent_transition_scaling);
  RUN(resolved_argument_field_publication_scaling);
  RUN(loop_shared_argument_path_classification);
  RUN(validation_shared_resolved_payload_scaling);
  RUN(validation_shared_source_word_scaling);
  RUN(recursive_stream_frame_reinitialization);
  RUN(graph_initialization_without_bulk_clear);
  RUN(startup_candidate_join_propagation);
  RUN(cwd_index_lengths_survive_child_joins);
  RUN(validation_rejects_ordinals_on_ordinary_topology);
  RUN(validation_rejects_missing_lowered_links);
  RUN(validation_rejects_excess_lowered_stages);
  RUN(validation_rejects_special_names_in_loop_assignments);
  RUN(validation_rejects_wrong_initial_cwd_absoluteness);
  RUN(validation_rejects_wrong_successful_cd_identity);
  RUN(validation_rejects_disconnected_static_list);
  RUN(validation_rejects_missing_pipeline_stderr);
  RUN(validation_rejects_missing_pipeline_stage_flow);
  RUN(validation_static_streams_with_argument_documents);
  RUN(validation_rejects_missing_multi_async_input);
  RUN(validation_rejects_missing_list_argument);
  RUN(resolved_identity_preserves_layout);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  RUN(cwd_index_skips_unequal_length_prefix);
  RUN(cwd_parent_scans_only_final_component);
#endif
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  RUN(startup_replay_skipped_without_candidates);
  RUN(nonalias_operands_skip_path_normalization);
  RUN(startup_parent_alias_scaling);
#endif
  RUN(validation_rejects_truncated_lowered_guard);
  RUN(validation_rejects_missing_lowered_bridge);
  RUN(validation_rejects_backgrounded_lowered_stage);
  RUN(validation_rejects_plain_cwd_absolute_disagreement);
  RUN(validation_rejects_missing_static_file_observation);
  RUN(validation_rejects_missing_plain_standard_routes);
  RUN(validation_rejects_missing_builtin_file_observation);
  RUN(validation_rejects_missing_compound_file_observation);
  RUN(validation_rejects_missing_numeric_read);
  RUN(validation_rejects_missing_terminal_read);
  RUN(validation_rejects_missing_literal_argument);
  RUN(validation_rejects_missing_empty_operand_comparison);
  RUN(validation_rejects_empty_noninitial_cwd);
  RUN(validation_rejects_cwd_certainty_after_cd_failure);
  RUN(validation_rejects_all_missing_plain_standard_routes);
  RUN(validation_rejects_orphaned_static_argument);
  RUN(validation_rejects_missing_timed_observation);
  RUN(validation_rejects_missing_async_entry_read);
  RUN(validation_rejects_missing_group_member_with_argument);
  RUN(validation_rejects_missing_literal_lowered_argument);
  RUN(validation_rejects_lowered_binding_without_one_field);
  RUN(validation_rejects_inadmissible_composed_argument_in_lowered_loop);
  RUN(validation_rejects_incorrect_composed_path_in_lowered_loop);
  RUN(validation_rejects_group_closer_word_suffix);
  RUN(validation_rejects_incorrect_lowered_argument_value);
  RUN(validation_rejects_duplicate_single_field_lowered_argument);
  RUN(validation_rejects_missing_lowered_argument);
  RUN(validation_rejects_forbidden_scalar_assignment_names);
  RUN(validation_rejects_inadmissible_lowered_builtin);
  RUN(validation_rejects_conditional_connectors_in_lowered_graph);

  RUN(parent_cd_reuses_installed_prefix);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  RUN(loop_lowering_normalizes_initial_cwd_once);
#endif
  RUN(validation_rejects_process_route_as_word_capture);
  RUN(validation_rejects_orphan_env_read_ordinals);
  RUN(validation_rejects_ordinals_on_shared_resources);
  RUN(validation_rejects_gaps_in_lowered_guard_ordinals);
  RUN(validation_rejects_noncanonical_cwd_pool);
  RUN(validation_rejects_lost_initial_cwd_certainty);
  RUN(validation_rejects_missing_standalone_async_input);
  RUN(heredoc_logical_header_framing);
  RUN(resolved_graph_preserves_work_limit_status);
  RUN(dot_only_cd_reuses_cwd_identity);
  RUN(child_cwd_initialization_reuses_normalized_identity);
  RUN(child_join_maps_inherited_cwd_directly);
  RUN(group_resolution_qualifies_absolute_cwd);
  RUN(nested_loop_join_reuses_root_cwd);
  RUN(document_constructors_reset_execution_ordinal);
  RUN(loop_invalid_cwd_capacity_is_input_error);
  RUN(validation_rejects_malformed_scalar_assignments);
  RUN(validation_rejects_ordinals_on_ordinary_topology);
  RUN(validation_rejects_missing_lowered_links);
  RUN(validation_rejects_excess_lowered_stages);
  RUN(validation_checks_combined_pipe_in_lowered_loop);
  RUN(validation_lowered_commands_preserve_cwd);
  RUN(validation_requires_standard_routes_for_lowered_commands);
  RUN(lowered_substrings_and_star_trims);
  RUN(validation_rejects_stale_lowered_path);
  RUN(validation_requires_lowered_path_arguments);
  RUN(validation_requires_bound_lowered_arguments);
  RUN(validation_rejects_unresolved_lowered_path);
  RUN(validation_rejects_special_names_in_loop_assignments);
  RUN(validation_rejects_cross_occurrence_argument_document);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  RUN(resolved_route_publication_work_bound);
#endif
  RUN(validation_rejects_plain_wrong_inherited_anchor);
  RUN(validation_rejects_plain_wrong_timing_route);
  RUN(validation_rejects_plain_wrong_async_descriptor);
  RUN(validation_rejects_case_parameter_name_overcount);
  RUN(validation_rejects_plain_cwd_disagreement);
  RUN(validation_rejects_missing_reached_cd_transition);
  RUN(validation_rejects_provably_skipped_plain_stage_flow);
  RUN(validation_rejects_timing_reachability_conflict);
  RUN(validation_rejects_missing_reached_plain_pipe_flow);
  RUN(validation_rejects_skipped_cd_transition);
  RUN(validation_rejects_plain_cwd_certainty_loss);
  RUN(validation_rejects_nonadjacent_process_list_route);
  RUN(validation_rejects_excess_direct_command_parameter_reads);
  RUN(validation_rejects_missing_plain_group_member);
  RUN(validation_rejects_process_route_list_scope);
  RUN(validation_rejects_missing_both_pipe_bindings);
  RUN(validation_rejects_plain_pipe_nonstdin_reader);
  RUN(validation_rejects_conflicting_plain_stderr_routes);
  RUN(validation_rejects_elided_document_scope_escape);
  RUN(validation_rejects_plain_closed_timing_report);
  RUN(validation_rejects_excess_case_parameter_reads);
  RUN(validation_rejects_missing_local_pipe_binding);
  RUN(validation_rejects_wrong_side_of_local_pipe);
  RUN(validation_rejects_list_neighbor_pipe_flow);
  RUN(validation_rejects_descriptor_exec_pipe_flow);
  RUN(validation_rejects_argvless_default_io);
  RUN(validation_rejects_unselected_auxiliary_route);
  RUN(validation_rejects_nonpersistent_open_escape);
  RUN(validation_rejects_conditional_capture_provenance);
  RUN(validation_rejects_inline_capture_cwd_mismatch);
  RUN(validation_rejects_descriptor_exec_body_io);
  RUN(validation_rejects_pipe_binding_across_list);
  RUN(validation_rejects_missing_inline_input_owner);
  RUN(validation_rejects_filename_capture_cwd_mismatch);
  RUN(validation_rejects_unrelated_filename_producer);
  RUN(validation_rejects_unrelated_process_word_producer);
  RUN(validation_rejects_unrelated_selector_producer);
  RUN(validation_rejects_unrelated_collector_producer);
  RUN(validation_rejects_foreground_async_input);
  RUN(backtick_file_capture);
  RUN(validation_rejects_retained_pipe_cycle_without_flow);
  RUN(validation_rejects_false_document_capture_operand);
  RUN(validation_rejects_unreached_conditional_file_capture);
  RUN(validation_rejects_missing_direct_file_open_owner);
  RUN(validation_rejects_nonneighbor_word_capture);
  RUN(validation_rejects_implicit_input_without_async_stage);
  RUN(bash_stdin_code_inherited_posix_mode);
  RUN(validation_rejects_assignment_only_crossing_predecessor);
  RUN(validation_rejects_false_file_capture_operand);
  RUN(validation_rejects_file_capture_cwd_mismatch);
  RUN(validation_rejects_nonselector_group_capture);
  RUN(validation_rejects_list_sibling_capture);
  RUN(supplied_fast_parser_contract);
  RUN(truncation_missing_compound_scope);
  RUN(truncation_incomplete_simple_stage);
  RUN(truncation_missing_compound_redirect);
  RUN(truncation_heredoc_inventory);
  RUN(truncation_inline_document_allocation);
  RUN(truncation_redirect_document_allocation);
  RUN(truncation_assignment_document_allocation);
  RUN(truncation_internal_token_inventory);
  RUN(argv_budget_excludes_redirects);
  RUN(argv_budget_excludes_prefix_assignments);
  RUN(argv_budget_allows_empty_argv);
  RUN(argv_budget_preserves_recursive_graphs);
  RUN(herestring_after_exact_token_inventory);
  RUN(heredoc_after_exact_token_inventory);
  RUN(group_tail_token_capacity_is_truncation);
  RUN(group_document_after_exact_token_inventory);
  RUN(loop_body_token_capacity_is_truncation);
  RUN(group_inventory_exhaustion_clears_unprepared_owners);
  RUN(zero_node_capacity_publishes_empty_unresolved_paths);
  RUN(nested_substitution_directories);
  RUN(conditional_here_string_resumes_before_yielding_operand);
  RUN(truncation_zero_argv_body_routes);
  RUN(truncation_zero_argv_named_binding);
  RUN(truncation_argv_startup_replay);
  RUN(truncation_argv_startup_cwd_alias);
  RUN(truncation_unreconciled_prefix_routes);
  RUN(truncation_incomplete_pipeline_unit);
  RUN(truncation_incomplete_and_or_unit);
  RUN(truncation_group_redirect_events);
  RUN(truncation_group_inline_document_events);
  RUN(graph_pipeline_negation_parity);
  RUN(timed_empty_stage_connector_scope);
  RUN(document_prefix_preserves_conditional_looking_argv);
  RUN(validation_diagnostic_invariants);
  RUN(truncated_case_selector_diagnostic);

  printf("\nOperators:\n");
  RUN(bash_pipeline_time_report_routes);
  RUN(timing_report_document_liveness);
  RUN(bash_pipeline_time_document_stages);
  RUN(descriptor_contract);
  RUN(persistent_auxiliary_duplication_routes);
  RUN(exit_operand_and_status_transfer);
  RUN(scope_termination_descriptor_continuations);
  RUN(named_fd_allocation_cleanup);
  RUN(redirect_setup_outcome_substitutions);
  RUN(reachability_cwd_transitions);
  RUN(skipped_duplication_operand_syntax);
  RUN(validation_rejects_duplicate_time_report_routes);
  RUN(bash_pipeline_time_external_count_validation);

  printf("\nRedirects:\n");
  RUN(legacy_combined_output_redirects);
  RUN(named_fd_unconnected_process_substitution_routes);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
#endif
  RUN(named_fd_ifs_expansion_routes);
  RUN(named_fd_recursive_snapshot_timing);
  RUN(decoded_assignment_targets_and_env_docs);
  RUN(named_fd_route_cross_product_matrix);

  printf("\nCWD Tracking:\n");
  RUN(cwd_matrix);
  RUN(cwd_leading_parent_physical_fallback);
  RUN(cwd_decoded_operand_matrix);
  RUN(cd_graph_visible_effects);
  RUN(file_identity_after_source_scratch_exhaustion);
  RUN(graph_validation_after_source_scratch_exhaustion);
  RUN(file_identity_requires_directory);
  RUN(duplication_operand_does_not_take_the_next_redirect);
  RUN(final_backslash_is_a_literal_word);
  RUN(live_route_states_survive_journal_collection);
  RUN(named_fd_prefixed_process_substitution_is_a_word);
  RUN(global_declaration_and_export_array_options);
  RUN(spaced_close_marker_ends_the_redirect);
  RUN(named_descriptor_clobber_redirect);
  RUN(continued_descriptor_close_marker);
  RUN(dump_shows_an_unknown_cwd);
  RUN(bash_stdin_code_alias_dot_components);
  RUN(bash_stdin_code_parent_components_may_alias);
  RUN(bash_stdin_code_prior_exported_startup_files);
  RUN(bash_stdin_code_quoted_export_operands);
  RUN(bash_stdin_code_mutated_exported_startup_files);
  RUN(bash_stdin_code_inherited_export_attribute);
  RUN(bash_stdin_code_relative_and_thread_aliases);
  RUN(bash_stdin_code_combined_declaration_flags);
  RUN(bash_stdin_code_cwd_descriptor_aliases);
  RUN(bash_stdin_code_startup_relative_names);
  RUN(bash_stdin_code_startup_value_reexpansion);
  RUN(bash_stdin_code_startup_regressions);
  RUN(bash_stdin_code_invocation_grammar);
  RUN(round6_cwd_alias_matching);
  RUN(round6_rcfile_tilde);
  RUN(round6_automatic_noexec);
  RUN(round6_dynamic_startup_write_through);
  RUN(bash_stdin_code_remote_rcfile);
  RUN(bash_stdin_code_pretty_print_execution);
  RUN(bash_stdin_code_exec_invocation_name);
  RUN(bash_stdin_code_explicit_script_path_search);
  RUN(bash_stdin_code_path_writes);
  RUN(bash_stdin_code_prefix_assignment_substitution);
  RUN(bash_stdin_code_dynamic_export_dispatch);
  RUN(bash_stdin_code_expanded_export_operand);
  RUN(bash_stdin_code_dynamic_lowercase_export);
  RUN(bash_stdin_code_dynamic_printf_target);
  RUN(bash_stdin_code_printf_count_startup_filename);
  RUN(bash_stdin_code_printf_opaque_startup_write);
  RUN(bash_stdin_code_getopts_startup_write);
  RUN(bash_stdin_code_missing_command_string);
  RUN(bash_stdin_code_exec_external_target_not_builtin);
  RUN(bash_stdin_code_privileged_startup);
  RUN(bash_stdin_code_exec_clear_environment);
  RUN(bash_stdin_code_login_rcfile);
  RUN(bash_stdin_code_static_sh_startup_modes);
  RUN(bash_stdin_code_dynamic_exec_alias_operand);
  RUN(bash_stdin_code_long_parent_alias);
  RUN(bash_stdin_code_alias_requires_directory);
  RUN(bash_stdin_code_declaration_unexport_assignment);
  RUN(bash_stdin_code_full_argv_startup_replay);
  RUN(bash_stdin_code_dynamic_rcfile_operand);
  RUN(bash_stdin_code_retained_prefix_assignment);
  RUN(bash_stdin_code_assignment_doc_ownership);
  RUN(bash_stdin_code_read_prefix_scope);
  RUN(bash_stdin_code_declaration_prefix_scope);
  RUN(bash_stdin_code_export_prefix_promotion);
  RUN(bash_stdin_code_login_alias_basename);
  RUN(bash_stdin_code_su_login_startup);
  RUN(bash_stdin_code_printf_last_opaque_format);
  RUN(bash_stdin_code_startup_escaped_newline);
  RUN(bash_stdin_code_restricted_option_error);
  RUN(bash_stdin_code_lowercase_attribute_conflict);
  RUN(stdin_code_kornshell_names);
  RUN(declaration_option_bundles);
  RUN(bash_stdin_code_benign_declaration_options);
  RUN(posix_brace_group_input_and_redirect);
  RUN(static_file_identity_and_effective_group_pipe_routes);
  RUN(ambiguous_async_stdin_is_not_definite_pipe);
  RUN(predecoded_file_identity);
  RUN(predecoded_compact_file_identity);
  RUN(exec_prepared_outcome_contract);
  RUN(prefix_binding_index_scaling);
  RUN(canonical_heredoc_delimiter_contract);
  RUN(adjacent_substitution_consumers);

  printf("\nEnvironment Variables:\n");

  printf("\nFile Arguments:\n");
  RUN(file_argument_positions);

  printf("\nSubshells:\n");

  printf("\nHeredocs and herestrings:\n");
  RUN(document_content_api_error_contract);
  RUN(expandable_heredoc_substitution_matrix);
  RUN(process_substitution_stream_topology);
  RUN(recursive_fd_import_final_routes);
  RUN(pipeline_group_scope_state);
  RUN(unconnected_process_redirect_replaces_descriptor);
  RUN(descriptor_metadata_scaling);
  RUN(pipe_publication_respects_edge_budget);
  RUN(construction_stage_work_accounting);
  RUN(endpoint_compaction_work_accounting);
  RUN(capture_endpoint_work_accounting);
  RUN(nested_capture_publication_scaling);
  RUN(indexed_named_route_mutations);
  RUN(conditional_named_binding_invalidation);
  RUN(descriptor_import_identity_scaling);
  RUN(process_pipe_descriptor_installation);
  RUN(stream_resource_limit_contract);
  RUN(nested_node_limit_contract);
  RUN(recursive_fd_import_survives_endpoint_pruning);
  RUN(composite_process_substitution_redirects);
  RUN(brace_group_process_substitution_recursion_limit);

  printf("\nError Handling:\n");
  RUN(null_input);
  RUN(resolver_workspace_contract);
  RUN(adversarial_limits);
  RUN(if_lists_are_alternatives_of_the_condition);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  RUN(union_memo_exhaustion_fails_closed);
#endif
  RUN(compounds_past_the_parser_capacity_truncate);
  RUN(limit_matrix);

  printf("\nGraph Integrity:\n");
  RUN(validation_matrix);
  RUN(background_metadata_covers_complete_async_list);
  RUN(validation_rejects_static_empty_file_use);
  RUN(validation_rejects_noncontained_group_span);
  RUN(validation_rejects_mismatched_timed_group_span);
  RUN(validation_rejects_failed_transient_file);
  RUN(validation_rejects_arithmetic_shell_word_substitution);
  RUN(validation_rejects_non_file_argument_documents);
  RUN(validation_rejects_malformed_named_fd_metadata);
  RUN(validation_rejects_ambiguous_fd_open_forms);
  RUN(validation_rejects_corrupt_counts_documents_and_endpoint_shapes);
  RUN(validation_rejects_inconsistent_public_metadata);
  RUN(validation_rejects_mismatched_expression_and_document_roles);
  RUN(validation_rejects_duplicate_group_and_expression_effects);
  RUN(validation_rejects_missing_operand_and_effect_facts);
  RUN(validation_rejects_expansion_of_literal_heredoc);
  RUN(validation_rejects_dup_without_redirect_metadata);
  RUN(validation_rejects_empty_unary_file_observation);
  RUN(validation_rejects_word_expansion_into_arithmetic);
  RUN(validation_rejects_malformed_unlinked_env_reference);
  RUN(validation_rejects_substitution_from_failed_file);
  RUN(validation_rejects_file_content_as_descriptor_route);
  RUN(validation_rejects_content_from_transient_file);
  RUN(validation_rejects_filename_expansion_cycles);
  RUN(validation_rejects_synchronous_background_source);
  RUN(validation_rejects_ambiguous_conditional_primary_operator);
  RUN(validation_rejects_multiple_environment_owners);
  RUN(validation_rejects_wrappers_on_expression_commands);
  RUN(implicit_pipeline_duplication_validates);
  RUN(validation_rejects_empty_file_open);
  RUN(validation_rejects_shared_comparison_operand);
  RUN(validation_rejects_argument_cwd_contradiction);
  RUN(validation_rejects_argument_document_byte_flow);
  RUN(validation_rejects_competing_list_connectors);
  RUN(validation_rejects_claimed_filesystem_truth);
  RUN(validation_rejects_collected_expansion_cycle);
  RUN(validation_rejects_shared_argument_document);
  RUN(validation_rejects_predicate_cwd_contradiction);
  RUN(validation_rejects_predicate_document_byte_flow);
  RUN(validation_rejects_cross_group_list_connector);
  RUN(validation_rejects_incorrect_empty_comparison_truth);
  RUN(spaced_duplicate_followed_by_redirect);
  RUN(group_herestring_final_backslash);
  RUN(validation_rejects_missing_here_string_word);
  RUN(validation_rejects_empty_measured_command_span);
  RUN(validation_rejects_close_without_redirect_metadata);
  RUN(validation_rejects_inconsistent_effective_command_position);
  RUN(validation_rejects_duplicate_single_primary_observations);
  RUN(validation_rejects_invalid_terminal_pipe_reader);
  RUN(validation_rejects_contradictory_conditional_summaries);
  RUN(validation_rejects_inactive_command_identity);
  RUN(cwd_capacity_never_invents_identity);
  RUN(command_token_capacity);
  RUN(validation_rejects_open_without_redirect_metadata);
  RUN(validation_rejects_orphan_environment_read);
  RUN(validation_rejects_invalid_conditional_operand_spans);
  RUN(validation_rejects_mismatched_conditional_file_test);
  RUN(validation_rejects_mismatched_conditional_file_comparison);
  RUN(validation_rejects_nonnumeric_conditional_arithmetic_status);
  RUN(validation_rejects_malformed_group_metadata);
  RUN(validation_rejects_oob_branching_group_parent);
  RUN(merged_descriptor_routes_are_unique);
  RUN(validation_rejects_duplicate_logical_named_route);
  RUN(validation_rejects_expression_pipe_and_subst_bytes);
  RUN(validation_rejects_unproven_arithmetic_truth);
  RUN(validation_rejects_truncated_known_nonpredicate_observer);
  RUN(validation_rejects_unknown_complete_cwd_owner);
  RUN(validation_rejects_duplicate_unresolved_argument_occurrence);
  RUN(validation_rejects_oob_topology_and_control_cycles);
  RUN(validation_defensive_diagnostics_matrix);
  RUN(resource_limit_cross_product_matrix);
  RUN(document_and_cwd_boundary_contract);
  RUN(unreached_documents_are_not_transient);
  RUN(combined_redirect_capacity_status);
  RUN(validation_rejects_redirect_setup_cwd_contradiction);
  RUN(validation_rejects_endpoint_setup_without_redirect);
  RUN(validation_rejects_append_read_access);
  RUN(validation_rejects_split_setup_descriptor);
  RUN(validation_rejects_unmarked_transient_input_documents);
  RUN(overwritten_process_input_retains_raw_pipe);
  RUN(replaced_process_redirect_retains_child_pipe);
  RUN(raw_process_pipe_named_reader_validates);
  RUN(resolved_input_error_clears_previous_status);
  RUN(validation_rejects_duplicate_document_setup_directions);
  RUN(validation_rejects_direct_process_setup_without_redirect);
  RUN(validation_rejects_setup_only_expansion_collector);
  RUN(bash_single_hyphen_information_options);
  RUN(empty_process_substitution_feature_consistency);
  RUN(validation_rejects_substitution_into_static_here_string);
  RUN(validation_rejects_argument_spelling_mismatch);
  RUN(validation_rejects_unresolved_file_claiming_static_name);
  RUN(validation_rejects_dynamic_effective_target_claim);
  RUN(validation_rejects_incompatible_list_successor_kinds);
  RUN(compound_named_redirect_trailing_continuation);
  RUN(compound_process_redirect_trailing_continuation);
  RUN(validation_rejects_resolved_literal_redirect);
  RUN(validation_rejects_filename_dependency_without_substitution);
  RUN(validation_rejects_non_shell_stdin_code);
  RUN(validation_rejects_incorrect_arithmetic_truth);
  RUN(compound_named_redirect_inner_continuations);
  RUN(env_reference_accessors_reject_malformed_names);
  RUN(validation_rejects_bash_invocation_truth_mismatch);
  RUN(validation_rejects_incorrect_literal_string_truth);
  RUN(validation_rejects_missing_conditional_dynamic_name);
  RUN(validation_rejects_persistent_file_access_direction);
  RUN(validation_rejects_resolved_literal_conditional);
  RUN(validation_rejects_incorrect_numeric_truth);
  RUN(validation_rejects_definite_unknown_stdin_target);
  RUN(validation_rejects_wrong_wrapper_identity);
  RUN(validation_rejects_nonpredicate_file_observer);
  RUN(validation_rejects_expandable_quoted_delimiter);
  RUN(mixed_heredoc_delimiter_preserves_source);
  RUN(validation_rejects_excess_static_argument_occurrences);
  RUN(validation_rejects_impossible_static_expansion_failure);
  RUN(validation_rejects_incorrect_binary_string_truth);
  RUN(validation_rejects_impossible_empty_file_truth);
  RUN(validation_rejects_cross_scope_time_owner);
  RUN(validation_rejects_static_command_expansion_consumer);
  RUN(empty_initial_cwd_preserves_relative_identity);
  RUN(validation_rejects_reused_unary_operand);
  RUN(validation_rejects_shared_file_capture);
  RUN(nested_file_pathname_expansion);
  RUN(validation_rejects_multiple_list_successors);
  RUN(validation_rejects_argument_without_argument_word);
  RUN(validation_rejects_null_command_stdin_code);
  RUN(validation_rejects_capture_as_redirect_resource);
  RUN(validation_rejects_shared_expansion_collector);
  RUN(validation_rejects_unmarked_numeric_setup);
  RUN(validation_rejects_mixed_append_modes);
  RUN(validation_rejects_inconsistent_required_open);
  RUN(validation_rejects_split_document_open_owners);
  RUN(env_name_api_rejects_malformed_read);
  RUN(validation_rejects_argument_source_role);
  RUN(validation_rejects_incomplete_timed_command_span);
  RUN(validation_rejects_command_outside_group_span);
  RUN(validation_rejects_unordered_argv_spans);
  RUN(validation_rejects_required_implicit_read);
  RUN(recursive_cwd_pool_dedup);
  RUN(validation_rejects_non_cd_cwd_edge);
  RUN(cwd_logical_physical_fallback);
  RUN(normalized_cwd_capacity);
  RUN(cwd_root_separator_capacity);
  RUN(cwd_combined_spelling_capacity);
  RUN(cwd_oversized_operand_normalization);
  RUN(journal_restore_work_accounting);
  RUN(guard_bookkeeping_work_accounting);
  RUN(publication_census_work_accounting);
  RUN(initial_cwd_long_spelling_capacity);
  RUN(prior_assignment_lookup_work_accounting);
  RUN(observation_transfer_work_accounting);
  RUN(validation_rejects_numeric_self_dup);
  RUN(validation_rejects_duplicate_cwd_transition);
  RUN(validation_rejects_non_if_branching_list_successors);
  RUN(validation_effective_command_and_exec_target);
  RUN(validation_rejects_predicate_dynamic_path_and_false_wrapper);
  RUN(validation_rejects_inconsistent_conditional_coverage);
  RUN(root_identity_exact_capacity);
  RUN(validation_rejects_unresolved_string_and_orphan_arithmetic);
  RUN(validation_rejects_duplicate_flow_and_mismatched_time_negation);
  RUN(validation_rejects_non_predicate_env_read_owner);
  RUN(validation_rejects_extra_primary_obs_reversed_compare_and_plain_arg);
  RUN(arithmetic_frame_continuations);
  RUN(normalized_file_identity_output_capacity);
  RUN(validation_rejects_structural_ancestry_cycles_and_process_self);
  RUN(brace_redirect_and_capture_multiplicity);
  RUN(validation_rejects_invalid_process_word_collector);
  RUN(redirect_brace_elision);
  RUN(validation_rejects_process_word_cycles);
  RUN(validation_rejects_invalid_pipe_scope_negation_and_conflicts);
  RUN(imported_descriptor_routes_are_unique);
  RUN(validation_rejects_unobserved_literal_filesystem_truth);
  RUN(validation_rejects_static_conditional_expansion_consumer);
  RUN(validation_rejects_static_heredoc_expansion_consumer);
  RUN(validation_rejects_unestablished_exec_target);
  RUN(validation_rejects_resolved_nonpath_argument);
  RUN(validation_rejects_unknown_complete_predicate_owner);
  RUN(validation_rejects_outside_timed_pipeline);
  RUN(validation_rejects_truncated_contradictory_group_ancestry);
  RUN(validation_rejects_renamed_literal_test_path);
  RUN(validation_rejects_incorrect_terminal_truth);
  RUN(validation_rejects_unproven_numeric_comparison);
  RUN(validation_rejects_nonnumeric_conditional_env_read);
  RUN(validation_rejects_static_process_word_consumer);
  RUN(truncated_expression_process_redirects_are_setup);
  RUN(validation_rejects_hidden_static_command_target);
  RUN(validation_rejects_unproven_stdin_code_absence);
  RUN(validation_rejects_reversed_dynamic_comparison_operands);
  RUN(validation_rejects_foreign_test_operand_span);
  RUN(validation_rejects_transient_operand_documents);
  RUN(validation_rejects_false_dynamic_ordinary_path);
  RUN(nested_descriptor_route_never_invents_inherited_fd);
  RUN(validation_rejects_false_dynamic_predicate_path);
  RUN(validation_rejects_wrong_literal_test_predicate);
  RUN(validation_rejects_fabricated_literal_arithmetic_read);
  RUN(validation_rejects_contextual_stdin_absence);
  RUN(validation_rejects_dynamic_target_stdin_none);
  RUN(validation_rejects_descriptor_process_self_route);
  RUN(validation_rejects_impossible_group_summary);
  RUN(validation_rejects_duplicate_static_test_observation);
  RUN(validation_rejects_foreign_test_parameter_read);
  RUN(validation_rejects_foreign_terminal_parameter_read);
  RUN(validation_rejects_foreign_case_parameter_read);
  RUN(validation_rejects_assignment_after_unrelated_argv);
  RUN(validation_rejects_static_expansion_uncertainty);
  RUN(validation_rejects_proved_numeric_coverage_barrier);
  RUN(validation_rejects_truncated_foreground_background_connector);
  RUN(validation_rejects_forged_conditional_summary);
  RUN(validation_rejects_definite_literal_terminal_state);
  RUN(validation_rejects_proved_numeric_expansion_uncertainty);
  RUN(validation_rejects_duplicate_assignment_occurrence);
  RUN(validation_rejects_duplicate_open_occurrence);
  RUN(validation_rejects_unowned_static_dynamic_name);
  RUN(validation_rejects_wrong_group_opener_kind);
  RUN(validation_rejects_process_word_collector_setup);
  RUN(truncated_recursive_expression_diagnostics_are_flow);
  RUN(validation_rejects_missing_group_closer);
  RUN(validation_rejects_duplicate_here_input_occurrence);
  RUN(validation_rejects_truncated_cross_group_list_connector);
  RUN(validation_rejects_unresolved_terminal_truth);
  RUN(validation_rejects_static_compound_substitution_consumer);
  RUN(validation_rejects_wrong_compound_file_predicate);
  RUN(validation_rejects_duplicate_truncated_list_successors);
  RUN(validation_rejects_duplicate_command_occurrence);
  RUN(validation_rejects_multiword_herestring_span);
  RUN(validation_rejects_truncated_fictitious_exec_target);
  RUN(validation_rejects_wrong_compound_truth);
  RUN(validation_rejects_foreign_compound_env_read);
  RUN(validation_rejects_duplicate_compound_observation);
  RUN(validation_rejects_duplicate_expression_occurrence);
  RUN(validation_rejects_truncated_non_if_alternatives);
  RUN(validation_rejects_truncated_nonbuiltin_target);
  RUN(validation_rejects_truncated_outside_timer);
  RUN(validation_rejects_duplicate_group_occurrence);
  RUN(validation_rejects_short_circuited_filesystem_observation);
  RUN(validation_rejects_fabricated_compound_coverage);
  RUN(validation_rejects_truncated_assignment_owner_contradiction);
  RUN(validation_rejects_unowned_fabricated_resolved_path);
  RUN(validation_rejects_wrapped_exec_wrong_open_direction);
  RUN(validation_rejects_truncated_bash_stdin_prefix_contradiction);
  RUN(validation_rejects_skipped_conditional_dependencies);
  RUN(validation_rejects_unresolved_unary_file_truth);
  RUN(validation_rejects_missing_numeric_expansion_coverage);
  RUN(validation_rejects_multiword_argument_and_file_spans);
  RUN(validation_rejects_duplicate_open_with_changed_length);
  RUN(validation_rejects_assignment_crossing_predecessor);
  RUN(validation_rejects_truncated_foreign_terminal_read);
  RUN(validation_rejects_wrong_decisive_compound_truth);
  RUN(validation_rejects_missing_compound_numeric_coverage);
  RUN(validation_rejects_reversed_list_source_order);
  RUN(validation_rejects_reversed_effective_pipe_pair);
  RUN(validation_rejects_duplicate_unopened_here_input);
  RUN(validation_rejects_truncated_operand_preceding_owner);
  RUN(env_name_api_rejects_multiword_assignment_span);
  RUN(validation_rejects_foreground_background_group_body);
  RUN(validation_rejects_hidden_contradictory_builtin_owner);
  RUN(validation_rejects_truncated_operand_crossing_successor);
  RUN(validation_rejects_truncated_duplicate_retained_argument);
  RUN(validation_rejects_duplicate_unopened_literal_file);
  RUN(validation_rejects_unowned_dynamic_path_claiming_static);
  RUN(validation_rejects_duplicate_cwd_pool_entries);
  RUN(test_path_continuation_matches_retained_argv);
  RUN(validation_rejects_unowned_multiword_file);
  RUN(validation_rejects_overlapping_list_groups);
  RUN(validation_rejects_duplicate_timing_occurrence);
  RUN(validation_rejects_timing_crossing_list_connector);
  RUN(validation_rejects_late_timing_target);
  RUN(validation_rejects_conflicting_pipeline_negation);
  RUN(validation_rejects_conflicting_pipeline_background);
  RUN(validation_rejects_fabricated_implicit_duplication);
  RUN(validation_rejects_truncated_cross_scope_pipe_pair);
  RUN(validation_rejects_pipe_pair_at_list_boundary);
  RUN(validation_rejects_truncated_pipe_boundary_route_conflict);
  RUN(validation_rejects_conflicting_pipeline_timing);
  RUN(validation_rejects_assignment_inside_predecessor);
  RUN(validation_rejects_shared_static_comparison_span);
  RUN(validation_rejects_partial_retained_test_operand);
  RUN(truncated_group_redirect_prepass_is_not_published);
  RUN(validation_rejects_duplicate_physical_argument);
  RUN(validation_rejects_partial_retained_argument);
  RUN(validation_rejects_overlapping_execution_spans);
  RUN(validation_rejects_concealed_bash_stdin_prefix);
  RUN(validation_rejects_truncated_unknown_stdin_none);
  RUN(validation_rejects_cross_pipe_descriptor_route);
  RUN(validation_rejects_assignment_beyond_successor);
  RUN(validation_rejects_partial_export_assignment);
  RUN(validation_rejects_concealed_nonexport_assignment);
  RUN(validation_rejects_cross_group_assignment);
  RUN(validation_rejects_nonpersistent_exec_implicit_dup);
  RUN(validation_rejects_duplicate_static_file_test);
  RUN(validation_rejects_process_route_against_local_pipe);
  RUN(validation_rejects_mixed_argument_resolution);

  RUN(validation_rejects_file_operands_crossing_pipe);
  RUN(validation_rejects_foreign_herestring_setup);
  RUN(validation_rejects_foreign_group_setup);
  RUN(validation_rejects_expression_body_as_setup_operand);
  RUN(validation_rejects_required_bash_stdin_absence);
  RUN(validation_rejects_inspection_wrapper_stdin_code);
  RUN(validation_rejects_foreign_file_capture_operand);

  RUN(validation_rejects_branching_syntactic_pipe_pairs);
  RUN(validation_rejects_cross_pipe_assignment);
  RUN(validation_rejects_cross_group_file_operands);
  RUN(validation_rejects_duplicate_static_file_comparison);
  RUN(validation_rejects_fixed_bash_stdin_mode_conflict);
  RUN(validation_rejects_retained_exec_option_error);
  RUN(validation_rejects_retained_exec_error_implicit_dup);
  RUN(validation_rejects_retained_command_string_stdin);
  RUN(validation_accepts_automatic_interactivity_after_dump_prefix);
  RUN(validation_rejects_retained_alias_mode_conflict);
  RUN(validation_rejects_foreign_file_setup_operand);
  RUN(validation_rejects_argv_as_file_setup_operand);

  printf("\nComplex:\n");
  RUN(graph_dump_contract);
  RUN(name_helpers);

  printf("\n========================================\n");
  printf("Results: %d passed, %d failed\n", pass_count, fail_count);
  return fail_count > 0 || selection_matched_nothing() ? 1 : 0;
}
