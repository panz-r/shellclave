#include "depgraph_test_workspace.h"
#include "shellgate.h"
#include "test_sg_failures.h"
#include "test_source_scans.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition)                                                       \
  do {                                                                         \
    if (!(condition)) {                                                        \
      fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition);          \
      exit(EXIT_FAILURE);                                                      \
    }                                                                          \
  } while (0)

static shell_dep_graph_t graph;
static sg_result_t result;

static sg_effect_result_t check(sg_gate_t *gate, const char *source,
                                sg_effect_status_t expected,
                                sg_verdict_t verdict, uint64_t id) {
  size_t n = strlen(source);
  CHECK(shell_dep_graph_parse(source, n, "/project", NULL, &graph) ==
        SHELL_DEP_OK);
  sg_effect_result_t borrowed;
  size_t parses =
      shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_PROCESS_STRICT_PARSE);
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &borrowed) ==
        SG_OK);
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_PROCESS_STRICT_PARSE) == parses);
  CHECK(borrowed.status == expected);
  if (expected != SG_EFFECT_NO_MATCH) {
    CHECK(borrowed.verdict == verdict && borrowed.rule_id == id);
    CHECK(borrowed.first_edge < graph.edge_count);
    CHECK(borrowed.second_edge == UINT32_MAX ||
          borrowed.second_edge < graph.edge_count);
  }

  size_t size = sg_gate_evaluate_size_hint(n);
  char *buffer = malloc(size);
  CHECK(buffer);
  CHECK(sg_gate_evaluate(gate, source, n, buffer, size, &result) == SG_OK);
  if (result.effect.status != borrowed.status)
    fprintf(stderr, "effect status on %s: source %d, borrowed %d\n", source,
            result.effect.status, borrowed.status);
  CHECK(result.effect.status == borrowed.status);
  if (expected != SG_EFFECT_NO_MATCH) {
    CHECK(result.effect.rule_id == id && result.effect.verdict == verdict);
    CHECK(result.verdict == verdict);
    for (uint32_t i = 0; i < result.output_count; ++i)
      CHECK(result.outputs[i].verdict == verdict);
  }
  free(buffer);
  return borrowed;
}

static st_policy_t *command_policy(const char *cpl) {
  st_policy_ctx_t *context = st_policy_ctx_new();
  CHECK(context);
  st_policy_t *policy = st_policy_new(context);
  st_policy_ctx_release(context);
  CHECK(policy);
  st_netpattern_t pattern = {0};
  CHECK(st_netpattern_from_cpl_owned(cpl, &pattern) == ST_OK);
  CHECK(st_policy_add_netpattern_view(
            policy, (st_netpattern_view_t){pattern.data, pattern.length}) ==
        ST_OK);
  st_netpattern_free(&pattern);
  return policy;
}

static void test_paths_and_atomic_install(sg_gate_t *gate) {
  char path[] = "/project/protected";
  sg_effect_rule_t rules[] = {
      {.id = 10,
       .outcome = SG_VERDICT_REVIEW,
       .first = {.kind = SG_EFFECT_FILE_OUTPUT}},
      {.id = 11,
       .outcome = SG_VERDICT_DENY,
       .first = {.kind = SG_EFFECT_FILE_OUTPUT,
                 .path = path,
                 .path_length = sizeof(path) - 1}},
  };
  CHECK(sg_gate_set_effect_rules(gate, rules, 2) == SG_OK);
  path[9] = '?'; /* The compiled plan does not borrow path text. */
  check(gate, "echo x >./protected", SG_EFFECT_MATCH, SG_VERDICT_DENY, 11);
  check(gate, "echo x >>protected", SG_EFFECT_MATCH, SG_VERDICT_DENY, 11);
  check(gate, "echo x >protected >elsewhere", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        11);
  check(gate, "echo x >elsewhere", SG_EFFECT_MATCH, SG_VERDICT_REVIEW, 10);
  check(gate, "echo /project/protected", SG_EFFECT_NO_MATCH, 0, 0);
  rules[1].id = 10;
  CHECK(sg_gate_set_effect_rules(gate, rules, 2) == SG_ERR_INVALID);
  check(gate, "echo x >protected", SG_EFFECT_MATCH, SG_VERDICT_DENY, 11);
  sg_test_alloc_fail_at(1);
  CHECK(sg_gate_set_effect_rules(gate, rules, 1) == SG_ERR_MEMORY);
  sg_test_alloc_reset();
  check(gate, "echo x >protected", SG_EFFECT_MATCH, SG_VERDICT_DENY, 11);

  rules[1].id = 11;
  path[9] = 'p';
  CHECK(sg_gate_set_effect_rules(gate, rules + 1, 1) == SG_OK);
  check(gate, "echo x >\"$target\"", SG_EFFECT_UNKNOWN, SG_VERDICT_REVIEW, 11);

  const char *src = "echo x >protected";
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.max_edges = 1;
  CHECK(shell_dep_graph_parse(src, strlen(src), "/project", &limits, &graph) ==
        SHELL_DEP_ETRUNC);
  sg_effect_result_t effect = {.status = SG_EFFECT_MATCH};
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_ETRUNC, &effect) ==
        SG_ERR_TRUNC);
  CHECK(effect.status == SG_EFFECT_NOT_EVALUATED);
}

static void test_pipe(sg_gate_t *gate) {
  st_policy_t *producer = command_policy("echo x");
  st_policy_t *consumer = command_policy("cat");
  sg_effect_rule_t rule = {.id = 40,
                           .outcome = SG_VERDICT_DENY,
                           .first = {.kind = SG_EFFECT_PIPE,
                                     .owner_policy = producer,
                                     .peer_policy = consumer}};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "echo 'x' | cat", SG_EFFECT_MATCH, SG_VERDICT_DENY, 40);
  check(gate, "echo x; cat", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "echo x | head; cat", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "echo \"$value\" | cat", SG_EFFECT_UNKNOWN, SG_VERDICT_REVIEW,
        40);
  /* A false endpoint constraint dominates an unknown endpoint. */
  check(gate, "echo \"$value\" | head", SG_EFFECT_NO_MATCH, 0, 0);
  rule.second = (sg_effect_clause_t){.kind = SG_EFFECT_FILE_OUTPUT,
                                     .path = "/project/protected",
                                     .path_length = 18};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.join = SG_EFFECT_JOIN_PEER_TO_OWNER;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "echo x | cat >protected", SG_EFFECT_MATCH, SG_VERDICT_DENY, 40);
  check(gate, "echo x | cat; echo x >protected", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, NULL, 0) == SG_OK);
  st_policy_free(consumer);
  st_policy_free(producer);
}

static void test_join(sg_gate_t *gate) {
  sg_effect_rule_t rule = {.id = 34,
                           .outcome = SG_VERDICT_REVIEW,
                           .first = {.kind = SG_EFFECT_FILE_READ},
                           .second = {.kind = SG_EFFECT_FILE_OUTPUT_NONAPPEND},
                           .join = SG_EFFECT_JOIN_OWNER | SG_EFFECT_JOIN_FILE};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_result_t found =
      check(gate, "cat <doc >./doc", SG_EFFECT_MATCH, SG_VERDICT_REVIEW, 34);
  CHECK(found.first_edge != found.second_edge &&
        found.second_edge != UINT32_MAX);
  check(gate, "cat <doc >>doc", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "cat <doc >other", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "cat <doc; echo x >doc", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "cat <doc >\"$target\"", SG_EFFECT_UNKNOWN, SG_VERDICT_REVIEW,
        34);
}

static int strength(sg_effect_result_t effect) {
  if (effect.status == SG_EFFECT_NO_MATCH)
    return 0;
  if (effect.verdict == SG_VERDICT_REVIEW)
    return 1;
  if (effect.verdict == SG_VERDICT_DENY)
    return 2;
  CHECK(effect.verdict == SG_VERDICT_DENY_ESCALATE);
  return 3;
}

static void test_reduction(sg_gate_t *gate) {
  const sg_effect_rule_t rules[] = {
      {.id = 1,
       .first = {.kind = SG_EFFECT_FILE_OUTPUT},
       .outcome = SG_VERDICT_REVIEW},
      {.id = 2,
       .first = {.kind = SG_EFFECT_FILE_OUTPUT,
                 .path = "/project/a",
                 .path_length = 10},
       .outcome = SG_VERDICT_DENY},
      {.id = 3,
       .first = {.kind = SG_EFFECT_FILE_READ,
                 .path = "/project/b",
                 .path_length = 10},
       .outcome = SG_VERDICT_DENY_ESCALATE},
  };
  const char *inputs[] = {
      "echo x",    "echo x >other",       "echo x >a",
      "cat <b >a", "cat <b >\"$target\"", "echo x >\"$target\""};
  for (size_t i = 0; i < sizeof(inputs) / sizeof(*inputs); ++i) {
    const char *src = inputs[i];
    CHECK(shell_dep_graph_parse(src, strlen(src), "/project", NULL, &graph) ==
          SHELL_DEP_OK);
    int expected = 0;
    for (size_t j = 0; j < 3; ++j) {
      sg_effect_result_t individual;
      CHECK(sg_gate_set_effect_rules(gate, &rules[j], 1) == SG_OK);
      CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &individual) ==
            SG_OK);
      int rank = strength(individual);
      if (rank > expected)
        expected = rank;
    }
    sg_effect_result_t together;
    CHECK(sg_gate_set_effect_rules(gate, rules, 3) == SG_OK);
    CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &together) ==
          SG_OK);
    CHECK(strength(together) == expected);
  }
}

static void test_many_rules(sg_gate_t *gate) {
  static sg_effect_rule_t rules[5000];
  for (size_t i = 0; i < sizeof(rules) / sizeof(*rules); ++i)
    rules[i] = (sg_effect_rule_t){.id = i + 1,
                                  .outcome = SG_VERDICT_REVIEW,
                                  .first = {.kind = SG_EFFECT_FILE_OUTPUT,
                                            .path = "/project/other",
                                            .path_length = 14}};
  rules[4999].outcome = SG_VERDICT_DENY;
  rules[4999].first.path = "/project/value";
  CHECK(sg_gate_set_effect_rules(gate, rules, 5000) == SG_OK);
  check(gate, "echo x >value", SG_EFFECT_MATCH, SG_VERDICT_DENY, 5000);
  check(gate, "echo x >third", SG_EFFECT_NO_MATCH, 0, 0);
}

static void test_effect_outside_argv_stop(sg_gate_t *gate) {
  st_policy_t *allow = command_policy("echo first");
  CHECK(sg_gate_add_policy_borrowed(gate, allow, SG_VERDICT_ALLOW) == SG_OK);
  CHECK(sg_gate_set_stop_mode(gate, SG_STOP_FIRST_PASS) == SG_OK);
  sg_effect_rule_t rule = {.id = 70,
                           .outcome = SG_VERDICT_DENY,
                           .first = {.kind = SG_EFFECT_FILE_OUTPUT,
                                     .path = "/project/protected",
                                     .path_length = 18}};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "echo first; echo x >protected", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        70);
  CHECK(result.short_circuited && result.subcommand_count == 1);
  CHECK(result.subcommands[0].verdict == SG_VERDICT_ALLOW);
  CHECK(sg_gate_set_stop_mode(gate, SG_EVAL_ALL) == SG_OK);
  sg_gate_remove_policy(gate, 2);
  st_policy_free(allow);
}

static void test_work_limit(sg_gate_t *gate) {
  static sg_effect_rule_t rules[5000];
  for (size_t i = 0; i < sizeof(rules) / sizeof(*rules); ++i)
    rules[i] =
        (sg_effect_rule_t){.id = i + 1,
                           .outcome = SG_VERDICT_DENY,
                           .first = {.kind = SG_EFFECT_FILE_READ},
                           .second = {.kind = SG_EFFECT_FILE_OUTPUT},
                           .join = SG_EFFECT_JOIN_OWNER | SG_EFFECT_JOIN_FILE};
  CHECK(sg_gate_set_effect_rules(gate, rules, 5000) == SG_OK);
  const char *src =
      "cat <a >b; cat <a >b; cat <a >b; cat <a >b; cat <a >b; cat <a >b;"
      "cat <a >b; cat <a >b; cat <a >b; cat <a >b; cat <a >b; cat <a >b;"
      "cat <a >b; cat <a >b; cat <a >b; cat <a >b; cat <a >b; cat <a >b;";
  size_t n = strlen(src);
  CHECK(shell_dep_graph_parse(src, n, "/project", NULL, &graph) ==
        SHELL_DEP_OK);
  sg_effect_result_t effect;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &effect) ==
        SG_ERR_TRUNC);
  CHECK(effect.status == SG_EFFECT_NOT_EVALUATED);

  size_t size = sg_gate_evaluate_size_hint(n);
  char *buffer = malloc(size);
  CHECK(buffer);
  CHECK(sg_gate_evaluate(gate, src, n, buffer, size, &result) == SG_ERR_TRUNC);
  CHECK(result.effect.status == SG_EFFECT_NOT_EVALUATED);
  CHECK(result.truncated && result.verdict == SG_VERDICT_UNDETERMINED);
  free(buffer);
}

static void test_output_tie(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  st_policy_t *command = command_policy("echo x");
  st_policy_set_user_data(command, gate);
  CHECK(sg_gate_add_policy_borrowed(gate, command, SG_VERDICT_REVIEW) == SG_OK);
  CHECK(sg_gate_add_policy_borrowed(gate, command, SG_VERDICT_ALLOW) == SG_OK);
  CHECK(sg_gate_add_output(gate, 2, NULL, 0) == SG_OK);
  CHECK(sg_gate_add_output(gate, 3, NULL, 0) == SG_OK);
  sg_effect_rule_t rule = {.id = 90,
                           .outcome = SG_VERDICT_REVIEW,
                           .first = {.kind = SG_EFFECT_FILE_OUTPUT}};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "echo x >file", SG_EFFECT_MATCH, SG_VERDICT_REVIEW, 90);
  CHECK(result.output_count == 2);
  CHECK(result.outputs[0].user_data == gate);
  CHECK(result.outputs[1].user_data == NULL &&
        result.outputs[1].policy == UINT32_MAX);
  CHECK(result.deciding_user_data == NULL);
  sg_gate_free(gate);
  st_policy_free(command);
}

int main(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  test_paths_and_atomic_install(gate);
  test_pipe(gate);
  test_join(gate);
  test_reduction(gate);
  test_many_rules(gate);
  test_effect_outside_argv_stop(gate);
  test_work_limit(gate);
  test_output_tie();
  CHECK(sg_gate_set_effect_rules(gate, NULL, 0) == SG_OK);
  sg_effect_result_t empty;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &empty) == SG_OK);
  CHECK(empty.status == SG_EFFECT_NO_MATCH);
  sg_gate_free(gate);
  return 0;
}
