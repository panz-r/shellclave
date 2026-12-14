/* Semantic equality for independently built graphs over the same borrowed
 * source. Required inputs have bounded counts and initialized active fields;
 * their source spans borrow valid storage. Metadata values may differ: this
 * comparator does not require graph-topology validity. Padding, inactive union
 * storage and unused capacity are not part of this contract.
 * This is test machinery, not a new library API or graph validation pass. */
#ifndef SHELLSPLIT_DEPGRAPH_COMPARE_H
#define SHELLSPLIT_DEPGRAPH_COMPARE_H

#include "shell_depgraph.h"
#include "shell_tokenizer.h"
#include <stdio.h>
#include <string.h>

#define SHELLSPLIT_COMPARE_FIELD(field)                                        \
  do {                                                                         \
    if (a->field != b->field)                                                  \
      return #field;                                                           \
  } while (0)

static inline SHELL_NONNULL(1, 2) const
    char *shellsplit_test_edge_difference(const shell_dep_edge_t *a,
                                          const shell_dep_edge_t *b) {
  SHELLSPLIT_COMPARE_FIELD(from);
  SHELLSPLIT_COMPARE_FIELD(to);
  SHELLSPLIT_COMPARE_FIELD(type);
  SHELLSPLIT_COMPARE_FIELD(dir);
  SHELLSPLIT_COMPARE_FIELD(flags);
  SHELLSPLIT_COMPARE_FIELD(source_fd);
  SHELLSPLIT_COMPARE_FIELD(target_fd);
  SHELLSPLIT_COMPARE_FIELD(source_fd_name);
  SHELLSPLIT_COMPARE_FIELD(source_fd_name_len);
  SHELLSPLIT_COMPARE_FIELD(target_fd_name);
  SHELLSPLIT_COMPARE_FIELD(target_fd_name_len);
  return NULL;
}

static inline SHELL_NONNULL(1, 2) const
    char *shellsplit_test_doc_difference(const shell_dep_doc_t *a,
                                         const shell_dep_doc_t *b) {
  SHELLSPLIT_COMPARE_FIELD(kind);
  SHELLSPLIT_COMPARE_FIELD(flags);
  if (a->kind == SHELL_DOC_FILE) {
    SHELLSPLIT_COMPARE_FIELD(path);
    SHELLSPLIT_COMPARE_FIELD(path_len);
    SHELLSPLIT_COMPARE_FIELD(cwd_offset);
    SHELLSPLIT_COMPARE_FIELD(cwd_known);
    SHELLSPLIT_COMPARE_FIELD(cwd_absolute);
  }
  if (a->kind == SHELL_DOC_HEREDOC || a->kind == SHELL_DOC_ENVVAR) {
    SHELLSPLIT_COMPARE_FIELD(name_len);
    if (a->kind == SHELL_DOC_ENVVAR && !a->value && !b->value) {
      if (a->name_len && memcmp(a->name, b->name, a->name_len))
        return "ENV read name";
    } else
      SHELLSPLIT_COMPARE_FIELD(name);
  }
  if (a->kind == SHELL_DOC_FILE &&
      (a->flags & SHELL_DEP_DOC_FLAG_RESOLVED_PATH)) {
    SHELLSPLIT_COMPARE_FIELD(value_len);
    if (a->value_len && memcmp(a->value, b->value, a->value_len))
      return "resolved pathname bytes";
  } else if (a->kind != SHELL_DOC_FILE) {
    SHELLSPLIT_COMPARE_FIELD(value);
    SHELLSPLIT_COMPARE_FIELD(value_len);
  }
  return NULL;
}

static inline SHELL_NONNULL(1, 2) const
    char *shellsplit_test_node_difference(const shell_dep_node_t *a,
                                          const shell_dep_node_t *b) {
  SHELLSPLIT_COMPARE_FIELD(type);
  SHELLSPLIT_COMPARE_FIELD(execution_ordinal);
  switch (a->type) {
  case SHELL_NODE_CMD:
    SHELLSPLIT_COMPARE_FIELD(cmd.kind);
    SHELLSPLIT_COMPARE_FIELD(cmd.conditional_expression);
    SHELLSPLIT_COMPARE_FIELD(cmd.conditional_expression_length);
    SHELLSPLIT_COMPARE_FIELD(cmd.conditional_operands[0]);
    SHELLSPLIT_COMPARE_FIELD(cmd.conditional_operand_lengths[0]);
    SHELLSPLIT_COMPARE_FIELD(cmd.conditional_operands[1]);
    SHELLSPLIT_COMPARE_FIELD(cmd.conditional_operand_lengths[1]);
    SHELLSPLIT_COMPARE_FIELD(cmd.conditional_operand_count);
    SHELLSPLIT_COMPARE_FIELD(cmd.conditional_predicate);
    SHELLSPLIT_COMPARE_FIELD(cmd.conditional_negated);
    SHELLSPLIT_COMPARE_FIELD(cmd.conditional_truth);
    SHELLSPLIT_COMPARE_FIELD(cmd.conditional_unresolved);
    SHELLSPLIT_COMPARE_FIELD(cmd.conditional_arithmetic_unresolved);
    SHELLSPLIT_COMPARE_FIELD(cmd.arithmetic_expression);
    SHELLSPLIT_COMPARE_FIELD(cmd.arithmetic_expression_length);
    SHELLSPLIT_COMPARE_FIELD(cmd.arithmetic_truth);
    SHELLSPLIT_COMPARE_FIELD(cmd.has_redirections);
    SHELLSPLIT_COMPARE_FIELD(cmd.token_count);
    for (uint32_t i = 0; i < a->cmd.token_count; i++) {
      SHELLSPLIT_COMPARE_FIELD(cmd.tokens[i]);
      SHELLSPLIT_COMPARE_FIELD(cmd.token_lens[i]);
    }
    SHELLSPLIT_COMPARE_FIELD(cmd.effective_command_known);
    SHELLSPLIT_COMPARE_FIELD(cmd.effective_command_token);
    SHELLSPLIT_COMPARE_FIELD(cmd.effective_command_wrapper);
    SHELLSPLIT_COMPARE_FIELD(cmd.cwd_offset);
    SHELLSPLIT_COMPARE_FIELD(cmd.group_depth);
    SHELLSPLIT_COMPARE_FIELD(cmd.group_kinds);
    SHELLSPLIT_COMPARE_FIELD(cmd.backgrounded);
    SHELLSPLIT_COMPARE_FIELD(cmd.pipeline_negation_count);
    SHELLSPLIT_COMPARE_FIELD(cmd.pipeline_negated);
    SHELLSPLIT_COMPARE_FIELD(cmd.pipeline_time_mode);
    SHELLSPLIT_COMPARE_FIELD(cmd.pipeline_time_id);
    SHELLSPLIT_COMPARE_FIELD(cmd.cwd_known);
    SHELLSPLIT_COMPARE_FIELD(cmd.cwd_absolute);
    SHELLSPLIT_COMPARE_FIELD(cmd.pipe_stdin_source);
    SHELLSPLIT_COMPARE_FIELD(cmd.pipe_stdin_target);
    SHELLSPLIT_COMPARE_FIELD(cmd.pipe_stdout_source);
    SHELLSPLIT_COMPARE_FIELD(cmd.pipe_stdout_target);
    SHELLSPLIT_COMPARE_FIELD(cmd.stdin_code);
    break;
  case SHELL_NODE_DOC:
    return shellsplit_test_doc_difference(&a->doc, &b->doc);
  case SHELL_NODE_GROUP:
    SHELLSPLIT_COMPARE_FIELD(group.start);
    SHELLSPLIT_COMPARE_FIELD(group.length);
    SHELLSPLIT_COMPARE_FIELD(group.parent);
    SHELLSPLIT_COMPARE_FIELD(group.kind);
    SHELLSPLIT_COMPARE_FIELD(group.pipeline_negation_count);
    SHELLSPLIT_COMPARE_FIELD(group.pipeline_negated);
    SHELLSPLIT_COMPARE_FIELD(group.pipeline_time_mode);
    SHELLSPLIT_COMPARE_FIELD(group.pipeline_time_id);
    SHELLSPLIT_COMPARE_FIELD(group.case_selector);
    SHELLSPLIT_COMPARE_FIELD(group.case_selector_length);
    SHELLSPLIT_COMPARE_FIELD(group.case_selector_unresolved);
    SHELLSPLIT_COMPARE_FIELD(group.case_selection_approximate);
    SHELLSPLIT_COMPARE_FIELD(group.case_join_imprecise);
    break;
  case SHELL_NODE_TIME:
    SHELLSPLIT_COMPARE_FIELD(time.start);
    SHELLSPLIT_COMPARE_FIELD(time.length);
    SHELLSPLIT_COMPARE_FIELD(time.mode);
    SHELLSPLIT_COMPARE_FIELD(time.report_fd);
    SHELLSPLIT_COMPARE_FIELD(time.report_target_fd);
    SHELLSPLIT_COMPARE_FIELD(time.report_route);
    SHELLSPLIT_COMPARE_FIELD(time.report_route_flags);
    SHELLSPLIT_COMPARE_FIELD(time.report_external_fd_count);
    for (uint32_t i = 0; i < a->time.report_external_fd_count; i++)
      SHELLSPLIT_COMPARE_FIELD(time.report_external_fds[i]);
    break;
  case SHELL_NODE_ENDPOINT:
    /* Its reserved byte is opaque construction state, not public semantics. */
    break;
  case SHELL_NODE_FD:
    SHELLSPLIT_COMPARE_FIELD(fd.number);
    break;
  case SHELL_NODE_FILE_COMPARISON:
    SHELLSPLIT_COMPARE_FIELD(file_comparison.predicates);
    SHELLSPLIT_COMPARE_FIELD(file_comparison.empty_operands);
    break;
  }
  return NULL;
}

static inline SHELL_NONNULL(1, 2) const
    char *shellsplit_test_group_difference(const shell_group_t *a,
                                           const shell_group_t *b) {
  SHELLSPLIT_COMPARE_FIELD(start);
  SHELLSPLIT_COMPARE_FIELD(end);
  SHELLSPLIT_COMPARE_FIELD(first_command);
  SHELLSPLIT_COMPARE_FIELD(command_count);
  SHELLSPLIT_COMPARE_FIELD(parent);
  SHELLSPLIT_COMPARE_FIELD(kind);
  SHELLSPLIT_COMPARE_FIELD(modifiers);
  SHELLSPLIT_COMPARE_FIELD(pipeline_negation_count);
  SHELLSPLIT_COMPARE_FIELD(pipeline_time_mode);
  SHELLSPLIT_COMPARE_FIELD(pipeline_time_direct);
  SHELLSPLIT_COMPARE_FIELD(role);
  SHELLSPLIT_COMPARE_FIELD(arm);
  SHELLSPLIT_COMPARE_FIELD(case_selector_start);
  SHELLSPLIT_COMPARE_FIELD(case_selector_length);
  SHELLSPLIT_COMPARE_FIELD(case_end_start);
  SHELLSPLIT_COMPARE_FIELD(case_first_clause);
  SHELLSPLIT_COMPARE_FIELD(case_clause_count);
  SHELLSPLIT_COMPARE_FIELD(features);
  return NULL;
}

#undef SHELLSPLIT_COMPARE_FIELD

static inline SHELL_NONNULL(1, 2) bool shellsplit_test_groups_equal(
    const shell_group_t *a, const shell_group_t *b, size_t count) {
  for (size_t i = 0; i < count; i++) {
    const char *field = shellsplit_test_group_difference(a + i, b + i);
    if (field) {
      fprintf(stderr, "compound %zu differs: %s\n", i, field);
      return false;
    }
  }
  return true;
}

/* Graph equality for differential oracles. The graph contract orders nodes
 * but not edges, so edges compare as a multiset: equivalent construction
 * paths may join versions in different orders. Every edge field, every node,
 * the counts, status and CWD bytes stay exact. */
static inline SHELL_NONNULL(1, 2) bool shellsplit_test_graph_equal(
    const shell_dep_graph_t *a, const shell_dep_graph_t *b) {
  if (a->node_count != b->node_count || a->edge_count != b->edge_count ||
      a->status != b->status || a->cwd_buf.len != b->cwd_buf.len ||
      a->scalar_assignment_count != b->scalar_assignment_count ||
      a->entry_scalar_count != b->entry_scalar_count) {
    fprintf(stderr, "graph counts, status or CWD length differ\n");
    return false;
  }
  for (uint32_t i = 0; i < a->entry_scalar_count; ++i) {
    const shell_dep_entry_scalar_t *x = &a->entry_scalars[i];
    const shell_dep_entry_scalar_t *y = &b->entry_scalars[i];
    if (x->kind != y->kind || x->name_len != y->name_len ||
        x->value_len != y->value_len ||
        x->additional_exclusion_count != y->additional_exclusion_count ||
        (x->value != NULL) != (y->value != NULL) ||
        memcmp(x->name, y->name, x->name_len) ||
        (x->value && memcmp(x->value, y->value, x->value_len))) {
      fprintf(stderr, "graph entry scalar %u differs\n", i);
      return false;
    }
    for (uint32_t j = 0; j < x->additional_exclusion_count; ++j) {
      const shell_dep_scalar_literal_t *left = &x->additional_exclusions[j];
      const shell_dep_scalar_literal_t *right = &y->additional_exclusions[j];
      if (left->value_len != right->value_len ||
          memcmp(left->value, right->value, left->value_len)) {
        fprintf(stderr, "graph entry scalar %u exclusion %u differs\n", i, j);
        return false;
      }
    }
  }
  for (uint32_t i = 0; i < a->scalar_assignment_count; ++i) {
    const shell_dep_scalar_assignment_t *x = &a->scalar_assignments[i];
    const shell_dep_scalar_assignment_t *y = &b->scalar_assignments[i];
    if (x->variable_index != y->variable_index ||
        x->before_ordinal != y->before_ordinal || x->name_len != y->name_len ||
        x->value_len != y->value_len || memcmp(x->name, y->name, x->name_len) ||
        memcmp(x->value, y->value, x->value_len)) {
      fprintf(stderr, "graph scalar assignment %u differs\n", i);
      return false;
    }
  }
  for (uint32_t i = 0; i < a->node_count; i++) {
    const char *field =
        shellsplit_test_node_difference(a->nodes + i, b->nodes + i);
    if (field) {
      fprintf(stderr, "graph node %u differs: %s\n", i, field);
      return false;
    }
  }
  bool matched[SHELL_DEP_MAX_EDGES] = {false};
  for (uint32_t i = 0; i < a->edge_count; i++) {
    uint32_t j = 0;
    while (j < b->edge_count && (matched[j] || shellsplit_test_edge_difference(
                                                   a->edges + i, b->edges + j)))
      j++;
    if (j == b->edge_count) {
      fprintf(stderr, "graph edge %u has no counterpart\n", i);
      return false;
    }
    matched[j] = true;
  }
  if (memcmp(a->cwd_buf.data, b->cwd_buf.data, a->cwd_buf.len) != 0) {
    fprintf(stderr, "graph CWD bytes differ\n");
    return false;
  }
  return true;
}

#endif
