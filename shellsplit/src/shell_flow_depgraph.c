#include "shell_avl_index_internal.h"
#include "shell_builtin_internal.h"
#include "shell_depgraph_internal.h"
#include "shell_flow_program_internal.h"
#include "shell_reached_positional_internal.h"
#include "shell_source_internal.h"
#include <stdlib.h>

static control_connector_t control_connector(shell_dep_edge_type_t edge) {
  switch (edge) {
  case SHELL_EDGE_SEQ:
    return CONTROL_SEQUENCE;
  case SHELL_EDGE_AND:
    return CONTROL_ON_SUCCESS;
  case SHELL_EDGE_OR:
    return CONTROL_ON_FAILURE;
  default:
    return CONTROL_HEAD;
  }
}

/* A read copy of an already represented open can contribute a setup
 * failure and a subsequent invocation, but is not itself a pathname open. */
static SHELL_NONNULL(1) bool control_incoming_input_copy(
    const shell_dep_cmd_t *cmd) {
  uint8_t source = cmd->status_stdin_copy_fd;
  uint8_t target = cmd->status_input_copy_target;
  if (!source)
    return false;
  if (!target)
    return cmd->launch_stdin_origin_document &&
           cmd->launch_stdin_routes == SHELL_DEP_LAUNCH_STDIN_FILE;
  uint8_t origin = shell_dep_auxiliary_launch_open_origin(
      cmd, source - SHELL_DEP_LAUNCH_FD_FIRST);
  return origin && origin == shell_dep_auxiliary_launch_open_origin(
                                 cmd, target - SHELL_DEP_LAUNCH_FD_FIRST);
}

/* The supported pristine executor has no predeclared readonly, array
 * or named-reference attributes for ordinary imported environment names.
 * Only an uninterrupted entry prefix is infallible. Candidate literal
 * stores in same-shell compounds use the separate fallible save recipe;
 * isolated children and redirected assignments stay excluded. */
static SHELL_NONNULL(1) bool control_entry_scalar_candidate(
    const shell_dep_node_t *node) {
  return node->type == SHELL_NODE_CMD &&
         node->cmd.kind == SHELL_COMMAND_SIMPLE && !node->cmd.token_count &&
         !(node->cmd.group_kinds & SHELL_GROUP_SUBSHELL) &&
         !node->cmd.backgrounded && !node->cmd.has_redirections &&
         !node->cmd.pipeline_negation_count &&
         node->cmd.pipeline_time_mode == SHELL_PIPE_TIME_NONE &&
         !node->cmd.status_pipeline && !node->execution_ordinal;
}

enum { CONTROL_LITERAL_ENTRY_SCALAR_BYTES = 256 };

/* A sole static IFS assignment changes a special shell binding rather
 * than an ordinary named scalar. Its selected read-input shape comes from
 * Shellsplit's route journal. Retain the assignment's fallible store
 * topology without manufacturing an ordinary value or invocation. */
static SHELL_NONNULL(1) bool control_literal_ifs_store(
    const shell_dep_doc_t *doc) {
  size_t decoded;
  return doc->kind == SHELL_DOC_ENVVAR && !doc->flags &&
         shell_dep_doc_env_name_equals(doc, "IFS", 3u) &&
         (!doc->value_len || (doc->value && shell_word_visit_static_value(
                                                doc->value, doc->value_len,
                                                NULL, NULL, &decoded)));
}

static SHELL_NONNULL(1) bool control_entry_scalar_document(
    const shell_dep_doc_t *doc) {
  if (doc->kind != SHELL_DOC_ENVVAR || doc->flags || !doc->name ||
      !doc->name_len || !doc->value ||
      (!shell_ascii_alpha((unsigned char)doc->name[0]) &&
       doc->name[0] != '_') ||
      !shell_builtin_plain_scalar_name(doc->name, doc->name_len))
    return false;
  for (uint32_t j = 1u; j < doc->name_len; ++j)
    if (!shell_ascii_alnum((unsigned char)doc->name[j]) && doc->name[j] != '_')
      return false;
  return true;
}

static SHELL_NONNULL(1, 2, 3) bool control_literal_entry_scalar(
    const shell_dep_doc_t *doc, char *value, size_t *used) {
  return control_entry_scalar_document(doc) &&
         shell_dep_doc_write_exact_scalar_value(
             doc, value, CONTROL_LITERAL_ENTRY_SCALAR_BYTES, used);
}

typedef struct {
  const char *name;
  size_t length;
} control_scalar_name_t;

static SHELL_NONNULL(1, 2) bool control_entry_scalar_copy(
    const shell_dep_doc_t *doc, control_scalar_name_t *read) {
  return control_entry_scalar_document(doc) &&
         (shell_word_quoted_named_parameter(doc->value, doc->value_len,
                                            &read->name, &read->length) ||
          shell_source_word_parameter_name(doc->value, doc->value_len,
                                           &read->name, &read->length)) &&
         shell_builtin_plain_scalar_name(read->name, read->length) &&
         !shell_ascii_digit((unsigned char)read->name[0]);
}

typedef struct {
  const shell_dep_graph_t *dep;
  uint8_t document[SHELL_DEP_MAX_NODES], literal[SHELL_DEP_MAX_NODES];
  shell_avl_node_t nodes[SHELL_DEP_MAX_NODES];
  uint32_t root, used;
} control_prefix_scalar_index_t;

static SHELL_NONNULL(1,
                     3) int control_prefix_scalar_compare(const void *context,
                                                          uint32_t slot,
                                                          const void *lookup) {
  const control_prefix_scalar_index_t *index = context;
  const control_scalar_name_t *key = lookup;
  const shell_dep_doc_t *doc =
      &index->dep->nodes[index->document[slot] - 1u].doc;
  if (doc->name_len != key->length)
    return doc->name_len < key->length ? -1 : 1;
  return memcmp(doc->name, key->name, key->length);
}

static SHELL_NONNULL(1) void control_prefix_scalar_record(
    control_prefix_scalar_index_t *index, uint8_t document, uint8_t literal) {
  const shell_dep_doc_t *store = &index->dep->nodes[document - 1u].doc;
  control_scalar_name_t key = {store->name, store->name_len};
  uint32_t candidate = index->used + 1u, match = 0;
  index->root = shell_avl_insert(
      index->nodes, index->root, candidate, SHELL_DEP_MAX_NODES,
      control_prefix_scalar_compare, index, &key, &match);
  if (match) {
    index->used += match == candidate;
    index->document[match - 1u] = document;
    index->literal[match - 1u] = literal;
  }
}

static SHELL_NONNULL(1, 2) uint32_t
    control_prefix_scalar_lookup(control_prefix_scalar_index_t *index,
                                 const control_scalar_name_t *key) {
  uint32_t match = 0;
  (void)shell_avl_insert(index->nodes, index->root, UINT32_MAX,
                         SHELL_DEP_MAX_NODES, control_prefix_scalar_compare,
                         index, key, &match);
  return match;
}

static SHELL_NONNULL(1, 2) bool control_guard_scalar_name(
    const shell_dep_cmd_t *cmd, control_scalar_name_t *key) {
  shell_dep_scalar_numeric_test_t numeric;
  if (shell_dep_scalar_numeric_test(cmd, &numeric)) {
    *key = (control_scalar_name_t){numeric.name, numeric.name_length};
    return true;
  }
  shell_dep_scalar_length_test_t length;
  if (shell_dep_scalar_length_test(cmd, &length)) {
    *key = (control_scalar_name_t){length.name, length.name_length};
    return true;
  }
  shell_dep_scalar_comparison_t comparison;
  if (shell_dep_scalar_string_comparison(cmd, &comparison) && comparison.left &&
      comparison.right) {
    *key = (control_scalar_name_t){comparison.left, comparison.left_length};
    return true;
  }
  return shell_dep_scalar_string_test_name(cmd, &key->name, &key->length);
}

/* A counted ordinary test retains its invocation and raw result ports,
 * but the same known scalar can refine those ports. Do not convert it to
 * a conditional predicate, which would erase the invocation identity. */
static SHELL_NONNULL(1, 2) bool control_scalar_guard_stage(
    const shell_dep_graph_t *dep, const control_shape_t *model, uint8_t next) {
  if (!next)
    return false;
  const control_stage_t *stage = &model->stages[next - 1u];
  if (stage->kind == CONTROL_PREDICATE)
    return !(stage->flags & CONTROL_SETUP);
  shell_dep_scalar_numeric_test_t numeric;
  shell_dep_scalar_length_test_t test;
  shell_dep_scalar_string_test_t string;
  shell_dep_scalar_comparison_t pair;
  unsigned index, positional_indices[2];
  bool set_on_success;
  shell_dep_positional_string_test_t positional_string;
  shell_dep_mixed_scalar_pair_t mixed;
  return stage->kind == CONTROL_RETURN &&
         dep->nodes[next - 1u].type == SHELL_NODE_CMD &&
         (!(stage->flags & CONTROL_SETUP) ||
          shell_dep_literal_setup_preserves_scalars(
              &dep->nodes[next - 1u].cmd)) &&
         (shell_dep_scalar_numeric_test(&dep->nodes[next - 1u].cmd, &numeric) ||
          shell_dep_scalar_length_test(&dep->nodes[next - 1u].cmd, &test) ||
          shell_dep_positional_length_pair(&dep->nodes[next - 1u].cmd, &test,
                                           positional_indices) ||
          shell_dep_positional_length_test(&dep->nodes[next - 1u].cmd, &test,
                                           &index) ||
          shell_dep_positional_presence_test(&dep->nodes[next - 1u].cmd, &index,
                                             &set_on_success) ||
          shell_dep_positional_string_test(&dep->nodes[next - 1u].cmd,
                                           &positional_string) ||
          shell_dep_mixed_scalar_numeric_pair(&dep->nodes[next - 1u].cmd,
                                              &numeric, &index) ||
          shell_dep_mixed_scalar_string_pair(&dep->nodes[next - 1u].cmd,
                                             &mixed) ||
          shell_dep_positional_string_pair(&dep->nodes[next - 1u].cmd,
                                           positional_indices,
                                           &set_on_success) ||
          shell_dep_positional_numeric_test(&dep->nodes[next - 1u].cmd,
                                            &numeric, &index) ||
          shell_dep_positional_numeric_pair(&dep->nodes[next - 1u].cmd,
                                            &numeric, positional_indices) ||
          shell_dep_scalar_string_test(&dep->nodes[next - 1u].cmd, &string) ||
          (shell_dep_scalar_string_comparison(&dep->nodes[next - 1u].cmd,
                                              &pair) &&
           pair.left && pair.right));
}

static SHELL_NONNULL(1, 2, 3, 5) uint8_t
    control_bound_scalar_return(const shell_dep_graph_t *dep,
                                const shell_dep_cmd_t *cmd, const char *name,
                                size_t name_length, const char *value,
                                size_t length) {
  uint8_t selected = shell_dep_bound_scalar_string_return(
      cmd, name, name_length, value, length);
  if (selected)
    return selected;
  shell_dep_scalar_numeric_test_t numeric;
  if (shell_dep_scalar_numeric_test(cmd, &numeric) &&
      numeric.name_length == name_length &&
      !memcmp(numeric.name, name, name_length))
    return shell_dep_bound_scalar_numeric_return(&numeric, value, length);
  shell_dep_scalar_length_test_t test;
  shell_dep_scalar_length_outcomes_t outcomes;
  if (!shell_dep_scalar_length_test(cmd, &test) ||
      test.name_length != name_length || memcmp(test.name, name, name_length) ||
      !shell_dep_scalar_length_outcomes(&test, value, length, &outcomes))
    return 0u;
  return dep->entry_character_mode == SHELL_DEP_ENTRY_CHARACTERS_C_POSIX
             ? outcomes.c_posix
         : dep->entry_character_mode == SHELL_DEP_ENTRY_CHARACTERS_UTF8
             ? outcomes.utf8
             : outcomes.c_posix | outcomes.utf8;
}

static SHELL_NONNULL(1, 2, 3, 5) uint8_t
    control_scalar_pair_return(const shell_dep_cmd_t *cmd,
                               const shell_dep_scalar_comparison_t *pair,
                               const char *left, size_t left_length,
                               const char *right, size_t right_length) {
  bool equal = left_length == right_length && !memcmp(left, right, left_length);
  bool invert = pair->unequal;
  if (cmd->kind == SHELL_COMMAND_CONDITIONAL)
    invert ^= cmd->conditional_negated;
  return equal != invert ? SHELL_STATUS_SUCCESS : SHELL_STATUS_FAILURE;
}

static SHELL_NONNULL(1) bool control_foreground_stage(
    const shell_dep_node_t *node) {
  return node->type == SHELL_NODE_CMD &&
         node->cmd.kind == SHELL_COMMAND_SIMPLE && node->cmd.token_count &&
         node->cmd.effective_command_known &&
         (node->cmd.effective_command_wrapper == SHELL_DEP_COMMAND_DIRECT ||
          node->cmd.status_builtin_return || node->cmd.status_search_return ||
          node->cmd.status_shell_exit == SHELL_DEP_SHELL_EXIT_MUST ||
          shell_dep_child_exit(node->cmd.status_shell_exit) ||
          shell_dep_env_operation(node->cmd.status_env) ||
          node->cmd.status_umask != SHELL_DEP_UMASK_NONE ||
          node->cmd.status_soft_limit.value ||
          (node->cmd.effective_command_wrapper == SHELL_DEP_COMMAND_EXEC &&
           node->cmd.status_shell_exit == SHELL_DEP_SHELL_EXIT_MAY)) &&
         !node->cmd.backgrounded &&
         node->cmd.pipeline_time_mode == SHELL_PIPE_TIME_NONE &&
         (!node->cmd.has_redirections || node->cmd.status_file_redirections ||
          control_incoming_input_copy(&node->cmd)) &&
         !node->execution_ordinal;
}

/* An async atom has only a parent launch result. Do not select a
 * conditional result or place any of the child's effects on this graph. */
static SHELL_NONNULL(1) bool control_async_atom(const shell_dep_node_t *node) {
  if (node->type != SHELL_NODE_CMD || node->execution_ordinal)
    return false;
  const shell_dep_cmd_t *cmd = &node->cmd;
  /* Lookup, negation and replacement describe the isolated child.
   * Neither the child's exec failure nor its successful replacement
   * changes the parent's launch result. Only the certified async atom
   * qualifies; child argv is not part of the parent continuation. */
  return cmd->status_async_atom && cmd->token_count &&
         cmd->pipeline_time_mode == SHELL_PIPE_TIME_NONE &&
         (!cmd->has_redirections || cmd->status_background_path_reads ||
          cmd->status_background_path_opens);
}

static SHELL_NONNULL(1, 2,
                     3) bool control_inherited_io(const shell_dep_edge_t *edge,
                                                  const shell_dep_node_t *from,
                                                  const shell_dep_node_t *to) {
  /* Alternative inherited standard streams can produce sparse boundary
   * observations in either direction. A same-slot boundary has no
   * executable producer, and isn't a new setup on this command. */
  if (edge->dir == SHELL_DIR_FORWARD && !edge->flags) {
    if (edge->type == SHELL_EDGE_READ && from->type == SHELL_NODE_FD &&
        to->type == SHELL_NODE_CMD && from->fd.number >= 1u &&
        from->fd.number <= 2u && from->fd.number == edge->target_fd &&
        edge->source_fd == SHELL_DEP_FD_NONE &&
        (to->cmd.launch_output_modes[from->fd.number - 1u] &
         SHELL_DEP_LAUNCH_WRITE_INHERITED))
      return true;
    if (edge->type == SHELL_EDGE_WRITE && from->type == SHELL_NODE_CMD &&
        to->type == SHELL_NODE_FD && !to->fd.number && !edge->source_fd &&
        edge->target_fd == SHELL_DEP_FD_NONE &&
        (from->cmd.launch_stdin_routes & SHELL_DEP_LAUNCH_STDIN_INHERITED))
      return true;
  }
  return (edge->type == SHELL_EDGE_READ && from->type == SHELL_NODE_FD &&
          (to->type == SHELL_NODE_CMD || to->type == SHELL_NODE_GROUP) &&
          from->fd.number == 0 && edge->target_fd == 0) ||
         (edge->type == SHELL_EDGE_WRITE && to->type == SHELL_NODE_FD &&
          (from->type == SHELL_NODE_CMD || from->type == SHELL_NODE_GROUP) &&
          to->fd.number > 0 && edge->source_fd == to->fd.number);
}

static SHELL_NONNULL(1) bool control_file_owner(const shell_dep_node_t *node) {
  if (node->type == SHELL_NODE_CMD)
    return node->cmd.status_file_redirections;
  return node->type == SHELL_NODE_GROUP && node->group.status_file_redirections;
}

bool shell_flow_path_open_witness(const shell_dep_graph_t *graph,
                                  const shell_dep_edge_t *edge,
                                  shell_flow_path_open_witness_t *out) {
  if (edge->type != SHELL_EDGE_FD_OPEN || edge->dir != SHELL_DIR_FORWARD ||
      (edge->flags & SHELL_DEP_EDGE_FLAG_FD_OPEN_DUP))
    return false;
  bool input = graph->nodes[edge->from].type == SHELL_NODE_DOC;
  uint32_t document = input ? edge->from : edge->to;
  uint32_t owner = input ? edge->to : edge->from;
  const shell_dep_node_t *node = &graph->nodes[document];
  if (node->type != SHELL_NODE_DOC || node->doc.kind != SHELL_DOC_FILE ||
      node->doc.path_open_mode == SHELL_DEP_PATH_OPEN_NONE ||
      !control_file_owner(&graph->nodes[owner]))
    return false;
  *out = (shell_flow_path_open_witness_t){
      owner, document, input ? edge->target_fd : edge->source_fd};
  return true;
}

void shell_flow_path_setup_index_build(const shell_dep_graph_t *graph,
                                       shell_flow_path_setup_index_t *out) {
  memset(out->owner, 0, sizeof out->owner);
  if (graph->status != SHELL_DEP_STATUS_OK || graph->sair_source ||
      !graph->input_opens_captured || !graph->output_opens_captured)
    return;
  for (uint32_t i = 0; i < graph->edge_count; ++i) {
    const shell_dep_edge_t *edge = &graph->edges[i];
    shell_flow_path_open_witness_t witness;
    if (!shell_flow_path_open_witness(graph, edge, &witness))
      continue;
    uint8_t encoded = (uint8_t)(witness.owner + 1u);
    uint8_t *slot = &out->owner[witness.document];
    *slot = !*slot || *slot == encoded ? encoded : SHELL_FLOW_NO_OWNER;
  }
  /* Extra owner evidence must not silently pick one occurrence. */
  for (uint32_t i = 0; i < graph->node_count; ++i)
    if (out->owner[i] == SHELL_FLOW_NO_OWNER)
      out->owner[i] = 0;
}

shell_flow_path_setup_order_t
shell_flow_path_setup_order(const shell_dep_graph_t *graph,
                            const shell_flow_path_setup_index_t *index,
                            uint32_t first, uint32_t second) {
  if (!index->owner[first] || index->owner[first] != index->owner[second])
    return SHELL_FLOW_PATH_SETUP_UNKNOWN;
  if (first == second)
    return SHELL_FLOW_PATH_SETUP_SAME;
  /* Retained PATH is the spelling in original source, not decoded VALUE or
   * the final descriptor's route. Each original setup has one source. */
  uintptr_t a = (uintptr_t)graph->nodes[first].doc.path;
  uintptr_t b = (uintptr_t)graph->nodes[second].doc.path;
  if (a == b)
    return SHELL_FLOW_PATH_SETUP_UNKNOWN;
  return a < b ? SHELL_FLOW_PATH_SETUP_BEFORE : SHELL_FLOW_PATH_SETUP_AFTER;
}

/* A retained prefix precedes argv and has no expansion or append effect. */
static SHELL_NONNULL(1, 2) bool control_literal_command_prefix(
    const shell_dep_node_t *from, const shell_dep_cmd_t *owner) {
  if (!owner->token_count || !owner->tokens[0])
    return false;
  uintptr_t start = (uintptr_t)from->doc.name;
  uintptr_t value = (uintptr_t)from->doc.value;
  uintptr_t command = (uintptr_t)owner->tokens[0];
  if (!value || start >= value || value > command ||
      from->doc.value_len > command - value)
    return false;
  char bytes[256];
  size_t decoded;
  return shell_dep_doc_write_literal_prefix(&from->doc, bytes, sizeof bytes,
                                            &decoded);
}

/* Literal temporary CDPATH, HOME and OLDPWD are inputs to cd, not export
 * transfers. No expression effects or other temporary names are admitted
 * by this exception. PWD/OLDPWD remain owned by the cd stage. */
static SHELL_NONNULL(1,
                     2) bool control_cd_prefix(const shell_dep_node_t *from,
                                               const shell_dep_cmd_t *owner) {
  if (!owner->status_builtin_return || !owner->token_count ||
      owner->effective_command_token >= owner->token_count ||
      !shell_source_word_static_equals(
          owner->tokens[owner->effective_command_token],
          owner->token_lens[owner->effective_command_token], "cd") ||
      !(shell_dep_doc_env_name_equals(&from->doc, "CDPATH",
                                      sizeof("CDPATH") - 1u) ||
        shell_dep_doc_env_name_equals(&from->doc, "HOME",
                                      sizeof("HOME") - 1u) ||
        shell_dep_doc_env_name_equals(&from->doc, "OLDPWD",
                                      sizeof("OLDPWD") - 1u)))
    return false;
  return control_literal_command_prefix(from, owner);
}

/* Only the producer certifies setup; an edge alone cannot distinguish
 * an open from a subsequent copy. A certified read-write open may leave
 * either direction on any admitted descriptor, without another stage. */
static SHELL_NONNULL(1, 2, 3) bool control_file_io(const shell_dep_edge_t *edge,
                                                   const shell_dep_node_t *from,
                                                   const shell_dep_node_t *to) {
  if (edge->dir != SHELL_DIR_FORWARD)
    return false;
  if ((edge->type == SHELL_EDGE_READ || edge->type == SHELL_EDGE_FD_OPEN) &&
      !edge->flags && from->type == SHELL_NODE_DOC &&
      shell_dep_inline_input(from->doc.kind) &&
      shell_dep_setup_fd(edge->target_fd) && control_file_owner(to))
    return true;
  bool setup = edge->type == SHELL_EDGE_FD_OPEN;
  if (setup && (edge->flags & SHELL_DEP_EDGE_FLAG_FD_OPEN_DUP))
    return false;
  if ((setup || edge->type == SHELL_EDGE_READ) &&
      from->type == SHELL_NODE_DOC && from->doc.kind == SHELL_DOC_FILE &&
      control_file_owner(to) && shell_dep_setup_fd(edge->target_fd))
    return true;
  return (setup || edge->type == SHELL_EDGE_WRITE ||
          edge->type == SHELL_EDGE_APPEND) &&
         control_file_owner(from) && to->type == SHELL_NODE_DOC &&
         to->doc.kind == SHELL_DOC_FILE && shell_dep_setup_fd(edge->source_fd);
}

/* A certified surviving FILE is an invocation dependency, not new setup.
 * A persistent redirection may supply it without a local redirect.
 * Membership in a complete FILE subset suffices for edge classification,
 * not for claiming a FILE binding on every route. Other reads and writes
 * remain opaque, including replaced opens on diagnostics. */
static SHELL_NONNULL(1, 2, 3, 4) bool control_retained_binding(
    const shell_dep_graph_t *graph, const shell_dep_edge_t *edge,
    const shell_dep_node_t *from, const shell_dep_node_t *to) {
  if (edge->dir != SHELL_DIR_FORWARD || edge->flags)
    return false;
  if (edge->type == SHELL_EDGE_READ && to->type == SHELL_NODE_CMD &&
      from->type == SHELL_NODE_DOC && from->doc.kind == SHELL_DOC_FILE &&
      to->cmd.status_input_copy_target &&
      edge->target_fd == to->cmd.status_input_copy_target &&
      control_incoming_input_copy(&to->cmd))
    return shell_dep_auxiliary_launch_open_origin(
               &to->cmd, edge->target_fd - SHELL_DEP_LAUNCH_FD_FIRST) ==
           edge->from + 1u;
  unsigned index;
  uint16_t common, pair;
  if (edge->type == SHELL_EDGE_READ && edge->target_fd == 0 &&
      from->type == SHELL_NODE_DOC && from->doc.kind == SHELL_DOC_FILE &&
      to->type == SHELL_NODE_CMD &&
      (to->cmd.launch_stdin_routes & SHELL_DEP_LAUNCH_STDIN_FILE)) {
    index = edge->from + 1u;
    common = to->cmd.launch_stdin_file;
    pair = to->cmd.launch_stdin_alternatives;
  } else if ((edge->type == SHELL_EDGE_WRITE ||
              edge->type == SHELL_EDGE_APPEND) &&
             (edge->source_fd == 1 || edge->source_fd == 2) &&
             from->type == SHELL_NODE_CMD && to->type == SHELL_NODE_DOC &&
             to->doc.kind == SHELL_DOC_FILE) {
    index = edge->to + 1u;
    unsigned lane = edge->source_fd - 1u;
    common = from->cmd.launch_output_files[lane];
    pair = from->cmd.launch_output_alternatives[lane];
  } else {
    return false;
  }
  if (common == index ||
      (pair != UINT16_MAX && ((uint8_t)pair == index || (pair >> 8) == index)))
    return true;
  /* The binding census keeps a representative per lexical class, while
   * the graph preserves each original dependency. A different original
   * open can therefore be a member of the same certified class. */
  const shell_dep_doc_t *actual = &graph->nodes[index - 1u].doc;
  if (pair != UINT16_MAX) {
    for (; pair; pair >>= 8) {
      const shell_dep_doc_t *represented =
          &graph->nodes[(uint8_t)pair - 1u].doc;
      if (shell_dep_launch_file_relation(graph, actual, represented) ==
          SHELL_DEP_LAUNCH_OUTPUT_SHARED)
        return true;
    }
  }
  return false;
}

static SHELL_NONNULL(1) uint8_t control_entry(const shell_dep_node_t *node) {
  return node->type == SHELL_NODE_GROUP ? node->group.if_status_entry
                                        : node->cmd.if_status_entry;
}

/* Keep source owners intact: an excluded command has no CFG points. */
static SHELL_NONNULL(1) bool control_case_excluded(
    const shell_dep_node_t *node) {
  if (node->type != SHELL_NODE_CMD && node->type != SHELL_NODE_GROUP)
    return false;
  return control_entry(node) == SHELL_DEP_STATUS_CASE_EXCLUDED;
}

static SHELL_NONNULL(1) control_stage_t
    control_status_recipe(const shell_dep_node_t *node, uint8_t local_status) {
  if (node->type == SHELL_NODE_CMD) {
    if (node->cmd.status_redirect_only)
      return (control_stage_t){
          .kind = CONTROL_REDIRECT_ONLY,
          .flags = CONTROL_SETUP |
                   (node->cmd.pipeline_negated ? CONTROL_NEGATED : 0)};
    if (local_status)
      return (control_stage_t){
          .kind = CONTROL_PREDICATE,
          .flags = local_status |
                   (node->cmd.status_file_redirections ? CONTROL_SETUP : 0)};
    control_stage_kind_t kind = CONTROL_RETURN;
    if (node->cmd.status_shell_exit == SHELL_DEP_SHELL_EXIT_MAY)
      kind = node->cmd.effective_command_wrapper == SHELL_DEP_COMMAND_EXEC
                 ? CONTROL_REPLACE
                 : CONTROL_MAY_EXIT;
    else if (node->cmd.status_shell_exit == SHELL_DEP_SHELL_EXIT_MUST)
      kind = CONTROL_MUST_EXIT;
    else if (shell_dep_child_exit(node->cmd.status_shell_exit))
      return (control_stage_t){
          .kind = CONTROL_SCOPED_EXIT,
          .flags =
              (node->cmd.status_shell_exit == SHELL_DEP_SHELL_EXIT_CHILD_SUCCESS
                   ? CONTROL_RETURNS_SUCCESS
               : node->cmd.status_shell_exit ==
                       SHELL_DEP_SHELL_EXIT_CHILD_FAILURE
                   ? CONTROL_RETURNS_FAILURE
                   : 0u) |
              (node->cmd.status_file_redirections ? CONTROL_SETUP : 0) |
              (node->cmd.pipeline_negated ? CONTROL_NEGATED : 0)};
    uint8_t raw = SHELL_STATUS_EITHER;
    if (node->cmd.status_builtin_return == SHELL_DEP_RETURN_SUCCESS ||
        (node->cmd.status_umask >= SHELL_DEP_UMASK_TRANSFER &&
         !(node->cmd.status_umask & SHELL_DEP_UMASK_REPORT)))
      raw = SHELL_STATUS_SUCCESS;
    else if (node->cmd.status_builtin_return == SHELL_DEP_RETURN_FAILURE)
      raw = SHELL_STATUS_FAILURE;
    return (control_stage_t){
        .kind = kind,
        .flags =
            (kind == CONTROL_RETURN ? shell_flow_returning_flags(raw) : 0) |
            (((node->cmd.status_file_redirections &&
               node->cmd.status_persistent_single_aux_edit !=
                   SHELL_DEP_AUX_EDIT_PRESERVE) ||
              control_incoming_input_copy(&node->cmd))
                 ? CONTROL_SETUP
                 : 0) |
            (node->cmd.pipeline_negated ? CONTROL_NEGATED : 0)};
  }
  control_stage_kind_t kind = CONTROL_LIST;
  if (node->group.kind == SHELL_GROUP_SUBSHELL)
    kind = CONTROL_SUBSHELL;
  else if (node->group.kind == SHELL_GROUP_IF)
    kind = CONTROL_IF;
  else if (node->group.kind == SHELL_GROUP_CASE)
    kind =
        node->group.status_case_ordered ? CONTROL_ORDERED_CASE : CONTROL_CASE;
  return (control_stage_t){
      .kind = kind,
      .flags = (node->group.status_file_redirections ? CONTROL_SETUP : 0) |
               (node->group.pipeline_negated ? CONTROL_NEGATED : 0) |
               (node->group.status_case_empty ? CONTROL_EMPTY_CASE : 0) |
               (node->group.status_case_trailing_empty ? CONTROL_TRAILING_EMPTY
                                                       : 0) |
               (node->group.status_case_optional_fallthrough
                    ? CONTROL_CASE_OPTIONAL_FALLTHROUGH
                    : 0),
      .case_bodies = node->group.status_case_body_count,
      .case_optional_prefix = node->group.status_case_optional_prefix,
      .case_status_literal = node->group.case_status_literal,
      .case_status_secondary = node->group.case_status_secondary,
      .case_status_empty_exact = node->group.case_status_empty_exact};
}

/* An ordinary test invocation retains its already classified metadata edge.
 * It remains an invocation; unlike a local [[ predicate ]], the raw return
 * comes from its command certificate, not conditional_truth. */
static SHELL_NONNULL(2) bool control_literal_test_owner(
    uint8_t kind, const shell_dep_cmd_t *cmd) {
  /* The pipeline reducer already certified the invocation and its raw
   * result. Metadata adds no member, setup point or status dependency. */
  return kind == CONTROL_RETURN ||
         (shell_flow_is_status_recipe(kind) && cmd->status_builtin_return &&
          shell_dep_pipeline_invocation(cmd));
}

enum { CONTROL_STAGE = 1, CONTROL_CASE_EXCLUDED, CONTROL_PIPE_MEMBER };

enum {
  CONTROL_COMPARE_OWNER = 1u << 0,
  CONTROL_COMPARE_LEFT = 1u << 1,
  CONTROL_COMPARE_RIGHT = 1u << 2,
  CONTROL_COMPARE_LITERAL_OWNER = 1u << 3,
  CONTROL_COMPARE_UNCERTAIN_SIDE = 1u << 4,
  CONTROL_COMPARE_COMPLETE =
      CONTROL_COMPARE_OWNER | CONTROL_COMPARE_LEFT | CONTROL_COMPARE_RIGHT,
};

/* These runtime-independent Boolean builtins neither change the captured
 * PID nor the assignability of any ordinary variable. Check the existing
 * builtin certificate, not spelling alone or successful status. */
static SHELL_NONNULL(1) bool control_fresh_job_transparent(
    const shell_dep_cmd_t *cmd) {
  unsigned head = cmd->effective_command_token;
  return cmd->effective_command_known && cmd->status_builtin_return &&
         head < cmd->token_count && head + 1u == cmd->token_count &&
         (shell_source_word_static_equals(cmd->tokens[head],
                                          cmd->token_lens[head], ":") ||
          shell_source_word_static_equals(cmd->tokens[head],
                                          cmd->token_lens[head], "true") ||
          shell_source_word_static_equals(cmd->tokens[head],
                                          cmd->token_lens[head], "false"));
}

/* Before any possible current-shell mutation, a plain capture target
 * starts assignable in the clean executor. Prove only the immediate save
 * of a definitely populated slot, not arbitrary later assignments. */
static SHELL_NONNULL(1, 2) void control_fresh_initial_capture_save(
    const shell_dep_graph_t *dep, control_shape_t *model) {
  if (!model->head)
    return;
  uint8_t from = model->head - 1u;
  uint8_t next = model->next[from];
  if (!next || (model->stages[from].flags & CONTROL_SETUP))
    return;
  if (model->stages[from].kind == CONTROL_ASYNC_LAUNCH) {
    for (; next; next = model->next[next - 1u]) {
      uint8_t owner = next - 1u;
      control_stage_t *stage = &model->stages[owner];
      if (stage->kind == CONTROL_JOB_CAPTURE && stage->job_capture_document &&
          shell_dep_job_capture_document(
              &dep->nodes[stage->job_capture_document - 1u].doc)) {
        stage->flags &= (uint8_t)~CONTROL_RETURNS_FAILURE;
        return;
      }
      if (model->connector[owner] == CONTROL_SEQUENCE &&
          !(stage->flags & CONTROL_SETUP) &&
          stage->kind == CONTROL_ASYNC_LAUNCH)
        continue; /* Latest PID changes, parent assignability does not. */
      /* Do not jump over a short-circuit edge into an otherwise unrelated
       * list. This proof walks only the unconditional root prefix. */
      if (model->connector[owner] != CONTROL_SEQUENCE ||
          dep->nodes[owner].type != SHELL_NODE_CMD)
        return;
      const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
      /* A literal local descriptor setup can fail on the route to a
       * capture but cannot launch a nested job or change assignability. */
      if (stage->kind == CONTROL_REDIRECT_ONLY)
        continue;
      if (stage->kind != CONTROL_RETURN ||
          ((stage->flags & CONTROL_SETUP) &&
           !shell_dep_literal_setup_preserves_scalars(cmd)) ||
          !control_fresh_job_transparent(cmd))
        return;
    }
    return;
  }
  control_stage_t *save = &model->stages[next - 1u];
  if (!save->job_capture_document)
    return;
  if (model->stages[from].kind != CONTROL_PREDICATE ||
      save->kind != CONTROL_DECIMAL_CAPTURE_SAVE)
    return;
  unsigned slot;
  const char *value;
  size_t length;
  if (!shell_dep_decimal_capture_save_document(
          &dep->nodes[save->job_capture_document - 1u].doc, &slot) ||
      shell_dep_decimal_capture_slot(&dep->nodes[from].cmd, slot, &value,
                                     &length) != SHELL_DEP_CAPTURE_SET)
    return;
  save->flags &= (uint8_t)~CONTROL_RETURNS_FAILURE;
}

bool shell_flow_program_from_depgraph(
    const shell_dep_graph_t *g, control_shape_t *model, bool parent_only,
    bool allow_launch_cohorts, shell_flow_owner_set_t *enclosing_setup,
    const shell_dep_capture_assignment_index_t *captures) {
  if (g->sair_source || g->status != SHELL_DEP_STATUS_OK)
    return false;
  model->owner_count = (uint8_t)g->node_count;
  uint8_t stage[SHELL_DEP_MAX_NODES] = {0};
  uint8_t *parent = model->owner_parent;
  uint8_t members[SHELL_DEP_MAX_NODES] = {0},
          incoming[SHELL_DEP_MAX_NODES] = {0};
  bool has_groups = false;
  bool scoped_state = false;
  uint8_t *pipe_head = model->pipeline_head;
  uint8_t open_pipe = 0;
  uint8_t comparisons[SHELL_DEP_MAX_NODES] = {0};
  uint8_t process_reader[SHELL_DEP_MAX_NODES] = {0};
  uint8_t process_writer[SHELL_DEP_MAX_NODES] = {0};
  shell_flow_owner_set_t capture_children = {0};
  if (captures)
    for (uint32_t i = 0; i < g->node_count; ++i) {
      uint8_t document = captures->document[i],
              producer = captures->producer[i];
      if (!document)
        continue;
      if (!producer || producer > g->node_count || document > g->node_count ||
          shell_flow_owner_contains(&capture_children, producer - 1u))
        return false;
      shell_flow_owner_insert(&capture_children, (uint8_t)(producer - 1u));
    }
  char entry_scalar[CONTROL_LITERAL_ENTRY_SCALAR_BYTES];
  size_t entry_scalar_length = 0;
  unsigned entry_scalar_stores = 0;
  for (uint32_t i = 0; i < g->node_count; ++i) {
    const shell_dep_node_t *node = &g->nodes[i];
    if (node->type != SHELL_NODE_CMD ||
        !node->cmd.read_input_local_process_source || node->cmd.group_depth ||
        node->cmd.backgrounded || node->cmd.status_pipeline ||
        node->cmd.pipeline_time_mode != SHELL_PIPE_TIME_NONE ||
        node->execution_ordinal ||
        (node->cmd.effective_command_wrapper != SHELL_DEP_COMMAND_DIRECT &&
         node->cmd.effective_command_wrapper != SHELL_DEP_COMMAND_SEARCH &&
         node->cmd.effective_command_wrapper != SHELL_DEP_COMMAND_BUILTIN))
      continue;
    shell_dep_text_first_record_t record;
    if (!shell_dep_read_local_process_record(g, i, &record))
      continue;
    unsigned classification = record.terminated
                                  ? SHELL_FLOW_READ_FRAMING_COMPLETE
                              : record.bytes ? SHELL_FLOW_READ_FRAMING_PARTIAL
                                             : SHELL_FLOW_READ_FRAMING_EMPTY;
    model->read_process_framing[i / 4u] |=
        (uint8_t)(classification << (2u * (i % 4u)));
    uint8_t writer = node->cmd.read_input_local_process_source - 1u;
    if (process_reader[writer])
      return false;
    process_reader[writer] = (uint8_t)(i + 1u);
    process_writer[i] = (uint8_t)(writer + 1u);
  }
  for (uint32_t i = 0; i < g->node_count; ++i) {
    const shell_dep_node_t *node = &g->nodes[i];
    if ((node->type == SHELL_NODE_CMD && node->cmd.pipeline_negated) ||
        (node->type == SHELL_NODE_GROUP && node->group.pipeline_negated))
      shell_flow_owner_insert(&model->tested_negation, (uint8_t)i);
    if (shell_flow_owner_contains(&capture_children, (uint8_t)i))
      continue; /* Runs in the substitution, not in this parent region. */
    if (captures && captures->document[i]) {
      if (node->cmd.group_kinds & SHELL_GROUP_SUBSHELL)
        return false; /* Its store is not a parent binding. */
      stage[i] = CONTROL_STAGE;
      model->stages[i] = (control_stage_t){
          .kind = CONTROL_CAPTURE_ASSIGNMENT,
          .flags = CONTROL_RETURNS_SUCCESS | CONTROL_RETURNS_FAILURE,
          .job_capture_document = captures->document[i],
          .capture_producer = captures->producer[i]};
      ++model->stage_count;
      continue;
    }
    if (process_reader[i])
      continue; /* A certified isolated writer is not a parent invocation. */
    if (node->type == SHELL_NODE_FILE_COMPARISON ||
        shell_dep_is_terminal_pipe(node) ||
        (node->type == SHELL_NODE_DOC &&
         (node->doc.kind == SHELL_DOC_FILE ||
          node->doc.kind == SHELL_DOC_ENVVAR ||
          shell_dep_inline_input(node->doc.kind))) ||
        (node->type == SHELL_NODE_FD && node->fd.number <= 2u))
      continue;
    if (control_case_excluded(node)) {
      stage[i] = CONTROL_CASE_EXCLUDED;
      continue;
    }
    uint8_t local_status = 0;
    uint8_t pipe = node->type == SHELL_NODE_CMD ? node->cmd.status_pipeline : 0;
    if (pipe) {
      if (pipe < SHELL_DEP_PIPE_STATUS_HEAD ||
          pipe > SHELL_DEP_PIPE_STATUS_EITHER ||
          (node->cmd.status_pipeline_launch_cohort && !allow_launch_cohorts))
        return false;
      /* The producer already certified these predicate stages. Only
       * recover the dependency role; do not rescan arithmetic words or
       * independently recompute the pipeline’s normal result. */
      control_stage_t recipe = {
          .kind = CONTROL_PREDICATE,
          .flags = shell_flow_observation_flags(&node->cmd),
      };
      if (pipe == SHELL_DEP_PIPE_STATUS_HEAD) {
        if (open_pipe)
          return false;
        open_pipe = (uint8_t)(i + 1u);
        pipe_head[i] = open_pipe;
        recipe.kind = CONTROL_PIPELINE;
        stage[i] = CONTROL_STAGE;
        model->stages[i] = recipe;
        ++model->stage_count;
      } else {
        if (!open_pipe)
          return false;
        pipe_head[i] = open_pipe;
        stage[i] = CONTROL_PIPE_MEMBER;
        model->stages[i] = recipe;
      }
      bool invokes = shell_dep_pipeline_invocation(&node->cmd);
      /* On the launch-only projection keep descriptor effects as
       * dependency observations. Neither their success nor their order
       * across the concurrent children becomes a control-flow fact. */
      bool setup = node->cmd.status_file_redirections &&
                   !node->cmd.status_pipeline_launch_cohort;
      uint32_t head_id = open_pipe - 1u;
      if (invokes || setup) {
        if (model->pipeline_phase_owner[head_id])
          return false;
        model->pipeline_phase_owner[head_id] = (uint8_t)(i + 1u);
      }
      if (setup)
        model->stages[head_id].flags |= CONTROL_SETUP;
      if (invokes) {
        uint8_t kind = CONTROL_PIPE_INDEPENDENT_RETURN;
        if (node->cmd.status_builtin_return == SHELL_DEP_RETURN_SUCCESS)
          kind = CONTROL_PIPE_FIXED_SUCCESS;
        else if (node->cmd.status_builtin_return == SHELL_DEP_RETURN_FAILURE)
          kind = CONTROL_PIPE_FIXED_FAILURE;
        else if (shell_dep_pipeline_tail(pipe))
          kind = node->cmd.pipeline_negated ? CONTROL_PIPE_TAIL_INVERTED
                                            : CONTROL_PIPE_TAIL_RETURN;
        model->stages[head_id].pipeline_kind = kind;
        if (setup &&
            (kind == CONTROL_PIPE_FIXED_SUCCESS ||
             kind == CONTROL_PIPE_FIXED_FAILURE) &&
            shell_dep_pipeline_tail(pipe)) {
          control_stage_t *head = &model->stages[head_id];
          head->flags |= CONTROL_PIPE_SPLIT_TAIL_SETUP;
          if (node->cmd.pipeline_negated)
            head->flags |= CONTROL_PIPE_INVERTED_TAIL_SETUP;
        }
      }
      if (shell_dep_pipeline_tail(pipe)) {
        shell_flow_owner_insert(&model->pipeline_tail, (uint8_t)i);
        control_stage_t *head = &model->stages[head_id];
        uint8_t body = (uint8_t)(pipe - SHELL_DEP_PIPE_STATUS_MIDDLE);
        if (!invokes && setup && body == SHELL_STATUS_EITHER) {
          /* A passive tail's failed setup has one status. Its successful
           * setup retains the body's already parsed truth. */
          uint8_t raw = SHELL_STATUS_SUCCESS;
          if (!node->cmd.status_redirect_only) {
            uint8_t flags = shell_flow_predicate_flags(
                shell_flow_certified_local_truth(&node->cmd), false);
            raw = shell_flow_returning_mask(flags);
          }
          if (raw & SHELL_STATUS_SUCCESS) {
            head->flags |= CONTROL_PIPE_SPLIT_TAIL_SETUP;
            if (node->cmd.pipeline_negated) {
              head->flags |= CONTROL_PIPE_INVERTED_TAIL_SETUP;
              body = shell_status_invert(raw);
            } else {
              body = raw;
            }
          }
        }
        head->flags |= shell_flow_returning_flags(body);
        open_pipe = 0;
      }
      continue;
    }
    if (open_pipe)
      return false;
    if (node->type == SHELL_NODE_CMD && !node->execution_ordinal)
      local_status = shell_flow_local_status(&node->cmd);
    if (parent_only && control_async_atom(node)) {
      stage[i] = CONTROL_STAGE;
      model->stages[i].kind = CONTROL_ASYNC_LAUNCH;
      ++model->stage_count;
      continue;
    }
    if (node->type == SHELL_NODE_CMD && !node->execution_ordinal &&
        (node->cmd.status_optind_reset ||
         node->cmd.status_decimal_capture_save ||
         (parent_only && node->cmd.status_last_job_capture) ||
         node->cmd.status_job_handle_copy)) {
      stage[i] = CONTROL_STAGE;
      model->stages[i] = (control_stage_t){
          .kind = node->cmd.status_optind_reset ? CONTROL_OPTIND_RESET
                  : node->cmd.status_decimal_capture_save
                      ? CONTROL_DECIMAL_CAPTURE_SAVE
                      : CONTROL_JOB_CAPTURE,
          .flags = CONTROL_RETURNS_SUCCESS | CONTROL_RETURNS_FAILURE |
                   (node->cmd.pipeline_negated ? CONTROL_NEGATED : 0)};
      ++model->stage_count;
      continue;
    }
    if (control_entry_scalar_candidate(node)) {
      /* Group owners may precede earlier root-list commands. Check the
       * prefix after list links, not in publication order. */
      ++entry_scalar_stores;
      stage[i] = CONTROL_STAGE;
      model->stages[i] = (control_stage_t){.kind = CONTROL_ENTRY_SCALAR_STORE,
                                           .flags = CONTROL_RETURNS_SUCCESS};
      ++model->stage_count;
      continue;
    }
    if (!((node->type == SHELL_NODE_GROUP &&
           (node->group.status_stage_count || node->group.status_case_empty) &&
           !node->execution_ordinal) ||
          control_foreground_stage(node) || process_writer[i] || local_status ||
          (node->type == SHELL_NODE_CMD && node->cmd.status_redirect_only)))
      return false;
    stage[i] = CONTROL_STAGE;
    model->stages[i] = control_status_recipe(node, local_status);
    /* A read of its own finite literal input cannot return raw success
     * when neither its delimiter nor positive count completes a record.
     * For process input, the independently certified producer supplies at
     * most the modeled complete literal stream. The framing census already
     * belongs to that read; do not reparse or conflate setup with failure.
     * This says nothing about which bytes were assigned. */
    if (node->type == SHELL_NODE_CMD &&
        model->stages[i].kind == CONTROL_RETURN && !node->cmd.backgrounded &&
        !node->cmd.status_pipeline &&
        !(node->cmd.group_kinds & SHELL_GROUP_SUBSHELL)) {
      shell_dep_text_first_record_t record;
      bool incomplete = node->cmd.read_input_origin_local &&
                        shell_dep_read_local_inline_record(g, i, &record) &&
                        !record.terminated;
      if (process_writer[i]) {
        unsigned framing =
            (model->read_process_framing[i / 4u] >> (2u * (i % 4u))) & 3u;
        incomplete |= framing == SHELL_FLOW_READ_FRAMING_PARTIAL ||
                      framing == SHELL_FLOW_READ_FRAMING_EMPTY;
      }
      if (incomplete) {
        model->stages[i].flags &= (uint8_t)~CONTROL_RETURNS_SUCCESS;
        model->stages[i].flags |= CONTROL_RETURNS_FAILURE;
      }
    }
    if (process_writer[i])
      model->stages[i].flags |= CONTROL_SETUP;
    scoped_state |= node->type == SHELL_NODE_CMD &&
                    shell_dep_child_state_transfer(&node->cmd);
    has_groups |= node->type == SHELL_NODE_GROUP;
    ++model->stage_count;
  }

  if (open_pipe)
    return false;

  for (uint32_t i = 0; has_groups && i < g->edge_count; ++i) {
    const shell_dep_edge_t *e = &g->edges[i];
    if (e->type != SHELL_EDGE_GROUP)
      continue;
    if (g->nodes[e->from].type != SHELL_NODE_GROUP || !stage[e->to] ||
        parent[e->to])
      return false;
    parent[e->to] = (uint8_t)(e->from + 1u);
    if (stage[e->to] == CONTROL_STAGE || stage[e->to] == CONTROL_PIPE_MEMBER) {
      if (stage[e->from] != CONTROL_STAGE)
        return false;
      members[e->from] += stage[e->to] == CONTROL_STAGE;
    } else if (stage[e->from] != CONTROL_CASE_EXCLUDED &&
               g->nodes[e->from].group.kind != SHELL_GROUP_CASE) {
      return false;
    }
  }

  if (scoped_state) {
    /* Retained compound owners precede their members. One pass identifies
     * the nearest child without walking ancestors for each setter. */
    uint8_t isolated[SHELL_DEP_MAX_NODES] = {0};
    for (uint32_t i = 0; i < g->node_count; ++i) {
      if (stage[i] != CONTROL_STAGE)
        continue;
      uint8_t outer = parent[i];
      if (outer > i)
        return false;
      if (model->stages[i].kind == CONTROL_SUBSHELL)
        isolated[i] = (uint8_t)(i + 1u);
      else if (outer)
        isolated[i] = isolated[outer - 1u];
      const shell_dep_node_t *node = &g->nodes[i];
      if (node->type != SHELL_NODE_CMD ||
          !shell_dep_child_state_transfer(&node->cmd))
        continue;
      if (!isolated[i])
        return false;
      model->stages[isolated[i] - 1u].flags |= CONTROL_SCOPE_RESTORE;
    }
  }

  /* A complete passive composed assignment has the same fallible store
   * topology as a direct copy, without a literal-byte claim. Census its
   * actual write document before validating read edges, which may have
   * been published before that document's own edge. */
  uint8_t passive_store_document[SHELL_DEP_MAX_NODES] = {0};
  uint8_t read_ifs_source[SHELL_DEP_MAX_NODES] = {0};
  for (uint32_t j = 0; j < g->edge_count; ++j) {
    const shell_dep_edge_t *edge = &g->edges[j];
    if (stage[edge->to] == CONTROL_STAGE &&
        shell_dep_read_passive_ifs_prefix(&g->nodes[edge->from],
                                          &g->nodes[edge->to], edge))
      read_ifs_source[edge->to] = read_ifs_source[edge->to]
                                      ? SHELL_FLOW_NO_OWNER
                                      : (uint8_t)(edge->from + 1u);
    if (edge->type != SHELL_EDGE_ENV || edge->dir != SHELL_DIR_FORWARD ||
        edge->flags ||
        model->stages[edge->to].kind != CONTROL_ENTRY_SCALAR_STORE)
      continue;
    const shell_dep_node_t *from = &g->nodes[edge->from];
    if (from->type != SHELL_NODE_DOC)
      continue;
    if (!control_literal_ifs_store(&from->doc)) {
      if (!control_entry_scalar_document(&from->doc))
        continue;
      control_scalar_name_t copy;
      char bytes[CONTROL_LITERAL_ENTRY_SCALAR_BYTES];
      size_t written;
      unsigned positional;
      if (control_literal_entry_scalar(&from->doc, bytes, &written) ||
          control_entry_scalar_copy(&from->doc, &copy) ||
          (!shell_word_passive_assignment_value(from->doc.value,
                                                from->doc.value_len) &&
           !shell_word_positional_assignment_reference(
               from->doc.value, from->doc.value_len, &positional) &&
           !shell_word_passive_positional_assignment_value(
               from->doc.value, from->doc.value_len)))
        continue;
    }
    if (passive_store_document[edge->to])
      return false;
    passive_store_document[edge->to] = (uint8_t)(edge->from + 1u);
  }
  for (uint32_t j = 0; j < g->node_count; ++j)
    if (passive_store_document[j]) {
      model->stages[j].kind = CONTROL_JOB_CAPTURE;
      model->stages[j].flags =
          CONTROL_RETURNS_SUCCESS | CONTROL_RETURNS_FAILURE;
      --entry_scalar_stores;
    }

  uint16_t bridges = 0, used_bridges = 0;
  for (uint32_t i = 0; i < g->edge_count; ++i) {
    const shell_dep_edge_t *e = &g->edges[i];
    const shell_dep_node_t *from = &g->nodes[e->from];
    const shell_dep_node_t *to = &g->nodes[e->to];
    if (e->type == SHELL_EDGE_GROUP) {
      if (!has_groups)
        return false;
      continue;
    }
    /* A certified case retains its scalar dependency even after a resolver
     * supplies bytes. This read only dispatches and adds no setup stage. */
    if (e->type == SHELL_EDGE_ENV && e->flags == SHELL_DEP_EDGE_FLAG_ENV_READ &&
        from->type == SHELL_NODE_DOC && from->doc.kind == SHELL_DOC_ENVVAR &&
        to->type == SHELL_NODE_GROUP && to->group.kind == SHELL_GROUP_CASE &&
        stage[e->to] == CONTROL_STAGE)
      continue;
    /* The selected read evaluator already applied command-local IFS to
     * the input and assignment alternatives. Its passive temporary prefix
     * is neither a parent assignment nor a second control stage. Retain the
     * edge, but do not reject the otherwise certified read continuation. */
    if (shell_dep_read_passive_ifs_prefix(from, to, e) &&
        stage[e->to] == CONTROL_STAGE)
      continue;
    /* The same unique passive IFS assignment owns its named RHS
     * dependencies. These reads cannot supply another setup or invoke a
     * command, and unrelated expansions remain outside this admission. */
    if (e->type == SHELL_EDGE_ENV && e->flags == SHELL_DEP_EDGE_FLAG_ENV_READ &&
        from->type == SHELL_NODE_DOC && from->doc.kind == SHELL_DOC_ENVVAR &&
        to->type == SHELL_NODE_CMD && read_ifs_source[e->to] &&
        read_ifs_source[e->to] != SHELL_FLOW_NO_OWNER) {
      const shell_dep_doc_t *ifs = &g->nodes[read_ifs_source[e->to] - 1u].doc;
      if (ifs->value &&
          shell_word_assignment_uses_scalar(ifs->value, ifs->value_len,
                                            from->doc.name, from->doc.name_len))
        continue;
    }
    /* The cohort producer independently certified that each retained
     * prefix is either literal or a plain scalar read. Preserve those
     * dependencies without requiring a second argv or prefix scan here. */
    if (e->type == SHELL_EDGE_ENV && e->flags == SHELL_DEP_EDGE_FLAG_ENV_READ &&
        from->type == SHELL_NODE_DOC && from->doc.kind == SHELL_DOC_ENVVAR &&
        to->type == SHELL_NODE_CMD && to->cmd.status_pipeline_launch_cohort &&
        (stage[e->to] == CONTROL_STAGE || stage[e->to] == CONTROL_PIPE_MEMBER))
      continue;
    if (e->type == SHELL_EDGE_ENV && e->flags == SHELL_DEP_EDGE_FLAG_ENV_READ &&
        from->type == SHELL_NODE_DOC && from->doc.kind == SHELL_DOC_ENVVAR &&
        to->type == SHELL_NODE_CMD && to->cmd.status_job_handle_copy &&
        model->stages[e->to].kind == CONTROL_JOB_CAPTURE)
      continue; /* Pure source operand of the same scalar store. */
    if (e->type == SHELL_EDGE_ENV && e->flags == SHELL_DEP_EDGE_FLAG_ENV_READ &&
        from->type == SHELL_NODE_DOC && from->doc.kind == SHELL_DOC_ENVVAR &&
        to->type == SHELL_NODE_CMD && passive_store_document[e->to]) {
      const shell_dep_doc_t *target =
          &g->nodes[passive_store_document[e->to] - 1u].doc;
      if (shell_word_assignment_uses_scalar(target->value, target->value_len,
                                            from->doc.name, from->doc.name_len))
        continue;
    }
    /* A certified local scalar query reads state, but it does not add
     * an invocation or a control connector. Retain the dependency edge. */
    if (e->type == SHELL_EDGE_ENV && e->flags == SHELL_DEP_EDGE_FLAG_ENV_READ &&
        from->type == SHELL_NODE_DOC && from->doc.kind == SHELL_DOC_ENVVAR &&
        to->type == SHELL_NODE_CMD &&
        shell_flow_is_status_recipe(model->stages[e->to].kind) &&
        (model->stages[e->to].flags & CONTROL_SCALAR_READ))
      continue;
    /* The admitted parent search has no active argv expansion or prefix
     * store. Its ordinary scalar reads remain dependency edges rather
     * than independent control transitions. */
    if (e->type == SHELL_EDGE_ENV && e->flags == SHELL_DEP_EDGE_FLAG_ENV_READ &&
        from->type == SHELL_NODE_DOC && from->doc.kind == SHELL_DOC_ENVVAR &&
        to->type == SHELL_NODE_CMD && to->cmd.status_search_return &&
        to->cmd.effective_command_wrapper == SHELL_DEP_COMMAND_SEARCH &&
        model->stages[e->to].kind == CONTROL_RETURN)
      continue;
    /* A source-certified export assignment reads a passive RHS, while
     * its current-shell write remains on the existing raw return lanes. */
    if (e->type == SHELL_EDGE_ENV && e->flags == SHELL_DEP_EDGE_FLAG_ENV_READ &&
        from->type == SHELL_NODE_DOC && from->doc.kind == SHELL_DOC_ENVVAR &&
        to->type == SHELL_NODE_CMD &&
        model->stages[e->to].kind == CONTROL_RETURN &&
        shell_dep_env_reads_scalar(&to->cmd, from->doc.name,
                                   from->doc.name_len))
      continue;
    /* A counted Bash test/[ reads its one certified scalar in argv.
     * Keep the exact dependency attached to the ordinary invocation and
     * raw returns instead of adding a competing conditional stage. */
    if (e->type == SHELL_EDGE_ENV && e->flags == SHELL_DEP_EDGE_FLAG_ENV_READ &&
        from->type == SHELL_NODE_DOC && from->doc.kind == SHELL_DOC_ENVVAR &&
        to->type == SHELL_NODE_CMD &&
        model->stages[e->to].kind == CONTROL_RETURN) {
      const char *presence;
      size_t presence_length;
      bool set_on_success;
      if (shell_dep_scalar_presence_test(&to->cmd, &presence, &presence_length,
                                         &set_on_success) &&
          shell_dep_doc_env_name_equals(&from->doc, presence, presence_length))
        continue;
      shell_dep_scalar_string_test_t test;
      if (shell_dep_scalar_string_test(&to->cmd, &test) &&
          shell_dep_doc_env_name_equals(&from->doc, test.name,
                                        test.name_length))
        continue;
      shell_dep_mixed_scalar_pair_t mixed;
      if (shell_dep_mixed_scalar_string_pair(&to->cmd, &mixed) &&
          shell_dep_doc_env_name_equals(&from->doc, mixed.name,
                                        mixed.name_length))
        continue;
      shell_dep_scalar_numeric_test_t numeric;
      unsigned positional_index;
      if (shell_dep_mixed_scalar_numeric_pair(&to->cmd, &numeric,
                                              &positional_index) &&
          shell_dep_doc_env_name_equals(&from->doc, numeric.name,
                                        numeric.name_length))
        continue;
      if (shell_dep_scalar_numeric_test(&to->cmd, &numeric) &&
          (shell_dep_doc_env_name_equals(&from->doc, numeric.name,
                                         numeric.name_length) ||
           (numeric.peer &&
            shell_dep_doc_env_name_equals(&from->doc, numeric.peer,
                                          numeric.peer_length))))
        continue;
      shell_dep_scalar_length_test_t length;
      if (shell_dep_scalar_length_test(&to->cmd, &length) &&
          shell_dep_doc_env_name_equals(&from->doc, length.name,
                                        length.name_length))
        continue;
      shell_dep_scalar_comparison_t comparison;
      if (shell_dep_scalar_string_comparison(&to->cmd, &comparison) &&
          ((comparison.left &&
            shell_dep_doc_env_name_equals(&from->doc, comparison.left,
                                          comparison.left_length)) ||
           (comparison.right &&
            shell_dep_doc_env_name_equals(&from->doc, comparison.right,
                                          comparison.right_length))))
        continue;
    }
    /* The mixed-entry case source certificate includes only fixed
     * external launches and pure quoted argument reads. A retained read
     * in one of those bodies cannot be another setup or a control edge. */
    if (e->type == SHELL_EDGE_ENV && e->flags == SHELL_DEP_EDGE_FLAG_ENV_READ &&
        from->type == SHELL_NODE_DOC && from->doc.kind == SHELL_DOC_ENVVAR &&
        to->type == SHELL_NODE_CMD && stage[e->to] == CONTROL_STAGE &&
        parent[e->to] &&
        g->nodes[parent[e->to] - 1u].group.status_case_optional_fallthrough)
      continue;
    /* A metadata observation is neither a file open nor a content read.
     * Retain it in the effect graph, not in the control connectors. */
    if (e->type == SHELL_EDGE_FILE_TEST && from->type == SHELL_NODE_CMD &&
        shell_flow_is_status_recipe(model->stages[e->from].kind) &&
        to->type == SHELL_NODE_DOC && to->doc.kind == SHELL_DOC_FILE &&
        ((model->stages[e->from].flags & CONTROL_AGGREGATE) ||
         e->flags ==
             shell_dep_conditional_file_test(from->cmd.conditional_predicate)))
      continue;
    if (e->type == SHELL_EDGE_FILE_TEST && from->type == SHELL_NODE_CMD &&
        control_literal_test_owner(model->stages[e->from].kind, &from->cmd) &&
        shell_flow_literal_test_document(to))
      continue;
    if (e->type == SHELL_EDGE_FILE_COMPARE) {
      const control_stage_t *owner = &model->stages[e->from];
      bool literal_owner = from->type == SHELL_NODE_CMD &&
                           control_literal_test_owner(owner->kind, &from->cmd);
      if (from->type != SHELL_NODE_CMD ||
          (!literal_owner && !shell_flow_is_status_recipe(owner->kind)) ||
          to->type != SHELL_NODE_FILE_COMPARISON ||
          (!literal_owner && !(owner->flags & CONTROL_AGGREGATE) &&
           to->file_comparison.predicates !=
               shell_dep_conditional_file_comparison(
                   from->cmd.conditional_predicate)) ||
          (comparisons[e->to] & CONTROL_COMPARE_OWNER))
        return false;
      comparisons[e->to] |= CONTROL_COMPARE_OWNER |
                            (literal_owner ? CONTROL_COMPARE_LITERAL_OWNER : 0);
      continue;
    }
    if (e->type == SHELL_EDGE_FILE_LEFT || e->type == SHELL_EDGE_FILE_RIGHT) {
      uint8_t side = e->type == SHELL_EDGE_FILE_LEFT ? CONTROL_COMPARE_LEFT
                                                     : CONTROL_COMPARE_RIGHT;
      if (from->type != SHELL_NODE_FILE_COMPARISON ||
          to->type != SHELL_NODE_DOC || to->doc.kind != SHELL_DOC_FILE ||
          (comparisons[e->from] & side))
        return false;
      /* The operand link can precede its owner. Retain the framing and
       * pathname classification in the same byte, independent of edge order. */
      comparisons[e->from] |= side | (!shell_flow_literal_test_document(to)
                                          ? CONTROL_COMPARE_UNCERTAIN_SIDE
                                          : 0);
      continue;
    }
    if (e->type == SHELL_EDGE_ENV && e->dir == SHELL_DIR_FORWARD &&
        (!e->flags || e->flags == SHELL_DEP_EDGE_FLAG_ENV_PREFIX) &&
        from->type == SHELL_NODE_DOC && from->doc.kind == SHELL_DOC_ENVVAR &&
        to->type == SHELL_NODE_CMD &&
        model->stages[e->to].kind == CONTROL_RETURN &&
        (!to->cmd.has_redirections ||
         shell_dep_literal_setup_preserves_scalars(&to->cmd)) &&
        shell_dep_optind_reset_document(&from->doc)) {
      shell_dep_getopts_form_t form = shell_dep_getopts_form(&to->cmd);
      if (form != SHELL_DEP_GETOPTS_EXPLICIT &&
          form != SHELL_DEP_GETOPTS_POSITIONAL)
        return false;
      control_stage_t *owner = &model->stages[e->to];
      if (owner->flags & CONTROL_TEMP_OPTIND_SETUP)
        return false; /* A duplicate cursor prefix is not collapsed. */
      if (owner->flags & CONTROL_SETUP)
        owner->flags |= CONTROL_TEMP_OPTIND_WITH_FILE;
      owner->flags |= CONTROL_SETUP | CONTROL_TEMP_OPTIND_SETUP;
      continue;
    }
    /* Direct external prefix assignment is command setup, not another
     * status-list stage. Its effect remains available on the depgraph. */
    if (e->type == SHELL_EDGE_ENV &&
        e->flags == SHELL_DEP_EDGE_FLAG_ENV_PREFIX &&
        from->type == SHELL_NODE_DOC && from->doc.kind == SHELL_DOC_ENVVAR &&
        to->type == SHELL_NODE_CMD &&
        (stage[e->to] == CONTROL_STAGE ||
         (allow_launch_cohorts && to->cmd.status_pipeline_launch_cohort &&
          stage[e->to] == CONTROL_PIPE_MEMBER))) {
      /* A temporary prefix may shadow or restore a builtin's assignment.
       * The ordinary export transfer does not model that interaction. */
      if (shell_dep_env_operation(to->cmd.status_env))
        return false;
      continue;
    }
    if (e->type == SHELL_EDGE_ENV && from->type == SHELL_NODE_DOC &&
        from->doc.kind == SHELL_DOC_ENVVAR && to->type == SHELL_NODE_CMD &&
        stage[e->to] == CONTROL_STAGE &&
        ((!e->flags && control_cd_prefix(from, &to->cmd)) ||
         /* A literal exec -c prefix is setup before replacement, not an
          * exported value after clearing. Keep it on its own CFG stage. */
         (e->flags == SHELL_DEP_EDGE_FLAG_ENV_EXEC_SETUP &&
          to->cmd.effective_exec_environment == SHELL_DEP_EXEC_ENV_CLEARED &&
          to->cmd.status_shell_exit == SHELL_DEP_SHELL_EXIT_MAY &&
          control_literal_command_prefix(from, &to->cmd))))
      continue;
    if (captures && e->dir == SHELL_DIR_FORWARD &&
        model->stages[e->to].kind == CONTROL_CAPTURE_ASSIGNMENT) {
      if ((e->type == SHELL_EDGE_ENV && !e->flags &&
           captures->document[e->to] == e->from + 1u) ||
          (e->type == SHELL_EDGE_SUBST &&
           e->flags == SHELL_DEP_EDGE_FLAG_SUBST_SHELL_WORD &&
           captures->producer[e->to] == e->from + 1u))
        continue;
    }
    if (e->type == SHELL_EDGE_ENV && to->type == SHELL_NODE_CMD &&
        shell_flow_is_scalar_store(model->stages[e->to].kind)) {
      control_stage_t *capture = &model->stages[e->to];
      if (e->flags || from->type != SHELL_NODE_DOC ||
          capture->job_capture_document)
        return false;
      unsigned slot;
      bool bound;
      if (capture->kind == CONTROL_ENTRY_SCALAR_STORE) {
        control_scalar_name_t copy;
        bool literal = control_literal_entry_scalar(&from->doc, entry_scalar,
                                                    &entry_scalar_length);
        if (literal)
          capture->entry_value_document = (uint8_t)(e->from + 1u);
        bound = literal || control_entry_scalar_copy(&from->doc, &copy);
      } else if (capture->kind == CONTROL_OPTIND_RESET) {
        bound = shell_dep_optind_reset_document(&from->doc);
      } else if (capture->kind == CONTROL_DECIMAL_CAPTURE_SAVE) {
        bound = shell_dep_decimal_capture_save_document(&from->doc, &slot);
      } else {
        const char *copy_name;
        size_t copy_length;
        bound =
            passive_store_document[e->to] == e->from + 1u ||
            shell_dep_job_capture_document(&from->doc) ||
            shell_dep_job_copy_document(&from->doc, &copy_name, &copy_length);
      }
      if (!bound)
        return false;
      capture->job_capture_document = (uint8_t)(e->from + 1u);
      continue;
    }
    /* A certified export operand owns its assignment document.
     * It is a dependency, not an additional control-flow stage. */
    if (e->type == SHELL_EDGE_ENV && !e->flags &&
        from->type == SHELL_NODE_DOC && from->doc.kind == SHELL_DOC_ENVVAR &&
        to->type == SHELL_NODE_CMD &&
        shell_dep_env_owns_assignment(&to->cmd, from->doc.name,
                                      from->doc.name_len) &&
        stage[e->to] == CONTROL_STAGE)
      continue;
    /* Present byte routes do not define control ordering inside a certified
     * run. A route to another run or scope still blocks admission. */
    if (e->type == SHELL_EDGE_PIPE && pipe_head[e->from] &&
        pipe_head[e->from] == pipe_head[e->to] &&
        parent[e->from] == parent[e->to])
      continue;
    /* A certified invocation or setup owner can retain an endpoint even
     * when no predicate consumes the pipe. It adds no status stage. */
    if (e->type == SHELL_EDGE_PIPE && pipe_head[e->from] &&
        (shell_dep_pipeline_invocation(&from->cmd) ||
         shell_dep_pipeline_cohort_external(&from->cmd) ||
         (from->cmd.status_pipeline_launch_cohort &&
          from->cmd.status_builtin_return) ||
         control_file_owner(from)) &&
        shell_dep_is_terminal_pipe(to) &&
        (e->source_fd == 1 || e->source_fd == 2) && e->target_fd == 0)
      continue;
    if (from->type == SHELL_NODE_CMD && e->from == e->to &&
        e->dir == SHELL_DIR_FORWARD && e->type == SHELL_EDGE_FD_OPEN &&
        e->flags == SHELL_DEP_EDGE_FLAG_FD_OPEN_DUP &&
        control_incoming_input_copy(&from->cmd) &&
        e->target_fd == from->cmd.status_input_copy_target &&
        e->source_fd == (from->cmd.status_stdin_copy_fd == UINT8_MAX
                             ? 0u
                             : from->cmd.status_stdin_copy_fd))
      continue;
    /* The source certificate covers these self observations. A move can
     * publish both a duplication and a close, but neither adds a point. */
    if (e->from == e->to && e->dir == SHELL_DIR_FORWARD &&
        shell_dep_setup_fd(e->source_fd) && control_file_owner(from) &&
        ((e->type == SHELL_EDGE_FD_CLOSE && !e->flags &&
          e->target_fd == SHELL_DEP_FD_NONE) ||
         (e->type == SHELL_EDGE_FD_OPEN &&
          e->flags == SHELL_DEP_EDGE_FLAG_FD_OPEN_DUP &&
          shell_dep_setup_fd(e->target_fd) && e->target_fd != e->source_fd)))
      continue;
    /* The certified cd's path state is owned by the dependency model,
     * even if its raw return cannot change directory. */
    if (e->type == SHELL_EDGE_CWD && e->from == e->to &&
        e->dir == SHELL_DIR_FORWARD && !e->flags &&
        from->type == SHELL_NODE_CMD && stage[e->from] == CONTROL_STAGE &&
        model->stages[e->from].kind == CONTROL_RETURN &&
        from->cmd.status_builtin_return)
      continue;
    /* The dependency graph retains the asynchronous child's implicit stdin
     * request. It is an observation of that child, not parent's setup. */
    if (model->stages[e->to].kind == CONTROL_ASYNC_LAUNCH &&
        e->type == SHELL_EDGE_READ && e->dir == SHELL_DIR_FORWARD &&
        !e->flags && e->source_fd == SHELL_DEP_FD_NONE && e->target_fd == 0 &&
        from->type == SHELL_NODE_DOC && from->doc.kind == SHELL_DOC_FILE &&
        (from->doc.flags & SHELL_DEP_DOC_FLAG_IMPLICIT))
      continue;
    if (model->stages[e->from].kind == CONTROL_ASYNC_LAUNCH &&
        e->type == SHELL_EDGE_WRITE && e->dir == SHELL_DIR_FORWARD &&
        !e->flags && e->source_fd == 0 && e->target_fd == SHELL_DEP_FD_NONE &&
        to->type == SHELL_NODE_FD && to->fd.number == 0)
      continue;
    /* The complete child redirection census admits these literal
     * observations without installing any setup on the parent. */
    if (e->dir == SHELL_DIR_FORWARD &&
        !(e->flags & ~SHELL_DEP_EDGE_FLAG_FD_OPEN_APPEND)) {
      bool open = e->type == SHELL_EDGE_FD_OPEN;
      if ((open || e->type == SHELL_EDGE_READ) &&
          model->stages[e->to].kind == CONTROL_ASYNC_LAUNCH &&
          e->target_fd <= 2u && shell_flow_literal_test_document(from))
        continue;
      if ((open || e->type == SHELL_EDGE_WRITE ||
           e->type == SHELL_EDGE_APPEND) &&
          model->stages[e->from].kind == CONTROL_ASYNC_LAUNCH &&
          e->source_fd <= 2u && shell_flow_literal_test_document(to))
        continue;
    }
    if (e->type == SHELL_EDGE_SUBST && e->dir == SHELL_DIR_FORWARD &&
        !e->flags && process_reader[e->from] == e->to + 1u &&
        e->source_fd == 1u && e->target_fd <= SHELL_DEP_FD_MAX)
      continue; /* Certified numeric process input, not a parent CFG edge. */
    if (e->type == SHELL_EDGE_ARG || control_inherited_io(e, from, to) ||
        control_file_io(e, from, to) ||
        control_retained_binding(g, e, from, to))
      continue;
    bool async_from = model->stages[e->from].kind == CONTROL_ASYNC_LAUNCH;
    bool async_to = model->stages[e->to].kind == CONTROL_ASYNC_LAUNCH;
    control_connector_t connector =
        e->type == SHELL_EDGE_BACKGROUND && async_from
            ? CONTROL_SEQUENCE
            : control_connector(e->type);
    /* The producer's atom flag excludes AND/OR members of one child.
     * Permit guarded entry at a certified if-list boundary, not an
     * unqualified short-circuit link at the same level. */
    if ((async_from || async_to) && !control_entry(to) &&
        (connector == CONTROL_ON_SUCCESS || connector == CONTROL_ON_FAILURE))
      return false;
    uint8_t from_id = e->from;
    if (stage[from_id] == CONTROL_PIPE_MEMBER) {
      if (!shell_dep_pipeline_tail(from->cmd.status_pipeline))
        return false;
      from_id = pipe_head[from_id] - 1u;
    }
    if (connector == CONTROL_HEAD || !stage[from_id] ||
        stage[from_id] != stage[e->to] || parent[from_id] != parent[e->to])
      return false;
    if (stage[e->to] == CONTROL_CASE_EXCLUDED)
      continue;
    /* The dependency graph links consecutive selected arms with SEQ.
     * The case router joins their lists using the body-head markers. */
    if (connector == CONTROL_SEQUENCE &&
        (control_entry(to) & SHELL_DEP_STATUS_CASE_PREVIOUS))
      continue;
    if (incoming[e->to])
      return false;
    incoming[e->to] = 1;
    uint8_t id = (uint8_t)(e->to + 1u);
    switch (control_entry(to)) {
    case SHELL_DEP_IF_LIST_NONE:
      if (model->next[from_id])
        return false;
      model->connector[e->to] = (uint8_t)connector;
      model->next[from_id] = id;
      break;
    case SHELL_DEP_IF_LIST_THEN:
      if (connector != CONTROL_ON_SUCCESS || model->yes[from_id])
        return false;
      model->yes[from_id] = id;
      ++bridges;
      break;
    case SHELL_DEP_IF_LIST_CONDITION:
    case SHELL_DEP_IF_LIST_ELSE:
      if (connector != CONTROL_ON_FAILURE || model->no[from_id])
        return false;
      model->no[from_id] = id;
      ++bridges;
      break;
    default:
      return false;
    }
  }

  /* Internal links never enter a tagged head. Check the disjoint lists once
   * and attach branch bridges to condition tails. This does not depend on
   * publication order (compound nodes are emitted before command nodes). */
  unsigned visited = 0;
  uint8_t case_tail[SHELL_DEP_MAX_NODES] = {0};
  for (uint32_t i = 0; i < g->node_count; ++i) {
    if (g->nodes[i].type == SHELL_NODE_FILE_COMPARISON &&
        ((comparisons[i] & CONTROL_COMPARE_COMPLETE) !=
             CONTROL_COMPARE_COMPLETE ||
         (comparisons[i] &
          (CONTROL_COMPARE_LITERAL_OWNER | CONTROL_COMPARE_UNCERTAIN_SIDE)) ==
             (CONTROL_COMPARE_LITERAL_OWNER | CONTROL_COMPARE_UNCERTAIN_SIDE)))
      return false;
    if (stage[i] != CONTROL_STAGE) {
      if (stage[i] == CONTROL_PIPE_MEMBER) {
        if (parent[i] != parent[pipe_head[i] - 1u])
          return false;
        model->stages[i].kind = CONTROL_NONE;
      }
      if (stage[i] == CONTROL_CASE_EXCLUDED && !parent[i])
        return false;
      continue;
    }
    const shell_dep_node_t *node = &g->nodes[i];
    uint8_t entry = control_entry(node), id = (uint8_t)(i + 1u);
    if (node->type == SHELL_NODE_GROUP &&
        members[i] != node->group.status_stage_count)
      return false;
    if (node->type == SHELL_NODE_CMD &&
        (node->cmd.group_depth != 0) != (parent[i] != 0))
      return false;
    if (!parent[i]) {
      if (entry)
        return false;
      if (incoming[i])
        continue;
      if (model->head)
        return false;
      model->head = id;
      if (!has_groups)
        continue; /* The emitter checks the size of the single root list. */
    } else {
      if (!entry && incoming[i])
        continue;
      uint8_t gidx = parent[i] - 1u;
      uint8_t kind = model->stages[gidx].kind;
      if (kind == CONTROL_ORDERED_CASE) {
        /* A predecessor ID is independent of graph publication order. */
        if (entry & SHELL_DEP_STATUS_CASE_PREVIOUS) {
          uint8_t previous = entry & (SHELL_DEP_STATUS_CASE_PREVIOUS - 1u);
          if (previous >= g->node_count || stage[previous] != CONTROL_STAGE ||
              parent[previous] != parent[i] || incoming[previous] ||
              model->case_next_body[previous])
            return false;
          model->case_next_body[previous] = id;
        } else {
          if (entry || model->body[gidx])
            return false;
          model->body[gidx] = id;
        }
      } else if (kind == CONTROL_CASE) {
        if (entry)
          return false;
        uint8_t previous = case_tail[gidx];
        if (previous)
          model->case_next_body[previous - 1u] = id;
        else
          model->body[gidx] = id;
        case_tail[gidx] = id;
      } else if (kind != CONTROL_IF) {
        if (entry || model->body[gidx])
          return false;
        model->body[gidx] = id;
      } else {
        if (!entry)
          return false;
        if (!incoming[i]) {
          if (entry != SHELL_DEP_IF_LIST_CONDITION || model->body[gidx])
            return false;
          model->body[gidx] = id;
        }
      }
    }
    uint8_t tail;
    do {
      tail = id;
      if (++visited > model->stage_count)
        return false;
      id = model->next[id - 1u];
    } while (id);
    if (entry == SHELL_DEP_IF_LIST_CONDITION) {
      if (!model->yes[tail - 1u])
        return false;
      used_bridges += model->no[tail - 1u] ? 2 : 1;
      model->tail[i] = tail;
    }
  }
  if (used_bridges != bridges || (has_groups && visited != model->stage_count))
    return false;
  if (enclosing_setup) {
    *enclosing_setup = (shell_flow_owner_set_t){0};
    /* Immediate parents came from the validated group census. By owner
     * order a compound precedes every member, so the discarded member
     * counts can carry its transitive setup bit in place. */
    for (uint32_t i = 0; i < g->node_count; ++i) {
      uint8_t outer = parent[i];
      if (outer > i)
        return false;
      members[i] = outer && (members[outer - 1u] ||
                             (model->stages[outer - 1u].flags & CONTROL_SETUP));
      if (members[i] && model->stages[i].kind == CONTROL_ASYNC_LAUNCH)
        shell_flow_owner_insert(enclosing_setup, (uint8_t)i);
    }
  }
  unsigned prefix_stores = 0;
  shell_flow_owner_set_t prefix_owners = {0};
  control_prefix_scalar_index_t stores = {.dep = g};
  uint8_t at = model->head;
  for (; at; at = model->next[at - 1u]) {
    /* The pristine entry prefix stops at the first tested connector.
     * A following literal assignment is still a valid fallible store
     * on that route, not a reason to reject the whole control graph. */
    if (at != model->head && model->connector[at - 1u] != CONTROL_SEQUENCE)
      break;
    control_stage_t *stage = &model->stages[at - 1u];
    if (stage->kind == CONTROL_JOB_CAPTURE && stage->job_capture_document &&
        g->nodes[at - 1u].cmd.status_job_handle_copy &&
        control_entry_scalar_candidate(&g->nodes[at - 1u])) {
      const shell_dep_doc_t *target =
          &g->nodes[stage->job_capture_document - 1u].doc;
      control_scalar_name_t source;
      if (!control_entry_scalar_copy(target, &source))
        break;
      uint32_t earlier = control_prefix_scalar_lookup(&stores, &source);
      if (!earlier)
        break;
      stage->kind = CONTROL_ENTRY_SCALAR_STORE;
      stage->flags = CONTROL_RETURNS_SUCCESS;
      stage->entry_value_document = stores.literal[earlier - 1u];
      ++entry_scalar_stores;
    }
    if (stage->kind != CONTROL_ENTRY_SCALAR_STORE)
      break;
    if (++prefix_stores > entry_scalar_stores || !stage->job_capture_document)
      return false;
    if (!stage->entry_value_document) {
      const shell_dep_doc_t *target =
          &g->nodes[stage->job_capture_document - 1u].doc;
      control_scalar_name_t source;
      if (!control_entry_scalar_copy(target, &source))
        return false;
      uint32_t earlier = control_prefix_scalar_lookup(&stores, &source);
      if (!earlier)
        return false;
      stage->entry_value_document = stores.literal[earlier - 1u];
    }
    shell_flow_owner_insert(&prefix_owners, (uint8_t)(at - 1u));
    control_prefix_scalar_record(&stores, stage->job_capture_document,
                                 stage->entry_value_document);
  }
  if (prefix_stores != entry_scalar_stores) {
    /* Only the uninterrupted pristine prefix has infallible stores.
     * Other exact literal requests reuse the existing fallible scalar
     * save topology. No dynamic copy is promoted to literal here. */
    for (uint32_t j = 0; j < g->node_count; ++j) {
      control_stage_t *stage = &model->stages[j];
      if (stage->kind != CONTROL_ENTRY_SCALAR_STORE ||
          shell_flow_owner_contains(&prefix_owners, (uint8_t)j))
        continue;
      if (!stage->entry_value_document ||
          stage->entry_value_document != stage->job_capture_document)
        return false;
      stage->kind = CONTROL_JOB_CAPTURE;
      stage->flags = CONTROL_RETURNS_SUCCESS | CONTROL_RETURNS_FAILURE;
      ++prefix_stores;
    }
    if (prefix_stores != entry_scalar_stores)
      return false;
  }
  control_fresh_initial_capture_save(g, model);
  return true;
}

typedef struct {
  control_scalar_name_t key;
  uint8_t owner, side;
} control_scalar_guard_request_t;

static int control_guard_request_compare(const void *left, const void *right) {
  const control_scalar_guard_request_t *a = left, *b = right;
  if (a->key.length != b->key.length)
    return a->key.length < b->key.length ? -1 : 1;
  return memcmp(a->key.name, b->key.name, a->key.length);
}

/* Refine raw Boolean invocations from the same reaching values used by
 * effect policy. Compute all masks over the initial conservative graph,
 * then remove only independently excluded raw return edges. One grouped
 * demand query per name; no all-pairs value state. */
enum { CONTROL_GUARDS_CHANGED = 1u, CONTROL_GUARDS_UNRESOLVED = 2u };

static SHELL_NONNULL(1, 2, 3, 4, 5) unsigned control_refine_scalar_returns(
    const shell_dep_graph_t *dep, control_shape_t *shape,
    const shell_flow_graph_t *out, shell_flow_literal_scalar_catalog_t *catalog,
    bool *catalog_ready) {
  control_scalar_guard_request_t requests[2u * SHELL_DEP_MAX_NODES];
  shell_flow_owner_set_t pairs = {0};
  unsigned count = 0;
  for (uint32_t owner = 0; owner < dep->node_count; ++owner) {
    const control_stage_t *stage = &shape->stages[owner];
    if ((stage->kind != CONTROL_RETURN && stage->kind != CONTROL_PREDICATE) ||
        shell_flow_returning_mask(stage->flags) != SHELL_STATUS_EITHER ||
        !control_scalar_guard_stage(dep, shape, owner + 1u))
      continue;
    const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
    shell_dep_scalar_numeric_test_t numeric;
    if (shell_dep_scalar_numeric_test(cmd, &numeric) && numeric.peer) {
      requests[count++] = (control_scalar_guard_request_t){
          {numeric.name, numeric.name_length}, owner, 0u};
      requests[count++] = (control_scalar_guard_request_t){
          {numeric.peer, numeric.peer_length}, owner, 1u};
      shell_flow_owner_insert(&pairs, owner);
      continue;
    }
    shell_dep_scalar_comparison_t pair;
    if (shell_dep_scalar_string_comparison(cmd, &pair) && pair.left &&
        pair.right) {
      requests[count++] = (control_scalar_guard_request_t){
          {pair.left, pair.left_length}, owner, 0u};
      requests[count++] = (control_scalar_guard_request_t){
          {pair.right, pair.right_length}, owner, 1u};
      shell_flow_owner_insert(&pairs, owner);
      continue;
    }
    control_scalar_name_t key;
    if (control_guard_scalar_name(cmd, &key))
      requests[count++] = (control_scalar_guard_request_t){key, owner, 0u};
  }
  if (!count)
    return false;
  if (!*catalog_ready) {
    shell_flow_literal_scalar_catalog_build(dep, out, catalog);
    *catalog_ready = true;
  }
  if (!catalog->materialized)
    return 0u;
  bool any_target = false;
  for (unsigned j = 0; j < count && !any_target; ++j)
    any_target = shell_flow_literal_scalar_catalog_has_target(
        catalog, requests[j].key.name, requests[j].key.length);
  if (!any_target)
    return 0u;
  qsort(requests, count, sizeof *requests, control_guard_request_compare);
  shell_flow_point_set_t reached;
  shell_flow_schedule_t schedule;
  shell_flow_command_index_t commands;
  shell_flow_forward_index(out, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_schedule_build(out, &reached, &schedule);
  shell_flow_command_index_build(out, &reached, &commands);
  uint8_t masks[SHELL_DEP_MAX_NODES] = {0};
  uint8_t pair_values[2][SHELL_DEP_MAX_NODES];
  memset(pair_values, SHELL_FLOW_NO_OWNER, sizeof pair_values);
  uint8_t values[SHELL_DEP_MAX_NODES];
  for (unsigned first = 0, end; first < count; first = end) {
    const control_scalar_name_t key = requests[first].key;
    shell_flow_literal_scalar_origin_with_catalog(
        dep, out, &commands, &schedule, catalog, key.name, key.length, values);
    for (end = first; end < count && !control_guard_request_compare(
                                         &requests[first], &requests[end]);
         ++end) {
      uint8_t owner = requests[end].owner;
      if (shell_flow_owner_contains(&pairs, owner)) {
        pair_values[requests[end].side][owner] = values[owner];
        continue;
      }
      const char *value;
      size_t length;
      if (shell_flow_literal_scalar_catalog_bytes(catalog, values[owner],
                                                  &value, &length))
        masks[owner] = control_bound_scalar_return(
            dep, &dep->nodes[owner].cmd, key.name, key.length, value, length);
    }
  }
  /* Pair operands are gathered at their own query's reaching values.
   * Keep two source IDs per pair, not a row per name. */
  for (uint8_t owner = shell_flow_owner_next(&pairs, 0u);
       owner != SHELL_FLOW_NO_OWNER;
       owner = shell_flow_owner_next(&pairs, owner + 1u)) {
    const char *left, *right;
    size_t left_length, right_length;
    shell_dep_scalar_comparison_t pair;
    const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
    if (!shell_flow_literal_scalar_catalog_bytes(catalog, pair_values[0][owner],
                                                 &left, &left_length) ||
        !shell_flow_literal_scalar_catalog_bytes(catalog, pair_values[1][owner],
                                                 &right, &right_length))
      continue;
    shell_dep_scalar_numeric_test_t numeric;
    if (shell_dep_scalar_numeric_test(cmd, &numeric) && numeric.peer)
      masks[owner] = shell_dep_bound_scalar_numeric_pair_return(
          &numeric, left, left_length, right, right_length);
    else if (shell_dep_scalar_string_comparison(cmd, &pair))
      masks[owner] = control_scalar_pair_return(cmd, &pair, left, left_length,
                                                right, right_length);
  }
  unsigned result = 0u;
  for (unsigned j = 0; j < count; ++j) {
    uint8_t owner = requests[j].owner;
    uint8_t selected = masks[owner];
    if (selected != SHELL_STATUS_SUCCESS && selected != SHELL_STATUS_FAILURE) {
      result |= CONTROL_GUARDS_UNRESOLVED;
      continue;
    }
    control_stage_t *stage = &shape->stages[owner];
    if (shell_flow_returning_mask(stage->flags) == selected)
      continue;
    stage->flags = (uint8_t)(stage->flags & ~(CONTROL_RETURNS_SUCCESS |
                                              CONTROL_RETURNS_FAILURE)) |
                   shell_flow_returning_flags(selected);
    result |= CONTROL_GUARDS_CHANGED;
  }
  return result;
}

typedef struct {
  const shell_dep_scalar_length_test_t *test;
  shell_dep_entry_character_mode_t mode;
} control_positional_length_projection_t;

static bool control_positional_length_pair_path(const char *left, size_t ln,
                                                const char *right, size_t rn,
                                                size_t *value, void *context) {
  const control_positional_length_projection_t *query = context;
  shell_dep_scalar_length_outcomes_t outcomes;
  if (!shell_dep_positional_length_pair_outcomes(query->test, left, ln, right,
                                                 rn, &outcomes))
    return false;
  *value = query->mode == SHELL_DEP_ENTRY_CHARACTERS_C_POSIX ? outcomes.c_posix
           : query->mode == SHELL_DEP_ENTRY_CHARACTERS_UTF8
               ? outcomes.utf8
               : outcomes.c_posix | outcomes.utf8;
  return true;
}

static bool control_positional_length_path(const char *bytes, size_t length,
                                           size_t *value, void *context) {
  const control_positional_length_projection_t *query = context;
  shell_dep_scalar_length_outcomes_t outcomes;
  if (!shell_dep_scalar_length_outcomes(query->test, bytes, length, &outcomes))
    return false;
  *value = query->mode == SHELL_DEP_ENTRY_CHARACTERS_C_POSIX ? outcomes.c_posix
           : query->mode == SHELL_DEP_ENTRY_CHARACTERS_UTF8
               ? outcomes.utf8
               : outcomes.c_posix | outcomes.utf8;
  return true;
}

typedef struct {
  const char *literal;
  size_t length;
  bool equal_on_success;
} control_positional_string_projection_t;

static bool control_positional_string_path(const char *bytes, size_t length,
                                           size_t *value, void *context) {
  const control_positional_string_projection_t *query = context;
  bool equal = length == query->length &&
               (!length || !memcmp(bytes, query->literal, length));
  *value = equal == query->equal_on_success ? SHELL_STATUS_SUCCESS
                                            : SHELL_STATUS_FAILURE;
  return true;
}

static bool control_positional_equal_pair(const char *left, size_t ln,
                                          const char *right, size_t rn,
                                          size_t *value, void *context) {
  (void)context;
  *value = ln == rn && (!ln || !memcmp(left, right, ln));
  return true;
}

static bool control_positional_numeric_pair_path(const char *left, size_t ln,
                                                 const char *right, size_t rn,
                                                 size_t *value, void *context) {
  const shell_dep_scalar_numeric_test_t *test = context;
  uint8_t selected =
      shell_dep_bound_positional_numeric_pair_return(test, left, ln, right, rn);
  if (selected != SHELL_STATUS_SUCCESS && selected != SHELL_STATUS_FAILURE)
    return false;
  *value = selected;
  return true;
}

static bool control_positional_numeric_path(const char *bytes, size_t length,
                                            size_t *value, void *context) {
  uint8_t selected =
      shell_dep_bound_scalar_numeric_return(context, bytes, length);
  if (selected != SHELL_STATUS_SUCCESS && selected != SHELL_STATUS_FAILURE)
    return false;
  *value = selected;
  return true;
}

typedef struct {
  const shell_dep_scalar_numeric_test_t *test;
  const char *named;
  size_t length;
} control_positional_mixed_numeric_t;

static bool control_positional_mixed_numeric_path(const char *bytes,
                                                  size_t length, size_t *value,
                                                  void *context) {
  const control_positional_mixed_numeric_t *query = context;
  uint8_t selected =
      query->test->scalar_on_left
          ? shell_dep_bound_positional_numeric_pair_return(
                query->test, bytes, length, query->named, query->length)
          : shell_dep_bound_positional_numeric_pair_return(
                query->test, query->named, query->length, bytes, length);
  if (selected != SHELL_STATUS_SUCCESS && selected != SHELL_STATUS_FAILURE)
    return false;
  *value = selected;
  return true;
}

typedef struct {
  const shell_dep_graph_t *dep;
  const shell_flow_graph_t *flow;
  const shell_flow_schedule_t *schedule;
  const shell_flow_command_index_t *commands;
  shell_flow_literal_scalar_catalog_t *catalog;
  bool *catalog_ready;
  bool failed;
  shell_reached_positional_arguments_t view;
} control_positional_binding_query_t;

/* Borrow the same canonical named catalogue already used by the guard
 * refinement round. Only the original reached replacement owner is queried;
 * ordinary later assignments cannot stand in for its earlier source bytes. */
static shell_word_scalar_binding_t control_positional_named_lookup(
    uint8_t owner, const char *name, size_t width, const char **value,
    size_t *length, uint32_t *remaining, bool *limited, void *context) {
  control_positional_binding_query_t *query = context;
  if (query->failed) {
    *limited = true;
    return SHELL_WORD_SCALAR_UNKNOWN;
  }
  if (!*query->catalog_ready) {
    *query->catalog_ready = true;
    if (!shell_flow_literal_scalar_catalog_build_limited(
            query->dep, query->flow, query->catalog, remaining)) {
      shell_flow_literal_scalar_catalog_destroy(query->catalog);
      *query->catalog_ready = false;
      query->failed = true;
      *limited = true;
      return SHELL_WORD_SCALAR_UNKNOWN;
    }
  }
  query->view.literal_catalog = query->catalog;
  return shell_reached_named_binding(query->dep, query->flow, query->commands,
                                     query->schedule, &query->view, name, width,
                                     owner, value, length, remaining, limited);
}

/* Positional count guards query only the selected reached fields. Byte
 * and character bounds stay distinct; a missing or opaque input cannot
 * remove a possible raw return. The original emitter still owns inversion. */
static SHELL_NONNULL(1, 2, 3, 4, 5) unsigned control_refine_positional_returns(
    const shell_dep_graph_t *dep, control_shape_t *shape,
    const shell_flow_graph_t *flow,
    shell_flow_literal_scalar_catalog_t *catalog, bool *catalog_ready) {
  shell_flow_owner_set_t guards = {0};
  for (uint8_t owner = 0; owner < dep->node_count; ++owner) {
    const control_stage_t *stage = &shape->stages[owner];
    shell_dep_scalar_length_test_t test;
    unsigned index, positional_indices[2];
    bool set_on_success;
    shell_dep_positional_string_test_t string;
    shell_dep_mixed_scalar_pair_t mixed;
    shell_dep_scalar_numeric_test_t numeric;
    if ((stage->kind == CONTROL_PREDICATE || stage->kind == CONTROL_RETURN) &&
        shell_flow_returning_mask(stage->flags) == SHELL_STATUS_EITHER &&
        control_scalar_guard_stage(dep, shape, owner + 1u) &&
        (shell_dep_positional_length_test(&dep->nodes[owner].cmd, &test,
                                          &index) ||
         shell_dep_positional_presence_test(&dep->nodes[owner].cmd, &index,
                                            &set_on_success) ||
         shell_dep_positional_string_test(&dep->nodes[owner].cmd, &string) ||
         shell_dep_mixed_scalar_string_pair(&dep->nodes[owner].cmd, &mixed) ||
         shell_dep_mixed_scalar_numeric_pair(&dep->nodes[owner].cmd, &numeric,
                                             &index) ||
         shell_dep_positional_string_pair(
             &dep->nodes[owner].cmd, positional_indices, &set_on_success) ||
         shell_dep_positional_numeric_test(&dep->nodes[owner].cmd, &numeric,
                                           &index) ||
         shell_dep_positional_length_pair(&dep->nodes[owner].cmd, &test,
                                          positional_indices) ||
         shell_dep_positional_numeric_pair(&dep->nodes[owner].cmd, &numeric,
                                           positional_indices)))
      shell_flow_owner_insert(&guards, owner);
  }
  if (shell_flow_owner_next(&guards, 0u) == SHELL_FLOW_NO_OWNER)
    return 0u;
  shell_flow_point_set_t reached;
  shell_flow_schedule_t schedule;
  shell_flow_positional_frame_t frames[SHELL_DEP_MAX_NODES];
  uint32_t remaining = UINT32_C(1) << 20;
  shell_flow_forward_index(flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_schedule_build(flow, &reached, &schedule);
  shell_flow_command_index_t commands;
  shell_flow_command_index_build(flow, &reached, &commands);
  control_positional_binding_query_t bindings = {.dep = dep,
                                                 .flow = flow,
                                                 .schedule = &schedule,
                                                 .commands = &commands,
                                                 .catalog = catalog,
                                                 .catalog_ready =
                                                     catalog_ready};
  /* Build the same demand-owned actual frame used by command/effect policy;
   * the catalog itself still uses the unbound census, avoiding recursion. */
  if (!shell_reached_positional_frames_bound_limited(
          dep, flow, &schedule, frames, &remaining,
          control_positional_named_lookup, &bindings)) {
    bindings.view.literal_catalog = NULL;
    shell_reached_positional_destroy(&bindings.view);
    return CONTROL_GUARDS_UNRESOLVED;
  }
  unsigned result = 0u;
  for (uint8_t owner = shell_flow_owner_next(&guards, 0u);
       owner != SHELL_FLOW_NO_OWNER;
       owner = shell_flow_owner_next(&guards, owner + 1u)) {
    shell_dep_scalar_length_test_t test;
    unsigned index;
    bool set_on_success;
    if (shell_dep_positional_presence_test(&dep->nodes[owner].cmd, &index,
                                           &set_on_success)) {
      unsigned lo = shell_flow_positional_minimum(frames[owner]);
      unsigned hi = shell_flow_positional_maximum(frames[owner]);
      bool present = index <= lo;
      bool absent = hi != UINT8_MAX && index > hi;
      if (!present && !absent) {
        result |= CONTROL_GUARDS_UNRESOLVED;
        continue;
      }
      uint8_t selected = present == set_on_success ? SHELL_STATUS_SUCCESS
                                                   : SHELL_STATUS_FAILURE;
      control_stage_t *stage = &shape->stages[owner];
      stage->flags = (uint8_t)(stage->flags & ~(CONTROL_RETURNS_SUCCESS |
                                                CONTROL_RETURNS_FAILURE)) |
                     shell_flow_returning_flags(selected);
      result |= CONTROL_GUARDS_CHANGED;
      continue;
    }
    shell_dep_mixed_scalar_pair_t mixed;
    if (shell_dep_mixed_scalar_string_pair(&dep->nodes[owner].cmd, &mixed)) {
      const char *named;
      size_t length, verdict;
      bool limited = false, known;
      char snapshot[8192];
      if (control_positional_named_lookup(owner, mixed.name, mixed.name_length,
                                          &named, &length, &remaining, &limited,
                                          &bindings) != SHELL_WORD_SCALAR_SET ||
          limited || length > sizeof snapshot) {
        result |= CONTROL_GUARDS_UNRESOLVED;
        continue;
      }
      if (length)
        memcpy(snapshot, named, length);
      if (!shell_reached_positional_field_project_limited(
              dep, flow, &schedule, frames, owner, mixed.index, &verdict,
              &known, &remaining, control_positional_string_path,
              &(control_positional_string_projection_t){snapshot, length,
                                                        mixed.equal_on_success},
              control_positional_named_lookup, &bindings) ||
          !known) {
        result |= CONTROL_GUARDS_UNRESOLVED;
        continue;
      }
      control_stage_t *stage = &shape->stages[owner];
      stage->flags = (uint8_t)(stage->flags & ~(CONTROL_RETURNS_SUCCESS |
                                                CONTROL_RETURNS_FAILURE)) |
                     shell_flow_returning_flags((uint8_t)verdict);
      result |= CONTROL_GUARDS_CHANGED;
      continue;
    }
    shell_dep_scalar_numeric_test_t mixed_numeric;
    if (shell_dep_mixed_scalar_numeric_pair(&dep->nodes[owner].cmd,
                                            &mixed_numeric, &index)) {
      const char *named;
      size_t length, verdict;
      bool limited = false, known;
      char snapshot[8192];
      if (control_positional_named_lookup(owner, mixed_numeric.name,
                                          mixed_numeric.name_length, &named,
                                          &length, &remaining, &limited,
                                          &bindings) != SHELL_WORD_SCALAR_SET ||
          limited || length > sizeof snapshot) {
        result |= CONTROL_GUARDS_UNRESOLVED;
        continue;
      }
      if (length)
        memcpy(snapshot, named, length);
      if (!shell_reached_positional_field_project_limited(
              dep, flow, &schedule, frames, owner, index, &verdict, &known,
              &remaining, control_positional_mixed_numeric_path,
              &(control_positional_mixed_numeric_t){&mixed_numeric, snapshot,
                                                    length},
              control_positional_named_lookup, &bindings) ||
          !known) {
        result |= CONTROL_GUARDS_UNRESOLVED;
        continue;
      }
      control_stage_t *stage = &shape->stages[owner];
      stage->flags = (uint8_t)(stage->flags & ~(CONTROL_RETURNS_SUCCESS |
                                                CONTROL_RETURNS_FAILURE)) |
                     shell_flow_returning_flags((uint8_t)verdict);
      result |= CONTROL_GUARDS_CHANGED;
      continue;
    }
    unsigned positional_indices[2];
    if (shell_dep_positional_length_pair(&dep->nodes[owner].cmd, &test,
                                         positional_indices)) {
      size_t verdict;
      bool known;
      control_positional_length_projection_t projection = {
          &test, dep->entry_character_mode};
      if (!shell_reached_positional_pair_project_limited(
              dep, flow, &schedule, frames, owner, positional_indices[0],
              positional_indices[1], &verdict, &known, &remaining,
              control_positional_length_pair_path, &projection,
              control_positional_named_lookup, &bindings) ||
          !known ||
          (verdict != SHELL_STATUS_SUCCESS &&
           verdict != SHELL_STATUS_FAILURE)) {
        result |= CONTROL_GUARDS_UNRESOLVED;
        continue;
      }
      control_stage_t *stage = &shape->stages[owner];
      stage->flags = (uint8_t)(stage->flags & ~(CONTROL_RETURNS_SUCCESS |
                                                CONTROL_RETURNS_FAILURE)) |
                     shell_flow_returning_flags((uint8_t)verdict);
      result |= CONTROL_GUARDS_CHANGED;
      continue;
    }
    shell_dep_scalar_numeric_test_t pair_numeric;
    if (shell_dep_positional_numeric_pair(&dep->nodes[owner].cmd, &pair_numeric,
                                          positional_indices)) {
      char left[8192], right[8192];
      size_t ln, rn;
      bool known;
      if (!shell_reached_positional_field_with_bindings_limited(
              dep, flow, &schedule, frames, owner, positional_indices[0], left,
              sizeof left, &ln, &known, &remaining,
              control_positional_named_lookup, &bindings) ||
          !known ||
          !shell_reached_positional_field_with_bindings_limited(
              dep, flow, &schedule, frames, owner, positional_indices[1], right,
              sizeof right, &rn, &known, &remaining,
              control_positional_named_lookup, &bindings) ||
          !known) {
        size_t verdict;
        if (!shell_reached_positional_pair_project_limited(
                dep, flow, &schedule, frames, owner, positional_indices[0],
                positional_indices[1], &verdict, &known, &remaining,
                control_positional_numeric_pair_path, &pair_numeric,
                control_positional_named_lookup, &bindings) ||
            !known) {
          result |= CONTROL_GUARDS_UNRESOLVED;
          continue;
        }
        uint8_t selected = (uint8_t)verdict;
        control_stage_t *stage = &shape->stages[owner];
        stage->flags = (uint8_t)(stage->flags & ~(CONTROL_RETURNS_SUCCESS |
                                                  CONTROL_RETURNS_FAILURE)) |
                       shell_flow_returning_flags(selected);
        result |= CONTROL_GUARDS_CHANGED;
        continue;
      }
      uint8_t selected = shell_dep_bound_positional_numeric_pair_return(
          &pair_numeric, left, ln, right, rn);
      if (selected != SHELL_STATUS_SUCCESS &&
          selected != SHELL_STATUS_FAILURE) {
        result |= CONTROL_GUARDS_UNRESOLVED;
        continue;
      }
      control_stage_t *stage = &shape->stages[owner];
      stage->flags = (uint8_t)(stage->flags & ~(CONTROL_RETURNS_SUCCESS |
                                                CONTROL_RETURNS_FAILURE)) |
                     shell_flow_returning_flags(selected);
      result |= CONTROL_GUARDS_CHANGED;
      continue;
    }
    unsigned indices[2];
    bool equal_on_success;
    if (shell_dep_positional_string_pair(&dep->nodes[owner].cmd, indices,
                                         &equal_on_success)) {
      bool equal;
      if (indices[0] == indices[1] &&
          indices[0] <= shell_flow_positional_minimum(frames[owner])) {
        /* Two reads of the same selected actual field have one identity,
         * even when its byte value is not available. */
        equal = true;
      } else {
        char left[8192], right[8192];
        size_t ln, rn;
        bool known;
        if (!shell_reached_positional_field_with_bindings_limited(
                dep, flow, &schedule, frames, owner, indices[0], left,
                sizeof left, &ln, &known, &remaining,
                control_positional_named_lookup, &bindings) ||
            !known ||
            !shell_reached_positional_field_with_bindings_limited(
                dep, flow, &schedule, frames, owner, indices[1], right,
                sizeof right, &rn, &known, &remaining,
                control_positional_named_lookup, &bindings) ||
            !known) {
          size_t relation;
          bool agreed;
          if (!shell_reached_positional_pair_project_limited(
                  dep, flow, &schedule, frames, owner, indices[0], indices[1],
                  &relation, &agreed, &remaining, control_positional_equal_pair,
                  NULL, control_positional_named_lookup, &bindings) ||
              !agreed) {
            result |= CONTROL_GUARDS_UNRESOLVED;
            continue;
          }
          equal = relation != 0u;
        } else
          equal = ln == rn && !memcmp(left, right, ln);
      }
      uint8_t selected = equal == equal_on_success ? SHELL_STATUS_SUCCESS
                                                   : SHELL_STATUS_FAILURE;
      control_stage_t *stage = &shape->stages[owner];
      stage->flags = (uint8_t)(stage->flags & ~(CONTROL_RETURNS_SUCCESS |
                                                CONTROL_RETURNS_FAILURE)) |
                     shell_flow_returning_flags(selected);
      result |= CONTROL_GUARDS_CHANGED;
      continue;
    }
    shell_dep_scalar_numeric_test_t numeric;
    if (shell_dep_positional_numeric_test(&dep->nodes[owner].cmd, &numeric,
                                          &index)) {
      size_t verdict;
      bool known;
      if (!shell_reached_positional_field_project_limited(
              dep, flow, &schedule, frames, owner, index, &verdict, &known,
              &remaining, control_positional_numeric_path, &numeric,
              control_positional_named_lookup, &bindings) ||
          !known) {
        result |= CONTROL_GUARDS_UNRESOLVED;
        continue;
      }
      control_stage_t *stage = &shape->stages[owner];
      stage->flags = (uint8_t)(stage->flags & ~(CONTROL_RETURNS_SUCCESS |
                                                CONTROL_RETURNS_FAILURE)) |
                     shell_flow_returning_flags((uint8_t)verdict);
      result |= CONTROL_GUARDS_CHANGED;
      continue;
    }
    shell_dep_positional_string_test_t string;
    if (shell_dep_positional_string_test(&dep->nodes[owner].cmd, &string)) {
      char literal[8192];
      size_t literal_length = 0u, verdict;
      bool known;
      if ((string.literal_length &&
           !shell_word_write_static_argument(
               string.literal, string.literal_length, literal, sizeof literal,
               &literal_length)) ||
          string.index > frames[owner].count ||
          !shell_reached_positional_field_project_limited(
              dep, flow, &schedule, frames, owner, string.index, &verdict,
              &known, &remaining, control_positional_string_path,
              &(control_positional_string_projection_t){
                  literal, literal_length, string.equal_on_success},
              control_positional_named_lookup, &bindings) ||
          !known) {
        result |= CONTROL_GUARDS_UNRESOLVED;
        continue;
      }
      control_stage_t *stage = &shape->stages[owner];
      stage->flags = (uint8_t)(stage->flags & ~(CONTROL_RETURNS_SUCCESS |
                                                CONTROL_RETURNS_FAILURE)) |
                     shell_flow_returning_flags((uint8_t)verdict);
      result |= CONTROL_GUARDS_CHANGED;
      continue;
    }
    if (shell_dep_positional_length_test(&dep->nodes[owner].cmd, &test,
                                         &index) &&
        !index) {
      unsigned lo = shell_flow_positional_minimum(frames[owner]);
      unsigned hi = shell_flow_positional_maximum(frames[owner]);
      uint8_t selected = shell_dep_scalar_length_range_return(
          &test, lo, hi == UINT8_MAX ? UINT64_MAX : hi);
      if (selected != SHELL_STATUS_SUCCESS &&
          selected != SHELL_STATUS_FAILURE) {
        result |= CONTROL_GUARDS_UNRESOLVED;
        continue;
      }
      control_stage_t *stage = &shape->stages[owner];
      stage->flags = (uint8_t)(stage->flags & ~(CONTROL_RETURNS_SUCCESS |
                                                CONTROL_RETURNS_FAILURE)) |
                     shell_flow_returning_flags(selected);
      result |= CONTROL_GUARDS_CHANGED;
      continue;
    }
    char bytes[8192];
    size_t written;
    bool known;
    shell_dep_scalar_length_outcomes_t outcomes;
    if (!shell_dep_positional_length_test(&dep->nodes[owner].cmd, &test,
                                          &index) ||
        !shell_reached_positional_field_with_bindings_limited(
            dep, flow, &schedule, frames, owner, index, bytes, sizeof bytes,
            &written, &known, &remaining, control_positional_named_lookup,
            &bindings)) {
      result |= CONTROL_GUARDS_UNRESOLVED;
      continue;
    }
    uint8_t selected = SHELL_STATUS_EITHER;
    if (known &&
        shell_dep_scalar_length_outcomes(&test, bytes, written, &outcomes)) {
      selected = dep->entry_character_mode == SHELL_DEP_ENTRY_CHARACTERS_C_POSIX
                     ? outcomes.c_posix
                 : dep->entry_character_mode == SHELL_DEP_ENTRY_CHARACTERS_UTF8
                     ? outcomes.utf8
                     : outcomes.c_posix | outcomes.utf8;
    } else if (dep->entry_character_mode ==
               SHELL_DEP_ENTRY_CHARACTERS_C_POSIX) {
      /* A shared byte count is a character count only in the attested C
       * mode. Do not recover synthetic bytes or assume UTF-8 agreement. */
      if (shell_reached_positional_field_extent_limited(
              dep, flow, &schedule, frames, owner, index, &written, &known,
              &remaining, NULL, NULL) &&
          known)
        selected = shell_dep_scalar_length_count_return(&test, written);
    }
    if (selected == SHELL_STATUS_EITHER) {
      control_positional_length_projection_t query = {
          &test, dep->entry_character_mode};
      size_t verdict;
      if (shell_reached_positional_field_project_limited(
              dep, flow, &schedule, frames, owner, index, &verdict, &known,
              &remaining, control_positional_length_path, &query,
              control_positional_named_lookup, &bindings) &&
          known)
        selected = (uint8_t)verdict;
    }
    if (selected != SHELL_STATUS_SUCCESS && selected != SHELL_STATUS_FAILURE) {
      result |= CONTROL_GUARDS_UNRESOLVED;
      continue;
    }
    control_stage_t *stage = &shape->stages[owner];
    stage->flags = (uint8_t)(stage->flags & ~(CONTROL_RETURNS_SUCCESS |
                                              CONTROL_RETURNS_FAILURE)) |
                   shell_flow_returning_flags(selected);
    result |= CONTROL_GUARDS_CHANGED;
  }
  /* The borrowed catalogue remains owned by the refinement round. */
  bindings.view.literal_catalog = NULL;
  shell_reached_positional_destroy(&bindings.view);
  return result;
}

/* The provisional conservative graph supplies exact reaching witnesses.
 * If any return changes, the original emitter owns phases, inversion,
 * setup failure and tested-context semantics in the final graph. */
static SHELL_NONNULL(1, 2, 3) bool control_emit_scalar_refined(
    const shell_dep_graph_t *dep, control_shape_t *shape,
    shell_flow_graph_t *out, bool fixed_errexit) {
  shell_flow_literal_scalar_catalog_t catalog;
  bool catalog_ready = false;
  /* Each subsequent round must eliminate at least one unresolved return.
   * Keep a logarithmic round budget; unresolved paths remain conservative.
   * The catalogue is keyed by source owner, so surviving exact values keep
   * their canonical IDs as the emitter removes unreachable alternatives. */
  unsigned budget = 1u;
  for (unsigned n = dep->node_count; n > 1u; n >>= 1u)
    ++budget;
  for (;;) {
    bool emitted = fixed_errexit
                       ? shell_flow_program_emit_fixed_errexit(shape, out)
                       : shell_flow_program_emit(shape, out);
    if (!emitted || !budget) {
      if (catalog_ready)
        shell_flow_literal_scalar_catalog_destroy(&catalog);
      return emitted;
    }
    unsigned refined = control_refine_scalar_returns(dep, shape, out, &catalog,
                                                     &catalog_ready);
    refined |= control_refine_positional_returns(dep, shape, out, &catalog,
                                                 &catalog_ready);
    if (!(refined & CONTROL_GUARDS_CHANGED)) {
      if (catalog_ready)
        shell_flow_literal_scalar_catalog_destroy(&catalog);
      return true;
    }
    if (!(refined & CONTROL_GUARDS_UNRESOLVED))
      budget = 0u; /* Materialize final masks without an unnecessary query. */
    else
      --budget;
  }
}

static SHELL_NONNULL(1, 2) bool build_continuation_graph(
    const shell_dep_graph_t *graph, shell_flow_graph_t *out, bool parent_only,
    bool allow_launch_cohorts, shell_flow_owner_set_t *enclosing_setup) {
  control_shape_t shape = {0};
  out->point_count = 0;
  if (!shell_flow_program_from_depgraph(graph, &shape, parent_only,
                                        allow_launch_cohorts, enclosing_setup,
                                        NULL))
    return false;
  return control_emit_scalar_refined(graph, &shape, out,
                                     graph->entry_fixed_errexit);
}

bool shell_flow_graph_build(const shell_dep_graph_t *graph,
                            shell_flow_graph_t *out) {
  return build_continuation_graph(graph, out, false, false, NULL);
}

bool shell_flow_fixed_errexit_graph_build(const shell_dep_graph_t *graph,
                                          shell_flow_graph_t *out) {
  control_shape_t shape = {0};
  out->point_count = 0;
  return shell_flow_program_from_depgraph(graph, &shape, false, false, NULL,
                                          NULL) &&
         control_emit_scalar_refined(graph, &shape, out, true);
}

bool shell_flow_capture_entry_graph_build(
    const shell_dep_graph_t *graph,
    const shell_dep_capture_assignment_index_t *captures,
    const shell_flow_owner_set_t *successful, shell_flow_graph_t *out) {
  control_shape_t shape = {0};
  out->point_count = 0;
  if (graph->entry_fixed_errexit ||
      !shell_flow_program_from_depgraph(graph, &shape, false, false, NULL,
                                        captures))
    return false;
  uint8_t head = shape.head;
  if (successful && head &&
      shape.stages[head - 1u].kind == CONTROL_CAPTURE_ASSIGNMENT &&
      shell_flow_owner_contains(successful, head - 1u)) {
    /* Only the first root capture starts in the pristine parent state,
     * so its ordinary destination is not subject to earlier setup,
     * declaration or other current-shell assignability changes. */
    shape.stages[head - 1u].flags &= (uint8_t)~CONTROL_RETURNS_FAILURE;
  }
  return control_emit_scalar_refined(graph, &shape, out, false);
}

bool shell_flow_capture_graph_build(
    const shell_dep_graph_t *graph,
    const shell_dep_capture_assignment_index_t *captures,
    shell_flow_graph_t *out) {
  return shell_flow_capture_entry_graph_build(graph, captures, NULL, out);
}

bool shell_flow_launch_environment_graph_build(const shell_dep_graph_t *graph,
                                               shell_flow_graph_t *out) {
  return build_continuation_graph(graph, out, false, true, NULL);
}

bool shell_flow_parent_graph_build(const shell_dep_graph_t *graph,
                                   shell_flow_graph_t *out) {
  return build_continuation_graph(graph, out, true, true, NULL);
}

bool shell_flow_parent_graph_build_scoped(
    const shell_dep_graph_t *graph, shell_flow_graph_t *out,
    shell_flow_owner_set_t *enclosing_setup) {
  return build_continuation_graph(graph, out, true, true, enclosing_setup);
}
