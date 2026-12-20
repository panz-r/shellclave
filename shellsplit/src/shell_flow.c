#include "shell_flow.h"

/* IDs are biased by one so zero means no stage. A group is one root-list
 * stage; its status lists are not successive commands in that list. */
_Static_assert(SHELL_DEP_MAX_NODES < UINT8_MAX, "control shape node IDs");
typedef struct {
  uint8_t head;
  uint8_t next[SHELL_DEP_MAX_NODES];
  uint8_t connector[SHELL_DEP_MAX_NODES];
  uint8_t condition[SHELL_DEP_MAX_NODES];
  uint8_t yes[SHELL_DEP_MAX_NODES], no[SHELL_DEP_MAX_NODES];
} control_shape_t;

static SHELL_NONNULL(1) bool control_direct(const shell_dep_node_t *node) {
  return node->type == SHELL_NODE_CMD &&
         node->cmd.kind == SHELL_COMMAND_SIMPLE && node->cmd.token_count &&
         node->cmd.effective_command_known &&
         node->cmd.effective_command_wrapper == SHELL_DEP_COMMAND_DIRECT &&
         !node->cmd.backgrounded &&
         node->cmd.pipeline_time_mode == SHELL_PIPE_TIME_NONE &&
         (!node->cmd.has_redirections || node->cmd.status_file_redirections) &&
         !node->execution_ordinal;
}

static SHELL_NONNULL(1, 2,
                     3) bool control_inherited_io(const shell_dep_edge_t *edge,
                                                  const shell_dep_node_t *from,
                                                  const shell_dep_node_t *to) {
  return (edge->type == SHELL_EDGE_READ && from->type == SHELL_NODE_FD &&
          (to->type == SHELL_NODE_CMD || to->type == SHELL_NODE_GROUP) &&
          from->fd.number == 0 && edge->target_fd == 0) ||
         (edge->type == SHELL_EDGE_WRITE && to->type == SHELL_NODE_FD &&
          (from->type == SHELL_NODE_CMD || from->type == SHELL_NODE_GROUP) &&
          to->fd.number > 0 && edge->source_fd == to->fd.number);
}

/* Only the producer can certify the raw setup: a FILE route alone
 * cannot distinguish a direct open from a subsequent descriptor copy. */
static SHELL_NONNULL(1, 2, 3) bool control_file_io(const shell_dep_edge_t *edge,
                                                   const shell_dep_node_t *from,
                                                   const shell_dep_node_t *to) {
  if (edge->dir != SHELL_DIR_FORWARD)
    return false;
  bool setup = edge->type == SHELL_EDGE_FD_OPEN;
  if (setup && (edge->flags & SHELL_DEP_EDGE_FLAG_FD_OPEN_DUP))
    return false;
  if ((setup || edge->type == SHELL_EDGE_READ) &&
      from->type == SHELL_NODE_DOC && from->doc.kind == SHELL_DOC_FILE &&
      to->type == SHELL_NODE_CMD && to->cmd.status_file_redirections &&
      edge->target_fd == 0)
    return true;
  return (setup || edge->type == SHELL_EDGE_WRITE ||
          edge->type == SHELL_EDGE_APPEND) &&
         from->type == SHELL_NODE_CMD && from->cmd.status_file_redirections &&
         to->type == SHELL_NODE_DOC && to->doc.kind == SHELL_DOC_FILE &&
         (edge->source_fd == 1 || edge->source_fd == 2);
}

static SHELL_NONNULL(1, 2) bool control_shape_build(const shell_dep_graph_t *g,
                                                    control_shape_t *model) {
  if (g->sair_source || g->status != SHELL_DEP_STATUS_OK)
    return false;
  for (uint32_t i = 0; i < g->node_count; ++i) {
    const shell_dep_node_t *node = &g->nodes[i];
    if ((node->type == SHELL_NODE_DOC && node->doc.kind == SHELL_DOC_FILE) ||
        (node->type == SHELL_NODE_FD && node->fd.number <= 2u) ||
        (node->type == SHELL_NODE_GROUP && node->group.if_status_lists &&
         !node->execution_ordinal) ||
        control_direct(node))
      continue;
    return false;
  }

  uint8_t parent[SHELL_DEP_MAX_NODES] = {0};
  for (uint32_t i = 0; i < g->edge_count; ++i) {
    const shell_dep_edge_t *e = &g->edges[i];
    if (e->type != SHELL_EDGE_GROUP)
      continue;
    if (g->nodes[e->from].type != SHELL_NODE_GROUP ||
        g->nodes[e->to].type != SHELL_NODE_CMD || parent[e->to])
      return false;
    parent[e->to] = (uint8_t)(e->from + 1);
  }

  /* Boundary tags identify where ordinary short-circuit lists end and
   * the conditional selects another list. All IDs here are one-based. */
  uint8_t prior[SHELL_DEP_MAX_NODES] = {0};
  uint8_t bridge_from[SHELL_DEP_MAX_NODES] = {0};
  uint8_t bridge_kind[SHELL_DEP_MAX_NODES] = {0};
  uint8_t bridge_seen[SHELL_DEP_MAX_NODES] = {0};
  uint8_t last[SHELL_DEP_MAX_NODES] = {0};
  uint8_t current_condition[SHELL_DEP_MAX_NODES] = {0};
  uint8_t condition_tail[SHELL_DEP_MAX_NODES] = {0};
  uint8_t current_section[SHELL_DEP_MAX_NODES] = {0};
  for (uint32_t i = 0; i < g->node_count; ++i) {
    const shell_dep_node_t *node = &g->nodes[i];
    if (node->type != SHELL_NODE_CMD)
      continue;
    uint8_t entry = node->cmd.if_status_entry;
    if (node->cmd.group_depth != (parent[i] != 0))
      return false;
    if (!parent[i]) {
      if (entry)
        return false;
      continue;
    }
    uint32_t group = parent[i] - 1u;
    uint8_t id = (uint8_t)(i + 1);
    uint8_t current = current_section[group];
    uint8_t condition = current_condition[group];
    switch (entry) {
    case SHELL_DEP_IF_LIST_NONE:
      if (!current)
        return false;
      prior[i] = last[group];
      break;
    case SHELL_DEP_IF_LIST_CONDITION:
      if (!condition)
        model->condition[group] = id;
      else {
        if (current != SHELL_DEP_IF_LIST_THEN)
          return false;
        model->no[condition - 1u] = id;
        bridge_from[i] = condition_tail[group];
        bridge_kind[i] = SHELL_EDGE_OR;
      }
      current_condition[group] = id;
      break;
    case SHELL_DEP_IF_LIST_THEN:
      if (current != SHELL_DEP_IF_LIST_CONDITION)
        return false;
      model->yes[condition - 1u] = id;
      condition_tail[group] = last[group];
      bridge_from[i] = last[group];
      bridge_kind[i] = SHELL_EDGE_AND;
      break;
    case SHELL_DEP_IF_LIST_ELSE:
      if (current != SHELL_DEP_IF_LIST_THEN)
        return false;
      model->no[condition - 1u] = id;
      bridge_from[i] = condition_tail[group];
      bridge_kind[i] = SHELL_EDGE_OR;
      break;
    default:
      return false;
    }
    if (entry)
      current_section[group] = entry;
    last[group] = id;
  }

  for (uint32_t i = 0; i < g->edge_count; ++i) {
    const shell_dep_edge_t *e = &g->edges[i];
    const shell_dep_node_t *from = &g->nodes[e->from];
    const shell_dep_node_t *to = &g->nodes[e->to];
    if (e->type == SHELL_EDGE_ARG || e->type == SHELL_EDGE_GROUP ||
        control_inherited_io(e, from, to) || control_file_io(e, from, to))
      continue;
    if ((e->type != SHELL_EDGE_SEQ && e->type != SHELL_EDGE_AND &&
         e->type != SHELL_EDGE_OR) ||
        (from->type != SHELL_NODE_CMD && from->type != SHELL_NODE_GROUP) ||
        (to->type != SHELL_NODE_CMD && to->type != SHELL_NODE_GROUP) ||
        parent[e->from] != parent[e->to])
      return false;
    if (parent[e->from]) {
      if (bridge_kind[e->to]) {
        if (bridge_from[e->to] != e->from + 1u ||
            bridge_kind[e->to] != e->type || bridge_seen[e->to])
          return false;
        bridge_seen[e->to] = true;
        continue;
      }
      if (prior[e->to] != e->from + 1u)
        return false;
    }
    if (model->connector[e->to] || model->next[e->from])
      return false;
    model->connector[e->to] = (uint8_t)e->type;
    model->next[e->from] = (uint8_t)(e->to + 1);
  }

  uint32_t roots = 0;
  for (uint32_t i = 0; i < g->node_count; ++i) {
    const shell_dep_node_t *node = &g->nodes[i];
    if (node->type == SHELL_NODE_GROUP) {
      if (!model->condition[i] ||
          (current_section[i] != SHELL_DEP_IF_LIST_THEN &&
           current_section[i] != SHELL_DEP_IF_LIST_ELSE))
        return false;
    } else if (node->type != SHELL_NODE_CMD)
      continue;
    if (parent[i]) {
      if ((prior[i] && !model->connector[i]) ||
          (bridge_kind[i] && !bridge_seen[i]))
        return false;
      continue;
    }
    ++roots;
    if (!model->connector[i]) {
      if (model->head)
        return false;
      model->head = (uint8_t)(i + 1);
    }
  }
  uint32_t seen = 0;
  for (uint8_t id = model->head; id; id = model->next[id - 1u])
    if (++seen > roots)
      return false;
  return seen == roots;
}

enum {
  FLOW_IN_SUCCESS,
  FLOW_IN_FAILURE,
  FLOW_STAGE,
  FLOW_INVOKE,
  FLOW_RAW_SUCCESS,
  FLOW_RAW_FAILURE,
};

_Static_assert(SHELL_FLOW_MAX_POINTS <= UINT16_MAX, "flow point IDs");
_Static_assert(SHELL_DEP_MAX_NODES < SHELL_FLOW_NO_OWNER, "flow owner IDs");

typedef struct {
  shell_flow_graph_t *out;
  const shell_dep_graph_t *dep;
  const control_shape_t *shape;
  uint16_t base[SHELL_DEP_MAX_NODES];
} control_builder_t;

static SHELL_NONNULL(1) void control_link(shell_flow_graph_t *g, uint16_t from,
                                          uint16_t to) {
  shell_flow_point_t *point = &g->points[from];
  point->successor[point->successor_count++] = to;
}

/* A list's two incoming status lanes preserve the status when a stage is
 * skipped. The continuation of a selected branch is the compound's caller,
 * never the next alternative. Shape certification bounds recursion at one
 * nested level (the contents of a top-level conditional). */
static SHELL_NONNULL(1) void control_list(const control_builder_t *b,
                                          uint8_t head, uint16_t on_success,
                                          uint16_t on_failure) {
  shell_flow_graph_t *out = b->out;
  const control_shape_t *shape = b->shape;
  for (uint8_t id = head; id; id = shape->next[id - 1u]) {
    uint32_t i = id - 1u;
    uint16_t base = b->base[i];
    uint16_t stage = base + FLOW_STAGE;
    uint8_t next = shape->next[i];
    uint16_t success = next ? b->base[next - 1u] + FLOW_IN_SUCCESS : on_success;
    uint16_t failure = next ? b->base[next - 1u] + FLOW_IN_FAILURE : on_failure;
    control_link(out, base + FLOW_IN_SUCCESS,
                 shape->connector[i] == SHELL_EDGE_OR ? success : stage);
    control_link(out, base + FLOW_IN_FAILURE,
                 shape->connector[i] == SHELL_EDGE_AND ? failure : stage);

    const shell_dep_node_t *node = &b->dep->nodes[i];
    uint8_t condition = shape->condition[i];
    /* Invert the stage's outgoing status, never a conditional's internal
     * arm selection. The matching verifier point remains raw success. */
    if (condition ? node->group.pipeline_negated : node->cmd.pipeline_negated) {
      uint16_t swap = success;
      success = failure;
      failure = swap;
    }
    if (!condition) {
      control_link(out, stage, base + FLOW_INVOKE);
      if (node->cmd.status_file_redirections)
        control_link(out, stage, failure);
      control_link(out, base + FLOW_INVOKE, base + FLOW_RAW_SUCCESS);
      control_link(out, base + FLOW_INVOKE, base + FLOW_RAW_FAILURE);
      control_link(out, base + FLOW_RAW_SUCCESS, success);
      control_link(out, base + FLOW_RAW_FAILURE, failure);
      continue;
    }

    control_link(out, stage, b->base[condition - 1u] + FLOW_STAGE);
    for (;;) {
      uint8_t yes = shape->yes[condition - 1u];
      uint8_t no = shape->no[condition - 1u];
      /* No selected arm and no else returns compound success. */
      uint16_t otherwise = no ? b->base[no - 1u] + FLOW_STAGE : success;
      control_list(b, condition, b->base[yes - 1u] + FLOW_STAGE, otherwise);
      control_list(b, yes, success, failure);
      if (!no)
        break;
      if (!shape->yes[no - 1u]) {
        control_list(b, no, success, failure);
        break;
      }
      condition = no;
    }
  }
}

bool shell_flow_graph_build(const shell_dep_graph_t *graph,
                            shell_flow_graph_t *out) {
  control_shape_t shape = {0};
  out->point_count = 0;
  if (!control_shape_build(graph, &shape))
    return false;

  enum { EXIT_SUCCESS = 1, EXIT_FAILURE = 2 };
  control_builder_t build = {.out = out, .dep = graph, .shape = &shape};
  uint16_t used = 3;
  out->points[SHELL_FLOW_ENTRY_ID] = (shell_flow_point_t){
      .kind = SHELL_FLOW_ENTRY, .owner = SHELL_FLOW_NO_OWNER};
  out->points[EXIT_SUCCESS] = (shell_flow_point_t){
      .kind = SHELL_FLOW_EXIT_SUCCESS, .owner = SHELL_FLOW_NO_OWNER};
  out->points[EXIT_FAILURE] = (shell_flow_point_t){
      .kind = SHELL_FLOW_EXIT_FAILURE, .owner = SHELL_FLOW_NO_OWNER};
  for (uint32_t i = 0; i < graph->node_count; ++i) {
    shell_dep_node_type_t type = graph->nodes[i].type;
    if (type != SHELL_NODE_CMD && type != SHELL_NODE_GROUP)
      continue;
    build.base[i] = used;
    uint16_t count = type == SHELL_NODE_CMD ? 6 : 3;
    for (uint16_t j = 0; j < count; ++j)
      out->points[used + j] = (shell_flow_point_t){.owner = (uint8_t)i};
    if (type == SHELL_NODE_CMD) {
      out->points[used + FLOW_INVOKE].kind = SHELL_FLOW_INVOKE;
      out->points[used + FLOW_RAW_SUCCESS].kind = SHELL_FLOW_RETURN_SUCCESS;
      out->points[used + FLOW_RAW_FAILURE].kind = SHELL_FLOW_RETURN_FAILURE;
    }
    used += count;
  }
  control_link(out, SHELL_FLOW_ENTRY_ID,
               shape.head ? build.base[shape.head - 1u] + FLOW_STAGE
                          : EXIT_SUCCESS);
  control_list(&build, shape.head, EXIT_SUCCESS, EXIT_FAILURE);
  out->point_count = used;
  return true;
}

bool shell_flow_walk(const shell_flow_graph_t *graph, uint16_t start,
                     shell_flow_visit_fn visit, void *context) {
  uint8_t seen[(SHELL_FLOW_MAX_POINTS + 7u) / 8u] = {0};
  uint16_t pending[SHELL_FLOW_MAX_POINTS];
  uint16_t count = 0;
  seen[start / 8u] |= (uint8_t)(1u << (start % 8u));
  pending[count++] = start;
  while (count) {
    uint16_t id = pending[--count];
    const shell_flow_point_t *point = &graph->points[id];
    shell_flow_visit_t action = visit(id, point, context);
    if (action == SHELL_FLOW_STOP)
      return false;
    if (action == SHELL_FLOW_CUT)
      continue;
    for (uint8_t i = point->successor_count; i; --i) {
      uint16_t next = point->successor[i - 1u];
      uint8_t bit = (uint8_t)(1u << (next % 8u));
      if (!(seen[next / 8u] & bit)) {
        seen[next / 8u] |= bit;
        pending[count++] = next;
      }
    }
  }
  return true;
}
