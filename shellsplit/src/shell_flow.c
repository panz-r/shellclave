#include "shell_flow.h"

#include "shell_bits_internal.h"

#include <string.h>

/* Keep the normalization boundary separate from point layout and linking.
 * Both consume the same status recipe, not separate readings of the node. */
typedef enum {
  CONTROL_NONE,
  CONTROL_RETURN,
  CONTROL_MAY_EXIT,
  CONTROL_MUST_EXIT,
  CONTROL_LIST,
  CONTROL_IF,
  CONTROL_CASE,
  CONTROL_ORDERED_CASE,
} control_stage_kind_t;

enum {
  CONTROL_SETUP = 1u << 0,
  CONTROL_NEGATED = 1u << 1,
  CONTROL_EMPTY_CASE = 1u << 2,
  CONTROL_TRAILING_EMPTY = 1u << 3,
};

typedef struct {
  uint8_t kind, flags, case_bodies;
} control_stage_t;

/* The emitter consumes control semantics, not depgraph edge encodings.
 * A zero connector is a list head; sequence enters regardless of status. */
typedef enum {
  CONTROL_HEAD,
  CONTROL_SEQUENCE,
  CONTROL_ON_SUCCESS,
  CONTROL_ON_FAILURE,
} control_connector_t;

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

/* IDs are biased by one so zero means no stage. A group is one root-list
 * stage; its status lists are not successive commands in that list. */
_Static_assert(SHELL_DEP_MAX_NODES < UINT8_MAX, "control shape node IDs");
typedef struct {
  uint8_t head, stage_count;
  control_stage_t stages[SHELL_DEP_MAX_NODES];
  uint8_t next[SHELL_DEP_MAX_NODES];
  uint8_t connector[SHELL_DEP_MAX_NODES];
  uint8_t body[SHELL_DEP_MAX_NODES], case_next_body[SHELL_DEP_MAX_NODES];
  uint8_t yes[SHELL_DEP_MAX_NODES], no[SHELL_DEP_MAX_NODES];
  uint8_t tail[SHELL_DEP_MAX_NODES];
} control_shape_t;

static SHELL_NONNULL(1) bool control_foreground_stage(
    const shell_dep_node_t *node) {
  return node->type == SHELL_NODE_CMD &&
         node->cmd.kind == SHELL_COMMAND_SIMPLE && node->cmd.token_count &&
         node->cmd.effective_command_known &&
         (node->cmd.effective_command_wrapper == SHELL_DEP_COMMAND_DIRECT ||
          (node->cmd.effective_command_wrapper == SHELL_DEP_COMMAND_EXEC &&
           node->cmd.status_shell_exit == SHELL_DEP_SHELL_EXIT_MAY)) &&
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

static SHELL_NONNULL(1) bool control_file_owner(const shell_dep_node_t *node) {
  if (node->type == SHELL_NODE_CMD)
    return node->cmd.status_file_redirections;
  return node->type == SHELL_NODE_GROUP && node->group.status_file_redirections;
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
      control_file_owner(to) && edge->target_fd == 0)
    return true;
  return (setup || edge->type == SHELL_EDGE_WRITE ||
          edge->type == SHELL_EDGE_APPEND) &&
         control_file_owner(from) && to->type == SHELL_NODE_DOC &&
         to->doc.kind == SHELL_DOC_FILE &&
         (edge->source_fd == 1 || edge->source_fd == 2);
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
    control_status_recipe(const shell_dep_node_t *node) {
  if (node->type == SHELL_NODE_CMD) {
    control_stage_kind_t kind = CONTROL_RETURN;
    if (node->cmd.status_shell_exit == SHELL_DEP_SHELL_EXIT_MAY)
      kind = CONTROL_MAY_EXIT;
    else if (node->cmd.status_shell_exit == SHELL_DEP_SHELL_EXIT_MUST)
      kind = CONTROL_MUST_EXIT;
    return (control_stage_t){
        .kind = kind,
        .flags = (node->cmd.status_file_redirections ? CONTROL_SETUP : 0) |
                 (node->cmd.pipeline_negated ? CONTROL_NEGATED : 0)};
  }
  control_stage_kind_t kind = CONTROL_LIST;
  if (node->group.kind == SHELL_GROUP_IF)
    kind = CONTROL_IF;
  else if (node->group.kind == SHELL_GROUP_CASE)
    kind =
        node->group.status_case_ordered ? CONTROL_ORDERED_CASE : CONTROL_CASE;
  return (control_stage_t){
      .kind = kind,
      .flags =
          (node->group.status_file_redirections ? CONTROL_SETUP : 0) |
          (node->group.pipeline_negated ? CONTROL_NEGATED : 0) |
          (node->group.status_case_empty ? CONTROL_EMPTY_CASE : 0) |
          (node->group.status_case_trailing_empty ? CONTROL_TRAILING_EMPTY : 0),
      .case_bodies = node->group.status_case_body_count};
}

static unsigned control_case_outcomes(control_stage_t recipe) {
  return recipe.case_bodies + (unsigned)!!(recipe.flags & CONTROL_EMPTY_CASE);
}

enum { CONTROL_STAGE = 1, CONTROL_CASE_EXCLUDED };

static SHELL_NONNULL(1, 2) bool control_shape_build(const shell_dep_graph_t *g,
                                                    control_shape_t *model) {
  if (g->sair_source || g->status != SHELL_DEP_STATUS_OK)
    return false;
  uint8_t stage[SHELL_DEP_MAX_NODES] = {0}, parent[SHELL_DEP_MAX_NODES] = {0};
  uint8_t members[SHELL_DEP_MAX_NODES] = {0},
          incoming[SHELL_DEP_MAX_NODES] = {0};
  bool has_groups = false;
  for (uint32_t i = 0; i < g->node_count; ++i) {
    const shell_dep_node_t *node = &g->nodes[i];
    if ((node->type == SHELL_NODE_DOC &&
         (node->doc.kind == SHELL_DOC_FILE ||
          node->doc.kind == SHELL_DOC_ENVVAR)) ||
        (node->type == SHELL_NODE_FD && node->fd.number <= 2u))
      continue;
    if (control_case_excluded(node)) {
      stage[i] = CONTROL_CASE_EXCLUDED;
      continue;
    }
    if (!((node->type == SHELL_NODE_GROUP &&
           (node->group.status_stage_count || node->group.status_case_empty) &&
           !node->execution_ordinal) ||
          control_foreground_stage(node)))
      return false;
    stage[i] = CONTROL_STAGE;
    model->stages[i] = control_status_recipe(node);
    has_groups |= node->type == SHELL_NODE_GROUP;
    ++model->stage_count;
  }

  for (uint32_t i = 0; has_groups && i < g->edge_count; ++i) {
    const shell_dep_edge_t *e = &g->edges[i];
    if (e->type != SHELL_EDGE_GROUP)
      continue;
    if (g->nodes[e->from].type != SHELL_NODE_GROUP || !stage[e->to] ||
        parent[e->to])
      return false;
    parent[e->to] = (uint8_t)(e->from + 1u);
    if (stage[e->to] == CONTROL_STAGE) {
      if (stage[e->from] != CONTROL_STAGE)
        return false;
      ++members[e->from];
    } else if (stage[e->from] != CONTROL_CASE_EXCLUDED &&
               g->nodes[e->from].group.kind != SHELL_GROUP_CASE) {
      return false;
    }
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
    /* The only new non-routing observation is a certified case's scalar
     * selector read. Drain no other ENV role through this exception. */
    if (e->type == SHELL_EDGE_ENV && e->flags == SHELL_DEP_EDGE_FLAG_ENV_READ &&
        from->type == SHELL_NODE_DOC && from->doc.kind == SHELL_DOC_ENVVAR &&
        to->type == SHELL_NODE_GROUP && to->group.kind == SHELL_GROUP_CASE &&
        to->group.case_selector_unresolved && stage[e->to] == CONTROL_STAGE)
      continue;
    /* Direct external prefix assignment is command setup, not another
     * status-list stage. Its effect remains available on the depgraph. */
    if (e->type == SHELL_EDGE_ENV &&
        e->flags == SHELL_DEP_EDGE_FLAG_ENV_PREFIX &&
        from->type == SHELL_NODE_DOC && from->doc.kind == SHELL_DOC_ENVVAR &&
        to->type == SHELL_NODE_CMD && stage[e->to] == CONTROL_STAGE)
      continue;
    if (e->type == SHELL_EDGE_ARG || control_inherited_io(e, from, to) ||
        control_file_io(e, from, to))
      continue;
    control_connector_t connector = control_connector(e->type);
    if (connector == CONTROL_HEAD || !stage[e->from] ||
        stage[e->from] != stage[e->to] || parent[e->from] != parent[e->to])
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
      if (model->next[e->from])
        return false;
      model->connector[e->to] = (uint8_t)connector;
      model->next[e->from] = id;
      break;
    case SHELL_DEP_IF_LIST_THEN:
      if (connector != CONTROL_ON_SUCCESS || model->yes[e->from])
        return false;
      model->yes[e->from] = id;
      ++bridges;
      break;
    case SHELL_DEP_IF_LIST_CONDITION:
    case SHELL_DEP_IF_LIST_ELSE:
      if (connector != CONTROL_ON_FAILURE || model->no[e->from])
        return false;
      model->no[e->from] = id;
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
    if (stage[i] != CONTROL_STAGE) {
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
  return used_bridges == bridges &&
         (!has_groups || visited == model->stage_count);
}

_Static_assert(SHELL_FLOW_MAX_POINTS <= UINT16_MAX, "flow point IDs");
_Static_assert(SHELL_DEP_MAX_NODES < SHELL_FLOW_NO_OWNER, "flow owner IDs");

typedef struct {
  shell_flow_graph_t *out;
  const control_shape_t *shape;
  uint16_t terminated;
  uint16_t base[SHELL_DEP_MAX_NODES];
} control_builder_t;

/* A conditional stage has one bypass point, immediately before its entry.
 * The other incoming status always enters the stage. Sequence stages and
 * list heads need no status router. */
static bool control_conditional(uint8_t connector) {
  return connector == CONTROL_ON_SUCCESS || connector == CONTROL_ON_FAILURE;
}

static SHELL_NONNULL(1) void control_link(shell_flow_graph_t *g, uint16_t from,
                                          uint16_t to) {
  shell_flow_point_t *point = &g->points[from];
  point->successor[point->successor_count++] = to;
}

typedef struct {
  uint16_t on_success, on_failure;
  uint8_t head;
} control_list_job_t;

/* A status-list head is scheduled once; all its stages then share the two
 * enclosing continuations. The explicit worklist bounds stack use even for
 * deeply nested conditionals. */
static SHELL_NONNULL(1) bool control_lists(const control_builder_t *b,
                                           uint16_t exit_success,
                                           uint16_t exit_failure) {
  shell_flow_graph_t *out = b->out;
  const control_shape_t *shape = b->shape;
  if (!shape->head)
    return !shape->stage_count;
  control_list_job_t work[SHELL_DEP_MAX_NODES];
  work[0] = (control_list_job_t){exit_success, exit_failure, shape->head};
  unsigned count = 1, scheduled = 1, emitted = 0;
  while (count) {
    control_list_job_t job = work[--count];
    for (uint8_t id = job.head; id; id = shape->next[id - 1u]) {
      uint32_t i = id - 1u;
      uint16_t stage = b->base[i];
      uint8_t next = shape->next[i];
      uint16_t success = job.on_success, failure = job.on_failure;
      if (next) {
        uint8_t n = next - 1u, connector = shape->connector[n];
        uint16_t entry = b->base[n];
        success = entry - (connector == CONTROL_ON_FAILURE);
        failure = entry - (connector == CONTROL_ON_SUCCESS);
      }
      if (++emitted > shape->stage_count)
        return false;
      uint8_t connector = shape->connector[i];
      if (control_conditional(connector))
        control_link(out, stage - 1u,
                     connector == CONTROL_ON_SUCCESS ? failure : success);

      control_stage_t recipe = shape->stages[i];
      bool setup = recipe.flags & CONTROL_SETUP;
      /* Foreground compound setup can fail before the dispatcher, so
       * its failure bypasses both the body and normal result inversion. */
      uint16_t setup_failure = failure;
      if (recipe.flags & CONTROL_NEGATED) {
        uint16_t swap = success;
        success = failure;
        failure = swap;
      }
      if (recipe.kind <= CONTROL_MUST_EXIT) {
        uint16_t invoke = stage;
        if (setup) {
          control_link(out, stage, ++invoke);
          control_link(out, stage, failure);
        }
        if (recipe.kind != CONTROL_RETURN) {
          control_link(out, invoke, b->terminated);
          if (recipe.kind == CONTROL_MAY_EXIT) {
            control_link(out, invoke, invoke + 1u);
            control_link(out, invoke + 1u, failure);
          }
          continue;
        }
        control_link(out, invoke, invoke + 1u);
        control_link(out, invoke, invoke + 2u);
        control_link(out, invoke + 1u, success);
        control_link(out, invoke + 2u, failure);
        continue;
      }
      uint8_t body = shape->body[i];
      if (recipe.kind == CONTROL_ORDERED_CASE) {
        unsigned remaining = recipe.case_bodies;
        if (!body || remaining < 2)
          return false;
        control_link(out, stage, b->base[body - 1u]);
        if (setup)
          control_link(out, stage, setup_failure);
        for (; body; body = shape->case_next_body[body - 1u]) {
          if (!remaining || ++scheduled > shape->stage_count)
            return false;
          --remaining;
          uint8_t next = shape->case_next_body[body - 1u];
          uint16_t yes = next ? b->base[next - 1u] : success;
          uint16_t no =
              next || (recipe.flags & CONTROL_TRAILING_EMPTY) ? yes : failure;
          work[count++] = (control_list_job_t){yes, no, body};
        }
        if (remaining)
          return false;
        continue;
      }
      if (recipe.kind == CONTROL_CASE) {
        unsigned remaining = recipe.case_bodies;
        unsigned outcomes = control_case_outcomes(recipe);
        /* An ordinary open failure precedes selection and is not inverted.
         * A singleton can share the setup point's successful edge directly. */
        if (setup && outcomes > 1) {
          control_link(out, stage, stage + 1u);
          control_link(out, stage, setup_failure);
          ++stage;
        }
        unsigned internal = outcomes - 1u, leaf = internal;
        /* Binary heap numbering gives a balanced choice using exactly k-1
         * routers for k outcomes (one entry for the singleton). Only the
         * internal points are stored here; leaves are existing continuations.
         */
        if (recipe.flags & CONTROL_EMPTY_CASE) {
          control_link(out, stage + (leaf ? (leaf - 1u) / 2u : 0u), success);
          ++leaf;
        }
        for (; body; body = shape->case_next_body[body - 1u]) {
          if (!remaining || ++scheduled > shape->stage_count)
            return false;
          --remaining;
          control_link(out, stage + (leaf ? (leaf - 1u) / 2u : 0u),
                       b->base[body - 1u]);
          ++leaf;
          uint16_t body_failure =
              (recipe.flags & CONTROL_TRAILING_EMPTY) ? success : failure;
          work[count++] = (control_list_job_t){success, body_failure, body};
        }
        if (remaining)
          return false;
        if (setup && outcomes == 1)
          control_link(out, stage, setup_failure);
        for (unsigned child = 1; child < internal; ++child)
          control_link(out, stage + (child - 1u) / 2u, stage + child);
        continue;
      }
      if (!body)
        return false;
      control_link(out, stage, b->base[body - 1u]);
      /* Setup precedes both branch selection and brace body execution.
       * Failure is not the successful no-arm result of a conditional. */
      if (setup)
        control_link(out, stage, setup_failure);
      if (recipe.kind != CONTROL_IF) {
        if (++scheduled > shape->stage_count)
          return false;
        work[count++] = (control_list_job_t){success, failure, body};
        continue;
      }
      uint8_t condition = body;
      for (;;) {
        uint8_t tail = shape->tail[condition - 1u];
        uint8_t yes = shape->yes[tail - 1u], no = shape->no[tail - 1u];
        /* A false final condition without else completes successfully. */
        uint16_t otherwise = no ? b->base[no - 1u] : success;
        if ((scheduled += 2) > shape->stage_count)
          return false;
        work[count++] =
            (control_list_job_t){b->base[yes - 1u], otherwise, condition};
        work[count++] = (control_list_job_t){success, failure, yes};
        if (!no)
          break;
        if (!shape->tail[no - 1u]) {
          if (++scheduled > shape->stage_count)
            return false;
          work[count++] = (control_list_job_t){success, failure, no};
          break;
        }
        condition = no;
      }
    }
  }
  return emitted == shape->stage_count;
}

bool shell_flow_graph_build(const shell_dep_graph_t *graph,
                            shell_flow_graph_t *out) {
  control_shape_t shape = {0};
  out->point_count = 0;
  if (!control_shape_build(graph, &shape))
    return false;

  control_builder_t build = {.out = out, .shape = &shape};
  uint16_t used = 3;
  bool has_termination = false;
  out->points[SHELL_FLOW_ENTRY_ID] = (shell_flow_point_t){
      .kind = SHELL_FLOW_ENTRY, .owner = SHELL_FLOW_NO_OWNER};
  out->points[SHELL_FLOW_EXIT_SUCCESS_ID] = (shell_flow_point_t){
      .kind = SHELL_FLOW_EXIT_SUCCESS, .owner = SHELL_FLOW_NO_OWNER};
  out->points[SHELL_FLOW_EXIT_FAILURE_ID] = (shell_flow_point_t){
      .kind = SHELL_FLOW_EXIT_FAILURE, .owner = SHELL_FLOW_NO_OWNER};
  for (uint32_t i = 0; i < graph->node_count; ++i) {
    control_stage_t recipe = shape.stages[i];
    if (recipe.kind == CONTROL_NONE)
      continue;
    if (control_conditional(shape.connector[i]))
      out->points[used++] = (shell_flow_point_t){.owner = (uint8_t)i};
    build.base[i] = used;
    bool setup = recipe.flags & CONTROL_SETUP;
    if (recipe.kind >= CONTROL_LIST) {
      out->points[used++] = (shell_flow_point_t){
          .owner = (uint8_t)i,
          .kind = setup ? SHELL_FLOW_FILE_SETUP : SHELL_FLOW_ROUTE};
      unsigned outcomes =
          recipe.kind == CONTROL_CASE ? control_case_outcomes(recipe) : 1u;
      /* Each extra route is backed by a distinct nonempty direct body.
       * Bodies belong to only one group, so this stays within the point bound.
       */
      for (unsigned routed = 2; routed < outcomes; ++routed)
        out->points[used++] = (shell_flow_point_t){.owner = (uint8_t)i};
      if (outcomes > 1 && setup)
        out->points[used++] = (shell_flow_point_t){.owner = (uint8_t)i};
      continue;
    }
    if (setup)
      out->points[used++] = (shell_flow_point_t){.owner = (uint8_t)i,
                                                 .kind = SHELL_FLOW_FILE_SETUP};
    out->points[used++] =
        (shell_flow_point_t){.owner = (uint8_t)i, .kind = SHELL_FLOW_INVOKE};
    has_termination |= recipe.kind != CONTROL_RETURN;
    if (recipe.kind == CONTROL_RETURN)
      out->points[used++] = (shell_flow_point_t){
          .owner = (uint8_t)i, .kind = SHELL_FLOW_RETURN_SUCCESS};
    if (recipe.kind != CONTROL_MUST_EXIT)
      out->points[used++] = (shell_flow_point_t){
          .owner = (uint8_t)i, .kind = SHELL_FLOW_RETURN_FAILURE};
  }
  /* Each admitted exit replaces at least one return point, so one
   * shared termination sink fits in the existing point bound. */
  if (has_termination) {
    build.terminated = used;
    out->points[used++] = (shell_flow_point_t){
        .kind = SHELL_FLOW_EXIT_TERMINATED, .owner = SHELL_FLOW_NO_OWNER};
  }
  control_link(out, SHELL_FLOW_ENTRY_ID,
               shape.head ? build.base[shape.head - 1u]
                          : SHELL_FLOW_EXIT_SUCCESS_ID);
  if (!control_lists(&build, SHELL_FLOW_EXIT_SUCCESS_ID,
                     SHELL_FLOW_EXIT_FAILURE_ID))
    return false;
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

_Static_assert(2u * SHELL_FLOW_MAX_POINTS <= UINT16_MAX,
               "reverse edge offsets must fit uint16_t");

void shell_flow_reverse_build(const shell_flow_graph_t *graph,
                              shell_flow_reverse_t *out) {
  uint16_t n = graph->point_count;
  uint16_t *offset = out->offsets;
  memset(offset, 0, (n + 1u) * sizeof(*offset));
  for (uint16_t from = 0; from < n; ++from) {
    const shell_flow_point_t *point = &graph->points[from];
    for (uint8_t i = 0; i < point->successor_count; ++i)
      ++offset[point->successor[i] + 1u];
  }
  for (uint16_t v = 1; v <= n; ++v)
    offset[v] += offset[v - 1u];
  for (uint16_t from = 0; from < n; ++from) {
    const shell_flow_point_t *point = &graph->points[from];
    for (uint8_t i = 0; i < point->successor_count; ++i)
      out->predecessors[offset[point->successor[i]]++] = from;
  }
  /* Each cursor now equals the end of its segment. Shift the ends back to
   * their boundary slots, avoiding a separate per-point cursor array. */
  memmove(offset + 1, offset, n * sizeof(*offset));
  offset[0] = 0;
}

static inline SHELL_NONNULL(1, 2, 3) void flow_push_unseen(uint8_t *seen,
                                                           uint16_t *pending,
                                                           uint16_t *count,
                                                           uint16_t id) {
  uint8_t bit = (uint8_t)(1u << (id % 8u));
  if (!(seen[id / 8u] & bit)) {
    seen[id / 8u] |= bit;
    pending[(*count)++] = id;
  }
}

void shell_flow_forward_index(const shell_flow_graph_t *graph, uint16_t start,
                              shell_flow_point_set_t *out) {
  memset(out->bits, 0, (graph->point_count + 7u) / 8u);
  uint16_t pending[SHELL_FLOW_MAX_POINTS], count = 0;
  flow_push_unseen(out->bits, pending, &count, start);
  while (count) {
    const shell_flow_point_t *point = &graph->points[pending[--count]];
    for (uint8_t e = 0; e < point->successor_count; ++e)
      flow_push_unseen(out->bits, pending, &count, point->successor[e]);
  }
}

void shell_flow_command_index_build(const shell_flow_graph_t *graph,
                                    const shell_flow_point_set_t *reached,
                                    shell_flow_command_index_t *out) {
  uint16_t invocations = 0, successes = 0, setups = 0;
  memset(out->anchored, 0, sizeof out->anchored);
  /* The builder emits at most one point of each kind per dependency owner. */
  for (uint16_t i = 0; i < graph->point_count; ++i) {
    const shell_flow_point_t *point = &graph->points[i];
    uint8_t kind = point->kind;
    bool anchor = kind == SHELL_FLOW_INVOKE || kind == SHELL_FLOW_FILE_SETUP;
    if (anchor) {
      uint8_t owner = point->owner;
      out->anchored[owner / 8u] |= (uint8_t)(1u << (owner % 8u));
    } else if (kind != SHELL_FLOW_RETURN_SUCCESS)
      continue;
    if (!shell_flow_point_contains(reached, i))
      continue;
    if (kind == SHELL_FLOW_INVOKE)
      out->invocation[invocations++] = i;
    else if (kind == SHELL_FLOW_RETURN_SUCCESS)
      out->success[successes++] = i;
    else
      out->setup[setups++] = i;
  }
  out->invocation_count = invocations;
  out->success_count = successes;
  out->setup_count = setups;
}

void shell_flow_forward_cut_index(const shell_flow_graph_t *graph,
                                  const shell_flow_point_set_t *roots,
                                  const shell_flow_point_set_t *cuts,
                                  shell_flow_point_set_t *out) {
  uint16_t pending[SHELL_FLOW_MAX_POINTS], count = 0;
  unsigned bytes = (graph->point_count + 7u) / 8u;
  unsigned tail = graph->point_count % 8u;
  for (unsigned byte = 0; byte < bytes; ++byte) {
    unsigned seed = roots->bits[byte] & (unsigned)~cuts->bits[byte];
    if (tail && byte + 1u == bytes)
      seed &= (1u << tail) - 1u;
    /* Seed seen in bulk, then enqueue only surviving roots. */
    out->bits[byte] = (uint8_t)seed;
    while (seed) {
      pending[count++] = (uint16_t)(8u * byte + shell_ctz32(seed));
      seed &= seed - 1u;
    }
  }
  while (count) {
    const shell_flow_point_t *point = &graph->points[pending[--count]];
    for (uint8_t e = 0; e < point->successor_count; ++e) {
      uint16_t next = point->successor[e];
      if (!shell_flow_point_contains(cuts, next))
        flow_push_unseen(out->bits, pending, &count, next);
    }
  }
}

bool shell_flow_walk_reverse(const shell_flow_graph_t *graph,
                             const shell_flow_reverse_t *index,
                             const uint16_t *roots, uint16_t root_count,
                             shell_flow_visit_fn visit, void *context) {
  uint8_t seen[(SHELL_FLOW_MAX_POINTS + 7u) / 8u];
  memset(seen, 0, (graph->point_count + 7u) / 8u);
  uint16_t pending[SHELL_FLOW_MAX_POINTS], count = 0;
  while (root_count)
    flow_push_unseen(seen, pending, &count, roots[--root_count]);
  while (count) {
    uint16_t id = pending[--count];
    shell_flow_visit_t action = visit(id, &graph->points[id], context);
    if (action == SHELL_FLOW_STOP)
      return false;
    if (action == SHELL_FLOW_CUT)
      continue;
    uint16_t start = index->offsets[id];
    for (uint16_t edge = index->offsets[id + 1u]; edge > start;)
      flow_push_unseen(seen, pending, &count, index->predecessors[--edge]);
  }
  return true;
}

void shell_flow_reverse_cut_index(const shell_flow_graph_t *graph,
                                  const shell_flow_reverse_t *index,
                                  const uint16_t *roots, uint16_t root_count,
                                  const shell_flow_point_set_t *cuts,
                                  shell_flow_point_set_t *out) {
  uint16_t pending[SHELL_FLOW_MAX_POINTS], count = 0;
  memset(out->bits, 0, (graph->point_count + 7u) / 8u);
  while (root_count) {
    uint16_t id = roots[--root_count];
    if (!shell_flow_point_contains(cuts, id))
      flow_push_unseen(out->bits, pending, &count, id);
  }
  while (count) {
    uint16_t id = pending[--count];
    uint16_t start = index->offsets[id];
    for (uint16_t edge = index->offsets[id + 1u]; edge > start;) {
      uint16_t from = index->predecessors[--edge];
      if (!shell_flow_point_contains(cuts, from))
        flow_push_unseen(out->bits, pending, &count, from);
    }
  }
}

uint16_t shell_flow_label_conflict(const shell_flow_graph_t *graph,
                                   uint16_t start, const uint8_t *labels) {
  enum { UNREACHED = 0, EMPTY = 1, MIXED = UINT8_MAX };
  uint8_t in[SHELL_FLOW_MAX_POINTS];
  bool queued[SHELL_FLOW_MAX_POINTS];
  uint16_t pending[SHELL_FLOW_MAX_POINTS], count = 0;
  memset(in, 0, graph->point_count * sizeof(*in));
  memset(queued, 0, graph->point_count * sizeof(*queued));
  in[start] = EMPTY;
  queued[start] = true;
  pending[count++] = start;
  while (count) {
    uint16_t id = pending[--count];
    queued[id] = false;
    uint8_t history = in[id];
    if (labels[id]) {
      uint8_t label = (uint8_t)(labels[id] + 1u);
      if (history != EMPTY && history != label)
        return id;
      history = label;
    }
    const shell_flow_point_t *point = &graph->points[id];
    for (uint8_t e = 0; e < point->successor_count; ++e) {
      uint16_t to = point->successor[e];
      uint8_t old = in[to];
      if (old == history || old == MIXED ||
          (history == EMPTY && old != UNREACHED))
        continue;
      /* Mixed means different alternatives, not necessarily two labels
       * on one path. Only a subsequent labeled point makes it a conflict.
       * Each entry rises at most three times: empty, one label, mixed. */
      in[to] = old <= EMPTY ? history : MIXED;
      if (!queued[to]) {
        queued[to] = true;
        pending[count++] = to;
      }
    }
  }
  return SHELL_FLOW_NO_POINT;
}
