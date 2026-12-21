#include "shell_flow_program_internal.h"

#include "shell_bits_internal.h"

#include <string.h>

static unsigned control_case_outcomes(control_stage_t recipe) {
  return recipe.case_bodies + (unsigned)!!(recipe.flags & CONTROL_EMPTY_CASE);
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
  if (!shell_flow_program_from_depgraph(graph, &shape))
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
