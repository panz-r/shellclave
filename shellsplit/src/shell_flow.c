#include "shell_flow_adjacency_internal.h"
#include "shell_flow_program_internal.h"

#include <string.h>

static unsigned control_case_outcomes(control_stage_t recipe) {
  return recipe.case_bodies + (unsigned)!!(recipe.flags & CONTROL_EMPTY_CASE);
}

static bool control_status_case_pair(control_stage_t recipe) {
  return recipe.kind == CONTROL_CASE && recipe.case_status_literal &&
         recipe.case_bodies == 2u && !(recipe.flags & CONTROL_EMPTY_CASE);
}

static bool control_status_case_chain(control_stage_t recipe) {
  return recipe.kind == CONTROL_CASE && recipe.case_status_literal &&
         recipe.case_status_secondary && control_case_outcomes(recipe) == 3u;
}

_Static_assert(SHELL_FLOW_MAX_POINTS <= UINT16_MAX, "flow point IDs");
_Static_assert(SHELL_DEP_MAX_NODES < SHELL_FLOW_NO_OWNER, "flow owner IDs");

typedef struct {
  shell_flow_graph_t *out;
  const control_shape_t *shape;
  uint16_t terminated;
  bool observes_incoming;
  bool fixed_errexit;
  uint16_t base[SHELL_DEP_MAX_NODES];
} control_builder_t;

static SHELL_NONNULL(1) void control_set_test_context(
    shell_flow_graph_t *out, uint32_t owner, bool command,
    shell_flow_test_context_t context) {
  unsigned shift = 4u * (owner % 2u) + 2u * command;
  out->tested_context[owner / 2u] |= (uint8_t)(context << shift);
}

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

enum { LIST_RESUME = 1u, LIST_INVERT = 2u };
enum { LIST_IF_CONDITION = 1u, LIST_IF_HAS_NEXT = 2u };

typedef struct {
  uint16_t on_success, on_failure;
  uint16_t child_success, child_failure;
  uint8_t head;
  uint8_t incoming;
  /* Only ordered nonempty case bodies use this continuation. */
  uint8_t remaining_arms;
  bool trailing_empty;
  bool tested_scope;
  /* One-based live worklist slot to receive this list's completion.
   * A resumption keeps the original head for ordered case linkage. */
  uint8_t completion_slot, resume_at, resume_flags, bypass;
  /* Nearest child scope's resumption, inherited through its brace and
   * conditional lists. Distinct from ordinary completion of this list. */
  uint8_t child_completion_slot;
  /* A condition transfers status only to its selected arm. */
  uint8_t if_links;
} control_list_job_t;

/* Same nearest child scope, different ordinary list continuation. */
static control_list_job_t control_job(control_list_job_t scope, uint8_t head,
                                      uint16_t yes, uint16_t no,
                                      uint8_t incoming) {
  scope.head = head;
  scope.incoming = incoming;
  scope.remaining_arms = 0;
  scope.trailing_empty = false;
  scope.completion_slot = scope.resume_flags = scope.if_links = 0;
  scope.on_success = yes;
  scope.on_failure = no;
  return scope;
}

/* Suspend the enclosing list below this body's jobs. Every live slot
 * corresponds to a distinct scheduled stage, including when a stage's
 * list is suspended rather than currently emitting. */
static SHELL_NONNULL(1) uint8_t
    control_defer_list(control_list_job_t *work, unsigned count,
                       control_list_job_t parent, uint8_t next, uint8_t bypass,
                       bool inverted) {
  parent.resume_at = next;
  parent.resume_flags = LIST_RESUME | (inverted ? LIST_INVERT : 0u);
  parent.incoming = 0;
  parent.bypass = bypass;
  work[count] = parent;
  return (uint8_t)(count + 1u);
}

static SHELL_NONNULL(1, 7) void control_defer_body(
    control_list_job_t *work, unsigned count, control_list_job_t parent,
    uint8_t next, uint8_t bypass, bool inverted, control_list_job_t *body) {
  body->completion_slot =
      control_defer_list(work, count, parent, next, bypass, inverted);
}

static SHELL_NONNULL(1) void control_pipeline_setup_links(
    shell_flow_graph_t *out, uint16_t at, uint16_t failed) {
  shell_flow_point_t *setup = &out->points[at];
  setup->successor[SHELL_FLOW_PIPE_SETUP_SUCCESS_EDGE] = at + 1u;
  setup->successor[SHELL_FLOW_PIPE_SETUP_FAILURE_EDGE] = failed;
  setup->successor_count = SHELL_FLOW_PIPE_SETUP_EDGE_COUNT;
}

/* Success precedes failure when both are represented distinctly.
 * shell_flow_predicate_edge_status uses this ordering and preserves the
 * combined result when failure and success share a continuation. */
static SHELL_NONNULL(1) void control_return_status(shell_flow_graph_t *out,
                                                   uint16_t stage,
                                                   uint16_t success,
                                                   uint16_t failure) {
  uint8_t status = out->points[stage].returning_status;
  if (status & SHELL_STATUS_SUCCESS)
    control_link(out, stage, success);
  if ((status & SHELL_STATUS_FAILURE) &&
      (!(status & SHELL_STATUS_SUCCESS) || failure != success))
    control_link(out, stage, failure);
}

static bool control_pipeline_variable_return(control_stage_t recipe) {
  return recipe.pipeline_kind >= CONTROL_PIPE_INDEPENDENT_RETURN;
}

static bool control_pipeline_status_split(control_stage_t recipe) {
  return recipe.pipeline_kind >= CONTROL_PIPE_TAIL_RETURN ||
         (recipe.flags & CONTROL_PIPE_SPLIT_TAIL_SETUP);
}

/* Upstream invocation returns and setup failure may all have the same
 * effective mask. Preserve the setup boundary without making the tail
 * depend on an upstream status under the fixed non-pipefail executor. */
static bool control_pipeline_independent_setup(control_stage_t recipe) {
  return (recipe.flags & CONTROL_SETUP) &&
         !control_pipeline_status_split(recipe);
}

static bool control_pipeline_inverted_tail(control_stage_t recipe) {
  return recipe.pipeline_kind == CONTROL_PIPE_TAIL_INVERTED ||
         (recipe.flags & CONTROL_PIPE_INVERTED_TAIL_SETUP);
}

static uint8_t control_pipeline_failed_tail_status(control_stage_t recipe) {
  return control_pipeline_inverted_tail(recipe) ? SHELL_STATUS_SUCCESS
                                                : SHELL_STATUS_FAILURE;
}

/* In a split, the first point follows a normal body (or raw success when
 * invoked), the second its alternate failure path. A passive body's status
 * may still be unknown after setup passes. */
static uint8_t control_pipeline_first_status(control_stage_t recipe) {
  if (recipe.pipeline_kind == CONTROL_PIPE_PASSIVE ||
      !control_pipeline_status_split(recipe))
    return shell_flow_returning_mask(recipe.flags);
  uint8_t raw = recipe.pipeline_kind == CONTROL_PIPE_FIXED_FAILURE
                    ? SHELL_STATUS_FAILURE
                    : SHELL_STATUS_SUCCESS;
  return control_pipeline_inverted_tail(recipe) ? shell_status_invert(raw)
                                                : raw;
}

/* Points in one synchronous recipe begin at its invocation if present,
 * then its raw return and final pipeline status. No order among passive
 * sibling observations is represented. */
static SHELL_NONNULL(1) void control_pipeline_links(shell_flow_graph_t *out,
                                                    uint16_t stage,
                                                    control_stage_t recipe,
                                                    uint16_t success,
                                                    uint16_t failure) {
  bool setup = recipe.flags & CONTROL_SETUP;
  uint16_t setup_point = stage;
  if (setup)
    ++stage;
  if (control_pipeline_variable_return(recipe)) {
    uint16_t raw_success = stage + 1u, raw_failure = stage + 2u;
    uint16_t status = stage + 3u;
    control_link(out, stage, raw_success);
    control_link(out, stage, raw_failure);
    /* Preserve the original raw phase even when the effective pipeline
     * status is independent of it. Failed setup has its own origin. */
    control_link(out, raw_success, status);
    control_link(out, raw_failure, status + 1u);
    if (setup) {
      control_pipeline_setup_links(out, setup_point, status + 2u);
      control_return_status(out, status + 2u, success, failure);
    }
    control_return_status(out, status, success, failure);
    control_return_status(out, status + 1u, success, failure);
    return;
  }
  if (recipe.pipeline_kind != CONTROL_PIPE_PASSIVE) {
    control_link(out, stage, stage + 1u);
    control_link(out, stage + 1u, stage + 2u);
    stage += 2u;
  }
  if (recipe.flags & CONTROL_PIPE_SPLIT_TAIL_SETUP) {
    control_pipeline_setup_links(out, setup_point, stage + 1u);
    control_return_status(out, stage, success, failure);
    control_return_status(out, stage + 1u, success, failure);
    return;
  }
  /* Independent setup still needs distinct ports, even if neither
   * route has an invocation and both report the same aggregate mask. */
  if (setup) {
    control_pipeline_setup_links(out, setup_point, stage + 1u);
    control_return_status(out, stage + 1u, success, failure);
  }
  control_return_status(out, stage, success, failure);
}

static SHELL_NONNULL(1) uint16_t
    control_pipeline_points(shell_flow_graph_t *out, uint16_t used,
                            control_stage_t recipe, uint8_t head,
                            uint8_t phase_owner) {
  if (recipe.flags & CONTROL_SETUP)
    out->points[used++] = (shell_flow_point_t){
        .owner = (uint8_t)(phase_owner - 1u), .kind = SHELL_FLOW_FILE_SETUP};
  if (recipe.pipeline_kind != CONTROL_PIPE_PASSIVE) {
    uint8_t owner = phase_owner - 1u;
    out->points[used++] =
        (shell_flow_point_t){.owner = owner, .kind = SHELL_FLOW_INVOKE};
    bool variable = control_pipeline_variable_return(recipe);
    if (variable || recipe.pipeline_kind == CONTROL_PIPE_FIXED_SUCCESS)
      out->points[used++] = (shell_flow_point_t){
          .owner = owner, .kind = SHELL_FLOW_RETURN_SUCCESS};
    if (variable || recipe.pipeline_kind == CONTROL_PIPE_FIXED_FAILURE)
      out->points[used++] = (shell_flow_point_t){
          .owner = owner, .kind = SHELL_FLOW_RETURN_FAILURE};
  }
  uint8_t first_status = control_pipeline_first_status(recipe);
  out->points[used++] = (shell_flow_point_t){.owner = head,
                                             .kind = SHELL_FLOW_PIPELINE_STATUS,
                                             .returning_status = first_status};
  bool split = control_pipeline_status_split(recipe);
  if (split || control_pipeline_variable_return(recipe)) {
    shell_flow_point_t alternate = {
        .owner = head,
        .kind = SHELL_FLOW_PIPELINE_STATUS,
        .returning_status =
            split ? control_pipeline_failed_tail_status(recipe) : first_status};
    out->points[used++] = alternate;
    if ((recipe.flags & CONTROL_SETUP) &&
        control_pipeline_variable_return(recipe))
      out->points[used++] = alternate;
  } else if (control_pipeline_independent_setup(recipe)) {
    out->points[used++] =
        (shell_flow_point_t){.owner = head,
                             .kind = SHELL_FLOW_PIPELINE_STATUS,
                             .returning_status = first_status};
  }
  return used;
}

/* Summarize only normal continuation, using the same normalized status
 * ports as linking. An exit never contributes an ordinary raw return.
 * Compound results not available in the local recipe stay conservative. */
static uint8_t control_ordinary_completion(control_stage_t recipe) {
  bool setup = recipe.flags & CONTROL_SETUP;
  uint8_t raw;
  switch (recipe.kind) {
  case CONTROL_ASYNC_LAUNCH:
  case CONTROL_ENTRY_SCALAR_STORE:
    return SHELL_STATUS_SUCCESS;
  case CONTROL_RETURN:
  case CONTROL_JOB_CAPTURE:
  case CONTROL_OPTIND_RESET:
  case CONTROL_DECIMAL_CAPTURE_SAVE:
  case CONTROL_CAPTURE_ASSIGNMENT:
  case CONTROL_PREDICATE:
    raw = shell_flow_returning_mask(recipe.flags);
    break;
  case CONTROL_PIPELINE:
    return control_pipeline_first_status(recipe) |
           (control_pipeline_status_split(recipe)
                ? control_pipeline_failed_tail_status(recipe)
                : 0u);
  case CONTROL_CASE:
    if (recipe.case_bodies)
      return SHELL_STATUS_EITHER;
    /* A certified no-body selection completes successfully. A failing
     * compound setup is a separate, non-inverted outcome. */
    raw = (recipe.flags & CONTROL_NEGATED) ? SHELL_STATUS_FAILURE
                                           : SHELL_STATUS_SUCCESS;
    return raw | (setup ? SHELL_STATUS_FAILURE : 0);
  case CONTROL_REDIRECT_ONLY:
    return SHELL_STATUS_EITHER;
  case CONTROL_SCOPED_EXIT:
  case CONTROL_MUST_EXIT:
    if (!setup)
      return 0;
    /* Only setup may continue; the actual child exit took its own port. */
    raw = SHELL_STATUS_FAILURE;
    break;
  case CONTROL_MAY_EXIT:
  case CONTROL_REPLACE:
    raw = SHELL_STATUS_FAILURE;
    break;
  default:
    return SHELL_STATUS_EITHER;
  }
  if (setup && recipe.kind != CONTROL_PREDICATE)
    raw |= SHELL_STATUS_FAILURE;
  if (recipe.flags & CONTROL_NEGATED)
    raw = shell_status_invert(raw);
  if (setup && recipe.kind == CONTROL_PREDICATE)
    raw |= SHELL_STATUS_FAILURE;
  return raw;
}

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
  work[0] = control_job((control_list_job_t){0}, shape->head, exit_success,
                        exit_failure, SHELL_STATUS_EITHER);
  unsigned count = 1, scheduled = 1, emitted = 0;
  while (count) {
    control_list_job_t job = work[--count];
    uint8_t incoming = job.incoming;
    uint8_t start = job.head;
    if (job.resume_flags & LIST_RESUME) {
      start = job.resume_at;
      if (job.resume_flags & LIST_INVERT)
        incoming = shell_status_invert(incoming);
      incoming |= job.bypass;
    }
    uint8_t next_arm =
        job.remaining_arms ? shape->case_next_body[job.head - 1u] : 0;
    if (!!next_arm != (job.remaining_arms > 1u))
      return false;
    for (uint8_t id = start; id; id = shape->next[id - 1u]) {
      uint32_t i = id - 1u;
      uint16_t stage = b->base[i];
      uint8_t next = shape->next[i];
      uint16_t success = job.on_success, failure = job.on_failure;
      if (next) {
        uint8_t n = next - 1u, connector = shape->connector[n];
        uint16_t entry = b->base[n];
        success = entry - (connector == CONTROL_ON_FAILURE);
        failure = entry - (connector == CONTROL_ON_SUCCESS);
      } else if (next_arm) {
        success = failure = b->base[next_arm - 1u];
      } else if (job.trailing_empty) {
        failure = success;
      }
      if (++emitted > shape->stage_count)
        return false;
      uint8_t connector = shape->connector[i];
      if (control_conditional(connector))
        control_link(out, stage - 1u,
                     connector == CONTROL_ON_SUCCESS ? failure : success);

      control_stage_t recipe = shape->stages[i];
      bool tested =
          job.tested_scope ||
          shell_flow_owner_contains(&shape->tested_negation, (uint8_t)i) ||
          (next && control_conditional(shape->connector[next - 1u]));
      shell_flow_test_context_t context =
          tested ? SHELL_FLOW_TEST_CONTEXT_TESTED
                 : SHELL_FLOW_TEST_CONTEXT_UNTESTED;
      control_set_test_context(out, i, false, context);
      if (recipe.kind < CONTROL_LIST && recipe.kind != CONTROL_PIPELINE &&
          recipe.kind != CONTROL_ASYNC_LAUNCH)
        control_set_test_context(out, i, true, context);
      uint8_t accepts = connector == CONTROL_ON_SUCCESS   ? SHELL_STATUS_SUCCESS
                        : connector == CONTROL_ON_FAILURE ? SHELL_STATUS_FAILURE
                                                          : SHELL_STATUS_EITHER;
      uint8_t invoked = incoming & accepts;
      uint8_t bypass = incoming & (uint8_t)~accepts;
      if (b->observes_incoming)
        incoming =
            bypass | (invoked ? control_ordinary_completion(recipe) : 0u);
      bool setup = recipe.flags & CONTROL_SETUP;
      /* A tested stage still needs its ordinary failure to choose a
       * list continuation. Only the failure after entry into an untested
       * stage aborts; routes which bypass that stage keep their target. */
      bool abort_failure = b->fixed_errexit && !tested;
      /* A brace or if compound does not independently abort for an
       * ordinary failure propagated from a tested inner command. Each
       * entered leaf checks its own result. Compound setup failure is
       * separate: no inner command entered, and the setup itself can abort. */
      /* A user subshell reports a process completion, unlike a brace
       * list: its untested nonzero completion can abort the parent even
       * if an inner AND/OR prefix accounted for that failure. */
      if (abort_failure &&
          (recipe.kind < CONTROL_LIST || recipe.kind == CONTROL_SUBSHELL))
        failure = b->terminated;
      uint16_t setup_failure = abort_failure ? b->terminated : failure;
      if (recipe.kind != CONTROL_PREDICATE &&
          (recipe.flags & CONTROL_NEGATED)) {
        uint16_t swap = success;
        success = failure;
        failure = swap;
      }
      if (recipe.kind == CONTROL_ASYNC_LAUNCH) {
        control_link(out, stage, success);
        continue;
      }
      if (recipe.kind == CONTROL_ENTRY_SCALAR_STORE) {
        control_link(out, stage, success);
        continue;
      }
      if (shell_flow_is_scalar_store(recipe.kind)) {
        control_link(out, stage, stage + 1u);
        if (recipe.flags & CONTROL_RETURNS_FAILURE)
          control_link(out, stage, failure);
        control_link(out, stage + 1u, success);
        continue;
      }
      if (recipe.kind == CONTROL_REDIRECT_ONLY) {
        /* Bash gives a redirect-only simple command the setup status.
         * Unlike a predicate's setup, it is inverted by a leading !. */
        control_link(out, stage, stage + 1u);
        control_link(out, stage, failure);
        control_link(out, stage + 1u, success);
        continue;
      }
      if (recipe.kind == CONTROL_PIPELINE) {
        control_pipeline_links(out, stage, recipe, success, failure);
        continue;
      }
      if (recipe.kind == CONTROL_PREDICATE) {
        if (setup) {
          control_link(out, stage, stage + 1u);
          control_link(out, stage, setup_failure);
          ++stage;
        }
        control_return_status(out, stage, success, failure);
        continue;
      }
      if (recipe.kind == CONTROL_SCOPED_EXIT) {
        if (!job.child_success)
          return false;
        /* Never enter a sibling child stage after termination. The parent
         * receives the child's status, not a builtin-return observation. */
        uint16_t invoke = stage;
        if (setup) {
          control_link(out, stage, ++invoke);
          control_link(out, stage, failure);
        }
        uint8_t status = shell_flow_returning_mask(recipe.flags);
        if (!status)
          status = invoked ? invoked : accepts;
        if (job.child_completion_slot && invoked)
          work[job.child_completion_slot - 1u].incoming |= status;
        if (status & SHELL_STATUS_SUCCESS)
          control_link(out, invoke, job.child_success);
        if ((status & SHELL_STATUS_FAILURE) &&
            (!(status & SHELL_STATUS_SUCCESS) ||
             job.child_failure != job.child_success))
          control_link(out, invoke, job.child_failure);
        continue;
      }
      if (recipe.kind <= CONTROL_MUST_EXIT) {
        uint16_t invoke = stage;
        if (setup) {
          control_link(out, stage, ++invoke);
          control_link(out, stage, failure);
          if (recipe.kind == CONTROL_RETURN &&
              (recipe.flags & CONTROL_TEMP_OPTIND_WITH_FILE)) {
            control_link(out, invoke, invoke + 1u);
            control_link(out, invoke, failure);
            ++invoke;
          }
        }
        if (recipe.kind == CONTROL_REPLACE) {
          uint16_t handoff = invoke + 1u, failed = invoke + 2u;
          control_link(out, invoke, handoff);
          control_link(out, invoke, failed);
          control_link(out, handoff, b->terminated);
          /* Without a proved execfail/interactive setting, failure can
           * still terminate the shell or return a raw failure. The former
           * is deliberately not a process handoff. */
          control_link(out, failed, b->terminated);
          control_link(out, failed, failed + 1u);
          control_link(out, failed + 1u, failure);
          continue;
        }
        if (recipe.kind != CONTROL_RETURN) {
          control_link(out, invoke, b->terminated);
          if (recipe.kind == CONTROL_MAY_EXIT) {
            control_link(out, invoke, invoke + 1u);
            control_link(out, invoke + 1u, failure);
          }
          continue;
        }
        uint16_t returned = invoke + 1u;
        if (recipe.flags & CONTROL_RETURNS_SUCCESS) {
          control_link(out, invoke, returned);
          control_link(out, returned++, success);
        }
        if (recipe.flags & CONTROL_RETURNS_FAILURE) {
          control_link(out, invoke, returned);
          control_link(out, returned, failure);
        }
        continue;
      }
      uint8_t body = shape->body[i];
      bool scope_restore = recipe.kind == CONTROL_SUBSHELL &&
                           (recipe.flags & CONTROL_SCOPE_RESTORE);
      /* Non-restoring compounds share one setup completion before their
       * dispatch. An isolated scope with restore ports already has an entry
       * serving that role. A failed setup bypasses both, without inversion. */
      if (setup && !scope_restore) {
        control_link(out, stage, stage + 1u);
        control_link(out, stage, setup_failure);
        ++stage;
      }
      if (recipe.kind == CONTROL_ORDERED_CASE) {
        if (!body || recipe.case_bodies < 2 || ++scheduled > shape->stage_count)
          return false;
        control_link(out, stage, b->base[body - 1u]);
        control_list_job_t ordered =
            control_job(job, body, success, failure, invoked);
        ordered.tested_scope = tested;
        ordered.remaining_arms = recipe.case_bodies;
        ordered.trailing_empty = (recipe.flags & CONTROL_TRAILING_EMPTY) != 0;
        if (b->observes_incoming) {
          ordered.completion_slot = control_defer_list(
              work, count++, job, next,
              bypass | (setup && invoked ? SHELL_STATUS_FAILURE : 0u),
              (recipe.flags & CONTROL_NEGATED) != 0);
          work[count++] = ordered;
          goto next_job;
        }
        work[count++] = ordered;
        continue;
      }
      if (recipe.kind == CONTROL_CASE) {
        unsigned remaining = recipe.case_bodies;
        unsigned outcomes = control_case_outcomes(recipe);
        unsigned internal = outcomes - 1u, leaf = internal;
        /* Binary heap numbering gives a balanced choice using exactly k-1
         * routers for k outcomes (one entry for the singleton). Only the
         * internal points are stored here; leaves are existing continuations.
         */
        uint8_t completion_slot = 0;
        if (b->observes_incoming && body) {
          completion_slot = control_defer_list(
              work, count++, job, next,
              bypass | (setup && invoked ? SHELL_STATUS_FAILURE : 0u),
              (recipe.flags & CONTROL_NEGATED) != 0);
          if (invoked && (recipe.flags & CONTROL_EMPTY_CASE))
            work[completion_slot - 1u].incoming = SHELL_STATUS_SUCCESS;
        }
        bool status_chain = control_status_case_chain(recipe);
        if (!status_chain && (recipe.flags & CONTROL_EMPTY_CASE)) {
          control_link(out, stage + (leaf ? (leaf - 1u) / 2u : 0u), success);
          ++leaf;
        }
        bool status_pair = control_status_case_pair(recipe);
        if (status_chain) {
          uint16_t match[2] = {success, success};
          uint8_t next = body;
          for (unsigned j = 0; j < 2; ++j) {
            if (recipe.case_status_empty_exact == j + 1u)
              continue;
            if (!next)
              return false;
            match[j] = b->base[next - 1u];
            next = shape->case_next_body[next - 1u];
          }
          /* The exact empty arm returns success without borrowing a
           * different handler. Each miss retains the original byte. */
          control_link(out, stage, stage + 1u);
          control_link(out, stage, match[0]);
          control_link(out, stage + 1u, next ? b->base[next - 1u] : success);
          control_link(out, stage + 1u, match[1]);
        } else if (status_pair) {
          uint8_t other = shape->case_next_body[body - 1u];
          control_link(out, stage, b->base[other - 1u]);
          control_link(out, stage, b->base[body - 1u]);
        }
        for (; body; body = shape->case_next_body[body - 1u]) {
          if (!remaining || ++scheduled > shape->stage_count)
            return false;
          --remaining;
          if (!status_pair && !status_chain)
            control_link(out, stage + (leaf ? (leaf - 1u) / 2u : 0u),
                         b->base[body - 1u]);
          ++leaf;
          bool force_next =
              remaining && (recipe.flags & CONTROL_CASE_OPTIONAL_FALLTHROUGH) &&
              (unsigned)recipe.case_bodies - remaining >
                  recipe.case_optional_prefix;
          uint16_t body_success =
              force_next ? b->base[shape->case_next_body[body - 1u] - 1u]
                         : success;
          uint16_t body_failure =
              force_next || (recipe.flags & CONTROL_TRAILING_EMPTY)
                  ? body_success
                  : failure;
          /* Neither direct dispatch nor an external launch changes the
           * selector. Nonfinal ordinary returns reach the next body;
           * fixed errexit still terminates an untested earlier failure. */
          control_list_job_t arm =
              control_job(job, body, body_success, body_failure, invoked);
          arm.tested_scope = tested;
          arm.completion_slot = force_next ? 0u : completion_slot;
          arm.trailing_empty = (recipe.flags & CONTROL_TRAILING_EMPTY) != 0;
          work[count++] = arm;
        }
        if (remaining)
          return false;
        for (unsigned child = 1; !status_chain && child < internal; ++child)
          control_link(out, stage + (child - 1u) / 2u, stage + child);
        if (completion_slot)
          goto next_job;
        continue;
      }
      if (!body)
        return false;
      if (scope_restore) {
        uint16_t entry = stage + setup;
        uint16_t yes = entry + SHELL_FLOW_SCOPE_SUCCESS_OFFSET;
        uint16_t no = entry + SHELL_FLOW_SCOPE_FAILURE_OFFSET;
        if (setup) {
          control_link(out, stage, entry);
          control_link(out, stage, setup_failure);
        }
        control_link(out, entry, b->base[body - 1u]);
        control_link(out, yes, success);
        control_link(out, no, failure);
        if (++scheduled > shape->stage_count)
          return false;
        control_list_job_t nested = control_job(job, body, yes, no, invoked);
        nested.tested_scope = tested;
        nested.child_success = yes;
        nested.child_failure = no;
        nested.child_completion_slot = 0;
        if (b->observes_incoming) {
          control_defer_body(work, count++, job, next,
                             bypass |
                                 (setup && invoked ? SHELL_STATUS_FAILURE : 0u),
                             (recipe.flags & CONTROL_NEGATED) != 0, &nested);
          nested.child_completion_slot = nested.completion_slot;
          work[count++] = nested;
          goto next_job;
        }
        work[count++] = nested;
        continue;
      }
      control_link(out, stage, b->base[body - 1u]);
      if (recipe.kind != CONTROL_IF) {
        if (++scheduled > shape->stage_count)
          return false;
        control_list_job_t nested =
            control_job(job, body, success, failure, invoked);
        nested.tested_scope = tested;
        if (recipe.kind == CONTROL_SUBSHELL) {
          nested.child_success = success;
          nested.child_failure = failure;
          nested.child_completion_slot = 0;
        }
        if (b->observes_incoming) {
          control_defer_body(work, count++, job, next,
                             bypass |
                                 (setup && invoked ? SHELL_STATUS_FAILURE : 0u),
                             (recipe.flags & CONTROL_NEGATED) != 0, &nested);
          if (recipe.kind == CONTROL_SUBSHELL)
            nested.child_completion_slot = nested.completion_slot;
          work[count++] = nested;
          goto next_job;
        }
        work[count++] = nested;
        continue;
      }
      uint8_t completion_slot = 0;
      if (b->observes_incoming)
        completion_slot = control_defer_list(
            work, count++, job, next,
            bypass | (setup && invoked ? SHELL_STATUS_FAILURE : 0u),
            (recipe.flags & CONTROL_NEGATED) != 0);
      unsigned first = count;
      uint8_t condition = body;
      for (;;) {
        uint8_t tail = shape->tail[condition - 1u];
        uint8_t yes = shape->yes[tail - 1u], no = shape->no[tail - 1u];
        /* A false final condition without else completes successfully. */
        uint16_t otherwise = no ? b->base[no - 1u] : success;
        if ((scheduled += 2) > shape->stage_count)
          return false;
        work[count++] =
            control_job(job, condition, b->base[yes - 1u], otherwise,
                        condition == body ? invoked : SHELL_STATUS_FAILURE);
        work[count++] =
            control_job(job, yes, success, failure, SHELL_STATUS_SUCCESS);
        work[count - 2u].tested_scope = true;
        work[count - 1u].tested_scope = tested;
        if (completion_slot) {
          work[count - 2u].completion_slot = completion_slot;
          work[count - 2u].if_links =
              LIST_IF_CONDITION | (no ? LIST_IF_HAS_NEXT : 0u);
          if (condition != body)
            work[count - 2u].incoming = 0;
          work[count - 1u].completion_slot = completion_slot;
          work[count - 1u].incoming = 0;
        }
        if (!no)
          break;
        if (!shape->tail[no - 1u]) {
          if (++scheduled > shape->stage_count)
            return false;
          work[count++] =
              control_job(job, no, success, failure,
                          completion_slot ? 0u : SHELL_STATUS_FAILURE);
          work[count - 1u].tested_scope = tested;
          work[count - 1u].completion_slot = completion_slot;
          break;
        }
        condition = no;
      }
      if (completion_slot) {
        /* Condition, then body, next condition/body: place these jobs in
         * source order when popped, using only existing worklist slots. */
        for (unsigned left = first, right = count - 1u; left < right;
             ++left, --right) {
          control_list_job_t swap = work[left];
          work[left] = work[right];
          work[right] = swap;
        }
        goto next_job;
      }
    }
    if (next_arm) {
      if (++scheduled > shape->stage_count)
        return false;
      job.head = next_arm;
      --job.remaining_arms;
      /* A later certified body is entered only on ordinary completion
       * of this one. The existing list summary keeps both status lanes
       * of a failed setup or an unknown command but excludes actual exits. */
      job.incoming = incoming;
      job.resume_flags = 0;
      work[count++] = job;
    } else if (job.if_links & LIST_IF_CONDITION) {
      work[count - 1u].incoming = incoming & SHELL_STATUS_SUCCESS;
      if (job.if_links & LIST_IF_HAS_NEXT)
        work[count - 2u].incoming = incoming & SHELL_STATUS_FAILURE;
      else if (incoming & SHELL_STATUS_FAILURE)
        work[job.completion_slot - 1u].incoming |= SHELL_STATUS_SUCCESS;
    } else if (job.completion_slot) {
      if (incoming && job.trailing_empty)
        incoming = SHELL_STATUS_SUCCESS;
      work[job.completion_slot - 1u].incoming |= incoming;
    }
  next_job:;
  }
  return emitted == shape->stage_count;
}

static SHELL_NONNULL(1) shell_flow_test_context_t
    control_test_context(const shell_flow_graph_t *flow, uint32_t owner,
                         bool command) {
  if (!flow->point_count || owner >= SHELL_DEP_MAX_NODES)
    return SHELL_FLOW_TEST_CONTEXT_UNKNOWN;
  unsigned shift = 4u * (owner % 2u) + 2u * command;
  return (
      shell_flow_test_context_t)((flow->tested_context[owner / 2u] >> shift) &
                                 3u);
}

shell_flow_test_context_t
shell_flow_stage_test_context(const shell_flow_graph_t *flow, uint32_t owner) {
  return control_test_context(flow, owner, false);
}

shell_flow_test_context_t
shell_flow_command_test_context(const shell_flow_graph_t *flow,
                                uint32_t owner) {
  return control_test_context(flow, owner, true);
}

static SHELL_NONNULL(1,
                     2) bool control_program_emit(const control_shape_t *shape,
                                                  shell_flow_graph_t *out,
                                                  bool fixed_errexit) {
  out->point_count = 0;
  memset(out->tested_context, 0, sizeof out->tested_context);
  memset(out->entry_scalar_alias_value, 0,
         sizeof out->entry_scalar_alias_value);
  memset(out->capture_producer, 0, sizeof out->capture_producer);
  control_builder_t build = {
      .out = out, .shape = shape, .fixed_errexit = fixed_errexit};
  uint16_t used = 3;
  bool has_termination = fixed_errexit && shape->stage_count != 0;
  out->points[SHELL_FLOW_ENTRY_ID] = (shell_flow_point_t){
      .kind = SHELL_FLOW_ENTRY, .owner = SHELL_FLOW_NO_OWNER};
  out->points[SHELL_FLOW_EXIT_SUCCESS_ID] = (shell_flow_point_t){
      .kind = SHELL_FLOW_EXIT_SUCCESS, .owner = SHELL_FLOW_NO_OWNER};
  out->points[SHELL_FLOW_EXIT_FAILURE_ID] = (shell_flow_point_t){
      .kind = SHELL_FLOW_EXIT_FAILURE, .owner = SHELL_FLOW_NO_OWNER};
  for (uint32_t i = 0; i < shape->owner_count; ++i) {
    control_stage_t recipe = shape->stages[i];
    if (recipe.kind == CONTROL_NONE)
      continue;
    /* The existing exit and replacement recipes keep their explicit
     * termination/handoff phases. A raw failure, if any, still enters the
     * ordinary fixed-errexit decision. Async and opaque scalar transfers
     * are separate option-sensitive projections, not flattened here. */
    if (fixed_errexit && (recipe.kind == CONTROL_ASYNC_LAUNCH ||
                          (shell_flow_is_scalar_store(recipe.kind) &&
                           recipe.kind != CONTROL_ENTRY_SCALAR_STORE &&
                           (recipe.flags & CONTROL_RETURNS_FAILURE))))
      return false;
    build.observes_incoming |= recipe.kind == CONTROL_SCOPED_EXIT &&
                               !shell_flow_returning_mask(recipe.flags);
    if (control_conditional(shape->connector[i]))
      out->points[used++] = (shell_flow_point_t){.owner = (uint8_t)i};
    build.base[i] = used;
    bool setup = recipe.flags & CONTROL_SETUP;
    if (setup && recipe.kind < CONTROL_LIST &&
        recipe.kind != CONTROL_PIPELINE) {
      if (recipe.kind == CONTROL_RETURN &&
          (recipe.flags & CONTROL_TEMP_OPTIND_WITH_FILE))
        out->points[used++] = (shell_flow_point_t){
            .owner = (uint8_t)i, .kind = SHELL_FLOW_FILE_SETUP};
      out->points[used++] = (shell_flow_point_t){
          .owner = (uint8_t)i,
          .kind = recipe.kind == CONTROL_RETURN &&
                          (recipe.flags & CONTROL_TEMP_OPTIND_SETUP)
                      ? SHELL_FLOW_TEMP_OPTIND_SETUP
                      : SHELL_FLOW_FILE_SETUP};
    }
    if (recipe.kind == CONTROL_ASYNC_LAUNCH) {
      out->points[used++] = (shell_flow_point_t){
          .owner = (uint8_t)i, .kind = SHELL_FLOW_ASYNC_LAUNCH};
      continue;
    }
    if (shell_flow_is_scalar_store(recipe.kind)) {
      if (!recipe.job_capture_document)
        return false;
      if (recipe.kind == CONTROL_ENTRY_SCALAR_STORE) {
        if (recipe.entry_value_document != recipe.job_capture_document)
          out->entry_scalar_alias_value[i] = recipe.entry_value_document;
        out->points[used++] = (shell_flow_point_t){
            .owner = (uint8_t)i,
            .kind = SHELL_FLOW_ENTRY_SCALAR_STORE,
            .entry_scalar_document =
                (uint8_t)(recipe.job_capture_document - 1u)};
        continue;
      }
      if (recipe.kind == CONTROL_CAPTURE_ASSIGNMENT) {
        out->capture_producer[i] = recipe.capture_producer;
        uint8_t document = (uint8_t)(recipe.job_capture_document - 1u);
        out->points[used++] =
            (shell_flow_point_t){.owner = (uint8_t)i,
                                 .kind = SHELL_FLOW_CAPTURE_ATTEMPT,
                                 .capture_document = document};
        out->points[used++] =
            (shell_flow_point_t){.owner = (uint8_t)i,
                                 .kind = SHELL_FLOW_CAPTURE_SUCCESS,
                                 .capture_document = document};
        continue;
      }
      out->points[used++] =
          (shell_flow_point_t){.owner = (uint8_t)i, .kind = SHELL_FLOW_ROUTE};
      out->points[used++] = (shell_flow_point_t){
          .owner = (uint8_t)i,
          .kind = recipe.kind == CONTROL_JOB_CAPTURE ? SHELL_FLOW_JOB_CAPTURE
                  : recipe.kind == CONTROL_OPTIND_RESET
                      ? SHELL_FLOW_OPTIND_RESET
                      : SHELL_FLOW_DECIMAL_CAPTURE_SAVE,
          .job_capture_document = (uint8_t)(recipe.job_capture_document - 1u)};
      continue;
    }
    if (recipe.kind == CONTROL_REDIRECT_ONLY) {
      out->points[used++] = (shell_flow_point_t){
          .owner = (uint8_t)i, .kind = SHELL_FLOW_SETUP_COMPLETE};
      continue;
    }
    if (recipe.kind == CONTROL_PIPELINE) {
      used = control_pipeline_points(out, used, recipe, (uint8_t)i,
                                     shape->pipeline_phase_owner[i]);
      continue;
    }
    if (recipe.kind == CONTROL_PREDICATE) {
      uint8_t status = shell_flow_returning_mask(recipe.flags);
      if (recipe.flags & CONTROL_NEGATED)
        status = shell_status_invert(status);
      out->points[used++] = (shell_flow_point_t){.owner = (uint8_t)i,
                                                 .kind = SHELL_FLOW_PREDICATE,
                                                 .returning_status = status};
      continue;
    }
    if (recipe.kind == CONTROL_SUBSHELL &&
        (recipe.flags & CONTROL_SCOPE_RESTORE)) {
      if (setup)
        out->points[used++] = (shell_flow_point_t){
            .owner = (uint8_t)i, .kind = SHELL_FLOW_FILE_SETUP};
      out->points[used++] = (shell_flow_point_t){
          .owner = (uint8_t)i, .kind = SHELL_FLOW_SCOPE_ENTRY};
      out->points[used++] =
          (shell_flow_point_t){.owner = (uint8_t)i,
                               .kind = SHELL_FLOW_SCOPE_RESTORE,
                               .returning_status = SHELL_STATUS_SUCCESS};
      out->points[used++] =
          (shell_flow_point_t){.owner = (uint8_t)i,
                               .kind = SHELL_FLOW_SCOPE_RESTORE,
                               .returning_status = SHELL_STATUS_FAILURE};
      continue;
    }
    if (recipe.kind >= CONTROL_LIST) {
      if (setup)
        out->points[used++] = (shell_flow_point_t){
            .owner = (uint8_t)i, .kind = SHELL_FLOW_FILE_SETUP};
      bool status_case =
          control_status_case_pair(recipe) ||
          control_status_case_chain(recipe) ||
          (recipe.kind == CONTROL_CASE && recipe.case_status_literal &&
           recipe.case_bodies == 1u && (recipe.flags & CONTROL_EMPTY_CASE));
      out->points[used++] = (shell_flow_point_t){
          .owner = (uint8_t)i,
          .kind = status_case ? SHELL_FLOW_STATUS_CASE
                  : setup     ? SHELL_FLOW_SETUP_COMPLETE
                              : SHELL_FLOW_ROUTE,
          .case_status_value =
              status_case ? (uint8_t)(recipe.case_status_literal - 1u) : 0u};
      unsigned outcomes =
          recipe.kind == CONTROL_CASE ? control_case_outcomes(recipe) : 1u;
      /* Each extra route is backed by a distinct nonempty direct body.
       * Bodies belong to only one group, so this stays within the point bound.
       */
      for (unsigned routed = 2; routed < outcomes; ++routed) {
        shell_flow_point_t router = {.owner = (uint8_t)i};
        if (control_status_case_chain(recipe)) {
          router.kind = SHELL_FLOW_STATUS_CASE;
          router.case_status_value =
              (uint8_t)(recipe.case_status_secondary - 1u);
        }
        out->points[used++] = router;
      }
      continue;
    }
    out->points[used++] =
        (shell_flow_point_t){.owner = (uint8_t)i, .kind = SHELL_FLOW_INVOKE};
    has_termination |= recipe.kind == CONTROL_MAY_EXIT ||
                       recipe.kind == CONTROL_REPLACE ||
                       recipe.kind == CONTROL_MUST_EXIT;
    if (recipe.kind == CONTROL_REPLACE) {
      out->points[used++] = (shell_flow_point_t){
          .owner = (uint8_t)i, .kind = SHELL_FLOW_PROCESS_HANDOFF};
      out->points[used++] = (shell_flow_point_t){.owner = (uint8_t)i};
    }
    if (recipe.kind == CONTROL_RETURN &&
        (recipe.flags & CONTROL_RETURNS_SUCCESS))
      out->points[used++] = (shell_flow_point_t){
          .owner = (uint8_t)i, .kind = SHELL_FLOW_RETURN_SUCCESS};
    if (recipe.kind == CONTROL_MAY_EXIT || recipe.kind == CONTROL_REPLACE ||
        (recipe.kind == CONTROL_RETURN &&
         (recipe.flags & CONTROL_RETURNS_FAILURE)))
      out->points[used++] = (shell_flow_point_t){
          .owner = (uint8_t)i, .kind = SHELL_FLOW_RETURN_FAILURE};
  }
  /* A replacement stage uses at most six points including setup and a
   * connector. The first stage has no connector, leaving room for the
   * shared termination sink. */
  if (has_termination) {
    build.terminated = used;
    out->points[used++] = (shell_flow_point_t){
        .kind = SHELL_FLOW_EXIT_TERMINATED, .owner = SHELL_FLOW_NO_OWNER};
  }
  control_link(out, SHELL_FLOW_ENTRY_ID,
               shape->head ? build.base[shape->head - 1u]
                           : SHELL_FLOW_EXIT_SUCCESS_ID);
  if (!control_lists(&build, SHELL_FLOW_EXIT_SUCCESS_ID,
                     SHELL_FLOW_EXIT_FAILURE_ID))
    return false;
  memcpy(out->read_process_framing, shape->read_process_framing,
         sizeof out->read_process_framing);
  memcpy(out->owner_parent, shape->owner_parent, sizeof out->owner_parent);
  out->point_count = used;
  for (uint32_t owner = 0; owner < shape->owner_count; ++owner) {
    uint8_t head = shape->pipeline_head[owner];
    if (!head)
      continue;
    shell_flow_test_context_t context =
        shell_flow_owner_contains(&shape->pipeline_tail, (uint8_t)owner)
            ? shell_flow_stage_test_context(out, head - 1u)
            : SHELL_FLOW_TEST_CONTEXT_TESTED;
    control_set_test_context(out, owner, true, context);
  }
  return true;
}

bool shell_flow_program_emit(const control_shape_t *shape,
                             shell_flow_graph_t *out) {
  return control_program_emit(shape, out, false);
}

bool shell_flow_program_emit_fixed_errexit(const control_shape_t *shape,
                                           shell_flow_graph_t *out) {
  return control_program_emit(shape, out, true);
}
