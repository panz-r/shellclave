#ifndef SHELL_FLOW_BUDGET_INTERNAL_H
#define SHELL_FLOW_BUDGET_INTERNAL_H

#include <stdbool.h>
#include <stdint.h>

#include "shell_flow.h"

/* A path history with two identities can accept a new label precisely when
 * every represented pair contains that label. Store the intersection, not a
 * union of identities from separate paths. Presence distinguishes an empty
 * intersection of real pairs from there being no pair at all. */
typedef struct {
  uint8_t a, b;
  bool present;
} shell_budget_pairs_t;

static inline SHELL_NONNULL(1) bool shell_budget_pair_contains(
    const shell_budget_pairs_t *pairs, uint8_t label) {
  return pairs->a == label || pairs->b == label;
}

static inline SHELL_NONNULL(1) bool shell_budget_merge_pairs(
    shell_budget_pairs_t *dst, shell_budget_pairs_t src) {
  if (!src.present)
    return false;
  if (!dst->present) {
    *dst = src;
    return true;
  }
  uint8_t a = dst->a, b = dst->b;
  dst->a = a && shell_budget_pair_contains(&src, a) ? a : 0;
  dst->b = b && shell_budget_pair_contains(&src, b) ? b : 0;
  return dst->a != a || dst->b != b;
}

/* At the next labelled point, only the number of singleton histories
 * excluding that point's label matters: zero, one with an exact identity,
 * or more than one. Retain at most two names, saturating on a third. */
typedef struct {
  uint8_t a, b;
  bool many;
} shell_budget_singles_t;

static inline SHELL_NONNULL(1) bool shell_budget_add_single(
    shell_budget_singles_t *dst, uint8_t label) {
  if (!label || dst->many || dst->a == label || dst->b == label)
    return false;
  if (!dst->a)
    dst->a = label;
  else if (!dst->b)
    dst->b = label;
  else
    dst->many = true;
  return true;
}

static inline SHELL_NONNULL(1) bool shell_budget_merge_singles(
    shell_budget_singles_t *dst, shell_budget_singles_t src) {
  if (dst->many)
    return false;
  if (src.many) {
    dst->many = true;
    return true;
  }
  bool changed = shell_budget_add_single(dst, src.a);
  return shell_budget_add_single(dst, src.b) || changed;
}

/* Return the intersection of all newly formed pairs {old, label}. */
static inline shell_budget_pairs_t
shell_budget_pair_with(shell_budget_singles_t singles, uint8_t label) {
  if (singles.many)
    return (shell_budget_pairs_t){label, 0, true};
  uint8_t a = singles.a == label ? 0 : singles.a;
  uint8_t b = singles.b == label ? 0 : singles.b;
  return (shell_budget_pairs_t){label, a && b ? 0 : a | b, a || b};
}

typedef struct {
  shell_budget_pairs_t pairs;
  shell_budget_singles_t singles;
} shell_budget_two_t;

/* Called only on a reached point. The empty root history has no labels.
 * Recording the current label as a singleton is safe even if all actual
 * histories now have two labels: that singleton is a subset of a witnessed
 * history, and later appends can only grow the witnessed history too. */
static inline SHELL_NONNULL(1) bool shell_budget_two_visit(
    shell_budget_two_t *state, uint8_t label) {
  if (!label)
    return true;
  if (state->pairs.present && !shell_budget_pair_contains(&state->pairs, label))
    return false;
  shell_budget_merge_pairs(&state->pairs,
                           shell_budget_pair_with(state->singles, label));
  state->singles = (shell_budget_singles_t){.a = label};
  return true;
}

static inline SHELL_NONNULL(1) bool shell_budget_two_merge(
    shell_budget_two_t *dst, shell_budget_two_t src) {
  bool changed = shell_budget_merge_pairs(&dst->pairs, src.pairs);
  return shell_budget_merge_singles(&dst->singles, src.singles) || changed;
}

#endif
