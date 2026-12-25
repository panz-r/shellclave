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

/* Three-target budget, one representative family per subset width. The
 * singleton family keeps up to four distinct names. For pairs a depth-two
 * binary tree keeps one pair per subtree. Child j only accepts pairs
 * avoiding member j of its parent's pair. Against a forbidden set F of
 * at most two names, either the root avoids F, or descend past one member
 * in F and remove it from the test. Induction proves that nonempty
 * disjoint alternatives survive compression, never combining two paths.
 *
 * For triples only one forbidden name remains. Their intersection and a
 * presence bit suffice, as for the existing two-target pair summary. A
 * merge only fills empty representative slots or shrinks an intersection,
 * so a cyclic point has finitely many constant-cost state changes. */
typedef struct {
  uint8_t singles[4], pairs[7][2], common[3];
  bool triples;
} shell_budget_three_t;

static inline SHELL_NONNULL(1) bool shell_budget_three_single(
    shell_budget_three_t *s, uint8_t x) {
  for (unsigned j = 0; j < 4; ++j) {
    if (s->singles[j] == x)
      return false;
    if (!s->singles[j]) {
      s->singles[j] = x;
      return true;
    }
  }
  return false;
}

static inline SHELL_NONNULL(1) bool shell_budget_three_pair(
    shell_budget_three_t *s, unsigned slot, uint8_t a, uint8_t b) {
  uint8_t *pair = s->pairs[slot];
  if (!pair[0]) {
    pair[0] = a;
    pair[1] = b;
    return true;
  }
  bool changed = false;
  if (slot < 3)
    for (unsigned j = 0; j < 2; ++j)
      if (pair[j] != a && pair[j] != b)
        changed |= shell_budget_three_pair(s, 2u * slot + 1u + j, a, b);
  return changed;
}

static inline SHELL_NONNULL(1) bool shell_budget_three_triple(
    shell_budget_three_t *s, uint8_t a, uint8_t b, uint8_t c) {
  if (!s->triples) {
    s->triples = true;
    s->common[0] = a;
    s->common[1] = b;
    s->common[2] = c;
    return true;
  }
  bool changed = false;
  for (unsigned j = 0; j < 3; ++j) {
    uint8_t x = s->common[j];
    if (x && x != a && x != b && x != c) {
      s->common[j] = 0;
      changed = true;
    }
  }
  return changed;
}

static inline SHELL_NONNULL(1) bool shell_budget_three_visit(
    shell_budget_three_t *s, uint8_t x) {
  if (!x)
    return true;
  if (s->triples && s->common[0] != x && s->common[1] != x && s->common[2] != x)
    return false;
  /* Transfer high to low so an observation is not used twice. Keeping
   * smaller subsets is sound: a single real trace contains each subset. */
  for (unsigned j = 0; j < 7; ++j) {
    uint8_t a = s->pairs[j][0], b = s->pairs[j][1];
    if (a && a != x && b != x)
      shell_budget_three_triple(s, a, b, x);
  }
  for (unsigned j = 0; j < 4 && s->singles[j]; ++j)
    if (s->singles[j] != x)
      shell_budget_three_pair(s, 0, s->singles[j], x);
  shell_budget_three_single(s, x);
  return true;
}

static inline SHELL_NONNULL(1, 2) bool shell_budget_three_merge(
    shell_budget_three_t *dst, const shell_budget_three_t *src) {
  bool changed = false;
  if (src->triples)
    changed |= shell_budget_three_triple(dst, src->common[0], src->common[1],
                                         src->common[2]);
  for (unsigned j = 0; j < 7; ++j)
    if (src->pairs[j][0])
      changed |=
          shell_budget_three_pair(dst, 0, src->pairs[j][0], src->pairs[j][1]);
  for (unsigned j = 0; j < 4 && src->singles[j]; ++j)
    changed |= shell_budget_three_single(dst, src->singles[j]);
  return changed;
}

#endif
