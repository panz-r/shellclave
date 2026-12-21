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

#endif
