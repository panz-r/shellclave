#ifndef SG_EFFECT_INTERNAL_H
#define SG_EFFECT_INTERNAL_H

#include "shellgate.h"

typedef struct sg_effect_plan sg_effect_plan_t;

sg_error_t sg_effect_compile(const sg_effect_rule_t *rules, size_t count,
                             sg_effect_plan_t **out) SHELL_NONNULL(3);
sg_error_t sg_effect_eval(const sg_effect_plan_t *plan,
                          const shell_dep_graph_t *graph,
                          sg_effect_result_t *out) SHELL_NONNULL(1, 2, 3);

/* NULL denotes an empty plan. */
bool sg_effect_needs_launch_fds(const sg_effect_plan_t *plan);

/* One order for argv outcomes, effects, and floors. */
int sg_verdict_rank(sg_verdict_t verdict);

#endif
