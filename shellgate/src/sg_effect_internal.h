#ifndef SG_EFFECT_INTERNAL_H
#define SG_EFFECT_INTERNAL_H

#include "shell_depgraph_internal.h"
#include "shellgate.h"

typedef struct sg_effect_plan sg_effect_plan_t;

sg_error_t sg_effect_compile(const sg_effect_rule_t *rules, size_t count,
                             sg_effect_plan_t **out) SHELL_NONNULL(3);
/* NULL arguments selects the conservative retained-graph path. */
sg_error_t sg_effect_eval(const sg_effect_plan_t *plan,
                          const shell_dep_graph_t *graph,
                          sg_effect_result_t *out,
                          const shell_command_arguments_t *arguments)
    SHELL_NONNULL(1, 2, 3);

enum {
  SG_CAPTURE_LAUNCH_AUX = 1u << 0,
  SG_CAPTURE_LAUNCH_STDIN = 1u << 1,
  SG_CAPTURE_OUTPUT_OPENS = 1u << 2,
  SG_CAPTURE_LAUNCH_ENV = 1u << 3,
  SG_CAPTURE_LAUNCH_OUTPUT_RELATION = 1u << 4,
  SG_CAPTURE_INPUT_OPENS = 1u << 5,
  SG_CAPTURE_LAUNCH_OUTPUT_FILES = 1u << 6,
  SG_CAPTURE_LAUNCH_PIPELINE = 1u << 7,
};
/* NULL denotes an empty plan, which needs no launch facts. */
uint8_t sg_effect_launch_captures(const sg_effect_plan_t *plan);

/* One order for argv outcomes, effects, and floors. */
int sg_verdict_rank(sg_verdict_t verdict);

#endif
