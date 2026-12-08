#ifndef SHELLGATE_EVAL_BUFFER_INTERNAL_H
#define SHELLGATE_EVAL_BUFFER_INTERNAL_H

#include "../../shellsplit/src/shell_depgraph_internal.h"
#include "shell_source.h"

/* Allow for repeated source text, netargv framing and resolved arguments.
 * The retained arena size supplies a source-relative allowance for rendered
 * arguments. Shared bindings can produce additional result output. */
static inline size_t sg_eval_result_size_hint(size_t command_length) {
  const size_t overhead = 512 + 2 * DEP_SCRIPT_UNROLL_LIMIT;
  const size_t source_factor = 4 * DEP_SCRIPT_UNROLL_LIMIT;
  size_t source_size;
  if (!shell_source_workspace_size(command_length, &source_size) ||
      command_length > (SIZE_MAX - overhead) / source_factor)
    return SIZE_MAX;
  size_t output_size = command_length * source_factor + overhead;
  if (source_size > (SIZE_MAX - output_size) / 5)
    return SIZE_MAX;
  return output_size + source_size * 5;
}

#endif
