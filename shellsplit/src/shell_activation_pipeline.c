#include "shell_activation_internal.h"
#include <string.h>

static unsigned result_index(const unsigned char *v, unsigned n,
                             bool pipefail) {
  while (pipefail && n > 1 && !v[n - 1])
    --n;
  return n - 1;
}
unsigned char act_pipe_result(const unsigned char *v, unsigned n,
                              bool pipefail) {
  return v[result_index(v, n, pipefail)];
}
void act_pipe_finish(act_pipe_run_t *run) {
  run->failures = 0;
  for (unsigned j = 0; j < run->count; j++)
    if (run->bytes[j])
      run->failures |= 1u << j;
  run->raw = act_pipe_result(run->bytes, run->count, run->pipefail);
  run->exposed = run->negated ? (unsigned char)!run->raw : run->raw;
  run->masked = run->failures && !run->exposed;
}
/* Pipeline lowering. */
