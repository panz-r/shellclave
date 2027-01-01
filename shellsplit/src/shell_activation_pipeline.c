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
/* Pipeline lowering. */
