#include "shell_activation_internal.h"
#include <string.h>

shell_dep_error_t act_fd_seed(unsigned read_mask, unsigned write_mask,
                              shell_act_fds_t *out) {
  if ((read_mask | write_mask) >> SHELL_ACT_FDS)
    return SHELL_DEP_EUNMODELED;
  shell_act_fds_t f = {0};
  for (unsigned i = 0; i < SHELL_ACT_FDS; i++) {
    unsigned bit = 1u << i;
    if ((read_mask | write_mask) & bit)
      f.slot[i] = (shell_act_fd_t){.origin = i + 1,
                                   .readable = (read_mask & bit) != 0,
                                   .writable = (write_mask & bit) != 0};
  }
  *out = f;
  return SHELL_DEP_OK;
}
/* IO lowering. */
