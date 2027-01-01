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
bool act_fd_dup(shell_act_fds_t *f, unsigned dst, unsigned src) {
  if (!f->slot[src].origin)
    return false;
  f->slot[dst] = f->slot[src];
  return true;
}
void act_fd_close(shell_act_fds_t *f, unsigned dst) {
  f->slot[dst] = (shell_act_fd_t){0};
}
bool act_fd_move(shell_act_fds_t *f, unsigned dst, unsigned src) {
  if (!act_fd_dup(f, dst, src))
    return false;
  act_fd_close(f, src);
  return true;
}
/* IO lowering. */
