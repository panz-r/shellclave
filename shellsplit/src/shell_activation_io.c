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
void act_fd_open(shell_act_fds_t *f, unsigned dst, shell_act_access_t mode,
                 shell_source_span_t path, unsigned serial) {
  f->slot[dst] = (shell_act_fd_t){.origin = SHELL_ACT_FDS + serial,
                                  .path = path,
                                  .mode = mode,
                                  .readable = mode == SHELL_ACT_INPUT ||
                                              mode == SHELL_ACT_UPDATE,
                                  .writable = mode != SHELL_ACT_INPUT};
}
shell_dep_error_t act_fd_target(const act_jobs_t *jobs, const char *s,
                                act_word_t word, shell_act_args_t args,
                                shell_source_span_t *out) {
  if (word.role != ACT_LITERAL && word.role != ACT_NAMED &&
      word.role != ACT_INDEX)
    return SHELL_DEP_EUNMODELED;
  act_values_t values;
  shell_dep_error_t st =
      act_expand_bound(jobs, s, &word, 1, args, NULL, &values);
  if (st != SHELL_DEP_OK)
    return st;
  if (values.count != 1)
    return SHELL_DEP_EUNMODELED;
  *out = values.fields[0];
  return SHELL_DEP_OK;
}
shell_dep_error_t act_try_open(shell_act_fds_t *f, const shell_act_io_t *io,
                               const shell_act_open_t *q, bool *ok) {
  if (!io->resolve)
    return SHELL_DEP_EUNMODELED;
  shell_dep_error_t st = io->resolve(q, ok, io->context);
  if (st == SHELL_DEP_OK && *ok)
    act_fd_open(f, q->dst, q->mode, q->path, q->serial);
  return st;
}
/* IO lowering. */
