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
static shell_act_fd_t endpoint(unsigned link, bool read) {
  return (shell_act_fd_t){.mode = SHELL_ACT_PIPE,
                          .link = link,
                          .readable = read,
                          .writable = !read,
                          .origin = SHELL_ACT_FDS + ACT_STEPS + ACT_JOBS +
                                    2u * link + (unsigned)read};
}
void act_pipe_bind(shell_act_fds_t *fds, unsigned run, unsigned at,
                   unsigned count) {
  unsigned base = (run - 1u) * SHELL_ACT_STAGES;
  if (at)
    fds->slot[0] = endpoint(base + at, true);
  if (at + 1 < count)
    fds->slot[1] = endpoint(base + at + 1, false);
}
unsigned act_pipe_mask(const shell_act_fds_t *fds, unsigned link, bool read) {
  unsigned mask = 0;
  for (unsigned i = 0; i < SHELL_ACT_FDS; i++) {
    const shell_act_fd_t *f = fds->slot + i;
    if (f->mode == SHELL_ACT_PIPE && f->link == link && f->readable == read)
      mask |= 1u << i;
  }
  return mask;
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
