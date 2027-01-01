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
  unsigned at = result_index(run->bytes, run->count, run->pipefail);
  run->selected = at + 1u;
  run->raw = run->bytes[at];
  run->exposed = run->negated ? (unsigned char)!run->raw : run->raw;
  run->masked = run->failures && !run->exposed;
}
shell_dep_error_t act_pipe_shape(const act_program_t *p, unsigned begin,
                                 unsigned end) {
  if (end - begin < 2)
    return SHELL_DEP_EUNMODELED;
  if (end - begin > SHELL_ACT_STAGES)
    return SHELL_DEP_ETRUNC;
  for (unsigned i = begin; i < end; i++) {
    const act_op_t *op = p->ops + i;
    if ((op->kind != ACT_REQUEST && op->kind != ACT_FIXED &&
         op->kind != ACT_OPTIONS && op->kind != ACT_MASK &&
         op->kind != ACT_CD && op->kind != ACT_PERSIST) ||
        op->negated || op->background || op->end || op->incoming != ACT_ALWAYS)
      return SHELL_DEP_EUNMODELED;
  }
  return SHELL_DEP_OK;
}
shell_dep_error_t act_pipe_scalar(const shell_act_pipeline_t *run, int index,
                                  bool count, unsigned char *out) {
  if (count) {
    *out = (unsigned char)run->count;
    return SHELL_DEP_OK;
  }
  if (index < 0)
    index += (int)run->count;
  if (index < 0 || (unsigned)index >= run->count)
    return SHELL_DEP_EUNMODELED;
  *out = run->bytes[index];
  return SHELL_DEP_OK;
}
shell_dep_error_t act_member(const shell_act_pipeline_t *run, bool fresh,
                             unsigned index, bool reverse, bool count,
                             act_member_t *out) {
  if (!fresh || !run->identity || !index || index > run->count)
    return SHELL_DEP_EUNMODELED;
  unsigned stage = reverse ? run->count - index + 1u : index;
  unsigned char byte;
  shell_dep_error_t st = act_pipe_scalar(run, (int)stage - 1, count, &byte);
  if (st != SHELL_DEP_OK)
    return st;
  *out = (act_member_t){.byte = byte,
                        .pipeline = run->identity,
                        .stage = count ? 0 : stage,
                        .source = count ? 0 : run->requests[stage - 1u]};
  return SHELL_DEP_OK;
}
bool act_pipe_link(const char *s, unsigned pos, unsigned end, bool *both,
                   unsigned *after) {
  if (pos == end || s[pos++] != '|' || (pos < end && s[pos] == '|'))
    return false;
  bool merge = pos < end && s[pos] == '&';
  if (merge)
    ++pos;
  while (pos < end && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\n'))
    ++pos;
  if (pos == end || s[pos] == ';' || s[pos] == '|' || s[pos] == '&')
    return false;
  *both = merge;
  *after = pos;
  return true;
}
shell_dep_error_t act_pipe_group(act_program_t *p, unsigned first,
                                 act_link_t incoming, bool negated) {
  if (p->count == ACT_OPS)
    return SHELL_DEP_ETRUNC;
  shell_dep_error_t st = act_pipe_shape(p, first, p->count);
  if (st != SHELL_DEP_OK)
    return st;
  shell_source_span_t site = p->ops[first].site,
                      last = p->ops[p->count - 1].site;
  site.length = last.start + last.length - site.start;
  memmove(p->ops + first + 1, p->ops + first,
          (p->count - first) * sizeof *p->ops);
  ++p->count;
  p->ops[first] = (act_op_t){.kind = ACT_PIPELINE,
                             .site = site,
                             .incoming = incoming,
                             .negated = negated,
                             .end = p->count};
  return SHELL_DEP_OK;
}
/* Pipeline lowering. */
