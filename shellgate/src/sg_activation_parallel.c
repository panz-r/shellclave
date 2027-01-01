#include "sg_activation_internal.h"
#include <string.h>
/* The x coefficient is identical in either order. The two constant
terms fit in int64_t even for INT32_MIN. Do not subtract them. */
static SHELL_NONNULL(1, 2) bool commute(const sg_parallel_event_t *a,
                                        const sg_parallel_event_t *b) {
  return (int64_t)a->scale * b->offset + a->offset ==
         (int64_t)b->scale * a->offset + b->offset;
}
shell_dep_error_t sg_parallel_apply(sg_parallel_t *p,
                                    const sg_act_parallel_t *q,
                                    const shell_act_request_t *r,
                                    const sg_act_selection_t *f,
                                    sg_act_result_t *result) {
  const sg_act_update_t *x = f->update;
  if (!x || r->stage || f->helper)
    return SHELL_DEP_EUNMODELED;
  if (!x->family)
    return SHELL_DEP_OK;
  if (!f->keyed || !f->key.length)
    return SHELL_DEP_EUNMODELED;
  if (f->raw)
    return SHELL_DEP_OK;
  sg_parallel_event_t e = {.key = f->key,
                           .worker = r->worker,
                           .ordinal = r->ordinal,
                           .family = x->family,
                           .scale = x->scale,
                           .offset = x->offset};
  for (unsigned i = 0; i < p->count; ++i) {
    const sg_parallel_event_t *other = p->events + i;
    if (other->worker == e.worker ||
        !(r->live & (UINT32_C(1) << (other->worker - 1))) ||
        other->family != e.family || other->key.length != e.key.length ||
        memcmp(r->source + other->key.start, r->source + e.key.start,
               e.key.length))
      continue;
    ++result->overlaps;
    if (result->finding == SG_ACT_CLEAR &&
        (q->exclusive || !commute(other, &e))) {
      result->finding = SG_ACT_PARALLEL_ORDER;
      result->site = r->site;
      result->ordinal = r->ordinal;
      result->other_ordinal = other->ordinal;
      result->prior_worker = other->worker;
      result->current_worker = e.worker;
    }
  }
  /* Parent operations precede later submissions. Workers stay visible
  until the corresponding wait, not merely through lexical completion. */
  if (r->worker)
    p->events[p->count++] = e;
  return SHELL_DEP_OK;
}
