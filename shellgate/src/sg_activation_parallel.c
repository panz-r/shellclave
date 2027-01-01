#include "sg_activation_internal.h"
#include <string.h>
/* The x coefficient is identical in either order. The two constant
terms fit in int64_t even for INT32_MIN. Do not subtract them. */
static SHELL_NONNULL(1, 2) bool commute(const sg_parallel_event_t *a,
                                        const sg_parallel_event_t *b) {
  if (a->flags) {
    const sg_act_flags_t *x = a->flags, *y = b->flags;
    return !((x->set & y->clear) | (y->set & x->clear) |
             ((x->set | x->clear) & y->read) | ((y->set | y->clear) & x->read));
  }
  if (a->map) {
    const unsigned char *x = a->map->next, *y = b->map->next;
    for (unsigned j = 0; j < a->map->count; ++j)
      if (a->map->domain && !(a->map->domain & (UINT64_C(1) << j)))
        continue;
      else if (x[y[j]] != y[x[j]] ||
               (a->map->observe &&
                a->map->observe[j] != a->map->observe[y[j]]) ||
               (b->map->observe && b->map->observe[j] != b->map->observe[x[j]]))
        return false;
    return true;
  }
  return (int64_t)a->scale * b->offset + a->offset ==
         (int64_t)b->scale * a->offset + b->offset;
}
static SHELL_NONNULL(1, 3) bool integer(const char *s, shell_source_span_t word,
                                        int32_t *value) {
  if (!word.length)
    return false;
  const char *v = s + word.start;
  bool neg = *v == '-';
  unsigned j = neg;
  if (j == word.length || (v[j] == '0' && (neg || word.length - j > 1)))
    return false;
  uint32_t x = 0, limit = (uint32_t)INT32_MAX + (unsigned)neg;
  for (; j < word.length; ++j) {
    unsigned d = (unsigned)(v[j] - '0');
    if (d > 9 || x > (limit - d) / 10u)
      return false;
    x = 10u * x + d;
  }
  *value = (int32_t)(neg ? -(int64_t)x : (int64_t)x);
  return true;
}
static SHELL_NONNULL(1, 2) const sg_act_update_t *variant(
    const shell_act_request_t *r, const sg_act_update_t *x) {
  if (x->selector > r->args.count || x->family || x->scale || x->offset ||
      x->map || x->flags || x->value || x->suffix || x->partition ||
      x->otherwise || x->commits)
    return NULL;
  shell_source_span_t key = r->args.fields[x->selector - 1];
  size_t lo = 0, hi = x->count;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    const sg_act_variant_t *v = x->variants + mid;
    size_t n = key.length < v->key.length ? key.length : v->key.length;
    int c = n ? memcmp(r->source + key.start, v->key.data, n) : 0;
    if (!c)
      c = (key.length > v->key.length) - (key.length < v->key.length);
    if (!c)
      return v->update;
    if (c < 0)
      hi = mid;
    else
      lo = mid + 1;
  }
  return NULL;
}
shell_dep_error_t sg_parallel_apply(sg_parallel_t *p,
                                    const sg_act_parallel_t *q,
                                    const shell_act_request_t *r,
                                    const sg_act_selection_t *f,
                                    sg_act_result_t *result) {
  const sg_act_update_t *x = f->update;
  if (!x || r->stage || f->helper)
    return SHELL_DEP_EUNMODELED;
  if (x->selector) {
    if (x->count > SG_EFFECT_MAX_RULES)
      return SHELL_DEP_ETRUNC;
    x = variant(r, x);
    if (!x || x->selector)
      return SHELL_DEP_EUNMODELED;
  }
  if (!x->family)
    return SHELL_DEP_OK;
  if (!f->keyed || !f->key.length)
    return SHELL_DEP_EUNMODELED;
  if (x->commits
          ? !(x->commits->bits[f->raw / 64u] & (UINT64_C(1) << (f->raw % 64u)))
          : f->raw) {
    if (!x->otherwise)
      return SHELL_DEP_OK;
    const sg_act_update_t *alt = x->otherwise;
    if (alt->family != x->family || alt->otherwise || alt->commits ||
        alt->selector)
      return SHELL_DEP_EUNMODELED;
    x = alt;
  }
  sg_parallel_event_t e = {.key = f->key,
                           .worker = r->worker,
                           .ordinal = r->ordinal,
                           .family = x->family,
                           .scale = x->scale,
                           .offset = x->offset};
  if (x->partition) {
    if (x->partition > r->args.count)
      return SHELL_DEP_EUNMODELED;
    e.partition = r->args.fields[x->partition - 1];
    if (!e.partition.length)
      return SHELL_DEP_EUNMODELED;
  }
  if (x->flags) {
    if (x->map || x->scale || x->offset || x->value ||
        (x->flags->set & x->flags->clear))
      return SHELL_DEP_EUNMODELED;
    e.flags = x->flags;
  }
  if (x->map) {
    if (x->scale || x->offset || x->value || !x->map->count)
      return SHELL_DEP_EUNMODELED;
    if (x->map->count > 64)
      return SHELL_DEP_ETRUNC;
    for (unsigned j = 0; j < x->map->count; ++j)
      if (x->map->next[j] >= x->map->count)
        return SHELL_DEP_EUNMODELED;
    uint64_t domain = x->map->domain;
    if (domain && x->map->count < 64 && (domain >> x->map->count))
      return SHELL_DEP_EUNMODELED;
    for (unsigned j = 0; j < x->map->count; ++j)
      if ((domain & (UINT64_C(1) << j)) &&
          !(domain & (UINT64_C(1) << x->map->next[j])))
        return SHELL_DEP_EUNMODELED;
    e.map = x->map;
  }
  if (x->value &&
      (x->value > r->args.count ||
       !integer(r->source, r->args.fields[x->value - 1], &e.offset)))
    return SHELL_DEP_EUNMODELED;
  unsigned keep = 0;
  for (unsigned j = 0; j < p->count; ++j)
    if (r->live & (UINT32_C(1) << (p->events[j].worker - 1)))
      p->events[keep++] = p->events[j];
  p->count = keep;
  unsigned first = f->key_field - 1u,
           limit = x->suffix ? r->args.count : first + 1u;
  for (unsigned k = first; k < limit; ++k) {
    e.key = r->args.fields[k];
    if (!e.key.length)
      return SHELL_DEP_EUNMODELED;
    for (unsigned j = first; j < k; ++j) {
      shell_source_span_t prev = r->args.fields[j];
      if (prev.length == e.key.length &&
          !memcmp(r->source + prev.start, r->source + e.key.start,
                  e.key.length))
        return SHELL_DEP_EUNMODELED;
    }
    uint32_t owners = 0;
    for (unsigned i = 0; i < p->count; ++i) {
      const sg_parallel_event_t *other = p->events + i;
      if (other->worker == e.worker ||
          !(r->live & (UINT32_C(1) << (other->worker - 1))) ||
          other->family != e.family || other->key.length != e.key.length ||
          memcmp(r->source + other->key.start, r->source + e.key.start,
                 e.key.length))
        continue;
      if (!!other->partition.length != !!e.partition.length)
        return SHELL_DEP_EUNMODELED;
      if (other->partition.length != e.partition.length ||
          memcmp(r->source + other->partition.start,
                 r->source + e.partition.start, e.partition.length))
        continue;
      if (!!other->flags != !!e.flags || !!other->map != !!e.map ||
          (e.map && (e.map->count != other->map->count ||
                     e.map->domain != other->map->domain)))
        return SHELL_DEP_EUNMODELED;
      owners |= UINT32_C(1) << (other->worker - 1);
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
    unsigned width = 1;
    for (; owners; owners &= owners - 1u)
      ++width;
    if (width > result->peak_width)
      result->peak_width = width;
    if (q->limit_width && width > q->width && result->finding == SG_ACT_CLEAR) {
      result->finding = SG_ACT_PARALLEL_WIDTH;
      result->site = r->site;
      result->ordinal = r->ordinal;
      result->current_worker = e.worker;
    }
    /* Parent operations precede later submissions. Workers stay visible
    until the corresponding wait, not merely through lexical completion. */
    if (r->worker) {
      if (p->count == SHELL_ACT_EVENTS)
        return SHELL_DEP_ETRUNC;
      p->events[p->count++] = e;
    }
  }
  return SHELL_DEP_OK;
}
