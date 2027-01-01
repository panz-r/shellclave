#include "sg_activation_internal.h"
#include <stdlib.h>
#include <string.h>
enum { TRACE_MAX = 1048576 };
shell_dep_error_t sg_trace_put(sg_trace_t *t, unsigned char kind,
                               const void *data, size_t n) {
  size_t limit = t->view->budget;
  if (!limit || limit > TRACE_MAX)
    limit = TRACE_MAX;
  if (n > limit || n + 5 + t->used > limit)
    return SHELL_DEP_ETRUNC;
  size_t end = t->used + 5 + n;
  if (end > t->space) {
    size_t cap = t->space ? t->space : 128;
    while (cap < end)
      cap *= 2;
    if (cap > limit)
      cap = limit;
    void *p = realloc(t->bytes, cap);
    if (!p)
      return SHELL_DEP_EWORKSPACE;
    t->bytes = p;
    t->space = cap;
  }
  unsigned char *dst = t->bytes + t->used;
  *dst = kind;
  uint32_t width = (uint32_t)n;
  memcpy(dst + 1, &width, 4);
  if (n)
    memcpy(dst + 5, data, n);
  t->used = end;
  return SHELL_DEP_OK;
}
void sg_trace_close(sg_trace_t *t) { t->end[t->count++] = t->used; }
typedef struct {
  const unsigned char *data;
  size_t n;
} line_t;
static int order(const void *x, const void *y) {
  const line_t *a = x, *b = y;
  size_t n = a->n < b->n ? a->n : b->n;
  int v = n ? memcmp(a->data, b->data, n) : 0;
  return v ? v : (a->n > b->n) - (a->n < b->n);
}
static SHELL_NONNULL(1, 2) unsigned language(const sg_trace_t *t,
                                             line_t *rows) {
  size_t pos = 0;
  for (unsigned i = 0; i < t->count; ++i) {
    rows[i] = (line_t){t->bytes ? t->bytes + pos : NULL, t->end[i] - pos};
    pos = t->end[i];
  }
  qsort(rows, t->count, sizeof *rows, order);
  unsigned kept = 0;
  for (unsigned i = 0; i < t->count; ++i)
    if (!kept || order(rows + i, rows + kept - 1))
      rows[kept++] = rows[i];
  return kept;
}
sg_act_difference_t sg_act_compare(const sg_act_world_t *left,
                                   const sg_act_world_t *right,
                                   const sg_act_view_t *view) {
  sg_act_difference_t d = {.status = SG_EFFECT_UNKNOWN};
  const sg_act_world_t *worlds[] = {left, right};
  sg_trace_t traces[2] = {{.view = view}, {.view = view}};
  line_t sets[2][256];
  unsigned count[2];
  for (unsigned j = 0; j < 2; ++j) {
    const sg_act_world_t *w = worlds[j];
    sg_act_paths_t paths =
        sg_trace_walk(w->source, w->length, w->entry, w->rule, traces + j);
    if (!paths.complete || paths.status != SG_EFFECT_NO_MATCH) {
      d.analysis = paths.analysis ? paths.analysis : SHELL_DEP_EUNMODELED;
      goto done;
    }
    count[j] = language(traces + j, sets[j]);
  }
  d.left = traces[0].count;
  d.right = traces[1].count;
  d.status = count[0] == count[1] ? SG_EFFECT_NO_MATCH : SG_EFFECT_MATCH;
  for (unsigned i = 0; d.status == SG_EFFECT_NO_MATCH && i < count[0]; ++i)
    if (order(sets[0] + i, sets[1] + i))
      d.status = SG_EFFECT_MATCH;
done:
  free(traces[0].bytes);
  free(traces[1].bytes);
  return d;
}