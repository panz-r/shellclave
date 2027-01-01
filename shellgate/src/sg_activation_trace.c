#include "sg_activation_internal.h"
#include <stdlib.h>
#include <string.h>
enum { TRACE_MAX = 1048576 };
shell_dep_error_t sg_trace_put(sg_trace_t *t, unsigned char kind,
                               const void *data, size_t n) {
  bool join = kind == 27 && t->view->coalesce;
  if (join && !n)
    return SHELL_DEP_OK;
  bool merge = join && t->continuing;
  size_t header = merge ? 0 : 5;
  size_t limit = t->view->budget;
  if (!limit || limit > TRACE_MAX)
    limit = TRACE_MAX;
  if (n > limit || n + header + t->used > limit)
    return SHELL_DEP_ETRUNC;
  size_t end = t->used + header + n;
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
  if (!merge)
    t->chunk = t->used;
  t->continuing = join;
  unsigned char *dst = t->bytes + t->chunk;
  *dst = kind;
  uint32_t width = (uint32_t)(end - t->chunk - 5);
  memcpy(dst + 1, &width, 4);
  if (n)
    memcpy(t->bytes + t->used + header, data, n);
  t->used = end;
  return SHELL_DEP_OK;
}
shell_dep_error_t sg_trace_request(sg_trace_t *t, const shell_act_request_t *r,
                                   const sg_act_selection_t *form) {
  const sg_act_public_t *q = form->expose;
  if (!q->label || (q->fields >> r->args.count))
    return SHELL_DEP_EUNMODELED;
  if (q->visible &&
      !(q->visible->bits[form->raw / 64u] & (UINT64_C(1) << (form->raw % 64u))))
    return SHELL_DEP_OK;
  shell_dep_error_t st = sg_trace_put(t, 1, &q->label, sizeof q->label);
  if (st)
    return st;
  for (unsigned j = 0; j < r->args.count; ++j)
    if ((q->fields & (1u << j)) || (q->suffix && j + 1 >= q->suffix)) {
      shell_source_span_t field = r->args.fields[j];
      st = sg_trace_put(t, 2, r->source + field.start, field.length);
      if (st)
        return st;
    }
  if (q->suffix > r->args.count + 1u)
    return SHELL_DEP_EUNMODELED;
  if (q->raw) {
    st = sg_trace_put(t, 3, &form->raw, 1);
    if (st)
      return st;
  }
  if (q->classes) {
    if (q->raw)
      return SHELL_DEP_EUNMODELED;
    st = sg_trace_put(t, 4, q->classes + form->raw, 1);
    if (st)
      return st;
  }
  if (q->environment.length) {
    bool present;
    shell_source_span_t value;
    st = shell_act_environment(r, q->environment.data, q->environment.length,
                               &present, &value);
    if (st)
      return st;
    st = sg_trace_put(t, present ? 5 : 6,
                      present ? r->source + value.start : NULL,
                      present ? value.length : 0);
    if (st)
      return st;
  }
  if (q->executable) {
    if (!r->executable)
      return SHELL_DEP_EUNMODELED;
    st = sg_trace_put(t, 7, &r->executable, sizeof r->executable);
    if (st)
      return st;
  }
  if (q->descriptors) {
    if (!r->fds || q->descriptors >> SHELL_ACT_FDS)
      return SHELL_DEP_EUNMODELED;
    for (unsigned j = 0; j < SHELL_ACT_FDS; ++j)
      if (q->descriptors & (1u << j)) {
        const shell_act_fd_t *fd = r->fds->slot + j;
        unsigned keys[] = {j, fd->mode, fd->readable, fd->writable,
                           fd->mode == SHELL_ACT_INHERITED ? fd->origin : 0};
        if (q->aliases) {
          unsigned group = j;
          for (unsigned k = 0; k < j; ++k)
            if ((q->descriptors & (1u << k)) && fd->origin &&
                r->fds->slot[k].origin == fd->origin) {
              group = k;
              break;
            }
          st = sg_trace_put(t, 10, &group, sizeof group);
          if (st)
            return st;
        }
        st = sg_trace_put(t, 8, keys, sizeof keys);
        if (st)
          return st;
        if (fd->path.length) {
          st = sg_trace_put(t, 9, r->source + fd->path.start, fd->path.length);
          if (st)
            return st;
        }
      }
  }
  if (q->aliases && !q->descriptors)
    return SHELL_DEP_EUNMODELED;
  if (q->entry_fields) {
    if (!r->call || q->entry_fields >> r->call->entry.count)
      return SHELL_DEP_EUNMODELED;
    for (unsigned j = 0; j < r->call->entry.count; ++j)
      if (q->entry_fields & (1u << j)) {
        shell_source_span_t x = r->call->entry.fields[j];
        st = sg_trace_put(t, 11, r->source + x.start, x.length);
        if (st)
          return st;
      }
  }
  if (q->pass_key) {
    if (!r->iteration || !r->iteration->name.length || r->iteration->guard)
      return SHELL_DEP_EUNMODELED;
    shell_source_span_t item = r->iteration->item;
    st = sg_trace_put(t, 12, r->source + item.start, item.length);
    if (st)
      return st;
  }
  if (q->dispatch) {
    if (!r->dispatch)
      return SHELL_DEP_EUNMODELED;
    st = sg_trace_put(t, r->dispatch->forced ? 13 : 14, r->dispatch->subject,
                      r->dispatch->length);
    if (st)
      return st;
  }
  if (q->mask) {
    if (!r->mask_known)
      return SHELL_DEP_EUNMODELED;
    st = sg_trace_put(t, 43, &r->mask, sizeof r->mask);
    if (st)
      return st;
  }
  if (q->directory) {
    if (!r->cwd.length)
      return SHELL_DEP_EUNMODELED;
    st = sg_trace_put(t, 42, r->source + r->cwd.start, r->cwd.length);
    if (st)
      return st;
  }
  if (q->call_context) {
    if (!r->call)
      return SHELL_DEP_EUNMODELED;
    const shell_act_call_t *call = r->call;
    unsigned char tag = (unsigned char)(15 + call->tested + 2 * call->errexit);
    st = sg_trace_put(t, tag, r->source + call->name.start, call->name.length);
    if (st)
      return st;
  }
  return SHELL_DEP_OK;
}
shell_dep_error_t sg_trace_close(sg_trace_t *t, const sg_act_result_t *r) {
  if (t->error)
    return t->error;
  if (t->view->result) {
    shell_dep_error_t st = sg_trace_put(t, 19, &r->report.status, 1);
    if (st)
      return st;
  }
  if (t->view->termination) {
    unsigned char bits =
        (unsigned char)(r->report.aborted + 2 * r->report.explicit_exit +
                        4 * r->report.glob_failed + 8 * r->report.replaced +
                        16 * r->report.fatal_image);
    shell_dep_error_t st = sg_trace_put(t, 20, &bits, 1);
    if (st)
      return st;
  }
  if (t->view->elapsed) {
    shell_dep_error_t st = sg_trace_put(t, 21, &r->elapsed, sizeof r->elapsed);
    if (st)
      return st;
  }
  if (t->view->initial) {
    uint64_t key = r->entry_state & t->view->initial;
    shell_dep_error_t st = sg_trace_put(t, 22, &key, sizeof key);
    if (st)
      return st;
  }
  if (t->view->live || t->view->durable) {
    uint64_t pair[] = {r->state & t->view->live, r->durable & t->view->durable};
    shell_dep_error_t st = sg_trace_put(t, 23, pair, sizeof pair);
    if (st)
      return st;
  }
  t->continuing = false;
  if (t->view->shape) {
    uint64_t dimensions[] = {r->emitted, r->records, r->tail_bytes};
    shell_dep_error_t st = sg_trace_put(t, 28, dimensions, sizeof dimensions);
    if (st)
      return st;
  }
  if (t->view->queue_rows) {
    uint64_t masks[] = {r->delivered & t->view->queue_rows,
                        r->acknowledged & t->view->queue_rows};
    shell_dep_error_t st = sg_trace_put(t, 30, masks, sizeof masks);
    if (st)
      return st;
  }
  t->end[t->count++] = t->used;
  return SHELL_DEP_OK;
}
typedef struct {
  const unsigned char *data;
  size_t n;
  unsigned route;
  unsigned copies;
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
    rows[i] =
        (line_t){t->bytes ? t->bytes + pos : NULL, t->end[i] - pos, i + 1, 1};
    pos = t->end[i];
  }
  qsort(rows, t->count, sizeof *rows, order);
  unsigned kept = 0;
  for (unsigned i = 0; i < t->count; ++i)
    if (!kept || order(rows + i, rows + kept - 1))
      rows[kept++] = rows[i];
    else {
      ++rows[kept - 1].copies;
      if (rows[i].route < rows[kept - 1].route)
        rows[kept - 1].route = rows[i].route;
    }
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
    if (view->elapsed && !w->rule->window) {
      d.analysis = SHELL_DEP_EUNMODELED;
      goto done;
    }
    if ((view->initial) && !w->rule->service) {
      d.analysis = SHELL_DEP_EUNMODELED;
      goto done;
    }
    if ((view->live || view->durable) && !w->rule->service) {
      d.analysis = SHELL_DEP_EUNMODELED;
      goto done;
    }
    if ((view->transitions) && !w->rule->service) {
      d.analysis = SHELL_DEP_EUNMODELED;
      goto done;
    }
    if (view->opens && (!w->entry->io || view->opens >> SHELL_ACT_FDS)) {
      d.analysis = SHELL_DEP_EUNMODELED;
      goto done;
    }
    if ((view->output || view->shape) && !w->rule->stream) {
      d.analysis = SHELL_DEP_EUNMODELED;
      goto done;
    }
    if ((view->reads || view->queue_rows) && !w->rule->queue) {
      d.analysis = SHELL_DEP_EUNMODELED;
      goto done;
    }
    if (view->resource_facts && !w->rule->ledger) {
      d.analysis = SHELL_DEP_EUNMODELED;
      goto done;
    }
    if (view->posted && (!w->rule->ledger || !w->rule->ledger->invoice)) {
      d.analysis = SHELL_DEP_EUNMODELED;
      goto done;
    }
    if (view->completions && !w->rule->reap) {
      d.analysis = SHELL_DEP_EUNMODELED;
      goto done;
    }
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
  d.left_unique = count[0];
  d.right_unique = count[1];
  if (view->invariant && (count[0] > 1 || count[1] > 1)) {
    unsigned j = count[0] > 1 ? 0 : 1;
    d.side = j + 1;
    d.route = sets[j][1].route;
    d.peer = sets[j][0].route;
    d.status = SG_EFFECT_MATCH;
    goto done;
  }

  d.status = SG_EFFECT_NO_MATCH;
  for (unsigned j = 0; j < (view->refinement ? 1u : 2u) && !d.side; ++j) {
    unsigned k = 0;
    for (unsigned i = 0; i < count[j]; ++i) {
      line_t *row = &sets[j][i];
      while (k < count[1 - j] && order(sets[1 - j] + k, row) < 0)
        ++k;
      if (k == count[1 - j] || order(row, sets[1 - j] + k) ||
          (view->multiplicity && !view->invariant &&
           row->copies > sets[1 - j][k].copies)) {
        d.side = j + 1;
        d.route = row->route;
        d.status = SG_EFFECT_MATCH;
        break;
      }
    }
  }
done:
  free(traces[0].bytes);
  free(traces[1].bytes);
  return d;
}