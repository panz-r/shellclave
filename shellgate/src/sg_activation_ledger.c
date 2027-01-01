#include "sg_activation_internal.h"
#include <string.h>
static SHELL_NONNULL(1) int compare(const char *s, shell_source_span_t x,
                                    shell_source_span_t y) {
  size_t n = x.length < y.length ? x.length : y.length;
  int c = memcmp(s + x.start, s + y.start, n);
  return c ? c : (x.length > y.length) - (x.length < y.length);
}
static SHELL_NONNULL(1, 2, 5) shell_dep_error_t
    locate(sg_ledger_t *l, const char *s, shell_source_span_t key,
           uint64_t initial, sg_resource_slot_t **out) {
  if (!key.length)
    return SHELL_DEP_EUNMODELED;
  unsigned lo = 0, hi = l->count;
  while (lo < hi) {
    unsigned mid = lo + (hi - lo) / 2;
    sg_resource_slot_t *slot = l->rows + l->order[mid];
    int cmp = compare(s, slot->key, key);
    if (!cmp) {
      *out = slot;
      return SHELL_DEP_OK;
    }
    if (cmp < 0)
      lo = mid + 1;
    else
      hi = mid;
  }
  if (l->count == SHELL_ACT_EVENTS)
    return SHELL_DEP_ETRUNC;
  memmove(l->order + lo + 1, l->order + lo, l->count - lo);
  l->order[lo] = (unsigned char)l->count;
  *out = l->rows + l->count++;
  **out = (sg_resource_slot_t){.key = key, .facts = initial};
  return SHELL_DEP_OK;
}
static SHELL_NONNULL(1, 2) void witness(sg_act_result_t *result,
                                        const shell_act_request_t *r,
                                        shell_source_span_t key,
                                        sg_act_finding_t why, uint64_t bits) {
  if (result->finding != SG_ACT_CLEAR)
    return;
  result->finding = why;
  result->site = r->site;
  result->ordinal = r->ordinal;
  result->resource_key = key;
  result->resource_bits = bits;
}
shell_dep_error_t sg_ledger_apply(sg_ledger_t *l, const sg_act_ledger_t *q,
                                  const shell_act_request_t *r,
                                  const sg_act_selection_t *form,
                                  sg_act_result_t *result) {
  const sg_act_resource_t *x = form->resource;
  if (!x || r->stage || r->worker || form->helper || (x->set & x->clear))
    return SHELL_DEP_EUNMODELED;
  if (!form->keyed)
    return (x->need || x->forbid || x->set || x->clear) ? SHELL_DEP_EUNMODELED
                                                        : SHELL_DEP_OK;
  sg_resource_slot_t *row;
  shell_dep_error_t st = locate(l, r->source, form->key, q->initial, &row);
  if (st)
    return st;
  result->resources = l->count;
  uint64_t bad = (x->need & ~row->facts) | (x->forbid & row->facts);
  if (bad)
    witness(result, r, row->key, SG_ACT_RESOURCE_PRECONDITION, bad);
  if (!form->raw)
    row->facts = (row->facts & ~x->clear) | x->set;
  return SHELL_DEP_OK;
}