#include "sg_activation_internal.h"
#include <string.h>
static size_t first_mark(const sg_act_data_t *data, shell_source_span_t value) {
  size_t lo = 0, hi = data->count;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    shell_source_span_t m = data->marks[mid].span;
    if (m.start < value.start && (uint64_t)m.start + m.length <= value.start)
      lo = mid + 1;
    else
      hi = mid;
  }
  return lo;
}
static uint64_t product_classes(const sg_act_data_t *data,
                                shell_source_span_t value, bool full) {
  shell_product_source_t pieces[SHELL_PRODUCT_PIECES];
  unsigned n = shell_product_project(data->products, value, pieces);
  if (!n)
    return 0;
  uint64_t mask = full ? UINT64_MAX : 0;
  for (unsigned j = 0; j < n; ++j) {
    if (full)
      mask &= sg_act_covered(data, pieces[j].bytes);
    else
      mask |= sg_act_classes(data, pieces[j].bytes);
  }
  return mask;
}
uint64_t sg_act_covered(const sg_act_data_t *data, shell_source_span_t value) {
  if (data->products && value.start >= data->products->base)
    return product_classes(data, value, true);
  if (!value.length)
    return sg_act_classes(data, value);
  uint64_t end = (uint64_t)value.start + value.length, at = value.start,
           common = UINT64_MAX;
  for (size_t i = first_mark(data, value); i < data->count && at < end; i++) {
    sg_act_mark_t m = data->marks[i];
    if (m.span.start > at)
      return 0;
    if (!m.span.length)
      continue;
    common &= m.classes;
    at = (uint64_t)m.span.start + m.span.length;
  }
  return at >= end ? common : 0;
}
uint64_t sg_act_classes(const sg_act_data_t *data, shell_source_span_t value) {
  if (data->products && value.start >= data->products->base)
    return product_classes(data, value, false);
  size_t lo = first_mark(data, value);
  uint64_t classes = 0;
  for (; lo < data->count; lo++) {
    sg_act_mark_t mark = data->marks[lo];
    if (!value.length) {
      return mark.span.start == value.start && !mark.span.length ? mark.classes
                                                                 : 0;
    }
    if (mark.span.start >= (uint64_t)value.start + value.length)
      break;
    if (mark.span.length)
      classes |= mark.classes;
  }
  return classes;
}
shell_dep_error_t sg_act_marks_check(const sg_act_data_t *data, size_t size) {
  if (data->products) {
    if (data->products->used != size)
      return SHELL_DEP_EUNMODELED;
    size = data->products->base;
  }
  if (data->count > SG_EFFECT_MAX_RULES)
    return SHELL_DEP_ETRUNC;
  for (size_t i = 0; i < data->count; i++) {
    shell_source_span_t m = data->marks[i].span;
    if (m.start > size || m.length > size - m.start)
      return SHELL_DEP_EUNMODELED;
    if (i) {
      shell_source_span_t prev = data->marks[i - 1].span;
      if (m.start <= prev.start || (uint64_t)prev.start + prev.length > m.start)
        return SHELL_DEP_EUNMODELED;
    }
  }
  return SHELL_DEP_OK;
}
void sg_act_project(const sg_act_data_t *data, const shell_act_request_t *r,
                    sg_act_projection_t *out) {
  sg_act_projection_t v = {.head = sg_act_classes(data, r->command)};
  for (unsigned i = 0; i < r->args.count; i++)
    v.fields[i] = sg_act_classes(data, r->args.fields[i]);
  if (data->include_patterns)
    for (unsigned j = 0; j < r->glob_count; j++) {
      const shell_act_glob_t *event = r->globs + j;
      uint64_t classes = sg_act_classes(data, event->pattern);
      for (unsigned i = 0; i < event->count; i++) {
        v.fields[event->first + i] |= classes;
        v.patterns[event->first + i] |= classes;
      }
    }
  *out = v;
}
/* Data projection. */
