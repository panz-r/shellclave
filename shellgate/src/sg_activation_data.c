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
uint64_t sg_act_classes(const sg_act_data_t *data, shell_source_span_t value) {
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
/* Data projection. */
