#include "shell_activation_internal.h"
#include "shell_arithmetic_internal.h"
#include "shell_builtin_internal.h"
#include <string.h>

shell_dep_error_t shell_act_prepare_numbers(char *bank, unsigned base,
                                            size_t capacity, int64_t first,
                                            unsigned count,
                                            shell_source_span_t *slots,
                                            shell_act_numbers_t *out) {
  if (!count || first > INT64_MAX - (int64_t)(count - 1u))
    return SHELL_DEP_EUNMODELED;
  if (count > SHELL_ACT_NUMBERS || base > capacity || base > 65536u)
    return SHELL_DEP_ETRUNC;
  unsigned used = base;
  for (unsigned j = 0; j < count; ++j) {
    int64_t value = first + (int64_t)j;
    uint64_t magnitude = value < 0 ? 0 - (uint64_t)value : (uint64_t)value;
    char tmp[20];
    unsigned i = sizeof tmp;
    do {
      tmp[--i] = (char)('0' + magnitude % 10u);
      magnitude /= 10u;
    } while (magnitude);
    if (value < 0)
      tmp[--i] = '-';
    unsigned length = sizeof tmp - i;
    if (length > capacity - used || length > 65536u - used)
      return SHELL_DEP_ETRUNC;
    memcpy(bank + used, tmp + i, length);
    slots[j] = (shell_source_span_t){used, length};
    used += length;
  }
  *out = (shell_act_numbers_t){.first = first,
                               .count = count,
                               .base = base,
                               .used = used,
                               .values = slots};
  return SHELL_DEP_OK;
}