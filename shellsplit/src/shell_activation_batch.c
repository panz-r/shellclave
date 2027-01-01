#include "shell_activation_internal.h"
#include <string.h>
shell_dep_error_t shell_act_batch(const char *bank, size_t size,
                                  shell_source_span_t input, unsigned offset,
                                  const shell_act_batch_plan_t *plan,
                                  shell_act_batch_t *out) {
  if (size > SHELL_RECORD_INPUT_LIMIT)
    return SHELL_DEP_ETRUNC;
  if (input.start > size || input.length > size - input.start ||
      offset > input.length)
    return SHELL_DEP_EUNMODELED;
  const char *base = bank + input.start;
  shell_act_batch_t result = {.next = offset};
  while (result.next < input.length &&
         (!plan->limit || result.count < plan->limit)) {
    if (result.count == SHELL_ACT_ARGS)
      return SHELL_DEP_ETRUNC;
    unsigned begin = result.next;
    const char *stop =
        memchr(base + begin, plan->delimiter, input.length - begin);
    unsigned end = stop ? (unsigned)(stop - base) : input.length;
    if (plan->delimiter && memchr(base + begin, 0, end - begin))
      return SHELL_DEP_EUNMODELED;
    unsigned len = end - begin;
    if (stop) {
      result.terminated |= UINT32_C(1) << result.count;
      if (!plan->trim && plan->delimiter)
        ++len;
    }
    result.values[result.count++] =
        (shell_source_span_t){input.start + begin, len};
    result.next = end + (stop != NULL);
  }
  result.exhausted = result.next == input.length;
  *out = result;
  return SHELL_DEP_OK;
}
