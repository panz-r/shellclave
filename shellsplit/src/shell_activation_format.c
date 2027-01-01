#include "shell_activation.h"
#include <string.h>
static SHELL_NONNULL(1, 2) bool append(shell_act_bytes_t *b, const char *s,
                                       unsigned n) {
  if (n > SHELL_ACT_BYTES - b->length)
    return false;
  memcpy(b->bytes + b->length, s, n);
  b->length += n;
  return true;
}
shell_dep_error_t shell_act_format(const char *bank, size_t size,
                                   shell_act_args_t args,
                                   shell_act_bytes_t *out) {
  if (args.count > SHELL_ACT_ARGS || size > 65536u)
    return SHELL_DEP_ETRUNC;
  if (!args.count)
    return SHELL_DEP_EUNMODELED;
  for (unsigned i = 0; i < args.count; i++) {
    shell_source_span_t a = args.fields[i];
    if (a.start > size || a.length > size - a.start ||
        memchr(bank + a.start, 0, a.length))
      return SHELL_DEP_EUNMODELED;
  }
  shell_source_span_t fmt = args.fields[0];
  const char *s = bank + fmt.start;
  shell_act_bytes_t b = {0};
  unsigned next = 1;
  do {
    unsigned begin = next;
    ++b.cycles;
    for (unsigned i = 0; i < fmt.length; i++) {
      if (s[i] == '\\')
        return SHELL_DEP_EUNMODELED;
      if (s[i] != '%') {
        if (!append(&b, s + i, 1))
          return SHELL_DEP_ETRUNC;
        continue;
      }
      if (++i == fmt.length || s[i] != 's')
        return SHELL_DEP_EUNMODELED;
      if (next == args.count) {
        b.missing++;
        continue;
      }
      shell_source_span_t arg = args.fields[next++];
      if (!append(&b, bank + arg.start, arg.length))
        return SHELL_DEP_ETRUNC;
    }
    if (next == begin)
      break;
  } while (next < args.count);
  b.consumed = next - 1;
  *out = b;
  return SHELL_DEP_OK;
}
