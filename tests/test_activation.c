#include "../shellsplit/src/shell_activation_internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x)                                                               \
  do {                                                                         \
    if (!(x)) {                                                                \
      fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x);                  \
      exit(1);                                                                 \
    }                                                                          \
  } while (0)
#define FIELD(a, b) ((shell_source_span_t){a, b})
static void positional_windows_preserve_field_identity(void) {
  shell_source_span_t data[] = {FIELD(2, 2), FIELD(5, 0), FIELD(7, 3)};
  shell_act_args_t a = {data, 3}, out;
  CHECK(shell_act_slice(a, 2, false, 0, &out) == SHELL_DEP_OK &&
        out.count == 2 && out.fields == data + 1 && !out.fields[0].length);
  CHECK(shell_act_slice(a, -1, true, 2, &out) == SHELL_DEP_OK &&
        out.count == 1 && out.fields[0].start == 7);
  CHECK(shell_act_slice(a, 0, false, 0, &out) == SHELL_DEP_EUNMODELED &&
        out.count == 1);
  CHECK(shell_act_slice(a, 4, false, 0, &out) == SHELL_DEP_OK && !out.count);
  CHECK(shell_act_slice(a, -4, false, 0, &out) == SHELL_DEP_EUNMODELED);
  CHECK(shell_act_slice(a, INT32_MIN, true, 1, &out) == SHELL_DEP_OK &&
        !out.count);
}

int main(void) {
  positional_windows_preserve_field_identity();
  return 0;
}
