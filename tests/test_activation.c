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

static void mixed_expansion_keeps_empty_members(void) {
  shell_source_span_t data[] = {FIELD(1, 0), FIELD(2, 2), FIELD(5, 1)};
  shell_act_args_t args = {data, 3};
  act_word_t words[] = {{.role = ACT_INDEX, .index = 1},
                        {.role = ACT_VECTOR, .index = 2},
                        {.role = ACT_LITERAL, .bytes = FIELD(7, 1)},
                        {.role = ACT_ITERATOR}};
  act_values_t v;
  CHECK(act_expand(words, 4, args, data + 2, &v) == SHELL_DEP_OK &&
        v.count == 5 && !v.fields[0].length && v.fields[1].start == 2 &&
        v.fields[3].start == 7 && v.fields[4].start == 5);
  words[0].index = 4;
  CHECK(act_expand(words, 2, args, NULL, &v) == SHELL_DEP_EUNMODELED &&
        v.count == 5);
  words[0].role = ACT_VECTOR;
  CHECK(act_expand(words, 2, args, NULL, &v) == SHELL_DEP_OK && v.count == 2);
  words[0].index = 1;
  words[1].index = 1;
  shell_source_span_t full[SHELL_ACT_ARGS] = {0};
  CHECK(act_expand(words, 2, (shell_act_args_t){full, SHELL_ACT_ARGS}, NULL,
                   &v) == SHELL_DEP_ETRUNC);
}

int main(void) {
  mixed_expansion_keeps_empty_members();
  positional_windows_preserve_field_identity();
  return 0;
}
