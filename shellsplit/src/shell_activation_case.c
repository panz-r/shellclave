#include "shell_activation_internal.h"
#include "shell_case_pattern_internal.h"
#include <string.h>
shell_dep_error_t act_subject(const char *s, const act_jobs_t *state,
                              const act_word_t *word, shell_act_args_t args,
                              act_subject_t *out) {
  act_values_t values;
  shell_dep_error_t st =
      act_expand_bound(state, s, word, 1, args, NULL, &values);
  if (st != SHELL_DEP_OK)
    return st;
  if (values.count != 1 || word->role == ACT_VECTOR)
    return SHELL_DEP_EUNMODELED;
  shell_source_span_t field = values.fields[0];
  *out = (act_subject_t){.bytes = s + field.start, .length = field.length};
  return SHELL_DEP_OK;
}
/* Case transfers. */
