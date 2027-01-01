#include "shell_activation_internal.h"
#include <string.h>
shell_dep_error_t act_presence(const act_jobs_t *jobs, const char *s,
                               act_word_t ref, shell_act_args_t args,
                               bool nonempty, bool *present) {
  if (ref.role == ACT_INDEX) {
    if (ref.index < 1)
      return SHELL_DEP_EUNMODELED;
    *present = (unsigned)ref.index <= args.count &&
               (!nonempty || args.fields[ref.index - 1].length);
    return SHELL_DEP_OK;
  }
  if (ref.role != ACT_NAMED)
    return SHELL_DEP_EUNMODELED;
  const act_binding_t *b = act_lookup(jobs, s, ref.bytes);
  if (b && !b->latent) {
    if (b->kind != ACT_BIND_BYTES && b->kind != ACT_BIND_UNSET)
      return SHELL_DEP_EUNMODELED;
    *present = b->kind == ACT_BIND_BYTES && (!nonempty || b->value.length);
    return SHELL_DEP_OK;
  }
  for (unsigned j = 0; j < jobs->initial_count; j++) {
    const shell_act_initial_t *seed = jobs->initial + j;
    if (seed->absent && seed->name.length == ref.bytes.length &&
        !memcmp(s + ref.bytes.start, s + seed->name.start, seed->name.length)) {
      *present = false;
      return SHELL_DEP_OK;
    }
  }
  return SHELL_DEP_EUNMODELED;
}
shell_dep_error_t act_choose(const act_jobs_t *jobs, const char *s,
                             act_word_t choice, shell_act_args_t args,
                             act_word_t *out) {
  act_word_t primary = {.role = choice.index ? ACT_INDEX : ACT_NAMED,
                        .index = choice.index,
                        .bytes = choice.bytes};
  bool present;
  shell_dep_error_t st =
      act_presence(jobs, s, primary, args, choice.nonempty, &present);
  if (st != SHELL_DEP_OK)
    return st;
  if (choice.alternate && !present) {
    *out = (act_word_t){.bytes = {choice.fallback.start, 0}};
    return SHELL_DEP_OK;
  }
  if (present && !choice.alternate) {
    *out = primary;
    return SHELL_DEP_OK;
  }
  act_word_t selected = {.role = choice.other,
                         .index = choice.other_index,
                         .bytes = choice.fallback};
  if (selected.role != ACT_LITERAL) {
    st = act_presence(jobs, s, selected, args, false, &present);
    if (st != SHELL_DEP_OK)
      return st;
    if (!present)
      selected = (act_word_t){.bytes = {choice.fallback.start, 0}};
  }
  *out = selected;
  return SHELL_DEP_OK;
}
/* Choice lowering. */
