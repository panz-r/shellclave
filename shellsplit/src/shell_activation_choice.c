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
/* Choice lowering. */
