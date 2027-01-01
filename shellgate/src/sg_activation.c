#include "sg_activation.h"
#include <string.h>

shell_dep_error_t sg_act_select(const shell_act_request_t *request,
                                const sg_act_form_t *forms, size_t count,
                                sg_act_selection_t *out) {
  if (count > SG_EFFECT_MAX_RULES)
    return SHELL_DEP_ETRUNC;
  char net[SG_EFFECT_MAX_PATH];
  size_t length;
  shell_dep_error_t status =
      shell_act_netargv(request, net, sizeof net, &length);
  if (status != SHELL_DEP_OK)
    return status;
  const sg_act_form_t *selected = NULL;
  for (size_t i = 0; i < count; ++i) {
    const sg_act_form_t *f = forms + i;
    if (!st_policy_may_match_command_head(
            f->shape, request->source + request->command.start,
            request->command.length))
      continue;
    bool matches;
    st_error_t e = st_policy_match_view(
        f->shape, (st_netargv_view_t){net, length}, &matches);
    if (e != ST_OK)
      return e == ST_ERR_LIMIT ? SHELL_DEP_ETRUNC : SHELL_DEP_EUNMODELED;
    if (!matches)
      continue;
    if (f->key > request->args.count ||
        (selected && (f->role != selected->role || f->key != selected->key ||
                      f->raw != selected->raw)))
      return SHELL_DEP_EUNMODELED;
    selected = f;
  }
  if (!selected)
    return SHELL_DEP_EUNMODELED;
  sg_act_selection_t found = {.role = selected->role,
                              .raw = selected->raw,
                              .keyed = selected->key != 0u};
  if (found.keyed)
    found.key = request->args.fields[selected->key - 1u];
  *out = found;
  return SHELL_DEP_OK;
}
