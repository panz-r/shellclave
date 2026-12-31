#include "sg_records.h"
#include <string.h>

static shell_record_status_t match_form(const sg_record_form_t *form,
                                        st_netargv_view_t view, bool *matched) {
  st_error_t e = st_policy_match_view(form->shape, view, matched);
  if (e == ST_ERR_LIMIT || e == ST_ERR_MEMORY)
    return SHELL_RECORD_LIMITED;
  return e == ST_OK ? SHELL_RECORD_OK : SHELL_RECORD_UNKNOWN;
}
shell_record_status_t sg_record_contract(const shell_record_request_t *request,
                                         const sg_record_form_t *form,
                                         shell_record_contract_t *out) {
  char bytes[SG_EFFECT_MAX_PATH + SHELL_DEP_READ_LITERAL_BYTES + 32u];
  size_t n;
  shell_record_status_t st =
      shell_record_netargv(request, bytes, sizeof bytes, &n);
  if (st != SHELL_RECORD_OK)
    return st;
  bool matched;
  st = match_form(form, (st_netargv_view_t){bytes, n}, &matched);
  if (st != SHELL_RECORD_OK)
    return st;
  if (!matched)
    return SHELL_RECORD_UNKNOWN;
  *out = form->contract;
  return SHELL_RECORD_OK;
}
