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

static shell_record_status_t model_request(const shell_record_request_t *r,
                                           shell_record_contract_t *out,
                                           void *opaque) {
  const sg_record_rule_t *rule = opaque;
  return sg_record_contract(r, &rule->form, out);
}
sg_record_result_t sg_record_evaluate(const char *source, size_t length,
                                      const shell_record_inputs_t *inputs,
                                      const sg_record_rule_t *rule) {
  sg_record_result_t r = {.status = SG_EFFECT_UNKNOWN, .rule_id = rule->id};
  shell_record_program_t program;
  r.analysis = shell_record_prepare(source, length, inputs, &program);
  if (r.analysis != SHELL_RECORD_OK)
    return r;
  r.analysis = shell_record_analyze(&program, rule->delimiter, model_request,
                                    (void *)rule, &r.coverage);
  if (r.analysis != SHELL_RECORD_OK)
    return r;
  r.status = r.coverage.missing || r.coverage.unaligned ? SG_EFFECT_MATCH
                                                        : SG_EFFECT_NO_MATCH;
  return r;
}
