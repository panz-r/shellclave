#include "sg_records.h"
#include "shell_netstring.h"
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

static shell_record_status_t resolve_contract(const shell_record_request_t *r,
                                              shell_record_contract_t *out,
                                              void *opaque) {
  const sg_record_rule_t *rule = opaque;
  if (!rule->alternative_count)
    return sg_record_contract(r, &rule->form, out);
  if (rule->alternative_count >= SG_EFFECT_MAX_RULES)
    return SHELL_RECORD_LIMITED;
  char bytes[SG_EFFECT_MAX_PATH + SHELL_DEP_READ_LITERAL_BYTES + 32u];
  size_t size;
  shell_record_status_t st =
      shell_record_netargv(r, bytes, sizeof bytes, &size);
  if (st != SHELL_RECORD_OK)
    return st;
  bool found = false;
  shell_record_contract_t c = {0};
  for (size_t i = 0; i <= rule->alternative_count; ++i) {
    const sg_record_form_t *f = i ? rule->alternatives + i - 1u : &rule->form;
    bool matched;
    st = match_form(f, (st_netargv_view_t){bytes, size}, &matched);
    if (st != SHELL_RECORD_OK)
      return st;
    if (!matched)
      continue;
    if (!found) {
      c = f->contract;
      found = true;
      continue;
    }
    if (c.mode != f->contract.mode ||
        (c.mode != SHELL_RECORD_PASSIVE &&
         c.input_fd != f->contract.input_fd) ||
        (c.mode != SHELL_RECORD_PASSIVE && c.demand != f->contract.demand) ||
        (c.mode == SHELL_RECORD_TAKE_RECORDS &&
         c.delimiter != f->contract.delimiter))
      return SHELL_RECORD_UNKNOWN;
    if (!f->contract.result.known || f->contract.result.byte != c.result.byte)
      c.result = (shell_record_result_t){0};
  }
  if (!found)
    return SHELL_RECORD_UNKNOWN;
  *out = c;
  return SHELL_RECORD_OK;
}
typedef struct {
  const sg_record_rule_t *rule;
  size_t *probes;
  shell_record_bytes_t input;
  uint64_t changed, empty, failed, unresolved_status;
  size_t total_bytes, largest_field;
  uint64_t over_field, over_total;
  uint64_t unexpected;
  shell_netstring_iter_t expected;
} observation_t;
static shell_record_status_t model_request(const shell_record_request_t *r,
                                           shell_record_contract_t *out,
                                           void *opaque) {
  observation_t *obs = opaque;
  if (obs->rule->alternative_count >= *obs->probes)
    return SHELL_RECORD_LIMITED;
  *obs->probes -= obs->rule->alternative_count + 1u;
  shell_record_status_t st = resolve_contract(r, out, (void *)obs->rule);
  if (st != SHELL_RECORD_OK)
    return st;
  uint64_t bit = UINT64_C(1) << r->ordinal;
  /* At most SHELL_RECORD_LIMIT fields, each bounded by the existing
   * read materializer. The running total is independent of route bytes. */
  obs->total_bytes += r->argument.length;
  if (r->argument.length > obs->largest_field)
    obs->largest_field = r->argument.length;
  if (obs->rule->bound_field && r->argument.length > obs->rule->field_limit)
    obs->over_field |= bit;
  if (obs->rule->bound_total && obs->total_bytes > obs->rule->total_limit)
    obs->over_total |= bit;
  if (obs->rule->check_manifest) {
    shell_netstring_view_t field;
    shell_netstring_status_t next =
        shell_netstring_iter_next(&obs->expected, &field);
    if (next == SHELL_NETSTRING_DONE ||
        (next == SHELL_NETSTRING_OK &&
         (field.payload_length != r->argument.length ||
          (field.payload_length &&
           memcmp(field.payload, r->argument.data, field.payload_length)))))
      obs->unexpected |= bit;
    else if (next != SHELL_NETSTRING_OK)
      return SHELL_RECORD_UNKNOWN;
  }
  if (!out->result.known)
    obs->unresolved_status |= bit;
  else if (out->result.byte)
    obs->failed |= bit;
  if (!r->argument.length)
    obs->empty |= bit;
  size_t begin = r->read->begin, end = r->read->end;
  if (end > begin &&
      (unsigned char)obs->input.data[end - 1u] == obs->rule->delimiter)
    --end;
  if (r->argument.length != end - begin ||
      (end > begin &&
       memcmp(r->argument.data, obs->input.data + begin, end - begin)))
    obs->changed |= bit;
  return SHELL_RECORD_OK;
}
static sg_record_result_t
evaluate_prepared(const shell_record_program_t *program,
                  const sg_record_rule_t *rule, size_t *probes) {
  sg_record_result_t r = {.status = SG_EFFECT_UNKNOWN, .rule_id = rule->id};
  observation_t obs = {
      .rule = rule,
      .probes = probes,
      .input = program->initial.opens[program->guard_open - 1u].input};
  if (rule->check_manifest) {
    size_t count;
    if (rule->manifest.length > SHELL_RECORD_INPUT_LIMIT) {
      r.analysis = SHELL_RECORD_LIMITED;
      return r;
    }
    if (shell_netstring_validate(rule->manifest.data, rule->manifest.length,
                                 &count) != SHELL_NETSTRING_OK ||
        shell_netstring_iter_init(&obs.expected, rule->manifest.data,
                                  rule->manifest.length) !=
            SHELL_NETSTRING_OK) {
      r.analysis = SHELL_RECORD_UNKNOWN;
      return r;
    }
  }
  r.analysis = shell_record_analyze(program, rule->delimiter, model_request,
                                    &obs, &r.coverage);
  if (r.analysis != SHELL_RECORD_OK)
    return r;
  if (rule->required_input.length) {
    shell_record_bytes_t actual =
        program->initial.opens[program->guard_open - 1u].path;
    r.wrong_input =
        actual.length != rule->required_input.length ||
        memcmp(actual.data, rule->required_input.data, actual.length) != 0;
  }
  if (r.coverage.summary.iterations)
    r.exposed = program->shared_inputs;
  r.failed = obs.failed;
  r.unresolved_status = obs.unresolved_status;
  r.changed = obs.changed;
  r.empty = obs.empty;
  r.status = r.wrong_input || (rule->require_nonempty && r.empty) ||
                     (rule->require_original && r.changed) ||
                     r.coverage.missing || r.coverage.unaligned
                 ? SG_EFFECT_MATCH
                 : SG_EFFECT_NO_MATCH;
  if (rule->check_manifest) {
    r.unexpected = obs.unexpected;
    r.remaining = obs.expected.offset < obs.expected.length;
    if (r.unexpected || r.remaining)
      r.status = SG_EFFECT_MATCH;
  }
  r.total_bytes = obs.total_bytes;
  r.largest_field = obs.largest_field;
  r.over_field = obs.over_field;
  r.over_total = obs.over_total;
  if ((r.exposed & rule->forbid_shared_inputs) || r.over_field || r.over_total)
    r.status = SG_EFFECT_MATCH;
  if (rule->require_success) {
    if (r.failed)
      r.status = SG_EFFECT_MATCH;
    else if (r.unresolved_status && r.status == SG_EFFECT_NO_MATCH)
      r.status = SG_EFFECT_UNKNOWN;
  }
  return r;
}

sg_record_result_t sg_record_evaluate_set(const char *source, size_t length,
                                          const shell_record_inputs_t *inputs,
                                          const sg_record_rule_t *rules,
                                          size_t count) {
  sg_record_result_t best = {.status = SG_EFFECT_UNKNOWN,
                             .analysis = SHELL_RECORD_LIMITED,
                             .rule_id = rules[0].id};
  if (count > SG_EFFECT_MAX_RULES)
    return best;
  shell_record_program_t program;
  best.analysis = shell_record_prepare(source, length, inputs, &program);
  if (best.analysis != SHELL_RECORD_OK)
    return best;
  size_t probes = UINT32_C(1) << 22, bytes = UINT32_C(1) << 26;
  const size_t width =
      program.initial.opens[program.guard_open - 1u].input.length;
  for (size_t i = 0; i < count; ++i) {
    size_t manifest = rules[i].check_manifest ? rules[i].manifest.length : 0u;
    if (width > bytes || manifest > bytes - width) {
      if (i && best.status == SG_EFFECT_UNKNOWN)
        return best;
      return (sg_record_result_t){.status = SG_EFFECT_UNKNOWN,
                                  .analysis = SHELL_RECORD_LIMITED,
                                  .rule_id = rules[i].id};
    }
    bytes -= width + manifest;
    sg_record_result_t r = evaluate_prepared(&program, rules + i, &probes);
    if (r.status == SG_EFFECT_MATCH)
      return r;
    if (!i ||
        (best.status == SG_EFFECT_NO_MATCH && r.status == SG_EFFECT_UNKNOWN))
      best = r;
  }
  return best;
}
sg_record_result_t sg_record_evaluate(const char *source, size_t length,
                                      const shell_record_inputs_t *inputs,
                                      const sg_record_rule_t *rule) {
  return sg_record_evaluate_set(source, length, inputs, rule, 1u);
}
