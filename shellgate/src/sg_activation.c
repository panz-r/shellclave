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

typedef struct {
  shell_source_span_t key, site;
  unsigned ordinal;
} saved_t;
typedef struct {
  const sg_act_rule_t *rule;
  sg_act_result_t result;
  saved_t stack[SHELL_ACT_EVENTS];
  unsigned depth;
  struct {
    unsigned activation;
    bool prepared;
    shell_source_span_t key;
  } credit[SHELL_SAIR_MAX_ACTIVE_FUNCTIONS + 1];
} audit_t;
static void note(audit_t *a, sg_act_finding_t finding, shell_source_span_t site,
                 unsigned ordinal) {
  if (a->result.finding != SG_ACT_CLEAR)
    return;
  a->result.finding = finding;
  a->result.site = site;
  a->result.ordinal = ordinal;
}
static bool key_equal(const char *s, shell_source_span_t a,
                      shell_source_span_t b) {
  return a.length == b.length && !memcmp(s + a.start, s + b.start, a.length);
}
static shell_dep_error_t apply_request(const shell_act_request_t *r,
                                       unsigned char *raw, void *opaque) {
  audit_t *a = opaque;
  sg_act_selection_t f;
  shell_dep_error_t st = sg_act_select(r, a->rule->forms, a->rule->count, &f);
  if (st != SHELL_DEP_OK)
    return st;
  *raw = f.raw;
  if (a->rule->prepared) {
    unsigned d = r->depth;
    if (a->credit[d].activation != r->activation) {
      a->credit[d].activation = r->activation;
      a->credit[d].prepared = false;
    }
    if (a->rule->same_prepared_key &&
        (f.role == SG_ACT_PREPARE || f.role == SG_ACT_USE) &&
        (!f.keyed || !f.key.length))
      return SHELL_DEP_EUNMODELED;
    if (f.role == SG_ACT_PREPARE) {
      a->credit[d].prepared = !f.raw;
      a->credit[d].key = f.key;
    }
    if (f.role == SG_ACT_USE) {
      if (!a->credit[d].prepared ||
          (a->rule->same_prepared_key &&
           !key_equal(r->source, f.key, a->credit[d].key)))
        note(a, SG_ACT_UNPREPARED, r->site, r->ordinal);
      if (a->rule->consume_preparation)
        a->credit[d].prepared = false;
    }
  }
  if (a->rule->lifo && (f.role == SG_ACT_SAVE || f.role == SG_ACT_RESTORE)) {
    if (!f.keyed || !f.key.length)
      return SHELL_DEP_EUNMODELED;
    bool success_only = f.role == SG_ACT_SAVE ? a->rule->successful_save
                                              : a->rule->successful_restore;
    if (success_only && f.raw)
      return SHELL_DEP_OK;
    if (f.role == SG_ACT_SAVE) {
      a->stack[a->depth++] = (saved_t){f.key, r->site, r->ordinal};
      if (a->depth > a->result.peak_saved)
        a->result.peak_saved = a->depth;
    } else if (!a->depth)
      note(a, SG_ACT_UNDERFLOW, r->site, r->ordinal);
    else if (!key_equal(r->source, f.key, a->stack[--a->depth].key))
      note(a, SG_ACT_ORDER, r->site, r->ordinal);
  }
  return SHELL_DEP_OK;
}
sg_act_result_t sg_act_evaluate(const char *source, size_t length,
                                const shell_act_entry_t *entry,
                                const sg_act_rule_t *rule) {
  audit_t a = {.rule = rule, .result = {.id = rule->id}};
  shell_dep_error_t st = shell_act_analyze(source, length, entry, apply_request,
                                           &a, &a.result.report);
  if (st != SHELL_DEP_OK)
    return (sg_act_result_t){
        .id = rule->id, .status = SG_EFFECT_UNKNOWN, .analysis = st};
  if (a.depth) {
    const saved_t *top = &a.stack[a.depth - 1u];
    note(&a, SG_ACT_UNBALANCED, top->site, top->ordinal);
  }
  a.result.status =
      a.result.finding == SG_ACT_CLEAR ? SG_EFFECT_NO_MATCH : SG_EFFECT_MATCH;
  return a.result;
}
