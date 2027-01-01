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
void act_status_subject(unsigned char status, act_subject_t *out) {
  unsigned n = sizeof out->decimal;
  do {
    out->decimal[--n] = (char)('0' + status % 10u);
    status = (unsigned char)(status / 10u);
  } while (status);
  out->bytes = out->decimal + n;
  out->length = sizeof out->decimal - n;
}
shell_dep_error_t act_clause(const char *s, shell_source_span_t patterns,
                             const act_subject_t *subject, bool *hit) {
  shell_case_match_t verdict = shell_case_clause_match(
      s, patterns.start, patterns.start + patterns.length, subject->bytes,
      subject->length);
  if (verdict == SHELL_CASE_MATCH_LIMIT)
    return SHELL_DEP_ETRUNC;
  if (verdict != SHELL_CASE_MATCH && verdict != SHELL_CASE_NO_MATCH)
    return SHELL_DEP_EUNMODELED;
  *hit = verdict == SHELL_CASE_MATCH;
  return SHELL_DEP_OK;
}
shell_dep_error_t act_next_arm(const act_program_t *p, unsigned at,
                               unsigned end, const act_subject_t *subject,
                               unsigned *out) {
  while (at < end) {
    const act_op_t *arm = p->ops + at;
    bool hit;
    shell_dep_error_t st = act_clause(p->source, arm->head, subject, &hit);
    if (st != SHELL_DEP_OK)
      return st;
    if (hit)
      break;
    at = arm->end;
  }
  *out = at;
  return SHELL_DEP_OK;
}
/* Case transfers. */
