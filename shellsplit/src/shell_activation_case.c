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
  shell_case_match_t verdict = shell_case_clause_profile(
      s, patterns.start, patterns.start + patterns.length, subject->bytes,
      subject->length, subject->mode);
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
    if (subject->probes) {
      if (*subject->probes >= ACT_STEPS ||
          (p->case_probe_limit && *subject->probes >= p->case_probe_limit))
        return SHELL_DEP_ETRUNC;
      ++*subject->probes;
    }
    const act_op_t *arm = p->ops + at;
    bool hit;
    shell_dep_error_t st = SHELL_DEP_OK;
    if (arm->status_subject) {
      act_subject_t status;
      act_status_subject(subject->live_status, &status);
      hit = status.length == subject->length &&
            !memcmp(status.bytes, subject->bytes, status.length);
    } else if (arm->prefix.role == ACT_ELEMENT) {
      act_values_t values;
      st = act_expand_bound(subject->bindings, p->source, &arm->prefix, 1,
                            subject->positional, NULL, &values);
      if (st != SHELL_DEP_OK)
        return st;
      shell_source_span_t v = values.fields[0];
      hit = subject->length == v.length &&
            !memcmp(subject->bytes, p->source + v.start, v.length);
    } else if (arm->prefix.role == ACT_INDEX) {
      unsigned n = (unsigned)arm->prefix.index;
      if (n > subject->positional.count)
        hit = !subject->length;
      else {
        shell_source_span_t field = subject->positional.fields[n - 1];
        hit = field.length == subject->length &&
              !memcmp(p->source + field.start, subject->bytes, field.length);
      }
    } else if (arm->prefix.role == ACT_NAMED) {
      const act_binding_t *b =
          act_lookup(subject->bindings, p->source, arm->prefix.bytes);
      if (!b || b->kind == ACT_BIND_UNSET) {
        bool absent = b && !b->latent;
        for (unsigned j = 0; !absent && j < p->initial_count; ++j) {
          const shell_act_initial_t *seed = p->initial + j;
          absent =
              seed->absent && seed->name.length == arm->prefix.bytes.length &&
              !memcmp(p->source + seed->name.start,
                      p->source + arm->prefix.bytes.start, seed->name.length);
        }
        if (!absent)
          return SHELL_DEP_EUNMODELED;
        hit = !subject->length;
      } else if (b->kind == ACT_BIND_RESULT) {
        act_subject_t saved;
        act_status_subject(b->result.byte, &saved);
        hit = saved.length == subject->length &&
              !memcmp(saved.bytes, subject->bytes, saved.length);
      } else if (b->kind != ACT_BIND_BYTES)
        return SHELL_DEP_EUNMODELED;
      else
        hit = b->value.length == subject->length &&
              !memcmp(p->source + b->value.start, subject->bytes,
                      subject->length);
    } else
      st = act_clause(p->source, arm->head, subject, &hit);
    if (st != SHELL_DEP_OK)
      return st;
    if (hit)
      break;
    at = arm->end;
  }
  *out = at;
  return SHELL_DEP_OK;
}
shell_dep_error_t act_arm_header(const char *s, const shell_loop_span_t *span,
                                 act_op_t *out) {
  /* The shared matcher also understands extended globs. This entry
   * profile does not enable them in Bash's parser. The optional initial
   * arm parenthesis is outside words_start. Reject interior opens. */
  if (memchr(s + span->words_start, '(', span->words_end - span->words_start))
    return SHELL_DEP_EUNMODELED;
  shell_case_match_t m =
      shell_case_clause_match(s, span->words_start, span->body_start, NULL, 0);
  if (m == SHELL_CASE_MATCH_LIMIT)
    return SHELL_DEP_ETRUNC;
  act_word_t dynamic = {0};
  bool status = false;
  if (m == SHELL_CASE_UNSUPPORTED_PATTERN) {
    shell_source_span_t w = {(unsigned)span->words_start,
                             (unsigned)(span->words_end - span->words_start)};
    while (w.length && (s[w.start + w.length - 1] == ' ' ||
                        s[w.start + w.length - 1] == '\t'))
      --w.length;
    if ((w.length == 2 && !memcmp(s + w.start, "$?", 2)) ||
        (w.length == 4 && !memcmp(s + w.start, "\"$?\"", 4)))
      status = true;
    else if (act_array_word(s, w, &dynamic)) {
      if (dynamic.role != ACT_ELEMENT)
        return SHELL_DEP_EUNMODELED;
    } else if (!act_operand(s, w, (shell_source_span_t){0}, &dynamic) ||
               (dynamic.role != ACT_NAMED && dynamic.role != ACT_INDEX))
      return SHELL_DEP_EUNMODELED;
  }
  act_op_t arm = {
      .kind = ACT_ARM,
      .prefix = dynamic,
      .status_subject = status,
      .head = {(unsigned)span->words_start,
               (unsigned)(span->body_start - span->words_start)},
      .site = {(unsigned)span->start, (unsigned)(span->end - span->start)}};
  if (span->case_terminated)
    arm.value = ACT_ARM_STOP;
  else if (span->case_fallthrough)
    arm.value = ACT_ARM_FORCE;
  else if (span->case_retest)
    arm.value = ACT_ARM_RETEST;
  else
    return SHELL_DEP_EUNMODELED;
  *out = arm;
  return SHELL_DEP_OK;
}
/* Case transfers. */
