#include "shell_activation_internal.h"
shell_dep_error_t act_match_decimal(act_jobs_t *state,
                                    shell_act_report_t *report, const char *s,
                                    const shell_conditional_primary_t *q,
                                    bool c_locale, bool *truth) {
  shell_decimal_capture_t hit;
  unsigned base = (unsigned)q->operands[0];
  shell_decimal_capture_result_t result =
      shell_conditional_source_decimal_capture(
          s + q->operands[1], q->operand_lengths[1], s + base,
          q->operand_lengths[0], c_locale, &hit);
  if (result == SHELL_DECIMAL_CAPTURE_UNCOVERED)
    return SHELL_DEP_EUNMODELED;
  bool found = result == SHELL_DECIMAL_CAPTURE_MATCH;
  *truth = found != q->negated;
  state->rematch.identity = ++report->match_attempts;
  state->rematch.pattern = (shell_source_span_t){
      (unsigned)q->operands[1], (unsigned)q->operand_lengths[1]};
  if (found) {
    ++report->match_hits;
    state->rematch.group[0] =
        (shell_source_span_t){base + (unsigned)hit.whole_start,
                              (unsigned)(hit.whole_end - hit.whole_start)};
    state->rematch.group[1] =
        (shell_source_span_t){base + (unsigned)hit.group_start,
                              (unsigned)(hit.group_end - hit.group_start)};
  } else {
    state->rematch.group[0] = state->rematch.group[1] =
        (shell_source_span_t){base, 0};
  }
  return SHELL_DEP_OK;
}
