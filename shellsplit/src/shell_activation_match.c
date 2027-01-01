#include "shell_activation_internal.h"
#include <string.h>
/* An assignment RHS already suppresses splitting and filename expansion. */
bool act_match_word(const char *s, shell_source_span_t w, bool quoted,
                    act_word_t *out) {
  const char *p = s + w.start;
  unsigned n = w.length;
  if (n >= 2 && *p == '"' && p[n - 1] == '"') {
    ++p;
    n -= 2;
  } else if (quoted)
    return false;
  /* Constant nonnegative one-digit bounds only. No shell arithmetic. */
  static const char vector[] = "${BASH_REMATCH[@]";
  unsigned pos = sizeof vector - 1;
  if (quoted && n > pos && !memcmp(p, vector, pos) && p[n - 1] == '}') {
    unsigned first = 0, length = 2;
    if (pos < n - 1) {
      if (p[pos++] != ':' || p[pos] < '0' || p[pos] > '9')
        return false;
      first = (unsigned)(p[pos++] - '0');
      if (pos < n - 1) {
        if (p[pos++] != ':' || p[pos] < '0' || p[pos] > '9')
          return false;
        length = (unsigned)(p[pos++] - '0');
      }
    }
    if (pos != n - 1)
      return false;
    if (first >= 2)
      length = 0;
    else if (length > 2 - first)
      length = 2 - first;
    *out = (act_word_t){.role = ACT_MATCH,
                        .limited = true,
                        .bytes = w,
                        .index = (int)first,
                        .length = length};
    return true;
  }
  /* Like other indexed arrays, an unsubscripted expansion selects zero. */
  if ((n == sizeof "$BASH_REMATCH" - 1 && !memcmp(p, "$BASH_REMATCH", n)) ||
      (n == sizeof "${BASH_REMATCH}" - 1 && !memcmp(p, "${BASH_REMATCH}", n))) {
    *out = (act_word_t){.role = ACT_MATCH, .bytes = w};
    return true;
  }
  static const char ref[] = "${BASH_REMATCH[0]}";
  unsigned at = sizeof ref - 4;
  /* Both populated elements are nonempty. Only literal fallback
   * atoms are admitted: no recursive expansion or ambiguous quoting. */
  if (n >= at + 5u && !memcmp(p, ref, at) && (p[at] == '0' || p[at] == '1') &&
      p[at + 1] == ']' && p[n - 1] == '}') {
    unsigned pos = at + 2u;
    if (p[pos] == ':')
      ++pos;
    if (p[pos] != '-' && p[pos] != '+')
      return false;
    bool alternate = p[pos++] == '+';
    for (unsigned i = pos; i < n - 1; i++) {
      char ch = p[i];
      if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
            (ch >= '0' && ch <= '9') || ch == '_' || ch == '-'))
        return false;
    }
    *out = (act_word_t){.role = ACT_MATCH,
                        .bytes = w,
                        .index = p[at] - '0',
                        .conditional = true,
                        .alternate = alternate,
                        .fallback = {(unsigned)(p - s) + pos, n - pos - 1}};
    return true;
  }
  if (n != sizeof ref - 1 || memcmp(p, ref, at) ||
      memcmp(p + at + 1, "]}", 2) || (p[at] != '0' && p[at] != '1'))
    return false;
  *out = (act_word_t){.role = ACT_MATCH, .index = p[at] - '0', .bytes = w};
  return true;
}
shell_dep_error_t act_match_decimal(act_jobs_t *state,
                                    shell_act_report_t *report, const char *s,
                                    const shell_conditional_primary_t *q,
                                    bool c_locale, bool *truth,
                                    const shell_source_span_t *resolved) {
  shell_decimal_capture_t hit;
  unsigned base = resolved ? resolved->start : (unsigned)q->operands[0];
  shell_decimal_capture_result_t result = shell_conditional_effect_capture(
      s + q->operands[1], q->operand_lengths[1], s + base,
      resolved ? resolved->length : q->operand_lengths[0], c_locale, !resolved,
      &hit);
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
