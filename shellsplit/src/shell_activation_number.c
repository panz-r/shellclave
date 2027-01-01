#include "shell_activation_internal.h"
#include "shell_arithmetic_internal.h"
#include "shell_builtin_internal.h"
#include <string.h>

shell_dep_error_t shell_act_prepare_numbers(char *bank, unsigned base,
                                            size_t capacity, int64_t first,
                                            unsigned count,
                                            shell_source_span_t *slots,
                                            shell_act_numbers_t *out) {
  if (!count || first > INT64_MAX - (int64_t)(count - 1u))
    return SHELL_DEP_EUNMODELED;
  if (count > SHELL_ACT_NUMBERS || base > capacity || base > 65536u)
    return SHELL_DEP_ETRUNC;
  unsigned used = base;
  for (unsigned j = 0; j < count; ++j) {
    int64_t value = first + (int64_t)j;
    uint64_t magnitude = value < 0 ? 0 - (uint64_t)value : (uint64_t)value;
    char tmp[20];
    unsigned i = sizeof tmp;
    do {
      tmp[--i] = (char)('0' + magnitude % 10u);
      magnitude /= 10u;
    } while (magnitude);
    if (value < 0)
      tmp[--i] = '-';
    unsigned length = sizeof tmp - i;
    if (length > capacity - used || length > 65536u - used)
      return SHELL_DEP_ETRUNC;
    memcpy(bank + used, tmp + i, length);
    slots[j] = (shell_source_span_t){used, length};
    used += length;
  }
  *out = (shell_act_numbers_t){.first = first,
                               .count = count,
                               .base = base,
                               .used = used,
                               .values = slots};
  return SHELL_DEP_OK;
}
typedef struct {
  const act_program_t *p;
  const act_jobs_t *jobs;
} number_context_t;
/* Only canonical signed decimal input. Do not feed the contents of
 * shell variables back into an arithmetic evaluator. */
static bool decimal_value(const char *s, unsigned n, int64_t *out) {
  if (!n)
    return false;
  unsigned at = s[0] == '-' ? 1u : 0u;
  if (at == n || n - at > 19 || (s[at] == '0' && n > 1))
    return false;
  uint64_t magnitude = 0, limit = (uint64_t)INT64_MAX + at;
  for (unsigned j = at; j < n; ++j) {
    if (s[j] < '0' || s[j] > '9')
      return false;
    unsigned digit = (unsigned)(s[j] - '0');
    if (magnitude > (limit - digit) / 10)
      return false;
    magnitude = magnitude * 10 + digit;
  }
  *out = magnitude > (uint64_t)INT64_MAX ? INT64_MIN
         : at                            ? -(int64_t)magnitude
                                         : (int64_t)magnitude;
  return true;
}
static bool number_read(const char *name, size_t n, int64_t *out,
                        void *opaque) {
  const number_context_t *ctx = opaque;
  const char *s = ctx->p->source;
  if (!shell_builtin_plain_scalar_name(name, n))
    return false;
  shell_source_span_t key = {(unsigned)(name - s), (unsigned)n};
  const act_binding_t *b = act_lookup(ctx->jobs, s, key);
  if (!b || b->latent) {
    for (unsigned j = 0; j < ctx->p->initial_count; ++j) {
      const shell_act_initial_t *x = ctx->p->initial + j;
      if (x->absent && x->name.length == n &&
          !memcmp(s + x->name.start, name, n)) {
        *out = 0;
        return true;
      }
    }
    return false;
  }
  if (b->kind == ACT_BIND_RESULT) {
    *out = b->result.byte;
    return true;
  }
  if (b->kind == ACT_BIND_UNSET ||
      (b->kind == ACT_BIND_BYTES && !b->value.length)) {
    *out = 0;
    return true;
  }
  if (b->kind != ACT_BIND_BYTES)
    return false;
  return decimal_value(s + b->value.start, b->value.length, out);
}
shell_dep_error_t act_number_eval(const act_program_t *p, act_jobs_t *jobs,
                                  shell_source_span_t span,
                                  shell_arithmetic_for_phase_t phase,
                                  shell_arithmetic_for_result_t *out) {
  const char *text = p->source + span.start;
  number_context_t ctx = {p, jobs};
  if (memchr(text, '$', span.length) || memchr(text, 92, span.length) ||
      memchr(text, 96, span.length) ||
      !shell_arithmetic_for_evaluate(text, span.length, phase, number_read,
                                     &ctx, out))
    return SHELL_DEP_EUNMODELED;
  if (!out->store)
    return SHELL_DEP_OK;
  const shell_arithmetic_scalar_update_t *u = &out->update;
  if (!shell_builtin_plain_scalar_name(u->name, u->name_length))
    return SHELL_DEP_EUNMODELED;
  const shell_act_numbers_t *n = p->numbers;
  uint64_t rank = (uint64_t)out->written - (uint64_t)n->first;
  if (out->written < n->first || rank >= n->count)
    return SHELL_DEP_ETRUNC;
  shell_source_span_t key = {(unsigned)(u->name - p->source),
                             (unsigned)u->name_length};
  const act_binding_t *b = act_lookup(jobs, p->source, key);
  if (b && b->kind != ACT_BIND_BYTES && b->kind != ACT_BIND_UNSET &&
      b->kind != ACT_BIND_RESULT)
    return SHELL_DEP_EUNMODELED;
  return act_store(jobs, p->source,
                   (act_binding_t){.name = key, .value = n->values[rank]});
}
