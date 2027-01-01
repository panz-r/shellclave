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
  const char *expanded;
  const unsigned *original;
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
void act_counter_sample(const act_jobs_t *jobs, const char *s,
                        shell_act_iteration_t *v) {
  v->measured = false;
  v->counter_value = (shell_source_span_t){0};
  if (!v->counter.length)
    return;
  const act_binding_t *b = act_lookup(jobs, s, v->counter);
  if (!b || b->kind != ACT_BIND_BYTES ||
      !decimal_value(s + b->value.start, b->value.length, &v->index))
    return;
  v->counter_scope = b->scope;
  v->counter_value = b->value;
  v->measured = true;
}
static bool number_read(const char *name, size_t n, int64_t *out,
                        void *opaque) {
  const number_context_t *ctx = opaque;
  const char *s = ctx->p->source;
  if (!shell_builtin_plain_scalar_name(name, n))
    return false;
  unsigned at = ctx->expanded ? ctx->original[name - ctx->expanded]
                              : (unsigned)(name - s);
  shell_source_span_t key = {at, (unsigned)n};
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
/* Inline only isolated unsigned decimal operands. Never let a digit
 * become part of a name, a radix literal or an assignment target. */
enum { NUMBER_TEXT = 512 };
static bool operand_boundary(char c) {
  return !shell_ascii_alnum((unsigned char)c) && c != '_' && c != '#' &&
         c != '@' && c != '$';
}
/* An expanded negative token can fuse with an adjacent operator.
 * Only canonical nonnegative numbers are admitted at substitution sites. */
static bool natural(const char *s, shell_source_span_t bytes, uint64_t *out) {
  int64_t value;
  if (!decimal_value(s + bytes.start, bytes.length, &value) || value < 0)
    return false;
  *out = (uint64_t)value;
  return true;
}
static bool plain_key(const char *s, shell_source_span_t key) {
  if (!key.length || shell_ascii_digit((unsigned char)s[key.start]))
    return false;
  for (unsigned j = 0; j < key.length; ++j) {
    unsigned char c = (unsigned char)s[key.start + j];
    if (c != '_' && !shell_ascii_alnum(c))
      return false;
  }
  return shell_builtin_plain_scalar_name(s + key.start, key.length);
}
static bool number_parameter(const number_context_t *ctx,
                             act_number_frame_t frame, shell_source_span_t key,
                             uint64_t *out) {
  const char *s = ctx->p->source;
  if (key.length == 1 && (s[key.start] == '?' || s[key.start] == '#')) {
    *out = s[key.start] == '?' ? frame.byte : frame.args.count;
    return true;
  }
  unsigned index;
  if (act_array_number(s, key, &index))
    return index && index <= frame.args.count &&
           natural(s, frame.args.fields[index - 1], out);
  if (plain_key(s, key)) {
    const act_binding_t *b = act_lookup(ctx->jobs, s, key);
    if (!b)
      return false;
    if (b->kind == ACT_BIND_RESULT) {
      *out = b->result.byte;
      return true;
    }
    return b->kind == ACT_BIND_BYTES && natural(s, b->value, out);
  }
  if (ctx->p->indexed_arrays && key.start >= 2 && s[key.start - 1] == '{' &&
      memchr(s + key.start, '[', key.length)) {
    act_word_t word;
    if (!act_array_subject(
            s, (shell_source_span_t){key.start - 2, key.length + 3}, &word))
      return false;
    if (word.role == ACT_SIZE) {
      const act_array_t *map = act_array_get(ctx->jobs, s, word.bytes);
      if (!map)
        return false;
      *out = map->count;
      return true;
    }
    if (word.role != ACT_ELEMENT)
      return false;
    const act_cell_t *cell;
    shell_source_span_t value;
    if (act_project_cell(ctx->jobs, s, word, frame.args, &value, &cell))
      return false;
    return natural(s, value, out);
  }
  if (key.length > 1 && s[key.start] == '#') {
    ++key.start;
    --key.length;
    shell_source_span_t value;
    if (act_array_number(s, key, &index)) {
      if (!index)
        return false;
      if (index > frame.args.count) {
        *out = 0;
        return true;
      }
      value = frame.args.fields[index - 1];
    } else if (plain_key(s, key)) {
      const act_binding_t *b = act_lookup(ctx->jobs, s, key);
      if (!b || b->latent)
        return false;
      if (b->kind == ACT_BIND_UNSET) {
        *out = 0;
        return true;
      }
      if (b->kind == ACT_BIND_RESULT) {
        act_subject_t v;
        act_status_subject(b->result.byte, &v);
        *out = v.length;
        return true;
      }
      if (b->kind != ACT_BIND_BYTES)
        return false;
      value = b->value;
    } else
      return false;
    *out = value.length;
    if (frame.mode != SHELL_DEP_ENTRY_CHARACTERS_C_POSIX) {
      shell_scalar_character_bounds_t bounds;
      if (!shell_scalar_character_bounds(s + value.start, value.length,
                                         &bounds) ||
          !bounds.utf8_valid ||
          (frame.mode == SHELL_DEP_ENTRY_CHARACTERS_EITHER &&
           bounds.lower != value.length))
        return false;
      *out = bounds.lower;
    }
    return true;
  }
  return false;
}
static bool expand_number(number_context_t *ctx, act_number_frame_t frame,
                          shell_source_span_t span, char *text,
                          unsigned *original, unsigned *used) {
  const char *s = ctx->p->source;
  unsigned end = span.start + span.length, n = 0;
  for (unsigned j = span.start; j < end;) {
    if (n == NUMBER_TEXT)
      return false;
    if (s[j] != '$') {
      original[n] = j;
      text[n++] = s[j++];
      continue;
    }
    if (j != span.start && !operand_boundary(s[j - 1]))
      return false;
    unsigned source = j++;
    if (j == end)
      return false;
    bool braced = s[j] == '{';
    if (braced)
      ++j;
    unsigned start = j;
    if (braced) {
      while (j < end && s[j] != '}')
        ++j;
      if (j == end)
        return false;
    } else if (shell_ascii_alpha((unsigned char)s[j]) || s[j] == '_') {
      while (j < end && (shell_ascii_alnum((unsigned char)s[j]) || s[j] == '_'))
        ++j;
    } else
      ++j;
    shell_source_span_t key = {start, j - start};
    if (braced)
      ++j;
    if (j != end && !operand_boundary(s[j]))
      return false;
    uint64_t number;
    if (!number_parameter(ctx, frame, key, &number))
      return false;
    char reverse[20];
    unsigned k = 0;
    do {
      reverse[k++] = (char)('0' + number % 10);
      number /= 10;
    } while (number);
    if (k > NUMBER_TEXT - n)
      return false;
    while (k) {
      original[n] = source;
      text[n++] = reverse[--k];
    }
  }
  *used = n;
  ctx->expanded = text;
  ctx->original = original;
  return true;
}
/* One prefix/postfix update and one canonical constant. Restrict
 * the RHS so operand ordering and short circuit cannot reorder writes. */
static bool compared_update(const char *s, unsigned n, number_context_t *ctx,
                            shell_arithmetic_for_result_t *out) {
  unsigned split = 0;
  while (split < n && !shell_ascii_in("<>=!", (unsigned char)s[split]))
    ++split;
  if (split == n)
    return false;
  char op = s[split];
  bool eq = split + 1 < n && s[split + 1] == '=';
  if (!eq && (op == '=' || op == '!'))
    return false;
  unsigned begin = split + 1u + eq;
  while (begin < n && (s[begin] == ' ' || s[begin] == '\t'))
    ++begin;
  while (n > begin && (s[n - 1] == ' ' || s[n - 1] == '\t'))
    --n;
  int64_t rhs;
  if (!decimal_value(s + begin, n - begin, &rhs))
    return false;
  shell_arithmetic_scalar_update_t plan;
  if (!shell_arithmetic_scalar_update(s, split, &plan) || plan.rhs)
    return false;
  int64_t written, left;
  if (!shell_arithmetic_resolve_update(&plan, number_read, ctx, &written,
                                       &left))
    return false;
  bool yes = op == '='   ? left == rhs
             : op == '!' ? left != rhs
             : op == '<' ? (eq ? left <= rhs : left < rhs)
                         : (eq ? left >= rhs : left > rhs);
  *out = (shell_arithmetic_for_result_t){
      .store = true, .update = plan, .written = written, .value = yes};
  return true;
}
shell_dep_error_t act_number_span(const shell_act_numbers_t *n, int64_t value,
                                  shell_source_span_t *out) {
  uint64_t rank = (uint64_t)value - (uint64_t)n->first;
  if (value < n->first || rank >= n->count)
    return SHELL_DEP_ETRUNC;
  *out = n->values[rank];
  return SHELL_DEP_OK;
}
static shell_dep_error_t
resolve_number(const act_program_t *p, const act_jobs_t *jobs,
               shell_source_span_t span, shell_arithmetic_for_phase_t phase,
               act_number_frame_t frame, shell_arithmetic_for_result_t *out) {
  const char *text = p->source + span.start;
  number_context_t ctx = {.p = p, .jobs = jobs};
  unsigned size = span.length;
  char expanded[NUMBER_TEXT];
  unsigned original[NUMBER_TEXT];
  if (memchr(text, 92, size) || memchr(text, 96, size) ||
      memchr(text, ',', size))
    return SHELL_DEP_EUNMODELED;
  if (memchr(text, '$', size)) {
    if (!expand_number(&ctx, frame, span, expanded, original, &size))
      return SHELL_DEP_EUNMODELED;
    text = expanded;
  }
  if (!shell_arithmetic_for_evaluate(text, size, phase, number_read, &ctx,
                                     out) &&
      !compared_update(text, size, &ctx, out))
    return SHELL_DEP_EUNMODELED;
  if (out->store && ctx.expanded) {
    out->update.name = p->source + original[out->update.name - expanded];
    out->update.rhs = NULL;
    out->update.rhs_length = 0;
  }
  return SHELL_DEP_OK;
}
/* Reuse the arithmetic evaluator, without publishing any store.
 * Bound coordinates, not argument bytes: the count is not argv data. */
shell_dep_error_t act_number_window(const act_jobs_t *state,
                                    shell_act_args_t args, const act_word_t *w,
                                    act_word_t *out) {
  act_number_frame_t frame = {
      .args = args, .byte = state->numeric_status, .mode = state->numeric_mode};
  act_word_t plan = {
      .role = w->other, .bytes = w->bytes, .limited = w->limited};
  for (unsigned j = 0; j <= w->limited; ++j) {
    shell_arithmetic_for_result_t x;
    shell_dep_error_t st = resolve_number(
        state->numeric_program, state, j ? w->replacement : w->fallback,
        SHELL_ARITH_FOR_INITIALIZE, frame, &x);
    if (st)
      return st;
    if (x.empty || x.store || x.value > INT32_MAX || x.value < INT32_MIN ||
        (j && x.value < 0))
      return SHELL_DEP_EUNMODELED;
    if (j)
      plan.length = (unsigned)x.value;
    else
      plan.index = (int)x.value;
  }
  *out = plan;
  return SHELL_DEP_OK;
}
shell_dep_error_t act_number_field(const act_jobs_t *jobs,
                                   shell_act_args_t args,
                                   shell_source_span_t span,
                                   shell_source_span_t *out) {
  shell_arithmetic_for_result_t value;
  const act_program_t *p = jobs->numeric_program;
  shell_dep_error_t st =
      resolve_number(p, jobs, span, SHELL_ARITH_FOR_INITIALIZE,
                     (act_number_frame_t){.args = args,
                                          .byte = jobs->numeric_status,
                                          .mode = jobs->numeric_mode},
                     &value);
  if (st)
    return st;
  if (value.store)
    return SHELL_DEP_EUNMODELED;
  return act_number_span(p->numbers, value.value, out);
}
shell_dep_error_t act_number_eval(const act_program_t *p, act_jobs_t *jobs,
                                  shell_source_span_t span,
                                  shell_arithmetic_for_phase_t phase,
                                  act_number_frame_t frame,
                                  shell_arithmetic_for_result_t *out) {
  shell_dep_error_t st = resolve_number(p, jobs, span, phase, frame, out);
  if (st)
    return st;
  if (!out->store)
    return SHELL_DEP_OK;
  const shell_arithmetic_scalar_update_t *u = &out->update;
  if (!shell_builtin_plain_scalar_name(u->name, u->name_length))
    return SHELL_DEP_EUNMODELED;
  shell_source_span_t value;
  shell_dep_error_t status = act_number_span(p->numbers, out->written, &value);
  if (status)
    return status;
  shell_source_span_t key = {(unsigned)(u->name - p->source),
                             (unsigned)u->name_length};
  const act_binding_t *b = act_lookup(jobs, p->source, key);
  if (b && b->kind != ACT_BIND_BYTES && b->kind != ACT_BIND_UNSET &&
      b->kind != ACT_BIND_RESULT)
    return SHELL_DEP_EUNMODELED;
  return act_store(jobs, p->source,
                   (act_binding_t){.name = key, .value = value});
}
