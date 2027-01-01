#include "shell_activation_internal.h"
#include <string.h>
shell_dep_error_t shell_act_batch(const char *bank, size_t size,
                                  shell_source_span_t input, unsigned offset,
                                  const shell_act_batch_plan_t *plan,
                                  shell_act_batch_t *out) {
  if (size > SHELL_RECORD_INPUT_LIMIT)
    return SHELL_DEP_ETRUNC;
  if (input.start > size || input.length > size - input.start ||
      offset > input.length)
    return SHELL_DEP_EUNMODELED;
  const char *base = bank + input.start;
  shell_act_batch_t result = {.next = offset};
  /* Skipping is physical, not indexing the already materialized window.
   * Even a short final item consumes bytes. No slots per skipped row. */
  while (result.next < input.length && result.skipped < plan->skip) {
    const char *stop =
        memchr(base + result.next, plan->delimiter, input.length - result.next);
    result.next = stop ? (unsigned)(stop - base) + 1u : input.length;
    ++result.skipped;
  }
  result.first = result.next;
  while (result.next < input.length &&
         (!plan->limit || result.count < plan->limit)) {
    if (result.count == SHELL_ACT_ARGS)
      return SHELL_DEP_ETRUNC;
    unsigned begin = result.next;
    const char *stop =
        memchr(base + begin, plan->delimiter, input.length - begin);
    unsigned end = stop ? (unsigned)(stop - base) : input.length;
    if (plan->delimiter && memchr(base + begin, 0, end - begin))
      return SHELL_DEP_EUNMODELED;
    unsigned len = end - begin;
    if (stop) {
      result.terminated |= UINT32_C(1) << result.count;
      if (!plan->trim && plan->delimiter)
        ++len;
    }
    result.values[result.count++] =
        (shell_source_span_t){input.start + begin, len};
    result.next = end + (stop != NULL);
  }
  result.exhausted = result.next == input.length;
  *out = result;
  return SHELL_DEP_OK;
}

static bool batch_eq(const char *s, shell_source_span_t x,
                     const char *literal) {
  return x.length == strlen(literal) && !memcmp(s + x.start, literal, x.length);
}
shell_dep_error_t act_batch_parse(const char *s, const act_word_t *words,
                                  unsigned count, act_op_t *op) {
  for (unsigned k = 0; k < count; k++)
    if (words[k].role != ACT_LITERAL)
      return SHELL_DEP_EUNMODELED;
  shell_act_batch_plan_t plan = {.delimiter = '\n'};
  unsigned pos = 0;
  while (pos < count) {
    shell_source_span_t option = words[pos].bytes;
    if (batch_eq(s, option, "--")) {
      ++pos;
      break;
    }
    if (batch_eq(s, option, "-d")) {
      if (++pos == count)
        return SHELL_DEP_EUNMODELED;
      shell_source_span_t delim = words[pos++].bytes;
      if (delim.length > 1 ||
          (delim.length && (unsigned char)s[delim.start] >= 128u))
        return SHELL_DEP_EUNMODELED;
      plan.delimiter = delim.length ? (unsigned char)s[delim.start] : 0;
      continue;
    }
    if (batch_eq(s, option, "-O")) {
      unsigned origin;
      if (++pos == count || !act_array_number(s, words[pos++].bytes, &origin) ||
          origin >= SHELL_ACT_ARGS)
        return SHELL_DEP_EUNMODELED;
      op->batch_origin = origin + 1u;
      continue;
    }
    if (batch_eq(s, option, "-u")) {
      unsigned fd;
      if (++pos == count || !act_array_number(s, words[pos++].bytes, &fd) ||
          fd >= SHELL_ACT_FDS)
        return SHELL_DEP_EUNMODELED;
      op->input_fd = (unsigned char)fd;
      continue;
    }
    if (batch_eq(s, option, "-t")) {
      plan.trim = true;
      ++pos;
      continue;
    }
    bool skip = batch_eq(s, option, "-s");
    if (!skip && !batch_eq(s, option, "-n"))
      break;
    unsigned number;
    if (++pos == count || !act_array_number(s, words[pos].bytes, &number) ||
        number > SHELL_RECORD_INPUT_LIMIT)
      return SHELL_DEP_EUNMODELED;
    if (skip)
      plan.skip = number;
    else
      plan.limit = number;
    ++pos;
  }
  if (pos + 1u != count || !act_array_name(s, words[pos].bytes))
    return SHELL_DEP_EUNMODELED;
  shell_source_span_t name = words[pos].bytes;
  op->kind = ACT_BATCH;
  op->batch = plan;
  op->head = name;
  return SHELL_DEP_OK;
}
shell_dep_error_t act_batch_store(act_jobs_t *state, const act_program_t *p,
                                  const act_op_t *op,
                                  const shell_act_batch_t *view) {
  act_array_t next = {0};
  unsigned base = p->io->inputs->array_indices.start;
  unsigned start = op->batch_origin ? op->batch_origin - 1u : 0;
  if (view->count > SHELL_ACT_ARGS - start)
    return SHELL_DEP_ETRUNC;
  if (op->batch_origin) {
    const act_array_t *old = act_array_get(state, p->source, op->head);
    if (old)
      next = *old;
  }
  for (unsigned j = 0; j < view->count; ++j) {
    unsigned k = start + j;
    shell_source_span_t key = {base + k + (k > 10 ? k - 10 : 0),
                               k < 10 ? 1u : 2u};
    shell_dep_error_t put =
        act_array_put(&next, p->source, key, view->values[j]);
    if (put)
      return put;
  }
  unsigned version = state->array_clock;
  for (unsigned j = 0; j < next.count; j++)
    if (!next.cells[j].version)
      next.cells[j].version = ++version;
  shell_dep_error_t st = act_array_install(state, p->source, op->head, &next);
  if (!st)
    state->array_clock += view->count;
  return st;
}
