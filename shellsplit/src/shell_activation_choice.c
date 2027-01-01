#include "shell_activation_internal.h"
#include "shell_builtin_internal.h"
#include <string.h>
shell_dep_error_t act_presence(const act_jobs_t *jobs, const char *s,
                               act_word_t ref, shell_act_args_t args,
                               bool nonempty, bool *present) {
  if (ref.role == ACT_INDEX) {
    if (ref.index < 1)
      return SHELL_DEP_EUNMODELED;
    *present = (unsigned)ref.index <= args.count &&
               (!nonempty || args.fields[ref.index - 1].length);
    return SHELL_DEP_OK;
  }
  if (ref.role != ACT_NAMED)
    return SHELL_DEP_EUNMODELED;
  const act_binding_t *b = act_lookup(jobs, s, ref.bytes);
  if (b && !b->latent) {
    if (b->kind == ACT_BIND_RESULT) {
      *present = true;
      return SHELL_DEP_OK;
    }
    if (b->kind != ACT_BIND_BYTES && b->kind != ACT_BIND_UNSET)
      return SHELL_DEP_EUNMODELED;
    *present = b->kind == ACT_BIND_BYTES && (!nonempty || b->value.length);
    return SHELL_DEP_OK;
  }
  for (unsigned j = 0; j < jobs->initial_count; j++) {
    const shell_act_initial_t *seed = jobs->initial + j;
    if (seed->absent && seed->name.length == ref.bytes.length &&
        !memcmp(s + ref.bytes.start, s + seed->name.start, seed->name.length)) {
      *present = false;
      return SHELL_DEP_OK;
    }
  }
  return SHELL_DEP_EUNMODELED;
}
shell_dep_error_t act_choose(const act_jobs_t *jobs, const char *s,
                             act_word_t choice, shell_act_args_t args,
                             act_word_t *out) {
  act_word_t primary = {.role = choice.index ? ACT_INDEX : ACT_NAMED,
                        .index = choice.index,
                        .bytes = choice.bytes};
  bool present;
  shell_dep_error_t st =
      act_presence(jobs, s, primary, args, choice.nonempty, &present);
  if (st != SHELL_DEP_OK)
    return st;
  if (choice.alternate && !present) {
    *out = (act_word_t){.bytes = {choice.fallback.start, 0}};
    return SHELL_DEP_OK;
  }
  if (present && !choice.alternate) {
    *out = primary;
    return SHELL_DEP_OK;
  }
  act_word_t selected = {.role = choice.other,
                         .index = choice.other_index,
                         .bytes = choice.fallback};
  if (selected.role != ACT_LITERAL) {
    st = act_presence(jobs, s, selected, args, false, &present);
    if (st != SHELL_DEP_OK)
      return st;
    if (!present)
      selected = (act_word_t){.bytes = {choice.fallback.start, 0}};
  }
  *out = selected;
  return SHELL_DEP_OK;
}
static bool parameter(const char *s, shell_source_span_t ref, int *index) {
  if (!ref.length)
    return false;
  const char *p = s + ref.start;
  if (shell_ascii_digit((unsigned char)*p)) {
    if (*p == '0' || ref.length > 2)
      return false;
    *index = *p - '0';
    if (ref.length == 2) {
      if (!shell_ascii_digit((unsigned char)p[1]))
        return false;
      *index = *index * 10 + p[1] - '0';
    }
    return true;
  }
  for (unsigned j = 0; j < ref.length; j++)
    if (p[j] != '_' && !shell_ascii_alnum((unsigned char)p[j]))
      return false;
  return shell_builtin_plain_scalar_name(p, ref.length);
}
bool act_choice_decode(const char *s, shell_source_span_t word,
                       act_word_t *out) {
  unsigned at = word.start, end = at + word.length;
  if (word.length < 7 || s[at] != '"' || s[at + 1] != '$' || s[at + 2] != '{' ||
      s[end - 2] != '}' || s[end - 1] != '"')
    return false;
  return act_choice_part(s, (shell_source_span_t){at + 1, word.length - 2},
                         out);
}
bool act_choice_part(const char *s, shell_source_span_t word, act_word_t *out) {
  unsigned at = word.start, end = at + word.length;
  if (word.length < 5 || s[at] != '$' || s[at + 1] != '{' || s[end - 1] != '}')
    return false;
  at += 2;
  --end;
  unsigned begin = at;
  while (at < end && s[at] != ':' && s[at] != '-' && s[at] != '+')
    ++at;
  act_word_t w = {.role = ACT_CHOICE, .bytes = {begin, at - begin}};
  if (!parameter(s, w.bytes, &w.index))
    return false;
  if (at < end && s[at] == ':') {
    w.nonempty = true;
    ++at;
  }
  if (at == end || (s[at] != '+' && s[at] != '-'))
    return false;
  w.alternate = s[at++] == '+';
  w.fallback = (shell_source_span_t){at, end - at};
  if (at < end && s[at] == '$') {
    ++at;
    bool braced = at < end && s[at] == '{' && s[end - 1] == '}';
    if (braced) {
      ++at;
      --end;
    }
    w.fallback = (shell_source_span_t){at, end - at};
    if (!parameter(s, w.fallback, &w.other_index) ||
        (!braced && w.other_index >= 10))
      return false;
    w.other = w.other_index ? ACT_INDEX : ACT_NAMED;
    *out = w;
    return true;
  }
  for (; at < end; at++) {
    unsigned char c = (unsigned char)s[at];
    if (!shell_ascii_alnum(c) && !shell_ascii_in(" _./:+-", c))
      return false;
  }
  *out = w;
  return true;
}
/* Choice lowering. */
