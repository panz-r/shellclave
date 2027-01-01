#include "shell_activation_internal.h"
#include "shell_ascii.h"
#include <string.h>

/* This profile accepts canonical decimal subscripts only. Never
 * interpret a name's contents a second time as arithmetic syntax. */
static bool number(const char *s, shell_source_span_t key, unsigned *out) {
  if (!key.length || (key.length > 1 && s[key.start] == '0'))
    return false;
  unsigned n = 0;
  for (unsigned j = 0; j < key.length; ++j) {
    unsigned char c = (unsigned char)s[key.start + j];
    if (!shell_ascii_digit(c))
      return false;
    unsigned digit = (unsigned)(c - '0');
    if (n > (UINT32_MAX - digit) / 10u)
      return false;
    n = n * 10u + digit;
  }
  *out = n;
  return true;
}
static unsigned lower(const act_array_t *map, unsigned n) {
  unsigned lo = 0, hi = map->count;
  while (lo < hi) {
    unsigned mid = lo + (hi - lo) / 2u;
    if (map->cells[mid].number < n)
      lo = mid + 1u;
    else
      hi = mid;
  }
  return lo;
}
shell_dep_error_t act_array_find(const act_array_t *map, const char *s,
                                 shell_source_span_t key,
                                 const act_cell_t **out) {
  bool neg = key.length && s[key.start] == '-';
  if (neg) {
    ++key.start;
    --key.length;
  }
  unsigned n;
  if (!number(s, key, &n))
    return SHELL_DEP_EUNMODELED;
  if (neg) {
    if (!n || !map->count)
      return SHELL_DEP_EUNMODELED;
    unsigned last = map->cells[map->count - 1u].number;
    if (n - 1u > last)
      return SHELL_DEP_EUNMODELED;
    n = last - (n - 1u);
  }
  unsigned at = lower(map, n);
  *out = at < map->count && map->cells[at].number == n ? map->cells + at : NULL;
  return SHELL_DEP_OK;
}
shell_dep_error_t act_array_put(act_array_t *map, const char *s,
                                shell_source_span_t key,
                                shell_source_span_t value) {
  unsigned n;
  if (!number(s, key, &n))
    return SHELL_DEP_EUNMODELED;
  unsigned j = lower(map, n);
  if (j == map->count || map->cells[j].number != n) {
    if (map->count == SHELL_ACT_ARGS)
      return SHELL_DEP_ETRUNC;
    memmove(map->cells + j + 1u, map->cells + j,
            (map->count - j) * sizeof *map->cells);
    ++map->count;
  }
  map->cells[j] = (act_cell_t){n, key, value};
  return SHELL_DEP_OK;
}

shell_dep_error_t act_array_install(act_jobs_t *state, const char *s,
                                    shell_source_span_t name,
                                    const act_array_t *map) {
  const act_binding_t *b = act_lookup(state, s, name);
  if (b && b->kind == ACT_BIND_ARRAY) {
    state->arrays[b->token] = *map;
    return SHELL_DEP_OK;
  }
  if (b && (b->kind != ACT_BIND_UNSET || b->scope || b->latent || b->exported))
    return SHELL_DEP_EUNMODELED;
  if (state->array_count == ACT_ARRAYS)
    return SHELL_DEP_ETRUNC;
  shell_dep_error_t st = act_store(
      state, s,
      (act_binding_t){
          .name = name, .kind = ACT_BIND_ARRAY, .token = state->array_count});
  if (st != SHELL_DEP_OK)
    return st;
  state->arrays[state->array_count++] = *map;
  return SHELL_DEP_OK;
}
const act_array_t *act_array_get(const act_jobs_t *state, const char *s,
                                 shell_source_span_t name) {
  const act_binding_t *b = act_lookup(state, s, name);
  return b && b->kind == ACT_BIND_ARRAY ? state->arrays + b->token : NULL;
}

static shell_dep_error_t key_value(const act_jobs_t *state, const char *s,
                                   act_word_t w, shell_act_args_t args,
                                   shell_source_span_t *out) {
  shell_source_span_t key = w.fallback;
  if (w.other == ACT_NAMED) {
    const act_binding_t *b = act_lookup(state, s, key);
    if (!b || b->kind != ACT_BIND_BYTES)
      return SHELL_DEP_EUNMODELED;
    key = b->value;
  } else if (w.other == ACT_INDEX) {
    if (w.index < 1 || (unsigned)w.index > args.count)
      return SHELL_DEP_EUNMODELED;
    key = args.fields[w.index - 1];
  } else if (w.other != ACT_LITERAL)
    return SHELL_DEP_EUNMODELED;
  *out = key;
  return SHELL_DEP_OK;
}
shell_dep_error_t act_element(const act_jobs_t *state, const char *s,
                              act_word_t w, shell_act_args_t args,
                              const act_cell_t **out) {
  const act_array_t *map = act_array_get(state, s, w.bytes);
  if (!map)
    return SHELL_DEP_EUNMODELED;
  shell_source_span_t key;
  shell_dep_error_t st = key_value(state, s, w, args, &key);
  if (st != SHELL_DEP_OK)
    return st;
  return act_array_find(map, s, key, out);
}
