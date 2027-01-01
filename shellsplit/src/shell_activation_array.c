#include "shell_activation_internal.h"
#include "shell_ascii.h"
#include "shell_builtin_internal.h"
#include <string.h>

/* This profile accepts canonical decimal subscripts only. Never
 * interpret a name's contents a second time as arithmetic syntax. */
bool act_array_number(const char *s, shell_source_span_t key, unsigned *out) {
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
  if (!act_array_number(s, key, &n))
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
static SHELL_NONNULL(1, 2) shell_dep_error_t
    store_cell(act_array_t *map, const char *s, act_cell_t cell) {
  shell_source_span_t key = cell.key;
  unsigned n;
  if (!act_array_number(s, key, &n))
    return SHELL_DEP_EUNMODELED;
  unsigned j = lower(map, n);
  if (j == map->count || map->cells[j].number != n) {
    if (map->count == SHELL_ACT_ARGS)
      return SHELL_DEP_ETRUNC;
    memmove(map->cells + j + 1u, map->cells + j,
            (map->count - j) * sizeof *map->cells);
    ++map->count;
  }
  cell.number = n;
  map->cells[j] = cell;
  return SHELL_DEP_OK;
}

shell_dep_error_t act_array_put(act_array_t *map, const char *s,
                                shell_source_span_t key,
                                shell_source_span_t value) {
  return store_cell(map, s, (act_cell_t){.key = key, .value = value});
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
  if (w.other == ACT_CALC)
    return act_number_field(state, args, key, out);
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

shell_dep_error_t act_array_build(act_jobs_t *state, const act_program_t *p,
                                  const act_op_t *op, shell_act_args_t args,
                                  const act_frame_t *frame, unsigned depth) {
  act_array_t next = {0};
  if (op->kind == ACT_ARRAY_WRITE || op->kind == ACT_ARRAY_MERGE) {
    const act_array_t *old = act_array_get(state, p->source, op->head);
    if (old)
      next = *old;
  }
  uint64_t cursor =
      next.count ? (uint64_t)next.cells[next.count - 1u].number + 1u : 0;
  for (unsigned j = 0; j < op->count; ++j) {
    const act_word_t *key = p->words + op->words + 2u * j;
    if (key->role == ACT_AUTO_KEY && !frame &&
        (key[1].role == ACT_INDEX || key[1].role == ACT_VECTOR ||
         (key[1].role == ACT_WINDOW && key[1].other == ACT_VECTOR)))
      return SHELL_DEP_EUNMODELED;
    act_globs_t value;
    shell_dep_error_t err = act_glob_args(p->source, state, key + 1, 1, args,
                                          NULL, p->directory, 0, frame, &value);
    if (err != SHELL_DEP_OK)
      return err;
    if (key->role == ACT_AUTO_KEY) {
      if (value.used || value.failed)
        return SHELL_DEP_EUNMODELED;
      if (value.values.count && cursor + value.values.count > SHELL_ACT_ARGS)
        return SHELL_DEP_ETRUNC;
      for (unsigned k = 0; k < value.values.count; ++k) {
        shell_source_span_t target =
            act_index_word(p->array_indices.start, (unsigned)cursor++);
        err = store_cell(&next, p->source,
                         (act_cell_t){.key = target,
                                      .value = value.values.fields[k],
                                      .row = value.rows[k],
                                      .match = value.matches[k],
                                      .supplier = value.suppliers[k]});
        if (err)
          return err;
      }
      continue;
    }
    cursor = (uint64_t)key->length + 1u;
    /* A scalar assignment must not lose pathname witnesses. */
    if (value.used || value.values.count != 1)
      return SHELL_DEP_EUNMODELED;
    shell_source_span_t target = key->bytes;
    if (op->kind == ACT_ARRAY_WRITE) {
      err = key_value(state, p->source, *key, args, &target);
      if (err != SHELL_DEP_OK)
        return err;
      if (target.length && p->source[target.start] == '-') {
        const act_cell_t *hit;
        err = act_array_find(&next, p->source, target, &hit);
        if (err != SHELL_DEP_OK || !hit)
          return SHELL_DEP_EUNMODELED;
        target = hit->key;
      }
    }
    err = store_cell(&next, p->source,
                     (act_cell_t){.key = target,
                                  .value = value.values.fields[0],
                                  .row = value.rows[0],
                                  .match = value.matches[0],
                                  .supplier = value.suppliers[0]});
    if (err)
      return err;
  }
  /* New or overwritten cells have no version. Copied siblings keep
   * their original creation witness. The route budget bounds the clock. */
  for (unsigned j = 0; j < next.count; ++j)
    if (!next.cells[j].version)
      next.cells[j].version = ++state->array_clock;
  if (op->kind == ACT_ARRAY_LOCAL) {
    const act_binding_t *b = act_lookup(state, p->source, op->head);
    if (!depth || (b && b->exported))
      return SHELL_DEP_EUNMODELED;
    if (!b || b->scope != depth) {
      if (state->array_count == ACT_ARRAYS)
        return SHELL_DEP_ETRUNC;
      shell_dep_error_t st =
          act_declare(state, p->source,
                      (act_binding_t){.name = op->head,
                                      .kind = ACT_BIND_ARRAY,
                                      .token = state->array_count},
                      depth);
      if (st != SHELL_DEP_OK)
        return st;
      state->arrays[state->array_count++] = next;
      return SHELL_DEP_OK;
    }
  }
  return act_array_install(state, p->source, op->head, &next);
}

bool act_array_name(const char *s, shell_source_span_t n) {
  if (!n.length ||
      (!shell_ascii_alpha((unsigned char)s[n.start]) && s[n.start] != '_'))
    return false;
  for (unsigned j = 1; j < n.length; ++j)
    if (!shell_ascii_alnum((unsigned char)s[n.start + j]) &&
        s[n.start + j] != '_')
      return false;
  return !(n.length == 4 && !memcmp(s + n.start, "PATH", 4)) &&
         !(n.length == 6 && !memcmp(s + n.start, "LC_ALL", 6)) &&
         shell_builtin_plain_scalar_name(s + n.start, n.length);
}
static shell_dep_error_t indexed_write(act_program_t *, unsigned, unsigned,
                                       unsigned, act_link_t, unsigned *);
shell_dep_error_t act_array_compile(act_program_t *p, unsigned start,
                                    unsigned end, act_link_t link,
                                    unsigned *after) {
  const char *s = p->source;
  size_t prefix;
  *after = start;
  array_word_t kind =
      shell_tokenizer_array_assignment_probe(s, end, start, true, &prefix);
  if (kind == ARRAY_WORD_INDEXED)
    return indexed_write(p, start, (unsigned)prefix, end, link, after);
  if (kind != ARRAY_WORD_COMPOUND)
    return SHELL_DEP_OK;
  if (prefix <= start + 1u || prefix >= end || s[prefix - 1] != '=')
    return SHELL_DEP_EUNMODELED;
  shell_source_span_t name = {start, (unsigned)prefix - start - 1u};
  bool merge = s[prefix - 2] == '+';
  if (merge)
    --name.length;
  if (!act_array_name(s, name))
    return SHELL_DEP_EUNMODELED;
  if (p->count == ACT_OPS)
    return SHELL_DEP_ETRUNC;
  act_op_t op = {.kind = merge ? ACT_ARRAY_MERGE : ACT_ARRAY_BUILD,
                 .head = name,
                 .incoming = link,
                 .words = p->used};
  unsigned at = (unsigned)prefix + 1u;
  for (;;) {
    while (at < end && shell_ascii_in(" \t\n", s[at]))
      ++at;
    if (at == end)
      return SHELL_DEP_EUNMODELED;
    if (s[at] == ')')
      break;
    if (op.count == SHELL_ACT_ARGS ||
        p->used + 2u * (op.count + 1u) > ACT_WORDS)
      return SHELL_DEP_ETRUNC;
    if (s[at] != '[') {
      size_t stop;
      if (!shell_source_skip_shell_word(s, end, at, &stop) || stop <= at ||
          stop > end || (stop < end && !shell_ascii_in(" \t\n)", s[stop])))
        return SHELL_DEP_EUNMODELED;
      shell_source_span_t rhs = {at, (unsigned)stop - at};
      act_word_t *pair = p->words + p->used + 2u * op.count++;
      pair[0] = (act_word_t){.role = ACT_AUTO_KEY};
      const shell_product_t *product =
          p->products ? shell_product_site(p->products, rhs) : NULL;
      if (p->collecting && s[at] != '"' && s[at] != '\'' &&
          !memchr(s + at, '$', rhs.length) && memchr(s + at, '{', rhs.length))
        pair[1] = (act_word_t){.role = ACT_PRODUCT, .bytes = rhs};
      else if (product)
        pair[1] = (act_word_t){.role = ACT_PRODUCT,
                               .bytes = rhs,
                               .index = (int)(product - p->products->items)};
      else if (p->numbers && (act_window_word(s, rhs, pair + 1) ||
                              act_number_word(s, rhs, false, pair + 1))) {
        /* Auto-index the expanded members, not source words. */
      } else if (act_match_word(s, rhs, true, pair + 1))
        p->uses_matches = true;
      else if (p->choices && act_choice_decode(s, rhs, pair + 1)) {
        if (pair[1].other == ACT_INDEX && !p->positionals)
          return SHELL_DEP_EUNMODELED;
      } else if (act_array_word(s, rhs, pair + 1)) {
        if (pair[1].role == ACT_SIZE)
          return SHELL_DEP_EUNMODELED;
      } else if (!act_operand(s, rhs, (shell_source_span_t){0}, pair + 1))
        return SHELL_DEP_EUNMODELED;
      p->needs_keys = true;
      at = (unsigned)stop;
      continue;
    }
    if (s[at++] != '[')
      return SHELL_DEP_EUNMODELED;
    unsigned begin = at;
    while (at < end && shell_ascii_digit((unsigned char)s[at]))
      ++at;
    shell_source_span_t key = {begin, at - begin};
    unsigned index;
    if (at + 2u > end || s[at] != ']' || s[at + 1] != '=' ||
        !act_array_number(s, key, &index))
      return SHELL_DEP_EUNMODELED;
    at += 2u;
    act_word_t *pair = p->words + p->used + 2u * op.count++;
    pair[0] = (act_word_t){.bytes = key, .length = index};
    pair[1] = (act_word_t){.bytes = {at, 0}};
    if (at < end && !shell_ascii_in(" \t\n)", s[at])) {
      size_t stop;
      if (!shell_source_skip_shell_word(s, end, at, &stop) || stop <= at ||
          stop > end)
        return SHELL_DEP_EUNMODELED;
      shell_source_span_t rhs = {at, (unsigned)stop - at};
      if (act_match_word(s, rhs, false, pair + 1))
        p->uses_matches = true;
      else if (!act_operand(s, rhs, (shell_source_span_t){0}, pair + 1) &&
               !act_array_word(s, rhs, pair + 1) &&
               !(p->choices && act_choice_decode(s, rhs, pair + 1)))
        return SHELL_DEP_EUNMODELED;
      if (pair[1].role == ACT_KEYS || pair[1].role == ACT_VALUES ||
          pair[1].role == ACT_VECTOR)
        return SHELL_DEP_EUNMODELED;
      at = (unsigned)stop;
    }
    if (at < end && !shell_ascii_in(" \t\n)", s[at]))
      return SHELL_DEP_EUNMODELED;
  }
  op.site = (shell_source_span_t){start, at + 1u - start};
  p->ops[p->count++] = op;
  p->used += 2u * op.count;
  *after = at + 1u;
  return SHELL_DEP_OK;
}

static bool subscript(const char *s, shell_source_span_t key, act_word_t *out) {
  if (!key.length)
    return false;
  if (s[key.start] == '$') {
    ++key.start;
    --key.length;
    bool brace = key.length > 2 && s[key.start] == '{' &&
                 s[key.start + key.length - 1] == '}';
    if (brace) {
      ++key.start;
      key.length -= 2;
    }
    unsigned n;
    if (key.length <= (brace ? 2u : 1u) && act_array_number(s, key, &n) &&
        n > 0) {
      out->other = ACT_INDEX;
      out->index = (int)n;
      return true;
    }
    if (!act_array_name(s, key))
      return false;
  }
  out->fallback = key;
  if (act_array_name(s, key)) {
    out->other = ACT_NAMED;
    return true;
  }
  bool neg = s[key.start] == '-';
  if (neg) {
    ++key.start;
    --key.length;
  }
  unsigned n;
  return act_array_number(s, key, &n) && (!neg || n);
}
bool act_array_subject(const char *s, shell_source_span_t w, act_word_t *out) {
  unsigned at = w.start, end = w.start + w.length;
  if (w.length >= 2 && s[at] == '"' && s[end - 1] == '"') {
    ++at;
    --end;
  }
  if (end - at < 7 || s[at] != '$' || s[at + 1] != '{' || s[end - 1] != '}')
    return false;
  at += 2u;
  --end;
  bool keys = s[at] == '!', count = s[at] == '#';
  if (keys || count)
    ++at;
  unsigned begin = at;
  while (at < end && s[at] != '[')
    ++at;
  shell_source_span_t name = {begin, at - begin};
  if (act_array_name(s, name) && !keys && !count && end - at > 4u &&
      !memcmp(s + at, "[@]:", 4)) {
    at += 4u;
    bool relative = false;
    if (at < end && s[at] == ' ') {
      while (at < end && s[at] == ' ')
        ++at;
      if (at < end && s[at] == '-') {
        relative = true;
        ++at;
      }
    }
    unsigned begin_offset = at, offset;
    while (at < end && shell_ascii_digit((unsigned char)s[at]))
      ++at;
    if (!act_array_number(
            s, (shell_source_span_t){begin_offset, at - begin_offset},
            &offset) ||
        offset > INT32_MAX)
      return false;
    act_word_t slice = {
        .role = ACT_VALUES, .bytes = name, .index = (int)offset};
    if (relative)
      slice.index = -(int)offset;
    if (at < end) {
      if (s[at++] != ':' ||
          !act_array_number(s, (shell_source_span_t){at, end - at},
                            &slice.length))
        return false;
      slice.limited = true;
    }
    *out = slice;
    return true;
  }
  if (act_array_name(s, name) && !keys && !count && end - at >= 4u) {
    unsigned close = at + 1u;
    while (close < end && s[close] != ']')
      ++close;
    if (close + 1u < end) {
      act_word_t choice = {
          .role = ACT_ELEMENT, .bytes = name, .conditional = true};
      if (!subscript(s, (shell_source_span_t){at + 1u, close - at - 1u},
                     &choice))
        return false;
      unsigned cursor = close + 1u;
      if (s[cursor] == ':') {
        choice.nonempty = true;
        ++cursor;
      }
      if (cursor >= end || (s[cursor] != '-' && s[cursor] != '+'))
        return false;
      choice.alternate = s[cursor++] == '+';
      choice.replacement = (shell_source_span_t){cursor, end - cursor};
      for (; cursor < end; ++cursor)
        if (!shell_ascii_alnum((unsigned char)s[cursor]) &&
            !shell_ascii_in("_./: -", s[cursor]))
          return false;
      *out = choice;
      return true;
    }
  }
  if (!act_array_name(s, name) || end - at < 3u || s[end - 1] != ']')
    return false;
  if (count) {
    if (end - at != 3u || (s[at + 1] != '@' && s[at + 1] != '*'))
      return false;
    *out = (act_word_t){.role = ACT_SIZE, .bytes = name};
    return true;
  }
  if (end - at != 3u || s[at + 1] != '@') {
    act_word_t result = {.role = ACT_ELEMENT, .bytes = name};
    if (keys ||
        !subscript(s, (shell_source_span_t){at + 1u, end - at - 2u}, &result))
      return false;
    *out = result;
    return true;
  }
  *out = (act_word_t){.role = keys ? ACT_KEYS : ACT_VALUES, .bytes = name};
  return true;
}

bool act_array_word(const char *s, shell_source_span_t w, act_word_t *out) {
  return w.length >= 2 && s[w.start] == '"' &&
         s[w.start + w.length - 1] == '"' && act_array_subject(s, w, out);
}
/* Only one ordinary subscript, with no second shell expansion.
 * Pure arithmetic and decimal materialization are checked at use. */
bool act_computed_target(const char *s, shell_source_span_t text,
                         act_word_t *out) {
  unsigned at = text.start, end = at + text.length;
  while (at < end && s[at] != '[')
    ++at;
  shell_source_span_t name = {text.start, at - text.start};
  if (end - at < 3 || s[end - 1] != ']' || !act_array_name(s, name))
    return false;
  shell_source_span_t key = {at + 1, end - at - 2};
  bool operand = false;
  for (unsigned j = 0; j < key.length; ++j) {
    unsigned char b = (unsigned char)s[key.start + j];
    if (shell_ascii_alnum(b) || b == '_')
      operand = true;
    else if (!shell_ascii_in("+-*/%() \t", b))
      return false;
  }
  if (!operand)
    return false;
  *out = (act_word_t){
      .role = ACT_ELEMENT, .bytes = name, .other = ACT_CALC, .fallback = key};
  return true;
}
bool act_array_target(const char *s, shell_source_span_t text,
                      act_word_t *out) {
  unsigned at = text.start, end = at + text.length;
  while (at < end && s[at] != '[')
    ++at;
  shell_source_span_t name = {text.start, at - text.start};
  if (end - at < 3u || s[end - 1u] != ']' || !act_array_name(s, name))
    return false;
  act_word_t w = {.role = ACT_ELEMENT, .bytes = name};
  if (!subscript(s, (shell_source_span_t){at + 1u, end - at - 2u}, &w))
    return false;
  *out = w;
  return true;
}
static shell_dep_error_t indexed_write(act_program_t *p, unsigned start,
                                       unsigned prefix, unsigned end,
                                       act_link_t link, unsigned *after) {
  const char *s = p->source;
  if (p->count == ACT_OPS || p->used > ACT_WORDS - 2u)
    return SHELL_DEP_ETRUNC;
  act_word_t pair[2] = {0};
  if (prefix <= start + 1u)
    return SHELL_DEP_EUNMODELED;
  shell_source_span_t target = {start, prefix - start - 1u};
  if (!act_array_target(s, target, pair) &&
      !(p->numbers && act_computed_target(s, target, pair)))
    return SHELL_DEP_EUNMODELED;
  size_t stop = prefix;
  if (prefix < end && !shell_ascii_in(" \t\n;|&", s[prefix])) {
    if (!shell_source_skip_shell_word(s, end, prefix, &stop) ||
        stop <= prefix || stop > end)
      return SHELL_DEP_EUNMODELED;
    shell_source_span_t rhs = {prefix, (unsigned)stop - prefix};
    if (p->numbers && act_number_word(s, rhs, true, pair + 1)) {
      /* Require a pure projection before publishing a cell. */
    } else if (act_match_word(s, rhs, false, pair + 1))
      p->uses_matches = true;
    else if (!act_operand(s, rhs, (shell_source_span_t){0}, pair + 1) &&
             !act_array_word(s, rhs, pair + 1) &&
             !(p->choices && act_choice_decode(s, rhs, pair + 1)))
      return SHELL_DEP_EUNMODELED;
    if (pair[1].role == ACT_VECTOR || pair[1].role == ACT_KEYS ||
        pair[1].role == ACT_VALUES)
      return SHELL_DEP_EUNMODELED;
  } else
    pair[1].bytes = (shell_source_span_t){prefix, 0};
  p->ops[p->count++] = (act_op_t){.kind = ACT_ARRAY_WRITE,
                                  .incoming = link,
                                  .site = {start, (unsigned)stop - start},
                                  .head = pair[0].bytes,
                                  .words = p->used,
                                  .count = 1};
  memcpy(p->words + p->used, pair, sizeof pair);
  p->used += 2u;
  *after = (unsigned)stop;
  return SHELL_DEP_OK;
}

shell_dep_error_t act_array_erase(act_jobs_t *state, const char *s,
                                  act_word_t w, shell_act_args_t args) {
  const act_cell_t *cell;
  shell_dep_error_t st = act_element(state, s, w, args, &cell);
  if (st != SHELL_DEP_OK || !cell)
    return st;
  const act_binding_t *b = act_lookup(state, s, w.bytes);
  act_array_t *map = state->arrays + b->token;
  unsigned j = (unsigned)(cell - map->cells);
  --map->count;
  memmove(map->cells + j, map->cells + j + 1,
          (map->count - j) * sizeof *map->cells);
  return SHELL_DEP_OK;
}

void act_array_release(act_jobs_t *state, unsigned slot) {
  unsigned last = --state->array_count;
  if (last == slot)
    return;
  state->arrays[slot] = state->arrays[last];
  for (unsigned j = 0; j < state->bindings; ++j) {
    act_binding_t *b = state->saved + j;
    if (b->kind == ACT_BIND_ARRAY && b->token == last) {
      b->token = slot;
      break;
    }
  }
}

shell_dep_error_t act_array_window(const act_jobs_t *state, const char *s,
                                   act_word_t word, act_window_t *out) {
  const act_array_t *map = act_array_get(state, s, word.bytes);
  if (!map)
    return SHELL_DEP_EUNMODELED;
  unsigned offset = (unsigned)word.index, first = map->count;
  if (word.index >= 0)
    first = lower(map, offset);
  else if (map->count) {
    unsigned back = (unsigned)(-(word.index + 1));
    unsigned last = map->cells[map->count - 1u].number;
    if (back <= last)
      first = lower(map, last - back);
  }
  unsigned count = map->count - first;
  if (word.limited && word.length < count)
    count = word.length;
  *out = (act_window_t){map->cells + first, count, map->count};
  return SHELL_DEP_OK;
}

shell_dep_error_t act_project_cell(const act_jobs_t *state, const char *s,
                                   act_word_t w, shell_act_args_t args,
                                   shell_source_span_t *value,
                                   const act_cell_t **origin) {
  const act_cell_t *hit;
  shell_dep_error_t st = act_element(state, s, w, args, &hit);
  if (st)
    return st;
  shell_source_span_t empty = {w.bytes.start, 0};
  *value = hit ? hit->value : empty;
  *origin = hit;
  if (w.conditional) {
    bool present = hit && (!w.nonempty || value->length);
    if (present == w.alternate) {
      *value = w.replacement;
      *origin = NULL;
    } else if (w.alternate) {
      *value = empty;
      *origin = NULL;
    }
  }
  return SHELL_DEP_OK;
}
