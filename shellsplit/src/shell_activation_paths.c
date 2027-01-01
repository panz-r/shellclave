#include "shell_activation_internal.h"
#include "shell_builtin_internal.h"
#include "shell_scalar_pattern_internal.h"
#include <string.h>
static shell_dep_error_t listing(const char *s, size_t size,
                                 const shell_act_directory_t *dir,
                                 shell_source_span_t prefix) {
  if (size > 65536u || dir->count > 1024u)
    return SHELL_DEP_ETRUNC;
  for (unsigned j = 0; j < dir->count; ++j) {
    shell_source_span_t n = dir->names[j];
    if (!n.length || n.start > size || n.length > size - n.start)
      return SHELL_DEP_EUNMODELED;
    if (prefix.length) {
      if (n.length <= prefix.length ||
          memcmp(s + n.start, s + prefix.start, prefix.length))
        return SHELL_DEP_EUNMODELED;
      n.start += prefix.length;
      n.length -= prefix.length;
    }
    const char *name = s + n.start;
    if (memchr(name, 0, n.length) || memchr(name, '/', n.length) ||
        (n.length == 1 && *name == '.') ||
        (n.length == 2 && !memcmp(name, "..", 2)))
      return SHELL_DEP_EUNMODELED;
    if (j) {
      shell_source_span_t prev = dir->names[j - 1];
      prev.start += prefix.length;
      prev.length -= prefix.length;
      int cmp = memcmp(s + prev.start, name,
                       n.length < prev.length ? n.length : prev.length);
      if (cmp > 0 || (!cmp && prev.length >= n.length))
        return SHELL_DEP_EUNMODELED;
    }
  }
  return SHELL_DEP_OK;
}
shell_dep_error_t act_component(const char *s, shell_source_span_t pattern,
                                shell_source_span_t name, bool *match) {
  const char *p = s + pattern.start, *value = s + name.start;
  if (!pattern.length || pattern.length > SHELL_SCALAR_PATTERN_BYTES ||
      memchr(p, '/', pattern.length) ||
      !shell_scalar_trim_pattern(p, pattern.length))
    return SHELL_DEP_EUNMODELED;
  shell_scalar_pattern_atom_t atoms[SHELL_SCALAR_PATTERN_BYTES];
  size_t count = shell_scalar_pattern_atoms(p, pattern.length, atoms),
         remaining = name.length;
  bool matched = false;
  if (!shell_scalar_pattern_match(atoms, count, true, true, false, &value,
                                  &remaining, &matched))
    return SHELL_DEP_ETRUNC;
  *match = matched;
  return SHELL_DEP_OK;
}
shell_dep_error_t act_matches(const char *s, shell_source_span_t pattern,
                              const shell_act_directory_t *dir, bool dot,
                              act_values_t *out) {
  act_values_t values = {0};
  shell_act_directory_t scoped;
  unsigned skip;
  shell_dep_error_t resolved = act_locate(s, pattern, dir, &scoped, &skip);
  if (resolved != SHELL_DEP_OK)
    return resolved;
  pattern.start += skip;
  pattern.length -= skip;
  for (unsigned j = 0; j < scoped.count; ++j) {
    shell_source_span_t name = scoped.names[j];
    name.start += skip;
    name.length -= skip;
    if (!dot && s[name.start] == '.' && s[pattern.start] != '.')
      continue;
    bool match;
    shell_dep_error_t st = act_component(s, pattern, name, &match);
    if (st != SHELL_DEP_OK)
      return st;
    if (!match)
      continue;
    if (values.count == SHELL_ACT_ARGS)
      return SHELL_DEP_ETRUNC;
    values.fields[values.count++] = scoped.names[j];
  }
  *out = values;
  return SHELL_DEP_OK;
}
shell_act_glob_action_t act_glob_finish(shell_source_span_t word,
                                        unsigned options,
                                        act_values_t *fields) {
  if (!(options & SHELL_ACT_OFF)) {
    if (fields->count)
      return SHELL_ACT_MATCHED;
    if (options & SHELL_ACT_FAIL)
      return SHELL_ACT_FAILED;
    if (options & SHELL_ACT_NULL)
      return SHELL_ACT_OMITTED;
  }
  fields->fields[0] = word;
  fields->count = 1;
  return options & SHELL_ACT_OFF ? SHELL_ACT_DISABLED : SHELL_ACT_RETAINED;
}
shell_dep_error_t act_glob_word(const char *s, shell_source_span_t word,
                                const shell_act_directory_t *dir,
                                unsigned options, act_values_t *out,
                                shell_act_glob_t *event) {
  act_values_t fields = {0};
  if (!(options & SHELL_ACT_OFF)) {
    shell_dep_error_t st =
        act_matches(s, word, dir, (options & SHELL_ACT_DOT) != 0, &fields);
    if (st != SHELL_DEP_OK)
      return st;
  }
  unsigned actual = fields.count;
  shell_act_glob_action_t action = act_glob_finish(word, options, &fields);
  *event = (shell_act_glob_t){.pattern = word,
                              .options = options,
                              .action = action,
                              .matches = actual,
                              .original = actual,
                              .count = fields.count};
  *out = fields;
  return SHELL_DEP_OK;
}
shell_dep_error_t act_glob_args(const char *s, const act_jobs_t *state,
                                const act_word_t *words, unsigned count,
                                shell_act_args_t args,
                                const shell_source_span_t *iterator,
                                const shell_act_directory_t *dir,
                                unsigned options, const act_frame_t *frame,
                                act_globs_t *out) {
  if (count > SHELL_ACT_ARGS)
    return SHELL_DEP_ETRUNC;
  act_globs_t v = {0};
  for (unsigned i = 0; i < count; ++i) {
    act_values_t part;
    const act_word_t *w = words + i;
    act_word_t window;
    if (w->role == ACT_WINDOW) {
      shell_dep_error_t status = act_number_window(state, args, w, &window);
      if (status)
        return status;
      w = &window;
    }
    act_word_t selected;
    if (w->role == ACT_CHOICE) {
      shell_dep_error_t status = act_choose(state, s, *w, args, &selected);
      if (status != SHELL_DEP_OK)
        return status;
      w = &selected;
    }
    if (w->role == ACT_VALUES || w->role == ACT_KEYS) {
      act_window_t view;
      shell_dep_error_t st = act_array_window(state, s, *w, &view);
      if (st)
        return st;
      if (view.count > SHELL_ACT_ARGS - v.values.count)
        return SHELL_DEP_ETRUNC;
      part.count = view.count;
      for (unsigned j = 0; j < view.count; j++) {
        const act_cell_t *cell = view.cells + j;
        part.fields[j] = w->role == ACT_KEYS ? cell->key : cell->value;
        if (w->role == ACT_VALUES) {
          v.rows[v.values.count + j] = cell->row;
          v.matches[v.values.count + j] = cell->match;
          v.suppliers[v.values.count + j] = cell->supplier;
        }
      }
    } else if (w->role == ACT_ELEMENT) {
      if (v.values.count == SHELL_ACT_ARGS)
        return SHELL_DEP_ETRUNC;
      const act_cell_t *origin;
      part.count = 1;
      shell_dep_error_t st =
          act_project_cell(state, s, *w, args, part.fields, &origin);
      if (st)
        return st;
      if (origin) {
        v.rows[v.values.count] = origin->row;
        v.matches[v.values.count] = origin->match;
        v.suppliers[v.values.count] = origin->supplier;
      }
    } else if (w->role == ACT_PATHNAME) {
      if (!dir)
        return SHELL_DEP_EUNMODELED;
      if (v.used == SHELL_ACT_ARGS)
        return SHELL_DEP_ETRUNC;
      shell_act_glob_t *e = v.events + v.used++;
      shell_dep_error_t st = act_glob_word(s, w->bytes, dir, options, &part, e);
      if (st != SHELL_DEP_OK)
        return st;
      e->word = i + 1;
      e->first = v.values.count;
      if (e->action == SHELL_ACT_FAILED) {
        v.failed = true;
        v.values.count = 0;
        break;
      }
    } else {
      shell_dep_error_t st =
          act_expand_bound(state, s, w, 1, args, iterator, &part);
      if (st != SHELL_DEP_OK)
        return st;
      if (w->role == ACT_MATCH) {
        if (part.count > SHELL_ACT_ARGS - v.values.count)
          return SHELL_DEP_ETRUNC;
        for (unsigned j = 0; j < part.count; j++)
          v.matches[v.values.count + j] = act_match_ref(state, w, j);
      }
      if (w->role == ACT_NAMED) {
        const act_binding_t *b = act_lookup(state, s, w->bytes);
        if (v.values.count == SHELL_ACT_ARGS)
          return SHELL_DEP_ETRUNC;
        v.matches[v.values.count] = b->match;
        v.rows[v.values.count] = b->row;
        v.suppliers[v.values.count] = b->supplier;
        if (b->origin.pattern.length) {
          if (v.used == SHELL_ACT_ARGS)
            return SHELL_DEP_ETRUNC;
          shell_act_glob_t e = b->origin;
          e.first = v.values.count;
          e.word = i + 1u;
          v.events[v.used++] = e;
        }
      }
      if (frame && frame->trace.count) {
        st = act_forward(&frame->trace, frame->offset, *w, args, part.count,
                         i + 1u, &v);
        if (st != SHELL_DEP_OK)
          return st;
      }
    }
    if (part.count > SHELL_ACT_ARGS - v.values.count)
      return SHELL_DEP_ETRUNC;
    /* A temporary sourced frame can have equal text but no ownership of
     * the caller's positional suppliers. Require the exact live slice. */
    if (frame && part.count &&
        args.fields == frame->values.fields + frame->offset &&
        (w->role == ACT_INDEX || w->role == ACT_VECTOR)) {
      unsigned first = w->index > 0 ? (unsigned)w->index - 1u
                                    : (unsigned)((int)args.count + w->index);
      memcpy(v.matches + v.values.count,
             frame->trace.matches + frame->offset + first,
             part.count * sizeof *v.matches);
      memcpy(v.rows + v.values.count, frame->trace.rows + frame->offset + first,
             part.count * sizeof *v.rows);
      memcpy(v.suppliers + v.values.count,
             frame->trace.suppliers + frame->offset + first, part.count);
    }
    memcpy(v.values.fields + v.values.count, part.fields,
           part.count * sizeof *part.fields);
    v.values.count += part.count;
  }
  *out = v;
  return SHELL_DEP_OK;
}
bool act_pattern_word(const char *s, shell_source_span_t word) {
  unsigned prefix = word.length;
  while (prefix && s[word.start + prefix - 1] != '/')
    --prefix;
  for (unsigned i = 0; i < prefix; ++i) {
    unsigned char c = (unsigned char)s[word.start + i];
    if (!shell_ascii_alnum(c) && !shell_ascii_in("/_.:+-", c))
      return false;
    if (c == '/' && i && s[word.start + i - 1] == '/')
      return false;
  }
  word.start += prefix;
  word.length -= prefix;
  if (!word.length || word.length > SHELL_SCALAR_PATTERN_BYTES)
    return false;
  bool active = false;
  for (unsigned j = 0; j < word.length; ++j) {
    unsigned char c = (unsigned char)s[word.start + j];
    if (shell_ascii_in("*?[", c))
      active = true;
    else if (!shell_ascii_alnum(c) && !shell_ascii_in("_.:+-]!^", c))
      return false;
  }
  return active && shell_scalar_trim_pattern(s + word.start, word.length);
}
shell_dep_error_t act_project_globs(const act_trace_t *trace, unsigned first,
                                    unsigned count, unsigned word,
                                    act_globs_t *out) {
  unsigned end = first + count;
  for (unsigned j = 0; j < trace->count; ++j) {
    shell_act_glob_t e = trace->events[j];
    unsigned left = first > e.first ? first : e.first;
    unsigned right = end < e.first + e.count ? end : e.first + e.count;
    if (left >= right) {
      if (count || e.count || e.first != first || e.action != SHELL_ACT_OMITTED)
        continue;
    }
    if (out->used == SHELL_ACT_ARGS)
      return SHELL_DEP_ETRUNC;
    if (!e.original)
      e.original = e.matches;
    e.first = out->values.count + left - first;
    e.count = right - left;
    e.word = word;
    if (e.matches)
      e.matches = e.count;
    out->events[out->used++] = e;
  }
  return SHELL_DEP_OK;
}
shell_dep_error_t act_forward(const act_trace_t *trace, unsigned offset,
                              act_word_t word, shell_act_args_t args,
                              unsigned width, unsigned position,
                              act_globs_t *out) {
  if (word.role == ACT_INDEX)
    return act_project_globs(trace, offset + (unsigned)word.index - 1u, 1,
                             position, out);
  if (word.role != ACT_VECTOR)
    return SHELL_DEP_OK;
  bool whole = word.index == 1 && !word.limited;
  if (!whole && !width)
    return SHELL_DEP_OK;
  unsigned first = word.index > 0 ? (unsigned)word.index - 1u
                                  : (unsigned)((int)args.count + word.index);
  if (!whole)
    return act_project_globs(trace, offset + first, width, position, out);
  for (unsigned i = 0; i < trace->count; ++i) {
    act_trace_t one = {.count = 1, .events = {trace->events[i]}};
    unsigned start = one.events[0].first;
    if (!one.events[0].count && start < offset)
      continue;
    unsigned before = out->used;
    shell_dep_error_t st =
        act_project_globs(&one, one.events[0].count ? offset : start,
                          one.events[0].count ? width : 0, position, out);
    if (st != SHELL_DEP_OK)
      return st;
    if (before != out->used && !one.events[0].count)
      out->events[before].first += start - offset;
  }
  return SHELL_DEP_OK;
}
shell_dep_error_t act_directory_check(const char *s, size_t size,
                                      const shell_act_directory_t *dir) {
  shell_dep_error_t st = listing(s, size, dir, (shell_source_span_t){0});
  if (st != SHELL_DEP_OK)
    return st;
  if (dir->location_count > ACT_OPS)
    return SHELL_DEP_ETRUNC;
  for (unsigned j = 0; j < dir->location_count; ++j) {
    const shell_act_location_t *loc = dir->locations + j;
    shell_source_span_t p = loc->prefix;
    if (!p.length || p.start > size || p.length > size - p.start ||
        s[p.start + p.length - 1] != '/' || memchr(s + p.start, 0, p.length))
      return SHELL_DEP_EUNMODELED;
    shell_act_directory_t one = {.names = loc->names, .count = loc->count};
    st = listing(s, size, &one, p);
    if (st != SHELL_DEP_OK)
      return st;
  }
  return SHELL_DEP_OK;
}
shell_dep_error_t act_locate(const char *s, shell_source_span_t word,
                             const shell_act_directory_t *dir,
                             shell_act_directory_t *out, unsigned *skip) {
  unsigned n = word.length;
  while (n && s[word.start + n - 1] != '/')
    --n;
  if (!n) {
    *out = *dir;
    *skip = 0;
    return SHELL_DEP_OK;
  }
  const shell_act_location_t *found = NULL;
  for (unsigned j = 0; j < dir->location_count; ++j) {
    const shell_act_location_t *item = dir->locations + j;
    if (item->prefix.length != n ||
        memcmp(s + word.start, s + item->prefix.start, n))
      continue;
    if (found)
      return SHELL_DEP_EUNMODELED;
    found = item;
  }
  if (!found)
    return SHELL_DEP_EUNMODELED;
  *out = (shell_act_directory_t){.names = found->names, .count = found->count};
  *skip = n;
  return SHELL_DEP_OK;
}
/* Path transfers. */
