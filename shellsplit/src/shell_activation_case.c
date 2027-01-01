#include "shell_activation_internal.h"
#include "shell_builtin_internal.h"
#include "shell_case_pattern_internal.h"
#include "shell_scalar_pattern_internal.h"
#include <string.h>
static bool piece_ref(const char *s, shell_source_span_t key, bool positional,
                      act_word_t *out) {
  if (key.length == 1 && s[key.start] == '?') {
    *out = (act_word_t){.role = ACT_RESULT};
    return true;
  }
  if (positional && key.length == 1 && s[key.start] == '#') {
    *out = (act_word_t){.role = ACT_COUNT};
    return true;
  }
  if (positional && key.length && key.length <= 2 && s[key.start] >= '1' &&
      s[key.start] <= '9') {
    int index = s[key.start] - '0';
    if (key.length == 2) {
      if (!shell_ascii_digit((unsigned char)s[key.start + 1]))
        return false;
      index = 10 * index + s[key.start + 1] - '0';
    }
    *out = (act_word_t){.role = ACT_INDEX, .index = index};
    return true;
  }
  if (!key.length || shell_ascii_digit((unsigned char)s[key.start]))
    return false;
  for (unsigned j = 0; j < key.length; ++j) {
    unsigned char c = (unsigned char)s[key.start + j];
    if (!shell_ascii_alnum(c) && c != '_')
      return false;
  }
  if (!shell_builtin_plain_scalar_name(s + key.start, key.length))
    return false;
  *out = (act_word_t){.role = ACT_NAMED, .bytes = key};
  return true;
}
static bool projection(const char *s, unsigned at, unsigned end,
                       bool positional, act_word_t *out) {
  unsigned split = at;
  while (split < end &&
         (s[split] == '_' || shell_ascii_alnum((unsigned char)s[split])))
    ++split;
  act_word_t w;
  if (split == end ||
      !piece_ref(s, (shell_source_span_t){at, split - at}, positional, &w))
    return false;
  if (s[split] == '^' || s[split] == ',') {
    if (end - split > 2 || (end - split == 2 && s[split + 1] != s[split]))
      return false;
    w.other = w.role;
    w.role = ACT_CASE_FOLD;
    w.limited = end - split == 1;
    w.alternate = s[split] == '^';
    *out = w;
    return true;
  }
  if (s[split] == '/') {
    unsigned i = split + 1;
    shell_scalar_replace_mode_t mode = SHELL_SCALAR_REPLACE_FIRST;
    if (i < end && shell_ascii_in("/#%", (unsigned char)s[i])) {
      mode = s[i] == '/'   ? SHELL_SCALAR_REPLACE_ALL
             : s[i] == '#' ? SHELL_SCALAR_REPLACE_PREFIX
                           : SHELL_SCALAR_REPLACE_SUFFIX;
      ++i;
    }
    unsigned start = i;
    while (i < end && s[i] != '/')
      ++i;
    if (i == start || i - start > 64)
      return false;
    for (unsigned j = start; j < end; ++j)
      if (!shell_ascii_alnum((unsigned char)s[j]) &&
          !shell_ascii_in("_-./:", (unsigned char)s[j]))
        return false;
    w.fallback = (shell_source_span_t){start, i - start};
    if (i < end)
      ++i;
    w.replacement = (shell_source_span_t){i, end - i};
    w.other = w.role;
    w.role = ACT_CASE_REPLACE;
    w.other_index = (int)mode;
    *out = w;
    return true;
  }
  if (s[split] == '#' || s[split] == '%') {
    unsigned first = split + 1;
    bool longest = first < end && s[first] == s[split];
    if (longest)
      ++first;
    if (first == end || end - first > SHELL_SCALAR_PATTERN_BYTES ||
        !shell_scalar_trim_pattern(s + first, end - first))
      return false;
    w.other = w.role;
    w.role = ACT_CASE_TRIM;
    w.fallback = (shell_source_span_t){first, end - first};
    w.alternate = s[split] == '#';
    w.limited = longest;
    *out = w;
    return true;
  }
  w.other = w.role;
  if (s[split] != ':' || split + 1 == end ||
      shell_ascii_in("-+=?", (unsigned char)s[split + 1]))
    return false;
  size_t offset, limit = 0;
  bool neg, bounded, back;
  if (!shell_scalar_constant_substring(s, end, split + 1, &offset, &neg,
                                       &bounded, &limit, &back) ||
      offset > UINT32_MAX || limit > UINT32_MAX)
    return false;
  w.role = ACT_CASE_SLICE;
  w.length = (unsigned)offset;
  w.limited = bounded;
  w.alternate = neg;
  w.nonempty = back;
  w.fallback.length = (unsigned)limit;
  *out = w;
  return true;
}
static shell_dep_error_t trim_part(const char *s, act_word_t w, unsigned mode,
                                   act_subject_t *part) {
  shell_scalar_pattern_atom_t atoms[SHELL_SCALAR_PATTERN_BYTES];
  size_t count = shell_scalar_pattern_atoms(s + w.fallback.start,
                                            w.fallback.length, atoms);
  const char *b = part->bytes, *u = b;
  size_t nb = part->length, nu = nb;
  if (mode != SHELL_DEP_ENTRY_CHARACTERS_UTF8 &&
      !shell_scalar_pattern_match(atoms, count, w.alternate, w.limited, false,
                                  &b, &nb, NULL))
    return SHELL_DEP_EUNMODELED;
  if (mode != SHELL_DEP_ENTRY_CHARACTERS_C_POSIX) {
    if (!shell_scalar_valid_literal_utf8(u, nu) ||
        !shell_scalar_pattern_match(atoms, count, w.alternate, w.limited, true,
                                    &u, &nu, NULL))
      return SHELL_DEP_EUNMODELED;
    if (mode == SHELL_DEP_ENTRY_CHARACTERS_EITHER &&
        (nu != nb || memcmp(u, b, nb)))
      return SHELL_DEP_EUNMODELED;
    b = u;
    nb = nu;
  }
  part->bytes = b;
  part->length = nb;
  return SHELL_DEP_OK;
}
static shell_dep_error_t substitute_part(const char *s, act_word_t w,
                                         const act_subject_t *part, char *buf,
                                         size_t *used) {
  size_t at = 0, n = w.fallback.length;
  bool replaced = false;
  while (at < part->length) {
    bool hit = n <= part->length - at &&
               (!replaced || w.other_index == SHELL_SCALAR_REPLACE_ALL) &&
               (w.other_index != SHELL_SCALAR_REPLACE_PREFIX || !at) &&
               (w.other_index != SHELL_SCALAR_REPLACE_SUFFIX ||
                at + n == part->length) &&
               !memcmp(part->bytes + at, s + w.fallback.start, n);
    size_t width = hit ? w.replacement.length : 1;
    if (width > ACT_CASE_BYTES - *used)
      return SHELL_DEP_ETRUNC;
    memcpy(buf + *used, hit ? s + w.replacement.start : part->bytes + at,
           width);
    *used += width;
    at += hit ? n : 1;
    replaced |= hit;
  }
  return SHELL_DEP_OK;
}
static shell_dep_error_t slice_part(act_word_t w, unsigned mode,
                                    act_subject_t *part) {
  size_t first = 0, last = 0;
  if (mode != SHELL_DEP_ENTRY_CHARACTERS_UTF8 &&
      !shell_scalar_slice_indices(w.length, w.alternate, w.limited,
                                  w.fallback.length, w.nonempty, part->length,
                                  &first, &last))
    return SHELL_DEP_EUNMODELED;
  if (mode != SHELL_DEP_ENTRY_CHARACTERS_C_POSIX) {
    shell_scalar_character_bounds_t b;
    size_t lo, hi, x, y;
    if (!shell_scalar_character_bounds(part->bytes, part->length, &b))
      return SHELL_DEP_ETRUNC;
    if (!b.utf8_valid || !shell_scalar_slice_indices(
                             w.length, w.alternate, w.limited,
                             w.fallback.length, w.nonempty, b.lower, &lo, &hi))
      return SHELL_DEP_EUNMODELED;
    if (!shell_scalar_utf8_slice(part->bytes, part->length, &b, lo, hi, &x, &y))
      return SHELL_DEP_ETRUNC;
    if (mode == SHELL_DEP_ENTRY_CHARACTERS_EITHER &&
        (last - first != y - x ||
         memcmp(part->bytes + first, part->bytes + x, y - x)))
      return SHELL_DEP_EUNMODELED;
    first = x;
    last = y;
  }
  part->bytes += first;
  part->length = last - first;
  return SHELL_DEP_OK;
}
shell_dep_error_t act_case_parts(act_program_t *p, shell_source_span_t span,
                                 bool positional, act_op_t *op) {
  const char *s = p->source;
  unsigned at = span.start, end = at + span.length, first = p->used;
  bool quoted = false;
  while (at < end) {
    if (p->used == ACT_WORDS)
      return SHELL_DEP_ETRUNC;
    act_word_t w = {0};
    if (s[at] == '"') {
      quoted = !quoted;
      ++at;
      continue;
    }
    if (s[at] == 92) {
      if (++at == end || s[at] == '\n' || (unsigned char)s[at] >= 128)
        return SHELL_DEP_EUNMODELED;
      bool keep =
          quoted && s[at] != 92 && s[at] != 96 && s[at] != '$' && s[at] != '"';
      w.bytes = (shell_source_span_t){at - (unsigned)keep, 1u + (unsigned)keep};
      p->words[p->used++] = w;
      ++at;
      continue;
    }
    if (!quoted) {
      if (s[at] == 39) {
        unsigned begin = ++at;
        while (at < end && s[at] != 39)
          ++at;
        if (at == end)
          return SHELL_DEP_EUNMODELED;
        w.bytes = (shell_source_span_t){begin, at - begin};
        ++at;
      } else {
        unsigned begin = at;
        while (at < end && (shell_ascii_alnum((unsigned char)s[at]) ||
                            shell_ascii_in("_.:+/-", (unsigned char)s[at])))
          ++at;
        if (at == begin)
          return SHELL_DEP_EUNMODELED;
        w.bytes = (shell_source_span_t){begin, at - begin};
      }
      p->words[p->used++] = w;
      continue;
    }
    if (end - at >= 3 && !memcmp(s + at, "$((", 3)) {
      size_t after = at, used = 0;
      char decimal[SHELL_SCALAR_OPERAND_BYTES];
      if (!shell_scalar_constant_arithmetic_operand(s, end, &after, decimal,
                                                    &used))
        return SHELL_DEP_EUNMODELED;
      w.role = ACT_CASE_ARITH;
      w.bytes = (shell_source_span_t){at, (unsigned)after - at};
      p->words[p->used++] = w;
      at = (unsigned)after;
      continue;
    }
    if (s[at] == '$') {
      ++at;
      bool braces = at < end && s[at] == '{';
      if (braces)
        ++at;
      if (braces) {
        unsigned close = at;
        while (close < end && s[close] != '}' && s[close] != '{')
          ++close;
        if (close < end && s[close] == '}' &&
            act_match_word(s, (shell_source_span_t){at - 2, close - at + 3},
                           false, &w)) {
          p->uses_matches = true;
          p->words[p->used++] = w;
          at = close + 1;
          continue;
        }
        if (close < end && s[close] == '}' && close > at + 1 && s[at] == '#' &&
            piece_ref(s, (shell_source_span_t){at + 1, close - at - 1},
                      positional, &w) &&
            (w.role == ACT_INDEX || w.role == ACT_NAMED)) {
          w.other = w.role;
          w.role = ACT_CASE_LENGTH;
          p->words[p->used++] = w;
          at = close + 1;
          continue;
        }
        if (close < end && s[close] == '}' &&
            projection(s, at, close, positional, &w)) {
          p->words[p->used++] = w;
          at = close + 1;
          continue;
        }
        if (close < end && s[close] == '}' && p->indexed_arrays &&
            act_array_subject(s, (shell_source_span_t){at - 2, close - at + 3},
                              &w)) {
          if ((w.role != ACT_SIZE && w.role != ACT_ELEMENT) ||
              (!positional && w.other == ACT_INDEX))
            return SHELL_DEP_EUNMODELED;
          p->words[p->used++] = w;
          at = close + 1;
          continue;
        }
        if (p->choices && close < end && s[close] == '}' &&
            act_choice_part(s, (shell_source_span_t){at - 2, close - at + 3},
                            &w)) {
          if (!positional && (w.index || w.other_index))
            return SHELL_DEP_EUNMODELED;
          p->words[p->used++] = w;
          at = close + 1;
          continue;
        }
      }
      unsigned key = at;
      if (at < end && (s[at] == '#' || s[at] == '?' ||
                       (!braces && shell_ascii_digit((unsigned char)s[at]))))
        ++at;
      else
        while (at < end &&
               (s[at] == '_' || shell_ascii_alnum((unsigned char)s[at])))
          ++at;
      if (!piece_ref(s, (shell_source_span_t){key, at - key}, positional, &w))
        return SHELL_DEP_EUNMODELED;
      if (braces && (at == end || s[at++] != '}'))
        return SHELL_DEP_EUNMODELED;
    } else {
      unsigned start = at;
      while (at < end && s[at] != '$' && s[at] != '"' && s[at] != 92) {
        if (s[at] == 96)
          return SHELL_DEP_EUNMODELED;
        ++at;
      }
      w.bytes = (shell_source_span_t){start, at - start};
    }
    p->words[p->used++] = w;
  }
  if (quoted || first == p->used)
    return SHELL_DEP_EUNMODELED;
  op->words = first;
  op->count = p->used - first;
  return SHELL_DEP_OK;
}
static shell_dep_error_t piece_value(const act_program_t *p, act_word_t w,
                                     const act_subject_t *frame,
                                     act_subject_t *out) {
  if (w.role >= ACT_CASE_LENGTH && w.role <= ACT_CASE_FOLD)
    w.role = w.other;
  if (w.role == ACT_SIZE) {
    const act_array_t *map = act_array_get(frame->bindings, p->source, w.bytes);
    if (!map)
      return SHELL_DEP_EUNMODELED;
    act_status_subject((unsigned char)map->count, out);
    return SHELL_DEP_OK;
  }
  if (w.role == ACT_ELEMENT || w.role == ACT_MATCH)
    return act_subject(p->source, frame->bindings, &w, frame->positional, out);
  if (w.role == ACT_CHOICE) {
    shell_dep_error_t choice =
        act_choose(frame->bindings, p->source, w, frame->positional, &w);
    if (choice)
      return choice;
  }
  if (w.role == ACT_RESULT) {
    act_status_subject(frame->live_status, out);
    return SHELL_DEP_OK;
  }
  if (w.role == ACT_NAMED) {
    const act_binding_t *b = act_lookup(frame->bindings, p->source, w.bytes);
    if (b && b->kind == ACT_BIND_RESULT) {
      act_status_subject(b->result.byte, out);
      return SHELL_DEP_OK;
    }
  }
  if (w.role == ACT_COUNT) {
    act_status_subject((unsigned char)frame->positional.count, out);
    return SHELL_DEP_OK;
  }
  if (w.role == ACT_LITERAL) {
    out->bytes = p->source + w.bytes.start;
    out->length = w.bytes.length;
    return SHELL_DEP_OK;
  }
  bool present;
  shell_dep_error_t st = act_presence(frame->bindings, p->source, w,
                                      frame->positional, false, &present);
  if (st)
    return st;
  if (!present) {
    out->bytes = "";
    out->length = 0;
    return SHELL_DEP_OK;
  }
  return act_subject(p->source, frame->bindings, &w, frame->positional, out);
}
shell_dep_error_t act_case_render(const act_program_t *p, unsigned start,
                                  unsigned count, const act_subject_t *frame,
                                  char *buf, size_t *length) {
  size_t used = 0;
  for (unsigned i = 0; i < count; ++i) {
    if (p->words[start + i].role == ACT_CASE_ARITH) {
      shell_source_span_t term = p->words[start + i].bytes;
      size_t at = term.start, n = 0;
      char decimal[SHELL_SCALAR_OPERAND_BYTES];
      if (!shell_scalar_constant_arithmetic_operand(
              p->source, term.start + term.length, &at, decimal, &n))
        return SHELL_DEP_EUNMODELED;
      if (n > ACT_CASE_BYTES - used)
        return SHELL_DEP_ETRUNC;
      memcpy(buf + used, decimal, n);
      used += n;
      continue;
    }
    act_subject_t part = {0};
    shell_dep_error_t st = piece_value(p, p->words[start + i], frame, &part);
    if (st)
      return st;
    if (p->words[start + i].role == ACT_CASE_SLICE) {
      st = slice_part(p->words[start + i], frame->mode, &part);
      if (st)
        return st;
    }
    act_word_t op = p->words[start + i];
    if (op.role == ACT_CASE_FOLD) {
      if (frame->mode != SHELL_DEP_ENTRY_CHARACTERS_C_POSIX)
        return SHELL_DEP_EUNMODELED;
      if (part.length > ACT_CASE_BYTES - used)
        return SHELL_DEP_ETRUNC;
      for (size_t k = 0; k < part.length; ++k) {
        char ch = part.bytes[k];
        if (!op.limited || !k) {
          if (op.alternate && ch >= 'a' && ch <= 'z')
            ch = (char)(ch - 'a' + 'A');
          if (!op.alternate && ch >= 'A' && ch <= 'Z')
            ch = (char)(ch - 'A' + 'a');
        }
        buf[used++] = ch;
      }
      continue;
    }
    if (op.role == ACT_CASE_REPLACE) {
      st = substitute_part(p->source, op, &part, buf, &used);
      if (st)
        return st;
      continue;
    }
    if (op.role == ACT_CASE_TRIM) {
      st = trim_part(p->source, op, frame->mode, &part);
      if (st)
        return st;
    }
    char digits[3 * sizeof(size_t)];
    if (p->words[start + i].role == ACT_CASE_LENGTH) {
      size_t n = part.length;
      if (frame->mode != SHELL_DEP_ENTRY_CHARACTERS_C_POSIX) {
        shell_scalar_character_bounds_t bounds;
        if (!shell_scalar_character_bounds(part.bytes, n, &bounds))
          return SHELL_DEP_ETRUNC;
        if (!bounds.utf8_valid ||
            (frame->mode == SHELL_DEP_ENTRY_CHARACTERS_EITHER &&
             bounds.lower != n))
          return SHELL_DEP_EUNMODELED;
        n = bounds.lower;
      }
      size_t pos = sizeof digits;
      do {
        digits[--pos] = (char)('0' + n % 10);
        n /= 10;
      } while (n);
      part.bytes = digits + pos;
      part.length = sizeof digits - pos;
    }
    if (part.length > ACT_CASE_BYTES - used)
      return SHELL_DEP_ETRUNC;
    memcpy(buf + used, part.bytes, part.length);
    used += part.length;
  }
  *length = used;
  return SHELL_DEP_OK;
}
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
/* An arm with dynamic alternatives uses consecutive blocks in the
 * word arena. One header owns the framed source and the following
 * expression pieces. Static alternatives keep their original spelling. */
static shell_dep_error_t lower_choices(act_program_t *p,
                                       const shell_loop_span_t *span,
                                       bool positional, act_op_t *op) {
  const char *s = p->source;
  size_t at = span->words_start, end = span->body_start;
  op->words = p->used;
  while (at < end) {
    size_t after, sep;
    if (!shell_source_skip_shell_word(s, end, at, &after) || after == at ||
        !shell_source_scan_inline_continuations(s, end, after, &sep) ||
        sep >= end || (s[sep] != '|' && s[sep] != ')'))
      return SHELL_DEP_EUNMODELED;
    if (p->used == ACT_WORDS)
      return SHELL_DEP_ETRUNC;
    act_word_t *b = p->words + p->used++;
    *b = (act_word_t){.bytes = {(unsigned)at, (unsigned)(sep + 1 - at)}};
    shell_case_match_t verdict =
        shell_case_clause_match(s, at, sep + 1, NULL, 0);
    if (verdict == SHELL_CASE_MATCH_LIMIT)
      return SHELL_DEP_ETRUNC;
    if (verdict == SHELL_CASE_UNSUPPORTED_PATTERN) {
      act_op_t key = {0};
      shell_source_span_t word = {(unsigned)at, (unsigned)(after - at)};
      if (s[word.start] == '$' && word.length >= 2) {
        shell_source_span_t ref = {word.start + 1, word.length - 1};
        bool wrapped = ref.length >= 2 && s[ref.start] == '{' &&
                       s[ref.start + ref.length - 1] == '}';
        if (wrapped) {
          ++ref.start;
          ref.length -= 2;
        }
        act_word_t raw;
        if (!piece_ref(s, ref, positional, &raw) ||
            (!wrapped && raw.role == ACT_INDEX && raw.index > 9))
          return SHELL_DEP_EUNMODELED;
        if (p->used == ACT_WORDS)
          return SHELL_DEP_ETRUNC;
        p->words[p->used++] = raw;
        b->length = 1;
        b->conditional = true;
      } else {
        if (word.length && s[word.start] == '*') {
          b->alternate = true;
          ++word.start;
          --word.length;
        }
        if (word.length >= 2 && s[word.start + word.length - 1] == '*' &&
            s[word.start + word.length - 2] != 92) {
          b->limited = true;
          --word.length;
        }
        shell_dep_error_t st = act_case_parts(p, word, positional, &key);
        if (st)
          return st;
        b->length = key.count;
      }
    }
    if (s[sep] == ')')
      break;
    if (!shell_source_scan_inline_continuations(s, end, sep + 1, &at))
      return SHELL_DEP_ETRUNC;
  }
  op->count = p->used - op->words;
  return op->count ? SHELL_DEP_OK : SHELL_DEP_EUNMODELED;
}
static shell_dep_error_t raw_glob(const act_subject_t *subject, const char *key,
                                  size_t n, bool *hit) {
  if (!n) {
    *hit = !subject->length;
    return SHELL_DEP_OK;
  }
  if (n > SHELL_SCALAR_PATTERN_BYTES || !shell_scalar_trim_pattern(key, n))
    return SHELL_DEP_EUNMODELED;
  shell_scalar_pattern_atom_t atoms[SHELL_SCALAR_PATTERN_BYTES];
  size_t count = shell_scalar_pattern_atoms(key, n, atoms);
  bool byte = false, utf = false;
  if (subject->mode != SHELL_DEP_ENTRY_CHARACTERS_UTF8) {
    const char *v = subject->bytes;
    size_t len = subject->length;
    if (!shell_scalar_pattern_match(atoms, count, true, true, false, &v, &len,
                                    &byte))
      return SHELL_DEP_EUNMODELED;
  }
  if (subject->mode != SHELL_DEP_ENTRY_CHARACTERS_C_POSIX) {
    const char *v = subject->bytes;
    size_t len = subject->length;
    if (!shell_scalar_valid_literal_utf8(v, len) ||
        !shell_scalar_pattern_match(atoms, count, true, true, true, &v, &len,
                                    &utf))
      return SHELL_DEP_EUNMODELED;
    if (subject->mode == SHELL_DEP_ENTRY_CHARACTERS_EITHER && byte != utf)
      return SHELL_DEP_EUNMODELED;
    byte = utf;
  }
  *hit = byte;
  return SHELL_DEP_OK;
}
static shell_dep_error_t test_choices(const act_program_t *p,
                                      const act_op_t *arm,
                                      const act_subject_t *subject, bool *hit) {
  *hit = false;
  for (unsigned j = arm->words; j < arm->words + arm->count;) {
    const act_word_t *b = p->words + j++;
    shell_dep_error_t st;
    if (b->length) {
      char key[ACT_CASE_BYTES];
      size_t n;
      st = act_case_render(p, j, b->length, subject, key, &n);
      if (st)
        return st;
      if (b->conditional) {
        st = raw_glob(subject, key, n, hit);
        if (st)
          return st;
      } else if (n <= subject->length) {
        size_t last = subject->length - n;
        if (b->alternate && b->limited) {
          if (!shell_source_work_charge(subject->length))
            return SHELL_DEP_ETRUNC;
          for (size_t k = 0; k <= last; ++k)
            if (!memcmp(subject->bytes + k, key, n)) {
              *hit = true;
              break;
            }
        } else if (b->alternate || b->limited || last == 0)
          *hit = !memcmp(subject->bytes + (b->alternate ? last : 0), key, n);
        if ((b->alternate || b->limited) &&
            subject->mode != SHELL_DEP_ENTRY_CHARACTERS_C_POSIX &&
            (!shell_scalar_valid_literal_utf8(subject->bytes,
                                              subject->length) ||
             !shell_scalar_valid_literal_utf8(key, n)))
          return SHELL_DEP_EUNMODELED;
      }
      j += b->length;
    } else {
      st = act_clause(p->source, b->bytes, subject, hit);
      if (st)
        return st;
    }
    if (*hit)
      break;
  }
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
    if (arm->count) {
      st = test_choices(p, arm, subject, &hit);
    } else if (arm->status_subject) {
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
static shell_dep_error_t lower_header(const char *s,
                                      const shell_loop_span_t *span,
                                      act_op_t *out, act_program_t *program,
                                      bool positional) {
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
  act_op_t expr = {0};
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
               (dynamic.role != ACT_NAMED && dynamic.role != ACT_INDEX)) {
      if (!program)
        return SHELL_DEP_EUNMODELED;
      shell_dep_error_t st = lower_choices(program, span, positional, &expr);
      if (st)
        return st;
      dynamic = (act_word_t){0};
    }
  }
  act_op_t arm = {
      .kind = ACT_ARM,
      .prefix = dynamic,
      .words = expr.words,
      .count = expr.count,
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
shell_dep_error_t act_arm_header(const char *s, const shell_loop_span_t *span,
                                 act_op_t *out) {
  return lower_header(s, span, out, NULL, false);
}
shell_dep_error_t act_lower_arm(act_program_t *p, const shell_loop_span_t *span,
                                bool positional, act_op_t *out) {
  return lower_header(p->source, span, out, p, positional);
}
