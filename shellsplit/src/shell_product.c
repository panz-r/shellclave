#include "shell_product.h"
#include "shell_ascii.h"
#include <string.h>
static bool atom_byte(unsigned char byte) {
  return shell_ascii_alnum(byte) || shell_ascii_in("._/:+-", byte);
}
static bool decimal_part(const char *word, unsigned n, unsigned *pos,
                         int32_t *value) {
  bool negative = *pos < n && word[*pos] == '-';
  if (negative || (*pos < n && word[*pos] == '+'))
    ++*pos;
  unsigned at = *pos;
  int32_t x = 0;
  while (*pos < n && shell_ascii_digit((unsigned char)word[*pos])) {
    if (*pos - at == 9u)
      return false;
    x = x * 10 + (word[(*pos)++] - '0');
  }
  if (at == *pos)
    return false;
  *value = negative ? -x : x;
  return true;
}
static bool padded(const char *s, unsigned length) {
  if (*s == '-') {
    ++s;
    --length;
  }
  return length > 1 && *s == '0';
}
static shell_dep_error_t sequence(const char *word, shell_product_atom_t *atoms,
                                  unsigned head, unsigned *used) {
  shell_product_atom_t source = atoms[head];
  unsigned at = source.start, end = at + source.length;
  int32_t from, to;
  unsigned pad = 0;
  bool letters = shell_ascii_alpha((unsigned char)word[at]);
  if (letters) {
    if (end - at < 4u || memcmp(word + at + 1, "..", 2) ||
        !shell_ascii_alpha((unsigned char)word[at + 3u]) ||
        ((word[at] < 'a') != (word[at + 3u] < 'a')))
      return SHELL_DEP_EUNMODELED;
    from = word[at];
    to = word[at + 3u];
    at += 4u;
  } else {
    if (!decimal_part(word, end, &at, &from) || end - at < 2u ||
        memcmp(word + at, "..", 2))
      return SHELL_DEP_EUNMODELED;
    unsigned left = at - source.start;
    at += 2u;
    unsigned right = at;
    if (!decimal_part(word, end, &at, &to))
      return SHELL_DEP_EUNMODELED;
    unsigned second = at - right;
    pad = padded(word + source.start, left) || padded(word + right, second)
              ? (left > second ? left : second)
              : 0;
  }
  int32_t step = 1;
  if (at < end) {
    if (end - at < 3u || memcmp(word + at, "..", 2))
      return SHELL_DEP_EUNMODELED;
    at += 2u;
    if (!decimal_part(word, end, &at, &step) || at != end)
      return SHELL_DEP_EUNMODELED;
    if (step < 0)
      step = -step;
    if (!step)
      step = 1;
  }
  /* Endpoints and step have at most nine digits; the largest
   * difference and each used j*delta fit in int32_t. */
  int32_t delta = from <= to ? step : -step;
  unsigned count =
      (unsigned)(from <= to ? to - from : from - to) / (unsigned)step + 1u;
  if (count > SHELL_PRODUCT_SPANS - head)
    return SHELL_DEP_ETRUNC;
  for (unsigned j = 0; j < count; ++j)
    atoms[head + j] =
        (shell_product_atom_t){.start = (uint16_t)(source.start - 1u),
                               .length = (uint16_t)(source.length + 2u),
                               .number = from + (int32_t)j * delta,
                               .generated = letters ? 2u : 1u,
                               .padding = (uint8_t)pad};
  *used = head + count;
  return SHELL_DEP_OK;
}
static unsigned atom_size(shell_product_atom_t a) {
  if (a.generated == 2)
    return 1;
  if (!a.generated)
    return a.length;
  unsigned width = a.number < 0 ? 2u : 1u;
  for (unsigned x = (unsigned)(a.number < 0 ? -a.number : a.number); x >= 10;
       x /= 10)
    ++width;
  return width < a.padding ? a.padding : width;
}
static unsigned emit_atom(const char *word, shell_product_atom_t a, char *out) {
  if (a.generated == 2) {
    *out = (char)a.number;
    return 1;
  }
  unsigned width = atom_size(a);
  if (!a.generated)
    memcpy(out, word + a.start, width);
  else {
    unsigned x = (unsigned)(a.number < 0 ? -a.number : a.number);
    if (a.number < 0)
      *out = '-';
    for (unsigned i = width; i > (unsigned)(a.number < 0); --i) {
      out[i - 1u] = (char)('0' + x % 10);
      x /= 10;
    }
  }
  return width;
}
/* A nested list may occupy one complete alternative. This is a
 * union within one axis, not another Cartesian dimension. Reject
 * affixed inner products and unexpanded outer singleton braces. */
static SHELL_NONNULL(1, 3, 4, 5) shell_dep_error_t
    alternatives(const char *word, size_t len, size_t *pos,
                 shell_product_atom_t *spans, unsigned *used, bool extended,
                 unsigned depth) {
  if (depth >= 8u)
    return SHELL_DEP_ETRUNC;
  ++*pos;
  unsigned head = *used, branches = 0;
  bool nested = false;
  for (;;) {
    if (*pos == len)
      return SHELL_DEP_EUNMODELED;
    if (*used == SHELL_PRODUCT_SPANS)
      return SHELL_DEP_ETRUNC;
    if (word[*pos] == '{') {
      if (!extended)
        return SHELL_DEP_EUNMODELED;
      shell_dep_error_t st =
          alternatives(word, len, pos, spans, used, extended, depth + 1u);
      if (st)
        return st;
      nested = true;
    } else {
      size_t start = *pos;
      while (*pos < len && atom_byte((unsigned char)word[*pos]))
        ++*pos;
      if (!extended && start == *pos)
        return SHELL_DEP_EUNMODELED;
      spans[(*used)++] = (shell_product_atom_t){
          .start = (uint16_t)start, .length = (uint16_t)(*pos - start)};
    }
    ++branches;
    if (*pos == len)
      return SHELL_DEP_EUNMODELED;
    char delimiter = word[(*pos)++];
    if (delimiter == '}')
      break;
    if (delimiter != ',')
      return SHELL_DEP_EUNMODELED;
  }
  if (branches > 1u)
    return SHELL_DEP_OK;
  if (nested || !extended || !spans[head].length)
    return SHELL_DEP_EUNMODELED;
  return sequence(word, spans, head, used);
}
static shell_dep_error_t make_plan(const char *word, size_t len,
                                   shell_product_plan_t *out, bool ranges) {
  if (!len)
    return SHELL_DEP_EUNMODELED;
  if (len > SHELL_PRODUCT_BYTES)
    return SHELL_DEP_ETRUNC;
  shell_product_plan_t plan = {0};
  shell_product_atom_t *spans = plan.atoms;
  shell_product_piece_t *pieces = plan.pieces;
  unsigned span_count = 0, piece_count = 0, fields = 1;
  bool expanded = false;
  for (size_t pos = 0; pos < len;) {
    if (piece_count == SHELL_PRODUCT_PIECES ||
        span_count == SHELL_PRODUCT_SPANS)
      return SHELL_DEP_EUNMODELED;
    unsigned head = span_count;
    if (word[pos] == '{') {
      shell_dep_error_t parsed =
          alternatives(word, len, &pos, spans, &span_count, ranges, 0);
      if (parsed)
        return parsed;
      unsigned choices = span_count - head;
      if (fields > SHELL_PRODUCT_FIELDS / choices)
        return SHELL_DEP_ETRUNC;
      fields *= choices;
      expanded = true;
    } else {
      size_t start = pos;
      while (pos < len && atom_byte((unsigned char)word[pos]))
        ++pos;
      if (start == pos)
        return SHELL_DEP_EUNMODELED;
      spans[span_count++] = (shell_product_atom_t){
          .start = (uint16_t)start, .length = (uint16_t)(pos - start)};
    }
    pieces[piece_count++] =
        (shell_product_piece_t){(uint8_t)head, (uint8_t)(span_count - head), 0};
  }
  if (!expanded)
    return SHELL_DEP_EUNMODELED;

  unsigned stride = 1;
  for (unsigned i = piece_count; i; --i) {
    pieces[i - 1].stride = (uint8_t)stride;
    stride *= pieces[i - 1].count;
  }
  plan.count = fields;
  plan.width = piece_count;
  *out = plan;
  return SHELL_DEP_OK;
}
shell_dep_error_t shell_product_plan(const char *word, size_t len,
                                     shell_product_plan_t *out) {
  return make_plan(word, len, out, false);
}
static SHELL_NONNULL(1) shell_product_atom_t
    selected(const shell_product_plan_t *p, unsigned rank, unsigned index) {
  shell_product_piece_t d = p->pieces[index];
  return p->atoms[d.first + (rank / d.stride) % d.count];
}
shell_dep_error_t
shell_product_prepare(char *bank, size_t used, size_t capacity,
                      const shell_source_span_t *words, unsigned count,
                      shell_product_t *scratch, shell_product_table_t *out) {
  if (!count || used > capacity)
    return SHELL_DEP_EUNMODELED;
  if (used > 65536u || count > SHELL_PRODUCT_FIELDS)
    return SHELL_DEP_ETRUNC;
  unsigned cursor = (unsigned)used, prior = 0;
  for (unsigned i = 0; i < count; ++i) {
    shell_source_span_t w = words[i];
    if (w.start < prior || w.start > used || w.length > used - w.start)
      return SHELL_DEP_EUNMODELED;
    shell_product_t *r = scratch + i;
    shell_dep_error_t st = make_plan(bank + w.start, w.length, &r->plan, true);
    if (st)
      return st;
    r->word = w;
    prior = w.start + w.length;
    r->offsets[0] = cursor;
    for (unsigned j = 0; j < r->plan.count; ++j) {
      for (unsigned k = 0; k < r->plan.width; k++)
        cursor += atom_size(selected(&r->plan, j, k));
      if (cursor > capacity || cursor > 65536u)
        return SHELL_DEP_ETRUNC;
      r->offsets[j + 1u] = cursor;
    }
  }
  for (unsigned i = 0; i < count; ++i) {
    const shell_product_t *r = scratch + i;
    for (unsigned j = 0; j < r->plan.count; j++) {
      char *dest = bank + r->offsets[j];
      for (unsigned k = 0; k < r->plan.width; k++) {
        shell_product_atom_t atom = selected(&r->plan, j, k);
        dest += emit_atom(bank + r->word.start, atom, dest);
      }
    }
  }
  *out = (shell_product_table_t){scratch, count, (unsigned)used, cursor};
  return SHELL_DEP_OK;
}
const shell_product_t *shell_product_site(const shell_product_table_t *t,
                                          shell_source_span_t w) {
  unsigned lo = 0, hi = t->count;
  while (lo < hi) {
    unsigned mid = lo + (hi - lo) / 2u;
    if (t->items[mid].word.start < w.start)
      lo = mid + 1;
    else
      hi = mid;
  }
  if (lo == t->count)
    return NULL;
  const shell_product_t *r = t->items + lo;
  return r->word.start == w.start && r->word.length == w.length ? r : NULL;
}
bool shell_product_find(const shell_product_table_t *t,
                        shell_source_span_t value, shell_product_ref_t *out) {
  if (!value.length || value.start < t->base || value.start >= t->used)
    return false;
  unsigned lo = 0, hi = t->count;
  while (lo + 1 < hi) {
    unsigned mid = lo + (hi - lo) / 2u;
    if (t->items[mid].offsets[0] <= value.start)
      lo = mid;
    else
      hi = mid;
  }
  const shell_product_t *r = t->items + lo;
  lo = 0;
  hi = r->plan.count;
  while (lo + 1 < hi) {
    unsigned mid = lo + (hi - lo) / 2u;
    if (r->offsets[mid] <= value.start)
      lo = mid;
    else
      hi = mid;
  }
  if (value.length > r->offsets[lo + 1u] - value.start)
    return false;
  unsigned offset = value.start - r->offsets[lo];
  *out = (shell_product_ref_t){r, lo, offset,
                               !offset && value.length == r->offsets[lo + 1u] -
                                                              value.start};
  return true;
}
unsigned shell_product_project(const shell_product_table_t *t,
                               shell_source_span_t field,
                               shell_product_source_t *out) {
  shell_product_ref_t ref;
  if (!shell_product_find(t, field, &ref))
    return 0;
  const shell_product_plan_t *p = &ref.site->plan;
  unsigned first = ref.offset, last = first + field.length, axis = 0, used = 0,
           at = 0;
  for (unsigned j = 0; j < p->width && (at < last || ref.whole); j++) {
    shell_product_piece_t d = p->pieces[j];
    shell_product_atom_t atom = selected(p, ref.rank, j);
    bool variable = d.count > 1 || atom.generated;
    if (variable)
      ++axis;
    unsigned end = at + atom_size(atom);
    if ((end > first && at < last) || (ref.whole && end == at)) {
      unsigned lo = first > at ? first : at, hi = end < last ? end : last;
      out[used++] = (shell_product_source_t){
          .bytes = {ref.site->word.start + atom.start +
                        (atom.generated ? 0u : lo - at),
                    atom.generated ? atom.length : hi - lo},
          .value = {ref.site->offsets[ref.rank] + lo, hi - lo},
          .axis = variable ? axis : 0,
          .choice = variable ? (ref.rank / d.stride) % d.count + 1u : 0};
    }
    at = end;
  }
  return used;
}
shell_dep_error_t shell_product_render(const shell_product_plan_t *p,
                                       const char *word, unsigned rank,
                                       char *out, size_t capacity,
                                       size_t *length) {
  if (rank >= p->count)
    return SHELL_DEP_EUNMODELED;
  size_t bytes = 0;
  for (unsigned j = 0; j < p->width; ++j)
    bytes += atom_size(selected(p, rank, j));
  if (bytes > capacity)
    return SHELL_DEP_ETRUNC;
  size_t used = 0;
  for (unsigned j = 0; j < p->width; ++j) {
    shell_product_atom_t x = selected(p, rank, j);
    used += emit_atom(word, x, out + used);
  }
  *length = used;
  return SHELL_DEP_OK;
}
