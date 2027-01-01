#include "shell_product.h"
#include "shell_ascii.h"
#include <string.h>
static bool atom_byte(unsigned char byte) {
  return shell_ascii_alnum(byte) || shell_ascii_in("._/:+-", byte);
}
shell_dep_error_t shell_product_plan(const char *word, size_t len,
                                     shell_product_plan_t *out) {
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
      ++pos;
      for (;;) {
        size_t start = pos;
        while (pos < len && atom_byte((unsigned char)word[pos]))
          ++pos;
        if (start == pos || pos == len || span_count == SHELL_PRODUCT_SPANS)
          return SHELL_DEP_EUNMODELED;
        spans[span_count++] =
            (shell_product_atom_t){(uint16_t)start, (uint16_t)(pos - start)};
        char delimiter = word[pos++];
        if (delimiter == '}')
          break;
        if (delimiter != ',')
          return SHELL_DEP_EUNMODELED;
      }
      unsigned choices = span_count - head;
      if (fields > SHELL_PRODUCT_FIELDS / choices)
        return SHELL_DEP_ETRUNC;
      if (choices < 2u)
        return SHELL_DEP_EUNMODELED;
      fields *= choices;
      expanded = true;
    } else {
      size_t start = pos;
      while (pos < len && atom_byte((unsigned char)word[pos]))
        ++pos;
      if (start == pos)
        return SHELL_DEP_EUNMODELED;
      spans[span_count++] =
          (shell_product_atom_t){(uint16_t)start, (uint16_t)(pos - start)};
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
    shell_dep_error_t st =
        shell_product_plan(bank + w.start, w.length, &r->plan);
    if (st)
      return st;
    r->word = w;
    prior = w.start + w.length;
    r->offsets[0] = cursor;
    for (unsigned j = 0; j < r->plan.count; ++j) {
      for (unsigned k = 0; k < r->plan.width; k++)
        cursor += selected(&r->plan, j, k).length;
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
        memcpy(dest, bank + r->word.start + atom.start, atom.length);
        dest += atom.length;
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
  for (unsigned j = 0; j < p->width && at < last; j++) {
    shell_product_piece_t d = p->pieces[j];
    shell_product_atom_t atom = selected(p, ref.rank, j);
    if (d.count > 1)
      ++axis;
    unsigned end = at + atom.length;
    if (end > first) {
      unsigned lo = first > at ? first : at, hi = end < last ? end : last;
      out[used++] = (shell_product_source_t){
          .bytes = {ref.site->word.start + atom.start + (lo - at), hi - lo},
          .axis = d.count > 1 ? axis : 0,
          .choice = d.count > 1 ? (ref.rank / d.stride) % d.count + 1u : 0};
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
    bytes += selected(p, rank, j).length;
  if (bytes > capacity)
    return SHELL_DEP_ETRUNC;
  size_t used = 0;
  for (unsigned j = 0; j < p->width; ++j) {
    shell_product_atom_t x = selected(p, rank, j);
    memcpy(out + used, word + x.start, x.length);
    used += x.length;
  }
  *length = used;
  return SHELL_DEP_OK;
}
