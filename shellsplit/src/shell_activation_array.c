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
