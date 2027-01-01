#ifndef SG_LEXICAL_INTERNAL_H
#define SG_LEXICAL_INTERNAL_H
#include "shellgate.h"
#include <string.h>
/* Paths in the plan are lexical keys, not shell words or filesystem paths
 * to resolve at compile time. Keep parent components exactly as Shellsplit
 * does. */
static inline bool valid_path_suffix(const char *p, size_t n, size_t prefix,
                                     bool tree_root) {
  for (size_t start = prefix, i = prefix; i <= n; ++i) {
    if (i != n && p[i] != '/')
      continue;
    if (i == start || (i == start + 1 && p[start] == '.') ||
        (tree_root && i == start + 2 && p[start] == '.' && p[start + 1] == '.'))
      return false;
    start = i + 1;
  }
  return true;
}

static inline bool valid_path_components(const char *p, size_t n,
                                         bool tree_root) {
  return n && n <= SG_EFFECT_MAX_PATH && p[0] == '/' && !memchr(p, 0, n) &&
         (n == 1 || valid_path_suffix(p, n, 1, tree_root));
}

#endif
