#ifndef SHELL_SCALAR_PATTERN_INTERNAL_H
#define SHELL_SCALAR_PATTERN_INTERNAL_H

#include "shell_builtin_word_internal.h"
#include "shell_depgraph.h"

/* Parse an already admitted pattern into byte atoms. Suffix matching runs
 * the same automaton over reversed atoms and input bytes. No range, locale
 * classes, extglob, escape processing or host filesystem access is needed. */
typedef struct {
  unsigned char kind; /* '*', '?', '[', or 0 for literal */
  unsigned char literal;
  bool negate;
  const char *set;
  size_t set_length;
} shell_scalar_pattern_atom_t;

static inline SHELL_NONNULL(1, 3) size_t
    shell_scalar_pattern_atoms(const char *pattern, size_t length,
                               shell_scalar_pattern_atom_t *atoms) {
  size_t count = 0;
  for (size_t i = 0; i < length; ++i) {
    unsigned char c = (unsigned char)pattern[i];
    shell_scalar_pattern_atom_t atom = {0};
    if (c == '*' || c == '?')
      atom.kind = c;
    else if (c == '[') {
      atom.kind = c;
      ++i;
      atom.negate = pattern[i] == '!';
      i += atom.negate;
      atom.set = pattern + i;
      while (pattern[i] != ']')
        ++i; /* shared admission established framing */
      atom.set_length = (size_t)(pattern + i - atom.set);
    } else
      atom.literal = c;
    atoms[count++] = atom;
  }
  return count;
}

/* Return distinct members borrowed from a small positive set's storage.
 * A set outside the finite domain cannot supply literal exclusions or hints. */
static inline SHELL_NONNULL(1, 2) size_t
    shell_scalar_pattern_small_set(const shell_scalar_pattern_atom_t *a,
                                   const char **members) {
  if (a->kind != '[' || a->negate || !a->set_length)
    return 0;
  size_t used = 0;
  for (size_t j = 0; j < a->set_length; ++j) {
    if (!shell_source_work_charge(used + 1u))
      return 0;
    size_t k = 0;
    while (k < used && *members[k] != a->set[j])
      ++k;
    if (k < used)
      continue;
    if (used == SHELL_DEP_SCALAR_MAX_EXCLUSIONS)
      return 0;
    members[used++] = a->set + j;
  }
  return used;
}

/* A star-free pattern of literals and small positive bracket sets denotes
 * a finite set of literal strings. Enumerate only if the entire product
 * fits the exclusion domain. Negated sets and question marks do not. */
static inline SHELL_NONNULL(1, 3) size_t shell_scalar_pattern_finite_literals(
    const shell_scalar_pattern_atom_t *atoms, size_t count,
    char literals[SHELL_DEP_SCALAR_MAX_EXCLUSIONS]
                 [SHELL_SCALAR_PATTERN_BYTES]) {
  if (count > SHELL_SCALAR_PATTERN_BYTES)
    return 0;
  size_t alternatives = 1;
  unsigned char widths[SHELL_SCALAR_PATTERN_BYTES];
  char choices[SHELL_SCALAR_PATTERN_BYTES][SHELL_DEP_SCALAR_MAX_EXCLUSIONS];
  for (size_t j = 0; j < count; ++j) {
    const shell_scalar_pattern_atom_t *a = &atoms[j];
    if (!a->kind) {
      widths[j] = 1;
      choices[j][0] = (char)a->literal;
      continue;
    }
    const char *members[SHELL_DEP_SCALAR_MAX_EXCLUSIONS];
    size_t n = shell_scalar_pattern_small_set(a, members);
    if (!n || n > SHELL_DEP_SCALAR_MAX_EXCLUSIONS / alternatives)
      return 0;
    widths[j] = (unsigned char)n;
    for (size_t k = 0; k < n; ++k)
      choices[j][k] = *members[k];
    alternatives *= n;
  }
  for (size_t i = 0; i < alternatives; ++i) {
    if (!shell_source_work_charge(count + 1u))
      return 0;
    size_t rank = i;
    for (size_t j = 0; j < count; ++j) {
      literals[i][j] = choices[j][rank % widths[j]];
      rank /= widths[j];
    }
  }
  return alternatives;
}

#endif
