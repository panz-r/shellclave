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
      atom.negate = pattern[i] == '!' || pattern[i] == '^';
      i += atom.negate;
      atom.set = pattern + i;
      if (pattern[i] == ']')
        ++i; /* Initial closing bracket belongs to the admitted set. */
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
 * A set outside the finite domain cannot supply literal exclusions or hints.
 * A zero result leaves members unchanged. */
static inline SHELL_NONNULL(1, 2) size_t
    shell_scalar_pattern_small_set(const shell_scalar_pattern_atom_t *a,
                                   const char **members) {
  if (shell_source_resource_error() != SHELL_OK || a->kind != '[' ||
      a->negate || !a->set_length)
    return 0;
  const char *unique[SHELL_DEP_SCALAR_MAX_EXCLUSIONS];
  uint64_t seen[4] = {0};
  size_t used = 0;
  for (size_t j = 0; j < a->set_length; ++j) {
    if (!shell_source_work_charge(used + 1u))
      return 0;
    unsigned char c = (unsigned char)a->set[j];
    uint64_t bit = UINT64_C(1) << (c % 64u);
    if (seen[c / 64u] & bit)
      continue;
    if (used == SHELL_DEP_SCALAR_MAX_EXCLUSIONS)
      return 0;
    seen[c / 64u] |= bit;
    unique[used++] = a->set + j;
  }
  memcpy(members, unique, used * sizeof(*members));
  return used;
}

/* A star-free pattern of literals and small positive bracket sets denotes
 * a finite set of literal strings. Enumerate only if the entire product
 * fits the exclusion domain. Negated sets and question marks do not.
 * A zero result leaves literals unchanged. */
static inline SHELL_NONNULL(1, 3) size_t shell_scalar_pattern_finite_literals(
    const shell_scalar_pattern_atom_t *atoms, size_t count,
    char literals[SHELL_DEP_SCALAR_MAX_EXCLUSIONS]
                 [SHELL_SCALAR_PATTERN_BYTES]) {
  if (shell_source_resource_error() != SHELL_OK ||
      count > SHELL_SCALAR_PATTERN_BYTES)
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
  /* Reserve the entire bounded emission before changing caller storage. */
  if (!shell_source_work_charge(alternatives * (count + 1u)))
    return 0;
  /* First atom is the least-significant digit. Advance in the existing
   * output order without dividing once per output column. */
  unsigned char digits[SHELL_SCALAR_PATTERN_BYTES] = {0};
  for (size_t i = 0; i < alternatives; ++i) {
    for (size_t j = 0; j < count; ++j)
      literals[i][j] = choices[j][digits[j]];
    if (i + 1u == alternatives)
      break;
    for (size_t j = 0; j < count; ++j) {
      if (++digits[j] < widths[j])
        break;
      digits[j] = 0;
    }
  }
  return alternatives;
}

/* ASCII character-mode atoms use ASCII literal/set members. A non-ASCII
 * unit cannot equal a positive member, but matches '?' or a negated set.
 * High literal runs are grouped and compared by the outer matcher in
 * UTF-8 mode; this single-byte helper is not used for such a unit. */
static inline SHELL_NONNULL(1) bool shell_scalar_pattern_atom_matches(
    const shell_scalar_pattern_atom_t *a, unsigned char c) {
  return a->kind == '?' ||
         (a->kind == '[' ? (c < 128u && memchr(a->set, c, a->set_length) !=
                                            NULL) != a->negate
                         : !a->kind && a->literal == c);
}

/* For long subjects, update the bounded NFA a machine word at a time.
 * Collapse adjacent stars, so a single epsilon shift closes every star.
 * A transition table contains one bit per matching atom and ASCII byte,
 * plus a shared class for every non-ASCII unit. This fast path requires
 * ASCII literals and explicit set members. Negated sets and question marks
 * contribute a default bit; explicit members of negated sets toggle that bit
 * off. */
typedef struct {
  uint64_t low, high;
} shell_scalar_pattern_bits_t;

static inline shell_scalar_pattern_bits_t shell_scalar_pattern_bit(size_t n) {
  return n < 64u ? (shell_scalar_pattern_bits_t){UINT64_C(1) << n, 0}
                 : (shell_scalar_pattern_bits_t){0, UINT64_C(1) << (n - 64u)};
}

static inline shell_scalar_pattern_bits_t
shell_scalar_pattern_close(shell_scalar_pattern_bits_t state,
                           shell_scalar_pattern_bits_t stars) {
  uint64_t low = state.low & stars.low, high = state.high & stars.high;
  state.high |= (high << 1) | (low >> 63);
  state.low |= low << 1;
  return state;
}

static inline SHELL_NONNULL(1, 6, 7) bool shell_scalar_pattern_match_long(
    const shell_scalar_pattern_atom_t *atoms, size_t count, bool prefix,
    bool longest, bool utf8, const char **value, size_t *length,
    bool *full_match) {
  uint64_t low_table[129], high_table[129];
  bool explicit_low = false, explicit_high = false;
  shell_scalar_pattern_bits_t stars = {0}, wildcard = {0};
  size_t used = 0;
  bool terminal_star = false;
  if (!shell_source_work_charge(129u + count))
    return false;
  for (size_t j = 0; j < count; ++j) {
    const shell_scalar_pattern_atom_t *a = &atoms[prefix ? j : count - j - 1];
    if (a->kind == '*' && terminal_star)
      continue;
    terminal_star = a->kind == '*';
    shell_scalar_pattern_bits_t bit = shell_scalar_pattern_bit(used++);
    if (terminal_star) {
      stars.low |= bit.low;
      stars.high |= bit.high;
      continue;
    }
    if (a->kind == '?' || a->negate) {
      wildcard.low |= bit.low;
      wildcard.high |= bit.high;
    }
    if (!a->kind || a->kind == '[') {
      if (bit.low && !explicit_low) {
        memset(low_table, 0, sizeof(low_table));
        explicit_low = true;
      }
      if (bit.high && !explicit_high) {
        memset(high_table, 0, sizeof(high_table));
        explicit_high = true;
      }
    }
    if (!a->kind) {
      if (bit.low)
        low_table[a->literal] |= bit.low;
      if (bit.high)
        high_table[a->literal] |= bit.high;
    } else if (a->kind == '[') {
      if (!shell_source_work_charge(a->set_length))
        return false;
      for (size_t k = 0; k < a->set_length; ++k) {
        unsigned char c = (unsigned char)a->set[k];
        if (bit.low)
          low_table[c] |= bit.low;
        if (bit.high)
          high_table[c] |= bit.high;
      }
    }
  }
  shell_scalar_pattern_bits_t accept = shell_scalar_pattern_bit(used);
  shell_scalar_pattern_bits_t state =
      shell_scalar_pattern_close((shell_scalar_pattern_bits_t){1, 0}, stars);
  bool found = (state.low & accept.low) || (state.high & accept.high);
  size_t matched = 0;
  /* Charge the bounded bitset transition (one/two words), not the number
   * of individual NFA atoms that the original row algorithm visited. */
  size_t cost = used < 64u ? 2u : 4u;
  for (size_t n = 0; n < *length && (!found || longest);) {
    if (found && terminal_star) {
      matched = *length;
      break;
    }
    if (!shell_source_work_charge(cost))
      return false;
    size_t at = prefix ? n : *length - n - 1u, width = 1;
    if (utf8) {
      if (prefix)
        width = shell_scalar_utf8_width(*value + at, *length - at);
      else {
        while (((unsigned char)(*value)[at] & 0xc0u) == 0x80u) {
          --at;
          ++width;
        }
      }
    }
    if (width > 1u && !shell_source_work_charge(width - 1u))
      return false;
    unsigned char c = (unsigned char)(*value)[at];
    unsigned int cls = c < 128 ? c : 128;
    uint64_t low_mask = explicit_low ? low_table[cls] : 0;
    uint64_t low = state.low & (low_mask ^ wildcard.low);
    if (accept.high) {
      uint64_t high_mask = explicit_high ? high_table[cls] : 0;
      uint64_t high = state.high & (high_mask ^ wildcard.high);
      state.high = (state.high & stars.high) | (high << 1) | (low >> 63);
    }
    state.low = (state.low & stars.low) | (low << 1);
    state = shell_scalar_pattern_close(state, stars);
    n += width;
    if ((state.low & accept.low) || (state.high & accept.high)) {
      found = true;
      matched = n;
    }
    if (!state.low && !state.high)
      break;
  }
  if (full_match)
    *full_match = found && matched == *length;
  if (found) {
    if (prefix)
      *value += matched;
    *length -= matched;
  }
  return true;
}

/* Match at most SHELL_SCALAR_PATTERN_BYTES admitted byte atoms. In
 * UTF-8 mode the subject and every literal run have been validated by
 * the caller. Group consecutive literal bytes into complete characters;
 * bracket members remain ASCII. Byte offsets are retained in both modes. */
static inline SHELL_NONNULL(1, 6, 7) bool shell_scalar_pattern_match(
    const shell_scalar_pattern_atom_t *atoms, size_t count, bool prefix,
    bool longest, bool utf8, const char **value, size_t *length,
    bool *full_match) {
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  if (count && atoms[0].kind == '*' && atoms[count - 1].kind == '*') {
    size_t i = 1;
    while (i < count && atoms[i].kind == '*')
      ++i;
    if (i == count) {
      size_t matched = longest ? *length : 0;
      if (full_match)
        *full_match = matched == *length;
      if (prefix && matched)
        *value += matched;
      *length -= matched;
      return true;
    }
  }
  /* A star next to a bracket set needs only a boundary match or a search
   * for a matching character. Negated sets also match non-ASCII units;
   * walk complete units in UTF-8 mode, including when searching backwards.
   * Longest removal finds the farthest match, shortest finds the nearest. */
  if (count == 2u && *length >= 256u) {
    const shell_scalar_pattern_atom_t *first = &atoms[prefix ? 0 : 1];
    const shell_scalar_pattern_atom_t *last = &atoms[prefix ? 1 : 0];
    const shell_scalar_pattern_atom_t *set = first->kind == '*' ? last : first;
    if ((first->kind == '*' || last->kind == '*') && set->kind == '[') {
      if (!shell_source_work_charge(128u + set->set_length))
        return false;
      size_t matched = 0;
      bool anchored = first->kind != '*';
      bool farthest = longest && !anchored;
      bool forward = prefix != farthest;
      if (forward && !anchored && !set->negate && set->set_length == 1) {
        size_t probe = shell_source_work_probe_limit(*length);
        if (!probe)
          return false;
        const char *hit = memchr(*value, (unsigned char)set->set[0], probe);
        size_t tested = hit ? (size_t)(hit - *value) + 1 : probe;
        if (!shell_source_work_charge(tested))
          return false;
        if (hit)
          matched = farthest ? *length - (tested - 1) : tested;
      } else {
        bool members[128] = {0};
        for (size_t j = 0; j < set->set_length; ++j)
          members[(unsigned char)set->set[j]] = true;
        for (size_t n = 0; n < *length;) {
          size_t at = forward ? n : *length - n - 1u, width = 1u;
          if (utf8) {
            if (forward)
              width = shell_scalar_utf8_width(*value + at, *length - at);
            else
              while (((unsigned char)(*value)[at] & 0xc0u) == 0x80u) {
                --at;
                ++width;
              }
          }
          if (!shell_source_work_charge(width))
            return false;
          unsigned char c = (unsigned char)(*value)[at];
          if ((c < 128u && members[c]) != set->negate) {
            matched = anchored && longest ? *length
                      : farthest          ? *length - n
                                          : n + width;
            break;
          }
          if (anchored)
            break;
          n += width;
        }
      }
      if (full_match)
        *full_match = matched == *length;
      if (matched) {
        if (prefix)
          *value += matched;
        *length -= matched;
      }
      return true;
    }
  }
  /* *literal* needs only an occurrence of that ASCII byte. In both
   * character interpretations an ASCII occurrence is a complete character.
   * For shortest removal choose the first occurrence in the scan direction;
   * for longest removal any occurrence proves the entire match. */
  if (count == 3u && atoms[0].kind == '*' && !atoms[1].kind &&
      atoms[1].literal < 128u && atoms[2].kind == '*' && *length >= 256u) {
    size_t matched = 0;
    for (size_t n = 0; n < *length;) {
      size_t chunk = *length - n < 64u ? *length - n : 64u;
      if (!shell_source_work_charge(chunk))
        return false;
      if (prefix || longest) {
        const char *start = *value + n;
        const char *hit = memchr(start, atoms[1].literal, chunk);
        if (hit)
          matched = n + (size_t)(hit - start) + 1u;
      } else {
        for (size_t j = 0; j < chunk; ++j)
          if ((unsigned char)(*value)[*length - n - j - 1u] ==
              atoms[1].literal) {
            matched = n + j + 1u;
            break;
          }
      }
      if (matched)
        break;
      n += chunk;
    }
    if (matched && longest)
      matched = *length;
    if (full_match)
      *full_match = matched && matched == *length;
    if (matched) {
      if (prefix)
        *value += matched;
      *length -= matched;
    }
    return true;
  }
  /* A star-flanked literal run or a single positive set is a byte
   * containment query in both supported locale families. For literals use
   * a failure table (overlapping prefixes must not restart the search).
   * For a positive set use a bounded membership table. A shortest reverse
   * trim scans backwards; a longest trim only needs one witness. */
  if (count >= 3u && *length >= 256u && atoms[0].kind == '*' &&
      atoms[count - 1].kind == '*') {
    size_t width = count - 2u;
    bool literals = true;
    for (size_t j = 1; j + 1 < count; ++j)
      literals &= !atoms[j].kind && atoms[j].literal < 128u;
    bool set = width == 1u && atoms[1].kind == '[' && !atoms[1].negate;
    if (literals || set) {
      bool forward = prefix || longest;
      uint8_t failure[SHELL_SCALAR_PATTERN_BYTES];
      unsigned char needle[SHELL_SCALAR_PATTERN_BYTES];
      bool members[128] = {0};
      if (set) {
        if (!shell_source_work_charge(atoms[1].set_length + 128u))
          return false;
        for (size_t j = 0; j < atoms[1].set_length; ++j)
          members[(unsigned char)atoms[1].set[j]] = true;
      } else {
        if (!shell_source_work_charge(width))
          return false;
        for (size_t j = 0; j < width; ++j)
          needle[j] = atoms[forward ? j + 1u : width - j].literal;
        failure[0] = 0;
        size_t k = 0;
        for (size_t j = 1; j < width; ++j) {
          for (;;) {
            if (!shell_source_work_charge(1))
              return false;
            if (needle[j] == needle[k]) {
              ++k;
              break;
            }
            if (!k)
              break;
            k = failure[k - 1u];
          }
          failure[j] = (uint8_t)k;
        }
      }
      size_t matched = 0, k = 0;
      for (size_t n = 0; n < *length; ++n) {
        unsigned char c =
            (unsigned char)(*value)[forward ? n : *length - n - 1u];
        if (set) {
          if (!shell_source_work_charge(1))
            return false;
          if (c >= 128u || !members[c])
            continue;
        } else {
          for (;;) {
            if (!shell_source_work_charge(1))
              return false;
            if (c == needle[k]) {
              ++k;
              break;
            }
            if (!k)
              break;
            k = failure[k - 1u];
          }
          if (k != width)
            continue;
        }
        matched = n + 1u;
        break;
      }
      if (matched && longest)
        matched = *length;
      if (full_match)
        *full_match = matched && matched == *length;
      if (matched) {
        if (prefix)
          *value += matched;
        *length -= matched;
      }
      return true;
    }
  }
  /* Star-separated fixed-width ASCII runs can be searched independently.
   * Greedy earliest intermediate matches leave the largest possible
   * suffix. For a longest anchored-end run, search in reverse. Shift-And
   * handles adjacent literals/positive sets without repeated candidates.
   * Every run fits in 64 bits because at least one of the <=65 atoms is
   * a star. Non-ASCII bytes never match any of these consuming atoms. */
  bool admitted = count >= 3u && *length >= 256u;
  bool has_star = false, has_set = false;
  if (admitted) {
    for (size_t j = 0; j < count; ++j) {
      const shell_scalar_pattern_atom_t *a = &atoms[j];
      if (a->kind == '*') {
        has_star = true;
        continue;
      }
      if ((a->kind && (a->kind != '[' || a->negate)) ||
          (!a->kind && a->literal >= 128u)) {
        admitted = false;
        break;
      }
      has_set |= a->kind == '[';
    }
    if (admitted && has_star && has_set) {
      if (!shell_source_work_charge(count))
        return false;
      size_t at = 0, j = 0;
      bool found = true;
      bool terminal = atoms[prefix ? count - 1u : 0].kind == '*';
      while (j < count) {
        if (atoms[prefix ? j : count - j - 1u].kind == '*') {
          ++j;
          continue;
        }
        size_t first = j;
        while (j < count && atoms[prefix ? j : count - j - 1u].kind != '*')
          ++j;
        size_t width = j - first;
        if (width > *length - at) {
          found = false;
          break;
        }
        bool anchored = first == 0;
        if (!shell_source_work_charge(128u + width))
          return false;
        if (anchored) {
          /* Only one alignment is admissible. Keep the same work charges,
           * but compare directly instead of building a search table. */
          for (size_t k = 0; k < width; ++k) {
            const shell_scalar_pattern_atom_t *a =
                &atoms[prefix ? first + k : count - first - k - 1u];
            if (a->kind && !shell_source_work_charge(a->set_length))
              return false;
          }
          if (!shell_source_work_charge(width))
            return false;
          for (size_t k = 0; k < width; ++k) {
            const shell_scalar_pattern_atom_t *a =
                &atoms[prefix ? first + k : count - first - k - 1u];
            size_t pos = at + k;
            unsigned char c =
                (unsigned char)(*value)[prefix ? pos : *length - pos - 1u];
            if (c >= 128u || !shell_scalar_pattern_atom_matches(a, c)) {
              found = false;
              break;
            }
          }
          if (!found)
            break;
          at += width;
          continue;
        }
        bool farthest = longest && j == count;
        uint64_t members[128] = {0};
        for (size_t k = 0; k < width; ++k) {
          size_t index = farthest ? j - k - 1u : first + k;
          const shell_scalar_pattern_atom_t *a =
              &atoms[prefix ? index : count - index - 1u];
          uint64_t bit = UINT64_C(1) << k;
          if (!a->kind)
            members[a->literal] |= bit;
          else {
            if (!shell_source_work_charge(a->set_length))
              return false;
            for (size_t m = 0; m < a->set_length; ++m)
              members[(unsigned char)a->set[m]] |= bit;
          }
        }
        uint64_t state = 0, accept = UINT64_C(1) << (width - 1u);
        size_t scan = farthest ? *length : at;
        size_t end = *length;
        bool hit = false;
        while (farthest ? scan > at : scan < end) {
          size_t remaining = farthest ? scan - at : end - scan;
          if (!state && remaining >= 32u) {
            size_t probe = shell_source_work_probe_limit(remaining);
            if (probe > 64u)
              probe = 64u;
            size_t skipped = 0;
            while (skipped < probe) {
              size_t i = farthest ? scan - skipped - 1 : scan + skipped;
              unsigned char c =
                  (unsigned char)(*value)[prefix ? i : *length - i - 1u];
              if (c < 128u && (members[c] & UINT64_C(1)))
                break;
              ++skipped;
            }
            if (skipped) {
              if (!shell_source_work_charge(skipped))
                return false;
              scan = farthest ? scan - skipped : scan + skipped;
              continue;
            }
          }
          if (!shell_source_work_charge(1))
            return false;
          size_t i = farthest ? --scan : scan++;
          unsigned char c =
              (unsigned char)(*value)[prefix ? i : *length - i - 1u];
          state = c < 128u ? ((state << 1) | UINT64_C(1)) & members[c] : 0;
          if (state & accept) {
            at = farthest ? i + width : scan;
            hit = true;
            break;
          }
        }
        if (!hit) {
          found = false;
          break;
        }
      }
      size_t matched = found ? (longest && terminal ? *length : at) : 0;
      if (full_match)
        *full_match = found && matched == *length;
      if (found) {
        if (prefix)
          *value += matched;
        *length -= matched;
      }
      return true;
    }
  }
  /* Ordered ASCII literal runs separated by stars can be searched
   * directly. The first run is anchored unless preceded by a star. The
   * earliest intermediate occurrences leave the largest possible suffix.
   * If there is no terminal star, longest removal must find the last
   * occurrence of the final run, including overlapping candidates. */
  if (admitted && has_star && !has_set) {
    if (!shell_source_work_charge(count))
      return false;
    bool terminal = atoms[prefix ? count - 1u : 0].kind == '*';
    size_t pos = 0, at = 0;
    bool found = true;
    while (pos < count) {
      if (atoms[prefix ? pos : count - pos - 1u].kind == '*') {
        ++pos;
        continue;
      }
      bool anchored = pos == 0;
      unsigned char needle[SHELL_SCALAR_PATTERN_BYTES];
      uint8_t failure[SHELL_SCALAR_PATTERN_BYTES];
      size_t width = 0;
      while (pos < count) {
        const shell_scalar_pattern_atom_t *a =
            &atoms[prefix ? pos : count - pos - 1u];
        if (a->kind == '*')
          break;
        needle[width++] = a->literal;
        ++pos;
      }
      if (anchored) {
        if (width > *length || !shell_source_work_charge(width)) {
          if (shell_source_work_exhausted())
            return false;
          found = false;
          break;
        }
        if (prefix) {
          found = memcmp(*value, needle, width) == 0;
        } else {
          for (size_t j = 0; j < width; ++j)
            if ((unsigned char)(*value)[*length - j - 1u] != needle[j]) {
              found = false;
              break;
            }
        }
        if (!found)
          break;
        at = width;
        continue;
      }
      /* Earliest preceding runs maximize the available suffix. For a
       * longest anchored final run, search backwards from the far end
       * rather than visiting every occurrence in that suffix. */
      bool last_run = longest && pos == count;
      if (last_run)
        for (size_t j = 0; j < width / 2u; ++j) {
          unsigned char tmp = needle[j];
          needle[j] = needle[width - j - 1u];
          needle[width - j - 1u] = tmp;
        }
      failure[0] = 0;
      size_t k = 0;
      for (size_t j = 1; j < width; ++j) {
        for (;;) {
          if (!shell_source_work_charge(1))
            return false;
          if (needle[j] == needle[k]) {
            ++k;
            break;
          }
          if (!k)
            break;
          k = failure[k - 1u];
        }
        failure[j] = (uint8_t)k;
      }
      size_t match = 0;
      k = 0;
      size_t scan = last_run ? *length : at;
      while (last_run ? scan > at : scan < *length) {
        size_t i = last_run ? --scan : scan++;
        unsigned char c =
            (unsigned char)(*value)[prefix ? i : *length - i - 1u];
        for (;;) {
          if (!shell_source_work_charge(1))
            return false;
          if (c == needle[k]) {
            ++k;
            break;
          }
          if (!k)
            break;
          k = failure[k - 1u];
        }
        if (k == width) {
          match = last_run ? i + width : scan;
          break;
        }
      }
      if (!match) {
        found = false;
        break;
      }
      at = match;
    }
    size_t matched = found ? (longest && terminal ? *length : at) : 0;
    if (full_match)
      *full_match = found && matched == *length;
    if (found) {
      if (prefix)
        *value += matched;
      *length -= matched;
    }
    return true;
  }
  if (count >= 3u && *length >= 256u) {
    /* The compressed transition table has ASCII entries and a single
     * OTHER class. A non-ASCII literal cannot be indexed into that table,
     * nor can distinct UTF-8 literal units be collapsed into OTHER.
     * Keep those patterns on the character-aware, work-bounded row path. */
    bool ascii = true;
    for (size_t j = 0; j < count; ++j)
      if (!atoms[j].kind && atoms[j].literal >= 128u) {
        ascii = false;
        break;
      }
    if (ascii)
      return shell_scalar_pattern_match_long(atoms, count, prefix, longest,
                                             utf8, value, length, full_match);
  }
  _Static_assert(SHELL_SCALAR_PATTERN_BYTES <= UINT8_MAX,
                 "pattern offsets must fit a byte");
  struct {
    uint8_t start, width;
  } unit[SHELL_SCALAR_PATTERN_BYTES];
  size_t units = 0;
  for (size_t j = 0; j < count;) {
    size_t width = 1;
    if (utf8 && !atoms[j].kind && atoms[j].literal >= 128) {
      char bytes[4];
      size_t n = 0;
      while (n < sizeof(bytes) && j + n < count && !atoms[j + n].kind) {
        bytes[n] = (char)atoms[j + n].literal;
        ++n;
      }
      width = shell_scalar_utf8_width(bytes, n);
      if (!width)
        return false;
    }
    unit[units].start = (uint8_t)j;
    unit[units++].width = (uint8_t)width;
    j += width;
  }
  if (!prefix)
    for (size_t left = 0; left < units / 2; ++left) {
      size_t right = units - left - 1;
      uint8_t start = unit[left].start, width = unit[left].width;
      unit[left] = unit[right];
      unit[right].start = start;
      unit[right].width = width;
    }
  if (!shell_source_work_charge(count + 1u))
    return false;
  /* states[j] means the first j character/byte units matched. Star
   * epsilon transitions are computed left to right, including adjacent
   * stars. Reverse the order of units, never the bytes of a character. */
  bool states[SHELL_SCALAR_PATTERN_BYTES + 1];
  states[0] = true;
  size_t step_cost = count + 1;
  for (size_t j = 0; j < units; ++j) {
    const shell_scalar_pattern_atom_t *a = &atoms[unit[j].start];
    states[j + 1] = states[j] && a->kind == '*';
    step_cost += a->set_length;
  }
  bool found = states[units];
  size_t matched = 0;
  bool terminal_star = count && atoms[prefix ? count - 1 : 0].kind == '*';
  for (size_t n = 0; n < *length && (!found || longest);) {
    /* Acceptance at the free-end star establishes acceptance of every
     * extension. The longest boundary is already the end of the subject. */
    if (found && terminal_star) {
      matched = *length;
      break;
    }
    if (!shell_source_work_charge(step_cost))
      return false;
    size_t at = prefix ? n : *length - n - 1u;
    size_t width = 1;
    if (utf8) {
      if (prefix)
        width = shell_scalar_utf8_width(*value + at, *length - at);
      else {
        while (((unsigned char)(*value)[at] & 0xc0u) == 0x80u) {
          --at;
          ++width;
        }
      }
    }
    if (!width || (width > 1u && !shell_source_work_charge(width - 1u)))
      return false;
    unsigned char c = (unsigned char)(*value)[at];
    n += width;
    bool diagonal = states[0];
    states[0] = false;
    bool live = false;
    for (size_t j = 0; j < units; ++j) {
      const shell_scalar_pattern_atom_t *a = &atoms[unit[j].start];
      size_t literal_width = unit[j].width;
      bool old = states[j + 1];
      if (a->kind == '*')
        states[j + 1] = old || states[j];
      else if (!a->kind && literal_width > 1) {
        bool equal = diagonal && literal_width == width;
        for (size_t k = 0; equal && k < literal_width; ++k)
          equal = a[k].literal == (unsigned char)(*value)[at + k];
        states[j + 1] = equal;
      } else {
        states[j + 1] = diagonal && shell_scalar_pattern_atom_matches(a, c);
      }
      live |= states[j + 1];
      diagonal = old;
    }
    if (states[units]) {
      found = true;
      matched = n;
    }
    if (!live)
      break;
  }
  if (full_match)
    *full_match = found && matched == *length;
  if (found) {
    if (prefix)
      *value += matched;
    *length -= matched;
  }
  return true;
}

#endif
