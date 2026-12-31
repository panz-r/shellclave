#ifndef SHELL_BUILTIN_WORD_INTERNAL_H
#define SHELL_BUILTIN_WORD_INTERNAL_H

#include "shell_arithmetic_internal.h"
#include "shell_source_internal.h"

/* Visit literal and opaque scalar/substitution fragments of a complete word.
 * With allow_unquoted=false, success proves one argv entry, including empty.
 * With it true, unquoted scalar cardinality remains the caller's concern.
 * List selectors are not projected; callbacks may have seen a prefix before
 * failure. The source boundary separately checks nested expansion semantics.
 * A false literal-visitor result rejects the projection, including ordinary
 * and escaped bytes. Context may be NULL if the visitors allow it. */
typedef void (*shell_builtin_word_dynamic_fn)(const char *word, size_t length,
                                              bool quoted, void *context);
/* NULL rejects nonempty process fragments. A visitor receives their guaranteed
 * pathname contribution, not an evaluated pathname or the child source. */
typedef void (*shell_builtin_word_process_fn)(void *context);

/* The source scanner has isolated a complete parameter expansion. Prove
 * scalar cardinality without resolving its value or copying its identifier.
 * Complex operators and list selectors remain unknown; length selectors are
 * scalar even for @. Logical continuations do not change that proof. */
static inline SHELL_NONNULL(1) bool shell_builtin_parameter_is_scalar_body(
    const char *word, size_t length) {
  size_t position =
      shell_source_skip_escaped_line_endings_cancellable(word, length, 1);
  size_t end = length;
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  if (word[position] == '{') {
    position++;
    end--;
  }
  position =
      shell_source_skip_escaped_line_endings_cancellable(word, end, position);
  if (shell_source_resource_error() != SHELL_OK || position == end)
    return false;
  unsigned char first = (unsigned char)word[position];
  size_t next = shell_source_skip_escaped_line_endings_cancellable(
      word, end, position + 1);
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  bool length_selector = first == '#' && next < end;
  if (length_selector) {
    position = next;
    first = (unsigned char)word[position];
    next = shell_source_skip_escaped_line_endings_cancellable(word, end,
                                                              position + 1);
  }
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  if (shell_ascii_in("#?$!-*@", first))
    return next == end && (first != '@' || length_selector);
  bool positional = shell_ascii_digit(first) != 0;
  if (!positional && !(shell_ascii_alpha(first) || first == '_'))
    return false;
  for (position = next; position < end;) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_resource_error() != SHELL_OK)
      return false;
    unsigned char byte = (unsigned char)word[position];
    if (positional ? !shell_ascii_digit(byte)
                   : !(shell_ascii_alnum(byte) || byte == '_'))
      return false;
    position = shell_source_skip_escaped_line_endings_cancellable(word, end,
                                                                  position + 1);
  }
  return true;
}

/* A scalar proof requires completed logical-continuation inspection. */
static inline SHELL_NONNULL(1) bool shell_builtin_parameter_is_scalar(
    const char *word, size_t length) {
  return shell_source_resource_error() == SHELL_OK &&
         shell_builtin_parameter_is_scalar_body(word, length) &&
         shell_source_resource_error() == SHELL_OK;
}

static inline SHELL_NONNULL(1, 3, 4) bool shell_builtin_decimal_index(
    const char *text, size_t end, size_t *at, size_t *value) {
  size_t start = *at;
  if (start == end || !shell_ascii_digit((unsigned char)text[start]))
    return false;
  size_t n = 0;
  do {
    if (!shell_source_work_charge(1))
      return false;
    unsigned digit = (unsigned)(text[(*at)++] - '0');
    if (n > (UINT32_MAX - digit) / 10u)
      return false;
    n = 10u * n + digit;
  } while (*at < end && shell_ascii_digit((unsigned char)text[*at]));
  /* Bash evaluates indices arithmetically: leading zero denotes octal.
   * Admit only canonical decimal literals, not arithmetic expressions. */
  if (*at - start > 1 && text[start] == '0')
    return false;
  *value = n;
  return true;
}

static inline SHELL_NONNULL(1, 3) bool shell_builtin_skip_index_blanks(
    const char *text, size_t end, size_t *at) {
  while (*at < end && shell_source_blank((unsigned char)text[*at])) {
    if (end - *at >= 32u) {
      size_t limit = shell_source_work_probe_limit(end - *at);
      if (limit > 64u)
        limit = 64u;
      size_t run = 0;
      while (run < limit && shell_source_blank((unsigned char)text[*at + run]))
        ++run;
      if (run >= 2 && shell_source_work_probe_limit(run + 1u) > run) {
        if (!shell_source_work_charge(run))
          return false;
        *at += run;
        continue;
      }
    }
    if (!shell_source_work_charge(1))
      return false;
    ++*at;
  }
  return true;
}

/* A sign immediately after the first colon is a selection operator.
 * Whitespace disambiguates a signed offset; a length can have a direct sign. */
static inline SHELL_NONNULL(1, 3, 4, 5) bool shell_builtin_signed_index(
    const char *text, size_t end, size_t *at, size_t *value, bool *negative) {
  if (!shell_builtin_skip_index_blanks(text, end, at))
    return false;
  bool minus = *at < end && text[*at] == '-';
  if (*at < end && (minus || text[*at] == '+')) {
    if (!shell_source_work_charge(1))
      return false;
    ++*at;
  }
  if (!shell_builtin_decimal_index(text, end, at, value))
    return false;
  *negative = minus && *value != 0;
  if (!shell_builtin_skip_index_blanks(text, end, at))
    return false;
  return true;
}

/* These bytes cannot change the offset/length framing state. */
static inline SHELL_NONNULL(1) size_t
    shell_scalar_substring_ordinary(const char *text, size_t length) {
  size_t limit = shell_source_work_probe_limit(length);
  if (limit > 64u)
    limit = 64u;
  size_t i = 0;
  while (i < limit) {
    char c = text[i];
    if (c == '(' || c == ')' || c == '?' || c == ':')
      break;
    ++i;
  }
  return i;
}

/* Only pure checked arithmetic with bounded magnitudes. A colon separates
 * offset from length outside parentheses; ternaries must be parenthesized.
 * The caller distinguishes the selection operators :-, :+, := and :?. */
static inline SHELL_NONNULL(
    1, 4, 5, 6, 7,
    8) bool shell_scalar_constant_substring_impl(const char *text, size_t end,
                                                 size_t at, size_t *offset,
                                                 bool *negative_offset,
                                                 bool *bounded, size_t *limit,
                                                 bool *negative_limit) {
  size_t cursor = at;
  *bounded = false;
  *negative_limit = false;
  if (shell_builtin_signed_index(text, end, &cursor, offset, negative_offset)) {
    if (cursor == end)
      return true;
    if (text[cursor++] == ':' &&
        shell_builtin_signed_index(text, end, &cursor, limit, negative_limit) &&
        cursor == end) {
      *bounded = true;
      return true;
    }
  }
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  size_t split = at, depth = 0;
  for (; split < end; ++split) {
    if (end - split >= 32u) {
      size_t run = shell_scalar_substring_ordinary(text + split, end - split);
      if (run) {
        if (!shell_source_work_charge(run))
          return false;
        split += run - 1;
        continue;
      }
    }
    if (!shell_source_work_charge(1))
      return false;
    char c = text[split];
    if (c == '(')
      ++depth;
    else if (c == ')') {
      if (!depth)
        return false;
      --depth;
    } else if (!depth && c == ':')
      break;
    else if (!depth && c == '?')
      return false;
  }
  if (depth)
    return false;
  /* An omitted offset is zero when a length separator is present.
   * ${x:} itself is rejected by the caller as invalid Bash syntax. */
  if (split == at && split == end)
    return false;
  shell_arithmetic_result_t a = shell_arithmetic_analyze(text + at, split - at);
  if (!a.supported || !a.known || a.value < -(int64_t)UINT32_MAX ||
      a.value > UINT32_MAX)
    return false;
  *negative_offset = a.value < 0;
  *offset = (size_t)(*negative_offset ? -a.value : a.value);
  if (split == end)
    return true;
  /* An explicitly empty length is arithmetic zero, not unbounded. */
  for (size_t i = split + 1; i < end; ++i) {
    if (end - i >= 32u) {
      size_t run = shell_scalar_substring_ordinary(text + i, end - i);
      if (run) {
        if (!shell_source_work_charge(run))
          return false;
        i += run - 1;
        continue;
      }
    }
    if (!shell_source_work_charge(1))
      return false;
    char c = text[i];
    if (c == '(')
      ++depth;
    else if (c == ')') {
      if (!depth)
        return false;
      --depth;
    } else if (!depth && (c == '?' || c == ':'))
      return false;
  }
  if (depth)
    return false;
  shell_arithmetic_result_t b =
      shell_arithmetic_analyze(text + split + 1, end - split - 1);
  if (!b.supported || !b.known || b.value < -(int64_t)UINT32_MAX ||
      b.value > UINT32_MAX)
    return false;
  *bounded = true;
  *negative_limit = b.value < 0;
  *limit = (size_t)(*negative_limit ? -b.value : b.value);
  return true;
}

/* A failed proof must not publish the fast path's partially decoded indices. */
static inline SHELL_NONNULL(
    1, 4, 5, 6, 7,
    8) bool shell_scalar_constant_substring(const char *text, size_t end,
                                            size_t at, size_t *offset,
                                            bool *negative_offset,
                                            bool *bounded, size_t *limit,
                                            bool *negative_limit) {
  size_t index = 0, count = 0;
  bool negative = false, has_count = false, negative_count = false;
  if (shell_source_resource_error() != SHELL_OK ||
      !shell_scalar_constant_substring_impl(text, end, at, &index, &negative,
                                            &has_count, &count,
                                            &negative_count) ||
      shell_source_resource_error() != SHELL_OK)
    return false;
  *offset = index;
  *negative_offset = negative;
  *bounded = has_count;
  *limit = has_count ? count : 0;
  *negative_limit = has_count && negative_count;
  return true;
}

/* A tilde following an ordinary identifier byte cannot begin a tilde
 * prefix in these literal operands. In particular do not admit leading
 * tildes or tildes after assignment-shaped separators. */
static inline SHELL_NONNULL(1) bool shell_scalar_interior_tilde(
    const char *text, size_t i) {
  return i && text[i] == '~' &&
         (shell_ascii_alnum((unsigned char)text[i - 1]) || text[i - 1] == '_');
}

/* A literal word operand with no nested expansion or quote syntax.
 * Whitespace, high bytes and parentheses are data here; callers prove
 * field cardinality separately. Active tilde prefixes, quote/escape and
 * expansion introducers remain excluded. */
static inline SHELL_NONNULL(1) bool shell_scalar_literal_selection_operand(
    const char *text, size_t length) {
  if (shell_source_resource_error() != SHELL_OK ||
      !shell_source_work_charge(length))
    return false;
  for (size_t i = 0; i < length; ++i) {
    unsigned char c = (unsigned char)text[i];
    if (!(shell_ascii_alnum(c) || c >= 0x80 ||
          (c && strchr("_-./:+,%@^=!*?[]#;&|<>() \t\n\r\v\f", c)) ||
          shell_scalar_interior_tilde(text, i)))
      return false;
  }
  return true;
}

/* A physical continuation is removed before operand grammar is applied.
 * Other escape pairs are kept intact for the role-specific literal decoder.
 * Unchanged operands keep their original source span.
 * The caller supplies storage for changed operands and retains it as long
 * as the decoded bytes are needed. A bounded pure arithmetic projection also
 * uses this storage without changing the enclosing source spans. */
#define SHELL_SCALAR_OPERAND_BYTES 256u
/* An ANSI-C operand fragment is a protected literal, not a nested scalar
 * evaluation. Reject NUL (which can change the expansion's source extent),
 * locale-dependent escapes, and internal shell quote-marker bytes. */
typedef struct {
  char *storage;
  size_t used;
} shell_scalar_ansi_operand_t;

static inline SHELL_NONNULL(2) bool shell_scalar_ansi_operand_byte(
    unsigned char byte, void *context) {
  shell_scalar_ansi_operand_t *out = context;
  if (!byte || byte == 1 || byte == 127 ||
      out->used == SHELL_SCALAR_OPERAND_BYTES || !shell_source_work_charge(1))
    return false;
  if (out->storage)
    out->storage[out->used] = (char)byte;
  ++out->used;
  return true;
}

/* storage receives the decoded operand; a NULL storage only counts the
 * decoded bytes in *used. */
static inline SHELL_NONNULL(1, 3, 5) bool shell_scalar_ansi_operand(
    const char *text, size_t length, size_t *at, char *storage, size_t *used) {
  size_t begin = *at;
  shell_scalar_ansi_operand_t out = {storage, 0};
  shell_source_ansi_facts_t facts;
  if (!shell_source_decode_ansi_c_quote_policy(
          text, length, at, shell_scalar_ansi_operand_byte, &out,
          SHELL_SOURCE_ANSI_BYTES, true, &facts) ||
      facts.has_nul || facts.locale_dependent || !out.used ||
      *at - begin > SHELL_SCALAR_OPERAND_BYTES ||
      !shell_source_work_charge(*at - begin))
    return false;
  /* Do not project physical continuations inside ANSI-C quotes. Their
   * meaning differs from ordinary logical-operand continuations. */
  for (size_t i = begin; i + 1 < *at; ++i)
    if (text[i] == '\\' && text[i + 1] == '\n')
      return false;
  *used = out.used;
  return !shell_source_work_exhausted();
}
/* Project only total, constant arithmetic. The existing arithmetic proof
 * excludes scalar reads, mutations, overflow and unresolved results. Decimal
 * output cannot introduce shell quoting, separators or wildcard operators.
 * It is data in the surrounding operand, not new shell source. */
static inline SHELL_NONNULL(
    1, 3, 4, 5) bool shell_scalar_constant_arithmetic_operand(const char *text,
                                                              size_t length,
                                                              size_t *at,
                                                              char *storage,
                                                              size_t *used) {
  size_t content, bytes, after;
  if (!shell_source_arithmetic_content(text, length, *at, &content, &bytes,
                                       &after))
    return false;
  shell_arithmetic_result_t result =
      shell_arithmetic_analyze(text + content, bytes);
  if (!result.supported || !result.known ||
      shell_source_resource_error() != SHELL_OK)
    return false;
  /* Avoid signed overflow for INT64_MIN. */
  uint64_t magnitude = (uint64_t)result.value;
  bool negative = result.value < 0;
  if (negative)
    magnitude = 0 - magnitude;
  char decimal[21];
  char *end = decimal + sizeof(decimal), *digits = end;
  do {
    *--digits = (char)('0' + magnitude % 10);
    magnitude /= 10;
  } while (magnitude);
  if (negative)
    *--digits = '-';
  size_t n = (size_t)(end - digits);
  if (n > SHELL_SCALAR_OPERAND_BYTES - *used || !shell_source_work_charge(n))
    return false;
  memcpy(storage + *used, digits, n);
  *used += n;
  *at = after;
  return true;
}

static inline SHELL_NONNULL(1, 3, 4, 5) bool shell_scalar_logical_operand(
    const char *text, size_t length, char storage[SHELL_SCALAR_OPERAND_BYTES],
    const char **bytes, size_t *size, bool single_quotes) {
  *bytes = text;
  *size = length;
  if (!shell_source_work_charge(length))
    return false;
  bool continuation = memchr(text, '\\', length) != NULL;
  if (!continuation && length > SHELL_SCALAR_OPERAND_BYTES)
    return true;
  bool arithmetic = false;
  size_t starts = length >= 3 ? length - 2 : 0;
  for (size_t i = 0; i < starts;) {
    const char *dollar = memchr(text + i, '$', starts - i);
    if (!dollar)
      break;
    if (dollar[1] == '(' && dollar[2] == '(') {
      arithmetic = true;
      break;
    }
    i = (size_t)(dollar - text) + 1;
  }
  /* Never expose a tilde prefix by projecting arithmetic. In an operand
   * containing a bracket introducer in a matching/replacement operand,
   * admit only digit-only results: a computed minus could introduce a
   * range delimiter. Selection operands are data, not matching patterns.
   * The role-specific grammar still rejects active ranges and unsupported
   * sets. */
  bool project = arithmetic && !memchr(text, '~', length);
  if (!continuation && !project)
    return true;
  bool bracket = project && single_quotes && memchr(text, '[', length);
  bool changed = false;
  size_t used = 0;
  char quote = 0;
  for (size_t i = 0; i < length;) {
    if (!quote && text[i] == '$' && i + 1 < length && text[i + 1] == '\'') {
      size_t after = i, decoded;
      if (!shell_scalar_ansi_operand(text, length, &after, NULL, &decoded) ||
          after - i > SHELL_SCALAR_OPERAND_BYTES - used)
        return false;
      memcpy(storage + used, text + i, after - i);
      used += after - i;
      i = after;
      continue;
    }
    if (project && quote != '\'' && text[i] == '$' && i + 2 < length &&
        text[i + 1] == '(' && text[i + 2] == '(') {
      size_t first = used;
      if (!shell_scalar_constant_arithmetic_operand(text, length, &i, storage,
                                                    &used) ||
          (single_quotes && bracket && storage[first] == '-'))
        return false;
      changed = true;
      continue;
    }
    if (text[i] == '\\') {
      if (quote == '\'') {
        /* Single quotes protect physical newlines; this projection does
         * not admit their continued spelling. */
        if (i + 1 < length && text[i + 1] == '\n')
          return false;
      } else {
        if (i + 1 == length)
          return false;
        if (text[i + 1] == '\n') {
          i += 2;
          changed = true;
          continue;
        }
        if (used > SHELL_SCALAR_OPERAND_BYTES - 2)
          return false;
        storage[used++] = text[i++];
        storage[used++] = text[i++];
        continue;
      }
    }
    if (used == SHELL_SCALAR_OPERAND_BYTES)
      return false;
    char c = text[i++];
    if (quote && quote == c)
      quote = 0;
    else if (!quote && (c == '"' || (single_quotes && c == '\'')))
      quote = c;
    storage[used++] = c;
  }
  if (changed) {
    *bytes = storage;
    *size = used;
  }
  return true;
}

/* A complete double-quoted operand is literal in either surrounding quote
 * context. Do not remove single quotes as delimiters here: their meaning in
 * a parameter-selection operand depends on the surrounding quote state.
 * No dollar, backtick, nested quote, or residual escape is admitted. */
static inline SHELL_NONNULL(1,
                            2) bool shell_scalar_quoted_data(const char **text,
                                                             size_t *length) {
  if (*length < 2 || (*text)[0] != '"' || (*text)[*length - 1] != '"' ||
      !shell_source_work_charge(*length))
    return false;
  for (size_t i = 1; i + 1 < *length; ++i) {
    unsigned char c = (unsigned char)(*text)[i];
    if (!(shell_ascii_alnum(c) || c >= 0x80 ||
          (c && strchr("_-./:+,%@^=!*?[]{}#;&|<>() \t\n\r\v\f~'", c))))
      return false;
  }
  ++*text;
  *length -= 2;
  return true;
}

/* Strict UTF-8 scalar decoding at a nonempty byte span, independent of
 * the embedding locale. Do not use this interpretation of a malformed span.
 * Bash can fall back to different byte/character operations on malformed input.
 */
static inline SHELL_NONNULL(1) size_t
    shell_scalar_utf8_width(const char *value, size_t remaining) {
  unsigned char first = (unsigned char)value[0];
  if (first < 0x80)
    return 1;
  size_t width = first >= 0xc2 && first <= 0xdf   ? 2u
                 : first >= 0xe0 && first <= 0xef ? 3u
                 : first >= 0xf0 && first <= 0xf4 ? 4u
                                                  : 0u;
  if (!width || width > remaining)
    return 0;
  unsigned char second = (unsigned char)value[1];
  if ((first == 0xe0 && second < 0xa0) || (first == 0xed && second >= 0xa0) ||
      (first == 0xf0 && second < 0x90) || (first == 0xf4 && second >= 0x90))
    return 0; /* Overlong encodings, surrogates, and values above U+10FFFF. */
  for (size_t j = 1; j < width; ++j)
    if (((unsigned char)value[j] & 0xc0u) != 0x80u)
      return 0;
  return width;
}

static inline bool shell_scalar_inert_byte(unsigned char c) {
  return shell_ascii_alnum(c) || c == '_' || c == '-' || c == '.' || c == '/';
}

/* C/POSIX counts bytes. UTF-8 cannot merge an ASCII byte with other
 * bytes. Every maximal non-ASCII run contributes at least one character,
 * even on malformed input. For a strictly valid UTF-8 span its character
 * count is also a lower bound across the admitted locale families. */
typedef struct {
  size_t lower, prefix, suffix;
  bool utf8_valid, inert;
} shell_scalar_character_bounds_t;

static inline SHELL_NONNULL(1, 3) bool shell_scalar_character_bounds(
    const char *value, size_t length, shell_scalar_character_bounds_t *bounds) {
  if (shell_source_resource_error() != SHELL_OK ||
      !shell_source_work_charge(length))
    return false;
  shell_scalar_character_bounds_t result =
      (shell_scalar_character_bounds_t){.utf8_valid = true, .inert = true};
  bool nonascii_run = false;
  size_t utf8_end = 0, utf8_count = 0;
  for (size_t i = 0; i < length; ++i) {
    if (!result.inert && length - i >= sizeof(uint64_t) &&
        (!result.utf8_valid || i == utf8_end)) {
      uint64_t word;
      memcpy(&word, value + i, sizeof(word));
      if (!(word & UINT64_C(0x8080808080808080))) {
        result.lower += sizeof(word);
        result.suffix += sizeof(word);
        if (result.prefix == i)
          result.prefix += sizeof(word);
        nonascii_run = false;
        if (result.utf8_valid) {
          utf8_end += sizeof(word);
          utf8_count += sizeof(word);
        }
        i += sizeof(word) - 1;
        continue;
      }
    }
    bool nonascii = (unsigned char)value[i] >= 128;
    result.inert &= shell_scalar_inert_byte((unsigned char)value[i]);
    if (!nonascii || !nonascii_run)
      ++result.lower;
    nonascii_run = nonascii;
    if (nonascii)
      result.suffix = 0;
    else {
      if (result.prefix == i)
        ++result.prefix;
      ++result.suffix;
    }
    if (result.utf8_valid && i == utf8_end) {
      size_t remaining = length - i;
      if (nonascii &&
          !shell_source_work_charge(remaining < 4u ? remaining : 4u))
        return false;
      size_t width =
          nonascii ? shell_scalar_utf8_width(value + i, remaining) : 1u;
      if (!width)
        result.utf8_valid = false;
      else {
        utf8_end += width;
        ++utf8_count;
      }
    }
  }
  if (result.utf8_valid)
    result.lower = utf8_count;
  if (result.lower == length)
    result.prefix = result.suffix = length;
  *bounds = result;
  return true;
}

/* Compute substring bounds in one character interpretation. Outside-range
 * starts yield empty; an in-range negative endpoint preceding the start is
 * an expansion error, not empty output. */
static inline SHELL_NONNULL(7, 8) bool shell_scalar_slice_indices(
    size_t offset, bool negative_offset, bool bounded, size_t limit,
    bool negative_limit, size_t count, size_t *start, size_t *end) {
  if (offset > count) {
    *start = *end = count;
    return true;
  }
  *start = negative_offset ? count - offset : offset;
  if (!bounded)
    *end = count;
  else if (negative_limit) {
    if (limit > count - *start)
      return false;
    *end = count - limit;
  } else
    *end = limit >= count - *start ? count : *start + limit;
  return true;
}

/* Resolve two character boundaries in a strictly valid UTF-8 span. The
 * census already proved the ASCII anchors, so jump over those runs. Walk
 * only the intervening characters needed to locate unknown boundaries. */
static inline SHELL_NONNULL(1, 3, 6, 7) bool shell_scalar_utf8_slice(
    const char *value, size_t length, const shell_scalar_character_bounds_t *b,
    size_t start, size_t end, size_t *first, size_t *last) {
  size_t indexes[2] = {start, end};
  size_t *out[2] = {first, last};
  size_t unknown[2], n = 0;
  for (size_t j = 0; j < 2; ++j) {
    size_t index = indexes[j];
    if (index <= b->prefix)
      *out[j] = index;
    else if (index >= b->lower - b->suffix)
      *out[j] = length - (b->lower - index);
    else
      unknown[n++] = j;
  }
  if (!n)
    return true;
  size_t right = b->lower - b->suffix;
  bool reverse =
      right - indexes[unknown[0]] < indexes[unknown[n - 1]] - b->prefix;
  size_t at = reverse ? length - b->suffix : b->prefix;
  size_t index = reverse ? right : b->prefix;
  for (size_t k = 0; k < n; ++k) {
    size_t j = unknown[reverse ? n - k - 1u : k];
    while (index != indexes[j]) {
      if (reverse) {
        size_t old = at--;
        while (((unsigned char)value[at] & 0xc0u) == 0x80u)
          --at;
        if (!shell_source_work_charge(old - at))
          return false;
        --index;
      } else {
        size_t width = shell_scalar_utf8_width(value + at, length - at);
        if (!shell_source_work_charge(width))
          return false;
        at += width;
        ++index;
      }
    }
    *out[j] = at;
  }
  return true;
}

/* A literal non-ASCII pattern is supported only with strict UTF-8
 * spelling. Its matcher separately establishes valid input boundaries. */
static inline SHELL_NONNULL(1) bool shell_scalar_valid_literal_utf8(
    const char *text, size_t length) {
  if (shell_source_resource_error() != SHELL_OK ||
      !shell_source_work_charge(length))
    return false;
  for (size_t i = 0; i < length;) {
    if ((unsigned char)text[i] < 128) {
      ++i;
      continue;
    }
    size_t remaining = length - i;
    if (!shell_source_work_charge(remaining < 4u ? remaining : 4u))
      return false;
    size_t width = shell_scalar_utf8_width(text + i, remaining);
    if (!width)
      return false;
    i += width;
  }
  return true;
}

/* The scalar pattern alphabet is deliberately byte-oriented. Bracket sets
 * contain explicit inert characters, not locale-dependent ranges/classes,
 * collating symbols or escapes. Character-sensitive atoms require ASCII
 * subjects unless character boundaries or a nonmatch are independently
 * proved; ASCII literals, stars and positive sets also admit non-ASCII
 * subjects in the C/POSIX or UTF-8 executor contract. */
#define SHELL_SCALAR_PATTERN_BYTES 65u

/* ASCII pattern literals, excluding active wildcard and nested bracket
 * introducers. A literal ampersand is allowed in patterns, not replacement
 * text, where patsub_replacement can give it a special meaning. */
static inline bool shell_scalar_pattern_literal_byte(unsigned char c) {
  if (shell_scalar_inert_byte(c))
    return true;
  switch (c) {
  case ':':
  case '=':
  case ',':
  case '+':
  case '%':
  case '@':
  case '!':
  case '^':
  case '#':
  case ';':
  case '&':
  case '|':
  case '<':
  case '>':
  case ']':
  case '(':
  case ')':
  case ' ':
  case '\t':
  case '\n':
  case '\r':
  case '\v':
  case '\f':
    return true;
  default:
    return false;
  }
}

/* Literal projections of a concatenation of protected and unprotected
 * operand fragments. Only the matching/replacement grammar has invariant
 * single-quote delimiters inside an outer double-quoted expansion. For
 * selection operands, a single quote outside an explicit double-quoted
 * fragment has context-dependent meaning and remains unsupported.
 *
 * A protected matching pattern is admitted only if EVERY atom is literal:
 * unprotected wildcard introducers cannot be flattened into literal data.
 * Likewise an unprotected replacement ampersand is never flattened. A
 * supported escape pair is one protected byte, not an ordinary literal run. */
typedef enum {
  SHELL_SCALAR_DATA_SELECTION,
  SHELL_SCALAR_DATA_PATTERN,
  SHELL_SCALAR_DATA_REPLACEMENT,
} shell_scalar_data_kind_t;

static inline SHELL_NONNULL(1) bool shell_scalar_operand_unprotected(
    const char *text, size_t i, shell_scalar_data_kind_t kind) {
  unsigned char c = (unsigned char)text[i];
  if (kind == SHELL_SCALAR_DATA_SELECTION)
    return shell_ascii_alnum(c) || c >= 0x80 ||
           (c && strchr("_-./:+,%@^=!*?[]#;&|<>() \t\n\r\v\f", c)) ||
           shell_scalar_interior_tilde(text, i);
  if (kind == SHELL_SCALAR_DATA_REPLACEMENT && c == '&')
    return false;
  if (kind == SHELL_SCALAR_DATA_PATTERN && c == '(' && i &&
      shell_ascii_in("@+!?*", text[i - 1]))
    return false;
  return c >= 0x80 || shell_scalar_pattern_literal_byte(c) ||
         (kind == SHELL_SCALAR_DATA_REPLACEMENT && c && strchr("*?[()", c)) ||
         shell_scalar_interior_tilde(text, i);
}

/* Parameter-selection words can inherit an outer double quote: only
 * escapes with the same interpretation in either context are admitted.
 * Matching patterns have their own quote domain. Replacement data must
 * also be invariant under patsub_replacement. In particular do not admit
 * an escaped backslash followed by an unprotected ampersand. */
static inline bool shell_scalar_operand_escape(unsigned char c, char quote,
                                               shell_scalar_data_kind_t kind) {
  if (c == '$' || c == '`' || c == '"' || c == '\\')
    return true;
  if (quote)
    return false;
  if (c == '}')
    return true;
  if (kind == SHELL_SCALAR_DATA_SELECTION)
    return false;
  if (kind == SHELL_SCALAR_DATA_PATTERN)
    return c && strchr("*?[]/#%'~& ()", c);
  return c && strchr("&*?[]/'~ ()", c);
}

static inline SHELL_NONNULL(1, 2, 4) bool shell_scalar_mixed_data(
    const char **text, size_t *length, shell_scalar_data_kind_t kind,
    char storage[SHELL_SCALAR_OPERAND_BYTES]) {
  const char *raw = *text;
  size_t n = *length;
  /* Keep the established contiguous double-quoted fast path and its
   * source-backed ownership. A successful mixed projection is bounded. */
  if (shell_scalar_quoted_data(text, length))
    return true;
  if (!shell_source_work_charge(n))
    return false;
  if (!memchr(raw, '"', n) && !memchr(raw, '\\', n) &&
      (kind == SHELL_SCALAR_DATA_SELECTION || !memchr(raw, '\'', n)) &&
      !memchr(raw, '$', n))
    return false;
  char quote = 0;
  bool protected_fragment = false;
  size_t used = 0, quote_start = 0;
  for (size_t i = 0; i < n; ++i) {
    unsigned char c = (unsigned char)raw[i];
    if (!quote && c == '$' && i + 1 < n && raw[i + 1] == '\'') {
      size_t after = i, decoded;
      char literal[SHELL_SCALAR_OPERAND_BYTES];
      if (!shell_scalar_ansi_operand(raw, n, &after, literal, &decoded) ||
          decoded > SHELL_SCALAR_OPERAND_BYTES - used)
        return false;
      memcpy(storage + used, literal, decoded);
      used += decoded;
      protected_fragment = true;
      i = after - 1;
      continue;
    }
    if (c == '\\' && quote != '\'') {
      if (i + 1 == n ||
          !shell_scalar_operand_escape((unsigned char)raw[i + 1], quote, kind))
        return false;
      c = (unsigned char)raw[++i];
      protected_fragment = true;
      if (used == SHELL_SCALAR_OPERAND_BYTES)
        return false;
      storage[used++] = (char)c;
      continue;
    }
    if (quote && quote == c) {
      /* Bash can preserve a quoted-null marker inside an otherwise
       * unquoted case selector (${x:+""a}). Complete quoted-empty
       * operands use the fast path; mixed empty selection fragments
       * need a surrounding-context proof that we do not have here. */
      if (kind == SHELL_SCALAR_DATA_SELECTION && used == quote_start)
        return false;
      quote = 0;
      continue;
    }
    if (!quote &&
        (c == '"' || (kind != SHELL_SCALAR_DATA_SELECTION && c == '\''))) {
      quote = (char)c;
      quote_start = used;
      protected_fragment = true;
      continue;
    }
    if (quote) {
      /* Single-quoted matching/replacement operands protect dollar bytes
       * and backslashes. Backticks remain excluded (POSIX quote behavior).
       * Double quotes still exclude every unescaped expansion introducer. */
      if (!(shell_ascii_alnum(c) || c >= 0x80 ||
            (quote == '\'' && (c == '$' || c == '\\')) ||
            (c && strchr("_-./:+,%@^=!*?[]{}#;&|<>() \t\n\r\v\f~'\"", c))))
        return false;
    } else if (!shell_scalar_operand_unprotected(raw, i, kind)) {
      return false;
    }
    if (used == SHELL_SCALAR_OPERAND_BYTES)
      return false;
    storage[used++] = (char)c;
  }
  if (quote || !protected_fragment)
    return false;
  *text = storage;
  *length = used;
  return true;
}

static inline SHELL_NONNULL(1, 2, 3) bool shell_scalar_selection_data(
    const char **text, size_t *length,
    char storage[SHELL_SCALAR_OPERAND_BYTES]) {
  return shell_scalar_literal_selection_operand(*text, *length) ||
         shell_scalar_mixed_data(text, length, SHELL_SCALAR_DATA_SELECTION,
                                 storage);
}

/* These punctuation bytes are admissible only as already protected data.
 * Do not extend the raw source grammar: an unprotected expansion introducer
 * or quote delimiter must never become a literal pattern atom. */
static inline bool shell_scalar_protected_pattern_byte(unsigned char c) {
  return c && strchr("$`\\\"'{}", c);
}

static inline SHELL_NONNULL(1) bool shell_scalar_trim_pattern_impl(
    const char *text, size_t length, bool projected) {
  bool wildcard = false, nonascii = false;
  for (size_t i = 0; i < length; ++i) {
    unsigned char c = (unsigned char)text[i];
    if (c == '*' || c == '?') {
      if (length > SHELL_SCALAR_PATTERN_BYTES)
        return false;
      wildcard = true;
    } else if (c == '[') {
      if (length > SHELL_SCALAR_PATTERN_BYTES)
        return false;
      wildcard = true;
      ++i;
      if (i < length && (text[i] == '!' || text[i] == '^')) {
        ++i;
      }
      size_t first = i;
      /* As in case patterns, an initial ] and edge hyphens are literal.
       * Interior ranges and nested bracket constructs remain excluded. */
      if (i < length && text[i] == ']')
        ++i;
      while (i < length && text[i] != ']') {
        /* An ordinary opening bracket is a literal set member. Do not
         * admit the introducers of a POSIX class, collating element or
         * equivalence class (including malformed such constructs). */
        bool open = text[i] == '[' && i + 1 < length &&
                    !shell_ascii_in(":.=", text[i + 1]);
        if ((!open &&
             !shell_scalar_pattern_literal_byte((unsigned char)text[i]) &&
             !(projected &&
               shell_scalar_protected_pattern_byte((unsigned char)text[i])) &&
             text[i] != '*' && text[i] != '?' && text[i] != '~') ||
            (text[i] == '-' && i != first &&
             (i + 1 == length || text[i + 1] != ']')))
          return false;
        ++i;
      }
      if (i == first || i == length)
        return false;
    } else if (c == '(' && i && shell_ascii_in("@+!?*", text[i - 1])) {
      /* Do not admit an extended-glob introducer as a literal pattern. */
      return false;
    } else if (c >= 0x80) {
      nonascii = true;
    } else if (!shell_scalar_pattern_literal_byte(c) &&
               !(projected && shell_scalar_protected_pattern_byte(c)) &&
               !shell_scalar_interior_tilde(text, i)) {
      return false;
    }
  }
  if (nonascii)
    return (!wildcard || length <= SHELL_SCALAR_PATTERN_BYTES) &&
           shell_scalar_valid_literal_utf8(text, length);
  return !wildcard || length <= SHELL_SCALAR_PATTERN_BYTES;
}

static inline SHELL_NONNULL(1) bool shell_scalar_trim_pattern(const char *text,
                                                              size_t length) {
  if (shell_source_resource_error() != SHELL_OK ||
      !shell_source_work_charge(length))
    return false;
  return shell_scalar_trim_pattern_impl(text, length, false);
}

/* Project a bounded mixed trim pattern into the existing atom
 * grammar. Protected wildcard bytes become singleton positive sets;
 * active stars/questions and complete unquoted sets remain operators.
 * Protected members of explicit ASCII sets are normalized without
 * introducing locale-dependent ranges. The projection is a proof template
 * only. */
static inline SHELL_NONNULL(1, 2) bool shell_scalar_project_trim_byte(
    char storage[SHELL_SCALAR_OPERAND_BYTES], size_t *used, unsigned char c,
    bool protected_byte) {
  if (!c)
    return false;
  bool singleton = protected_byte && c < 128 && strchr("*?[~", c);
  if (singleton) {
    if (*used > SHELL_SCALAR_PATTERN_BYTES - 3)
      return false;
    storage[(*used)++] = '[';
    storage[(*used)++] = (char)c;
    storage[(*used)++] = ']';
    return true;
  }
  if (*used == SHELL_SCALAR_PATTERN_BYTES ||
      !(c >= 128 || shell_scalar_pattern_literal_byte(c) ||
        (protected_byte && shell_scalar_protected_pattern_byte(c)) ||
        (!protected_byte && (c == '*' || c == '?' || c == '~'))))
    return false;
  storage[(*used)++] = (char)c;
  return true;
}

/* A protected member of an active set is still a member, not a quoted
 * wildcard atom. Normalize only explicit ASCII sets. Keep range/class
 * introducers out of the proof grammar, and order punctuation so the
 * existing raw atom decoder cannot reinterpret it as syntax. */
static inline SHELL_NONNULL(1, 3, 4, 5, 6) bool shell_scalar_project_trim_set(
    const char *raw, size_t n, size_t *at,
    char storage[SHELL_SCALAR_OPERAND_BYTES], size_t *used,
    bool *protected_fragment) {
  size_t i = *at + 1u, count = 0, quote_start = 0;
  bool negate = i < n && (raw[i] == '!' || raw[i] == '^');
  if (negate)
    ++i;
  unsigned char members[SHELL_SCALAR_PATTERN_BYTES];
  bool protected_member[SHELL_SCALAR_PATTERN_BYTES];
  char quote = 0;
  bool mixed = false;
  for (; i < n; ++i) {
    unsigned char c = (unsigned char)raw[i];
    if (!quote && c == '$' && i + 1 < n && raw[i + 1] == '\'') {
      char literal[SHELL_SCALAR_OPERAND_BYTES];
      size_t after = i, decoded;
      if (!shell_scalar_ansi_operand(raw, n, &after, literal, &decoded) ||
          decoded > SHELL_SCALAR_PATTERN_BYTES - count)
        return false;
      for (size_t j = 0; j < decoded; ++j) {
        members[count] = (unsigned char)literal[j];
        protected_member[count++] = true;
      }
      mixed = true;
      i = after - 1;
      continue;
    }
    bool protected_byte = quote != 0;
    bool escaped = false;
    if (c == '\\' && quote != '\'') {
      if (i + 1 == n ||
          !(shell_scalar_operand_escape((unsigned char)raw[i + 1], quote,
                                        SHELL_SCALAR_DATA_PATTERN) ||
            (!quote && raw[i + 1] == '-')))
        return false;
      c = (unsigned char)raw[++i];
      escaped = protected_byte = mixed = true;
    } else if (quote && c == (unsigned char)quote) {
      /* Empty protection markers have context-sensitive semantics. */
      if (count == quote_start)
        return false;
      quote = 0;
      continue;
    } else if (!quote && (c == '\'' || c == '"')) {
      quote = (char)c;
      quote_start = count;
      mixed = true;
      continue;
    } else if (!quote && c == ']' && count) {
      break;
    }
    /* Raw expansion introducers inside double quotes are not protected
     * literal bytes. Escaped/ANSI-C bytes took separate paths above. */
    if (count == SHELL_SCALAR_PATTERN_BYTES ||
        (!escaped && ((quote == '"' && c == '$') || (quote && c == '`'))))
      return false;
    members[count] = c;
    protected_member[count++] = protected_byte;
  }
  if (i == n || quote || !count || !mixed)
    return false;
  bool seen[128] = {false};
  for (size_t j = 0; j < count; ++j) {
    unsigned char c = members[j];
    if (!c || c >= 128 ||
        !(shell_scalar_pattern_literal_byte(c) || strchr("*?[~", c) ||
          (protected_member[j] && shell_scalar_protected_pattern_byte(c))) ||
        (!protected_member[j] &&
         (c == '[' || (c == '-' && j && j + 1u < count))))
      return false;
    seen[c] = true;
  }
  /* A leading ] is a member. Put a hyphen at an edge; never synthesize
   * [!...] or [^...] from a positive set of literal negation bytes. */
  char set[SHELL_SCALAR_PATTERN_BYTES];
  size_t length = 0;
  if (seen[']'])
    set[length++] = ']';
  for (unsigned c = 1; c < 128; ++c)
    if (seen[c] && !strchr("]-!^[", (int)c))
      set[length++] = (char)c;
  if (!negate && !length && (seen['!'] || seen['^'])) {
    if (seen['-']) {
      set[length++] = '-';
      seen['-'] = false;
    } else if (seen['[']) {
      set[length++] = '[';
      seen['['] = false;
    } else {
      /* No positive-set spelling exists in the raw grammar. */
      return false;
    }
  }
  if (seen['!'])
    set[length++] = '!';
  if (seen['^'])
    set[length++] = '^';
  if (seen['['])
    set[length++] = '[';
  if (seen['-'])
    set[length++] = '-';
  if (length + 2u + negate > SHELL_SCALAR_PATTERN_BYTES - *used)
    return false;
  storage[(*used)++] = '[';
  if (negate)
    storage[(*used)++] = '!';
  memcpy(storage + *used, set, length);
  *used += length;
  storage[(*used)++] = ']';
  *protected_fragment = true;
  *at = i;
  return true;
}

static inline SHELL_NONNULL(1, 2, 3) bool shell_scalar_mixed_trim_pattern(
    const char **text, size_t *length,
    char storage[SHELL_SCALAR_OPERAND_BYTES]) {
  const char *raw = *text;
  size_t n = *length, used = 0;
  char quote = 0;
  bool protected_fragment = false, active = false;
  if (n > SHELL_SCALAR_OPERAND_BYTES || !shell_source_work_charge(n))
    return false;
  for (size_t i = 0; i < n; ++i) {
    unsigned char c = (unsigned char)raw[i];
    if (!quote && c == '$' && i + 1 < n && raw[i + 1] == '\'') {
      char literal[SHELL_SCALAR_OPERAND_BYTES];
      size_t after = i, decoded;
      if (!shell_scalar_ansi_operand(raw, n, &after, literal, &decoded) ||
          !shell_scalar_valid_literal_utf8(literal, decoded))
        return false;
      for (size_t j = 0; j < decoded; ++j)
        if (!shell_scalar_project_trim_byte(storage, &used,
                                            (unsigned char)literal[j], true))
          return false;
      protected_fragment = true;
      i = after - 1;
      continue;
    }
    if (c == '\\' && quote != '\'') {
      if (i + 1 == n ||
          !shell_scalar_operand_escape((unsigned char)raw[i + 1], quote,
                                       SHELL_SCALAR_DATA_PATTERN) ||
          !shell_scalar_project_trim_byte(storage, &used,
                                          (unsigned char)raw[++i], true))
        return false;
      protected_fragment = true;
      continue;
    }
    if (quote && c == (unsigned char)quote) {
      quote = 0;
      continue;
    }
    if (!quote && (c == '\'' || c == '"')) {
      quote = (char)c;
      protected_fragment = true;
      continue;
    }
    if (!quote && c == '[') {
      size_t end = i + 1;
      if (end < n && (raw[end] == '!' || raw[end] == '^'))
        ++end;
      if (end < n && raw[end] == ']')
        ++end;
      size_t room = SHELL_SCALAR_PATTERN_BYTES - used;
      size_t stop = i + (room < n - i ? room : n - i);
      const char *closing =
          end < stop ? memchr(raw + end, ']', stop - end) : NULL;
      if (closing && shell_scalar_trim_pattern(
                         raw + i, (size_t)(closing - (raw + i)) + 1)) {
        end = (size_t)(closing - raw);
        memcpy(storage + used, raw + i, end - i + 1);
        used += end - i + 1;
        i = end;
      } else if (!shell_scalar_project_trim_set(raw, n, &i, storage, &used,
                                                &protected_fragment)) {
        return false;
      }
      active = true;
      continue;
    }
    /* Do not assemble a character from bytes separated by source quoting
     * or escape syntax. Each raw literal unit must itself be valid UTF-8. */
    if (c >= 128u) {
      size_t width = shell_scalar_utf8_width(raw + i, n - i);
      if (!width || width > SHELL_SCALAR_PATTERN_BYTES - used)
        return false;
      memcpy(storage + used, raw + i, width);
      used += width;
      i += width - 1u;
      continue;
    }
    if (!quote) {
      if (c == '~' && !shell_scalar_interior_tilde(raw, i))
        return false;
      if (c == '*' || c == '?')
        active = true;
      else if (!shell_scalar_operand_unprotected(raw, i,
                                                 SHELL_SCALAR_DATA_PATTERN))
        return false;
    }
    if ((quote == '"' && c == '$') || (quote && c == '`') ||
        !shell_scalar_project_trim_byte(storage, &used, c, quote != 0))
      return false;
  }
  if (quote || !protected_fragment || !active ||
      !shell_scalar_trim_pattern_impl(storage, used, true))
    return false;
  *text = storage;
  *length = used;
  return true;
}

typedef enum {
  SHELL_SCALAR_REPLACE_FIRST,
  SHELL_SCALAR_REPLACE_ALL,
  SHELL_SCALAR_REPLACE_PREFIX,
  SHELL_SCALAR_REPLACE_SUFFIX,
} shell_scalar_replace_mode_t;

typedef struct {
  const char *pattern, *replacement;
  size_t pattern_length, replacement_length;
  shell_scalar_replace_mode_t mode;
  bool wildcard, all_stars, all_nonempty;
} shell_scalar_replacement_t;

/* A literal pattern of at most 64 bytes or a bounded wildcard pattern
 * using the trim grammar, followed by an optional literal replacement.
 * An all-star pattern matches the entire present scalar once, including
 * empty input. Stars with one question mark match the whole nonempty
 * scalar once and leave empty input unchanged.
 * The first unprotected separator ends the pattern. Quoted fragments and
 * supported escape pairs protect wildcard and slash bytes in patterns and
 * ampersands in replacement text. Reject unprojected nested expansions and
 * context-dependent escapes. An empty unanchored pattern is an identity. An
 * empty anchored pattern inserts at that edge. Callers check field cardinality
 * on emitted bytes. Output spans borrow text or the corresponding caller-owned
 * buffer. */
static inline SHELL_NONNULL(1, 3, 4, 5) bool shell_scalar_parse_replacement_impl(
    const char *text, size_t length, shell_scalar_replacement_t *out,
    char pattern_storage[SHELL_SCALAR_OPERAND_BYTES],
    char replacement_storage[SHELL_SCALAR_OPERAND_BYTES]) {
  *out = (shell_scalar_replacement_t){0};
  size_t at = 0;
  if (length) {
    if (text[0] == '/') {
      out->mode = SHELL_SCALAR_REPLACE_ALL;
      ++at;
    } else if (text[0] == '#') {
      out->mode = SHELL_SCALAR_REPLACE_PREFIX;
      ++at;
    } else if (text[0] == '%') {
      out->mode = SHELL_SCALAR_REPLACE_SUFFIX;
      ++at;
    }
  }
  size_t start = at;
  if (out->mode == SHELL_SCALAR_REPLACE_FIRST) {
    /* Bash recognizes an unprotected anchor after expanding the pattern.
     * Empty leading quotes may expose a later #/% as that anchor. Do not
     * flatten such a spelling into a first-match literal. */
    size_t first = start;
    while (first + 1 < length && (text[first] == '\'' || text[first] == '"') &&
           text[first] == text[first + 1]) {
      if (!shell_source_work_charge(2))
        return false;
      first += 2;
    }
    if (first != start && first < length &&
        (text[first] == '#' || text[first] == '%'))
      return false;
  }
  out->pattern = text + start;
  /* After the global-mode slash, an immediately following slash is
   * the first literal pattern byte, not the separator. */
  if (out->mode == SHELL_SCALAR_REPLACE_ALL && at < length && text[at] == '/')
    ++at;
  char quote = 0;
  bool protected_pattern = false;
  for (; at < length; ++at) {
    if (!quote && length - at >= 32u) {
      size_t limit = shell_source_work_probe_limit(length - at);
      size_t run = 0;
      while (run < limit) {
        char c = text[at + run];
        if (c == '\'' || c == '"' || c == '\\' || c == '/' || c == '$')
          break;
        ++run;
      }
      if (run) {
        if (!shell_source_work_charge(run))
          return false;
        at += run - 1;
        continue;
      }
    }
    if (!shell_source_work_charge(1))
      return false;
    char c = text[at];
    if (!quote && c == '$' && at + 1 < length && text[at + 1] == '\'') {
      size_t after = at, decoded;
      if (!shell_scalar_ansi_operand(text, length, &after, NULL, &decoded))
        return false;
      protected_pattern = true;
      at = after - 1;
      continue;
    }
    if (c == '\\' && quote != '\'') {
      if (at + 1 == length)
        return false;
      protected_pattern = true;
      ++at;
    } else if (quote && quote == c)
      quote = 0;
    else if (!quote && (c == '"' || c == '\'')) {
      quote = c;
      protected_pattern = true;
    } else if (!quote && c == '/')
      break;
  }
  if (quote)
    return false;
  out->pattern_length = at - start;
  if (protected_pattern) {
    if (!shell_scalar_mixed_data(&out->pattern, &out->pattern_length,
                                 SHELL_SCALAR_DATA_PATTERN, pattern_storage)) {
      /* Substitution has additional empty-quote/anchor semantics. Keep
       * those spellings outside the mixed wildcard subset. */
      if (out->pattern_length > SHELL_SCALAR_OPERAND_BYTES ||
          !shell_source_work_charge(out->pattern_length))
        return false;
      for (size_t i = start; i + 1 < at; ++i)
        if ((text[i] == '\'' || text[i] == '"') && text[i] == text[i + 1])
          return false;
      if (!shell_scalar_mixed_trim_pattern(&out->pattern, &out->pattern_length,
                                           pattern_storage))
        return false;
      out->wildcard = true;
    }
  } else {
    if (out->pattern_length > SHELL_SCALAR_PATTERN_BYTES ||
        !shell_source_work_charge(out->pattern_length))
      return false;
    bool literal = true;
    for (size_t i = start; i < at; ++i) {
      if (!shell_scalar_operand_unprotected(text + start, i - start,
                                            SHELL_SCALAR_DATA_PATTERN)) {
        literal = false;
        break;
      }
    }
    if (!literal) {
      if (!out->pattern_length ||
          (!memchr(out->pattern, '*', out->pattern_length) &&
           !memchr(out->pattern, '?', out->pattern_length) &&
           !memchr(out->pattern, '[', out->pattern_length)))
        return false;
      if (!shell_scalar_trim_pattern(out->pattern, out->pattern_length))
        return false;
      out->wildcard = true;
    }
  }
  if (out->pattern_length >
          (out->wildcard ? SHELL_SCALAR_PATTERN_BYTES : 64u) ||
      !shell_scalar_valid_literal_utf8(out->pattern, out->pattern_length))
    return false;
  if (out->wildcard) {
    bool only_wildcards = true, star = false;
    size_t questions = 0;
    for (size_t i = 0; i < out->pattern_length; ++i) {
      char c = out->pattern[i];
      if (c == '*') {
        star = true;
      } else if (c != '?' || ++questions > 1) {
        only_wildcards = false;
        break;
      }
    }
    out->all_stars = only_wildcards && star && !questions;
    out->all_nonempty = only_wildcards && star && questions == 1;
  }
  if (at < length)
    ++at;
  out->replacement = text + at;
  out->replacement_length = length - at;
  /* Explicitly protected ampersands are literal independently of the
   * patsub_replacement option. Unprotected ampersands remain unsupported. */
  if (memchr(out->replacement, '"', out->replacement_length) ||
      memchr(out->replacement, '\'', out->replacement_length) ||
      memchr(out->replacement, '\\', out->replacement_length))
    return shell_scalar_mixed_data(&out->replacement, &out->replacement_length,
                                   SHELL_SCALAR_DATA_REPLACEMENT,
                                   replacement_storage);
  for (; at < length; ++at)
    if (!shell_scalar_operand_unprotected(
            out->replacement, at - (size_t)(out->replacement - text),
            SHELL_SCALAR_DATA_REPLACEMENT))
      return false;
  return true;
}

static inline SHELL_NONNULL(1, 3, 4, 5) bool shell_scalar_parse_replacement(
    const char *text, size_t length, shell_scalar_replacement_t *out,
    char pattern_storage[SHELL_SCALAR_OPERAND_BYTES],
    char replacement_storage[SHELL_SCALAR_OPERAND_BYTES]) {
  shell_scalar_replacement_t parsed;
  if (shell_source_resource_error() != SHELL_OK ||
      !shell_source_work_charge(length) ||
      !shell_scalar_parse_replacement_impl(
          text, length, &parsed, pattern_storage, replacement_storage) ||
      shell_source_resource_error() != SHELL_OK)
    return false;
  *out = parsed;
  return true;
}

/* Scan an ordinary name's logical spelling without moving source offsets.
 * Only escaped line endings inside or immediately after the name are skipped;
 * operator and operand syntax still use their own admission rules. */
static inline SHELL_NONNULL(1, 4) size_t
    shell_scalar_transform_name_end(const char *text, size_t end, size_t start,
                                    size_t *logical_length) {
  *logical_length = 0;
  if (start >= end ||
      !(shell_ascii_alpha((unsigned char)text[start]) || text[start] == '_'))
    return start;
  size_t at = start;
  do {
    if (end - at >= 32u) {
      size_t limit = shell_source_work_probe_limit(end - at);
      if (limit > 64u)
        limit = 64u;
      size_t run = 0;
      while (run < limit && (shell_ascii_alnum((unsigned char)text[at + run]) ||
                             text[at + run] == '_'))
        ++run;
      if (run >= 2 && shell_source_work_probe_limit(run + 1u) > run) {
        if (!shell_source_work_charge(run))
          return start;
        *logical_length += run;
        at = shell_source_logical_following(text, end, at + run - 1);
        continue;
      }
    }
    if (!shell_source_work_charge(1))
      return start;
    ++*logical_length;
    at = shell_source_logical_following(text, end, at);
  } while (at < end &&
           (shell_ascii_alnum((unsigned char)text[at]) || text[at] == '_'));
  return at;
}

/* Locate the logical start of a complete braced expansion, without changing
 * its physical source span. The source scanner has already framed it. */
static inline SHELL_NONNULL(1, 3) bool shell_scalar_transform_head(
    const char *word, size_t length, size_t *start) {
  size_t brace;
  if (length < 5 || word[0] != '$' || word[length - 1] != '}' ||
      !shell_source_logical_next_is(word, length, 0, '{', &brace))
    return false;
  *start = shell_source_logical_following(word, length - 1, brace);
  return *start < length - 1 && !shell_source_work_exhausted();
}

/* test/[ need a one-argument proof, not a concrete expansion value. A
 * quoted named parameter with an admitted default/alternate, error, trim,
 * replacement operand, or bounded constant substring indices is scalar when
 * expansion succeeds even when its entry value is unknown. SAIR must
 * independently prove that error operators cannot abort. Do not admit nested
 * expansions, assignment operators, list/indirect selectors, or dynamic
 * lookup targets. This extra grammar is test-specific. */
static inline SHELL_NONNULL(1) bool shell_builtin_test_scalar_transform(
    const char *word, size_t length) {
  size_t start;
  if (!shell_scalar_transform_head(word, length, &start))
    return false;
  size_t end = length - 1, logical_length;
  size_t p = shell_scalar_transform_name_end(word, end, start, &logical_length);
  if (!logical_length || p == start || p == end)
    return false;
  bool colon = word[p] == ':';
  if (colon)
    p = shell_source_logical_following(word, end, p);
  if (p == end)
    return false;
  if (colon && word[p] != '-' && word[p] != '+' && word[p] != '=' &&
      word[p] != '?') {
    size_t index, limit;
    bool negative, bounded, negative_limit;
    return shell_scalar_constant_substring(word, end, p, &index, &negative,
                                           &bounded, &limit, &negative_limit);
  }
  char op = word[p];
  p = shell_source_logical_following(word, end, p);
  bool trim = !colon && (op == '#' || op == '%');
  if (trim && p < end && word[p] == op)
    p = shell_source_logical_following(word, end, p);
  SHELL_SOURCE_WORD_SCAN(length);
  if (shell_source_work_exhausted())
    return false;
  char storage[SHELL_SCALAR_OPERAND_BYTES], decoded[SHELL_SCALAR_OPERAND_BYTES],
      replacement_bytes[SHELL_SCALAR_OPERAND_BYTES];
  const char *operand;
  size_t bytes;
  if (!shell_scalar_logical_operand(word + p, end - p, storage, &operand,
                                    &bytes, trim || (!colon && op == '/')))
    return false;
  if (trim) {
    if (shell_scalar_mixed_data(&operand, &bytes, SHELL_SCALAR_DATA_PATTERN,
                                decoded))
      return shell_scalar_valid_literal_utf8(operand, bytes);
    return shell_scalar_trim_pattern(operand, bytes) ||
           shell_scalar_mixed_trim_pattern(&operand, &bytes, decoded);
  }
  if (!colon && op == '/') {
    shell_scalar_replacement_t replacement;
    return shell_scalar_parse_replacement(operand, bytes, &replacement, decoded,
                                          replacement_bytes);
  }
  if (op != '+' && op != '-' && op != '?')
    return false;
  return shell_scalar_selection_data(&operand, &bytes, decoded);
}

/* Exactly one decimal positional parameter and a nonmutating literal
 * selection. This is enabled only by the positional value composer;
 * ordinary named-variable consumers must not change their grammar. */
static inline SHELL_NONNULL(1) bool shell_builtin_positional_transform(
    const char *word, size_t length) {
  size_t start;
  if (!shell_scalar_transform_head(word, length, &start))
    return false;
  size_t end = length - 1u, at = start;
  while (at < end && shell_ascii_digit((unsigned char)word[at])) {
    if (!shell_source_work_charge(1))
      return false;
    ++at;
  }
  if (at == start || at == end)
    return false;
  bool colon = word[at] == ':';
  if (colon)
    ++at;
  if (at == end)
    return false;
  if (colon && !strchr("-+=?", word[at])) {
    size_t index, limit;
    bool negative, bounded, negative_limit;
    return shell_scalar_constant_substring(word, end, at, &index, &negative,
                                           &bounded, &limit, &negative_limit);
  }
  if (!colon && (word[at] == '#' || word[at] == '%')) {
    char op = word[at++];
    if (at < end && word[at] == op)
      ++at;
    return shell_scalar_trim_pattern(word + at, end - at);
  }
  if (word[at] != '-' && word[at] != '+')
    return false;
  return shell_scalar_literal_selection_operand(word + at + 1u, end - at - 1u);
}

typedef struct {
  shell_source_byte_visitor_t literal;
  void *context;
} shell_builtin_word_sink_t;

/* ANSI-C decoding can discover exhaustion between decoded bytes. Forward
 * only the inspected prefix, just as the ordinary word visitor does. */
static inline SHELL_NONNULL(2) bool shell_builtin_word_ansi_byte(
    unsigned char byte, void *context) {
  shell_builtin_word_sink_t *sink = context;
  return shell_source_resource_error() == SHELL_OK &&
         sink->literal(byte, sink->context);
}

enum {
  SHELL_WORD_VISIT_UNQUOTED_DYNAMIC = 1u,
  SHELL_WORD_VISIT_TEST_TRANSFORMS = 2u,
  SHELL_WORD_VISIT_REJECT_EMPTY_PROCESS = 4u,
  /* Assignment RHS only: no field splitting or pathname expansion. */
  SHELL_WORD_VISIT_ASSIGNMENT_TRANSFORMS = 8u,
  SHELL_WORD_VISIT_POSITIONAL_TRANSFORMS = 16u,
  SHELL_WORD_VISIT_POSITIONAL_VECTOR = 32u,
};

static inline SHELL_NONNULL(1, 3, 4) bool shell_builtin_visit_word_mode(
    const char *word, size_t length, shell_source_byte_visitor_t literal,
    shell_builtin_word_dynamic_fn dynamic, void *context, unsigned mode,
    shell_builtin_word_process_fn process) {
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  char quote = 0;
  bool start = true;
  shell_source_brace_scan_t braces = {0};
  shell_source_glob_scan_t glob = {0};
  for (size_t position = 0; position < length;) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_resource_error() != SHELL_OK)
      return false;
    unsigned char byte = (unsigned char)word[position];
    size_t empty_after;
    if (!quote && (byte == '<' || byte == '>')) {
      if (shell_source_probe_empty_process_fragment(word, length, position,
                                                    &empty_after)) {
        if (mode & SHELL_WORD_VISIT_REJECT_EMPTY_PROCESS)
          return false;
        position = empty_after;
        start = false;
        continue;
      }
      if (shell_source_resource_error() != SHELL_OK)
        return false;
    }
    if (byte == '\\' && quote != '\'' && position + 1 < length) {
      unsigned char next = (unsigned char)word[position + 1];
      if (!quote || next == '$' || next == '`' || next == '"' || next == '\\' ||
          next == '\n') {
        position += 2;
        if (next != '\n') {
          shell_source_brace_scan_literal(&braces);
          shell_source_glob_scan_step(&glob, next, true);
          if (!literal(next, context))
            return false;
          start = false;
        }
        continue;
      }
    }
    if (!quote && byte == '$') {
      if (shell_source_logical_next_is_cancellable(word, length, position, '\'',
                                                   NULL)) {
        shell_source_brace_scan_literal(&braces);
        shell_builtin_word_sink_t sink = {literal, context};
        if (!shell_source_decode_ansi_c_word(
                word, length, &position, shell_builtin_word_ansi_byte, &sink))
          return false;
        start = false;
        continue;
      }
      if (shell_source_resource_error() != SHELL_OK)
        return false;
    }
    if (!quote && (byte == '\'' || byte == '"')) {
      shell_source_brace_scan_literal(&braces);
      quote = (char)byte;
      start = false;
      position++;
      continue;
    }
    if (quote && byte == (unsigned char)quote) {
      quote = 0;
      position++;
      continue;
    }
    if (quote != '\'' &&
        (byte == '`' || shell_source_dollar_has_dynamic_syntax(
                            word, length, position, quote == '"'))) {
      if (quote != '"' && !(mode & SHELL_WORD_VISIT_UNQUOTED_DYNAMIC))
        return false;
      size_t after = 0, open = 0;
      if (byte == '`') {
        if (!shell_source_skip_complete_backtick(word, length, position,
                                                 &after))
          return false;
      } else if (shell_source_dollar_arithmetic_open(word, length, position,
                                                     &open)) {
        if (!shell_source_skip_arithmetic_expansion(word, length, position,
                                                    &after))
          return false;
      } else if (shell_source_dollar_parentheses_open(word, length, position,
                                                      &open)) {
        if (!shell_source_find_balanced_parentheses(word, length, open, &after))
          return false;
      } else {
        if (!shell_source_skip_variable_expansion(word, length, position,
                                                  &after))
          return false;
        bool scalar = shell_builtin_parameter_is_scalar(word + position,
                                                        after - position);
        if (!scalar &&
            (((mode & SHELL_WORD_VISIT_TEST_TRANSFORMS) && quote == '"') ||
             (mode & SHELL_WORD_VISIT_ASSIGNMENT_TRANSFORMS)))
          scalar = shell_builtin_test_scalar_transform(word + position,
                                                       after - position);
        if (!scalar && (mode & SHELL_WORD_VISIT_POSITIONAL_TRANSFORMS) &&
            quote == '"')
          scalar = shell_builtin_positional_transform(word + position,
                                                      after - position);
        if (!scalar && (mode & SHELL_WORD_VISIT_POSITIONAL_VECTOR) &&
            (quote == '"' || ((mode & SHELL_WORD_VISIT_ASSIGNMENT_TRANSFORMS) &&
                              (mode & SHELL_WORD_VISIT_UNQUOTED_DYNAMIC)))) {
          size_t span = after - position;
          scalar = (span == 2u && !memcmp(word + position, "$@", 2u)) ||
                   (span == 4u && !memcmp(word + position, "${@}", 4u));
        }
        if (!scalar)
          return false;
      }
      if (shell_source_resource_error() != SHELL_OK)
        return false;
      dynamic(word + position, after - position, quote == '"', context);
      position = after;
      start = false;
      continue;
    }
    if (!quote) {
      size_t open, after;
      if ((byte == '<' || byte == '>') &&
          shell_source_process_substitution_open(word, length, position,
                                                 &open)) {
        if (!process ||
            !shell_source_find_balanced_parentheses(word, length, open, &after))
          return false;
        if (shell_source_resource_error() != SHELL_OK)
          return false;
        process(context);
        shell_source_brace_scan_literal(&braces);
        shell_source_glob_scan_step(&glob, '/', true);
        position = after;
        start = false;
        continue;
      }
      if (((byte == '?' || byte == '*' || byte == '+' || byte == '@' ||
            byte == '!') &&
           shell_source_logical_next_is(word, length, position, '(', NULL)) ||
          byte == '*' || byte == '?' || (byte == '~' && start) ||
          shell_source_glob_scan_step(&glob, byte, false) ||
          shell_source_brace_scan_step(&braces, byte, start))
        return false;
    } else
      shell_source_glob_scan_step(&glob, byte, true);
    if (shell_source_resource_error() != SHELL_OK)
      return false;
    if (!literal(byte, context))
      return false;
    start = false;
    position++;
  }
  return quote == 0 && shell_source_resource_error() == SHELL_OK;
}

static inline SHELL_NONNULL(1, 3, 4) bool shell_builtin_visit_word_impl(
    const char *word, size_t length, shell_source_byte_visitor_t literal,
    shell_builtin_word_dynamic_fn dynamic, void *context, bool allow_unquoted,
    shell_builtin_word_process_fn process) {
  return shell_builtin_visit_word_mode(
      word, length, literal, dynamic, context,
      allow_unquoted ? SHELL_WORD_VISIT_UNQUOTED_DYNAMIC : 0u, process);
}

static inline SHELL_NONNULL(1, 3, 4) bool shell_builtin_visit_test_word(
    const char *word, size_t length, shell_source_byte_visitor_t literal,
    shell_builtin_word_dynamic_fn dynamic, void *context) {
  return shell_builtin_visit_word_mode(word, length, literal, dynamic, context,
                                       SHELL_WORD_VISIT_TEST_TRANSFORMS, NULL);
}

static inline SHELL_NONNULL(1, 3, 4) bool shell_builtin_visit_single_word(
    const char *word, size_t length, shell_source_byte_visitor_t literal,
    shell_builtin_word_dynamic_fn dynamic, void *context) {
  return shell_builtin_visit_word_impl(word, length, literal, dynamic, context,
                                       false, NULL);
}

/* Origins must not treat a process substitution as literal data, even
 * when another evaluator elides an empty body for its restricted grammar. */
static inline SHELL_NONNULL(1, 3, 4) bool shell_builtin_visit_origin_word(
    const char *word, size_t length, shell_source_byte_visitor_t literal,
    shell_builtin_word_dynamic_fn dynamic, void *context) {
  return shell_builtin_visit_word_mode(word, length, literal, dynamic, context,
                                       SHELL_WORD_VISIT_REJECT_EMPTY_PROCESS,
                                       NULL);
}

#endif
