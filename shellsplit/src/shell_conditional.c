#include "shell_bash_options_internal.h"
#include "shell_bits_internal.h"
#include "shell_builtin_internal.h"
#include "shell_builtin_word_internal.h"
#include "shell_case_pattern_internal.h"
#include "shell_conditional_internal.h"
#include "shell_scalar_pattern_internal.h"
#include "shell_source_internal.h"
#include "shell_test_internal.h"
#include "shell_token_regions_internal.h"
#include "shell_word_decode_internal.h"
#include "shell_word_internal.h"
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

#define FILE_ORDINAL(kind, name, ordinal, spelling, alias)                     \
  _Static_assert(SHELL_CONDITIONAL_FILE_##kind ==                              \
                     SHELL_CONDITIONAL_FILE_EXISTS + ordinal,                  \
                 "conditional filesystem predicate ordinal");
SHELL_FILE_PREDICATES(FILE_ORDINAL)
#undef FILE_ORDINAL

#define COMPARISON_ORDINAL(kind, name, ordinal, spelling)                      \
  _Static_assert(SHELL_CONDITIONAL_FILE_##kind ==                              \
                     SHELL_CONDITIONAL_FILE_NEWER + ordinal,                   \
                 "binary filesystem predicate ordinal");
SHELL_FILE_COMPARISONS(COMPARISON_ORDINAL)
#undef COMPARISON_ORDINAL

#define NUMERIC_ORDINAL(kind, spelling)                                        \
  _Static_assert(SHELL_CONDITIONAL_NUMERIC_##kind ==                           \
                     SHELL_CONDITIONAL_NUMERIC_EQUAL + SHELL_NUMERIC_##kind -  \
                         SHELL_NUMERIC_EQUAL,                                  \
                 "conditional numeric comparison mapping");
SHELL_NUMERIC_COMPARISONS(NUMERIC_ORDINAL)
#undef NUMERIC_ORDINAL

/* Newlines/comments are grammar trivia before a primary, after lexical !,
 * and after an explicit unary or binary predicate. An operator needs its
 * operand immediately; a bare operand needs the following token without a
 * newline. Blanks and escaped line continuations are removed in every position.
 */
static SHELL_NONNULL(1) size_t
    trivia(const char *s, size_t n, size_t p, bool lines) {
  for (;;) {
    p = shell_source_skip_escaped_line_endings(s, n, p);
    if (p == n || shell_source_work_exhausted())
      return n;
    if (shell_source_blank((unsigned char)s[p]) || (lines && s[p] == '\n')) {
      SHELL_SOURCE_WORD_SCAN(1);
      if (shell_source_work_exhausted())
        return n;
      ++p;
      continue;
    }
    if (lines && s[p] == '#') {
      if (!shell_source_scan_line_end(s, n, p, &p))
        return n;
      continue;
    }
    return p;
  }
}

static SHELL_NONNULL(1, 5) bool plain(const char *s, size_t n, size_t p,
                                      size_t end, const char *text) {
  size_t after;
  return shell_source_match_plain_word(s, n, p, text, strlen(text), &after) &&
         after == end;
}

typedef enum {
  CONDITIONAL_TOKEN_NONE,
  CONDITIONAL_TOKEN_COMPLETE,
  CONDITIONAL_TOKEN_PREFIX,
} conditional_token_t;

/* Match an expected unquoted grammar token at p <= n in immutable s[0..n).
 * after is written only for COMPLETE. Continuations are removed logically;
 * a final backslash may still acquire LF. PREFIX requires received EOF before
 * the expected spelling or its boundary is committed. Blanks, quotes and
 * other mismatching bytes cannot be repaired by appending. The caller owns
 * grammar eligibility and whether this source boundary permits appending. */
static SHELL_NONNULL(1, 4, 5) conditional_token_t
    token_at(const char *s, size_t n, size_t p, const char *expected,
             size_t *after) {
  const bool closer = *expected == ']';
  for (; *expected; ++expected) {
    size_t next = shell_source_skip_escaped_line_endings(s, n, p);
    if (shell_source_work_exhausted())
      return CONDITIONAL_TOKEN_NONE;
    SHELL_SOURCE_WORD_SCAN(next - p + 1);
    if (shell_source_work_exhausted())
      return CONDITIONAL_TOKEN_NONE;
    p = next;
    if (p == n || (p + 1 == n && s[p] == '\\'))
      return CONDITIONAL_TOKEN_PREFIX;
    if (s[p++] != *expected)
      return CONDITIONAL_TOKEN_NONE;
  }
  size_t next = shell_source_skip_escaped_line_endings(s, n, p);
  if (shell_source_work_exhausted())
    return CONDITIONAL_TOKEN_NONE;
  SHELL_SOURCE_WORD_SCAN(next - p + 1);
  if (shell_source_work_exhausted())
    return CONDITIONAL_TOKEN_NONE;
  if (next + 1 == n && s[next] == '\\')
    return CONDITIONAL_TOKEN_PREFIX;
  /* A conditional closer is a reserved word, not punctuation. Adjacent
   * process substitutions continue its word, just as for other keywords. */
  if ((closer && shell_source_process_substitution_open(s, n, next, NULL)) ||
      shell_source_work_exhausted())
    return CONDITIONAL_TOKEN_NONE;
  if (next == n || shell_source_space((unsigned char)s[next]) ||
      shell_ascii_in(";|&()<>", s[next])) {
    *after = p;
    return CONDITIONAL_TOKEN_COMPLETE;
  }
  return CONDITIONAL_TOKEN_NONE;
}

/* In an operand position, a closer followed by a pending process opener
 * is not yet a committed reserved word. After an existing operand the same
 * punctuation can instead be an unfinished redirect on a closed command. */
static SHELL_NONNULL(1, 4) bool operand_closer(const char *s, size_t n,
                                               size_t p, size_t *after) {
  if (token_at(s, n, p, "]]", after) != CONDITIONAL_TOKEN_COMPLETE)
    return false;
  size_t next = shell_source_skip_escaped_line_endings(s, n, *after);
  /* At received EOF an operand-position `]]` may still acquire a word
   * suffix. A complete-source caller (including a closed child) rejects
   * the resulting unfinished expression; only a committed boundary proves
   * the missing operand irreparable. */
  return next < n && !shell_source_pending_process_opener(s, n, next);
}

#define BINARY_OPERATOR(spelling, kind)                                        \
  {spelling, sizeof(spelling) - 1, SHELL_CONDITIONAL_##kind}
static const struct {
  const char *spelling;
  size_t length;
  shell_conditional_predicate_t predicate;
} binary_operators[] = {BINARY_OPERATOR("=", STRING_EQUAL),
                        BINARY_OPERATOR("==", STRING_EQUAL),
                        BINARY_OPERATOR("!=", STRING_NOT_EQUAL),
#define FILE_BINARY(kind, name, ordinal, spelling)                             \
  BINARY_OPERATOR(spelling, FILE_##kind),
                        SHELL_FILE_COMPARISONS(FILE_BINARY)
#undef FILE_BINARY
#define NUMERIC_BINARY(kind, spelling)                                         \
  BINARY_OPERATOR(spelling, NUMERIC_##kind),
                            SHELL_NUMERIC_COMPARISONS(NUMERIC_BINARY)
#undef NUMERIC_BINARY
                                BINARY_OPERATOR("<", STRING_LESS),
                        BINARY_OPERATOR(">", STRING_GREATER)};
#undef BINARY_OPERATOR

/* This error boundary follows a primary with no legal supported operator here.
 * Recognize complete supported words with the same lexical rules as admission;
 * quoted words and concatenated substitutions are not lexical operators. Wider
 * grammar remains unsupported without a Bash-validity judgment. */
static SHELL_NONNULL(1) bool misplaced_supported_operator(const char *s,
                                                          size_t n, size_t p) {
  if (s[p] == '(' || ((s[p] == '<' || s[p] == '>') &&
                      !shell_source_process_substitution_open(s, n, p, NULL)))
    return true;
  size_t end;
  if (!shell_source_skip_pattern_context_word(s, n, p, &end))
    return false;
  for (unsigned op = 0;
       op < sizeof(binary_operators) / sizeof(binary_operators[0]); ++op)
    if (plain(s, n, p, end, binary_operators[op].spelling))
      return true;
#define FILE_OPERATOR(kind, name, ordinal, spelling, alias)                    \
  if (plain(s, n, p, end, spelling) ||                                         \
      (spelling[1] != alias[1] && plain(s, n, p, end, alias)))                 \
    return true;
  SHELL_FILE_PREDICATES(FILE_OPERATOR)
#undef FILE_OPERATOR
  return plain(s, n, p, end, "-n") || plain(s, n, p, end, "-z") ||
         plain(s, n, p, end, "-v") || plain(s, n, p, end, "-t") ||
         plain(s, n, p, end, "-o") || plain(s, n, p, end, "-R") ||
         plain(s, n, p, end, "!");
}

#include "shell_conditional_operand_impl.h"

static SHELL_NONNULL(1, 5) bool comparison_rhs(
    const char *s, size_t n, size_t p, size_t end,
    shell_conditional_predicate_t *predicate);

typedef struct {
  size_t prefix, suffix, end;
  uint16_t digit_mask;
  bool anchored_start, anchored_end, digit_range;
} conditional_decimal_recipe_t;

/* The scanner and matcher share the frame so a capture cannot use regex
 * syntax different from what the shell lexer retained. The recipe is bounded;
 * only the surrounding grammar decides whether its ending is a word boundary.
 */
static SHELL_NONNULL(1, 4) bool conditional_decimal_capture_recipe(
    const char *s, size_t n, size_t start, conditional_decimal_recipe_t *out) {
  static const char range[] = "([0-9]+)";
  size_t at = start;
  bool anchored_start = at < n && s[at] == '^';
  at += anchored_start;
  while (at < n && at - start < 64u &&
         (shell_ascii_alnum((unsigned char)s[at]) || s[at] == '_'))
    ++at;
  size_t prefix = at;
  bool digit_range =
      n - at >= sizeof range - 1u && !memcmp(s + at, range, sizeof range - 1u);
  uint16_t digit_mask = 0;
  if (digit_range) {
    digit_mask = UINT16_C(0x03ff);
    at += sizeof range - 1u;
  } else {
    if (n - at < 6u || s[at] != '(' || s[at + 1u] != '[')
      return false;
    at += 2u;
    while (at < n && at - start < 64u &&
           shell_ascii_digit((unsigned char)s[at])) {
      digit_mask |= (uint16_t)(UINT16_C(1) << (s[at] - '0'));
      ++at;
    }
    if (!digit_mask || n - at < 3u || memcmp(s + at, "]+)", 3u))
      return false;
    at += 3u;
  }
  size_t suffix = at;
  while (at < n && at - start < 64u &&
         (shell_ascii_alnum((unsigned char)s[at]) || s[at] == '_'))
    ++at;
  bool anchored_end = at < n && s[at] == '$';
  at += anchored_end;
  SHELL_SOURCE_WORD_SCAN(at - start);
  if (at - start > 64u || shell_source_work_exhausted())
    return false;
  *out = (conditional_decimal_recipe_t){
      prefix,         suffix,       at,         digit_mask,
      anchored_start, anchored_end, digit_range};
  return true;
}

/* One physical span survives removal of a single quote pair. Keep the
 * source offset rather than copying the subject or sampling locale. */
static SHELL_NONNULL(1, 3, 4) bool conditional_decimal_subject_span(
    const char *text, size_t length, size_t *first, size_t *after) {
  if (!length || length > UINT8_MAX)
    return false;
  size_t from = shell_conditional_decimal_subject_quote_width(text, length);
  size_t to = length - from;
  char quote = from ? text[0] : 0;
  SHELL_SOURCE_WORD_SCAN(to - from);
  if (shell_source_work_exhausted())
    return false;
  for (size_t j = from; j < to; ++j) {
    unsigned char c = (unsigned char)text[j];
    if (quote) {
      if (c < 32u || c > 126u || c == (unsigned char)quote ||
          (quote == '"' && (c == '$' || c == 0x60u || c == '\\')))
        return false;
    } else if (!shell_ascii_alnum(c) && c != '_') {
      return false;
    }
  }
  *first = from;
  *after = to;
  return true;
}

static bool conditional_decimal_member(uint16_t digits, unsigned char c) {
  return shell_ascii_digit(c) && (digits & (UINT16_C(1) << (c - '0')));
}

static SHELL_NONNULL(1, 2) bool conditional_decimal_affixes(
    const char *pattern, const conditional_decimal_recipe_t *r) {
  size_t pre = r->prefix - r->anchored_start;
  size_t post = r->end - r->suffix - r->anchored_end;
  return !(pre && conditional_decimal_member(
                      r->digit_mask, (unsigned char)pattern[r->prefix - 1u])) &&
         !(post && conditional_decimal_member(
                       r->digit_mask, (unsigned char)pattern[r->suffix]));
}

/* Bash switches word framing on the RHS of =~: the bounded parentheses
 * surround a decimal run and do not end the shell word. */
static SHELL_NONNULL(1, 4, 5) bool conditional_decimal_capture_word(
    const char *s, size_t n, size_t start, size_t *end, bool *portable) {
  conditional_decimal_recipe_t recipe;
  if (!conditional_decimal_capture_recipe(s + start, n - start, 0, &recipe) ||
      recipe.end == n - start ||
      !shell_source_space((unsigned char)s[start + recipe.end]))
    return false;
  *end = start + recipe.end;
  *portable = conditional_decimal_affixes(s + start, &recipe);
  /* Framing a bounded range is safe even if its locale-specific truth
   * isn't known yet. The matcher still refuses without a C/POSIX proof. */
  return true;
}

static SHELL_NONNULL(1, 3, 6) shell_decimal_capture_result_t
    decimal_match(const char *pattern, size_t pattern_length, const char *text,
                  size_t text_length, bool c_locale,
                  shell_decimal_capture_t *capture, bool effects) {
  conditional_decimal_recipe_t r;
  if (!conditional_decimal_capture_recipe(pattern, pattern_length, 0, &r) ||
      r.end != pattern_length || (!c_locale && r.digit_range))
    return SHELL_DECIMAL_CAPTURE_UNCOVERED;
  size_t pre = r.prefix - r.anchored_start;
  size_t post = r.end - r.suffix - r.anchored_end;
  /* Aggregate analyses retain their narrower admission contract. */
  bool overlap = !conditional_decimal_affixes(pattern, &r);
  if (overlap && !effects)
    return SHELL_DECIMAL_CAPTURE_UNCOVERED;
  SHELL_SOURCE_WORD_SCAN(text_length);
  if (shell_source_work_exhausted())
    return SHELL_DECIMAL_CAPTURE_UNCOVERED;
  if (!c_locale)
    for (size_t i = 0; i < text_length; ++i)
      if ((unsigned char)text[i] >= 128u)
        return SHELL_DECIMAL_CAPTURE_UNCOVERED;
  for (size_t cursor = 0; cursor < text_length;) {
    if (!conditional_decimal_member(r.digit_mask,
                                    (unsigned char)text[cursor])) {
      ++cursor;
      continue;
    }
    size_t start = cursor++;
    while (
        cursor < text_length &&
        conditional_decimal_member(r.digit_mask, (unsigned char)text[cursor]))
      ++cursor;
    /* A fixed prefix fixes the group start; a fixed suffix fixes its
     * end. In this maximal run find the earliest feasible start and
     * the latest feasible end. If they cross, no shorter choice can
     * help. Each run is scanned at most twice more; affixes are bounded. */
    if (overlap) {
      size_t left = start, right = cursor;
      while (left < cursor &&
             (left < pre || (r.anchored_start && left != pre) ||
              memcmp(text + left - pre, pattern + r.anchored_start, pre)))
        ++left;
      while (right > left && (text_length - right < post ||
                              (r.anchored_end && text_length - right != post) ||
                              memcmp(text + right, pattern + r.suffix, post)))
        --right;
      if (right <= left)
        continue;
      *capture =
          (shell_decimal_capture_t){left - pre, right + post, left, right};
      return SHELL_DECIMAL_CAPTURE_MATCH;
    }
    if (start < pre || text_length - cursor < post ||
        (r.anchored_start && start != pre) ||
        (r.anchored_end && text_length - cursor != post) ||
        memcmp(text + start - pre, pattern + r.anchored_start, pre) ||
        memcmp(text + cursor, pattern + r.suffix, post))
      continue;
    *capture =
        (shell_decimal_capture_t){start - pre, cursor + post, start, cursor};
    return SHELL_DECIMAL_CAPTURE_MATCH;
  }
  return SHELL_DECIMAL_CAPTURE_MISS;
}

shell_decimal_capture_result_t
shell_conditional_decimal_capture(const char *pattern, size_t n, const char *s,
                                  size_t size, bool c_locale,
                                  shell_decimal_capture_t *capture) {
  return decimal_match(pattern, n, s, size, c_locale, capture, false);
}
shell_decimal_capture_result_t
shell_conditional_effect_capture(const char *pattern, size_t n, const char *s,
                                 size_t size, bool c_locale, bool literal,
                                 shell_decimal_capture_t *capture) {
  size_t first = 0, after = size;
  if (literal && !conditional_decimal_subject_span(s, size, &first, &after))
    return SHELL_DECIMAL_CAPTURE_UNCOVERED;
  shell_decimal_capture_result_t result = decimal_match(
      pattern, n, s + first, after - first, c_locale, capture, true);
  if (result == SHELL_DECIMAL_CAPTURE_MATCH) {
    capture->whole_start += first;
    capture->whole_end += first;
    capture->group_start += first;
    capture->group_end += first;
  }
  return result;
}
shell_decimal_capture_result_t shell_conditional_source_decimal_capture(
    const char *pattern, size_t pattern_length, const char *subject,
    size_t subject_length, bool c_locale, shell_decimal_capture_t *capture) {
  size_t first, after;
  if (!conditional_decimal_subject_span(subject, subject_length, &first,
                                        &after))
    return SHELL_DECIMAL_CAPTURE_UNCOVERED;
  shell_decimal_capture_t exact;
  shell_decimal_capture_result_t result = shell_conditional_decimal_capture(
      pattern, pattern_length, subject + first, after - first, c_locale,
      &exact);
  if (result == SHELL_DECIMAL_CAPTURE_MATCH)
    *capture = (shell_decimal_capture_t){
        exact.whole_start + first, exact.whole_end + first,
        exact.group_start + first, exact.group_end + first};
  return result;
}

/* Capture even an unfinished operand so draft collection can retain its
 * received executable children. Successful framing refines its exact span. */
static SHELL_NONNULL(1, 5, 6) bool operand(const char *s, size_t n, size_t p,
                                           unsigned index,
                                           shell_conditional_primary_t *r,
                                           size_t *end) {
  r->operand_count = (uint8_t)(index + 1);
  r->operands[index] = p;
  r->operand_lengths[index] = n - p;
  if (!shell_source_skip_pattern_context_word(s, n, p, end))
    return false;
  /* A pending process opener can begin or continue the received operand. */
  if (shell_source_pending_process_opener(s, n, *end))
    return false;
  if (*end == p) {
    /* No operand began at this punctuation. Do not retain the rest of
     * the source as an unfinished word. */
    r->operand_count = (uint8_t)index;
    r->operands[index] = r->operand_lengths[index] = 0;
    r->frame = SHELL_CONDITIONAL_INVALID;
    return false;
  }
  r->operand_lengths[index] = *end - p;
  /* An adjacent descriptor is a redirection token, not a string operand
   * followed by a comparison. The word scanner alone cannot distinguish
   * these roles. A process substitution was consumed with the word above;
   * a received-final possible process opener remains appendable. */
  if (*end < n && (s[*end] == '<' || s[*end] == '>')) {
    shell_lex_redirect_t redirect;
    if (shell_source_redirect_at(s, p, n, &redirect) &&
        redirect.operator_start == *end &&
        (redirect.numeric || redirect.named)) {
      r->frame = SHELL_CONDITIONAL_INVALID;
      return false;
    }
  }
  return true;
}

static SHELL_NONNULL(1) bool condition_delimiter(const char *s, size_t n,
                                                 size_t p) {
  size_t after;
  return (p < n && s[p] == ')') ||
         token_at(s, n, p, "]]", &after) == CONDITIONAL_TOKEN_COMPLETE ||
         shell_source_match_logical_punctuation(s, n, p, "&&", NULL) ||
         shell_source_match_logical_punctuation(s, n, p, "||", NULL);
}

/* A received Boolean token can still acquire its second byte, including
 * across an unfinished escaped line ending. Committed mismatches are not
 * prefixes. This is shared by primary and grouped-expression boundaries. */
static SHELL_NONNULL(1) bool condition_join_prefix(const char *s, size_t n,
                                                   size_t p) {
  size_t after;
  return token_at(s, n, p, "&&", &after) == CONDITIONAL_TOKEN_PREFIX ||
         token_at(s, n, p, "||", &after) == CONDITIONAL_TOKEN_PREFIX;
}

static SHELL_NONNULL(1, 5) shell_conditional_primary_t
    parse_primary(const char *s, size_t n, size_t p, bool inside_group,
                  size_t *classified_end, bool effects) {
  shell_conditional_primary_t r = {0};
  r.content = p;
  r.end = r.after = n;
  r.frame = SHELL_CONDITIONAL_INCOMPLETE;
  p = trivia(s, n, p, true);
  *classified_end = p;
  size_t end = p, after;
  while (p < n) {
    if (operand_closer(s, n, p, &after)) {
      r.frame = SHELL_CONDITIONAL_INVALID;
      r.end = p;
      r.after = after;
      return r;
    }
    if (s[p] == '(') {
      r.frame = SHELL_CONDITIONAL_UNSUPPORTED;
      return r;
    }
    if (!operand(s, n, p, 0, &r, &end))
      return r;
    if (!plain(s, n, p, end, "!"))
      break;
    r.operand_count = 0;
    r.operands[0] = r.operand_lengths[0] = 0;
    r.negated = !r.negated;
    p = trivia(s, n, end, true);
    *classified_end = p;
  }
  if (p == n)
    return r;
  /* Only a dash or a removable leading continuation can begin an
   * unquoted unary operator. */
  bool unary_candidate = s[p] == '-' || s[p] == '\\';
  bool variable = unary_candidate && plain(s, n, p, end, "-v");
  bool nameref = unary_candidate && plain(s, n, p, end, "-R");
  bool terminal = unary_candidate && plain(s, n, p, end, "-t");
  bool option = unary_candidate && plain(s, n, p, end, "-o");
#define FILE_WORD(kind, name, ordinal, spelling, alias)                        \
  bool file_##name =                                                           \
      unary_candidate &&                                                       \
      (plain(s, n, p, end, spelling) ||                                        \
       (spelling[1] != alias[1] && plain(s, n, p, end, alias)));
  SHELL_FILE_PREDICATES(FILE_WORD)
#undef FILE_WORD
#define FILE_UNARY(kind, name, ordinal, spelling, alias) || file_##name
  bool unary = nameref || option || variable ||
               terminal SHELL_FILE_PREDICATES(FILE_UNARY) ||
               (unary_candidate &&
                (plain(s, n, p, end, "-n") || plain(s, n, p, end, "-z")));
#undef FILE_UNARY
  r.predicate = SHELL_CONDITIONAL_STRING_NONEMPTY;
  if (unary) {
    if (variable) {
      r.predicate = SHELL_CONDITIONAL_VARIABLE_SET;
    } else if (nameref) {
      r.predicate = SHELL_CONDITIONAL_VARIABLE_NAMEREF;
    } else if (terminal) {
      r.predicate = SHELL_CONDITIONAL_TERMINAL;
    } else if (option) {
      r.predicate = SHELL_CONDITIONAL_OPTION_SET;
    }
#define FILE_KIND(kind, name, ordinal, spelling, alias)                        \
  else if (file_##name) {                                                      \
    r.predicate = SHELL_CONDITIONAL_FILE_##kind;                               \
  }
    SHELL_FILE_PREDICATES(FILE_KIND)
#undef FILE_KIND
    else if (plain(s, n, p, end, "-z")) {
      r.predicate = SHELL_CONDITIONAL_STRING_EMPTY;
    }
    r.operand_count = 0;
    r.operands[0] = r.operand_lengths[0] = 0;
    p = trivia(s, n, end, false);
    *classified_end = p;
    if (p == n)
      return r;
    if (s[p] == '\n' || s[p] == '#' || operand_closer(s, n, p, &after)) {
      r.frame = SHELL_CONDITIONAL_INVALID;
      return r;
    }
    if (!operand(s, n, p, 0, &r, &end))
      return r;
    if (shell_conditional_name_query(r.predicate)) {
      shell_word_name_kind_t kind = shell_word_static_name_kind(s + p, end - p);
      if (variable && kind == SHELL_WORD_NAME_POSITIONAL)
        r.predicate = SHELL_CONDITIONAL_POSITIONAL_SET;
      else if (kind != SHELL_WORD_NAME_SCALAR)
        r.unsupported = true;
    }
  }
  p = trivia(s, n, end, unary);
  *classified_end = p;
  if (p == n)
    return r;
  conditional_token_t closer = token_at(s, n, p, "]]", &after);
  if (closer == CONDITIONAL_TOKEN_PREFIX) {
    /* A matched EOF prefix contains only grammar spelling and removed or
     * pending continuations, even when it cannot close this group. */
    *classified_end = n;
    /* Once `]` is received, appending cannot insert a required `)` before it.
     * A lone continuation prefix can still acquire that group closer. */
    if (inside_group && s[p] == ']')
      r.frame = SHELL_CONDITIONAL_INVALID;
    return r;
  }
  if (condition_join_prefix(s, n, p)) {
    *classified_end = n;
    return r;
  }
  if (!unary && s[p] != '\n' && s[p] != '#' && !condition_delimiter(s, n, p)) {
    /* Regex remains semantically unsupported. Its ordinary operand boundaries
     * retain the conditional's lexical identity, but complex regex word
     * framing is not inferred from ordinary word punctuation. */
    static const char *const unmodeled[] = {"=~"};
    const unsigned supported_count =
        sizeof(binary_operators) / sizeof(binary_operators[0]);
    for (unsigned op = 0;
         op < supported_count + sizeof(unmodeled) / sizeof(unmodeled[0]);
         ++op) {
      bool unmodeled_operator = op >= supported_count;
      const char *spelling = unmodeled_operator
                                 ? unmodeled[op - supported_count]
                                 : binary_operators[op].spelling;
      size_t operator_length =
          unmodeled_operator ? 2 : binary_operators[op].length;
      size_t operator_end;
      /* < and > are punctuation, unlike the word-form binary predicates.
       * Their right operand need not be separated by whitespace. Do not
       * split a multi-byte redirection or process-substitution opener. */
      bool angle = *spelling == '<' || *spelling == '>';
      conditional_token_t operator_token;
      if (angle && s[p] == *spelling) {
        operator_end = p + 1;
        size_t next =
            shell_source_skip_escaped_line_endings(s, n, operator_end);
        if (shell_source_work_exhausted())
          return r;
        SHELL_SOURCE_WORD_SCAN(next - p + (next < n));
        if (shell_source_work_exhausted())
          return r;
        if (next < n && s[next] == '(') {
          r.frame = SHELL_CONDITIONAL_UNSUPPORTED;
          return r;
        }
        /* Unlike >> or <>, >< is not a redirection operator: > may
         * compare against a word starting with an input process substitution.
         */
        bool process_rhs =
            *spelling == '>' && next < n && s[next] == '<' &&
            (shell_source_process_substitution_open(s, n, next, NULL) ||
             shell_source_pending_process_opener(s, n, next));
        if (!process_rhs && next < n &&
            (shell_ascii_in("<>&", s[next]) ||
             (*spelling == '>' && s[next] == '|'))) {
          r.frame = SHELL_CONDITIONAL_INVALID;
          return r;
        }
        operator_token = CONDITIONAL_TOKEN_COMPLETE;
      } else
        operator_token = token_at(s, n, p, spelling, &operator_end);
      if (operator_token == CONDITIONAL_TOKEN_PREFIX) {
        *classified_end = n;
        return r;
      }
      if (operator_token != CONDITIONAL_TOKEN_COMPLETE)
        continue;
      /* Punctuation can terminate the spelling without ending its word:
       * -nt<(...) is one word, not a comparison followed by an operand.
       * Keep prefix recovery above, then apply the shared lexical boundary
       * before assigning an operator role or collecting a right operand. */
      if (!angle && !shell_source_match_plain_word(
                        s, n, p, spelling, operator_length, &operator_end)) {
        r.frame = unmodeled_operator ? SHELL_CONDITIONAL_UNSUPPORTED
                                     : SHELL_CONDITIONAL_INVALID;
        return r;
      }
      if (unmodeled_operator) {
        r.unsupported = true;
        r.predicate = SHELL_CONDITIONAL_PREDICATE_NONE;
      } else {
        r.predicate = binary_operators[op].predicate;
      }
      p = trivia(s, n, operator_end, false);
      *classified_end = p;
      if (p == n)
        return r;
      if (s[p] == '\n' || s[p] == '#' || operand_closer(s, n, p, &after)) {
        r.frame = SHELL_CONDITIONAL_INVALID;
        return r;
      }
      /* In Bash's regex operand mode these punctuation bytes can start
       * the word. Ordinary word framing cannot establish their grammar;
       * leave it unsupported rather than asserting a missing operand. */
      bool portable_capture;
      if (unmodeled_operator && *spelling == '=' &&
          conditional_decimal_capture_word(s, n, p, &end, &portable_capture)) {
        r.operand_count = 2;
        r.operands[1] = p;
        r.operand_lengths[1] = end - p;
        size_t first, after;
        if ((effects || portable_capture) && (effects || !inside_group) &&
            (effects || conditional_decimal_subject_span(s + r.operands[0],
                                                         r.operand_lengths[0],
                                                         &first, &after))) {
          r.predicate = SHELL_CONDITIONAL_DECIMAL_CAPTURE;
          r.unsupported = false;
        }
      } else {
        if (unmodeled_operator && *spelling == '=' &&
            (s[p] == '(' || s[p] == '|')) {
          r.frame = SHELL_CONDITIONAL_UNSUPPORTED;
          return r;
        }
        if (!operand(s, n, p, 1, &r, &end))
          return r;
      }
      if (unmodeled_operator && *spelling == '=' && end < n &&
          !shell_source_space((unsigned char)s[end]))
        return r; /* Regex punctuation may be part of the operand. */
      if (op < 3 && !comparison_rhs(s, n, p, end, &r.predicate)) {
        r.unsupported = true;
        /* Unsupported matching semantics do not erase lexical patterns.
         * Include value-producing parameter operands, not removal/match
         * operands or quoted data. */
        unsigned kinds =
            shell_source_word_glob_kinds(s + p, end - p) |
            shell_source_word_parameter_value_glob_kinds(s + p, end - p);
        if (kinds & SHELL_SOURCE_GLOB_PLAIN)
          r.pattern_features |= SHELL_FEAT_GLOBS;
        if (kinds & SHELL_SOURCE_GLOB_EXTENDED)
          r.pattern_features |= SHELL_FEAT_EXTGLOB;
      }
      p = trivia(s, n, end, true);
      *classified_end = p;
      if (p == n)
        return r;
      closer = token_at(s, n, p, "]]", &after);
      break;
    }
  }
  if (closer == CONDITIONAL_TOKEN_PREFIX) {
    *classified_end = n;
    if (inside_group && s[p] == ']')
      r.frame = SHELL_CONDITIONAL_INVALID;
    return r;
  }
  if (condition_join_prefix(s, n, p)) {
    *classified_end = n;
    return r;
  }
  if (condition_delimiter(s, n, p)) {
    r.frame = SHELL_CONDITIONAL_COMPLETE;
    r.end = p;
    r.after = p;
    return r;
  }
  if (misplaced_supported_operator(s, n, p))
    r.frame = SHELL_CONDITIONAL_INVALID;
  else if (shell_ascii_in("=<>()", s[p]) || s[p] == '!' ||
           (s[p] == '-' && p + 1 < n))
    r.frame = SHELL_CONDITIONAL_UNSUPPORTED;
  else
    r.frame = SHELL_CONDITIONAL_INVALID;
  return r;
}

typedef struct {
  const char *source;
  size_t length, position;
  shell_conditional_t *result;
  unsigned depth;
  bool compound, unsupported, capture, effects;
} condition_parser_t;

/* The public single-primary summary follows parsing, including unfinished
 * groups and closers. Consuming a Boolean connector clears it before parsing
 * the right term; even a missing right term makes this a compound expression.
 * Lexical operand storage remains in the tree and pending primary. */
static SHELL_NONNULL(1) void condition_compound(condition_parser_t *p) {
  if (p->compound)
    return;
  p->compound = true;
  p->result->predicate = SHELL_CONDITIONAL_PREDICATE_NONE;
  p->result->operand_count = 0;
  p->result->negated = false;
  memset(p->result->operands, 0, sizeof(p->result->operands));
  memset(p->result->operand_lengths, 0, sizeof(p->result->operand_lengths));
}

static SHELL_NONNULL(1) uint16_t
    condition_node(condition_parser_t *p, shell_condition_operation_t operation,
                   uint16_t left, uint16_t right,
                   const shell_conditional_primary_t *primary) {
  shell_conditional_t *r = p->result;
  if (r->count == SHELL_CONDITIONAL_MAX_NODES) {
    r->frame = SHELL_CONDITIONAL_LIMIT;
    return UINT16_MAX;
  }
  uint16_t index = r->count++;
  r->nodes[index] = (shell_condition_node_t){
      .operation = operation, .left = left, .right = right};
  if (primary) {
    r->nodes[index].primary = *primary;
    r->features |= shell_conditional_features(primary->predicate);
  }
  return index;
}

typedef enum {
  CONDITION_OR_BEGIN,
  CONDITION_OR_CONTINUE,
  CONDITION_AND_BEGIN,
  CONDITION_AND_CONTINUE,
  CONDITION_TERM_BEGIN,
  CONDITION_TERM_GROUP,
} condition_parse_step_t;

typedef struct condition_parse_frame {
  struct condition_parse_frame *parent;
  shell_source_stack_mark_t mark;
  condition_parse_step_t step;
  uint16_t left;
  bool inside_group, combine, negated;
} condition_parse_frame_t;

static SHELL_NONNULL(1) bool condition_push(condition_parse_frame_t **top,
                                            condition_parse_step_t step,
                                            bool inside_group) {
  shell_source_stack_mark_t mark = shell_source_stack_mark();
  condition_parse_frame_t *frame = shell_source_stack_push(
      sizeof(*frame), _Alignof(condition_parse_frame_t));
  if (!frame)
    return false;
  *frame = (condition_parse_frame_t){
      .parent = *top, .mark = mark, .step = step, .inside_group = inside_group};
  *top = frame;
  return true;
}

static SHELL_NONNULL(1) uint16_t
    condition_finish_term(condition_parser_t *p, uint16_t result,
                          bool negated) {
  p->depth--;
  /* Enclosing negation applies to the summary even when the child stopped at
   * received EOF before its group or primary could become a completed node. */
  if (!p->compound && negated)
    p->result->negated = !p->result->negated;
  if (result != UINT16_MAX && negated)
    result = condition_node(p, SHELL_CONDITION_NOT, result, 0, NULL);
  return result;
}

/* Parse the precedence grammar with explicit continuation frames. Nested
 * groups share the operation-local traversal stack with source and tokenizer
 * walks instead of composing their native call-stack costs. */
static SHELL_NONNULL(1) uint16_t condition_expression(condition_parser_t *p) {
  shell_source_stack_mark_t mark = shell_source_stack_mark();
  condition_parse_frame_t *top = NULL;
  if (!condition_push(&top, CONDITION_OR_BEGIN, false))
    goto exhausted;
  uint16_t returned = UINT16_MAX;
  while (top) {
    condition_parse_frame_t *frame = top;
    switch (frame->step) {
    case CONDITION_OR_BEGIN:
      frame->step = CONDITION_OR_CONTINUE;
      if (!condition_push(&top, CONDITION_AND_BEGIN, frame->inside_group))
        goto exhausted;
      continue;
    case CONDITION_OR_CONTINUE: {
      if (returned == UINT16_MAX)
        break;
      frame->left = frame->combine ? condition_node(p, SHELL_CONDITION_OR,
                                                    frame->left, returned, NULL)
                                   : returned;
      if (frame->left == UINT16_MAX) {
        returned = UINT16_MAX;
        break;
      }
      size_t after;
      p->position = trivia(p->source, p->length, p->position, true);
      if (!shell_source_match_logical_punctuation(p->source, p->length,
                                                  p->position, "||", &after)) {
        returned = frame->left;
        break;
      }
      p->position = after;
      condition_compound(p);
      frame->combine = true;
      if (!condition_push(&top, CONDITION_AND_BEGIN, frame->inside_group))
        goto exhausted;
      continue;
    }
    case CONDITION_AND_BEGIN:
      frame->step = CONDITION_AND_CONTINUE;
      if (!condition_push(&top, CONDITION_TERM_BEGIN, frame->inside_group))
        goto exhausted;
      continue;
    case CONDITION_AND_CONTINUE: {
      if (returned == UINT16_MAX)
        break;
      frame->left = frame->combine ? condition_node(p, SHELL_CONDITION_AND,
                                                    frame->left, returned, NULL)
                                   : returned;
      if (frame->left == UINT16_MAX) {
        returned = UINT16_MAX;
        break;
      }
      size_t after;
      p->position = trivia(p->source, p->length, p->position, true);
      if (!shell_source_match_logical_punctuation(p->source, p->length,
                                                  p->position, "&&", &after)) {
        returned = frame->left;
        break;
      }
      p->position = after;
      condition_compound(p);
      frame->combine = true;
      if (!condition_push(&top, CONDITION_TERM_BEGIN, frame->inside_group))
        goto exhausted;
      continue;
    }
    case CONDITION_TERM_BEGIN: {
      const char *s = p->source;
      size_t n = p->length, after;
      p->position = trivia(s, n, p->position, true);
      size_t start = p->position;
      bool negated = false;
      while (start < n &&
             token_at(s, n, start, "!", &after) == CONDITIONAL_TOKEN_COMPLETE) {
        /* `!(...)` is an extglob word; `!` concatenated with a process
         * substitution is also data. Only a complete standalone lexical word
         * selects negation, as in the primary recognizer. */
        size_t word_end;
        if (!shell_source_skip_pattern_context_word(s, n, start, &word_end) ||
            !plain(s, n, start, word_end, "!"))
          break;
        negated = !negated;
        start = p->position = trivia(s, n, after, true);
      }
      if (start == n) {
        p->result->frame = SHELL_CONDITIONAL_INCOMPLETE;
        if (!p->compound)
          p->result->negated = negated;
        returned = UINT16_MAX;
        break;
      }
      if (++p->depth > SHELL_CONDITIONAL_MAX_NODES) {
        p->result->frame = SHELL_CONDITIONAL_LIMIT;
        returned = UINT16_MAX;
        break;
      }
      if (s[start] == '(') {
        p->position++;
        frame->step = CONDITION_TERM_GROUP;
        frame->negated = negated;
        if (!condition_push(&top, CONDITION_OR_BEGIN, true))
          goto exhausted;
        continue;
      }
      shell_conditional_primary_t primary = parse_primary(
          s, n, start, frame->inside_group, &p->position, p->effects);
      if (primary.frame == SHELL_CONDITIONAL_COMPLETE)
        p->position = primary.after;
      else
        for (unsigned i = 0; i < primary.operand_count; ++i) {
          size_t end = primary.operands[i] + primary.operand_lengths[i];
          if (end > p->position)
            p->position = end;
        }
      p->capture |= primary.predicate == SHELL_CONDITIONAL_DECIMAL_CAPTURE;
      p->unsupported |= primary.unsupported;
      p->result->features |= primary.pattern_features;
      if (!p->compound) {
        p->result->predicate = primary.predicate;
        p->result->negated = primary.negated;
        p->result->operand_count = primary.operand_count;
        memcpy(p->result->operands, primary.operands, sizeof(primary.operands));
        memcpy(p->result->operand_lengths, primary.operand_lengths,
               sizeof(primary.operand_lengths));
      }
      if (primary.frame != SHELL_CONDITIONAL_COMPLETE) {
        p->result->frame = primary.frame;
        p->result->pending = primary;
        p->result->features |= shell_conditional_features(primary.predicate);
        returned = UINT16_MAX;
      } else {
        returned = condition_node(p, SHELL_CONDITION_PRIMARY, 0, 0, &primary);
      }
      returned = condition_finish_term(p, returned, negated);
      break;
    }
    case CONDITION_TERM_GROUP:
      if (returned != UINT16_MAX) {
        p->position = trivia(p->source, p->length, p->position, true);
        /* A completed subgroup may still acquire a Boolean connector or an
         * escaped line ending before this group's required `)`. */
        if (p->position == p->length ||
            condition_join_prefix(p->source, p->length, p->position)) {
          p->position = p->length;
          p->result->frame = SHELL_CONDITIONAL_INCOMPLETE;
          returned = UINT16_MAX;
        } else if (p->source[p->position] != ')') {
          p->result->frame = SHELL_CONDITIONAL_INVALID;
          returned = UINT16_MAX;
        } else {
          p->position++;
        }
      }
      returned = condition_finish_term(p, returned, frame->negated);
      break;
    }
    top = frame->parent;
    shell_source_stack_rewind(frame->mark);
  }
  return returned;

exhausted:
  shell_source_stack_rewind(mark);
  p->result->frame = SHELL_CONDITIONAL_LIMIT;
  return UINT16_MAX;
}

/* classified_end is optional: a NULL leaves the classified prefix
 * unreported. */
static SHELL_NONNULL(1, 5) void conditional_parse_prefix_into(
    const char *s, size_t n, size_t start, size_t *classified_end,
    shell_conditional_t *r, bool effects) {
  *r = (shell_conditional_t){0};
  if (classified_end)
    *classified_end = start;
  size_t p, after;
  if (!shell_source_match_logical_punctuation(s, n, start, "[[", &p))
    goto done;
  p = shell_source_skip_escaped_line_endings(s, n, p);
  if (p < n && !shell_source_space((unsigned char)s[p]) &&
      !shell_ascii_in(";|&()<>", s[p]))
    goto done;
  /* A process substitution continues the word, so `[[<(cmd)` is an ordinary
   * command word and only a separated `[[ <(cmd)` opens a conditional. */
  if (p < n && (s[p] == '<' || s[p] == '>') &&
      shell_source_process_substitution_open(s, n, p, NULL))
    goto done;
  r->content = p;
  r->end = r->after = n;
  r->frame = SHELL_CONDITIONAL_COMPLETE;
  r->features = SHELL_FEAT_CONDITIONALS;
  condition_parser_t parser = {
      .source = s, .length = n, .position = p, .result = r, .effects = effects};
  r->root = condition_expression(&parser);
  /* Capture writes require one execution occurrence. The aggregate Boolean
   * result alone cannot describe which member changed the match register. */
  parser.unsupported |= !effects && parser.capture && parser.compound;
  if (classified_end)
    *classified_end = parser.position;
  if (shell_source_resource_error() != SHELL_OK)
    goto done;
  if (r->root == UINT16_MAX) {
    /* Unsupported value semantics do not erase a later grammar proof. A
     * primary which cannot be framed still reports UNSUPPORTED itself. */
    if (parser.unsupported && r->frame != SHELL_CONDITIONAL_LIMIT &&
        r->frame != SHELL_CONDITIONAL_INVALID)
      r->frame = SHELL_CONDITIONAL_UNSUPPORTED;
    goto done;
  }
  p = trivia(s, n, parser.position, true);
  if (classified_end)
    *classified_end = p;
  conditional_token_t closer = token_at(s, n, p, "]]", &after);
  if (shell_source_resource_error() != SHELL_OK)
    goto done;
  if (closer != CONDITIONAL_TOKEN_COMPLETE) {
    bool incomplete =
        closer == CONDITIONAL_TOKEN_PREFIX || condition_join_prefix(s, n, p);
    if (incomplete && classified_end)
      *classified_end = n;
    r->frame = !incomplete          ? SHELL_CONDITIONAL_INVALID
               : parser.unsupported ? SHELL_CONDITIONAL_UNSUPPORTED
                                    : SHELL_CONDITIONAL_INCOMPLETE;
    goto done;
  }
  r->end = p;
  r->after = after;
  if (classified_end)
    *classified_end = after;
  if (parser.unsupported)
    r->frame = SHELL_CONDITIONAL_UNSUPPORTED;
done:
  /* A failed resource probe is not a grammar decision. In particular,
   * the final join-prefix lookahead can consume work after the closer probe,
   * and operand framing can exhaust scratch without exhausting work. */
  if (shell_source_resource_error() != SHELL_OK) {
    if (r->frame == SHELL_CONDITIONAL_NONE) {
      r->content = start;
      r->root = UINT16_MAX;
    }
    r->frame = SHELL_CONDITIONAL_LIMIT;
    r->end = r->after = n;
  }
}

shell_conditional_t shell_conditional_parse_prefix(const char *s, size_t n,
                                                   size_t start,
                                                   size_t *classified_end) {
  shell_conditional_t result;
  conditional_parse_prefix_into(s, n, start, classified_end, &result, false);
  return result;
}

shell_conditional_t shell_conditional_parse(const char *s, size_t n,
                                            size_t start) {
  return shell_conditional_parse_prefix(s, n, start, NULL);
}

/* Keep the fixed-capacity tree in the caller's retained traversal frame.
 * This out-parameter form prevents a second complete tree from occupying an
 * enclosing source walk's native stack. */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
void shell_conditional_parse_into(const char *source, size_t length,
                                  size_t start, shell_conditional_t *result) {
  conditional_parse_prefix_into(source, length, start, NULL, result, false);
}

void shell_conditional_effect_tree(const char *s, size_t n, size_t start,
                                   shell_conditional_t *out) {
  conditional_parse_prefix_into(s, n, start, NULL, out, true);
}
/* The complete fixed-capacity tree is needed only during this projection.
 * Do not inline it into callers that retain other fixed-capacity parser
 * state. */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
void shell_conditional_project(const char *source, size_t length, size_t start,
                               shell_conditional_projection_t *projection) {
  shell_conditional_t condition;
  conditional_parse_prefix_into(source, length, start,
                                &projection->classified_end, &condition, false);
  projection->summary = (shell_conditional_primary_t){
      .frame = condition.frame,
      .content = condition.content,
      .end = condition.end,
      .after = condition.after,
      .operands = {condition.operands[0], condition.operands[1]},
      .operand_lengths = {condition.operand_lengths[0],
                          condition.operand_lengths[1]},
      .operand_count = condition.operand_count,
      .predicate = condition.predicate,
      .negated = condition.negated};
  projection->pending_frame = condition.pending.frame;
  projection->regions = shell_conditional_regions(source, &condition);
}

bool shell_source_conditional_frame_after(const char *input, size_t length,
                                          size_t start, size_t *after) {
  shell_conditional_t condition = shell_conditional_parse(input, length, start);
  if (condition.frame != SHELL_CONDITIONAL_COMPLETE &&
      !(condition.frame == SHELL_CONDITIONAL_UNSUPPORTED &&
        condition.end < length))
    return false;
  /* The declaration walker owns physical line boundaries and pending bodies.
   * Do not leap across a newline here: a multiline conditional can interact
   * with the deferred document queue before its closing token arrives. */
  if (shell_source_find_byte(input + start, '\n', condition.after - start) ||
      shell_source_work_exhausted())
    return false;
  *after = condition.after;
  return true;
}

static SHELL_NONNULL(2) bool count_byte(unsigned char byte, void *context) {
  (void)byte;
  *(bool *)context = false;
  return true;
}

bool shell_conditional_word_dynamic(const char *word, size_t length) {
  return shell_source_word_has_dynamic_syntax_in_context(
      word, length, SHELL_SOURCE_WORD_CONDITIONAL);
}

bool shell_conditional_static_empty(const char *word, size_t length,
                                    bool *empty) {
  bool result = true;
  if (shell_source_resource_error() != SHELL_OK ||
      shell_conditional_word_dynamic(word, length) ||
      !shell_source_visit_semantic_decoded_word(word, length, count_byte,
                                                &result) ||
      shell_source_resource_error() != SHELL_OK)
    return false;
  *empty = result;
  return true;
}

static SHELL_NONNULL(2) bool project_byte(unsigned char byte, void *context) {
  return decoded_word_emit(context, byte) == SHELL_PROCESS_OK;
}

/* The quoted-word projection is distinct from full spelling decoding. Use
 * the shared bounded sink for both measurement and emission, and publish the
 * value only when their lengths agree. The caller releases its scratch mark. */
static SHELL_NONNULL(1, 3) bool project_static_value(
    const char *word, size_t length, shell_conditional_value_t *value) {
  decoded_word_sink_t measure = {0};
  if (!shell_source_visit_semantic_decoded_word(word, length, project_byte,
                                                &measure))
    return false;
  char *bytes = shell_source_scratch_take(measure.output_length);
  if (!bytes)
    return false;
  decoded_word_sink_t output = {.destination = bytes,
                                .destination_size = measure.output_length};
  if (!shell_source_visit_semantic_decoded_word(word, length, project_byte,
                                                &output) ||
      output.output_length != measure.output_length)
    return false;
  *value = (shell_conditional_value_t){bytes, output.output_length, true};
  return true;
}

typedef struct {
  const char *data;
  size_t length, position;
  bool equal;
} comparison_t;

static SHELL_NONNULL(2) bool compare_byte(unsigned char byte, void *context) {
  comparison_t *comparison = context;
  if (comparison->position >= comparison->length ||
      byte != (unsigned char)comparison->data[comparison->position])
    comparison->equal = false;
  ++comparison->position;
  return true;
}

#include "shell_conditional_pattern_impl.h"

static SHELL_NONNULL(1, 2, 3, 4) bool conditional_evaluate(
    const char *source, const shell_conditional_primary_t *condition,
    const shell_conditional_value_t values[2], bool *truth,
    shell_bash_option_domain_t option_domain, bool intrinsic_numeric) {
  if (condition->predicate == SHELL_CONDITIONAL_DECIMAL_CAPTURE) {
    const char *subject = source + condition->operands[0];
    size_t subject_length = condition->operand_lengths[0];
    shell_decimal_capture_t capture;
    shell_decimal_capture_result_t result =
        shell_conditional_source_decimal_capture(
            source + condition->operands[1], condition->operand_lengths[1],
            subject, subject_length, false, &capture);
    if (result == SHELL_DECIMAL_CAPTURE_UNCOVERED)
      return false;
    *truth = (result == SHELL_DECIMAL_CAPTURE_MATCH) != condition->negated;
    return true;
  }
  if (shell_conditional_numeric(condition->predicate)) {
    shell_arithmetic_scalar_result_t operands[2];
    for (unsigned i = 0; i < 2; ++i) {
      operands[i] = shell_conditional_arithmetic_operand(
          source + condition->operands[i], condition->operand_lengths[i],
          values[i].data, values[i].length, values[i].known, NULL, NULL);
    }
    if (intrinsic_numeric &&
        (operands[0].references || operands[1].references ||
         operands[0].mutation || operands[1].mutation ||
         operands[0].unresolved || operands[1].unresolved ||
         !operands[0].result.known || !operands[1].result.known))
      return false;
    if (!operands[0].result.known || !operands[1].result.known)
      return shell_conditional_partial_comparison(
                 condition->predicate, operands,
                 shell_conditional_numeric_spelling(
                     source + condition->operands[0],
                     condition->operand_lengths[0],
                     source + condition->operands[1],
                     condition->operand_lengths[1]),
                 condition->negated, truth) &&
             !shell_conditional_word_dynamic(source + condition->operands[0],
                                             condition->operand_lengths[0]) &&
             !shell_conditional_word_dynamic(source + condition->operands[1],
                                             condition->operand_lengths[1]);
    shell_numeric_comparison_t comparison =
        (shell_numeric_comparison_t)(SHELL_NUMERIC_EQUAL +
                                     condition->predicate -
                                     SHELL_CONDITIONAL_NUMERIC_EQUAL);
    *truth =
        shell_numeric_compare(comparison, operands[0].result.value,
                              operands[1].result.value) != condition->negated;
    return true;
  }
  if (condition->predicate == SHELL_CONDITIONAL_TERMINAL ||
      condition->predicate == SHELL_CONDITIONAL_OPTION_SET ||
      condition->predicate == SHELL_CONDITIONAL_POSITIONAL_SET) {
    size_t mark = shell_source_scratch_mark();
    const char *value = values[0].data;
    size_t length = values[0].length;
    if (!values[0].known) {
      const char *word = source + condition->operands[0];
      size_t size = condition->operand_lengths[0];
      if (shell_conditional_word_dynamic(word, size) ||
          shell_process_measure_word_value(word, size, &length) !=
              SHELL_PROCESS_OK) {
        shell_source_scratch_release(mark);
        return false;
      }
      char *decoded = shell_source_scratch_take(length);
      if (!decoded) {
        shell_source_scratch_release(mark);
        return false;
      }
      size_t written;
      if (shell_process_write_word_value(word, size, decoded, length,
                                         &written) != SHELL_PROCESS_OK ||
          written != length) {
        shell_source_scratch_release(mark);
        return false;
      }
      value = decoded;
    }
    if (condition->predicate == SHELL_CONDITIONAL_OPTION_SET) {
      /* Bash tests only the set -o namespace, not shopt. A valid option
       * outside the admitted executor premises remains unknown. */
      shell_bash_option_state_t state =
          length ? shell_bash_option_state(value, length, true, option_domain)
                 : SHELL_BASH_OPTION_INVALID;
      shell_source_scratch_release(mark);
      if (state == SHELL_BASH_OPTION_UNKNOWN)
        return false;
      *truth = (state == SHELL_BASH_OPTION_ON) != condition->negated;
      return true;
    }
    shell_test_number_t number = {0};
    for (size_t i = 0; i < length && !number.invalid; ++i) {
      SHELL_SOURCE_WORD_SCAN(1);
      if (shell_source_work_exhausted()) {
        shell_source_scratch_release(mark);
        return false;
      }
      shell_test_number_byte(&number, (unsigned char)value[i]);
    }
    shell_source_scratch_release(mark);
    if (condition->predicate == SHELL_CONDITIONAL_POSITIONAL_SET) {
      if (!number.digits || number.invalid)
        return false;
      unsigned status =
          shell_test_positional_status(shell_test_number_value(number));
      if (status == (SHELL_TEST_FALSE | SHELL_TEST_TRUE))
        return false;
      *truth = (status == SHELL_TEST_TRUE) != condition->negated;
      return true;
    }
    if (number.digits && !number.invalid &&
        (!number.negative || number.magnitude == 0) &&
        number.magnitude <= INT_MAX)
      return false; /* The executor's terminal state is a runtime fact. */
    *truth = condition->negated;
    return true;
  }
  if (shell_conditional_name_query(condition->predicate))
    return false; /* Presence belongs to graph state; nameref attributes are
                   * not modeled. Neither query tests the operand's value. */
  if (condition->predicate >= SHELL_CONDITIONAL_FILE_NEWER &&
      condition->predicate <= SHELL_CONDITIONAL_FILE_SAME) {
    bool empty[2] = {false, false};
    for (unsigned i = 0; i < 2; ++i) {
      if (values[i].known)
        empty[i] = values[i].length == 0;
      else {
        /* Unknown decoding cannot prove emptiness. Check each operand so a
         * known-empty counterpart can still decide the comparison. */
        bool static_empty;
        empty[i] = shell_conditional_static_empty(
                       source + condition->operands[i],
                       condition->operand_lengths[i], &static_empty) &&
                   static_empty;
      }
    }
    bool false_result = condition->predicate == SHELL_CONDITIONAL_FILE_SAME
                            ? empty[0] || empty[1]
                        : condition->predicate == SHELL_CONDITIONAL_FILE_NEWER
                            ? empty[0]
                            : empty[1];
    if (!false_result)
      return false;
    *truth = condition->negated;
    return true;
  }
  if (shell_conditional_file(condition->predicate)) {
    bool empty;
    if (values[0].known)
      empty = values[0].length == 0;
    else if (!shell_conditional_static_empty(source + condition->operands[0],
                                             condition->operand_lengths[0],
                                             &empty))
      return false;
    if (!empty)
      return false;
    *truth = condition->negated;
    return true;
  }
  bool unary = condition->operand_count == 1;
  if (unary) {
    bool empty;
    if (values[0].known)
      empty = values[0].length == 0;
    else if (!shell_conditional_static_empty(source + condition->operands[0],
                                             condition->operand_lengths[0],
                                             &empty))
      return false;
    *truth =
        (empty == (condition->predicate == SHELL_CONDITIONAL_STRING_EMPTY)) !=
        condition->negated;
    return true;
  }
  for (unsigned i = 0; i < 2; ++i)
    if (!values[i].known &&
        shell_conditional_word_dynamic(source + condition->operands[i],
                                       condition->operand_lengths[i]))
      return false;
  size_t mark = shell_source_scratch_mark();
  if (shell_conditional_pattern(condition->predicate)) {
    bool matched;
    bool known = evaluate_pattern(source, condition, &values[0], &matched);
    shell_source_scratch_release(mark);
    if (!known)
      return false;
    *truth = (matched !=
              (condition->predicate == SHELL_CONDITIONAL_PATTERN_NOT_MATCH)) !=
             condition->negated;
    return true;
  }
  unsigned stored = values[0].known ? 0 : 1;
  shell_conditional_value_t value = values[stored];
  if (!value.known) {
    const char *word = source + condition->operands[stored];
    size_t length = condition->operand_lengths[stored];
    if (!project_static_value(word, length, &value)) {
      shell_source_scratch_release(mark);
      return false;
    }
  }
  unsigned other = 1 - stored;
  bool equal;
  if (values[other].known)
    equal = value.length == values[other].length &&
            shell_test_span_equal(value.data, values[other].data, value.length);
  else {
    comparison_t comparison = {value.data, value.length, 0, true};
    if (!shell_source_visit_semantic_decoded_word(
            source + condition->operands[other],
            condition->operand_lengths[other], compare_byte, &comparison)) {
      shell_source_scratch_release(mark);
      return false;
    }
    equal = comparison.equal && comparison.position == value.length;
  }
  if (shell_conditional_order(condition->predicate)) {
    /* Bash uses the executor's collation, not the analyzer's byte order.
     * Identical valid text has neither strict order in C/POSIX or UTF-8.
     * Invalid UTF-8 is preserved but cannot establish a collation proof. */
    bool proved = equal && (!value.length || shell_scalar_valid_literal_utf8(
                                                 value.data, value.length));
    shell_source_scratch_release(mark);
    if (!proved)
      return false;
    *truth = condition->negated;
    return true;
  }
  shell_source_scratch_release(mark);
  *truth =
      (equal != (condition->predicate == SHELL_CONDITIONAL_STRING_NOT_EQUAL)) !=
      condition->negated;
  return true;
}

/* Runtime uncertainty and resource failure both lack a truth proof. Do not
 * publish a Boolean from an interrupted traversal, even if a partial branch
 * was able to decide its own result. */
bool shell_conditional_evaluate(const char *source,
                                const shell_conditional_primary_t *condition,
                                const shell_conditional_value_t values[2],
                                bool *truth,
                                shell_bash_option_domain_t option_domain) {
  bool value;
  if (shell_source_resource_error() != SHELL_OK ||
      !conditional_evaluate(source, condition, values, &value, option_domain,
                            false) ||
      shell_source_resource_error() != SHELL_OK)
    return false;
  *truth = value;
  return true;
}

bool shell_conditional_evaluate_intrinsic_numeric(
    const char *source, const shell_conditional_primary_t *condition,
    bool *truth) {
  const shell_conditional_value_t literal[2] = {{0}, {0}};
  bool value;
  if (shell_source_resource_error() != SHELL_OK ||
      !conditional_evaluate(source, condition, literal, &value,
                            SHELL_BASH_OPTION_CLEAN_DEPENDENCY, true) ||
      shell_source_resource_error() != SHELL_OK)
    return false;
  *truth = value;
  return true;
}
