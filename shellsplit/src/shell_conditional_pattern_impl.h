/* Private shell_conditional.c implementation, included after the common
 * decoded-value sinks. Keep RHS admission, quote-aware pattern projection,
 * scratch requirements and matching together. The evaluator owns the
 * scratch mark and release; source scanners own nested quote framing. */

/* Keep fully quoted RHSs on their existing admission path. Mixed dynamic
 * words need the additional outer-fragment proof in literal_dynamic_rhs. */
static SHELL_NONNULL(1) bool quoted_rhs(const char *s, size_t n, size_t p,
                                        size_t end) {
  bool quoted = false;
  while ((p = shell_source_skip_escaped_line_endings(s, end, p)) < end) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return false;
    size_t after;
    if (s[p] == '$' && shell_source_logical_next_is(s, end, p, '\'', NULL)) {
      if (!shell_source_skip_complete_ansi_c_quote(s, n, p, &after))
        return false;
    } else if (s[p] == '\'' || s[p] == '"') {
      if (!shell_source_skip_complete_quoted_text(s, n, p, s[p], &after))
        return false;
    } else
      return false;
    quoted = true;
    p = after;
  }
  return quoted;
}

typedef struct {
  unsigned char byte;
  unsigned char wildcard; /* 0 (literal), '*' or '?' */
} pattern_unit_t;

/* Source spelling includes quote/operator delimiters, covering the fixed
 * alignment padding in addition to these per-byte value reservations. */
_Static_assert(sizeof(pattern_unit_t) + sizeof(size_t) + 1 <=
                   SHELL_SOURCE_VALUE_SCRATCH_FACTOR,
               "conditional values must fit source scratch sizing");

/* units is NULL during measurement, which determines the required capacity.
 * Before emission, checked scratch reservations validate allocation arithmetic
 * and available space; units then has room for the measured projection.
 * Adjacent active stars collapse even across empty quoted fragments. */
typedef struct {
  pattern_unit_t *units;
  size_t length, run, max_run, capacity;
  size_t first_star, last_star;
  shell_source_glob_scan_t brackets;
  size_t stars;
  bool has_question, previous_star, complete_bracket;
} pattern_builder_t;

static SHELL_NONNULL(3) bool pattern_byte(unsigned char byte, bool quoted,
                                          void *context) {
  SHELL_SOURCE_WORD_SCAN(1);
  if (shell_source_work_exhausted())
    return false;
  pattern_builder_t *builder = context;
  bool question = byte == '?' && !quoted;
  builder->has_question |= question;
  bool star = byte == '*' && !quoted;
  if (star && builder->previous_star)
    return true;
  if (builder->length == SIZE_MAX)
    return false;
  if (builder->units) {
    if (builder->length >= builder->capacity)
      return false;
    builder->units[builder->length] = (pattern_unit_t){byte, star       ? '*'
                                                             : question ? '?'
                                                                        : 0};
  }
  if (star) {
    if (!builder->stars)
      builder->first_star = builder->length;
    else if (builder->run > builder->max_run)
      builder->max_run = builder->run;
    ++builder->stars;
    builder->last_star = builder->length;
  }
  builder->length++;
  builder->previous_star = star;
  builder->run = star ? 0 : builder->run + 1;
  return true;
}

/* A bare '[' is literal unless it starts a complete bracket expression.
 * Apply the same quote-aware subset to static conditional and case patterns.
 * The fast literal/star/question paths exclude complete brackets and
 * extglob syntax. Each caller separately selects its admitted patterns. */
static SHELL_NONNULL(1) bool static_pattern_byte_supported(
    shell_source_glob_scan_t *brackets, unsigned char byte, bool quoted) {
  if (!quoted && (byte == '(' || byte == ')'))
    return false;
  return !(brackets->states || (!quoted && byte == '[')) ||
         !shell_source_glob_scan_step(brackets, byte, quoted);
}

static SHELL_NONNULL(3) bool admit_pattern_byte(unsigned char byte, bool quoted,
                                                void *context) {
  pattern_builder_t *builder = context;
  if (!static_pattern_byte_supported(&builder->brackets, byte, quoted)) {
    builder->complete_bracket = !quoted && byte == ']';
    return false;
  }
  return pattern_byte(byte, quoted, context);
}

/* The existing bounded scalar matcher supports explicit ASCII sets and
 * upper-bound atoms for locale-sensitive sets.
 * Keep the unbounded literal/star/question fast paths independent of this
 * subset. Projection owns both quote provenance and the compact member
 * storage borrowed by the set atoms; no pointers escape admission or
 * evaluation. Every member occupies at least one decoded RHS byte, so the
 * member pool needs no more capacity than the decoded RHS. */
typedef struct {
  unsigned char bytes[SHELL_SCALAR_PATTERN_BYTES];
  bool quoted[SHELL_SCALAR_PATTERN_BYTES];
  unsigned char members[SHELL_SCALAR_PATTERN_BYTES];
  shell_scalar_pattern_atom_t atoms[SHELL_SCALAR_PATTERN_BYTES];
  size_t length, count, after_last_close;
  bool has_locale_set;   /* atoms overapproximate locale-dependent sets */
  bool has_nonascii_set; /* ordinary case requires an ASCII selector */
} conditional_set_pattern_t;

static SHELL_NONNULL(3) bool conditional_set_byte(unsigned char byte,
                                                  bool quoted, void *context) {
  conditional_set_pattern_t *p = context;
  if (!byte || p->length == SHELL_SCALAR_PATTERN_BYTES ||
      !shell_source_work_charge(1))
    return false;
  p->bytes[p->length] = byte;
  p->quoted[p->length++] = quoted;
  if (!quoted && byte == ']')
    p->after_last_close = p->length;
  return true;
}

/* ASCII endpoints require protection for controls, structural bytes and
 * shell delimiters, including when consumed as a right endpoint. */
static bool conditional_ascii_range_endpoint(unsigned char byte, bool quoted) {
  return byte < 128 && (quoted || (byte > ' ' && byte <= '~' &&
                                   !strchr("[]-\\|&;<>()", byte)));
}

/* start is a non-ASCII decoded byte. Admit a complete strict UTF-8 scalar
 * with uniform quote provenance as an outer literal, member or range
 * endpoint. Byte mode interprets its constituent bytes separately; none
 * can be a bracket delimiter. */
static SHELL_NONNULL(1) size_t
    conditional_utf8_literal_width(const conditional_set_pattern_t *p,
                                   size_t start) {
  size_t width = shell_scalar_utf8_width((const char *)p->bytes + start,
                                         p->length - start);
  for (size_t j = 1; j < width; ++j)
    if (p->quoted[start + j] != p->quoted[start])
      return 0;
  return width;
}

/* after is the decoded offset immediately following a complete member.
 * An active nonterminal hyphen there introduces a range. */
static SHELL_NONNULL(1) bool conditional_range_follows(
    const conditional_set_pattern_t *p, size_t after) {
  return p->length - after >= 2 && p->bytes[after] == '-' &&
         !p->quoted[after] &&
         !(p->bytes[after + 1] == ']' && !p->quoted[after + 1]);
}

/* Parse either a raw wide scalar or an active collating-symbol spelling
 * after a checked range separator. Equal endpoints are required by the caller.
 */
static SHELL_NONNULL(1, 5) size_t
    case_wide_range_endpoint(const conditional_set_pattern_t *p, size_t start,
                             size_t end, size_t width, bool *named) {
  if (start >= end)
    return 0;
  *named = end - start >= 2u && p->bytes[start] == '[' &&
           p->bytes[start + 1u] == '.' && !p->quoted[start] &&
           !p->quoted[start + 1u];
  size_t scalar = start + (*named ? 2u : 0u);
  if (scalar >= end || width > end - scalar ||
      conditional_utf8_literal_width(p, scalar) != width)
    return 0;
  if (*named) {
    size_t tail = scalar + width;
    if (end - tail < 2u || p->quoted[scalar] || p->bytes[tail] != '.' ||
        p->bytes[tail + 1u] != ']' || p->quoted[tail] || p->quoted[tail + 1u])
      return 0;
  }
  return scalar;
}

/* start is an active outer '['. There is no set terminator if the last
 * active closing bracket is before this opener or is its first member
 * (after optional negation). Quote removal has already recorded provenance,
 * so protected negation markers are ordinary members. */
static SHELL_NONNULL(1) bool conditional_unclosed_opener(
    const conditional_set_pattern_t *p, size_t start) {
  if (start >= p->after_last_close)
    return true;
  size_t first = start + 1;
  if (!p->quoted[first] && (p->bytes[first] == '!' || p->bytes[first] == '^'))
    ++first;
  /* after_last_close identifies an unprotected ']' by construction. */
  return first + 1 == p->after_last_close;
}

/* start is an active inner "[:" opener. Accept only complete, unprotected
 * names from Bash's character class namespace. Return the decoded offset
 * after ":]", or zero for an unsupported name or framing. Class membership
 * is not evaluated here: LC_CTYPE belongs to the executor. */
static SHELL_NONNULL(1) size_t
    conditional_class_end(const conditional_set_pattern_t *p, size_t start) {
  static const char *const names[] = {
      "alnum", "alpha", "ascii", "blank", "cntrl", "digit", "graph",
      "lower", "print", "punct", "space", "upper", "word",  "xdigit"};
  size_t name = start + 2, i = name;
  while (i < p->length && !p->quoted[i] && p->bytes[i] >= 'a' &&
         p->bytes[i] <= 'z')
    ++i;
  if (p->length - i < 2 || p->quoted[i] || p->quoted[i + 1] ||
      p->bytes[i] != ':' || p->bytes[i + 1] != ']')
    return 0;
  for (size_t j = 0; j < sizeof(names) / sizeof(*names); ++j)
    if (strlen(names[j]) == i - name &&
        !memcmp(p->bytes + name, names[j], i - name))
      return i + 2;
  return 0;
}

/* start is an active inner "[=" or "[." opener. Restrict both symbols to
 * a single unprotected printable ASCII byte from the shell-word-safe
 * alphabet below with matching active closing delimiters. Keep direct
 * bracket bytes outside this subset: nested-bracket skipping after a match
 * has additional structural behavior. Quote, escape, blank and shell-operator
 * bytes are also excluded; the portable named spellings remain available.
 * Bash 5.3's collating-symbol lookup maps these to the same
 * character; as standalone members (not range endpoints) they compare by
 * character equality with nocasematch disabled. Equivalence membership,
 * in contrast, belongs to the executor. The reference Bash 5.3 closes
 * the set even after an unsuccessful equivalence match; the preceding 5.2
 * matcher could consume later atoms. */
static SHELL_NONNULL(1, 2) size_t
    conditional_single_symbol_end(const unsigned char *bytes,
                                  const bool *quoted, size_t length,
                                  size_t start, unsigned char marker) {
  if (length - start < 5 ||
      !(shell_ascii_alnum(bytes[start + 2]) ||
        strchr("!#$%*+,-./:=?@^_{}~", bytes[start + 2])) ||
      quoted[start + 2] || quoted[start + 3] || quoted[start + 4] ||
      bytes[start + 3] != marker || bytes[start + 4] != ']')
    return 0;
  return start + 5;
}

/* Bash 5.3 resolves both collating symbols and equivalence-class names
 * through its fixed portable character namespace. Lookup is independent
 * of LC_COLLATE; equivalence membership itself is not. Admit complete
 * unprotected spellings mapping to non-NUL ASCII, not arbitrary locale
 * names. On success write the character and return the decoded offset
 * after the matching marker and closing bracket. Only the collating path
 * may project the character into an exact member or range endpoint.
 * The bounded decoded RHS limits the name scan and pool. */
static SHELL_NONNULL(1, 2, 6) size_t
    conditional_symbol_span_end(const unsigned char *bytes, const bool *quoted,
                                size_t length, size_t start,
                                unsigned char marker, unsigned char *member) {
  size_t after =
      conditional_single_symbol_end(bytes, quoted, length, start, marker);
  if (after) {
    *member = bytes[start + 2];
    return after;
  }
  /* Keep these in ASCII lexicographic order for binary search. */
  static const struct {
    const char *name;
    unsigned char byte;
  } named[] = {
      {"ACK", 0x06},
      {"BS", 0x08},
      {"CAN", 0x18},
      {"CR", 0x0d},
      {"DC1", 0x11},
      {"DC2", 0x12},
      {"DC3", 0x13},
      {"DC4", 0x14},
      {"DEL", 0x7f},
      {"DLE", 0x10},
      {"EM", 0x19},
      {"ENQ", 0x05},
      {"EOT", 0x04},
      {"ESC", 0x1b},
      {"ETB", 0x17},
      {"ETX", 0x03},
      {"FF", 0x0c},
      {"FS", 0x1c},
      {"GS", 0x1d},
      {"HT", 0x09},
      {"IS1", 0x1f},
      {"IS2", 0x1e},
      {"IS3", 0x1d},
      {"IS4", 0x1c},
      {"LF", 0x0a},
      {"NAK", 0x15},
      {"RS", 0x1e},
      {"SI", 0x0f},
      {"SO", 0x0e},
      {"SOH", 0x01},
      {"STX", 0x02},
      {"SUB", 0x1a},
      {"SYN", 0x16},
      {"US", 0x1f},
      {"VT", 0x0b},
      {"alert", 0x07},
      {"ampersand", 0x26},
      {"apostrophe", 0x27},
      {"asterisk", 0x2a},
      {"backslash", 0x5c},
      {"backspace", 0x08},
      {"carriage-return", 0x0d},
      {"circumflex", 0x5e},
      {"circumflex-accent", 0x5e},
      {"colon", 0x3a},
      {"comma", 0x2c},
      {"commercial-at", 0x40},
      {"dash", 0x2d},
      {"dollar-sign", 0x24},
      {"eight", 0x38},
      {"equals-sign", 0x3d},
      {"exclamation-mark", 0x21},
      {"five", 0x35},
      {"form-feed", 0x0c},
      {"four", 0x34},
      {"full-stop", 0x2e},
      {"grave-accent", 0x60},
      {"greater-than-sign", 0x3e},
      {"hyphen", 0x2d},
      {"hyphen-minus", 0x2d},
      {"left-brace", 0x7b},
      {"left-curly-bracket", 0x7b},
      {"left-parenthesis", 0x28},
      {"left-square-bracket", 0x5b},
      {"less-than-sign", 0x3c},
      {"minus", 0x2d},
      {"newline", 0x0a},
      {"nine", 0x39},
      {"number-sign", 0x23},
      {"one", 0x31},
      {"percent-sign", 0x25},
      {"period", 0x2e},
      {"plus-sign", 0x2b},
      {"question-mark", 0x3f},
      {"quotation-mark", 0x22},
      {"reverse-solidus", 0x5c},
      {"right-brace", 0x7d},
      {"right-curly-bracket", 0x7d},
      {"right-parenthesis", 0x29},
      {"right-square-bracket", 0x5d},
      {"semicolon", 0x3b},
      {"seven", 0x37},
      {"six", 0x36},
      {"slash", 0x2f},
      {"solidus", 0x2f},
      {"space", 0x20},
      {"tab", 0x09},
      {"three", 0x33},
      {"tilde", 0x7e},
      {"two", 0x32},
      {"underscore", 0x5f},
      {"vertical-line", 0x7c},
      {"vertical-tab", 0x0b},
      {"zero", 0x30},
  };
  size_t name = start + 2, i = name;
  while (i < length && !quoted[i] &&
         (shell_ascii_alnum(bytes[i]) || bytes[i] == '-'))
    ++i;
  if (length - i < 2 || quoted[i] || quoted[i + 1] || bytes[i] != marker ||
      bytes[i + 1] != ']')
    return 0;
  size_t first = 0, end = sizeof(named) / sizeof(*named);
  size_t name_len = i - name;
  while (first < end) {
    size_t mid = first + (end - first) / 2;
    const char *key = named[mid].name;
    int order = strncmp((const char *)bytes + name, key, name_len);
    if (!order) {
      if (!key[name_len]) {
        *member = named[mid].byte;
        return i + 2;
      }
      order = -1;
    }
    if (order < 0)
      end = mid;
    else
      first = mid + 1;
  }
  return 0;
}

static SHELL_NONNULL(1, 4) size_t
    conditional_symbol_end(const conditional_set_pattern_t *p, size_t start,
                           unsigned char marker, unsigned char *member) {
  return conditional_symbol_span_end(p->bytes, p->quoted, p->length, start,
                                     marker, member);
}

/* Admit a nonempty list of non-NUL ASCII or strict UTF-8 members,
 * optionally complemented by one active leading '!' or '^'. Only an unprotected
 * marker as the first decoded byte after '[' is consumed as negation. A
 * protected leading marker or any subsequent marker is a member. Stars and
 * question marks inside a set are members even when unquoted; only the outer
 * pattern uses them as wildcards. A hyphen is literal when protected or at
 * either edge of the member list (after any negation marker). An active
 * interior hyphen can introduce a locale-dependent range. Bash checks endpoint
 * order in the effective executor collation; a range reversed in that order is
 * ignored without discarding other members. Admit nonoverlapping ranges with
 * non-NUL ASCII or strict UTF-8 literal endpoints (or supported collating
 * symbols) in either byte order, interspersed with ordinary members. The range
 * hyphen itself must be unprotected; control and structural endpoints ('[',
 * ']', '-', and '\') must be protected, as must shell word delimiters. A range
 * consumes both endpoints; a chained interior hyphen without a new left
 * endpoint is unsupported. Project the entire locale-dependent set (including
 * any negation) to one unconstrained character for a may-match proof. A closing
 * bracket is a member when protected or first in the member list (after any
 * negation); every later unprotected closing bracket terminates the set. An
 * opening bracket inside the member list is literal unless followed by an
 * active ':', '.' or '=' (with both bytes unprotected), which can start a
 * nested POSIX character class, collating symbol or equivalence class. Accept
 * complete named classes and single shell-word-safe ASCII or supported
 * named ASCII equivalence classes and collating symbols alongside ordinary
 * members and ranges. A collating symbol may also be a range endpoint; its
 * projected byte does not determine locale membership. Other spellings and
 * incomplete nested openers remain unsupported. Those punctuation bytes are
 * otherwise literal members. Shell word delimiters and syntax characters must
 * be protected by the existing word grammar; control members (including DEL)
 * must be protected. Source-byte admission is unchanged. Do not interpret a
 * decoded backslash as a second escape operator. Literal non-ASCII members must
 * be complete strict UTF-8 scalar encodings, with uniform quote provenance
 * within each encoding. C/POSIX may interpret their bytes as distinct members,
 * while UTF-8 interprets each scalar as a member. In a range, the adjacent
 * endpoint bytes can likewise differ from the scalar endpoints used in a UTF-8
 * locale. Overapproximate the entire set with one unconstrained character.
 * Outer UTF-8 literals instead retain their decoded bytes as exact literal
 * atoms; the shared matcher groups complete scalars in UTF-8 mode. Non-ASCII
 * nested symbols remain unsupported. The entire decoded RHS is bounded by the
 * existing scalar-pattern limit. An active '[' after the last active closing
 * bracket, or whose first member (after optional negation) is the last active
 * closing bracket, cannot open a complete set. Admit it literally and continue
 * scanning the tail for ordinary literals, stars and questions. A protected ']'
 * cannot terminate this tail. Keep active hyphens and nested special openers in
 * the unmatched tail outside this subset: their malformed range/subbracket
 * paths are distinct from the simple missing-terminator fallback. Do not
 * recover from a failed complete set compilation. The preexisting no-set path
 * is unchanged. Static only: comparison_rhs has already excluded dynamic
 * syntax. */
static SHELL_NONNULL(1, 3) bool conditional_set_compile(
    const char *word, size_t length, conditional_set_pattern_t *p) {
  *p = (conditional_set_pattern_t){0};
  if (!shell_source_visit_quoted_word_policy(word, length, conditional_set_byte,
                                             p, true) ||
      !shell_source_work_charge(p->length))
    return false;
  bool has_set = false, unmatched_tail = false;
  size_t member_count = 0;
  for (size_t i = 0; i < p->length; ++i) {
    unsigned char c = p->bytes[i];
    if (c >= 128) {
      size_t width = conditional_utf8_literal_width(p, i);
      if (!width)
        return false;
      for (size_t j = 0; j < width; ++j)
        p->atoms[p->count++] =
            (shell_scalar_pattern_atom_t){.literal = p->bytes[i + j]};
      i += width - 1;
      continue;
    }
    shell_scalar_pattern_atom_t atom = {.literal = c};
    if (!p->quoted[i]) {
      if (unmatched_tail && c == '-')
        return false;
      if (c == '*' || c == '?') {
        atom.kind = c;
        if (c == '*' && p->count && p->atoms[p->count - 1].kind == '*')
          continue;
      } else if (c == '[' && conditional_unclosed_opener(p, i)) {
        /* No set terminator: this opener is literal. Do not reinterpret
         * an unfinished nested POSIX construct as simple text. */
        if (unmatched_tail && i + 1 < p->length && !p->quoted[i + 1] &&
            strchr(":.=", p->bytes[i + 1]))
          return false;
        unmatched_tail = true;
      } else if (c == '[') {
        ++i;
        if (i < p->length && !p->quoted[i] &&
            (p->bytes[i] == '!' || p->bytes[i] == '^')) {
          atom.negate = true;
          ++i;
        }
        size_t first = i, member_start = member_count;
        bool locale_dependent = false;
        while (i < p->length) {
          unsigned char member = p->bytes[i];
          size_t after_member = i + 1;
          bool collating = false;
          bool utf8_member = member >= 128;
          if (utf8_member) {
            size_t width = conditional_utf8_literal_width(p, i);
            if (!width)
              return false;
            after_member = i + width;
            locale_dependent = true;
          }
          /* A protected closing bracket is an ordinary member and may
           * also be a range endpoint. An active initial closing bracket
           * is a literal member only; subsequent active ones close the set. */
          if (member == ']' && !p->quoted[i] && i != first)
            break;
          if (member == '[' && !p->quoted[i] && i + 1 < p->length &&
              !p->quoted[i + 1]) {
            unsigned char marker = p->bytes[i + 1];
            if (marker == ':' || marker == '=' || marker == '.') {
              size_t after =
                  marker == ':' ? conditional_class_end(p, i)
                                : conditional_symbol_end(p, i, marker, &member);
              if (!after)
                return false;
              if (marker == '.') {
                collating = true;
                after_member = after;
              } else {
                locale_dependent = true;
                /* Classes and equivalence classes cannot be endpoints. */
                i = after;
                continue;
              }
            }
          }
          if (!collating && !utf8_member) {
            if ((member < 0x20 || member == 0x7f) && !p->quoted[i])
              return false;
            if (member == '-' && !p->quoted[i] && i != first &&
                !(i + 1 < p->length && p->bytes[i + 1] == ']' &&
                  !p->quoted[i + 1]))
              return false;
            if (!p->quoted[i] && strchr(" |&;<>()\\", member))
              return false;
          }
          /* Consume complete endpoints, including collating-symbol framing.
           * A terminal active hyphen is literal. A projected punctuation or
           * control byte is never reinterpreted as a pattern operator.
           * Only an unprotected source hyphen introduces a range. */
          if (conditional_range_follows(p, after_member)) {
            size_t right = after_member + 1, after_right = right + 1;
            unsigned char endpoint = p->bytes[right];
            if (!collating && !utf8_member &&
                !conditional_ascii_range_endpoint(member, p->quoted[i]))
              return false;
            if (endpoint >= 128) {
              size_t width = conditional_utf8_literal_width(p, right);
              if (!width)
                return false;
              after_right = right + width;
            } else if (endpoint == '[' && !p->quoted[right] &&
                       right + 1 < p->length && !p->quoted[right + 1] &&
                       p->bytes[right + 1] == '.') {
              after_right = conditional_symbol_end(p, right, '.', &endpoint);
              if (!after_right)
                return false;
            } else if (!conditional_ascii_range_endpoint(endpoint,
                                                         p->quoted[right]))
              return false;
            locale_dependent = true;
            i = after_right;
            continue;
          }
          if (!utf8_member)
            p->members[member_count++] = member;
          i = after_member;
        }
        if (i == first || i == p->length || p->quoted[i] || p->bytes[i] != ']')
          return false;
        if (locale_dependent) {
          atom = (shell_scalar_pattern_atom_t){.kind = '?'};
          p->has_locale_set = true;
        } else {
          atom.kind = '[';
          atom.set = (const char *)p->members + member_start;
          atom.set_length = member_count - member_start;
        }
        has_set = true;
      } else if (c == '(' || c == ')')
        return false;
    }
    p->atoms[p->count++] = atom;
  }
  return has_set;
}

typedef struct {
  unsigned char *bytes;
  size_t length, prefix_length, capacity;
  shell_source_glob_scan_t brackets;
  bool has_star, previous_star, needs_extended;
} case_pattern_builder_t;

static SHELL_NONNULL(3) bool case_pattern_byte(unsigned char byte, bool quoted,
                                               void *context) {
  SHELL_SOURCE_WORD_SCAN(1);
  case_pattern_builder_t *builder = context;
  if (shell_source_work_exhausted())
    return false;
  if (!static_pattern_byte_supported(&builder->brackets, byte, quoted)) {
    builder->needs_extended = !quoted && byte == ']';
    return false;
  }
  if (!quoted && byte == '?') {
    builder->needs_extended = true;
    return false;
  }
  if (!quoted && byte == '*') {
    if (builder->previous_star)
      return true;
    if (builder->has_star) {
      builder->needs_extended = true;
      return false;
    }
    builder->has_star = builder->previous_star = true;
    builder->prefix_length = builder->length;
  } else {
    builder->previous_star = false;
    if (builder->length == builder->capacity)
      return false;
    if (builder->bytes)
      builder->bytes[builder->length] = byte;
    builder->length++;
  }
  return true;
}

static SHELL_NONNULL(1, 3) bool case_pattern_project(
    const char *word, size_t length, case_pattern_builder_t *builder) {
  return !shell_source_word_has_dynamic_syntax_in_context(
             word, length, SHELL_SOURCE_WORD_CASE) &&
         shell_source_visit_quoted_word_policy(word, length, case_pattern_byte,
                                               builder, true);
}

bool shell_case_pattern_compile(const char *word, size_t length,
                                unsigned char *storage,
                                shell_case_pattern_t *out) {
  case_pattern_builder_t builder = {.bytes = storage, .capacity = length};
  if (shell_source_resource_error() != SHELL_OK ||
      !case_pattern_project(word, length, &builder) ||
      shell_source_resource_error() != SHELL_OK)
    return false;
  size_t prefix = builder.has_star ? builder.prefix_length : builder.length;
  *out = (shell_case_pattern_t){storage, prefix, builder.length - prefix,
                                builder.has_star};
  return true;
}

/* Charge each examined byte. Length checks run before any access to a
 * possibly empty subject or pattern. */
static bool case_pattern_run_matches(const unsigned char *run, size_t length,
                                     const char *subject) {
  for (size_t i = 0; i < length; ++i) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted() || run[i] != (unsigned char)subject[i])
      return false;
  }
  return true;
}

bool shell_case_pattern_matches(const shell_case_pattern_t *pattern,
                                const char *subject, size_t length) {
  if (shell_source_resource_error() != SHELL_OK ||
      pattern->prefix_length > length ||
      pattern->suffix_length > length - pattern->prefix_length ||
      (!pattern->has_star && pattern->prefix_length != length))
    return false;
  return case_pattern_run_matches(pattern->bytes, pattern->prefix_length,
                                  subject) &&
         (!pattern->suffix_length ||
          case_pattern_run_matches(pattern->bytes + pattern->prefix_length,
                                   pattern->suffix_length,
                                   subject + length - pattern->suffix_length));
}

static SHELL_NONNULL(1, 7) bool match_pattern(const pattern_unit_t *units,
                                              size_t count, size_t first,
                                              size_t last_star,
                                              const char *data, size_t length,
                                              size_t *prefix);

static SHELL_NONNULL(1) bool match_questions(const pattern_unit_t *units,
                                             size_t count, size_t first,
                                             size_t last, const char *data,
                                             size_t length, bool utf8);

static SHELL_NONNULL(1) bool question_pattern_valid_utf8(
    const pattern_unit_t *units, size_t count);

typedef struct {
  pattern_builder_t pattern;
  bool non_ascii, bare_open;
} case_extended_builder_t;

static SHELL_NONNULL(3) bool case_extended_byte(unsigned char byte, bool quoted,
                                                void *context) {
  case_extended_builder_t *builder = context;
  if (!quoted) {
    /* Bash matches an opener literally when no closing bracket follows.
     * Leave any possible bracket expression to its dedicated admission. */
    if (byte == '(' || byte == ')' || (builder->bare_open && byte == ']'))
      return false;
    builder->bare_open |= byte == '[';
  }
  builder->non_ascii |= byte >= 128;
  return byte && pattern_byte(byte, quoted, &builder->pattern);
}

enum {
  CASE_MATCH_BYTE_MODE = 1u,
  CASE_MATCH_UTF8_MODE = 2u,
  CASE_MATCH_BOTH_MODES = CASE_MATCH_BYTE_MODE | CASE_MATCH_UTF8_MODE,
};

/* POSIX LC_CTYPE fixes digit to the ten portable decimal characters.
 * Unlike xdigit and other classes, it cannot add locale-specific members.
 * Restrict this proof to a complete class term, outside any range. */
static SHELL_NONNULL(1) bool case_explicit_digit_class(
    const conditional_set_pattern_t *p, size_t at) {
  static const char spelling[] = "[:digit:]";
  size_t count = sizeof(spelling) - 1u;
  if (count > p->length - at || memcmp(p->bytes + at, spelling, count))
    return false;
  for (size_t i = 0; i < count; ++i)
    if (p->quoted[at + i])
      return false;
  return true;
}

/* Sets use ASCII members or the portable digit class; literal runs outside
 * sets can include UTF-8. Do not inherit locale approximations from [[ ]]. */
/* An active [. may name one unquoted strict UTF-8 scalar. In byte
 * mode its multibyte name is not a portable collating symbol. */
static SHELL_NONNULL(1, 3) size_t
    case_wide_collating_end(const conditional_set_pattern_t *p, size_t start,
                            size_t *width_out) {
  size_t scalar = start + 2u;
  if (scalar >= p->length || p->quoted[scalar] || p->bytes[scalar] < 128u)
    return 0;
  size_t width = conditional_utf8_literal_width(p, scalar);
  size_t tail = scalar + width;
  if (!width || p->length - tail < 2u || p->bytes[tail] != '.' ||
      p->bytes[tail + 1u] != ']' || p->quoted[tail] || p->quoted[tail + 1u] ||
      conditional_range_follows(p, tail + 2u))
    return 0;
  *width_out = width;
  return tail + 2u;
}

static SHELL_NONNULL(1) bool case_compile_explicit_sets(
    conditional_set_pattern_t *p) {
  size_t members = 0;
  bool has_set = false;
  for (size_t i = 0; i < p->length; ++i) {
    unsigned char byte = p->bytes[i];
    shell_scalar_pattern_atom_t atom = {.literal = byte};
    if (!p->quoted[i]) {
      if (byte == '(' || byte == ')')
        return false;
      if (byte == '*' || byte == '?') {
        atom.kind = byte;
        /* A run of active stars has the same language as one. Compact
         * at a top-level atom boundary so raw set offsets remain valid. */
        if (byte == '*') {
          size_t after = i + 1u;
          while (after < p->length && !p->quoted[after] &&
                 p->bytes[after] == '*')
            ++after;
          if (after > i + 1u) {
            size_t tail = p->length - after;
            size_t removed = after - i - 1u;
            if (!shell_source_work_charge(removed + 2u * tail))
              return false;
            memmove(p->bytes + i + 1u, p->bytes + after, tail);
            memmove(p->quoted + i + 1u, p->quoted + after,
                    tail * sizeof p->quoted[0]);
            if (p->after_last_close > after)
              p->after_last_close -= removed;
            p->length -= removed;
          }
        }
      } else if (byte == '[' && !conditional_unclosed_opener(p, i)) {
        size_t first = members;
        ++i;
        if (i < p->length && !p->quoted[i] &&
            (p->bytes[i] == '!' || p->bytes[i] == '^')) {
          atom.negate = true;
          ++i;
        }
        static const char digits[] = "0123456789";
        const size_t class_bytes = sizeof("[:digit:]") - 1u;
        /* Keep the standalone case borrowing its constant member list. */
        if (case_explicit_digit_class(p, i) && i + class_bytes < p->length &&
            !p->quoted[i + class_bytes] && p->bytes[i + class_bytes] == ']') {
          atom.kind = '[';
          atom.set = digits;
          atom.set_length = sizeof(digits) - 1u;
          p->atoms[p->count++] = atom;
          has_set = true;
          i += class_bytes; /* Skip through the outer close. */
          continue;
        }
        size_t first_member = i;
        bool digit_seen = false;
        for (; i < p->length; ++i) {
          byte = p->bytes[i];
          if (!p->quoted[i] && byte == ']' && i != first_member)
            break;
          if (byte >= 128) {
            /* Neither a byte of a UTF-8 member nor its code point can
             * equal an ASCII selector unit. Keep this proof ASCII-only. */
            size_t width = conditional_utf8_literal_width(p, i);
            if (!width || !shell_source_work_charge(width))
              return false;
            size_t stop = i + width;
            if (conditional_range_follows(p, stop)) {
              size_t rhs = stop + 1u;
              if (conditional_utf8_literal_width(p, rhs) != width ||
                  memcmp(p->bytes + i, p->bytes + rhs, width) ||
                  !shell_source_work_charge(width + 1u))
                return false;
              for (size_t j = 0; j < width; ++j)
                if (p->quoted[i + j] != p->quoted[i] ||
                    p->quoted[rhs + j] != p->quoted[rhs])
                  return false;
              stop = rhs + width;
            }
            p->has_nonascii_set = true;
            i = stop - 1u;
            continue;
          }
          if (byte == '[' && case_explicit_digit_class(p, i)) {
            if (!digit_seen) {
              /* The ten digits use one more byte than their spelling;
               * the set opener supplies that byte in the decoded bound. */
              memcpy(p->members + members, digits, sizeof(digits) - 1u);
              members += sizeof(digits) - 1u;
            }
            digit_seen = true;
            i += class_bytes - 1u; /* Skip through the inner close only. */
            continue;
          }
          if (byte == '[' && !p->quoted[i] && i + 1u < p->length &&
              !p->quoted[i + 1u] && p->bytes[i + 1u] == '.') {
            unsigned char member;
            size_t after = conditional_symbol_end(p, i, '.', &member);
            if (!after) {
              size_t width;
              after = case_wide_collating_end(p, i, &width);
              if (!after || !shell_source_work_charge(after - i))
                return false;
              p->has_nonascii_set = true;
              i = after - 1u;
              continue;
            }
            if (conditional_range_follows(p, after) ||
                members == sizeof(p->members))
              return false;
            p->members[members++] = member;
            i = after - 1u;
            continue;
          }
          /* Equal raw ASCII endpoints define a singleton in both modes. */
          if (conditional_range_follows(p, i + 1u) &&
              p->bytes[i + 2u] == byte &&
              (shell_ascii_alnum(byte) || shell_ascii_in("_.:/", byte) ||
               (p->quoted[i] && p->quoted[i + 2u] &&
                shell_ascii_in("+@?*", byte)))) {
            if (members == sizeof p->members || !shell_source_work_charge(2u))
              return false;
            p->members[members++] = byte;
            i += 2u;
            continue;
          }
          /* A first closing bracket and edge hyphens are literal members.
           * Do not interpret an interior hyphen as a locale range. */
          bool edge_hyphen =
              i == first_member || (i + 1u < p->length && !p->quoted[i + 1u] &&
                                    p->bytes[i + 1u] == ']');
          bool subbracket = byte == '[' && !p->quoted[i] &&
                            i + 1u < p->length &&
                            strchr(":=.", p->bytes[i + 1u]);
          bool protected_space = p->quoted[i] && (byte == ' ' || byte == '\t' ||
                                                  byte == '\n' || byte == '\r');
          if ((byte < 33 && !protected_space) || byte > 126 || subbracket ||
              (!p->quoted[i] &&
               (byte == '\\' || (byte == '-' && !edge_hyphen))))
            return false;
          if (members == sizeof(p->members))
            return false;
          p->members[members++] = byte;
        }
        if (i == p->length || i == first_member)
          return false;
        atom.kind = '[';
        atom.set = (const char *)p->members + first;
        atom.set_length = members - first;
        has_set = true;
      }
    }
    p->atoms[p->count++] = atom;
  }
  if (!has_set)
    return false;
  /* Scalar matching groups a high literal's bytes only within a run.
   * Check each code point even when only admitting an unknown selector. */
  for (size_t i = 0; i < p->count;) {
    const shell_scalar_pattern_atom_t *a = &p->atoms[i];
    if (!shell_source_work_charge(1))
      return false;
    if (a->kind || a->literal < 128) {
      ++i;
      continue;
    }
    char utf8[4];
    size_t n = 0;
    while (n < sizeof(utf8) && n < p->count - i && !a[n].kind) {
      utf8[n] = (char)a[n].literal;
      ++n;
    }
    if (!shell_source_work_charge(n))
      return false;
    size_t width = shell_scalar_utf8_width(utf8, n);
    if (!width)
      return false;
    i += width;
  }
  return true;
}

/* Prove membership only for bytes the locale contract requires. A
 * different known byte is unsupported, not evidence of nonmembership. */
static SHELL_NONNULL(1, 5) shell_case_match_t
    case_required_class_match(const conditional_set_pattern_t *p,
                              const char *subject, size_t subject_length,
                              bool *recognized, unsigned *modes) {
  static const struct {
    const char *term, *members;
  } classes[] = {
      {"[:blank:]", " \t"},
      {"[:cntrl:]", ""},
      {"[:punct:]", ""},
      {"[:digit:]", "0123456789"},
      {"[:space:]", " \t\n\v\f\r"},
      {"[:lower:]", "abcdefghijklmnopqrstuvwxyz"},
      {"[:upper:]", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
      {"[:alnum:]",
       "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"},
      {"[:alpha:]", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"},
      {"[:graph:]",
       "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"},
      {"[:print:]",
       " 0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"},
      {"[:word:]",
       "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz"},
      {"[:xdigit:]", "0123456789ABCDEFabcdef"},
  };
  /* Inert literal affixes force the one remaining selector unit.
   * Strict UTF-8 affixes reserve complete characters in either mode. */
  size_t left = 0, right = p->length;
  while (
      left < right &&
      ((p->quoted[left] && ((p->bytes[left] >= 32u && p->bytes[left] < 127u) ||
                            shell_ascii_in("\t\n\r", p->bytes[left]))) ||
       shell_ascii_alnum(p->bytes[left]) ||
       (shell_ascii_in("_.:/-+%", p->bytes[left]) || p->bytes[left] >= 128u)))
    ++left;
  while (right > left &&
         ((p->quoted[right - 1u] &&
           ((p->bytes[right - 1u] >= 32u && p->bytes[right - 1u] < 127u) ||
            shell_ascii_in("\t\n\r", p->bytes[right - 1u]))) ||
          shell_ascii_alnum(p->bytes[right - 1u]) ||
          (shell_ascii_in("_.:/-+%", p->bytes[right - 1u]) ||
           p->bytes[right - 1u] >= 128u)))
    --right;
  if (right - left < 4u || p->bytes[left] != '[' || p->bytes[right - 1u] != ']')
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  for (size_t i = 0; i < p->length;) {
    if (i == left) {
      i = right;
      continue;
    }
    if (p->bytes[i] < 128u) {
      ++i;
      continue;
    }
    size_t width = conditional_utf8_literal_width(p, i);
    if (!width || (i < left && width > left - i))
      return SHELL_CASE_UNSUPPORTED_PATTERN;
    i += width;
  }
  if (p->quoted[left] || p->quoted[right - 1u])
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  bool negate = !p->quoted[left + 1u] &&
                (p->bytes[left + 1u] == '!' || p->bytes[left + 1u] == '^');
  size_t first = left + 1u + negate;
  size_t end = right - 1u;
  bool has_class = false, witness = false, excluded = true;
  bool utf8_witness = false, has_wide_symbol = false;
  bool inexact_member = false;
  unsigned char byte =
      subject && subject_length == left + p->length - right + 1u
          ? (unsigned char)subject[left]
          : 0;
  for (size_t at = first; at < end;) {
    unsigned char item = p->bytes[at];
    if (at + 2u < end && conditional_range_follows(p, at + 1u) &&
        p->bytes[at + 2u] == item &&
        (shell_ascii_alnum(item) || shell_ascii_in("_.:/", item) ||
         (p->quoted[at] && p->quoted[at + 2u] &&
          shell_ascii_in("+@?*", item)))) {
      if (!shell_source_work_charge(2u))
        return SHELL_CASE_MATCH_LIMIT;
      witness |= byte == item;
      at += 3u;
      continue;
    }
    bool plain_open = item == '[' && !shell_ascii_in(":.=", p->bytes[at + 1u]);
    if (shell_ascii_alnum(item) || shell_ascii_in("_.:/*?", item) ||
        plain_open || (!p->quoted[at] && item == ']' && at == first) ||
        (item == '-' && (at == first || at + 1u == end)) ||
        (p->quoted[at] && shell_ascii_in("[]-!^ \t\n\r\\", item))) {
      witness |= byte == item;
      ++at;
      continue;
    }
    if (item == '[' && !p->quoted[at] && at + 1u < end &&
        p->bytes[at + 1u] == '=' && !p->quoted[at + 1u]) {
      unsigned char member;
      size_t after = conditional_symbol_end(p, at, '=', &member);
      if (!after) {
        size_t scalar = at + 2u;
        if (scalar >= end || p->quoted[scalar] || p->bytes[scalar] < 128u)
          return SHELL_CASE_UNSUPPORTED_PATTERN;
        size_t width = conditional_utf8_literal_width(p, scalar);
        size_t tail = scalar + width;
        if (!width || tail > end || end - tail < 2u || p->bytes[tail] != '=' ||
            p->bytes[tail + 1u] != ']' || p->quoted[tail] ||
            p->quoted[tail + 1u] || conditional_range_follows(p, tail + 2u))
          return SHELL_CASE_UNSUPPORTED_PATTERN;
        if (!shell_source_work_charge(width))
          return SHELL_CASE_MATCH_LIMIT;
        /* Bash collwcsym treats a literal wide scalar as itself and
         * charcmp_wc returns equality for identical scalars. */
        size_t affix = left + p->length - right;
        utf8_witness |= subject && subject_length >= affix &&
                        subject_length - affix == width &&
                        !memcmp(subject + left, p->bytes + scalar, width);
        excluded = false;
        inexact_member = true;
        has_class = true;
        at = tail + 2u;
        continue;
      }
      if (after > end || conditional_range_follows(p, after))
        return SHELL_CASE_UNSUPPORTED_PATTERN;
      /* Bash charcmp and charcmp_wc accept identical values before
       * consulting collation. A different byte might
       * collate equally in the executor's locale, so cannot prove absence. */
      witness |= byte == member;
      excluded = false;
      inexact_member = true;
      has_class = true;
      at = after;
      continue;
    }
    if (item == '[' && !p->quoted[at] && at + 1u < end &&
        p->bytes[at + 1u] == '.' && !p->quoted[at + 1u]) {
      unsigned char member;
      size_t after = conditional_symbol_end(p, at, '.', &member);
      if (!after) {
        size_t scalar = at + 2u;
        if (scalar >= end || p->quoted[scalar] || p->bytes[scalar] < 128u)
          return SHELL_CASE_UNSUPPORTED_PATTERN;
        size_t width = conditional_utf8_literal_width(p, scalar);
        size_t tail = scalar + width;
        if (!width || tail > end || end - tail < 2u || p->bytes[tail] != '.' ||
            p->bytes[tail + 1u] != ']' || p->quoted[tail] ||
            p->quoted[tail + 1u])
          return SHELL_CASE_UNSUPPORTED_PATTERN;
        size_t stop = tail + 2u;
        bool range = conditional_range_follows(p, stop);
        if (range) {
          bool named_rhs;
          size_t rhs =
              case_wide_range_endpoint(p, stop + 1u, end, width, &named_rhs);
          if (!rhs || memcmp(p->bytes + scalar, p->bytes + rhs, width))
            return SHELL_CASE_UNSUPPORTED_PATTERN;
          for (size_t j = 0; j < width; ++j)
            if (p->quoted[scalar + j] || p->quoted[rhs + j])
              return SHELL_CASE_UNSUPPORTED_PATTERN;
          if (!shell_source_work_charge(width + (named_rhs ? 5u : 1u)))
            return SHELL_CASE_MATCH_LIMIT;
          stop = rhs + width + (named_rhs ? 2u : 0u);
          inexact_member = true;
          excluded = false;
        }
        if (!shell_source_work_charge(width))
          return SHELL_CASE_MATCH_LIMIT;
        size_t affix = left + p->length - right;
        utf8_witness |= subject && subject_length >= affix &&
                        subject_length - affix == width &&
                        !memcmp(subject + left, p->bytes + scalar, width);
        has_class = true;
        has_wide_symbol = true;
        at = stop;
        continue;
      }
      if (after > end)
        return SHELL_CASE_UNSUPPORTED_PATTERN;
      if (conditional_range_follows(p, after)) {
        size_t rhs = after + 1u;
        if (rhs + 1u >= end || p->quoted[rhs] || p->quoted[rhs + 1u] ||
            p->bytes[rhs] != '[' || p->bytes[rhs + 1u] != '.')
          return SHELL_CASE_UNSUPPORTED_PATTERN;
        unsigned char endpoint;
        size_t stop = conditional_symbol_end(p, rhs, '.', &endpoint);
        if (!stop || stop > end || endpoint != member)
          return SHELL_CASE_UNSUPPORTED_PATTERN;
        if (!shell_source_work_charge(stop - after))
          return SHELL_CASE_MATCH_LIMIT;
        after = stop;
        has_class = true;
        excluded = false;
        inexact_member = true;
      }
      witness |= byte == member;
      at = after;
      continue;
    }
    /* A strict UTF-8 literal member can never equal an ASCII unit.
     * Non-ASCII selectors still need the separate dual-mode proof. */
    if (item >= 128u) {
      size_t width = conditional_utf8_literal_width(p, at);
      if (!width || width > end - at)
        return SHELL_CASE_UNSUPPORTED_PATTERN;
      size_t stop = at + width;
      if (conditional_range_follows(p, stop)) {
        bool named_rhs;
        size_t rhs =
            case_wide_range_endpoint(p, stop + 1u, end, width, &named_rhs);
        if (!rhs || memcmp(p->bytes + at, p->bytes + rhs, width))
          return SHELL_CASE_UNSUPPORTED_PATTERN;
        for (size_t j = 0; j < width; ++j)
          if (p->quoted[at + j] != p->quoted[at] ||
              p->quoted[rhs + j] != p->quoted[rhs])
            return SHELL_CASE_UNSUPPORTED_PATTERN;
        if (!shell_source_work_charge(width + (named_rhs ? 5u : 1u)))
          return SHELL_CASE_MATCH_LIMIT;
        stop = rhs + width + (named_rhs ? 2u : 0u);
        if (named_rhs) {
          inexact_member = true;
          excluded = false;
        }
        has_class = true;
        has_wide_symbol = true;
      }
      if (!shell_source_work_charge(width))
        return SHELL_CASE_MATCH_LIMIT;
      size_t affix = left + p->length - right;
      utf8_witness |= subject && subject_length >= affix &&
                      subject_length - affix == width &&
                      !memcmp(subject + left, p->bytes + at, width);
      at = stop;
      continue;
    }
    bool known_class = false;
    for (size_t i = 0; i < sizeof(classes) / sizeof(*classes); ++i) {
      size_t width = strlen(classes[i].term);
      if (width > end - at || memcmp(p->bytes + at, classes[i].term, width))
        continue;
      for (size_t j = 0; j < width; ++j)
        if (p->quoted[at + j])
          return SHELL_CASE_UNSUPPORTED_PATTERN;
      known_class = true;
      /* Leave pure digit sets to the existing exact matcher, including
       * nonmembership proofs for arbitrary selectors. */
      has_class |= strcmp(classes[i].term, "[:digit:]") != 0;
      inexact_member |= strcmp(classes[i].term, "[:digit:]") != 0;
      witness |= byte && strchr(classes[i].members, byte);
      /* POSIX LC_CTYPE forbids letters and digits in space, and the
       * portable space character in graph. Other bytes stay unknown. */
      excluded &= ((!strcmp(classes[i].term, "[:space:]") ||
                    !strcmp(classes[i].term, "[:blank:]")) &&
                   shell_ascii_alnum(byte)) ||
                  (!strcmp(classes[i].term, "[:graph:]") && byte == ' ') ||
                  (!strcmp(classes[i].term, "[:alpha:]") &&
                   (shell_ascii_digit(byte) || byte == ' ')) ||
                  ((!strcmp(classes[i].term, "[:alnum:]") ||
                    !strcmp(classes[i].term, "[:word:]")) &&
                   byte == ' ') ||
                  (!strcmp(classes[i].term, "[:punct:]") &&
                   (shell_ascii_alnum(byte) || byte == ' ')) ||
                  ((!strcmp(classes[i].term, "[:lower:]") ||
                    !strcmp(classes[i].term, "[:upper:]")) &&
                   (shell_ascii_digit(byte) || byte == ' ')) ||
                  (!strcmp(classes[i].term, "[:cntrl:]") &&
                   (shell_ascii_alnum(byte) || byte == ' '));
      at += width;
      break;
    }
    if (!known_class)
      return SHELL_CASE_UNSUPPORTED_PATTERN;
  }
  if (!has_class)
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  {
    *recognized = true;
    if (!subject)
      return SHELL_CASE_MAY_MATCH;
    size_t suffix = p->length - right;
    if (subject_length < left + suffix)
      return SHELL_CASE_NO_MATCH;
    if (!shell_source_work_charge(left + suffix))
      return SHELL_CASE_MATCH_LIMIT;
    if (memcmp(p->bytes, subject, left) ||
        memcmp(p->bytes + right, subject + subject_length - suffix, suffix))
      return SHELL_CASE_NO_MATCH;
    subject += left;
    subject_length -= left + suffix;
    /* One bracket atom cannot consume a zero-length selector in either
     * character mode, including when its membership test is negated. */
    if (!subject_length)
      return SHELL_CASE_NO_MATCH;
    if (subject_length > 1u) {
      shell_scalar_character_bounds_t bounds;
      if (!shell_scalar_character_bounds(subject, subject_length, &bounds))
        return SHELL_CASE_MATCH_LIMIT;
      /* This witness matches one UTF-8 unit but never one byte. */
      if (bounds.utf8_valid && bounds.lower == 1u &&
          (utf8_witness || (has_wide_symbol && !inexact_member))) {
        if (utf8_witness == negate)
          return SHELL_CASE_NO_MATCH;
        *modes |= CASE_MATCH_UTF8_MODE;
        return SHELL_CASE_MAY_MATCH;
      }
      /* A complete match must consume one unit in that executor mode. */
      return bounds.utf8_valid && bounds.lower > 1u
                 ? SHELL_CASE_NO_MATCH
                 : SHELL_CASE_UNSUPPORTED_PATTERN;
    }
    if (!witness && !excluded)
      return SHELL_CASE_UNSUPPORTED_PATTERN;
    if (witness == negate)
      return SHELL_CASE_NO_MATCH;
    *modes |= CASE_MATCH_BOTH_MODES;
    return SHELL_CASE_MATCH;
  }
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
/* Project a single validated list beside a star into its independent
 * byte-mode membership and its UTF-8 scalar members. */
static SHELL_NONNULL(1, 4, 5, 7) shell_case_match_t
    case_star_list_match_ends(const conditional_set_pattern_t *p, size_t inner,
                              size_t end,
                              const shell_scalar_pattern_atom_t *atom,
                              const char *subject, size_t length,
                              unsigned *modes, size_t byte_skip,
                              size_t wide_skip, size_t byte_trim,
                              size_t wide_trim, size_t post_length,
                              bool leading, bool trailing, size_t *ends) {
  uint64_t bytes[4] = {0};
  uint8_t offsets[SHELL_SCALAR_PATTERN_BYTES],
      widths[SHELL_SCALAR_PATTERN_BYTES];
  size_t wide = 0;
  if (!shell_source_work_charge(atom->set_length))
    return SHELL_CASE_MATCH_LIMIT;
  for (size_t j = 0; j < atom->set_length; ++j) {
    unsigned char ch = atom->set[j];
    bytes[ch / 64u] |= UINT64_C(1) << (ch % 64u);
  }
  for (size_t pos = inner; pos < end;) {
    unsigned char ch = p->bytes[pos];
    if (ch == '[' && case_explicit_digit_class(p, pos)) {
      size_t width = sizeof("[:digit:]") - 1u;
      if (width > end - pos)
        return SHELL_CASE_UNSUPPORTED_PATTERN;
      if (!shell_source_work_charge(width))
        return SHELL_CASE_MATCH_LIMIT;
      /* ASCII digits are already present in the compiled member list. */
      pos += width;
      continue;
    }
    if (ch == '[' && !p->quoted[pos] && pos + 1u < end &&
        !p->quoted[pos + 1u] && p->bytes[pos + 1u] == '.') {
      unsigned char symbol;
      size_t width = 0;
      size_t next = conditional_symbol_end(p, pos, '.', &symbol);
      if (!next)
        next = case_wide_collating_end(p, pos, &width);
      if (!next || next > end)
        return SHELL_CASE_UNSUPPORTED_PATTERN;
      if (!shell_source_work_charge(next - pos))
        return SHELL_CASE_MATCH_LIMIT;
      /* Portable ASCII symbols were added by the compiler. A wide
       * collating name makes no contribution to byte-mode membership. */
      if (width) {
        offsets[wide] = (uint8_t)(pos + 2u);
        widths[wide++] = (uint8_t)width;
      }
      pos = next;
      continue;
    }
    if (ch == '[' && !p->quoted[pos] && pos + 1u < end &&
        !p->quoted[pos + 1u] && shell_ascii_in(".:=", p->bytes[pos + 1u]))
      return SHELL_CASE_UNSUPPORTED_PATTERN;
    size_t width = ch < 128u ? 1u : conditional_utf8_literal_width(p, pos);
    if (!width || width > end - pos)
      return SHELL_CASE_UNSUPPORTED_PATTERN;
    if (!shell_source_work_charge(width))
      return SHELL_CASE_MATCH_LIMIT;
    size_t next = pos + width;
    if (conditional_range_follows(p, next)) {
      size_t rhs = next + 1u;
      if (rhs >= end || width > end - rhs)
        return SHELL_CASE_UNSUPPORTED_PATTERN;
      if (!shell_source_work_charge(width + 1u))
        return SHELL_CASE_MATCH_LIMIT;
      /* The compiler admitted only a same-point range here. Its ASCII
       * projection is complete; the byte-mode Unicode interval runs
       * from the last raw left byte to the first raw right byte. */
      if (width > 1u) {
        unsigned lo = p->bytes[next - 1u], hi = p->bytes[rhs];
        for (unsigned j = lo; j <= hi; ++j) {
          if (!shell_source_work_charge(1u))
            return SHELL_CASE_MATCH_LIMIT;
          bytes[j / 64u] |= UINT64_C(1) << (j % 64u);
        }
        for (size_t j = 1; j < width; ++j) {
          unsigned char member = p->bytes[rhs + j];
          bytes[member / 64u] |= UINT64_C(1) << (member % 64u);
        }
      }
      next = rhs + width;
    }
    if (ch >= 128u) {
      offsets[wide] = (uint8_t)pos;
      widths[wide++] = (uint8_t)width;
      for (size_t j = 0; j < width; ++j) {
        unsigned char member = p->bytes[pos + j];
        bytes[member / 64u] |= UINT64_C(1) << (member % 64u);
      }
    }
    pos = next;
  }

  bool byte_hit = false, wide_hit = false;
  const char *byte_subject = subject + byte_skip;
  size_t byte_length =
      length > byte_skip + byte_trim ? length - byte_skip - byte_trim : 0u;
  size_t first = leading && !trailing && byte_length ? byte_length - 1u : 0u;
  size_t last = leading && trailing ? byte_length : first + (byte_length != 0);
  for (size_t j = first; j < last; ++j) {
    if (!shell_source_work_charge(1u))
      return SHELL_CASE_MATCH_LIMIT;
    unsigned char ch = (unsigned char)byte_subject[j];
    bool member = (bytes[ch / 64u] & (UINT64_C(1) << (ch % 64u))) != 0;
    if (member != atom->negate && post_length <= byte_length - j - 1u) {
      if (!shell_source_work_charge(post_length))
        return SHELL_CASE_MATCH_LIMIT;
      if (!memcmp(byte_subject + j + 1u, p->bytes + end + 1u, post_length)) {
        byte_hit = true;
        if (ends)
          ends[0] = byte_skip + j + 1u;
        break;
      }
    }
  }
  const char *wide_subject = subject + wide_skip;
  size_t wide_length =
      length > wide_skip + wide_trim ? length - wide_skip - wide_trim : 0u;
  first = leading && !trailing && wide_length ? wide_length - 1u : 0u;
  if (leading && !trailing && wide_length)
    while (((unsigned char)wide_subject[first] & 0xc0u) == 0x80u)
      --first; /* The selector has already passed strict UTF-8 validation. */
  for (size_t j = first; j < wide_length;) {
    size_t unit = shell_scalar_utf8_width(wide_subject + j, wide_length - j);
    if (!unit)
      return SHELL_CASE_UNSUPPORTED_PATTERN;
    if (!shell_source_work_charge(unit))
      return SHELL_CASE_MATCH_LIMIT;
    bool member = false;
    if (unit == 1u) {
      unsigned char ch = (unsigned char)wide_subject[j];
      member = (bytes[ch / 64u] & (UINT64_C(1) << (ch % 64u))) != 0;
    } else {
      for (size_t k = 0; k < wide && !member; ++k) {
        if (!shell_source_work_charge(1u))
          return SHELL_CASE_MATCH_LIMIT;
        if (widths[k] == unit) {
          if (!shell_source_work_charge(unit))
            return SHELL_CASE_MATCH_LIMIT;
          member = !memcmp(p->bytes + offsets[k], wide_subject + j, unit);
        }
      }
    }
    if (member != atom->negate && post_length <= wide_length - j - unit) {
      if (!shell_source_work_charge(post_length))
        return SHELL_CASE_MATCH_LIMIT;
      if (!memcmp(wide_subject + j + unit, p->bytes + end + 1u, post_length)) {
        wide_hit = true;
        if (ends)
          ends[1] = wide_skip + j + unit;
        break;
      }
    }
    if (!leading || !trailing)
      break;
    j += unit;
  }
  *modes |= (wide_hit ? CASE_MATCH_UTF8_MODE : 0u) |
            (byte_hit ? CASE_MATCH_BYTE_MODE : 0u);
  return wide_hit == byte_hit
             ? (wide_hit ? SHELL_CASE_MATCH : SHELL_CASE_NO_MATCH)
             : SHELL_CASE_MAY_MATCH;
}

static SHELL_NONNULL(1, 4, 5, 7) shell_case_match_t
    case_star_list_match(const conditional_set_pattern_t *p, size_t inner,
                         size_t end, const shell_scalar_pattern_atom_t *atom,
                         const char *subject, size_t length, unsigned *modes,
                         size_t byte_skip, size_t wide_skip, size_t byte_trim,
                         size_t wide_trim, size_t post_length, bool leading,
                         bool trailing) {
  return case_star_list_match_ends(p, inner, end, atom, subject, length, modes,
                                   byte_skip, wide_skip, byte_trim, wide_trim,
                                   post_length, leading, trailing, NULL);
}

/* Peel fixed literal affixes around a single explicit list and adjacent
 * stars. Compiled literal atoms account for one decoded byte each. */
static SHELL_NONNULL(1, 2, 4) shell_case_match_t
    case_affixed_star_list(const conditional_set_pattern_t *p,
                           const char *subject, size_t length,
                           unsigned *modes) {
  size_t lo = 0, hi = p->count;
  while (lo < hi && !p->atoms[lo].kind)
    ++lo;
  while (hi > lo && !p->atoms[hi - 1u].kind)
    --hi;
  size_t prefix = lo, suffix = p->count - hi;
  size_t leading_question = 0, trailing_question = 0;
  while (lo < hi && p->atoms[lo].kind == '?') {
    if (!shell_source_work_charge(1u))
      return SHELL_CASE_MATCH_LIMIT;
    if (p->quoted[lo] || p->bytes[lo] != '?')
      return SHELL_CASE_UNSUPPORTED_PATTERN;
    ++lo;
    ++leading_question;
  }
  while (lo < hi && p->atoms[hi - 1u].kind == '?') {
    size_t raw = p->length - suffix - trailing_question - 1u;
    if (!shell_source_work_charge(1u))
      return SHELL_CASE_MATCH_LIMIT;
    if (p->quoted[raw] || p->bytes[raw] != '?')
      return SHELL_CASE_UNSUPPORTED_PATTERN;
    --hi;
    ++trailing_question;
  }
  if (leading_question > 8u || trailing_question > 8u)
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  if (hi - lo < 2u)
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  bool leading = p->atoms[lo].kind == '*';
  bool trailing = p->atoms[hi - 1u].kind == '*';
  size_t slot = lo + leading;
  if (!(leading || trailing) || p->atoms[slot].kind != '[')
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  size_t post_length = hi - trailing - slot - 1u;
  if (post_length && !trailing)
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  for (size_t j = slot + 1u; j < hi - trailing; ++j)
    if (p->atoms[j].kind)
      return SHELL_CASE_UNSUPPORTED_PATTERN;
  if (!prefix && !suffix && !leading_question && !trailing_question &&
      !post_length)
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  size_t open = slot;
  size_t end =
      p->length - suffix - trailing_question - trailing - post_length - 1u;
  size_t inner = open + 1u + p->atoms[slot].negate;
  if (inner >= end || p->quoted[open] || p->bytes[open] != '[' ||
      p->quoted[end] || p->bytes[end] != ']' ||
      (leading && (p->quoted[open - 1u] || p->bytes[open - 1u] != '*')) ||
      (trailing && (p->quoted[end + 1u + post_length] ||
                    p->bytes[end + 1u + post_length] != '*')))
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  if (length <= prefix + suffix)
    return SHELL_CASE_NO_MATCH;
  if (!shell_source_work_charge(prefix + suffix))
    return SHELL_CASE_MATCH_LIMIT;
  if (memcmp(p->bytes, subject, prefix) ||
      memcmp(p->bytes + p->length - suffix, subject + length - suffix, suffix))
    return SHELL_CASE_NO_MATCH;
  size_t middle = length - prefix - suffix;
  size_t wide_skip = 0, wide_trim = 0;
  if (((unsigned char)subject[prefix] & 0xc0u) == 0x80u ||
      (suffix && ((unsigned char)subject[length - suffix] & 0xc0u) == 0x80u))
    wide_skip = wide_trim = middle;
  for (size_t j = 0; j < leading_question && wide_skip < middle; ++j) {
    size_t width = shell_scalar_utf8_width(subject + prefix + wide_skip,
                                           middle - wide_skip);
    if (!width)
      break;
    if (!shell_source_work_charge(width))
      return SHELL_CASE_MATCH_LIMIT;
    wide_skip += width;
  }
  for (size_t j = 0; j < trailing_question && wide_trim < middle; ++j) {
    size_t end_at = length - suffix - wide_trim;
    size_t at = end_at - 1u;
    while (((unsigned char)subject[at] & 0xc0u) == 0x80u)
      --at;
    if (!shell_source_work_charge(end_at - at))
      return SHELL_CASE_MATCH_LIMIT;
    wide_trim += end_at - at;
  }
  return case_star_list_match(
      p, inner, end, &p->atoms[slot], subject + prefix, middle, modes,
      leading_question < middle ? leading_question : middle, wide_skip,
      trailing_question, wide_trim, post_length, leading, trailing);
}

/* The explicit-list compiler proved the term grammar. Find the raw
 * close without interpreting any protected byte as a separator. */
static SHELL_NONNULL(1) size_t
    case_star_pair_end(const conditional_set_pattern_t *p, size_t open,
                       bool negate) {
  if (open >= p->length || p->quoted[open] || p->bytes[open] != '[')
    return 0;
  size_t first = open + 1u + negate;
  for (size_t i = first; i < p->length;) {
    if (!shell_source_work_charge(1u))
      return 0;
    if (i != first && !p->quoted[i] && p->bytes[i] == ']')
      return i;
    if (!p->quoted[i] && p->bytes[i] == '[' && i + 1u < p->length &&
        !p->quoted[i + 1u]) {
      if (case_explicit_digit_class(p, i)) {
        i += sizeof("[:digit:]") - 1u;
        continue;
      }
      if (p->bytes[i + 1u] == '.') {
        unsigned char symbol;
        size_t width, after = conditional_symbol_end(p, i, '.', &symbol);
        if (!after)
          after = case_wide_collating_end(p, i, &width);
        if (!after || !shell_source_work_charge(after - i))
          return 0;
        i = after;
        continue;
      }
    }
    ++i;
  }
  return 0;
}

static SHELL_NONNULL(1, 2, 5) shell_case_match_t
    case_two_star_lists(const conditional_set_pattern_t *p, const char *subject,
                        size_t length, size_t scalar_count, unsigned *modes) {
  bool floating = p->count == 5u && p->atoms[0].kind == '*' &&
                  p->atoms[1].kind == '[' && p->atoms[2].kind == '*' &&
                  p->atoms[3].kind == '[' && p->atoms[4].kind == '*' &&
                  p->bytes[0] == '*' && !p->quoted[0];
  if (p->count != 3u && p->count != 4u && !floating)
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  bool contains = p->count == 4u && p->atoms[0].kind == '[' &&
                  p->atoms[1].kind == '*' && p->atoms[2].kind == '[' &&
                  p->atoms[3].kind == '*';
  bool right_contains = p->count == 4u && p->atoms[0].kind == '*' &&
                        p->atoms[1].kind == '[' && p->atoms[2].kind == '*' &&
                        p->atoms[3].kind == '[' && p->bytes[0] == '*' &&
                        !p->quoted[0];
  if (p->count == 4u && !contains && !right_contains)
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  bool prefix = p->atoms[0].kind == '[' && p->atoms[1].kind == '[' &&
                p->atoms[2].kind == '*';
  bool suffix = p->atoms[0].kind == '*' && p->atoms[1].kind == '[' &&
                p->atoms[2].kind == '[' && p->bytes[0] == '*' && !p->quoted[0];
  if (!prefix && !suffix && !right_contains && !floating &&
      (p->atoms[0].kind != '[' || p->atoms[1].kind != '*' ||
       p->atoms[2].kind != '['))
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  bool leading = suffix || right_contains || floating;
  const shell_scalar_pattern_atom_t *first = &p->atoms[leading];
  const shell_scalar_pattern_atom_t *second =
      &p->atoms[(right_contains || floating) ? 3u
                : prefix                     ? 1u
                                             : 2u];
  size_t close = case_star_pair_end(p, leading, first->negate);
  if (!close || (!prefix && !suffix &&
                 (close + 2u >= p->length || p->quoted[close + 1u] ||
                  p->bytes[close + 1u] != '*')))
    return shell_source_work_exhausted() ? SHELL_CASE_MATCH_LIMIT
                                         : SHELL_CASE_UNSUPPORTED_PATTERN;
  size_t open = close + (prefix || suffix ? 1u : 2u);
  size_t last = case_star_pair_end(p, open, second->negate);
  bool trailing = prefix || contains || floating;
  if (!last || last + 1u + trailing != p->length ||
      (trailing && (p->quoted[last + 1u] || p->bytes[last + 1u] != '*')))
    return shell_source_work_exhausted() ? SHELL_CASE_MATCH_LIMIT
                                         : SHELL_CASE_UNSUPPORTED_PATTERN;
  unsigned first_modes = 0, second_modes = 0;
  if (floating) {
    /* The earliest end of the first list leaves every possible second
     * witness available, but a single unit cannot serve both lists. */
    size_t ends[2] = {length, length};
    shell_case_match_t a = case_star_list_match_ends(
        p, 2u + first->negate, close, first, subject, length, &first_modes, 0,
        0, 0, 0, 0, true, true, ends);
    if (a == SHELL_CASE_UNSUPPORTED_PATTERN || a == SHELL_CASE_MATCH_LIMIT ||
        a == SHELL_CASE_NO_MATCH)
      return a;
    shell_case_match_t b = case_star_list_match(
        p, open + 1u + second->negate, last, second, subject, length,
        &second_modes, ends[0], ends[1], 0, 0, 0, true, true);
    if (b == SHELL_CASE_UNSUPPORTED_PATTERN || b == SHELL_CASE_MATCH_LIMIT)
      return b;
    unsigned both = first_modes & second_modes;
    *modes |= both;
    return both == CASE_MATCH_BOTH_MODES ? SHELL_CASE_MATCH
           : both                        ? SHELL_CASE_MAY_MATCH
                                         : SHELL_CASE_NO_MATCH;
  }
  size_t wide_trim = 0;
  if (leading) {
    size_t at = length - 1u;
    while (((unsigned char)subject[at] & 0xc0u) == 0x80u)
      --at;
    wide_trim = length - at;
    if (!shell_source_work_charge(wide_trim))
      return SHELL_CASE_MATCH_LIMIT;
  }
  shell_case_match_t a = case_star_list_match(
      p, 1u + leading + first->negate, close, first, subject, length,
      &first_modes, 0, 0, leading, wide_trim, 0, leading, !suffix);
  if (a == SHELL_CASE_MATCH_LIMIT || a == SHELL_CASE_UNSUPPORTED_PATTERN)
    return a;
  bool skip_first = prefix || contains;
  size_t wide_skip = skip_first ? shell_scalar_utf8_width(subject, length) : 0u;
  if (skip_first && !shell_source_work_charge(wide_skip))
    return SHELL_CASE_MATCH_LIMIT;
  shell_case_match_t b = case_star_list_match(
      p, open + 1u + second->negate, last, second, subject, length,
      &second_modes, skip_first, wide_skip, 0, 0, 0, !prefix, trailing);
  if (b == SHELL_CASE_MATCH_LIMIT || b == SHELL_CASE_UNSUPPORTED_PATTERN)
    return b;
  unsigned both = first_modes & second_modes;
  if (length < 2u)
    both &= ~(unsigned)CASE_MATCH_BYTE_MODE;
  if (scalar_count < 2u)
    both &= ~(unsigned)CASE_MATCH_UTF8_MODE;
  *modes |= both;
  return both == CASE_MATCH_BOTH_MODES ? SHELL_CASE_MATCH
         : both                        ? SHELL_CASE_MAY_MATCH
                                       : SHELL_CASE_NO_MATCH;
}

/* Project the three ordered sets from the earliest available prior end. */
static SHELL_NONNULL(1, 2, 4) shell_case_match_t
    case_separated_lists(const conditional_set_pattern_t *p,
                         const char *subject, size_t length, unsigned *modes) {
  enum { MAX_LISTS = 8 };
  if (p->count < 4u || p->count > 2u * MAX_LISTS + 1u)
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  bool leading = p->atoms[0].kind == '*';
  bool trailing = p->atoms[p->count - 1u].kind == '*';
  if (leading && (p->quoted[0] || p->bytes[0] != '*'))
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  size_t open[MAX_LISTS], close[MAX_LISTS], slot[MAX_LISTS];
  size_t at = leading, index = leading, count = 0;
  bool separated[MAX_LISTS], all_separated = true;
  while (index < p->count) {
    size_t j = count;
    if (count == MAX_LISTS || p->atoms[index].kind != '[')
      return SHELL_CASE_UNSUPPORTED_PATTERN;
    const shell_scalar_pattern_atom_t *atom = &p->atoms[index];
    slot[j] = index++;
    bool star = index < p->count && p->atoms[index].kind == '*';
    index += star;
    separated[j] = star;
    if (index < p->count)
      all_separated &= star;
    open[j] = at;
    close[j] = case_star_pair_end(p, at, atom->negate);
    if (!close[j] ||
        (star && (close[j] + 1u >= p->length || p->quoted[close[j] + 1u] ||
                  p->bytes[close[j] + 1u] != '*')))
      return shell_source_work_exhausted() ? SHELL_CASE_MATCH_LIMIT
                                           : SHELL_CASE_UNSUPPORTED_PATTERN;
    at = close[j] + 1u + star;
    ++count;
  }
  if (at != p->length || count < 3u)
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  size_t first_gap = 0, last_gap = count - 2u;
  while (first_gap + 1u < count && !separated[first_gap])
    ++first_gap;
  if (first_gap + 1u == count)
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  while (!separated[last_gap])
    --last_gap;
  if ((leading && first_gap != 0u) || (trailing && last_gap + 2u != count))
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  if (!all_separated)
    for (size_t j = first_gap; j <= last_gap; ++j)
      if (!separated[j])
        return SHELL_CASE_UNSUPPORTED_PATTERN;
  size_t tail_width[MAX_LISTS] = {0};
  for (size_t j = count - 1u; j > last_gap + 1u; --j) {
    size_t tail = length - tail_width[j];
    size_t at_tail = tail;
    if (at_tail) {
      --at_tail;
      while (((unsigned char)subject[at_tail] & 0xc0u) == 0x80u)
        --at_tail;
      if (!shell_source_work_charge(tail - at_tail))
        return SHELL_CASE_MATCH_LIMIT;
    }
    tail_width[j - 1u] = length - at_tail;
  }
  size_t starts[2] = {0, 0};
  unsigned both = CASE_MATCH_BOTH_MODES;
  for (size_t j = 0; j < count && both; ++j) {
    const shell_scalar_pattern_atom_t *atom = &p->atoms[slot[j]];
    size_t ends[2] = {length, length};
    unsigned here = 0;
    size_t trim = !trailing && j > last_gap ? count - j - 1u : 0u;
    bool loose_left = leading || j > first_gap;
    bool loose_right = trailing || j <= last_gap;
    shell_case_match_t next = case_star_list_match_ends(
        p, open[j] + 1u + atom->negate, close[j], atom, subject, length, &here,
        starts[0], starts[1], trim, tail_width[j], 0, loose_left, loose_right,
        ends);
    if (next == SHELL_CASE_UNSUPPORTED_PATTERN ||
        next == SHELL_CASE_MATCH_LIMIT)
      return next;
    both &= here;
    starts[0] = ends[0];
    starts[1] = ends[1];
  }
  *modes |= both;
  return both == CASE_MATCH_BOTH_MODES ? SHELL_CASE_MATCH
         : both                        ? SHELL_CASE_MAY_MATCH
                                       : SHELL_CASE_NO_MATCH;
}

/* Project the same bounded mixed core in bytes or in UTF-8 units. */
static SHELL_NONNULL(1, 5, 9) bool case_bounded_core_at(
    const conditional_set_pattern_t *p, size_t slot, size_t raw, size_t atoms,
    const char *subject, size_t at, size_t end, bool wide, size_t *after) {
  for (size_t j = 0; j < atoms;) {
    if (at >= end)
      return false;
    if (p->atoms[slot + j].kind == '?') {
      size_t width =
          wide ? shell_scalar_utf8_width(subject + at, end - at) : 1u;
      if (!width || !shell_source_work_charge(width))
        return false;
      at += width;
      ++j;
    } else {
      size_t next = j + 1u;
      while (next < atoms && !p->atoms[slot + next].kind)
        ++next;
      size_t run = next - j;
      if (run > end - at || !shell_source_work_charge(run) ||
          memcmp(subject + at, p->bytes + raw + j, run))
        return false;
      at += run;
      if (wide && at < end && ((unsigned char)subject[at] & 0xc0u) == 0x80u)
        return false;
      j = next;
    }
  }
  *after = at;
  return true;
}

/* Match both end units and keep the required interior disjoint from them. */
static SHELL_NONNULL(1, 2, 5) shell_case_match_t
    case_anchored_lists_middle(const conditional_set_pattern_t *p,
                               const char *subject, size_t length,
                               size_t scalar_count, unsigned *modes) {
  if (p->count < 4u || length > 64u || p->atoms[0].kind != '[')
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  enum { MAX_ISLANDS = 4 };
  bool left_star = p->atoms[1].kind == '*';
  size_t first_slot = 1u + left_star;
  size_t slot = first_slot, start[MAX_ISLANDS], width[MAX_ISLANDS], islands = 0;
  size_t question_count = 0, minimum = 0;
  while (islands < MAX_ISLANDS) {
    start[islands] = slot;
    while (slot < p->count &&
           (!p->atoms[slot].kind || p->atoms[slot].kind == '?')) {
      question_count += p->atoms[slot].kind == '?';
      ++slot;
    }
    width[islands] = slot - start[islands];
    minimum += width[islands];
    if (!width[islands] || minimum > 8u)
      return SHELL_CASE_UNSUPPORTED_PATTERN;
    ++islands;
    if (slot + 2u >= p->count || p->atoms[slot].kind != '*' ||
        (p->atoms[slot + 1u].kind && p->atoms[slot + 1u].kind != '?'))
      break;
    ++slot;
  }
  size_t literal = slot - first_slot;
  bool right_star = slot < p->count && p->atoms[slot].kind == '*';
  if (!(left_star || right_star || islands > 1u) ||
      slot + 1u + right_star != p->count ||
      p->atoms[slot + right_star].kind != '[')
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  const shell_scalar_pattern_atom_t *first = &p->atoms[0];
  const shell_scalar_pattern_atom_t *last = &p->atoms[slot + right_star];
  size_t close = case_star_pair_end(p, 0, first->negate);
  size_t interior = close + 1u + left_star;
  size_t second_star = interior + literal, open = second_star + right_star;
  if (!close || open >= p->length ||
      (left_star && (p->quoted[close + 1u] || p->bytes[close + 1u] != '*')) ||
      (right_star && (p->quoted[second_star] || p->bytes[second_star] != '*')))
    return shell_source_work_exhausted() ? SHELL_CASE_MATCH_LIMIT
                                         : SHELL_CASE_UNSUPPORTED_PATTERN;
  size_t final = case_star_pair_end(p, open, last->negate);
  if (!final || final + 1u != p->length)
    return shell_source_work_exhausted() ? SHELL_CASE_MATCH_LIMIT
                                         : SHELL_CASE_UNSUPPORTED_PATTERN;
  if (question_count) {
    if (!shell_source_work_charge(literal))
      return SHELL_CASE_MATCH_LIMIT;
    for (size_t j = 0; j < literal; ++j)
      if (p->atoms[first_slot + j].kind == '?' &&
          (p->quoted[interior + j] || p->bytes[interior + j] != '?'))
        return SHELL_CASE_UNSUPPORTED_PATTERN;
  }
  for (size_t k = 1u; k < islands; ++k) {
    size_t raw = interior + start[k] - first_slot - 1u;
    if (p->quoted[raw] || p->bytes[raw] != '*')
      return SHELL_CASE_UNSUPPORTED_PATTERN;
  }
  if (islands > 1u && !shell_source_work_charge(islands - 1u))
    return SHELL_CASE_MATCH_LIMIT;
  if (length < 2u + minimum)
    return SHELL_CASE_NO_MATCH;
  unsigned left = 0, right = 0;
  shell_case_match_t a =
      case_star_list_match(p, 1u + first->negate, close, first, subject, length,
                           &left, 0, 0, 0, 0, 0, false, true);
  if (a == SHELL_CASE_UNSUPPORTED_PATTERN || a == SHELL_CASE_MATCH_LIMIT ||
      a == SHELL_CASE_NO_MATCH)
    return a;
  shell_case_match_t b =
      case_star_list_match(p, open + 1u + last->negate, final, last, subject,
                           length, &right, 0, 0, 0, 0, 0, true, false);
  if (b == SHELL_CASE_UNSUPPORTED_PATTERN || b == SHELL_CASE_MATCH_LIMIT)
    return b;
  unsigned ends = left & right, both = 0;
  if (islands == 1u && question_count == literal) {
    both = ends;
    if (scalar_count < 2u + literal)
      both &= ~(unsigned)CASE_MATCH_UTF8_MODE;
  } else if (ends) {
    size_t head = shell_scalar_utf8_width(subject, length), tail = length - 1u;
    while (((unsigned char)subject[tail] & 0xc0u) == 0x80u)
      --tail;
    if (!shell_source_work_charge(head + length - tail))
      return SHELL_CASE_MATCH_LIMIT;
    size_t next[2] = {1u, head};
    size_t current[2] = {0, 0};
    for (size_t i = 1u; i < length - 1u && both != ends; ++i) {
      if (islands > 1u || !left_star || !right_star) {
        if (!shell_source_work_charge(1u))
          return SHELL_CASE_MATCH_LIMIT;
        for (size_t mode = 0; mode < 2u; ++mode) {
          unsigned bit = mode ? CASE_MATCH_UTF8_MODE : CASE_MATCH_BYTE_MODE;
          size_t end = mode ? tail : length - 1u;
          size_t k = current[mode], after;
          if (!(ends & ~both & bit) || i < next[mode] || i >= end ||
              (!left_star && k == 0u && i != next[mode]) ||
              (mode && ((unsigned char)subject[i] & 0xc0u) == 0x80u))
            continue;
          if (!case_bounded_core_at(p, start[k],
                                    interior + start[k] - first_slot, width[k],
                                    subject, i, end, mode != 0u, &after)) {
            if (shell_source_work_exhausted())
              return SHELL_CASE_MATCH_LIMIT;
            continue;
          }
          /* Every island has fixed consumption in its mode. Its earliest
           * witness therefore leaves maximal room for the rest. */
          if (!right_star && k + 1u == islands && after != end)
            continue;
          next[mode] = after;
          if (++current[mode] == islands)
            both |= bit;
        }
        continue;
      }
      if (i + literal >= length)
        break;
      if (!shell_source_work_charge(1u + (question_count ? 0u : literal)))
        return SHELL_CASE_MATCH_LIMIT;
      if (question_count) {
        size_t after;
        if ((ends & ~both & CASE_MATCH_BYTE_MODE) &&
            case_bounded_core_at(p, 2u, close + 2u, literal, subject, i,
                                 length - 1u, false, &after))
          both |= CASE_MATCH_BYTE_MODE;
        if ((ends & ~both & CASE_MATCH_UTF8_MODE) && i >= head && i < tail &&
            ((unsigned char)subject[i] & 0xc0u) != 0x80u &&
            case_bounded_core_at(p, 2u, close + 2u, literal, subject, i, tail,
                                 true, &after))
          both |= CASE_MATCH_UTF8_MODE;
        if (shell_source_work_exhausted())
          return SHELL_CASE_MATCH_LIMIT;
        continue;
      }
      if (memcmp(subject + i, p->bytes + close + 2u, literal))
        continue;
      both |= ends & CASE_MATCH_BYTE_MODE;
      if (i >= head && i + literal <= tail &&
          ((unsigned char)subject[i] & 0xc0u) != 0x80u &&
          ((unsigned char)subject[i + literal] & 0xc0u) != 0x80u)
        both |= ends & CASE_MATCH_UTF8_MODE;
    }
  }
  *modes |= both;
  return both == CASE_MATCH_BOTH_MODES ? SHELL_CASE_MATCH
         : both                        ? SHELL_CASE_MAY_MATCH
                                       : SHELL_CASE_NO_MATCH;
}

/* An anchored pair with a literal bridge must match the second
 * list immediately after the first mode-specific unit and the bridge. */
static SHELL_NONNULL(1, 2, 4) shell_case_match_t
    case_bridged_star_lists(const conditional_set_pattern_t *p,
                            const char *subject, size_t length,
                            unsigned *modes) {
  if (p->count < 4u)
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  bool suffix = p->atoms[0].kind == '*' && p->bytes[0] == '*' && !p->quoted[0];
  size_t anchor = suffix;
  if (p->atoms[anchor].kind != '[')
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  size_t slot = anchor + 1u;
  bool question = p->atoms[slot].kind == '?';
  if (question)
    ++slot;
  while (!question && slot < p->count && !p->atoms[slot].kind) {
    if (!shell_source_work_charge(1u))
      return SHELL_CASE_MATCH_LIMIT;
    ++slot;
  }
  if (slot < anchor + 2u || slot + 2u - suffix != p->count ||
      p->atoms[slot].kind != '[' ||
      (!suffix && p->atoms[slot + 1u].kind != '*'))
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  size_t bridge = slot - anchor - 1u;
  const shell_scalar_pattern_atom_t *first = &p->atoms[anchor],
                                    *second = &p->atoms[slot];
  size_t close = case_star_pair_end(p, anchor, first->negate);
  if (!close || close + 1u + bridge >= p->length)
    return shell_source_work_exhausted() ? SHELL_CASE_MATCH_LIMIT
                                         : SHELL_CASE_UNSUPPORTED_PATTERN;
  if (question && (p->quoted[close + 1u] || p->bytes[close + 1u] != '?'))
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  size_t open = close + 1u + bridge;
  size_t last = case_star_pair_end(p, open, second->negate);
  if (!last || last + 2u - suffix != p->length ||
      (!suffix && (p->quoted[last + 1u] || p->bytes[last + 1u] != '*')))
    return shell_source_work_exhausted() ? SHELL_CASE_MATCH_LIMIT
                                         : SHELL_CASE_UNSUPPORTED_PATTERN;
  unsigned first_modes = 0, second_modes = 0;
  if (suffix) {
    size_t tail = length - 1u;
    while (((unsigned char)subject[tail] & 0xc0u) == 0x80u)
      --tail;
    if (!shell_source_work_charge(length - tail))
      return SHELL_CASE_MATCH_LIMIT;
    size_t bcut = length > 1u + bridge ? length - 1u - bridge : 0u;
    size_t wcut = tail > bridge ? tail - bridge : 0u;
    if (question && tail) {
      wcut = tail - 1u;
      while (((unsigned char)subject[wcut] & 0xc0u) == 0x80u)
        --wcut;
      if (!shell_source_work_charge(tail - wcut))
        return SHELL_CASE_MATCH_LIMIT;
    }
    if (!question && bcut) {
      if (!shell_source_work_charge(bridge))
        return SHELL_CASE_MATCH_LIMIT;
      if (memcmp(subject + bcut, p->bytes + close + 1u, bridge))
        bcut = 0;
    }
    if (!question && wcut) {
      if (!shell_source_work_charge(bridge))
        return SHELL_CASE_MATCH_LIMIT;
      if (((unsigned char)subject[wcut] & 0xc0u) == 0x80u ||
          memcmp(subject + wcut, p->bytes + close + 1u, bridge))
        wcut = 0;
    }
    shell_case_match_t a = case_star_list_match(
        p, anchor + 1u + first->negate, close, first, subject, length,
        &first_modes, 0, 0, length - bcut, length - wcut, 0, true, false);
    if (a == SHELL_CASE_MATCH_LIMIT || a == SHELL_CASE_UNSUPPORTED_PATTERN ||
        a == SHELL_CASE_NO_MATCH)
      return a;
    shell_case_match_t b = case_star_list_match(
        p, open + 1u + second->negate, last, second, subject, length,
        &second_modes, 0, 0, 0, 0, 0, true, false);
    if (b == SHELL_CASE_MATCH_LIMIT || b == SHELL_CASE_UNSUPPORTED_PATTERN)
      return b;
    unsigned both = first_modes & second_modes;
    *modes |= both;
    return both == CASE_MATCH_BOTH_MODES ? SHELL_CASE_MATCH
           : both                        ? SHELL_CASE_MAY_MATCH
                                         : SHELL_CASE_NO_MATCH;
  }
  shell_case_match_t a = case_star_list_match(
      p, 1u + first->negate, close, first, subject, length, &first_modes, 0, 0,
      0, 0, question ? 0u : bridge, false, true);
  if (a == SHELL_CASE_MATCH_LIMIT || a == SHELL_CASE_UNSUPPORTED_PATTERN ||
      a == SHELL_CASE_NO_MATCH)
    return a;
  size_t wide_first = shell_scalar_utf8_width(subject, length);
  if (!wide_first)
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  if (!shell_source_work_charge(wide_first))
    return SHELL_CASE_MATCH_LIMIT;
  size_t byte_skip = 1u + bridge, wide_skip = wide_first + bridge;
  if (question) {
    size_t gap =
        wide_first < length
            ? shell_scalar_utf8_width(subject + wide_first, length - wide_first)
            : 0u;
    if (!shell_source_work_charge(gap))
      return SHELL_CASE_MATCH_LIMIT;
    wide_skip = gap ? wide_first + gap : length;
  }
  shell_case_match_t b = case_star_list_match(
      p, open + 1u + second->negate, last, second, subject, length,
      &second_modes, byte_skip < length ? byte_skip : length,
      wide_skip < length ? wide_skip : length, 0, 0, 0, false, true);
  if (b == SHELL_CASE_MATCH_LIMIT || b == SHELL_CASE_UNSUPPORTED_PATTERN)
    return b;
  unsigned both = first_modes & second_modes;
  *modes |= both;
  return both == CASE_MATCH_BOTH_MODES ? SHELL_CASE_MATCH
         : both                        ? SHELL_CASE_MAY_MATCH
                                       : SHELL_CASE_NO_MATCH;
}

/* Adjacent lists anchor each successive mode-specific unit, not an
 * arbitrary later match in the star. */
static SHELL_NONNULL(1, 2, 4) shell_case_match_t
    case_three_list_edge(const conditional_set_pattern_t *p,
                         const char *subject, size_t length, unsigned *modes) {
  bool suffix = p->atoms[0].kind == '*' && !p->quoted[0] && p->bytes[0] == '*';
  if (p->count != 4u || p->atoms[suffix].kind != '[' ||
      p->atoms[suffix + 1u].kind != '[' || p->atoms[suffix + 2u].kind != '[' ||
      (!suffix && p->atoms[3].kind != '*'))
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  unsigned both = CASE_MATCH_BOTH_MODES;
  size_t open = suffix, wide_skip = 0, edge[4] = {length};
  for (size_t j = 1; suffix && j <= 3u && edge[j - 1u]; ++j) {
    size_t at = edge[j - 1u] - 1u;
    while (((unsigned char)subject[at] & 0xc0u) == 0x80u)
      --at;
    if (!shell_source_work_charge(edge[j - 1u] - at))
      return SHELL_CASE_MATCH_LIMIT;
    edge[j] = at;
  }
  for (size_t j = 0; j < 3u; ++j) {
    const shell_scalar_pattern_atom_t *atom = &p->atoms[j + suffix];
    size_t close = case_star_pair_end(p, open, atom->negate);
    if (!close || (j == 2u && (close + 2u - suffix != p->length ||
                               (!suffix && (p->quoted[close + 1u] ||
                                            p->bytes[close + 1u] != '*')))))
      return shell_source_work_exhausted() ? SHELL_CASE_MATCH_LIMIT
                                           : SHELL_CASE_UNSUPPORTED_PATTERN;
    unsigned local = 0;
    size_t depth = 3u - j;
    size_t byte_skip = suffix ? (length >= depth ? length - depth : length)
                       : j < length ? j
                                    : length;
    size_t wide_start = suffix ? edge[depth] : wide_skip;
    size_t wide_trim = suffix ? length - edge[depth - 1u] : 0u;
    shell_case_match_t match = case_star_list_match(
        p, open + 1u + atom->negate, close, atom, subject, length, &local,
        byte_skip, wide_start, suffix ? depth - 1u : 0u, wide_trim, 0, false,
        true);
    if (match == SHELL_CASE_UNSUPPORTED_PATTERN ||
        match == SHELL_CASE_MATCH_LIMIT)
      return match;
    both &= local;
    open = close + 1u;
    if (!suffix && wide_skip < length) {
      size_t unit =
          shell_scalar_utf8_width(subject + wide_skip, length - wide_skip);
      if (!unit)
        return SHELL_CASE_UNSUPPORTED_PATTERN;
      if (!shell_source_work_charge(unit))
        return SHELL_CASE_MATCH_LIMIT;
      wide_skip += unit;
    }
  }
  if (suffix && length < 3u)
    both &= ~(unsigned)CASE_MATCH_BYTE_MODE;
  if (suffix && edge[3] == edge[2])
    both &= ~(unsigned)CASE_MATCH_UTF8_MODE;
  *modes |= both;
  return both == CASE_MATCH_BOTH_MODES ? SHELL_CASE_MATCH
         : both                        ? SHELL_CASE_MAY_MATCH
                                       : SHELL_CASE_NO_MATCH;
}

/* Evaluate both neighboring lists against one bridge occurrence per
 * mode. Independently finding each list does not prove adjacency. */
static SHELL_NONNULL(1, 2, 4) shell_case_match_t
    case_floating_list_bridge(const conditional_set_pattern_t *p,
                              const char *subject, size_t length,
                              unsigned *modes) {
  size_t prefix = 0, hi = p->count;
  while (prefix < hi && !p->atoms[prefix].kind)
    ++prefix;
  while (hi > prefix && !p->atoms[hi - 1u].kind)
    --hi;
  const size_t suffix = p->count - hi;
  size_t preceding = 0;
  while (prefix + preceding < hi && p->atoms[prefix + preceding].kind == '?')
    ++preceding;
  const size_t edge = prefix + preceding;
  bool leading = edge < hi && p->atoms[edge].kind == '*';
  size_t anchor = edge + leading;
  if (length > 64u || preceding > 8u || anchor >= hi ||
      (leading && (p->quoted[edge] || p->bytes[edge] != '*')) ||
      p->atoms[anchor].kind != '[')
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  if (!shell_source_work_charge(preceding))
    return SHELL_CASE_MATCH_LIMIT;
  for (size_t q = prefix; q < edge; ++q)
    if (p->quoted[q] || p->bytes[q] != '?')
      return SHELL_CASE_UNSUPPORTED_PATTERN;
  size_t slot = anchor + 1u;
  size_t question_count = 0;
  while (slot < hi && (!p->atoms[slot].kind || p->atoms[slot].kind == '?')) {
    question_count += p->atoms[slot].kind == '?';
    ++slot;
  }
  size_t following = 0;
  while (slot + 1u + following < hi &&
         p->atoms[slot + 1u + following].kind == '?')
    ++following;
  if (following > 8u)
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  bool trailing =
      slot + 1u + following < hi && p->atoms[slot + 1u + following].kind == '*';
  if (slot < anchor + 1u || slot + 1u + following + trailing != hi ||
      p->atoms[slot].kind != '[' || slot - anchor - 1u > 8u)
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  const shell_scalar_pattern_atom_t *first = &p->atoms[anchor],
                                    *second = &p->atoms[slot];
  size_t bridge = slot - anchor - 1u,
         close = case_star_pair_end(p, anchor, first->negate);
  if (!close || close + 1u + bridge >= p->length)
    return shell_source_work_exhausted() ? SHELL_CASE_MATCH_LIMIT
                                         : SHELL_CASE_UNSUPPORTED_PATTERN;
  if (question_count) {
    if (!shell_source_work_charge(bridge))
      return SHELL_CASE_MATCH_LIMIT;
    for (size_t j = 0; j < bridge; ++j)
      if (p->atoms[anchor + 1u + j].kind == '?' &&
          (p->quoted[close + 1u + j] || p->bytes[close + 1u + j] != '?'))
        return SHELL_CASE_UNSUPPORTED_PATTERN;
  }
  bool question = question_count != 0u && question_count == bridge;
  bool mixed = question_count != 0u && !question;
  if (!(leading && trailing) &&
      (!(leading || trailing) || !(mixed || (question && bridge > 1u) ||
                                   (bridge && (preceding || following)))))
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  size_t open = close + 1u + bridge,
         last = case_star_pair_end(p, open, second->negate);
  if (!last || last + 1u + following + trailing != p->length - suffix ||
      (trailing && (p->quoted[last + 1u + following] ||
                    p->bytes[last + 1u + following] != '*')))
    return shell_source_work_exhausted() ? SHELL_CASE_MATCH_LIMIT
                                         : SHELL_CASE_UNSUPPORTED_PATTERN;
  if (!shell_source_work_charge(following))
    return SHELL_CASE_MATCH_LIMIT;
  for (size_t q = 0; q < following; ++q)
    if (p->quoted[last + 1u + q] || p->bytes[last + 1u + q] != '?')
      return SHELL_CASE_UNSUPPORTED_PATTERN;
  if (length < prefix + suffix + 2u)
    return SHELL_CASE_NO_MATCH;
  if (!shell_source_work_charge(prefix + suffix))
    return SHELL_CASE_MATCH_LIMIT;
  if (memcmp(p->bytes, subject, prefix) ||
      memcmp(p->bytes + p->length - suffix, subject + length - suffix, suffix))
    return SHELL_CASE_NO_MATCH;
  if (((unsigned char)subject[prefix] & 0xc0u) == 0x80u ||
      (suffix && ((unsigned char)subject[length - suffix] & 0xc0u) == 0x80u))
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  subject += prefix;
  length -= prefix + suffix;
  size_t first_wide = 0, last_wide = length;
  bool wide_possible = true;
  for (size_t q = 0; q < preceding; ++q) {
    size_t width =
        shell_scalar_utf8_width(subject + first_wide, length - first_wide);
    if (!width) {
      wide_possible = false;
      break;
    }
    if (!shell_source_work_charge(width))
      return SHELL_CASE_MATCH_LIMIT;
    first_wide += width;
  }
  for (size_t q = 0; wide_possible && q < following; ++q) {
    if (!last_wide) {
      wide_possible = false;
      break;
    }
    size_t start = last_wide - 1u;
    while (((unsigned char)subject[start] & 0xc0u) == 0x80u)
      --start;
    if (!shell_source_work_charge(last_wide - start))
      return SHELL_CASE_MATCH_LIMIT;
    last_wide = start;
  }
  unsigned both = 0;
  for (size_t j = 1; j + bridge < length && both != CASE_MATCH_BOTH_MODES;
       ++j) {
    if (!shell_source_work_charge(question_count ? 1u : bridge + 1u))
      return SHELL_CASE_MATCH_LIMIT;
    if (!question_count && bridge &&
        memcmp(subject + j, p->bytes + close + 1u, bridge))
      continue;
    for (unsigned mode = 0; mode < 2u; ++mode) {
      unsigned bit = mode ? CASE_MATCH_UTF8_MODE : CASE_MATCH_BYTE_MODE;
      if (both & bit)
        continue;
      size_t prev = j - 1u, next = j + bridge, unit = 1u;
      if (mixed) {
        if (mode && ((unsigned char)subject[j] & 0xc0u) == 0x80u)
          continue;
        if (!case_bounded_core_at(p, anchor + 1u, close + 1u, bridge, subject,
                                  j, length, mode != 0u, &next)) {
          if (shell_source_work_exhausted())
            return SHELL_CASE_MATCH_LIMIT;
          continue;
        }
        if (next == length)
          continue;
      }
      if (mode) {
        if (((unsigned char)subject[j] & 0xc0u) == 0x80u)
          continue;
        if (question) {
          next = j;
          for (size_t k = 0; k < bridge && next < length; ++k) {
            size_t gap = shell_scalar_utf8_width(subject + next, length - next);
            if (!gap)
              return SHELL_CASE_UNSUPPORTED_PATTERN;
            if (!shell_source_work_charge(gap))
              return SHELL_CASE_MATCH_LIMIT;
            next += gap;
          }
          if (next >= length)
            continue;
        }
        if (((unsigned char)subject[next] & 0xc0u) == 0x80u)
          continue;
        while (((unsigned char)subject[prev] & 0xc0u) == 0x80u)
          --prev;
        unit = shell_scalar_utf8_width(subject + next, length - next);
        if (!unit)
          return SHELL_CASE_UNSUPPORTED_PATTERN;
        if (!shell_source_work_charge(j - prev + unit))
          return SHELL_CASE_MATCH_LIMIT;
      }
      if (mode ? !wide_possible : following > length)
        continue;
      size_t head = mode ? first_wide : preceding;
      size_t tail = mode ? last_wide : length - following;
      if (prev < head || next + unit > tail || (!leading && prev != head) ||
          (!trailing && next + unit != tail))
        continue; /* A missing star leaves no surplus beyond required units. */
      unsigned left_masks = 0, right_masks = 0;
      shell_case_match_t a = case_star_list_match(
          p, anchor + 1u + first->negate, close, first, subject, length,
          &left_masks, mode ? length : prev, mode ? prev : length, length - j,
          length - j, 0, false, true);
      if (a == SHELL_CASE_MATCH_LIMIT || a == SHELL_CASE_UNSUPPORTED_PATTERN)
        return a;
      if (!(left_masks & bit))
        continue;
      shell_case_match_t b = case_star_list_match(
          p, open + 1u + second->negate, last, second, subject, length,
          &right_masks, mode ? length : next, mode ? next : length,
          length - next - unit, length - next - unit, 0, false, true);
      if (b == SHELL_CASE_MATCH_LIMIT || b == SHELL_CASE_UNSUPPORTED_PATTERN)
        return b;
      both |= right_masks & bit;
    }
  }
  *modes |= both;
  return both == CASE_MATCH_BOTH_MODES ? SHELL_CASE_MATCH
         : both                        ? SHELL_CASE_MAY_MATCH
                                       : SHELL_CASE_NO_MATCH;
}

static SHELL_NONNULL(1, 5) shell_case_match_t
    case_explicit_set_match(const char *word, size_t length,
                            const char *subject, size_t subject_length,
                            unsigned *modes) {
  conditional_set_pattern_t pattern = {0};
  if (!shell_source_visit_quoted_word_policy(word, length, conditional_set_byte,
                                             &pattern, true))
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  bool recognized = false;
  shell_case_match_t required = case_required_class_match(
      &pattern, subject, subject_length, &recognized, modes);
  if (recognized)
    return required;
  if (!case_compile_explicit_sets(&pattern))
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  if (!subject)
    return SHELL_CASE_MAY_MATCH;
  shell_scalar_character_bounds_t bounds;
  if (!shell_scalar_character_bounds(subject, subject_length, &bounds))
    return SHELL_CASE_MATCH_LIMIT;
  if (!bounds.utf8_valid)
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  if (pattern.has_nonascii_set && bounds.prefix != subject_length) {
    shell_case_match_t extended =
        case_affixed_star_list(&pattern, subject, subject_length, modes);
    if (extended != SHELL_CASE_UNSUPPORTED_PATTERN)
      return extended;
    extended = case_two_star_lists(&pattern, subject, subject_length,
                                   bounds.lower, modes);
    if (extended != SHELL_CASE_UNSUPPORTED_PATTERN)
      return extended;
    extended = case_separated_lists(&pattern, subject, subject_length, modes);
    if (extended != SHELL_CASE_UNSUPPORTED_PATTERN)
      return extended;
    extended = case_anchored_lists_middle(&pattern, subject, subject_length,
                                          bounds.lower, modes);
    if (extended != SHELL_CASE_UNSUPPORTED_PATTERN)
      return extended;
    extended =
        case_bridged_star_lists(&pattern, subject, subject_length, modes);
    if (extended != SHELL_CASE_UNSUPPORTED_PATTERN)
      return extended;
    extended = case_three_list_edge(&pattern, subject, subject_length, modes);
    if (extended != SHELL_CASE_UNSUPPORTED_PATTERN)
      return extended;
    extended =
        case_floating_list_bridge(&pattern, subject, subject_length, modes);
    if (extended != SHELL_CASE_UNSUPPORTED_PATTERN)
      return extended;
    /* A single wide collating symbol has no byte-mode member. In
     * UTF-8, adjoining stars leave an edge or containment test. */
    if ((pattern.count == 2u &&
         ((pattern.atoms[0].kind == '*' && pattern.atoms[1].kind == '[') ||
          (pattern.atoms[0].kind == '[' && pattern.atoms[1].kind == '*'))) ||
        (pattern.count == 3u && pattern.atoms[0].kind == '*' &&
         pattern.atoms[1].kind == '[' && pattern.atoms[2].kind == '*')) {
      bool leading_star = pattern.atoms[0].kind == '*';
      bool trailing_star = pattern.atoms[pattern.count - 1u].kind == '*';
      size_t open = leading_star, stop = pattern.length - trailing_star;
      bool negate = pattern.atoms[open].negate;
      size_t inner = open + 1u + negate;
      size_t width = 0;
      bool bracket = inner < stop - 1u && !pattern.quoted[open] &&
                     pattern.bytes[open] == '[' && !pattern.quoted[stop - 1u] &&
                     pattern.bytes[stop - 1u] == ']';
      bool named =
          bracket && stop - inner > 3u && !pattern.quoted[inner] &&
          !pattern.quoted[inner + 1u] && pattern.bytes[inner] == '[' &&
          pattern.bytes[inner + 1u] == '.' &&
          case_wide_collating_end(&pattern, inner, &width) == stop - 1u;
      bool raw =
          !named && bracket && pattern.bytes[inner] >= 128u &&
          (width = conditional_utf8_literal_width(&pattern, inner)) != 0 &&
          width == stop - 1u - inner;
      if (named || raw) {
        size_t member_at = inner + (named ? 2u : 0u);
        bool wide_hit = false;
        size_t at = 0;
        if (leading_star && !trailing_star) {
          at = subject_length - 1u;
          while (((unsigned char)subject[at] & 0xc0u) == 0x80u)
            --at; /* The selector above was proved strict UTF-8. */
        }
        do {
          size_t unit =
              shell_scalar_utf8_width(subject + at, subject_length - at);
          if (!unit)
            return SHELL_CASE_UNSUPPORTED_PATTERN;
          if (!shell_source_work_charge(unit))
            return SHELL_CASE_MATCH_LIMIT;
          bool member = unit == width &&
                        !memcmp(subject + at, pattern.bytes + member_at, width);
          if (member != negate) {
            wide_hit = true;
            break;
          }
          at += unit;
        } while (leading_star && trailing_star && at < subject_length);
        /* The invalid byte-mode collating name cannot match any byte of
         * a strict UTF-8 selector. A complement matches every such byte. */
        bool byte_hit = negate;
        if (raw) {
          byte_hit = false;
          size_t first =
              leading_star && !trailing_star ? subject_length - 1u : 0u;
          size_t last =
              leading_star && trailing_star ? subject_length : first + 1u;
          for (size_t j = first; j < last; ++j) {
            if (!shell_source_work_charge(width))
              return SHELL_CASE_MATCH_LIMIT;
            bool member = memchr(pattern.bytes + member_at,
                                 (unsigned char)subject[j], width) != NULL;
            if (member != negate) {
              byte_hit = true;
              break;
            }
          }
        }
        *modes |= (wide_hit ? CASE_MATCH_UTF8_MODE : 0u) |
                  (byte_hit ? CASE_MATCH_BYTE_MODE : 0u);
        return wide_hit == byte_hit
                   ? (wide_hit ? SHELL_CASE_MATCH : SHELL_CASE_NO_MATCH)
                   : SHELL_CASE_MAY_MATCH;
      }
      if (bracket) {
        shell_case_match_t match = case_star_list_match(
            &pattern, inner, stop - 1u, &pattern.atoms[open], subject,
            subject_length, modes, 0, 0, 0, 0, 0, leading_star, trailing_star);
        if (match != SHELL_CASE_UNSUPPORTED_PATTERN)
          return match;
      }
    }
    if (subject_length < pattern.count) {
      bool fixed = true;
      for (size_t j = 0; j < pattern.count; ++j) {
        if (!shell_source_work_charge(1u))
          return SHELL_CASE_MATCH_LIMIT;
        if (pattern.atoms[j].kind == '*') {
          fixed = false;
          break;
        }
      }
      /* Literal bytes retain their width; every set or question atom
       * consumes at least one byte in either character mode. */
      if (fixed)
        return SHELL_CASE_NO_MATCH;
    }
    /* A fixed sequence of explicit UTF-8 lists consumes one unit per
     * atom. C/POSIX tests individual bytes of each explicit spelling;
     * UTF-8 tests its complete scalar. */
    size_t before = 0, after = pattern.count;
    while (before < after && !pattern.atoms[before].kind)
      ++before;
    while (after > before && !pattern.atoms[after - 1u].kind)
      --after;
    if (after - before >= 2u &&
        (pattern.atoms[before].kind == '[' ||
         pattern.atoms[before].kind == '?') &&
        subject_length >= pattern.count) {
      size_t suffix = pattern.count - after;
      const char *value = subject + before;
      size_t length = subject_length - before - suffix;
      size_t stop = pattern.length - suffix;
      if (!shell_source_work_charge(before + suffix))
        return SHELL_CASE_MATCH_LIMIT;
      if (memcmp(pattern.bytes, subject, before) ||
          memcmp(pattern.bytes + stop, value + length, suffix))
        return SHELL_CASE_NO_MATCH;
      size_t cursor = before, matched = 0;
      bool hit = true, byte_hit = subject_length == pattern.count;
      for (size_t atom = before; atom < after; ++atom) {
        if (!pattern.atoms[atom].kind) {
          if (cursor >= stop)
            return SHELL_CASE_UNSUPPORTED_PATTERN;
          size_t width = pattern.bytes[cursor] < 128u
                             ? 1u
                             : conditional_utf8_literal_width(&pattern, cursor);
          if (!width || width > after - atom || width > stop - cursor)
            return SHELL_CASE_UNSUPPORTED_PATTERN;
          size_t next =
              matched < length
                  ? shell_scalar_utf8_width(value + matched, length - matched)
                  : 0u;
          if (!shell_source_work_charge(width))
            return SHELL_CASE_MATCH_LIMIT;
          hit &= next == width &&
                 !memcmp(pattern.bytes + cursor, value + matched, width);
          if (byte_hit) {
            if (!shell_source_work_charge(width))
              return SHELL_CASE_MATCH_LIMIT;
            byte_hit = !memcmp(pattern.bytes + cursor, subject + atom, width);
          }
          cursor += width;
          matched += next;
          atom += width - 1u;
          continue;
        }
        if (pattern.atoms[atom].kind == '?') {
          if (cursor >= stop)
            return SHELL_CASE_UNSUPPORTED_PATTERN;
          if (!shell_source_work_charge(1u))
            return SHELL_CASE_MATCH_LIMIT;
          size_t width =
              matched < length
                  ? shell_scalar_utf8_width(value + matched, length - matched)
                  : 0u;
          hit &= width != 0;
          matched += width;
          ++cursor;
          continue;
        }
        if (pattern.atoms[atom].kind != '[' || cursor >= stop ||
            pattern.bytes[cursor] != '[')
          return SHELL_CASE_UNSUPPORTED_PATTERN;
        bool negate = pattern.atoms[atom].negate;
        size_t first = cursor + 1u + negate;
        size_t next =
            matched < length
                ? shell_scalar_utf8_width(value + matched, length - matched)
                : 0u;
        bool member = false, byte_member = false;
        size_t end = first;
        for (; end < stop;) {
          unsigned char current = pattern.bytes[end];
          if (current == ']' && !pattern.quoted[end] && end != first)
            break;
          if (current == '[' && case_explicit_digit_class(&pattern, end)) {
            size_t width = sizeof("[:digit:]") - 1u;
            if (width > stop - end)
              return SHELL_CASE_UNSUPPORTED_PATTERN;
            if (!shell_source_work_charge(width))
              return SHELL_CASE_MATCH_LIMIT;
            member |=
                next == 1u && shell_ascii_digit((unsigned char)value[matched]);
            byte_member |=
                byte_hit && shell_ascii_digit((unsigned char)subject[atom]);
            end += width;
            continue;
          }
          if (current == '[' && !pattern.quoted[end] && end + 1u < stop &&
              !pattern.quoted[end + 1u] &&
              shell_ascii_in(":.=", pattern.bytes[end + 1u])) {
            unsigned char symbol;
            size_t next_member =
                pattern.bytes[end + 1u] == '.'
                    ? conditional_symbol_end(&pattern, end, '.', &symbol)
                    : 0;
            if (!next_member && pattern.bytes[end + 1u] == '.') {
              size_t width;
              next_member = case_wide_collating_end(&pattern, end, &width);
              if (!next_member || next_member > stop)
                return SHELL_CASE_UNSUPPORTED_PATTERN;
              if (!shell_source_work_charge(next_member - end))
                return SHELL_CASE_MATCH_LIMIT;
              member |= next == width && !memcmp(pattern.bytes + end + 2u,
                                                 value + matched, width);
              end = next_member;
              continue;
            }
            if (!next_member || next_member > stop)
              return SHELL_CASE_UNSUPPORTED_PATTERN;
            if (!shell_source_work_charge(next_member - end))
              return SHELL_CASE_MATCH_LIMIT;
            member |= next == 1u && (unsigned char)value[matched] == symbol;
            byte_member |= byte_hit && (unsigned char)subject[atom] == symbol;
            end = next_member;
            continue;
          }
          size_t width = current < 128u
                             ? 1u
                             : conditional_utf8_literal_width(&pattern, end);
          if (!width || width > stop - end)
            return SHELL_CASE_UNSUPPORTED_PATTERN;
          if (!shell_source_work_charge(width))
            return SHELL_CASE_MATCH_LIMIT;
          member |= next == width &&
                    !memcmp(pattern.bytes + end, value + matched, width);
          if (current < 128u && stop - end > 2u &&
              conditional_range_follows(&pattern, end + 1u) &&
              pattern.bytes[end + 2u] == current) {
            /* The compiler accepted this equal ASCII range as one member. */
            if (!shell_source_work_charge(2u))
              return SHELL_CASE_MATCH_LIMIT;
            byte_member |= byte_hit && (unsigned char)subject[atom] == current;
            end += 3u;
            continue;
          }
          if (current >= 128u &&
              conditional_range_follows(&pattern, end + width)) {
            size_t rhs = end + width + 1u;
            /* UTF-8 matches the one equal scalar endpoint. In C/POSIX
             * the hyphen ranges from the last left byte to the first
             * right byte. The other bytes are individual members. */
            if (rhs >= stop || width > stop - rhs)
              return SHELL_CASE_UNSUPPORTED_PATTERN;
            if (!shell_source_work_charge(width + 1u +
                                          (byte_hit ? 2u * width : 0u)))
              return SHELL_CASE_MATCH_LIMIT;
            if (byte_hit) {
              unsigned char ch = (unsigned char)subject[atom];
              byte_member |=
                  (ch >= pattern.bytes[end + width - 1u] &&
                   ch <= pattern.bytes[rhs]) ||
                  memchr(pattern.bytes + end, ch, width - 1u) != NULL ||
                  memchr(pattern.bytes + rhs + 1u, ch, width - 1u) != NULL;
            }
            end = rhs + width;
            continue;
          }
          if (byte_hit) {
            if (!shell_source_work_charge(width))
              return SHELL_CASE_MATCH_LIMIT;
            byte_member |= memchr(pattern.bytes + end,
                                  (unsigned char)subject[atom], width) != NULL;
          }
          end += width;
        }
        if (end == first || end >= stop)
          return SHELL_CASE_UNSUPPORTED_PATTERN;
        byte_hit &= byte_member != negate;
        cursor = end + 1u;
        hit &= next && member != negate;
        matched += next;
      }
      if (cursor != stop)
        return SHELL_CASE_UNSUPPORTED_PATTERN;
      bool utf8_hit = hit && matched == length;
      *modes |= (byte_hit ? CASE_MATCH_BYTE_MODE : 0u) |
                (utf8_hit ? CASE_MATCH_UTF8_MODE : 0u);
      return byte_hit == utf8_hit
                 ? (byte_hit ? SHELL_CASE_MATCH : SHELL_CASE_NO_MATCH)
                 : SHELL_CASE_MAY_MATCH;
    }
    /* A single bracket atom may have strict literal affixes. A
     * complete literal UTF-8 affix reserves the same bytes in both modes. */
    size_t set = 0;
    while (set < pattern.count && !pattern.atoms[set].kind)
      ++set;
    if (set == pattern.count || pattern.atoms[set].kind != '[')
      return SHELL_CASE_UNSUPPORTED_PATTERN;
    for (size_t j = set + 1u; j < pattern.count; ++j)
      if (pattern.atoms[j].kind)
        return SHELL_CASE_UNSUPPORTED_PATTERN;
    size_t suffix = pattern.count - set - 1u;
    if (subject_length < set + suffix)
      return SHELL_CASE_NO_MATCH;
    if (!shell_source_work_charge(set + suffix))
      return SHELL_CASE_MATCH_LIMIT;
    if (memcmp(pattern.bytes, subject, set) ||
        memcmp(pattern.bytes + pattern.length - suffix,
               subject + subject_length - suffix, suffix))
      return SHELL_CASE_NO_MATCH;
    subject += set;
    subject_length -= set + suffix;
    if (!subject_length)
      return SHELL_CASE_NO_MATCH;
    if (subject_length == 1u) {
      if (!shell_scalar_pattern_atom_matches(&pattern.atoms[set],
                                             (unsigned char)subject[0]))
        return SHELL_CASE_NO_MATCH;
      *modes |= CASE_MATCH_BOTH_MODES;
      return SHELL_CASE_MATCH;
    }
    bool negate = pattern.atoms[set].negate;
    bool member = false;
    size_t i = set + 1u + negate;
    size_t end = pattern.length - suffix - 1u;
    for (; i < end;) {
      if (pattern.bytes[i] == '[' && case_explicit_digit_class(&pattern, i)) {
        i += sizeof("[:digit:]") - 1u;
        continue;
      }
      if (pattern.bytes[i] == '[' && !pattern.quoted[i] && i + 1u < end &&
          pattern.bytes[i + 1u] == '.' && !pattern.quoted[i + 1u]) {
        unsigned char member;
        size_t after = conditional_symbol_end(&pattern, i, '.', &member);
        if (!after)
          return SHELL_CASE_UNSUPPORTED_PATTERN;
        /* This validated collating spelling projects to one ASCII member. */
        i = after;
        continue;
      }
      /* The set compiler already rejected ranges and unsupported
       * subbrackets. After skipping the two supported special terms,
       * any remaining ASCII byte here denotes a literal member. */
      if (pattern.bytes[i] < 128u) {
        if (!shell_source_work_charge(1))
          return SHELL_CASE_MATCH_LIMIT;
        /* An ASCII member cannot equal this non-ASCII selector. */
        ++i;
        continue;
      }
      size_t width = conditional_utf8_literal_width(&pattern, i);
      if (!width || width > end - i)
        return SHELL_CASE_UNSUPPORTED_PATTERN;
      if (!shell_source_work_charge(width))
        return SHELL_CASE_MATCH_LIMIT;
      member |=
          width == subject_length && !memcmp(pattern.bytes + i, subject, width);
      i += width;
    }
    if (shell_scalar_utf8_width(subject, subject_length) == subject_length &&
        member != negate) {
      *modes |= CASE_MATCH_UTF8_MODE;
      return SHELL_CASE_MAY_MATCH;
    }
    return SHELL_CASE_NO_MATCH;
  }
  const char *rest = subject;
  size_t remaining = subject_length;
  bool bytes, characters;
  if (!shell_scalar_pattern_match(pattern.atoms, pattern.count, true, true,
                                  false, &rest, &remaining, &bytes))
    return SHELL_CASE_MATCH_LIMIT;
  rest = subject;
  remaining = subject_length;
  if (!shell_scalar_pattern_match(pattern.atoms, pattern.count, true, true,
                                  true, &rest, &remaining, &characters))
    return SHELL_CASE_MATCH_LIMIT;
  *modes |= (bytes ? CASE_MATCH_BYTE_MODE : 0u) |
            (characters ? CASE_MATCH_UTF8_MODE : 0u);
  if (bytes != characters)
    return SHELL_CASE_MAY_MATCH;
  return bytes ? SHELL_CASE_MATCH : SHELL_CASE_NO_MATCH;
}

#include "shell_case_extglob_impl.h"

#include "shell_case_extglob_compose_impl.h"

/* Keep the larger matching frame off the ordinary single-star path. Only an
 * evaluated alternative can add mode-specific evidence. */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static SHELL_NONNULL(1, 5) bool case_extended_match(const char *word,
                                                    size_t length,
                                                    const char *subject,
                                                    size_t subject_length,
                                                    unsigned *modes) {
  if (shell_source_word_has_dynamic_syntax_in_context(word, length,
                                                      SHELL_SOURCE_WORD_CASE))
    return false;
  if (case_extglob_candidate(word, length)) {
    shell_case_match_t group =
        case_extglob_match(word, length, subject, subject_length);
    if (group == SHELL_CASE_MATCH)
      *modes = CASE_MATCH_BOTH_MODES;
    if (group != SHELL_CASE_UNSUPPORTED_PATTERN)
      return group != SHELL_CASE_MATCH_LIMIT;
    if (shell_source_resource_error() == SHELL_OK) {
      group =
          case_extglob_compose(word, length, subject, subject_length, modes);
      if (group != SHELL_CASE_UNSUPPORTED_PATTERN)
        return group != SHELL_CASE_MATCH_LIMIT;
    }
  }
  if (length <= SHELL_CASE_LOCAL_BYTES && memchr(word, '[', length)) {
    shell_case_match_t sets =
        case_explicit_set_match(word, length, subject, subject_length, modes);
    if (sets != SHELL_CASE_UNSUPPORTED_PATTERN ||
        shell_source_resource_error() != SHELL_OK)
      return sets != SHELL_CASE_MATCH_LIMIT;
  }
  /* Bound the projected units, not quote and continuation syntax. The
   * source scanner still charges the original input bytes. */
  pattern_unit_t units[SHELL_CASE_LOCAL_BYTES];
  case_extended_builder_t extended = {
      .pattern = {.units = units, .capacity = SHELL_CASE_LOCAL_BYTES}};
  if (!shell_source_visit_quoted_word_policy(word, length, case_extended_byte,
                                             &extended, true))
    return false;
  pattern_builder_t builder = extended.pattern;
  if ((!builder.has_question && builder.stars < 2) ||
      (extended.non_ascii &&
       !question_pattern_valid_utf8(units, builder.length)))
    return false;
  if (!subject)
    return true;

  /* In valid UTF-8, a complete literal run matches only at character
   * boundaries. Stars can therefore use byte search, but a question matches
   * one byte in C/POSIX and one character in UTF-8. */
  shell_scalar_character_bounds_t bounds;
  if (!shell_scalar_character_bounds(subject, subject_length, &bounds) ||
      !bounds.utf8_valid)
    return false;
  if (builder.has_question) {
    size_t first = builder.stars ? builder.first_star : builder.length;
    size_t last = builder.stars ? builder.last_star : builder.length;
    bool bytes = match_questions(units, builder.length, first, last, subject,
                                 subject_length, false);
    bool utf8 = bounds.prefix == subject_length
                    ? bytes
                    : shell_source_resource_error() == SHELL_OK &&
                          match_questions(units, builder.length, first, last,
                                          subject, subject_length, true);
    *modes |= (bytes ? CASE_MATCH_BYTE_MODE : 0u) |
              (utf8 ? CASE_MATCH_UTF8_MODE : 0u);
  } else {
    size_t prefix[SHELL_CASE_LOCAL_BYTES];
    if (match_pattern(units, builder.length, builder.first_star,
                      builder.last_star, subject, subject_length, prefix))
      *modes = CASE_MATCH_BOTH_MODES;
  }
  return true;
}

static SHELL_NONNULL(1, 6) shell_case_match_t
    case_clause_match_modes(const char *source, size_t start, size_t end,
                            const char *subject, size_t subject_length,
                            unsigned *matched_modes) {
  /* Alternatives belong to the same arm. They may prove that arm jointly
   * even when a different alternative matches in each executor mode. */
  unsigned modes = 0;
  unsigned char local[SHELL_CASE_LOCAL_BYTES];
  for (;;) {
    if (shell_source_resource_error() != SHELL_OK)
      return SHELL_CASE_MATCH_LIMIT;
    size_t word_end = start;
    if (!shell_source_skip_shell_word(source, end, start, &word_end))
      return shell_source_resource_error() != SHELL_OK
                 ? SHELL_CASE_MATCH_LIMIT
                 : SHELL_CASE_UNSUPPORTED_PATTERN;
    size_t length = word_end - start;
    size_t mark = shell_source_scratch_mark();
    unsigned char *storage = NULL;
    if (subject && modes != CASE_MATCH_BOTH_MODES) {
      storage =
          length <= sizeof(local) ? local : shell_source_scratch_take(length);
      if (!storage)
        return SHELL_CASE_MATCH_LIMIT;
    }
    case_pattern_builder_t builder = {.bytes = storage, .capacity = length};
    bool supported = case_pattern_project(source + start, length, &builder);
    if (supported && !subject) {
      if (builder.has_star && builder.length == 0)
        modes = CASE_MATCH_BOTH_MODES;
    } else if (supported && modes != CASE_MATCH_BOTH_MODES) {
      size_t prefix = builder.has_star ? builder.prefix_length : builder.length;
      shell_case_pattern_t pattern = {storage, prefix, builder.length - prefix,
                                      builder.has_star};
      if (shell_case_pattern_matches(&pattern, subject, subject_length))
        modes = CASE_MATCH_BOTH_MODES;
    } else if ((builder.needs_extended ||
                case_extglob_candidate(source + start, length)) &&
               shell_source_resource_error() == SHELL_OK) {
      const char *value = modes == CASE_MATCH_BOTH_MODES ? NULL : subject;
      supported = case_extended_match(source + start, length, value,
                                      value ? subject_length : 0, &modes);
    }
    shell_source_scratch_release(mark);
    if (shell_source_resource_error() != SHELL_OK)
      return SHELL_CASE_MATCH_LIMIT;
    if (!supported)
      return SHELL_CASE_UNSUPPORTED_PATTERN;
    size_t separator;
    if (!shell_source_scan_inline_continuations(source, end, word_end,
                                                &separator))
      return SHELL_CASE_MATCH_LIMIT;
    if (source[separator] == ')' || separator + 1 == end) {
      *matched_modes = modes;
      return modes == CASE_MATCH_BOTH_MODES ? SHELL_CASE_MATCH
             : modes || !subject            ? SHELL_CASE_MAY_MATCH
                                            : SHELL_CASE_NO_MATCH;
    }
    if (!shell_source_scan_inline_continuations(source, end, separator + 1,
                                                &start))
      return SHELL_CASE_MATCH_LIMIT;
  }
}

shell_case_match_t shell_case_clause_profile(const char *source, size_t start,
                                             size_t end, const char *subject,
                                             size_t length, unsigned mode) {
  unsigned modes = 0;
  shell_case_match_t m =
      case_clause_match_modes(source, start, end, subject, length, &modes);
  if (m != SHELL_CASE_MAY_MATCH || mode == SHELL_DEP_ENTRY_CHARACTERS_EITHER)
    return m;
  unsigned bit = mode == SHELL_DEP_ENTRY_CHARACTERS_UTF8 ? CASE_MATCH_UTF8_MODE
                                                         : CASE_MATCH_BYTE_MODE;
  return (modes & bit) ? SHELL_CASE_MATCH : SHELL_CASE_NO_MATCH;
}
shell_case_match_t shell_case_clause_match(const char *source, size_t start,
                                           size_t end, const char *subject,
                                           size_t subject_length) {
  unsigned modes;
  return case_clause_match_modes(source, start, end, subject, subject_length,
                                 &modes);
}

static SHELL_NONNULL(1) bool case_arm_suffix_empty(
    const shell_parse_result_t *parsed, uint16_t next) {
  while (next != UINT16_MAX) {
    const shell_case_clause_t *arm = &parsed->case_clauses[next];
    if (arm->command_count || arm->group_count)
      return false;
    next = arm->next;
  }
  return true;
}

static SHELL_NONNULL(1, 2, 3) bool case_same_pattern_spelling(
    const char *source, const shell_case_clause_t *a,
    const shell_case_clause_t *b) {
  size_t bytes = a->body_start - a->patterns_start;
  return bytes == b->body_start - b->patterns_start &&
         shell_source_work_charge(bytes) &&
         memcmp(source + a->patterns_start, source + b->patterns_start,
                bytes) == 0;
}

/* Walk the same framed alternative boundaries as clause admission. */
static SHELL_NONNULL(1, 3, 4) bool case_proof_alternative(const char *source,
                                                          size_t limit,
                                                          size_t *cursor,
                                                          size_t *end) {
  size_t word_end = *cursor, separator;
  if (!shell_source_skip_shell_word(source, limit, *cursor, &word_end) ||
      !shell_source_scan_inline_continuations(source, limit, word_end,
                                              &separator))
    return false;
  *end = word_end;
  if (source[separator] == ')') {
    *cursor = limit;
    return true;
  }
  return shell_source_scan_inline_continuations(source, limit, separator + 1,
                                                cursor);
}

/* Restrict inclusion proofs to raw ASCII literals and one active star.
 * Other admitted spellings still use exact lexical alternative equality. */
static SHELL_NONNULL(1, 4) bool case_proof_simple_pattern(const char *source,
                                                          size_t start,
                                                          size_t end,
                                                          size_t *star) {
  *star = end;
  for (size_t i = start; i < end; i++) {
    if (!shell_source_work_charge(1))
      return false;
    unsigned char c = (unsigned char)source[i];
    if (c == '*' && *star == end)
      *star = i;
    else if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
               (c >= '0' && c <= '9') || c == '_' || c == '-'))
      return false;
  }
  return true;
}

static SHELL_NONNULL(1) bool case_proof_star_covers(const char *source,
                                                    size_t other,
                                                    size_t other_end,
                                                    size_t start, size_t end) {
  size_t outer_star, inner_star;
  if (!case_proof_simple_pattern(source, other, other_end, &outer_star) ||
      outer_star == other_end ||
      !case_proof_simple_pattern(source, start, end, &inner_star))
    return false;
  size_t prefix = outer_star - other, suffix = other_end - outer_star - 1;
  /* A narrower star must imply both complete outer anchors; a
   * literal instead needs only enough room for both to be disjoint. */
  bool anchors_fit = inner_star == end ? prefix + suffix <= end - start
                                       : prefix <= inner_star - start &&
                                             suffix <= end - inner_star - 1;
  return anchors_fit && shell_source_work_charge(prefix + suffix) &&
         !memcmp(source + other, source + start, prefix) &&
         !memcmp(source + outer_star + 1, source + end - suffix, suffix);
}

static SHELL_NONNULL(1) bool case_proof_literal_equal(const char *source,
                                                      size_t other,
                                                      size_t other_end,
                                                      size_t start,
                                                      size_t end) {
  size_t outer_length = other_end - other, inner_length = end - start;
  if (outer_length > SHELL_CASE_LOCAL_BYTES ||
      inner_length > SHELL_CASE_LOCAL_BYTES)
    return false;
  unsigned char outer[SHELL_CASE_LOCAL_BYTES], inner[SHELL_CASE_LOCAL_BYTES];
  case_pattern_builder_t a = {.bytes = outer, .capacity = outer_length};
  case_pattern_builder_t b = {.bytes = inner, .capacity = inner_length};
  return case_pattern_project(source + other, outer_length, &a) &&
         !a.has_star &&
         case_pattern_project(source + start, inner_length, &b) &&
         !b.has_star && a.length == b.length &&
         shell_source_work_charge(a.length) && !memcmp(outer, inner, a.length);
}

static uint64_t case_proof_ascii_member(unsigned char c) {
  if (c >= 'a' && c <= 'z')
    return UINT64_C(1) << (c - 'a');
  if (c >= 'A' && c <= 'Z')
    return UINT64_C(1) << (26 + c - 'A');
  if (c >= '0' && c <= '9')
    return UINT64_C(1) << (52 + c - '0');
  return c == '_' ? UINT64_C(1) << 62 : 0;
}

/* Model one raw fixed-position atom. Question includes symbols outside
 * the ASCII member domain, so a finite set cannot be mistaken for it. */
static SHELL_NONNULL(1, 3, 5) uint64_t
    case_proof_fixed_atom(const char *source, size_t end, size_t *at, bool list,
                          bool *complement) {
  *complement = false;
  if (*at == end || !shell_source_work_charge(1))
    return 0;
  unsigned char c = (unsigned char)source[(*at)++];
  if (c == '?')
    return UINT64_MAX;
  if (!list || c != '[')
    return case_proof_ascii_member(c);
  if (*at < end && source[*at] == '!') {
    if (!shell_source_work_charge(1))
      return 0;
    *complement = true;
    ++*at;
  }
  uint64_t members = 0;
  while (*at < end) {
    if (!shell_source_work_charge(1))
      return 0;
    c = (unsigned char)source[(*at)++];
    if (c == ']')
      return members;
    static const char digit_suffix[] = ":digit:]";
    size_t digit_bytes = sizeof(digit_suffix) - 1;
    if (c == '[' && digit_bytes <= end - *at &&
        shell_source_work_charge(digit_bytes) &&
        !memcmp(source + *at, digit_suffix, digit_bytes)) {
      /* This is the explicitly modeled portable digit class, not a
       * general locale-defined character class. */
      for (unsigned char digit = '0'; digit <= '9'; ++digit)
        members |= case_proof_ascii_member(digit);
      *at += digit_bytes;
      continue;
    }
    if (c == '[' && end - *at >= 4 && shell_source_work_charge(4) &&
        source[*at] == '.' && source[*at + 2] == '.' &&
        source[*at + 3] == ']') {
      uint64_t symbol = case_proof_ascii_member((unsigned char)source[*at + 1]);
      if (!symbol)
        return 0;
      /* Only the admitted one-byte literal collating symbol. */
      members |= symbol;
      *at += 4;
      continue;
    }
    uint64_t bit = case_proof_ascii_member(c);
    if (!bit)
      return 0;
    if (*at < end && source[*at] == '-') {
      /* Only an equal ASCII endpoint has portable singleton meaning.
       * Leave ordinary intervals to the modeled locale matcher. */
      if (end - *at < 2 || !shell_source_work_charge(2) ||
          (unsigned char)source[*at + 1] != c)
        return 0;
      *at += 2;
    }
    members |= bit;
  }
  return 0;
}

static SHELL_NONNULL(1, 4, 8) bool case_proof_fixed_prefix_sources(
    const char *source, size_t other, size_t other_end, const char *target,
    size_t start, size_t end, bool lists, size_t *after) {
  while (other < other_end && start < end) {
    bool outer_complement, inner_complement;
    uint64_t outer = case_proof_fixed_atom(source, other_end, &other, lists,
                                           &outer_complement);
    uint64_t inner =
        case_proof_fixed_atom(target, end, &start, lists, &inner_complement);
    /* Reverse inclusion of excluded spellings is sufficient when both
     * sets are complemented. Don't infer inclusion across polarities. */
    if (!outer || !inner)
      return false;
    /* A question atom covers either polarity in the supported one-position
     * domain. Other positive sets do not cover complemented sets. */
    if (outer != UINT64_MAX &&
        (outer_complement != inner_complement ||
         (outer_complement ? (outer & ~inner) : (inner & ~outer))))
      return false;
  }
  *after = start;
  return other == other_end;
}

static SHELL_NONNULL(1, 7) bool case_proof_fixed_prefix(
    const char *source, size_t other, size_t other_end, size_t start,
    size_t end, bool lists, size_t *after) {
  return case_proof_fixed_prefix_sources(source, other, other_end, source,
                                         start, end, lists, after);
}

static SHELL_NONNULL(1) bool case_proof_fixed_covers(const char *source,
                                                     size_t other,
                                                     size_t other_end,
                                                     size_t start, size_t end,
                                                     bool lists) {
  size_t after;
  return case_proof_fixed_prefix(source, other, other_end, start, end, lists,
                                 &after) &&
         after == end;
}

static SHELL_NONNULL(1, 4) bool case_proof_fixed_width(const char *source,
                                                       size_t start, size_t end,
                                                       size_t *width) {
  *width = 0;
  while (start < end) {
    bool complement;
    if (!case_proof_fixed_atom(source, end, &start, true, &complement))
      return false;
    ++*width;
  }
  return true;
}

static SHELL_NONNULL(1) bool case_proof_fixed_suffix(const char *source,
                                                     size_t other,
                                                     size_t other_end,
                                                     size_t start, size_t end) {
  size_t outer_width, inner_width;
  if (!case_proof_fixed_width(source, other, other_end, &outer_width) ||
      !case_proof_fixed_width(source, start, end, &inner_width) ||
      inner_width < outer_width)
    return false;
  for (size_t skip = inner_width - outer_width; skip; --skip) {
    bool complement;
    if (!case_proof_fixed_atom(source, end, &start, true, &complement))
      return false;
  }
  return case_proof_fixed_covers(source, other, other_end, start, end, true);
}

static SHELL_NONNULL(1) size_t
    case_proof_first_star(const char *source, size_t start, size_t end) {
  for (size_t i = start; i < end; i++) {
    if (!shell_source_work_charge(1))
      return end;
    if (source[i] == '*')
      return i;
  }
  return end;
}

static SHELL_NONNULL(1) bool case_proof_aligned_star(const char *source,
                                                     size_t other,
                                                     size_t other_end,
                                                     size_t start, size_t end) {
  size_t outer = case_proof_first_star(source, other, other_end);
  if (outer == other_end)
    return false;
  size_t inner = case_proof_first_star(source, start, end);
  /* Atom parsing on both sides rejects escaped or additional stars.
   * For a star-free target, the suffix is restricted to what the prefix
   * left over: otherwise the same atom could satisfy both anchors. */
  size_t after;
  if (!case_proof_fixed_prefix(source, other, outer, start, inner, true,
                               &after))
    return false;
  size_t suffix_start = after;
  if (inner != end) {
    while (after < inner) {
      bool complement;
      if (!case_proof_fixed_atom(source, inner, &after, true, &complement))
        return false;
    }
    suffix_start = inner + 1;
  }
  return case_proof_fixed_suffix(source, outer + 1, other_end, suffix_start,
                                 end);
}

static SHELL_NONNULL(1) bool case_proof_ascii_span(const unsigned char *bytes,
                                                   size_t length) {
  for (size_t i = 0; i < length; ++i)
    if (!shell_source_work_charge(1) || bytes[i] >= 128)
      return false;
  return true;
}

static SHELL_NONNULL(1) bool case_proof_projected_star(const char *source,
                                                       size_t other,
                                                       size_t other_end,
                                                       size_t start,
                                                       size_t end) {
  size_t outer_length = other_end - other, inner_length = end - start;
  if (outer_length > SHELL_CASE_LOCAL_BYTES ||
      inner_length > SHELL_CASE_LOCAL_BYTES)
    return false;
  unsigned char outer[SHELL_CASE_LOCAL_BYTES], inner[SHELL_CASE_LOCAL_BYTES];
  case_pattern_builder_t a = {.bytes = outer, .capacity = outer_length};
  case_pattern_builder_t b = {.bytes = inner, .capacity = inner_length};
  if (!case_pattern_project(source + other, outer_length, &a) || !a.has_star ||
      !case_pattern_project(source + start, inner_length, &b) ||
      !case_proof_ascii_span(outer, a.length) ||
      !case_proof_ascii_span(inner, b.length))
    return false;
  size_t left = a.prefix_length, right = a.length - left;
  /* ASCII decoded anchors have the same boundaries in both modeled
   * locales. Protected stars are literals in the projection. */
  bool fits = b.has_star ? left <= b.prefix_length &&
                               right <= b.length - b.prefix_length
                         : left + right <= b.length;
  return fits && shell_source_work_charge(left + right) &&
         !memcmp(outer, inner, left) &&
         !memcmp(outer + left, inner + b.length - right, right);
}

static SHELL_NONNULL(1, 4) bool case_proof_atoms_match_projected(
    const char *source, size_t start, size_t end, const unsigned char *literal,
    size_t length) {
  for (size_t i = 0; i < length; ++i) {
    if (!shell_source_work_charge(1))
      return false;
    bool complement;
    uint64_t atom =
        case_proof_fixed_atom(source, end, &start, true, &complement);
    uint64_t member = case_proof_ascii_member(literal[i]);
    if (complement || !(atom & member))
      return false;
  }
  return start == end;
}

/* Apply admitted fixed atoms to the decoded form of a protected literal.
 * Keep cases with an active target metacharacter on the language proof. */
static SHELL_NONNULL(1) bool case_proof_fixed_covers_projected_literal(
    const char *source, size_t other, size_t other_end, size_t start,
    size_t end) {
  size_t bytes = end - start;
  if (bytes > SHELL_CASE_LOCAL_BYTES)
    return false;
  unsigned char literal[SHELL_CASE_LOCAL_BYTES];
  case_pattern_builder_t projected = {.bytes = literal, .capacity = bytes};
  if (!case_pattern_project(source + start, bytes, &projected) ||
      projected.has_star)
    return false;
  size_t star = case_proof_first_star(source, other, other_end);
  if (star == other_end)
    return case_proof_atoms_match_projected(source, other, other_end, literal,
                                            projected.length);
  size_t left, right;
  if (!case_proof_ascii_span(literal, projected.length) ||
      !case_proof_fixed_width(source, other, star, &left) ||
      !case_proof_fixed_width(source, star + 1, other_end, &right) ||
      left + right > projected.length)
    return false;
  return case_proof_atoms_match_projected(source, other, star, literal, left) &&
         case_proof_atoms_match_projected(source, star + 1, other_end,
                                          literal + projected.length - right,
                                          right);
}

static SHELL_NONNULL(1, 4, 6) bool case_proof_literal_matches_fixed_prefix(
    const char *source, size_t start, size_t end, const unsigned char *literal,
    size_t length, size_t *after) {
  for (size_t i = 0; i < length; ++i) {
    if (!shell_source_work_charge(1))
      return false;
    bool complement;
    uint64_t atom =
        case_proof_fixed_atom(source, end, &start, true, &complement);
    uint64_t member = case_proof_ascii_member(literal[i]);
    if (complement || !member || atom != member)
      return false;
  }
  *after = start;
  return true;
}

static SHELL_NONNULL(1) bool case_proof_projected_covers_fixed(
    const char *source, size_t other, size_t other_end, size_t start,
    size_t end) {
  size_t bytes = other_end - other;
  if (bytes > SHELL_CASE_LOCAL_BYTES)
    return false;
  unsigned char literal[SHELL_CASE_LOCAL_BYTES];
  case_pattern_builder_t projected = {.bytes = literal, .capacity = bytes};
  if (!case_pattern_project(source + other, bytes, &projected))
    return false;
  size_t left = projected.has_star ? projected.prefix_length : projected.length;
  size_t after;
  if (!case_proof_literal_matches_fixed_prefix(source, start, end, literal,
                                               left, &after))
    return false;
  if (!projected.has_star)
    return after == end;
  size_t right = projected.length - left, width;
  if (!case_proof_fixed_width(source, after, end, &width) || width < right)
    return false;
  for (size_t skip = width - right; skip; --skip) {
    bool complement;
    if (!case_proof_fixed_atom(source, end, &after, true, &complement))
      return false;
  }
  return case_proof_literal_matches_fixed_prefix(
             source, after, end, literal + left, right, &after) &&
         after == end;
}

typedef struct {
  char *bytes;
  size_t length, capacity;
} case_proof_fixed_projection_t;

static SHELL_NONNULL(3) bool case_proof_fixed_project_byte(unsigned char byte,
                                                           bool quoted,
                                                           void *data) {
  case_proof_fixed_projection_t *projection = data;
  if ((quoted && !case_proof_ascii_member(byte)) ||
      projection->length == projection->capacity ||
      !shell_source_work_charge(1))
    return false;
  projection->bytes[projection->length++] = (char)byte;
  return true;
}

static SHELL_NONNULL(1) bool case_proof_protected_fixed_covers(
    const char *source, size_t other, size_t other_end, size_t start,
    size_t end) {
  if (other_end - other > SHELL_CASE_LOCAL_BYTES ||
      end - start > SHELL_CASE_LOCAL_BYTES)
    return false;
  char storage[2 * SHELL_CASE_LOCAL_BYTES];
  case_proof_fixed_projection_t a = {storage, 0, SHELL_CASE_LOCAL_BYTES};
  case_proof_fixed_projection_t b = {storage + SHELL_CASE_LOCAL_BYTES, 0,
                                     SHELL_CASE_LOCAL_BYTES};
  /* Removing protection is safe only for literal ASCII member bytes.
   * In particular, a quoted '?' or bracket must not become an atom. */
  return shell_source_visit_quoted_word_policy(
             source + other, other_end - other, case_proof_fixed_project_byte,
             &a, true) &&
         shell_source_visit_quoted_word_policy(source + start, end - start,
                                               case_proof_fixed_project_byte,
                                               &b, true) &&
         case_proof_fixed_covers(storage, 0, a.length, SHELL_CASE_LOCAL_BYTES,
                                 SHELL_CASE_LOCAL_BYTES + b.length, true);
}

typedef struct {
  uint64_t members;
  bool complement;
} case_proof_run_atom_t;

static bool case_proof_run_atom_covered(uint64_t outer, bool complement,
                                        case_proof_run_atom_t target) {
  return outer == UINT64_MAX || (complement == target.complement &&
                                 !(complement ? (outer & ~target.members)
                                              : (target.members & ~outer)));
}

static SHELL_NONNULL(1, 3) bool case_proof_run_anchor(
    const char *source, size_t start, const case_proof_run_atom_t *target,
    size_t stop, size_t width) {
  for (size_t i = 0; i < width; ++i) {
    bool complement;
    uint64_t outer =
        case_proof_fixed_atom(source, stop, &start, true, &complement);
    if (!outer || !case_proof_run_atom_covered(outer, complement, target[i]))
      return false;
  }
  return start == stop;
}

static SHELL_NONNULL(1, 4, 6) bool case_proof_find_island(
    const case_proof_run_atom_t *text, size_t start, size_t end,
    const char *island, size_t length, size_t *after) {
  for (; start < end; ++start) {
    size_t atom_index = 0, target_index = start;
    while (atom_index < length && target_index < end) {
      bool complement;
      uint64_t atom =
          case_proof_fixed_atom(island, length, &atom_index, true, &complement);
      if (!atom)
        return false;
      if (!case_proof_run_atom_covered(atom, complement, text[target_index]))
        break;
      ++target_index;
      if (atom_index == length) {
        *after = target_index;
        return true;
      }
    }
  }
  return false;
}

typedef struct {
  case_proof_run_atom_t atoms[SHELL_CASE_LOCAL_BYTES];
  uint16_t splits[3];
  size_t length, count;
} case_proof_runs_t;

static SHELL_NONNULL(1,
                     4) bool case_proof_target_runs(const char *source,
                                                    size_t start, size_t end,
                                                    case_proof_runs_t *runs) {
  size_t length = end - start;
  unsigned char text[SHELL_CASE_LOCAL_BYTES];
  case_pattern_builder_t target = {.bytes = text, .capacity = length};
  if (case_pattern_project(source + start, length, &target)) {
    runs->length = target.length;
    runs->count = target.has_star;
    if (target.has_star)
      runs->splits[0] = (uint16_t)target.prefix_length;
    for (size_t i = 0; i < runs->length; ++i) {
      if (!shell_source_work_charge(1) || text[i] >= 128)
        return false;
      uint64_t member = case_proof_ascii_member(text[i]);
      runs->atoms[i] =
          (case_proof_run_atom_t){member ? member : UINT64_C(1) << 63, false};
    }
    return true;
  }
  /* The ordinary single-star projector declines a separated second star.
   * For raw ASCII, retain explicit projected run boundaries instead. */
  runs->length = runs->count = 0;
  for (size_t i = start; i < end;) {
    if (!shell_source_work_charge(1))
      return false;
    unsigned char c = (unsigned char)source[i];
    if (c == '*') {
      if (runs->count == sizeof(runs->splits) / sizeof(*runs->splits))
        return false;
      runs->splits[runs->count++] = (uint16_t)runs->length;
      ++i;
    } else if (case_proof_ascii_member(c)) {
      runs->atoms[runs->length++] =
          (case_proof_run_atom_t){case_proof_ascii_member(c), false};
      ++i;
    } else {
      bool complement;
      uint64_t atom = case_proof_fixed_atom(source, end, &i, true, &complement);
      if (!atom)
        return false;
      runs->atoms[runs->length++] = (case_proof_run_atom_t){atom, complement};
    }
  }
  return true;
}

static SHELL_NONNULL(1) bool case_proof_islands_cover(const char *source,
                                                      size_t other,
                                                      size_t other_end,
                                                      size_t start,
                                                      size_t end) {
  size_t stars[3], count = 0;
  for (size_t i = other; i < other_end; ++i) {
    if (!shell_source_work_charge(1))
      return false;
    unsigned char c = (unsigned char)source[i];
    if (c == '*') {
      if (count == 3)
        return false;
      stars[count++] = i;
    } else if (c == '[') {
      size_t after = i;
      bool complement;
      if (!case_proof_fixed_atom(source, other_end, &after, true, &complement))
        return false;
      i = after - 1;
    } else if (c != '?' && !case_proof_ascii_member(c))
      return false;
  }
  size_t length = end - start;
  if (count < 2 || stars[1] == stars[0] + 1 ||
      (count == 3 && stars[2] == stars[1] + 1) ||
      length > SHELL_CASE_LOCAL_BYTES)
    return false;
  case_proof_runs_t target;
  if (!case_proof_target_runs(source, start, end, &target))
    return false;
  size_t last_star = stars[count - 1];
  size_t left, right;
  if (!case_proof_fixed_width(source, other, stars[0], &left) ||
      !case_proof_fixed_width(source, last_star + 1, other_end, &right))
    return false;
  size_t first_end = target.count ? target.splits[0] : target.length;
  size_t last_start = target.count ? target.splits[target.count - 1] : 0;
  if (target.count ? left > first_end || right > target.length - last_start
                   : left + right > target.length)
    return false;
  size_t stop = target.length - right;
  if (!case_proof_run_anchor(source, other, target.atoms, stars[0], left) ||
      !case_proof_run_anchor(source, last_star + 1, target.atoms + stop,
                             other_end, right))
    return false;
  size_t cursor = left, run = 0;
  /* Greedy earliest complete runs leave the most room for later islands.
   * Never match through the target star or reuse a byte of an earlier run. */
  for (size_t i = 1; i < count; ++i) {
    const char *island = source + stars[i - 1] + 1;
    size_t island_length = stars[i] - stars[i - 1] - 1;
    for (;;) {
      size_t limit = run < target.count ? target.splits[run] : stop;
      if (case_proof_find_island(target.atoms, cursor, limit, island,
                                 island_length, &cursor))
        break;
      if (run == target.count || shell_source_resource_error() != SHELL_OK)
        return false;
      cursor = limit;
      ++run;
    }
  }
  return true;
}

static SHELL_NONNULL(1, 4) bool case_proof_choice_delimiter(const char *pattern,
                                                            size_t i,
                                                            size_t end,
                                                            size_t *at);

static SHELL_NONNULL(1, 5, 6) bool case_proof_negative_parts(
    const char *source, size_t start, size_t end, bool nested, size_t *list,
    size_t *close) {
  size_t opener = start;
  while (opener < end && source[opener] != '!') {
    bool complement;
    if (!case_proof_fixed_atom(source, end, &opener, false, &complement))
      return false;
  }
  if (end - opener < 4 || source[opener] != '!' || source[opener + 1] != '(' ||
      !shell_source_work_charge(2))
    return false;
  *list = opener + 2;
  for (size_t i = *list; i < end; ++i) {
    if (!shell_source_work_charge(1))
      return false;
    unsigned char byte = (unsigned char)source[i];
    if (byte == ')' || byte == '|') {
      if (byte == ')') {
        *close = i;
        for (++i; i < end;) {
          bool complement;
          if (!case_proof_fixed_atom(source, end, &i, false, &complement))
            return false;
        }
        return true;
      }
    } else if (nested &&
               (byte == '@' || byte == '?' || byte == '*' || byte == '+') &&
               end - i > 1 && source[i + 1] == '(') {
      size_t delimiter = i + 2;
      if (!shell_source_work_charge(1))
        return false;
      do {
        if (!case_proof_choice_delimiter(source, delimiter, end, &delimiter))
          return false;
      } while (source[delimiter++] == '|');
      i = delimiter - 1;
    } else if (byte == '[') {
      size_t after = i;
      bool complement;
      if (!case_proof_fixed_atom(source, end, &after, true, &complement))
        return false;
      i = after - 1;
    } else if (!case_proof_ascii_member(byte) && byte != '*' && byte != '?')
      return false;
  }
  return false;
}

static SHELL_NONNULL(1) bool case_proof_negative_finite_union(
    const char *source, size_t start, size_t end, size_t target,
    size_t target_end);

static SHELL_NONNULL(1) bool case_proof_repetition_covers(const char *source,
                                                          size_t other,
                                                          size_t other_end,
                                                          size_t start,
                                                          size_t end);

static SHELL_NONNULL(1) bool case_proof_repetition_covers_fixed(
    const char *source, size_t other, size_t other_end, size_t start,
    size_t end);
static SHELL_NONNULL(1) bool case_proof_repetition_covers_choice(
    const char *source, size_t other, size_t other_end, size_t start,
    size_t end);
static SHELL_NONNULL(1) bool case_proof_repetition_covers_product(
    const char *source, size_t other, size_t other_end, size_t start,
    size_t end);

/* On identical placement, wider exclusions narrow a negative group.
 * Admit nesting only through an independently supported containment proof. */
static SHELL_NONNULL(1) bool case_proof_negative_covers(const char *source,
                                                        size_t other,
                                                        size_t other_end,
                                                        size_t start,
                                                        size_t end) {
  size_t a, a_end, b, b_end;
  if (!case_proof_negative_parts(source, other, other_end, true, &a, &a_end) ||
      !case_proof_negative_parts(source, start, end, true, &b, &b_end))
    return false;
  /* Fixed anchors consume the same number of positions on each side.
   * Their ordinary containment is independent of the reversed exclusion. */
  if (!case_proof_fixed_covers(source, other, a - 2, start, b - 2, true) ||
      !case_proof_fixed_covers(source, a_end + 1, other_end, b_end + 1, end,
                               true))
    return false;
  /* Include a final empty alternative in the reverse inclusion check. */
  while (a <= a_end) {
    size_t stop;
    if (!case_proof_choice_delimiter(source, a, a_end + 1, &stop))
      return false;
    bool present = false;
    for (size_t word = b; word <= b_end && !present;) {
      size_t next;
      if (!case_proof_choice_delimiter(source, word, b_end + 1, &next))
        return false;
      size_t length = stop - a;
      present = length == next - word && shell_source_work_charge(length) &&
                !memcmp(source + a, source + word, length);
      /* Inclusion reverses at the negative group: a new exclusion may
       * cover the earlier literal or narrower star. */
      present |=
          !present &&
          (case_proof_star_covers(source, word, next, a, stop) ||
           case_proof_fixed_covers(source, word, next, a, stop, true) ||
           case_proof_aligned_star(source, word, next, a, stop) ||
           case_proof_islands_cover(source, word, next, a, stop) ||
           case_proof_repetition_covers(source, word, next, a, stop) ||
           case_proof_repetition_covers_fixed(source, word, next, a, stop) ||
           case_proof_repetition_covers_choice(source, word, next, a, stop) ||
           case_proof_repetition_covers_product(source, word, next, a, stop));
      word = next + 1;
    }
    if (!present &&
        !case_proof_negative_finite_union(source, a, stop, b, b_end + 1))
      return false;
    a = stop + 1;
  }
  return true;
}

static SHELL_NONNULL(1) bool case_proof_projected_negative_covers(
    const char *source, size_t other, size_t other_end, size_t start,
    size_t end) {
  if (other_end - other > SHELL_CASE_LOCAL_BYTES ||
      end - start > SHELL_CASE_LOCAL_BYTES)
    return false;
  char storage[2 * SHELL_CASE_LOCAL_BYTES];
  case_proof_fixed_projection_t a = {storage, 0, SHELL_CASE_LOCAL_BYTES};
  case_proof_fixed_projection_t b = {storage + SHELL_CASE_LOCAL_BYTES, 0,
                                     SHELL_CASE_LOCAL_BYTES};
  return shell_source_visit_quoted_word_policy(
             source + other, other_end - other, case_proof_fixed_project_byte,
             &a, true) &&
         shell_source_visit_quoted_word_policy(source + start, end - start,
                                               case_proof_fixed_project_byte,
                                               &b, true) &&
         case_proof_negative_covers(storage, 0, a.length,
                                    SHELL_CASE_LOCAL_BYTES,
                                    SHELL_CASE_LOCAL_BYTES + b.length);
}

typedef struct {
  size_t list, close;
  bool nullable, structured, universal, plain_star;
} case_proof_repetition_t;

typedef bool (*case_proof_word_visitor_t)(const char *word, size_t length,
                                          const void *context);

static SHELL_NONNULL(1, 4, 5) bool case_proof_each_nested_word(
    const char *pattern, size_t start, size_t end,
    case_proof_word_visitor_t visit, const void *context);

static SHELL_NONNULL(1, 4) bool case_proof_choice_delimiter(const char *pattern,
                                                            size_t i,
                                                            size_t end,
                                                            size_t *at);

static SHELL_NONNULL(1, 5) bool case_proof_repetition_parts(
    const char *source, size_t start, size_t end, bool nested,
    case_proof_repetition_t *parts) {
  size_t opener = start;
  while (opener < end && source[opener] != '*' && source[opener] != '+') {
    bool complement;
    if (!case_proof_fixed_atom(source, end, &opener, true, &complement))
      return false;
  }
  if (end - opener < 3 || (source[opener] != '*' && source[opener] != '+') ||
      source[opener + 1] != '(' || !shell_source_work_charge(2))
    return false;
  size_t word = opener + 2;
  bool nullable = source[opener] == '*';
  bool structured = false, universal = false, plain_star = false;
  for (size_t i = word; i < end; ++i) {
    if (!shell_source_work_charge(1))
      return false;
    unsigned char c = (unsigned char)source[i];
    if (c == ')' || c == '|') {
      nullable |= i == word;
      if (c == ')') {
        *parts = (case_proof_repetition_t){opener + 2, i,         nullable,
                                           structured, universal, plain_star};
        for (++i; i < end;) {
          bool complement;
          if (!case_proof_fixed_atom(source, end, &i, true, &complement))
            return false;
        }
        return true;
      }
      word = i + 1;
    } else if (nested && (c == '@' || c == '?' || c == '*' || c == '+') &&
               end - i > 1 && source[i + 1] == '(') {
      structured = true;
      size_t delimiter = i + 2;
      if (!shell_source_work_charge(1))
        return false;
      do {
        if (!case_proof_choice_delimiter(source, delimiter, end, &delimiter))
          return false;
      } while (source[delimiter++] == '|');
      i = delimiter - 1;
    } else if (c == '[') {
      size_t after = i;
      bool complement;
      if (!case_proof_fixed_atom(source, end, &after, true, &complement))
        return false;
      i = after - 1;
    } else if (c == '*' && i == word && end - i > 1 &&
               (source[i + 1] == ')' || source[i + 1] == '|')) {
      /* A complete star generator is all strings, including empty. */
      universal = nullable = plain_star = true;
    } else if (c == '*') {
      plain_star = true;
    } else if (c != '?' && !case_proof_ascii_member(c) &&
               !shell_ascii_in(".-/:", c))
      return false;
  }
  return false;
}

static SHELL_NONNULL(1) size_t
    case_proof_generator_end(const char *source, size_t start, size_t end) {
  while (start < end) {
    if (!shell_source_work_charge(1))
      return end;
    if (source[start] == '|')
      break;
    if ((source[start] == '@' || source[start] == '?' || source[start] == '*' ||
         source[start] == '+') &&
        end - start > 1 && source[start + 1] == '(') {
      if (!shell_source_work_charge(1))
        return end;
      start += 2;
      do {
        if (!case_proof_choice_delimiter(source, start, end, &start))
          return end;
      } while (source[start++] == '|');
    } else
      ++start;
  }
  return start;
}

static SHELL_NONNULL(1) bool case_proof_repetition_literal(const char *source,
                                                           size_t start,
                                                           size_t end) {
  while (start < end) {
    if (!shell_source_work_charge(1))
      return false;
    unsigned char c = (unsigned char)source[start++];
    if (!case_proof_ascii_member(c) && !shell_ascii_in(".-/:", c))
      return false;
  }
  return true;
}

/* A narrower generator may be a concatenation of earlier generators.
 * The forward table proves an exact nonempty decomposition. */
typedef struct {
  const char *target;
  size_t position, size;
  bool *reached;
} case_proof_generator_prefix_t;

/* Exact finite generator values provide edges only for concrete input bytes.
 * A speculative or partial enumeration must not contribute any edges. */
static SHELL_NONNULL(1, 3) bool case_proof_repetition_prefix_visit(
    const char *word, size_t length, const void *data) {
  const case_proof_generator_prefix_t *context = data;
  if (!length || length > context->size - context->position)
    return true;
  if (!shell_source_work_charge(length))
    return false;
  if (!memcmp(context->target + context->position, word, length))
    context->reached[context->position + length] = true;
  return true;
}

static SHELL_NONNULL(1, 4) bool case_proof_repetition_simple_star(
    const char *source, size_t word, size_t end, const char *target,
    size_t length) {
  size_t star;
  if (!case_proof_simple_pattern(source, word, end, &star) || star == end)
    return false;
  size_t head = star - word, tail = end - star - 1;
  return head + tail <= length && shell_source_work_charge(head + tail) &&
         !memcmp(source + word, target, head) &&
         !memcmp(source + star + 1, target + length - tail, tail);
}

static SHELL_NONNULL(1, 2, 6) bool case_proof_repetition_word_mode(
    const char *source, const char *target, size_t start, size_t stop,
    bool concrete, const case_proof_repetition_t *outer) {
  size_t size = stop - start;
  if (size > SHELL_CASE_LOCAL_BYTES || !shell_source_work_charge(size + 1))
    return false;
  bool reached[SHELL_CASE_LOCAL_BYTES + 1];
  memset(reached, 0, (size + 1) * sizeof(*reached));
  reached[0] = true;
  for (size_t i = 0; i < size; ++i) {
    if (!shell_source_work_charge(1))
      return false;
    if (!reached[i])
      continue;
    for (size_t word = outer->list; word < outer->close;) {
      size_t next = case_proof_generator_end(source, word, outer->close);
      size_t after;
      /* Only completed atom comparisons yield a reachable boundary. */
      if (next != word &&
          case_proof_fixed_prefix_sources(source, word, next, target, start + i,
                                          stop, true, &after)) {
        if (after == stop)
          return true;
        reached[after - start] = true;
      } else if (next != word && next - word <= size - i &&
                 case_proof_repetition_literal(source, word, next) &&
                 shell_source_work_charge(next - word) &&
                 !memcmp(source + word, target + start + i, next - word)) {
        size_t after_literal = i + next - word;
        if (after_literal == size)
          return true;
        reached[after_literal] = true;
      } else if (concrete && (outer->structured || outer->plain_star) &&
                 next != word) {
        bool witnessed[SHELL_CASE_LOCAL_BYTES + 1];
        if (!shell_source_work_charge(size + 1))
          return false;
        memset(witnessed, 0, (size + 1) * sizeof(*witnessed));
        case_proof_generator_prefix_t context = {target + start, i, size,
                                                 witnessed};
        if (case_proof_each_nested_word(source, word, next,
                                        case_proof_repetition_prefix_visit,
                                        &context)) {
          for (size_t j = i + 1; j <= size; ++j) {
            if (!shell_source_work_charge(1))
              return false;
            reached[j] |= witnessed[j];
          }
          if (reached[size])
            return true;
        } else {
          /* Finite enumeration declines nonfinite generators. At this
           * particular concrete span, use the admitted matcher instead.
           * Prefixes end on ASCII boundaries, or on scalar boundaries in
           * the strictly decoded UTF-8 words from the nested visitor. */
          for (size_t j = i + 1; j <= size; ++j) {
            if (!shell_source_work_charge(1))
              return false;
            if (j != size && ((unsigned char)target[start + j] & 0xc0) == 0x80)
              continue;
            unsigned modes = 0;
            if ((outer->plain_star &&
                 case_proof_repetition_simple_star(
                     source, word, next, target + start + i, j - i)) ||
                (case_extended_match(source + word, next - word,
                                     target + start + i, j - i, &modes) &&
                 modes == CASE_MATCH_BOTH_MODES))
              reached[j] = true;
            if (shell_source_resource_error() != SHELL_OK)
              return false;
          }
          if (reached[size])
            return true;
        }
      }
      if (shell_source_resource_error() != SHELL_OK)
        return false;
      word = next + 1;
    }
  }
  return false;
}

static SHELL_NONNULL(1, 2, 5) bool case_proof_repetition_word(
    const char *source, const char *target, size_t start, size_t stop,
    const case_proof_repetition_t *outer) {
  return case_proof_repetition_word_mode(source, target, start, stop, false,
                                         outer);
}

static SHELL_NONNULL(1, 4) bool case_proof_repetition_finite_covers(
    const char *source, size_t start, size_t stop,
    const case_proof_repetition_t *outer);

/* A positive repetition is nullable if an admitted structured generator
 * matches empty exactly in both modeled executor modes. */
static SHELL_NONNULL(1, 2) bool case_proof_repetition_has_empty(
    const char *source, const case_proof_repetition_t *parts) {
  if (parts->nullable)
    return true;
  if (!parts->structured)
    return false;
  for (size_t word = parts->list; word < parts->close;) {
    size_t stop = case_proof_generator_end(source, word, parts->close);
    unsigned modes = 0;
    if (case_extended_match(source + word, stop - word, "", 0, &modes) &&
        modes == CASE_MATCH_BOTH_MODES)
      return true;
    if (shell_source_resource_error() != SHELL_OK)
      return false;
    word = stop + 1;
  }
  return false;
}

/* A nested repetition that occupies the entire generator is a product
 * of its own generator values. Each one needs the same independent witness;
 * do not distribute repetition across neighboring fixed atoms. */
static SHELL_NONNULL(1, 4) bool case_proof_repetition_generators_cover(
    const char *source, size_t word, size_t stop,
    const case_proof_repetition_t *outer, unsigned depth) {
  enum { MAX_REPEAT_DEPTH = 8 };
  if (case_proof_repetition_word(source, source, word, stop, outer) ||
      case_proof_repetition_finite_covers(source, word, stop, outer))
    return true;
  for (size_t earlier = outer->list; earlier < outer->close;) {
    size_t end = case_proof_generator_end(source, earlier, outer->close);
    if (case_proof_star_covers(source, earlier, end, word, stop) ||
        case_proof_aligned_star(source, earlier, end, word, stop))
      return true;
    if (shell_source_resource_error() != SHELL_OK)
      return false;
    earlier = end + 1;
  }
  if (depth == MAX_REPEAT_DEPTH)
    return false;
  if (stop - word >= 3 && (source[word] == '@' || source[word] == '?') &&
      source[word + 1] == '(') {
    if (!shell_source_work_charge(2) ||
        (source[word] == '?' && !outer->nullable))
      return false;
    /* Each branch of a whole exact/optional group is independent. A
     * surrounding sequence would need its own concatenation proof. */
    for (size_t at = word + 2; at < stop;) {
      size_t after;
      if (!case_proof_choice_delimiter(source, at, stop, &after) ||
          (after == at ? !outer->nullable
                       : !case_proof_repetition_generators_cover(
                             source, at, after, outer, depth + 1)))
        return false;
      if (source[after] == ')')
        return after + 1 == stop;
      at = after + 1;
    }
    return false;
  }
  case_proof_repetition_t inner;
  if (!case_proof_repetition_parts(source, word, stop, true, &inner)) {
    /* For a positive earlier closure, admit empty intermediate factors
     * only if a separate factor guarantees a nonempty whole product. */
    case_proof_repetition_t product = *outer;
    product.nullable = true;
    bool split = false, nonempty = false;
    for (size_t at = word; at < stop;) {
      if (stop - at < 3 || (source[at] != '*' && source[at] != '+') ||
          source[at + 1] != '(' || !shell_source_work_charge(2))
        return false;
      size_t after = at + 2;
      do {
        if (!case_proof_choice_delimiter(source, after, stop, &after))
          return false;
      } while (source[after++] == '|');
      if (after == stop && !split)
        return false;
      if (!outer->nullable && !nonempty && source[at] == '+') {
        /* A positive group with only nonempty literal arms guarantees
         * at least one character regardless of the chosen alternative. */
        nonempty = true;
        for (size_t body = at + 2; body < after;) {
          size_t stop_arm;
          if (!case_proof_choice_delimiter(source, body, after, &stop_arm) ||
              stop_arm == body ||
              !case_proof_repetition_literal(source, body, stop_arm)) {
            nonempty = false;
            break;
          }
          body = stop_arm + 1;
        }
      }
      if (!case_proof_repetition_generators_cover(source, at, after, &product,
                                                  depth + 1))
        return false;
      split = true;
      at = after;
    }
    return split && (outer->nullable || nonempty);
  }
  bool leading = inner.list != word + 2;
  bool trailing = inner.close + 1 != stop;
  if ((leading && !case_proof_repetition_word(source, source, word,
                                              inner.list - 2, outer)) ||
      (trailing && !case_proof_repetition_word(source, source, inner.close + 1,
                                               stop, outer)))
    return false;
  /* The checker below admits nullable inner factors once a fixed,
   * nonempty neighbor already witnesses the positive outer closure. */
  case_proof_repetition_t product = *outer;
  product.nullable |= leading || trailing;
  if (inner.nullable && !product.nullable)
    return false;
  for (size_t at = inner.list; at < inner.close;) {
    size_t after = case_proof_generator_end(source, at, inner.close);
    if (after != at && !case_proof_repetition_generators_cover(
                           source, at, after, &product, depth + 1))
      return false;
    if (shell_source_resource_error() != SHELL_OK)
      return false;
    at = after + 1;
  }
  return true;
}

/* Each occurrence of a narrower generator can use the same generator in
 * the missed group. No arbitrary repetition or language equivalence test. */
static SHELL_NONNULL(1) bool case_proof_repetition_covers(const char *source,
                                                          size_t other,
                                                          size_t other_end,
                                                          size_t start,
                                                          size_t end) {
  case_proof_repetition_t outer, inner;
  if (!case_proof_repetition_parts(source, other, other_end, true, &outer) ||
      !case_proof_repetition_parts(source, start, end, true, &inner))
    return false;
  size_t after_prefix, before_suffix = end;
  if (!case_proof_fixed_prefix(source, other, outer.list - 2, start,
                               inner.list - 2, true, &after_prefix))
    return false;
  size_t suffix_width, inner_width;
  if (!case_proof_fixed_width(source, outer.close + 1, other_end,
                              &suffix_width) ||
      !case_proof_fixed_width(source, inner.close + 1, end, &inner_width) ||
      suffix_width > inner_width)
    return false;
  before_suffix = inner.close + 1;
  for (size_t skip = inner_width - suffix_width; skip; --skip) {
    bool complement;
    if (!case_proof_fixed_atom(source, end, &before_suffix, true, &complement))
      return false;
  }
  if (!case_proof_fixed_covers(source, outer.close + 1, other_end,
                               before_suffix, end, true))
    return false;
  if (inner.nullable || inner.structured)
    outer.nullable = case_proof_repetition_has_empty(source, &outer);
  if (outer.universal)
    return true; /* Both fixed affixes were already proved. */
  if (inner.universal)
    return false;
  /* Either proven nonempty affix factor witnesses a positive repetition. */
  bool leading = after_prefix != inner.list - 2;
  bool trailing = before_suffix != inner.close + 1;
  if ((leading &&
       !case_proof_repetition_word(source, source, after_prefix, inner.list - 2,
                                   &outer) &&
       !case_proof_repetition_finite_covers(source, after_prefix,
                                            inner.list - 2, &outer)) ||
      (trailing &&
       !case_proof_repetition_word(source, source, inner.close + 1,
                                   before_suffix, &outer) &&
       !case_proof_repetition_finite_covers(source, inner.close + 1,
                                            before_suffix, &outer)) ||
      (!leading && !trailing && inner.nullable && !outer.nullable))
    return false;
  for (size_t word = inner.list; word < inner.close;) {
    size_t stop = case_proof_generator_end(source, word, inner.close);
    if (stop == word) {
      ++word;
      continue;
    }
    bool found = false;
    for (size_t earlier = outer.list; earlier < outer.close && !found;) {
      size_t next = case_proof_generator_end(source, earlier, outer.close);
      size_t length = stop - word;
      found =
          (length == next - earlier && shell_source_work_charge(length) &&
           !memcmp(source + earlier, source + word, length)) ||
          case_proof_fixed_covers(source, earlier, next, word, stop, true) ||
          case_proof_star_covers(source, earlier, next, word, stop) ||
          case_proof_aligned_star(source, earlier, next, word, stop);
      earlier = next + 1;
    }
    if (!found &&
        !case_proof_repetition_generators_cover(source, word, stop, &outer, 0))
      return false;
    word = stop + 1;
  }
  return true;
}

/* Factor one fixed-position target between the earlier repetition's two
 * affixes. A fixed sequence has no alternative split positions. */
static SHELL_NONNULL(1) bool case_proof_repetition_covers_fixed(
    const char *source, size_t other, size_t other_end, size_t start,
    size_t end) {
  case_proof_repetition_t outer;
  size_t middle, target_width, suffix_width;
  if (!case_proof_repetition_parts(source, other, other_end, false, &outer) ||
      !case_proof_fixed_prefix(source, other, outer.list - 2, start, end, true,
                               &middle) ||
      !case_proof_fixed_width(source, middle, end, &target_width) ||
      !case_proof_fixed_width(source, outer.close + 1, other_end,
                              &suffix_width) ||
      suffix_width > target_width)
    return false;
  size_t suffix = middle;
  for (size_t skip = target_width - suffix_width; skip; --skip) {
    bool complement;
    if (!case_proof_fixed_atom(source, end, &suffix, true, &complement))
      return false;
  }
  return case_proof_fixed_covers(source, outer.close + 1, other_end, suffix,
                                 end, true) &&
         (middle == suffix ? outer.nullable
                           : case_proof_repetition_word(source, source, middle,
                                                        suffix, &outer));
}

static SHELL_NONNULL(1) bool case_proof_repetition_covers_choice(
    const char *source, size_t other, size_t other_end, size_t start,
    size_t end) {
  case_proof_repetition_t outer;
  size_t middle;
  if (!case_proof_repetition_parts(source, other, other_end, true, &outer) ||
      !case_proof_fixed_prefix(source, other, outer.list - 2, start, end, true,
                               &middle) ||
      end - middle < 3 || (source[middle] != '@' && source[middle] != '?') ||
      source[middle + 1] != '(' || !shell_source_work_charge(2))
    return false;
  size_t after = middle + 2;
  do {
    if (!case_proof_choice_delimiter(source, after, end, &after))
      return false;
  } while (source[after++] == '|');
  if (!case_proof_fixed_covers(source, outer.close + 1, other_end, after, end,
                               true))
    return false;
  outer.nullable = case_proof_repetition_has_empty(source, &outer);
  return case_proof_repetition_generators_cover(source, middle, after, &outer,
                                                0);
}

/* A whole product of at least two adjacent groups needs no containing
 * target repetition. The same factor checker proves each complete group. */
static SHELL_NONNULL(1) bool case_proof_repetition_covers_product(
    const char *source, size_t other, size_t other_end, size_t start,
    size_t end) {
  if (end - start < 6 || (source[start] != '*' && source[start] != '+') ||
      source[start + 1] != '(' || !shell_source_work_charge(2))
    return false;
  size_t second = start + 2;
  do {
    if (!case_proof_choice_delimiter(source, second, end, &second))
      return false;
  } while (source[second++] == '|');
  if (end - second < 3 || (source[second] != '*' && source[second] != '+') ||
      source[second + 1] != '(')
    return false;
  case_proof_repetition_t outer;
  if (!case_proof_repetition_parts(source, other, other_end, true, &outer) ||
      outer.list != other + 2 || outer.close + 1 != other_end)
    return false;
  outer.nullable = case_proof_repetition_has_empty(source, &outer);
  return case_proof_repetition_generators_cover(source, start, end, &outer, 0);
}

static SHELL_NONNULL(1) bool case_proof_projected_repetition_covers(
    const char *source, size_t other, size_t other_end, size_t start,
    size_t end) {
  if (other_end - other > SHELL_CASE_LOCAL_BYTES ||
      end - start > SHELL_CASE_LOCAL_BYTES)
    return false;
  char storage[2 * SHELL_CASE_LOCAL_BYTES];
  case_proof_fixed_projection_t a = {storage, 0, SHELL_CASE_LOCAL_BYTES};
  case_proof_fixed_projection_t b = {storage + SHELL_CASE_LOCAL_BYTES, 0,
                                     SHELL_CASE_LOCAL_BYTES};
  /* The projection removes protection only from literal ASCII members,
   * never from a repetition operator, delimiter or bracket. */
  return shell_source_visit_quoted_word_policy(
             source + other, other_end - other, case_proof_fixed_project_byte,
             &a, true) &&
         shell_source_visit_quoted_word_policy(source + start, end - start,
                                               case_proof_fixed_project_byte,
                                               &b, true) &&
         case_proof_repetition_covers(storage, 0, a.length,
                                      SHELL_CASE_LOCAL_BYTES,
                                      SHELL_CASE_LOCAL_BYTES + b.length);
}

static SHELL_NONNULL(1) bool case_proof_negative_longer_anchors(
    const char *source, size_t other, size_t other_end, size_t start,
    size_t end);

static SHELL_NONNULL(1) bool case_proof_negative_covers_disjoint(
    const char *source, size_t other, size_t other_end, size_t start,
    size_t end);

static SHELL_NONNULL(1, 2) bool case_alternative_covered(
    const char *source, const shell_case_clause_t *prior, size_t start,
    size_t end) {
  size_t cursor = prior->patterns_start;
  while (cursor < prior->body_start) {
    size_t other = cursor, other_end;
    if (!case_proof_alternative(source, prior->body_start, &cursor, &other_end))
      return false;
    size_t length = end - start;
    if (length == other_end - other && shell_source_work_charge(length) &&
        memcmp(source + start, source + other, length) == 0)
      return true;
    if (case_proof_star_covers(source, other, other_end, start, end) ||
        case_proof_literal_equal(source, other, other_end, start, end) ||
        case_proof_fixed_covers(source, other, other_end, start, end, true) ||
        case_proof_aligned_star(source, other, other_end, start, end) ||
        case_proof_projected_star(source, other, other_end, start, end) ||
        case_proof_fixed_covers_projected_literal(source, other, other_end,
                                                  start, end) ||
        case_proof_projected_covers_fixed(source, other, other_end, start,
                                          end) ||
        case_proof_protected_fixed_covers(source, other, other_end, start,
                                          end) ||
        case_proof_islands_cover(source, other, other_end, start, end) ||
        case_proof_negative_covers(source, other, other_end, start, end) ||
        case_proof_negative_longer_anchors(source, other, other_end, start,
                                           end) ||
        case_proof_negative_covers_disjoint(source, other, other_end, start,
                                            end) ||
        case_proof_projected_negative_covers(source, other, other_end, start,
                                             end) ||
        case_proof_repetition_covers(source, other, other_end, start, end) ||
        case_proof_repetition_covers_fixed(source, other, other_end, start,
                                           end) ||
        case_proof_repetition_covers_choice(source, other, other_end, start,
                                            end) ||
        case_proof_repetition_covers_product(source, other, other_end, start,
                                             end) ||
        case_proof_projected_repetition_covers(source, other, other_end, start,
                                               end))
      return true;
    if (shell_source_resource_error() != SHELL_OK)
      return false;
  }
  return false;
}

static SHELL_NONNULL(1, 2, 3, 5) bool case_proof_missed_word(
    const char *source, const shell_parse_result_t *parsed,
    const uint16_t *misses, uint16_t count, const char *word, size_t length) {
  unsigned covered = 0;
  while (count) {
    if (!shell_source_work_charge(1))
      return false;
    const shell_case_clause_t *prior = &parsed->case_clauses[misses[--count]];
    unsigned modes;
    shell_case_match_t match = case_clause_match_modes(
        source, prior->patterns_start, prior->body_start, word, length, &modes);
    if (match == SHELL_CASE_MATCH_LIMIT)
      return false;
    if (match != SHELL_CASE_UNSUPPORTED_PATTERN) {
      covered |= modes;
      /* Continuing means every prior breaking test missed in the same
       * executor mode. Different tests may exclude this word in each. */
      if (covered == CASE_MATCH_BOTH_MODES)
        return true;
    }
  }
  return false;
}

static SHELL_NONNULL(1, 4, 5) bool case_proof_each_finite_word(
    const char *pattern, size_t start_byte, size_t end_byte,
    case_proof_word_visitor_t visit, const void *context) {
  enum { MAX_WORDS = 32 };
  static const char members[] =
      "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_";
  if (end_byte - start_byte > SHELL_CASE_LOCAL_BYTES)
    return false;
  uint64_t domains[SHELL_CASE_LOCAL_BYTES];
  size_t width = 0;
  unsigned combinations = 1;
  for (size_t cursor = start_byte; cursor < end_byte;) {
    bool complement;
    uint64_t atom =
        case_proof_fixed_atom(pattern, end_byte, &cursor, true, &complement);
    if (!atom || complement || atom == UINT64_MAX)
      return false;
    unsigned choices = (unsigned)shell_popcount64(atom);
    if (choices > MAX_WORDS / combinations)
      return false;
    combinations *= choices;
    domains[width++] = atom;
  }
  char word[SHELL_CASE_LOCAL_BYTES];
  for (unsigned rank = 0; rank < combinations; ++rank) {
    unsigned code = rank;
    for (size_t i = 0; i < width; ++i) {
      if (!shell_source_work_charge(1))
        return false;
      uint64_t remaining = domains[i];
      unsigned choices = (unsigned)shell_popcount64(remaining);
      unsigned ordinal = code % choices;
      code /= choices;
      while (ordinal--) {
        if (!shell_source_work_charge(1))
          return false;
        remaining &= remaining - 1;
      }
      word[i] = members[shell_ctz64(remaining)];
    }
    /* Every finite ASCII word needs an exact (both-mode) previous match.
     * Different previous misses may account for different words. */
    if (!visit(word, width, context))
      return false;
  }
  return true;
}

typedef struct {
  const char *source;
  const case_proof_repetition_t *outer;
} case_proof_repetition_words_t;

static SHELL_NONNULL(1, 3) bool case_proof_repetition_word_visit(
    const char *word, size_t length, const void *data) {
  const case_proof_repetition_words_t *context = data;
  if (!length)
    return context->outer->nullable;
  return case_proof_repetition_word_mode(context->source, word, 0, length, true,
                                         context->outer);
}

static SHELL_NONNULL(1, 4) bool case_proof_repetition_finite_covers(
    const char *source, size_t start, size_t stop,
    const case_proof_repetition_t *outer) {
  case_proof_repetition_words_t context = {source, outer};
  return case_proof_each_finite_word(
             source, start, stop, case_proof_repetition_word_visit, &context) ||
         case_proof_each_nested_word(
             source, start, stop, case_proof_repetition_word_visit, &context);
}

typedef struct {
  const char *source;
  size_t start, end;
} case_proof_exclusion_list_t;

static SHELL_NONNULL(1,
                     3) bool case_proof_exclusion_matches(const char *word,
                                                          size_t length,
                                                          const void *context) {
  const case_proof_exclusion_list_t *list = context;
  return shell_case_clause_match(list->source, list->start, list->end, word,
                                 length) == SHELL_CASE_MATCH;
}

static SHELL_NONNULL(1) bool case_proof_negative_finite_union(
    const char *source, size_t start, size_t end, size_t target,
    size_t target_end) {
  const case_proof_exclusion_list_t list = {source, target, target_end};
  return case_proof_each_finite_word(source, start, end,
                                     case_proof_exclusion_matches, &list) ||
         case_proof_each_nested_word(source, start, end,
                                     case_proof_exclusion_matches, &list);
}

typedef struct {
  case_proof_exclusion_list_t list;
  const char *head, *tail;
  size_t head_length, tail_length;
} case_proof_negative_trim_t;

static SHELL_NONNULL(1, 3) bool case_proof_negative_trimmed_word(
    const char *word, size_t length, const void *context) {
  const case_proof_negative_trim_t *trim = context;
  size_t count = trim->head_length + trim->tail_length;
  if (length < count)
    return true;
  if (!shell_source_work_charge(count))
    return false;
  if (memcmp(word, trim->head, trim->head_length) ||
      memcmp(word + length - trim->tail_length, trim->tail, trim->tail_length))
    return true; /* Cannot overlap the longer anchored target. */
  return case_proof_exclusion_matches(word + trim->head_length, length - count,
                                      &trim->list);
}

/* The extra literal affixes are part of the earlier excluded middle.
 * Each earlier finite exclusion either cannot have those affixes or its
 * trimmed middle must be explicitly excluded by the later pattern. */
static SHELL_NONNULL(1) bool case_proof_negative_longer_anchors(
    const char *source, size_t other, size_t other_end, size_t start,
    size_t end) {
  size_t a, a_end, b, b_end;
  if (!case_proof_negative_parts(source, other, other_end, true, &a, &a_end) ||
      !case_proof_negative_parts(source, start, end, true, &b, &b_end))
    return false;
  size_t head = a - 2 - other, tail = other_end - a_end - 1;
  size_t later_head = b - 2 - start, later_tail = end - b_end - 1;
  if (head > later_head || tail > later_tail ||
      (head == later_head && tail == later_tail) ||
      !case_proof_repetition_literal(source, start, b - 2) ||
      !case_proof_repetition_literal(source, b_end + 1, end) ||
      !shell_source_work_charge(head + tail) ||
      memcmp(source + other, source + start, head) ||
      memcmp(source + a_end + 1, source + end - tail, tail))
    return false;
  const case_proof_negative_trim_t context = {{source, b, b_end + 1},
                                              source + start + head,
                                              source + b_end + 1,
                                              later_head - head,
                                              later_tail - tail};
  for (size_t at = a; at <= a_end;) {
    size_t stop;
    if (!case_proof_choice_delimiter(source, at, a_end + 1, &stop) ||
        (!case_proof_each_finite_word(
             source, at, stop, case_proof_negative_trimmed_word, &context) &&
         !case_proof_each_nested_word(
             source, at, stop, case_proof_negative_trimmed_word, &context)))
      return false;
    at = stop + 1;
  }
  return true;
}

static SHELL_NONNULL(1, 3) bool case_proof_word_misses_candidate(
    const char *word, size_t length, const void *context) {
  const case_proof_exclusion_list_t *candidate = context;
  const char *raw = candidate->source + candidate->start;
  size_t width = candidate->end - candidate->start;
  unsigned char local[SHELL_CASE_LOCAL_BYTES];
  case_pattern_builder_t builder = {.bytes = local, .capacity = width};
  if (width > sizeof(local))
    return false;
  if (case_pattern_project(raw, width, &builder)) {
    size_t prefix = builder.has_star ? builder.prefix_length : builder.length;
    shell_case_pattern_t pattern = {local, prefix, builder.length - prefix,
                                    builder.has_star};
    return !shell_case_pattern_matches(&pattern, word, length);
  }
  unsigned modes = 0;
  return case_extended_match(raw, width, word, length, &modes) && !modes;
}

/* An unanchored complement contains a candidate only if every finite
 * excluded value is an exact miss of that candidate in both modes. */
static SHELL_NONNULL(1) bool case_proof_negative_covers_disjoint(
    const char *source, size_t other, size_t other_end, size_t start,
    size_t end) {
  size_t list, close;
  if (other_end - other < 3 || source[other] != '!' ||
      !case_proof_negative_parts(source, other, other_end, true, &list,
                                 &close) ||
      close + 1 != other_end)
    return false;
  const case_proof_exclusion_list_t candidate = {source, start, end};
  for (size_t at = list; at <= close;) {
    size_t stop;
    if (!case_proof_choice_delimiter(source, at, close + 1, &stop) ||
        (!case_proof_each_finite_word(
             source, at, stop, case_proof_word_misses_candidate, &candidate) &&
         !case_proof_each_nested_word(
             source, at, stop, case_proof_word_misses_candidate, &candidate)))
      return false;
    at = stop + 1;
  }
  return true;
}

typedef struct {
  const char *source;
  const shell_parse_result_t *parsed;
  const uint16_t *misses;
  uint16_t count;
} case_proof_missed_words_t;

static SHELL_NONNULL(1, 3) bool case_proof_missed_word_visit(const char *word,
                                                             size_t length,
                                                             const void *data) {
  const case_proof_missed_words_t *context = data;
  return case_proof_missed_word(context->source, context->parsed,
                                context->misses, context->count, word, length);
}

static SHELL_NONNULL(1, 2, 3, 5) bool case_proof_finite_covered(
    const char *source, const shell_parse_result_t *parsed,
    const uint16_t *misses, uint16_t count, const char *pattern,
    size_t start_byte, size_t end_byte) {
  const case_proof_missed_words_t context = {source, parsed, misses, count};
  return case_proof_each_finite_word(pattern, start_byte, end_byte,
                                     case_proof_missed_word_visit, &context);
}

typedef struct {
  uint16_t offset, length;
  uint16_t list, list_end, second, second_end;
  unsigned char member, second_member;
} case_proof_word_piece_t;

typedef struct {
  uint16_t first, count;
} case_proof_word_axis_t;

static SHELL_NONNULL(1) size_t
    case_proof_word_literal_width(const char *pattern, size_t i, size_t end) {
  unsigned char byte = (unsigned char)pattern[i];
  if (byte < 128)
    return case_proof_ascii_member(byte) || shell_ascii_in(".-/:", byte);
  return shell_scalar_utf8_width(pattern + i, end - i);
}

/* A flat @() has exactly its supported literal alternatives; ?() adds the
 * empty fragment. A sequence of these fragments and fixed literals
 * admits a bounded exact enumeration, never a guess at a nested glob. */
static SHELL_NONNULL(1, 2, 3, 5) bool case_proof_flat_extglob_covered(
    const char *source, const shell_parse_result_t *parsed,
    const uint16_t *misses, uint16_t count, const char *pattern, size_t start,
    size_t end) {
  enum { MAX_WORDS = 32 };
  if (end - start > SHELL_CASE_LOCAL_BYTES)
    return false;
  /* Each axis emits at most MAX_WORDS pieces and consumes a source byte.
   * Keep a separate bounded piece budget for expanded alternatives. */
  case_proof_word_piece_t pieces[2 * SHELL_CASE_LOCAL_BYTES];
  case_proof_word_axis_t axes[SHELL_CASE_LOCAL_BYTES];
  uint16_t piece_count = 0, axis_count = 0;
  unsigned combinations = 1, groups = 0;
  for (size_t i = start; i < end;) {
    if (!shell_source_work_charge(1))
      return false;
    size_t begin = i;
    uint16_t first = piece_count;
    if (sizeof(pieces) / sizeof(*pieces) - piece_count < MAX_WORDS)
      return false;
    size_t width = case_proof_word_literal_width(pattern, i, end);
    if (width) {
      do {
        if (!shell_source_work_charge(width - 1))
          return false;
        i += width;
        if (i == end)
          break;
        if (!shell_source_work_charge(1))
          return false;
        width = case_proof_word_literal_width(pattern, i, end);
      } while (width);
      pieces[piece_count++] = (case_proof_word_piece_t){
          .offset = (uint16_t)(begin - start), .length = (uint16_t)(i - begin)};
    } else if (pattern[i] == '[') {
      bool complement;
      uint64_t members =
          case_proof_fixed_atom(pattern, end, &i, true, &complement);
      if (!members || complement)
        return false;
      static const unsigned char values[] =
          "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_";
      for (; members; members &= members - 1) {
        if (!shell_source_work_charge(1))
          return false;
        pieces[piece_count++] = (case_proof_word_piece_t){
            .list_end = 1, .length = 1, .member = values[shell_ctz64(members)]};
      }
    } else {
      char op = pattern[i];
      if ((op != '@' && op != '?') || end - i < 4 || pattern[i + 1] != '(' ||
          !shell_source_work_charge(1))
        return false;
      ++groups;
      if (op == '?')
        pieces[piece_count++] = (case_proof_word_piece_t){0};
      i += 2;
      size_t word = i, list = 0, list_end = 0, second = 0, second_end = 0;
      uint64_t list_members = 0, second_members = 0;
      for (;; ++i) {
        if (i == end || !shell_source_work_charge(1))
          return false;
        if (pattern[i] == '|' || pattern[i] == ')') {
          if (i == word)
            return false;
          case_proof_word_piece_t piece = {.offset = (uint16_t)(word - start),
                                           .length = (uint16_t)(i - word)};
          if (piece_count - first == MAX_WORDS)
            return false;
          if (list_end) {
            piece.list = (uint16_t)(list - start);
            piece.list_end = (uint16_t)(list_end - start);
            static const unsigned char values[] =
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
                "_";
            piece.second = second_end ? (uint16_t)(second - start) : 0;
            piece.second_end = second_end ? (uint16_t)(second_end - start) : 0;
            uint64_t right_choices = second_end ? second_members : 1;
            for (uint64_t left = list_members; left; left &= left - 1) {
              piece.member = values[shell_ctz64(left)];
              for (uint64_t right = right_choices; right; right &= right - 1) {
                if (piece_count - first == MAX_WORDS ||
                    !shell_source_work_charge(1))
                  return false;
                piece.second_member = values[shell_ctz64(right)];
                pieces[piece_count++] = piece;
              }
            }
          } else
            pieces[piece_count++] = piece;
          if (pattern[i++] == ')')
            break;
          word = i;
          list_end = second_end = 0;
          --i;
        } else if (pattern[i] == '[' && !second_end) {
          size_t after = i;
          bool complement;
          uint64_t members =
              case_proof_fixed_atom(pattern, end, &after, true, &complement);
          if (!members || complement)
            return false;
          if (list_end) {
            second = i;
            second_end = after;
            second_members = members;
          } else {
            list = i;
            list_end = after;
            list_members = members;
          }
          i = after - 1;
        } else {
          size_t atom = case_proof_word_literal_width(pattern, i, end);
          if (!atom || !shell_source_work_charge(atom - 1))
            return false;
          i += atom - 1;
        }
      }
    }
    /* Every piece consumes one or more distinct source bytes, including
     * the operator byte for the optional zero-length piece. */
    unsigned choices = piece_count - first;
    if (choices > MAX_WORDS / combinations)
      return false;
    combinations *= choices;
    axes[axis_count++] = (case_proof_word_axis_t){first, (uint16_t)choices};
  }
  if (!groups)
    return false;
  char word[SHELL_CASE_LOCAL_BYTES];
  for (unsigned rank = 0; rank < combinations; ++rank) {
    unsigned code = rank;
    size_t length = 0;
    for (uint16_t i = 0; i < axis_count; ++i) {
      case_proof_word_axis_t axis = axes[i];
      case_proof_word_piece_t piece = pieces[axis.first + code % axis.count];
      code /= axis.count;
      if (piece.list_end) {
        size_t left = piece.list - piece.offset;
        size_t middle = piece.second_end ? piece.second - piece.list_end : 0;
        size_t right_at = piece.second_end ? piece.second_end : piece.list_end;
        size_t right = piece.offset + piece.length - right_at;
        if (!shell_source_work_charge(2 + left + middle + right +
                                      (piece.second_end != 0)))
          return false;
        memcpy(word + length, pattern + start + piece.offset, left);
        word[length + left] = (char)piece.member;
        length += left + 1;
        if (piece.second_end) {
          memcpy(word + length, pattern + start + piece.list_end, middle);
          word[length + middle] = (char)piece.second_member;
          length += middle + 1;
        }
        memcpy(word + length, pattern + start + right_at, right);
        length += right;
      } else {
        if (!shell_source_work_charge(1 + piece.length))
          return false;
        memcpy(word + length, pattern + start + piece.offset, piece.length);
        length += piece.length;
      }
    }
    if (!case_proof_missed_word(source, parsed, misses, count, word, length))
      return false;
  }
  return true;
}

typedef struct case_proof_tail {
  size_t start, end;
  const struct case_proof_tail *following;
} case_proof_tail_t;

typedef struct {
  const char *pattern;
  case_proof_word_visitor_t visit;
  const void *context;
  char word[SHELL_CASE_LOCAL_BYTES];
  unsigned words;
} case_proof_nested_t;

static SHELL_NONNULL(1) bool case_proof_choice_opener(const char *pattern,
                                                      size_t i, size_t end) {
  return end - i >= 2 &&
         (pattern[i] == '@' || pattern[i] == '?' || pattern[i] == '*' ||
          pattern[i] == '+') &&
         pattern[i + 1] == '(';
}

/* Exact empty quote fragments produce no pattern atoms. The caller
 * scans only the bounded source span of an already admitted pattern. */
static SHELL_NONNULL(1) size_t
    case_proof_empty_quote_width(const char *source, size_t size) {
  if (size >= 2 && ((source[0] == '\'' && source[1] == '\'') ||
                    (source[0] == '"' && source[1] == '"')))
    return 2u;
  return size >= 3 && source[0] == '$' && source[1] == '\'' && source[2] == '\''
             ? 3u
             : 0u;
}

/* Return the next alternative delimiter at this group's depth. */
static SHELL_NONNULL(1, 4) bool case_proof_choice_delimiter(const char *pattern,
                                                            size_t i,
                                                            size_t end,
                                                            size_t *at) {
  unsigned depth = 0;
  while (i < end) {
    if (!shell_source_work_charge(1))
      return false;
    char c = pattern[i];
    size_t empty = case_proof_empty_quote_width(pattern + i, end - i);
    if (empty) {
      if (!shell_source_work_charge(empty - 1u))
        return false;
      i += empty;
      continue;
    }
    if (case_proof_choice_opener(pattern, i, end)) {
      if (!shell_source_work_charge(1))
        return false;
      ++depth;
      i += 2;
    } else if (c == ')' || c == '|') {
      if (!depth) {
        *at = i;
        return true;
      }
      if (c == ')')
        --depth;
      ++i;
    } else if (c == '[') {
      bool complement;
      /* A complete bracket atom is not a delimiter; its polarity is
       * checked later by whichever inclusion or finite checker uses it. */
      if (!case_proof_fixed_atom(pattern, end, &i, true, &complement))
        return false;
    } else if (c == '*' || c == '?') {
      /* A wildcard is not a separator. The finite-word visitor still
       * declines unbounded or unknown atoms when enumerating values. */
      ++i;
    } else {
      size_t width = case_proof_word_literal_width(pattern, i, end);
      if (!width || !shell_source_work_charge(width - 1))
        return false;
      i += width;
    }
  }
  return false;
}

static SHELL_NONNULL(1) bool case_proof_nested_walk(
    case_proof_nested_t *proof, size_t start, size_t end,
    const case_proof_tail_t *tail, size_t length, unsigned depth) {
  enum { MAX_WORDS = 32, MAX_PROOF_DEPTH = 24 };
  if (depth == MAX_PROOF_DEPTH)
    return false;
  const char *pattern = proof->pattern;
  while (start < end) {
    if (!shell_source_work_charge(1))
      return false;
    if (case_proof_choice_opener(pattern, start, end)) {
      if (!shell_source_work_charge(1))
        return false;
      size_t first = start + 2, close = first;
      do {
        if (!case_proof_choice_delimiter(pattern, close, end, &close))
          return false;
      } while (pattern[close++] == '|');
      if (pattern[start] == '*' || pattern[start] == '+') {
        /* Repeating an all-empty language any positive number of times
         * (or zero times for star) still produces only the empty word. */
        for (size_t arm = first; arm < close;) {
          size_t stop;
          if (!case_proof_choice_delimiter(pattern, arm, close, &stop) ||
              stop != arm)
            return false;
          arm = stop + 1;
        }
        start = close;
        continue;
      }
      case_proof_tail_t resume = {close, end, tail};
      if (pattern[start] == '?' &&
          !case_proof_nested_walk(proof, close, end, tail, length, depth + 1))
        return false;
      for (size_t arm = first; arm < close;) {
        size_t stop;
        /* An empty alternative contributes precisely the empty
         * fragment, and still needs coverage of the completed word. */
        if (!case_proof_choice_delimiter(pattern, arm, close, &stop) ||
            !case_proof_nested_walk(proof, arm, stop, &resume, length,
                                    depth + 1))
          return false;
        arm = stop + 1;
      }
      return true;
    }
    if (pattern[start] == '[') {
      bool complement;
      uint64_t members =
          case_proof_fixed_atom(pattern, end, &start, true, &complement);
      if (!members || complement)
        return false;
      static const char values[] =
          "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_";
      if (!(members & (members - 1))) {
        if (!shell_source_work_charge(1))
          return false;
        proof->word[length++] = values[shell_ctz64(members)];
        continue;
      }
      for (; members; members &= members - 1) {
        if (!shell_source_work_charge(1))
          return false;
        proof->word[length] = values[shell_ctz64(members)];
        if (!case_proof_nested_walk(proof, start, end, tail, length + 1,
                                    depth + 1))
          return false;
      }
      return true;
    }
    size_t width = case_proof_word_literal_width(pattern, start, end);
    if (!width || !shell_source_work_charge(width - 1))
      return false;
    /* Each chosen fragment contributes at most its own source width. */
    memcpy(proof->word + length, pattern + start, width);
    length += width;
    start += width;
  }
  if (tail)
    return case_proof_nested_walk(proof, tail->start, tail->end,
                                  tail->following, length, depth + 1);
  if (proof->words == MAX_WORDS)
    return false;
  ++proof->words;
  return proof->visit(proof->word, length, proof->context);
}

static SHELL_NONNULL(1, 4, 5) bool case_proof_each_nested_word(
    const char *pattern, size_t start, size_t end,
    case_proof_word_visitor_t visit, const void *context) {
  if (end - start > SHELL_CASE_LOCAL_BYTES)
    return false;
  case_proof_nested_t proof = {
      .pattern = pattern, .visit = visit, .context = context};
  return case_proof_nested_walk(&proof, start, end, NULL, 0, 0);
}

static SHELL_NONNULL(1, 2, 3, 5) bool case_proof_nested_covered(
    const char *source, const shell_parse_result_t *parsed,
    const uint16_t *misses, uint16_t count, const char *pattern, size_t start,
    size_t end) {
  const case_proof_missed_words_t context = {source, parsed, misses, count};
  return case_proof_each_nested_word(pattern, start, end,
                                     case_proof_missed_word_visit, &context);
}

static SHELL_NONNULL(1, 2, 3, 5) bool case_clause_covered(
    const char *source, const shell_parse_result_t *parsed,
    const uint16_t *misses, uint16_t count, const shell_case_clause_t *clause) {
  size_t cursor = clause->patterns_start;
  while (cursor < clause->body_start) {
    size_t start = cursor, end;
    if (!case_proof_alternative(source, clause->body_start, &cursor, &end))
      return false;
    bool covered = false;
    for (uint16_t i = count; i > 0 && !covered; --i) {
      if (!shell_source_work_charge(1))
        return false;
      covered = case_alternative_covered(
          source, &parsed->case_clauses[misses[i - 1]], start, end);
      if (shell_source_resource_error() != SHELL_OK)
        return false;
    }
    if (!covered &&
        !case_proof_finite_covered(source, parsed, misses, count, source, start,
                                   end) &&
        !case_proof_flat_extglob_covered(source, parsed, misses, count, source,
                                         start, end) &&
        !case_proof_nested_covered(source, parsed, misses, count, source, start,
                                   end)) {
      if (end - start > SHELL_CASE_LOCAL_BYTES)
        return false;
      char text[SHELL_CASE_LOCAL_BYTES];
      case_proof_fixed_projection_t projected = {text, 0, sizeof(text)};
      if (!shell_source_visit_quoted_word_policy(source + start, end - start,
                                                 case_proof_fixed_project_byte,
                                                 &projected, true) ||
          (!case_proof_finite_covered(source, parsed, misses, count, text, 0,
                                      projected.length) &&
           !case_proof_flat_extglob_covered(source, parsed, misses, count, text,
                                            0, projected.length) &&
           !case_proof_nested_covered(source, parsed, misses, count, text, 0,
                                      projected.length)))
        return false;
    }
  }
  return true;
}

static SHELL_NONNULL(1, 2, 3, 5) bool case_pattern_previously_missed(
    const char *source, const shell_parse_result_t *parsed,
    const uint16_t *misses, uint16_t count, const shell_case_clause_t *clause) {
  for (uint16_t i = count; i; --i) {
    if (!shell_source_work_charge(1))
      return false;
    const shell_case_clause_t *prior = &parsed->case_clauses[misses[i - 1]];
    if (case_same_pattern_spelling(source, prior, clause))
      return true;
    if (shell_source_resource_error() != SHELL_OK)
      return false;
  }
  return count && case_clause_covered(source, parsed, misses, count, clause);
}

/* Concatenation adds proven lengths, not assumptions about unknown
 * generators. Keep exact witnesses and tail witnesses separate. */
static SHELL_NONNULL(5, 6) bool case_proof_length_product(
    uint32_t first, unsigned first_tail, uint32_t second, unsigned second_tail,
    uint32_t *exact, unsigned *threshold) {
  unsigned product_tail = first_tail + second_tail;
  uint32_t product = 0;
  for (uint32_t bits = first; bits; bits &= bits - 1u) {
    if (!shell_source_work_charge(1))
      return false;
    unsigned width = (unsigned)shell_ctz32(bits);
    product |= second << width;
    if (product_tail > width + second_tail)
      product_tail = width + second_tail;
  }
  if (second && product_tail > first_tail + (unsigned)shell_ctz32(second))
    product_tail = first_tail + (unsigned)shell_ctz32(second);
  *exact |= product;
  if (product_tail < *threshold)
    *threshold = product_tail;
  return true;
}

/* Unlike a positive length witness, an exclusion must describe the
 * entire language. This collector admits only a flat group of raw
 * question/star runs and exact empty quotes. */
static SHELL_NONNULL(1, 4, 5, 6) bool case_proof_exact_length_group(
    const char *source, size_t start, size_t end, size_t *after,
    uint32_t *exact, unsigned *threshold) {
  uint32_t lengths = source[start] == '?' ? UINT32_C(1) : 0;
  unsigned tail = 33, width = 0;
  bool star = false;
  for (size_t i = start + 2; i < end; ++i) {
    if (!shell_source_work_charge(1))
      return false;
    char c = source[i];
    if (c == ')' || c == '|') {
      if (star) {
        if (tail > width)
          tail = width;
      } else {
        if (width >= 32u)
          return false;
        lengths |= UINT32_C(1) << width;
      }
      if (c == ')') {
        if (source[start] == '+' || source[start] == '*') {
          /* Repeating an exact empty language member remains empty text. */
          if (lengths == UINT32_C(1) && tail == 33u) {
            *after = i + 1u;
            *exact = lengths;
            *threshold = tail;
            return true;
          }
          /* A universal unit generator covers every positive length.
           * Without it, a repetition may have holes beyond the bitset. */
          if (!(lengths & UINT32_C(2)) && tail > 1u)
            return false;
          tail = source[start] == '*' || (lengths & UINT32_C(1)) || !tail ? 0u
                                                                          : 1u;
          lengths = 0;
        }
        *after = i + 1u;
        *exact = lengths;
        *threshold = tail;
        return true;
      }
      width = 0;
      star = false;
    } else {
      size_t empty = case_proof_empty_quote_width(source + i, end - i);
      if (empty) {
        if (!shell_source_work_charge(empty - 1u))
          return false;
        i += empty - 1u;
      } else if (c == '*')
        star = true;
      else if (c != '?' || ++width > 32u)
        return false;
    }
  }
  return false;
}

/* Pure question runs exclude every word of one length. If a contiguous
 * run also has a star, it excludes every word at or above that length.
 * Length is interpreted independently in each admitted executor mode. */
static SHELL_NONNULL(1, 4, 5) bool case_proof_length_piece(
    const char *source, size_t start, size_t end, uint32_t *exact,
    unsigned *threshold, unsigned depth) {
  if (depth == 8)
    return true; /* No witness beyond the bounded proof. */
  if (case_proof_empty_quote_width(source + start, end - start) ==
      end - start) {
    if (!shell_source_work_charge(end - start))
      return false;
    *exact |= UINT32_C(1);
    return true;
  }
  if (end - start >= 3 &&
      (source[start] == '@' || source[start] == '?' || source[start] == '*' ||
       source[start] == '+') &&
      source[start + 1] == '(') {
    if (!shell_source_work_charge(2))
      return false;
    unsigned tail = 33;
    uint32_t lengths = source[start] == '?' ? 1u : 0u;
    for (size_t at = start + 2; at < end;) {
      size_t stop;
      if (!case_proof_choice_delimiter(source, at, end, &stop) ||
          !case_proof_length_piece(source, at, stop, &lengths, &tail,
                                   depth + 1))
        return false;
      if (source[stop] == ')') {
        if (source[start] == '*' || source[start] == '+') {
          /* A universal one-position generator provides every positive
           * length. Zero still requires star or an actual empty witness. */
          bool zero = source[start] == '*' || (lengths & 1u) || tail == 0;
          if ((lengths & 2u) || tail <= 1u)
            tail = zero ? 0u : 1u;
          if (zero)
            lengths |= 1u;
          /* Close the bounded exact lengths under concatenation. Only
           * positive generator widths advance the forward recurrence. */
          uint32_t generators = lengths & ~UINT32_C(1);
          if (generators && tail) {
            for (unsigned n = 1; n < 32; ++n) {
              if (!shell_source_work_charge(1))
                return false;
              if (lengths & (UINT32_C(1) << n))
                lengths |= generators << n;
            }
          }
        }
        /* A raw fixed number of question atoms shifts all witnessed
         * lengths. A suffix star also extends the smallest such length. */
        unsigned shift = 0;
        bool star = false;
        for (size_t i = stop + 1; i < end; ++i) {
          if (!shell_source_work_charge(1))
            return false;
          /* A later positive group may follow raw question/star atoms.
           * Keep immediate complements eligible as before. */
          bool adjacent_complement = i == stop + 1u && end - i >= 3u &&
                                     source[i] == '!' && source[i + 1u] == '(';
          if (case_proof_choice_opener(source, i, end) || adjacent_complement) {
            uint32_t suffix = 0;
            unsigned suffix_tail = 33;
            return case_proof_length_piece(source, stop + 1, end, &suffix,
                                           &suffix_tail, depth + 1) &&
                   case_proof_length_product(lengths, tail, suffix, suffix_tail,
                                             exact, threshold);
          }
          size_t empty = case_proof_empty_quote_width(source + i, end - i);
          if (empty) {
            if (!shell_source_work_charge(empty - 1u))
              return false;
            i += empty - 1u;
          } else if (source[i] == '?') {
            if (++shift > 32)
              return true;
          } else if (source[i] == '*')
            star = true;
          else
            return true;
        }
        if (star && lengths) {
          unsigned first = (unsigned)shell_ctz32(lengths);
          if (first < tail)
            tail = first;
        }
        if (shift < 32)
          *exact |= lengths << shift;
        if (tail + shift < *threshold)
          *threshold = tail + shift;
        return true;
      }
      at = stop + 1;
    }
    return true;
  }
  if (end - start >= 3 && source[start] == '!' && source[start + 1] == '(') {
    /* Raw question/star alternatives exclude precisely a union of
     * singleton lengths and tails. A tail cannot provide a finite
     * complement threshold, but lengths below it can remain exact. */
    if (!shell_source_work_charge(3))
      return false;
    uint32_t excluded = 0;
    unsigned width = 0, highest = 0, tail = 33;
    bool star = false, grouped = false;
    size_t close = end;
    for (size_t i = start + 2; i < end; ++i) {
      if (!shell_source_work_charge(1))
        return false;
      if (width < 32u && !grouped && end - i >= 3u &&
          case_proof_choice_opener(source, i, end)) {
        size_t after;
        uint32_t group;
        unsigned group_tail;
        if (!case_proof_exact_length_group(source, i, end, &after, &group,
                                           &group_tail))
          return shell_source_resource_error() == SHELL_OK;
        /* Exact products retain the earliest tail and all lengths below
         * it. Beyond the bitset a finite product cannot be truncated.
         * Bound the number of flat factors independently of proof depth. */
        for (unsigned factor = 1; factor < 4u; ++factor) {
          size_t sibling = after;
          unsigned separation = 0;
          bool separator_star = false;
          while (sibling < end) {
            size_t empty =
                case_proof_empty_quote_width(source + sibling, end - sibling);
            if (empty) {
              if (!shell_source_work_charge(empty))
                return false;
              sibling += empty;
            } else if (source[sibling] == '?') {
              if (!shell_source_work_charge(1))
                return false;
              if (++separation >= 32u)
                return true;
              ++sibling;
            } else if (source[sibling] == '*' &&
                       !case_proof_choice_opener(source, sibling, end)) {
              if (!shell_source_work_charge(1))
                return false;
              separator_star = true;
              ++sibling;
            } else {
              break;
            }
          }
          if (!case_proof_choice_opener(source, sibling, end))
            break;
          /* Fixed-width separators commute with the other factors in
           * a length-only language. Account for them in the final shift. */
          width += separation;
          star |= separator_star;
          if (width >= 32u)
            return true;
          after = sibling;
          uint32_t second;
          unsigned second_tail;
          if (!case_proof_exact_length_group(source, after, end, &after,
                                             &second, &second_tail))
            return shell_source_resource_error() == SHELL_OK;
          uint32_t product = 0;
          unsigned product_tail = 33;
          if (!case_proof_length_product(group, group_tail, second, second_tail,
                                         &product, &product_tail))
            return false;
          if (product_tail == 33u &&
              (group_tail < 33u || second_tail < 33u ||
               (group && second &&
                (63u - shell_clz64((uint64_t)group)) +
                        (63u - shell_clz64((uint64_t)second)) >=
                    32u)))
            return true;
          group = product_tail < 32u
                      ? product & ((UINT32_C(1) << product_tail) - 1u)
                      : product;
          group_tail = product_tail;
        }
        unsigned shift = width;
        bool group_star = star;
        while (after < end && (source[after] == '?' || source[after] == '*')) {
          if (!shell_source_work_charge(1))
            return false;
          if (source[after] == '*')
            group_star = true;
          else if (++shift >= 32u)
            return true;
          ++after;
        }
        /* Losing a high exact bit could create a false complement witness. */
        if (after == end || (source[after] != '|' && source[after] != ')') ||
            group > (UINT32_MAX >> shift) ||
            (group_tail < 33u && group_tail + shift >= 33u))
          return true;
        group <<= shift;
        if (group_tail < 33u)
          group_tail += shift;
        if (group_star && group && group_tail > (unsigned)shell_ctz32(group))
          group_tail = (unsigned)shell_ctz32(group);
        excluded |= group;
        if (group && highest < 63u - shell_clz64((uint64_t)group))
          highest = 63u - shell_clz64((uint64_t)group);
        if (tail > group_tail)
          tail = group_tail;
        grouped = true;
        i = after - 1u;
      } else if (source[i] == ')' || source[i] == '|') {
        if (!grouped && star) {
          if (tail > width)
            tail = width;
        } else if (!grouped) {
          if (width >= 32u)
            return true;
          excluded |= UINT32_C(1) << width;
          if (highest < width)
            highest = width;
        }
        if (source[i] == ')') {
          close = i;
          break;
        }
        width = 0;
        star = false;
        grouped = false;
      } else {
        /* Only exact empty quotes survive this proof. A literal byte
         * would make the exclusion depend on content, not just length. */
        size_t empty = case_proof_empty_quote_width(source + i, end - i);
        if (empty) {
          if (!shell_source_work_charge(empty - 1u))
            return false;
          i += empty - 1u;
        } else if (source[i] == '*')
          star = true;
        else if (source[i] != '?' || ++width > 32u)
          return true;
      }
    }
    if (close == end)
      return true;
    uint32_t below = tail >= 32u ? UINT32_MAX : (UINT32_C(1) << tail) - 1u;
    uint32_t lengths = ~excluded & below;
    unsigned body_tail = tail == 33u ? highest + 1u : 33u;
    if (close + 1u == end) {
      *exact |= lengths;
      if (*threshold > body_tail)
        *threshold = body_tail;
      return true;
    }
    uint32_t suffix = 0;
    unsigned suffix_tail = 33;
    return case_proof_length_piece(source, close + 1u, end, &suffix,
                                   &suffix_tail, depth + 1) &&
           case_proof_length_product(lengths, body_tail, suffix, suffix_tail,
                                     exact, threshold);
  }
  unsigned length = 0;
  bool tail = false;
  for (size_t i = start; i < end; ++i) {
    if (i != start && end - i >= 3 && source[i + 1] == '(' &&
        (source[i] == '@' || source[i] == '?' || source[i] == '*' ||
         source[i] == '+' || source[i] == '!')) {
      uint32_t suffix = 0;
      unsigned suffix_tail = 33;
      if (!case_proof_length_piece(source, i, end, &suffix, &suffix_tail,
                                   depth + 1))
        return false;
      if (length > 32)
        return true;
      if (tail && suffix) {
        unsigned first = (unsigned)shell_ctz32(suffix);
        if (first < suffix_tail)
          suffix_tail = first;
      }
      if (length < 32)
        *exact |= suffix << length;
      if (suffix_tail + length < *threshold)
        *threshold = suffix_tail + length;
      return true;
    }
    if (!shell_source_work_charge(1))
      return false;
    size_t empty = case_proof_empty_quote_width(source + i, end - i);
    if (empty) {
      if (!shell_source_work_charge(empty - 1u))
        return false;
      i += empty - 1u;
    } else if (source[i] == '?')
      ++length;
    else if (source[i] == '*')
      tail = true;
    else
      return true; /* Not a pure length witness. */
  }
  if (tail && length < *threshold)
    *threshold = length;
  if (!tail && length < 32)
    *exact |= UINT32_C(1) << length;
  return true;
}

/* Every admitted alternative must exclude all subject lengths.
 * This only proves the pattern cannot match; a forced entry remains live. */
static SHELL_NONNULL(1, 2) bool case_proof_empty_negative_arm(
    const char *source, const shell_case_clause_t *clause) {
  size_t cursor = clause->patterns_start;
  while (cursor < clause->body_start) {
    size_t start = cursor, end, list, close;
    if (source[start] != '!' ||
        !case_proof_alternative(source, clause->body_start, &cursor, &end) ||
        !case_proof_negative_parts(source, start, end, true, &list, &close))
      return false;
    unsigned threshold = 33; /* No bounded tail witness yet. */
    uint32_t exact = 0;
    for (size_t at = list; at <= close && threshold;) {
      size_t stop;
      if (!case_proof_choice_delimiter(source, at, close + 1, &stop) ||
          !case_proof_length_piece(source, at, stop, &exact, &threshold, 0))
        return false;
      at = stop + 1;
    }
    if (threshold > 32)
      return false;
    uint32_t below =
        threshold == 32 ? UINT32_MAX : (UINT32_C(1) << threshold) - 1;
    if ((exact & below) != below)
      return false;
  }
  return true;
}

static SHELL_NONNULL(1, 2) bool case_proof_universal_length_arm(
    const char *source, const shell_case_clause_t *clause) {
  unsigned threshold = 33;
  uint32_t exact = 0;
  size_t cursor = clause->patterns_start;
  while (cursor < clause->body_start && threshold) {
    size_t start = cursor, end;
    if (!case_proof_alternative(source, clause->body_start, &cursor, &end))
      return false;
    if (end - start == 2 &&
        ((source[start] == '\'' && source[start + 1] == '\'') ||
         (source[start] == '"' && source[start + 1] == '"'))) {
      if (!shell_source_work_charge(2))
        return false;
      exact |= 1u;
    } else if (!case_proof_length_piece(source, start, end, &exact, &threshold,
                                        0))
      return false;
  }
  if (threshold > 32)
    return false;
  uint32_t below =
      threshold == 32 ? UINT32_MAX : (UINT32_C(1) << threshold) - 1;
  return (exact & below) == below;
}

enum { CASE_SELECTOR_MAX_HOLES = 3 };

typedef struct {
  const char *prefix, *suffix;
  const char *middle[CASE_SELECTOR_MAX_HOLES - 1];
  size_t prefix_length, suffix_length;
  size_t middle_length[CASE_SELECTOR_MAX_HOLES - 1];
} case_selector_affixes_t;

static bool case_selector_literal_byte(unsigned char byte) {
  /* Inside double quotes the remaining printable ASCII is literal.
   * Leave escapes, further expansions, and history syntax out of this proof. */
  return byte >= ' ' && byte <= '~' && !shell_ascii_in("\"\\$`!", byte);
}

/* Consume one named scalar in the already framed double-quoted word.
 * The caller has seen '$' before the closing quote. */
static SHELL_NONNULL(1, 3) bool case_selector_skip_scalar(const char *word,
                                                          size_t limit,
                                                          size_t *at) {
  size_t cursor = *at + 1;
  bool braced = cursor < limit && word[cursor] == '{';
  cursor += braced;
  if (cursor == limit ||
      !(shell_ascii_alpha((unsigned char)word[cursor]) || word[cursor] == '_'))
    return false;
  do {
    ++cursor;
  } while (cursor < limit && (shell_ascii_alnum((unsigned char)word[cursor]) ||
                              word[cursor] == '_'));
  if (braced && (cursor == limit || word[cursor++] != '}'))
    return false;
  *at = cursor;
  return true;
}

/* Quoted scalar expansions cannot change either outer literal run.
 * Keep at most three holes; a larger word falls back to ordinary dispatch. */
static case_selector_affixes_t case_selector_affixes(const char *word,
                                                     size_t length) {
  case_selector_affixes_t none = {0};
  if (length < sizeof("\"$v\"") - 1 || length > SHELL_CASE_LOCAL_BYTES ||
      word[0] != '"' || word[length - 1] != '"' ||
      !shell_source_work_charge(length))
    return none;
  size_t limit = length - 1;
  size_t cursor = 1, prefix_end = 0, suffix = 1;
  case_selector_affixes_t affixes = {.prefix = word + 1};
  unsigned holes = 0;
  while (cursor < limit) {
    unsigned char byte = (unsigned char)word[cursor];
    if (case_selector_literal_byte(byte)) {
      ++cursor;
      continue;
    }
    if (byte != '$' || holes == CASE_SELECTOR_MAX_HOLES)
      return none;
    if (!holes)
      prefix_end = cursor;
    else {
      affixes.middle[holes - 1] = word + suffix;
      affixes.middle_length[holes - 1] = cursor - suffix;
    }
    if (!case_selector_skip_scalar(word, limit, &cursor))
      return none;
    suffix = cursor;
    ++holes;
  }
  if (!holes)
    return none;
  affixes.suffix = word + suffix;
  affixes.prefix_length = prefix_end - 1;
  affixes.suffix_length = limit - suffix;
  return affixes;
}

/* The original dispatch covers continuations and status joins. This local
 * refinement applies only when every selected arm stops pattern testing. */
static SHELL_NONNULL(1, 2) bool case_selector_ordinary_arms(
    const shell_parse_result_t *parsed, const shell_group_t *group) {
  if (!group->end)
    return false;
  for (uint16_t arm = group->case_first_clause; arm != UINT16_MAX;) {
    if (!shell_source_work_charge(1))
      return false;
    const shell_case_clause_t *clause = &parsed->case_clauses[arm];
    if (clause->terminator != SHELL_CASE_END_BREAK &&
        clause->terminator != SHELL_CASE_END_IMPLICIT)
      return false;
    arm = clause->next;
  }
  return true;
}

static SHELL_NONNULL(3) bool case_affix_count_fixed_ascii(unsigned char byte,
                                                          bool quoted,
                                                          void *context) {
  size_t *width = context;
  if (!byte || byte >= 128 || (!quoted && shell_ascii_in("*[]()", byte)) ||
      !shell_source_work_charge(1))
    return false;
  ++*width;
  return true;
}

/* A fixed ASCII atom either accepts its aligned selector byte or makes
 * the entire pattern impossible. A question atom has no restriction. */
static bool case_affix_accepts_byte(uint64_t members, bool complement,
                                    unsigned char byte) {
  return members == UINT64_MAX ||
         ((members & case_proof_ascii_member(byte)) != 0) != complement;
}

/* ASCII selector anchors require one character per byte in both admitted
 * locales. A question mark adds only one to a pattern's finite width. */
static SHELL_NONNULL(1, 4) bool case_affix_fixed_pattern_excluded(
    const char *word, size_t length, size_t minimum,
    const case_selector_affixes_t *affixes) {
  size_t width = 0;
  if (case_proof_fixed_width(word, 0, length, &width)) {
    if (width < minimum)
      return true;
    size_t at = 0;
    size_t suffix_begin = width - affixes->suffix_length;
    for (size_t i = 0; i < width; ++i) {
      bool complement;
      uint64_t atom =
          case_proof_fixed_atom(word, length, &at, true, &complement);
      if (!atom)
        return false;
      if ((i < affixes->prefix_length &&
           !case_affix_accepts_byte(atom, complement,
                                    (unsigned char)affixes->prefix[i])) ||
          (i >= suffix_begin &&
           !case_affix_accepts_byte(
               atom, complement,
               (unsigned char)affixes->suffix[i - suffix_begin])))
        return true;
    }
    return false;
  }
  width = 0;
  return !shell_source_word_has_dynamic_syntax_in_context(
             word, length, SHELL_SOURCE_WORD_CASE) &&
         shell_source_visit_quoted_word_policy(
             word, length, case_affix_count_fixed_ascii, &width, true) &&
         width < minimum;
}

/* Match mandatory pattern islands left to right inside mandatory selector
 * islands. Stars consume all gaps, and one byte never serves two islands. */
static SHELL_NONNULL(1, 3) bool case_affix_middle_cover(
    const char *word, size_t length, const case_selector_affixes_t *affixes) {
  if ((!affixes->middle_length[0] && !affixes->middle_length[1]) ||
      !shell_source_work_charge(length))
    return false;
  size_t stars[CASE_SELECTOR_MAX_HOLES];
  unsigned count = 0;
  for (size_t i = 0; i < length; ++i) {
    unsigned char byte = (unsigned char)word[i];
    if (byte == '*') {
      if (count && i == stars[count - 1] + 1)
        return false;
      if (count == CASE_SELECTOR_MAX_HOLES)
        return false;
      stars[count++] = i;
    } else if (!shell_ascii_alnum(byte) && !shell_ascii_in("-./:_=", byte)) {
      return false;
    }
  }
  if (count < 2)
    return false;
  size_t prefix = stars[0], suffix = length - stars[count - 1] - 1;
  if (prefix > affixes->prefix_length || suffix > affixes->suffix_length ||
      !shell_source_work_charge(prefix + suffix) ||
      memcmp(word, affixes->prefix, prefix) ||
      memcmp(word + length - suffix,
             affixes->suffix + affixes->suffix_length - suffix, suffix))
    return false;
  size_t run = 0, offset = 0;
  for (unsigned j = 1; j < count; ++j) {
    size_t width = stars[j] - stars[j - 1] - 1;
    for (; run < CASE_SELECTOR_MAX_HOLES - 1; ++run, offset = 0) {
      size_t limit = affixes->middle_length[run];
      while (offset + width <= limit) {
        if (!shell_source_work_charge(width))
          return false;
        if (!memcmp(word + stars[j - 1] + 1, affixes->middle[run] + offset,
                    width))
          goto found;
        ++offset;
      }
    }
    return false;
  found:
    offset += width;
  }
  return true;
}

/* Return a refinement only after ordinary admission has accepted all of
 * the alternatives. An alternative outside the bounded proof stays possible. */
static SHELL_NONNULL(1, 2, 3) shell_case_match_t
    case_selector_affix_match(const char *source,
                              const shell_case_clause_t *clause,
                              const case_selector_affixes_t *affixes) {
  size_t cursor = clause->patterns_start;
  size_t minimum = affixes->prefix_length + affixes->suffix_length +
                   affixes->middle_length[0] + affixes->middle_length[1];
  bool maybe = false;
  while (cursor < clause->body_start) {
    size_t start = cursor, end;
    unsigned char storage[SHELL_CASE_LOCAL_BYTES];
    shell_case_pattern_t pattern;
    if (!case_proof_alternative(source, clause->body_start, &cursor, &end))
      return SHELL_CASE_MAY_MATCH;
    if (end - start > sizeof(storage)) {
      maybe = true;
      continue;
    }
    if (!shell_case_pattern_compile(source + start, end - start, storage,
                                    &pattern)) {
      if (case_affix_middle_cover(source + start, end - start, affixes))
        return SHELL_CASE_MATCH;
      if (!case_affix_fixed_pattern_excluded(source + start, end - start,
                                             minimum, affixes))
        maybe = true;
      continue;
    }
    /* The selector literal runs cannot overlap, even for empty expansions. */
    if (!pattern.has_star && pattern.prefix_length < minimum)
      continue;
    size_t overlap = pattern.prefix_length < affixes->prefix_length
                         ? pattern.prefix_length
                         : affixes->prefix_length;
    if (!shell_source_work_charge(overlap))
      return SHELL_CASE_MAY_MATCH;
    if (memcmp(pattern.bytes, affixes->prefix, overlap) != 0)
      continue;
    /* The right anchor of a starless pattern is its whole literal. */
    const unsigned char *right =
        pattern.bytes + (pattern.has_star ? pattern.prefix_length : 0);
    size_t right_length =
        pattern.has_star ? pattern.suffix_length : pattern.prefix_length;
    overlap = right_length < affixes->suffix_length ? right_length
                                                    : affixes->suffix_length;
    if (!shell_source_work_charge(overlap))
      return SHELL_CASE_MAY_MATCH;
    if (memcmp(right + right_length - overlap,
               affixes->suffix + affixes->suffix_length - overlap,
               overlap) != 0)
      continue;
    /* The two selector affixes never overlap, even when the hole is
     * empty. Once they cover both pattern anchors, the star can consume
     * all remaining selector bytes. A starless literal cannot do this. */
    if (pattern.has_star && pattern.prefix_length <= affixes->prefix_length &&
        pattern.suffix_length <= affixes->suffix_length)
      return SHELL_CASE_MATCH;
    maybe = true;
  }
  return maybe ? SHELL_CASE_MAY_MATCH : SHELL_CASE_NO_MATCH;
}

/* This first mixed-entry shape needs no descriptor/CWD join or
 * expansion-status merge at the second arm: its bodies are only static
 * external launches. The common Bash builtin registry excludes
 * commands that could change the current interpreter. */
static SHELL_NONNULL(1) bool case_plain_launch_span(const char *source,
                                                    size_t first, size_t end) {
  if (!shell_source_work_charge(end - first))
    return false;
  while (first < end && shell_ascii_space((unsigned char)source[first]))
    ++first;
  while (end > first && shell_ascii_space((unsigned char)source[end - 1u]))
    --end;
  if (first == end || (!shell_ascii_alpha((unsigned char)source[first]) &&
                       source[first] != '_'))
    return false;
  size_t head_end = first + 1u;
  while (head_end < end &&
         (shell_ascii_alnum((unsigned char)source[head_end]) ||
          shell_ascii_in("_.-/", (unsigned char)source[head_end])))
    ++head_end;
  if (shell_source_word_is_builtin(source + first, head_end - first) ||
      (head_end < end &&
       !shell_ascii_in(" \t", (unsigned char)source[head_end])))
    return false;
  /* Reuse the shell word boundary and the static-argument classifier.
   * In addition to static fields, one whole quote-protected ordinary
   * scalar can be read without splitting, assignment or a callback. */
  for (size_t cursor = head_end; cursor < end;) {
    while (cursor < end && shell_ascii_in(" 	", (unsigned char)source[cursor]))
      ++cursor;
    if (cursor == end)
      break;
    size_t after;
    if (!shell_source_skip_complete_shell_word(source, end, cursor, &after) ||
        after == cursor ||
        (after < end && !shell_ascii_in(" 	", (unsigned char)source[after])))
      return false;
    const char *word = source + cursor;
    size_t width = after - cursor;
    if (shell_source_argument_has_dynamic_syntax(word, width)) {
      const char *name;
      size_t length;
      if (!shell_word_quoted_named_parameter(word, width, &name, &length) ||
          !shell_builtin_plain_scalar_name(name, length))
        return false;
    }
    cursor = after;
  }
  return true;
}

static SHELL_NONNULL(1, 2, 3) bool case_plain_launch_body(
    const char *source, const shell_parse_result_t *parsed,
    const shell_case_clause_t *clause) {
  if (!clause->command_count || clause->group_count)
    return false;
  size_t end = clause->body_start;
  for (uint16_t j = 0; j < clause->command_count; ++j) {
    const shell_range_t *command = &parsed->cmds[clause->first_command + j];
    if (command->pipeline_time_mode != SHELL_PIPE_TIME_NONE ||
        command->pipeline_negation_count ||
        (command->type != SHELL_TYPE_SIMPLE &&
         command->type != SHELL_TYPE_SEMICOLON) ||
        command->start < end ||
        command->start + command->len > clause->body_end ||
        !case_plain_launch_span(source, command->start,
                                command->start + command->len))
      return false;
    /* Retain only ordinary source separators between the framed ranges. */
    for (; end < command->start; ++end)
      if (!shell_source_work_charge(1u) ||
          !(shell_ascii_space((unsigned char)source[end]) ||
            source[end] == ';'))
        return false;
    end = command->start + command->len;
  }
  for (; end < clause->body_end; ++end)
    if (!shell_source_work_charge(1u) ||
        !(shell_ascii_space((unsigned char)source[end]) || source[end] == ';'))
      return false;
  return true;
}

static SHELL_NONNULL(1, 2, 3) uint16_t
    case_optional_fallthrough_chain(const char *source,
                                    const shell_parse_result_t *parsed,
                                    const shell_group_t *group) {
  if (!group->end || group->case_clause_count < 2u)
    return UINT16_MAX;
  uint16_t first_force = UINT16_MAX, ordinal = 0;
  for (uint16_t at = group->case_first_clause; at != UINT16_MAX; ++ordinal) {
    const shell_case_clause_t *arm = &parsed->case_clauses[at];
    at = arm->next;
    if (!case_plain_launch_body(source, parsed, arm))
      return UINT16_MAX;
    if (at != UINT16_MAX && arm->terminator == SHELL_CASE_END_FALLTHROUGH) {
      if (first_force == UINT16_MAX)
        first_force = ordinal;
      continue;
    }
    if ((at != UINT16_MAX && first_force != UINT16_MAX) ||
        (arm->terminator != SHELL_CASE_END_BREAK &&
         (at != UINT16_MAX || arm->terminator != SHELL_CASE_END_IMPLICIT)))
      return UINT16_MAX;
  }
  return first_force;
}

shell_error_t shell_case_select_arms(const char *source,
                                     const shell_parse_result_t *parsed,
                                     const shell_group_t *group,
                                     const char *subject, size_t subject_length,
                                     const char *unresolved_word,
                                     size_t unresolved_length, bool *possible,
                                     shell_case_dispatch_t *dispatch) {
  if (shell_source_resource_error() != SHELL_OK)
    return SHELL_ETRUNC;
  case_selector_affixes_t affixes =
      case_selector_affixes(unresolved_word, unresolved_length);
  bool use_affixes = !subject &&
                     (affixes.prefix_length || affixes.suffix_length ||
                      affixes.middle_length[0] || affixes.middle_length[1]) &&
                     case_selector_ordinary_arms(parsed, group);
  bool remaining = true;
  bool forced = false, ran_body = false, uncertain = false;
  bool require_universal = false, last_empty = false;
  bool pending_empty_result = false;
  bool neutral_suffix = false;
  bool prove_missing_suffix = false;
  bool suffix_may_force = false, suffix_must_force = false;
  bool selected[SHELL_MAX_CASE_CLAUSES];
  shell_case_dispatch_t result = {.first_body = UINT16_MAX,
                                  .passive_selector = affixes.prefix != NULL};
  uint16_t next = group->case_first_clause;
  uint16_t misses[SHELL_MAX_CASE_CLAUSES], miss_count = 0;
  uint16_t collapsed_until = 0;
  for (uint16_t arm = 0; arm < group->case_clause_count; ++arm) {
    if (shell_source_resource_error() != SHELL_OK)
      return SHELL_ETRUNC;
    const shell_case_clause_t *clause = &parsed->case_clauses[next];
    next = clause->next;
    uint16_t prior_count = miss_count;
    miss_count = 0;
    /* Only a closed case proves that a missing link ends the case. */
    bool has_successor = next != UINT16_MAX || !group->end;
    bool fallthrough =
        has_successor && clause->terminator == SHELL_CASE_END_FALLTHROUGH;
    bool retest =
        has_successor && clause->terminator == SHELL_CASE_END_TEST_NEXT;
    if (fallthrough && group->end && !subject && remaining && !forced &&
        !require_universal && !result.sequential && !clause->command_count &&
        !clause->group_count) {
      if (arm < collapsed_until)
        fallthrough = false;
      else {
        uint16_t offset = arm;
        for (uint16_t look = next; look != UINT16_MAX;) {
          const shell_case_clause_t *following = &parsed->case_clauses[look];
          ++offset;
          if (following->command_count || following->group_count)
            break;
          bool breaks = following->terminator == SHELL_CASE_END_BREAK ||
                        following->terminator == SHELL_CASE_END_IMPLICIT;
          if (!case_same_pattern_spelling(source, clause, following) &&
              !(breaks && case_pattern_previously_missed(
                              source, parsed, misses, prior_count, following)))
            break;
          if (breaks) {
            /* Matching forces the entire empty chain through its break;
             * missing skips every identical pattern test in that chain. */
            collapsed_until = offset;
            fallthrough = false;
            break;
          }
          if (following->terminator != SHELL_CASE_END_FALLTHROUGH)
            break;
          look = following->next;
        }
      }
    }
    /* An empty retest arm does not consume any selector alternatives.
     * Still admit its pattern before continuing. */
    bool empty_retest = group->end && !forced && retest &&
                        !clause->command_count && !clause->group_count;
    const char *value =
        remaining && !forced && !neutral_suffix ? subject : NULL;
    shell_case_match_t match = shell_case_clause_match(
        source, clause->patterns_start, clause->body_start, value,
        value ? subject_length : 0);
    if (match == SHELL_CASE_MAY_MATCH && !value && !forced) {
      if (case_proof_empty_negative_arm(source, clause))
        match = SHELL_CASE_NO_MATCH;
      else if (case_proof_universal_length_arm(source, clause))
        match = SHELL_CASE_MATCH;
      else if (use_affixes && remaining)
        match = case_selector_affix_match(source, clause, &affixes);
    }
    if (match == SHELL_CASE_MATCH_LIMIT ||
        shell_source_resource_error() != SHELL_OK)
      return SHELL_ETRUNC;
    if (prove_missing_suffix) {
      /* A possible empty fallthrough can force the next body even when
       * that body's pattern misses. Only empty bodies may be forced. */
      bool may_enter = suffix_may_force || match != SHELL_CASE_NO_MATCH;
      if (match == SHELL_CASE_UNSUPPORTED_PATTERN ||
          (may_enter && (clause->command_count || clause->group_count)))
        return SHELL_EPARSE;
      bool must_enter = suffix_must_force || match == SHELL_CASE_MATCH;
      suffix_may_force = may_enter && fallthrough;
      suffix_must_force = must_enter && fallthrough;
      if (!retest && !fallthrough && must_enter) {
        /* A certain empty break ends this path. Later patterns still need
         * admission, but their bodies cannot change the continuation. */
        prove_missing_suffix = false;
        neutral_suffix = true;
      }
      selected[arm] = false;
      continue;
    }
    /* A resolved selector must have an exact dispatch. The ordinary graph
     * only carries approximate selection for unresolved selectors. */
    bool empty_fallthrough = group->end && !forced && remaining &&
                             fallthrough && !clause->command_count &&
                             !clause->group_count;
    /* A final empty arm is transparent if no body has run or an earlier
     * selected empty arm already reset returning status to success. */
    bool empty_completion_is_neutral = !ran_body || last_empty;
    if ((value || (!subject && remaining && !forced && result.sequential)) &&
        match == SHELL_CASE_MAY_MATCH && group->end && !fallthrough &&
        !retest && empty_completion_is_neutral && !clause->command_count &&
        !clause->group_count) {
      neutral_suffix = case_arm_suffix_empty(parsed, next);
      if (!neutral_suffix && !value)
        return SHELL_EPARSE;
      prove_missing_suffix = !neutral_suffix;
      require_universal = false;
      selected[arm] = false;
      continue;
    }
    if (match == SHELL_CASE_UNSUPPORTED_PATTERN ||
        (value && match == SHELL_CASE_MAY_MATCH && !empty_retest &&
         !empty_fallthrough))
      return SHELL_EPARSE;
    if (neutral_suffix) {
      selected[arm] = false;
      continue;
    }
    if (require_universal && match != SHELL_CASE_MATCH) {
      bool empty = !clause->command_count && !clause->group_count;
      if (!has_successor && empty && empty_completion_is_neutral) {
        /* Forcing or skipping this final empty arm preserves success
         * and cannot change directory or descriptor state. */
        selected[arm] = false;
        continue;
      }
      if (empty && retest) {
        /* Forced and tested paths both resume testing here. Only the
         * returning status of a previously executed body can differ. */
        require_universal = false;
        if (result.sequential && ran_body && !last_empty)
          pending_empty_result = true;
        selected[arm] = false;
        continue;
      }
      if (!fallthrough || !empty) {
        if (!empty || !empty_completion_is_neutral)
          return SHELL_EPARSE;
        /* Taking this empty break or continuing through only empty arms
         * gives identical effects and status. Admit their patterns below. */
        neutral_suffix = case_arm_suffix_empty(parsed, next);
        if (!neutral_suffix && !value)
          return SHELL_EPARSE;
        /* An empty break ends the forced path. A tested miss can
         * continue, but only through a suffix proved neutral. */
        prove_missing_suffix = !neutral_suffix;
        require_universal = false;
      }
      selected[arm] = false;
      continue;
    }
    bool ordinary_test = !subject && remaining && !forced &&
                         !result.sequential && !require_universal && group->end;
    if (ordinary_test && case_pattern_previously_missed(source, parsed, misses,
                                                        prior_count, clause))
      match = SHELL_CASE_NO_MATCH;
    if (shell_source_resource_error() != SHELL_OK)
      return SHELL_ETRUNC;
    require_universal = false;
    bool skip_empty_retest =
        empty_retest && (!subject || match == SHELL_CASE_MAY_MATCH);
    if (skip_empty_retest ||
        (empty_fallthrough && match == SHELL_CASE_MAY_MATCH)) {
      /* A matching empty fallthrough and an unmatched pattern both arrive
       * at the next body if its pattern covers all selectors. Nothing in
       * this empty arm changes cwd, descriptors or completion status. */
      require_universal = !skip_empty_retest;
      if (skip_empty_retest && ordinary_test)
        miss_count = prior_count;
      if (empty_retest && result.sequential && ran_body && remaining) {
        /* A possibly selected empty retest changes only returning status.
         * A later certain arm overwrites it; a stopping path is unaffected. */
        if (match == SHELL_CASE_MATCH) {
          last_empty = true;
          pending_empty_result = false;
        } else if (match == SHELL_CASE_MAY_MATCH && !last_empty) {
          pending_empty_result = true;
        }
      }
      selected[arm] = false;
      continue;
    }
    /* Reaching the next test means this breaking arm did not match.
     * With static identical patterns, repeating it cannot match either. */
    if (ordinary_test && !fallthrough && !retest &&
        match != SHELL_CASE_NO_MATCH) {
      misses[prior_count] = (uint16_t)(clause - parsed->case_clauses);
      miss_count = prior_count + 1;
    } else if (ordinary_test && match == SHELL_CASE_NO_MATCH) {
      miss_count = prior_count;
    }
    selected[arm] = forced || (remaining && match != SHELL_CASE_NO_MATCH);
    if (selected[arm]) {
      if (!group->end && !subject && (fallthrough || retest))
        return SHELL_EPARSE;
      /* A universal alternative can settle an unresolved selector. Do
       * not publish a sequential plan if any live arm was only possible,
       * rather than certain: such a plan needs a state join we do not model. */
      uncertain |= !subject && !forced && match == SHELL_CASE_MAY_MATCH;
      result.sequential |= fallthrough || retest;
      bool has_body = clause->command_count != 0 || clause->group_count != 0;
      if (has_body && result.body_choices < UINT8_MAX)
        ++result.body_choices;
      if (has_body && !ran_body)
        result.first_body = arm;
      last_empty = !has_body;
      pending_empty_result = false;
      ran_body |= has_body;
      if (!forced)
        result.choices++;
      result.empty_success |= !has_body;
    }
    if (match == SHELL_CASE_MATCH)
      remaining = false;
    forced = selected[arm] && fallthrough;
    if (selected[arm] && retest)
      remaining = true;
  }
  const char *scalar;
  size_t scalar_length;
  if (result.sequential && uncertain && !subject && unresolved_word &&
      result.body_choices >= 2u &&
      (result.passive_selector ||
       (shell_source_word_parameter_name(unresolved_word, unresolved_length,
                                         &scalar, &scalar_length) &&
        !shell_ascii_digit((unsigned char)scalar[0]))) &&
      !pending_empty_result) {
    const uint16_t first_force =
        case_optional_fallthrough_chain(source, parsed, group);
    if (first_force != UINT16_MAX) {
      uint8_t prefix = 0;
      for (uint16_t arm = 0; arm < first_force; ++arm)
        prefix += selected[arm];
      if (result.body_choices > (unsigned)prefix + 1u) {
        /* Direct breaking handlers retain their old exits. A selected
         * forced suffix cannot alter parent descriptor or CWD state. */
        result.optional_fallthrough = true;
        result.optional_prefix = prefix;
        result.sequential = false;
        result.choices = result.body_choices;
      }
    }
  }
  if ((result.sequential && uncertain) || pending_empty_result)
    return SHELL_EPARSE;
  result.trailing_empty = result.sequential && ran_body && last_empty;
  result.choices = result.sequential ? 1 : result.choices + remaining;
  result.empty_success =
      result.sequential ? !ran_body : result.empty_success || remaining;
  memcpy(possible, selected, group->case_clause_count * sizeof(*possible));
  *dispatch = result;
  return SHELL_OK;
}

/* Admission of a preframed dynamic RHS requires quoted expansions and literal
 * outer fragments. Source classification supplies the expansion fact; this
 * conditional-specific walk excludes active pattern syntax. Skip complete
 * quotes through source framing: quotes and pattern bytes inside a nested
 * parameter/command belong to that expansion, not the outer RHS. Static
 * patterns retain their separate quote-aware projection below. */
static SHELL_NONNULL(1) bool literal_dynamic_rhs(const char *word,
                                                 size_t length) {
  if (shell_source_conditional_unquoted_expansion(word, length) ||
      shell_source_resource_error() != SHELL_OK)
    return false;
  for (size_t p = 0; p < length;) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return false;
    size_t after;
    if (word[p] == '$' &&
        shell_source_logical_next_is(word, length, p, '\'', NULL)) {
      if (!shell_source_skip_complete_ansi_c_quote(word, length, p, &after))
        return false;
      p = after;
    } else if (word[p] == '\'' || word[p] == '"') {
      if (!shell_source_skip_complete_quoted_text(word, length, p, word[p],
                                                  &after))
        return false;
      p = after;
    } else if ((word[p] == '<' || word[p] == '>') &&
               shell_source_empty_process_fragment(word, length, p, &after)) {
      p = after;
    } else {
      char quote = 0;
      unsigned char byte;
      bool protected_byte;
      if (shell_word_literal_step(word, length, &p, &quote, &byte,
                                  &protected_byte) &&
          !protected_byte && shell_ascii_in("*?[()", byte))
        return false;
    }
  }
  return shell_source_resource_error() == SHELL_OK;
}

/* Conditional RHS matching uses extglob semantics without requiring the
 * executor's extglob option. Admission still excludes dynamic patterns. */
enum {
  CONDITIONAL_EXTGLOB_FEATURES =
      CASE_NFA_OPTIONAL | CASE_NFA_REPEAT | CASE_NFA_SEQUENCE | CASE_NFA_NEST |
      CASE_NFA_STAR | CASE_NFA_QUESTION | CASE_NFA_BRACKET | CASE_NFA_COMPLEMENT
};

static SHELL_NONNULL(1, 5) bool comparison_rhs(
    const char *s, size_t n, size_t p, size_t end,
    shell_conditional_predicate_t *predicate) {
  if (quoted_rhs(s, n, p, end))
    return true;
  if (shell_conditional_word_dynamic(s + p, end - p))
    return literal_dynamic_rhs(s + p, end - p);
  if (case_extglob_candidate(s + p, end - p)) {
    unsigned modes = 0;
    if (case_extglob_match_profile(s + p, end - p, NULL, 0, &modes,
                                   CONDITIONAL_EXTGLOB_FEATURES) ==
        SHELL_CASE_MAY_MATCH) {
      *predicate = *predicate == SHELL_CONDITIONAL_STRING_NOT_EQUAL
                       ? SHELL_CONDITIONAL_PATTERN_NOT_MATCH
                       : SHELL_CONDITIONAL_PATTERN_MATCH;
      return true;
    }
  }
  pattern_builder_t builder = {0};
  if (!shell_source_visit_quoted_word(s + p, end - p, admit_pattern_byte,
                                      &builder)) {
    conditional_set_pattern_t sets;
    if (!builder.complete_bracket ||
        !conditional_set_compile(s + p, end - p, &sets))
      return false;
  }
  if (builder.stars || builder.has_question || builder.complete_bracket)
    *predicate = *predicate == SHELL_CONDITIONAL_STRING_NOT_EQUAL
                     ? SHELL_CONDITIONAL_PATTERN_NOT_MATCH
                     : SHELL_CONDITIONAL_PATTERN_MATCH;
  return true;
}

/* Precompiled units contain at least one star. prefix has max_run entries.
 * data may be NULL only for an empty subject. Anchored ends reserve disjoint
 * bytes; KMP finds each interior literal run at its earliest remaining match.
 * Each subject byte is searched at most once across runs, with linear KMP
 * fallback work. No locale state, recursion or wildcard backtracking is used.
 */
static SHELL_NONNULL(1, 7) bool match_pattern(const pattern_unit_t *units,
                                              size_t count, size_t first,
                                              size_t last_star,
                                              const char *data, size_t length,
                                              size_t *prefix) {
  size_t last = last_star + 1;
  size_t suffix = count - last;
  if (first > length || suffix > length - first)
    return false;
  for (size_t i = 0; i < first; ++i) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return false;
    if (units[i].byte != (unsigned char)data[i])
      return false;
  }
  size_t stop = length - suffix;
  for (size_t i = 0; i < suffix; ++i) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return false;
    if (units[last + i].byte != (unsigned char)data[stop + i])
      return false;
  }
  size_t cursor = first;
  for (size_t run = first + 1; run < last - 1;) {
    size_t end = run;
    while (!units[end].wildcard) {
      SHELL_SOURCE_WORD_SCAN(1);
      if (shell_source_work_exhausted())
        return false;
      end++;
    }
    size_t size = end - run;
    if (size == 1) {
      if (cursor == stop)
        return false;
      const char *hit =
          shell_source_find_byte(data + cursor, units[run].byte, stop - cursor);
      if (!hit)
        return false;
      cursor = (size_t)(hit - data) + 1;
      run = end + 1;
      continue;
    }
    prefix[0] = 0;
    for (size_t i = 1, matched = 0; i < size; ++i) {
      SHELL_SOURCE_WORD_SCAN(1);
      if (shell_source_work_exhausted())
        return false;
      while (matched && units[run + i].byte != units[run + matched].byte) {
        SHELL_SOURCE_WORD_SCAN(1);
        if (shell_source_work_exhausted())
          return false;
        matched = prefix[matched - 1];
      }
      if (units[run + i].byte == units[run + matched].byte)
        matched++;
      prefix[i] = matched;
    }
    size_t matched = 0;
    while (cursor < stop && matched < size) {
      SHELL_SOURCE_WORD_SCAN(1);
      if (shell_source_work_exhausted())
        return false;
      unsigned char byte = (unsigned char)data[cursor++];
      while (matched && byte != units[run + matched].byte) {
        SHELL_SOURCE_WORD_SCAN(1);
        if (shell_source_work_exhausted())
          return false;
        matched = prefix[matched - 1];
      }
      if (byte == units[run + matched].byte)
        matched++;
    }
    if (matched != size)
      return false;
    run = end + 1;
  }
  return true;
}

/* A pattern containing questions has fixed-width star-separated runs.
 * In UTF-8 mode every literal run must itself be valid,
 * so each successful literal run leaves the cursor on a character boundary.
 * Do not assume character semantics for malformed pattern or subject bytes. */
static SHELL_NONNULL(1) bool question_pattern_valid_utf8(
    const pattern_unit_t *units, size_t count) {
  for (size_t i = 0; i < count;) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return false;
    if (units[i].wildcard || units[i].byte < 128) {
      ++i;
      continue;
    }
    char bytes[4];
    size_t n = 0;
    while (n < sizeof(bytes) && n < count - i && !units[i + n].wildcard) {
      bytes[n] = (char)units[i + n].byte;
      ++n;
    }
    SHELL_SOURCE_WORD_SCAN(n);
    if (shell_source_work_exhausted())
      return false;
    size_t width = shell_scalar_utf8_width(bytes, n);
    if (!width)
      return false;
    i += width;
  }
  return true;
}

/* Match one anchored, star-free run in either direction. The caller has
 * validated UTF-8 spans and literal runs in character mode. Every question
 * starts at a character boundary; in reverse, consume a whole codepoint by
 * crossing its continuation bytes (at most three). Stop at
 * the supplied boundary rather than letting the two anchored runs overlap.
 * data may be NULL only if length is zero. No backtracking is needed. */
static SHELL_NONNULL(1, 7) bool match_question_run(
    const pattern_unit_t *units, size_t count, const char *data, size_t length,
    bool utf8, bool reverse, size_t *consumed) {
  size_t cursor = 0;
  for (size_t i = 0; i < count; ++i) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted() || cursor == length)
      return false;
    const pattern_unit_t *unit = &units[reverse ? count - 1 - i : i];
    if (unit->wildcard) {
      if (!utf8)
        ++cursor;
      else if (!reverse)
        cursor += shell_scalar_utf8_width(data + cursor, length - cursor);
      else {
        do {
          ++cursor;
        } while (((unsigned char)data[length - cursor] & 0xc0) == 0x80);
      }
    } else {
      if (unit->byte !=
          (unsigned char)data[reverse ? length - 1 - cursor : cursor])
        return false;
      ++cursor;
    }
  }
  *consumed = cursor;
  return true;
}

/* first and last are count for a fixed-width pattern, otherwise the first
 * and last active star indices. Reserve disjoint anchored ends first. Every
 * interior run has a fixed width in the chosen character mode, so its
 * earliest occurrence also ends earliest and leaves the largest remaining
 * span for subsequent runs. No previously matched run needs reconsideration.
 * Candidate starts advance by whole characters in UTF-8 mode. Candidate
 * comparisons charge match_question_run's work budget; a difficult interior
 * search can cost O(subject bytes * pattern bytes), but cannot backtrack
 * exponentially or exceed the enclosing source operation's work allowance.
 * Zero/one-star patterns still use only their linear anchored matches. */
static SHELL_NONNULL(1) bool match_questions(const pattern_unit_t *units,
                                             size_t count, size_t first,
                                             size_t last, const char *data,
                                             size_t length, bool utf8) {
  size_t cursor, suffix;
  if (!match_question_run(units, first, data, length, utf8, false, &cursor))
    return false;
  if (first == count)
    return cursor == length;
  if (!match_question_run(units + last + 1, count - last - 1,
                          cursor ? data + cursor : data, length - cursor, utf8,
                          true, &suffix))
    return false;
  size_t stop = length - suffix;
  for (size_t run = first + 1; run < last;) {
    size_t end = run;
    while (units[end].wildcard != '*') {
      if (!shell_source_work_charge(1))
        return false;
      ++end;
    }
    size_t width = end - run;
    /* Adjacent stars have collapsed, so every interior run consumes at
     * least one unit. Its projected byte count is a lower bound on the
     * bytes consumed in either character mode. */
    for (;;) {
      if (width > stop - cursor || !shell_source_work_charge(1))
        return false;
      size_t consumed;
      if (match_question_run(units + run, width, data + cursor, stop - cursor,
                             utf8, false, &consumed)) {
        cursor += consumed;
        break;
      }
      if (shell_source_work_exhausted())
        return false;
      cursor +=
          utf8 ? shell_scalar_utf8_width(data + cursor, stop - cursor) : 1;
    }
    run = end + 1;
  }
  return true;
}

/* The executor can use C/POSIX or any UTF-8 locale. Return a proof only
 * when both admitted character modes agree. Neither mode consults the host
 * locale. A malformed span is outside this proof domain, not a parse error. */
static SHELL_NONNULL(1,
                     7) bool evaluate_questions(const pattern_unit_t *units,
                                                size_t count, size_t first,
                                                size_t last, const char *data,
                                                size_t length, bool *matched) {
  if (!question_pattern_valid_utf8(units, count) ||
      (length && !shell_scalar_valid_literal_utf8(data, length)))
    return false;
  bool bytes = match_questions(units, count, first, last, data, length, false);
  bool characters =
      match_questions(units, count, first, last, data, length, true);
  if (shell_source_resource_error() != SHELL_OK || bytes != characters)
    return false;
  *matched = bytes;
  return true;
}

/* Compare the complete subject, not a removable prefix. The shared scalar
 * matcher reports whether the longest matching prefix consumes all input.
 * It owns the bounded matching work in both character modes. As for '?',
 * malformed UTF-8 or differing answers do not establish a proof. For a
 * pattern containing locale-dependent sets the projected atoms
 * overapproximate matches: only rejection in both character modes establishes
 * non-match. */
static SHELL_NONNULL(1, 2, 3) bool evaluate_sets(
    const conditional_set_pattern_t *sets,
    const shell_conditional_value_t *subject, bool *matched) {
  bool ascii = true;
  if (subject->length) {
    shell_scalar_character_bounds_t bounds;
    if (!shell_scalar_character_bounds(subject->data, subject->length,
                                       &bounds) ||
        !bounds.utf8_valid)
      return false;
    ascii = bounds.prefix == subject->length;
  }
  const char *data = subject->length ? subject->data : "";
  size_t length = subject->length;
  bool bytes, characters;
  if (!shell_scalar_pattern_match(sets->atoms, sets->count, true, true, false,
                                  &data, &length, &bytes))
    return false;
  data = subject->length ? subject->data : "";
  length = subject->length;
  characters = bytes;
  if ((!ascii &&
       !shell_scalar_pattern_match(sets->atoms, sets->count, true, true, true,
                                   &data, &length, &characters)) ||
      shell_source_resource_error() != SHELL_OK)
    return false;
  if (sets->has_locale_set) {
    if (bytes || characters)
      return false;
    *matched = false;
    return true;
  }
  if (bytes != characters)
    return false;
  *matched = bytes;
  return true;
}

/* condition supplies an admitted static wildcard pattern. The enclosing
 * operation releases all temporary storage at its saved mark, including on
 * failure. */
static SHELL_NONNULL(1, 2, 3, 4) bool evaluate_pattern(
    const char *source, const shell_conditional_primary_t *condition,
    const shell_conditional_value_t *left, bool *matched) {
  const char *word = source + condition->operands[1];
  size_t length = condition->operand_lengths[1];
  if (case_extglob_candidate(word, length)) {
    unsigned modes = 0;
    if (case_extglob_match_profile(word, length, NULL, 0, &modes,
                                   CONDITIONAL_EXTGLOB_FEATURES) ==
        SHELL_CASE_MAY_MATCH) {
      shell_conditional_value_t subject = *left;
      if (!subject.known &&
          !project_static_value(source + condition->operands[0],
                                condition->operand_lengths[0], &subject))
        return false;
      shell_case_match_t result = case_extglob_match_profile(
          word, length, subject.data ? subject.data : "", subject.length,
          &modes, CONDITIONAL_EXTGLOB_FEATURES);
      if (result != SHELL_CASE_MATCH && result != SHELL_CASE_NO_MATCH)
        return false;
      *matched = result == SHELL_CASE_MATCH;
      return true;
    }
  }
  pattern_builder_t measure = {0};
  if (!shell_source_visit_quoted_word_policy(word, length, admit_pattern_byte,
                                             &measure, true)) {
    conditional_set_pattern_t sets;
    shell_conditional_value_t subject = *left;
    if (!measure.complete_bracket ||
        !conditional_set_compile(word, length, &sets) ||
        (!subject.known &&
         !project_static_value(source + condition->operands[0],
                               condition->operand_lengths[0], &subject)))
      return false;
    return evaluate_sets(&sets, &subject, matched);
  }
  /* Reserve the measured units before emission. Only the star matcher
   * needs a prefix table, sized from the completed pattern below. */
  pattern_unit_t *units = shell_source_scratch_take_array(
      measure.length, sizeof(pattern_unit_t), _Alignof(pattern_unit_t));
  if (!units)
    return false;
  pattern_builder_t build = {.units = units, .capacity = measure.length};
  if (!shell_source_visit_quoted_word_policy(word, length, pattern_byte, &build,
                                             true) ||
      build.length != measure.length || build.max_run != measure.max_run ||
      (!build.stars && !build.has_question))
    return false;
  shell_conditional_value_t subject = *left;
  if (!subject.known) {
    word = source + condition->operands[0];
    length = condition->operand_lengths[0];
    if (!project_static_value(word, length, &subject))
      return false;
  }
  if (build.has_question)
    return evaluate_questions(units, build.length,
                              build.stars ? build.first_star : build.length,
                              build.stars ? build.last_star : build.length,
                              subject.data, subject.length, matched);
  /* The anchored runs never use KMP scratch. Retain a valid pointer for
   * the common one-star matcher without reserving from the workspace. */
  size_t unused_prefix;
  size_t *prefix = &unused_prefix;
  if (build.max_run) {
    prefix = shell_source_scratch_take_array(build.max_run, sizeof(size_t),
                                             _Alignof(size_t));
    if (!prefix)
      return false;
  }
  *matched =
      match_pattern(units, build.length, build.first_star, build.last_star,
                    subject.data, subject.length, prefix);
  return shell_source_resource_error() == SHELL_OK;
}
