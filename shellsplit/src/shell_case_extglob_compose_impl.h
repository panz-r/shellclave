/* Compile a bounded positive case pattern privately. The parser's public
 * products retain only the selected ordinary graph effects. */
enum { CASE_NFA_STATES = 4 * CASE_EXTGLOB_BYTES + 4 };
enum {
  CASE_NFA_OPTIONAL = 1u << 0,
  CASE_NFA_REPEAT = 1u << 1,
  CASE_NFA_SEQUENCE = 1u << 2,
  CASE_NFA_NEST = 1u << 3,
  CASE_NFA_STAR = 1u << 4,
  CASE_NFA_QUESTION = 1u << 5,
  CASE_NFA_BRACKET = 1u << 6,
  CASE_NFA_COMPLEMENT = 1u << 7,
  CASE_NFA_ALL = (1u << 8) - 1,
};
enum case_nfa_kind {
  CASE_NFA_EPSILON,
  CASE_NFA_LITERAL,
  CASE_NFA_ANY,
  CASE_NFA_SET,
  CASE_NFA_SPLIT,
  CASE_NFA_END
};

typedef struct {
  uint16_t next, alt;
  uint8_t kind, at, width;
} case_nfa_state_t;

typedef struct {
  uint64_t bits[2], high_bytes[2];
  uint8_t wide_begin, wide_count, excluded;
  bool negate, uncertain, symbolic;
} case_nfa_set_t;

typedef struct {
  const case_extglob_word_t *word;
  case_nfa_state_t states[CASE_NFA_STATES];
  case_nfa_set_t sets[CASE_EXTGLOB_BYTES / 2];
  uint8_t wide_positions[CASE_EXTGLOB_BYTES / 2];
  uint8_t wide_count;
  uint16_t count, set_count;
  size_t cursor;
  unsigned features, groups;
  bool utf8, valid, uncertain_set;
} case_nfa_t;

typedef struct {
  uint16_t first, last;
} case_nfa_fragment_t;

static SHELL_NONNULL(1) uint16_t case_nfa_state(case_nfa_t *n) {
  if (n->count >= CASE_NFA_STATES || !shell_source_work_charge(1)) {
    n->valid = false;
    return 0;
  }
  uint16_t state = n->count++;
  n->states[state] = (case_nfa_state_t){.kind = CASE_NFA_END};
  return state;
}

static SHELL_NONNULL(1) void case_nfa_link(case_nfa_t *n, uint16_t from,
                                           uint16_t to) {
  if (n->valid)
    n->states[from] = (case_nfa_state_t){.next = to, .kind = CASE_NFA_EPSILON};
}

static SHELL_NONNULL(1) void case_nfa_split(case_nfa_t *n, uint16_t from,
                                            uint16_t a, uint16_t b) {
  if (n->valid)
    n->states[from] =
        (case_nfa_state_t){.next = a, .alt = b, .kind = CASE_NFA_SPLIT};
}

static SHELL_NONNULL(1) bool case_nfa_active(const case_nfa_t *n, size_t i,
                                             unsigned char ch) {
  return i < n->word->count && !n->word->quoted[i] && n->word->bytes[i] == ch;
}

enum {
  CASE_NFA_EXCLUDED_SPACE = 1u,
  CASE_NFA_EXCLUDED_DIGIT = 2u,
  CASE_NFA_EXCLUDED_LETTER = 4u,
  CASE_NFA_EXCLUDED_ALL = 7u
};

static unsigned case_nfa_exclusion(unsigned char byte) {
  if (byte == ' ')
    return CASE_NFA_EXCLUDED_SPACE;
  if (shell_ascii_digit(byte))
    return CASE_NFA_EXCLUDED_DIGIT;
  return shell_ascii_alnum(byte) ? CASE_NFA_EXCLUDED_LETTER : 0;
}

/* These punctuation members are literal when used as unquoted range
 * endpoints. None can start a bracket subexpression or close the set. */
static bool case_nfa_plain_punctuation_endpoint(unsigned char byte) {
  return shell_ascii_in("!#%+@,^", byte);
}

/* Explicit members, including raw UTF-8. Interior unprotected
 * hyphens are not interpreted as ranges by this compiler. */
static SHELL_NONNULL(1) bool case_nfa_set(case_nfa_t *n) {
  if (n->set_count >= CASE_EXTGLOB_BYTES / 2)
    return false;
  size_t i = n->cursor + 1;
  case_nfa_set_t set = {.wide_begin = n->wide_count,
                        .excluded = CASE_NFA_EXCLUDED_ALL,
                        .negate = case_nfa_active(n, i, '!') ||
                                  case_nfa_active(n, i, '^')};
  i += set.negate;
  size_t start = i;
  for (; i < n->word->count && (i == start || !case_nfa_active(n, i, ']'));
       ++i) {
    if (!shell_source_work_charge(1))
      return false;
    unsigned char c = n->word->bytes[i];
    /* The portable decimal digit class has the same ten ASCII members
     * in either executor character mode. It is not a range endpoint. */
    static const char digit[] = "[:digit:]";
    size_t digits = sizeof(digit) - 1u;
    if (c == '[' && digits <= n->word->count - i &&
        !memcmp(n->word->bytes + i, digit, digits)) {
      if (!shell_source_work_charge(digits))
        return false;
      for (size_t j = 0; j < digits; ++j)
        if (n->word->quoted[i + j])
          return false;
      for (unsigned char digit_byte = '0'; digit_byte <= '9'; ++digit_byte)
        set.bits[digit_byte / 64u] |= UINT64_C(1) << (digit_byte % 64u);
      i += digits - 1u;
      continue;
    }
    /* Store only portable witnesses and exclusions. Membership of
     * other characters remains possible, not guaranteed. */
    if (case_nfa_active(n, i, '[') && case_nfa_active(n, i + 1, ':')) {
      static const struct {
        char spelling[11];
        uint8_t members, excluded;
      } classes[] = {
          {"[:alpha:]", 3u, CASE_NFA_EXCLUDED_SPACE | CASE_NFA_EXCLUDED_DIGIT},
          {"[:alnum:]", 7u, CASE_NFA_EXCLUDED_SPACE},
          {"[:upper:]", 1u, CASE_NFA_EXCLUDED_SPACE | CASE_NFA_EXCLUDED_DIGIT},
          {"[:lower:]", 2u, CASE_NFA_EXCLUDED_SPACE | CASE_NFA_EXCLUDED_DIGIT},
          {"[:blank:]", 8u, CASE_NFA_EXCLUDED_DIGIT | CASE_NFA_EXCLUDED_LETTER},
          {"[:space:]", 24u,
           CASE_NFA_EXCLUDED_DIGIT | CASE_NFA_EXCLUDED_LETTER},
          {"[:xdigit:]", 36u, 0},
          {"[:graph:]", 7u, CASE_NFA_EXCLUDED_SPACE},
          {"[:print:]", 71u, 0},
          {"[:word:]", 135u, CASE_NFA_EXCLUDED_SPACE},
          /* POSIX excludes portable letters, digits and space but does
           * not require particular punctuation in arbitrary locales. */
          {"[:punct:]", 0, CASE_NFA_EXCLUDED_ALL},
          /* Letters and digits are graphical and space is printable.
           * LC_CTYPE cannot assign them to cntrl. Other bytes are unknown. */
          {"[:cntrl:]", 0, CASE_NFA_EXCLUDED_ALL},
      };
      bool recognized = false;
      for (size_t k = 0; k < sizeof classes / sizeof *classes; ++k) {
        size_t bytes = strlen(classes[k].spelling);
        if (bytes > n->word->count - i ||
            memcmp(n->word->bytes + i, classes[k].spelling, bytes))
          continue;
        if (!shell_source_work_charge(bytes - 1))
          return false;
        for (size_t j = 1; j < bytes; ++j)
          if (n->word->quoted[i + j])
            return false;
        for (unsigned char ch = 1; ch <= 'z'; ++ch) {
          unsigned witness = 0;
          if (ch >= 'A' && ch <= 'Z')
            witness |= 1u;
          if (ch >= 'a' && ch <= 'z')
            witness |= 2u;
          if (ch >= '0' && ch <= '9')
            witness |= 4u;
          if (ch == ' ' || ch == '\t')
            witness |= 8u;
          if (ch >= '\n' && ch <= '\r')
            witness |= 16u;
          if ((ch >= 'A' && ch <= 'F') || (ch >= 'a' && ch <= 'f'))
            witness |= 32u;
          /* The portable digits and letters are printable and graphical;
           * the portable space is printable but not graphical. */
          if (ch == ' ')
            witness |= 64u;
          if (ch == '_')
            witness |= 128u;
          if (witness & classes[k].members)
            set.bits[ch / 64u] |= UINT64_C(1) << (ch % 64u);
        }
        /* A union excludes a portable byte only if every unknown term
         * excludes it. Explicit members are checked independently. */
        set.excluded &= classes[k].excluded;
        set.uncertain = n->uncertain_set = true;
        i += bytes - 1u;
        recognized = true;
        break;
      }
      if (recognized)
        continue;
    }
    if (case_nfa_active(n, i, '[') && case_nfa_active(n, i + 1, '.')) {
      set.symbolic = true;
      unsigned char member;
      size_t after = conditional_symbol_span_end(
          n->word->bytes, n->word->quoted, n->word->count, i, '.', &member);
      if (!after) {
        size_t scalar = i + 2u;
        if (scalar >= n->word->count || n->word->quoted[scalar] ||
            n->word->bytes[scalar] < 128u)
          return false;
        size_t width = shell_scalar_utf8_width(
            (const char *)n->word->bytes + scalar, n->word->count - scalar);
        size_t tail = scalar + width;
        if (!width || !case_nfa_active(n, tail, '.') ||
            !case_nfa_active(n, tail + 1u, ']') ||
            !shell_source_work_charge(width + 3u))
          return false;
        for (size_t j = 1; j < width; ++j)
          if (n->word->quoted[scalar + j])
            return false;
        size_t stop = tail + 2u;
        bool range = false, raw_rhs = false;
        if (case_nfa_active(n, stop, '-') &&
            !case_nfa_active(n, stop + 1u, ']')) {
          bool named_rhs = case_nfa_active(n, stop + 1u, '[') &&
                           case_nfa_active(n, stop + 2u, '.');
          size_t rhs = stop + (named_rhs ? 3u : 1u);
          if (rhs >= n->word->count || width > n->word->count - rhs ||
              memcmp(n->word->bytes + scalar, n->word->bytes + rhs, width) ||
              (named_rhs && (!case_nfa_active(n, rhs + width, '.') ||
                             !case_nfa_active(n, rhs + width + 1u, ']'))) ||
              !shell_source_work_charge(width + 4u))
            return false;
          for (size_t j = 0; j < width; ++j)
            if (n->word->quoted[rhs + j])
              return false;
          stop = rhs + width + (named_rhs ? 2u : 0u);
          range = true;
          raw_rhs = !named_rhs;
        }
        if (n->utf8) {
          if (n->wide_count >= sizeof n->wide_positions)
            return false;
          n->wide_positions[n->wide_count++] = (uint8_t)scalar;
          ++set.wide_count;
          if (range) {
            set.excluded = 0;
            set.uncertain = n->uncertain_set = true;
          }
        } else if (raw_rhs) {
          /* A raw byte-mode endpoint can leave other bytes in the set. */
          set.excluded = 0;
          set.uncertain = n->uncertain_set = true;
        }
        /* Two identical named endpoints use the byte-mode invalid sentinel. */
        i = stop - 1u;
        continue;
      }
      if (case_nfa_active(n, after, '-') &&
          !case_nfa_active(n, after + 1u, ']')) {
        size_t rhs = after + 1u;
        unsigned char endpoint;
        size_t end = 0;
        if (case_nfa_active(n, rhs, '[') && case_nfa_active(n, rhs + 1u, '.')) {
          end =
              conditional_symbol_span_end(n->word->bytes, n->word->quoted,
                                          n->word->count, rhs, '.', &endpoint);
        } else if (rhs < n->word->count &&
                   (shell_ascii_alnum(n->word->bytes[rhs]) ||
                    shell_ascii_in("_.:/", n->word->bytes[rhs]) ||
                    ((n->word->quoted[rhs] ||
                      case_nfa_plain_punctuation_endpoint(
                          n->word->bytes[rhs])) &&
                     n->word->bytes[rhs] == member))) {
          endpoint = n->word->bytes[rhs];
          end = rhs + 1u;
        }
        if (!end || !shell_source_work_charge(end - i - 1u))
          return false;
        if (!n->utf8) {
          /* Portable named endpoints follow byte order under C/POSIX. */
          for (unsigned ch = member; ch <= endpoint; ++ch) {
            if (!shell_source_work_charge(1))
              return false;
            set.bits[ch / 64u] |= UINT64_C(1) << (ch % 64u);
          }
        } else {
          if (endpoint == member)
            set.bits[member / 64u] |= UINT64_C(1) << (member % 64u);
          set.excluded = 0;
          set.uncertain = n->uncertain_set = true;
        }
        i = end - 1u;
        continue;
      }
      if (!shell_source_work_charge(after - i - 1u))
        return false;
      set.bits[member / 64u] |= UINT64_C(1) << (member % 64u);
      i = after - 1;
      continue;
    }
    if ((shell_ascii_alnum(c) || shell_ascii_in("_.:/", c) ||
         (n->word->quoted[i] && c < 128) ||
         case_nfa_plain_punctuation_endpoint(c)) &&
        case_nfa_active(n, i + 1u, '-') && case_nfa_active(n, i + 2u, '[') &&
        case_nfa_active(n, i + 3u, '.')) {
      unsigned char endpoint;
      size_t end =
          conditional_symbol_span_end(n->word->bytes, n->word->quoted,
                                      n->word->count, i + 2u, '.', &endpoint);
      if (!end ||
          (!(shell_ascii_alnum(c) || shell_ascii_in("_.:/", c)) &&
           endpoint != c) ||
          !shell_source_work_charge(end - i - 1u))
        return false;
      if (!n->utf8) {
        for (unsigned ch = c; ch <= endpoint; ++ch) {
          if (!shell_source_work_charge(1))
            return false;
          set.bits[ch / 64u] |= UINT64_C(1) << (ch % 64u);
        }
      } else {
        if (endpoint == c)
          set.bits[c / 64u] |= UINT64_C(1) << (c % 64u);
        set.excluded = 0;
        set.uncertain = n->uncertain_set = true;
      }
      i = end - 1u;
      continue;
    }
    /* Quote removal leaves protected bytes literal. Equal endpoints
     * remain a singleton when only one punctuation endpoint was quoted:
     * neither endpoint acquires bracket syntax or locale-width rules. */
    if (c < 128 && case_nfa_active(n, i + 1u, '-') && i + 2u < n->word->count &&
        c == n->word->bytes[i + 2u] &&
        ((n->word->quoted[i] && n->word->quoted[i + 2u]) ||
         case_nfa_plain_punctuation_endpoint(c))) {
      if (!shell_source_work_charge(2))
        return false;
      set.bits[c / 64u] |= UINT64_C(1) << (c % 64u);
      i += 2;
      continue;
    }
    /* Treat a complete ASCII alphanumeric range as a possible match,
     * not as a byte interval. The executor controls collation and range
     * ordering. Interior and chained hyphens still cannot be literals. */
    if (case_nfa_active(n, i + 1, '-') && i + 2 < n->word->count &&
        (shell_ascii_alnum(c) || shell_ascii_in("_.:/", c) ||
         (n->word->quoted[i] && shell_ascii_in("_.+/:@?*", c))) &&
        (shell_ascii_alnum(n->word->bytes[i + 2]) ||
         shell_ascii_in("_.:/", n->word->bytes[i + 2]) ||
         (n->word->quoted[i + 2] &&
          shell_ascii_in("_.+/:@?*", n->word->bytes[i + 2])))) {
      if (!shell_source_work_charge(2))
        return false;
      /* Bash's raw rangecmp breaks collation ties by code point.
       * Equal endpoints therefore define an exact singleton. */
      unsigned char last = n->word->bytes[i + 2u];
      if (c == last || !n->utf8) {
        /* LC_ALL=C/POSIX makes ASCII endpoint order byte order.
         * A reversed interval contributes no members. */
        for (unsigned ch = c; ch <= last; ++ch) {
          if (!shell_source_work_charge(1))
            return false;
          set.bits[ch / 64u] |= UINT64_C(1) << (ch % 64u);
        }
      } else {
        set.excluded = 0;
        set.uncertain = n->uncertain_set = true;
      }
      i += 2;
      continue;
    }
    if (case_nfa_active(n, i, '[') && case_nfa_active(n, i + 1, '=')) {
      set.symbolic = true;
      unsigned char representative;
      size_t after =
          conditional_symbol_span_end(n->word->bytes, n->word->quoted,
                                      n->word->count, i, '=', &representative);
      if (!after) {
        size_t scalar = i + 2u;
        if (scalar >= n->word->count || n->word->quoted[scalar] ||
            n->word->bytes[scalar] < 128u)
          return false;
        size_t width = shell_scalar_utf8_width(
            (const char *)n->word->bytes + scalar, n->word->count - scalar);
        size_t tail = scalar + width;
        if (!width || !case_nfa_active(n, tail, '=') ||
            !case_nfa_active(n, tail + 1u, ']') ||
            (case_nfa_active(n, tail + 2u, '-') &&
             !case_nfa_active(n, tail + 3u, ']')) ||
            !shell_source_work_charge(width + 3u))
          return false;
        for (size_t j = 1; j < width; ++j)
          if (n->word->quoted[scalar + j])
            return false;
        if (n->utf8) {
          if (n->wide_count >= sizeof n->wide_positions)
            return false;
          n->wide_positions[n->wide_count++] = (uint8_t)scalar;
          ++set.wide_count;
        }
        /* Only the wide matcher resolves this complete scalar. Preserve
         * a possible transition in byte mode, with no membership witness. */
        set.excluded = 0;
        set.uncertain = n->uncertain_set = true;
        i = tail + 1u;
        continue;
      }
      if ((case_nfa_active(n, after, '-') &&
           !case_nfa_active(n, after + 1, ']')) ||
          !shell_source_work_charge(after - i - 1))
        return false;
      /* Bash compares an identical representative equal before querying
       * executor collation. Other members remain unknown. */
      set.bits[representative / 64u] |= UINT64_C(1) << (representative % 64u);
      set.excluded = 0;
      set.uncertain = n->uncertain_set = true;
      i = after - 1u;
      continue;
    }
    if (c >= 128) {
      size_t width = shell_scalar_utf8_width((const char *)n->word->bytes + i,
                                             n->word->count - i);
      size_t middle = i + width;
      if (width > 1u && !n->word->quoted[i] &&
          case_nfa_active(n, middle, '-') &&
          case_nfa_active(n, middle + 1u, '[') &&
          case_nfa_active(n, middle + 2u, '.')) {
        size_t rhs = middle + 3u;
        if (width > n->word->count - rhs ||
            memcmp(n->word->bytes + i, n->word->bytes + rhs, width) ||
            !case_nfa_active(n, rhs + width, '.') ||
            !case_nfa_active(n, rhs + width + 1u, ']') ||
            !shell_source_work_charge(2u * width + 4u))
          return false;
        for (size_t j = 0; j < width; ++j)
          if (n->word->quoted[i + j] || n->word->quoted[rhs + j])
            return false;
        if (n->utf8) {
          if (n->wide_count >= sizeof n->wide_positions)
            return false;
          n->wide_positions[n->wide_count++] = (uint8_t)i;
          ++set.wide_count;
        }
        set.excluded = 0;
        set.uncertain = n->uncertain_set = true;
        i = rhs + width + 1u;
        continue;
      }
      if (width > 1u && case_nfa_active(n, middle, '-') &&
          width <= n->word->count - middle - 1u &&
          !memcmp(n->word->bytes + i, n->word->bytes + middle + 1u, width)) {
        for (size_t j = 0; j < width; ++j)
          if (n->word->quoted[i + j] != n->word->quoted[i] ||
              n->word->quoted[middle + 1u + j] != n->word->quoted[middle + 1u])
            return false;
        if (!shell_source_work_charge(2u * width))
          return false;
        if (n->utf8) {
          if (n->wide_count >= sizeof n->wide_positions)
            return false;
          /* Raw identical wide endpoints use the same total-order tie
           * break as ASCII; this is one exact character in UTF-8. */
          n->wide_positions[n->wide_count++] = (uint8_t)i;
          ++set.wide_count;
        } else {
          set.excluded = 0;
          set.uncertain = n->uncertain_set = true;
        }
        i = middle + width;
        continue;
      }
      if (width <= 1 || n->wide_count >= sizeof n->wide_positions ||
          !shell_source_work_charge(width - 1))
        return false;
      for (size_t j = 0; j < width; ++j) {
        if (n->word->quoted[i + j] != n->word->quoted[i])
          return false;
        unsigned char high = n->word->bytes[i + j] - 128u;
        set.high_bytes[high / 64u] |= UINT64_C(1) << (high % 64u);
      }
      n->wide_positions[n->wide_count++] = (uint8_t)i;
      ++set.wide_count;
      i += width - 1;
      continue;
    }
    bool interior_hyphen =
        c == '-' && i != start && !case_nfa_active(n, i + 1, ']');
    bool nested = c == '[' && (case_nfa_active(n, i + 1, ':') ||
                               case_nfa_active(n, i + 1, '.') ||
                               case_nfa_active(n, i + 1, '='));
    /* Collection has already rejected NUL. Protected ASCII control
     * bytes are literal members in both matcher modes. */
    if (!n->word->quoted[i] &&
        (c < 32 || c >= 127 || nested || interior_hyphen))
      return false;
    set.bits[c / 64u] |= UINT64_C(1) << (c % 64u);
  }
  if (i == start || i >= n->word->count)
    return false;
  n->sets[n->set_count++] = set;
  n->cursor = i + 1;
  return true;
}

static bool case_nfa_positive_operator(unsigned char op) {
  return op == '@' || op == '?' || op == '*' || op == '+';
}

static SHELL_NONNULL(1) case_nfa_fragment_t
    case_nfa_sequence(case_nfa_t *n, unsigned depth);

static SHELL_NONNULL(1) case_nfa_fragment_t
    case_nfa_group(case_nfa_t *n, unsigned depth, unsigned char op) {
  case_nfa_fragment_t body = case_nfa_sequence(n, depth);
  while (n->valid && case_nfa_active(n, n->cursor, '|')) {
    n->cursor++;
    case_nfa_fragment_t arm = case_nfa_sequence(n, depth);
    uint16_t first = case_nfa_state(n), last = case_nfa_state(n);
    case_nfa_split(n, first, body.first, arm.first);
    case_nfa_link(n, body.last, last);
    case_nfa_link(n, arm.last, last);
    body = (case_nfa_fragment_t){first, last};
  }
  if (!n->valid || !case_nfa_active(n, n->cursor, ')')) {
    n->valid = false;
    return body;
  }
  n->cursor++;
  if (op == '@')
    return body;
  uint16_t first = case_nfa_state(n), last = case_nfa_state(n);
  if (op == '+' || op == '*')
    case_nfa_split(n, body.last, body.first, last);
  else
    case_nfa_link(n, body.last, last);
  if (op == '+')
    case_nfa_link(n, first, body.first);
  else
    case_nfa_split(n, first, body.first, last);
  return (case_nfa_fragment_t){first, last};
}

static SHELL_NONNULL(1) case_nfa_fragment_t
    case_nfa_sequence(case_nfa_t *n, unsigned depth) {
  uint16_t start = case_nfa_state(n), last = start;
  while (n->valid && n->cursor < n->word->count) {
    size_t i = n->cursor;
    unsigned char byte = n->word->bytes[i];
    if (depth && (case_nfa_active(n, i, ')') || case_nfa_active(n, i, '|')))
      break;
    if (!n->word->quoted[i] && case_nfa_positive_operator(byte) &&
        case_nfa_active(n, i + 1, '(')) {
      if (depth >= 4u || (depth && !(n->features & CASE_NFA_NEST)) ||
          (!depth && n->groups && !(n->features & CASE_NFA_SEQUENCE)) ||
          (byte == '?' && !(n->features & CASE_NFA_OPTIONAL)) ||
          ((byte == '+' || byte == '*') && !(n->features & CASE_NFA_REPEAT))) {
        n->valid = false;
        break;
      }
      ++n->groups;
      n->cursor += 2;
      case_nfa_fragment_t group = case_nfa_group(n, depth + 1, byte);
      case_nfa_link(n, last, group.first);
      last = group.last;
      continue;
    }
    if (case_nfa_active(n, i, '*')) {
      if (!(n->features & CASE_NFA_STAR)) {
        n->valid = false;
        break;
      }
      uint16_t consume = case_nfa_state(n), end = case_nfa_state(n);
      case_nfa_split(n, last, consume, end);
      if (!n->valid)
        break;
      n->states[consume] =
          (case_nfa_state_t){.next = last, .kind = CASE_NFA_ANY};
      n->cursor++;
      last = end;
      continue;
    }
    if (case_nfa_active(n, i, '?')) {
      if (!(n->features & CASE_NFA_QUESTION)) {
        n->valid = false;
        break;
      }
      uint16_t end = case_nfa_state(n);
      if (!n->valid)
        break;
      n->states[last] = (case_nfa_state_t){.next = end, .kind = CASE_NFA_ANY};
      n->cursor++;
      last = end;
      continue;
    }
    if (case_nfa_active(n, i, '[')) {
      if (!(n->features & CASE_NFA_BRACKET)) {
        n->valid = false;
        break;
      }
      if (!case_nfa_set(n)) {
        n->valid = false;
        break;
      }
      uint16_t end = case_nfa_state(n);
      if (!n->valid)
        break;
      n->states[last] = (case_nfa_state_t){
          .next = end, .kind = CASE_NFA_SET, .at = (uint8_t)(n->set_count - 1)};
      last = end;
      continue;
    }
    size_t width = 1;
    if (byte >= 128) {
      if (n->utf8)
        width = shell_scalar_utf8_width((const char *)n->word->bytes + i,
                                        n->word->count - i);
      /* A complete protected code point is literal in either mode.
       * Do not splice a protected byte into an unprotected wide unit. */
      for (size_t j = 0; j < width; ++j)
        if (n->word->quoted[i + j] != n->word->quoted[i])
          width = 0;
    } else if (!case_extglob_literal(n->word, i))
      width = 0;
    if (!width || !shell_source_work_charge(width)) {
      n->valid = false;
      break;
    }
    uint16_t end = case_nfa_state(n);
    if (!n->valid)
      break;
    n->states[last] = (case_nfa_state_t){.kind = CASE_NFA_LITERAL,
                                         .next = end,
                                         .at = (uint8_t)i,
                                         .width = (uint8_t)width};
    n->cursor += width;
    last = end;
  }
  return (case_nfa_fragment_t){start, last};
}

typedef struct {
  uint16_t queue[CASE_NFA_STATES], count;
  bool seen[CASE_NFA_STATES];
} case_nfa_frontier_t;

static SHELL_NONNULL(1) void case_nfa_add(case_nfa_frontier_t *f, uint16_t id) {
  if (f->seen[id])
    return;
  f->seen[id] = true;
  f->queue[f->count++] = id;
}

/* Match one already decoded character against a compiled set. Unknown
 * membership is independent of whether the set itself is negated. */
static SHELL_NONNULL(1, 2, 3) shell_case_match_t
    case_nfa_set_atom(const case_nfa_t *n, const case_nfa_set_t *set,
                      const char *subject, size_t width) {
  unsigned char c = (unsigned char)subject[0];
  bool member = false;
  if (c < 128)
    member = (set->bits[c / 64u] & (UINT64_C(1) << (c % 64u))) != 0;
  else if (!n->utf8) {
    unsigned high = c - 128u;
    member = (set->high_bytes[high / 64u] & (UINT64_C(1) << (high % 64u))) != 0;
  } else {
    for (unsigned j = 0; j < set->wide_count; ++j) {
      if (!shell_source_work_charge(1))
        return SHELL_CASE_MATCH_LIMIT;
      size_t at = n->wide_positions[set->wide_begin + j];
      const char *literal = (const char *)n->word->bytes + at;
      if (width == shell_scalar_utf8_width(literal, n->word->count - at) &&
          !memcmp(subject, literal, width)) {
        member = true;
        break;
      }
    }
  }
  /* Exact members win even when the set also contains a class.
   * For a non-witness, bound the whole transition after negation. */
  bool unknown = set->uncertain && !(set->excluded & case_nfa_exclusion(c));
  if (!member && unknown)
    return SHELL_CASE_MAY_MATCH;
  return member != set->negate ? SHELL_CASE_MATCH : SHELL_CASE_NO_MATCH;
}

static SHELL_NONNULL(1, 3) shell_case_match_t
    case_nfa_execute(const case_nfa_t *n, case_nfa_fragment_t program,
                     const char *subject, size_t length, bool allow_uncertain) {
  case_nfa_frontier_t frames[2] = {0};
  case_nfa_frontier_t *current = &frames[0], *next = &frames[1];
  case_nfa_add(current, program.first);
  for (size_t pos = 0;;) {
    size_t width = pos == length ? 0
                   : n->utf8
                       ? shell_scalar_utf8_width(subject + pos, length - pos)
                       : 1;
    for (uint16_t i = 0; i < current->count; ++i) {
      if (!shell_source_work_charge(1))
        return SHELL_CASE_MATCH_LIMIT;
      const case_nfa_state_t *state = &n->states[current->queue[i]];
      switch (state->kind) {
      case CASE_NFA_EPSILON:
        case_nfa_add(current, state->next);
        break;
      case CASE_NFA_SPLIT:
        case_nfa_add(current, state->next);
        case_nfa_add(current, state->alt);
        break;
      case CASE_NFA_ANY:
        if (width)
          case_nfa_add(next, state->next);
        break;
      case CASE_NFA_SET:
        if (width) {
          shell_case_match_t match =
              case_nfa_set_atom(n, &n->sets[state->at], subject + pos, width);
          if (match == SHELL_CASE_MATCH_LIMIT)
            return match;
          bool accept = match == SHELL_CASE_MATCH ||
                        (match == SHELL_CASE_MAY_MATCH && allow_uncertain);
          if (accept)
            case_nfa_add(next, state->next);
        }
        break;
      case CASE_NFA_LITERAL:
        if (width == state->width &&
            !memcmp(subject + pos, n->word->bytes + state->at, width))
          case_nfa_add(next, state->next);
        break;
      default:
        break;
      }
    }
    if (pos == length)
      return current->seen[program.last] ? SHELL_CASE_MATCH
                                         : SHELL_CASE_NO_MATCH;
    if (!next->count)
      return SHELL_CASE_NO_MATCH;
    for (uint16_t i = 0; i < current->count; ++i)
      current->seen[current->queue[i]] = false;
    current->count = 0;
    case_nfa_frontier_t *old = current;
    current = next;
    next = old;
    pos += width;
  }
}

/* Literal and single-character atoms force a unique span in each mode.
 * Compile affixes privately even when the subject is not known. */
typedef struct {
  uint8_t at, width, set;
  bool any;
} case_nfa_affix_atom_t;

typedef struct {
  case_nfa_affix_atom_t atoms[CASE_EXTGLOB_BYTES];
  size_t count;
} case_nfa_affix_t;

static SHELL_NONNULL(1,
                     4) bool case_nfa_affix_compile(case_nfa_t *n, size_t begin,
                                                    size_t end,
                                                    case_nfa_affix_t *affix) {
  size_t saved = n->cursor;
  affix->count = 0;
  for (size_t i = begin; i < end;) {
    unsigned char c = n->word->bytes[i];
    case_nfa_affix_atom_t atom = {
        .at = (uint8_t)i, .width = 1u, .set = UINT8_MAX};
    if (!shell_source_work_charge(1))
      return false;
    if (case_nfa_active(n, i, '?')) {
      if (!(n->features & CASE_NFA_QUESTION))
        return false;
      atom.any = true;
    } else if (case_nfa_active(n, i, '[')) {
      if (!(n->features & CASE_NFA_BRACKET))
        return false;
      n->cursor = i;
      if (!case_nfa_set(n) || n->cursor > end)
        return false;
      const case_nfa_set_t *set = &n->sets[n->set_count - 1u];
      /* A set consumes one character even when its membership depends on
       * the locale. The affix matcher accepts only definite outcomes. */
      if (set->wide_count && (set->symbolic || set->uncertain))
        return false;
      atom.set = (uint8_t)(n->set_count - 1u);
    } else if (c >= 128) {
      size_t width =
          shell_scalar_utf8_width((const char *)n->word->bytes + i, end - i);
      if (!width || !shell_source_work_charge(width - 1u))
        return false;
      for (size_t j = 1; j < width; ++j)
        if (n->word->quoted[i + j] != n->word->quoted[i])
          return false;
      /* In byte mode group the bytes of a complete literal scalar.
       * Its width is still exact and it consumes the same bytes. */
      atom.width = (uint8_t)width;
    } else if (!case_extglob_literal(n->word, i))
      return false;
    affix->atoms[affix->count++] = atom;
    i = atom.set == UINT8_MAX ? i + atom.width : n->cursor;
  }
  n->cursor = saved;
  return true;
}

static SHELL_NONNULL(1, 2, 3, 5) shell_case_match_t
    case_nfa_match_prefix(const case_nfa_t *n, const case_nfa_affix_t *affix,
                          const char *subject, size_t length,
                          size_t *consumed) {
  size_t pos = 0;
  bool uncertain = false;
  for (size_t i = 0; i < affix->count; ++i) {
    if (pos == length)
      return SHELL_CASE_NO_MATCH;
    const case_nfa_affix_atom_t *atom = &affix->atoms[i];
    size_t width = n->utf8
                       ? shell_scalar_utf8_width(subject + pos, length - pos)
                       : atom->width;
    if (width > length - pos)
      return SHELL_CASE_NO_MATCH;
    if (!shell_source_work_charge(width))
      return SHELL_CASE_MATCH_LIMIT;
    if (atom->set != UINT8_MAX) {
      const case_nfa_set_t *set = &n->sets[atom->set];
      /* Leave non-ASCII membership unresolved when the fixed-width
       * bracket proof is ASCII-only. Another atom or the complement body
       * can still reject the whole pattern in each character mode. */
      shell_case_match_t matched =
          (set->negate || set->wide_count) && (unsigned char)subject[pos] >= 128
              ? SHELL_CASE_MAY_MATCH
              : case_nfa_set_atom(n, set, subject + pos, width);
      if (matched == SHELL_CASE_MATCH_LIMIT || matched == SHELL_CASE_NO_MATCH)
        return matched;
      uncertain |= matched == SHELL_CASE_MAY_MATCH;
    } else if (!atom->any &&
               (width != atom->width ||
                memcmp(n->word->bytes + atom->at, subject + pos, width)))
      return SHELL_CASE_NO_MATCH;
    pos += width;
  }
  *consumed = pos;
  return uncertain ? SHELL_CASE_MAY_MATCH : SHELL_CASE_MATCH;
}

static SHELL_NONNULL(1) size_t
    case_nfa_previous(const char *text, size_t end, bool utf8) {
  size_t start = end - 1;
  if (utf8)
    while (start && ((unsigned char)text[start] & 0xc0u) == 0x80u)
      --start;
  return start;
}

/* Walk the fixed-width suffix backwards to locate its start, then
 * test it forward using the same membership rules as the prefix. */
static SHELL_NONNULL(1, 2, 3, 5) shell_case_match_t
    case_nfa_match_suffix(const case_nfa_t *n, const case_nfa_affix_t *affix,
                          const char *subject, size_t subject_length,
                          size_t *remaining) {
  size_t pos = subject_length;
  for (size_t i = affix->count; i;) {
    const case_nfa_affix_atom_t *atom = &affix->atoms[--i];
    if (pos < atom->width)
      return SHELL_CASE_NO_MATCH;
    size_t before =
        n->utf8 ? case_nfa_previous(subject, pos, true) : pos - atom->width;
    if (!shell_source_work_charge(pos - before))
      return SHELL_CASE_MATCH_LIMIT;
    pos = before;
  }
  size_t consumed;
  shell_case_match_t match = case_nfa_match_prefix(
      n, affix, subject + pos, subject_length - pos, &consumed);
  if (match == SHELL_CASE_MATCH || match == SHELL_CASE_MAY_MATCH)
    *remaining = pos;
  return match;
}

/* Exact lower and upper NFA runs leave uncertain membership unresolved
 * when they disagree. Complement reverses only the two exact answers. */
static SHELL_NONNULL(1, 3) shell_case_match_t
    case_nfa_complement_body(const case_nfa_t *n, case_nfa_fragment_t program,
                             const char *subject, size_t length) {
  shell_case_match_t lower =
      case_nfa_execute(n, program, subject, length, false);
  if (lower == SHELL_CASE_MATCH_LIMIT)
    return lower;
  if (lower == SHELL_CASE_MATCH)
    return SHELL_CASE_NO_MATCH;
  if (n->uncertain_set) {
    shell_case_match_t upper =
        case_nfa_execute(n, program, subject, length, true);
    if (upper == SHELL_CASE_MATCH_LIMIT)
      return upper;
    if (upper == SHELL_CASE_MATCH)
      return SHELL_CASE_MAY_MATCH;
  }
  return SHELL_CASE_MATCH;
}

/* A star immediately before the complement can consume any prefix of
 * the isolated span. Try each suffix at a character boundary. */
static SHELL_NONNULL(1, 3) shell_case_match_t
    case_nfa_complement_prefix_star(const case_nfa_t *n,
                                    case_nfa_fragment_t program,
                                    const char *subject, size_t length) {
  bool uncertain = false;
  size_t from = 0;
  for (;;) {
    shell_case_match_t match =
        case_nfa_complement_body(n, program, subject + from, length - from);
    if (match == SHELL_CASE_MATCH || match == SHELL_CASE_MATCH_LIMIT)
      return match;
    uncertain |= match == SHELL_CASE_MAY_MATCH;
    if (from == length)
      return uncertain ? SHELL_CASE_MAY_MATCH : SHELL_CASE_NO_MATCH;
    from +=
        n->utf8 ? shell_scalar_utf8_width(subject + from, length - from) : 1u;
  }
}

/* A following star consumes the remaining tail rather than the prefix. */
static SHELL_NONNULL(1, 3) shell_case_match_t
    case_nfa_complement_suffix_star(const case_nfa_t *n,
                                    case_nfa_fragment_t program,
                                    const char *subject, size_t length) {
  bool uncertain = false;
  for (size_t end = length;; end = case_nfa_previous(subject, end, n->utf8)) {
    shell_case_match_t match =
        case_nfa_complement_body(n, program, subject, end);
    if (match == SHELL_CASE_MATCH || match == SHELL_CASE_MATCH_LIMIT)
      return match;
    uncertain |= match == SHELL_CASE_MAY_MATCH;
    if (!end)
      return uncertain ? SHELL_CASE_MAY_MATCH : SHELL_CASE_NO_MATCH;
  }
}

/* With a star on each side, a nonempty middle window may be the only
 * witness. Both endpoints advance at byte or UTF-8 character boundaries;
 * each NFA run consumes the ordinary parser work budget. */
static SHELL_NONNULL(1, 3) shell_case_match_t
    case_nfa_complement_both_stars(const case_nfa_t *n,
                                   case_nfa_fragment_t program,
                                   const char *subject, size_t length) {
  shell_case_match_t empty = case_nfa_complement_body(n, program, subject, 0);
  if (empty != SHELL_CASE_NO_MATCH || !length)
    return empty;
  bool uncertain = false;
  size_t from = 0;
  while (from < length) {
    size_t first_width =
        n->utf8 ? shell_scalar_utf8_width(subject + from, length - from) : 1u;
    size_t end = from;
    do {
      end +=
          n->utf8 ? shell_scalar_utf8_width(subject + end, length - end) : 1u;
      shell_case_match_t match =
          case_nfa_complement_body(n, program, subject + from, end - from);
      if (match == SHELL_CASE_MATCH || match == SHELL_CASE_MATCH_LIMIT)
        return match;
      uncertain |= match == SHELL_CASE_MAY_MATCH;
    } while (end < length);
    from += first_width;
  }
  return uncertain ? SHELL_CASE_MAY_MATCH : SHELL_CASE_NO_MATCH;
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static SHELL_NONNULL(1, 5) shell_case_match_t
    case_extglob_match_profile(const char *text, size_t length,
                               const char *subject, size_t subject_length,
                               unsigned *modes, unsigned features) {
  case_extglob_word_t word = {0};
  if (!shell_scalar_valid_literal_utf8(text, length) ||
      !shell_source_visit_quoted_word_policy(text, length, case_extglob_collect,
                                             &word, true) ||
      (subject && !shell_scalar_valid_literal_utf8(subject, subject_length)))
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  /* If the first group is a complement, fixed-width outer atoms force
   * a unique span in each mode except for a directly adjacent star. */
  size_t negative_open = 0;
  bool negate = false;
  for (size_t i = 0; i < word.count; ++i) {
    if (!shell_source_work_charge(1))
      return SHELL_CASE_MATCH_LIMIT;
    if (word.quoted[i] || word.bytes[i] != '(')
      continue;
    negate = i && !word.quoted[i - 1] && word.bytes[i - 1] == '!';
    if (negate)
      negative_open = i;
    break;
  }
  size_t prefix = negate ? negative_open - 1 : 0;
  if (negate && !(features & CASE_NFA_COMPLEMENT))
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  bool prefix_star = (features & CASE_NFA_STAR) && prefix &&
                     !word.quoted[prefix - 1u] &&
                     word.bytes[prefix - 1u] == '*';
  prefix -= prefix_star;
  case_nfa_t machine;
  unsigned evidence = 0;
  for (unsigned mode = 0; mode < (subject ? 2u : 1u); ++mode) {
    machine.word = &word;
    machine.count = machine.set_count = 0;
    machine.wide_count = 0;
    machine.cursor = 0;
    machine.utf8 = !subject || mode == 1;
    machine.valid = true;
    machine.uncertain_set = false;
    machine.groups = 0;
    machine.features = features;
    case_nfa_fragment_t program;
    if (negate) {
      machine.groups = 1;
      machine.cursor = negative_open + 1;
      program = case_nfa_group(&machine, 1, '@');
    } else
      program = case_nfa_sequence(&machine, 0);
    if (!machine.valid || !machine.groups)
      return SHELL_CASE_UNSUPPORTED_PATTERN;
    bool suffix_star = negate && (features & CASE_NFA_STAR) &&
                       case_nfa_active(&machine, machine.cursor, '*');
    size_t suffix = machine.cursor + suffix_star;
    case_nfa_affix_t prefix_atoms, suffix_atoms = {.count = 0};
    if (!case_nfa_affix_compile(&machine, 0, prefix, &prefix_atoms) ||
        (suffix != word.count &&
         (!negate || !case_nfa_affix_compile(&machine, suffix, word.count,
                                             &suffix_atoms))))
      return SHELL_CASE_UNSUPPORTED_PATTERN;
    if (!subject)
      return SHELL_CASE_MAY_MATCH;
    size_t lo, hi;
    shell_case_match_t affix = case_nfa_match_prefix(
        &machine, &prefix_atoms, subject, subject_length, &lo);
    if (affix == SHELL_CASE_MATCH_LIMIT)
      return affix;
    if (affix == SHELL_CASE_NO_MATCH)
      continue;
    if (affix != SHELL_CASE_MATCH && affix != SHELL_CASE_MAY_MATCH)
      return SHELL_CASE_UNSUPPORTED_PATTERN;
    bool uncertain_affix = affix == SHELL_CASE_MAY_MATCH;
    affix = case_nfa_match_suffix(&machine, &suffix_atoms, subject + lo,
                                  subject_length - lo, &hi);
    if (affix == SHELL_CASE_MATCH_LIMIT)
      return affix;
    if (affix == SHELL_CASE_NO_MATCH)
      continue;
    if (affix != SHELL_CASE_MATCH && affix != SHELL_CASE_MAY_MATCH)
      return SHELL_CASE_UNSUPPORTED_PATTERN;
    uncertain_affix |= affix == SHELL_CASE_MAY_MATCH;
    if (prefix_star || suffix_star) {
      shell_case_match_t match;
      if (prefix_star && suffix_star)
        match =
            case_nfa_complement_both_stars(&machine, program, subject + lo, hi);
      else if (prefix_star)
        match = case_nfa_complement_prefix_star(&machine, program, subject + lo,
                                                hi);
      else
        match = case_nfa_complement_suffix_star(&machine, program, subject + lo,
                                                hi);
      if (match == SHELL_CASE_MATCH_LIMIT)
        return match;
      if (match == SHELL_CASE_NO_MATCH)
        continue;
      if (match == SHELL_CASE_MAY_MATCH || uncertain_affix)
        return SHELL_CASE_UNSUPPORTED_PATTERN;
      evidence |= mode ? CASE_MATCH_UTF8_MODE : CASE_MATCH_BYTE_MODE;
      continue;
    }
    /* Definite transitions underapproximate the language. A second pass
     * only after a failed proof overapproximates it. If they disagree, no
     * exact mode result may enter the caller's evidence mask. */
    shell_case_match_t matched =
        case_nfa_execute(&machine, program, subject + lo, hi, false);
    if (matched == SHELL_CASE_MATCH_LIMIT)
      return matched;
    if (matched == SHELL_CASE_NO_MATCH && machine.uncertain_set) {
      shell_case_match_t upper =
          case_nfa_execute(&machine, program, subject + lo, hi, true);
      if (upper == SHELL_CASE_MATCH_LIMIT)
        return upper;
      if (upper != matched)
        return SHELL_CASE_UNSUPPORTED_PATTERN;
    }
    /* In a fixed split, an impossible body or opposite affix rejects the
     * conjunction even when membership in another affix is still unknown. */
    if ((matched == SHELL_CASE_MATCH) != negate) {
      if (uncertain_affix)
        return SHELL_CASE_UNSUPPORTED_PATTERN;
      evidence |= mode ? CASE_MATCH_UTF8_MODE : CASE_MATCH_BYTE_MODE;
    }
  }
  *modes |= evidence;
  return evidence == CASE_MATCH_BOTH_MODES ? SHELL_CASE_MATCH
         : evidence                        ? SHELL_CASE_MAY_MATCH
                                           : SHELL_CASE_NO_MATCH;
}

static SHELL_NONNULL(1, 5) shell_case_match_t
    case_extglob_compose(const char *text, size_t length, const char *subject,
                         size_t subject_length, unsigned *modes) {
  return case_extglob_match_profile(text, length, subject, subject_length,
                                    modes, CASE_NFA_ALL);
}
