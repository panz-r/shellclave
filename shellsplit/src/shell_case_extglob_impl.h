/* Included by the ordinary case matcher. A finite extglob is a matching
 * operator, not a graph node. This subset has one group of literal arms. */
enum { CASE_EXTGLOB_BYTES = 128 };

typedef struct {
  unsigned char bytes[CASE_EXTGLOB_BYTES];
  bool quoted[CASE_EXTGLOB_BYTES];
  size_t count;
} case_extglob_word_t;

static SHELL_NONNULL(3) bool case_extglob_collect(unsigned char byte,
                                                  bool quoted, void *ctx) {
  case_extglob_word_t *word = ctx;
  if (!byte || word->count == CASE_EXTGLOB_BYTES ||
      !shell_source_work_charge(1))
    return false;
  size_t i = word->count++;
  word->bytes[i] = byte;
  word->quoted[i] = quoted;
  return true;
}

static SHELL_NONNULL(1) bool case_extglob_literal(
    const case_extglob_word_t *word, size_t i) {
  unsigned char byte = word->bytes[i];
  /* Quote removal marks delimiters and wildcard bytes from literal
   * fragments; only unprotected spelling can frame the group. */
  /* Collection already rejects NUL; every other protected ASCII byte
   * matches itself in both character modes. */
  if (word->quoted[i] && byte < 128)
    return true;
  /* Case and conditional patterns do not undergo brace expansion. */
  return shell_ascii_alnum(byte) || byte == '_' || byte == '-' || byte == '.' ||
         byte == '/' || byte == '=' || byte == ':' || byte == ',' ||
         byte == '%' || byte == '@' || byte == '+' || byte == '!' ||
         byte == '^' || byte == '#' || byte == ']' || byte == '{' ||
         byte == '}';
}

/* A valid UTF-8 literal matches as the same byte sequence in either mode.
 * Keep each multibyte code point intact across quote removal. */
static SHELL_NONNULL(1) bool case_extglob_run(const case_extglob_word_t *word,
                                              size_t start, size_t end) {
  for (size_t i = start; i < end;) {
    if (!shell_source_work_charge(1))
      return false;
    if (word->bytes[i] < 128) {
      if (!case_extglob_literal(word, i))
        return false;
      ++i;
      continue;
    }
    size_t width =
        shell_scalar_utf8_width((const char *)word->bytes + i, end - i);
    if (!width || !shell_source_work_charge(width - 1))
      return false;
    for (size_t j = 0; j < width; ++j)
      if (word->quoted[i + j] != word->quoted[i])
        return false;
    i += width;
  }
  return true;
}

static bool case_extglob_operator(unsigned char byte) {
  return byte == '@' || byte == '?' || byte == '!' || byte == '*' ||
         byte == '+';
}

static SHELL_NONNULL(1) bool case_extglob_candidate(const char *text,
                                                    size_t length) {
  return length >= 3 && length <= CASE_EXTGLOB_BYTES &&
         memchr(text, '(', length);
}

typedef struct {
  uint8_t start, width;
} case_extglob_arm_t;

_Static_assert(CASE_EXTGLOB_BYTES <= UINT8_MAX,
               "literal extglob offsets must fit");

/* Reachable positions in the concatenation of nonempty alternatives. Each
 * edge advances by at most CASE_EXTGLOB_BYTES bytes. A circular frontier
 * therefore needs no subject-sized storage or recursive backtracking. */
static SHELL_NONNULL(1, 2, 4) shell_case_match_t
    case_extglob_repeat(const case_extglob_word_t *word,
                        const case_extglob_arm_t *arms, size_t arm_count,
                        const char *subject, size_t length, bool allow_empty) {
  if (!length)
    return allow_empty ? SHELL_CASE_MATCH : SHELL_CASE_NO_MATCH;
  enum { RING = CASE_EXTGLOB_BYTES + 1 };
  bool reached[RING] = {true};
  size_t pending = 1;
  for (size_t i = 0; i < length && pending; ++i) {
    if (!shell_source_work_charge(1))
      return SHELL_CASE_MATCH_LIMIT;
    size_t slot = i % RING;
    if (!reached[slot])
      continue;
    reached[slot] = false;
    --pending;
    for (size_t j = 0; j < arm_count; ++j) {
      size_t width = arms[j].width;
      if (!shell_source_work_charge(1))
        return SHELL_CASE_MATCH_LIMIT;
      if (width > length - i)
        continue;
      if (!shell_source_work_charge(width))
        return SHELL_CASE_MATCH_LIMIT;
      if (memcmp(word->bytes + arms[j].start, subject + i, width))
        continue;
      size_t next = (i + width) % RING;
      if (!reached[next]) {
        reached[next] = true;
        ++pending;
      }
    }
  }
  return reached[length % RING] ? SHELL_CASE_MATCH : SHELL_CASE_NO_MATCH;
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static SHELL_NONNULL(1) shell_case_match_t
    case_extglob_match(const char *text, size_t length, const char *subject,
                       size_t subject_length) {
  case_extglob_word_t word = {0};
  if (!shell_scalar_valid_literal_utf8(text, length) ||
      !shell_source_visit_quoted_word_policy(text, length, case_extglob_collect,
                                             &word, true))
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  size_t open = 0;
  while (open < word.count && (word.quoted[open] || word.bytes[open] != '('))
    ++open;
  if (!open || open == word.count || word.quoted[open - 1] ||
      !case_extglob_operator(word.bytes[open - 1]))
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  unsigned char op = word.bytes[open - 1];
  size_t close = open + 1;
  while (close < word.count && (word.quoted[close] || word.bytes[close] != ')'))
    ++close;
  if (close == word.count ||
      (op == '!' && (open != 1 || close + 1 != word.count)))
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  size_t prefix = open - 1, suffix = word.count - close - 1;
  if (!case_extglob_run(&word, 0, prefix) ||
      !case_extglob_run(&word, close + 1, word.count))
    return SHELL_CASE_UNSUPPORTED_PATTERN;

  /* Literal affixes force a unique inner span. Still admit every arm
   * when the subject fails an anchor or is unknown. */
  bool anchors_match = !subject || subject_length >= prefix + suffix;
  if (subject && anchors_match) {
    if (!shell_source_work_charge(prefix + suffix))
      return SHELL_CASE_MATCH_LIMIT;
    anchors_match = !memcmp(word.bytes, subject, prefix) &&
                    !memcmp(word.bytes + close + 1,
                            subject + subject_length - suffix, suffix);
    if (anchors_match) {
      subject += prefix;
      subject_length -= prefix + suffix;
    }
  }
  size_t start = open + 1, arm_count = 0;
  case_extglob_arm_t arms[CASE_EXTGLOB_BYTES / 2];
  bool repeat = op == '*' || op == '+';
  bool empty_arm = false;
  bool matched = subject && anchors_match && op == '?' && !subject_length;
  for (size_t i = start; i <= close; ++i) {
    if (!shell_source_work_charge(1))
      return SHELL_CASE_MATCH_LIMIT;
    if (i != close && (word.quoted[i] || word.bytes[i] != '|'))
      continue;
    if (!case_extglob_run(&word, start, i))
      return SHELL_CASE_UNSUPPORTED_PATTERN;
    size_t width = i - start;
    empty_arm |= width == 0;
    if (repeat) {
      /* An empty alternative changes nullability but creates no edge in
       * the byte frontier. This keeps every transition advancing. */
      if (width)
        arms[arm_count++] =
            (case_extglob_arm_t){(uint8_t)start, (uint8_t)width};
    } else if (subject && anchors_match && width == subject_length) {
      if (!shell_source_work_charge(width))
        return SHELL_CASE_MATCH_LIMIT;
      matched |= !memcmp(word.bytes + start, subject, width);
    }
    start = i + 1;
  }
  if (subject && !anchors_match)
    return SHELL_CASE_NO_MATCH;
  if (subject && repeat)
    return case_extglob_repeat(&word, arms, arm_count, subject, subject_length,
                               op == '*' || empty_arm);
  /* With no suffix, the negated group must consume the entire subject. */
  if (op == '!')
    matched = !matched;
  return !subject  ? SHELL_CASE_MAY_MATCH
         : matched ? SHELL_CASE_MATCH
                   : SHELL_CASE_NO_MATCH;
}
