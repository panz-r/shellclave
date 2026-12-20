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
  return shell_ascii_alnum(byte) || byte == '_' || byte == '-' || byte == '.' ||
         byte == '/';
}

static bool case_extglob_operator(unsigned char byte) {
  return byte == '@' || byte == '?' || byte == '!' || byte == '*' ||
         byte == '+';
}

static SHELL_NONNULL(1) bool case_extglob_candidate(const char *text,
                                                    size_t length) {
  return length >= 3 && length <= CASE_EXTGLOB_BYTES &&
         case_extglob_operator((unsigned char)text[0]) &&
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
  if (!shell_source_visit_quoted_word_policy(text, length, case_extglob_collect,
                                             &word, true) ||
      word.count < 4 || word.quoted[0] || word.quoted[1] ||
      word.quoted[word.count - 1] || !case_extglob_operator(word.bytes[0]) ||
      word.bytes[1] != '(' || word.bytes[word.count - 1] != ')')
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  size_t start = 2, arm_count = 0;
  case_extglob_arm_t arms[CASE_EXTGLOB_BYTES / 2];
  bool repeat = word.bytes[0] == '*' || word.bytes[0] == '+';
  bool matched = subject && word.bytes[0] == '?' && !subject_length;
  for (size_t i = start; i < word.count; ++i) {
    if (!shell_source_work_charge(1))
      return SHELL_CASE_MATCH_LIMIT;
    if (i != word.count - 1 && (word.quoted[i] || word.bytes[i] != '|')) {
      if (!case_extglob_literal(&word, i))
        return SHELL_CASE_UNSUPPORTED_PATTERN;
      continue;
    }
    if (i == start)
      return SHELL_CASE_UNSUPPORTED_PATTERN;
    size_t width = i - start;
    if (repeat) {
      arms[arm_count++] = (case_extglob_arm_t){(uint8_t)start, (uint8_t)width};
    } else if (subject && width == subject_length) {
      if (!shell_source_work_charge(width))
        return SHELL_CASE_MATCH_LIMIT;
      matched |= !memcmp(word.bytes + start, subject, width);
    }
    start = i + 1;
  }
  if (subject && repeat)
    return case_extglob_repeat(&word, arms, arm_count, subject, subject_length,
                               word.bytes[0] == '*');
  /* With no suffix, the negated group must consume the entire subject. */
  if (word.bytes[0] == '!')
    matched = !matched;
  return !subject  ? SHELL_CASE_MAY_MATCH
         : matched ? SHELL_CASE_MATCH
                   : SHELL_CASE_NO_MATCH;
}
