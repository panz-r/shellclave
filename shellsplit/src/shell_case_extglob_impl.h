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

static SHELL_NONNULL(1) bool case_extglob_candidate(const char *text,
                                                    size_t length) {
  return length >= 3 && length <= CASE_EXTGLOB_BYTES &&
         (text[0] == '@' || text[0] == '?' || text[0] == '!') &&
         memchr(text, '(', length);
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
      word.quoted[word.count - 1] ||
      (word.bytes[0] != '@' && word.bytes[0] != '?' && word.bytes[0] != '!') ||
      word.bytes[1] != '(' || word.bytes[word.count - 1] != ')')
    return SHELL_CASE_UNSUPPORTED_PATTERN;
  size_t start = 2;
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
    if (subject && width == subject_length) {
      if (!shell_source_work_charge(width))
        return SHELL_CASE_MATCH_LIMIT;
      matched |= !memcmp(word.bytes + start, subject, width);
    }
    start = i + 1;
  }
  /* With no suffix, the negated group must consume the entire subject. */
  if (word.bytes[0] == '!')
    matched = !matched;
  return !subject  ? SHELL_CASE_MAY_MATCH
         : matched ? SHELL_CASE_MATCH
                   : SHELL_CASE_NO_MATCH;
}
