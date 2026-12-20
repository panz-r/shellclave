#include "shell_keywords_internal.h"
#include "shell_source_lexical_internal.h"

/* One spelling and classification table for every frontend projection.
 * Keep spellings sorted and the first-row dispatch in sync so recognition
 * visits only candidates with the same initial byte. Ordinary words do not
 * probe every keyword spelling. */
static const struct {
  const char *word;
  size_t length;
  shell_keyword_t facts;
} keywords[] = {
    {"[[", 2, {SHELL_KEYWORD_TEST_OPEN, SHELL_KEYWORD_DEPTH_NONE, 0}},
    {"]]", 2, {SHELL_KEYWORD_TEST_CLOSE, SHELL_KEYWORD_DEPTH_NONE, 0}},
    {"case", 4, {SHELL_KEYWORD_CASE, SHELL_KEYWORD_DEPTH_CASE, 1}},
    {"coproc", 6, {SHELL_KEYWORD_COPROC, SHELL_KEYWORD_DEPTH_NONE, 0}},
    {"do", 2, {SHELL_KEYWORD_DO, SHELL_KEYWORD_DEPTH_NONE, 0}},
    {"done", 4, {SHELL_KEYWORD_DONE, SHELL_KEYWORD_DEPTH_LOOP, -1}},
    {"elif", 4, {SHELL_KEYWORD_ELIF, SHELL_KEYWORD_DEPTH_NONE, 0}},
    {"else", 4, {SHELL_KEYWORD_ELSE, SHELL_KEYWORD_DEPTH_NONE, 0}},
    {"esac", 4, {SHELL_KEYWORD_ESAC, SHELL_KEYWORD_DEPTH_CASE, -1}},
    {"fi", 2, {SHELL_KEYWORD_FI, SHELL_KEYWORD_DEPTH_CONDITIONAL, -1}},
    {"for", 3, {SHELL_KEYWORD_FOR, SHELL_KEYWORD_DEPTH_LOOP, 1}},
    {"function", 8, {SHELL_KEYWORD_FUNCTION, SHELL_KEYWORD_DEPTH_NONE, 0}},
    {"if", 2, {SHELL_KEYWORD_IF, SHELL_KEYWORD_DEPTH_CONDITIONAL, 1}},
    {"in", 2, {SHELL_KEYWORD_IN, SHELL_KEYWORD_DEPTH_NONE, 0}},
    {"select", 6, {SHELL_KEYWORD_SELECT, SHELL_KEYWORD_DEPTH_LOOP, 1}},
    {"then", 4, {SHELL_KEYWORD_THEN, SHELL_KEYWORD_DEPTH_NONE, 0}},
    {"until", 5, {SHELL_KEYWORD_UNTIL, SHELL_KEYWORD_DEPTH_LOOP, 1}},
    {"while", 5, {SHELL_KEYWORD_WHILE, SHELL_KEYWORD_DEPTH_LOOP, 1}},
};

const shell_keyword_t *shell_source_keyword(const char *input, size_t end,
                                            size_t position, size_t *after) {
  if (after)
    *after = position;
  position = shell_source_skip_escaped_line_endings(input, end, position);
  if (position == end)
    return NULL;
  SHELL_SOURCE_WORD_SCAN(1);
  if (shell_source_work_exhausted())
    return NULL;
  unsigned char first = (unsigned char)input[position];
  size_t low;
  switch (first) {
  case '[':
    low = 0;
    break;
  case ']':
    low = 1;
    break;
  case 'c':
    low = 2;
    break;
  case 'd':
    low = 4;
    break;
  case 'e':
    low = 6;
    break;
  case 'f':
    low = 9;
    break;
  case 'i':
    low = 12;
    break;
  case 's':
    low = 14;
    break;
  case 't':
    low = 15;
    break;
  case 'u':
    low = 16;
    break;
  case 'w':
    low = 17;
    break;
  default:
    return NULL;
  }
  for (size_t i = low; i < sizeof(keywords) / sizeof(keywords[0]) &&
                       (unsigned char)keywords[i].word[0] == first;
       ++i) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return NULL;
    size_t word_end;
    if (shell_source_match_plain_word(input, end, position, keywords[i].word,
                                      keywords[i].length, &word_end)) {
      if (after)
        *after = word_end;
      return &keywords[i].facts;
    }
  }
  return NULL;
}

bool shell_source_pending_list_keyword(const char *input, size_t end,
                                       size_t position, uint8_t role, bool loop,
                                       bool *escape) {
  *escape = false;
  for (size_t i = 0; i < sizeof(keywords) / sizeof(keywords[0]); i++) {
    shell_keyword_kind_t kind = keywords[i].facts.kind;
    if (!(loop ? kind == (role == SHELL_RANGE_ROLE_CONDITION
                              ? SHELL_KEYWORD_DO
                              : SHELL_KEYWORD_DONE)
          : role == SHELL_RANGE_ROLE_CONDITION ? kind == SHELL_KEYWORD_THEN
          : role == SHELL_RANGE_ROLE_THEN
              ? kind == SHELL_KEYWORD_ELIF || kind == SHELL_KEYWORD_ELSE ||
                    kind == SHELL_KEYWORD_FI
          : role == SHELL_RANGE_ROLE_ELSE
              ? kind == SHELL_KEYWORD_FI
              : role == SHELL_RANGE_ROLE_CASE && kind == SHELL_KEYWORD_ESAC))
      continue;
    size_t cursor = position, matched = 0;
    while (matched < keywords[i].length) {
      cursor = shell_source_skip_escaped_line_endings(input, end, cursor);
      if (shell_source_work_exhausted())
        return false;
      if (cursor == end || input[cursor] != keywords[i].word[matched])
        break;
      ++cursor;
      ++matched;
    }
    cursor = shell_source_skip_escaped_line_endings(input, end, cursor);
    if (shell_source_work_exhausted())
      return false;
    if (matched && cursor + 1 == end && input[cursor] == '\\') {
      *escape = true;
      return true;
    }
    if (matched && cursor == end &&
        (matched < keywords[i].length ||
         (kind != SHELL_KEYWORD_FI && kind != SHELL_KEYWORD_ESAC &&
          kind != SHELL_KEYWORD_DONE)))
      return true;
  }
  return false;
}
