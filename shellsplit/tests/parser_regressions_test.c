#include "shell_source.h"
#include <stdio.h>
#include <string.h>

#define CHECK(condition)                                                       \
  do {                                                                         \
    if (!(condition)) {                                                        \
      fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition);          \
      return false;                                                            \
    }                                                                          \
  } while (0)

static shell_source_result_t draft;

static bool malformed_compound_redirect(void) {
  static const char source[] = "{ :; } > <x y";
  CHECK(shell_parse_draft(source, sizeof(source) - 1, NULL, &draft) ==
        SHELL_SOURCE_INVALID);
  CHECK(draft.header_count == 3 && draft.redirect_count == 1);
  CHECK(draft.headers[0].compound && !draft.headers[0].word_count &&
        !draft.headers[0].complete && draft.redirects[0].header == 0);
  CHECK(!draft.headers[2].compound && draft.headers[2].word_count == 1 &&
        draft.headers[2].words[0].start == sizeof(source) - 2);
  return true;
}

static bool malformed_compound_kind(void) {
  static const char *const sources[] = {"{ :; } time -p ((1))",
                                        "{ :; } time -p [[ x ]]"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); i++) {
    CHECK(shell_parse_draft(sources[i], strlen(sources[i]), NULL, &draft) ==
          SHELL_SOURCE_INVALID);
    CHECK(draft.header_count == 4 && !draft.headers[2].compound &&
          draft.headers[2].word_count == 2 && draft.headers[3].compound &&
          draft.headers[3].word_count == 0);
    CHECK(draft.headers[3].kind ==
          (i ? SHELL_COMMAND_CONDITIONAL : SHELL_COMMAND_ARITHMETIC));
  }
  return true;
}

int main(void) {
  static const struct {
    const char *name;
    bool (*run)(void);
  } cases[] = {
      {"malformed compound redirect ownership", malformed_compound_redirect},
      {"malformed compound kind ownership", malformed_compound_kind},
  };
  unsigned failures = 0;
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    bool ok = cases[i].run();
    printf("%s: %s\n", ok ? "PASS" : "FAIL", cases[i].name);
    failures += !ok;
  }
  return failures != 0;
}
