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

static bool malformed_unfinished_compound_tail(void) {
  static const char *const sources[] = {"{ :; } \"foo", "{ :; } $(echo x"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    size_t length = strlen(sources[i]);
    CHECK(shell_parse_draft(sources[i], length, NULL, &draft) ==
          SHELL_SOURCE_INVALID);
    CHECK(draft.header_count == (i ? 4u : 3u));
    CHECK(draft.headers[0].compound && draft.headers[0].source.length == 7);
    CHECK(!draft.headers[2].compound && draft.headers[2].group_depth == 0 &&
          draft.headers[2].source.start == 7 &&
          draft.headers[2].source.length == length - 7);
    if (i)
      CHECK(draft.headers[3].group_depth == 1 &&
            draft.headers[3].source.start == 9);
  }
  return true;
}

static bool unfinished_word_failed_child_extent(void) {
  static const char source[] = "echo \"$(echo ok)$(|)";
  CHECK(shell_parse_draft(source, sizeof(source) - 1, NULL, &draft) ==
        SHELL_SOURCE_INVALID);
  CHECK(draft.header_count == 2 && draft.headers[0].source.start == 0 &&
        draft.headers[0].source.length == sizeof(source) - 1 &&
        draft.headers[1].source.start == 8 &&
        draft.headers[1].source.length == 7);
  return true;
}

static bool open_container_failed_child_extent(void) {
  static const char *const sources[] = {"{ :; echo $(|)", "( :; echo $(|)",
                                        "if :; then echo $(|)", "case \"$(|)"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    size_t length = strlen(sources[i]);
    CHECK(shell_parse_draft(sources[i], length, NULL, &draft) ==
          SHELL_SOURCE_INVALID);
    CHECK(draft.header_count && draft.headers[0].compound &&
          draft.headers[0].kind == SHELL_COMMAND_GROUP &&
          draft.headers[0].source.start == 0 &&
          draft.headers[0].source.length == length &&
          !draft.headers[0].complete);
  }
  return true;
}

static bool closed_expression_failed_child_extent(void) {
  static const char *const sources[] = {"(( $(|) )); echo tail",
                                        "[[ $(|) ]]; echo tail"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    CHECK(shell_parse_draft(sources[i], strlen(sources[i]), NULL, &draft) ==
          SHELL_SOURCE_INVALID);
    CHECK(draft.header_count == 1 && draft.headers[0].compound &&
          draft.headers[0].kind ==
              (i ? SHELL_COMMAND_CONDITIONAL : SHELL_COMMAND_ARITHMETIC) &&
          draft.headers[0].source.start == 0 &&
          draft.headers[0].source.length == 10);
  }
  return true;
}

static bool rejected_conditional_kind(void) {
  static const struct {
    const char *source;
    shell_source_status_t status;
  } cases[] = {{"[[ x == ]]", SHELL_SOURCE_INVALID},
               {"[[ x =~ y ]]", SHELL_SOURCE_UNSUPPORTED}};
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    size_t length = strlen(cases[i].source);
    CHECK(shell_parse_draft(cases[i].source, length, NULL, &draft) ==
          cases[i].status);
    CHECK(draft.header_count == 1 && draft.headers[0].compound &&
          draft.headers[0].kind == SHELL_COMMAND_CONDITIONAL &&
          draft.headers[0].source.length == length &&
          !draft.headers[0].complete && !draft.prefix_length);
  }
  return true;
}

static bool unfinished_duplication_operand_span(void) {
  static const char *const sources[] = {"echo 2>&\"x", "echo 2>& \"x",
                                        "echo {fd}<& \\\n\"x"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    size_t length = strlen(sources[i]);
    CHECK(shell_parse_draft(sources[i], length, NULL, &draft) ==
          SHELL_SOURCE_INCOMPLETE);
    CHECK(draft.redirect_count == 1 &&
          draft.redirects[0].io.kind == SHELL_GROUP_IO_DUP_FD &&
          draft.redirects[0].io.operand_start == length - 2 &&
          draft.redirects[0].io.operand_end == length &&
          draft.redirects[0].io.source_end == length);
  }
  return true;
}

static bool heredoc_capacity_preserves_links(void) {
  char source[16 + 6 * SHELL_SOURCE_MAX_HEREDOCS];
  size_t end = 0;
  memcpy(source + end, "cat", 3);
  end += 3;
  for (unsigned i = 0; i < SHELL_SOURCE_MAX_HEREDOCS; ++i) {
    memcpy(source + end, " <<Q", 4);
    end += 4;
  }
  source[end++] = '\n';
  for (unsigned i = 0; i < SHELL_SOURCE_MAX_HEREDOCS; ++i) {
    memcpy(source + end, "Q\n", 2);
    end += 2;
  }
  memcpy(source + end, "cat <<Q\nQ\n", 10);
  end += 10;
  CHECK(shell_parse_draft(source, end, NULL, &draft) == SHELL_SOURCE_TRUNCATED);
  CHECK(draft.heredoc_count == SHELL_SOURCE_MAX_HEREDOCS &&
        draft.redirect_count == draft.heredoc_count && draft.header_count == 2);
  CHECK(draft.headers[0].redirect_count == draft.heredoc_count &&
        draft.headers[1].first_redirect == UINT32_MAX &&
        draft.headers[1].redirect_count == 0);
  for (uint32_t i = 0; i < draft.redirect_count; ++i) {
    CHECK(draft.redirects[i].heredoc == i && draft.heredocs[i].redirect == i &&
          draft.redirects[i].header == 0 && draft.heredocs[i].header == 0 &&
          draft.heredocs[i].complete);
  }
  CHECK(draft.redirects[draft.redirect_count - 1].next == UINT32_MAX);
  return true;
}

static bool later_combined_append_open_subscript(void) {
  static const char source[] = ">f &>>a[";
  static const char repaired[] = ">f &>>a[x]";
  CHECK(shell_parse_draft(source, sizeof(source) - 1, NULL, &draft) ==
        SHELL_SOURCE_UNSUPPORTED);
  CHECK(!draft.prefix_length && draft.invalid_at == UINT32_MAX);
  CHECK(shell_parse_draft(repaired, sizeof(repaired) - 1, NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  CHECK(draft.header_count == 1 && draft.headers[0].word_count == 0 &&
        draft.redirect_count == 3 &&
        draft.redirects[1].io.operand_end == sizeof(repaired) - 1);
  return true;
}

static bool later_combined_append_subscript_boundaries(void) {
  static const char *const sources[] = {">f &>>a[;]", ">f &>>a[ x ]",
                                        ">f &>>a[;|]"};
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    size_t length = strlen(sources[i]);
    CHECK(shell_parse_draft(sources[i], length, NULL, &draft) ==
          SHELL_SOURCE_UNSUPPORTED);
    CHECK(!draft.prefix_length && !draft.prefix.count);
    for (uint32_t h = 0; h < draft.header_count; ++h)
      CHECK(!draft.headers[h].complete);
    CHECK(shell_parse_fast(sources[i], length, &strict, &draft.prefix) ==
          SHELL_EPARSE);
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
      {"unfinished compound tail ownership",
       malformed_unfinished_compound_tail},
      {"unfinished word with failed child extent",
       unfinished_word_failed_child_extent},
      {"open container with failed child extent",
       open_container_failed_child_extent},
      {"closed expression with failed child extent",
       closed_expression_failed_child_extent},
      {"rejected conditional kind", rejected_conditional_kind},
      {"unfinished duplication operand span",
       unfinished_duplication_operand_span},
      {"heredoc capacity preserves links", heredoc_capacity_preserves_links},
      {"later combined append open subscript",
       later_combined_append_open_subscript},
      {"later combined append subscript boundaries",
       later_combined_append_subscript_boundaries},
  };
  unsigned failures = 0;
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    bool ok = cases[i].run();
    printf("%s: %s\n", ok ? "PASS" : "FAIL", cases[i].name);
    failures += !ok;
  }
  return failures != 0;
}
