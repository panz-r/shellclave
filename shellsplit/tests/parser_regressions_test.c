#include "shell_abstract.h"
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

/* A bracket pattern may cross the lexer boundary at a substitution. */
static bool fragmented_glob_features(void) {
  static const struct {
    const char *source;
    bool glob;
  } cases[] = {{"echo [$(echo x)]", true},       {"echo [<(echo x)]", true},
               {"echo [x$((1))]", true},         {"echo a[$(echo x)]=z", true},
               {"echo \"[$(echo x)]\"", false},  {"x=[$(echo x)]", false},
               {"declare x=[$(echo x)]", false}, {"x=2 <<<x a[0]=x", false}};
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    const char *source = cases[i].source;
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(source, strlen(source), &commands, &count) ==
          SHELL_TOKENIZE_OK);
    bool glob = count == 1 && commands[0].has_globs;
    shell_commands_free(commands, count);
    CHECK(glob == cases[i].glob);
  }
  return true;
}

static bool fragmented_glob_abstraction(void) {
  static const struct {
    const char *source;
    bool glob;
  } cases[] = {{"echo [$(echo x)]", true},  {"echo [<(echo x)]", true},
               {"echo [x$((1))]", true},    {"echo \"[$(echo x)]\"", false},
               {"x=[$(echo x)]", false},    {"declare x=[$(echo x)]", false},
               {"echo >[$(echo x)]", false}};
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    const char *source = cases[i].source;
    shell_abstract_command_t *abstraction = NULL;
    CHECK(shell_abstract_command_parse(source, strlen(source), &abstraction) ==
          SHELL_ABSTRACT_OK);
    bool glob = abstraction->has_globs;
    shell_abstract_command_free(abstraction);
    CHECK(glob == cases[i].glob);
  }
  return true;
}

static bool delayed_brace_close_static_word(void) {
  static const struct {
    const char *word;
    bool is_static;
  } cases[] = {{"{a},x}", false},    {"{a..},x}", false}, {"x{},x}", false},
               {"{a}{b},x}", false}, {"{a}x,y}", false},  {"{a},x", true},
               {"{a..1},x}", true},  {"{},x}", true},     {"{a}..b},x}", true},
               {"{a}\\,x}", true},   {"'{a},x}'", true}};
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    size_t length = 0;
    CHECK(shell_visit_static_word(cases[i].word, strlen(cases[i].word), NULL,
                                  NULL, &length) == cases[i].is_static);
  }
  return true;
}

static bool process_substitution_pattern_scope(void) {
  static const struct {
    const char *source;
    bool glob;
  } cases[] = {{"echo ${x/<(echo / *)/z}", false},
               {"echo ${x/>(echo / *)/z}", false},
               {"echo ${x/<(echo /)/z*}", true}};
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    const char *source = cases[i].source;
    shell_abstract_command_t *abstraction = NULL;
    CHECK(shell_abstract_command_parse(source, strlen(source), &abstraction) ==
          SHELL_ABSTRACT_OK);
    bool glob = abstraction->has_globs;
    bool substitution = abstraction->has_cmd_subst;
    shell_abstract_command_free(abstraction);
    CHECK(substitution && glob == cases[i].glob);
  }
  return true;
}

/* A combined redirect must not be published as a partial pair. */
static bool combined_redirect_capacity(void) {
  static const char *const forms[] = {" &>f", " &>>f", " >&file", " 1>&file"};
  char source[3 * SHELL_SOURCE_MAX_REDIRECTS + 16];
  for (size_t i = 0; i < sizeof(forms) / sizeof(forms[0]); ++i) {
    size_t end = 0;
    source[end++] = ':';
    for (unsigned j = 0; j < SHELL_SOURCE_MAX_REDIRECTS - 1; ++j) {
      memcpy(source + end, " >f", 3);
      end += 3;
    }
    size_t suffix = strlen(forms[i]);
    memcpy(source + end, forms[i], suffix);
    CHECK(shell_parse_draft(source, end + suffix, NULL, &draft) ==
          SHELL_SOURCE_TRUNCATED);
    CHECK(!draft.work_limit_exceeded && draft.header_count == 1 &&
          draft.redirect_count == SHELL_SOURCE_MAX_REDIRECTS - 1);
    CHECK(draft.headers[0].redirect_count == draft.redirect_count &&
          draft.headers[0].first_redirect == 0 &&
          draft.redirects[draft.redirect_count - 1].next == UINT32_MAX &&
          draft.redirects[draft.redirect_count - 1].io.source_end == end);
    /* Two available slots must still admit the complete pair. */
    end -= 3;
    memcpy(source + end, forms[i], suffix);
    CHECK(shell_parse_draft(source, end + suffix, NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(draft.redirect_count == SHELL_SOURCE_MAX_REDIRECTS &&
          draft.headers[0].redirect_count == draft.redirect_count);
    const shell_source_redirect_t *first =
        &draft.redirects[draft.redirect_count - 2];
    const shell_source_redirect_t *second = first + 1;
    CHECK(first->io.fd == 1 && second->io.fd == 2 &&
          first->io.source_start == second->io.source_start &&
          first->io.source_end == second->io.source_end &&
          first->next == draft.redirect_count - 1 &&
          second->next == UINT32_MAX);
  }
  return true;
}

/* Punctuation inside a parameter value does not end the shell word. */
static bool parameter_value_punctuation_globs(void) {
  static const struct {
    const char *source;
    bool glob;
  } cases[] = {{"echo ${x:-[;]}", true},       {"echo ${x:-[|]}", true},
               {"echo ${x:-[&]}", true},       {"echo ${x:-[<]}", true},
               {"echo ${x:-[>]}", true},       {"echo ${x:-[()]}", true},
               {"echo ${x:-[x;]}", true},      {"echo ${x/a/[;]}", true},
               {"echo ${x:-${y:-[;]}}", true}, {"echo ${x:-[ab]}", true},
               {"echo \"${x:-[;]}\"", false},  {"echo ${x#[;]}", false},
               {"echo ${x:-[x y]}", false},    {"echo ${x:-'[;]'}", false}};
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    CHECK(shell_parse_draft(source, length, NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(draft.prefix.count == 1 && !!(draft.prefix.cmds[0].features &
                                        SHELL_FEAT_GLOBS) == cases[i].glob);
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(source, length, &commands, &count) ==
          SHELL_TOKENIZE_OK);
    bool glob = count == 1 && commands[0].has_globs;
    shell_commands_free(commands, count);
    CHECK(glob == cases[i].glob);
    shell_abstract_command_t *abstraction = NULL;
    CHECK(shell_abstract_command_parse(source, length, &abstraction) ==
          SHELL_ABSTRACT_OK);
    glob = abstraction->has_globs;
    shell_abstract_command_free(abstraction);
    CHECK(glob == cases[i].glob);
  }
  return true;
}

int main(void) {
  static const struct {
    const char *name;
    bool (*run)(void);
  } cases[] = {
      {"combined redirect capacity", combined_redirect_capacity},
      {"parameter value punctuation globs", parameter_value_punctuation_globs},
      {"fragmented glob features", fragmented_glob_features},
      {"fragmented glob abstraction", fragmented_glob_abstraction},
      {"delayed brace close static word", delayed_brace_close_static_word},
      {"process substitution pattern scope",
       process_substitution_pattern_scope},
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
