/* Source admission: how a source is classified (complete, incomplete, invalid,
 * unsupported), its tokens, delimiters, heredocs and word forms, and the status
 * table the Bash qualification driver also queries. */
#include "shell_sequence.h"
#include "shell_source.h"
#include "syntax_boundary_cases.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__linux__)
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#endif
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
#include "test_source_scans.h"
#endif
#ifdef SHELLSPLIT_TEST_ALLOCATOR
#include "test_allocator.h"
#endif
#include "../src/shell_builtin_internal.h"
#include "../src/shell_case_pattern_internal.h"
#include "../src/shell_conditional_internal.h"
#include "../src/shell_depgraph_internal.h"
#include "../src/shell_expand_internal.h"
#include "../src/shell_fast_range_internal.h"
#include "../src/shell_keywords_internal.h"
#include "../src/shell_pipeline_internal.h"
#include "../src/shell_processor_internal.h"
#include "../src/shell_scalar_pattern_internal.h"
#include "../src/shell_semantics_internal.h"
#include "../src/shell_source_admission_internal.h"
#include "../src/shell_source_draft_internal.h"
#include "../src/shell_source_internal.h"
#include "../src/shell_test_internal.h"
#include "../src/shell_tokenizer_full_internal.h"
#include "../src/shell_word_internal.h"
#include "ansi_nul_cases.h"
#include "ansi_parameter_cases.h"
#include "control_word_cases.h"
#include "graph_fixture.h"
#include "shell_abstract.h"
#include "shell_tokenizer_full.h"
#include "shell_transform.h"
#include "source_compare.h"

/* --- status (from source_status_test.c) --- */
#define CHECK(condition)                                                       \
  do {                                                                         \
    if (!(condition)) {                                                        \
      fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition);          \
      exit(EXIT_FAILURE);                                                      \
    }                                                                          \
  } while (0)

static shell_source_result_t status_draft;

static void status_check(const char *source, size_t length,
                         shell_source_status_t expected) {
  shell_source_status_t actual =
      shell_parse_draft(source, length, NULL, &status_draft);
  if (actual != expected)
    fprintf(stderr, "source status %d, expected %d: %.*s\n", actual, expected,
            (int)length, source);
  CHECK(actual == expected);
  if (actual != SHELL_SOURCE_COMPLETE && actual != SHELL_SOURCE_INCOMPLETE) {
    CHECK(!status_draft.prefix_length && !status_draft.tail_start &&
          !status_draft.prefix.count && !status_draft.prefix.group_count);
    for (uint32_t i = 0; i < status_draft.header_count; ++i)
      CHECK(!status_draft.headers[i].complete);
  }
}

/* Raw parameter grammar can contain a process substitution even when that
 * operand's expansion rules suppress process execution. Validate the child
 * without publishing it as an executable dependency. */
static void suppressed_process_child_grammar(void) {
  static const char *const invalid[] = {"echo ${x[<(|)]}",
                                        "echo ${x[>(|)]}",
                                        "echo ${x:<(|)}",
                                        "echo \"${x:-<(|)}\"",
                                        "echo \"${x:-${y:-<(|)}}\"",
                                        "[[ ${x[<(|)]} ]]",
                                        "echo $(echo ${x[<(|)]})",
                                        "echo ${x[<\\\n(|)]}",
                                        "echo \"${x:>(|)}\""};
  static const char *const valid[] = {
      "echo ${x[<(echo x)]}",
      "echo \"${x:-<(echo x)}\"",
      "echo ${x[\"<(|)\"]}",
      "echo ${x['<(|)']}",
      "echo \"${x:-'<(|)'}\"",
      "echo \"${x:-\\<(|)}\"",
      "echo \"<(|)\"",
      "echo $((<(|)))",
      "echo \"${x:-<(case x in [a-z]) :;; esac)}\"",
      "echo \"${x:-<(f() { :; })}\"",
      "echo \"${x:-<(a=(x))}\"",
      "echo $(( ${x[<(|)]} ))",
      "cat <<E\n${x[<(|)]}\nE\n"};
  bool ok = true;
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  shell_parse_result_t result;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    size_t n = strlen(invalid[i]);
    shell_source_status_t source =
        shell_parse_draft(invalid[i], n, NULL, &status_draft);
    shell_error_t fast = shell_parse_fast(invalid[i], n, &strict, &result);
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t lexical =
        shell_tokenize_commands(invalid[i], n, &commands, &count);
    bool cleared = !commands && !count;
    shell_commands_free(commands, count);
    if (source != SHELL_SOURCE_INVALID || status_draft.prefix_length ||
        fast != SHELL_EPARSE || result.count ||
        lexical != SHELL_TOKENIZE_EPARSE || !cleared) {
      fprintf(stderr, "raw parameter child accepted: %s (%d %d %d)\n",
              invalid[i], source, fast, lexical);
      ok = false;
    }
  }
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); ++i) {
    size_t n = strlen(valid[i]);
    CHECK(shell_parse_draft(valid[i], n, NULL, &status_draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(status_draft.header_count == 1);
    CHECK(shell_parse_fast(valid[i], n, &strict, &result) == SHELL_OK);
  }
  /* The array assignment stops draft projection inside the open process
   * substitution. Check the remaining grammar without publishing a child
   * command or treating a fallback rejection as proof of invalid syntax. */
  static const char pending[] = "echo \"${x:->(a=(x); echo hi";
  static const char rejected[] = "echo \"${x:->(a=(x); |";
  status_check(pending, sizeof(pending) - 1, SHELL_SOURCE_INCOMPLETE);
  CHECK(status_draft.header_count == 1);
  status_check(rejected, sizeof(rejected) - 1, SHELL_SOURCE_UNSUPPORTED);
  /* A grammar-only process spelling can still contain an active command
   * substitution in the surrounding word's expansion rules. */
  static const char nested[] = "echo \"${x:-<(echo $(echo hi))}\"";
  CHECK(shell_parse_draft(nested, sizeof(nested) - 1, NULL, &status_draft) ==
        SHELL_SOURCE_COMPLETE);
  CHECK(status_draft.header_count == 2);
  CHECK(status_draft.headers[1].source.start ==
        (size_t)(strstr(nested, "echo hi") - nested));
  CHECK(ok);
}

/* The closing parenthesis does not establish an array index's code domain.
 * It is already known when the complete [index]= prefix has arrived. */
static void received_array_index_byte_domain(void) {
  static const char *const rejected[] = {"a=( [\xc3\xa9]=x",
                                         "declare a=( [\xc3\xa9]=x",
                                         "a=( [\xc3\xa9]+=",
                                         "a=( x # \xc3\xa9\n[\xc3\xa9]=x",
                                         "echo $(a=( [\xc3\xa9]=x",
                                         ">f a=( [\xc3\xa9]=x",
                                         "case x in x) a=( [\xc3\xa9]=x",
                                         "a=( [\xc3\xa9]=x)"};
  static const char *const admitted[] = {
      "a=(\xc3\xa9",           "a=( [0]=\xc3\xa9",
      "a=( [0]=\"\xc3\xa9",    "a=( [0]=\"${x:-\xc3\xa9}",
      "a=( # \xc3\xa9\nx",     "a=( x[\xc3\xa9]=x",
      "echo a=( [\xc3\xa9]=x", "a=( [0]=\xc3\xa9)"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(rejected) / sizeof(*rejected); ++i) {
    const char *source = rejected[i];
    size_t n = strlen(source);
    shell_tokenizer_state_t state;
    bool admitted = shell_tokenizer_init(&state, source, n, NULL);
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status =
        shell_tokenize_commands(source, n, &commands, &count);
    bool cleared = !commands && !count;
    shell_commands_free(commands, count);
    if (admitted || status != SHELL_TOKENIZE_EINPUT || !cleared) {
      fprintf(stderr, "received array index admitted: %s (%d %d)\n", source,
              admitted, status);
      ok = false;
    }
  }
  for (size_t i = 0; i < sizeof(admitted) / sizeof(*admitted); ++i) {
    shell_tokenizer_state_t state;
    CHECK(shell_tokenizer_init(&state, admitted[i], strlen(admitted[i]), NULL));
  }
  CHECK(ok);
}

static void status_heredoc_failure_domains(void) {
  const char *const bodies[] = {"ascii", "é", "日本"};
  const char *const delimiters[] = {"END", "éEOF"};
  static const struct {
    const char *tail;
    shell_source_status_t status;
  } cases[] = {
      {":", SHELL_SOURCE_COMPLETE},
      {"cat <<", SHELL_SOURCE_INCOMPLETE},
      {"cat <<'unfinished", SHELL_SOURCE_INCOMPLETE},
      {"cat <<EO\\\n", SHELL_SOURCE_INCOMPLETE},
      {"cat <<\n", SHELL_SOURCE_INVALID},
      {"cat <<#comment", SHELL_SOURCE_INVALID},
      {"cat <<;", SHELL_SOURCE_INVALID},
      {"cat <<&& :", SHELL_SOURCE_INVALID},
      {"cat <<)", SHELL_SOURCE_INVALID},
      {"cat << < file", SHELL_SOURCE_INVALID},
      {"cat <<; cat <<'Q'\né\nQ\n", SHELL_SOURCE_INVALID},
      {"cat <<$\"END\"\npayload\nEND\n", SHELL_SOURCE_UNSUPPORTED},
      {"cat <<\nprintf é", SHELL_SOURCE_INVALID},
      {"cat <<\nprintf $'é'", SHELL_SOURCE_INVALID},
      {"cat <<\nprintf $((é))", SHELL_SOURCE_UNSUPPORTED},
  };
  for (size_t b = 0; b < sizeof(bodies) / sizeof(bodies[0]); ++b)
    for (size_t d = 0; d < sizeof(delimiters) / sizeof(delimiters[0]); ++d) {
      char source[8192];
      int prefix = snprintf(source, sizeof(source), "cat <<'%s'\n%s\n%s\n",
                            delimiters[d], bodies[b], delimiters[d]);
      CHECK(prefix > 0 && (size_t)prefix < sizeof(source));
      for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); ++c) {
        size_t tail = strlen(cases[c].tail);
        CHECK((size_t)prefix + tail < sizeof(source));
        memcpy(source + prefix, cases[c].tail, tail + 1);
        status_check(source, (size_t)prefix + tail, cases[c].status);
        if (cases[c].status == SHELL_SOURCE_INCOMPLETE)
          CHECK(status_draft.prefix_length == (uint32_t)prefix &&
                status_draft.header_count == 2 &&
                status_draft.headers[0].complete);
      }
      for (size_t count = SHELL_MAX_SUBCOMMANDS - 1;
           count <= SHELL_MAX_SUBCOMMANDS + 1; ++count) {
        size_t used = (size_t)prefix;
        memcpy(source + used, "cat ", 4);
        used += 4;
        for (size_t i = 0; i < count; ++i) {
          int written =
              snprintf(source + used, sizeof(source) - used, "<<X%zu ", i);
          CHECK(written > 0 && (size_t)written < sizeof(source) - used);
          used += (size_t)written;
        }
        source[used++] = '\n';
        status_check(source, used,
                     count < SHELL_MAX_SUBCOMMANDS ? SHELL_SOURCE_INCOMPLETE
                                                   : SHELL_SOURCE_TRUNCATED);
        /* The whole-source representation check still precedes both limits
         * and grammar. A late NUL must not become a prefix or a retry. */
        source[used++] = '\0';
        status_check(source, used, SHELL_SOURCE_INVALID_INPUT);
      }
    }
}

/* A case separator may begin with a single semicolon after a completed
 * heredoc body. At received EOF it is appendable to ;; or ;&, not invalid. */
static void status_case_heredoc_separator_prefix(void) {
  const char *prefix = "case x in a) cat <<E\nbody\nE\n;";
  status_check(prefix, strlen(prefix), SHELL_SOURCE_INCOMPLETE);
  CHECK(status_draft.invalid_at == UINT32_MAX &&
        status_draft.need == SHELL_SOURCE_NEEDS_GROUP);

  const char *complete = "case x in a) cat <<E\nbody\nE\n;; esac";
  status_check(complete, strlen(complete), SHELL_SOURCE_COMPLETE);
  status_check("echo x\n;", strlen("echo x\n;"), SHELL_SOURCE_INVALID);
  const char *pending_pipe = "case x in a) cat | ;";
  status_check(pending_pipe, strlen(pending_pipe), SHELL_SOURCE_INVALID);
  const char *pending_and = "case x in a) cat && ;";
  status_check(pending_and, strlen(pending_and), SHELL_SOURCE_INVALID);
}

/* A contained lexical view shares its parent's index, but not its EOF.
 * The same immutable delimiter declaration can have different framing in
 * those two views. A successful cached match must respect the current end. */
static void status_heredoc_cache_view_end(void) {
  static const char source[] = "cat <<E\nEX\nE\n";
  const size_t length = sizeof(source) - 1;
  const size_t body = sizeof("cat <<E\n") - 1;
  for (unsigned short_first = 0; short_first < 2; ++short_first) {
    shell_source_operation_begin(source, length);
    shell_source_pending_heredoc_t pending;
    size_t cursor = sizeof("cat <<") - 1;
    CHECK(shell_source_probe_heredoc_delimiter(source, length, &cursor,
                                               &pending) ==
          SHELL_HEREDOC_WORD_COMPLETE);
    size_t views[] = {short_first ? body + 1 : length,
                      short_first ? length : body + 1, body};
    for (size_t i = 0; i < sizeof(views) / sizeof(views[0]); ++i) {
      shell_source_heredoc_frame_t frame =
          shell_source_frame_heredoc(source, views[i], body, &pending);
      CHECK(frame.after == views[i]);
      CHECK(frame.complete == (views[i] != body));
      CHECK(frame.body_end == (views[i] == length ? body + 3 : body));
    }
    shell_source_operation_end();
  }
}

static void status_redirect_operator_boundaries(void) {
  const char *const prefixes[] = {"", "2", "{fd}"};
  const char *const invalid[] = {"<<<<x", "<<<>x", ">>&x",
                                 "<>&3",  ">><x",  "<<< >x"};
  const char *const valid[] = {"<file",   ">file",        ">>file", "<>file",
                               ">|file",  "<&0",          ">&1",    "<<<word",
                               "<<<<(:)", "> >(printf x)"};
  const char *const heads[] = {": ", "{ :; } ", "echo $(: "};
  for (size_t p = 0; p < sizeof(prefixes) / sizeof(prefixes[0]); ++p)
    for (size_t h = 0; h < sizeof(heads) / sizeof(heads[0]); ++h) {
      char source[256];
      for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        int n = snprintf(source, sizeof(source), "%s%s%s%s", heads[h],
                         prefixes[p], invalid[i], h == 2 ? ")" : "");
        CHECK(n > 0 && (size_t)n < sizeof(source));
        status_check(source, (size_t)n, SHELL_SOURCE_INVALID);
      }
      for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); ++i) {
        int n = snprintf(source, sizeof(source), "%s%s%s%s", heads[h],
                         prefixes[p], valid[i], h == 2 ? ")" : "");
        CHECK(n > 0 && (size_t)n < sizeof(source));
        status_check(source, (size_t)n, SHELL_SOURCE_COMPLETE);
        for (uint32_t j = 0; j < status_draft.header_count; ++j)
          CHECK(status_draft.headers[j].complete);
      }
    }
  const char *const received[] = {": <<<<", ": <<<>", "{ :; } <<<<",
                                  ": <<<\\\n<"};
  for (size_t i = 0; i < sizeof(received) / sizeof(received[0]); ++i) {
    status_check(received[i], strlen(received[i]), SHELL_SOURCE_INCOMPLETE);
    CHECK(status_draft.need == SHELL_SOURCE_NEEDS_SUBSTITUTION);
  }
  status_check("cat <<'Q'\né\nQ\n: <<<<x", strlen("cat <<'Q'\né\nQ\n: <<<<x"),
               SHELL_SOURCE_INVALID);
  static const struct {
    const char *source;
    shell_source_status_t status;
  } combined_append[] = {
      {">f &>>a=\"x\"", SHELL_SOURCE_INVALID},
      {">f &>>\"a=x\"", SHELL_SOURCE_COMPLETE},
  };
  for (size_t i = 0; i < sizeof(combined_append) / sizeof(*combined_append);
       ++i)
    status_check(combined_append[i].source, strlen(combined_append[i].source),
                 combined_append[i].status);
}

static void status_appendable_pipeline_and_descriptor_words(void) {
  static const struct {
    const char *source;
    shell_source_need_t need;
  } appendable[] = {
      {"x|!", SHELL_SOURCE_NEEDS_COMMAND},
      {"x|&!", SHELL_SOURCE_NEEDS_COMMAND},
      {"x|!\\\n", SHELL_SOURCE_NEEDS_COMMAND},
      {"x|&!\\\n", SHELL_SOURCE_NEEDS_COMMAND},
      {"> 2>", SHELL_SOURCE_NEEDS_SUBSTITUTION},
      {"> 2<", SHELL_SOURCE_NEEDS_SUBSTITUTION},
      {"> {fd}>", SHELL_SOURCE_NEEDS_SUBSTITUTION},
      {"> {fd}<", SHELL_SOURCE_NEEDS_SUBSTITUTION},
      {"{ :; } > 2>", SHELL_SOURCE_NEEDS_SUBSTITUTION},
      {"{ :; } > {fd}<", SHELL_SOURCE_NEEDS_SUBSTITUTION},
  };
  for (size_t i = 0; i < sizeof(appendable) / sizeof(appendable[0]); ++i) {
    status_check(appendable[i].source, strlen(appendable[i].source),
                 SHELL_SOURCE_INCOMPLETE);
    CHECK(status_draft.need == appendable[i].need);
  }

  static const char *const completed[] = {
      "x|!x",      "x|&!x",     "> 2>()",        "> 2<()",
      "> {fd}>()", "> {fd}<()", "{ :; } > 2>()", "{ :; } > {fd}<()",
  };
  for (size_t i = 0; i < sizeof(completed) / sizeof(completed[0]); ++i)
    status_check(completed[i], strlen(completed[i]), SHELL_SOURCE_COMPLETE);

  /* A separator after `!` commits its reserved role, and only a single
   * descriptor-prefixed < or > can become a process-substitution word. */
  static const char *const committed[] = {
      "x|! ", "x|&!\n", "> >>", "> <>", "> &>", "> 2> ", "> {fd}< ",
  };
  for (size_t i = 0; i < sizeof(committed) / sizeof(committed[0]); ++i)
    status_check(committed[i], strlen(committed[i]), SHELL_SOURCE_INVALID);
}

static void status_strict_unsupported_control_completeness(void) {
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  shell_parse_result_t fast;
  static const char *const incomplete[] = {
      "while",
      "until",
      "for",
      "select",
      "case",
      "while x",
      "case x in",
      "coproc",
      "coproc ",
      "coproc;",
      "coproc | x",
      "coproc )",
      "function",
      "function ",
      "function f",
      "function f x",
      "f()",
      "f() x",
      "f() {not-a-group",
      "f() [[not-a-test",
      "coproc ! x",
  };
  for (size_t i = 0; i < sizeof(incomplete) / sizeof(incomplete[0]); ++i) {
    shell_error_t error =
        shell_parse_fast(incomplete[i], strlen(incomplete[i]), &strict, &fast);
    if (error != SHELL_EPARSE)
      fprintf(stderr, "strict parser accepted unfinished control: %s\n",
              incomplete[i]);
    CHECK(error == SHELL_EPARSE && fast.status == SHELL_STATUS_ERROR);
  }

  static const char *const complete[] = {
      "while :; do :; done",
      "until :; do :; done",
      "for x in a; do :; done",
      "select x in a; do :; done",
      "case x in x) :;; esac",
      "coproc x",
      "coproc }x",
  };
  for (size_t i = 0; i < sizeof(complete) / sizeof(complete[0]); ++i)
    CHECK(shell_parse_fast(complete[i], strlen(complete[i]), &strict, &fast) ==
          SHELL_OK);

  /* Function definitions are unsupported semantically, but the control
   * classifier still distinguishes a complete declaration from a bare
   * introducer/declarator. The fast range scanner may reject the complete
   * definition later, so assert the lexical control contract directly. */
  static const char *const functions[] = {
      "function f { :; }",
      "function f () { :; }",
      "f() { :; }",
  };
  for (size_t i = 0; i < sizeof(functions) / sizeof(functions[0]); ++i)
    CHECK(shell_tokenizer_control_syntax(functions[i], strlen(functions[i])) ==
          SHELL_CONTROL_SYNTAX_COMPLETE);

  static const struct {
    const char *source;
    shell_tokenize_status_t status;
  } arrays[] = {
      {"a=([0]=x [1]+=y)", SHELL_TOKENIZE_OK},
      {"a=([0=x)", SHELL_TOKENIZE_EPARSE},
  };
  for (size_t i = 0; i < sizeof(arrays) / sizeof(*arrays); ++i) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status = shell_tokenize_commands(
        arrays[i].source, strlen(arrays[i].source), &commands, &count);
    shell_commands_free(commands, count);
    CHECK(status == arrays[i].status);
  }
}

static void case_static_patterns(void) {
  static const struct {
    const char *word, *subject;
    bool matches;
  } cases[] = {
      {"''", "", true},
      {"''", "x", false},
      {"*", "", true},
      {"\"*\"", "*", true},
      {"\\*", "x", false},
      {"pre*\"*\"", "prefix*", true},
      {"a*a", "a", false},
      {"a*a", "aa", true},
      {"release-*-linux", "release-1-linux", true},
      {"release-*-linux", "release-1-linux-x", false},
      {"pre**suffix", "presuffix", true},
      {"*\"\"*", "", true},
      {"$'\\x2a'", "*", true},
      {"$'\\xc3\\xa9'*", "éabc", true},
      {"'a|b)'", "a|b)", true},
      {"'~'", "~", true},
      {"x[", "x[", true},
      {"x[", "x", false},
      {"x*[", "xyz[", true},
      {"x*[", "xyz", false},
      {"[x\\]", "[x]", true},
      {"[\"\"]", "[]", true},
      {"[!]", "[!]", true},
  };
  unsigned char storage[32];
  shell_case_pattern_t pattern;
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    CHECK(shell_case_pattern_compile(cases[i].word, strlen(cases[i].word),
                                     storage, &pattern));
    CHECK(shell_case_pattern_matches(&pattern, cases[i].subject,
                                     strlen(cases[i].subject)) ==
          cases[i].matches);
  }
  static const char *const unsupported[] = {
      "*needle*", "a*b*c",       "*\"*\"*",     "x?",
      "[ab]",     "@(x)",        "\"$x\"",      "$(x)",
      "~",        "a=~",         "<()",         "[]a]",
      "[\"a\"]",  "[[:alpha:]]", "$'\\u00e9'*", "$'\\U000000e9'"};
  for (size_t i = 0; i < sizeof(unsupported) / sizeof(*unsupported); i++)
    CHECK(!shell_case_pattern_compile(unsupported[i], strlen(unsupported[i]),
                                      storage, &pattern));
  const char clause[] = "'*' | pre*suffix | 'two words')";
  CHECK(shell_case_clause_match(clause, 0, sizeof(clause) - 1, NULL, 0) ==
        SHELL_CASE_MAY_MATCH);
  CHECK(shell_case_clause_match(clause, 0, sizeof(clause) - 1, "presuffix",
                                9) == SHELL_CASE_MATCH);
  CHECK(shell_case_clause_match(clause, 0, sizeof(clause) - 1, "other", 5) ==
        SHELL_CASE_NO_MATCH);
  CHECK(shell_case_clause_match("x|**)", 0, 5, NULL, 0) == SHELL_CASE_MATCH);
  /* The single-star compiler remains unchanged. Clause matching additionally
   * handles separated stars without treating protected metacharacters as
   * active. */
  static const struct {
    const char *clause, *subject;
    shell_case_match_t result;
  } multiple[] = {
      {"*|a*b*c)", NULL, SHELL_CASE_MATCH},
      {"a*b*c)", NULL, SHELL_CASE_MAY_MATCH},
      {"a*b*c)", "abc", SHELL_CASE_MATCH},
      {"a*b*c)", "axbyc", SHELL_CASE_MATCH},
      {"a*b*c)", "axbycx", SHELL_CASE_NO_MATCH},
      {"a*b*a)", "aba", SHELL_CASE_MATCH},
      {"a*b*a)", "ab", SHELL_CASE_NO_MATCH},
      {"*aaaab*)", "aaaaaaaab", SHELL_CASE_MATCH},
      {"*ab*bc*)", "abc", SHELL_CASE_NO_MATCH},
      {"*ab*bc*)", "abbc", SHELL_CASE_MATCH},
      {"*a*'?'*b*)", "a?b", SHELL_CASE_MATCH},
      {"*a*'?'*b*)", "axb", SHELL_CASE_NO_MATCH},
      {"*a*\\**b*)", "a*b", SHELL_CASE_MATCH},
      {"a*''*b*c)", "abc", SHELL_CASE_MATCH},
      {"*needle*)", "éneedleé", SHELL_CASE_MATCH},
      {"*é*日本*)", "xéy日本z", SHELL_CASE_MATCH},
      {"*é*日本*)", "日本é", SHELL_CASE_NO_MATCH},
      {"*é[ab]日本*)", "xéa日本z", SHELL_CASE_MATCH},
      {"*é[ab]日本*)", "xéc日本z", SHELL_CASE_NO_MATCH},
      {"*é[ab]日本*)", NULL, SHELL_CASE_MAY_MATCH},
      {"*\xc3[ab]\xa9*)", NULL, SHELL_CASE_UNSUPPORTED_PATTERN},
      {"*log[*csv)", "system-log[2026.csv", SHELL_CASE_MATCH},
      {"entry?[)", "entry1[", SHELL_CASE_MATCH},
      {"entry?[)", "entry1{", SHELL_CASE_NO_MATCH},
      {"日本?é)", "日本xé", SHELL_CASE_MATCH},
      {"日本?é)", "日本☀é", SHELL_CASE_MAY_MATCH},
      {"*'é'*北*)", NULL, SHELL_CASE_MAY_MATCH},
      {"*\xc3*\xa9*)", NULL, SHELL_CASE_UNSUPPORTED_PATTERN},
      {"*\xff*)", "é", SHELL_CASE_UNSUPPORTED_PATTERN},
      {"*needle*)", "\xffneedle", SHELL_CASE_UNSUPPORTED_PATTERN},
      {"*|a*b*[c-e])", "abc", SHELL_CASE_UNSUPPORTED_PATTERN},
      {"a*b*?)", NULL, SHELL_CASE_MAY_MATCH},
      {"a?c)", "abc", SHELL_CASE_MATCH},
      {"a?c)", "ac", SHELL_CASE_NO_MATCH},
      {"a?c)", "abbc", SHELL_CASE_NO_MATCH},
      {"a*b*?)", "abc", SHELL_CASE_MATCH},
      {"a*b*?)", "ab", SHELL_CASE_NO_MATCH},
      {"?)", "é", SHELL_CASE_MAY_MATCH},
      {"?\?)", "é", SHELL_CASE_MAY_MATCH},
      {"??\?)", "é", SHELL_CASE_NO_MATCH},
      {"?*)", "é", SHELL_CASE_MATCH},
      {"?|é)", "é", SHELL_CASE_MATCH},
      {"?|?\?)", "é", SHELL_CASE_MATCH},
      {"??|?)", "é", SHELL_CASE_MATCH},
      {"?|???|???\?)", "é", SHELL_CASE_MAY_MATCH},
      {"?|??|[[:ascii:]])", "é", SHELL_CASE_UNSUPPORTED_PATTERN},
      {"'?'?)", "?a", SHELL_CASE_MATCH},
      {"'?'?)", "aa", SHELL_CASE_NO_MATCH},
      {"a*b*$name)", NULL, SHELL_CASE_UNSUPPORTED_PATTERN},
  };
  for (size_t i = 0; i < sizeof(multiple) / sizeof(*multiple); ++i) {
    const char *input = multiple[i].clause, *subject = multiple[i].subject;
    CHECK(shell_case_clause_match(input, 0, strlen(input), subject,
                                  subject ? strlen(subject) : 0) ==
          multiple[i].result);
  }
  char overlong[SHELL_CASE_LOCAL_BYTES + 2];
  memset(overlong, 'a', sizeof(overlong));
  overlong[0] = overlong[2] = '*';
  overlong[sizeof(overlong) - 1] = ')';
  CHECK(shell_case_clause_match(overlong, 0, sizeof(overlong), NULL, 0) ==
        SHELL_CASE_UNSUPPORTED_PATTERN);
  char long_source[2 * SHELL_CASE_LOCAL_BYTES + 5];
  unsigned char scratch[sizeof(long_source) * 2];
  for (unsigned continuations = 0; continuations < 2; ++continuations) {
    memset(long_source, '*', sizeof(long_source));
    memcpy(long_source + sizeof(long_source) - 5, "a*b?)", 5);
    if (continuations)
      for (size_t i = 0; i < sizeof(long_source) - 5; i += 2) {
        long_source[i] = '\\';
        long_source[i + 1] = '\n';
      }
    shell_source_operation_begin(long_source, sizeof(long_source));
    shell_source_workspace_scope_t ws;
    shell_source_workspace_begin(&ws, long_source, sizeof(long_source), scratch,
                                 sizeof(scratch));
    CHECK(shell_case_clause_match(long_source, 0, sizeof(long_source), "axbz",
                                  sizeof("axbz") - 1) == SHELL_CASE_MATCH);
    shell_source_workspace_end(&ws);
    shell_source_operation_end();
  }
  const char cutoff[] = "*needle*)";
  bool complete = false;
  for (size_t budget = 0; budget < 512; ++budget) {
    shell_source_operation_begin(cutoff, sizeof(cutoff) - 1);
    shell_source_work_limit(budget);
    shell_case_match_t result = shell_case_clause_match(
        cutoff, 0, sizeof(cutoff) - 1, "prefix-needle-suffix",
        sizeof("prefix-needle-suffix") - 1);
    complete = result == SHELL_CASE_MATCH;
    CHECK(complete ||
          (result == SHELL_CASE_MATCH_LIMIT && shell_source_work_exhausted()));
    shell_source_operation_end();
    if (complete)
      break;
  }
  CHECK(complete);

#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  char subject[8192];
  memset(subject, 'x', sizeof(subject));
  CHECK(shell_case_pattern_compile("x*z", 3, storage, &pattern));
  shellsplit_test_source_scan_reset();
  for (unsigned i = 0; i < 128; i++)
    CHECK(!shell_case_pattern_matches(&pattern, subject, sizeof(subject)));
  CHECK(shellsplit_test_source_scan_work() == 256);
#endif
}

static void case_substitution_boundaries(void) {
  static const char *const cases[] = {
      "(case x in x) : ;; esac)",
      "(case x in (a|'|)'|x) : ;; esac)",
      "(case x in esac)",
      "(case x in x) esac)",
      "(case x in x) ( : ) esac)",
      "(case x in x) if :; then :; fi esac)",
      "(case x in x) case y in y) : ;; esac ;; esac)",
      "(case x in x) echo $(case y in y) : ;; esac) ;; esac)",
      "(case x in x) cat <(case y in y) : ;; esac) ;; esac)",
      "(case $(case y in y) printf x ;; esac)\nin x) : ;; esac)",
      "(case x in x) cat <<'END' ;;\n) esac ;;\nEND\n*) : ;; esac)",
      "(case x in x) cat <<'END' ;; # next arm\n) esac ;;\nEND\n*) : ;; esac)",
      "(echo case x in; echo esac)",
      "(echo >&case x in; echo esac)",
      "(a=(\ncase x in); echo esac)",
      "(a=(\ncase x in $(case y in y) printf y ;; esac)); echo esac)",
      "([[ x == case ]]; case x in x) : ;; esac)",
      "(time -p case x in x) : ;; esac)",
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    size_t length = strlen(cases[i]);
    size_t after = 0;
    shell_source_operation_begin(cases[i], length);
    CHECK(shell_source_find_balanced_parentheses(cases[i], length, 0, &after));
    CHECK(after == length);
    shell_source_operation_end();
  }
}

static void case_list_grammar(void) {
  static const char *const complete[] = {
      "case x in esac",
      "case x\nin x) ;; esac",
      "case x in (a|'|)'|x) :;; esac >report",
      "case '{' in ({) :;; esac",
      "case '{' in x|{) :;; esac",
      "echo \"$(case '{' in ({) :;; esac)\"",
      "cat <(case '{' in x|{) :;; esac)",
      "case x in x) :; esac || :",
      "case x in x) ( : ) esac",
      "case x in x) if :; then :; fi esac",
      "case x in x) case y in y) : ;; esac ;; esac",
      "case x in x) cat <<'END' ;;\n) esac ;;\nEND\n*) : ;; esac",
      "cat <<'END'; case x # header\n) esac ;;\nEND\nin x) :;; esac",
      "echo $(cat <<'END'; case x\n) esac ;;\nEND\nin x) :;; esac)",
      "cat <(cat <<'END'; case x\n) esac ;;\nEND\nin x) :;; esac)",
      "echo $(case x in x) :;; esac)",
      "cat <(case x in x) :;; esac)",
      "cat <(( case x in (x) :;; esac ))",
      "cat <( ( case x in x) :;; esac ) )",
      "true | case x in esac",
      "if case x in x) :;; esac; then :; fi",
      "case x in x) : ;;& y) : ;& z) : ;; esac",
  };
  static const char *const malformed[] = {
      "case x with x) :;; esac",
      "case x in x|) :;; esac",
      "case x in x :;; esac",
      "case x in x) : && ;; esac",
      "case x in x) : >;; esac",
      "case \"$(echo | | cat)\" in x) :;; esac",
      "case x in \"$(echo | | cat)\") :;; esac",
      "case x in x) ;; esac extra",
      "case x in x) :;; esac; : |",
      "case x in x) { :;; esac",
      "echo $(case x in x) : && ;; esac)",
      "cat <(( case x in x) :;; esac ))",
      "cat >(\\\n( case x in x) :;; esac ))",
  };
  for (size_t i = 0; i < sizeof(complete) / sizeof(*complete); ++i) {
    const char *source = complete[i];
    shell_error_t error =
        shell_tokenizer_syntax_status(source, strlen(source), true);
    if (error != SHELL_OK)
      fprintf(stderr, "strict case grammar rejected: %s\n", source);
    CHECK(error == SHELL_OK);
    shell_parse_result_t fast;
    shell_limits_t limits = SHELL_LIMITS_DEFAULT;
    limits.strict_mode = true;
    error = shell_parse_fast(source, strlen(source), &limits, &fast);
    if (error != SHELL_OK)
      fprintf(stderr, "strict fast parser rejected case: %s\n", source);
    CHECK(error == SHELL_OK);
  }
  for (size_t i = 0; i < sizeof(malformed) / sizeof(*malformed); ++i) {
    const char *source = malformed[i];
    if (shell_tokenizer_syntax_status(source, strlen(source), true) !=
        SHELL_EPARSE)
      fprintf(stderr, "strict case grammar accepted: %s\n", source);
    CHECK(shell_tokenizer_syntax_status(source, strlen(source), true) ==
          SHELL_EPARSE);
  }
}

static void case_fast_projection(void) {
  const char source[] =
      "case \"$mode\" in (a|b) case x in x) printf x ;; esac ;; "
      "c) ;; *) printf default; esac";
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  limits.strict_mode = true;
  shell_parse_result_t fast;
  CHECK(shell_parse_fast(source, sizeof(source) - 1, &limits, &fast) ==
        SHELL_OK);
  CHECK(fast.count == 2 && fast.group_count == 2 &&
        fast.case_clause_count == 4);
  const shell_group_t *outer = &fast.groups[0], *inner = &fast.groups[1];
  CHECK(outer->kind == SHELL_GROUP_CASE && inner->kind == SHELL_GROUP_CASE);
  CHECK(outer->case_selector_length == 7 &&
        memcmp(source + outer->case_selector_start, "\"$mode\"", 7) == 0);
  CHECK(inner->parent == 0 && inner->role == SHELL_RANGE_ROLE_CASE &&
        inner->arm == 0 && inner->case_clause_count == 1);
  CHECK(outer->case_clause_count == 3 && outer->case_first_clause == 0);
  const shell_case_clause_t *first = &fast.case_clauses[0];
  CHECK(memcmp(source + first->patterns_start, "a|b)", 4) == 0);
  CHECK(first->next == 2 && first->first_command == 0 &&
        first->command_count == 1 && first->terminator == SHELL_CASE_END_BREAK);
  const shell_case_clause_t *empty = &fast.case_clauses[first->next];
  CHECK(empty->next == 3 && empty->first_command == 1 && !empty->command_count);
  const shell_case_clause_t *last = &fast.case_clauses[empty->next];
  CHECK(last->next == UINT16_MAX && last->first_command == 1 &&
        last->command_count == 1 &&
        last->terminator == SHELL_CASE_END_IMPLICIT);
  CHECK(fast.cmds[0].role == SHELL_RANGE_ROLE_CASE && fast.cmds[0].arm == 0 &&
        fast.cmds[1].role == SHELL_RANGE_ROLE_CASE && fast.cmds[1].arm == 2);
  CHECK(shell_parse_fast(source, sizeof(source) - 1, NULL, &fast) == SHELL_OK &&
        fast.count == 2 && fast.group_count == 2 &&
        fast.case_clause_count == 4);

  const char pipeline[] =
      "case x in a|b) : ;; x) printf x | cat ;; esac || printf error";
  CHECK(shell_parse_fast(pipeline, sizeof(pipeline) - 1, &limits, &fast) ==
        SHELL_OK);
  CHECK(fast.count == 4 && fast.group_count == 1);
  shell_pipeline_index_t index;
  shell_pipeline_index_build(pipeline, sizeof(pipeline) - 1, &fast, &index);
  CHECK(index.range_connector[0] == SHELL_TYPE_SIMPLE);
  CHECK(index.range_connector[1] == SHELL_TYPE_SIMPLE);
  CHECK(index.range_connector[2] == SHELL_TYPE_PIPELINE);
  CHECK(index.group_successor[0] == SHELL_TYPE_OR &&
        index.range_connector[3] == SHELL_TYPE_OR);

  shell_processed_commands_t processed;
  CHECK(shell_process_commands(source, sizeof(source) - 1, NULL, &processed) ==
        SHELL_PROCESS_OK);
  CHECK(processed.command_count == 2 && processed.group_count == 2 &&
        processed.case_clause_count == 4 &&
        processed.case_clauses[2].command_count == 0);
  CHECK(strcmp(processed.commands[0].original_command, "printf x") == 0);
  shell_processed_commands_free(&processed);

  static const struct {
    const char *source;
    shell_pipe_mode_t mode;
  } empty_case_pipeline[] = {
      {": | case x in esac", SHELL_PIPE_MODE_STDOUT},
      {": |& case x in esac", SHELL_PIPE_MODE_STDOUT_AND_STDERR},
      {"case x in x) : | case x in esac;; esac", SHELL_PIPE_MODE_STDOUT},
  };
  for (size_t i = 0;
       i < sizeof(empty_case_pipeline) / sizeof(*empty_case_pipeline); i++) {
    const char *input = empty_case_pipeline[i].source;
    size_t input_length = strlen(input);
    CHECK(shell_process_commands(input, input_length, NULL, &processed) ==
          SHELL_PROCESS_OK);
    CHECK(
        processed.command_count == 1 && processed.commands[0].has_pipe_output &&
        processed.commands[0].pipe_output_mode == empty_case_pipeline[i].mode);
    shell_processed_commands_free(&processed);

    shell_command_info_t *flat = NULL;
    size_t flat_count = 0;
    CHECK(shell_process_command(input, input_length, NULL, &flat,
                                &flat_count) == SHELL_PROCESS_OK);
    CHECK(flat_count == 1 && flat[0].has_pipe_output &&
          flat[0].pipe_output_mode == empty_case_pipeline[i].mode);
    shell_command_infos_free(flat, flat_count);
  }
}

static void case_sequences(void) {
  const char tokenized[] = "case x in x|y) printf x ;; esac";
  shell_command_t *records = NULL;
  size_t records_count = 0;
  CHECK(shell_tokenize_commands(tokenized, sizeof(tokenized) - 1, &records,
                                &records_count) == SHELL_TOKENIZE_OK);
  CHECK(records_count == 1 && records[0].has_case && records[0].token_count &&
        records[0].tokens[0].length == 6 &&
        !memcmp(records[0].tokens[0].start, "printf", 6));
  for (size_t i = 0; i < records[0].token_count; i++)
    CHECK(records[0].tokens[i].type != SHELL_TOKEN_PIPE);
  shell_commands_free(records, records_count);
  const char tokenized_empty[] = "case x in esac";
  CHECK(shell_tokenize_commands(tokenized_empty, sizeof(tokenized_empty) - 1,
                                &records,
                                &records_count) == SHELL_TOKENIZE_OK &&
        !records && !records_count);

  const char source[] =
      "case \"$(printf selector)\" in (x|y) echo first ;; *) true ;; esac";
  shell_netstring_buffer_t raw = {0}, types = {0};
  size_t stages;
  CHECK(shell_build_anomaly_netseqs_buffer(source, sizeof(source) - 1, NULL,
                                           &raw, &types,
                                           &stages) == SHELL_PROCESS_OK);
  CHECK(stages == 3 && types.length &&
        raw.length == strlen("6:printf,4:echo,4:true,") &&
        !memcmp(raw.data, "6:printf,4:echo,4:true,", raw.length));
  shell_netstring_buffer_free(&raw);
  shell_netstring_buffer_free(&types);
  bool features = false;
  CHECK(shell_build_netargv_sequence_buffer(source, sizeof(source) - 1, NULL,
                                            &raw, &stages,
                                            &features) == SHELL_PROCESS_OK);
  CHECK(stages == 2 && features && !strstr((const char *)raw.data, "selector"));
  shell_netstring_buffer_free(&raw);
  shell_abstract_command_t *abstract = NULL;
  CHECK(shell_abstract_command_parse(source, sizeof(source) - 1, &abstract) ==
        SHELL_ABSTRACT_OK);
  shell_abstract_command_free(abstract);
  shell_transformed_command_t **transformed = NULL;
  size_t transformed_count;
  CHECK(shell_transform_command_line(source, sizeof(source) - 1, NULL,
                                     &transformed,
                                     &transformed_count) == SHELL_TRANSFORM_OK);
  CHECK(transformed_count == 2);
  shell_transformed_command_list_free(transformed, transformed_count);
  const char empty[] = "case x in esac";
  CHECK(shell_transform_command_line(empty, sizeof(empty) - 1, NULL,
                                     &transformed, &transformed_count) ==
            SHELL_TRANSFORM_OK &&
        transformed == NULL && transformed_count == 0);

  static const struct {
    const char *source, *expected;
    size_t count;
  } case_redirects[] = {
      {"case \"$(printf x)\" in esac >\"$(echo report)\"", "6:printf,4:echo,",
       2},
      {"case \"$(printf x)\" in x) true ;; esac >\"$(echo report)\"",
       "6:printf,4:true,4:echo,", 3},
      {"case \"$(printf x)\" in x) true ;; esac >\"$(echo report)\"\n",
       "6:printf,4:true,4:echo,", 3},
      {"case \"$(printf x)\" in x) true ;; esac >\"$(echo report)\";",
       "6:printf,4:true,4:echo,", 3},
      {"true; case x in esac >\"$(echo report)\"; false",
       "4:true,4:echo,5:false,", 3},
      {"cat <<A; case x in esac <<B\n$(echo a)\nA\n$(printf b)\nB\nfalse",
       "4:echo,3:cat,6:printf,5:false,", 4},
  };
  for (size_t i = 0; i < sizeof(case_redirects) / sizeof(*case_redirects);
       i++) {
    const char *text = case_redirects[i].source;
    const char *expected = case_redirects[i].expected;
    CHECK(shell_build_anomaly_netseqs_buffer(text, strlen(text), NULL, &raw,
                                             &types,
                                             &stages) == SHELL_PROCESS_OK);
    CHECK(stages == case_redirects[i].count && types.length &&
          raw.length == strlen(expected) &&
          !memcmp(raw.data, expected, raw.length));
    shell_netstring_buffer_free(&raw);
    shell_netstring_buffer_free(&types);
  }

  const char mixed[] = "true; case x in esac >\"$(echo report)\"; false";
  CHECK(shell_build_netargv_sequence_buffer(mixed, sizeof(mixed) - 1, NULL,
                                            &raw, &stages,
                                            &features) == SHELL_PROCESS_OK);
  CHECK(stages == 2 && features &&
        raw.length == strlen("7:4:true,,8:5:false,,") &&
        !memcmp(raw.data, "7:4:true,,8:5:false,,", raw.length));
  shell_netstring_buffer_free(&raw);
  CHECK(shell_transform_command_line(mixed, sizeof(mixed) - 1, NULL,
                                     &transformed,
                                     &transformed_count) == SHELL_TRANSFORM_OK);
  CHECK(transformed_count == 2);
  shell_transformed_command_list_free(transformed, transformed_count);

  static const char *const empty_arm_sources[] = {
      "case y in x) ;; y) printf y ;; esac",
      "case y in y) ;; esac | printf y",
      "case y in y) ;; esac; printf y",
  };
  for (size_t i = 0; i < sizeof(empty_arm_sources) / sizeof(*empty_arm_sources);
       i++) {
    const char *text = empty_arm_sources[i];
    size_t length = strlen(text);
    CHECK(shell_build_netargv_sequence_buffer(text, length, NULL, &raw, &stages,
                                              &features) == SHELL_PROCESS_OK);
    CHECK(stages == 1 && features &&
          raw.length == strlen("13:6:printf,1:y,,") &&
          !memcmp(raw.data, "13:6:printf,1:y,,", raw.length));
    shell_netstring_buffer_free(&raw);
    CHECK(shell_build_anomaly_netseqs_buffer(text, length, NULL, &raw, &types,
                                             &stages) == SHELL_PROCESS_OK);
    CHECK(stages == 1 && raw.length == strlen("6:printf,") &&
          !memcmp(raw.data, "6:printf,", raw.length) && types.length);
    shell_netstring_buffer_free(&raw);
    shell_netstring_buffer_free(&types);
    CHECK(shell_transform_command_line(text, length, NULL, &transformed,
                                       &transformed_count) ==
          SHELL_TRANSFORM_OK);
    CHECK(transformed_count == 1);
    shell_transformed_command_list_free(transformed, transformed_count);
  }
}

/* Every received prefix of an admitted source has a known append completion.
 * Include physical continuations at both case grammar boundaries. */
static void case_append_completion(void) {
  static const char *const complete[] = {
      "case x in x) ;; esac",
      "case x in x) ;\\\n; esac",
      "case x \\\nin esac",
      "case x i\\\nn esac",
      "case x in\\\n esac",
      "echo $(case x in x) ;\\\n; esac)",
      "{ case x in x) ;; esac; }",
      "(case x in x) ;; esac)",
      "if case x in x) ;; esac; then :; fi",
      "case x in x) case y in y) ;; esac ;; esac",
  };
  for (size_t i = 0; i < sizeof(complete) / sizeof(*complete); ++i) {
    size_t length = strlen(complete[i]);
    CHECK(shell_parse_draft(complete[i], length, NULL, &status_draft) ==
          SHELL_SOURCE_COMPLETE);
    for (size_t end = 0; end < length; ++end) {
      shell_source_status_t status =
          shell_parse_draft(complete[i], end, NULL, &status_draft);
      if (status == SHELL_SOURCE_INVALID)
        fprintf(stderr, "false INVALID case prefix: %.*s\n", (int)end,
                complete[i]);
      CHECK(status != SHELL_SOURCE_INVALID);
    }
  }
  static const char *const incomplete[] = {
      "case x in x) ;", "case x in x) ;\\", "case x in x) ;\\\n",
      "case x \\",      "case x i\\",       "case x in\\",
  };
  for (size_t i = 0; i < sizeof(incomplete) / sizeof(*incomplete); ++i) {
    CHECK(shell_parse_draft(incomplete[i], strlen(incomplete[i]), NULL,
                            &status_draft) == SHELL_SOURCE_INCOMPLETE);
    CHECK(status_draft.invalid_at == UINT32_MAX &&
          status_draft.need != SHELL_SOURCE_NEEDS_NONE);
  }
  static const char *const invalid[] = {
      "case x in x) ; ",   "case x in x) ;\\\n ", "case x in x) : && ;",
      "case x in x) : >;", "case x ix\\",         "case x inx\\",
      "case x i\\x",
  };
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i)
    CHECK(shell_parse_draft(invalid[i], strlen(invalid[i]), NULL,
                            &status_draft) == SHELL_SOURCE_INVALID);
}

static void case_draft_projection(void) {
  const char complete[] =
      "case \"$(printf x)\" in ''|x) : ;; *) ;; esac >report";
  CHECK(shell_parse_draft(complete, sizeof(complete) - 1, NULL,
                          &status_draft) == SHELL_SOURCE_COMPLETE);
  CHECK(status_draft.header_count == 3 &&
        status_draft.prefix.case_clause_count == 2);
  const shell_source_header_t *group = &status_draft.headers[0];
  CHECK(group->kind == SHELL_COMMAND_GROUP && group->complete &&
        group->word_count == 0 && group->redirect_count == 1);
  CHECK(group->case_selector.start == 5 && group->case_selector.length == 13);
  CHECK(status_draft.headers[1].group_depth == 1 &&
        status_draft.headers[1].role == SHELL_RANGE_ROLE_NONE);
  CHECK(status_draft.headers[2].group_depth == 1 &&
        status_draft.headers[2].role == SHELL_RANGE_ROLE_CASE);

  const char incomplete[] = "echo before; case x in x) : ;; y|";
  CHECK(shell_parse_draft(incomplete, sizeof(incomplete) - 1, NULL,
                          &status_draft) == SHELL_SOURCE_INCOMPLETE);
  CHECK(status_draft.need == SHELL_SOURCE_NEEDS_GROUP &&
        status_draft.prefix_length == strlen("echo before;"));
  CHECK(!status_draft.headers[1].complete && status_draft.headers[2].complete);

  const char open_selector[] = "case \"$(printf x; printf y";
  CHECK(shell_parse_draft(open_selector, sizeof(open_selector) - 1, NULL,
                          &status_draft) == SHELL_SOURCE_INCOMPLETE);
  CHECK(status_draft.header_count == 3 && !status_draft.headers[0].complete &&
        status_draft.headers[0].case_selector.length ==
            sizeof(open_selector) - 6);

  const char deferred[] = "cat <<'END'; case x\n) esac ;;\nEND\nin x) :;; esac";
  CHECK(shell_parse_draft(deferred, sizeof(deferred) - 1, NULL,
                          &status_draft) == SHELL_SOURCE_COMPLETE);
  CHECK(status_draft.header_count == 3 && status_draft.heredoc_count == 1 &&
        status_draft.heredocs[0].header == 0 &&
        status_draft.heredocs[0].complete &&
        status_draft.heredocs[0].content.value_len == strlen(") esac ;;\n") &&
        status_draft.headers[1].case_selector.length == 1);

  const char partial_document[] = "cat <<'END'; case x\n) esac ;;\n";
  CHECK(shell_parse_draft(partial_document, sizeof(partial_document) - 1, NULL,
                          &status_draft) == SHELL_SOURCE_INCOMPLETE);
  CHECK(status_draft.need == SHELL_SOURCE_NEEDS_HEREDOC_BODY &&
        status_draft.heredoc_count == 1 &&
        status_draft.heredocs[0].body_started &&
        !status_draft.heredocs[0].complete);

  static const struct {
    const char *source;
    shell_source_status_t expected;
  } cases[] = {
      {"case x in x|) : ;; esac", SHELL_SOURCE_INVALID},
      {"case x in x) : && ;; esac", SHELL_SOURCE_INVALID},
      {"case x in x) : ;& esac", SHELL_SOURCE_COMPLETE},
      {"case x in x) : ;;& y) : ;; esac", SHELL_SOURCE_COMPLETE},
      {"case x in x) : | ;& y) : ;; esac", SHELL_SOURCE_INVALID},
      {"[[ file1.txt == file?.txt ]]", SHELL_SOURCE_COMPLETE},
      {"[[ file1.txt == file?*.txt ]]", SHELL_SOURCE_COMPLETE},
      {"[[ file1.txt == *file?*.txt ]]", SHELL_SOURCE_COMPLETE},
      {"[[ file1.txt == *file[12]*.txt ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [[:alpha:]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [[:alpha:]0-9_] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [![:alpha:][:digit:]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [[:alpha:]] ", SHELL_SOURCE_INCOMPLETE},
      {"[[ a == [[:alpha:]] && x y ]]", SHELL_SOURCE_INVALID},
      {"[[ a == [[:'alpha':]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == [[:alpha:]-z] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == [[:alpha:] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == [[:alpha:][:unknown:]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"case x in [[:ascii:]]) :;; esac", SHELL_SOURCE_UNSUPPORTED},
      {"[[ file1.txt == file[0-9].txt ]]", SHELL_SOURCE_COMPLETE},
      {"[[ file1.txt == file[!23].txt ]]", SHELL_SOURCE_COMPLETE},
      {"[[ file1.txt == file[^23].txt ]]", SHELL_SOURCE_COMPLETE},
      {"[[ file1.txt == file[!2-3].txt ]]", SHELL_SOURCE_COMPLETE},
      {"[[ file1.txt == file[0-9].txt ", SHELL_SOURCE_INCOMPLETE},
      {"[[ x == [éö] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [!日本] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [$'\\xc3\\xa9'] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [é] ", SHELL_SOURCE_INCOMPLETE},
      {"[[ x == [é] && x y ]]", SHELL_SOURCE_INVALID},
      {"[[ x == [é-z] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [z-'é'] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [α-ω] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [😀-😃] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [é-ö] ", SHELL_SOURCE_INCOMPLETE},
      {"[[ x == [é-ö] && x y ]]", SHELL_SOURCE_INVALID},
      {"[[ x == [é-ö-z] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [é-[:alpha:]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [a-$'\\xc3'] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [é]é ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [ab][ ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [ab][abc ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [ab][* ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [ab][? ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [ab][abc\\] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == é[ab][ ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [ab][ ", SHELL_SOURCE_INCOMPLETE},
      {"[[ x == [ab][ && x y ]]", SHELL_SOURCE_INVALID},
      {"[[ x == [ab][a- ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [ab][[: ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [ab][] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [ab][!] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [ab][^]? ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [ab][]* ", SHELL_SOURCE_INCOMPLETE},
      {"[[ x == [ab][!] && x y ]]", SHELL_SOURCE_INVALID},
      {"[[ x == [ab][]a-b ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [ab][!][[: ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [ab][][a-b-c] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [ab][a-b-c] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [ab][\"$value\" ]]", SHELL_SOURCE_UNSUPPORTED},
      {"case x in [ab][) :;; esac", SHELL_SOURCE_COMPLETE},
      {"[[ x == é[ab] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [ab]日本 ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == $'\\xc3\\xa9'[ab] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == é[ab] ", SHELL_SOURCE_INCOMPLETE},
      {"[[ x == é[ab] && x y ]]", SHELL_SOURCE_INVALID},
      {"[[ x == $'\\xc3'[ab] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [ab]$'\\xff' ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == $'\\u00e9'[ab] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == é[ab]$value ]]", SHELL_SOURCE_UNSUPPORTED},
      {"case x in é[ab]) :;; esac", SHELL_SOURCE_COMPLETE},
      {"[[ x == [$'\\xc3'] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [$'\\u00e9'] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"case x in [é]) :;; esac", SHELL_SOURCE_COMPLETE},
      {"[[ a == [z-a] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [!z-a_] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [[.z.]-[.a.]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [z-a] ", SHELL_SOURCE_INCOMPLETE},
      {"[[ a == [z-a] && x y ]]", SHELL_SOURCE_INVALID},
      {"[[ a == [z-a-b] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"case x in [z-a]) :;; esac", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == [A-z] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [0-Z] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [0-z] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == ['A'-\"z\"] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [a-z0-A] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [[:digit:]A-z_] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [0-z] ", SHELL_SOURCE_INCOMPLETE},
      {"[[ a == [0-z] && x y ]]", SHELL_SOURCE_INVALID},
      {"[[ a == [Z-0] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [A-_] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [' '-!] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [z-\\|] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [$'\\x2e'-$'\\x3a'] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [!*-?] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [a-z.-:[:digit:]_] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [.-:] ", SHELL_SOURCE_INCOMPLETE},
      {"[[ a == [.-:] && x y ]]", SHELL_SOURCE_INVALID},
      {"[[ a == [A-|] ]]", SHELL_SOURCE_INVALID},
      {"[[ a == [A- ] ]]", SHELL_SOURCE_INVALID},
      {"[[ a == [:-.] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [.-:-@] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == [A-']'] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [']'-z] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == ['['-']'] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == ['-'-'-'] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [\\[-z] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [!\\]-z] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [$'\\x5c'-z] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [A-'['[:alpha:]'!'-'-'] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [']'-z] ", SHELL_SOURCE_INCOMPLETE},
      {"[[ a == [']'-z] && x y ]]", SHELL_SOURCE_INVALID},
      {"[[ a == [A-[] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == []-z] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == [--z] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == [']'-'['] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == ['-'-A-z] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == [A-']'[:unknown:]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"case x in [A-']']) :;; esac", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == [A-'['] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [A-'\\'] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [' '-$'\\x7f'] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [$'\\x7f'-' '] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [$'\\x01'-$'\\xff'] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == [' '-\"$end\"] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"case x in [.-:]) :;; esac", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == [_-z] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [0-A-z] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == [A-z[:unknown:]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == [0-\"$end\"] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"case x in [A-z]) :;; esac", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == [a-zA-Z0-9_] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [a-zA-Z0-9_] ", SHELL_SOURCE_INCOMPLETE},
      {"[[ a == [a-zA-Z0-9_] && x y ]]", SHELL_SOURCE_INVALID},
      {"[[ a == [a-b-c] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == [a-zZ-A] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [a-z[:unknown:]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"case x in [a-zA-Z0-9_]) :;; esac", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == ['a'-z] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [a-\"z\"] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [\\a-\\z] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ 5 == [$'\\x30'-$'\\x39'] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == ['a'-'z'] ", SHELL_SOURCE_INCOMPLETE},
      {"[[ a == ['a'-'z'] && x y ]]", SHELL_SOURCE_INVALID},
      {"[[ a == ['z'-a] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [a-'Z'] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == ['a'-'b'-'c'] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == ['a'-\"$end\"] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"case x in ['a'-'z']) :;; esac", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == [a-z] && x y ]]", SHELL_SOURCE_INVALID},
      {"case x in [a-z]) :;; esac", SHELL_SOURCE_UNSUPPORTED},
      {"[[ file1.txt == file['!'23].txt ]]", SHELL_SOURCE_COMPLETE},
      {"[[ '^' == [\\^] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ '!' == [!!] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ '!' == [a!] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ '/' == [/] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ ' ' == [' '] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ '\\' == [\\\\] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ '(' == [\\(] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ '|' == [\\|] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ '$' == ['$('] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [$'\\t'] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [$'\\n'] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [$'\\x7f'] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [a-\\/] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ $'\\t' == [$'\\t\\n\\r'] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ $'\\n' == ['\n'] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ $'\\t' == ['\t'] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [$'\\x01'] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [$'\\t'] ", SHELL_SOURCE_INCOMPLETE},
      {"[[ a == [$'\\t'] && x y ]]", SHELL_SOURCE_INVALID},
      {"[[ a == [$'\\t'-z] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [$'\\x01'-$'\\x7f'] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [!$'\\t'-$'\\r'] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == ['\t'-'\n'] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [$'\\t'-z] ", SHELL_SOURCE_INCOMPLETE},
      {"[[ a == [$'\\t'-z] && x y ]]", SHELL_SOURCE_INVALID},
      {"[[ a == [$'\\r'-$'\\t'] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [$'\\t'-$'\\r'-z] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == [$'\\t'-\"$end\"] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == ['\001'-z] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == [' '-'\177'] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"case x in [$'\\t'-z]) :;; esac", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == [$'\\xff'] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == [\r] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == ['\001'] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == ['\177'] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == [$'\\t'\"$value\"] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"case x in [$'\\t']) :;; esac", SHELL_SOURCE_COMPLETE},
      {"[[ a == [/-@] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ a == [@(x|y)] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == [\"$value\"/] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == [$(printf a)/] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ ' ' == [ ] ]]", SHELL_SOURCE_INVALID},
      {"[[ '|' == [|] ]]", SHELL_SOURCE_INVALID},
      {"[[ ' ' == [' '] ", SHELL_SOURCE_INCOMPLETE},
      {"case x in [/@%]) :;; esac", SHELL_SOURCE_COMPLETE},
      {"[[ . == [.] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ : == [:] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ = == [=] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ . == [.:=] ", SHELL_SOURCE_INCOMPLETE},
      {"[[ : == [\\[:a] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ . == [[\".\"] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [a['':unknown:]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [a[\\\n.ab.]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [a[=a=]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [a[=ab=]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [.-:] ]]", SHELL_SOURCE_COMPLETE},
      {"case x in [.:=]) : ;; esac", SHELL_SOURCE_COMPLETE},
      {"[[ '[' == [[] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ '[' == [![] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ '[' == [a\\[] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ '[' == ['['] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ ']' == [][] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ '[' == [[] ", SHELL_SOURCE_INCOMPLETE},
      {"[[ x == [a-[] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [a[:unknown:]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [[.a.]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [![.a.]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [[.a.][.b.]_] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [[.a''.]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [[.a\\\n.]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [[.a.]] ", SHELL_SOURCE_INCOMPLETE},
      {"[[ x == [[.a.]] && x y ]]", SHELL_SOURCE_INVALID},
      {"[[ x == [[.ab.]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ ' ' == [[.space.]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [[.hyphen-minus.][.tab.]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [[.sp''ace.]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [[.sp\\\nace.]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [[.space.]] ", SHELL_SOURCE_INCOMPLETE},
      {"[[ x == [[.space.]] && x y ]]", SHELL_SOURCE_INVALID},
      {"[[ x == [[.unknown.]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [[.NUL.]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [[.sp'ace'.]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [[.space.]-[.tab.]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [a-[.space.]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [[=space=]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [![=tab=][=space=]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [[:alpha:][=hyphen-minus=]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [[=sp''ace=]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [[=sp\\\nace=]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [[=space=]] ", SHELL_SOURCE_INCOMPLETE},
      {"[[ x == [[=space=]] && x y ]]", SHELL_SOURCE_INVALID},
      {"[[ x == [[=unknown=]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [[=NUL=]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [[=sp'ace'=]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [[=space=]-z] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [a-[=space=]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == \"$value\"[[=space=]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"case x in [[=space=]]) :;; esac", SHELL_SOURCE_COMPLETE},
      {"[[ x == \"$value\"[[.space.]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"case x in [[.space.]]) :;; esac", SHELL_SOURCE_COMPLETE},
      {"[[ x == [[..]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [[.a.] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [[.'a'.]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [[.a\\.]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [[.a.]-z] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [a-[.z.]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [[.a.]-[.z.]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [[.space.]-[.DEL.]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [[.a.]-[.z.]] ", SHELL_SOURCE_INCOMPLETE},
      {"[[ x == [[.a.]-[.z.]] && x y ]]", SHELL_SOURCE_INVALID},
      {"[[ x == [[.a.]-[.b.]-z] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [[.a.]-[.unknown.]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [[.a.]-[:alpha:]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [[.a.]-[=z=]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [[.z.]-a] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [z-[.b.]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == \"$value\"[[.a.]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"case x in [[.a.]]) :;; esac", SHELL_SOURCE_COMPLETE},
      {"[[ x == [[=a=]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [![=a=]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [a-z[:alpha:][=1=]_] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [[=a''=]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [[=a\\\n=]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [[=a=]] ", SHELL_SOURCE_INCOMPLETE},
      {"[[ x == [[=a=]] && x y ]]", SHELL_SOURCE_INVALID},
      {"[[ x == [[=ab=]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [[=.=]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [[.*.]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ '$]' == [[.$.]][[.right-square-bracket.]] ]]",
       SHELL_SOURCE_COMPLETE},
      {"[[ x == [[.[.]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [[.].]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ a == [[.a.][.[.]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [[=[=]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [[=]=]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [[./.]-[.:.]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x == [[.*.]] ", SHELL_SOURCE_INCOMPLETE},
      {"[[ x == [[=.=]] && x y ]]", SHELL_SOURCE_INVALID},
      {"[[ x == [[.'?'.]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [[='.'=]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [[=.=]-z] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [a-[=.=]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [[./.]-[.:.]-z] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == \"$value\"[[.*.]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"case x in [[.*.]]) :;; esac", SHELL_SOURCE_COMPLETE},
      {"[[ x == [[==]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [[=a=] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [[='a'=]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [[=a\\=]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [[=a=]-z] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [a-[=b=]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == \"$value\"[[=a=]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"case x in [[=a=]]) :;; esac", SHELL_SOURCE_COMPLETE},
      {"[[ ']' == []] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ ']' == [!]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ ']' == [a\\]] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ ']' == [']'] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ '[]' == [] ]]", SHELL_SOURCE_COMPLETE},
      {"[[ ']' == []] ", SHELL_SOURCE_INCOMPLETE},
      {"[[ x == []-a] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x == [][:unknown:]] ]]", SHELL_SOURCE_UNSUPPORTED},
      {"case x in [[]) : ;; esac", SHELL_SOURCE_COMPLETE},
      {"case x in []]) : ;; esac", SHELL_SOURCE_COMPLETE},
      {"[[ '!' == [!a-^] ]]", SHELL_SOURCE_COMPLETE},
      {"case x in [!ab]) : ;; esac", SHELL_SOURCE_COMPLETE},
      {"case x in ['!']) : ;; esac", SHELL_SOURCE_COMPLETE},
      {"[[ x == ? || ( x ) ]]", SHELL_SOURCE_COMPLETE},
      {"case x in ?) : ;; esac", SHELL_SOURCE_COMPLETE},
      {"case x in ?*) : ;; esac", SHELL_SOURCE_COMPLETE},
      {"case x in *x*) : ;; esac", SHELL_SOURCE_COMPLETE},
      {"case x in \"$pattern\") : ;; esac", SHELL_SOURCE_UNSUPPORTED},
      {"case \"$@\" in *) : ;; esac", SHELL_SOURCE_UNSUPPORTED},
      {"case \"${a[0]}\" in *) : ;; esac", SHELL_SOURCE_UNSUPPORTED},
      {"case \"${#@}\" in *) : ;; esac", SHELL_SOURCE_COMPLETE},
      {"case x i", SHELL_SOURCE_INCOMPLETE},
      {"case x\nin esac", SHELL_SOURCE_COMPLETE},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++)
    CHECK(shell_parse_draft(cases[i].source, strlen(cases[i].source), NULL,
                            &status_draft) == cases[i].expected);
}

typedef struct {
  const char *payload;
  size_t size;
  unsigned calls;
} case_resolver_fixture_t;

static shell_expand_status_t
case_resolver(const shell_expand_word_request_t *request, const char **netargv,
              size_t *length, void *context) {
  case_resolver_fixture_t *fixture = context;
  CHECK(request->purpose == SHELL_EXPAND_WORD_CASE_SUBJECT &&
        request->word_offset == 5 && request->word_length == 7 &&
        request->owner_offset == 0 &&
        request->owner_length == request->source_length);
  fixture->calls++;
  *netargv = fixture->payload;
  *length = fixture->size;
  return SHELL_EXPAND_RESOLVED;
}

static void case_resolver_scalar_contract(void) {
  const char source[] = "case \"$mode\" in esac";
  static const case_resolver_fixture_t cases[] = {
      {"0:,", 3, 0},    {"1:x,", 4, 0},  {"", 0, 0},
      {"0:,0:,", 6, 0}, {"1:\0,", 4, 0},
  };
  size_t size;
  CHECK(shell_expand_cache_size(sizeof(source) - 1, &size));
  size += shell_dep_workspace_alignment();
  void *workspace = malloc(size);
  CHECK(workspace);
  shell_dep_expand_request_t request = {
      .word = source + 5,
      .word_length = 7,
      .owner = source,
      .owner_length = sizeof(source) - 1,
      .purpose = SHELL_EXPAND_WORD_CASE_SUBJECT,
      .eligible = true,
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    case_resolver_fixture_t fixture = cases[i];
    shell_expand_cache_t cache;
    void *remainder;
    size_t remainder_size;
    CHECK(shell_expand_cache_init(case_resolver, &fixture, source,
                                  sizeof(source) - 1, false, workspace, size,
                                  &cache, &remainder, &remainder_size));
    const shell_dep_word_value_t *value =
        shell_expand_resolve(&request, &cache);
    CHECK(fixture.calls == 1);
    if (i < 2) {
      CHECK(value && value->resolved && value->first_length == i);
      CHECK(shell_expand_resolve(&request, &cache) == value &&
            fixture.calls == 1);
    } else {
      CHECK(!value && cache.error == SHELL_DEP_EEXPAND);
    }
  }
  case_resolver_fixture_t fixture = {"1:x,", 4, 0};
  shell_expand_cache_t cache;
  void *remainder;
  size_t remainder_size;
  CHECK(shell_expand_cache_init(case_resolver, &fixture, source,
                                sizeof(source) - 1, false, workspace, size,
                                &cache, &remainder, &remainder_size));
  shell_source_operation_begin(source, sizeof(source) - 1);
  shell_source_work_limit(0);
  CHECK(!shell_expand_resolve(&request, &cache) && fixture.calls == 0 &&
        cache.error == SHELL_DEP_ETRUNC &&
        !shell_expand_lookup(&cache, request.word));
  shell_source_operation_end();
  free(workspace);
}

/* A resolution failure is terminal for the cache, even if an enclosing
 * analysis attempts to revisit a word or asks for another word. The cache's
 * first error and callback at-most-once contract must survive those requests.
 */
static shell_expand_status_t
cache_failure_resolver(const shell_expand_word_request_t *request,
                       const char **netargv, size_t *length, void *context) {
  case_resolver_fixture_t *fixture = context;
  CHECK(request->purpose == SHELL_EXPAND_WORD_ARGUMENT);
  ++fixture->calls;
  *netargv = fixture->payload;
  *length = fixture->size;
  return SHELL_EXPAND_RESOLVED;
}

static void source_expansion_cache_failure(void) {
  static const char source[] = "echo $x $y";
  size_t length = sizeof source - 1, size;
  CHECK(shell_expand_cache_size(length, &size));
  void *workspace = malloc(size);
  CHECK(workspace);
  shell_expand_cache_t cache;
  void *tail;
  size_t tail_size;
  shell_dep_expand_request_t request = {.word = source + 5,
                                        .word_length = 2,
                                        .owner = source,
                                        .owner_length = length,
                                        .purpose = SHELL_EXPAND_WORD_ARGUMENT,
                                        .eligible = true};
  case_resolver_fixture_t fixture = {"bad", 3, 0};
  CHECK(shell_expand_cache_init(cache_failure_resolver, &fixture, source,
                                length, false, workspace, size, &cache, &tail,
                                &tail_size));
  CHECK(!shell_expand_resolve(&request, &cache));
  CHECK(cache.error == SHELL_DEP_EEXPAND && fixture.calls == 1 &&
        !cache.count && !shell_expand_lookup(&cache, request.word));
  /* A subsequent callback would return valid bytes. It must not be invoked. */
  fixture.payload = "1:x,";
  fixture.size = 4;
  CHECK(!shell_expand_resolve(&request, &cache));
  request.word = source + 8;
  CHECK(!shell_expand_resolve(&request, &cache));
  CHECK(cache.error == SHELL_DEP_EEXPAND && fixture.calls == 1 &&
        !cache.count && !shell_expand_lookup(&cache, request.word));

  /* A fresh cache can resolve normally. Resource failure must take
   * precedence over a previously successful cached value. */
  for (unsigned structural = 0; structural < 2; ++structural) {
    fixture.calls = 0;
    CHECK(shell_expand_cache_init(cache_failure_resolver, &fixture, source,
                                  length, false, workspace, size, &cache, &tail,
                                  &tail_size));
    CHECK(!tail_size && (uintptr_t)tail % shell_dep_workspace_alignment() == 0);
    SHELL_SOURCE_INLINE_STORAGE(storage);
    SHELL_SOURCE_OPERATION_BEGIN(storage, source, length);
    const shell_dep_word_value_t *value =
        shell_expand_resolve(&request, &cache);
    CHECK(value && value->resolved && fixture.calls == 1);
    CHECK(shell_expand_resolve(&request, &cache) == value &&
          fixture.calls == 1);
    if (structural)
      shell_source_structural_fail();
    else
      shell_source_work_fail();
    CHECK(!shell_expand_resolve(&request, &cache));
    CHECK(cache.error == SHELL_DEP_ETRUNC && fixture.calls == 1 &&
          cache.count == 1);
    shell_source_operation_end();
  }
  /* Exact advertised storage leaves an aligned empty tail; shorter storage
   * must not be partitioned. Check both offset-table alignment residues. */
  free(workspace);
  for (size_t n = 0; n < length; ++n) {
    CHECK(shell_expand_cache_size(n, &size));
    workspace = malloc(size);
    CHECK(workspace);
    CHECK(!shell_expand_cache_init(NULL, NULL, source, n, false, workspace,
                                   size - 1, &cache, &tail, &tail_size));
    CHECK(shell_expand_cache_init(NULL, NULL, source, n, false, workspace, size,
                                  &cache, &tail, &tail_size));
    CHECK(!tail_size && (uintptr_t)tail % shell_dep_workspace_alignment() == 0);
    free(workspace);
  }
  size = 123;
  CHECK(!shell_expand_cache_size(SIZE_MAX, &size) && !size);
}

/* Leading-loop lowering must preserve the processor byte-admission status,
 * rather than exposing the dependency graph's coarser grammar error. */
static void status_anomaly_loop_bytes(void) {
  static const char *const prefixes[] = {"echo x #",
                                         "for i in a; do echo x; done #"};
  static const unsigned char rejected[] = {0, 1, 0x7f};
  for (size_t i = 0; i < sizeof(prefixes) / sizeof(*prefixes); ++i) {
    char source[64];
    size_t length = strlen(prefixes[i]);
    memcpy(source, prefixes[i], length);
    for (size_t j = 0; j < sizeof(rejected); ++j) {
      source[length] = (char)rejected[j];
      shell_netstring_buffer_t raw = {0}, types = {0};
      size_t count = 1;
      CHECK(shell_build_anomaly_netseqs_buffer(source, length + 1, NULL, &raw,
                                               &types,
                                               &count) == SHELL_PROCESS_EINPUT);
      CHECK(!raw.data && !raw.length && !types.data && !types.length && !count);
      count = 1;
      CHECK(shell_build_command_netseq_buffer(source, length + 1, NULL, &raw,
                                              &count) == SHELL_PROCESS_EINPUT);
      CHECK(!raw.data && !raw.length && !count);
      count = 1;
      CHECK(shell_build_type_netseq_buffer(source, length + 1, NULL, &types,
                                           &count) == SHELL_PROCESS_EINPUT);
      CHECK(!types.data && !types.length && !count);
    }
    shell_netstring_buffer_t raw = {0}, types = {0};
    size_t count = 0;
    CHECK(shell_build_anomaly_netseqs_buffer(source, length, NULL, &raw, &types,
                                             &count) == SHELL_PROCESS_OK);
    CHECK(count == 1 && raw.length && types.length);
    shell_netstring_buffer_free(&raw);
    shell_netstring_buffer_free(&types);
  }
}

/* Byte admission is also used by the raw iterator, independently of list
 * grammar validation. A high byte in the innermost quoted word must not
 * retain a conditional-expression tree at every substitution depth. */
static bool nested_byte_admission_stack(void) {
#if defined(__linux__)
  struct rlimit stack;
  CHECK(getrlimit(RLIMIT_STACK, &stack) == 0);
  const rlim_t budget = 1024 * 1024;
  if (stack.rlim_max != RLIM_INFINITY && stack.rlim_max < budget)
    return true;
  pid_t child = fork();
  CHECK(child >= 0);
  if (child == 0) {
    stack.rlim_cur = budget;
    if (setrlimit(RLIMIT_STACK, &stack) != 0)
      _exit(EXIT_FAILURE);
    char source[8 * (SHELL_MAX_SUBCOMMANDS + 1) + 10];
    for (unsigned depth = SHELL_MAX_SUBCOMMANDS - 1;
         depth <= SHELL_MAX_SUBCOMMANDS + 1; ++depth) {
      size_t length = 0;
      for (unsigned i = 0; i < depth; ++i) {
        memcpy(source + length, "echo $(", 7);
        length += 7;
      }
      const char word[] = "echo '\xff'";
      memcpy(source + length, word, sizeof(word) - 1);
      length += sizeof(word) - 1;
      memset(source + length, ')', depth);
      length += depth;
      shell_tokenizer_state_t lexer;
      bool valid = shell_tokenizer_init(&lexer, source, length, NULL);
      if (valid != (depth < SHELL_MAX_SUBCOMMANDS))
        _exit(EXIT_FAILURE);
      if (valid) {
        shell_token_t token;
        while (shell_tokenizer_next(&lexer, &token)) {
        }
        if (lexer.heredoc_error)
          _exit(EXIT_FAILURE);
      }
    }
    _exit(EXIT_SUCCESS);
  }
  int status;
  CHECK(waitpid(child, &status, 0) == child);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS);
#endif
  return true;
}

/* The draft collector walks received child bodies even without a complete
 * prefix. Its independent recursion must also fit a bounded caller stack. */
static bool nested_draft_collection_stack(void) {
#if defined(__linux__)
  struct rlimit stack;
  CHECK(getrlimit(RLIMIT_STACK, &stack) == 0);
  const rlim_t budget = 1024 * 1024;
  if (stack.rlim_max != RLIM_INFINITY && stack.rlim_max < budget)
    return true;
  pid_t child = fork();
  CHECK(child >= 0);
  if (child == 0) {
    stack.rlim_cur = budget;
    if (setrlimit(RLIMIT_STACK, &stack) != 0)
      _exit(EXIT_FAILURE);
    char source[7 * (SHELL_MAX_SUBCOMMANDS + 1) + 1];
    for (unsigned depth = SHELL_MAX_SUBCOMMANDS - 1;
         depth <= SHELL_MAX_SUBCOMMANDS + 1; ++depth) {
      size_t length = 0;
      for (unsigned i = 0; i < depth; ++i) {
        memcpy(source + length, "echo $(", 7);
        length += 7;
      }
      source[length++] = ':';
      shell_source_status_t expected = depth < SHELL_MAX_SUBCOMMANDS
                                           ? SHELL_SOURCE_INCOMPLETE
                                           : SHELL_SOURCE_TRUNCATED;
      if (shell_parse_draft(source, length, NULL, &status_draft) != expected ||
          status_draft.prefix_length != 0)
        _exit(EXIT_FAILURE);
      if (expected == SHELL_SOURCE_INCOMPLETE &&
          (status_draft.header_count != depth + 1 ||
           status_draft.need != SHELL_SOURCE_NEEDS_SUBSTITUTION))
        _exit(EXIT_FAILURE);
      shell_command_t *commands = NULL;
      size_t count = 0;
      shell_tokenize_status_t tokenized =
          shell_tokenize_commands(source, length, &commands, &count);
      bool valid =
          expected == SHELL_SOURCE_INCOMPLETE
              ? tokenized == SHELL_TOKENIZE_OK && count == 1
              : tokenized == SHELL_TOKENIZE_EOVERFLOW && !commands && !count;
      shell_commands_free(commands, count);
      if (!valid)
        _exit(EXIT_FAILURE);
    }
    _exit(EXIT_SUCCESS);
  }
  int status;
  CHECK(waitpid(child, &status, 0) == child);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS);
#endif
  return true;
}

/* Conditional-specific storage must not survive recursive operand visits.
 * These cases reach the admission and received-draft paths independently. */
static bool nested_conditional_stack(bool admission) {
#if defined(__linux__)
  struct rlimit stack;
  CHECK(getrlimit(RLIMIT_STACK, &stack) == 0);
#if defined(__SANITIZE_ADDRESS__)
  /* Preserve the production bounds while allowing ASan stack redzones. */
  const rlim_t budget = (admission ? 2048 : 2560) * 1024;
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
  /* Preserve the production bounds while allowing ASan stack redzones. */
  const rlim_t budget = (admission ? 2048 : 2560) * 1024;
#else
  const rlim_t budget = (admission ? 1024 : 1280) * 1024;
#endif
#else
  const rlim_t budget = (admission ? 1024 : 1280) * 1024;
#endif
  if (stack.rlim_max != RLIM_INFINITY && stack.rlim_max < budget)
    return true;
  pid_t child = fork();
  CHECK(child >= 0);
  if (child == 0) {
    stack.rlim_cur = budget;
    if (setrlimit(RLIMIT_STACK, &stack) != 0)
      _exit(EXIT_FAILURE);
    const char opener[] = "[[ -n $(";
    const char closer[] = ") ]]";
    const char literal[] = "echo '\xff'";
    char source[(sizeof(opener) + sizeof(closer) - 2) *
                    (SHELL_MAX_SUBCOMMANDS + 1) +
                sizeof(literal)];
    shell_limits_t limits = SHELL_LIMITS_DEFAULT;
    if (!shell_source_workspace_size(sizeof(source), &limits.workspace_size))
      _exit(EXIT_FAILURE);
    limits.workspace = malloc(limits.workspace_size);
    if (!limits.workspace)
      _exit(EXIT_FAILURE);
    for (unsigned depth = SHELL_MAX_SUBCOMMANDS - 1;
         depth <= SHELL_MAX_SUBCOMMANDS + 1; ++depth) {
      size_t length = 0;
      for (unsigned i = 0; i < depth; ++i) {
        memcpy(source + length, opener, sizeof(opener) - 1);
        length += sizeof(opener) - 1;
      }
      if (admission) {
        memcpy(source + length, literal, sizeof(literal) - 1);
        length += sizeof(literal) - 1;
        for (unsigned i = 0; i < depth; ++i) {
          memcpy(source + length, closer, sizeof(closer) - 1);
          length += sizeof(closer) - 1;
        }
        shell_tokenizer_state_t lexer;
        bool valid = shell_tokenizer_init(&lexer, source, length, &limits);
        if (valid != (depth < SHELL_MAX_SUBCOMMANDS))
          _exit(EXIT_FAILURE);
        if (valid) {
          shell_token_t token;
          while (shell_tokenizer_next(&lexer, &token)) {
          }
          if (lexer.heredoc_error)
            _exit(EXIT_FAILURE);
        }
      } else {
        source[length++] = ':';
        shell_source_status_t expected = depth < SHELL_MAX_SUBCOMMANDS
                                             ? SHELL_SOURCE_INCOMPLETE
                                             : SHELL_SOURCE_TRUNCATED;
        if (shell_parse_draft(source, length, &limits, &status_draft) !=
                expected ||
            status_draft.prefix_length != 0)
          _exit(EXIT_FAILURE);
        shell_command_t *commands = NULL;
        size_t count = 0;
        shell_tokenize_status_t tokenized =
            shell_tokenize_commands(source, length, &commands, &count);
        bool valid =
            expected == SHELL_SOURCE_INCOMPLETE
                ? tokenized == SHELL_TOKENIZE_OK && count == 1
                : tokenized == SHELL_TOKENIZE_EOVERFLOW && !commands && !count;
        shell_commands_free(commands, count);
        if (!valid)
          _exit(EXIT_FAILURE);
      }
    }
    free(limits.workspace);
    _exit(EXIT_SUCCESS);
  }
  int status;
  CHECK(waitpid(child, &status, 0) == child);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS);
#else
  (void)admission;
#endif
  return true;
}

/* Neither matched-pair fragments nor substitutions without documents need
 * a pending queue. At the maximum supported nesting depth, raw iteration
 * must reach its structural boundary on a bounded application stack. */
static bool nested_literal_delimiter_stack(void) {
#if defined(__linux__)
  struct rlimit stack;
  CHECK(getrlimit(RLIMIT_STACK, &stack) == 0);
  const rlim_t budget = 256 * 1024;
  if (stack.rlim_max != RLIM_INFINITY && stack.rlim_max < budget)
    return true;
  pid_t child = fork();
  CHECK(child >= 0);
  if (child == 0) {
    stack.rlim_cur = budget;
    if (setrlimit(RLIMIT_STACK, &stack) != 0)
      _exit(EXIT_FAILURE);
    static char source[16 * (SHELL_MAX_SUBCOMMANDS + 1) + 32];
    shell_limits_t limits = SHELL_LIMITS_DEFAULT;
    if (!shell_source_workspace_size(sizeof(source), &limits.workspace_size))
      _exit(EXIT_FAILURE);
    limits.workspace = malloc(limits.workspace_size);
    if (!limits.workspace)
      _exit(EXIT_FAILURE);
    for (unsigned form = 0; form < 2; ++form) {
      for (unsigned depth = SHELL_MAX_SUBCOMMANDS - 1;
           depth <= SHELL_MAX_SUBCOMMANDS; ++depth) {
        size_t length = 6;
        memcpy(source, "cat <<", length);
        const char *opening = form ? "$(x " : "${x:-";
        size_t opening_length = strlen(opening);
        for (unsigned i = 0; i < depth; ++i) {
          memcpy(source + length, opening, opening_length);
          length += opening_length;
        }
        source[length++] = 'x';
        memset(source + length, form ? ')' : '}', depth);
        length += depth;
        size_t delimiter_length = length - 6;
        source[length++] = '\n';
        memcpy(source + length, source + 6, delimiter_length);
        length += delimiter_length;
        source[length++] = '\n';
        shell_tokenizer_state_t lexer;
        if (!shell_tokenizer_init(&lexer, source, length, &limits))
          _exit(EXIT_FAILURE);
        shell_token_t token;
        size_t tokens = 0;
        while (shell_tokenizer_next(&lexer, &token))
          ++tokens;
        bool supported = depth < SHELL_MAX_SUBCOMMANDS;
        if (lexer.heredoc_error == supported || lexer.position != length ||
            (supported && tokens != 3))
          _exit(EXIT_FAILURE);
      }
    }
    free(limits.workspace);
    _exit(EXIT_SUCCESS);
  }
  int status;
  CHECK(waitpid(child, &status, 0) == child);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS);
#endif
  return true;
}

/* Bash's brace-bodied for production is outside our modeled loop syntax.
 * The typed diagnostic must distinguish an unmodeled production from a
 * proven grammar error. No prefix or completed header may be qualified. */
static void status_brace_for_body(void) {
  static const char *const unsupported[] = {"for x; { :; }",
                                            "for x\n{ :; }",
                                            "for x in a; { :; }",
                                            "for x in; { :; }",
                                            "for x; {",
                                            "echo $(for x in a; { :; })",
                                            "echo ok; for x in a; { :; }"};
  for (size_t i = 0; i < sizeof(unsupported) / sizeof(*unsupported); ++i) {
    const char *source = unsupported[i];
    size_t length = strlen(source);
    status_check(source, length, SHELL_SOURCE_UNSUPPORTED);
    shell_parse_result_t result;
    shell_limits_t strict = SHELL_LIMITS_DEFAULT;
    strict.strict_mode = true;
    CHECK(shell_parse_fast(source, length, &strict, &result) == SHELL_EPARSE);
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(source, length, &commands, &count) ==
          SHELL_TOKENIZE_EPARSE);
    CHECK(!commands && !count);
  }
  static const char *const invalid[] = {"for x { :; }", "for x; {x; }",
                                        "for x; \"{\" :; }"};
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i)
    status_check(invalid[i], strlen(invalid[i]), SHELL_SOURCE_INVALID);
  const char supported[] = "for x in {; do :; done";
  status_check(supported, sizeof(supported) - 1, SHELL_SOURCE_COMPLETE);
}

static int run_status(int argc, char **argv) {
  (void)argc;
  (void)argv;
  CHECK(argc == 1);
  CHECK(nested_byte_admission_stack());
  CHECK(nested_draft_collection_stack());
  CHECK(nested_conditional_stack(true));
  CHECK(nested_literal_delimiter_stack());
  CHECK(nested_conditional_stack(false));
  status_brace_for_body();
  status_anomaly_loop_bytes();
  case_static_patterns();
  case_substitution_boundaries();
  case_list_grammar();
  case_fast_projection();
  case_sequences();
  case_draft_projection();
  case_append_completion();
  case_resolver_scalar_contract();
  suppressed_process_child_grammar();
  received_array_index_byte_domain();
  status_heredoc_failure_domains();
  status_case_heredoc_separator_prefix();
  status_heredoc_cache_view_end();
  status_redirect_operator_boundaries();
  status_appendable_pipeline_and_descriptor_words();
  status_strict_unsupported_control_completeness();
  CHECK(SHELL_SOURCE_COMPLETE == 0 && SHELL_SOURCE_INCOMPLETE == 1 &&
        SHELL_SOURCE_INVALID == 2 && SHELL_SOURCE_TRUNCATED == 3);
  static const struct {
    const char *source;
    shell_source_status_t status;
  } cases[] = {
      {"printf ok", SHELL_SOURCE_COMPLETE},
      {": >& 2>&1", SHELL_SOURCE_COMPLETE},
      {"( : ) <& 0>&1", SHELL_SOURCE_COMPLETE},
      {"echo hi >& 2>file", SHELL_SOURCE_COMPLETE},
      {"echo before #comment \\\necho after", SHELL_SOURCE_COMPLETE},
      {": #comment \\\na=(x)", SHELL_SOURCE_UNSUPPORTED},
      {": #comment \\\n{ :; }", SHELL_SOURCE_COMPLETE},
      {": | time :", SHELL_SOURCE_COMPLETE},
      {": |& time :", SHELL_SOURCE_COMPLETE},
      {": |\ntime :", SHELL_SOURCE_COMPLETE},
      {": | #comment\ntime :", SHELL_SOURCE_COMPLETE},
      {": | #comment \\\ntime :", SHELL_SOURCE_COMPLETE},
      {": |\\\ntime :", SHELL_SOURCE_COMPLETE},
      {": | time {", SHELL_SOURCE_COMPLETE},
      {": |& time {", SHELL_SOURCE_COMPLETE},
      {": |\ntime {", SHELL_SOURCE_COMPLETE},
      {": |\ntime -p -- {", SHELL_SOURCE_COMPLETE},
      {": |&\n\"time\" {", SHELL_SOURCE_COMPLETE},
      {": |\n\n\\time {", SHELL_SOURCE_COMPLETE},
      {": |&\ntime\"\" {", SHELL_SOURCE_COMPLETE},
      {": |&\ntime :", SHELL_SOURCE_INVALID},
      {": |\n\ntime :", SHELL_SOURCE_INVALID},
      {": |\n#comment\ntime :", SHELL_SOURCE_INVALID},
      {": |& #comment \\\ntime :", SHELL_SOURCE_INVALID},
      {": |&\n\\\ntime :", SHELL_SOURCE_INVALID},
      {"echo before; : |&\ntime -p -- :", SHELL_SOURCE_INVALID},
      {"echo $(: |&\ntime :)", SHELL_SOURCE_INVALID},
      {"cat <(: |\n\ntime :)", SHELL_SOURCE_INVALID},
      {"echo $(: |\ntime {)", SHELL_SOURCE_COMPLETE},
      /* The uncommitted final word may still become timeX. */
      {": |&\ntime", SHELL_SOURCE_INCOMPLETE},
      {": |\ntime", SHELL_SOURCE_COMPLETE},
      {"", SHELL_SOURCE_COMPLETE},
      {"cat /workspace/before.txt\ncat <<\ncat /workspace/not-a-read.txt",
       SHELL_SOURCE_INVALID},
      {"cat <<", SHELL_SOURCE_INCOMPLETE},
      {"cat <<EOF\npayload\n", SHELL_SOURCE_INCOMPLETE},
      {"cat <<EOF\npayload\nEOF\n", SHELL_SOURCE_COMPLETE},
      {"cat <<#comment", SHELL_SOURCE_INVALID},
      {"cat >\nfile", SHELL_SOURCE_INVALID},
      {"echo && ;", SHELL_SOURCE_INVALID},
      {"echo $(echo &&)", SHELL_SOURCE_INVALID},
      {"echo $(cat <<\n)", SHELL_SOURCE_INVALID},
      {"echo )", SHELL_SOURCE_INVALID},
      {"{ :; )", SHELL_SOURCE_INVALID},
      {"echo \\$(whoami)", SHELL_SOURCE_INVALID},
      {"echo \\$((1+2))", SHELL_SOURCE_INVALID},
      {"\\$(whoami)", SHELL_SOURCE_INVALID},
      {"echo before; echo \\$(whoami)", SHELL_SOURCE_INVALID},
      {"echo \\$(whoami", SHELL_SOURCE_INVALID},
      {"echo \"\\$(whoami)\"", SHELL_SOURCE_COMPLETE},
      {"echo '\\$(whoami)'", SHELL_SOURCE_COMPLETE},
      {"echo \\$\\(whoami\\)", SHELL_SOURCE_COMPLETE},
      {"echo \\\\$(whoami)", SHELL_SOURCE_COMPLETE},
      {"echo x\\$(whoami)", SHELL_SOURCE_INVALID},
      {"{ :; } >\\$(whoami)", SHELL_SOURCE_INVALID},
      {": >\\$(whoami)", SHELL_SOURCE_INVALID},
      {"{ :; } >$(printf file)", SHELL_SOURCE_COMPLETE},
      {"echo 'unfinished", SHELL_SOURCE_INCOMPLETE},
      {"echo $(echo 'unfinished", SHELL_SOURCE_INCOMPLETE},
      {"printf '%s' '日本'", SHELL_SOURCE_COMPLETE},
      {"echo $(printf '%s' '日本')", SHELL_SOURCE_COMPLETE},
      {"printf '%s' 日本", SHELL_SOURCE_COMPLETE},
      {"printf '%s' $'日本'", SHELL_SOURCE_COMPLETE},
      {"printf '\001'", SHELL_SOURCE_UNSUPPORTED},
      {"printf '\177'", SHELL_SOURCE_UNSUPPORTED},
      {"if true; then :; fi", SHELL_SOURCE_COMPLETE},
      {"case x in x) :;; esac", SHELL_SOURCE_COMPLETE},
      {"function f { :; }", SHELL_SOURCE_UNSUPPORTED},
      {"f() { :; }", SHELL_SOURCE_UNSUPPORTED},
      {"foo.bar() { :; }", SHELL_SOURCE_UNSUPPORTED},
      {"foo-bar() { :; }", SHELL_SOURCE_UNSUPPORTED},
      {"1f() { :; }", SHELL_SOURCE_UNSUPPORTED},
      {"\"f\"() { :; }", SHELL_SOURCE_UNSUPPORTED},
      {"f\\ g() { :; }", SHELL_SOURCE_UNSUPPORTED},
      {SHELLSPLIT_TEST_UNMODELED_BINARY_CONDITION("input"),
       SHELL_SOURCE_UNSUPPORTED},
      {"[[ x -nt y -ot z ]]", SHELL_SOURCE_INVALID},
      {"[[ -n x == y ]]", SHELL_SOURCE_INVALID},
      {"[[ x == y -ef z ]]", SHELL_SOURCE_INVALID},
      {"[[ x -h y ]]", SHELL_SOURCE_INVALID},
      {"[[ x ! ", SHELL_SOURCE_INVALID},
      {"[[ x -nt y -o\\\nt z ]]", SHELL_SOURCE_INVALID},
      {"[[ ( -n x == y ) ]]", SHELL_SOURCE_INVALID},
      {"echo \"$([[ x -nt y -ot z ]])\"", SHELL_SOURCE_INVALID},
      {"cat <([[ x == y -ef z ]])", SHELL_SOURCE_INVALID},
      {"[[ x =~ y ]]", SHELL_SOURCE_UNSUPPORTED},
      {"[[ x < y ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x > y ]]", SHELL_SOURCE_COMPLETE},
      {"[[ x !", SHELL_SOURCE_INCOMPLETE},
      {"[[ x !\\\n", SHELL_SOURCE_INCOMPLETE},
      {"[[ x -nt y &", SHELL_SOURCE_INCOMPLETE},
      {"((1 + 2))", SHELL_SOURCE_COMPLETE},
      {"(( $(printf 1; : 日本) ))", SHELL_SOURCE_COMPLETE},
      {"(( $(printf 日本 &&) ))", SHELL_SOURCE_INVALID},
      {"((日本))", SHELL_SOURCE_UNSUPPORTED},
      {"echo $(if true; then :; fi)", SHELL_SOURCE_COMPLETE},
      {"echo ${x!}", SHELL_SOURCE_UNSUPPORTED},
      {"echo ${x:}", SHELL_SOURCE_UNSUPPORTED},
      {"echo $[1 + (2)]", SHELL_SOURCE_UNSUPPORTED},
      {"echo ok; !\ntrue", SHELL_SOURCE_UNSUPPORTED},
      {"!", SHELL_SOURCE_UNSUPPORTED},
      {"! ! ", SHELL_SOURCE_UNSUPPORTED},
      {"!; :", SHELL_SOURCE_UNSUPPORTED},
      {"! &", SHELL_SOURCE_UNSUPPORTED},
      {"{ !; }", SHELL_SOURCE_UNSUPPORTED},
      {"( !; )", SHELL_SOURCE_UNSUPPORTED},
      {"echo $(!;)", SHELL_SOURCE_UNSUPPORTED},
      {"echo `!`", SHELL_SOURCE_UNSUPPORTED},
      {"echo `! !`", SHELL_SOURCE_UNSUPPORTED},
      {"echo ok; !", SHELL_SOURCE_UNSUPPORTED},
      {"! | :", SHELL_SOURCE_INVALID},
      {"! && :", SHELL_SOURCE_INVALID},
      {"! || :", SHELL_SOURCE_INVALID},
      {"( ! )", SHELL_SOURCE_INVALID},
      {"echo $(!)", SHELL_SOURCE_INVALID},
      {"echo $(!", SHELL_SOURCE_INCOMPLETE},
      {"( !", SHELL_SOURCE_INCOMPLETE},
      {"time !", SHELL_SOURCE_COMPLETE},
      {"! time", SHELL_SOURCE_COMPLETE},
      {": > !", SHELL_SOURCE_COMPLETE},
      {": >!", SHELL_SOURCE_COMPLETE},
      {"> !", SHELL_SOURCE_COMPLETE},
      {": < !", SHELL_SOURCE_COMPLETE},
      {": 2>& !", SHELL_SOURCE_COMPLETE},
      {"{ :; } > !", SHELL_SOURCE_COMPLETE},
      {"( : ) < !", SHELL_SOURCE_COMPLETE},
      {": <<< !", SHELL_SOURCE_COMPLETE},
      {": > \\\n!", SHELL_SOURCE_COMPLETE},
      {"echo a=(x)", SHELL_SOURCE_INVALID},
      {": a+=(y)", SHELL_SOURCE_INVALID},
      {": >a=(x)", SHELL_SOURCE_INVALID},
      {"{ :; } >a=(x)", SHELL_SOURCE_INVALID},
      {"echo a=(", SHELL_SOURCE_INVALID},
      {"de\"clare\" a=(x)", SHELL_SOURCE_INVALID},
      {"declare\"\" a=(x)", SHELL_SOURCE_INVALID},
      {"command declare a=(x)", SHELL_SOURCE_INVALID},
      {">out ! a=(x)", SHELL_SOURCE_INVALID},
      {"x=1 ! a=(x)", SHELL_SOURCE_INVALID},
      {">out !", SHELL_SOURCE_COMPLETE},
      {">out {", SHELL_SOURCE_COMPLETE},
      {">out { }", SHELL_SOURCE_COMPLETE},
      {"2>&1 {", SHELL_SOURCE_COMPLETE},
      {">out ! {", SHELL_SOURCE_COMPLETE},
      {">out \\\n{", SHELL_SOURCE_COMPLETE},
      {">out { :; }", SHELL_SOURCE_INCOMPLETE},
      {"{ :; } >out", SHELL_SOURCE_COMPLETE},
      {">out {; { :; }", SHELL_SOURCE_COMPLETE},
      {"builtin declare a=(x)", SHELL_SOURCE_INVALID},
      {"a=(x)", SHELL_SOURCE_UNSUPPORTED},
      {"a=([0]=x [1]+=y)", SHELL_SOURCE_UNSUPPORTED},
      {"a[0]=x a=(x)", SHELL_SOURCE_UNSUPPORTED},
      {"a[0]=\"x\" a=(x)", SHELL_SOURCE_UNSUPPORTED},
      {"a[0]+=x a=(x)", SHELL_SOURCE_UNSUPPORTED},
      {"a[0]=x\"\" a=(x)", SHELL_SOURCE_UNSUPPORTED},
      {"a[0]=$x a=(x)", SHELL_SOURCE_UNSUPPORTED},
      {"a[0]=$(printf x) a=(x)", SHELL_SOURCE_UNSUPPORTED},
      {"a[0]=x\\\ny a=(x)", SHELL_SOURCE_UNSUPPORTED},
      {"a[0]=x declare a=(x)", SHELL_SOURCE_UNSUPPORTED},
      {"a[0]=x export a=(x)", SHELL_SOURCE_UNSUPPORTED},
      {">out a[0]=x a=(x)", SHELL_SOURCE_UNSUPPORTED},
      {"echo $(a[0]=x a=(x))", SHELL_SOURCE_UNSUPPORTED},
      {"a[0]=x : a=(x)", SHELL_SOURCE_INVALID},
      {"a+=(x)", SHELL_SOURCE_UNSUPPORTED},
      {"a=(", SHELL_SOURCE_UNSUPPORTED},
      {"a\\\n=(x)", SHELL_SOURCE_UNSUPPORTED},
      {"a=\\\n(x)", SHELL_SOURCE_UNSUPPORTED},
      {"a+\\\n=(x)", SHELL_SOURCE_UNSUPPORTED},
      {"declare a[0]\\\n=(x)", SHELL_SOURCE_UNSUPPORTED},
      {"echo a\\\n=(x)", SHELL_SOURCE_INVALID},
      {": >a=\\\n(x)", SHELL_SOURCE_INVALID},
      {"declare a=(x)", SHELL_SOURCE_UNSUPPORTED},
      {"typeset a=(x)", SHELL_SOURCE_UNSUPPORTED},
      {"local a=(x)", SHELL_SOURCE_UNSUPPORTED},
      {"export a=(x)", SHELL_SOURCE_UNSUPPORTED},
      {"readonly a=(x)", SHELL_SOURCE_UNSUPPORTED},
      {"de\\\nclare a=(x)", SHELL_SOURCE_UNSUPPORTED},
      {"x=1 declare a=(x)", SHELL_SOURCE_UNSUPPORTED},
      {">out declare a=(x)", SHELL_SOURCE_UNSUPPORTED},
      {"declare >out a=(x)", SHELL_SOURCE_INVALID},
      {"declare x a=(x)", SHELL_SOURCE_UNSUPPORTED},
      {"declare -- a=(x)", SHELL_SOURCE_UNSUPPORTED},
      {"echo a[0]=x", SHELL_SOURCE_COMPLETE},
      {"echo \"a=(x)\"", SHELL_SOURCE_COMPLETE},
      {"echo \"$((1+))\"", SHELL_SOURCE_COMPLETE},
      {"read -nwrong value <<<payload", SHELL_SOURCE_COMPLETE},
      {"echo before; if", SHELL_SOURCE_INCOMPLETE},
      {"echo before; if ", SHELL_SOURCE_INCOMPLETE},
      {"printf '%s' '日本'\ncat <<\n", SHELL_SOURCE_INVALID},
      {"if true; then :; fi\ncat <<\n", SHELL_SOURCE_INVALID},
      {"cat <<\nif true; then :; fi", SHELL_SOURCE_INVALID},
      {"cat <<'EOF'\n日本\nEOF\n", SHELL_SOURCE_COMPLETE},
      {"cat <<$\"EOF\"\npayload\nEOF\n", SHELL_SOURCE_UNSUPPORTED},
      {"echo $(: <<EOF)", SHELL_SOURCE_UNSUPPORTED},
      {"echo \"$(: <<EOF)\"", SHELL_SOURCE_UNSUPPORTED},
      {": <(: <<EOF)", SHELL_SOURCE_UNSUPPORTED},
      {"echo `: <<EOF`", SHELL_SOURCE_UNSUPPORTED},
      {"echo `: <<EOF\npayload\n`", SHELL_SOURCE_UNSUPPORTED},
      {"echo `: <<EOF; !`", SHELL_SOURCE_UNSUPPORTED},
      {"echo $(: <<EOF; !)", SHELL_SOURCE_INVALID},
      {"echo $(: <<'EOF')", SHELL_SOURCE_UNSUPPORTED},
      {"echo $(: <<-EOF)", SHELL_SOURCE_UNSUPPORTED},
      {"echo $(: <<ONE <<TWO)", SHELL_SOURCE_UNSUPPORTED},
      {"echo before; echo $(: <<EOF)", SHELL_SOURCE_UNSUPPORTED},
      {"echo $(: <<)", SHELL_SOURCE_INVALID},
      {"echo $(: <<EOF &&)", SHELL_SOURCE_INVALID},
      {"echo $(: <<EOF >)", SHELL_SOURCE_INVALID},
      {"echo $({ : <<EOF)", SHELL_SOURCE_INVALID},
      {"echo `: <<`", SHELL_SOURCE_INVALID},
      {"echo `: <<EOF &&`", SHELL_SOURCE_INVALID},
      {"echo $(: <<EOF\npayload\nEOF\n)", SHELL_SOURCE_COMPLETE},
      {"echo `: <<EOF\npayload\nEOF\n`", SHELL_SOURCE_COMPLETE},
      {"echo $(: <<EOF", SHELL_SOURCE_INCOMPLETE},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
    status_check(cases[i].source, strlen(cases[i].source), cases[i].status);
  const char nul[] = "printf '日本'\0; :";
  status_check(nul, sizeof(nul) - 1, SHELL_SOURCE_INVALID_INPUT);
  const char control_nul[] = "printf '\001'\0; :";
  status_check(control_nul, sizeof(control_nul) - 1,
               SHELL_SOURCE_INVALID_INPUT);

  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  limits.max_subcommands = 1;
  static const char two_commands[] = "printf a; printf b";
  CHECK(shell_parse_draft(two_commands, sizeof(two_commands) - 1, &limits,
                          &status_draft) == SHELL_SOURCE_TRUNCATED);
  CHECK(!status_draft.prefix_length && !status_draft.prefix.count);
  static const char grouped_delimiter[] =
      "cat <<$(printf EOF)\nbody\n$(printf EOF)\n";
  char tiny[1];
  limits = SHELL_LIMITS_DEFAULT;
  limits.workspace = tiny;
  limits.workspace_size = sizeof(tiny);
  CHECK(shell_parse_draft(grouped_delimiter, sizeof(grouped_delimiter) - 1,
                          &limits, &status_draft) == SHELL_SOURCE_TRUNCATED);
  CHECK(!status_draft.prefix_length && !status_draft.prefix.count);
  CHECK(shell_source_workspace_size(sizeof(grouped_delimiter) - 1,
                                    &limits.workspace_size));
  limits.workspace = malloc(limits.workspace_size);
  CHECK(limits.workspace);
  CHECK(shell_parse_draft(grouped_delimiter, sizeof(grouped_delimiter) - 1,
                          &limits, &status_draft) == SHELL_SOURCE_COMPLETE);
  free(limits.workspace);

  /* A bounded scope stack is an analysis resource, not a syntax judgment. */
  char nested[2048];
  size_t used = 0;
  memcpy(nested, "echo ", 5);
  used = 5;
  for (unsigned i = 0; i <= SHELL_MAX_SUBCOMMANDS; ++i) {
    memcpy(nested + used, "${x:-", 5);
    used += 5;
  }
  nested[used++] = 'x';
  for (unsigned i = 0; i <= SHELL_MAX_SUBCOMMANDS; ++i)
    nested[used++] = '}';
  status_check(nested, used, SHELL_SOURCE_TRUNCATED);
  used = 0;
  for (unsigned i = 0; i <= SHELL_MAX_SUBCOMMANDS; ++i) {
    memcpy(nested + used, "echo $(", 7);
    used += 7;
  }
  nested[used++] = ':';
  for (unsigned i = 0; i <= SHELL_MAX_SUBCOMMANDS; ++i)
    nested[used++] = ')';
  status_check(nested, used, SHELL_SOURCE_TRUNCATED);
  puts("typed source outcomes passed");
  return EXIT_SUCCESS;
}
#undef CHECK

/* --- source (from source_test.c) --- */
#define CHECK(x)                                                               \
  do {                                                                         \
    if (!(x)) {                                                                \
      fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x);                  \
      exit(1);                                                                 \
    }                                                                          \
  } while (0)

static shell_source_result_t source_draft;
static shell_dep_graph_t source_graph;
static shell_dep_limits_t limits;

static void source_ignore_semantic_token(const shell_token_t *token,
                                         void *context) {
  (void)token;
  (void)context;
}

static void source_ignore_semantic_read(const char *word, uint32_t fd,
                                        unsigned kind, const char *parameter,
                                        size_t parameter_length, bool identity,
                                        void *context) {
  (void)word;
  (void)fd;
  (void)kind;
  (void)parameter;
  (void)parameter_length;
  (void)identity;
  (void)context;
}

static void source_ignore_semantic_process(const char *word, size_t length,
                                           void *context) {
  (void)word;
  (void)length;
  (void)context;
}

static bool source_inspected_unsupported_semantics(const char *source,
                                                   size_t length) {
  unsigned context = 0;
  return shell_tokenizer_inspect_semantics(
             source, length, source_ignore_semantic_token,
             source_ignore_semantic_read, source_ignore_semantic_process, NULL,
             NULL, &context, NULL,
             SHELL_BASH_OPTION_UNSPECIFIED) == SHELL_SEMANTIC_UNSUPPORTED;
}

static void source_parse(const char *source) {
  int error = shell_dep_graph_parse(source, strlen(source), "/workspace",
                                    &limits, &source_graph);
  if (error)
    fprintf(stderr, "graph error %d: %s\n", error, source);
  CHECK(error == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&source_graph).valid);
}

static size_t case_input_deliveries(const char *path) {
  size_t deliveries = 0, length = strlen(path);
  for (uint32_t i = 0; i < source_graph.edge_count; i++) {
    const shell_dep_edge_t *edge = &source_graph.edges[i];
    const shell_dep_node_t *from = &source_graph.nodes[edge->from];
    const shell_dep_node_t *to = &source_graph.nodes[edge->to];
    if (edge->type == SHELL_EDGE_READ && from->type == SHELL_NODE_DOC &&
        from->doc.path_len == length && !memcmp(from->doc.path, path, length) &&
        to->type == SHELL_NODE_CMD && to->cmd.token_count &&
        to->cmd.token_lens[0] == 3 && !memcmp(to->cmd.tokens[0], "cat", 3))
      deliveries++;
  }
  return deliveries;
}

/* Long scalar patterns with high literal bytes must not enter the ASCII
 * transition table. Exercise both case dispatch and prefix/suffix trimming
 * using exact borrowed input facts, not synthetic parser or graph state. */
static void source_long_utf8_patterns(void) {
  shellsplit_graph_fixture_t fixture;
  CHECK(shellsplit_graph_fixture_init(&fixture, SHELLSPLIT_FIXTURE_RESOLVED,
                                      1024, 0, false, 0));
  char value[300];
  shell_dep_entry_scalar_t fact = {
      .name = "KEEP", .name_len = 4, .value = value};
  const char *const forms[] = {
      "case \"$KEEP\" in \xc3\xa9?*) cat p/expected;; *) cat p/other;; esac",
      "case \"$KEEP\" in \xc3\xa9*x*) cat p/expected;; *) cat p/other;; esac",
      ("case \"$KEEP\" in \"\xc3\xa9\"?*) cat p/expected;; *) cat p/other;; "
       "esac")};
  const char *const trims[] = {"for x in \"${KEEP#\xc3\xa9?*}\"; do :; done",
                               "for x in \"${KEEP%*?\xc3\xa9}\"; do :; done"};
  for (size_t n = 255; n <= 300; n += n == 255 ? 1 : 44) {
    fact.value_len = (uint32_t)n;
    memset(value, 'x', n);
    memcpy(value, "\xc3\xa9", 2);
    for (size_t i = 0; i < sizeof(forms) / sizeof(*forms); ++i) {
      CHECK(shell_dep_graph_parse_with_abstract_predicates(
                forms[i], strlen(forms[i]), "/workspace", &fixture.limits,
                &fact, 1, &source_graph) == SHELL_DEP_OK);
      CHECK(shell_dep_graph_validate(&source_graph).valid);
      size_t expected = 0, other = 0;
      for (uint32_t j = 0; j < source_graph.node_count; ++j) {
        const shell_dep_node_t *node = &source_graph.nodes[j];
        if (node->type != SHELL_NODE_DOC)
          continue;
        expected += node->doc.path_len == 10 &&
                    !memcmp(node->doc.path, "p/expected", 10);
        other +=
            node->doc.path_len == 7 && !memcmp(node->doc.path, "p/other", 7);
      }
      CHECK(expected == 1 && other == 0);
    }
    for (size_t i = 0; i < sizeof(trims) / sizeof(*trims); ++i) {
      memset(value, 'x', n);
      memcpy(value + (i ? n - 2 : 0), "\xc3\xa9", 2);
      CHECK(shell_dep_graph_parse_with_abstract_predicates(
                trims[i], strlen(trims[i]), "/workspace", &fixture.limits,
                &fact, 1, &source_graph) == SHELL_DEP_OK);
      CHECK(shell_dep_graph_validate(&source_graph).valid &&
            source_graph.scalar_assignment_count == 1 &&
            source_graph.scalar_assignments[0].value_len == n - 3 &&
            !memcmp(source_graph.scalar_assignments[0].value,
                    value + (i ? 0 : 3), n - 3));
    }
  }
  shellsplit_graph_fixture_destroy(&fixture);
  /* The matcher is also a cancellable proof boundary. On failure it must
   * leave the caller's span and match verdict unchanged. */
  const char pattern[] = "a?*";
  shell_scalar_pattern_atom_t atoms[SHELL_SCALAR_PATTERN_BYTES];
  CHECK(shell_scalar_trim_pattern(pattern, sizeof(pattern) - 1));
  size_t count =
      shell_scalar_pattern_atoms(pattern, sizeof(pattern) - 1, atoms);
  const char subject[] = "abc";
  const char *remaining = subject;
  size_t length = sizeof(subject) - 1;
  bool full = false;
  shell_source_operation_begin(subject, length);
  shell_source_structural_fail();
  CHECK(!shell_scalar_pattern_match(atoms, count, true, true, false, &remaining,
                                    &length, &full) &&
        remaining == subject && length == sizeof(subject) - 1 && !full);
  shell_source_operation_end();
}

/* Keep at least 32 bytes in each scan so both skip ordinary runs.
 * Only the colon outside the ternary separates offset from length. */
static void source_substring_long_arithmetic(void) {
  static const char expression[] = "1 + 0 + 0 + 0 + 0 + 0 + (1 ? 1 : 2):"
                                   "2 + 0 + 0 + 0 + 0 + 0 + 0 + 0 + 1";
  size_t offset, length;
  bool negative, bounded, negative_length;
  shell_source_operation_begin(expression, sizeof(expression) - 1);
  CHECK(shell_scalar_constant_substring(expression, sizeof(expression) - 1, 0,
                                        &offset, &negative, &bounded, &length,
                                        &negative_length));
  CHECK(offset == 2 && !negative && bounded && length == 3 && !negative_length);
  shell_source_operation_end();
}

/* Scalar admission can run during graph lowering with a partially spent
 * budget. Its successful result must represent completed verification. */
static void source_scalar_operand_cutoffs(void) {
  char operand[4096];
  for (unsigned kind = 0; kind < 5; ++kind) {
    memset(operand, kind == 0 ? '0' : kind < 3 ? ' ' : 'a', sizeof(operand));
    if (kind == 1)
      operand[sizeof(operand) - 1] = '1';
    else if (kind == 2)
      operand[0] = '1';
    else if (kind == 4) {
      operand[0] = 'x';
      operand[1] = '/';
    }
    size_t at = 0, index = 123, limit = 456;
    bool negative = true, bounded = true, negative_limit = true;
    shell_scalar_replacement_t replacement = {.pattern = operand,
                                              .replacement_length = 99};
    shell_source_operation_begin(operand, sizeof(operand));
    shell_source_limits_t saved = shell_source_limits_save();
    shell_source_work_limit(4);
    if (kind == 0) {
      CHECK(
          !shell_builtin_decimal_index(operand, sizeof(operand), &at, &index) &&
          at == 4 && index == 123);
    } else if (kind < 3) {
      CHECK(!shell_scalar_constant_substring(operand, sizeof(operand), 0,
                                             &index, &negative, &bounded,
                                             &limit, &negative_limit) &&
            index == 123 && limit == 456 && negative && bounded &&
            negative_limit);
    } else if (kind == 3) {
      CHECK(!shell_scalar_trim_pattern(operand, sizeof(operand)));
    } else {
      char pattern[SHELL_SCALAR_OPERAND_BYTES],
          value[SHELL_SCALAR_OPERAND_BYTES];
      CHECK(!shell_scalar_parse_replacement(operand, sizeof(operand),
                                            &replacement, pattern, value) &&
            replacement.pattern == operand &&
            replacement.replacement_length == 99);
    }
    CHECK(shell_source_work_exhausted());
    shell_source_limits_restore(saved);
    if (kind == 1 || kind == 2) {
      CHECK(shell_scalar_constant_substring(operand, sizeof(operand), 0, &index,
                                            &negative, &bounded, &limit,
                                            &negative_limit) &&
            index == 1 && !negative && !bounded && !negative_limit);
    } else if (kind == 3) {
      CHECK(shell_scalar_trim_pattern(operand, sizeof(operand)));
    } else if (kind == 4) {
      char pattern[SHELL_SCALAR_OPERAND_BYTES],
          value[SHELL_SCALAR_OPERAND_BYTES];
      CHECK(shell_scalar_parse_replacement(operand, sizeof(operand),
                                           &replacement, pattern, value) &&
            replacement.pattern_length == 1 &&
            replacement.replacement_length == sizeof(operand) - 2);
    }
    shell_source_operation_end();
  }
  static const char one[] = "1";
  shell_source_operation_begin(one, 1);
  shell_source_structural_fail();
  size_t index = 123, limit = 456;
  bool negative = true, bounded = true, negative_limit = true;
  shell_scalar_replacement_t replacement = {.pattern = one,
                                            .replacement_length = 99};
  CHECK(!shell_scalar_constant_substring(one, 1, 0, &index, &negative, &bounded,
                                         &limit, &negative_limit) &&
        index == 123 && limit == 456 && negative && bounded && negative_limit);
  CHECK(!shell_scalar_trim_pattern(one, 1));
  CHECK(!shell_scalar_literal_selection_operand(one, 1));
  char pattern[SHELL_SCALAR_OPERAND_BYTES], value[SHELL_SCALAR_OPERAND_BYTES];
  CHECK(!shell_scalar_parse_replacement(one, 1, &replacement, pattern, value) &&
        replacement.replacement_length == 99);
  shell_source_operation_end();
}

static void case_graph_dispatch(void) {
  shell_dep_limits_t fixed = limits;
  CHECK(shell_dep_workspace_size(&fixed, &fixed.workspace_size));
  const char fixed_source[] = "case x in x) :;; esac >report | true";
  CHECK(shell_dep_graph_parse(fixed_source, sizeof(fixed_source) - 1,
                              "/workspace", &fixed,
                              &source_graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&source_graph).valid);

  char many[512] = "case x in ";
  char *pattern = many + strlen(many);
  for (size_t i = 0; i < 150; i++) {
    memcpy(pattern, "y|", 2);
    pattern += 2;
  }
  strcpy(pattern, "x) cat <expected ;; esac");
  CHECK(shell_dep_graph_parse(many, strlen(many), "/workspace", &fixed,
                              &source_graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&source_graph).valid &&
        case_input_deliveries("expected") == 1);

  source_parse("cat <<'END'; case x\n) esac ;;\nEND\nin x) :;; esac");
  source_parse("echo $(cat <<'END'; case x\n) esac ;;\nEND\nin x) :;; esac)");
  source_parse("printf '%s' \"$(case x in x) time\n;; esac)\"");
  source_parse("printf '%s' \"$(case x in x) time\n;; y) ;; esac)\"");
  source_parse(": < <(case x in x) time -p\n;; esac)");
  source_parse("case \"$(cat <&3)\" in *) : ;; esac 3<selector-input");
  CHECK(case_input_deliveries("selector-input") == 1);
  source_parse("case \"$\" in (\"$\") cat <literal ;; *) cat <other ;; esac");
  CHECK(!source_graph.nodes[0].group.case_selector_unresolved &&
        case_input_deliveries("literal") == 1 &&
        case_input_deliveries("other") == 0);
  source_parse("case 'x[' in x*[) cat <literal ;; *) cat <other ;; esac");
  CHECK(case_input_deliveries("literal") == 1 &&
        case_input_deliveries("other") == 0);
  source_parse(": \"$(case 'x[' in x[) cat <literal ;; esac)\"");
  CHECK(case_input_deliveries("literal") == 1);
  source_parse(": < <(case 'x[' in x[) cat <literal ;; esac)");
  CHECK(case_input_deliveries("literal") == 1);

  source_parse("case release-x-linux-y in *linux*) cat <selected ;; "
               "release-*) cat <shadowed ;; *) cat <fallback ;; esac");
  CHECK(case_input_deliveries("selected") == 1 &&
        case_input_deliveries("shadowed") == 0 &&
        case_input_deliveries("fallback") == 0);
  source_parse("case release-x-bsd-y in *linux*) cat <selected ;; "
               "release-*) cat <fallback ;; esac");
  CHECK(case_input_deliveries("selected") == 0 &&
        case_input_deliveries("fallback") == 1);
  source_parse("case \"$mode\" in *linux*) cat <selected ;; "
               "*) cat <fallback ;; esac");
  CHECK(source_graph.nodes[0].group.case_selector_unresolved &&
        source_graph.nodes[0].group.case_selection_approximate &&
        case_input_deliveries("selected") == 1 &&
        case_input_deliveries("fallback") == 1);
  source_parse(": \"$(case release-linux in *linux*) cat <selected ;; "
               "*) cat <fallback ;; esac)\"");
  CHECK(case_input_deliveries("selected") == 1 &&
        case_input_deliveries("fallback") == 0);

  source_parse("case résumé-日本.txt in *é*日本?) cat <unused ;; "
               "*é*日本*) cat <unicode ;; *) cat <fallback ;; esac");
  CHECK(case_input_deliveries("unused") == 0 &&
        case_input_deliveries("unicode") == 1 &&
        case_input_deliveries("fallback") == 0);
  source_parse("case 日本-x-é in 日本?x?é) cat <unicode ;; "
               "*) cat <fallback ;; esac");
  CHECK(case_input_deliveries("unicode") == 1 &&
        case_input_deliveries("fallback") == 0);

  source_parse("case 字a版 in 字[ab]版) cat <unicode ;; "
               "*) cat <fallback ;; esac");
  CHECK(case_input_deliveries("unicode") == 1 &&
        case_input_deliveries("fallback") == 0);

  source_parse("case debug in @(debug|release)) cat <extglob ;; "
               "*) cat <fallback ;; esac");
  CHECK(case_input_deliveries("extglob") == 1 &&
        case_input_deliveries("fallback") == 0);
  source_parse("case profile in @(debug|release)) cat <extglob ;; "
               "*) cat <fallback ;; esac");
  CHECK(case_input_deliveries("extglob") == 0 &&
        case_input_deliveries("fallback") == 1);

  source_parse("case '' in ?(debug|release)) cat <optional ;; "
               "*) cat <fallback ;; esac");
  CHECK(case_input_deliveries("optional") == 1 &&
        case_input_deliveries("fallback") == 0);
  source_parse("case debugdebug in ?(debug|release)) cat <optional ;; "
               "*) cat <fallback ;; esac");
  CHECK(case_input_deliveries("optional") == 0 &&
        case_input_deliveries("fallback") == 1);

  source_parse("case staging in !(debug|release)) cat <negated ;; "
               "*) cat <fallback ;; esac");
  CHECK(case_input_deliveries("negated") == 1 &&
        case_input_deliveries("fallback") == 0);
  source_parse("case debug in !(debug|release)) cat <negated ;; "
               "*) cat <fallback ;; esac");
  CHECK(case_input_deliveries("negated") == 0 &&
        case_input_deliveries("fallback") == 1);

  source_parse("case abc in +(a|ab|c)) cat <repeated ;; "
               "*) cat <fallback ;; esac");
  CHECK(case_input_deliveries("repeated") == 1 &&
        case_input_deliveries("fallback") == 0);
  source_parse("case '' in +(a|b)) cat <plus ;; *(a|b)) cat <star ;; esac");
  CHECK(case_input_deliveries("plus") == 0 &&
        case_input_deliveries("star") == 1);

  source_parse("case feature-debug.tar in feature-@(debug|release).tar) "
               "cat <package ;; *) cat <fallback ;; esac");
  CHECK(case_input_deliveries("package") == 1 &&
        case_input_deliveries("fallback") == 0);
  source_parse("case feature-debug.zip in feature-@(debug|release).tar) "
               "cat <package ;; *) cat <fallback ;; esac");
  CHECK(case_input_deliveries("package") == 0 &&
        case_input_deliveries("fallback") == 1);

  source_parse("case 'a|b' in @('a|b'|c)) cat <quoted ;; "
               "*) cat <fallback ;; esac");
  CHECK(case_input_deliveries("quoted") == 1 &&
        case_input_deliveries("fallback") == 0);
  source_parse("case 'a*b)' in @('a*b)'|c)) cat <quoted ;; "
               "*) cat <fallback ;; esac");
  CHECK(case_input_deliveries("quoted") == 1 &&
        case_input_deliveries("fallback") == 0);

  source_parse("case '' in @(debug|)) cat <empty ;; "
               "*) cat <fallback ;; esac");
  CHECK(case_input_deliveries("empty") == 1 &&
        case_input_deliveries("fallback") == 0);
  source_parse("case '' in +(|debug)) cat <empty ;; "
               "*) cat <fallback ;; esac");
  CHECK(case_input_deliveries("empty") == 1 &&
        case_input_deliveries("fallback") == 0);

  source_parse(
      "case 版-日本.txt in 版-@(日本|スウェーデン).txt) cat <locale ;; "
      "*) cat <fallback ;; esac");
  CHECK(case_input_deliveries("locale") == 1 &&
        case_input_deliveries("fallback") == 0);
  source_parse(
      "case 版-日本.zip in 版-@(日本|スウェーデン).txt) cat <locale ;; "
      "*) cat <fallback ;; esac");
  CHECK(case_input_deliveries("locale") == 0 &&
        case_input_deliveries("fallback") == 1);

  source_parse("case debug-arm in @(debug|release)-@(x86|arm)) "
               "cat <composed ;; *) cat <fallback ;; esac");
  CHECK(case_input_deliveries("composed") == 1 &&
        case_input_deliveries("fallback") == 0);
  source_parse("case debug-riscv in @(debug|release)-@(x86|arm)) "
               "cat <composed ;; *) cat <fallback ;; esac");
  CHECK(case_input_deliveries("composed") == 0 &&
        case_input_deliveries("fallback") == 1);

  source_parse("case debug-arm in @(release|debug-@(arm|x86))) cat <yes ;; *) "
               "cat <no ;; esac");
  CHECK(case_input_deliveries("yes") == 1 && case_input_deliveries("no") == 0);

  source_parse("case debug-riscv in @(release|debug-@(arm|x86))) cat <yes ;; "
               "*) cat <no ;; esac");
  CHECK(case_input_deliveries("no") == 1 && case_input_deliveries("yes") == 0);

  source_parse(
      "case draft.txt in @(*.txt|*.md)) cat <yes ;; *) cat <no ;; esac");
  CHECK(case_input_deliveries("yes") == 1 && case_input_deliveries("no") == 0);

  source_parse(
      "case draft.zip in @(*.txt|*.md)) cat <yes ;; *) cat <no ;; esac");
  CHECK(case_input_deliveries("no") == 1 && case_input_deliveries("yes") == 0);

  source_parse("case v7 in @(v?|stable)) cat <yes ;; *) cat <no ;; esac");
  CHECK(case_input_deliveries("yes") == 1 && case_input_deliveries("no") == 0);

  source_parse("case v77 in @(v?|stable)) cat <yes ;; *) cat <no ;; esac");
  CHECK(case_input_deliveries("no") == 1 && case_input_deliveries("yes") == 0);

  source_parse("case é in @(?|?\?)) cat <yes ;; *) cat <no ;; esac");
  CHECK(case_input_deliveries("yes") == 1 && case_input_deliveries("no") == 0);

  source_parse("case v2 in @(v[12]|latest)) cat <yes ;; *) cat <no ;; esac");
  CHECK(case_input_deliveries("yes") == 1 && case_input_deliveries("no") == 0);

  source_parse("case v3 in @(v[12]|latest)) cat <yes ;; *) cat <no ;; esac");
  CHECK(case_input_deliveries("no") == 1 && case_input_deliveries("yes") == 0);

  source_parse(
      "case debug2 in @(debug|release)[12]) cat <yes ;; *) cat <no ;; esac");
  CHECK(case_input_deliveries("yes") == 1 && case_input_deliveries("no") == 0);

  source_parse("case v3 in @(v[!12]|latest)) cat <yes ;; *) cat <no ;; esac");
  CHECK(case_input_deliveries("yes") == 1 && case_input_deliveries("no") == 0);

  source_parse("case v2 in @(v[^12]|latest)) cat <yes ;; *) cat <no ;; esac");
  CHECK(case_input_deliveries("no") == 1 && case_input_deliveries("yes") == 0);

  source_parse(
      "case v3 in @(v[[:digit:]_]|latest)) cat <yes ;; *) cat <no ;; esac");
  CHECK(case_input_deliveries("yes") == 1 && case_input_deliveries("no") == 0);

  source_parse(
      "case v_ in @(v[[:digit:]_]|latest)) cat <yes ;; *) cat <no ;; esac");
  CHECK(case_input_deliveries("yes") == 1 && case_input_deliveries("no") == 0);

  source_parse(
      "case va in @(v[[:digit:]_]|latest)) cat <yes ;; *) cat <no ;; esac");
  CHECK(case_input_deliveries("no") == 1 && case_input_deliveries("yes") == 0);

  source_parse(
      "case backup.bak in !(*.bak|*.tmp)) cat <no ;; *) cat <yes ;; esac");
  CHECK(case_input_deliveries("yes") == 1 && case_input_deliveries("no") == 0);

  source_parse(
      "case notes.txt in !(*.bak|*.tmp)) cat <yes ;; *) cat <no ;; esac");
  CHECK(case_input_deliveries("yes") == 1 && case_input_deliveries("no") == 0);

  source_parse("case notes.txt in !(@(draft|temp).txt|*.tmp)) cat <yes ;; *) "
               "cat <no ;; esac");
  CHECK(case_input_deliveries("yes") == 1 && case_input_deliveries("no") == 0);

  const char glob_disagreement[] =
      "case é in @(?)) cat <character ;; *) cat <other ;; esac";
  CHECK(shell_dep_graph_parse(glob_disagreement, sizeof(glob_disagreement) - 1,
                              "/workspace", &limits,
                              &source_graph) == SHELL_DEP_EPARSE &&
        source_graph.node_count == 0 && source_graph.edge_count == 0);
  source_parse("case é in @(?)|@(?\?)) cat <both ;; "
               "*) cat <fallback ;; esac");
  CHECK(case_input_deliveries("both") == 1 &&
        case_input_deliveries("fallback") == 0);

  source_parse("if [[ debug == @(debug|release) ]]; then cat <chosen; "
               "else cat <fallback; fi");
  CHECK(case_input_deliveries("chosen") == 1 &&
        case_input_deliveries("fallback") == 0);
  source_parse("if [[ profile == @(debug|release) ]]; then cat <chosen; "
               "else cat <fallback; fi");
  CHECK(case_input_deliveries("chosen") == 0 &&
        case_input_deliveries("fallback") == 1);

  source_parse("if [[ '' == ?(debug|release) ]]; then cat <chosen; "
               "else cat <fallback; fi");
  CHECK(case_input_deliveries("chosen") == 1 &&
        case_input_deliveries("fallback") == 0);
  source_parse("if [[ debugdebug == ?(debug|release) ]]; then cat <chosen; "
               "else cat <fallback; fi");
  CHECK(case_input_deliveries("chosen") == 0 &&
        case_input_deliveries("fallback") == 1);

  source_parse("if [[ abba == +(a|b) ]]; then cat <chosen; "
               "else cat <fallback; fi");
  CHECK(case_input_deliveries("chosen") == 1 &&
        case_input_deliveries("fallback") == 0);
  source_parse("if [[ abbc == *(a|b) ]]; then cat <chosen; "
               "else cat <fallback; fi");
  CHECK(case_input_deliveries("chosen") == 0 &&
        case_input_deliveries("fallback") == 1);

  source_parse(
      "if [[ debug-arm == @(debug|release)-@(arm|x86) ]]; then cat <chosen; "
      "else cat <fallback; fi");
  CHECK(case_input_deliveries("chosen") == 1 &&
        case_input_deliveries("fallback") == 0);
  source_parse(
      "if [[ debug-riscv == @(debug|release)-@(arm|x86) ]]; then cat <chosen; "
      "else cat <fallback; fi");
  CHECK(case_input_deliveries("chosen") == 0 &&
        case_input_deliveries("fallback") == 1);

  source_parse(
      "if [[ debug-arm == @(release|debug-@(arm|x86)) ]]; then cat <chosen; "
      "else cat <fallback; fi");
  CHECK(case_input_deliveries("chosen") == 1 &&
        case_input_deliveries("fallback") == 0);
  source_parse(
      "if [[ debug-riscv == @(release|debug-@(arm|x86)) ]]; then cat <chosen; "
      "else cat <fallback; fi");
  CHECK(case_input_deliveries("chosen") == 0 &&
        case_input_deliveries("fallback") == 1);

  source_parse("if [[ draft.txt == @(*.txt|*.md) ]]; then cat <chosen; "
               "else cat <fallback; fi");
  CHECK(case_input_deliveries("chosen") == 1 &&
        case_input_deliveries("fallback") == 0);
  source_parse("if [[ draft.zip == @(*.txt|*.md) ]]; then cat <chosen; "
               "else cat <fallback; fi");
  CHECK(case_input_deliveries("chosen") == 0 &&
        case_input_deliveries("fallback") == 1);

  source_parse("if [[ é == @(?|?\?) ]]; then cat <chosen; "
               "else cat <fallback; fi");
  CHECK(case_input_deliveries("chosen") == 1 &&
        case_input_deliveries("fallback") == 0);
  source_parse("if [[ v77 == @(v?|stable) ]]; then cat <chosen; "
               "else cat <fallback; fi");
  CHECK(case_input_deliveries("chosen") == 0 &&
        case_input_deliveries("fallback") == 1);

  source_parse("if [[ v7 == @(v[[:digit:]_]|stable) ]]; then cat <chosen; "
               "else cat <fallback; fi");
  CHECK(case_input_deliveries("chosen") == 1 &&
        case_input_deliveries("fallback") == 0);
  source_parse("if [[ v2 == @(v[!12]|stable) ]]; then cat <chosen; "
               "else cat <fallback; fi");
  CHECK(case_input_deliveries("chosen") == 0 &&
        case_input_deliveries("fallback") == 1);

  source_parse("if [[ notes.txt == !(*.bak|*.tmp) ]]; then cat <chosen; "
               "else cat <fallback; fi");
  CHECK(case_input_deliveries("chosen") == 1 &&
        case_input_deliveries("fallback") == 0);
  source_parse("if [[ notes.tmp == !(*.bak|*.tmp) ]]; then cat <chosen; "
               "else cat <fallback; fi");
  CHECK(case_input_deliveries("chosen") == 0 &&
        case_input_deliveries("fallback") == 1);

  source_parse("if [[ é == @(?) ]]; then cat <character; "
               "else cat <bytes; fi");
  CHECK(case_input_deliveries("character") == 1 &&
        case_input_deliveries("bytes") == 1);
  source_parse("if [[ debug != @(debug|release) ]]; then cat <different; "
               "else cat <same; fi");
  CHECK(case_input_deliveries("different") == 0 &&
        case_input_deliveries("same") == 1);
  source_parse(
      "if [[ \"$profile\" == @(debug|release) ]]; then cat <configured; "
      "else cat <unknown; fi");
  CHECK(case_input_deliveries("configured") == 1 &&
        case_input_deliveries("unknown") == 1);

  source_parse("case v1 in v?) cat <selected ;; *) cat <fallback ;; esac");
  CHECK(case_input_deliveries("selected") == 1 &&
        case_input_deliveries("fallback") == 0);
  const char locale_sensitive[] =
      "case é in ?) cat <character ;; ?\?) cat <bytes ;; *) cat <later ;; esac";
  CHECK(shell_dep_graph_parse(locale_sensitive, sizeof(locale_sensitive) - 1,
                              "/workspace", &limits,
                              &source_graph) == SHELL_DEP_EPARSE &&
        source_graph.node_count == 0 && source_graph.edge_count == 0);
  source_parse("case \"$mode\" in ?) cat <single ;; *) cat <fallback ;; esac");
  CHECK(source_graph.nodes[0].group.case_selector_unresolved &&
        source_graph.nodes[0].group.case_selection_approximate &&
        case_input_deliveries("single") == 1 &&
        case_input_deliveries("fallback") == 1);
  source_parse("case é in ?|?\?) cat <both ;; *) cat <fallback ;; esac");
  CHECK(!source_graph.nodes[0].group.case_selection_approximate &&
        case_input_deliveries("both") == 1 &&
        case_input_deliveries("fallback") == 0);
  source_parse("case é in ?*) cat <selected ;; *) cat <fallback ;; esac");
  CHECK(!source_graph.nodes[0].group.case_selection_approximate &&
        case_input_deliveries("selected") == 1 &&
        case_input_deliveries("fallback") == 0);

  source_parse("true | case x in esac");
  source_parse("! true | case x in esac || cat <failure");
  CHECK(case_input_deliveries("failure") == 1 &&
        source_graph.nodes[0].group.pipeline_negated);
  source_parse("! case x in esac | case x in esac");
  CHECK(source_graph.nodes[1].group.pipeline_negated);
  source_parse("! true | case x in x) ;; esac && cat <unreachable");
  CHECK(case_input_deliveries("unreachable") == 0);
  source_parse("true; ! true | case x in x) exit ;; esac || cat <failure");
  CHECK(case_input_deliveries("failure") == 1);
  source_parse("false; true | case x in x) exit ;; esac || cat <failure");
  CHECK(case_input_deliveries("failure") == 1);
  source_parse("true; false | case x in x) exit ;; esac || cat <unreachable");
  CHECK(case_input_deliveries("unreachable") == 0);
  source_parse("false && true | case x in x) cat <unreachable ;; esac || "
               "cat <failure");
  CHECK(case_input_deliveries("unreachable") == 0 &&
        case_input_deliveries("failure") == 1);
  const char isolated[] = "true | case x in esac {fd}<input; cat <&$fd";
  CHECK(shell_dep_graph_parse(isolated, sizeof(isolated) - 1, "/workspace",
                              &limits, &source_graph) == SHELL_DEP_EPARSE &&
        source_graph.node_count == 0 && source_graph.edge_count == 0);
  source_parse("case x in esac {fd}<input; cat <&$fd");
  CHECK(case_input_deliveries("input") == 1);
  source_parse("exec {fd}<input || exit; true | case x in esac {fd}<&-; "
               "cat <&$fd");
  CHECK(case_input_deliveries("input") == 1);
  const char source[] =
      "case x in x) exec 3<input-a || exit ;; *) exit ;; esac; cat <&3";
  source_parse(source);
  uint32_t cases = 0;
  for (uint32_t i = 0; i < source_graph.node_count; i++) {
    const shell_dep_node_t *node = &source_graph.nodes[i];
    if (node->type == SHELL_NODE_GROUP &&
        node->group.kind == SHELL_GROUP_CASE) {
      cases++;
      CHECK(node->group.case_selector == source + 5 &&
            node->group.case_selector_length == 1 &&
            !node->group.case_selector_unresolved &&
            !node->group.case_selection_approximate);
    }
  }
  CHECK(cases == 1 && case_input_deliveries("input-a") == 1);

  const char unknown[] =
      "case \"$mode\" in a) exec 3<input-a || exit ;; "
      "b) exec 3<input-b || exit ;; *) exit ;; esac; cat <&3";
  source_parse(unknown);
  CHECK(source_graph.nodes[0].group.case_selector_unresolved &&
        source_graph.nodes[0].group.case_selection_approximate);
  CHECK(case_input_deliveries("input-a") == 1 &&
        case_input_deliveries("input-b") == 1);

  const char missing[] =
      "case \"$mode\" in a) exec 3<input-a || exit ;; *) : ;; esac; cat <&3";
  CHECK(shell_dep_graph_parse(missing, sizeof(missing) - 1, "/workspace",
                              &limits, &source_graph) == SHELL_DEP_EUNMODELED);

  const char resolved[] =
      "case \"$mode\" in x) cat <input-a ;; *) cat <input-b ;; esac";
  case_resolver_fixture_t fixture = {"1:x,", 4, 0};
  uint8_t unresolved[SHELL_DEP_MAX_NODES];
  CHECK(shell_dep_graph_parse_resolved(resolved, sizeof(resolved) - 1,
                                       "/workspace", &limits, &source_graph,
                                       case_resolver, &fixture,
                                       unresolved) == SHELL_DEP_OK);
  CHECK(fixture.calls == 1 &&
        !source_graph.nodes[0].group.case_selector_unresolved &&
        !source_graph.nodes[0].group.case_selection_approximate);
  CHECK(case_input_deliveries("input-a") == 1 &&
        case_input_deliveries("input-b") == 0 &&
        shell_dep_graph_validate(&source_graph).valid);

  source_parse("case \"$mode\" in esac");
  CHECK(source_graph.node_count >= 1 &&
        source_graph.nodes[0].type == SHELL_NODE_GROUP &&
        source_graph.nodes[0].group.case_selector_unresolved &&
        !source_graph.nodes[0].group.case_selection_approximate);
  source_parse("case x in x) false ;; *) true ;; esac || cat <fallback");
  CHECK(case_input_deliveries("fallback") == 1);
  source_parse("case x in y) false ;; esac && cat <success");
  CHECK(case_input_deliveries("success") == 1);
  source_parse("case \"$(printf x)\" in x) : ;; esac");
  uint32_t selector_substitutions = 0;
  for (uint32_t edge = 0; edge < source_graph.edge_count; edge++)
    if (source_graph.edges[edge].type == SHELL_EDGE_SUBST &&
        source_graph.edges[edge].to == 0 &&
        (source_graph.edges[edge].flags & SHELL_DEP_EDGE_FLAG_SUBST_SHELL_WORD))
      selector_substitutions++;
  CHECK(selector_substitutions == 1 &&
        source_graph.nodes[0].group.case_selector_unresolved);
  source_parse("case \"${mo\\\nde:-$fallback}\" in esac");
  unsigned reads = 0;
  for (uint32_t i = 0; i < source_graph.edge_count; i++) {
    const shell_dep_edge_t *edge = &source_graph.edges[i];
    if (edge->type != SHELL_EDGE_ENV ||
        !(edge->flags & SHELL_DEP_EDGE_FLAG_ENV_READ))
      continue;
    CHECK(edge->to == 0 &&
          source_graph.nodes[edge->from].type == SHELL_NODE_DOC);
    const shell_dep_doc_t *doc = &source_graph.nodes[edge->from].doc;
    if (doc->name_len == 4 && !memcmp(doc->name, "mode", 4))
      reads |= 1;
    else if (doc->name_len == 8 && !memcmp(doc->name, "fallback", 8))
      reads |= 2;
  }
  CHECK(reads == 3);
  static const struct {
    const char *source, *expected;
  } directories[] = {
      {"case a in a) cd /a || exit ;; *) cd /b || exit ;; esac; cat <item",
       "/a"},
      {"case \"$mode\" in a) cd /a || exit ;; *) cd /b || exit ;; esac; cat "
       "<item",
       NULL},
  };
  for (size_t i = 0; i < sizeof(directories) / sizeof(*directories); ++i) {
    source_parse(directories[i].source);
    CHECK(source_graph.nodes[0].group.case_join_imprecise ==
          (directories[i].expected == NULL));
    uint32_t files = 0;
    for (uint32_t node = 0; node < source_graph.node_count; node++) {
      if (source_graph.nodes[node].type != SHELL_NODE_DOC)
        continue;
      const shell_dep_doc_t *doc = &source_graph.nodes[node].doc;
      if (doc->path_len != 4 || memcmp(doc->path, "item", 4))
        continue;
      files++;
      CHECK(doc->cwd_known == (directories[i].expected != NULL));
      if (doc->cwd_known)
        CHECK(!strcmp(source_graph.cwd_buf.data + doc->cwd_offset,
                      directories[i].expected));
    }
    CHECK(files == 1);
  }
  source_parse("case x in x) case y in esac ;; esac");
  source_parse("case x in y) : ;; esac >report");

  /* Status-handled reads observe distinct descriptor availability facts.
   * Nine such versions require widening at the case completion join. */
  source_parse("case \"$mode\" in "
               "0) exec 21<a ;; 1) exec 22<a ;; 2) exec 23<a ;; "
               "3) exec 24<a ;; 4) exec 25<a ;; 5) exec 26<a ;; "
               "6) exec 27<a ;; 7) exec 28<a ;; 8) exec 29<a ;; "
               "*) exit ;; esac; "
               "read -u21 x || :; read -u22 x || :; read -u23 x || :; "
               "read -u24 x || :; read -u25 x || :; read -u26 x || :; "
               "read -u27 x || :; read -u28 x || :; read -u29 x || :");
  CHECK(source_graph.nodes[0].group.case_join_imprecise);
}

#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
/* A failing charge must stop a scanner, not merely change the final status
 * after traversing the entire remaining input. Exercise long spans directly
 * so a preceding admission scan cannot mask the late cutoff. */
static void source_raw_token_cutoffs(void) {
  char source[4096];
  static const char *const prefixes[] = {"#", "echo '", "echo \"", "echo ",
                                         "echo "};
  for (size_t i = 0; i < sizeof(prefixes) / sizeof(*prefixes); ++i) {
    size_t length = sizeof(source), prefix = strlen(prefixes[i]);
    memset(source, i == 4 ? '9' : 'x', length);
    memcpy(source, prefixes[i], prefix);
    if (i == 1 || i == 2)
      source[length - 1] = prefixes[i][prefix - 1];
    shell_tokenizer_state_t lexer;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&lexer, source, length, NULL));
    if (i != 0)
      CHECK(shell_tokenizer_next(&lexer, &token));
    shell_source_operation_begin(source, length);
    shell_source_work_limit(4);
    shellsplit_test_source_scan_reset();
    CHECK(!shell_tokenizer_next(&lexer, &token));
    CHECK(shell_source_work_exhausted());
    CHECK(shellsplit_test_source_scan_work() <= 8);
    CHECK(token.type == SHELL_TOKEN_END && token.start == NULL &&
          token.length == 0 && lexer.position == length && lexer.heredoc_error);
    shell_source_operation_end();
    CHECK(shell_tokenizer_init(&lexer, source, length, NULL));
    if (i != 0) {
      CHECK(shell_tokenizer_next(&lexer, &token));
      CHECK(shell_tokenizer_next(&lexer, &token));
      CHECK(token.position == 5 && token.length == length - 5);
    }
    CHECK(!shell_tokenizer_next(&lexer, &token));
    CHECK(!lexer.heredoc_error);
  }

  /* COPROC establishes a pending command at the compound body's offset.
   * Checking that role must stop at a failed charge without traversing the
   * entire gap, and must not report a match from an incomplete lookahead. */
  memset(source, ' ', sizeof(source));
  memcpy(source, "coproc ", 7);
  const char body[] = "{ :; }";
  memcpy(source + sizeof(source) - (sizeof(body) - 1), body, sizeof(body) - 1);
  shell_tokenizer_state_t lexer;
  shell_token_t token;
  CHECK(shell_tokenizer_init(&lexer, source, sizeof(source), NULL));
  CHECK(shell_tokenizer_next(&lexer, &token));
  CHECK(shell_tokenizer_pending_command(&lexer));
  shell_source_operation_begin(source, sizeof(source));
  shell_source_work_limit(4);
  shellsplit_test_source_scan_reset();
  CHECK(!shell_tokenizer_pending_command(&lexer));
  CHECK(shell_source_work_exhausted());
  CHECK(shellsplit_test_source_scan_work() <= 5);
  shell_source_operation_end();
  CHECK(shell_tokenizer_pending_command(&lexer));
}
#endif

static void case_work_limit(void) {
  const char trivia[] = " \\\n# comment before a case arm\nx) :;;";
  shell_source_case_arm_t arm;
  shell_source_operation_begin(trivia, sizeof(trivia) - 1);
  shell_source_work_limit(8);
  CHECK(shell_source_case_arm_boundary(trivia, sizeof(trivia) - 1, 0, &arm) ==
            SHELL_SOURCE_CASE_ARM_INCOMPLETE &&
        shell_source_work_exhausted());
  shell_source_operation_end();

  const char source[] = "case x in x) printf x ;; *) printf y ;; esac";
  size_t length = sizeof(source) - 1;
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  shell_parse_result_t fast;
  CHECK(shell_parse_fast(source, length, &strict, &fast) == SHELL_OK);

  shell_source_work_begin(length);
  shell_source_work_limit(10);
  CHECK(shell_dep_graph_parse_with_fast(source, length, "/workspace", &limits,
                                        &fast,
                                        &source_graph) == SHELL_DEP_ETRUNC);
  CHECK(source_graph.status ==
            (SHELL_DEP_STATUS_TRUNCATED | SHELL_DEP_STATUS_WORK_LIMIT) &&
        source_graph.node_count == 0 && source_graph.edge_count == 0);
  CHECK(shell_parse_fast(source, length, &strict, &fast) == SHELL_ETRUNC);
  CHECK(fast.status == (SHELL_STATUS_TRUNCATED | SHELL_STATUS_WORK_LIMIT) &&
        fast.count == 0 && fast.group_count == 0);
  CHECK(shell_parse_draft(source, length, &strict, &status_draft) ==
            SHELL_SOURCE_TRUNCATED &&
        status_draft.work_limit_exceeded && status_draft.prefix_length == 0);
  shell_command_t *commands = NULL;
  size_t count = 0;
  CHECK(shell_tokenize_commands(source, length, &commands, &count) ==
            SHELL_TOKENIZE_EOVERFLOW &&
        !commands && !count);
  shell_command_info_t *infos = NULL;
  CHECK(shell_process_command(source, length, NULL, &infos, &count) ==
            SHELL_PROCESS_EOUTPUT_LIMIT &&
        !infos && !count);
  shell_source_work_end();
  CHECK(shell_dep_graph_parse_with_fast(source, length, "/workspace", &limits,
                                        &fast,
                                        &source_graph) == SHELL_DEP_ETRUNC);
  CHECK(source_graph.status ==
            (SHELL_DEP_STATUS_TRUNCATED | SHELL_DEP_STATUS_WORK_LIMIT) &&
        source_graph.node_count == 0 && source_graph.edge_count == 0);
  source_parse(source);
}

/* Successful source admission does not supply resources for later lexical
 * construction or a child grammar walk. Check every possible work cutoff
 * through the first successful result, using a fresh operation each time. */
static void source_prevalidated_resource_boundaries(void) {
  static const char list[] = "echo a; echo b; echo c; echo d";
  static const char loop[] = "for i in a b; do echo x; done";
  enum {
    RESOURCE_FAST,
    RESOURCE_TOKENS,
    RESOURCE_CLOSED_CHILD,
    RESOURCE_DRAFT_GRAMMAR,
    RESOURCE_RECEIVED_CHILD,
    RESOURCE_FOR_HEADER,
    RESOURCE_MODE_COUNT
  };
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  for (unsigned mode = 0; mode < RESOURCE_MODE_COUNT; ++mode) {
    const char *source = mode == RESOURCE_FOR_HEADER ? loop : list;
    size_t length = strlen(source);
    bool finished = false;
    for (size_t budget = 0; budget < 8192; ++budget) {
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, source, length);
      CHECK(shell_source_bytes_status(source, length) == SHELL_SOURCE_COMPLETE);
      if (mode == RESOURCE_FAST || mode == RESOURCE_TOKENS)
        CHECK(shell_tokenizer_syntax_status(source, length, true) == SHELL_OK);
      shell_tokenizer_state_t lexer;
      if (mode == RESOURCE_FOR_HEADER) {
        shell_tokenizer_init_prechecked(&lexer, source, length);
        shell_token_t token;
        CHECK(shell_tokenizer_next_unstructured(&lexer, &token));
        CHECK(token.position == 0 && token.length == 3);
      }
      shell_source_work_limit(budget);
      switch (mode) {
      case RESOURCE_FAST: {
        shell_parse_result_t fast;
        shell_error_t error =
            shell_parse_prevalidated(source, length, &strict, &fast);
        if (shell_source_work_exhausted()) {
          CHECK(error == SHELL_ETRUNC);
          CHECK(fast.status ==
                (SHELL_STATUS_TRUNCATED | SHELL_STATUS_WORK_LIMIT));
          CHECK(!fast.count && !fast.group_count && !fast.case_clause_count);
        } else {
          CHECK(error == SHELL_OK && fast.count == 4);
        }
        break;
      }
      case RESOURCE_TOKENS: {
        shell_command_t *commands = NULL;
        size_t count = 0;
        shell_tokenize_status_t status = shell_tokenize_prevalidated_commands(
            source, length, true, &commands, &count, true, NULL, NULL);
        if (shell_source_work_exhausted()) {
          CHECK(status == SHELL_TOKENIZE_EOVERFLOW);
          CHECK(!commands && !count);
        } else {
          CHECK(status == SHELL_TOKENIZE_OK && count == 4 && commands);
          for (size_t i = 0; i < count; ++i)
            CHECK(commands[i].token_count >= 2);
        }
        shell_commands_free(commands, count);
        break;
      }
      case RESOURCE_CLOSED_CHILD: {
        shell_error_t error =
            shell_tokenizer_closed_process_syntax_status(source, length, 1);
        CHECK(error ==
              (shell_source_work_exhausted() ? SHELL_ETRUNC : SHELL_OK));
        break;
      }
      case RESOURCE_DRAFT_GRAMMAR: {
        /* This complete simple list has no unfinished lexical framing. */
        shell_source_draft_state_t grammar = {0};
        shell_source_status_t status = shell_source_draft_grammar(
            source, length, SHELL_SOURCE_END_RECEIVED, &grammar);
        CHECK(status == (shell_source_work_exhausted()
                             ? SHELL_SOURCE_TRUNCATED
                             : SHELL_SOURCE_COMPLETE));
        break;
      }
      case RESOURCE_RECEIVED_CHILD: {
        shell_source_status_t status =
            shell_source_received_child_status(source, length, 1);
        CHECK(status == (shell_source_work_exhausted()
                             ? SHELL_SOURCE_TRUNCATED
                             : SHELL_SOURCE_COMPLETE));
        break;
      }
      case RESOURCE_FOR_HEADER: {
        shell_loop_span_t header;
        size_t document_start;
        shell_source_status_t status = shell_source_draft_for_header(
            &lexer, &header, &document_start, false);
        if (shell_source_work_exhausted()) {
          CHECK(status == SHELL_SOURCE_TRUNCATED);
          CHECK(!header.body_start && !header.name_start && !header.name_end &&
                !header.words_start && !header.words_end && !document_start);
        } else {
          CHECK(status == SHELL_SOURCE_COMPLETE && header.body_start == 16);
        }
        break;
      }
      }
      finished = !shell_source_work_exhausted();
      shell_source_operation_end();
      if (finished)
        break;
    }
    CHECK(finished);
  }
}

/* The final lexical probes must not publish grammar or feature decisions
 * when a bounded operation fails. Sweep cutoffs rather than tying the tests
 * to specific scanner charges. */
static void source_conditional_resource_boundaries(void) {
  static const char *const inputs[] = {"[[ x ]]", "[[ x )", "[[ x ]"};
  static const shell_conditional_frame_t expected[] = {
      SHELL_CONDITIONAL_COMPLETE, SHELL_CONDITIONAL_INVALID,
      SHELL_CONDITIONAL_INCOMPLETE};
  for (size_t i = 0; i < sizeof inputs / sizeof *inputs; ++i) {
    size_t length = strlen(inputs[i]);
    bool finished = false;
    for (size_t budget = 0; budget < 8192; ++budget) {
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, inputs[i], length);
      shell_source_work_limit(budget);
      size_t classified;
      shell_conditional_t result =
          shell_conditional_parse_prefix(inputs[i], length, 0, &classified);
      finished = shell_source_resource_error() == SHELL_OK;
      CHECK(result.frame == (finished ? expected[i] : SHELL_CONDITIONAL_LIMIT));
      CHECK(classified <= length);
      if (!finished)
        CHECK(result.after == length);
      shell_source_operation_end();
      if (finished)
        break;
    }
    CHECK(finished);
  }
  static const char source[] = "[[ -v a[$(cat <<'EOF'\nx\nEOF\n)] ]]";
  size_t length = sizeof source - 1;
  SHELL_SOURCE_INLINE_STORAGE(storage);
  SHELL_SOURCE_OPERATION_BEGIN(storage, source, length);
  unsigned char small[1];
  shell_source_workspace_scope_t ws;
  shell_source_workspace_begin_retained(&ws, source, length, small,
                                        sizeof small);
  size_t classified;
  shell_conditional_t result =
      shell_conditional_parse_prefix(source, length, 0, &classified);
  CHECK(shell_source_resource_error() == SHELL_ETRUNC);
  CHECK(result.frame == SHELL_CONDITIONAL_LIMIT);
  shell_source_workspace_end(&ws);
  shell_source_operation_end();
  CHECK(shell_source_operation_begin_owned(source, length));
  result = shell_conditional_parse_prefix(source, length, 0, &classified);
  CHECK(shell_source_resource_error() == SHELL_OK);
  CHECK(result.frame != SHELL_CONDITIONAL_LIMIT);
  shell_source_operation_end();
}

typedef struct {
  unsigned count;
  bool exhaust;
} redirect_resource_fixture_t;

static shell_process_status_t
redirect_resource_visit(void *context, const shell_group_io_op_t *op,
                        const shell_redirect_word_t *word) {
  redirect_resource_fixture_t *fixture = context;
  CHECK(shell_source_resource_error() == SHELL_OK);
  CHECK(op->source_start < op->source_end && word->start <= word->end);
  ++fixture->count;
  if (fixture->exhaust)
    shell_source_work_fail();
  return SHELL_PROCESS_OK;
}

/* A preframed redirect list still needs resources for operand classification.
 * Do not pass an unqualified operation to a consumer, or confuse an exhausted
 * descriptor decoder with an invalid descriptor. */
static void source_redirect_resource_cutoffs(void) {
  static const struct {
    const char *source;
    unsigned operations;
  } inputs[] = {{">out", 1},  {">out 2>&1", 2},  {">&\"7\"", 1},
                {"&>foo", 2}, {">$(echo x)", 1}, {"2>&$'3'", 1},
                {">>out", 1}, {"> <(echo x)", 1}};
  for (size_t i = 0; i < sizeof inputs / sizeof *inputs; ++i) {
    const char *source = inputs[i].source;
    size_t length = strlen(source);
    for (unsigned lexical = 0; lexical < 2; ++lexical) {
      bool finished = false;
      for (size_t budget = 0; budget < 8192; ++budget) {
        SHELL_SOURCE_INLINE_STORAGE(storage);
        SHELL_SOURCE_OPERATION_BEGIN(storage, source, length);
        shell_source_operation_prechecked();
        shell_source_work_limit(budget);
        redirect_resource_fixture_t fixture = {0};
        bool found;
        shell_process_status_t status = shell_process_visit_redirects(
            source, 0, (uint32_t)length, 0, lexical != 0,
            redirect_resource_visit, &fixture, &found);
        finished = shell_source_resource_error() == SHELL_OK;
        CHECK(status ==
              (finished ? SHELL_PROCESS_OK : SHELL_PROCESS_EOUTPUT_LIMIT));
        CHECK(fixture.count <= inputs[i].operations);
        if (finished)
          CHECK(found && fixture.count == inputs[i].operations);
        shell_source_operation_end();
        if (finished)
          break;
      }
      CHECK(finished);
    }
  }
  static const char combined[] = "&>foo";
  SHELL_SOURCE_INLINE_STORAGE(storage);
  SHELL_SOURCE_OPERATION_BEGIN(storage, combined, sizeof combined - 1);
  shell_source_operation_prechecked();
  redirect_resource_fixture_t fixture = {.exhaust = true};
  bool found;
  CHECK(shell_process_visit_redirects(combined, 0, sizeof combined - 1, 0,
                                      false, redirect_resource_visit, &fixture,
                                      &found) == SHELL_PROCESS_EOUTPUT_LIMIT);
  CHECK(found && fixture.count == 1);
  shell_source_operation_end();
}

/* A partial match is not a truth proof, including a proof of non-match.
 * All scratch belongs to the enclosing conditional evaluation. */
static void source_conditional_truth_resource_cutoffs(void) {
  static const struct {
    const char *source;
    bool truth;
  } inputs[] = {{"[[ abc == a* ]]", true},
                {"[[ abcd == a*d ]]", true},
                {"[[ abc == a*z ]]", false},
                {"[[ abcdefghijklmnopqrstuvwxyz == *mnop* ]]", true},
                {"[[ aaaaabz == *a?b*z ]]", true},
                {"[[ aaaaacz == *a?b*z ]]", false},
                {"[[ é日x == *?日*?* ]]", true},
                {"[[ 日本 == *?日* ]]", false},
                {"[[ '-' == [a'-'z] ]]", true},
                {"[[ b == [a'-'z] ]]", false},
                {"[[ '-' == [!a-] ]]", false},
                {"[[ b == [!a-] ]]", true},
                {"[[ '*' == [*?] ]]", true},
                {"[[ x == [*?] ]]", false},
                {"[[ '?' == [!*?] ]]", false},
                {"[[ x == [^*?] ]]", true},
                {"[[ '' -ef abc ]]", false},
                {"[[ a == a ]]", true},
                {"[[ a == '' ]]", false},
                {"[[ '' == '' ]]", true},
                {"[[ -t -1 ]]", false},
                {"[[ abc == * ]]", true},
                {"[[ abc == a*b*c ]]", true},
                {"[[ abc == *a*b*c* ]]", true},
                {"[[ '' == *a* ]]", false}};
  for (size_t i = 0; i < sizeof inputs / sizeof *inputs; ++i) {
    const char *source = inputs[i].source;
    size_t length = strlen(source);
    bool finished = false;
    for (size_t budget = 0; budget < 8192; ++budget) {
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, source, length);
      shell_conditional_t condition =
          shell_conditional_parse(source, length, 0);
      CHECK(condition.frame == SHELL_CONDITIONAL_COMPLETE &&
            condition.count == 1);
      shell_source_work_limit(budget);
      size_t mark = shell_source_scratch_mark();
      shell_conditional_value_t unknown[2] = {0};
      bool truth = !inputs[i].truth;
      bool known = shell_conditional_evaluate(
          source, &condition.nodes[condition.root].primary, unknown, &truth,
          SHELL_BASH_OPTION_UNSPECIFIED);
      finished = shell_source_resource_error() == SHELL_OK;
      CHECK(known == finished);
      CHECK(truth == (finished ? inputs[i].truth : !inputs[i].truth));
      CHECK(shell_source_scratch_mark() == mark);
      shell_source_operation_end();
      if (finished)
        break;
    }
    CHECK(finished);
  }
}

/* Resolved callback bytes are not bounded by the spelling of an operand.
 * Their comparison and descriptor classification must charge the enclosing
 * operation, just like scanning an ordinary literal. */
static void source_resolved_conditional_cutoffs(void) {
  char left[4096], right[4096];
  memset(left, '0', sizeof left);
  memset(right, '0', sizeof right);
  const char *const inputs[] = {"[[ \"$x\" == \"$y\" ]]",
                                "[[ \"$x\" != \"$y\" ]]", "[[ -t \"$x\" ]]"};
  for (size_t i = 0; i < sizeof inputs / sizeof *inputs; ++i) {
    const char *source = inputs[i];
    size_t length = strlen(source);
    left[sizeof left - 1] = i == 2 ? 'x' : '0';
    shell_conditional_value_t values[2] = {{left, sizeof left, true},
                                           {right, sizeof right, true}};
    SHELL_SOURCE_INLINE_STORAGE(storage);
    SHELL_SOURCE_OPERATION_BEGIN(storage, source, length);
    shell_conditional_t condition = shell_conditional_parse(source, length, 0);
    CHECK(condition.frame == SHELL_CONDITIONAL_COMPLETE &&
          condition.count == 1);
    size_t mark = shell_source_scratch_mark();
    shell_source_limits_t saved = shell_source_limits_save();
    shell_source_work_limit(4);
    bool truth = i != 0;
    CHECK(!shell_conditional_evaluate(
        source, &condition.nodes[condition.root].primary, values, &truth,
        SHELL_BASH_OPTION_UNSPECIFIED));
    CHECK(truth == (i != 0) && shell_source_work_exhausted());
    CHECK(shell_source_scratch_mark() == mark);
    shell_source_limits_restore(saved);
    CHECK(shell_conditional_evaluate(
        source, &condition.nodes[condition.root].primary, values, &truth,
        SHELL_BASH_OPTION_UNSPECIFIED));
    CHECK(truth == (i == 0) && shell_source_resource_error() == SHELL_OK);
    CHECK(shell_source_scratch_mark() == mark);
    shell_source_operation_end();
  }
}

#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
/* Unlike exact-boundary lexical helpers, these parser probes may abandon
 * their outputs after resource exhaustion. A failure must not scan the tail. */
static void source_conditional_and_declaration_scan_cutoffs(void) {
  char source[4096];
  memset(source, 'x', sizeof source);
  memcpy(source, "[[ #", 4);
  memcpy(source + sizeof source - 6, "\nx ]] ", 6);
  SHELL_SOURCE_INLINE_STORAGE(storage);
  SHELL_SOURCE_OPERATION_BEGIN(storage, source, sizeof source);
  shell_source_limits_t saved = shell_source_limits_save();
  shell_source_work_limit(4);
  shellsplit_test_source_scan_reset();
  shell_conditional_t condition =
      shell_conditional_parse(source, sizeof source, 0);
  CHECK(condition.frame == SHELL_CONDITIONAL_LIMIT &&
        shell_source_work_exhausted());
  CHECK(shellsplit_test_source_scan_work() <= 32);
  shell_source_limits_restore(saved);
  CHECK(shell_conditional_parse(source, sizeof source, 0).frame ==
        SHELL_CONDITIONAL_COMPLETE);
  shell_source_operation_end();

  /* A mixed RHS first establishes quoted expansion context and then walks
   * the remaining literal fragments. Sweep the cutoff across both passes. */
  memset(source, 'a', sizeof source);
  const char prefix[] = "[[ x == \"$v\"";
  memcpy(source, prefix, sizeof prefix - 1);
  memcpy(source + sizeof source - 3, " ]]", 3);
  for (size_t budget = 0; budget <= 4 * sizeof source; budget += 64) {
    SHELL_SOURCE_OPERATION_BEGIN(storage, source, sizeof source);
    shell_source_work_limit(budget);
    shellsplit_test_source_scan_reset();
    condition = shell_conditional_parse(source, sizeof source, 0);
    CHECK(condition.frame == (shell_source_work_exhausted()
                                  ? SHELL_CONDITIONAL_LIMIT
                                  : SHELL_CONDITIONAL_COMPLETE));
    CHECK(shellsplit_test_source_scan_work() <= budget + 32);
    shell_source_operation_end();
  }
  SHELL_SOURCE_OPERATION_BEGIN(storage, source, sizeof source);
  CHECK(shell_conditional_parse(source, sizeof source, 0).frame ==
        SHELL_CONDITIONAL_COMPLETE);
  shell_source_operation_end();

  /* The declaration cursor is already in ordinary argument context after
   * the command word. Exercise a long argument and a comment separately. */
  memset(source, 'x', sizeof source);
  memcpy(source, "echo ", 5);
  source[sizeof source - 1] = '\n';
  for (unsigned comment = 0; comment < 2; ++comment) {
    source[5] = comment ? '#' : 'x';
    SHELL_SOURCE_OPERATION_BEGIN(storage, source, sizeof source);
    saved = shell_source_limits_save();
    shell_source_work_limit(4);
    shellsplit_test_source_scan_reset();
    shell_source_pending_heredoc_t declaration;
    size_t cursor = 5, operator_position = 0;
    shell_source_declaration_cursor_t state = {.word_boundary = true,
                                               .time_allowed = true};
    CHECK(shell_source_next_heredoc_declaration(
              source, sizeof source, &cursor, &declaration, &operator_position,
              &state, false) == SHELL_SOURCE_DECL_MALFORMED);
    CHECK(shell_source_work_exhausted() &&
          shellsplit_test_source_scan_work() <= 32);
    shell_source_limits_restore(saved);
    cursor = 5;
    state = (shell_source_declaration_cursor_t){.word_boundary = true,
                                                .time_allowed = true};
    CHECK(shell_source_next_heredoc_declaration(
              source, sizeof source, &cursor, &declaration, &operator_position,
              &state, false) == SHELL_SOURCE_DECL_LINE_END);
    CHECK(cursor == sizeof source - 1);
    shell_source_operation_end();
  }

  /* Case header lookahead must not publish the body offset of a pending
   * here-document when the comment hiding that newline was not scanned. */
  SHELL_SOURCE_OPERATION_BEGIN(storage, source, sizeof source);
  saved = shell_source_limits_save();
  shell_source_work_limit(4);
  shellsplit_test_source_scan_reset();
  CHECK(shell_source_case_document_start(source, sizeof source, 5) == 0);
  CHECK(shell_source_work_exhausted() &&
        shellsplit_test_source_scan_work() <= 32);
  shell_source_limits_restore(saved);
  CHECK(shell_source_case_document_start(source, sizeof source, 5) ==
        sizeof source);
  shell_source_operation_end();
}
#endif

#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
static bool empty_process_projection_byte(unsigned char byte, bool quoted,
                                          void *context) {
  (void)byte;
  (void)quoted;
  ++*(size_t *)context;
  return true;
}

/* The exact-boundary helper intentionally returns a complete boundary even
 * when work runs out. The projection consumers do not need that guarantee. */
static void source_empty_process_projection_cutoffs(void) {
  char source[4096];
  for (unsigned kind = 0; kind < 3; ++kind) {
    memset(source, ' ', sizeof source);
    source[0] = '<';
    source[1] = '(';
    source[sizeof source - 1] = ')';
    if (kind == 1) {
      source[2] = '#';
      memset(source + 3, 'x', sizeof source - 5);
      source[sizeof source - 2] = '\n';
    } else if (kind == 2) {
      /* Logical opener with a long continuation run. */
      for (size_t i = 1; i < sizeof source - 3; i += 2) {
        source[i] = '\\';
        source[i + 1] = '\n';
      }
      source[sizeof source - 3] = '(';
    }
    for (unsigned mode = 0; mode < 3; ++mode) {
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, source, sizeof source);
      shell_source_limits_t saved = shell_source_limits_save();
      shell_source_work_limit(4);
      shellsplit_test_source_scan_reset();
      size_t measured = 123, visited = 0;
      if (mode == 0) {
        CHECK(shell_process_measure_word_value(source, sizeof source,
                                               &measured) ==
                  SHELL_PROCESS_EOUTPUT_LIMIT &&
              !measured);
      } else if (mode == 1) {
        CHECK(!shell_source_visit_quoted_word(source, sizeof source,
                                              empty_process_projection_byte,
                                              &visited) &&
              !visited);
      } else {
        CHECK(!shell_source_word_is_elided(source, sizeof source));
      }
      CHECK(shell_source_work_exhausted() &&
            shellsplit_test_source_scan_work() <= 8);
      shell_source_limits_restore(saved);
      CHECK(shell_process_measure_word_value(source, sizeof source,
                                             &measured) == SHELL_PROCESS_OK &&
            !measured);
      CHECK(shell_source_visit_quoted_word(source, sizeof source,
                                           empty_process_projection_byte,
                                           &visited) &&
            !visited);
      CHECK(shell_source_word_is_elided(source, sizeof source));
      shell_source_operation_end();
    }
  }
}
#endif

/* Empty case groups legitimately produce no anomaly stages. This must not
 * skip the resource gate and publish successful empty signatures. */
static void source_empty_anomaly_stage_failure(void) {
  static const char source[] = "case x in esac";
  shell_anomaly_stages_t stages = {0};
  CHECK(shell_anomaly_stages_parse(source, sizeof source - 1, NULL, &stages) ==
            SHELL_PROCESS_OK &&
        !stages.count);
  SHELL_SOURCE_INLINE_STORAGE(storage);
  SHELL_SOURCE_OPERATION_BEGIN(storage, source, sizeof source - 1);
  shell_source_limits_t saved = shell_source_limits_save();
  shell_source_structural_fail();
  shell_netstring_buffer_t raw = {0}, typed = {0};
  size_t count = 123;
#ifdef SHELLSPLIT_TEST_ALLOCATOR
  shellsplit_test_alloc_reset();
#endif
  CHECK(shell_build_anomaly_netseqs_from_stages(&stages, NULL, &raw, &typed,
                                                &count) ==
        SHELL_PROCESS_EOUTPUT_LIMIT);
  CHECK(!raw.data && !raw.length && !typed.data && !typed.length && !count);
#ifdef SHELLSPLIT_TEST_ALLOCATOR
  CHECK(!shellsplit_test_alloc_count());
#endif
  shell_source_limits_restore(saved);
  CHECK(shell_build_anomaly_netseqs_from_stages(&stages, NULL, &raw, &typed,
                                                &count) == SHELL_PROCESS_OK);
  CHECK(raw.data && typed.data && !raw.length && !typed.length && !count);
  shell_netstring_buffer_free(&raw);
  shell_netstring_buffer_free(&typed);
  shell_source_operation_end();
  shell_anomaly_stages_free(&stages);
#ifdef SHELLSPLIT_TEST_ALLOCATOR
  shellsplit_test_alloc_reset();
#endif
}

/* An unresolved runtime operand is not a successful resource-limited decode.
 * Restore the saved allowance and retry with exactly the same scratch after
 * every failed pass; in particular, a failed write must not retain its buffer.
 */
static void source_test_value_resource_cutoffs(void) {
  static const struct {
    const char *word, *value;
  } cases[] = {
      {"abc", "abc"}, {"$'abc'", "abc"}, {"a\\\nb", "ab"}, {"\"$x\"", NULL}};
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    const char *word = cases[i].word;
    size_t length = strlen(word);
    bool finished = false;
    for (size_t budget = 0; budget < 8192; ++budget) {
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, word, length);
      shell_source_limits_t saved = shell_source_limits_save();
      size_t mark = shell_source_scratch_mark();
      shell_source_work_limit(budget);
      shell_test_value_t value;
      bool ok = shell_test_prepare_value(word, length, &value);
      finished = shell_source_resource_error() == SHELL_OK;
      CHECK(ok == finished);
      if (!finished) {
        CHECK(!value.known && !value.value && !value.value_length);
        CHECK(shell_source_scratch_mark() == mark);
        shell_source_limits_restore(saved);
        CHECK(shell_test_prepare_value(word, length, &value));
        CHECK(shell_source_resource_error() == SHELL_OK);
      }
      CHECK(value.source == word && value.length == length);
      CHECK(value.known == (cases[i].value != NULL));
      if (value.known)
        CHECK(value.value_length == strlen(cases[i].value) &&
              !memcmp(value.value, cases[i].value, value.value_length));
      shell_source_operation_end();
      if (finished)
        break;
    }
    CHECK(finished);
  }
}

static void source_test_program_resource_cutoffs(void) {
  /* A zero-argument test still allocates a node. Failed zero-length role
   * reservations must not leave an active program. */
  static const char empty_test[] = "test";
  bool finished = false;
  for (size_t budget = 0; budget < 32; ++budget) {
    SHELL_SOURCE_INLINE_STORAGE(storage);
    SHELL_SOURCE_OPERATION_BEGIN(storage, empty_test, sizeof empty_test - 1);
    size_t mark = shell_source_scratch_mark();
    shell_source_limits_t saved = shell_source_limits_save();
    shell_source_work_limit(budget);
    shell_test_program_t program;
    bool ok = shell_test_compile(NULL, 0, false, &program,
                                 SHELL_BASH_OPTION_UNSPECIFIED);
    finished = shell_source_resource_error() == SHELL_OK;
    CHECK(ok == finished);
    if (!finished) {
      CHECK(!program.active && !program.nodes && !program.count);
      CHECK(shell_source_scratch_mark() == mark);
      shell_source_limits_restore(saved);
      CHECK(shell_test_compile(NULL, 0, false, &program,
                               SHELL_BASH_OPTION_UNSPECIFIED));
    }
    CHECK(program.active && program.count == 1 && program.root == 0);
    shell_source_operation_end();
    if (finished)
      break;
  }
  CHECK(finished);

  static const char *const conditions[] = {"[[ -v name ]]", "[[ x == x ]]",
                                           "[[ -n x && -v name ]]",
                                           "[[ 1 -eq 1 ]]", "[[ abc -ef '' ]]"};
  for (size_t i = 0; i < sizeof conditions / sizeof *conditions; ++i) {
    const char *source = conditions[i];
    size_t length = strlen(source);
    finished = false;
    for (size_t budget = 0; budget < 8192; ++budget) {
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, source, length);
      unsigned char scratch[4096];
      shell_source_workspace_scope_t ws;
      shell_source_workspace_begin_retained(&ws, source, length, scratch,
                                            sizeof scratch);
      shell_conditional_t condition =
          shell_conditional_parse(source, length, 0);
      CHECK(condition.frame == SHELL_CONDITIONAL_COMPLETE);
      size_t mark = shell_source_scratch_mark();
      shell_source_limits_t saved = shell_source_limits_save();
      shell_source_work_limit(budget);
      shell_test_program_t program;
      bool ok = shell_test_compile_conditional(source, &condition, &program,
                                               SHELL_BASH_OPTION_UNSPECIFIED);
      finished = shell_source_resource_error() == SHELL_OK;
      CHECK(ok == finished);
      if (!finished) {
        CHECK(!program.active && !program.nodes && !program.words &&
              !program.count);
        CHECK(shell_source_scratch_mark() == mark);
        shell_source_limits_restore(saved);
        CHECK(shell_test_compile_conditional(source, &condition, &program,
                                             SHELL_BASH_OPTION_UNSPECIFIED));
      }
      CHECK(program.active && program.count == condition.count &&
            program.root == condition.root);
      shell_source_workspace_end(&ws);
      shell_source_operation_end();
      if (finished)
        break;
    }
    CHECK(finished);
  }
}

static void source_failed_arithmetic_reference(const char *name, size_t length,
                                               void *context) {
  CHECK(length == 1 && name[0] == 'a');
  ++*(unsigned *)context;
  shell_source_structural_fail();
}

static unsigned source_failed_test_lookup(const char *name, size_t length,
                                          void *context) {
  CHECK(length == 1 && (name[0] == 'a' || name[0] == 'b'));
  ++*(unsigned *)context;
  shell_source_structural_fail();
  return SHELL_TEST_TRUE;
}

static unsigned source_unknown_test_lookup(const char *name, size_t length,
                                           void *context) {
  (void)name;
  (void)length;
  ++*(unsigned *)context;
  return SHELL_TEST_FALSE | SHELL_TEST_TRUE;
}

/* A value-dependent error proof must be recomputed after value capture. */
static void source_test_refresh_transactions(void) {
  static const char source[] = "test \"$a\" \"$b\" \"$c\" \"$d\" \"$e\"";
  SHELL_SOURCE_INLINE_STORAGE(storage);
  SHELL_SOURCE_OPERATION_BEGIN(storage, source, sizeof source - 1);
  shell_test_value_t words[5];
  static const char *const initial[] = {"x", "y", "z", "w"};
  for (size_t i = 0; i < 5; ++i) {
    CHECK(shell_test_prepare_value(source + 5 + i * 5, 4, &words[i]));
    CHECK(!words[i].known);
    if (i < 4)
      CHECK(shell_test_set_value(&words[i], initial[i], 1));
  }
  shell_test_program_t program, fresh;
  unsigned calls = 0;
  CHECK(shell_test_compile(words, 5, false, &program,
                           SHELL_BASH_OPTION_UNSPECIFIED));
  CHECK(program.proven_error && program.uncertain);
  CHECK(shell_test_evaluate(&program, source_unknown_test_lookup, &calls) ==
        SHELL_TEST_ERROR_RESULT);
  CHECK(shell_test_set_value(&words[1], "=", 1));
  CHECK(shell_test_set_value(&words[3], "-a", 2));
  CHECK(shell_test_set_value(&words[4], "q", 1));
  CHECK(shell_test_refresh(&program));
  CHECK(shell_test_compile(words, 5, false, &fresh,
                           SHELL_BASH_OPTION_UNSPECIFIED));
  CHECK(!program.proven_error && !program.uncertain);
  CHECK(shell_test_evaluate(&program, source_unknown_test_lookup, &calls) ==
        SHELL_TEST_FALSE);
  CHECK(shell_test_evaluate(&fresh, source_unknown_test_lookup, &calls) ==
        SHELL_TEST_FALSE);
  shell_source_limits_t saved = shell_source_limits_save();
  shell_source_work_limit(0);
  CHECK(!shell_test_refresh(&program));
  CHECK(shell_source_work_exhausted());
  shell_source_limits_restore(saved);
  CHECK(shell_test_refresh(&program));
  CHECK(shell_test_evaluate(&program, source_unknown_test_lookup, &calls) ==
        SHELL_TEST_FALSE);
  shell_source_operation_end();

  /* A source-wide admission proof is not a temporary projection proof. */
  static const char invalid[] = "test x y z w q";
  SHELL_SOURCE_INLINE_STORAGE(other_storage);
  SHELL_SOURCE_OPERATION_BEGIN(other_storage, invalid, sizeof invalid - 1);
  for (size_t i = 0; i < 5; ++i)
    CHECK(shell_test_prepare_value(invalid + 5 + i * 2, 1, &words[i]));
  CHECK(shell_test_compile(words, 5, false, &program,
                           SHELL_BASH_OPTION_UNSPECIFIED));
  shell_test_prove_error(&program);
  CHECK(shell_test_refresh(&program));
  CHECK(program.proven_error);
  CHECK(shell_test_evaluate(&program, source_unknown_test_lookup, &calls) ==
        SHELL_TEST_ERROR_RESULT);
  shell_source_operation_end();
}

static void source_test_value_transactions(void) {
  static const char source[] = "\"$x\"";
  SHELL_SOURCE_INLINE_STORAGE(storage);
  SHELL_SOURCE_OPERATION_BEGIN(storage, source, sizeof source - 1);
  shell_test_value_t value;
  CHECK(shell_test_prepare_value(source, sizeof source - 1, &value));
  shell_source_limits_t saved = shell_source_limits_save();
  shell_source_work_limit(1);
  CHECK(!shell_test_set_value(&value, "12345", 5));
  CHECK(shell_source_work_exhausted());
  CHECK(!value.known && !value.value && !value.value_length);
  shell_source_limits_restore(saved);
  CHECK(shell_test_set_value(&value, "12345", 5));
  CHECK(value.known && value.number && value.integer == 12345);
  const char *old = value.value;
  saved = shell_source_limits_save();
  shell_source_structural_fail();
  CHECK(!shell_test_set_value(&value, "", 0));
  CHECK(value.value == old && value.value_length == 5 && value.known &&
        value.number && value.integer == 12345);
  shell_source_limits_restore(saved);
  CHECK(shell_test_set_value(&value, "", 0));
  CHECK(value.known && !value.number && !value.value_length);
  shell_source_operation_end();

  char name[4096];
  memset(name, 'a', sizeof name);
  SHELL_SOURCE_INLINE_STORAGE(name_storage);
  SHELL_SOURCE_OPERATION_BEGIN(name_storage, name, sizeof name);
  saved = shell_source_limits_save();
  shell_source_work_limit(4);
  CHECK(!shell_word_scalar_name(name, sizeof name));
  CHECK(shell_source_work_exhausted());
  shell_source_limits_restore(saved);
  CHECK(shell_word_scalar_name(name, sizeof name));
  shell_source_operation_end();
}

/* The first evaluation visits both names; the next lookup belongs to
 * correlation-axis collection. A failure there must stop later lookups. */
static unsigned source_failed_correlation_lookup(const char *name,
                                                 size_t length, void *context) {
  CHECK(length == 1 && (name[0] == 'a' || name[0] == 'b'));
  if (++*(unsigned *)context == 3)
    shell_source_structural_fail();
  return SHELL_TEST_FALSE | SHELL_TEST_TRUE;
}

static void source_arithmetic_proof_failures(void) {
  static const char expression[] = "a+b+c";
  SHELL_SOURCE_INLINE_STORAGE(storage);
  SHELL_SOURCE_OPERATION_BEGIN(storage, expression, sizeof expression - 1);
  shell_source_limits_t saved = shell_source_limits_save();
  shell_source_stack_mark_t mark = shell_source_stack_mark();
  unsigned calls = 0;
  shell_arithmetic_scalar_result_t result = shell_arithmetic_analyze_scalar(
      expression, sizeof expression - 1, source_failed_arithmetic_reference,
      &calls);
  /* Keep the reference flag: a visitor may have borrowed the first name. */
  CHECK(!result.result.supported && !result.result.known && result.references);
  CHECK(calls == 1 && shell_source_structural_exhausted());
  shell_source_stack_mark_t after = shell_source_stack_mark();
  CHECK(after.block == mark.block && after.used == mark.used);
  shell_source_limits_restore(saved);
  result = shell_arithmetic_analyze_scalar(expression, sizeof expression - 1,
                                           NULL, NULL);
  CHECK(result.result.supported && result.references && !result.result.known);
  shell_source_structural_fail();
  CHECK(!shell_arithmetic_analyze("", 0).supported);
  CHECK(!shell_arithmetic_analyze_scalar("", 0, NULL, NULL).result.supported);
  CHECK(!shell_arithmetic_substring_supported(":", 1));
  shell_source_operation_end();

  /* Neither whitespace nor radix-digit probing needs an exact cursor after
   * failure. Preserve exact boundaries in their existing shared helper. */
  char source[4098];
  source[0] = '1';
  for (size_t i = 1; i < sizeof source - 1; i += 2) {
    source[i] = '\\';
    source[i + 1] = '\n';
  }
  source[sizeof source - 1] = '2';
  for (unsigned kind = 0; kind < 3; ++kind) {
    if (kind == 2)
      memset(source, '1', sizeof source);
    const char *input = source + (kind == 0);
    size_t length = sizeof source - (kind == 0);
    SHELL_SOURCE_OPERATION_BEGIN(storage, input, length);
    saved = shell_source_limits_save();
    shell_source_work_limit(4);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    shellsplit_test_source_scan_reset();
#endif
    if (kind == 0)
      CHECK(!shell_arithmetic_analyze(input, length).supported);
    else if (kind == 1) {
      shell_source_arithmetic_number_t number;
      CHECK(!shell_source_scan_arithmetic_number(input, length, 0, &number));
      CHECK(number.after == 1);
    } else
      CHECK(!shell_arithmetic_analyze_scalar(input, length, NULL, NULL)
                 .result.supported);
    CHECK(shell_source_work_exhausted());
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    CHECK(shellsplit_test_source_scan_work() <= 6);
#endif
    shell_source_limits_restore(saved);
    if (kind == 0) {
      shell_arithmetic_result_t value = shell_arithmetic_analyze(input, length);
      CHECK(value.supported && value.known && value.value == 2);
    } else if (kind == 1) {
      shell_arithmetic_result_t value = shell_arithmetic_analyze(input, length);
      CHECK(value.supported && value.known && value.value == 12);
    } else {
      result = shell_arithmetic_analyze_scalar(input, length, NULL, NULL);
      CHECK(result.result.supported && !result.result.known);
    }
    shell_source_operation_end();
  }
}

static void source_test_proof_failures(void) {
  static const char expression[] = "-n x";
  SHELL_SOURCE_INLINE_STORAGE(storage);
  SHELL_SOURCE_OPERATION_BEGIN(storage, expression, sizeof expression - 1);
  shell_test_value_t values[2];
  CHECK(shell_test_prepare_value(expression, 2, &values[0]));
  CHECK(shell_test_prepare_value(expression + 3, 1, &values[1]));
  shell_test_program_t program;
  CHECK(shell_test_compile(values, 2, false, &program,
                           SHELL_BASH_OPTION_UNSPECIFIED));
  shell_source_limits_t saved = shell_source_limits_save();
  shell_source_work_limit(0);
  unsigned calls = 0;
  CHECK(shell_test_evaluate(&program, source_unknown_test_lookup, &calls) ==
        SHELL_TEST_ERROR_RESULT);
  CHECK(!calls && shell_source_work_exhausted());
  shell_source_limits_restore(saved);
  CHECK(shell_test_evaluate(&program, source_unknown_test_lookup, &calls) ==
        SHELL_TEST_TRUE);
  shell_source_structural_fail();
  CHECK(!shell_test_is_pure_scalar(&program));
  CHECK(shell_test_evaluate_stable_scalars(&program, source_unknown_test_lookup,
                                           &calls) == SHELL_TEST_ERROR_RESULT);
  shell_source_operation_end();

  static const char presence[] = "-v a -a -v b";
  static const size_t offsets[] = {0, 3, 5, 8, 11};
  static const size_t lengths[] = {2, 1, 2, 2, 1};
  SHELL_SOURCE_OPERATION_BEGIN(storage, presence, sizeof presence - 1);
  shell_test_value_t operands[5];
  for (unsigned i = 0; i < 5; ++i)
    CHECK(shell_test_prepare_value(presence + offsets[i], lengths[i],
                                   &operands[i]));
  CHECK(shell_test_compile(operands, 5, false, &program,
                           SHELL_BASH_OPTION_UNSPECIFIED));
  saved = shell_source_limits_save();
  calls = 0;
  CHECK(shell_test_evaluate(&program, source_failed_test_lookup, &calls) ==
        SHELL_TEST_ERROR_RESULT);
  CHECK(calls == 1 && shell_source_structural_exhausted());
  shell_source_limits_restore(saved);
  calls = 0;
  CHECK(shell_test_evaluate(&program, source_unknown_test_lookup, &calls) ==
        (SHELL_TEST_FALSE | SHELL_TEST_TRUE));
  CHECK(calls == 2);
  calls = 0;
  CHECK(shell_test_evaluate_stable_scalars(&program,
                                           source_failed_correlation_lookup,
                                           &calls) == SHELL_TEST_ERROR_RESULT);
  CHECK(calls == 3 && shell_source_structural_exhausted());
  shell_source_operation_end();

  static const char replacement[] = "${x/a/b}";
  SHELL_SOURCE_OPERATION_BEGIN(storage, replacement, sizeof replacement - 1);
  const shell_test_literal_inverse_t inverse = {
      .mode = SHELL_TEST_INVERSE_FIRST,
      .pattern = {replacement + 4, 1},
      .replacement = {replacement + 6, 1}};
  shell_test_preimages_t preimages;
  /* bbbb has five preimages, exceeding the four-entry proof capacity. */
  CHECK(!shell_test_literal_preimages(&inverse, "bbbb", 4, &preimages));
  CHECK(!preimages.count && !preimages.empty);
  bool finished = false;
  saved = shell_source_limits_save();
  for (size_t budget = 0; budget < 512; ++budget) {
    shell_source_limits_restore(saved);
    shell_source_work_limit(budget);
    finished = shell_test_literal_preimages(&inverse, "bb", 2, &preimages);
    CHECK(finished == (shell_source_resource_error() == SHELL_OK));
    if (finished) {
      CHECK(preimages.count == 3 && !preimages.empty);
      break;
    }
    CHECK(!preimages.count && !preimages.empty);
  }
  CHECK(finished);
  shell_source_limits_restore(saved);
  shell_source_structural_fail();
  CHECK(!shell_test_literal_preimages(&inverse, "b", 1, &preimages));
  CHECK(!preimages.count && !preimages.empty);
  shell_source_operation_end();

  static const char repeated[] = "$x$x";
  SHELL_SOURCE_OPERATION_BEGIN(storage, repeated, sizeof repeated - 1);
  const shell_test_repeat_t repeat = {
      .source = repeated, .starts = {0, 2}, .ends = {2, 4}, .count = 2};
  shell_dep_scalar_literal_t middle = {"abab", 4};
  shell_test_word_equation_t equation;
  const shell_dep_scalar_literal_t empty = {0}, prefix = {"a", 1};
  saved = shell_source_limits_save();
  shell_source_structural_fail();
  CHECK(!shell_test_repeat_middle(&repeat, &middle) && middle.value_len == 4);
  shell_test_word_equation(&repeat, prefix, empty, &repeat, empty, empty,
                           &equation);
  CHECK(equation.kind == SHELL_TEST_EQUATION_UNKNOWN);
  shell_source_limits_restore(saved);
  CHECK(shell_test_repeat_middle(&repeat, &middle) && middle.value_len == 2);
  shell_test_word_equation(&repeat, prefix, empty, &repeat, empty, empty,
                           &equation);
  CHECK(equation.kind == SHELL_TEST_EQUATION_DISJOINT);
  shell_source_operation_end();

  static const char length_word[] = "${#x}";
  SHELL_SOURCE_OPERATION_BEGIN(storage, length_word, sizeof length_word - 1);
  /* Exact byte and UTF-8 character counts of five two-byte characters. */
  const shell_test_locale_values_t locale = {.lengths = {2, 1},
                                             .bytes = {{'1', '0'}, {'5'}}};
  const shell_test_abstract_constraint_t constraint = {.locale_values =
                                                           &locale};
  char bytes[SHELL_TEST_CATEGORY_VALUE_BYTES];
  memset(bytes, '!', sizeof bytes);
  size_t length = SIZE_MAX;
  saved = shell_source_limits_save();
  shell_source_work_limit(0);
  CHECK(!shell_test_locale_word(&constraint, false, bytes, &length));
  CHECK(length == SIZE_MAX && bytes[0] == '!');
  shell_source_limits_restore(saved);
  CHECK(shell_test_locale_word(&constraint, false, bytes, &length));
  CHECK(length == 2 && !memcmp(bytes, "10", 2));
  CHECK(shell_test_locale_word(&constraint, true, bytes, &length));
  CHECK(length == 1 && bytes[0] == '5');
  shell_source_operation_end();
}

/* An observer can run out of resources while building a fact or edge. Its
 * void result is not permission to visit another operand after that failure. */
typedef struct {
  unsigned calls, lookups;
  bool fail;
} source_test_visit_state_t;

static void source_test_visit(source_test_visit_state_t *state) {
  ++state->calls;
  if (state->fail)
    shell_source_structural_fail();
}

static void source_test_file_visit(const shell_test_value_t *word,
                                   unsigned predicates, void *context) {
  (void)word;
  (void)predicates;
  source_test_visit(context);
}

static void source_test_comparison_visit(const shell_test_value_t *left,
                                         const shell_test_value_t *right,
                                         unsigned predicates, void *context) {
  (void)left;
  (void)right;
  (void)predicates;
  source_test_visit(context);
}

static void source_test_equality_visit(const shell_test_value_t *left,
                                       const shell_test_value_t *right,
                                       void *context) {
  (void)left;
  (void)right;
  source_test_visit(context);
}

static void source_test_nullness_visit(const shell_test_value_t *word,
                                       void *context) {
  (void)word;
  source_test_visit(context);
}

static void source_test_presence_visit(const char *name, size_t length,
                                       void *context) {
  (void)name;
  (void)length;
  source_test_visit(context);
}

static unsigned source_test_refine_lookup(const char *name, size_t length,
                                          void *context) {
  (void)name;
  (void)length;
  ++((source_test_visit_state_t *)context)->lookups;
  return SHELL_TEST_FALSE | SHELL_TEST_TRUE;
}

static bool source_test_refine_assume(const char *name, size_t length,
                                      unsigned wanted, void *context) {
  (void)name;
  (void)length;
  CHECK(wanted == SHELL_TEST_TRUE);
  source_test_visit(context);
  return true;
}

static void source_test_observer_failures(void) {
  static const char *const expressions[] = {
      "-r a -a -w b", "a -nt b -a c -ot d", "a = b -a c != d",
      "-n a -a -z b", "-v a -a -v b",       "$op a -a $other b"};
  for (unsigned kind = 0; kind < sizeof expressions / sizeof *expressions;
       ++kind) {
    const char *source = expressions[kind];
    size_t length = strlen(source);
    SHELL_SOURCE_INLINE_STORAGE(storage);
    SHELL_SOURCE_OPERATION_BEGIN(storage, source, length);
    shell_test_value_t values[7];
    unsigned count = 0;
    for (size_t first = 0, last; first < length; first = last + 1) {
      last = first;
      while (last < length && source[last] != ' ')
        ++last;
      CHECK(count < sizeof values / sizeof *values);
      CHECK(shell_test_prepare_value(source + first, last - first,
                                     &values[count++]));
    }
    shell_test_program_t program;
    CHECK(shell_test_compile(values, count, false, &program,
                             SHELL_BASH_OPTION_UNSPECIFIED));
    CHECK(program.uncertain == (kind == 5));
    shell_source_limits_t saved = shell_source_limits_save();
    for (unsigned run = 0; run < 3; ++run) {
      shell_source_limits_restore(saved);
      source_test_visit_state_t state = {.fail = run == 1};
      if (run == 2)
        shell_source_structural_fail();
      switch (kind) {
      case 0:
      case 5:
        shell_test_observe_files(&program, source_test_file_visit, &state);
        break;
      case 1:
        shell_test_observe_comparisons(&program, source_test_comparison_visit,
                                       &state);
        break;
      case 2:
        shell_test_observe_string_equalities(
            &program, source_test_equality_visit, &state);
        break;
      case 3:
        shell_test_observe_string_nullness(&program, source_test_nullness_visit,
                                           &state);
        break;
      case 4:
        shell_test_observe_presence(&program, source_test_presence_visit,
                                    &state);
        break;
      }
      CHECK(state.calls == 2 - run);
      CHECK(shell_source_structural_exhausted() == (run != 0));
    }
    shell_source_limits_restore(saved);
    if (kind == 4) {
      for (unsigned run = 0; run < 3; ++run) {
        shell_source_limits_restore(saved);
        source_test_visit_state_t state = {.fail = run == 1};
        if (run == 2)
          shell_source_work_limit(0);
        bool ok = shell_test_require(&program, SHELL_TEST_TRUE,
                                     source_test_refine_lookup,
                                     source_test_refine_assume, &state);
        CHECK(ok == (run == 0));
        CHECK(state.calls == 2 - run);
        CHECK(state.lookups == (run == 2 ? 0 : 2));
        CHECK(shell_source_resource_error() == (run ? SHELL_ETRUNC : SHELL_OK));
      }
    }
    shell_source_operation_end();
  }
}

/* Tilde classification and the opaque-expansion fallback can complete their
 * lexical decision after exhausting work. Neither qualifies a supported
 * arithmetic operand unless the resource checks also succeed. */
static void source_conditional_arithmetic_cutoffs(void) {
  static const char *const words[] = {"~",         "a=~", "$\\\n{x}",
                                      "$(echo x)", "1",   "$((1/0))"};
  for (size_t i = 0; i < sizeof words / sizeof *words; ++i) {
    const char *word = words[i];
    size_t length = strlen(word);
    bool finished = false;
    for (size_t budget = 0; budget < 8192; ++budget) {
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, word, length);
      shell_source_work_limit(budget);
      size_t mark = shell_source_scratch_mark();
      shell_arithmetic_scalar_result_t result =
          shell_conditional_arithmetic_operand(word, length, NULL, 0, false,
                                               NULL, NULL);
      finished = shell_source_resource_error() == SHELL_OK;
      CHECK(result.result.supported == finished);
      CHECK(shell_source_scratch_mark() == mark);
      if (!finished)
        CHECK(!result.result.known && !result.unresolved && !result.references);
      else if (i == 4)
        CHECK(result.result.known && result.result.value == 1);
      shell_source_operation_end();
      if (finished)
        break;
    }
    CHECK(finished);
  }
}

typedef struct {
  const char *payload;
  size_t length, calls;
} arithmetic_resource_fixture_t;

static shell_expand_status_t
arithmetic_resource_resolver(const shell_expand_word_request_t *request,
                             const char **netargv, size_t *length,
                             void *context) {
  arithmetic_resource_fixture_t *fixture = context;
  CHECK(request->purpose == SHELL_EXPAND_WORD_CONDITIONAL_ARITHMETIC);
  CHECK(request->word_offset == 3 && request->word_length == 2);
  ++fixture->calls;
  *netargv = fixture->payload;
  *length = fixture->length;
  return SHELL_EXPAND_RESOLVED;
}

/* A fixed traversal-depth cap is a capacity refusal, not malformed callback
 * bytes. Check the same boundary through the public processor as well. */
static void source_arithmetic_depth_status(void) {
  static const char source[] = "[[ $x -eq 1 ]]";
  shellsplit_graph_fixture_t graph;
  CHECK(shellsplit_graph_fixture_init(&graph, SHELLSPLIT_FIXTURE_RESOLVED,
                                      sizeof source - 1, 1, false, 0));
  for (unsigned depth = SHELL_MAX_SUBCOMMANDS - 1;
       depth <= SHELL_MAX_SUBCOMMANDS; ++depth) {
    char payload[2 * SHELL_MAX_SUBCOMMANDS + 16];
    size_t at = (size_t)snprintf(payload, sizeof payload, "%u:", 2 * depth + 1);
    memset(payload + at, '(', depth);
    at += depth;
    payload[at++] = '1';
    memset(payload + at, ')', depth);
    at += depth;
    payload[at++] = ',';
    arithmetic_resource_fixture_t fixture = {payload, at, 0};
    uint8_t unresolved[SHELL_DEP_MAX_NODES];
    bool fits = depth < SHELL_MAX_SUBCOMMANDS;
    CHECK(shell_dep_graph_parse_resolved(
              source, sizeof source - 1, "/", &graph.limits, graph.graph[0],
              arithmetic_resource_resolver, &fixture,
              unresolved) == (fits ? SHELL_DEP_OK : SHELL_DEP_ETRUNC));
    CHECK(fixture.calls == 1);
    if (fits)
      CHECK(shell_dep_graph_validate(graph.graph[0]).valid);
    else
      CHECK(graph.graph[0]->status == SHELL_DEP_STATUS_TRUNCATED &&
            !graph.graph[0]->node_count && !graph.graph[0]->edge_count);

    char command[2 * SHELL_MAX_SUBCOMMANDS + 7];
    memcpy(command, "(( ", 3);
    memset(command + 3, '(', depth);
    command[3 + depth] = '1';
    memset(command + 4 + depth, ')', depth);
    memcpy(command + 4 + 2 * depth, " ))", 3);
    size_t length = 2 * depth + 7;
    shell_limits_t strict = SHELL_LIMITS_DEFAULT;
    strict.strict_mode = true;
    shell_parse_result_t parsed;
    CHECK(shell_parse_fast(command, length, &strict, &parsed) == SHELL_OK);
    shell_processed_commands_t processed = {0};
    CHECK(shell_process_commands(command, length, NULL, &processed) ==
          (fits ? SHELL_PROCESS_OK : SHELL_PROCESS_EOUTPUT_LIMIT));
    if (!fits)
      CHECK(!processed.commands && !processed.command_count &&
            !processed.groups && !processed.group_count);
    shell_processed_commands_free(&processed);
  }
  shellsplit_graph_fixture_destroy(&graph);
}

static void source_arithmetic_resolver_scratch_failure(void) {
  static const char source[] = "[[ $x -eq 1 ]]";
  size_t length = sizeof source - 1, size;
  CHECK(shell_expand_cache_size(length, &size));
  size += shell_dep_workspace_alignment();
  void *workspace = malloc(size);
  CHECK(workspace);
  arithmetic_resource_fixture_t fixture = {"1:1,", 4, 0};
  shell_expand_cache_t cache;
  void *remainder;
  size_t remainder_size;
  CHECK(shell_expand_cache_init(arithmetic_resource_resolver, &fixture, source,
                                length, false, workspace, size, &cache,
                                &remainder, &remainder_size));
  shell_dep_expand_request_t request = {
      .word = source + 10,
      .word_length = 1,
      .owner = source,
      .owner_length = length,
      .purpose = SHELL_EXPAND_WORD_CONDITIONAL_ARITHMETIC,
      .eligible = true};
  SHELL_SOURCE_INLINE_STORAGE(storage);
  SHELL_SOURCE_OPERATION_BEGIN(storage, source, length);
  unsigned char small[1];
  shell_source_workspace_scope_t ws;
  shell_source_workspace_begin_retained(&ws, source, length, small,
                                        sizeof small);
  CHECK(!shell_expand_resolve(&request, &cache));
  CHECK(shell_source_scratch_exhausted() &&
        cache.error == SHELL_DEP_EWORKSPACE);
  CHECK(!cache.count && !shell_expand_lookup(&cache, request.word) &&
        !fixture.calls);
  shell_source_workspace_end(&ws);
  shell_source_operation_end();
  /* A new operation with sufficient scratch can classify the same literal. */
  CHECK(shell_expand_cache_init(arithmetic_resource_resolver, &fixture, source,
                                length, false, workspace, size, &cache,
                                &remainder, &remainder_size));
  SHELL_SOURCE_INLINE_STORAGE(retry_storage);
  SHELL_SOURCE_OPERATION_BEGIN(retry_storage, source, length);
  const shell_dep_word_value_t *value = shell_expand_resolve(&request, &cache);
  CHECK(value && !value->dynamic && !value->resolved && !fixture.calls &&
        cache.count == 1 && cache.error == SHELL_DEP_OK);
  shell_source_operation_end();
  free(workspace);
}

#ifdef SHELLSPLIT_TEST_ALLOCATOR
/* The quoted source projection is small to frame, but its final decoded
 * arithmetic expression requires multiple traversal blocks. A failed parse
 * cannot be weakened to a supported but unresolved runtime value. */
static void source_arithmetic_projection_allocation_failures(void) {
  enum { depth = 50 };
  char word[2 * depth + 8];
  size_t length = 0;
  word[length++] = '"';
  memset(word + length, '(', depth);
  length += depth;
  memcpy(word + length, "$((1))", 6);
  length += 6;
  memset(word + length, ')', depth);
  length += depth;
  word[length++] = '"';
  size_t allocations = 0;
  for (size_t failure = 0; failure <= allocations; ++failure) {
    shell_source_operation_begin(word, length);
    unsigned char scratch[4096];
    shell_source_workspace_scope_t ws;
    shell_source_workspace_begin_retained(&ws, word, length, scratch,
                                          sizeof scratch);
    shellsplit_test_alloc_fail_at(failure);
    size_t mark = shell_source_scratch_mark();
    shell_arithmetic_scalar_result_t result =
        shell_conditional_arithmetic_operand(word, length, NULL, 0, false, NULL,
                                             NULL);
    if (!failure)
      allocations = shellsplit_test_alloc_count();
    shellsplit_test_alloc_reset();
    if (!failure) {
      CHECK(allocations > 1 && shell_source_resource_error() == SHELL_OK);
      CHECK(result.result.supported && result.result.known &&
            result.result.value == 1);
    } else {
      CHECK(shell_source_resource_error() == SHELL_ENOMEM);
      CHECK(!result.result.supported && !result.result.known &&
            !result.unresolved);
    }
    CHECK(shell_source_scratch_mark() == mark);
    shell_source_workspace_end(&ws);
    shell_source_operation_end();
  }
}

/* A valid canonical callback result must not become EEXPAND merely because
 * arithmetic validation of its value could not allocate traversal frames. */
static void source_arithmetic_resolver_allocation_failures(void) {
  static const char source[] = "[[ $x -eq 1 ]]";
  size_t length = sizeof source - 1;
  enum { depth = 50 };
  char payload[2 * depth + 16];
  size_t at = (size_t)snprintf(payload, sizeof payload, "%u:", 2u * depth + 1);
  memset(payload + at, '(', depth);
  at += depth;
  payload[at++] = '1';
  memset(payload + at, ')', depth);
  at += depth;
  payload[at++] = ',';
  shellsplit_graph_fixture_t graph;
  CHECK(shellsplit_graph_fixture_init(&graph, SHELLSPLIT_FIXTURE_RESOLVED,
                                      length, 1, false, 0));
  arithmetic_resource_fixture_t fixture = {payload, at, 0};
  size_t allocations = 0;
  unsigned callback_failures = 0;
  uint8_t unresolved[SHELL_DEP_MAX_NODES];
  for (unsigned persistent = 0; persistent < 2; ++persistent) {
    for (size_t failure = 0; failure <= allocations; ++failure) {
      fixture.calls = 0;
      memset(unresolved, 0xff, sizeof unresolved);
      if (persistent)
        shellsplit_test_alloc_fail_from(failure);
      else
        shellsplit_test_alloc_fail_at(failure);
      shell_dep_error_t error = shell_dep_graph_parse_resolved(
          source, length, "/", &graph.limits, graph.graph[0],
          arithmetic_resource_resolver, &fixture, unresolved);
      if (!failure)
        allocations = shellsplit_test_alloc_count();
      shellsplit_test_alloc_reset();
      if (!failure) {
        CHECK(error == SHELL_DEP_OK && allocations && fixture.calls == 1);
        CHECK(shell_dep_graph_validate(graph.graph[0]).valid);
      } else {
        CHECK(error == SHELL_DEP_EWORKSPACE);
        CHECK(graph.graph[0]->status == SHELL_DEP_STATUS_ERROR &&
              !graph.graph[0]->node_count && !graph.graph[0]->edge_count &&
              !graph.graph[0]->scalar_assignments &&
              !graph.graph[0]->sair_operations && !graph.graph[0]->cwd_buf.len);
        for (size_t j = 0; j < sizeof unresolved; ++j)
          CHECK(!unresolved[j]);
        callback_failures += fixture.calls != 0;
      }
    }
  }
  CHECK(callback_failures);
  fixture.calls = 0;
  CHECK(shell_dep_graph_parse_resolved(source, length, "/", &graph.limits,
                                       graph.graph[0],
                                       arithmetic_resource_resolver, &fixture,
                                       unresolved) == SHELL_DEP_OK);
  CHECK(fixture.calls == 1 && shell_dep_graph_validate(graph.graph[0]).valid);
  shellsplit_graph_fixture_destroy(&graph);
}

/* Rendering retained stages outside their collecting operation must own and
 * clean up its traversal state on both one-shot and sustained OOM. No unrelated
 * operation may be needed to make a retry succeed. */
static void source_retained_stage_allocation_failures(void) {
  static const char *const inputs[] = {"$(echo echo) hi", "\"$(echo echo)\" hi",
                                       "$((1+2)) hi", "<(echo hi) arg"};
  for (size_t i = 0; i < sizeof inputs / sizeof *inputs; ++i) {
    shell_anomaly_stages_t stages = {0};
    CHECK(shell_anomaly_stages_parse(inputs[i], strlen(inputs[i]), NULL,
                                     &stages) == SHELL_PROCESS_OK);
    CHECK(!shell_source_operation_active());
    shell_netstring_buffer_t reference = {0}, typed = {0};
    size_t reference_count;
    CHECK(shell_build_anomaly_netseqs_from_stages(&stages, NULL, &reference,
                                                  &typed, &reference_count) ==
          SHELL_PROCESS_OK);
    shell_netstring_buffer_free(&typed);
    shellsplit_test_alloc_reset();
    shell_netstring_buffer_t sequence = {0};
    size_t count;
    CHECK(shell_build_command_netseq_from_stages(&stages, NULL, &sequence,
                                                 &count) == SHELL_PROCESS_OK);
    size_t allocations = shellsplit_test_alloc_count();
    CHECK(allocations > 1 && count == reference_count &&
          sequence.length == reference.length &&
          !memcmp(sequence.data, reference.data, reference.length));
    shell_netstring_buffer_free(&sequence);
    for (unsigned persistent = 0; persistent < 2; ++persistent) {
      for (size_t failure = 1; failure <= allocations; ++failure) {
        sequence = (shell_netstring_buffer_t){0};
        count = SIZE_MAX;
        if (persistent)
          shellsplit_test_alloc_fail_from(failure);
        else
          shellsplit_test_alloc_fail_at(failure);
        shell_process_status_t status = shell_build_command_netseq_from_stages(
            &stages, NULL, &sequence, &count);
        shellsplit_test_alloc_reset();
        CHECK(status == SHELL_PROCESS_ENOMEM);
        CHECK(!sequence.data && !sequence.length && !count);
        CHECK(!shell_source_operation_active() &&
              shell_source_resource_error() == SHELL_OK);
        CHECK(shell_build_command_netseq_from_stages(
                  &stages, NULL, &sequence, &count) == SHELL_PROCESS_OK);
        CHECK(count == reference_count && sequence.length == reference.length &&
              !memcmp(sequence.data, reference.data, reference.length));
        shell_netstring_buffer_free(&sequence);
      }
    }
    shell_netstring_buffer_free(&reference);
    shell_anomaly_stages_free(&stages);
  }
}
#endif

static void source_heredoc_resource_boundaries(void) {
  static const char *const inputs[] = {
      "echo a", "cat <<EOF\n$foo\nEOF\n", "cat <<EOF\n$(echo a)\nEOF\n",
      "cat <<EOF <<END\n$foo\nEOF\n$bar\nEND\n"};
  static const uint32_t expected[] = {0, 1, 1, 2};
  for (size_t i = 0; i < sizeof inputs / sizeof *inputs; ++i) {
    size_t length = strlen(inputs[i]);
    for (unsigned features = 0; features < 2; ++features) {
      bool finished = false;
      for (size_t budget = 0; budget < 8192; ++budget) {
        SHELL_SOURCE_INLINE_STORAGE(storage);
        SHELL_SOURCE_OPERATION_BEGIN(storage, inputs[i], length);
        shell_source_work_limit(budget);
        shell_heredoc_body_span_t spans[2];
        uint32_t count, combined = 0;
        bool ok = shell_tokenizer_collect_heredoc_body_spans(
            inputs[i], (uint32_t)length, spans, 2, &count, features != 0, 0,
            &combined);
        finished = shell_source_resource_error() == SHELL_OK;
        CHECK(ok == finished);
        if (finished)
          CHECK(count == expected[i]);
        shell_source_operation_end();
        if (finished)
          break;
      }
      CHECK(finished);
    }
  }
}

/* Cardinality proofs must terminate on interrupted child traversal, and a
 * work-limited lookahead must not turn a partial classification into proof. */
static void source_builtin_cardinality_cutoffs(void) {
  static const char *const words[] = {
      "abc",          "$(echo x)",   "$((1+2))",    "\"$(echo x)\"",
      "\"$((1+2))\"", "\"${name}\"", "\"$\\\n@\"",  "\\\n''",
      "{a,b}",        "\\\nx",       "\"${@:-x}\"", "\"${na\\\nme}\""};
  static const bool expected[] = {true,  false, false, true, true, true,
                                  false, true,  true,  true, true, true};
  for (size_t i = 0; i < sizeof words / sizeof *words; ++i) {
    size_t length = strlen(words[i]);
    bool finished = false;
    for (size_t budget = 0; budget < 8192; ++budget) {
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, words[i], length);
      shell_source_work_limit(budget);
      bool result = shell_builtin_word_guarantees_argument(words[i], length);
      finished = shell_source_resource_error() == SHELL_OK;
      CHECK(result == (finished && expected[i]));
      shell_source_operation_end();
      if (finished)
        break;
    }
    CHECK(finished);
  }
}

static bool source_builtin_projection_byte(unsigned char byte, void *context) {
  (void)byte;
  (void)context;
  CHECK(shell_source_resource_error() == SHELL_OK);
  return true;
}

static void source_builtin_projection_dynamic(const char *word, size_t length,
                                              bool quoted, void *context) {
  (void)word;
  (void)length;
  (void)quoted;
  (void)context;
  CHECK(shell_source_resource_error() == SHELL_OK);
}

static void source_builtin_projection_process(void *context) {
  (void)context;
  CHECK(shell_source_resource_error() == SHELL_OK);
}

static void source_builtin_projection_cutoffs(void) {
  static const char *const words[] = {
      "$'a'",     "<( )",          "$\\\n*",    "\"${name}\"",
      "$'x\\n'",  "\"$\\\nname\"", "abc",       "\"$(echo x)\"",
      "$\\\nfoo", "${\\\nfoo}",    "${foo\\\n}"};
  for (size_t i = 0; i < sizeof words / sizeof *words; ++i) {
    size_t length = strlen(words[i]);
    bool finished = false;
    for (size_t budget = 0; budget < 8192; ++budget) {
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, words[i], length);
      shell_source_work_limit(budget);
      bool result = shell_builtin_visit_word_impl(
          words[i], length, source_builtin_projection_byte,
          source_builtin_projection_dynamic, NULL, true,
          source_builtin_projection_process);
      finished = shell_source_resource_error() == SHELL_OK;
      CHECK(!result || finished);
      shell_source_operation_end();
      if (finished)
        break;
    }
    CHECK(finished);
  }
  static const char *const parameters[] = {"$\\\n*", "${foo\\\n}"};
  for (size_t i = 0; i < sizeof parameters / sizeof *parameters; ++i) {
    size_t length = strlen(parameters[i]);
    bool finished = false;
    for (size_t budget = 0; budget < 8192; ++budget) {
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, parameters[i], length);
      shell_source_work_limit(budget);
      bool scalar = shell_builtin_parameter_is_scalar(parameters[i], length);
      finished = shell_source_resource_error() == SHELL_OK;
      CHECK(scalar == finished);
      shell_source_operation_end();
      if (finished)
        break;
    }
    CHECK(finished);
  }
}

/* Ordinary, escaped and ANSI-C bytes have the same visitor-rejection
 * contract. The long-span probes may stop, unlike exact-boundary scans. */
static bool source_builtin_reject_byte(unsigned char byte, void *context) {
  (void)byte;
  ++*(unsigned *)context;
  return false;
}

static void source_builtin_visitor_rejection(void) {
  static const char *const words[] = {"abc", "\\abc", "'abc'", "$'abc'"};
  for (size_t i = 0; i < sizeof words / sizeof *words; ++i) {
    unsigned calls = 0;
    size_t length = strlen(words[i]);
    shell_source_operation_begin(words[i], length);
    CHECK(!shell_builtin_visit_single_word(
        words[i], length, source_builtin_reject_byte,
        source_builtin_projection_dynamic, &calls));
    CHECK(calls == 1 && shell_source_resource_error() == SHELL_OK);
    shell_source_operation_end();
  }
}

#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
static void source_builtin_long_projection_cutoffs(void) {
  static const struct {
    const char *prefix, *suffix;
  } spans[] = {{"<(", ")x"}, {"<(", ")x"}, {"${", "x}"}, {"", "<()"},
               {"$'", "x'"}, {"$", "'x'"}, {"$", "'x'"}, {"", "x"},
               {"${x", "}"}, {"$", "'x'"}};
  for (unsigned mode = 0; mode < sizeof spans / sizeof *spans; ++mode) {
    char word[4096];
    size_t length = strlen(spans[mode].prefix);
    memcpy(word, spans[mode].prefix, length);
    for (unsigned i = 0; i < 2000; ++i) {
      word[length++] = mode < 2 ? ' ' : '\\';
      word[length++] = mode < 2 ? ' ' : '\n';
    }
    memcpy(word + length, spans[mode].suffix, strlen(spans[mode].suffix));
    length += strlen(spans[mode].suffix);
    for (unsigned limited = 0; limited < 2; ++limited) {
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, word, length);
      if (limited)
        shell_source_work_limit(4);
      shellsplit_test_source_scan_reset();
      size_t after = SIZE_MAX;
      bool result = false;
      switch (mode) {
      case 0:
      case 9:
        result = shell_builtin_visit_word_impl(
            word, length, source_builtin_projection_byte,
            source_builtin_projection_dynamic, NULL, true,
            source_builtin_projection_process);
        break;
      case 1:
      case 7:
        result = shell_builtin_word_guarantees_argument(word, length);
        break;
      case 2:
      case 8:
        result = shell_builtin_parameter_is_scalar(word, length);
        break;
      case 3:
        result = shell_source_word_is_elided(word, length);
        break;
      case 4:
      case 5:
        result =
            shell_source_skip_complete_ansi_c_quote(word, length, 0, &after);
        CHECK(after == (limited ? SIZE_MAX : length));
        break;
      case 6:
        after = 0;
        result = shell_source_decode_ansi_c_word(
            word, length, &after, source_builtin_projection_byte, NULL);
        CHECK(after == (limited ? 0 : length));
        break;
      }
      CHECK(result == !limited);
      CHECK(shell_source_resource_error() ==
            (limited ? SHELL_ETRUNC : SHELL_OK));
      if (limited)
        CHECK(shellsplit_test_source_scan_work() <= 6);
      shell_source_operation_end();
    }
  }
}
#endif

/* Quote facts and literal extglob endpoints borrow no scratch. A nested
 * heredoc still needs temporary records during either inspection. */
static void source_heredoc_lookup_scratch_lifetimes(void) {
  static const char *const words[] = {
      "\"$(cat <<'E'\nx\nE\n)\"", "$(cat <<'E'\nx\nE\n)", "$(cat <<E\nx\nE\n)",
      "@($(cat <<'E'\nx\nE\n)|x)", "$(cat <<$(echo E)\nx\n$(echo E)\n)"};
  for (size_t i = 0; i < sizeof words / sizeof *words; ++i) {
    size_t length = strlen(words[i]), position = 0;
    shell_source_pending_heredoc_t pending;
    SHELL_SOURCE_INLINE_STORAGE(storage);
    CHECK(SHELL_SOURCE_OPERATION_BEGIN_OWNED(storage, words[i], length) ==
          SHELL_OK);
    CHECK(shell_source_parse_heredoc_delimiter(words[i], length, &position,
                                               &pending));
    CHECK(position == length);
    shell_source_operation_end();
    bool finished = false;
    for (size_t budget = 0; budget < 8192; ++budget) {
      CHECK(SHELL_SOURCE_OPERATION_BEGIN_OWNED(storage, words[i], length) ==
            SHELL_OK);
      size_t mark = shell_source_scratch_mark();
      shell_source_work_limit(budget);
      size_t after = SIZE_MAX;
      bool result = i == 3 ? shell_source_skip_literal_extglob(words[i], length,
                                                               0, &after)
                           : shell_source_literal_heredoc_quoted(&pending);
      finished = shell_source_resource_error() == SHELL_OK;
      CHECK(shell_source_scratch_mark() == mark);
      if (finished) {
        CHECK(result == (i == 0 || i == 3));
        if (i == 3)
          CHECK(after == length);
      }
      shell_source_operation_end();
      if (finished)
        break;
    }
    CHECK(finished);
  }
}

/* A failed printer pass must not retain an unfinished rope or its decoded
 * delimiter reservation. The pending spelling was admitted by the same
 * parser in an unconstrained operation before testing resource cutoffs. */
static void source_literal_heredoc_prepare_rollback(void) {
  static const char word[] = "$(cat <<'E'\nx\nE\n)";
  size_t length = sizeof word - 1, position = 0;
  shell_source_pending_heredoc_t pending;
  SHELL_SOURCE_INLINE_STORAGE(storage);
  CHECK(SHELL_SOURCE_OPERATION_BEGIN_OWNED(storage, word, length) == SHELL_OK);
  CHECK(
      shell_source_parse_heredoc_delimiter(word, length, &position, &pending));
  CHECK(position == length);
  shell_source_operation_end();
  bool finished = false;
  for (size_t budget = 0; budget < 8192; ++budget) {
    CHECK(SHELL_SOURCE_OPERATION_BEGIN_OWNED(storage, word, length) ==
          SHELL_OK);
    size_t mark = shell_source_scratch_mark();
    shell_source_work_limit(budget);
    shell_source_heredoc_delimiter_t delimiter = {0};
    finished = shell_source_prepare_literal_heredoc(&pending, &delimiter);
    CHECK(finished == (shell_source_resource_error() == SHELL_OK));
    if (!finished) {
      CHECK(!delimiter.bytes && !delimiter.length);
      CHECK(shell_source_scratch_mark() == mark);
    } else
      CHECK(delimiter.bytes && delimiter.length);
    shell_source_scratch_release(mark);
    shell_source_operation_end();
    if (finished)
      break;
  }
  CHECK(finished);
}

/* Flat and grouped preparation have the same scratch-lifetime contract:
 * failure must not retain a partial value or a reservation for its replay. */
static void source_flat_heredoc_prepare_rollback(void) {
  static const struct {
    const char *word, *value;
    bool quoted;
  } cases[] = {{"'abcdef'", "abcdef", true},
               {"$'a\\n'", "a\n", true},
               {"a\\\nb", "ab", false},
               {"''", "", true},
               {"plain", "plain", false}};
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    const char *word = cases[i].word;
    size_t length = strlen(word), position = 0;
    shell_source_pending_heredoc_t pending;
    SHELL_SOURCE_INLINE_STORAGE(storage);
    CHECK(SHELL_SOURCE_OPERATION_BEGIN_OWNED(storage, word, length) ==
          SHELL_OK);
    CHECK(shell_source_parse_heredoc_delimiter(word, length, &position,
                                               &pending));
    CHECK(position == length);
    shell_source_operation_end();
    bool complete = false;
    for (size_t budget = 0; budget < 1024; ++budget) {
      CHECK(SHELL_SOURCE_OPERATION_BEGIN_OWNED(storage, word, length) ==
            SHELL_OK);
      size_t mark = shell_source_scratch_mark();
      shell_source_work_limit(budget);
      shell_source_heredoc_delimiter_t value = {0};
      complete = shell_source_prepare_flat_heredoc(&pending, &value);
      CHECK(complete == (shell_source_resource_error() == SHELL_OK));
      if (!complete) {
        CHECK(!value.bytes && !value.length && !value.quoted);
        CHECK(shell_source_scratch_mark() == mark);
      } else {
        CHECK(value.bytes && value.length == strlen(cases[i].value) &&
              value.quoted == cases[i].quoted);
        CHECK(!memcmp(value.bytes, cases[i].value, value.length));
      }
      shell_source_scratch_release(mark);
      shell_source_operation_end();
      if (complete)
        break;
    }
    CHECK(complete);
  }
}

/* The delimiter's final numeric, named and array descriptor checks can
 * themselves exhaust work. Neither a missing-operand diagnosis nor a
 * successful ordinary-word classification survives an unfinished probe. */
static void source_heredoc_redirector_cutoffs(void) {
  static const struct {
    const char *source;
    shell_source_heredoc_word_status_t expected;
  } cases[] = {{"1234>x", SHELL_HEREDOC_WORD_MISSING},
               {"{fd}>x", SHELL_HEREDOC_WORD_MISSING},
               {"{foo[abc]}>x", SHELL_HEREDOC_WORD_MISSING},
               {"{foo[abc]}\\\n>x", SHELL_HEREDOC_WORD_MISSING},
               {"  #comment", SHELL_HEREDOC_WORD_MISSING},
               {"{foo[abc]} xx", SHELL_HEREDOC_WORD_COMPLETE},
               {"1234", SHELL_HEREDOC_WORD_COMPLETE}};
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    bool finished = false;
    for (size_t budget = 0; budget < 1024; ++budget) {
      SHELL_SOURCE_INLINE_STORAGE(storage);
      CHECK(SHELL_SOURCE_OPERATION_BEGIN_OWNED(storage, source, length) ==
            SHELL_OK);
      size_t position = 0;
      shell_source_pending_heredoc_t pending;
      shell_source_work_limit(budget);
      shell_source_heredoc_word_status_t status =
          shell_source_probe_heredoc_delimiter(source, length, &position,
                                               &pending);
      finished = shell_source_resource_error() == SHELL_OK;
      CHECK(status ==
            (finished ? cases[i].expected : SHELL_HEREDOC_WORD_INCOMPLETE));
      if (!finished)
        CHECK(position == 0);
      shell_source_operation_end();
      if (finished)
        break;
    }
    CHECK(finished);
  }
}

/* A retained body boundary is a lexical fact, not permission to publish
 * a successful framing result after the enclosing operation has failed. */
static void source_heredoc_cached_failure(void) {
  static const char source[] = "E\nbody\nE\n";
  size_t length = sizeof source - 1, position = 0;
  SHELL_SOURCE_INLINE_STORAGE(storage);
  CHECK(SHELL_SOURCE_OPERATION_BEGIN_OWNED(storage, source, length) ==
        SHELL_OK);
  shell_source_pending_heredoc_t pending;
  CHECK(shell_source_parse_heredoc_delimiter(source, length, &position,
                                             &pending));
  CHECK(position == 1);
  shell_source_heredoc_delimiter_t delimiter;
  CHECK(shell_source_prepare_heredoc(&pending, &delimiter));
  shell_source_heredoc_frame_t frame =
      shell_source_frame_heredoc(source, length, 2, &pending);
  CHECK(frame.complete && frame.body_end == 7);
  shell_source_limits_t limits = shell_source_limits_save();
  for (unsigned kind = 0; kind < 3; ++kind) {
    if (kind == 0)
      shell_source_work_fail();
    else if (kind == 1)
      shell_source_structural_fail();
    else
      CHECK(!shell_source_scratch_take(SIZE_MAX));
    CHECK(shell_source_resource_error() != SHELL_OK);
    frame = shell_source_frame_heredoc(source, length, 2, &pending);
    CHECK(!frame.complete && !frame.delimiter_prefix &&
          frame.confirmed_end == 2 && frame.after == length);
    size_t after = 0;
    bool prefix = true;
    CHECK(!shell_source_match_prepared_heredoc(source, length, 7, &delimiter,
                                               &after, &prefix, false));
    CHECK(after == length && !prefix);
    bool grouped = true;
    CHECK(!shell_source_heredoc_needs_printer(&pending, &grouped) && grouped);
    shell_source_limits_restore(limits);
    CHECK(shell_source_resource_error() == SHELL_OK);
    frame = shell_source_frame_heredoc(source, length, 2, &pending);
    CHECK(frame.complete && frame.body_end == 7);
    CHECK(shell_source_match_prepared_heredoc(source, length, 7, &delimiter,
                                              &after, &prefix, false));
    CHECK(after == length && !prefix);
    CHECK(shell_source_heredoc_needs_printer(&pending, &grouped) && !grouped);
  }
  shell_source_operation_end();
}

#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
/* The delimiter-only printer can discard an unsuccessful gap or descriptor
 * probe. Do not spend the remaining thousands of bytes on exact-boundary
 * helpers after a cutoff. Test both initial and resumed list states. */
static void source_literal_heredoc_scan_cutoffs(void) {
  static const struct {
    const char *prefix, *suffix;
    char byte;
  } cases[] = {{"$(", "echo x)", ' '},
               {"$(#", "\necho x)", 'x'},
               {"$(echo >", "out)", ' '},
               {"$(echo ", ")", '0'},
               {"$(echo x; #", "\necho y)", 'x'},
               {"$(cat <<E\n", "\nE\n)", 'x'}};
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    char source[4200];
    size_t head = strlen(cases[i].prefix);
    size_t tail = strlen(cases[i].suffix);
    memcpy(source, cases[i].prefix, head);
    memset(source + head, cases[i].byte, 4096);
    memcpy(source + head + 4096, cases[i].suffix, tail);
    size_t length = head + 4096 + tail;
    SHELL_SOURCE_INLINE_STORAGE(storage);
    CHECK(SHELL_SOURCE_OPERATION_BEGIN_OWNED(storage, source, length) ==
          SHELL_OK);
    size_t position = 0;
    shell_source_pending_heredoc_t pending;
    CHECK(shell_source_parse_heredoc_delimiter(source, length, &position,
                                               &pending));
    CHECK(position == length);
    shell_source_operation_end();
    for (size_t budget = 0; budget < 128; ++budget) {
      CHECK(SHELL_SOURCE_OPERATION_BEGIN_OWNED(storage, source, length) ==
            SHELL_OK);
      size_t mark = shell_source_scratch_mark();
      shell_source_stack_mark_t stack = shell_source_stack_mark();
      shell_source_work_limit(budget);
      shellsplit_test_source_scan_reset();
      position = 0;
      CHECK(shell_source_heredoc_fragment(source, length, &position) !=
            SHELL_HEREDOC_WORD_COMPLETE);
      CHECK(shell_source_resource_error() != SHELL_OK);
      /* Allow the small fixed number of charged lookahead transitions on
       * either side of the final byte, not another traversal of the gap. */
      CHECK(shellsplit_test_source_scan_work() <= budget + 32);
      CHECK(shell_source_scratch_mark() == mark);
      shell_source_stack_mark_t after = shell_source_stack_mark();
      CHECK(after.block == stack.block && after.used == stack.used);
      shell_source_operation_end();
    }
  }
}
#endif

/* The abstraction adapter owns two separate passes. Reject incomplete
 * counting or classification before using it for another allocation. */
static void source_abstraction_resource_cutoffs(void) {
  static const char *const inputs[] = {
      "echo /a/$X/b/$Y/c", "echo '/tmp/a'",  "case $x in a) echo a;; esac >out",
      "echo $X",           "echo $(echo x)", "[[ 1 == 1 ]]",
      "echo /a/$X/$Y",     "echo $na\\\nme"};
  for (size_t i = 0; i < sizeof inputs / sizeof *inputs; ++i) {
    const char *source = inputs[i];
    size_t length = strlen(source);
    bool finished = false;
    for (size_t budget = 0; budget < 8192; ++budget) {
#ifdef SHELLSPLIT_TEST_ALLOCATOR
      shellsplit_test_alloc_reset();
#endif
      shell_source_work_begin(length);
      shell_source_work_limit(budget);
      shell_abstract_command_t *result = NULL;
      shell_abstract_status_t status =
          shell_abstract_command_parse(source, length, &result);
      finished = !shell_source_work_exhausted();
      CHECK(!shell_source_operation_active());
      CHECK(status ==
            (finished ? SHELL_ABSTRACT_OK : SHELL_ABSTRACT_EOVERFLOW));
      CHECK((result != NULL) == finished);
#ifdef SHELLSPLIT_TEST_ALLOCATOR
      CHECK(shellsplit_test_alloc_after_resource_failure() == 0);
#endif
      shell_abstract_command_free(result);
      shell_source_work_end();
      if (finished)
        break;
    }
    CHECK(finished);
  }
#ifdef SHELLSPLIT_TEST_ALLOCATOR
  shellsplit_test_alloc_reset();
#endif
}

/* Resource-limited classifications must not qualify a legacy redirect. */
static void source_legacy_redirect_resource_cutoffs(void) {
  static const struct {
    const char *input;
    shell_process_legacy_redirect_target_t expected;
  } cases[] = {
      {"${x}", SHELL_PROCESS_LEGACY_REDIRECT_DUPLICATION},
      {"${x}/file", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"$x/path", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"$\\\n{fd}", SHELL_PROCESS_LEGACY_REDIRECT_DUPLICATION},
      {"~user/x", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
      {"[a]", SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED},
      {"$x'abc'", SHELL_PROCESS_LEGACY_REDIRECT_PATH},
  };
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    const char *source = cases[i].input;
    size_t length = strlen(source);
    bool finished = false;
    SHELL_SOURCE_INLINE_STORAGE(storage);
    for (size_t budget = 0; budget < 1024; ++budget) {
      CHECK(SHELL_SOURCE_OPERATION_BEGIN_OWNED(storage, source, length) ==
            SHELL_OK);
      shell_source_work_limit(budget);
      shell_process_legacy_redirect_target_t target =
          shell_process_classify_legacy_output_target(source, length);
      finished = shell_source_resource_error() == SHELL_OK;
      CHECK(target == (finished ? cases[i].expected
                                : SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED));
      shell_source_operation_end();
      if (finished)
        break;
    }
    CHECK(finished);
  }
}

/* The public result must be atomic, and construction must stop allocating
 * after a resource-limited count or classification, not just discard the
 * final result. Sweep through every work cutoff of each selected API. */
static void source_processor_transform_cutoffs(void) {
  enum { TRANSFORM, FLAT, STRUCTURED, ANOMALY };
  static const struct {
    const char *input;
    unsigned mode;
  } cases[] = {
      {"echo /a/$X/b/$Y/c", TRANSFORM},
      {"echo $(echo x)", TRANSFORM},
      {"echo /a/$X/b/$Y/c", FLAT},
      {"[[ 1 == 1 ]]", FLAT},
      {"[[ 1 == 1 ]]", STRUCTURED},
      {"[[ 1 == 1 ]]", ANOMALY},
      {"case $x in a) echo a;; esac >out", FLAT},
  };
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    const char *source = cases[i].input;
    size_t length = strlen(source);
    bool finished = false;
    for (size_t budget = 0; budget < 8192; ++budget) {
#ifdef SHELLSPLIT_TEST_ALLOCATOR
      shellsplit_test_alloc_reset();
#endif
      shell_source_work_begin(length);
      shell_source_work_limit(budget);
      if (cases[i].mode == TRANSFORM) {
        shell_transformed_command_t **result = NULL;
        size_t count = 0;
        shell_transform_status_t status =
            shell_transform_command_line(source, length, NULL, &result, &count);
        finished = !shell_source_work_exhausted();
        CHECK(status ==
              (finished ? SHELL_TRANSFORM_OK : SHELL_TRANSFORM_EOUTPUT_LIMIT));
        CHECK((result != NULL) == finished && (count != 0) == finished);
        shell_transformed_command_list_free(result, count);
      } else if (cases[i].mode == FLAT) {
        shell_command_info_t *result = NULL;
        size_t count = 0;
        shell_process_status_t status =
            shell_process_command(source, length, NULL, &result, &count);
        finished = !shell_source_work_exhausted();
        CHECK(status ==
              (finished ? SHELL_PROCESS_OK : SHELL_PROCESS_EOUTPUT_LIMIT));
        CHECK((result != NULL) == finished && (count != 0) == finished);
        shell_command_infos_free(result, count);
      } else if (cases[i].mode == STRUCTURED) {
        shell_processed_commands_t result = {0};
        shell_process_status_t status =
            shell_process_commands(source, length, NULL, &result);
        finished = !shell_source_work_exhausted();
        CHECK(status ==
              (finished ? SHELL_PROCESS_OK : SHELL_PROCESS_EOUTPUT_LIMIT));
        CHECK((result.commands != NULL) == finished &&
              (result.command_count != 0) == finished);
        if (!finished)
          CHECK(!result.groups && !result.group_count && !result.case_clauses &&
                !result.case_clause_count && !result.group_io_ops &&
                !result.group_io_op_count);
        shell_processed_commands_free(&result);
      } else {
        shell_anomaly_stages_t result = {0};
        shell_process_status_t status =
            shell_anomaly_stages_parse(source, length, NULL, &result);
        finished = !shell_source_work_exhausted();
        CHECK(status ==
              (finished ? SHELL_PROCESS_OK : SHELL_PROCESS_EOUTPUT_LIMIT));
        CHECK((result.commands != NULL) == finished &&
              (result.count != 0) == finished);
        shell_anomaly_stages_free(&result);
      }
      CHECK(!shell_source_operation_active());
#ifdef SHELLSPLIT_TEST_ALLOCATOR
      CHECK(shellsplit_test_alloc_after_resource_failure() == 0);
#endif
      shell_source_work_end();
      if (finished)
        break;
    }
    CHECK(finished);
  }
#ifdef SHELLSPLIT_TEST_ALLOCATOR
  shellsplit_test_alloc_reset();
#endif
}

#ifdef SHELLSPLIT_TEST_ALLOCATOR
/* Cover both aliased original/transformed strings and independently owned
 * replacements, including every partially constructed token array. */
static void source_transform_ownership_faults(void) {
  static const char *const inputs[] = {"echo literal $x", "echo /a/$X/b/$Y/c"};
  for (size_t i = 0; i < sizeof inputs / sizeof *inputs; ++i) {
    const char *source = inputs[i];
    size_t length = strlen(source);
    for (unsigned persistent = 0; persistent < 2; ++persistent) {
      size_t allocations = 0;
      for (size_t fail = 0; fail <= allocations + 1; ++fail) {
        bool inject = fail && fail <= allocations;
        if (!inject)
          shellsplit_test_alloc_reset();
        else if (persistent)
          shellsplit_test_alloc_fail_from(fail);
        else
          shellsplit_test_alloc_fail_at(fail);
        shell_transformed_command_t **result = NULL;
        size_t count = 0;
        shell_transform_status_t status =
            shell_transform_command_line(source, length, NULL, &result, &count);
        CHECK(status == (inject ? SHELL_TRANSFORM_ENOMEM : SHELL_TRANSFORM_OK));
        CHECK(inject ? !result && !count : result && count == 1);
        CHECK(!shell_source_operation_active());
        if (!fail)
          allocations = shellsplit_test_alloc_count();
        if (!inject) {
          bool aliased = false, separate = false;
          for (size_t j = 0; j < result[0]->token_count; ++j) {
            const shell_transformed_token_t *token = &result[0]->tokens[j];
            aliased |= token->original == token->transformed;
            separate |= token->original != token->transformed;
          }
          CHECK(aliased && separate);
        }
        shell_transformed_command_list_free(result, count);
      }
    }
  }
  shellsplit_test_alloc_reset();
}
#endif

static bool source_heredoc_body_visit_resource_check(const char *input,
                                                     size_t start,
                                                     size_t length, bool quoted,
                                                     void *context) {
  (void)input;
  (void)start;
  (void)quoted;
  CHECK(shell_source_resource_error() == SHELL_OK);
  CHECK(length == 2);
  ++*(unsigned *)context;
  return true;
}

static void source_heredoc_visit_resource_cutoffs(void) {
  static const char *const documents[] = {"'E'\nx\nE\n", "\"E\"\nx\nE\n",
                                          "E\nx\nE\n", "E\nx\n", "'E'\nx\n"};
  for (size_t i = 0; i < sizeof documents / sizeof *documents; ++i) {
    size_t length = strlen(documents[i]), position = 0;
    shell_source_pending_heredoc_t pending;
    SHELL_SOURCE_INLINE_STORAGE(storage);
    CHECK(SHELL_SOURCE_OPERATION_BEGIN_OWNED(storage, documents[i], length) ==
          SHELL_OK);
    CHECK(shell_source_parse_heredoc_delimiter(documents[i], length, &position,
                                               &pending));
    shell_source_operation_end();
    bool finished = false;
    for (size_t budget = 0; budget < 8192; ++budget) {
      CHECK(SHELL_SOURCE_OPERATION_BEGIN_OWNED(storage, documents[i], length) ==
            SHELL_OK);
      shell_source_work_limit(budget);
      size_t after = SIZE_MAX;
      unsigned calls = 0;
      bool result = shell_source_visit_pending_heredoc_bodies(
          documents[i], length, position + 1, &pending, 1,
          source_heredoc_body_visit_resource_check, &calls, true, &after);
      finished = shell_source_resource_error() == SHELL_OK;
      CHECK(result == (finished && i < 3));
      CHECK(after == length);
      if (finished)
        CHECK(calls == 1);
      else
        CHECK(calls == 0);
      shell_source_operation_end();
      if (finished)
        break;
    }
    CHECK(finished);
  }
}

static void source_backtick_scan_resource_cutoffs(void) {
  static const char *const words[] = {"`echo x`", "`echo x\\`y`"};
  for (size_t i = 0; i < sizeof words / sizeof *words; ++i) {
    size_t length = strlen(words[i]);
    bool finished = false;
    for (size_t budget = 0; budget < 8192; ++budget) {
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, words[i], length);
      shell_source_work_limit(budget);
      size_t after = SIZE_MAX;
      bool sensitive = true;
      bool result = shell_source_scan_backtick(words[i], length, 0, false,
                                               &after, &sensitive);
      finished = shell_source_resource_error() == SHELL_OK;
      CHECK(result == finished);
      if (finished) {
        CHECK(after == length && sensitive == (i == 1));
      } else {
        CHECK(after == SIZE_MAX && sensitive);
        size_t boundary, flags;
        CHECK(!shell_source_index_get(words[i], length, 0,
                                      SHELL_SOURCE_INDEX_BACKTICK, &boundary,
                                      &flags));
      }
      shell_source_operation_end();
      if (finished)
        break;
    }
    CHECK(finished);
  }
}

#ifdef SHELLSPLIT_TEST_ALLOCATOR
static void source_builtin_cardinality_allocation_progress(void) {
  static const char *const words[] = {"$(echo x)", "$((1+2))", "\"$(echo x)\"",
                                      "\"$((1+2))\""};
  for (size_t i = 0; i < sizeof words / sizeof *words; ++i) {
    size_t length = strlen(words[i]);
    for (unsigned sustained = 0; sustained < 2; ++sustained) {
      if (sustained)
        shellsplit_test_alloc_fail_from(1);
      else
        shellsplit_test_alloc_fail_at(1);
      shell_source_operation_begin(words[i], length);
      CHECK(!shell_builtin_word_guarantees_argument(words[i], length));
      CHECK(shell_source_resource_error() == SHELL_ENOMEM);
      CHECK(shellsplit_test_alloc_count() == 1);
      shell_source_operation_end();
      shellsplit_test_alloc_reset();
      shell_source_operation_begin(words[i], length);
      CHECK(shell_builtin_word_guarantees_argument(words[i], length) ==
            (i >= 2));
      CHECK(shell_source_resource_error() == SHELL_OK);
      shell_source_operation_end();
    }
  }
}
#endif

/* An exhausted scan cannot qualify a complete delimiter, a closing line, or
 * an inventory. Sweep cutoffs instead of depending on work-accounting costs. */
static void source_heredoc_recognition_cutoffs(void) {
  static const char *const words[] = {"$(echo x)", "$'x'", "$\\\n{a}"};
  for (unsigned mode = 0; mode < 3; ++mode) {
    const char *word = words[mode];
    size_t length = strlen(word), pos = 0;
    shell_source_pending_heredoc_t pending;
    shell_source_operation_begin(word, length);
    CHECK(shell_source_parse_heredoc_delimiter(word, length, &pos, &pending));
    CHECK(pos == length);
    shell_source_operation_end();
    bool finished = false;
    for (size_t budget = 0; budget < 8192; ++budget) {
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, word, length);
      shell_source_work_limit(budget);
      pos = 0;
      bool grouped = false, ok;
      shell_source_pending_heredoc_t scanned;
      if (mode == 0)
        ok = shell_source_heredoc_fragment(word, length, &pos) ==
             SHELL_HEREDOC_WORD_COMPLETE;
      else if (mode == 1)
        ok = shell_source_probe_heredoc_delimiter(
                 word, length, &pos, &scanned) == SHELL_HEREDOC_WORD_COMPLETE;
      else
        ok = shell_source_heredoc_needs_printer(&pending, &grouped);
      finished = shell_source_resource_error() == SHELL_OK;
      CHECK(ok == finished);
      if (finished)
        CHECK(mode == 2 ? grouped : pos == length);
      shell_source_operation_end();
      if (finished)
        break;
    }
    CHECK(finished);
  }

  static const char document[] = "E\nbody\nE\n";
  size_t length = sizeof document - 1;
  shell_source_pending_heredoc_t pending;
  size_t pos = 0;
  shell_source_operation_begin(document, length);
  CHECK(shell_source_parse_heredoc_delimiter(document, length, &pos, &pending));
  CHECK(pos == 1);
  shell_source_operation_end();
  for (unsigned mode = 0; mode < 2; ++mode) {
    bool finished = false;
    for (size_t budget = 0; budget < 8192; ++budget) {
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, document, length);
      if (mode == 0) {
        shell_source_heredoc_delimiter_t delimiter;
        CHECK(shell_source_prepare_heredoc(&pending, &delimiter));
        shell_source_work_limit(budget);
        size_t after;
        bool prefix;
        bool ok = shell_source_match_prepared_heredoc(
            document, length, 7, &delimiter, &after, &prefix, false);
        finished = shell_source_resource_error() == SHELL_OK;
        CHECK(ok == finished && !prefix && after == length);
      } else {
        shell_source_work_limit(budget);
        shell_source_heredoc_frame_t frame =
            shell_source_frame_heredoc(document, length, 2, &pending);
        finished = shell_source_resource_error() == SHELL_OK;
        CHECK(frame.complete == finished && !frame.delimiter_prefix);
        CHECK(frame.confirmed_end == 2 || frame.confirmed_end == 7);
        if (finished)
          CHECK(frame.body_end == 7 && frame.after == length);
      }
      shell_source_operation_end();
      if (finished)
        break;
    }
    CHECK(finished);
  }
}

static void source_count_semantic_test(const char *command,
                                       const shell_test_program_t *program,
                                       void *context) {
  (void)command;
  CHECK(program->active);
  ++*(unsigned *)context;
}

static void source_semantic_test_transactions(void) {
  static const char source[] = "test -v name -a -n value";
  bool finished = false;
  for (size_t budget = 0; budget < 8192; ++budget) {
    SHELL_SOURCE_INLINE_STORAGE(storage);
    SHELL_SOURCE_OPERATION_BEGIN(storage, source, sizeof source - 1);
    _Alignas(max_align_t) unsigned char scratch[8192];
    shell_source_workspace_scope_t ws;
    shell_source_workspace_begin_retained(&ws, source, sizeof source - 1,
                                          scratch, sizeof scratch);
    size_t mark = shell_source_scratch_mark();
    shell_source_work_limit(budget);
    unsigned observed = 0;
    shell_semantic_result_t result = shell_tokenizer_inspect_semantics(
        source, sizeof source - 1, source_ignore_semantic_token,
        source_ignore_semantic_read, source_ignore_semantic_process, NULL,
        source_count_semantic_test, &observed, NULL,
        SHELL_BASH_OPTION_UNSPECIFIED);
    finished = result == SHELL_SEMANTIC_OK;
    if (!finished && !observed)
      CHECK(shell_source_scratch_mark() == mark);
    if (finished)
      CHECK(observed == 1);
    shell_source_workspace_end(&ws);
    shell_source_operation_end();
    if (finished)
      break;
  }
  CHECK(finished);
}

static void source_semantic_resource_cutoffs(void) {
  static const char *const inputs[] = {"echo a", "echo $((1+2))",
                                       "[[ x == x ]]", "echo $(echo a)",
                                       "cat <<EOF\nx\nEOF\n"};
  for (size_t i = 0; i < sizeof inputs / sizeof *inputs; ++i) {
    const char *source = inputs[i];
    size_t length = strlen(source);
    for (unsigned mode = 0; mode < 2; ++mode) {
      bool finished = false;
      for (size_t budget = 0; budget < 8192; ++budget) {
        SHELL_SOURCE_INLINE_STORAGE(storage);
        SHELL_SOURCE_OPERATION_BEGIN(storage, source, length);
        CHECK(shell_source_bytes_valid(source, length));
        shell_source_work_limit(budget);
        if (mode == 0) {
          unsigned context = 0;
          shell_semantic_result_t result = shell_tokenizer_inspect_semantics(
              source, length, source_ignore_semantic_token,
              source_ignore_semantic_read, source_ignore_semantic_process, NULL,
              NULL, &context, NULL, SHELL_BASH_OPTION_UNSPECIFIED);
          finished = shell_source_resource_error() == SHELL_OK;
          CHECK(result ==
                (finished ? SHELL_SEMANTIC_OK : SHELL_SEMANTIC_TRUNCATED));
        } else {
          shell_semantic_preflight_t result =
              shell_tokenizer_semantic_preflight(source, length);
          finished = shell_source_resource_error() == SHELL_OK;
          CHECK(result == (finished ? SHELL_SEMANTIC_PREFLIGHT_NO_FINDING
                                    : SHELL_SEMANTIC_PREFLIGHT_NEEDS_GRAMMAR));
        }
        shell_source_operation_end();
        if (finished)
          break;
      }
      CHECK(finished);
    }
  }
}

#ifdef SHELLSPLIT_TEST_ALLOCATOR
static void source_heredoc_ansi_allocation_progress(void) {
  static const char word[] = "$(echo x)";
  size_t length = sizeof word - 1, pos = 0;
  shell_source_pending_heredoc_t pending;
  shell_source_operation_begin(word, length);
  CHECK(shell_source_parse_heredoc_delimiter(word, length, &pos, &pending));
  CHECK(pos == length);
  shell_source_operation_end();
  /* Start a fresh operation without inline frames. Its first allocation
   * must fail without retrying the same fragment, even if OOM persists. */
  for (unsigned sustained = 0; sustained < 2; ++sustained) {
    if (sustained)
      shellsplit_test_alloc_fail_from(1);
    else
      shellsplit_test_alloc_fail_at(1);
    shell_source_operation_begin(word, length);
    CHECK(!shell_source_heredoc_word_has_unsupported_ansi_c(
        pending.word, pending.word_length));
    CHECK(shell_source_resource_error() == SHELL_ENOMEM);
    CHECK(shellsplit_test_alloc_count() == 1);
    shell_source_operation_end();
    shellsplit_test_alloc_reset();
  }
  shell_source_operation_begin(word, length);
  CHECK(!shell_source_heredoc_word_has_unsupported_ansi_c(pending.word,
                                                          pending.word_length));
  CHECK(shell_source_resource_error() == SHELL_OK);
  shell_source_operation_end();
}

/* Exercise persistent failure through owning public entry points as well as
 * the individual scanner. The workspace is provisioned before fault injection
 * so a legitimate scratch shortage cannot explain a resource result. */
static void source_sustained_public_faults(void) {
  char nested[256];
  size_t used = 0;
  memcpy(nested + used, "echo ", 5);
  used += 5;
  for (unsigned d = 0; d < 24; ++d) {
    memcpy(nested + used, "$(echo ", 7);
    used += 7;
  }
  static const char body[] = "cat <<$(echo x)\n$(echo x)\n";
  memcpy(nested + used, body, sizeof body - 1);
  used += sizeof body - 1;
  memset(nested + used, ')', 24);
  used += 24;
  nested[used] = '\0';
  const char *const sources[] = {body,
                                 "cat <<'EOF'\nx\nEOF\n",
                                 "echo $((1+2))",
                                 "echo $(cat <<E\nx\nE\n)",
                                 "[[ x == x ]]",
                                 nested};
  static shell_source_result_t draft;
  for (size_t i = 0; i < sizeof sources / sizeof *sources; ++i) {
    const char *source = sources[i];
    size_t length = strlen(source), bytes;
    CHECK(shell_source_workspace_size(length, &bytes));
    void *workspace = malloc(bytes);
    CHECK(workspace);
    shell_limits_t limits = SHELL_LIMITS_DEFAULT;
    limits.strict_mode = true;
    limits.workspace = workspace;
    limits.workspace_size = bytes;
    for (unsigned mode = 0; mode < 3; ++mode) {
      size_t allocations = 0;
      /* Plain run, each of its persistent failures, then a plain retry. */
      for (size_t fail = 0; fail <= allocations + 1; ++fail) {
        bool inject = fail && fail <= allocations;
        if (inject)
          shellsplit_test_alloc_fail_from(fail);
        else
          shellsplit_test_alloc_reset();
        if (mode == 0) {
          shell_parse_result_t parsed;
          CHECK(shell_parse_fast(source, length, &limits, &parsed) ==
                (inject ? SHELL_ENOMEM : SHELL_OK));
          if (inject)
            CHECK(parsed.status == SHELL_STATUS_ERROR && !parsed.count &&
                  !parsed.group_count && !parsed.case_clause_count);
        } else if (mode == 1) {
          CHECK(shell_parse_draft(source, length, &limits, &draft) ==
                (inject ? SHELL_SOURCE_TRUNCATED : SHELL_SOURCE_COMPLETE));
          if (inject)
            CHECK(!draft.prefix_length && !draft.prefix.count &&
                  !draft.prefix.group_count);
        } else {
          shell_command_t *commands = NULL;
          size_t count = 0;
          CHECK(shell_tokenize_commands(source, length, &commands, &count) ==
                (inject ? SHELL_TOKENIZE_ENOMEM : SHELL_TOKENIZE_OK));
          if (inject)
            CHECK(!commands && !count);
          shell_commands_free(commands, count);
        }
        CHECK(!shell_source_operation_active());
        if (!fail)
          allocations = shellsplit_test_alloc_count();
        shellsplit_test_alloc_reset();
      }
    }
    free(workspace);
  }
}

#endif

/* These visitors may observe a qualified prefix, but never a byte or event
 * reached only after the operation has exhausted its resources. */
static bool lexical_resource_byte(unsigned char byte, void *context) {
  (void)byte;
  (void)context;
  CHECK(shell_source_resource_error() == SHELL_OK);
  return true;
}

static bool lexical_resource_quoted_byte(unsigned char byte, bool quoted,
                                         void *context) {
  (void)quoted;
  return lexical_resource_byte(byte, context);
}

static void lexical_resource_parameter(const char *name, size_t length,
                                       void *context) {
  (void)name;
  (void)length;
  (void)context;
  CHECK(shell_source_resource_error() == SHELL_OK);
}

static void lexical_resource_code(const char *source, size_t start, size_t end,
                                  void *context) {
  (void)source;
  (void)start;
  (void)end;
  (void)context;
  CHECK(shell_source_resource_error() == SHELL_OK);
}

static void source_lexical_event_cutoffs(void) {
  enum {
    ANSI,
    ASSIGNMENT,
    ORDINARY_NAME,
    SPECIAL_NAME,
    EXPANSION,
    NUMBER,
    QUOTED,
    TILDE
  };
  static const struct {
    unsigned kind;
    const char *word;
  } cases[] = {
      {ANSI, "$'abc'"},
      {ANSI, "$'\\x61'"},
      {ANSI, "$'\\U0001f600'"},
      {ANSI, "$'\\x{123456789abcdef}'"},
      {ANSI, "$'\\Uffffffff'"},
      {ASSIGNMENT, "NAME=value"},
      {ASSIGNMENT, "$'NAME='value"},
      {ASSIGNMENT, "NA\\\nME=value"},
      {ORDINARY_NAME, "UIDx"},
      {ORDINARY_NAME, "RANDOMx"},
      {SPECIAL_NAME, "UID"},
      {SPECIAL_NAME, "RANDOM"},
      {EXPANSION, "abc"},
      {EXPANSION, "${name}"},
      {EXPANSION, "$name"},
      {EXPANSION, "$\\\nname"},
      {EXPANSION, "$(echo x)"},
      {EXPANSION, "$((1+2))"},
      {EXPANSION, "`echo x`"},
      {EXPANSION, "${x:-$(echo a)}$(echo b)"},
      {NUMBER, "123"},
      {NUMBER, "0xFF"},
      {NUMBER, "64#_Z"},
      {QUOTED, "$\\\nx"},
      {QUOTED, "<\\\nx"},
      {QUOTED, "$'a'"},
      {TILDE, "~abc"},
      {TILDE, "a=~abc"},
  };
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    const char *word = cases[i].word;
    size_t length = strlen(word);
    bool finished = false;
    for (size_t budget = 0; budget < 8192; ++budget) {
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, word, length);
      shell_source_work_limit(budget);
      bool ok = false;
      switch (cases[i].kind) {
      case ANSI: {
        size_t position = 0;
        ok = shell_source_decode_ansi_c_quote(word, length, &position,
                                              lexical_resource_byte, NULL);
        if (ok)
          CHECK(position == length);
        break;
      }
      case ASSIGNMENT: {
        shell_source_decoded_assignment_t assignment;
        ok = shell_source_scan_decoded_assignment(
            word, length, lexical_resource_byte, NULL, &assignment);
        CHECK(assignment.name_length == (ok ? 4u : 0u));
        break;
      }
      case ORDINARY_NAME:
      case SPECIAL_NAME:
        ok = shell_builtin_name_properties(word, length) != 0;
        break;
      case EXPANSION: {
        shell_source_substitution_scan_t scan = {
            .parameter_visitor = lexical_resource_parameter,
            .code_visitor = lexical_resource_code};
        for (;;) {
          size_t start = SIZE_MAX, after = SIZE_MAX;
          shell_source_substitution_kind_t kind = SHELL_SOURCE_SUBST_COMMAND;
          shell_source_scan_status_t status = shell_source_next_word_expansion(
              word, length, &scan, &start, &after, &kind);
          if (shell_source_resource_error() != SHELL_OK) {
            CHECK(status == SHELL_SOURCE_SCAN_MALFORMED && scan.exhausted);
            CHECK(start == SIZE_MAX && after == SIZE_MAX);
            CHECK(kind == SHELL_SOURCE_SUBST_COMMAND);
            break;
          }
          if (status == SHELL_SOURCE_SCAN_DONE) {
            ok = true;
            break;
          }
          CHECK(status == SHELL_SOURCE_SCAN_FOUND && start < after &&
                after <= length);
        }
        break;
      }
      case NUMBER: {
        shell_source_arithmetic_number_t number;
        ok = shell_source_scan_arithmetic_number(word, length, 0, &number);
        CHECK(number.after > 0 && number.after <= length);
        break;
      }
      case QUOTED:
        ok = shell_source_visit_quoted_word(word, length,
                                            lexical_resource_quoted_byte, NULL);
        break;
      case TILDE:
        ok = shell_source_conditional_has_tilde_expansion(word, length);
        break;
      }
      finished = shell_source_resource_error() == SHELL_OK;
      CHECK(ok == (finished && cases[i].kind != ORDINARY_NAME));
      shell_source_operation_end();
      if (finished)
        break;
    }
    CHECK(finished);
  }
}

static void source_test_chart_resource_cutoffs(void) {
  static const char source[] = "$x -a $y -o $z";
  static const size_t offsets[] = {0, 3, 6, 9, 12};
  bool finished = false;
  for (size_t budget = 0; budget < 8192; ++budget) {
    SHELL_SOURCE_INLINE_STORAGE(storage);
    SHELL_SOURCE_OPERATION_BEGIN(storage, source, sizeof source - 1);
    unsigned char scratch[16384];
    shell_source_workspace_scope_t ws;
    shell_source_workspace_begin_retained(&ws, source, sizeof source - 1,
                                          scratch, sizeof scratch);
    shell_test_value_t values[5];
    for (size_t i = 0; i < 5; ++i)
      CHECK(shell_test_prepare_value(source + offsets[i], 2, &values[i]));
    size_t mark = shell_source_scratch_mark();
    shell_source_limits_t saved = shell_source_limits_save();
    shell_source_work_limit(budget);
    shell_test_program_t program;
    bool ok = shell_test_compile(values, 5, false, &program,
                                 SHELL_BASH_OPTION_UNSPECIFIED);
    finished = shell_source_resource_error() == SHELL_OK;
    CHECK(ok == finished);
    if (!finished) {
      CHECK(!program.active && !program.nodes && !program.words);
      CHECK(shell_source_scratch_mark() == mark);
      shell_source_limits_restore(saved);
      CHECK(shell_test_compile(values, 5, false, &program,
                               SHELL_BASH_OPTION_UNSPECIFIED));
    }
    CHECK(program.active && program.uncertain);
    shell_source_workspace_end(&ws);
    shell_source_operation_end();
    if (finished)
      break;
  }
  CHECK(finished);
}

static bool resource_projection_byte(unsigned char byte, bool quoted,
                                     void *context) {
  (void)byte;
  (void)quoted;
  ++*(size_t *)context;
  return true;
}

static void source_word_resource_boundaries(void) {
  static const char *const inputs[] = {"$\\\n$", "$'a'",    "$'\\u0020'",
                                       "<( )",   "<\\\n()", "ordinary"};
  static const size_t expected[] = {2, 1, 1, 0, 0, 8};
  for (size_t i = 0; i < sizeof inputs / sizeof *inputs; ++i) {
    size_t length = strlen(inputs[i]);
    for (unsigned mode = 0; mode < 3; ++mode) {
      bool finished = false;
      for (size_t budget = 0; budget < 8192; ++budget) {
        SHELL_SOURCE_INLINE_STORAGE(storage);
        SHELL_SOURCE_OPERATION_BEGIN(storage, inputs[i], length);
        shell_source_work_limit(budget);
        size_t count = 0;
        if (mode == 2) {
          bool ok = shell_source_visit_quoted_word(
              inputs[i], length, resource_projection_byte, &count);
          finished = shell_source_resource_error() == SHELL_OK;
          CHECK(ok == finished);
          if (finished)
            CHECK(count == expected[i]);
        } else {
          char output[16];
          shell_process_status_t status =
              mode == 0
                  ? shell_process_measure_word_value(inputs[i], length, &count)
                  : shell_process_write_word_value(inputs[i], length, output,
                                                   sizeof output, &count);
          finished = shell_source_resource_error() == SHELL_OK;
          CHECK(status ==
                (finished ? SHELL_PROCESS_OK : SHELL_PROCESS_EOUTPUT_LIMIT));
          CHECK(count == (finished ? expected[i] : 0));
        }
        shell_source_operation_end();
        if (finished)
          break;
      }
      CHECK(finished);
    }
  }
}

/* These are semantic recognition results, not the intentionally exhaustive
 * framing of an empty process comment. Failed lookahead must not qualify a
 * fragment, operator, or elision proof. */
static void source_lexical_classification_cutoffs(void) {
  enum {
    FRAGMENT,
    VARIABLE,
    VARIABLE_END,
    SCALAR_ASSIGNMENT,
    ASSIGNMENT,
    ELIDED,
    BRACKET
  };
  static const struct {
    const char *source;
    unsigned mode;
  } cases[] = {{"$x\\\n", FRAGMENT},
               {"${x}", FRAGMENT},
               {"$(echo x)", FRAGMENT},
               {"$x\\\n-", VARIABLE},
               {"$\\\n?", VARIABLE},
               {"$x\\\n", VARIABLE_END},
               {"${x}", VARIABLE_END},
               {"x=1", SCALAR_ASSIGNMENT},
               {"x+\\\n=y", SCALAR_ASSIGNMENT},
               {"x\\\n=y", SCALAR_ASSIGNMENT},
               {"x=1", ASSIGNMENT},
               {"x+\\\n=y", ASSIGNMENT},
               {"x\\\n=y", ASSIGNMENT},
               {"<( # hi\n)", ELIDED},
               {"<( )", ELIDED},
               {"\\\n", ELIDED},
               {"[abc]", BRACKET},
               {"[$x]", BRACKET}};
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    bool finished = false;
    for (size_t budget = 0; budget < 8192; ++budget) {
      shell_source_operation_begin(source, length);
      shell_source_work_limit(budget);
      size_t start = SIZE_MAX, after = SIZE_MAX;
      bool ok = false;
      switch (cases[i].mode) {
      case FRAGMENT: {
        shell_word_fragment_scan_t scan = {0};
        shell_word_fragment_view_t view = {.start = SIZE_MAX,
                                           .after = SIZE_MAX};
        ok = shell_source_next_word_fragment(source, length, &scan, &view);
        if (!ok)
          CHECK(view.start == SIZE_MAX && view.after == SIZE_MAX);
        break;
      }
      case VARIABLE: {
        shell_source_variable_scan_t scan = {0};
        ok = shell_source_next_variable_expansion(source, length, &scan, &start,
                                                  &after);
        break;
      }
      case VARIABLE_END:
        ok = shell_source_skip_variable_expansion(source, length, 0, &after);
        break;
      case SCALAR_ASSIGNMENT: {
        shell_source_assignment_word_t assignment = {
            .name_end = SIZE_MAX, .equals = SIZE_MAX, .append = true};
        ok = shell_source_parse_scalar_assignment_word(source, length,
                                                       &assignment);
        if (!ok)
          CHECK(!assignment.name_end && !assignment.equals &&
                !assignment.append);
        break;
      }
      case ASSIGNMENT:
        ok = shell_source_assignment_equals(source, length, &after);
        break;
      case ELIDED:
        ok = shell_source_word_is_elided(source, length);
        break;
      case BRACKET:
        ok = shell_source_skip_glob_bracket(source, length, 0, &after);
        break;
      }
      finished = shell_source_resource_error() == SHELL_OK;
      CHECK(ok == finished);
      if (!ok)
        CHECK(start == SIZE_MAX && after == SIZE_MAX);
      shell_source_operation_end();
      if (finished)
        break;
    }
    CHECK(finished);
  }
}

/* A new source domain must not imply a new physical arena. Keep parent
 * reservations live through foreign views, including external detours. */
static void source_foreign_workspace_lifetimes(void) {
  const char root[] = "root", foreign[] = "other", third[] = "third";
  unsigned char external[1024];
  shell_source_operation_begin(root, sizeof root - 1);
  char *keep = shell_source_scratch_take(sizeof root);
  CHECK(keep);
  memcpy(keep, root, sizeof root);
  size_t mark = shell_source_scratch_mark();
  shell_source_workspace_scope_t child;
  shell_source_workspace_begin(&child, keep, sizeof root - 1, NULL, 0);
  char *temporary = shell_source_scratch_take(sizeof foreign);
  CHECK(temporary && temporary != keep);
  memcpy(temporary, foreign, sizeof foreign);
  CHECK(!memcmp(keep, root, sizeof root));
  shell_source_workspace_end(&child);
  CHECK(shell_source_scratch_mark() == mark);

  shell_source_workspace_begin_retained(&child, foreign, sizeof foreign - 1,
                                        external, sizeof external);
  char *external_keep = shell_source_scratch_take(sizeof foreign);
  CHECK(external_keep);
  memcpy(external_keep, foreign, sizeof foreign);
  size_t external_mark = shell_source_scratch_mark();
  shell_source_workspace_scope_t inner;
  shell_source_workspace_begin(&inner, third, sizeof third - 1, NULL, 0);
  temporary = shell_source_scratch_take(sizeof third);
  CHECK(temporary && temporary != keep);
  memcpy(temporary, third, sizeof third);
  CHECK(!memcmp(keep, root, sizeof root));
  shell_source_workspace_end(&inner);
  CHECK(shell_source_scratch_mark() == external_mark);
  shell_source_workspace_begin_retained(&inner, third, sizeof third - 1,
                                        external, sizeof external);
  temporary = shell_source_scratch_take(sizeof third);
  CHECK(temporary && temporary != external_keep);
  memcpy(temporary, third, sizeof third);
  CHECK(!memcmp(external_keep, foreign, sizeof foreign));
  shell_source_workspace_end(&inner);
  CHECK(shell_source_scratch_mark() == external_mark);
  shell_source_workspace_end(&child);
  /* A reused external arena must also preserve the parent's tail index. */
  const char brackets[] = "a[1]";
  const char nested_brackets[] = "b[2]";
  shell_source_workspace_begin_retained(&child, brackets, sizeof brackets - 1,
                                        external, sizeof external);
  shell_source_array_boundary_t *fact =
      shell_source_array_boundary(brackets + 1);
  CHECK(fact && fact->key == (uintptr_t)(brackets + 1));
  shell_source_workspace_begin_retained(&inner, nested_brackets,
                                        sizeof nested_brackets - 1, external,
                                        sizeof external);
  shell_source_array_boundary_t *nested =
      shell_source_array_boundary(nested_brackets + 1);
  CHECK(nested && nested != fact);
  CHECK(nested->key == (uintptr_t)(nested_brackets + 1));
  CHECK(fact->key == (uintptr_t)(brackets + 1));
  shell_source_workspace_end(&inner);
  CHECK(shell_source_array_boundary(brackets + 1) == fact);
  shell_source_workspace_end(&child);
  CHECK(shell_source_scratch_mark() == mark);
  CHECK(!memcmp(keep, root, sizeof root));
  CHECK(shell_source_resource_error() == SHELL_OK);
  shell_source_operation_end();
}

/* A suspension saves metadata, not copies of storage to which callers may
 * still hold live pointers. An independent public parse may borrow that
 * storage as its immutable source. Exercise two levels of suspension. */
static void source_suspended_storage_lifetimes(void) {
  const char root[] = "a[1]", child[] = "b[2]", grandchild[] = "c[3]";
  const char text[] = "echo hello";
  shell_source_operation_begin(root, sizeof root - 1);
  char *source = shell_source_scratch_take(sizeof text);
  CHECK(source);
  memcpy(source, text, sizeof text);
  size_t mark = shell_source_scratch_mark();
  shell_source_array_boundary_t *fact = shell_source_array_boundary(root + 1);
  CHECK(fact);
  fact->after = (uintptr_t)(root + 4);
  shell_source_suspension_t outer;
  shell_source_operation_suspend(&outer);
  CHECK(!memcmp(source, text, sizeof text));
  CHECK(fact->key == (uintptr_t)(root + 1));
  CHECK(fact->after == (uintptr_t)(root + 4));
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  limits.strict_mode = true;
  shell_parse_result_t result;
  CHECK(shell_parse_fast(source, sizeof text - 1, &limits, &result) ==
        SHELL_OK);
  CHECK(result.count == 1);
  shell_source_operation_begin(child, sizeof child - 1);
  char *inner = shell_source_scratch_take(sizeof text);
  CHECK(inner && inner != source);
  memset(inner, 'x', sizeof text);
  shell_source_array_boundary_t *child_fact =
      shell_source_array_boundary(child + 1);
  CHECK(child_fact && child_fact != fact);
  child_fact->after = (uintptr_t)(child + 4);
  CHECK(!memcmp(source, text, sizeof text));
  CHECK(fact->key == (uintptr_t)(root + 1));
  CHECK(fact->after == (uintptr_t)(root + 4));
  shell_source_suspension_t nested;
  shell_source_operation_suspend(&nested);
  CHECK(shell_parse_fast(source, sizeof text - 1, &limits, &result) ==
        SHELL_OK);
  shell_source_operation_begin(grandchild, sizeof grandchild - 1);
  char *deep = shell_source_scratch_take(sizeof text);
  CHECK(deep && deep != inner && deep != source);
  memset(deep, 'y', sizeof text);
  shell_source_array_boundary_t *deep_fact =
      shell_source_array_boundary(grandchild + 1);
  CHECK(deep_fact && deep_fact != child_fact && deep_fact != fact);
  CHECK(fact->key == (uintptr_t)(root + 1));
  CHECK(child_fact->key == (uintptr_t)(child + 1));
  CHECK(child_fact->after == (uintptr_t)(child + 4));
  CHECK(!memcmp(source, text, sizeof text));
  for (size_t i = 0; i < sizeof text; ++i)
    CHECK(inner[i] == 'x');
  shell_source_operation_end();
  shell_source_operation_restore(&nested);
  CHECK(shell_source_array_boundary(child + 1) == child_fact);
  CHECK(shell_source_scratch_mark() == sizeof text);
  shell_source_operation_end();
  shell_source_operation_restore(&outer);
  CHECK(shell_source_array_boundary(root + 1) == fact);
  CHECK(shell_source_scratch_mark() == mark);
  CHECK(!memcmp(source, text, sizeof text));
  CHECK(shell_source_resource_error() == SHELL_OK);
  shell_source_operation_end();
}

/* A foreign view owns its inline records while a contained view shares
 * them. Neither may replace a live ancestor's backing. Check the records
 * before restoring the scopes, not just after the restoration. */
static void source_foreign_inline_fact_lifetimes(void) {
  const char root[] = "a[1]", child[] = "b[2]", third[] = "c[3]";
  shell_source_operation_begin(root, sizeof root - 1);
  shell_source_array_boundary_t *fact = shell_source_array_boundary(root + 1);
  CHECK(fact);
  fact->after = (uintptr_t)(root + 4);
  shell_source_workspace_scope_t outer, inner;
  shell_source_workspace_begin(&outer, child, sizeof child - 1, NULL, 0);
  shell_source_array_boundary_t *child_fact =
      shell_source_array_boundary(child + 1);
  CHECK(child_fact && child_fact != fact);
  child_fact->after = (uintptr_t)(child + 4);
  CHECK(fact->key == (uintptr_t)(root + 1));
  CHECK(fact->after == (uintptr_t)(root + 4));
  shell_source_workspace_begin(&inner, child + 1, sizeof child - 2, NULL, 0);
  CHECK(shell_source_array_boundary(child + 1) == child_fact);
  shell_source_workspace_end(&inner);
  shell_source_workspace_begin(&inner, third, sizeof third - 1, NULL, 0);
  shell_source_array_boundary_t *deep = shell_source_array_boundary(third + 1);
  CHECK(deep && deep != fact && deep != child_fact);
  CHECK(child_fact->key == (uintptr_t)(child + 1));
  CHECK(child_fact->after == (uintptr_t)(child + 4));
  CHECK(fact->key == (uintptr_t)(root + 1));
  CHECK(fact->after == (uintptr_t)(root + 4));
  shell_source_workspace_discard(&inner);
  CHECK(shell_source_array_boundary(child + 1) == child_fact);
  shell_source_workspace_end(&outer);
  CHECK(shell_source_array_boundary(root + 1) == fact);
  CHECK(fact->after == (uintptr_t)(root + 4));
  CHECK(shell_source_resource_error() == SHELL_OK);
  shell_source_operation_end();
}

static void source_pattern_classification_cutoffs(void) {
  enum { GLOB, PARAMETER_OPERAND, PARAMETER_WALK, BRACE, CARDINALITY };
  static const struct {
    const char *source;
    unsigned mode;
  } cases[] = {{"a*bcdef", GLOB},
               {"@(a|b)", GLOB},
               {"${x:-*abc}", PARAMETER_OPERAND},
               {"${x:-a*${y:-b*}}", PARAMETER_WALK},
               {"${x:-a*${y:-@(a|b)}}", PARAMETER_WALK},
               {"{a,b}", BRACE},
               {"{a,$(echo *)}", BRACE},
               {"${@:-x}", CARDINALITY},
               {"${!prefix*}", CARDINALITY}};
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    bool finished = false;
    for (size_t budget = 0; budget < 8192; ++budget) {
      shell_source_operation_begin(source, length);
      shell_source_work_limit(budget);
      shell_source_stack_mark_t mark = shell_source_stack_mark();
      bool ok = false;
      switch (cases[i].mode) {
      case GLOB:
        ok = shell_source_word_glob_kinds(source, length) != 0;
        break;
      case PARAMETER_OPERAND: {
        const char *operand = source;
        size_t operand_length = SIZE_MAX;
        unsigned kinds = 0;
        ok = shell_source_parameter_value_glob_operand(
            source, length, 0, &operand, &operand_length, &kinds);
        if (!ok)
          CHECK(operand == source && operand_length == SIZE_MAX && !kinds);
        else
          CHECK(operand_length == 4 && kinds == SHELL_SOURCE_GLOB_PLAIN);
        break;
      }
      case PARAMETER_WALK:
        ok = shell_source_word_parameter_value_glob_kinds(source, length) != 0;
        break;
      case BRACE: {
        shell_source_brace_fragment_t fragment =
            shell_source_scan_brace_fragment(source, length, 0);
        ok = fragment.valid && fragment.complete;
        break;
      }
      case CARDINALITY:
        ok = shell_builtin_parameter_guarantees_argument(source, length);
        break;
      }
      finished = shell_source_resource_error() == SHELL_OK;
      CHECK(ok == finished);
      shell_source_stack_mark_t after = shell_source_stack_mark();
      CHECK(after.block == mark.block && after.used == mark.used);
      shell_source_operation_end();
      if (finished)
        break;
    }
    CHECK(finished);
  }
}

static void source_composed_pattern_members(void) {
  static const struct {
    const char *source;
    bool known, truth;
  } cases[] = {
      {"[[ ']' == @([]a]|x) ]]", true, true},
      {"[[ a != @([!]]|z) ]]", true, false},
      {"[[ ']' == @([!]]|z) ]]", true, false},
      {"[[ '-' == @([-ab]|z) ]]", true, true},
      {"[[ '-' == @([ab-]|z) ]]", true, true},
      {"[[ a == @([!-]|z) ]]", true, true},
      {"[[ b == @([ab-]|z) ]]", true, true},
      {"[[ é == @([aé]|q) ]]", false, false},
      {"[[ a == @([aé]|q) ]]", true, true},
      {"[[ ö == @([aé]|q) ]]", true, false},
      {"[[ é == @([!aé]|q) ]]", true, false},
      {"[[ é == @([é][é]|q) ]]", false, false},
      {"[[ é == @([é]|[é][é]) ]]", true, true},
      {"[[ xb == !(a)b ]]", true, true},
      {"[[ ab == !(a)b ]]", true, false},
      {"[[ pb == p!(a)b ]]", true, true},
      {"[[ pxz == p!(a)b ]]", true, false},
      {"[[ pa == p!(a) ]]", true, false},
      {"[[ péc == p!(é)c ]]", true, false},
      {"[[ péc == p!(x)c ]]", true, true},
      {"[[ xxz == x!(?(a)|b)z ]]", true, true},
      {"[[ a == @([[.a.]b]|z) ]]", true, true},
      {"[[ b == @([[.a.]b]|z) ]]", true, true},
      {"[[ c != @([[.a.]b]|z) ]]", true, true},
      {"[[ '-' == @([[.-.]]|z) ]]", true, true},
      {"[[ '[' == @([[]|z) ]]", true, true},
      {"[[ '[' == @([a[]|z) ]]", true, true},
      {"[[ '[' == @([![]|z) ]]", true, false},
      {"[[ 'a' == @([![]|z) ]]", true, true},
      {"[[ '-' == @([[.hyphen-minus.]]|z) ]]", true, true},
      {"[[ ' ' == @([[.space.]]|z) ]]", true, true},
      {"[[ ']' == @([[.right-square-bracket.]]|z) ]]", true, true},
      {"[[ '\t' == @([[.tab.]]|z) ]]", true, true},
      {"[[ a != @([[.space.]]|z) ]]", true, true},
      {"[[ a == @([[:alpha:]]|z) ]]", true, true},
      {"[[ a == @([![:alpha:]]|z) ]]", true, false},
      {"[[ 7 == @([[:alpha:]]|z) ]]", true, false},
      {"[[ 7z == @([[:alpha:]]|z) ]]", true, false},
      {"[[ a == !([[:alpha:]]|z) ]]", true, false},
      {"[[ 7 == !([[:alpha:]]|z) ]]", true, true},
      {"[[ z == @([[:alpha:]]*|z) ]]", true, true},
      {"[[ 77 == @([a-z]|z) ]]", true, false},
      {"[[ 7 == @([!a-z]|z) ]]", false, false},
      {"[[ m == @([a-z]|z) ]]", false, false},
      {"[[ m == @([a-zm]|z) ]]", true, true},
      {"[[ z == @([z-a]|z) ]]", true, true},
      {"[[ '' == !([a-z]|z) ]]", true, true},
      {"[[ 7 == @([[:alnum:]]|z) ]]", true, true},
      {"[[ A == @([[:upper:]]|z) ]]", true, true},
      {"[[ a == @([[:lower:]]|z) ]]", true, true},
      {"[[ A == @([![:upper:]]|z) ]]", true, false},
      {"[[ a == @([[:upper:]]|z) ]]", false, false},
      {"[[ a7 == @([[:lower:]][[:alnum:]]|z) ]]", true, true},
      {"[[ ' ' == @([[:blank:]]|z) ]]", true, true},
      {"[[ '\n' == @([[:space:]]|z) ]]", true, true},
      {"[[ F == @([[:xdigit:]]|z) ]]", true, true},
      {"[[ ' ' == @([![:space:]]|z) ]]", true, false},
      {"[[ g == @([[:xdigit:]]|z) ]]", false, false},
      {"[[ key=1 == @(key=1|key=2) ]]", true, true},
      {"[[ tag:2 == @(tag:1|tag:2) ]]", true, true},
      {"[[ a,b != @(a,b|c,d) ]]", true, false},
      {"[[ 40% == @(30%|50%) ]]", true, false},
      {"[[ flag=yes == flag=!(no) ]]", true, true},
      {"[[ é == @('é'|z) ]]", true, true},
      {"[[ 流 == @('流'|z) ]]", true, true},
      {"[[ é != @('ö'|z) ]]", true, true},
      {"[[ 'aéa' == @(*(a)'é'a|z) ]]", true, true},
      {"[[ é == !('é'|z) ]]", true, false},
      {"[[ é == @(['é']|z) ]]", false, false},
      {"[[ a == @([a'é']|z) ]]", true, true},
      {"[[ é == @(['é']|['é']['é']) ]]", true, true},
      {"[[ ö == @(['é']|z) ]]", true, false},
      {"[[ é == !(['é']|z) ]]", false, false},
      {"[[ '\t' == @(['\t']|z) ]]", true, true},
      {"[[ '\n' == @(['\n']|z) ]]", true, true},
      {"[[ '\r' != @(['\r']|z) ]]", true, false},
      {"[[ a == @([!'\t']|z) ]]", true, true},
      {"[[ a == @([[=a=]]|z) ]]", true, true},
      {"[[ b == @([[=a=]]|z) ]]", false, false},
      {"[[ ab == @([[=a=]]|z) ]]", true, false},
      {"[[ z == @([[=a=]z]|q) ]]", true, true},
      {"[[ ' ' == @([[=space=]]|z) ]]", true, true},
      {"[[ '' == !([[=space=]]|z) ]]", true, true},
      {"[[ ax == !(a)? ]]", true, false},
      {"[[ bx == !(a)? ]]", true, true},
      {"[[ bsxy == !(a)s?? ]]", true, true},
      {"[[ bsy == !(a)s?? ]]", true, false},
      {"[[ '' == !(a)? ]]", true, false},
      {"[[ éé == !(é)? ]]", false, false},
      {"[[ xa == ?!(a) ]]", true, false},
      {"[[ xb == ?!(a) ]]", true, true},
      {"[[ xyb == ?\?!(a) ]]", true, true},
      {"[[ xkbs == ?k!(a)s? ]]", true, false},
      {"[[ xkbsz == ?k!(a)s? ]]", true, true},
      {"[[ éé == ?!(é) ]]", false, false},
      {"[[ pbb == p?!(a) ]]", true, true},
      {"[[ pba == p?!(a) ]]", true, false},
      {"[[ péa == p?!(a) ]]", false, false},
      {"[[ bxbz == !(a)x?z ]]", true, true},
      {"[[ axbz == !(a)x?z ]]", true, false},
      {"[[ aéz == !(a)?z ]]", false, false},
      {"[[ 3 == @([[:graph:]]|z) ]]", true, true},
      {"[[ ' ' == @([![:print:]]|z) ]]", true, false},
      {"[[ '\t' == @([[:print:]]|z) ]]", false, false},
      {"[[ 4 == @([[:alpha:][:space:]]|z) ]]", true, false},
      {"[[ 4 == @([![:alpha:][:space:]]|z) ]]", true, true},
      {"[[ 4 == @([[:alpha:][:space:]4]|z) ]]", true, true},
      {"[[ 4 == @([[:alpha:]a-z]|z) ]]", false, false},
      {"[[ a == @([[:punct:]]|z) ]]", true, false},
      {"[[ ' ' == @([![:punct:]]|z) ]]", true, true},
      {"[[ '!' == @([[:punct:]]|z) ]]", false, false},
      {"[[ 4 == @([[:cntrl:]]|z) ]]", true, false},
      {"[[ a == @([![:cntrl:][:punct:]]|z) ]]", true, true},
      {"[[ '\t' == @([[:cntrl:]]|z) ]]", false, false},
      /* end of extended bracket and affix cases */
  };
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    CHECK(shell_source_operation_begin_owned(source, length));
    shell_conditional_t condition = shell_conditional_parse(source, length, 0);
    CHECK(condition.frame == SHELL_CONDITIONAL_COMPLETE &&
          condition.count == 1);
    shell_conditional_value_t operands[2] = {0};
    bool truth = false;
    bool known = shell_conditional_evaluate(
        source, &condition.nodes[condition.root].primary, operands, &truth,
        SHELL_BASH_OPTION_UNSPECIFIED);
    CHECK(known == cases[i].known);
    if (known)
      CHECK(truth == cases[i].truth);
    CHECK(shell_source_resource_error() == SHELL_OK);
    shell_source_operation_end();
  }
}

/* Proof projection must not assume a UTF-8 executor for Unicode escapes.
 * Lexical admission remains independent of this semantic restriction. */
static void source_conditional_locale_proofs(void) {
  static const struct {
    const char *source;
    bool known, truth;
  } inputs[] = {{"[[ $'\\u00e9' == \xc3\xa9 ]]", false, false},
                {"[[ $'\\u00e9' == \xc3\xa9* ]]", false, false},
                {"[[ -n $'\\u00e9' ]]", false, false},
                {"[[ $'\\u00e9' != \xc3\xa9 ]]", false, false},
                {"[[ \xc3\xa9 == $'\\u00e9' ]]", false, false},
                {"[[ \xc3\xa9 == $'\\u00e9'* ]]", false, false},
                {"[[ $'\\u00e9' == $'\\xc3\\xa9' ]]", false, false},
                {"[[ $'\\U000000e9' == $'\\u00e9' ]]", false, false},
                {"[[ $'\\u0061' == a ]]", true, true},
                {"[[ $'\\xc3\\xa9' == \xc3\xa9 ]]", true, true},
                {"[[ \xc3\xa9 == \xc3\xa9* ]]", true, true},
                {"[[ -n $'\\u0061' ]]", true, true},
                {"[[ $'a\\0\\u00e9' == a ]]", true, true}};
  for (size_t i = 0; i < sizeof inputs / sizeof *inputs; ++i) {
    const char *source = inputs[i].source;
    size_t length = strlen(source);
    CHECK(shell_source_operation_begin_owned(source, length));
    shell_conditional_t condition = shell_conditional_parse(source, length, 0);
    CHECK(condition.frame == SHELL_CONDITIONAL_COMPLETE &&
          condition.count == 1);
    shell_conditional_value_t unknown[2] = {0};
    size_t mark = shell_source_scratch_mark();
    for (unsigned initial = 0; initial < 2; ++initial) {
      bool truth = initial != 0;
      CHECK(shell_conditional_evaluate(
                source, &condition.nodes[condition.root].primary, unknown,
                &truth, SHELL_BASH_OPTION_UNSPECIFIED) == inputs[i].known);
      CHECK(truth == (inputs[i].known ? inputs[i].truth : initial != 0));
      CHECK(shell_source_scratch_mark() == mark);
      CHECK(shell_source_resource_error() == SHELL_OK);
    }
    shell_source_operation_end();
  }
}

/* Failed proofs must leave caller-owned inventories and bounds untouched. */
static void source_scalar_proof_transactions(void) {
  char value[4096];
  memset(value, 'a', sizeof value);
  memcpy(value + sizeof value - 2, "\xc3\xa9", 2);
  SHELL_SOURCE_INLINE_STORAGE(storage);
  SHELL_SOURCE_OPERATION_BEGIN(storage, value, sizeof value);
  shell_source_limits_t saved = shell_source_limits_save();
  shell_scalar_character_bounds_t bounds = {
      .lower = 99, .prefix = 99, .suffix = 99};
  shell_source_work_limit(sizeof value);
  CHECK(!shell_scalar_character_bounds(value, sizeof value, &bounds));
  CHECK(shell_source_work_exhausted());
  CHECK(bounds.lower == 99 && bounds.prefix == 99 && bounds.suffix == 99 &&
        !bounds.utf8_valid);
  shell_source_limits_restore(saved);
  shell_source_structural_fail();
  CHECK(!shell_scalar_character_bounds(value, sizeof value, &bounds));
  CHECK(bounds.lower == 99 && bounds.prefix == 99 && bounds.suffix == 99 &&
        !bounds.utf8_valid);
  shell_source_limits_restore(saved);
  CHECK(shell_scalar_character_bounds(value, sizeof value, &bounds));
  CHECK(bounds.lower == sizeof value - 1 && bounds.prefix == sizeof value - 2 &&
        bounds.suffix == 0 && bounds.utf8_valid);
  shell_source_operation_end();

  const char pattern[] = "[ab][xy]";
  CHECK(shell_scalar_trim_pattern(pattern, sizeof pattern - 1));
  shell_scalar_pattern_atom_t atoms[SHELL_SCALAR_PATTERN_BYTES];
  size_t count = shell_scalar_pattern_atoms(pattern, sizeof pattern - 1, atoms);
  CHECK(count == 2);
  for (size_t budget = 0; budget < 64; ++budget) {
    SHELL_SOURCE_OPERATION_BEGIN(storage, pattern, sizeof pattern - 1);
    if (budget == 63)
      shell_source_structural_fail();
    else
      shell_source_work_limit(budget);
    const char *members[SHELL_DEP_SCALAR_MAX_EXCLUSIONS] = {0};
    size_t used = shell_scalar_pattern_small_set(atoms, members);
    if (!used) {
      CHECK(shell_source_resource_error() != SHELL_OK);
      for (size_t i = 0; i < SHELL_DEP_SCALAR_MAX_EXCLUSIONS; ++i)
        CHECK(!members[i]);
    } else {
      CHECK(used == 2 && *members[0] == 'a' && *members[1] == 'b');
      CHECK(shell_source_resource_error() == SHELL_OK);
    }
    shell_source_operation_end();
    SHELL_SOURCE_OPERATION_BEGIN(storage, pattern, sizeof pattern - 1);
    if (budget == 63)
      shell_source_structural_fail();
    else
      shell_source_work_limit(budget);
    char literals[SHELL_DEP_SCALAR_MAX_EXCLUSIONS][SHELL_SCALAR_PATTERN_BYTES] =
        {{0}};
    used = shell_scalar_pattern_finite_literals(atoms, count, literals);
    if (!used) {
      CHECK(shell_source_resource_error() != SHELL_OK);
      for (size_t i = 0; i < SHELL_DEP_SCALAR_MAX_EXCLUSIONS; ++i)
        CHECK(!literals[i][0] && !literals[i][1]);
    } else {
      CHECK(used == 4 && !memcmp(literals[0], "ax", 2) &&
            !memcmp(literals[1], "bx", 2) && !memcmp(literals[2], "ay", 2) &&
            !memcmp(literals[3], "by", 2));
      CHECK(shell_source_resource_error() == SHELL_OK);
    }
    shell_source_operation_end();
  }
}

static void source_case_proof_transactions(void) {
  const char star[] = "*";
  unsigned char bytes[1];
  shell_case_pattern_t pattern;
  CHECK(shell_case_pattern_compile(star, 1, bytes, &pattern));
  shell_source_operation_begin(star, 1);
  shell_source_limits_t saved = shell_source_limits_save();
  shell_source_structural_fail();
  CHECK(!shell_case_pattern_matches(&pattern, "abc", 3));
  shell_case_pattern_t unchanged = {.prefix_length = 99};
  CHECK(!shell_case_pattern_compile(star, 1, bytes, &unchanged));
  CHECK(unchanged.prefix_length == 99);
  shell_source_limits_restore(saved);
  CHECK(shell_case_pattern_matches(&pattern, "abc", 3));
  shell_source_operation_end();

  const char source[] = "case x in x) :;; y) :;; esac";
  shell_parse_result_t parsed;
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  CHECK(shell_parse_fast(source, sizeof source - 1, &strict, &parsed) ==
        SHELL_OK);
  CHECK(parsed.group_count == 1 && parsed.groups[0].case_clause_count == 2);
  bool finished = false;
  for (size_t budget = 0; budget < 512; ++budget) {
    shell_source_operation_begin(source, sizeof source - 1);
    shell_source_work_limit(budget);
    bool possible[2] = {false, true};
    shell_case_dispatch_t dispatch = {
        .choices = 77, .empty_success = true, .body_choices = 3};
    shell_error_t error =
        shell_case_select_arms(source, &parsed, &parsed.groups[0], "x", 1, NULL,
                               0, possible, &dispatch);
    if (error == SHELL_OK) {
      CHECK(possible[0] && !possible[1]);
      CHECK(dispatch.choices == 1 && !dispatch.empty_success &&
            dispatch.body_choices == 1);
      finished = true;
    } else {
      CHECK(error == SHELL_ETRUNC && shell_source_resource_error() != SHELL_OK);
      CHECK(!possible[0] && possible[1]);
      CHECK(dispatch.choices == 77 && dispatch.empty_success &&
            dispatch.body_choices == 3);
    }
    shell_source_operation_end();
    if (finished)
      break;
  }
  CHECK(finished);
  shell_source_operation_begin(source, sizeof source - 1);
  bool possible[2];
  shell_case_dispatch_t dispatch;
  CHECK(shell_case_select_arms(source, &parsed, &parsed.groups[0], NULL, 0,
                               NULL, 0, possible, &dispatch) == SHELL_OK);
  CHECK(possible[0] && possible[1] && dispatch.empty_success &&
        dispatch.choices == 3 && dispatch.body_choices == 2);
  shell_source_operation_end();
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  char clause[4100];
  for (unsigned alternative = 0; alternative < 2; ++alternative) {
    size_t prefix = alternative ? 2 : 1;
    clause[0] = 'a';
    if (alternative)
      clause[1] = '|';
    memset(clause + prefix, ' ', 4096);
    size_t end = prefix + 4096;
    if (alternative)
      clause[end++] = 'b';
    clause[end++] = ')';
    for (size_t budget = 0; budget < 128; ++budget) {
      shell_source_operation_begin(clause, end);
      shell_source_work_limit(budget);
      shellsplit_test_source_scan_reset();
      CHECK(shell_case_clause_match(clause, 0, end, "a", 1) ==
            SHELL_CASE_MATCH_LIMIT);
      CHECK(shellsplit_test_source_scan_work() <= budget + 4);
      shell_source_operation_end();
    }
    shell_source_operation_begin(clause, end);
    CHECK(shell_case_clause_match(clause, 0, end, "a", 1) == SHELL_CASE_MATCH);
    shell_source_operation_end();
  }
#endif
}

static void source_case_resource_boundaries(void) {
  const char pattern[] = "a)";
  shell_source_operation_begin(pattern, sizeof pattern - 1);
  shell_source_limits_t limits = shell_source_limits_save();
  shell_source_structural_fail();
  CHECK(shell_case_clause_match(pattern, 0, sizeof pattern - 1, "a", 1) ==
        SHELL_CASE_MATCH_LIMIT);
  shell_source_limits_restore(limits);
  CHECK(shell_case_clause_match(pattern, 0, sizeof pattern - 1, "a", 1) ==
        SHELL_CASE_MATCH);
  shell_source_operation_end();

  const char source[] = "case x in esac";
  shell_parse_result_t parsed;
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  CHECK(shell_parse_fast(source, sizeof source - 1, &strict, &parsed) ==
        SHELL_OK);
  CHECK(parsed.group_count == 1 && !parsed.groups[0].case_clause_count);
  shell_source_operation_begin(source, sizeof source - 1);
  limits = shell_source_limits_save();
  shell_source_work_fail();
  bool possible = false;
  shell_case_dispatch_t dispatch = {0};
  CHECK(shell_case_select_arms(source, &parsed, &parsed.groups[0], "x", 1, NULL,
                               0, &possible, &dispatch) == SHELL_ETRUNC);
  CHECK(!dispatch.choices && !dispatch.empty_success);
  shell_source_limits_restore(limits);
  CHECK(shell_case_select_arms(source, &parsed, &parsed.groups[0], "x", 1, NULL,
                               0, &possible, &dispatch) == SHELL_OK);
  CHECK(dispatch.choices == 1 && dispatch.empty_success &&
        !dispatch.body_choices);
  shell_source_operation_end();
}

static void source_retained_feature_resource_cutoffs(void) {
  static const char *const inputs[] = {"echo plain", "echo \"$(echo x)\"",
                                       "echo $((1+2))"};
  for (size_t i = 0; i < sizeof inputs / sizeof *inputs; ++i) {
    size_t length = strlen(inputs[i]), count = 0;
    shell_command_t *commands = NULL;
    CHECK(shell_tokenize_commands(inputs[i], length, &commands, &count) ==
          SHELL_TOKENIZE_OK);
    CHECK(count == 1);
    bool expected = i == 1;
    CHECK(shell_processed_command_has_dangerous_features(commands, false) ==
          expected);
    bool finished = false;
    for (size_t budget = 0; budget < 8192; ++budget) {
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, inputs[i], length);
      shell_source_work_limit(budget);
      bool dangerous =
          shell_processed_command_has_dangerous_features(commands, false);
      finished = shell_source_resource_error() == SHELL_OK;
      CHECK(dangerous == (expected || !finished));
      shell_source_operation_end();
      CHECK(!shell_source_operation_active());
      if (finished)
        break;
    }
    CHECK(finished);
    CHECK(shell_processed_command_has_dangerous_features(commands, false) ==
          expected);
#ifdef SHELLSPLIT_TEST_ALLOCATOR
    if (i != 0) {
      for (unsigned sustained = 0; sustained < 2; ++sustained) {
        shellsplit_test_alloc_reset();
        if (sustained)
          shellsplit_test_alloc_fail_from(1);
        else
          shellsplit_test_alloc_fail_at(1);
        CHECK(shell_processed_command_has_dangerous_features(commands, false));
        CHECK(shellsplit_test_alloc_count() > 0);
        CHECK(!shell_source_operation_active());
        CHECK(shell_source_resource_error() == SHELL_OK);
        shellsplit_test_alloc_reset();
        CHECK(shell_processed_command_has_dangerous_features(commands, false) ==
              expected);
      }
    }
#endif
    shell_commands_free(commands, count);
  }
}

#ifdef SHELLSPLIT_TEST_ALLOCATOR
/* A rejected traversal allocation cannot establish that an external span
 * is a complete assignment word. The name accessor must fail closed even
 * when its identifier is valid and easy to decode. */
static void source_env_name_verification_faults(void) {
  static const char bad[] = "X=$(echo a) extra";
  static const char good[] = "X=$(echo a)";
  shell_dep_doc_t doc = {.kind = SHELL_DOC_ENVVAR,
                         .name = bad,
                         .name_len = 1,
                         .value = bad + 2,
                         .value_len = sizeof(bad) - 3};
  for (unsigned valid = 0; valid < 2; ++valid) {
    if (valid) {
      doc.name = good;
      doc.value = good + 2;
      doc.value_len = sizeof(good) - 3;
    }
    shellsplit_test_alloc_reset();
    CHECK(shell_dep_doc_env_name_equals(&doc, "X", 1) == (valid != 0));
    size_t allocations = shellsplit_test_alloc_count();
    CHECK(allocations > 0);
    for (size_t failure = 1; failure <= allocations; ++failure) {
      size_t measured = 99, written = 99;
      char destination = '!';
      shellsplit_test_alloc_fail_at(failure);
      CHECK(!shell_dep_doc_env_name_length(&doc, &measured) && !measured);
      shellsplit_test_alloc_fail_at(failure);
      CHECK(!shell_dep_doc_write_env_name(&doc, &destination, 1, &written) &&
            !written && destination == '!');
      shellsplit_test_alloc_fail_at(failure);
      CHECK(!shell_dep_doc_env_name_equals(&doc, "X", 1));
      CHECK(!shell_source_operation_active() &&
            shell_source_resource_error() == SHELL_OK);
    }
    shellsplit_test_alloc_reset();
    CHECK(shell_dep_doc_env_name_equals(&doc, "X", 1) == (valid != 0));
  }
}

static void source_lexical_resource_faults(void) {
  static const char source[] = "cat <<EOF\nx\nEOF\n";
  size_t length = sizeof source - 1;
  shell_command_t *commands = NULL;
  size_t count = 0;
  shellsplit_test_alloc_fail_at(1);
  shell_source_work_begin(length);
  shell_source_work_limit(0);
  CHECK(shell_tokenize_commands(source, length, &commands, &count) ==
        SHELL_TOKENIZE_EOVERFLOW);
  CHECK(!commands && !count && !shellsplit_test_alloc_count());
  CHECK(!shell_source_operation_active() && shell_source_work_exhausted());
  shell_source_work_end();
  shellsplit_test_alloc_fail_at(1);
  CHECK(shell_tokenize_commands(source, length, &commands, &count) ==
        SHELL_TOKENIZE_ENOMEM);
  CHECK(!commands && !count && shellsplit_test_alloc_count() == 1);
  CHECK(!shell_source_operation_active());
  shellsplit_test_alloc_reset();
  CHECK(shell_tokenize_commands(source, length, &commands, &count) ==
        SHELL_TOKENIZE_OK);
  shell_commands_free(commands, count);

  static const char *const words[] = {"$'a'", "$\\\n$", "<( )", "<\\\n()"};
  for (size_t i = 0; i < sizeof words / sizeof *words; ++i) {
    length = strlen(words[i]);
    bool finished = false;
    for (size_t budget = 0; budget < 8192; ++budget) {
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, words[i], length);
      shell_source_work_limit(budget);
      size_t measured;
      shell_process_status_t measurement =
          shell_process_measure_word_value(words[i], length, &measured);
      finished = shell_source_resource_error() == SHELL_OK;
      CHECK(measurement ==
            (finished ? SHELL_PROCESS_OK : SHELL_PROCESS_EOUTPUT_LIMIT));
      shell_source_operation_end();

      SHELL_SOURCE_OPERATION_BEGIN(storage, words[i], length);
      shell_source_work_limit(budget);
      shellsplit_test_alloc_fail_at(1);
      char *decoded = NULL;
      size_t decoded_length = 0;
      CHECK(shell_decode_word(words[i], length, &decoded, &decoded_length) ==
            (finished ? SHELL_PROCESS_ENOMEM : SHELL_PROCESS_EOUTPUT_LIMIT));
      CHECK(!decoded && !decoded_length);
      CHECK(shellsplit_test_alloc_count() == (finished ? 1u : 0u));
      CHECK(shell_source_operation_active());
      shell_source_operation_end();
      shellsplit_test_alloc_reset();
      if (finished)
        break;
    }
    CHECK(finished);
  }
}
#endif

#ifdef SHELLSPLIT_TEST_ALLOCATOR
/* The counting pass must not allocate from a resource-limited census. If
 * an allocation is actually attempted and fails, preserve ENOMEM rather
 * than replacing it with a concurrent work-limit error. Use every cutoff
 * instead of hard-coding the scanner's current work charges. */
static void source_tokenizer_resource_faults(void) {
  static const char source[] = "echo a; echo b; echo c; echo d";
  const size_t length = sizeof(source) - 1;
  bool finished = false;
  bool attempted = false;
  for (size_t budget = 0; budget < 8192; ++budget) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    shellsplit_test_alloc_reset();
    shell_source_work_begin(length);
    shell_source_work_limit(budget);
    shell_tokenize_status_t normal =
        shell_tokenize_commands(source, length, &commands, &count);
    finished = !shell_source_work_exhausted();
    CHECK(normal == (finished ? SHELL_TOKENIZE_OK : SHELL_TOKENIZE_EOVERFLOW));
    size_t allocations = shellsplit_test_alloc_count();
    shell_commands_free(commands, count);
    shell_source_work_end();
    if (allocations) {
      attempted = true;
      /* Every possible allocation at the first successful work allowance;
       * otherwise just the first allocation to check error precedence. */
      size_t failures = finished ? allocations : 1;
      for (size_t fail = 1; fail <= failures; ++fail) {
        shellsplit_test_alloc_fail_at(fail);
        shell_source_work_begin(length);
        shell_source_work_limit(budget);
        commands = NULL;
        count = 0;
        CHECK(shell_tokenize_commands(source, length, &commands, &count) ==
              SHELL_TOKENIZE_ENOMEM);
        CHECK(!commands && !count);
        shell_source_work_end();
      }
    }
    shellsplit_test_alloc_reset();
    if (finished)
      break;
  }
  CHECK(finished && attempted);
}

/* Independent lexical calls use the same local frame buffer as other source
 * operations. Small words and shallow child frames need no heap blocks. */
static void source_tokenizer_inline_frames(void) {
  static const struct {
    const char *source;
    size_t tokens;
  } cases[] = {{"echo plain words", 3},
               {"echo $(echo a) $(echo b) $(echo c)", 4},
               {"a=(a b c d e f g h)", 1},
               {"echo ${x:-${y:-\\z}}", 2},
               {"cat <<EOF\nx\nEOF\n", 3},
               {"case x in x) echo a;; *) echo b;; esac", 14},
               {"[[ x == @(a|b) ]]", 1},
               {"echo \"$(a)\"", 2},
               {"echo $((1+2))", 2}};
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    shell_tokenizer_state_t state;
    shell_token_t token;
    shellsplit_test_alloc_fail_from(1);
    CHECK(shell_tokenizer_init(&state, cases[i].source, strlen(cases[i].source),
                               NULL));
    size_t count = 0;
    while (shell_tokenizer_next(&state, &token))
      ++count;
    CHECK(!state.heredoc_error && count == cases[i].tokens);
    CHECK(!shellsplit_test_alloc_count());
    CHECK(!shell_source_operation_active());
    shellsplit_test_alloc_reset();
  }
}
#endif

#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
/* Byte admission is already established. An enclosing operation can leave
 * the iterator with only a small fraction of its normal allowance. Refusing
 * a token must also stop scalar scanner work, not just hide its result. */
static void source_tokenizer_work_cutoffs(void) {
  static const struct {
    const char *prefix, *suffix;
  } cases[] = {{"#", ""},   {"'", "'"},    {"\"", "\""},   {"", ""},
               {"a'", "'"}, {"a\"", "\""}, {"${x:-", "}"}, {"a=(", ")"}};
  const size_t body_length = 65536, budget = 64;
  char *source = malloc(body_length + 32);
  CHECK(source);
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    size_t prefix = strlen(cases[i].prefix), suffix = strlen(cases[i].suffix);
    size_t length = prefix + body_length + suffix;
    memcpy(source, cases[i].prefix, prefix);
    memset(source + prefix, 'x', body_length);
    memcpy(source + prefix + body_length, cases[i].suffix, suffix);
    for (unsigned structured = 0; structured <= 1; ++structured) {
      shell_tokenizer_state_t state;
      shell_token_t token;
      CHECK(shell_tokenizer_init(&state, source, length, NULL));
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, source, length);
      shell_source_operation_note_admitted(source, length);
      shell_source_work_limit(budget);
      shellsplit_test_source_scan_reset();
      memset(&token, 0xa5, sizeof token);
      CHECK(!(structured ? shell_tokenizer_next(&state, &token)
                         : shell_tokenizer_next_unstructured(&state, &token)));
      CHECK(shell_source_resource_error() == SHELL_ETRUNC);
      CHECK(state.heredoc_error && state.position == length);
      CHECK(token.type == SHELL_TOKEN_END && !token.start && !token.length &&
            !token.position && !token.group_depth && !token.group_kinds);
      /* A failed charge and a small fixed-size probe may overshoot the
       * allowance. The received word's size must not determine the cost. */
      CHECK(shellsplit_test_source_scan_work() <= 2 * budget);
      shell_source_operation_end();
      CHECK(!shell_source_operation_active());
      CHECK(shell_tokenizer_init(&state, source, length, NULL));
      bool found = structured
                       ? shell_tokenizer_next(&state, &token)
                       : shell_tokenizer_next_unstructured(&state, &token);
      CHECK(found == (i != 0));
      CHECK(!state.heredoc_error);
      if (found)
        CHECK(token.start == source && token.length == length);
    }
  }
  free(source);
}

/* Range trimming may run after other lexical work has already consumed most
 * of the operation's allowance. Neither whitespace nor escape parity may
 * require an unbounded walk, or publish a partially trimmed boundary. */
static void source_fast_range_trim_cutoffs(void) {
  const uint32_t length = 65536;
  char *source = malloc(length);
  CHECK(source);
  for (unsigned kind = 0; kind < 4; ++kind) {
    memset(source, kind >= 2 ? '\\' : ' ', length);
    if (kind >= 2)
      source[length - 1] = kind == 2 ? ' ' : '\n';
    for (size_t budget = 0; budget <= 65; budget += budget == 0 ? 1 : 16) {
      shell_source_work_begin(length);
      shell_source_work_limit(budget);
      shellsplit_test_source_scan_reset();
      uint32_t boundary = kind == 0
                              ? shell_fast_range_trim_start(source, 0, length)
                              : shell_fast_range_trim_end(source, 0, length);
      CHECK(shell_source_work_exhausted());
      CHECK(boundary == (kind == 0 ? 0u : length));
      CHECK(shellsplit_test_source_scan_work() <= budget + 1);
      shell_source_work_end();
    }
    shell_source_work_begin(length);
    uint32_t boundary = kind == 0
                            ? shell_fast_range_trim_start(source, 0, length)
                            : shell_fast_range_trim_end(source, 0, length);
    CHECK(!shell_source_work_exhausted());
    CHECK(boundary == (kind == 0 || kind == 2 ? length
                       : kind == 3            ? length - 2
                                              : 0u));
    shell_source_work_end();
  }
  free(source);
}

/* The persistent bracket index is prepared lazily. Neither of its passes
 * may finish or publish a tail reservation after work refusal. Retry with
 * restored limits, both for inline entries and for a caller-owned arena. */
static void source_array_preparation_cutoffs(void) {
  const size_t length = 65536;
  char *source = malloc(length);
  CHECK(source);
  memset(source, 'x', length);
  source[0] = source[length - 1] = '[';
  static const size_t budgets[] = {0, 1, 63, 64, 65, 65536, 65537, 65600};
  for (unsigned external = 0; external <= 1; ++external) {
    max_align_t workspace[256];
    for (size_t i = 0; i < sizeof(budgets) / sizeof(*budgets); ++i) {
      shell_source_operation_begin(source, length);
      shell_source_workspace_scope_t scope;
      shell_source_workspace_begin(&scope, source, length,
                                   external ? workspace : NULL,
                                   external ? sizeof(workspace) : 0);
      shell_source_limits_t before = shell_source_limits_save();
      shell_source_suspension_t suspended;
      shell_source_operation_suspend(&suspended);
      size_t capacity = suspended.previous.workspace_size;
      shell_source_operation_restore(&suspended);
      shell_source_work_limit(budgets[i]);
      shellsplit_test_source_scan_reset();
      CHECK(!shell_source_array_boundary(source + length - 1));
      CHECK(shell_source_resource_error() == SHELL_ETRUNC);
      CHECK(shellsplit_test_source_scan_work() <= budgets[i] + 1);
      shell_source_operation_suspend(&suspended);
      CHECK(!suspended.previous.arrays.prepared &&
            !suspended.previous.arrays.entries &&
            suspended.previous.workspace_size == capacity);
      shell_source_operation_restore(&suspended);
      shell_source_limits_restore(before);
      shell_source_array_boundary_t *first =
          shell_source_array_boundary(source);
      shell_source_array_boundary_t *last =
          shell_source_array_boundary(source + length - 1);
      CHECK(first && last && first != last && first->key == (uintptr_t)source &&
            last->key == (uintptr_t)(source + length - 1));
      CHECK(shell_source_resource_error() == SHELL_OK);
      shell_source_work_limit(0);
      CHECK(!shell_source_work_charge(1));
      CHECK(!shell_source_array_boundary(source));
      shell_source_workspace_end(&scope);
      shell_source_operation_end();
    }
  }
  free(source);
}

/* Resume the declaration cursor after a real document, with a large trivia
 * run before the next operator. Exhaustion is not a received line ending. */
static void source_resumed_declaration_cutoffs(void) {
  const char prefix[] = "cat <<A ";
  const char suffix[] = "<<B\n";
  const size_t gap = 65536,
               length = sizeof(prefix) - 1 + gap + sizeof(suffix) - 1;
  char *source = malloc(length);
  CHECK(source);
  memcpy(source, prefix, sizeof(prefix) - 1);
  memset(source + sizeof(prefix) - 1, ' ', gap);
  memcpy(source + sizeof(prefix) - 1 + gap, suffix, sizeof(suffix) - 1);
  static const size_t budgets[] = {0, 1, 63, 64, 65, SIZE_MAX};
  for (size_t i = 0; i < sizeof(budgets) / sizeof(*budgets); ++i) {
    SHELL_SOURCE_INLINE_STORAGE(storage);
    SHELL_SOURCE_OPERATION_BEGIN(storage, source, length);
    shell_source_declaration_cursor_t state = {0};
    shell_source_declaration_newline(&state);
    shell_source_pending_heredoc_t pending;
    size_t cursor = 0, op = SIZE_MAX;
    CHECK(shell_source_next_heredoc_declaration(source, length, &cursor,
                                                &pending, &op, &state, false) ==
          SHELL_SOURCE_DECL_FOUND);
    CHECK(op == 4 && pending.word_length == 1 && pending.word[0] == 'A');
    shell_source_work_limit(budgets[i]);
    shellsplit_test_source_scan_reset();
    shell_source_declaration_status_t status =
        shell_source_next_heredoc_declaration(source, length, &cursor, &pending,
                                              &op, &state, true);
    if (budgets[i] != SIZE_MAX) {
      CHECK(status == SHELL_SOURCE_DECL_MALFORMED);
      CHECK(shell_source_resource_error() == SHELL_ETRUNC);
      CHECK(shellsplit_test_source_scan_work() <= budgets[i] + 1);
      CHECK(op == 4);
    } else {
      CHECK(status == SHELL_SOURCE_DECL_FOUND);
      CHECK(op == sizeof(prefix) - 1 + gap && pending.word_length == 1 &&
            pending.word[0] == 'B');
      CHECK(shell_source_next_heredoc_declaration(
                source, length, &cursor, &pending, &op, &state, true) ==
            SHELL_SOURCE_DECL_LINE_END);
      CHECK(cursor == length - 1 && shell_source_resource_error() == SHELL_OK);
    }
    shell_source_operation_end();
  }
  free(source);
}

/* Shared low-level probes must obey a remaining work limit even when their
 * callers have already admitted the full, potentially much larger source.
 * Measure each probe directly so an early refusal in some other tokenizer
 * path cannot hide an unbounded traversal. */
static void source_bulk_lexical_probe_cutoffs(void) {
  static const struct {
    const char *prefix, *suffix;
    bool continuations;
    char byte;
  } cases[] = {
      {"", "", false, 'x'},      /* absent byte */
      {"", ">x", false, '9'},    /* IO number overflow */
      {"", "", false, 'x'},      /* physical line without LF */
      {"", "x", false, ' '},     /* blank/continuation trivia */
      {"", "x", false, ' '},     /* inline gap */
      {"", "x", true, 0},        /* forward continuation run */
      {"\\", "\n", false, '\\'}, /* reverse escape parity */
      {"{", "}>x", false, 'x'},  /* named redirector */
      {"{x[0]}", ">x", true, 0}, /* trailing array redirector trivia */
      {"", "-", false, '\\'},    /* descriptor move escape parity */
      {"$x", "", true, 0},       /* unquoted descriptor parameter */
      {"\"$x", "\"", true, 0},   /* quoted descriptor parameter */
      {"", "", false, 'x'},      /* negative parameter glob prefilter */
  };
  const size_t body_length = 65536;
  char *source = malloc(body_length + 32);
  CHECK(source);
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    size_t prefix = strlen(cases[i].prefix);
    size_t suffix = strlen(cases[i].suffix);
    size_t length = prefix + body_length + suffix;
    memcpy(source, cases[i].prefix, prefix);
    if (cases[i].continuations) {
      for (size_t j = 0; j < body_length; j += 2) {
        source[prefix + j] = '\\';
        source[prefix + j + 1] = '\n';
      }
    } else
      memset(source + prefix, cases[i].byte, body_length);
    memcpy(source + prefix + body_length, cases[i].suffix, suffix);
    static const size_t budgets[] = {0, 1, 63, 64, 65, SIZE_MAX};
    for (size_t j = 0; j < sizeof(budgets) / sizeof(*budgets); ++j) {
      size_t budget = budgets[j], after = 0, name_end = 0;
      uint32_t descriptor = 0;
      bool limited = budget != SIZE_MAX;
      shell_source_work_begin(length);
      if (limited)
        shell_source_work_limit(budget);
      shellsplit_test_source_scan_reset();
      switch (i) {
      case 0:
        CHECK(!shell_source_find_byte(source, '$', length));
        break;
      case 1:
        CHECK(shell_source_parse_io_number(source, 0, length, &after,
                                           &descriptor) ==
              (limited ? SHELL_SOURCE_IO_NUMBER_NONE
                       : SHELL_SOURCE_IO_NUMBER_OVERFLOW));
        CHECK(after == (limited ? 0 : body_length));
        break;
      case 2:
        CHECK(shell_source_line_end(source, length, 0) == length);
        break;
      case 3:
        CHECK(shell_source_skip_blank_continuations(source, length, 0) ==
              (limited ? length : body_length));
        break;
      case 4:
        CHECK(shell_source_skip_inline_continuations(source, length, 0) ==
              (limited ? length : body_length));
        break;
      case 5:
        CHECK(shell_source_skip_escaped_line_endings(source, length, 0) ==
              (limited ? length : body_length));
        break;
      case 6:
        CHECK(shell_source_skip_escaped_line_endings_backward(
                  source, length, length) == (limited ? length : length - 2));
        break;
      case 7:
        CHECK(shell_source_probe_named_fd_at_word_start(source, 0, length,
                                                        &after) ==
              (limited ? SHELL_SOURCE_FD_PREFIX_NONE
                       : SHELL_SOURCE_FD_PREFIX_CLOSED));
        CHECK(after == (limited ? 0 : length - 2));
        break;
      case 8:
        CHECK(shell_source_array_fd_subscript_open(
                  source, length, 0, length - 2) == (limited ? length - 2 : 2));
        break;
      case 9:
        CHECK(shell_source_fd_move_prefix(source, length, &after) == !limited);
        CHECK(after == (limited ? 0 : length - 1));
        break;
      case 10:
      case 11:
        CHECK(shell_source_parse_named_fd_parameter(source, 0, length, &after,
                                                    &name_end) == !limited);
        if (!limited) {
          CHECK(after == prefix - 1 && name_end == prefix);
        }
        break;
      case 12:
        CHECK(!shell_source_word_parameter_value_glob_kinds(source, length));
        break;
      }
      CHECK(shell_source_work_exhausted() == limited);
      if (limited) {
        /* Two-byte continuations are indivisible and may charge one extra
         * byte at the failed step. No scan may charge the remaining suffix. */
        CHECK(shellsplit_test_source_scan_work() <= budget + 2);
        shellsplit_test_source_scan_reset();
        CHECK(!shell_source_find_byte(source, 'x', length));
        CHECK(!shellsplit_test_source_scan_work());
      }
      shell_source_work_end();
    }
  }
  /* An affordable early match must not be refused because the suffix is
   * large, nor may a failed probe consume the unused suffix's allowance. */
  memset(source, 'x', body_length);
  source[3] = '$';
  source[7] = '\n';
  shell_source_work_begin(body_length);
  shell_source_work_limit(12);
  shellsplit_test_source_scan_reset();
  CHECK(shell_source_find_byte(source, '$', body_length) == source + 3);
  CHECK(shell_source_line_end(source, body_length, 0) == 7);
  CHECK(!shell_source_work_exhausted());
  CHECK(shellsplit_test_source_scan_work() == 12);
  CHECK(!shell_source_find_byte(source, 'x', body_length));
  CHECK(shell_source_work_exhausted());
  CHECK(shellsplit_test_source_scan_work() == 13);
  shell_source_work_end();

  /* A stopped continuation scan must not prove that the entire gap was
   * erased, that a reserved word ended, or that a draft opener is pending. */
  for (size_t j = 0; j < body_length; j += 2) {
    source[2 + j] = '\\';
    source[3 + j] = '\n';
  }
  source[body_length + 2] = 'x';
  size_t length = body_length + 3;
  for (unsigned kind = 0; kind < 4; ++kind) {
    static const char *const prefixes[] = {"if", " {", " <", "11"};
    memcpy(source, prefixes[kind], 2);
    size_t after = 0;
    shell_source_work_begin(length);
    shell_source_work_limit(64);
    shellsplit_test_source_scan_reset();
    if (kind == 0) {
      CHECK(!shell_source_match_plain_word(source, length, 0, "if", 2, &after));
      CHECK(!after);
    } else if (kind == 1) {
      CHECK(!shell_source_brace_word_ends(source, length, 1));
    } else if (kind == 2) {
      CHECK(!shell_source_pending_process_opener(source, length, 1));
    } else {
      /* A failed descriptor probe cannot publish a pending draft prefix. */
      CHECK(shell_source_pending_fd_prefix(source, 0, length, &after) ==
            SHELL_SOURCE_FD_PREFIX_NONE);
    }
    CHECK(shell_source_work_exhausted());
    CHECK(shellsplit_test_source_scan_work() <= 66);
    shell_source_work_end();
  }
  free(source);
}

/* Exercise distinct callers of the bounded probes, including a parameter
 * operand embedded in a word rather than a leading parameter token. */
static void source_tokenizer_bulk_probe_cutoffs(void) {
  static const struct {
    const char *prefix, *suffix;
    char byte;
  } cases[] = {{"a${x:-", "}", 'x'},
               {"", ">x", '9'},
               {"{", "}>x", 'x'},
               {"${x:-", "}", 0},
               {"a$", "", 0}};
  const size_t body_length = 65536, budget = 64;
  char *source = malloc(body_length + 32);
  CHECK(source);
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    size_t prefix = strlen(cases[i].prefix), suffix = strlen(cases[i].suffix);
    size_t length = prefix + body_length + suffix;
    memcpy(source, cases[i].prefix, prefix);
    if (cases[i].byte)
      memset(source + prefix, cases[i].byte, body_length);
    else
      for (size_t j = 0; j < body_length; j += 2) {
        source[prefix + j] = '\\';
        source[prefix + j + 1] = '\n';
      }
    memcpy(source + prefix + body_length, cases[i].suffix, suffix);
    for (unsigned structured = 0; structured <= 1; ++structured) {
      shell_tokenizer_state_t state;
      shell_token_t token;
      CHECK(shell_tokenizer_init(&state, source, length, NULL));
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, source, length);
      shell_source_operation_note_admitted(source, length);
      shell_source_work_limit(budget);
      shellsplit_test_source_scan_reset();
      CHECK(!(structured ? shell_tokenizer_next(&state, &token)
                         : shell_tokenizer_next_unstructured(&state, &token)));
      CHECK(shell_source_resource_error() == SHELL_ETRUNC);
      CHECK(state.heredoc_error && state.position == length);
      CHECK(token.type == SHELL_TOKEN_END && !token.start && !token.length);
      CHECK(shellsplit_test_source_scan_work() <= 2 * budget);
      shell_source_operation_end();
      CHECK(!shell_source_operation_active());
    }
  }
  free(source);
}

/* These lexical probes may run late in an enclosing source operation, when
 * almost all of its budget has already been consumed. Resource refusal must
 * stop traversal and must not qualify unexamined bytes as a lexical fact. */
static void source_late_lexical_probe_cutoffs(void) {
  static const struct {
    const char *prefix, *suffix;
    char byte;
  } cases[] = {
      {"", "x", ' '},    /* pipeline prefix blanks */
      {"", "", 'x'},     /* ANSI child byte identity */
      {"a[", "]", 'x'},  /* contextual subscript negative probe */
      {"", "}", 'x'},    /* parameter name */
      {"", "}", '9'},    /* positional parameter */
      {"", "$@(", '$'},  /* reverse dollar parity */
      {"", "$@(", '\\'}, /* reverse escape parity */
      {"", "/x", 'x'},   /* replacement separator */
      {"", "", 'x'},     /* external byte admission */
      {"", "", 'x'},     /* NUL outside the affordable prefix */
  };
  const size_t body_length = 65536;
  char *source = malloc(body_length + 32);
  CHECK(source);
  static const size_t budgets[] = {0, 1, 63, 64, 65, SIZE_MAX};
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    size_t prefix = strlen(cases[i].prefix);
    size_t suffix = strlen(cases[i].suffix);
    size_t length = prefix + body_length + suffix;
    memcpy(source, cases[i].prefix, prefix);
    memset(source + prefix, cases[i].byte, body_length);
    memcpy(source + prefix + body_length, cases[i].suffix, suffix);
    if (i == 9)
      source[length - 1] = '\0';
    for (size_t j = 0; j < sizeof(budgets) / sizeof(*budgets); j++) {
      size_t budget = budgets[j], after = 0, open = 0;
      bool limited = budget != SIZE_MAX;
      shell_source_work_begin(length);
      if (limited)
        shell_source_work_limit(budget);
      shellsplit_test_source_scan_reset();
      switch (i) {
      case 0: {
        shell_source_pipeline_prefix_t p =
            shell_source_parse_pipeline_prefix(source, 0, length);
        CHECK(p.valid == !limited && !p.has_modifier);
        CHECK(p.stage_start == (limited ? 0 : body_length));
        break;
      }
      case 1:
        CHECK(shell_source_ansi_child_needs_translation(source, 0, length) ==
              limited);
        break;
      case 2:
        CHECK(!shell_source_word_subscript_with_separators(source, length, 0,
                                                           &open, &after));
        break;
      case 3:
      case 4:
        CHECK(shell_source_skip_parameter_base(source, length, &after) ==
              (limited ? SHELL_SOURCE_PARAMETER_MALFORMED
                       : SHELL_SOURCE_PARAMETER_COMPLETE));
        CHECK(after == (limited ? budget : body_length));
        break;
      case 5:
      case 6:
        CHECK(shell_source_extglob_is_parameter_tail(source, length - 2) ==
              !limited);
        break;
      case 7:
        CHECK(shell_source_replacement_start(source, length) ==
              (limited ? length : body_length + 1));
        break;
      case 8:
      case 9:
        CHECK(shell_source_bytes_status(source, length) ==
              (limited  ? SHELL_SOURCE_TRUNCATED
               : i == 9 ? SHELL_SOURCE_INVALID_INPUT
                        : SHELL_SOURCE_COMPLETE));
        break;
      }
      CHECK(shell_source_work_exhausted() == limited);
      if (limited)
        CHECK(shellsplit_test_source_scan_work() <= budget + 1);
      shell_source_work_end();
      if (i == 5 || i == 6) {
        shell_source_work_begin(length);
        if (limited)
          shell_source_work_limit(budget);
        shellsplit_test_source_scan_reset();
        CHECK(!shell_source_extglob_unfinished(source, length, length - 2));
        CHECK(shell_source_work_exhausted() == limited);
        if (limited)
          CHECK(shellsplit_test_source_scan_work() <= budget + 1);
        shell_source_work_end();
      }
    }
  }
  /* Positive controls for the same probes, including a real substitution
   * pattern separator and a contextual subscript containing punctuation. */
  size_t after = 0, open = 0;
  SHELL_SOURCE_INLINE_STORAGE(storage);
  const char subscript[] = "a[x;y]";
  SHELL_SOURCE_OPERATION_BEGIN(storage, subscript, sizeof(subscript) - 1);
  CHECK(shell_source_word_subscript_with_separators(
            subscript, sizeof(subscript) - 1, 0, &open, &after) &&
        open == 1 && after == sizeof(subscript) - 1);
  shell_source_operation_end();
  CHECK(shell_source_replacement_start("x/y", 3) == 2);
  CHECK(!shell_source_extglob_is_parameter_tail("$$@(", 2));
  CHECK(!shell_source_extglob_is_parameter_tail("\\$@(", 2));
  CHECK(shell_source_extglob_is_parameter_tail("$@(", 1));
  CHECK(shell_source_ansi_child_needs_translation("a\\nb", 0, 4));
  /* Initialization itself is an admission boundary. No token stream is
   * initialized by classifying a suffix beyond the enclosing allowance. */
  memset(source, 'x', body_length);
  for (unsigned invalid = 0; invalid <= 1; invalid++) {
    if (invalid)
      source[body_length - 1] = '\0';
    SHELL_SOURCE_OPERATION_BEGIN(storage, source, body_length);
    shell_source_work_limit(64);
    shellsplit_test_source_scan_reset();
    shell_tokenizer_state_t state;
    CHECK(!shell_tokenizer_init(&state, source, body_length, NULL));
    CHECK(state.length == 0 && shell_source_resource_error() == SHELL_ETRUNC);
    CHECK(shellsplit_test_source_scan_work() <= 65);
    shell_source_operation_end();
  }
  free(source);
}

/* Resume the real expansion iterator after a complete executable child. The
 * original quote has already been framed, but its remaining raw escape run
 * must still respect the current operation allowance. No second event may
 * be published on refusal. */
static void source_resumed_ansi_escape_cutoff(void) {
  const char prefix[] = "\"${v:-$'$(a)";
  const char suffix[] = "$(b)'}\"";
  const size_t prefix_length = sizeof(prefix) - 1, body_length = 65536;
  const size_t length = prefix_length + body_length + sizeof(suffix) - 1;
  char *source = malloc(length);
  CHECK(source);
  memcpy(source, prefix, prefix_length);
  memset(source + prefix_length, '\\', body_length);
  memcpy(source + prefix_length + body_length, suffix, sizeof(suffix) - 1);
  static const size_t budgets[] = {0, 1, 63, 64, 65, SIZE_MAX};
  for (size_t i = 0; i < sizeof(budgets) / sizeof(*budgets); i++) {
    SHELL_SOURCE_INLINE_STORAGE(storage);
    SHELL_SOURCE_OPERATION_BEGIN(storage, source, length);
    shell_source_substitution_scan_t scan = {0};
    size_t start = 0, after = 0;
    shell_source_substitution_kind_t kind;
    CHECK(shell_source_next_word_expansion(source, length, &scan, &start,
                                           &after,
                                           &kind) == SHELL_SOURCE_SCAN_FOUND &&
          kind == SHELL_SOURCE_SUBST_COMMAND && after == prefix_length);
    bool limited = budgets[i] != SIZE_MAX;
    if (limited)
      shell_source_work_limit(budgets[i]);
    shellsplit_test_source_scan_reset();
    size_t first_start = start, first_after = after;
    CHECK(shell_source_next_word_expansion(source, length, &scan, &start,
                                           &after, &kind) ==
          (limited ? SHELL_SOURCE_SCAN_MALFORMED : SHELL_SOURCE_SCAN_FOUND));
    CHECK(scan.exhausted == limited &&
          shell_source_work_exhausted() == limited);
    if (limited) {
      CHECK(start == first_start && after == first_after);
      CHECK(shellsplit_test_source_scan_work() <= budgets[i] + 1);
    } else {
      CHECK(kind == SHELL_SOURCE_SUBST_COMMAND &&
            start == prefix_length + body_length && after == start + 4);
      CHECK(shell_source_next_word_expansion(source, length, &scan, &start,
                                             &after,
                                             &kind) == SHELL_SOURCE_SCAN_DONE);
    }
    shell_source_operation_end();
  }
  free(source);
}

/* Exact-length source storage is part of the public parser contract. A
 * refused logical-selector probe must not read the one-past-end sentinel.
 * Sweep the allowance instead of pinning the incidental charge order. */
static void source_parameter_span_cutoffs(void) {
  static const char *const prefixes[] = {"${!", "${#", "$"};
  static const char *const suffixes[] = {"x}", "x}", "x"};
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  limits.strict_mode = true;
  for (size_t i = 0; i < sizeof(prefixes) / sizeof(*prefixes); ++i) {
    size_t prefix = strlen(prefixes[i]), suffix = strlen(suffixes[i]);
    const size_t continuations = 11;
    size_t length = prefix + 2 * continuations + suffix;
    char *source = malloc(length);
    CHECK(source);
    memcpy(source, prefixes[i], prefix);
    for (size_t j = 0; j < continuations; ++j)
      memcpy(source + prefix + 2 * j, "\\\n", 2);
    memcpy(source + prefix + 2 * continuations, suffixes[i], suffix);
    shell_parse_result_t fast;
    shell_source_status_t draft_status =
        shell_parse_draft(source, length, NULL, &status_draft);
    shell_error_t fast_status =
        shell_parse_fast(source, length, &limits, &fast);
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t token_status =
        shell_tokenize_commands(source, length, &commands, &count);
    shell_commands_free(commands, count);
    for (size_t budget = 0; budget < 512; ++budget) {
      shell_source_work_begin(length);
      shell_source_work_limit(budget);
      shell_error_t error = shell_parse_fast(source, length, &limits, &fast);
      if (shell_source_work_exhausted()) {
        CHECK(error == SHELL_ETRUNC && !fast.count && !fast.group_count);
      } else {
        CHECK(error == fast_status);
      }
      shell_source_work_end();
      shell_source_work_begin(length);
      shell_source_work_limit(budget);
      shell_source_status_t status =
          shell_parse_draft(source, length, NULL, &status_draft);
      CHECK(status == (shell_source_work_exhausted() ? SHELL_SOURCE_TRUNCATED
                                                     : draft_status));
      shell_source_work_end();
      shell_source_work_begin(length);
      shell_source_work_limit(budget);
      shell_tokenize_status_t tokenized =
          shell_tokenize_commands(source, length, &commands, &count);
      if (shell_source_work_exhausted()) {
        CHECK(tokenized == SHELL_TOKENIZE_EOVERFLOW && !commands && !count);
      } else {
        CHECK(tokenized == token_status);
      }
      shell_commands_free(commands, count);
      shell_source_work_end();
      shell_source_work_begin(length);
      shell_source_work_limit(budget);
      shell_source_substitution_scan_t scan = {0};
      size_t start = SIZE_MAX, after = SIZE_MAX;
      shell_source_substitution_kind_t kind = SHELL_SOURCE_SUBST_COMMAND;
      shell_source_scan_status_t event = shell_source_next_word_expansion(
          source, length, &scan, &start, &after, &kind);
      if (shell_source_work_exhausted()) {
        CHECK(event == SHELL_SOURCE_SCAN_MALFORMED && scan.exhausted &&
              start == SIZE_MAX && after == SIZE_MAX);
      } else {
        CHECK(event == SHELL_SOURCE_SCAN_DONE && scan.has_variables);
      }
      shell_source_work_end();
    }
    free(source);
  }
}

/* The lexer establishes arithmetic framing once. A later delimiter-trivia
 * walk may still run out of work: no pointer or length can be derived from
 * the refusal sentinel. Exercise both ends and incomplete command tokens. */
static void source_arithmetic_span_cutoffs(void) {
  static const struct {
    const char *source;
    size_t start, length;
    bool complete, expansion;
  } cases[] = {{"$\\\n\\\n((1+2))", 7, 3, true, true},
               {"$((1+2)\\\n\\\n)", 3, 3, true, true},
               {"(\\\n\\\n(1+2))", 6, 3, true, false},
               {"(\\\n\\\n(1+2", 6, 3, false, false}};
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, length, NULL));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(token.length == length &&
          token.type == (cases[i].expansion ? SHELL_TOKEN_ARITHMETIC
                                            : SHELL_TOKEN_ARITHMETIC_COMMAND));
    CHECK(cases[i].complete == !state.in_arithmetic);
    bool refused = false, succeeded = false;
    for (size_t budget = 0; budget < 64; ++budget) {
      const char *content = NULL;
      size_t content_length = SIZE_MAX;
      shell_source_work_begin(length);
      shell_source_work_limit(budget);
      shell_tokenizer_arithmetic_content(&token, cases[i].complete, &content,
                                         &content_length);
      if (shell_source_work_exhausted()) {
        CHECK(content == token.start && !content_length);
        refused = true;
      } else {
        CHECK(content == source + cases[i].start &&
              content_length == cases[i].length);
        succeeded = true;
      }
      shell_source_work_end();
      if (cases[i].expansion) {
        size_t start, n, after;
        shell_source_work_begin(length);
        shell_source_work_limit(budget);
        bool ok = shell_source_arithmetic_content(source, length, 0, &start, &n,
                                                  &after);
        if (shell_source_work_exhausted()) {
          CHECK(!ok && !start && !n);
        } else {
          CHECK(ok && start == cases[i].start && n == cases[i].length &&
                after == length);
        }
        shell_source_work_end();
      }
    }
    CHECK(refused && succeeded);
  }
}

/* A failed continuation lookahead is not a negative process-substitution
 * proof, nor does it prove that an operand has no remaining literal bytes. */
static void source_redirect_refusal_cutoffs(void) {
  static const struct {
    const char *negative, *positive;
  } cases[] = {{"$a\\\n\\\n!", "$a\\\n\\\nb"},
               {"{a[x]}\\\n\\\ny", "{a[x]}\\\n\\\n"},
               {"<\\\n\\\n(x)", "<\\\n\\\nx"},
               {">\\\n\\\n(x)", ">\\\n\\\nx"},
               {"2>&\\\n\\\n1", "2>&\\\n\\\n"},
               {">&\\\n\\\n1", ">&\\\n\\\n"},
               {"{fd}<\\\n\\\n(x)", "{fd}<\\\n\\\nx"},
               {"{fd}<\\\n\\\n(x)", "{fd}<\\\n\\\nx"}};
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    for (unsigned positive = 0; positive < 2; ++positive) {
      const char *source = positive ? cases[i].positive : cases[i].negative;
      size_t length = strlen(source);
      bool refused = false, finished = false;
      for (size_t budget = 0; budget < 64; ++budget) {
        size_t start = SIZE_MAX, end = SIZE_MAX;
        shell_lex_redirect_t redirect = {.operator_start = SIZE_MAX};
        shell_source_work_begin(length);
        shell_source_work_limit(budget);
        bool ok;
        switch (i) {
        case 0:
          ok = shell_source_parse_named_fd_parameter(source, 0, length, &start,
                                                     &end);
          if (!ok)
            CHECK(!start && !end);
          break;
        case 1:
          ok = shell_source_array_fd_after_subscript(source, length, 2, 5);
          break;
        case 2:
          ok = shell_source_named_fd_operator(source, length, 0);
          break;
        case 3:
          ok = shell_source_redirect_at(source, 0, length, &redirect);
          if (!ok)
            CHECK(redirect.operator_start == SIZE_MAX);
          break;
        case 4:
          ok = shell_source_redirection_consumes_word(source, length);
          break;
        case 5:
          ok = shell_source_redirect_legacy_output(source, length);
          break;
        case 6:
          ok = shell_source_parse_named_fd_redirect_at_word_start(
              source, 0, length, &start);
          break;
        default:
          ok = shell_source_parse_named_fd_redirect(source, 0, length, &start);
          break;
        }
        if (shell_source_work_exhausted()) {
          CHECK(!ok);
          refused = true;
        } else {
          CHECK(ok == (positive != 0));
          finished = true;
        }
        shell_source_work_end();
      }
      CHECK(refused && finished);
    }
  }
  /* The combined operator can be partially recognized without exhausting
   * the budget until its final continuation probe. Do not publish &> for
   * an unexamined &>> tail. */
  const char source[] = "&>\\\n\\\n>x";
  for (size_t budget = 0; budget < 16; ++budget) {
    shell_source_work_begin(sizeof(source) - 1);
    shell_source_work_limit(budget);
    shell_lex_redirect_t redirect = {.operator_start = SIZE_MAX};
    bool ok =
        shell_source_redirect_at(source, 0, sizeof(source) - 1, &redirect);
    if (shell_source_work_exhausted())
      CHECK(!ok && redirect.operator_start == SIZE_MAX);
    else
      CHECK(ok && redirect.type == SHELL_TOKEN_REDIRECT_BOTH_APPEND &&
            redirect.operator_end == sizeof(source) - 2);
    shell_source_work_end();
  }
}

/* The raw operator recognizer is also used after a previous prefix probe.
 * Its own longest-match lookahead may now refuse. It must not publish the
 * end sentinel plus one, nor claim a shorter operator on partial evidence. */
static void source_operator_and_pattern_transition_cutoffs(void) {
  static const struct {
    const char *source;
    shell_token_type_t type;
    size_t after;
    bool duplicate;
  } redirects[] = {{"&\\\n>f", SHELL_TOKEN_REDIRECT_BOTH, 4, false},
                   {"&>\\\n>f", SHELL_TOKEN_REDIRECT_BOTH_APPEND, 5, false},
                   {"<\\\n<x", SHELL_TOKEN_HEREDOC, 4, false},
                   {"<<\\\n<x", SHELL_TOKEN_HERESTRING, 5, false},
                   {">\\\n&x", SHELL_TOKEN_REDIRECT_ERR, 4, true},
                   {"<\\\n&x", SHELL_TOKEN_REDIRECT_IN, 4, true},
                   {">\\\n|x", SHELL_TOKEN_REDIRECT_CLOBBER, 4, false},
                   {"<\\\n>x", SHELL_TOKEN_REDIRECT_READ_WRITE, 4, false}};
  for (size_t i = 0; i < sizeof redirects / sizeof *redirects; ++i) {
    const char *source = redirects[i].source;
    size_t length = strlen(source);
    bool refused = false, completed = false;
    for (size_t budget = 0; budget < 16; ++budget) {
      shell_source_work_begin(length);
      shell_source_work_limit(budget);
      size_t after = SIZE_MAX;
      bool duplicate = true;
      shell_token_type_t type =
          shell_source_redirect_operator(source, length, 0, &after, &duplicate);
      if (shell_source_work_exhausted()) {
        CHECK(type == SHELL_TOKEN_END && after == 0 && !duplicate);
        refused = true;
      } else {
        CHECK(type == redirects[i].type && after == redirects[i].after &&
              duplicate == redirects[i].duplicate);
        completed = true;
      }
      shell_source_work_end();
    }
    CHECK(refused && completed);
  }
  /* Interrupted streaming transitions leave the current state intact. A
   * restored allowance can retry the same byte and complete the pattern. */
  const char bracket[] = "[a]", brace[] = "{a,b}";
  for (unsigned mode = 0; mode < 3; ++mode) {
    const char *source = mode == 2 ? brace : bracket;
    size_t length = strlen(source);
    for (size_t stop = 0; stop < length; ++stop) {
      shell_source_work_begin(length);
      shell_source_glob_scan_t glob = {0};
      shell_source_brace_scan_t braces = {0};
      for (size_t j = 0; j < stop; ++j) {
        if (mode == 2)
          CHECK(!shell_source_brace_scan_step(&braces, source[j], true));
        else if (mode == 1)
          CHECK(shell_source_glob_ansi_byte(source[j], &glob));
        else
          CHECK(!shell_source_glob_scan_step(&glob, source[j], false));
      }
      unsigned char saved_glob[sizeof glob], saved_braces[sizeof braces];
      memcpy(saved_glob, &glob, sizeof glob);
      memcpy(saved_braces, &braces, sizeof braces);
      shell_source_limits_t saved = shell_source_limits_save();
      shell_source_work_limit(0);
      if (mode == 2)
        CHECK(!shell_source_brace_scan_step(&braces, source[stop], true));
      else if (mode == 1)
        CHECK(!shell_source_glob_ansi_byte(source[stop], &glob));
      else
        CHECK(!shell_source_glob_scan_step(&glob, source[stop], false));
      CHECK(shell_source_work_exhausted());
      CHECK(memcmp(&glob, saved_glob, sizeof glob) == 0);
      CHECK(memcmp(&braces, saved_braces, sizeof braces) == 0);
      shell_source_limits_restore(saved);
      for (size_t j = stop; j < length; ++j) {
        if (mode == 2)
          CHECK(shell_source_brace_scan_step(&braces, source[j], true) ==
                (j + 1 == length));
        else if (mode == 1)
          CHECK(shell_source_glob_ansi_byte(source[j], &glob));
        else
          CHECK(shell_source_glob_scan_step(&glob, source[j], false) ==
                (j + 1 == length));
      }
      CHECK(!shell_source_work_exhausted());
      shell_source_work_end();
    }
  }
}

/* The word-fragment iterator must distinguish arithmetic, an ambiguous
 * subshell alternative, and ordinary command substitutions without walking
 * an arithmetic body a second time. */
static void source_fragment_kind_boundaries(void) {
  static const struct {
    const char *source;
    shell_word_fragment_kind_t kind;
    size_t start, after;
  } cases[] = {{"$((1 + 2))", SHELL_WORD_FRAGMENT_ARITHMETIC, 0, 10},
               {"$((echo x); echo y)", SHELL_WORD_FRAGMENT_COMMAND, 0, 19},
               {"$(echo x)", SHELL_WORD_FRAGMENT_COMMAND, 0, 9},
               {"$\\\n((1))", SHELL_WORD_FRAGMENT_ARITHMETIC, 0, 8},
               {"\"$((1))\"", SHELL_WORD_FRAGMENT_ARITHMETIC, 1, 7},
               {"${x:-$((1))}", SHELL_WORD_FRAGMENT_PARAMETER, 0, 12}};
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    SHELL_SOURCE_INLINE_STORAGE(storage);
    SHELL_SOURCE_OPERATION_BEGIN(storage, source, length);
    shell_word_fragment_scan_t scan = {0};
    shell_word_fragment_view_t view;
    CHECK(shell_source_next_word_fragment(source, length, &scan, &view));
    CHECK(view.kind == cases[i].kind && view.start == cases[i].start &&
          view.after == cases[i].after);
    CHECK(!shell_source_next_word_fragment(source, length, &scan, &view));
    CHECK(!shell_source_work_exhausted());
    shell_source_operation_end();
  }
}

/* A fragment can contain several charged transitions. Refusal must not
 * publish a completed step, advance past unexamined bytes, or commit a
 * partially decoded bracket member. Retry against the same immutable span. */
static void source_fragment_refusal_and_retry(void) {
  static const char *const expansions[] = {
      "$\\\n(x)",       "$\\\n{v}", "$\\\n[1]",
      "$\\\n(\\\n(1))", "$\\\nx",   "$\\\n\\\n",
  };
  for (size_t i = 0; i < sizeof expansions / sizeof *expansions; ++i) {
    const char *source = expansions[i];
    size_t length = strlen(source);
    bool refused = false, completed = false;
    for (size_t budget = 0; budget < 64; ++budget) {
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, source, length);
      shell_source_work_limit(budget);
      bool recognized = false;
      size_t after = SIZE_MAX;
      bool ok = shell_source_skip_double_quote_expansion(source, length, 0,
                                                         &recognized, &after);
      if (shell_source_work_exhausted()) {
        CHECK(!ok);
        refused = true;
      } else {
        CHECK(ok && recognized == (i < 4));
        CHECK(after == (i < 4 ? length : SIZE_MAX));
        completed = true;
      }
      shell_source_operation_end();
    }
    CHECK(refused && completed);
  }

  static const char *const members[] = {
      "['a']",    "[\"a\"]",     "[\\a]",  "[\\\na]",   "[$x]",
      "[$'ab']",  "[<( )]",      "[${x}]", "[\"\\a\"]", "[\"\\$\"]",
      "[$\\\nx]", "[$'\\x61b']", "[<(x)]", "[\"$x\"]",
  };
  for (size_t i = 0; i < sizeof members / sizeof *members; ++i) {
    const char *source = members[i];
    size_t length = strlen(source);
    bool refused = false, completed = false;
    for (size_t budget = 0; budget < 64; ++budget) {
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, source, length);
      shell_source_glob_scan_t brackets = {0};
      CHECK(!shell_source_glob_scan_step(&brackets, '[', false));
      size_t cursor = 1;
      char quote = 0;
      if (source[cursor] == '\'' || source[cursor] == '"')
        CHECK(shell_source_glob_fragment_step(source, length, &cursor, &quote,
                                              &brackets));
      size_t old_cursor = cursor;
      char old_quote = quote;
      shell_source_glob_scan_t old = brackets;
      shell_source_limits_t saved = shell_source_limits_save();
      shell_source_work_limit(budget);
      bool ok = shell_source_glob_fragment_step(source, length, &cursor, &quote,
                                                &brackets);
      if (shell_source_work_exhausted()) {
        CHECK(!ok && cursor == old_cursor && quote == old_quote);
        CHECK(brackets.states == old.states &&
              brackets.anchored_states == old.anchored_states &&
              brackets.anchored_complete == old.anchored_complete);
        refused = true;
        shell_source_limits_restore(saved);
        CHECK(shell_source_glob_fragment_step(source, length, &cursor, &quote,
                                              &brackets));
        CHECK(!shell_source_work_exhausted());
      } else {
        CHECK(ok);
        completed = true;
      }
      CHECK(cursor > old_cursor && cursor <= length);
      shell_source_operation_end();
    }
    CHECK(refused && completed);
  }

  const char unfinished[] = "[$'ab";
  shell_source_work_begin(sizeof unfinished - 1);
  shell_source_glob_scan_t brackets = {0};
  CHECK(!shell_source_glob_scan_step(&brackets, '[', false));
  unsigned states = brackets.states;
  size_t cursor = 1;
  char quote = 0;
  CHECK(!shell_source_glob_fragment_step(unfinished, sizeof unfinished - 1,
                                         &cursor, &quote, &brackets));
  CHECK(cursor == 1 && quote == 0 && brackets.states == states);
  shell_source_work_end();

  const char continuation[] = "\\\n\\\n$x";
  for (size_t budget = 1; budget < 5; ++budget) {
    shell_source_work_begin(sizeof continuation - 1);
    shell_source_limits_t saved = shell_source_limits_save();
    shell_source_work_limit(budget);
    shell_word_fragment_scan_t scan = {0};
    shell_word_fragment_view_t view = {.start = SIZE_MAX};
    CHECK(!shell_source_next_word_fragment(
        continuation, sizeof continuation - 1, &scan, &view));
    CHECK(shell_source_work_exhausted() && scan.position == 0 &&
          view.start == SIZE_MAX);
    shell_source_limits_restore(saved);
    CHECK(shell_source_next_word_fragment(continuation, sizeof continuation - 1,
                                          &scan, &view));
    CHECK(view.kind == SHELL_WORD_FRAGMENT_PARAMETER && view.start == 4 &&
          view.after == sizeof continuation - 1);
    shell_source_work_end();
  }
}

/* Refusing the continuation-aware process opener must not consume its
 * first byte. Restoring an allowance must expose the same complete child. */
static void source_process_fragment_retry(void) {
  static const char *const cases[] = {
      "<\\\n(x)", ">\\\n(x)", "<\\\n\\\n(x)", ">\\\n\\\n(x)", "<(x)", ">(x)",
  };
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    const char *source = cases[i];
    size_t length = strlen(source);
    bool refused = false, completed = false;
    for (size_t budget = 0; budget < 64; ++budget) {
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, source, length);
      shell_source_limits_t saved = shell_source_limits_save();
      shell_source_work_limit(budget);
      shell_word_fragment_scan_t scan = {0};
      shell_word_fragment_view_t view = {.start = SIZE_MAX};
      bool ok = shell_source_next_word_fragment(source, length, &scan, &view);
      if (shell_source_work_exhausted()) {
        CHECK(!ok && scan.position == 0 && view.start == SIZE_MAX);
        refused = true;
        shell_source_limits_restore(saved);
        CHECK(shell_source_next_word_fragment(source, length, &scan, &view));
      } else {
        CHECK(ok);
        completed = true;
      }
      CHECK(!shell_source_work_exhausted() && scan.position == length);
      CHECK(view.kind == SHELL_WORD_FRAGMENT_PROCESS && view.start == 0 &&
            view.after == length);
      shell_source_operation_end();
    }
    CHECK(refused && completed);
  }
}

/* Filtered arithmetic/substring events must not overwrite the last
 * executable event (or caller sentinels when there was no such event). */
static void source_executable_event_publication(void) {
  static const struct {
    const char *word;
    size_t child_start, child_after;
  } cases[] = {
      {"$((1))", 0, 0},
      {"${x:1:2}", 0, 0},
      {"$(a)$((1))", 0, 4},
      {"$((1))$(a)", 6, 10},
      {"${x:1:2}$(a)$((2))", 8, 12},
      {"$((1))${x:1:2}", 0, 0},
  };
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    const char *word = cases[i].word;
    size_t length = strlen(word);
    bool finished = false;
    for (size_t budget = 0; budget < 256; ++budget) {
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, word, length);
      shell_source_work_limit(budget);
      shell_source_substitution_scan_t scan = {0};
      size_t start = SIZE_MAX, after = SIZE_MAX;
      shell_source_substitution_kind_t kind = SHELL_SOURCE_SUBST_BACKTICK;
      unsigned events = 0;
      for (;;) {
        size_t old_start = start, old_after = after;
        shell_source_substitution_kind_t old_kind = kind;
        shell_source_scan_status_t status =
            shell_source_next_executable_substitution(word, length, &scan,
                                                      &start, &after, &kind);
        if (status != SHELL_SOURCE_SCAN_FOUND) {
          CHECK(start == old_start && after == old_after && kind == old_kind);
          if (shell_source_resource_error() == SHELL_OK) {
            CHECK(status == SHELL_SOURCE_SCAN_DONE);
            CHECK(events == (cases[i].child_after != 0));
            finished = true;
          }
          break;
        }
        CHECK(events == 0 && cases[i].child_after != 0);
        ++events;
        CHECK(start == cases[i].child_start && after == cases[i].child_after &&
              kind == SHELL_SOURCE_SUBST_COMMAND);
      }
      shell_source_operation_end();
    }
    CHECK(finished);
  }
}

/* Failure to qualify an empty process fragment is not positive evidence of
 * a nested executable command. Retain both empty and nonempty controls. */
static void source_executable_process_classification(void) {
  static const struct {
    const char *word;
    bool executable;
  } cases[] = {
      {"<()", false},      {">(  )", false},   {"<( #comment\n)", false},
      {">( \\\n)", false}, {"<(x)", true},     {">( x )", true},
      {"<()$(x)", true},   {"<()>( )", false},
  };
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    const char *word = cases[i].word;
    size_t length = strlen(word);
    bool completed = false;
    for (size_t budget = 0; budget < 128; ++budget) {
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, word, length);
      shell_source_work_limit(budget);
      bool executable =
          shell_source_word_has_executable_substitution(word, length);
      if (shell_source_resource_error() != SHELL_OK)
        CHECK(!executable);
      else {
        CHECK(executable == cases[i].executable);
        completed = true;
      }
      shell_source_operation_end();
    }
    CHECK(completed);
  }
}

/* An interrupted heredoc sequence differs from an actually received,
 * unterminated body. Only the latter is a successful diagnostic frame. */
static void source_heredoc_sequence_refusal(void) {
  static const struct {
    const char *source;
    bool complete;
  } cases[] = {
      {"<<E\nx\nE\n", true},         {"<<E\nx\n", false},
      {"<<'E'\nx\nE\n", true},       {"<<A <<B\nx\nA\ny\nB\n", true},
      {"<<A <<B\nx\nA\ny\n", false},
  };
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    bool finished = false;
    for (size_t budget = 0; budget < 128; ++budget) {
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, source, length);
      shell_source_work_limit(budget);
      size_t after = SIZE_MAX;
      bool complete = false;
      bool framed = shell_source_skip_heredoc_sequence(source, length, 0,
                                                       &after, &complete);
      if (shell_source_resource_error() != SHELL_OK)
        CHECK(!framed && !complete);
      else {
        CHECK(framed && complete == cases[i].complete && after == length);
        finished = true;
      }
      shell_source_operation_end();
    }
    CHECK(finished);
  }
}

/* Exercise complete, unfinished and absent pattern outcomes at sufficient
 * budgets, and check publication on each interrupted boundary. */
static void source_extglob_frame_contract(void) {
  static const struct {
    const char *word;
    size_t position, end;
    shell_source_extglob_frame_t expected;
  } cases[] = {
      {"x", 0, 0, SHELL_EXTGLOB_ABSENT},
      {"@", 0, 0, SHELL_EXTGLOB_ABSENT},
      {"@(a|b)", 0, 6, SHELL_EXTGLOB_COMPLETE},
      {"x*(a|b)", 1, 7, SHELL_EXTGLOB_COMPLETE},
      {"@\\\n(a|b)", 0, 8, SHELL_EXTGLOB_COMPLETE},
      {"@(a|+(b)", 0, 0, SHELL_EXTGLOB_UNFINISHED},
      {"$@(", 1, 0, SHELL_EXTGLOB_ABSENT},
      {"$$@(", 2, 0, SHELL_EXTGLOB_UNFINISHED},
      {"\\$@(", 2, 0, SHELL_EXTGLOB_UNFINISHED},
      {"$+(", 1, 0, SHELL_EXTGLOB_UNFINISHED},
      {"$@(a)", 1, 5, SHELL_EXTGLOB_COMPLETE},
  };
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    const char *word = cases[i].word;
    size_t length = strlen(word);
    bool completed = false;
    for (size_t budget = 0; budget < 128; ++budget) {
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, word, length);
      shell_source_work_limit(budget);
      size_t after = SIZE_MAX;
      shell_source_extglob_frame_t frame =
          shell_source_frame_extglob(word, length, cases[i].position, &after);
      if (shell_source_resource_error() != SHELL_OK)
        CHECK(frame == SHELL_EXTGLOB_ABSENT && after == SIZE_MAX);
      else {
        CHECK(frame == cases[i].expected);
        CHECK(after ==
              (frame == SHELL_EXTGLOB_COMPLETE ? cases[i].end : SIZE_MAX));
        completed = true;
      }
      shell_source_operation_end();
    }
    CHECK(completed);
  }
}

/* The replacement separator is outside the pattern's literal/nested
 * fragments. This tests framing only, not admission of encoded pattern
 * syntax as a supported parameter operation. */
static void source_replacement_quote_ownership(void) {
  static const struct {
    const char *source;
    size_t expected;
  } cases[] = {
      {"$'a\\'/b'/*", 9}, {"$'a\\'/b'", 8}, {"$\\\n'a\\'/b'/*", 11},
      {"$'a\\'/b", 7},    {"$'a/b'/*", 7},  {"'a/b'/*", 6},
      {"\"a/b\"/*", 6},   {"a\\/b/*", 5},   {"$(a/b)/*", 7},
      {"<(a/b)/*", 7},
  };
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    bool refused = false, completed = false;
    for (size_t budget = 0; budget < 64; ++budget) {
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, source, length);
      shell_source_work_limit(budget);
      size_t after = shell_source_replacement_start(source, length);
      if (shell_source_work_exhausted()) {
        CHECK(after == length);
        refused = true;
      } else {
        CHECK(after == cases[i].expected);
        completed = true;
      }
      shell_source_operation_end();
    }
    CHECK(refused && completed);
  }
}

/* Exhaustion is not a lexical observation. Sweep the entire range of
 * allowances around each helper's actual successful scan, checking that a
 * refusal neither publishes a positive fact nor advances an output cursor. */
static void source_lexical_fact_refusal_cutoffs(void) {
  enum {
    PENDING_KEYWORD,
    GLOB,
    ARRAY_ASSIGNMENT,
    IDENTIFIER,
    PARAMETER_OPERATOR,
    ARRAY_ELEMENT,
    FILE_SUBSTITUTION,
    REDIRECT_EXTENT,
    COMPOUND_TAIL,
    REDIRECT_LIST
  };
  static const struct {
    const char *source;
    int mode, expected;
    size_t a, b;
  } cases[] = {
      {"th\\\n\\\nX", PENDING_KEYWORD, 0, SIZE_MAX, SIZE_MAX},
      {"th\\\n\\\n", PENDING_KEYWORD, 1, SIZE_MAX, SIZE_MAX},
      {"[abc]", GLOB, 1, 5, SIZE_MAX},
      {"[[:x]a", GLOB, 1, 5, SIZE_MAX},
      {"a[1]=\\\n\\\n(x)", ARRAY_ASSIGNMENT, ARRAY_WORD_COMPOUND, 9, SIZE_MAX},
      {"a[1]=\\\n\\\nx", ARRAY_ASSIGNMENT, ARRAY_WORD_INDEXED, 5, SIZE_MAX},
      {"foo\\\n\\\nbar", IDENTIFIER, 1, 10, SIZE_MAX},
      {":\\\n\\\n-x", PARAMETER_OPERATOR, 1, 6, SIZE_MAX},
      {"#\\\n\\\n#x", PARAMETER_OPERATOR, 1, 6, SIZE_MAX},
      {"[abc]=x", ARRAY_ELEMENT, 1, 7, 7},
      {"abc", ARRAY_ELEMENT, 1, 3, 3},
      {"[abc", ARRAY_ELEMENT, 1, 4, 4},
      {"<x;", FILE_SUBSTITUTION, 1, 1, 2},
      {"<x ;", FILE_SUBSTITUTION, 1, 1, 2},
      {"<x ;notempty", FILE_SUBSTITUTION, 0, SIZE_MAX, SIZE_MAX},
      {">\\\n\\\nfile", REDIRECT_EXTENT, 1, 9, SIZE_MAX},
      {">foo", REDIRECT_EXTENT, 1, 4, SIZE_MAX},
      {">\"", REDIRECT_EXTENT, 1, 2, SIZE_MAX},
      {" >foo | bar", COMPOUND_TAIL, 1, 5, 8},
      {" | \\\n\\\nbar", COMPOUND_TAIL, 1, 0, 7},
      {">x \\\n\\\n", REDIRECT_LIST, 1, SIZE_MAX, SIZE_MAX},
      {">x \\\n\\\nnotredirect", REDIRECT_LIST, 0, SIZE_MAX, SIZE_MAX},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    bool refused = false, finished = false;
    for (size_t budget = 0; budget < 64; ++budget) {
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, source, length);
      shell_source_work_limit(budget);
      size_t a = SIZE_MAX, b = SIZE_MAX;
      int result = 0;
      bool escape = false;
      shell_source_array_elements_t elements = {0};
      shell_source_array_element_t element = {
          .start = SIZE_MAX, .value = SIZE_MAX, .end = SIZE_MAX};
      shell_source_compound_tail_t tail = {0};
      switch (cases[i].mode) {
      case PENDING_KEYWORD:
        result = shell_source_pending_list_keyword(
            source, length, 0, SHELL_RANGE_ROLE_CONDITION, false, &escape);
        CHECK(!escape);
        break;
      case GLOB: {
        shell_source_glob_probe_t probe =
            shell_source_probe_glob_bracket(source, length, 0);
        result = probe.complete;
        a = probe.after;
        break;
      }
      case ARRAY_ASSIGNMENT:
        result =
            shell_tokenizer_array_assignment_probe(source, length, 0, true, &a);
        break;
      case IDENTIFIER:
        a = shell_source_prefix_identifier_end(source, length, 0);
        result = a != 0;
        break;
      case PARAMETER_OPERATOR:
        result = shell_source_parameter_word_operator(source, length, 0, &a);
        break;
      case ARRAY_ELEMENT:
        result = shell_source_next_array_element(source, length, &elements,
                                                 &element);
        a = element.end;
        b = elements.position;
        break;
      case FILE_SUBSTITUTION:
        result = shell_source_file_substitution(source, length, &a, &b);
        break;
      case REDIRECT_EXTENT:
        a = shell_source_skip_redirect(source, 0, length);
        result = a != 0;
        break;
      case COMPOUND_TAIL:
        tail = shell_source_parse_compound_tail(source, length, 0);
        result = tail.has_pipeline;
        a = tail.redirect_end;
        b = tail.next_stage;
        break;
      case REDIRECT_LIST:
        result = shell_source_redirect_list_before_group(source, 0, length);
        break;
      }
      if (shell_source_work_exhausted()) {
        CHECK(!result);
        switch (cases[i].mode) {
        case GLOB:
          CHECK(a == length);
          break;
        case IDENTIFIER:
        case REDIRECT_EXTENT:
          CHECK(a == 0);
          break;
        case ARRAY_ELEMENT:
          CHECK(!elements.position && element.start == SIZE_MAX &&
                element.value == SIZE_MAX && element.end == SIZE_MAX);
          break;
        case COMPOUND_TAIL:
          CHECK(!a && !b && tail.pipe_mode == SHELL_PIPE_MODE_NONE);
          break;
        default:
          CHECK(a == SIZE_MAX && b == SIZE_MAX);
          break;
        }
        refused = true;
      } else {
        CHECK(shell_source_resource_error() == SHELL_OK);
        CHECK(result == cases[i].expected && a == cases[i].a &&
              b == cases[i].b);
        if (cases[i].mode == ARRAY_ELEMENT)
          CHECK(element.word == (strcmp(source, "[abc") != 0));
        if (cases[i].mode == COMPOUND_TAIL)
          CHECK(tail.pipe_mode == SHELL_PIPE_MODE_STDOUT);
        finished = true;
      }
      shell_source_operation_end();
    }
    CHECK(refused && finished);
  }
}

/* A failed final boundary probe must not turn a tentative lexical fact into
 * a successful one, or publish a speculative next-alternative offset. */
static void source_late_boundary_refusals(void) {
  enum { NEGATOR, DELIMITER, SELECTOR, COPROC, CASE_NEXT, PARAMETER_NAME };
  static const struct {
    const char *source;
    int mode, result;
    size_t offset;
  } cases[] = {
      {"!\\\n\\\nx", NEGATOR, 0, 0},
      {"!\\\n\\\n", NEGATOR, 1, 1},
      {"!<\\\n\\\n(x)", NEGATOR, 0, 0},
      {"12>f", DELIMITER, SHELL_HEREDOC_WORD_MISSING, 0},
      {"{fd}>f", DELIMITER, SHELL_HEREDOC_WORD_MISSING, 0},
      {"{a[0]}>f", DELIMITER, SHELL_HEREDOC_WORD_MISSING, 0},
      {"word>f", DELIMITER, SHELL_HEREDOC_WORD_COMPLETE, 4},
      {"12<\\\n\\\nx", DELIMITER, SHELL_HEREDOC_WORD_MISSING, 0},
      {"x<\\\n\\\nx", SELECTOR, SHELL_SOURCE_CASE_COMPLETE, 1},
      {"x<\\\n\\\n", SELECTOR, SHELL_SOURCE_CASE_INCOMPLETE, 6},
      {"name a[0]\\\n\\\n", COPROC, 1, 5},
      {"name a[0]\\\n\\\n+=x", COPROC, 1, 5},
      {"x | \\\n\\\nx", CASE_NEXT, SHELL_SOURCE_CASE_ARM_UNFRAMED, 8},
      {"$abc", PARAMETER_NAME, 1, 3},
      {"${abc}", PARAMETER_NAME, 1, 3},
      {"${123}", PARAMETER_NAME, 1, 3},
      {"$1", PARAMETER_NAME, 1, 1},
      {"${_x1}", PARAMETER_NAME, 1, 3},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    bool refused = false, finished = false;
    for (size_t budget = 0; budget < 64; ++budget) {
      SHELL_SOURCE_INLINE_STORAGE(storage);
      SHELL_SOURCE_OPERATION_BEGIN(storage, source, length);
      shell_source_work_limit(budget);
      size_t offset = SIZE_MAX;
      int result = 0;
      const char *name = NULL;
      shell_source_pending_heredoc_t pending = {0};
      shell_source_case_header_t header = {0};
      shell_source_case_arm_t arm = {0};
      switch (cases[i].mode) {
      case NEGATOR:
        result =
            shell_source_match_pipeline_negator(source, length, 0, &offset);
        break;
      case DELIMITER:
        offset = 0;
        result = shell_source_probe_heredoc_delimiter(source, length, &offset,
                                                      &pending);
        break;
      case SELECTOR:
        result = shell_source_case_selector_end(source, length, 0, 1, &header);
        offset = header.selector_end;
        break;
      case COPROC:
        offset = shell_source_coproc_body_after_name(source, length, 0, 4);
        result = offset != 0;
        break;
      case CASE_NEXT:
        result =
            shell_source_case_pattern_end(source, length, 0, 1, &arm, &offset);
        break;
      case PARAMETER_NAME:
        result =
            shell_source_word_parameter_name(source, length, &name, &offset);
        break;
      }
      if (shell_source_work_exhausted()) {
        switch (cases[i].mode) {
        case NEGATOR:
        case COPROC:
          CHECK(!result && offset == 0);
          break;
        case DELIMITER:
          CHECK(result == SHELL_HEREDOC_WORD_INCOMPLETE && offset == 0);
          break;
        case SELECTOR:
          CHECK(result == SHELL_SOURCE_CASE_INCOMPLETE &&
                !header.selector_complete);
          break;
        case CASE_NEXT:
          CHECK(result == SHELL_SOURCE_CASE_ARM_INCOMPLETE &&
                offset == SIZE_MAX);
          break;
        case PARAMETER_NAME:
          CHECK(!result && !name && offset == SIZE_MAX);
          break;
        }
        refused = true;
      } else {
        CHECK(shell_source_resource_error() == SHELL_OK);
        CHECK(result == cases[i].result && offset == cases[i].offset);
        if (cases[i].mode == PARAMETER_NAME)
          CHECK(name == source + (source[1] == '{' ? 2 : 1));
        finished = true;
      }
      shell_source_operation_end();
    }
    CHECK(refused && finished);
  }
  static const char *const invalid[] = {
      "$",         "${}",        "${abc",   "$12",       "$?",
      "$$",        "${!abc}",    "${#abc}", "${abc:-x}", "$a\\\nb",
      "${a\\\nb}", "${abc}tail", "$a.b",    "${1x}",     "${abc[0]}",
      "${@}",      "${abc}}",    "$abc}",   "$abc\\\n"};
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    const char *name = NULL;
    size_t length = SIZE_MAX;
    CHECK(!shell_source_word_parameter_name(invalid[i], strlen(invalid[i]),
                                            &name, &length));
    CHECK(!name && length == SIZE_MAX);
  }
}

/* The conservative sizing pass still counts every raw bracket, but once a
 * reservation category is known it need not repeatedly frame its opener. */
static void source_sizing_probe_reuse(void) {
  static const char piece[] = "'[\\\n[<\\\n<$\\\n(x)' ";
  char source[5 + 32 * (sizeof(piece) - 1)];
  memcpy(source, "echo ", 5);
  for (size_t i = 0; i < 32; ++i)
    memcpy(source + 5 + i * (sizeof(piece) - 1), piece, sizeof(piece) - 1);
  size_t overhead = 0;
  for (size_t count = 1; count <= 32; count *= 32) {
    size_t length = 5 + count * (sizeof(piece) - 1);
    shellsplit_test_source_scan_reset();
    SHELL_SOURCE_INLINE_STORAGE(storage);
    CHECK(SHELL_SOURCE_OPERATION_BEGIN_OWNED(storage, source, length) ==
          SHELL_OK);
    size_t work = shellsplit_test_source_scan_work();
    shell_source_operation_end();
    CHECK(work >= length);
    if (count == 1)
      overhead = work - length;
    else
      CHECK(work - length == overhead);
  }
}

static size_t case_matching_work(size_t length, size_t alternatives) {
  char source[8192];
  char *cursor = source;
  memcpy(cursor, "case ", 5);
  cursor += 5;
  memset(cursor, 'x', length);
  cursor += length;
  memcpy(cursor, " in ", 4);
  cursor += 4;
  for (size_t i = 0; i < alternatives; ++i) {
    memcpy(cursor, "x*z|", 4);
    cursor += 4;
  }
  strcpy(cursor, "x*z) : ;; esac");
  shellsplit_test_source_scan_reset();
  source_parse(source);
  CHECK(source_graph.nodes[0].group.kind == SHELL_GROUP_CASE);
  return shellsplit_test_source_scan_work();
}

static size_t mixed_case_join_work(unsigned depth) {
  char source[4096];
  char *cursor = source;
  for (unsigned key = 0; key < 16; key++)
    cursor += sprintf(cursor, "stable%u=1 ", key);
  *cursor++ = ';';
  for (unsigned group = 0; group < depth; group++) {
    const char *opening =
        group % 2 ? "if [[ \"$cond\" == x ]]; then " : "case \"$mode\" in x) ";
    size_t size = strlen(opening);
    memcpy(cursor, opening, size);
    cursor += size;
  }
  memcpy(cursor, "value=chosen", 12);
  cursor += 12;
  while (depth) {
    const char *closing = --depth % 2 ? "; else :; fi" : " ;; *) : ;; esac";
    size_t size = strlen(closing);
    memcpy(cursor, closing, size);
    cursor += size;
  }
  strcpy(cursor, "; printf '%s\\n' \"$value\"");
  shellsplit_test_source_scan_reset();
  source_parse(source);
  CHECK(!(source_graph.status & SHELL_DEP_STATUS_TRUNCATED));
  return shellsplit_test_source_scan_work();
}
#endif

static void content(const shell_dep_doc_t *doc, const char *expected) {
  size_t size, written;
  char bytes[256];
  CHECK(shell_dep_doc_content_length(doc, &size));
  CHECK(size == strlen(expected));
  CHECK(shell_dep_doc_write_content(doc, bytes, sizeof(bytes), &written));
  CHECK(written == size && !memcmp(bytes, expected, size));
}

static void heredocs(void) {
  static const struct {
    const char *source, *payload;
  } cases[] = {
      {"cat > target.txt <<'EOF'\nalpha\nEOF\n", "alpha\n"},
      {"cat <<-'EOF'\n\talpha\n\tEOF\n", "alpha\n"},
      {"cat <<'EOF'\nEOF\n", ""},
      {"cat <<'EOF\r'\ncat /workspace/body.txt\nEOF\r\ncat "
       "/workspace/after.txt",
       "cat /workspace/body.txt\n"},
      {"cat <<'日本 語'\ncat /workspace/body.txt\n日本 語\ncat "
       "/workspace/after.txt",
       "cat /workspace/body.txt\n"},
      {"cat <<EOF\nalpha\nE\\\nOF\ncat after", "alpha\n"},
      {"cat <<'EOF'\nalpha\nE\\\nOF\nEOF\ncat after", "alpha\nE\\\nOF\n"},
      {"cat <<EO\\\nF\n$(printf expanded)\nEOF\n", "$(printf expanded)\n"},
      {"cat <<'EOF'\nalpha\r\nEOF\n", "alpha\r\n"},
      {"cat <<E'O'\\F\nalpha\nEOF", "alpha\n"},
      {"cat <<$'E\\x4fF'\nalpha\nEOF\n", "alpha\n"},
      {"cat <<$'END\\0ignored'\npayload\nEND\n", "payload\n"},
      {"cat <<$'\\0ignored'\npayload\n\n", "payload\n"},
      {"cat <<$'E\\0ignored'X$'Y\\0ignored'W\npayload\nEXYW\n", "payload\n"},
      {"cat <<$'END\\0\\u65e5'\npayload\nEND\n", "payload\n"},
      {"cat <<''\nalpha\n\n", "alpha\n"},
      {"cat <<EOF\n日本 語\nEOF\n", "日本 語\n"},
      {"cat <<EOF\n日本 $((1 + 2)) 語\nEOF\n", "日本 $((1 + 2)) 語\n"},
      {"cat <<EOF\n日本 ${value:1} 語\nEOF\n", "日本 ${value:1} 語\n"},
      {"cat <<EOF\n日本 $((1)) 語 $((2)) 文\nEOF\n",
       "日本 $((1)) 語 $((2)) 文\n"},
      {"cat <<EOF\n日本 ${value:-語} ${value#文} $((2))\nEOF\n",
       "日本 ${value:-語} ${value#文} $((2))\n"},
      {"echo \"$(cat <<'日本 語'\nbody\n日本 語\n)\"", "body\n"},
  };
  for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
    const char *source = cases[c].source;
    source_parse(source);
    unsigned docs = 0;
    for (uint32_t n = 0; n < source_graph.node_count; n++)
      if (source_graph.nodes[n].type == SHELL_NODE_DOC &&
          source_graph.nodes[n].doc.kind == SHELL_DOC_HEREDOC) {
        content(&source_graph.nodes[n].doc, cases[c].payload);
        docs++;
      }
    CHECK(docs == 1);
    int status = shell_parse_draft(source, strlen(source), NULL, &source_draft);
    if (status)
      fprintf(stderr, "draft status %d need %d: %s\n", status,
              source_draft.need, source);
    CHECK(status == SHELL_SOURCE_COMPLETE);
    CHECK(source_draft.prefix_length == strlen(source));
    CHECK(source_draft.heredoc_count == 1 && source_draft.heredocs[0].complete);
    content(&source_draft.heredocs[0].content, cases[c].payload);
    CHECK(source_draft.headers[source_draft.heredocs[0].header].word_count ==
          1);
    CHECK(source_draft.redirects[source_draft.heredocs[0].redirect].heredoc ==
          0);
    CHECK(shell_dep_graph_parse_with_fast(
              source, source_draft.prefix_length, "/workspace", &limits,
              &source_draft.prefix, &source_graph) == SHELL_DEP_OK);
  }
}

/* With extglob, Bash reads `$` and then `!(...)`: `$!(foo)` is the special
 * parameter followed by the literal text `(foo)`, and likewise for `$?`, `$@`
 * and `$*`, whose punctuation is also an extglob operator. The lexer splits
 * such a word at the `(`, so it cannot model it; that is not a grammar error.
 * Anything else with a parenthesis after a parameter stays invalid. */
static void check_case_special_parameter_word(const char *source,
                                              const char *word) {
  size_t length = strlen(source), word_length = strlen(word);
  const char *start = strstr(source, word);
  const char *tail = strstr(source, "\necho tail");
  CHECK(start && tail);
  CHECK(shell_tokenizer_syntax_status(source, length, true) == SHELL_OK);
  shell_tokenizer_state_t state;
  shell_token_t token;
  CHECK(shell_tokenizer_init(&state, source, length, NULL));
  bool found = false, tail_found = false;
  while (shell_tokenizer_next(&state, &token)) {
    CHECK(state.pending_heredoc_count == 0 && !state.heredoc_error);
    if (token.start >= start && token.start < start + word_length) {
      CHECK(!found && token.start == start && token.length == word_length);
      CHECK(token.type == SHELL_TOKEN_COMMAND ||
            token.type == SHELL_TOKEN_GLOB);
      CHECK(token.group_kinds & SHELL_GROUP_CASE);
      found = true;
    }
    if (token.start == tail + 1) {
      CHECK(token.type == SHELL_TOKEN_COMMAND && token.length == 4 &&
            token.group_depth == 0);
      tail_found = true;
    }
  }
  CHECK(found && tail_found && !state.heredoc_error &&
        state.pending_heredoc_count == 0);
  shell_command_t *commands = NULL;
  size_t count = 0;
  CHECK(shell_tokenize_commands(source, length, &commands, &count) ==
        SHELL_TOKENIZE_OK);
  bool retained_tail = count && commands[count - 1].token_count == 2 &&
                       commands[count - 1].tokens[0].start == tail + 1;
  shell_commands_free(commands, count);
  CHECK(retained_tail);
}

static void case_special_parameter_words(void) {
  static const struct {
    const char *source, *word;
  } cases[] = {
      {"case $@(a|b) in x) :;; esac\necho tail", "$@(a|b)"},
      {"case $@(a&b) in x) :;; esac\necho tail", "$@(a&b)"},
      {"case $@(a; b) in x) :;; esac\necho tail", "$@(a; b)"},
      {"case $@(a<<b) in x) :;; esac\necho tail", "$@(a<<b)"},
      {"case $@(a<<<b) in x) :;; esac\necho tail", "$@(a<<<b)"},
      {"case $@(a&>b) in x) :;; esac\necho tail", "$@(a&>b)"},
      {"case $*(a|b) in x) :;; esac\necho tail", "$*(a|b)"},
      {"case $?(a|b) in x) :;; esac\necho tail", "$?(a|b)"},
      {"case $!(a|b) in x) :;; esac\necho tail", "$!(a|b)"},
      {"case p$@(a|b)s in x) :;; esac\necho tail", "p$@(a|b)s"},
      {"case $\\\n@(a|b) in x) :;; esac\necho tail", "$\\\n@(a|b)"},
      {"case $@\\\n(a|b) in x) :;; esac\necho tail", "$@\\\n(a|b)"},
      {"case x in $@(a|b)) :;; esac\necho tail", "$@(a|b)"},
      {"case x in $@(a<<b)) :;; esac\necho tail", "$@(a<<b)"},
      {"case x in $?(a&b)) :;; esac\necho tail", "$?(a&b)"},
      {"case x in ($!(a; b)) :;; esac\necho tail", "$!(a; b)"},
      {"case x in $*(a<<<b)) :;; esac\necho tail", "$*(a<<<b)"},
      {"case x in $@(a&>>b)|y) :;; esac\necho tail", "$@(a&>>b)"},
      {"case $@(a$(echo x|cat)) in x) :;; esac\necho tail",
       "$@(a$(echo x|cat))"},
      {"case $@(a\"q\"\\ b) in x) :;; esac\necho tail", "$@(a\"q\"\\ b)"},
      {"case \"$x\"$@(a<<b) in x) :;; esac\necho tail", "$@(a<<b)"},
      {"case x in x) case y in $@(a<<b)) :;; esac;; esac\necho tail",
       "$@(a<<b)"},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i)
    check_case_special_parameter_word(cases[i].source, cases[i].word);
}

static void source_special_parameter_extglob_tail(void) {
  static const char *const unsupported[] = {
      "echo $!(foo)",      "echo $?(foo)",         "echo $@(foo)",
      "echo $*(foo)",      "echo a$!(foo)b",       "echo $!(foo|bar)",
      "echo $!(foo)/x",    "echo $@(a)$*(b)",      "cat > $!(foo)",
      "cat < $?(foo)",     "echo > $@(foo)",       "echo >$*(foo)",
      "echo $!()",         "echo $!( foo )",       "x=$!(foo)",
      "echo $?(foo) x",    "echo $!(a(b)c)",       "echo $!( ( x ) )",
      "echo $!(foo)\"x\"", "true && echo $!(foo)", "( echo $!(foo) )",
      "{ echo $@(x); }",
  };
  for (size_t c = 0; c < sizeof(unsupported) / sizeof(unsupported[0]); c++) {
    int status = shell_parse_draft(unsupported[c], strlen(unsupported[c]), NULL,
                                   &source_draft);
    if (status != SHELL_SOURCE_UNSUPPORTED)
      fprintf(stderr, "expected UNSUPPORTED (%d): %s\n", status,
              unsupported[c]);
    CHECK(status == SHELL_SOURCE_UNSUPPORTED);
    CHECK(shell_dep_graph_parse(unsupported[c], strlen(unsupported[c]),
                                "/workspace", &limits,
                                &source_graph) == SHELL_DEP_EPARSE);
  }
  static const char *const invalid[] = {
      "echo $1(foo)",     "echo $x(foo)",   "echo ${x}(foo)", "echo foo(foo)",
      "echo $-(foo)",     "echo $#(foo)",   "echo $$(foo)",   "echo $0(foo)",
      "echo $!(foo",      "echo $!(",       "echo $@(foo",    "echo $!(foo))",
      "echo \"$!\"(foo)", "echo '$!'(foo)", "echo $! (foo)",  "echo ${!x}(foo)",
  };
  for (size_t c = 0; c < sizeof(invalid) / sizeof(invalid[0]); c++) {
    int status =
        shell_parse_draft(invalid[c], strlen(invalid[c]), NULL, &source_draft);
    if (status != SHELL_SOURCE_INVALID)
      fprintf(stderr, "expected INVALID (%d): %s\n", status, invalid[c]);
    CHECK(status == SHELL_SOURCE_INVALID);
  }
  /* These already lex as a literal `$` or a complete extglob token. */
  static const char *const complete[] = {
      "echo $+(foo)",  "echo !(foo)",   "echo a@(foo)",  "echo \\$!(foo)",
      "echo $$!(foo)", "echo $!!(foo)", "echo $!+(foo)", "echo \"$!(foo)\"",
  };
  for (size_t c = 0; c < sizeof(complete) / sizeof(complete[0]); c++) {
    int status = shell_parse_draft(complete[c], strlen(complete[c]), NULL,
                                   &source_draft);
    if (status != SHELL_SOURCE_COMPLETE)
      fprintf(stderr, "expected COMPLETE (%d): %s\n", status, complete[c]);
    CHECK(status == SHELL_SOURCE_COMPLETE);
  }
}

/* `[[` is the reserved word only when it is a word by itself. A process
 * substitution begun with no separator continues the word, so `[[<(cmd)` is an
 * ordinary command word, while `[[ <(cmd) ]]` is a conditional expression. */
static void source_conditional_opener_needs_a_word_boundary(void) {
  static const struct {
    const char *source;
    bool conditional;
  } complete[] = {
      {"[[<(echo hi)", false},      {"[[>(echo hi)", false},
      {"[[<(echo hi) x ]]", false}, {"[[>(echo hi) x ]]", false},
      {"[[<(echo hi)x", false},     {"[[<(echo hi) ]]", false},
      {"[[<(a)<(b)", false},        {"[[<(true)>f", false},
      {"echo [[<(echo hi)", false}, {"x=1 [[<(echo hi)", false},
      {"[[ <(echo hi) ]]", true},   {"[[ -f <(echo) ]]", true},
      {"[[ x ]]; echo a", true},    {"[[x]]", false},
  };
  for (size_t c = 0; c < sizeof(complete) / sizeof(complete[0]); c++) {
    const char *source = complete[c].source;
    shell_parse_result_t parsed = {0};
    int status = shell_parse_draft(source, strlen(source), NULL, &source_draft);
    if (status != SHELL_SOURCE_COMPLETE)
      fprintf(stderr, "expected COMPLETE (%d): %s\n", status, source);
    CHECK(status == SHELL_SOURCE_COMPLETE);
    CHECK(shell_parse_fast(source, strlen(source), NULL, &parsed) == SHELL_OK);
    bool conditional = false;
    for (uint32_t i = 0; i < parsed.count; i++)
      conditional |= (parsed.cmds[i].features & SHELL_FEAT_CONDITIONALS) != 0;
    if (conditional != complete[c].conditional)
      fprintf(stderr, "wrong role (conditional=%d): %s\n", conditional, source);
    CHECK(conditional == complete[c].conditional);
    CHECK(shell_dep_graph_parse(source, strlen(source), "/workspace", &limits,
                                &source_graph) == SHELL_DEP_OK);
  }
  static const char *const invalid[] = {
      "[[<f",
      "[[ <f ]]",
      "[[ x ]]<(y)",
      "[[ ]] ",
  };
  for (size_t c = 0; c < sizeof(invalid) / sizeof(invalid[0]); c++) {
    int status =
        shell_parse_draft(invalid[c], strlen(invalid[c]), NULL, &source_draft);
    if (status != SHELL_SOURCE_INVALID)
      fprintf(stderr, "expected INVALID (%d): %s\n", status, invalid[c]);
    CHECK(status == SHELL_SOURCE_INVALID);
  }
  /* `[[<` and `[[>` can still become `[[<(echo a) == a ]]`, which Bash
   * accepts. */
  static const char *const incomplete[] = {"[[", "[[ x", "[[<", "[[>"};
  for (size_t c = 0; c < sizeof(incomplete) / sizeof(incomplete[0]); c++)
    CHECK(shell_parse_draft(incomplete[c], strlen(incomplete[c]), NULL,
                            &source_draft) == SHELL_SOURCE_INCOMPLETE);
}

/* Bash reads `NAME[...]` at a command word as one word piece, even without an
 * `=`: `a[;] x` is the command `a[;]` with the argument `x`, not `a[`, `;` and
 * `] x`. Only the subscript right after the identifier counts; raw newlines
 * inside it remain word bytes, while in an argument the operators split as
 * usual. */
static unsigned source_graph_command_nodes(void) {
  unsigned commands = 0;
  for (uint32_t n = 0; n < source_graph.node_count; n++)
    commands += source_graph.nodes[n].type == SHELL_NODE_CMD;
  return commands;
}

static void source_command_word_subscript(void) {
  static const struct {
    const char *source;
    unsigned commands; /* simple commands the shell runs */
  } cases[] = {
      /* One command named by the subscripted word. */
      {"a[;] x", 1},
      {"a[&&] x", 1},
      {"a[||] x", 1},
      {"a[|] x", 1},
      {"a[&] x", 1},
      {"a[ ] x", 1},
      {"a[ ;] x", 1},
      {"a[<] x", 1},
      {"a[>] x", 1},
      {"a[)] x", 1},
      {"a[(] x", 1},
      {"a[;;] x", 1},
      {"a[b[c;]] x", 1},
      {"a[\"]\"] x", 1},
      {"a[;]x y", 1},
      {"_a1[;] x", 1},
      {"x=1 a[;] x", 1},
      {"x=1 y=2 a[&&] x", 1},
      {"( a[;] x )", 1},
      {"{ a[;] x; }", 1},
      {"a[\\\n;] x", 1},
      /* Several commands, each with its own subscripted word. */
      {"zz1; a[;] x", 2},
      {"a[;] x; b[;] y", 2},
      {"a[;] x | b[;] y", 2},
      {"a[;] x && b[&] y", 2},
      /* Argument position: the operators inside split the command. */
      {"echo a[;] x", 2},
      {"zz1 a[&] x", 2},
      /* A redirect before any assignment leaves the position acceptable; one
       * after an assignment word ends it, as in Bash. */
      {">f a[;] x", 1},
      {">f x=1 a[;] x", 1},
      {"{fd}>f a[;] x", 1},
      {"x=1 >f a[;] x", 2},
      {"x=1 >f y=2 a[;] x", 2},
      {"x=1 2>f a[;] x", 2},
      /* Only the first subscript, directly after the identifier, is part of
       * the word; other prefixes are not identifiers. A raw newline inside
       * that first bracket remains part of the command word. */
      {"a[x][;] y", 2},
      {"a[;]b[;] c", 2},
      {"a[\n] x", 1},
      {"1a[;] x", 2},
      {"a-b[;] x", 2},
      {"\"a\"[;] x", 2},
      {"a\"b\"[;] x", 2},
  };
  for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
    const char *source = cases[c].source;
    shell_parse_result_t parsed = {0};
    int status = shell_parse_draft(source, strlen(source), NULL, &source_draft);
    if (status != SHELL_SOURCE_COMPLETE)
      fprintf(stderr, "expected COMPLETE (%d): %s\n", status, source);
    CHECK(status == SHELL_SOURCE_COMPLETE);
    CHECK(shell_parse_fast(source, strlen(source), NULL, &parsed) == SHELL_OK);
    if (parsed.count != cases[c].commands)
      fprintf(stderr, "fast parser: %u commands, expected %u: %s\n",
              parsed.count, cases[c].commands, source);
    CHECK(parsed.count == cases[c].commands);
    CHECK(shell_dep_graph_parse(source, strlen(source), "/workspace", &limits,
                                &source_graph) == SHELL_DEP_OK);
    if (source_graph_command_nodes() != cases[c].commands)
      fprintf(stderr, "graph: %u command nodes, expected %u: %s\n",
              source_graph_command_nodes(), cases[c].commands, source);
    CHECK(source_graph_command_nodes() == cases[c].commands);
    shell_dep_graph_validation_t validation =
        shell_dep_graph_validate(&source_graph);
    if (!validation.valid) {
      fprintf(stderr, "invalid subscript graph for %s: %s\n", source,
              validation.error_count ? validation.errors[0].msg : "unknown");
    }
    CHECK(validation.valid);
  }

  /* Command-position words are borrowed whole, including operators and
   * spaces within the leading subscript. A redirect operand before that word
   * must not consume the command-word lexical position in the graph scanner. */
  static const struct {
    const char *source;
    const char *word;
  } retained[] = {
      {"a[;]x y", "a[;]x"},        {"a[ ] x", "a[ ]"},
      {">f a[;] x", "a[;]"},       {"{fd}>f a[;] x", "a[;]"},
      {"2>&1 a[;] x", "a[;]"},     {"<<<here a[;] x", "a[;]"},
      {"> >(cat) a[;] x", "a[;]"},
  };
  for (size_t c = 0; c < sizeof(retained) / sizeof(retained[0]); ++c) {
    const char *source = retained[c].source;
    CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(source_draft.header_count >= 1);
    const shell_source_header_t *header = &source_draft.headers[0];
    CHECK(header->word_count == 2);
    shell_source_span_t word = header->words[0];
    CHECK(word.length == strlen(retained[c].word) &&
          memcmp(source + word.start, retained[c].word, word.length) == 0);

    CHECK(shell_dep_graph_parse(source, strlen(source), "/workspace", &limits,
                                &source_graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&source_graph).valid);
    bool found = false;
    for (uint32_t n = 0; n < source_graph.node_count; ++n) {
      const shell_dep_node_t *node = &source_graph.nodes[n];
      if (node->type != SHELL_NODE_CMD ||
          node->cmd.kind != SHELL_COMMAND_SIMPLE ||
          node->cmd.token_count != 2 || !node->cmd.tokens[0])
        continue;
      if (node->cmd.token_lens[0] == word.length &&
          node->cmd.tokens[0] == source + word.start)
        found = true;
    }
    CHECK(found);
  }

  /* Draft word spans must preserve the contextual NAME[...] token and every
   * adjacent fragment of the same shell word. */
  static const struct {
    const char *source;
    size_t first_word_length;
    unsigned headers;
  } spans[] = {
      {"a[ # ] x", sizeof("a[ # ]") - 1, 1},
      {"a[;]$(echo hi) x", sizeof("a[;]$(echo hi)") - 1, 2},
      {"a[foo $(echo x)] z", sizeof("a[foo $(echo x)]") - 1, 2},
      {"a[\n] x", sizeof("a[\n]") - 1, 1},
  };
  for (size_t c = 0; c < sizeof(spans) / sizeof(spans[0]); ++c) {
    CHECK(shell_parse_draft(spans[c].source, strlen(spans[c].source), NULL,
                            &source_draft) == SHELL_SOURCE_COMPLETE);
    CHECK(source_draft.header_count == spans[c].headers &&
          source_draft.headers[0].word_count == 2);
    CHECK(source_draft.headers[0].words[0].start == 0 &&
          source_draft.headers[0].words[0].length ==
              spans[c].first_word_length);
  }

  /* An operator inside the word is not a background or redirection, and the
   * bracket is still a glob. */
  static const struct {
    const char *source;
    bool background;
    bool globs;
  } features[] = {
      {"a[&] x", false, true},  {"a[&&] x", false, true},
      {"a[;] x", false, true},  {"echo a[&] x", true, false},
      {"a[!] x", false, false},
  };
  for (size_t c = 0; c < sizeof(features) / sizeof(features[0]); c++) {
    shell_parse_result_t parsed = {0};
    CHECK(shell_parse_fast(features[c].source, strlen(features[c].source), NULL,
                           &parsed) == SHELL_OK);
    uint32_t all = 0;
    for (uint32_t i = 0; i < parsed.count; i++)
      all |= parsed.cmds[i].features;
    CHECK(((all & SHELL_FEAT_BACKGROUND) != 0) == features[c].background);
    CHECK(((all & SHELL_FEAT_GLOBS) != 0) == features[c].globs);
  }

  /* A redirect operand is not the command word. The graph must retain the
   * complete following NAME[...] as argv[0], not punctuation fragments. */
  static const char *const redirected[] = {
      ">f a[;] x",   ">f x=1 a[;] x", "{fd}>f a[;] x",     "<f a[;] x",
      "3>&1 a[;] x", ">f >g a[;] x",  ">f <<<data a[;] x",
  };
  for (size_t c = 0; c < sizeof(redirected) / sizeof(*redirected); c++) {
    CHECK(shell_dep_graph_parse(redirected[c], strlen(redirected[c]),
                                "/workspace", &limits,
                                &source_graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&source_graph).valid);
    unsigned commands = 0;
    for (uint32_t n = 0; n < source_graph.node_count; n++) {
      if (source_graph.nodes[n].type != SHELL_NODE_CMD)
        continue;
      const shell_dep_cmd_t *command = &source_graph.nodes[n].cmd;
      commands++;
      CHECK(command->token_count == 2);
      CHECK(command->token_lens[0] == 4 &&
            memcmp(command->tokens[0], "a[;]", 4) == 0);
      CHECK(command->token_lens[1] == 1 && command->tokens[1][0] == 'x');
      CHECK(!command->effective_command_known);
    }
    CHECK(commands == 1);
  }

  /* The bracket is a glob pattern, so the command name is dynamic, as for
   * `a[x]`; only a bracket that is not a pattern names a fixed command. */
  static const struct {
    const char *source;
    bool known;
  } names[] = {
      {"a[x] y", false},  {"a[;] x", false}, {"a[ ] x", false},
      {"a[&&] x", false}, {"a[!] x", true},  {"a[] x", true},
      {"ab y", true},
  };
  for (size_t c = 0; c < sizeof(names) / sizeof(names[0]); c++) {
    CHECK(shell_dep_graph_parse(names[c].source, strlen(names[c].source),
                                "/workspace", &limits,
                                &source_graph) == SHELL_DEP_OK);
    bool known = false;
    for (uint32_t n = 0; n < source_graph.node_count; n++)
      if (source_graph.nodes[n].type == SHELL_NODE_CMD)
        known = source_graph.nodes[n].cmd.effective_command_known;
    if (known != names[c].known)
      fprintf(stderr, "command name known=%d, expected %d: %s\n", known,
              names[c].known, names[c].source);
    CHECK(known == names[c].known);
  }

  /* Absorbing the subscript must not hide a command it contains: Bash runs
   * the substitution while expanding the word. */
  static const struct {
    const char *source;
    unsigned nodes; /* the outer command plus every nested one */
  } nested[] = {
      {"a[$(echo hi)] x", 2},  {"a[`echo hi`] x", 2},
      {"a[<(echo hi)] x", 2},  {"a[$(rm -rf q; echo)] x", 3},
      {"a[;]$(echo hi) x", 2},
  };
  for (size_t c = 0; c < sizeof(nested) / sizeof(nested[0]); c++) {
    CHECK(shell_dep_graph_parse(nested[c].source, strlen(nested[c].source),
                                "/workspace", &limits,
                                &source_graph) == SHELL_DEP_OK);
    if (source_graph_command_nodes() != nested[c].nodes)
      fprintf(stderr, "graph: %u command nodes, expected %u: %s\n",
              source_graph_command_nodes(), nested[c].nodes, nested[c].source);
    CHECK(source_graph_command_nodes() == nested[c].nodes);
  }
}

/* Cross-parser boundary regressions found by differential and retained-span
 * checks. These are grammar/structure facts; none require execution. */
static void source_boundary_regressions(void) {
  /* Bash falls back to nested subshells when the closing parentheses are
   * separated by a physical line continuation. */
  const char arithmetic[] = "((1)\\\n)";
  CHECK(shell_parse_draft(arithmetic, sizeof(arithmetic) - 1, NULL,
                          &source_draft) == SHELL_SOURCE_COMPLETE);
  CHECK(source_draft.header_count == 3);
  CHECK(source_draft.headers[0].compound && source_draft.headers[1].compound);
  CHECK(source_draft.headers[2].kind == SHELL_COMMAND_SIMPLE &&
        source_draft.headers[2].word_count == 1 &&
        source_draft.headers[2].words[0].start == 2 &&
        source_draft.headers[2].words[0].length == 1);

  /* <&- and >&- finish a redirect operand. An adjacent # therefore starts a
   * comment, so the ')' is commented out and the substitution is unfinished. */
  const char *close_comment = ": $(>&-#)";
  CHECK(shell_parse_draft(close_comment, strlen(close_comment), NULL,
                          &source_draft) == SHELL_SOURCE_INCOMPLETE);
  CHECK(source_draft.need == SHELL_SOURCE_NEEDS_SUBSTITUTION);
  const char *close_comment_completed = ": $(>&-#comment\n)";
  CHECK(shell_parse_draft(close_comment_completed,
                          strlen(close_comment_completed), NULL,
                          &source_draft) == SHELL_SOURCE_COMPLETE);

  /* Heredoc pre-scan must not manufacture declarations from comment text.
   * In both cases the two following physical lines are ordinary commands. */
  static const char *const comments[] = {
      ": >&-#comment <<EOF\nprintf next\nEOF\n",
      "((1))#comment <<EOF\nprintf next\nEOF\n",
  };
  for (size_t i = 0; i < sizeof(comments) / sizeof(comments[0]); ++i) {
    shell_parse_result_t parsed = {0};
    CHECK(shell_parse_fast(comments[i], strlen(comments[i]), NULL, &parsed) ==
          SHELL_OK);
    CHECK(parsed.count == 3);
  }
}

/* Here-strings split fast-parser ranges without splitting the shell command.
 * Their later fragments must retain ordinary argv/assignment word position,
 * and a compact fd-close redirect has no operand to consume the command. */
static void source_redirect_fragment_graph_contracts(void) {
  static const struct {
    const char *source;
    unsigned source_words;
    unsigned argv_count;
    const char *argv[8];
    uint32_t required_features;
    uint32_t excluded_features;
  } cases[] = {
      {">&- cmd b[ ] x",
       4,
       4,
       {"cmd", "b[", "]", "x"},
       0,
       SHELL_FEAT_GLOBS | SHELL_FEAT_CONDITIONALS},
      {"<&- cmd b[ ] x",
       4,
       4,
       {"cmd", "b[", "]", "x"},
       0,
       SHELL_FEAT_GLOBS | SHELL_FEAT_CONDITIONALS},
      {"2>&- cmd b[ ] x",
       4,
       4,
       {"cmd", "b[", "]", "x"},
       0,
       SHELL_FEAT_GLOBS | SHELL_FEAT_CONDITIONALS},
      /* The visible `[[` bytes are ordinary argv, not a `[[ ... ]]`
       * conditional, because the command's input redirection came first. */
      {"<<<x [[ a == a ]] [",
       6,
       6,
       {"[[", "a", "==", "a", "]]", "["},
       0,
       SHELL_FEAT_CONDITIONALS},
      {"<<<x [[ a == a ]]",
       5,
       5,
       {"[[", "a", "==", "a", "]]"},
       0,
       SHELL_FEAT_CONDITIONALS},
      {"cmd <<<x [[ a == a ]]",
       6,
       6,
       {"cmd", "[[", "a", "==", "a", "]]"},
       0,
       SHELL_FEAT_CONDITIONALS},
      /* Assignment plus an inline document blocks the lexical subscript
       * exception; the following `a[` and `]` are separate arguments. */
      {"x=2 <<<x a[ ] y", 4, 3, {"a[", "]", "y"}, 0, SHELL_FEAT_GLOBS},
      {"cmd <<<x a[ ]", 3, 3, {"cmd", "a[", "]"}, 0, SHELL_FEAT_GLOBS},
      /* Without the assignment and with the command word still pending,
       * the bracketed sequence is a single subscript-bearing word. */
      {"<<<x a[ ] y", 2, 2, {"a[ ]", "y"}, SHELL_FEAT_GLOBS, 0},
      {"<<E [[ a == a ]]\n$FOO\nE\n",
       5,
       5,
       {"[[", "a", "==", "a", "]]"},
       SHELL_FEAT_VARS,
       SHELL_FEAT_CONDITIONALS},
      {"<<E cmd a[ ]\nbody\nE\n",
       3,
       3,
       {"cmd", "a[", "]"},
       0,
       SHELL_FEAT_GLOBS},
      {"x=2 <<E a[ ] y\nbody\nE\n",
       4,
       3,
       {"a[", "]", "y"},
       0,
       SHELL_FEAT_GLOBS},
  };
  for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
    const char *source = cases[c].source;
    const size_t len = strlen(source);
    shell_parse_result_t fast = {0};
    CHECK(shell_parse_draft(source, len, NULL, &source_draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(source_draft.header_count == 1);
    CHECK(source_draft.headers[0].kind == SHELL_COMMAND_SIMPLE);
    CHECK(source_draft.headers[0].word_count == cases[c].source_words);
    CHECK(shell_parse_fast(source, len, NULL, &fast) == SHELL_OK);
    uint32_t features = 0;
    for (uint32_t r = 0; r < fast.count; r++) {
      CHECK(fast.cmds[r].kind != SHELL_COMMAND_CONDITIONAL);
      features |= fast.cmds[r].features;
    }
    CHECK((features & cases[c].required_features) ==
          cases[c].required_features);
    CHECK((features & cases[c].excluded_features) == 0);

    CHECK(shell_dep_graph_parse(source, len, "/workspace", &limits,
                                &source_graph) == SHELL_DEP_OK);
    shell_dep_graph_validation_t validation =
        shell_dep_graph_validate(&source_graph);
    if (!validation.valid)
      fprintf(stderr, "invalid redirect-fragment graph: %s (%s)\n", source,
              validation.error_count ? validation.errors[0].msg : "unknown");
    CHECK(validation.valid);
    CHECK(source_graph_command_nodes() == 1);
    const shell_dep_node_t *command = NULL;
    for (uint32_t n = 0; n < source_graph.node_count; ++n)
      if (source_graph.nodes[n].type == SHELL_NODE_CMD)
        command = &source_graph.nodes[n];
    CHECK(command != NULL);
    CHECK(command->cmd.token_count == cases[c].argv_count);
    if (strcmp(cases[c].argv[0], "a[ ]") != 0)
      CHECK(command->cmd.effective_command_known);
    for (uint32_t t = 0; t < cases[c].argv_count; ++t) {
      const char *expected = cases[c].argv[t];
      if (!command->cmd.tokens[t] ||
          command->cmd.token_lens[t] != strlen(expected) ||
          memcmp(command->cmd.tokens[t], expected, strlen(expected)) != 0)
        fprintf(stderr, "wrong argv[%u] for %s (wanted %s)\n", t, source,
                expected);
      CHECK(command->cmd.tokens[t] != NULL &&
            command->cmd.token_lens[t] == strlen(expected) &&
            memcmp(command->cmd.tokens[t], expected, strlen(expected)) == 0);
    }
  }
  /* A redirection operand is not a command-position word, even if it
   * contains an open subscript-looking bracket. A following ordinary `[` may
   * be the command name. Keep the redirect target and argv spans separate. */
  static const struct {
    const char *source;
    const char *target;
    unsigned argv_count;
    const char *argv[7];
  } raw_brackets[] = {
      {">f[ x ]", "f[", 2, {"x", "]"}},
      {">f[ x ] cmd", "f[", 3, {"x", "]", "cmd"}},
      {">f[ x ] [ x ]", "f[", 5, {"x", "]", "[", "x", "]"}},
      {"&>>f[ x ] [ x ]", "f[", 5, {"x", "]", "[", "x", "]"}},
      {"<f[ x ] [ x ]", "f[", 5, {"x", "]", "[", "x", "]"}},
      {"cmd >f[ x ] [ x ]", "f[", 6, {"cmd", "x", "]", "[", "x", "]"}},
  };
  for (size_t c = 0; c < sizeof(raw_brackets) / sizeof(*raw_brackets); ++c) {
    const char *source = raw_brackets[c].source;
    size_t length = strlen(source);
    CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(source_draft.header_count == 1 &&
          source_draft.headers[0].redirect_count ==
              (strncmp(source, "&>>", 3) == 0 ? 2u : 1u));
    const shell_source_redirect_t *redirect =
        &source_draft.redirects[source_draft.headers[0].first_redirect];
    CHECK(redirect->io.operand_end - redirect->io.operand_start ==
          strlen(raw_brackets[c].target));
    CHECK(!memcmp(source + redirect->io.operand_start, raw_brackets[c].target,
                  strlen(raw_brackets[c].target)));
    CHECK(shell_dep_graph_parse(source, length, "/workspace", &limits,
                                &source_graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&source_graph).valid);
    CHECK(source_graph_command_nodes() == 1);
    const shell_dep_cmd_t *command = NULL;
    for (uint32_t n = 0; n < source_graph.node_count; ++n)
      if (source_graph.nodes[n].type == SHELL_NODE_CMD)
        command = &source_graph.nodes[n].cmd;
    CHECK(command != NULL &&
          command->token_count == raw_brackets[c].argv_count);
    for (uint32_t a = 0; a < raw_brackets[c].argv_count; ++a) {
      const char *expected = raw_brackets[c].argv[a];
      CHECK(command->token_lens[a] == strlen(expected) &&
            !memcmp(command->tokens[a], expected, strlen(expected)));
    }
  }

  /* Glob metadata must follow source word roles across inline documents.
   * A here-string operand is never pathname-expanded; a later ordinary `*`
   * still is, even if a literal `[[` starts the resumed source fragment.
   * `${a[0]}` inside a redirect cannot close an outer glob bracket. */
  static const struct {
    const char *source;
    uint32_t required, forbidden;
  } literal_word_globs[] = {
      {"<<<x [[ *", SHELL_FEAT_GLOBS, SHELL_FEAT_CONDITIONALS},
      {"<<<x [[ [ab]", SHELL_FEAT_GLOBS, SHELL_FEAT_CONDITIONALS},
      {"cmd <<<x [[ a[b]c", SHELL_FEAT_GLOBS, SHELL_FEAT_CONDITIONALS},
      {"cat <<E [[ *\nx\nE\n", SHELL_FEAT_GLOBS, SHELL_FEAT_CONDITIONALS},
      {"<<<x* [[ *", SHELL_FEAT_GLOBS, SHELL_FEAT_CONDITIONALS},
      {"<<<x* [[ x", 0, SHELL_FEAT_GLOBS | SHELL_FEAT_CONDITIONALS},
      {"<<<x[ab] [[ x", 0, SHELL_FEAT_GLOBS | SHELL_FEAT_CONDITIONALS},
      {">f[${a[0]}", SHELL_FEAT_ARRAY | SHELL_FEAT_VARS, SHELL_FEAT_GLOBS},
      {"x=2 >f[${a[@]}", SHELL_FEAT_ARRAY | SHELL_FEAT_VARS, SHELL_FEAT_GLOBS},
      {"cmd >f[${a[0]}", SHELL_FEAT_ARRAY | SHELL_FEAT_VARS, SHELL_FEAT_GLOBS},
      {"echo [ab]", SHELL_FEAT_GLOBS, 0},
      {"echo [${a[0]}]", SHELL_FEAT_GLOBS | SHELL_FEAT_ARRAY, 0},
  };
  for (size_t c = 0;
       c < sizeof(literal_word_globs) / sizeof(*literal_word_globs); ++c) {
    const char *source = literal_word_globs[c].source;
    size_t length = strlen(source);
    CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
          SHELL_SOURCE_COMPLETE);
    shell_parse_result_t fast = {0};
    CHECK(shell_parse_fast(source, length, NULL, &fast) == SHELL_OK);
    uint32_t features = 0;
    for (uint32_t r = 0; r < fast.count; ++r)
      features |= fast.cmds[r].features;
    CHECK((features & literal_word_globs[c].required) ==
          literal_word_globs[c].required);
    CHECK((features & literal_word_globs[c].forbidden) == 0);
  }

  /* Never discard *real* features from executable substitutions inside an
   * expandable heredoc body while clearing the resumed argv's false ones. */
  const char *expanded_body = "cat <<E [[ a == a ]]\n$( [[ -n foo ]] )\nE\n";
  shell_parse_result_t expanded = {0};
  CHECK(shell_parse_fast(expanded_body, strlen(expanded_body), NULL,
                         &expanded) == SHELL_OK);
  bool retained_body_condition = false;
  for (uint32_t r = 0; r < expanded.count; ++r) {
    if ((expanded.cmds[r].type & SHELL_TYPE_HEREDOC) != 0)
      retained_body_condition |=
          (expanded.cmds[r].features & SHELL_FEAT_CONDITIONALS) != 0;
    else
      CHECK((expanded.cmds[r].features & SHELL_FEAT_CONDITIONALS) == 0);
  }
  CHECK(retained_body_condition);
  /* A genuine conditional at executable position must still be recognized. */
  shell_parse_result_t conditional = {0};
  const char *real_conditional = "[[ a == a ]]";
  CHECK(shell_parse_fast(real_conditional, strlen(real_conditional), NULL,
                         &conditional) == SHELL_OK);
  CHECK(conditional.count == 1);
  CHECK(conditional.cmds[0].kind == SHELL_COMMAND_CONDITIONAL);
  CHECK((conditional.cmds[0].features & SHELL_FEAT_CONDITIONALS) != 0);
}

/* Inline documents do not turn a later literal `[[` argv word into a
 * conditional opener. The fragment-local fast feature walk had skipped the
 * active expansions which followed that literal, even though the allocating
 * tokenizer retained them. Test both direct and parameter-nested features:
 * a static pattern in a parameter operator is not always a pathname glob,
 * while an unquoted default/replacement can produce one. */
static void source_inline_document_expansion_features(void) {
  static const struct {
    const char *source;
    uint32_t required, forbidden;
    bool vars, globs, arithmetic;
  } cases[] = {
      {"<<<x [[ a ${x}", SHELL_FEAT_VARS, SHELL_FEAT_CONDITIONALS, true, false,
       false},
      {"<<<x [[ a $((1+2))", SHELL_FEAT_ARITH, SHELL_FEAT_CONDITIONALS, false,
       false, true},
      {"<<<x [[ a ${x:1:2}", SHELL_FEAT_VARS | SHELL_FEAT_ARITH,
       SHELL_FEAT_CONDITIONALS, true, false, true},
      {"<<<x [[ a ${x[0]}", SHELL_FEAT_ARRAY | SHELL_FEAT_VARS,
       SHELL_FEAT_CONDITIONALS, true, false, false},
      {"<<<x [[ ${x:=a[ab]}", SHELL_FEAT_VARS | SHELL_FEAT_GLOBS,
       SHELL_FEAT_CONDITIONALS, true, true, false},
      {"<<<x [[ ${x//a/*}", SHELL_FEAT_VARS | SHELL_FEAT_GLOBS,
       SHELL_FEAT_CONDITIONALS, true, true, false},
      {"<<<x [[ ${x:-@(foo|bar)}", SHELL_FEAT_VARS | SHELL_FEAT_EXTGLOB,
       SHELL_FEAT_CONDITIONALS, true, true, false},
      {"x=2 <<<x [[ ${x:=a[ab]}", SHELL_FEAT_VARS | SHELL_FEAT_GLOBS,
       SHELL_FEAT_CONDITIONALS, true, true, false},
      /* Here-string operand patterns are literal, not argv globs. */
      {"<<<x* [[ ${x}", SHELL_FEAT_VARS,
       SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS, true, false, false},
      /* Arguments after a heredoc delimiter are still part of the command. */
      {"cat <<E [[ a ${x}\nbody\nE\n", SHELL_FEAT_VARS, SHELL_FEAT_CONDITIONALS,
       true, false, false},
      {"cat <<E [[ a ${x:1:2}\nbody\nE\n", SHELL_FEAT_VARS | SHELL_FEAT_ARITH,
       SHELL_FEAT_CONDITIONALS, true, false, true},
      {"cat <<E [[ ${x:=a[ab]}\nbody\nE\n", SHELL_FEAT_VARS | SHELL_FEAT_GLOBS,
       SHELL_FEAT_CONDITIONALS, true, true, false},
  };
  for (size_t c = 0; c < sizeof(cases) / sizeof(*cases); ++c) {
    const char *source = cases[c].source;
    const size_t length = strlen(source);
    CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
          SHELL_SOURCE_COMPLETE);
    shell_parse_result_t fast = {0};
    CHECK(shell_parse_fast(source, length, NULL, &fast) == SHELL_OK);
    uint32_t features = 0;
    for (uint32_t r = 0; r < fast.count; ++r) {
      CHECK(fast.cmds[r].kind != SHELL_COMMAND_CONDITIONAL);
      features |= fast.cmds[r].features;
    }
    if ((features & cases[c].required) != cases[c].required)
      fprintf(stderr, "missing inline-document features: %s (%#x)\n", source,
              features);
    CHECK((features & cases[c].required) == cases[c].required);
    CHECK((features & cases[c].forbidden) == 0);
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(source, length, &commands, &count) ==
          SHELL_TOKENIZE_OK);
    CHECK(count == 1);
    CHECK(commands[0].has_variables == cases[c].vars);
    CHECK(commands[0].has_globs == cases[c].globs);
    CHECK(commands[0].has_arithmetic == cases[c].arithmetic);
    shell_commands_free(commands, count);
  }
}

/* A here-string operand is exactly one lexical word. Once it is read,
 * command argument scanning must resume immediately, not one word later.
 * In particular, an assignment-shaped bracket word *after* argv[0] is a
 * pathname glob, not an array assignment. Previous fast-range relexing both
 * lost the glob and invented SHELL_FEAT_ARRAY. Here-documents have the same
 * resumed-word array-classification issue. */
static void source_inline_document_subscript_argv_features(void) {
  static const struct {
    const char *source;
    uint32_t patterns;
    bool array;
  } cases[] = {
      {"echo <<<x a[0]=x", SHELL_FEAT_GLOBS, false},
      {"echo <<<x a[0]+=x", SHELL_FEAT_GLOBS, false},
      {"printf 2<<<x a[1]=y", SHELL_FEAT_GLOBS, false},
      {"cat >file <<<x a[3]=z", SHELL_FEAT_GLOBS, false},
      {"echo x=1 <<<x b[7]=v", SHELL_FEAT_GLOBS, false},
      {"false <<<* b[2]=v", SHELL_FEAT_GLOBS, false},
      {"echo <<E a[0]=x\nbody\nE\n", SHELL_FEAT_GLOBS, false},
      {"printf <<-E b[1]=y\n\tbody\nE\n", SHELL_FEAT_GLOBS, false},
      {"echo <<<x* 'a[0]=x'", 0, false},
      {"echo <<<x ${a[0]}", 0, true},
      {"x=2 <<<x a[0]=x", 0, true},
      /* Every `[[` is an ordinary argument. Check both kinds of pathname
       * pattern after several such words. */
      {"x=1 <<<x [[ [[ [[ x?(abc) [[ a == b ]] [ $((1+2))", SHELL_FEAT_EXTGLOB,
       false},
      {"x=1 <<<x [[ [[ [[ x? [[ a == b ]] [ $((1+2))", SHELL_FEAT_GLOBS, false},
  };
  for (size_t c = 0; c < sizeof(cases) / sizeof(*cases); ++c) {
    const char *source = cases[c].source;
    const size_t length = strlen(source);
    CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
          SHELL_SOURCE_COMPLETE);
    shell_parse_result_t fast = {0};
    CHECK(shell_parse_fast(source, length, NULL, &fast) == SHELL_OK);
    uint32_t features = 0;
    for (uint32_t r = 0; r < fast.count; ++r)
      features |= fast.cmds[r].features;
    uint32_t patterns = features & (SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB);
    if (patterns != cases[c].patterns ||
        ((features & SHELL_FEAT_ARRAY) != 0) != cases[c].array)
      fprintf(stderr, "wrong inline-document word features: %s (%#x)\n", source,
              features);
    CHECK(patterns == cases[c].patterns);
    CHECK(((features & SHELL_FEAT_ARRAY) != 0) == cases[c].array);
    CHECK((features & SHELL_FEAT_CONDITIONALS) == 0);
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(source, length, &commands, &count) ==
          SHELL_TOKENIZE_OK);
    CHECK(count == 1);
    CHECK(commands[0].has_globs == (cases[c].patterns != 0));
    shell_commands_free(commands, count);
  }
}

/* Fast feature discovery and full word metadata agree on active pathname
 * syntax. The array cases exercise lexical diagnostics only; semantic array
 * support remains unchanged. */
static void source_glob_feature_contexts(void) {
  static const struct {
    const char *source;
    uint32_t features;
    bool complete; /* also require complete source admission */
  } cases[] = {
      {"echo [\\\n]", 0, true},
      {"echo [\\\n!]", 0, true},
      {"echo [!\\\n]", 0, true},
      {"echo [^\\\n]", 0, true},
      {"echo [\"\"]", 0, true},
      {"echo ['']", 0, true},
      {"echo [\"\\\n\"]", 0, true},
      {"echo [$'']", SHELL_FEAT_ANSI_C_QUOTE, true},
      {"echo [$'\\0']", SHELL_FEAT_ANSI_C_QUOTE, true},
      {"echo [\"\"!]", 0, true},
      {"echo [[:digit:]", SHELL_FEAT_GLOBS, true},
      {"echo [x[:digit:]", SHELL_FEAT_GLOBS, true},
      {"echo [[=x=]", SHELL_FEAT_GLOBS, true},
      {"echo [[.x.]", SHELL_FEAT_GLOBS, true},
      {"echo a[[:digit:]", SHELL_FEAT_GLOBS, true},
      {"echo [a\" \"b]", SHELL_FEAT_GLOBS, true},
      {"echo [a$' ']", SHELL_FEAT_GLOBS | SHELL_FEAT_ANSI_C_QUOTE, true},
      {"echo [a;b]", 0, true},
      {"echo [a]\\", SHELL_FEAT_GLOBS, false},
      {"echo [!] [ab]", SHELL_FEAT_GLOBS, true},
      {"echo [[:digit:]]", SHELL_FEAT_GLOBS, true},
      {"echo [!]]", SHELL_FEAT_GLOBS, true},
      {"echo [\"]\"]", SHELL_FEAT_GLOBS, true},
      {"echo [\"\"]$(echo *)", SHELL_FEAT_GLOBS | SHELL_FEAT_SUBSHELL, true},
      {"echo [\"\"]$(echo x)", SHELL_FEAT_SUBSHELL, true},
      {"a[1?2:3]=x", SHELL_FEAT_ARRAY, false},
      {"a[1&2]=x", SHELL_FEAT_ARRAY, false},
      {"a[1|2]=x", SHELL_FEAT_ARRAY, false},
      {"a[1<<2]=x", SHELL_FEAT_ARRAY, false},
      {"a[2*(3+1)]=x", SHELL_FEAT_ARRAY, false},
      {"a[2+(3+1)]=x", SHELL_FEAT_ARRAY, false},
      {"a[(1+2)]=x", SHELL_FEAT_ARRAY, false},
      {"a[0]=*", SHELL_FEAT_ARRAY, false},
      {"a[0]=[ab]", SHELL_FEAT_ARRAY, false},
      {"a[0]=@(a|b)", SHELL_FEAT_ARRAY, false},
      {"a[0]=${x:-*}", SHELL_FEAT_ARRAY | SHELL_FEAT_VARS, false},
      {"a[0]+=*", SHELL_FEAT_ARRAY, false},
      {"a[0]=[ab] b[0]=*", SHELL_FEAT_ARRAY, false},
      {"a[0]=x b=*", SHELL_FEAT_ARRAY, false},
      {"a[0]=x b=${y:-*}", SHELL_FEAT_ARRAY | SHELL_FEAT_VARS, false},
      {"a[$(echo *)]=x",
       SHELL_FEAT_ARRAY | SHELL_FEAT_SUBSHELL | SHELL_FEAT_GLOBS, false},
      {"a[0]=\"$(echo *)\"",
       SHELL_FEAT_ARRAY | SHELL_FEAT_SUBSHELL | SHELL_FEAT_GLOBS, false},
      {"a[0]=* echo *", SHELL_FEAT_ARRAY | SHELL_FEAT_GLOBS, false},
      {"a[<(printf ]) + (2)]=x", SHELL_FEAT_ARRAY | SHELL_FEAT_PROCESS_SUB,
       false},
      {"declare a[0]=*", 0, false},
      {"declare a[0]=[ab]", 0, false},
      {"declare a[0]=@(a|b)", 0, false},
      {"export a[0]=?", 0, false},
      {"readonly a[0]=[ab]", 0, false},
      {"declare a[0]=x b=*", 0, false},
      {"declare a[0]", SHELL_FEAT_GLOBS, false},
      {"declare a[0] x=*", SHELL_FEAT_GLOBS, false},
      {"echo a[0]=*", SHELL_FEAT_GLOBS, true},
      {"echo a[0]=[ab]", SHELL_FEAT_GLOBS, true},
  };
  const uint32_t mask =
      SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB | SHELL_FEAT_VARS |
      SHELL_FEAT_SUBSHELL | SHELL_FEAT_ANSI_C_QUOTE | SHELL_FEAT_ARRAY |
      SHELL_FEAT_GROUP | SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND |
      SHELL_FEAT_HEREDOC | SHELL_FEAT_PROCESS_SUB;
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  size_t failures = 0;
  for (size_t c = 0; c < sizeof(cases) / sizeof(*cases); ++c) {
    const char *source = cases[c].source;
    size_t length = strlen(source);
    shell_parse_result_t fast = {0};
    shell_error_t status = shell_parse_fast(source, length, &strict, &fast);
    uint32_t features = 0;
    for (uint32_t i = 0; i < fast.count; ++i)
      features |= fast.cmds[i].features;
    for (uint32_t i = 0; i < fast.group_count; ++i)
      features |= fast.groups[i].features;
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t tokenized =
        shell_tokenize_commands(source, length, &commands, &count);
    bool globs = false;
    for (size_t i = 0; i < count; ++i)
      globs |= commands[i].has_globs;
    shell_commands_free(commands, count);
    bool expected_globs =
        (cases[c].features & (SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB)) != 0;
    bool admitted = !cases[c].complete ||
                    shell_parse_draft(source, length, NULL, &source_draft) ==
                        SHELL_SOURCE_COMPLETE;
    if (status != SHELL_OK || (features & mask) != cases[c].features ||
        tokenized != SHELL_TOKENIZE_OK || globs != expected_globs ||
        !admitted) {
      fprintf(stderr,
              "feature context %zu: %s: fast=%#x expected=%#x "
              "full glob=%d expected=%d status=%d/%d admitted=%d\n",
              c, source, features & mask, cases[c].features, globs,
              expected_globs, status, tokenized, admitted);
      failures++;
    }
  }
  CHECK(failures == 0);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  /* Many failed bracket candidates in one word must not repeatedly scan
   * the remaining suffix. The erased fragments supply no closing brackets. */
  size_t previous_work = 0;
  for (size_t units = 128; units <= 1024; units *= 2) {
    char source[8192] = "echo ";
    size_t length = 5;
    for (size_t i = 0; i < units; ++i) {
      memcpy(source + length, "[\\\n", 3);
      length += 3;
    }
    shell_parse_result_t fast = {0};
    shellsplit_test_source_scan_reset();
    CHECK(shell_parse_fast(source, length, &strict, &fast) == SHELL_OK);
    size_t work = shellsplit_test_source_scan_work();
    CHECK(fast.count == 1 && (fast.cmds[0].features & SHELL_FEAT_GLOBS) == 0);
    CHECK(work != 0 && (!previous_work || work < 3 * previous_work));
    previous_work = work;
  }
#endif
}

/* The first word of a resumed fast range is not a new command. Reserved
 * control/group words after an inline-document declaration are ordinary argv,
 * and no control-flow/group feature may be invented. Conversely, executable
 * substitutions in those words really do have their own command context. */
static void source_inline_document_literal_control_features(void) {
  const uint32_t control = SHELL_FEAT_IF | SHELL_FEAT_LOOPS | SHELL_FEAT_CASE |
                           SHELL_FEAT_GROUP | SHELL_FEAT_CONDITIONALS;
  static const struct {
    const char *source;
    uint32_t required, forbidden;
  } cases[] = {
      {"echo <<<x if true", 0, SHELL_FEAT_IF},
      {"echo <<<x for i", 0, SHELL_FEAT_LOOPS},
      {"echo <<<x while true", 0, SHELL_FEAT_LOOPS},
      {"echo <<<x until true", 0, SHELL_FEAT_LOOPS},
      {"echo <<<x select foo", 0, SHELL_FEAT_LOOPS},
      {"echo <<<x case a in", 0, SHELL_FEAT_CASE},
      {"echo <<<x { x }", 0, SHELL_FEAT_GROUP},
      {"echo 2<<<x if true", 0, SHELL_FEAT_IF},
      {"echo >f <<<x case a in", 0, SHELL_FEAT_CASE},
      {"cat <<E if true\nbody\nE\n", 0, SHELL_FEAT_IF},
      {"cat <<E case a in\nbody\nE\n", 0, SHELL_FEAT_CASE},
      {"cat <<-E for i\n\tbody\nE\n", 0, SHELL_FEAT_LOOPS},
      {"cat <<E { x }\nbody\nE\n", 0, SHELL_FEAT_GROUP},
      /* Substitution bodies are executable shell syntax and must retain
       * their own control bits, unlike the containing argv. */
      {"echo <<<x $(if true; then echo a; fi)", SHELL_FEAT_IF, 0},
      {"echo <<<x $(case x in x) echo hi ;; esac)", SHELL_FEAT_CASE, 0},
      {"echo <<<x $({ echo hi; })", SHELL_FEAT_GROUP, 0},
      {"echo <<<x $([[ x == x ]])", SHELL_FEAT_CONDITIONALS, 0},
      {"cat <<E if\n$(if true; then echo a; fi)\nE\n", SHELL_FEAT_IF, 0},
  };
  for (size_t c = 0; c < sizeof(cases) / sizeof(*cases); ++c) {
    const char *source = cases[c].source;
    const size_t length = strlen(source);
    CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
          SHELL_SOURCE_COMPLETE);
    shell_parse_result_t fast = {0};
    CHECK(shell_parse_fast(source, length, NULL, &fast) == SHELL_OK);
    uint32_t features = 0;
    for (uint32_t r = 0; r < fast.count; ++r)
      features |= fast.cmds[r].features;
    CHECK((features & cases[c].required) == cases[c].required);
    CHECK((features & cases[c].forbidden) == 0);
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(source, length, &commands, &count) ==
          SHELL_TOKENIZE_OK);
    CHECK(count == 1);
    uint32_t full =
        (commands[0].has_if ? SHELL_FEAT_IF : 0) |
        (commands[0].has_loops ? SHELL_FEAT_LOOPS : 0) |
        (commands[0].has_case ? SHELL_FEAT_CASE : 0) |
        (commands[0].has_groups ? SHELL_FEAT_GROUP : 0) |
        (commands[0].has_conditionals ? SHELL_FEAT_CONDITIONALS : 0);
    /* Nested groups need not mark the outer allocating command record. */
    if (!cases[c].required) {
      CHECK((features & control) == 0);
      CHECK(full == 0);
    }
    shell_commands_free(commands, count);
  }
}

/* The parentheses of an extglob delimit a pattern, not a shell fragment: `#`
 * and `<<` are literal pattern bytes there, while quotes, escapes and every
 * substitution stay active, as Bash expands them inside a pattern. */
static void source_extglob_body_is_pattern_text(void) {
  static const char *const complete[] = {
      "echo @(a|#b)",
      "echo @(#b)",
      "echo !(a|#b)",
      "echo +(#b)",
      "echo ?(#b)",
      "echo *(#b)",
      "echo @(a|@(b|#c))",
      "echo a@(#b)c",
      "echo @(a # c)",
      "echo @(#)",
      "echo @(a|# ) x",
      "echo @(<<)",
      "echo @(a<<b)",
      "echo @(a<<<b)",
      "echo @(a<<-b)",
      "echo @(a<<EOF)",
      "echo @(a<<(x))",
      "echo @(<<(x) # y)",
      "echo $(echo @(a|#b))",
      "echo \"x\" @(#b) y",
      "x=@(#b)",
      "( echo @(#b) )",
      "{ echo @(#b); }",
      "echo @(#b) # trailing",
      "echo @(#b); echo @(a|#c)",
      "echo <(echo @(#b))",
      "echo @(a\n|#b)",
  };
  for (size_t c = 0; c < sizeof(complete) / sizeof(complete[0]); c++) {
    int status = shell_parse_draft(complete[c], strlen(complete[c]), NULL,
                                   &source_draft);
    if (status != SHELL_SOURCE_COMPLETE)
      fprintf(stderr, "expected COMPLETE (%d): %s\n", status, complete[c]);
    CHECK(status == SHELL_SOURCE_COMPLETE);
    CHECK(shell_dep_graph_parse(complete[c], strlen(complete[c]), "/workspace",
                                &limits, &source_graph) == SHELL_DEP_OK);
  }
  /* A substitution inside the pattern is still a command the graph sees. */
  static const struct {
    const char *source;
    unsigned commands; /* the outer command plus every nested one */
  } nested[] = {
      {"echo @(a|#b)", 1},          {"echo @(a$(echo X)b)", 2},
      {"echo @(a`echo X`b)", 2},    {"echo @(a<(echo hi)b)", 2},
      {"echo @(a<<(x))", 2},        {"echo @(#b|$(echo X))", 2},
      {"echo @(a<<(echo hi)b)", 2},
  };
  for (size_t c = 0; c < sizeof(nested) / sizeof(nested[0]); c++) {
    CHECK(shell_dep_graph_parse(nested[c].source, strlen(nested[c].source),
                                "/workspace", &limits,
                                &source_graph) == SHELL_DEP_OK);
    unsigned commands = 0;
    for (uint32_t n = 0; n < source_graph.node_count; n++)
      commands += source_graph.nodes[n].type == SHELL_NODE_CMD;
    if (commands != nested[c].commands)
      fprintf(stderr, "graph: %u command nodes, expected %u: %s\n", commands,
              nested[c].commands, nested[c].source);
    CHECK(commands == nested[c].commands);
  }
  /* Unterminated and over-closed patterns, and a comment inside a nested
   * substitution (Bash fails on it when run), are still not complete. */
  static const char *const rejected[] = {
      "echo @(a|b",
      "echo @(a))",
      "echo @(a|#b",
      "echo @(a|#b))",
      "echo @(a<<(x)",
      "echo @(#b",
      "echo @(",
      "echo @(a|# )x)",
      "echo @($(echo #x))",
      "echo @(a<<(echo #x)b)",
  };
  for (size_t c = 0; c < sizeof(rejected) / sizeof(rejected[0]); c++) {
    int status = shell_parse_draft(rejected[c], strlen(rejected[c]), NULL,
                                   &source_draft);
    if (status == SHELL_SOURCE_COMPLETE)
      fprintf(stderr, "expected not COMPLETE: %s\n", rejected[c]);
    CHECK(status != SHELL_SOURCE_COMPLETE);
  }
}

/* `$$` is the process-ID parameter, and the `{` after it is an ordinary byte:
 * `echo $${x;y}` runs `echo $${x` and then `y}`. Every scanner has to consume
 * the pair together; one that steps over the first `$` reads the second as the
 * opener of `${...}` and disagrees with the others about where words and
 * commands end. */
static void source_dollar_pair_does_not_open_a_parameter(void) {
  static const struct {
    const char *source;
    unsigned commands; /* command nodes the graph holds, nested ones included */
  } complete[] = {
      {"echo $${", 1},
      {"echo $${x..y}", 1},
      {"echo $${x}", 1},
      {"echo $${}", 1},
      {"echo $${}}", 1},
      {"echo $$\\${}", 1},
      {"echo \\${}", 1},
      {"echo $${x:-y}", 1},
      {"echo a$${", 1},
      {"echo $${ x", 1},
      {"echo $${#", 1},
      {"echo $${!", 1},
      {"x=$${", 1},
      {": >$${", 1},
      {": > $${x}", 1},
      {"cat <<< $${", 1},
      {"echo \"$${\"", 1},
      {"echo \"$${x}\"", 1},
      {"echo $$$${x}", 1},
      {"echo $$$${", 1},
      {"echo $$ ${x}", 1},
      {"echo $$\\${", 1},
      {"( echo $${ )", 1},
      {"echo $(echo $${)", 2},
      {"echo $${x;touch y}", 2},
      {"echo $${x|touch y}", 2},
      {"echo $${x&touch y}", 2},
      {"echo $$$${x;touch y}", 2},
      {"echo $${x:-a;b}", 2},
      {"echo $${x>f}", 1},
      {"echo $${x:-$(echo y)}", 2},
      {"echo $${x;b} | cat", 3},
      {"echo $${x:-a;b} | cat", 3},
      {"echo $$$${x:-a;b} | cat", 3},
      {": $${x;b} | cat", 3},
      {"echo $${x:-a;b} && echo z", 3},
      {"echo $${x:-a;b} & echo z", 3},
      /* An odd number of dollars ends in a real `${`. */
      {"echo $$${x}", 1},
      {"echo $$${x:-a;b} | cat", 2},
  };
  for (size_t c = 0; c < sizeof(complete) / sizeof(complete[0]); c++) {
    const char *source = complete[c].source;
    int status = shell_parse_draft(source, strlen(source), NULL, &source_draft);
    if (status != SHELL_SOURCE_COMPLETE)
      fprintf(stderr, "expected COMPLETE (%d): %s\n", status, source);
    CHECK(status == SHELL_SOURCE_COMPLETE);
    CHECK(shell_dep_graph_parse(source, strlen(source), "/workspace", &limits,
                                &source_graph) == SHELL_DEP_OK);
    unsigned commands = 0;
    for (uint32_t n = 0; n < source_graph.node_count; n++)
      commands += source_graph.nodes[n].type == SHELL_NODE_CMD;
    if (commands != complete[c].commands)
      fprintf(stderr, "graph: %u command nodes, expected %u: %s\n", commands,
              complete[c].commands, source);
    CHECK(commands == complete[c].commands);
  }
  /* The dollars are a parameter and then real syntax, which Bash rejects. */
  static const char *const rejected[] = {
      "echo $$${",    "echo $$(",          "echo $$(echo x)",
      "echo $$((1))", "echo $$$$(echo x)", "echo \\${(touch y)}",
  };
  for (size_t c = 0; c < sizeof(rejected) / sizeof(rejected[0]); c++) {
    int status = shell_parse_draft(rejected[c], strlen(rejected[c]), NULL,
                                   &source_draft);
    if (status == SHELL_SOURCE_COMPLETE)
      fprintf(stderr, "expected not COMPLETE: %s\n", rejected[c]);
    CHECK(status != SHELL_SOURCE_COMPLETE);
  }
}

static void source_selector_recovery(void) {
  static const char *const selectors[] = {
      "${#value}",       "${!value}",       "${!prefix*}",   "${!prefix@}",
      "${value\\\n}",    "${#\\\nvalue}",   "${!\\\nvalue}", "${!prefix*\\\n}",
      "${!prefix@\\\n}", "${value[1]\\\n}", "${#!}",         "${#$}",
      "${#*}",           "${#?}",           "${#-}",         "${##}",
      "${#@}",           "${#!\\\n}",       "${#\\\n$}",     "${#*\\\n}",
  };
  static const char *const contexts[] = {"echo %s", "echo \"%s\"", "cat >%s",
                                         "cat <<EOF\n%s\nEOF\n"};
  char source[256], tail[192];
  for (size_t s = 0; s < sizeof(selectors) / sizeof(selectors[0]); s++) {
    for (size_t c = 0; c < sizeof(contexts) / sizeof(contexts[0]); c++) {
      int size = snprintf(tail, sizeof(tail), contexts[c], selectors[s]);
      CHECK(size > 0 && (size_t)size < sizeof(tail));
      size = snprintf(source, sizeof(source), "echo before; %s", tail);
      CHECK(size > 0 && (size_t)size < sizeof(source));
      for (size_t cut = 0; cut <= (size_t)size; cut++) {
        shell_source_status_t status =
            shell_parse_draft(source, cut, NULL, &source_draft);
        if (status != SHELL_SOURCE_COMPLETE &&
            status != SHELL_SOURCE_INCOMPLETE)
          fprintf(stderr, "selector cut %zu status %d: %.*s\n", cut, status,
                  (int)cut, source);
        CHECK(status == SHELL_SOURCE_COMPLETE ||
              status == SHELL_SOURCE_INCOMPLETE);
        if (status == SHELL_SOURCE_INCOMPLETE && cut >= strlen("echo before; "))
          CHECK(source_draft.prefix_length == strlen("echo before;"));
        if (source_draft.prefix_length) {
          shell_limits_t strict = SHELL_LIMITS_DEFAULT;
          strict.strict_mode = true;
          shell_parse_result_t fast;
          CHECK(shell_parse_fast(source, source_draft.prefix_length, &strict,
                                 &fast) == SHELL_OK);
          CHECK(shellsplit_test_parse_equal(&fast, &source_draft.prefix));
        }
      }
      CHECK(source_draft.prefix_length == (size_t)size);
    }
  }
  static const char *const malformed[] = {
      "echo before; echo ${name.other}", "echo before; echo ${#@.}",
      "echo before; echo ${!prefix*x}", "echo before; echo ${name!\\"};
  for (size_t c = 0; c < sizeof(malformed) / sizeof(malformed[0]); c++) {
    CHECK(shell_parse_draft(malformed[c], strlen(malformed[c]), NULL,
                            &source_draft) == SHELL_SOURCE_UNSUPPORTED);
    CHECK(!source_draft.prefix_length && !source_draft.prefix.count);
  }
}

static void source_tentative_delimiters(void) {
  static const struct {
    const char *delimiter, *candidate, *suffix;
  } cases[] = {
      {"`日本`", "`日", "本`\n"},
      {"`x``y`", "`x`", "`y`\n"},
      {"`|`tail", "`|`", "tail\n"},
      {"`\"x y\"`tail", "`\"x y\"`", "tail\n"},
      {"`a\\b`tail", "`a\\b`", "tail\n"},
      {"`$'\\x00'`tail", "`$'\\x00'`", "tail\n"},
      {"EOF", "EO\\", "\nF\n"},
  };
  for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
    char source[256];
    int size = snprintf(source, sizeof(source), "echo before; cat <<%s\n%s",
                        cases[c].delimiter, cases[c].candidate);
    CHECK(size > 0 && (size_t)size < sizeof(source));
    size_t received = (size_t)size;
    CHECK(shell_parse_draft(source, received, NULL, &source_draft) ==
          SHELL_SOURCE_INCOMPLETE);
    CHECK(source_draft.prefix_length == strlen("echo before;") &&
          source_draft.header_count == 2);
    CHECK(source_draft.heredoc_count == 1 &&
          source_draft.heredocs[0].delimiter_prefix);
    CHECK(!source_draft.heredocs[0].confirmed_length &&
          !source_draft.heredocs[0].complete);
    content(&source_draft.heredocs[0].content, cases[c].candidate);
    size_t added = strlen(cases[c].suffix);
    CHECK(received + added < sizeof(source));
    memcpy(source + received, cases[c].suffix, added + 1);
    shell_source_status_t status = SHELL_SOURCE_INVALID;
    for (size_t cut = strlen("echo before; "); cut <= received + added; cut++) {
      status = shell_parse_draft(source, cut, NULL, &source_draft);
      if (status != SHELL_SOURCE_COMPLETE && status != SHELL_SOURCE_INCOMPLETE)
        fprintf(stderr, "delimiter cut %zu case %zu status %d\n", cut, c,
                status);
      CHECK(status == SHELL_SOURCE_COMPLETE ||
            status == SHELL_SOURCE_INCOMPLETE);
      if (status == SHELL_SOURCE_INCOMPLETE)
        CHECK(source_draft.prefix_length == strlen("echo before;"));
    }
    CHECK(status == SHELL_SOURCE_COMPLETE);
    CHECK(source_draft.header_count == 2 && source_draft.heredoc_count == 1 &&
          source_draft.heredocs[0].complete);
    CHECK(!(source_draft.heredocs[0].content.flags &
            SHELL_DEP_DOC_FLAG_HEREDOC_LITERAL));
    content(&source_draft.heredocs[0].content, "");
    source_parse(source);
  }

  /* Actual outer quotes enable quote removal across the whole delimiter,
   * including otherwise-literal backtick interiors. ANSI-looking text inside
   * those interiors is still not an active ANSI-C quote. */
  static const char *const quoted[] = {
      "cat <<`\"x\"`'tail'\n$value\n`x`tail\n",
      "cat <<`$'\\x41'`'tail'\n$value\n`$\\x41`tail\n",
  };
  for (size_t c = 0; c < sizeof(quoted) / sizeof(quoted[0]); c++) {
    CHECK(shell_parse_draft(quoted[c], strlen(quoted[c]), NULL,
                            &source_draft) == SHELL_SOURCE_COMPLETE);
    CHECK(source_draft.header_count == 1 && source_draft.heredoc_count == 1);
    CHECK(source_draft.heredocs[0].content.flags &
          SHELL_DEP_DOC_FLAG_HEREDOC_LITERAL);
    content(&source_draft.heredocs[0].content, "$value\n");
    source_parse(quoted[c]);
  }

  /* A later mismatch makes the candidate real body data. Existing confirmed
   * children survive, and only then does a candidate's closed child appear. */
  char source[256] = "echo before; cat <<`x``y`\n$(printf good)\n`x`";
  size_t received = strlen(source);
  CHECK(shell_parse_draft(source, received, NULL, &source_draft) ==
        SHELL_SOURCE_INCOMPLETE);
  CHECK(source_draft.header_count == 3 &&
        source_draft.heredocs[0].delimiter_prefix);
  CHECK(source_draft.heredocs[0].confirmed_length ==
        strlen("$(printf good)\n"));
  memcpy(source + received, "z\n`x``y`\n", sizeof("z\n`x``y`\n"));
  CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
        SHELL_SOURCE_COMPLETE);
  CHECK(source_draft.header_count == 4 && source_draft.heredocs[0].complete);
  content(&source_draft.heredocs[0].content, "$(printf good)\n`x`z\n");
  static const struct {
    const char *source;
    shell_source_status_t status;
  } bad_code[] = {
      {"echo before; cat <<`日本`\n`$((日x\n", SHELL_SOURCE_UNSUPPORTED},
      {"echo before; cat <<`|`tail\n`|`z\n", SHELL_SOURCE_INVALID},
  };
  for (size_t c = 0; c < sizeof(bad_code) / sizeof(bad_code[0]); c++) {
    CHECK(shell_parse_draft(bad_code[c].source, strlen(bad_code[c].source),
                            NULL, &source_draft) == bad_code[c].status);
    CHECK(!source_draft.prefix_length && !source_draft.prefix.count);
  }
}

static void source_recovery(void) {
  const char *source =
      "cat /workspace/before.txt\ncat <<EOF\ncat /workspace/body.txt\n";
  CHECK(shell_dep_graph_parse(source, strlen(source), "/workspace", &limits,
                              &source_graph) == SHELL_DEP_EPARSE);
  CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
        SHELL_SOURCE_INCOMPLETE);
  CHECK(source_draft.prefix_length == strlen("cat /workspace/before.txt\n"));
  CHECK(source_draft.tail_start == source_draft.prefix_length &&
        source_draft.need == SHELL_SOURCE_NEEDS_HEREDOC_BODY);
  CHECK(source_draft.header_count == 2 && source_draft.heredoc_count == 1);
  CHECK(source_draft.headers[1].word_count == 1);
  CHECK(!source_draft.heredocs[0].complete &&
        source_draft.heredocs[0].header_complete);
  content(&source_draft.heredocs[0].content, "cat /workspace/body.txt\n");
  CHECK(shell_dep_graph_parse_with_fast(
            source, source_draft.prefix_length, "/workspace", &limits,
            &source_draft.prefix, &source_graph) == SHELL_DEP_OK);
  CHECK(shell_parse_draft("cat <<EOF\nalpha\nEO",
                          strlen("cat <<EOF\nalpha\nEO"), NULL,
                          &source_draft) == SHELL_SOURCE_INCOMPLETE);
  CHECK(source_draft.heredocs[0].delimiter_prefix &&
        source_draft.heredocs[0].confirmed_length == 6);
  CHECK(shell_parse_draft("cat > target <<'EOF'\nalpha\n",
                          strlen("cat > target <<'EOF'\nalpha\n"), NULL,
                          &source_draft) == SHELL_SOURCE_INCOMPLETE);
  CHECK(source_draft.headers[0].word_count == 1 &&
        source_draft.headers[0].redirect_count == 2);
  CHECK(source_draft.redirects[0].io.kind == SHELL_GROUP_IO_WRITE_FILE &&
        source_draft.redirects[0].next == 1);
  CHECK(source_draft.redirects[1].io.kind == SHELL_GROUP_IO_HEREDOC);
  static const char *unfinished[] = {
      "cat '",  "cat \"",     "cat $(echo", "cat ${value", "cat \\",
      "(cat",   "{ cat;",     "cat >",      "cat &&",      "cat |",
      "cat <<", "cat <<'EOF", "cat <<EOF"};
  for (size_t n = 0; n < sizeof(unfinished) / sizeof(unfinished[0]); n++) {
    int status = shell_parse_draft(unfinished[n], strlen(unfinished[n]), NULL,
                                   &source_draft);
    if (status != SHELL_SOURCE_INCOMPLETE)
      fprintf(stderr, "unfinished status %d: %s\n", status, unfinished[n]);
    CHECK(status == SHELL_SOURCE_INCOMPLETE && source_draft.prefix_length == 0);
  }
  static const struct {
    const char *source;
    shell_source_status_t status;
  } invalid[] = {
      {"cat >#comment", SHELL_SOURCE_INVALID},
      {"{ cat; } >#comment", SHELL_SOURCE_INVALID},
      {"cat && ;", SHELL_SOURCE_INVALID},
      {"cat >\nfile", SHELL_SOURCE_INVALID},
      {"cat )", SHELL_SOURCE_INVALID},
      {"cat | | echo", SHELL_SOURCE_INVALID},
      {"echo $((日本))", SHELL_SOURCE_UNSUPPORTED},
      {"cat <<EOF\n$(echo $((日本)))\nEOF\n", SHELL_SOURCE_UNSUPPORTED},
      {"({ echo; ) &&", SHELL_SOURCE_INVALID},
      {"echo $(echo &&) &&", SHELL_SOURCE_INVALID},
      {"echo ${bad!} &&", SHELL_SOURCE_UNSUPPORTED}};
  for (size_t n = 0; n < sizeof(invalid) / sizeof(invalid[0]); n++) {
    shell_source_status_t status = shell_parse_draft(
        invalid[n].source, strlen(invalid[n].source), NULL, &source_draft);
    if (status != invalid[n].status)
      fprintf(stderr, "invalid status %d: %s\n", status, invalid[n].source);
    CHECK(status == invalid[n].status && source_draft.prefix_length == 0);
  }
  CHECK(shell_parse_draft("", 0, NULL, &source_draft) ==
            SHELL_SOURCE_COMPLETE &&
        !source_draft.prefix_length);
  static const char whole[] =
      "echo before\n{ cat >target <<'EOF'; }\nalpha\nEOF\necho after";
  for (size_t cut = 0; cut <= sizeof(whole) - 1; cut++) {
    int status = shell_parse_draft(whole, cut, NULL, &source_draft);
    if (status == SHELL_SOURCE_COMPLETE || status == SHELL_SOURCE_INCOMPLETE) {
      CHECK(source_draft.prefix_length <= cut);
      if (source_draft.prefix_length) {
        shell_parse_result_t strict;
        shell_limits_t strict_limits = SHELL_LIMITS_DEFAULT;
        strict_limits.strict_mode = true;
        CHECK(shell_parse_fast(whole, source_draft.prefix_length,
                               &strict_limits, &strict) == SHELL_OK);
        CHECK(shellsplit_test_parse_equal(&strict, &source_draft.prefix));
      }
      for (uint32_t h = 0; h < source_draft.header_count; h++)
        for (uint32_t w = 0; w < source_draft.headers[h].word_count; w++)
          CHECK(source_draft.headers[h].words[w].start +
                    source_draft.headers[h].words[w].length <=
                cut);
    }
  }
}

/* `if` is a compound command: complete only at its `fi`, incomplete while a
 * list is missing, and invalid when a keyword is out of place. */
static void source_if_classification(void) {
  static const struct {
    const char *source;
    shell_source_status_t status;
  } cases[] = {
      {"if true; then :; fi ", SHELL_SOURCE_COMPLETE},
      {"echo before; if true; then :; else :; fi ", SHELL_SOURCE_COMPLETE},
      {"if a; then b; elif c; then d; else e; fi ", SHELL_SOURCE_COMPLETE},
      {"if a; then if b; then c; fi; fi ", SHELL_SOURCE_COMPLETE},
      {"! if a; then b; fi ", SHELL_SOURCE_COMPLETE},
      {"if a; then b; fi > out", SHELL_SOURCE_COMPLETE},
      {"if a; then b; fi | cat", SHELL_SOURCE_COMPLETE},
      {"echo if then elif else fi ", SHELL_SOURCE_COMPLETE},
      {"if true; then :; f", SHELL_SOURCE_INCOMPLETE},
      {"if true", SHELL_SOURCE_INCOMPLETE},
      {"if true; then", SHELL_SOURCE_INCOMPLETE},
      {"if true; then :", SHELL_SOURCE_INCOMPLETE},
      {"if true; then :; else", SHELL_SOURCE_INCOMPLETE},
      {"echo before; if ", SHELL_SOURCE_INCOMPLETE},
      {"if true; fi ", SHELL_SOURCE_INVALID},
      {"if ; then :; fi ", SHELL_SOURCE_INVALID},
      {"if true; then ; fi ", SHELL_SOURCE_INVALID},
      {"if true; then :; else :; else :; fi ", SHELL_SOURCE_INVALID},
      {"if true; then :; else :; elif a; then b; fi ", SHELL_SOURCE_INVALID},
      {"then :", SHELL_SOURCE_INVALID},
      {"fi ", SHELL_SOURCE_INVALID},
      {"echo before; fi ", SHELL_SOURCE_INVALID},
      {"{ if a; then b; }; fi ", SHELL_SOURCE_INVALID},
      {"if a; then b; fi; fi ", SHELL_SOURCE_INVALID},
      {"if a; then while b; do c; done; fi ", SHELL_SOURCE_COMPLETE},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_source_status_t status = shell_parse_draft(
        cases[i].source, strlen(cases[i].source), NULL, &source_draft);
    if (status != cases[i].status)
      fprintf(stderr, "if classification: %s -> %d, want %d\n", cases[i].source,
              status, cases[i].status);
    CHECK(status == cases[i].status);
  }
}

static void source_loop_drafts(void) {
  static const struct {
    const char *source;
    shell_source_status_t draft_status;
    unsigned stages;
  } cases[] = {
      {"for va\\\nl in a b; do echo \"$val\"; done", SHELL_SOURCE_COMPLETE, 2},
      {"while false; do case x in x|y) :;; esac; done", SHELL_SOURCE_COMPLETE,
       1},
      {"until false; do echo reached; break; done", SHELL_SOURCE_COMPLETE, 3},
      {"for i in a b; do for j in c; do echo \"$i$j\"; done; done",
       SHELL_SOURCE_COMPLETE, 0},
      {"for i in a; d", SHELL_SOURCE_INCOMPLETE, 0},
      {"echo before; for i in a; do echo reached;", SHELL_SOURCE_INCOMPLETE, 0},
      {"while false; do :;", SHELL_SOURCE_INCOMPLETE, 0},
      {"while ; do :; done", SHELL_SOURCE_INVALID, 0},
      {"for i in a; do done", SHELL_SOURCE_INCOMPLETE, 0},
      {"for i in a; do done;", SHELL_SOURCE_INVALID, 0},
      {"for i in a; do done_word; done", SHELL_SOURCE_COMPLETE, 0},
      {"for i in a; do :; done extra", SHELL_SOURCE_INVALID, 0},
      {"for ((i=0;i<2;++i)); do :; done", SHELL_SOURCE_UNSUPPORTED, 0},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    status_check(source, length, cases[i].draft_status);
    if (cases[i].stages) {
      CHECK(status_draft.prefix_length == length &&
            status_draft.headers[0].kind == SHELL_COMMAND_GROUP &&
            status_draft.headers[0].word_count == 0 &&
            status_draft.headers[0].source.length == length);
      CHECK(shell_dep_graph_parse_with_fast(source, length, "/workspace",
                                            &limits, &status_draft.prefix,
                                            &source_graph) == SHELL_DEP_OK);
      CHECK(source_graph_command_nodes() == cases[i].stages);
    } else if (cases[i].draft_status == SHELL_SOURCE_INCOMPLETE) {
      CHECK(status_draft.need == SHELL_SOURCE_NEEDS_GROUP);
      CHECK(status_draft.prefix_length ==
            (i == 5 ? strlen("echo before;") : 0));
      CHECK(!status_draft.headers[i == 5].complete);
    }
  }
}

static void source_keyword_recovery(void) {
  static const char *const words[] = {
      "if",     "then",   "else",     "elif", "fi",   "for",
      "while",  "until",  "do",       "done", "case", "esac",
      "select", "coproc", "function", "[[",   "in",   "]]"};
  static const struct {
    const char *opening, *closing;
  } contexts[] = {{"", ""},      {"{ ", "; }"},   {"( ", ")"},     {"! ", ""},
                  {"time ", ""}, {"true | ", ""}, {"true && ", ""}};
  char source[256];
  for (size_t w = 0; w < sizeof(words) / sizeof(words[0]); w++) {
    /* These reserved spellings have modeled grammar after commitment. */
    bool family = !strcmp(words[w], "if") || !strcmp(words[w], "then") ||
                  !strcmp(words[w], "else") || !strcmp(words[w], "elif") ||
                  !strcmp(words[w], "fi") || !strcmp(words[w], "case") ||
                  !strcmp(words[w], "for") || !strcmp(words[w], "while") ||
                  !strcmp(words[w], "until");
    /* Even a reserved spelling such as `fi` remains a pending tail at raw EOF:
     * an appended suffix can still make it an ordinary word. */
    for (size_t c = 0; c < sizeof(contexts) / sizeof(contexts[0]); c++) {
      for (unsigned continued = 0; continued < 2; continued++) {
        int length = snprintf(source, sizeof(source), "echo before; %s%s%s",
                              contexts[c].opening, words[w],
                              continued ? "\\\n\\\n" : "");
        CHECK(length > 0 && (size_t)length < sizeof(source));
        CHECK(shell_parse_draft(source, (size_t)length, NULL, &source_draft) ==
              SHELL_SOURCE_INCOMPLETE);
        CHECK(source_draft.need == SHELL_SOURCE_NEEDS_COMMAND);
        CHECK(source_draft.incomplete_at ==
              strlen("echo before; ") + strlen(contexts[c].opening));
        CHECK(source_draft.prefix_length == strlen("echo before;") &&
              source_draft.tail_start == source_draft.prefix_length &&
              source_draft.prefix.count == 1);
        CHECK(source_draft.header_count >= 2 &&
              source_draft.headers[0].complete &&
              !source_draft.headers[source_draft.header_count - 1].complete);
        CHECK(shell_dep_graph_parse(source, (size_t)length, "/workspace",
                                    &limits,
                                    &source_graph) == SHELL_DEP_EPARSE);
        /* EOF is not a word boundary. A suffix repairs exactly this tail,
         * including when physical continuations precede it. */
        snprintf(source + length, sizeof(source) - (size_t)length, "x%s",
                 contexts[c].closing);
        CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
              SHELL_SOURCE_COMPLETE);
      }
    }
    static const char *const boundaries[] = {" ", "\t", "\n", ";", ">"};
    for (size_t b = 0; b < sizeof(boundaries) / sizeof(boundaries[0]); b++) {
      snprintf(source, sizeof(source), "echo before; %s%s", words[w],
               boundaries[b]);
      if (!strcmp(words[w], "[[")) {
        /* Only `;` after `[[` is a committed error: whitespace and a final `>`
         * can still be followed by an operand, as in `[[>(echo a) == a ]]`. */
        bool open = b != 3;
        CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
              (open ? SHELL_SOURCE_INCOMPLETE : SHELL_SOURCE_INVALID));
        if (open) {
          CHECK(source_draft.need == SHELL_SOURCE_NEEDS_CONDITIONAL);
          CHECK(source_draft.prefix_length == strlen("echo before;"));
        } else
          CHECK(!source_draft.prefix_length && !source_draft.prefix.count);
      } else if (!strcmp(boundaries[b], ">")) {
        /* Appending ( makes the adjacent > part of an ordinary word. */
        status_check(source, strlen(source), SHELL_SOURCE_INCOMPLETE);
        size_t length = strlen(source);
        snprintf(source + length, sizeof(source) - length, "(:)");
        status_check(source, strlen(source), SHELL_SOURCE_COMPLETE);
      } else if (!family) {
        CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
              SHELL_SOURCE_UNSUPPORTED);
        CHECK(!source_draft.prefix_length && !source_draft.tail_start &&
              !source_draft.prefix.count);
        for (uint32_t h = 0; h < source_draft.header_count; h++)
          CHECK(!source_draft.headers[h].complete);
      }
    }
    static const char *const closed[] = {"$(%s)", "<(%s)", ">(%s)", "`%s`"};
    for (size_t c = 0; c < sizeof(closed) / sizeof(closed[0]); c++) {
      char word[128];
      snprintf(word, sizeof(word), closed[c], words[w]);
      snprintf(source, sizeof(source), "echo before; echo %s", word);
      if (!family) {
        CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
              SHELL_SOURCE_UNSUPPORTED);
        CHECK(!source_draft.prefix_length && !source_draft.prefix.count);
      }
      char suffixed[64];
      snprintf(suffixed, sizeof(suffixed), "%sx", words[w]);
      snprintf(word, sizeof(word), closed[c], suffixed);
      snprintf(source, sizeof(source), "echo before; echo %s", word);
      CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
            SHELL_SOURCE_COMPLETE);
      CHECK(source_draft.header_count == 3 && source_draft.headers[2].complete);
    }
    snprintf(source, sizeof(source), "echo before; echo $(echo child; %s",
             words[w]);
    CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
          SHELL_SOURCE_INCOMPLETE);
    CHECK(source_draft.prefix_length == strlen("echo before;"));
    CHECK(source_draft.header_count == 4 && source_draft.headers[0].complete &&
          !source_draft.headers[1].complete &&
          source_draft.headers[2].complete &&
          !source_draft.headers[3].complete);
    static const char *const ordinary[] = {"echo %s", "cat >%s",   "'%s'",
                                           "%s\"\"",  "\\%s",      "%sx",
                                           "x=1 %s",  ">target %s"};
    for (size_t c = 0; c < sizeof(ordinary) / sizeof(ordinary[0]); c++) {
      snprintf(source, sizeof(source), ordinary[c], words[w]);
      CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
            SHELL_SOURCE_COMPLETE);
      CHECK(source_draft.headers[0].complete &&
            source_draft.prefix_length == strlen(source));
      source_parse(source);
    }
  }
  static const char *const invalid[] = {"echo before; name() { :; }",
                                        "echo before; function name"};
  for (size_t c = 0; c < sizeof(invalid) / sizeof(invalid[0]); c++) {
    CHECK(shell_parse_draft(invalid[c], strlen(invalid[c]), NULL,
                            &source_draft) == SHELL_SOURCE_UNSUPPORTED);
    CHECK(!source_draft.prefix_length);
  }
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  size_t previous_work = 0;
  for (size_t count = 64; count <= 512; count *= 2) {
    char continued[2048];
    size_t at = strlen("echo before; i");
    memcpy(continued, "echo before; i", at);
    for (size_t n = 0; n < count; n++) {
      memcpy(continued + at, "\\\n", 2);
      at += 2;
    }
    continued[at++] = 'f';
    shellsplit_test_source_scan_reset();
    CHECK(shell_parse_draft(continued, at, NULL, &source_draft) ==
          SHELL_SOURCE_INCOMPLETE);
    CHECK(source_draft.prefix_length == strlen("echo before;") &&
          !source_draft.headers[1].complete);
    size_t work = shellsplit_test_source_scan_work();
    CHECK(work && (!previous_work || work <= 3 * previous_work));
    previous_work = work;
  }
#endif
}

static void source_backtick_escape_domains(void) {
  static const char *const invalid[] = {
      "echo before; echo `printf \\$value`",
      "echo before; echo `printf \\$value",
      "echo before; echo \"`printf \\\"x\\\"`\"",
      "echo before; echo \"`printf \\\"x",
      "echo before; echo `printf \\`x\\``",
      "echo before; echo `printf \\`x",
      "echo before; echo `printf \\\\`",
      "echo before; echo `printf \\\\",
      "echo before; echo `printf a\\\nb`",
      "echo before; echo `printf a\\\n",
      "echo before; cat <<EOF\n`printf \\$value\n",
  };
  for (size_t c = 0; c < sizeof(invalid) / sizeof(invalid[0]); c++) {
    CHECK(shell_parse_draft(invalid[c], strlen(invalid[c]), NULL,
                            &source_draft) == SHELL_SOURCE_UNSUPPORTED);
    CHECK(!source_draft.prefix_length && !source_draft.prefix.count);
    for (uint32_t h = 0; h < source_draft.header_count; h++)
      CHECK(!source_draft.headers[h].complete);
  }
  static const char *const literal[] = {
      "echo \\`literal",
      "echo '`printf \\$value`'",
      "cat <<'EOF'\n`printf \\$value\nEOF\n",
      "cat <<EOF\n\\`literal\nEOF\n",
      /* Backslash-double-quote is not removed by an unquoted backtick. */
      "echo `printf \\\"x\\\"`",
  };
  for (size_t c = 0; c < sizeof(literal) / sizeof(literal[0]); c++)
    CHECK(shell_parse_draft(literal[c], strlen(literal[c]), NULL,
                            &source_draft) == SHELL_SOURCE_COMPLETE);

  /* Delimiter-only lookup must retain the quote-independent escape facts.
   * Shorter received views must not inherit escapes beyond their own EOF. */
  static const char indexed[] = "`printf \\\"x\\\"`";
  shell_source_operation_begin(indexed, sizeof(indexed) - 1);
  size_t after;
  CHECK(shell_source_scan_backtick(indexed, sizeof(indexed) - 1, 0, false,
                                   &after, NULL));
  CHECK(after == sizeof(indexed) - 1);
  bool sensitive = false;
  CHECK(shell_source_scan_backtick(indexed, sizeof(indexed) - 1, 0, true,
                                   &after, &sensitive));
  CHECK(sensitive);
  CHECK(shell_source_scan_backtick(indexed, sizeof(indexed) - 1, 0, false,
                                   &after, &sensitive));
  CHECK(!sensitive);
  CHECK(!shell_source_scan_backtick(indexed, 8, 0, true, &after, &sensitive));
  CHECK(!sensitive);
  CHECK(!shell_source_scan_backtick(indexed, 10, 0, true, &after, &sensitive));
  CHECK(sensitive);
  CHECK(!shell_source_scan_backtick(indexed, 10, 0, false, &after, &sensitive));
  CHECK(!sensitive);
  shell_source_operation_end();
}

typedef struct {
  size_t end, bytes;
  bool visited[256];
} source_code_regions_t;

static void source_ansi_byte_source(void) {
  static const struct {
    const char *source;
    unsigned commands, substitutions;
  } cases[] = {
      {"$'日本' argument", 1, 0},
      {"name=$'日本'", 1, 0},
      {"name=$'日本' printf ok", 1, 0},
      {"printf %s ${v:-$'日本'}", 1, 0},
      {"printf %s \"${v:-$'日本$(printf child)'}\"", 2, 1},
      {"printf %s $'日本$(printf phantom)`printf phantom`'", 1, 0},
      {"printf %s \"$(printf %s $'日本')\"", 2, 1},
      {"cat < <(printf %s $'日本')", 2, 1},
      {"printf %s `printf %s $'日本'`", 2, 1},
      {"cat <<< $'日本\\t語'", 1, 0},
      {"cat <<$'日本'\npayload\n日本\n", 1, 0},
      {"cat <<$'日\\444'\npayload\n日$\n", 1, 0},
      {"printf %s \"${v:-$'\\444'}\"", 1, 0},
      {"printf %s \"${v:-$'\\474'}\"", 1, 0},
      {"printf %s \"${v:-$'\\450'}\"", 1, 0},
      {"printf %s \"${v:-$\\\n'\\444'}\"", 1, 0},
  };
  for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
    const char *source = cases[c].source;
    CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(source_draft.prefix_length == strlen(source));
    const char *child = strstr(source, "printf child");
    if (child) {
      CHECK(source_draft.header_count == 2 &&
            source_draft.headers[1].word_count == 2);
      CHECK(source_draft.headers[1].words[0].start ==
                (size_t)(child - source) &&
            source_draft.headers[1].words[0].length == strlen("printf"));
    }
    CHECK(shell_dep_graph_parse_with_fast(source, strlen(source), "/workspace",
                                          &limits, &source_draft.prefix,
                                          &source_graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&source_graph).valid);
    source_parse(source);
    unsigned commands = 0, substitutions = 0;
    for (uint32_t n = 0; n < source_graph.node_count; n++)
      commands += source_graph.nodes[n].type == SHELL_NODE_CMD;
    for (uint32_t e = 0; e < source_graph.edge_count; e++)
      substitutions += source_graph.edges[e].type == SHELL_EDGE_SUBST;
    if (commands != cases[c].commands ||
        substitutions != cases[c].substitutions)
      fprintf(stderr, "ANSI-C graph commands=%u substitutions=%u: %s\n",
              commands, substitutions, source);
    CHECK(commands == cases[c].commands &&
          substitutions == cases[c].substitutions);
  }
  static const char *const restricted[] = {
      "printf $(( $'日本' ))",
      "printf ${v:$'日本'}",
      "printf ${v[$'日本']}",
      "a[$'日本']=x",
  };
  for (size_t c = 0; c < sizeof(restricted) / sizeof(restricted[0]); c++) {
    CHECK(shell_parse_draft(restricted[c], strlen(restricted[c]), NULL,
                            &source_draft) == SHELL_SOURCE_UNSUPPORTED);
    CHECK(!source_draft.prefix_length && !source_draft.prefix.count);
  }
  static const char *const unsupported[] = {
      "printf $'日本\\u65e5'",
      "printf $'日本\\c\\'\\u65e5'",
      "printf $'日本\\U000065e5'",
  };
  for (size_t c = 0; c < sizeof(unsupported) / sizeof(unsupported[0]); c++) {
    CHECK(shell_dep_graph_parse(unsupported[c], strlen(unsupported[c]),
                                "/workspace", &limits,
                                &source_graph) == SHELL_DEP_EPARSE);
    CHECK(!source_graph.node_count && !source_graph.edge_count);
  }
  for (size_t c = 0; c < sizeof(shellsplit_test_ansi_encoded_cases) /
                             sizeof(shellsplit_test_ansi_encoded_cases[0]);
       ++c) {
    const char *source = shellsplit_test_ansi_encoded_cases[c].source;
    size_t length = strlen(source);
    CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
          SHELL_SOURCE_UNSUPPORTED);
    CHECK(!source_draft.prefix_length && !source_draft.prefix.count);
    shell_parse_result_t fast;
    CHECK(shell_parse_fast(source, length, NULL, &fast) == SHELL_EPARSE &&
          !fast.count);
    shell_processed_commands_t processed = {0};
    shell_process_status_t process_status =
        shell_process_commands(source, length, NULL, &processed);
    if (process_status != shellsplit_test_ansi_encoded_cases[c].process_status)
      fprintf(stderr, "ANSI encoded source process status=%d: %s\n",
              process_status, source);
    CHECK(process_status ==
          shellsplit_test_ansi_encoded_cases[c].process_status);
    CHECK(!processed.commands && !processed.command_count);
    shell_netstring_buffer_t commands = {0}, types = {0};
    size_t stages = 0;
    CHECK(shell_build_anomaly_netseqs_buffer(source, length, NULL, &commands,
                                             &types, &stages) ==
          shellsplit_test_ansi_encoded_cases[c].process_status);
    CHECK(!commands.data && !types.data && !stages);
    CHECK(shell_dep_graph_parse(source, length, "/workspace", &limits,
                                &source_graph) == SHELL_DEP_EPARSE);
    CHECK(!source_graph.node_count && !source_graph.edge_count);
  }
  static const char *const received[] = {
      "printf before; printf $'日本\\t語'",
      "printf before; printf \"${v:-$'日本'}\"",
      "printf before; printf \"$(printf $'日本')\"",
      "printf before; cat <<$'日本'\npayload\n日本\n",
      "printf before; printf $'日本\\c\\\\'",
      "printf before; printf $'日本\\c\\'X'",
  };
  for (size_t c = 0; c < sizeof(received) / sizeof(received[0]); c++) {
    for (size_t cut = 0; cut <= strlen(received[c]); cut++) {
      shell_source_status_t status =
          shell_parse_draft(received[c], cut, NULL, &source_draft);
      if (status != SHELL_SOURCE_COMPLETE && status != SHELL_SOURCE_INCOMPLETE)
        fprintf(stderr, "ANSI-C cut=%zu status=%d: %.*s\n", cut, status,
                (int)cut, received[c]);
      CHECK(status == SHELL_SOURCE_COMPLETE ||
            status == SHELL_SOURCE_INCOMPLETE);
      if (source_draft.prefix_length) {
        shell_parse_result_t fast;
        shell_limits_t strict = SHELL_LIMITS_DEFAULT;
        strict.strict_mode = true;
        CHECK(shell_parse_fast(received[c], source_draft.prefix_length, &strict,
                               &fast) == SHELL_OK);
        CHECK(shellsplit_test_parse_equal(&fast, &source_draft.prefix));
      }
    }
  }
  static const char unfinished[] = "printf before; printf $'日本\\'";
  CHECK(shell_parse_draft(unfinished, sizeof(unfinished) - 1, NULL,
                          &source_draft) == SHELL_SOURCE_INCOMPLETE);
  CHECK(source_draft.prefix_length == strlen("printf before;") &&
        source_draft.need == SHELL_SOURCE_NEEDS_QUOTE);
  static const char nul[] = "printf $'日本\0tail'";
  CHECK(shell_parse_draft(nul, sizeof(nul) - 1, NULL, &source_draft) ==
        SHELL_SOURCE_INVALID_INPUT);
}

/* An `if` is one container header spanning its redirects, and the commands of
 * its lists nest one level deeper, each knowing its list and arm. */
static void source_if_headers(void) {
  typedef struct {
    const char *text;
    bool compound;
    uint16_t depth;
    uint32_t words, redirects;
    uint8_t role, arm;
  } header_expectation_t;
  static const struct {
    const char *source;
    shell_source_status_t status;
    uint32_t count;
    header_expectation_t headers[8];
  } cases[] = {
      {"if :; then :; fi >out",
       SHELL_SOURCE_COMPLETE,
       3,
       {{"if :; then :; fi >out", true, 0, 0, 1, 0, 0},
        {":", false, 1, 1, 0, SHELL_RANGE_ROLE_CONDITION, 0},
        {":", false, 1, 1, 0, SHELL_RANGE_ROLE_THEN, 0}}},
      {"if :; then { :; }; fi",
       SHELL_SOURCE_COMPLETE,
       4,
       {{"if :; then { :; }; fi", true, 0, 0, 0, 0, 0},
        {":", false, 1, 1, 0, SHELL_RANGE_ROLE_CONDITION, 0},
        {"{ :; }", true, 1, 0, 0, SHELL_RANGE_ROLE_THEN, 0},
        {":", false, 2, 1, 0, 0, 0}}},
      {"if a; then b; elif c; then d; else e; fi",
       SHELL_SOURCE_COMPLETE,
       6,
       {{"if a; then b; elif c; then d; else e; fi", true, 0, 0, 0, 0, 0},
        {"a", false, 1, 1, 0, SHELL_RANGE_ROLE_CONDITION, 0},
        {"b", false, 1, 1, 0, SHELL_RANGE_ROLE_THEN, 0},
        {"c", false, 1, 1, 0, SHELL_RANGE_ROLE_CONDITION, 1},
        {"d", false, 1, 1, 0, SHELL_RANGE_ROLE_THEN, 1},
        {"e", false, 1, 1, 0, SHELL_RANGE_ROLE_ELSE, 2}}},
      {"if { :; } then x; fi",
       SHELL_SOURCE_COMPLETE,
       4,
       {{"if { :; } then x; fi", true, 0, 0, 0, 0, 0},
        {"{ :; }", true, 1, 0, 0, SHELL_RANGE_ROLE_CONDITION, 0},
        {":", false, 2, 1, 0, 0, 0},
        {"x", false, 1, 1, 0, SHELL_RANGE_ROLE_THEN, 0}}},
      {"if ( : ) then x; elif { :; } then y; else z; fi",
       SHELL_SOURCE_COMPLETE,
       8,
       {{"if ( : ) then x; elif { :; } then y; else z; fi", true, 0, 0, 0, 0,
         0},
        {"( : )", true, 1, 0, 0, SHELL_RANGE_ROLE_CONDITION, 0},
        {": ", false, 2, 1, 0, 0, 0},
        {"x", false, 1, 1, 0, SHELL_RANGE_ROLE_THEN, 0},
        {"{ :; }", true, 1, 0, 0, SHELL_RANGE_ROLE_CONDITION, 1},
        {":", false, 2, 1, 0, 0, 0},
        {"y", false, 1, 1, 0, SHELL_RANGE_ROLE_THEN, 1},
        {"z", false, 1, 1, 0, SHELL_RANGE_ROLE_ELSE, 2}}},
      /* Escaped line endings inside a keyword do not change what it is. */
      {"i\\\nf :; then :; f\\\ni >o\\\nut",
       SHELL_SOURCE_COMPLETE,
       3,
       {{"i\\\nf :; then :; f\\\ni >o\\\nut", true, 0, 0, 1, 0, 0},
        {":", false, 1, 1, 0, SHELL_RANGE_ROLE_CONDITION, 0},
        {":", false, 1, 1, 0, SHELL_RANGE_ROLE_THEN, 0}}},
      {"if :; then if :; then :; fi; fi",
       SHELL_SOURCE_COMPLETE,
       5,
       {{"if :; then if :; then :; fi; fi", true, 0, 0, 0, 0, 0},
        {":", false, 1, 1, 0, SHELL_RANGE_ROLE_CONDITION, 0},
        {"if :; then :; fi", true, 1, 0, 0, SHELL_RANGE_ROLE_THEN, 0},
        {":", false, 2, 1, 0, SHELL_RANGE_ROLE_CONDITION, 0},
        {":", false, 2, 1, 0, SHELL_RANGE_ROLE_THEN, 0}}},
      {"if :; then :;",
       SHELL_SOURCE_INCOMPLETE,
       3,
       {{"if :; then :;", true, 0, 0, 0, 0, 0},
        {":", false, 1, 1, 0, SHELL_RANGE_ROLE_CONDITION, 0},
        {":", false, 1, 1, 0, SHELL_RANGE_ROLE_THEN, 0}}},
      {"echo if",
       SHELL_SOURCE_COMPLETE,
       1,
       {{"echo if", false, 0, 2, 0, 0, 0}}},
  };
  for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); ++c) {
    const char *source = cases[c].source;
    CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
          cases[c].status);
    CHECK(source_draft.header_count == cases[c].count);
    for (uint32_t h = 0; h < cases[c].count; ++h) {
      const shell_source_header_t *header = &source_draft.headers[h];
      const header_expectation_t *want = &cases[c].headers[h];
      CHECK(header->source.length == strlen(want->text) &&
            !memcmp(source + header->source.start, want->text,
                    header->source.length));
      CHECK(header->compound == want->compound &&
            header->group_depth == want->depth &&
            header->word_count == want->words &&
            header->redirect_count == want->redirects &&
            header->role == want->role && header->arm == want->arm);
    }
    /* Only the container of an unfinished `if` is incomplete. */
    CHECK(source_draft.headers[0].complete ==
          (cases[c].status == SHELL_SOURCE_COMPLETE));
  }
}

/* The substitutions of a heredoc body sit one level below the command or
 * compound that owns the heredoc, wherever the body is in the source. */
static void source_heredoc_substitution_depths(void) {
  static const struct {
    const char *source;
    uint32_t count;
    uint16_t depths[4];
  } cases[] = {
      {"{ cat <<EOF\n$(echo x)\nEOF\n}", 3, {0, 1, 2}},
      {"{ cat <<EOF; }\n$(echo x)\nEOF", 3, {0, 1, 2}},
      {"cat <<EOF; {\n$(echo x)\nEOF\n:; }", 4, {0, 0, 1, 1}},
      {"{ :; } <<EOF\n$(echo x)\nEOF", 3, {0, 1, 1}},
      {"cat <<EOF\n$(echo x)\nEOF", 2, {0, 1}},
  };
  for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); ++c) {
    const char *source = cases[c].source;
    CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(source_draft.header_count == cases[c].count);
    for (uint32_t h = 0; h < cases[c].count; ++h)
      CHECK(source_draft.headers[h].group_depth == cases[c].depths[h]);
  }
}

/* A draft that ends after the colon of a parameter operator is incomplete,
 * and the scan reads nothing past the received bytes: each source is copied
 * into an allocation of exactly its length, without a terminator. */
static void source_unfinished_parameter_colon(void) {
  static const char *const unfinished[] = {"${x:", "echo ${x:", "echo ${x:\\",
                                           "echo ${x:\\\n", "echo ${x:-"};
  for (size_t i = 0; i < sizeof(unfinished) / sizeof(unfinished[0]); i++) {
    size_t length = strlen(unfinished[i]);
    char *exact = malloc(length);
    CHECK(exact != NULL);
    memcpy(exact, unfinished[i], length);
    CHECK(shell_parse_draft(exact, length, NULL, &source_draft) ==
          SHELL_SOURCE_INCOMPLETE);
    free(exact);
  }
}

/* A conditional operand that ends in `<` or `>` can still become a process
 * substitution, so the draft is incomplete and appending the rest completes it;
 * an operator that is committed before the end stays a grammar error. */
static void source_conditional_process_substitution_openers(void) {
  static const struct {
    const char *prefix, *completion;
  } incomplete[] = {
      {"[[ <", "(echo a) == a ]]"},     {"[[ >", "(echo a) == a ]]"},
      {"[[ <\\", "\n(echo a) == a ]]"}, {"[[ ! <", "(echo a) ]]"},
      {"[[ ! >", "(echo a) ]]"},
  };
  for (size_t i = 0; i < sizeof(incomplete) / sizeof(incomplete[0]); i++) {
    const char *prefix = incomplete[i].prefix;
    CHECK(shell_parse_draft(prefix, strlen(prefix), NULL, &source_draft) ==
          SHELL_SOURCE_INCOMPLETE);
    char complete[64];
    snprintf(complete, sizeof(complete), "%s%s", prefix,
             incomplete[i].completion);
    CHECK(shell_parse_draft(complete, strlen(complete), NULL, &source_draft) ==
          SHELL_SOURCE_COMPLETE);
  }
  /* The right side of `==` is a pattern, whose process substitution this
   * library does not support, but the received prefix is still incomplete. */
  CHECK(shell_parse_draft("[[ a == <", strlen("[[ a == <"), NULL,
                          &source_draft) == SHELL_SOURCE_INCOMPLETE);
  static const char *const invalid[] = {"[[ < ]]", "[[ <x ]]", "[[ a == < ]]",
                                        "[[ <)"};
  for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++)
    CHECK(shell_parse_draft(invalid[i], strlen(invalid[i]), NULL,
                            &source_draft) == SHELL_SOURCE_INVALID);
}

/* An extglob pattern in a heredoc delimiter belongs to the word, as any other
 * delimiter text does: the delimiter is its spelling, quote removal applies
 * and pathname expansion does not, and the pattern does not split the
 * command. */
static void source_extglob_heredoc_delimiters(void) {
  static const char *const complete[] = {
      "cat <<@(x|y)\n@(x|y)",
      "cat <<x@(y)\nx@(y)",
      "cat <<@(x y)\nbody\n@(x y)\necho after",
      "echo $(cat <<@(x)\n@(x)\n)",
      "cat <<-@(x)\n\t@(x)\n",
  };
  for (size_t i = 0; i < sizeof(complete) / sizeof(complete[0]); i++) {
    CHECK(shell_parse_draft(complete[i], strlen(complete[i]), NULL,
                            &source_draft) == SHELL_SOURCE_COMPLETE);
    shell_parse_result_t parsed;
    CHECK(shell_parse_fast(complete[i], strlen(complete[i]), NULL, &parsed) ==
          SHELL_OK);
  }
  static const char unfinished[] = "cat <<@(x|y";
  CHECK(shell_parse_draft(unfinished, strlen(unfinished), NULL,
                          &source_draft) == SHELL_SOURCE_INCOMPLETE);
}

/* A closed arithmetic or conditional command that is followed directly by an
 * if keyword has a source span of its own, from its opener to the keyword. */
static void source_compound_command_before_if_keyword(void) {
  static const struct {
    const char *source;
    shell_command_kind_t kind;
    const char *span;
  } cases[] = {
      {"if [[ x ]] then :; fi", SHELL_COMMAND_CONDITIONAL, "[[ x ]] "},
      {"if ((1)) then :; fi", SHELL_COMMAND_ARITHMETIC, "((1)) "},
      {"if :; then [[ x ]] fi", SHELL_COMMAND_CONDITIONAL, "[[ x ]] "},
      {"if :; then ((1)) fi", SHELL_COMMAND_ARITHMETIC, "((1)) "},
      {"if [[ x ]]; then :; fi", SHELL_COMMAND_CONDITIONAL, "[[ x ]]"},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    const char *source = cases[i].source;
    CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
          SHELL_SOURCE_COMPLETE);
    bool found = false;
    for (uint32_t h = 0; h < source_draft.header_count; h++) {
      const shell_source_header_t *header = &source_draft.headers[h];
      if (header->kind != cases[i].kind)
        continue;
      found = true;
      CHECK(header->source.length == strlen(cases[i].span) &&
            !memcmp(source + header->source.start, cases[i].span,
                    header->source.length));
    }
    CHECK(found);
  }
}

/* An extglob pattern whose closing parenthesis has not arrived is an
 * unfinished word that appending can repair, never a proven error: no prefix
 * of a valid source holding one may be INVALID, and the strict parser still
 * refuses the unfinished pattern. */
static void source_unfinished_extglob_is_appendable(void) {
  static const char *const valid[] = {
      "echo @(a|b)",       "ls x@(a|b)y z",     "cat *(a)$(echo @(b|c))",
      "{ echo @(a|b); }",  "( echo ?(a) )",     "if :; then echo +(a|b); fi",
      "echo $(echo !(a))", "[[ x == @(a|b) ]]", "echo \"q\" @(a) | cat",
  };
  for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); i++) {
    size_t length = strlen(valid[i]);
    for (size_t prefix = 1; prefix <= length; prefix++) {
      shell_source_status_t status =
          shell_parse_draft(valid[i], prefix, NULL, &source_draft);
      if (status == SHELL_SOURCE_INVALID)
        fprintf(stderr, "invalid prefix of %s: %.*s\n", valid[i], (int)prefix,
                valid[i]);
      CHECK(status != SHELL_SOURCE_INVALID);
    }
  }
  static const char *const unfinished[] = {"echo @(", "echo @(a", "echo @(a|",
                                           "echo x*(a|b", "{ echo @(a"};
  for (size_t i = 0; i < sizeof(unfinished) / sizeof(unfinished[0]); i++) {
    CHECK(shell_parse_draft(unfinished[i], strlen(unfinished[i]), NULL,
                            &source_draft) == SHELL_SOURCE_INCOMPLETE);
    shell_limits_t strict = SHELL_LIMITS_DEFAULT;
    shell_parse_result_t parsed;
    strict.strict_mode = true;
    CHECK(shell_parse_fast(unfinished[i], strlen(unfinished[i]), &strict,
                           &parsed) != SHELL_OK);
  }
}

/* A received prefix must not commit an if keyword to argv or expose
 * punctuation inside an unfinished word as a separate group. */
/* A prefix of a supported complete source cannot prove invalid syntax. */
static void source_followup_append_boundaries(void) {
  static const struct {
    const char *prefix, *suffix;
  } cases[] = {
      {"case <", "(:) in x) :;; esac"},
      {"case >", "(:) in esac"},
      {"case <\\", "\n(:) in esac"},
      {"case x<\\\n", "(:) in esac"},
      {"case x in (x \\", "\n| y) :;; esac"},
      {"case x in (x \\", "\n) :;; esac"},
      {"case x in x) ( : ) e", "sac"},
      {"case x in x) { :; } es", "ac"},
      {"case x in x) if :; then :; fi esa", "c"},
      {"case x in x) [[ x ]] esac\\", "\n"},
      {"then<", "(:)"},
      {"fi<\\", "\n(:)"},
      {"case>", "(:)"},
      {"}<", "(:)"},
      {": |&\ntime", "X"},
      {": |&\ntime\\\n", "X"},
      {": |&\ntime<", "(:)"},
      {"echo $(case <", "(:) in esac)"},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    char complete[128];
    size_t length = strlen(cases[i].prefix);
    int n = snprintf(complete, sizeof(complete), "%s%s", cases[i].prefix,
                     cases[i].suffix);
    CHECK(n > 0 && (size_t)n < sizeof(complete));
    status_check(complete, length, SHELL_SOURCE_INCOMPLETE);
    CHECK(status_draft.invalid_at == UINT32_MAX);
    status_check(complete, (size_t)n, SHELL_SOURCE_COMPLETE);
    for (size_t prefix = 0; prefix < (size_t)n; ++prefix) {
      shell_source_status_t status =
          shell_parse_draft(complete, prefix, NULL, &status_draft);
      if (status == SHELL_SOURCE_INVALID)
        fprintf(stderr, "invalid prefix of %s: %.*s\n", complete, (int)prefix,
                complete);
      CHECK(status != SHELL_SOURCE_INVALID);
    }
  }
  static const char *const invalid[] = {
      "case < ",
      "case x< ",
      "case x in (x \\x)",
      "case x in x) ( : ) e ",
      "then< ",
      "fi< ",
      ": |&\ntime ",
      "echo $(case x in x) ( : ) e)",
  };
  for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i)
    status_check(invalid[i], strlen(invalid[i]), SHELL_SOURCE_INVALID);
}

static void source_appendable_boundary_regressions(void) {
  static const struct {
    const char *prefix, *suffix;
  } keywords[] = {
      {"if ((1)) t", "hen :; fi"},
      {"if [[ x ]] th", "en :; fi"},
      {"if { :; } the", "n :; fi"},
      {"if ( : ) then", " :; fi"},
      {"if :; then ((1)) f", "i"},
      {"if :; then [[ x ]] e", "lse :; fi"},
      {"if :; then { :; } el", "if :; then :; fi"},
      {"if :; then :; else ( : ) f", "i"},
      {"if ((1)) t\\\n", "hen :; fi"},
  };
  for (size_t i = 0; i < sizeof(keywords) / sizeof(keywords[0]); i++) {
    const char *prefix = keywords[i].prefix;
    status_check(prefix, strlen(prefix), SHELL_SOURCE_INCOMPLETE);
    CHECK(status_draft.header_count >= 2 && !status_draft.headers[0].complete);
    for (uint32_t h = 1; h < status_draft.header_count; h++) {
      CHECK(status_draft.headers[h].complete);
      if (status_draft.headers[h].compound)
        CHECK(status_draft.headers[h].word_count == 0);
    }
    char complete[128];
    snprintf(complete, sizeof(complete), "%s%s", prefix, keywords[i].suffix);
    status_check(complete, strlen(complete), SHELL_SOURCE_COMPLETE);
  }
  static const char *const invalid[] = {
      "if ((1)) t ",        "if ((1)) f",
      "if :; then ((1)) t", "if :; then :; else ( : ) e",
      "echo $(if ((1)) t)", ")",
  };
  for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++)
    status_check(invalid[i], strlen(invalid[i]), SHELL_SOURCE_INVALID);

  static const char *const patterns[] = {
      "echo $+(foo)",      "echo $$!(foo)",     "echo \\$!(foo)",
      "echo $\\\n$!(foo)", "echo $$\\\n!(foo)",
  };
  for (size_t i = 0; i < sizeof(patterns) / sizeof(patterns[0]); i++) {
    size_t length = strlen(patterns[i]);
    size_t open = (size_t)(strchr(patterns[i], '(') - patterns[i]);
    for (size_t n = open + 1; n < length; n++)
      status_check(patterns[i], n, SHELL_SOURCE_INCOMPLETE);
    status_check(patterns[i], length, SHELL_SOURCE_COMPLETE);
  }
  static const char continued_pattern[] = "echo $\\\n$!(a[)]";
  size_t continued_open =
      (size_t)(strchr(continued_pattern, '(') - continued_pattern);
  for (size_t n = continued_open + 1; n <= continued_open + 3; n++)
    status_check(continued_pattern, n, SHELL_SOURCE_INCOMPLETE);
  status_check(continued_pattern, strlen(continued_pattern),
               SHELL_SOURCE_COMPLETE);
  status_check("a[)", 3, SHELL_SOURCE_UNSUPPORTED);
  status_check("a[)] x", 6, SHELL_SOURCE_COMPLETE);
  status_check("(( )", 4, SHELL_SOURCE_INCOMPLETE);
  CHECK(status_draft.need == SHELL_SOURCE_NEEDS_ARITHMETIC);
  CHECK(status_draft.header_count == 1 &&
        status_draft.headers[0].kind == SHELL_COMMAND_ARITHMETIC &&
        !status_draft.headers[0].complete);
  status_check("(( ))", 5, SHELL_SOURCE_COMPLETE);
  status_check("(( ) ", 5, SHELL_SOURCE_INVALID);
}

/* An escaped line ending inside the redirection operand of a compound command
 * joins its fragments into one word, as removing it would: the draft, the
 * strict parser and the same source without the line ending agree. */
static void source_compound_redirect_continuations(void) {
  static const char *const joined[] = {
      "{ :; } >${x}\\\ny", "( : ) >$(printf x)\\\ny", "[[ x ]] >$'x'\\\ny",
      "((1)) >${x}\\\ny",  "{ :; } >@(x)\\\ny",       "{ :; } >${x}\\\n",
  };
  static const char *const plain[] = {
      "{ :; } >${x}y", "( : ) >$(printf x)y", "[[ x ]] >$'x'y",
      "((1)) >${x}y",  "{ :; } >@(x)y",       "{ :; } >${x}",
  };
  for (size_t i = 0; i < sizeof(joined) / sizeof(joined[0]); i++) {
    shell_parse_result_t parsed;
    CHECK(shell_parse_draft(plain[i], strlen(plain[i]), NULL, &source_draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(shell_parse_draft(joined[i], strlen(joined[i]), NULL,
                            &source_draft) == SHELL_SOURCE_COMPLETE);
    CHECK(shell_parse_fast(joined[i], strlen(joined[i]), NULL, &parsed) ==
          SHELL_OK);
  }
  /* A separate word after the operand is still an error. */
  static const char *const separate = "{ :; } >${x}\\\n y";
  CHECK(shell_parse_draft(separate, strlen(separate), NULL, &source_draft) ==
        SHELL_SOURCE_INVALID);
}

/* A draft rejected inside a nested substitution still retains consistent
 * records: every retained word lies within its own header's source. */
static void source_failed_headers_contain_their_words(void) {
  static const char *const sources[] = {
      "echo $(echo |)",
      "echo $(echo x | !)",
      "echo a$(echo |)b c",
      "{ echo $(echo |); }",
  };
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); i++) {
    CHECK(shell_parse_draft(sources[i], strlen(sources[i]), NULL,
                            &source_draft) == SHELL_SOURCE_INVALID);
    for (uint32_t h = 0; h < source_draft.header_count; h++) {
      const shell_source_header_t *header = &source_draft.headers[h];
      for (uint32_t w = 0; w < header->word_count; w++)
        CHECK(header->words[w].start >= header->source.start &&
              header->words[w].start + header->words[w].length <=
                  header->source.start + header->source.length);
    }
  }
}

static bool source_span_within_header(shell_source_span_t span,
                                      const shell_source_header_t *header) {
  return span.start >= header->source.start &&
         span.start + span.length <=
             header->source.start + header->source.length;
}

/* A late list-grammar failure must not leave diagnostic records outside the
 * header that owns them. These cover every retained extent that can outlive
 * collection: words, redirects, arithmetic/conditional spans and heredoc
 * declaration metadata. */
static void source_failed_headers_retain_owned_extents(void) {
  static const struct {
    const char *source;
    shell_tokenize_status_t expected;
  } function_names[] = {
      {"echo $(while :; do :; done; function >", SHELL_TOKENIZE_OK},
      {"echo $(while :; do :; done; function >file", SHELL_TOKENIZE_EPARSE},
  };
  for (size_t i = 0; i < sizeof(function_names) / sizeof(*function_names);
       ++i) {
    const char *input = function_names[i].source;
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status =
        shell_tokenize_commands(input, strlen(input), &commands, &count);
    CHECK(status == function_names[i].expected);
    CHECK(status == SHELL_TOKENIZE_OK || (!commands && !count));
    shell_commands_free(commands, count);
  }

  /* A pending function declarator is append-repairable unsupported syntax,
   * but its diagnostic header must still retain its word extent. */
  const char *source = "f(";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
        SHELL_SOURCE_UNSUPPORTED);
  CHECK(source_draft.header_count == 2 &&
        source_draft.headers[0].word_count == 1 &&
        source_span_within_header(source_draft.headers[0].words[0],
                                  &source_draft.headers[0]));

  source = "x>f(";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
        SHELL_SOURCE_INVALID);
  CHECK(source_draft.redirect_count == 1);
  const shell_source_redirect_t *redirect = &source_draft.redirects[0];
  CHECK(redirect->header < source_draft.header_count);
  const shell_source_header_t *header = &source_draft.headers[redirect->header];
  CHECK(redirect->io.source_start >= header->source.start &&
        redirect->io.source_end <=
            header->source.start + header->source.length);

  /* A closed compound starts with a nonzero delimiter span; a later failure
   * inside its trailing redirect word must still extend that owner. */
  source = "(:)>$(|)";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
        SHELL_SOURCE_INVALID);
  CHECK(source_draft.redirect_count == 1);
  redirect = &source_draft.redirects[0];
  CHECK(redirect->header < source_draft.header_count);
  header = &source_draft.headers[redirect->header];
  CHECK(header->compound && redirect->io.source_start >= header->source.start &&
        redirect->io.source_end <=
            header->source.start + header->source.length);

  source = "((a;`xx)";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
        SHELL_SOURCE_INVALID);
  CHECK(source_draft.header_count >= 1 &&
        source_draft.headers[0].kind == SHELL_COMMAND_ARITHMETIC &&
        source_draft.headers[0].arithmetic_expression.length &&
        source_span_within_header(source_draft.headers[0].arithmetic_expression,
                                  &source_draft.headers[0]));

  source = "[[ `)";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
        SHELL_SOURCE_INVALID);
  CHECK(
      source_draft.header_count == 1 &&
      source_draft.headers[0].kind == SHELL_COMMAND_CONDITIONAL &&
      source_draft.headers[0].conditional_expression.length &&
      source_span_within_header(source_draft.headers[0].conditional_expression,
                                &source_draft.headers[0]) &&
      source_draft.headers[0].conditional_operand_count == 1 &&
      source_span_within_header(source_draft.headers[0].conditional_operands[0],
                                &source_draft.headers[0]));

  source = "<<F(\n";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
        SHELL_SOURCE_INVALID);
  CHECK(source_draft.heredoc_count == 1);
  const shell_source_heredoc_t *document = &source_draft.heredocs[0];
  CHECK(document->header < source_draft.header_count &&
        document->redirect < source_draft.redirect_count);
  header = &source_draft.headers[document->header];
  redirect = &source_draft.redirects[document->redirect];
  CHECK(redirect->header == document->header &&
        redirect->io.source_start >= header->source.start &&
        redirect->io.source_end <=
            header->source.start + header->source.length &&
        source_span_within_header(document->declaration, header) &&
        source_span_within_header(document->delimiter_word, header));
}

/* A token after a closed compound without a separator is a grammar error,
 * but it is not part of that compound's public record. In particular, words
 * must not become compound argv and later compounds must not overwrite kind or
 * expression metadata of the already-closed header. */
static void source_failed_compound_tails_stay_separate(void) {
  const char *source = "(:)foo";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
        SHELL_SOURCE_INVALID);
  CHECK(source_draft.header_count == 3 &&
        source_draft.headers[0].kind == SHELL_COMMAND_GROUP &&
        source_draft.headers[0].compound &&
        source_draft.headers[0].word_count == 0 &&
        source_draft.headers[0].source.start == 0 &&
        source_draft.headers[0].source.length == 3 &&
        source_draft.headers[2].kind == SHELL_COMMAND_SIMPLE &&
        source_draft.headers[2].word_count == 1 &&
        source_draft.headers[2].words[0].start == 3);

  source = "(:)[[ x ]]";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
        SHELL_SOURCE_INVALID);
  CHECK(source_draft.header_count == 3 &&
        source_draft.headers[0].kind == SHELL_COMMAND_GROUP &&
        source_draft.headers[0].conditional_expression.length == 0 &&
        source_draft.headers[2].kind == SHELL_COMMAND_CONDITIONAL &&
        source_draft.headers[2].conditional_expression.length != 0);

  source = "(:)((1))";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
        SHELL_SOURCE_INVALID);
  CHECK(source_draft.header_count == 3 &&
        source_draft.headers[0].kind == SHELL_COMMAND_GROUP &&
        source_draft.headers[0].arithmetic_expression.length == 0 &&
        source_draft.headers[2].kind == SHELL_COMMAND_ARITHMETIC &&
        source_draft.headers[2].arithmetic_expression.length != 0);
}

/* INVALID/invalid_at is documented as non-append-repairable. At received EOF,
 * an unmatched `}` or `fi` can still grow into an ordinary command word; only
 * a following separator commits the reserved spelling. */
static void source_reserved_eof_prefixes_remain_appendable(void) {
  status_check("}", 1, SHELL_SOURCE_INCOMPLETE);
  CHECK(status_draft.need == SHELL_SOURCE_NEEDS_COMMAND &&
        status_draft.incomplete_at == 0 &&
        status_draft.invalid_at == UINT32_MAX &&
        status_draft.header_count == 1 && !status_draft.headers[0].complete);
  status_check("}x", 2, SHELL_SOURCE_COMPLETE);
  status_check("}\n", 2, SHELL_SOURCE_INVALID);
  status_check("{ :; }", 6, SHELL_SOURCE_COMPLETE);

  status_check("fi", 2, SHELL_SOURCE_INCOMPLETE);
  CHECK(status_draft.need == SHELL_SOURCE_NEEDS_COMMAND &&
        status_draft.incomplete_at == 0 &&
        status_draft.invalid_at == UINT32_MAX &&
        status_draft.header_count == 1 && !status_draft.headers[0].complete);
  status_check("fix", 3, SHELL_SOURCE_COMPLETE);
  status_check("fi\n", 3, SHELL_SOURCE_INVALID);
  status_check("if :; then :; fi", strlen("if :; then :; fi"),
               SHELL_SOURCE_COMPLETE);

  status_check("if :; then fi", strlen("if :; then fi"),
               SHELL_SOURCE_INCOMPLETE);
  CHECK(status_draft.incomplete_at == 11 &&
        status_draft.need == SHELL_SOURCE_NEEDS_COMMAND);
  status_check("if :; then fi\n", strlen("if :; then fi\n"),
               SHELL_SOURCE_INVALID);
  status_check("if :; then : && fi", strlen("if :; then : && fi"),
               SHELL_SOURCE_INCOMPLETE);
  CHECK(status_draft.incomplete_at == 16 &&
        status_draft.need == SHELL_SOURCE_NEEDS_COMMAND);
  status_check("if :; then : && fi\n", strlen("if :; then : && fi\n"),
               SHELL_SOURCE_INVALID);
  status_check("if :; fi", strlen("if :; fi"), SHELL_SOURCE_INCOMPLETE);
  CHECK(status_draft.incomplete_at == 6 &&
        status_draft.need == SHELL_SOURCE_NEEDS_COMMAND);
  status_check("if :; fi\n", strlen("if :; fi\n"), SHELL_SOURCE_INVALID);

  status_check("x;fi", 4, SHELL_SOURCE_INCOMPLETE);
  CHECK(status_draft.prefix_length == 2 && status_draft.tail_start == 2 &&
        status_draft.incomplete_at == 2 &&
        status_draft.need == SHELL_SOURCE_NEEDS_COMMAND);
  status_check("x;fix", 5, SHELL_SOURCE_COMPLETE);
  status_check("x;fi\n", 5, SHELL_SOURCE_INVALID);
}

/* A timed pipeline without a command is an argv-less stage: it keeps a header
 * with no words, as the fast parser keeps a range, and its source is the
 * modifier text. A timed command keeps the header of its command. */
static void source_empty_timed_headers(void) {
  static const struct {
    const char *source;
    uint32_t headers, ranges;
    const char *texts[3];
    uint16_t depths[3];
    uint32_t words[3];
  } cases[] = {
      {"time", 1, 1, {"time"}, {0}, {0}},
      {"time -p", 1, 1, {"time -p"}, {0}, {0}},
      /* The physical extent must not bisect a removed backslash-LF. */
      {"time\\\n", 1, 1, {"time\\\n"}, {0}, {0}},
      {"time -p\\\n  ", 1, 1, {"time -p\\\n"}, {0}, {0}},
      {"time !\\\n", 1, 1, {"time !\\\n"}, {0}, {0}},
      {"time \\\n  ", 1, 1, {"time"}, {0}, {0}},
      {"time\\\n ; echo ok", 2, 2, {"time\\\n", "echo ok"}, {0, 0}, {0, 2}},
      {"! time", 1, 1, {"! time"}, {0}, {0}},
      {"time; echo ok", 2, 2, {"time", "echo ok"}, {0, 0}, {0, 2}},
      {"time & echo ok", 2, 2, {"time", "echo ok"}, {0, 0}, {0, 2}},
      {"true && time", 2, 2, {"true ", "time"}, {0, 0}, {1, 0}},
      {"{ time; }", 2, 1, {"{ time; }", "time"}, {0, 1}, {0, 0}},
      {"time echo x", 1, 1, {"echo x"}, {0}, {2}},
  };
  for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); ++c) {
    const char *source = cases[c].source;
    shell_parse_result_t fast;
    CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(shell_parse_fast(source, strlen(source), NULL, &fast) == SHELL_OK &&
          fast.count == cases[c].ranges);
    CHECK(source_draft.header_count == cases[c].headers);
    for (uint32_t h = 0; h < cases[c].headers; ++h) {
      const shell_source_header_t *header = &source_draft.headers[h];
      CHECK(header->source.length == strlen(cases[c].texts[h]) &&
            !memcmp(source + header->source.start, cases[c].texts[h],
                    header->source.length));
      CHECK(header->group_depth == cases[c].depths[h] &&
            header->word_count == cases[c].words[h]);
    }
  }
}

static void source_ansi_nul_words(void) {
  for (size_t c = 0; c < sizeof(shellsplit_test_ansi_nul_words) /
                             sizeof(shellsplit_test_ansi_nul_words[0]);
       ++c) {
    const char *word = shellsplit_test_ansi_nul_words[c].word;
    const char *value = shellsplit_test_ansi_nul_words[c].value;
    size_t expected = strlen(value), measured, written;
    char bytes[256], source[512], encoded[512];
    CHECK(shell_visit_static_word(word, strlen(word), NULL, NULL, &measured) &&
          measured == expected);
    CHECK(shell_measure_processed_word(word, strlen(word), &measured) ==
              SHELL_PROCESS_OK &&
          measured == expected);
    CHECK(shell_write_processed_word(word, strlen(word), bytes, expected,
                                     &written) == SHELL_PROCESS_OK &&
          written == expected && !memcmp(bytes, value, expected));
    if (expected) {
      CHECK(shell_process_write_word_value(word, strlen(word), bytes,
                                           expected - 1, &written) ==
                SHELL_PROCESS_EOUTPUT_LIMIT &&
            !written);
    }
    int length = snprintf(source, sizeof(source), "printf %%s %s", word);
    int size = snprintf(encoded, sizeof(encoded), "6:printf,2:%%s,%zu:%s,",
                        expected, value);
    CHECK(length > 0 && (size_t)length < sizeof(source) && size > 0 &&
          (size_t)size < sizeof(encoded));
    CHECK(shell_parse_draft(source, (size_t)length, NULL, &source_draft) ==
              SHELL_SOURCE_COMPLETE &&
          source_draft.header_count == 1);
    shell_processed_commands_t processed = {0};
    shell_netstring_buffer_t argv = {0}, commands = {0}, types = {0};
    size_t count;
    CHECK(shell_process_commands(source, (size_t)length, NULL, &processed) ==
              SHELL_PROCESS_OK &&
          processed.command_count == 1);
    CHECK(shell_render_netargv_buffer(&processed.commands[0], NULL, &argv) ==
              SHELL_PROCESS_OK &&
          argv.length == (size_t)size &&
          !memcmp(argv.data, encoded, argv.length));
    CHECK(shell_build_anomaly_netseqs_buffer(source, (size_t)length, NULL,
                                             &commands, &types,
                                             &count) == SHELL_PROCESS_OK &&
          count == 1);
    shell_netstring_buffer_free(&commands);
    shell_netstring_buffer_free(&types);
    shell_netstring_buffer_free(&argv);
    shell_processed_commands_free(&processed);
    for (unsigned supplied = 0; supplied < 2; ++supplied) {
      CHECK((supplied ? shell_dep_graph_parse_with_fast(
                            source, (size_t)length, "/workspace", &limits,
                            &source_draft.prefix, &source_graph)
                      : shell_dep_graph_parse(source, (size_t)length,
                                              "/workspace", &limits,
                                              &source_graph)) == SHELL_DEP_OK);
      CHECK(shell_dep_graph_validate(&source_graph).valid);
      unsigned commands_seen = 0;
      for (uint32_t n = 0; n < source_graph.node_count; ++n)
        commands_seen += source_graph.nodes[n].type == SHELL_NODE_CMD;
      CHECK(commands_seen == 1);
      for (uint32_t e = 0; e < source_graph.edge_count; ++e)
        CHECK(source_graph.edges[e].type != SHELL_EDGE_SUBST);
    }
  }
  static const char *const unsupported[] = {
      "printf \"${v:-$'a\\0b'}\"",
      "printf \"${v:+$'a\\0b'}\"",
      "printf \"${v:-$'a\\0$(printf phantom)'}\"",
      "printf $'\\u65e5\\0tail'",
      "e$'val\\0ignored' 'printf bypass'",
      "export $'POSIXLY_CORRECT\\0ignored'=1",
  };
  for (size_t c = 0; c < sizeof(unsupported) / sizeof(unsupported[0]); ++c) {
    CHECK(shell_dep_graph_parse(unsupported[c], strlen(unsupported[c]),
                                "/workspace", &limits,
                                &source_graph) == SHELL_DEP_EPARSE &&
          !source_graph.node_count && !source_graph.edge_count);
  }
  static const char *const supported[] = {
      "printf ${v:-$'a\\0$(printf phantom)'}",
      "printf \"${v#$'a\\0b'}\"",
      "printf \"${v/$'a\\0b'/$'c\\0d'}\"",
      "printf $'a\\0$(printf phantom)'$(printf child)",
  };
  for (size_t c = 0; c < sizeof(supported) / sizeof(supported[0]); ++c) {
    source_parse(supported[c]);
    unsigned commands = 0;
    for (uint32_t n = 0; n < source_graph.node_count; ++n)
      commands += source_graph.nodes[n].type == SHELL_NODE_CMD;
    CHECK(commands == (c == 3 ? 2u : 1u));
  }
  static const char received[] = "printf before; printf $'a\\0\\'tail'";
  for (size_t cut = 0; cut <= sizeof(received) - 1; ++cut) {
    shell_source_status_t status =
        shell_parse_draft(received, cut, NULL, &source_draft);
    CHECK(status == SHELL_SOURCE_COMPLETE || status == SHELL_SOURCE_INCOMPLETE);
    if (source_draft.prefix_length) {
      shell_parse_result_t fast;
      CHECK(shell_parse_fast(received, source_draft.prefix_length, NULL,
                             &fast) == SHELL_OK &&
            shellsplit_test_parse_equal(&fast, &source_draft.prefix));
    }
  }
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  size_t previous[4] = {0};
  for (size_t count = 16; count <= 256; count *= 2) {
    char source[8192] = "printf $'head\\0";
    size_t length = strlen(source);
    for (size_t i = 0; i < count; ++i) {
      static const char discarded[] = "\\u65e5$(printf phantom)";
      memcpy(source + length, discarded, sizeof(discarded) - 1);
      length += sizeof(discarded) - 1;
    }
    memcpy(source + length, "'tail", 6);
    length += 5;
    for (unsigned operation = 0; operation < 4; ++operation) {
      shellsplit_test_source_scan_reset();
      if (operation == 0) {
        shell_parse_result_t fast;
        CHECK(shell_parse_fast(source, length, NULL, &fast) == SHELL_OK);
      } else if (operation == 1) {
        CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
                  SHELL_SOURCE_COMPLETE &&
              source_draft.header_count == 1);
      } else if (operation == 2) {
        shell_processed_commands_t processed = {0};
        CHECK(shell_process_commands(source, length, NULL, &processed) ==
              SHELL_PROCESS_OK);
        shell_processed_commands_free(&processed);
      } else {
        CHECK(shell_dep_graph_parse(source, length, "/workspace", &limits,
                                    &source_graph) == SHELL_DEP_OK);
      }
      size_t work = shellsplit_test_source_scan_work();
      CHECK(work <= 256 * length + 4096 &&
            (!previous[operation] || work <= 2 * previous[operation] + 4096));
      previous[operation] = work;
    }
  }
#endif
}

static void source_nested_ansi_escape_context(void) {
  static const char *const supported_semantics[] = {
      "printf $'日本\\t語'",
      "echo \"${v:-$'$(echo \"\\$(printf child)\")'}\"",
  };
  for (size_t c = 0;
       c < sizeof(supported_semantics) / sizeof(supported_semantics[0]); ++c) {
    const char *source = supported_semantics[c];
    size_t length = strlen(source);
    CHECK(!shell_tokenizer_has_unsupported_semantics(source, length));
    CHECK(!source_inspected_unsupported_semantics(source, length));
  }
  static const char *const syntax_owned[] = {
      "echo \"unfinished",
      "echo )",
  };
  for (size_t c = 0; c < sizeof(syntax_owned) / sizeof(syntax_owned[0]); ++c) {
    const char *source = syntax_owned[c];
    size_t length = strlen(source);
    CHECK(!shell_tokenizer_has_unsupported_semantics(source, length));
    CHECK(!source_inspected_unsupported_semantics(source, length));
  }
  for (size_t c = 0;
       c < sizeof(shellsplit_test_ansi_translated_children) /
               sizeof(shellsplit_test_ansi_translated_children[0]);
       ++c) {
    const char *source = shellsplit_test_ansi_translated_children[c];
    size_t length = strlen(source);
    CHECK(shell_tokenizer_has_unsupported_semantics(source, length));
    CHECK(source_inspected_unsupported_semantics(source, length));
    CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
              SHELL_SOURCE_UNSUPPORTED &&
          !source_draft.prefix_length && !source_draft.prefix.count);
    shell_parse_result_t fast;
    CHECK(shell_parse_fast(source, length, NULL, &fast) == SHELL_OK);
    shell_processed_commands_t processed = {0};
    CHECK(shell_process_commands(source, length, NULL, &processed) ==
              SHELL_PROCESS_EPARSE &&
          !processed.commands && !processed.command_count);
    for (unsigned supplied = 0; supplied < 2; ++supplied) {
      CHECK(
          (supplied
               ? shell_dep_graph_parse_with_fast(source, length, "/workspace",
                                                 &limits, &fast, &source_graph)
               : shell_dep_graph_parse(source, length, "/workspace", &limits,
                                       &source_graph)) == SHELL_DEP_EPARSE);
      CHECK(!source_graph.node_count && !source_graph.edge_count);
    }
  }
  for (size_t c = 0; c < sizeof(shellsplit_test_ansi_translated_joins) /
                             sizeof(shellsplit_test_ansi_translated_joins[0]);
       ++c) {
    const char *source = shellsplit_test_ansi_translated_joins[c];
    size_t length = strlen(source);
    CHECK(shell_tokenizer_has_unsupported_semantics(source, length));
    CHECK(source_inspected_unsupported_semantics(source, length));
    CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
              SHELL_SOURCE_UNSUPPORTED &&
          !source_draft.prefix_length && !source_draft.prefix.count);
    shell_parse_result_t fast;
    CHECK(shell_parse_fast(source, length, NULL, &fast) == SHELL_OK);
    shell_processed_commands_t processed = {0};
    CHECK(shell_process_commands(source, length, NULL, &processed) ==
              SHELL_PROCESS_EPARSE &&
          !processed.commands && !processed.command_count);
    for (unsigned supplied = 0; supplied < 2; ++supplied) {
      CHECK(
          (supplied
               ? shell_dep_graph_parse_with_fast(source, length, "/workspace",
                                                 &limits, &fast, &source_graph)
               : shell_dep_graph_parse(source, length, "/workspace", &limits,
                                       &source_graph)) == SHELL_DEP_EPARSE);
      CHECK(!source_graph.node_count && !source_graph.edge_count);
    }
  }
  {
    const char *source = "echo \"${0:+$'$'(printf child >&2)}\"";
    const char *open = strchr(source, '(');
    CHECK(open &&
          shell_parse_draft(source, (size_t)(open - source), NULL,
                            &source_draft) == SHELL_SOURCE_INCOMPLETE &&
          shell_parse_draft(source, (size_t)(open - source) + 1, NULL,
                            &source_draft) == SHELL_SOURCE_UNSUPPORTED &&
          !source_draft.prefix_length && !source_draft.prefix.count);
  }
  static const struct {
    const char *body;
    bool translated;
  } child_bodies[] = {
      {"", false},
      {"echo literal", false},
      {"echo \"\\$(printf child)\"", false},
      {"echo \"\\\\$(printf child)\"", true},
      {"echo \"\\\\\\$(printf child)\"", true},
      {"printf \\n", true},
      {"printf \\u65e5", true},
  };
  for (size_t c = 0; c < sizeof(child_bodies) / sizeof(child_bodies[0]); ++c)
    CHECK(shell_source_ansi_child_needs_translation(
              child_bodies[c].body, 0, strlen(child_bodies[c].body)) ==
          child_bodies[c].translated);

  for (size_t c = 0; c < sizeof(shellsplit_test_ansi_nested_runs) /
                             sizeof(shellsplit_test_ansi_nested_runs[0]);
       ++c) {
    const char *source = shellsplit_test_ansi_nested_runs[c].source;
    unsigned expected = shellsplit_test_ansi_nested_runs[c].children;
    size_t length = strlen(source);
    bool heredoc = source[0] == 'c';
    const char *word = heredoc ? strchr(source, '\n') + 1 : source + 5;
    size_t word_length =
        heredoc ? (size_t)(strstr(word, "\nEOF") - word) : strlen(word);
    const char *opener = strstr(word, "$(printf child");
    size_t child_length = (size_t)(strchr(opener, ')') + 1 - opener);
    shell_source_substitution_scan_t scan = {0};
    scan.scope.heredoc = heredoc;
    scan.scope.suppress_process = heredoc;
    unsigned children = 0;
    size_t start, after;
    shell_source_substitution_kind_t kind;
    shell_source_scan_status_t status;
    while ((status = shell_source_next_word_expansion(word, word_length, &scan,
                                                      &start, &after, &kind)) ==
           SHELL_SOURCE_SCAN_FOUND) {
      CHECK(kind == SHELL_SOURCE_SUBST_COMMAND && scan.scope.conditional &&
            scan.scope.guard_start && scan.scope.guard_parent &&
            start == (size_t)(opener - word) && after == start + child_length);
      children++;
    }
    CHECK(status == SHELL_SOURCE_SCAN_DONE && !scan.scope_count &&
          !scan.has_ansi_nul && children == expected);
    CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
              SHELL_SOURCE_COMPLETE &&
          source_draft.prefix_length == length &&
          source_draft.header_count == 1 + expected);
    if (expected)
      CHECK(source_draft.headers[1].words[0].start ==
            (size_t)(strstr(source, "printf child") - source));
    shell_processed_commands_t processed = {0};
    CHECK(shell_process_commands(source, length, NULL, &processed) ==
          SHELL_PROCESS_OK);
    shell_processed_commands_free(&processed);
    for (unsigned supplied = 0; supplied < 2; ++supplied) {
      CHECK((supplied
                 ? shell_dep_graph_parse_with_fast(
                       source, length, "/workspace", &limits,
                       &source_draft.prefix, &source_graph)
                 : shell_dep_graph_parse(source, length, "/workspace", &limits,
                                         &source_graph)) == SHELL_DEP_OK);
      CHECK(shell_dep_graph_validate(&source_graph).valid);
      uint32_t outer = UINT32_MAX, child = UINT32_MAX, document = UINT32_MAX;
      unsigned commands = 0;
      for (uint32_t n = 0; n < source_graph.node_count; ++n) {
        const shell_dep_node_t *node = &source_graph.nodes[n];
        if (node->type == SHELL_NODE_DOC && node->doc.kind == SHELL_DOC_HEREDOC)
          document = n;
        if (node->type != SHELL_NODE_CMD)
          continue;
        commands++;
        if (node->cmd.tokens[0] == source)
          outer = n;
        else {
          CHECK(node->cmd.tokens[0] == strstr(source, "printf child") &&
                node->cmd.token_count == 2 && node->cmd.token_lens[0] == 6 &&
                node->cmd.token_lens[1] == 5);
          child = n;
        }
      }
      CHECK(commands == 1 + expected && outer != UINT32_MAX &&
            (child != UINT32_MAX) == (expected != 0));
      bool captured = false, stderr_route = false, stdout_route = false;
      for (uint32_t e = 0; e < source_graph.edge_count; ++e) {
        const shell_dep_edge_t *edge = &source_graph.edges[e];
        captured |= edge->type == SHELL_EDGE_SUBST && edge->from == child &&
                    edge->to == (heredoc ? document : outer) &&
                    edge->source_fd == 1 &&
                    edge->flags == SHELL_DEP_EDGE_FLAG_SUBST_SHELL_WORD;
        if (edge->type == SHELL_EDGE_WRITE && edge->from == child &&
            (edge->source_fd == 1 || edge->source_fd == 2)) {
          const shell_dep_node_t *target = &source_graph.nodes[edge->to];
          bool to_stderr =
              target->type == SHELL_NODE_FD && target->fd.number == 2;
          stderr_route |= edge->source_fd == 2 && to_stderr;
          stdout_route |= edge->source_fd == 1 && to_stderr;
        }
      }
      CHECK(captured ==
                (expected &&
                 !shellsplit_test_ansi_nested_runs[c].stdout_to_stderr) &&
            stdout_route ==
                (expected &&
                 shellsplit_test_ansi_nested_runs[c].stdout_to_stderr) &&
            stderr_route == (expected != 0));
    }
  }

  /* Three slashes expose the first child after ANSI decoding. Outside that
   * fragment two slashes expose the next child using ordinary shell rules.
   * Exercise restoration both within the parameter and after its close. */
  static const char *const restored[] = {
      "echo \"${v:-$'${w:-\\\\\\$(printf before)}'\\\\$(printf after)}\"",
      ("cat <<EOF\n${v#${u:-$'${w:-\\\\\\$(printf before)}\\0tail'"
       "\\\\$(printf after)}}\nEOF\n"),
      "echo \"${v#${u:-$'${w:-\\\\\\$(printf before)}'}}\" \\\\$(printf after)",
      "cat <<EOF\n${0#${0:+${0#$'$(printf before)'}}}$(printf after)\nEOF\n",
      "echo \"${0#${0:+$'<(printf before)'}}\" $(printf after)",
  };
  for (size_t c = 0; c < sizeof(restored) / sizeof(restored[0]); ++c) {
    const char *source = restored[c];
    size_t length = strlen(source);
    CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
              SHELL_SOURCE_COMPLETE &&
          source_draft.header_count == 3);
    CHECK(source_draft.headers[1].words[0].start ==
              (size_t)(strstr(source, "printf before") - source) &&
          source_draft.headers[2].words[0].start ==
              (size_t)(strstr(source, "printf after") - source));
    for (unsigned supplied = 0; supplied < 2; ++supplied) {
      CHECK((supplied
                 ? shell_dep_graph_parse_with_fast(
                       source, length, "/workspace", &limits,
                       &source_draft.prefix, &source_graph)
                 : shell_dep_graph_parse(source, length, "/workspace", &limits,
                                         &source_graph)) == SHELL_DEP_OK);
      unsigned commands = 0;
      for (uint32_t n = 0; n < source_graph.node_count; ++n)
        commands += source_graph.nodes[n].type == SHELL_NODE_CMD;
      CHECK(commands == 3 && shell_dep_graph_validate(&source_graph).valid);
    }
  }

  /* One unknown escape survives ANSI decoding unchanged. The child's own
   * double quote still protects its literal dollar: no grandchild exists. */
  static const char *const unchanged_children[] = {
      "echo \"${v:-$'$(echo \"\\$(printf child)\")'}\"",
      "cat <<EOF\n${v#${u:-$'$(echo \"\\$(printf child)\")\\0tail'}}\nEOF\n",
  };
  for (size_t c = 0;
       c < sizeof(unchanged_children) / sizeof(unchanged_children[0]); ++c) {
    const char *source = unchanged_children[c];
    size_t length = strlen(source);
    CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
              SHELL_SOURCE_COMPLETE &&
          source_draft.header_count == 2);
    for (unsigned supplied = 0; supplied < 2; ++supplied) {
      CHECK((supplied
                 ? shell_dep_graph_parse_with_fast(
                       source, length, "/workspace", &limits,
                       &source_draft.prefix, &source_graph)
                 : shell_dep_graph_parse(source, length, "/workspace", &limits,
                                         &source_graph)) == SHELL_DEP_OK);
      unsigned commands = 0;
      for (uint32_t n = 0; n < source_graph.node_count; ++n) {
        const shell_dep_node_t *node = &source_graph.nodes[n];
        if (node->type == SHELL_NODE_CMD) {
          commands++;
          CHECK(node->cmd.tokens[0] == source ||
                node->cmd.tokens[0] == strstr(source, "$(echo") + 2);
        }
      }
      CHECK(commands == 2 && shell_dep_graph_validate(&source_graph).valid);
    }
  }

#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  /* An outer ANSI-C pass checks its first-level child body once, including
   * all nested commands. It must not repeat that walk for each descendant. */
  for (unsigned form = 0; form < 4; ++form) {
    size_t previous = 0;
    bool heredoc = form >= 2, translated = (form & 1u) != 0;
    for (size_t depth = 4; depth <= 32; depth *= 2) {
      char word[4096];
      strcpy(word, heredoc ? "${v#${u:-$'" : "\"${v:-$'");
      size_t length = strlen(word), child_start = length;
      for (size_t d = 0; d < depth; ++d) {
        memcpy(word + length, "$(echo ", 7);
        length += 7;
      }
      memset(word + length, 'x', depth * 32);
      length += depth * 32;
      if (translated) {
        const char *literal = "\"\\\\$(printf child)\"";
        memcpy(word + length, literal, strlen(literal));
        length += strlen(literal);
      }
      memset(word + length, ')', depth);
      length += depth;
      size_t child_after = length;
      strcpy(word + length, heredoc ? "\\0tail'}}" : "'}\"");
      length += strlen(word + length);
      shell_source_substitution_scan_t scan = {0};
      scan.scope.heredoc = heredoc;
      scan.scope.suppress_process = heredoc;
      size_t start, after;
      shell_source_substitution_kind_t kind;
      shellsplit_test_source_scan_reset();
      shell_source_scan_status_t status = shell_source_next_word_expansion(
          word, length, &scan, &start, &after, &kind);
      if (translated) {
        CHECK(status == SHELL_SOURCE_SCAN_UNSUPPORTED && !scan.has_ansi_nul);
      } else {
        CHECK(status == SHELL_SOURCE_SCAN_FOUND &&
              kind == SHELL_SOURCE_SUBST_COMMAND && start == child_start &&
              after == child_after);
        CHECK(shell_source_next_word_expansion(word, length, &scan, &start,
                                               &after, &kind) ==
              SHELL_SOURCE_SCAN_DONE);
      }
      size_t work = shellsplit_test_source_scan_work();
      CHECK(work <= 32 * length + 512 &&
            (!previous || work <= 2 * previous + 1024));
      previous = work;
    }
  }
#endif
}

static void source_parameter_word_phases(void) {
  shell_dep_graph_t *ordinary = malloc(sizeof(*ordinary));
  CHECK(ordinary);
  for (size_t c = 0; c < sizeof(shellsplit_test_ansi_phase_cases) /
                             sizeof(shellsplit_test_ansi_phase_cases[0]);
       ++c) {
    const char *source = shellsplit_test_ansi_phase_cases[c].source;
    unsigned expected = shellsplit_test_ansi_phase_cases[c].children;
    char opener = shellsplit_test_ansi_phase_cases[c].kind;
    bool heredoc = source[0] == 'c';
    const char *word = heredoc ? strchr(source, '\n') + 1 : source + 5;
    size_t length = strlen(source);
    size_t word_length =
        heredoc ? (size_t)(strstr(word, "\nEOF") - word) : strlen(word);
    const char *body = strstr(source, "printf child");
    const char *closing = strchr(body, opener == '`' ? '`' : ')');
    shell_source_substitution_kind_t expected_kind =
        opener == '$'   ? SHELL_SOURCE_SUBST_COMMAND
        : opener == '`' ? SHELL_SOURCE_SUBST_BACKTICK
        : opener == '<' ? SHELL_SOURCE_SUBST_PROCESS_INPUT
                        : SHELL_SOURCE_SUBST_PROCESS_OUTPUT;
    shell_source_substitution_scan_t scan = {
        .scope = {.heredoc = heredoc, .suppress_process = heredoc}};
    size_t start, after;
    shell_source_substitution_kind_t kind;
    shell_source_scan_status_t status;
    unsigned children = 0;
    while ((status = shell_source_next_word_expansion(word, word_length, &scan,
                                                      &start, &after, &kind)) ==
           SHELL_SOURCE_SCAN_FOUND) {
      CHECK(kind == expected_kind && scan.scope.conditional &&
            scan.scope.guard_start &&
            word + start == body - (opener == '`' ? 1 : 2) &&
            word + after == closing + 1);
      children++;
    }
    if (status != SHELL_SOURCE_SCAN_DONE || scan.scope_count ||
        scan.has_ansi_nul || children != expected)
      fprintf(stderr, "parameter phase case %zu: status=%d children=%u: %s\n",
              c, status, children, source);
    CHECK(status == SHELL_SOURCE_SCAN_DONE && !scan.scope_count &&
          !scan.has_ansi_nul && children == expected);
    CHECK(!shell_tokenizer_has_unsupported_semantics(source, length) &&
          !source_inspected_unsupported_semantics(source, length));
    CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
              SHELL_SOURCE_COMPLETE &&
          source_draft.prefix_length == length &&
          source_draft.header_count == 1 + expected);
    uint32_t features = 0;
    for (uint32_t r = 0; r < source_draft.prefix.count; ++r)
      features |= source_draft.prefix.cmds[r].features;
    CHECK(((features & SHELL_FEAT_SUBSHELL) != 0) ==
              (expected && (opener == '$' || opener == '`')) &&
          ((features & SHELL_FEAT_PROCESS_SUB) != 0) ==
              (expected && (opener == '<' || opener == '>')));
    if (expected)
      CHECK(source_draft.headers[1].words[0].start == (size_t)(body - source) &&
            source_draft.headers[1].words[0].length == 6);
    shell_processed_commands_t processed = {0};
    CHECK(shell_process_commands(source, length, NULL, &processed) ==
              SHELL_PROCESS_OK &&
          processed.command_count == 1);
    shell_processed_commands_free(&processed);
    CHECK(shell_dep_graph_parse(source, length, "/workspace", &limits,
                                ordinary) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_parse_with_fast(source, length, "/workspace", &limits,
                                          &source_draft.prefix,
                                          &source_graph) == SHELL_DEP_OK);
    CHECK(shellsplit_test_graph_equal(ordinary, &source_graph) &&
          shell_dep_graph_validate(&source_graph).valid);
    unsigned commands = 0;
    uint32_t child = UINT32_MAX;
    for (uint32_t n = 0; n < source_graph.node_count; ++n) {
      const shell_dep_node_t *node = &source_graph.nodes[n];
      if (node->type == SHELL_NODE_CMD) {
        commands++;
        if (node->cmd.tokens[0] == body) {
          child = n;
          CHECK(node->cmd.token_count == 2 && node->cmd.token_lens[0] == 6 &&
                node->cmd.token_lens[1] == 5 &&
                node->cmd.tokens[1] == body + 7);
        }
      }
    }
    CHECK(commands == 1 + expected && (child != UINT32_MAX) == (expected != 0));
    bool captured = false, stderr_route = false;
    for (uint32_t e = 0; e < source_graph.edge_count; ++e) {
      const shell_dep_edge_t *edge = &source_graph.edges[e];
      if (edge->from != child)
        continue;
      if (edge->type == SHELL_EDGE_SUBST) {
        captured = true;
        const shell_dep_node_t *target = &source_graph.nodes[edge->to];
        CHECK(edge->source_fd == 1 &&
              edge->flags ==
                  (opener == '<' ? 0 : SHELL_DEP_EDGE_FLAG_SUBST_SHELL_WORD));
        CHECK(heredoc ? target->type == SHELL_NODE_DOC &&
                            target->doc.kind == SHELL_DOC_HEREDOC
                      : target->type == SHELL_NODE_CMD &&
                            target->cmd.tokens[0] == source);
      }
      if (edge->type == SHELL_EDGE_WRITE && edge->source_fd == 2) {
        const shell_dep_node_t *target = &source_graph.nodes[edge->to];
        stderr_route |= target->type == SHELL_NODE_FD && target->fd.number == 2;
      }
    }
    CHECK(captured == shellsplit_test_ansi_phase_cases[c].captured_stdout &&
          stderr_route == (expected != 0));
  }
  free(ordinary);
  static const char *const received[] = {
      "echo before; cat <<EOF\n${0#${0:+${0#$'$(printf child)'}}}\nEOF\n",
      ("echo before; cat <<EOF\n${0#${0:+${0#$'$(printf "
       "child)\\0tail'}}}\nEOF\n"),
      "echo before; echo \"${0#${0:+$'<(printf child)'}}\"",
      "echo before; echo \"${0#${0:+$'$'\"\"(printf child >&2)}}\"",
      "echo before; cat <<EOF\n${0#\"${0:+${0#$'$(printf child "
      ">&2)'}}\"}\nEOF\n",
      "echo before; cat <<EOF\n${0:+${0#${0:+$'$(printf child "
      ">&2)'}}}\nEOF\n",
      "echo before; cat <<EOF\n${0:+\"${0#${0:+$'$(printf child "
      ">&2)'}}\"}\nEOF\n",
      "echo before; cat <<EOF\n${0:+\"${0#\"${0:+$'$(printf child "
      ">&2)'}\"}\"}\nEOF\n",
      ("echo before; cat <<EOF\n${0:+\"${0#${0:+$'$(printf literal "
       ">&2)'}}\"}${0#${0:+${0#$'$(printf child >&2)'}}}\nEOF\n"),
      ("echo before; cat <<EOF\n${0:+${0#${0:+$'$(printf literal "
       ">&2)'}}}${0#${0:+${0#$'$(printf child >&2)'}}}\nEOF\n"),
  };
  for (size_t c = 0; c < sizeof(received) / sizeof(received[0]); ++c) {
    for (size_t cut = 0; cut <= strlen(received[c]); ++cut) {
      shell_source_status_t status =
          shell_parse_draft(received[c], cut, NULL, &source_draft);
      CHECK(status == SHELL_SOURCE_COMPLETE ||
            status == SHELL_SOURCE_INCOMPLETE);
      if (source_draft.prefix_length) {
        shell_parse_result_t fast;
        CHECK(shell_parse_fast(received[c], source_draft.prefix_length, NULL,
                               &fast) == SHELL_OK &&
              shellsplit_test_parse_equal(&fast, &source_draft.prefix));
      }
    }
  }
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  /* The reset at each heredoc pattern must use the saved local phase rather
   * than search increasingly deep ancestors for a preceding explicit quote. */
  {
    size_t previous = 0;
    for (size_t depth = 4; depth * 2 + 1 <= SHELL_MAX_SUBCOMMANDS; depth *= 2) {
      char word[4096];
      strcpy(word, "${0:+\"");
      size_t length = strlen(word);
      for (size_t d = 0; d < depth; ++d) {
        memcpy(word + length, "${0#${0:+", 9);
        length += 9;
      }
      const char *literal = "$'$(printf child >&2)\\0tail'";
      memcpy(word + length, literal, strlen(literal));
      length += strlen(literal);
      for (size_t d = 0; d < depth; ++d) {
        memcpy(word + length, "}}", 2);
        length += 2;
      }
      memcpy(word + length, "\"}", 2);
      length += 2;
      shell_source_substitution_scan_t scan = {
          .scope = {.heredoc = true, .suppress_process = true}};
      size_t start, after;
      shell_source_substitution_kind_t kind;
      shellsplit_test_source_scan_reset();
      CHECK(shell_source_next_word_expansion(word, length, &scan, &start,
                                             &after,
                                             &kind) == SHELL_SOURCE_SCAN_DONE &&
            !scan.scope_count && !scan.has_ansi_nul);
      size_t work = shellsplit_test_source_scan_work();
      CHECK(work <= 64 * length + 1024 &&
            (!previous || work <= 2 * previous + 1024));
      previous = work;
    }
  }
  /* Grow both nested phase transitions and escaped opener runs. Stack saved
   * phase state must not require an ancestor search or a suffix reparse. */
  for (unsigned form = 0; form < 4; ++form) {
    size_t previous = 0;
    for (size_t depth = 4; depth * 2 + 1 <= SHELL_MAX_SUBCOMMANDS; depth *= 2) {
      char word[4096];
      size_t length = 0;
      for (size_t d = 0; d < depth; ++d) {
        memcpy(word + length, "${0#${0:+", 9);
        length += 9;
      }
      const char *pattern = "${0#$'";
      memcpy(word + length, pattern, strlen(pattern));
      length += strlen(pattern);
      memset(word + length, '\\', depth * 4 + (form & 1u ? 2 : 3));
      length += depth * 4 + (form & 1u ? 2 : 3);
      size_t child = length;
      const char *command =
          form >= 2 ? "<(printf child >&2)" : "$(printf child >&2)";
      memcpy(word + length, command, strlen(command));
      length += strlen(command);
      size_t child_after = length;
      memcpy(word + length, "\\0tail'}", 8);
      length += 8;
      for (size_t d = 0; d < depth; ++d) {
        memcpy(word + length, "}}", 2);
        length += 2;
      }
      shell_source_substitution_scan_t scan = {
          .scope = {.heredoc = true, .suppress_process = true}};
      size_t start, after;
      shell_source_substitution_kind_t kind;
      shellsplit_test_source_scan_reset();
      shell_source_scan_status_t status = shell_source_next_word_expansion(
          word, length, &scan, &start, &after, &kind);
      if (!(form & 1u)) {
        CHECK(status == SHELL_SOURCE_SCAN_FOUND && start == child &&
              after == child_after &&
              kind == (form >= 2 ? SHELL_SOURCE_SUBST_PROCESS_INPUT
                                 : SHELL_SOURCE_SUBST_COMMAND));
        status = shell_source_next_word_expansion(word, length, &scan, &start,
                                                  &after, &kind);
      }
      CHECK(status == SHELL_SOURCE_SCAN_DONE && !scan.has_ansi_nul &&
            !scan.scope_count);
      size_t work = shellsplit_test_source_scan_work();
      CHECK(work <= 64 * length + 1024 &&
            (!previous || work <= 2 * previous + 1024));
      previous = work;
    }
  }
  /* Harmless escapes and quoted process-looking text must not trigger a
   * child-body rescan for each surrounding byte. Repeated quotes restore the
   * context of the one real child. Framing and semantic consumers stay linear.
   */
  for (unsigned form = 0; form < 8; ++form) {
    size_t previous[4] = {0};
    bool heredoc = (form & 2u) != 0;
    for (size_t count = 16; count <= 256; count *= 2) {
      char source[16384];
      const char *prefix =
          heredoc ? "cat <<EOF\n${0#${0:+${0#$'" : "echo \"${0#${0:+$'";
      size_t length = strlen(prefix);
      memcpy(source, prefix, length);
      for (unsigned side = 0; side < 2; ++side) {
        for (size_t i = 0; i < count; ++i) {
          const char *data =
              form & 4u ? "\"<(literal)>(literal)\"" : "\\n\\t\\x61";
          memcpy(source + length, data, strlen(data));
          length += strlen(data);
        }
        if (!side) {
          const char *child =
              form & 1u ? "`printf child >&2`" : "$(printf child >&2)";
          memcpy(source + length, child, strlen(child));
          length += strlen(child);
        }
      }
      const char *suffix = heredoc ? "\\0tail'}}}\nEOF\n" : "'}}\"";
      memcpy(source + length, suffix, strlen(suffix));
      length += strlen(suffix);
      for (unsigned operation = 0; operation < 4; ++operation) {
        shellsplit_test_source_scan_reset();
        if (operation == 0) {
          shell_parse_result_t fast;
          CHECK(shell_parse_fast(source, length, NULL, &fast) == SHELL_OK);
        } else if (operation == 1) {
          CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
                    SHELL_SOURCE_COMPLETE &&
                source_draft.header_count == 2);
        } else if (operation == 2) {
          shell_processed_commands_t processed = {0};
          CHECK(shell_process_commands(source, length, NULL, &processed) ==
                SHELL_PROCESS_OK);
          shell_processed_commands_free(&processed);
        } else {
          CHECK(shell_dep_graph_parse(source, length, "/workspace", &limits,
                                      &source_graph) == SHELL_DEP_OK);
        }
        size_t work = shellsplit_test_source_scan_work();
        CHECK(work <= 128 * length + 4096 &&
              (!previous[operation] || work <= 2 * previous[operation] + 4096));
        previous[operation] = work;
      }
    }
  }
  /* Empty quote chains are transparent only in shell double-quoted defaults.
   * Ordinary-word and heredoc boundaries stay literal with the same linear
   * traversal, including quote pairs containing only a continuation. */
  for (unsigned form = 0; form < 4; ++form) {
    const char *source_prefixes[] = {"echo \"${0:+$'$'", "echo \"${0#${0:+$'$'",
                                     "cat <<EOF\n${0#${0:+$'$'",
                                     "cat <<EOF\n${0#\"${0:+$'$'"};
    const char *suffixes[] = {"(printf child >&2)}\"", "(printf child >&2)}}\"",
                              "(printf child >&2)}}\nEOF\n",
                              "(printf child >&2)}\"}\nEOF\n"};
    size_t previous[4] = {0};
    for (size_t count = 16; count <= 256; count *= 2) {
      char source[8192];
      size_t length = strlen(source_prefixes[form]);
      memcpy(source, source_prefixes[form], length);
      for (size_t i = 0; i < count; ++i) {
        const char *pair = i & 1u ? "\"\"" : "\"\\\n\"";
        memcpy(source + length, pair, strlen(pair));
        length += strlen(pair);
      }
      memcpy(source + length, suffixes[form], strlen(suffixes[form]));
      length += strlen(suffixes[form]);
      for (unsigned operation = 0; operation < 4; ++operation) {
        shellsplit_test_source_scan_reset();
        if (operation == 0) {
          shell_parse_result_t fast;
          CHECK(shell_parse_fast(source, length, NULL, &fast) == SHELL_OK);
        } else if (operation == 1) {
          CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
                    (form ? SHELL_SOURCE_COMPLETE : SHELL_SOURCE_UNSUPPORTED) &&
                source_draft.header_count == 1 &&
                (form ? source_draft.prefix_length == length
                      : !source_draft.prefix_length &&
                            !source_draft.prefix.count));
        } else if (operation == 2) {
          shell_processed_commands_t processed = {0};
          CHECK(shell_process_commands(source, length, NULL, &processed) ==
                    (form ? SHELL_PROCESS_OK : SHELL_PROCESS_EPARSE) &&
                (form ? processed.command_count == 1
                      : !processed.commands && !processed.command_count));
          shell_processed_commands_free(&processed);
        } else {
          CHECK(shell_dep_graph_parse(source, length, "/workspace", &limits,
                                      &source_graph) ==
                (form ? SHELL_DEP_OK : SHELL_DEP_EPARSE));
          if (form) {
            unsigned commands = 0;
            for (uint32_t n = 0; n < source_graph.node_count; ++n)
              commands += source_graph.nodes[n].type == SHELL_NODE_CMD;
            CHECK(commands == 1 &&
                  shell_dep_graph_validate(&source_graph).valid);
          } else {
            CHECK(!source_graph.node_count && !source_graph.edge_count);
          }
        }
        size_t work = shellsplit_test_source_scan_work();
        CHECK(work <= 128 * length + 4096 &&
              (!previous[operation] || work <= 2 * previous[operation] + 4096));
        previous[operation] = work;
      }
    }
  }
  /* Quoted heredoc patterns and their unquoted siblings restore phase state
   * at each scope pop. A wider word must not trigger ancestor searches. */
  {
    size_t previous = 0;
    for (size_t count = 16; count <= 128; count *= 2) {
      char word[16384];
      size_t length = 0;
      for (size_t i = 0; i < count; ++i) {
        const char *operand =
            i & 1u ? "${0#${0:+${0#$'$(printf child >&2)'}}}"
                   : "${0#\"${0:+${0#$'$(printf literal >&2)'}}\"}";
        memcpy(word + length, operand, strlen(operand));
        length += strlen(operand);
      }
      shell_source_substitution_scan_t scan = {
          .scope = {.heredoc = true, .suppress_process = true}};
      size_t start, after;
      unsigned children = 0;
      shell_source_substitution_kind_t kind;
      shell_source_scan_status_t status;
      shellsplit_test_source_scan_reset();
      while ((status = shell_source_next_word_expansion(
                  word, length, &scan, &start, &after, &kind)) ==
             SHELL_SOURCE_SCAN_FOUND) {
        CHECK(kind == SHELL_SOURCE_SUBST_COMMAND &&
              after - start == strlen("$(printf child >&2)") &&
              !memcmp(word + start, "$(printf child >&2)", after - start));
        children++;
      }
      CHECK(status == SHELL_SOURCE_SCAN_DONE && !scan.scope_count &&
            children == count / 2);
      size_t work = shellsplit_test_source_scan_work();
      CHECK(work <= 64 * length + 1024 &&
            (!previous || work <= 2 * previous + 1024));
      previous = work;
    }
  }
  /* A heredoc word followed by a pattern establishes a literal subtree.
   * Growing later word/pattern pairs must neither reactivate the child nor
   * search the ancestor stack to rediscover the original heredoc. */
  {
    size_t previous = 0;
    for (size_t depth = 2; depth * 2 + 2 <= SHELL_MAX_SUBCOMMANDS; depth *= 2) {
      char word[8192];
      size_t length = 0;
      memcpy(word + length, "${0:+", 5);
      length += 5;
      for (size_t d = 0; d < depth; ++d) {
        memcpy(word + length, "${0#${0:+", 9);
        length += 9;
      }
      const char *literal = "$'$(printf child >&2)\\0tail'";
      memcpy(word + length, literal, strlen(literal));
      length += strlen(literal);
      for (size_t d = 0; d < depth; ++d) {
        memcpy(word + length, "}}", 2);
        length += 2;
      }
      word[length++] = '}';
      shell_source_substitution_scan_t scan = {
          .scope = {.heredoc = true, .suppress_process = true}};
      size_t start, after;
      shell_source_substitution_kind_t kind;
      shellsplit_test_source_scan_reset();
      CHECK(shell_source_next_word_expansion(word, length, &scan, &start,
                                             &after,
                                             &kind) == SHELL_SOURCE_SCAN_DONE &&
            !scan.scope_count && !scan.has_ansi_nul);
      size_t work = shellsplit_test_source_scan_work();
      CHECK(work <= 64 * length + 1024 &&
            (!previous || work <= 2 * previous + 1024));
      previous = work;
    }
  }
  /* Empty translated fragments preserve the preceding effective byte. Growing
   * a chain must remain a forward walk, including fragment-local NUL tails. */
  for (unsigned nul = 0; nul < 2; ++nul) {
    size_t previous[4] = {0};
    for (size_t count = 16; count <= 256; count *= 2) {
      char source[8192];
      const char *prefix =
          nul ? "cat <<EOF\n${0#${0:+$'$'" : "echo \"${0:+$'$'";
      size_t length = strlen(prefix);
      memcpy(source, prefix, length);
      const char *empty = nul ? "$'\\0tail'" : "$''";
      for (size_t i = 0; i < count; ++i) {
        memcpy(source + length, empty, strlen(empty));
        length += strlen(empty);
      }
      const char *suffix =
          nul ? "(printf child >&2)}}\nEOF\n" : "(printf child >&2)}\"";
      memcpy(source + length, suffix, strlen(suffix));
      length += strlen(suffix);
      for (unsigned operation = 0; operation < 4; ++operation) {
        shellsplit_test_source_scan_reset();
        if (operation == 0) {
          shell_parse_result_t fast;
          CHECK(shell_parse_fast(source, length, NULL, &fast) == SHELL_OK);
        } else if (operation == 1) {
          CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
                    SHELL_SOURCE_UNSUPPORTED &&
                !source_draft.prefix_length && !source_draft.prefix.count);
        } else if (operation == 2) {
          shell_processed_commands_t processed = {0};
          CHECK(shell_process_commands(source, length, NULL, &processed) ==
                    SHELL_PROCESS_EPARSE &&
                !processed.commands && !processed.command_count);
          shell_processed_commands_free(&processed);
        } else {
          CHECK(shell_dep_graph_parse(source, length, "/workspace", &limits,
                                      &source_graph) == SHELL_DEP_EPARSE);
          CHECK(!source_graph.node_count && !source_graph.edge_count);
        }
        size_t work = shellsplit_test_source_scan_work();
        CHECK(work <= 128 * length + 4096 &&
              (!previous[operation] || work <= 2 * previous[operation] + 4096));
        previous[operation] = work;
      }
    }
  }
#endif
}

typedef struct {
  const char *argument, *path;
  unsigned calls;
} source_word_byte_resolution_t;

/* All allocating adapters own the same operation-sized temporary arena. This
 * checks their public signatures, successful cleanup, and failed publication.
 */
static void source_allocating_adapter(const char *source, size_t length,
                                      unsigned api, bool fail) {
  switch (api) {
  case 0: {
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(source, length, &commands, &count) ==
          (fail ? SHELL_TOKENIZE_ENOMEM : SHELL_TOKENIZE_OK));
    CHECK(fail ? !commands && !count : commands && count);
    shell_commands_free(commands, count);
    break;
  }
  case 1: {
    shell_processed_commands_t commands = {0};
    CHECK(shell_process_commands(source, length, NULL, &commands) ==
          (fail ? SHELL_PROCESS_ENOMEM : SHELL_PROCESS_OK));
    CHECK(fail ? !commands.commands && !commands.command_count
               : commands.commands && commands.command_count);
    shell_processed_commands_free(&commands);
    break;
  }
  case 2: {
    shell_command_info_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_process_command(source, length, NULL, &commands, &count) ==
          (fail ? SHELL_PROCESS_ENOMEM : SHELL_PROCESS_OK));
    CHECK(fail ? !commands && !count : commands && count);
    shell_command_infos_free(commands, count);
    break;
  }
  case 3: {
    shell_abstract_command_t *command = NULL;
    CHECK(shell_abstract_command_parse(source, length, &command) ==
          (fail ? SHELL_ABSTRACT_ENOMEM : SHELL_ABSTRACT_OK));
    CHECK(fail ? !command : command != NULL);
    shell_abstract_command_free(command);
    break;
  }
  case 4: {
    shell_transformed_command_t **commands = NULL;
    size_t count = 0;
    CHECK(
        shell_transform_command_line(source, length, NULL, &commands, &count) ==
        (fail ? SHELL_TRANSFORM_ENOMEM : SHELL_TRANSFORM_OK));
    CHECK(fail ? !commands && !count : commands && count);
    shell_transformed_command_list_free(commands, count);
    break;
  }
  default: {
    shell_netstring_buffer_t sequence = {0};
    shell_netstring_buffer_t type = {0};
    size_t count = 0;
    bool features = false;
    shell_process_status_t status;
    if (api == 5)
      status = shell_build_netargv_sequence_buffer(
          source, length, NULL, &sequence, &count, &features);
    else if (api == 6)
      status = shell_build_command_netseq_buffer(source, length, NULL,
                                                 &sequence, &count);
    else if (api == 7)
      status = shell_build_type_netseq_buffer(source, length, NULL, &sequence,
                                              &count);
    else
      status = shell_build_anomaly_netseqs_buffer(source, length, NULL,
                                                  &sequence, &type, &count);
    CHECK(status == (fail ? SHELL_PROCESS_ENOMEM : SHELL_PROCESS_OK));
    CHECK(fail ? !sequence.data && !sequence.length && !count
               : sequence.data && count);
    if (api == 8)
      CHECK(fail ? !type.data && !type.length : type.data != NULL);
    shell_netstring_buffer_free(&sequence);
    shell_netstring_buffer_free(&type);
  }
  }
}

#ifdef SHELLSPLIT_TEST_ALLOCATOR
/* Allocation failure is not a grammar decision. Exercise failures on both
 * accepted and rejected received source, then immediately reuse the same
 * source, scratch and output storage. Exact byte spans ensure that a failed
 * traversal cannot rely on a terminating NUL or a readable suffix. */
static void source_failure_retry(void) {
  static const struct {
    const char *source;
    shell_source_status_t draft_status;
    shell_error_t strict_status;
  } cases[] = {
      {"echo $(echo $(cat <<'EOF'\nalpha\nEOF\n))", SHELL_SOURCE_COMPLETE,
       SHELL_OK},
      {"echo before; echo $(echo $(cat <<'EOF'\nalpha\nEOF\n))\"",
       SHELL_SOURCE_INCOMPLETE, SHELL_EPARSE},
      {"echo before; echo $(echo $(cat <<'EOF'\nalpha\nEOF\n)); |",
       SHELL_SOURCE_INVALID, SHELL_EPARSE},
      {"echo $(echo $(echo x |))", SHELL_SOURCE_INVALID, SHELL_EPARSE},
      {"echo $(echo $(echo a[1+2]=x))", SHELL_SOURCE_COMPLETE, SHELL_OK},
      {"echo before; if :; then echo $(echo $(echo x))",
       SHELL_SOURCE_INCOMPLETE, SHELL_EPARSE},
      {"echo $(echo $([[ x == x ]] && echo hi))", SHELL_SOURCE_COMPLETE,
       SHELL_OK},
      {"echo $(echo $(case x in x) :;; esac))", SHELL_SOURCE_COMPLETE,
       SHELL_OK},
      {"echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $("
       "echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $("
       "cat <<'EOF'\nalpha\nEOF\n))))))))))))))))",
       SHELL_SOURCE_COMPLETE, SHELL_OK},
  };
  static shell_source_result_t expected;
  size_t fast_faults = 0, draft_faults = 0, tokenizer_faults = 0;
  for (size_t c = 0; c < sizeof(cases) / sizeof(*cases); ++c) {
    const size_t length = strlen(cases[c].source);
    char *source = malloc(length);
    size_t scratch_size;
    CHECK(source && shell_source_workspace_size(length, &scratch_size));
    unsigned char *scratch = malloc(scratch_size + 1);
    CHECK(scratch);
    memcpy(source, cases[c].source, length);
    shell_limits_t bounded = SHELL_LIMITS_DEFAULT;
    bounded.workspace = scratch + 1; /* No alignment requirement. */
    bounded.workspace_size = scratch_size;
    for (unsigned strict = 0; strict <= 1; ++strict) {
      bounded.strict_mode = strict != 0;
      shell_parse_result_t first, result;
      shellsplit_test_alloc_reset();
      shell_error_t initial =
          shell_parse_fast(source, length, &bounded, &first);
      size_t allocations = shellsplit_test_alloc_count();
      if (strict)
        CHECK(initial == cases[c].strict_status);
      for (size_t f = 1; f <= allocations; ++f) {
        memset(&result, 0xa5, sizeof(result));
        shellsplit_test_alloc_fail_at(f);
        CHECK(shell_parse_fast(source, length, &bounded, &result) ==
              SHELL_ENOMEM);
        CHECK(result.status == SHELL_STATUS_ERROR && !result.count &&
              !result.group_count && !result.case_clause_count);
        shellsplit_test_alloc_reset();
        CHECK(shell_parse_fast(source, length, &bounded, &result) == initial);
        CHECK(shellsplit_test_parse_equal(&first, &result));
        CHECK(!memcmp(source, cases[c].source, length));
        ++fast_faults;
      }
    }
    shellsplit_test_alloc_reset();
    CHECK(shell_parse_draft(source, length, &bounded, &expected) ==
          cases[c].draft_status);
    size_t allocations = shellsplit_test_alloc_count();
    for (size_t f = 1; f <= allocations; ++f) {
      memset(&source_draft, 0xa5, sizeof(source_draft));
      shellsplit_test_alloc_fail_at(f);
      CHECK(shell_parse_draft(source, length, &bounded, &source_draft) ==
            SHELL_SOURCE_TRUNCATED);
      CHECK(!source_draft.prefix_length && !source_draft.tail_start &&
            !source_draft.prefix.count && !source_draft.prefix.group_count &&
            !source_draft.prefix.case_clause_count &&
            source_draft.invalid_at == UINT32_MAX &&
            source_draft.header_count <= SHELL_SOURCE_MAX_HEADERS);
      for (uint32_t h = 0; h < source_draft.header_count; ++h)
        CHECK(!source_draft.headers[h].complete);
      shellsplit_test_alloc_reset();
      CHECK(shell_parse_draft(source, length, &bounded, &source_draft) ==
            cases[c].draft_status);
      CHECK(
          source_draft.prefix_length == expected.prefix_length &&
          source_draft.tail_start == expected.tail_start &&
          source_draft.invalid_at == expected.invalid_at &&
          source_draft.incomplete_at == expected.incomplete_at &&
          source_draft.need == expected.need &&
          source_draft.header_count == expected.header_count &&
          source_draft.redirect_count == expected.redirect_count &&
          source_draft.heredoc_count == expected.heredoc_count &&
          shellsplit_test_parse_equal(&source_draft.prefix, &expected.prefix));
      for (uint32_t h = 0; h < expected.header_count; ++h)
        CHECK(shellsplit_test_header_equal(&source_draft.headers[h],
                                           &expected.headers[h]));
      for (uint32_t r = 0; r < expected.redirect_count; ++r)
        CHECK(shellsplit_test_redirect_equal(&source_draft.redirects[r],
                                             &expected.redirects[r]));
      for (uint32_t d = 0; d < expected.heredoc_count; ++d)
        CHECK(shellsplit_test_heredoc_equal(&source_draft.heredocs[d],
                                            &expected.heredocs[d]));
      CHECK(!memcmp(source, cases[c].source, length));
      ++draft_faults;
    }
    shell_command_t *commands = NULL;
    size_t count = 0;
    shellsplit_test_alloc_reset();
    shell_tokenize_status_t initial =
        shell_tokenize_commands(source, length, &commands, &count);
    allocations = shellsplit_test_alloc_count();
    const size_t expected_count = count;
    shell_commands_free(commands, count);
    for (size_t f = 1; f <= allocations; ++f) {
      commands = NULL;
      count = SIZE_MAX;
      shellsplit_test_alloc_fail_at(f);
      CHECK(shell_tokenize_commands(source, length, &commands, &count) ==
            SHELL_TOKENIZE_ENOMEM);
      CHECK(!commands && !count);
      shellsplit_test_alloc_reset();
      CHECK(shell_tokenize_commands(source, length, &commands, &count) ==
            initial);
      CHECK(count == expected_count);
      shell_commands_free(commands, count);
      CHECK(!memcmp(source, cases[c].source, length));
      ++tokenizer_faults;
    }
    free(scratch);
    free(source);
  }
  /* A long sequence of assignment words exercises the allocating feature
   * analysis traversal in the fast parser, not merely the draft walker. */
  static const char unit[] = "a=(x) b=(${v:-\"x\"}${w:-\"y\"} z) ";
  const size_t unit_length = sizeof(unit) - 1;
  const size_t length = 256 * unit_length;
  char *source = malloc(length);
  CHECK(source);
  for (size_t i = 0; i < length; i += unit_length)
    memcpy(source + i, unit, unit_length);
  shell_limits_t bounded = SHELL_LIMITS_DEFAULT;
  bounded.strict_mode = true;
  shell_parse_result_t first, result;
  shellsplit_test_alloc_reset();
  CHECK(shell_parse_fast(source, length, &bounded, &first) == SHELL_OK);
  const size_t allocations = shellsplit_test_alloc_count();
  CHECK(allocations);
  for (size_t f = 1; f <= allocations; ++f) {
    memset(&result, 0xa5, sizeof(result));
    shellsplit_test_alloc_fail_at(f);
    CHECK(shell_parse_fast(source, length, &bounded, &result) == SHELL_ENOMEM);
    CHECK(result.status == SHELL_STATUS_ERROR && !result.count &&
          !result.group_count && !result.case_clause_count);
    shellsplit_test_alloc_reset();
    CHECK(shell_parse_fast(source, length, &bounded, &result) == SHELL_OK);
    CHECK(shellsplit_test_parse_equal(&first, &result));
    for (size_t i = 0; i < length; i += unit_length)
      CHECK(!memcmp(source + i, unit, unit_length));
    ++fast_faults;
  }
  free(source);
  printf("Allocation-failure retries: %zu fast, %zu draft, %zu tokenizer\n",
         fast_faults, draft_faults, tokenizer_faults);
  CHECK(fast_faults && draft_faults && tokenizer_faults);
  shellsplit_test_alloc_reset();
}
#endif

static void source_capacity_and_work(void) {
  char source[16384];
  size_t length = 0;
  for (unsigned h = 0; h <= SHELL_SOURCE_MAX_HEADERS; h++) {
    memcpy(source + length, "echo x;", 7);
    length += 7;
  }
  CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
        SHELL_SOURCE_TRUNCATED);
  CHECK(!source_draft.prefix_length && !source_draft.prefix.count);
  length = strlen("echo before; echo `");
  memcpy(source, "echo before; echo `", length);
  for (unsigned h = 0; h < SHELL_SOURCE_MAX_HEADERS; h++) {
    memcpy(source + length, "echo x;", 7);
    length += 7;
  }
  CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
        SHELL_SOURCE_TRUNCATED);
  CHECK(!source_draft.prefix_length && !source_draft.prefix.count);
#ifdef SHELLSPLIT_TEST_ALLOCATOR
  /* A draft whose frames fit the entry's frame buffer takes no heap
   * storage. */
  static const char no_alloc[] = "cat >target 2>&\"1\" <<'EOF'\nalpha\nEOF\n";
  shellsplit_test_alloc_fail_at(1);
  CHECK(shell_parse_draft(no_alloc, sizeof(no_alloc) - 1, NULL,
                          &source_draft) == SHELL_SOURCE_COMPLETE);
  CHECK(shellsplit_test_alloc_count() == 0);
  shellsplit_test_alloc_reset();
  /* Each nested body adds a collector frame beyond the frame buffer, so
   * this draft takes a heap block. Failing it truncates atomically. */
  static const char traversal_source[] =
      "echo $(echo $(cat <<'EOF'\nalpha\nEOF\n))";
  shellsplit_test_alloc_reset();
  CHECK(shell_parse_draft(traversal_source, sizeof(traversal_source) - 1, NULL,
                          &source_draft) == SHELL_SOURCE_COMPLETE);
  size_t traversal_allocations = shellsplit_test_alloc_count();
  shellsplit_test_alloc_reset();
  CHECK(traversal_allocations != 0);
  for (size_t fail_at = 1; fail_at <= traversal_allocations; ++fail_at) {
    shellsplit_test_alloc_fail_at(fail_at);
    CHECK(shell_parse_draft(traversal_source, sizeof(traversal_source) - 1,
                            NULL, &source_draft) == SHELL_SOURCE_TRUNCATED);
    CHECK(source_draft.prefix_length == 0 && source_draft.prefix.count == 0);
    shellsplit_test_alloc_reset();
  }
#endif
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  size_t selector_work[2] = {0}, candidate_work = 0;
  for (size_t padding = 128; padding <= 4096; padding *= 2) {
    static const char selector[] = "echo before; echo ${#";
    length = sizeof(selector) - 1;
    memcpy(source, selector, length);
    memset(source + length, 'x', padding);
    length += padding;
    source[length++] = '\\';
    for (unsigned complete = 0; complete < 2; complete++) {
      if (complete) {
        source[length++] = '\n';
        source[length++] = '}';
      }
      shellsplit_test_source_scan_reset();
      CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
            (complete ? SHELL_SOURCE_COMPLETE : SHELL_SOURCE_INCOMPLETE));
      size_t work = shellsplit_test_source_scan_work();
      CHECK(work >= padding);
      CHECK(!selector_work[complete] || work <= selector_work[complete] * 3);
      selector_work[complete] = work;
    }
    /* An unconfirmed line may itself contain a closed substitution. Its
     * increasingly long literal tail must not be repeatedly reclassified. */
    static const char opening[] = "echo before; cat <<`x`";
    length = sizeof(opening) - 1;
    memcpy(source, opening, length);
    memset(source + length, 'y', padding);
    length += padding;
    source[length++] = '\n';
    memcpy(source + length, "`x`", 3);
    length += 3;
    memset(source + length, 'y', padding - 1);
    length += padding - 1;
    shellsplit_test_source_scan_reset();
    CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
          SHELL_SOURCE_INCOMPLETE);
    CHECK(source_draft.header_count == 2 &&
          source_draft.heredocs[0].delimiter_prefix);
    size_t work = shellsplit_test_source_scan_work();
    CHECK(!candidate_work || work <= candidate_work * 3);
    candidate_work = work;
  }
  size_t previous_domain_work = 0;
  for (unsigned repetitions = 32; repetitions <= 128; repetitions *= 2) {
    static const char piece[] = "日本 $((1)) ${value:1} 語 ";
    length = strlen("cat <<EOF\n");
    memcpy(source, "cat <<EOF\n", length);
    for (unsigned i = 0; i < repetitions; i++) {
      memcpy(source + length, piece, sizeof(piece) - 1);
      length += sizeof(piece) - 1;
    }
    memcpy(source + length, "\nEOF\n", 5);
    length += 5;
    shellsplit_test_source_scan_reset();
    CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
          SHELL_SOURCE_COMPLETE);
    size_t work = shellsplit_test_source_scan_work();
    CHECK(!previous_domain_work || work <= previous_domain_work * 3);
    previous_domain_work = work;
  }
  /* Nested unfinished parentheses share one received backtick boundary. The
   * long body is visited a bounded number of times, not once per ancestor. */
  for (unsigned depth = 4; depth <= 32; depth *= 2) {
    length = 0;
    for (unsigned d = 0; d < depth; d++) {
      memcpy(source + length, "echo $(", 7);
      length += 7;
    }
    memcpy(source + length, "echo `printf ", 13);
    length += 13;
    size_t leaf = length;
    memset(source + length, 'x', 1024);
    length += 1024;
    shellsplit_test_source_scan_reset();
    shellsplit_test_delimiter_watch(source + leaf, 1024);
    CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
          SHELL_SOURCE_INCOMPLETE);
    CHECK(source_draft.header_count == depth + 2);
    CHECK(shellsplit_test_delimiter_work() <= 8 * 1024);
  }
  for (unsigned depth = 4; depth <= 32; depth *= 2) {
    length = 0;
    for (unsigned d = 0; d < depth; d++) {
      memcpy(source + length, "echo $(", 7);
      length += 7;
    }
    size_t leaf = length;
    memset(source + length, 'x', 1024);
    length += 1024;
    shellsplit_test_source_scan_reset();
    shellsplit_test_delimiter_watch(source + leaf, 1024);
    CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
          SHELL_SOURCE_INCOMPLETE);
    size_t visits = shellsplit_test_delimiter_work();
    if (visits > 8 * 1024)
      fprintf(stderr, "draft rescanned leaf: depth=%u visits=%zu\n", depth,
              visits);
    CHECK(visits <= 8 * 1024);
    for (unsigned d = 0; d < depth; d++)
      source[length++] = ')';
    source[length++] = '"';
    shellsplit_test_source_scan_reset();
    shellsplit_test_delimiter_watch(source + leaf, 1024);
    CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
          SHELL_SOURCE_INCOMPLETE);
    CHECK(source_draft.header_count == depth + 1);
    CHECK(!source_draft.headers[0].complete &&
          source_draft.headers[depth].complete);
    CHECK(shellsplit_test_delimiter_work() <= 8 * 1024);
  }
  size_t previous_work = 0;
  for (unsigned children = 8; children <= SHELL_MAX_SUBCOMMANDS;
       children *= 2) {
    const char *opening = "echo \"";
    length = strlen(opening);
    memcpy(source, opening, length);
    for (unsigned c = 0; c < children; c++) {
      memcpy(source + length, "$(printf child)", 15);
      length += 15;
    }
    shellsplit_test_source_scan_reset();
    shell_source_status_t status =
        shell_parse_draft(source, length, NULL, &source_draft);
    if (children == SHELL_MAX_SUBCOMMANDS) {
      CHECK(status == SHELL_SOURCE_TRUNCATED);
      CHECK(!source_draft.prefix_length && !source_draft.prefix.count);
      for (uint32_t h = 0; h < source_draft.header_count; h++)
        CHECK(!source_draft.headers[h].complete);
    } else {
      CHECK(status == SHELL_SOURCE_INCOMPLETE);
      CHECK(source_draft.header_count == children + 1);
      size_t work = shellsplit_test_source_scan_work();
      CHECK(!previous_work || work <= previous_work * 3);
      previous_work = work;
    }
  }
#endif
}

static void source_forward_prefix_products(void) {
  static shell_dep_graph_t ordinary;
  static const struct {
    const char *source;
    unsigned commands, groups, timers;
  } cases[] = {
      {"time printf x { }", 1, 0, 1},
      {"! time printf x \\\n{ }", 1, 0, 1},
      {"printf x | time { }", 2, 0, 0},
      {"time { printf x; } >out | ( ! time printf y )", 2, 2, 2},
      {"time <<<word printf x", 1, 0, 1},
      {"time <<'Q' printf x\npayload\nQ\nprintf after", 2, 0, 1},
      {": <<<x {", 1, 0, 0},
      {": <<<x }", 1, 0, 0},
      {"<<<x {", 1, 0, 0},
      {"time <<<x {", 1, 0, 1},
      {"! time <<<x }", 1, 0, 1},
      {"printf x | time <<<x {", 2, 0, 0},
      {"{ : <<<x }; }", 1, 1, 0},
      {": <<'Q' {\npayload\nQ\n", 1, 0, 0},
      {"time <<'Q' }\npayload\nQ\n", 1, 0, 1},
      {"{ time : <<'Q' }; }\npayload\nQ\n", 1, 1, 1},
      {": {fd}>|out", 1, 0, 0},
      {": {fd}>\\\n|out", 1, 0, 0},
  };
  for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); ++c) {
    const char *source = cases[c].source;
    size_t length = strlen(source);
    CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
          SHELL_SOURCE_COMPLETE);
    for (uint32_t h = 0; h < source_draft.header_count; ++h)
      CHECK(source_draft.headers[h].complete);
    shell_processed_commands_t processed = {0};
    CHECK(shell_process_commands(source, length, NULL, &processed) ==
          SHELL_PROCESS_OK);
    if (processed.command_count != cases[c].commands)
      fprintf(stderr, "forward prefix commands: %s actual=%zu expected=%u\n",
              source, processed.command_count, cases[c].commands);
    CHECK(processed.command_count == cases[c].commands);
    shell_processed_commands_free(&processed);
    CHECK(shell_dep_graph_parse_with_fast(source, length, "/workspace", &limits,
                                          &source_draft.prefix,
                                          &source_graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&source_graph).valid);
    unsigned commands = 0, groups = 0, timers = 0;
    for (uint32_t n = 0; n < source_graph.node_count; ++n) {
      commands += source_graph.nodes[n].type == SHELL_NODE_CMD;
      groups += source_graph.nodes[n].type == SHELL_NODE_GROUP;
      timers += source_graph.nodes[n].type == SHELL_NODE_TIME;
    }
    CHECK(commands == cases[c].commands && groups == cases[c].groups &&
          timers == cases[c].timers);
    CHECK(shell_dep_graph_parse(source, length, "/workspace", &limits,
                                &ordinary) == SHELL_DEP_OK);
    CHECK(shellsplit_test_graph_equal(&source_graph, &ordinary));
  }
}

static void source_indexed_word_boundaries(void) {
  const char *const assignments[] = {
      "a[1 + 2]=x",          "a[1 + 2]+=x\"\"", "a[$(printf 1) + 2]=x",
      "a[1 + 2]=\"$value\"", "a[1 + 2]=x\\\ny", "a\\\n[1 + 2]\\\n=\\\nx"};
  for (size_t i = 0; i < sizeof(assignments) / sizeof(assignments[0]); ++i) {
    char source[256];
    int n = snprintf(source, sizeof(source), "%s printf x", assignments[i]);
    CHECK(n > 0 && (size_t)n < sizeof(source));
    CHECK(shell_parse_draft(source, (size_t)n, NULL, &source_draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(source_draft.headers[0].word_count == 3 &&
          source_draft.headers[0].assignment_count == 1);
    CHECK(source_draft.headers[0].words[0].start == 0 &&
          source_draft.headers[0].words[0].length == strlen(assignments[i]));
    n = snprintf(source, sizeof(source), "%s a=(x)", assignments[i]);
    CHECK(n > 0 && (size_t)n < sizeof(source));
    CHECK(shell_parse_draft(source, (size_t)n, NULL, &source_draft) ==
          SHELL_SOURCE_UNSUPPORTED);
    CHECK(!source_draft.prefix_length && !source_draft.headers[0].complete);
    CHECK(source_draft.headers[0].words[0].length == strlen(assignments[i]));
  }
  const char *const ordinary[] = {"echo a[1 + 2]=x", "declare >out a[1 + 2]=x"};
  for (size_t i = 0; i < sizeof(ordinary) / sizeof(ordinary[0]); ++i) {
    CHECK(shell_parse_draft(ordinary[i], strlen(ordinary[i]), NULL,
                            &source_draft) == SHELL_SOURCE_COMPLETE);
    CHECK(source_draft.headers[0].word_count == 4 &&
          !source_draft.headers[0].assignment_count);
    CHECK(source_draft.headers[0].words[1].length == 3);
    CHECK(source_draft.headers[0].words[2].length == 1);
    CHECK(source_draft.headers[0].words[3].length == 4);
  }
  static const char *const declarations[] = {"declare", "typeset", "export",
                                             "readonly", "local"};
  for (size_t i = 0; i < sizeof(declarations) / sizeof(declarations[0]); ++i) {
    char source[128];
    int n = snprintf(source, sizeof(source), "%s a[1 + 2]=x", declarations[i]);
    CHECK(n > 0 && (size_t)n < sizeof(source));
    CHECK(shell_parse_draft(source, (size_t)n, NULL, &source_draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(source_draft.headers[0].word_count == 4 &&
          !source_draft.headers[0].assignment_count);
    static const char *const words[] = {"a[1", "+", "2]=x"};
    shell_processed_commands_t processed = {0};
    CHECK(shell_process_commands(source, (size_t)n, NULL, &processed) ==
          SHELL_PROCESS_OK);
    CHECK(processed.command_count == 1 &&
          processed.commands[0].command_token_count == 4);
    for (size_t w = 0; w < 3; ++w) {
      shell_source_span_t span = source_draft.headers[0].words[w + 1];
      const shell_token_t *token = &processed.commands[0].command_tokens[w + 1];
      CHECK(span.length == strlen(words[w]) &&
            !memcmp(source + span.start, words[w], span.length));
      CHECK(token->length == span.length &&
            !memcmp(token->start, words[w], span.length));
    }
    shell_processed_commands_free(&processed);
    CHECK(shell_dep_graph_parse_with_fast(source, (size_t)n, "/workspace",
                                          &limits, &source_draft.prefix,
                                          &source_graph) == SHELL_DEP_OK);
    CHECK(source_graph.nodes[0].type == SHELL_NODE_CMD &&
          source_graph.nodes[0].cmd.token_count == 4);
    n = snprintf(source, sizeof(source), "%s 'a[1 + 2]=x'", declarations[i]);
    CHECK(n > 0 && (size_t)n < sizeof(source));
    CHECK(shell_parse_draft(source, (size_t)n, NULL, &source_draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(source_draft.headers[0].word_count == 2 &&
          source_draft.headers[0].words[1].length == strlen("'a[1 + 2]=x'"));
  }
}

static void source_indexed_prefix_uncertainty(void) {
  static const char *const sources[] = {"a[1 + (2)]=x",
                                        "a[1 + (2)]=x printf ok",
                                        "a[$(printf 1) + (2)]=x",
                                        "a\\\n[1 + (2)]=x",
                                        "a[${v:-]} + (2)]=x",
                                        "a[${v:-[} + (2)]=x",
                                        "a[${v:-${w:-]}} + (2)]=x",
                                        "a[${v:-$(printf ])} + (2)]=x",
                                        "a[<(printf ]) + (2)]=x",
                                        "a[>(printf [) + (2)]=x",
                                        "a[${indices[0]:-]} + (2)]=x",
                                        "a[$\\\n{v:-]} + (2)]=x",
                                        "a[<\\\n(printf ]) + (2)]=x",
                                        "a\\\n[$\\\n{v:-]} + (2)]\\\n=\\\nx"};
  for (size_t c = 0; c < sizeof(sources) / sizeof(sources[0]); ++c) {
    size_t length = strlen(sources[c]);
    for (size_t end = 0; end <= length; ++end) {
      shell_source_status_t status =
          shell_parse_draft(sources[c], end, NULL, &source_draft);
      if (status == SHELL_SOURCE_INVALID)
        fprintf(stderr, "false INVALID indexed prefix: %.*s\n", (int)end,
                sources[c]);
      CHECK(status != SHELL_SOURCE_INVALID && status != SHELL_SOURCE_TRUNCATED);
      if (status == SHELL_SOURCE_UNSUPPORTED)
        CHECK(!source_draft.prefix_length && !source_draft.prefix.count);
    }
  }
  /* An unfinished contextual subscript owns apparent separators, redirects
   * and closers. None of the proper prefixes can prove a grammar error. */
  static const char *const punctuation[] = {"a[; )]=x",
                                            "a[<< ;]=x",
                                            "a[\n )]=x",
                                            "a[& )]=x",
                                            "a[|| )]=x",
                                            "x=1 a[; )]=x",
                                            ">f a[; )]=x",
                                            "echo before; a[; )]=x",
                                            "( a[) )]=x )",
                                            "{ a[) )]=x; }",
                                            "if :; then a[) )]=x; fi"};
  for (size_t c = 0; c < sizeof(punctuation) / sizeof(punctuation[0]); ++c) {
    size_t length = strlen(punctuation[c]);
    CHECK(shell_parse_draft(punctuation[c], length, NULL, &source_draft) ==
          SHELL_SOURCE_COMPLETE);
    for (size_t end = 0; end < length; ++end) {
      shell_source_status_t status =
          shell_parse_draft(punctuation[c], end, NULL, &source_draft);
      CHECK(status != SHELL_SOURCE_INVALID && status != SHELL_SOURCE_TRUNCATED);
      if (status == SHELL_SOURCE_UNSUPPORTED)
        CHECK(!source_draft.prefix_length && !source_draft.prefix.count);
    }
  }
  static const char *const unclassified[] = {"a[; )", "a[<< ;", ">f a[; )",
                                             "echo before; a[; )"};
  for (size_t c = 0; c < sizeof(unclassified) / sizeof(unclassified[0]); ++c) {
    size_t length = strlen(unclassified[c]);
    CHECK(shell_parse_draft(unclassified[c], length, NULL, &source_draft) ==
          SHELL_SOURCE_UNSUPPORTED);
    CHECK(!source_draft.prefix_length && !source_draft.prefix.count &&
          source_draft.invalid_at == UINT32_MAX);
    CHECK(source_draft.header_count == (c == 3 ? 2 : 1));
    CHECK(source_draft.redirect_count == (c == 2 ? 1 : 0));
    CHECK(!source_draft.heredoc_count);
    const shell_source_header_t *header =
        &source_draft.headers[source_draft.header_count - 1];
    CHECK(!header->complete &&
          header->source.start + header->source.length == length);
  }
  /* Do not recover ordinary arguments or a redirect-blocked assignment
   * position as contextual indexed words. An earlier error also stands. */
  static const char *const committed[] = {"echo a[)", "cat >a[)", "x=1 >f a[)",
                                          "x=1 {fd}>f a[)", "; a[; )"};
  for (size_t c = 0; c < sizeof(committed) / sizeof(committed[0]); ++c)
    CHECK(shell_parse_draft(committed[c], strlen(committed[c]), NULL,
                            &source_draft) == SHELL_SOURCE_INVALID);
  static const char *const unresolved[] = {
      "a[1 + (",           "a[1 + (2",  "a[1 + (2)",         "a[1 + (2)]",
      "a[$(printf 1) + (", "a=(x\\ y)", "declare a=(x\\ y)", "a[\\(]=(x\\ y)",
      "a[\\(]=(x",         "a[${v:-[}"};
  for (size_t c = 0; c < sizeof(unresolved) / sizeof(unresolved[0]); ++c)
    CHECK(shell_parse_draft(unresolved[c], strlen(unresolved[c]), NULL,
                            &source_draft) == SHELL_SOURCE_UNSUPPORTED);
  static const char *const unfinished[] = {"a[${v:-]", "a[<(printf ]",
                                           "a[>(printf ["};
  for (size_t c = 0; c < sizeof(unfinished) / sizeof(unfinished[0]); ++c)
    CHECK(shell_parse_draft(unfinished[c], strlen(unfinished[c]), NULL,
                            &source_draft) == SHELL_SOURCE_INCOMPLETE);
  static const char *const invalid[] = {"echo a[1 + (2)]=x",
                                        "declare a[1 + (2)]=x"};
  for (size_t c = 0; c < sizeof(invalid) / sizeof(invalid[0]); ++c)
    CHECK(shell_parse_draft(invalid[c], strlen(invalid[c]), NULL,
                            &source_draft) == SHELL_SOURCE_INVALID);
  /* At a command word Bash reads the whole `a[1 + (2)]` as one word, so these
   * are commands with that name, not syntax errors. */
  static const char *const command_words[] = {"a[1 + (2)] ;", "a[1 + (2)] x"};
  for (size_t c = 0; c < sizeof(command_words) / sizeof(command_words[0]); ++c)
    CHECK(shell_parse_draft(command_words[c], strlen(command_words[c]), NULL,
                            &source_draft) == SHELL_SOURCE_COMPLETE);
}

/* A later assignment can exhaust the bracket arena after the list walker
 * queued a legacy substitution. The child's replay restores its earlier
 * limits, but must not reuse a failed reservation as an initialized index. */
static void source_indexed_boundary_failed_reservation(void) {
  static const char head[] = "echo `echo ${a[0]}`; a[0]=1 # ";
  static const size_t counts[] = {32, 1000000};
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  limits.strict_mode = true;
  shell_parse_result_t fast;
  for (size_t i = 0; i < sizeof(counts) / sizeof(*counts); ++i) {
    size_t length = sizeof(head) - 1 + counts[i];
    char *source = malloc(length);
    CHECK(source);
    memcpy(source, head, sizeof(head) - 1);
    memset(source + sizeof(head) - 1, '[', counts[i]);
    CHECK(shell_parse_fast(source, length, &limits, &fast) == SHELL_ETRUNC);
    CHECK(fast.status == SHELL_STATUS_TRUNCATED && !fast.count &&
          !fast.group_count && !fast.case_clause_count);
    if (i == 0) {
      size_t size;
      CHECK(shell_source_workspace_size(length, &size));
      unsigned char *scratch = malloc(size + 1);
      CHECK(scratch);
      shell_limits_t retry = limits;
      retry.workspace = scratch + 1;
      retry.workspace_size = size;
      CHECK(shell_parse_fast(source, length, &retry, &fast) == SHELL_OK);
      CHECK(fast.count == 2);
      free(scratch);
    }
    free(source);
  }

  /* Check the failed-preparation invariant directly, independent of whether
   * adjacent TLS memory happens to be mapped on this platform. */
  static const char brackets[] = "[[[[[[[[[[[[[[[[[[[[";
  shell_source_operation_begin(brackets, sizeof(brackets) - 1);
  shell_source_limits_t before = shell_source_limits_save();
  CHECK(!shell_source_array_boundary(brackets));
  CHECK(shell_source_scratch_exhausted());
  shell_source_suspension_t suspended;
  shell_source_operation_suspend(&suspended);
  CHECK(!suspended.previous.arrays.prepared);
  shell_source_operation_restore(&suspended);
  shell_source_limits_restore(before);
  CHECK(!shell_source_array_boundary(brackets));
  CHECK(shell_source_scratch_exhausted());
  shell_source_operation_end();
}

/* A work-limited census or fill must not publish the persistent bracket
 * index or consume its arena tail. Replaying a deferred probe gets a full
 * index, not facts created after the previous budget was exhausted. */
static void source_array_index_work_retry(void) {
  static const char source[] = "a[0]=1 # [[[[[[[[[[";
  const size_t length = sizeof(source) - 1;
  _Alignas(max_align_t) unsigned char workspace[4096];
  const size_t budgets[] = {length - 1, 2 * length - 1};
  for (size_t i = 0; i < sizeof(budgets) / sizeof(*budgets); ++i) {
    SHELL_SOURCE_INLINE_STORAGE(storage);
    SHELL_SOURCE_OPERATION_BEGIN(storage, source, length);
    shell_source_workspace_scope_t scope;
    shell_source_workspace_begin_retained(&scope, source, length, workspace,
                                          sizeof(workspace));
    shell_source_limits_t before = shell_source_limits_save();
    shell_source_work_limit(budgets[i]);
    CHECK(!shell_source_array_boundary(source + 1));
    CHECK(shell_source_work_exhausted());
    shell_source_suspension_t suspended;
    shell_source_operation_suspend(&suspended);
    CHECK(!suspended.previous.arrays.prepared);
    CHECK(suspended.previous.workspace_size == sizeof(workspace));
    shell_source_operation_restore(&suspended);
    shell_source_limits_restore(before);
    shell_source_array_boundary_t *fact =
        shell_source_array_boundary(source + 1);
    CHECK(fact && fact->key == (uintptr_t)(source + 1));
    CHECK(shell_source_resource_error() == SHELL_OK);
    shell_source_workspace_end(&scope);
    shell_source_operation_end();
  }
}

/* Exact-fit alignment and a one-byte-short arena exercise the array
 * reservation boundary without depending on the host allocator. */
static void source_scratch_array_exact_fit(void) {
  static const char source[] = "x";
  _Alignas(max_align_t) unsigned char workspace[64];
  const size_t alignment = _Alignof(max_align_t);
  for (size_t offset = 0; offset < alignment; ++offset) {
    size_t padding = offset ? alignment - offset : 0;
    size_t bytes = padding + alignment;
    for (size_t shortfall = 0; shortfall <= 1; ++shortfall) {
      shell_source_operation_begin(source, sizeof(source) - 1);
      shell_source_workspace_scope_t scope;
      shell_source_workspace_begin_retained(&scope, source, sizeof(source) - 1,
                                            workspace + offset,
                                            bytes - shortfall);
      void *array = shell_source_scratch_take_array(1, alignment, alignment);
      if (shortfall) {
        CHECK(!array && shell_source_scratch_exhausted());
        CHECK(shell_source_scratch_mark() == 0);
      } else {
        CHECK(array == workspace + offset + padding);
        CHECK(shell_source_scratch_mark() == bytes);
        CHECK(shell_source_resource_error() == SHELL_OK);
      }
      shell_source_workspace_end(&scope);
      shell_source_operation_end();
    }
  }
}

/* Deferred syntax walks restore earlier limits after running later probes.
 * A quoted document delimiter needs scratch even during lexical framing.
 * Exhaust it legitimately, release the reservation, and replay the same
 * immutable source. Each of the three negative caches must allow a retry. */
static void source_boundary_cache_resource_retry(void) {
  static const char *const sources[] = {
      "(cat <<E'OF'\nx\nEOF\n)",
      "(( $(cat <<E'OF'\nx\nEOF\n) ))",
      "[$(cat <<E'OF'\nx\nEOF\n)]",
  };
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    const char *source = sources[i];
    size_t length = strlen(source);
    shell_source_operation_begin(source, length);
    shell_source_limits_t before = shell_source_limits_save();
    size_t mark = shell_source_scratch_mark();
    CHECK(shell_source_scratch_take(256));
    for (unsigned attempt = 0; attempt < 2; ++attempt) {
      size_t after = 0, content, end;
      bool complete =
          i == 0 ? shell_source_find_balanced_parentheses(source, length, 0,
                                                          &after)
          : i == 1
              ? shell_source_arithmetic_command(source, length, 0, &content,
                                                &end, &after) ==
                    SHELL_ARITHMETIC_FRAME_COMPLETE
              : shell_source_skip_array_subscript(source, length, 0, &after);
      CHECK(complete == (attempt != 0));
      CHECK(shell_source_scratch_exhausted() == (attempt == 0));
      if (attempt == 0) {
        shell_source_scratch_release(mark);
        shell_source_limits_restore(before);
      } else {
        CHECK(after == length);
      }
    }
    shell_source_operation_end();
  }
}

static void source_indexed_boundary_work(void) {
  static const char parent[] = "[[]]", child[] = "[different]";
  shell_source_operation_begin(parent, sizeof(parent) - 1);
  size_t boundary;
  CHECK(shell_source_skip_array_subscript(parent, sizeof(parent) - 1, 0,
                                          &boundary) &&
        boundary == 4);
  shell_source_workspace_scope_t nested;
  shell_source_workspace_begin(&nested, child, sizeof(child) - 1, NULL, 0);
  CHECK(shell_source_skip_array_subscript(child, sizeof(child) - 1, 0,
                                          &boundary) &&
        boundary == 11);
  shell_source_workspace_end(&nested);
  CHECK(shell_source_skip_array_subscript(parent, sizeof(parent) - 1, 1,
                                          &boundary) &&
        boundary == 3);
  shell_source_operation_end();
  /* Every outer opening shares one forward matching walk, even when skipped
   * expansions contain misleading brackets or reenter subscript matching.
   * Repeat all real candidates after both unfinished and complete walks. */
  static const char *const scopes[] = {
      "[${v:-]} ",     "[${v:-[} ",           "[<(printf ]) ",
      "[>(printf [) ", "[${v:-$(printf ])} ", "[${indices[0]:-]} "};
  for (size_t count = 256; count <= 2048; count *= 2)
    for (size_t c = 0; c < sizeof(scopes) / sizeof(scopes[0]); ++c) {
      size_t piece = strlen(scopes[c]);
      size_t unfinished_length = count * piece;
      size_t length = unfinished_length + count;
      char *source = malloc(length);
      CHECK(source);
      for (size_t i = 0; i < count; ++i)
        memcpy(source + i * piece, scopes[c], piece);
      memset(source + unfinished_length, ']', count);
      size_t size;
      CHECK(shell_source_workspace_size(length, &size));
      void *storage = malloc(size);
      CHECK(storage);
      shell_source_operation_begin(source, length);
      shell_source_workspace_scope_t previous;
      shell_source_workspace_begin(&previous, source, length, storage, size);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
      shellsplit_test_source_scan_reset();
#endif
      for (size_t i = 0; i < count; ++i) {
        size_t after;
        CHECK(!shell_source_skip_array_subscript(source, unfinished_length,
                                                 i * piece, &after));
      }
      for (size_t i = 0; i < count; ++i) {
        size_t after;
        CHECK(shell_source_skip_array_subscript(source, length, i * piece,
                                                &after) &&
              after == length - i);
        CHECK(!shell_source_skip_array_subscript(source, unfinished_length,
                                                 i * piece, &after));
      }
      CHECK(!shell_source_scratch_exhausted());
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
      size_t work = shellsplit_test_source_scan_work();
      if (work > length * 100)
        fprintf(stderr, "nested subscript work family=%zu count=%zu work=%zu\n",
                c, count, work);
      CHECK(work <= length * 100);
#endif
      shell_source_workspace_end(&previous);
      shell_source_operation_end();
      free(storage);
      free(source);
    }
  /* More simultaneously live facts than the evicting lexical index holds.
   * This must succeed with sized scratch, not stop at a new syntax limit. */
  for (size_t count = 1024; count <= 8192; count *= 2) {
    char *source = malloc(count * 6 + 32);
    CHECK(source);
    size_t size;
    CHECK(shell_source_workspace_size(count * 6 + 32, &size));
    unsigned char *storage = malloc(size + 1);
    CHECK(storage);
    shell_limits_t lexical = SHELL_LIMITS_DEFAULT;
    lexical.strict_mode = true;
    lexical.workspace = storage + 1; /* Arbitrary caller alignment. */
    lexical.workspace_size = size;
    for (unsigned form = 0; form < 3; ++form) {
      size_t at = 0;
      if (form != 2) {
        const char *head = form ? "declare " : "printf ";
        at = strlen(head);
        memcpy(source, head, at);
      }
      const char *piece = form == 2 ? "a[; " : "a[ ";
      size_t piece_length = strlen(piece);
      for (size_t i = 0; i < count; ++i) {
        memcpy(source + at, piece, piece_length);
        at += piece_length;
      }
      for (size_t i = 0; i < count; ++i) {
        memcpy(source + at, "] ", 2);
        at += 2;
      }
      source[at] = '\0';
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
      shellsplit_test_source_scan_reset();
#endif
      if (form != 2) {
        shell_parse_result_t fast;
        CHECK(shell_parse_fast(source, at, &lexical, &fast) == SHELL_OK);
        CHECK(fast.count == 1);
      } else {
        shell_tokenizer_state_t iterator;
        shell_token_t token;
        CHECK(shell_tokenizer_init(&iterator, source, at, &lexical));
        size_t tokens = 0;
        while (shell_tokenizer_next(&iterator, &token))
          ++tokens;
        /* At a command word the balanced brackets are one word. */
        CHECK(!iterator.heredoc_error && tokens == 1);
      }
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
      size_t work = shellsplit_test_source_scan_work();
      if (work > at * 100)
        fprintf(stderr, "array work form=%u count=%zu length=%zu work=%zu\n",
                form, count, at, work);
      CHECK(work <= at * 100);
#endif
    }
    /* Unfinished facts are endpoint-qualified and reusable too. */
    memset(source, '[', count);
    shell_source_operation_begin(source, count);
    shell_source_workspace_scope_t previous;
    shell_source_workspace_begin(&previous, source, count, lexical.workspace,
                                 lexical.workspace_size);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    shellsplit_test_source_scan_reset();
#endif
    for (size_t i = 0; i < count; ++i) {
      size_t after;
      CHECK(!shell_source_skip_array_subscript(source, count, i, &after));
    }
    CHECK(!shell_source_scratch_exhausted());
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    CHECK(shellsplit_test_source_scan_work() <= count * 4);
#endif
    shell_source_workspace_end(&previous);
    shell_source_operation_end();
    /* A successful larger-end match must not be reused as a complete match
     * inside a shorter immutable view. */
    memset(source, '[', count);
    memset(source + count, ']', count);
    shell_source_operation_begin(source, count * 2);
    shell_source_workspace_begin(&previous, source, count * 2,
                                 lexical.workspace, lexical.workspace_size);
    size_t after;
    CHECK(!shell_source_skip_array_subscript(source, count, 0, &after));
    CHECK(shell_source_skip_array_subscript(source, count * 2, 0, &after) &&
          after == count * 2);
    CHECK(!shell_source_skip_array_subscript(source, count, 0, &after));
    shell_source_workspace_end(&previous);
    shell_source_operation_end();
    if (count == 1024) {
      memcpy(source, "a[", 2);
      memset(source + 2, '[', count);
      memset(source + 2 + count, ']', count + 1);
      memcpy(source + 3 + count * 2, "=x", 2);
      size_t length = count * 2 + 5;
      CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
            SHELL_SOURCE_TRUNCATED);
      CHECK(!source_draft.prefix_length && !source_draft.prefix.count);
      CHECK(shell_parse_draft(source, length, &lexical, &source_draft) ==
            SHELL_SOURCE_COMPLETE);
      CHECK(source_draft.headers[0].word_count == 1 &&
            source_draft.headers[0].words[0].length == length);
      shell_command_t *owned_commands = NULL;
      size_t owned_count = 0;
      CHECK(shell_tokenize_commands(source, length, &owned_commands,
                                    &owned_count) == SHELL_TOKENIZE_OK);
      CHECK(owned_count == 1);
      shell_commands_free(owned_commands, owned_count);
      shell_tokenizer_state_t first, second;
      shell_token_t token, other_token;
      CHECK(shell_tokenizer_init(&first, source, length, NULL));
      CHECK(!shell_tokenizer_next(&first, &token) && first.heredoc_error);
      /* Alternate independent live iterators after their first negative
       * candidate prepared every nested boundary in separate arenas. */
      for (size_t i = 0; i < count; ++i)
        memcpy(source + i * 4, "a[; ", 4);
      for (size_t i = 0; i < count; ++i)
        memcpy(source + count * 4 + i * 2, "] ", 2);
      length = count * 6;
      shell_limits_t other = lexical;
      other.workspace = malloc(size);
      CHECK(other.workspace);
      CHECK(shell_tokenizer_init(&first, source, length, &lexical));
      CHECK(shell_tokenizer_init(&second, source, length, &other));
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
      shellsplit_test_source_scan_reset();
#endif
      for (;;) {
        bool found = shell_tokenizer_next(&first, &token);
        CHECK(shell_tokenizer_next(&second, &other_token) == found);
        if (!found)
          break;
        CHECK(token.type == other_token.type &&
              token.position == other_token.position &&
              token.length == other_token.length);
      }
      CHECK(!first.heredoc_error && !second.heredoc_error);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
      CHECK(shellsplit_test_source_scan_work() <= length * 100);
#endif
      free(other.workspace);
#ifdef SHELLSPLIT_TEST_ALLOCATOR
      shell_command_t *commands = NULL;
      size_t command_count = 0;
      shellsplit_test_alloc_fail_at(1);
      CHECK(shell_tokenize_commands(source, length, &commands,
                                    &command_count) == SHELL_TOKENIZE_ENOMEM);
      CHECK(!commands && !command_count);
      shellsplit_test_alloc_reset();
#endif
    }
    free(storage);
    free(source);
  }
}

static void source_delimiter_phases(void) {
  static const struct {
    const char *source, *payload, *closing;
    bool literal;
  } cases[] = {
      {"cat <<`\"`$'\\x3a'\n``':'\nprintf 'HIDDEN\\n'\n``:\n:\n", "", "``':'\n",
       true},
      {"cat <<`'a\\\nb'`''\npayload\n`ab`\n", "payload\n", "`ab`\n", true},
      {"cat <<`'a\\\nb'`\npayload\n`'ab'`\n", "payload\n", "`'ab'`\n", false},
      {"cat <<@(a'|'b)\n$value\n@(a'|'b)\n", "$value\n", "@(a'|'b)\n", false},
      {"cat <<'x'@(a\\|b)\n$value\nx@(a|b)\n", "$value\n", "x@(a|b)\n", true},
      {"cat << \\\n  EOF\npayload\nEOF\n", "payload\n", "EOF\n", false},
      {"cat <<- \t\\\n \t\\\n EOF\n\tpayload\n\tEOF\n", "payload\n", "\tEOF\n",
       false},
      {"cat <<-'\tTAG'\n\tpayload\n\tTAG\nprintf tail\n", "payload\n",
       "\tTAG\n", true},
      {"cat <<-$'\\t\\tTAG'\n\tpayload\n\t\tTAG\n", "payload\n", "\t\tTAG\n",
       true},
      {"cat << \\\n -EOF\npayload\n-EOF\n", "payload\n", "-EOF\n", false},
      {"cat << \\\n ''\n$value\n\n", "$value\n", "\n", true},
      {"cat <<$'\\''\npayload\n'\n", "payload\n", "'\n", true},
      {"cat <<$'a\\'b'\npayload\na'b\n", "payload\n", "a'b\n", true},
      {"cat <<`\"`$'\\''\npayload\n``\\'\n", "payload\n", "``\\'\n", true},
      {"cat <<`\"`$'\\'\\''\npayload\n``''\\'''\\'''\n", "payload\n",
       "``''\\'''\\'''\n", true},
  };
  for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
    const char *source = cases[c].source;
    size_t length = strlen(source);
    CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(source_draft.heredoc_count == 1 && source_draft.heredocs[0].complete);
    const shell_source_heredoc_t *doc = &source_draft.heredocs[0];
    CHECK(!!(doc->content.flags & SHELL_DEP_DOC_FLAG_HEREDOC_LITERAL) ==
          cases[c].literal);
    content(&doc->content, cases[c].payload);
    CHECK(doc->closing_delimiter.length == strlen(cases[c].closing));
    CHECK(!memcmp(source + doc->closing_delimiter.start, cases[c].closing,
                  strlen(cases[c].closing)));
    CHECK(doc->content.value == source + doc->body_start);
    CHECK(doc->body_start + doc->content.value_len ==
          doc->closing_delimiter.start);
    source_parse(source);
    CHECK(shell_dep_graph_parse_with_fast(source, length, "/workspace", &limits,
                                          &source_draft.prefix,
                                          &source_graph) == SHELL_DEP_OK);
    if (c == 0) {
      CHECK(source_draft.header_count == 4);
      static const char *const commands[] = {"cat", "printf", "``:", ":"};
      unsigned count = 0;
      for (uint32_t n = 0; n < source_graph.node_count; n++) {
        if (source_graph.nodes[n].type == SHELL_NODE_DOC &&
            source_graph.nodes[n].doc.kind == SHELL_DOC_HEREDOC)
          content(&source_graph.nodes[n].doc, "");
        if (source_graph.nodes[n].type != SHELL_NODE_CMD)
          continue;
        CHECK(count < 4);
        const shell_dep_cmd_t *cmd = &source_graph.nodes[n].cmd;
        CHECK(cmd->token_lens[0] == strlen(commands[count]) &&
              !memcmp(cmd->tokens[0], commands[count], cmd->token_lens[0]));
        count++;
      }
      CHECK(count == 4);
    }
    shell_tokenizer_state_t lexer;
    CHECK(shell_tokenizer_init(&lexer, source, length, NULL));
    shell_token_t token;
    unsigned documents = 0;
    while (shell_tokenizer_next(&lexer, &token))
      documents += token.type == SHELL_TOKEN_HEREDOC;
    CHECK(!lexer.heredoc_error && documents == 1);
  }
  static const char *const gaps[] = {"cat << \\\n \t", "cat <<- \\\n ",
                                     "cat << \\\n \\\n "};
  for (size_t c = 0; c < sizeof(gaps) / sizeof(gaps[0]); c++) {
    CHECK(shell_parse_draft(gaps[c], strlen(gaps[c]), NULL, &source_draft) ==
          SHELL_SOURCE_INCOMPLETE);
    CHECK(source_draft.heredoc_count == 1 &&
          source_draft.heredocs[0].redirect == UINT32_MAX &&
          !source_draft.heredocs[0].header_complete &&
          !source_draft.prefix_length);
  }
  static const char single_quoted[] = "cat <<'a\\\nb'\npayload\nab\n";
  CHECK(shell_parse_draft(single_quoted, sizeof(single_quoted) - 1, NULL,
                          &source_draft) == SHELL_SOURCE_INCOMPLETE);
  CHECK(source_draft.need == SHELL_SOURCE_NEEDS_HEREDOC_BODY);
  content(&source_draft.heredocs[0].content, "payload\nab\n");

  /* Bash reparses its printed command substitution. Its omitted separator
   * promotes an unquoted leading dash into <<-, exposing EXPOSED as code.
   * Do not publish a graph that silently treats that command as body data. */
  static const char *const reprinted[] = {
      "echo \"$(cat << -EOF\npayload\nEOF\nprintf EXPOSED\n-EOF\n)\"",
      "cat <(cat << \\\n -EOF\npayload\nEOF\nprintf EXPOSED\n-EOF\n)",
  };
  for (size_t c = 0; c < sizeof(reprinted) / sizeof(reprinted[0]); c++) {
    const char *source = reprinted[c];
    CHECK(shell_dep_graph_parse(source, strlen(source), "/workspace", &limits,
                                &source_graph) == SHELL_DEP_EPARSE);
    shell_processed_commands_t commands = {0};
    CHECK(shell_process_commands(source, strlen(source), NULL, &commands) ==
          SHELL_PROCESS_EPARSE);
    CHECK(!commands.commands && !commands.command_count);
  }
  static const char *const preserved[] = {
      "echo \"$(cat << '-EOF'\npayload\n-EOF\n)\"",
      "echo \"$(cat <<--EOF\n\tpayload\n\t-EOF\n)\"",
  };
  for (size_t c = 0; c < sizeof(preserved) / sizeof(preserved[0]); c++) {
    source_parse(preserved[c]);
    CHECK(shell_parse_draft(preserved[c], strlen(preserved[c]), NULL,
                            &source_draft) == SHELL_SOURCE_COMPLETE);
    CHECK(source_draft.heredoc_count == 1 && source_draft.heredocs[0].complete);
    content(&source_draft.heredocs[0].content, "payload\n");
  }
}

typedef struct {
  const char *source;
  size_t start, end;
  unsigned calls;
} source_delimiter_resolution_t;

static SHELL_NONNULL(1, 2, 3, 4) shell_expand_status_t
    delimiter_resolution(const shell_expand_word_request_t *request,
                         const char **records, size_t *length, void *context) {
  source_delimiter_resolution_t *domain = context;
  CHECK(request->source == domain->source);
  CHECK(request->word_offset < domain->start ||
        request->word_offset >= domain->end);
  domain->calls++;
  *records = NULL;
  *length = 0;
  return SHELL_EXPAND_UNRESOLVED;
}

/* The complete repair establishes that the received spelling is not an
 * irreparable grammar error. Exercise the exact byte cut, not a copied or
 * normalized spelling. */
static void source_appendable_brace_and_pipeline_headers(void) {
  static const struct {
    const char *received, *append, *word;
    unsigned headers;
  } cases[] = {
      {"{ }", "x; }", "}", 2},
      {"{ : | }", "x; }", "}", 3},
      {"{ :; ! }", "x; }", "}", 3},
      {"{ time }", "x; }", "}", 2},
      {"{ ( }", "x ); }", "}", 3},
      {"{ if :; then }", "x; fi; }", "}", 4},
      {"{ :; { }\\\n", "x; }; }", "}\\\n", 4},
      {"{ :; }; { }", "x; }", "}", 4},
      {"echo $( { }", "x; } )", "}", 3},
      {": | !", "x", "!", 2},
      {": | !\\\n", "x", "!\\\n", 2},
      {": |&\n time", "x", "time", 2},
      {": |\n\n time", "x", "time", 2},
      {"echo $( : | !", "x )", "!", 3},
  };
  const char prior[] = "echo before; ";
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  for (size_t c = 0; c < sizeof(cases) / sizeof(*cases); ++c) {
    char source[128];
    size_t received = strlen(prior) + strlen(cases[c].received);
    int size = snprintf(source, sizeof(source), "%s%s%s", prior,
                        cases[c].received, cases[c].append);
    CHECK(size > 0 && (size_t)size < sizeof(source));
    status_check(source, received, SHELL_SOURCE_INCOMPLETE);
    size_t qualified = strlen(prior) - 1;
    if (!strcmp(cases[c].received, "{ :; }; { }"))
      qualified += strlen(" { :; };");
    CHECK(status_draft.header_count == cases[c].headers + 1 &&
          status_draft.prefix_length == qualified &&
          status_draft.headers[0].complete);
    const shell_source_header_t *pending =
        &status_draft.headers[status_draft.header_count - 1];
    size_t word_length = strlen(cases[c].word);
    CHECK(!pending->complete && !pending->compound &&
          pending->source.start == received - word_length &&
          pending->source.length == word_length && pending->word_count == 1 &&
          pending->words[0].start == received - word_length &&
          pending->words[0].length == word_length);
    for (uint32_t h = 1; h + 1 < status_draft.header_count; ++h) {
      const shell_source_header_t *header = &status_draft.headers[h];
      if (header->source.start + header->source.length == received)
        CHECK(!header->complete);
      else
        CHECK(header->complete);
    }
    shell_parse_result_t fast;
    CHECK(shell_parse_fast(source, received, &strict, &fast) == SHELL_EPARSE);
    CHECK(shell_parse_fast(source, (size_t)size, &strict, &fast) == SHELL_OK);
    status_check(source, (size_t)size, SHELL_SOURCE_COMPLETE);
  }
  status_check("{ :; }", strlen("{ :; }"), SHELL_SOURCE_COMPLETE);
  CHECK(status_draft.header_count == 2 && status_draft.headers[0].complete);
  status_check(": | time", strlen(": | time"), SHELL_SOURCE_COMPLETE);
  CHECK(status_draft.header_count == 2 && status_draft.headers[1].complete);
}

static void source_appendable_negation_process_opener(void) {
  static const struct {
    const char *received, *append;
  } cases[] = {
      {": | !<", "(:)"},      {": | !>\\", "\n(:)"},
      {": |& !\\\n<", "(:)"}, {": | !<\\\n", "(:)"},
      {"{ : | !<", "(:); }"}, {"echo $( : | !<", "(:) )"},
      {"{ }<", "(:); }"},
  };
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  for (size_t c = 0; c < sizeof(cases) / sizeof(*cases); ++c) {
    char source[128];
    size_t received = strlen(cases[c].received);
    int size = snprintf(source, sizeof(source), "%s%s", cases[c].received,
                        cases[c].append);
    CHECK(size > 0 && (size_t)size < sizeof(source));
    status_check(source, received, SHELL_SOURCE_INCOMPLETE);
    const shell_source_header_t *pending =
        &status_draft.headers[status_draft.header_count - 1];
    CHECK(!pending->complete && !pending->compound &&
          pending->source.start + pending->source.length == received);
    shell_parse_result_t fast;
    CHECK(shell_parse_fast(source, received, &strict, &fast) == SHELL_EPARSE);
    CHECK(shell_parse_fast(source, (size_t)size, &strict, &fast) == SHELL_OK);
    status_check(source, (size_t)size, SHELL_SOURCE_COMPLETE);
  }
  status_check(": | ! ", strlen(": | ! "), SHELL_SOURCE_INVALID);
  status_check(": | !< ", strlen(": | !< "), SHELL_SOURCE_INVALID);
  status_check("echo $( : | !< )", strlen("echo $( : | !< )"),
               SHELL_SOURCE_INVALID);
}

/* Each received spelling below has a complete, supported append-only repair.
 * Literal heredoc delimiters own a separate grammar and do not contribute
 * executable child headers. Exercise both that grammar and ordinary groups,
 * and distinguish a continued unmatched brace's status from its header flag. */
static void source_appendable_closer_and_delimiter_recovery(void) {
  static const struct {
    const char *received, *append;
    bool document;
  } cases[] = {
      {"{ }", "x; }", false},
      {"cat << $(\\", "\n:)\npayload\n$(:)\n", true},
      {"cat << $( ( : )\\", "\n)\npayload\n$( ( : ))\n", true},
      {"cat << $(a > <\\", "\n(:))\npayload\n$(a > <(:))\n", true},
      {"cat << $({ }", "x; })\npayload\n$({ }x; })\n", true},
      {"cat << <\\", "\n(:)\npayload\n<(:)\n", true},
      {"}\\\n", "x", false},
      /* Additional spellings exercise removed continuations, a reserved
       * prefix, adjacent process fragments and nesting. */
      {"{ }\\\n", "x; }", false},
      {"{ }<", "(:); }", false},
      {"{ : | }", "x; }", false},
      {"{ ( }", "x ); }", false},
      {"{ if :; then }", "x; fi; }", false},
      {"{ :; { }", "x; }; }", false},
      {"echo $( { }", "x; } )", false},
      {"cat << $(a; if\\", "\nx)\npayload\n$(a; ifx)\n", true},
      {"cat << $(a; if<", "(:))\npayload\n$(a; if<(:))\n", true},
      {"cat << $(a > >\\", "\n(:))\npayload\n$(a > >(:))\n", true},
      {"cat << $({ : | }\\\n", "x; })\npayload\n$({ : | }x; })\n", true},
      {"cat << $({ }<", "(:); })\npayload\n$({ }<(:); })\n", true},
      {"cat << EOF>\\", "\n(:)\npayload\nEOF>(:)\n", true},
      {"echo $( }\\\n", "x )", false},
  };
  static const char prior[] = "echo before; ";
  for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); ++c) {
    for (unsigned with_prior = 0; with_prior <= 1; ++with_prior) {
      char source[256];
      int count =
          snprintf(source, sizeof(source), "%s%s%s", with_prior ? prior : "",
                   cases[c].received, cases[c].append);
      CHECK(count > 0 && (size_t)count < sizeof(source));
      size_t received =
          strlen(cases[c].received) + (with_prior ? strlen(prior) : 0);
      size_t qualified = with_prior ? strlen(prior) - 1 : 0;
      shell_limits_t strict = SHELL_LIMITS_DEFAULT;
      strict.strict_mode = true;
      CHECK(shell_source_workspace_size((size_t)count, &strict.workspace_size));
      strict.workspace = malloc(strict.workspace_size);
      CHECK(strict.workspace);
      shell_source_status_t status =
          shell_parse_draft(source, received, &strict, &status_draft);
      if (status != SHELL_SOURCE_INCOMPLETE)
        fprintf(stderr, "received case %zu: status %d: %.*s\n", c, status,
                (int)received, source);
      CHECK(status == SHELL_SOURCE_INCOMPLETE);
      CHECK(status_draft.invalid_at == UINT32_MAX &&
            status_draft.prefix_length == qualified &&
            status_draft.tail_start == qualified &&
            status_draft.header_count > with_prior);
      if (with_prior)
        CHECK(status_draft.headers[0].complete);
      const shell_source_header_t *header = &status_draft.headers[with_prior];
      CHECK(!header->complete &&
            header->source.start + header->source.length == received);
      if (cases[c].document) {
        CHECK(status_draft.need == SHELL_SOURCE_NEEDS_HEREDOC_HEADER &&
              status_draft.header_count == with_prior + 1 &&
              status_draft.heredoc_count == 1 &&
              !status_draft.heredocs[0].header_complete &&
              status_draft.heredocs[0].redirect == UINT32_MAX &&
              status_draft.redirect_count == 0);
      } else {
        /* A prematurely collected closer must not complete its innermost
         * container; genuinely closed siblings keep their completeness. */
        for (uint32_t h = with_prior; h < status_draft.header_count; ++h) {
          const shell_source_header_t *nested = &status_draft.headers[h];
          if (nested->compound &&
              nested->source.start + nested->source.length == received)
            CHECK(!nested->complete);
        }
        if (source[received - 1] == '\n' && source[received - 2] == '\\' &&
            source[received - 3] == '}')
          CHECK(!status_draft.headers[status_draft.header_count - 1].complete);
      }
      CHECK(shell_parse_draft(source, (size_t)count, &strict, &status_draft) ==
            SHELL_SOURCE_COMPLETE);
      if (cases[c].document) {
        CHECK(status_draft.header_count == with_prior + 1 &&
              status_draft.heredoc_count == 1 &&
              status_draft.heredocs[0].complete &&
              status_draft.redirect_count == 1);
        content(&status_draft.heredocs[0].content, "payload\n");
      }
      shell_parse_result_t parsed;
      CHECK(shell_parse_fast(source, received, &strict, &parsed) ==
            SHELL_EPARSE);
      CHECK(shell_parse_fast(source, (size_t)count, &strict, &parsed) ==
            SHELL_OK);
      /* Every shorter byte prefix has this already-proven supported repair. */
      for (size_t cut = 0; cut < (size_t)count; ++cut) {
        status = shell_parse_draft(source, cut, &strict, &status_draft);
        if (status != SHELL_SOURCE_COMPLETE &&
            status != SHELL_SOURCE_INCOMPLETE)
          fprintf(stderr, "case %zu cut %zu: status %d: %.*s\n", c, cut, status,
                  (int)cut, source);
        CHECK(status == SHELL_SOURCE_COMPLETE ||
              status == SHELL_SOURCE_INCOMPLETE);
      }
      free(strict.workspace);
    }
  }
  static const struct {
    const char *source;
    shell_source_status_t status;
  } rejected[] = {
      {"{ } ", SHELL_SOURCE_INVALID},
      {"{ : | }\n", SHELL_SOURCE_INVALID},
      {"echo $( { } )", SHELL_SOURCE_INVALID},
      {"{ :; ( : ) }x; }", SHELL_SOURCE_INVALID},
      {"cat << $( ( : )\\x", SHELL_SOURCE_UNSUPPORTED},
      {"cat << $(a; if ", SHELL_SOURCE_UNSUPPORTED},
      {"cat << $(a > <\\x", SHELL_SOURCE_UNSUPPORTED},
      {"cat << $({ } ", SHELL_SOURCE_UNSUPPORTED},
      {"cat << <\\x", SHELL_SOURCE_INVALID},
      {"}\\\n ", SHELL_SOURCE_INVALID},
  };
  for (size_t c = 0; c < sizeof(rejected) / sizeof(rejected[0]); ++c)
    status_check(rejected[c].source, strlen(rejected[c].source),
                 rejected[c].status);
  status_check("{ :; }\\\n", strlen("{ :; }\\\n"), SHELL_SOURCE_COMPLETE);
  CHECK(status_draft.headers[0].complete);
}

/* A collector must not commit a closer when the grammar still needs a
 * command. Preserve that command's word, role and extent, as well as the
 * enclosing unfinished container and its genuinely complete children. */
static void source_appendable_loop_and_if_markers(void) {
  static const struct {
    const char *received, *append, *word;
    unsigned headers;
    shell_source_need_t need;
    unsigned role;
  } cases[] = {
      {"while do", "x; do :; done", "do", 2, SHELL_SOURCE_NEEDS_GROUP,
       SHELL_RANGE_ROLE_CONDITION},
      {"while done", "x; do :; done", "done", 2, SHELL_SOURCE_NEEDS_GROUP,
       SHELL_RANGE_ROLE_CONDITION},
      {"until done", "x; do :; done", "done", 2, SHELL_SOURCE_NEEDS_GROUP,
       SHELL_RANGE_ROLE_CONDITION},
      {"for x in a; do done", "x; done", "done", 2, SHELL_SOURCE_NEEDS_GROUP,
       SHELL_RANGE_ROLE_NONE},
      {"for x in a; do done\\\n", "x; done", "done\\\n", 2,
       SHELL_SOURCE_NEEDS_GROUP, SHELL_RANGE_ROLE_NONE},
      {"while :; do : | done", "x; done", "done", 4, SHELL_SOURCE_NEEDS_GROUP,
       SHELL_RANGE_ROLE_NONE},
      {"while :; do :; do", "x; done", "do", 4, SHELL_SOURCE_NEEDS_GROUP,
       SHELL_RANGE_ROLE_NONE},
      {"while :; do time done", "x; done", "done", 3, SHELL_SOURCE_NEEDS_GROUP,
       SHELL_RANGE_ROLE_NONE},
      {"while :; do :; ! done", "x; done", "done", 4, SHELL_SOURCE_NEEDS_GROUP,
       SHELL_RANGE_ROLE_NONE},
      {"while :; do : | do", "x; done", "do", 4, SHELL_SOURCE_NEEDS_GROUP,
       SHELL_RANGE_ROLE_NONE},
      {"if :; then :; ! fi", "x; fi", "fi", 4, SHELL_SOURCE_NEEDS_COMMAND,
       SHELL_RANGE_ROLE_THEN},
      {"if :; then :; time fi", "x; fi", "fi", 4, SHELL_SOURCE_NEEDS_COMMAND,
       SHELL_RANGE_ROLE_THEN},
      {"if :; then :; ! fi\\\n", "x; fi", "fi\\\n", 4,
       SHELL_SOURCE_NEEDS_COMMAND, SHELL_RANGE_ROLE_THEN},
      {"if :; then :; else :; ! fi", "x; fi", "fi", 5,
       SHELL_SOURCE_NEEDS_COMMAND, SHELL_RANGE_ROLE_ELSE},
  };
  static const char prior[] = "echo before; ";
  for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); ++c) {
    for (unsigned with_prior = 0; with_prior <= 1; ++with_prior) {
      char source[256];
      size_t base = with_prior ? strlen(prior) : 0;
      size_t received = base + strlen(cases[c].received);
      int count =
          snprintf(source, sizeof(source), "%s%s%s", with_prior ? prior : "",
                   cases[c].received, cases[c].append);
      CHECK(count > 0 && (size_t)count < sizeof(source));
      status_check(source, received, SHELL_SOURCE_INCOMPLETE);
      CHECK(status_draft.invalid_at == UINT32_MAX &&
            status_draft.need == cases[c].need &&
            status_draft.prefix_length == (with_prior ? base - 1 : 0) &&
            status_draft.header_count == with_prior + cases[c].headers);
      if (with_prior)
        CHECK(status_draft.headers[0].complete);
      const shell_source_header_t *outer = &status_draft.headers[with_prior];
      CHECK(outer->compound && !outer->complete &&
            outer->source.start == base &&
            outer->source.start + outer->source.length == received);
      const shell_source_header_t *pending =
          &status_draft.headers[status_draft.header_count - 1];
      size_t word_length = strlen(cases[c].word);
      CHECK(!pending->complete && !pending->compound &&
            pending->role == cases[c].role && pending->word_count == 1 &&
            pending->source.start == received - word_length &&
            pending->source.length == word_length &&
            pending->words[0].start == received - word_length &&
            pending->words[0].length == word_length);
      for (uint32_t h = with_prior + 1; h + 1 < status_draft.header_count; ++h)
        CHECK(status_draft.headers[h].complete);
      shell_limits_t strict = SHELL_LIMITS_DEFAULT;
      strict.strict_mode = true;
      shell_parse_result_t fast;
      CHECK(shell_parse_fast(source, received, &strict, &fast) == SHELL_EPARSE);
      CHECK(shell_parse_fast(source, (size_t)count, &strict, &fast) ==
            SHELL_OK);
      status_check(source, (size_t)count, SHELL_SOURCE_COMPLETE);
      for (uint32_t h = 0; h < status_draft.header_count; ++h)
        CHECK(status_draft.headers[h].complete);
    }
  }
  static const char *const invalid[] = {
      "while do ",
      "while done ",
      "for x in a; do done ",
      "while :; do : | done ",
      "if :; then :; ! fi ",
      "if :; then :; time fi ",
  };
  for (size_t c = 0; c < sizeof(invalid) / sizeof(invalid[0]); ++c)
    status_check(invalid[c], strlen(invalid[c]), SHELL_SOURCE_INVALID);
  static const char *const complete[] = {
      "while :; do :; done",    "for x in a; do :; done",
      "while :; do ( : ) done", "while :; do time; done",
      "while time; do :; done", "if :; then :; fi",
      "if :; then :; time; fi",
  };
  for (size_t c = 0; c < sizeof(complete) / sizeof(complete[0]); ++c) {
    status_check(complete[c], strlen(complete[c]), SHELL_SOURCE_COMPLETE);
    for (uint32_t h = 0; h < status_draft.header_count; ++h)
      CHECK(status_draft.headers[h].complete);
  }
}

/* The delimiter-only grammar needs the same provisional redirector
 * boundaries as the main list parser, without inventing a typed redirect. */
static void source_appendable_literal_redirectors(void) {
  static const struct {
    const char *received, *append;
  } cases[] = {
      {"cat << $( : | &", ">x )\n$(: | &> x)\n"},
      {"cat << $( &\\", "\n>x )\n$(&> x)\n"},
      {"cat << $( : && &\\\n", ">x )\n$(: && &> x)\n"},
      {"cat << $( ( : ) 2", ">x )\n$( ( : ) 2> x)\n"},
      {"cat << $( ( : ) 2\\", "\n>x )\n$( ( : ) 2> x)\n"},
      {"cat << $( ( : ) {fd}", ">x )\n$( ( : ) {fd}> x)\n"},
      {"cat << $( { :; } {f", "d}>x )\n$({ :; } {fd}> x)\n"},
  };
  static const char prior[] = "echo before; ";
  for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); ++c) {
    for (unsigned with_prior = 0; with_prior <= 1; ++with_prior) {
      char source[256];
      size_t base = with_prior ? strlen(prior) : 0;
      size_t received = base + strlen(cases[c].received);
      int count =
          snprintf(source, sizeof(source), "%s%s%s", with_prior ? prior : "",
                   cases[c].received, cases[c].append);
      CHECK(count > 0 && (size_t)count < sizeof(source));
      shell_limits_t strict = SHELL_LIMITS_DEFAULT;
      strict.strict_mode = true;
      CHECK(shell_source_workspace_size((size_t)count, &strict.workspace_size));
      strict.workspace = malloc(strict.workspace_size);
      CHECK(strict.workspace);
      CHECK(shell_parse_draft(source, received, &strict, &status_draft) ==
            SHELL_SOURCE_INCOMPLETE);
      CHECK(status_draft.invalid_at == UINT32_MAX &&
            status_draft.need == SHELL_SOURCE_NEEDS_HEREDOC_HEADER &&
            status_draft.prefix_length == (with_prior ? base - 1 : 0) &&
            status_draft.header_count == with_prior + 1 &&
            !status_draft.headers[with_prior].complete &&
            status_draft.heredoc_count == 1 &&
            !status_draft.heredocs[0].header_complete &&
            status_draft.heredocs[0].redirect == UINT32_MAX &&
            status_draft.redirect_count == 0);
      if (with_prior)
        CHECK(status_draft.headers[0].complete);
      CHECK(shell_parse_draft(source, (size_t)count, &strict, &status_draft) ==
            SHELL_SOURCE_COMPLETE);
      CHECK(status_draft.heredoc_count == 1 &&
            status_draft.heredocs[0].complete &&
            status_draft.redirect_count == 1);
      shell_parse_result_t fast;
      CHECK(shell_parse_fast(source, received, &strict, &fast) == SHELL_EPARSE);
      CHECK(shell_parse_fast(source, (size_t)count, &strict, &fast) ==
            SHELL_OK);
      for (size_t cut = 0; cut < (size_t)count; ++cut) {
        shell_source_status_t status =
            shell_parse_draft(source, cut, &strict, &status_draft);
        CHECK(status == SHELL_SOURCE_COMPLETE ||
              status == SHELL_SOURCE_INCOMPLETE);
      }
      free(strict.workspace);
    }
  }
  static const char *const rejected[] = {
      "cat << $( : | & ",    "cat << $( &\\x",
      "cat << $( ( : ) 2 ",  "cat << $( ( : ) {fd} ",
      "cat << $( ( : ) {f-", "cat << $( ( : ) 42949672960",
  };
  for (size_t c = 0; c < sizeof(rejected) / sizeof(rejected[0]); ++c)
    status_check(rejected[c], strlen(rejected[c]), SHELL_SOURCE_UNSUPPORTED);
}

/* Received-final reserved words and arithmetic disambiguation must not
 * turn an appendable draft into an established grammar error. The repaired
 * strings are admitted by the same strict frontend, with immutable spans. */
static void source_appendable_case_and_arithmetic(void) {
  static const struct {
    const char *received, *append;
    unsigned headers;
    bool case_arm;
  } cases[] = {
      {"case x in x) : | esac", "x;; esac", 3, true},
      {"case x in x) : |& esac\\\n", "x;; esac", 3, true},
      {"case x in x) : && esac", "x;; esac", 3, true},
      {"case x in x) : || esac", "x;; esac", 3, true},
      {"case x in x) ! esac", "x;; esac", 2, true},
      {"case x in x) time esac", "x;; esac", 2, true},
      {"echo $(( : ) ", ")", 3, false},
      {"echo $(( :\n)\n", ")", 3, false},
      {"echo $(((1))\n", ")", 2, false},
      {"echo \"$(( : ) ", ")\"", 3, false},
      {"echo ${x:-$(( : ) ", ")}", 3, false},
      {"case $(( : ) ", ") in esac", 3, false},
      {"for x in $(( : ) ", "); do :; done", 3, false},
      {"echo $((1)\\", "\n)", 1, false},
      {"echo $((1)\\\n\\", "\n)", 1, false},
      {"echo \"$((1)\\", "\n)\"", 1, false},
      {"[[ -n $((1)\\", "\n) ]]", 1, false},
  };
  static const char prior[] = "echo before; ";
  for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); ++c) {
    for (unsigned with_prior = 0; with_prior <= 1; ++with_prior) {
      char source[256];
      size_t base = with_prior ? strlen(prior) : 0;
      size_t received = base + strlen(cases[c].received);
      int count =
          snprintf(source, sizeof(source), "%s%s%s", with_prior ? prior : "",
                   cases[c].received, cases[c].append);
      CHECK(count > 0 && (size_t)count < sizeof(source));
      status_check(source, received, SHELL_SOURCE_INCOMPLETE);
      CHECK(status_draft.invalid_at == UINT32_MAX &&
            status_draft.prefix_length == (with_prior ? base - 1 : 0) &&
            status_draft.tail_start == status_draft.prefix_length &&
            status_draft.header_count == with_prior + cases[c].headers);
      if (with_prior)
        CHECK(status_draft.headers[0].complete);
      const shell_source_header_t *outer = &status_draft.headers[with_prior];
      CHECK(!outer->complete && outer->source.start == base &&
            outer->source.start + outer->source.length == received);
      if (cases[c].case_arm) {
        CHECK(outer->compound && status_draft.need == SHELL_SOURCE_NEEDS_GROUP);
        const shell_source_header_t *pending =
            &status_draft.headers[status_draft.header_count - 1];
        CHECK(!pending->complete && pending->word_count == 1 &&
              pending->role == SHELL_RANGE_ROLE_CASE &&
              pending->source.start + pending->source.length == received);
        for (uint32_t h = with_prior + 1; h + 1 < status_draft.header_count;
             ++h)
          CHECK(status_draft.headers[h].complete);
      } else {
        for (uint32_t h = with_prior + 1; h < status_draft.header_count; ++h)
          CHECK(status_draft.headers[h].complete);
      }
      shell_limits_t strict = SHELL_LIMITS_DEFAULT;
      strict.strict_mode = true;
      shell_parse_result_t fast;
      CHECK(shell_parse_fast(source, received, &strict, &fast) == SHELL_EPARSE);
      CHECK(shell_parse_fast(source, (size_t)count, &strict, &fast) ==
            SHELL_OK);
      status_check(source, (size_t)count, SHELL_SOURCE_COMPLETE);
      for (uint32_t h = 0; h < status_draft.header_count; ++h)
        CHECK(status_draft.headers[h].complete);
    }
  }
  static const char *const invalid[] = {
      "case x in x) : | esac ",
      "case x in x) ! esac ",
      "echo $(case x in x) : | esac)",
      "echo $(( : ) |)",
      "echo $((1)\\x)",
      "echo $(echo $((1)\\)",
  };
  for (size_t c = 0; c < sizeof(invalid) / sizeof(invalid[0]); ++c)
    status_check(invalid[c], strlen(invalid[c]), SHELL_SOURCE_INVALID);
  /* An actual empty timed stage followed by LF may close its case, unlike
   * a modifier whose stage is the received-final keyword itself. */
  static const char timed[] = "case x in x) : && time\nesac";
  status_check(timed, sizeof(timed) - 1, SHELL_SOURCE_COMPLETE);
  CHECK(status_draft.header_count == 3);
  for (uint32_t h = 0; h < status_draft.header_count; ++h)
    CHECK(status_draft.headers[h].complete);
}

/* Lazy pending queues must preserve the per-substitution structural limit,
 * arbitrary workspace alignment, and resource exhaustion on small buffers. */
static void source_literal_queue_capacity(void) {
  char word[8 * (SHELL_MAX_SUBCOMMANDS + 1) + 8];
  static const unsigned counts[] = {1, SHELL_MAX_SUBCOMMANDS,
                                    SHELL_MAX_SUBCOMMANDS + 1};
  for (size_t c = 0; c < sizeof(counts) / sizeof(*counts); ++c) {
    unsigned count = counts[c];
    size_t length = 5, size;
    memcpy(word, "$(cat", length);
    for (unsigned i = 0; i < count; ++i) {
      memcpy(word + length, " <<E", 4);
      length += 4;
    }
    word[length++] = '\n';
    for (unsigned i = 0; i < count; ++i) {
      memcpy(word + length, "x\nE\n", 4);
      length += 4;
    }
    word[length++] = ')';
    CHECK(shell_source_workspace_size(length, &size));
    for (unsigned small = 0; small <= 1; ++small) {
      size_t capacity = small ? 257 : size;
      unsigned char *storage = malloc(capacity + 2);
      CHECK(storage);
      storage[0] = 0xA7;
      storage[capacity + 1] = 0xDA;
      shell_source_operation_begin(word, length);
      shell_source_workspace_scope_t previous;
      shell_source_workspace_begin(&previous, word, length, storage + 1,
                                   capacity);
      size_t position = 0;
      shell_source_pending_heredoc_t pending;
      shell_source_heredoc_delimiter_t delimiter;
      bool prepared = shell_source_probe_heredoc_delimiter(
                          word, length, &position, &pending) ==
                          SHELL_HEREDOC_WORD_COMPLETE &&
                      shell_source_prepare_heredoc(&pending, &delimiter);
      if (small) {
        CHECK(!prepared && shell_source_scratch_exhausted());
      } else if (count > SHELL_MAX_SUBCOMMANDS) {
        CHECK(!prepared && shell_source_structural_exhausted());
      } else {
        CHECK(prepared && position == length && delimiter.length == length);
        CHECK(!memcmp(delimiter.bytes, word, length) && !delimiter.quoted);
      }
      shell_source_workspace_end(&previous);
      shell_source_operation_end();
      CHECK(storage[0] == 0xA7 && storage[capacity + 1] == 0xDA);
      free(storage);
    }
  }
}

/* Delimiter-only fragments are lexical data. Their normalization must neither
 * introduce executable child headers nor hide commands after the terminator. */
static void source_delimiter_fragments(void) {
  static const struct {
    const char *word, *delimiter;
    bool quoted;
  } cases[] = {
      {"${x:-\"EOF\"}", "${x:-\"EOF\"}", false},
      {"${x:-\"EOF\"}''", "${x:-EOF}", true},
      {"${not!valid}", "${not!valid}", false},
      {"${x:-$'\\x3a'}", "${x:-':'}", false},
      {"${x:-$'\\x3a'}''", "${x:-:}", true},
      {"${x:-$'\\''}", "${x:-\\'}", false},
      {"${x:-$'a\\'b'}", "${x:-'a'\\''b'}", false},
      {"${x:-$''}", "${x:-''}", false},
      {"${x:-$'a\\0b'}", "${x:-'a'}", false},
      {"\"${x:-$'abc'}\"", "${x:-abc}", true},
      {"\"${\\\n#x:-$'a'}\"", "${#x:-a}", true},
      {"\"${\\\n%x:-$'a'}\"", "${%x:-a}", true},
      {"\"${\\\n/x:-$'a'}\"", "${/x:-a}", true},
      {"\"${\\\n^x:-$'a'}\"", "${^x:-a}", true},
      {"\"${\\\n,x:-$'a'}\"", "${,x:-a}", true},
      {"\"${\\\n\\\n#x:-$'a\\0b'}\"TAIL", "${#x:-a", true},
      {"\"${\\\nx\\\n#$'a\\0b'}\"TAIL", "${x#'a'}TAIL", true},
      {"\"${x:\\\n-$'a\\0b'}\"TAIL", "${x:-a", true},
      {"${\\\n#x:-$'a'}", "${#x:-'a'}", false},
      {"${\\\n#x:-$'a'}''", "${#x:-a}", true},
      {"\"${\\\n#x:-${y:-$'a'}}\"", "${#x:-${y:-a}}", true},
      {"${x:-`echo \"x\"`}", "${x:-`echo \"x\"`}", false},
      {"${x:-`echo \"x\"`}''", "${x:-`echo x`}", true},
      {"\"`echo \"x y\"`\"", "`echo x y`", true},
      {"\"`$'\\x3a'`\"", "`$'\\x3a'`", true},
      {"\"${x#$'\\x3a'}\"", "${x#':'}", true},
      {"${x:-${y:-\"EOF\"}}", "${x:-${y:-\"EOF\"}}", false},
      {"$(printf   eof)", "$(printf eof)", false},
      {"\"$(printf   eof)\"", "$(printf eof)", true},
      {"'$(printf   eof)'", "$(printf   eof)", true},
      {"$(a 1>f)", "$(a > f)", false},
      {"$(a 2>f b <&0)", "$(a b 2> f 0<&0)", false},
      {"$(a 03>&01)", "$(a 3>&1)", false},
      {"$(a <&-)", "$(a 0>&-)", false},
      {"$(a|&b)", "$(a 2>&1 | b)", false},
      {"$({ a; b; })", "$({ a; b; })", false},
      {"$( ( a ) )", "$( ( a ))", false},
      {"$(time -- a)", "$(time -p a)", false},
      {"$(a < <(printf   x))", "$(a < <(printf x))", false},
      {"$((1 + (2*3)))", "$((1 + (2*3)))", false},
      {"$((1 + $(printf   2)))", "$((1 + $(printf 2)))", false},
      {"$(a <<EOF; b\nx\nEOF\n)", "$(a <<EOF\nx\nEOF\n b)", false},
      {"$(a <<EOF | b\nx\nEOF\n)", "$(a <<EOF |\nx\nEOF\n  b)", false},
      {"$(a <<EOF && b\nx\nEOF\n)", "$(a <<EOF && \nx\nEOF\n b)", false},
      {"$(a <<EOF\nx\nEOF\nb)", "$(a <<EOF\nx\nEOF\n\nb)", false},
      {"$(a <<EOF;\nx\nEOF\n)", "$(a <<EOF\nx\nEOF\n)", false},
      {"$(a <<-'EOF'\n\tx\n\tEOF\n)", "$(a <<-'EOF'\nx\nEOF\n)", false},
      {"$(a <<EOF\nx\\\ny\nEOF\n)", "$(a <<EOF\nxy\nEOF\n)", false},
      {"$({ a & })", "$({ a & })", false},
      {"$(time !;)", "$(time ! )", false},
      {"$(a 2>&09-)", "$(a 2>&9-)", false},
      {"$[1 + (2)]", "$[1 + (2)]", false},
      {"${}", "${}", false},
      {"$((echo); echo y)", "$((echo); echo y)", false},
      {"$((\\\n1 + 2))", "$((1 + 2))", false},
      {"$((1 + 2)\\\n)", "$((1 + 2))", false},
      {"<(printf   x)", "<(printf x)", false},
      {"$((1+<(printf   x)))", "$((1+<(printf   x)))", false},
      {"$[1+<(printf   x)]", "$[1+<(printf   x)]", false},
      {"$(a &>>f)", "$(a &>> f)", false},
      {"$(a &>f)", "$(a &> f)", false},
      {"$(a >>f)", "$(a >> f)", false},
      {"$(a >|f)", "$(a >| f)", false},
      {"$(a <>f)", "$(a <> f)", false},
      {"$(a <<<x)", "$(a <<< x)", false},
      {"$(a 7>f)", "$(a 7> f)", false},
      {"$(a {fd}>f)", "$(a {fd}> f)", false},
      {"$(a {fd}<&-)", "$(a {fd}>&-)", false},
      {"$(a 1&>f)", "$(a 1 &> f)", false},
      {"$(a 2147483648>f)", "$(a 2147483648 > f)", false},
      {"$(a&&b||c;d|e)", "$(a && b || c; d | e)", false},
      {"$(a & b)", "$(a & b)", false},
      {"$(a <<''\nx\n\n)", "$(a <<''\nx\n\n)", false},
      {"$(a <<$'\\''\nx\n'\n)", "$(a <<\\'\nx\n'\n)", false},
      {"$(a <&-file)", "$(a file 0>&-)", false},
      {"$(a >&-file)", "$(a file 1>&-)", false},
      {"$(a 2>&-\"file\")", "$(a \"file\" 2>&-)", false},
      {"$(a {fd}<&-$(b))", "$(a $(b) {fd}>&-)", false},
      {"$(a >& \\\n-file)", "$(a file 1>&-)", false},
      {"$(a <&-#comment\nb)", "$(a 0>&-\nb)", false},
      {"$(a <&2147483648-)", "$(a 0<&2147483648-)", false},
      {"$(a >&0009-)", "$(a 1>&9-)", false},
      {"$(a >&$fd-)", "$(a 1>&$fd-)", false},
      {"$(a >&file-)", "$(a 1>&file-)", false},
      {"$(a <&\"9\"-)", "$(a 0<&\"9\"-)", false},
      {"$(a >&9\\-)", "$(a 1>&9\\-)", false},
      {"$(a >&file-\\\n)", "$(a 1>&file-)", false},
      {"$(a >&\"9-\")", "$(a >&\"9-\")", false},
      {"$(a >&\\-file)", "$(a >&\\-file)", false},
      {"\"${x:-$'\\0'}\"", "${x:-", true},
      {"A\"${x:-$'a\\0b'}\"TAIL", "A${x:-a", true},
      {"\"${x:-${y:-$'\\0'}}\"TAIL", "${x:-${y:-", true},
      {"\"${x#$'\\0'}\"TAIL", "${x#''}TAIL", true},
      {"${x:-$'\\0'}TAIL", "${x:-''}TAIL", false},
      {"$(printf \"${x:-$'\\0'}\" tail)", "$(printf \"${x:- tail)", false},
      {"$(printf \"${x:-$'\\0'}\" >f; echo z)", "$(printf \"${x:- > f; echo z)",
       false},
      {"$(a >\"${x:-$'\\0'}\" b)", "$(a b > \"${x:-)", false},
      {"$(a >&\"${x:-$'a-\\0b'}\")", "$(a 1>&\"${x:-a-)", false},
      {"$(a >&$(printf \"${x:-$'a-\\0'}\" tail))",
       "$(a >&$(printf \"${x:-a- tail))", false},
      {"$({ printf \"${x:-$'a\\n\\0'}\"; })", "$({ printf \"${x:-a\n })",
       false},
      {"$({ printf \"${x:-$'a &\\0'}\"; })", "$({ printf \"${x:-a & })", false},
      {"$('if')", "$('if')", false},
      {"$(i\\f)", "$(i\\f)", false},
      {"$(i\"f\")", "$(i\"f\")", false},
      {"$(if$tail)", "$(if$tail)", false},
      {"$(>f if)", "$(if > f)", false},
      {"$(>f then)", "$(then > f)", false},
      {"$(x=1 then)", "$(x=1 then)", false},
      {"$(>f [[ x ]])", "$([[ x ]] > f)", false},
      {"$(>f function)", "$(function > f)", false},
      {"$(>f ! echo x)", "$(! echo x > f)", false},
      {"$(>f time echo x)", "$(time echo x > f)", false},
      /* A child's newline drains only its own queue. The enclosing queue
       * retains declaration order and independent quote/strip flags. */
      {"$(cat <<A <<B $(cat <<C\nc\nC\n)\na\nA\nb\nB\n)",
       "$(cat $(cat <<C\nc\nC\n) <<A <<B\na\nA\nb\nB\n)", false},
      {"$(cat <<A $(cat <<-'B'\n\tb\n\tB\n)\na\nA\n)",
       "$(cat $(cat <<-'B'\nb\nB\n) <<A\na\nA\n)", false},
      {"$(cat <<'A' <<-B\na\nA\n\tb\n\tB\ncat <<C\nc\nC\n)",
       "$(cat <<'A' <<-B\na\nA\nb\nB\n\ncat <<C\nc\nC\n)", false},
  };
  for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
    const char *word = cases[c].word;
    size_t length = strlen(word), size;
    CHECK(shell_source_workspace_size(length, &size));
    unsigned char *scratch = malloc(size + 1);
    CHECK(scratch);
    shell_source_operation_begin(word, length);
    /* Deliberately unaligned; the public capacity query permits this. */
    shell_source_workspace_scope_t previous;
    shell_source_workspace_begin(&previous, word, length, scratch + 1, size);
    shell_source_pending_heredoc_t pending;
    shell_source_heredoc_delimiter_t delimiter;
    size_t position = 0;
    CHECK(shell_source_probe_heredoc_delimiter(word, length, &position,
                                               &pending) ==
          SHELL_HEREDOC_WORD_COMPLETE);
    CHECK(position == length);
    CHECK(shell_source_prepare_heredoc(&pending, &delimiter));
    CHECK(delimiter.length == strlen(cases[c].delimiter));
    if (memcmp(delimiter.bytes, cases[c].delimiter, delimiter.length))
      fprintf(stderr, "delimiter case %zu: %.*s\n", c, (int)delimiter.length,
              delimiter.bytes);
    CHECK(!memcmp(delimiter.bytes, cases[c].delimiter, delimiter.length));
    CHECK(delimiter.quoted == cases[c].quoted);
    CHECK(shell_source_heredoc_delimiter_is_quoted(&pending) ==
          cases[c].quoted);
    shell_source_workspace_end(&previous);
    shell_source_operation_end();
    free(scratch);

    if (strchr(cases[c].delimiter, '\n'))
      continue; /* Such a delimiter cannot end on one physical body line. */
    char source[1024];
    int count = snprintf(source, sizeof(source),
                         "echo before; cat << %s\npayload\n%s\nprintf AFTER",
                         word, cases[c].delimiter);
    CHECK(count > 0 && (size_t)count < sizeof(source));
    CHECK(shell_source_workspace_size((size_t)count, &size));
    scratch = malloc(size);
    CHECK(scratch);
    shell_limits_t source_limits = SHELL_LIMITS_DEFAULT;
    source_limits.workspace = scratch;
    source_limits.workspace_size = size;
    CHECK(shell_parse_draft(source, (size_t)count, &source_limits,
                            &source_draft) == SHELL_SOURCE_COMPLETE);
    CHECK(source_draft.header_count == 3 && source_draft.heredoc_count == 1);
    content(&source_draft.heredocs[0].content, "payload\n");
    size_t word_start = (size_t)(strstr(source, "<< ") - source) + 3;
    for (size_t cut = word_start; cut <= word_start + strlen(word); cut++) {
      shell_source_status_t status =
          shell_parse_draft(source, cut, &source_limits, &source_draft);
      if (status != SHELL_SOURCE_INCOMPLETE)
        fprintf(stderr, "delimiter cut case=%zu cut=%zu status=%d: %.*s\n", c,
                cut, status, (int)cut, source);
      CHECK(status == SHELL_SOURCE_INCOMPLETE);
      CHECK(source_draft.prefix_length == strlen("echo before;"));
    }
    shell_dep_limits_t graph_limits = limits;
    graph_limits.workspace_size += size;
    graph_limits.workspace = malloc(graph_limits.workspace_size);
    CHECK(graph_limits.workspace);
    CHECK(shell_dep_graph_parse(source, (size_t)count, "/workspace",
                                &graph_limits, &source_graph) == SHELL_DEP_OK);
    unsigned commands = 0;
    for (uint32_t n = 0; n < source_graph.node_count; n++)
      commands += source_graph.nodes[n].type == SHELL_NODE_CMD;
    CHECK(commands == 3);
    if (c == 7 || c == 14 || c == 18 || strstr(word, "${\\\n#x") ||
        strstr(word, " >&-file") || !strcmp(word, "\"${x:-$'\\0'}\"") ||
        !strcmp(word, "$(a >&$fd-)")) {
      for (unsigned api = 0; api < 9; api++) {
#ifdef SHELLSPLIT_TEST_ALLOCATOR
        shellsplit_test_alloc_reset();
#endif
        source_allocating_adapter(source, (size_t)count, api, false);
#ifdef SHELLSPLIT_TEST_ALLOCATOR
        size_t allocations = shellsplit_test_alloc_count();
        for (size_t fail = 1; fail <= allocations; fail++) {
          shellsplit_test_alloc_fail_at(fail);
          source_allocating_adapter(source, (size_t)count, api, true);
        }
        shellsplit_test_alloc_reset();
#endif
      }
    }
    free(graph_limits.workspace);
    free(scratch);
  }
  static const char witness[] =
      "unset x; cat <<${x:-\":\"}\n${x:-\":\"}\nprintf "
      "'HIDDEN\\n'\n${x:-:}\n:\n";
  source_parse(witness);
  CHECK(shell_parse_draft(witness, sizeof(witness) - 1, NULL, &source_draft) ==
        SHELL_SOURCE_COMPLETE);
  CHECK(source_draft.header_count == 5 && source_draft.heredoc_count == 1);
  content(&source_draft.heredocs[0].content, "");

  /* Historic failures accepted the entire source while hiding printf
   * inside a wrongly framed document. The paired terminators expose either
   * direction of drift; inspect the graph and the received source product. */
  static const struct {
    const char *source;
    unsigned commands;
  } exposed[] = {
      {"cat <<$(: >&-file)\n$(: file 1>&-)\nprintf HIDDEN\n"
       "$(: >&-file)\n:\n",
       5},
      {"cat <<\"${x:-$'\\0'}\"\n${x:-\nprintf HIDDEN\n${x:-}\n:\n", 4},
      {"cat <<\"${\\\n#x:-$'a'}\"\n${#x:-a}\nprintf HIDDEN\nexit 0\n"
       "${#x:-'a'}\n:\n",
       5},
  };
  for (size_t c = 0; c < sizeof(exposed) / sizeof(exposed[0]); c++) {
    const char *source = exposed[c].source;
    size_t length = strlen(source), size;
    CHECK(shell_source_workspace_size(length, &size));
    void *scratch = malloc(size);
    CHECK(scratch);
    shell_limits_t source_limits = SHELL_LIMITS_DEFAULT;
    source_limits.workspace = scratch;
    source_limits.workspace_size = size;
    CHECK(shell_parse_draft(source, length, &source_limits, &source_draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(source_draft.heredoc_count == 1 && source_draft.heredocs[0].complete);
    content(&source_draft.heredocs[0].content, "");
    shell_dep_limits_t graph_limits = limits;
    graph_limits.workspace_size += size;
    graph_limits.workspace = malloc(graph_limits.workspace_size);
    CHECK(graph_limits.workspace);
    CHECK(shell_dep_graph_parse_with_fast(source, length, "/workspace",
                                          &graph_limits, &source_draft.prefix,
                                          &source_graph) == SHELL_DEP_OK);
    unsigned commands = 0, visible = 0;
    for (uint32_t n = 0; n < source_graph.node_count; n++) {
      const shell_dep_node_t *node = &source_graph.nodes[n];
      if (node->type != SHELL_NODE_CMD)
        continue;
      commands++;
      if (node->cmd.token_count && node->cmd.token_lens[0] == 6 &&
          !memcmp(node->cmd.tokens[0], "printf", 6))
        visible++;
    }
    CHECK(commands == exposed[c].commands && visible == 1);
    CHECK(shell_dep_graph_validate(&source_graph).valid);
    free(graph_limits.workspace);
    free(scratch);
  }

  static const char expanding[] =
      "cat <<${x:-\"EOF\"}\n$(printf INSPECT)\n${x:-\"EOF\"}\n";
  source_parse(expanding);
  CHECK(shell_parse_draft(expanding, sizeof(expanding) - 1, NULL,
                          &source_draft) == SHELL_SOURCE_COMPLETE);
  CHECK(source_draft.header_count == 2 && source_draft.heredoc_count == 1);
  CHECK(!(source_draft.heredocs[0].content.flags &
          SHELL_DEP_DOC_FLAG_HEREDOC_LITERAL));
  content(&source_draft.heredocs[0].content, "$(printf INSPECT)\n");

  static const char resolved_source[] =
      "cat $ARG <<$(printf   eof)\npayload\n$(printf eof)\n";
  source_delimiter_resolution_t domain = {
      .source = resolved_source,
      .start = (size_t)(strstr(resolved_source, "$(printf") - resolved_source),
      .end = (size_t)(strchr(resolved_source, '\n') - resolved_source)};
  shell_dep_limits_t resolved = limits;
  CHECK(shell_dep_resolved_workspace_size(sizeof(resolved_source) - 1,
                                          &resolved, &resolved.workspace_size));
  resolved.workspace = malloc(resolved.workspace_size);
  CHECK(resolved.workspace);
  CHECK(shell_dep_graph_parse_resolved(
            resolved_source, sizeof(resolved_source) - 1, "/workspace",
            &resolved, &source_graph, delimiter_resolution, &domain,
            NULL) == SHELL_DEP_OK);
  CHECK(domain.calls == 1);
  free(resolved.workspace);

  static const char *const unsupported[] = {
      "echo before; cat <<$\"EOF\"\n",
      "echo before; cat <<${x:-$\"EOF\"}\n",
      "echo before; cat <<$(if true; then echo EOF; fi)\n",
      "echo before; cat <<$(echo &&)\n",
      "echo before; cat <<$( ((1)) )\n",
      "echo before; cat <<${ echo  EOF; }\n",
      "echo before; cat <<${|echo EOF;}\n",
      "echo before; cat <<$(a | ! b)\n",
      "echo before; cat <<$(in)\n",
      "echo before; cat <<$(]])\n",
      "echo before; cat <<$'\\u00e9'\n",
      "echo before; cat <<${x:-$'\\u00e9'}\n",
      "echo before; cat <<$(i\\\nf true; th\\\nen :; f\\\ni)\n",
      "echo before; cat <<$(f\\\nor x in a; d\\\no :; d\\\none)\n",
      "echo before; cat <<$(wh\\\nile false; d\\\no :; d\\\none)\n",
  };
  for (size_t c = 0; c < sizeof(unsupported) / sizeof(unsupported[0]); c++) {
    CHECK(shell_parse_draft(unsupported[c], strlen(unsupported[c]), NULL,
                            &source_draft) == SHELL_SOURCE_UNSUPPORTED);
    CHECK(!source_draft.prefix_length && !source_draft.prefix.count);
  }

#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  size_t previous = 0;
#endif
  for (size_t depth = 4; depth <= 48; depth *= 2) {
    char source[2048];
    size_t at = 0;
    memcpy(source, "cat <<", 6);
    at = 6;
    for (size_t d = 0; d < depth; d++) {
      memcpy(source + at, "${\\\n#x:-", 8);
      at += 8;
    }
    size_t leaf = at;
    memset(source + at, 'x', 1024);
    at += 1024;
    memset(source + at, '}', depth);
    at += depth;
    source[at++] = '\n';
    size_t size;
    CHECK(shell_source_workspace_size(at, &size));
    void *scratch = malloc(size);
    CHECK(scratch);
    shell_limits_t storage = SHELL_LIMITS_DEFAULT;
    storage.workspace = scratch;
    storage.workspace_size = size;
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    shellsplit_test_source_scan_reset();
    shellsplit_test_delimiter_watch(source + leaf, 1024);
#endif
    CHECK(shell_parse_draft(source, at, &storage, &source_draft) ==
          SHELL_SOURCE_INCOMPLETE);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    size_t work = shellsplit_test_delimiter_work();
    CHECK(work && work <= 32 * 1024);
    CHECK(!previous || work <= previous + 1024);
    previous = work;
    shellsplit_test_delimiter_watch("", 0);
#else
    (void)leaf;
#endif
    storage.workspace_size = 257;
    CHECK(shell_parse_draft(source, at, &storage, &source_draft) ==
          SHELL_SOURCE_TRUNCATED);
    CHECK(!source_draft.prefix_length && !source_draft.prefix.count);
    free(scratch);
  }

  /* A duplicate operand can contain the next duplicate's whole subtree.
   * Move classification must compose cached lexical tails, not print every
   * ancestor operand just to discover its final byte. */
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  previous = 0;
#endif
  for (size_t depth = 4; depth <= 16; depth *= 2) {
    char source[2048];
    size_t at = 6;
    memcpy(source, "cat <<", at);
    for (size_t d = 0; d < depth; d++) {
      memcpy(source + at, "$(a >&", 6);
      at += 6;
    }
    size_t leaf = at;
    memset(source + at, 'x', 1024);
    at += 1024;
    for (size_t d = 0; d < depth; d++) {
      memcpy(source + at, ")-", 2);
      at += 2;
    }
    source[at++] = '\n';
    size_t size;
    CHECK(shell_source_workspace_size(at, &size));
    void *scratch = malloc(size);
    CHECK(scratch);
    shell_limits_t storage = SHELL_LIMITS_DEFAULT;
    storage.workspace = scratch;
    storage.workspace_size = size;
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    shellsplit_test_source_scan_reset();
    shellsplit_test_delimiter_watch(source + leaf, 1024);
#endif
    CHECK(shell_parse_draft(source, at, &storage, &source_draft) ==
          SHELL_SOURCE_INCOMPLETE);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    size_t work = shellsplit_test_delimiter_work();
    CHECK(work && work <= 32 * 1024);
    CHECK(!previous || work <= previous + 1024);
    previous = work;
#else
    (void)leaf;
#endif
    free(scratch);
  }

  /* Exhaustion while probing a nested document must stop collection before
   * any body matcher consumes a missing prepared delimiter. */
  char nested[1024];
  size_t at = strlen("echo before; cat <<$(cat <<'");
  memcpy(nested, "echo before; cat <<$(cat <<'", at);
  memset(nested + at, 'E', 400);
  at += 400;
  memcpy(nested + at, "'\nbody\n", 7);
  at += 7;
  memset(nested + at, 'E', 400);
  at += 400;
  memcpy(nested + at, "\n)\n", 3);
  at += 3;
  size_t size;
  CHECK(shell_source_workspace_size(at, &size));
  void *scratch = malloc(size);
  CHECK(scratch);
  shell_limits_t storage = SHELL_LIMITS_DEFAULT;
  storage.workspace = scratch;
  storage.workspace_size = 257;
  CHECK(shell_parse_draft(nested, at, &storage, &source_draft) ==
        SHELL_SOURCE_TRUNCATED);
  CHECK(!source_draft.prefix_length && !source_draft.prefix.count);
  storage.workspace_size = size;
  CHECK(shell_parse_draft(nested, at, &storage, &source_draft) ==
        SHELL_SOURCE_INCOMPLETE);
  free(scratch);
}

static void source_compound_pending_escapes(void) {
  static const struct {
    const char *received, *append;
  } cases[] = {
      {"( : )\\", "\n"},
      {"{ :; } >existing \\", "\n"},
      {"((1)) \\", "\n"},
      {"[[ x ]] \\", "\n"},
      {"if ((1)) t\\", "\nhen :; fi"},
      {"if ((1)) then\\", "\n :; fi"},
      {"if [[ x ]] then [[ y ]] f\\", "\ni"},
      {"if :; then ((1)) fi\\", "\n"},
      {"if ( : ) then ( : ) el\\", "\nse :; fi"},
  };
  char source[256];
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    size_t length = strlen(cases[i].received);
    strcpy(source, cases[i].received);
    CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
          SHELL_SOURCE_INCOMPLETE);
    CHECK(source_draft.need == SHELL_SOURCE_NEEDS_ESCAPE);
    CHECK(source_draft.incomplete_at == length - 1);
    for (uint32_t j = 0; j < source_draft.header_count; j++)
      if (source_draft.headers[j].compound)
        CHECK(source_draft.headers[j].word_count == 0);
    strcpy(source + length, cases[i].append);
    CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
          SHELL_SOURCE_COMPLETE);
  }
  /* A closed substitution still commits its local grammar. */
  static const char *const invalid[] = {"( : ) \\x", "if ((1)) t\\x",
                                        "echo $( ( : ) \\x )"};
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); i++)
    CHECK(shell_parse_draft(invalid[i], strlen(invalid[i]), NULL,
                            &source_draft) == SHELL_SOURCE_INVALID);
  static const char nested[] = "echo $( if ((1)) t\\";
  CHECK(shell_parse_draft(nested, sizeof(nested) - 1, NULL, &source_draft) ==
        SHELL_SOURCE_INCOMPLETE);
}

static void source_pending_combined_redirector(void) {
  static const struct {
    const char *received, *append;
    shell_source_need_t need;
  } cases[] = {
      {"&", ">out", SHELL_SOURCE_NEEDS_REDIRECT},
      {":; &", ">>out", SHELL_SOURCE_NEEDS_REDIRECT},
      {": | &", ">out", SHELL_SOURCE_NEEDS_REDIRECT},
      {": && &", ">out", SHELL_SOURCE_NEEDS_REDIRECT},
      {"&\\", "\n>out", SHELL_SOURCE_NEEDS_ESCAPE},
      {"&\\\n", ">out", SHELL_SOURCE_NEEDS_REDIRECT},
      {"echo $( &", ">out )", SHELL_SOURCE_NEEDS_SUBSTITUTION},
      {"if :; then &", ">out; fi", SHELL_SOURCE_NEEDS_REDIRECT},
  };
  char source[128];
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    size_t length = strlen(cases[i].received);
    strcpy(source, cases[i].received);
    CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
          SHELL_SOURCE_INCOMPLETE);
    CHECK(source_draft.need == cases[i].need);
    strcpy(source + length, cases[i].append);
    CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
          SHELL_SOURCE_COMPLETE);
  }
  static const char *const invalid[] = {"& ", "&;", ": | & ", "echo $( & )"};
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); i++)
    CHECK(shell_parse_draft(invalid[i], strlen(invalid[i]), NULL,
                            &source_draft) == SHELL_SOURCE_INVALID);
  static const char background[] = ": &";
  CHECK(shell_parse_draft(background, sizeof(background) - 1, NULL,
                          &source_draft) == SHELL_SOURCE_COMPLETE);
}

static void source_pending_redirectors(void) {
  static const char prefix[] = "echo before; ";
  static const char *const compounds[] = {"{ :; } ", "( : ) ", "time { :; } ",
                                          "{ :; } >existing ",
                                          "( : ) >existing "};
  static const struct {
    const char *received, *completion;
    bool escape;
  } cases[] = {
      {"2", ">out", false},          {"0002", ">out", false},
      {"2147483647", ">out", false}, {"{", "fd}>out", false},
      {"{f", "d}>out", false},       {"{fd", "}>out", false},
      {"{fd}", ">out", false},       {"{_x9}", ">out", false},
      {"00\\\n02", ">out", false},   {"{f\\\nd}", ">out", false},
      {"{fd}\\\n", ">out", false},   {"{\\\n", "fd}>out", false},
      {"2\\", "\n>out", true},       {"{\\", "\nfd}>out", true},
      {"{fd\\", "\n}>out", true},    {"{fd}\\", "\n>out", true},
  };
  static const char *const invalid[] = {
      "2 ",         "2\n",        "2;",
      "2 #comment", "2147483648", "99999999999999999999999999999999999",
      "'2'",        "\\2",        "{9",
      "{}",         "{fd-x",      "{fd}x",
      "{fd} ",      "{fd}\\ ",    "{fd}\\\\",
      "{ ",         "'",          "\"",
      "`",          "$(",         "${",
      "{fd}'",      "{f'",        "2\""};
  static const struct {
    const char *word, *completion;
    shell_source_need_t need;
  } operands[] = {
      {"2>&\"$(printf 1) tail", "\"", SHELL_SOURCE_NEEDS_QUOTE},
      {"> <(printf 1", ")", SHELL_SOURCE_NEEDS_SUBSTITUTION},
      {">\"$(printf out) tail", "\"", SHELL_SOURCE_NEEDS_QUOTE},
      {">file\" tail", "\"", SHELL_SOURCE_NEEDS_QUOTE},
  };
  char source[512];
  for (size_t c = 0; c < sizeof(compounds) / sizeof(compounds[0]); c++) {
    int count = snprintf(source, sizeof(source), "%s%s", prefix, compounds[c]);
    CHECK(count > 0 && (size_t)count < sizeof(source));
    size_t start = (size_t)count;
    CHECK(shell_parse_draft(source, start, NULL, &source_draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(source_draft.header_count == 3 && source_draft.headers[2].complete);
    shell_source_header_t child = source_draft.headers[2];
    uint32_t redirects = source_draft.redirect_count;
    shell_source_redirect_t existing = {0};
    if (redirects)
      existing = source_draft.redirects[0];
    for (size_t t = 0; t < sizeof(cases) / sizeof(cases[0]); t++) {
      count = snprintf(source, sizeof(source), "%s%s%s", prefix, compounds[c],
                       cases[t].received);
      CHECK(count > 0 && (size_t)count < sizeof(source));
      size_t length = strlen(source);
      CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
            SHELL_SOURCE_INCOMPLETE);
      CHECK(source_draft.need == (cases[t].escape
                                      ? SHELL_SOURCE_NEEDS_ESCAPE
                                      : SHELL_SOURCE_NEEDS_REDIRECT));
      CHECK(source_draft.incomplete_at ==
            (cases[t].escape ? length - 1 : start));
      CHECK(source_draft.prefix_length == strlen("echo before;") &&
            source_draft.tail_start == source_draft.prefix_length);
      CHECK(source_draft.header_count == 3 &&
            source_draft.headers[0].complete &&
            !source_draft.headers[1].complete &&
            source_draft.headers[1].compound &&
            !source_draft.headers[1].word_count &&
            !source_draft.headers[1].assignment_count);
      CHECK(source_draft.headers[1].source.start +
                source_draft.headers[1].source.length ==
            length);
      CHECK(shellsplit_test_header_equal(&child, &source_draft.headers[2]));
      CHECK(source_draft.redirect_count == redirects);
      if (redirects) {
        bool equal = shellsplit_test_redirect_equal(&existing,
                                                    &source_draft.redirects[0]);
        if (!equal)
          fprintf(stderr, "pending redirector compound %zu case %zu: %s\n", c,
                  t, source);
        CHECK(equal);
      }
      strcpy(source + length, cases[t].completion);
      length = strlen(source);
      CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
            SHELL_SOURCE_COMPLETE);
      CHECK(source_draft.headers[1].complete &&
            !source_draft.headers[1].word_count &&
            source_draft.redirect_count == redirects + 1);
      CHECK(shellsplit_test_header_equal(&child, &source_draft.headers[2]));
      if (redirects) {
        CHECK(shellsplit_test_io_equal(&existing.io,
                                       &source_draft.redirects[0].io));
        CHECK(existing.header == source_draft.redirects[0].header &&
              existing.heredoc == source_draft.redirects[0].heredoc &&
              source_draft.redirects[0].next == redirects);
      }
      for (size_t cut = 0; cut <= length; cut++) {
        shell_source_status_t status =
            shell_parse_draft(source, cut, NULL, &source_draft);
        if (status != SHELL_SOURCE_COMPLETE &&
            status != SHELL_SOURCE_INCOMPLETE)
          fprintf(stderr, "redirector cut %zu: %.*s (status %d)\n", cut,
                  (int)cut, source, status);
        CHECK(status == SHELL_SOURCE_COMPLETE ||
              status == SHELL_SOURCE_INCOMPLETE);
      }
      count = snprintf(source, sizeof(source), "%secho $( %s%s%s)", prefix,
                       compounds[c], cases[t].received,
                       cases[t].escape ? "\n" : "");
      CHECK(count > 0 && (size_t)count < sizeof(source));
      CHECK(shell_parse_draft(source, (size_t)count, NULL, &source_draft) ==
            SHELL_SOURCE_INVALID);
      CHECK(!source_draft.prefix_length && !source_draft.prefix.count);
      count = snprintf(source, sizeof(source), "%s{ %s%s", prefix, compounds[c],
                       cases[t].received);
      CHECK(count > 0 && (size_t)count < sizeof(source));
      CHECK(shell_parse_draft(source, (size_t)count, NULL, &source_draft) ==
            SHELL_SOURCE_INCOMPLETE);
      CHECK(source_draft.header_count == 4 &&
            !source_draft.headers[1].complete &&
            !source_draft.headers[2].complete &&
            !source_draft.headers[2].word_count &&
            source_draft.headers[3].complete &&
            source_draft.prefix_length == strlen("echo before;"));
      shell_source_header_t nested_child = source_draft.headers[3];
      count += snprintf(source + count, sizeof(source) - (size_t)count, "%s; }",
                        cases[t].completion);
      CHECK(count > 0 && (size_t)count < sizeof(source));
      CHECK(shell_parse_draft(source, (size_t)count, NULL, &source_draft) ==
            SHELL_SOURCE_COMPLETE);
      CHECK(source_draft.header_count == 4 &&
            source_draft.headers[1].complete &&
            source_draft.headers[2].complete &&
            !source_draft.headers[2].word_count &&
            shellsplit_test_header_equal(&nested_child,
                                         &source_draft.headers[3]));
    }
    for (size_t t = 0; t < sizeof(invalid) / sizeof(invalid[0]); t++) {
      count = snprintf(source, sizeof(source), "%s%s%s", prefix, compounds[c],
                       invalid[t]);
      CHECK(count > 0 && (size_t)count < sizeof(source));
      CHECK(shell_parse_draft(source, (size_t)count, NULL, &source_draft) ==
            SHELL_SOURCE_INVALID);
      CHECK(!source_draft.prefix_length && !source_draft.prefix.count &&
            !source_draft.tail_start);
    }
    for (size_t t = 0; t < sizeof(operands) / sizeof(operands[0]); t++) {
      count = snprintf(source, sizeof(source), "%s%s%s", prefix, compounds[c],
                       operands[t].word);
      CHECK(count > 0 && (size_t)count < sizeof(source));
      CHECK(shell_parse_draft(source, (size_t)count, NULL, &source_draft) ==
            SHELL_SOURCE_INCOMPLETE);
      CHECK(source_draft.need == operands[t].need &&
            source_draft.prefix_length == strlen("echo before;") &&
            !source_draft.headers[1].complete &&
            !source_draft.headers[1].word_count);
      CHECK(shellsplit_test_header_equal(&child, &source_draft.headers[2]));
      strcpy(source + count, operands[t].completion);
      CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
            SHELL_SOURCE_COMPLETE);
      CHECK(!source_draft.headers[1].word_count &&
            shellsplit_test_header_equal(&child, &source_draft.headers[2]));
    }
  }
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  for (unsigned kind = 0; kind < 3; kind++) {
    size_t previous = 0;
    for (size_t length = 256; length <= 2048; length *= 2) {
      char large[8192];
      size_t at = strlen("echo before; { :; } ");
      memcpy(large, "echo before; { :; } ", at);
      large[at++] = kind == 1 ? '{' : '0';
      for (size_t n = 0; n < length; n++) {
        large[at++] = kind == 1 ? 'f' : kind == 2 ? '\\' : '0';
        if (kind == 2)
          large[at++] = '\n';
      }
      shellsplit_test_source_scan_reset();
      CHECK(shell_parse_draft(large, at, NULL, &source_draft) ==
            SHELL_SOURCE_INCOMPLETE);
      size_t work = shellsplit_test_source_scan_work();
      CHECK(work >= length && (!previous || work <= 3 * previous));
      previous = work;
    }
  }
#endif
}

static void source_missing_redirect_operands(void) {
  static const char prefix[] = "echo ok; ";
  static const char *const commands[] = {"cat ", "{ :; } ", "( : ) "};
  static const char *const redirects[] = {">&",  "<&",     "2>&",
                                          "0<&", "{fd}>&", "{fd}<&"};
  static const char *const trivia[] = {"", " ", "\t", "\\\n", " \t\\\n "};
  static const char *const invalid[] = {
      "\n", ";",   " #comment", " && cat", " | cat",
      " )", " < ", " > ",       " <\\\n ", " >\\\n "};
  static const char *const operands[] = {
      "1",       " 1",      " \"1\"",      " $(printf 1)",
      " <(cat)", " >(cat)", " <\\\n(cat)", " >\\\n(cat)"};
  char source[256];
  for (size_t c = 0; c < sizeof(commands) / sizeof(commands[0]); c++) {
    for (size_t r = 0; r < sizeof(redirects) / sizeof(redirects[0]); r++) {
      int count = snprintf(source, sizeof(source), "%s%s%s", prefix,
                           commands[c], redirects[r]);
      CHECK(count > 0 && (size_t)count < sizeof(source));
      size_t received = (size_t)count;
      shell_source_header_t closed_child = {0};
      for (size_t t = 0; t < sizeof(trivia) / sizeof(trivia[0]); t++) {
        strcpy(source + received, trivia[t]);
        CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
              SHELL_SOURCE_INCOMPLETE);
        CHECK(source_draft.need == SHELL_SOURCE_NEEDS_REDIRECT);
        CHECK(source_draft.incomplete_at ==
              strlen(prefix) + strlen(commands[c]));
        CHECK(source_draft.prefix_length == strlen("echo ok;") &&
              source_draft.tail_start == source_draft.prefix_length);
        if (!(source_draft.header_count >= 2 &&
              source_draft.headers[0].complete &&
              !source_draft.headers[1].complete))
          fprintf(stderr,
                  "missing redirect header: %s headers=%u first=%d second=%d\n",
                  source, source_draft.header_count,
                  source_draft.headers[0].complete,
                  source_draft.headers[1].complete);
        CHECK(source_draft.header_count >= 2 &&
              source_draft.headers[0].complete &&
              !source_draft.headers[1].complete);
        if (c != 0) {
          CHECK(source_draft.header_count == 3 &&
                source_draft.headers[2].complete);
          if (t == 0)
            closed_child = source_draft.headers[2];
          CHECK(shellsplit_test_header_equal(&closed_child,
                                             &source_draft.headers[2]));
        }
      }
      for (size_t b = 0; b < sizeof(invalid) / sizeof(invalid[0]); b++) {
        strcpy(source + received, invalid[b]);
        CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
              SHELL_SOURCE_INVALID);
        CHECK(!source_draft.prefix_length && !source_draft.prefix.count &&
              !source_draft.tail_start);
        for (uint32_t h = 0; h < source_draft.header_count; h++)
          CHECK(!source_draft.headers[h].complete);
      }
      for (size_t o = 0; o < sizeof(operands) / sizeof(operands[0]); o++) {
        strcpy(source + received, operands[o]);
        size_t length = strlen(source);
        CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
              SHELL_SOURCE_COMPLETE);
        CHECK(source_draft.headers[1].complete &&
              source_draft.prefix_length == length);
        if (c != 0)
          CHECK(shellsplit_test_header_equal(&closed_child,
                                             &source_draft.headers[2]));
        for (size_t cut = 0; cut <= length; cut++) {
          shell_source_status_t status =
              shell_parse_draft(source, cut, NULL, &source_draft);
          if (status != SHELL_SOURCE_COMPLETE &&
              status != SHELL_SOURCE_INCOMPLETE)
            fprintf(stderr, "redirect operand cut %zu: %.*s (status %d)\n", cut,
                    (int)cut, source, status);
          CHECK(status == SHELL_SOURCE_COMPLETE ||
                status == SHELL_SOURCE_INCOMPLETE);
        }
      }
      /* A closing child commits the missing operand. An open child instead
       * retains its local incomplete header under the outer substitution. */
      count = snprintf(source, sizeof(source), "%secho $( %s%s", prefix,
                       commands[c], redirects[r]);
      CHECK(count > 0 && (size_t)count + 2 < sizeof(source));
      CHECK(shell_parse_draft(source, (size_t)count, NULL, &source_draft) ==
            SHELL_SOURCE_INCOMPLETE);
      CHECK(source_draft.prefix_length == strlen("echo ok;") &&
            source_draft.header_count >= 3 &&
            !source_draft.headers[1].complete &&
            !source_draft.headers[2].complete);
      strcpy(source + count, ")");
      CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
            SHELL_SOURCE_INVALID);
      CHECK(!source_draft.prefix_length && !source_draft.prefix.count);
      strcpy(source + count, ";)");
      CHECK(shell_parse_draft(source, strlen(source), NULL, &source_draft) ==
            SHELL_SOURCE_INVALID);
      CHECK(!source_draft.prefix_length && !source_draft.prefix.count);
    }
  }
}

static void source_nested_redirect_recovery(void) {
  static const char prefix[] = "echo before; ";
  static const char reported[] = "echo before; echo $(cat > <(printf out";
  CHECK(shell_parse_draft(reported, sizeof(reported) - 1, NULL,
                          &source_draft) == SHELL_SOURCE_INCOMPLETE);
  CHECK(source_draft.need == SHELL_SOURCE_NEEDS_SUBSTITUTION &&
        source_draft.incomplete_at == strlen("echo before; echo ") &&
        source_draft.prefix_length == strlen("echo before;"));
  static const char *const openings[] = {"echo $( ", "cat <( ", "cat >( ",
                                         "echo `"};
  static const char *const closings[] = {")", ")", ")", "`"};
  static const char *const commands[] = {"cat 2>existing", "{ :; } 2>existing",
                                         "( : ) 2>existing"};
  static const char *const operands[] = {" > <(printf out", " > >(printf out",
                                         " >`printf out"};
  static const char *const ends[] = {")", ")", "`"};
  char source[256];
  for (size_t o = 0; o < sizeof(openings) / sizeof(openings[0]); o++)
    for (size_t c = 0; c < sizeof(commands) / sizeof(commands[0]); c++)
      for (size_t r = 0; r < sizeof(operands) / sizeof(operands[0]); r++) {
        if (o == 3 && r == 2)
          continue; /* Nested backticks require an unsupported escape layer. */
        int count = snprintf(source, sizeof(source), "%s%s%s%s", prefix,
                             openings[o], commands[c], operands[r]);
        CHECK(count > 0 && (size_t)count < sizeof(source));
        size_t received = (size_t)count;
        CHECK(shell_parse_draft(source, received, NULL, &source_draft) ==
              SHELL_SOURCE_INCOMPLETE);
        CHECK(source_draft.need == SHELL_SOURCE_NEEDS_SUBSTITUTION &&
              source_draft.prefix_length == strlen("echo before;") &&
              source_draft.tail_start == source_draft.prefix_length);
        size_t opener =
            (size_t)(strchr(source + strlen(prefix), o == 3 ? '`' : '(') -
                     source);
        CHECK(source_draft.incomplete_at == (o == 3 ? opener : opener - 1));
        uint32_t headers = c == 0 ? 4 : 5;
        /* A pending process-substitution word has no framed operation yet;
         * the lexer can retain the unfinished backtick operand itself. */
        uint32_t redirects = r == 2 ? 2 : 1;
        if (source_draft.header_count != headers ||
            source_draft.redirect_count != redirects ||
            source_draft.redirects[0].header != 2)
          fprintf(
              stderr,
              "nested redirect metadata: %s headers=%u redirects=%u owner=%u\n",
              source, source_draft.header_count, source_draft.redirect_count,
              source_draft.redirects[0].header);
        CHECK(source_draft.header_count == headers &&
              source_draft.headers[0].complete &&
              !source_draft.headers[1].complete &&
              !source_draft.headers[2].complete &&
              source_draft.redirect_count == redirects &&
              source_draft.redirects[0].header == 2);
        shell_group_io_op_t existing = source_draft.redirects[0].io;
        shell_source_header_t leaf = source_draft.headers[headers - 1];
        CHECK(leaf.complete && leaf.word_count == 2 &&
              leaf.source.start ==
                  (size_t)(strstr(source, "printf") - source) &&
              leaf.source.length == strlen("printf out"));
        shell_source_header_t closed = {0};
        if (c != 0) {
          closed = source_draft.headers[3];
          CHECK(closed.complete && !source_draft.headers[2].word_count);
        }
        count += snprintf(source + received, sizeof(source) - received, "%s%s",
                          ends[r], closings[o]);
        CHECK(count > 0 && (size_t)count < sizeof(source));
        CHECK(shell_parse_draft(source, (size_t)count, NULL, &source_draft) ==
              SHELL_SOURCE_COMPLETE);
        CHECK(source_draft.header_count == headers &&
              source_draft.redirect_count == 2 &&
              source_draft.redirects[0].header == 2 &&
              shellsplit_test_io_equal(&existing,
                                       &source_draft.redirects[0].io) &&
              shellsplit_test_header_equal(&leaf,
                                           &source_draft.headers[headers - 1]));
        if (c != 0)
          CHECK(
              shellsplit_test_header_equal(&closed, &source_draft.headers[3]));
        for (size_t cut = 0; cut <= (size_t)count; cut++) {
          shell_source_status_t status =
              shell_parse_draft(source, cut, NULL, &source_draft);
          if (status != SHELL_SOURCE_COMPLETE &&
              status != SHELL_SOURCE_INCOMPLETE)
            fprintf(stderr, "nested redirect cut %zu: %.*s (status %d)\n", cut,
                    (int)cut, source, status);
          CHECK(status == SHELL_SOURCE_COMPLETE ||
                status == SHELL_SOURCE_INCOMPLETE);
          if (cut >= received && cut < (size_t)count)
            CHECK(source_draft.prefix_length == strlen("echo before;"));
        }
      }
  static const char *const invalid[] = {
      "echo before; echo $(cat > <(echo &&) tail",
      "echo before; cat <(cat > >(echo &&) tail",
      "echo before; echo $( { :; } ordinary'",
      "echo before; cat >( ( : ) ordinary\"",
      "echo before; echo $(cat >\n",
      "echo before; echo $(cat 2>&;",
      "echo before; echo $( { :; } {fd}) tail",
  };
  for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
    CHECK(shell_parse_draft(invalid[i], strlen(invalid[i]), NULL,
                            &source_draft) == SHELL_SOURCE_INVALID);
    CHECK(!source_draft.prefix_length && !source_draft.prefix.count &&
          !source_draft.tail_start);
  }

  static const struct {
    const char *received, *completion;
    shell_source_need_t need;
  } documents[] = {
      {"echo before; echo $(cat <<DOC\n$(cat > <(printf out", "))\nDOC\n)",
       SHELL_SOURCE_NEEDS_SUBSTITUTION},
      {"echo before; cat <<DOC\n$( { :; } > <(printf out", "))\nDOC\n",
       SHELL_SOURCE_NEEDS_HEREDOC_BODY},
  };
  for (size_t d = 0; d < sizeof(documents) / sizeof(documents[0]); d++) {
    size_t length = strlen(documents[d].received);
    CHECK(shell_parse_draft(documents[d].received, length, NULL,
                            &source_draft) == SHELL_SOURCE_INCOMPLETE);
    CHECK(source_draft.need == documents[d].need &&
          source_draft.prefix_length == strlen("echo before;") &&
          source_draft.header_count == 5 && source_draft.heredoc_count == 1 &&
          !source_draft.heredocs[0].complete &&
          source_draft.heredocs[0].body_started);
    size_t at =
        d == 0 ? strlen("echo before; echo ") : strlen("echo before; cat ");
    CHECK(source_draft.incomplete_at == at);
    shell_source_header_t leaf = source_draft.headers[4];
    CHECK(leaf.complete && leaf.word_count == 2);
    int count = snprintf(source, sizeof(source), "%s%s", documents[d].received,
                         documents[d].completion);
    CHECK(count > 0 && (size_t)count < sizeof(source));
    CHECK(shell_parse_draft(source, (size_t)count, NULL, &source_draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(source_draft.heredocs[0].complete &&
          shellsplit_test_header_equal(&leaf, &source_draft.headers[4]));
    for (size_t cut = 0; cut <= (size_t)count; cut++) {
      shell_source_status_t status =
          shell_parse_draft(source, cut, NULL, &source_draft);
      CHECK(status == SHELL_SOURCE_COMPLETE ||
            status == SHELL_SOURCE_INCOMPLETE);
    }
  }
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  size_t previous = 0;
  for (unsigned depth = 1; depth <= 8; depth *= 2) {
    char nested[2048];
    size_t at = strlen(prefix);
    memcpy(nested, prefix, at);
    for (unsigned n = 0; n < depth; n++) {
      memcpy(nested + at, "echo $(cat > <(", 15);
      at += 15;
    }
    memcpy(nested + at, "printf ", 7);
    at += 7;
    size_t leaf = at;
    memset(nested + at, 'x', 1024);
    at += 1024;
    shellsplit_test_source_scan_reset();
    shellsplit_test_delimiter_watch(nested + leaf, 1024);
    CHECK(shell_parse_draft(nested, at, NULL, &source_draft) ==
          SHELL_SOURCE_INCOMPLETE);
    CHECK(source_draft.prefix_length == strlen("echo before;"));
    size_t visits = shellsplit_test_delimiter_work();
    if (visits > 8 * 1024)
      fprintf(stderr, "nested recovery leaf visits: depth=%u visits=%zu\n",
              depth, visits);
    CHECK(visits && visits <= 8 * 1024);
    size_t work = shellsplit_test_source_scan_work();
    CHECK(!previous || work <= 3 * previous);
    previous = work;
  }
#endif
}

static void source_duplication_recovery(void) {
  static const struct {
    const char *received, *suffix;
  } cases[] = {
      {"echo ok; cat 2>&\"${fd", ":-1}\""},
      {"echo ok; cat 2>&\"$(printf 1", ")\""},
      {"echo ok; cat <&\"$((1 +", " 1))\""},
      {"echo ok; cat {target}<& \t\\\n \"${fd", ":-0}\""},
      {"echo ok; cat 2>&\"$(printf 1) ${fd", ":-1}\""},
      {"echo ok; cat >&\"$(printf out) tail", "\""},
  };
  for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
    const char *source = cases[c].received;
    size_t length = strlen(source);
    CHECK(shell_parse_draft(source, length, NULL, &source_draft) ==
          SHELL_SOURCE_INCOMPLETE);
    CHECK(source_draft.prefix_length == strlen("echo ok;"));
    CHECK(source_draft.headers[0].complete &&
          !source_draft.headers[1].complete);
    CHECK(source_draft.redirect_count == 1);
    const shell_source_redirect_t *redirect = &source_draft.redirects[0];
    CHECK(redirect->io.kind != SHELL_GROUP_IO_FAILED_REDIRECT);
    CHECK(redirect->io.target_fd == SHELL_PROCESS_FD_NONE);
    uint32_t headers = source_draft.header_count;
    bool closed_child = headers > 2 && source_draft.headers[2].complete;
    shell_source_header_t child;
    if (closed_child)
      child = source_draft.headers[2];
    char completed[256];
    int count =
        snprintf(completed, sizeof(completed), "%s%s", source, cases[c].suffix);
    CHECK(count > 0 && (size_t)count < sizeof(completed));
    CHECK(shell_parse_draft(completed, (size_t)count, NULL, &source_draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(source_draft.header_count == headers);
    if (closed_child)
      CHECK(shellsplit_test_header_equal(&child, &source_draft.headers[2]));
    size_t first_quote = (size_t)(strchr(completed, '"') - completed);
    for (size_t cut = first_quote; cut < (size_t)count; cut++) {
      shell_source_status_t status =
          shell_parse_draft(completed, cut, NULL, &source_draft);
      if (status != SHELL_SOURCE_INCOMPLETE)
        fprintf(stderr, "duplication cut case=%zu cut=%zu status=%d\n", c, cut,
                status);
      CHECK(status == SHELL_SOURCE_INCOMPLETE);
      CHECK(source_draft.prefix_length == strlen("echo ok;"));
    }
  }
  static const char invalid[] = "echo ok; cat 2>&\"$(echo &&) tail";
  CHECK(shell_parse_draft(invalid, sizeof(invalid) - 1, NULL, &source_draft) ==
        SHELL_SOURCE_INVALID);
  CHECK(!source_draft.prefix_length);
}

typedef struct {
  const char *source;
  size_t length;
  shell_limits_t limits;
  unsigned calls;
} source_reentrant_source_t;

static shell_expand_status_t
source_reentrant_source(const shell_expand_word_request_t *request,
                        const char **records, size_t *record_length,
                        void *context) {
  (void)request;
  (void)records;
  (void)record_length;
  source_reentrant_source_t *input = context;
  input->calls++;
  CHECK(shell_parse_draft(input->source, input->length, NULL, &source_draft) ==
        SHELL_SOURCE_TRUNCATED);
  CHECK(shell_parse_draft(input->source, input->length, &input->limits,
                          &source_draft) == SHELL_SOURCE_COMPLETE);
  return SHELL_EXPAND_UNRESOLVED;
}

static void source_delimiter_workspace(void) {
  size_t word_length = 70000, length = word_length * 2 + 17;
  char *source = malloc(length);
  unsigned char *scratch = malloc(length);
  CHECK(source && scratch);
  size_t at = 0;
  memcpy(source, "cat <<'", 7);
  at += 7;
  memset(source + at, 'E', word_length);
  at += word_length;
  memcpy(source + at, "'\nx\n", 4);
  at += 4;
  memset(source + at, 'E', word_length);
  at += word_length;
  source[at++] = '\n';
  CHECK(at <= length);
  CHECK(shell_parse_draft(source, at, NULL, &source_draft) ==
        SHELL_SOURCE_TRUNCATED);
  CHECK(!source_draft.prefix_length && !source_draft.prefix.count);
  shell_limits_t scratch_limits = SHELL_LIMITS_DEFAULT;
  scratch_limits.workspace = scratch;
  scratch_limits.workspace_size = length;
  CHECK(shell_parse_draft(source, at, &scratch_limits, &source_draft) ==
        SHELL_SOURCE_COMPLETE);
  CHECK(source_draft.heredoc_count == 1 && source_draft.heredocs[0].complete);
  content(&source_draft.heredocs[0].content, "x\n");
  shell_parse_result_t fast;
  scratch_limits.strict_mode = true;
  CHECK(shell_parse_fast(source, at, &scratch_limits, &fast) == SHELL_OK);
  CHECK(shell_parse_fast(source, at, NULL, &fast) == SHELL_ETRUNC);
  shell_tokenizer_state_t lexer;
  CHECK(shell_tokenizer_init(&lexer, source, at, &scratch_limits));
  shell_token_t token;
  unsigned documents = 0;
  while (shell_tokenizer_next(&lexer, &token))
    documents += token.type == SHELL_TOKEN_HEREDOC;
  CHECK(!lexer.heredoc_error && documents == 1);
  shell_dep_limits_t fixed_limits = limits;
  CHECK(shell_dep_workspace_size(NULL, &fixed_limits.workspace_size));
  CHECK(shell_dep_graph_parse(source, at, "/workspace", &fixed_limits,
                              &source_graph) == SHELL_DEP_EWORKSPACE);
  size_t original_size = limits.workspace_size;
  void *original_workspace = limits.workspace;
  void *larger = malloc(original_size + length);
  CHECK(larger);
  limits.workspace = larger;
  limits.workspace_size = original_size + length;
  CHECK(shell_dep_graph_parse(source, at, "/workspace", &limits,
                              &source_graph) == SHELL_DEP_OK);
  limits.workspace_size = original_size;
  source_reentrant_source_t input = {source, at, scratch_limits, 0};
  static const char outer[] = "echo \"$word\"";
  size_t resolved_size;
  CHECK(shell_dep_resolved_workspace_size(sizeof(outer) - 1, &limits,
                                          &resolved_size));
  shell_dep_limits_t resolved = limits;
  resolved.workspace = malloc(resolved_size);
  resolved.workspace_size = resolved_size;
  CHECK(resolved.workspace);
  CHECK(shell_dep_graph_parse_resolved(
            outer, sizeof(outer) - 1, "/workspace", &resolved, &source_graph,
            source_reentrant_source, &input, NULL) == SHELL_DEP_OK);
  CHECK(input.calls == 1 && shell_dep_graph_validate(&source_graph).valid);
  free(resolved.workspace);
  /* The same scratch contract applies to a document recovered from the body
   * of an unfinished backtick, not just a complete top-level declaration. */
  char *legacy = malloc(at + 6);
  CHECK(legacy);
  memcpy(legacy, "echo `", 6);
  memcpy(legacy + 6, source, at);
  CHECK(shell_parse_draft(legacy, at + 6, NULL, &source_draft) ==
        SHELL_SOURCE_TRUNCATED);
  CHECK(!source_draft.prefix_length && !source_draft.prefix.count);
  CHECK(shell_parse_draft(legacy, at + 6, &scratch_limits, &source_draft) ==
        SHELL_SOURCE_INCOMPLETE);
  CHECK(source_draft.header_count == 2 && source_draft.heredoc_count == 1 &&
        source_draft.heredocs[0].complete);
  content(&source_draft.heredocs[0].content, "x\n");
  free(legacy);
  free(larger);
  limits.workspace = original_workspace;
  free(source);
  free(scratch);
}

#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
static void source_supplied_fast_reuse(void) {
  static const char opening[] = "cat <<'EOF'\n";
  static const char closing[] = "\nEOF\n";
  static const char tail[] = "echo \"";
  const size_t payload = 64 * 1024;
  const size_t length = sizeof(opening) - 1 + payload + sizeof(closing) - 1;
  char *source = malloc(length + sizeof(tail));
  CHECK(source);
  memcpy(source, opening, sizeof(opening) - 1);
  memset(source + sizeof(opening) - 1, 'x', payload);
  memcpy(source + sizeof(opening) - 1 + payload, closing, sizeof(closing) - 1);
  memcpy(source + length, tail, sizeof(tail));
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  for (unsigned high_bytes = 0; high_bytes < 2; high_bytes++) {
    if (high_bytes)
      memcpy(source + sizeof(opening) - 1 + payload / 2, "日本", 6);
    shell_parse_result_t fast;
    CHECK(shell_parse_fast(source, length, &strict, &fast) == SHELL_OK);
    shellsplit_test_source_scan_reset();
    CHECK(shell_dep_graph_parse_with_fast(source, length, "/workspace", &limits,
                                          &fast,
                                          &source_graph) == SHELL_DEP_OK);
    CHECK(shellsplit_test_metadata_work(
              SHELLSPLIT_TEST_WORK_BYTE_VALIDATION_PASSES) == 0);
    CHECK(shellsplit_test_metadata_work(
              SHELLSPLIT_TEST_WORK_BYTE_VALIDATION_BYTES) == 0);
    CHECK(shell_dep_graph_validate(&source_graph).valid);

    uint8_t unresolved[SHELL_DEP_MAX_NODES];
    shellsplit_test_source_scan_reset();
    CHECK(shell_dep_graph_parse_with_fast_resolver(
              source, length, "/workspace", &limits, &fast, &source_graph, NULL,
              unresolved, NULL) == SHELL_DEP_OK);
    CHECK(shellsplit_test_metadata_work(
              SHELLSPLIT_TEST_WORK_BYTE_VALIDATION_PASSES) == 0);
    CHECK(shellsplit_test_metadata_work(
              SHELLSPLIT_TEST_WORK_BYTE_VALIDATION_BYTES) == 0);
    CHECK(shell_dep_graph_validate(&source_graph).valid);

    shellsplit_test_source_scan_reset();
    CHECK(shell_dep_graph_parse_with_fast(source, length, "/workspace", &limits,
                                          NULL, &source_graph) == SHELL_DEP_OK);
    CHECK(shellsplit_test_metadata_work(
              SHELLSPLIT_TEST_WORK_BYTE_VALIDATION_PASSES) == 1);
    CHECK(shellsplit_test_metadata_work(
              SHELLSPLIT_TEST_WORK_BYTE_VALIDATION_BYTES) == length);

    CHECK(shell_parse_draft(source, length + sizeof(tail) - 1, NULL,
                            &source_draft) == SHELL_SOURCE_INCOMPLETE);
    CHECK(source_draft.prefix_length == length);
    shellsplit_test_source_scan_reset();
    CHECK(shell_dep_graph_parse_with_fast(
              source, source_draft.prefix_length, "/workspace", &limits,
              &source_draft.prefix, &source_graph) == SHELL_DEP_OK);
    CHECK(shellsplit_test_metadata_work(
              SHELLSPLIT_TEST_WORK_BYTE_VALIDATION_PASSES) == 0);
    CHECK(shellsplit_test_metadata_work(
              SHELLSPLIT_TEST_WORK_BYTE_VALIDATION_BYTES) == 0);
    shellsplit_test_source_scan_reset();
    CHECK(shell_dep_graph_parse_with_fast_resolver(
              source, source_draft.prefix_length, "/workspace", &limits,
              &source_draft.prefix, &source_graph, NULL, unresolved,
              NULL) == SHELL_DEP_OK);
    CHECK(shellsplit_test_metadata_work(
              SHELLSPLIT_TEST_WORK_BYTE_VALIDATION_PASSES) == 0);
    CHECK(shellsplit_test_metadata_work(
              SHELLSPLIT_TEST_WORK_BYTE_VALIDATION_BYTES) == 0);
  }
  free(source);

  /* Capacity truncation is not a successful parse proof. Nor is an error
   * result: neither can enable the trusted-root shortcut. */
  static const char bounded[] = "echo one; echo two";
  strict.max_subcommands = 1;
  shell_parse_result_t fast;
  CHECK(shell_parse_fast(bounded, sizeof(bounded) - 1, &strict, &fast) ==
        SHELL_ETRUNC);
  shellsplit_test_source_scan_reset();
  CHECK(shell_dep_graph_parse_with_fast(bounded, sizeof(bounded) - 1,
                                        "/workspace", &limits, &fast,
                                        &source_graph) == SHELL_DEP_ETRUNC);
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_BYTE_VALIDATION_PASSES) == 1);
  /* A high-byte delimiter can exhaust scratch during byte admission, before
   * any ranges are produced. Retry graph diagnostics with sufficient scratch;
   * this truncated result must not bypass the domain validation either. */
  char large[1024];
  const char *declaration = "cat <<'日本";
  size_t at = strlen(declaration);
  memcpy(large, declaration, at);
  memset(large + at, 'E', 300);
  at += 300;
  memcpy(large + at, "'\npayload\n日本", strlen("'\npayload\n日本"));
  at += strlen("'\npayload\n日本");
  memset(large + at, 'E', 300);
  at += 300;
  large[at++] = '\n';
  strict.max_subcommands = SHELL_MAX_SUBCOMMANDS;
  CHECK(shell_parse_fast(large, at, &strict, &fast) == SHELL_ETRUNC);
  CHECK(!fast.count && fast.status == SHELL_STATUS_TRUNCATED);
  shell_dep_limits_t extra = limits;
  extra.workspace_size += at;
  extra.workspace = malloc(extra.workspace_size);
  CHECK(extra.workspace);
  shellsplit_test_source_scan_reset();
  CHECK(shell_dep_graph_parse_with_fast(large, at, "/workspace", &extra, &fast,
                                        &source_graph) == SHELL_DEP_ETRUNC);
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_BYTE_VALIDATION_PASSES) == 1);
  CHECK(!source_graph.node_count && !source_graph.edge_count);
  free(extra.workspace);
  static const char invalid[] = "echo && ;";
  strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  CHECK(shell_parse_fast(invalid, sizeof(invalid) - 1, &strict, &fast) ==
        SHELL_EPARSE);
  CHECK(shell_dep_graph_parse_with_fast(invalid, sizeof(invalid) - 1,
                                        "/workspace", &limits, &fast,
                                        &source_graph) == SHELL_DEP_EPARSE);
  CHECK(!source_graph.node_count && !source_graph.edge_count);
}

#endif

static void cwd(void) {
  static const struct {
    const char *source;
    const char *expected[4];
  } cases[] = {
      {"cd /workspace/src && cat input.c 2>&1 | head -n 2 other.c",
       {"/workspace", "/workspace/src", "/workspace/src"}},
      {"(cd /workspace/nested && cat 'a file.c'); cat root.c",
       {"/workspace", "/workspace/nested", "/workspace"}},
      {"cd /workspace/src || cat input.c", {"/workspace", "/workspace"}},
      {"cd /workspace/src; cat input.c", {"/workspace", NULL}},
      {"! cd /workspace/src || cat input.c", {"/workspace", "/workspace/src"}},
      {"cd $where && cat input.c", {"/workspace", NULL}},
      {"cd && cat input.c", {"/workspace", NULL}},
      {"HOME=tmp CDPATH=/; cd >&- || pwd", {"/workspace", "/workspace", NULL}},
      {"HOME=tmp CDPATH=/; ! cd >&- && pwd",
       {"/workspace", "/workspace", NULL}},
      {"cd -- >&- || cat input.c", {"/workspace", NULL}},
      {"(cd >&-); pwd", {"/workspace", "/workspace"}},
      {"cd >&- | cat; pwd", {"/workspace", "/workspace", "/workspace"}},
      {"cd >&- & pwd", {"/workspace", "/workspace"}},
      {"cd --invalid >&- || cat input.c", {"/workspace", "/workspace"}},
      {"cd .hidden && cat input.c", {"/workspace", NULL}},
      {"cd ... && cat input.c", {"/workspace", NULL}},
      {"cd ../src && cat input.c", {"/workspace", NULL}},
      {"OLDPWD=/tmp; cd - >&- || pwd", {"/workspace", "/workspace", NULL}},
      {"CDPATH=/; cd tmp >&- || pwd", {"/workspace", "/workspace", NULL}},
      {"cd -Pe /tmp || pwd", {"/workspace", NULL}},
      {"! cd - >&- && pwd", {"/workspace", NULL}},
      {"cd /workspace/src | cat input.c; cat root.c",
       {"/workspace", "/workspace", "/workspace"}},
  };
  for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
    source_parse(cases[c].source);
    unsigned command = 0;
    for (uint32_t n = 0; n < source_graph.node_count; n++) {
      if (source_graph.nodes[n].type != SHELL_NODE_CMD)
        continue;
      const shell_dep_cmd_t *cmd = &source_graph.nodes[n].cmd;
      const char *expected = cases[c].expected[command++];
      if (cmd->cwd_known != (expected != NULL))
        fprintf(stderr, "cwd mismatch: %s command %u known=%d\n",
                cases[c].source, command, cmd->cwd_known);
      CHECK(cmd->cwd_known == (expected != NULL));
      if (expected)
        CHECK(!strcmp(source_graph.cwd_buf.data + cmd->cwd_offset, expected));
    }
  }
  static const struct {
    const char *source;
    bool known;
  } files[] = {
      {"cd >&- || cat input.c", false},
      {"! cd >&- && cat input.c", false},
      {"cd --invalid >&- || cat input.c", true},
  };
  for (size_t c = 0; c < sizeof(files) / sizeof(files[0]); c++) {
    source_parse(files[c].source);
    unsigned matched = 0;
    for (uint32_t n = 0; n < source_graph.node_count; n++) {
      const shell_dep_node_t *node = &source_graph.nodes[n];
      if (node->type != SHELL_NODE_DOC || node->doc.kind != SHELL_DOC_FILE ||
          node->doc.path_len != strlen("input.c") ||
          memcmp(node->doc.path, "input.c", strlen("input.c")))
        continue;
      matched++;
      CHECK(node->doc.cwd_known == files[c].known);
      char path[64];
      shell_dep_file_identity_t file_identity = {0};

      CHECK(shell_dep_doc_file_identity_write(&source_graph, &node->doc, path,
                                              sizeof(path), &file_identity) ==
            files[c].known);
      if (files[c].known) {
        CHECK(file_identity.absolute &&
              file_identity.length == strlen("/workspace/input.c"));
        CHECK(!memcmp(path, "/workspace/input.c", file_identity.length));
      }
    }
    CHECK(matched == 1);
  }
}

/* A complete group ends its outer pipeline even when the flattened
 * body record already owns a separator. */
static void source_group_tail_tokenizer_context(void) {
  static const struct {
    const char *source;
    shell_token_type_t type;
    uint32_t negations;
    shell_pipeline_time_mode_t time_mode;
  } cases[] = {
      {"{ :; }\n! :", SHELL_TOKEN_PIPE_NEGATE, 1, SHELL_PIPE_TIME_NONE},
      {"{ :; }\ntime :", SHELL_TOKEN_PIPE_TIME, 0, SHELL_PIPE_TIME_DEFAULT},
      {"time { :; }\n! :", SHELL_TOKEN_PIPE_NEGATE, 1, SHELL_PIPE_TIME_NONE},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(cases[i].source, strlen(cases[i].source),
                                  &commands, &count) == SHELL_TOKENIZE_OK);
    CHECK(count == 2 && commands[1].token_count == 2);
    CHECK(commands[1].tokens[0].type == cases[i].type &&
          commands[1].pipeline_negation_count == cases[i].negations &&
          commands[1].pipeline_time_mode == cases[i].time_mode);
    shell_commands_free(commands, count);
  }
  static const char *const heredocs[] = {
      "{ :; } <<EOF\nEOF\n",
      "( : ) <<EOF\nEOF\n",
  };
  for (size_t i = 0; i < sizeof(heredocs) / sizeof(heredocs[0]); ++i) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(heredocs[i], strlen(heredocs[i]), &commands,
                                  &count) == SHELL_TOKENIZE_OK);
    CHECK(count == 1 && commands[0].token_count >= 3);
    const shell_token_t *last =
        &commands[0].tokens[commands[0].token_count - 1];
    CHECK(last->type == SHELL_TOKEN_SEMICOLON && last->length == 1 &&
          last->start[0] == '\n');
    shell_commands_free(commands, count);
  }
}

/* Smaller workspaces may stop analysis, but cannot change a qualified
 * grammar judgment or the metadata accompanying a successful parse. Use
 * the same immutable source and retry with the full arena after each probe. */
static void source_workspace_replay(void) {
  static const char *const sources[] = {
      "echo x; echo $(cat <<E'OF'\nhi\nEOF\n)",
      "echo x; echo $(cat <<E'OF'\nhi\n",
      "a[${indices[0]:-1}]=x; echo ${a[0]}",
      "[[ ( a == a || b != c ) && -n x ]]; echo x",
      "if :; then cat <in >out; fi",
      "echo \"$(echo | | echo)\"",
      "echo before; echo \"unfinished",
      "case x in x) cat <<'E'\nhello\nE\n;; esac",
  };
  static const size_t capacities[] = {0, 257, 514, 1028, 2056, 4112};
  static shell_source_result_t expected, actual;
  shell_parse_result_t fast_expected, fast_actual;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    size_t length = strlen(sources[i]), size;
    CHECK(shell_source_workspace_size(length, &size));
    char *source = malloc(length);
    unsigned char *arena = malloc(size + 1);
    CHECK(source && arena);
    memcpy(source, sources[i], length);
    shell_limits_t limits = SHELL_LIMITS_DEFAULT;
    limits.strict_mode = true;
    limits.workspace = arena + 1;
    limits.workspace_size = size;
    shell_error_t f = shell_parse_fast(source, length, &limits, &fast_expected);
    shell_source_status_t d =
        shell_parse_draft(source, length, &limits, &expected);
    CHECK(f != SHELL_ETRUNC && f != SHELL_ENOMEM);
    CHECK(d != SHELL_SOURCE_TRUNCATED);
    for (size_t j = 0; j < sizeof(capacities) / sizeof(*capacities); ++j) {
      if (capacities[j] >= size)
        continue;
      limits.workspace_size = capacities[j];
      shell_error_t fr =
          shell_parse_fast(source, length, &limits, &fast_actual);
      CHECK(fr == f || fr == SHELL_ETRUNC);
      if (fr == SHELL_OK)
        CHECK(shellsplit_test_parse_equal(&fast_expected, &fast_actual));
      shell_source_status_t dr =
          shell_parse_draft(source, length, &limits, &actual);
      CHECK(dr == d || dr == SHELL_SOURCE_TRUNCATED);
      if (dr == SHELL_SOURCE_TRUNCATED) {
        CHECK(!actual.prefix_length && !actual.tail_start &&
              !actual.prefix.count);
      } else if (dr == SHELL_SOURCE_COMPLETE || dr == SHELL_SOURCE_INCOMPLETE) {
        CHECK(actual.prefix_length == expected.prefix_length &&
              actual.tail_start == expected.tail_start &&
              actual.incomplete_at == expected.incomplete_at &&
              actual.need == expected.need &&
              actual.header_count == expected.header_count &&
              actual.redirect_count == expected.redirect_count &&
              actual.heredoc_count == expected.heredoc_count);
        CHECK(shellsplit_test_parse_equal(&expected.prefix, &actual.prefix));
        for (size_t k = 0; k < actual.header_count; ++k)
          CHECK(shellsplit_test_header_equal(&expected.headers[k],
                                             &actual.headers[k]));
        for (size_t k = 0; k < actual.redirect_count; ++k)
          CHECK(shellsplit_test_redirect_equal(&expected.redirects[k],
                                               &actual.redirects[k]));
        for (size_t k = 0; k < actual.heredoc_count; ++k)
          CHECK(shellsplit_test_heredoc_equal(&expected.heredocs[k],
                                              &actual.heredocs[k]));
      }
      limits.workspace_size = size;
      CHECK(shell_parse_fast(source, length, &limits, &fast_actual) == f);
      if (f == SHELL_OK)
        CHECK(shellsplit_test_parse_equal(&fast_expected, &fast_actual));
      CHECK(shell_parse_draft(source, length, &limits, &actual) == d);
      CHECK(actual.prefix_length == expected.prefix_length &&
            shellsplit_test_parse_equal(&expected.prefix, &actual.prefix));
      CHECK(!memcmp(source, sources[i], length));
    }
    free(arena);
    free(source);
  }
}

/* A positive cache fact learned on a longer immutable view may not cross
 * the supplied EOF. A negative fact learned on a shorter view may not hide
 * a delimiter that has since become visible. */
static void source_parenthesis_clipped_view_replay(void) {
  static const char *const sources[] = {
      "(echo $(echo x)) tail",
      "(cat <<E'OF'\n)\nEOF\n) tail",
      "(echo \"${x:-)}\") tail",
      "(case x in x) :;; esac) tail",
  };
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    const char *source = sources[i];
    size_t length = strlen(source), size;
    CHECK(shell_source_workspace_size(length, &size));
    void *arena = malloc(size);
    CHECK(arena);
    for (size_t end = 1; end <= length; ++end) {
      size_t expected = 0;
      shell_source_operation_begin(source, length);
      shell_source_workspace_scope_t scope;
      shell_source_workspace_begin_retained(&scope, source, length, arena,
                                            size);
      bool complete =
          shell_source_find_balanced_parentheses(source, end, 0, &expected);
      CHECK(!shell_source_scratch_exhausted() &&
            !shell_source_work_exhausted() &&
            !shell_source_structural_exhausted());
      shell_source_workspace_end(&scope);
      shell_source_operation_end();
      for (unsigned longer = 0; longer < 2; ++longer) {
        shell_source_operation_begin(source, length);
        shell_source_workspace_begin_retained(&scope, source, length, arena,
                                              size);
        size_t ignored = 0, after = 0;
        (void)shell_source_find_balanced_parentheses(
            source, longer ? length : 1, 0, &ignored);
        CHECK(shell_source_find_balanced_parentheses(source, end, 0, &after) ==
              complete);
        CHECK(!complete || after == expected);
        CHECK(!shell_source_scratch_exhausted() &&
              !shell_source_work_exhausted() &&
              !shell_source_structural_exhausted());
        shell_source_workspace_end(&scope);
        shell_source_operation_end();
      }
    }
    free(arena);
  }
}

static void source_empty_compound_tokenizer_result(void) {
  static const char *const unfinished[] = {"time(", "time if", "! time ("};
  for (size_t i = 0; i < sizeof(unfinished) / sizeof(unfinished[0]); ++i) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(unfinished[i], strlen(unfinished[i]),
                                  &commands, &count) == SHELL_TOKENIZE_EPARSE);
    CHECK(commands == NULL && count == 0);
  }
  static const char *const complete[] = {"time", "time ( : )"};
  for (size_t i = 0; i < sizeof(complete) / sizeof(complete[0]); ++i) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(complete[i], strlen(complete[i]), &commands,
                                  &count) == SHELL_TOKENIZE_OK);
    CHECK(count == 1 && commands[0].token_count != 0);
    shell_commands_free(commands, count);
  }
}

static int run_source(int argc, char **argv) {
  (void)argc;
  (void)argv;
  shellsplit_graph_fixture_t fixture;
  CHECK(shellsplit_graph_fixture_init(&fixture, SHELLSPLIT_FIXTURE_SOURCE, 8192,
                                      0, false, 0));
  limits = fixture.limits;
  case_graph_dispatch();
  case_work_limit();
  source_long_utf8_patterns();
  source_substring_long_arithmetic();
  source_scalar_operand_cutoffs();
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_composed_emission_contract());
  CHECK(shellsplit_test_loop_word_cache_cutoff_contract());
  CHECK(shellsplit_test_case_pattern_cutoff_contract());
  CHECK(shellsplit_test_guard_program_transactions());
  CHECK(shellsplit_test_cwd_cutoff_contract());
  CHECK(shellsplit_test_route_intern_cutoff_contract());
  CHECK(shellsplit_test_stream_inventory_cutoff_contract());
  CHECK(shellsplit_test_route_join_cutoff_contract());
  CHECK(shellsplit_test_preparation_cutoff_contract());
  CHECK(shellsplit_test_guard_domain_cutoff_contract());
  CHECK(shellsplit_test_capture_transaction_contract());
  CHECK(shellsplit_test_observation_transaction_contract());
#endif
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  source_raw_token_cutoffs();
#endif
  source_prevalidated_resource_boundaries();
  source_expansion_cache_failure();
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  source_empty_process_projection_cutoffs();
#endif
  source_empty_anomaly_stage_failure();
  source_conditional_resource_boundaries();
  source_redirect_resource_cutoffs();
  source_conditional_truth_resource_cutoffs();
  source_resolved_conditional_cutoffs();
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  source_conditional_and_declaration_scan_cutoffs();
#endif
  source_test_value_resource_cutoffs();
  source_test_program_resource_cutoffs();
  source_test_refresh_transactions();
  source_test_value_transactions();
  source_arithmetic_proof_failures();
  source_test_proof_failures();
  source_test_observer_failures();
  source_conditional_arithmetic_cutoffs();
  source_arithmetic_resolver_scratch_failure();
  source_arithmetic_depth_status();
  source_heredoc_resource_boundaries();
  source_heredoc_recognition_cutoffs();
  source_builtin_cardinality_cutoffs();
  source_builtin_projection_cutoffs();
  source_builtin_visitor_rejection();
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  source_builtin_long_projection_cutoffs();
#endif
  source_heredoc_lookup_scratch_lifetimes();
  source_literal_heredoc_prepare_rollback();
  source_flat_heredoc_prepare_rollback();
  source_heredoc_redirector_cutoffs();
  source_heredoc_cached_failure();
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  source_literal_heredoc_scan_cutoffs();
#endif
  source_abstraction_resource_cutoffs();
  source_legacy_redirect_resource_cutoffs();
  source_processor_transform_cutoffs();
#ifdef SHELLSPLIT_TEST_ALLOCATOR
  source_transform_ownership_faults();
#endif
  source_heredoc_visit_resource_cutoffs();
  source_backtick_scan_resource_cutoffs();
  source_semantic_resource_cutoffs();
  source_semantic_test_transactions();
  source_word_resource_boundaries();
  source_lexical_event_cutoffs();
  source_lexical_classification_cutoffs();
  source_foreign_workspace_lifetimes();
  source_suspended_storage_lifetimes();
  source_foreign_inline_fact_lifetimes();
  source_pattern_classification_cutoffs();
  source_case_resource_boundaries();
  source_composed_pattern_members();
  source_conditional_locale_proofs();
  source_scalar_proof_transactions();
  source_case_proof_transactions();
  source_retained_feature_resource_cutoffs();
  source_test_chart_resource_cutoffs();
#ifdef SHELLSPLIT_TEST_ALLOCATOR
  source_tokenizer_resource_faults();
  source_env_name_verification_faults();
  source_tokenizer_inline_frames();
  source_lexical_resource_faults();
  source_heredoc_ansi_allocation_progress();
  source_builtin_cardinality_allocation_progress();
  source_sustained_public_faults();
  source_arithmetic_projection_allocation_failures();
  source_arithmetic_resolver_allocation_failures();
  source_retained_stage_allocation_failures();
#endif
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  source_tokenizer_work_cutoffs();
  source_fast_range_trim_cutoffs();
  source_array_preparation_cutoffs();
  source_resumed_declaration_cutoffs();
  source_bulk_lexical_probe_cutoffs();
  source_tokenizer_bulk_probe_cutoffs();
  source_late_lexical_probe_cutoffs();
  source_resumed_ansi_escape_cutoff();
  source_parameter_span_cutoffs();
  source_arithmetic_span_cutoffs();
  source_redirect_refusal_cutoffs();
  source_lexical_fact_refusal_cutoffs();
  source_operator_and_pattern_transition_cutoffs();
  source_fragment_kind_boundaries();
  source_fragment_refusal_and_retry();
  source_process_fragment_retry();
  source_executable_event_publication();
  source_executable_process_classification();
  source_heredoc_sequence_refusal();
  source_extglob_frame_contract();
  source_replacement_quote_ownership();
  source_late_boundary_refusals();
  source_sizing_probe_reuse();
  size_t case_work = case_matching_work(512, 64);
  CHECK(case_work && case_matching_work(2048, 256) < 6 * case_work);
  size_t mixed_work = mixed_case_join_work(6);
  CHECK(mixed_work && mixed_case_join_work(24) < 9 * mixed_work);
#endif
  heredocs();
  source_special_parameter_extglob_tail();
  case_special_parameter_words();
  source_conditional_opener_needs_a_word_boundary();
  source_command_word_subscript();
  source_boundary_regressions();
  source_redirect_fragment_graph_contracts();
  source_inline_document_expansion_features();
  source_inline_document_subscript_argv_features();
  source_glob_feature_contexts();
  source_inline_document_literal_control_features();
  source_extglob_body_is_pattern_text();
  source_dollar_pair_does_not_open_a_parameter();
  source_ansi_byte_source();
  source_ansi_nul_words();
  source_if_headers();
  source_heredoc_substitution_depths();
  source_empty_timed_headers();
  source_empty_compound_tokenizer_result();
  source_workspace_replay();
  source_parenthesis_clipped_view_replay();
  source_group_tail_tokenizer_context();
  source_failed_headers_contain_their_words();
  source_failed_headers_retain_owned_extents();
  source_failed_compound_tails_stay_separate();
  source_reserved_eof_prefixes_remain_appendable();
  source_compound_redirect_continuations();
  source_unfinished_extglob_is_appendable();
  source_appendable_boundary_regressions();
  source_followup_append_boundaries();
  source_compound_command_before_if_keyword();
  source_extglob_heredoc_delimiters();
  source_unfinished_parameter_colon();
  source_conditional_process_substitution_openers();
  source_nested_ansi_escape_context();
  source_parameter_word_phases();
  source_selector_recovery();
  source_tentative_delimiters();
  source_recovery();
  source_keyword_recovery();
  source_loop_drafts();
  source_if_classification();
  source_backtick_escape_domains();
  source_capacity_and_work();
#ifdef SHELLSPLIT_TEST_ALLOCATOR
  source_failure_retry();
#endif
  source_forward_prefix_products();
  source_indexed_word_boundaries();
  source_indexed_prefix_uncertainty();
  source_indexed_boundary_failed_reservation();
  source_array_index_work_retry();
  source_scratch_array_exact_fit();
  source_boundary_cache_resource_retry();
  source_indexed_boundary_work();
  source_delimiter_phases();
  source_literal_queue_capacity();
  source_delimiter_fragments();
  source_appendable_brace_and_pipeline_headers();
  source_appendable_negation_process_opener();
  source_appendable_closer_and_delimiter_recovery();
  source_appendable_case_and_arithmetic();
  source_appendable_loop_and_if_markers();
  source_appendable_literal_redirectors();
  source_compound_pending_escapes();
  source_pending_combined_redirector();
  source_pending_redirectors();
  source_missing_redirect_operands();
  source_nested_redirect_recovery();
  source_duplication_recovery();
  source_delimiter_workspace();
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  source_supplied_fast_reuse();
#endif
  cwd();
  shellsplit_graph_fixture_destroy(&fixture);
  puts("source, draft, and static CWD contracts passed");
  return 0;
}
#undef CHECK

int main(int argc, char **argv) {
  return (run_status(argc, argv) | run_source(argc, argv)) != 0;
}
