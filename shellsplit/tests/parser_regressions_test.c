#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "../src/shell_arithmetic_internal.h"
#include "../src/shell_builtin_word_internal.h"
#include "../src/shell_conditional_internal.h"
#include "../src/shell_processor_internal.h"
#include "../src/shell_semantics_internal.h"
#include "../src/shell_source_admission_internal.h"
#include "../src/shell_source_internal.h"
#include "../src/shell_token_context_internal.h"
#include "../src/shell_tokenizer_full_internal.h"
#include "../src/shell_word_internal.h"
#include "shell_abstract.h"
#include "shell_sequence.h"
#include "shell_source.h"
#include "shell_transform.h"
#include "source_compare.h"
#include <stdlib.h>
#if defined(__unix__) || defined(__APPLE__)
#include <sys/mman.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/resource.h>
#include <sys/wait.h>
#endif
#endif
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

/* An incomplete case pattern remains pattern data. Appending its closer
 * must not retroactively remove a subshell or an if-group from earlier
 * lexical tokens. The allocating diagnostic recovery is separate. */
static bool received_case_pattern_group_context(void) {
  static const struct {
    const char *prefix, *suffix;
    size_t depth;
    uint8_t kinds;
  } contexts[] = {
      {"case x in ", ") :;; esac", 1, SHELL_GROUP_CASE},
      {"case x in x) :;; ", ") :;; esac", 1, SHELL_GROUP_CASE},
      {"case x in x) :;& ", ") :;; esac", 1, SHELL_GROUP_CASE},
      {"case x in x) :;;& ", ") :;; esac", 1, SHELL_GROUP_CASE},
      {"{ case x in ", ") :;; esac; }", 2,
       SHELL_GROUP_BRACE | SHELL_GROUP_CASE},
      {"( case x in ", ") :;; esac )", 2,
       SHELL_GROUP_SUBSHELL | SHELL_GROUP_CASE},
      {"case x in x) case y in ", ") :;; esac;; esac", 2, SHELL_GROUP_CASE},
      {"cat <<E; case x in\nignored\nE\n", ") :;; esac", 1, SHELL_GROUP_CASE},
  };
  static const struct {
    const char *received, *repair;
  } patterns[] = {
      {"(", "x"},
      {"(foo", ""},
      {"(foo|", "x"},
      {"(foo|bar", ""},
      {"(if", ""},
      {"(case", ""},
      {"(while", ""},
      {"(for", ""},
      {"(time", ""},
      {"(foo|if", ""},
      {"(foo|case", ""},
      {"(foo|{", ""},
      {"foo|if", ""},
      {"foo|case", ""},
      {"foo|{", ""},
      {"(foo|!", ""},
      {"(foo|[[", ""},
      {"(foo|\"q", "\""},
      {"(foo|$(echo x", ")"},
      {"(foo|@(a|b", ")"},
      {"(foo|\\\n", "x"},
  };
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  unsigned failures = 0;
  for (size_t c = 0; c < sizeof(contexts) / sizeof(*contexts); ++c) {
    for (size_t p = 0; p < sizeof(patterns) / sizeof(*patterns); ++p) {
      char source[256];
      size_t start = strlen(contexts[c].prefix);
      size_t received_end = start + strlen(patterns[p].received);
      for (unsigned complete = 0; complete <= 1; ++complete) {
        int n =
            snprintf(source, sizeof(source), "%s%s%s%s", contexts[c].prefix,
                     patterns[p].received, complete ? patterns[p].repair : "",
                     complete ? contexts[c].suffix : "");
        CHECK(n > 0 && (size_t)n < sizeof(source));
        shell_tokenizer_state_t state;
        shell_token_t token;
        CHECK(shell_tokenizer_init(&state, source, (size_t)n, NULL));
        size_t seen = 0;
        bool correct = true;
        while (shell_tokenizer_next(&state, &token)) {
          if (token.position < start || token.position >= received_end)
            continue;
          seen++;
          correct &= token.group_depth == contexts[c].depth &&
                     token.group_kinds == contexts[c].kinds &&
                     token.type != SHELL_TOKEN_PIPE_NEGATE &&
                     token.type != SHELL_TOKEN_CONDITIONAL_COMMAND &&
                     token.type != SHELL_TOKEN_ARITHMETIC_COMMAND;
        }
        if (!correct || !seen || state.heredoc_error) {
          fprintf(stderr, "case pattern context (%u): %s\n", complete, source);
          ++failures;
        }
        shell_parse_result_t result;
        shell_error_t status =
            shell_parse_fast(source, (size_t)n, &strict, &result);
        CHECK(status == (complete ? SHELL_OK : SHELL_EPARSE));
      }
    }
  }
  CHECK(failures == 0);
  return true;
}

/* The complete-source grammar already identifies these as repairable
 * shorthand declarators. Their received opening punctuation must carry the
 * same enclosing group as the completed empty pair, not a new subshell. */
static bool received_function_declarator_group_context(void) {
  static const struct {
    const char *prefix, *suffix;
    size_t depth;
    uint8_t kinds;
  } contexts[] = {
      {"", "", 0, SHELL_GROUP_NONE},
      {"echo pre; ", "", 0, SHELL_GROUP_NONE},
      {"{ ", "; }", 1, SHELL_GROUP_BRACE},
      {"( ", " )", 1, SHELL_GROUP_SUBSHELL},
      {"if :; then ", "; fi", 1, SHELL_GROUP_IF},
      {"case x in x) ", ";; esac", 1, SHELL_GROUP_CASE},
  };
  static const char *const names[] = {"f",    "f ",   "'f'",   "f\"oo\"",
                                      "a[;]", "${x}", "a\\\nb"};
  static const struct {
    const char *received, *repair;
  } tails[] = {
      {"(", ""}, {"( ", ""}, {"(\\\n", ""}, {"( \\\n\t", ""}, {"(\\", "\n"}};
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  unsigned failures = 0;
  for (size_t c = 0; c < sizeof(contexts) / sizeof(*contexts); ++c) {
    for (size_t f = 0; f < sizeof(names) / sizeof(*names); ++f) {
      for (size_t t = 0; t < sizeof(tails) / sizeof(*tails); ++t) {
        char source[256];
        size_t open = strlen(contexts[c].prefix) + strlen(names[f]);
        for (unsigned complete = 0; complete <= 1; ++complete) {
          int n = snprintf(
              source, sizeof(source), "%s%s%s%s%s%s", contexts[c].prefix,
              names[f], tails[t].received, complete ? tails[t].repair : "",
              complete ? ") { :; }" : "", complete ? contexts[c].suffix : "");
          CHECK(n > 0 && (size_t)n < sizeof(source));
          shell_tokenizer_state_t state;
          shell_token_t token;
          CHECK(shell_tokenizer_init(&state, source, (size_t)n, NULL));
          bool found = false, correct = true;
          while (shell_tokenizer_next(&state, &token)) {
            if (token.position != open)
              continue;
            found = true;
            correct &= token.type == SHELL_TOKEN_GROUP_START &&
                       token.group_depth == contexts[c].depth &&
                       token.group_kinds == contexts[c].kinds;
          }
          if (!found || !correct || state.heredoc_error) {
            fprintf(stderr, "function declarator context (%u): %s\n", complete,
                    source);
            ++failures;
          }
          shell_parse_result_t result;
          shell_error_t status =
              shell_parse_fast(source, (size_t)n, &strict, &result);
          CHECK(status == (complete ? SHELL_OK : SHELL_EPARSE));
        }
      }
    }
  }
  /* A keyword-form function may have a subshell body without (). The
   * incomplete '(' is ambiguous and must retain that existing framing. */
  static const char *const controls[] = {"function f(", "function f( : )",
                                         "echo f(", "f(a", "f(\n"};
  for (size_t i = 0; i < sizeof(controls) / sizeof(*controls); ++i) {
    const char *source = controls[i];
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, strlen(source), NULL));
    bool found = false;
    while (shell_tokenizer_next(&state, &token)) {
      if (token.type == SHELL_TOKEN_GROUP_START) {
        CHECK(token.group_depth == 1 &&
              token.group_kinds == SHELL_GROUP_SUBSHELL);
        found = true;
      }
    }
    CHECK(found && !state.heredoc_error);
  }
  CHECK(failures == 0);
  return true;
}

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

/* Bash recognizes `((` as an arithmetic-command opener only when the
 * matching interior `)` is followed by a physically adjacent second `)`.
 * Otherwise it falls back to two nested subshells for compatibility. Keep the
 * draft and strict parsers aligned on both sides of that ambiguity. */
static bool arithmetic_command_subshell_fallback(void) {
  static const struct {
    const char *source;
    shell_command_kind_t kind;
    uint32_t header_count;
    size_t arithmetic_start, arithmetic_length;
  } cases[] = {
      {"((1))", SHELL_COMMAND_ARITHMETIC, 1, 2, 1},
      {"(( (1) ))", SHELL_COMMAND_ARITHMETIC, 1, 2, 5},
      {"((1) )", SHELL_COMMAND_GROUP, 3, 0, 0},
      {"((1)\n)", SHELL_COMMAND_GROUP, 3, 0, 0},
      {"((1)\\\n)", SHELL_COMMAND_GROUP, 3, 0, 0},
      {"((1+2)\n)", SHELL_COMMAND_GROUP, 3, 0, 0},
  };
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  shell_parse_result_t fast;
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    CHECK(shell_parse_draft(source, length, NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(draft.prefix_length == length &&
          draft.header_count == cases[i].header_count);
    CHECK(draft.headers[0].kind == cases[i].kind && draft.headers[0].compound &&
          draft.headers[0].complete && draft.headers[0].source.start == 0 &&
          draft.headers[0].source.length == length);
    if (cases[i].kind == SHELL_COMMAND_ARITHMETIC) {
      CHECK(draft.headers[0].arithmetic_expression.start ==
                cases[i].arithmetic_start &&
            draft.headers[0].arithmetic_expression.length ==
                cases[i].arithmetic_length);
    } else {
      CHECK(draft.headers[1].kind == SHELL_COMMAND_GROUP &&
            draft.headers[1].compound && draft.headers[1].complete &&
            draft.headers[1].group_depth == 1);
      CHECK(draft.headers[2].kind == SHELL_COMMAND_SIMPLE &&
            !draft.headers[2].compound && draft.headers[2].complete &&
            draft.headers[2].group_depth == 2 &&
            draft.headers[2].word_count == 1);
    }
    CHECK(shell_parse_fast(source, length, &strict, &fast) == SHELL_OK);
    CHECK(fast.group_count ==
          (cases[i].kind == SHELL_COMMAND_ARITHMETIC ? 0u : 2u));
  }
  return true;
}

static bool rejected_conditional_kind(void) {
  static const struct {
    const char *source;
    shell_source_status_t status;
  } cases[] = {{"[[ x == ]] ", SHELL_SOURCE_INVALID},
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

/* A process substitution continues the operand word; it is not a boundary
 * for a preceding spelling of the conditional closing token. */
static bool conditional_closer_process_word(void) {
  static const char *const sources[] = {
      "[[ ]]<(:) ]]",    "[[ ]]>(:) ]]",     "[[ -n ]]<(:) ]]",
      "[[ -z ]]>(:) ]]", "[[ ]]\\\n<(:) ]]", "[[ -n ]]<\\\n(:) ]]"};
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    const char *source = sources[i];
    size_t length = strlen(source);
    shell_parse_result_t fast;
    CHECK(shell_parse_draft(source, length, NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(draft.header_count == 2 && draft.headers[0].complete &&
          draft.headers[0].kind == SHELL_COMMAND_CONDITIONAL &&
          draft.headers[0].conditional_operand_count == 1 &&
          draft.headers[1].complete && draft.headers[1].group_depth == 1);
    shell_source_span_t operand = draft.headers[0].conditional_operands[0];
    CHECK(operand.start == (size_t)(strstr(source, "]]") - source) &&
          operand.start + operand.length == length - 3);
    CHECK(draft.headers[1].word_count == 1 &&
          source[draft.headers[1].words[0].start] == ':' &&
          draft.headers[1].words[0].length == 1);
    CHECK(shell_parse_fast(source, length, &strict, &fast) == SHELL_OK &&
          fast.count == 1 && fast.cmds[0].kind == SHELL_COMMAND_CONDITIONAL &&
          (fast.cmds[0].features & SHELL_FEAT_PROCESS_SUB));
  }
  static const char invalid[] = "[[ -n x ]]<(:)";
  CHECK(shell_parse_draft(invalid, sizeof(invalid) - 1, NULL, &draft) ==
        SHELL_SOURCE_INVALID);
  return true;
}

/* The word is not committed while its final punctuation can still become
 * a process substitution, including in an operand position spelling ]]. */
static bool conditional_pending_process_word(void) {
  static const char *const sources[] = {
      "[[ x<",  "[[ -n x>",  "[[ x -eq 1<",  "[[ x<\\",   "[[ x<\\\n",
      "[[ ]]<", "[[ -n ]]>", "[[ x -eq ]]<", "[[ ]]\\\n<"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    const char *source = sources[i];
    size_t length = strlen(source);
    CHECK(shell_parse_draft(source, length, NULL, &draft) ==
          SHELL_SOURCE_INCOMPLETE);
    CHECK(draft.need == SHELL_SOURCE_NEEDS_CONDITIONAL &&
          draft.header_count == 1 && !draft.headers[0].complete);
    const shell_source_header_t *header = &draft.headers[0];
    CHECK(header->conditional_operand_count > 0);
    shell_source_span_t word =
        header->conditional_operands[header->conditional_operand_count - 1];
    CHECK(word.start + word.length == length);
    char completed[64];
    int written = snprintf(completed, sizeof(completed), "%s%s(:) ]]", source,
                           source[length - 1] == '\\' ? "\n" : "");
    CHECK(written > 0 && (size_t)written < sizeof(completed));
    CHECK(shell_parse_draft(completed, (size_t)written, NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
  }
  static const char redirect[] = "[[ x ]]<";
  CHECK(shell_parse_draft(redirect, sizeof(redirect) - 1, NULL, &draft) ==
        SHELL_SOURCE_INCOMPLETE);
  CHECK(draft.need == SHELL_SOURCE_NEEDS_REDIRECT);
  return true;
}

/* An apparent closer in operand position is not committed at received EOF.
 * Appending a suffix can turn it into data; a closed child cannot do that. */
static bool conditional_operand_closer_eof(void) {
  static const char *const prefixes[] = {
      "[[ ]]",
      "[[ ! ]]",
      "[[ -n ]]",
      "[[ -z ]]",
      "[[ x == ]]",
      "[[ x != ]]",
      "[[ x -nt ]]",
      "[[ x -eq ]]",
      "[[ x && ]]",
      "[[ x || ! ]]",
      "[[ ( ]]",
      "[[ x == ]\\\n]",
      "echo $([[ x == ]]",
      "if [[ x == ]]",
  };
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  shell_parse_result_t fast;
  for (size_t i = 0; i < sizeof(prefixes) / sizeof(*prefixes); ++i) {
    const char *source = prefixes[i];
    size_t length = strlen(source);
    CHECK(shell_parse_draft(source, length, NULL, &draft) ==
          SHELL_SOURCE_INCOMPLETE);
    CHECK(shell_parse_fast(source, length, &strict, &fast) == SHELL_EPARSE);
    shell_processed_commands_t processed = {0};
    CHECK(shell_process_commands(source, length, NULL, &processed) ==
          SHELL_PROCESS_EPARSE);
    CHECK(!processed.commands && !processed.command_count);
    char completed[96];
    const char *suffix = i == 10   ? "x ) ]]"
                         : i == 12 ? "x ]])"
                         : i == 13 ? "x ]]; then :; fi"
                                   : "x ]]";
    int n = snprintf(completed, sizeof(completed), "%s%s", source, suffix);
    CHECK(n > 0 && (size_t)n < sizeof(completed));
    CHECK(shell_parse_draft(completed, (size_t)n, NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(shell_parse_fast(completed, (size_t)n, &strict, &fast) == SHELL_OK);
  }
  static const char *const committed[] = {
      "[[ ]] ",        "[[ ! ]];",           "[[ -n ]]\n",
      "[[ x == ]] ",   "echo $([[ x == ]])", "echo $([[ -n ]])",
      "echo $([[ ]])", "[[ x && ]] ",        "[[ ( ]] )",
  };
  for (size_t i = 0; i < sizeof(committed) / sizeof(*committed); ++i) {
    size_t length = strlen(committed[i]);
    CHECK(shell_parse_draft(committed[i], length, NULL, &draft) ==
          SHELL_SOURCE_INVALID);
    CHECK(shell_parse_fast(committed[i], length, &strict, &fast) ==
          SHELL_EPARSE);
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(committed[i], length, &commands, &count) ==
          SHELL_TOKENIZE_EPARSE);
    CHECK(!commands && !count);
  }
  return true;
}

/* A process substitution can be a whole pattern word or continue it. Raw
 * angle brackets at received EOF have not yet committed to redirection. */
static bool case_pending_process_pattern(void) {
  static const char *const prefixes[] = {
      "case x in <",      "case x in x<",        "case x in x>",
      "case x in a|<",    "case x in (>",        "case x in a|x<\\",
      "case x in x>\\\n", "echo $(case x in x<",
  };
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  shell_parse_result_t fast;
  for (size_t i = 0; i < sizeof(prefixes) / sizeof(*prefixes); ++i) {
    const char *source = prefixes[i];
    size_t length = strlen(source);
    CHECK(shell_parse_draft(source, length, NULL, &draft) ==
          SHELL_SOURCE_INCOMPLETE);
    CHECK(shell_parse_fast(source, length, &strict, &fast) == SHELL_EPARSE);
    char completed[96];
    int n =
        snprintf(completed, sizeof(completed), "%s%s(:)) :;; esac%s", source,
                 source[length - 1] == '\\' ? "\n" : "", i == 7 ? ")" : "");
    CHECK(n > 0 && (size_t)n < sizeof(completed));
    /* Dynamic patterns are unsupported for semantic draft projection but
     * their complete syntax is recognized. */
    CHECK(shell_parse_fast(completed, (size_t)n, &strict, &fast) == SHELL_OK);
  }
  static const char *const committed[] = {
      "case x in < ",   "case x in x< ",        "case x in x <",
      "case x in a|<)", "echo $(case x in x<)",
  };
  for (size_t i = 0; i < sizeof(committed) / sizeof(*committed); ++i) {
    size_t length = strlen(committed[i]);
    CHECK(shell_parse_draft(committed[i], length, NULL, &draft) ==
          SHELL_SOURCE_INVALID);
    CHECK(shell_parse_fast(committed[i], length, &strict, &fast) ==
          SHELL_EPARSE);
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

static bool later_combined_append_command_reset(void) {
  static const char *const invalid[] = {"a=1; >f &>>a=x",   "a=1 && >f &>>a=x",
                                        "a=1 | >f &>>a=x",  "a=1\n>f &>>a=x",
                                        "a=1 || >f &>>a=x", "a=1 & >f &>>a=x"};
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    size_t length = strlen(invalid[i]);
    CHECK(shell_parse_draft(invalid[i], length, NULL, &draft) ==
          SHELL_SOURCE_INVALID);
    CHECK(shell_parse_fast(invalid[i], length, &strict, &draft.prefix) ==
          SHELL_EPARSE);
  }
  static const char valid[] = "a=1; b=2 >f &>>a=x";
  CHECK(shell_parse_draft(valid, sizeof(valid) - 1, NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  return true;
}

static bool later_combined_append_quoted_assignment(void) {
  static const char *const invalid[] = {">f &>>a=\"x\"", ">f &>>a='x'",
                                        ">f &>>a=\\x", ">f &>>a[\"0\"]=x"};
  static const char *const valid[] = {">f &>>\"a=x\"", ">f &>>a\\=x",
                                      "a=1 >f &>>a=\"x\""};
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    size_t length = strlen(invalid[i]);
    CHECK(shell_parse_draft(invalid[i], length, NULL, &draft) ==
          SHELL_SOURCE_INVALID);
    CHECK(shell_parse_fast(invalid[i], length, &strict, &draft.prefix) ==
          SHELL_EPARSE);
  }
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); ++i) {
    size_t length = strlen(valid[i]);
    CHECK(shell_parse_draft(valid[i], length, NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(shell_parse_fast(valid[i], length, &strict, &draft.prefix) ==
          SHELL_OK);
  }
  return true;
}

static bool later_combined_append_quoted_subscript_boundaries(void) {
  static const char *const sources[] = {">f &>>a[\"x\";]", ">f &>>a[\"x\" y]"};
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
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

static bool quoted_function_declarators(void) {
  static const char *const sources[] = {"f\\o() { :; }", "\"f\"() { :; }",
                                        "f'o'() { :; }"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    const char *source = sources[i];
    size_t length = strlen(source);
    CHECK(shell_parse_draft(source, length, NULL, &draft) ==
          SHELL_SOURCE_UNSUPPORTED);
    CHECK(shell_tokenizer_syntax_status(source, length, false) == SHELL_OK);
    CHECK(shell_tokenizer_syntax_status(source, length, true) == SHELL_OK);
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status =
        shell_tokenize_commands(source, length, &commands, &count);
    shell_commands_free(commands, count);
    CHECK(status == SHELL_TOKENIZE_OK);
  }
  return true;
}

static bool later_combined_append_loop_grammar(void) {
  static const char *const invalid[] = {"while :; do >f &>>a=x; done",
                                        "for i in x; do >f &>>a=x; done",
                                        "until :; do >f &>>a=\"x\"; done"};
  static const char *const valid[] = {"while :; do >f &>>\"a=x\"; done",
                                      "for i in x; do a=1 >f &>>a=x; done"};
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    const char *source = invalid[i];
    size_t length = strlen(source);
    CHECK(shell_parse_fast(source, length, &strict, &draft.prefix) ==
          SHELL_EPARSE);
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status =
        shell_tokenize_commands(source, length, &commands, &count);
    shell_commands_free(commands, count);
    CHECK(status == SHELL_TOKENIZE_EPARSE);
  }
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); ++i)
    CHECK(shell_parse_fast(valid[i], strlen(valid[i]), &strict,
                           &draft.prefix) == SHELL_OK);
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

/* The canonical type sequence must see glob syntax spanning fragments. */
static bool fragmented_glob_type_sequence(void) {
  static const struct {
    const char *source, *expected;
    size_t stages;
  } cases[] = {
      {"echo \"\"[$(echo x)]\"\"", "13:4:echo,3:STR,,12:4:echo,2:GB,,", 2},
      {"echo $(echo x)[$(echo y)]",
       "13:4:echo,3:STR,,13:4:echo,3:STR,,12:4:echo,2:GB,,", 3},
      {"echo $((1))[$(echo x)]", "13:4:echo,3:STR,,12:4:echo,2:GB,,", 2},
      {"echo \"\"[<(echo x)]\"\"", "13:4:echo,3:STR,,12:4:echo,2:GB,,", 2},
      {"echo $(echo x)", "13:4:echo,3:STR,,12:4:echo,2:CS,,", 2},
      {"echo \"[$(echo x)]\"", "13:4:echo,3:STR,,13:4:echo,3:STR,,", 2},
      {"echo \\[$(echo x)]", "13:4:echo,3:STR,,13:4:echo,3:STR,,", 2},
      {"export a=[$(echo x)]", "13:4:echo,3:STR,,15:6:export,3:STR,,", 2},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    shell_netstring_buffer_t type = {0}, raw = {0}, paired = {0};
    const char *source = cases[i].source, *expected = cases[i].expected;
    size_t count = 0, paired_count = 0, length = strlen(source);
    bool ok =
        shell_build_type_netseq_buffer(source, length, NULL, &type, &count) ==
            SHELL_PROCESS_OK &&
        shell_build_anomaly_netseqs_buffer(source, length, NULL, &raw, &paired,
                                           &paired_count) == SHELL_PROCESS_OK &&
        count == cases[i].stages && paired_count == count &&
        type.length == strlen(expected) && paired.length == type.length &&
        !memcmp(type.data, expected, type.length) &&
        !memcmp(type.data, paired.data, type.length);
    shell_netstring_buffer_free(&type);
    shell_netstring_buffer_free(&raw);
    shell_netstring_buffer_free(&paired);
    CHECK(ok);
  }
  return true;
}

/* Compound-owned redirect expansions are siblings of the body stages,
 * not children of the final flattened simple command. Preserve declaration
 * order for queued documents and child-before-parent for ordinary words. */
static bool compound_redirect_sequence_order(void) {
  static const struct {
    const char *source, *expected;
    size_t stages;
  } cases[] = {
      {"{ a; b; } >$(c)", "1:a,1:b,1:c,", 3},
      {"( a ) >$(b)", "1:a,1:b,", 2},
      {"if a; then b; fi >$(c)", "1:a,1:b,1:c,", 3},
      {"case $(a) in *) b;; esac >$(c)", "1:a,1:b,1:c,", 3},
      {"{ a; { b; } >$(c); } >$(d); e", "1:a,1:b,1:c,1:d,1:e,", 5},
      {"{ a $(b); } >$(c)", "1:b,1:a,1:c,", 3},
      {"{ a; case $(b) in esac; } >$(c)", "1:a,1:b,1:c,", 3},
      {"{ a; } &>$(b)", "1:a,1:b,", 2},
      {"{ a <<A; } <<B\n$(b)\nA\n$(c)\nB\nd", "1:b,1:a,1:c,1:d,", 4},
      {"{ a; } <<A >$(b)\n$(c)\nA\nd", "1:a,1:c,1:b,1:d,", 4},
      {"{ >$(a); } >$(b)", "1:a,0:,1:b,", 3},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source), count = 0, raw_count = 0, type_count = 0;
    shell_netstring_buffer_t raw = {0}, type = {0}, paired_raw = {0},
                             paired_type = {0};
    bool ok = shell_build_anomaly_netseqs_buffer(source, length, NULL,
                                                 &paired_raw, &paired_type,
                                                 &count) == SHELL_PROCESS_OK &&
              shell_build_command_netseq_buffer(
                  source, length, NULL, &raw, &raw_count) == SHELL_PROCESS_OK &&
              shell_build_type_netseq_buffer(source, length, NULL, &type,
                                             &type_count) == SHELL_PROCESS_OK &&
              count == cases[i].stages && raw_count == count &&
              type_count == count && raw.length == strlen(cases[i].expected) &&
              !memcmp(raw.data, cases[i].expected, raw.length) &&
              paired_raw.length == raw.length &&
              !memcmp(paired_raw.data, raw.data, raw.length) &&
              paired_type.length == type.length &&
              !memcmp(paired_type.data, type.data, type.length);
    shell_netstring_iter_t names, types;
    ok = ok &&
         shell_netstring_iter_init(&names, raw.data, raw.length) ==
             SHELL_NETSTRING_OK &&
         shell_netstring_iter_init(&types, type.data, type.length) ==
             SHELL_NETSTRING_OK;
    for (size_t stage = 0; ok && stage < count; ++stage) {
      shell_netstring_view_t name, typed, argv0;
      shell_netstring_iter_t words;
      ok = shell_netstring_iter_next(&names, &name) == SHELL_NETSTRING_OK &&
           shell_netstring_iter_next(&types, &typed) == SHELL_NETSTRING_OK &&
           shell_netstring_iter_init(&words, typed.payload,
                                     typed.payload_length) ==
               SHELL_NETSTRING_OK &&
           shell_netstring_iter_next(&words, &argv0) == SHELL_NETSTRING_OK &&
           name.payload_length == argv0.payload_length &&
           !memcmp(name.payload, argv0.payload, name.payload_length);
    }
    shell_netstring_buffer_free(&raw);
    shell_netstring_buffer_free(&type);
    shell_netstring_buffer_free(&paired_raw);
    shell_netstring_buffer_free(&paired_type);
    if (!ok)
      fprintf(stderr, "compound sequence case: %s\n", source);
    CHECK(ok);
  }
  return true;
}

/* A deferred heredoc cannot repair a missing operand on the declaration line.
 */
static bool heredoc_does_not_mask_missing_redirect(void) {
  static const char *const invalid[] = {
      "cat <<Q >#comment", "cat <<Q > #comment", "cat <<Q; { :; } >#comment"};
  for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i)
    CHECK(shell_parse_draft(invalid[i], strlen(invalid[i]), NULL, &draft) ==
          SHELL_SOURCE_INVALID);
  static const char *const pending[] = {"cat <<Q >", "cat <<Q; { :; } >"};
  for (size_t i = 0; i < sizeof(pending) / sizeof(pending[0]); ++i) {
    CHECK(shell_parse_draft(pending[i], strlen(pending[i]), NULL, &draft) ==
          SHELL_SOURCE_INCOMPLETE);
    CHECK(draft.need == SHELL_SOURCE_NEEDS_REDIRECT);
  }
  CHECK(shell_parse_draft("cat <<Q", 7, NULL, &draft) ==
            SHELL_SOURCE_INCOMPLETE &&
        draft.need == SHELL_SOURCE_NEEDS_HEREDOC_HEADER);
  CHECK(shell_parse_draft("cat <<Q\n", 8, NULL, &draft) ==
            SHELL_SOURCE_INCOMPLETE &&
        draft.need == SHELL_SOURCE_NEEDS_HEREDOC_BODY);
  static const char complete[] = "cat <<Q >f\nQ\n";
  CHECK(shell_parse_draft(complete, sizeof(complete) - 1, NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  return true;
}

/* Delimiter quote metadata does not turn a heredoc operator into a word. */
static bool heredoc_operator_is_structural(void) {
  static const char *const invalid[] = {
      ": > <<E\na\nE\n",
      ": > <<'E'\na\nE\n",
      ": > <<\"E\"\na\nE\n",
      ": > <<\\E\na\nE\n",
      ": > <<-'E'\n\ta\n\tE\n",
      ": > 3<<'E'\na\nE\n",
      "{ :; } > <<'E'\na\nE\n",
      "echo \"$(: > <<'E'\na\nE\n)\"",
      "echo \"$(&> <<'E'\na\nE\n)\"",
      "echo <(: > <<'E'\na\nE\n)",
  };
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  shell_parse_result_t fast;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
    const char *source = invalid[i];
    size_t length = strlen(source);
    CHECK(shell_parse_draft(source, length, NULL, &draft) ==
          SHELL_SOURCE_INVALID);
    CHECK(draft.prefix_length == 0);
    const char *operator = strstr(source, "<<");
    if (operator > source && operator[-1] == '3')
      --operator;
    CHECK(draft.invalid_at == (size_t)(operator - source));
    CHECK(shell_parse_fast(source, length, &strict, &fast) == SHELL_EPARSE);
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(source, length, &commands, &count) ==
          SHELL_TOKENIZE_EPARSE);
    CHECK(commands == NULL && count == 0);
  }
  static const char *const valid[] = {
      ": >out <<'E'\na\nE\n",         ": >out <<\\E\na\nE\n",
      "{ :; } >out <<'E'\na\nE\n",    "echo \"$(: >out <<'E'\na\nE\n)\"",
      "echo <(: >out <<'E'\na\nE\n)", ": > '<<E'",
  };
  for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); ++i) {
    const char *source = valid[i];
    size_t length = strlen(source);
    CHECK(shell_parse_draft(source, length, NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(draft.prefix_length == length);
    for (size_t h = 0; h < draft.header_count; ++h)
      CHECK(draft.headers[h].complete);
    if (i < sizeof(valid) / sizeof(valid[0]) - 1) {
      CHECK(draft.heredoc_count == 1);
      CHECK(draft.heredocs[0].content.flags &
            SHELL_DEP_DOC_FLAG_HEREDOC_LITERAL);
    } else {
      CHECK(draft.heredoc_count == 0);
    }
    CHECK(shell_parse_fast(source, length, &strict, &fast) == SHELL_OK);
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status =
        shell_tokenize_commands(source, length, &commands, &count);
    shell_commands_free(commands, count);
    CHECK(status == SHELL_TOKENIZE_OK);
  }
  return true;
}

static bool env_name_rejects_embedded_nul(void) {
  static const char bad[] = {'X', '=', 'a', '\0', 'b'};
  static const char good[] = "X=a";
  shell_dep_doc_t doc = {.kind = SHELL_DOC_ENVVAR,
                         .name = bad,
                         .name_len = 1,
                         .value = bad + 2,
                         .value_len = 3};
  size_t measured = 123, written = 123;
  char destination = '!';
  CHECK(!shell_dep_doc_env_name_length(&doc, &measured) && measured == 0);
  CHECK(!shell_dep_doc_write_env_name(&doc, &destination, 1, &written) &&
        written == 0 && destination == '!');
  CHECK(!shell_dep_doc_env_name_equals(&doc, "X", 1));
  doc.name = good;
  doc.value = good + 2;
  doc.value_len = 1;
  CHECK(shell_dep_doc_env_name_length(&doc, &measured) && measured == 1);
  CHECK(shell_dep_doc_write_env_name(&doc, &destination, 1, &written) &&
        written == 1 && destination == 'X');
  CHECK(shell_dep_doc_env_name_equals(&doc, "X", 1));
  return true;
}

/* Assignment name accessors validate the whole external span, not just its
 * identifier. The graph integrity validator's 4096-byte heuristic is not
 * an admission proof for this API. */
static bool env_name_verifies_long_assignment(void) {
  char source[5000];
  memset(source, 'a', sizeof(source));
  source[0] = 'X';
  source[1] = '=';
  shell_dep_doc_t doc = {.kind = SHELL_DOC_ENVVAR,
                         .name = source,
                         .name_len = 1,
                         .value = source + 2,
                         .value_len = sizeof(source) - 2};
  size_t measured = 0, written = 0;
  char destination = '!';
  CHECK(shell_dep_doc_env_name_length(&doc, &measured) && measured == 1);
  CHECK(shell_dep_doc_write_env_name(&doc, &destination, 1, &written) &&
        written == 1 && destination == 'X');
  CHECK(shell_dep_doc_env_name_equals(&doc, "X", 1));
  const char invalid[] = {' ', '\0', '\x7f', '\''};
  for (size_t i = 0; i < sizeof(invalid); ++i) {
    source[4500] = invalid[i];
    measured = written = 99;
    destination = '!';
    CHECK(!shell_dep_doc_env_name_length(&doc, &measured) && !measured);
    CHECK(!shell_dep_doc_write_env_name(&doc, &destination, 1, &written) &&
          !written && destination == '!');
    CHECK(!shell_dep_doc_env_name_equals(&doc, "X", 1));
  }
  return true;
}

static bool env_name_write_independent_work_scope(void) {
  static const char source[] = "ABCDEF=value";
  shell_dep_doc_t doc = {.kind = SHELL_DOC_ENVVAR,
                         .name = source,
                         .name_len = 6,
                         .value = source + 7,
                         .value_len = sizeof(source) - 8};
  for (size_t budget = 0; budget < 16; ++budget) {
    SHELL_SOURCE_INLINE_STORAGE(storage);
    SHELL_SOURCE_OPERATION_BEGIN(storage, source, sizeof(source) - 1);
    shell_source_work_limit(budget);
    char destination[6];
    memset(destination, '!', sizeof(destination));
    size_t written = 99;
    bool ok = shell_dep_doc_write_env_name(&doc, destination,
                                           sizeof(destination), &written);
    bool preserved =
        shell_source_operation_active() && !shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(ok && written == sizeof(destination) &&
          !memcmp(destination, "ABCDEF", sizeof(destination)) && preserved);
  }
  return true;
}

static bool byte_admission_stops_at_work_limit(void) {
  char source[4096];
  memset(source, 'a', sizeof(source));
  source[sizeof(source) - 1] = '\0';
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shellsplit_test_source_scan_reset();
#endif
  shell_source_work_begin(sizeof(source));
  shell_source_work_limit(4);
  shell_source_status_t status =
      shell_source_bytes_status(source, sizeof(source));
  bool exhausted = shell_source_work_exhausted();
  shell_source_work_end();
  CHECK(status == SHELL_SOURCE_TRUNCATED && exhausted);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_BYTE_VALIDATION_BYTES) == 4);
#endif
  CHECK(shell_source_bytes_status(source, sizeof(source)) ==
        SHELL_SOURCE_INVALID_INPUT);
  return true;
}

/* Structured consumers store offsets in uint32_t. An unrepresentable source
 * must be rejected before the owned-workspace sizing census. A large virtual
 * read-only mapping provides a real length-delimited span without committing
 * gigabytes of physical memory. The work cap bounds the old failure path. */
static bool structured_source_length_preflight(void) {
#if defined(MAP_ANONYMOUS) && SIZE_MAX > UINT32_MAX
  const size_t length = (size_t)UINT32_MAX + 1;
  int flags = MAP_PRIVATE | MAP_ANONYMOUS;
#ifdef MAP_NORESERVE
  flags |= MAP_NORESERVE;
#endif
  char *source = mmap(NULL, length, PROT_READ | PROT_WRITE, flags, -1, 0);
  if (source == MAP_FAILED) {
    /* The address-space grant is optional on constrained test runners. */
    return true;
  }
  /* Keep the first bytes admissible: an immediate NUL would let the byte
   * validator reject the input for the wrong reason before its work stop. */
  memset(source, 'x', 64);
  if (mprotect(source, length, PROT_READ) != 0) {
    munmap(source, length);
    return true;
  }
  shell_processed_commands_t processed = {0};
  shell_anomaly_stages_t stages = {0};
  shell_abstract_command_t *abstracted = NULL;
  shell_netstring_buffer_t raw = {0}, typed = {0};
  static shell_dep_graph_t graph;
  size_t count = 0;
  bool features = false;
  bool ok = true;
  for (unsigned api = 0; api < 7; ++api) {
    shell_source_work_begin(length);
    shell_source_work_limit(16);
    if (api == 0)
      ok &= shell_process_commands(source, length, NULL, &processed) ==
            SHELL_PROCESS_EINPUT;
    else if (api == 1)
      ok &= shell_anomaly_stages_parse(source, length, NULL, &stages) ==
            SHELL_PROCESS_EINPUT;
    else if (api == 2)
      ok &= shell_build_netargv_sequence_buffer(source, length, NULL, &raw,
                                                &count, &features) ==
            SHELL_PROCESS_EINPUT;
    else if (api == 3)
      ok &=
          shell_build_anomaly_netseqs_buffer(source, length, NULL, &raw, &typed,
                                             &count) == SHELL_PROCESS_EINPUT;
    else if (api == 4)
      ok &= shell_abstract_command_parse(source, length, &abstracted) ==
            SHELL_ABSTRACT_EINPUT;
    else if (api == 5)
      ok &= shell_dep_graph_parse(source, length, NULL, NULL, &graph) ==
            SHELL_DEP_EINPUT;
    else {
      shell_parse_result_t strict = {0};
      ok &= shell_process_validate_supported_source(source, length, &strict) ==
            SHELL_PROCESS_EINPUT;
    }
    ok &= !shell_source_work_exhausted();
    shell_source_work_end();
    ok &= !processed.commands && !processed.command_count && !stages.commands &&
          !stages.count && !raw.data && !typed.data && !count && !features &&
          !graph.node_count && !graph.edge_count && !abstracted;
    shell_processed_commands_free(&processed);
    shell_anomaly_stages_free(&stages);
    shell_abstract_command_free(abstracted);
    shell_netstring_buffer_free(&raw);
    shell_netstring_buffer_free(&typed);
  }
  munmap(source, length);
  CHECK(ok);
#endif
  return true;
}

static bool incomplete_heredoc_retains_strip_tabs(void) {
  static const struct {
    const char *source;
    bool strip;
  } cases[] = {
      {"cat <<-", true}, {"cat <<-\"Q", true}, {"cat <<-$(echo", true},
      {"cat <<", false}, {"cat <<\"Q", false}, {"cat <<$(echo", false},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    const char *source = cases[i].source;
    CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
          SHELL_SOURCE_INCOMPLETE);
    CHECK(draft.heredoc_count == 1 && !draft.heredocs[0].header_complete &&
          draft.heredocs[0].redirect == UINT32_MAX &&
          !!(draft.heredocs[0].content.flags &
             SHELL_DEP_DOC_FLAG_HEREDOC_STRIP_TABS) == cases[i].strip);
  }
  return true;
}

/* An external graph's delimiter storage is required to cover only name_len
 * bytes. Use a guard page where available, and exact-sized storage otherwise
 * (also suitable for sanitizer builds). */
static bool malformed_heredoc_name_bounds(void) {
  static shell_dep_graph_t graph;
  static const char source[] = "cat <<Q\nQ\n";
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  size_t bytes, extra, alignment = shell_dep_workspace_alignment();
  CHECK(shell_dep_workspace_size(&limits, &bytes) &&
        shell_source_workspace_size(sizeof(source) - 1, &extra));
  bytes = (bytes + extra + alignment - 1) / alignment * alignment;
  limits.workspace = aligned_alloc(alignment, bytes);
  CHECK(limits.workspace);
  limits.workspace_size = bytes;
  bool parsed = shell_dep_graph_parse(source, sizeof(source) - 1, "/tmp",
                                      &limits, &graph) == SHELL_DEP_OK &&
                shell_dep_graph_validate(&graph).valid;
  CHECK(parsed);
  shell_dep_doc_t *doc = NULL;
  for (uint32_t i = 0; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_DOC &&
        graph.nodes[i].doc.kind == SHELL_DOC_HEREDOC) {
      doc = &graph.nodes[i].doc;
      break;
    }
  CHECK(doc);
#if defined(MAP_ANONYMOUS)
  long page_size = sysconf(_SC_PAGESIZE);
  CHECK(page_size >= 2);
  size_t page = (size_t)page_size;
  char *mapping = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  CHECK(mapping != MAP_FAILED);
  CHECK(mprotect(mapping + page, page, PROT_NONE) == 0);
  char *bad = mapping + page - 2;
#else
  char *bad = malloc(2);
  CHECK(bad);
#endif
  bad[0] = '"';
  bad[1] = '\\';
  doc->name = bad;
  doc->name_len = 2;
  bool valid = shell_dep_graph_validate(&graph).valid;
#if defined(MAP_ANONYMOUS)
  munmap(mapping, 2 * page);
#else
  free(bad);
#endif
  free(limits.workspace);
  CHECK(!valid);
  return true;
}

/* The byte-domain pass also uses the lexical framer. An unfinished child can
 * expose comment bytes in a tentative outer token stream; a delimiter found
 * by that stream is not a framing fact for the real child's declaration. */
static bool heredoc_cache_declaration_identity(void) {
  static const char *const incomplete[] = {
      "echo \"$(cat <<A; case x #\"<<B\nB\nin x) esac)\" # e",
      "echo \"$(cat <<A; case x #\"<<B\nB\nin x) esac)\" # \xc3\xa9",
      "echo \"$(cat <<A; case x #\xc3\xa9\"<<B\nB\nin x) esac)\"",
      "echo \"$(cat <<'\xc3\xa9'; case x #\"<<B\nB\nin x) esac)\"",
  };
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  shell_parse_result_t fast;
  for (size_t i = 0; i < sizeof(incomplete) / sizeof(incomplete[0]); ++i) {
    const char *source = incomplete[i];
    size_t length = strlen(source);
    CHECK(shell_parse_draft(source, length, NULL, &draft) ==
          SHELL_SOURCE_INCOMPLETE);
    CHECK(draft.heredoc_count == 1 && draft.heredocs[0].header_complete &&
          draft.heredocs[0].body_started && !draft.heredocs[0].complete &&
          draft.prefix_length == 0);
    CHECK(shell_parse_fast(source, length, &strict, &fast) == SHELL_EPARSE);
  }
  static const char *const complete[] = {
      "echo \"$(cat <<A; case x #\"<<B\nB\nA\nin x) esac)\" # \xc3\xa9",
      "echo \"$(cat <<'\xc3\xa9'; case x #\"<<B\nB\n\xc3\xa9\nin x) esac)\"",
  };
  for (size_t i = 0; i < sizeof(complete) / sizeof(complete[0]); ++i) {
    const char *source = complete[i];
    size_t length = strlen(source);
    CHECK(shell_parse_draft(source, length, NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(draft.heredoc_count == 1 && draft.heredocs[0].complete &&
          draft.heredocs[0].content.value_len == 2 &&
          !memcmp(source + draft.heredocs[0].body_start, "B\n", 2));
    CHECK(shell_parse_fast(source, length, &strict, &fast) == SHELL_OK);
  }
  return true;
}

/* The arithmetic cache belongs to the immutable root, but an interior
 * closer discovered in that root is not necessarily in a bounded view. */
static bool arithmetic_cache_view_extent(void) {
  static const char source[] = "((1))";
  size_t content = 0, end = 0, after = 0;
  bool ok = true;
  for (unsigned warm = 0; warm < 2; ++warm) {
    shell_source_operation_begin(source, sizeof(source) - 1);
    if (warm)
      ok &= (shell_source_arithmetic_command(source, sizeof(source) - 1, 0,
                                             &content, &end, &after) ==
             SHELL_ARITHMETIC_FRAME_COMPLETE);
    for (size_t length = 2; length < sizeof(source) - 1; ++length) {
      ok &= (shell_source_arithmetic_command(source, length, 0, &content, &end,
                                             &after) ==
             SHELL_ARITHMETIC_FRAME_INCOMPLETE);
      ok &= (content == 2 && end == length && after == length);
    }
    ok &= (shell_source_arithmetic_command(source, sizeof(source) - 1, 0,
                                           &content, &end, &after) ==
           SHELL_ARITHMETIC_FRAME_COMPLETE);
    ok &= (content == 2 && end == 3 && after == sizeof(source) - 1);
    shell_source_operation_end();
  }
  CHECK(ok);
  return true;
}

/* A failed deep scan establishes a resource-limit result, not an immutable
 * missing-delimiter fact for its perfectly balanced descendants. */
static bool depth_limited_negative_cache(void) {
  enum { LEVELS = SHELL_MAX_SUBCOMMANDS + 2 };
  char source[3 * LEVELS + 1];
  size_t length = 0;
  for (size_t i = 0; i < LEVELS; ++i) {
    source[length++] = '$';
    source[length++] = '(';
  }
  source[length++] = ':';
  for (size_t i = 0; i < LEVELS; ++i)
    source[length++] = ')';
  const size_t inner = SHELL_MAX_SUBCOMMANDS - 4;
  size_t after = 0;
  bool ok = true;
  for (unsigned warm = 0; warm < 2; ++warm) {
    shell_source_operation_begin(source, length);
    if (warm)
      ok &= (shell_source_find_balanced_parentheses(source, length,
                                                    2 * inner + 1, &after));
    ok &= (!shell_source_find_balanced_parentheses(source, length, 1, &after));
    ok &= (shell_source_find_balanced_parentheses(source, length, 2 * inner + 1,
                                                  &after));
    ok &= (after == length - inner);
    shell_source_operation_end();
  }
  CHECK(ok);
  return true;
}

/* Arithmetic commands do not charge a recursive level for their own raw
 * parentheses. Their nested quote/expansion scans still require their full
 * structural height, whether or not a delimiter probe has warmed the cache. */
static bool arithmetic_cache_child_depth(void) {
  static const char *const frames[] = {"(( $( : ) ))", "(( ( $( : ) ) ))"};
  char source[3 * SHELL_MAX_SUBCOMMANDS + 64];
  bool ok = true;
  for (size_t f = 0; f < sizeof(frames) / sizeof(frames[0]); ++f) {
    for (size_t levels = SHELL_MAX_SUBCOMMANDS - 1;
         levels <= SHELL_MAX_SUBCOMMANDS; ++levels) {
      size_t length = 0;
      for (size_t i = 0; i < levels; ++i) {
        source[length++] = '$';
        source[length++] = '(';
      }
      source[length++] = ' ';
      const size_t start = length, frame_length = strlen(frames[f]);
      memcpy(source + length, frames[f], frame_length);
      length += frame_length;
      for (size_t i = 0; i < levels; ++i)
        source[length++] = ')';
      for (unsigned warm = 0; warm < 2; ++warm) {
        size_t content = 0, end = 0, after = 0;
        shell_source_operation_begin(source, length);
        if (warm) {
          ok &= (shell_source_arithmetic_command(source, length, start,
                                                 &content, &end, &after) ==
                 SHELL_ARITHMETIC_FRAME_COMPLETE);
          ok &= (after == start + frame_length);
        }
        ok &= (shell_source_find_balanced_parentheses(source, length, 1,
                                                      &after) ==
               (levels < SHELL_MAX_SUBCOMMANDS));
        if (levels < SHELL_MAX_SUBCOMMANDS)
          ok &= (after == length);
        /* A depth refusal must not poison an arithmetic interior's own
         * negative cache when it is subsequently visited at root depth. */
        ok &= (shell_source_arithmetic_command(source, length, start, &content,
                                               &end, &after) ==
               SHELL_ARITHMETIC_FRAME_COMPLETE);
        ok &= (after == start + frame_length);
        shell_source_operation_end();
      }
    }
  }
  CHECK(ok);
  return true;
}

/* A cached child must consume the same mixed nesting budget as a cold walk. */
typedef struct {
  const char *open, *close;
} mixed_expansion_frame_t;

static bool mixed_expansion_depth_case(const mixed_expansion_frame_t *frames,
                                       size_t frame_count) {
  char source[16 * (SHELL_MAX_SUBCOMMANDS + 1) + 1];
  for (size_t levels = SHELL_MAX_SUBCOMMANDS;
       levels <= SHELL_MAX_SUBCOMMANDS + 1; ++levels) {
    size_t length = 0;
    for (size_t level = 0; level < levels; ++level) {
      const char *open = frames[level % frame_count].open;
      size_t count = strlen(open);
      memcpy(source + length, open, count);
      length += count;
    }
    source[length++] = '1';
    for (size_t level = levels; level; --level) {
      const char *close = frames[(level - 1) % frame_count].close;
      size_t count = strlen(close);
      memcpy(source + length, close, count);
      length += count;
    }
    for (unsigned warm = 0; warm < 2; ++warm) {
      size_t after = 0;
      CHECK(shell_source_operation_begin_owned(source, length));
      bool inner = !warm || (shell_source_skip_parameter_expansion(
                                 source, length - 1, 1, &after) &&
                             after == length - 1);
      after = 0;
      bool outer =
          shell_source_skip_complete_double_quote(source, length, 0, &after);
      size_t outer_after = after;
      bool recovered = shell_source_skip_parameter_expansion(source, length - 1,
                                                             1, &after) &&
                       after == length - 1;
      shell_source_operation_end();
      CHECK(inner);
      CHECK(outer == (levels == SHELL_MAX_SUBCOMMANDS));
      CHECK(outer_after == (outer ? length : 0));
      CHECK(recovered);
    }
  }
  return true;
}

static bool mixed_expansion_depth(void) {
  static const mixed_expansion_frame_t arithmetic[] = {
      {"\"", "\""}, {"${v:-", "}"}, {"$((", "))"}};
  static const mixed_expansion_frame_t subscripts[] = {
      {"\"", "\""}, {"${a[", "]}"}, {"$(echo ", ")"}, {"@(", ")"}};
  static const mixed_expansion_frame_t assignments[] = {
      {"\"", "\""}, {"${v:-", "}"}, {"$(v=", ")"}};
  static const mixed_expansion_frame_t case_selectors[] = {
      {"\"", "\""}, {"${v:-", "}"}, {"$(case ", " in esac)"}};
  CHECK(mixed_expansion_depth_case(arithmetic,
                                   sizeof(arithmetic) / sizeof(*arithmetic)));
  CHECK(mixed_expansion_depth_case(subscripts,
                                   sizeof(subscripts) / sizeof(*subscripts)));

  CHECK(mixed_expansion_depth_case(assignments,
                                   sizeof(assignments) / sizeof(*assignments)));
  CHECK(mixed_expansion_depth_case(
      case_selectors, sizeof(case_selectors) / sizeof(*case_selectors)));

  /* A subscript can start an operation while its enclosing scanner has
   * live heap frames. Ending that operation must preserve those frames. */
  static const char standalone[] = "(echo \"${a[$(echo x)]}\")";
  size_t after = 0;
  CHECK(shell_source_find_balanced_parentheses(
      standalone, sizeof(standalone) - 1, 0, &after));
  CHECK(after == sizeof(standalone) - 1);
  return true;
}

static bool bracket_features(const char *word, bool glob, bool is_static) {
  char source[256];
  int count = snprintf(source, sizeof(source), "echo %s", word);
  CHECK(count > 0 && (size_t)count < sizeof(source));
  size_t length = (size_t)count;
  CHECK(shell_parse_draft(source, length, NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  CHECK(draft.prefix.count == 1 &&
        !!(draft.prefix.cmds[0].features & SHELL_FEAT_GLOBS) == glob);
  shell_command_t *commands = NULL;
  size_t commands_count = 0;
  CHECK(shell_tokenize_commands(source, length, &commands, &commands_count) ==
        SHELL_TOKENIZE_OK);
  bool full_glob = commands_count == 1 && commands[0].has_globs;
  shell_commands_free(commands, commands_count);
  CHECK(full_glob == glob);
  shell_abstract_command_t *abstraction = NULL;
  CHECK(shell_abstract_command_parse(source, length, &abstraction) ==
        SHELL_ABSTRACT_OK);
  bool abstract_glob = abstraction->has_globs;
  shell_abstract_command_free(abstraction);
  CHECK(abstract_glob == glob);
  size_t decoded = 0;
  CHECK(shell_visit_static_word(word, strlen(word), NULL, NULL, &decoded) ==
        is_static);
  return true;
}

/* A removed physical line ending is not a bracket member or a barrier to
 * initial negation and leading-']' recognition. */
static bool bracket_logical_head(void) {
  static const char *const words[] = {"[\\\n]", "[\\\n!]", "[!\\\n]", "[\\\n^]",
                                      "[^\\\n]"};
  for (size_t i = 0; i < sizeof(words) / sizeof(words[0]); ++i)
    CHECK(bracket_features(words[i], false, true));
  CHECK(bracket_features("[\\\n!]]", true, false));
  CHECK(bracket_features("[a\\\n]", true, false));
  return true;
}

/* Quote syntax is not itself a member; only the bytes it contributes are.
 * ANSI-C quotes may also contribute no effective value after NUL truncation. */
static bool bracket_empty_quote_members(void) {
  static const char *const words[] = {"['']",  "[\"\"]",    "[$'']",
                                      "[!'']", "[$'\\0x']", "[!\"\"]"};
  for (size_t i = 0; i < sizeof(words) / sizeof(words[0]); ++i)
    CHECK(bracket_features(words[i], false, true));
  CHECK(bracket_features("['a']", true, false));
  CHECK(bracket_features("[$'a']", true, false));
  CHECK(bracket_features("[\"]\"]", true, false));
  CHECK(shell_process_classify_legacy_output_target("['']$x", 6) ==
        SHELL_PROCESS_LEGACY_REDIRECT_PATH);
  return true;
}

/* An unfinished outer class candidate must not hide another valid bracket
 * candidate. A completed outer POSIX class, conversely, owns its final ']'
 * even if an inner candidate also has a closing bracket. */
static bool bracket_overlapping_candidates(void) {
  CHECK(bracket_features("[[:x]", true, false));
  CHECK(bracket_features("[[:0]", true, false));
  CHECK(bracket_features("[[:alpha:]]", true, false));
  CHECK(bracket_features("[[:digit:]]", true, false));
  static const char *const ambiguous[] = {"[[:0]", "[[:digit:]]",
                                          "[[:digit:]]$x"};
  for (size_t i = 0; i < sizeof(ambiguous) / sizeof(ambiguous[0]); ++i)
    CHECK(shell_process_classify_legacy_output_target(ambiguous[i],
                                                      strlen(ambiguous[i])) ==
          SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED);
  return true;
}

/* Empty process fragments are known to contribute no pathname bytes. */
static bool bracket_empty_process_members(void) {
  static const char *const words[] = {"[<()]",   "[>()]",  "[!<()]",
                                      "[<()'']", "[<()!]", "[<( )]"};
  for (size_t i = 0; i < sizeof(words) / sizeof(words[0]); ++i)
    CHECK(bracket_features(words[i], false, true));
  CHECK(bracket_features("[<(:)]", true, false));
  CHECK(bracket_features("[<()a]", true, false));
  return true;
}

/* An iterative array index must distinguish failed framing from exhausted
 * recursive budget, and must charge the height of reused recursive children. */
static size_t nested_array_source(char *source, size_t levels, const char *body,
                                  size_t *subscript) {
  size_t length = 0;
  for (size_t i = 0; i < levels; ++i) {
    source[length++] = '$';
    source[length++] = '(';
  }
  *subscript = length + (size_t)(strchr(body, '[') - body);
  size_t body_length = strlen(body);
  memcpy(source + length, body, body_length);
  length += body_length;
  for (size_t i = 0; i < levels; ++i)
    source[length++] = ')';
  return length;
}

static bool array_cache_negative_depth(void) {
  char source[3 * SHELL_MAX_SUBCOMMANDS + 64];
  size_t subscript, after = 0;
  size_t length = nested_array_source(source, SHELL_MAX_SUBCOMMANDS - 1,
                                      "echo ${a[$(:)]}", &subscript);
  shell_source_operation_begin(source, length);
  bool cold = shell_source_find_balanced_parentheses(source, length, 1, &after);
  bool recovered =
      shell_source_skip_array_subscript(source, length, subscript, &after);
  size_t end = after;
  shell_source_operation_end();
  shell_source_operation_begin(source, length);
  bool fresh =
      shell_source_skip_array_subscript(source, length, subscript, &after);
  shell_source_operation_end();
  CHECK(!cold && recovered && fresh && end == after);
  return true;
}

static bool array_cache_positive_depth(void) {
  static const char *const bodies[] = {"echo ${a[$(:)]}", "echo ${a[b[$(:)]]}"};
  char source[3 * SHELL_MAX_SUBCOMMANDS + 64];
  for (size_t b = 0; b < sizeof(bodies) / sizeof(bodies[0]); ++b) {
    for (size_t levels = SHELL_MAX_SUBCOMMANDS - 2;
         levels <= SHELL_MAX_SUBCOMMANDS - 1; ++levels) {
      size_t subscript, after = 0;
      size_t length =
          nested_array_source(source, levels, bodies[b], &subscript);
      shell_source_operation_begin(source, length);
      bool inner =
          shell_source_skip_array_subscript(source, length, subscript, &after);
      bool outer =
          shell_source_find_balanced_parentheses(source, length, 1, &after);
      shell_source_operation_end();
      CHECK(inner && outer == (levels < SHELL_MAX_SUBCOMMANDS - 1));
      if (outer)
        CHECK(after == length);
    }
  }
  return true;
}

/* The parameter selector, not merely its scalar base, precedes the operator
 * whose value operand can contribute pathname patterns. */
/* These forms have lexical admission but deliberately limited semantic
 * abstraction support. Check both public lexical surfaces, not evaluation. */
static bool parameter_selector_features(const char *word, bool expected) {
  char source[128];
  int n = snprintf(source, sizeof(source), "echo %s", word);
  CHECK(n > 0 && (size_t)n < sizeof(source));
  CHECK(shell_parse_draft(source, (size_t)n, NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  CHECK(draft.prefix.count == 1 &&
        !!(draft.prefix.cmds[0].features & SHELL_FEAT_GLOBS) == expected);
  shell_command_t *commands = NULL;
  size_t count = 0;
  CHECK(shell_tokenize_commands(source, (size_t)n, &commands, &count) ==
        SHELL_TOKENIZE_OK);
  bool glob = count == 1 && commands[0].has_globs;
  shell_commands_free(commands, count);
  CHECK(glob == expected);
  return true;
}

static bool parameter_selector_globs(void) {
  static const char *const active[] = {"${a[0]:-*}",    "${a[0]/a/*}",
                                       "${a[@]:-[ab]}", "${!a:-*}",
                                       "${!a/a/*}",     "${!a[0]:-*}"};
  for (size_t i = 0; i < sizeof(active) / sizeof(active[0]); ++i)
    CHECK(parameter_selector_features(active[i], true));
  static const char *const inactive[] = {"${a[0]#*}", "${!a*}", "${a[0]:0:1}",
                                         "\"${!a:-*}\"", "${a[0]/a/'*'}"};
  for (size_t i = 0; i < sizeof(inactive) / sizeof(inactive[0]); ++i)
    CHECK(parameter_selector_features(inactive[i], false));
  return true;
}

/* An already-framed parameter value is not a command-word array subscript.
 * Ordinary bracket patterns must not demand the persistent subscript arena. */
static bool parameter_value_bracket_scratch(void) {
  char word[128] = "${x:-a";
  size_t pos = strlen(word);
  for (size_t i = 0; i <= SHELL_SOURCE_INLINE_ARRAYS; ++i) {
    memcpy(word + pos, "[x]", 3);
    pos += 3;
  }
  memcpy(word + pos, "}", 2);
  CHECK(bracket_features(word, true, false));
  word[pos - 3] = '}';
  word[pos - 2] = '\0';
  CHECK(bracket_features(word, true, false));
  CHECK(bracket_features("${x:-a[ x ]}", false, false));
  CHECK(bracket_features("${x:-a[;]}", true, false));
  return true;
}

/* Parentheses inside framed pattern groups cannot prove that the surrounding
 * bracket spelling leaves literal pathname bytes after expansion. */
static bool legacy_bracket_extglob_target(void) {
  static const char *const ambiguous[] = {"[@(1)]", "[1@(2)]", "[*(1)]",
                                          "[!@(1|2)]"};
  for (size_t i = 0; i < sizeof(ambiguous) / sizeof(ambiguous[0]); ++i) {
    const char *word = ambiguous[i];
    CHECK(shell_process_classify_legacy_output_target(word, strlen(word)) ==
          SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED);
    char source[64];
    int n = snprintf(source, sizeof(source), ": >&%s", word);
    CHECK(n > 0 && (size_t)n < sizeof(source));
    CHECK(shell_parse_draft(source, (size_t)n, NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(draft.redirect_count == 1 &&
          draft.redirects[0].io.kind == SHELL_GROUP_IO_DUP_FD);
  }
  CHECK(shell_process_classify_legacy_output_target("[@(1)]x", 7) ==
        SHELL_PROCESS_LEGACY_REDIRECT_PATH);
  CHECK(shell_process_classify_legacy_output_target("[x", 2) ==
        SHELL_PROCESS_LEGACY_REDIRECT_PATH);
  return true;
}

/* Delimiter-only expansion spelling is also cached. A shorter view cannot
 * inherit a closer beyond its received end. */
static bool literal_fragment_cache_extent(void) {
  static const char *const sources[] = {"${x}", "$(echo x)", "$((1))"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    const char *source = sources[i];
    size_t length = strlen(source), position = 0;
    shell_source_operation_begin(source, length);
    bool complete = shell_source_heredoc_fragment(source, length, &position) ==
                        SHELL_HEREDOC_WORD_COMPLETE &&
                    position == length;
    position = 0;
    bool short_view =
        shell_source_heredoc_fragment(source, length - 1, &position) ==
            SHELL_HEREDOC_WORD_INCOMPLETE &&
        position <= length - 1;
    shell_source_operation_end();
    CHECK(complete && short_view);
  }
  return true;
}

/* Parameter selectors in a delimiter are literal, even when the enclosing
 * command substitution needs the delimiter to locate its closing parenthesis.
 */
static bool nested_literal_delimiter(void) {
  static const char *const sources[] = {
      "echo $(cat <<${a[}\nhello\n${a[}\n)",
      "echo $(<<${a[1} cat\nhello\n${a[1}\n)",
      "echo $(cat <<$(echo ${a[})\nhello\n$(echo ${a[})\n)",
      "echo $(cat <<$(a[x y] z)\nhello\n$(a[x y] z)\n)",
      "echo $(cat <<$(a[$(printf x)] z)\nhello\n$(a[$(printf x)] z)\n)"};
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    const char *source = sources[i];
    size_t length = strlen(source);
    CHECK(shell_source_workspace_size(length, &strict.workspace_size));
    strict.workspace = malloc(strict.workspace_size);
    CHECK(strict.workspace);
    shell_source_status_t status =
        shell_parse_draft(source, length, &strict, &draft);
    shell_error_t fast =
        shell_parse_fast(source, length, &strict, &draft.prefix);
    free(strict.workspace);
    CHECK(status == SHELL_SOURCE_COMPLETE && fast == SHELL_OK);
    CHECK(draft.prefix.count == 1 && draft.prefix.cmds[0].len == length);
  }
  return true;
}

/* An unfinished body has no cached closing line. Feature collection must
 * charge the work of printing its nested delimiter even on a second scan. */
static bool nested_delimiter_feature_work(void) {
  static const char source[] = "cat <<$(echo $(echo $(echo x)))\n";
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source, sizeof(source) - 1));
    shell_source_work_limit(enough ? 4096 : 800);
    uint32_t features =
        shell_tokenizer_body_features(source, sizeof(source) - 1);
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough);
    if (enough)
      CHECK(features & SHELL_FEAT_HEREDOC);
  }
  return true;
}

/* The literal delimiter parser has an independent matched-pair nesting
 * budget. Cache hits must retain the peak depth through both recursive paths.
 */
static bool literal_fragment_cache_depth(void) {
  static const char *const opens[] = {"${x:-", "$(echo "};
  char source[8 * SHELL_MAX_SUBCOMMANDS + 8];
  for (size_t kind = 0; kind < sizeof(opens) / sizeof(opens[0]); ++kind) {
    for (size_t levels = SHELL_MAX_SUBCOMMANDS - 1;
         levels <= SHELL_MAX_SUBCOMMANDS; ++levels) {
      size_t width = strlen(opens[kind]), length = 0;
      for (size_t i = 0; i < levels; ++i) {
        memcpy(source + length, opens[kind], width);
        length += width;
      }
      source[length++] = 'x';
      for (size_t i = 0; i < levels; ++i)
        source[length++] = kind ? ')' : '}';
      for (unsigned warm = 0; warm < 2; ++warm) {
        size_t position = width * (levels - 2);
        bool inner = true;
        shell_source_operation_begin(source, length);
        if (warm)
          inner = shell_source_heredoc_fragment(source, length, &position) ==
                  SHELL_HEREDOC_WORD_COMPLETE;
        position = 0;
        shell_source_heredoc_word_status_t status =
            shell_source_heredoc_fragment(source, length, &position);
        shell_source_operation_end();
        CHECK(inner && status == (levels < SHELL_MAX_SUBCOMMANDS
                                      ? SHELL_HEREDOC_WORD_COMPLETE
                                      : SHELL_HEREDOC_WORD_INVALID));
        if (status == SHELL_HEREDOC_WORD_COMPLETE)
          CHECK(position == length);
      }
    }
  }
  return true;
}

/* Exercise the delimiter-only lexical grammar directly, including multi-line
 * printed spellings which cannot be the terminator of an outer document. */
static bool literal_delimiter_equals(const char *word, const char *expected,
                                     bool quoted) {
  size_t length = strlen(word), size = 0, position = 0;
  CHECK(shell_source_workspace_size(length, &size));
  void *workspace = malloc(size);
  CHECK(workspace);
  shell_source_operation_begin(word, length);
  shell_source_workspace_scope_t previous;
  shell_source_workspace_begin(&previous, word, length, workspace, size);
  shell_source_pending_heredoc_t pending;
  shell_source_heredoc_delimiter_t delimiter;
  bool ok =
      shell_source_probe_heredoc_delimiter(word, length, &position, &pending) ==
          SHELL_HEREDOC_WORD_COMPLETE &&
      position == length &&
      shell_source_prepare_heredoc(&pending, &delimiter) &&
      delimiter.length == strlen(expected) &&
      !memcmp(delimiter.bytes, expected, delimiter.length) &&
      delimiter.quoted == quoted &&
      shell_source_heredoc_delimiter_is_quoted(&pending) == quoted;
  shell_source_workspace_end(&previous);
  shell_source_operation_end();
  free(workspace);
  if (!ok)
    fprintf(stderr, "unexpected delimiter spelling for %s\n", word);
  CHECK(ok);
  return true;
}

static bool literal_delimiter_rejected(const char *word) {
  size_t length = strlen(word), position = 0, size = 0;
  CHECK(shell_source_workspace_size(length, &size));
  void *workspace = malloc(size);
  CHECK(workspace);
  shell_source_operation_begin(word, length);
  shell_source_workspace_scope_t previous;
  shell_source_workspace_begin(&previous, word, length, workspace, size);
  shell_source_pending_heredoc_t pending;
  bool ok =
      shell_source_probe_heredoc_delimiter(word, length, &position, &pending) ==
      SHELL_HEREDOC_WORD_INVALID;
  shell_source_workspace_end(&previous);
  shell_source_operation_end();
  free(workspace);
  CHECK(ok);
  return true;
}

/* The public parser must use the same normalized boundary, retaining just
 * the outer command and the command after the terminating line. */
static bool literal_delimiter_admission(const char *word, const char *delimiter,
                                        bool admitted) {
  char source[512];
  int count = snprintf(source, sizeof(source),
                       "cat <<%s\npayload\n%s\necho AFTER", word, delimiter);
  CHECK(count > 0 && (size_t)count < sizeof(source));
  size_t size = 0;
  CHECK(shell_source_workspace_size((size_t)count, &size));
  void *workspace = malloc(size);
  CHECK(workspace);
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  limits.workspace = workspace;
  limits.workspace_size = size;
  shell_source_status_t status =
      shell_parse_draft(source, (size_t)count, &limits, &draft);
  bool ok =
      admitted
          ? status == SHELL_SOURCE_COMPLETE && draft.header_count == 2 &&
                draft.heredoc_count == 1 && draft.heredocs[0].complete &&
                draft.heredocs[0].content.value_len == 8 &&
                !memcmp(source + draft.heredocs[0].body_start, "payload\n", 8)
          : status != SHELL_SOURCE_COMPLETE;
  free(workspace);
  if (!ok)
    fprintf(stderr, "unexpected delimiter admission (%d): %s\n", status, word);
  CHECK(ok);
  return true;
}

/* Verify that the application-facing tokenizers consume the same terminating
 * line as the delimiter printer. The payload must not become command tokens. */
static bool literal_delimiter_tokenization(const char *word,
                                           const char *delimiter) {
  char source[512];
  int n = snprintf(source, sizeof(source), "cat <<%s\npayload\n%s\necho AFTER",
                   word, delimiter);
  CHECK(n > 0 && (size_t)n < sizeof(source));
  size_t length = (size_t)n, size = 0;
  size_t header_end = 6 + strlen(word);
  size_t next_start = length - strlen("echo AFTER");
  CHECK(shell_source_workspace_size(length, &size));
  void *workspace = malloc(size);
  CHECK(workspace);
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  limits.strict_mode = true;
  limits.workspace = workspace;
  limits.workspace_size = size;
  shell_tokenizer_state_t state;
  shell_token_t token;
  bool ok = shell_tokenizer_init(&state, source, length, &limits);
  size_t declarations = 0, after_tokens = 0;
  if (ok) {
    while (shell_tokenizer_next(&state, &token)) {
      if (token.type == SHELL_TOKEN_HEREDOC) {
        ++declarations;
        ok &= token.position == 4 && token.length == header_end - 4 &&
              !token.is_quoted;
      }
      if (token.position >= next_start)
        ++after_tokens;
      else
        ok &= token.position + token.length <= header_end + 1;
    }
    ok &= !state.heredoc_error && !state.pending_heredoc_count &&
          declarations == 1 && after_tokens == 2;
  }
  shell_parse_result_t fast;
  ok &= shell_parse_fast(source, length, &limits, &fast) == SHELL_OK &&
        fast.count == 3 && fast.cmds[1].start == 4 &&
        fast.cmds[1].len == header_end - 4 &&
        (fast.cmds[1].type & SHELL_TYPE_HEREDOC) &&
        fast.cmds[2].start == next_start;
  free(workspace);
  shell_command_t *commands = NULL;
  size_t count = 0;
  shell_tokenize_status_t status =
      shell_tokenize_commands(source, length, &commands, &count);
  ok &= status == SHELL_TOKENIZE_OK && count == 2 &&
        commands[1].start_pos == next_start && commands[1].token_count == 2;
  shell_commands_free(commands, count);
  if (!ok)
    fprintf(stderr, "unexpected delimiter tokenization for %s\n", word);
  CHECK(ok);
  return true;
}

/* Matched-pair lexing is not command parsing: plain extglob contents
 * retain substitution-like text, except inside nested double quotes. */
static bool literal_extglob_matched_pair_context(void) {
  static const struct {
    const char *word, *delimiter;
  } cases[] = {
      {"@($(echo x;))", "@($(echo x;))"},
      {"@($(echo  x))", "@($(echo  x))"},
      {"@($(|))", "@($(|))"},
      {"@(${x:-$(echo  x)})", "@(${x:-$(echo  x)})"},
      {"@(a\"$(echo  x)\")", "@(a\"$(echo x)\")"},
      {"@(@($(echo  x)))", "@(@($(echo  x)))"},
      {"@(<(echo  x))", "@(<(echo  x))"},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    CHECK(literal_delimiter_equals(cases[i].word, cases[i].delimiter, false));
    CHECK(literal_delimiter_admission(cases[i].word, cases[i].delimiter, true));
    CHECK(literal_delimiter_tokenization(cases[i].word, cases[i].delimiter));
  }
  CHECK(literal_delimiter_equals("@($(echo x # comment\n))",
                                 "@($(echo x # comment\n))", false));
  CHECK(literal_delimiter_admission("@(${x:-a)b})", "@(${x:-a)b})", false));
  return true;
}

/* Braced parameters balance braces, not an ordinary extglob-looking
 * sequence. Genuine nested command substitutions still get printed. */
static bool literal_parameter_matched_pair_context(void) {
  static const struct {
    const char *word, *delimiter;
  } cases[] = {
      {"${v:-@(a}b", "${v:-@(a}b"},
      {"${v:-@(a(b)}", "${v:-@(a(b)}"},
      {"${v:-@(a$(echo  x))}", "${v:-@(a$(echo x))}"},
      {"${v:-@(a)b)}", "${v:-@(a)b)}"},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    CHECK(literal_delimiter_equals(cases[i].word, cases[i].delimiter, false));
    CHECK(literal_delimiter_admission(cases[i].word, cases[i].delimiter, true));
    CHECK(literal_delimiter_tokenization(cases[i].word, cases[i].delimiter));
  }
  CHECK(literal_delimiter_admission("${v:-@(a}b)}", "${v:-@(a}b)}", false));
  return true;
}

/* Arithmetic matched pairs must see parentheses in ordinary ${ and $[
 * spellings. Only actual nested command substitutions change that scope. */
static bool literal_arithmetic_matched_pair_context(void) {
  static const struct {
    const char *word, *delimiter;
  } cases[] = {
      {"$(( ${x:-a(b} )))", "$(( ${x:-a(b} )))"},
      {"$(( $[a(b] )))", "$(( $[a(b] )))"},
      {"$(( ${x:-$(echo  x)} ))", "$(( ${x:-$(echo x)} ))"},
      {"$(( \"${x:-a(b}\" ))", "$(( \"${x:-a(b}\" ))"},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    CHECK(literal_delimiter_equals(cases[i].word, cases[i].delimiter, false));
    CHECK(literal_delimiter_admission(cases[i].word, cases[i].delimiter, true));
    CHECK(literal_delimiter_tokenization(cases[i].word, cases[i].delimiter));
  }
  CHECK(literal_delimiter_admission("$(( ${x:-a(b} ))", "$(( ${x:-a(b} ))",
                                    false));
  CHECK(literal_delimiter_admission("$(( $[a(b] ))", "$(( $[a(b] ))", false));
  CHECK(literal_delimiter_admission("$(( $[a)b] ))", "$(( $[a)b] ))", false));
  return true;
}

static bool literal_extglob_escape_ownership(void) {
  static const struct {
    const char *word;
    bool quoted, escaped;
  } cases[] = {
      {"@($(echo \\x))", false, true},
      {"@(<(echo \\x))", false, true},
      {"@(${v:-\\x})", false, true},
      {"@($((1+\\x)))", false, true},
      {"@($[1+\\x])", false, true},
      {"@($(|)\\q)", false, true},
      {"@($(echo '\\x'))", false, false},
      {"@(\"$(echo \\x)\")", false, false},
      {"@(\"$(echo \\x)\"\\q)", false, true},
      {"$(echo \\x)", false, false},
      {"@($(|))'x'", true, false},
      {"@($(|))'x", true, false},
      {"@($(|))\\", false, true},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    char source[128];
    int n = snprintf(source, sizeof(source), "cat <<%s", cases[i].word);
    CHECK(n > 0 && (size_t)n < sizeof(source));
    size_t size = 0;
    CHECK(shell_source_workspace_size((size_t)n, &size));
    void *workspace = malloc(size);
    CHECK(workspace);
    shell_limits_t limits = SHELL_LIMITS_DEFAULT;
    limits.workspace = workspace;
    limits.workspace_size = size;
    shell_tokenizer_state_t state;
    shell_token_t token;
    bool ok = shell_tokenizer_init(&state, source, (size_t)n, &limits) &&
              shell_tokenizer_next(&state, &token) &&
              shell_tokenizer_next(&state, &token) &&
              token.type == SHELL_TOKEN_HEREDOC && token.position == 4 &&
              token.length == (size_t)n - 4 &&
              token.is_quoted == cases[i].quoted &&
              token.is_escaped == cases[i].escaped;
    free(workspace);
    if (!ok)
      fprintf(stderr, "unexpected delimiter escape metadata for %s\n",
              cases[i].word);
    CHECK(ok);
  }
  /* A complete source retains the same escape ownership in the collected
   * command token, not just in the diagnostic iterator. */
  static const char complete[] =
      "cat <<@($(echo \\x))\npayload\n@($(echo \\x))\necho AFTER";
  shell_command_t *commands = NULL;
  size_t count = 0;
  shell_tokenize_status_t status = shell_tokenize_commands(
      complete, sizeof(complete) - 1, &commands, &count);
  bool retained = false;
  if (status == SHELL_TOKENIZE_OK && count == 2) {
    for (size_t i = 0; i < commands[0].token_count; ++i) {
      const shell_token_t *token = &commands[0].tokens[i];
      if (token->type == SHELL_TOKEN_HEREDOC)
        retained |= token->is_escaped && !token->is_quoted;
    }
  }
  shell_commands_free(commands, count);
  CHECK(retained);
  return true;
}

/* Unlike ordinary redirect operands, duplication permits NUMBER before a
 * subsequent redirect. REDIR_WORD is not an operand of either form. */
static bool literal_redirect_operand_token_class(void) {
  static const char *const rejected[] = {
      "$(echo >2>out)",        "$(echo <2>out)",
      "$(echo >>2>out)",       "$(echo >{fd}>out)",
      "$(echo >&{fd}>out)",    "$(echo <<<2>out)",
      "$(echo &>2>out)",       "$(echo 2>3>out)",
      "$(echo >2<>out)",       "$(echo >2\\\n>out)",
      "$(echo >{fd}\\\n>out)", "$(echo <<2>out\nbody\n2\n)",
  };
  for (size_t i = 0; i < sizeof(rejected) / sizeof(rejected[0]); ++i)
    CHECK(literal_delimiter_rejected(rejected[i]));
  CHECK(literal_delimiter_admission("$(echo >2>out)", "$(echo > 2 > out)",
                                    false));
  static const struct {
    const char *word, *delimiter;
  } cases[] = {
      {"$(echo >&2>out)", "$(echo 1>&2 > out)"},
      {"$(echo <&2>out)", "$(echo 0<&2 > out)"},
      {"$(echo >2>(:))", "$(echo > 2>(:))"},
      {"$(echo >2 >out)", "$(echo > 2 > out)"},
      {"$(echo >\"2\">out)", "$(echo > \"2\" > out)"},
      {"$(echo >\\2>out)", "$(echo > \\2 > out)"},
      {"$(echo >2147483648>out)", "$(echo > 2147483648 > out)"},
      {"$(echo >&2\\\n>out)", "$(echo 1>&2 > out)"},
      {"$(echo >&{fd}>(:))", "$(echo >&{fd}>(:))"},
      {"$(echo >-2>out)", "$(echo > -2 > out)"},
      {"$(echo >&2->out)", "$(echo 1>&2- > out)"},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    CHECK(literal_delimiter_equals(cases[i].word, cases[i].delimiter, false));
    CHECK(literal_delimiter_admission(cases[i].word, cases[i].delimiter, true));
  }
  return true;
}

/* Array descriptor names are lexical REDIR_WORDs even in a literal
 * substitution, where they are printed but never allocated or evaluated. */
static bool literal_array_named_fd_classification(void) {
  static const struct {
    const char *word, *delimiter;
  } cases[] = {
      {"$(echo {a[0]}>x)", "$(echo {a[0]}> x)"},
      {"$(echo {a[0]}>>x z)", "$(echo z {a[0]}>> x)"},
      {"$(echo {a[$(echo x;)]}>x)", "$(echo {a[$(echo x)]}> x)"},
      {"$(echo {a['x']}>x)", "$(echo {a['x']}> x)"},
      {"$(echo {a[\\]]}>x)", "$(echo {a[\\]]}> x)"},
      {"$(echo {a\\\n[0]}\\\n>x)", "$(echo {a[0]}> x)"},
      {"$( { :; } {a[0]}>x )", "$({ :; } {a[0]}> x)"},
      {"$(echo {a[0]} >x)", "$(echo {a[0]} > x)"},
      {"$(echo '{a[0]}'>x)", "$(echo '{a[0]}' > x)"},
      {"$(echo {a[]}>x)", "$(echo {a[]} > x)"},
      {"$(echo {a[0][1]}>x)", "$(echo {a[0][1]} > x)"},
      {"$(echo {a[0]}>(cat))", "$(echo {a[0]}>(cat))"},
      {"$(echo {a[0]}&>x)", "$(echo {a[0]} &> x)"},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    CHECK(literal_delimiter_equals(cases[i].word, cases[i].delimiter, false));
    CHECK(literal_delimiter_admission(cases[i].word, cases[i].delimiter, true));
  }
  CHECK(literal_delimiter_rejected("$(echo >{a[0]}>x)"));
  CHECK(literal_delimiter_rejected("$(echo >&{a[0]}>x)"));
  CHECK(literal_delimiter_rejected("$(echo <<{a[0]}>x\nbody\n{a[0]}\n)"));
  CHECK(literal_delimiter_admission("{a[0]}>x", "{a[0]}", false));
  CHECK(literal_delimiter_admission("{a[0]} >x", "{a[0]}", true));
  CHECK(literal_delimiter_admission("'{a[0]}'>x", "{a[0]}", true));
  static const char source[] =
      "echo $(cat <<$(echo {a[0]}>x)\nbody\n$(echo {a[0]}> x)\n)";
  size_t size;
  CHECK(shell_source_workspace_size(sizeof(source) - 1, &size));
  void *workspace = malloc(size);
  CHECK(workspace);
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  limits.workspace = workspace;
  limits.workspace_size = size;
  shell_source_status_t status =
      shell_parse_draft(source, sizeof(source) - 1, &limits, &draft);
  free(workspace);
  CHECK(status == SHELL_SOURCE_COMPLETE && draft.heredoc_count == 1 &&
        draft.heredocs[0].complete);
  return true;
}

static bool literal_redirect_comment_operand(void) {
  static const char *const rejected[] = {
      "$(echo >#comment)",        "$(echo > #comment\n:)",
      "$(echo 2>&#comment\n:)",   "$(echo <<#x\n#x\n)",
      "$(echo >\\\n#comment\n:)",
  };
  for (size_t i = 0; i < sizeof(rejected) / sizeof(rejected[0]); ++i)
    CHECK(literal_delimiter_rejected(rejected[i]));
  CHECK(literal_delimiter_admission("$(echo >#comment)", "$(echo > #comment)",
                                    false));
  CHECK(literal_delimiter_equals("$(echo >\\#comment)", "$(echo > \\#comment)",
                                 false));
  CHECK(literal_delimiter_equals("$(echo >'#comment')", "$(echo > '#comment')",
                                 false));
  CHECK(literal_delimiter_equals("$(a <&-#comment\nb)", "$(a 0>&-\nb)", false));
  return true;
}

static bool literal_group_brace_word_roles(void) {
  static const struct {
    const char *word, *delimiter;
  } cases[] = {
      {"$({ :; }foo; })", "$({ :; }foo; })"},
      {"$({ :; }\\\nfoo; })", "$({ :; }foo; })"},
      {"$(echo })", "$(echo })"},
      {"$(>f })", "$(} > f)"},
      {"$({ echo }; })", "$({ echo }; })"},
      {"$({ :; })", "$({ :; })"},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    CHECK(literal_delimiter_equals(cases[i].word, cases[i].delimiter, false));
    CHECK(literal_delimiter_admission(cases[i].word, cases[i].delimiter, true));
  }
  CHECK(literal_delimiter_rejected("$(})"));
  CHECK(literal_delimiter_rejected("$({ :; }foo)"));
  return true;
}

static bool literal_pid_parameter_spelling(void) {
  static const struct {
    const char *word, *delimiter;
    bool quoted;
  } cases[] = {
      {"$$'a'", "$$a", true},
      {"$$\"x\"", "$$x", true},
      {"$\\\n$'a'", "$$a", true},
      {"${x:-$$'a'}", "${x:-$$'a'}", false},
      {"$(echo $$'a')", "$(echo $$'a')", false},
      {"$(echo $$\"x\")", "$(echo $$\"x\")", false},
      {"$(echo $$\\\n'a')", "$(echo $$'a')", false},
      {"$'a'", "a", true},
      {"$(echo $'a')", "$(echo 'a')", false},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    CHECK(literal_delimiter_equals(cases[i].word, cases[i].delimiter,
                                   cases[i].quoted));
    CHECK(literal_delimiter_admission(cases[i].word, cases[i].delimiter, true));
  }
  CHECK(literal_delimiter_rejected("$(echo $$((1)))"));
  CHECK(
      literal_delimiter_admission("$(echo $$((1)))", "$(echo $$((1)))", false));
  return true;
}

/* The two dollar bytes of $$ have already been claimed by the delimiter
 * scanner. A following apostrophe opens an ordinary single quote, so a
 * backslash inside it is literal, not an ANSI-C escape. */
static bool heredoc_pid_escape_metadata(void) {
  static const struct {
    const char *word, *delimiter;
    bool escaped;
  } cases[] = {
      {"$$'a\\b'", "$$a\\b", false},     {"$$'\\n'", "$$\\n", false},
      {"x$$'\\x41'", "x$$\\x41", false}, {"$$$$'\\t'", "$$$$\\t", false},
      {"$$'a\\\\b'", "$$a\\\\b", false}, {"$$'a\\'", "$$a\\", false},
      {"$$'a\\b'z", "$$a\\bz", false},   {"$${a\\ b}", "$${a b}", true},
      {"$${a\\ b", "$${a b", true},      {"$$'a\\b", NULL, false},
      {"$$'a\\", NULL, false},           {"$$$'a\\t'", "$$a\t", true},
      {"$$'a\\b'\\x", "$$a\\bx", true},  {"$\\\n$'a\\b'", "$$a\\b", true},
      {"'$$a\\b'", "$$a\\b", false},     {"$$\"a\\q\"", "$$a\\q", false},
      {"$$\"a\\$\"", "$$a$", true},
  };
  static const char *const prefixes[] = {
      "cat <<", "cat <<-", "cat 3<<", "cat 3<<-", "cat {fd}<<", "cat {fd}<<-"};
  bool ok = true;
  for (size_t p = 0; p < sizeof(prefixes) / sizeof(*prefixes); ++p) {
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
      char source[256];
      int n = cases[i].delimiter
                  ? snprintf(source, sizeof(source), "%s%s\nbody\n%s\n",
                             prefixes[p], cases[i].word, cases[i].delimiter)
                  : snprintf(source, sizeof(source), "%s%s", prefixes[p],
                             cases[i].word);
      CHECK(n > 0 && (size_t)n < sizeof(source));
      shell_tokenizer_state_t state;
      shell_token_t token;
      CHECK(shell_tokenizer_init(&state, source, (size_t)n, NULL));
      CHECK(shell_tokenizer_next(&state, &token));
      CHECK(shell_tokenizer_next(&state, &token));
      bool match =
          token.type == SHELL_TOKEN_HEREDOC && token.is_quoted &&
          token.is_escaped == cases[i].escaped && token.position == 4 &&
          token.length == strlen(prefixes[p]) - 4 + strlen(cases[i].word);
      if (cases[i].delimiter) {
        shell_command_t *commands = NULL;
        size_t count = 0;
        shell_tokenize_status_t status =
            shell_tokenize_commands(source, (size_t)n, &commands, &count);
        bool retained = false;
        for (size_t j = 0; j < count; ++j) {
          for (size_t k = 0; k < commands[j].token_count; ++k) {
            const shell_token_t *t = &commands[j].tokens[k];
            if (t->type == SHELL_TOKEN_HEREDOC)
              retained |= t->position == token.position &&
                          t->length == token.length && t->is_quoted &&
                          t->is_escaped == cases[i].escaped;
          }
        }
        shell_commands_free(commands, count);
        match &= status == SHELL_TOKENIZE_OK && retained;
      }
      if (!match)
        fprintf(stderr, "heredoc PID metadata: %s%s\n", prefixes[p],
                cases[i].word);
      ok &= match;
    }
  }
  CHECK(ok);
  return true;
}

/* Unlike outer quotes, quotes inside delimiter extglobs do not disable body
 * expansion. The same ownership applies to a received, unfinished pattern. */
static bool heredoc_received_extglob_metadata(void) {
  static const struct {
    const char *word;
    bool quoted, escaped, incomplete;
  } cases[] = {
      {"@(\"q", false, false, true},
      {"@('q", false, false, true},
      {"@(a\\|b", false, true, true},
      {"@(a$'\\n'", false, true, true},
      {"@(a$'\\n", false, true, true},
      {"*(x@(a\"b\")", false, false, true},
      {"@(\"q\")\\", false, true, true},
      {"@(\"q\")$(echo x", false, false, true},
      {"+(a\"b\"", false, false, true},
      {"?(a'b'", false, false, true},
      {"!(a\\ b", false, true, true},
      {"x@(a\"b\"", false, false, true},
      {"@\\\n(a\"b\"", false, true, true},
      {"@(\"q\")\"", true, false, true},
      {"@(\"q\")", false, false, false},
      {"@('q')", false, false, false},
      {"@(a\\|b)", false, true, false},
      {"@(a$'\\n')", false, true, false},
      {"'q'@(a\\|b", true, true, true},
      {"\"q\"@(a\"b\"", true, false, true},
      {"a\\b@(x\"y\"", true, true, true},
      {"@(a$(echo \"q\"", false, false, true},
      {"@(a`echo \\x", false, false, true},
      {"@(\"a\\q\"", false, false, true},
      {"@(\"a\\$\"", false, true, true},
      {"@('a\\b'", false, false, true},
  };
  static const char *const prefixes[] = {
      "cat <<", "cat <<-", "cat 3<<", "cat 3<<-", "cat {fd}<<", "cat {fd}<<-"};
  bool ok = true;
  for (size_t p = 0; p < sizeof(prefixes) / sizeof(*prefixes); ++p) {
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
      char source[128];
      int n =
          snprintf(source, sizeof(source), "%s%s", prefixes[p], cases[i].word);
      CHECK(n > 0 && (size_t)n < sizeof(source));
      shell_tokenizer_state_t state;
      shell_token_t token;
      CHECK(shell_tokenizer_init(&state, source, (size_t)n, NULL));
      CHECK(shell_tokenizer_next(&state, &token));
      CHECK(shell_tokenizer_next(&state, &token));
      bool match = token.type == SHELL_TOKEN_HEREDOC && token.position == 4 &&
                   token.length == (size_t)n - 4 &&
                   token.is_quoted == cases[i].quoted &&
                   token.is_escaped == cases[i].escaped &&
                   state.heredoc_error == cases[i].incomplete;
      CHECK(!shell_tokenizer_next(&state, &token));
      if (!match)
        fprintf(stderr, "heredoc extglob metadata: %s\n", source);
      ok &= match;
    }
  }
  CHECK(ok);
  return true;
}

/* The strip-tabs dash belongs to the operator even without a delimiter word.
 * In particular, comments following it must not become command tokens. */
static bool heredoc_missing_strip_tabs_operator(void) {
  static const char *const operators[] = {"<<-",     "3<<-",    "{fd}<<-",
                                          "<\\\n<-", "<<\\\n-", "3<\\\n<\\\n-"};
  static const char *const tails[] = {"# ignored ; if :; then (x); fi",
                                      " # $(x) >f",
                                      "\t# \\\nignored",
                                      "# \xc3\xa5",
                                      "# \"q\"",
                                      "# @(x|y)",
                                      "# <<E",
                                      "# $x",
                                      "# a & b",
                                      "# }",
                                      "# ",
                                      ";",
                                      "&&",
                                      "|",
                                      ")",
                                      "\n"};
  bool ok = true;
  for (size_t p = 0; p < sizeof(operators) / sizeof(*operators); ++p) {
    for (size_t i = 0; i < sizeof(tails) / sizeof(*tails); ++i) {
      char source[160];
      int n =
          snprintf(source, sizeof(source), "cat %s%s", operators[p], tails[i]);
      CHECK(n > 0 && (size_t)n < sizeof(source));
      shell_tokenizer_state_t state;
      shell_token_t token;
      CHECK(shell_tokenizer_init(&state, source, (size_t)n, NULL));
      CHECK(shell_tokenizer_next(&state, &token));
      CHECK(shell_tokenizer_next(&state, &token));
      bool match = token.type == SHELL_TOKEN_HEREDOC && token.position == 4 &&
                   token.length == strlen(operators[p]) &&
                   token.is_escaped == (strchr(operators[p], '\\') != NULL) &&
                   state.heredoc_error;
      /* The comment ends at raw LF even after a backslash. This case has a
       * second physical line, unlike the other comment controls. */
      if (i == 2) {
        match &= shell_tokenizer_next(&state, &token) &&
                 token.type == SHELL_TOKEN_SEMICOLON && token.start[0] == '\n';
        match &= shell_tokenizer_next(&state, &token) &&
                 token.length == strlen("ignored") &&
                 !memcmp(token.start, "ignored", token.length);
      } else if (i >= 11) {
        match &= shell_tokenizer_next(&state, &token) &&
                 token.position == 4 + strlen(operators[p]);
      }
      match &= !shell_tokenizer_next(&state, &token) &&
               token.type == SHELL_TOKEN_END;
      shell_limits_t limits = SHELL_LIMITS_DEFAULT;
      limits.strict_mode = true;
      shell_parse_result_t result;
      match &=
          shell_parse_fast(source, (size_t)n, &limits, &result) == SHELL_EPARSE;
      shell_command_t *commands = NULL;
      size_t count = 0;
      shell_tokenize_status_t status =
          shell_tokenize_commands(source, (size_t)n, &commands, &count);
      match &= status == SHELL_TOKENIZE_EPARSE && count == 0 && !commands;
      shell_commands_free(commands, count);
      if (!match)
        fprintf(stderr, "heredoc missing strip-tabs delimiter: %s\n", source);
      ok &= match;
    }
  }
  CHECK(ok);
  return true;
}

/* An ordinary argument may expand a special parameter before a parenthesis.
 * A heredoc delimiter has no such expansion role. Every prefix after its
 * pattern opener must remain a delimiter word until the closer arrives. */
static bool heredoc_dollar_extglob_prefix(void) {
  static const char *const prefixes[] = {
      "cat <<", "cat <<-", "cat 3<<", "cat 3<<-", "cat {fd}<<", "cat {fd}<<-"};
  static const char *const bodies[] = {"a", "a|b", "a&b", "a<<b", "a; b"};
  bool ok = true;
  for (size_t p = 0; p < sizeof(prefixes) / sizeof(*prefixes); ++p) {
    for (const char *op = "@*?!+"; *op; ++op) {
      for (size_t i = 0; i < sizeof(bodies) / sizeof(*bodies); ++i) {
        char source[256];
        int n = snprintf(source, sizeof(source), "%s$%c(%s)\nbody\n$%c(%s)\n",
                         prefixes[p], *op, bodies[i], *op, bodies[i]);
        CHECK(n > 0 && (size_t)n < sizeof(source));
        CHECK(shell_parse_draft(source, (size_t)n, NULL, &draft) ==
              SHELL_SOURCE_COMPLETE);
        size_t received = strlen(prefixes[p]) + 3 + strlen(bodies[i]);
        shell_tokenizer_state_t state;
        shell_token_t token;
        CHECK(shell_tokenizer_init(&state, source, received, NULL));
        CHECK(shell_tokenizer_next(&state, &token));
        CHECK(shell_tokenizer_next(&state, &token));
        bool match = token.type == SHELL_TOKEN_HEREDOC && token.position == 4 &&
                     token.length == received - 4 && state.heredoc_error &&
                     state.paren_depth == 0 && !token.is_quoted &&
                     !token.is_escaped;
        match &= !shell_tokenizer_next(&state, &token);
        match &= shell_parse_draft(source, received, NULL, &draft) ==
                 SHELL_SOURCE_INCOMPLETE;
        if (!match)
          fprintf(stderr, "heredoc dollar extglob prefix: %.*s\n",
                  (int)received, source);
        ok &= match;
      }
    }
  }
  CHECK(ok);
  return true;
}

static bool literal_contextual_subscript_spelling(void) {
  static const struct {
    const char *word, *delimiter;
  } cases[] = {
      {"$(a[x  y] z)", "$(a[x  y] z)"},
      {"$(a[;] z)", "$(a[;] z)"},
      {"$(a[x  y]=z echo x)", "$(a[x  y]=z echo x)"},
      {"$(x=1 a[x  y] z)", "$(x=1 a[x  y] z)"},
      {"$(>f a[x  y] z)", "$(a[x  y] z > f)"},
      {"$(a[(x)])", "$(a[(x)])"},
      {"$(a[ x $(printf   x) ] z)", "$(a[ x $(printf x) ] z)"},
      {"$(>f &>>b[x  y])", "$(> f &>> b[x  y])"},
      {"$(echo a[x  y] z)", "$(echo a[x y] z)"},
      {"$(echo >a[x  y] z)", "$(echo y] z > a[x)"},
      {"$(x=1 >f a[x  y] z)", "$(x=1 a[x y] z > f)"},
      {"$(a[x][x  y])", "$(a[x][x y])"},
      {"$(a &>>b[x  y])", "$(a y] &>> b[x)"},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
    CHECK(literal_delimiter_equals(cases[i].word, cases[i].delimiter, false));
  CHECK(literal_delimiter_admission(cases[0].word, cases[0].delimiter, true));
  CHECK(literal_delimiter_admission(cases[0].word, "$(a[x y] z)", false));
  CHECK(literal_delimiter_admission(cases[7].word, cases[7].delimiter, true));
  CHECK(literal_delimiter_rejected("$(>f &>>a[x  y]=z)"));
  return true;
}

/* A source address alone is not the declaration identity: both its bounded
 * length and strip-tabs mode affect which body line actually terminates it. */
static bool heredoc_cache_full_declaration_key(void) {
  static const char words[] = "AB\nA\nAB\n";
  static const char tabs[] = "A\n\tA\nA\n";
  for (unsigned order = 0; order < 2; ++order) {
    shell_source_operation_begin(words, sizeof(words) - 1);
    bool ok = true;
    for (unsigned step = 0; step < 2; ++step) {
      size_t word_length = 1 + (order ^ step);
      shell_source_pending_heredoc_t pending = {words, word_length, false};
      shell_source_heredoc_frame_t frame =
          shell_source_frame_heredoc(words, sizeof(words) - 1, 3, &pending);
      ok &= frame.complete && frame.body_end == (word_length == 1 ? 3u : 5u);
    }
    shell_source_operation_end();
    CHECK(ok);
    shell_source_operation_begin(tabs, sizeof(tabs) - 1);
    ok = true;
    for (unsigned step = 0; step < 2; ++step) {
      bool strip_tabs = (order ^ step) != 0;
      shell_source_pending_heredoc_t pending = {tabs, 1, strip_tabs};
      shell_source_heredoc_frame_t frame =
          shell_source_frame_heredoc(tabs, sizeof(tabs) - 1, 2, &pending);
      ok &= frame.complete && frame.body_end == (strip_tabs ? 2u : 5u);
    }
    shell_source_operation_end();
    CHECK(ok);
  }
  return true;
}

static bool literal_heredoc_tab_after_escape(void) {
  CHECK(literal_delimiter_equals("$(a <<-Q\n\\x\tY\n\tQ\n)",
                                 "$(a <<-Q\n\\x\tY\nQ\n)", false));
  CHECK(literal_delimiter_equals("$(a <<-Q\n\\\\\\\n\ty\n\tQ\n)",
                                 "$(a <<-Q\n\\\\\ty\nQ\n)", false));
  CHECK(literal_delimiter_equals("$(a <<-Q\n\t\\\n\tx\n\tQ\n)",
                                 "$(a <<-Q\nx\nQ\n)", false));
  CHECK(literal_delimiter_equals("$(a <<-'Q'\n\t\\x\tY\n\tQ\n)",
                                 "$(a <<-'Q'\n\\x\tY\nQ\n)", false));
  return true;
}

/* Bash 5.3 permits an empty timed pipeline before '&', not before '&&'. */
static bool literal_empty_timed_background(void) {
  static const struct {
    const char *word, *delimiter;
  } cases[] = {
      {"$(time &)", "$(time  &)"},       {"$(time -p & :)", "$(time -p  & :)"},
      {"$(time -- &)", "$(time -p  &)"}, {"$(time ! &)", "$(time !  &)"},
      {"$(time &>f)", "$(time &> f)"},   {"$(time; :)", "$(time ; :)"},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    CHECK(literal_delimiter_equals(cases[i].word, cases[i].delimiter, false));
    CHECK(literal_delimiter_admission(cases[i].word, cases[i].delimiter, true));
  }
  CHECK(literal_delimiter_rejected("$(time && :)"));
  CHECK(literal_delimiter_rejected("$(time | :)"));
  CHECK(literal_delimiter_rejected("$(time)"));
  return true;
}

static bool literal_background_document_spacing(void) {
  CHECK(literal_delimiter_equals("$(cat <<X &\nx\nX\n)",
                                 "$(cat <<X &\nx\nX\n )", false));
  CHECK(literal_delimiter_equals("$(cat <<X & :\nx\nX\n)",
                                 "$(cat <<X &\nx\nX\n  :)", false));
  CHECK(literal_delimiter_equals("$(cat <<X &\nx\nX\n:)",
                                 "$(cat <<X &\nx\nX\n  :)", false));
  CHECK(literal_delimiter_equals("$({ cat <<X & }\nx\nX\n)",
                                 "$({ cat <<X &\nx\nX\n ; })", false));
  CHECK(literal_delimiter_equals("$( (cat <<X &\nx\nX\n) )",
                                 "$( ( cat <<X &\nx\nX\n  ))", false));
  CHECK(literal_delimiter_equals("$(cat <<X | :\nx\nX\n)",
                                 "$(cat <<X |\nx\nX\n  :)", false));
  CHECK(literal_delimiter_equals("$(cat <<X; :\nx\nX\n)",
                                 "$(cat <<X\nx\nX\n :)", false));
  CHECK(literal_delimiter_equals("$(cat <<X && :\nx\nX\n)",
                                 "$(cat <<X && \nx\nX\n :)", false));
  return true;
}

static bool literal_group_pending_heredoc_queue(void) {
  CHECK(literal_delimiter_equals("$({ a <<Q; }\npayload\nQ\n)",
                                 "$({ a <<Q\npayload\nQ\n })", false));
  CHECK(literal_delimiter_equals("$( ( a <<Q )\npayload\nQ\n)",
                                 "$( ( a <<Q\npayload\nQ\n ))", false));
  CHECK(literal_delimiter_equals("$({ { a <<Q; }\npayload\nQ\n })",
                                 "$({ { a <<Q\npayload\nQ\n }; })", false));
  CHECK(literal_delimiter_rejected("$(a <<Q)"));
  return true;
}

/* An unsuccessful recursive extglob probe is not permission to balance its
 * parentheses as raw group punctuation beyond the structural limit. */
static bool extglob_depth_fallback(void) {
  char source[256];
  bool ok = true;
  for (size_t depth = SHELL_MAX_SUBCOMMANDS - 1; depth <= SHELL_MAX_SUBCOMMANDS;
       ++depth) {
    size_t n = 0;
    for (size_t j = 0; j < depth; ++j) {
      source[n++] = '$';
      source[n++] = '(';
    }
    memcpy(source + n, " echo @(x)", 10);
    size_t pattern = n + 6;
    n += 10;
    for (size_t j = 0; j < depth; ++j)
      source[n++] = ')';
    for (unsigned warm = 0; warm < 2; ++warm) {
      size_t after;
      shell_source_operation_begin(source, n);
      if (warm)
        ok &= shell_source_skip_extglob(source, n, pattern, &after);
      bool complete =
          shell_source_find_balanced_parentheses(source, n, 1, &after);
      ok &= complete == (depth < SHELL_MAX_SUBCOMMANDS);
      if (complete)
        ok &= after == n;
      /* The shallow pattern remains valid after an over-depth attempt. */
      ok &= shell_source_skip_extglob(source, n, pattern, &after);
      shell_source_operation_end();
    }
  }
  CHECK(ok);
  return true;
}

/* A refused nested extglob must not retry the same suffix as raw parentheses
 * at every enclosing level. Charge actual delimiter work, not wall time. */
static bool extglob_depth_refusal_work(void) {
  enum { LEVELS = SHELL_MAX_SUBCOMMANDS + 8 };
  char source[3 * LEVELS + 6];
  for (size_t levels = SHELL_MAX_SUBCOMMANDS; levels <= LEVELS; levels += 8) {
    size_t n = 0;
    memcpy(source + n, "echo ", 5);
    n += 5;
    for (size_t i = 0; i < levels; ++i) {
      source[n++] = '@';
      source[n++] = '(';
    }
    source[n++] = 'x';
    for (size_t i = 0; i < levels; ++i)
      source[n++] = ')';

    shell_source_operation_begin(source, n);
    shell_source_work_limit(4096);
    size_t after = 0;
    bool complete = shell_source_skip_extglob(source, n, 5, &after);
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(!exhausted);
    CHECK(complete == (levels == SHELL_MAX_SUBCOMMANDS));
    if (complete)
      CHECK(after == n);
    CHECK(shell_parse_draft(source, n, NULL, &draft) ==
          (complete ? SHELL_SOURCE_COMPLETE : SHELL_SOURCE_TRUNCATED));
  }
  return true;
}

/* All three parser entry points must preserve structural refusal instead of
 * treating balanced over-limit source as malformed (or as an unfinished
 * word accepted by the diagnostic tokenizer). The fast result is not a
 * qualified prefix when lexical framing or the body-span table failed. */
static bool check_structural_limit(const char *source, size_t length,
                                   bool full_has_limit) {
  size_t workspace_size;
  CHECK(shell_source_workspace_size(length, &workspace_size));
  void *workspace = malloc(workspace_size);
  CHECK(workspace);
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  limits.strict_mode = true;
  limits.workspace = workspace;
  limits.workspace_size = workspace_size;
  shell_parse_result_t fast;
  shell_source_status_t ds = shell_parse_draft(source, length, &limits, &draft);
  shell_error_t fs = shell_parse_fast(source, length, &limits, &fast);
  free(workspace);
  CHECK(ds == SHELL_SOURCE_TRUNCATED && !draft.work_limit_exceeded);
  CHECK(!draft.prefix_length && !draft.tail_start && !draft.prefix.count &&
        !draft.prefix.group_count && draft.invalid_at == UINT32_MAX);
  for (uint32_t h = 0; h < draft.header_count; ++h)
    CHECK(!draft.headers[h].complete);
  CHECK(fs == SHELL_ETRUNC && fast.status == SHELL_STATUS_TRUNCATED &&
        !fast.count && !fast.group_count);
  shell_command_t *commands = NULL;
  size_t count = 0;
  shell_tokenize_status_t ts =
      shell_tokenize_commands(source, length, &commands, &count);
  bool cleared = !commands && !count;
  shell_commands_free(commands, count);
  CHECK(full_has_limit ? ts == SHELL_TOKENIZE_EOVERFLOW && cleared
                       : ts == SHELL_TOKENIZE_OK);
  shell_processed_commands_t processed = {0};
  shell_process_status_t ps =
      shell_process_commands(source, length, NULL, &processed);
  bool empty = !processed.commands && !processed.command_count &&
               !processed.groups && !processed.group_count &&
               !processed.group_io_ops && !processed.group_io_op_count &&
               !processed.case_clauses && !processed.case_clause_count;
  shell_processed_commands_free(&processed);
  CHECK(ps == SHELL_PROCESS_EOUTPUT_LIMIT && empty);
  /* An exhaustion must not poison the next independent operation. */
  CHECK(shell_parse_draft(":", 1, NULL, &draft) == SHELL_SOURCE_COMPLETE);
  CHECK(shell_parse_draft("echo $(echo", 11, NULL, &draft) ==
        SHELL_SOURCE_INCOMPLETE);
  CHECK(shell_parse_draft("echo )", 6, NULL, &draft) == SHELL_SOURCE_INVALID);
  return true;
}

/* The bound is derived from the fixed test spellings, not from caller input.
 * Nested case arms are the longest repeated fragment. */
enum {
  STRUCTURAL_TEST_SIZE = 64 * (SHELL_MAX_SUBCOMMANDS + SHELL_MAX_GROUPS + 2)
};
static void append_spelling(char *source, size_t *length, const char *text,
                            size_t count) {
  size_t n = strlen(text);
  for (size_t i = 0; i < count; ++i) {
    memcpy(source + *length, text, n);
    *length += n;
  }
}

static bool structural_recursive_lexing(void) {
  char source[STRUCTURAL_TEST_SIZE];
  static const char *const opens[] = {"@(", "$(echo ", "\"${X:-"};
  static const char *const closes[] = {")", ")", "}\""};
  for (size_t i = 0; i < sizeof(opens) / sizeof(*opens); ++i) {
    size_t n = 0;
    append_spelling(source, &n, "echo ", 1);
    append_spelling(source, &n, opens[i], SHELL_MAX_SUBCOMMANDS + 1);
    append_spelling(source, &n, ":", 1);
    append_spelling(source, &n, closes[i], SHELL_MAX_SUBCOMMANDS + 1);
    CHECK(check_structural_limit(source, n, true));
  }
  return true;
}

static bool check_pending_document_limit(const char *prefix,
                                         const char *suffix) {
  char source[STRUCTURAL_TEST_SIZE];
  size_t n = 0;
  append_spelling(source, &n, prefix, 1);
  append_spelling(source, &n, " <<Q", SHELL_MAX_SUBCOMMANDS + 1);
  append_spelling(source, &n, "\n", 1);
  append_spelling(source, &n, "Q\n", SHELL_MAX_SUBCOMMANDS + 1);
  append_spelling(source, &n, suffix, 1);
  return check_structural_limit(source, n, true);
}

static bool structural_root_document_queue(void) {
  return check_pending_document_limit("cat", "");
}

static bool structural_child_document_queue(void) {
  return check_pending_document_limit("echo $(cat", ")");
}

static bool structural_delimiter_document_queue(void) {
  return check_pending_document_limit("cat <<$(cat", ")\n");
}

static bool check_case_nesting_limit(const char *prefix, const char *suffix) {
  char source[STRUCTURAL_TEST_SIZE];
  size_t n = 0;
  append_spelling(source, &n, prefix, 1);
  append_spelling(source, &n, "case x in x) ", SHELL_MAX_GROUPS + 1);
  append_spelling(source, &n, ":", 1);
  append_spelling(source, &n, ";; esac ", SHELL_MAX_GROUPS + 1);
  append_spelling(source, &n, suffix, 1);
  return check_structural_limit(source, n, true);
}

static bool structural_root_case_nesting(void) {
  return check_case_nesting_limit("", "");
}

static bool structural_child_case_nesting(void) {
  return check_case_nesting_limit("echo $( ", ")");
}

static bool structural_literal_delimiter_nesting(void) {
  char source[STRUCTURAL_TEST_SIZE];
  size_t n = 0;
  append_spelling(source, &n, "cat <<", 1);
  size_t start = n;
  append_spelling(source, &n, "${X:-", SHELL_MAX_SUBCOMMANDS);
  append_spelling(source, &n, "a", 1);
  append_spelling(source, &n, "}", SHELL_MAX_SUBCOMMANDS);
  size_t word_length = n - start;
  append_spelling(source, &n, "\n", 1);
  memcpy(source + n, source + start, word_length);
  n += word_length;
  append_spelling(source, &n, "\n", 1);
  return check_structural_limit(source, n, true);
}

static bool structural_document_span_table(void) {
  char source[STRUCTURAL_TEST_SIZE];
  size_t n = 0;
  /* ')' is data, not a syntax error. Each declaration line has only one
   * pending document; this exhausts the whole-source fast span table. */
  append_spelling(source, &n, "cat <<'Q'\n)\nQ\n", SHELL_MAX_SUBCOMMANDS + 1);
  return check_structural_limit(source, n, false);
}

static bool count_decoded_byte(unsigned char byte, size_t offset,
                               void *context) {
  (void)byte;
  (void)offset;
  ++*(size_t *)context;
  return true;
}

static bool isolated_word_structural_limit(void) {
  char source[STRUCTURAL_TEST_SIZE];
  char destination[STRUCTURAL_TEST_SIZE];
  for (size_t depth = SHELL_MAX_SUBCOMMANDS; depth <= SHELL_MAX_SUBCOMMANDS + 1;
       ++depth) {
    size_t n = 0;
    append_spelling(source, &n, "$(echo 'hello' ", 1);
    append_spelling(source, &n, "$(echo ", depth - 1);
    append_spelling(source, &n, "x", 1);
    append_spelling(source, &n, ")", depth);
    bool complete = depth == SHELL_MAX_SUBCOMMANDS;
    shell_process_status_t expected =
        complete ? SHELL_PROCESS_OK : SHELL_PROCESS_EOUTPUT_LIMIT;
    size_t length = 123, visited = 0;
    char *decoded = NULL;
    shell_process_status_t status =
        shell_decode_word(source, n, &decoded, &length);
    bool ok =
        status == expected &&
        (complete ? decoded && length == n && memcmp(decoded, source, n) == 0
                  : !decoded && length == 0);
    free(decoded);
    CHECK(ok);
    CHECK(shell_measure_decoded_word(source, n, &length) == expected &&
          length == (complete ? n : 0));
    CHECK(shell_measure_processed_word(source, n, &length) == expected &&
          length == (complete ? n : 0));
    CHECK(shell_visit_decoded_word(source, n, count_decoded_byte, &visited,
                                   &length) == expected &&
          length == (complete ? n : 0) && visited == length);
    if (complete) {
      CHECK(shell_write_decoded_word(source, n, destination,
                                     sizeof(destination),
                                     &length) == expected &&
            length == n && memcmp(destination, source, n) == 0);
      CHECK(shell_write_processed_word(source, n, destination,
                                       sizeof(destination),
                                       &length) == expected &&
            length == n && memcmp(destination, source, n) == 0);
    }
  }
  return true;
}

/* The two command-substitution spellings have the same direct file-capture
 * classification. Check exact range/group ownership, including deferred
 * documents and opaque operand contexts. */
static bool backtick_file_substitution_features(void) {
  static const struct {
    const char *source;
    uint64_t ranges, groups;
  } cases[] = {
      {"echo $(<in)", 1, 0},
      {"echo `<in`", 1, 0},
      {"echo \"`<in`\"", 1, 0},
      {"echo ${v:-`<in`}", 1, 0},
      {"echo \"${v:-`<in`}\"", 1, 0},
      {"echo $((`<in`))", 1, 0},
      {"((`<in`))", 1, 0},
      {"echo @(`<in`)", 1, 0},
      {"a=(`<in`)", 1, 0},
      {"case `<in` in x) :;; esac", 0, 1},
      {"case x in `<in`) :;; esac", 0, 1},
      {"[[ `<in` ]]", 1, 0},
      {"cat <<<`<in`", 2, 0},
      {"cat <<E\n`<in`\nE\n", 2, 0},
      {"{ :; } >`<in`", 2, 1},
      {"{ :; } <<E\n`<in`\nE\n", 2, 1},
      {"echo $(echo `<in`)", 1, 0},
      {"echo `0<in`", 1, 0},
      {"echo ` <in; `", 1, 0},
      {"echo `<\\ x`", 1, 0},
      {"echo `<in`; echo x", 1, 0},
      {"echo x; echo `<in`", 2, 0},
      {"cat <<E; echo x\n`<in`\nE\n", 2, 0},
      {"echo `1<in`", 0, 0},
      {"echo `<>in`", 0, 0},
      {"echo `<in; :`", 0, 0},
      {"echo `<in echo x`", 0, 0},
      {"echo '`<in`'", 0, 0},
      {"echo \\`\\<in\\`", 0, 0},
      {"cat <<'E'\n`<in`\nE\n", 0, 0},
      {"cat <<E\n\\`<in\\`\nE\n", 0, 0},
      {"echo `<\\$x`", 0, 0},
      {"echo \"`<\\\"x`\"", 0, 0},
  };
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  limits.strict_mode = true;
  unsigned failures = 0;
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    shell_parse_result_t result;
    const char *source = cases[i].source;
    shell_error_t status =
        shell_parse_fast(source, strlen(source), &limits, &result);
    uint64_t ranges = 0, groups = 0;
    for (uint32_t r = 0; r < result.count; ++r)
      if (result.cmds[r].features & SHELL_FEAT_SUBSHELL_FILE)
        ranges |= UINT64_C(1) << r;
    for (uint32_t g = 0; g < result.group_count; ++g)
      if (result.groups[g].features & SHELL_FEAT_SUBSHELL_FILE)
        groups |= UINT64_C(1) << g;
    if (status != SHELL_OK || ranges != cases[i].ranges ||
        groups != cases[i].groups) {
      fprintf(stderr, "file capture features: %s (%d, %llu, %llu)\n", source,
              status, (unsigned long long)ranges, (unsigned long long)groups);
      ++failures;
    }
  }
  return failures == 0;
}

/* Deferred documents belong to their declaration, not their data position
 * or the availability of a range slot for the declaration. */
static bool check_truncated_group_document_features(const char *source,
                                                    uint32_t expected) {
  const uint32_t body_mask = SHELL_FEAT_VARS | SHELL_FEAT_GLOBS |
                             SHELL_FEAT_SUBSHELL | SHELL_FEAT_ARITH |
                             SHELL_FEAT_BACKGROUND | SHELL_FEAT_LOOPS |
                             SHELL_FEAT_PROCESS_SUB | SHELL_FEAT_SUBSHELL_FILE;
  for (unsigned strict = 0; strict <= 1; ++strict) {
    shell_limits_t limits = SHELL_LIMITS_DEFAULT;
    limits.strict_mode = strict;
    shell_parse_result_t complete, prefix;
    CHECK(shell_parse_fast(source, strlen(source), &limits, &complete) ==
          SHELL_OK);
    CHECK(complete.group_count > 0);
    CHECK((complete.groups[0].features & body_mask) == expected);
    CHECK((complete.groups[0].features &
           (SHELL_FEAT_GROUP | SHELL_FEAT_HEREDOC)) ==
          (SHELL_FEAT_GROUP | SHELL_FEAT_HEREDOC));
    bool retained = false;
    for (uint32_t cap = 0; cap < complete.count; ++cap) {
      limits.max_subcommands = cap;
      CHECK(shell_parse_fast(source, strlen(source), &limits, &prefix) ==
                SHELL_ETRUNC &&
            prefix.count == cap && prefix.group_count <= complete.group_count);
      for (uint32_t i = 0; i < prefix.group_count; ++i) {
        retained = true;
        CHECK(prefix.groups[i].start == complete.groups[i].start &&
              prefix.groups[i].end == complete.groups[i].end &&
              prefix.groups[i].features == complete.groups[i].features);
      }
    }
    CHECK(retained);
  }
  return true;
}

static bool truncated_group_document_features(void) {
  static const char *const groups[] = {"{ a; }", "( a )", "if :; then a; fi",
                                       "case x in x) a;; esac"};
  static const struct {
    const char *delimiter, *body;
    uint32_t features;
  } bodies[] = {
      {"E", "$x", SHELL_FEAT_VARS},
      {"E", "$(echo x)", SHELL_FEAT_SUBSHELL},
      {"E", "$((1))", SHELL_FEAT_ARITH},
      {"E", "$(echo x &)", SHELL_FEAT_SUBSHELL | SHELL_FEAT_BACKGROUND},
      {"E", "$(echo *)", SHELL_FEAT_SUBSHELL | SHELL_FEAT_GLOBS},
      {"E", "$(while :; do :; done)", SHELL_FEAT_SUBSHELL | SHELL_FEAT_LOOPS},
      {"E", "$(echo <(:))", SHELL_FEAT_SUBSHELL | SHELL_FEAT_PROCESS_SUB},
      {"E", "$(<file)", SHELL_FEAT_SUBSHELL | SHELL_FEAT_SUBSHELL_FILE},
      {"E", "literal & *", 0},
      {"E", "\\$x \\$(echo x &)", 0},
      {"'E'", "$x $(echo x &) $((1))", 0},
  };
  bool ok = true;
  for (size_t g = 0; g < sizeof(groups) / sizeof(*groups); ++g) {
    for (size_t b = 0; b < sizeof(bodies) / sizeof(*bodies); ++b) {
      char source[256];
      int n = snprintf(source, sizeof(source), "%s <<%s\n%s\nE\n", groups[g],
                       bodies[b].delimiter, bodies[b].body);
      CHECK(n > 0 && (size_t)n < sizeof(source));
      if (!check_truncated_group_document_features(source,
                                                   bodies[b].features)) {
        fprintf(stderr, "document source: %s\n", source);
        ok = false;
      }
    }
  }
  ok &= check_truncated_group_document_features(
      "{ a; } <<A <<B\n$x\nA\n$((1))\nB\n", SHELL_FEAT_VARS | SHELL_FEAT_ARITH);
  ok &= check_truncated_group_document_features(
      "{ { a; } <<A; } <<B\n$x\nA\n$((1))\nB\n", SHELL_FEAT_ARITH);
  ok &= check_truncated_group_document_features(
      "{ a; } <<A; { b; } <<B\n$x\nA\n$(c &)\nB\n", SHELL_FEAT_VARS);
  return ok;
}

static bool check_truncated_stage_redirect_background(const char *source,
                                                      bool background) {
  for (unsigned strict = 0; strict <= 1; ++strict) {
    shell_limits_t limits = SHELL_LIMITS_DEFAULT;
    limits.strict_mode = strict;
    shell_parse_result_t complete, prefix;
    CHECK(shell_parse_fast(source, strlen(source), &limits, &complete) ==
              SHELL_OK &&
          complete.count > 1);
    CHECK(((complete.cmds[0].features & SHELL_FEAT_BACKGROUND) != 0) ==
          background);
    for (uint32_t cap = 1; cap < complete.count; ++cap) {
      limits.max_subcommands = cap;
      CHECK(shell_parse_fast(source, strlen(source), &limits, &prefix) ==
                SHELL_ETRUNC &&
            prefix.count == cap);
      for (uint32_t i = 0; i < prefix.count; ++i) {
        CHECK(prefix.cmds[i].start == complete.cmds[i].start &&
              prefix.cmds[i].len == complete.cmds[i].len &&
              prefix.cmds[i].features == complete.cmds[i].features);
      }
    }
  }
  return true;
}

static bool truncated_stage_redirect_background(void) {
  static const struct {
    const char *source;
    bool background;
  } cases[] = {
      {"a <<<$(b &)", true},
      {"a <<E\n$(b &)\nE\n", true},
      {"a <<<x <<<$(b &)", true},
      {"a <<A <<B\nliteral\nA\n$(b &)\nB\n", true},
      {"a <<<x >$(b &)", true},
      {"a <<<x >'$(b &)'", false},
      {"a <<<x >f", false},
      {"a <<'E'\n$(b &)\nE\n", false},
      {"a <<E\n\\$(b &)\nE\n", false},
      {"a <<<x; b &", false},
  };
  bool ok = true;
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    if (!check_truncated_stage_redirect_background(cases[i].source,
                                                   cases[i].background)) {
      fprintf(stderr, "redirect source: %s\n", cases[i].source);
      ok = false;
    }
  }
  return ok;
}

/* The first range of a simple stage must preserve background syntax in
 * resumed argv fragments, even when none of those fragments fit. Literal
 * ampersands and later, unrelated list units remain negative controls. */
static bool truncated_stage_resumed_background(void) {
  static const struct {
    const char *source;
    bool background;
  } cases[] = {
      {"a <<<x $(b &)", true},
      {"a <<<x `b &`", true},
      {"a <<<x <(b &)", true},
      {"a <<<x >(b &)", true},
      {"a <<<x \"$(b &)\"", true},
      {"a <<<x ${v:-$(b &)}", true},
      {"a <<<x x$(b &)y", true},
      {"a <<<x @(x|$(b &))", true},
      {"a <<<x y <<<z $(b &)", true},
      {"a <<<x y >$(b &)", true},
      {"a <<<x y <<E\n$(b &)\nE\n", true},
      {"a <<E $(b &)\nE\n", true},
      {"a <<<x $(b &) | c", true},
      {"a <<<x $(b &); c", true},
      {"a <<<x $(b &) && c", true},
      {"a <<<x $(b &)\n# comment\nc", true},
      {"a <<<x \"&\"", false},
      {"a <<<x '$(b &)'", false},
      {"a <<<x \\&", false},
      {"a <<<x \"$((1&2))\"", false},
      {"a <<<x ${v:-&}", false},
      {"a <<<x $(b)", false},
      {"a <<<x x; c &", false},
      {"a <<<x x | c &", false},
      {"a <<<x x && c &", false},
      {"a <<<x x # $(b &)\n", false},
      {"a <<'E' x\n$(b &)\nE\n", false},
      {"a <<<x x <<'E'\n$(b &)\nE\n", false},
      {"a <<<x x\n$(b &)", false},
      {"{ a <<<x $(b &); }", true},
      {"(a <<<x $(b &))", true},
      {"case x in x) a <<<x $(b &);; esac", true},
      {"{ a <<<x x; b & }", false},
      {"(a <<<x x; b &)", false},
      {"case x in x) a <<<x x;; y) b &;; esac", false},
  };
  bool ok = true;
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    if (!check_truncated_stage_redirect_background(cases[i].source,
                                                   cases[i].background)) {
      fprintf(stderr, "resumed source: %s\n", cases[i].source);
      ok = false;
    }
  }
  return ok;
}

/* The flattened outgoing connector on a compound's last record is not a
 * local background operator on the simple stage that owns that record. */
static bool truncated_compound_background_projection(void) {
  static const struct {
    const char *source;
    bool first_background;
    bool group_background;
  } cases[] = {
      {"{ a <<<x b; } &", false, true},
      {"(a <<<x b) &", false, true},
      {"if c; then a <<<x b; fi &", false, true},
      {"case x in x) a <<<x b;; esac &", false, true},
      {"{ a <<E b; } &\nx\nE\n", false, true},
      {"{ a <<<x b; } <<<q &", false, true},
      {"{ a <<<x b; } >f &", false, true},
      {"a <<<x b &", true, false},
      {"{ a <<<x b & } &", true, true},
      {"{ a <<<x $(b &); } &", true, true},
      {"{ a <<E b; } &\n$(c &)\nE\n", true, true},
  };
  for (size_t j = 0; j < sizeof(cases) / sizeof(*cases); ++j) {
    const char *source = cases[j].source;
    size_t len = strlen(source);
    for (unsigned strict = 0; strict <= 1; ++strict) {
      shell_limits_t limits = SHELL_LIMITS_DEFAULT;
      limits.strict_mode = strict;
      shell_parse_result_t complete, prefix;
      CHECK(shell_parse_fast(source, len, &limits, &complete) == SHELL_OK);
      CHECK(complete.count >= 3);
      CHECK(((complete.cmds[0].features & SHELL_FEAT_BACKGROUND) != 0) ==
            cases[j].first_background);
      CHECK(complete.cmds[complete.count - 1].features & SHELL_FEAT_BACKGROUND);
      if (cases[j].group_background) {
        CHECK(complete.group_count == 1);
        CHECK(complete.groups[0].features & SHELL_FEAT_BACKGROUND);
      }
      for (uint32_t cap = 1; cap < complete.count; ++cap) {
        limits.max_subcommands = cap;
        CHECK(shell_parse_fast(source, len, &limits, &prefix) == SHELL_ETRUNC);
        CHECK(prefix.count == cap);
        for (uint32_t k = 0; k < cap; ++k) {
          const shell_range_t *a = &complete.cmds[k], *b = &prefix.cmds[k];
          CHECK(a->start == b->start && a->len == b->len &&
                a->type == b->type && a->kind == b->kind &&
                a->features == b->features && a->modifiers == b->modifiers &&
                a->pipeline_negation_count == b->pipeline_negation_count &&
                a->pipeline_time_mode == b->pipeline_time_mode &&
                a->pipeline_time_direct == b->pipeline_time_direct &&
                a->pipe_input_mode == b->pipe_input_mode &&
                a->group_depth == b->group_depth &&
                a->group_kinds == b->group_kinds && a->role == b->role &&
                a->arm == b->arm);
        }
      }
    }
  }
  return true;
}

/* A caller's output bound must not hide an empty final pipeline member
 * from the metadata pass. It can also omit the document fragment through
 * which the retained simple command reaches that member. */
static bool truncated_empty_compound_pipeline_projection(void) {
  static const struct {
    const char *source;
    bool background;
  } cases[] = {
      {"a <<<x | case x in esac &", true},
      {"a <<<x |& case x in esac &", true},
      {"a <<<x | case x in esac | case y in esac &", true},
      {"a <<<x | { case x in esac; } &", true},
      {"a <<<x | (case x in esac) &", true},
      {"a <<<x | if case x in esac; then case y in esac; fi &", true},
      {"a <<<x | case x in a) ;; esac &", true},
      {"a <<<x | case x in esac >file &", true},
      {"a <<<x | case x in esac & b", true},
      {"a <<Q | case x in esac &\nbody\nQ\n", true},
      {"! time -p a <<<x | case x in esac &", true},
      {"a <<<x | case x in esac ; case y in esac &", false},
      {"a <<<x | case x in esac\ncase y in esac &", false},
      {"a <<<x; case x in esac &", false},
      {"a <<<x | { case x in esac & }", false},
      {"a <<<x | case x in esac | b &", false},
      {"a <<<x | case x in esac", false},
  };
  for (size_t j = 0; j < sizeof(cases) / sizeof(*cases); ++j) {
    const char *source = cases[j].source;
    size_t length = strlen(source);
    for (unsigned strict = 0; strict <= 1; ++strict) {
      shell_limits_t limits = SHELL_LIMITS_DEFAULT;
      limits.strict_mode = strict;
      shell_parse_result_t complete, prefix;
      CHECK(shell_parse_fast(source, length, &limits, &complete) == SHELL_OK);
      CHECK(complete.count >= 2);
      CHECK(((complete.cmds[0].features & SHELL_FEAT_BACKGROUND) != 0) ==
            cases[j].background);
      for (uint32_t cap = 0; cap < complete.count; ++cap) {
        limits.max_subcommands = cap;
        CHECK(shell_parse_fast(source, length, &limits, &prefix) ==
              SHELL_ETRUNC);
        CHECK(prefix.count == cap &&
              prefix.group_count <= complete.group_count &&
              prefix.case_clause_count <= complete.case_clause_count);
        for (uint32_t k = 0; k < cap; ++k) {
          const shell_range_t *a = &complete.cmds[k], *b = &prefix.cmds[k];
          CHECK(a->start == b->start && a->len == b->len &&
                a->type == b->type && a->kind == b->kind &&
                a->features == b->features && a->modifiers == b->modifiers &&
                a->pipeline_negation_count == b->pipeline_negation_count &&
                a->pipeline_time_mode == b->pipeline_time_mode &&
                a->pipeline_time_direct == b->pipeline_time_direct &&
                a->pipe_input_mode == b->pipe_input_mode &&
                a->group_depth == b->group_depth &&
                a->group_kinds == b->group_kinds && a->role == b->role &&
                a->arm == b->arm);
        }
        /* At most one range was retained before the first omitted document.
         * Later compounds are private normalization input, not output. */
        if (cap <= 1)
          CHECK(prefix.group_count == 0 && prefix.case_clause_count == 0);
      }
    }
  }
  return true;
}

/* A later incomplete diagnostic construct must not silently change the
 * pre-existing bounded-prefix status, even though normalization can now
 * inspect additional ranges for complete input. Strict syntax still wins. */
static bool truncated_diagnostic_projection_precedence(void) {
  static const char *const sources[] = {
      "a; b; $(", "a; b; if", "a; done", "a <<<x ${", "a <<<x | (",
  };
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    shell_parse_result_t result;
    shell_limits_t limits = SHELL_LIMITS_DEFAULT;
    limits.max_subcommands = 1;
    CHECK(shell_parse_fast(sources[i], strlen(sources[i]), &limits, &result) ==
          SHELL_ETRUNC);
    CHECK(result.count == 1 && result.status == SHELL_STATUS_TRUNCATED);
    limits.strict_mode = true;
    CHECK(shell_parse_fast(sources[i], strlen(sources[i]), &limits, &result) ==
          SHELL_EPARSE);
    CHECK(!result.count && result.status == SHELL_STATUS_ERROR);
  }
  return true;
}

static bool truncated_complete_groups_only(void) {
  static const char *const sources[] = {"echo a; { :; :; }", "{ { :; }; :; }",
                                        "{ :; }; { :; :; }"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    for (unsigned strict = 0; strict <= 1; ++strict) {
      shell_limits_t limits = SHELL_LIMITS_DEFAULT;
      limits.strict_mode = strict;
      limits.max_subcommands = i == 2 ? 2 : 1;
      shell_parse_result_t result;
      CHECK(shell_parse_fast(sources[i], strlen(sources[i]), &limits,
                             &result) == SHELL_ETRUNC);
      CHECK(result.count == limits.max_subcommands &&
            result.group_count == (i == 2 ? 1u : 0u));
      if (i == 2)
        CHECK(result.groups[0].start == 0 && result.groups[0].end == 6);
    }
  }
  return true;
}

static bool truncated_complete_case_clauses_only(void) {
  static const struct {
    const char *source;
    uint32_t groups, clauses;
  } cases[] = {{"case x in x) :; :;; esac", 0, 0},
               {"{ case x in x) :;; esac; :; }", 0, 0},
               {"case x in x) :;; esac; case y in y) :;; esac", 1, 1}};
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    shell_limits_t limits = SHELL_LIMITS_DEFAULT;
    limits.strict_mode = true;
    limits.max_subcommands = 1;
    shell_parse_result_t result;
    CHECK(shell_parse_fast(cases[i].source, strlen(cases[i].source), &limits,
                           &result) == SHELL_ETRUNC);
    CHECK(result.count == 1 && result.group_count == cases[i].groups &&
          result.case_clause_count == cases[i].clauses);
    if (cases[i].clauses)
      CHECK(result.groups[0].case_first_clause == 0 &&
            result.groups[0].case_clause_count == 1 &&
            result.case_clauses[0].body_end >
                result.case_clauses[0].body_start &&
            result.case_clauses[0].next == UINT16_MAX);
  }
  return true;
}

/* A bounded result may discard an unfinished compound descriptor, but must
 * not lose or invent the pipeline modifiers on ranges and completed groups
 * retained from the same complete source. Check every smaller capacity, in
 * both public modes, as well as a designated source-derived expectation. */
static bool
check_truncated_pipeline_modifiers(const char *source, bool group,
                                   uint32_t index, uint32_t negations,
                                   shell_pipeline_time_mode_t time_mode) {
  for (unsigned strict = 0; strict <= 1; ++strict) {
    shell_limits_t limits = SHELL_LIMITS_DEFAULT;
    limits.strict_mode = strict;
    shell_parse_result_t complete, prefix;
    CHECK(shell_parse_fast(source, strlen(source), &limits, &complete) ==
          SHELL_OK);
    if (group) {
      CHECK(index < complete.group_count &&
            complete.groups[index].pipeline_negation_count == negations &&
            complete.groups[index].pipeline_time_mode == time_mode);
    } else {
      CHECK(index < complete.count &&
            complete.cmds[index].pipeline_negation_count == negations &&
            complete.cmds[index].pipeline_time_mode == time_mode);
    }
    for (uint32_t cap = 0; cap < complete.count; ++cap) {
      limits.max_subcommands = cap;
      CHECK(shell_parse_fast(source, strlen(source), &limits, &prefix) ==
                SHELL_ETRUNC &&
            prefix.count == cap && prefix.group_count <= complete.group_count);
      for (uint32_t i = 0; i < prefix.count; ++i) {
        const shell_range_t *a = &complete.cmds[i], *b = &prefix.cmds[i];
        CHECK(a->start == b->start && a->len == b->len &&
              a->modifiers == b->modifiers &&
              a->pipeline_negation_count == b->pipeline_negation_count &&
              a->pipeline_time_mode == b->pipeline_time_mode &&
              a->pipeline_time_direct == b->pipeline_time_direct);
      }
      for (uint32_t i = 0; i < prefix.group_count; ++i) {
        const shell_group_t *a = &complete.groups[i], *b = &prefix.groups[i];
        CHECK(a->start == b->start && a->end == b->end &&
              a->modifiers == b->modifiers &&
              a->pipeline_negation_count == b->pipeline_negation_count &&
              a->pipeline_time_mode == b->pipeline_time_mode &&
              a->pipeline_time_direct == b->pipeline_time_direct);
      }
    }
  }
  return true;
}

static bool truncated_pipeline_open_parent(void) {
  CHECK(check_truncated_pipeline_modifiers("(! { a; } | b; c)", false, 1, 1,
                                           SHELL_PIPE_TIME_NONE));
  CHECK(check_truncated_pipeline_modifiers("(time -p { a; } | b; c)", false, 1,
                                           0, SHELL_PIPE_TIME_POSIX));
  CHECK(check_truncated_pipeline_modifiers("{ ! case x in esac | b; c; }",
                                           false, 0, 1, SHELL_PIPE_TIME_NONE));
  CHECK(check_truncated_pipeline_modifiers("if :; then ! (a) | b; c; fi", false,
                                           2, 1, SHELL_PIPE_TIME_NONE));
  CHECK(check_truncated_pipeline_modifiers(
      "case x in x) time -p { a; } | b; c;; esac", false, 1, 0,
      SHELL_PIPE_TIME_POSIX));
  CHECK(check_truncated_pipeline_modifiers("(! a | b; c)", false, 1, 1,
                                           SHELL_PIPE_TIME_NONE));
  return true;
}

static bool truncated_pipeline_open_origin(void) {
  CHECK(check_truncated_pipeline_modifiers(">f | (a; b); time -p ! (c; d)",
                                           true, 0, 0, SHELL_PIPE_TIME_NONE));
  CHECK(check_truncated_pipeline_modifiers(">f | (a; b); ! ! { c; d; }", true,
                                           0, 0, SHELL_PIPE_TIME_NONE));
  CHECK(check_truncated_pipeline_modifiers(">f | (a; b); time if c; then d; fi",
                                           true, 0, 0, SHELL_PIPE_TIME_NONE));
  return true;
}

static bool truncated_pipeline_open_successor(void) {
  CHECK(check_truncated_pipeline_modifiers(">f | b; time -p ! (c) | (d; e)",
                                           false, 3, 0, SHELL_PIPE_TIME_NONE));
  CHECK(
      check_truncated_pipeline_modifiers(">f | b; time -p ! { c; } | { d; e; }",
                                         false, 3, 0, SHELL_PIPE_TIME_NONE));
  CHECK(check_truncated_pipeline_modifiers(">f | b; ! c | { d; e; }", false, 3,
                                           0, SHELL_PIPE_TIME_NONE));
  CHECK(check_truncated_pipeline_modifiers("time -p ! { a; } | b; c", false, 1,
                                           1, SHELL_PIPE_TIME_POSIX));
  return true;
}

/* A compound can begin with an empty case, so its first retained range
 * need not carry the incoming PIPELINE type or pipe_input_mode. Preserve the
 * known incoming feature even when the group's closing range is omitted. */
static bool truncated_pipeline_open_first_range(void) {
  static const char *const sources[] = {
      "a | { case x in esac; b; c; }",
      "a |& { case x in esac; { b; c; }; }",
      "a | if case x in esac; then b; c; fi",
      "a | case x in a) case x in esac;; b) b; c;; esac",
      "a | { case x in esac & b; c; }",
      "a | { case x in esac && b; c; }",
  };
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    shell_limits_t limits = SHELL_LIMITS_DEFAULT;
    limits.strict_mode = true;
    shell_parse_result_t complete, prefix;
    size_t length = strlen(sources[i]);
    CHECK(shell_parse_fast(sources[i], length, &limits, &complete) ==
              SHELL_OK &&
          complete.count == 3 &&
          (complete.cmds[1].features & SHELL_FEAT_PIPELINE));
    limits.max_subcommands = 2;
    CHECK(shell_parse_fast(sources[i], length, &limits, &prefix) ==
              SHELL_ETRUNC &&
          prefix.count == 2 &&
          prefix.cmds[1].features == complete.cmds[1].features);
    CHECK(!(complete.cmds[2].features & SHELL_FEAT_PIPELINE));
  }
  return true;
}

/* Received EOF in an unfinished parenthesized group is a supported
 * diagnostic boundary. Closed child descriptors are private normalization
 * input even though the public result cannot retain them without a parent. */
static bool diagnostic_open_parent_pipeline_metadata(void) {
  static const struct {
    const char *complete;
    uint32_t retained_groups, index, negations;
    shell_pipeline_time_mode_t time_mode;
  } cases[] = {
      {"(! { a; } | b)", 0, 1, 1, SHELL_PIPE_TIME_NONE},
      {"(time -p { a; } | b)", 0, 1, 0, SHELL_PIPE_TIME_POSIX},
      {"(! a | (b); c)", 0, 1, 0, SHELL_PIPE_TIME_NONE},
      {"(time -p a | { b; }; c)", 0, 1, 0, SHELL_PIPE_TIME_NONE},
      {"(! ! { a; } |& b | c)", 0, 2, 2, SHELL_PIPE_TIME_NONE},
      {"(a | if time; then :; fi)", 0, 1, 0, SHELL_PIPE_TIME_DEFAULT},
      {"(time -p ! { a; } <<<x | b)", 0, 1, 1, SHELL_PIPE_TIME_POSIX},
      {"(:); (! (a) | b)", 1, 2, 1, SHELL_PIPE_TIME_NONE},
      {"(! { a; } | (b); c)", 0, 1, 0, SHELL_PIPE_TIME_NONE},
      {"(! { a; } | b; c)", 0, 2, 0, SHELL_PIPE_TIME_NONE},
      {"(time -p { a; } | b; c)", 0, 2, 0, SHELL_PIPE_TIME_NONE},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    const char *source = cases[i].complete;
    size_t length = strlen(source);
    shell_limits_t limits = SHELL_LIMITS_DEFAULT;
    limits.strict_mode = true;
    shell_parse_result_t complete, prefix;
    CHECK(shell_parse_fast(source, length, &limits, &complete) == SHELL_OK);
    CHECK(cases[i].index < complete.count);
    CHECK(complete.cmds[cases[i].index].pipeline_negation_count ==
              cases[i].negations &&
          complete.cmds[cases[i].index].pipeline_time_mode ==
              cases[i].time_mode);
    limits.strict_mode = false;
    CHECK(shell_parse_fast(source, length - 1, &limits, &prefix) == SHELL_OK);
    CHECK(prefix.count == complete.count &&
          prefix.group_count == cases[i].retained_groups &&
          prefix.case_clause_count == 0);
    for (uint32_t j = 0; j < complete.count; ++j) {
      const shell_range_t *a = &complete.cmds[j], *b = &prefix.cmds[j];
      if (shellsplit_test_range_difference(a, b) != NULL) {
        fprintf(stderr, "diagnostic compound range %u: %s\n", j, source);
        CHECK(false);
      }
    }
    for (uint32_t j = 0; j < prefix.group_count; ++j)
      CHECK(shellsplit_test_group_difference(&complete.groups[j],
                                             &prefix.groups[j]) == NULL);
  }
  return true;
}

static bool diagnostic_completed_heredoc_prefix(void) {
  static const char source[] = "cat <<'Q'\n$X\nQ\ncat <<'R'\n";
  shell_parse_result_t result;
  CHECK(shell_parse_fast(source, sizeof(source) - 1, NULL, &result) ==
        SHELL_OK);
  CHECK(result.count == 4 && result.cmds[2].start == 15);
  for (uint32_t i = 0; i < result.count; ++i)
    CHECK(!(result.cmds[i].features & SHELL_FEAT_VARS));
  return true;
}

static bool diagnostic_unfinished_heredoc_body(void) {
  static const char *const sources[] = {"cat <<'Q'\n)\n", "cat <<'Q'\n$X\n",
                                        "cat <<'Q'\n; & ||\n"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    shell_parse_result_t result;
    CHECK(shell_parse_fast(sources[i], strlen(sources[i]), NULL, &result) ==
          SHELL_OK);
    CHECK(result.count == 2 && result.cmds[1].start == 4 &&
          result.cmds[1].len == 5 &&
          !(result.cmds[1].features & SHELL_FEAT_VARS));
    CHECK(shell_parse_draft(sources[i], strlen(sources[i]), NULL, &draft) ==
          SHELL_SOURCE_INCOMPLETE);
  }
  return true;
}

/* A document can split one execution stage into several lexical ranges.
 * Truncation does not erase the stage's known outgoing connector. Compare
 * the prefix with the complete result, including a non-local pipe control. */
static bool check_truncated_document_features(const char *source,
                                              uint32_t feature, bool expected) {
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  limits.strict_mode = true;
  shell_parse_result_t complete, prefix;
  CHECK(shell_parse_fast(source, strlen(source), &limits, &complete) ==
            SHELL_OK &&
        complete.count > 1);
  CHECK(((complete.cmds[0].features & feature) != 0) == expected);
  limits.max_subcommands = 1;
  CHECK(shell_parse_fast(source, strlen(source), &limits, &prefix) ==
            SHELL_ETRUNC &&
        prefix.count == 1);
  CHECK(prefix.cmds[0].features == complete.cmds[0].features);
  return true;
}

static bool truncated_document_pipeline_feature(void) {
  CHECK(check_truncated_document_features("cat <<Q | cat\nQ\n",
                                          SHELL_FEAT_PIPELINE, true));
  CHECK(check_truncated_document_features("<<Q cat | :\nQ\n",
                                          SHELL_FEAT_PIPELINE, true));
  CHECK(check_truncated_document_features("cat <<<x | :", SHELL_FEAT_PIPELINE,
                                          true));
  CHECK(check_truncated_document_features("(cat <<Q) | :\nQ\n",
                                          SHELL_FEAT_PIPELINE, false));
  CHECK(check_truncated_document_features(
      "case x in x) cat <<Q;; esac | :\nQ\n", SHELL_FEAT_PIPELINE, false));
  return true;
}

static bool truncated_document_background_feature(void) {
  CHECK(check_truncated_document_features("<<Q cat &\nQ\n",
                                          SHELL_FEAT_BACKGROUND, true));
  CHECK(check_truncated_document_features("cat <<Q a &\nQ\n",
                                          SHELL_FEAT_BACKGROUND, true));
  CHECK(check_truncated_document_features("<<<x cat &", SHELL_FEAT_BACKGROUND,
                                          true));
  CHECK(check_truncated_document_features("cat <<Q a; : &\nQ\n",
                                          SHELL_FEAT_BACKGROUND, false));
  return true;
}

/* An even backslash run ends in a literal backslash, so the following LF
 * terminates the list. An odd run actually continues the command. Test both
 * sides of that boundary through the public tokenizer and processor. */
static bool escaped_backslash_pipeline_boundary(void) {
  static const struct {
    const char *tail;
    bool pipe;
  } cases[] = {{">f & b", false},   {">f | b", true},
               {">f |& b", true},   {"2>f | b", true},
               {"&>f & b", false},  {"<<<x | b", true},
               {"<<<x & b", false}, {"<<E & b\nx\nE\n", false}};
  static const char prefix[] = "time -p ! echo ";
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    for (size_t slashes = 1; slashes <= 8; ++slashes) {
      char source[128];
      memcpy(source, prefix, sizeof(prefix) - 1);
      memset(source + sizeof(prefix) - 1, '\\', slashes);
      size_t newline = sizeof(prefix) - 1 + slashes;
      source[newline] = '\n';
      strcpy(source + newline + 1, cases[i].tail);
      size_t length = strlen(source);
      bool continued = (slashes & 1u) != 0;
      uint32_t feature =
          cases[i].pipe ? SHELL_FEAT_PIPELINE : SHELL_FEAT_BACKGROUND;
      shell_limits_t limits = SHELL_LIMITS_DEFAULT;
      limits.strict_mode = true;
      shell_parse_result_t fast;
      CHECK(shell_parse_fast(source, length, &limits, &fast) == SHELL_OK &&
            fast.count >= 2);
      CHECK(!!(fast.cmds[0].features & feature) == continued);
      CHECK(fast.cmds[0].pipeline_negation_count == 1 &&
            fast.cmds[0].pipeline_time_mode == SHELL_PIPE_TIME_POSIX);
      const shell_range_t *last = &fast.cmds[fast.count - 1];
      bool inherited = continued && cases[i].pipe;
      CHECK(last->pipeline_negation_count == (uint32_t)inherited &&
            last->pipeline_time_mode ==
                (inherited ? SHELL_PIPE_TIME_POSIX : SHELL_PIPE_TIME_NONE));
      if (!continued) {
        CHECK(fast.count == 3 &&
              fast.cmds[0].start + fast.cmds[0].len == newline &&
              fast.cmds[1].start == newline + 1 &&
              (fast.cmds[1].features & feature));
      }
      shell_processed_commands_t processed = {0};
      shell_process_status_t status =
          shell_process_commands(source, length, NULL, &processed);
      bool ok = status == SHELL_PROCESS_OK && processed.command_count == 2;
      if (ok) {
        const shell_command_info_t *first = &processed.commands[0];
        const shell_command_info_t *second = &processed.commands[1];
        ok = first->has_redirections == continued &&
             first->has_pipe_output == inherited &&
             second->has_pipe_input == cases[i].pipe &&
             second->pipeline_negation_count == (uint32_t)inherited &&
             second->pipeline_time_mode ==
                 (inherited ? SHELL_PIPE_TIME_POSIX : SHELL_PIPE_TIME_NONE);
        if (!continued)
          ok &= first->command_token_count == 2 &&
                first->command_tokens[1].length == slashes;
      }
      shell_processed_commands_free(&processed);
      CHECK(ok);
    }
  }
  return true;
}

/* The graph's lightweight lexer used to independently drop the last raw
 * backslash, even for an isolated stage where no redirect could be merged.
 * Check borrowed argv spans as well as a following redirect's ownership. */
static bool escaped_backslash_graph_spans(void) {
  static shell_dep_graph_t graph;
  static const char *const tails[] = {"", "\n:", "\n>f | b"};
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  size_t base, extra, alignment = shell_dep_workspace_alignment();
  CHECK(shell_dep_workspace_size(&limits, &base) &&
        shell_source_workspace_size(64, &extra));
  size_t bytes = (base + extra + alignment - 1) / alignment * alignment;
  limits.workspace = aligned_alloc(alignment, bytes);
  CHECK(limits.workspace);
  limits.workspace_size = bytes;
  bool ok = true;
  for (size_t i = 0; ok && i < sizeof(tails) / sizeof(*tails); ++i) {
    for (size_t slashes = 2; ok && slashes <= 8; slashes += 2) {
      char source[64] = "echo ";
      memset(source + 5, '\\', slashes);
      strcpy(source + 5 + slashes, tails[i]);
      shell_dep_error_t status = shell_dep_graph_parse(source, strlen(source),
                                                       "/tmp", &limits, &graph);
      ok = status == SHELL_DEP_OK && shell_dep_graph_validate(&graph).valid;
      if (!ok)
        break;
      uint32_t commands = 0, redirect = UINT32_MAX, file = UINT32_MAX;
      for (uint32_t n = 0; n < graph.node_count; ++n) {
        const shell_dep_node_t *node = &graph.nodes[n];
        if (node->type == SHELL_NODE_CMD) {
          if (commands == 0)
            ok &= node->cmd.token_count == 2 &&
                  node->cmd.tokens[1] == source + 5 &&
                  node->cmd.token_lens[1] == slashes &&
                  !node->cmd.has_redirections;
          if (node->cmd.token_count == 0 && node->cmd.has_redirections)
            redirect = n;
          ++commands;
        } else if (node->type == SHELL_NODE_DOC &&
                   node->doc.kind == SHELL_DOC_FILE &&
                   node->doc.path_len == 1 && node->doc.path[0] == 'f') {
          file = n;
        }
      }
      ok &= commands == i + 1;
      if (i == 2) {
        bool found = false;
        for (uint32_t e = 0; e < graph.edge_count; ++e)
          found |= graph.edges[e].from == redirect &&
                   graph.edges[e].to == file &&
                   graph.edges[e].type == SHELL_EDGE_WRITE;
        ok &= redirect != UINT32_MAX && file != UINT32_MAX && found;
      }
    }
  }
  free(limits.workspace);
  CHECK(ok);
  return true;
}

/* Capacity exhaustion after a complete lexical list must not be confused
 * with exhaustion between the argv and redirection of one execution stage. */
static bool escaped_backslash_partial_graph_boundary(void) {
  static shell_dep_graph_t graph;
  char source[3 * SHELL_MAX_SUBCOMMANDS + 32];
  size_t position = 0;
  for (uint32_t i = 1; i < SHELL_MAX_SUBCOMMANDS; ++i) {
    memcpy(source + position, ":; ", 3);
    position += 3;
  }
  memcpy(source + position, "echo ", 5);
  position += 5;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  size_t base, extra, alignment = shell_dep_workspace_alignment();
  CHECK(shell_dep_workspace_size(&limits, &base) &&
        shell_source_workspace_size(sizeof(source), &extra));
  size_t bytes = (base + extra + alignment - 1) / alignment * alignment;
  limits.workspace = aligned_alloc(alignment, bytes);
  CHECK(limits.workspace);
  limits.workspace_size = bytes;
  bool ok = true;
  for (size_t slashes = 1; ok && slashes <= 4; ++slashes) {
    memset(source + position, '\\', slashes);
    strcpy(source + position + slashes, "\n>f | b");
    shell_dep_error_t status =
        shell_dep_graph_parse(source, strlen(source), "/tmp", &limits, &graph);
    ok = status == SHELL_DEP_ETRUNC &&
         (graph.status & SHELL_DEP_STATUS_TRUNCATED) != 0;
    if (slashes & 1u) {
      /* The omitted pipeline member belongs to the final retained stage. */
      ok &= graph.node_count == 0 && graph.edge_count == 0;
    } else {
      uint32_t commands = 0;
      for (uint32_t n = 0; n < graph.node_count; ++n)
        commands += graph.nodes[n].type == SHELL_NODE_CMD;
      ok &= commands == SHELL_MAX_SUBCOMMANDS &&
            shell_dep_graph_validate(&graph).valid;
    }
  }
  free(limits.workspace);
  CHECK(ok);
  return true;
}

static bool diagnostic_unfinished_herestring_ranges(void) {
  static const char *const sources[] = {"a<<<\"", "a<<<${X", "a<<<$(b",
                                        "a<<<`b", "a<<<@("};
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  limits.strict_mode = false;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    char source[128];
    int n = snprintf(source, sizeof(source), "echo before; %s", sources[i]);
    CHECK(n > 0 && (size_t)n < sizeof(source));
    shell_parse_result_t result;
    CHECK(shell_parse_fast(source, (size_t)n, &limits, &result) ==
          SHELL_EPARSE);
    CHECK(result.count == 1 && result.cmds[0].start == 0 &&
          result.cmds[0].len == strlen("echo before"));
  }
  return true;
}

static bool final_backslash_herestring_ranges(void) {
  static const char *const sources[] = {"cat <<<\\", "cat <<<abc\\",
                                        "cat <<<*\\", "cat <<<\"a b\"\\"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    shell_limits_t limits = SHELL_LIMITS_DEFAULT;
    limits.strict_mode = true;
    shell_parse_result_t result;
    size_t n = strlen(sources[i]);
    CHECK(shell_parse_fast(sources[i], n, &limits, &result) == SHELL_OK);
    CHECK(result.count == 2 && result.cmds[0].start == 0 &&
          result.cmds[0].len == 3 && result.cmds[1].start == 4 &&
          result.cmds[1].len == n - 4 &&
          result.cmds[1].type == SHELL_TYPE_HERESTRING &&
          result.cmds[1].features == SHELL_FEAT_HERESTRING);
    limits.max_subcommands = 1;
    CHECK(shell_parse_fast(sources[i], n, &limits, &result) == SHELL_ETRUNC);
    CHECK(result.count == 1 && result.cmds[0].start == 0 &&
          result.cmds[0].len == 3);
    CHECK(shell_parse_draft(sources[i], n, NULL, &draft) ==
          SHELL_SOURCE_INCOMPLETE);
  }
  return true;
}

static bool final_backslash_combined_redirect(void) {
  static const char *const sources[] = {"cat &>\\", "cat &>abc\\",
                                        "cat &>>abc\\", "cat &>\"a b\"\\"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    shell_limits_t limits = SHELL_LIMITS_DEFAULT;
    limits.strict_mode = true;
    shell_parse_result_t result;
    size_t n = strlen(sources[i]);
    CHECK(shell_parse_fast(sources[i], n, &limits, &result) == SHELL_OK);
    CHECK(result.count == 1 && result.cmds[0].start == 0 &&
          result.cmds[0].len == n);
    shell_processed_commands_t processed = {0};
    shell_process_status_t status =
        shell_process_commands(sources[i], n, NULL, &processed);
    bool ok = status == SHELL_PROCESS_OK && processed.command_count == 1;
    shell_processed_commands_free(&processed);
    CHECK(ok);
  }
  return true;
}

/* Public iterators keep their continuation facts in their own borrowed
 * workspace. Independent parses, including a failed one, must neither
 * invalidate these facts nor leak a resource failure into a later call. */
static bool same_lexical_token(const shell_token_t *a, const shell_token_t *b) {
  return a->type == b->type && a->start == b->start && a->length == b->length &&
         a->position == b->position && a->is_quoted == b->is_quoted &&
         a->is_escaped == b->is_escaped && a->group_depth == b->group_depth &&
         a->group_kinds == b->group_kinds;
}

static bool interleaved_source_workspaces(void) {
  static const char *const sources[] = {
      "a[1]=x; b[2]=y; c[3]=z; d[4]=a; e[5]=b; f[6]=c; g[7]=d; "
      "h[8]=e; i[9]=f; echo ${j[1]} $(echo x); cat <<Q\nhello\nQ\necho after",
      "cat <<'EOF'\n[[]]\nEOF\n a[1 + $(echo 2)]=x; [[ x == x ]]; echo "
      "'\303\251'",
  };
  enum { inputs = sizeof(sources) / sizeof(*sources), capacity = 128 };
  shell_tokenizer_state_t states[inputs];
  shell_limits_t limits[inputs];
  shell_token_t reference[inputs][capacity];
  unsigned char *storage[inputs] = {0};
  size_t lengths[inputs], counts[inputs] = {0};
  bool ok = true;
  for (size_t i = 0; i < inputs && ok; ++i) {
    lengths[i] = strlen(sources[i]);
    limits[i] = SHELL_LIMITS_DEFAULT;
    limits[i].strict_mode = true;
    if (!shell_source_workspace_size(lengths[i], &limits[i].workspace_size)) {
      ok = false;
      break;
    }
    storage[i] = malloc(limits[i].workspace_size + 1);
    if (!storage[i]) {
      ok = false;
      break;
    }
    /* The public sizing contract permits arbitrary workspace alignment. */
    limits[i].workspace = storage[i] + 1;
    shell_tokenizer_state_t sequential;
    ok = shell_tokenizer_init(&sequential, sources[i], lengths[i], &limits[i]);
    while (ok && counts[i] < capacity - 1 &&
           shell_tokenizer_next(&sequential, &reference[i][counts[i]]))
      ++counts[i];
    ok = ok && counts[i] > 0 && counts[i] < capacity - 1 &&
         !sequential.heredoc_error && sequential.position == lengths[i] &&
         shell_tokenizer_init(&states[i], sources[i], lengths[i], &limits[i]);
  }
  /* A source with more bracket candidates than the private inline index
   * must exhaust that index when analyzed without a larger workspace. */
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  shell_parse_result_t parsed;
  for (size_t k = 0; k < capacity && ok; ++k) {
    bool active = false;
    for (size_t i = 0; i < inputs && ok; ++i) {
      shell_token_t token;
      memset(&token, 0xa5, sizeof(token));
      bool found = shell_tokenizer_next(&states[i], &token);
      active |= found;
      size_t expected = k < counts[i] ? k : counts[i];
      ok = found == (k < counts[i]) && !states[i].heredoc_error &&
           same_lexical_token(&token, &reference[i][expected]);
      if (!ok)
        break;
      ok = shell_parse_fast(sources[0], lengths[0], &strict, &parsed) ==
               SHELL_ETRUNC &&
           parsed.count == 0 && (parsed.status & SHELL_STATUS_TRUNCATED) &&
           shell_parse_draft(sources[0], lengths[0], &strict, &draft) ==
               SHELL_SOURCE_TRUNCATED &&
           draft.prefix_length == 0 &&
           shell_parse_fast(":", 1, &strict, &parsed) == SHELL_OK &&
           parsed.count == 1;
    }
    /* Include repeated exhaustion of both iterators. */
    if (!active && k > counts[0] && k > counts[1])
      break;
  }
  for (size_t i = 0; i < inputs; ++i)
    free(storage[i]);
  CHECK(ok);
  return true;
}

static bool public_conditional_lexical_limit(void) {
  /* A complete source may exhaust either the node inventory or the parser's
   * recursion depth. Neither is ordinary lexical end-of-input. */
  char source[STRUCTURAL_TEST_SIZE];
  for (unsigned nested = 0; nested < 2; ++nested) {
    size_t n = 0;
    append_spelling(source, &n, "[[ ", 1);
    append_spelling(source, &n, nested ? "(" : "x && ",
                    nested ? SHELL_CONDITIONAL_MAX_NODES
                           : SHELL_CONDITIONAL_MAX_NODES / 2);
    append_spelling(source, &n, "x", 1);
    if (nested)
      append_spelling(source, &n, ")", SHELL_CONDITIONAL_MAX_NODES);
    append_spelling(source, &n, " ]]; echo later", 1);
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, n, NULL));
    CHECK(!shell_tokenizer_next(&state, &token));
    CHECK(state.heredoc_error && state.position == n &&
          token.type == SHELL_TOKEN_END && !token.start && !token.length);
    CHECK(!shell_tokenizer_next(&state, &token));
    CHECK(state.heredoc_error && token.type == SHELL_TOKEN_END);
    CHECK(shell_tokenizer_init(&state, "[[ x ]]", 7, NULL));
    CHECK(shell_tokenizer_next(&state, &token) &&
          token.type == SHELL_TOKEN_CONDITIONAL_COMMAND &&
          !state.heredoc_error && token.length == 7);
  }
  return true;
}

static bool final_backslash_legacy_output(void) {
  static const char *const sources[] = {"cat >&\\", "cat >&abc\\", "cat >&$X\\",
                                        "{ cat; } >&abc\\"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    shell_processed_commands_t processed = {0};
    shell_process_status_t status = shell_process_commands(
        sources[i], strlen(sources[i]), NULL, &processed);
    bool ok = status == SHELL_PROCESS_OK && processed.command_count == 1;
    if (i == 3)
      ok = ok && processed.group_io_op_count == 2 &&
           processed.group_io_ops[0].kind == SHELL_GROUP_IO_WRITE_FILE &&
           processed.group_io_ops[1].kind == SHELL_GROUP_IO_WRITE_FILE &&
           processed.group_io_ops[0].fd == 1 &&
           processed.group_io_ops[1].fd == 2;
    shell_processed_commands_free(&processed);
    CHECK(ok);
  }
  CHECK(shell_process_classify_legacy_output_target("1\\", 2) ==
        SHELL_PROCESS_LEGACY_REDIRECT_PATH);
  CHECK(shell_process_classify_legacy_output_target("1", 1) ==
        SHELL_PROCESS_LEGACY_REDIRECT_DUPLICATION);
  return true;
}

static bool final_backslash_group_herestring_features(void) {
  static const struct {
    const char *source;
    uint32_t features;
  } cases[] = {
      {"{ :; } <<<*\\", SHELL_FEAT_GROUP | SHELL_FEAT_HERESTRING},
      {"{ :; } <<<*", SHELL_FEAT_GROUP | SHELL_FEAT_HERESTRING},
      {"{ :; } <<<$(echo *)\\", SHELL_FEAT_GROUP | SHELL_FEAT_HERESTRING |
                                    SHELL_FEAT_SUBSHELL | SHELL_FEAT_GLOBS}};
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    shell_limits_t limits = SHELL_LIMITS_DEFAULT;
    limits.strict_mode = true;
    shell_parse_result_t result;
    CHECK(shell_parse_fast(cases[i].source, strlen(cases[i].source), &limits,
                           &result) == SHELL_OK);
    CHECK(result.group_count == 1 &&
          result.groups[0].features == cases[i].features);
    CHECK(result.count == 1);
  }
  return true;
}

static bool check_fast_features(const char *source, uint32_t required,
                                uint32_t forbidden) {
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  uint32_t features = 0;
  for (uint32_t i = 0; i < draft.prefix.count; ++i)
    features |= draft.prefix.cmds[i].features;
  for (uint32_t i = 0; i < draft.prefix.group_count; ++i)
    features |= draft.prefix.groups[i].features;
  CHECK((features & required) == required && !(features & forbidden));
  return true;
}

static bool indexed_subscript_feature_scope(void) {
  static const char *const sources[] = {"a[1|2]=x", "a[1&2]=x", "a[1<<2]=x",
                                        "a[(1)]=x", "a[2*3]=x"};
  uint32_t list_features = SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND |
                           SHELL_FEAT_HEREDOC | SHELL_FEAT_GROUP |
                           SHELL_FEAT_GLOBS;
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i)
    CHECK(check_fast_features(sources[i], SHELL_FEAT_ARRAY, list_features));
  CHECK(check_fast_features("a[$v]=x", SHELL_FEAT_ARRAY | SHELL_FEAT_VARS,
                            list_features));
  CHECK(check_fast_features(
      "a[$(printf x | cat)]=x",
      SHELL_FEAT_ARRAY | SHELL_FEAT_SUBSHELL | SHELL_FEAT_PIPELINE, 0));
  CHECK(check_fast_features(
      "a[$(echo *)]=x",
      SHELL_FEAT_ARRAY | SHELL_FEAT_SUBSHELL | SHELL_FEAT_GLOBS, 0));
  return true;
}

static bool indexed_value_pathname_context(void) {
  static const char *const sources[] = {"a[i]=*",    "a[i]=[ab]",
                                        "a[i]=@(x)", "a[i]=${v:-*}",
                                        "a[i]+=*",   "a[i]=x\\\n*"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i)
    CHECK(check_fast_features(sources[i], SHELL_FEAT_ARRAY,
                              SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB));
  CHECK(check_fast_features(
      "a[i]=$(echo *)",
      SHELL_FEAT_ARRAY | SHELL_FEAT_SUBSHELL | SHELL_FEAT_GLOBS, 0));
  CHECK(check_fast_features("a[i]=* echo *",
                            SHELL_FEAT_ARRAY | SHELL_FEAT_GLOBS, 0));
  CHECK(check_fast_features("echo a[i]=*", SHELL_FEAT_GLOBS, SHELL_FEAT_ARRAY));
  return true;
}

static bool indexed_assignment_word_roles(void) {
  static const char *const sources[] = {"a[i]=*", "a[i]=x y=* echo ok",
                                        "a[i]=x declare y=*"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(sources[i], strlen(sources[i]), &commands,
                                  &count) == SHELL_TOKENIZE_OK);
    bool ok = count == 1 && !commands[0].has_globs;
    if (count == 1) {
      shell_processed_word_iterator_t words;
      shell_token_t word;
      shell_processed_argv_iterator_init(&words, &commands[0]);
      bool next = shell_processed_word_iterator_next(&words, &word);
      ok &= next == (i != 0);
      if (next) {
        const char *name = i == 1 ? "echo" : "declare";
        ok &= word.length == strlen(name) &&
              !memcmp(word.start, name, word.length);
      }
    }
    shell_commands_free(commands, count);
    CHECK(ok);
  }
  return true;
}

static bool declaration_indexed_pathname_context(void) {
  static const char *const sources[] = {
      "declare a[i]=*",   "declare a[i]=${v:-*}", "typeset a[i]+=*",
      "export a[i]=[ab]", "declare a[$v]=*",      "declare >out a[i]=*"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i)
    CHECK(check_fast_features(sources[i], 0,
                              SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB));
  CHECK(check_fast_features("declare a[1 + 2]=*", SHELL_FEAT_GLOBS, 0));
  CHECK(check_fast_features("declare a[i]", SHELL_FEAT_GLOBS, 0));
  CHECK(check_fast_features("declare a[i]=$(echo *)",
                            SHELL_FEAT_GLOBS | SHELL_FEAT_SUBSHELL, 0));
  CHECK(check_fast_features("echo a[i]=*", SHELL_FEAT_GLOBS, 0));
  return true;
}

static bool substitution_contextual_subscript(void) {
  static const char *const sources[] = {
      "echo $(a[)] x)", "echo $(a[(] x)", "echo $(x=1 a[)] x)",
      "echo $(a[; #x] x)", "echo $(a[1<<2]=x; :)"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    const char *source = sources[i];
    size_t n = strlen(source), after = 0;
    CHECK(shell_source_find_balanced_parentheses(source, n, 6, &after) &&
          after == n);
    CHECK(shell_parse_draft(source, n, NULL, &draft) == SHELL_SOURCE_COMPLETE);
    CHECK(draft.prefix_length == n && draft.heredoc_count == 0);
  }
  /* The same bracket spelling does not own ')' at an argument or operand. */
  static const char *const ordinary[] = {"echo $(echo a[)] x)",
                                         "echo $(cat >a[)] x)"};
  for (size_t i = 0; i < sizeof(ordinary) / sizeof(ordinary[0]); ++i) {
    size_t after;
    CHECK(shell_source_find_balanced_parentheses(
        ordinary[i], strlen(ordinary[i]), 6, &after));
    CHECK(after < strlen(ordinary[i]));
    CHECK(shell_parse_draft(ordinary[i], strlen(ordinary[i]), NULL, &draft) !=
          SHELL_SOURCE_COMPLETE);
  }
  return true;
}

static bool heredoc_contextual_subscript(void) {
  static const char source[] = "cat <<Q; a[<<R] x\nbody\nQ\necho ok";
  CHECK(shell_parse_draft(source, sizeof(source) - 1, NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  CHECK(draft.prefix_length == sizeof(source) - 1 && draft.heredoc_count == 1 &&
        draft.redirect_count == 1 && draft.header_count == 3);
  static const char tail[] = "cat <<Q; a[<<R] x\nbody\nQ\nR]\necho ok";
  CHECK(shell_parse_draft(tail, sizeof(tail) - 1, NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  CHECK(draft.heredoc_count == 1 && draft.header_count == 4);
  /* Ordinary argument brackets do not absorb a second real redirect. */
  static const char ordinary[] = "cat <<Q; echo a[<<R\nbody\nQ\nmore\nR\n:";
  CHECK(shell_parse_draft(ordinary, sizeof(ordinary) - 1, NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  CHECK(draft.heredoc_count == 2 && draft.redirect_count == 2);
  return true;
}

static bool clobber_redirect_features(void) {
  static const char *const sources[] = {"echo >|f", "echo x 2>|f",
                                        "echo {x}>|f", "echo x >\\\n|f"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i)
    CHECK(check_fast_features(sources[i], 0, SHELL_FEAT_PIPELINE));
  CHECK(check_fast_features("echo >|f | cat", SHELL_FEAT_PIPELINE, 0));
  return true;
}

static bool contextual_subscript_extglob_features(void) {
  CHECK(check_fast_features("a[1@(2)] z", SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB,
                            0));
  CHECK(check_fast_features("echo a[1@(2)]",
                            SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB, 0));
  CHECK(check_fast_features("a[i]=@(x)", SHELL_FEAT_ARRAY, SHELL_FEAT_EXTGLOB));
  return true;
}

static bool bracket_extglob_features(void) {
  CHECK(check_fast_features("echo [1@(2)]",
                            SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB, 0));
  CHECK(check_fast_features("echo [@(2)]", SHELL_FEAT_EXTGLOB, 0));
  CHECK(check_fast_features("echo '[1@(2)]'", 0,
                            SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB));
  return true;
}

static const char bracket_scratch_source[] =
    "a[x] a[x] a[x] a[x] a[x] a[x] a[x] a[x] a[x]";

static bool ordinary_glob_scratch(void) {
  shell_source_operation_begin(bracket_scratch_source,
                               sizeof(bracket_scratch_source) - 1);
  unsigned kinds = shell_source_word_glob_kinds(bracket_scratch_source, 4);
  bool limited = shell_source_scratch_exhausted();
  shell_source_operation_end();
  CHECK(kinds == SHELL_SOURCE_GLOB_PLAIN && !limited);
  CHECK(shell_source_word_glob_kinds("a[;]", 4) == SHELL_SOURCE_GLOB_PLAIN);
  return true;
}

static bool ordinary_expansion_scratch(void) {
  shell_source_operation_begin(bracket_scratch_source,
                               sizeof(bracket_scratch_source) - 1);
  shell_source_word_expansion_t expansion = shell_source_word_expansion(
      bracket_scratch_source, 4, SHELL_SOURCE_WORD_GENERIC);
  bool limited = shell_source_scratch_exhausted();
  shell_source_operation_end();
  CHECK(expansion.dynamic && !limited);
  return true;
}

static bool ordinary_assignment_scratch(void) {
  shell_source_operation_begin(bracket_scratch_source,
                               sizeof(bracket_scratch_source) - 1);
  size_t equals;
  bool assignment =
      shell_source_assignment_equals(bracket_scratch_source, 4, &equals);
  bool limited = shell_source_scratch_exhausted();
  shell_source_operation_end();
  CHECK(!assignment && !limited);
  CHECK(shell_source_assignment_equals("a[x]=y", 6, &equals) && equals == 4);
  return true;
}

static bool declaration_operand_scratch(void) {
  shell_source_operation_begin(bracket_scratch_source,
                               sizeof(bracket_scratch_source) - 1);
  size_t end;
  array_word_t array = shell_tokenizer_array_assignment_probe(
      bracket_scratch_source, sizeof(bracket_scratch_source) - 1, 0, false,
      &end);
  bool limited = shell_source_scratch_exhausted();
  shell_source_operation_end();
  CHECK(array == ARRAY_WORD_NONE && !limited);
  CHECK(shell_tokenizer_array_assignment_probe("a[x]=(y)", 8, 0, false, &end) ==
            ARRAY_WORD_COMPOUND &&
        end == 5);
  return true;
}

static bool ordinary_bracket_draft_capacity(void) {
  CHECK(check_fast_features("echo a[x] a[x] a[x] a[x] a[x] a[x] a[x] a[x] a[x]",
                            SHELL_FEAT_GLOBS, SHELL_FEAT_ARRAY));
  CHECK(check_fast_features("echo a[x][x][x][x][x][x][x][x][x]",
                            SHELL_FEAT_GLOBS, SHELL_FEAT_ARRAY));
  CHECK(check_fast_features("echo a[ a[ a[ a[ a[ a[ a[ a[ a[", 0,
                            SHELL_FEAT_GLOBS | SHELL_FEAT_ARRAY));
  return true;
}

static bool heredoc_reserved_prefix_subscript(void) {
  static const char *const sources[] = {
      "cat <<Q; if :; then a[<<R] x; fi\nbody\nQ\n:",
      "cat <<Q; { a[<<R] x; }\nbody\nQ\n:", "cat <<Q; ! a[<<R] x\nbody\nQ\n:",
      "cat <<Q; time -p a[<<R] x\nbody\nQ\n:"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    CHECK(shell_parse_draft(sources[i], strlen(sources[i]), NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(draft.heredoc_count == 1 && draft.redirect_count == 1 &&
          draft.prefix_length == strlen(sources[i]));
  }
  /* An assignment prefix preserves assignment eligibility, but it does not
   * preserve reserved-word eligibility for the next ordinary command word. */
  static const char *const ordinary[] = {
      "cat <<Q; x=1 if a[<<R\nbody\nQ\nmore\nR\n:",
      "cat <<Q; x=1 ! a[<<R\nbody\nQ\nmore\nR\n:"};
  for (size_t i = 0; i < sizeof(ordinary) / sizeof(*ordinary); ++i) {
    CHECK(shell_parse_draft(ordinary[i], strlen(ordinary[i]), NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(draft.heredoc_count == 2 && draft.redirect_count == 2);
  }
  return true;
}

static bool substitution_leading_redirect_subscript(void) {
  static const char *const sources[] = {
      "echo $(>f a[)] x)", "echo $(<f a[(] x)", "echo $(2>&- a[)] x)",
      "echo $({fd}>f a[)] x)", "echo $(>f >g a[)] x)"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    size_t n = strlen(sources[i]), after = 0;
    CHECK(shell_source_find_balanced_parentheses(sources[i], n, 6, &after) &&
          after == n);
    CHECK(shell_parse_draft(sources[i], n, NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(draft.prefix_length == n && draft.header_count == 2 &&
          draft.heredoc_count == 0);
  }
  static const char *const ordinary[] = {"echo $(x=1 >f a[)] x)",
                                         "echo $(cat >a[)] x)"};
  for (size_t i = 0; i < sizeof(ordinary) / sizeof(*ordinary); ++i)
    CHECK(shell_parse_draft(ordinary[i], strlen(ordinary[i]), NULL, &draft) !=
          SHELL_SOURCE_COMPLETE);
  return true;
}

static bool heredoc_leading_redirect_subscript(void) {
  static const char *const sources[] = {"cat <<Q; >f a[<<R] x\nbody\nQ\n:",
                                        "cat <<Q; 2>&- a[<<R] x\nbody\nQ\n:"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    size_t n = strlen(sources[i]);
    CHECK(shell_parse_draft(sources[i], n, NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(draft.prefix_length == n && draft.header_count == 3 &&
          draft.heredoc_count == 1 && draft.redirect_count == 2);
  }
  static const char ordinary[] = "cat <<Q; >f echo a[<<R\nbody\nQ\nmore\nR\n:";
  CHECK(shell_parse_draft(ordinary, sizeof(ordinary) - 1, NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  CHECK(draft.heredoc_count == 2 && draft.redirect_count == 3);
  return true;
}

static bool protected_bracket_scratch(void) {
  static const char *const words[] = {"a['x y']", "a[x]\\ ", "a[x]\"a b\""};
  for (size_t i = 0; i < sizeof(words) / sizeof(*words); ++i) {
    char source[256] = "echo";
    for (size_t j = 0; j < 9; ++j) {
      strcat(source, " ");
      strcat(source, words[i]);
    }
    CHECK(check_fast_features(source, SHELL_FEAT_GLOBS, SHELL_FEAT_ARRAY));
    CHECK(draft.header_count == 1 && draft.headers[0].word_count == 10);
  }
  CHECK(check_fast_features("a[;] x", SHELL_FEAT_GLOBS, SHELL_FEAT_ARRAY));
  return true;
}

static const char *const nonassignment_indexed_words[] = {"a[x=y]", "a[x]z=y",
                                                          "a[x]\"=y\""};

static void repeat_indexed_word(char *source, const char *word) {
  for (size_t j = 0; j < 9; ++j) {
    if (*source)
      strcat(source, " ");
    strcat(source, word);
  }
}

static bool negative_indexed_assignment_scratch(void) {
  for (size_t i = 0; i < sizeof(nonassignment_indexed_words) /
                             sizeof(*nonassignment_indexed_words);
       ++i) {
    const char *word = nonassignment_indexed_words[i];
    char source[256] = "";
    repeat_indexed_word(source, word);
    shell_source_operation_begin(source, strlen(source));
    size_t equals;
    bool assignment =
        shell_source_assignment_equals(source, strlen(word), &equals);
    bool limited = shell_source_scratch_exhausted();
    shell_source_operation_end();
    CHECK(!assignment && !limited);
  }
  static const char actual[] = "a[x]+\\\n=y";
  size_t equals;
  CHECK(shell_source_assignment_equals(actual, sizeof(actual) - 1, &equals) &&
        actual[equals] == '=');
  return true;
}

static bool negative_declaration_indexed_scratch(void) {
  for (size_t i = 0; i < sizeof(nonassignment_indexed_words) /
                             sizeof(*nonassignment_indexed_words);
       ++i) {
    const char *word = nonassignment_indexed_words[i];
    char source[256] = "";
    repeat_indexed_word(source, word);
    shell_source_operation_begin(source, strlen(source));
    size_t end;
    array_word_t array = shell_tokenizer_array_assignment_probe(
        source, strlen(source), 0, false, &end);
    bool limited = shell_source_scratch_exhausted();
    shell_source_operation_end();
    CHECK(array == ARRAY_WORD_NONE && !limited);
    strcpy(source, "declare");
    repeat_indexed_word(source, word);
    CHECK(check_fast_features(source, SHELL_FEAT_GLOBS, SHELL_FEAT_ARRAY));
    CHECK(draft.header_count == 1 && draft.headers[0].word_count == 10);
  }
  size_t end;
  CHECK(shell_tokenizer_array_assignment_probe("a[x]=(y)", 8, 0, false, &end) ==
            ARRAY_WORD_COMPOUND &&
        end == 5);
  return true;
}

static bool named_fd_non_word_whitespace(void) {
  static const char *const sources[] = {
      "echo \"a {fd}>x\"",      "echo 'a {fd}>x'",  "echo a # {fd}>x",
      "cat <<Q\n {fd}>x\nQ\n:", "echo $(a {fd}>x)", "a[x {fd}>x] z",
      "echo x\\ {fd}>x"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    size_t start = (size_t)(strstr(sources[i], "{fd}") - sources[i]), after;
    CHECK(!shell_source_parse_named_fd_redirect(sources[i], start,
                                                strlen(sources[i]), &after));
  }
  static const char *const actual[] = {"echo a {fd}>x", "cat \\\n{fd}>x"};
  for (size_t i = 0; i < sizeof(actual) / sizeof(*actual); ++i) {
    size_t start = (size_t)(strstr(actual[i], "{fd}") - actual[i]), after;
    CHECK(shell_source_parse_named_fd_redirect(actual[i], start,
                                               strlen(actual[i]), &after));
  }
  return true;
}

static bool named_fd_raw_close_boundary(void) {
  static const char *const sources[] = {"echo >&-{fd}>x", "echo <&-{fd}<x"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    size_t start = (size_t)(strstr(sources[i], "{fd}") - sources[i]), after;
    CHECK(shell_source_parse_named_fd_redirect(sources[i], start,
                                               strlen(sources[i]), &after));
  }
  static const char ordinary[] = "echo a-{fd}>x";
  size_t after;
  CHECK(!shell_source_parse_named_fd_redirect(ordinary, 7, sizeof(ordinary) - 1,
                                              &after));
  return true;
}

static bool substitution_leading_document_subscript(void) {
  static const char *const sources[] = {"echo $(<<Q a[)] x\nbody\nQ\n)",
                                        "echo $(3<<-Q a[(] x\n\tbody\n\tQ\n)",
                                        "echo $({fd}<<Q a[)] x\nbody\nQ\n)"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    size_t n = strlen(sources[i]), after;
    CHECK(shell_source_find_balanced_parentheses(sources[i], n, 6, &after) &&
          after == n);
    CHECK(shell_parse_draft(sources[i], n, NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(draft.prefix_length == n && draft.header_count == 2 &&
          draft.heredoc_count == 1 && draft.heredocs[0].complete);
  }
  return true;
}

static bool lookahead_leading_document_subscript(void) {
  static const char *const sources[] = {
      "cat <<Q; <<R a[<<S] x\nbody\nQ\nmore\nR\n:",
      "cat <<Q; 3<<-R a[<<S] x\nbody\nQ\n\tmore\n\tR\n:",
      "cat <<Q; {fd}<<R a[<<S] x\nbody\nQ\nmore\nR\n:"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    size_t n = strlen(sources[i]);
    CHECK(shell_parse_draft(sources[i], n, NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(draft.prefix_length == n && draft.header_count == 3 &&
          draft.heredoc_count == 2 && draft.redirect_count == 2);
  }
  static const char control[] = "cat <<Q; echo a[<<R\nbody\nQ\nmore\nR\n:";
  CHECK(shell_parse_draft(control, sizeof(control) - 1, NULL, &draft) ==
            SHELL_SOURCE_COMPLETE &&
        draft.heredoc_count == 2);
  return true;
}

static bool substitution_combined_append_subscript(void) {
  static const char *const sources[] = {"echo $(&>>f a[)] x)",
                                        "echo $(>f &>>f a[(] x)",
                                        "echo $( &>\\\n>f a[)] x)"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    size_t n = strlen(sources[i]), after;
    CHECK(shell_source_find_balanced_parentheses(sources[i], n, 6, &after) &&
          after == n);
    CHECK(shell_parse_draft(sources[i], n, NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(draft.prefix_length == n && draft.header_count == 2 &&
          draft.heredoc_count == 0);
  }
  return true;
}

static bool lookahead_combined_append_subscript(void) {
  static const char *const sources[] = {
      "cat <<Q; &>>f a[<<R] x\nbody\nQ\n:",
      "cat <<Q; >f &>>f a[<<R] x\nbody\nQ\n:"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    size_t n = strlen(sources[i]);
    CHECK(shell_parse_draft(sources[i], n, NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(draft.prefix_length == n && draft.header_count == 3 &&
          draft.heredoc_count == 1 && draft.redirect_count == (i ? 4u : 3u));
  }
  static const char control[] = "cat <<Q; &>>a[<<R\nbody\nQ\nmore\nR\n:";
  CHECK(shell_parse_draft(control, sizeof(control) - 1, NULL, &draft) ==
            SHELL_SOURCE_COMPLETE &&
        draft.heredoc_count == 2);
  return true;
}

static bool first_document_sequence_context(void) {
  static const char source[] = "<<Q a[<<S] x\n$(echo v)\nQ\n:";
  CHECK(shell_parse_draft(source, sizeof(source) - 1, NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  CHECK(draft.prefix_length == sizeof(source) - 1 && draft.heredoc_count == 1);
  shell_command_t *commands = NULL;
  size_t count = 0;
  bool ok = shell_tokenize_commands(source, sizeof(source) - 1, &commands,
                                    &count) == SHELL_TOKENIZE_OK &&
            count == 2 && commands[0].has_subshells;
  shell_commands_free(commands, count);
  CHECK(ok);
  shell_netstring_buffer_t raw = {0}, typed = {0};
  count = 0;
  ok =
      shell_build_anomaly_netseqs_buffer(source, sizeof(source) - 1, NULL, &raw,
                                         &typed, &count) == SHELL_PROCESS_OK &&
      count == 3 && raw.length == sizeof("4:echo,6:a[<<S],1::,") - 1 &&
      !memcmp(raw.data, "4:echo,6:a[<<S],1::,", raw.length);
  shell_netstring_buffer_free(&raw);
  shell_netstring_buffer_free(&typed);
  CHECK(ok);
  static const char ordinary[] = "cat <<Q a[<<R\nbody\nQ\nmore\nR\n:";
  CHECK(shell_parse_draft(ordinary, sizeof(ordinary) - 1, NULL, &draft) ==
            SHELL_SOURCE_COMPLETE &&
        draft.heredoc_count == 2);
  return true;
}

static bool later_combined_append_operand_frame(void) {
  static const char source[] = "echo $(>f &>>a[)] x)";
  size_t after;
  CHECK(shell_source_find_balanced_parentheses(source, sizeof(source) - 1, 6,
                                               &after) &&
        after == sizeof(source) - 1);
  /* Framing the enclosing substitution does not admit unsupported redirect
   * semantics. The first combined append has ordinary operand framing. */
  CHECK(shell_parse_draft(source, sizeof(source) - 1, NULL, &draft) !=
        SHELL_SOURCE_COMPLETE);
  static const char first[] = "echo $(&>>a[)] x)";
  CHECK(shell_source_find_balanced_parentheses(first, sizeof(first) - 1, 6,
                                               &after) &&
        after == (size_t)(strchr(first + 7, ')') - first + 1));
  return true;
}

static bool named_fd_subscript_punctuation(void) {
  static const char *const sources[] = {"a[x;{fd}>x] z", "a[x|{fd}>x] z",
                                        "a[x){fd}>x] z", "a[x>{fd}>x] z"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    const char *s = sources[i];
    size_t start = (size_t)(strstr(s, "{fd}") - s), after;
    CHECK(!shell_source_parse_named_fd_redirect(s, start, strlen(s), &after));
  }
  static const char control[] = "echo x;{fd}>x";
  size_t after;
  CHECK(shell_source_parse_named_fd_redirect(control, 7, sizeof(control) - 1,
                                             &after));
  return true;
}

static bool named_fd_document_punctuation(void) {
  static const char *const sources[] = {
      "cat <<Q\n;{fd}>x\nQ\n:", "cat <<Q\n|{fd}>x\nQ\n:",
      "cat <<Q\n){fd}>x\nQ\n:", "cat <<{fd}>(:)"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    const char *s = sources[i];
    size_t start = (size_t)(strstr(s, "{fd}") - s), after;
    CHECK(!shell_source_parse_named_fd_redirect(s, start, strlen(s), &after));
  }
  static const char control[] = "cat <<Q\nbody\nQ\n(cat){fd}>x";
  size_t start = (size_t)(strstr(control, "{fd}") - control), after;
  CHECK(shell_source_parse_named_fd_redirect(control, start,
                                             sizeof(control) - 1, &after));
  /* Adjacent unquoted {fd}> is a redirector, not a document word. The
   * enclosing heredoc declaration is therefore invalid. */
  static const char invalid[] = "cat <<{fd}>x";
  start = (size_t)(strstr(invalid, "{fd}") - invalid);
  CHECK(shell_source_parse_named_fd_redirect(invalid, start,
                                             sizeof(invalid) - 1, &after));
  return true;
}

/* The second dollar in $$ belongs to the PID parameter, even in an
 * arithmetic expansion. It must not introduce another lexical fragment. */
static bool arithmetic_pid_spelling(void) {
  static const char *const words[] = {"$(( $$'a\\' ))", "$(( $$((1) ) ))",
                                      "$(( $\\\n$'a\\' ))"};
  for (size_t i = 0; i < sizeof(words) / sizeof(*words); ++i) {
    char source[128];
    size_t length = strlen(words[i]), after;
    CHECK(shell_source_skip_arithmetic_expansion(words[i], length, 0, &after));
    CHECK(after == length);
    int n = snprintf(source, sizeof(source), "echo %s", words[i]);
    CHECK(n > 0 && (size_t)n < sizeof(source));
    CHECK(shell_parse_draft(source, (size_t)n, NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(draft.prefix.count == 1 &&
          (draft.prefix.cmds[0].features & SHELL_FEAT_ARITH));
  }
  return true;
}

static bool strict_arithmetic_frame(void) {
  static const char *const sources[] = {"echo $(( ${x:-)} ))",
                                        "echo $(( ${x:-(} ))"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    const char *source = sources[i];
    shell_transformed_command_t **commands = NULL;
    size_t count = 0;
    shell_transform_status_t status = shell_transform_command_line(
        source, strlen(source), NULL, &commands, &count);
    shell_transformed_command_list_free(commands, count);
    CHECK(status == SHELL_TRANSFORM_EPARSE);
    CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) !=
          SHELL_SOURCE_COMPLETE);
  }
  static const char control[] = "echo $((1 + 2))";
  shell_transformed_command_t **commands = NULL;
  size_t count = 0;
  shell_transform_status_t status = shell_transform_command_line(
      control, sizeof(control) - 1, NULL, &commands, &count);
  shell_transformed_command_list_free(commands, count);
  CHECK(status == SHELL_TRANSFORM_OK);
  return true;
}

static bool bracket_initial_extglob(void) {
  CHECK(check_fast_features("echo [@(x)]",
                            SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB, 0));
  CHECK(check_fast_features("echo [!@(x)]",
                            SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB, 0));
  CHECK(check_fast_features("echo @(x)", SHELL_FEAT_EXTGLOB, SHELL_FEAT_GLOBS));
  CHECK(check_fast_features("echo '[@(x)]'", 0,
                            SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB));
  return true;
}

static bool parameter_initial_extglob(void) {
  static const char word[] = "[@(x)]";
  CHECK(shell_source_word_glob_kinds(word, sizeof(word) - 1) ==
        (SHELL_SOURCE_GLOB_PLAIN | SHELL_SOURCE_GLOB_EXTENDED));
  CHECK(check_fast_features("echo ${x:-[@(x)]}",
                            SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB, 0));
  CHECK(check_fast_features("echo ${x/a/[@(x)]}",
                            SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB, 0));
  CHECK(check_fast_features("echo ${x:-@(x)}", SHELL_FEAT_EXTGLOB,
                            SHELL_FEAT_GLOBS));
  CHECK(check_fast_features("echo \"${x:-[@(x)]}\"", 0,
                            SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB));
  return true;
}

/* A clipped source view contains no recursive child. With exactly one
 * remaining scanner level, a longer cached frame must not spuriously report
 * a nesting refusal based on children outside the supplied bytes. Exercise
 * each independent positive-cache consumer, including its cold control. */
static bool clipped_cache_budget(const char *source, size_t clipped,
                                 bool (*frame)(const char *, size_t, size_t,
                                               size_t *)) {
  size_t length = strlen(source);
  bool ok = true;
  for (unsigned warm = 0; warm < 2; ++warm) {
    size_t after;
    shell_source_operation_begin(source, length);
    if (warm)
      ok &= frame(source, length, 0, &after) && after == length;
    for (size_t i = 1; i < SHELL_MAX_SUBCOMMANDS; ++i)
      ok &= shell_source_scan_enter();
    size_t epoch = shell_source_scan_limit_epoch;
    ok &= !frame(source, clipped, 0, &after);
    ok &= shell_source_scan_limit_epoch == epoch;
    ok &= shell_source_scan_returned_height == 1;
    for (size_t i = 1; i < SHELL_MAX_SUBCOMMANDS; ++i)
      (void)shell_source_scan_leave();
    ok &= frame(source, length, 0, &after) && after == length;
    shell_source_operation_end();
  }
  CHECK(ok);
  return true;
}

static bool clipped_arithmetic_cache_budget(void) {
  return clipped_cache_budget("$(( $( :) ))", 4,
                              shell_source_skip_arithmetic_expansion);
}
static bool clipped_parameter_cache_budget(void) {
  return clipped_cache_budget("${x:-$( :)}", 5,
                              shell_source_skip_parameter_expansion);
}
static bool clipped_quote_cache_budget(void) {
  return clipped_cache_budget("\"$( :)\"", 1,
                              shell_source_skip_complete_double_quote);
}
static bool clipped_parenthesis_cache_budget(void) {
  return clipped_cache_budget("( $( :) )", 2,
                              shell_source_find_balanced_parentheses);
}

static bool nested_case_array_features(void) {
  static const char *const sources[] = {
      "echo $(case x in x) a[i]=*;; esac)",
      "echo $(case x in x) a[1|2]=x;; esac)",
      "echo $(case x in x) a[i]=*;; y) b[i]=*;; esac)",
      "echo $(case x in x) case y in y) a[i]=*;; esac;; esac)",
      "echo $(case x in x) cat <<Q\nbody\nQ\na[i]=*;; esac)"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    CHECK(check_fast_features(sources[i], SHELL_FEAT_ARRAY | SHELL_FEAT_CASE,
                              SHELL_FEAT_GLOBS | SHELL_FEAT_PIPELINE));
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(sources[i], strlen(sources[i]), &commands,
                                  &count) == SHELL_TOKENIZE_OK);
    bool correct = count == 1 && !commands[0].has_globs;
    shell_commands_free(commands, count);
    CHECK(correct);
  }
  CHECK(check_fast_features("echo $(case x in x) echo a[i]=*;; esac)",
                            SHELL_FEAT_GLOBS | SHELL_FEAT_CASE,
                            SHELL_FEAT_ARRAY));
  return true;
}

/* The root feature frame is not an executable child. Arrays introduce two
 * feature frames per level, while a case pattern adds an operand frame. */
static bool feature_recursion_boundary(void) {
  static const struct {
    const char *open, *close, *active, *inactive;
    size_t depth;
    uint32_t required;
  } fixtures[] = {
      {"a=($(", "))", "echo *", "echo '*'", SHELL_MAX_SUBCOMMANDS / 2,
       SHELL_FEAT_ARRAY | SHELL_FEAT_SUBSHELL},
      {"echo $(", ")", "case x in *) :;; esac", "case x in x) :;; esac",
       SHELL_MAX_SUBCOMMANDS - 1, SHELL_FEAT_CASE | SHELL_FEAT_SUBSHELL}};
  char source[STRUCTURAL_TEST_SIZE];
  for (size_t i = 0; i < sizeof(fixtures) / sizeof(*fixtures); ++i) {
    for (unsigned active = 0; active < 2; ++active) {
      size_t n = 0;
      append_spelling(source, &n, fixtures[i].open, fixtures[i].depth);
      append_spelling(source, &n,
                      active ? fixtures[i].active : fixtures[i].inactive, 1);
      append_spelling(source, &n, fixtures[i].close, fixtures[i].depth);
      size_t workspace_size;
      CHECK(shell_source_workspace_size(n, &workspace_size));
      void *workspace = malloc(workspace_size);
      CHECK(workspace);
      shell_limits_t limits = SHELL_LIMITS_DEFAULT;
      limits.strict_mode = true;
      limits.workspace = workspace;
      limits.workspace_size = workspace_size;
      shell_parse_result_t fast;
      shell_error_t fs = shell_parse_fast(source, n, &limits, &fast);
      free(workspace);
      CHECK(fs == SHELL_OK && fast.count == 1);
      CHECK((fast.cmds[0].features & fixtures[i].required) ==
            fixtures[i].required);
      CHECK(!!(fast.cmds[0].features & SHELL_FEAT_GLOBS) == !!active);
      shell_command_t *commands = NULL;
      size_t count = 0;
      shell_tokenize_status_t ts =
          shell_tokenize_commands(source, n, &commands, &count);
      bool correct = ts == SHELL_TOKENIZE_OK && count == 1 &&
                     commands[0].has_globs == !!active;
      shell_commands_free(commands, count);
      CHECK(correct);
    }
  }
  return true;
}

/* A case selector adds a feature scope to its enclosing executable child.
 * Their combined depth can exceed the feature budget even when lexical
 * framing succeeds. Neither tokenizer may publish a partial feature mask. */
static bool feature_recursion_exhaustion(void) {
  char source[STRUCTURAL_TEST_SIZE];
  size_t depth = SHELL_MAX_SUBCOMMANDS / 2 - 2;
  size_t n = 0;
  append_spelling(source, &n, "echo $(case $(", depth);
  append_spelling(source, &n, "echo *", 1);
  append_spelling(source, &n, ") in x) :;; esac)", depth);
  size_t workspace_size;
  CHECK(shell_source_workspace_size(n, &workspace_size));
  void *workspace = malloc(workspace_size);
  CHECK(workspace);
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  limits.strict_mode = true;
  limits.workspace = workspace;
  limits.workspace_size = workspace_size;
  shell_parse_result_t fast;
  shell_error_t fs = shell_parse_fast(source, n, &limits, &fast);
  free(workspace);
  CHECK(fs == SHELL_ETRUNC && fast.status == SHELL_STATUS_TRUNCATED &&
        !fast.count && !fast.group_count && !fast.case_clause_count);
  shell_command_t *commands = NULL;
  size_t count = 0;
  shell_tokenize_status_t ts =
      shell_tokenize_commands(source, n, &commands, &count);
  bool cleared = !commands && !count;
  shell_commands_free(commands, count);
  CHECK(ts == SHELL_TOKENIZE_EOVERFLOW && cleared);
  CHECK(shell_parse_fast("echo *", 6, NULL, &fast) == SHELL_OK &&
        fast.count == 1 && (fast.cmds[0].features & SHELL_FEAT_GLOBS));
  commands = NULL;
  count = 0;
  ts = shell_tokenize_commands("echo *", 6, &commands, &count);
  bool correct = ts == SHELL_TOKENIZE_OK && count == 1 && commands[0].has_globs;
  shell_commands_free(commands, count);
  CHECK(correct);
  return true;
}

static bool named_fd_after_brace(void) {
  static const char *const sources[] = {"{ :; }{fd}>x",
                                        "cat <<Q\n{ }{fd}>x\nQ\n:"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    const char *source = sources[i];
    size_t start = (size_t)(strstr(source, "{fd}") - source), after;
    CHECK(!shell_source_parse_named_fd_redirect(source, start, strlen(source),
                                                &after));
  }
  static const char control[] = "{ :; } {fd}>x";
  size_t after;
  CHECK(shell_source_parse_named_fd_redirect(control, 7, sizeof(control) - 1,
                                             &after));
  return true;
}

typedef bool (*cache_frame_fn)(const char *, size_t, size_t, size_t *);

static bool arithmetic_command_frame(const char *source, size_t length,
                                     size_t start, size_t *after) {
  size_t content, end;
  return shell_source_arithmetic_command(source, length, start, &content, &end,
                                         after) ==
         SHELL_ARITHMETIC_FRAME_COMPLETE;
}

/* A cache hit for an unfinished frame must account for the complete children
 * encountered before EOF, just as a cold walk would. A longer positive
 * boundary must not prevent walking the children of a shorter view. */
static bool unfinished_cache_budget(const char *source, size_t clipped,
                                    size_t outer_depth, size_t height,
                                    cache_frame_fn frame) {
  size_t length = strlen(source);
  bool ok = true;
  for (unsigned warm = 0; warm < 3; ++warm) {
    size_t after;
    shell_source_operation_begin(source, length);
    if (warm) {
      bool complete = frame(source, length, 0, &after);
      ok &= complete == (clipped < length);
      if (complete)
        ok &= after == length;
      /* Mode 1 hits a preexisting fact directly at the nesting limit.
       * Mode 2 also exercises a shallow clipped walk or negative hit. */
      if (warm == 2) {
        shell_source_scan_child(0);
        ok &= !frame(source, clipped, 0, &after);
        ok &= shell_source_scan_returned_height == height;
      }
    }
    for (size_t i = 0; i < outer_depth; ++i)
      ok &= shell_source_scan_enter();
    size_t epoch = shell_source_scan_limit_epoch;
    ok &= !frame(source, clipped, 0, &after);
    ok &= shell_source_scan_limit_epoch != epoch;
    for (size_t i = 0; i < outer_depth; ++i)
      (void)shell_source_scan_leave();
    ok &= frame(source, length, 0, &after) == (clipped < length);
    if (clipped < length) {
      ok &= after == length;
      /* A clipped walk must not destroy the longer positive fact's height. */
      for (size_t i = 0; i < outer_depth; ++i)
        ok &= shell_source_scan_enter();
      epoch = shell_source_scan_limit_epoch;
      ok &= !frame(source, length, 0, &after);
      ok &= shell_source_scan_limit_epoch != epoch;
      for (size_t i = 0; i < outer_depth; ++i)
        (void)shell_source_scan_leave();
    }
    shell_source_operation_end();
  }
  CHECK(ok);
  return true;
}

static bool negative_parentheses_budget(void) {
  const char source[] = "( $( :) ";
  return unfinished_cache_budget(source, sizeof(source) - 1,
                                 SHELL_MAX_SUBCOMMANDS - 1, 2,
                                 shell_source_find_balanced_parentheses);
}

static bool negative_arithmetic_command_budget(void) {
  const char source[] = "(( ( $( :) ";
  return unfinished_cache_budget(source, sizeof(source) - 1,
                                 SHELL_MAX_SUBCOMMANDS, 1,
                                 arithmetic_command_frame);
}

static bool negative_array_budget(void) {
  const char source[] = "[[ $( :) ";
  return unfinished_cache_budget(source, sizeof(source) - 1,
                                 SHELL_MAX_SUBCOMMANDS, 1,
                                 shell_source_skip_array_subscript);
}

static bool clipped_arithmetic_command_budget(void) {
  const char source[] = "(( $( :) ))";
  return unfinished_cache_budget(source, sizeof(source) - 3,
                                 SHELL_MAX_SUBCOMMANDS, 1,
                                 arithmetic_command_frame);
}

static bool clipped_array_budget(void) {
  const char source[] = "[[ $( :) ]]";
  return unfinished_cache_budget(source, sizeof(source) - 3,
                                 SHELL_MAX_SUBCOMMANDS, 1,
                                 shell_source_skip_array_subscript);
}

/* Executable children contain the same compound syntax as top-level lists. */
static bool nested_if_group_features(void) {
  static const char *const sources[] = {
      "echo $(if :; then :; fi)",          "echo \"$(if :; then :; fi)\"",
      "echo `if :; then :; fi`",           "cat <(if :; then :; fi)",
      "cat <<Q\n$(if :; then :; fi)\nQ\n", "echo ${x:-$(if :; then :; fi)}"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    CHECK(check_fast_features(sources[i], SHELL_FEAT_IF | SHELL_FEAT_GROUP, 0));
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(sources[i], strlen(sources[i]), &commands,
                                  &count) == SHELL_TOKENIZE_OK);
    bool correct = count == 1 && commands[0].has_if && commands[0].has_groups;
    shell_commands_free(commands, count);
    CHECK(correct);
  }
  CHECK(check_fast_features("echo $(echo if then fi)", 0,
                            SHELL_FEAT_IF | SHELL_FEAT_GROUP));
  return true;
}

/* An outer diagnostic parse may retain an unfinished source span, but a
 * complete substitution's closing delimiter commits the enclosed grammar. */
static bool closed_child_requires_complete_grammar(void) {
  static const char *const invalid[] = {
      "echo \"$(if :; then :)\"",   "echo $(if :;)",
      "echo `if :; then :`",        "echo <(if :; then :)",
      "echo ${v:-$(if :; then :)}", "cat <<E\n$(if :; then :)\nE\n",
      "echo \"$( [[ x == x )\"",
  };
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  shell_parse_result_t fast;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    size_t length = strlen(invalid[i]);
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(invalid[i], length, &commands, &count) ==
          SHELL_TOKENIZE_EPARSE);
    CHECK(commands == NULL && count == 0);
    CHECK(shell_parse_fast(invalid[i], length, &strict, &fast) == SHELL_EPARSE);
    shell_command_info_t *flat = NULL;
    CHECK(shell_process_command(invalid[i], length, NULL, &flat, &count) ==
          SHELL_PROCESS_EPARSE);
    CHECK(flat == NULL && count == 0);
  }
  static const char *const valid[] = {
      "echo \"$(if :; then :; fi)\"",
      "echo `if :; then :; fi`",
      "echo <(if :; then :; fi)",
      "echo ${v:-$(if :; then :; fi)}",
      "cat <<E\n$(if :; then :; fi)\nE\n",
      "echo $(printf x; echo y",
      "echo `printf x; echo y",
  };
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); ++i) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(valid[i], strlen(valid[i]), &commands,
                                  &count) == SHELL_TOKENIZE_OK);
    CHECK(count == 1);
    shell_commands_free(commands, count);
  }
  return true;
}

/* An open substitution can accept more source, but it cannot repair a
 * separator or a redirection that has already proved its body invalid. */
static bool open_child_rejects_received_errors(void) {
  static const char *const invalid[] = {
      "echo $(;",     "echo $(a | |",        "echo $(a; ;",     "echo $(if ;",
      "echo $(a > ;", "echo $(if :; then ;", "echo $(echo $(;", "echo `;",
  };
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    size_t length = strlen(invalid[i]);
    CHECK(shell_parse_draft(invalid[i], length, NULL, &draft) ==
          SHELL_SOURCE_INVALID);
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(invalid[i], length, &commands, &count) ==
          SHELL_TOKENIZE_EPARSE);
    CHECK(commands == NULL && count == 0);
    shell_command_info_t *flat = NULL;
    CHECK(shell_process_command(invalid[i], length, NULL, &flat, &count) ==
          SHELL_PROCESS_EPARSE);
    CHECK(flat == NULL && count == 0);
  }
  static const char *const recoverable[] = {
      "echo $(a |",          "echo $(if :",
      "echo $(if :; then :", "echo $(case x in x) :;",
      "echo $(echo $(a |",   "echo `echo a",
  };
  for (size_t i = 0; i < sizeof(recoverable) / sizeof(*recoverable); ++i) {
    size_t length = strlen(recoverable[i]);
    CHECK(shell_parse_draft(recoverable[i], length, NULL, &draft) ==
          SHELL_SOURCE_INCOMPLETE);
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(recoverable[i], length, &commands, &count) ==
          SHELL_TOKENIZE_OK);
    shell_commands_free(commands, count);
  }
  return true;
}

/* A document queued before a compound guard starts at the newline after
 * that guard's enclosing list, not at a subscript operator in its body. */
static bool heredoc_compound_guard(const char *guard) {
  char source[256];
  int n = snprintf(source, sizeof(source),
                   "cat <<Q; if %s then a[<<R] x; fi\nbody\nQ\n:", guard);
  CHECK(n > 0 && (size_t)n < sizeof(source));
  CHECK(shell_parse_draft(source, (size_t)n, NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  CHECK(draft.prefix_length == (size_t)n && draft.heredoc_count == 1 &&
        draft.redirect_count == 1 && draft.heredocs[0].complete &&
        draft.heredocs[0].content.value_len == 5 &&
        !memcmp(source + draft.heredocs[0].body_start, "body\n", 5));
  return true;
}

static bool heredoc_brace_guard(void) {
  CHECK(heredoc_compound_guard("{ :; }"));
  static const char control[] =
      "cat <<Q; if { :; } then echo a[<<R; fi\nbody\nQ\nmore\nR\n:";
  CHECK(shell_parse_draft(control, sizeof(control) - 1, NULL, &draft) ==
            SHELL_SOURCE_COMPLETE &&
        draft.heredoc_count == 2);
  return true;
}

static bool heredoc_if_guard(void) {
  CHECK(heredoc_compound_guard("if :; then :; fi"));
  static const char control[] =
      "cat <<Q; echo fi then a[<<R\nbody\nQ\nmore\nR\n:";
  CHECK(shell_parse_draft(control, sizeof(control) - 1, NULL, &draft) ==
            SHELL_SOURCE_COMPLETE &&
        draft.heredoc_count == 2);
  return true;
}

static bool heredoc_case_guard(void) {
  return heredoc_compound_guard("case x in x) :;; esac");
}

static bool heredoc_arithmetic_guard(void) {
  return heredoc_compound_guard("((1))");
}

static bool heredoc_conditional_guard(void) {
  CHECK(heredoc_compound_guard("[[ x == x ]]"));
  /* A physical newline can introduce pending document bodies. The same-line
   * conditional shortcut must not qualify this unsupported interaction. */
  static const char multiline[] =
      "cat <<Q; if [[ x == x &&\ny == y ]] then :; fi\nbody\nQ\n:";
  CHECK(shell_parse_draft(multiline, sizeof(multiline) - 1, NULL, &draft) !=
        SHELL_SOURCE_COMPLETE);
  return true;
}

/* The lexical fast API reports array syntax even though the draft API does
 * not admit compound-array semantics. Ordinary array elements are not
 * assignment prefixes for a new shell command. */
static bool compound_array_word_globs(void) {
  static const char *const sources[] = {"a=(b[i]=*)", "a=(b[i]=x)",
                                        "a=(b[i]=${v:-*})", "a=(b[i]=* foo)",
                                        "echo $(a=(b[i]=*))"};
  shell_parse_result_t result;
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  limits.strict_mode = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    CHECK(shell_parse_fast(sources[i], strlen(sources[i]), &limits, &result) ==
              SHELL_OK &&
          result.count == 1);
    CHECK((result.cmds[0].features & (SHELL_FEAT_ARRAY | SHELL_FEAT_GLOBS)) ==
          (SHELL_FEAT_ARRAY | SHELL_FEAT_GLOBS));
  }
  static const char quoted[] = "a=('b[i]=*')";
  CHECK(shell_parse_fast(quoted, sizeof(quoted) - 1, &limits, &result) ==
            SHELL_OK &&
        result.count == 1 && !(result.cmds[0].features & SHELL_FEAT_GLOBS));
  return true;
}

/* These tests exercise the lexical APIs deliberately. Compound-array
 * semantics remain outside the draft/evaluation admission contract. */
static bool lexical_fast_features(const char *source, uint32_t required,
                                  uint32_t forbidden) {
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  limits.strict_mode = true;
  shell_parse_result_t result;
  CHECK(shell_parse_fast(source, strlen(source), &limits, &result) == SHELL_OK);
  uint32_t features = 0;
  for (uint32_t i = 0; i < result.count; ++i)
    features |= result.cmds[i].features;
  CHECK((features & required) == required && !(features & forbidden));
  return true;
}

static bool lexical_byte_admission(const char *source, bool admit) {
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  limits.strict_mode = true;
  shell_parse_result_t result;
  CHECK(shell_parse_fast(source, strlen(source), &limits, &result) ==
        (admit ? SHELL_OK : SHELL_EPARSE));
  shell_command_t *commands = NULL;
  size_t count = 0;
  shell_tokenize_status_t status =
      shell_tokenize_commands(source, strlen(source), &commands, &count);
  shell_commands_free(commands, count);
  CHECK(status == (admit ? SHELL_TOKENIZE_OK : SHELL_TOKENIZE_EINPUT));
  return true;
}

static bool case_pattern_byte_domains(void) {
  CHECK(lexical_byte_admission("case x in a[\xc3\xa9]=x) :;; esac", true));
  CHECK(lexical_byte_admission("case x in (a[\xc3\xa9]=x) :;; esac", true));
  CHECK(lexical_byte_admission("case x in ([[) ((\xc3\xa9));; esac", false));
  CHECK(lexical_byte_admission("case x in ([[) : $((\xc3\xa9));; esac", false));
  CHECK(lexical_byte_admission("case x in ([[) a[\xc3\xa9]=x;; esac", false));
  CHECK(lexical_byte_admission("case x in ([[) echo \xc3\xa9;; esac", true));
  return true;
}

static bool compound_array_byte_domains(void) {
  static const char *const accepted[] = {
      "a=(\xc3\xa9)",         "a=(\"\xc3\xa9\")",     "a=($'\xc3\xa9')",
      "a=([0]=\xc3\xa9)",     "a=([0]+=\xc3\xa9)",    "a=(x # \xc3\xa9\n y)",
      "declare a=(\xc3\xa9)", "a=([0]\\\n=\xc3\xa9)", "a=(x$(echo \xc3\xa9))"};
  static const char *const rejected[] = {"a[\xc3\xa9]=x",
                                         "a[\xc3\xa9]=(x)",
                                         "a=([\xc3\xa9]=x)",
                                         "a=([\xc3\xa9]+=x)",
                                         "a=($((\xc3\xa9)))",
                                         "a=([0]=$((\xc3\xa9)))",
                                         "a=(x # \xc3\xa9\n $((\xc3\xa9)))",
                                         "a=($(a[\xc3\xa9]=x))"};
  for (size_t i = 0; i < sizeof(accepted) / sizeof(*accepted); ++i)
    CHECK(lexical_byte_admission(accepted[i], true));
  for (size_t i = 0; i < sizeof(rejected) / sizeof(*rejected); ++i)
    CHECK(lexical_byte_admission(rejected[i], false));
  CHECK(shell_parse_draft("a=(x)", 5, NULL, &draft) ==
        SHELL_SOURCE_UNSUPPORTED);
  return true;
}

static bool lexical_full_expansions(const char *source, bool variables,
                                    bool globs, bool subshells,
                                    bool arithmetic) {
  shell_command_t *commands = NULL;
  size_t count = 0;
  CHECK(shell_tokenize_commands(source, strlen(source), &commands, &count) ==
        SHELL_TOKENIZE_OK);
  bool correct = count == 1 && commands[0].has_variables == variables &&
                 commands[0].has_globs == globs &&
                 commands[0].has_subshells == subshells &&
                 commands[0].has_arithmetic == arithmetic;
  shell_commands_free(commands, count);
  if (!correct)
    fprintf(stderr, "compound-array feature mismatch: %s\n", source);
  CHECK(correct);
  return true;
}

static bool compound_array_comment_features(void) {
  CHECK(
      lexical_full_expansions("a=(x # $var\n y)", false, false, false, false));
  CHECK(lexical_full_expansions("a=(x # $(echo *)\n y)", false, false, false,
                                false));
  CHECK(lexical_full_expansions("a=(x # $((x))\n y)", false, false, false,
                                false));
  CHECK(lexical_full_expansions("a=(x # '\n $v)", true, false, false, false));
  CHECK(
      lexical_full_expansions("a=(x # \"\n $((x)))", true, false, false, true));
  CHECK(lexical_full_expansions("a=(x#$v)", true, false, false, false));
  CHECK(lexical_full_expansions("a=('#' $v $(echo *) $((x)))", true, true, true,
                                true));
  return true;
}

static bool compound_array_full_globs(void) {
  CHECK(lexical_full_expansions("a=(*)", false, true, false, false));
  CHECK(lexical_full_expansions("a=(x [a])", false, true, false, false));
  CHECK(lexical_full_expansions("a=(x @(a))", false, true, false, false));
  CHECK(lexical_full_expansions("a=(x ${v:-*})", true, true, false, false));
  CHECK(lexical_full_expansions("a=(b[i]=*)", false, true, false, false));
  CHECK(lexical_full_expansions("declare a=(*)", false, true, false, false));
  CHECK(lexical_full_expansions("a=(' * ' \\* \"${v:-*}\")", true, false, false,
                                false));
  return true;
}

static bool compound_array_index_scope(void) {
  const uint32_t forbidden = SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND |
                             SHELL_FEAT_HEREDOC | SHELL_FEAT_GROUP |
                             SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB;
  static const char *const sources[] = {
      "a=([1|2]=x)",   "a=([1&2]=x)", "a=([1<<2]=x)",     "a=([1?2:3]=x)",
      "a=([1+(2)]=x)", "a=([0]=x)",   "a=([1|2]\\\n+=x)", "a=([0]= [1]=x)"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i)
    CHECK(lexical_fast_features(sources[i], SHELL_FEAT_ARRAY, forbidden));
  CHECK(lexical_fast_features("a=([$v]=x)", SHELL_FEAT_ARRAY | SHELL_FEAT_VARS,
                              forbidden));
  CHECK(lexical_fast_features(
      "a=([$(echo *)]=x)",
      SHELL_FEAT_ARRAY | SHELL_FEAT_SUBSHELL | SHELL_FEAT_GLOBS, 0));
  CHECK(lexical_fast_features("a=([ab])", SHELL_FEAT_ARRAY | SHELL_FEAT_GLOBS,
                              0));
  return true;
}

static bool compound_array_assignment_value_scope(void) {
  const uint32_t patterns = SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB;
  CHECK(lexical_fast_features("a=([0]=@(a))", SHELL_FEAT_ARRAY, patterns));
  CHECK(lexical_fast_features("a=([0]=*)", SHELL_FEAT_ARRAY, patterns));
  CHECK(lexical_fast_features("a=([0]=${v:-*})",
                              SHELL_FEAT_ARRAY | SHELL_FEAT_VARS, patterns));
  CHECK(lexical_fast_features("a=([0]+=*)", SHELL_FEAT_ARRAY, patterns));
  CHECK(lexical_fast_features(
      "a=([0]=$(echo *))",
      SHELL_FEAT_ARRAY | SHELL_FEAT_SUBSHELL | SHELL_FEAT_GLOBS, 0));
  CHECK(lexical_fast_features("a=([0]=* *)",
                              SHELL_FEAT_ARRAY | SHELL_FEAT_GLOBS, 0));
  CHECK(lexical_fast_features("a=(b[i]=@(a))",
                              SHELL_FEAT_ARRAY | SHELL_FEAT_EXTGLOB, 0));
  return true;
}

static bool compound_array_conditional_words(void) {
  CHECK(lexical_fast_features("a=([[ x ]])", SHELL_FEAT_ARRAY,
                              SHELL_FEAT_CONDITIONALS));
  CHECK(lexical_fast_features("a=([[ x ]]* )",
                              SHELL_FEAT_ARRAY | SHELL_FEAT_GLOBS,
                              SHELL_FEAT_CONDITIONALS));
  CHECK(lexical_fast_features(
      "a=($( [[ x ]] ))",
      SHELL_FEAT_ARRAY | SHELL_FEAT_SUBSHELL | SHELL_FEAT_CONDITIONALS, 0));
  return true;
}

static bool indirect_parameter_transforms(void) {
  static const char transforms[] = "akuAEKLPQU";
  for (size_t i = 0; i < sizeof(transforms) - 1; ++i) {
    char source[] = "${!name@Q}";
    source[8] = transforms[i];
    size_t after, operand;
    CHECK(shell_source_skip_parameter_selector(source, sizeof(source) - 1, 2,
                                               &after));
    CHECK(after == 7 && source[after] == '@');
    CHECK(shell_source_parameter_word_operator(source, sizeof(source) - 1,
                                               after, &operand));
    CHECK(operand == 8);
    CHECK(shell_source_skip_parameter_expansion(source, sizeof(source) - 1, 0,
                                                &after));
    CHECK(after == sizeof(source) - 1);
    char command[sizeof(source) + sizeof("echo ") - 1];
    int length = snprintf(command, sizeof(command), "echo %s", source);
    CHECK(length > 0 && (size_t)length < sizeof(command));
    CHECK(shell_parse_draft(command, (size_t)length, NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
    shell_processed_commands_t processed = {0};
    shell_process_status_t status =
        shell_process_commands(command, (size_t)length, NULL, &processed);
    shell_processed_commands_free(&processed);
    CHECK(status == SHELL_PROCESS_EPARSE);
  }
  static const char *const enumerations[] = {"${!name@}", "${!name*}",
                                             "${!name@\\\n}"};
  for (size_t i = 0; i < sizeof(enumerations) / sizeof(*enumerations); ++i) {
    const char *source = enumerations[i];
    size_t length = strlen(source), after;
    CHECK(shell_source_skip_parameter_selector(source, length, 2, &after));
    CHECK(after == length - 1);
    CHECK(shell_parse_draft(source, length, NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
  }
  return true;
}

static bool ascii_island_diagnostic(void) {
  static const char *const cases[] = {"echo $(|); echo ${a@}",
                                      "echo $(echo ok)${a@}"};
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    shell_source_status_t expected =
        shell_parse_draft(cases[i], strlen(cases[i]), NULL, &draft);
    uint32_t headers = draft.header_count;
    CHECK(expected != SHELL_SOURCE_COMPLETE && headers != 0);
    char with_comment[128];
    int n = snprintf(with_comment, sizeof(with_comment), "# \xc3\xa9\n%s",
                     cases[i]);
    CHECK(n > 0 && (size_t)n < sizeof(with_comment));
    CHECK(shell_parse_draft(with_comment, (size_t)n, NULL, &draft) == expected);
    CHECK(draft.header_count == headers);
  }
  return true;
}

static bool group_here_string_chain(void) {
  static const char *const sources[] = {
      "{ :; } <<<x <<<y", "{ :; } 3<<<x {fd}<<<y", "{ :; } >out <<<x",
      "{ :; } <<E <<<x\nbody\nE\n", "{ :; } <<<x <<<y | :"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    CHECK(shell_parse_draft(sources[i], strlen(sources[i]), NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(draft.prefix.group_count == 1 && draft.redirect_count == 2);
    for (uint32_t j = 0; j < draft.prefix.count; j++)
      CHECK(!(draft.prefix.cmds[j].type & SHELL_TYPE_HERESTRING));
    CHECK(draft.prefix.groups[0].features & SHELL_FEAT_HERESTRING);
    if (i == 0 || i == 1)
      CHECK(draft.prefix.count == 1);
    if (i == 4)
      CHECK(draft.prefix.count == 2 &&
            (draft.prefix.cmds[0].features & SHELL_FEAT_PIPELINE));
  }
  static const char mixed[] = "{ :; } >out <<E <<<x\nbody\nE\n";
  CHECK(shell_parse_draft(mixed, sizeof(mixed) - 1, NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  CHECK(draft.redirect_count == 3);
  for (uint32_t j = 0; j < draft.prefix.count; j++)
    CHECK(!(draft.prefix.cmds[j].type & SHELL_TYPE_HERESTRING));
  return true;
}

static bool rejected_conditional_children(void) {
  static const char *const sources[] = {"[[ $(echo ok) == ]] ",
                                        "[[ $(echo ok) && $(echo x) == ]] "};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    size_t length = strlen(sources[i]);
    CHECK(shell_parse_draft(sources[i], length, NULL, &draft) ==
          SHELL_SOURCE_INVALID);
    CHECK(draft.header_count == i + 2 && !draft.prefix_length);
    CHECK(draft.headers[0].kind == SHELL_COMMAND_CONDITIONAL &&
          draft.headers[0].conditional_expression.length != 0 &&
          !draft.headers[0].complete);
    CHECK(draft.headers[1].source.start == 5 &&
          draft.headers[1].source.length == 7 &&
          draft.headers[1].word_count == 2);
    if (!i)
      CHECK(draft.headers[0].conditional_operand_count == 1 &&
            draft.headers[0].conditional_operands[0].start == 3 &&
            draft.headers[0].conditional_operands[0].length == 10);
  }
  static const char missing[] = "[[ -n ) $(echo wrong)";
  CHECK(shell_parse_draft(missing, sizeof(missing) - 1, NULL, &draft) ==
        SHELL_SOURCE_INVALID);
  CHECK(draft.header_count == 1 &&
        draft.headers[0].conditional_operand_count == 0);
  static const char bad_child[] = "[[ x == $(|) ]]";
  CHECK(shell_parse_draft(bad_child, sizeof(bad_child) - 1, NULL, &draft) ==
        SHELL_SOURCE_INVALID);
  return true;
}

/* A case pattern's closing ')' is a grammar boundary. An immediately adjacent
 * pipeline negator must therefore retain reserved `!` meaning in every parser
 * view rather than becoming an ordinary word. */
static bool case_body_adjacent_negation_boundary(void) {
  static const char *const compounds[] = {
      "case x in a)! { :; };; esac",
      "case x in a)! (:);; esac",
      "case x in a)! if :; then :; fi;; esac",
      "case x in a)! [[ x ]];; esac",
      "case x in a)! ((1));; esac",
      "case x in a)! case y in y) :;; esac;; esac",
  };
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  shell_parse_result_t fast;
  for (size_t i = 0; i < sizeof(compounds) / sizeof(compounds[0]); ++i) {
    const char *source = compounds[i];
    size_t length = strlen(source);
    CHECK(shell_parse_draft(source, length, NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(shell_parse_fast(source, length, &strict, &fast) == SHELL_OK);
  }

  static const char simple[] = "case x in a)! :;; esac";
  shell_command_t *commands = NULL;
  size_t command_count = 0;
  CHECK(shell_tokenize_commands(simple, sizeof(simple) - 1, &commands,
                                &command_count) == SHELL_TOKENIZE_OK);
  CHECK(command_count == 1 && commands[0].pipeline_negation_count == 1 &&
        commands[0].pipeline_negated && commands[0].token_count >= 2 &&
        commands[0].tokens[0].type == SHELL_TOKEN_PIPE_NEGATE &&
        commands[0].tokens[0].position == 12 &&
        commands[0].tokens[1].position == 14 &&
        commands[0].tokens[1].length == 1 &&
        commands[0].tokens[1].start[0] == ':');
  shell_commands_free(commands, command_count);
  return true;
}

/* Bash emits REDIR_WORD for an adjacent {name[index]} redirector, even
 * after argv[0]. Do not publish scalar descriptor or argv analysis for it. */
static bool array_element_named_fd_unsupported(void) {
  static const char *const rejected[] = {
      "echo {a[0]}>x",         "{a[0]}<x echo",
      "echo {_fd[1]}>>x",      "echo {a['x']}>x",
      "echo {a[\\]]}>x",       "echo {a[$(echo x)]}>x",
      "echo {a\\\n[0]}\\\n>x", "echo {a[0]}> >(cat)",
      "echo $(echo {a[0]}>x)", "echo {a[0]}<<Q\nbody\nQ\n",
      "echo {a[*]}<>x",        "echo {a[@]}>&-",
  };
  static const char *const controls[] = {
      "echo {a[0]} >x",    "echo \"{a[0]}\">x", "echo {a[]}>x",
      "echo {a[ ]}>x",     "echo {a[0][1]}>x",  "echo {a[0]x}>x",
      "echo {a[0]}&>x",    "echo {a[0]}>(cat)", "echo x{a[0]}>x",
      "echo {a[0]}\"\">x", "echo {a[\\\n]}>x",  "echo {fd}>x",
      "echo '{a[0]}>x'",   "echo {a[0]}",       "echo x # {a[0]}>x",
  };
  for (size_t i = 0; i < sizeof(rejected) / sizeof(*rejected); ++i) {
    const char *source = rejected[i];
    size_t length = strlen(source);
    shell_processed_commands_t processed = {0};
    shell_process_status_t status =
        shell_process_commands(source, length, NULL, &processed);
    bool ok = status == SHELL_PROCESS_EPARSE && !processed.commands &&
              !processed.command_count;
    shell_processed_commands_free(&processed);
    if (!ok)
      fprintf(stderr, "unexpected array redirect admission: %s (%d)\n", source,
              status);
    CHECK(ok);
  }
  for (size_t i = 0; i < sizeof(controls) / sizeof(*controls); ++i) {
    const char *source = controls[i];
    shell_processed_commands_t processed = {0};
    shell_process_status_t status =
        shell_process_commands(source, strlen(source), NULL, &processed);
    shell_processed_commands_free(&processed);
    if (status != SHELL_PROCESS_OK)
      fprintf(stderr, "unexpected ordinary word rejection: %s (%d)\n", source,
              status);
    CHECK(status == SHELL_PROCESS_OK);
  }
  static shell_dep_graph_t graph;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  size_t base, extra, alignment = shell_dep_workspace_alignment();
  CHECK(shell_dep_workspace_size(&limits, &base) &&
        shell_source_workspace_size(128, &extra));
  size_t bytes = (base + extra + alignment - 1) / alignment * alignment;
  limits.workspace = aligned_alloc(alignment, bytes);
  CHECK(limits.workspace);
  limits.workspace_size = bytes;
  bool ok = true;
  for (size_t i = 0; ok && i < sizeof(rejected) / sizeof(*rejected); ++i)
    ok = shell_dep_graph_parse(rejected[i], strlen(rejected[i]), "/tmp",
                               &limits, &graph) == SHELL_DEP_EPARSE;
  ok = ok &&
       shell_dep_graph_parse(controls[0], strlen(controls[0]), "/tmp", &limits,
                             &graph) == SHELL_DEP_OK &&
       shell_dep_graph_validate(&graph).valid;
  free(limits.workspace);
  CHECK(ok);
  return true;
}

/* Unsupported semantics must retain EPARSE precedence over bounded-parser
 * exhaustion. Otherwise callers can misclassify unsupported Bash syntax as a
 * tunable capacity problem. */
static bool unsupported_semantics_precede_capacity(void) {
  static const char source[] =
      "a | b | c | d | e | f | g | h | i | j | k | l | m | n | o | p | "
      "q | r | s | t | u | v | w | x | y | z | aa | ab | ac | ad | ae | "
      "af | ag | ah | ai | aj | ak | al | am | an | ao | ap | aq | ar | "
      "as |x=$((1+2)) && y=$(echo \"$z\") && ls *.log && echo "
      "\"${arr[@]}\"\n"
      "bf | bg | bh | bi | bj | bk | bl | bm | bn | bo | bp | bq | br | "
      "bs | bt | bu | bv | bw | bx | by | bz\n";
  shell_command_info_t *flat = NULL;
  size_t flat_count = 0;
  CHECK(shell_process_command(source, sizeof(source) - 1, NULL, &flat,
                              &flat_count) == SHELL_PROCESS_EPARSE);
  shell_command_infos_free(flat, flat_count);

  shell_transformed_command_t **transformed = NULL;
  size_t transformed_count = 0;
  CHECK(shell_transform_command_line(source, sizeof(source) - 1, NULL,
                                     &transformed, &transformed_count) ==
        SHELL_TRANSFORM_EPARSE);
  shell_transformed_command_list_free(transformed, transformed_count);

  char bounded_case[sizeof("case x in x) : ;; esac") +
                    3 * SHELL_MAX_SUBCOMMANDS] = "case x in x) ";
  for (size_t i = 0; i < SHELL_MAX_SUBCOMMANDS; ++i)
    strcat(bounded_case, ":; ");
  strcat(bounded_case, ": ;; esac");
  flat = NULL;
  flat_count = 0;
  CHECK(shell_process_command(bounded_case, strlen(bounded_case), NULL, &flat,
                              &flat_count) == SHELL_PROCESS_EOVERFLOW);
  shell_command_infos_free(flat, flat_count);
  return true;
}

/* At an assignment-eligible command position Bash commits NAME[ to indexed
 * syntax. An unfinished subscript must not fall back to an ordinary command
 * word, while the same bytes remain ordinary in argument position and a
 * complete subscript-shaped command word remains accepted. */
static bool unfinished_command_subscript_rejected(void) {
  static const char *const invalid[] = {
      "foo[", "foo[bar", "a[=x", "a[0=x", "a[${v:-[}",
  };
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    shell_parse_result_t fast = {0};
    CHECK(shell_parse_fast(invalid[i], strlen(invalid[i]), &strict, &fast) !=
          SHELL_OK);
    shell_processed_commands_t processed = {0};
    CHECK(shell_process_commands(invalid[i], strlen(invalid[i]), NULL,
                                 &processed) == SHELL_PROCESS_EPARSE);
    shell_processed_commands_free(&processed);
  }

  static const char argument[] = "echo foo[";
  shell_parse_result_t fast = {0};
  CHECK(shell_parse_fast(argument, sizeof(argument) - 1, &strict, &fast) ==
        SHELL_OK);
  static const char complete[] = "a[1 + (2)]";
  CHECK(shell_parse_fast(complete, sizeof(complete) - 1, &strict, &fast) ==
        SHELL_OK);
  return true;
}

/* Policy omission follows the simple stage's local list connector, not
 * adjacency in the flattened command array. */
static bool assignment_pipeline_policy(void) {
  static const char *const rejected[] = {
      "a | x=1",      "a |& x=1",     "case x in esac | x=1",
      "{ a | x=1; }", "a | x=1 y=2",  "x=1 | a",
      "a | x=1; b",   "a | x=1 && b", "a | x=1 || b",
      "a |\\\n x=1",  "x=1 >f"};
  static const struct {
    const char *source;
    const char *sequence;
    size_t count;
  } accepted[] = {{"x=1", "", 0},
                  {"a; x=1", "4:1:a,,", 1},
                  {"a | case x in esac; x=1", "4:1:a,,", 1},
                  {"a | { x=1; b; }", "4:1:a,,4:1:b,,", 2}};
  for (size_t i = 0; i < sizeof(rejected) / sizeof(rejected[0]); i++) {
    shell_netstring_buffer_t sequence = {0};
    size_t count = SIZE_MAX;
    bool features = true;
    shell_process_status_t status = shell_build_netargv_sequence_buffer(
        rejected[i], strlen(rejected[i]), NULL, &sequence, &count, &features);
    bool ok = status == SHELL_PROCESS_EPARSE && !sequence.data &&
              sequence.length == 0 && count == 0 && !features;
    shell_netstring_buffer_free(&sequence);
    if (!ok)
      fprintf(stderr, "assignment pipeline: %s status=%d\n", rejected[i],
              status);
    CHECK(ok);
  }
  for (size_t i = 0; i < sizeof(accepted) / sizeof(accepted[0]); i++) {
    shell_netstring_buffer_t sequence = {0};
    size_t count = SIZE_MAX;
    bool features = false;
    shell_process_status_t status = shell_build_netargv_sequence_buffer(
        accepted[i].source, strlen(accepted[i].source), NULL, &sequence, &count,
        &features);
    bool ok = status == SHELL_PROCESS_OK && sequence.data && features &&
              count == accepted[i].count &&
              sequence.length == strlen(accepted[i].sequence) &&
              memcmp(sequence.data, accepted[i].sequence, sequence.length) == 0;
    shell_netstring_buffer_free(&sequence);
    CHECK(ok);
  }
  return true;
}

static bool assignment_logical_list_policy(void) {
  static const char *const sources[] = {"x=1 && a",        "x=1 || a",
                                        "a && x=1",        "a || x=1",
                                        "x=1 && y=2 || a", "{ x=1 || a; }"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); i++) {
    shell_netstring_buffer_t sequence = {0};
    size_t count = SIZE_MAX;
    bool features = false;
    shell_process_status_t status = shell_build_netargv_sequence_buffer(
        sources[i], strlen(sources[i]), NULL, &sequence, &count, &features);
    bool ok = status == SHELL_PROCESS_OK && sequence.data && features &&
              count == 1 && sequence.length == sizeof("4:1:a,,") - 1 &&
              memcmp(sequence.data, "4:1:a,,", sequence.length) == 0;
    shell_netstring_buffer_free(&sequence);
    if (!ok)
      fprintf(stderr, "assignment logical list: %s status=%d\n", sources[i],
              status);
    CHECK(ok);
  }
  return true;
}

/* These checks intentionally use the strict lexical parser: a feature bit
 * does not imply semantic support for dynamic case patterns. */
static bool check_case_lexical_features(const char *source, uint32_t required,
                                        uint32_t forbidden, int full_globs,
                                        int full_background) {
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  shell_parse_result_t fast;
  CHECK(shell_parse_fast(source, strlen(source), &strict, &fast) == SHELL_OK);
  uint32_t features = 0;
  for (uint32_t i = 0; i < fast.count; ++i)
    features |= fast.cmds[i].features;
  for (uint32_t i = 0; i < fast.group_count; ++i)
    features |= fast.groups[i].features;
  bool ok = (features & required) == required && !(features & forbidden);
  if (full_globs >= 0 || full_background >= 0) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(source, strlen(source), &commands, &count) ==
          SHELL_TOKENIZE_OK);
    bool globs = false, background = false;
    for (size_t i = 0; i < count; ++i) {
      globs |= commands[i].has_globs;
      background |= commands[i].has_background;
    }
    shell_commands_free(commands, count);
    ok &= full_globs < 0 || globs == (bool)full_globs;
    ok &= full_background < 0 || background == (bool)full_background;
  }
  if (!ok)
    fprintf(stderr, "wrong case features (%#x): %s\n", features, source);
  CHECK(ok);
  return true;
}

static bool nested_case_terminator_features(void) {
  static const char *const sources[] = {
      "echo $(case x in x) :;& y) :;; esac)",
      "echo $(case x in x) :;;& y) :;; esac)",
      "echo $(case x in x) :;\\\n& y) :;; esac)",
      "echo $(case x in x) :;\\\n;\\\n& y) :;; esac)",
      "echo \"$(case x in x) :;& y) :;; esac)\"",
      "echo <(case x in x) :;;& y) :;; esac)",
      "case x in x) :;& y) :;; esac",
  };
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i)
    ok &= check_case_lexical_features(sources[i], SHELL_FEAT_CASE,
                                      SHELL_FEAT_BACKGROUND, 0, 0);
  ok &= check_case_lexical_features("echo $(case x in x) : & ;; esac)",
                                    SHELL_FEAT_CASE | SHELL_FEAT_BACKGROUND, 0,
                                    0, 1);
  return ok;
}

static bool case_selector_pattern_features(void) {
  const uint32_t patterns = SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB;
  bool ok = true;
  ok &= check_case_lexical_features("case @(a|b) in x) :;; esac",
                                    SHELL_FEAT_CASE, patterns, -1, -1);
  ok &= check_case_lexical_features("echo $(case @(a|b) in x) :;; esac)",
                                    SHELL_FEAT_CASE, patterns, 0, -1);
  ok &= check_case_lexical_features("case +(a*) in x) :;; esac",
                                    SHELL_FEAT_CASE, patterns, -1, -1);
  ok &= check_case_lexical_features(
      "echo $(case @($(echo *)|b) in x) :;; esac)",
      SHELL_FEAT_CASE | SHELL_FEAT_SUBSHELL | SHELL_FEAT_GLOBS,
      SHELL_FEAT_EXTGLOB, 1, -1);
  ok &= check_case_lexical_features("echo $(case x in @(a|b)) :;; esac)",
                                    SHELL_FEAT_CASE | SHELL_FEAT_EXTGLOB,
                                    SHELL_FEAT_GLOBS, 1, -1);
  return ok;
}

static bool case_parameter_pattern_features(void) {
  static const struct {
    const char *source;
    uint32_t patterns;
    int full_globs;
  } cases[] = {
      {"case x in ${v:-*}) :;; esac", SHELL_FEAT_GLOBS, -1},
      {"case x in ${v:-[ab]}) :;; esac", SHELL_FEAT_GLOBS, -1},
      {"case x in ${v:-@(a)}) :;; esac", SHELL_FEAT_EXTGLOB, -1},
      {"case x in ${v/a/*}) :;; esac", SHELL_FEAT_GLOBS, -1},
      {"echo $(case x in ${v:-*}) :;; esac)", SHELL_FEAT_GLOBS, 1},
      {"echo $(case x in ${v:-@(a)}) :;; esac)", SHELL_FEAT_EXTGLOB, 1},
      {"case x in ${v:-\"*\"}) :;; esac", 0, -1},
      {"case x in \"${v:-*}\") :;; esac", 0, -1},
      {"echo $(case x in \"${v:-*}\") :;; esac)", 0, 0},
      {"case x in ${v#*}) :;; esac", 0, -1},
  };
  bool ok = true;
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i)
    ok &= check_case_lexical_features(
        cases[i].source, SHELL_FEAT_CASE | SHELL_FEAT_VARS | cases[i].patterns,
        (SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB) & ~cases[i].patterns,
        cases[i].full_globs, -1);
  return ok;
}

/* These lexical regressions intentionally use the strict fast parser, not
 * the semantic draft layer: compound arrays and loops remain unsupported. */
static bool complete_array_token(const char *source, bool escaped) {
  shell_tokenizer_state_t state;
  shell_token_t token;
  CHECK(shell_tokenizer_init(&state, source, strlen(source), NULL));
  bool found = false;
  while (shell_tokenizer_next(&state, &token)) {
    if (token.type == SHELL_TOKEN_ARRAY_ASSIGNMENT) {
      CHECK(!found && token.position + token.length == strlen(source));
      CHECK(token.length && token.start[token.length - 1] == ')');
      CHECK(!token.group_depth && token.is_escaped == escaped);
      found = true;
    } else {
      CHECK(!found && token.type != SHELL_TOKEN_SUBSHELL_START &&
            token.type != SHELL_TOKEN_SUBSHELL_END);
    }
  }
  CHECK(found);
  return true;
}

static bool compound_index_parentheses(void) {
  const char *const valid[] = {"declare -A a=([a)]=x)", "declare -A a=([a(]=x)",
                               "a=([a)]+=x)", "a=([a(]\\\n=x)"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); i++) {
    ok &= complete_array_token(valid[i], i == 3);
    ok &= check_case_lexical_features(valid[i], SHELL_FEAT_ARRAY,
                                      SHELL_FEAT_GROUP, -1, -1);
  }
  const char *const invalid[] = {"a=([a)]=x", "echo $(a=([a)]=x)"};
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  shell_parse_result_t result;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); i++)
    ok &= shell_parse_fast(invalid[i], strlen(invalid[i]), &strict, &result) ==
          SHELL_EPARSE;
  CHECK(ok);
  return true;
}

static bool compound_index_hash_boundary(void) {
  const char *const sources[] = {"declare -A a=([a # b]=x)", "a=([a # b]+=x)",
                                 "a=(x # )\n y)"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    ok &= complete_array_token(sources[i], false);
    ok &= check_case_lexical_features(sources[i], SHELL_FEAT_ARRAY,
                                      SHELL_FEAT_GROUP, -1, -1);
  }
  CHECK(ok);
  return true;
}

static bool compound_literal_case_word(void) {
  const char *const sources[] = {"a=(case)", "a=(case x)", "a=(case x in)",
                                 "declare a=(case)", "echo $(a=(case))"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++)
    ok &=
        check_case_lexical_features(sources[i], SHELL_FEAT_ARRAY,
                                    SHELL_FEAT_CASE | SHELL_FEAT_GROUP, -1, -1);
  ok &= check_case_lexical_features(
      "a=($(case x in x) :;; esac))",
      SHELL_FEAT_ARRAY | SHELL_FEAT_CASE | SHELL_FEAT_SUBSHELL, 0, -1, -1);
  CHECK(ok);
  return true;
}

static bool nested_compound_index_document(void) {
  const char *const sources[] = {"echo $(a=([1<<2]=x); cat <<E\n)\nE\n)",
                                 "echo $(a=([1<<2]=x); cat <<E\n$var\nE\n)",
                                 "echo <(a=([1<<2]=x); cat <<E\n)\nE\n)"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++)
    ok &= check_case_lexical_features(
        sources[i],
        SHELL_FEAT_ARRAY | SHELL_FEAT_HEREDOC |
            (i == 2 ? SHELL_FEAT_PROCESS_SUB : SHELL_FEAT_SUBSHELL) |
            (i == 1 ? SHELL_FEAT_VARS : 0),
        SHELL_FEAT_GROUP | SHELL_FEAT_BACKGROUND | SHELL_FEAT_PIPELINE, -1, -1);
  CHECK(ok);
  return true;
}

static bool compound_index_document_projection(void) {
  const char *const sources[] = {"a=([1<<2]=x); cat <<E\n)\nE\n",
                                 "declare a=([1<<2]=x); cat <<E\n) & * |\nE\n",
                                 "a=([1<\\\n<2]=x); cat <<E\n)\nE\n"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++)
    ok &= check_case_lexical_features(
        sources[i], SHELL_FEAT_ARRAY | SHELL_FEAT_HEREDOC,
        SHELL_FEAT_GROUP | SHELL_FEAT_BACKGROUND | SHELL_FEAT_PIPELINE |
            SHELL_FEAT_GLOBS,
        0, 0);
  CHECK(ok);
  return true;
}

static bool compound_index_escape_metadata(void) {
  bool ok = complete_array_token("a=([a # b\\ c\n]=x)", true);
  ok &= complete_array_token("a=([a # b]=x\\ y)", true);
  ok &= complete_array_token("a=(x # \\x\n y)", false);
  ok &= complete_array_token("a=(x \\\n y)", true);
  ok &= complete_array_token("a=($(echo \\x))", false);
  CHECK(ok);
  return true;
}

static bool loop_range_body_features(void) {
  bool ok = check_case_lexical_features(
      "for x in a; do [[ x ]]; done",
      SHELL_FEAT_LOOPS | SHELL_FEAT_CONDITIONALS, 0, -1, -1);
  ok &= check_case_lexical_features("for x in a; d\\\no ((x)); done",
                                    SHELL_FEAT_LOOPS | SHELL_FEAT_ARITH |
                                        SHELL_FEAT_VARS,
                                    SHELL_FEAT_GROUP, -1, -1);
  ok &= check_case_lexical_features("for x in a; do a=(x); done",
                                    SHELL_FEAT_LOOPS | SHELL_FEAT_ARRAY,
                                    SHELL_FEAT_GROUP, -1, -1);
  ok &= check_case_lexical_features(
      "for x in a; do case x in x) :;; esac; done",
      SHELL_FEAT_LOOPS | SHELL_FEAT_CASE, 0, -1, -1);
  ok &= check_case_lexical_features("echo do a=*", SHELL_FEAT_GLOBS,
                                    SHELL_FEAT_LOOPS, 1, -1);
  CHECK(ok);
  return true;
}

static bool loop_index_assignment_features(void) {
  const char *const sources[] = {
      "while a[1|2]=x; do :; done", "until a[1&2]=x; do :; done",
      "for x in a; do a[1|2]=x; done", "echo $(for x in a; do a[1|2]=x; done)",
      "echo $(while a[1|2]=x; do :; done)"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++)
    ok &= check_case_lexical_features(
        sources[i], SHELL_FEAT_LOOPS | SHELL_FEAT_ARRAY,
        SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND | SHELL_FEAT_GLOBS, 0, -1);
  ok &= check_case_lexical_features("echo a[i]=*", SHELL_FEAT_GLOBS,
                                    SHELL_FEAT_ARRAY, 1, -1);
  CHECK(ok);
  return true;
}

static bool compound_assignment_prefix_retained(void) {
  const char *const sources[] = {"echo $(a=(x) b[)]=x)", "echo $(a=(x) b[(]=x)",
                                 "echo $(a=(x) b[1<<2]=x; cat <<E\n)\nE\n)"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++)
    ok &=
        check_case_lexical_features(sources[i],
                                    SHELL_FEAT_ARRAY | SHELL_FEAT_SUBSHELL |
                                        (i == 2 ? SHELL_FEAT_HEREDOC : 0),
                                    SHELL_FEAT_GROUP | SHELL_FEAT_GLOBS, 0, -1);
  CHECK(ok);
  return true;
}

static bool loop_pathname_word_roles(void) {
  const char *const literal[] = {
      "while a=*; do :; done",      "until a=*; do :; done",
      "while :; do a=*; done",      "while :; do declare a=*; done",
      "time while a=*; do :; done", "while :; do while a=*; do :; done; done"};
  const char *const patterns[] = {
      "for x in *; do a=*; done", "while echo a=*; do :; done",
      "for x in a; do echo a=*; done", "while :; do a=$(echo *); done",
      "while :; do :; done; echo do a=*"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(literal) / sizeof(*literal); i++)
    ok &= check_case_lexical_features(literal[i], SHELL_FEAT_LOOPS,
                                      SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB, 0,
                                      -1);
  for (size_t i = 0; i < sizeof(patterns) / sizeof(*patterns); i++)
    ok &= check_case_lexical_features(
        patterns[i], SHELL_FEAT_LOOPS | SHELL_FEAT_GLOBS, 0, 1, -1);
  CHECK(ok);
  return true;
}

static SHELL_NONNULL(1) bool strict_tokenizer_status(const char *source,
                                                     shell_error_t expected) {
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  shell_parse_result_t result;
  shell_error_t status =
      shell_parse_fast(source, strlen(source), &strict, &result);
  if (status != expected)
    fprintf(stderr, "strict status %d, wanted %d: %s\n", status, expected,
            source);
  return status == expected;
}

static bool array_comment_substitution_validation(void) {
  const char *const sources[] = {"a=(x # $(|)\ny)",
                                 "a=(x # ${\ny)",
                                 "a=(x # `\ny)",
                                 "declare a=(x # $(echo |)\ny)",
                                 "echo $(a=(x # $(|)\ny))",
                                 "a=(x # $(|)\n$(echo y))"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++)
    ok &= strict_tokenizer_status(sources[i], SHELL_OK);
  CHECK(ok);
  return true;
}

static bool array_comment_hidden_invalid_substitution(void) {
  const char *const sources[] = {"a=(x # '\n$(|))",
                                 "a=(x # '\n$(echo |))",
                                 "a=(x # '\n${v:-$(|)})",
                                 "a=(x # '\n[0]=$(|))",
                                 "a=($(|))",
                                 "a=([0]=$(|))"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++)
    ok &= strict_tokenizer_status(sources[i], SHELL_EPARSE);
  CHECK(ok);
  return true;
}

static bool blocked_subscript_validation(void) {
  const char *const sources[] = {
      "a=1 >f a[", "a=1 >f a[; :", "a=1 2>&- a[; :", "a=1 >f a[;] x"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++)
    ok &= strict_tokenizer_status(sources[i], SHELL_OK);
  ok &= strict_tokenizer_status("a[", SHELL_EPARSE);
  ok &= strict_tokenizer_status("a=1 a[", SHELL_EPARSE);
  CHECK(ok);
  return true;
}

static bool document_before_case_pattern(void) {
  const char *const sources[] = {"cat <<E; case x in (a[) :;; esac\n)\nE",
                                 "cat <<E; case x in (a[) :;; esac\n)\nE\n",
                                 "case x in x) cat <<E;; (a[) :;; esac\n)\nE",
                                 "case x in x) cat <<E;& (a[) :;; esac\n)\nE",
                                 "case x in x) cat <<E;;& (a[) :;; esac\n)\nE",
                                 "cat <<E; case x\n)\nE\nin (a[) :;; esac",
                                 "cat <<E; case x in\n)\nE\n(a[) :;; esac"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++)
    ok &= strict_tokenizer_status(sources[i], SHELL_OK);
  ok &= strict_tokenizer_status("cat <<E; case x in (a[) :;; esac\n$(|)\nE",
                                SHELL_EPARSE);
  CHECK(ok);
  return true;
}

static bool document_after_case_pattern(void) {
  const char *const sources[] = {
      "case x in (a[) :;; esac; cat <<E\n* & |\nE",
      "case x in (a[) :;; esac; cat <<E\n)\nE",
      "case x in x) :;; (a[) :;; esac; cat <<E\n* & |\nE",
      "case x in (a[) :;; esac; cat <<E\n$var\nE"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++)
    ok &= check_case_lexical_features(
        sources[i],
        SHELL_FEAT_CASE | SHELL_FEAT_HEREDOC | (i == 3 ? SHELL_FEAT_VARS : 0),
        SHELL_FEAT_GLOBS | SHELL_FEAT_BACKGROUND | SHELL_FEAT_PIPELINE, 0, 0);
  CHECK(ok);
  return true;
}

static bool pipeline_time_document_projection(void) {
  const char *const sources[] = {
      ": | time a[<<E\n)\nE",         ": |& time a[<<E\n)\nE",
      ": |\ntime a[<<E\n)\nE",        ": | # comment\ntime a[<<E\n)\nE",
      ": | t\\\nime a[<<E\n* & |\nE", ": |\\\n& time a[<<E\n* & |\nE"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++)
    ok &= check_case_lexical_features(
        sources[i], SHELL_FEAT_PIPELINE | SHELL_FEAT_HEREDOC,
        SHELL_FEAT_GLOBS | SHELL_FEAT_BACKGROUND, 0, 0);
  /* A reserved time at a real pipeline head still owns the next word. */
  ok &= strict_tokenizer_status("time a[<<E\n)\nE", SHELL_EPARSE);
  CHECK(ok);
  return true;
}

static bool nested_pipeline_time_document(void) {
  const char *const sources[] = {
      "echo $( : | time a[<<E\n)\nE\n)", "echo <( : | time a[<<E\n)\nE\n)",
      "echo $( : |& time a[<<E\n)\nE\n)", "echo $( : |\ntime a[<<E\n)\nE\n)",
      "echo $( : | # comment\ntime a[<<E\n)\nE\n)"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    ok &= check_case_lexical_features(
        sources[i],
        SHELL_FEAT_PIPELINE | SHELL_FEAT_HEREDOC |
            (i == 1 ? SHELL_FEAT_PROCESS_SUB : SHELL_FEAT_SUBSHELL),
        SHELL_FEAT_GLOBS | SHELL_FEAT_BACKGROUND, 0, 0);
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, sources[i], strlen(sources[i]), NULL));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(token.type ==
          (i == 1 ? SHELL_TOKEN_PROCESS_SUB : SHELL_TOKEN_SUBSHELL));
    CHECK(token.position + token.length == strlen(sources[i]));
  }
  CHECK(ok);
  return true;
}

static bool arithmetic_command_comparison_validation(void) {
  const char *const sources[] = {"((x<(1<<2)))",       "((x>(1<<2)))",
                                 "((x<(1&1<<2)))",     "(( x <( 1 << 2 ) ))",
                                 "echo $((x<(1<<2)))", "((x<(1<<$(echo 2))))"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++)
    ok &= check_case_lexical_features(
        sources[i], SHELL_FEAT_ARITH,
        SHELL_FEAT_PROCESS_SUB | SHELL_FEAT_HEREDOC, 0, 0);
  ok &= strict_tokenizer_status("((x<(1<<$(|))))", SHELL_EPARSE);
  CHECK(ok);
  return true;
}

static bool declaration_array_document_boundary(void) {
  const char *const sources[] = {
      "declare a=(x) a[; cat <<E\n)\nE\n", "declare a=(x) a[<<E\n)\nE\n",
      "declare a=(x) a[; cat <<E\n* & |\nE\n",
      "echo $(declare a=(x) a[; cat <<E\n* & |\nE\n)"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++)
    ok &= check_case_lexical_features(
        sources[i],
        SHELL_FEAT_ARRAY | SHELL_FEAT_HEREDOC |
            (i == 3 ? SHELL_FEAT_SUBSHELL : 0),
        SHELL_FEAT_GLOBS | SHELL_FEAT_BACKGROUND | SHELL_FEAT_PIPELINE, 0, 0);
  ok &= strict_tokenizer_status("a=(x) a[; cat <<E\n)\nE\n", SHELL_EPARSE);
  CHECK(ok);
  return true;
}

static bool declaration_array_adjacent_hash(void) {
  const char *const sources[] = {
      "echo $(declare a=(x)#foo)", "echo <(declare a=(x)#foo)",
      "echo $(declare a=(x)# )", "echo $(declare a=(x) # comment\n)",
      "echo $(a=(x)#foo)"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    ok &= strict_tokenizer_status(sources[i], SHELL_OK);
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, sources[i], strlen(sources[i]), NULL));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(token.type ==
          (i == 1 ? SHELL_TOKEN_PROCESS_SUB : SHELL_TOKEN_SUBSHELL));
    CHECK(token.position + token.length == strlen(sources[i]));
  }
  CHECK(ok);
  return true;
}

static bool array_element_list_operator_validation(void) {
  const char *const invalid[] = {
      "a=(x; y)",        "a=(x | y)",  "a=(x & y)",   "a=(x >f)",
      "a=(x <f)",        "a=(x (y))",  "a=(x ((y)))", "a=(x && y)",
      "a=(x || y)",      "a=(x ;; y)", "a=([0]=;)",   "declare a=(x; y)",
      "echo $(a=(x; y))"};
  const char *const valid[] = {
      "a=(x ! y)",           "a=([x (y)]=z)",       "a=(\\; \"|\" \\& \"(\")",
      "a=(<(echo x))",       "a=([0]= [1]=x)",      "a=(x # ; | >\ny)",
      "a=($(echo x | cat))", "a=([0]=$(echo x; :))"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); i++)
    ok &= strict_tokenizer_status(invalid[i], SHELL_EPARSE);
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); i++)
    ok &= strict_tokenizer_status(valid[i], SHELL_OK);
  CHECK(ok);
  return true;
}

static bool compound_assignment_adjacent_pathname_features(void) {
  const char *const literal[] = {
      "a=(x)*",       "a=(x)#*",        "a=(x)@(a)",
      "a=(x)${v:-*}", "declare a=(x)*", "declare a=(x)#*",
      "a=(x)b=*",     "a=(x)\\\n*",     "echo $(a=(x)*)"};
  const char *const patterns[] = {"a=(*)", "a=(x) *", "a=(x)$(echo *)",
                                  "a=(x)@(a) *"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(literal) / sizeof(*literal); i++)
    ok &= check_case_lexical_features(literal[i], SHELL_FEAT_ARRAY,
                                      SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB, 0,
                                      -1);
  for (size_t i = 0; i < sizeof(patterns) / sizeof(*patterns); i++)
    ok &= check_case_lexical_features(
        patterns[i], SHELL_FEAT_ARRAY | SHELL_FEAT_GLOBS, 0, 1, -1);
  CHECK(ok);
  return true;
}

static bool compound_assignment_adjacent_prefix_framing(void) {
  const char *const sources[] = {"echo $(a=(x)y b[)]=v)",
                                 "echo $(a=(x)#foo b[)]=v)",
                                 "echo $(a=(x)$(echo x) b[)]=v)",
                                 "echo $(a=(x)\"q\" b[)]=v)",
                                 "echo $(a=(x)\\\ny b[)]=v)",
                                 "echo <(a=(x)y b[(]=v)",
                                 "echo $(a=(x)y b[1<<2]=v; cat <<E\n)\nE\n)"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    ok &= check_case_lexical_features(
        sources[i],
        SHELL_FEAT_ARRAY |
            (i == 5 ? SHELL_FEAT_PROCESS_SUB : SHELL_FEAT_SUBSHELL) |
            (i == 6 ? SHELL_FEAT_HEREDOC : 0),
        SHELL_FEAT_GLOBS | SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND, 0, 0);
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, sources[i], strlen(sources[i]), NULL));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(token.type ==
          (i == 5 ? SHELL_TOKEN_PROCESS_SUB : SHELL_TOKEN_SUBSHELL));
    CHECK(token.position + token.length == strlen(sources[i]));
  }
  ok &= check_case_lexical_features("a=(x)y b[1<<2]=v; cat <<E\n)\nE\n",
                                    SHELL_FEAT_ARRAY | SHELL_FEAT_HEREDOC,
                                    SHELL_FEAT_GLOBS, 0, 0);
  CHECK(ok);
  return true;
}

static bool compound_assignment_adjacent_word_extent(void) {
  const char *const invalid[] = {"a=(x)y b[", "a=(x)\"q\" b[", "a=(x)#foo b[",
                                 "a=(x)$(echo x) b[", "a=(x)\\\ny b["};
  const char *const valid[] = {"a=(x)y b[0]=v", "a=(x)y >out b[",
                               "a=(x) echo b[", "a=(x)y b[)]=v"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); i++)
    ok &= strict_tokenizer_status(invalid[i], SHELL_EPARSE);
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); i++)
    ok &= strict_tokenizer_status(valid[i], SHELL_OK);
  CHECK(ok);
  return true;
}

static bool blocked_array_assignment_word_boundary(void) {
  bool ok = true;
  ok &= strict_tokenizer_status("a=1 >f b[)]=x", SHELL_EPARSE);
  ok &= strict_tokenizer_status("a=1 >f b=(x)", SHELL_EPARSE);
  ok &= strict_tokenizer_status("a=1 >f b[0]=(x)", SHELL_EPARSE);
  ok &= check_case_lexical_features("a=1 >f b[1|2]=x", SHELL_FEAT_PIPELINE,
                                    SHELL_FEAT_ARRAY, 0, 0);
  ok &= check_case_lexical_features("a=1 >f b[1&2]=x", SHELL_FEAT_BACKGROUND,
                                    SHELL_FEAT_ARRAY, 0, 1);
  ok &= check_case_lexical_features("a=1 >f b[1<<2]=x\n)\n2]=x\n",
                                    SHELL_FEAT_HEREDOC,
                                    SHELL_FEAT_ARRAY | SHELL_FEAT_GROUP, 0, 0);
  ok &=
      check_case_lexical_features("a=1 >f b[1;2]=x", 0, SHELL_FEAT_ARRAY, 0, 0);
  ok &=
      check_case_lexical_features("a=1 >f b[1 2]=x", 0, SHELL_FEAT_ARRAY, 0, 0);
  /* Do not remove the earlier contextual role or ordinary indexed words. */
  ok &= check_case_lexical_features("a=1 b[1|2]=x", SHELL_FEAT_ARRAY,
                                    SHELL_FEAT_PIPELINE, 0, 0);
  ok &= check_case_lexical_features(">f b[1|2]=x", SHELL_FEAT_ARRAY,
                                    SHELL_FEAT_PIPELINE, 0, 0);
  ok &= check_case_lexical_features("a=1 >f b[0]=*", SHELL_FEAT_ARRAY,
                                    SHELL_FEAT_GLOBS, 0, 0);
  ok &= check_case_lexical_features("a=1 >f declare b=(x)", SHELL_FEAT_ARRAY,
                                    SHELL_FEAT_GLOBS, 0, 0);
  ok &= check_case_lexical_features("a=1 >f b[0]=x\\", SHELL_FEAT_ARRAY,
                                    SHELL_FEAT_GLOBS, 0, 0);
  /* An unfinished value does not erase the complete array prefix. */
  {
    const char *partial = "a=1 >f b[0]=${";
    shell_tokenizer_state_t state;
    shell_token_t token;
    bool found = false;
    CHECK(shell_tokenizer_init(&state, partial, strlen(partial), NULL));
    while (shell_tokenizer_next(&state, &token))
      if (token.type == SHELL_TOKEN_ARRAY_ASSIGNMENT) {
        CHECK(token.position == 7 && token.length == 5);
        found = true;
      }
    CHECK(found);
  }
  shell_tokenizer_state_t state;
  shell_token_t token;
  const char *source = "a=1 >f b[1|2]=x";
  CHECK(shell_tokenizer_init(&state, source, strlen(source), NULL));
  bool pipe = false;
  while (shell_tokenizer_next(&state, &token)) {
    if (token.type == SHELL_TOKEN_PIPE) {
      CHECK(token.position == 10 && token.length == 1);
      pipe = true;
    }
  }
  CHECK(pipe && ok);
  return true;
}

/* Cache keys must distinguish source views with different ownership of the
 * same physical opening parenthesis, for both positive and negative facts. */
static bool parenthesis_cache_array_context(void) {
  static const struct {
    const char *source;
    bool plain_complete;
    size_t plain_after;
  } cases[] = {{"a=([a)]=x)", true, 4},
               {"a=(case)", false, 0},
               {"a=([a(]=x)", false, 0}};
  bool ok = true;
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    for (unsigned order = 0; order < 2; order++) {
      shell_source_operation_begin(source, length);
      for (unsigned scan = 0; scan < 4; scan++) {
        bool array = (scan + order) % 2 == 0;
        size_t after = 0;
        bool complete = shell_source_find_balanced_parentheses(
            array ? source : source + 2, array ? length : length - 2,
            array ? 2 : 0, &after);
        ok &= complete == (array || cases[i].plain_complete);
        if (complete)
          ok &= after == (array ? length : cases[i].plain_after);
      }
      shell_source_operation_end();
    }
  }
  CHECK(ok);
  return true;
}

static bool brace_fragment_extglob_context(void) {
  static const char *const words[] = {"{a@(#),x}",   "{a@(case),x}",
                                      "{a@(<<),x}",  "{a@\\\n(#),x}",
                                      "{a@(a|b),x}", "{a@(x$(echo y)),z}"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(words) / sizeof(*words); i++) {
    size_t length = strlen(words[i]);
    shell_source_operation_begin(words[i], length);
    shell_source_brace_fragment_t fragment =
        shell_source_scan_brace_fragment(words[i], length, 0);
    shell_source_operation_end();
    ok &= fragment.valid && fragment.complete && fragment.own_expands &&
          fragment.dynamic && fragment.after == length;
    char path[128];
    int written = snprintf(path, sizeof(path), "%s/f", words[i]);
    CHECK(written > 0 && (size_t)written < sizeof(path));
    ok &= shell_process_classify_legacy_output_target(path, (size_t)written) ==
          SHELL_PROCESS_LEGACY_REDIRECT_PATH;
  }
  CHECK(ok);
  return true;
}

static bool control_list_pipeline_prefix_reset(void) {
  static const struct {
    const char *source;
    shell_pipeline_time_mode_t time;
    unsigned negations;
  } cases[] = {
      {"if :; then time case x in x) :;; esac; fi", SHELL_PIPE_TIME_DEFAULT, 0},
      {"if :; then ! case x in x) :;; esac; fi", SHELL_PIPE_TIME_NONE, 1},
      {"if time case x in x) :;; esac; then :; fi", SHELL_PIPE_TIME_DEFAULT, 0},
      {"if :; then :; else ! case x in x) :;; esac; fi", SHELL_PIPE_TIME_NONE,
       1},
      {"if :; then :; elif time -p case x in x) :;; esac; then :; fi",
       SHELL_PIPE_TIME_POSIX, 0},
      {"if :; then time ! case x in x) :;; esac; fi", SHELL_PIPE_TIME_DEFAULT,
       1}};
  bool ok = true;
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    const char *source = cases[i].source;
    shell_parse_result_t result;
    if (shell_parse_fast(source, strlen(source), &strict, &result) !=
        SHELL_OK) {
      ok = false;
      continue;
    }
    bool found = false;
    for (size_t g = 0; g < result.group_count; g++) {
      const shell_group_t *group = &result.groups[g];
      if (group->kind == SHELL_GROUP_CASE) {
        found = true;
        ok &= group->pipeline_time_mode == cases[i].time &&
              group->pipeline_negation_count == cases[i].negations &&
              group->case_first_clause != UINT16_MAX;
      }
    }
    ok &= found;
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status =
        shell_tokenize_commands(source, strlen(source), &commands, &count);
    ok &= status == SHELL_TOKENIZE_OK;
    bool body = false;
    for (size_t c = 0; c < count; c++)
      for (size_t t = 0; t < commands[c].token_count; t++) {
        const shell_token_t *token = &commands[c].tokens[t];
        body |= (token->group_kinds & SHELL_GROUP_CASE) && token->length == 1 &&
                token->start[0] == ':';
      }
    ok &= body;
    shell_commands_free(commands, count);
  }
  ok &= strict_tokenizer_status("while :; do time case x in x) :;; esac; done",
                                SHELL_OK);
  ok &= strict_tokenizer_status("while time case x in x) :;; esac; do :; done",
                                SHELL_OK);
  CHECK(ok);
  return true;
}

static bool control_unmatched_parenthesis_validation(void) {
  static const char *const invalid[] = {
      "while :; do :; done )", "); while :; do :; done",
      "while :; do :; done; { :; ) }", "coproc :; )"};
  static const char *const valid[] = {
      "( while :; do :; done )",
      "while :; do :; done; ( : )",
      "while :; do :; done; case x in (x) :;; esac",
      "while :; do :; done; echo ')'",
      "while :; do :; done; echo \\)",
      "while :; do :; done; cat <<E\n)\nE"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); i++)
    ok &= strict_tokenizer_status(invalid[i], SHELL_EPARSE);
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); i++)
    ok &= strict_tokenizer_status(valid[i], SHELL_OK);
  CHECK(ok);
  return true;
}

static bool control_unfinished_subscript_validation(void) {
  static const char *const invalid[] = {"while :; do :; done; a[",
                                        "a[; while :; do :; done",
                                        "while a[; do :; done",
                                        "while :; do a[; done",
                                        "coproc :; a[",
                                        "while :; do :; done; a=1 b["};
  static const char *const valid[] = {
      "while :; do :; done; echo a[",
      "while :; do :; done; > a[",
      "while :; do :; done; a=1 >f a[",
      "while :; do :; done; declare a[",
      "while :; do :; done; a[0]=x",
      "while :; do :; done; a'['",
      "while :; do :; done; case x in (a[) :;; esac"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); i++)
    ok &= strict_tokenizer_status(invalid[i], SHELL_EPARSE);
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); i++)
    ok &= strict_tokenizer_status(valid[i], SHELL_OK);
  CHECK(ok);
  return true;
}

static bool control_orphan_case_terminator_validation(void) {
  static const char *const invalid[] = {"while :; do :; done;;",
                                        "while :; do :; done;&",
                                        "while :; do :; done;;&",
                                        "coproc : ;;",
                                        "while :; do :; done; echo x;\\\n;",
                                        "while :; do :; done; echo x;;"};
  static const char *const valid[] = {
      "while :; do :; done; case x in x) :;; esac",
      "while :; do :; done; case x in x) :;& y) :;;& z) :;; esac",
      "while :; do :; done; echo ';;'", "while :; do :; done; cat <<E\n;;\nE"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); i++)
    ok &= strict_tokenizer_status(invalid[i], SHELL_EPARSE);
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); i++)
    ok &= strict_tokenizer_status(valid[i], SHELL_OK);
  CHECK(ok);
  return true;
}

/* A simple coproc cannot discharge an enclosing or later loop frame. */
static bool control_coproc_list_completeness(void) {
  static const char *const invalid[] = {
      "while :; do coproc :", "coproc :; while :; do :",
      "while :; do coproc :; done; for x in a; do :",
      "coproc :; for x in a; do :", "coproc :; done"};
  static const char *const valid[] = {"coproc :",
                                      "while :; do coproc :; done",
                                      "coproc :; while :; do :; done",
                                      "coproc :; for x in a; do :; done",
                                      "coproc echo 'done'",
                                      "coproc echo 'case'",
                                      "coproc case x in x) :;; esac",
                                      "coproc W case x in x) :;; esac"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); i++)
    ok &= strict_tokenizer_status(invalid[i], SHELL_EPARSE);
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); i++)
    ok &= strict_tokenizer_status(valid[i], SHELL_OK);
  CHECK(ok);
  return true;
}
/* Unsupported coprocess syntax must not change the extent of a nested case. */
static bool nested_coproc_case_extent(void) {
  static const char *const sources[] = {
      "echo $(coproc case x in x) :;; esac)",
      "echo $(coproc W case x in (x) :;; esac)",
      "echo <(coproc W case x in x) :;; esac)",
      "echo $(coproc W case x in x) :;& y) :;; esac)"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    const char *source = sources[i];
    ok &= check_case_lexical_features(
        source,
        SHELL_FEAT_CASE |
            (i == 2 ? SHELL_FEAT_PROCESS_SUB : SHELL_FEAT_SUBSHELL),
        SHELL_FEAT_BACKGROUND | SHELL_FEAT_PIPELINE, 0, 0);
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, strlen(source), NULL));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(shell_tokenizer_next(&state, &token));
    ok &= token.type ==
              (i == 2 ? SHELL_TOKEN_PROCESS_SUB : SHELL_TOKEN_SUBSHELL) &&
          token.position + token.length == strlen(source);
  }
  CHECK(ok);
  return true;
}

static bool coproc_case_iterator_ownership(void) {
  static const char *const sources[] = {
      "coproc case x in x) :;; esac; echo tail",
      "coproc W case x in (x) :;; esac; echo tail",
      "coproc W case x in x) :;& y) :;; esac; echo tail"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, sources[i], strlen(sources[i]), NULL));
    bool body = false, tail = false;
    while (shell_tokenizer_next(&state, &token)) {
      if (token.length == 1 && token.start[0] == ':') {
        body = true;
        ok &= token.group_depth == 1 && token.group_kinds == SHELL_GROUP_CASE;
      }
      if (token.length == 4 && !memcmp(token.start, "tail", 4)) {
        tail = true;
        ok &= token.group_depth == 0 && token.group_kinds == 0;
      }
    }
    ok &= body && tail && state.paren_depth == 0 && state.case_depth == 0;
    shell_limits_t strict = SHELL_LIMITS_DEFAULT;
    strict.strict_mode = true;
    shell_parse_result_t result;
    if (shell_parse_fast(sources[i], strlen(sources[i]), &strict, &result) !=
        SHELL_OK) {
      ok = false;
      continue;
    }
    ok &= result.count > 0 && result.cmds[0].start == 0 &&
          result.cmds[0].len >= 6 && result.group_count > 0 &&
          result.groups[0].kind == SHELL_GROUP_CASE;
  }
  CHECK(ok);
  return true;
}

static bool arithmetic_for_header_extent(void) {
  static const char *const sources[] = {
      "for ((i=1<<2;i<3;i++)); do :; done", "for ((i=1&2;i<3;i++)); do :; done",
      "for ((i=1|2;i<3;i++)); do :; done",
      "for ((i=0;i<(1<<2);i++)); do :; done",
      "for ((i=$(echo 1);i<3;i++)); do :; done"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ok &= check_case_lexical_features(
        sources[i], SHELL_FEAT_LOOPS | SHELL_FEAT_ARITH,
        SHELL_FEAT_HEREDOC | SHELL_FEAT_BACKGROUND | SHELL_FEAT_PIPELINE |
            SHELL_FEAT_PROCESS_SUB | SHELL_FEAT_GROUP,
        0, 0);
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, sources[i], strlen(sources[i]), NULL));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(token.length == 3 && !memcmp(token.start, "for", 3));
    CHECK(shell_tokenizer_next(&state, &token));
    ok &= token.type == SHELL_TOKEN_ARITHMETIC_COMMAND &&
          token.group_depth == 0 &&
          token.start + token.length == strstr(sources[i], "; do");
  }
  ok &= strict_tokenizer_status("echo $(for ((i=1<<2;i<3;i++)); do :; done)",
                                SHELL_OK);
  ok &= strict_tokenizer_status("for ((i=$(|);i<3;i++)); do :; done",
                                SHELL_EPARSE);
  ok &= !shell_tokenizer_complete_syntax_valid(
      "echo $(for ((i=\xc3\xa9;i<2;i++)); do :; done)",
      strlen("echo $(for ((i=\xc3\xa9;i<2;i++)); do :; done)"));
  CHECK(ok);
  return true;
}

static bool coproc_case_document_ownership(void) {
  static const char *const sources[] = {
      "cat <<E; coproc case x in (a[) :;; esac\n)\nE",
      "cat <<E; coproc W case x in (a[) :;; esac\n* & |\nE",
      "coproc W case x in (a[) :;; esac; cat <<E\n)\nE",
      "coproc case x in x) cat <<E;; (a[) :;; esac\n* & |\nE",
      "cat <<E; coproc W \\\ncase x in (a[) :;; esac\n)\nE"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ok &= shell_tokenizer_complete_syntax_valid(sources[i], strlen(sources[i]));
    ok &= check_case_lexical_features(
        sources[i], SHELL_FEAT_HEREDOC | SHELL_FEAT_CASE,
        SHELL_FEAT_BACKGROUND | SHELL_FEAT_PIPELINE | SHELL_FEAT_GLOBS, 0, 0);
  }
  CHECK(ok);
  return true;
}

static bool short_loop_header_word_roles(void) {
  static const char *const assignments[] = {
      "for x do a=*; done", "select x do a=*; done", "for x do a[1|2]=v; done"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(assignments) / sizeof(*assignments); ++i)
    ok &= check_case_lexical_features(
        assignments[i], SHELL_FEAT_LOOPS | (i == 2 ? SHELL_FEAT_ARRAY : 0),
        SHELL_FEAT_GLOBS | SHELL_FEAT_PIPELINE, 0, 0);
  ok &= check_case_lexical_features(
      "echo $(for x do case x in x) :;; esac; done)",
      SHELL_FEAT_LOOPS | SHELL_FEAT_CASE | SHELL_FEAT_SUBSHELL, 0, 0, 0);
  ok &=
      check_case_lexical_features("select x do case x in (x) :;; esac; done",
                                  SHELL_FEAT_LOOPS | SHELL_FEAT_CASE, 0, 0, 0);
  ok &=
      check_case_lexical_features("for x in do; do echo *; done",
                                  SHELL_FEAT_LOOPS | SHELL_FEAT_GLOBS, 0, 1, 0);
  static const char *const other_headers[] = {
      "for 'x' do :; done",     "for $x do :; done",
      "for do do :; done",      "for 1 do :; done",
      "for x \\\ndo a=*; done", "select x d\\\no a=*; done"};
  for (size_t i = 0; i < sizeof(other_headers) / sizeof(*other_headers); ++i)
    ok &= check_case_lexical_features(other_headers[i], SHELL_FEAT_LOOPS,
                                      SHELL_FEAT_GLOBS, 0, 0);
  CHECK(ok);
  return true;
}

static bool loop_required_body_marker(void) {
  static const char *const invalid[] = {"while :; done", "until :; done",
                                        "for x in a; done",
                                        "select x in a; done"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i)
    ok &= strict_tokenizer_status(invalid[i], SHELL_EPARSE);
  ok &= strict_tokenizer_status("while :; do :; done", SHELL_OK);
  ok &= strict_tokenizer_status("for x do :; done", SHELL_OK);
  CHECK(ok);
  return true;
}

static bool loop_duplicate_body_marker(void) {
  static const char *const invalid[] = {"while :; do :; do :; done",
                                        "until :; do :; do :; done",
                                        "for x in a; do :; do :; done"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i)
    ok &= strict_tokenizer_status(invalid[i], SHELL_EPARSE);
  ok &= strict_tokenizer_status("while :; do echo do; done", SHELL_OK);
  ok &= strict_tokenizer_status("while :; do while :; do :; done; done",
                                SHELL_OK);
  CHECK(ok);
  return true;
}

static bool loop_required_nonempty_lists(void) {
  static const char *const invalid[] = {
      "while do :; done", "while ; do :; done", "until do :; done",
      "while :; do done", "while :; do; done",  "while :; do # empty\ndone",
      "for x; do done"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i)
    ok &= strict_tokenizer_status(invalid[i], SHELL_EPARSE);
  ok &= strict_tokenizer_status("while # condition\n:; do # body\n:; done",
                                SHELL_OK);
  ok &= strict_tokenizer_status("while >f; do >g; done", SHELL_OK);
  CHECK(ok);
  return true;
}

static bool loop_expression_command_marker(void) {
  bool ok = check_case_lexical_features(
      "while ((x)) do case x in x) :;; esac; done",
      SHELL_FEAT_LOOPS | SHELL_FEAT_ARITH | SHELL_FEAT_CASE, 0, 0, 0);
  ok &= check_case_lexical_features(
      "while [[ x ]] do case x in x) :;; esac; done",
      SHELL_FEAT_LOOPS | SHELL_FEAT_CONDITIONALS | SHELL_FEAT_CASE, 0, 0, 0);
  ok &= check_case_lexical_features("while ((x)) do a=*; done",
                                    SHELL_FEAT_LOOPS | SHELL_FEAT_ARITH,
                                    SHELL_FEAT_GLOBS, 0, 0);
  ok &=
      check_case_lexical_features("for ((i=0;i<3;i++)) do :; done",
                                  SHELL_FEAT_LOOPS | SHELL_FEAT_ARITH, 0, 0, 0);
  CHECK(ok);
  return true;
}

/* Unsupported command bodies still own their lexical assignment words. */
static bool coproc_assignment_extent(void) {
  static const char *const sources[] = {
      "coproc a[1|2]=x",       "coproc a[)]=x",
      "coproc a=(x)",          "coproc a[0]=1 [[ x ]]",
      "echo $(coproc a[)]=x)", "echo $(coproc a=(x) b[)]=x)"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ok &= check_case_lexical_features(
        sources[i], SHELL_FEAT_ARRAY | (i >= 4 ? SHELL_FEAT_SUBSHELL : 0),
        SHELL_FEAT_PIPELINE | SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GROUP |
            SHELL_FEAT_GLOBS,
        0, 0);
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, sources[i], strlen(sources[i]), NULL));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(shell_tokenizer_next(&state, &token));
    ok &= token.type ==
          (i >= 4 ? SHELL_TOKEN_SUBSHELL : SHELL_TOKEN_ARRAY_ASSIGNMENT);
    if (i >= 4)
      ok &= token.position + token.length == strlen(sources[i]);
  }
  ok &= strict_tokenizer_status("coproc a=1 { :; }", SHELL_EPARSE);
  ok &= strict_tokenizer_status("coproc a[0]=1 { :; }", SHELL_EPARSE);
  CHECK(ok);
  return true;
}

static bool command_body_conditional_token(void) {
  static const char *const sources[] = {"coproc [[ x ]]", "coproc W [[ x ]]",
                                        "function f [[ x ]]",
                                        "coproc W \\\n[[ -n x ]]"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ok &= check_case_lexical_features(sources[i], SHELL_FEAT_CONDITIONALS,
                                      SHELL_FEAT_GROUP, 0, 0);
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, sources[i], strlen(sources[i]), NULL));
    bool found = false;
    while (shell_tokenizer_next(&state, &token)) {
      if (token.type == SHELL_TOKEN_CONDITIONAL_COMMAND) {
        found = true;
        ok &= token.start == strstr(sources[i], "[[") &&
              token.position + token.length == strlen(sources[i]);
      }
    }
    ok &= found;
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(sources[i], strlen(sources[i]), &commands,
                                  &count) == SHELL_TOKENIZE_OK);
    bool conditional = false;
    for (size_t j = 0; j < count; ++j)
      conditional |= commands[j].has_conditionals;
    shell_commands_free(commands, count);
    ok &= conditional;
  }
  ok &= check_case_lexical_features("coproc a=1 [[ x ]]", 0,
                                    SHELL_FEAT_CONDITIONALS, 0, 0);
  ok &= check_case_lexical_features("echo coproc '[[ x ]]'", 0,
                                    SHELL_FEAT_CONDITIONALS, 0, 0);
  CHECK(ok);
  return true;
}

static bool command_body_arithmetic_token(void) {
  static const char *const sources[] = {
      "coproc ((x<(1<<2)))", "coproc W ((x|1))", "function f ((x&1))"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ok &= check_case_lexical_features(
        sources[i], SHELL_FEAT_ARITH,
        SHELL_FEAT_GROUP | SHELL_FEAT_HEREDOC | SHELL_FEAT_PROCESS_SUB |
            SHELL_FEAT_BACKGROUND | SHELL_FEAT_PIPELINE,
        0, 0);
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, sources[i], strlen(sources[i]), NULL));
    bool found = false;
    while (shell_tokenizer_next(&state, &token)) {
      if (token.type == SHELL_TOKEN_ARITHMETIC_COMMAND) {
        found = true;
        ok &= token.start == strstr(sources[i], "((") &&
              token.position + token.length == strlen(sources[i]);
      }
    }
    ok &= found;
  }
  ok &= strict_tokenizer_status("coproc W ((x + $(|)))", SHELL_EPARSE);
  CHECK(ok);
  return true;
}

static bool command_body_group_ownership(void) {
  static const char *const sources[] = {"coproc W { :; }", "coproc W ( : )",
                                        "function f { :; }",
                                        "coproc W if :; then :; fi"};
  static const uint8_t kinds[] = {SHELL_GROUP_BRACE, SHELL_GROUP_SUBSHELL,
                                  SHELL_GROUP_BRACE, SHELL_GROUP_IF};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ok &= check_case_lexical_features(
        sources[i], SHELL_FEAT_GROUP | (i == 3 ? SHELL_FEAT_IF : 0), 0, 0, 0);
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, sources[i], strlen(sources[i]), NULL));
    bool found = false;
    while (shell_tokenizer_next(&state, &token)) {
      if (token.length == 1 && token.start[0] == ':') {
        found = true;
        ok &= token.group_depth == 1 && token.group_kinds == kinds[i];
      }
    }
    ok &= found;
  }
  ok &= strict_tokenizer_status("coproc W ( )", SHELL_EPARSE);
  ok &= strict_tokenizer_status("coproc W { ; }", SHELL_EPARSE);
  ok &= strict_tokenizer_status("coproc W case x in (do) :;; (done) :;; esac",
                                SHELL_OK);
  CHECK(ok);
  return true;
}

static bool coproc_assignment_pathname_roles(void) {
  bool ok =
      check_case_lexical_features("coproc a=*", 0, SHELL_FEAT_GLOBS, 0, 0);
  ok &= check_case_lexical_features("coproc W while :; do a=*; done",
                                    SHELL_FEAT_LOOPS, SHELL_FEAT_GLOBS, 0, 0);
  ok &=
      check_case_lexical_features("coproc echo a=*", SHELL_FEAT_GLOBS, 0, 1, 0);
  ok &=
      check_case_lexical_features("coproc W while :; do echo *; done",
                                  SHELL_FEAT_LOOPS | SHELL_FEAT_GLOBS, 0, 1, 0);
  CHECK(ok);
  return true;
}

static bool nested_keyword_function_case_extent(void) {
  static const char *const sources[] = {
      "echo $(function f case x in x) :;; esac)",
      "echo <(function f case x in x) :;; esac)",
      "echo $(function f() case x in (x) :;; esac)"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ok &= check_case_lexical_features(
        sources[i],
        SHELL_FEAT_CASE |
            (i == 1 ? SHELL_FEAT_PROCESS_SUB : SHELL_FEAT_SUBSHELL),
        0, 0, 0);
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, sources[i], strlen(sources[i]), NULL));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(shell_tokenizer_next(&state, &token));
    ok &= token.type ==
              (i == 1 ? SHELL_TOKEN_PROCESS_SUB : SHELL_TOKEN_SUBSHELL) &&
          token.position + token.length == strlen(sources[i]);
  }
  CHECK(ok);
  return true;
}

static bool keyword_function_document_ownership(void) {
  static const char *const sources[] = {
      "cat <<E; function f case x in (a[) :;; esac\n)\nE",
      "function f case x in (a[) :;; esac; cat <<E\n* & |\nE"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    ok &= shell_tokenizer_complete_syntax_valid(sources[i], strlen(sources[i]));
    ok &= check_case_lexical_features(
        sources[i], SHELL_FEAT_HEREDOC | SHELL_FEAT_CASE,
        SHELL_FEAT_BACKGROUND | SHELL_FEAT_PIPELINE | SHELL_FEAT_GLOBS, 0, 0);
  }
  CHECK(ok);
  return true;
}

static bool compound_coproc_continues_validation(void) {
  bool ok = strict_tokenizer_status(
      "coproc case x in x) :;; esac; while :; do :", SHELL_EPARSE);
  ok &= strict_tokenizer_status(
      "coproc case x in x) :;; esac; while :; do :; done", SHELL_OK);
  ok &= strict_tokenizer_status("while :; do coproc { :; }; done", SHELL_OK);
  ok &= strict_tokenizer_status("while :; do coproc { :; }", SHELL_EPARSE);
  CHECK(ok);
  return true;
}

static bool loop_marker_group_ownership(void) {
  static const char *const invalid[] = {
      "while :; do ( :; done )", "( while :; do :; ) done",
      "while :; do { :; done; }", "while :; do if :; then :; done; fi"};
  static const char *const valid[] = {"while :; do (while :; do :; done); done",
                                      "while :; do if :; then :; fi; done",
                                      "while :; do case x in x) :;; esac; done",
                                      "while :; do { :; }; done"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i)
    ok &= strict_tokenizer_status(invalid[i], SHELL_EPARSE);
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); ++i)
    ok &= strict_tokenizer_status(valid[i], SHELL_OK);
  CHECK(ok);
  return true;
}

static bool unsupported_control_operator_chain(void) {
  static const char *const invalid[] = {
      "while :; do :; done; | :", "| :; while :; do :; done",
      "while :; do : |; done", "while :; do : &&; done",
      "while :; do : | | :; done"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i)
    ok &= strict_tokenizer_status(invalid[i], SHELL_EPARSE);
  ok &= strict_tokenizer_status("while :; do : | # continuation\n :; done",
                                SHELL_OK);
  ok &= strict_tokenizer_status("while :; do : &&\n :; done", SHELL_OK);
  ok &= strict_tokenizer_status("coproc W case x in a|b) :;; esac", SHELL_OK);
  CHECK(ok);
  return true;
}

/* Check both the strict tokenizer contract and its public fast-parser
 * consumer. Unsupported semantics are not permission to accept invalid
 * surrounding list structure. */
static bool strict_lexical_cases(const char *const *sources, size_t count,
                                 shell_error_t expected) {
  bool ok = true;
  for (size_t i = 0; i < count; ++i) {
    shell_error_t status =
        shell_tokenizer_syntax_status(sources[i], strlen(sources[i]), true);
    if (status != expected)
      fprintf(stderr, "strict lexical status %d, wanted %d: %s\n", status,
              expected, sources[i]);
    ok &= status == expected;
    ok &= strict_tokenizer_status(sources[i], expected);
  }
  return ok;
}

static bool function_declaration_continues_validation(void) {
  static const char *const invalid[] = {
      "function f while :; do :",      "function f { :; }; while :; do :",
      "f() [[ x ]]; while :; do :",    "function f { :; }; function g",
      "while :; do function f { :; }", "echo $(function f while :; do :)",
  };
  static const char *const valid[] = {
      "function f while :; do :; done",
      "function f { :; }; while :; do :; done",
      "f() [[ x ]]; while :; do :; done",
      "function f { :; }; function g { :; }",
      "while :; do function f { :; }; done",
      "echo $(function f while :; do :; done)",
  };
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  CHECK(ok);
  return true;
}

/* The keyword spelling accepts a shell WORD, not merely an identifier.
 * Conversely, an assignment word cannot introduce a shorthand declaration. */
static bool function_name_lexical_role(void) {
  static const char *const invalid[] = {
      "function 123 :",
      "function \"f\" :",
      "function $x :",
      "function ! :",
      "function >x",
      "function # comment",
      "function /f :",
      "echo $(function 123 :)",
      "case x in x) function 123 :;; esac",
      "f=1() ((1))",
      "x[1]=a() [[ a ]]",
      "x+=a() [[ a ]]",
  };
  static const char *const valid[] = {
      "function 123 { :; }",
      "function \"f\" { :; }",
      "function $x ( : )",
      "function ! [[ a ]]",
      "function /f ((1))",
      "function f=1 { :; }",
      "function x[1]=a [[ a ]]",
      "f\\=1() ((1))",
      "echo $(function 123 { :; })",
      "function 123() { :; }",
      "case x in x) function 123 { :; };; esac",
      "echo function 123 :",
      "echo 'function' >x",
  };
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  CHECK(ok);
  return true;
}

/* Empty declarator parentheses are permitted only after an eligible function
 * name, not after a reserved word introducing an executable list. */
static bool reserved_word_empty_group_validation(void) {
  static const char *const invalid[] = {
      "while :; do ( ); done",
      "while :; do if ( ) then :; fi; done",
      "while :; do if :; then :; else ( ); fi; done",
      "echo $(while :; do ( ); done)",
  };
  static const char *const valid[] = {
      "while :; do ( : ); done",
      "while :; do if ( : ) then :; fi; done",
      "while :; do if :; then :; else ( : ); fi; done",
      "f() [[ x ]]; while :; do :; done",
      "echo $(while :; do ( : ); done)",
  };
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  CHECK(ok);
  return true;
}

/* The modeled case grammar does not itself validate the full grammar of
 * unsupported control commands. A case must not terminate that validation. */
static bool case_control_continues_validation(void) {
  static const char *const invalid[] = {
      "case x in x) while done; esac",
      "case x in x) while :; done;; esac",
      "case x in x) while do :; done;; esac",
      "case x in x) while :; do done;; esac",
      "case x in x) while :; do :; do :; done;; esac",
      "case x in x) coproc;; esac",
      "case x in x) coproc coproc :;; esac",
      "case x in x) function f;; esac",
      "case x in x) function f :;; esac",
      "case x in x) :;; esac; while done",
      "case x in x) :;; esac; coproc",
      "case x in x) :;; esac; function f",
      "echo $(case x in x) while :; do done;; esac)",
      "echo $(case x in x) coproc;; esac)",
      "echo $(case x in x) function f;; esac)",
  };
  static const char *const valid[] = {
      "case x in x) while :; do :; done;; esac",
      "case x in x) until :; do :; done;; esac",
      "case x in x) for i; do :; done;; esac",
      "case x in x) while :; do echo do; done;; esac",
      "case x in x) coproc :;; esac",
      "case x in x) function f { :; };; esac",
      "case x in x) function f ( : );; esac",
      "case x in x) :;; esac; while :; do :; done",
      "case x in x) :;; esac; coproc :",
      "case x in x) :;; esac; function f { :; }",
      "case x in while|coproc|function|do|done) :;; esac",
      "echo $(case x in x) while :; do :; done;; esac)",
      "echo $(case x in x) coproc :;; esac)",
  };
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  CHECK(ok);
  return true;
}

static bool loop_case_arm_scope_validation(void) {
  static const char *const invalid[] = {
      "case x in x) while :; do :;; y) :; done;; esac",
      "case x in x) while :; do :;& y) :; done;; esac",
      "case x in x) while :; do :;;& y) :; done;; esac",
      "echo $(case x in x) while :; do :;; y) :; done;; esac)",
  };
  static const char *const valid[] = {
      "case x in x) while :; do :; done;; y) :;; esac",
      "case x in x) while :; do :; done;& y) :;; esac",
      "case x in x) while :; do :; done;;& y) :;; esac",
      "while :; do case x in x) :;; y) :;; esac; done",
      "while :; do case x in x) ;; y) :;; esac; done",
      "echo $(case x in x) while :; do :; done;; y) :;; esac)",
  };
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  CHECK(ok);
  return true;
}

static bool orphan_list_separator_validation(void) {
  static const char *const invalid[] = {
      "while :; do :; done; ; :",
      "while :; do :; done; & :",
      "; :; while :; do :; done",
      ": & & :; while :; do :; done",
      "coproc :; ;",
      "coproc :; &",
  };
  static const char *const valid[] = {
      "while :; do :; done; :",
      "while :; do :; done & :",
      "while :; do :; done;\n# comment\n\n:",
      "while :; do :; done; case x in x) ;; y) ;& esac",
      "while :; do :; done; echo \";\" \"&\"",
      "while :; do :; done; cat <<E\n; &\nE",
  };
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  CHECK(ok);
  return true;
}

static bool required_if_list_validation(void) {
  static const char *const invalid[] = {
      "while :; do :; done; if then :; fi",
      "if then :; fi; while :; do :; done",
      "while :; do :; done; if :; then fi",
      "coproc :; if :; then # empty\nfi",
      "while :; do if :; then :; else fi; done",
  };
  static const char *const valid[] = {
      "while :; do :; done; if :; then :; fi",
      "if :; then :; fi; while :; do :; done",
      "while :; do :; done; if >f; then >g; fi",
      "coproc :; if :; then # nonempty\n:; fi",
      "while :; do if :; then :; else :; fi; done",
      "while :; do :; done; if ( : ) then ( : ) fi",
  };
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  CHECK(ok);
  return true;
}

static bool required_structural_group_content(void) {
  static const char *const invalid[] = {
      "while :; do :; done; ( )",
      "while :; do :; done; { }",
      "coproc :; ( ; )",
      "coproc :; { ; }",
      "while :; do :; done; ( # empty\n)",
      "while :; do :; done; { # empty\n}",
  };
  static const char *const valid[] = {
      "while :; do :; done; ( : )",
      "while :; do :; done; { :; }",
      "coproc :; ( time : )",
      "coproc :; { >f; }",
      "while :; do :; done; ( # comment\n: )",
      "while :; do :; done; { # comment\n:; }",
      "while :; do :; done; cat <<E; (\n)\nE\n: )",
      "while :; do :; done; cat <<E; {\n}\nE\n:; }",
      "while :; do :; done; echo $()",
      "while :; do :; done; echo <()",
  };
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  CHECK(ok);
  return true;
}

static bool compound_tail_word_validation(void) {
  static const char *const invalid[] = {
      "while :; do :; done x",         "while :; do :; done > f x",
      "while :; do :; done; { :; } x", "while :; do :; done; ( : ) >f x",
      "function f { :; } junk",        "while :; do :; done done",
  };
  static const char *const valid[] = {
      "while :; do :; done >f",
      "while :; do :; done >\"$f\"suffix 2>&1",
      "while :; do :; done; { :; } >f; x",
      "while :; do :; done; ( : ) >f | x",
      "function f { :; }; junk",
      "while :; do while :; do :; done done",
  };
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  CHECK(ok);
  return true;
}

static bool list_loop_header_validation(void) {
  static const char *const invalid[] = {
      "for x foo; do :; done",     "for x in a | b; do :; done",
      "for x in a >b; do :; done", "for x in a & b; do :; done",
      "for x in a; :; do :; done", "select x in a | b; do :; done",
  };
  static const char *const valid[] = {
      "for x; do :; done",
      "for x do :; done",
      "for x in a b; do :; done",
      "for x in; do :; done",
      "select x in a b; do :; done",
      "for x in a \\| b; do :; done",
      "for x in $(echo hi) <(:); do :; done",
      "for x in a; # comment\ndo :; done",
      "for do in done; do :; done",
      "for ((i=1<<2;i<3;i++)); do :; done",
      "cat <<E; for x in a\n)\nE\ndo :; done",
  };
  static const char *const runtime_invalid_names[] = {
      "for \232; do :; done",
      "if :; then for f\232 in a; do :; done; fi",
      "for f'oo' in a; do :; done",
  };
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  size_t name_cases =
      sizeof(runtime_invalid_names) / sizeof(*runtime_invalid_names);
  ok &= strict_lexical_cases(runtime_invalid_names, name_cases, SHELL_OK);
  for (size_t i = 0; i < name_cases; ++i) {
    const char *source = runtime_invalid_names[i];
    size_t length = strlen(source);
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status =
        shell_tokenize_commands(source, length, &commands, &count);
    shell_commands_free(commands, count);
    CHECK(status == SHELL_TOKENIZE_OK);
    CHECK(shell_tokenizer_syntax_status(source, length, false) == SHELL_OK);
  }
  CHECK(ok);
  return true;
}

static bool for_list_spans(void) {
  static const char source[] =
      "echo 'for q in r; do :; done'; "
      "for f in /tmp/divrr_baseline.log /tmp/divrr_fixed.log; do "
      "echo \"== $f\"; sed -n '/^failures:$/,$p' $f | grep -E \"^    [a-z]\" | "
      "sort -u; done >report";
  static const char tail[] =
      "echo \"== $f\"; sed -n '/^failures:$/,$p' $f | grep -E \"^    [a-z]\" | "
      "sort -u; ";
  shell_loop_span_t spans[2];
  size_t count;
  CHECK(shell_tokenizer_loop_spans(source, sizeof(source) - 1, spans, 2,
                                   &count) == SHELL_OK);
  CHECK(count == 1);
  CHECK(spans[0].literal && spans[0].literal_word_count == 2);
  CHECK(source + spans[0].start == strstr(source, "for f"));
  CHECK(source + spans[0].name_start == strstr(source, "f in"));
  CHECK(spans[0].name_end == spans[0].name_start + 1);
  CHECK(source + spans[0].words_start == strstr(source, " /tmp"));
  CHECK(source + spans[0].words_end == strstr(source, "; do echo"));
  CHECK(spans[0].body_end - spans[0].body_start == sizeof(tail));
  CHECK(source[spans[0].body_start] == ' ');
  CHECK(memcmp(source + spans[0].body_start + 1, tail, sizeof(tail) - 1) == 0);
  CHECK(source + spans[0].body_end == strstr(source, "done >report"));
  CHECK(source + spans[0].end == strstr(source, " >report"));

  static const char nested[] =
      "for o in a; do case x in x) for i in; do :; done;; esac; done";
  CHECK(shell_tokenizer_loop_spans(nested, sizeof(nested) - 1, spans, 2,
                                   &count) == SHELL_OK);
  CHECK(count == 2 && spans[0].start == 0);
  CHECK(spans[1].start > spans[0].body_start &&
        spans[1].end < spans[0].body_end);
  CHECK(spans[1].words_start == spans[1].words_end);
  CHECK(spans[1].literal && spans[1].literal_word_count == 0);
  CHECK(shell_tokenizer_loop_spans(nested, sizeof(nested) - 1, spans, 1,
                                   &count) == SHELL_ETRUNC);
  CHECK(count == 0);

  static const char other[] =
      "echo $(for x in a; do :; done); "
      "for ((i=0;i<2;++i)); do :; done; select x in y; do :; done";
  CHECK(shell_tokenizer_loop_spans(other, sizeof(other) - 1, NULL, 0, &count) ==
        SHELL_OK);
  CHECK(count == 0);

  /* An omitted in clause still yields a nonliteral span without words. */
  static const char implicit[] = "for x; do :; done";
  CHECK(shell_tokenizer_loop_spans(implicit, sizeof(implicit) - 1, spans, 1,
                                   &count) == SHELL_OK);
  CHECK(count == 1 && spans[0].kind == SHELL_LOOP_FOR_LIST &&
        !spans[0].words_start && !spans[0].literal);
  CHECK(shell_tokenizer_loop_spans(implicit, sizeof(implicit) - 1, NULL, 0,
                                   &count) == SHELL_ETRUNC);

  static const char literal[] =
      "for fo\\\no\nin do done '' \"*\" \\? a#b x\\ y # comment\n"
      "do :; done";
  CHECK(shell_tokenizer_loop_spans(literal, sizeof(literal) - 1, spans, 2,
                                   &count) == SHELL_OK);
  CHECK(count == 1 && spans[0].literal && spans[0].literal_word_count == 7);
  CHECK(literal + spans[0].name_start == strstr(literal, "fo\\\no"));
  CHECK(literal + spans[0].name_end == strstr(literal, "\nin"));

  static const char *const expanded[] = {
      "for x in pre\"$v\"; do :; done",  "for x in x=~; do :; done",
      "for x in a*; do :; done",         "for x in {a,b}; do :; done",
      "for x in $(echo hi); do :; done", "for x in <(:); do :; done",
  };
  for (size_t i = 0; i < sizeof(expanded) / sizeof(*expanded); ++i) {
    CHECK(shell_tokenizer_loop_spans(expanded[i], strlen(expanded[i]), spans, 2,
                                     &count) == SHELL_OK);
    CHECK(count == 1 && !spans[0].literal);
  }

  static const char unfinished[] = "for x in a; do :";
  CHECK(shell_tokenizer_loop_spans(unfinished, sizeof(unfinished) - 1, spans, 2,
                                   &count) == SHELL_EPARSE);
  CHECK(count == 0);
  return true;
}

static bool quoted_backtick_brace_dispatch(void) {
  static const char *const valid[] = {
      "echo \"`{ :; }`\"",  "echo \"`{ :; }`x\"; :", "echo \"`{ :; } `\"",
      "echo \"` { :; }`\"", "echo \"${x:-{}}\"; :",  "echo \"`echo x`\"",
  };
  bool ok =
      strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  /* A complete quoted word must not swallow a following list. */
  const char *source = "echo \"`{ :; }`x\"; :";
  shell_tokenizer_state_t state;
  shell_token_t token;
  bool separator = false;
  ok &= shell_tokenizer_init(&state, source, strlen(source), NULL);
  while (shell_tokenizer_next(&state, &token))
    separator |= token.type == SHELL_TOKEN_SEMICOLON;
  ok &= separator && !state.in_quotes;
  CHECK(ok);
  return true;
}

static bool arithmetic_for_separator_count(void) {
  static const char *const invalid[] = {
      "for ((i=0)); do :; done",           "for ((i=0;i<2)); do :; done",
      "for ((i=0;i<2;i++;x)); do :; done", "for ((i=\";\";i<2)); do :; done",
      "echo $(for ((i=0)); do :; done)",
  };
  static const char *const valid[] = {
      "for ((;;)); do :; done",
      "for ((i=0;i<2;i++)); do :; done",
      "for ((i=$(printf \";\");i<3;i++)); do :; done",
      "for ((i=\";\";i<3;i++)); do :; done",
      "for ((i=${x:-;};i<3;i++)); do :; done",
      "for ((i=1\\;2;i<3;i++)); do :; done",
      "for ((i=(1;2);i<3)); do :; done",
      "for ((i=a[1;2];i<3)); do :; done",
      "echo $(for ((;;)); do :; done)",
  };
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  CHECK(ok);
  return true;
}

static bool case_arm_compound_scope(void) {
  static const char *const invalid[] = {
      "while :; do :; done; case x in x) ( :;; y) : );; esac",
      "while :; do :; done; case x in x) { :;; y) :; };; esac",
      ("echo $(while :; do :; done; case x in x) if :; then :;; y) :; fi;; "
       "esac)"),
      "while :; do :; done; case x in x) { :;& y) :; };; esac",
      "while :; do :; done; case x in x) { :;;& y) :; };; esac",
  };
  static const char *const valid[] = {
      "while :; do :; done; case x in x) ( : );; y) :;; esac",
      "while :; do :; done; case x in x) { :; };; y) :;; esac",
      "echo $(while :; do :; done; case x in x) if :; then :; fi;; y) :;; "
      "esac)",
      "echo $(while :; do :; done; if :; then case x in x) :;; y) :;; esac; "
      "fi)",
  };
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  CHECK(ok);
  return true;
}

static bool modifier_only_binary_operand(void) {
  static const char *const invalid[] = {
      "while :; do :; done; time | :",
      "while :; do :; done; time -p | :",
      "while :; do :; done; time -- | :",
      "while :; do :; done; time ! | :",
      "while :; do :; done; time && :",
      "while :; do :; done; time || :",
      "while :; do :; done; ! | :",
      "while :; do :; done; ! && :",
      "echo $(while :; do :; done; time | :)",
  };
  static const char *const valid[] = {
      "while :; do :; done; time ; :",
      "while :; do :; done; time : | :",
      "while :; do :; done; time -p : && :",
      "while :; do :; done; : | time",
      "while :; do :; done; : | time -p",
      "while :; do :; done; echo time | :",
      "while :; do :; done; \"time\" | :",
      "while :; do :; done; time a=1 | :",
      "while :; do :; done; time >f | :",
      "while :; do :; done; time ! : | :",
      "while :; do :; done; time # comment\n:",
  };
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  CHECK(ok);
  return true;
}

static bool conditional_marker_order(void) {
  static const char *const invalid[] = {
      "echo $(while :; do :; done; if :; fi)",
      "echo $(while :; do :; done; if :; else :; fi)",
      "echo $(while :; do :; done; if :; then :; then :; fi)",
      "echo $(while :; do :; done; if :; then :; else :; elif :; then :; fi)",
      "echo $(while :; do :; done; if :; then :; else :; else :; fi)",
      "echo $(while :; do :; done; if :; then :)",
      "echo $(while :; do :; done; then :)",
      "echo $(while :; do :; done; fi)",
  };
  static const char *const valid[] = {
      "echo $(while :; do :; done; if :; then :; fi)",
      "echo $(while :; do :; done; if :; then :; elif :; then :; else :; fi)",
      "echo $(while :; do :; done; if :; then if :; then :; fi; fi)",
      "echo $(while :; do :; done; if :; then echo then else fi; fi)",
      "echo $(while :; do :; done; if :; then >f; fi)",
      ("echo $(while :; do :; done; if :; then :; elif :; then :; elif :; then "
       ":; fi)"),
      "echo $(while :; do :; done; for then in a; do :; done)",
  };
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  CHECK(ok);
  return true;
}

static bool conditional_marker_scope(void) {
  static const char *const invalid[] = {
      "echo $(while :; do :; done; if :; then ( :; fi ))",
      "echo $(while :; do :; done; if :; then { :; fi; })",
      "echo $(while :; do :; done; ( if :; then :; ) fi)",
      "echo $(while :; do :; done; { if :; then :; } fi)",
      "echo $(while :; do :; done; if :; then case x in x) :; fi;; esac)",
  };
  static const char *const valid[] = {
      "echo $(while :; do :; done; if :; then ( : ); fi)",
      "echo $(while :; do :; done; if :; then { :; }; fi)",
      "echo $(while :; do :; done; ( if :; then :; fi ))",
      "echo $(while :; do :; done; { if :; then :; fi; })",
      "echo $(while :; do :; done; if :; then case x in x) :;; esac; fi)",
      "echo $(while :; do :; done; case x in x) if :; then :; fi;; esac)",
  };
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  CHECK(ok);
  return true;
}

static bool mixed_group_delimiter_order(void) {
  static const char *const invalid[] = {
      "echo $(while :; do :; done; ( { :; ) })",
      "echo $(while :; do :; done; { ( :; } ))",
  };
  static const char *const valid[] = {
      "echo $(while :; do :; done; ( { :; } ))",
      "echo $(while :; do :; done; { ( : ); })",
      "echo $(while :; do :; done; f() { :; })",
      "echo $(while :; do :; done; f() ( : ))",
      "echo $(while :; do :; done; echo \"( }\")",
      "echo $(while :; do :; done; cat <<E\n{ )\nE\n)",
  };
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  CHECK(ok);
  return true;
}

static bool pending_conditional_operand(void) {
  static const char *const invalid[] = {
      "while :; do if : | then :; fi; done",
      "while :; do if :; then : | fi; done",
      "echo $(while :; do :; done; if :; then : && fi)",
      "echo $(while :; do :; done; if :; then : | else :; fi)",
      "echo $(while :; do :; done; if :; then : || elif :; then :; fi)",
      "while :; do if : | # continuation\nthen :; fi; done",
  };
  static const char *const valid[] = {
      "while :; do if : | :; then :; fi; done",
      "while :; do if :; then : && :; fi; done",
      "echo $(while :; do :; done; if :; then : |\n:; fi)",
      "while :; do if :; then echo then; else echo fi; fi; done",
  };
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  CHECK(ok);
  return true;
}

static bool pending_loop_operand(void) {
  static const char *const invalid[] = {
      "while : | do :; done",
      "while :; do : | done",
      "while :; do : && done",
      "until : || do :; done",
      "echo $(while :; do : | # continuation\ndone)",
  };
  static const char *const valid[] = {
      "while : | :; do :; done",          "while :; do : && :; done",
      "echo $(while :; do : |\n:; done)", "while :; do echo done; done",
      "while :; do : | echo do; done",
  };
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  CHECK(ok);
  return true;
}

static bool pending_pipe_negation_role(void) {
  static const char *const invalid[] = {
      "echo $(while :; do :; done; : | ! :)",
      "echo $(while :; do :; done; : |\n! :)",
      "echo $(while :; do :; done; : |& ! :)",
      "echo $(while :; do :; done; : | # continuation\n! :)",
      "while :; do :; done; : | ! :",
  };
  static const char *const valid[] = {
      "echo $(while :; do :; done; : || ! :)",
      "echo $(while :; do :; done; : | !word)",
      "echo $(while :; do :; done; : | '!')",
      "echo $(while :; do :; done; : | ( ! : ))",
      "echo $(while :; do :; done; : |& echo !)",
  };
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  CHECK(ok);
  return true;
}

static bool pending_pipe_time_role(void) {
  static const char *const invalid[] = {
      "echo $(while :; do :; done; : |\n\ntime :)",
      "echo $(while :; do :; done; : |&\ntime :)",
      "echo $(while :; do :; done; : | # continuation\n\ntime :)",
  };
  static const char *const valid[] = {
      "echo $(while :; do :; done; : | time :)",
      "echo $(while :; do :; done; : |\ntime :)",
      "echo $(while :; do :; done; : | \\\n time :)",
      "echo $(while :; do :; done; : |\n\n\"time\" :)",
      "echo $(while :; do :; done; : || time :)",
  };
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  CHECK(ok);
  return true;
}

static bool simple_command_group_boundary(void) {
  static const char *const invalid[] = {
      "echo $(while :; do :; done; echo ( : ))",
      "echo $(while :; do :; done; x=1 ( : ))",
      "echo $(while :; do :; done; >f ( : ))",
      "while :; do echo ( : ); done",
      "while :; do :; done; echo (:)",
  };
  static const char *const valid[] = {
      "echo $(while :; do :; done; echo \"( : )\")",
      "echo $(while :; do :; done; ( : ))",
      "while :; do : | ( : ); done",
      "while :; do time ( : ); done",
      "while :; do function f ( : ); done",
      "while :; do a=(x y); done",
      "coproc W declare a=(x)#foo",
  };
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  CHECK(ok);
  return true;
}

static bool orphan_brace_word_role(void) {
  static const char *const invalid[] = {
      "echo $(while :; do :; done; })",
      "while :; do :; done; }",
      "echo $(while :; do }; done)",
      "echo $(while :; do :; done; : | })",
  };
  static const char *const valid[] = {
      "while :; do :; done; echo }",
      "while :; do :; done; echo > }",
      "while :; do :; done; ( echo } )",
      "while :; do :; done; echo \"}\"",
      "while :; do :; done; \\}",
      "while :; do :; done; }x",
      "while :; do { :; }; done",
      "while :; do case x in }) :;; esac; done",
  };
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  CHECK(ok);
  return true;
}

static bool implicit_prefix_closer(void) {
  static const char *const invalid[] = {
      "echo $(while :; do :; done; time)",
      "echo $(while :; do :; done; time -p)",
      "echo $(while :; do :; done; time !)",
      "echo $(while :; do :; done; !)",
      "while :; do :; done; ( time )",
      "while :; do time done",
      "echo <(while :; do :; done; time)",
  };
  static const char *const valid[] = {
      "while :; do :; done; time",
      "echo $(while :; do :; done; time;)",
      "echo `while :; do :; done; time`",
      "while :; do :; done; { time; }",
      "while :; do time; done",
      "echo $(while :; do :; done; time ! :)",
      "while :; do :; done; ( time; )",
      "while :; do !; done",
  };
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  CHECK(ok);
  return true;
}

/* The control-syntax fallback can admit a modifier-only pipeline that the
 * modeled list grammar does not support. Diagnostic records must still keep
 * its raw newline separate from the next command's pipeline. */
static bool diagnostic_negation_newline_boundary(void) {
  static const struct {
    const char *source;
    unsigned negations;
    unsigned next_negations;
    bool continued;
  } cases[] = {
      {"while :; do :; done; !\nMARK", 1, 0, false},
      {"while :; do ! \nMARK; done", 1, 0, false},
      {"until :; do ! # note\nMARK; done", 1, 0, false},
      {"for i in x; do ! !\nMARK; done", 2, 0, false},
      {"select i in x; do !\nMARK; done", 1, 0, false},
      {"!\nMARK; while :; do :; done", 1, 0, false},
      {"function f { :; }; !\nMARK", 1, 0, false},
      {"f() { :; }; ! # note\nMARK", 1, 0, false},
      {"coproc :; !\nMARK", 1, 0, false},
      {"while :; do !\n! MARK; done", 1, 1, false},
      {"while :; do ! \\\nMARK; done", 1, 1, true},
      {"while :; do ! MARK; done", 1, 1, true},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    const char *source = cases[i].source;
    const char *marker = strstr(source, "MARK");
    const char *bang = strchr(source, '!');
    CHECK(marker && bang);
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status =
        shell_tokenize_commands(source, strlen(source), &commands, &count);
    size_t owner = count, next = count;
    bool newline = false;
    for (size_t j = 0; j < count; ++j) {
      for (size_t k = 0; k < commands[j].token_count; ++k) {
        const shell_token_t *token = &commands[j].tokens[k];
        if (token->start == bang && token->type == SHELL_TOKEN_PIPE_NEGATE)
          owner = j;
        if (token->start == marker && token->length == 4)
          next = j;
        if (owner == j && token->type == SHELL_TOKEN_SEMICOLON &&
            token->length == 1 && token->start[0] == '\n' &&
            token->start < marker)
          newline = true;
      }
    }
    bool ok =
        status == SHELL_TOKENIZE_OK && owner < count && next < count &&
        commands[owner].pipeline_negation_count == cases[i].negations &&
        commands[next].pipeline_negation_count == cases[i].next_negations &&
        commands[next].pipeline_negated ==
            ((cases[i].next_negations & 1u) != 0) &&
        (cases[i].continued ? owner == next && !newline
                            : owner < next && newline);
    shell_commands_free(commands, count);
    if (!ok)
      fprintf(stderr, "diagnostic negation boundary: %s\n", source);
    CHECK(ok);
  }
  return true;
}

static bool empty_case_with_loop(void) {
  static const char *const valid[] = {
      "while :; do case x in esac; done",
      "for x in a; do case x in esac; done",
      "echo $(while :; do :; done; case x in esac)",
      "while :; do case esac in esac; done",
      "while :; do case x in # no arms\nesac; done",
      "while :; do case x in x) :;; esac done",
  };
  bool ok =
      strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  CHECK(ok);
  return true;
}

static bool case_pattern_control_word_role(void) {
  static const char *const valid[] = {
      "while :; do case x in do) :;; done) :;; esac; done",
      "while :; do case x in done) :;; esac; done",
      "while :; do case x in do|done) :;; esac; done",
      "echo $(while :; do case x in done) :;; esac; done)",
      "while :; do case x in then) :;; esac; done",
      "while :; do case x in (then) :;; esac; done",
      "while :; do case x in in) :;; esac; done",
      "while :; do case x in (done) :;; esac; done",
  };
  bool ok =
      strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  CHECK(ok);
  return true;
}

/* The persistent subscript index belongs to the original source allocation.
 * Diagnostic rendering must never scan an owned copy against that index.
 * Exercise exact-length allocations, including the spilled array index and
 * an embedded parameter replacement next to a nested literal backslash-LF. */
static bool transform_source_owned_boundaries(void) {
  static const struct {
    const char *source, *display;
    bool complete_supported;
  } cases[] = {
      {"echo \"$(a[[[[[[[[[0]]]]]]]]] x; echo 'x\\\ny')\"",
       "echo \"$(a[[[[[[[[[0]]]]]]]]] x; echo 'x\\\ny')\"", true},
      {"echo \"$x$(a[[[[[[[[[0]]]]]]]]] x; echo 'x\\\ny')\\\n-tail\"",
       "echo \"VAR_VALUE$(a[[[[[[[[[0]]]]]]]]] x; echo 'x\\\ny')-tail\"", true},
      {"echo \"$(a[[[[[[[[[0]]]]]]]]]=x :; echo 'x\\\ny')\"",
       "echo \"$(a[[[[[[[[[0]]]]]]]]]=x :; echo 'x\\\ny')\"", false},
      {"echo \"$(a[0] x; echo 'x\\\ny')\"", "echo \"$(a[0] x; echo 'x\\\ny')\"",
       true},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    size_t length = strlen(cases[i].source);
    char *source = malloc(length);
    CHECK(source != NULL);
    memcpy(source, cases[i].source, length);
    shell_command_t *commands = NULL;
    size_t count = 0;
    bool tokenized = shell_tokenize_commands(source, length, &commands,
                                             &count) == SHELL_TOKENIZE_OK &&
                     count == 1;
    shell_transformed_command_t *transformed = NULL;
    bool matches = tokenized &&
                   shell_transform_command(commands, NULL, &transformed) ==
                       SHELL_TRANSFORM_OK &&
                   transformed != NULL &&
                   strcmp(transformed->display_text, cases[i].display) == 0;
    shell_transformed_command_free(transformed);
    shell_commands_free(commands, count);
    if (cases[i].complete_supported) {
      shell_transformed_command_t **all = NULL;
      count = 0;
      matches = matches &&
                shell_transform_command_line(source, length, NULL, &all,
                                             &count) == SHELL_TRANSFORM_OK &&
                count == 1 &&
                strcmp(all[0]->display_text, cases[i].display) == 0;
      shell_transformed_command_list_free(all, count);
    }
    free(source);
    if (!matches)
      fprintf(stderr, "transform owned-source fixture %zu\n", i);
    CHECK(matches);
  }
  return true;
}

/* An owned case terminator still cannot be a missing redirect's operand. */
static bool case_terminator_redirect_operand(void) {
  static const char *const invalid[] = {
      "echo $(while :; do :; done; case x in x) >;; esac)",
      "echo $(while :; do :; done; case x in x) : >&;& esac)",
      "echo $(while :; do case x in x) : <<<;;& y) :;; esac; done)",
      "while :; do :; done; case x in x) >;; esac",
  };
  static const char *const valid[] = {
      "echo $(while :; do :; done; case x in x) >f;; esac)",
      "echo $(while :; do :; done; case x in x) : >';&';& esac)",
      "echo $(while :; do case x in x) : <<<'x';;& y) :;; esac; done)",
      "while :; do :; done; case x in x) >\\;\\;;; esac",
  };
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  CHECK(ok);
  return true;
}

static bool list_loop_multiline_in(void) {
  static const char *const valid[] = {
      "for x\nin a; do :; done",          "select x\nin a; do :; done",
      "for x # header\nin a; do :; done", "for x\n\nin *; do :; done",
      "echo $(for x\nin a; do :; done)",  "for x\nin; do :; done",
  };
  static const char *const invalid[] = {
      "for x;\nin a; do :; done",
      "while :; in a; do :; done",
      "for x\nin a; in b; do :; done",
      "for x\nin a; do in a; done",
  };
  bool ok =
      strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  ok &= strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                             SHELL_EPARSE);
  CHECK(ok);
  return true;
}

static bool coproc_initial_reserved_word(void) {
  static const char *const invalid[] = {
      "coproc coproc :",
      "coproc function f { :; }",
      "echo $(coproc coproc :)",
      "echo $(coproc function f { :; })",
  };
  static const char *const valid[] = {
      "coproc 'coproc' :",
      "coproc 'function' f",
      "coproc { coproc :; }",
      "coproc time :",
      "coproc W case x in x) :;; esac",
      "coproc W [[ x ]]",
  };
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  CHECK(ok);
  return true;
}

static bool coproc_second_reserved_word(void) {
  static const char *const invalid[] = {
      "coproc W ! :",  "coproc W coproc :", "coproc : function",
      "coproc : then", "coproc : done",     "echo $(coproc W ! :)",
  };
  static const char *const valid[] = {
      "coproc W '!':",       "coproc W !word",
      "coproc : 'function'", "coproc : 'then'",
      "coproc W time :",     "coproc a=1 !",
      "coproc >f !",         "coproc W if :; then :; fi",
  };
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  CHECK(ok);
  return true;
}

static bool compound_loop_condition_ranges(void) {
  static const char *const valid[] = {
      "while (:) do :; done",
      "while { :; } do :; done",
      "while if :; then :; fi do :; done",
      "while case x in x) :;; esac do :; done",
      "until (:) do (:) done",
      "while (:) do a=*; done",
      "while (:) do a[1|2]=v; done",
      "while { :; } do a=*; done",
  };
  bool ok =
      strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); ++i)
    ok &= check_case_lexical_features(
        valid[i], SHELL_FEAT_LOOPS | SHELL_FEAT_GROUP,
        SHELL_FEAT_GLOBS | SHELL_FEAT_PIPELINE, 0, 0);
  CHECK(ok);
  return true;
}

static bool short_loop_header_range_retained(void) {
  static const char *const valid[] = {
      "for x do (:) done",
      "for x do { :; } done",
      "for x do if :; then :; fi done",
      "select x do (:) done",
  };
  bool ok = true;
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); ++i) {
    ok &= check_case_lexical_features(
        valid[i], SHELL_FEAT_LOOPS | SHELL_FEAT_GROUP, 0, 0, 0);
    shell_parse_result_t result;
    shell_limits_t limits = SHELL_LIMITS_DEFAULT;
    limits.strict_mode = true;
    CHECK(shell_parse_fast(valid[i], strlen(valid[i]), &limits, &result) ==
          SHELL_OK);
    CHECK(result.count && result.cmds[0].start == 0);
    CHECK(result.group_count && result.groups[0].first_command > 0);
  }
  CHECK(ok);
  return true;
}

static bool coproc_declaration_array_token(void) {
  static const char *const valid[] = {
      "coproc W declare a=(x)#foo",
      "coproc W export a=(x)",
      "coproc \"W\" declare a=(x)",
      "coproc : local a=(x)",
  };
  bool ok = true;
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); ++i) {
    ok &= check_case_lexical_features(valid[i], SHELL_FEAT_ARRAY,
                                      SHELL_FEAT_GROUP, 0, 0);
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, valid[i], strlen(valid[i]), NULL));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(shell_tokenizer_next(&state, &token));
    ok &= token.type == SHELL_TOKEN_ARRAY_ASSIGNMENT;
  }
  ok &= check_case_lexical_features("echo $(coproc W declare a=(x)#foo)",
                                    SHELL_FEAT_ARRAY | SHELL_FEAT_SUBSHELL,
                                    SHELL_FEAT_GROUP, 0, 0);
  ok &= check_case_lexical_features("coproc W declare a=(*)",
                                    SHELL_FEAT_ARRAY | SHELL_FEAT_GLOBS,
                                    SHELL_FEAT_GROUP, 1, 0);
  CHECK(ok);
  return true;
}

static bool unauthorized_compound_assignment_group(void) {
  static const char *const invalid[] = {
      "echo $(while :; do :; done; : x=(a))",
      "echo $(while :; do :; done; > x=(a))",
      "echo $(while :; do :; done; echo declare a=(x))",
      "while :; do echo a=(x); done",
      "coproc W echo a=(x)",
  };
  static const char *const valid[] = {
      "echo $(while :; do :; done; x=1 a=(x))",
      "while :; do declare a=(x); done",
      "while :; do echo 'a=(x)'; done",
      "coproc W declare a=(x)#foo",
  };
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  CHECK(ok);
  return true;
}

static bool coproc_declaration_pathname_role(void) {
  static const char *const literal[] = {
      "coproc W declare a=*",        "coproc W declare a[0]=*",
      "coproc W export a=*",         "coproc W local a=@(x)",
      "coproc W readonly a=${v:-*}", "coproc \"W\" typeset a=*",
  };
  static const char *const patterns[] = {
      "coproc W echo a=*",
      "coproc W \"declare\" a=*",
      "coproc W declare a=$(echo *)",
      "coproc * declare a=*",
      "coproc ${v:-*} declare a=*",
      "coproc @(a) declare a=*",
  };
  bool ok = true;
  for (size_t i = 0; i < sizeof(literal) / sizeof(*literal); ++i)
    ok &= check_case_lexical_features(
        literal[i], 0, SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB, 0, 0);
  for (size_t i = 0; i < sizeof(patterns) / sizeof(*patterns); ++i)
    ok &= check_case_lexical_features(
        patterns[i], i == 5 ? SHELL_FEAT_EXTGLOB : SHELL_FEAT_GLOBS, 0, 1, 0);
  CHECK(ok);
  return true;
}

/* Conditional framing must run before rebasing token views to owned storage:
 * the active subscript index still belongs to the exact-length source.  The
 * published expression and operand must instead borrow the retained copy. */
static bool processor_source_owned_conditional(void) {
  static const char *const operands[] = {
      "\"$(a[[[[[[[[[0]]]]]]]]] x; echo x)\"",
      "\"$(a[0] x; echo x)\"",
  };
  for (size_t i = 0; i < sizeof(operands) / sizeof(*operands); ++i) {
    for (unsigned structured = 0; structured < 2; ++structured) {
      char text[128];
      int n = snprintf(text, sizeof(text), ":; [[ %s ]]", operands[i]);
      CHECK(n > 0 && (size_t)n < sizeof(text));
      size_t length = (size_t)n;
      char *source = malloc(length);
      CHECK(source != NULL);
      memcpy(source, text, length);
      shell_command_info_t *infos = NULL;
      size_t count = 0;
      shell_processed_commands_t processed = {0};
      shell_process_status_t status;
      if (structured) {
        status = shell_process_commands(source, length, NULL, &processed);
        infos = processed.commands;
        count = processed.command_count;
      } else {
        status = shell_process_command(source, length, NULL, &infos, &count);
      }
      free(source);
      CHECK(status == SHELL_PROCESS_OK && count == 2);
      const shell_command_info_t *info = &infos[1];
      CHECK(info->kind == SHELL_COMMAND_CONDITIONAL &&
            info->conditional_operand_count == 1 &&
            info->conditional_expression == info->original_command + 2 &&
            info->conditional_expression_length == strlen(operands[i]) + 2 &&
            info->conditional_operands[0] == info->original_command + 3 &&
            info->conditional_operand_lengths[0] == strlen(operands[i]) &&
            memcmp(info->conditional_operands[0], operands[i],
                   info->conditional_operand_lengths[0]) == 0);
      if (structured)
        shell_processed_commands_free(&processed);
      else
        shell_command_infos_free(infos, count);
    }
  }
  return true;
}

/* The iterator must leave comments invisible even while framing case data.
 * In particular, a comment cannot introduce a pending here-document. */
static bool audit_case_comment_boundaries(void) {
  static const char *const sources[] = {
      "case x in\n# <<EOF\n(a) :;; esac", "case x\n# <<EOF\nin (a) :;; esac",
      "case x in\n\\\n# <<EOF\n(a) :;; esac",
      "case x in (a) :;;\n# <<EOF\n(b) :;; esac"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    const char *source = sources[i];
    const char *comment = strchr(source, '#');
    size_t begin = (size_t)(comment - source);
    size_t end = (size_t)(strchr(comment, '\n') - source);
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, strlen(source), NULL));
    bool body = false, closer = false;
    while (shell_tokenizer_next(&state, &token)) {
      CHECK(token.position >= end || token.position + token.length <= begin);
      CHECK(token.type != SHELL_TOKEN_HEREDOC);
      body |= token.length == 1 && token.start[0] == ':';
      closer |= token.length == 4 && !memcmp(token.start, "esac", 4);
    }
    CHECK(body && closer && state.case_depth == 0 && !state.heredoc_error);
    CHECK(strict_tokenizer_status(source, SHELL_OK));
  }
  /* A hash within a pattern word is still data. */
  const char *source = "case x in a#b) :;; esac";
  shell_tokenizer_state_t state;
  shell_token_t token;
  bool literal = false;
  CHECK(shell_tokenizer_init(&state, source, strlen(source), NULL));
  while (shell_tokenizer_next(&state, &token))
    literal |= token.length == 3 && !memcmp(token.start, "a#b", 3);
  CHECK(literal);
  return true;
}

static bool audit_parameter_selector_escape_metadata(void) {
  static const struct {
    const char *word;
    bool escaped;
  } cases[] = {{"${a[0]\\\n}", true},   {"${a[0]\\\n:-x}", true},
               {"${a[0]\\\n@Q}", true}, {"${!a@\\\n}", true},
               {"${!a*\\\n}", true},    {"\"${a[0]\\\n}\"", true},
               {"${a[0]}", false},      {"${a[0\\\n]}", false},
               {"${!a@}", false}};
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    char source[128];
    int n = snprintf(source, sizeof(source), "echo %s", cases[i].word);
    CHECK(n > 0 && (size_t)n < sizeof(source));
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, (size_t)n, NULL));
    bool found = false;
    while (shell_tokenizer_next(&state, &token)) {
      if (token.position >= 5) {
        CHECK(!found && token.is_escaped == cases[i].escaped);
        found = true;
      }
    }
    CHECK(found);
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(source, (size_t)n, &commands, &count) ==
          SHELL_TOKENIZE_OK);
    bool ok = count == 1 && commands[0].token_count == 2 &&
              commands[0].tokens[1].is_escaped == cases[i].escaped;
    shell_commands_free(commands, count);
    CHECK(ok);
  }
  return true;
}

static bool audit_pid_replacement_globs(void) {
  CHECK(parameter_selector_features("${x/$${foo/bar*}", true));
  CHECK(parameter_selector_features("${x/$\\\n${foo/bar*}", true));
  CHECK(parameter_selector_features("${x/$${foo/bar'*'}", false));
  CHECK(parameter_selector_features("${x/$(echo a/b)*}", false));
  CHECK(parameter_selector_features("${x/$(echo a/b)/*}", true));
  return true;
}

static bool audit_keyword_function_names(void) {
  static const char *const sources[] = {
      "function \"f\" ((1<<2))", "function 1 [[ x ]]", "function - [[ x ]]",
      "function f [[ x ]]"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    const char *source = sources[i];
    shell_tokenizer_state_t state;
    shell_token_t token;
    shell_token_type_t expected =
        i ? SHELL_TOKEN_CONDITIONAL_COMMAND : SHELL_TOKEN_ARITHMETIC_COMMAND;
    CHECK(shell_tokenizer_init(&state, source, strlen(source), NULL));
    bool found = false;
    while (shell_tokenizer_next(&state, &token)) {
      CHECK(token.type != SHELL_TOKEN_HEREDOC);
      if (token.type == expected) {
        CHECK(token.position + token.length == strlen(source));
        found = true;
      }
    }
    CHECK(found && !state.heredoc_error);
    CHECK(check_case_lexical_features(
        source, i ? SHELL_FEAT_CONDITIONALS : SHELL_FEAT_ARITH,
        SHELL_FEAT_HEREDOC | SHELL_FEAT_PIPELINE, 0, 0));
    CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
          SHELL_SOURCE_UNSUPPORTED);
  }
  CHECK(strict_tokenizer_status("function { :; }", SHELL_EPARSE));
  return true;
}

static bool audit_logical_function_declarators(void) {
  static const char *const sources[] = {"f( ) [[ x ]]", "f ( ) [[ x ]]",
                                        "f(\\\n) [[ x ]]", "f() [[ x ]]",
                                        "function f ( ) [[ x ]]"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    CHECK(check_case_lexical_features(sources[i], SHELL_FEAT_CONDITIONALS, 0,
                                      -1, -1));
    CHECK(shell_parse_draft(sources[i], strlen(sources[i]), NULL, &draft) ==
          SHELL_SOURCE_UNSUPPORTED);
  }
  CHECK(strict_tokenizer_status("echo f ( )", SHELL_EPARSE));
  return true;
}

static bool audit_function_declarator_subshell_end(void) {
  static const char *const sources[] = {
      "(f() [[ x ]]; :)", "(function f() [[ x ]]; :)", "(f() ((1)); :)"};
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  shell_parse_result_t result;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    const char *source = sources[i];
    size_t length = strlen(source);
    CHECK(shell_parse_fast(source, length, &strict, &result) == SHELL_OK);
    CHECK(result.group_count == 1 &&
          result.groups[0].kind == SHELL_GROUP_SUBSHELL);
    CHECK(result.groups[0].start == 0 && result.groups[0].end == length);
    CHECK(result.count > 0);
    for (uint32_t j = 0; j < result.count; ++j)
      CHECK(result.cmds[j].group_depth == 1);
    const shell_range_t *last = &result.cmds[result.count - 1];
    CHECK(last->start == length - 2 && last->len == 1);
  }
  return true;
}

static bool audit_shorthand_function_body_boundary(void) {
  static const char *const sources[] = {"f() { :; }", "f() ( : )",
                                        "f() if :; then :; fi"};
  static const uint8_t kinds[] = {SHELL_GROUP_BRACE, SHELL_GROUP_SUBSHELL,
                                  SHELL_GROUP_IF};
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  shell_parse_result_t result;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    const char *source = sources[i];
    size_t length = strlen(source);
    CHECK(shell_parse_fast(source, length, &strict, &result) == SHELL_OK);
    CHECK(result.group_count == 1 && result.groups[0].kind == kinds[i]);
    CHECK(result.groups[0].start == 4 && result.groups[0].end == length);
    CHECK(shell_parse_draft(source, length, NULL, &draft) ==
          SHELL_SOURCE_UNSUPPORTED);
  }
  CHECK(strict_tokenizer_status("f() echo x", SHELL_EPARSE));
  return true;
}

static bool function_body_case_projection(void) {
  const char *source = "f() { case x in *) :;; esac; }";
  shell_command_t *commands = NULL;
  size_t count = 0;
  CHECK(shell_tokenize_commands(source, strlen(source), &commands, &count) ==
        SHELL_TOKENIZE_OK);
  size_t bodies = 0;
  bool retained_header = false;
  for (size_t i = 0; i < count; ++i)
    for (size_t j = 0; j < commands[i].token_count; ++j) {
      const shell_token_t *token = &commands[i].tokens[j];
      bodies += token->length == 1 && token->start[0] == ':';
      retained_header |= token->length == 4 && !memcmp(token->start, "case", 4);
    }
  shell_commands_free(commands, count);
  CHECK(bodies == 1 && !retained_header);
  return true;
}

static bool diagnostic_control_committed_errors(void) {
  static const char *const invalid[] = {
      "while :; do :; done; )",       "while :; do :; done; : ;;",
      "while :; do :; done; : ;&",    "while :; do :; done; : ;;&",
      "while :; do [[ x == ]]; done", "while :; do :; done; [[ x == ]] ",
      "while :; do :; done; ;",       "while :; do :; done; & :",
      "case x in x) : && ;; esac",    "case x in x|) : ;; esac",
      "case x in x) : ;; esac; | :",  "case x in x) : ;; esac; & :",
  };
  static const char *const retained[] = {
      "while :; do :; done",
      "while :; do :",
      "while :; do [[ x == y ]]; done",
      "while :; do case x in a|b) : ;; esac; done",
      "while :; do :; done; : & :",
      "while :; do :; done;\n:",
      "while :; do :; done; echo ')' ';;'",
      "case x in a|b) :;; esac",
      "case x in a|b) :;;",
      "case x in a|b) :",
      "case x in a|b",
      "case x in x) :;; esac; echo $(",
      "coproc W { :; }",
  };
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status = shell_tokenize_commands(
        invalid[i], strlen(invalid[i]), &commands, &count);
    bool cleared = !commands && !count;
    shell_commands_free(commands, count);
    if (status != SHELL_TOKENIZE_EPARSE || !cleared)
      fprintf(stderr, "invalid diagnostic source accepted: %s (%d)\n",
              invalid[i], (int)status);
    CHECK(status == SHELL_TOKENIZE_EPARSE && cleared);
  }
  for (size_t i = 0; i < sizeof(retained) / sizeof(*retained); ++i) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status = shell_tokenize_commands(
        retained[i], strlen(retained[i]), &commands, &count);
    shell_commands_free(commands, count);
    if (status != SHELL_TOKENIZE_OK)
      fprintf(stderr, "diagnostic source refused: %s (%d)\n", retained[i],
              (int)status);
    CHECK(status == SHELL_TOKENIZE_OK);
  }
  return true;
}

static bool open_child_projection_limit(void) {
  char source[STRUCTURAL_TEST_SIZE];
  size_t n = 0;
  append_spelling(source, &n, "echo $(", 1);
  append_spelling(source, &n, ":; ", SHELL_SOURCE_MAX_HEADERS + 1);
  append_spelling(source, &n, ";", 1);
  CHECK(shell_parse_draft(source, n, NULL, &draft) == SHELL_SOURCE_TRUNCATED);
  shell_command_t *commands = NULL;
  size_t count = 0;
  shell_tokenize_status_t status =
      shell_tokenize_commands(source, n, &commands, &count);
  bool cleared = !commands && !count;
  shell_commands_free(commands, count);
  CHECK(status == SHELL_TOKENIZE_EOVERFLOW && cleared);
  shell_command_info_t *infos = NULL;
  shell_netstring_buffer_t sequence = {0};
  bool features = false;
  CHECK(shell_process_command(source, n, NULL, &infos, &count) ==
        SHELL_PROCESS_EOVERFLOW);
  CHECK(!infos && !count);
  CHECK(shell_build_netargv_sequence_buffer(source, n, NULL, &sequence, &count,
                                            &features) == SHELL_PROCESS_EPARSE);
  CHECK(!sequence.data && !count && !features);
  /* Exhaustion does not poison subsequent independent, recoverable input. */
  static const char recoverable[] = "echo $(:; :";
  commands = NULL;
  count = 0;
  status = shell_tokenize_commands(recoverable, sizeof(recoverable) - 1,
                                   &commands, &count);
  shell_commands_free(commands, count);
  CHECK(status == SHELL_TOKENIZE_OK);
  return true;
}

static bool diagnostic_control_suffix_validation(void) {
  static const char *const invalid[] = {
      "while :; do :; done; }",
      "while :; do :; done; if :; fi",
      "while :; do :; done; if :; then :; else ; fi",
      "while :; do :; done; ( )",
      "while :; do :; done; { }",
      "while :; do :; done; case x in x|) :;; esac",
      "while :; do :; done; case x of x) :;; esac",
      "while :; do :; done; case x in x) : && ;; esac",
      "while :; do :; done; for ; do :; done",
      "while :; do :; done; while :; do :; done x",
      "while :; do :; done; time | :",
      "while :; do :; done; ! | :",
      "while :; do ( :; done )",
      "while :; do if :; then :; done; fi",
      "while :; do :; done; if :; then :; else :; else :; fi",
      "while :; do :; done; ( :; }",
      "while :; do :; done; case x in x) if :; then :;; esac",
      "while :; do :; done; case x in x) while :; do :;; esac",
      "while :; do :; done; for ((1;2)); do :; done",
  };
  static const char *const retained[] = {
      "while :; do :; done; for x i",
      "while :; do :; done; for x in a; d",
      "while :; do :; done; for (",
      "while :; do :; done; select x i",
      "while :; do :; done; case x in a|",
      "while :; do :; done; case x in x) :",
      "while :; do :; done; echo $(",
      "while :; do :; done; if :; then :",
      "while :; do :; done; ( :",
      "while :; do :; done; for ((1;2;3)); do :; done",
      "while :; do ( : ); done",
      "while :; do :; done; case x in x|y) :;; esac",
      "while :; do :; done; if :; then :; else :; fi",
      "while :; do :; done; for x in a; do :; done",
      "while :; do :; done; time : | :",
      "while :; do :; done; f() { :; }",
  };
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status = shell_tokenize_commands(
        invalid[i], strlen(invalid[i]), &commands, &count);
    bool cleared = !commands && !count;
    shell_commands_free(commands, count);
    if (status != SHELL_TOKENIZE_EPARSE || !cleared)
      fprintf(stderr, "invalid control suffix accepted: %s (%d)\n", invalid[i],
              (int)status);
    CHECK(status == SHELL_TOKENIZE_EPARSE && cleared);
  }
  for (size_t i = 0; i < sizeof(retained) / sizeof(*retained); ++i) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status = shell_tokenize_commands(
        retained[i], strlen(retained[i]), &commands, &count);
    shell_commands_free(commands, count);
    if (status != SHELL_TOKENIZE_OK)
      fprintf(stderr, "recoverable control source rejected: %s (%d)\n",
              retained[i], (int)status);
    CHECK(status == SHELL_TOKENIZE_OK);
  }
  return true;
}

static bool open_child_status_only_documents(void) {
  static const struct {
    const char *source;
    shell_source_status_t draft_status;
    shell_tokenize_status_t token_status;
  } examples[] = {
      {"echo $(cat >x", SHELL_SOURCE_INCOMPLETE, SHELL_TOKENIZE_OK},
      {"echo $(cat 2>&1 <x", SHELL_SOURCE_INCOMPLETE, SHELL_TOKENIZE_OK},
      {"echo $(cat <<E\na\nE\n:", SHELL_SOURCE_INCOMPLETE, SHELL_TOKENIZE_OK},
      {"echo $(cat <<E\na", SHELL_SOURCE_INCOMPLETE, SHELL_TOKENIZE_OK},
      {"echo $(cat <<'E'\na\nE\n:; ;", SHELL_SOURCE_INVALID,
       SHELL_TOKENIZE_EPARSE},
      {"echo $(cat >x; ;", SHELL_SOURCE_INVALID, SHELL_TOKENIZE_EPARSE},
  };
  for (size_t i = 0; i < sizeof(examples) / sizeof(*examples); ++i) {
    size_t length = strlen(examples[i].source);
    CHECK(shell_parse_draft(examples[i].source, length, NULL, &draft) ==
          examples[i].draft_status);
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status =
        shell_tokenize_commands(examples[i].source, length, &commands, &count);
    bool cleared = !commands && !count;
    shell_commands_free(commands, count);
    CHECK(status == examples[i].token_status);
    CHECK(status == SHELL_TOKENIZE_OK || cleared);
  }
  char source[16 + 3 * (SHELL_SOURCE_MAX_REDIRECTS + 1)];
  size_t n = 0;
  append_spelling(source, &n, "echo $(cat", 1);
  append_spelling(source, &n, " >x", SHELL_SOURCE_MAX_REDIRECTS + 1);
  CHECK(shell_parse_draft(source, n, NULL, &draft) == SHELL_SOURCE_TRUNCATED);
  shell_command_t *commands = NULL;
  size_t count = 0;
  shell_tokenize_status_t status =
      shell_tokenize_commands(source, n, &commands, &count);
  bool cleared = !commands && !count;
  shell_commands_free(commands, count);
  CHECK(status == SHELL_TOKENIZE_EOVERFLOW && cleared);
  return true;
}

static bool audit_function_body_word_roles(void) {
  static const struct {
    const char *source;
    bool glob;
    shell_command_kind_t kind;
  } cases[] = {
      {"function f { a[0]=*; }", false, SHELL_COMMAND_SIMPLE},
      {"function f { declare a=*; }", false, SHELL_COMMAND_SIMPLE},
      {"function f ( a=* )", false, SHELL_COMMAND_SIMPLE},
      {"function f { echo a=*; }", true, SHELL_COMMAND_SIMPLE},
      {"function f [[ x ]]", false, SHELL_COMMAND_CONDITIONAL},
      {"function f ((1))", false, SHELL_COMMAND_ARITHMETIC},
      {"f() { a=*; }", false, SHELL_COMMAND_SIMPLE},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    const char *source = cases[i].source;
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(source, strlen(source), &commands, &count) ==
          SHELL_TOKENIZE_OK);
    bool ok = count == 2 && commands[0].kind == SHELL_COMMAND_SIMPLE &&
              !commands[0].has_globs && commands[1].kind == cases[i].kind &&
              commands[1].has_globs == cases[i].glob &&
              commands[0].end_pos <= commands[1].start_pos;
    shell_commands_free(commands, count);
    CHECK(ok);
    CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
          SHELL_SOURCE_UNSUPPORTED);
  }
  return true;
}

static bool audit_middle_group_record_flags(void) {
  static const struct {
    const char *source;
    uint8_t kind;
    size_t records;
  } cases[] = {
      {"{ :; :; :; }; :", SHELL_GROUP_BRACE, 4},
      {"( :; :; : ); :", SHELL_GROUP_SUBSHELL, 4},
      {"if :; :; then :; :; fi; :", SHELL_GROUP_IF, 5},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(cases[i].source, strlen(cases[i].source),
                                  &commands, &count) == SHELL_TOKENIZE_OK);
    bool ok = count == cases[i].records;
    for (size_t j = 0; j < count; j++) {
      bool enclosed = j + 1 < count;
      ok &= commands[j].has_groups == enclosed &&
            commands[j].group_depth == (size_t)enclosed &&
            commands[j].group_kinds == (enclosed ? cases[i].kind : 0) &&
            commands[j].ends_group == (j + 2 == count);
    }
    shell_commands_free(commands, count);
    CHECK(ok);
  }
  return true;
}

static bool audit_unsupported_parameter_lexical_recovery(void) {
  static const char *const words[] = {
      "${x:-$'\\x24(foo)'}",
      "pre${x:-$'\\x24(foo)'}",
      "${x/$'a\\'b'/c*}",
  };
  for (size_t i = 0; i < sizeof(words) / sizeof(*words); i++) {
    char source[128];
    int n = snprintf(source, sizeof(source), "echo %s; echo after", words[i]);
    CHECK(n > 0 && (size_t)n < sizeof(source));
    size_t word_end = 5 + strlen(words[i]);
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, (size_t)n, NULL));
    CHECK(shell_tokenizer_next(&state, &token) && token.length == 4);
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(token.position == 5 && token.position + token.length == word_end &&
          token.is_quoted && token.is_escaped && state.brace_depth == 0);
    CHECK(shell_tokenizer_next(&state, &token) &&
          token.type == SHELL_TOKEN_SEMICOLON && token.position == word_end);
    CHECK(shell_tokenizer_next(&state, &token) &&
          token.position == word_end + 2 && token.length == 4);
    CHECK(shell_tokenizer_next(&state, &token) &&
          token.position == word_end + 7 && token.length == 5);
    CHECK(!shell_tokenizer_next(&state, &token) && state.brace_depth == 0);
    CHECK(shell_parse_draft(source, (size_t)n, NULL, &draft) ==
          SHELL_SOURCE_UNSUPPORTED);
    CHECK(strict_tokenizer_status(source, SHELL_EPARSE));
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(source, (size_t)n, &commands, &count) ==
          SHELL_TOKENIZE_EPARSE);
    CHECK(!commands && count == 0);
  }
  return true;
}

static bool audit_function_declarator_group_feature(void) {
  static const char *const sources[] = {
      "f() [[ x ]]", "function f() [[ x ]]", "f ( ) [[ x ]]", "f(\\\n) [[ x ]]",
      "f() ((1))",
  };
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); i++) {
    CHECK(check_case_lexical_features(
        sources[i], i == 4 ? SHELL_FEAT_ARITH : SHELL_FEAT_CONDITIONALS,
        SHELL_FEAT_GROUP, -1, -1));
    CHECK(shell_parse_draft(sources[i], strlen(sources[i]), NULL, &draft) ==
          SHELL_SOURCE_UNSUPPORTED);
  }
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  shell_parse_result_t result;
  const char *source = "f() { :; }";
  CHECK(shell_parse_fast(source, strlen(source), &strict, &result) == SHELL_OK);
  CHECK(result.count == 2 && result.group_count == 1);
  CHECK(!(result.cmds[0].features & SHELL_FEAT_GROUP));
  CHECK(result.cmds[0].features & SHELL_FEAT_FUNCTION);
  CHECK(result.cmds[1].features & SHELL_FEAT_GROUP);
  CHECK(!(result.cmds[1].features & SHELL_FEAT_FUNCTION));
  CHECK(check_case_lexical_features("echo $( ( : ) )", SHELL_FEAT_GROUP, 0, -1,
                                    -1));
  return true;
}

static bool audit_function_declarator_prefix_features(void) {
  static const char *const sources[] = {
      "foo() { cat \"$1\"; }\n",
      "function foo { :; echo body; }",
      "before; f() { :; g() { :; }; }; after",
      "f() { :; } | cat",
  };
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    for (unsigned strict = 0; strict < 2; ++strict) {
      shell_limits_t limits = SHELL_LIMITS_DEFAULT;
      limits.strict_mode = strict;
      shell_parse_result_t complete, prefix;
      size_t length = strlen(sources[i]);
      CHECK(shell_parse_fast(sources[i], length, &limits, &complete) ==
            SHELL_OK);
      for (uint32_t count = 0; count <= complete.count; ++count) {
        limits.max_subcommands = count;
        CHECK(shell_parse_fast(sources[i], length, &limits, &prefix) ==
              (count < complete.count ? SHELL_ETRUNC : SHELL_OK));
        CHECK(prefix.count == count);
        for (uint32_t j = 0; j < count; ++j)
          CHECK(!shellsplit_test_range_difference(complete.cmds + j,
                                                  prefix.cmds + j));
      }
    }
  }
  return true;
}

static bool audit_coproc_compound_body_boundary(void) {
  static const struct {
    const char *source;
    shell_command_kind_t kind;
    bool glob;
    size_t depth;
  } cases[] = {
      {"coproc X { a[0]=*; }", SHELL_COMMAND_SIMPLE, false, 1},
      {"coproc { a=*; }", SHELL_COMMAND_SIMPLE, false, 1},
      {"coproc X ( a=* )", SHELL_COMMAND_SIMPLE, false, 1},
      {"coproc X { echo a=*; }", SHELL_COMMAND_SIMPLE, true, 1},
      {"coproc X [[ x ]]", SHELL_COMMAND_CONDITIONAL, false, 0},
      {"coproc X ((1))", SHELL_COMMAND_ARITHMETIC, false, 0},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    const char *source = cases[i].source;
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(source, strlen(source), &commands, &count) ==
          SHELL_TOKENIZE_OK);
    bool ok = count == 2 && commands[0].kind == SHELL_COMMAND_SIMPLE &&
              commands[0].group_depth == 0 && !commands[0].has_groups &&
              !commands[0].has_globs && !commands[0].ends_group &&
              commands[1].kind == cases[i].kind &&
              commands[1].group_depth == cases[i].depth &&
              commands[1].has_globs == cases[i].glob &&
              commands[0].end_pos <= commands[1].start_pos;
    shell_commands_free(commands, count);
    CHECK(ok);
    CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
          SHELL_SOURCE_UNSUPPORTED);
  }
  const char *source = "coproc echo a=*";
  shell_command_t *commands = NULL;
  size_t count = 0;
  CHECK(shell_tokenize_commands(source, strlen(source), &commands, &count) ==
        SHELL_TOKENIZE_OK);
  bool ok = count == 1 && commands[0].has_globs;
  shell_commands_free(commands, count);
  CHECK(ok);
  return true;
}

static bool audit_redirect_operand_work(void) {
  enum { N = 1000 };
  char source[6 + 3 * N + 1];
  memcpy(source, "echo >", 6);
  memset(source + 6, ' ', N);
  for (size_t i = 0; i < N; ++i)
    memcpy(source + 6 + N + 2 * i, " x", 2);
  size_t length = sizeof(source) - 1;
  source[length] = 0;
  CHECK(shell_source_operation_begin_owned(source, length));
  shell_source_work_limit(128 * length);
  shell_command_t *commands = NULL;
  size_t count = 0;
  shell_tokenize_status_t status =
      shell_tokenize_commands(source, length, &commands, &count);
  bool exhausted = shell_source_work_exhausted();
  shell_source_operation_end();
  bool ok = status == SHELL_TOKENIZE_OK && !exhausted && count == 1 &&
            commands[0].token_count == N + 2 && commands[0].end_pos == length;
  shell_commands_free(commands, count);
  CHECK(ok);
  return true;
}

static bool audit_allocating_declarator_group_context(void) {
  static const struct {
    const char *source;
    size_t depth;
    size_t body_depth;
    uint8_t body_kinds;
    size_t count;
  } cases[] = {
      {"f() { :; }", 0, 1, SHELL_GROUP_BRACE, 2},
      {"f ( ) { :; }", 0, 1, SHELL_GROUP_BRACE, 2},
      {"f(\\\n) { :; }", 0, 1, SHELL_GROUP_BRACE, 2},
      {"f() # c\n{ :; }", 0, 1, SHELL_GROUP_BRACE, 2},
      {"function f( ) [[ x ]]", 0, 0, SHELL_GROUP_NONE, 2},
      {"f()\n[[ x ]]", 0, 0, SHELL_GROUP_NONE, 2},
      {"(f() { :; }; :)", 1, 2, SHELL_GROUP_BRACE | SHELL_GROUP_SUBSHELL, 3},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    const char *source = cases[i].source;
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(source, strlen(source), &commands, &count) ==
          SHELL_TOKENIZE_OK);
    bool ok = count == cases[i].count &&
              commands[0].group_depth == cases[i].depth &&
              commands[0].group_kinds ==
                  (cases[i].depth ? SHELL_GROUP_SUBSHELL : SHELL_GROUP_NONE) &&
              commands[0].has_groups == (cases[i].depth != 0) &&
              !commands[0].ends_group &&
              commands[1].group_depth == cases[i].body_depth &&
              commands[1].group_kinds == cases[i].body_kinds &&
              commands[0].end_pos <= commands[1].start_pos;
    shell_commands_free(commands, count);
    CHECK(ok);
    CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
          SHELL_SOURCE_UNSUPPORTED);
  }
  return true;
}

static bool audit_pending_body_continuation_work(void) {
  static const char *heads[] = {"f() ", "function f ", "coproc X "};
  enum { N = 1000 };
  for (size_t h = 0; h < sizeof(heads) / sizeof(*heads); ++h) {
    char source[64 + 2 * N];
    size_t length = strlen(heads[h]);
    memcpy(source, heads[h], length);
    for (size_t i = 0; i < N; ++i) {
      memcpy(source + length, "\\\n", 2);
      length += 2;
    }
    memcpy(source + length, "{ :; }", 7);
    length += 6;
    CHECK(shell_source_operation_begin_owned(source, length));
    shell_source_work_limit(128 * length);
    shell_tokenizer_state_t state;
    shell_token_t token;
    bool initialized = shell_tokenizer_init(&state, source, length, NULL);
    size_t continuations = 0;
    bool body = false;
    if (initialized) {
      while (shell_tokenizer_next(&state, &token)) {
        if (shell_source_is_escaped_line_ending(source, token.position,
                                                token.position + token.length))
          continuations++;
        if (token.type == SHELL_TOKEN_GROUP_START && token.start[0] == '{')
          body =
              token.group_depth == 1 && token.group_kinds == SHELL_GROUP_BRACE;
      }
    }
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(initialized && !exhausted && !state.heredoc_error && body &&
          continuations == N && state.position == length &&
          state.brace_group_depth == 0 && state.paren_depth == 0);
  }
  return true;
}

static bool audit_case_document_continuation_work(void) {
  enum { N = 1000 };
  static const char head[] = "case x in (x) cat <<EOF;; ";
  static const char tail[] = "\nhello\nEOF\nesac";
  char source[sizeof(head) - 1 + 2 * N + sizeof(tail)];
  size_t length = sizeof(source) - 1;
  memcpy(source, head, sizeof(head) - 1);
  for (size_t i = 0; i < N; ++i)
    memcpy(source + sizeof(head) - 1 + 2 * i, "\\\n", 2);
  memcpy(source + sizeof(head) - 1 + 2 * N, tail, sizeof(tail));
  CHECK(shell_source_operation_begin_owned(source, length));
  shell_source_work_limit(128 * length);
  shell_tokenizer_state_t state;
  shell_token_t token;
  bool initialized = shell_tokenizer_init(&state, source, length, NULL);
  size_t continuations = 0, heredocs = 0;
  bool closer = false;
  if (initialized) {
    while (shell_tokenizer_next(&state, &token)) {
      if (shell_source_is_escaped_line_ending(source, token.position,
                                              token.position + token.length))
        continuations++;
      if (token.type == SHELL_TOKEN_HEREDOC)
        heredocs++;
      if (token.length == 4 && !memcmp(token.start, "esac", 4))
        closer =
            token.group_depth == 1 && token.group_kinds == SHELL_GROUP_CASE;
    }
  }
  bool exhausted = shell_source_work_exhausted();
  shell_source_operation_end();
  CHECK(initialized && !exhausted && !state.heredoc_error && closer &&
        continuations == N && heredocs == 1 && state.case_depth == 0 &&
        state.pending_heredoc_count == 0 && state.position == length);

  /* The collecting cursor independently frames case arms before requesting
   * each raw token. It must observe the same linear work bound. */
  CHECK(shell_source_operation_begin_owned(source, length));
  shell_source_work_limit(128 * length);
  initialized = shell_tokenizer_init(&state, source, length, NULL);
  shell_tokenizer_case_cursor_t cursor = {.enabled = true};
  continuations = heredocs = 0;
  if (initialized) {
    while (
        shell_tokenizer_next_case_structured(&state, &cursor, &token, NULL)) {
      if (shell_source_is_escaped_line_ending(source, token.position,
                                              token.position + token.length))
        continuations++;
      if (token.type == SHELL_TOKEN_HEREDOC)
        heredocs++;
    }
  }
  exhausted = shell_source_work_exhausted();
  shell_source_operation_end();
  CHECK(initialized && !exhausted && !state.heredoc_error && !cursor.failed &&
        continuations == N && heredocs == 1 && cursor.depth == 0 &&
        state.pending_heredoc_count == 0 && state.position == length);

  /* A next arm may precede the document's declaration LF instead. */
  static const char another_arm[] =
      "case x in (x) cat <<EOF;; \\\n(y) :;;\nhello\nEOF\nesac";
  shell_command_t *commands = NULL;
  size_t count = 0;
  CHECK(shell_tokenize_commands(another_arm, sizeof(another_arm) - 1, &commands,
                                &count) == SHELL_TOKENIZE_OK);
  bool ok = count == 2 && commands[1].ends_group;
  shell_commands_free(commands, count);
  CHECK(ok);
  return true;
}

static bool audit_continuation_word_frontier(void) {
  static const char *sources[] = {"echo $1\\\n\\\n#literal",
                                  "echo $1 \\\n\\\n#comment",
                                  "case x in $1\\\n\\\n#literal) :;; esac"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    const char *source = sources[i];
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, strlen(source), NULL));
    size_t continuations = 0;
    bool hash = false;
    while (shell_tokenizer_next(&state, &token)) {
      if (shell_source_is_escaped_line_ending(source, token.position,
                                              token.position + token.length)) {
        continuations++;
        if (i != 1)
          CHECK(state.lexical_operand_end == token.position + token.length);
        else
          CHECK(state.lexical_operand_end < token.position);
      }
      if (token.start[0] == '#')
        hash = true;
    }
    CHECK(!state.heredoc_error && continuations == 2 && hash == (i != 1));
  }
  return true;
}

static bool audit_public_declarator_group_context(void) {
  static const struct {
    const char *source;
    size_t depth;
    size_t open;
  } cases[] = {{"f() { :; }", 0, 1},
               {"f( ) { :; }", 0, 1},
               {"function f(\\\n) [[ x ]]", 0, 10},
               {"(f() { :; }; :)", 1, 2}};
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    const char *source = cases[i].source;
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, strlen(source), NULL));
    size_t declarators = 0;
    while (shell_tokenizer_next(&state, &token)) {
      if (token.position >= cases[i].open && declarators < 2 &&
          (token.type == SHELL_TOKEN_GROUP_START ||
           token.type == SHELL_TOKEN_GROUP_END) &&
          (token.start[0] == '(' || token.start[0] == ')')) {
        CHECK(token.group_depth == cases[i].depth &&
              token.group_kinds == (cases[i].depth ? SHELL_GROUP_SUBSHELL : 0));
        CHECK(state.paren_depth == (int)cases[i].depth);
        declarators++;
      }
    }
    CHECK(declarators == 2 && !state.heredoc_error && state.paren_depth == 0 &&
          state.brace_group_depth == 0 && state.group_kinds == 0);
    CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
          SHELL_SOURCE_UNSUPPORTED);
  }
  return true;
}

static bool audit_declaration_final_backslash(void) {
  static const struct {
    const char *source;
    bool glob;
  } cases[] = {
      {"declare a[0]=*\\", false},   {"typeset a[i]+=*\\", false},
      {"export a[i]=[ab]\\", false}, {"declare >out a[i]=*\\", false},
      {"echo a[i]=*\\", true},       {"declare a[i]\\", true},
  };
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    shell_parse_result_t fast;
    CHECK(shell_parse_fast(source, length, &strict, &fast) == SHELL_OK &&
          fast.count == 1);
    CHECK(((fast.cmds[0].features & SHELL_FEAT_GLOBS) != 0) == cases[i].glob);
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(source, length, &commands, &count) ==
          SHELL_TOKENIZE_OK);
    bool ok = count == 1 && commands[0].has_globs == cases[i].glob;
    shell_commands_free(commands, count);
    CHECK(ok);
    CHECK(shell_parse_draft(source, length, NULL, &draft) ==
          SHELL_SOURCE_INCOMPLETE);
  }
  return true;
}

static bool audit_case_list_document_work(void) {
  enum { N = 1000 };
  char source[64 + 2 * N];
  static const char head[] = "case x in x) cat <<Q;; ";
  static const char tail[] = "\nbody\nQ\nesac";
  size_t length = sizeof(head) - 1;
  memcpy(source, head, length);
  for (size_t i = 0; i < N; i++) {
    memcpy(source + length, "\\\n", 2);
    length += 2;
  }
  memcpy(source + length, tail, sizeof(tail));
  length += sizeof(tail) - 1;
  CHECK(shell_source_operation_begin_owned(source, length));
  shell_source_work_limit(512 * length);
  shell_source_status_t status =
      shell_parse_draft(source, length, NULL, &draft);
  bool exhausted = shell_source_work_exhausted();
  shell_source_operation_end();
  CHECK(status == SHELL_SOURCE_COMPLETE && !exhausted &&
        draft.prefix_length == length && draft.heredoc_count == 1);
  return true;
}

static bool audit_nested_case_document_blanks(void) {
  enum { N = 1000 };
  char source[64 + N];
  static const char head[] = "$(case x in x) cat <<Q;;";
  static const char tail[] = "\nbody\nQ\nesac)";
  size_t length = sizeof(head) - 1;
  memcpy(source, head, length);
  memset(source + length, ' ', N);
  length += N;
  memcpy(source + length, tail, sizeof(tail));
  length += sizeof(tail) - 1;
  CHECK(shell_source_operation_begin_owned(source, length));
  shell_source_work_limit(128 * length);
  size_t after = 0;
  bool framed =
      shell_source_find_balanced_parentheses(source, length, 1, &after);
  bool exhausted = shell_source_work_exhausted();
  shell_source_operation_end();
  CHECK(framed && !exhausted && after == length);
  return true;
}

static bool audit_declaration_continuation_work(void) {
  enum { N = 2000 };
  char source[64 + 2 * N];
  static const char head[] = "declare ";
  static const char tail[] = "a[0]=*";
  size_t length = sizeof(head) - 1;
  memcpy(source, head, length);
  for (size_t i = 0; i < N; i++) {
    memcpy(source + length, "\\\n", 2);
    length += 2;
  }
  memcpy(source + length, tail, sizeof(tail));
  length += sizeof(tail) - 1;
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  shell_parse_result_t fast;
  CHECK(shell_source_operation_begin_owned(source, length));
  shell_source_work_limit(128 * length);
  int status = shell_parse_fast(source, length, &strict, &fast);
  bool exhausted = shell_source_work_exhausted();
  shell_source_operation_end();
  CHECK(status == SHELL_OK && !exhausted && fast.count == 1 &&
        !(fast.cmds[0].features & SHELL_FEAT_GLOBS));
  return true;
}

static bool audit_shell_word_work_accounting(void) {
  char source[1000];
  memset(source, 'a', sizeof(source));
  CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
  shell_source_work_limit(64);
  size_t after = 0;
  bool framed = shell_source_skip_shell_word(source, sizeof(source), 0, &after);
  bool exhausted = shell_source_work_exhausted();
  shell_source_operation_end();
  CHECK(!framed && exhausted && after == 0);
  return true;
}

static size_t audit_reserved_word_continuation_source(char *source, size_t n) {
  static const char head[] = "if ";
  static const char tail[] = ":; then :; fi";
  memcpy(source, head, sizeof(head) - 1);
  size_t length = sizeof(head) - 1;
  for (size_t i = 0; i < n; ++i) {
    memcpy(source + length, "\\\n", 2);
    length += 2;
  }
  memcpy(source + length, tail, sizeof(tail));
  return length + sizeof(tail) - 1;
}

static bool audit_structured_keyword_continuation_work(void) {
  enum { N = 2000 };
  char source[64 + 2 * N];
  size_t length = audit_reserved_word_continuation_source(source, N);
  CHECK(shell_source_operation_begin_owned(source, length));
  shell_source_work_limit(128 * length);
  shell_tokenizer_state_t state;
  shell_token_t token;
  shell_tokenizer_case_cursor_t cursor = {.enabled = true};
  bool initialized = shell_tokenizer_init(&state, source, length, NULL);
  size_t continuations = 0;
  bool closer = false;
  if (initialized) {
    while (
        shell_tokenizer_next_case_structured(&state, &cursor, &token, NULL)) {
      if (shell_source_is_escaped_line_ending(source, token.position,
                                              token.position + token.length))
        continuations++;
      if (token.length == 2 && !memcmp(token.start, "fi", 2))
        closer = true;
    }
  }
  bool exhausted = shell_source_work_exhausted();
  shell_source_operation_end();
  CHECK(initialized && !exhausted && !state.heredoc_error && !cursor.failed &&
        continuations == N && closer && state.position == length);
  return true;
}

static bool audit_list_keyword_continuation_work(void) {
  enum { N = 2000 };
  char source[64 + 2 * N];
  size_t length = audit_reserved_word_continuation_source(source, N);
  CHECK(shell_source_operation_begin_owned(source, length));
  shell_source_work_limit(128 * length);
  shell_source_status_t status =
      shell_parse_draft(source, length, NULL, &draft);
  bool exhausted = shell_source_work_exhausted();
  shell_source_operation_end();
  CHECK(status == SHELL_SOURCE_COMPLETE && !exhausted &&
        draft.prefix_length == length);
  return true;
}

static bool audit_conditional_extglob_metadata(void) {
  static const struct {
    const char *source;
    bool pattern;
    shell_source_status_t draft_status;
  } cases[] = {
      {"[[ x == @(a|b) ]]", true, SHELL_SOURCE_COMPLETE},
      {"[[ x != !(x) ]]", true, SHELL_SOURCE_COMPLETE},
      {"[[ x == @(a|*) ]]", true, SHELL_SOURCE_COMPLETE},
      {"[[ x == a* ]]", true, SHELL_SOURCE_COMPLETE},
      {"[[ x == \"@(a|b)\" ]]", false, SHELL_SOURCE_COMPLETE},
      {"[[ x =~ a* ]]", false, SHELL_SOURCE_UNSUPPORTED},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    size_t length = strlen(cases[i].source);
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(cases[i].source, length, &commands, &count) ==
          SHELL_TOKENIZE_OK);
    bool ok = count == 1 && commands[0].has_conditionals &&
              commands[0].has_globs == cases[i].pattern;
    shell_commands_free(commands, count);
    CHECK(ok);
    shell_limits_t strict = SHELL_LIMITS_DEFAULT;
    strict.strict_mode = true;
    shell_parse_result_t fast;
    CHECK(shell_parse_fast(cases[i].source, length, &strict, &fast) ==
              SHELL_OK &&
          fast.count == 1 &&
          !!(fast.cmds[0].features & (SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB)) ==
              cases[i].pattern);
    CHECK(shell_parse_draft(cases[i].source, length, NULL, &draft) ==
          cases[i].draft_status);
  }
  return true;
}

static bool audit_logical_continuation_work_accounting(void) {
  char source[2000];
  for (size_t i = 0; i < sizeof(source); i += 2)
    memcpy(source + i, "\\\n", 2);
  CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
  shell_source_work_limit(64);
  size_t after =
      shell_source_skip_escaped_line_endings(source, sizeof(source), 0);
  bool exhausted = shell_source_work_exhausted();
  shell_source_operation_end();
  CHECK(exhausted && after == sizeof(source));
  CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
  shell_source_work_limit(2 * sizeof(source));
  after = shell_source_skip_escaped_line_endings(source, sizeof(source), 0);
  exhausted = shell_source_work_exhausted();
  shell_source_operation_end();
  CHECK(!exhausted && after == sizeof(source));
  return true;
}

static bool audit_raw_next_budget(const char *source, size_t length,
                                  size_t budget, bool expect_exhausted,
                                  bool expect_token, shell_token_type_t type) {
  shell_tokenizer_state_t state;
  shell_token_t token;
  CHECK(shell_tokenizer_init(&state, source, length, NULL));
  CHECK(shell_tokenizer_next(&state, &token) && token.length == 4 &&
        !memcmp(token.start, "echo", 4));
  CHECK(shell_source_operation_begin_owned(source, length));
  shell_source_work_limit(budget);
  bool found = shell_tokenizer_next(&state, &token);
  bool exhausted = shell_source_work_exhausted();
  shell_source_operation_end();
  CHECK(exhausted == expect_exhausted &&
        state.heredoc_error == expect_exhausted && found == expect_token &&
        token.type == type);
  return true;
}

static bool audit_io_number_work_accounting(void) {
  char source[1007];
  memcpy(source, "echo ", 5);
  memset(source + 5, '0', 1000);
  memcpy(source + 1005, ">f", 2);
  CHECK(audit_raw_next_budget(source, sizeof(source), 64, true, false,
                              SHELL_TOKEN_END));
  CHECK(audit_raw_next_budget(source, sizeof(source), 32 * sizeof(source),
                              false, true, SHELL_TOKEN_REDIRECT_ERR));
  for (unsigned i = 0; i < 2; ++i) {
    memset(source + 5, i ? '9' : '0', 1000);
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    shell_source_work_limit(64);
    size_t after = 0;
    uint32_t descriptor = 42;
    shell_source_io_number_t kind = shell_source_parse_io_number(
        source, 5, sizeof(source), &after, &descriptor);
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted && after == 5 && descriptor == 0 &&
          kind == SHELL_SOURCE_IO_NUMBER_NONE);
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    kind = shell_source_parse_io_number(source, 5, sizeof(source), &after,
                                        &descriptor);
    exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(!exhausted && after == 1005 && descriptor == 0 &&
          kind == (i ? SHELL_SOURCE_IO_NUMBER_OVERFLOW
                     : SHELL_SOURCE_IO_NUMBER_VALID));
  }
  return true;
}

static bool audit_raw_variable_work_accounting(void) {
  char source[1005];
  memcpy(source, "echo $", 6);
  memset(source + 6, 'a', sizeof(source) - 6);
  CHECK(audit_raw_next_budget(source, sizeof(source), 64, true, false,
                              SHELL_TOKEN_END));
  CHECK(audit_raw_next_budget(source, sizeof(source), 32 * sizeof(source),
                              false, true, SHELL_TOKEN_VARIABLE));
  return true;
}

static bool audit_raw_whitespace_work_accounting(void) {
  char source[1005];
  memcpy(source, "echo ", 5);
  memset(source + 5, ' ', sizeof(source) - 5);
  CHECK(audit_raw_next_budget(source, sizeof(source), 64, true, false,
                              SHELL_TOKEN_END));
  CHECK(audit_raw_next_budget(source, sizeof(source), 32 * sizeof(source),
                              false, false, SHELL_TOKEN_END));
  return true;
}

static bool diagnostic_status_cases(const char *const *sources, size_t count,
                                    shell_tokenize_status_t expected) {
  bool ok = true;
  for (size_t i = 0; i < count; ++i) {
    shell_command_t *commands = NULL;
    size_t command_count = 0;
    shell_tokenize_status_t status = shell_tokenize_commands(
        sources[i], strlen(sources[i]), &commands, &command_count);
    bool cleared = !commands && !command_count;
    shell_commands_free(commands, command_count);
    if (status != expected || (status != SHELL_TOKENIZE_OK && !cleared)) {
      fprintf(stderr, "diagnostic status %d, wanted %d: %s\n", status, expected,
              sources[i]);
      ok = false;
    }
  }
  return ok;
}

static bool closed_array_element_grammar(void) {
  static const char *const invalid[] = {
      "a=(a ; b)",
      "a=(a & b)",
      "a=(a | b)",
      "a=(a >x)",
      "a=(a <x)",
      "declare a=(a ; b)",
      "while :; do a=(a ; b); done",
  };
  static const char *const valid[] = {
      "a=(a \\; b)",     "a=(a '|' b)",    "a=(a \"&\" b)",
      "a=(a <(x) >(x))", "a=([0]= [1]=x)", "a=(a # comment\nb)",
  };
  bool invalid_ok = diagnostic_status_cases(
      invalid, sizeof(invalid) / sizeof(*invalid), SHELL_TOKENIZE_EPARSE);
  bool valid_ok = diagnostic_status_cases(valid, sizeof(valid) / sizeof(*valid),
                                          SHELL_TOKENIZE_OK);
  return invalid_ok && valid_ok;
}

static bool diagnostic_function_name_required(void) {
  static const char *const invalid[] = {
      "function >x",
      "function ; :",
      "function\nf { :; }",
      "while :; do :; done; function >x",
  };
  static const char *const valid[] = {
      "function",
      "function f",
      "function >(x) { :; }",
      "function <(x) { :; }",
      "function ! { :; }",
  };
  bool invalid_ok = diagnostic_status_cases(
      invalid, sizeof(invalid) / sizeof(*invalid), SHELL_TOKENIZE_EPARSE);
  bool valid_ok = diagnostic_status_cases(valid, sizeof(valid) / sizeof(*valid),
                                          SHELL_TOKENIZE_OK);
  return invalid_ok && valid_ok;
}

static bool diagnostic_function_compound_required(void) {
  static const char *const invalid[] = {
      "function f :",
      "f() :",
      "f(); :",
      "function f; :",
      "while :; do :; done; f() :",
      "function f() ordinary",
  };
  static const char *const valid[] = {
      "function f",
      "function f()",
      "f()",
      "f() i",
      "f() i\\\n",
      "f() [",
      "f() ca",
      "function f # comment\n{ :; }",
      "function f ( : )",
      "f() { :; }",
      "f() [[ x ]]",
      "f() ((1))",
  };
  bool invalid_ok = diagnostic_status_cases(
      invalid, sizeof(invalid) / sizeof(*invalid), SHELL_TOKENIZE_EPARSE);
  bool valid_ok = diagnostic_status_cases(valid, sizeof(valid) / sizeof(*valid),
                                          SHELL_TOKENIZE_OK);
  return invalid_ok && valid_ok;
}

static bool diagnostic_coproc_operand_required(void) {
  static const char *const invalid[] = {
      "coproc; :",
      "coproc\n:",
      "coproc # comment\n:",
      "coproc & :",
  };
  static const char *const valid[] = {
      "coproc",     "coproc W",     "coproc >x",      "coproc &",
      "coproc &\\", "coproc &\\\n", "coproc &\\\n>x", "coproc &>>x",
  };
  bool invalid_ok = diagnostic_status_cases(
      invalid, sizeof(invalid) / sizeof(*invalid), SHELL_TOKENIZE_EPARSE);
  bool valid_ok = diagnostic_status_cases(valid, sizeof(valid) / sizeof(*valid),
                                          SHELL_TOKENIZE_OK);
  return invalid_ok && valid_ok;
}

static bool diagnostic_coproc_reserved_operand(void) {
  static const char *const invalid[] = {
      "coproc ! :",
      "coproc W ! :",
      "coproc coproc :",
      "coproc W then ",
      "coproc function f { :; }",
  };
  static const char *const valid[] = {
      "coproc !",        "coproc W !",
      "coproc W then",   "coproc W thenx",
      "coproc W '!':",   "coproc a=1 !",
      "coproc >f !",     "coproc W if :; then :; fi",
      "coproc W { :; }",
  };
  bool invalid_ok = diagnostic_status_cases(
      invalid, sizeof(invalid) / sizeof(*invalid), SHELL_TOKENIZE_EPARSE);
  bool valid_ok = diagnostic_status_cases(valid, sizeof(valid) / sizeof(*valid),
                                          SHELL_TOKENIZE_OK);
  return invalid_ok && valid_ok;
}

static bool diagnostic_orphan_control_marker(void) {
  static const char *const invalid[] = {
      "do :",
      "done; :",
      "in; :",
      "esac; :",
      "while :; do :; done; do :",
      "for x in a; do :; done; in x",
  };
  static const char *const valid[] = {
      "do",
      "done",
      "in",
      "esac",
      "echo do done in esac",
      "for do in x; do :; done",
      "for x\nin a; do :; done",
      "case in in x) :;; esac",
      "while :; do echo in; done",
  };
  bool invalid_ok = diagnostic_status_cases(
      invalid, sizeof(invalid) / sizeof(*invalid), SHELL_TOKENIZE_EPARSE);
  bool valid_ok = diagnostic_status_cases(valid, sizeof(valid) / sizeof(*valid),
                                          SHELL_TOKENIZE_OK);
  return invalid_ok && valid_ok;
}

static bool diagnostic_loop_list_phases(void) {
  static const char *const invalid[] = {
      "while :; done ",    "while do :; done",
      "while :; do done;", "while :; do :; do :; done",
      "until :; done ",    "until :; do # empty\ndone;",
  };
  static const char *const valid[] = {
      "while :; do",          "while :; do :",
      "while :; do :; done",  "while :; do while :; do :; done; done",
      "until :; do :; done",  "while :; do case x in x) :;; esac; done",
      "while (:) do :; done",
  };
  bool invalid_ok = diagnostic_status_cases(
      invalid, sizeof(invalid) / sizeof(*invalid), SHELL_TOKENIZE_EPARSE);
  bool valid_ok = diagnostic_status_cases(valid, sizeof(valid) / sizeof(*valid),
                                          SHELL_TOKENIZE_OK);
  return invalid_ok && valid_ok;
}

static bool closed_case_reserved_recovery(void) {
  static const char *const invalid[] = {
      "case x in x) elif :;; esac",
      "case x in x) :; then :;; esac",
      "case x in x) :; then :; esac",
      "case x in x) >x if :; then :; fi;; esac",
  };
  static const char *const retained[] = {
      "case x in x) :; then :;",
      "case x in x) :; then :; echo esac",
      "case x in x) :; then :; echo 'esac'",
      "if :; then case x in x) :; else :; fi",
      "case x in x) if :; then :; fi;; esac",
  };
  bool invalid_ok = diagnostic_status_cases(
      invalid, sizeof(invalid) / sizeof(*invalid), SHELL_TOKENIZE_EPARSE);
  bool retained_ok = diagnostic_status_cases(
      retained, sizeof(retained) / sizeof(*retained), SHELL_TOKENIZE_OK);
  return invalid_ok && retained_ok;
}

static bool coproc_combined_redirect_operand(void) {
  static const char *const valid[] = {
      "coproc &>x",
      "coproc &>>x",
      "coproc &>x :",
      "coproc &\\\n>x",
      "while :; do :; done; coproc &>x",
      "echo $(coproc &>x)",
  };
  static const char *const invalid[] = {"coproc & :", "coproc &>"};
  bool valid_ok =
      strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  bool invalid_ok = strict_lexical_cases(
      invalid, sizeof(invalid) / sizeof(*invalid), SHELL_EPARSE);
  return valid_ok && invalid_ok;
}

static bool open_child_control_error_propagation(void) {
  static const char *const invalid[] = {
      "echo $(while :; done; ",
      "echo $(for ; do :; done; ",
      "echo $(coproc; :; ",
      "echo $(f() :; ",
      "echo $(while :; do done; ",
      "echo $(while :; do echo \"$(if :; then :)\"; done; ",
      "echo $(while :; do echo $(; ",
      "echo $(while :; do echo \"$(while :; done;)\"; done; ",
      "echo $(while :; do : > ; done; ",
      "echo $(while :; do [[ x == ]]; done; ",
      "echo $(while :; do a=(a ; b); done; ",
      "echo $(while :; do :; done; : > # bad\n",
      "echo $(while :; do cat << # bad\n",
      "echo $(while :; do :; done; case x in x|) :;; esac; ",
      "echo <(while :; done; ",
      "echo \"$(while :; done; ",
  };
  static const char *const retained[] = {
      "echo $(while :; do :",
      "echo $(while :; do : |",
      "echo $(for x in a; do :;",
      "echo $(for x; d",
      "echo $(while :; do :; done; : >",
      "echo $(while :; do {",
      "echo $(while :; do cat <<",
      "echo $(while :; do cat <<-",
      "echo $(while :; do cat <<'",
      "echo $(while :; do cat <<E\na\n",
      "echo $(while :; do f(",
      "echo $(while :; do f ( ",
      "echo $(while :; do f(\\",
      "echo $(while :; do f(\\\n",
      "echo $(while :; do a=(a b",
      "echo $(while :; do echo $(echo |",
      "echo $(while :; do echo \"$(while :; do :; done)\"; ",
      "echo $(while :; do :; done)",
  };
  bool invalid_ok = diagnostic_status_cases(
      invalid, sizeof(invalid) / sizeof(*invalid), SHELL_TOKENIZE_EPARSE);
  bool retained_ok = diagnostic_status_cases(
      retained, sizeof(retained) / sizeof(*retained), SHELL_TOKENIZE_OK);
  return invalid_ok && retained_ok;
}

static bool diagnostic_for_keyword_prefix(void) {
  static const char *const invalid[] = {
      "for x; :",         "for x; doo",      "for x; i",
      "for x other",      "select x; :",     "select x; in",
      "for ((1;2;3)); :", "echo $(for x; :", "echo $(select x; :",
  };
  static const char *const retained[] = {
      "for x; d",
      "for x i",
      "for x; d\\",
      "for x; do\\",
      "for x i\\",
      "for x in\\",
      "for x; d\\\n",
      "for ((1;2;3)); d",
      "for ((1;2;3)); do\\",
      "for x; do :; done",
      "select x in a; do :; done",
  };
  bool invalid_ok = diagnostic_status_cases(
      invalid, sizeof(invalid) / sizeof(*invalid), SHELL_TOKENIZE_EPARSE);
  bool retained_ok = diagnostic_status_cases(
      retained, sizeof(retained) / sizeof(*retained), SHELL_TOKENIZE_OK);
  return invalid_ok && retained_ok;
}

static bool pending_function_declarator_prefix(void) {
  static const char *const prefixes[] = {
      "f(", "f( ", "f(\\", "echo $(f(", "echo $(f( ", "echo $(f(\\",
  };
  for (size_t i = 0; i < sizeof(prefixes) / sizeof(*prefixes); ++i) {
    shell_source_status_t status =
        shell_parse_draft(prefixes[i], strlen(prefixes[i]), NULL, &draft);
    CHECK(status == SHELL_SOURCE_INCOMPLETE ||
          status == SHELL_SOURCE_UNSUPPORTED);
  }
  CHECK(shell_parse_draft("echo <(f(", 9, NULL, &draft) ==
        SHELL_SOURCE_UNSUPPORTED);
  static const char *const invalid[] = {
      "f=1(",
      "echo $(echo f(",
      "echo $(f(a",
  };
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i)
    CHECK(shell_parse_draft(invalid[i], strlen(invalid[i]), NULL, &draft) ==
          SHELL_SOURCE_INVALID);
  return diagnostic_status_cases(prefixes, sizeof(prefixes) / sizeof(*prefixes),
                                 SHELL_TOKENIZE_OK);
}

static bool diagnostic_for_body_markers(void) {
  static const char *const invalid[] = {
      "for x; do done;",
      "select x; do done;",
      "for x; do :; do :; done;",
      "for ((1;2;3)); do done;",
      "for x in a b; do # empty\ndone;",
  };
  static const char *const valid[] = {
      "for x; do",
      "select x; do",
      "for x; do done",
      "for x; do :; done",
      "for ((1;2;3)); do :; done",
      "for x; do for y; do :; done; done",
      "for x; do case x in x) :;; esac; done",
  };
  bool invalid_ok = diagnostic_status_cases(
      invalid, sizeof(invalid) / sizeof(*invalid), SHELL_TOKENIZE_EPARSE);
  bool valid_ok = diagnostic_status_cases(valid, sizeof(valid) / sizeof(*valid),
                                          SHELL_TOKENIZE_OK);
  return invalid_ok && valid_ok;
}

static bool shorthand_function_body_role(void) {
  static const char *const valid[] = {
      "f() { :; }",
      "f() ( : )",
      "f() if :; then :; fi",
      "f() { for x; do :; done; }",
      "case x in x) f() { :; };; esac",
      "echo $(f() { :; })",
  };
  return strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
}

static bool function_declarator_group_boundaries(void) {
  static const char *const sources[] = {
      "( function f() { :; }; )",
      "( f() { :; }; )",
      "( function f ( ) { :; }; )",
      "( f( ) { :; }; )",
  };
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  limits.strict_mode = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    const char *source = sources[i];
    size_t length = strlen(source);
    shell_parse_result_t result;
    CHECK(shell_parse_fast(source, length, &limits, &result) == SHELL_OK);
    CHECK(result.group_count == 2 && result.count == 2);
    CHECK(result.groups[0].start == 0 && result.groups[0].end == length);
    CHECK(result.groups[1].parent == 0 &&
          result.groups[1].kind == SHELL_GROUP_BRACE);
    CHECK(result.cmds[0].group_depth == 1 && result.cmds[1].group_depth == 2);
    CHECK(result.cmds[0].start + result.cmds[0].len ==
          (size_t)(strchr(source + 1, ')') - source + 1));
  }
  return true;
}

static bool spaced_function_declarator(void) {
  static const char *const valid[] = {
      "f ( ) { :; }",    "f( ) { :; }", "function f ( ) { :; }",
      "f( \\\n) { :; }", "f () ( : )",
  };
  static const char *const invalid[] = {"( )", "while :; do ( ); done",
                                        "f ( a )"};
  bool valid_ok =
      strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  bool invalid_ok = strict_lexical_cases(
      invalid, sizeof(invalid) / sizeof(*invalid), SHELL_EPARSE);
  return valid_ok && invalid_ok;
}

static bool audit_quote_frame_work(const char *opener) {
  char source[1004];
  size_t prefix = strlen(opener);
  memcpy(source, opener, prefix);
  memset(source + prefix, 'x', sizeof(source) - prefix - 1);
  source[sizeof(source) - 1] = opener[prefix - 1];
  for (unsigned complete = 0; complete < 2; ++complete) {
    size_t length = sizeof(source) - !complete;
    for (unsigned enough = 0; enough < 2; ++enough) {
      CHECK(shell_source_operation_begin_owned(source, length));
      shell_source_work_limit(enough ? 32 * length : 64);
      size_t after = 0;
      bool framed = shell_source_skip_shell_word(source, length, 0, &after);
      bool exhausted = shell_source_work_exhausted();
      shell_source_operation_end();
      CHECK(exhausted == !enough && framed == (enough && complete) &&
            after == (framed ? length : 0));
    }
  }
  return true;
}

static bool audit_single_quote_frame_work(void) {
  return audit_quote_frame_work("'");
}

static bool audit_double_quote_frame_work(void) {
  return audit_quote_frame_work("\"");
}

static bool audit_ansi_quote_frame_work(void) {
  return audit_quote_frame_work("$'");
}

static bool audit_shared_variable_frame_work(void) {
  char source[1004];
  source[0] = '$';
  memset(source + 1, 'a', sizeof(source) - 2);
  source[sizeof(source) - 1] = '/';
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    shell_source_work_limit(enough ? 32 * sizeof(source) : 64);
    size_t after = 0;
    bool framed =
        shell_source_skip_variable_expansion(source, sizeof(source), 0, &after);
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough && framed == !!enough &&
          after == (enough ? sizeof(source) - 1 : 0));
  }
  return true;
}

static bool audit_semantic_blank_work(void) {
  char source[1000];
  for (size_t i = 0; i < sizeof(source); i += 5)
    memcpy(source + i, " \t\n\\\n", 5);
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    shell_source_work_limit(enough ? 32 * sizeof(source) : 64);
    shell_source_empty_kind_t kind =
        shell_source_empty_kind(source, sizeof(source));
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough &&
          kind == (enough ? SHELL_SOURCE_BLANK : SHELL_SOURCE_NONEMPTY));
  }
  return true;
}

static bool audit_empty_comment_work(void) {
  char source[1004];
  memcpy(source, "<(#", 3);
  memset(source + 3, 'x', sizeof(source) - 5);
  source[sizeof(source) - 2] = '\n';
  source[sizeof(source) - 1] = ')';
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source + 2, sizeof(source) - 3));
    shell_source_work_limit(enough ? 32 * sizeof(source) : 64);
    shell_source_empty_kind_t kind =
        shell_source_empty_kind(source + 2, sizeof(source) - 3);
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough &&
          kind == (enough ? SHELL_SOURCE_COMMENT : SHELL_SOURCE_NONEMPTY));
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    shell_source_work_limit(enough ? 32 * sizeof(source) : 64);
    size_t after = 0;
    bool framed =
        shell_source_empty_process_fragment(source, sizeof(source), 0, &after);
    exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough && framed == !!enough &&
          after == (enough ? sizeof(source) : 0));
  }
  return true;
}

static bool audit_reverse_continuation_work(void) {
  char source[1001];
  for (unsigned even = 0; even < 2; ++even) {
    if (even) {
      memset(source, '\\', sizeof(source) - 1);
      source[sizeof(source) - 1] = '\n';
    } else {
      source[0] = 'x';
      for (size_t i = 1; i < sizeof(source); i += 2)
        memcpy(source + i, "\\\n", 2);
    }
    for (unsigned enough = 0; enough < 2; ++enough) {
      CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
      shell_source_work_limit(enough ? 32 * sizeof(source) : 64);
      size_t after = shell_source_skip_escaped_line_endings_backward(
          source, sizeof(source), sizeof(source));
      bool exhausted = shell_source_work_exhausted();
      shell_source_operation_end();
      CHECK(exhausted == !enough &&
            after == (even || !enough ? sizeof(source) : 1));
    }
  }
  return true;
}

static bool audit_multiline_declarator_context(void) {
  static const struct {
    const char *source;
    size_t depth;
  } cases[] = {{"f()\n{ :; }", 0},
               {"f( ) # comment\n{ :; }", 0},
               {"function f() # comment\n[[ x ]]", 0},
               {"(f()\n{ :; }; :)", 1}};
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    size_t open = (size_t)(strchr(source + !!cases[i].depth, '(') - source);
    size_t close = (size_t)(strchr(source + open, ')') - source);
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, length, NULL));
    size_t seen = 0;
    while (shell_tokenizer_next(&state, &token)) {
      if (token.position != open && token.position != close)
        continue;
      CHECK(token.type == (token.position == open ? SHELL_TOKEN_GROUP_START
                                                  : SHELL_TOKEN_GROUP_END));
      CHECK(token.group_depth == cases[i].depth &&
            token.group_kinds == (cases[i].depth ? SHELL_GROUP_SUBSHELL : 0));
      CHECK(state.paren_depth == (int)cases[i].depth);
      ++seen;
    }
    CHECK(seen == 2 && !state.heredoc_error && state.position == length &&
          state.paren_depth == 0 && state.brace_group_depth == 0 &&
          state.group_kinds == 0);
    CHECK(shell_parse_draft(source, length, NULL, &draft) ==
          SHELL_SOURCE_UNSUPPORTED);
  }
  return true;
}

static bool audit_contextual_name_work(void) {
  char source[1008];
  memset(source, 'a', sizeof(source));
  memcpy(source + 1000, "[0]=x", 5);
  for (unsigned kind = 0; kind < 3; ++kind) {
    for (unsigned enough = 0; enough < 2; ++enough) {
      CHECK(shell_source_operation_begin_owned(source, 1005));
      shell_source_work_limit(enough ? 32000 : 64);
      size_t after = 0;
      bool matched;
      if (kind == 0) {
        after = shell_source_prefix_identifier_end(source, 1005, 0);
        matched = after == 1000;
      } else if (kind == 1) {
        matched = shell_source_assignment_equals(source, 1005, &after) &&
                  after == 1003;
      } else {
        matched = shell_tokenizer_array_assignment_probe(
                      source, 1005, 0, true, &after) == ARRAY_WORD_INDEXED;
      }
      bool exhausted = shell_source_work_exhausted();
      shell_source_operation_end();
      CHECK(exhausted == !enough);
      if (enough)
        CHECK(matched);
    }
  }
  return true;
}

/* The reverse scanner must stop at a real line break, including one
 * preceded by an even run of backslashes. A suffix of actual continuations
 * does not change the parity of that earlier run. */
static bool audit_inline_reverse_parity(void) {
  char source[36];
  for (size_t run = 0; run <= 16; ++run) {
    for (size_t suffix = 0; suffix <= 8; ++suffix) {
      source[0] = 'x';
      memset(source + 1, '\\', run);
      source[run + 1] = '\n';
      size_t length = run + 2;
      for (size_t i = 0; i < suffix; ++i) {
        memcpy(source + length, "\\\n", 2);
        length += 2;
      }
      size_t expected = run + 2 - ((run & 1u) ? 2 : 0);
      CHECK(shell_source_operation_begin_owned(source, length));
      size_t after =
          shell_source_skip_inline_continuations_backward(source, length);
      shell_source_operation_end();
      CHECK(after == expected);
    }
  }
  const char crlf[] = "x\\\r\n";
  CHECK(shell_source_skip_inline_continuations_backward(
            crlf, sizeof(crlf) - 1) == sizeof(crlf) - 1);
  return true;
}

static bool audit_inline_reverse_work(void) {
  char source[1001];
  source[0] = 'x';
  for (size_t i = 1; i < sizeof(source); i += 2)
    memcpy(source + i, "\\\n", 2);
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    shell_source_work_limit(enough ? 32000 : 64);
    size_t after =
        shell_source_skip_inline_continuations_backward(source, sizeof(source));
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(after == (enough ? 1 : sizeof(source)) && exhausted == !enough);
  }
  return true;
}

static bool audit_extglob_opener_work(void) {
  char source[1003];
  memset(source, '$', 1001);
  memcpy(source + 1001, "@(", 2);
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    shell_source_work_limit(enough ? 32000 : 64);
    bool unfinished =
        shell_source_extglob_unfinished(source, sizeof(source), 1001);
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(!unfinished && exhausted == !enough);
  }
  return true;
}

static bool audit_fd_move_suffix_work(void) {
  char source[1001];
  memset(source, '\\', 1000);
  source[1000] = '-';
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    shell_source_work_limit(enough ? 32000 : 64);
    size_t prefix = 0;
    bool matched = shell_source_fd_move_prefix(source, sizeof(source), &prefix);
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(matched == !!enough && prefix == (enough ? 1000 : 0) &&
          exhausted == !enough);
  }
  return true;
}

static bool audit_named_fd_parameter_work(void) {
  char source[1003];
  memcpy(source, "${", 2);
  memset(source + 2, 'a', 1000);
  source[1002] = '}';
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    shell_source_work_limit(enough ? 32000 : 64);
    size_t start = 0, end = 0;
    bool matched = shell_source_parse_named_fd_parameter(
        source, 0, sizeof(source), &start, &end);
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough);
    if (enough)
      CHECK(matched && start == 2 && end == 1002);
  }
  return true;
}

static bool audit_heredoc_fragment_probe_work(void) {
  char source[1000];
  memset(source, 'a', sizeof(source));
  shell_source_pending_heredoc_t pending = {.word = source,
                                            .word_length = sizeof(source)};
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    shell_source_work_limit(enough ? 32000 : 2 * sizeof(source) + 16);
    shell_source_heredoc_delimiter_t delimiter;
    bool matched = shell_source_prepare_heredoc(&pending, &delimiter);
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough);
    if (enough)
      CHECK(matched && !delimiter.quoted && delimiter.length == sizeof(source));
  }
  return true;
}

static bool audit_loop_compound_word_roles(void) {
  const char *literal[] = {
      "while ! ( a=* ); do :; done", "while time { a=*; }; do :; done",
      "while if a=*; then :; fi; do :; done", "until ! ( a=* ); do :; done",
      "while :; do ! ( a=* ); done"};
  for (size_t i = 0; i < sizeof(literal) / sizeof(*literal); ++i)
    CHECK(check_case_lexical_features(literal[i], SHELL_FEAT_LOOPS,
                                      SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB, 0,
                                      -1));
  CHECK(check_case_lexical_features("while ! ( echo a=* ); do :; done",
                                    SHELL_FEAT_LOOPS | SHELL_FEAT_GLOBS, 0, 1,
                                    -1));
  const char *source = "while :; do ! :; time :; done";
  shell_command_t *commands = NULL;
  size_t count = 0;
  CHECK(shell_tokenize_commands(source, strlen(source), &commands, &count) ==
        SHELL_TOKENIZE_OK);
  bool negated = false, timed = false;
  for (size_t i = 0; i < count; ++i) {
    negated |= commands[i].pipeline_negation_count == 1;
    timed |= commands[i].pipeline_time_mode == SHELL_PIPE_TIME_DEFAULT;
  }
  shell_commands_free(commands, count);
  CHECK(negated && timed);
  return true;
}

static bool audit_token_fragment_gap_work(void) {
  char source[1007];
  memcpy(source, "$1", 2);
  for (size_t i = 2; i < 1002; i += 2)
    memcpy(source + i, "\\\n", 2);
  memcpy(source + 1002, " word", 5);
  for (unsigned separated = 0; separated < 2; ++separated) {
    size_t start = separated ? 1003 : 1002;
    if (!separated)
      memcpy(source + 1002, "word", 4);
    else
      memcpy(source + 1002, " word", 5);
    size_t length = start + 4;
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, length, NULL));
    CHECK(shell_tokenizer_next(&state, &token) && token.position == 0 &&
          token.length == 2);
    do {
      CHECK(shell_tokenizer_next(&state, &token));
    } while (token.position < start);
    CHECK(token.position == start && token.length == 4);
    for (unsigned enough = 0; enough < 2; ++enough) {
      CHECK(shell_source_operation_begin_owned(source, length));
      shell_source_work_limit(enough ? 32000 : 64);
      bool continues = shell_tokenizer_token_continues_word(&token, 2);
      bool exhausted = shell_source_work_exhausted();
      shell_source_operation_end();
      CHECK(exhausted == !enough && continues == (enough && !separated));
    }
  }
  return true;
}

static bool audit_literal_escape_probe_work(void) {
  char source[1002];
  memset(source, 'a', 1000);
  source[1000] = '\\';
  for (unsigned escaped = 0; escaped < 2; ++escaped) {
    source[1001] = escaped ? 'x' : '\n';
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, sizeof(source), NULL));
    CHECK(shell_tokenizer_next(&state, &token) && token.is_escaped &&
          !token.is_quoted && token.length == sizeof(source));
    for (unsigned enough = 0; enough < 2; ++enough) {
      CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
      shell_source_work_limit(enough ? 32000 : 64);
      bool literal = shell_token_is_literal(&token);
      bool exhausted = shell_source_work_exhausted();
      shell_source_operation_end();
      CHECK(exhausted == !enough);
      if (enough)
        CHECK(literal == !!escaped);
    }
  }
  return true;
}

static bool audit_heredoc_operator_probe_work(void) {
  char source[1010];
  memset(source, '0', 1000);
  memcpy(source + 1000, "<<Q\nbody\nQ", 10);
  shell_tokenizer_state_t state;
  shell_token_t token;
  CHECK(shell_tokenizer_init(&state, source, sizeof(source), NULL));
  CHECK(shell_tokenizer_next(&state, &token) &&
        token.type == SHELL_TOKEN_HEREDOC && token.length == 1003);
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    shell_source_work_limit(enough ? 32000 : 64);
    size_t operator_position = 0;
    bool found = heredoc_token_operator_position(&token, &operator_position);
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough);
    if (enough)
      CHECK(found && operator_position == 1000);
  }
  return true;
}

static bool audit_quote_projection_byte(unsigned char byte, bool quoted,
                                        void *context) {
  (void)byte;
  (void)quoted;
  ++*(size_t *)context;
  return true;
}

static bool audit_quote_projection_work(void) {
  char source[1001];
  memset(source, '\'', 1000);
  source[1000] = 'x';
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    shell_source_work_limit(enough ? 32000 : 64);
    size_t count = 0;
    bool ok = shell_source_visit_quoted_word(
        source, sizeof(source), audit_quote_projection_byte, &count);
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough);
    CHECK(ok == !!enough && count == (enough ? 1 : 0));
  }
  return true;
}

static bool audit_empty_process_elision_work(void) {
  char source[999];
  for (size_t i = 0; i < sizeof(source); i += 3)
    memcpy(source + i, "<()", 3);
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    shell_source_work_limit(enough ? 32000 : 64);
    bool elided = shell_source_word_is_elided(source, sizeof(source));
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough && elided == !!enough);
  }
  return true;
}

static bool audit_conditional_trivia_work(void) {
  char source[1006];
  memcpy(source, "[[", 2);
  memset(source + 2, ' ', 1000);
  memcpy(source + 1002, "x ]]", 4);
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    shell_source_work_limit(enough ? 32000 : 64);
    shell_conditional_t condition =
        shell_conditional_parse(source, sizeof(source), 0);
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough);
    if (enough)
      CHECK(condition.frame == SHELL_CONDITIONAL_COMPLETE &&
            condition.after == sizeof(source));
    else
      CHECK(condition.frame == SHELL_CONDITIONAL_LIMIT);
  }
  return true;
}

static bool audit_word_decoder_work(void) {
  char source[1001];
  memset(source, '\'', 1000);
  source[1000] = 'x';
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    shell_source_work_limit(enough ? 32000 : 64);
    size_t length = 0;
    shell_process_status_t status =
        shell_measure_decoded_word(source, sizeof(source), &length);
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough &&
          status == (enough ? SHELL_PROCESS_OK : SHELL_PROCESS_EOUTPUT_LIMIT) &&
          length == (enough ? 1 : 0));
  }
  return true;
}

static bool audit_committed_function_body(void) {
  const char *invalid[] = {"function { :; }", "function f echo x", "f() :;"};
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i)
    CHECK(!shell_tokenizer_list_syntax_valid(invalid[i], strlen(invalid[i])));
  const char *valid[] = {"function { { :; }", "function 1 [[ x ]]", "f()"};
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); ++i)
    CHECK(shell_tokenizer_list_syntax_valid(valid[i], strlen(valid[i])));
  return true;
}

static bool audit_unfinished_word_range(void) {
  const char *sources[] = {"echo 'x \t\n", "echo \"x \t", "echo `x \t\n",
                           "echo $'x\\' \t", "echo \"`x \t\n"};
  shell_parse_result_t result;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    size_t n = strlen(sources[i]);
    CHECK(shell_parse_fast(sources[i], n, NULL, &result) == SHELL_OK &&
          result.count == 1 && result.cmds[0].start == 0 &&
          result.cmds[0].len == n);
    shell_limits_t strict = SHELL_LIMITS_DEFAULT;
    strict.strict_mode = true;
    CHECK(shell_parse_fast(sources[i], n, &strict, &result) == SHELL_EPARSE);
  }
  const char complete[] = "echo 'x ' \t";
  CHECK(shell_parse_fast(complete, sizeof(complete) - 1, NULL, &result) ==
            SHELL_OK &&
        result.count == 1 && result.cmds[0].len == 9);
  return true;
}

static bool audit_heredoc_delimiter_frame_work(void) {
  char source[1002];
  for (unsigned quoted = 0; quoted < 2; ++quoted) {
    memset(source, 'a', sizeof(source));
    if (quoted)
      source[0] = source[sizeof(source) - 1] = '\'';
    for (unsigned enough = 0; enough < 2; ++enough) {
      CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
      shell_source_work_limit(enough ? 32000 : 64);
      size_t after = 0;
      shell_source_pending_heredoc_t pending;
      shell_source_heredoc_word_status_t status =
          shell_source_probe_heredoc_delimiter(source, sizeof(source), &after,
                                               &pending);
      bool exhausted = shell_source_work_exhausted();
      shell_source_operation_end();
      CHECK(exhausted == !enough);
      if (enough)
        CHECK(status == SHELL_HEREDOC_WORD_COMPLETE &&
              after == sizeof(source) && pending.word == source &&
              pending.word_length == sizeof(source));
      else
        CHECK(status != SHELL_HEREDOC_WORD_COMPLETE);
    }
  }
  return true;
}

static bool audit_parameter_glob_prefilter_work(void) {
  char source[1000];
  memset(source, 'a', sizeof(source));
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    shell_source_work_limit(enough ? 32000 : 64);
    unsigned kinds =
        shell_source_word_parameter_value_glob_kinds(source, sizeof(source));
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough && kinds == 0);
  }
  const char pattern[] = "${a:-*}";
  CHECK(shell_source_word_parameter_value_glob_kinds(pattern,
                                                     sizeof(pattern) - 1) &
        SHELL_SOURCE_GLOB_PLAIN);
  return true;
}

static bool audit_literal_heredoc_newline_work(void) {
  char source[1006];
  for (unsigned connector = 0; connector < 2; ++connector) {
    size_t prefix = connector ? 4 : 2;
    memcpy(source, connector ? "$(:;" : "$(", prefix);
    memset(source + prefix, '\n', 1000);
    memcpy(source + prefix + 1000, ":)", 2);
    size_t n = prefix + 1002;
    for (unsigned enough = 0; enough < 2; ++enough) {
      CHECK(shell_source_operation_begin_owned(source, n));
      shell_source_work_limit(enough ? 32000 : 1500);
      size_t after = 0;
      shell_source_heredoc_word_status_t status =
          shell_source_heredoc_fragment(source, n, &after);
      bool exhausted = shell_source_work_exhausted();
      shell_source_operation_end();
      CHECK(exhausted == !enough);
      if (enough)
        CHECK(status == SHELL_HEREDOC_WORD_COMPLETE && after == n);
      else
        CHECK(status != SHELL_HEREDOC_WORD_COMPLETE);
    }
  }
  return true;
}

static bool arithmetic_unit_store_checked_values(void) {
  static const char *forms[] = {"i++", "++i", "i --", "-- i"};
  for (unsigned j = 0; j < 4; ++j) {
    shell_arithmetic_scalar_update_t store;
    CHECK(shell_arithmetic_scalar_update(forms[j], strlen(forms[j]), &store));
    CHECK(store.name_length == 1u && store.name[0] == 'i' &&
          store.postfix == (j % 2u == 0u));
    for (int64_t before = -1; before <= 1; ++before) {
      int64_t written, result;
      CHECK(shell_arithmetic_apply_scalar_update(&store, before, &written,
                                                 &result));
      CHECK(written == before + (j < 2u ? 1 : -1));
      CHECK(result == (store.postfix ? before : written));
    }
    int64_t written = 17, result = 19;
    CHECK(!shell_arithmetic_apply_scalar_update(
        &store, j < 2u ? INT64_MAX : INT64_MIN, &written, &result));
    CHECK(written == 17 && result == 19);
  }
  static const char *updates[] = {"i+=2+3", "i-=7", "i+=-3", "i-=-3"};
  static const int64_t expected[] = {7, -5, -1, 5};
  for (unsigned j = 0; j < 4; ++j) {
    shell_arithmetic_scalar_update_t store;
    int64_t written, result;
    CHECK(
        shell_arithmetic_scalar_update(updates[j], strlen(updates[j]), &store));
    CHECK(shell_arithmetic_apply_scalar_update(&store, 2, &written, &result));
    CHECK(written == expected[j] && result == written && !store.postfix);
  }
  shell_arithmetic_scalar_update_t overflow;
  int64_t written = 17, result = 19;
  CHECK(shell_arithmetic_scalar_update("i+=2", 4, &overflow));
  CHECK(!shell_arithmetic_apply_scalar_update(&overflow, INT64_MAX - 1,
                                              &written, &result));
  CHECK(written == 17 && result == 19);
  CHECK(shell_arithmetic_scalar_update("i+=other", 8, &overflow));
  CHECK(!overflow.operand_known &&
        !shell_arithmetic_apply_scalar_update(&overflow, 1, &written, &result));
  CHECK(shell_arithmetic_scalar_update("i=2+3", 5, &overflow));
  CHECK(shell_arithmetic_apply_scalar_update(&overflow, INT64_MIN, &written,
                                             &result));
  CHECK(written == 5 && result == 5 &&
        overflow.operation == SHELL_ARITH_UPDATE_ASSIGN);
  CHECK(!shell_arithmetic_scalar_update("i==1", 4, &overflow));
  CHECK(shell_arithmetic_scalar_update("i*=3", 4, &overflow));
  CHECK(shell_arithmetic_apply_scalar_update(&overflow, -4, &written, &result));
  CHECK(written == -12 && result == written);
  CHECK(!shell_arithmetic_apply_scalar_update(&overflow, INT64_MAX, &written,
                                              &result));
  CHECK(shell_arithmetic_scalar_update("i/=3", 4, &overflow));
  CHECK(shell_arithmetic_apply_scalar_update(&overflow, -7, &written, &result));
  CHECK(written == -2 && result == written);
  CHECK(shell_arithmetic_scalar_update("i%=3", 4, &overflow));
  CHECK(shell_arithmetic_apply_scalar_update(&overflow, -7, &written, &result));
  CHECK(written == -1 && result == written);
  CHECK(shell_arithmetic_scalar_update("i<<=2", 5, &overflow));
  CHECK(shell_arithmetic_apply_scalar_update(&overflow, 3, &written, &result));
  CHECK(written == 12 && result == written);
  CHECK(!shell_arithmetic_apply_scalar_update(&overflow, INT64_MAX, &written,
                                              &result));
  CHECK(shell_arithmetic_scalar_update("i>>=2", 5, &overflow));
  CHECK(shell_arithmetic_apply_scalar_update(&overflow, -7, &written, &result));
  CHECK(written == -2 && result == written);
  CHECK(shell_arithmetic_scalar_update("i<<=64", 6, &overflow));
  CHECK(!shell_arithmetic_apply_scalar_update(&overflow, 1, &written, &result));
  CHECK(shell_arithmetic_scalar_update("i/=0", 4, &overflow));
  CHECK(!shell_arithmetic_apply_scalar_update(&overflow, 7, &written, &result));
  CHECK(shell_arithmetic_scalar_update("i%=-1", 5, &overflow));
  CHECK(!shell_arithmetic_apply_scalar_update(&overflow, INT64_MIN, &written,
                                              &result));
  CHECK(shell_arithmetic_scalar_update("i&=7", 4, &overflow));
  CHECK(shell_arithmetic_apply_scalar_update(&overflow, -1, &written, &result));
  CHECK(written == 7 && result == written);
  CHECK(shell_arithmetic_scalar_update("i^=3", 4, &overflow));
  CHECK(shell_arithmetic_apply_scalar_update(&overflow, 6, &written, &result));
  CHECK(written == 5 && result == written);
  CHECK(shell_arithmetic_scalar_update("i|=-1", 5, &overflow));
  CHECK(shell_arithmetic_apply_scalar_update(&overflow, 0, &written, &result));
  CHECK(written == -1 && result == written);
  static const char *invalid[] = {"a[0]++", "i++ + 1", "++$i", "i++++", "++"};
  for (unsigned j = 0; j < sizeof(invalid) / sizeof(invalid[0]); ++j) {
    shell_arithmetic_scalar_update_t store;
    CHECK(!shell_arithmetic_scalar_update(invalid[j], strlen(invalid[j]),
                                          &store));
  }
  return true;
}

static bool arithmetic_for_exact_field_boundaries(void) {
  const char *source = " i=0 ; i<3 ; ++i ";
  shell_arithmetic_for_fields_t fields;
  CHECK(shell_tokenizer_arithmetic_for_fields(source, strlen(source), &fields));
  CHECK(fields.starts[0] == 0u && fields.lengths[0] == 5u);
  CHECK(fields.starts[1] == 6u && fields.lengths[1] == 5u);
  CHECK(fields.starts[2] == 12u && fields.lengths[2] == 5u);
  source = ";;";
  CHECK(shell_tokenizer_arithmetic_for_fields(source, 2, &fields));
  CHECK(fields.starts[0] == 0u && fields.starts[1] == 1u &&
        fields.starts[2] == 2u && !fields.lengths[0] && !fields.lengths[1] &&
        !fields.lengths[2]);
  source = "i=';';x;step";
  CHECK(shell_tokenizer_arithmetic_for_fields(source, strlen(source), &fields));
  CHECK(fields.lengths[0] == 5u && fields.starts[1] == 6u &&
        fields.lengths[1] == 1u && fields.starts[2] == 8u &&
        fields.lengths[2] == 4u);
  CHECK(!shell_tokenizer_arithmetic_for_fields("i;c", 3, &fields));
  CHECK(!shell_tokenizer_arithmetic_for_fields("(i;j);c;s", 9, &fields));
  return true;
}

static bool arithmetic_update_lookup(const char *name, size_t length,
                                     int64_t *value, void *context) {
  unsigned *reads = context;
  if (length != 1u)
    return false;
  if (name[0] == 'i') {
    ++reads[0];
    *value = 2;
    return true;
  }
  if (name[0] == 'j') {
    ++reads[1];
    *value = 3;
    return true;
  }
  return false;
}
static bool arithmetic_update_resolves_against_incoming_bindings(void) {
  shell_arithmetic_scalar_update_t plan;
  int64_t written = 17, result = 19;
  unsigned reads[2] = {0};
  CHECK(shell_arithmetic_scalar_update("i=j+1", 5, &plan));
  CHECK(shell_arithmetic_resolve_update(&plan, arithmetic_update_lookup, reads,
                                        &written, &result));
  CHECK(written == 4 && result == 4 && reads[0] == 0u && reads[1] == 1u);
  CHECK(shell_arithmetic_scalar_update("i+=j", 4, &plan));
  CHECK(shell_arithmetic_resolve_update(&plan, arithmetic_update_lookup, reads,
                                        &written, &result));
  CHECK(written == 5 && result == 5 && reads[0] == 1u && reads[1] == 2u);
  CHECK(shell_arithmetic_scalar_update("i=x", 3, &plan));
  CHECK(!shell_arithmetic_resolve_update(&plan, arithmetic_update_lookup, reads,
                                         &written, &result));
  CHECK(written == 5 && result == 5 && reads[0] == 1u);
  return true;
}

static bool arithmetic_for_phase_value_and_store_are_separate(void) {
  unsigned reads[2] = {0};
  shell_arithmetic_for_result_t result;
  CHECK(shell_arithmetic_for_evaluate(" ", 1, SHELL_ARITH_FOR_INITIALIZE,
                                      arithmetic_update_lookup, reads,
                                      &result));
  CHECK(result.empty && !result.store && !result.value);
  CHECK(shell_arithmetic_for_evaluate("", 0, SHELL_ARITH_FOR_CONDITION,
                                      arithmetic_update_lookup, reads,
                                      &result));
  CHECK(result.empty && !result.store && result.value == 1);
  CHECK(shell_arithmetic_for_evaluate("i=0", 3, SHELL_ARITH_FOR_INITIALIZE,
                                      arithmetic_update_lookup, reads,
                                      &result));
  CHECK(result.store && !result.empty && !result.value && !result.written &&
        !reads[0]);
  CHECK(shell_arithmetic_for_evaluate("i<j", 3, SHELL_ARITH_FOR_CONDITION,
                                      arithmetic_update_lookup, reads,
                                      &result));
  CHECK(!result.store && result.value == 1 && reads[0] == 1u && reads[1] == 1u);
  CHECK(shell_arithmetic_for_evaluate("i++", 3, SHELL_ARITH_FOR_ADVANCE,
                                      arithmetic_update_lookup, reads,
                                      &result));
  CHECK(result.store && result.value == 2 && result.written == 3);
  CHECK(!shell_arithmetic_for_evaluate("i+=x", 4, SHELL_ARITH_FOR_ADVANCE,
                                       arithmetic_update_lookup, reads,
                                       &result));
  CHECK(result.store && result.value == 2 && result.written == 3);
  return true;
}

static bool arithmetic_for_control_nonlocal_transfer_never_advances(void) {
  shell_arithmetic_for_control_t state;
  shell_arithmetic_for_result_t truth = {.value = 1};
  uint16_t raw;
  for (unsigned transfer = SHELL_ARITH_FOR_BODY_OUTER_BREAK;
       transfer <= SHELL_ARITH_FOR_BODY_OUTER_CONTINUE; ++transfer) {
    CHECK(shell_arithmetic_for_control_begin(74u, &state));
    CHECK(shell_arithmetic_for_control_expression(
        &state, SHELL_ARITH_FOR_INITIALIZE, &truth));
    CHECK(shell_arithmetic_for_control_expression(
        &state, SHELL_ARITH_FOR_CONDITION, &truth));
    CHECK(!shell_arithmetic_for_control_body(
        &state, (shell_arithmetic_for_body_transfer_t)transfer, 2u));
    CHECK(shell_arithmetic_for_control_body(
        &state, (shell_arithmetic_for_body_transfer_t)transfer, 1u));
    CHECK(state.phase == SHELL_ARITH_FOR_CONTROL_TRANSFERRED &&
          state.observed_status == 1u);
    CHECK(!shell_arithmetic_for_control_result(&state, &raw));
    CHECK(!shell_arithmetic_for_control_expression(
        &state, SHELL_ARITH_FOR_ADVANCE, &truth));
  }
  return true;
}

static bool arithmetic_for_control_preserves_completed_body_status(void) {
  shell_arithmetic_for_control_t control;
  shell_arithmetic_for_result_t zero = {.value = 0}, one = {.value = 1};
  uint16_t raw = 19;
  CHECK(shell_arithmetic_for_control_begin(74u, &control));
  CHECK(shell_arithmetic_for_control_expression(
      &control, SHELL_ARITH_FOR_INITIALIZE, &zero));
  CHECK(control.observed_status == 74u);
  CHECK(shell_arithmetic_for_control_expression(
      &control, SHELL_ARITH_FOR_CONDITION, &one));
  CHECK(control.observed_status == 74u);
  CHECK(shell_arithmetic_for_control_body(&control, SHELL_ARITH_FOR_BODY_NORMAL,
                                          18u));
  CHECK(shell_arithmetic_for_control_expression(
      &control, SHELL_ARITH_FOR_ADVANCE, &zero));
  CHECK(shell_arithmetic_for_control_expression(
      &control, SHELL_ARITH_FOR_CONDITION, &one));
  CHECK(control.observed_status == 18u);
  CHECK(shell_arithmetic_for_control_body(&control,
                                          SHELL_ARITH_FOR_BODY_CONTINUE, 1u));
  CHECK(shell_arithmetic_for_control_expression(&control,
                                                SHELL_ARITH_FOR_ADVANCE, &one));
  CHECK(shell_arithmetic_for_control_expression(
      &control, SHELL_ARITH_FOR_CONDITION, &zero));
  CHECK(shell_arithmetic_for_control_result(&control, &raw) && raw == 1u);
  CHECK(!shell_arithmetic_for_control_expression(
      &control, SHELL_ARITH_FOR_ADVANCE, &one));
  CHECK(shell_arithmetic_for_control_begin(74u, &control));
  CHECK(shell_arithmetic_for_control_expression(
      &control, SHELL_ARITH_FOR_INITIALIZE, &zero));
  CHECK(shell_arithmetic_for_control_expression(
      &control, SHELL_ARITH_FOR_CONDITION, &zero));
  CHECK(shell_arithmetic_for_control_result(&control, &raw) && raw == 1u);
  CHECK(shell_arithmetic_for_control_begin(74u, &control));
  CHECK(shell_arithmetic_for_control_expression(
      &control, SHELL_ARITH_FOR_INITIALIZE, &zero));
  CHECK(shell_arithmetic_for_control_expression(
      &control, SHELL_ARITH_FOR_CONDITION, &one));
  CHECK(shell_arithmetic_for_control_body(&control, SHELL_ARITH_FOR_BODY_RETURN,
                                          74u));
  CHECK(!shell_arithmetic_for_control_result(&control, &raw));
  CHECK(!shell_arithmetic_for_control_expression(
      &control, SHELL_ARITH_FOR_ADVANCE, &one));
  return true;
}

static bool
arithmetic_for_private_body_inventory_is_not_source_admission(void) {
  const char *source = "for ((i=0;i<2;++i)); do for j in a; do :; done; done";
  shell_loop_span_t spans[2];
  size_t count;
  bool heredoc;
  CHECK(shell_tokenizer_analysis_spans(source, strlen(source), spans, 2, &count,
                                       &heredoc, false) == SHELL_OK);
  CHECK(count == 2u && !heredoc);
  CHECK(spans[0].kind == SHELL_LOOP_FOR_ARITHMETIC && spans[0].start == 0u &&
        spans[0].end == strlen(source));
  shell_arithmetic_for_source_t header;
  CHECK(shell_tokenizer_arithmetic_for_source(source, strlen(source), 0,
                                              &header));
  CHECK(spans[0].guard_start == header.header_start &&
        spans[0].guard_end == header.header_end);
  CHECK(spans[0].body_start ==
            (size_t)(strstr(source, "do for") - source) + 2u &&
        spans[1].kind == SHELL_LOOP_FOR_LIST);
  CHECK(shell_tokenizer_loop_spans(source, strlen(source), spans, 2, &count) ==
            SHELL_OK &&
        count == 1u);
  return true;
}

static bool arithmetic_for_absolute_source_coordinates(void) {
  const char *source = ":; for (( i=0 ; i<3 ; ++i )); do :; done";
  shell_arithmetic_for_source_t header;
  CHECK(shell_tokenizer_arithmetic_for_source(source, strlen(source), 3u,
                                              &header));
  CHECK(header.header_start == 7u && header.header_end == 28u);
  CHECK(header.fields.lengths[0] == 5u &&
        !memcmp(source + header.fields.starts[0], " i=0 ", 5));
  CHECK(header.fields.lengths[1] == 5u &&
        !memcmp(source + header.fields.starts[1], " i<3 ", 5));
  CHECK(header.fields.lengths[2] == 5u &&
        !memcmp(source + header.fields.starts[2], " ++i ", 5));
  CHECK(!shell_tokenizer_arithmetic_for_source(source, strlen(source), 0u,
                                               &header));
  CHECK(
      !shell_tokenizer_arithmetic_for_source("for ((i;2))", 11u, 0u, &header));
  CHECK(
      !shell_tokenizer_arithmetic_for_source("for ((i;2;3)", 12u, 0u, &header));
  return true;
}

static bool audit_arithmetic_blank_work(void) {
  char source[1001];
  memset(source, ' ', sizeof(source) - 1);
  source[sizeof(source) - 1] = '1';
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    shell_source_work_limit(enough ? 32000 : 128);
    shell_arithmetic_result_t result =
        shell_arithmetic_analyze(source, sizeof(source));
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough && result.supported == !!enough);
    if (enough)
      CHECK(result.known && result.value == 1);
  }
  return true;
}

static void audit_arithmetic_name(const char *name, size_t length,
                                  void *context) {
  (void)name;
  *(size_t *)context = length;
}

static bool audit_arithmetic_identifier_work(void) {
  char source[1000];
  memset(source, 'a', sizeof(source));
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    shell_source_work_limit(enough ? 32000 : 128);
    size_t name_length = 0;
    shell_arithmetic_scalar_result_t result = shell_arithmetic_analyze_scalar(
        source, sizeof(source), audit_arithmetic_name, &name_length);
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough && result.result.supported == !!enough);
    CHECK(name_length == (enough ? sizeof(source) : 0));
    if (enough)
      CHECK(result.references && !result.result.known);
  }
  return true;
}

static bool audit_arithmetic_unary_replay_work(void) {
  char source[1001];
  memset(source, '~', sizeof(source) - 1);
  source[sizeof(source) - 1] = '0';
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    shell_source_work_limit(enough ? 32000 : 4500);
    shell_arithmetic_result_t result =
        shell_arithmetic_analyze(source, sizeof(source));
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough && result.supported == !!enough);
    if (enough)
      CHECK(result.known && result.value == 0);
  }
  return true;
}

static bool audit_loop_record_layout(void) {
  const char source[] = "while read file; do wc -l \"$file\"; done";
  shell_command_t *commands = NULL;
  size_t count = 0;
  CHECK(shell_tokenize_commands(source, sizeof(source) - 1, &commands,
                                &count) == SHELL_TOKENIZE_OK);
  bool ok = count == 3 && commands[0].token_count == 4 &&
            commands[1].token_count >= 4;
  shell_commands_free(commands, count);
  CHECK(ok);
  return true;
}

static bool audit_case_in_loop_word_roles(void) {
  const char *literal[] = {
      "while :; do case x in x) declare a=*;; esac; done",
      "while :; do case x in x) a=*;; esac; done",
      "while :; do case * in x) :;; esac; done",
      "until :; do case x in x) declare a[0]=*;; esac; done"};
  for (size_t i = 0; i < sizeof(literal) / sizeof(*literal); ++i)
    CHECK(check_case_lexical_features(
        literal[i], SHELL_FEAT_LOOPS | SHELL_FEAT_CASE,
        SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB, 0, -1));
  CHECK(check_case_lexical_features(
      "while :; do case x in x) echo a=*;; esac; done",
      SHELL_FEAT_LOOPS | SHELL_FEAT_CASE | SHELL_FEAT_GLOBS, 0, 1, -1));
  const char source[] = "while :; do case x in x) declare a=*;; esac; done";
  shell_command_t *commands = NULL;
  size_t count = 0;
  CHECK(shell_tokenize_commands(source, sizeof(source) - 1, &commands,
                                &count) == SHELL_TOKENIZE_OK);
  bool body = false;
  for (size_t i = 0; i < count; ++i)
    if ((commands[i].group_kinds & SHELL_GROUP_CASE) && commands[i].token_count)
      body |= commands[i].group_depth == 1 && !commands[i].has_globs &&
              commands[i].tokens[0].length == 7 &&
              !memcmp(commands[i].tokens[0].start, "declare", 7);
  shell_commands_free(commands, count);
  CHECK(body);
  return true;
}

static bool audit_expansion_metadata_search_work(void) {
  char source[1011];
  memcpy(source, "echo ${x:-", 10);
  memset(source + 10, 'a', 1000);
  source[1010] = '}';
  for (unsigned enough = 0; enough < 2; ++enough) {
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, sizeof(source), NULL));
    CHECK(shell_tokenizer_next(&state, &token) && token.length == 4);
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    shell_source_work_limit(enough ? 32000 : 2500);
    bool ok = shell_tokenizer_next(&state, &token);
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough && ok == !!enough);
    if (enough)
      CHECK(token.type == SHELL_TOKEN_VARIABLE && token.position == 5 &&
            token.length == sizeof(source) - 5 && !token.is_escaped &&
            !token.is_quoted);
    else
      CHECK(state.heredoc_error);
  }
  return true;
}

static bool audit_conditional_frame_line_work(void) {
  char source[1006];
  memcpy(source, "[[ ", 3);
  memset(source + 3, 'a', 1000);
  memcpy(source + 1003, " ]]", 3);
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    shell_source_work_limit(enough ? 32000 : 1500);
    size_t after = 0;
    bool ok =
        shell_source_conditional_frame_after(source, sizeof(source), 0, &after);
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough && ok == !!enough);
    CHECK(after == (enough ? sizeof(source) : 0));
  }
  const char multiline[] = "[[\nx ]]";
  size_t after = 0;
  CHECK(!shell_source_conditional_frame_after(multiline, sizeof(multiline) - 1,
                                              0, &after));
  return true;
}

static bool audit_conditional_parameter_name_work(void) {
  char source[1001];
  source[0] = '$';
  memset(source + 1, 'a', 1000);
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    shell_source_work_limit(enough ? 32000 : 2500);
    size_t name_length = 0;
    bool ok = shell_conditional_visit_parameters(
        source, sizeof(source), audit_arithmetic_name, &name_length);
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough && ok == !!enough);
    CHECK(name_length == (enough ? 1000u : 0u));
  }
  return true;
}

static bool audit_conditional_arithmetic_projection_work(void) {
  char source[1001];
  memset(source, '\'', 1000);
  source[1000] = '1';
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    shell_source_work_limit(enough ? 32000 : 3000);
    shell_arithmetic_scalar_result_t result =
        shell_conditional_arithmetic_operand(source, sizeof(source), NULL, 0,
                                             false, NULL, NULL);
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough && result.result.supported == !!enough);
    if (enough)
      CHECK(result.result.known && result.result.value == 1);
  }
  return true;
}

static bool audit_scalar_arithmetic_prescreen_work(void) {
  char source[1001];
  memset(source, 'a', 1000);
  for (unsigned slash = 0; slash < 2; ++slash) {
    source[1000] = slash ? '\\' : '$';
    for (unsigned enough = 0; enough < 2; ++enough) {
      CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
      shell_source_work_limit(enough ? 32000 : 64);
      size_t name_length = 0;
      shell_arithmetic_scalar_result_t result = shell_arithmetic_analyze_scalar(
          source, sizeof(source), audit_arithmetic_name, &name_length);
      bool exhausted = shell_source_work_exhausted();
      shell_source_operation_end();
      CHECK(exhausted == !enough && !result.result.supported && !name_length);
    }
  }
  return true;
}

/* Work allowances in this cluster account for the removal of two redundant
 * redirect/group scans. Preserve the previous margin below the measured
 * successful cost, so the insufficient-budget paths still exercise refusal. */
static bool audit_fast_range_trim_work(void) {
  char source[1009];
  memcpy(source, "echo x", 6);
  memset(source + 6, ' ', 1000);
  memcpy(source + 1006, "; :", 3);
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    shell_source_work_limit(enough ? 64000 : 20276);
    shell_parse_result_t result;
    shell_error_t status =
        shell_parse_fast(source, sizeof(source), NULL, &result);
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough);
    if (enough)
      CHECK(status == SHELL_OK && result.count == 2 &&
            result.cmds[0].len == 6 && result.cmds[1].len == 1);
    else
      CHECK(status == SHELL_ETRUNC &&
            (result.status & SHELL_STATUS_WORK_LIMIT));
  }
  return true;
}

static bool audit_fast_comment_work(void) {
  char source[1010];
  memcpy(source, "echo x #", 8);
  memset(source + 8, 'a', 1000);
  memcpy(source + 1008, "\n:", 2);
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    shell_source_work_limit(enough ? 64000 : 12276);
    shell_parse_result_t result;
    shell_error_t status =
        shell_parse_fast(source, sizeof(source), NULL, &result);
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough);
    if (enough)
      CHECK(status == SHELL_OK && result.count == 2 &&
            result.cmds[0].len == 6 && result.cmds[1].len == 1);
    else
      CHECK(status == SHELL_ETRUNC &&
            (result.status & SHELL_STATUS_WORK_LIMIT));
  }
  return true;
}

static bool audit_unfinished_extglob_range(void) {
  static const char *const sources[] = {"echo @(a|b ", "echo @(a ; b",
                                        "echo @(",     "echo !(a",
                                        "echo x*(a|b", "echo @\\\n(a|b "};
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    size_t n = strlen(sources[i]);
    shell_parse_result_t result;
    shell_limits_t limits = SHELL_LIMITS_DEFAULT;
    limits.strict_mode = false;
    CHECK(shell_parse_fast(sources[i], n, &limits, &result) == SHELL_OK);
    CHECK(result.count == 1 && result.group_count == 0);
    CHECK(result.cmds[0].start == 0 && result.cmds[0].len == n);
    CHECK(result.cmds[0].group_depth == 0 && !result.cmds[0].group_kinds);
    CHECK(result.cmds[0].features & SHELL_FEAT_EXTGLOB);
    CHECK(!(result.cmds[0].features &
            (SHELL_FEAT_GROUP | SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND)));
    limits.strict_mode = true;
    CHECK(shell_parse_fast(sources[i], n, &limits, &result) != SHELL_OK);
    CHECK(shell_parse_draft(sources[i], n, NULL, &draft) ==
          SHELL_SOURCE_INCOMPLETE);
  }
  CHECK(check_fast_features("echo @(a|b)", SHELL_FEAT_EXTGLOB,
                            SHELL_FEAT_GROUP | SHELL_FEAT_PIPELINE));
  CHECK(check_fast_features("echo \"@(a\"", 0, SHELL_FEAT_EXTGLOB));
  return true;
}

static bool audit_fast_extra_work(const char *source, size_t length,
                                  size_t budget, uint32_t features) {
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source, length));
    shell_source_work_limit(enough ? 200000 : budget);
    shell_parse_result_t result;
    shell_error_t status = shell_parse_fast(source, length, NULL, &result);
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough);
    if (enough)
      CHECK(status == SHELL_OK && result.count == 1 &&
            result.cmds[0].len == length &&
            (result.cmds[0].features & features) == features);
    else
      CHECK(status == SHELL_ETRUNC &&
            (result.status & SHELL_STATUS_WORK_LIMIT));
  }
  return true;
}

static bool audit_declaration_equals_search_work(void) {
  char source[1008];
  memcpy(source, "declare ", 8);
  memset(source + 8, 'a', 1000);
  return audit_fast_extra_work(source, sizeof(source), 80852, 0);
}

static bool audit_arithmetic_feature_blank_work(void) {
  char source[1011];
  memcpy(source, "echo $((", 8);
  memset(source + 8, ' ', 1000);
  memcpy(source + 1008, "x))", 3);
  return audit_fast_extra_work(source, sizeof(source), 6250, SHELL_FEAT_ARITH);
}

static bool audit_combined_redirect_gap_work(void) {
  char source[1008];
  memcpy(source, "echo &>", 7);
  memset(source + 7, ' ', 1000);
  source[1007] = 'f';
  return audit_fast_extra_work(source, sizeof(source), 18790,
                               SHELL_FEAT_COMBINED_REDIRECT);
}

static bool audit_conditional_rhs_quote_work(void) {
  char source[1011];
  memcpy(source, "[[ x == ", 8);
  memset(source + 8, '\'', 1000);
  memcpy(source + 1008, " ]]", 3);
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    shell_source_work_limit(enough ? 32000 : 1750);
    shell_conditional_t result =
        shell_conditional_parse(source, sizeof(source), 0);
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough);
    CHECK(result.frame ==
          (enough ? SHELL_CONDITIONAL_COMPLETE : SHELL_CONDITIONAL_LIMIT));
    if (enough)
      CHECK(result.after == sizeof(source));
  }
  return true;
}

static bool audit_source_document_operator_work(void) {
  char complete[1008], partial[1005];
  memset(complete, '0', 1000);
  memcpy(complete + 1000, "<<Q\nx\nQ\n", 8);
  memset(partial, '0', 1000);
  memcpy(partial + 1000, "<<'\xc3\xa9", 5);
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(complete, sizeof(complete)));
    shell_source_work_limit(enough ? 200000 : 42680);
    shell_source_status_t status =
        shell_parse_draft(complete, sizeof(complete), NULL, &draft);
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough);
    CHECK(status == (enough ? SHELL_SOURCE_COMPLETE : SHELL_SOURCE_TRUNCATED));
    if (enough)
      CHECK(draft.heredoc_count == 1 &&
            draft.heredocs[0].delimiter_word.start == 1002 &&
            draft.heredocs[0].delimiter_word.length == 1);
    else
      CHECK(draft.work_limit_exceeded);
    CHECK(shell_source_operation_begin_owned(partial, sizeof(partial)));
    shell_source_work_limit(enough ? 32000 : 4500);
    status = shell_source_bytes_status(partial, sizeof(partial));
    exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough);
    CHECK(status == (enough ? SHELL_SOURCE_COMPLETE : SHELL_SOURCE_TRUNCATED));
  }
  return true;
}

static bool audit_builtin_scalar_parameter_work(void) {
  char source[1001];
  source[0] = '$';
  memset(source + 1, 'a', 1000);
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    shell_source_work_limit(enough ? 32000 : 64);
    bool scalar = shell_builtin_parameter_is_scalar(source, sizeof(source));
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough && scalar == !!enough);
  }
  CHECK(!shell_builtin_parameter_is_scalar("$@", 2));
  return true;
}

static bool audit_builtin_literal(unsigned char byte, void *context) {
  (void)byte;
  ++*(size_t *)context;
  return true;
}

static void audit_builtin_dynamic(const char *word, size_t length, bool quoted,
                                  void *context) {
  (void)word;
  (void)length;
  (void)quoted;
  ++*(size_t *)context;
}

static bool audit_builtin_word_projection_work(void) {
  char source[1001];
  memset(source, '\'', 1000);
  source[1000] = 'x';
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    shell_source_work_limit(enough ? 32000 : 64);
    size_t count = 0;
    bool ok = shell_builtin_visit_single_word(source, sizeof(source),
                                              audit_builtin_literal,
                                              audit_builtin_dynamic, &count);
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough && ok == !!enough && count == (enough ? 1 : 0));
  }
  return true;
}

static bool audit_static_value_nul_search_work(void) {
  char source[1000];
  memset(source, 'a', sizeof(source));
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source, sizeof(source)));
    shell_source_work_limit(enough ? 32000 : 5500);
    size_t length = 0;
    bool ok = shell_word_visit_static_value(source, sizeof(source), NULL, NULL,
                                            &length);
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough && ok == !!enough);
    if (enough)
      CHECK(length == sizeof(source));
  }
  return true;
}

/* Resource failures must not turn a known redirect operand into the entire
 * remaining input, even when the draft retains diagnostic records. */
static bool heredoc_draft_delimiter_replay_exhaustion(void) {
  static const char source[] = "cat <<EOF\nx\nEOF\nnext";
  size_t length = sizeof(source) - 1;
  for (size_t budget = 1; budget <= 300; ++budget) {
    CHECK(shell_source_operation_begin_owned(source, length));
    shell_source_work_limit(budget);
    shell_source_status_t status =
        shell_parse_draft(source, length, NULL, &draft);
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    if (!exhausted)
      continue;
    CHECK(status == SHELL_SOURCE_TRUNCATED && !draft.prefix_length);
    for (uint32_t i = 0; i < draft.heredoc_count; ++i) {
      const shell_source_heredoc_t *doc = &draft.heredocs[i];
      if (doc->redirect != UINT32_MAX) {
        CHECK(doc->delimiter_word.start == 6);
        CHECK(doc->delimiter_word.length == 3);
      }
    }
  }
  CHECK(shell_parse_draft(source, length, NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  CHECK(draft.heredoc_count == 1 && draft.heredocs[0].complete &&
        draft.heredocs[0].confirmed_length == 2);
  return true;
}

static bool heredoc_unprepared_body_not_confirmed(void) {
  static const char source[] = "'EOF'\nx\nEOF\nnext";
  size_t length = sizeof(source) - 1;
  shell_source_pending_heredoc_t pending = {.word = source, .word_length = 5};
  for (unsigned enough = 0; enough < 2; ++enough) {
    CHECK(shell_source_operation_begin_owned(source, length));
    shell_source_work_limit(enough ? 32000 : 1);
    shell_source_heredoc_frame_t frame =
        shell_source_frame_heredoc(source, length, 6, &pending);
    bool exhausted = shell_source_work_exhausted();
    shell_source_operation_end();
    CHECK(exhausted == !enough);
    if (enough)
      CHECK(frame.complete && frame.confirmed_end == 8 && frame.body_end == 8);
    else
      CHECK(!frame.complete && frame.confirmed_end == 6 &&
            frame.body_end == length);
  }
  return true;
}

/* More extglob boundaries than the bounded operation index can retain.
 * A work stop during the fill can change the quote classification on a
 * cache miss, leaving part of the measured allocation unwritten. */
static bool heredoc_decode_fill_exhaustion(void) {
  enum { repetitions = 5000, length = 7 * repetitions + 2 };
  char *source = malloc(length);
  unsigned char *workspace = malloc(3 * length + 100);
  if (!source || !workspace) {
    free(source);
    free(workspace);
    return false;
  }
  for (size_t i = 0; i < repetitions; ++i)
    memcpy(source + 7 * i, "@('ab')", 7);
  source[length - 2] = '\\';
  source[length - 1] = '\n';
  shell_source_pending_heredoc_t pending = {.word = source,
                                            .word_length = length};
  bool valid = true;
  for (unsigned enough = 0; enough < 2; ++enough) {
    memset(workspace, 0xcc, 3 * length + 100);
    shell_source_operation_begin(source, length);
    shell_source_workspace_scope_t previous;
    shell_source_workspace_begin(&previous, source, length, workspace,
                                 3 * length + 100);
    shell_source_work_limit(enough ? 2000000 : 133038);
    shell_source_heredoc_delimiter_t delimiter = {0};
    bool ok = shell_source_prepare_heredoc(&pending, &delimiter);
    bool exhausted = shell_source_work_exhausted();
    valid = valid && exhausted == !enough && ok == !!enough;
    if (ok && enough)
      valid = valid && !delimiter.quoted && delimiter.length == length - 2 &&
              !memcmp(source, delimiter.bytes, length - 2);
    shell_source_workspace_end(&previous);
    shell_source_operation_end();
  }
  free(workspace);
  free(source);
  CHECK(valid);
  return true;
}

static bool supported_tokenizer_work_error_classification(void) {
  static const char source[] = "echo a >f";
  size_t length = sizeof(source) - 1;
  for (size_t budget = 1; budget <= 1000; ++budget) {
    CHECK(shell_source_operation_begin_owned(source, length));
    shell_source_work_limit(budget);
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status = shell_tokenize_supported_commands(
        source, length, true, true, &commands, &count, NULL);
    bool exhausted = shell_source_work_exhausted();
    bool cleared = !commands && !count;
    shell_commands_free(commands, count);
    shell_source_operation_end();
    if (exhausted)
      CHECK(status == SHELL_TOKENIZE_EOVERFLOW && cleared);
    else
      CHECK(status == SHELL_TOKENIZE_OK);
  }
  return true;
}

/* Sweep every work cutoff through the first successful result. In particular,
 * check that an exhaustion in a later pass cannot publish an earlier pass's
 * partially constructed allocating result. The public calls are nested in
 * the operation solely to inject a deterministic work budget. */
static bool allocating_parser_work_cutoffs(void) {
  static const char *const sources[] = {
      "echo x > y z",
      "echo 1>&2 a b",
      "echo a\"b\"${c} $(echo q)",
      "echo ${x:-$(echo hi)}",
      "[[ a == b ]]",
      "((1+2))",
      "echo x; echo y",
      "{ echo x; } >f",
      "echo >&path foo",
      "echo {fd}>file a",
      "case x in x) echo a;; y) echo b;; esac",
      "cat <<EOF\nx\nEOF\necho y"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    const char *source = sources[i];
    const size_t length = strlen(source);
    for (unsigned api = 0; api < 3; ++api) {
      bool reached_success = false;
      for (size_t budget = 0; budget <= 32000; ++budget) {
        CHECK(shell_source_operation_begin_owned(source, length));
        shell_source_work_limit(budget);
        bool exhausted, cleared, success, limit_error;
        if (api == 0) {
          shell_command_info_t *commands = NULL;
          size_t count = 0;
          shell_process_status_t status =
              shell_process_command(source, length, NULL, &commands, &count);
          exhausted = shell_source_work_exhausted();
          cleared = !commands && !count;
          success = status == SHELL_PROCESS_OK;
          limit_error = status == SHELL_PROCESS_EOUTPUT_LIMIT;
          shell_command_infos_free(commands, count);
        } else if (api == 1) {
          shell_processed_commands_t result = {0};
          shell_process_status_t status =
              shell_process_commands(source, length, NULL, &result);
          exhausted = shell_source_work_exhausted();
          cleared = !result.commands && !result.command_count &&
                    !result.groups && !result.group_count &&
                    !result.group_io_ops && !result.group_io_op_count &&
                    !result.case_clauses && !result.case_clause_count;
          success = status == SHELL_PROCESS_OK;
          limit_error = status == SHELL_PROCESS_EOUTPUT_LIMIT;
          shell_processed_commands_free(&result);
        } else {
          shell_command_t *commands = NULL;
          size_t count = 0;
          shell_tokenize_status_t status =
              shell_tokenize_commands(source, length, &commands, &count);
          exhausted = shell_source_work_exhausted();
          cleared = !commands && !count;
          success = status == SHELL_TOKENIZE_OK;
          limit_error = status == SHELL_TOKENIZE_EOVERFLOW;
          shell_commands_free(commands, count);
        }
        shell_source_operation_end();
        if (!(exhausted ? limit_error && cleared : success))
          fprintf(stderr,
                  "allocating parser cutoff: source=%s api=%u "
                  "budget=%zu exhausted=%d cleared=%d\n",
                  source, api, budget, exhausted, cleared);
        CHECK(exhausted ? limit_error && cleared : success);
        if (!exhausted) {
          reached_success = true;
          break;
        }
      }
      CHECK(reached_success);
    }
  }
  return true;
}

static bool syntax_status_within(const char *source, size_t length,
                                 size_t budget, shell_error_t *error) {
  CHECK(shell_source_operation_begin_owned(source, length));
  shell_source_work_limit(budget);
  *error = shell_tokenizer_syntax_status(source, length, 1);
  shell_source_operation_end();
  return true;
}

/* The smallest budget at which a status first appears, or `cap` + 1. */
static bool first_budget_with_status(const char *source, size_t length,
                                     shell_error_t status, size_t cap,
                                     size_t *budget) {
  for (*budget = 0; *budget <= cap; ++*budget) {
    shell_error_t error;
    CHECK(syntax_status_within(source, length, *budget, &error));
    if (error == status)
      break;
  }
  return true;
}

/* `echo <child>; echo '` followed by `tail` letters and a closing quote. */
static size_t tailed_list(char *source, size_t capacity, const char *child,
                          size_t tail) {
  size_t length = (size_t)snprintf(source, capacity, "echo %s; echo '", child);
  memset(source + length, 'x', tail);
  source[length + tail] = '\'';
  return length + tail + 1;
}

/* A parent's scan continues after it queues a child, but a depth-first walk
 * would run the child at its queue point. The child must run on the work
 * budget of that moment: a longer tail costs it only the tail's own byte scan,
 * and its scan work is still charged once the child passes. A child that
 * queues a valid descendant and then fails is judged at its own position in
 * the same way. The public call is nested in an operation solely to inject a
 * deterministic work budget. */
static bool queued_child_keeps_depth_first_work_budget(void) {
  /* The last three queue a valid descendant before they fail. */
  static const char *const failing[] = {
      "$( { )",
      "$( echo ok ) $( { )",
      "$( echo $( { ) )",
      "$( echo $( echo ok ); { )",
      "$( $( echo ok ) | { )",
      "$( echo $( echo $( echo ok ); { ) )",
  };
  static char source[4200];
  for (size_t i = 0; i < sizeof(failing) / sizeof(*failing); ++i) {
    size_t head = tailed_list(source, sizeof(source), failing[i], 0);
    size_t error_budget;
    CHECK(first_budget_with_status(source, head, SHELL_EPARSE, 4096,
                                   &error_budget));
    CHECK(error_budget <= 4096);
    for (size_t tail = 1000; tail <= 3000; tail += 2000) {
      size_t length = tailed_list(source, sizeof(source), failing[i], tail);
      shell_error_t error;
      CHECK(syntax_status_within(source, length, error_budget + tail, &error));
      CHECK(error == SHELL_EPARSE);
      CHECK(syntax_status_within(source, length, error_budget + tail - 1,
                                 &error));
      CHECK(error == SHELL_ETRUNC);
    }
  }
  /* A child that passes leaves the parent's later scan to be paid for. */
  size_t head = tailed_list(source, sizeof(source), "$( echo ok )", 0);
  size_t ok_budget;
  CHECK(first_budget_with_status(source, head, SHELL_OK, 4096, &ok_budget));
  CHECK(ok_budget <= 4096);
  size_t length = tailed_list(source, sizeof(source), "$( echo ok )", 3000);
  shell_error_t error;
  CHECK(syntax_status_within(source, length, ok_budget + 3000, &error));
  CHECK(error == SHELL_ETRUNC);
  CHECK(syntax_status_within(source, length, 64 * length, &error));
  CHECK(error == SHELL_OK);
  return true;
}

/* A validation body's draft collector queues the tasks of the children it
 * receives from inside its own frames. Those tasks wait on the enclosing
 * worklist, which runs them after the collector has rewound past the place
 * they were queued at, so their storage must outlive that rewind. Each
 * unfinished child below queues such a task and a sibling follows it. The
 * verdicts stay those of every unfinished substitution: a syntax error to
 * the strict scans, tolerated by the diagnostic one, never a truncation. */
static bool queued_task_outlives_collecting_walk(void) {
  static const char *const sources[] = {"$($([[ \"$()\" ]])$([[ \"$()\" ]])$(e",
                                        "$($([[ \"$()\"\"$()\" ]])<\"\")$(e"};
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    const char *source = sources[i];
    size_t length = strlen(source);
    shell_parse_result_t result;
    CHECK(shell_parse_fast(source, length, &limits, &result) == SHELL_EPARSE);
    CHECK(shell_parse_fast(source, length, &strict, &result) == SHELL_EPARSE);
    CHECK(shell_tokenizer_syntax_status(source, length, false) == SHELL_OK);
    CHECK(shell_tokenizer_syntax_status(source, length, true) == SHELL_EPARSE);
    CHECK(shell_parse_draft(source, length, NULL, &draft) ==
          SHELL_SOURCE_INCOMPLETE);
    CHECK(shell_parse_fast(source, length, &limits, &draft.prefix) ==
          SHELL_EPARSE);
  }
  return true;
}

/* The range preceding a compound's trailing here-string must not be
 * discarded just because the here-string itself needs no new range. */
static bool compound_herestring_range_capacity(void) {
  static const char source[] = "{ :; } >out <<<x";
  shell_parse_result_t result;
  for (unsigned strict = 0; strict <= 1; ++strict) {
    shell_limits_t limits = SHELL_LIMITS_DEFAULT;
    limits.strict_mode = strict;
    CHECK(shell_parse_fast(source, sizeof(source) - 1, &limits, &result) ==
              SHELL_OK &&
          result.count == 2);
    limits.max_subcommands = 1;
    CHECK(shell_parse_fast(source, sizeof(source) - 1, &limits, &result) ==
              SHELL_ETRUNC &&
          result.count == 1);
    CHECK(shell_parse_fast("{ :; } <<<x", 11, &limits, &result) == SHELL_OK &&
          result.count == 1);
  }
  return true;
}

static bool draft_compound_herestring_range_capacity(void) {
  static const char source[] = "{ :; } >out <<<x";
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  CHECK(shell_parse_draft(source, sizeof(source) - 1, &limits, &draft) ==
            SHELL_SOURCE_COMPLETE &&
        draft.prefix.count == 2);
  limits.max_subcommands = 1;
  CHECK(shell_parse_draft(source, sizeof(source) - 1, &limits, &draft) ==
        SHELL_SOURCE_TRUNCATED);
  CHECK(!draft.prefix_length && !draft.prefix.count && !draft.tail_start);
  return true;
}

static bool draft_for_process_word_prefix(void) {
  static const struct {
    const char *prefix, *suffix;
  } cases[] = {{"for x in <", "(:); do :; done"},
               {"for x in <(echo hi", "); do :; done"},
               {"for x in a<", "(:); do :; done"},
               {"for x in 2<(", ":); do :; done"},
               {"for x in {fd}<", "(:); do :; done"},
               {"for x in <\\\n", "(:); do :; done"},
               {"for x in <\\", "\n(:); do :; done"},
               {"for <", "(:); do :; done"},
               {"for a<(", ":); do :; done"}};
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    char complete[128];
    int n = snprintf(complete, sizeof(complete), "%s%s", cases[i].prefix,
                     cases[i].suffix);
    CHECK(n > 0 && (size_t)n < sizeof(complete));
    CHECK(shell_parse_draft(complete, (size_t)n, NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(shell_parse_draft(cases[i].prefix, strlen(cases[i].prefix), NULL,
                            &draft) == SHELL_SOURCE_INCOMPLETE);
    CHECK(!draft.prefix_length);
  }
  static const char *const invalid[] = {"for x in >file", "for x in > ",
                                        "echo $(for x in <)", "for x in <(|",
                                        "for <(|"};
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i)
    CHECK(shell_parse_draft(invalid[i], strlen(invalid[i]), NULL, &draft) ==
          SHELL_SOURCE_INVALID);
  return true;
}

/* Case punctuation cannot satisfy a for-header WORD production, even in a
 * received prefix. Quoted and escaped punctuation, in contrast, is data. */
static bool draft_for_case_punctuation(void) {
  static const char *const invalid[] = {
      "for ;;",
      "for ;&",
      "for ;;&",
      "for x in ;;",
      "for x in ;&",
      "for x in ;;&",
      "for x in a ;;&",
      "for x in ;\\\n;&",
      "for x in ;& ; do :; done",
      "for x in ;; ; do :; done",
      "for x in ;;& ; do :; done",
      "case x in x) for a in b ;;",
      "case x in x) for a in b ;&",
      "case x in x) for a in b ;;&",
      "echo $(for x in ;;",
      "for x in a\n;;",
  };
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  limits.strict_mode = true;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    size_t length = strlen(invalid[i]);
    shell_parse_result_t result;
    CHECK(shell_parse_draft(invalid[i], length, NULL, &draft) ==
          SHELL_SOURCE_INVALID);
    CHECK(shell_parse_fast(invalid[i], length, &limits, &result) ==
          SHELL_EPARSE);
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status =
        shell_tokenize_commands(invalid[i], length, &commands, &count);
    bool cleared = !commands && !count;
    shell_commands_free(commands, count);
    CHECK(status == SHELL_TOKENIZE_EPARSE && cleared);
  }
  static const char *const valid[] = {"for x in ';;'", "for x in \";&\"",
                                      "for x in \\;\\;\\&", "for x in !"};
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); ++i) {
    CHECK(shell_parse_draft(valid[i], strlen(valid[i]), NULL, &draft) ==
          SHELL_SOURCE_INCOMPLETE);
    char complete[128];
    int n = snprintf(complete, sizeof(complete), "%s; do :; done", valid[i]);
    CHECK(n > 0 && (size_t)n < sizeof(complete));
    CHECK(shell_parse_draft(complete, (size_t)n, NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
  }
  return true;
}

/* The zero-record case exception cannot bypass rejection of unfinished
 * lexical states that the ordinary allocating path rejects. */
static bool empty_case_lexical_rejection(void) {
  static const char *const invalid[] = {
      "case x in esac >\"",
      "case x in esac >'",
      "case x in esac >${",
      "case x in esac >@(",
      "case x in esac <<<\"",
      "{ case x in esac; } >\"",
      "case x in esac; {",
      "case x in esac; { case x in esac",
      "echo >\"",
      "echo >${",
      "echo >@(",
      "{ echo; } >\"",
  };
  CHECK(diagnostic_status_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                SHELL_TOKENIZE_EPARSE));
  static const char *const empty[] = {
      "case x in esac",
      "case x in esac >\"file\"",
      "case x in esac >${x}",
      "case x in esac >@(x)",
      "case x in esac <<<\"text\"",
      "{ case x in esac; } >file",
      "case x in esac >$(echo x)",
      "case x in esac; (",
  };
  for (size_t i = 0; i < sizeof(empty) / sizeof(*empty); ++i) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status =
        shell_tokenize_commands(empty[i], strlen(empty[i]), &commands, &count);
    bool cleared = !commands && !count;
    shell_commands_free(commands, count);
    CHECK(status == SHELL_TOKENIZE_OK && cleared);
  }
  return true;
}

/* The former preliminary redirect-prefix walk stopped at 16 tokens and
 * counted a fragmented operand as multiple words. The shared list grammar
 * must reject a misplaced group independently of either accident. */
static bool redirect_group_boundary_long_prefix(void) {
  static const char *const invalid[] = {
      "> (:) ",
      ">x (:) ",
      ">x$y (:) ",
      ">a >b >c >d >e >f >g >h >i >j (:)",
      "a b c d e f g h i j k l m n o p q r; >x (:)",
      "{ :; } > (:)",
      "{ :; } >x (:)",
      "echo $(>a >b >c >d >e >f >g >h >i >j (:))",
  };
  static const char *const valid[] = {
      ">x$y; (:)",
      ">a >b >c >d >e >f >g >h >i >j; (:)",
      "a b c d e f g h i j k l m n o p q r; >x; (:)",
      "echo >( : )",
      "echo > >( : )",
      "{ :; } > >( : )",
      "echo $(>a >b >c >d >e >f >g >h >i >j; (:))",
  };
  CHECK(strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                             SHELL_EPARSE));
  CHECK(diagnostic_status_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                SHELL_TOKENIZE_EPARSE));
  CHECK(strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK));
  CHECK(diagnostic_status_cases(valid, sizeof(valid) / sizeof(*valid),
                                SHELL_TOKENIZE_OK));
  return true;
}

/* A diagnostic negation-only stage is retained after a complete empty
 * case, just as it is after a nonempty case or with a list terminator. */
static bool empty_case_final_negation(void) {
  static const struct {
    const char *source;
    unsigned negations;
    bool terminator;
    size_t records;
  } fixtures[] = {
      {"case x in esac; !", 1, false, 1},
      {"case x in esac; ! !", 2, false, 1},
      {"case x in esac; ! # comment", 1, false, 1},
      {"case x in esac; ! \\\n", 1, false, 1},
      {"case x in esac; !;", 1, true, 1},
      {"case x in esac; !\n", 1, true, 1},
      {"case x in x) a;; esac; !", 1, false, 2},
      {"case x in x) a;; esac; ! !", 2, false, 2},
  };
  for (size_t i = 0; i < sizeof(fixtures) / sizeof(*fixtures); ++i) {
    const char *source = fixtures[i].source;
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status =
        shell_tokenize_commands(source, strlen(source), &commands, &count);
    bool ok = status == SHELL_TOKENIZE_OK && count == fixtures[i].records;
    if (ok) {
      const shell_command_t *last = &commands[count - 1];
      ok = last->pipeline_negation_count == fixtures[i].negations &&
           last->pipeline_negated == ((fixtures[i].negations & 1u) != 0) &&
           last->token_count == fixtures[i].negations + fixtures[i].terminator;
      for (size_t j = 0; ok && j < fixtures[i].negations; ++j)
        ok = last->tokens[j].type == SHELL_TOKEN_PIPE_NEGATE &&
             last->tokens[j].length == 1 && last->tokens[j].start[0] == '!';
      if (ok && fixtures[i].terminator)
        ok = last->tokens[last->token_count - 1].type == SHELL_TOKEN_SEMICOLON;
    }
    shell_commands_free(commands, count);
    if (!ok)
      fprintf(stderr, "missing diagnostic negation: %s\n", source);
    CHECK(ok);
  }
  static const char *const rejected[] = {
      "!", "a; !", "if !", "case x in esac; ! |", "case x in esac; ! &&"};
  CHECK(diagnostic_status_cases(rejected, sizeof(rejected) / sizeof(*rejected),
                                SHELL_TOKENIZE_EPARSE));
  return true;
}

/* A word need not be complete for its nested executable sources to be
 * inspectable. Cover both open and already closed children. */
static bool draft_for_unfinished_word_retains_children(void) {
  static const char *const sources[] = {
      "for x in $(echo hi", "for x in \"$(echo hi)", "for x in $(echo hi)\""};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    CHECK(shell_parse_draft(sources[i], strlen(sources[i]), NULL, &draft) ==
          SHELL_SOURCE_INCOMPLETE);
    const char *child = strstr(sources[i], "echo hi");
    CHECK(draft.header_count == 2 && draft.headers[0].compound &&
          draft.headers[1].source.start == (size_t)(child - sources[i]) &&
          draft.headers[1].source.length == 7 &&
          draft.headers[1].group_depth == 1 &&
          draft.headers[1].word_count == 2);
    if (i)
      CHECK(draft.headers[1].complete);
  }
  return true;
}

static bool draft_for_unfinished_word_rejects_child(void) {
  static const char *const sources[] = {"for x in $(echo hi; |",
                                        "for x in \"$(echo &&)\"'",
                                        "echo $(for x in $(echo hi; |"};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    CHECK(shell_parse_draft(sources[i], strlen(sources[i]), NULL, &draft) ==
              SHELL_SOURCE_INVALID &&
          !draft.prefix_length);
  }
  shell_command_t *commands = NULL;
  size_t count = 0;
  shell_tokenize_status_t status = shell_tokenize_commands(
      sources[2], strlen(sources[2]), &commands, &count);
  bool cleared = !commands && !count;
  shell_commands_free(commands, count);
  CHECK(status == SHELL_TOKENIZE_EPARSE && cleared);
  return true;
}

static bool draft_loop_pending_markers(void) {
  static const struct {
    const char *prefix, *suffix;
    uint32_t headers;
  } cases[] = {{"while (:) d", "o :; done", 3},
               {"while [[ x ]] d", "o :; done", 2},
               {"for x do (:) don", "e", 3},
               {"until (:) do (:) d", "one", 5},
               {"while (:) d\\", "\no :; done", 3}};
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    char complete[128];
    int n = snprintf(complete, sizeof(complete), "%s%s", cases[i].prefix,
                     cases[i].suffix);
    CHECK(n > 0 && (size_t)n < sizeof(complete));
    CHECK(shell_parse_draft(complete, (size_t)n, NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(shell_parse_draft(cases[i].prefix, strlen(cases[i].prefix), NULL,
                            &draft) == SHELL_SOURCE_INCOMPLETE);
    CHECK(draft.header_count == cases[i].headers && !draft.prefix_length);
  }
  CHECK(shell_parse_draft("while (:) dx", 12, NULL, &draft) ==
        SHELL_SOURCE_INVALID);
  CHECK(shell_parse_draft("echo $(while (:) d)", 19, NULL, &draft) ==
        SHELL_SOURCE_INVALID);
  return true;
}

/* The syntactic name slot is a word, not an identifier-validation API. Its
 * children receive the same grammar checks as explicit list words. */
static bool draft_for_name_children(void) {
  static const char *const invalid[] = {"for $(echo hi; |",
                                        "for $(echo hi; |); do :; done"};
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    CHECK(shell_parse_draft(invalid[i], strlen(invalid[i]), NULL, &draft) ==
              SHELL_SOURCE_INVALID &&
          !draft.prefix_length);
  }
  static const char source[] = "for $(echo hi); do :; done";
  CHECK(shell_parse_draft(source, sizeof(source) - 1, NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  CHECK(draft.header_count == 3 && draft.headers[1].source.start == 6 &&
        draft.headers[1].source.length == 7 && draft.headers[1].complete &&
        draft.headers[1].group_depth == 1);
  static const char open[] = "for $(echo hi";
  CHECK(shell_parse_draft(open, sizeof(open) - 1, NULL, &draft) ==
            SHELL_SOURCE_INCOMPLETE &&
        draft.header_count == 2);
  return true;
}

static bool unfinished_heredoc_child_grammar(void) {
  static const char *const invalid[] = {
      "cat <<EOF\n$(|)", "cat <<EOF\n$(echo hi; |", "cat <<A <<B\nok\nA\n$(|)"};
  static const char *const tolerated[] = {
      "cat <<EOF\n$(echo hi", "cat <<'EOF'\n$(|)", "cat <<EOF\n$(echo hi)\nEO"};
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    size_t length = strlen(invalid[i]);
    CHECK(shell_parse_draft(invalid[i], length, NULL, &draft) ==
          SHELL_SOURCE_INVALID);
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status =
        shell_tokenize_commands(invalid[i], length, &commands, &count);
    bool cleared = !commands && !count;
    shell_commands_free(commands, count);
    CHECK(status == SHELL_TOKENIZE_EPARSE && cleared);
  }
  for (size_t i = 0; i < sizeof(tolerated) / sizeof(*tolerated); ++i) {
    size_t length = strlen(tolerated[i]);
    CHECK(shell_parse_draft(tolerated[i], length, NULL, &draft) ==
          SHELL_SOURCE_INCOMPLETE);
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status =
        shell_tokenize_commands(tolerated[i], length, &commands, &count);
    shell_commands_free(commands, count);
    CHECK(status == SHELL_TOKENIZE_OK);
  }
  return true;
}

static bool case_arm_redirect_grammar_state(void) {
  static const char *const first[] = {">f", "echo >f", "{ :; } >f", "( : ) >f",
                                      "[[ x ]] >f"};
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  limits.strict_mode = true;
  shell_parse_result_t result;
  for (size_t i = 0; i < sizeof(first) / sizeof(*first); ++i) {
    char source[128];
    int n =
        snprintf(source, sizeof(source),
                 "case x in x) %s;; y) for x foo; do :; done;; esac", first[i]);
    CHECK(n > 0 && (size_t)n < sizeof(source));
    CHECK(shell_parse_draft(source, (size_t)n, NULL, &draft) ==
          SHELL_SOURCE_INVALID);
    CHECK(shell_parse_fast(source, (size_t)n, &limits, &result) ==
          SHELL_EPARSE);
    n = snprintf(source, sizeof(source),
                 "case x in x) %s;; y) for x in foo; do :; done;; esac",
                 first[i]);
    CHECK(n > 0 && (size_t)n < sizeof(source));
    CHECK(shell_parse_fast(source, (size_t)n, &limits, &result) == SHELL_OK);
  }
  return true;
}

static bool case_pattern_child_grammar(void) {
  static const char *const invalid[] = {
      "case x in $(|)) :;; esac", "case x in $(|)", "case x in a|$(echo hi; |",
      "echo $(case x in $(|))", "echo $(case x in $(|)"};
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    size_t length = strlen(invalid[i]);
    CHECK(shell_parse_draft(invalid[i], length, NULL, &draft) ==
          SHELL_SOURCE_INVALID);
    CHECK(!draft.prefix_length);
    if (i >= 3) {
      shell_command_t *commands = NULL;
      size_t count = 0;
      shell_tokenize_status_t status =
          shell_tokenize_commands(invalid[i], length, &commands, &count);
      bool cleared = !commands && !count;
      shell_commands_free(commands, count);
      CHECK(status == SHELL_TOKENIZE_EPARSE && cleared);
    }
  }
  static const char valid[] = "case x in $(echo hi)) :;; esac";
  CHECK(shell_parse_draft(valid, sizeof(valid) - 1, NULL, &draft) ==
        SHELL_SOURCE_UNSUPPORTED);
  static const char open[] = "case x in $(echo hi)";
  CHECK(shell_parse_draft(open, sizeof(open) - 1, NULL, &draft) ==
        SHELL_SOURCE_INCOMPLETE);
  CHECK(draft.header_count == 2 && draft.headers[1].complete);
  return true;
}

/* An earlier unsupported pattern stops draft projection. The allocating
 * tokenizer's fallback walk must still inspect the last received header. */
static bool received_case_fallback_child_grammar(void) {
  static const char *const invalid[] = {
      "echo $(case x in [a-z]) :;; $(|)", "echo $(case x in [a-z]) :;; $(|))",
      "echo $(case x in [a-z]) :;; $(echo hi; |",
      "echo $(case x in [a-z]) :;; y) case $(|)",
      "echo $(case x in [a-z]) :;; y) case $(echo hi; |"};
  static const char *const tolerated[] = {
      "echo $(case x in [a-z]) :;; $(echo hi)",
      "echo $(case x in [a-z]) :;; y) case $(echo hi"};
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status = shell_tokenize_commands(
        invalid[i], strlen(invalid[i]), &commands, &count);
    bool cleared = !commands && !count;
    shell_commands_free(commands, count);
    CHECK(status == SHELL_TOKENIZE_EPARSE && cleared);
  }
  for (size_t i = 0; i < sizeof(tolerated) / sizeof(*tolerated); ++i) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status = shell_tokenize_commands(
        tolerated[i], strlen(tolerated[i]), &commands, &count);
    shell_commands_free(commands, count);
    CHECK(status == SHELL_TOKENIZE_OK);
  }
  return true;
}

/* Narrow case recovery must not hide a later committed invalid header. */
static bool case_recovery_rejects_later_invalid_header(void) {
  static const char *const invalid[] = {
      "case x in x) then;; y) ;;; esac",
      "case x in x) then;; y) case x in;; esac"};
  static const char *const retained[] = {"case x in x) :; then :;",
                                         "case x in x) then;; y) :;;",
                                         "case x in x) then;; y) a"};
  bool rejected = diagnostic_status_cases(
      invalid, sizeof(invalid) / sizeof(*invalid), SHELL_TOKENIZE_EPARSE);
  return diagnostic_status_cases(retained, sizeof(retained) / sizeof(*retained),
                                 SHELL_TOKENIZE_OK) &&
         rejected;
}

/* Draft projection stops at the unsupported case pattern. The fallback
 * must inspect received array elements without treating comments as words. */
static bool received_array_fallback_child_grammar(void) {
  static const char *const invalid[] = {
      "echo $(case x in [a-z]) :;; esac; a=( $(|)",
      "echo $(case x in [a-z]) :;; esac; a=( $(|"};
  static const char *const retained[] = {
      "echo $(case x in [a-z]) :;; esac; a=( $(echo x)",
      "echo $(case x in [a-z]) :;; esac; a=( # $(|)\nx"};
  bool rejected = diagnostic_status_cases(
      invalid, sizeof(invalid) / sizeof(*invalid), SHELL_TOKENIZE_EPARSE);
  return diagnostic_status_cases(retained, sizeof(retained) / sizeof(*retained),
                                 SHELL_TOKENIZE_OK) &&
         rejected;
}

static bool unsupported_predicate_preserves_grammar_error(void) {
  static const char *const invalid[] = {
      "[[ a == $x && ]] ", "[[ a < b && ]] ", "[[ -v \"$x\" && ]] ",
      "[[ a < b || c ) ]]", "[[ a == $x && b && ]] "};
  static const char *const unsupported[] = {
      "[[ a == $x && b ]]", "[[ -R $name && c ]]", "[[ -R $name && c",
      "[[ a < b && x =~ a(b) ]]"};
  shell_source_result_t draft;
  bool ok = true;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    shell_source_status_t status =
        shell_parse_draft(invalid[i], strlen(invalid[i]), NULL, &draft);
    if (status != SHELL_SOURCE_INVALID || draft.prefix_length ||
        draft.invalid_at == UINT32_MAX) {
      fprintf(stderr, "expected invalid conditional, got %d: %s\n", status,
              invalid[i]);
      ok = false;
    }
  }
  for (size_t i = 0; i < sizeof(unsupported) / sizeof(*unsupported); ++i) {
    shell_source_status_t status =
        shell_parse_draft(unsupported[i], strlen(unsupported[i]), NULL, &draft);
    if (status != SHELL_SOURCE_UNSUPPORTED) {
      fprintf(stderr, "expected unsupported conditional, got %d: %s\n", status,
              unsupported[i]);
      ok = false;
    }
  }
  return ok;
}

static bool strict_control_rejects_bare_conditional(void) {
  static const char *const invalid[] = {"coproc [[",  "coproc name [[",
                                        "f() [[",     "function f [[",
                                        "f() [[\\\n", "f() [\\\n["};
  static const char *const valid[] = {"coproc echo x [[", "f() { echo [[; }",
                                      "f() [[ x ]]", "coproc name [[ x ]]",
                                      "coproc [[literal"};
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  limits.strict_mode = true;
  shell_parse_result_t result;
  bool ok = true;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    shell_error_t status =
        shell_parse_fast(invalid[i], strlen(invalid[i]), &limits, &result);
    if (status != SHELL_EPARSE || result.count ||
        result.status != SHELL_STATUS_ERROR) {
      fprintf(stderr, "strict control accepted unfinished conditional: %s\n",
              invalid[i]);
      ok = false;
    }
  }
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); ++i) {
    if (shell_parse_fast(valid[i], strlen(valid[i]), &limits, &result) !=
        SHELL_OK) {
      fprintf(stderr, "strict control refused valid source: %s\n", valid[i]);
      ok = false;
    }
  }
  return ok;
}

static bool comment_bytes_preserve_heredoc_diagnostic(void) {
  static const char *const invalid[] = {"cat <<$(time)", "cat <<$\"E\"",
                                        "| cat <<$\"E\""};
  static const char *const comments[] = {"# aa\n", "# \xc3\xa9\n"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    for (size_t j = 0; j < sizeof(comments) / sizeof(*comments); ++j) {
      char source[128];
      int n = snprintf(source, sizeof(source), "%s%s", comments[j], invalid[i]);
      CHECK(n > 0 && (size_t)n < sizeof(source));
      shell_command_t *commands = NULL;
      size_t count = 0;
      shell_tokenize_status_t status =
          shell_tokenize_commands(source, (size_t)n, &commands, &count);
      bool cleared = !commands && !count;
      shell_commands_free(commands, count);
      if (status != SHELL_TOKENIZE_EPARSE || !cleared) {
        fprintf(stderr, "heredoc grammar diagnostic changed: %d: %s\n", status,
                source);
        ok = false;
      }
    }
  }
  static const char *const invalid_drafts[] = {
      "# aa\ncase a[1 + 2] in x) :;; esac && cat <<$(time)",
      "# \xc3\xa9\ncase a[1 + 2] in x) :;; esac && cat <<$(time)"};
  for (size_t i = 0; i < sizeof(invalid_drafts) / sizeof(*invalid_drafts);
       ++i) {
    shell_source_status_t status = shell_parse_draft(
        invalid_drafts[i], strlen(invalid_drafts[i]), NULL, &draft);
    if (status != SHELL_SOURCE_INVALID) {
      fprintf(stderr, "heredoc admission hid draft grammar error: %d\n",
              status);
      ok = false;
    }
  }
  /* Do not admit non-ASCII bytes whose code/data role cannot be framed. */
  static const char unknown_domain[] = "cat <<$(time)\n((\xc3\xa9))";
  shell_command_t *commands = NULL;
  size_t count = 0;
  shell_tokenize_status_t status = shell_tokenize_commands(
      unknown_domain, sizeof(unknown_domain) - 1, &commands, &count);
  bool cleared = !commands && !count;
  shell_commands_free(commands, count);
  CHECK(status == SHELL_TOKENIZE_EINPUT && cleared);
  return ok;
}

/* Regex-mode punctuation does not prove a missing ordinary operand. */
static bool conditional_regex_punctuation_unclassified(void) {
  static const char *const unsupported[] = {
      "[[ x =~ (a) ]]",   "[[ x =~ |a ]]", "[[ x =~ || ]]",
      "[[ x =~ (a b) ]]", "[[ x =~(a) ]]", "[[ ( x =~ |a ) ]]"};
  static const char *const invalid[] = {"[[ x =~ ) ]]", "[[ x =~ && ]]",
                                        "[[ x =~ ]] ", "[[ x == (a) ]]"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(unsupported) / sizeof(*unsupported); ++i) {
    shell_source_status_t status =
        shell_parse_draft(unsupported[i], strlen(unsupported[i]), NULL, &draft);
    if (status != SHELL_SOURCE_UNSUPPORTED || draft.prefix_length) {
      fprintf(stderr, "regex punctuation status %d: %s\n", status,
              unsupported[i]);
      ok = false;
    }
  }
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    CHECK(shell_parse_draft(invalid[i], strlen(invalid[i]), NULL, &draft) ==
          SHELL_SOURCE_INVALID);
  }
  return ok;
}

/* The conditional lexer must not split an IO_NUMBER or REDIR_WORD into
 * an ordinary left operand and a string comparison. */
static bool conditional_redirector_not_operand(void) {
  static const char *const invalid[] = {"[[ 2< x ]]",    "[[ 2> x ]]",
                                        "[[ 02< x ]]",   "[[ 2\\\n< x ]]",
                                        "[[ {fd}< x ]]", "[[ {fd}> x ]]"};
  static const char *const valid[] = {"[[ 2 < x ]]",    "[[ 2147483648< x ]]",
                                      "[[ \"2\"< x ]]", "[[ \\2< x ]]",
                                      "[[ +2< x ]]",    "[[ 2<(x) ]]"};
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  limits.strict_mode = true;
  shell_parse_result_t result;
  bool ok = true;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    size_t n = strlen(invalid[i]);
    shell_source_status_t status =
        shell_parse_draft(invalid[i], n, NULL, &draft);
    shell_error_t strict = shell_parse_fast(invalid[i], n, &limits, &result);
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t diagnostic =
        shell_tokenize_commands(invalid[i], n, &commands, &count);
    bool cleared = !commands && !count;
    shell_commands_free(commands, count);
    if (status != SHELL_SOURCE_INVALID || draft.prefix_length ||
        strict != SHELL_EPARSE || result.count ||
        result.status != SHELL_STATUS_ERROR ||
        diagnostic != SHELL_TOKENIZE_EPARSE || !cleared) {
      fprintf(stderr, "conditional redirector accepted: %s (%d %d %d)\n",
              invalid[i], status, strict, diagnostic);
      ok = false;
    }
  }
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); ++i) {
    CHECK(shell_parse_fast(valid[i], strlen(valid[i]), &limits, &result) ==
          SHELL_OK);
  }
  CHECK(shell_parse_draft("[[ 2<", 5, NULL, &draft) == SHELL_SOURCE_INCOMPLETE);
  return ok;
}

/* Single angle comparisons are punctuation, not word-form predicates.
 * Admitting their string semantics must not admit redirection operators. */
static bool conditional_angle_punctuation_boundary(void) {
  static const char *const valid[] = {"[[ x<y ]]", "[[ x >y ]]",
                                      "[[ x <\\\ny ]]", "[[ x<y && z ]]",
                                      "[[ ( x>y ) ]]"};
  static const char *const invalid[] = {"[[ x << y ]]",   "[[ x <> y ]]",
                                        "[[ x <& y ]]",   "[[ x >| y ]]",
                                        "[[ -n x < y ]]", "[[ x > y > z ]]"};
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  limits.strict_mode = true;
  shell_parse_result_t result;
  bool ok = true;
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); ++i) {
    size_t n = strlen(valid[i]);
    shell_source_status_t status = shell_parse_draft(valid[i], n, NULL, &draft);
    shell_error_t strict = shell_parse_fast(valid[i], n, &limits, &result);
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t diagnostic =
        shell_tokenize_commands(valid[i], n, &commands, &count);
    shell_commands_free(commands, count);
    if (status != SHELL_SOURCE_COMPLETE || strict != SHELL_OK ||
        diagnostic != SHELL_TOKENIZE_OK) {
      fprintf(stderr, "conditional angle comparison rejected: %s (%d %d %d)\n",
              valid[i], status, strict, diagnostic);
      ok = false;
    }
    commands = NULL;
    count = 0;
    shell_tokenize_status_t supported = shell_tokenize_supported_commands(
        valid[i], n, true, true, &commands, &count, NULL);
    bool one = commands && count == 1 && commands[0].has_conditionals;
    shell_commands_free(commands, count);
    CHECK(supported == SHELL_TOKENIZE_OK && one);
  }
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    CHECK(shell_parse_draft(invalid[i], strlen(invalid[i]), NULL, &draft) ==
          SHELL_SOURCE_INVALID);
    CHECK(shell_parse_fast(invalid[i], strlen(invalid[i]), &limits, &result) ==
          SHELL_EPARSE);
  }
  return ok;
}

/* An unsupported semantic predicate does not prove a closing delimiter.
 * The raw iterator exposes framing independently of strict list admission. */
static bool unsupported_conditional_closing_state(void) {
  static const struct {
    const char *source;
    bool open, invalid, admitted, diagnostic;
  } cases[] = {
      {"[[ x", true, false, false, true},
      {"[[ x ]]", false, false, true, true},
      {"[[ -o foo", true, false, false, true},
      {"[[ -o foo ]]", false, false, true, true},
      {"[[ x > y", true, false, false, true},
      {"[[ x > y ]]", false, false, true, true},
      {"[[ -v $x", true, false, false, false},
      {"[[ -v $x ]]", false, false, true, true},
      {"[[ x == $y", true, false, false, false},
      {"[[ x == $y ]]", false, false, true, true},
      {"[[ x =~ a", true, false, false, false},
      {"[[ x =~ a ]]", false, false, true, true},
      {"[[ x =~ a && b", true, false, false, false},
      {"[[ x =~ a && b ]]", false, false, true, true},
      {"[[ x =~ (a) ]]", true, false, false, false},
      {"[[ x =~ ]]", true, false, false, false},
      {"[[ x =~ ]] ", false, true, false, false},
      {"[[ x y ]]", false, true, false, false},
  };
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  limits.strict_mode = true;
  shell_parse_result_t result;
  bool ok = true;
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    const char *source = cases[i].source;
    size_t n = strlen(source);
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, n, NULL));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(token.type == SHELL_TOKEN_CONDITIONAL_COMMAND &&
          token.start == source && token.length == n);
    if (state.in_conditional != cases[i].open ||
        state.conditional_invalid != cases[i].invalid) {
      fprintf(stderr, "conditional framing state: %s (%d %d)\n", source,
              state.in_conditional, state.conditional_invalid);
      ok = false;
    }
    CHECK(!shell_tokenizer_next(&state, &token) &&
          token.type == SHELL_TOKEN_END && !state.heredoc_error);
    CHECK(shell_parse_fast(source, n, &limits, &result) ==
          (cases[i].admitted ? SHELL_OK : SHELL_EPARSE));
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status =
        shell_tokenize_commands(source, n, &commands, &count);
    bool correct = cases[i].diagnostic
                       ? status == SHELL_TOKENIZE_OK && count == 1 &&
                             commands[0].ends_group == !cases[i].open
                       : status == SHELL_TOKENIZE_EPARSE && !commands && !count;
    shell_commands_free(commands, count);
    CHECK(correct);
  }
  /* A proven unsupported envelope must not swallow a following command. */
  static const char followed[] = "[[ -R $foo ]]; echo";
  shell_tokenizer_state_t state;
  shell_token_t token;
  CHECK(shell_tokenizer_init(&state, followed, sizeof(followed) - 1, NULL));
  CHECK(shell_tokenizer_next(&state, &token) &&
        token.type == SHELL_TOKEN_CONDITIONAL_COMMAND && !state.in_conditional);
  CHECK(shell_tokenizer_next(&state, &token) &&
        token.type == SHELL_TOKEN_SEMICOLON);
  CHECK(shell_tokenizer_next(&state, &token) && token.length == 4 &&
        memcmp(token.start, "echo", 4) == 0);
  return ok;
}

/* A conditional opener retains its complete logical spelling at EOF. */
static bool audit_conditional_opener_eof(void) {
  static const char *const sources[] = {"[[", "[[\\\n", "[\\\n["};
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, sources[i], strlen(sources[i]), NULL));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(token.type == SHELL_TOKEN_CONDITIONAL_COMMAND &&
          token.position == 0 && token.length == strlen(sources[i]));
    CHECK(state.in_conditional && !shell_tokenizer_next(&state, &token));
  }
  shell_tokenizer_state_t state;
  shell_token_t token;
  CHECK(shell_tokenizer_init(&state, "echo [[", 7, NULL));
  CHECK(shell_tokenizer_next(&state, &token));
  CHECK(shell_tokenizer_next(&state, &token));
  CHECK(token.type == SHELL_TOKEN_COMMAND && !state.in_conditional);
  return true;
}

static bool audit_conditional_function_body_eof(void) {
  static const char *const invalid[] = {"function f [[", "f() [[",
                                        "function f [[\\\n"};
  static const char *const valid[] = {"function f [[ x ]]", "f() [[ x ]]"};
  bool all_passed = strict_lexical_cases(
      invalid, sizeof(invalid) / sizeof(*invalid), SHELL_EPARSE);
  all_passed &=
      strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  return all_passed;
}

static bool audit_conditional_coproc_body_eof(void) {
  static const char *const invalid[] = {"coproc [[", "coproc W [["};
  static const char *const valid[] = {"coproc [[ x ]]", "coproc W [[ x ]]"};
  bool all_passed = strict_lexical_cases(
      invalid, sizeof(invalid) / sizeof(*invalid), SHELL_EPARSE);
  all_passed &=
      strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  return all_passed;
}

static bool audit_conditional_closed_child_eof(void) {
  static const char *const invalid[] = {
      "echo $(f() [[)", "echo $(function f [[)", "echo $(coproc [[)",
      "echo <(coproc [[)"};
  static const char *const valid[] = {"echo $(f() [[ x ]])",
                                      "echo <(coproc [[ x ]])"};
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status = shell_tokenize_commands(
        invalid[i], strlen(invalid[i]), &commands, &count);
    ok &= status == SHELL_TOKENIZE_EPARSE && commands == NULL && count == 0;
    shell_commands_free(commands, count);
  }
  CHECK(ok);
  return true;
}

/* EXTGLOB records extended-pattern syntax even in conditional string
 * operands. GLOBS and the full command's has_globs track active patterns. */
static bool audit_conditional_literal_unary_extglob(void) {
  return check_case_lexical_features(
      "[[ -n @(x) ]]", SHELL_FEAT_CONDITIONALS | SHELL_FEAT_EXTGLOB,
      SHELL_FEAT_GLOBS, 0, 0);
}

static bool audit_conditional_literal_lhs_extglob(void) {
  bool ok = check_case_lexical_features(
      "[[ @(x) == x ]]", SHELL_FEAT_CONDITIONALS | SHELL_FEAT_EXTGLOB,
      SHELL_FEAT_GLOBS, 0, 0);
  ok &= check_case_lexical_features(
      "[[ x == @(a|b) ]]", SHELL_FEAT_CONDITIONALS | SHELL_FEAT_EXTGLOB,
      SHELL_FEAT_PIPELINE, 1, 0);
  return ok;
}

static bool audit_conditional_literal_extglob_child(void) {
  bool ok = check_case_lexical_features(
      "[[ -n @($(echo x)) ]]",
      SHELL_FEAT_CONDITIONALS | SHELL_FEAT_SUBSHELL | SHELL_FEAT_EXTGLOB,
      SHELL_FEAT_GLOBS, 0, 0);
  ok &= check_case_lexical_features("[[ -n @($(echo *)) ]]",
                                    SHELL_FEAT_CONDITIONALS |
                                        SHELL_FEAT_SUBSHELL | SHELL_FEAT_GLOBS |
                                        SHELL_FEAT_EXTGLOB,
                                    0, 1, 0);
  return ok;
}

static bool audit_coproc_contextual_reserved_word(void) {
  static const char *const invalid[] = {"coproc a[x y] done;",
                                        "coproc a[;] done;", "coproc a[;] ! :"};
  static const char *const valid[] = {"coproc a[x y] 'done';",
                                      "coproc a[;] 'done';", "coproc a=1 !"};
  bool ok = strict_lexical_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                 SHELL_EPARSE);
  ok &= strict_lexical_cases(valid, sizeof(valid) / sizeof(*valid), SHELL_OK);
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status = shell_tokenize_commands(
        invalid[i], strlen(invalid[i]), &commands, &count);
    ok &= status == SHELL_TOKENIZE_EPARSE && commands == NULL && count == 0;
    shell_commands_free(commands, count);
  }
  CHECK(ok);
  return true;
}

static bool audit_coproc_contextual_group_body(void) {
  static const char *const sources[] = {"coproc a[x y] { :; }",
                                        "coproc a[;] { :; }"};
  bool ok = strict_lexical_cases(sources, sizeof(sources) / sizeof(*sources),
                                 SHELL_OK);
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, sources[i], strlen(sources[i]), NULL));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(shell_tokenizer_next(&state, &token));
    ok &= token.position == 7 && token.length == (i == 0 ? 6 : 4);
    CHECK(shell_tokenizer_next(&state, &token));
    ok &= token.type == SHELL_TOKEN_GROUP_START && token.group_depth == 1;
  }
  CHECK(ok);
  return true;
}

static bool audit_coproc_contextual_if_body(void) {
  return check_case_lexical_features("coproc a[x y] if :; then :; fi",
                                     SHELL_FEAT_IF, 0, 1, 0);
}

static bool audit_coproc_contextual_conditional_body(void) {
  return check_case_lexical_features("coproc a[;] [[ x ]]",
                                     SHELL_FEAT_CONDITIONALS, 0, 1, 0);
}

static bool audit_coproc_contextual_case_child_extent(void) {
  static const char *const sources[] = {
      "echo $(coproc a[)] case x in x) :;; esac)",
      "echo <(coproc a[)] case x in x) :;; esac)"};
  bool ok = strict_lexical_cases(sources, sizeof(sources) / sizeof(*sources),
                                 SHELL_OK);
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, sources[i], strlen(sources[i]), NULL));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(shell_tokenizer_next(&state, &token));
    ok &= token.type ==
              (i == 0 ? SHELL_TOKEN_SUBSHELL : SHELL_TOKEN_PROCESS_SUB) &&
          token.position == 5 && token.length == strlen(sources[i]) - 5;
    ok &= !shell_tokenizer_next(&state, &token);
    shell_command_t *commands = NULL;
    size_t count = 0;
    ok &= shell_tokenize_commands(sources[i], strlen(sources[i]), &commands,
                                  &count) == SHELL_TOKENIZE_OK;
    ok &= count == 1 && commands && commands[0].has_case;
    shell_commands_free(commands, count);
  }
  CHECK(ok);
  return true;
}

static bool audit_coproc_contextual_declaration_array(void) {
  const char *source = "coproc a[x y] declare a=(x)";
  bool ok = check_case_lexical_features(source, SHELL_FEAT_ARRAY,
                                        SHELL_FEAT_GROUP, 1, 0);
  shell_tokenizer_state_t state;
  shell_token_t token;
  CHECK(shell_tokenizer_init(&state, source, strlen(source), NULL));
  for (unsigned i = 0; i < 4; ++i)
    CHECK(shell_tokenizer_next(&state, &token));
  CHECK(token.type == SHELL_TOKEN_ARRAY_ASSIGNMENT && token.length == 5);
  CHECK(!shell_tokenizer_next(&state, &token));
  CHECK(ok);
  return true;
}

/* The complete-source and diagnostic allocation APIs agree on the
 * structural grammar of these closed sources. */
static bool round3_admission(const char *source, bool valid) {
  size_t length = strlen(source);
  shell_error_t expected = valid ? SHELL_OK : SHELL_EPARSE;
  bool ok = shell_tokenizer_syntax_status(source, length, false) == expected;
  ok &= shell_tokenizer_syntax_status(source, length, true) == expected;
  ok &= strict_tokenizer_status(source, expected);
  shell_command_t *commands = NULL;
  size_t count = 0;
  shell_tokenize_status_t status =
      shell_tokenize_commands(source, length, &commands, &count);
  ok &= status == (valid ? SHELL_TOKENIZE_OK : SHELL_TOKENIZE_EPARSE);
  ok &= valid ? count > 0 && commands != NULL : count == 0 && commands == NULL;
  shell_commands_free(commands, count);
  if (!ok)
    fprintf(stderr, "inconsistent admission: %s\n", source);
  return ok;
}

static bool audit_reserved_function_closer(void) {
  bool ok = round3_admission("}() { :; }", false);
  ok &= round3_admission("\"}\"() { :; }", true);
  ok &= round3_admission("function } { :; }", true);
  return ok;
}

static bool audit_reserved_function_closer_child(void) {
  bool all_passed = round3_admission("echo $(}() { :; })", false);
  all_passed &= round3_admission("echo <(}() { :; })", false);
  all_passed &= round3_admission("echo $(\"}\"() { :; })", true);
  return all_passed;
}

static bool round3_function_name(const char *source, size_t name_end) {
  bool ok = round3_admission(source, true);
  shell_tokenizer_state_t state;
  shell_token_t token;
  CHECK(shell_tokenizer_init(&state, source, strlen(source), NULL));
  bool open = false, close = false;
  while (shell_tokenizer_next(&state, &token)) {
    if (token.position == name_end) {
      open = token.type == SHELL_TOKEN_GROUP_START && token.group_depth == 0;
    } else if (token.position == name_end + 1) {
      close = token.type == SHELL_TOKEN_GROUP_END && token.group_depth == 0;
    }
  }
  CHECK(open && close && ok);
  return true;
}

static bool audit_expansion_function_name(void) {
  bool all_passed = round3_function_name("$x() { :; }", 2);
  all_passed &= round3_function_name("\"$x\"() { :; }", 4);
  return all_passed;
}

static bool audit_substitution_function_name(void) {
  bool all_passed = round3_function_name("$( :)() { :; }", 5);
  all_passed &= round3_admission("echo $($( :)() { :; })", true);
  return all_passed;
}

static bool audit_contextual_function_name_blank(void) {
  bool all_passed = round3_function_name("a[x y]() { :; }", 6);
  all_passed &= round3_admission("function a[x y] { :; }", false);
  return all_passed;
}

static bool audit_contextual_function_name_punctuation(void) {
  bool all_passed = round3_function_name("a[;]() { :; }", 4);
  all_passed &= round3_function_name("a[)]() { :; }", 4);
  all_passed &= round3_function_name("a[<<]() { :; }", 5);
  return all_passed;
}

static bool audit_contextual_function_name_child(void) {
  bool all_passed =
      round3_admission("echo $(a[;]() case x in x) :;; esac)", true);
  all_passed &= round3_admission("echo $(a[)]() { :; })", true);
  all_passed &= round3_admission("echo $(a[<<]() { :; })", true);
  return all_passed;
}

static bool audit_loop_closer_case_boundary(void) {
  return check_case_lexical_features("case x in x) while :; do :; done esac",
                                     SHELL_FEAT_LOOPS | SHELL_FEAT_CASE, 0, 0,
                                     0);
}

static bool audit_loop_closer_if_boundary(void) {
  return check_case_lexical_features("if while :; do :; done then :; fi",
                                     SHELL_FEAT_LOOPS | SHELL_FEAT_IF, 0, 0, 0);
}

static bool audit_loop_closer_brace_boundary(void) {
  return check_case_lexical_features(
      "{ while :; do :; done }", SHELL_FEAT_LOOPS | SHELL_FEAT_GROUP, 0, 0, 0);
}

/* A pending document's declaration walk must not interpret a contextual
 * subscript in the next list as a second heredoc operator. */
static bool audit_loop_closer_heredoc_boundary(void) {
  const char source[] =
      "cat <<E; if while :; do :; done then a[<<]; fi\nhello\nE";
  size_t after;
  bool complete;
  CHECK(shell_source_operation_begin_owned(source, sizeof(source) - 1));
  bool framed = shell_source_skip_heredoc_sequence(source, sizeof(source) - 1,
                                                   4, &after, &complete);
  shell_source_operation_end();
  CHECK(framed && complete && after == sizeof(source) - 1);
  CHECK(round3_admission(source, true));
  CHECK(shell_parse_draft(source, sizeof(source) - 1, NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  CHECK(draft.heredoc_count == 1 && draft.heredocs[0].complete);
  return true;
}

static bool audit_loop_closer_child_extent(void) {
  const char *sources[] = {"echo $(case x in x) while :; do :; done esac)",
                           "echo <(case x in x) for i in a; do :; done esac)"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    const char *source = sources[i];
    size_t length = strlen(source);
    ok &= round3_admission(source, true);
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, length, NULL));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(shell_tokenizer_next(&state, &token));
    ok &= token.type == (i ? SHELL_TOKEN_PROCESS_SUB : SHELL_TOKEN_SUBSHELL) &&
          token.position == 5 && token.length == length - 5;
    ok &= !shell_tokenizer_next(&state, &token);
  }
  CHECK(ok);
  return true;
}

static bool round3_fallback_features(const char *source) {
  bool ok = round3_admission(source, true);
  ok &= check_case_lexical_features(
      source, SHELL_FEAT_SUBSHELL | SHELL_FEAT_GROUP, SHELL_FEAT_ARITH, 0, 0);
  shell_command_t *commands = NULL;
  size_t count = 0;
  CHECK(shell_tokenize_commands(source, strlen(source), &commands, &count) ==
        SHELL_TOKENIZE_OK);
  ok &= count == 1 && commands[0].has_subshells && commands[0].has_groups &&
        !commands[0].has_arithmetic;
  shell_commands_free(commands, count);
  CHECK(ok);
  return true;
}

static bool audit_arithmetic_fallback_admission(void) {
  bool all_passed = round3_fallback_features("echo $(( :) )");
  all_passed &= round3_fallback_features("echo $(( : ); ( : ))");
  return all_passed;
}

static bool audit_arithmetic_fallback_invalid_child(void) {
  bool all_passed = round3_admission("echo $(( : ) |)", false);
  all_passed &= round3_admission("echo $(( : | ) )", false);
  all_passed &= round3_admission("echo \"$(( : ) |)\"", false);
  return all_passed;
}

static bool audit_arithmetic_fallback_quoted(void) {
  return round3_fallback_features("echo \"$(( :) )\"");
}

static bool audit_arithmetic_fallback_nested(void) {
  return round3_fallback_features("echo $(echo $(( :) ))");
}

static bool audit_arithmetic_fallback_parameter(void) {
  return round3_fallback_features("echo ${x:-$(( :) )}");
}

static bool audit_arithmetic_fallback_array(void) {
  return round3_fallback_features("a=($(( :) ))");
}

/* Closed compound assignments frame an initial bracket before deciding
 * whether it is an explicit index or an ordinary pattern word. */
static bool audit_array_unclosed_bracket(void) {
  bool all_passed = round3_admission("a=([a)", false);
  all_passed &= round3_admission("a=(\\\n[a)", false);
  all_passed &= round3_admission("a=(\"[a\")", true);
  all_passed &= round3_admission("a=(\\[a)", true);
  return all_passed;
}

static bool audit_array_protected_bracket_closer(void) {
  bool all_passed = round3_admission("a=([a\\]=x)", false);
  all_passed &= round3_admission("a=([a[]=x)", false);
  all_passed &= round3_admission("a=([a\\]]=x)", true);
  return all_passed;
}

static bool audit_array_malformed_substitution_child(void) {
  bool all_passed = round3_admission("echo $(a=([a\\]=x))", false);
  all_passed &= round3_admission("echo <(a=([a\\]=x))", false);
  return all_passed;
}

static bool round4_array_word(const char *source, bool escaped) {
  size_t length = strlen(source);
  shell_tokenizer_state_t state;
  shell_token_t token;
  CHECK(shell_tokenizer_init(&state, source, length, NULL));
  CHECK(shell_tokenizer_next(&state, &token));
  CHECK(token.type == SHELL_TOKEN_ARRAY_ASSIGNMENT && token.position == 0 &&
        token.length == length && token.is_escaped == escaped);
  CHECK(!shell_tokenizer_next(&state, &token));
  bool all_passed = round3_admission(source, true);
  all_passed &= check_case_lexical_features(
      source, SHELL_FEAT_ARRAY | SHELL_FEAT_GLOBS,
      SHELL_FEAT_GROUP | SHELL_FEAT_HEREDOC | SHELL_FEAT_PIPELINE |
          SHELL_FEAT_BACKGROUND,
      1, 0);
  return all_passed;
}

static bool audit_array_bracket_parenthesis(void) {
  return round4_array_word("a=([a ) ] x)", false);
}

static bool audit_array_bracket_semicolon(void) {
  bool all_passed = round4_array_word("a=([a;])", false);
  all_passed &= round4_array_word("a=(\\\n[a;])", true);
  return all_passed;
}

static bool audit_array_bracket_document_punctuation(void) {
  return round4_array_word("a=([<<])", false);
}

static bool audit_array_bracket_blank_glob(void) {
  return round4_array_word("a=([a b])", false);
}

static bool audit_array_bracket_hash_boundary(void) {
  bool all_passed = round4_array_word("a=([x # y])", false);
  all_passed &= round4_array_word("a=([x # b\\ c])", true);
  all_passed &= check_case_lexical_features(
      "a=([x # $v])", SHELL_FEAT_ARRAY | SHELL_FEAT_GLOBS | SHELL_FEAT_VARS,
      SHELL_FEAT_GROUP, 1, 0);
  return all_passed;
}

static bool round4_child_extent(const char *source, shell_token_type_t kind,
                                uint32_t features) {
  size_t length = strlen(source);
  shell_tokenizer_state_t state;
  shell_token_t token;
  CHECK(shell_tokenizer_init(&state, source, length, NULL));
  CHECK(shell_tokenizer_next(&state, &token));
  CHECK(shell_tokenizer_next(&state, &token));
  CHECK(token.type == kind && token.position == 5 &&
        token.length == length - 5);
  CHECK(!shell_tokenizer_next(&state, &token));
  bool all_passed = round3_admission(source, true);
  all_passed &= check_case_lexical_features(
      source, features,
      SHELL_FEAT_HEREDOC | SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND, -1, 0);
  return all_passed;
}

static bool audit_array_bracket_child_extent(void) {
  return round4_child_extent("echo $(a=([a ) ] x))", SHELL_TOKEN_SUBSHELL,
                             SHELL_FEAT_SUBSHELL | SHELL_FEAT_ARRAY |
                                 SHELL_FEAT_GLOBS);
}

/* The word after COPROC WORD can have contextual array boundaries,
 * without turning the whole coprocess into executable semantic support. */
static bool round4_coproc_word(const char *source, uint32_t features,
                               bool globs) {
  shell_command_t *commands = NULL;
  size_t count = 0;
  CHECK(shell_tokenize_commands(source, strlen(source), &commands, &count) ==
        SHELL_TOKENIZE_OK);
  bool ok = count == 1 && commands[0].has_globs == globs &&
            !commands[0].has_background && !commands[0].has_groups;
  shell_commands_free(commands, count);
  CHECK(ok);
  bool all_passed = round3_admission(source, true);
  all_passed &= check_case_lexical_features(
      source, features,
      SHELL_FEAT_GROUP | SHELL_FEAT_HEREDOC | SHELL_FEAT_PIPELINE |
          SHELL_FEAT_BACKGROUND,
      globs, 0);
  return all_passed;
}

static bool audit_coproc_compound_array_operand(void) {
  bool all_passed =
      round4_coproc_word("coproc W a=(x)", SHELL_FEAT_ARRAY, false);
  all_passed &=
      round4_coproc_word("coproc W a=(x) b[;]=x", SHELL_FEAT_ARRAY, false);
  all_passed &= round3_admission("coproc W echo a=(x)", false);
  all_passed &= round4_coproc_word("coproc W a[i]=*", SHELL_FEAT_GLOBS, true);
  return all_passed;
}

static bool audit_coproc_pattern_operand_boundary(void) {
  bool all_passed = round4_coproc_word("coproc W a[;]", SHELL_FEAT_GLOBS, true);
  all_passed &= round4_coproc_word("coproc W a[|]", SHELL_FEAT_GLOBS, true);
  all_passed &= round4_coproc_word("coproc W a[&]", SHELL_FEAT_GLOBS, true);
  return all_passed;
}

static bool audit_coproc_array_child_extent(void) {
  bool all_passed =
      round4_child_extent("echo $(coproc W a[)])", SHELL_TOKEN_SUBSHELL,
                          SHELL_FEAT_GLOBS | SHELL_FEAT_SUBSHELL);
  all_passed &=
      round4_child_extent("echo <(coproc W a[)])", SHELL_TOKEN_PROCESS_SUB,
                          SHELL_FEAT_GLOBS | SHELL_FEAT_PROCESS_SUB);
  return all_passed;
}

static bool audit_coproc_pattern_document_boundary(void) {
  const char source[] = "cat <<E; coproc W a[<<]\nhello\nE";
  shell_tokenizer_state_t state;
  shell_token_t token;
  CHECK(shell_tokenizer_init(&state, source, sizeof(source) - 1, NULL));
  size_t documents = 0;
  while (shell_tokenizer_next(&state, &token))
    documents += token.type == SHELL_TOKEN_HEREDOC;
  CHECK(documents == 1);
  return round3_admission(source, true);
}

static bool audit_coproc_adjacent_body(void) {
  bool all_passed = round3_admission("coproc W(:)", true);
  all_passed &= round3_admission("coproc \"W\"(:)", true);
  all_passed &= round3_admission("coproc a\\ (:)", true);
  all_passed &= round3_admission("coproc W() { :; }", false);
  all_passed &= round3_admission("echo W(:)", false);
  return all_passed;
}

static bool audit_function_adjacent_body(void) {
  bool all_passed = round3_admission("function f(:)", true);
  all_passed &= round3_admission("function \"f\"(:)", true);
  all_passed &= round3_admission("function f() { :; }", true);
  return all_passed;
}

static bool audit_adjacent_body_child(void) {
  bool all_passed =
      round4_child_extent("echo $(coproc W(:))", SHELL_TOKEN_SUBSHELL,
                          SHELL_FEAT_SUBSHELL | SHELL_FEAT_GROUP);
  all_passed &=
      round4_child_extent("echo $(function f(:))", SHELL_TOKEN_SUBSHELL,
                          SHELL_FEAT_SUBSHELL | SHELL_FEAT_GROUP);
  return all_passed;
}

/* Preserve received-prefix recovery alongside strict EOF recognition. */
static bool audit_received_conditional_opener(void) {
  CHECK(shell_parse_draft("[[", 2, NULL, &draft) == SHELL_SOURCE_INCOMPLETE);
  CHECK(draft.need == SHELL_SOURCE_NEEDS_COMMAND);
  CHECK(shell_parse_draft("[[x", 3, NULL, &draft) == SHELL_SOURCE_COMPLETE);
  return round3_admission("echo $(f() [[)", false);
}

/* Indexed arguments after COPROC WORD need contextual word framing without
 * the assignment-prefix token or pathname suppression. */
static bool round5_coproc_index(const char *source) {
  shell_tokenizer_state_t state;
  shell_token_t token;
  CHECK(shell_tokenizer_init(&state, source, strlen(source), NULL));
  CHECK(shell_tokenizer_next(&state, &token));
  CHECK(shell_tokenizer_next(&state, &token));
  CHECK(shell_tokenizer_next(&state, &token));
  CHECK(token.type == SHELL_TOKEN_GLOB && token.position == 9 &&
        token.length == strlen(source) - 9);
  CHECK(!shell_tokenizer_next(&state, &token));
  return round4_coproc_word(source, SHELL_FEAT_GLOBS, true);
}

static bool audit_coproc_index_semicolon(void) {
  return round5_coproc_index("coproc W a[;]=x");
}

static bool audit_coproc_index_pipeline(void) {
  return round5_coproc_index("coproc W a[|]=x");
}

static bool audit_coproc_index_background(void) {
  return round5_coproc_index("coproc W a[&]=x");
}

static bool audit_coproc_index_blank(void) {
  bool all_passed = round5_coproc_index("coproc W a[x y]=x");
  all_passed &= round5_coproc_index("coproc W a[i]=*");
  return all_passed;
}

static bool audit_coproc_index_then_array(void) {
  bool all_passed = round4_coproc_word(
      "coproc W a[i]=x b=(x)", SHELL_FEAT_GLOBS | SHELL_FEAT_ARRAY, true);
  all_passed &= round4_coproc_word("coproc W a[\"i\"]=x b=(x)",
                                   SHELL_FEAT_GLOBS | SHELL_FEAT_ARRAY, true);
  all_passed &= round4_coproc_word("coproc a[i]=x", SHELL_FEAT_ARRAY, false);
  return all_passed;
}

static bool audit_coproc_index_command_child(void) {
  return round4_child_extent("echo $(coproc W a[)]=x)", SHELL_TOKEN_SUBSHELL,
                             SHELL_FEAT_SUBSHELL | SHELL_FEAT_GLOBS);
}

static bool audit_coproc_index_process_child(void) {
  return round4_child_extent("echo <(coproc W a[)]=x)", SHELL_TOKEN_PROCESS_SUB,
                             SHELL_FEAT_PROCESS_SUB | SHELL_FEAT_GLOBS);
}

static bool audit_coproc_index_heredoc(void) {
  const char source[] = "cat <<E; coproc W a[<<]=x\nhello\nE";
  shell_tokenizer_state_t state;
  shell_token_t token;
  CHECK(shell_tokenizer_init(&state, source, sizeof(source) - 1, NULL));
  size_t documents = 0;
  while (shell_tokenizer_next(&state, &token))
    documents += token.type == SHELL_TOKEN_HEREDOC;
  CHECK(documents == 1);
  return round3_admission(source, true);
}

/* A complete but unsupported parameter word is not an unfinished child.
 * Check lexical extent as well as the strict closed-child contract. */
static bool round5_rejected_parameter_child(const char *source,
                                            shell_token_type_t kind) {
  shell_tokenizer_state_t state;
  shell_token_t token;
  CHECK(shell_tokenizer_init(&state, source, strlen(source), NULL));
  CHECK(shell_tokenizer_next(&state, &token));
  CHECK(shell_tokenizer_next(&state, &token));
  CHECK(token.type == kind && token.position == 5 &&
        token.length == strlen(source) - 5);
  CHECK(!shell_tokenizer_next(&state, &token));
  return round3_admission(source, false);
}

static bool audit_unsupported_parameter_command_child(void) {
  return round5_rejected_parameter_child("echo $(echo ${x:-$'\\x24(foo)'})",
                                         SHELL_TOKEN_SUBSHELL);
}

static bool audit_unsupported_parameter_process_child(void) {
  return round5_rejected_parameter_child("echo <(echo ${x:-$'\\x24(foo)'})",
                                         SHELL_TOKEN_PROCESS_SUB);
}

static bool audit_unsupported_parameter_child_pipe(void) {
  return round5_rejected_parameter_child("echo $(echo ${x:-$'\\x24(foo)'}; |)",
                                         SHELL_TOKEN_SUBSHELL);
}

static bool audit_empty_substring_word_boundary(void) {
  const char source[] = "echo ${x:} tail";
  shell_tokenizer_state_t state;
  shell_token_t token;
  CHECK(shell_tokenizer_init(&state, source, sizeof(source) - 1, NULL));
  CHECK(shell_tokenizer_next(&state, &token));
  CHECK(shell_tokenizer_next(&state, &token));
  CHECK(token.type == SHELL_TOKEN_VARIABLE && token.position == 5 &&
        token.length == 5 && state.brace_depth == 0);
  CHECK(shell_tokenizer_next(&state, &token));
  CHECK(token.position == 11 && token.length == 4);
  CHECK(!shell_tokenizer_next(&state, &token));
  CHECK(shell_parse_draft(source, sizeof(source) - 1, NULL, &draft) ==
        SHELL_SOURCE_UNSUPPORTED);
  CHECK(strict_tokenizer_status(source, SHELL_EPARSE));
  return round3_admission("echo ${x:-} tail", true);
}

static bool audit_empty_substring_command_child(void) {
  return round5_rejected_parameter_child("echo $(echo ${x:})",
                                         SHELL_TOKEN_SUBSHELL);
}

static bool audit_empty_substring_process_child(void) {
  return round5_rejected_parameter_child("echo <(echo ${x:})",
                                         SHELL_TOKEN_PROCESS_SUB);
}

static bool audit_empty_substring_child_redirect(void) {
  bool all_passed = round5_rejected_parameter_child("echo $(echo ${x:}; >)",
                                                    SHELL_TOKEN_SUBSHELL);
  all_passed &= round5_rejected_parameter_child("echo $(echo ${x:}; |)",
                                                SHELL_TOKEN_SUBSHELL);
  return all_passed;
}

static bool round5_nested_arithmetic(const char *source, uint32_t features) {
  bool all_passed = round3_admission(source, true);
  all_passed &= check_case_lexical_features(
      source,
      features | SHELL_FEAT_ARITH | SHELL_FEAT_SUBSHELL | SHELL_FEAT_GROUP,
      SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND, 0, 0);
  return all_passed;
}

static bool audit_nested_arithmetic_fallback_token(void) {
  const char source[] = "echo $(( 1 + $(( : ) ) ))";
  shell_tokenizer_state_t state;
  shell_token_t token;
  CHECK(shell_tokenizer_init(&state, source, sizeof(source) - 1, NULL));
  CHECK(shell_tokenizer_next(&state, &token));
  CHECK(shell_tokenizer_next(&state, &token));
  CHECK(token.type == SHELL_TOKEN_ARITHMETIC && token.position == 5 &&
        token.length == sizeof(source) - 6);
  CHECK(!shell_tokenizer_next(&state, &token));
  bool all_passed = round5_nested_arithmetic(source, 0);
  all_passed &= round3_admission("echo $(( 1 + $(( 2 )) ))", true);
  all_passed &= round3_admission("echo $(( 1 + $(( : | ) ) ))", false);
  return all_passed;
}

static bool audit_nested_arithmetic_fallback_quoted(void) {
  return round5_nested_arithmetic("echo \"$(( 1 + $(( : ) ) ))\"", 0);
}

static bool audit_nested_arithmetic_fallback_child(void) {
  return round4_child_extent(
      "echo $(echo $((1 + $(( : ) ))))", SHELL_TOKEN_SUBSHELL,
      SHELL_FEAT_SUBSHELL | SHELL_FEAT_ARITH | SHELL_FEAT_GROUP);
}

static bool audit_nested_arithmetic_fallback_array(void) {
  return round5_nested_arithmetic("a=($((1 + $(( : ) ))))", SHELL_FEAT_ARRAY);
}

static bool audit_nested_arithmetic_fallback_parameter(void) {
  return round5_nested_arithmetic("echo ${v:-$((1 + $(( : ) )))}",
                                  SHELL_FEAT_VARS);
}

/* Closed unsupported words must retain their lexical boundary without
 * acquiring diagnostic admission. Exercise both the raw token stream and
 * the public syntax/allocating paths. */
static bool round6_parameter_word_boundary(const char *source, size_t length) {
  shell_tokenizer_state_t state;
  shell_token_t token;
  CHECK(shell_tokenizer_init(&state, source, strlen(source), NULL));
  CHECK(shell_tokenizer_next(&state, &token));
  CHECK(shell_tokenizer_next(&state, &token));
  CHECK(token.type == SHELL_TOKEN_VARIABLE && token.position == 5 &&
        token.length == length && state.brace_depth == 0);
  CHECK(shell_tokenizer_next(&state, &token));
  CHECK(token.position == 6 + length && token.length == 4);
  CHECK(!shell_tokenizer_next(&state, &token));
  return round3_admission(source, false);
}

static bool audit_empty_selector_extent(void) {
  bool all_passed = round6_parameter_word_boundary("echo ${} tail", 3);
  all_passed &= round3_admission("echo ${#} tail", true);
  return all_passed;
}

static bool audit_invalid_selector_extent(void) {
  bool all_passed = round6_parameter_word_boundary("echo ${.} tail", 4);
  all_passed &= round6_parameter_word_boundary("echo ${\"x\"} tail", 6);
  all_passed &= round3_admission("echo ${x} tail", true);
  return all_passed;
}

static bool audit_invalid_selector_child(void) {
  bool all_passed =
      round5_rejected_parameter_child("echo $(echo ${})", SHELL_TOKEN_SUBSHELL);
  all_passed &= round5_rejected_parameter_child("echo $(echo ${.}; |)",
                                                SHELL_TOKEN_SUBSHELL);
  all_passed &= round5_rejected_parameter_child("echo <(echo ${\"x\"})",
                                                SHELL_TOKEN_PROCESS_SUB);
  return all_passed;
}

static bool audit_unknown_parameter_operator_extent(void) {
  bool all_passed = round6_parameter_word_boundary("echo ${x!} tail", 5);
  all_passed &= round6_parameter_word_boundary("echo ${x.foo} tail", 8);
  all_passed &= round3_admission("echo ${!x} tail", true);
  return all_passed;
}

static bool audit_unknown_parameter_operator_child(void) {
  bool all_passed = round5_rejected_parameter_child("echo $(echo ${x!})",
                                                    SHELL_TOKEN_SUBSHELL);
  all_passed &= round5_rejected_parameter_child("echo <(echo ${x.foo})",
                                                SHELL_TOKEN_PROCESS_SUB);
  return all_passed;
}

static bool audit_unknown_parameter_operator_array(void) {
  const char source[] = "a=(${x!})";
  shell_tokenizer_state_t state;
  shell_token_t token;
  CHECK(shell_tokenizer_init(&state, source, sizeof(source) - 1, NULL));
  CHECK(shell_tokenizer_next(&state, &token));
  CHECK(token.type == SHELL_TOKEN_ARRAY_ASSIGNMENT && token.position == 0 &&
        token.length == sizeof(source) - 1);
  CHECK(!shell_tokenizer_next(&state, &token));
  bool all_passed = round3_admission(source, false);
  all_passed &= round3_admission("a=(${x:-x})", true);
  return all_passed;
}

static bool audit_parameter_assignment_index_child(void) {
  bool all_passed = round5_rejected_parameter_child("echo $(a[${x:}]=x)",
                                                    SHELL_TOKEN_SUBSHELL);
  all_passed &= round3_admission("echo $(a[${x:-0}]=x)", true);
  return all_passed;
}

static bool audit_parameter_array_index_child(void) {
  bool all_passed = round5_rejected_parameter_child("echo $(a=([${x:}]=x))",
                                                    SHELL_TOKEN_SUBSHELL);
  all_passed &= round3_admission("echo $(a=([${x:-0}]=x))", true);
  return all_passed;
}

static bool audit_parameter_selector_index_child(void) {
  bool all_passed = round5_rejected_parameter_child("echo $(echo ${a[${x:}]})",
                                                    SHELL_TOKEN_SUBSHELL);
  all_passed &= round3_admission("echo $(echo ${a[${x:-0}]})", true);
  return all_passed;
}

static bool audit_parameter_double_quote_child(void) {
  bool all_passed = round5_rejected_parameter_child("echo $(echo \"${x:}\")",
                                                    SHELL_TOKEN_SUBSHELL);
  all_passed &= round3_admission("echo $(echo \"${x:-}\")", true);
  return all_passed;
}

static bool audit_parameter_nested_quote_extent(void) {
  bool all_passed =
      round6_parameter_word_boundary("echo ${x:-\"${y:}\"} tail", 13);
  all_passed &= round3_admission("echo ${x:-\"${y:-}\"} tail", true);
  return all_passed;
}

static bool audit_parameter_nested_quote_child(void) {
  bool all_passed = round5_rejected_parameter_child(
      "echo $(echo ${x:-\"${y:}\"})", SHELL_TOKEN_SUBSHELL);
  all_passed &= round3_admission("echo $(echo ${x:-\"${y:-}\"})", true);
  return all_passed;
}

static bool audit_parameter_case_selector_child(void) {
  bool all_passed = round5_rejected_parameter_child(
      "echo $(case ${x:} in x) :;; esac)", SHELL_TOKEN_SUBSHELL);
  all_passed &= round3_admission("echo $(case ${x:-x} in x) :;; esac)", true);
  return all_passed;
}

static bool audit_parameter_case_pattern_child(void) {
  bool all_passed = round5_rejected_parameter_child(
      "echo $(case x in ${x:}) :;; esac)", SHELL_TOKEN_SUBSHELL);
  all_passed &= round3_admission("echo $(case x in ${x:-x}) :;; esac)", true);
  return all_passed;
}

static bool round6_expression_boundary(const char *source, size_t extent,
                                       shell_token_type_t kind) {
  shell_tokenizer_state_t state;
  shell_token_t token;
  CHECK(shell_tokenizer_init(&state, source, strlen(source), NULL));
  CHECK(shell_tokenizer_next(&state, &token));
  CHECK(token.type == kind && token.position == 0 && token.length == extent);
  CHECK(!state.in_arithmetic && !state.in_conditional);
  CHECK(shell_tokenizer_next(&state, &token));
  CHECK(token.type == SHELL_TOKEN_SEMICOLON && token.position == extent);
  CHECK(shell_tokenizer_next(&state, &token));
  CHECK(token.position == extent + 2 && token.length == 4);
  CHECK(shell_tokenizer_next(&state, &token));
  CHECK(token.position == extent + 7 && token.length == 4);
  CHECK(!shell_tokenizer_next(&state, &token));
  return round3_admission(source, false);
}

static bool audit_parameter_arithmetic_command_extent(void) {
  bool all_passed = round6_expression_boundary("(( ${x:} )); echo tail", 11,
                                               SHELL_TOKEN_ARITHMETIC_COMMAND);
  all_passed &= round3_admission("(( ${x:-0} )); echo tail", true);
  return all_passed;
}

static bool audit_parameter_conditional_extent(void) {
  bool all_passed = round6_expression_boundary("[[ -n ${x:} ]]; echo tail", 14,
                                               SHELL_TOKEN_CONDITIONAL_COMMAND);
  all_passed &= round3_admission("[[ -n ${x:-} ]]; echo tail", true);
  return all_passed;
}

static bool audit_parameter_pending_heredoc_extent(void) {
  const char source[] = "cat <<E; echo ${x:}\nhello\nE\n";
  size_t after = 0;
  bool complete = false;
  CHECK(shell_source_operation_begin_owned(source, sizeof(source) - 1));
  bool framed = shell_source_skip_heredoc_sequence(source, sizeof(source) - 1,
                                                   4, &after, &complete);
  shell_source_operation_end();
  CHECK(framed && complete && after == sizeof(source) - 1);
  bool all_passed = round3_admission(source, false);
  all_passed &= round3_admission("cat <<E; echo ${x:-}\nhello\nE\n", true);
  return all_passed;
}

static bool audit_malformed_quoted_expansion_admission(void) {
  bool all_passed = round3_admission("echo \"${x:}\" tail", false);
  all_passed &= round3_admission("echo \"${x@z}\"", false);
  all_passed &= round3_admission("echo \"${x@Q}\"", true);
  return all_passed;
}

static bool audit_malformed_heredoc_expansion_admission(void) {
  bool all_passed = round3_admission("cat <<E\n${x:}\nE\n", false);
  all_passed &= round3_admission("cat <<E\n${x!}\nE\n", false);
  all_passed &= round3_admission("cat <<'E'\n${x:}\nE\n", true);
  return all_passed;
}

/* A comparison can immediately precede an input process substitution;
 * >< is not a two-byte redirection operator. */
static bool conditional_angle_process_operand(void) {
  static const char *const valid[] = {"[[ a><(x) ]]", "[[ a ><(x) ]]",
                                      "[[ a><\\\n(x) ]]"};
  static const char *const invalid[] = {"[[ a>< ]]", "[[ a<<(x) ]]",
                                        "[[ a<>(x) ]]", "[[ a>>(x) ]]",
                                        "[[ a><(|) ]]"};
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); ++i) {
    CHECK(shell_parse_draft(valid[i], strlen(valid[i]), NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(strict_tokenizer_status(valid[i], SHELL_OK));
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status =
        shell_tokenize_commands(valid[i], strlen(valid[i]), &commands, &count);
    shell_commands_free(commands, count);
    CHECK(status == SHELL_TOKENIZE_OK);
  }
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i)
    CHECK(strict_tokenizer_status(invalid[i], SHELL_EPARSE));
  return true;
}

static bool strict_control_rejects_unmatched_conditional_closer(void) {
  static const char *const invalid[] = {
      "while :; do ]]; done",  "until :; do ]]; done", "for x; do ]]; done",
      "select x; do ]]; done", "coproc { ]]; }",       "f() { ]]; }"};
  static const char *const valid[] = {"f() { echo ]]; }",
                                      "coproc { echo ]]; }",
                                      "while :; do echo ]]; done",
                                      "for x in ]]; do :; done",
                                      "case x in ]]) :;; esac",
                                      "f() { >]]; }",
                                      "f() { ']]'; }"};
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i)
    CHECK(strict_tokenizer_status(invalid[i], SHELL_EPARSE));
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); ++i)
    CHECK(strict_tokenizer_status(valid[i], SHELL_OK));
  return true;
}

static bool strict_array_element_requires_bracket_frame(void) {
  static const char *const invalid[] = {"a=([1)", "a=(1 [2=foo)",
                                        "declare -a a=([1=x [2]=y)",
                                        "echo $(a=([x))", "a=( [ )"};
  static const char *const valid[] = {
      "a=([ab])", "a=([[ x ]])", "a=([[ x ]]* )", "a=([a b])",
      "a=(\\[x)", "a=(\"[x\")",  "a=([x]=y)"};
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i)
    CHECK(strict_tokenizer_status(invalid[i], SHELL_EPARSE));
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); ++i)
    CHECK(strict_tokenizer_status(valid[i], SHELL_OK));
  return true;
}

/* Supported and unmodeled unary predicates share operand grammar. */
static bool unary_predicate_retains_grammar(void) {
  static const char *const invalid[] = {
      "[[ -o $(|) ]]", "[[ -R $(|) ]]", "[[ -o foo && ]] ", "[[ -R name || ]] ",
      "[[ -o ]] ",     "[[ -R ]] ",     "[[ a -o b ]]",     "[[ a -R b ]]"};
  static const char *const valid[] = {"[[ -R $name ]]", "[[ -R 'a[0]' && x ]]"};
  static const char *const supported[] = {
      "[[ -o nounset ]]", "[[ -o $(echo x) ]]", "[[ -o foo && x ]]",
      "[[ -R name ]]",    "[[ -R name && x ]]", "[[ ! -R 'na'me ]]"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    shell_source_status_t status =
        shell_parse_draft(invalid[i], strlen(invalid[i]), NULL, &draft);
    if (status != SHELL_SOURCE_INVALID || draft.prefix_length ||
        !strict_tokenizer_status(invalid[i], SHELL_EPARSE)) {
      fprintf(stderr, "unmodeled unary grammar: %d: %s\n", status, invalid[i]);
      ok = false;
    }
  }
  for (size_t i = 0; i < sizeof(supported) / sizeof(*supported); ++i) {
    size_t n = strlen(supported[i]);
    CHECK(shell_parse_draft(supported[i], n, NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
    CHECK(strict_tokenizer_status(supported[i], SHELL_OK));
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_supported_commands(supported[i], n, true, true,
                                            &commands, &count,
                                            NULL) == SHELL_TOKENIZE_OK);
    CHECK(count > 0);
    shell_commands_free(commands, count);
  }
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); ++i) {
    size_t n = strlen(valid[i]);
    CHECK(shell_parse_draft(valid[i], n, NULL, &draft) ==
          SHELL_SOURCE_UNSUPPORTED);
    CHECK(strict_tokenizer_status(valid[i], SHELL_OK));
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status = shell_tokenize_supported_commands(
        valid[i], n, true, true, &commands, &count, NULL);
    bool cleared = !commands && !count;
    shell_commands_free(commands, count);
    CHECK(status == SHELL_TOKENIZE_EPARSE && cleared);
  }
  return ok;
}

/* Public EXTGLOB records lexical syntax. The full command's active-pattern
 * projection must not depend on which executable scope contains a literal
 * conditional operand. Conversely, unsupported comparison semantics must
 * not hide a statically visible active pattern. */
static bool round7_nested_unary_extglob(void) {
  return check_case_lexical_features(
      "echo $([[ -n @(x) ]])",
      SHELL_FEAT_SUBSHELL | SHELL_FEAT_CONDITIONALS | SHELL_FEAT_EXTGLOB,
      SHELL_FEAT_GLOBS, 0, 0);
}

static bool round7_nested_lhs_extglob(void) {
  return check_case_lexical_features(
      "echo $([[ @(x) == x ]])",
      SHELL_FEAT_SUBSHELL | SHELL_FEAT_CONDITIONALS | SHELL_FEAT_EXTGLOB,
      SHELL_FEAT_GLOBS, 0, 0);
}

static bool round7_nested_regex_extglob(void) {
  return check_case_lexical_features(
      "echo $([[ x =~ @(x) ]])",
      SHELL_FEAT_SUBSHELL | SHELL_FEAT_CONDITIONALS | SHELL_FEAT_EXTGLOB,
      SHELL_FEAT_GLOBS, 0, 0);
}

static bool round7_process_literal_extglob(void) {
  return check_case_lexical_features(
      "echo <([[ -n @(x) ]])",
      SHELL_FEAT_PROCESS_SUB | SHELL_FEAT_CONDITIONALS | SHELL_FEAT_EXTGLOB,
      SHELL_FEAT_GLOBS, 0, 0);
}

static bool round7_backtick_literal_extglob(void) {
  return check_case_lexical_features(
      "echo `[[ -n @(x) ]]`",
      SHELL_FEAT_SUBSHELL | SHELL_FEAT_CONDITIONALS | SHELL_FEAT_EXTGLOB,
      SHELL_FEAT_GLOBS, 0, 0);
}

static bool round7_parameter_literal_extglob(void) {
  return check_case_lexical_features("echo \"${v:-$([[ -n @(x) ]])}\"",
                                     SHELL_FEAT_VARS | SHELL_FEAT_SUBSHELL |
                                         SHELL_FEAT_CONDITIONALS |
                                         SHELL_FEAT_EXTGLOB,
                                     SHELL_FEAT_GLOBS, 0, 0);
}

static bool round7_arithmetic_literal_extglob(void) {
  return check_case_lexical_features("echo $((1 + $([[ -n @(x) ]])))",
                                     SHELL_FEAT_ARITH | SHELL_FEAT_SUBSHELL |
                                         SHELL_FEAT_CONDITIONALS |
                                         SHELL_FEAT_EXTGLOB,
                                     SHELL_FEAT_GLOBS, 0, 0);
}

static bool round7_array_literal_extglob(void) {
  return check_case_lexical_features("a=($([[ -n @(x) ]]))",
                                     SHELL_FEAT_ARRAY | SHELL_FEAT_SUBSHELL |
                                         SHELL_FEAT_CONDITIONALS |
                                         SHELL_FEAT_EXTGLOB,
                                     SHELL_FEAT_GLOBS, 0, 0);
}

static bool round7_heredoc_literal_extglob(void) {
  return check_case_lexical_features("cat <<E\n$([[ -n @(x) ]])\nE\n",
                                     SHELL_FEAT_HEREDOC | SHELL_FEAT_SUBSHELL |
                                         SHELL_FEAT_CONDITIONALS |
                                         SHELL_FEAT_EXTGLOB,
                                     SHELL_FEAT_GLOBS, 0, 0);
}

static bool round7_nested_heredoc_literal_extglob(void) {
  return check_case_lexical_features("echo $(cat <<E\n$([[ -n @(x) ]])\nE\n)",
                                     SHELL_FEAT_HEREDOC | SHELL_FEAT_SUBSHELL |
                                         SHELL_FEAT_CONDITIONALS |
                                         SHELL_FEAT_EXTGLOB,
                                     SHELL_FEAT_GLOBS, 0, 0);
}

static bool round7_herestring_literal_extglob(void) {
  return check_case_lexical_features(
      "cat <<<\"$([[ -n @(x) ]])\"",
      SHELL_FEAT_HERESTRING | SHELL_FEAT_SUBSHELL | SHELL_FEAT_CONDITIONALS |
          SHELL_FEAT_EXTGLOB,
      SHELL_FEAT_GLOBS, 0, 0);
}

static bool round7_unmodeled_rhs(const char *source, uint32_t required,
                                 uint32_t forbidden) {
  bool ok = check_case_lexical_features(source, required, forbidden, 1, 0);
  ok &= shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_UNSUPPORTED;
  return ok;
}

static bool round7_conditional_bracket_pattern(void) {
  const char *source = "[[ x == a[xy] ]]";
  CHECK(check_case_lexical_features(source,
                                    SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS,
                                    SHELL_FEAT_EXTGLOB, 1, 0));
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  CHECK(check_case_lexical_features("echo $([[ x == [xy] ]])",
                                    SHELL_FEAT_CONDITIONALS |
                                        SHELL_FEAT_SUBSHELL | SHELL_FEAT_GLOBS,
                                    SHELL_FEAT_EXTGLOB, 1, 0));
  source = "[[ x == [xy] ";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_INCOMPLETE);
  const char *const utf8_sets[] = {"[[ x == [éö] ]]",
                                   "[[ x != [!日本] ]]",
                                   "[[ x == ['😀'] ]]",
                                   "[[ x == [a-zé] ]]",
                                   "echo $([[ x == [é[:alpha:]] ]])",
                                   "[[ x == [é-z] ]]",
                                   "[[ x != [a-é] ]]",
                                   "[[ x == [😀-😃] ]]",
                                   "[[ x == [é-[.z.]] ]]",
                                   "echo $([[ x == [α-ω] ]])",
                                   "[[ x == [ab][ ]]",
                                   "[[ x == [ab][abc ]]",
                                   "[[ x == [ab][* ]]",
                                   "[[ x != [ab][? ]]",
                                   "echo $([[ x == [ab][ ]])",
                                   "[[ x == [ab][] ]]",
                                   "[[ x == [ab][!] ]]",
                                   "[[ x != [ab][^]? ]]",
                                   "echo $([[ x == [ab][]* ]])",
                                   "[[ x == é[ab] ]]",
                                   "[[ x == [ab]日本 ]]",
                                   "[[ x != 😀[ab]😃 ]]",
                                   "[[ x == $'\\xc3\\xa9'[ab] ]]",
                                   "echo $([[ x == é[ab] ]])"};
  for (size_t i = 0; i < sizeof(utf8_sets) / sizeof(*utf8_sets); ++i) {
    source = utf8_sets[i];
    CHECK(check_case_lexical_features(
        source, SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS, SHELL_FEAT_EXTGLOB,
        1, 0));
    CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
  }
  CHECK(round7_unmodeled_rhs("[[ x == [é-ö-z] ]]",
                             SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS,
                             SHELL_FEAT_EXTGLOB));
  source = "[[ x == [é-ö] ";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_INCOMPLETE);
  const char *const ranges[] = {"[[ x == [Z-0] ]]",
                                "[[ x == [:-.] ]]",
                                "[[ x == ['z'-'a'] ]]",
                                "[[ x == [z-a] ]]",
                                "[[ x == a[!y-x] ]]",
                                "[[ x == a['!'y-x] ]]",
                                "[[ x == [-y-x] ]]",
                                "[[ x == [x-'-'] ]]",
                                "[[ x == [z-a?] ]]",
                                "[[ x == [!?-*] ]]",
                                "[[ x == [!a-^] ]]",
                                "[[ x == [[.z.]-a] ]]",
                                "[[ a == [$'\\r'-$'\\t'] ]]",
                                "[[ a == [a-\\/] ]]",
                                "echo $([[ x == [[.z.]-[.a.]] ]])",
                                "[[ x == [A-']'] ]]",
                                "[[ x == [']'-z] ]]",
                                "[[ x == ['['-']'] ]]",
                                "[[ x == ['-'-'-'] ]]",
                                "[[ x == [A-'\\'] ]]",
                                "echo $([[ x == [\\[-z] ]])",
                                "[[ x == [.-:] ]]",
                                "[[ x == [A-_] ]]",
                                "[[ x == [_-z] ]]",
                                "[[ x == [!*-?] ]]",
                                "[[ x == [/-@] ]]",
                                "[[ x == [' '-!] ]]",
                                "echo $([[ x == [z-\\|] ]])",
                                "[[ x == [a-z.-:[:digit:]_] ]]",
                                "[[ x == [A-z] ]]",
                                "[[ x == [0-Z] ]]",
                                "[[ x == [a-z0-A] ]]",
                                "echo $([[ x == ['0'-\"z\"] ]])",
                                "[[ x == [a-zA-Z0-9_] ]]",
                                "[[ x == [!-a-z._] ]]",
                                "echo $([[ x == [a-z0-9] ]])",
                                "[[ x == a[x-y] ]]",
                                "[[ x == a[!x-y] ]]",
                                "[[ x == [A-Z][0-9] ]]",
                                "echo $([[ x == [a-z] ]])",
                                "[[ x == ['a'-\"z\"] ]]",
                                "[[ x == [\\a-\\z] ]]",
                                "echo $([[ 5 == [$'\\x30'-$'\\x39'] ]])"};
  for (size_t i = 0; i < sizeof(ranges) / sizeof(*ranges); ++i) {
    source = ranges[i];
    CHECK(check_case_lexical_features(
        source, SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS, SHELL_FEAT_EXTGLOB,
        1, 0));
    CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
  }
  source = "[[ x == [']'-z] ";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_INCOMPLETE);
  CHECK(round7_unmodeled_rhs("[[ x == []-z] ]]",
                             SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS,
                             SHELL_FEAT_EXTGLOB));
  source = "[[ x == [0-z] ";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_INCOMPLETE);
  source = "[[ x == [a-z] ";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_INCOMPLETE);
  source = "[[ x == ['a'-'z'] ";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_INCOMPLETE);
  source = "[[ x == a[!xy] ]]";
  CHECK(check_case_lexical_features(source,
                                    SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS,
                                    SHELL_FEAT_EXTGLOB, 1, 0));
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  CHECK(check_case_lexical_features("echo $([[ x == [^xy] ]])",
                                    SHELL_FEAT_CONDITIONALS |
                                        SHELL_FEAT_SUBSHELL | SHELL_FEAT_GLOBS,
                                    SHELL_FEAT_EXTGLOB, 1, 0));
  source = "[[ x == [!xy] ";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_INCOMPLETE);
  const char *const hyphens[] = {"[[ '-' == [-xy] ]]", "[[ '-' != [^xy-] ]]",
                                 "[[ '-' == [x\\-y] ]]",
                                 "echo $([[ '-' == [x'-'y] ]])"};
  for (size_t i = 0; i < sizeof(hyphens) / sizeof(*hyphens); ++i) {
    source = hyphens[i];
    CHECK(check_case_lexical_features(
        source, SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS, SHELL_FEAT_EXTGLOB,
        1, 0));
    CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
  }
  source = "[[ '-' == [x-] ";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_INCOMPLETE);
  const char *const wildcard_members[] = {
      "[[ '*' == [*?] ]]", "[[ '?' != [!*?] ]]", "[[ '*' == ['*'?] ]]",
      "[[ '?' == [*\\?] ]]", "echo $([[ '?' == [*?] ]])"};
  for (size_t i = 0; i < sizeof(wildcard_members) / sizeof(*wildcard_members);
       ++i) {
    source = wildcard_members[i];
    CHECK(check_case_lexical_features(
        source, SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS, SHELL_FEAT_EXTGLOB,
        1, 0));
    CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
  }
  source = "[[ '*' == [*?] ";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_INCOMPLETE);
  const char *const marker_members[] = {
      "[[ '!' == ['!'] ]]",       "[[ '^' == [\\^] ]]", "[[ x == [a!b] ]]",
      "[[ '!' != [!!] ]]",        "[[ '^' == [^!] ]]",  "[[ '!' == [$'!'] ]]",
      "echo $([[ '^' == [a^] ]])"};
  for (size_t i = 0; i < sizeof(marker_members) / sizeof(*marker_members);
       ++i) {
    source = marker_members[i];
    CHECK(check_case_lexical_features(
        source, SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS, SHELL_FEAT_EXTGLOB,
        1, 0));
    CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
  }
  source = "[[ '!' == ['!'] ";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_INCOMPLETE);
  const char *const closing_members[] = {
      "[[ ']' == []] ]]",        "[[ ']' != [!]] ]]",
      "[[ ']' == [a\\]] ]]",     "[[ ']' == [']'] ]]",
      "[[ ']' == [$'\\x5d'] ]]", "echo $([[ ']' == []] ]])"};
  for (size_t i = 0; i < sizeof(closing_members) / sizeof(*closing_members);
       ++i) {
    source = closing_members[i];
    CHECK(check_case_lexical_features(
        source, SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS, SHELL_FEAT_EXTGLOB,
        1, 0));
    CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
  }
  source = "[[ ']' == []] ";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_INCOMPLETE);
  CHECK(round7_unmodeled_rhs("[[ x == []-a] ]]",
                             SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS,
                             SHELL_FEAT_EXTGLOB));
  const char *const opening_members[] = {
      "[[ '[' == [[] ]]",        "[[ '[' != [![] ]]",
      "[[ '[' == [a\\[] ]]",     "[[ '[' == ['['] ]]",
      "[[ '[' == [$'\\x5b'] ]]", "[[ ']' == [][] ]]",
      "echo $([[ '[' == [[] ]])"};
  for (size_t i = 0; i < sizeof(opening_members) / sizeof(*opening_members);
       ++i) {
    source = opening_members[i];
    CHECK(check_case_lexical_features(
        source, SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS, SHELL_FEAT_EXTGLOB,
        1, 0));
    CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
  }
  source = "[[ '[' == [[] ";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_INCOMPLETE);
  CHECK(round7_unmodeled_rhs("[[ x == [a-[] ]]",
                             SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS,
                             SHELL_FEAT_EXTGLOB));
  CHECK(round7_unmodeled_rhs("[[ x == [a[:unknown:]] ]]",
                             SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS,
                             SHELL_FEAT_EXTGLOB));
  const char *const class_members[] = {
      "[[ a == [[:alpha:]] ]]",
      "[[ a != [![:alpha:][:digit:]] ]]",
      "[[ a == [a-z[:alpha:]] ]]",
      "[[ a == [[:alpha:]0-9_] ]]",
      "[[ a == [[:al''pha:]] ]]",
      "[[ a == [[:alpha:\\\n]] ]]",
      "[[ a == [a['':alpha:]] ]]",
      "[[ a == [[=a=]] ]]",
      "[[ a != [![=A=]] ]]",
      "[[ a == [a-z[:alpha:][=1=]_] ]]",
      "[[ a == [[=a''=]] ]]",
      "[[ a == [[=a\\\n=]] ]]",
      "[[ a == [[.a.]] ]]",
      "[[ a != [![.A.]] ]]",
      "[[ '*' == [[.*.]] ]]",
      "[[ '?' == [[.?.]] ]]",
      "[[ '$#' == [[.$.]][[.#.]] ]]",
      "[[ '$]' == [[.$.]][[.right-square-bracket.]] ]]",
      "[[ x == [[=.=]] ]]",
      "[[ x != [![=!=]] ]]",
      "[[ x == [[./.]-[.:.]] ]]",
      "[[ ' ' == [[.space.]] ]]",
      "[[ a != [![.tab.]] ]]",
      "[[ '-' == [[.hyphen-minus.]] ]]",
      "[[ a == [[.a.][.b.]_] ]]",
      "[[ a == [[.a''.]] ]]",
      "[[ a == [[.a\\\n.]] ]]"};
  for (size_t i = 0; i < sizeof(class_members) / sizeof(*class_members); ++i) {
    source = class_members[i];
    CHECK(check_case_lexical_features(
        source, SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS,
        SHELL_FEAT_EXTGLOB | SHELL_FEAT_VARS | SHELL_FEAT_SUBSHELL |
            SHELL_FEAT_PROCESS_SUB | SHELL_FEAT_PIPELINE,
        1, 0));
    CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
  }
  /* Direct punctuation symbols must remain glob data, not separate shell
   * syntax, including the dollar, hash and brace spellings. */
  static const char direct_symbols[] = "!#$%*+,-./:=?@^_{}~";
  for (size_t i = 0; i < sizeof(direct_symbols) - 1; ++i) {
    for (unsigned equiv = 0; equiv < 2; ++equiv) {
      char sample[64];
      char marker = equiv ? '=' : '.';
      snprintf(sample, sizeof(sample), "[[ '%c' == [[%c%c%c]] ]]",
               direct_symbols[i], marker, direct_symbols[i], marker);
      CHECK(check_case_lexical_features(
          sample, SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS,
          SHELL_FEAT_EXTGLOB | SHELL_FEAT_VARS | SHELL_FEAT_SUBSHELL |
              SHELL_FEAT_PROCESS_SUB | SHELL_FEAT_PIPELINE,
          1, 0));
      CHECK(shell_parse_draft(sample, strlen(sample), NULL, &draft) ==
            SHELL_SOURCE_COMPLETE);
    }
  }
  CHECK(check_case_lexical_features("echo $([[ a == [[:alpha:]] ]])",
                                    SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS |
                                        SHELL_FEAT_SUBSHELL,
                                    SHELL_FEAT_EXTGLOB, 1, 0));
  CHECK(check_case_lexical_features("echo $([[ a == [[=a=]] ]])",
                                    SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS |
                                        SHELL_FEAT_SUBSHELL,
                                    SHELL_FEAT_EXTGLOB, 1, 0));
  CHECK(check_case_lexical_features("echo $([[ a == [[.a.]] ]])",
                                    SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS |
                                        SHELL_FEAT_SUBSHELL,
                                    SHELL_FEAT_EXTGLOB, 1, 0));
  CHECK(check_case_lexical_features(
      "echo $([[ '$' == [[.$.]] ]])",
      SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS | SHELL_FEAT_SUBSHELL,
      SHELL_FEAT_EXTGLOB | SHELL_FEAT_VARS, 1, 0));
  source = "[[ a == [[.a.]] ";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_INCOMPLETE);
  source = "case x in [[.a.]]) :;; esac";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  CHECK(check_case_lexical_features("echo $([[ a == [[.a.]-[.z.]] ]])",
                                    SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS |
                                        SHELL_FEAT_SUBSHELL,
                                    SHELL_FEAT_EXTGLOB, 1, 0));
  CHECK(round7_unmodeled_rhs("[[ x == [[.a.]-[.b.]-z] ]]",
                             SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS,
                             SHELL_FEAT_EXTGLOB));
  CHECK(check_case_lexical_features("echo $([[ x == [[=space=]] ]])",
                                    SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS |
                                        SHELL_FEAT_SUBSHELL,
                                    SHELL_FEAT_EXTGLOB, 1, 0));
  CHECK(round7_unmodeled_rhs("[[ x == [[=unknown=]] ]]",
                             SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS,
                             SHELL_FEAT_EXTGLOB));
  CHECK(round7_unmodeled_rhs("[[ x == [[=space=]-z] ]]",
                             SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS,
                             SHELL_FEAT_EXTGLOB));
  source = "[[ a == [[=a=]] ";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_INCOMPLETE);
  source = "case x in [[=a=]]) :;; esac";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  source = "case x in [[=unknown=]]) :;; esac";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_UNSUPPORTED);
  source = "[[ a == [[:alpha:]] ";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_INCOMPLETE);
  CHECK(round7_unmodeled_rhs("[[ a == [[:'alpha':]] ]]",
                             SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS,
                             SHELL_FEAT_EXTGLOB));
  source = "case x in [[:ascii:]]) :;; esac";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_UNSUPPORTED);
  const char *const punctuation_members[] = {
      "[[ . == [.] ]]",          "[[ : == [a.:=] ]]",   "[[ = != [!:=.] ]]",
      "[[ : == [\\[:a] ]]",      "[[ . == [[\".\"] ]]", "[[ = == [$'\\x3d'] ]]",
      "echo $([[ . == [.:=] ]])"};
  for (size_t i = 0;
       i < sizeof(punctuation_members) / sizeof(*punctuation_members); ++i) {
    source = punctuation_members[i];
    CHECK(check_case_lexical_features(
        source, SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS, SHELL_FEAT_EXTGLOB,
        1, 0));
    CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
  }
  source = "[[ . == [.:=] ";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_INCOMPLETE);
  CHECK(round7_unmodeled_rhs("[[ x == [a['':unknown:]] ]]",
                             SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS,
                             SHELL_FEAT_EXTGLOB));
  CHECK(round7_unmodeled_rhs("[[ x == [a[\\\n.ab.]] ]]",
                             SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS,
                             SHELL_FEAT_EXTGLOB));
  CHECK(round7_unmodeled_rhs("[[ x == [a[=ab=]] ]]",
                             SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS,
                             SHELL_FEAT_EXTGLOB));
  source = "case x in [.:=]) :;; esac";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  const char *const printable_members[] = {
      "[[ '/' == [/@%+,#~] ]]",    "[[ ' ' == [' '] ]]",
      "[[ '\\' == [\\\\] ]]",      "[[ '$' == ['$('] ]]",
      "[[ '`' == [\\`] ]]",        "[[ '|' == [\\|] ]]",
      "[[ '<' == ['<>'] ]]",       "[[ a == ['@('a')'] ]]",
      "[[ '<' == ['<(value)'] ]]", "[[ '$' == ['$(value)'] ]]"};
  for (size_t i = 0; i < sizeof(printable_members) / sizeof(*printable_members);
       ++i) {
    source = printable_members[i];
    CHECK(check_case_lexical_features(
        source, SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS,
        SHELL_FEAT_EXTGLOB | SHELL_FEAT_SUBSHELL | SHELL_FEAT_VARS |
            SHELL_FEAT_PROCESS_SUB | SHELL_FEAT_PIPELINE,
        1, 0));
    CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
  }
  const char *const control_members[] = {
      "[[ $'\\t' == [$'\\t'] ]]",       "[[ $'\\n' == ['\n'] ]]",
      "[[ $'\\x01' == [$'\\x01'] ]]",   "[[ $'\\x7f' == [!$'\\x7f'] ]]",
      "[[ $'\\t' == [$'\\t'-z] ]]",     "[[ $'\\x7f' == [' '-$'\\x7f'] ]]",
      "[[ x == [$'\\x01'-$'\\x7f'] ]]", "[[ x == ['\t'-'\n'] ]]"};
  for (size_t i = 0; i < sizeof(control_members) / sizeof(*control_members);
       ++i) {
    source = control_members[i];
    CHECK(check_case_lexical_features(
        source, SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS,
        SHELL_FEAT_EXTGLOB | SHELL_FEAT_SUBSHELL | SHELL_FEAT_VARS |
            SHELL_FEAT_PROCESS_SUB | SHELL_FEAT_PIPELINE,
        1, 0));
    CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
          SHELL_SOURCE_COMPLETE);
  }
  source = "[[ a == [$'\\t'-z] ";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_INCOMPLETE);
  source = "[[ a == [$'\\t'] ";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_INCOMPLETE);
  source = "[[ ' ' == [' '] ";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_INCOMPLETE);
  source = "case x in [/@%]) :;; esac";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  source = "case x in [[]) :;; esac";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  source = "case x in []]) :;; esac";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  source = "case x in [*?]) :;; esac";
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  return true;
}

static bool round7_conditional_question_pattern(void) {
  const char *source = "[[ x != a? ]]";
  CHECK(check_case_lexical_features(source,
                                    SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS,
                                    SHELL_FEAT_EXTGLOB, 1, 0));
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  CHECK(check_case_lexical_features("echo $([[ x != a? ]])",
                                    SHELL_FEAT_CONDITIONALS |
                                        SHELL_FEAT_SUBSHELL | SHELL_FEAT_GLOBS,
                                    SHELL_FEAT_EXTGLOB, 1, 0));
  CHECK(check_case_lexical_features("echo $([[ x != a?* ]])",
                                    SHELL_FEAT_CONDITIONALS |
                                        SHELL_FEAT_SUBSHELL | SHELL_FEAT_GLOBS,
                                    SHELL_FEAT_EXTGLOB, 1, 0));
  source = "[[ x != *a?* ]]";
  CHECK(check_case_lexical_features(source,
                                    SHELL_FEAT_CONDITIONALS | SHELL_FEAT_GLOBS,
                                    SHELL_FEAT_EXTGLOB, 1, 0));
  CHECK(shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  return check_case_lexical_features("echo $([[ x != *a?* ]])",
                                     SHELL_FEAT_CONDITIONALS |
                                         SHELL_FEAT_SUBSHELL | SHELL_FEAT_GLOBS,
                                     SHELL_FEAT_EXTGLOB, 1, 0);
}

static bool round7_conditional_dynamic_star(void) {
  return round7_unmodeled_rhs("[[ x == ${x}* ]]",
                              SHELL_FEAT_CONDITIONALS | SHELL_FEAT_VARS |
                                  SHELL_FEAT_GLOBS,
                              SHELL_FEAT_EXTGLOB);
}

static bool round7_conditional_child_star(void) {
  return round7_unmodeled_rhs("[[ x == $(echo x)* ]]",
                              SHELL_FEAT_CONDITIONALS | SHELL_FEAT_SUBSHELL |
                                  SHELL_FEAT_GLOBS,
                              SHELL_FEAT_EXTGLOB);
}

static bool round7_conditional_default_glob(void) {
  return round7_unmodeled_rhs("[[ x == ${x:-*} ]]",
                              SHELL_FEAT_CONDITIONALS | SHELL_FEAT_VARS |
                                  SHELL_FEAT_GLOBS,
                              SHELL_FEAT_EXTGLOB);
}

static bool round7_conditional_default_extglob(void) {
  return round7_unmodeled_rhs("[[ x == ${x:-@(a)} ]]",
                              SHELL_FEAT_CONDITIONALS | SHELL_FEAT_VARS |
                                  SHELL_FEAT_EXTGLOB,
                              SHELL_FEAT_GLOBS);
}

static bool round7_conditional_nested_dynamic_pattern(void) {
  return round7_unmodeled_rhs("echo $([[ x != ${x}a? ]])",
                              SHELL_FEAT_CONDITIONALS | SHELL_FEAT_SUBSHELL |
                                  SHELL_FEAT_VARS | SHELL_FEAT_GLOBS,
                              SHELL_FEAT_EXTGLOB);
}

static bool round7_pattern_controls(void) {
  bool ok = check_case_lexical_features(
      "echo $([[ x == @(x) ]])",
      SHELL_FEAT_CONDITIONALS | SHELL_FEAT_SUBSHELL | SHELL_FEAT_EXTGLOB, 0, 1,
      0);
  ok &= check_case_lexical_features("echo $([[ -n @($(echo *)) ]])",
                                    SHELL_FEAT_CONDITIONALS |
                                        SHELL_FEAT_SUBSHELL |
                                        SHELL_FEAT_EXTGLOB | SHELL_FEAT_GLOBS,
                                    0, 1, 0);
  ok &= check_case_lexical_features(
      "echo $([[ -n $(echo @(x)) ]])",
      SHELL_FEAT_CONDITIONALS | SHELL_FEAT_SUBSHELL | SHELL_FEAT_EXTGLOB, 0, 1,
      0);
  ok &=
      check_case_lexical_features("a=($([[ x == @(x) ]]))",
                                  SHELL_FEAT_ARRAY | SHELL_FEAT_CONDITIONALS |
                                      SHELL_FEAT_SUBSHELL | SHELL_FEAT_EXTGLOB,
                                  0, 1, 0);
  ok &=
      check_case_lexical_features("echo $(cat <<E\n$([[ x == @(x) ]])\nE\n)",
                                  SHELL_FEAT_HEREDOC | SHELL_FEAT_CONDITIONALS |
                                      SHELL_FEAT_SUBSHELL | SHELL_FEAT_EXTGLOB,
                                  0, 1, 0);
  ok &= check_case_lexical_features(
      "[[ x == \"a[xy]\" ]]", SHELL_FEAT_CONDITIONALS,
      SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB, 0, 0);
  ok &= check_case_lexical_features(
      "[[ x == ${x:-\\*} ]]", SHELL_FEAT_CONDITIONALS | SHELL_FEAT_VARS,
      SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB, 0, 0);
  ok &= check_case_lexical_features(
      "[[ x == ${x#*} ]]", SHELL_FEAT_CONDITIONALS | SHELL_FEAT_VARS,
      SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB, 0, 0);
  ok &=
      check_case_lexical_features("[[ x =~ a[xy] ]]", SHELL_FEAT_CONDITIONALS,
                                  SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB, 0, 0);
  return ok;
}

static bool round8_loop_conditional(void) {
  return check_case_lexical_features(
      "while while :; do :; done do [[ -n x ]]; done",
      SHELL_FEAT_LOOPS | SHELL_FEAT_CONDITIONALS, 0, 0, 0);
}

static bool round8_loop_arithmetic(void) {
  return check_case_lexical_features("while while :; do :; done do ((x)); done",
                                     SHELL_FEAT_LOOPS | SHELL_FEAT_ARITH |
                                         SHELL_FEAT_VARS,
                                     SHELL_FEAT_GROUP, 0, 0);
}

static bool round8_loop_array(void) {
  return check_case_lexical_features("while while :; do :; done do a=(x); done",
                                     SHELL_FEAT_LOOPS | SHELL_FEAT_ARRAY,
                                     SHELL_FEAT_GROUP, 0, 0);
}

static bool round8_loop_scalar_assignment(void) {
  return check_case_lexical_features("while while :; do :; done do a=*; done",
                                     SHELL_FEAT_LOOPS, SHELL_FEAT_GLOBS, 0, 0);
}

static bool round8_loop_index_assignment(void) {
  return check_case_lexical_features(
      "while while :; do :; done do a[i]=*; done",
      SHELL_FEAT_LOOPS | SHELL_FEAT_ARRAY, SHELL_FEAT_GLOBS, 0, 0);
}

static bool round8_loop_blank_bracket(void) {
  return check_case_lexical_features("while while :; do :; done do a[ ]; done",
                                     SHELL_FEAT_LOOPS | SHELL_FEAT_GLOBS, 0, 1,
                                     0);
}

static bool round8_loop_bracket_pipe(void) {
  return check_case_lexical_features("while while :; do :; done do a[|]; done",
                                     SHELL_FEAT_LOOPS | SHELL_FEAT_GLOBS,
                                     SHELL_FEAT_PIPELINE, 1, 0);
}

static bool round8_loop_bracket_ampersand(void) {
  return check_case_lexical_features(
      "while while :; do :; done do a[1&2]; done",
      SHELL_FEAT_LOOPS | SHELL_FEAT_GLOBS, SHELL_FEAT_BACKGROUND, 1, 0);
}

static bool round8_loop_bracket_hash(void) {
  return check_case_lexical_features(
      "while while :; do :; done do a[x # y]; done",
      SHELL_FEAT_LOOPS | SHELL_FEAT_GLOBS, 0, 1, 0);
}

static bool round8_loop_array_index_value(void) {
  return check_case_lexical_features(
      "while while :; do :; done do a=([0]=*); done",
      SHELL_FEAT_LOOPS | SHELL_FEAT_ARRAY, SHELL_FEAT_GROUP | SHELL_FEAT_GLOBS,
      0, 0);
}

static bool round8_loop_parameter_assignment(void) {
  return check_case_lexical_features(
      "while while :; do :; done do a=${x:-*}; done",
      SHELL_FEAT_LOOPS | SHELL_FEAT_VARS, SHELL_FEAT_GLOBS, 0, 0);
}

static bool round8_loop_arithmetic_for(void) {
  return check_case_lexical_features(
      "while while :; do :; done do for ((i=0;i<1;i++)); do :; done; done",
      SHELL_FEAT_LOOPS | SHELL_FEAT_ARITH | SHELL_FEAT_VARS, SHELL_FEAT_GROUP,
      0, 0);
}

/* The pending body starts a new record before its first executable word.
 * Reserved-word tokens remain structural, not argv entries. */
static bool round8_pending_if_records(const char *source) {
  CHECK(round3_admission(source, true));
  shell_command_t *commands = NULL;
  size_t count = 0;
  CHECK(shell_tokenize_commands(source, strlen(source), &commands, &count) ==
        SHELL_TOKENIZE_OK);
  bool ok = count == 3;
  if (ok) {
    ok &= commands[0].group_depth == 0 && commands[0].group_kinds == 0 &&
          commands[0].end_pos == (size_t)(strstr(source, "if :") - source);
    for (size_t i = 1; i < count; ++i) {
      shell_command_t *cmd = &commands[i];
      ok &= cmd->group_depth == 1 && cmd->group_kinds == SHELL_GROUP_IF &&
            cmd->has_groups && cmd->ends_group == (i == 2) &&
            cmd->token_count == 2;
      if (cmd->token_count == 2)
        ok &= cmd->tokens[0].type == SHELL_TOKEN_COMMAND &&
              cmd->tokens[0].length == 1 && cmd->tokens[0].start[0] == ':' &&
              cmd->tokens[0].group_depth == 1 &&
              cmd->tokens[0].group_kinds == SHELL_GROUP_IF &&
              cmd->tokens[1].type == SHELL_TOKEN_SEMICOLON;
    }
  }
  shell_commands_free(commands, count);
  CHECK(ok);
  return true;
}

static bool round8_named_coproc_if(void) {
  return round8_pending_if_records("coproc W if :; then :; fi");
}

static bool round8_unnamed_coproc_if(void) {
  return round8_pending_if_records("coproc if :; then :; fi");
}

static bool round8_keyword_function_if(void) {
  return round8_pending_if_records("function f if :; then :; fi");
}

/* Diagnostic allocation may retain an unfinished case, but must never
 * reinterpret its comments as source tokens. */
static bool round8_case_comment(const char *source,
                                shell_token_type_t terminator) {
  size_t length = strlen(source);
  size_t comment = (size_t)(strchr(source, '#') - source);
  shell_tokenizer_state_t state;
  shell_token_t token;
  CHECK(shell_tokenizer_init(&state, source, length, NULL));
  bool raw_terminator = false;
  while (shell_tokenizer_next(&state, &token)) {
    CHECK(token.position + token.length <= comment);
    raw_terminator |= token.type == terminator;
  }
  CHECK(raw_terminator);
  CHECK(shell_tokenizer_syntax_status(source, length, true) == SHELL_EPARSE);
  CHECK(shell_tokenizer_syntax_status(source, length, false) == SHELL_OK);
  shell_command_t *commands = NULL;
  size_t count = 0;
  CHECK(shell_tokenize_commands(source, length, &commands, &count) ==
        SHELL_TOKENIZE_OK);
  bool ok = count > 0, found = false;
  for (size_t i = 0; i < count; ++i)
    for (size_t j = 0; j < commands[i].token_count; ++j) {
      const shell_token_t *t = &commands[i].tokens[j];
      ok &= t->position + t->length <= comment;
      found |= t->type == terminator;
    }
  shell_commands_free(commands, count);
  CHECK(ok && found);
  return true;
}

static bool round8_case_terminate_comment(void) {
  return round8_case_comment("case x in x) :;;# esac",
                             SHELL_TOKEN_CASE_TERMINATE);
}

static bool round8_case_fallthrough_comment(void) {
  return round8_case_comment("case x in x) :;&# ignored",
                             SHELL_TOKEN_CASE_FALLTHROUGH);
}

static bool round8_case_test_next_comment(void) {
  return round8_case_comment("case x in x) :;;&# ignored",
                             SHELL_TOKEN_CASE_TEST_NEXT);
}

static bool round8_case_comment_heredoc(void) {
  return round8_case_comment("case x in x) :;;# <<E",
                             SHELL_TOKEN_CASE_TERMINATE);
}

static bool round8_case_comment_invalid_child(void) {
  return round8_case_comment("case x in x) :;;&# $(|)",
                             SHELL_TOKEN_CASE_TEST_NEXT);
}

static bool round8_case_comment_continuation(void) {
  return round8_case_comment("case x in x) :;;&\\\n# esac",
                             SHELL_TOKEN_CASE_TEST_NEXT);
}

static bool round8_malformed_arithmetic_open_paren(void) {
  return round3_admission("echo $(( ${x:-(} ))", false);
}

static bool round8_malformed_arithmetic_heredoc(void) {
  return round3_admission("cat <<E\n$(( ${x:-)} ))\nE", false);
}

static bool round8_malformed_arithmetic_carryover(void) {
  return round3_admission("echo $(( ${x:-)} ))", false);
}

static bool round8_positive_controls(void) {
  bool ok = round8_pending_if_records("f() if :; then :; fi");
  ok &=
      round8_case_comment("case x in x) :;& # z", SHELL_TOKEN_CASE_FALLTHROUGH);
  ok &= round3_admission("echo $(( ${x:-1} ))", true);
  ok &= round3_admission("echo $(( : ) )", true);
  ok &= check_case_lexical_features("echo done do a=*", SHELL_FEAT_GLOBS,
                                    SHELL_FEAT_LOOPS, 1, 0);
  ok &= check_case_lexical_features(
      "while while :; do :; done do echo done do a=*; done",
      SHELL_FEAT_LOOPS | SHELL_FEAT_GLOBS, 0, 1, 0);
  static const char *const incomplete[] = {"echo $((", "echo $((1",
                                           "echo $((1)"};
  for (size_t i = 0; i < sizeof(incomplete) / sizeof(*incomplete); ++i) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    ok &= shell_tokenize_commands(incomplete[i], strlen(incomplete[i]),
                                  &commands, &count) == SHELL_TOKENIZE_OK;
    shell_commands_free(commands, count);
  }
  return ok;
}

static bool round9_case_close_scalar_assignment(void) {
  return check_case_lexical_features(
      "echo $(if case x in x) :;; esac then a=*; fi)",
      SHELL_FEAT_CASE | SHELL_FEAT_SUBSHELL | SHELL_FEAT_IF, SHELL_FEAT_GLOBS,
      0, 0);
}

static bool round9_case_close_bracket_pipe(void) {
  return check_case_lexical_features(
      "echo $(if case x in x) :;; esac then a[|]; fi)",
      SHELL_FEAT_CASE | SHELL_FEAT_SUBSHELL | SHELL_FEAT_IF | SHELL_FEAT_GLOBS,
      SHELL_FEAT_PIPELINE, 1, 0);
}

static bool round9_case_close_bracket_ampersand(void) {
  return check_case_lexical_features(
      "echo $(if case x in x) :;; esac then a[&]; fi)",
      SHELL_FEAT_CASE | SHELL_FEAT_SUBSHELL | SHELL_FEAT_IF | SHELL_FEAT_GLOBS,
      SHELL_FEAT_BACKGROUND, 1, 0);
}

static bool round9_case_close_bracket_redirect(void) {
  return check_case_lexical_features(
      "echo $(if case x in x) :;; esac then a[<<]; fi)",
      SHELL_FEAT_CASE | SHELL_FEAT_SUBSHELL | SHELL_FEAT_IF | SHELL_FEAT_GLOBS,
      SHELL_FEAT_HEREDOC, 1, 0);
}

static bool round9_case_close_bracket_blank(void) {
  return check_case_lexical_features(
      "echo $(if case x in x) :;; esac then a[x y]; fi)",
      SHELL_FEAT_CASE | SHELL_FEAT_SUBSHELL | SHELL_FEAT_IF | SHELL_FEAT_GLOBS,
      0, 1, 0);
}

static bool round9_case_close_arithmetic(void) {
  return check_case_lexical_features(
      "echo $(if case x in x) :;; esac then ((x)); fi)",
      SHELL_FEAT_CASE | SHELL_FEAT_SUBSHELL | SHELL_FEAT_IF | SHELL_FEAT_ARITH |
          SHELL_FEAT_VARS,
      0, 0, 0);
}

static bool round9_case_close_array(void) {
  return check_case_lexical_features(
      "echo $(if case x in x) :;; esac then a=(x); fi)",
      SHELL_FEAT_CASE | SHELL_FEAT_SUBSHELL | SHELL_FEAT_IF | SHELL_FEAT_ARRAY,
      0, 0, 0);
}

static bool round9_case_close_index_assignment(void) {
  return check_case_lexical_features(
      "echo $(if case x in x) :;; esac then a[i]=*; fi)",
      SHELL_FEAT_CASE | SHELL_FEAT_SUBSHELL | SHELL_FEAT_IF | SHELL_FEAT_ARRAY,
      SHELL_FEAT_GLOBS, 0, 0);
}

static bool round9_case_close_parameter_assignment(void) {
  return check_case_lexical_features(
      "echo $(if case x in x) :;; esac then a=${x:-*}; fi)",
      SHELL_FEAT_CASE | SHELL_FEAT_SUBSHELL | SHELL_FEAT_IF | SHELL_FEAT_VARS,
      SHELL_FEAT_GLOBS, 0, 0);
}

static bool round9_case_close_declaration(void) {
  return check_case_lexical_features(
      "echo $(if case x in x) :;; esac then declare a=*; fi)",
      SHELL_FEAT_CASE | SHELL_FEAT_SUBSHELL | SHELL_FEAT_IF, SHELL_FEAT_GLOBS,
      0, 0);
}

static bool round9_case_close_array_declaration(void) {
  return check_case_lexical_features(
      "echo $(if case x in x) :;; esac then declare a=(x); fi)",
      SHELL_FEAT_CASE | SHELL_FEAT_SUBSHELL | SHELL_FEAT_IF | SHELL_FEAT_ARRAY,
      0, 0, 0);
}

static bool round9_case_close_else(void) {
  return check_case_lexical_features(
      "echo $(if :; then case x in x) :;; esac else a=*; fi)",
      SHELL_FEAT_CASE | SHELL_FEAT_SUBSHELL | SHELL_FEAT_IF, SHELL_FEAT_GLOBS,
      0, 0);
}

static bool round9_case_close_elif(void) {
  return check_case_lexical_features(
      "echo $(if :; then case x in x) :;; esac elif a=*; then :; fi)",
      SHELL_FEAT_CASE | SHELL_FEAT_SUBSHELL | SHELL_FEAT_IF, SHELL_FEAT_GLOBS,
      0, 0);
}

static bool round9_case_close_loop_body(void) {
  return check_case_lexical_features(
      "echo $(while case x in x) :;; esac do a=*; done)",
      SHELL_FEAT_CASE | SHELL_FEAT_SUBSHELL | SHELL_FEAT_LOOPS,
      SHELL_FEAT_GLOBS, 0, 0);
}

static bool round9_case_close_then_loop(void) {
  return round3_admission(
      "if case x in x) :;; esac then while :; do :; done; fi", true);
}

static bool round9_case_close_then_function(void) {
  return round3_admission("if case x in x) :;; esac then f() { :; }; fi", true);
}

static bool round9_brace_close_then_loop(void) {
  return round3_admission("if { :; } then while :; do :; done; fi", true);
}

static bool round9_brace_close_then_function(void) {
  return round3_admission("if { :; } then f() { :; }; fi", true);
}

static bool round9_group_close_then_function(void) {
  return round3_admission("if ( : ) then f() { :; }; fi", true);
}

static bool round9_arithmetic_close_then_loop(void) {
  return round3_admission("if ((x)) then while :; do :; done; fi", true);
}

static bool round9_conditional_close_then_loop(void) {
  return round3_admission("if [[ x ]] then while :; do :; done; fi", true);
}

static bool round9_if_close_then_function(void) {
  return round3_admission("if if :; then :; fi then f() { :; }; fi", true);
}

static bool round9_nested_arithmetic_carryover(void) {
  return round5_rejected_parameter_child("echo $(echo $(( ${x:-)} )))",
                                         SHELL_TOKEN_SUBSHELL);
}

static bool round9_nested_quoted_arithmetic(void) {
  return round5_rejected_parameter_child("echo $(echo \"$(( ${x:-)} ))\")",
                                         SHELL_TOKEN_SUBSHELL);
}

static bool round9_nested_process_arithmetic(void) {
  return round5_rejected_parameter_child("echo <(echo $(( ${x:-)} )))",
                                         SHELL_TOKEN_PROCESS_SUB);
}

/* An unsupported but closed arithmetic expansion must not consume the next
 * independent word. The enclosing lexical frame does not authorize admission.
 */
static bool round9_word_extent(const char *source, bool echo_prefix,
                               shell_token_type_t kind, size_t extent,
                               const char *suffix, size_t suffix_position) {
  shell_tokenizer_state_t state;
  shell_token_t token;
  CHECK(shell_tokenizer_init(&state, source, strlen(source), NULL));
  if (echo_prefix) {
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(token.position == 0 && token.length == 4);
  }
  CHECK(shell_tokenizer_next(&state, &token));
  CHECK(token.type == kind && token.position == (echo_prefix ? 5 : 0) &&
        token.length == extent);
  if (suffix) {
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(token.position == suffix_position && token.length == strlen(suffix));
    CHECK(memcmp(source + token.position, suffix, token.length) == 0);
  }
  CHECK(!shell_tokenizer_next(&state, &token));
  return round3_admission(source, false);
}

static bool round9_arithmetic_quote_extent(void) {
  return round9_word_extent("echo \"$(( ${x:-)} ))\" tail", true,
                            SHELL_TOKEN_ARGUMENT, 16, "tail", 22);
}

static bool round9_arithmetic_parameter_extent(void) {
  return round9_word_extent("echo ${x:-$(( ${y:-)} ))} tail", true,
                            SHELL_TOKEN_VARIABLE, 20, "tail", 26);
}

static bool round9_arithmetic_subscript_extent(void) {
  return round9_word_extent("a[$(( ${x:-)} ))]=x", false,
                            SHELL_TOKEN_ARRAY_ASSIGNMENT, 18, "x", 18);
}

static bool round9_arithmetic_array_extent(void) {
  return round9_word_extent("a=($(( ${x:-)} )))", false,
                            SHELL_TOKEN_ARRAY_ASSIGNMENT, 18, NULL, 0);
}

static bool round9_arithmetic_command_extent(void) {
  return round6_expression_boundary("(( $(( ${x:-)} )) )); echo tail", 20,
                                    SHELL_TOKEN_ARITHMETIC_COMMAND);
}

static bool round9_arithmetic_conditional_extent(void) {
  return round6_expression_boundary("[[ -n $(( ${x:-)} )) ]]; echo tail", 23,
                                    SHELL_TOKEN_CONDITIONAL_COMMAND);
}

static bool round9_arithmetic_pending_heredoc_extent(void) {
  const char source[] = "cat <<E; echo $(( ${x:-)} ))\nhello\nE\n";
  size_t after = 0;
  bool complete = false;
  CHECK(shell_source_operation_begin_owned(source, sizeof(source) - 1));
  bool framed = shell_source_skip_heredoc_sequence(source, sizeof(source) - 1,
                                                   4, &after, &complete);
  shell_source_operation_end();
  CHECK(framed && complete && after == sizeof(source) - 1);
  return round3_admission(source, false);
}

static bool round9_positive_controls(void) {
  bool ok = check_case_lexical_features(
      "echo $(if case x in x) :;; esac then echo a=*; fi)",
      SHELL_FEAT_CASE | SHELL_FEAT_IF | SHELL_FEAT_GLOBS, 0, 1, 0);
  ok &= check_case_lexical_features("echo $(echo esac then a=*)",
                                    SHELL_FEAT_GLOBS, SHELL_FEAT_CASE, 1, 0);
  ok &=
      check_case_lexical_features("echo $(case x in esac; echo a=*)",
                                  SHELL_FEAT_GLOBS | SHELL_FEAT_CASE, 0, 1, 0);
  ok &= round3_admission("if { :; } then :; fi", true);
  ok &= round3_admission("echo $(echo $(( ${x:-1} )))", true);
  ok &= round3_admission("echo $(echo $(( : ) ))", true);
  ok &= round3_admission("echo \"$(( ${x:-1} ))\" tail", true);
  ok &= round3_admission("cat <<E; echo $(( ${x:-1} ))\nhello\nE\n", true);
  return ok;
}

/* The raw grammar child can be open even if the suppressed semantic scan
 * has already consumed the parameter's received closing punctuation. */
static bool received_raw_process_child_grammar(void) {
  static const char *const invalid[] = {
      "echo ${x[<(|",        "echo ${x:<(|",          "echo \"${x:-<(|",
      "echo ${x[<(|]}",      "echo \"${x:-<(|}\"",    "echo $(echo ${x[<(|",
      "echo $(echo ${x:<(|", "echo $(echo ${x[<(|]}", "echo $(echo ${x:<(|}"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    size_t n = strlen(invalid[i]);
    shell_source_status_t source =
        shell_parse_draft(invalid[i], n, NULL, &draft);
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t lexical =
        shell_tokenize_commands(invalid[i], n, &commands, &count);
    bool cleared = !commands && !count;
    shell_commands_free(commands, count);
    if (source != SHELL_SOURCE_INVALID || draft.prefix_length ||
        lexical != SHELL_TOKENIZE_EPARSE || !cleared) {
      fprintf(stderr, "received raw process child: %s (%d %d)\n", invalid[i],
              source, lexical);
      ok = false;
    }
  }
  static const char valid[] = "echo ${x[<(echo hi";
  CHECK(shell_parse_draft(valid, sizeof(valid) - 1, NULL, &draft) ==
        SHELL_SOURCE_INCOMPLETE);
  CHECK(draft.header_count == 1);
  static const char nested[] = "echo \"${x:-<(echo $(echo hi)";
  CHECK(shell_parse_draft(nested, sizeof(nested) - 1, NULL, &draft) ==
        SHELL_SOURCE_INCOMPLETE);
  CHECK(draft.header_count == 2);
  CHECK(draft.headers[1].source.start ==
        (size_t)(strstr(nested, "echo hi") - nested));
  return ok;
}

/* The unsupported result describes value projection, not whether the
 * pending operand's executable child received invalid grammar. */
static bool unsupported_conditional_open_child(void) {
  static const char *const invalid[] = {
      "[[ -R $(|",       "[[ -o $(|",         "[[ a == $x && $(|",
      "[[ a < b && $(|", "[[ -R x || -n $(|", "echo $( [[ -R $(|"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    shell_source_status_t status =
        shell_parse_draft(invalid[i], strlen(invalid[i]), NULL, &draft);
    if (status != SHELL_SOURCE_INVALID || draft.prefix_length) {
      fprintf(stderr, "unsupported conditional open child: %s (%d)\n",
              invalid[i], status);
      ok = false;
    }
  }
  /* Like -v, the now-supported static-name predicate retains an unfinished
   * operand as a draft. Completing the dynamic name remains unsupported. */
  static const char *const prefixes[] = {"[[ -R", "[[ -R ", "[[ -R ref",
                                         "[[ -R 'ref", "[[ -R $(echo hi"};
  for (size_t i = 0; i < sizeof(prefixes) / sizeof(*prefixes); ++i)
    CHECK(shell_parse_draft(prefixes[i], strlen(prefixes[i]), NULL, &draft) ==
          SHELL_SOURCE_INCOMPLETE);
  static const char dynamic[] = "[[ -R $(echo hi) ]]";
  CHECK(shell_parse_draft(dynamic, sizeof(dynamic) - 1, NULL, &draft) ==
        SHELL_SOURCE_UNSUPPORTED);
  return ok;
}

/* The tolerant tokenizer still owns already-framed expansion children in a
 * received arithmetic command, just like the conditional operand path. */
static bool received_arithmetic_expansion_features(void) {
  static const char *const sources[] = {
      "(( $(echo hi)", "(( $(while :; do :; done)", "(( $x", "(( x"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status = shell_tokenize_commands(
        sources[i], strlen(sources[i]), &commands, &count);
    bool correct = status == SHELL_TOKENIZE_OK && count == 1 &&
                   commands[0].has_arithmetic &&
                   commands[0].kind == SHELL_COMMAND_ARITHMETIC &&
                   commands[0].has_subshells == (i < 2) &&
                   commands[0].has_variables == (i >= 2) &&
                   commands[0].has_loops == (i == 1);
    shell_commands_free(commands, count);
    if (!correct) {
      fprintf(stderr, "received arithmetic features: %s (%d)\n", sources[i],
              status);
      ok = false;
    }
  }
  return ok;
}

/* A compound command token can represent a received, unfinished expression;
 * its lexical kind alone does not establish a closing delimiter. */
static bool received_expression_closing_metadata(void) {
  static const char *const sources[] = {"((",
                                        "(( $x",
                                        "[[ x",
                                        "[[ $(echo hi)",
                                        "((1))",
                                        "[[ x ]]",
                                        "(( $(echo hi) ))",
                                        "[[ $(echo hi) ]]"};
  bool ok = true;
  for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status = shell_tokenize_commands(
        sources[i], strlen(sources[i]), &commands, &count);
    bool correct = status == SHELL_TOKENIZE_OK && count == 1 &&
                   commands[0].ends_group == (i >= 4);
    shell_commands_free(commands, count);
    if (!correct) {
      fprintf(stderr, "received expression closer: %s (%d)\n", sources[i],
              status);
      ok = false;
    }
  }
  return ok;
}

/* Unsupported arithmetic still owns its source bytes. No internal punctuation
 * may appear as an outer command, separator, redirect or pathname pattern. */
static bool round10_legacy_word(const char *source, size_t extent,
                                const char *suffix, size_t suffix_position) {
  bool ok = round9_word_extent(source, true, SHELL_TOKEN_COMMAND, extent,
                               suffix, suffix_position);
  ok &= shell_parse_draft(source, strlen(source), NULL, &draft) ==
        SHELL_SOURCE_UNSUPPORTED;
  return ok;
}

static bool round10_legacy_glob(void) {
  return round10_legacy_word("echo $[1+2] tail", 6, "tail", 12);
}
static bool round10_legacy_blank(void) {
  return round10_legacy_word("echo $[1 + 2] tail", 8, "tail", 14);
}
static bool round10_legacy_pipe(void) {
  return round10_legacy_word("echo $[1 | 2]", 8, NULL, 0);
}
static bool round10_legacy_background(void) {
  return round10_legacy_word("echo $[1 & 2]", 8, NULL, 0);
}
static bool round10_legacy_redirect(void) {
  return round10_legacy_word("echo $[1 > 2]", 8, NULL, 0);
}
static bool round10_legacy_semicolon(void) {
  return round10_legacy_word("echo $[1;2]", 6, NULL, 0);
}
static bool round10_legacy_group(void) {
  return round10_legacy_word("echo $[1 + (2)]", 10, NULL, 0);
}
static bool round10_legacy_continued_opener(void) {
  return round10_legacy_word("echo $\\\n[1 | 2]", 10, NULL, 0);
}
static bool round10_legacy_parameter_boundary(void) {
  return round9_word_extent("echo ${x:-$[1+}]} tail", true,
                            SHELL_TOKEN_VARIABLE, 12, "tail", 18);
}
static bool round10_legacy_conditional_boundary(void) {
  return round6_expression_boundary("[[ -n $[1 + 2] ]]; echo tail", 17,
                                    SHELL_TOKEN_CONDITIONAL_COMMAND);
}
static bool round10_legacy_substitution_boundary(void) {
  return round9_word_extent("echo $(echo $[1+)])", true, SHELL_TOKEN_SUBSHELL,
                            14, NULL, 0);
}
static bool round10_legacy_process_boundary(void) {
  return round9_word_extent("echo <(echo $[1+)])", true,
                            SHELL_TOKEN_PROCESS_SUB, 14, NULL, 0);
}
static bool round10_legacy_pending_heredoc(void) {
  const char source[] = "cat <<E; echo $[1 << 2]\nbody\nE\n";
  size_t after = 0;
  bool complete = false;
  CHECK(shell_source_operation_begin_owned(source, sizeof(source) - 1));
  bool framed = shell_source_skip_heredoc_sequence(source, sizeof(source) - 1,
                                                   4, &after, &complete);
  shell_source_operation_end();
  CHECK(framed && complete && after == sizeof(source) - 1);
  return round3_admission(source, false);
}
static bool round10_legacy_quoted(void) {
  return round3_admission("echo \"$[1|2]\"", false);
}
static bool round10_legacy_expandable_heredoc(void) {
  return round3_admission("cat <<E\n$[1|2]\nE\n", false);
}

static bool round10_legacy_literal_controls(void) {
  bool ok = round3_admission("echo '$[1|2]'", true);
  ok &= round3_admission("echo \\$[1+2]", true);
  ok &= round3_admission("cat <<'E'\n$[1|2]\nE\n", true);
  return ok;
}

static bool round10_encoded_then_bad_pipe(void) {
  return round3_admission("echo \"${x:-$'\\x24(foo)'}$(|)\"", false);
}
static bool round10_encoded_then_bad_redirect(void) {
  return round3_admission("echo \"${x:-$'\\x24(foo)'}$(echo >)\"", false);
}
static bool round10_encoded_then_bad_backtick(void) {
  return round3_admission("echo \"${x:-$'\\x24(foo)'}`|`\"", false);
}
static bool round10_encoded_operand_controls(void) {
  bool ok = true;
  const char *const opaque[] = {
      "echo \"${x:-$'\\x24(foo)'}\"",
      "echo \"${x:-$'\\x24(foo)'}$(echo x)\"",
  };
  for (size_t i = 0; i < sizeof(opaque) / sizeof(*opaque); ++i) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    ok &= shell_tokenize_commands(opaque[i], strlen(opaque[i]), &commands,
                                  &count) == SHELL_TOKENIZE_OK;
    shell_commands_free(commands, count);
    ok &= shell_parse_draft(opaque[i], strlen(opaque[i]), NULL, &draft) ==
          SHELL_SOURCE_UNSUPPORTED;
  }
  return ok;
}

static bool round10_invalid_arithmetic_kind(void) {
  bool ok = round9_word_extent("echo $(( ${x:-)} )) tail", true,
                               SHELL_TOKEN_ARITHMETIC, 14, "tail", 20);
  ok &= round3_admission("echo $(( : ) )", true);
  ok &= round3_admission("echo $((1+2))", true);
  return ok;
}

static bool word_data_preserves_expansion_diagnostic(void) {
  static const struct {
    const char *source;
    shell_tokenize_status_t expected;
  } cases[] = {
      {"echo \"Q${}\"", SHELL_TOKENIZE_EPARSE},
      {"echo \"\xc3\xa9${}\"", SHELL_TOKENIZE_EPARSE},
      {"echo \"Q${x!}\"", SHELL_TOKENIZE_EPARSE},
      {"echo \"\xc3\xa9${x!}\"", SHELL_TOKENIZE_EPARSE},
      {"echo \"Q${x:}\"", SHELL_TOKENIZE_EPARSE},
      {"echo \"\xc3\xa9${x:}\"", SHELL_TOKENIZE_EPARSE},
      {"echo \"Q$[x]\"", SHELL_TOKENIZE_EPARSE},
      {"echo \"\xc3\xa9$[x]\"", SHELL_TOKENIZE_EPARSE},
      {"echo \"Q${\xc3\xa9}\"", SHELL_TOKENIZE_EINPUT},
      {"echo \"\xc3\xa9${x!\xc3\xa9}\"", SHELL_TOKENIZE_EINPUT},
      {"echo \"\xc3\xa9$[\xc3\xa9]\"", SHELL_TOKENIZE_EINPUT},
      {"echo \"\xc3\xa9${x[\xc3\xa9]!}\"", SHELL_TOKENIZE_EINPUT},
  };
  bool ok = true;
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    shell_tokenizer_state_t state;
    bool admitted = shell_tokenizer_init(&state, cases[i].source,
                                         strlen(cases[i].source), NULL);
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status = shell_tokenize_commands(
        cases[i].source, strlen(cases[i].source), &commands, &count);
    bool correct = status == cases[i].expected &&
                   admitted == (cases[i].expected != SHELL_TOKENIZE_EINPUT) &&
                   (status == SHELL_TOKENIZE_OK ? count == 1 && commands
                                                : !commands && !count);
    shell_commands_free(commands, count);
    if (!correct) {
      fprintf(stderr, "word data admission: %s (%d, %d)\n", cases[i].source,
              admitted, status);
      ok = false;
    }
  }
  return ok;
}

static bool heredoc_literal_prefix_preserves_diagnostic(void) {
  static const struct {
    const char *source;
    shell_tokenize_status_t expected;
  } cases[] = {
      {"cat <<Q$(|)", SHELL_TOKENIZE_EPARSE},
      {"cat <<\xc3\xa9$(|)", SHELL_TOKENIZE_EPARSE},
      {"cat <<\xc3\xa9$(time)", SHELL_TOKENIZE_EPARSE},
      {"cat <<\xc3\xa9$(|", SHELL_TOKENIZE_EPARSE},
      {"cat <<\xc3\xa9<(x |)", SHELL_TOKENIZE_EPARSE},
      {"cat <<\xc3\xa9$\"E\"", SHELL_TOKENIZE_EPARSE},
      {"cat <<\"\xc3\xa9${x:-$(|)}\"", SHELL_TOKENIZE_EPARSE},
      {"echo $(cat <<\xc3\xa9$(|))", SHELL_TOKENIZE_EPARSE},
      {"cat <<\xc3\xa9$(\xc3\xa9 |)", SHELL_TOKENIZE_EINPUT},
      {"cat <<\xc3\xa9$(|)\xc3\xa9", SHELL_TOKENIZE_EINPUT},
      {"cat <<\xc3\xa9$(|)\n((\xc3\xa9))", SHELL_TOKENIZE_EINPUT},
      {"cat <<\xc3\xa9\nbody\n\xc3\xa9\n", SHELL_TOKENIZE_OK},
  };
  bool ok = true;
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    shell_tokenizer_state_t state;
    bool admitted = shell_tokenizer_init(&state, source, length, NULL);
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status =
        shell_tokenize_commands(source, length, &commands, &count);
    bool correct = status == cases[i].expected &&
                   admitted == (status != SHELL_TOKENIZE_EINPUT) &&
                   (status == SHELL_TOKENIZE_OK ? commands && count == 1
                                                : !commands && !count);
    shell_commands_free(commands, count);
    if (!correct) {
      fprintf(stderr, "heredoc literal prefix admission: %d (%d): %s\n", status,
              admitted, source);
      ok = false;
    }
  }
  return ok;
}

static bool received_heredoc_expansion_features(void) {
  static const struct {
    const char *source;
    bool subshells, variables, arithmetic, loops;
  } cases[] = {
      {"cat <<EOF\n$(echo hi)\n", true, false, false, false},
      {"cat <<EOF\n$var\n", false, true, false, false},
      {"cat <<EOF\n$((1))\n", false, false, true, false},
      {"cat <<EOF\n$(while :; do :; done)\n", true, false, false, true},
      {"cat <<A <<B\n$(echo hi)\nA\n$(while :; do :; done)\n", true, false,
       false, true},
      {"cat <<EOF\n$(echo hi)\nEO", true, false, false, false},
      {"cat <<'EOF'\n$(echo hi)\n$var\n$((1))\n", false, false, false, false},
      {"cat <<EOF\nEOF\n", false, false, false, false},
      {"cat <<$var\n$va", false, false, false, false},
      {"cat <<$var\n$va\n", false, true, false, false},
  };
  bool ok = true;
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status = shell_tokenize_commands(
        cases[i].source, strlen(cases[i].source), &commands, &count);
    bool correct = status == SHELL_TOKENIZE_OK && count == 1 &&
                   commands[0].has_subshells == cases[i].subshells &&
                   commands[0].has_variables == cases[i].variables &&
                   commands[0].has_arithmetic == cases[i].arithmetic &&
                   commands[0].has_loops == cases[i].loops;
    shell_commands_free(commands, count);
    if (!correct) {
      fprintf(stderr, "received heredoc features: %s (%d)\n", cases[i].source,
              status);
      ok = false;
    }
  }
  static const char siblings[] = "cat <<A; cat <<B\n$var\nA\n$(echo hi)\n";
  shell_command_t *commands = NULL;
  size_t count = 0;
  shell_tokenize_status_t status = shell_tokenize_commands(
      siblings, sizeof(siblings) - 1, &commands, &count);
  bool correct = status == SHELL_TOKENIZE_OK && count == 2 &&
                 commands[0].has_variables && !commands[0].has_subshells &&
                 !commands[1].has_variables && commands[1].has_subshells;
  shell_commands_free(commands, count);
  CHECK(correct);
  return ok;
}

static bool empty_heredoc_delimiter_controls(void) {
  static const char unfinished[] = "cat <<''\n";
  return round3_admission("cat <<''\n\n", true) &&
         shell_parse_draft(unfinished, sizeof(unfinished) - 1, NULL, &draft) ==
             SHELL_SOURCE_INCOMPLETE;
}

static bool round11_legacy_command_kind(void) {
  return round6_expression_boundary("(( $[1)] )); echo tail", 11,
                                    SHELL_TOKEN_ARITHMETIC_COMMAND);
}

static bool round11_legacy_expansion_kind(void) {
  return round9_word_extent("echo $(( $[1)] )) tail", true,
                            SHELL_TOKEN_ARITHMETIC, 12, "tail", 18);
}

static bool round11_legacy_command_extent(void) {
  return round6_expression_boundary("(( $[1))] )); echo tail", 12,
                                    SHELL_TOKEN_ARITHMETIC_COMMAND);
}

static bool round11_legacy_expansion_extent(void) {
  return round9_word_extent("echo $(( $[1))] )) tail", true,
                            SHELL_TOKEN_ARITHMETIC, 13, "tail", 19);
}

static bool round11_legacy_nested_substitution_extent(void) {
  return round9_word_extent("echo $(echo $(( $[1))] ))) tail", true,
                            SHELL_TOKEN_SUBSHELL, 21, "tail", 27);
}

static bool round11_legacy_conditional_extent(void) {
  const char source[] = "[[ -n $(( $[1))] )) ]]; echo tail";
  return round6_expression_boundary(source, 22,
                                    SHELL_TOKEN_CONDITIONAL_COMMAND) &&
         shell_parse_draft(source, sizeof(source) - 1, NULL, &draft) ==
             SHELL_SOURCE_UNSUPPORTED;
}

static bool round11_legacy_array_extent(void) {
  return round9_word_extent("a=($(( $[1))] )))", false,
                            SHELL_TOKEN_ARRAY_ASSIGNMENT, 17, NULL, 0);
}

static bool modern_arithmetic_controls(void) {
  bool ok = round3_admission("echo $(( : ) )", true);
  ok &= round3_admission("(( 1 + (2) )); echo tail", true);
  ok &= round3_admission("echo $((1+2)) tail", true);
  return ok;
}

static bool round11_opaque_features(const char *source, unsigned expected) {
  size_t length = strlen(source);
  CHECK(shell_tokenizer_syntax_status(source, length, false) == SHELL_OK);
  CHECK(shell_tokenizer_syntax_status(source, length, true) == SHELL_EPARSE);
  CHECK(shell_parse_draft(source, length, NULL, &draft) ==
        SHELL_SOURCE_UNSUPPORTED);
  shell_command_t *commands = NULL;
  size_t count = 0;
  shell_tokenize_status_t status =
      shell_tokenize_commands(source, length, &commands, &count);
  unsigned actual = 0;
  if (status == SHELL_TOKENIZE_OK && count == 1) {
    const shell_command_t *c = commands;
    actual = (c->has_variables ? SHELL_FEAT_VARS : 0) |
             (c->has_subshells ? SHELL_FEAT_SUBSHELL : 0) |
             (c->has_arithmetic ? SHELL_FEAT_ARITH : 0) |
             (c->has_globs ? SHELL_FEAT_GLOBS : 0) |
             (c->has_if ? SHELL_FEAT_IF : 0) |
             (c->has_groups ? SHELL_FEAT_GROUP : 0);
  }
  shell_commands_free(commands, count);
  CHECK(status == SHELL_TOKENIZE_OK && count == 1);
  CHECK(actual == expected);
  return true;
}

static bool round11_opaque_suffix_substitution(void) {
  return round11_opaque_features("echo \"${x:-$'\\x24(foo)'}$(echo x)\"",
                                 SHELL_FEAT_VARS | SHELL_FEAT_SUBSHELL);
}

static bool round11_opaque_suffix_variable(void) {
  return round11_opaque_features("echo \"${x:-$'\\x24(foo)'}$y\"",
                                 SHELL_FEAT_VARS);
}

static bool round11_opaque_suffix_arithmetic(void) {
  return round11_opaque_features("echo \"${x:-$'\\x24(foo)'}$((1+2))\"",
                                 SHELL_FEAT_VARS | SHELL_FEAT_ARITH);
}

static bool round11_opaque_suffix_glob(void) {
  return round11_opaque_features("echo \"${x:-$'\\x24(foo)'}$(echo *)\"",
                                 SHELL_FEAT_VARS | SHELL_FEAT_SUBSHELL |
                                     SHELL_FEAT_GLOBS);
}

static bool round11_opaque_suffix_if(void) {
  return round11_opaque_features(
      "echo \"${x:-$'\\x24(foo)'}$(if :; then :; fi)\"",
      SHELL_FEAT_VARS | SHELL_FEAT_SUBSHELL | SHELL_FEAT_IF | SHELL_FEAT_GROUP);
}

static bool round11_join_suffix_pipe(void) {
  return round3_admission("echo \"${0:+$'$'(printf child)}$(|)\"", false);
}

static bool round11_translated_child_suffix_pipe(void) {
  return round3_admission("echo \"${0:+$'$(printf ch\\x69ld >&2)'}$(|)\"",
                          false);
}

static bool round11_join_suffix_redirect(void) {
  return round3_admission("echo \"${0:+$'$'(printf child)}$(echo >)\"", false);
}

static bool round11_join_suffix_backtick(void) {
  return round3_admission("echo \"${0:+$'$'(printf child)}`|`\"", false);
}

static bool round11_join_suffix_features(void) {
  return round11_opaque_features("echo \"${0:+$'$'(printf child)}$(echo x)\"",
                                 SHELL_FEAT_VARS | SHELL_FEAT_SUBSHELL);
}

static bool round11_positive_controls(void) {
  bool ok = true;
  ok &= round11_opaque_features("echo \"${0:+$'$'(printf child)}\"",
                                SHELL_FEAT_VARS);
  ok &= round11_opaque_features("echo \"${0:+$'$(printf ch\\x69ld >&2)'}\"",
                                SHELL_FEAT_VARS);
  const char literal_child[] = "echo \"${x:-$'\\x24(foo)'}\\$(|)\"";
  shell_command_t *commands = NULL;
  size_t count = 0;
  shell_tokenize_status_t status = shell_tokenize_commands(
      literal_child, sizeof(literal_child) - 1, &commands, &count);
  ok &= status == SHELL_TOKENIZE_OK && count == 1 && !commands[0].has_subshells;
  shell_commands_free(commands, count);
  return ok;
}

static bool round12_encoded_fragment_pipe(void) {
  return round3_admission("echo \"${x:-$'\\x24(foo)'suffix}$(|)\"", false);
}

static bool round12_encoded_fragment_prefix(void) {
  return round3_admission("echo \"${x:-prefix$'\\x24(foo)'}$(|)\"", false);
}

static bool round12_encoded_fragment_redirect(void) {
  return round3_admission("echo \"${x:-$'\\x24(foo)'suffix}$(echo >)\"", false);
}

static bool round12_encoded_fragment_backtick(void) {
  return round3_admission("echo \"${x:-$'\\x24(foo)'suffix}`|`\"", false);
}

static bool round12_encoded_fragment_nested(void) {
  return round3_admission("echo \"${z:-${x:-$'\\x24(foo)'suffix}$(|)}\"",
                          false);
}

static bool round12_encoded_fragment_assignment(void) {
  return round3_admission("a=\"${x:-$'\\x24(foo)'suffix}$(|)\"", false);
}

static bool round12_encoded_fragment_herestring(void) {
  return round3_admission("cat <<<\"${x:-$'\\x24(foo)'suffix}$(|)\"", false);
}

static bool round12_encoded_fragment_bad_parameter(void) {
  return round3_admission("echo \"${x:-$'\\x24(foo)'suffix}${z:}\"", false);
}

static bool round12_encoded_fragment_legacy(void) {
  return round3_admission("echo \"${x:-$'\\x24(foo)'suffix}$[1+2]\"", false);
}

static bool round12_encoded_fragment_subshell(void) {
  return round11_opaque_features("echo \"${x:-$'\\x24(foo)'suffix}$(echo x)\"",
                                 SHELL_FEAT_VARS | SHELL_FEAT_SUBSHELL);
}

static bool round12_encoded_fragment_variable(void) {
  return round11_opaque_features("echo \"${x:-prefix$'\\x24(foo)'}$y\"",
                                 SHELL_FEAT_VARS);
}

static bool round12_encoded_fragment_arithmetic(void) {
  return round11_opaque_features("echo \"${x:-$'\\x24(foo)'suffix}$((1+2))\"",
                                 SHELL_FEAT_VARS | SHELL_FEAT_ARITH);
}

static bool round12_encoded_fragment_glob(void) {
  return round11_opaque_features("echo \"${x:-pre$'\\x24(foo)'post}$(echo *)\"",
                                 SHELL_FEAT_VARS | SHELL_FEAT_SUBSHELL |
                                     SHELL_FEAT_GLOBS);
}

static bool round12_encoded_fragment_if(void) {
  return round11_opaque_features(
      "echo \"${x:-$'\\x24(foo)'suffix}$(if :; then :; fi)\"",
      SHELL_FEAT_VARS | SHELL_FEAT_SUBSHELL | SHELL_FEAT_IF | SHELL_FEAT_GROUP);
}

static bool round12_positive_controls(void) {
  bool ok = true;
  const char *const opaque[] = {
      "echo \"${x:-$'\\x24(foo)'suffix}\"",
      "echo \"${x:-$'\\x24(foo)'suffix}\\$(|)\"",
  };
  for (size_t i = 0; i < sizeof(opaque) / sizeof(*opaque); ++i) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status = shell_tokenize_commands(
        opaque[i], strlen(opaque[i]), &commands, &count);
    ok &=
        status == SHELL_TOKENIZE_OK && count == 1 && !commands[0].has_subshells;
    shell_commands_free(commands, count);
  }
  return ok;
}

static bool round12_word_metadata(const char *source, size_t position,
                                  size_t extent, shell_token_type_t kind,
                                  bool quoted, bool escaped) {
  shell_tokenizer_state_t state;
  shell_token_t token;
  CHECK(shell_tokenizer_init(&state, source, strlen(source), NULL));
  if (position) {
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(token.position == 0 && token.length == 4);
  }
  CHECK(shell_tokenizer_next(&state, &token));
  CHECK(token.position == position && token.length == extent &&
        token.type == kind);
  CHECK(token.is_quoted == quoted && token.is_escaped == escaped);
  return round3_admission(source, false);
}

static bool round12_extglob_escape(void) {
  return round12_word_metadata("echo @(${x:}\\*)", 5, 10, SHELL_TOKEN_EXTGLOB,
                               false, true);
}

static bool round12_extglob_quote(void) {
  return round12_word_metadata("echo @(${x:}\"q\")", 5, 11, SHELL_TOKEN_EXTGLOB,
                               true, false);
}

static bool round12_parameter_escape(void) {
  return round12_word_metadata("echo ${x:-${y:}x\\ y}", 5, 15,
                               SHELL_TOKEN_VARIABLE, false, true);
}

static bool round12_parameter_quote(void) {
  return round12_word_metadata("echo ${x:-${y:}\"q\"}", 5, 14,
                               SHELL_TOKEN_VARIABLE, true, false);
}

static bool round12_array_escape(void) {
  return round12_word_metadata("a=(${x:}x\\ y)", 0, 13,
                               SHELL_TOKEN_ARRAY_ASSIGNMENT, false, true);
}

static bool round12_indexed_element_escape(void) {
  return round12_word_metadata("a=([0]=${x:}\\*)", 0, 15,
                               SHELL_TOKEN_ARRAY_ASSIGNMENT, false, true);
}

static bool round12_index_escape(void) {
  return round12_word_metadata("a[${x:}\\ x]=y", 0, 12,
                               SHELL_TOKEN_ARRAY_ASSIGNMENT, false, true);
}

static bool round12_contextual_word_quote(void) {
  return round12_word_metadata("a[${x:}\"q\"]", 0, 11, SHELL_TOKEN_GLOB, true,
                               false);
}

static bool round12_contextual_word_escape(void) {
  return round12_word_metadata("a[${x:}\\ x]", 0, 11, SHELL_TOKEN_GLOB, false,
                               true);
}

/* An unfinished parameter's selector and word operand already own their
 * classified quotes and escapes. Its executable and arithmetic children do
 * not. The raw iterator exposes these prefixes without admitting them. */
static bool received_parameter_word_metadata(void) {
  static const struct {
    const char *word;
    bool quoted, escaped;
  } cases[] = {
      {"${x:-\"q\"", true, false},
      {"${x:-'q'", true, false},
      {"${x:=\"q\"", true, false},
      {"${x:+\"q\"", true, false},
      {"${x:?\"q\"", true, false},
      {"${x-\"q\"", true, false},
      {"${x#'q'", true, false},
      {"${x##\"q\"", true, false},
      {"${x%\"q\"", true, false},
      {"${x%%\"q\"", true, false},
      {"${x/a/'q'", true, false},
      {"${x//a/\"q\"", true, false},
      {"${x^'q'", true, false},
      {"${x,,\"q\"", true, false},
      {"${x:-a\\ b", false, true},
      {"${x:-\"a\\$\"", true, true},
      {"${x:-$'\\n'", true, true},
      {"${x:-'q", true, false},
      {"${x:-\"q", true, false},
      {"${x:-a\\}", false, true},
      {"${x\\\n", false, true},
      {"${\\\nx", false, true},
      {"${x\\\ny", false, true},
      {"${12\\\n3", false, true},
      {"${#\\\nx", false, true},
      {"${!\\\nx", false, true},
      {"${x[0]\\\n", false, true},
      {"${!x*\\\n", false, true},
      {"${!x@\\\n", false, true},
      {"${x:\\\n-", false, true},
      {"${x#\\\n#", false, true},
      {"${x/\\\n/", false, true},
      {"${x:-\\\n", false, true},
      {"${x:-a${y:-\"q\"", true, false},
      {"${x:-a${y:-\\ b", false, true},
      {"${x:-a${y\\\n", false, true},
      {"@(${x:-\"q\"", true, false},
      {"@(${x:-a\\ b", false, true},
      {"@(${x[0]\\\n", false, true},
      {"a[${x:-\"q\"", true, false},
      {"a[${x:-a\\ b", false, true},
      {"\"${x:-a\\\n", true, true},
      {"\"${x:-a\\$", true, true},
      {"\"${x\\\n", true, true},
      {"\"${x#\\ q", true, true},
      {"pre${x:-a\\ b", false, true},
      /* Do not attribute opaque child syntax to the enclosing parameter. */
      {"${x:-$(echo \"q\"", false, false},
      {"${x:-$(echo \\x)", false, false},
      {"${x:-<(echo \\x", false, false},
      {"${x:-`echo \\x", false, false},
      {"${x:-$((1\\\n", false, false},
      {"${x:1+\\\n", false, false},
      {"${x[0\\\n", false, false},
      {"${x[0\\\n]", false, false},
      {"${x:-'a\\b'", true, false},
      {"${x:-\"a\\q\"", true, false},
      {"\"${x:-a\\q", true, false},
      {"\"${x:-`{x\\ y", true, false},
      {"@(${x:-$(echo \\x", false, false},
      {"${x:-${y:-$(echo \\x", false, false},
      {"${x", false, false},
      /* Completed words retain their existing metadata. */
      {"${x:-\"q\"}", true, false},
      {"${x:-a\\ b}", false, true},
      {"${x[0]\\\n}", false, true},
      {"${x:-$(echo \\x)}", false, false},
      {"${x:-'a\\b'}", true, false},
      {"\"${x:-a\\q}\"", true, false},
  };
  bool ok = true;
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    char source[128];
    int n = snprintf(source, sizeof(source), "echo %s", cases[i].word);
    CHECK(n > 0 && (size_t)n < sizeof(source));
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, (size_t)n, NULL));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(token.position == 0 && token.length == 4);
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(token.start == source + 5 && token.position == 5 &&
          token.length == (size_t)n - 5);
    if (token.is_quoted != cases[i].quoted ||
        token.is_escaped != cases[i].escaped) {
      fprintf(stderr,
              "received parameter metadata case %zu: %s "
              "(quote=%d escape=%d, expected %d/%d)\n",
              i + 1, cases[i].word, token.is_quoted, token.is_escaped,
              cases[i].quoted, cases[i].escaped);
      ok = false;
    }
    CHECK(!shell_tokenizer_next(&state, &token));
  }
  return ok;
}

static bool parameter_metadata_controls(void) {
  bool ok = true;
  ok &= round12_word_metadata("echo ${x:-${y:}$(echo \"q\")}", 5, 22,
                              SHELL_TOKEN_VARIABLE, false, false);
  ok &= round12_word_metadata("echo ${x:-${y:}$(echo x\\ y)}", 5, 23,
                              SHELL_TOKEN_VARIABLE, false, false);
  return ok;
}

static bool round12_compound_append_subshell(void) {
  return round3_admission("( : ) >f &>>a=x", true);
}

static bool round12_compound_append_brace(void) {
  return round3_admission("{ :; } >f &>>a=\"x\"", true);
}

static bool round12_compound_append_child(void) {
  return round3_admission("echo $({ :; } >f &>>a=x)", true);
}

static bool round12_compound_append_function(void) {
  return round3_admission("echo $(f() { :; } >f &>>a=x)", true);
}

static bool combined_append_prefix_controls(void) {
  bool ok = true;
  ok &= round3_admission(">f &>>a=x", false);
  ok &= round3_admission("echo $(>f &>>a=x)", false);
  return ok;
}

/* The control classifier must reopen the reserved command role after
 * compound conditions and branch lists, as the forward lexer does. */
static bool control_after_compound_if_marker(void) {
  static const char *const invalid[] = {
      "if (:) then coproc; fi",
      "if [[ x ]] then function f; fi",
      "if :; then (:) else coproc; fi",
      "if :; then (:) elif coproc; then :; fi",
      "if (:) then function f; fi",
      "while :; do if (:) then f(); fi; done",
      "echo $(if (:) then coproc; fi)"};
  static const char *const valid[] = {"if (:) then :; fi",
                                      "if [[ x ]] then f() { :; }; fi",
                                      "if ((1)) then coproc :; fi",
                                      "if :; then (:) else coproc :; fi",
                                      "if :; then (:) elif (:) then :; fi",
                                      "if (:) then echo coproc; fi"};
  bool ok = diagnostic_status_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                    SHELL_TOKENIZE_EPARSE);
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i)
    ok &= strict_tokenizer_status(invalid[i], SHELL_EPARSE);
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); ++i)
    ok &= strict_tokenizer_status(valid[i], SHELL_OK);
  return diagnostic_status_cases(valid, sizeof(valid) / sizeof(*valid),
                                 SHELL_TOKENIZE_OK) &&
         ok;
}

/* The deliberately tolerated orphan case marker does not authorize an
 * impossible list operator or a dangling top-level pipeline. */
static bool case_recovery_preserves_operator_grammar(void) {
  static const char *const invalid[] = {
      "case x in x) then && ||", "case x in x) then; |", "case x in x) then |",
      "case x in x) then;; y) |", "case x in x) then;; y) : && |"};
  static const char *const retained[] = {
      "case x in x) :; then :;",       "case x in x) then;; y) :;;",
      "case x in x) then;; y) : && x", "case x in x|y) :;; esac",
      "case x in x) ;;& y) ;& esac",   "case x in x) : | x;; esac"};
  bool ok = diagnostic_status_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                    SHELL_TOKENIZE_EPARSE);
  return diagnostic_status_cases(retained, sizeof(retained) / sizeof(*retained),
                                 SHELL_TOKENIZE_OK) &&
         ok;
}

/* Raw process children do not contribute executable metadata. That does
 * not allow an unsupported prefix to suppress later grammar inspection. */
static bool received_raw_process_unsupported_prefix(void) {
  static const char *const invalid[] = {
      "echo $(echo \"${x:-<(a=(x); |", "echo $(echo \"${x:-<(f() { :; }; |",
      "echo $(echo \"${x:-<(case x in [a-z]) :;; esac; |",
      "echo $(echo ${x[<(a=(x); : && |",
      "echo $(echo ${x:<(a=(x); if :; then |"};
  static const char *const retained[] = {
      "echo $(echo \"${x:-<(a=(x); echo hi",
      "echo $(echo \"${x:-<(f() { :; }; echo hi",
      "echo $(echo \"${x:-<(case x in [a-z]) :;; esac; echo hi"};
  bool ok = diagnostic_status_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                    SHELL_TOKENIZE_EPARSE);
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    shell_source_status_t status =
        shell_parse_draft(invalid[i], strlen(invalid[i]), NULL, &draft);
    /* The fallback rejection is coarse, not a new Bash-invalid proof. */
    CHECK(status == SHELL_SOURCE_UNSUPPORTED && !draft.prefix_length);
  }
  for (size_t i = 0; i < sizeof(retained) / sizeof(*retained); ++i) {
    CHECK(shell_parse_draft(retained[i], strlen(retained[i]), NULL, &draft) ==
          SHELL_SOURCE_INCOMPLETE);
    CHECK(draft.header_count == 2);
  }
  return diagnostic_status_cases(retained, sizeof(retained) / sizeof(*retained),
                                 SHELL_TOKENIZE_OK) &&
         ok;
}

/* Diagnostic inspection must retain raw expansions after an opaque ANSI-C
 * fragment within the same parameter operand. Semantic admission is still
 * unsupported: these tests neither reconstruct nor evaluate decoded source. */
static bool round13_opaque_operand_pipe(void) {
  return round3_admission("echo \"${x:-$'\\x24(foo)'$(|)}\"", false);
}

static bool round13_opaque_operand_redirect(void) {
  return round3_admission("echo \"${x:-$'\\x24(foo)'$(echo >)}\"", false);
}

static bool round13_opaque_operand_backtick(void) {
  return round3_admission("echo \"${x:-$'\\x24(foo)'`|`}\"", false);
}

static bool round13_opaque_operand_parameter(void) {
  return round3_admission("echo \"${x:-$'\\x24(foo)'${z:}}\"", false);
}

static bool round13_opaque_operand_legacy(void) {
  return round3_admission("echo \"${x:-$'\\x24(foo)'$[1+2]}\"", false);
}

static bool round13_opaque_operand_nested(void) {
  return round3_admission("echo \"${z:-${x:-$'\\x24(foo)'$(|)}}\"", false);
}

static bool round13_opaque_operand_assignment(void) {
  return round3_admission("a=\"${x:-$'\\x24(foo)'$(|)}\"", false);
}

static bool round13_opaque_operand_herestring(void) {
  return round3_admission("cat <<<\"${x:-$'\\x24(foo)'$(echo >)}\"", false);
}

static bool round13_opaque_pattern_operand(void) {
  return round3_admission("echo \"${0#$'\\x24(foo)'$(|)}\"", false);
}

static bool round13_opaque_operand_subshell(void) {
  return round11_opaque_features("echo \"${x:-$'\\x24(foo)'$(echo x)}\"",
                                 SHELL_FEAT_VARS | SHELL_FEAT_SUBSHELL);
}

static bool round13_opaque_operand_arithmetic(void) {
  return round11_opaque_features("echo \"${x:-$'\\x24(foo)'$((1+2))}\"",
                                 SHELL_FEAT_VARS | SHELL_FEAT_ARITH);
}

static bool round13_opaque_operand_glob(void) {
  return round11_opaque_features("echo \"${x:-$'\\x24(foo)'$(echo *)}\"",
                                 SHELL_FEAT_VARS | SHELL_FEAT_SUBSHELL |
                                     SHELL_FEAT_GLOBS);
}

static bool round13_opaque_operand_if(void) {
  return round11_opaque_features(
      "echo \"${x:-$'\\x24(foo)'$(if :; then :; fi)}\"",
      SHELL_FEAT_VARS | SHELL_FEAT_SUBSHELL | SHELL_FEAT_IF | SHELL_FEAT_GROUP);
}

static bool round13_opaque_operand_pattern_subshell(void) {
  return round11_opaque_features("echo \"${0#$'\\x24(foo)'$(echo x)}\"",
                                 SHELL_FEAT_VARS | SHELL_FEAT_SUBSHELL);
}

static bool round13_opaque_parameter_star(void) {
  return round12_word_metadata("echo p${x:}*", 5, 7, SHELL_TOKEN_GLOB, false,
                               false);
}

static bool round13_opaque_parameter_question(void) {
  return round12_word_metadata("echo p${x:}?", 5, 7, SHELL_TOKEN_GLOB, false,
                               false);
}

static bool round13_opaque_parameter_bracket(void) {
  return round12_word_metadata("echo p${x:}[ab]", 5, 10, SHELL_TOKEN_GLOB,
                               false, false);
}

static bool round13_opaque_parameter_extglob(void) {
  return round12_word_metadata("echo p${x:}@(a)", 5, 10, SHELL_TOKEN_GLOB,
                               false, false);
}

static bool round13_opaque_parameter_quoted_prefix(void) {
  return round12_word_metadata("echo \"${x:}\"*", 5, 8, SHELL_TOKEN_GLOB, true,
                               false);
}

static bool round13_opaque_parameter_bracket_member(void) {
  return round12_word_metadata("a[${x:}]", 0, 8, SHELL_TOKEN_GLOB, false,
                               false);
}

static bool round13_opaque_parameter_contextual_blank(void) {
  return round12_word_metadata("a[${x:} x]", 0, 10, SHELL_TOKEN_GLOB, false,
                               false);
}

static bool round13_opaque_parameter_posix_class(void) {
  return round12_word_metadata("echo p${x:}[[:digit:]]", 5, 17,
                               SHELL_TOKEN_GLOB, false, false);
}

static bool round13_opaque_parameter_negated_bracket(void) {
  return round12_word_metadata("echo p${x:}[!a]", 5, 10, SHELL_TOKEN_GLOB,
                               false, false);
}

static bool round13_opaque_parameter_logical_opener(void) {
  return round12_word_metadata("echo p$\\\n{x:}*", 5, 9, SHELL_TOKEN_GLOB,
                               false, true);
}

static bool round13_opaque_parameter_quoted_member(void) {
  return round12_word_metadata("echo p${x:}[\"a\"]", 5, 11, SHELL_TOKEN_GLOB,
                               true, false);
}

static bool round13_positive_controls(void) {
  bool ok = true;
  /* The decoded fragment is still opaque, and protected source suffixes
   * must not manufacture executable children or pathname patterns. */
  ok &= round11_opaque_features("echo \"${x:-$'\\x24(foo)'\\$(|)}\"",
                                SHELL_FEAT_VARS);
  ok &= round11_opaque_features("echo \"${x:-$'\\x24(foo)'suffix}\"",
                                SHELL_FEAT_VARS);
  ok &= round11_opaque_features("echo \"${x:-$'\\x24(foo)'}$(echo x)\"",
                                SHELL_FEAT_VARS | SHELL_FEAT_SUBSHELL);
  ok &= round12_word_metadata("echo p${x:}\\*", 5, 8, SHELL_TOKEN_COMMAND,
                              false, true);
  ok &= round12_word_metadata("echo p${x:}\"*\"", 5, 9, SHELL_TOKEN_COMMAND,
                              true, false);
  ok &= round12_word_metadata("echo p${x:}[a", 5, 8, SHELL_TOKEN_COMMAND, false,
                              false);
  ok &= round12_word_metadata("echo \"${x:}*\"", 5, 8, SHELL_TOKEN_ARGUMENT,
                              true, false);
  return ok;
}

/* A received do at a compound boundary belongs to the new loop-body
 * record, not the condition. Check source ownership as well as metadata. */
static bool round14_loop_record(const char *source, const char *body,
                                size_t count_expected,
                                shell_command_kind_t condition_kind,
                                uint8_t condition_group, bool condition_closes,
                                shell_command_kind_t body_kind,
                                shell_pipeline_time_mode_t time_mode,
                                unsigned negations, shell_pipe_mode_t pipe,
                                bool variables, bool globs, bool background,
                                shell_token_type_t body_token) {
  CHECK(round3_admission(source, true));
  const char *body_start = strstr(source, body);
  CHECK(body_start != NULL);
  size_t position = (size_t)(body_start - source);
  shell_command_t *commands = NULL;
  size_t count = 0;
  bool ok = shell_tokenize_commands(source, strlen(source), &commands,
                                    &count) == SHELL_TOKENIZE_OK;
  bool found = false;
  ok &= count == count_expected;
  for (size_t i = 1; i < count; ++i) {
    const shell_command_t *b = &commands[i], *c = &commands[i - 1];
    if (!b->token_count || b->tokens[0].position != position)
      continue;
    found = true;
    ok &= c->end_pos <= position && b->start_pos == position;
    ok &= b->tokens[0].length == 2 && memcmp(b->tokens[0].start, "do", 2) == 0;
    ok &= c->kind == condition_kind && c->group_kinds == condition_group &&
          c->group_depth == (condition_group ? 1u : 0u) &&
          c->ends_group == condition_closes;
    ok &= c->pipeline_time_mode == SHELL_PIPE_TIME_NONE &&
          c->pipeline_negation_count == 0 && !c->pipeline_negated &&
          c->pipe_output_mode == SHELL_PIPE_MODE_NONE && !c->has_background;
    if (condition_group == SHELL_GROUP_SUBSHELL)
      ok &= !c->has_variables && !c->has_globs;
    ok &= b->kind == body_kind && b->group_depth == 0 && b->group_kinds == 0;
    ok &= b->pipeline_time_mode == time_mode &&
          b->pipeline_negation_count == negations &&
          b->pipeline_negated == (negations % 2 != 0) &&
          b->pipe_output_mode == pipe;
    ok &= b->has_variables == variables && b->has_globs == globs &&
          b->has_background == background;
    bool owns_body_token = false;
    for (size_t j = 0; j < b->token_count; ++j) {
      const shell_token_t *t = &b->tokens[j];
      ok &= t->position >= position && t->group_depth == 0;
      if (j != 0 && t->type == body_token)
        owns_body_token = true;
    }
    ok &= owns_body_token;
    break;
  }
  shell_commands_free(commands, count);
  CHECK(ok && found);
  return true;
}

static bool round14_loop_subshell_glob(void) {
  return round14_loop_record(
      "while (:) do a[|]; done", "do a[", 4, SHELL_COMMAND_SIMPLE,
      SHELL_GROUP_SUBSHELL, true, SHELL_COMMAND_SIMPLE, SHELL_PIPE_TIME_NONE, 0,
      SHELL_PIPE_MODE_NONE, false, true, false, SHELL_TOKEN_GLOB);
}

static bool round14_until_subshell_boundary(void) {
  return round14_loop_record(
      "until (:) do :; done", "do :;", 4, SHELL_COMMAND_SIMPLE,
      SHELL_GROUP_SUBSHELL, true, SHELL_COMMAND_SIMPLE, SHELL_PIPE_TIME_NONE, 0,
      SHELL_PIPE_MODE_NONE, false, false, false, SHELL_TOKEN_COMMAND);
}

static bool round14_loop_condition_kind(void) {
  return round14_loop_record("while (:) do [[ x ]]; done", "do [[", 4,
                             SHELL_COMMAND_SIMPLE, SHELL_GROUP_SUBSHELL, true,
                             SHELL_COMMAND_CONDITIONAL, SHELL_PIPE_TIME_NONE, 0,
                             SHELL_PIPE_MODE_NONE, false, false, false,
                             SHELL_TOKEN_CONDITIONAL_COMMAND);
}

static bool round14_loop_arithmetic_condition(void) {
  return round14_loop_record(
      "while ((x)) do :; done", "do :;", 3, SHELL_COMMAND_ARITHMETIC,
      SHELL_GROUP_NONE, true, SHELL_COMMAND_SIMPLE, SHELL_PIPE_TIME_NONE, 0,
      SHELL_PIPE_MODE_NONE, false, false, false, SHELL_TOKEN_COMMAND);
}

static bool round14_loop_conditional_then_arithmetic(void) {
  return round14_loop_record(
      "while [[ x ]] do ((y)); done", "do ((", 3, SHELL_COMMAND_CONDITIONAL,
      SHELL_GROUP_NONE, true, SHELL_COMMAND_ARITHMETIC, SHELL_PIPE_TIME_NONE, 0,
      SHELL_PIPE_MODE_NONE, true, false, false, SHELL_TOKEN_ARITHMETIC_COMMAND);
}

static bool round14_arithmetic_for_boundary(void) {
  return round14_loop_record(
      "for ((i=0;i<1;i++)) do :; done", "do :;", 3, SHELL_COMMAND_ARITHMETIC,
      SHELL_GROUP_NONE, true, SHELL_COMMAND_SIMPLE, SHELL_PIPE_TIME_NONE, 0,
      SHELL_PIPE_MODE_NONE, false, false, false, SHELL_TOKEN_COMMAND);
}

static bool round14_nested_loop_boundary(void) {
  return round14_loop_record("while while :; do :; done do echo body; done",
                             "do echo body", 5, SHELL_COMMAND_SIMPLE,
                             SHELL_GROUP_NONE, false, SHELL_COMMAND_SIMPLE,
                             SHELL_PIPE_TIME_NONE, 0, SHELL_PIPE_MODE_NONE,
                             false, false, false, SHELL_TOKEN_COMMAND);
}

static bool round14_loop_body_timing(void) {
  return round14_loop_record(
      "while (:) do time -p :; done", "do time", 4, SHELL_COMMAND_SIMPLE,
      SHELL_GROUP_SUBSHELL, true, SHELL_COMMAND_SIMPLE, SHELL_PIPE_TIME_POSIX,
      0, SHELL_PIPE_MODE_NONE, false, false, false, SHELL_TOKEN_PIPE_TIME);
}

static bool round14_loop_body_negation(void) {
  return round14_loop_record(
      "while (:) do ! :; done", "do !", 4, SHELL_COMMAND_SIMPLE,
      SHELL_GROUP_SUBSHELL, true, SHELL_COMMAND_SIMPLE, SHELL_PIPE_TIME_NONE, 1,
      SHELL_PIPE_MODE_NONE, false, false, false, SHELL_TOKEN_PIPE_NEGATE);
}

static bool round14_loop_body_variables(void) {
  return round14_loop_record(
      "while (:) do a=$x; done", "do a=", 4, SHELL_COMMAND_SIMPLE,
      SHELL_GROUP_SUBSHELL, true, SHELL_COMMAND_SIMPLE, SHELL_PIPE_TIME_NONE, 0,
      SHELL_PIPE_MODE_NONE, true, false, false, SHELL_TOKEN_COMMAND);
}

static bool round14_loop_body_redirect(void) {
  return round14_loop_record(
      "while (:) do >f; done", "do >", 4, SHELL_COMMAND_SIMPLE,
      SHELL_GROUP_SUBSHELL, true, SHELL_COMMAND_SIMPLE, SHELL_PIPE_TIME_NONE, 0,
      SHELL_PIPE_MODE_NONE, false, false, false, SHELL_TOKEN_REDIRECT_OUT);
}

static bool round14_loop_body_heredoc(void) {
  return round14_loop_record(
      "while (:) do cat <<E\nhi\nE\ndone", "do cat", 4, SHELL_COMMAND_SIMPLE,
      SHELL_GROUP_SUBSHELL, true, SHELL_COMMAND_SIMPLE, SHELL_PIPE_TIME_NONE, 0,
      SHELL_PIPE_MODE_NONE, false, false, false, SHELL_TOKEN_HEREDOC);
}

static bool round14_loop_body_pipeline(void) {
  return round14_loop_record(
      "while (:) do : | :; done", "do : |", 5, SHELL_COMMAND_SIMPLE,
      SHELL_GROUP_SUBSHELL, true, SHELL_COMMAND_SIMPLE, SHELL_PIPE_TIME_NONE, 0,
      SHELL_PIPE_MODE_STDOUT, false, false, false, SHELL_TOKEN_PIPE);
}

static bool round14_loop_body_background(void) {
  return round14_loop_record(
      "while (:) do : & done", "do : &", 4, SHELL_COMMAND_SIMPLE,
      SHELL_GROUP_SUBSHELL, true, SHELL_COMMAND_SIMPLE, SHELL_PIPE_TIME_NONE, 0,
      SHELL_PIPE_MODE_NONE, false, false, true, SHELL_TOKEN_BACKGROUND);
}

static bool round14_translated_body_pipe(void) {
  return round3_admission("echo \"${0:+$'$(printf ch\\x69ld)'$(|)}\"", false);
}

static bool round14_translated_body_redirect(void) {
  return round3_admission("echo \"${0:+$'$(printf ch\\x69ld)'$(echo >)}\"",
                          false);
}

static bool round14_translated_body_parameter(void) {
  return round3_admission("echo \"${0:+$'$(printf ch\\x69ld)'${z:}}\"", false);
}

static bool round14_translated_body_legacy(void) {
  return round3_admission("echo \"${0:+$'$(printf ch\\x69ld)'$[1+2]}\"", false);
}

static bool round14_translated_body_backtick_suffix(void) {
  return round3_admission("echo \"${0:+$'$(printf ch\\x69ld)'`|`}\"", false);
}

static bool round14_translated_backtick_body(void) {
  return round3_admission("echo \"${0:+$'`printf ch\\x69ld`'$(|)}\"", false);
}

static bool round14_translated_nested_parameter(void) {
  return round3_admission("echo \"${0:+$'${x:-$(printf ch\\x69ld)}'$(|)}\"",
                          false);
}

static bool round14_translated_nested_arithmetic(void) {
  return round3_admission("echo \"${0:+$'$((1+$(printf ch\\x69ld)))'$(|)}\"",
                          false);
}

static bool round14_translated_body_substitution(void) {
  return round11_opaque_features(
      "echo \"${0:+$'$(printf ch\\x69ld)'$(echo x)}\"",
      SHELL_FEAT_VARS | SHELL_FEAT_SUBSHELL);
}

static bool round14_translated_body_arithmetic(void) {
  return round11_opaque_features(
      "echo \"${0:+$'$(printf ch\\x69ld)'$((1+2))}\"",
      SHELL_FEAT_VARS | SHELL_FEAT_ARITH);
}

static bool round14_translated_body_glob(void) {
  return round11_opaque_features(
      "echo \"${0:+$'$(printf ch\\x69ld)'$(echo *)}\"",
      SHELL_FEAT_VARS | SHELL_FEAT_SUBSHELL | SHELL_FEAT_GLOBS);
}

static bool round14_translated_body_conditional(void) {
  return round11_opaque_features(
      "echo \"${0:+$'$(printf ch\\x69ld)'$(if :; then :; fi)}\"",
      SHELL_FEAT_VARS | SHELL_FEAT_SUBSHELL | SHELL_FEAT_IF | SHELL_FEAT_GROUP);
}

static bool round14_quoted_suffix_scalar(void) {
  return round12_word_metadata("echo \"${x:}$y\"", 5, 9,
                               SHELL_TOKEN_VARIABLE_QUOTED, true, false);
}

static bool round14_quoted_suffix_positional(void) {
  return round12_word_metadata("echo \"${x!}$1\"", 5, 9,
                               SHELL_TOKEN_VARIABLE_QUOTED, true, false);
}

static bool round14_quoted_suffix_braced(void) {
  return round12_word_metadata("echo \"${.}${y}\"", 5, 10,
                               SHELL_TOKEN_VARIABLE_QUOTED, true, false);
}

static bool round14_quoted_suffix_after_child(void) {
  return round12_word_metadata("echo \"${x:}$(echo x)${y}\"", 5, 20,
                               SHELL_TOKEN_VARIABLE_QUOTED, true, false);
}

static bool round14_compatibility_controls(void) {
  bool ok = round3_admission("echo do a=*", true);
  ok &= round3_admission("while read file; do echo do; done", true);
  ok &= round3_admission("while (:); do :; done", true);
  ok &= round11_opaque_features("echo \"${0:+$'$(printf ch\\x69ld)'}\"",
                                SHELL_FEAT_VARS);
  ok &= round11_opaque_features("echo \"${0:+$'$(printf ch\\x69ld)'\\$(|)}\"",
                                SHELL_FEAT_VARS);
  ok &= round12_word_metadata("echo \"${x:}\\$y\"", 5, 10, SHELL_TOKEN_ARGUMENT,
                              true, true);
  ok &= round12_word_metadata("echo \"${x:}\"", 5, 7, SHELL_TOKEN_ARGUMENT,
                              true, false);
  return ok;
}

/* The fallback may not use a brace body to finish a header and then accept
 * another do/done body as if the brace had belonged to the word list. */
static bool for_header_rejects_mixed_body_forms(void) {
  static const char *const invalid[] = {
      "for x; { :; }; do :; done", "for x in a; { :; }; do :; done",
      "for ((;;)); { :; }; do :; done",
      "echo $(for x in a; { :; }; do :; done)",
      "echo $(case x in [a-z]) :;; esac; for x in a; { :; }; do :; done"};
  static const char *const retained[] = {"for x; do { :; }; done",
                                         "for x in a; do { :; }; done",
                                         "for ((;;)); do { :; }; done"};
  bool ok = diagnostic_status_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                    SHELL_TOKENIZE_EPARSE);
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i)
    ok &= strict_tokenizer_status(invalid[i], SHELL_EPARSE);
  for (size_t i = 0; i < sizeof(retained) / sizeof(*retained); ++i)
    ok &= strict_tokenizer_status(retained[i], SHELL_OK);
  return diagnostic_status_cases(retained, sizeof(retained) / sizeof(*retained),
                                 SHELL_TOKENIZE_OK) &&
         ok;
}

static bool case_recovery_rejects_unmatched_parenthesis(void) {
  static const char *const invalid[] = {"case x in x) then;; y) )",
                                        "case x in x) then; )",
                                        "case x in x) then;; y) :; )"};
  static const char *const retained[] = {"case x in x) then;; y) (:)",
                                         "case x in x) then;; y) a=()",
                                         "case x in x) then;; (y) :"};
  bool ok = diagnostic_status_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                    SHELL_TOKENIZE_EPARSE);
  return diagnostic_status_cases(retained, sizeof(retained) / sizeof(*retained),
                                 SHELL_TOKENIZE_OK) &&
         ok;
}

static bool case_recovery_requires_pipeline_stage(void) {
  static const char *const invalid[] = {"case x in x) then;; y) ! | x",
                                        "case x in x) then;; y) time | x",
                                        "case x in x) then;; y) time -p && x"};
  static const char *const retained[] = {
      "case x in x) then;; y) echo ! | x", "case x in x) then;; y) ! x | x",
      "case x in x) then;; y) time echo x | x",
      "case x in x) then;; y) time ; :"};
  bool ok = diagnostic_status_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                    SHELL_TOKENIZE_EPARSE);
  return diagnostic_status_cases(retained, sizeof(retained) / sizeof(*retained),
                                 SHELL_TOKENIZE_OK) &&
         ok;
}

static bool case_recovery_requires_group_content(void) {
  static const char *const invalid[] = {
      "case x in x) then;; y) ()", "case x in x) then;; y) { }",
      "case x in x) then;; y) ( # comment\n)"};
  static const char *const retained[] = {
      "case x in x) then;; y) ( # comment", "case x in x) then;; y) (:)",
      "case x in x) then;; y) a=()", "case x in x) then;; y) f() { :; }"};
  bool ok = diagnostic_status_cases(invalid, sizeof(invalid) / sizeof(*invalid),
                                    SHELL_TOKENIZE_EPARSE);
  return diagnostic_status_cases(retained, sizeof(retained) / sizeof(*retained),
                                 SHELL_TOKENIZE_OK) &&
         ok;
}

/* An unframeable conditional owns the remaining diagnostic token span,
 * not the byte admission of unclassified source beyond the last operand. */
static bool unframed_conditional_byte_domains(void) {
  static const struct {
    const char *source;
    shell_tokenize_status_t status;
  } cases[] = {{"[[ x =~ (a) ]] ; echo ${\xc3\xa9}", SHELL_TOKENIZE_EINPUT},
               {"[[ x =~ (a) ]] ; ((\xc3\xa9))", SHELL_TOKENIZE_EINPUT},
               {"[[ x =~ ($(echo ${\xc3\xa9})) ]]", SHELL_TOKENIZE_EINPUT},
               {"[[ x == a ; echo ${\xc3\xa9}", SHELL_TOKENIZE_EINPUT},
               {"[[ x == -x ) ]] ; echo ${\xc3\xa9}", SHELL_TOKENIZE_EINPUT},
               {"[[ \xc3\xa9 =~ (a) ]]", SHELL_TOKENIZE_EPARSE},
               {"[[ \xc3\xa9 == a ) ]]", SHELL_TOKENIZE_EPARSE},
               {"[[ x && # \xc3\xa9\nx =~ (a) ]]", SHELL_TOKENIZE_EPARSE},
               {"[[ \xc3\xa9 == a ]]", SHELL_TOKENIZE_OK},
               {"[[ x == \xc3\xa9", SHELL_TOKENIZE_OK}};
  bool ok = true;
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    shell_tokenizer_state_t state;
    bool admitted = shell_tokenizer_init(&state, source, length, NULL);
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status =
        shell_tokenize_commands(source, length, &commands, &count);
    bool correct = status == cases[i].status &&
                   admitted == (status != SHELL_TOKENIZE_EINPUT) &&
                   (status == SHELL_TOKENIZE_OK ? commands && count == 1
                                                : !commands && !count);
    shell_commands_free(commands, count);
    if (!correct) {
      fprintf(stderr, "conditional byte domains: %d (%d): %s\n", status,
              admitted, source);
      ok = false;
    }
  }
  return ok;
}

/* A coprocess's retained introducer and contextual indexed operand do not
 * turn a declaration assignment into an ordinary pathname-expanding argv. */
static bool round15_pathname_roles(const char *source, bool globs,
                                   uint32_t required) {
  CHECK(round3_admission(source, true));
  CHECK(
      lexical_fast_features(source, required | (globs ? SHELL_FEAT_GLOBS : 0),
                            globs ? 0 : SHELL_FEAT_GLOBS | SHELL_FEAT_EXTGLOB));
  shell_command_t *commands = NULL;
  size_t count = 0;
  CHECK(shell_tokenize_commands(source, strlen(source), &commands, &count) ==
        SHELL_TOKENIZE_OK);
  bool actual = false, variables = false, subshells = false;
  for (size_t i = 0; i < count; ++i) {
    actual |= commands[i].has_globs;
    variables |= commands[i].has_variables;
    subshells |= commands[i].has_subshells;
  }
  shell_commands_free(commands, count);
  CHECK(actual == globs);
  CHECK(!(required & SHELL_FEAT_VARS) || variables);
  CHECK(!(required & SHELL_FEAT_SUBSHELL) || subshells);
  return true;
}

/* A translation-sensitive *earlier* backtick must not exempt a distinct
 * received child from grammar validation. The diagnostic-only cases are
 * intentionally unfinished outer words; heredoc cases also exercise the
 * allocating API, whose output must remain empty on rejection. */
static bool round15_received_child(const char *source, bool document) {
  size_t length = strlen(source);
  CHECK(shell_tokenizer_syntax_status(source, length, false) == SHELL_EPARSE);
  CHECK(shell_tokenizer_syntax_status(source, length, true) == SHELL_EPARSE);
  if (document) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status =
        shell_tokenize_commands(source, length, &commands, &count);
    bool ok = status == SHELL_TOKENIZE_EPARSE && count == 0 && !commands;
    shell_commands_free(commands, count);
    CHECK(ok);
  }
  return true;
}

static bool round15_declare_star(void) {
  return round15_pathname_roles("coproc declare a[0]=*", false, 0);
}

static bool round15_readonly_star(void) {
  return round15_pathname_roles("coproc readonly a[0]=*", false, 0);
}

static bool round15_typeset_literal(void) {
  return round15_pathname_roles("coproc typeset a[0]=x", false, 0);
}

static bool round15_local_literal(void) {
  return round15_pathname_roles("coproc local a[0]=x", false, 0);
}

static bool round15_export_literal(void) {
  return round15_pathname_roles("coproc export a[0]=x", false, 0);
}

static bool round15_declare_append(void) {
  return round15_pathname_roles("coproc declare a[0]+=*", false, 0);
}

static bool round15_declare_parameter(void) {
  return round15_pathname_roles("coproc declare a[0]=${x:-*}", false,
                                SHELL_FEAT_VARS);
}

static bool round15_declare_question(void) {
  return round15_pathname_roles("coproc declare a[0]=a?", false, 0);
}

static bool round15_declare_extglob(void) {
  return round15_pathname_roles("coproc declare a[0]=@(a)", false, 0);
}

static bool round15_declare_second_operand(void) {
  return round15_pathname_roles("coproc declare a[0]=x b=*", false, 0);
}

static bool round15_declare_logical_name(void) {
  return round15_pathname_roles("coproc de\\\nclare a[0]=*", false, 0);
}

static bool round15_declare_multiple_indexes(void) {
  return round15_pathname_roles("coproc declare a[0]=x b[1]=y", false, 0);
}

static bool round15_declare_quoted_index(void) {
  return round15_pathname_roles("coproc declare a[\"i\"]=x", false, 0);
}

static bool round15_declare_after_timing(void) {
  return round15_pathname_roles("time -p coproc declare a[0]=*", false, 0);
}

static bool round15_declare_after_negation(void) {
  return round15_pathname_roles("! coproc declare a[0]=*", false, 0);
}

static bool round15_declare_conditional(void) {
  return round15_pathname_roles("if :; then coproc declare a[0]=*; fi", false,
                                SHELL_FEAT_IF);
}

static bool round15_declare_loop(void) {
  return round15_pathname_roles("while :; do coproc declare a[0]=*; done",
                                false, SHELL_FEAT_LOOPS);
}

static bool round15_indexed_semicolon(void) {
  return round15_pathname_roles("coproc declare a[;]=*", false, 0);
}

static bool round15_indexed_pipe(void) {
  return round15_pathname_roles("coproc declare a[|]=*", false, 0);
}

static bool round15_indexed_blank(void) {
  return round15_pathname_roles("coproc declare a[x y]=*", false, 0);
}

static bool round15_indexed_shift(void) {
  return round15_pathname_roles("coproc declare a[<<]=*", false, 0);
}

static bool round15_indexed_parenthesis(void) {
  return round15_pathname_roles("coproc declare a[)]=*", false, 0);
}

static bool round15_indexed_nested_child(void) {
  return round15_pathname_roles("echo $(coproc declare a[;]=*)", false,
                                SHELL_FEAT_SUBSHELL);
}

static bool round15_indexed_extglob_suffix(void) {
  return round15_pathname_roles("coproc declare a[;]=@(a)", false, 0);
}

static bool round15_heredoc_leading_pipe(void) {
  return round15_received_child("cat <<E\n`echo \\$x`$(|\nE\n", true);
}

static bool round15_heredoc_redirect(void) {
  return round15_received_child("cat <<E\n`echo \\$x`$(echo >\nE\n", true);
}

static bool round15_heredoc_semicolon(void) {
  return round15_received_child("cat <<E\n`echo \\$x`$(;\nE\n", true);
}

static bool round15_heredoc_background_chain(void) {
  return round15_received_child("cat <<E\n`echo \\$x`$(echo & &\nE\n", true);
}

static bool round15_heredoc_open_if(void) {
  return round15_received_child("cat <<E\n`echo \\$x`$(if ;\nE\n", true);
}

static bool round15_heredoc_nested_closed_child(void) {
  return round15_received_child("cat <<E\n`echo \\$x`$(echo $(|)\nE\n", true);
}

static bool round15_heredoc_later_backtick(void) {
  return round15_received_child("cat <<E\n`echo \\$x``|\nE\n", true);
}

static bool round15_heredoc_invalid_connector(void) {
  return round15_received_child("cat <<E\n`echo \\$x`$(echo | |\nE\n", true);
}

static bool round15_heredoc_invalid_group(void) {
  return round15_received_child("cat <<E\n`echo \\$x`$( ( |\nE\n", true);
}

static bool round15_heredoc_later_backtick_redirect(void) {
  return round15_received_child("cat <<E\n`echo \\$x``echo >\nE\n", true);
}

static bool round15_heredoc_malformed_loop(void) {
  return round15_received_child("cat <<E\n`echo \\$x`$(while ;\nE\n", true);
}

static bool round15_heredoc_malformed_function(void) {
  return round15_received_child("cat <<E\n`echo \\$x`$(function ;\nE\n", true);
}

static bool round15_quoted_open_child(void) {
  return round15_received_child("echo \"`echo \\$x`$(|", false);
}

static bool round15_parameter_open_child(void) {
  return round15_received_child("echo ${x:-`echo \\$x`$(|", false);
}

static bool round15_quoted_backtick(void) {
  return round15_received_child("echo \"`echo \\$x``|", false);
}

static bool coprocess_pathname_controls(void) {
  CHECK(round15_pathname_roles("coproc W a[i]=*", true, 0));
  CHECK(round15_pathname_roles("coproc W declare a[i]=*", false, 0));
  CHECK(round15_pathname_roles("echo coproc declare a[i]=*", true, 0));
  CHECK(round15_pathname_roles("coproc dec\"lare\" a[0]=*", true, 0));
  CHECK(round15_pathname_roles("coproc declare a[;]=* *", true, 0));
  CHECK(round15_pathname_roles("coproc declare a[;]=* >*", true, 0));
  CHECK(round15_pathname_roles("coproc declare a[0]=$(echo *)", true,
                               SHELL_FEAT_SUBSHELL));
  CHECK(round15_pathname_roles("echo $(coproc declare a[;]=* *)", true,
                               SHELL_FEAT_SUBSHELL));
  return true;
}

static bool received_child_translation_controls(void) {
  /* Do not reject an ordinary incomplete but repairable child, or an
   * unfinished backtick that itself needs translation. */
  static const char *const tolerated[] = {
      "cat <<E\n`echo \\$x`$(echo\nE\n", "cat <<E\n`echo \\$x``echo \\$y\nE\n",
      "cat <<E\n`echo \\$x`$(echo x)\nE\n", "cat <<'E'\n`echo \\$x`$(|\nE\n"};
  for (size_t i = 0; i < sizeof(tolerated) / sizeof(*tolerated); ++i) {
    size_t length = strlen(tolerated[i]);
    CHECK(shell_tokenizer_syntax_status(tolerated[i], length, false) ==
          SHELL_OK);
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status =
        shell_tokenize_commands(tolerated[i], length, &commands, &count);
    shell_commands_free(commands, count);
    CHECK(status == SHELL_TOKENIZE_OK);
  }
  return true;
}

/* COPROC's contextual argument framing is not a new command. Preserve
 * an existing declaration role and do not invent function declarations.
 * These tests exercise lexical admission, not coprocess execution. */
static bool round16_coproc_arrays(const char *source, const char *array,
                                  unsigned arrays, uint32_t extra,
                                  uint32_t allowed) {
  CHECK(round3_admission(source, true));
  CHECK(lexical_fast_features(source,
                              SHELL_FEAT_ARRAY | SHELL_FEAT_GLOBS | extra,
                              (SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND |
                               SHELL_FEAT_HEREDOC | SHELL_FEAT_GROUP) &
                                  ~allowed));
  if (array) {
    shell_tokenizer_state_t state;
    shell_token_t token;
    size_t count = 0;
    bool found = false;
    const char *expected = strstr(source, array);
    CHECK(expected != NULL);
    CHECK(shell_tokenizer_init(&state, source, strlen(source), NULL));
    while (shell_tokenizer_next(&state, &token)) {
      if (token.type != SHELL_TOKEN_ARRAY_ASSIGNMENT)
        continue;
      ++count;
      if (token.position == (size_t)(expected - source))
        found = token.length == strlen(array);
    }
    CHECK(found && count == arrays);
  }
  return true;
}

static bool round16_coproc_not_function(const char *source, bool direct) {
  CHECK(round3_admission(source, false));
  if (direct) {
    /* The rejected empty group must not acquire declarator punctuation's
     * zero group depth in the public diagnostic token stream. */
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, strlen(source), NULL));
    bool found = false;
    while (shell_tokenizer_next(&state, &token)) {
      if (token.type == SHELL_TOKEN_GROUP_START && token.start[0] == '(') {
        CHECK(token.group_depth == 1);
        found = true;
        break;
      }
    }
    CHECK(found);
  }
  return true;
}

static bool round16_array_plain_bracket(void) {
  return round16_coproc_arrays("coproc declare a[1] b=(x)", "b=(x)", 1, 0, 0);
}

static bool round16_array_semicolon(void) {
  return round16_coproc_arrays("coproc declare a[;] b=(x)", "b=(x)", 1, 0, 0);
}

static bool round16_array_space(void) {
  return round16_coproc_arrays("coproc declare a[x y] b=(x)", "b=(x)", 1, 0, 0);
}

static bool round16_array_pipe(void) {
  return round16_coproc_arrays("coproc declare a[|] b=(x)", "b=(x)", 1, 0, 0);
}

static bool round16_array_background(void) {
  return round16_coproc_arrays("coproc declare a[&] b=(x)", "b=(x)", 1, 0, 0);
}

static bool round16_array_closing_paren(void) {
  return round16_coproc_arrays("coproc declare a[)] b=(x)", "b=(x)", 1, 0, 0);
}

static bool round16_array_heredoc_shaped(void) {
  return round16_coproc_arrays("coproc declare a[<<] b=(x)", "b=(x)", 1, 0, 0);
}

static bool round16_array_comment_shaped(void) {
  return round16_coproc_arrays("coproc declare a[x # y] b=(x)", "b=(x)", 1, 0,
                               0);
}

static bool round16_array_quoted_member(void) {
  return round16_coproc_arrays("coproc declare a[\"x\"] b=(x)", "b=(x)", 1, 0,
                               0);
}

static bool round16_array_logical_keyword(void) {
  return round16_coproc_arrays("coproc de\\\nclare a[;] b=(x)", "b=(x)", 1, 0,
                               0);
}

static bool round16_array_word_suffix(void) {
  return round16_coproc_arrays("coproc declare a[;]suffix b=(x)", "b=(x)", 1, 0,
                               0);
}

static bool round16_array_indexed_compound(void) {
  return round16_coproc_arrays("coproc readonly a[;] b[0]=(x)", "b[0]=(x)", 1,
                               0, 0);
}

static bool round16_array_multiple_arrays(void) {
  return round16_coproc_arrays("coproc typeset a[;] b=(x) c=(y)", "b=(x)", 2, 0,
                               0);
}

static bool round16_array_append_array(void) {
  return round16_coproc_arrays("coproc local a[;] b+=(x)", "b+=(x)", 1, 0, 0);
}

static bool round16_array_explicit_array_index(void) {
  return round16_coproc_arrays("coproc export a[;] b=([0]=*)", "b=([0]=*)", 1,
                               0, 0);
}

static bool round16_array_array_bracket_member(void) {
  return round16_coproc_arrays("coproc declare a[;] b=([a ) ] x)",
                               "b=([a ) ] x)", 1, 0, 0);
}

static bool round16_array_parameter_member(void) {
  return round16_coproc_arrays("coproc declare a[${x:-'}'}] b=(x)", "b=(x)", 1,
                               SHELL_FEAT_VARS, 0);
}

static bool round16_array_nested_child_member(void) {
  return round16_coproc_arrays("coproc declare a[$(echo *)] b=(x)", "b=(x)", 1,
                               SHELL_FEAT_SUBSHELL, 0);
}

static bool round16_array_after_timing(void) {
  return round16_coproc_arrays("time -p coproc declare a[;] b=(x)", "b=(x)", 1,
                               0, 0);
}

static bool round16_array_after_negation(void) {
  return round16_coproc_arrays("! coproc declare a[;] b=(x)", "b=(x)", 1, 0, 0);
}

static bool round16_array_inside_loop(void) {
  return round16_coproc_arrays("while :; do coproc declare a[;] b=(x); done",
                               "b=(x)", 1, SHELL_FEAT_LOOPS, 0);
}

static bool round16_array_inside_branch(void) {
  return round16_coproc_arrays("if :; then coproc declare a[;] b=(x); fi",
                               "b=(x)", 1, SHELL_FEAT_IF, SHELL_FEAT_GROUP);
}

static bool round16_array_inside_case_arm(void) {
  return round16_coproc_arrays("case x in x) coproc declare a[;] b=(x);; esac",
                               "b=(x)", 1, SHELL_FEAT_CASE, SHELL_FEAT_GROUP);
}

static bool round16_array_inside_function(void) {
  return round16_coproc_arrays("f() { coproc declare a[;] b=(x); }", "b=(x)", 1,
                               0, SHELL_FEAT_GROUP);
}

static bool round16_array_child(void) {
  return round16_coproc_arrays("echo $(coproc declare a[)] b=(x))", NULL, 0,
                               SHELL_FEAT_SUBSHELL, 0);
}

static bool round16_array_process_child(void) {
  return round16_coproc_arrays("echo <(coproc declare a[|] b=(x))", NULL, 0,
                               SHELL_FEAT_PROCESS_SUB, 0);
}

static bool round16_array_quoted_child(void) {
  return round16_coproc_arrays("echo \"$(coproc declare a[;] b=(x))\"", NULL, 0,
                               SHELL_FEAT_SUBSHELL, 0);
}

static bool round16_array_parameter_child(void) {
  return round16_coproc_arrays("echo ${v:-$(coproc declare a[;] b=(x))}", NULL,
                               0, SHELL_FEAT_VARS | SHELL_FEAT_SUBSHELL, 0);
}

static bool round16_array_arithmetic_child(void) {
  return round16_coproc_arrays("echo $((1+$(coproc declare a[;] b=(x))))", NULL,
                               0, SHELL_FEAT_SUBSHELL | SHELL_FEAT_ARITH, 0);
}

static bool round16_array_backtick_child(void) {
  return round16_coproc_arrays("echo `coproc declare a[;] b=(x)`", NULL, 0,
                               SHELL_FEAT_SUBSHELL, 0);
}

static bool round16_array_heredoc_child(void) {
  return round16_coproc_arrays(
      "cat <<E\n$(coproc declare a[;] b=(x))\nE\n", NULL, 0,
      SHELL_FEAT_SUBSHELL | SHELL_FEAT_HEREDOC, SHELL_FEAT_HEREDOC);
}

static bool round16_array_pending_heredoc(void) {
  return round16_coproc_arrays("cat <<E; coproc declare a[<<] b=(x)\nbody\nE\n",
                               "b=(x)", 1, SHELL_FEAT_HEREDOC,
                               SHELL_FEAT_HEREDOC);
}

static bool round16_invalid_declaration_name(void) {
  return round16_coproc_not_function("coproc W declare() { :; }", true);
}

static bool round16_invalid_bracket_name(void) {
  return round16_coproc_not_function("coproc W a[&]() { :; }", true);
}

static bool round16_invalid_bracket_closing_paren(void) {
  return round16_coproc_not_function("coproc W a[)]() { :; }", true);
}

static bool round16_invalid_heredoc_shaped_name(void) {
  return round16_coproc_not_function("coproc W a[<<]() { :; }", true);
}

static bool round16_invalid_declaration_prefix(void) {
  return round16_coproc_not_function("coproc declare a[|]() { :; }", true);
}

static bool round16_invalid_keyword_name(void) {
  return round16_coproc_not_function("coproc W readonly() (:)", true);
}

static bool round16_invalid_separated_declarator(void) {
  return round16_coproc_not_function("coproc W typeset ( ) { :; }", true);
}

static bool round16_invalid_continued_declarator(void) {
  return round16_coproc_not_function("coproc W de\\\nclare() { :; }", true);
}

static bool round16_invalid_quoted_name(void) {
  return round16_coproc_not_function("coproc W a[\"x\"]() { :; }", true);
}

static bool round16_invalid_nested_command_child(void) {
  return round16_coproc_not_function("echo $(coproc W declare() { :; })",
                                     false);
}

static bool round16_invalid_nested_process_child(void) {
  return round16_coproc_not_function("echo <(coproc W a[&]() { :; })", false);
}

static bool round16_invalid_conditional_branch(void) {
  return round16_coproc_not_function("if :; then coproc W a[)]() { :; }; fi",
                                     false);
}

static bool round16_invalid_loop_body(void) {
  return round16_coproc_not_function(
      "while :; do coproc declare declare() { :; }; done", false);
}

static bool round16_invalid_pending_document(void) {
  return round16_coproc_not_function(
      "cat <<E; coproc W a[|]() { :; }\nbody\nE\n", false);
}

static bool coprocess_function_controls(void) {
  CHECK(round3_admission("coproc W(:)", true));
  CHECK(round3_admission("coproc W { f() { :; }; }", true));
  CHECK(round3_admission("declare() { :; }", true));
  CHECK(round3_admission("a[&]() { :; }", true));
  return true;
}

static bool coprocess_array_controls(void) {
  CHECK(round3_admission("coproc W declare a=(x)", true));
  CHECK(round3_admission("coproc W a[;] b=(x)", false));
  CHECK(round3_admission("coproc declare a[;] b[;]=(x)", false));
  CHECK(round3_admission("coproc declare a[;] >f b=(x)", false));
  CHECK(round3_admission("coproc declare a[i]=x b[;]=(x)", true));
  CHECK(round15_pathname_roles("coproc W a[0]=(x) b[0]=*", false, 0));
  CHECK(round15_pathname_roles("coproc W a[i]=*", true, 0));
  return true;
}

/* A complete document may contain a received, unfinished child. A later
 * incomplete scan cannot erase the earlier recognized expansion facts. */
static bool check_test_received_heredoc_expansion_features(const char *source,
                                                           bool variables,
                                                           bool arithmetic) {
  size_t length = strlen(source);
  CHECK(shell_tokenizer_syntax_status(source, length, true) == SHELL_EPARSE);
  CHECK(shell_tokenizer_syntax_status(source, length, false) == SHELL_OK);
  shell_command_t *commands = NULL;
  size_t count = 0;
  CHECK(shell_tokenize_commands(source, length, &commands, &count) ==
        SHELL_TOKENIZE_OK);
  bool ok = count != 0 && commands[0].has_variables == variables &&
            commands[0].has_arithmetic == arithmetic;
  for (size_t i = 1; i < count; ++i)
    ok &= !commands[i].has_variables && !commands[i].has_arithmetic;
  shell_commands_free(commands, count);
  CHECK(ok);
  return true;
}

static bool test_received_heredoc_expansion_features(void) {
  static const struct {
    const char *source;
    bool variables, arithmetic;
  } cases[] = {
      {"cat <<E\n$x $(echo\nE\n", true, false},
      {"cat <<E\n$((1+2)) $(echo\nE\n", false, true},
      {"cat <<E\n$((x+1)) $(echo\nE\n", true, true},
      {"cat <<E\n${x:-a} `echo\nE\n", true, false},
      {"cat <<E\n${a[0]} $(echo\nE\n", true, false},
      {"cat <<E\n$1 $(echo\nE\n", true, false},
      {"cat <<E\n${x:-$((2))} $(echo\nE\n", true, true},
      {"cat <<E\n$x $(echo $(echo x)\nE\n", true, false},
      {"cat <<E\n$x `echo\nE\n", true, false},
      {"cat <<-E\n\t$x $(echo\n\tE\n", true, false},
      {"cat <<E\n$(echo a) $x $(echo\nE\n", true, false},
      {"cat <<A; cat <<B\n$x $(echo\nA\nliteral\nB\n", true, false},
      {"cat <<E\n$((x+1)) `echo\nE\necho later\n", true, true},
      {"cat <<E\n\\$x $(echo\nE\n", false, false},
      {"cat <<E\n$(echo\nE\n", false, false},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    const char *source = cases[i].source;
    if (!check_test_received_heredoc_expansion_features(
            source, cases[i].variables, cases[i].arithmetic)) {
      fprintf(stderr, "failed case: %s\n", source);
      return false;
    }
  }
  CHECK(round3_admission("cat <<E\n$x $(|\nE\n", false));
  return true;
}

/* The public array token owns its raw spelling. Its quotes and escapes do
 * not include syntax from comments or from a separately framed child. */
static bool check_test_array_assignment_quote_metadata(const char *source,
                                                       const char *spelling,
                                                       bool quoted,
                                                       bool escaped) {
  size_t length = strlen(source);
  CHECK(round3_admission(source, true));
  const char *expected = strstr(source, spelling);
  CHECK(expected != NULL);
  shell_tokenizer_state_t state;
  shell_token_t token;
  CHECK(shell_tokenizer_init(&state, source, length, NULL));
  size_t found = 0;
  while (shell_tokenizer_next(&state, &token)) {
    if (token.type != SHELL_TOKEN_ARRAY_ASSIGNMENT)
      continue;
    CHECK(token.position == (size_t)(expected - source) &&
          token.length == strlen(spelling) && token.is_quoted == quoted &&
          token.is_escaped == escaped);
    ++found;
  }
  CHECK(found == 1);
  shell_command_t *commands = NULL;
  size_t count = 0;
  CHECK(shell_tokenize_commands(source, length, &commands, &count) ==
        SHELL_TOKENIZE_OK);
  bool ok = count == 1;
  found = 0;
  for (size_t i = 0; i < count; ++i)
    for (size_t j = 0; j < commands[i].token_count; ++j) {
      const shell_token_t *retained = &commands[i].tokens[j];
      if (retained->type == SHELL_TOKEN_ARRAY_ASSIGNMENT) {
        ++found;
        ok &= retained->position == (size_t)(expected - source) &&
              retained->length == strlen(spelling) &&
              retained->is_quoted == quoted && retained->is_escaped == escaped;
      }
    }
  shell_commands_free(commands, count);
  CHECK(ok && found == 1);
  return true;
}

static bool test_array_assignment_quote_metadata(void) {
  static const struct {
    const char *source, *spelling;
    bool quoted, escaped;
  } cases[] = {
      {"a=('x')", "a=('x')", true, false},
      {"a=(\"x\")", "a=(\"x\")", true, false},
      {"a=($'x\\n')", "a=($'x\\n')", true, true},
      {"a[\"x\"]=y", "a[\"x\"]=", true, false},
      {"a['x']=y", "a['x']=", true, false},
      {"a=([\"x\"]=y)", "a=([\"x\"]=y)", true, false},
      {"a=([0]=\"$y\")", "a=([0]=\"$y\")", true, false},
      {"a=(${v:-\"q\"})", "a=(${v:-\"q\"})", true, false},
      {"a[${v:-\"q\"}]=x", "a[${v:-\"q\"}]=", true, false},
      {"a=(@(\"q\"|x))", "a=(@(\"q\"|x))", true, false},
      {"a+=(x 'y')", "a+=(x 'y')", true, false},
      {"declare -A a=([\"x\"]=y)", "a=([\"x\"]=y)", true, false},
      {"a=(x # comment\n\"y\")", "a=(x # comment\n\"y\")", true, false},
      {"a=(x\\ y \"z\")", "a=(x\\ y \"z\")", true, true},
      {"a[\"x\"]=(x\\ y)", "a[\"x\"]=(x\\ y)", true, true},
      {"a=(x # \"q\"\n y)", "a=(x # \"q\"\n y)", false, false},
      {"a=($(echo \"q\"))", "a=($(echo \"q\"))", false, false},
      {"a=(x\\ y)", "a=(x\\ y)", false, true},
      {"a=(\\\"x)", "a=(\\\"x)", false, true},
      {"a[0]=x", "a[0]=", false, false},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    const char *source = cases[i].source;
    if (!check_test_array_assignment_quote_metadata(
            source, cases[i].spelling, cases[i].quoted, cases[i].escaped)) {
      fprintf(stderr, "failed case: %s\n", source);
      return false;
    }
  }
  return true;
}

/* An established compound assignment does not become a subshell group
 * merely because its closing delimiter has not yet been received. */
static bool test_received_array_assignment_tokens(void) {
  static const struct {
    const char *prefix, *opener, *suffix;
    size_t depth;
    uint8_t kinds;
  } roles[] = {
      {"", "a=(", "", 0, 0},
      {"", "a+=(", "", 0, 0},
      {"", "a[0]=(", "", 0, 0},
      {"x=1 ", "a=(", "", 0, 0},
      {"declare -a ", "a=(", "", 0, 0},
      {"{ ", "a=(", "; }", 1, SHELL_GROUP_BRACE},
      {"if :; then ", "a=(", "; fi", 1, SHELL_GROUP_IF},
      {"case x in x) ", "a=(", ";; esac", 1, SHELL_GROUP_CASE},
  };
  static const struct {
    const char *body, *close;
    bool quoted, escaped;
  } bodies[] = {
      {"", ")", false, false},
      {"x", ")", false, false},
      {"x 'q'", ")", true, false},
      {"x \"q\"", ")", true, false},
      {"x \"q", "\")", true, false},
      {"x 'q", "')", true, false},
      {"x\\ y", ")", false, true},
      {"x \"a\\$", "\")", true, true},
      {"x $'a\\n'", ")", true, true},
      {"x \\\n y", ")", false, true},
      {"x # \"q\" \\\n y", ")", false, false},
      {"x # \"q\" \\", "\n)", false, false},
      {"x $(echo \"q\"", "))", false, false},
      {"x $(echo \\q)", ")", false, false},
      {"x <(echo \\q", "))", false, false},
      {"x $((1 + 2", ")))", false, false},
      {"x @(a|\"q\"", "))", true, false},
      {"[\"key\"]=x", ")", true, false},
  };
  bool ok = true;
  for (size_t r = 0; r < sizeof(roles) / sizeof(*roles); ++r) {
    for (size_t b = 0; b < sizeof(bodies) / sizeof(*bodies); ++b) {
      char source[256];
      snprintf(source, sizeof(source), "%s%s%s", roles[r].prefix,
               roles[r].opener, bodies[b].body);
      size_t start = strlen(roles[r].prefix), length = strlen(source);
      shell_tokenizer_state_t state;
      shell_token_t token;
      CHECK(shell_tokenizer_init(&state, source, length, NULL));
      size_t found = 0;
      bool correct = true;
      while (shell_tokenizer_next(&state, &token)) {
        if (token.position < start)
          continue;
        ++found;
        correct &= token.type == SHELL_TOKEN_ARRAY_ASSIGNMENT &&
                   token.start == source + start && token.position == start &&
                   token.length == length - start &&
                   token.group_depth == roles[r].depth &&
                   token.group_kinds == roles[r].kinds &&
                   token.is_quoted == bodies[b].quoted &&
                   token.is_escaped == bodies[b].escaped;
      }
      if (!correct || found != 1 || state.paren_depth || state.in_subshell) {
        fprintf(stderr, "misframed received array: %s\n", source);
        ok = false;
      }
      shell_limits_t strict = SHELL_LIMITS_DEFAULT;
      strict.strict_mode = true;
      shell_parse_result_t result;
      CHECK(shell_parse_fast(source, length, &strict, &result) != SHELL_OK);
      shell_command_t *commands = NULL;
      size_t count = 0;
      shell_tokenize_status_t status =
          shell_tokenize_commands(source, length, &commands, &count);
      shell_commands_free(commands, count);
      CHECK(status != SHELL_TOKENIZE_OK);

      /* Completing the received source confirms its array role; a nested
       * closer is not a replacement for the missing array delimiter. */
      snprintf(source + length, sizeof(source) - length, "%s%s",
               bodies[b].close, roles[r].suffix);
      CHECK(shell_tokenizer_init(&state, source, strlen(source), NULL));
      found = 0;
      while (shell_tokenizer_next(&state, &token)) {
        if (token.type != SHELL_TOKEN_ARRAY_ASSIGNMENT)
          continue;
        ++found;
        CHECK(token.position == start &&
              token.length == length - start + strlen(bodies[b].close) &&
              token.group_depth == roles[r].depth &&
              token.group_kinds == roles[r].kinds &&
              token.is_quoted == bodies[b].quoted &&
              token.is_escaped == bodies[b].escaped);
      }
      CHECK(found == 1);
    }
  }
  /* An ordinary argument and an assignment role blocked by a redirect do
   * not acquire compound-array ownership in the diagnostic iterator. */
  const char *const negative[] = {"echo a=(x", "a=1 >f b=(x"};
  for (size_t i = 0; i < sizeof(negative) / sizeof(*negative); ++i) {
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, negative[i], strlen(negative[i]), NULL));
    while (shell_tokenizer_next(&state, &token))
      CHECK(token.type != SHELL_TOKEN_ARRAY_ASSIGNMENT);
  }
  CHECK(ok);
  return true;
}

/* Loops keep lexical header words in flattened records. A compound's
 * timing context still reaches its body and its outer pipeline successors.
 * Select a unique ordinary word to check its record without prescribing
 * a new flattening convention for the loop header or done token. */
static bool check_test_loop_pipeline_modifiers(const char *source,
                                               const char *word,
                                               shell_pipeline_time_mode_t mode,
                                               uint32_t negations) {
  CHECK(round3_admission(source, true));
  shell_command_t *commands = NULL;
  size_t count = 0;
  CHECK(shell_tokenize_commands(source, strlen(source), &commands, &count) ==
        SHELL_TOKENIZE_OK);
  bool ok = true;
  size_t found = 0;
  for (size_t i = 0; i < count; ++i) {
    const shell_command_t *command = &commands[i];
    for (size_t j = 0; j < command->token_count; ++j) {
      const shell_token_t *token = &command->tokens[j];
      if (token->type != SHELL_TOKEN_COMMAND || token->length != strlen(word) ||
          memcmp(token->start, word, token->length))
        continue;
      ++found;
      ok &= command->pipeline_time_mode == mode &&
            command->pipeline_negation_count == negations &&
            command->pipeline_negated == ((negations & 1u) != 0);
    }
  }
  shell_commands_free(commands, count);
  CHECK(ok && found == 1);
  return true;
}

static bool test_loop_pipeline_modifiers(void) {
  static const struct {
    const char *source, *word;
    shell_pipeline_time_mode_t mode;
    uint32_t negations;
  } cases[] = {
      {"time -p while :; do body; done", "body", SHELL_PIPE_TIME_POSIX, 0},
      {"time -p until :; do body; done", "body", SHELL_PIPE_TIME_POSIX, 0},
      {"time for i in x; do body; done", "body", SHELL_PIPE_TIME_DEFAULT, 0},
      {"time -p for ((i=0;i<1;i++)); do body; done", "body",
       SHELL_PIPE_TIME_POSIX, 0},
      {"time -p select i in x; do body; done", "body", SHELL_PIPE_TIME_POSIX,
       0},
      {"time -p while :; do body; done | next", "next", SHELL_PIPE_TIME_POSIX,
       0},
      {"! while :; do body; done | next", "next", SHELL_PIPE_TIME_NONE, 1},
      {"! ! until :; do body; done | next", "next", SHELL_PIPE_TIME_NONE, 2},
      {"time -p first | while :; do body; done | next", "next",
       SHELL_PIPE_TIME_POSIX, 0},
      {"time -p while :; do time body; done | next", "next",
       SHELL_PIPE_TIME_POSIX, 0},
      {"! while :; do ! body | mid; done | next", "next", SHELL_PIPE_TIME_NONE,
       1},
      {"time -p while :; do time while :; do inner; done | mid; outer; done | "
       "next; later",
       "inner", SHELL_PIPE_TIME_DEFAULT, 0},
      {"time -p while :; do time while :; do inner; done | mid; outer; done | "
       "next; later",
       "mid", SHELL_PIPE_TIME_DEFAULT, 0},
      {"time -p while :; do time while :; do inner; done | mid; outer; done | "
       "next; later",
       "outer", SHELL_PIPE_TIME_POSIX, 0},
      {"time -p while (:) do body; done | next; later", "body",
       SHELL_PIPE_TIME_POSIX, 0},
      {"time -p while :; do if :; then body; fi; done; later", "body",
       SHELL_PIPE_TIME_POSIX, 0},
      {"time -p while :; do body; done >f | next", "next",
       SHELL_PIPE_TIME_POSIX, 0},
      {"time -p while :; do body <<E\nhi\nE\ndone | next", "body",
       SHELL_PIPE_TIME_POSIX, 0},
      {"time -p while :; do body; done; later", "later", SHELL_PIPE_TIME_NONE,
       0},
      {"! while :; do body; done | next; later", "body", SHELL_PIPE_TIME_NONE,
       0},
      {"! while :; do body; done | next; later", "later", SHELL_PIPE_TIME_NONE,
       0},
      {"time -p while :; do time body; done | next", "body",
       SHELL_PIPE_TIME_DEFAULT, 0},
      {"while :; do time -p body; done | next", "next", SHELL_PIPE_TIME_NONE,
       0},
      {"echo while time -p done | next", "next", SHELL_PIPE_TIME_NONE, 0},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    const char *source = cases[i].source;
    if (!check_test_loop_pipeline_modifiers(
            source, cases[i].word, cases[i].mode, cases[i].negations)) {
      fprintf(stderr, "failed case: %s\n", source);
      return false;
    }
  }
  return true;
}

/* Empty compound stages do not have a command record of their own. Keep a
 * background connector on the last retained member of that same pipeline,
 * without borrowing a record from another list or another nesting level. */
static bool empty_compound_pipeline_background(void) {
  static const struct {
    const char *source;
    size_t count;
    size_t background;
  } cases[] = {
      {"echo | case x in esac &", 1, 0},
      {"echo |& case x in esac &", 1, 0},
      {"echo | case x in esac | case y in esac &", 1, 0},
      {"echo | { case x in esac; } &", 1, 0},
      {"echo | ( case x in esac ) &", 1, 0},
      {"echo | if case x in esac; then case y in esac; fi &", 1, 0},
      {"echo | case x in a) ;; esac &", 1, 0},
      {"echo | case x in esac >file &", 1, 0},
      {"echo | case x in esac &\nnext", 2, 0},
      {"echo | { case x in esac; } | case y in esac &", 1, 0},
      {"echo | { inner | case x in esac & }", 2, 1},
      {"echo | case x in esac | next &", 2, 1},
      {"echo | case x in esac ; case y in esac &", 1, SIZE_MAX},
      {"echo | case x in esac\ncase y in esac &", 1, SIZE_MAX},
      {"echo; case x in esac &", 1, SIZE_MAX},
      {"echo | { case x in esac & }", 1, SIZE_MAX},
      {"echo | case x in esac", 1, SIZE_MAX},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status = shell_tokenize_commands(
        cases[i].source, strlen(cases[i].source), &commands, &count);
    bool ok = status == SHELL_TOKENIZE_OK && count == cases[i].count;
    for (size_t j = 0; j < count; ++j)
      ok &= commands[j].has_background == (j == cases[i].background);
    shell_commands_free(commands, count);
    if (!ok)
      fprintf(stderr, "wrong empty-compound pipeline background: %s\n",
              cases[i].source);
    CHECK(ok);
  }
  return true;
}

/* Conditional operands own lexical quoting and escapes, including their
 * grammar continuations but not comments or executable-child source. */
static bool round18_conditional_metadata(const char *source, bool quoted,
                                         bool escaped) {
  size_t length = strlen(source);
  CHECK(round3_admission(source, true));
  shell_tokenizer_state_t state;
  shell_token_t token;
  CHECK(shell_tokenizer_init(&state, source, length, NULL));
  CHECK(shell_tokenizer_next(&state, &token));
  CHECK(token.type == SHELL_TOKEN_CONDITIONAL_COMMAND && token.position == 0 &&
        token.length == length && token.is_quoted == quoted &&
        token.is_escaped == escaped);
  CHECK(!shell_tokenizer_next(&state, &token));
  shell_command_t *commands = NULL;
  size_t count = 0;
  CHECK(shell_tokenize_commands(source, length, &commands, &count) ==
        SHELL_TOKENIZE_OK);
  bool ok = count == 1 && commands[0].kind == SHELL_COMMAND_CONDITIONAL &&
            commands[0].token_count == 1;
  if (ok) {
    const shell_token_t *retained = &commands[0].tokens[0];
    ok = retained->type == SHELL_TOKEN_CONDITIONAL_COMMAND &&
         retained->position == 0 && retained->length == length &&
         retained->is_quoted == quoted && retained->is_escaped == escaped;
  }
  shell_commands_free(commands, count);
  CHECK(ok);
  return true;
}

/* Received conditionals own classified trivia even before their closing
 * delimiter is available. Preserve the same lexical metadata in both APIs. */
static bool received_conditional_trivia_metadata(void) {
  static const struct {
    const char *source;
    bool quoted, escaped;
  } cases[] = {
      {"[[ \\\n", false, true},
      {"[[ x \\\n", false, true},
      {"[[ -n \\\n", false, true},
      {"[[ x == \\\n", false, true},
      {"[[ x && \\\n", false, true},
      {"[[ x || \\\n", false, true},
      {"[[ ! \\\n", false, true},
      {"[[ ( \\\n", false, true},
      {"[[ x && ( \\\n", false, true},
      {"[[ x == y && \\\n", false, true},
      {"[[ x && y \\\n", false, true},
      {"[[ x && # \\\n \\\n", false, true},
      {"[[ 'x' \\\n", true, true},
      {"[[ x && # \\\n", false, false},
      {"[[ x && $(echo \\\n", false, false},
      {"[[ x == 'a\\b'", true, false},
      {"[[ x && $(echo \\\n) ", false, false},
      {"[[ x && $((1 \\\n", false, false},
      {"[[ x && <(echo \\\n", false, false},
      {"[[ x &\\\n", false, true},
      {"[[ x |\\\n", false, true},
      {"[[ x ]\\\n", false, true},
      {"[[ x -\\\n", false, true},
      {"[[ x -e\\\n", false, true},
      {"[[ x !\\\n", false, true},
      {"[[ ( x ) &\\\n", false, true},
      {"[[ ( x &\\\n", false, true},
      {"[[ x && y ]\\\n", false, true},
      {"[[ x && y", false, false},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, length, NULL));
    CHECK(shell_tokenizer_next(&state, &token));
    bool raw_ok = token.type == SHELL_TOKEN_CONDITIONAL_COMMAND &&
                  token.position == 0 && token.length == length &&
                  token.is_quoted == cases[i].quoted &&
                  token.is_escaped == cases[i].escaped &&
                  state.in_conditional && !state.conditional_invalid;
    if (!raw_ok)
      fprintf(stderr, "wrong received conditional metadata: %s\n", source);
    CHECK(raw_ok);
    CHECK(!shell_tokenizer_next(&state, &token));
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status =
        shell_tokenize_commands(source, length, &commands, &count);
    bool ok = status == SHELL_TOKENIZE_OK && count == 1 &&
              commands[0].kind == SHELL_COMMAND_CONDITIONAL &&
              commands[0].token_count == 1;
    if (ok) {
      const shell_token_t *retained = &commands[0].tokens[0];
      ok = retained->type == SHELL_TOKEN_CONDITIONAL_COMMAND &&
           retained->position == 0 && retained->length == length &&
           retained->is_quoted == cases[i].quoted &&
           retained->is_escaped == cases[i].escaped;
    }
    shell_commands_free(commands, count);
    if (!ok)
      fprintf(stderr, "wrong retained conditional metadata: %s\n", source);
    CHECK(ok);
  }
  return true;
}

static bool received_conditional_operator_frontier(void) {
  static const char *const cases[] = {
      "[[ x &\\\n",     "[[ x |\\\n",   "[[ x ]\\\n",
      "[[ x -\\\n",     "[[ x -e\\\n",  "[[ x !\\\n",
      "[[ ( x ) &\\\n", "[[ ( x &\\\n", "[[ x && y ]\\\n",
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    size_t classified_end = 0;
    size_t length = strlen(cases[i]);
    shell_conditional_t condition =
        shell_conditional_parse_prefix(cases[i], length, 0, &classified_end);
    CHECK(condition.frame == SHELL_CONDITIONAL_INCOMPLETE);
    CHECK(classified_end == length);
  }
  /* Never extend the classified frontier into an arbitrary unsupported
   * tail simply because the diagnostic token owns that tail. */
  static const char unclassified[] = "[[ x =~ (a\\\n";
  size_t end = 0;
  shell_conditional_t condition = shell_conditional_parse_prefix(
      unclassified, sizeof(unclassified) - 1, 0, &end);
  CHECK(condition.frame == SHELL_CONDITIONAL_UNSUPPORTED);
  CHECK(end < sizeof(unclassified) - 1);
  return true;
}

static bool round18_conditional_single_quote(void) {
  return round18_conditional_metadata("[[ 'x' ]]", true, false);
}

static bool round18_conditional_unary_double_quote(void) {
  return round18_conditional_metadata("[[ -n \"x\" ]]", true, false);
}

static bool round18_conditional_ansi_quote(void) {
  return round18_conditional_metadata("[[ -z $'x\\n' ]]", true, true);
}

static bool round18_conditional_file_operand(void) {
  return round18_conditional_metadata("[[ -e 'f' ]]", true, false);
}

static bool round18_conditional_variable_name(void) {
  return round18_conditional_metadata("[[ -v \"var\" ]]", true, false);
}

static bool round18_conditional_terminal_operand(void) {
  return round18_conditional_metadata("[[ -t \"1\" ]]", true, false);
}

static bool round18_conditional_left_comparison(void) {
  return round18_conditional_metadata("[[ \"x\" == y ]]", true, false);
}

static bool round18_conditional_right_comparison(void) {
  return round18_conditional_metadata("[[ x != 'y' ]]", true, false);
}

static bool round18_conditional_numeric_operand(void) {
  return round18_conditional_metadata("[[ \"1\" -eq 1 ]]", true, false);
}

static bool round18_conditional_file_comparison(void) {
  return round18_conditional_metadata("[[ a -nt \"b\" ]]", true, false);
}

static bool round18_conditional_quoted_pattern_member(void) {
  return round18_conditional_metadata("[[ x == a\"b\"* ]]", true, false);
}

static bool round18_conditional_extglob_member(void) {
  return round18_conditional_metadata("[[ x == @(a|\"b\") ]]", true, false);
}

static bool round18_conditional_regex_operand(void) {
  return round18_conditional_metadata("[[ x =~ \"a\" ]]", true, false);
}

static bool round18_conditional_parameter_operand(void) {
  return round18_conditional_metadata("[[ -n ${x:-\"q\"} ]]", true, false);
}

static bool round18_conditional_parameter_escape(void) {
  return round18_conditional_metadata("[[ -n ${x:-x\\ y} ]]", false, true);
}

static bool round18_conditional_escaped_space(void) {
  return round18_conditional_metadata("[[ -n x\\ y ]]", false, true);
}

static bool round18_conditional_escaped_pattern(void) {
  return round18_conditional_metadata("[[ x == \\* ]]", false, true);
}

static bool round18_conditional_quoted_escape(void) {
  return round18_conditional_metadata("[[ -n \"x\\$y\" ]]", true, true);
}

static bool round18_conditional_boolean_group(void) {
  return round18_conditional_metadata("[[ ! ( -n x && -z \"y\" ) ]]", true,
                                      false);
}

static bool round18_conditional_boolean_group_escape(void) {
  return round18_conditional_metadata("[[ -n x || ( -n y && -n \\*) ]]", false,
                                      true);
}

static bool round18_conditional_literal_backslash(void) {
  return round18_conditional_metadata("[[ -n 'a\\b' ]]", true, false);
}

static bool round18_conditional_trailing_continuation(void) {
  return round18_conditional_metadata("[[ -n x \\\n ]]", false, true);
}

static bool round18_conditional_unary_continuation(void) {
  return round18_conditional_metadata("[[ -\\\nn x ]]", false, true);
}

static bool round18_conditional_comparison_continuation(void) {
  return round18_conditional_metadata("[[ x =\\\n= y ]]", false, true);
}

static bool round18_conditional_boolean_continuation(void) {
  return round18_conditional_metadata("[[ x &\\\n& y ]]", false, true);
}

static bool round18_conditional_boolean_trivia(void) {
  return round18_conditional_metadata("[[ x || \\\n y ]]", false, true);
}

static bool round18_conditional_leading_trivia(void) {
  return round18_conditional_metadata("[[ \\\n -n x ]]", false, true);
}

static bool round18_operand_group(void) {
  return check_case_lexical_features(
      "[[ -n $@(a) ]]", SHELL_FEAT_CONDITIONALS | SHELL_FEAT_VARS,
      SHELL_FEAT_GROUP | SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND |
          SHELL_FEAT_HEREDOC | SHELL_FEAT_HERESTRING |
          SHELL_FEAT_COMBINED_REDIRECT | SHELL_FEAT_NAMED_FD,
      0, 0);
}

static bool round18_operand_pipeline(void) {
  return check_case_lexical_features(
      "[[ -n $@(a|b) ]]", SHELL_FEAT_CONDITIONALS | SHELL_FEAT_VARS,
      SHELL_FEAT_GROUP | SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND |
          SHELL_FEAT_HEREDOC | SHELL_FEAT_HERESTRING |
          SHELL_FEAT_COMBINED_REDIRECT | SHELL_FEAT_NAMED_FD,
      0, 0);
}

static bool round18_operand_background(void) {
  return check_case_lexical_features(
      "[[ -n $@(a&b) ]]", SHELL_FEAT_CONDITIONALS | SHELL_FEAT_VARS,
      SHELL_FEAT_GROUP | SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND |
          SHELL_FEAT_HEREDOC | SHELL_FEAT_HERESTRING |
          SHELL_FEAT_COMBINED_REDIRECT | SHELL_FEAT_NAMED_FD,
      0, 0);
}

static bool round18_operand_heredoc(void) {
  return check_case_lexical_features(
      "[[ -n $@(a<<b) ]]", SHELL_FEAT_CONDITIONALS | SHELL_FEAT_VARS,
      SHELL_FEAT_GROUP | SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND |
          SHELL_FEAT_HEREDOC | SHELL_FEAT_HERESTRING |
          SHELL_FEAT_COMBINED_REDIRECT | SHELL_FEAT_NAMED_FD,
      0, 0);
}

static bool round18_operand_herestring(void) {
  return check_case_lexical_features(
      "[[ -n $@(a<<<b) ]]", SHELL_FEAT_CONDITIONALS | SHELL_FEAT_VARS,
      SHELL_FEAT_GROUP | SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND |
          SHELL_FEAT_HEREDOC | SHELL_FEAT_HERESTRING |
          SHELL_FEAT_COMBINED_REDIRECT | SHELL_FEAT_NAMED_FD,
      0, 0);
}

static bool round18_operand_combined_redirect(void) {
  return check_case_lexical_features(
      "[[ -n $@(a&>b) ]]", SHELL_FEAT_CONDITIONALS | SHELL_FEAT_VARS,
      SHELL_FEAT_GROUP | SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND |
          SHELL_FEAT_HEREDOC | SHELL_FEAT_HERESTRING |
          SHELL_FEAT_COMBINED_REDIRECT | SHELL_FEAT_NAMED_FD,
      0, 0);
}

static bool round18_operand_combined_append(void) {
  return check_case_lexical_features(
      "[[ -n $@(a&>>b) ]]", SHELL_FEAT_CONDITIONALS | SHELL_FEAT_VARS,
      SHELL_FEAT_GROUP | SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND |
          SHELL_FEAT_HEREDOC | SHELL_FEAT_HERESTRING |
          SHELL_FEAT_COMBINED_REDIRECT | SHELL_FEAT_NAMED_FD,
      0, 0);
}

static bool round18_operand_star_parameter(void) {
  return check_case_lexical_features(
      "[[ -n $*(a|b) ]]", SHELL_FEAT_CONDITIONALS | SHELL_FEAT_VARS,
      SHELL_FEAT_GROUP | SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND |
          SHELL_FEAT_HEREDOC | SHELL_FEAT_HERESTRING |
          SHELL_FEAT_COMBINED_REDIRECT | SHELL_FEAT_NAMED_FD,
      0, 0);
}

static bool round18_operand_status_parameter(void) {
  return check_case_lexical_features(
      "[[ -n $?(a&b) ]]", SHELL_FEAT_CONDITIONALS | SHELL_FEAT_VARS,
      SHELL_FEAT_GROUP | SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND |
          SHELL_FEAT_HEREDOC | SHELL_FEAT_HERESTRING |
          SHELL_FEAT_COMBINED_REDIRECT | SHELL_FEAT_NAMED_FD,
      0, 0);
}

static bool round18_operand_pid_parameter(void) {
  return check_case_lexical_features(
      "[[ -n $!(a|b) ]]", SHELL_FEAT_CONDITIONALS | SHELL_FEAT_VARS,
      SHELL_FEAT_GROUP | SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND |
          SHELL_FEAT_HEREDOC | SHELL_FEAT_HERESTRING |
          SHELL_FEAT_COMBINED_REDIRECT | SHELL_FEAT_NAMED_FD,
      0, 0);
}

static bool round18_operand_continued_parameter(void) {
  return check_case_lexical_features(
      "[[ -n $\\\n@(a|b) ]]", SHELL_FEAT_CONDITIONALS | SHELL_FEAT_VARS,
      SHELL_FEAT_GROUP | SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND |
          SHELL_FEAT_HEREDOC | SHELL_FEAT_HERESTRING |
          SHELL_FEAT_COMBINED_REDIRECT | SHELL_FEAT_NAMED_FD,
      0, 0);
}

static bool round18_operand_quoted_child(void) {
  return check_case_lexical_features(
      "[[ -n $@(a$(echo \"q\")) ]]",
      SHELL_FEAT_CONDITIONALS | SHELL_FEAT_VARS | SHELL_FEAT_SUBSHELL,
      SHELL_FEAT_GROUP | SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND |
          SHELL_FEAT_HEREDOC | SHELL_FEAT_HERESTRING |
          SHELL_FEAT_COMBINED_REDIRECT | SHELL_FEAT_NAMED_FD,
      0, 0);
}

static bool round18_operand_nested_glob(void) {
  return check_case_lexical_features(
      "[[ -n $@(a$(echo *)) ]]",
      SHELL_FEAT_CONDITIONALS | SHELL_FEAT_VARS | SHELL_FEAT_SUBSHELL |
          SHELL_FEAT_GLOBS,
      SHELL_FEAT_GROUP | SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND |
          SHELL_FEAT_HEREDOC | SHELL_FEAT_HERESTRING |
          SHELL_FEAT_COMBINED_REDIRECT | SHELL_FEAT_NAMED_FD,
      1, 0);
}

static bool round18_operand_equality(void) {
  return check_case_lexical_features(
      "[[ x == $@(a|b) ]]", SHELL_FEAT_CONDITIONALS | SHELL_FEAT_VARS,
      SHELL_FEAT_GROUP | SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND |
          SHELL_FEAT_HEREDOC | SHELL_FEAT_HERESTRING |
          SHELL_FEAT_COMBINED_REDIRECT | SHELL_FEAT_NAMED_FD,
      -1, 0);
}

static bool round18_operand_inequality(void) {
  return check_case_lexical_features(
      "[[ x != $@(a&b) ]]", SHELL_FEAT_CONDITIONALS | SHELL_FEAT_VARS,
      SHELL_FEAT_GROUP | SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND |
          SHELL_FEAT_HEREDOC | SHELL_FEAT_HERESTRING |
          SHELL_FEAT_COMBINED_REDIRECT | SHELL_FEAT_NAMED_FD,
      -1, 0);
}

static bool round18_operand_nested_command(void) {
  return check_case_lexical_features(
      "echo $([[ -n $@(a|b) ]])",
      SHELL_FEAT_CONDITIONALS | SHELL_FEAT_VARS | SHELL_FEAT_SUBSHELL,
      SHELL_FEAT_GROUP | SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND |
          SHELL_FEAT_HEREDOC | SHELL_FEAT_HERESTRING |
          SHELL_FEAT_COMBINED_REDIRECT | SHELL_FEAT_NAMED_FD,
      0, 0);
}

static bool round18_operand_nested_process(void) {
  return check_case_lexical_features(
      "echo <([[ -n $@(a&b) ]])",
      SHELL_FEAT_CONDITIONALS | SHELL_FEAT_VARS | SHELL_FEAT_PROCESS_SUB,
      SHELL_FEAT_GROUP | SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND |
          SHELL_FEAT_HEREDOC | SHELL_FEAT_HERESTRING |
          SHELL_FEAT_COMBINED_REDIRECT | SHELL_FEAT_NAMED_FD,
      0, 0);
}

static bool round18_operand_nested_quoted(void) {
  return check_case_lexical_features(
      "echo \"$([[ -n $@(a<<b) ]])\"",
      SHELL_FEAT_CONDITIONALS | SHELL_FEAT_VARS | SHELL_FEAT_SUBSHELL,
      SHELL_FEAT_GROUP | SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND |
          SHELL_FEAT_HEREDOC | SHELL_FEAT_HERESTRING |
          SHELL_FEAT_COMBINED_REDIRECT | SHELL_FEAT_NAMED_FD,
      0, 0);
}

static bool round18_operand_nested_parameter(void) {
  return check_case_lexical_features(
      "echo ${x:-$([[ -n $@(a&>b) ]])}",
      SHELL_FEAT_CONDITIONALS | SHELL_FEAT_VARS | SHELL_FEAT_SUBSHELL,
      SHELL_FEAT_GROUP | SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND |
          SHELL_FEAT_HEREDOC | SHELL_FEAT_HERESTRING |
          SHELL_FEAT_COMBINED_REDIRECT | SHELL_FEAT_NAMED_FD,
      0, 0);
}

static bool round18_operand_selector_pipe(void) {
  return check_case_lexical_features(
      "case $@(a|b) in x) :;; esac",
      SHELL_FEAT_CASE | SHELL_FEAT_VARS | SHELL_FEAT_GROUP,
      SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND | SHELL_FEAT_HEREDOC |
          SHELL_FEAT_HERESTRING | SHELL_FEAT_COMBINED_REDIRECT |
          SHELL_FEAT_NAMED_FD,
      -1, -1);
}

static bool round18_operand_selector_background(void) {
  return check_case_lexical_features(
      "case $@(a&b) in x) :;; esac",
      SHELL_FEAT_CASE | SHELL_FEAT_VARS | SHELL_FEAT_GROUP,
      SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND | SHELL_FEAT_HEREDOC |
          SHELL_FEAT_HERESTRING | SHELL_FEAT_COMBINED_REDIRECT |
          SHELL_FEAT_NAMED_FD,
      -1, -1);
}

static bool round18_operand_selector_document(void) {
  return check_case_lexical_features(
      "case $@(a<<b) in x) :;; esac",
      SHELL_FEAT_CASE | SHELL_FEAT_VARS | SHELL_FEAT_GROUP,
      SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND | SHELL_FEAT_HEREDOC |
          SHELL_FEAT_HERESTRING | SHELL_FEAT_COMBINED_REDIRECT |
          SHELL_FEAT_NAMED_FD,
      -1, -1);
}

static bool round18_operand_selector_here_string(void) {
  return check_case_lexical_features(
      "case $@(a<<<b) in x) :;; esac",
      SHELL_FEAT_CASE | SHELL_FEAT_VARS | SHELL_FEAT_GROUP,
      SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND | SHELL_FEAT_HEREDOC |
          SHELL_FEAT_HERESTRING | SHELL_FEAT_COMBINED_REDIRECT |
          SHELL_FEAT_NAMED_FD,
      -1, -1);
}

static bool round18_operand_selector_combined(void) {
  return check_case_lexical_features(
      "case $@(a&>b) in x) :;; esac",
      SHELL_FEAT_CASE | SHELL_FEAT_VARS | SHELL_FEAT_GROUP,
      SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND | SHELL_FEAT_HEREDOC |
          SHELL_FEAT_HERESTRING | SHELL_FEAT_COMBINED_REDIRECT |
          SHELL_FEAT_NAMED_FD,
      -1, -1);
}

static bool round18_operand_controls(void) {
  CHECK(round18_conditional_metadata("[[ -n $(echo \"q\") ]]", false, false));
  CHECK(round18_conditional_metadata("[[ -n $(echo x\\ y) ]]", false, false));
  CHECK(round18_conditional_metadata("[[ -n x && # \" \\\n -n y ]]", false,
                                     false));
  CHECK(check_case_lexical_features(
      "[[ -n @($(echo x|cat)) ]]",
      SHELL_FEAT_CONDITIONALS | SHELL_FEAT_SUBSHELL | SHELL_FEAT_PIPELINE,
      SHELL_FEAT_GROUP | SHELL_FEAT_BACKGROUND, 0, 0));
  CHECK(check_case_lexical_features(
      "[[ -n @($((x+1))) ]]",
      SHELL_FEAT_CONDITIONALS | SHELL_FEAT_ARITH | SHELL_FEAT_VARS,
      SHELL_FEAT_GROUP | SHELL_FEAT_PIPELINE | SHELL_FEAT_BACKGROUND, 0, 0));
  CHECK(check_case_lexical_features(
      "[[ -n @(a|b) ]]", SHELL_FEAT_CONDITIONALS | SHELL_FEAT_EXTGLOB,
      SHELL_FEAT_GROUP | SHELL_FEAT_PIPELINE, 0, 0));
  CHECK(check_case_lexical_features(
      "[[ x == @(a|b) ]]", SHELL_FEAT_CONDITIONALS | SHELL_FEAT_EXTGLOB,
      SHELL_FEAT_GROUP | SHELL_FEAT_PIPELINE, 1, 0));
  return true;
}

/* The public iterator exposes case words that the allocating tokenizer
 * intentionally omits. Word-owned punctuation must not create operators or
 * mutate the deferred-document queue, even when the word is semantically
 * unsupported by draft analysis. */
/* A complete earlier primary may be semantically unsupported while still
 * establishing its lexical operand boundary. It cannot conceal an actual
 * grammar error established by a later primary or closing token. */
static bool round19_invalid_conditional(const char *source) {
  size_t length = strlen(source);
  shell_tokenizer_state_t state;
  shell_token_t token;
  CHECK(shell_tokenizer_init(&state, source, length, NULL));
  CHECK(shell_tokenizer_next(&state, &token));
  CHECK(token.type == SHELL_TOKEN_CONDITIONAL_COMMAND &&
        state.conditional_invalid && !state.in_conditional);
  CHECK(shell_parse_draft(source, length, NULL, &draft) ==
        SHELL_SOURCE_INVALID);
  CHECK(shell_tokenizer_syntax_status(source, length, true) == SHELL_EPARSE);
  CHECK(shell_tokenizer_syntax_status(source, length, false) == SHELL_EPARSE);
  return true;
}

static bool round19_condition_extra_word(void) {
  return round19_invalid_conditional("[[ x == *[z-a-b?]* && x y ]]");
}

static bool round19_condition_semicolon(void) {
  return round19_invalid_conditional("[[ x == *[z-a-b?]* && x ; ]]");
}

static bool round19_condition_ampersand(void) {
  return round19_invalid_conditional("[[ x == *[z-a-b?]* && x & ]]");
}

static bool round19_condition_extra_closer(void) {
  return round19_invalid_conditional("[[ x == *[z-a-b?]* && x ) ]]");
}

static bool round19_condition_missing_group_closer(void) {
  return round19_invalid_conditional("[[ x == *[z-a-b?]* && ( x ]]");
}

static bool round19_condition_group_extra_word(void) {
  return round19_invalid_conditional("[[ x == *[z-a-b?]* && ( x y ) ]]");
}

static bool round19_condition_group_boolean_closer(void) {
  return round19_invalid_conditional("[[ x == *[z-a-b?]* && ( x || y ]]");
}

static bool round19_condition_orphan_pipe(void) {
  return round19_invalid_conditional("[[ x == *[z-a-b?]* && | ]]");
}

static bool round19_condition_orphan_semicolon(void) {
  return round19_invalid_conditional("[[ x == *[z-a-b?]* && x && ; ]]");
}

static bool round19_condition_comparison_extra_word(void) {
  return round19_invalid_conditional("[[ x == *[z-a-b?]* && x == y z ]]");
}

static bool round19_condition_nested_group_closer(void) {
  return round19_invalid_conditional("[[ x == *[z-a-b?]* && x && ( y ]]");
}

static bool round19_condition_orphan_closer(void) {
  return round19_invalid_conditional("[[ x == *[z-a-b?]* && x || ) ]]");
}

static bool round19_condition_negated_orphan_closer(void) {
  return round19_invalid_conditional("[[ x == *[z-a-b?]* && x && ! ) ]]");
}

static bool round19_condition_numeric_extra_word(void) {
  return round19_invalid_conditional("[[ x == *[z-a-b?]* && x && x -eq y z ]]");
}

static bool round19_controls(void) {
  /* Do not expand the semantic support boundary of ordinary command words. */
  const char *ordinary = "echo $@(a|b)";
  CHECK(shell_parse_draft(ordinary, strlen(ordinary), NULL, &draft) ==
        SHELL_SOURCE_UNSUPPORTED);
  const char *valid = "[[ x == *[z-a-b?]* && -n y ]]";
  shell_tokenizer_state_t state;
  shell_token_t token;
  CHECK(shell_tokenizer_init(&state, valid, strlen(valid), NULL));
  CHECK(shell_tokenizer_next(&state, &token) && !state.conditional_invalid);
  CHECK(shell_tokenizer_syntax_status(valid, strlen(valid), true) == SHELL_OK);
  CHECK(shell_parse_draft(valid, strlen(valid), NULL, &draft) ==
        SHELL_SOURCE_UNSUPPORTED);
  const char *incomplete = "[[ x == *[z-a-b?]* &&";
  CHECK(shell_parse_draft(incomplete, strlen(incomplete), NULL, &draft) ==
        SHELL_SOURCE_UNSUPPORTED);
  const char *bracket = "[[ x == *[a?]* && -n y ]]";
  CHECK(shell_parse_draft(bracket, strlen(bracket), NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  bracket = "[[ x == *[a?]* &&";
  CHECK(shell_parse_draft(bracket, strlen(bracket), NULL, &draft) ==
        SHELL_SOURCE_INCOMPLETE);
  CHECK(round19_invalid_conditional("[[ x == *[a?]* && x y ]]"));
  const char *question = "[[ x == a?* && -n y ]]";
  CHECK(shell_parse_draft(question, strlen(question), NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  question = "[[ x == a?* &&";
  CHECK(shell_parse_draft(question, strlen(question), NULL, &draft) ==
        SHELL_SOURCE_INCOMPLETE);
  question = "[[ x == *a?* && -n y ]]";
  CHECK(shell_parse_draft(question, strlen(question), NULL, &draft) ==
        SHELL_SOURCE_COMPLETE);
  question = "[[ x == *a?* &&";
  CHECK(shell_parse_draft(question, strlen(question), NULL, &draft) ==
        SHELL_SOURCE_INCOMPLETE);
  CHECK(round19_invalid_conditional("[[ x == *a?* && x y ]]"));
  CHECK(round19_invalid_conditional("[[ x == *a?* || ) ]]"));
  CHECK(round19_invalid_conditional("[[ x == a? && x y ]]"));
  CHECK(round19_invalid_conditional("[[ x == a?* && x y ]]"));
  CHECK(round19_invalid_conditional("[[ x == a?* || ) ]]"));
  const char *child = "case $@(a$(|)) in x) :;; esac";
  CHECK(shell_tokenizer_syntax_status(child, strlen(child), true) ==
        SHELL_EPARSE);
  return true;
}

/* Deferred documents are opaque data even when a compound's required
 * grammar list begins after the declaration-line LF. Test both directions:
 * data must neither satisfy nor obstruct a required grammar element. */
static bool test_control_lists_after_pending_heredocs(void) {
  static const struct {
    const char *prefix, *documents;
  } prefixes[] = {
      {"cat <<E; ", "E\n"},
      {"cat <<E && ", "E\n"},
      {"cat <<'E'; cat <<-F; ", "E\n\tsecond document\n\tF\n"},
  };
  static const struct {
    const char *header, *valid, *invalid;
    const char *valid_data, *invalid_data;
  } lists[] = {
      {"f()", "{ :; }", "echo bad", "ordinary data", "{ :; }"},
      {"f ( )", "( : )", "echo bad", "ordinary data", "( : )"},
      {"function f", "if :; then :; fi", "echo bad", "ordinary data", "{ :; }"},
      {"function f()", "case x in x) :;; esac", "a=1", "ordinary data",
       "{ :; }"},
      {"while", ":; do :; done", "do :; done", ";", "body"},
      {"until", ":; do :; done", "do :; done", ";", "body"},
      {"while :; do", ":; done", "done", ";", "body"},
      {"until :; do", ":; done", "done", ";", "body"},
      {"for i in x; do", ":; done", "done", ";", "body"},
      {"for ((;;)); do", ":; done", "done", ";", "body"},
      {"select i in x; do", ":; done", "done", ";", "body"},
      {"coproc {", ":; }", "}", ";", "body"},
      {"coproc (", ": )", ")", ")", "body"},
      {"coproc C {", ":; }", "}", "}", "body"},
      {"coproc C (", ": )", ")", ";", "body"},
  };
  static const char *const separators[] = {"\n", " # comment\n", " \\\n\n"};
  bool ok = true;
  for (size_t p = 0; p < sizeof(prefixes) / sizeof(*prefixes); ++p) {
    for (size_t i = 0; i < sizeof(lists) / sizeof(*lists); ++i) {
      for (size_t j = 0; j < sizeof(separators) / sizeof(*separators); ++j) {
        for (unsigned v = 0; v < 2; ++v) {
          char source[512];
          int n = snprintf(source, sizeof(source), "%s%s%s%s\n%s%s\n",
                           prefixes[p].prefix, lists[i].header, separators[j],
                           v ? lists[i].valid_data : lists[i].invalid_data,
                           prefixes[p].documents,
                           v ? lists[i].valid : lists[i].invalid);
          CHECK(n > 0 && (size_t)n < sizeof(source));
          ok &= round3_admission(source, v != 0);
        }
      }
    }
  }
  /* A body before the document-release LF must still be inspected, and
   * empty lists must remain invalid without pending documents. */
  ok &= round3_admission("cat <<E; f() { :; }\nordinary data\nE\n", true);
  ok &= round3_admission("cat <<E; f() echo bad\n{ :; }\nE\n", false);
  ok &= round3_admission("cat <<E; while :; do :; done\n;\nE\n", true);
  ok &= round3_admission("cat <<E; coproc { :; }\n;\nE\n", true);
  ok &= round3_admission("while :; do done\n", false);
  ok &= round3_admission("f() echo bad\n", false);
  ok &= round3_admission("coproc { }\n", false);
  return ok;
}

static bool round19_case_after_document(void) {
  /* A genuine deferred document must still be skipped before a following case.
   */
  const char *document =
      "cat <<E\nbody\nE\ncase $@(a<<b) in x) :;; esac\necho tail";
  shell_tokenizer_state_t state;
  shell_token_t token;
  CHECK(shell_tokenizer_init(&state, document, strlen(document), NULL));
  unsigned docs = 0;
  bool saw_tail = false;
  while (shell_tokenizer_next(&state, &token)) {
    docs += token.type == SHELL_TOKEN_HEREDOC;
    saw_tail |= token.length == 4 && memcmp(token.start, "tail", 4) == 0;
  }
  CHECK(docs == 1 && saw_tail && !state.heredoc_error);
  return true;
}

/* Closing a nonempty compound must use its last retained body record even
 * when a trailing, empty nested compound occupied the prospective slot. */
static bool test_compound_tail_after_empty_body(void) {
  static const struct {
    const char *source, *tail;
    size_t count, owner;
    shell_pipe_mode_t pipe;
    bool background, variables, subshells;
  } cases[] = {
      {"{ echo; case x in esac; }", "", 1, 0, SHELL_PIPE_MODE_NONE, false,
       false, false},
      {"{ echo; case x in esac; } >out", ">out", 1, 0, SHELL_PIPE_MODE_NONE,
       false, false, false},
      {"(echo; case x in esac) >out", ">out", 1, 0, SHELL_PIPE_MODE_NONE, false,
       false, false},
      {"if echo; then case x in esac; fi >out", ">out", 1, 0,
       SHELL_PIPE_MODE_NONE, false, false, false},
      {"{ first; echo; case x in esac; } >out", ">out", 2, 1,
       SHELL_PIPE_MODE_NONE, false, false, false},
      {"{ echo; { case x in esac; }; } >out", ">out", 1, 0,
       SHELL_PIPE_MODE_NONE, false, false, false},
      {"{ echo; case x in esac; } | next", "|", 2, 0, SHELL_PIPE_MODE_STDOUT,
       false, false, false},
      {"{ echo; case x in esac; } |& next", "|&", 2, 0,
       SHELL_PIPE_MODE_STDOUT_AND_STDERR, false, false, false},
      {"{ echo; case x in esac; } & next", "&", 2, 0, SHELL_PIPE_MODE_NONE,
       true, false, false},
      {"{ echo; case x in esac; } >$value", ">$value", 1, 0,
       SHELL_PIPE_MODE_NONE, false, true, false},
      {"{ echo; case x in esac; } >$(name); next", ">$(name)", 2, 0,
       SHELL_PIPE_MODE_NONE, false, false, true},
      {"{ echo; case x in esac; } <<E\n$var\nE\n", "<<E", 1, 0,
       SHELL_PIPE_MODE_NONE, false, true, false},
      {"{ echo; case x in esac; }\nnext", "", 2, 0, SHELL_PIPE_MODE_NONE, false,
       false, false},
      {"{ echo a b c d e f g h i j k l m n; case x in esac; } >out", ">out", 1,
       0, SHELL_PIPE_MODE_NONE, false, false, false},
      {"{ echo a b c d e f g h i j k l m n o p q r s t; "
       "case x in esac; } >out",
       ">out", 1, 0, SHELL_PIPE_MODE_NONE, false, false, false},
      /* Case-owned redirects remain structural, even with a nonempty arm. */
      {"case x in a) echo; case x in esac;; esac >out", "", 1, 0,
       SHELL_PIPE_MODE_NONE, false, false, false},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    const char *source = cases[i].source;
    const size_t length = strlen(source);
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(round3_admission(source, true));
    CHECK(shell_tokenize_commands(source, length, &commands, &count) ==
          SHELL_TOKENIZE_OK);
    bool ok = count == cases[i].count;
    if (ok) {
      const shell_command_t *owner = &commands[cases[i].owner];
      ok = owner->ends_group && owner->has_groups &&
           owner->pipe_output_mode == cases[i].pipe &&
           owner->has_background == cases[i].background &&
           owner->has_variables == cases[i].variables &&
           owner->has_subshells == cases[i].subshells;
      size_t tail_length = strlen(cases[i].tail);
      if (tail_length) {
        const char *tail = strstr(source, cases[i].tail);
        size_t next = (size_t)(tail - source);
        for (size_t j = 0; j < owner->token_count; ++j)
          if (owner->tokens[j].position == next)
            next += owner->tokens[j].length;
        ok &= next >= (size_t)(tail - source) + tail_length;
      } else {
        for (size_t j = 0; j < owner->token_count; ++j)
          ok &= !shell_token_type_is_redirection(owner->tokens[j].type);
      }
      size_t previous = 0;
      for (size_t j = 0; j < count; ++j) {
        const shell_command_t *record = &commands[j];
        ok &= record->token_count != 0 && record->start_pos >= previous &&
              record->end_pos <= length;
        previous = record->start_pos;
        for (size_t k = 0; k < record->token_count; ++k) {
          const shell_token_t *token = &record->tokens[k];
          ok &= token->position >= previous &&
                token->position <= record->end_pos &&
                token->length <= record->end_pos - token->position &&
                token->start == source + token->position;
          previous = token->position + token->length;
        }
        previous = record->end_pos;
        if (j != cases[i].owner)
          ok &= record->pipe_output_mode == SHELL_PIPE_MODE_NONE &&
                !record->has_background && !record->has_variables &&
                !record->has_subshells;
      }
    }
    shell_commands_free(commands, count);
    if (!ok) {
      fprintf(stderr, "lost or misplaced compound tail: %s\n", source);
      return false;
    }
  }
  /* A wholly empty compound has no body record to reclaim. */
  static const char empty[] = "{ case x in esac; } >out";
  shell_command_t *commands = NULL;
  size_t count = 0;
  CHECK(shell_tokenize_commands(empty, sizeof(empty) - 1, &commands, &count) ==
        SHELL_TOKENIZE_OK);
  bool ok = count == 0 && commands == NULL;
  shell_commands_free(commands, count);
  CHECK(ok);
  static const char unrelated[] = "echo; { case x in esac; } >out; next";
  CHECK(shell_tokenize_commands(unrelated, sizeof(unrelated) - 1, &commands,
                                &count) == SHELL_TOKENIZE_OK);
  ok = count == 2 && commands[0].token_count == 2 &&
       commands[0].tokens[0].position == 0 && !commands[0].ends_group &&
       commands[1].token_count == 1 && !commands[1].has_groups;
  shell_commands_free(commands, count);
  CHECK(ok);
  return true;
}

/* Reattaching a compound tail to a previously grown token buffer must keep
 * all its tokens, including when the next appended token triggers growth. */
static bool test_reattached_token_buffer_growth(void) {
  static const size_t body_counts[] = {14, 15, 16, 17, 30, 31,
                                       32, 33, 62, 63, 64, 65};
  for (size_t i = 0; i < sizeof body_counts / sizeof *body_counts; ++i) {
    char source[1024] = "{ echo";
    for (size_t j = 1; j < body_counts[i]; ++j)
      strcat(source, " x");
    strcat(source, "; case x in esac; } >$value");
    size_t length = strlen(source);
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(source, length, &commands, &count) ==
          SHELL_TOKENIZE_OK);
    bool ok = count == 1 && commands[0].ends_group &&
              commands[0].has_variables &&
              commands[0].token_count == body_counts[i] + 3;
    if (ok) {
      const shell_command_t *command = &commands[0];
      const size_t tail = command->token_count - 2;
      ok = command->tokens[tail].type == SHELL_TOKEN_REDIRECT_OUT &&
           command->tokens[tail + 1].type == SHELL_TOKEN_VARIABLE;
      size_t previous = command->start_pos;
      for (size_t j = 0; j < command->token_count; ++j) {
        const shell_token_t *token = &command->tokens[j];
        ok &= token->position >= previous &&
              token->position <= command->end_pos &&
              token->length <= command->end_pos - token->position &&
              token->start == source + token->position;
        previous = token->position + token->length;
      }
    }
    shell_commands_free(commands, count);
    CHECK(ok);
  }
  return true;
}

/* An unfinished non-case suffix must not turn a closed case's structural
 * syntax into argv words or its pattern ')' into a subshell closer. */
static bool test_closed_case_in_diagnostic_source(void) {
  static const struct {
    const char *source;
    const char *words[3];
    size_t depths[3];
    uint8_t kinds[3];
    size_t count;
  } cases[] = {
      {"case x in esac; (echo", {"echo"}, {1}, {SHELL_GROUP_SUBSHELL}, 1},
      {"case $x in a) A;; esac; (B",
       {"A", "B"},
       {1, 1},
       {SHELL_GROUP_CASE, SHELL_GROUP_SUBSHELL},
       2},
      {"case x in a) A;; b) B;; esac; (C",
       {"A", "B", "C"},
       {1, 1, 1},
       {SHELL_GROUP_CASE, SHELL_GROUP_CASE, SHELL_GROUP_SUBSHELL},
       3},
      {"case x in esac >$x; (B", {"B"}, {1}, {SHELL_GROUP_SUBSHELL}, 1},
      {"case x in a) A;; esac >$x; (B",
       {"A", "B"},
       {1, 1},
       {SHELL_GROUP_CASE, SHELL_GROUP_SUBSHELL},
       2},
      {"(case x in a) A;; esac; B",
       {"A", "B"},
       {2, 1},
       {SHELL_GROUP_CASE | SHELL_GROUP_SUBSHELL, SHELL_GROUP_SUBSHELL},
       2},
      {"case x in a) A;; esac; if B",
       {"A", "B"},
       {1, 1},
       {SHELL_GROUP_CASE, SHELL_GROUP_IF},
       2},
      {"(case x in esac; B", {"B"}, {1}, {SHELL_GROUP_SUBSHELL}, 1},
      {"case x in esac; case y in esac; (B",
       {"B"},
       {1},
       {SHELL_GROUP_SUBSHELL},
       1},
      {"case x in a) case y in b) A;; esac;; esac; (B",
       {"A", "B"},
       {2, 1},
       {SHELL_GROUP_CASE, SHELL_GROUP_SUBSHELL},
       2},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    CHECK(shell_tokenizer_syntax_status(source, length, true) == SHELL_EPARSE);
    CHECK(shell_tokenizer_syntax_status(source, length, false) == SHELL_OK);
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status =
        shell_tokenize_commands(source, length, &commands, &count);
    bool ok = status == SHELL_TOKENIZE_OK && count == cases[i].count;
    for (size_t j = 0; ok && j < count; ++j) {
      const shell_command_t *command = &commands[j];
      const char *word = cases[i].words[j];
      ok = command->token_count > 0 && command->has_case &&
           command->group_depth == cases[i].depths[j] &&
           command->group_kinds == cases[i].kinds[j] && !command->has_variables;
      if (!ok)
        break;
      const shell_token_t *first = &command->tokens[0];
      ok = first->type == SHELL_TOKEN_COMMAND &&
           first->length == strlen(word) &&
           !memcmp(first->start, word, first->length) &&
           first->group_depth == cases[i].depths[j] &&
           first->group_kinds == cases[i].kinds[j];
      for (size_t k = 1; ok && k < command->token_count; ++k)
        ok = command->tokens[k].type == SHELL_TOKEN_SEMICOLON;
    }
    shell_commands_free(commands, count);
    if (!ok)
      fprintf(stderr, "closed case diagnostic source: %s\n", source);
    CHECK(ok);
  }
  /* An actually unfinished case still uses the established raw recovery
   * path, even if an earlier case has already closed. */
  const char source[] = "case x in esac; case y in b) B;;# unfinished";
  shell_command_t *commands = NULL;
  size_t count = 0;
  CHECK(shell_tokenize_commands(source, sizeof(source) - 1, &commands,
                                &count) == SHELL_TOKENIZE_OK);
  bool retained = false;
  for (size_t i = 0; i < count; ++i)
    for (size_t j = 0; j < commands[i].token_count; ++j)
      retained |= commands[i].tokens[j].type == SHELL_TOKEN_CASE_TERMINATE;
  shell_commands_free(commands, count);
  CHECK(retained);
  return true;
}

/* Nested substitution validation must reach its syntax limits without making
 * native-stack use proportional to source depth. Use a child process so a
 * stack overflow is a test failure instead of terminating the entire suite. */
static bool nested_substitution_stack(void) {
#if defined(__linux__)
  struct rlimit stack;
  CHECK(getrlimit(RLIMIT_STACK, &stack) == 0);
#if defined(__SANITIZE_ADDRESS__)
  const rlim_t budget = 512 * 1024;
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
  const rlim_t budget = 512 * 1024;
#else
  const rlim_t budget = 256 * 1024;
#endif
#else
  const rlim_t budget = 256 * 1024;
#endif
  if (stack.rlim_max != RLIM_INFINITY && stack.rlim_max < budget)
    return true;
  pid_t child = fork();
  CHECK(child >= 0);
  if (child == 0) {
    stack.rlim_cur = budget;
    if (setrlimit(RLIMIT_STACK, &stack) != 0)
      _exit(EXIT_FAILURE);
    char source[8 * (SHELL_MAX_SUBCOMMANDS + 1) + 1];
    shell_limits_t strict = SHELL_LIMITS_DEFAULT;
    strict.strict_mode = true;
    shell_parse_result_t parsed;
    size_t semantic_length = 0;
    for (unsigned i = 0; i < SHELL_SOURCE_MAX_EXECUTABLE_NESTING; ++i) {
      memcpy(source + semantic_length, "echo $(", 7);
      semantic_length += 7;
    }
    source[semantic_length++] = ':';
    memset(source + semantic_length, ')', SHELL_SOURCE_MAX_EXECUTABLE_NESTING);
    semantic_length += SHELL_SOURCE_MAX_EXECUTABLE_NESTING;
    if (shell_tokenizer_has_unsupported_semantics(source, semantic_length))
      _exit(EXIT_FAILURE);
    size_t byte_length = 0;
    for (unsigned i = 0; i < SHELL_MAX_SUBCOMMANDS - 1; ++i) {
      memcpy(source + byte_length, "echo $(", 7);
      byte_length += 7;
    }
    memcpy(source + byte_length, "echo '\xc3\xa9'", 9);
    byte_length += 9;
    memset(source + byte_length, ')', SHELL_MAX_SUBCOMMANDS - 1);
    byte_length += SHELL_MAX_SUBCOMMANDS - 1;
    shell_source_operation_begin(source, byte_length);
    shell_source_status_t byte_status =
        shell_source_bytes_status(source, byte_length);
    shell_source_operation_end();
    if (byte_status != SHELL_SOURCE_COMPLETE)
      _exit(EXIT_FAILURE);
    for (unsigned depth = SHELL_MAX_SUBCOMMANDS - 1;
         depth <= SHELL_MAX_SUBCOMMANDS + 1; ++depth) {
      size_t length = 0;
      for (unsigned i = 0; i < depth; ++i) {
        memcpy(source + length, "echo $(", 7);
        length += 7;
      }
      source[length++] = ':';
      memset(source + length, ')', depth);
      length += depth;
      shell_error_t expected =
          depth < SHELL_MAX_SUBCOMMANDS ? SHELL_OK : SHELL_ETRUNC;
      if (shell_parse_fast(source, length, &strict, &parsed) != expected)
        _exit(EXIT_FAILURE);
      shell_source_status_t draft_status = depth < SHELL_MAX_SUBCOMMANDS
                                               ? SHELL_SOURCE_COMPLETE
                                               : SHELL_SOURCE_TRUNCATED;
      if (shell_parse_draft(source, length, NULL, &draft) != draft_status)
        _exit(EXIT_FAILURE);
      shell_command_t *commands = NULL;
      size_t count = 0;
      shell_tokenize_status_t tokenized =
          shell_tokenize_commands(source, length, &commands, &count);
      bool valid =
          depth < SHELL_MAX_SUBCOMMANDS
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

/* Contextual names, redirect operands and heredoc delimiters must use the
 * delimiter worklist too. Each fragment below contains the next substitution;
 * a nested word or delimiter probe would restore depth-proportional calls. */
static bool nested_contextual_scanner_stack(void) {
#if defined(__linux__)
  struct rlimit stack;
  CHECK(getrlimit(RLIMIT_STACK, &stack) == 0);
#if defined(__SANITIZE_ADDRESS__)
  const rlim_t budget = 512 * 1024;
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
  const rlim_t budget = 512 * 1024;
#else
  const rlim_t budget = 64 * 1024;
#endif
#else
  const rlim_t budget = 64 * 1024;
#endif
  if (stack.rlim_max != RLIM_INFINITY && stack.rlim_max < budget)
    return true;
  pid_t child = fork();
  CHECK(child >= 0);
  if (child == 0) {
    stack.rlim_cur = budget;
    if (setrlimit(RLIMIT_STACK, &stack) != 0)
      _exit(EXIT_FAILURE);
    char source[12 * (SHELL_MAX_SUBCOMMANDS + 1) + 1];
    size_t length = 0;
    memcpy(source + length, "echo $(", 7);
    length += 7;
    for (unsigned i = 0; i < SHELL_MAX_SUBCOMMANDS; ++i) {
      memcpy(source + length, "coproc n$(", 10);
      length += 10;
    }
    source[length++] = ':';
    memset(source + length, ')', SHELL_MAX_SUBCOMMANDS + 1);
    length += SHELL_MAX_SUBCOMMANDS + 1;
    bool ok = shell_parse_draft(source, length, NULL, &draft) ==
              SHELL_SOURCE_TRUNCATED;
    length = 0;
    memcpy(source + length, "echo $(", 7);
    length += 7;
    for (unsigned i = 0; i < SHELL_MAX_SUBCOMMANDS; ++i) {
      memcpy(source + length, ">$(", 3);
      length += 3;
    }
    source[length++] = ':';
    memset(source + length, ')', SHELL_MAX_SUBCOMMANDS + 1);
    length += SHELL_MAX_SUBCOMMANDS + 1;
    ok &= shell_parse_draft(source, length, NULL, &draft) ==
          SHELL_SOURCE_TRUNCATED;
    length = 0;
    memcpy(source + length, "echo $(", 7);
    length += 7;
    for (unsigned i = 0; i < SHELL_MAX_SUBCOMMANDS; ++i) {
      memcpy(source + length, "<<@($(", 6);
      length += 6;
    }
    source[length++] = ':';
    for (unsigned i = 0; i < SHELL_MAX_SUBCOMMANDS; ++i) {
      memcpy(source + length, "))", 2);
      length += 2;
    }
    source[length++] = ')';
    ok &= shell_parse_draft(source, length, NULL, &draft) ==
          SHELL_SOURCE_TRUNCATED;
    length = 0;
    memcpy(source + length, "echo $(", 7);
    length += 7;
    for (unsigned i = 0; i < SHELL_MAX_SUBCOMMANDS; ++i) {
      memcpy(source + length, "for f$(", 7);
      length += 7;
    }
    source[length++] = ':';
    for (unsigned i = 0; i < SHELL_MAX_SUBCOMMANDS; ++i) {
      memcpy(source + length, ") do", 4);
      length += 4;
    }
    source[length++] = ')';
    ok &= shell_parse_draft(source, length, NULL, &draft) ==
          SHELL_SOURCE_TRUNCATED;
    length = 0;
    memcpy(source + length, "echo $(coproc n ", 16);
    length += 16;
    for (unsigned i = 0; i < SHELL_MAX_SUBCOMMANDS; ++i) {
      memcpy(source + length, "a[$(", 4);
      length += 4;
    }
    source[length++] = ':';
    for (unsigned i = 0; i < SHELL_MAX_SUBCOMMANDS; ++i) {
      memcpy(source + length, ")]", 2);
      length += 2;
    }
    source[length++] = ')';
    ok &= shell_parse_draft(source, length, NULL, &draft) ==
          SHELL_SOURCE_TRUNCATED;
    /* Each unfinished delimiter asks the enclosing substitution scanner
     * to frame a subscript containing the next declaration. */
    static const char open[] = "$(cat <<$(a[";
    length = 0;
    for (unsigned i = 0; i < SHELL_MAX_SUBCOMMANDS; ++i) {
      memcpy(source + length, open, sizeof(open) - 1);
      length += sizeof(open) - 1;
    }
    if (!shell_source_operation_begin_owned(source, length))
      _exit(EXIT_FAILURE);
    size_t after = 0;
    ok &= !shell_source_find_balanced_parentheses(source, length, 1, &after);
    ok &= !shell_source_scratch_exhausted();
    shell_source_operation_end();
    _exit(ok ? EXIT_SUCCESS : EXIT_FAILURE);
  }
  int status;
  CHECK(waitpid(child, &status, 0) == child);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS);
#endif
  return true;
}

/* Conditional preflight and indexed-assignment feature extraction exercise
 * different frame types from ordinary command substitutions. Check both on
 * the same bounded native stack, using sufficient source workspace rather
 * than letting an unrelated scratch limit stop the traversal. */
static bool nested_extended_stack(bool conditional) {
#if defined(__linux__)
  struct rlimit stack;
  CHECK(getrlimit(RLIMIT_STACK, &stack) == 0);
#if defined(__SANITIZE_ADDRESS__)
  const rlim_t budget = 512 * 1024;
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
  const rlim_t budget = 512 * 1024;
#else
  const rlim_t budget = 256 * 1024;
#endif
#else
  const rlim_t budget = 256 * 1024;
#endif
  if (stack.rlim_max != RLIM_INFINITY && stack.rlim_max < budget)
    return true;
  pid_t child = fork();
  CHECK(child >= 0);
  if (child == 0) {
    stack.rlim_cur = budget;
    if (setrlimit(RLIMIT_STACK, &stack) != 0)
      _exit(EXIT_FAILURE);
    const char *open = conditional ? "[[ x == $(" : "a[$(";
    const char *close = conditional ? ") ]]" : ")]=x";
    const size_t open_length = strlen(open), close_length = strlen(close);
    char source[16 * SHELL_MAX_SUBCOMMANDS + 1];
    const unsigned depth = SHELL_MAX_SUBCOMMANDS - 1;
    size_t length = 0;
    for (unsigned i = 0; i < depth; ++i) {
      memcpy(source + length, open, open_length);
      length += open_length;
    }
    source[length++] = ':';
    for (unsigned i = 0; i < depth; ++i) {
      memcpy(source + length, close, close_length);
      length += close_length;
    }
    shell_limits_t strict = SHELL_LIMITS_DEFAULT;
    strict.strict_mode = true;
    if (!shell_source_workspace_size(length, &strict.workspace_size))
      _exit(EXIT_FAILURE);
    strict.workspace = malloc(strict.workspace_size);
    if (!strict.workspace)
      _exit(EXIT_FAILURE);
    static shell_parse_result_t parsed;
    shell_error_t fast = shell_parse_fast(source, length, &strict, &parsed);
    bool ok = conditional
                  ? fast == SHELL_ETRUNC && parsed.count == 0
                  : fast == SHELL_OK && parsed.count == 1 &&
                        (parsed.cmds[0].features & SHELL_FEAT_ARRAY) != 0;
    shell_source_status_t received =
        shell_parse_draft(source, length, &strict, &draft);
    ok &= conditional ? (received == SHELL_SOURCE_TRUNCATED ||
                         received == SHELL_SOURCE_UNSUPPORTED) &&
                            draft.prefix_length == 0
                      : received == SHELL_SOURCE_COMPLETE &&
                            draft.prefix_length == length;
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t tokenized =
        shell_tokenize_commands(source, length, &commands, &count);
    ok &= conditional
              ? tokenized == SHELL_TOKENIZE_EOVERFLOW && !commands && !count
              : tokenized == SHELL_TOKENIZE_OK && count == 1;
    shell_commands_free(commands, count);
    if (conditional) {
      length = 0;
      memcpy(source + length, "[[ ", 3);
      length += 3;
      const size_t group_count = SHELL_CONDITIONAL_MAX_NODES - 1;
      memset(source + length, '(', group_count);
      length += group_count;
      source[length++] = 'x';
      memset(source + length, ')', group_count);
      length += group_count;
      memcpy(source + length, " ]]", 3);
      length += 3;
      shell_conditional_t condition =
          shell_conditional_parse(source, length, 0);
      ok &= condition.frame == SHELL_CONDITIONAL_COMPLETE &&
            condition.count == 1 && condition.root == 0;
    }
    free(strict.workspace);
    _exit(ok ? EXIT_SUCCESS : EXIT_FAILURE);
  }
  int status;
  CHECK(waitpid(child, &status, 0) == child);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS);
#else
  (void)conditional;
#endif
  return true;
}

static bool nested_conditional_stack(void) {
  return nested_extended_stack(true);
}

static bool nested_indexed_assignment_stack(void) {
  return nested_extended_stack(false);
}

/* A finished case keeps its descriptor and body ranges when unrelated
 * diagnostic input is still open. In a surrounding unfinished subshell,
 * the pattern's ')' must not close that subshell. */
static bool fast_closed_case_diagnostic_prefix(void) {
  static const char *const prefixes[] = {
      "case x in esac",
      "case x in a) A;; esac",
      "case $x in a) A;; b) B;; esac",
      "case x in a) case y in b) A;; esac;; esac",
      "case x in 'a|b') A;; esac >$out",
      "case x in a) A; B;; esac",
      "case x in a) A;; esac; case y in esac",
      "while :; do case x in a) A;; esac; done",
  };
  static const char *const suffixes[] = {"; (C", "; C \""};
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  shell_parse_result_t complete, diagnostic;
  char source[256];
  for (size_t i = 0; i < sizeof(prefixes) / sizeof(*prefixes); ++i) {
    size_t n = strlen(prefixes[i]);
    limits.strict_mode = true;
    CHECK(shell_parse_fast(prefixes[i], n, &limits, &complete) == SHELL_OK);
    CHECK(complete.group_count > 0);
    for (size_t j = 0; j < sizeof(suffixes) / sizeof(*suffixes); ++j) {
      int len =
          snprintf(source, sizeof(source), "%s%s", prefixes[i], suffixes[j]);
      CHECK(len > 0 && (size_t)len < sizeof(source));
      CHECK(shell_parse_fast(source, (size_t)len, &limits, &diagnostic) ==
            SHELL_EPARSE);
      limits.strict_mode = false;
      CHECK(shell_parse_fast(source, (size_t)len, &limits, &diagnostic) ==
            SHELL_OK);
      CHECK(diagnostic.count == complete.count + 1 &&
            diagnostic.group_count == complete.group_count &&
            diagnostic.case_clause_count == complete.case_clause_count);
      for (uint32_t r = 0; r < complete.count; ++r)
        CHECK(shellsplit_test_range_difference(&diagnostic.cmds[r],
                                               &complete.cmds[r]) == NULL);
      for (uint32_t g = 0; g < complete.group_count; ++g)
        CHECK(shellsplit_test_group_difference(&diagnostic.groups[g],
                                               &complete.groups[g]) == NULL);
      for (uint16_t c = 0; c < complete.case_clause_count; ++c)
        CHECK(shellsplit_test_case_clause_difference(
                  &diagnostic.case_clauses[c], &complete.case_clauses[c]) ==
              NULL);
      const shell_range_t *last = &diagnostic.cmds[complete.count];
      CHECK(last->start == n + (j ? 2u : 3u) && last->len == (j ? 3u : 1u) &&
            last->group_depth == (j ? 0u : 1u) &&
            last->group_kinds == (j ? 0u : SHELL_GROUP_SUBSHELL));
      limits.strict_mode = true;
    }
  }
  static const char inside[] = "(case x in a) A;; esac; B";
  limits.strict_mode = false;
  CHECK(shell_parse_fast(inside, sizeof(inside) - 1, &limits, &diagnostic) ==
        SHELL_OK);
  CHECK(diagnostic.count == 2 && diagnostic.group_count == 0 &&
        diagnostic.case_clause_count == 0);
  CHECK(diagnostic.cmds[0].start == 14 && diagnostic.cmds[0].len == 1 &&
        diagnostic.cmds[0].group_depth == 2 &&
        diagnostic.cmds[0].group_kinds ==
            (SHELL_GROUP_CASE | SHELL_GROUP_SUBSHELL));
  CHECK(diagnostic.cmds[1].start == 24 && diagnostic.cmds[1].len == 1 &&
        diagnostic.cmds[1].group_depth == 1 &&
        diagnostic.cmds[1].group_kinds == SHELL_GROUP_SUBSHELL);

  /* Do not broaden the fast parser's recovery of unfinished control lists. */
  static const char *const rejected[] = {
      "case x in a) A;; esac; while :; do B",
      "case x in a) A;; esac; case y in b) B",
      "case x in esac; if A; then B",
  };
  for (size_t i = 0; i < sizeof(rejected) / sizeof(*rejected); ++i)
    CHECK(shell_parse_fast(rejected[i], strlen(rejected[i]), &limits,
                           &diagnostic) == SHELL_EPARSE);
  return true;
}

/* Bash's special ESAC token rule applies after any IN while the parser
 * has an open case, including a nested for/select list. It does not apply
 * to quoted words, later list words, or a separate substitution parser. */
static bool test_case_for_first_esac(void) {
  static const char *const invalid[] = {
      "case x in x) for i in esac; do :; done;; esac",
      "case x in x) select i in esac; do :; done;; esac",
      "case x in x) (for i in esac; do :; done);; esac",
      "case x in x) { for i in esac; do :; done; };; esac",
      "case x in x) for i in e\\\nsac; do :; done;; esac",
      "case x in x) for i in \\\nesac; do :; done;; esac",
      "case x in x) for i in esac\\\n; do :; done;; esac",
      "case x in x) case y in esac; for i in esac; do :; done;; esac",
      "case x in x) :;; y) for i in esac; do :; done;; esac",
      "echo $(case x in x) for i in esac; do :; done;; esac)",
  };
  static const char *const valid[] = {
      "for i in esac; do :; done",
      "select i in esac; do :; done",
      "case x in x) for i in a esac; do :; done;; esac",
      "case x in x) for i in 'esac'; do :; done;; esac",
      "case x in x) for i in \"esac\"; do :; done;; esac",
      "case x in x) for i in e\\sac; do :; done;; esac",
      "case x in x) for i in esac\"\"; do :; done;; esac",
      "case x in x) for i in esacx; do :; done;; esac",
      "case x in x) for i in esac<(echo y); do :; done;; esac",
      "case x in x) echo $(for i in esac; do :; done);; esac",
      "case x in x) :;; esac; for i in esac; do :; done",
  };
  bool ok = true;
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    ok &= round3_admission(invalid[i], false);
    /* select remains outside the draft's supported grammar. */
    if (i != 1)
      ok &= shell_parse_draft(invalid[i], strlen(invalid[i]), NULL, &draft) ==
            SHELL_SOURCE_INVALID;
  }
  for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); ++i) {
    ok &= round3_admission(valid[i], true);
    if (i != 1)
      ok &= shell_parse_draft(valid[i], strlen(valid[i]), NULL, &draft) ==
            SHELL_SOURCE_COMPLETE;
  }
  CHECK(ok);
  return true;
}

static bool test_case_for_first_esac_received(void) {
  static const char *const incomplete[] = {
      "case x in x) for i in esac",     "case x in x) for i in e\\\nsac",
      "case x in x) for i in esac\\\n", "case x in x) for i in esac<",
      "case x in x) for i in esac>\\",  "echo $(case x in x) for i in esac<",
  };
  static const char *const invalid[] = {
      "case x in x) for i in esac ",
      "case x in x) for i in esac\n",
      "case x in x) for i in esac;",
      "case x in x) for i in e\\\nsac ",
  };
  for (size_t i = 0; i < sizeof(incomplete) / sizeof(*incomplete); ++i) {
    CHECK(shell_parse_draft(incomplete[i], strlen(incomplete[i]), NULL,
                            &draft) == SHELL_SOURCE_INCOMPLETE);
  }
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    CHECK(shell_parse_draft(invalid[i], strlen(invalid[i]), NULL, &draft) ==
          SHELL_SOURCE_INVALID);
  }
  return true;
}

/* Ordinary diagnostic tokenization has no semantic-preflight result to
 * retain. In particular, keep that large frame off the received-child path. */
static bool nested_received_child_stack(void) {
#if defined(__linux__)
  struct rlimit stack;
  CHECK(getrlimit(RLIMIT_STACK, &stack) == 0);
#if defined(__SANITIZE_ADDRESS__)
  /* Preserve the production bound while allowing ASan stack redzones. */
  const rlim_t budget = 512 * 1024;
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
  /* Preserve the production bound while allowing ASan stack redzones. */
  const rlim_t budget = 512 * 1024;
#else
  const rlim_t budget = 256 * 1024;
#endif
#else
  const rlim_t budget = 256 * 1024;
#endif
  if (stack.rlim_max != RLIM_INFINITY && stack.rlim_max < budget)
    return true;
  pid_t child = fork();
  CHECK(child >= 0);
  if (child == 0) {
    stack.rlim_cur = budget;
    if (setrlimit(RLIMIT_STACK, &stack) != 0)
      _exit(EXIT_FAILURE);
    char source[7 * 16 + 1];
    size_t length = 0;
    for (unsigned i = 0; i < 16; ++i) {
      memcpy(source + length, "echo $(", 7);
      length += 7;
    }
    source[length++] = ':';
    shell_command_t *commands = NULL;
    size_t count = 0;
    shell_tokenize_status_t status =
        shell_tokenize_commands(source, length, &commands, &count);
    bool valid = status == SHELL_TOKENIZE_OK && count == 1;
    shell_commands_free(commands, count);
    _exit(valid ? EXIT_SUCCESS : EXIT_FAILURE);
  }
  int status;
  CHECK(waitpid(child, &status, 0) == child);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS);
#endif
  return true;
}

static bool nested_arithmetic_frame_limit(void) {
  char source[2 * SHELL_MAX_SUBCOMMANDS + 1];
  for (size_t depth = SHELL_MAX_SUBCOMMANDS - 1; depth <= SHELL_MAX_SUBCOMMANDS;
       ++depth) {
    memset(source, '(', depth);
    source[depth] = '7';
    memset(source + depth + 1, ')', depth);
    shell_arithmetic_result_t result =
        shell_arithmetic_analyze(source, 2 * depth + 1);
    if (depth < SHELL_MAX_SUBCOMMANDS)
      CHECK(result.supported && result.known && result.value == 7);
    else
      CHECK(!result.supported);
  }
  return true;
}

/* The complete case and conditional grammars already frame a special
 * parameter followed by an extglob-shaped tail as one word. An unfinished
 * tail must not be reinterpreted as outer list punctuation or an invalid
 * grammar. Ordinary argv handling retains its existing admission policy. */
static bool received_pattern_context_grammar(void) {
  static const struct {
    const char *before, *after;
  } contexts[] = {
      {"case ", " in esac"},
      {"case x in ", ") :;; esac"},
      {"case x in (", ") :;; esac"},
      {"[[ -n ", " ]]"},
      {"[[ ", " ]]"},
      {"[[ ! ", " ]]"},
      {"[[ ( ", " ) ]]"},
      {"[[ x == ", " ]]"},
      {"[[ ", " == x ]]"},
      {"[[ x != ", " ]]"},
  };
  static const char *const prefixes[] = {"", "x", "x$$"};
  static const char *const bodies[] = {
      "a",          "a|b",  "a\"q\"", "a\\ b",  "a@(b|c)",
      "a$(echo x)", "a; b", "a&&b",   "a\\\nb", "",
  };
  static const char *const joins[] = {"", "\\\n"};
  static const char sigils[] = "!?@*";
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  unsigned failures = 0;
  for (size_t c = 0; c < sizeof(contexts) / sizeof(*contexts); ++c)
    for (size_t p = 0; p < sizeof(prefixes) / sizeof(*prefixes); ++p)
      for (size_t b = 0; b < sizeof(bodies) / sizeof(*bodies); ++b)
        for (size_t j = 0; j < sizeof(joins) / sizeof(*joins); ++j)
          for (size_t s = 0; s < sizeof(sigils) - 1; ++s) {
            char source[256];
            int n = snprintf(source, sizeof(source), "%s%s$%s%c(%s)%s",
                             contexts[c].before, prefixes[p], joins[j],
                             sigils[s], bodies[b], contexts[c].after);
            CHECK(n > 0 && (size_t)n < sizeof(source));
            size_t prefix = (size_t)n - strlen(contexts[c].after) - 1;
            shell_parse_result_t result;
            CHECK(shell_parse_fast(source, (size_t)n, &strict, &result) ==
                  SHELL_OK);
            CHECK(shell_parse_fast(source, prefix, &strict, &result) ==
                  SHELL_EPARSE);
            shell_source_status_t draft_status =
                shell_parse_draft(source, prefix, NULL, &draft);
            shell_command_t *commands = NULL;
            size_t count = 0;
            shell_tokenize_status_t status =
                shell_tokenize_commands(source, prefix, &commands, &count);
            shell_commands_free(commands, count);
            if (draft_status != SHELL_SOURCE_INCOMPLETE ||
                status != SHELL_TOKENIZE_OK) {
              fprintf(stderr, "received pattern word: %.*s\n", (int)prefix,
                      source);
              ++failures;
            }
          }
  /* The special tail remains outside ordinary argv admission. */
  for (size_t s = 0; s < sizeof(sigils) - 1; ++s) {
    char source[] = "echo $!(a)";
    source[6] = sigils[s];
    CHECK(shell_parse_draft(source, sizeof(source) - 2, NULL, &draft) ==
          SHELL_SOURCE_INVALID);
    CHECK(shell_parse_draft(source, sizeof(source) - 1, NULL, &draft) ==
          SHELL_SOURCE_UNSUPPORTED);
  }
  CHECK(failures == 0);
  return true;
}

/* A fully framed selector must retain its word role while `in` is pending.
 * This is independent of whether the selector's own pattern is complete. */
static bool received_case_selector_word_context(void) {
  static const char *const markers[] = {"", " ", " i", "\n", " # c\n i"};
  static const char *const bodies[] = {"a", "a|b", "a\"q\"", "a\\ b"};
  static const char sigils[] = "!?@*";
  unsigned failures = 0;
  for (size_t m = 0; m < sizeof(markers) / sizeof(*markers); ++m)
    for (size_t b = 0; b < sizeof(bodies) / sizeof(*bodies); ++b)
      for (size_t s = 0; s < sizeof(sigils) - 1; ++s) {
        char source[128];
        int n = snprintf(source, sizeof(source), "case $%c(%s)%s", sigils[s],
                         bodies[b], markers[m]);
        CHECK(n > 0 && (size_t)n < sizeof(source));
        size_t end = (size_t)n - strlen(markers[m]);
        shell_tokenizer_state_t state;
        shell_token_t token;
        CHECK(shell_tokenizer_init(&state, source, (size_t)n, NULL));
        bool correct = true;
        size_t seen = 0;
        while (shell_tokenizer_next(&state, &token)) {
          if (token.position < 5 || token.position >= end)
            continue;
          ++seen;
          correct &= token.position == 5 && token.length == end - 5 &&
                     token.group_depth == 1 &&
                     token.group_kinds == SHELL_GROUP_CASE;
        }
        if (!correct || seen != 1 || state.paren_depth || state.heredoc_error) {
          fprintf(stderr, "received selector context: %s\n", source);
          ++failures;
        }
      }
  CHECK(failures == 0);
  return true;
}

/* Retaining case group depth alone is insufficient: a recognized unfinished
 * special-parameter tail must not yield list connectors or group tokens. */
static bool received_case_special_tail_tokens(void) {
  static const char *const prefixes[] = {"case ", "case x in ",
                                         "case x in x) :;; "};
  static const char *const bodies[] = {"",     "a",      "a|b",   "a&&b",
                                       "a; b", "a\"q\"", "a\\ b", "a@(x|y)"};
  static const char sigils[] = "!?@*";
  unsigned failures = 0;
  for (size_t p = 0; p < sizeof(prefixes) / sizeof(*prefixes); ++p)
    for (size_t b = 0; b < sizeof(bodies) / sizeof(*bodies); ++b)
      for (size_t s = 0; s < sizeof(sigils) - 1; ++s) {
        char source[128];
        size_t start = strlen(prefixes[p]);
        int n = snprintf(source, sizeof(source), "%s$%c(%s", prefixes[p],
                         sigils[s], bodies[b]);
        CHECK(n > 0 && (size_t)n < sizeof(source));
        shell_tokenizer_state_t state;
        shell_token_t token;
        CHECK(shell_tokenizer_init(&state, source, (size_t)n, NULL));
        bool correct = true;
        size_t seen = 0;
        while (shell_tokenizer_next(&state, &token)) {
          if (token.position < start)
            continue;
          ++seen;
          correct &=
              token.position == start && token.length == (size_t)n - start &&
              token.group_depth == 1 && token.group_kinds == SHELL_GROUP_CASE &&
              (token.type == SHELL_TOKEN_COMMAND ||
               token.type == SHELL_TOKEN_GLOB);
        }
        if (!correct || seen != 1 || state.paren_depth || state.heredoc_error) {
          fprintf(stderr, "received special case tail: %s\n", source);
          ++failures;
        }
      }
  CHECK(failures == 0);
  return true;
}

/* A descriptor immediately adjacent to a redirect is not the WORD required
 * after a heredoc operator. Do not queue a document from that spelling. */
static bool heredoc_descriptor_delimiter(void) {
  static const char *const operators[] = {"<<",   "<<-",    "3<<",
                                          "3<<-", "{fd}<<", "{fd}<<-"};
  static const struct {
    const char *word, *delimiter;
    bool valid;
  } cases[] = {
      {"2>out", "2", false},
      {"2<in", "2", false},
      {"0>>out", "0", false},
      {"2\\\n3>out", "23", false},
      {"{name}>out", "{name}", false},
      {"{n\\\name}<in", "{name}", false},
      {"{name}\\\n>out", "{name}", false},
      {"2 >out", "2", true},
      {"\"2\">out", "2", true},
      {"\\2>out", "2", true},
      {"999999999999999999999999>out", "999999999999999999999999", true},
      {"{name} >out", "{name}", true},
      {"'{name}'>out", "{name}", true},
      {"2>(:)", "2>(:)", true},
      {"{name}<( :)", "{name}<(:)", true},
  };
  bool ok = true;
  for (size_t p = 0; p < sizeof(operators) / sizeof(*operators); ++p) {
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
      char source[256];
      int n = snprintf(source, sizeof(source), "cat %s%s\nbody\n%s\n",
                       operators[p], cases[i].word, cases[i].delimiter);
      CHECK(n > 0 && (size_t)n < sizeof(source));
      shell_tokenizer_state_t state;
      shell_token_t token;
      CHECK(shell_tokenizer_init(&state, source, (size_t)n, NULL));
      CHECK(shell_tokenizer_next(&state, &token));
      CHECK(shell_tokenizer_next(&state, &token));
      bool match = token.type == SHELL_TOKEN_HEREDOC && token.position == 4;
      if (cases[i].valid) {
        match &= token.length > strlen(operators[p]) && !state.heredoc_error &&
                 state.pending_heredoc_count == 1;
      } else {
        match &= token.length == strlen(operators[p]) && state.heredoc_error &&
                 state.pending_heredoc_count == 0;
      }
      bool saw_body_word = false;
      while (shell_tokenizer_next(&state, &token)) {
        saw_body_word |= token.length == 4 && !memcmp(token.start, "body", 4);
      }
      match &= saw_body_word == !cases[i].valid &&
               state.heredoc_error == !cases[i].valid;
      match &= round3_admission(source, cases[i].valid);
      match &= shell_parse_draft(source, (size_t)n, NULL, &draft) ==
               (cases[i].valid ? SHELL_SOURCE_COMPLETE : SHELL_SOURCE_INVALID);
      if (!match)
        fprintf(stderr, "heredoc descriptor delimiter: %s\n", source);
      ok &= match;
    }
  }
  /* The received operator can still become a process substitution opener. */
  static const char *const tails[] = {"cat <<2>", "cat <<{name}<", "cat <<2>("};
  for (size_t i = 0; i < sizeof(tails) / sizeof(*tails); ++i)
    ok &= shell_parse_draft(tails[i], strlen(tails[i]), NULL, &draft) ==
          SHELL_SOURCE_INCOMPLETE;
  ok &= round3_admission("echo $(cat <<2>out\nbody\n2\n)", false);
  ok &= round3_admission("echo $(cat <<{name}>out\nbody\n{name}\n)", false);
  CHECK(ok);
  return true;
}

/* Lexical classification is shared by the census, fill pass and fast feature
 * projection. Case punctuation, END and expression commands are not words. */
static bool shared_token_traits(void) {
  enum { WORD = 1, REDIRECT = 2, SEPARATOR = 4, EXPRESSION = 8, CASE = 16 };
  static const unsigned expected[SHELL_TOKEN_TYPE_COUNT] = {
      [SHELL_TOKEN_COMMAND] = WORD,
      [SHELL_TOKEN_ARGUMENT] = WORD,
      [SHELL_TOKEN_PIPE] = SEPARATOR,
      [SHELL_TOKEN_REDIRECT_IN] = REDIRECT,
      [SHELL_TOKEN_REDIRECT_OUT] = REDIRECT,
      [SHELL_TOKEN_REDIRECT_ERR] = REDIRECT,
      [SHELL_TOKEN_REDIRECT_APPEND] = REDIRECT,
      [SHELL_TOKEN_SEMICOLON] = SEPARATOR,
      [SHELL_TOKEN_AND] = SEPARATOR,
      [SHELL_TOKEN_BACKGROUND] = SEPARATOR,
      [SHELL_TOKEN_OR] = SEPARATOR,
      [SHELL_TOKEN_VARIABLE] = WORD,
      [SHELL_TOKEN_VARIABLE_QUOTED] = WORD,
      [SHELL_TOKEN_SPECIAL_VAR] = WORD,
      [SHELL_TOKEN_GLOB] = WORD,
      [SHELL_TOKEN_SUBSHELL] = WORD,
      [SHELL_TOKEN_ARITHMETIC] = WORD,
      [SHELL_TOKEN_PROCESS_SUB] = WORD,
      [SHELL_TOKEN_HEREDOC] = REDIRECT,
      [SHELL_TOKEN_HERESTRING] = REDIRECT,
      [SHELL_TOKEN_REDIRECT_READ_WRITE] = REDIRECT,
      [SHELL_TOKEN_REDIRECT_CLOBBER] = REDIRECT,
      [SHELL_TOKEN_REDIRECT_BOTH] = REDIRECT,
      [SHELL_TOKEN_REDIRECT_BOTH_APPEND] = REDIRECT,
      [SHELL_TOKEN_ANSI_C_QUOTED] = WORD,
      [SHELL_TOKEN_EXTGLOB] = WORD,
      [SHELL_TOKEN_ARRAY_ASSIGNMENT] = WORD,
      [SHELL_TOKEN_CASE_TERMINATE] = CASE,
      [SHELL_TOKEN_CASE_FALLTHROUGH] = CASE,
      [SHELL_TOKEN_CASE_TEST_NEXT] = CASE,
      [SHELL_TOKEN_PIPE_BOTH] = SEPARATOR,
      [SHELL_TOKEN_ARITHMETIC_COMMAND] = EXPRESSION,
      [SHELL_TOKEN_CONDITIONAL_COMMAND] = EXPRESSION,
  };
  for (unsigned i = 0; i < SHELL_TOKEN_TYPE_COUNT; ++i) {
    shell_token_type_t type = (shell_token_type_t)i;
    unsigned observed =
        (shell_token_type_is_word(type) ? WORD : 0) |
        (shell_token_type_is_redirection(type) ? REDIRECT : 0) |
        (shell_token_type_is_separator(type) ? SEPARATOR : 0) |
        (shell_token_type_is_expression_command(type) ? EXPRESSION : 0) |
        (shell_token_type_is_case_terminator(type) ? CASE : 0);
    CHECK(observed == expected[i]);
    CHECK(shell_token_type_is_syntax(type) ==
          ((expected[i] & (REDIRECT | SEPARATOR | EXPRESSION | CASE)) != 0 ||
           type == SHELL_TOKEN_PIPE_NEGATE || type == SHELL_TOKEN_PIPE_TIME ||
           type == SHELL_TOKEN_PIPE_TIME_OPTION ||
           type == SHELL_TOKEN_GROUP_START || type == SHELL_TOKEN_GROUP_END ||
           type == SHELL_TOKEN_SUBSHELL_START ||
           type == SHELL_TOKEN_SUBSHELL_END));
  }
  return true;
}

/* Failed variable probes must not consume their dollar or continuations.
 * Quoted spans and opaque child escapes remain distinct from outer escapes. */
static bool shared_quote_and_variable_scans(void) {
  static const struct {
    const char *word;
    shell_token_type_t type;
    bool quoted, escaped;
  } cases[] = {
      {"$", SHELL_TOKEN_COMMAND, false, false},
      {"$\\\n.", SHELL_TOKEN_COMMAND, false, true},
      {"$\\\n-", SHELL_TOKEN_SPECIAL_VAR, false, true},
      {"$\\\nfoo", SHELL_TOKEN_VARIABLE, false, true},
      {"${x:-'q'}", SHELL_TOKEN_VARIABLE, true, false},
      {"${x:-a\\ b}", SHELL_TOKEN_VARIABLE, false, true},
      {"${x:-", SHELL_TOKEN_COMMAND, false, false},
      {"\"$\\\n$\"", SHELL_TOKEN_VARIABLE_QUOTED, true, true},
      {"x\"$\\\n$\"", SHELL_TOKEN_COMMAND, true, true},
      {"\"a\\q\"", SHELL_TOKEN_ARGUMENT, true, false},
      {"x\"a\\q\"", SHELL_TOKEN_COMMAND, true, false},
      {"\"a\\$\"", SHELL_TOKEN_ARGUMENT, true, true},
      {"x\"a\\$\"", SHELL_TOKEN_COMMAND, true, true},
      {"\"$(echo \\x)\"", SHELL_TOKEN_ARGUMENT, true, false},
      {"x\"$(echo \\x)\"", SHELL_TOKEN_COMMAND, true, false},
      {"'a\\q'", SHELL_TOKEN_ARGUMENT, true, false},
      {"x'a\\q'", SHELL_TOKEN_COMMAND, true, false},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    char source[128];
    size_t length =
        (size_t)snprintf(source, sizeof(source), "echo %s", cases[i].word);
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, length, NULL));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(token.position == 0 && token.length == 4);
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(token.position == 5 && token.start == source + 5 &&
          token.length == strlen(cases[i].word) &&
          token.type == cases[i].type && token.is_quoted == cases[i].quoted &&
          token.is_escaped == cases[i].escaped);
    CHECK(!shell_tokenizer_next(&state, &token));
    CHECK(token.type == SHELL_TOKEN_END && token.start == NULL &&
          token.length == 0 && state.position == length);
  }
  return true;
}

/* An unfinished ANSI-C quote still owns its escaped apostrophes and all
 * subsequent literal expansion-looking bytes. Exercise both the public
 * diagnostic lexer and the fragment iterator used by lexical consumers. */
static bool unfinished_ansi_word_fragments(void) {
  static const char *const unfinished[] = {
      "$'a\\' $x",     "$'a\\' $(x)",   "$'a\\' <(x)", "$'a\\' `x`",
      "$'a\\' $((1))", "$\\\n'a\\' $x", "p$'a\\' $x",
  };
  for (size_t i = 0; i < sizeof unfinished / sizeof *unfinished; ++i) {
    const char *word = unfinished[i];
    size_t length = strlen(word);
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, word, length, NULL));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(token.position == 0 && token.length == length);
    CHECK(!shell_tokenizer_token_has_variable(&token));
    CHECK(!shell_tokenizer_next(&state, &token));
    for (unsigned opaque = 0; opaque < 2; ++opaque) {
      shell_word_fragment_scan_t scan = {.skip_unsupported_parameter = opaque};
      shell_word_fragment_view_t view = {.start = SIZE_MAX};
      CHECK(!shell_source_next_word_fragment(word, length, &scan, &view));
      CHECK(view.start == SIZE_MAX);
    }
  }
  static const struct {
    const char *word;
    shell_word_fragment_kind_t first, second;
    size_t first_end, second_start, second_end;
  } complete[] = {
      {"$'a\\' $x'$y", SHELL_WORD_FRAGMENT_ANSI_C,
       SHELL_WORD_FRAGMENT_PARAMETER, 9, 9, 11},
      {"$x$'a\\' $y'", SHELL_WORD_FRAGMENT_PARAMETER,
       SHELL_WORD_FRAGMENT_ANSI_C, 2, 2, 11},
      {"$'a\\' $(x)'<(x)", SHELL_WORD_FRAGMENT_ANSI_C,
       SHELL_WORD_FRAGMENT_PROCESS, 11, 11, 15},
  };
  for (size_t i = 0; i < sizeof complete / sizeof *complete; ++i) {
    const char *word = complete[i].word;
    size_t length = strlen(word);
    shell_word_fragment_scan_t scan = {0};
    shell_word_fragment_view_t view;
    CHECK(shell_source_next_word_fragment(word, length, &scan, &view));
    CHECK(view.start == 0 && view.after == complete[i].first_end &&
          view.kind == complete[i].first);
    CHECK(shell_source_next_word_fragment(word, length, &scan, &view));
    CHECK(view.start == complete[i].second_start &&
          view.after == complete[i].second_end &&
          view.kind == complete[i].second);
    CHECK(!shell_source_next_word_fragment(word, length, &scan, &view));
  }
  const char earlier[] = "$x$'a\\' $y";
  shell_word_fragment_scan_t scan = {0};
  shell_word_fragment_view_t view;
  CHECK(shell_source_next_word_fragment(earlier, sizeof earlier - 1, &scan,
                                        &view));
  CHECK(view.kind == SHELL_WORD_FRAGMENT_PARAMETER && view.after == 2);
  CHECK(!shell_source_next_word_fragment(earlier, sizeof earlier - 1, &scan,
                                         &view));
  return true;
}

/* Redirect recognition owns the logical operator boundary. In particular a
 * continuation can join << or <<<, but the third '<' is not delimiter data. */
static bool shared_heredoc_operator_boundary(void) {
  static const struct {
    const char *source, *redirect;
    shell_token_type_t type;
    bool quoted, escaped, error;
    size_t token_count;
  } cases[] = {
      {"cat 2<\\\n<-'E'\n\t$(ignored)\n\tE\necho ok", "2<\\\n<-'E'",
       SHELL_TOKEN_HEREDOC, true, true, false, 5},
      {"cat <\\\n<\\\n< x", "<\\\n<\\\n<", SHELL_TOKEN_HERESTRING, false, true,
       false, 3},
      {"cat <<-# comment\n", "<<-", SHELL_TOKEN_HEREDOC, false, false, true, 3},
      {"cat <<\\\n'E", "<<\\\n'E", SHELL_TOKEN_HEREDOC, true, true, true, 2},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, length, NULL));
    size_t count = 0;
    while (shell_tokenizer_next(&state, &token)) {
      if (++count == 2) {
        CHECK(token.type == cases[i].type && token.position == 4 &&
              token.start == source + 4 &&
              token.length == strlen(cases[i].redirect) &&
              memcmp(token.start, cases[i].redirect, token.length) == 0 &&
              token.is_quoted == cases[i].quoted &&
              token.is_escaped == cases[i].escaped);
      }
      if (count == 4)
        CHECK(token.length == 4 && memcmp(token.start, "echo", 4) == 0);
    }
    CHECK(count == cases[i].token_count &&
          state.heredoc_error == cases[i].error && state.position == length);
  }
  return true;
}

/* Finding a quote in an early array element must not drop an escape in a
 * later nested operand (nor turn child-list escapes into outer metadata). */
static bool remaining_array_word_metadata(void) {
  static const struct {
    const char *source;
    bool escaped;
  } cases[] = {
      {"a=(\"quoted\" ${x:-\"q\"} ${x:-a\\ b})", true},
      {"a=(\"quoted\" ${x:-\"q\"} ${x:-$(echo \\x)})", false},
      {"a=(\"quoted\" ${x:-\"q\"} # \\ignored\n x)", false},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, length, NULL));
    CHECK(shell_tokenizer_next(&state, &token));
    CHECK(token.type == SHELL_TOKEN_ARRAY_ASSIGNMENT && token.is_quoted &&
          token.is_escaped == cases[i].escaped && token.start == source &&
          token.length == length);
    CHECK(!shell_tokenizer_next(&state, &token));
  }
  return true;
}

/* Removing physical line continuations must not change the lexical type
 * of a literal exclamation mark after a redirect or ordinary argument. */
static bool literal_negator_logical_boundary(void) {
  static const struct {
    const char *source;
    shell_token_type_t type;
  } cases[] = {
      {"echo >!", SHELL_TOKEN_ARGUMENT},
      {"echo > !", SHELL_TOKEN_ARGUMENT},
      {"echo >\\\n!", SHELL_TOKEN_ARGUMENT},
      {"echo <<<!", SHELL_TOKEN_ARGUMENT},
      {"echo <<<\\\n!", SHELL_TOKEN_ARGUMENT},
      {"echo <!", SHELL_TOKEN_ARGUMENT},
      {"echo &>!", SHELL_TOKEN_ARGUMENT},
      {"echo >&-!", SHELL_TOKEN_ARGUMENT},
      {"echo >&-\\\n!", SHELL_TOKEN_ARGUMENT},
      {"echo !", SHELL_TOKEN_ARGUMENT},
      {"!>f", SHELL_TOKEN_PIPE_NEGATE},
      {"!\\\n>f", SHELL_TOKEN_PIPE_NEGATE},
      {"! echo", SHELL_TOKEN_PIPE_NEGATE},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, length, NULL));
    bool found = false;
    while (shell_tokenizer_next(&state, &token)) {
      if (token.length == 1 && token.start[0] == '!') {
        CHECK(!found && token.type == cases[i].type && !token.is_quoted &&
              !token.is_escaped);
        found = true;
      }
    }
    CHECK(found && state.position == length);
  }
  return true;
}

/* Quoted prefixes start a word even when the next byte could be a pipeline
 * negator at a fresh word boundary. Neither public tokenizer may discard it. */
static bool quoted_negator_word_ownership(void) {
  static const struct {
    const char *source, *word;
    unsigned negations;
  } cases[] = {
      {"\"a\"!", "\"a\"!", 0},
      {"'a'! b", "'a'!", 0},
      {"echo \"a\"!", "\"a\"!", 0},
      {"echo >\"a\"!", "\"a\"!", 0},
      {"\"\"!>f", "\"\"!", 0},
      {"echo ''!", "''!", 0},
      {"echo \"a\"!\\\n b", "\"a\"!", 0},
      {"! \"a\"! b", "\"a\"!", 1},
      {"echo x | \"a\"!", "\"a\"!", 0},
      {"echo 'a'!; echo b", "'a'!", 0},
      {"echo \"a\"!@(x)", "\"a\"!@(x)", 0},
      {"echo \"a\"!''", "\"a\"!''", 0},
  };
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    const char *source = cases[i].source;
    const char *word = strstr(source, cases[i].word);
    CHECK(word != NULL);
    size_t length = strlen(source), word_length = strlen(cases[i].word);
    size_t position = (size_t)(word - source);
    shell_tokenizer_state_t state;
    shell_token_t token;
    CHECK(shell_tokenizer_init(&state, source, length, NULL));
    unsigned negations = 0;
    bool found = false;
    while (shell_tokenizer_next(&state, &token)) {
      negations += token.type == SHELL_TOKEN_PIPE_NEGATE;
      if (token.position == position) {
        CHECK(!found && token.is_quoted &&
              shell_token_type_is_word(token.type));
        CHECK(token.start == word && token.length >= word_length);
        CHECK(shell_source_skip_escaped_line_endings(
                  source, token.position + token.length,
                  token.position + word_length) ==
              token.position + token.length);
        found = true;
      }
    }
    CHECK(found && negations == cases[i].negations && state.position == length);
    shell_limits_t limits = SHELL_LIMITS_DEFAULT;
    limits.strict_mode = true;
    shell_parse_result_t result;
    CHECK(shell_parse_fast(source, length, &limits, &result) == SHELL_OK);
    shell_command_t *commands = NULL;
    size_t count = 0;
    CHECK(shell_tokenize_commands(source, length, &commands, &count) ==
          SHELL_TOKENIZE_OK);
    found = false;
    negations = 0;
    for (size_t j = 0; j < count; ++j) {
      negations += commands[j].pipeline_negation_count;
      for (size_t k = 0; k < commands[j].token_count; ++k) {
        const shell_token_t *retained = &commands[j].tokens[k];
        if (retained->position == position) {
          CHECK(!found && retained->is_quoted &&
                shell_token_type_is_word(retained->type));
          CHECK(retained->start == word && retained->length >= word_length);
          CHECK(shell_source_skip_escaped_line_endings(
                    source, retained->position + retained->length,
                    retained->position + word_length) ==
                retained->position + retained->length);
          found = true;
        }
      }
    }
    shell_commands_free(commands, count);
    CHECK(found && negations == cases[i].negations);
  }
  return true;
}

int main(void) {
  static const struct {
    const char *name;
    bool (*run)(void);
  } cases[] = {
      {"literal negator logical boundary", literal_negator_logical_boundary},
      {"quoted negator word ownership", quoted_negator_word_ownership},
      {"shared token traits", shared_token_traits},
      {"shared quote and variable scans", shared_quote_and_variable_scans},
      {"unfinished ANSI word fragments", unfinished_ansi_word_fragments},
      {"shared heredoc operator boundary", shared_heredoc_operator_boundary},
      {"remaining array word metadata", remaining_array_word_metadata},
      {"nested arithmetic frame limit", nested_arithmetic_frame_limit},
      {"allocating parser work cutoffs", allocating_parser_work_cutoffs},
      {"queued child keeps depth-first work budget",
       queued_child_keeps_depth_first_work_budget},
      {"queued task outlives the walk that queued it",
       queued_task_outlives_collecting_walk},
      {"case for first esac", test_case_for_first_esac},
      {"case for first esac received", test_case_for_first_esac_received},
      {"nested received child bounded stack", nested_received_child_stack},
      {"nested contextual scanner bounded stack",
       nested_contextual_scanner_stack},
      {"nested substitution bounded stack", nested_substitution_stack},
      {"nested conditional bounded stack", nested_conditional_stack},
      {"nested indexed assignment bounded stack",
       nested_indexed_assignment_stack},
      {"received conditional operator frontier",
       received_conditional_operator_frontier},
      {"received conditional trivia metadata",
       received_conditional_trivia_metadata},
      {"round19 condition extra_word", round19_condition_extra_word},
      {"round19 condition semicolon", round19_condition_semicolon},
      {"round19 condition ampersand", round19_condition_ampersand},
      {"round19 condition extra_closer", round19_condition_extra_closer},
      {"round19 condition missing_group_closer",
       round19_condition_missing_group_closer},
      {"round19 condition group_extra_word",
       round19_condition_group_extra_word},
      {"round19 condition group_boolean_closer",
       round19_condition_group_boolean_closer},
      {"round19 condition orphan_pipe", round19_condition_orphan_pipe},
      {"round19 condition orphan_semicolon",
       round19_condition_orphan_semicolon},
      {"round19 condition comparison_extra_word",
       round19_condition_comparison_extra_word},
      {"round19 condition nested_group_closer",
       round19_condition_nested_group_closer},
      {"round19 condition orphan_closer", round19_condition_orphan_closer},
      {"round19 condition negated_orphan_closer",
       round19_condition_negated_orphan_closer},
      {"round19 condition numeric_extra_word",
       round19_condition_numeric_extra_word},
      {"round19 case after document", round19_case_after_document},
      {"heredoc descriptor delimiter", heredoc_descriptor_delimiter},
      {"control lists after pending heredocs",
       test_control_lists_after_pending_heredocs},
      {"round19 controls", round19_controls},
      {"closed case in diagnostic source",
       test_closed_case_in_diagnostic_source},
      {"received heredoc expansion features",
       test_received_heredoc_expansion_features},
      {"array assignment quote metadata", test_array_assignment_quote_metadata},
      {"received array assignment tokens",
       test_received_array_assignment_tokens},
      {"loop pipeline modifiers", test_loop_pipeline_modifiers},
      {"fast closed case diagnostic prefix",
       fast_closed_case_diagnostic_prefix},
      {"compound tail after empty body", test_compound_tail_after_empty_body},
      {"reattached token buffer growth", test_reattached_token_buffer_growth},
      {"round16 array plain bracket", round16_array_plain_bracket},
      {"round16 array semicolon", round16_array_semicolon},
      {"round16 array space", round16_array_space},
      {"round16 array pipe", round16_array_pipe},
      {"round16 array background", round16_array_background},
      {"round16 array closing paren", round16_array_closing_paren},
      {"round16 array heredoc shaped", round16_array_heredoc_shaped},
      {"round16 array comment shaped", round16_array_comment_shaped},
      {"round16 array quoted member", round16_array_quoted_member},
      {"round16 array logical keyword", round16_array_logical_keyword},
      {"round16 array word suffix", round16_array_word_suffix},
      {"round16 array indexed compound", round16_array_indexed_compound},
      {"round16 array multiple arrays", round16_array_multiple_arrays},
      {"round16 array append array", round16_array_append_array},
      {"round16 array explicit array index",
       round16_array_explicit_array_index},
      {"round16 array array bracket member",
       round16_array_array_bracket_member},
      {"round16 array parameter member", round16_array_parameter_member},
      {"round16 array nested child member", round16_array_nested_child_member},
      {"round16 array after timing", round16_array_after_timing},
      {"round16 array after negation", round16_array_after_negation},
      {"round16 array inside loop", round16_array_inside_loop},
      {"round16 array inside branch", round16_array_inside_branch},
      {"round16 array inside case arm", round16_array_inside_case_arm},
      {"round16 array inside function", round16_array_inside_function},
      {"round16 array child", round16_array_child},
      {"round16 array process child", round16_array_process_child},
      {"round16 array quoted child", round16_array_quoted_child},
      {"round16 array parameter child", round16_array_parameter_child},
      {"round16 array arithmetic child", round16_array_arithmetic_child},
      {"round16 array backtick child", round16_array_backtick_child},
      {"round16 array heredoc child", round16_array_heredoc_child},
      {"round16 array pending heredoc", round16_array_pending_heredoc},
      {"round16 invalid declaration name", round16_invalid_declaration_name},
      {"round16 invalid bracket name", round16_invalid_bracket_name},
      {"round16 invalid bracket closing paren",
       round16_invalid_bracket_closing_paren},
      {"round16 invalid heredoc shaped name",
       round16_invalid_heredoc_shaped_name},
      {"round16 invalid declaration prefix",
       round16_invalid_declaration_prefix},
      {"round16 invalid keyword name", round16_invalid_keyword_name},
      {"round16 invalid separated declarator",
       round16_invalid_separated_declarator},
      {"round16 invalid continued declarator",
       round16_invalid_continued_declarator},
      {"round16 invalid quoted name", round16_invalid_quoted_name},
      {"round16 invalid nested command child",
       round16_invalid_nested_command_child},
      {"round16 invalid nested process child",
       round16_invalid_nested_process_child},
      {"round16 invalid conditional branch",
       round16_invalid_conditional_branch},
      {"round16 invalid loop body", round16_invalid_loop_body},
      {"round16 invalid pending document", round16_invalid_pending_document},
      {"coprocess function controls", coprocess_function_controls},
      {"coprocess array controls", coprocess_array_controls},
      {"for header rejects mixed body forms",
       for_header_rejects_mixed_body_forms},
      {"case recovery rejects unmatched parenthesis",
       case_recovery_rejects_unmatched_parenthesis},
      {"case recovery requires pipeline stage",
       case_recovery_requires_pipeline_stage},
      {"case recovery requires group content",
       case_recovery_requires_group_content},
      {"unframed conditional byte domains", unframed_conditional_byte_domains},
      {"round15 declare star", round15_declare_star},
      {"round15 readonly star", round15_readonly_star},
      {"round15 typeset literal", round15_typeset_literal},
      {"round15 local literal", round15_local_literal},
      {"round15 export literal", round15_export_literal},
      {"round15 declare append", round15_declare_append},
      {"round15 declare parameter", round15_declare_parameter},
      {"round15 declare question", round15_declare_question},
      {"round15 declare extglob", round15_declare_extglob},
      {"round15 declare second operand", round15_declare_second_operand},
      {"round15 declare logical name", round15_declare_logical_name},
      {"round15 declare multiple indexes", round15_declare_multiple_indexes},
      {"round15 declare quoted index", round15_declare_quoted_index},
      {"round15 declare after timing", round15_declare_after_timing},
      {"round15 declare after negation", round15_declare_after_negation},
      {"round15 declare conditional", round15_declare_conditional},
      {"round15 declare loop", round15_declare_loop},
      {"round15 indexed semicolon", round15_indexed_semicolon},
      {"round15 indexed pipe", round15_indexed_pipe},
      {"round15 indexed blank", round15_indexed_blank},
      {"round15 indexed shift", round15_indexed_shift},
      {"round15 indexed parenthesis", round15_indexed_parenthesis},
      {"round15 indexed nested child", round15_indexed_nested_child},
      {"round15 indexed extglob suffix", round15_indexed_extglob_suffix},
      {"round15 heredoc leading pipe", round15_heredoc_leading_pipe},
      {"round15 heredoc redirect", round15_heredoc_redirect},
      {"round15 heredoc semicolon", round15_heredoc_semicolon},
      {"round15 heredoc background chain", round15_heredoc_background_chain},
      {"round15 heredoc open if", round15_heredoc_open_if},
      {"round15 heredoc nested closed child",
       round15_heredoc_nested_closed_child},
      {"round15 heredoc later backtick", round15_heredoc_later_backtick},
      {"round15 heredoc invalid connector", round15_heredoc_invalid_connector},
      {"round15 heredoc invalid group", round15_heredoc_invalid_group},
      {"round15 heredoc later backtick redirect",
       round15_heredoc_later_backtick_redirect},
      {"round15 heredoc malformed loop", round15_heredoc_malformed_loop},
      {"round15 heredoc malformed function",
       round15_heredoc_malformed_function},
      {"round15 quoted open child", round15_quoted_open_child},
      {"round15 parameter open child", round15_parameter_open_child},
      {"round15 quoted backtick", round15_quoted_backtick},
      {"coprocess pathname controls", coprocess_pathname_controls},
      {"received child translation controls",
       received_child_translation_controls},
      {"control after compound if marker", control_after_compound_if_marker},
      {"case recovery preserves operator grammar",
       case_recovery_preserves_operator_grammar},
      {"received raw process unsupported prefix",
       received_raw_process_unsupported_prefix},
      {"round13 opaque operand pipe", round13_opaque_operand_pipe},
      {"round13 opaque operand redirect", round13_opaque_operand_redirect},
      {"round13 opaque operand backtick", round13_opaque_operand_backtick},
      {"round13 opaque operand parameter", round13_opaque_operand_parameter},
      {"round13 opaque operand legacy", round13_opaque_operand_legacy},
      {"round13 opaque operand nested", round13_opaque_operand_nested},
      {"round13 opaque operand assignment", round13_opaque_operand_assignment},
      {"round13 opaque operand herestring", round13_opaque_operand_herestring},
      {"round13 opaque pattern operand", round13_opaque_pattern_operand},
      {"round13 opaque operand subshell", round13_opaque_operand_subshell},
      {"round13 opaque operand arithmetic", round13_opaque_operand_arithmetic},
      {"round13 opaque operand glob", round13_opaque_operand_glob},
      {"round13 opaque operand if", round13_opaque_operand_if},
      {"round13 opaque operand pattern subshell",
       round13_opaque_operand_pattern_subshell},
      {"round13 opaque parameter star", round13_opaque_parameter_star},
      {"round13 opaque parameter question", round13_opaque_parameter_question},
      {"round13 opaque parameter bracket", round13_opaque_parameter_bracket},
      {"round13 opaque parameter extglob", round13_opaque_parameter_extglob},
      {"round13 opaque parameter quoted prefix",
       round13_opaque_parameter_quoted_prefix},
      {"round13 opaque parameter bracket member",
       round13_opaque_parameter_bracket_member},
      {"round13 opaque parameter contextual blank",
       round13_opaque_parameter_contextual_blank},
      {"round13 opaque parameter posix class",
       round13_opaque_parameter_posix_class},
      {"round13 opaque parameter negated bracket",
       round13_opaque_parameter_negated_bracket},
      {"round13 opaque parameter logical opener",
       round13_opaque_parameter_logical_opener},
      {"round13 opaque parameter quoted member",
       round13_opaque_parameter_quoted_member},
      {"round13 positive controls", round13_positive_controls},
      {"round14 loop subshell glob", round14_loop_subshell_glob},
      {"round14 until subshell boundary", round14_until_subshell_boundary},
      {"round14 loop condition kind", round14_loop_condition_kind},
      {"round14 loop arithmetic condition", round14_loop_arithmetic_condition},
      {"round14 loop conditional then arithmetic",
       round14_loop_conditional_then_arithmetic},
      {"round14 arithmetic for boundary", round14_arithmetic_for_boundary},
      {"round14 nested loop boundary", round14_nested_loop_boundary},
      {"round14 loop body timing", round14_loop_body_timing},
      {"round14 loop body negation", round14_loop_body_negation},
      {"round14 loop body variables", round14_loop_body_variables},
      {"round14 loop body redirect", round14_loop_body_redirect},
      {"round14 loop body heredoc", round14_loop_body_heredoc},
      {"round14 loop body pipeline", round14_loop_body_pipeline},
      {"round14 loop body background", round14_loop_body_background},
      {"round14 translated body pipe", round14_translated_body_pipe},
      {"round14 translated body redirect", round14_translated_body_redirect},
      {"round14 translated body parameter", round14_translated_body_parameter},
      {"round14 translated body legacy", round14_translated_body_legacy},
      {"round14 translated body backtick suffix",
       round14_translated_body_backtick_suffix},
      {"round14 translated backtick body", round14_translated_backtick_body},
      {"round14 translated nested parameter",
       round14_translated_nested_parameter},
      {"round14 translated nested arithmetic",
       round14_translated_nested_arithmetic},
      {"round14 translated body substitution",
       round14_translated_body_substitution},
      {"round14 translated body arithmetic",
       round14_translated_body_arithmetic},
      {"round14 translated body glob", round14_translated_body_glob},
      {"round14 translated body conditional",
       round14_translated_body_conditional},
      {"round14 quoted suffix scalar", round14_quoted_suffix_scalar},
      {"round14 quoted suffix positional", round14_quoted_suffix_positional},
      {"round14 quoted suffix braced", round14_quoted_suffix_braced},
      {"round14 quoted suffix after child", round14_quoted_suffix_after_child},
      {"round14 compatibility controls", round14_compatibility_controls},
      {"round12 compound append subshell", round12_compound_append_subshell},
      {"round12 compound append brace", round12_compound_append_brace},
      {"round12 compound append child", round12_compound_append_child},
      {"round12 compound append function", round12_compound_append_function},
      {"combined append prefix controls", combined_append_prefix_controls},
      {"round12 extglob escape", round12_extglob_escape},
      {"round12 extglob quote", round12_extglob_quote},
      {"round12 parameter escape", round12_parameter_escape},
      {"round12 parameter quote", round12_parameter_quote},
      {"round12 array escape", round12_array_escape},
      {"round12 indexed element escape", round12_indexed_element_escape},
      {"round12 index escape", round12_index_escape},
      {"round12 contextual word quote", round12_contextual_word_quote},
      {"round12 contextual word escape", round12_contextual_word_escape},
      {"parameter metadata controls", parameter_metadata_controls},
      {"received parameter word metadata", received_parameter_word_metadata},
      {"round12 encoded fragment pipe", round12_encoded_fragment_pipe},
      {"round12 encoded fragment prefix", round12_encoded_fragment_prefix},
      {"round12 encoded fragment redirect", round12_encoded_fragment_redirect},
      {"round12 encoded fragment backtick", round12_encoded_fragment_backtick},
      {"round12 encoded fragment nested", round12_encoded_fragment_nested},
      {"round12 encoded fragment assignment",
       round12_encoded_fragment_assignment},
      {"round12 encoded fragment herestring",
       round12_encoded_fragment_herestring},
      {"round12 encoded fragment bad parameter",
       round12_encoded_fragment_bad_parameter},
      {"round12 encoded fragment legacy", round12_encoded_fragment_legacy},
      {"round12 encoded fragment subshell", round12_encoded_fragment_subshell},
      {"round12 encoded fragment variable", round12_encoded_fragment_variable},
      {"round12 encoded fragment arithmetic",
       round12_encoded_fragment_arithmetic},
      {"round12 encoded fragment glob", round12_encoded_fragment_glob},
      {"round12 encoded fragment if", round12_encoded_fragment_if},
      {"round12 positive controls", round12_positive_controls},
      {"round11 opaque suffix substitution",
       round11_opaque_suffix_substitution},
      {"round11 opaque suffix variable", round11_opaque_suffix_variable},
      {"round11 opaque suffix arithmetic", round11_opaque_suffix_arithmetic},
      {"round11 opaque suffix glob", round11_opaque_suffix_glob},
      {"round11 opaque suffix if", round11_opaque_suffix_if},
      {"round11 join suffix pipe", round11_join_suffix_pipe},
      {"round11 translated child suffix pipe",
       round11_translated_child_suffix_pipe},
      {"round11 join suffix redirect", round11_join_suffix_redirect},
      {"round11 join suffix backtick", round11_join_suffix_backtick},
      {"round11 join suffix features", round11_join_suffix_features},
      {"round11 positive controls", round11_positive_controls},
      {"round11 legacy command kind", round11_legacy_command_kind},
      {"round11 legacy expansion kind", round11_legacy_expansion_kind},
      {"round11 legacy command extent", round11_legacy_command_extent},
      {"round11 legacy expansion extent", round11_legacy_expansion_extent},
      {"round11 legacy nested substitution extent",
       round11_legacy_nested_substitution_extent},
      {"round11 legacy conditional extent", round11_legacy_conditional_extent},
      {"round11 legacy array extent", round11_legacy_array_extent},
      {"modern arithmetic controls", modern_arithmetic_controls},
      {"received heredoc expansion features",
       received_heredoc_expansion_features},
      {"empty heredoc delimiter controls", empty_heredoc_delimiter_controls},
      {"heredoc literal prefix preserves diagnostic",
       heredoc_literal_prefix_preserves_diagnostic},
      {"word data preserves expansion diagnostic",
       word_data_preserves_expansion_diagnostic},
      {"received raw process child grammar",
       received_raw_process_child_grammar},
      {"unsupported conditional open child",
       unsupported_conditional_open_child},
      {"received arithmetic expansion features",
       received_arithmetic_expansion_features},
      {"received expression closing metadata",
       received_expression_closing_metadata},
      {"round10 legacy glob", round10_legacy_glob},
      {"round10 legacy blank", round10_legacy_blank},
      {"round10 legacy pipe", round10_legacy_pipe},
      {"round10 legacy background", round10_legacy_background},
      {"round10 legacy redirect", round10_legacy_redirect},
      {"round10 legacy semicolon", round10_legacy_semicolon},
      {"round10 legacy group", round10_legacy_group},
      {"round10 legacy continued opener", round10_legacy_continued_opener},
      {"round10 legacy parameter boundary", round10_legacy_parameter_boundary},
      {"round10 legacy conditional boundary",
       round10_legacy_conditional_boundary},
      {"round10 legacy substitution boundary",
       round10_legacy_substitution_boundary},
      {"round10 legacy process boundary", round10_legacy_process_boundary},
      {"round10 legacy pending heredoc", round10_legacy_pending_heredoc},
      {"round10 legacy quoted", round10_legacy_quoted},
      {"round10 legacy expandable heredoc", round10_legacy_expandable_heredoc},
      {"round10 legacy literal controls", round10_legacy_literal_controls},
      {"round10 encoded then bad pipe", round10_encoded_then_bad_pipe},
      {"round10 encoded then bad redirect", round10_encoded_then_bad_redirect},
      {"round10 encoded then bad backtick", round10_encoded_then_bad_backtick},
      {"round10 encoded operand controls", round10_encoded_operand_controls},
      {"round10 invalid arithmetic kind", round10_invalid_arithmetic_kind},
      {"round9 case close scalar assignment",
       round9_case_close_scalar_assignment},
      {"round9 case close bracket pipe", round9_case_close_bracket_pipe},
      {"round9 case close bracket ampersand",
       round9_case_close_bracket_ampersand},
      {"round9 case close bracket redirect",
       round9_case_close_bracket_redirect},
      {"round9 case close bracket blank", round9_case_close_bracket_blank},
      {"round9 case close arithmetic", round9_case_close_arithmetic},
      {"round9 case close array", round9_case_close_array},
      {"round9 case close index assignment",
       round9_case_close_index_assignment},
      {"round9 case close parameter assignment",
       round9_case_close_parameter_assignment},
      {"round9 case close declaration", round9_case_close_declaration},
      {"round9 case close array declaration",
       round9_case_close_array_declaration},
      {"round9 case close else", round9_case_close_else},
      {"round9 case close elif", round9_case_close_elif},
      {"round9 case close loop body", round9_case_close_loop_body},
      {"round9 case close then loop", round9_case_close_then_loop},
      {"round9 case close then function", round9_case_close_then_function},
      {"round9 brace close then loop", round9_brace_close_then_loop},
      {"round9 brace close then function", round9_brace_close_then_function},
      {"round9 group close then function", round9_group_close_then_function},
      {"round9 arithmetic close then loop", round9_arithmetic_close_then_loop},
      {"round9 conditional close then loop",
       round9_conditional_close_then_loop},
      {"round9 if close then function", round9_if_close_then_function},
      {"round9 nested arithmetic carryover",
       round9_nested_arithmetic_carryover},
      {"round9 nested quoted arithmetic", round9_nested_quoted_arithmetic},
      {"round9 nested process arithmetic", round9_nested_process_arithmetic},
      {"round9 arithmetic quote extent", round9_arithmetic_quote_extent},
      {"round9 arithmetic parameter extent",
       round9_arithmetic_parameter_extent},
      {"round9 arithmetic subscript extent",
       round9_arithmetic_subscript_extent},
      {"round9 arithmetic array extent", round9_arithmetic_array_extent},
      {"round9 arithmetic command extent", round9_arithmetic_command_extent},
      {"round9 arithmetic conditional extent",
       round9_arithmetic_conditional_extent},
      {"round9 arithmetic pending heredoc extent",
       round9_arithmetic_pending_heredoc_extent},
      {"round9 positive controls", round9_positive_controls},
      {"round8 loop conditional", round8_loop_conditional},
      {"round8 loop arithmetic", round8_loop_arithmetic},
      {"round8 loop array", round8_loop_array},
      {"round8 loop scalar assignment", round8_loop_scalar_assignment},
      {"round8 loop index assignment", round8_loop_index_assignment},
      {"round8 loop blank bracket", round8_loop_blank_bracket},
      {"round8 loop bracket pipe", round8_loop_bracket_pipe},
      {"round8 loop bracket ampersand", round8_loop_bracket_ampersand},
      {"round8 loop bracket hash", round8_loop_bracket_hash},
      {"round8 loop array index value", round8_loop_array_index_value},
      {"round8 loop parameter assignment", round8_loop_parameter_assignment},
      {"round8 loop arithmetic for", round8_loop_arithmetic_for},
      {"round8 named coproc if", round8_named_coproc_if},
      {"round8 unnamed coproc if", round8_unnamed_coproc_if},
      {"round8 keyword function if", round8_keyword_function_if},
      {"round8 case terminate comment", round8_case_terminate_comment},
      {"round8 case fallthrough comment", round8_case_fallthrough_comment},
      {"round8 case test next comment", round8_case_test_next_comment},
      {"round8 case comment heredoc", round8_case_comment_heredoc},
      {"round8 case comment invalid child", round8_case_comment_invalid_child},
      {"round8 case comment continuation", round8_case_comment_continuation},
      {"round8 malformed arithmetic open paren",
       round8_malformed_arithmetic_open_paren},
      {"round8 malformed arithmetic heredoc",
       round8_malformed_arithmetic_heredoc},
      {"round8 malformed arithmetic carryover",
       round8_malformed_arithmetic_carryover},
      {"round8 positive controls", round8_positive_controls},
      {"round7 nested unary extglob", round7_nested_unary_extglob},
      {"round7 nested lhs extglob", round7_nested_lhs_extglob},
      {"round7 nested regex extglob", round7_nested_regex_extglob},
      {"round7 process literal extglob", round7_process_literal_extglob},
      {"round7 backtick literal extglob", round7_backtick_literal_extglob},
      {"round7 parameter literal extglob", round7_parameter_literal_extglob},
      {"round7 arithmetic literal extglob", round7_arithmetic_literal_extglob},
      {"round7 array literal extglob", round7_array_literal_extglob},
      {"round7 heredoc literal extglob", round7_heredoc_literal_extglob},
      {"round7 nested heredoc literal extglob",
       round7_nested_heredoc_literal_extglob},
      {"round7 herestring literal extglob", round7_herestring_literal_extglob},
      {"round7 conditional bracket pattern",
       round7_conditional_bracket_pattern},
      {"round7 conditional question pattern",
       round7_conditional_question_pattern},
      {"round7 conditional dynamic star", round7_conditional_dynamic_star},
      {"round7 conditional child star", round7_conditional_child_star},
      {"round7 conditional default glob", round7_conditional_default_glob},
      {"round7 conditional default extglob",
       round7_conditional_default_extglob},
      {"round7 conditional nested dynamic pattern",
       round7_conditional_nested_dynamic_pattern},
      {"round7 pattern controls", round7_pattern_controls},
      {"unary predicate retains grammar", unary_predicate_retains_grammar},
      {"conditional angle process operand", conditional_angle_process_operand},
      {"strict control rejects unmatched conditional closer",
       strict_control_rejects_unmatched_conditional_closer},
      {"strict array element requires bracket frame",
       strict_array_element_requires_bracket_frame},
      {"round6 empty selector extent", audit_empty_selector_extent},
      {"round6 invalid selector extent", audit_invalid_selector_extent},
      {"round6 invalid selector child", audit_invalid_selector_child},
      {"round6 unknown parameter operator extent",
       audit_unknown_parameter_operator_extent},
      {"round6 unknown parameter operator child",
       audit_unknown_parameter_operator_child},
      {"round6 unknown parameter operator array",
       audit_unknown_parameter_operator_array},
      {"round6 parameter assignment index child",
       audit_parameter_assignment_index_child},
      {"round6 parameter array index child", audit_parameter_array_index_child},
      {"round6 parameter selector index child",
       audit_parameter_selector_index_child},
      {"round6 parameter double quote child",
       audit_parameter_double_quote_child},
      {"round6 parameter nested quote extent",
       audit_parameter_nested_quote_extent},
      {"round6 parameter nested quote child",
       audit_parameter_nested_quote_child},
      {"round6 parameter case selector child",
       audit_parameter_case_selector_child},
      {"round6 parameter case pattern child",
       audit_parameter_case_pattern_child},
      {"round6 parameter arithmetic command extent",
       audit_parameter_arithmetic_command_extent},
      {"round6 parameter conditional extent",
       audit_parameter_conditional_extent},
      {"round6 parameter pending heredoc extent",
       audit_parameter_pending_heredoc_extent},
      {"round6 malformed quoted expansion admission",
       audit_malformed_quoted_expansion_admission},
      {"round6 malformed heredoc expansion admission",
       audit_malformed_heredoc_expansion_admission},
      {"round5 coproc index semicolon", audit_coproc_index_semicolon},
      {"round5 coproc index pipeline", audit_coproc_index_pipeline},
      {"round5 coproc index background", audit_coproc_index_background},
      {"round5 coproc index blank", audit_coproc_index_blank},
      {"round5 coproc index then array", audit_coproc_index_then_array},
      {"round5 coproc index command child", audit_coproc_index_command_child},
      {"round5 coproc index process child", audit_coproc_index_process_child},
      {"round5 coproc index heredoc", audit_coproc_index_heredoc},
      {"round5 unsupported parameter command child",
       audit_unsupported_parameter_command_child},
      {"round5 unsupported parameter process child",
       audit_unsupported_parameter_process_child},
      {"round5 unsupported parameter child pipe",
       audit_unsupported_parameter_child_pipe},
      {"round5 empty substring word boundary",
       audit_empty_substring_word_boundary},
      {"round5 empty substring command child",
       audit_empty_substring_command_child},
      {"round5 empty substring process child",
       audit_empty_substring_process_child},
      {"round5 empty substring child redirect",
       audit_empty_substring_child_redirect},
      {"round5 nested arithmetic fallback token",
       audit_nested_arithmetic_fallback_token},
      {"round5 nested arithmetic fallback quoted",
       audit_nested_arithmetic_fallback_quoted},
      {"round5 nested arithmetic fallback child",
       audit_nested_arithmetic_fallback_child},
      {"round5 nested arithmetic fallback array",
       audit_nested_arithmetic_fallback_array},
      {"round5 nested arithmetic fallback parameter",
       audit_nested_arithmetic_fallback_parameter},
      {"audit reserved function closer", audit_reserved_function_closer},
      {"audit reserved function closer child",
       audit_reserved_function_closer_child},
      {"audit expansion function name", audit_expansion_function_name},
      {"audit substitution function name", audit_substitution_function_name},
      {"audit contextual function name blank",
       audit_contextual_function_name_blank},
      {"audit contextual function name punctuation",
       audit_contextual_function_name_punctuation},
      {"audit contextual function name child",
       audit_contextual_function_name_child},
      {"audit loop closer case boundary", audit_loop_closer_case_boundary},
      {"audit loop closer if boundary", audit_loop_closer_if_boundary},
      {"audit loop closer brace boundary", audit_loop_closer_brace_boundary},
      {"audit loop closer child extent", audit_loop_closer_child_extent},
      {"audit loop closer heredoc boundary",
       audit_loop_closer_heredoc_boundary},
      {"audit arithmetic fallback admission",
       audit_arithmetic_fallback_admission},
      {"audit arithmetic fallback invalid child",
       audit_arithmetic_fallback_invalid_child},
      {"audit arithmetic fallback quoted", audit_arithmetic_fallback_quoted},
      {"audit arithmetic fallback nested", audit_arithmetic_fallback_nested},
      {"audit arithmetic fallback parameter",
       audit_arithmetic_fallback_parameter},
      {"round4 array unclosed bracket", audit_array_unclosed_bracket},
      {"round4 array protected bracket closer",
       audit_array_protected_bracket_closer},
      {"round4 array malformed substitution child",
       audit_array_malformed_substitution_child},
      {"round4 array bracket parenthesis", audit_array_bracket_parenthesis},
      {"round4 array bracket semicolon", audit_array_bracket_semicolon},
      {"round4 array bracket document punctuation",
       audit_array_bracket_document_punctuation},
      {"round4 array bracket blank glob", audit_array_bracket_blank_glob},
      {"round4 array bracket hash boundary", audit_array_bracket_hash_boundary},
      {"round4 array bracket child extent", audit_array_bracket_child_extent},
      {"round4 coproc compound array operand",
       audit_coproc_compound_array_operand},
      {"round4 coproc pattern operand boundary",
       audit_coproc_pattern_operand_boundary},
      {"round4 coproc array child extent", audit_coproc_array_child_extent},
      {"round4 coproc pattern document boundary",
       audit_coproc_pattern_document_boundary},
      {"round4 coproc adjacent body", audit_coproc_adjacent_body},
      {"round4 function adjacent body", audit_function_adjacent_body},
      {"round4 adjacent body child", audit_adjacent_body_child},
      {"round4 received conditional opener", audit_received_conditional_opener},
      {"audit arithmetic fallback array", audit_arithmetic_fallback_array},
      {"audit conditional opener eof", audit_conditional_opener_eof},
      {"audit conditional function body eof",
       audit_conditional_function_body_eof},
      {"audit conditional coproc body eof", audit_conditional_coproc_body_eof},
      {"audit conditional closed child eof",
       audit_conditional_closed_child_eof},
      {"audit conditional literal unary extglob",
       audit_conditional_literal_unary_extglob},
      {"audit conditional literal lhs extglob",
       audit_conditional_literal_lhs_extglob},
      {"audit conditional literal extglob child",
       audit_conditional_literal_extglob_child},
      {"audit coproc contextual reserved word",
       audit_coproc_contextual_reserved_word},
      {"audit coproc contextual group body",
       audit_coproc_contextual_group_body},
      {"audit coproc contextual if body", audit_coproc_contextual_if_body},
      {"audit coproc contextual conditional body",
       audit_coproc_contextual_conditional_body},
      {"audit coproc contextual case child extent",
       audit_coproc_contextual_case_child_extent},
      {"audit coproc contextual declaration array",
       audit_coproc_contextual_declaration_array},
      {"conditional regex punctuation unclassified",
       conditional_regex_punctuation_unclassified},
      {"conditional redirector not operand",
       conditional_redirector_not_operand},
      {"conditional angle punctuation boundary",
       conditional_angle_punctuation_boundary},
      {"strict control rejects bare conditional",
       strict_control_rejects_bare_conditional},
      {"comment bytes preserve heredoc diagnostic",
       comment_bytes_preserve_heredoc_diagnostic},
      {"case recovery rejects later invalid header",
       case_recovery_rejects_later_invalid_header},
      {"received array fallback child grammar",
       received_array_fallback_child_grammar},
      {"unsupported predicate preserves grammar error",
       unsupported_predicate_preserves_grammar_error},
      {"received case fallback child grammar",
       received_case_fallback_child_grammar},
      {"case pattern child grammar", case_pattern_child_grammar},
      {"unfinished heredoc child grammar", unfinished_heredoc_child_grammar},
      {"case arm redirect grammar state", case_arm_redirect_grammar_state},
      {"compound here-string range capacity",
       compound_herestring_range_capacity},
      {"draft compound here-string range capacity",
       draft_compound_herestring_range_capacity},
      {"draft for case punctuation", draft_for_case_punctuation},
      {"empty case lexical rejection", empty_case_lexical_rejection},
      {"empty case final negation", empty_case_final_negation},
      {"redirect group boundary long prefix",
       redirect_group_boundary_long_prefix},
      {"draft for process word prefix", draft_for_process_word_prefix},
      {"draft for unfinished word retains children",
       draft_for_unfinished_word_retains_children},
      {"draft for unfinished word rejects child",
       draft_for_unfinished_word_rejects_child},
      {"draft loop pending markers", draft_loop_pending_markers},
      {"draft for name children", draft_for_name_children},
      {"heredoc draft delimiter replay exhaustion",
       heredoc_draft_delimiter_replay_exhaustion},
      {"heredoc unprepared body not confirmed",
       heredoc_unprepared_body_not_confirmed},
      {"heredoc decode fill exhaustion", heredoc_decode_fill_exhaustion},
      {"supported tokenizer work error classification",
       supported_tokenizer_work_error_classification},
      {"audit unfinished word range", audit_unfinished_word_range},
      {"audit heredoc delimiter frame work",
       audit_heredoc_delimiter_frame_work},
      {"audit parameter glob prefilter work",
       audit_parameter_glob_prefilter_work},
      {"audit literal heredoc newline work",
       audit_literal_heredoc_newline_work},
      {"checked arithmetic unit store expression and value",
       arithmetic_unit_store_checked_values},
      {"arithmetic for exact source fields",
       arithmetic_for_exact_field_boundaries},
      {"arithmetic update incoming numeric bindings",
       arithmetic_update_resolves_against_incoming_bindings},
      {"arithmetic for phase value and writes",
       arithmetic_for_phase_value_and_store_are_separate},
      {"arithmetic for nonlocal transfer",
       arithmetic_for_control_nonlocal_transfer_never_advances},
      {"arithmetic for phase control and status",
       arithmetic_for_control_preserves_completed_body_status},
      {"arithmetic for private body inventory",
       arithmetic_for_private_body_inventory_is_not_source_admission},
      {"arithmetic for absolute source coordinates",
       arithmetic_for_absolute_source_coordinates},
      {"audit arithmetic blank work", audit_arithmetic_blank_work},
      {"audit arithmetic identifier work", audit_arithmetic_identifier_work},
      {"audit arithmetic unary replay work",
       audit_arithmetic_unary_replay_work},
      {"audit loop record layout (carryover)", audit_loop_record_layout},
      {"audit case in loop word roles", audit_case_in_loop_word_roles},
      {"audit expansion metadata search work",
       audit_expansion_metadata_search_work},
      {"audit conditional frame line work", audit_conditional_frame_line_work},
      {"audit conditional parameter name work",
       audit_conditional_parameter_name_work},
      {"audit conditional arithmetic projection work",
       audit_conditional_arithmetic_projection_work},
      {"audit scalar arithmetic prescreen work",
       audit_scalar_arithmetic_prescreen_work},
      {"audit fast range trim work", audit_fast_range_trim_work},
      {"audit fast comment work", audit_fast_comment_work},
      {"audit unfinished extglob range", audit_unfinished_extglob_range},
      {"audit declaration equals search work",
       audit_declaration_equals_search_work},
      {"audit arithmetic feature blank work",
       audit_arithmetic_feature_blank_work},
      {"audit combined redirect gap work", audit_combined_redirect_gap_work},
      {"audit conditional rhs quote work", audit_conditional_rhs_quote_work},
      {"audit source document operator work",
       audit_source_document_operator_work},
      {"audit builtin scalar parameter work",
       audit_builtin_scalar_parameter_work},
      {"audit builtin word projection work",
       audit_builtin_word_projection_work},
      {"audit static value nul search work",
       audit_static_value_nul_search_work},
      {"audit single quote frame work", audit_single_quote_frame_work},
      {"audit double quote frame work", audit_double_quote_frame_work},
      {"audit ANSI-C quote frame work", audit_ansi_quote_frame_work},
      {"audit shared variable frame work", audit_shared_variable_frame_work},
      {"audit semantic blank work", audit_semantic_blank_work},
      {"audit empty comment work", audit_empty_comment_work},
      {"audit reverse continuation work", audit_reverse_continuation_work},
      {"audit multiline declarator context",
       audit_multiline_declarator_context},
      {"audit contextual name work", audit_contextual_name_work},
      {"audit inline reverse parity", audit_inline_reverse_parity},
      {"audit inline reverse work", audit_inline_reverse_work},
      {"audit extglob opener work", audit_extglob_opener_work},
      {"audit fd move suffix work", audit_fd_move_suffix_work},
      {"audit named fd parameter work", audit_named_fd_parameter_work},
      {"audit heredoc fragment probe work", audit_heredoc_fragment_probe_work},
      {"audit loop compound word roles", audit_loop_compound_word_roles},
      {"audit committed function body (carryover)",
       audit_committed_function_body},
      {"audit token fragment gap work", audit_token_fragment_gap_work},
      {"audit literal escape probe work", audit_literal_escape_probe_work},
      {"audit heredoc operator probe work", audit_heredoc_operator_probe_work},
      {"audit quote projection work", audit_quote_projection_work},
      {"audit empty process elision work", audit_empty_process_elision_work},
      {"audit conditional trivia work", audit_conditional_trivia_work},
      {"audit word decoder work", audit_word_decoder_work},
      {"closed array element grammar", closed_array_element_grammar},
      {"diagnostic function name required", diagnostic_function_name_required},
      {"diagnostic function compound required",
       diagnostic_function_compound_required},
      {"diagnostic coproc operand required",
       diagnostic_coproc_operand_required},
      {"diagnostic coproc reserved operand",
       diagnostic_coproc_reserved_operand},
      {"diagnostic orphan control marker", diagnostic_orphan_control_marker},
      {"diagnostic loop list phases", diagnostic_loop_list_phases},
      {"closed case reserved recovery", closed_case_reserved_recovery},
      {"coproc combined redirect operand", coproc_combined_redirect_operand},
      {"open child control error propagation",
       open_child_control_error_propagation},
      {"diagnostic for keyword prefix", diagnostic_for_keyword_prefix},
      {"pending function declarator prefix",
       pending_function_declarator_prefix},
      {"diagnostic for body markers", diagnostic_for_body_markers},
      {"shorthand function body role", shorthand_function_body_role},
      {"function declarator group boundaries",
       function_declarator_group_boundaries},
      {"spaced function declarator", spaced_function_declarator},
      {"diagnostic control committed errors",
       diagnostic_control_committed_errors},
      {"open child projection limit", open_child_projection_limit},
      {"diagnostic control suffix validation",
       diagnostic_control_suffix_validation},
      {"open child status only documents", open_child_status_only_documents},
      {"audit function body word roles", audit_function_body_word_roles},
      {"audit middle group record flags", audit_middle_group_record_flags},
      {"audit unsupported parameter lexical recovery",
       audit_unsupported_parameter_lexical_recovery},
      {"audit function declarator group feature",
       audit_function_declarator_group_feature},
      {"audit function declarator prefix features",
       audit_function_declarator_prefix_features},
      {"audit coproc compound body boundary",
       audit_coproc_compound_body_boundary},
      {"audit redirect operand work", audit_redirect_operand_work},
      {"audit allocating declarator group context",
       audit_allocating_declarator_group_context},
      {"audit pending body continuation work",
       audit_pending_body_continuation_work},
      {"function name lexical role", function_name_lexical_role},
      {"audit case document continuation work",
       audit_case_document_continuation_work},
      {"audit continuation word frontier", audit_continuation_word_frontier},
      {"audit public declarator group context",
       audit_public_declarator_group_context},
      {"audit declaration final backslash", audit_declaration_final_backslash},
      {"audit case list document work", audit_case_list_document_work},
      {"audit nested case document blanks", audit_nested_case_document_blanks},
      {"audit declaration continuation work",
       audit_declaration_continuation_work},
      {"audit shell word work accounting", audit_shell_word_work_accounting},
      {"audit structured keyword continuation work",
       audit_structured_keyword_continuation_work},
      {"audit list keyword continuation work",
       audit_list_keyword_continuation_work},
      {"audit conditional extglob metadata",
       audit_conditional_extglob_metadata},
      {"audit logical continuation work accounting",
       audit_logical_continuation_work_accounting},
      {"audit io number work accounting", audit_io_number_work_accounting},
      {"audit raw variable work accounting",
       audit_raw_variable_work_accounting},
      {"audit raw whitespace work accounting",
       audit_raw_whitespace_work_accounting},
      {"case projection in a function body", function_body_case_projection},
      {"audit case comment boundaries", audit_case_comment_boundaries},
      {"audit parameter selector escapes",
       audit_parameter_selector_escape_metadata},
      {"audit PID replacement globs", audit_pid_replacement_globs},
      {"audit keyword function names", audit_keyword_function_names},
      {"audit logical function declarators",
       audit_logical_function_declarators},
      {"audit function declarator subshell end",
       audit_function_declarator_subshell_end},
      {"audit shorthand function body boundary",
       audit_shorthand_function_body_boundary},
      {"quoted backtick brace dispatch", quoted_backtick_brace_dispatch},
      {"arithmetic for separator count", arithmetic_for_separator_count},
      {"case arm compound scope", case_arm_compound_scope},
      {"modifier only binary operand", modifier_only_binary_operand},
      {"conditional marker order", conditional_marker_order},
      {"conditional marker scope", conditional_marker_scope},
      {"mixed group delimiter order", mixed_group_delimiter_order},
      {"case terminator redirect operand", case_terminator_redirect_operand},
      {"list loop multiline in", list_loop_multiline_in},
      {"coproc initial reserved word", coproc_initial_reserved_word},
      {"coproc second reserved word", coproc_second_reserved_word},
      {"compound loop condition ranges", compound_loop_condition_ranges},
      {"short loop header range retained", short_loop_header_range_retained},
      {"coproc declaration array token", coproc_declaration_array_token},
      {"unauthorized compound assignment group",
       unauthorized_compound_assignment_group},
      {"coproc declaration pathname role", coproc_declaration_pathname_role},
      {"pending conditional operand", pending_conditional_operand},
      {"pending loop operand", pending_loop_operand},
      {"pending pipe negation role", pending_pipe_negation_role},
      {"pending pipe time role", pending_pipe_time_role},
      {"simple command group boundary", simple_command_group_boundary},
      {"orphan brace word role", orphan_brace_word_role},
      {"implicit prefix closer", implicit_prefix_closer},
      {"diagnostic negation newline boundary",
       diagnostic_negation_newline_boundary},
      {"empty case with loop", empty_case_with_loop},
      {"case pattern control word role", case_pattern_control_word_role},
      {"parenthesis cache array context", parenthesis_cache_array_context},
      {"brace fragment extglob context", brace_fragment_extglob_context},
      {"control list pipeline prefix reset",
       control_list_pipeline_prefix_reset},
      {"control unmatched parenthesis validation",
       control_unmatched_parenthesis_validation},
      {"control unfinished subscript validation",
       control_unfinished_subscript_validation},
      {"control orphan case terminator validation",
       control_orphan_case_terminator_validation},
      {"control coproc list completeness", control_coproc_list_completeness},
      {"nested coproc case extent", nested_coproc_case_extent},
      {"coproc case iterator ownership", coproc_case_iterator_ownership},
      {"arithmetic for header extent", arithmetic_for_header_extent},
      {"coproc case document ownership", coproc_case_document_ownership},
      {"short loop header word roles", short_loop_header_word_roles},
      {"loop required body marker", loop_required_body_marker},
      {"loop duplicate body marker", loop_duplicate_body_marker},
      {"loop required nonempty lists", loop_required_nonempty_lists},
      {"loop expression command marker", loop_expression_command_marker},
      {"coproc assignment extent", coproc_assignment_extent},
      {"command body conditional token", command_body_conditional_token},
      {"command body arithmetic token", command_body_arithmetic_token},
      {"command body group ownership", command_body_group_ownership},
      {"coproc assignment pathname roles", coproc_assignment_pathname_roles},
      {"nested keyword function case extent",
       nested_keyword_function_case_extent},
      {"keyword function document ownership",
       keyword_function_document_ownership},
      {"compound coproc continues validation",
       compound_coproc_continues_validation},
      {"loop marker group ownership", loop_marker_group_ownership},
      {"unsupported control operator chain",
       unsupported_control_operator_chain},
      {"function declaration continues strict validation",
       function_declaration_continues_validation},
      {"reserved words do not declare functions",
       reserved_word_empty_group_validation},
      {"case control validation continues", case_control_continues_validation},
      {"loop markers cannot cross case arms", loop_case_arm_scope_validation},
      {"orphan list separators", orphan_list_separator_validation},
      {"required if lists", required_if_list_validation},
      {"required structural group content", required_structural_group_content},
      {"compound tail word validation", compound_tail_word_validation},
      {"list-loop header grammar", list_loop_header_validation},
      {"explicit for-list spans", for_list_spans},
      {"declaration array document boundary",
       declaration_array_document_boundary},
      {"declaration array adjacent hash", declaration_array_adjacent_hash},
      {"array element list operator validation",
       array_element_list_operator_validation},
      {"compound assignment adjacent pathname features",
       compound_assignment_adjacent_pathname_features},
      {"compound assignment adjacent prefix framing",
       compound_assignment_adjacent_prefix_framing},
      {"compound assignment adjacent word extent",
       compound_assignment_adjacent_word_extent},
      {"blocked array assignment word boundary",
       blocked_array_assignment_word_boundary},
      {"array comment substitution validation",
       array_comment_substitution_validation},
      {"array comment hidden invalid substitution",
       array_comment_hidden_invalid_substitution},
      {"blocked subscript validation", blocked_subscript_validation},
      {"document before case pattern", document_before_case_pattern},
      {"document after case pattern", document_after_case_pattern},
      {"pipeline time document projection", pipeline_time_document_projection},
      {"nested pipeline time document", nested_pipeline_time_document},
      {"arithmetic command comparison validation",
       arithmetic_command_comparison_validation},
      {"processor source-owned conditional",
       processor_source_owned_conditional},
      {"transform source-owned boundaries", transform_source_owned_boundaries},
      {"ASCII island diagnostic", ascii_island_diagnostic},
      {"rejected conditional children", rejected_conditional_children},
      {"group here-string chain", group_here_string_chain},
      {"indirect parameter transforms", indirect_parameter_transforms},
      {"nested if group features", nested_if_group_features},
      {"closed child requires complete grammar",
       closed_child_requires_complete_grammar},
      {"open child rejects received errors",
       open_child_rejects_received_errors},
      {"heredoc brace guard", heredoc_brace_guard},
      {"heredoc if guard", heredoc_if_guard},
      {"heredoc case guard", heredoc_case_guard},
      {"heredoc arithmetic guard", heredoc_arithmetic_guard},
      {"heredoc conditional guard", heredoc_conditional_guard},
      {"case pattern byte domains", case_pattern_byte_domains},
      {"compound array byte domains", compound_array_byte_domains},
      {"compound array comment features", compound_array_comment_features},
      {"compound array full globs", compound_array_full_globs},
      {"compound array index scope", compound_array_index_scope},
      {"compound array assignment value scope",
       compound_array_assignment_value_scope},
      {"compound array conditional words", compound_array_conditional_words},
      {"compound array word globs", compound_array_word_globs},
      {"nested case array features", nested_case_array_features},
      {"feature recursion boundary", feature_recursion_boundary},
      {"feature recursion exhaustion", feature_recursion_exhaustion},
      {"named fd after brace", named_fd_after_brace},
      {"negative parentheses budget", negative_parentheses_budget},
      {"negative arithmetic command budget",
       negative_arithmetic_command_budget},
      {"negative array budget", negative_array_budget},
      {"clipped arithmetic command budget", clipped_arithmetic_command_budget},
      {"clipped array budget", clipped_array_budget},
      {"arithmetic PID spelling", arithmetic_pid_spelling},
      {"strict arithmetic frame", strict_arithmetic_frame},
      {"bracket initial extglob", bracket_initial_extglob},
      {"parameter initial extglob", parameter_initial_extglob},
      {"clipped arithmetic cache budget", clipped_arithmetic_cache_budget},
      {"clipped parameter cache budget", clipped_parameter_cache_budget},
      {"clipped quote cache budget", clipped_quote_cache_budget},
      {"clipped parenthesis cache budget", clipped_parenthesis_cache_budget},
      {"substitution leading document subscript",
       substitution_leading_document_subscript},
      {"lookahead leading document subscript",
       lookahead_leading_document_subscript},
      {"substitution combined append subscript",
       substitution_combined_append_subscript},
      {"lookahead combined append subscript",
       lookahead_combined_append_subscript},
      {"first document sequence context", first_document_sequence_context},
      {"later combined append operand frame",
       later_combined_append_operand_frame},
      {"named fd subscript punctuation", named_fd_subscript_punctuation},
      {"named fd document punctuation", named_fd_document_punctuation},
      {"substitution leading redirect subscript",
       substitution_leading_redirect_subscript},
      {"heredoc leading redirect subscript",
       heredoc_leading_redirect_subscript},
      {"protected bracket scratch", protected_bracket_scratch},
      {"negative indexed assignment scratch",
       negative_indexed_assignment_scratch},
      {"negative declaration indexed scratch",
       negative_declaration_indexed_scratch},
      {"named fd non-word whitespace", named_fd_non_word_whitespace},
      {"named fd raw close boundary", named_fd_raw_close_boundary},
      {"heredoc reserved prefix subscript", heredoc_reserved_prefix_subscript},
      {"clobber redirect features", clobber_redirect_features},
      {"contextual subscript extglob features",
       contextual_subscript_extglob_features},
      {"bracket extglob features", bracket_extglob_features},
      {"ordinary glob scratch", ordinary_glob_scratch},
      {"ordinary expansion scratch", ordinary_expansion_scratch},
      {"ordinary assignment scratch", ordinary_assignment_scratch},
      {"declaration operand scratch", declaration_operand_scratch},
      {"ordinary bracket draft capacity", ordinary_bracket_draft_capacity},
      {"extglob depth fallback", extglob_depth_fallback},
      {"extglob depth refusal work", extglob_depth_refusal_work},
      {"structural recursive lexical limit", structural_recursive_lexing},
      {"structural root document queue", structural_root_document_queue},
      {"structural child document queue", structural_child_document_queue},
      {"structural delimiter document queue",
       structural_delimiter_document_queue},
      {"structural root case nesting", structural_root_case_nesting},
      {"structural child case nesting", structural_child_case_nesting},
      {"structural literal delimiter nesting",
       structural_literal_delimiter_nesting},
      {"structural document span table", structural_document_span_table},
      {"isolated word structural limit", isolated_word_structural_limit},
      {"backtick file substitution features",
       backtick_file_substitution_features},
      {"truncated group document features", truncated_group_document_features},
      {"truncated stage redirect background",
       truncated_stage_redirect_background},
      {"truncated stage resumed background",
       truncated_stage_resumed_background},
      {"truncated compound background projection",
       truncated_compound_background_projection},
      {"truncated empty compound pipeline projection",
       truncated_empty_compound_pipeline_projection},
      {"truncated diagnostic projection precedence",
       truncated_diagnostic_projection_precedence},
      {"truncated complete groups only", truncated_complete_groups_only},
      {"truncated complete case clauses only",
       truncated_complete_case_clauses_only},
      {"truncated pipeline open parent", truncated_pipeline_open_parent},
      {"truncated pipeline open origin", truncated_pipeline_open_origin},
      {"truncated pipeline open successor", truncated_pipeline_open_successor},
      {"truncated pipeline open first range",
       truncated_pipeline_open_first_range},
      {"diagnostic open parent pipeline metadata",
       diagnostic_open_parent_pipeline_metadata},
      {"diagnostic completed heredoc prefix",
       diagnostic_completed_heredoc_prefix},
      {"diagnostic unfinished heredoc body",
       diagnostic_unfinished_heredoc_body},
      {"truncated document pipeline feature",
       truncated_document_pipeline_feature},
      {"truncated document background feature",
       truncated_document_background_feature},
      {"escaped backslash pipeline boundary",
       escaped_backslash_pipeline_boundary},
      {"escaped backslash graph spans", escaped_backslash_graph_spans},
      {"escaped backslash partial graph boundary",
       escaped_backslash_partial_graph_boundary},
      {"diagnostic unfinished here-string ranges",
       diagnostic_unfinished_herestring_ranges},
      {"final backslash here-string ranges", final_backslash_herestring_ranges},
      {"final backslash combined redirect", final_backslash_combined_redirect},
      {"interleaved source workspaces", interleaved_source_workspaces},
      {"public conditional lexical limit", public_conditional_lexical_limit},
      {"final backslash legacy output", final_backslash_legacy_output},
      {"final backslash group here-string features",
       final_backslash_group_herestring_features},
      {"indexed subscript feature scope", indexed_subscript_feature_scope},
      {"indexed value pathname context", indexed_value_pathname_context},
      {"indexed assignment word roles", indexed_assignment_word_roles},
      {"declaration indexed pathname context",
       declaration_indexed_pathname_context},
      {"substitution contextual subscript", substitution_contextual_subscript},
      {"heredoc contextual subscript", heredoc_contextual_subscript},
      {"literal extglob matched pair context",
       literal_extglob_matched_pair_context},
      {"literal parameter matched pair context",
       literal_parameter_matched_pair_context},
      {"literal arithmetic matched pair context",
       literal_arithmetic_matched_pair_context},
      {"literal extglob escape ownership", literal_extglob_escape_ownership},
      {"literal redirect operand token class",
       literal_redirect_operand_token_class},
      {"literal array named fd classification",
       literal_array_named_fd_classification},
      {"literal redirect comment operand", literal_redirect_comment_operand},
      {"literal group brace word roles", literal_group_brace_word_roles},
      {"literal pid parameter spelling", literal_pid_parameter_spelling},
      {"heredoc PID escape metadata", heredoc_pid_escape_metadata},
      {"heredoc received extglob metadata", heredoc_received_extglob_metadata},
      {"heredoc dollar extglob prefix", heredoc_dollar_extglob_prefix},
      {"heredoc missing strip-tabs operator",
       heredoc_missing_strip_tabs_operator},
      {"literal contextual subscript spelling",
       literal_contextual_subscript_spelling},
      {"heredoc cache full declaration key",
       heredoc_cache_full_declaration_key},
      {"literal heredoc tab after escape", literal_heredoc_tab_after_escape},
      {"literal empty timed background", literal_empty_timed_background},
      {"literal background document spacing",
       literal_background_document_spacing},
      {"literal group pending heredoc queue",
       literal_group_pending_heredoc_queue},
      {"array cache negative depth", array_cache_negative_depth},
      {"array cache positive depth", array_cache_positive_depth},
      {"parameter selector glob features", parameter_selector_globs},
      {"parameter value bracket scratch", parameter_value_bracket_scratch},
      {"legacy bracket extglob target", legacy_bracket_extglob_target},
      {"literal fragment cache extent", literal_fragment_cache_extent},
      {"nested literal delimiter", nested_literal_delimiter},
      {"nested delimiter feature work", nested_delimiter_feature_work},
      {"literal fragment cache depth", literal_fragment_cache_depth},
      {"arithmetic cache bounded view", arithmetic_cache_view_extent},
      {"depth-limited negative cache", depth_limited_negative_cache},
      {"arithmetic cache child depth", arithmetic_cache_child_depth},
      {"mixed expansion depth", mixed_expansion_depth},
      {"bracket logical head", bracket_logical_head},
      {"bracket empty quote members", bracket_empty_quote_members},
      {"bracket overlapping candidates", bracket_overlapping_candidates},
      {"bracket empty process members", bracket_empty_process_members},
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
      {"arithmetic command subshell fallback",
       arithmetic_command_subshell_fallback},
      {"rejected conditional kind", rejected_conditional_kind},
      {"conditional closer process word", conditional_closer_process_word},
      {"conditional pending process word", conditional_pending_process_word},
      {"conditional operand closer EOF", conditional_operand_closer_eof},
      {"case pending process pattern", case_pending_process_pattern},
      {"unfinished duplication operand span",
       unfinished_duplication_operand_span},
      {"heredoc capacity preserves links", heredoc_capacity_preserves_links},
      {"later combined append open subscript",
       later_combined_append_open_subscript},
      {"later combined append subscript boundaries",
       later_combined_append_subscript_boundaries},
      {"later combined append command reset",
       later_combined_append_command_reset},
      {"later combined append quoted assignment",
       later_combined_append_quoted_assignment},
      {"later combined append quoted subscript boundaries",
       later_combined_append_quoted_subscript_boundaries},
      {"quoted function declarators", quoted_function_declarators},
      {"later combined append loop grammar",
       later_combined_append_loop_grammar},
      {"fragmented glob type sequence", fragmented_glob_type_sequence},
      {"compound redirect sequence order", compound_redirect_sequence_order},
      {"heredoc does not mask missing redirect",
       heredoc_does_not_mask_missing_redirect},
      {"heredoc operator is structural", heredoc_operator_is_structural},
      {"byte admission stops at work limit",
       byte_admission_stops_at_work_limit},
      {"structured source length preflight",
       structured_source_length_preflight},
      {"env name rejects embedded NUL", env_name_rejects_embedded_nul},
      {"env name verifies long assignment", env_name_verifies_long_assignment},
      {"env name write independent work scope",
       env_name_write_independent_work_scope},
      {"incomplete heredoc retains strip tabs",
       incomplete_heredoc_retains_strip_tabs},
      {"malformed heredoc name bounds", malformed_heredoc_name_bounds},
      {"heredoc cache declaration identity",
       heredoc_cache_declaration_identity},
      {"array-element named fd unsupported",
       array_element_named_fd_unsupported},
      {"unsupported semantics precede capacity",
       unsupported_semantics_precede_capacity},
      {"unfinished command subscript rejected",
       unfinished_command_subscript_rejected},
      {"assignment pipeline policy", assignment_pipeline_policy},
      {"assignment logical list policy", assignment_logical_list_policy},
      {"case body adjacent negation boundary",
       case_body_adjacent_negation_boundary},
      {"nested case terminator features", nested_case_terminator_features},
      {"case selector pattern features", case_selector_pattern_features},
      {"case parameter pattern features", case_parameter_pattern_features},
      {"compound index parentheses", compound_index_parentheses},
      {"compound index hash boundary", compound_index_hash_boundary},
      {"compound literal case word", compound_literal_case_word},
      {"nested compound index document", nested_compound_index_document},
      {"compound index document projection",
       compound_index_document_projection},
      {"compound index escape metadata", compound_index_escape_metadata},
      {"loop range body features", loop_range_body_features},
      {"loop index assignment features", loop_index_assignment_features},
      {"compound assignment prefix retained",
       compound_assignment_prefix_retained},
      {"loop pathname word roles", loop_pathname_word_roles},
      {"unsupported conditional closing state",
       unsupported_conditional_closing_state},
      {"empty compound pipeline background",
       empty_compound_pipeline_background},
      {"round18 conditional single quote", round18_conditional_single_quote},
      {"round18 conditional unary double quote",
       round18_conditional_unary_double_quote},
      {"round18 conditional ansi quote", round18_conditional_ansi_quote},
      {"round18 conditional file operand", round18_conditional_file_operand},
      {"round18 conditional variable name", round18_conditional_variable_name},
      {"round18 conditional terminal operand",
       round18_conditional_terminal_operand},
      {"round18 conditional left comparison",
       round18_conditional_left_comparison},
      {"round18 conditional right comparison",
       round18_conditional_right_comparison},
      {"round18 conditional numeric operand",
       round18_conditional_numeric_operand},
      {"round18 conditional file comparison",
       round18_conditional_file_comparison},
      {"round18 conditional quoted pattern member",
       round18_conditional_quoted_pattern_member},
      {"round18 conditional extglob member",
       round18_conditional_extglob_member},
      {"round18 conditional regex operand", round18_conditional_regex_operand},
      {"round18 conditional parameter operand",
       round18_conditional_parameter_operand},
      {"round18 conditional parameter escape",
       round18_conditional_parameter_escape},
      {"round18 conditional escaped space", round18_conditional_escaped_space},
      {"round18 conditional escaped pattern",
       round18_conditional_escaped_pattern},
      {"round18 conditional quoted escape", round18_conditional_quoted_escape},
      {"round18 conditional boolean group", round18_conditional_boolean_group},
      {"round18 conditional boolean group escape",
       round18_conditional_boolean_group_escape},
      {"round18 conditional literal backslash",
       round18_conditional_literal_backslash},
      {"round18 conditional trailing continuation",
       round18_conditional_trailing_continuation},
      {"round18 conditional unary continuation",
       round18_conditional_unary_continuation},
      {"round18 conditional comparison continuation",
       round18_conditional_comparison_continuation},
      {"round18 conditional boolean continuation",
       round18_conditional_boolean_continuation},
      {"round18 conditional boolean trivia",
       round18_conditional_boolean_trivia},
      {"round18 conditional leading trivia",
       round18_conditional_leading_trivia},
      {"round18 operand group", round18_operand_group},
      {"round18 operand pipeline", round18_operand_pipeline},
      {"round18 operand background", round18_operand_background},
      {"round18 operand heredoc", round18_operand_heredoc},
      {"round18 operand herestring", round18_operand_herestring},
      {"round18 operand combined redirect", round18_operand_combined_redirect},
      {"round18 operand combined append", round18_operand_combined_append},
      {"round18 operand star parameter", round18_operand_star_parameter},
      {"round18 operand status parameter", round18_operand_status_parameter},
      {"round18 operand pid parameter", round18_operand_pid_parameter},
      {"round18 operand continued parameter",
       round18_operand_continued_parameter},
      {"round18 operand quoted child", round18_operand_quoted_child},
      {"round18 operand nested glob", round18_operand_nested_glob},
      {"round18 operand equality", round18_operand_equality},
      {"round18 operand inequality", round18_operand_inequality},
      {"round18 operand nested command", round18_operand_nested_command},
      {"round18 operand nested process", round18_operand_nested_process},
      {"round18 operand nested quoted", round18_operand_nested_quoted},
      {"round18 operand nested parameter", round18_operand_nested_parameter},
      {"received function declarator group context",
       received_function_declarator_group_context},
      {"received case pattern group context",
       received_case_pattern_group_context},
      {"round18 operand selector pipe", round18_operand_selector_pipe},
      {"round18 operand selector background",
       round18_operand_selector_background},
      {"round18 operand selector document", round18_operand_selector_document},
      {"round18 operand selector here string",
       round18_operand_selector_here_string},
      {"round18 operand selector combined", round18_operand_selector_combined},
      {"round18 operand controls", round18_operand_controls},
      {"received pattern context grammar", received_pattern_context_grammar},
      {"received case selector word context",
       received_case_selector_word_context},
      {"received case special tail tokens", received_case_special_tail_tokens},
  };
  unsigned failures = 0;
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    bool ok = cases[i].run();
    printf("%s: %s\n", ok ? "PASS" : "FAIL", cases[i].name);
    failures += !ok;
  }
  return failures != 0;
}
