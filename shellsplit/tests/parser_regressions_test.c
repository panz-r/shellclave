#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "shell_abstract.h"
#include "shell_sequence.h"
#include "shell_source.h"
#include <stdlib.h>
#if defined(__unix__) || defined(__APPLE__)
#include <sys/mman.h>
#include <unistd.h>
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
      {"fragmented glob type sequence", fragmented_glob_type_sequence},
      {"heredoc does not mask missing redirect",
       heredoc_does_not_mask_missing_redirect},
      {"env name rejects embedded NUL", env_name_rejects_embedded_nul},
      {"incomplete heredoc retains strip tabs",
       incomplete_heredoc_retains_strip_tabs},
      {"malformed heredoc name bounds", malformed_heredoc_name_bounds},
      {"heredoc cache declaration identity",
       heredoc_cache_declaration_identity},
  };
  unsigned failures = 0;
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    bool ok = cases[i].run();
    printf("%s: %s\n", ok ? "PASS" : "FAIL", cases[i].name);
    failures += !ok;
  }
  return failures != 0;
}
