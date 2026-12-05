#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "../src/shell_processor_internal.h"
#include "../src/shell_source_internal.h"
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
  shell_source_workspace_scope_t previous =
      shell_source_workspace_begin(word, length, workspace, size);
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
  shell_source_workspace_end(previous);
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
  shell_source_workspace_scope_t previous =
      shell_source_workspace_begin(word, length, workspace, size);
  shell_source_pending_heredoc_t pending;
  bool ok =
      shell_source_probe_heredoc_delimiter(word, length, &position, &pending) ==
      SHELL_HEREDOC_WORD_INVALID;
  shell_source_workspace_end(previous);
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

int main(void) {
  static const struct {
    const char *name;
    bool (*run)(void);
  } cases[] = {
      {"literal redirect comment operand", literal_redirect_comment_operand},
      {"literal group brace word roles", literal_group_brace_word_roles},
      {"literal pid parameter spelling", literal_pid_parameter_spelling},
      {"literal contextual subscript spelling",
       literal_contextual_subscript_spelling},
      {"heredoc cache full declaration key",
       heredoc_cache_full_declaration_key},
      {"literal heredoc tab after escape", literal_heredoc_tab_after_escape},
      {"literal group pending heredoc queue",
       literal_group_pending_heredoc_queue},
      {"array cache negative depth", array_cache_negative_depth},
      {"array cache positive depth", array_cache_positive_depth},
      {"parameter selector glob features", parameter_selector_globs},
      {"parameter value bracket scratch", parameter_value_bracket_scratch},
      {"legacy bracket extglob target", legacy_bracket_extglob_target},
      {"literal fragment cache extent", literal_fragment_cache_extent},
      {"literal fragment cache depth", literal_fragment_cache_depth},
      {"arithmetic cache bounded view", arithmetic_cache_view_extent},
      {"depth-limited negative cache", depth_limited_negative_cache},
      {"arithmetic cache child depth", arithmetic_cache_child_depth},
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
