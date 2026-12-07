#define _POSIX_C_SOURCE 200809L
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "shell_ast_generator.h"
#include "shell_processor.h"
#include "shell_source.h"
#include "shell_tokenizer.h"
#include "shell_tokenizer_full.h"

static bool parse_positive_count(const char *text, size_t *value) {
  while (isspace((unsigned char)*text))
    text++;
  char *end = NULL;
  errno = 0;
  unsigned long long parsed = strtoull(text, &end, 10);
  if (text[0] == '-' || errno || end == text || *end != '\0' || parsed == 0 ||
      parsed > SIZE_MAX)
    return false;
  *value = (size_t)parsed;
  return true;
}

static bool parse_seed(const char *text, uint64_t *value) {
  while (isspace((unsigned char)*text))
    text++;
  char *end = NULL;
  errno = 0;
  unsigned long long parsed = strtoull(text, &end, 10);
  if (text[0] == '-' || errno || end == text || *end != '\0' ||
      parsed > UINT64_MAX)
    return false;
  *value = (uint64_t)parsed;
  return true;
}

static size_t inspect_nodes(const ast_node_t *node, uint32_t *types,
                            bool *valid) {
  if (!node)
    return 0;
  if ((unsigned)node->type > AST_TIME) {
    *valid = false;
    return 0;
  }
  *types |= UINT32_C(1) << node->type;
  return 1 + inspect_nodes(node->child, types, valid) +
         inspect_nodes(node->next, types, valid);
}

static uint32_t metadata_mask(const shell_ast_t *ast) {
  return (uint32_t)ast->has_valid_structure |
         (uint32_t)ast->has_unclosed_quote << 1 |
         (uint32_t)ast->has_unclosed_paren << 2 |
         (uint32_t)ast->has_unclosed_brace << 3 | (uint32_t)ast->has_case << 4 |
         (uint32_t)ast->has_loops << 5 | (uint32_t)ast->has_conditionals << 6 |
         (uint32_t)ast->has_process_sub << 7 | (uint32_t)ast->has_heredoc << 8 |
         (uint32_t)ast->has_arithmetic << 9 | (uint32_t)ast->has_glob << 10 |
         (uint32_t)ast->has_redirect << 11 | (uint32_t)ast->has_subshell << 12 |
         (uint32_t)ast->has_binary << 13 |
         (uint32_t)ast->has_control_char << 14 |
         (uint32_t)ast->has_high_bytes << 15;
}

static bool token_is_pipeline_prefix(shell_token_type_t type) {
  return type == SHELL_TOKEN_PIPE_NEGATE || type == SHELL_TOKEN_PIPE_TIME ||
         type == SHELL_TOKEN_PIPE_TIME_OPTION;
}

/* The allocating tokenizer retains structural prefix tokens, while the fast
 * range begins at the first actual stage token. Derive that exact boundary
 * independently from the full token stream; an all-modifier empty timed
 * pipeline deliberately retains the first prefix byte as its nonempty range. */
static size_t expected_fast_stage_start(const shell_command_t *command) {
  if (!command || command->token_count == 0)
    return command ? command->start_pos : 0;
  for (size_t token = 0; token < command->token_count; token++)
    if (!token_is_pipeline_prefix(command->tokens[token].type))
      return command->tokens[token].position;
  return command->tokens[0].position;
}

static bool validate_metadata(const shell_ast_t *ast, uint32_t *types) {
  if (!ast || !ast->root)
    return false;
  bool valid = true;
  uint32_t node_types = 0;
  size_t nodes = inspect_nodes(ast->root, &node_types, &valid);
  if (!valid || nodes != ast->node_count ||
      ast->has_case != !!(node_types & (UINT32_C(1) << AST_CASE)) ||
      ast->has_loops != !!(node_types & (UINT32_C(1) << AST_LOOP)) ||
      ast->has_conditionals != !!(node_types & (UINT32_C(1) << AST_IF)) ||
      ast->has_process_sub !=
          !!(node_types & (UINT32_C(1) << AST_PROCESS_SUB)) ||
      ast->has_heredoc != !!(node_types & (UINT32_C(1) << AST_HEREDOC)) ||
      ast->has_arithmetic != !!(node_types & (UINT32_C(1) << AST_ARITHMETIC)) ||
      ast->has_glob != !!(node_types & (UINT32_C(1) << AST_GLOB)) ||
      ast->has_redirect != !!(node_types & (UINT32_C(1) << AST_REDIRECT)) ||
      ast->has_subshell != !!(node_types & ((UINT32_C(1) << AST_SUBSHELL) |
                                            (UINT32_C(1) << AST_BACKTICK))) ||
      shell_ast_is_valid(ast) != ast->has_valid_structure ||
      shell_ast_has_unclosed_quote(ast) != ast->has_unclosed_quote ||
      shell_ast_has_unclosed_paren(ast) != ast->has_unclosed_paren ||
      shell_ast_has_unclosed_brace(ast) != ast->has_unclosed_brace)
    return false;
  *types |= node_types;
  return true;
}

/* The canonical boundary accepts only static numeric arithmetic. Bash resolves
 * identifiers recursively, so even a syntactically harmless `x - y` can read
 * values which become arithmetic program text at execution time. Keep this
 * generator oracle independent from the semantic gate under test. */
static bool ast_has_dynamic_arithmetic(const ast_node_t *node) {
  if (!node)
    return false;
  if (node->type == AST_ARITHMETIC && node->value) {
    for (const unsigned char *p = (const unsigned char *)node->value; *p; p++)
      if (!isdigit(*p) && !isspace(*p) && !strchr("()+-*/%<>&|^!~?:,=", *p))
        return true;
  }
  return ast_has_dynamic_arithmetic(node->child) ||
         ast_has_dynamic_arithmetic(node->next);
}

/* The generator emits literal, one-star and bracket-expression patterns. */
static bool ast_has_bracket_case(const ast_node_t *node) {
  if (!node)
    return false;
  return (node->type == AST_CASE && node->control_word &&
          strchr(node->control_word, '[')) ||
         ast_has_bracket_case(node->child) || ast_has_bracket_case(node->next);
}

static bool seed_zero_is_stable(void) {
  shell_ast_generator_t *generator = shell_ast_generator_create(0);
  shell_ast_t *ast = shell_ast_generator_generate(generator);
  char buffer[128] = {0};
  bool stable = ast &&
                shell_ast_serialize(ast, buffer, sizeof(buffer)) == buffer &&
                strcmp(buffer, "ps< /tmp/test2.txt ; id> /tmp/test0.txt") == 0;
  shell_ast_destroy(ast);
  shell_ast_generator_destroy(generator);
  return stable;
}

static bool control_serialization_is_posix(void) {
  char buffer[128] = {0};
  bool valid = true;

  shell_ast_t *conditional = shell_ast_create();
  if (conditional) {
    conditional->root = shell_ast_add_if(
        conditional, shell_ast_add_command(conditional, "test"),
        shell_ast_add_command(conditional, "echo"));
    valid =
        valid && conditional->root != NULL &&
        shell_ast_serialize(conditional, buffer, sizeof(buffer)) == buffer &&
        strcmp(buffer, "if test; then echo; fi") == 0;
  } else {
    valid = false;
  }
  shell_ast_destroy(conditional);

  shell_ast_t *loop = shell_ast_create();
  if (loop) {
    loop->root = shell_ast_add_loop(loop, "for", "entry",
                                    shell_ast_add_glob(loop, "*.c"),
                                    shell_ast_add_command(loop, "cat"));
    valid = valid && loop->root != NULL &&
            shell_ast_serialize(loop, buffer, sizeof(buffer)) == buffer &&
            strcmp(buffer, "for entry in *.c; do cat; done") == 0;
  } else {
    valid = false;
  }
  shell_ast_destroy(loop);

  shell_ast_t *selection = shell_ast_create();
  if (selection) {
    selection->root = shell_ast_add_case(
        selection, "$value", "yes", shell_ast_add_command(selection, "echo"));
    valid = valid && selection->root != NULL &&
            shell_ast_serialize(selection, buffer, sizeof(buffer)) == buffer &&
            strcmp(buffer, "case $value in yes) echo ;; esac") == 0;
  } else {
    valid = false;
  }
  shell_ast_destroy(selection);

  return valid;
}

static int verify_command(const char *cmd, size_t cmd_len,
                          bool expects_parse_success,
                          bool expects_canonical_success) {
  shell_parse_result_t result = {0};
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  limits.strict_mode = true;
  shell_error_t err = shell_parse_fast(cmd, cmd_len, &limits, &result);

  if (expects_parse_success) {
    if (err != SHELL_OK) {
      printf("FAIL: expected parse success but got error %d for: %s\n", err,
             cmd);
      return 1;
    }
  } else {
    if (err == SHELL_OK) {
      printf("FAIL: invalid syntax not detected: %s\n", cmd);
      return 1;
    }
  }

  shell_command_t *commands = NULL;
  size_t command_count = 0;
  bool full_ok = (shell_tokenize_commands(cmd, strlen(cmd), &commands,
                                          &command_count) == SHELL_TOKENIZE_OK);

  shell_processed_commands_t processed = {0};
  shell_process_status_t process_status =
      shell_process_commands(cmd, strlen(cmd), NULL, &processed);
  bool proc_ok = process_status == SHELL_PROCESS_OK;

  int failed = 0;
  if (expects_parse_success &&
      (!full_ok || proc_ok != expects_canonical_success ||
       (!expects_canonical_success &&
        process_status != SHELL_PROCESS_EPARSE))) {
    printf("FAIL: parser disagreement (fast=%d full=%d processor=%d "
           "expected-canonical=%d status=%d) for: %s\n",
           err == SHELL_OK, full_ok, proc_ok, expects_canonical_success,
           process_status, cmd);
    failed = 1;
  } else if (expects_parse_success && expects_canonical_success &&
             ((result.group_count == 0 &&
               (result.count != command_count ||
                processed.command_count != command_count)) ||
              (result.group_count != 0 &&
               processed.command_count > command_count))) {
    printf("FAIL: parser count disagreement (fast=%u full=%zu processor=%zu "
           "groups=%u) for: %s\n",
           result.count, command_count, processed.command_count,
           result.group_count, cmd);
    failed = 1;
  } else if (expects_parse_success && expects_canonical_success &&
             result.group_count == 0) {
    for (size_t i = 0; i < command_count; i++) {
      size_t full_length = commands[i].end_pos - commands[i].start_pos;
      size_t expected_start = expected_fast_stage_start(&commands[i]);
      size_t start_offset = result.cmds[i].start >= commands[i].start_pos
                                ? result.cmds[i].start - commands[i].start_pos
                                : SIZE_MAX;
      if (result.cmds[i].start != expected_start ||
          start_offset > full_length ||
          result.cmds[i].len > full_length - start_offset) {
        printf("FAIL: incompatible parser range at command %zu "
               "(fast=%u+%u expected-start=%zu full=%zu+%zu) for: %s\n",
               i, result.cmds[i].start, result.cmds[i].len, expected_start,
               commands[i].start_pos, full_length, cmd);
        failed = 1;
        break;
      }
    }
  }

  if (commands)
    shell_commands_free(commands, command_count);
  shell_processed_commands_free(&processed);

  return failed;
}

/* Test the generator's own oracle, not just agreement among consumers of its
 * serialized text. A lost argument or altered descriptor can otherwise pass
 * every parser-agreement check. */
static int verify_ast_fixture(const char *label, shell_ast_t *ast,
                              const char *expected, bool valid) {
  char buffer[128] = {0};
  uint32_t types = 0;
  int failed =
      !ast || shell_ast_serialize(ast, buffer, sizeof(buffer)) != buffer ||
      strcmp(buffer, expected) != 0 || !validate_metadata(ast, &types) ||
      shell_ast_expects_parse_success(ast) != valid;
  if (failed)
    fprintf(stderr,
            "FAIL: AST fixture %s: expected [%s], got [%s] "
            "(source or metadata mismatch)\n",
            label, expected, buffer);
  /* Fast parsing represents the heredoc declaration as its own range,
   * whereas full tokenization retains it in the command. Do not apply
   * verify_command's simple-stage count oracle to a complete document. */
  else if (!ast->has_heredoc)
    failed = verify_command(buffer, strlen(buffer), valid, valid);
  else if (valid) {
    static shell_source_result_t draft;
    if (shell_parse_draft(buffer, strlen(buffer), NULL, &draft) !=
        SHELL_SOURCE_COMPLETE) {
      fprintf(stderr, "FAIL: AST fixture %s: incomplete heredoc\n", label);
      failed = 1;
    }
  }
  shell_ast_destroy(ast);
  return failed;
}

static int verify_generator_oracle(void) {
  int failed = 0;
  static const char *const labels[] = {"variable argument", "glob argument",
                                       "quoted argument"};
  static const char *const expected[] = {"echo $HOME", "echo *.txt",
                                         "echo \"two words\""};
  for (size_t i = 0; i < sizeof(labels) / sizeof(labels[0]); i++) {
    shell_ast_t *ast = shell_ast_create();
    ast->root = shell_ast_add_command(ast, "echo");
    switch (i) {
    case 0:
      ast->root->child = shell_ast_add_variable(ast, "HOME", false);
      break;
    case 1:
      ast->root->child = shell_ast_add_glob(ast, "*.txt");
      break;
    default:
      ast->root->child = shell_ast_add_quote(ast, "two words", '"', true);
      break;
    }
    ast->has_valid_structure = true;
    failed += verify_ast_fixture(labels[i], ast, expected[i], true);
  }

  shell_ast_t *ast = shell_ast_create();
  ast->root = shell_ast_add_command(ast, "echo");
  ast->root->child = shell_ast_add_variable(ast, "HOME", true);
  ast->root->child->next = shell_ast_add_glob(ast, "*.txt");
  ast->root->child->next->next = shell_ast_add_quote(ast, "tail", '\'', true);
  ast->has_valid_structure = true;
  failed += verify_ast_fixture("argument siblings", ast,
                               "echo ${HOME} *.txt 'tail'", true);

  ast = shell_ast_create();
  ast->root = shell_ast_add_command(ast, "echo");
  ast->root->child =
      shell_ast_add_subshell(ast, shell_ast_add_command(ast, ":"));
  ast->root->child->next = shell_ast_add_glob(ast, "*.txt");
  ast->has_valid_structure = true;
  failed += verify_ast_fixture("substitution followed by sibling", ast,
                               "echo $( : ) *.txt", true);

  ast = shell_ast_create();
  ast->root = shell_ast_add_redirect(ast, shell_ast_add_command(ast, "echo"),
                                     "/tmp/out", 2, false, false, true);
  ast->has_valid_structure = true;
  failed +=
      verify_ast_fixture("descriptor boundary", ast, "echo 2> /tmp/out", true);

  for (size_t append = 0; append < 2; append++) {
    ast = shell_ast_create();
    ast->root =
        shell_ast_add_redirect(ast, shell_ast_add_command(ast, "echo"),
                               "/tmp/out", -1, false, append != 0, true);
    ast->has_valid_structure = true;
    failed += verify_ast_fixture(
        "implicit stderr descriptor", ast,
        append ? "echo 2>> /tmp/out" : "echo 2> /tmp/out", true);
  }

  static const struct {
    const char *target;
    int fd;
    bool input;
    const char *expected;
  } duplications[] = {
      {"&1", 2, false, "echo 2>&1"},      {"&3", 0, true, "echo 0<&3"},
      {"&-", 2, false, "echo 2>&-"},      {"&3-", 2, false, "echo 2>&3-"},
      {"'&1'", 2, false, "echo 2> '&1'"},
  };
  for (size_t i = 0; i < sizeof(duplications) / sizeof(duplications[0]); i++) {
    ast = shell_ast_create();
    ast->root = shell_ast_add_redirect(
        ast, shell_ast_add_command(ast, "echo"), duplications[i].target,
        duplications[i].fd, duplications[i].input, false, false);
    ast->has_valid_structure = true;
    failed += verify_ast_fixture("descriptor duplication", ast,
                                 duplications[i].expected, true);
  }
  static const struct {
    const char *target;
    bool input;
    bool append;
    const char *expected;
  } default_redirects[] = {
      {"/tmp/out", false, false, "echo 2 > /tmp/out"},
      {"/tmp/in", true, false, "echo 2 < /tmp/in"},
      {"/tmp/out", false, true, "echo 2 >> /tmp/out"},
      {"&1", false, false, "echo 2 >&1"},
  };
  for (size_t i = 0;
       i < sizeof(default_redirects) / sizeof(default_redirects[0]); i++) {
    ast = shell_ast_create();
    const char *args[] = {"2"};
    ast->root = shell_ast_add_redirect(
        ast, shell_ast_add_command_with_args(ast, "echo", args, 1),
        default_redirects[i].target, -1, default_redirects[i].input,
        default_redirects[i].append, false);
    ast->has_valid_structure = true;
    failed += verify_ast_fixture("default redirect after numeric word", ast,
                                 default_redirects[i].expected, true);
  }

  /* A default redirect adjacent to a literal {name} would instead
   * allocate a named file descriptor and consume the argument. */
  static const struct {
    const char *target;
    bool input;
    bool append;
    const char *expected;
  } named_boundaries[] = {
      {"/tmp/out", false, false, "echo {fd} > /tmp/out"},
      {"/tmp/in", true, false, "echo {fd} < /tmp/in"},
      {"/tmp/out", false, true, "echo {fd} >> /tmp/out"},
  };
  for (size_t i = 0; i < sizeof(named_boundaries) / sizeof(named_boundaries[0]);
       i++) {
    ast = shell_ast_create();
    const char *args[] = {"{fd}"};
    ast->root = shell_ast_add_redirect(
        ast, shell_ast_add_command_with_args(ast, "echo", args, 1),
        named_boundaries[i].target, -1, named_boundaries[i].input,
        named_boundaries[i].append, false);
    ast->has_valid_structure = true;
    failed += verify_ast_fixture("default redirect after named fd word", ast,
                                 named_boundaries[i].expected, true);
  }

  /* A binary logical-list AST must retain its grouping even though Bash
   * gives && and || equal precedence and binds ; more loosely. */
  ast = shell_ast_create();
  ast->root = shell_ast_add_sequence(
      ast, shell_ast_add_command(ast, "a"),
      shell_ast_add_sequence(ast, shell_ast_add_command(ast, "b"),
                             shell_ast_add_command(ast, "c"), "||"),
      "&&");
  ast->has_valid_structure = true;
  failed += verify_ast_fixture("right nested logical list", ast,
                               "a && { b || c; }", true);

  ast = shell_ast_create();
  ast->root = shell_ast_add_sequence(
      ast,
      shell_ast_add_sequence(ast, shell_ast_add_command(ast, "a"),
                             shell_ast_add_command(ast, "b"), ";"),
      shell_ast_add_command(ast, "c"), "||");
  ast->has_valid_structure = true;
  failed += verify_ast_fixture("left nested sequential list", ast,
                               "{ a ; b; } || c", true);

  ast = shell_ast_create();
  ast->root = shell_ast_add_sequence(
      ast, shell_ast_add_command(ast, "a"),
      shell_ast_add_sequence(ast, shell_ast_add_command(ast, "b"),
                             shell_ast_add_command(ast, "c"), ";"),
      "&&");
  ast->has_valid_structure = true;
  failed += verify_ast_fixture("right nested sequential list", ast,
                               "a && { b ; c; }", true);

  /* Backgrounding a list must not detach just its final command. */
  ast = shell_ast_create();
  ast->root = shell_ast_add_sequence(
      ast,
      shell_ast_add_sequence(ast, shell_ast_add_command(ast, "a"),
                             shell_ast_add_command(ast, "b"), ";"),
      shell_ast_add_command(ast, "c"), "&");
  ast->has_valid_structure = true;
  failed += verify_ast_fixture("backgrounded sequential list", ast,
                               "{ a ; b; } & c", true);

  ast = shell_ast_create();
  ast->root = shell_ast_add_sequence(
      ast,
      shell_ast_add_sequence(ast, shell_ast_add_command(ast, "a"),
                             shell_ast_add_command(ast, "b"), "&&"),
      shell_ast_add_command(ast, "c"), "&");
  ast->has_valid_structure = true;
  failed +=
      verify_ast_fixture("backgrounded logical list", ast, "a && b & c", true);

  /* A pipeline operand is a command, not an ungrouped list or timing
   * prefix which can capture the entire pipeline. */
  ast = shell_ast_create();
  ast->root = shell_ast_add_pipeline(
      ast,
      shell_ast_add_sequence(ast, shell_ast_add_command(ast, "a"),
                             shell_ast_add_command(ast, "b"), ";"),
      shell_ast_add_command(ast, "c"));
  ast->has_valid_structure = true;
  failed += verify_ast_fixture("pipeline left list operand", ast,
                               "{ a ; b; } | c", true);

  ast = shell_ast_create();
  ast->root = shell_ast_add_pipeline(
      ast, shell_ast_add_command(ast, "a"),
      shell_ast_add_sequence(ast, shell_ast_add_command(ast, "b"),
                             shell_ast_add_command(ast, "c"), "&&"));
  ast->has_valid_structure = true;
  failed += verify_ast_fixture("pipeline right list operand", ast,
                               "a | { b && c; }", true);

  ast = shell_ast_create();
  ast->root = shell_ast_add_pipeline(
      ast, shell_ast_add_time(ast, shell_ast_add_command(ast, "a"), "time"),
      shell_ast_add_command(ast, "b"));
  ast->has_valid_structure = true;
  failed +=
      verify_ast_fixture("timed pipeline stage", ast, "{ time a; } | b", true);

  ast = shell_ast_create();
  ast->root = shell_ast_add_redirect(
      ast,
      shell_ast_add_pipeline(ast, shell_ast_add_command(ast, "a"),
                             shell_ast_add_command(ast, "b")),
      "/tmp/out", -1, false, false, false);
  ast->has_valid_structure = true;
  failed += verify_ast_fixture("pipeline-owned redirect", ast,
                               "{ a | b; } > /tmp/out", true);

  ast = shell_ast_create();
  ast->root = shell_ast_add_redirect(
      ast,
      shell_ast_add_sequence(ast, shell_ast_add_command(ast, "a"),
                             shell_ast_add_command(ast, "b"), "&&"),
      "/tmp/in", -1, true, false, false);
  ast->has_valid_structure = true;
  failed += verify_ast_fixture("list-owned redirect", ast,
                               "{ a && b; } < /tmp/in", true);

  ast = shell_ast_create();
  ast->root = shell_ast_add_redirect(
      ast, shell_ast_add_time(ast, shell_ast_add_command(ast, "a"), "time"),
      "/tmp/err", 2, false, false, true);
  ast->has_valid_structure = true;
  failed += verify_ast_fixture("timing-owned redirect", ast,
                               "{ time a; } 2> /tmp/err", true);

  /* A heredoc terminator must occupy its own line even when a command
   * operator or compound closer follows the heredoc AST. */
  ast = shell_ast_create();
  ast->root =
      shell_ast_add_sequence(ast, shell_ast_add_heredoc(ast, "EOF", "payload"),
                             shell_ast_add_command(ast, "b"), ";");
  ast->has_valid_structure = true;
  failed += verify_ast_fixture("heredoc list operand", ast,
                               "{ <<EOF\npayload\nEOF\n} ; b", true);

  ast = shell_ast_create();
  ast->root =
      shell_ast_add_subshell(ast, shell_ast_add_heredoc(ast, "EOF", "payload"));
  ast->has_valid_structure = true;
  failed += verify_ast_fixture("heredoc subshell body", ast,
                               "( { <<EOF\npayload\nEOF\n} )", true);

  ast = shell_ast_create();
  ast->root =
      shell_ast_add_pipeline(ast, shell_ast_add_heredoc(ast, "EOF", "payload"),
                             shell_ast_add_command(ast, "b"));
  ast->has_valid_structure = true;
  failed += verify_ast_fixture("heredoc pipeline operand", ast,
                               "{ <<EOF\npayload\nEOF\n} | b", true);

  ast = shell_ast_create();
  ast->root = shell_ast_add_if(ast, shell_ast_add_command(ast, "a"),
                               shell_ast_add_heredoc(ast, "EOF", "payload"));
  ast->has_valid_structure = true;
  failed += verify_ast_fixture("heredoc if body", ast,
                               "if a; then { <<EOF\npayload\nEOF\n}; fi", true);

  ast = shell_ast_create();
  shell_ast_add_unclosed_brace(ast);
  failed +=
      verify_ast_fixture("unclosed parameter expansion", ast, "${", false);

  ast = shell_ast_create();
  ast->root = shell_ast_add_heredoc(ast, "EOF", "payload");
  ast->has_valid_structure = true;
  failed += verify_ast_fixture("heredoc body node accounting", ast,
                               "<<EOF\npayload\nEOF", true);

  ast = shell_ast_create();
  ast->root = shell_ast_add_heredoc(ast, "EOF", "");
  ast->has_valid_structure = true;
  failed += verify_ast_fixture("empty heredoc body", ast, "<<EOF\nEOF", true);

  ast = shell_ast_create();
  ast->root = shell_ast_add_heredoc(ast, "EOF", "payload\n");
  ast->has_valid_structure = true;
  failed += verify_ast_fixture("newline-terminated heredoc body", ast,
                               "<<EOF\npayload\nEOF", true);

  ast = shell_ast_create();
  ast->root = shell_ast_add_heredoc(ast, "''", "");
  ast->has_valid_structure = true;
  failed +=
      verify_ast_fixture("empty delimiter and body", ast, "<<''\n\n", true);

  ast = shell_ast_create();
  ast->root =
      shell_ast_add_sequence(ast, shell_ast_add_heredoc(ast, "''", "payload"),
                             shell_ast_add_command(ast, "b"), ";");
  ast->has_valid_structure = true;
  failed += verify_ast_fixture("nested empty heredoc delimiter", ast,
                               "{ <<''\npayload\n\n} ; b", true);

  static const struct {
    const char *word;
    const char *source;
  } quoted_heredocs[] = {
      {"''", "<<''\npayload\n\n"},
      {"\"\"", "<<\"\"\npayload\n\n"},
      {"'EOF'", "<<'EOF'\npayload\nEOF"},
      {"\"EOF\"", "<<\"EOF\"\npayload\nEOF"},
      {"E\\OF", "<<E\\OF\npayload\nEOF"},
      {"E'O'F", "<<E'O'F\npayload\nEOF"},
      {"\"E\\q\"", "<<\"E\\q\"\npayload\nE\\q"},
  };
  for (size_t i = 0; i < sizeof(quoted_heredocs) / sizeof(quoted_heredocs[0]);
       i++) {
    ast = shell_ast_create();
    ast->root = shell_ast_add_heredoc(ast, quoted_heredocs[i].word, "payload");
    ast->has_valid_structure = true;
    failed += verify_ast_fixture("quoted heredoc delimiter", ast,
                                 quoted_heredocs[i].source, true);
  }

  ast = shell_ast_create();
  shell_ast_add_incomplete_glob(ast);
  failed +=
      verify_ast_fixture("incomplete glob is a literal", ast, "[abc", true);
  shell_parse_result_t result = {0};
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  limits.strict_mode = true;
  if (shell_parse_fast("[abc", 4, &limits, &result) != SHELL_OK ||
      result.count != 1 || (result.cmds[0].features & SHELL_FEAT_GLOBS)) {
    fprintf(stderr, "FAIL: unfinished bracket is not a literal word\n");
    failed++;
  }

  /* Golden RNG cases cover formerly unordered draws and malformed
   * fixtures whose second delimiter never appeared in the source. */
  static const struct {
    size_t index;
    const char *label;
    const char *source;
  } golden[] = {
      {20, "incomplete loop RNG order", "while top; do journalctl"},
      {136, "incomplete if RNG order", "if top; then hg"},
      {152, "mismatched quote spelling", "\"hello'"},
      {184, "multiple unclosed constructs", "( \"text"},
  };
  shell_ast_generator_t *gen = shell_ast_generator_create(1);
  size_t next = 0;
  for (size_t i = 0; next < sizeof(golden) / sizeof(golden[0]); i++) {
    ast = shell_ast_generator_generate(gen);
    if (i == golden[next].index) {
      failed += verify_ast_fixture(golden[next].label, ast, golden[next].source,
                                   false);
      next++;
    } else {
      shell_ast_destroy(ast);
    }
  }
  shell_ast_generator_destroy(gen);

  size_t count = 0;
  uint64_t seed = 0;
  static const char *const negative[] = {"-1", " -1", "\t-1", " -0"};
  for (size_t i = 0; i < sizeof(negative) / sizeof(negative[0]); i++) {
    bool count_ok = parse_positive_count(negative[i], &count);
    bool seed_ok = parse_seed(negative[i], &seed);
    if (count_ok || seed_ok) {
      fprintf(stderr, "FAIL: accepted negative count or seed [%s]\n",
              negative[i]);
      failed++;
    }
  }
  if (!parse_positive_count(" 1", &count) || count != 1 ||
      !parse_seed(" 0", &seed) || seed != 0) {
    fprintf(stderr, "FAIL: valid nonnegative count/seed rejected\n");
    failed++;
  }
  return failed;
}

static int verify_brace_templates(void) {
  enum {
    BRACE_TEMPLATE_BASIC = 1u << 0,
    BRACE_TEMPLATE_NEWLINE = 1u << 1,
    BRACE_TEMPLATE_NESTED = 1u << 2,
    BRACE_TEMPLATE_COMPOSITION = 1u << 3,
    BRACE_TEMPLATE_DOCUMENT = 1u << 4,
    BRACE_TEMPLATE_REDIRECT = 1u << 5,
    BRACE_TEMPLATE_INVALID = 1u << 6,
    BRACE_TEMPLATE_LITERAL_CR = 1u << 7,
  };
  static const struct {
    const char *command;
    bool valid;
    uint32_t coverage;
  } cases[] = {
      {"{ echo one; }", true, BRACE_TEMPLATE_BASIC},
      {"{\n echo one\n}", true, BRACE_TEMPLATE_NEWLINE},
      /* CR is word content, not a Bash grammar blank. The first source has
       * no opening group and an unexpected closer; the second has two simple
       * commands, with } an argument of echo. LF alone opens a real group. */
      {"{\r\n  echo one\r\n}", false,
       BRACE_TEMPLATE_INVALID | BRACE_TEMPLATE_LITERAL_CR},
      {"{\n echo one\r\n}", true,
       BRACE_TEMPLATE_NEWLINE | BRACE_TEMPLATE_LITERAL_CR},
      {"{ { echo one; } | cat; printf two; } > /tmp/nested-brace.out", true,
       BRACE_TEMPLATE_NESTED | BRACE_TEMPLATE_COMPOSITION |
           BRACE_TEMPLATE_REDIRECT},
      {"{ echo one; } && { cat; }", true, BRACE_TEMPLATE_COMPOSITION},
      {"{ echo one; } & { cat; }", true, BRACE_TEMPLATE_COMPOSITION},
      {"{ cat; cat; } <<'EOF'\n}\nEOF", true, BRACE_TEMPLATE_DOCUMENT},
      {"{ cat; cat; } <<< \"two words\"", true, BRACE_TEMPLATE_DOCUMENT},
      {"{ ./left; ./right; } </tmp/in >/tmp/out 2>>/tmp/err", true,
       BRACE_TEMPLATE_REDIRECT},
      {"{ echo one; } 2>>/tmp/compact-group.err", true,
       BRACE_TEMPLATE_REDIRECT},
      {"{ echo one; } 3>/tmp/trace </tmp/in 2>>/tmp/group.err", true,
       BRACE_TEMPLATE_REDIRECT},
      {"{ echo one }", false, BRACE_TEMPLATE_INVALID},
      {"{\r\n echo one }", true, BRACE_TEMPLATE_LITERAL_CR},
      {"{ echo one;", false, BRACE_TEMPLATE_INVALID},
      {"{ ( echo one; } )", false, BRACE_TEMPLATE_INVALID},
  };
  int failed = 0;
  uint32_t observed = 0;
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    int case_failed = verify_command(cases[i].command, strlen(cases[i].command),
                                     cases[i].valid, cases[i].valid);
    failed += case_failed;
    if (!case_failed)
      observed |= cases[i].coverage;
  }
  uint32_t expected = BRACE_TEMPLATE_BASIC | BRACE_TEMPLATE_NEWLINE |
                      BRACE_TEMPLATE_NESTED | BRACE_TEMPLATE_COMPOSITION |
                      BRACE_TEMPLATE_DOCUMENT | BRACE_TEMPLATE_REDIRECT |
                      BRACE_TEMPLATE_INVALID | BRACE_TEMPLATE_LITERAL_CR;
  if (observed != expected) {
    fprintf(stderr, "FAIL: incomplete deterministic brace template coverage\n");
    failed++;
  }
  if (failed)
    fprintf(stderr, "FAIL: deterministic brace templates failed\n");
  return failed;
}

int main(int argc, char **argv) {
  size_t num_tests = 100;
  uint64_t seed = 0;
  bool seed_provided = false;

  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "-n") == 0 && i + 1 < argc) {
      if (!parse_positive_count(argv[++i], &num_tests)) {
        fprintf(stderr, "invalid test count: %s\n", argv[i]);
        return 2;
      }
    } else if (strcmp(argv[i], "-s") == 0 && i + 1 < argc) {
      if (!parse_seed(argv[++i], &seed)) {
        fprintf(stderr, "invalid seed: %s\n", argv[i]);
        return 2;
      }
      seed_provided = true;
    } else if (strcmp(argv[i], "--help") == 0) {
      printf("Usage: %s [-n count] [-s seed]\n", argv[0]);
      return 0;
    } else {
      fprintf(stderr, "Usage: %s [-n count] [-s seed]\n", argv[0]);
      return 2;
    }
  }

  printf("Running %zu AST-based generated shell command tests...\n", num_tests);

  if (!seed_zero_is_stable()) {
    fprintf(stderr, "FAIL: seed zero does not reproduce its golden AST\n");
    return 1;
  }
  if (!control_serialization_is_posix()) {
    fprintf(stderr, "FAIL: control AST serialization is not POSIX-shaped\n");
    return 1;
  }
  if (verify_generator_oracle() != 0 || verify_brace_templates() != 0)
    return 1;

  if (!seed_provided)
    seed = ((uint64_t)time(NULL) << 32) | (getpid() & 0xFFFFFFFF);
  printf("Using seed: %" PRIu64 "\n", seed);

  shell_ast_generator_t *gen = shell_ast_generator_create(seed);
  shell_ast_generator_t *replay = shell_ast_generator_create(seed);
  if (!gen || !replay) {
    fprintf(stderr, "FAIL: could not create AST generator\n");
    shell_ast_generator_destroy(gen);
    shell_ast_generator_destroy(replay);
    return 1;
  }
  if (shell_ast_generator_generate(NULL) != NULL) {
    fprintf(stderr, "FAIL: NULL generator was accepted\n");
    shell_ast_generator_destroy(gen);
    shell_ast_generator_destroy(replay);
    return 1;
  }

  char buffer[4096];
  char replay_buffer[4096];
  size_t passed = 0;
  size_t correctly_rejected = 0;
  size_t canonically_rejected = 0;
  size_t failed = 0;
  uint32_t generated_types = 0;

  for (size_t i = 0; i < num_tests; i++) {
    shell_ast_t *ast = shell_ast_generator_generate(gen);
    shell_ast_t *replayed_ast = shell_ast_generator_generate(replay);

    if (!ast || !replayed_ast) {
      printf("FAIL: generator returned NULL at case %zu\n", i);
      failed++;
      shell_ast_destroy(ast);
      shell_ast_destroy(replayed_ast);
      continue;
    }

    buffer[0] = '\0';
    replay_buffer[0] = '\0';
    if (shell_ast_serialize(ast, buffer, sizeof(buffer)) != buffer ||
        shell_ast_serialize(replayed_ast, replay_buffer,
                            sizeof(replay_buffer)) != replay_buffer) {
      printf("FAIL: generator serialization failed at case %zu\n", i);
      failed++;
      shell_ast_destroy(ast);
      shell_ast_destroy(replayed_ast);
      continue;
    }
    size_t cmd_len = strlen(buffer);

    uint32_t current_types = 0;
    uint32_t replayed_types = 0;
    if (cmd_len == 0 || strcmp(buffer, replay_buffer) != 0 ||
        metadata_mask(ast) != metadata_mask(replayed_ast) ||
        !validate_metadata(ast, &current_types) ||
        !validate_metadata(replayed_ast, &replayed_types) ||
        current_types != replayed_types ||
        ast->node_count != replayed_ast->node_count) {
      printf("FAIL: non-deterministic or invalid AST metadata at case %zu\n",
             i);
      failed++;
      shell_ast_destroy(ast);
      shell_ast_destroy(replayed_ast);
      continue;
    }
    generated_types |= current_types;

    char tiny[1] = {'x'};
    if (shell_ast_serialize(ast, tiny, sizeof(tiny)) != tiny ||
        tiny[0] != '\0') {
      printf("FAIL: bounded serialization failed at case %zu\n", i);
      failed++;
      shell_ast_destroy(ast);
      shell_ast_destroy(replayed_ast);
      continue;
    }

    bool expects_success = shell_ast_expects_parse_success(ast);
    bool expects_canonical_success = expects_success && !ast->has_loops &&
                                     !ast_has_bracket_case(ast->root) &&
                                     !ast_has_dynamic_arithmetic(ast->root);

    int result = verify_command(buffer, cmd_len, expects_success,
                                expects_canonical_success);

    if (result == 0) {
      if (expects_canonical_success) {
        passed++;
      } else if (expects_success) {
        canonically_rejected++;
      } else {
        correctly_rejected++;
      }
    } else {
      failed++;
      printf("FAIL: generated case %zu with seed %" PRIu64 "\n", i, seed);
    }

    shell_ast_destroy(ast);
    shell_ast_destroy(replayed_ast);

    if ((i + 1) % 100 == 0) {
      printf("Progress: %zu/%zu (passed: %zu, rejected: %zu, canonical: %zu, "
             "failed: %zu)\n",
             i + 1, num_tests, passed, correctly_rejected, canonically_rejected,
             failed);
    }
  }

  printf("\n=== RESULTS ===\n");
  printf("Total: %zu\n", num_tests);
  printf("Passed (valid commands parsed): %zu\n", passed);
  printf("Correctly rejected (invalid detected): %zu\n", correctly_rejected);
  printf("Canonically rejected (unsupported controls): %zu\n",
         canonically_rejected);
  printf("Failed: %zu\n", failed);
  if (passed + correctly_rejected + canonically_rejected + failed !=
      num_tests) {
    fprintf(
        stderr, "FAIL: only %zu of %zu generated cases were accounted for\n",
        passed + correctly_rejected + canonically_rejected + failed, num_tests);
    failed++;
  }
  if (passed == 0 || correctly_rejected == 0) {
    fprintf(stderr,
            "FAIL: generated corpus did not exercise both acceptance paths\n");
    failed++;
  }
  uint32_t all_node_types = (UINT32_C(1) << (AST_TIME + 1)) - 1;
  if (num_tests >= 1000 && generated_types != all_node_types) {
    fprintf(stderr,
            "FAIL: generated node coverage 0x%" PRIx32 ", expected 0x%" PRIx32
            "\n",
            generated_types, all_node_types);
    failed++;
  }
  printf("Success rate: %.2f%%\n",
         (double)(passed + correctly_rejected + canonically_rejected) /
             num_tests * 100.0);

  shell_ast_generator_destroy(gen);
  shell_ast_generator_destroy(replay);
  shell_ast_generator_destroy(NULL);
  return failed > 0 ? 1 : 0;
}
