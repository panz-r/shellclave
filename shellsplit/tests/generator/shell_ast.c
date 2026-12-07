#define _POSIX_C_SOURCE 200809L
#include "shell_ast.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static ast_node_t *ast_node_create(ast_node_type_t type) {
  ast_node_t *node = (ast_node_t *)calloc(1, sizeof(ast_node_t));
  if (node) {
    node->type = type;
    node->redirect_fd = -1;
    node->is_valid = true;
  }
  return node;
}

shell_ast_t *shell_ast_create(void) {
  shell_ast_t *ast = (shell_ast_t *)calloc(1, sizeof(shell_ast_t));
  return ast;
}

static void free_ast_node(ast_node_t *node) {
  if (!node)
    return;
  free_ast_node(node->child);
  free_ast_node(node->next);
  free(node->value);
  free(node->control_word);
  free(node->redirect_target);
  free(node);
}

void shell_ast_destroy(shell_ast_t *ast) {
  if (!ast)
    return;
  free_ast_node(ast->root);
  free(ast);
}

ast_node_t *shell_ast_add_command(shell_ast_t *ast, const char *command) {
  if (!ast || !command)
    return NULL;

  ast_node_t *node = ast_node_create(AST_COMMAND);
  if (node) {
    node->value = strdup(command);
    ast->node_count++;
  }
  return node;
}

ast_node_t *shell_ast_add_pipeline(shell_ast_t *ast, ast_node_t *cmd1,
                                   ast_node_t *cmd2) {
  if (!ast || !cmd1 || !cmd2)
    return NULL;

  ast_node_t *node = ast_node_create(AST_PIPELINE);
  if (node) {
    node->child = cmd1;
    node->next = cmd2;
    ast->node_count++;
  }
  return node;
}

ast_node_t *shell_ast_add_time(shell_ast_t *ast, ast_node_t *pipeline,
                               const char *prefix) {
  if (!ast || !pipeline || !prefix)
    return NULL;
  ast_node_t *node = ast_node_create(AST_TIME);
  if (node) {
    node->child = pipeline;
    node->value = strdup(prefix);
    ast->node_count++;
  }
  return node;
}

ast_node_t *shell_ast_add_sequence(shell_ast_t *ast, ast_node_t *cmd1,
                                   ast_node_t *cmd2, const char *separator) {
  if (!ast || !cmd1 || !cmd2)
    return NULL;

  ast_node_t *node = ast_node_create(AST_SEQUENCE);
  if (node) {
    node->child = cmd1;
    node->next = cmd2;
    node->value = separator ? strdup(separator) : strdup(";");
    ast->node_count++;
  }
  return node;
}

ast_node_t *shell_ast_add_subshell(shell_ast_t *ast, ast_node_t *content) {
  if (!ast)
    return NULL;

  ast_node_t *node = ast_node_create(AST_SUBSHELL);
  if (node) {
    node->child = content;
    ast->node_count++;
    ast->has_subshell = true;
  }
  return node;
}

ast_node_t *shell_ast_add_brace_group(shell_ast_t *ast, ast_node_t *content) {
  if (!ast)
    return NULL;

  ast_node_t *node = ast_node_create(AST_BRACE_GROUP);
  if (node) {
    node->child = content;
    ast->node_count++;
  }
  return node;
}

ast_node_t *shell_ast_add_redirect(shell_ast_t *ast, ast_node_t *cmd,
                                   const char *target, int fd, bool is_input,
                                   bool is_append, bool is_stderr) {
  if (!ast || !cmd)
    return NULL;

  ast_node_t *node = ast_node_create(AST_REDIRECT);
  if (node) {
    node->child = cmd;
    node->redirect_target = target ? strdup(target) : NULL;
    node->redirect_fd = fd;
    node->is_input_redirect = is_input;
    node->is_append = is_append;
    node->is_stderr_redirect = is_stderr;
    ast->node_count++;
    ast->has_redirect = true;
  }
  return node;
}

ast_node_t *shell_ast_add_variable(shell_ast_t *ast, const char *name,
                                   bool is_braced) {
  if (!ast || !name)
    return NULL;

  ast_node_t *node = ast_node_create(AST_VARIABLE);
  if (node) {
    node->value = strdup(name);
    node->is_braced = is_braced;
    ast->node_count++;
  }
  return node;
}

ast_node_t *shell_ast_add_arithmetic(shell_ast_t *ast, const char *expr,
                                     bool is_unclosed) {
  if (!ast || !expr)
    return NULL;

  ast_node_t *node = ast_node_create(AST_ARITHMETIC);
  if (node) {
    node->value = strdup(expr);
    node->is_valid = !is_unclosed;
    ast->node_count++;
    ast->has_arithmetic = true;
    if (is_unclosed) {
      ast->has_unclosed_paren = true;
      ast->has_valid_structure = false;
    }
  }
  return node;
}

ast_node_t *shell_ast_add_heredoc(shell_ast_t *ast, const char *delimiter,
                                  const char *content) {
  if (!ast || !delimiter)
    return NULL;

  ast_node_t *node = ast_node_create(AST_HEREDOC);
  if (node) {
    node->value = strdup(delimiter);
    node->child = content ? ast_node_create(AST_COMMAND) : NULL;
    if (node->child) {
      node->child->value = strdup(content);
      ast->node_count++;
    }
    ast->node_count++;
    ast->has_heredoc = true;
  }
  return node;
}

ast_node_t *shell_ast_add_process_sub(shell_ast_t *ast, ast_node_t *cmd,
                                      bool is_input) {
  if (!ast || !cmd)
    return NULL;

  ast_node_t *node = ast_node_create(AST_PROCESS_SUB);
  if (node) {
    node->child = cmd;
    node->is_input_redirect = is_input;
    ast->node_count++;
    ast->has_process_sub = true;
  }
  return node;
}

void shell_ast_mark_invalid(shell_ast_t *ast) {
  if (ast) {
    ast->has_valid_structure = false;
  }
}

void shell_ast_mark_unclosed_quote(shell_ast_t *ast) {
  if (ast) {
    ast->has_unclosed_quote = true;
    ast->has_valid_structure = false;
  }
}

void shell_ast_mark_unclosed_paren(shell_ast_t *ast) {
  if (ast) {
    ast->has_unclosed_paren = true;
    ast->has_valid_structure = false;
  }
}

void shell_ast_mark_unclosed_brace(shell_ast_t *ast) {
  if (ast) {
    ast->has_unclosed_brace = true;
    ast->has_valid_structure = false;
  }
}

// Forward declaration for recursive serialization
static size_t serialize_node(const ast_node_t *node, char *buffer,
                             size_t buffer_size, size_t pos);

static size_t append_str(char *buffer, size_t buffer_size, size_t pos,
                         const char *str) {
  if (!buffer || !str)
    return pos;
  while (*str && pos < buffer_size - 1) {
    buffer[pos++] = *str++;
  }
  if (pos < buffer_size)
    buffer[pos] = '\0';
  return pos;
}

/* The declaration keeps its delimiter word spelling; the terminator uses
 * quote removal, not expansion. Support ordinary single/double quotes and
 * backslash quoting independently of the parser under test. */
static size_t append_heredoc_delimiter(char *buffer, size_t buffer_size,
                                       size_t pos, const char *word) {
  char quote = 0;
  for (size_t i = 0; word[i]; i++) {
    char c = word[i];
    if (quote == '\'') {
      if (c == quote) {
        quote = 0;
        continue;
      }
    } else if (c == '\\' && word[i + 1] &&
               (!quote || strchr("$`\"\\\n", word[i + 1]))) {
      c = word[++i];
      if (c == '\n')
        continue;
    } else if (quote && c == quote) {
      quote = 0;
      continue;
    } else if (!quote && (c == '\'' || c == '"')) {
      quote = c;
      continue;
    }
    char byte[] = {c, '\0'};
    pos = append_str(buffer, buffer_size, pos, byte);
  }
  return pos;
}

/* Logical lists bind more tightly than sequential/background lists and
 * associate to the left. A nested operand that would lose its grouping
 * needs a compound command, not a subshell with different shell state. */
static bool is_logical_list(const ast_node_t *node) {
  return node && node->type == AST_SEQUENCE && node->value &&
         (strcmp(node->value, "&&") == 0 || strcmp(node->value, "||") == 0);
}

static size_t serialize_command_operand(const ast_node_t *node, char *buffer,
                                        size_t buffer_size, size_t pos,
                                        bool group) {
  /* A complete heredoc needs a newline after its delimiter before any
   * enclosing operator or closer. The brace group supplies a command
   * boundary without appending a semicolon to the delimiter line. */
  bool document = node && node->type == AST_HEREDOC && node->is_valid;
  group = group || document;
  if (group)
    pos = append_str(buffer, buffer_size, pos, "{ ");
  pos = serialize_node(node, buffer, buffer_size, pos);
  if (group) {
    if (document)
      pos = append_str(buffer, buffer_size, pos,
                       pos && buffer[pos - 1] == '\n' ? "}" : "\n}");
    else
      pos = append_str(buffer, buffer_size, pos, "; }");
  }
  return pos;
}

/* A pipeline stage cannot contain an ungrouped list or timing prefix:
 * time binds to a whole pipeline, not just its first command. */
static bool pipeline_operand_needs_group(const ast_node_t *node) {
  return node && (node->type == AST_SEQUENCE || node->type == AST_TIME);
}

static size_t serialize_node(const ast_node_t *node, char *buffer,
                             size_t buffer_size, size_t pos) {
  if (!node || !buffer || pos >= buffer_size)
    return pos;

  switch (node->type) {
  case AST_COMMAND:
    if (node->value) {
      pos = append_str(buffer, buffer_size, pos, node->value);
    }
    /* A simple command's children are word arguments, linked by next.
     * Unlike the next links of binary/control nodes, each sibling here is
     * a distinct shell word and needs its own separator. */
    for (const ast_node_t *arg = node->child; arg; arg = arg->next) {
      pos = append_str(buffer, buffer_size, pos, " ");
      if (arg->type == AST_SUBSHELL) {
        /* An argument subshell denotes command substitution. */
        pos = append_str(buffer, buffer_size, pos, "$( ");
        if (arg->child)
          pos = serialize_command_operand(arg->child, buffer, buffer_size, pos,
                                          false);
        if (arg->is_valid)
          pos = append_str(buffer, buffer_size, pos, " )");
      } else {
        pos = serialize_node(arg, buffer, buffer_size, pos);
      }
    }
    break;

  case AST_PIPELINE:
    if (node->child) {
      pos =
          serialize_command_operand(node->child, buffer, buffer_size, pos,
                                    pipeline_operand_needs_group(node->child));
    }
    pos = append_str(buffer, buffer_size, pos, " | ");
    if (node->next) {
      pos = serialize_command_operand(node->next, buffer, buffer_size, pos,
                                      pipeline_operand_needs_group(node->next));
    }
    break;

  case AST_TIME:
    pos = append_str(buffer, buffer_size, pos,
                     node->value ? node->value : "time");
    pos = append_str(buffer, buffer_size, pos, " ");
    if (node->child)
      pos = serialize_command_operand(node->child, buffer, buffer_size, pos,
                                      false);
    break;

  case AST_SEQUENCE:
    if (node->child) {
      bool background = node->value && strcmp(node->value, "&") == 0;
      bool group = (is_logical_list(node) || background) &&
                   node->child->type == AST_SEQUENCE &&
                   !is_logical_list(node->child);
      pos = serialize_command_operand(node->child, buffer, buffer_size, pos,
                                      group);
    }
    if (node->value) {
      pos = append_str(buffer, buffer_size, pos, " ");
      pos = append_str(buffer, buffer_size, pos, node->value);
      pos = append_str(buffer, buffer_size, pos, " ");
    } else {
      pos = append_str(buffer, buffer_size, pos, " ; ");
    }
    if (node->next) {
      bool group = is_logical_list(node) && node->next->type == AST_SEQUENCE;
      pos = serialize_command_operand(node->next, buffer, buffer_size, pos,
                                      group);
    }
    break;

  case AST_SUBSHELL:
    pos = append_str(buffer, buffer_size, pos, "( ");
    if (node->child) {
      pos = serialize_command_operand(node->child, buffer, buffer_size, pos,
                                      false);
    }
    if (node->is_valid) {
      pos = append_str(buffer, buffer_size, pos, " )");
    }
    break;

  case AST_BRACE_GROUP:
    pos = append_str(buffer, buffer_size, pos,
                     node->brace_form == AST_BRACE_CROSSED_SUBSHELL ? "{ ( "
                                                                    : "{ ");
    if (node->child)
      pos = serialize_command_operand(node->child, buffer, buffer_size, pos,
                                      false);
    if (node->brace_form == AST_BRACE_COMPLETE && node->is_valid)
      pos = append_str(buffer, buffer_size, pos, "; } ");
    else if (node->brace_form == AST_BRACE_MISSING_SEPARATOR)
      pos = append_str(buffer, buffer_size, pos, " } ");
    else if (node->brace_form == AST_BRACE_CROSSED_SUBSHELL)
      pos = append_str(buffer, buffer_size, pos, "; } ");
    else
      pos = append_str(buffer, buffer_size, pos, "; ");
    break;

  case AST_REDIRECT: {
    /* The redirect is owned by the entire child. Without a compound
     * boundary, Bash attaches it to the last stage of a list or pipeline,
     * or to the timed command rather than the timing construct. */
    bool group = node->child &&
                 (pipeline_operand_needs_group(node->child) ||
                  node->child->type == AST_PIPELINE ||
                  (node->child->type == AST_HEREDOC && node->child->is_valid));
    if (node->child) {
      pos = serialize_command_operand(node->child, buffer, buffer_size, pos,
                                      group);
    }
    // Add redirect
    if (node->redirect_fd >= 0 || node->is_stderr_redirect) {
      int fd = node->redirect_fd >= 0 ? node->redirect_fd : 2;
      /* An IO number must start a new token, not extend the preceding
       * command/argument word (e.g. "echo2>" redirects stdout). */
      if (node->child)
        pos = append_str(buffer, buffer_size, pos, " ");
      char fd_str[16];
      snprintf(fd_str, sizeof(fd_str), "%d", fd);
      pos = append_str(buffer, buffer_size, pos, fd_str);
    } else if (group ||
               (pos && ((buffer[pos - 1] >= '0' && buffer[pos - 1] <= '9') ||
                        buffer[pos - 1] == '}'))) {
      /* Separate a closing brace or numeric word from the redirect. A
       * default redirect must not turn a preceding literal {name} or
       * numeric argument into a named descriptor or explicit I/O number. */
      pos = append_str(buffer, buffer_size, pos, " ");
    }
    if (node->is_stderr_redirect) {
      pos = append_str(buffer, buffer_size, pos, ">");
    } else if (node->is_input_redirect) {
      pos = append_str(buffer, buffer_size, pos, "<");
    } else {
      pos = append_str(buffer, buffer_size, pos, ">");
    }
    if (node->is_append) {
      pos = append_str(buffer, buffer_size, pos, ">");
    }
    // A leading unquoted '&' belongs to the redirect operator (>& or <&).
    // Quoted/escaped ampersands are ordinary filename words instead.
    if (node->redirect_target && node->redirect_target[0] != '\0') {
      if (node->is_append || node->redirect_target[0] != '&')
        pos = append_str(buffer, buffer_size, pos, " ");
      pos = append_str(buffer, buffer_size, pos, node->redirect_target);
    }
    break;
  }

  case AST_VARIABLE:
    if (node->is_braced) {
      pos = append_str(buffer, buffer_size, pos, "${");
      if (node->value)
        pos = append_str(buffer, buffer_size, pos, node->value);
      if (node->is_valid)
        pos = append_str(buffer, buffer_size, pos, "}");
    } else {
      pos = append_str(buffer, buffer_size, pos, "$");
      if (node->value)
        pos = append_str(buffer, buffer_size, pos, node->value);
    }
    break;

  case AST_ARITHMETIC:
    pos = append_str(buffer, buffer_size, pos, "$((");
    if (node->value)
      pos = append_str(buffer, buffer_size, pos, node->value);
    if (node->is_valid) {
      pos = append_str(buffer, buffer_size, pos, "))");
    }
    break;

  case AST_HEREDOC:
    pos = append_str(buffer, buffer_size, pos, "<<");
    if (node->value)
      pos = append_str(buffer, buffer_size, pos, node->value);
    pos = append_str(buffer, buffer_size, pos, "\n");
    if (node->child && node->child->value) {
      pos = append_str(buffer, buffer_size, pos, node->child->value);
    }
    // Only output closing delimiter if heredoc is valid/closed
    if (node->is_valid) {
      /* Only an unterminated, nonempty body needs a separating newline. */
      const char *body = node->child ? node->child->value : NULL;
      if (body && *body && body[strlen(body) - 1] != '\n')
        pos = append_str(buffer, buffer_size, pos, "\n");
      if (node->value) {
        size_t delimiter_start = pos;
        pos = append_heredoc_delimiter(buffer, buffer_size, pos, node->value);
        /* An empty delimiter still occupies a line, not just EOF. */
        if (pos == delimiter_start)
          pos = append_str(buffer, buffer_size, pos, "\n");
      }
    }
    break;

  case AST_PROCESS_SUB:
    if (node->is_input_redirect) {
      pos = append_str(buffer, buffer_size, pos, "<(");
    } else {
      pos = append_str(buffer, buffer_size, pos, ">(");
    }
    if (node->child) {
      pos = serialize_command_operand(node->child, buffer, buffer_size, pos,
                                      false);
    }
    pos = append_str(buffer, buffer_size, pos, ")");
    break;

  case AST_CASE:
    pos = append_str(buffer, buffer_size, pos, "case ");
    if (node->value)
      pos = append_str(buffer, buffer_size, pos, node->value);
    pos = append_str(buffer, buffer_size, pos, " in ");
    pos = append_str(buffer, buffer_size, pos,
                     node->control_word ? node->control_word : "*");
    pos = append_str(buffer, buffer_size, pos, ") ");
    if (node->child) {
      pos = serialize_command_operand(node->child, buffer, buffer_size, pos,
                                      false);
    }
    pos = append_str(buffer, buffer_size, pos, " ;;");
    if (node->is_valid) {
      pos = append_str(buffer, buffer_size, pos, " esac");
    }
    break;

  case AST_IF:
    pos = append_str(buffer, buffer_size, pos, "if ");
    if (node->child) {
      pos = serialize_command_operand(node->child, buffer, buffer_size, pos,
                                      false);
    }
    pos = append_str(buffer, buffer_size, pos, "; then ");
    if (node->next) {
      pos = serialize_command_operand(node->next, buffer, buffer_size, pos,
                                      false);
    }
    if (node->is_valid) {
      pos = append_str(buffer, buffer_size, pos, "; fi");
    }
    break;

  case AST_LOOP:
    if (node->value)
      pos = append_str(buffer, buffer_size, pos, node->value);
    pos = append_str(buffer, buffer_size, pos, " ");
    if (node->value && strcmp(node->value, "for") == 0) {
      pos = append_str(buffer, buffer_size, pos,
                       node->control_word ? node->control_word : "i");
      pos = append_str(buffer, buffer_size, pos, " in ");
    }
    if (node->next) {
      if (node->value && strcmp(node->value, "for") == 0)
        pos = serialize_node(node->next, buffer, buffer_size, pos);
      else
        pos = serialize_command_operand(node->next, buffer, buffer_size, pos,
                                        false);
    }
    pos = append_str(buffer, buffer_size, pos, "; do ");
    if (node->child) {
      pos = serialize_command_operand(node->child, buffer, buffer_size, pos,
                                      false);
    }
    if (node->is_valid) {
      pos = append_str(buffer, buffer_size, pos, "; done");
    }
    break;

  case AST_GLOB:
    if (node->value)
      pos = append_str(buffer, buffer_size, pos, node->value);
    break;

  case AST_QUOTE:
    if (node->is_braced) { // Using is_braced to store quote char
      pos = append_str(buffer, buffer_size, pos, "\"");
    } else {
      pos = append_str(buffer, buffer_size, pos, "'");
    }
    if (node->value)
      pos = append_str(buffer, buffer_size, pos, node->value);
    if (node->is_valid) {
      if (node->is_braced) {
        pos = append_str(buffer, buffer_size, pos, "\"");
      } else {
        pos = append_str(buffer, buffer_size, pos, "'");
      }
    }
    break;

  case AST_BACKTICK:
    pos = append_str(buffer, buffer_size, pos, "`");
    if (node->value)
      pos = append_str(buffer, buffer_size, pos, node->value);
    if (node->is_valid) {
      pos = append_str(buffer, buffer_size, pos, "`");
    }
    break;

  default:
    // Unhandled AST types - skip silently
    break;
  }

  return pos;
}

char *shell_ast_serialize(const shell_ast_t *ast, char *buffer,
                          size_t buffer_size) {
  if (!ast || !buffer || buffer_size == 0)
    return NULL;

  buffer[0] = '\0';
  size_t pos = serialize_node(ast->root, buffer, buffer_size, 0);

  if (pos >= buffer_size) {
    buffer[buffer_size - 1] = '\0';
  }

  return buffer;
}

/* --- ADDITIONAL BUILDER FUNCTIONS --- */

ast_node_t *shell_ast_add_command_with_args(shell_ast_t *ast,
                                            const char *command,
                                            const char **args,
                                            size_t num_args) {
  if (!ast || !command)
    return NULL;

  ast_node_t *node = ast_node_create(AST_COMMAND);
  if (node) {
    /* Build command with args */
    size_t len = strlen(command) + 1;
    for (size_t i = 0; i < num_args; i++) {
      if (args[i])
        len += 1 + strlen(args[i]); /* space + arg */
    }
    node->value = (char *)calloc(1, len); /* Zero-initialize for safety */
    if (node->value) {
      strcpy(node->value, command);
      for (size_t i = 0; i < num_args; i++) {
        if (args[i]) {
          strcat(node->value, " ");
          strcat(node->value, args[i]);
        }
      }
    }
    ast->node_count++;
  }
  return node;
}

ast_node_t *shell_ast_add_if(shell_ast_t *ast, ast_node_t *condition,
                             ast_node_t *then_branch) {
  if (!ast)
    return NULL;

  ast_node_t *node = ast_node_create(AST_IF);
  if (node) {
    node->child = condition;  // condition
    node->next = then_branch; // then branch
    ast->node_count++;
    ast->has_conditionals = true;
  }
  return node;
}

ast_node_t *shell_ast_add_loop(shell_ast_t *ast, const char *type,
                               const char *var, ast_node_t *list,
                               ast_node_t *body) {
  if (!ast)
    return NULL;

  ast_node_t *node = ast_node_create(AST_LOOP);
  if (node) {
    node->value = strdup(type ? type : "while");
    node->control_word = strdup(var ? var : "i");
    node->child = body;
    node->next = list;
    ast->node_count++;
    ast->has_loops = true;
  }
  return node;
}

ast_node_t *shell_ast_add_case(shell_ast_t *ast, const char *var,
                               const char *pattern, ast_node_t *body) {
  if (!ast)
    return NULL;

  ast_node_t *node = ast_node_create(AST_CASE);
  if (node) {
    node->value = strdup(var ? var : "$VAR");
    node->control_word = strdup(pattern ? pattern : "*");
    node->child = body; // pattern list
    ast->node_count++;
    ast->has_case = true;
  }
  return node;
}

ast_node_t *shell_ast_add_quote(shell_ast_t *ast, const char *content,
                                char quote_char, bool is_closed) {
  if (!ast)
    return NULL;

  ast_node_t *node = ast_node_create(AST_QUOTE);
  if (node) {
    node->value = strdup(content ? content : "");
    node->is_valid = is_closed;
    node->is_braced = (quote_char == '"'); // Use is_braced to store quote char
    ast->node_count++;
    if (!is_closed) {
      ast->has_unclosed_quote = true;
      ast->has_valid_structure = false;
    }
  }
  return node;
}

ast_node_t *shell_ast_add_backtick(shell_ast_t *ast, const char *content,
                                   bool is_closed) {
  if (!ast)
    return NULL;
  ast_node_t *node = ast_node_create(AST_BACKTICK);
  if (node) {
    node->value = strdup(content ? content : "");
    node->is_valid = is_closed;
    ast->node_count++;
    ast->has_subshell = true;
    if (!is_closed)
      ast->has_valid_structure = false;
  }
  return node;
}

ast_node_t *shell_ast_add_glob(shell_ast_t *ast, const char *pattern) {
  if (!ast)
    return NULL;

  ast_node_t *node = ast_node_create(AST_GLOB);
  if (node) {
    node->value = strdup(pattern ? pattern : "*");
    ast->node_count++;
    ast->has_glob = true;
  }
  return node;
}

/* --- ADVERSARIAL PATTERN GENERATORS --- */

void shell_ast_add_binary(shell_ast_t *ast) {
  if (!ast)
    return;

  ast_node_t *node = ast_node_create(AST_COMMAND);
  if (node) {
    node->value = strdup("\xFF\xFE");
    node->is_valid = true;

    ast->root = node;
    ast->node_count++;
    ast->has_binary = true;
    ast->has_valid_structure = true;
  }
}

void shell_ast_add_control_char(shell_ast_t *ast) {
  if (!ast)
    return;

  ast_node_t *node = ast_node_create(AST_COMMAND);
  if (node) {
    node->value = strdup("\x01\x02");
    node->is_valid = false;
    ast->root = node;
    ast->node_count++;
    ast->has_control_char = true;
    ast->has_valid_structure = false;
  }
}

void shell_ast_add_high_bytes(shell_ast_t *ast) {
  if (!ast)
    return;

  ast_node_t *node = ast_node_create(AST_COMMAND);
  if (node) {
    node->value = strdup("\x80\xFF");
    node->is_valid = true;
    ast->root = node;
    ast->node_count++;
    ast->has_high_bytes = true;
    ast->has_valid_structure = true;
  }
}

void shell_ast_add_unclosed_quote(shell_ast_t *ast, char quote_char) {
  if (!ast)
    return;

  ast_node_t *node = ast_node_create(AST_QUOTE);
  if (node) {
    node->value = strdup("text");
    node->is_valid = false;
    node->is_braced = (quote_char == '"');
    ast->root = node;
    ast->node_count++;
    ast->has_unclosed_quote = true;
    ast->has_valid_structure = false;
  }
}

void shell_ast_add_unclosed_paren(shell_ast_t *ast) {
  if (!ast)
    return;

  ast_node_t *node = ast_node_create(AST_SUBSHELL);
  if (node) {
    node->is_valid = false;
    ast->root = node;
    ast->node_count++;
    ast->has_unclosed_paren = true;
    ast->has_subshell = true;
    ast->has_valid_structure = false;
  }
}

void shell_ast_add_unclosed_brace(shell_ast_t *ast) {
  if (!ast)
    return;

  ast_node_t *node = ast_node_create(AST_VARIABLE);
  if (node) {
    node->value = strdup("");
    node->is_valid = false;
    node->is_braced = true;
    ast->root = node;
    ast->node_count++;
    ast->has_unclosed_brace = true;
    ast->has_valid_structure = false;
  }
}

void shell_ast_add_bare_redirect(shell_ast_t *ast) {
  if (!ast)
    return;

  // Create a redirect node without a command - this is invalid
  ast_node_t *node = ast_node_create(AST_REDIRECT);
  if (node) {
    node->is_valid = false;
    node->redirect_target = strdup("");
    ast->root = node;
    ast->node_count++;
    ast->has_redirect = true;
    ast->has_valid_structure = false;
  }
}

void shell_ast_add_separators_only(shell_ast_t *ast) {
  if (!ast)
    return;

  // Just separators, no commands - invalid
  ast_node_t *node = ast_node_create(AST_SEQUENCE);
  if (node) {
    node->is_valid = false;
    node->value = strdup(";");
    ast->root = node;
    ast->node_count++;
    ast->has_valid_structure = false;
  }
}

void shell_ast_add_incomplete_glob(shell_ast_t *ast) {
  if (!ast)
    return;

  ast_node_t *node = ast_node_create(AST_GLOB);
  if (node) {
    /* An unfinished bracket pattern is a literal Bash word, not a
     * syntax error. Exercise this boundary rather than a list operator. */
    node->value = strdup("[abc");
    ast->root = node;
    ast->node_count++;
    ast->has_glob = true;
    ast->has_valid_structure = true;
  }
}

/* --- METADATA GETTERS --- */

bool shell_ast_is_valid(const shell_ast_t *ast) {
  if (!ast)
    return false;
  return ast->has_valid_structure;
}

bool shell_ast_expects_parse_success(const shell_ast_t *ast) {
  if (!ast)
    return false;
  /* Strict parsing requires every heredoc declaration to have its terminator.
   * The permissive lexical API still accepts an unfinished document, but this
   * generator verifies the strict structural contract. */
  return ast->has_valid_structure && !ast->has_unclosed_quote &&
         !ast->has_unclosed_paren && !ast->has_unclosed_brace;
}

bool shell_ast_has_unclosed_quote(const shell_ast_t *ast) {
  return ast ? ast->has_unclosed_quote : false;
}

bool shell_ast_has_unclosed_paren(const shell_ast_t *ast) {
  return ast ? ast->has_unclosed_paren : false;
}

bool shell_ast_has_unclosed_brace(const shell_ast_t *ast) {
  return ast ? ast->has_unclosed_brace : false;
}
