#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "shell_abstract.h"
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void print_usage(const char *prog) {
  fprintf(stderr, "Usage: %s [OPTIONS] [command]\n", prog);
  fprintf(stderr, "   or: %s [OPTIONS] -f <file>\n", prog);
  fprintf(stderr, "\nOptions:\n");
  fprintf(stderr, "  -f <file>   Read command from file (one per line)\n");
  fprintf(stderr, "  -e <env>    Add environment variable (VAR=value)\n");
  fprintf(stderr, "  -p <param>  Set a positional or special parameter "
                  "(1=value, ?=value)\n");
  fprintf(stderr, "  -c <cwd>    Set current working directory\n");
  fprintf(stderr, "  -x          Expand variables using environment\n");
  fprintf(stderr, "  -h          Show this help\n");
}

void print_element(shell_abstract_element_t *elem) {
  printf("    Type: %s\n", shell_abstract_type_name(elem->type));
  printf("    Original: %s\n", elem->original);
  printf("    Abstracted: %s\n", elem->abstraction);
  printf("    Position: %zu-%zu\n", elem->start, elem->end);

  switch (elem->type) {
  case SHELL_ABSTRACT_EV:
  case SHELL_ABSTRACT_PV:
  case SHELL_ABSTRACT_SV:
    printf("    Var name: %s\n",
           elem->data.var.name ? elem->data.var.name : "(null)");
    printf("    Braced: %s\n", elem->data.var.is_braced ? "yes" : "no");
    if (elem->expanded) {
      printf("    Expanded: %s\n", elem->expanded);
    }
    break;

  case SHELL_ABSTRACT_AP:
  case SHELL_ABSTRACT_RP:
  case SHELL_ABSTRACT_HP:
    printf("    Path: %s\n",
           elem->data.path.path ? elem->data.path.path : "(null)");
    printf("    Absolute: %s\n", elem->data.path.is_absolute ? "yes" : "no");
    printf("    Ends with /: %s\n",
           elem->data.path.ends_with_slash ? "yes" : "no");
    if (elem->expanded) {
      printf("    Expanded: %s\n", elem->expanded);
    }
    break;

  case SHELL_ABSTRACT_GB:
    printf("    Glob pattern: %s\n",
           elem->data.glob.pattern ? elem->data.glob.pattern : "(null)");
    printf("    Has slash: %s\n", elem->data.glob.has_slash ? "yes" : "no");
    break;

  case SHELL_ABSTRACT_CS:
    printf("    Command: %s\n", elem->data.cmd_subst.content
                                    ? elem->data.cmd_subst.content
                                    : "(null)");
    break;

  default:
    break;
  }
}

/* Positional and special parameters are shell state, not environment entries,
 * so -p values reach expansion through the context's resolver. Fixed storage
 * keeps option parsing allocation-free; arguments outlive every command. */
enum { MAX_PARAMETERS = 16 };

typedef struct {
  const char *entries[MAX_PARAMETERS];
  int count;
} parameter_set_t;

static bool lookup_parameter(shell_abstract_type_t type, const char *name,
                             void *context, const char **value,
                             size_t *value_length) {
  (void)type;
  const parameter_set_t *set = context;
  size_t name_length = strlen(name);
  for (int i = 0; i < set->count; i++) {
    const char *entry = set->entries[i];
    if (strncmp(entry, name, name_length) == 0 && entry[name_length] == '=') {
      *value = entry + name_length + 1;
      *value_length = strlen(*value);
      return true;
    }
  }
  return false;
}

typedef enum {
  LINE_OK,
  LINE_EOF,
  LINE_IO,
  LINE_NUL,
  LINE_TOO_LONG,
  LINE_MEMORY,
} line_status_t;

/* The longest source line the tool abstracts. A longer line is rejected whole,
 * not cut into several sources. */
#define MAX_LINE_BYTES ((size_t)1 << 24)

/* Read one physical line of stream into *line (capacity *capacity) without its
 * newline and report its exact length, so a NUL byte is a byte of the source,
 * not its end. A line with a NUL or beyond MAX_LINE_BYTES is consumed to its
 * newline and reported, leaving the stream at the next line. A read error
 * discards the partial line instead of reporting it as a complete source. */
static line_status_t read_line(FILE *stream, char **line, size_t *capacity,
                               size_t *length) {
  size_t used = 0;
  line_status_t status = LINE_OK;
  for (;;) {
    int current = fgetc(stream);
    if (current == EOF) {
      if (ferror(stream))
        return LINE_IO;
      if (used == 0 && status == LINE_OK)
        return LINE_EOF;
      break;
    }
    if (current == '\n')
      break;
    if (current == '\0' && status == LINE_OK)
      status = LINE_NUL;
    if (status != LINE_OK && status != LINE_NUL)
      continue;
    if (used == MAX_LINE_BYTES) {
      status = LINE_TOO_LONG;
      continue;
    }
    if (used + 1 >= *capacity) {
      size_t grown_capacity = *capacity ? *capacity * 2 : 256;
      char *grown = malloc(grown_capacity);
      if (!grown)
        return LINE_MEMORY;
      if (used)
        memcpy(grown, *line, used);
      free(*line);
      *line = grown;
      *capacity = grown_capacity;
    }
    (*line)[used++] = (char)current;
  }
  if (*capacity == 0) {
    *line = malloc(1);
    if (!*line)
      return LINE_MEMORY;
    *capacity = 1;
  }
  (*line)[used] = '\0';
  *length = used;
  return status;
}

static const char *line_problem(line_status_t status) {
  return status == LINE_NUL        ? "contains a NUL byte"
         : status == LINE_TOO_LONG ? "is longer than the line limit"
                                   : "cannot be read";
}

/* Abstract one source of length bytes and print the result. Returns false when
 * the source cannot be abstracted. */
bool process_command(const char *cmd, size_t length,
                     const shell_runtime_context_t *ctx, bool expand) {
  printf("========================================\n");
  printf("Command: %.*s\n", (int)length, cmd);
  printf("========================================\n");

  shell_abstract_command_t *result = NULL;
  shell_abstract_status_t status =
      shell_abstract_command_parse(cmd, length, &result);
  if (status == SHELL_ABSTRACT_BLANK) {
    printf("(blank)\n\n");
    return true;
  }
  if (status != SHELL_ABSTRACT_OK) {
    printf("ERROR: Failed to abstract command\n\n");
    return false;
  }

  printf("\n--- Results ---\n");
  printf("Original:    %s\n", result->original);
  printf("Abstracted:  %s\n", result->display_text);
  printf("Elements:    %zu\n", result->element_count);

  printf("\n--- Flags ---\n");
  printf("Has variables:     %d\n", result->has_variables);
  printf("Has pos_vars:      %d\n", result->has_pos_vars);
  printf("Has special_vars:  %d\n", result->has_special_vars);
  printf("Has globs:         %d\n", result->has_globs);
  printf("Has paths:         %d\n", result->has_paths);
  printf("Has abs_paths:     %d\n", result->has_abs_paths);
  printf("Has rel_paths:     %d\n", result->has_rel_paths);
  printf("Has home_paths:    %d\n", result->has_home_paths);
  printf("Has cmd_subst:     %d\n", result->has_cmd_subst);
  printf("Has arithmetic:    %d\n", result->has_arithmetic);
  printf("Has strings:       %d\n", result->has_strings);

  printf("\n--- Elements ---\n");
  for (size_t i = 0; i < result->element_count; i++) {
    printf("\n[%zu] %s\n", i, result->elements[i]->abstraction);
    print_element(result->elements[i]);
  }

  // Expand if requested
  if (expand && ctx) {
    printf("\n--- Expansion ---\n");
    bool complete = shell_abstract_command_expand(result, ctx);
    for (size_t i = 0; i < result->element_count; i++) {
      if (result->elements[i]->expanded) {
        printf("%s -> %s\n", result->elements[i]->abstraction,
               result->elements[i]->expanded);
      }
    }
    if (!complete)
      printf("(some elements did not resolve)\n");
  }

  printf("\n");
  shell_abstract_command_free(result);
  return true;
}

int main(int argc, char **argv) {
  int status = EXIT_FAILURE;
  const char *filename = NULL;
  bool expand = false;
  const char *cwd = NULL;
  /* The runtime context borrows this allocation through all commands. */
  char *actual_cwd = NULL;
  shell_runtime_context_t ctx = {0};
  parameter_set_t parameters = {0};
  char **env_add = NULL;
  const char **env = NULL;
  char *command = NULL;
  char *line = NULL;
  size_t line_capacity = 0;
  bool failed = false;
  FILE *input = NULL;
  int env_count = 0;
  int env_capacity = 10;

  env_add = calloc(env_capacity, sizeof(char *));
  if (!env_add) {
    fprintf(stderr, "Memory error\n");
    goto cleanup;
  }

  // Parse CLI options only before the shell source operands.
  int opt;
  while ((opt = getopt(argc, argv, "+f:e:c:p:xh")) != -1) {
    switch (opt) {
    case 'f':
      if (filename) {
        fprintf(stderr, "Error: only one input file may be supplied\n");
        goto cleanup;
      }
      filename = optarg;
      break;
    case 'e':
      if (!strchr(optarg, '=') || optarg[0] == '=') {
        fprintf(stderr,
                "Error: -e requires a nonempty name followed by =value\n");
        goto cleanup;
      }
      if (env_count == env_capacity) {
        fprintf(stderr, "Error: at most %d -e options\n", env_capacity);
        status = EXIT_FAILURE;
        goto cleanup;
      }
      env_add[env_count++] = optarg;
      break;
    case 'c':
      cwd = optarg;
      break;
    case 'p':
      if (!strchr(optarg, '=') || optarg[0] == '=') {
        fprintf(stderr,
                "Error: -p requires a nonempty name followed by =value\n");
        goto cleanup;
      }
      if (parameters.count == MAX_PARAMETERS) {
        fprintf(stderr, "Error: at most %d -p options\n", (int)MAX_PARAMETERS);
        status = EXIT_FAILURE;
        goto cleanup;
      }
      parameters.entries[parameters.count++] = optarg;
      break;
    case 'x':
      expand = true;
      break;
    case 'h':
    default:
      print_usage(argv[0]);
      status = opt == 'h' ? EXIT_SUCCESS : EXIT_FAILURE;
      goto cleanup;
    }
  }

  if (filename && optind < argc) {
    fprintf(stderr, "Error: cannot combine -f with a command argument\n");
    goto cleanup;
  }

  // Build runtime context
  if (cwd) {
    ctx.cwd = cwd;
  } else if (expand) {
    actual_cwd = getcwd(NULL, 0);
    if (!actual_cwd) {
      perror("Error: Cannot determine current working directory");
      goto cleanup;
    }
    ctx.cwd = actual_cwd;
  }

  // Build environment (additions first so they take precedence)
  extern char **environ;
  int env_size = 0;
  for (char **e = environ; *e; e++)
    env_size++;

  env = calloc(env_size + env_count + 1, sizeof(*env));
  if (!env) {
    fprintf(stderr, "Memory error\n");
    goto cleanup;
  }

  // Add user-specified env vars first (so they override system vars)
  int idx = 0;
  for (int i = 0; i < env_count; i++) {
    env[idx++] = env_add[i];
  }
  // Then add system environment, skipping any we've already added
  for (char **e = environ; *e; e++) {
    // Skip if this variable was already added
    bool skip = false;
    for (int i = 0; i < env_count; i++) {
      const char *eq = strchr(env_add[i], '=');
      if (eq) {
        size_t var_len = eq - env_add[i];
        if (strncmp(*e, env_add[i], var_len) == 0 && (*e)[var_len] == '=') {
          skip = true;
          break;
        }
      }
    }
    if (!skip) {
      env[idx++] = *e;
    }
  }
  env[idx] = NULL;
  ctx.env = env;
  if (parameters.count > 0) {
    ctx.parameters = lookup_parameter;
    ctx.parameters_context = &parameters;
  }

  if (filename) {
    // Read from file
    input = fopen(filename, "r");
    if (!input) {
      fprintf(stderr, "Error: Cannot open file '%s'\n", filename);
      goto cleanup;
    }

    line_status_t line_status;
    size_t line_length = 0, line_number = 0;
    while ((line_status = read_line(input, &line, &line_capacity,
                                    &line_length)) != LINE_EOF) {
      line_number++;
      if (line_status == LINE_MEMORY) {
        fprintf(stderr, "Memory error\n");
        goto cleanup;
      }
      if (line_status == LINE_IO) {
        fprintf(stderr, "Error: Cannot read file '%s'\n", filename);
        goto cleanup;
      }
      if (line_status != LINE_OK) {
        fprintf(stderr, "Error: line %zu %s\n", line_number,
                line_problem(line_status));
        failed = true;
        continue;
      }
      // Skip empty lines and comments
      if (line_length == 0 || line[0] == '#') {
        continue;
      }
      failed |= !process_command(line, line_length, &ctx, expand);
    }

    if (ferror(input)) {
      fprintf(stderr, "Error: Cannot read file '%s'\n", filename);
      goto cleanup;
    }
  } else if (optind < argc) {
    // Command from arguments - join all remaining args
    size_t total_len = 0;
    for (int i = optind; i < argc; i++) {
      total_len += strlen(argv[i]) + 1;
    }

    command = malloc(total_len);
    if (!command) {
      fprintf(stderr, "Memory error\n");
      goto cleanup;
    }

    char *position = command;
    for (int i = optind; i < argc; i++) {
      if (i > optind)
        *position++ = ' ';
      size_t length = strlen(argv[i]);
      memcpy(position, argv[i], length);
      position += length;
    }
    *position = '\0';

    failed |= !process_command(command, strlen(command), &ctx, expand);
  } else {
    // Read from stdin
    printf("Enter shell commands (Ctrl-D to end):\n");
    line_status_t line_status;
    size_t line_length = 0, line_number = 0;
    while ((line_status = read_line(stdin, &line, &line_capacity,
                                    &line_length)) != LINE_EOF) {
      line_number++;
      if (line_status == LINE_MEMORY) {
        fprintf(stderr, "Memory error\n");
        goto cleanup;
      }
      if (line_status == LINE_IO) {
        fprintf(stderr, "Error: Cannot read stdin\n");
        goto cleanup;
      }
      if (line_status != LINE_OK) {
        fprintf(stderr, "Error: line %zu %s\n", line_number,
                line_problem(line_status));
        failed = true;
        continue;
      }
      if (line_length == 0)
        continue;
      failed |= !process_command(line, line_length, &ctx, expand);
    }
    if (ferror(stdin)) {
      fprintf(stderr, "Error: Cannot read stdin\n");
      goto cleanup;
    }
  }

  status = failed ? EXIT_FAILURE : EXIT_SUCCESS;
cleanup:
  if (input && fclose(input) != 0) {
    fprintf(stderr, "Error: Cannot close input file\n");
    status = EXIT_FAILURE;
  }
  free(actual_cwd);
  free(command);
  free(line);
  free(env_add);
  free(env);

  if (fflush(stdout) != 0 || ferror(stdout)) {
    fprintf(stderr, "Error: Cannot write output\n");
    status = EXIT_FAILURE;
  }
  return status;
}
