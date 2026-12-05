#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

/* The outer record contains `4:echo,2:\0x,` as its binary netargv payload. */
static const unsigned char binary_netargv_record[] = {
    '1', '2', ':', '4', ':',  'e', 'c', 'h',
    'o', ',', '2', ':', '\0', 'x', ',', ',',
};

static int write_all(int fd, const unsigned char *data, size_t length) {
  while (length != 0) {
    ssize_t written = write(fd, data, length);
    if (written > 0) {
      data += (size_t)written;
      length -= (size_t)written;
      continue;
    }
    if (written < 0 && errno == EINTR)
      continue;
    return -1;
  }
  return 0;
}

/* argv is a terminated argument vector for one tool invocation. Capture at
 * most output_size-1 bytes, always close descriptors and reap the child. */
static bool run_tool(const char *const *argv, char *output, size_t output_size,
                     int *exit_status) {
  int output_pipe[2];
  if (pipe(output_pipe) != 0)
    return false;
  pid_t child = fork();
  if (child == 0) {
    close(output_pipe[0]);
    if (dup2(output_pipe[1], STDOUT_FILENO) < 0 ||
        dup2(output_pipe[1], STDERR_FILENO) < 0)
      _exit(127);
    close(output_pipe[1]);
    execv(argv[0], (char *const *)argv);
    _exit(127);
  }
  if (child < 0) {
    close(output_pipe[0]);
    close(output_pipe[1]);
    return false;
  }

  close(output_pipe[1]);
  size_t output_length = 0;
  bool read_ok = true;
  while (output_length + 1 < output_size) {
    ssize_t read_count = read(output_pipe[0], output + output_length,
                              output_size - output_length - 1);
    if (read_count > 0) {
      output_length += (size_t)read_count;
      continue;
    }
    if (read_count < 0 && errno == EINTR)
      continue;
    if (read_count < 0)
      read_ok = false;
    break;
  }
  close(output_pipe[0]);
  output[output_length] = '\0';

  int status = 0;
  while (waitpid(child, &status, 0) < 0) {
    if (errno != EINTR) {
      return false;
    }
  }
  if (!read_ok || !WIFEXITED(status))
    return false;
  *exit_status = WEXITSTATUS(status);
  return true;
}

static bool test_binary_input(const char *tool) {
  char path[] = "/tmp/shelltype-tool-binary-input-XXXXXX";
  int fd = mkstemp(path);
  if (fd < 0)
    return false;
  int write_status =
      write_all(fd, binary_netargv_record, sizeof(binary_netargv_record));
  int close_status = close(fd);
  char output[4096];
  int status = -1;
  const char *args[] = {tool, "--input", path, "--suggest", "--min-support",
                        "1",  NULL};
  bool ok = write_status == 0 && close_status == 0 &&
            run_tool(args, output, sizeof(output), &status) && status == 0 &&
            strstr(output, "Fed 1 commands (0 errors)") != NULL &&
            strstr(output, "Total commands in trie: 1") != NULL &&
            strstr(output, "echo \"\\x00x\"") != NULL;
  unlink(path);
  return ok;
}

/* Valid outer framing must not hide an invalid inner netargv record. */
static bool test_malformed_inner_record(const char *tool) {
  char input[] = "/tmp/shelltype-tool-bad-input-XXXXXX";
  char model[] = "/tmp/shelltype-tool-bad-model-XXXXXX";
  int fd = mkstemp(input);
  int model_fd = mkstemp(model);
  bool ok = false;
  const unsigned char records[] = "7:4:echo,,3:bad,";
  const unsigned char sentinel[] = "previous model";
  char output[4096];
  int status = -1;
  const char *args[] = {tool, "--input", input, "--save", model, NULL};
  if (fd >= 0 && model_fd >= 0 &&
      write_all(fd, records, sizeof(records) - 1) == 0 &&
      write_all(model_fd, sentinel, sizeof(sentinel) - 1) == 0 &&
      run_tool(args, output, sizeof(output), &status) && status == 1) {
    unsigned char actual[sizeof(sentinel)];
    FILE *fp = fopen(model, "rb");
    if (fp) {
      size_t length = fread(actual, 1, sizeof(actual), fp);
      ok = length == sizeof(sentinel) - 1 &&
           memcmp(actual, sentinel, length) == 0 && feof(fp) && !ferror(fp);
      fclose(fp);
    }
  }
  if (fd >= 0) {
    close(fd);
    unlink(input);
  }
  if (model_fd >= 0) {
    close(model_fd);
    unlink(model);
  }
  return ok;
}

static bool test_validation_details(const char *tool) {
  static const size_t lengths[] = {125, 126, 255};
  char pattern[5 + 2 * 255 + 4 + 1], output[4096];
  const char *args[] = {tool, "--validate", pattern, NULL};
  int status = -1;
  for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
    memcpy(pattern, "tool ", 5);
    memset(pattern + 5, 'p', lengths[i]);
    memcpy(pattern + 5 + lengths[i], "{#n}", 4);
    memset(pattern + 9 + lengths[i], 's', lengths[i]);
    pattern[9 + 2 * lengths[i]] = '\0';
    if (!run_tool(args, output, sizeof(output), &status) || status != 0 ||
        strstr(output, "VALID: tool ") != output ||
        !strstr(output, " (2 tokens)") || !strstr(output, pattern + 5))
      return false;
  }
  args[2] = "tool \"pre\\x00\\u20ac\"{#n}\"\\x00post\"";
  if (!run_tool(args, output, sizeof(output), &status) || status != 0 ||
      !strstr(output, "pre\\x00\\xe2\\x82\\xac{#n}\\x00post"))
    return false;
  args[2] = "pre{#n}post arg";
  return run_tool(args, output, sizeof(output), &status) && status == 1 &&
         strstr(output, "INVALID:") == output;
}

/* Both success and failure headers must escape external CPL bytes. */
static bool test_validation_header_escapes(const char *tool) {
  static const struct {
    const char *pattern;
    int status;
    const char *escape;
  } cases[] = {
      {"tool \"a\177b\"", 0, "\\x7f"},
      {"tool \"a\302\205b\"", 0, "\\xc2\\x85"},
      {"tool \"a\033b\"", 1, "\\x1b"},
      {"tool \"a\rb\"", 1, "\\r"},
      {"tool \"unterminated\n", 1, "\\n"},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    const char *args[] = {tool, "--validate", cases[i].pattern, NULL};
    char output[4096];
    int status = -1;
    if (!run_tool(args, output, sizeof(output), &status) ||
        status != cases[i].status || !strstr(output, cases[i].escape))
      return false;
    size_t lines = 0;
    for (const unsigned char *p = (const unsigned char *)output; *p; p++) {
      if (*p == '\n')
        lines++;
      else if (*p < 0x20 || *p >= 0x7f)
        return false;
    }
    if (lines != (status == 0 ? 3u : 1u))
      return false;
  }
  return true;
}

/* A number that is not complete, in range and unsigned is refused, not turned
 * into another one: -1 would otherwise become UINT32_MAX and garbage 0. */
static bool test_numeric_options(const char *tool) {
  static const char *const refused[][2] = {
      {"--min-support", "-1"},         {"--min-support", "12garbage"},
      {"--min-support", "4294967296"}, {"--min-confidence", "garbage"},
      {"--min-confidence", "2"},       {"--min-confidence", "nan"},
      {"--max-suggestions", "-1"},     {"--max-suggestions", "x"},
  };
  char output[4096];
  for (size_t i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
    const char *args[] = {tool, "--suggest", refused[i][0], refused[i][1],
                          NULL};
    int status = -1;
    /* The tool also exits 1 for a missing input, after its options: the
     * refusal itself is the message that names the option. */
    char message[64];
    snprintf(message, sizeof(message), "Error: %s must be", refused[i][0]);
    if (!run_tool(args, output, sizeof(output), &status) || status != 1 ||
        strstr(output, message) == NULL)
      return false;
  }
  char path[] = "/tmp/shelltype-tool-options-XXXXXX";
  int fd = mkstemp(path);
  if (fd < 0)
    return false;
  int write_status =
      write_all(fd, binary_netargv_record, sizeof(binary_netargv_record));
  int close_status = close(fd);
  const char *accepted[] = {
      tool, "--input",          path,  "--suggest",         "--min-support",
      "1",  "--min-confidence", "0.5", "--max-suggestions", "3",
      NULL};
  int status = -1;
  bool ok = write_status == 0 && close_status == 0 &&
            run_tool(accepted, output, sizeof(output), &status) && status == 0;
  unlink(path);
  return ok;
}

/* A suggestion report that could not be written fails the run. */
static bool test_report_write_failure(const char *tool) {
  char path[] = "/tmp/shelltype-tool-report-XXXXXX";
  int fd = mkstemp(path);
  if (fd < 0)
    return false;
  int write_status =
      write_all(fd, binary_netargv_record, sizeof(binary_netargv_record));
  int close_status = close(fd);
  const char *args[] = {tool,        "--input",       path,
                        "--suggest", "--min-support", "1",
                        "--output",  "/dev/full",     NULL};
  char output[4096];
  int status = -1;
  bool ok = write_status == 0 && close_status == 0 &&
            run_tool(args, output, sizeof(output), &status) && status == 1 &&
            strstr(output, "cannot write the suggestions") != NULL;
  unlink(path);
  return ok;
}

/* A classified argument with control characters stays one escaped record. */
static bool test_classify_escapes_arguments(const char *tool) {
  const char *args[] = {tool, "--classify", "4:echo,3:a\nb,3:c\rd,", NULL};
  char output[4096];
  int status = -1;
  return run_tool(args, output, sizeof(output), &status) && status == 0 &&
         strstr(output, "[1] \"a\\nb\" ") != NULL &&
         strstr(output, "[2] \"c\\r") != NULL && strchr(output, '\r') == NULL;
}

/* A buffered report that cannot be written must not claim success. */
static bool test_stdout_write_failure(const char *const *args) {
  int full = open("/dev/full", O_WRONLY);
  if (full < 0)
    return true; /* no such device here */
  pid_t child = fork();
  if (child == 0) {
    if (dup2(full, STDOUT_FILENO) < 0)
      _exit(127);
    close(full);
    int silent = open("/dev/null", O_WRONLY);
    if (silent >= 0) {
      dup2(silent, STDERR_FILENO);
      close(silent);
    }
    execv(args[0], (char *const *)args);
    _exit(127);
  }
  close(full);
  int status = 0;
  if (child < 0)
    return false;
  while (waitpid(child, &status, 0) < 0)
    if (errno != EINTR)
      return false;
  return WIFEXITED(status) && WEXITSTATUS(status) == 1;
}

static bool test_all_report_write_failures(const char *tool) {
  static const unsigned char policy[] =
      "# shelltype-policy v3\n# patterns: 1\n"
      "15:11:1:L,4:echo,,,\n# CRC32: 07f8cb8d\n";
  static const unsigned char input[] = "7:4:echo,,";
  char policy_path[] = "/tmp/shelltype-tool-policy-XXXXXX";
  char input_path[] = "/tmp/shelltype-tool-verify-XXXXXX";
  int policy_fd = mkstemp(policy_path);
  if (policy_fd < 0)
    return false;
  int input_fd = mkstemp(input_path);
  if (input_fd < 0) {
    close(policy_fd);
    unlink(policy_path);
    return false;
  }
  bool ok = write_all(policy_fd, policy, sizeof(policy) - 1) == 0;
  ok = (write_all(input_fd, input, sizeof(input) - 1) == 0) && ok;
  ok = (close(policy_fd) == 0) && ok;
  ok = (close(input_fd) == 0) && ok;
  const char *const cases[][6] = {
      {tool, "--classify", "4:echo,1:a,", NULL},
      {tool, "--validate", "echo hi", NULL},
      {tool, "--stats", policy_path, NULL},
      {tool, "--policy", policy_path, "--verify", "4:echo,", NULL},
      {tool, "--policy", policy_path, "--verify", "2:no,", NULL},
      {tool, "--policy", policy_path, "--verify-file", input_path, NULL},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    /* Establish the fixture succeeds without an output failure. */
    char output[4096];
    int status = -1;
    bool normal =
        run_tool(cases[i], output, sizeof(output), &status) && status == 0;
    bool failed_write = test_stdout_write_failure(cases[i]);
    ok = normal && failed_write && ok;
  }
  unlink(policy_path);
  unlink(input_path);
  return ok;
}

/* The suggestions have already been allocated when opening the requested
 * output fails. Sanitizer runs must not leak the list on that path. */
static bool test_report_open_failure(const char *tool) {
  char path[] = "/tmp/shelltype-tool-open-failure-XXXXXX";
  int fd = mkstemp(path);
  if (fd < 0)
    return false;
  bool ok =
      write_all(fd, binary_netargv_record, sizeof(binary_netargv_record)) == 0;
  ok = (close(fd) == 0) && ok;
  char report[sizeof(path) + sizeof("/report")];
  snprintf(report, sizeof(report), "%s/report", path);
  const char *args[] = {tool, "--input",  path,   "--suggest", "--min-support",
                        "1",  "--output", report, NULL};
  char output[4096];
  int status = -1;
  ok = run_tool(args, output, sizeof(output), &status) && status == 1 &&
       strstr(output, "cannot open") != NULL &&
       strstr(output, "LeakSanitizer") == NULL && ok;
  unlink(path);
  return ok;
}

/* Primary modes are alternatives; none of the requested work may silently
 * disappear through the dispatcher. */
static bool test_conflicting_modes(const char *tool) {
  const char *cases[][7] = {
      {tool, "--classify", "4:echo,", "--validate", "echo", NULL},
      {tool, "--validate", "echo", "--input", "/nonexistent/input", NULL},
      {tool, "--classify", "4:echo,", "extra", NULL},
      {tool, "--validate", "echo", "--verify", "4:echo,", NULL},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    char output[4096];
    int status = -1;
    if (!run_tool(cases[i], output, sizeof(output), &status) || status != 1)
      return false;
  }
  return true;
}

/* A suggestion report and binary learner state are distinct outputs. The
 * tool must not truncate an old report and then replace it with its state. */
static bool test_conflicting_output_paths(const char *tool) {
  char directory[] = "/tmp/shelltype-output-alias-XXXXXX";
  if (!mkdtemp(directory))
    return false;
  char input[sizeof(directory) + 32], output_path[sizeof(directory) + 32];
  char alias[sizeof(directory) + 32];
  snprintf(input, sizeof(input), "%s/input", directory);
  snprintf(output_path, sizeof(output_path), "%s/result", directory);
  snprintf(alias, sizeof(alias), "%s/./result", directory);
  int fd = open(input, O_WRONLY | O_CREAT | O_EXCL, 0600);
  bool ok = fd >= 0;
  if (ok) {
    ok = write_all(fd, binary_netargv_record, sizeof(binary_netargv_record)) ==
         0;
    ok = close(fd) == 0 && ok;
  }
  for (size_t i = 0; ok && i < 2; i++) {
    const char *args[] = {
        tool, "--input",  input,       "--suggest", "--min-support",
        "1",  "--output", output_path, "--save",    i ? alias : output_path,
        NULL};
    char output[4096];
    int status = -1;
    ok = run_tool(args, output, sizeof(output), &status) && status == 1 &&
         access(output_path, F_OK) != 0;
  }
  if (ok) {
    static const char sentinel[] = "previous report";
    fd = open(output_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    ok = fd >= 0;
    if (ok) {
      ok = write_all(fd, (const unsigned char *)sentinel,
                     sizeof(sentinel) - 1) == 0;
      ok = close(fd) == 0 && ok;
    }
    snprintf(alias, sizeof(alias), "%s/hardlink", directory);
    ok = ok && link(output_path, alias) == 0;
    const char *args[] = {
        tool, "--input",  input,       "--suggest", "--min-support",
        "1",  "--output", output_path, "--save",    alias,
        NULL};
    char output[4096];
    int status = -1;
    ok = ok && run_tool(args, output, sizeof(output), &status) && status == 1;
    FILE *fp = fopen(output_path, "rb");
    char actual[sizeof(sentinel)];
    ok = ok && fp &&
         fread(actual, 1, sizeof(actual), fp) == sizeof(sentinel) - 1 &&
         memcmp(actual, sentinel, sizeof(sentinel) - 1) == 0 && feof(fp);
    if (fp)
      fclose(fp);
    unlink(alias);
  }
  unlink(output_path);
  unlink(input);
  rmdir(directory);
  return ok;
}

int main(int argc, char **argv) {
  if (argc != 2) {
    fprintf(stderr, "usage: %s <shelltype-tool>\n", argv[0]);
    return 2;
  }
  return test_binary_input(argv[1]) && test_malformed_inner_record(argv[1]) &&
                 test_validation_details(argv[1]) &&
                 test_validation_header_escapes(argv[1]) &&
                 test_numeric_options(argv[1]) &&
                 test_report_write_failure(argv[1]) &&
                 test_classify_escapes_arguments(argv[1]) &&
                 test_all_report_write_failures(argv[1]) &&
                 test_report_open_failure(argv[1]) &&
                 test_conflicting_modes(argv[1]) &&
                 test_conflicting_output_paths(argv[1])
             ? 0
             : 1;
}
