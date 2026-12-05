/*
 * shelltype-tool.c - Shelltype policy CLI tool.
 *
 * Reads length-framed canonical netargv records, builds a trie,
 * and outputs suggested policy rules.
 *
 * Usage:
 *   shelltype-tool --input <file> --suggest [--min-support N] [--output <file>]
 *   shelltype-tool --policy <file> --verify "command"
 *   shelltype-tool --policy <file> --verify-file <file>
 */

#define _GNU_SOURCE

#include <errno.h>
#include <getopt.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "shell_netstring.h"
#include "shelltype.h"
#include "trie_internal.h"

/* Read one outer netstring whose payload is a complete canonical netargv.
 * The payload is binary data: an argv element may contain NUL. */
static int read_netargv_record(FILE *stream, shell_netstring_buffer_t *out) {
  if (out)
    *out = (shell_netstring_buffer_t){0};
  if (!stream || !out)
    return -1;
  unsigned char *record = NULL;
  size_t record_length = 0;
  shell_netstring_status_t status =
      shell_netstring_read_stream(stream, 0, &record, &record_length);
  if (status == SHELL_NETSTRING_DONE)
    return 0;
  if (status != SHELL_NETSTRING_OK)
    return -1;
  shell_netstring_iter_t iter;
  shell_netstring_view_t view;
  if (shell_netstring_iter_init(&iter, record, record_length) !=
          SHELL_NETSTRING_OK ||
      shell_netstring_iter_next(&iter, &view) != SHELL_NETSTRING_OK ||
      view.record_length != record_length) {
    free(record);
    return -1;
  }
  memmove(record, view.payload, view.payload_length);
  out->data = record;
  out->length = view.payload_length;
  return 1;
}

static void free_policy(st_policy_t *policy, st_policy_ctx_t *context) {
  st_policy_free(policy);
  st_policy_ctx_release(context);
}

/* A successful report must have reached its destination, including buffered
 * stdio output. */
static int finish_stdout(void) {
  if (fflush(stdout) != 0 || ferror(stdout)) {
    fprintf(stderr, "Error: failed to write output\n");
    return 1;
  }
  return 0;
}

static int print_match(const char *prefix, st_netpattern_view_t netpattern) {
  char *cpl = NULL;
  if (!netpattern.data ||
      st_netpattern_to_cpl_view(netpattern, &cpl) != ST_OK) {
    free(cpl);
    return -1;
  }
  int result = printf("%s%s)\n", prefix, cpl);
  free(cpl);
  return result < 0 ? -1 : 0;
}

/* Validation details can contain arbitrary literal bytes. Keep diagnostics
 * terminal-safe and lossless instead of treating token text as C strings. */
static SHELL_NONNULL(1, 2) int print_escaped_bytes_to(FILE *stream,
                                                      const char *text,
                                                      size_t length) {
  static const char hex[] = "0123456789abcdef";
  if (fputc('"', stream) == EOF)
    return -1;
  for (size_t i = 0; i < length; i++) {
    unsigned char byte = (unsigned char)text[i];
    if (byte == '"' || byte == '\\') {
      if (fputc('\\', stream) == EOF || fputc(byte, stream) == EOF)
        return -1;
    } else if (byte == '\b' || byte == '\f' || byte == '\n' || byte == '\r' ||
               byte == '\t') {
      char escape = byte == '\b'   ? 'b'
                    : byte == '\f' ? 'f'
                    : byte == '\n' ? 'n'
                    : byte == '\r' ? 'r'
                                   : 't';
      if (fputc('\\', stream) == EOF || fputc(escape, stream) == EOF)
        return -1;
    } else if (byte < 0x20 || byte >= 0x7f) {
      if (fputc('\\', stream) == EOF || fputc('x', stream) == EOF ||
          fputc(hex[byte >> 4], stream) == EOF ||
          fputc(hex[byte & 0x0f], stream) == EOF)
        return -1;
    } else if (fputc(byte, stream) == EOF) {
      return -1;
    }
  }
  return fputc('"', stream) == EOF ? -1 : 0;
}

static int print_escaped_bytes(const char *text, size_t length) {
  return print_escaped_bytes_to(stdout, text, length);
}

/* Keep familiar printable CPL spellings intact, but never echo raw control
 * bytes in a validation header (including malformed input). */
static SHELL_NONNULL(1, 2) int print_validation_spelling(FILE *stream,
                                                         const char *text) {
  size_t length = strlen(text);
  for (size_t i = 0; i < length; i++) {
    unsigned char byte = (unsigned char)text[i];
    if (byte < 0x20 || byte >= 0x7f)
      return print_escaped_bytes_to(stream, text, length);
  }
  return fputs(text, stream) == EOF ? -1 : 0;
}

/* Parse a complete unsigned decimal number no larger than limit. A sign, a
 * trailing character or an overflow is an error, not a different number. */
static bool parse_unsigned(const char *text, unsigned long long limit,
                           unsigned long long *value) {
  if (*text < '0' || *text > '9')
    return false;
  char *end = NULL;
  errno = 0;
  *value = strtoull(text, &end, 10);
  return *end == '\0' && errno == 0 && *value <= limit;
}

/* Parse a complete finite number in [0, 1], the range of a confidence. */
static bool parse_confidence(const char *text, double *value) {
  char *end = NULL;
  errno = 0;
  *value = strtod(text, &end);
  return end != text && *end == '\0' && errno == 0 && isfinite(*value) &&
         *value >= 0.0 && *value <= 1.0;
}

/* Compare directory identity as well as file identity, so aliases of a
 * destination that has not been created yet are also detected. */
static SHELL_NONNULL(1, 2) bool output_parent_stat(const char *path,
                                                   struct stat *status) {
  const char *slash = strrchr(path, '/');
  if (!slash)
    return stat(".", status) == 0;
  if (slash == path)
    return stat("/", status) == 0;
  char *parent = strndup(path, (size_t)(slash - path));
  if (!parent)
    return false;
  bool ok = stat(parent, status) == 0;
  free(parent);
  return ok;
}

static SHELL_NONNULL(1, 2) bool distinct_outputs(const char *report,
                                                 const char *state) {
  struct stat left, right, link_status;
  if (strcmp(report, state) == 0)
    return false;
  bool report_exists = stat(report, &left) == 0;
  bool state_exists = stat(state, &right) == 0;
  if (report_exists && state_exists && left.st_dev == right.st_dev &&
      left.st_ino == right.st_ino)
    return false;
  /* fopen follows symlinks, including dangling ones. Do not create an
   * unknown report target that might alias the future state destination. */
  if (!report_exists && lstat(report, &link_status) == 0 &&
      S_ISLNK(link_status.st_mode))
    return false;
  const char *left_name = strrchr(report, '/');
  const char *right_name = strrchr(state, '/');
  left_name = left_name ? left_name + 1 : report;
  right_name = right_name ? right_name + 1 : state;
  if (strcmp(left_name, right_name) != 0)
    return true;
  return output_parent_stat(report, &left) &&
         output_parent_stat(state, &right) &&
         (left.st_dev != right.st_dev || left.st_ino != right.st_ino);
}

static void print_usage(const char *prog) {
  fprintf(stderr, "Usage: %s [options]\n", prog);
  fprintf(stderr, "\n");
  fprintf(stderr,
          "Command Policy Learner - suggests generalised policy rules\n");
  fprintf(stderr, "from observed allowed commands.\n");
  fprintf(stderr, "\n");
  fprintf(stderr, "Learning mode:\n");
  fprintf(stderr,
          "  --input <file>       Outer-netstring-framed netargv file\n");
  fprintf(stderr, "  --suggest            Generate and print suggestions\n");
  fprintf(stderr,
          "  --min-support <N>    Minimum occurrence count (default: %d)\n",
          ST_DEFAULT_MIN_SUPPORT);
  fprintf(stderr,
          "  --min-confidence <F> Minimum confidence 0.0-1.0 (default: %.2f)\n",
          ST_DEFAULT_MIN_CONFIDENCE);
  fprintf(stderr,
          "  --max-suggestions <N> Max suggestions to show (default: %d)\n",
          ST_DEFAULT_MAX_SUGGESTIONS);
  fprintf(
      stderr,
      "  --output <file>      Write suggestions to file instead of stdout\n");
  fprintf(stderr, "  --save <file>        Save learner state to file\n");
  fprintf(stderr, "  --load <file>        Load learner state from file\n");
  fprintf(stderr, "\n");
  fprintf(stderr, "Policy mode:\n");
  fprintf(stderr, "  --policy <file>      Load a canonical v3 policy file\n");
  fprintf(stderr, "  --verify <netargv>   Verify canonical netstring argv "
                  "against policy\n");
  fprintf(stderr,
          "  --verify-file <file> Verify outer-netstring-framed netargv\n");
  fprintf(stderr, "\n");
  fprintf(stderr, "Other:\n");
  fprintf(stderr, "  --classify <netargv> Classify canonical netstring argv\n");
  fprintf(
      stderr,
      "  --validate <pat>     Validate pattern syntax, show parsed tokens\n");
  fprintf(stderr, "  --stats <file>       Show policy statistics\n");
  fprintf(stderr, "  -h, --help           Show this help\n");
}

int main(int argc, char *argv[]) {
  const char *input_file = NULL;
  const char *output_file = NULL;
  const char *save_file = NULL;
  const char *load_file = NULL;
  const char *policy_file = NULL;
  const char *verify_cmd = NULL;
  const char *verify_file = NULL;
  const char *validate_pat = NULL;
  const char *stats_file = NULL;
  const char *classify_cmd = NULL;
  bool do_suggest = false;
  bool learner_tuning = false;
  uint32_t min_support = ST_DEFAULT_MIN_SUPPORT;
  double min_confidence = ST_DEFAULT_MIN_CONFIDENCE;
  size_t max_suggestions = ST_DEFAULT_MAX_SUGGESTIONS;

  static struct option long_options[] = {
      {"input", required_argument, 0, 'i'},
      {"suggest", no_argument, 0, 's'},
      {"min-support", required_argument, 0, 'm'},
      {"min-confidence", required_argument, 0, 'c'},
      {"max-suggestions", required_argument, 0, 'x'},
      {"output", required_argument, 0, 'o'},
      {"save", required_argument, 0, 'S'},
      {"load", required_argument, 0, 'L'},
      {"policy", required_argument, 0, 'P'},
      {"verify", required_argument, 0, 'v'},
      {"verify-file", required_argument, 0, 'V'},
      {"validate", required_argument, 0, 't'},
      {"stats", required_argument, 0, 'T'},
      {"classify", required_argument, 0, 'N'},
      {"help", no_argument, 0, 'h'},
      {0, 0, 0, 0}};

  int opt;
  while ((opt = getopt_long(argc, argv, "hi:s", long_options, NULL)) != -1) {
    switch (opt) {
    case 'i':
      input_file = optarg;
      break;
    case 's':
      do_suggest = true;
      break;
    case 'm': {
      learner_tuning = true;
      unsigned long long value;
      if (!parse_unsigned(optarg, UINT32_MAX, &value)) {
        fprintf(stderr, "Error: --min-support must be a number up to %u\n",
                UINT32_MAX);
        return 1;
      }
      min_support = (uint32_t)value;
      break;
    }
    case 'c':
      learner_tuning = true;
      if (!parse_confidence(optarg, &min_confidence)) {
        fprintf(stderr, "Error: --min-confidence must be a number in [0, 1]\n");
        return 1;
      }
      break;
    case 'x': {
      learner_tuning = true;
      unsigned long long value;
      if (!parse_unsigned(optarg, SIZE_MAX, &value)) {
        fprintf(stderr, "Error: --max-suggestions must be a non-negative "
                        "number\n");
        return 1;
      }
      max_suggestions = (size_t)value;
      break;
    }
    case 'o':
      output_file = optarg;
      break;
    case 'S':
      save_file = optarg;
      break;
    case 'L':
      load_file = optarg;
      break;
    case 'P':
      policy_file = optarg;
      break;
    case 'v':
      verify_cmd = optarg;
      break;
    case 'V':
      verify_file = optarg;
      break;
    case 't':
      validate_pat = optarg;
      break;
    case 'T':
      stats_file = optarg;
      break;
    case 'N':
      classify_cmd = optarg;
      break;
    case 'h':
      print_usage(argv[0]);
      return 0;
    default:
      print_usage(argv[0]);
      return 1;
    }
  }

  unsigned int primary_modes = (classify_cmd != NULL) + (validate_pat != NULL) +
                               (stats_file != NULL) + (policy_file != NULL);
  bool learner_requested = input_file || load_file || do_suggest ||
                           output_file || save_file || learner_tuning;
  if (optind != argc || primary_modes > 1 ||
      (primary_modes && learner_requested) ||
      ((policy_file != NULL) != (verify_cmd != NULL || verify_file != NULL)) ||
      (verify_cmd && verify_file) || (output_file && !do_suggest)) {
    fprintf(stderr, "Error: conflicting or unused input/mode options\n");
    return 1;
  }
  if (output_file && save_file && !distinct_outputs(output_file, save_file)) {
    fprintf(stderr, "Error: --output and --save must name distinct files\n");
    return 1;
  }

  /* Classify mode */
  if (classify_cmd) {
    st_token_array_t arr = {NULL, 0};
    st_error_t err = st_netargv_classify_view(
        (st_netargv_view_t){classify_cmd, strlen(classify_cmd)}, &arr);
    if (err != ST_OK) {
      fprintf(stderr, "Error: normalisation failed (%d)\n", err);
      return 1;
    }
    for (size_t i = 0; i < arr.count; i++) {
      const char *sym = st_type_symbol[arr.tokens[i].type];
      /* The argument is arbitrary bytes of explicit length: escape them so
       * one record stays one line. */
      if (printf("  [%zu] ", i) < 0 ||
          print_escaped_bytes(arr.tokens[i].text, arr.tokens[i].text_length) !=
              0 ||
          printf(" type=%-4d (%s)\n", arr.tokens[i].type,
                 sym[0] ? sym : "LITERAL") < 0) {
        fprintf(stderr, "Error: failed to write classification output\n");
        st_token_array_free(&arr);
        return 1;
      }
    }
    st_token_array_free(&arr);
    /* The records may still sit in the stdio buffer. */
    if (fflush(stdout) != 0 || ferror(stdout)) {
      fprintf(stderr, "Error: failed to write classification output\n");
      return 1;
    }
    return 0;
  }

  /* Validate pattern mode */
  if (validate_pat) {
    st_token_array_t tokens = {0};
    st_netpattern_t netpattern = {0};
    st_error_t err = st_netpattern_from_cpl_owned(validate_pat, &netpattern);
    if (err == ST_OK)
      err = st_netpattern_validate_view(
          (st_netpattern_view_t){.data = (const char *)netpattern.data,
                                 .length = netpattern.length},
          &tokens);
    st_netpattern_free(&netpattern);
    if (err != ST_OK) {
      fputs("INVALID: ", stderr);
      print_validation_spelling(stderr, validate_pat);
      fputc('\n', stderr);
      return 1;
    }
    if (fputs("VALID: ", stdout) == EOF ||
        print_validation_spelling(stdout, validate_pat) != 0 ||
        printf(" (%zu tokens)\n", tokens.count) < 0) {
      fprintf(stderr, "Error: failed to write validation output\n");
      st_token_array_free(&tokens);
      return 1;
    }
    for (size_t i = 0; i < tokens.count; i++) {
      const st_token_t *token = &tokens.tokens[i];
      const char *sym = st_type_symbol[token->type];
      if (printf("  [%zu] ", i) < 0 ||
          print_escaped_bytes(token->text, token->text_length) != 0 ||
          printf(" type=%-4d (%s)\n", token->type, sym[0] ? sym : "LITERAL") <
              0) {
        fprintf(stderr, "Error: failed to write validation output\n");
        st_token_array_free(&tokens);
        return 1;
      }
    }
    st_token_array_free(&tokens);
    return finish_stdout();
  }

  /* Stats mode */
  if (stats_file) {
    st_policy_ctx_t *context = st_policy_ctx_new();
    st_policy_t *policy = context ? st_policy_new(context) : NULL;
    if (!policy) {
      st_policy_ctx_release(context);
      fprintf(stderr, "Error: failed to create policy\n");
      return 1;
    }
    st_error_t err = st_policy_load(policy, stats_file, false);
    if (err != ST_OK) {
      fprintf(stderr, "Error: failed to load policy from '%s' (%d)\n",
              stats_file, err);
      free_policy(policy, context);
      return 1;
    }
    st_policy_stats_t stats;
    st_policy_get_stats(policy, &stats);
    printf("Policy statistics:\n");
    printf("  Patterns:        %zu\n", stats.pattern_count);
    printf("  States:          %zu\n", stats.state_count);
    printf("  Memory usage:    %zu bytes\n", stats.memory_bytes);
    printf("  Evaluations:     %lu\n", (unsigned long)stats.eval_count);
    printf("  Filter rejects:  %lu\n",
           (unsigned long)stats.filter_reject_count);
    printf("  Trie walks:      %lu\n", (unsigned long)stats.trie_walk_count);
    printf("  Filter rebuilds: %lu\n",
           (unsigned long)stats.filter_rebuild_count);
    printf("  Rebuild time:    %lu us\n",
           (unsigned long)stats.filter_rebuild_us);
    free_policy(policy, context);
    return finish_stdout();
  }

  /* Policy verify mode */
  if (policy_file) {
    st_policy_ctx_t *context = st_policy_ctx_new();
    st_policy_t *policy = context ? st_policy_new(context) : NULL;
    if (!policy) {
      st_policy_ctx_release(context);
      fprintf(stderr, "Error: failed to create policy\n");
      return 1;
    }

    st_error_t err = st_policy_load(policy, policy_file, false);
    if (err != ST_OK) {
      fprintf(stderr, "Error: failed to load policy from '%s' (%d)\n",
              policy_file, err);
      free_policy(policy, context);
      return 1;
    }

    fprintf(stderr, "Loaded policy with %zu patterns\n",
            st_policy_rule_count(policy));

    /* Single command verify */
    if (verify_cmd) {
      st_eval_result_t r = {0};
      err = st_policy_eval_view(
          policy, (st_netargv_view_t){verify_cmd, strlen(verify_cmd)}, &r);
      if (err != ST_OK) {
        fprintf(stderr, "Error: invalid netargv (%d)\n", err);
        free_policy(policy, context);
        return 1;
      }
      if (r.matches) {
        if (print_match("ALLOW (matched: ",
                        (st_netpattern_view_t){
                            .data = r.matching_pattern,
                            .length = r.matching_pattern_length}) != 0) {
          fprintf(stderr, "Error: failed to render matching netpattern\n");
          free_policy(policy, context);
          return 1;
        }
      } else {
        printf("DENY\n");
      }
      free_policy(policy, context);
      return finish_stdout();
    }

    /* File verify */
    if (verify_file) {
      FILE *fp = fopen(verify_file, "rb");
      if (!fp) {
        fprintf(stderr, "Error: cannot open '%s'\n", verify_file);
        free_policy(policy, context);
        return 1;
      }

      int record_count = 0;
      int allow_count = 0;
      int deny_count = 0;
      shell_netstring_buffer_t record = {0};
      int read_status;
      while ((read_status = read_netargv_record(fp, &record)) == 1) {
        st_eval_result_t r = {0};
        err = st_policy_eval_view(
            policy,
            (st_netargv_view_t){.data = (const char *)record.data,
                                .length = record.length},
            &r);
        if (err != ST_OK) {
          fprintf(stderr, "Error: invalid netargv record %d (%d)\n",
                  record_count + 1, err);
          shell_netstring_buffer_free(&record);
          fclose(fp);
          free_policy(policy, context);
          return 1;
        } else if (r.matches) {
          char prefix[64];
          snprintf(prefix, sizeof(prefix),
                   "ALLOW: record %-6d (matched: ", record_count + 1);
          if (print_match(prefix,
                          (st_netpattern_view_t){
                              .data = r.matching_pattern,
                              .length = r.matching_pattern_length}) != 0) {
            fprintf(stderr, "Error: failed to render matching netpattern\n");
            shell_netstring_buffer_free(&record);
            fclose(fp);
            free_policy(policy, context);
            return 1;
          }
          allow_count++;
        } else {
          printf("DENY:  record %d\n", record_count + 1);
          deny_count++;
        }
        shell_netstring_buffer_free(&record);
        record_count++;
      }
      shell_netstring_buffer_free(&record);
      fclose(fp);
      if (read_status < 0) {
        fprintf(stderr, "Error: malformed framed input '%s'\n", verify_file);
        free_policy(policy, context);
        return 1;
      }

      fprintf(stderr, "\nSummary: %d commands, %d ALLOW, %d DENY\n",
              record_count, allow_count, deny_count);
      free_policy(policy, context);
      return finish_stdout();
    }

    fprintf(stderr,
            "Error: --verify or --verify-file required with --policy\n");
    free_policy(policy, context);
    return 1;
  }

  /* Learning mode */
  if (!input_file && !load_file) {
    fprintf(stderr, "Error: --input or --load is required\n");
    print_usage(argv[0]);
    return 1;
  }

  /* Create learner */
  st_learner_config_t learner_config;
  st_learner_config_default(&learner_config);
  learner_config.min_support = min_support;
  learner_config.min_confidence = min_confidence;
  learner_config.max_suggestions = max_suggestions;
  st_learner_t *learner = st_learner_new(&learner_config);
  if (!learner) {
    fprintf(stderr, "Error: failed to create learner\n");
    return 1;
  }
  /* Optionally load state */
  if (load_file) {
    st_error_t err = st_learner_load(learner, load_file);
    if (err != ST_OK) {
      fprintf(stderr, "Error: failed to load state from '%s' (%d)\n", load_file,
              err);
      st_learner_free(learner);
      return 1;
    }
  }

  /* Feed commands from input file */
  if (input_file) {
    FILE *fp = fopen(input_file, "rb");
    if (!fp) {
      fprintf(stderr, "Error: cannot open '%s'\n", input_file);
      st_learner_free(learner);
      return 1;
    }

    int record_count = 0;
    int error_count = 0;
    shell_netstring_buffer_t record = {0};
    int read_status;
    while ((read_status = read_netargv_record(fp, &record)) == 1) {
      st_error_t err = st_learner_feed_netargv_view(
          learner, (st_netargv_view_t){.data = (const char *)record.data,
                                       .length = record.length});
      if (err != ST_OK) {
        error_count++;
        if (error_count <= 3)
          fprintf(stderr, "Warning: failed to feed record %d (%d)\n",
                  record_count + 1, err);
      }
      shell_netstring_buffer_free(&record);
      record_count++;
    }
    shell_netstring_buffer_free(&record);
    fclose(fp);
    if (read_status < 0) {
      fprintf(stderr, "Error: malformed framed input '%s'\n", input_file);
      st_learner_free(learner);
      return 1;
    }

    fprintf(stderr, "Fed %d commands (%d errors)\n", record_count, error_count);
    if (error_count != 0) {
      fprintf(stderr, "Error: refusing to publish an incomplete learner\n");
      st_learner_free(learner);
      return 1;
    }
    fprintf(stderr, "Total commands in trie: %u\n",
            learner->trie.total_commands);
  }

  /* Generate suggestions */
  if (do_suggest) {
    size_t sug_count = 0;
    st_suggestion_t *suggestions = NULL;
    st_error_t suggest_error =
        st_learner_suggest_checked(learner, &suggestions, &sug_count);
    if (suggest_error != ST_OK) {
      fprintf(stderr, "Error: cannot generate suggestions (%d)\n",
              suggest_error);
      st_learner_free(learner);
      return 1;
    }

    FILE *out = stdout;
    if (output_file) {
      out = fopen(output_file, "w");
      if (!out) {
        fprintf(stderr, "Error: cannot open '%s' for writing\n", output_file);
        st_suggestion_list_free(suggestions, sug_count);
        st_learner_free(learner);
        return 1;
      }
    }

    bool rendered = true;
    if (sug_count == 0) {
      fprintf(out, "No suggestions (min_support=%u, min_confidence=%.2f)\n",
              min_support, min_confidence);
    } else {
      fprintf(out,
              "Top %zu suggestions (min_support=%u, min_confidence=%.2f):\n",
              sug_count, min_support, min_confidence);
      for (size_t i = 0; i < sug_count; i++) {
        char *cpl = NULL;
        st_error_t error = st_netpattern_to_cpl_view(
            (st_netpattern_view_t){.data = suggestions[i].pattern,
                                   .length = suggestions[i].pattern_length},
            &cpl);
        if (error != ST_OK) {
          fprintf(stderr, "Error: cannot render suggestion %zu (%d)\n", i + 1,
                  error);
          free(cpl);
          rendered = false;
          break;
        }
        fprintf(out, "%3zu. %-50s (count=%u, confidence=%.2f)\n", i + 1, cpl,
                suggestions[i].count, suggestions[i].confidence);
        free(cpl);
      }
    }

    /* The report is delivered only if every write reached its destination. */
    bool delivered = fflush(out) == 0 && ferror(out) == 0;
    if (out != stdout && fclose(out) != 0)
      delivered = false;
    st_suggestion_list_free(suggestions, sug_count);
    if (!delivered)
      fprintf(stderr, "Error: cannot write the suggestions to '%s'\n",
              output_file ? output_file : "standard output");
    if (!delivered || !rendered) {
      st_learner_free(learner);
      return 1;
    }
  }

  /* Save state */
  if (save_file) {
    st_error_t err = st_learner_save(learner, save_file);
    if (err != ST_OK) {
      fprintf(stderr, "Error: failed to save state to '%s' (%d)\n", save_file,
              err);
      st_learner_free(learner);
      return 1;
    }
    fprintf(stderr, "State saved to '%s'\n", save_file);
  }

  st_learner_free(learner);
  return 0;
}
