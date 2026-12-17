/*
 * anomaly_demo - Interactive anomaly detection demo tool
 *
 * Reads commands from stdin, prints anomaly scores, optionally updates model.
 * Usage:
 *   anomaly_demo [options]
 *
 * Options:
 *   -m <file>   Load model from file (or create new if not exists)
 *   -s <file>   Save model to file
 *   -t <num>    Set anomaly threshold (default: 5.0)
 *   -u          Update model with commands (learning mode)
 *   -k          Save the model although some commands were not learned
 *   -d <scale>  Apply decay to model (e.g., 0.99)
 *   -p <count>  Prune entries with count < count
 *   -c          Compact model (recover memory)
 *   -h          Show this help
 *
 * Examples:
 *   # Score commands interactively
 *   anomaly_demo -m model.bin
 *
 *   # Train on commands from file
 *   cat commands.txt | anomaly_demo -u -s model.bin
 *
 *   # Apply decay and compact
 *   anomaly_demo -m model.bin -d 0.99 -c -s model.bin
 */

#include <errno.h>
#include <math.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sg_anomaly.h"
#include "shell_netstring.h"
#include "shell_processor.h"
#include "shell_sequence.h"

#define MAX_LINE 4096

static void print_usage(const char *prog) {
  printf("Usage: %s [options]\n", prog);
  printf("Options:\n");
  printf("  -m <file>   Load model from file (or create new if not exists)\n");
  printf("  -s <file>   Save model to file\n");
  printf("  -t <num>    Set anomaly threshold (default: 5.0)\n");
  printf("  -u          Update model with commands (learning mode)\n");
  printf("  -k          Save the model although some commands were not "
         "learned\n");
  printf("  -d <scale>  Apply decay to model (e.g., 0.99)\n");
  printf("  -p <count>  Prune entries with count < count\n");
  printf("  -c          Compact model (recover memory)\n");
  printf("  -h          Show this help\n");
}

static bool finish_report(void) {
  if (fflush(stdout) != 0 || ferror(stdout)) {
    fprintf(stderr, "Error: could not write anomaly report\n");
    return false;
  }
  return true;
}

static void print_result(const char *cmd, double score, bool detected,
                         bool updated) {
  printf("[%s] score=%.2f", cmd, score);
  if (detected) {
    printf(" ANOMALOUS");
  }
  if (updated) {
    printf(" (learned)");
  }
  printf("\n");
}

/* A finite number that fills text. */
static SHELL_NONNULL(1, 2) bool parse_finite(const char *text, double *out) {
  char *end = NULL;
  errno = 0;
  double value = strtod(text, &end);
  if (end == text || *end != '\0' || errno != 0 || !isfinite(value))
    return false;
  *out = value;
  return true;
}

/* A non-negative decimal integer that fills text. */
static SHELL_NONNULL(1, 2) bool parse_count(const char *text, size_t *out) {
  if (*text < '0' || *text > '9')
    return false;
  char *end = NULL;
  errno = 0;
  unsigned long long value = strtoull(text, &end, 10);
  if (*end != '\0' || errno != 0 || value > SIZE_MAX)
    return false;
  *out = (size_t)value;
  return true;
}

typedef enum { LINE_OK, LINE_EOF, LINE_IO, LINE_NUL, LINE_LONG } line_status_t;

/* Read one physical line into line (size bytes) without its newline. A line
 * with a NUL byte or longer than the buffer is consumed and reported, so it
 * is neither truncated nor split into several commands. A read error is
 * reported, never taken for the end of input, and discards a partial line. */
static SHELL_NONNULL(1) line_status_t read_line(char *line, size_t size) {
  size_t used = 0;
  line_status_t status = LINE_OK;
  for (;;) {
    int current = fgetc(stdin);
    if (current == EOF) {
      if (ferror(stdin))
        return LINE_IO;
      if (used == 0 && status == LINE_OK)
        return LINE_EOF;
      break;
    }
    if (current == '\n')
      break;
    if (current == '\0')
      status = LINE_NUL;
    else if (used + 1 < size)
      line[used++] = (char)current;
    else if (status == LINE_OK)
      status = LINE_LONG;
  }
  line[used] = '\0';
  return status;
}

static const char *sequence_error(shell_process_status_t status) {
  switch (status) {
  case SHELL_PROCESS_EINPUT:
    return "Invalid command input";
  case SHELL_PROCESS_EPARSE:
    return "Could not parse command sequence";
  case SHELL_PROCESS_ENOMEM:
    return "Out of memory building command sequence";
  case SHELL_PROCESS_EOVERFLOW:
    return "Command sequence size overflow";
  case SHELL_PROCESS_EOUTPUT_LIMIT:
    return "Command sequence exceeds an analysis or output limit";
  case SHELL_PROCESS_EABSTRACT:
  case SHELL_PROCESS_EUNMODELED:
    return "Cannot model command sequence";
  default:
    return "Missing command sequence data";
  }
}

int main(int argc, char **argv) {
  const char *model_path = NULL;
  const char *save_path = NULL;
  double threshold = 5.0;
  bool learning = false;
  double decay_scale = 0.0;
  bool do_decay = false;
  size_t prune_min = 0;
  bool do_prune = false;
  bool do_compact = false;
  bool save_failed = false;
  bool input_failed = false;
  bool keep_partial = false;
  size_t not_learned = 0;

  /* Parse CLI options into runtime settings. */
  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "-m") == 0 && i + 1 < argc) {
      model_path = argv[++i];
    } else if (strcmp(argv[i], "-s") == 0 && i + 1 < argc) {
      save_path = argv[++i];
    } else if (strcmp(argv[i], "-t") == 0 && i + 1 < argc) {
      if (!parse_finite(argv[++i], &threshold)) {
        fprintf(stderr, "Invalid threshold: %s\n", argv[i]);
        return 1;
      }
    } else if (strcmp(argv[i], "-u") == 0) {
      learning = true;
    } else if (strcmp(argv[i], "-k") == 0) {
      keep_partial = true;
    } else if (strcmp(argv[i], "-d") == 0 && i + 1 < argc) {
      if (!parse_finite(argv[++i], &decay_scale)) {
        fprintf(stderr, "Invalid decay scale: %s\n", argv[i]);
        return 1;
      }
      do_decay = true;
    } else if (strcmp(argv[i], "-p") == 0 && i + 1 < argc) {
      if (!parse_count(argv[++i], &prune_min)) {
        fprintf(stderr, "Invalid prune count: %s\n", argv[i]);
        return 1;
      }
      do_prune = true;
    } else if (strcmp(argv[i], "-c") == 0) {
      do_compact = true;
    } else if (strcmp(argv[i], "-h") == 0) {
      print_usage(argv[0]);
      return finish_report() ? 0 : 1;
    } else {
      fprintf(stderr, "Unknown option: %s\n", argv[i]);
      print_usage(argv[0]);
      return 1;
    }
  }

  /* Create or load model */
  sg_anomaly_config_t config;
  sg_anomaly_config_default(&config);
  sg_anomaly_model_t *model = sg_anomaly_model_new_with_config(&config);
  if (!model) {
    fprintf(stderr, "Failed to create model\n");
    return 1;
  }

  if (model_path) {
    errno = 0;
    sg_anomaly_status_t load_status = sg_anomaly_model_load(model, model_path);
    if (load_status != SG_ANOMALY_OK &&
        !(load_status == SG_ANOMALY_ERR_IO && errno == ENOENT)) {
      /* A model that exists but cannot be read is not an absent one:
       * starting empty could replace it when the result is saved. */
      fprintf(stderr, "Error: could not load model from %s (%d)\n", model_path,
              (int)load_status);
      sg_anomaly_model_free(model);
      return 1;
    }
    if (load_status != SG_ANOMALY_OK) {
      fprintf(stderr, "Note: %s does not exist, starting a new model\n",
              model_path);
    } else {
      printf("Loaded model from %s (vocab=%zu)\n", model_path,
             sg_anomaly_model_vocab_size(model));
    }
  }

  /* Handle maintenance operations */
  if (do_decay) {
    printf("Applying decay (scale=%.2f)...\n", decay_scale);
    if (sg_anomaly_model_decay(model, decay_scale) != SG_ANOMALY_OK) {
      fprintf(stderr, "anomaly decay failed\n");
      sg_anomaly_model_free(model);
      return 1;
    }
    printf("After decay: vocab=%zu, total_uni=%zu\n",
           sg_anomaly_model_vocab_size(model),
           sg_anomaly_model_total_unigrams(model));
  }

  if (do_prune) {
    printf("Pruning entries with count < %zu...\n", prune_min);
    size_t removed = 0;
    if (sg_anomaly_model_prune(model, prune_min, &removed) != SG_ANOMALY_OK) {
      fprintf(stderr, "anomaly prune failed\n");
      sg_anomaly_model_free(model);
      return 1;
    }
    printf("Removed %zu entries\n", removed);
  }

  if (do_compact) {
    printf("Compacting model...\n");
    if (sg_anomaly_model_compact(model) != SG_ANOMALY_OK) {
      fprintf(stderr, "anomaly compaction failed\n");
      sg_anomaly_model_free(model);
      return 1;
    }
    printf("Compaction completed\n");
  }

  /* Save if requested */
  if (save_path && (do_decay || do_prune || do_compact)) {
    if (sg_anomaly_model_save(model, save_path) == SG_ANOMALY_OK) {
      printf("Model saved to %s\n", save_path);
    } else {
      fprintf(stderr, "Failed to save model to %s\n", save_path);
      save_failed = true;
    }
  }

  /* Interactive mode: the maintenance options replace it; -s only saves what
   * it learned. */
  if (!do_decay && !do_prune && !do_compact) {
    printf("Anomaly detection (threshold=%.2f, learning=%s)\n", threshold,
           learning ? "on" : "off");
    printf("Enter commands (Ctrl+D to exit):\n");

    char line[MAX_LINE] = {0};
    line_status_t line_status;
    while ((line_status = read_line(line, sizeof(line))) != LINE_EOF) {
      if (line_status == LINE_IO) {
        fprintf(stderr, "Cannot read input: %s\n", strerror(errno));
        input_failed = true;
        break;
      }
      if (line_status != LINE_OK) {
        fprintf(stderr, "Skipped a line %s\n",
                line_status == LINE_NUL ? "with a NUL byte"
                                        : "longer than the line buffer");
        if (learning)
          not_learned++;
        else
          input_failed = true;
        continue;
      }
      /* The line is the source exactly as read: trailing blanks can be an
       * escaped part of a word. Blank and comment-only lines are blank to
       * Shellsplit. */
      char *cmd = line;
      if (!*cmd)
        continue;

      size_t count = 0;
      shell_netstring_buffer_t netseq = {0};
      shell_process_status_t sequence_status =
          shell_build_command_netseq_buffer(cmd, strlen(cmd), NULL, &netseq,
                                            &count);
      /* A comment-only line holds no command. */
      if (sequence_status == SHELL_PROCESS_BLANK)
        continue;
      if (sequence_status != SHELL_PROCESS_OK || !netseq.data) {
        fprintf(stderr, "%s\n", sequence_error(sequence_status));
        if (learning)
          not_learned++;
        else
          input_failed = true;
        continue;
      }

      /* Score the command sequence */
      double score = INFINITY;
      sg_anomaly_status_t score_status = sg_anomaly_model_score_netseq(
          model, (const char *)netseq.data, netseq.length, &score);
      if (score_status != SG_ANOMALY_OK) {
        shell_netstring_buffer_free(&netseq);
        fprintf(stderr, "Could not score command sequence\n");
        if (learning)
          not_learned++;
        else
          input_failed = true;
        continue;
      }

      /* Adjust for short sequences */
      if (count < 3) {
        score = 0.0;
      }

      /* An empty model scores INFINITY: nothing is known, so nothing is
       * anomalous yet and the command can be learned. */
      bool detected = (count >= 3) && isfinite(score) && (score > threshold);
      bool updated = false;

      /* Update model if in learning mode */
      if (learning && count > 0) {
        if (!detected) {
          sg_anomaly_status_t learn_status = sg_anomaly_model_update_netseq(
              model, (const char *)netseq.data, netseq.length);
          updated = learn_status == SG_ANOMALY_OK;
          if (!updated) {
            /* A stage name over the learning limit can be scored but not
             * learned; the observation is lost, so it is counted and shown. */
            not_learned++;
            fprintf(stderr, "Not learned (%s): %s\n",
                    learn_status == SG_ANOMALY_ERR_LIMIT
                        ? "a stage name exceeds the learning limit"
                        : "update failed",
                    cmd);
          }
        }
      }

      print_result(cmd, score, detected, updated);
      shell_netstring_buffer_free(&netseq);
    }
  }

  if (not_learned != 0)
    fprintf(stderr, "%zu command(s) were not learned%s\n", not_learned,
            save_path && !keep_partial ? "; the model is not saved (use -k)"
                                       : "");

  /* Save on exit if requested: a model that lost observations is partial and
   * is published only on request. */
  if (save_path && !input_failed && !do_decay && !do_prune && !do_compact &&
      (not_learned == 0 || keep_partial)) {
    if (sg_anomaly_model_save(model, save_path) == SG_ANOMALY_OK) {
      printf("Model saved to %s\n", save_path);
    } else {
      fprintf(stderr, "Failed to save model to %s\n", save_path);
      save_failed = true;
    }
  }

  if (sg_anomaly_model_had_error(model)) {
    fprintf(stderr, "Warning: Model had an allocation error\n");
  }

  sg_anomaly_model_free(model);
  bool output_ok = finish_report();
  return save_failed || input_failed || not_learned != 0 || !output_ok ? 1 : 0;
}
