/* The source probe of the Bash qualification driver
 * (tests/test_bash_source_status.py). The driver supplies bytes without shell
 * evaluation and compares the answer with Bash. One process serves a whole
 * run: each request is "MODE LENGTH\n" followed by LENGTH source bytes, and
 * each reply is "STATUS LENGTH\n" followed by LENGTH output bytes. MODE is
 *   p   the status of the source as a draft (shell_parse_draft), printed
 *       as a decimal line; STATUS is 0
 *   a   the argv of a single command as a netstring sequence; STATUS is 0, or
 *       1 with no output when the source is not a single supported command
 *   g   Shellgate's policy argv stages, each wrapped in a netstring; STATUS
 *       is 0, or 1 with no output when evaluation has no complete stage list */
#include "shell_netstring.h"
#include "shell_sequence.h"
#include "shell_source.h"
#include "shellgate.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static shell_source_result_t draft;
static char source[16384];
static sg_gate_t *gate;
static char *gate_buffer;
static size_t gate_capacity;

static void release_gate(void) {
  sg_gate_free(gate);
  free(gate_buffer);
}

static bool reply(int status, const void *output, size_t length) {
  return printf("%d %zu\n", status, length) >= 0 &&
         (!length || fwrite(output, 1, length, stdout) == length) &&
         fflush(stdout) == 0;
}

static bool reply_policy_argv(size_t length) {
  if (!gate) {
    gate = sg_gate_new();
    /* Compare argv after lowering constant substring indices and [[ ]]
     * guards. Shellgate's default mask rejects both before evaluation. */
    if (!gate ||
        sg_gate_set_reject_mask(
            gate, SG_REJECT_MASK_DEFAULT &
                      ~(SHELL_FEAT_ARITH | SHELL_FEAT_CONDITIONALS)) != SG_OK ||
        atexit(release_gate) != 0) {
      release_gate();
      return false;
    }
  }
  size_t need = sg_gate_evaluate_size_hint(length);
  if (need == SIZE_MAX)
    return false;
  if (need > gate_capacity) {
    char *storage = realloc(gate_buffer, need);
    if (!storage)
      return false;
    gate_buffer = storage;
    gate_capacity = need;
  }
  sg_result_t result;
  if (sg_gate_evaluate(gate, source, length, gate_buffer, gate_capacity,
                       &result) != SG_OK ||
      result.verdict == SG_VERDICT_REJECT || result.truncated)
    return reply(1, NULL, 0);
  size_t total = 0;
  for (uint32_t i = 0; i < result.subcommand_count; ++i) {
    const sg_subcommand_result_t *stage = &result.subcommands[i];
    size_t encoded;
    if (!stage->netargv ||
        shell_netstring_encoded_length(stage->netargv_length, &encoded) !=
            SHELL_NETSTRING_OK ||
        encoded > SIZE_MAX - total)
      return false;
    total += encoded;
  }
  if (printf("0 %zu\n", total) < 0)
    return false;
  for (uint32_t i = 0; i < result.subcommand_count; ++i) {
    const sg_subcommand_result_t *stage = &result.subcommands[i];
    if (printf("%zu:", stage->netargv_length) < 0 ||
        fwrite(stage->netargv, 1, stage->netargv_length, stdout) !=
            stage->netargv_length ||
        fputc(',', stdout) == EOF)
      return false;
  }
  return fflush(stdout) == 0;
}

/* Distinguish a clean end between requests from a truncated or malformed
 * header. Bound the decimal accumulation before it can overflow. */
static bool read_length(size_t *length) {
  int ch = fgetc(stdin);
  if (ch != ' ')
    return false;
  ch = fgetc(stdin);
  if (ch < '0' || ch > '9')
    return false;
  *length = 0;
  do {
    size_t digit = (size_t)(ch - '0');
    if (*length > (sizeof(source) - 1 - digit) / 10)
      return false;
    *length = *length * 10 + digit;
    ch = fgetc(stdin);
  } while (ch >= '0' && ch <= '9');
  return ch == '\n';
}

int main(int argc, char **argv) {
  if (argc != 1) {
    fprintf(stderr, "usage: %s < requests\n", argv[0]);
    return 2;
  }
  int mode;
  size_t length;
  while ((mode = fgetc(stdin)) != EOF) {
    if ((mode != 'p' && mode != 'a' && mode != 'g') || !read_length(&length) ||
        (length && fread(source, 1, length, stdin) != length))
      return EXIT_FAILURE;
    if (mode == 'p') {
      char line[16];
      int written = snprintf(line, sizeof(line), "%d\n",
                             shell_parse_draft(source, length, NULL, &draft));
      if (!reply(0, line, (size_t)written))
        return EXIT_FAILURE;
      continue;
    }
    if (mode == 'g') {
      if (!reply_policy_argv(length))
        return EXIT_FAILURE;
      continue;
    }
    shell_netstring_buffer_t encoded = {0};
    size_t count = 0;
    bool features = false;
    bool sent;
    if (shell_build_netargv_sequence_buffer(source, length, NULL, &encoded,
                                            &count,
                                            &features) != SHELL_PROCESS_OK ||
        count != 1)
      sent = reply(1, NULL, 0);
    else
      sent = reply(0, encoded.data, encoded.length);
    shell_netstring_buffer_free(&encoded);
    if (!sent)
      return EXIT_FAILURE;
  }
  return ferror(stdin) ? EXIT_FAILURE : EXIT_SUCCESS;
}
