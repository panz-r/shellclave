/* Exercise the calibration tool's actual retry loop against the documented
 * Shellgate result categories, without attempting unbounded allocations. */
#include "shellgate.h"

#include <stdio.h>
#include <stdlib.h>

typedef struct {
  bool work_limit;
  bool subcommand_limit;
  unsigned calls;
} retry_fixture_t;

static size_t fixture_size_hint(size_t command_length) {
  (void)command_length;
  return 128;
}

static sg_error_t fixture_evaluate(sg_gate_t *opaque, const char *command,
                                   size_t command_length, char *buffer,
                                   size_t capacity, sg_result_t *result) {
  (void)command;
  (void)command_length;
  (void)buffer;
  retry_fixture_t *gate = (retry_fixture_t *)opaque;
  gate->calls++;
  *result = (sg_result_t){0};
  if (gate->work_limit || gate->subcommand_limit) {
    /* Stop an erroneous retry before it can double the buffer indefinitely. */
    if (gate->calls > 1)
      return SG_ERR_MEMORY;
    result->work_limit_exceeded = gate->work_limit;
    result->subcommand_truncated = gate->subcommand_limit;
    result->truncated = true;
    result->verdict = SG_VERDICT_UNDETERMINED;
    return SG_ERR_TRUNC;
  }
  if (capacity < 256) {
    result->truncated = true;
    result->verdict = SG_VERDICT_UNDETERMINED;
    return SG_ERR_TRUNC;
  }
  result->verdict = SG_VERDICT_ALLOW;
  return SG_OK;
}

#define sg_gate_evaluate_size_hint fixture_size_hint
#define sg_gate_evaluate fixture_evaluate
#define main anomaly_calibrate_main
#include "../tools/anomaly_calibrate.c"
#undef main
#undef sg_gate_evaluate
#undef sg_gate_evaluate_size_hint

static bool check_retry(bool work_limit, bool subcommand_limit) {
  retry_fixture_t gate = {.work_limit = work_limit,
                          .subcommand_limit = subcommand_limit};
  char *buffer = NULL;
  size_t capacity = 0;
  sg_result_t result = {0};
  sg_error_t status = evaluate_complete((sg_gate_t *)&gate, ":", 1, &buffer,
                                        &capacity, &result);
  bool fixed_limit = work_limit || subcommand_limit;
  bool ok = status == (fixed_limit ? SG_ERR_TRUNC : SG_OK) &&
            gate.calls == (fixed_limit ? 1u : 2u) &&
            capacity == (fixed_limit ? 128u : 256u) &&
            result.truncated == fixed_limit &&
            result.work_limit_exceeded == work_limit &&
            result.subcommand_truncated == subcommand_limit;
  if (!ok)
    fprintf(stderr,
            "Unexpected retry: work=%d subcommand=%d status=%d calls=%u "
            "capacity=%zu\n",
            work_limit, subcommand_limit, status, gate.calls, capacity);
  free(buffer);
  return ok;
}

/* The exact parser is given a byte span, not a NUL-terminated string. */
static bool check_empty_threshold_span(void) {
  static const char whitespace[] = {' ', '\t'};
  static const char sign[] = {' ', '+'};
  threshold_exact_t parsed = {0};
  return !threshold_exact_parse(whitespace, whitespace + sizeof whitespace,
                                &parsed) &&
         !threshold_exact_parse(sign, sign + sizeof sign, &parsed);
}

int main(void) {
  bool output = check_retry(false, false);
  bool subcommands = check_retry(false, true);
  bool work = check_retry(true, false);
  return output && subcommands && work && check_empty_threshold_span()
             ? EXIT_SUCCESS
             : EXIT_FAILURE;
}
