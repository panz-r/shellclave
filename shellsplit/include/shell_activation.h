#ifndef SHELL_ACTIVATION_H
#define SHELL_ACTIVATION_H
#include "shell_source.h"
#ifdef __cplusplus
extern "C" {
#endif

/* Exact fields are half-open byte spans in a single immutable source.
 * Storage for source and spans is borrowed through the last use. No
 * quoting syntax, invented separators or NUL terminators are part of
 * these values. The empty vector is distinct from one empty argument. */
enum { SHELL_ACT_ARGS = 16, SHELL_ACT_EVENTS = 128 };
typedef struct {
  const shell_source_span_t *fields;
  unsigned count;
} shell_act_args_t;
/* Bash positional slices omit $0 here. Positive offsets are one-based,
 * negative offsets count from one beyond the last argument. Unsupported
 * parameters leave out unchanged. An omitted extent selects the tail. */
shell_dep_error_t shell_act_slice(shell_act_args_t args, int offset,
                                  bool limited, unsigned length,
                                  shell_act_args_t *out) SHELL_NONNULL(5);

/* The provider receives only a reached request. The source and argv
 * borrow immutable storage for this callback. Supply a known raw byte
 * under an explicit invocation contract, or return EUNMODELED. This
 * interface never invokes the requested program. */
typedef struct {
  const char *source;
  shell_source_span_t site, command;
  shell_act_args_t args;
  unsigned ordinal, depth;
  bool tested;
} shell_act_request_t;
typedef shell_dep_error_t (*shell_act_model_fn)(
    const shell_act_request_t *request, unsigned char *raw, void *context);
/* Encode actual fields directly. A short capacity reports the required
 * byte count without changing the destination (NULL at zero capacity).
 * Source, field storage, output bytes and size result are disjoint. */
shell_dep_error_t shell_act_netargv(const shell_act_request_t *request,
                                    char *bytes, size_t capacity,
                                    size_t *written) SHELL_NONNULL(1, 4);

/* Summary of a fully proved finite route. aborted is a shell exit,
 * not simply a nonzero final byte. Unresolved reached requests never
 * manufacture successful completion. */
typedef struct {
  unsigned requests, steps, calls, peak_depth;
  unsigned char status;
  bool aborted;
} shell_act_report_t;
#ifdef __cplusplus
}
#endif
#endif
