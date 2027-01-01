#ifndef SG_ACTIVATION_INTERNAL_H
#define SG_ACTIVATION_INTERNAL_H
#include "sg_activation.h"
#include "shell_activation_internal.h"
/* One edge group per actual request, not one node per potential pair.
 * Key spans borrow one immutable source. A held key is set only by
 * successful acquisition. The request itself precedes that success. */
typedef struct {
  uint32_t worker;
  uint64_t held, target;
  unsigned ordinal;
} sg_act_edge_t;
typedef struct {
  shell_source_span_t keys[64];
  unsigned count;
  uint64_t held[ACT_JOBS];
  sg_act_edge_t edges[SHELL_ACT_EVENTS];
  unsigned used;
} sg_act_order_t;
shell_dep_error_t sg_act_acquire(sg_act_order_t *order,
                                 const shell_act_request_t *r,
                                 shell_source_span_t key, unsigned char raw)
    SHELL_NONNULL(1, 2);
/* Check the most recently appended edge group against earlier groups
 * whose worker is still unjoined. A path must include a distinct
 * worker; direct non-reentrant acquisition is its own violation.
 * On a cycle, other receives an earlier participating request ordinal. */
bool sg_act_closes_cycle(const sg_act_order_t *order, uint32_t live,
                         unsigned *other) SHELL_NONNULL(1, 3);
/* Borrow a canonical, concrete file operand from a reached request.
 * Reject parent traversal instead of equating lexical normalization
 * with resolution of filesystem aliases. */
bool sg_act_output_path(const shell_act_request_t *r, unsigned index,
                        shell_source_span_t *out) SHELL_NONNULL(1, 3);
/* Canonical path views borrow the original field and an optional
 * normalized absolute working directory. No filesystem resolution. */
typedef struct {
  sg_effect_operand_bytes_t base, field;
  size_t length;
} sg_act_path_t;
bool sg_act_path_resolve(const shell_act_request_t *r, unsigned index,
                         sg_effect_operand_bytes_t cwd, sg_act_path_t *out)
    SHELL_NONNULL(1, 4);
int sg_act_path_compare(const sg_act_path_t *left, const sg_act_path_t *right)
    SHELL_NONNULL(1, 2);
/* Sorted sparse inventory. A second owner is a conflict only while
 * the previous owner remains unjoined. Ordinals identify actual
 * requests, including repeated function sites. */
typedef struct {
  sg_act_path_t path;
  unsigned worker, ordinal;
} sg_act_write_t;
typedef struct {
  sg_act_write_t keys[SHELL_ACT_EVENTS];
  unsigned count;
} sg_act_writes_t;
shell_dep_error_t sg_act_write(sg_act_writes_t *set, const sg_act_path_t *path,
                               const shell_act_request_t *r, bool *conflict,
                               unsigned *prior) SHELL_NONNULL(1, 2, 3, 4, 5);
bool sg_act_sources(const shell_act_entry_t *entry, const sg_act_rule_t *rule,
                    const shell_act_report_t *report, shell_source_span_t *site)
    SHELL_NONNULL(1, 2, 3, 4);
shell_dep_error_t
sg_act_tree_select(const shell_act_request_t *r, const sg_act_walk_t *walk,
                   sg_effect_operand_bytes_t cwd, const sg_act_tree_t **out)
    SHELL_NONNULL(1, 2, 4);
/* A direct argv tail only. The wrapper identity, shell EXIT and drain
 * roles are not inherited. Keep owner, event and source coordinates. */
shell_dep_error_t sg_act_child(const shell_act_request_t *parent,
                               unsigned field, shell_act_request_t *out)
    SHELL_NONNULL(1, 3);
shell_dep_error_t sg_act_helper_select(const shell_act_request_t *parent,
                                       const sg_act_helper_t *spec,
                                       shell_act_request_t *view,
                                       sg_act_selection_t *selection)
    SHELL_NONNULL(1, 2, 3, 4);
typedef struct {
  uint32_t written, on, unknown;
} sg_act_state_t;
void sg_act_overlay(sg_act_state_t *v, sg_act_delta_t delta) SHELL_NONNULL(1);
typedef struct {
  sg_act_state_t base, inherited, config, explicit_values;
} sg_act_layers_t;
sg_act_state_t sg_act_effective(const sg_act_layers_t *layers,
                                uint32_t env_last, uint32_t config_last)
    SHELL_NONNULL(1);
sg_effect_status_t sg_act_require(sg_act_state_t state, uint32_t on,
                                  uint32_t off, uint32_t *bad) SHELL_NONNULL(4);
shell_dep_error_t sg_act_decode(const sg_act_values_t *map, const char *key,
                                size_t length, sg_act_delta_t *out)
    SHELL_NONNULL(1, 2, 4);
shell_dep_error_t sg_act_settings_eval(const shell_act_request_t *r,
                                       const sg_act_settings_t *spec,
                                       uint32_t *bad, size_t *remaining)
    SHELL_NONNULL(1, 2, 3);
/* Meet of mutually exclusive deltas before their destination is
 * known. A possible no-write cannot masquerade as a definite write. */
sg_act_delta_t sg_act_consensus(const sg_act_delta_t *values, size_t count)
    SHELL_NONNULL(1);
unsigned sg_act_cardinality(const sg_act_outcomes_t *set) SHELL_NONNULL(1);
/* Require rank strictly below the cardinality. */
unsigned char sg_act_rank(const sg_act_outcomes_t *set, unsigned rank)
    SHELL_NONNULL(1);
/* Sorted disjoint marks in the caller's source bank. */
uint64_t sg_act_classes(const sg_act_data_t *data, shell_source_span_t value)
    SHELL_NONNULL(1);
shell_dep_error_t sg_act_marks_check(const sg_act_data_t *data, size_t size)
    SHELL_NONNULL(1);
typedef struct {
  uint64_t head, fields[SHELL_ACT_ARGS], patterns[SHELL_ACT_ARGS];
} sg_act_projection_t;
void sg_act_project(const sg_act_data_t *data, const shell_act_request_t *r,
                    sg_act_projection_t *out) SHELL_NONNULL(1, 2, 3);
typedef struct {
  unsigned controls, operands, code, attached, segments, guarded;
  shell_source_span_t values[SHELL_ACT_ARGS];
} sg_act_scan_t;
/* Optional positions and work budget. Positions valid only on success. */
shell_dep_error_t sg_act_settings_project(const shell_act_request_t *r,
                                          const sg_act_settings_t *spec,
                                          uint32_t *bad, size_t *remaining,
                                          sg_act_scan_t *positions)
    SHELL_NONNULL(1, 2, 3);
uint64_t sg_act_covered(const sg_act_data_t *data, shell_source_span_t value)
    SHELL_NONNULL(1);
/* One bounded append arena per compared world. Relative offsets
survive growth. Only completed, policy-clear walks are comparable. */
typedef struct {
  unsigned char *bytes;
  size_t used, space, end[256];
  unsigned count;
  shell_dep_error_t error; /* Deferred from void observers. */
  size_t chunk;
  bool continuing;
  const sg_act_view_t *view;
} sg_trace_t;
shell_dep_error_t sg_trace_put(sg_trace_t *, unsigned char, const void *,
                               size_t) SHELL_NONNULL(1);
shell_dep_error_t sg_trace_request(sg_trace_t *, const shell_act_request_t *,
                                   const sg_act_selection_t *)
    SHELL_NONNULL(1, 2, 3);
shell_dep_error_t sg_trace_close(sg_trace_t *, const sg_act_result_t *)
    SHELL_NONNULL(1, 2);
sg_act_paths_t sg_trace_walk(const char *, size_t, const shell_act_entry_t *,
                             const sg_act_rule_t *, sg_trace_t *)
    SHELL_NONNULL(1, 3, 4);
/* Stable slots with a sorted index. The bank is shared across one
activation walk. No storage is retained by the policy. */
typedef struct {
  shell_source_span_t key;
  uint64_t facts;
  uint64_t entry;
  bool touched;
  uint64_t expected, posted;
  unsigned attempts;
  unsigned operations;
  shell_source_span_t revision;
  unsigned producer;
  bool pending;
  unsigned call;
  unsigned pass;
  unsigned shell;
  unsigned parent,
      parent_ordinal; /* One plus parent slot and its actual producing event. */
} sg_resource_slot_t;
typedef struct {
  shell_source_span_t token;
  uint64_t family;
  unsigned owner;
  shell_source_span_t payload;
  bool bound;
  bool committed;
  unsigned char previous;
  unsigned ordinal;
  bool once;
  uint64_t add, reverse;
} sg_resource_token_t;
typedef struct {
  sg_resource_slot_t rows[SHELL_ACT_EVENTS];
  unsigned char order[SHELL_ACT_EVENTS];
  unsigned count;
  bool sealed;
  sg_resource_token_t tokens[SHELL_ACT_EVENTS];
  unsigned token_count;
  uint64_t retained;
} sg_ledger_t;
shell_dep_error_t sg_ledger_apply(sg_ledger_t *, const sg_act_ledger_t *,
                                  const shell_act_request_t *,
                                  const sg_act_selection_t *, sg_act_result_t *)
    SHELL_NONNULL(1, 2, 3, 4, 5);
void sg_ledger_finish(const sg_ledger_t *, const sg_act_ledger_t *,
                      sg_act_result_t *) SHELL_NONNULL(1, 2, 3);
shell_dep_error_t sg_ledger_begin(sg_ledger_t *, const sg_act_ledger_t *,
                                  const char *, size_t, sg_act_result_t *)
    SHELL_NONNULL(1, 2, 3, 5);
void sg_ledger_expire(sg_ledger_t *, unsigned, unsigned, shell_source_span_t,
                      sg_act_result_t *) SHELL_NONNULL(1, 5);
void sg_ledger_rewrite(sg_ledger_t *, const shell_act_open_t *,
                       sg_act_result_t *) SHELL_NONNULL(1, 2, 3);
shell_dep_error_t sg_ledger_project(const sg_ledger_t *, const char *,
                                    sg_trace_t *) SHELL_NONNULL(1, 2, 3);
typedef struct {
  shell_source_span_t key;
  unsigned worker, ordinal;
  uint64_t family;
  int32_t scale, offset;
  const sg_act_map_t *map;
  const sg_act_flags_t *flags;
  shell_source_span_t partition;
} sg_parallel_event_t;
typedef struct {
  sg_parallel_event_t events[SHELL_ACT_EVENTS];
  unsigned count;
} sg_parallel_t;
shell_dep_error_t sg_parallel_apply(sg_parallel_t *, const sg_act_parallel_t *,
                                    const shell_act_request_t *,
                                    const sg_act_selection_t *,
                                    sg_act_result_t *)
    SHELL_NONNULL(1, 2, 3, 4, 5);
#endif
