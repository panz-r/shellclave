#ifndef SHELLGATE_TEST_FAILURES_H
#define SHELLGATE_TEST_FAILURES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "sg_anomaly.h"

/* Fail the allocation with this index. The seam covers Shellgate's malloc,
 * calloc and strdup. It leaves out the per-update journal of
 * anomaly_update_txn_prepare, which sg_anomaly.c keeps outside it on purpose,
 * so no sweep reaches that allocation failure. */
void sg_test_alloc_fail_at(size_t allocation_index);
void sg_test_alloc_reset(void);
size_t sg_test_alloc_count(void);

/* Inspect calculated lifetimes/capacities without allocating large inputs. */
typedef struct {
  size_t graph, source, reusable, total, index;
} sg_test_eval_layout_t;
bool sg_test_eval_workspace_layout(size_t length, sg_test_eval_layout_t *out)
    SHELL_NONNULL(2);

/* Reduce the aggregate pathname-field frontier for one calling thread.
 * Zero restores the production limit. */
void sg_test_set_background_parent_pair_budget(unsigned budget);
unsigned sg_test_background_parent_order_builds(void);
unsigned sg_test_background_parent_censuses(void);
size_t sg_test_background_parent_pair_probes(void);
size_t sg_test_background_role_owner_tests(void);
unsigned sg_test_background_parent_hot_keys(void);
unsigned sg_test_background_completion_root_probes(void);
unsigned sg_test_background_completion_owners(void);
size_t sg_test_open_census_raw_passes(void);
size_t sg_test_search_list_component_scans(void);
size_t sg_test_search_list_root_decodes(void);
size_t sg_test_short_setting_installs(void);
size_t sg_test_pathname_window_scans(void);
size_t sg_test_background_raw_censuses(void);
size_t sg_test_background_exit_projections(void);
void sg_test_set_background_parent_witness_limit(unsigned limit);
void sg_test_set_aggregate_path_field_limit(unsigned limit);
/* Count hits on operation-local exact invocation frames, not policy matches. */
/* Count lexical named-profile path projections, not policy evaluations. */
size_t sg_test_profile_path_projections(void);
size_t sg_test_effect_argv_frame_hits(void);
size_t sg_test_effect_shape_hits(void);
size_t sg_test_background_reset_schedule_builds(void);
size_t sg_test_decimal_saved_queries(void);
size_t sg_test_background_pending_sweeps(void);
size_t sg_test_background_budget_owner_visits(void);
size_t sg_test_background_join_owner_visits(void);
size_t sg_test_background_pending_censuses(void);
size_t sg_test_background_pending_key_censuses(void);
size_t sg_test_background_key_reset_projections(void);
size_t sg_test_workspace_checkpoint_projections(void);
bool sg_test_cyclic_reset(bool workspace, uint8_t reset_key, uint16_t *witness)
    SHELL_NONNULL(3);
size_t sg_test_metadata_reset_projections(void);
size_t sg_test_pipe_key_edge_walks(void);
size_t sg_test_pipe_environment_activations(void);
size_t sg_test_launch_limit_extrema_builds(void);
size_t sg_test_possible_umask_unions(void);
size_t sg_test_environment_launch_candidate_builds(void);
size_t sg_test_background_conflict_scans(void);
size_t sg_test_background_completion_projections(void);
size_t sg_test_background_completion_materializations(void);
size_t sg_test_masked_open_projections(void);
size_t sg_test_pipe_key_projections(void);

/* Histogram bucket for a finite, non-negative anomaly score; scores at or
 * above the histogram range saturate into the last bucket. */
size_t sg_test_cdf_bucket(double score);

/* Exercise the output writer in isolation. buf has size writable bytes, of
 * which used are already consumed (used <= size). Returns the copied string
 * or NULL, and reports the consumed count and overflow flag afterward. */
const char *sg_test_writer_copy(char *buf, size_t size, size_t used,
                                const char *src, size_t src_len,
                                size_t *used_after, bool *overflow)
    SHELL_NONNULL(1, 4, 6, 7);

void sg_test_anomaly_op_fail_at(size_t operation_index);
void sg_test_anomaly_op_reset(void);
size_t sg_test_anomaly_op_count(void);
bool sg_test_anomaly_op_should_fail(void);

/* Count model table lookups/traversal independently of operation faults. */
void sg_test_anomaly_work_reset(void);
size_t sg_test_anomaly_work_count(void);
void sg_test_anomaly_work_charge(void);

/* One-shot model-result failures for evaluator error-contract tests.  These
 * are deliberately separate from the table-operation failure counter above:
 * callers use that counter to exercise best-effort allocation degradation. */
void sg_test_anomaly_score_fail_with(sg_anomaly_status_t status);
void sg_test_anomaly_update_fail_with(sg_anomaly_status_t status);
void sg_test_anomaly_result_reset(void);
sg_anomaly_status_t sg_test_anomaly_score_take_failure(void);
sg_anomaly_status_t sg_test_anomaly_update_take_failure(void);

void sg_test_io_fail_at(size_t operation_index);
void sg_test_io_fail_at_with_errno(size_t operation_index, int error_number);
void sg_test_io_reset(void);
size_t sg_test_io_count(void);
bool sg_test_io_should_fail(void);
int sg_test_io_error_number(void);
/* Observe completed fread calls, including clean EOF. The stream is borrowed
 * only for the callback; length is the number of bytes actually read. NULL
 * disables observation. context is borrowed until reset and may be NULL. */
typedef void (*sg_test_io_read_observer_t)(FILE *stream, size_t length,
                                           void *context);
void sg_test_io_read_observer_set(sg_test_io_read_observer_t observer,
                                  void *context);
void sg_test_io_observe_read(FILE *stream, size_t length) SHELL_NONNULL(1);
/* Independent one-shot close failure for first-error/cleanup precedence. */
void sg_test_io_close_fail_with_errno(int error_number);
int sg_test_io_close_take_error(void);

/* Borrow exactly SHELL_FILE_TEMP_RANDOM_BYTES immutable entropy bytes until
 * reset; NULL selects ordinary OS entropy. This does not charge an operation.
 */
void sg_test_io_temp_random_set(const unsigned char *random);
const unsigned char *sg_test_io_temp_random_bytes(void);

/* One-shot failure of operation-local numeric locale creation. */
void sg_test_locale_fail_with_errno(int error_number);
int sg_test_locale_take_error(void);

/* One-shot failure of activating the created locale for the thread. */
void sg_test_locale_activate_fail_with_errno(int error_number);
int sg_test_locale_activate_take_error(void);

size_t sg_test_writer_projections(void);
void sg_test_reset_writer_projections(void);

#endif
