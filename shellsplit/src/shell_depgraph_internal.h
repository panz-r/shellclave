#ifndef SHELL_DEPGRAPH_INTERNAL_H
#define SHELL_DEPGRAPH_INTERNAL_H

#include "shell_depgraph.h"
#include "shell_tokenizer.h"

#include "shell_expand_internal.h"

/* The public supplied-fast parse contract also applies to this resolver path.
 * unresolved_paths is distinct writable storage for SHELL_DEP_MAX_NODES bytes,
 * outside the graph, workspace, resolver value entries and borrowed payloads.
 * It receives one boolean per retained graph node: an active
 * pathname expansion owned by that CMD/GROUP remained unresolved.
 * Nested pathname expansions retain their semantic owner even when a resolved
 * containing word or failed open removes the final byte-flow edge. Child joins
 * and compaction preserve these facts; unused entries are zero. */
shell_dep_error_t shell_dep_graph_parse_with_fast_resolver(
    const char *cmd, size_t cmd_len, const char *initial_cwd,
    const shell_dep_limits_t *limits, const shell_parse_result_t *fast,
    shell_dep_graph_t *out, const shell_dep_word_resolver_t *resolver,
    uint8_t *unresolved_paths) SHELL_NONNULL(1, 5, 6, 8);

/* Identity rendering from an already decoded static FILE word. The caller
 * supplies its complete, nonempty, NUL-free payload and an unchanged document
 * from graph. This consumes the payload, not the source spelling: no word
 * classification or decoding is repeated. Storage is readable for length
 * bytes; destination may overlap it. Unknown CWD and insufficient output
 * capacity return false, zero the identity, and leave destination unchanged. */
bool shell_dep_doc_file_identity_from_decoded(
    const shell_dep_graph_t *graph, const shell_dep_doc_t *doc,
    const char *decoded, size_t length, char *destination, size_t capacity,
    shell_dep_file_identity_t *identity) SHELL_NONNULL(1, 2, 3, 5, 7);

#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
/* Exercise the private append-only AVL contract at full capacity. Existing
 * keys remain discoverable; absent insertions leave every link and height
 * byte, as well as the root, unchanged. Test builds only. */
/* Exercise valid immutable state construction with 2..SHELL_DEP_MAX_NODES
 * roots. workspace has shell_dep_workspace_size() bytes at its required
 * alignment and is exclusively borrowed for this test operation. */
bool shellsplit_test_route_state_contract(void *workspace, uint32_t count)
    SHELL_NONNULL(1);
/* Fill the private journal pools to the point a collection is due, collect,
 * and check what survives: pinned facts through each kind of pin, reclaimed
 * ids and values, and continued use. No source within the graph limits can
 * fill the pools, so this drives the collector directly. workspace is as for
 * shellsplit_test_route_state_contract() and is overwritten. */
bool shellsplit_test_route_collection_contract(void *workspace)
    SHELL_NONNULL(1);
/* Check the process-substitution fork contract on hand-built states: owned
 * ends survive in the child, are closed in the parent's view, and ownership
 * moves. workspace is as above and is overwritten. */
bool shellsplit_test_process_fork_contract(void *workspace) SHELL_NONNULL(1);
bool shellsplit_test_process_owned_join_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_private_entry_join_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_variable_join_contract(void *workspace) SHELL_NONNULL(1);
bool shellsplit_test_status_join_contract(void *workspace) SHELL_NONNULL(1);
bool shellsplit_test_shadow_join_contract(void *workspace) SHELL_NONNULL(1);
bool shellsplit_test_async_stdin_join_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_multi_root_collection_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_setup_frame_join_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_owner_entry_join_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_undo_entry_join_contract(void *workspace) SHELL_NONNULL(1);
bool shellsplit_test_process_guard_selection_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_process_partial_cleanup_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_snapshot_sweep_work_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_guard_prepare_join_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_setup_dispatch_join_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_process_pending_join_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_process_guard_retirement_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_collection_census_work_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_resolved_edge_scan_work_contract(void);
bool shellsplit_test_indirect_absent_contract(void *workspace) SHELL_NONNULL(1);
bool shellsplit_test_partial_undo_failure_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_read_capture_join_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_presence_writer_join_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_observation_export_join_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_observation_index_work_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_alias_observation_cache_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_occupied_domain_contract(void *workspace) SHELL_NONNULL(1);
bool shellsplit_test_occupancy_scan_work_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_binding_refinement_cause_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_low_modes_work_contract(void *workspace) SHELL_NONNULL(1);
bool shellsplit_test_binding_union_work_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_map_noop_capacity_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_process_cleanup_work_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_membership_publication_work_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_bulk_domain_query_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_low_case_correlation_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_widen_compatible_pair_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_widen_duplicate_root_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_binding_assumption_feasibility_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_domain_store_noop_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_join_cache_invalidation_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_snapshot_mark_reset_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_skipped_named_version_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_named_publication_versions_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_indirect_free_place_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_member_exact_capacity_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_round14_contract(void *workspace, unsigned test)
    SHELL_NONNULL(1);
bool shellsplit_test_round15_contract(void *workspace, unsigned test)
    SHELL_NONNULL(1);
bool shellsplit_test_round16_contract(void *workspace, unsigned test)
    SHELL_NONNULL(1);
bool shellsplit_test_group_absence_versions_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_undo_target_join_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_optional_undo_join_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_allocation_choice_work_contract(void);
bool shellsplit_test_available_truncation_join_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_free_domain_binding_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_partial_scratch_retirement_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_allocation_inventory_work_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_read_frontier_reuse_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_scratch_presence_join_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_unobserved_path_join_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_fd_name_byte_work_contract(void);
bool shellsplit_test_domain_word_query_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_open_cause_index_contract(void *workspace,
                                               shell_dep_graph_t *graph)
    SHELL_NONNULL(1, 2);
/* depth nested conditionals each writing a descriptor of their own: every
 * join combines the version holding the writes inside it with the entry
 * version. True when each descriptor ends joined with its default. */
bool shellsplit_test_nested_join_contract(void *workspace, uint32_t depth)
    SHELL_NONNULL(1);
/* The same nesting through the exact merge: every level factors into one
 * version. */
bool shellsplit_test_nested_merge_contract(void *workspace, uint32_t depth)
    SHELL_NONNULL(1);
/* Joining a version that stores a binding for a descriptor below 64 with one
 * whose occupancy decides its default. */
bool shellsplit_test_domain_join_contract(void *workspace) SHELL_NONNULL(1);
/* Test-only differential oracle: execute the ordered cleanup program without
 * segment-cache reuse. The setting is local to the calling test thread. */
void shellsplit_test_failure_cleanup_reference(bool enabled);
#endif

#endif
