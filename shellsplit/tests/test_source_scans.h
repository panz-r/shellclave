#ifndef SHELLSPLIT_TEST_SOURCE_SCANS_H
#define SHELLSPLIT_TEST_SOURCE_SCANS_H

#include "shell_contract.h"
#include <stddef.h>
#include <stdint.h>

/* Charge each prefix interval and actual word-scanner transitions, not elapsed
 * time or a single nominal charge for an entire operation.
 * Available only in the instrumented test build; production has no counter. */
void shellsplit_test_source_scan_charge(size_t length);
void shellsplit_test_source_scan_reset(void);
size_t shellsplit_test_source_scan_work(void);
/* Actual physical-line byte visits, also charged to general source work. */
void shellsplit_test_line_scan_charge(size_t length);
size_t shellsplit_test_line_scan_work(void);
/* Count delimiter transitions over a selected immutable source interval.
 * This isolates repeated leaf balancing from unrelated cache collisions in
 * a large preceding prefix. Source spans reference valid immutable storage
 * until the operation completes. Reset disables the selection. */
void shellsplit_test_delimiter_watch(const char *source, size_t length)
    SHELL_NONNULL(1);
void shellsplit_test_delimiter_charge(const char *source, size_t length)
    SHELL_NONNULL(1);
size_t shellsplit_test_delimiter_work(void);

/* Count real descriptor metadata operations separately from source bytes.
 * Source-only accounting cannot detect repeated route/timer/join scans. */
typedef enum {
  SHELLSPLIT_TEST_WORK_PROCESS_ROUTES,
  SHELLSPLIT_TEST_WORK_TIME_BOUNDARIES,
  /* FD 2 projections into timing-report snapshots. */
  SHELLSPLIT_TEST_WORK_TIME_SNAPSHOTS,
  SHELLSPLIT_TEST_WORK_IMPORT_USES,
  SHELLSPLIT_TEST_WORK_IMPORT_EXPORTS,
  SHELLSPLIT_TEST_WORK_FD_OPERATIONS,
  SHELLSPLIT_TEST_WORK_ROUTE_PUBLICATION,
  SHELLSPLIT_TEST_WORK_SCOPE_LOOKUP,
  SHELLSPLIT_TEST_WORK_ROUTE_LOOKUP,
  SHELLSPLIT_TEST_WORK_ROUTE_ALTERNATIVES,
  SHELLSPLIT_TEST_WORK_ROUTE_MEMBERSHIP,
  SHELLSPLIT_TEST_WORK_ROUTE_OWNERSHIP,
  SHELLSPLIT_TEST_WORK_OWNER_EDGES,
  /* Final descriptor versions inspected for named document liveness. */
  SHELLSPLIT_TEST_WORK_DOCUMENT_LIVENESS,
  SHELLSPLIT_TEST_WORK_GROUP_EVENTS,
  SHELLSPLIT_TEST_WORK_GATE_EDGES,
  SHELLSPLIT_TEST_WORK_CONTROL_ENDPOINTS,
  SHELLSPLIT_TEST_WORK_SNAPSHOT_EDGES,
  SHELLSPLIT_TEST_WORK_TIME_PIPE_TARGETS,
  /* One charge per retained node, CMD token, and edge examined for expansion
   * uncertainty; independent of rendering, callback payload size, and stops. */
  SHELLSPLIT_TEST_WORK_GATE_EXPANSIONS,
  SHELLSPLIT_TEST_WORK_REDIRECT_FRAMES,
  SHELLSPLIT_TEST_WORK_GRAPH_VALIDATION,
  SHELLSPLIT_TEST_WORK_PROCESS_STRICT_PARSE,
  SHELLSPLIT_TEST_WORK_PROCESS_GROUP_REMAP,
  SHELLSPLIT_TEST_WORK_PROCESS_RANGE_BUILDS,
  SHELLSPLIT_TEST_WORK_PROCESS_GROUP_BOUNDARIES,
  /* Actual byte-domain passes and visited bytes, excluding prechecked reuse.
   * Byte visits also contribute to the general source-work counter. */
  SHELLSPLIT_TEST_WORK_BYTE_VALIDATION_PASSES,
  SHELLSPLIT_TEST_WORK_BYTE_VALIDATION_BYTES,
  SHELLSPLIT_TEST_WORK_SYNTAX_BODIES,
  SHELLSPLIT_TEST_WORK_SEMANTIC_BODIES,
  SHELLSPLIT_TEST_WORK_ANOMALY_BODIES,
  SHELLSPLIT_TEST_WORK_EXEC_ANALYSIS,
  SHELLSPLIT_TEST_WORK_PREFIX_LOOKUP,
  SHELLSPLIT_TEST_WORK_ASSIGNMENT_IFS,
  SHELLSPLIT_TEST_WORK_PATH_NORMALIZATION,
  /* Actual failure-cleanup tree composition, dependency-index visits, and
   * executed undo leaves. Independent of source-byte and publication counts. */
  SHELLSPLIT_TEST_WORK_FAILURE_COMPOSITION,
  SHELLSPLIT_TEST_WORK_FAILURE_DEPENDENCIES,
  SHELLSPLIT_TEST_WORK_FAILURE_UNDO,
  /* Boundary-use indexing, group coalescing, sorting, and publication. */
  SHELLSPLIT_TEST_WORK_BOUNDARY,
  /* Owner-local stream inventory construction and actual projection visits. */
  SHELLSPLIT_TEST_WORK_OWNER_STREAMS,
  /* Actual prefix-diagnostic visits, sink indexing and publication census. */
  SHELLSPLIT_TEST_WORK_DIAGNOSTIC_ROUTES,
  /* Prepared read-word transitions, including entry-role refinement. */
  SHELLSPLIT_TEST_WORK_READ_INPUT,
  /* Cache misses when one imported entry captures a requested named value,
   * identity or access predicate. Includes explicit unknown memo entries;
   * unrelated inventory names and repeated requests must add no work. */
  SHELLSPLIT_TEST_WORK_READ_OBSERVATIONS,
  /* Actual named binding tree visits, point updates, resets and restored
   * exclusions. Does not charge a nominal global inventory size. */
  SHELLSPLIT_TEST_WORK_BINDING_INVALIDATION,
  /* Actual raw delimiter and decoded-byte transitions, never body-line
   * counts charged as a nominal delimiter traversal. */
  SHELLSPLIT_TEST_WORK_HEREDOC_PREPARATION,
  /* Persistent descriptor-map steps: one per node visited by a lookup,
   * update, diff, merge or traversal (SHELL_PMAP_WORK). */
  SHELLSPLIT_TEST_WORK_MAP_STEPS,
  /* Node pairs a persistent-map union computed (SHELL_PMAP_FRESH), and pairs
   * it answered from its memo (SHELL_PMAP_MEMO_HIT). Fresh pairs are what the
   * join cost proofs count. */
  SHELLSPLIT_TEST_WORK_UNION_FRESH,
  SHELLSPLIT_TEST_WORK_UNION_MEMO_HITS,
  /* Directory interning: actual key-byte comparisons and insertions. */
  SHELLSPLIT_TEST_WORK_CWD_INDEX,
  /* Public edge identity comparisons and insertions at recursive joins. */
  SHELLSPLIT_TEST_WORK_IMPORT_EDGE_INDEX,
  /* Snapshot-record sweep, suffix reclamation and free-list rebuild. */
  SHELLSPLIT_TEST_WORK_SNAPSHOT_COLLECTION,
  /* Root-census visits, including unused flow and memo slots. */
  SHELLSPLIT_TEST_WORK_COLLECTION_ROOTS,
  /* Comparisons against previously published resolved edges. */
  SHELLSPLIT_TEST_WORK_RESOLVED_EDGE_SCAN,
  /* Presence writer and portable observation indexes: visits/inserts. */
  SHELLSPLIT_TEST_WORK_OBSERVATION_INDEX,
  /* Failed-open cause registration and publication. */
  SHELLSPLIT_TEST_WORK_OPEN_CAUSES,
  /* Physical identifier bytes revisited during name decoding/comparison. */
  SHELLSPLIT_TEST_WORK_FD_NAME_BYTES,
  /* Graph edge/node visits during contextual startup replay. */
  SHELLSPLIT_TEST_WORK_STARTUP_REPLAY,
  /* Prepared predicate-program index comparisons and insertions. */
  SHELLSPLIT_TEST_WORK_TEST_PROGRAM_INDEX,
  /* Descriptor inventory indexing, sorting and position recording. */
  SHELLSPLIT_TEST_WORK_DESCRIPTOR_INVENTORY,
  /* Execution-owner and group-redirection ordering. */
  SHELLSPLIT_TEST_WORK_EVENT_ORDER,
  /* Child topology and external-use remapping during recursive joins. */
  SHELLSPLIT_TEST_WORK_SUBGRAPH_COPY,
  /* Owner-local sorted descriptor index comparisons and record shifts. */
  SHELLSPLIT_TEST_WORK_OWNER_USE_INDEX,
  /* Endpoint liveness census, pruning, and graph index remapping. */
  SHELLSPLIT_TEST_WORK_ENDPOINT_COMPACTION,
  /* Capture endpoint census and final publication passes. */
  SHELLSPLIT_TEST_WORK_RESTORE_SCALAR_ORIGINS,
  SHELLSPLIT_TEST_WORK_PARENT_WAIT_PAIR,
  SHELLSPLIT_TEST_WORK_PARENT_WAIT_NAMED,
  SHELLSPLIT_TEST_WORK_RESTORE_SCRATCH,
  SHELLSPLIT_TEST_WORK_CAPTURE_ENDPOINTS,
  /* Allocation choice identity comparisons and updates. */
  SHELLSPLIT_TEST_WORK_ALLOCATION_CHOICES,
  /* Prior-assignment memo probes and source-ordered range selection. */
  SHELLSPLIT_TEST_WORK_PRIOR_ASSIGNMENT_LOOKUP,
  /* Recursive predicate/status transfer and exited guard traversal. */
  SHELLSPLIT_TEST_WORK_OBSERVATION_TRANSFER,
  /* Descriptor inventory visits during allocation searches. */
  SHELLSPLIT_TEST_WORK_ALLOCATION_INVENTORY,
  /* Retired child-local journal records. */
  SHELLSPLIT_TEST_WORK_JOURNAL_RESTORE,
  /* Guard creation and ancestry bookkeeping (excluding index comparisons). */
  SHELLSPLIT_TEST_WORK_GUARD_BOOKKEEPING,
  /* Final boundary-use preflight and timing node census. */
  SHELLSPLIT_TEST_WORK_PUBLICATION_CENSUS,
  /* Process owner cleanup: entry, guard and slot visits. */
  SHELLSPLIT_TEST_WORK_PROCESS_CLEANUP,
  /* Persistent alternative-list publication and AVL rotations. */
  SHELLSPLIT_TEST_WORK_MEMBERSHIP_PUBLICATION,
  /* Bulk initialization of snapshot collector marks, in cache lines. */
  SHELLSPLIT_TEST_WORK_SNAPSHOT_MARK_RESET,
  /* Attempted effective pipe edge publication. */
  SHELLSPLIT_TEST_WORK_PIPE_PUBLICATION,
  /* Preparation of an immutable bounded-loop segment plan. */
  SHELLSPLIT_TEST_WORK_LOOP_BODY_PREPARATION,
  SHELLSPLIT_TEST_WORK_ARGUMENT_PATH_CLASSIFICATION,
  SHELLSPLIT_TEST_WORK_VALIDATION_VALUE_SCAN,
  SHELLSPLIT_TEST_WORK_CWD_PAYLOAD_COMPARE,
  SHELLSPLIT_TEST_WORK_LOOP_ARGUMENT_PREPARATION,
  SHELLSPLIT_TEST_WORK_COMPOUND_READ_CHECK,
  SHELLSPLIT_TEST_WORK_CONDITIONAL_NODE_GRAMMAR,
  SHELLSPLIT_TEST_WORK_COMPOUND_PRIMARY_MATCH,
  SHELLSPLIT_TEST_WORK_STATIC_TEST_MATCH,
  SHELLSPLIT_TEST_WORK_FILE_CAPTURE_SCAN,
  SHELLSPLIT_TEST_WORK_SUBST_CONSUMER_PREPARATION,
  SHELLSPLIT_TEST_WORK_LOWERED_PATH_CHECK,
  SHELLSPLIT_TEST_WORK_GROUP_ANCESTRY_STEP,
  /* Incoming scalar-read edge visits during SAIR predicate publication. */
  SHELLSPLIT_TEST_WORK_LOOP_PREDICATE_READ,
  SHELLSPLIT_TEST_WORK_ENTRY_NAME_LOOKUP,
  SHELLSPLIT_TEST_WORK_LOOP_PLAN_LOOKUP,
  SHELLSPLIT_TEST_WORK_ENV_WORD_VERIFY,
  SHELLSPLIT_TEST_WORK_DISCOVERY_SLICE,
  SHELLSPLIT_TEST_WORK_DISCOVERY_GUARD,
  SHELLSPLIT_TEST_WORK_DISCOVERY_SELECTOR,
  SHELLSPLIT_TEST_WORK_DISCOVERY_SPANS,
  SHELLSPLIT_TEST_WORK_ENTRY_FACT_VALIDATION,
  SHELLSPLIT_TEST_WORK_LOOP_INERT_SCAN,
  SHELLSPLIT_TEST_WORK_LOOP_ARGV_FRAMING,
  SHELLSPLIT_TEST_WORK_LOOP_TEST_CLASSIFICATION,
  SHELLSPLIT_TEST_WORK_LOOP_LIST_WORD_PREPARATION,
  SHELLSPLIT_TEST_WORK_LOOP_LIST_BINDING,
  SHELLSPLIT_TEST_WORK_LOOP_LIST_LITERAL,
  SHELLSPLIT_TEST_WORK_SUBGRAPH_SNAPSHOT_COPY,
  SHELLSPLIT_TEST_WORK_CASE_SELECTOR_PREPARATION,
  SHELLSPLIT_TEST_WORK_CASE_STATE_COMPARE,
  SHELLSPLIT_TEST_WORK_CASE_LIVE_EDGE,
  SHELLSPLIT_TEST_WORK_LITERAL_LIST_VALIDATION,
  SHELLSPLIT_TEST_WORK_CASE_SELECTOR_MATERIALIZATION,
  SHELLSPLIT_TEST_WORK_CASE_PATTERN_PREPARATION,
  SHELLSPLIT_TEST_WORK_CASE_ARM_INDEX,
  SHELLSPLIT_TEST_WORK_CASE_ARM_VISIT,
  SHELLSPLIT_TEST_WORK_CASE_CHARACTER_BOUNDS,
  SHELLSPLIT_TEST_WORK_SAIR_VALUE_VALIDATION,
  SHELLSPLIT_TEST_WORK_SAIR_WORD_READ_VALIDATION,
  SHELLSPLIT_TEST_WORK_SAIR_COMPOSITION_PROOF,
  SHELLSPLIT_TEST_WORK_SCALAR_NUL_SCAN,
  SHELLSPLIT_TEST_WORK_SUBGRAPH_SNAPSHOT_RESERVE,
  SHELLSPLIT_TEST_WORK_LOOP_DISPATCH_LEXER,
  SHELLSPLIT_TEST_WORK_ORIGIN_COMMAND_OPEN,
  SHELLSPLIT_TEST_WORK_ORIGIN_WORD_SCAN,
  SHELLSPLIT_TEST_WORK_ORIGIN_HISTORY_SEARCH,
  SHELLSPLIT_TEST_WORK_FLOW_EDGE_CUT_TRAVERSAL,
  SHELLSPLIT_TEST_WORK_FLOW_COMPONENT_ACTIVATE,
  SHELLSPLIT_TEST_WORK_FLOW_COMPONENT_EDGE_MASK,
  SHELLSPLIT_TEST_WORK_FLOW_FAMILY_SCHEDULE,
  SHELLSPLIT_TEST_WORK_FLOW_ATTEMPT_SUFFIX_INIT,
  SHELLSPLIT_TEST_WORK_FLOW_ATTEMPT_ORDER_VISIT,
  SHELLSPLIT_TEST_WORK_FLOW_ATTEMPT_COMPONENT_VISIT,
  SHELLSPLIT_TEST_WORK_FLOW_FAMILY_LIVE_OWNER,
  SHELLSPLIT_TEST_WORK_FLOW_FAMILY_PROJECT_OWNER,
  SHELLSPLIT_TEST_WORK_FLOW_FAMILY_OBSERVATION_SCAN,
  SHELLSPLIT_TEST_WORK_FLOW_FAMILY_TOPOLOGY_COMPARE,
  SHELLSPLIT_TEST_WORK_FLOW_FAMILY_RESET_INCIDENCE,
  SHELLSPLIT_TEST_WORK_FLOW_INTERSECTION_WORD,
  SHELLSPLIT_TEST_WORK_FLOW_SEED_WORD,
  SHELLSPLIT_TEST_WORK_FLOW_FORWARD_VISIT,
  SHELLSPLIT_TEST_WORK_FLOW_REVERSE_CLOSE_VISIT,
  SHELLSPLIT_TEST_WORK_PARENT_ORIGIN_STEP,
  SHELLSPLIT_TEST_WORK_READ_DELIVERY_SUMMARY,
  SHELLSPLIT_TEST_WORK_LOCK_COHORT_PAIR,
  SHELLSPLIT_TEST_WORK_LOCK_EPOCH_INDEX,
  SHELLSPLIT_TEST_WORK_COUNT
} shellsplit_test_metadata_kind_t;
void shellsplit_test_metadata_charge(shellsplit_test_metadata_kind_t kind);

/* Decision events of one analysis: which way the engine decided at a choice
 * point (a merge, an allocation, a read, an if section...). Each (kind,
 * outcome) is recorded once; the set is the semantic trace of a source. */
typedef enum {
  SHELLSPLIT_TRACE_MERGE,       /* outcome: how a root pair was merged */
  SHELLSPLIT_TRACE_APART,       /* outcome: access kind that keeps apart */
  SHELLSPLIT_TRACE_WIDEN,       /* outcome: widening step */
  SHELLSPLIT_TRACE_ALLOC_VIEWS, /* outcome: views of an allocation */
  SHELLSPLIT_TRACE_ALLOC_MODES, /* outcome: low-interval cases of slots */
  SHELLSPLIT_TRACE_OPERATION,   /* outcome: may-fail/may-succeed set */
  SHELLSPLIT_TRACE_READ,        /* outcome: flags of a read's result */
  SHELLSPLIT_TRACE_IF,          /* outcome: if section entry or finish */
  SHELLSPLIT_TRACE_FORCE,       /* outcome: access kind a forced join met */
  SHELLSPLIT_TRACE_UNMODELED,   /* outcome: site that refused the source */
  SHELLSPLIT_TRACE_STATUS,      /* outcome: final status class */
  SHELLSPLIT_TRACE_KINDS = 32
} shellsplit_test_trace_kind_t;
void shellsplit_test_trace(shellsplit_test_trace_kind_t kind, unsigned outcome);
void shellsplit_test_trace_reset(void);
/* The recorded events, as kind * 32 + outcome in increasing order; returns
 * how many there are, writing at most capacity. */
size_t shellsplit_test_trace_events(uint16_t *events, size_t capacity);

/* Run analyses with a union memo of at most this many entries; 0 restores
 * the full table, and entries is otherwise at least 2. A setting, not work:
 * reset does not clear it. */
void shellsplit_test_set_union_memo_limit(uint32_t entries);
uint32_t shellsplit_test_union_memo_limit(void);
size_t shellsplit_test_metadata_work(shellsplit_test_metadata_kind_t kind);

/* Record adjacent body-observation positions for one owner. Equal positions
 * retain append order; decreasing positions break sequential replay. Reset
 * through shellsplit_test_source_scan_reset(). No production instrumentation.
 */
void shellsplit_test_observation_order_record(size_t previous, size_t current);
size_t shellsplit_test_observation_order_errors(void);

#endif
