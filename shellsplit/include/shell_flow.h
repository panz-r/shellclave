#ifndef SHELL_FLOW_H
#define SHELL_FLOW_H

#include "shell_depgraph.h"
#include "shell_status.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SHELL_FLOW_MAX_POINTS (3u + 6u * SHELL_DEP_MAX_NODES)
#define SHELL_FLOW_ENTRY_ID UINT16_C(0)
#define SHELL_FLOW_EXIT_SUCCESS_ID UINT16_C(1)
#define SHELL_FLOW_EXIT_FAILURE_ID UINT16_C(2)
#define SHELL_FLOW_NO_OWNER UINT8_MAX
#define SHELL_FLOW_NO_POINT UINT16_MAX

typedef enum {
  SHELL_FLOW_ROUTE,
  SHELL_FLOW_ENTRY,
  SHELL_FLOW_EXIT_SUCCESS,
  SHELL_FLOW_EXIT_FAILURE,
  SHELL_FLOW_INVOKE,
  /* Raw command returns, before any status inversion. */
  SHELL_FLOW_RETURN_SUCCESS,
  SHELL_FLOW_RETURN_FAILURE,
  SHELL_FLOW_EXIT_TERMINATED, /* Modeled end or replacement, without status. */
  /* Descriptor setup of this owner, before invocation or dispatch. A pathname
   * open and a certified literal input both use this phase. Neither successor
   * establishes that any particular open took effect. */
  SHELL_FLOW_FILE_SETUP,
  /* A local status test, not a command invocation or successful return. */
  SHELL_FLOW_PREDICATE,
  /* A completed synchronous pipeline's continuation; owner is its head. */
  SHELL_FLOW_PIPELINE_STATUS,
  /* An admitted isolated state scope after successful group setup, and its
   * status-preserving returns to the parent. Neither is a command return. */
  SHELL_FLOW_SCOPE_ENTRY,
  SHELL_FLOW_SCOPE_RESTORE,
  /* Certified redirection setup completed. A redirect-only command routes
   * its status here; a compound can dispatch its body from here. Neither
   * an invocation nor a raw return, and not a claim the route occurred. */
  SHELL_FLOW_SETUP_COMPLETE,
  /* A modeled asynchronous launch in the parent list. Its outgoing edge
   * is the parent's continuation, not a child invocation, setup or return. */
  SHELL_FLOW_ASYNC_LAUNCH,
  /* A possible successful exec handoff. Its owner is the resolved exec
   * stage and its only successor is the shared termination sink. It is
   * not a raw success return; a failed exec never visits this point. */
  SHELL_FLOW_PROCESS_HANDOFF,
  /* A single exact numeric case arm with a nonempty body. Successor 0
   * represents a different incoming status, successor 1 an equal status.
   * Neither determines the case's own return status. */
  SHELL_FLOW_STATUS_CASE,
  /* Successful fallible store of a plain scalar (last job handle, direct
   * scalar copy, or exact literal after the entry prefix). The failed
   * assignment never reaches this point. Not a command invocation.
   * The original document, not the point kind, identifies the value. */
  SHELL_FLOW_JOB_CAPTURE,
  /* Successful store restarting the current shell option parser. */
  SHELL_FLOW_OPTIND_RESET,
  /* A source-certified command-local OPTIND=1 setup attempt. Its good
   * edge reaches only the owning invocation; it is not a parent reset. */
  SHELL_FLOW_TEMP_OPTIND_SETUP,
  /* Successful store of one match-register slot into a plain scalar. */
  SHELL_FLOW_DECIMAL_CAPTURE_SAVE,
  /* One plain literal assignment, before any source command in a clean
   * shell. Not command invocation or evidence of any later scalar value. */
  SHELL_FLOW_ENTRY_SCALAR_STORE,
  /* The assigned scalar may be replaced even when the substitution
   * returns failure. Only the successful lane supplies a usable snapshot. */
  SHELL_FLOW_CAPTURE_ATTEMPT,
  SHELL_FLOW_CAPTURE_SUCCESS,
} shell_flow_point_kind_t;

typedef struct {
  uint16_t successor[2];
  uint8_t successor_count;
  uint8_t kind;  /* shell_flow_point_kind_t */
  uint8_t owner; /* Source depgraph node, or SHELL_FLOW_NO_OWNER. */
  /* Nonzero SHELL_STATUS_* mask on PREDICATE and PIPELINE_STATUS points,
   * after the relevant status inversion. On SCOPE_RESTORE it selects the
   * child result before the enclosing group inversion. Other kinds leave it
   * zero; raw invocation returns keep their dedicated point kinds. A common
   * continuation may share one outgoing edge for both possible outcomes.
   * This is not a numeric exit code or proof that this point is reached. */
  union {
    uint8_t returning_status;
    uint8_t case_status_value;     /* Only at SHELL_FLOW_STATUS_CASE. */
    uint8_t job_capture_document;  /* SHELL_FLOW_JOB_CAPTURE ENVVAR node ID. */
    uint8_t capture_document;      /* Target ENVVAR, in either capture phase. */
    uint8_t optind_reset_document; /* SHELL_FLOW_OPTIND_RESET ENVVAR node ID. */
    uint8_t decimal_capture_document; /* Source ENVVAR node ID. */
    uint8_t
        entry_scalar_document; /* Literal ENVVAR store in the entry prefix. */
  };
} shell_flow_point_t;

/* Return the normalized Boolean result mask for one valid outgoing edge
 * of a PREDICATE or PIPELINE_STATUS point. The mask includes the shell's
 * relevant inversion. A shared successor exposes both results, never an
 * arbitrarily chosen result. A FILE_SETUP edge, raw command return, or
 * scope restore is not a predicate or pipeline status edge. */
static inline SHELL_NONNULL(1) uint8_t
    shell_flow_returning_edge_status(const shell_flow_point_t *point,
                                     uint8_t edge) {
  if (point->successor_count == 1u)
    return point->returning_status;
  return edge == 0 ? SHELL_STATUS_SUCCESS : SHELL_STATUS_FAILURE;
}

/* The same normalized result, specifically for a local PREDICATE edge. */
static inline SHELL_NONNULL(1) uint8_t
    shell_flow_predicate_edge_status(const shell_flow_point_t *point,
                                     uint8_t edge) {
  return shell_flow_returning_edge_status(point, edge);
}

typedef struct {
  uint16_t point_count;
  shell_flow_point_t points[SHELL_FLOW_MAX_POINTS];
  /* Per-owner nibble: aggregate test context, then command test context. */
  uint8_t tested_context[(SHELL_DEP_MAX_NODES + 1u) / 2u];
  /* Immediate represented lexical group owner plus one, or zero at root.
   * Copied from the same normalized ownership used to emit continuations. */
  uint8_t owner_parent[SHELL_DEP_MAX_NODES];
  /* Known prefix copies borrow a literal origin, biased by one. Zero
   * leaves the store's own document as the value source. */
  uint8_t entry_scalar_alias_value[SHELL_DEP_MAX_NODES];
  /* The exact child producer of a modeled substitution assignment,
   * biased by one. Read this on its parent attempt/success phases; it
   * does not make the child a parent invocation. */
  uint8_t capture_producer[SHELL_DEP_MAX_NODES];
  /* Two bits per reader owner, only for a certified local process producer. */
  uint8_t read_process_framing[(SHELL_DEP_MAX_NODES + 3u) / 4u];
} shell_flow_graph_t;

typedef enum {
  SHELL_FLOW_READ_FRAMING_UNKNOWN,
  SHELL_FLOW_READ_FRAMING_EMPTY,
  SHELL_FLOW_READ_FRAMING_COMPLETE,
  SHELL_FLOW_READ_FRAMING_PARTIAL,
} shell_flow_read_framing_t;

/* Conditional on literal payload delivery and EOF. It does not claim that
 * setup succeeds, that either command is reached, or that I/O succeeds. */
static inline SHELL_NONNULL(1) shell_flow_read_framing_t
    shell_flow_read_process_framing(const shell_flow_graph_t *flow,
                                    uint8_t owner) {
  unsigned shift = 2u * (owner % 4u);
  return (shell_flow_read_framing_t)((flow->read_process_framing[owner / 4u] >>
                                      shift) &
                                     3u);
}

typedef enum {
  SHELL_FLOW_TEST_CONTEXT_UNKNOWN,
  SHELL_FLOW_TEST_CONTEXT_UNTESTED,
  SHELL_FLOW_TEST_CONTEXT_TESTED,
} shell_flow_test_context_t;

/* Whether Bash tests or explicitly inverts a represented stage's result,
 * including its containing tested list. For a pipeline this classifies
 * the aggregate owner, not its individual members. No claim about option
 * state, whether errexit aborts, or whether the stage is reached. */
shell_flow_test_context_t
shell_flow_stage_test_context(const shell_flow_graph_t *flow, uint32_t owner)
    SHELL_NONNULL(1);

/* For a source command, distinguish its own tested context from the
 * surrounding pipeline's aggregate. Under the modeled pipefail-off
 * contract, upstream members are tested even in an untested pipeline.
 * An async child, missing lane or unsupported command is unknown. */
shell_flow_test_context_t
shell_flow_command_test_context(const shell_flow_graph_t *flow, uint32_t owner)
    SHELL_NONNULL(1);

/* Build a policy-independent, conservative flow graph from an unchanged
 * Shellsplit dependency graph. This tier owns no source data; owner IDs
 * refer to that graph's node indices. Only the entry and normal-exit IDs
 * are fixed; other point IDs belong to this build, not the source contract.
 * Storage must not overlap graph.
 *
 * The domain is foreground direct simple commands and certified nested
 * if/elif and brace lists over sequence, && and ||. A certified ordinary
 * case permits alternative bodies and an independent empty-success outcome.
 * With launch-environment capture enabled, a certified list of up to
 * four scalar assignments or removals can execute through a resolved
 * command or builtin wrapper. PATH participates only as an exported
 * binding, not as a proof of command search. These are current-shell
 * transfers, not modeled external wrappers. A failed transfer does not
 * establish exact state; a setup failure never runs the builtin.
 * Resolved umask invocations with a retained mutation fact may use the
 * same wrappers; an opaque mutation gives no precise mask or return status.
 * Certified literal child setters, including supported wrappers and local
 * setup, use scope ports to restore the parent's facts before continuation.
 * Supported local tests route status, not command invocation. These
 * include resolved string, pattern and numeric comparisons, static option
 * and presence queries, terminal and filesystem metadata queries, and
 * checked pure numeric arithmetic from a bounded source alphabet.
 * A synchronous subshell of covered local predicates and certified simple
 * stages can feed the parent's continuation without merging child shell
 * state. Its simple stages are resolved builtins or external candidates
 * with bounded literal argv, including a direct lookup. A certified exit with
 * explicit fixed status ends only the nearest such child. It never publishes an
 * ordinary invocation return or submission termination. Its own setup can fail
 * before invocation, in which case the child list continues normally.
 * Dynamic lookup, arbitrary settings, replacement and other child exits
 * remain outside this projection.
 * Supported local descriptor operations and literal inputs also
 * apply to trailing setup on a certified compound group, before any body
 * command starts.
 * A certified static file open may precede a local predicate. Its failure
 * skips the predicate and is not inverted by the enclosing !. Standalone
 * predicates, direct invocations and statically wrapped fixed-return
 * builtins can use the same local copies, closes and moves as pipeline
 * stages, following a compatible static open or literal input.
 * Ordinary test invocations can retain literal metadata observations and
 * comparisons without adding an open, a byte read or a separate predicate
 * point. A standalone external invocation through a resolved command search
 * requires literal argv and supported local setup. It can return either
 * status after invocation; a setup failure takes the separate failure route.
 * The search does not certify tool identity or external command semantics.
 * A certified literal argument-free exec can keep a descriptor opened,
 * copied, moved or closed within its own ordinary setup. Its invocation
 * returns success only after setup. A literal close can also target an
 * incoming or already closed slot, but no incoming copy source is certified
 * by this case.
 * Optional surviving pathname dependencies and same-slot inherited
 * standard boundaries add no control points. The original certified
 * redirection, if represented, still owns its separate setup phase.
 * A certified redirect-only simple command consists solely of its setup
 * point, with ordinary simple-command inversion and no invocation.
 * Under the fixed executor’s default pipefail setting, a certified
 * synchronous pipeline of local status predicates is one continuation
 * step. Co-running predicates remain dependency owners, without invocation
 * points. At most one external command or certified Bash builtin may
 * participate. The external command may be direct or reached through a
 * resolved command search; this does not establish executable identity.
 * A certified Bash builtin can use a resolved command or builtin wrapper.
 * A certified ordinary test may retain literal metadata and comparison
 * observations in the run without adding another invocation or byte route.
 * The invocation and raw return precede the head's composite status. An
 * external command or certified either-result test can return either status.
 * If its return determines the tail result, distinct composite points retain
 * that correlation. An invoked member's failed setup has its own completion
 * point even when it reports the same result as a raw return. An upstream
 * stage's return still does not determine the effective pipeline result.
 * Both invocation kinds may have literal arguments and certified opens on
 * numbered descriptors 0 through 9, including combined output and read-write
 * setup. Literal inputs, pathname opens and local copies, moves and closes
 * share one setup point for direct members and admitted wrappers alike. A copy
 * or move requires a compatible earlier binding. Descriptor numbers do not
 * imply access direction. Failed setup follows the same aggregate route as a
 * failed stage without reaching invocation or raw return. An argument that
 * requires expansion does not qualify for the literal-argument proof. An
 * otherwise passive run may have one certified setup on a predicate or a
 * redirect-only stage, instead of a command invocation. The original owner is
 * recorded at the setup point. When that setup determines the tail result,
 * its failed route retains a distinct pipeline completion if it differs
 * from the successful-setup body mask. No ordering among co-running stages
 * or numeric status is
 * established. A source-literal compound predicate with covered Boolean
 * status keeps both routes when its truth is unknown. Its individual
 * metadata observations are dependencies, not invocation or setup points.
 * The dependency graph's executor
 * preconditions still apply; no runtime option or variable value is assumed
 * for queries the producer could not resolve.
 * A literal continuation can sequence nonempty bodies across
 * missed patterns and selected empty actions.
 * A selected trailing empty action resets the last body's normal status. Owners
 * in unselected arms can remain in the depgraph without points in this
 * projection. Ordinary invocations can return either status unless the
 * producer certifies an exact raw return for a Bash builtin. Such a builtin
 * still has a separate invocation, and setup failure and inversion are
 * represented independently. A certified direct exit invocation has an
 * early-termination edge, plus failure return if its operands may cause one. A
 * certified direct exec replacement has termination and possible failure
 * return, but no ordinary success return; the replacement program's status is
 * outside this graph. Other termination mechanisms are not covered by this
 * model. An ordinary file-open failure can skip invocation or skip a compound
 * before its condition, selector or body. Foreground compound setup failure is
 * not inverted by !; a normal compound result is. The CFG does not determine
 * which opens occurred before a later one failed. Effect facts remain in the
 * dependency graph. A retained caller-enforced fixed errexit setting selects
 * the compatible termination projection, never a fallback to ordinary
 * flow on unsupported input. A path in the graph need not be feasible.
 * Unsupported input returns false with point_count zero, never a partial graph
 * for proof.
 */
bool shell_flow_graph_build(const shell_dep_graph_t *graph,
                            shell_flow_graph_t *out) SHELL_NONNULL(1, 2);

/* Opt-in parent continuation for analysis consumers that account for the
 * capture-attempt and capture-success points. captures must be the unchanged
 * exact assignment index for graph. Producers remain separate dependency
 * owners and have no inferred parent invocation or raw returns here. */
bool shell_flow_capture_graph_build(
    const shell_dep_graph_t *graph,
    const shell_dep_capture_assignment_index_t *captures,
    shell_flow_graph_t *out) SHELL_NONNULL(1, 2, 3);

/* Counterpart for a caller-enforced, continuously enabled Bash errexit
 * setting. Currently admits normalized top-level command/predicate lists
 * and covered synchronous pipelines, brace/if lists, admitted case bodies
 * and explicit subshells under the same fixed executor setting. Explicit
 * exit and exec handoff remain distinct from an ordinary failed return.
 * Untested failure can terminate
 * before the next stage; ordinary failure and unsupported coverage stay
 * separate. Does not recognize option mutations or infer executor state.
 * Refusal leaves point_count zero. */
bool shell_flow_fixed_errexit_graph_build(const shell_dep_graph_t *graph,
                                          shell_flow_graph_t *out)
    SHELL_NONNULL(1, 2);

/* Same input, ownership, and failure rules, but also admits certified
 * synchronous external launch cohorts retained by capture_launch_env.
 * External members read one incoming parent export state at possible launch.
 * Supported descriptor setup remains in the dependency graph; this
 * projection does not establish its success, member invocation or raw
 * return coverage, or the order of effects across members. */
bool shell_flow_launch_environment_graph_build(const shell_dep_graph_t *graph,
                                               shell_flow_graph_t *out)
    SHELL_NONNULL(1, 2);

/* Build the same continuation graph with explicit parent launch points for
 * admitted simple asynchronous commands. This is a parent-only projection:
 * a launch has ordinary successful continuation under the supported shell
 * model, but exposes no child status, effects or happens-before relation.
 * A simple launch may be nested in a supported foreground list, negated
 * in the child, or use a resolved command/builtin lookup. The domain
 * excludes compound/conjoined async children, async pipelines, replacement
 * wrappers, and dynamic command forms. A refusal clears point_count. Same
 * borrowing and disjoint output contract as shell_flow_graph_build. */
/* A foreground certified pipeline can contribute its aggregate status to this
 * continuation. Its members and async children keep separate phase coverage. */
bool shell_flow_parent_graph_build(const shell_dep_graph_t *graph,
                                   shell_flow_graph_t *out) SHELL_NONNULL(1, 2);

/* Demand-built index of pathname redirects owned by a certified setup.
 * A document is indexed once even for a combined or read-write redirect.
 * Zero is unindexed; nonzero entries are owner IDs plus one. */
typedef struct {
  uint8_t owner[SHELL_DEP_MAX_NODES];
} shell_flow_path_setup_index_t;

/* Visit retained edges once. The graph must be unchanged and valid; the
 * index does not overlap it. Without both open-capture lanes (or outside
 * the ordinary certified source projection), the index is empty. */
void shell_flow_path_setup_index_build(const shell_dep_graph_t *graph,
                                       shell_flow_path_setup_index_t *out)
    SHELL_NONNULL(1, 2);

typedef enum {
  SHELL_FLOW_PATH_SETUP_UNKNOWN,
  SHELL_FLOW_PATH_SETUP_SAME,
  SHELL_FLOW_PATH_SETUP_BEFORE,
  SHELL_FLOW_PATH_SETUP_AFTER,
} shell_flow_path_setup_order_t;

/* Compare two document IDs in the same original command or group setup.
 * BEFORE means the earlier open must succeed before that same setup
 * can start the later open. It does not imply either open was attempted,
 * that the command launched, or any ordering across owners/executions.
 * Missing origins or coincident source spans of distinct documents are
 * unknown. The index must have been built for exactly this graph. */
shell_flow_path_setup_order_t shell_flow_path_setup_order(
    const shell_dep_graph_t *graph, const shell_flow_path_setup_index_t *index,
    uint32_t first, uint32_t second) SHELL_NONNULL(1, 2);

/* Return the single foreground invocation entered directly from shell
 * entry, optionally after its own successful certified literal descriptor
 * setup. No earlier command or independent scope can change the positional
 * frame on that route. This is intentionally a sufficient-only certificate;
 * NO_POINT does not mean that the frame changed. The graph must be the
 * unchanged output of shell_flow_graph_build. */
uint16_t shell_flow_entry_positional_invocation(const shell_flow_graph_t *flow)
    SHELL_NONNULL(1);

/* Optional terminal sink for certified early exits. graph must be the result
 * of a successful build. NO_POINT means no early exit was represented, not
 * that all runtime paths return normally. */
static inline SHELL_NONNULL(1) uint16_t
    shell_flow_termination_point(const shell_flow_graph_t *graph) {
  uint16_t last = graph->point_count - 1u;
  return graph->points[last].kind == SHELL_FLOW_EXIT_TERMINATED
             ? last
             : SHELL_FLOW_NO_POINT;
}

/* Fill roots with the model's success and failure sinks, plus the
 * termination sink if present. graph is a successful build, and roots is
 * separate writable storage for three IDs. Return the number of roots.
 * An exit can be represented yet unreachable from the entry. */
static inline SHELL_NONNULL(1, 2) uint16_t
    shell_flow_completion_roots(const shell_flow_graph_t *graph,
                                uint16_t roots[3]) {
  roots[0] = SHELL_FLOW_EXIT_SUCCESS_ID;
  roots[1] = SHELL_FLOW_EXIT_FAILURE_ID;
  uint16_t termination = shell_flow_termination_point(graph);
  if (termination == SHELL_FLOW_NO_POINT)
    return 2;
  roots[2] = termination;
  return 3;
}

typedef enum {
  SHELL_FLOW_FOLLOW, /* Continue from this point. */
  SHELL_FLOW_CUT,    /* Visit this point but do not traverse its successors. */
  SHELL_FLOW_STOP,   /* Stop the traversal. */
} shell_flow_visit_t;

typedef shell_flow_visit_t (*shell_flow_visit_fn)(
    uint16_t id, const shell_flow_point_t *point, void *context);

/* Compact incoming adjacency for repeated backward queries on one graph.
 * Point i's predecessors are predecessors[offsets[i] .. offsets[i+1]).
 * The bound follows from the graph's two successors per point. */
typedef struct {
  uint16_t offsets[SHELL_FLOW_MAX_POINTS + 1u];
  uint16_t predecessors[2u * SHELL_FLOW_MAX_POINTS];
} shell_flow_reverse_t;

/* A pausable, allocation-free ordered walk over a borrowed CFG. Initialize
 * with a valid start in an unchanged graph; the graph must outlive the walk.
 * Keep the cursor opaque to the caller. */
typedef struct {
  const shell_flow_graph_t *graph;
  const shell_flow_reverse_t *reverse;
  uint16_t pending[SHELL_FLOW_MAX_POINTS], count, previous;
  uint8_t seen[(SHELL_FLOW_MAX_POINTS + 7u) / 8u];
} shell_flow_cursor_t;

void shell_flow_cursor_init(shell_flow_cursor_t *cursor,
                            const shell_flow_graph_t *graph, uint16_t start)
    SHELL_NONNULL(1, 2);

/* Start from a nonempty borrowed list of valid points in graph.
 * Duplicates are allowed. The cursor does not retain the roots. */
void shell_flow_cursor_init_roots(shell_flow_cursor_t *cursor,
                                  const shell_flow_graph_t *graph,
                                  const uint16_t *roots, uint16_t root_count)
    SHELL_NONNULL(1, 2, 3);

/* Return the next point ID, or NO_POINT after exhaustion. The previous
 * point's successors are scheduled only if follow_previous is true. That
 * flag is ignored on the first step and after exhaustion. Point order
 * matches shell_flow_walk, with one visit per reached point. */
uint16_t shell_flow_cursor_next(shell_flow_cursor_t *cursor,
                                bool follow_previous) SHELL_NONNULL(1);

/* Visit each reached point at most once in O(points + edges) time. start
 * must name a point in a successfully built, unchanged graph. The callback
 * borrows point during the call, must not modify graph, and receives context
 * unchanged (including NULL if the callback accepts it). Return false only
 * when the callback requests STOP; the walk may end early in that case. */
bool shell_flow_walk(const shell_flow_graph_t *graph, uint16_t start,
                     shell_flow_visit_fn visit, void *context)
    SHELL_NONNULL(1, 3);

/* Test whether a path of at least one edge goes from start to target.
 * Both IDs name points in the unchanged graph. A zero-edge path does not
 * count even when start equals target. For start == target, prefer the cyclic
 * flag when an SCC index already covers start. No heap storage. */
bool shell_flow_reaches_after_edge(const shell_flow_graph_t *graph,
                                   uint16_t start, uint16_t target)
    SHELL_NONNULL(1);

/* Build in O(points + edges) time without allocating. The graph must have
 * 1..SHELL_FLOW_MAX_POINTS points and valid successor IDs. out and graph
 * must not overlap. Keep the topology unchanged for the life of the index. */
void shell_flow_reverse_build(const shell_flow_graph_t *graph,
                              shell_flow_reverse_t *out) SHELL_NONNULL(1, 2);

/* Identify the shell invocation whose unmodified raw status is read by
 * one SHELL_FLOW_STATUS_CASE point. The exact CFG and incoming index must
 * have been built for depgraph. The result is a source owner or NO_OWNER
 * if every incoming edge cannot be tied to the same ordinary producer in
 * the observer's direct list. A certified literal setup may precede the
 * observation on its success edge only. Inversion, setup failures and other
 * compound/pipeline continuations do not qualify. This binds the status byte,
 * not the producer's semantics
 * or proof that the branch occurs on a runtime path. */
uint8_t shell_flow_status_case_producer(const shell_dep_graph_t *depgraph,
                                        const shell_flow_graph_t *flow,
                                        const shell_flow_reverse_t *reverse,
                                        uint16_t at) SHELL_NONNULL(1, 2, 3);

/* Exact byte of an ordinary raw return, when the phase itself
 * proves it. Never substitutes setup, pipeline or aggregate status. */
bool shell_flow_raw_status_byte(const shell_dep_graph_t *dep,
                                const shell_flow_graph_t *flow, uint16_t at,
                                uint8_t *byte) SHELL_NONNULL(1, 2, 4);

/* Exact raw byte for an occurrence of a validated, bounded SAIR graph.
 * No setup outcome, pipeline inversion or compound aggregate is returned.
 * An ordinary external invocation may have no exact result. */
bool shell_flow_sair_raw_status_byte(const shell_dep_graph_t *dep,
                                     uint8_t owner, uint8_t *byte)
    SHELL_NONNULL(1, 3);

/* A function activation is named by its distinct CALL operation index,
 * not by a lexical definition shared across invocations. Unknown raw status
 * is a completed activation with raw_known=false, not an absent invocation. */
typedef struct {
  uint32_t return_operation;
  uint32_t status_operation; /* completed call/aggregate observation */
  uint8_t raw_byte, aggregate_byte;
  bool raw_known, aggregate_known;
  /* Directly used as a tested predicate or effectively inverted.
   * Inherited suppression from an enclosing call is not claimed. */
  bool directly_tested;
} shell_sair_function_result_t;

bool shell_flow_sair_function_result(const shell_dep_graph_t *dep,
                                     uint32_t call_operation,
                                     shell_sair_function_result_t *result)
    SHELL_NONNULL(1, 3);

/* The nearest dynamically active named binding for one reached assignment.
 * The write activation can differ from the binding activation when a helper
 * mutates its caller's local. A restoration is an internal scope exit,
 * not another write by the declaration source. */
typedef struct {
  uint32_t write_call_operation;   /* SHELL_SAIR_NO_SELECTION for root */
  uint32_t binding_call_operation; /* SHELL_SAIR_NO_SELECTION for global */
  uint32_t declaration_assignment; /* SHELL_SAIR_NO_SELECTION for global */
  bool restoring;
} shell_sair_binding_scope_t;

bool shell_flow_sair_binding_scope(const shell_dep_graph_t *dep,
                                   uint32_t assignment,
                                   shell_sair_binding_scope_t *out)
    SHELL_NONNULL(1, 3);

/* Borrow a source-certified successful printf store and its actual binding
 * scope from the same validated SAIR occurrence. No evidence is supplied
 * for an ordinary request whose state transfer is not modeled. */
bool shell_flow_sair_printf_store_scope(
    const shell_dep_graph_t *dep, uint32_t owner,
    const shell_dep_scalar_assignment_t **event,
    shell_sair_binding_scope_t *scope) SHELL_NONNULL(1, 3, 4);

/* Stream every certified printf store in execution order in one bounded
 * activation replay. The callback borrows the unchanged event and scope
 * for the duration of the call; no per-occurrence directory is allocated. */
typedef bool (*shell_sair_printf_store_visitor_t)(
    uint32_t owner, const shell_dep_scalar_assignment_t *event,
    const shell_sair_binding_scope_t *scope, void *context);
bool shell_flow_sair_visit_printf_store_scopes(
    const shell_dep_graph_t *dep, shell_sair_printf_store_visitor_t visit,
    void *context) SHELL_NONNULL(1, 2);

/* Demand-built projection of the validated SAIR activation and option cursor
 * journal. Call IDs are one plus the actual CALL operation index (zero root).
 * incoming_index/offset are zero for an ordinary command or unknown step;
 * otherwise they describe the cursor BEFORE the corresponding getopts call.
 * No parser input bytes or separate mutable cursor histories are retained. */
typedef struct {
  uint16_t call_by_owner[SHELL_DEP_MAX_NODES];
  uint16_t slot_by_owner[SHELL_DEP_MAX_NODES]; /* biased first command owner in
                                                  the activation */
  uint16_t incoming_index[SHELL_DEP_MAX_NODES];
  uint16_t incoming_offset[SHELL_DEP_MAX_NODES];
} shell_sair_getopts_scope_index_t;
bool shell_flow_sair_getopts_scope_index_build(
    const shell_dep_graph_t *dep, shell_sair_getopts_scope_index_t *out)
    SHELL_NONNULL(1, 2);

/* Demand-built source array key index. The immutable declaration is
 * borrowed once and owner ranges reference the same source operation
 * journal, not a second per-argument value history. Keys remain actual
 * nonnegative subscripts, including populated empty values. */
typedef struct {
  const shell_dep_graph_t *dep;
  const char *name;
  uint32_t name_length;
  uint64_t keys[SHELL_DEP_MAX_TOKENS];
  unsigned count;
  uint16_t begin[SHELL_DEP_MAX_NODES], end[SHELL_DEP_MAX_NODES];
} shell_sair_sparse_array_index_t;
bool shell_flow_sair_sparse_array_index_build(
    const shell_dep_graph_t *dep, shell_sair_sparse_array_index_t *out)
    SHELL_NONNULL(1, 2);
bool shell_flow_sair_sparse_array_element_key(
    const shell_sair_sparse_array_index_t *index, uint32_t owner,
    unsigned token, uint64_t *key, bool *present) SHELL_NONNULL(1, 4, 5);

/* Sparse status-case observations by byte. Heads and next links are biased
 * by one; zero ends the list. Only a certified producer appears. Entries
 * are in increasing control-point order within each byte's list. */
typedef struct {
  uint16_t point;
  uint8_t producer, next, matching_edge;
} shell_flow_status_guard_t;

typedef struct {
  uint8_t head[UINT8_MAX + 1u];
  shell_flow_status_guard_t guard[SHELL_DEP_MAX_NODES];
} shell_flow_status_guard_index_t;

/* Build from the same graph and reverse index as the single-guard query.
 * Every guard is backed by a distinct nonempty body in that same case. */
void shell_flow_status_guard_index_build(const shell_dep_graph_t *dep,
                                         const shell_flow_graph_t *flow,
                                         const shell_flow_reverse_t *reverse,
                                         shell_flow_status_guard_index_t *out)
    SHELL_NONNULL(1, 2, 3, 4);

/* Start a pausable backward walk over this graph's exact incoming index.
 * Roots and ownership follow shell_flow_walk_reverse. After initialization
 * the cursor borrows graph and reverse, but does not retain the root span.
 * Use shell_flow_cursor_next, following predecessors instead of successors. */
void shell_flow_cursor_init_reverse(shell_flow_cursor_t *cursor,
                                    const shell_flow_graph_t *graph,
                                    const shell_flow_reverse_t *reverse,
                                    const uint16_t *roots, uint16_t root_count)
    SHELL_NONNULL(1, 2, 3, 4);

/* Backward walk from one or more points of this exact indexed graph.
 * root_count is in 1..graph->point_count. roots contains that many
 * zero-based IDs, each less than graph->point_count; duplicates are OK.
 * CUT visits a point but does not follow its predecessors. Otherwise the
 * callback contract matches shell_flow_walk, including STOP. No allocations;
 * each reached point is visited once, in O(root_count + reached edges + points)
 * time. Use both normal-exit IDs to find paths that can complete without
 * passing a chosen set of cut points. Include the optional early-exit sink
 * when checking those exits too. A reached non-cut point establishes a
 * path in the model only, not a feasible or inevitable runtime path. */
bool shell_flow_walk_reverse(const shell_flow_graph_t *graph,
                             const shell_flow_reverse_t *index,
                             const uint16_t *roots, uint16_t root_count,
                             shell_flow_visit_fn visit, void *context)
    SHELL_NONNULL(1, 2, 3, 5);

/* Dense point set for one flow graph. Zero-initialize before inserting IDs.
 * IDs supplied to these helpers must name points in the corresponding graph. */
typedef struct {
  uint8_t bits[(SHELL_FLOW_MAX_POINTS + 7u) / 8u];
} shell_flow_point_set_t;

/* Build the incoming adjacency of the induced subgraph on universe, keeping
 * original point IDs and predecessor ordinals. Points outside universe have
 * empty rows. The caller must seed traversals inside that universe. Useful for
 * reusing one incoming index across queries confined to an entry closure. */
void shell_flow_reverse_build_within(const shell_flow_graph_t *graph,
                                     const shell_flow_point_set_t *universe,
                                     shell_flow_reverse_t *out)
    SHELL_NONNULL(1, 2, 3);

static inline SHELL_NONNULL(1) void shell_flow_point_insert(
    shell_flow_point_set_t *set, uint16_t id) {
  set->bits[id / 8u] |= (uint8_t)(1u << (id % 8u));
}

static inline SHELL_NONNULL(1) bool shell_flow_point_contains(
    const shell_flow_point_set_t *set, uint16_t id) {
  return (set->bits[id / 8u] & (1u << (id % 8u))) != 0;
}

/* Original standalone passive unary file-metadata checks whose body is
 * reached. Each row for an owner below dep->node_count is either one
 * PREDICATE point plus its retained FILE_TEST dependency edge, or
 * SHELL_FLOW_NO_POINT and UINT16_MAX. Setup failure, actual filesystem
 * identity, and continued validity of the observed property are separate.
 * The document preserves its own pathname and CWD; callers may render its
 * lexical identity with shell_dep_doc_file_identity_write. */
typedef struct {
  uint16_t point[SHELL_DEP_MAX_NODES];
  uint16_t edge[SHELL_DEP_MAX_NODES];
} shell_flow_file_predicate_index_t;

/* Build from the same immutable dep/flow pair and entry-reached set. out
 * is disjoint writable storage. No source parsing or execution is needed;
 * O(points + dependency edges + owners), with no heap allocation. */
void shell_flow_file_predicate_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_point_set_t *reached,
    shell_flow_file_predicate_index_t *out) SHELL_NONNULL(1, 2, 3, 4);

/* Index literal unary file observations from passive [[ ]] and bounded
 * standalone test/[. Includes covered Boolean conditionals whose outcome
 * establishes an outcome of the one observed file test. Invoked test/[
 * use raw-return successors; all rows reference retained FILE_TEST edges.
 * The arguments and complexity are as for the passive-only index. */
void shell_flow_file_test_index_build(const shell_dep_graph_t *dep,
                                      const shell_flow_graph_t *flow,
                                      const shell_flow_point_set_t *reached,
                                      shell_flow_file_predicate_index_t *out)
    SHELL_NONNULL(1, 2, 3, 4);

/* Interpret a valid outgoing edge of an indexed unary test or binary
 * comparison. The metadata primary's truth is before argv or shell negation.
 * Setup failure is not an edge of the indexed body or invocation. Zero
 * means the edge does not establish how the primary completed, or may
 * bypass it entirely; EITHER requires the primary to run. */
uint8_t shell_flow_file_test_edge_status(const shell_dep_cmd_t *cmd,
                                         const shell_flow_graph_t *flow,
                                         uint16_t at, uint8_t edge)
    SHELL_NONNULL(1, 2);

/* Like file_test_edge_status, but for one retained metadata observation.
 * A compound condition can prove different predicates on the same body
 * result. observation is a compatible certified FILE_TEST or FILE_COMPARE
 * of cmd from the unchanged dependency graph. Its extra lanes never
 * qualify setup failure. */
uint8_t shell_flow_file_observation_edge_status(
    const shell_dep_cmd_t *cmd, const shell_dep_edge_t *observation,
    const shell_flow_graph_t *flow, uint16_t at, uint8_t edge)
    SHELL_NONNULL(1, 2, 3);

/* Original FILE document owners indexed by [side][comparison node].
 * Side zero is left, one is right. NO_OWNER means no literal operand. */
typedef struct {
  uint8_t doc[2][SHELL_DEP_MAX_NODES];
} shell_flow_file_comparison_operands_t;

/* As above, for a standalone passive binary file-metadata comparison with
 * two source-literal nonempty path operands. edge[owner] is a FILE_COMPARE
 * dependency edge to the comparison node, which has ordered FILE_LEFT and
 * FILE_RIGHT operand relations. This reports the condition observed on the
 * modeled route, not on-disk identity, timestamp, or continued validity. */
void shell_flow_file_comparison_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_point_set_t *reached,
    shell_flow_file_predicate_index_t *out,
    shell_flow_file_comparison_operands_t *operands)
    SHELL_NONNULL(1, 2, 3, 4, 5);

/* Include reached standalone test/[ invocations and covered [[ ]]
 * compounds whose possible result comes from a single literal comparison.
 * Both use the same FILE_COMPARE and ordered operand index, and the same
 * shell_flow_file_test_edge_status accessor. */
void shell_flow_file_test_comparison_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_point_set_t *reached,
    shell_flow_file_predicate_index_t *out,
    shell_flow_file_comparison_operands_t *operands)
    SHELL_NONNULL(1, 2, 3, 4, 5);

/* Build one shared census of unary and binary file metadata from standalone
 * predicates and certified invocations with raw-return CFG ports. Select a
 * row by its retained edge type; ordered comparison operands
 * are written only in the common comparison table. No per-rule rebuild
 * or additional point/edge table is needed when alternating rule kinds.
 * For a multi-primary joint truth certificate, point is valid and edge is
 * UINT16_MAX: inspect literal observation edges of that same owner and
 * use shell_flow_file_test_edge_status for the selected CFG edge. */
void shell_flow_file_metadata_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_point_set_t *reached,
    shell_flow_file_predicate_index_t *out,
    shell_flow_file_comparison_operands_t *operands)
    SHELL_NONNULL(1, 2, 3, 4, 5);

/* For a passive conditional CMD with an indexed file metadata primary, map
 * wanted original metadata outcomes (a SHELL_STATUS_* mask) to body results
 * that guarantee the primary ran and matched. Internal ! is included;
 * leading pipeline ! and setup failure are outside the body. Zero means no
 * body outcome proves the observation, even when it could hold. */
uint8_t shell_flow_file_metadata_body_results(const shell_dep_cmd_t *cmd,
                                              uint8_t wanted) SHELL_NONNULL(1);

/* For an indexed owner and its PREDICATE point, return the original unary
 * file test or binary comparison result on a valid outgoing edge, before
 * both forms of !.
 * EITHER means neither result is established by taking that edge. */
uint8_t shell_flow_file_predicate_edge_status(const shell_dep_cmd_t *cmd,
                                              const shell_flow_point_t *point,
                                              uint8_t edge) SHELL_NONNULL(1, 2);

/* Union the immediate successors of at into an initialized set for graph.
 * Does not include at unless it is its own successor or is already in set.
 * A terminal point leaves set unchanged. */
static inline SHELL_NONNULL(1, 3) void shell_flow_insert_successors(
    const shell_flow_graph_t *graph, uint16_t at, shell_flow_point_set_t *set) {
  const shell_flow_point_t *point = &graph->points[at];
  for (uint8_t e = 0; e < point->successor_count; ++e)
    shell_flow_point_insert(set, point->successor[e]);
}

/* Return any reached target, or NO_POINT. A zero-edge path can match
 * start; use reaches_after_edge for a positive-length single-point query.
 * Graph and target set borrow one unchanged topology with a valid start.
 * Stops at the first witness, without allocating or building an index. */
uint16_t shell_flow_find_reached(const shell_flow_graph_t *graph,
                                 uint16_t start,
                                 const shell_flow_point_set_t *targets)
    SHELL_NONNULL(1, 3);

/* Compare only points defined by this graph; trailing bits are ignored.
 * Both sets must be initialized for this unchanged topology. */
bool shell_flow_point_sets_equal(const shell_flow_graph_t *graph,
                                 const shell_flow_point_set_t *a,
                                 const shell_flow_point_set_t *b)
    SHELL_NONNULL(1, 2, 3);

/* Add all the points of other to set. Both sets are initialized for
 * graph; they may be the same object. Only in-graph bits of the result
 * are meaningful. */
void shell_flow_point_union(const shell_flow_graph_t *graph,
                            shell_flow_point_set_t *set,
                            const shell_flow_point_set_t *other)
    SHELL_NONNULL(1, 2, 3);

/* Return the lowest in-graph ID in both initialized sets, or NO_POINT.
 * Bits beyond point_count do not participate. Both sets describe graph. */
uint16_t shell_flow_first_intersection(const shell_flow_graph_t *graph,
                                       const shell_flow_point_set_t *a,
                                       const shell_flow_point_set_t *b)
    SHELL_NONNULL(1, 2, 3);

/* True if a parent route may visit at least two async launch points,
 * counting a repeat conservatively. reached is the full entry closure of
 * the parent graph. Does not infer overlap, lifetime, or child execution.
 * Runs one bounded forward traversal with no pairwise reachability matrix. */
bool shell_flow_parent_may_launch_pair(const shell_flow_graph_t *graph,
                                       const shell_flow_point_set_t *reached)
    SHELL_NONNULL(1, 2);

/* Topological order of a rooted reachable subgraph. On a cycle, no
 * partial order is published. Unreachable cycles do not affect the result. */
typedef struct {
  uint16_t points[SHELL_FLOW_MAX_POINTS], count;
  bool acyclic;
} shell_flow_order_t;

/* The reached set must be the full forward closure of a root in graph.
 * Graph, reached and output do not overlap. Builds in O(points + edges)
 * time without allocating; topology must remain unchanged during reuse. */
void shell_flow_order_build(const shell_flow_graph_t *graph,
                            const shell_flow_point_set_t *reached,
                            shell_flow_order_t *out) SHELL_NONNULL(1, 2, 3);

/* Strongly connected components of a rooted reachable subgraph. Members of
 * component c occupy points[offsets[c] .. offsets[c+1]). Component IDs are
 * sink-first: inter-component edges always go to a smaller ID. Unreached
 * points have NO_POINT in component[]. This index does not store a second
 * copy of the edges. */
typedef struct {
  uint16_t component[SHELL_FLOW_MAX_POINTS];
  uint16_t points[SHELL_FLOW_MAX_POINTS];
  uint16_t offsets[SHELL_FLOW_MAX_POINTS + 1u], count;
  shell_flow_point_set_t cyclic; /* Indexed by component ID. */
} shell_flow_components_t;

/* Build from a full forward closure of one valid root, in O(points + edges)
 * time without allocating or using recursion. Storage must not overlap graph
 * or reached; the topology must remain unchanged during reuse. */
void shell_flow_components_build(const shell_flow_graph_t *graph,
                                 const shell_flow_point_set_t *reached,
                                 shell_flow_components_t *out)
    SHELL_NONNULL(1, 2, 3);

/* True when this reached component contains a positive-length cycle.
 * component must be less than index->count. */
static inline SHELL_NONNULL(1) bool shell_flow_component_is_cyclic(
    const shell_flow_components_t *index, uint16_t component) {
  return shell_flow_point_contains(&index->cyclic, component);
}

/* One forward analysis schedule for a rooted reachable subgraph. Read
 * order when acyclic is true, otherwise read components. The two forms
 * share storage; the graph is not copied. */
typedef struct {
  bool acyclic;
  union {
    shell_flow_order_t order;
    shell_flow_components_t components;
  };
} shell_flow_schedule_t;

/* Build from the full forward closure of one valid root in graph.
 * Graph, reached and out do not overlap. On a DAG the order is identical
 * to shell_flow_order_build. Otherwise component IDs and member order may
 * differ from shell_flow_components_build, with the same partition and
 * sink-first guarantees. The existing reachability bitmap filters candidate
 * points; padding beyond point_count is ignored. Dense bitmap bytes use
 * consecutive points. O(points + edges) time, no heap or recursion. */
void shell_flow_schedule_build(const shell_flow_graph_t *graph,
                               const shell_flow_point_set_t *reached,
                               shell_flow_schedule_t *out)
    SHELL_NONNULL(1, 2, 3);

/* A subset of dependency owners in one unchanged flow graph. Zero before
 * inserting. Owners are valid dependency IDs, not control point IDs. */
typedef struct {
  uint8_t bits[(SHELL_DEP_MAX_NODES + 7u) / 8u];
} shell_flow_owner_set_t;

/* A caller-proved successful producer can remove the failed-store route
 * only when its admitted store is the pristine first root operation. An
 * indicated but non-entry capture keeps both outcomes. This makes no
 * inference of successful return from the captured executable's name. */
bool shell_flow_capture_entry_graph_build(
    const shell_dep_graph_t *graph,
    const shell_dep_capture_assignment_index_t *captures,
    const shell_flow_owner_set_t *successful, shell_flow_graph_t *out)
    SHELL_NONNULL(1, 2, 4);

/* Build the parent continuation and retain one bit per async launch
 * lexically enclosed by a represented compound setup. The owner set is
 * separate from both graphs and is defined only on success. A marked
 * launch does not prove that the group opened a file or that the child
 * used it. No second ancestry scan or copy of the group structure. */
bool shell_flow_parent_graph_build_scoped(
    const shell_dep_graph_t *graph, shell_flow_graph_t *out,
    shell_flow_owner_set_t *enclosing_setup) SHELL_NONNULL(1, 2, 3);

/* Parent launch route query for selected roles. Allow a writer to conflict with
 * a writer or reader. Both initialized owner sets include every possible role;
 * missing owner bits mean excluded, not unknown. Reads never conflict with
 * reads. At most two closures characterize the pair relation in linear
 * space/time. */
bool shell_flow_parent_may_share_access_route(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_owner_set_t *writers,
    const shell_flow_owner_set_t *readers) SHELL_NONNULL(1, 2, 3, 4);

/* Same pair relation, reusing a complete owner-indexed table of async
 * launch points for this unchanged graph. For every selected owner the
 * table contains its unique launch point or NO_POINT if none; the
 * query filters by reached. Use the unindexed form when a selected owner
 * can have more than one launch point. */
bool shell_flow_parent_may_share_access_route_indexed(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_owner_set_t *writers,
    const shell_flow_owner_set_t *readers, const uint16_t *launch_points)
    SHELL_NONNULL(1, 2, 3, 4, 5);

/* Return the dependency owners of one represented pair in route order,
 * or false without modifying the two-element output. Same selection and
 * aliasing constraints as the boolean query; pairs may repeat an owner
 * only when a route can pass through that launch point again. Materialize
 * one backward closure only after a forward hit. O(points + edges). */
bool shell_flow_parent_access_witness(const shell_flow_graph_t *graph,
                                      const shell_flow_point_set_t *reached,
                                      const shell_flow_owner_set_t *writers,
                                      const shell_flow_owner_set_t *readers,
                                      uint8_t witness[2])
    SHELL_NONNULL(1, 2, 3, 4, 5);

/* Cross-role variant: both selected roles must be present on the same
 * route, in either order. Two points solely in either one set cannot
 * witness a pair. The owner sets may overlap; witness is disjoint. */
bool shell_flow_parent_cross_role_witness(const shell_flow_graph_t *graph,
                                          const shell_flow_point_set_t *reached,
                                          const shell_flow_owner_set_t *first,
                                          const shell_flow_owner_set_t *second,
                                          uint8_t witness[2])
    SHELL_NONNULL(1, 2, 3, 4, 5);

/* Cross-role route witness with two distinct dependency owners, even
 * on a cycle. The reached set is the complete entry closure, both roles
 * are initialized owner sets for unchanged graph and may alias, and
 * witness is disjoint storage for two owners in route order. A false result
 * leaves witness unchanged. Each direction propagates at most two distinct
 * sources per point, using linear time and scratch space without a heap. */
bool shell_flow_parent_distinct_route_witness(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_owner_set_t *first, const shell_flow_owner_set_t *second,
    uint8_t witness[2]) SHELL_NONNULL(1, 2, 3, 4, 5);

static inline SHELL_NONNULL(1) void shell_flow_owner_insert(
    shell_flow_owner_set_t *set, uint8_t owner) {
  set->bits[owner / 8u] |= (uint8_t)(1u << (owner % 8u));
}

static inline SHELL_NONNULL(1) bool shell_flow_owner_contains(
    const shell_flow_owner_set_t *set, uint8_t owner) {
  return (set->bits[owner / 8u] & (1u << (owner % 8u))) != 0;
}

/* Exact reached source-lowered command request trace. The bounded SAIR
 * journal is the source of order and raw return facts, not dependency-edge
 * reconstruction. Standalone direct requests exclude known setup-sensitive
 * forms. This is not a general CFG, a proof of exec success, or a claim that
 * an unsupported descriptor or environment transition is absent. */
typedef struct {
  shell_flow_owner_set_t standalone;
  uint16_t count;
  uint8_t owners[SHELL_DEP_MAX_NODES];
  uint16_t raw_by_owner[SHELL_DEP_MAX_NODES];
} shell_sair_request_trace_t;
bool shell_flow_sair_request_trace_build(const shell_dep_graph_t *dep,
                                         shell_sair_request_trace_t *out)
    SHELL_NONNULL(1, 2);

/* Return the first member at or after start in dependency owner order,
 * or NO_OWNER. start can equal SHELL_DEP_MAX_NODES (past the end). */
uint8_t shell_flow_owner_next(const shell_flow_owner_set_t *set, uint8_t start)
    SHELL_NONNULL(1);

/* For a FILE_SETUP point in a built graph, return its separately
 * represented completion port, or SHELL_FLOW_NO_POINT if continuation
 * cannot distinguish completed setup from other routes. Completion ports
 * preserve setup-point order. The setup point owns the opens even when its
 * completion is a status port owned by a different pipeline member. */
uint16_t shell_flow_setup_completion_point(const shell_flow_graph_t *graph,
                                           uint16_t setup) SHELL_NONNULL(1);

typedef enum {
  SHELL_FLOW_SETUP_UNMODELED,
  SHELL_FLOW_SETUP_UNREACHED,
  SHELL_FLOW_SETUP_REACHED,
} shell_flow_setup_status_t;

/* Compact projection of reached command phases. IDs are in ascending
 * point order. Setup (including compound setup), invocation, and each
 * raw return are distinct phases. Reached means possible in the graph, not
 * inevitable at runtime. anchored covers all represented setup and invocation
 * owners, including unreachable ones. */
typedef struct {
  uint16_t invocation_count, success_count, failure_count, setup_count;
  /* Parent continuation can observe a child launch without adding its body
   * to the parent invocation and raw-return phases. */
  uint16_t async_launch_count;
  uint16_t async_launch[SHELL_DEP_MAX_NODES];
  uint16_t invocation[SHELL_DEP_MAX_NODES];
  uint16_t success[SHELL_DEP_MAX_NODES];
  uint16_t failure[SHELL_DEP_MAX_NODES];
  uint16_t setup[SHELL_DEP_MAX_NODES];
  uint8_t anchored[(SHELL_DEP_MAX_NODES + 7u) / 8u];
  uint8_t invoked[(SHELL_DEP_MAX_NODES + 7u) / 8u];
  uint8_t invocation_anchors[(SHELL_DEP_MAX_NODES + 7u) / 8u];
  /* One setup coverage state per dependency owner. No point is not
   * evidence that a retained open cannot execute. */
  uint8_t setup_status[SHELL_DEP_MAX_NODES];
} shell_flow_command_index_t;

/* graph must be a successful flow graph, including a parent continuation
 * graph. reached is an initialized point set for this exact graph. out must not
 * overlap either input; only the counted entries of the ID arrays are
 * initialized. O(points) time and no allocation. */
void shell_flow_command_index_build(const shell_flow_graph_t *graph,
                                    const shell_flow_point_set_t *reached,
                                    shell_flow_command_index_t *out)
    SHELL_NONNULL(1, 2, 3);

/* Add the reached points of one command phase whose dependency owner is
 * selected. points and count are the invocation, success or setup span of
 * an index of this exact graph. owners and out are initialized, disjoint
 * sets for this graph. Return true when a point matched (it may already be
 * present in out). No allocation; scan only the supplied phase span. */
bool shell_flow_project_owners(const shell_flow_graph_t *graph,
                               const uint16_t *points, uint16_t count,
                               const shell_flow_owner_set_t *owners,
                               shell_flow_point_set_t *out)
    SHELL_NONNULL(1, 2, 4, 5);

/* owner is a dependency node ID for the graph used to build the index. */
static inline SHELL_NONNULL(1) bool shell_flow_command_has_anchor(
    const shell_flow_command_index_t *index, uint8_t owner) {
  return (index->anchored[owner / 8u] & (1u << (owner % 8u))) != 0;
}

/* True for a reached invocation, not merely a represented setup or
 * an invocation omitted by the index's input point set. */
static inline SHELL_NONNULL(1) bool shell_flow_command_is_invoked(
    const shell_flow_command_index_t *index, uint8_t owner) {
  return (index->invoked[owner / 8u] & (1u << (owner % 8u))) != 0;
}

typedef enum {
  SHELL_FLOW_INVOCATION_UNMODELED,
  SHELL_FLOW_INVOCATION_UNREACHED,
  SHELL_FLOW_INVOCATION_REACHED,
} shell_flow_invocation_status_t;

/* Relative to the point set used by this index. Missing invocation
 * coverage is not evidence that an invocation is impossible. A setup
 * anchor alone supplies no invocation coverage. */
static inline SHELL_NONNULL(1) shell_flow_invocation_status_t
    shell_flow_command_invocation_status(
        const shell_flow_command_index_t *index, uint8_t owner) {
  if (shell_flow_command_is_invoked(index, owner))
    return SHELL_FLOW_INVOCATION_REACHED;
  return (index->invocation_anchors[owner / 8u] & (1u << (owner % 8u)))
             ? SHELL_FLOW_INVOCATION_UNREACHED
             : SHELL_FLOW_INVOCATION_UNMODELED;
}

typedef struct {
  shell_flow_owner_set_t success, failure;
} shell_flow_editor_write_index_t;

/* Record retained editor option writes on reached ordinary return phases.
 * A diagnosed named request can still write; failed setup alone cannot.
 * The index contains both parent and local writes, distinguished by the
 * dependency owner scope. Absence is not a completeness certificate.
 * dep and graph are the unchanged result pair; commands is their reached
 * phase index and out is disjoint. O(reached returns), no heap allocation. */
void shell_flow_editor_write_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    shell_flow_editor_write_index_t *out) SHELL_NONNULL(1, 2, 3, 4);

/* External members of synchronous launch-only cohorts. Anchored includes
 * members of represented cohorts whether reached or not. Possible is its
 * entry-reached subset. Neither set includes Bash builtins, nor does either
 * grant an invocation, raw return, successful setup or a child ordering. */
typedef struct {
  shell_flow_owner_set_t anchored, possible;
} shell_flow_pipeline_launch_index_t;

/* dep and graph are the unchanged result pair of a successful (possibly
 * launch-only) CFG build; reached is its initialized forward index. out is
 * disjoint. O(points + retained cohort members), no allocation. */
void shell_flow_pipeline_launch_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_point_set_t *reached,
    shell_flow_pipeline_launch_index_t *out) SHELL_NONNULL(1, 2, 3, 4);

typedef struct {
  uint8_t packed[SHELL_DEP_MAX_NODES];
  shell_flow_owner_set_t opaque;
} shell_flow_aux_edit_index_t;

typedef struct {
  shell_dep_aux_edit_kind_t kind;
  uint32_t source_fd, target_fd;
} shell_flow_aux_edit_t;

/* Associate a sole certified parent descriptor edit with its retained
 * dependency witnesses. Keep a bit for persistent setup that has no
 * exact edit. O(nodes + edges), one byte and one bit per owner, no heap.
 * dep is unchanged and out is disjoint. This neither tests entry
 * reachability nor says that setup succeeds; an unproved shape is NONE. */
void shell_flow_aux_edit_index_build(const shell_dep_graph_t *dep,
                                     shell_flow_aux_edit_index_t *out)
    SHELL_NONNULL(1, 2);

/* owner is in the index's original dependency owner domain. A close has no
 * target; a pathname rebind has no source descriptor; an unproved edit has
 * neither. Rebind requires retained pathname-open evidence. */
shell_flow_aux_edit_t
shell_flow_aux_edit(const shell_flow_aux_edit_index_t *index, uint8_t owner)
    SHELL_NONNULL(1);

enum {
  SHELL_FLOW_AUX_ALIAS_MASK = 0x7f, /* Bit (fd - 3), for fd 3..9. */
  SHELL_FLOW_AUX_ALIASES_UNKNOWN = 1u << 7,
  SHELL_FLOW_AUX_ALIAS_REACHED = 1u << 8,
};

/* Query possible aliases of one open description in the current parent.
 * At start, assume it is held on the supplied fd (3..9) immediately before
 * the point. Requires a valid entry-reached start, the parent graph's full
 * entry schedule and the edit index for the corresponding depgraph.
 * For each point, write the incoming union of possible recognized aliases,
 * separately marking unknown setup effects and whether reached from start.
 * Inspect only parent observations. Temporary numbered redirects and
 * isolated child operations do not change these parent facts. This never
 * asserts that another open description does not refer to the same file,
 * and does not model any child's independently held descriptor.
 * out is disjoint storage for graph->point_count words. O(points + edges)
 * for a DAG; cyclic points can grow only by the fixed number of state bits. */
void shell_flow_parent_aux_aliases(const shell_flow_graph_t *graph,
                                   const shell_flow_schedule_t *schedule,
                                   const shell_flow_aux_edit_index_t *edits,
                                   uint16_t start, uint8_t fd, uint16_t *out)
    SHELL_NONNULL(1, 2, 3, 6);

typedef struct {
  shell_flow_owner_set_t writers, opaque;
} shell_flow_aux_writer_origins_t;

/* Project the possibly retained auxiliary descriptors of all selected
 * parent pathname opens in one entry analysis. writers contains only IDs of
 * witnessed REBIND edits from the same graph. opaque identifies unresolved
 * possible writers at their modeled setup attempts. It contributes
 * uncertainty only on continuations reached from those attempts. A selected
 * successful rebind starts a fresh description; another rebind or close
 * releases just that slot, not earlier aliases. Failed setup does not introduce
 * a writer. The caller selects the relevant declared resource and access
 * directions. The parent CFG, schedule, edit index and output obey the alias
 * query contract; REACHED is from shell entry. */
void shell_flow_parent_aux_writers(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_aux_edit_index_t *edits,
    const shell_flow_aux_writer_origins_t *origins, uint16_t *out)
    SHELL_NONNULL(1, 2, 3, 4, 5);

/* Return the first reached invocation owner at or after start, or NO_OWNER.
 * start is in 0..SHELL_DEP_MAX_NODES (the upper bound is past the end).
 * This enumerates in dependency owner order, not CFG point order, without
 * separately indexing the same invocations. */
uint8_t shell_flow_command_next_invoked(const shell_flow_command_index_t *index,
                                        uint8_t start) SHELL_NONNULL(1);

/* Like next_invoked, but suppress only certified-unreached invocations.
 * Unmodeled owners are returned for the caller to interpret. limit is the
 * exclusive end of the dependency owner's domain (at most MAX_NODES).
 * Return NO_OWNER on exhaustion. No second owner set is materialized. */
uint8_t
shell_flow_command_next_possible(const shell_flow_command_index_t *index,
                                 uint8_t start, uint8_t limit) SHELL_NONNULL(1);

/* Replace out with direct pipeline invocation owners whose reached raw
 * failure can produce a successful completion of that same pipeline.
 * dep and graph are the unchanged result pair from successful flow
 * construction, and commands is its entry-reached phase index. Storage
 * must not overlap. Ordinary commands, unreachable failures, descriptor
 * setup failures and recovery after completion do not contribute.
 * O(reached raw failures), no heap allocation or second graph walk. */
void shell_flow_pipeline_masked_failures(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands, shell_flow_owner_set_t *out)
    SHELL_NONNULL(1, 2, 3, 4);

/* Replace out with direct invocation owners whose modeled descriptor
 * setup failure can complete their pipeline successfully. Use the same
 * unchanged dep/graph/entry-reached commands as the raw failure projection.
 * A setup failure skips invocation; no raw return or commandless pipeline
 * stage contributes. The test is about status, not individual opens.
 * O(reached setup phases), with no allocation or second control-flow walk. */
void shell_flow_pipeline_masked_setup_failures(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands, shell_flow_owner_set_t *out)
    SHELL_NONNULL(1, 2, 3, 4);

typedef enum {
  SHELL_FLOW_PIPELINE_RAW_FAILURE,
  SHELL_FLOW_PIPELINE_SETUP_FAILURE,
  SHELL_FLOW_PIPELINE_FAILURE_PHASE_COUNT,
} shell_flow_pipeline_failure_phase_t;

typedef struct {
  shell_flow_owner_set_t possible; /* Completion can report success. */
  shell_flow_owner_set_t proved;   /* Completion can report only success. */
} shell_flow_pipeline_masking_t;

/* Classify one valid failure phase of direct pipeline invocations, using
 * the same unchanged dep/graph/entry-reached commands as the earlier
 * projections. out is disjoint writable storage; both sets are replaced
 * in one pass. proved is a subset of possible. It is conditional on the
 * represented failure and normal pipeline completion, not a proof of
 * runtime reachability, occurrence of failure, or termination. */
void shell_flow_pipeline_masking_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    shell_flow_pipeline_failure_phase_t phase,
    shell_flow_pipeline_masking_t *out) SHELL_NONNULL(1, 2, 3, 5);

/* Classify only noninvoked, reached pipeline setups (a local predicate,
 * checked arithmetic or redirect-only pathname setup). Like the invoked
 * projection, this is conditional on setup failure and pipeline completion:
 * neither raw failure of the body nor recovery after the pipe counts.
 * Input identity and disjointness follow shell_flow_pipeline_masking_build.
 * No invocation or raw-return observation is implied. */
void shell_flow_pipeline_passive_setup_masking_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    shell_flow_pipeline_masking_t *out) SHELL_NONNULL(1, 2, 3, 4);

/* Classify pipeline predicate/arithmetic owners whose modeled false body
 * result can be masked by a successful completion of that same pipeline.
 * Setup failures and invoked raw returns are excluded. Both output sets
 * are replaced. dep and graph are the unchanged result pair from successful
 * flow construction, reached is the entry closure, and out is disjoint.
 * The result is conditional on reaching the modeled false outcome and
 * completing, not evidence that the body will execute or fail. O(points +
 * owners), with no heap allocation or second control-flow walk. */
void shell_flow_pipeline_passive_body_masking_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_point_set_t *reached, shell_flow_pipeline_masking_t *out)
    SHELL_NONNULL(1, 2, 3, 4);

typedef enum {
  SHELL_FLOW_PIPELINE_PHASE_RAW_SUCCESS,
  SHELL_FLOW_PIPELINE_PHASE_RAW_FAILURE,
  SHELL_FLOW_PIPELINE_PHASE_SETUP_SUCCESS,
  SHELL_FLOW_PIPELINE_PHASE_SETUP_FAILURE,
  /* Either ordinary invocation result, excluding setup-only routes. */
  SHELL_FLOW_PIPELINE_PHASE_RAW_RETURN,
} shell_flow_pipeline_phase_t;

typedef struct {
  uint8_t normal_return[SHELL_DEP_MAX_NODES];
} shell_flow_pipeline_phase_status_t;

/* Conditional normal pipeline completion masks by original phase owner.
 * Select one reached raw return class or one outcome of a represented
 * setup. Setup can belong to passive or invoked members; a successful setup
 * is not a successful command return. A zero entry means no represented
 * completion after the requested phase in this graph. No state is read
 * from another stage or from post-pipeline recovery, and a nonzero mask is
 * no proof the selected outcome occurs at runtime. dep/graph are the
 * unchanged successful flow pair; commands is its entry-reached phase
 * index, out is disjoint. O(selected phase span), with no heap allocation. */
void shell_flow_pipeline_phase_status_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    shell_flow_pipeline_phase_t phase, shell_flow_pipeline_phase_status_t *out)
    SHELL_NONNULL(1, 2, 3, 5);

/* Map complete certified source runs from dep without requiring a CFG.
 * head_by_owner is disjoint writable storage of at least dep->node_count
 * bytes. NO_OWNER means unrepresented, not known to be outside a
 * pipeline. The map contains no reachability or outcome proof. O(owners). */
void shell_flow_pipeline_source_heads(const shell_dep_graph_t *dep,
                                      uint8_t *head_by_owner)
    SHELL_NONNULL(1, 2);

/* Demand-built membership and normal-completion status of certified
 * synchronous pipelines. head maps each represented member to its source
 * head; other owners have NO_OWNER. normal_return stores the union of
 * reached SHELL_STATUS_* outcomes at the head only. An indexed run with a
 * zero mask has no reachable completion in the supplied closure; absence
 * of an indexed run is not proof of unreachability. Both arrays are in
 * the owning dependency graph's index space, not CFG point order.
 */
typedef struct {
  uint8_t head[SHELL_DEP_MAX_NODES];
  uint8_t normal_return[SHELL_DEP_MAX_NODES];
  /* CFG port ID, initialized only at represented heads. */
  uint16_t first_completion[SHELL_DEP_MAX_NODES];
} shell_flow_pipeline_status_index_t;

/* dep and graph are the unchanged result pair from successful flow
 * construction, reached is the entry closure, and out is separate writable
 * storage. O(points + owners), no heap allocation or new reachability walk. */
void shell_flow_pipeline_status_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_point_set_t *reached,
    shell_flow_pipeline_status_index_t *out) SHELL_NONNULL(1, 2, 3, 4);

typedef struct {
  uint8_t raw_success, raw_failure, setup_failure;
  /* A commandless redirect stage completed its setup successfully. */
  uint8_t redirect_success;
} shell_flow_pipeline_member_status_t;

typedef struct {
  shell_flow_pipeline_member_status_t member[SHELL_DEP_MAX_NODES];
} shell_flow_pipeline_member_index_t;

/* Per-member completion masks for reached certified synchronous runs.
 * Raw means a command return or passive predicate body result before
 * pipeline inversion. Setup failure is independent of either raw result;
 * a redirect-only member has no raw result. The values describe possible
 * normal outcomes, not a runtime order or proof a member completes.
 * dep, graph, commands and status are the same unchanged reached pipeline
 * analysis. Build in O(owners + phase points), with disjoint output and
 * no new reachability walk or per-pair storage. */
void shell_flow_pipeline_member_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_pipeline_status_index_t *status,
    shell_flow_pipeline_member_index_t *out) SHELL_NONNULL(1, 2, 3, 4, 5);

/* Index both metadata kinds of certified passive pipeline tails by
 * original owner. Each edge row is a retained FILE_TEST/FILE_COMPARE
 * relation or UINT16_MAX. Borrow the common ordered comparison operands
 * from the mixed standalone metadata census. Both inputs use the same
 * unchanged dep graph. edges_by_owner has at least dep->node_count cells
 * and is disjoint from all inputs. O(dependency edges + owners), no extra
 * flow walk or heap storage. A row is not proof the tail body ran: use
 * body results and pipeline-phase reachability to establish that. */
void shell_flow_pipeline_file_metadata_index_build(
    const shell_dep_graph_t *dep,
    const shell_flow_pipeline_status_index_t *index, uint16_t *edges_by_owner,
    const shell_flow_file_comparison_operands_t *operands)
    SHELL_NONNULL(1, 2, 3, 4);

/* Group metadata has no single edge row. Return the raw body lane that
 * would prove the requested original truth for every observed metadata
 * primary of a reached passive pipeline tail, or zero. owner belongs to
 * dep and index. Immutable inputs match the preceding census contract.
 * This is a body-qualified fact, not a proof of successful setup or a
 * statement about which raw outcome reached a normal continuation. */
uint8_t shell_flow_pipeline_file_metadata_group_body_results(
    const shell_dep_graph_t *dep,
    const shell_flow_pipeline_status_index_t *index, uint8_t owner,
    uint8_t wanted) SHELL_NONNULL(1, 2);

/* Qualify an original per-observation certificate (or an owner-wide
 * group certificate) in a passive tail. Returns raw body outcome bits;
 * use shell_flow_pipeline_passive_tail_cuts to preserve setup-failure
 * and whole-pipeline negation distinctions. observation belongs to dep. */
uint8_t shell_flow_pipeline_file_observation_body_results(
    const shell_dep_graph_t *dep,
    const shell_flow_pipeline_status_index_t *index,
    const shell_dep_edge_t *observation, uint8_t wanted) SHELL_NONNULL(1, 2, 3);

/* Sparse original observations of indexed metadata groups. The two
 * kinds share storage without copying edge payloads. Unary edges start
 * at zero; comparisons start at the last slot and proceed backwards. */
typedef struct {
  uint16_t edge[SHELL_DEP_MAX_EDGES];
  uint16_t unary_count, comparison_count;
} shell_flow_metadata_group_index_t;

/* The indexes and operands belong to the same unchanged dep graph.
 * out is separate writable storage. O(owners + edges), omitting the
 * edge scan when there is no represented group. No CFG walk. */
void shell_flow_metadata_group_index_build(
    const shell_dep_graph_t *dep,
    const shell_flow_file_predicate_index_t *direct,
    const shell_flow_pipeline_status_index_t *pipeline,
    const shell_flow_file_comparison_operands_t *operands,
    shell_flow_metadata_group_index_t *out) SHELL_NONNULL(1, 2, 3, 4, 5);

/* Completion masks conditional on the requested raw result of each
 * represented passive pipeline body. body_status is one of
 * SHELL_STATUS_SUCCESS or SHELL_STATUS_FAILURE, before whole-pipeline
 * inversion. A raw body result excludes a setup failure, redirect-only
 * stage or invoked command. out uses original member IDs; zero means no
 * represented completion after that result. dep and index are the unchanged
 * pair used to index the entry-reached pipeline status, and out is disjoint.
 * O(owners), without reparsing, rebuilding reachability or allocating. */
void shell_flow_pipeline_passive_body_status_build(
    const shell_dep_graph_t *dep,
    const shell_flow_pipeline_status_index_t *index, uint8_t body_status,
    shell_flow_pipeline_phase_status_t *out) SHELL_NONNULL(1, 2, 4);

/* Add the selected normal pipeline continuation destinations conditional
 * on reached phases of owners (original dependency member IDs, not heads).
 * See shell_flow_pipeline_phase_status_build for phase and input contract.
 * return_mask selects one or both SHELL_STATUS_* outcomes. out is an
 * initialized, disjoint point set. Return true when a destination matches.
 * Never include a later stage's recovery. Scan only the selected phase span
 * and its pipeline completion ports, without a CFG traversal. */
bool shell_flow_pipeline_phase_continuation_roots(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_owner_set_t *owners, shell_flow_pipeline_phase_t phase,
    uint8_t return_mask, shell_flow_point_set_t *out)
    SHELL_NONNULL(1, 2, 3, 4, 7);

/* Add immediate continuation destinations for a selected normal result
 * mask, from reached completion ports owned by any of heads. Useful as
 * roots of a forward proof conditional on the whole pipeline's result,
 * not on one member's raw return or later recovery. reached and index
 * are the unchanged entry closure and matching status index for graph.
 * heads is initialized in the depgraph owner domain (non-head owners match
 * nothing); return_mask selects one or both SHELL_STATUS_* outcomes.
 * out is initialized, separate storage for this graph. Return whether a
 * destination matched, even if it was already set. Enumerate only
 * selected heads and their completion ports; no graph traversal or heap. */
bool shell_flow_pipeline_continuation_roots(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_pipeline_status_index_t *index,
    const shell_flow_owner_set_t *heads, uint8_t return_mask,
    shell_flow_point_set_t *out) SHELL_NONNULL(1, 2, 3, 4, 6);

/* Guaranteed caller-shell umask bits immediately before each reached
 * invocation. Set and clear are disjoint, and neither means unknown.
 * Only owners in the supplied command-phase index have initialized facts. */
typedef struct {
  uint16_t set, clear;
} shell_flow_umask_bits_t;

typedef struct {
  shell_flow_umask_bits_t launch[SHELL_DEP_MAX_NODES];
} shell_flow_umask_index_t;

/* The mask immediately before a reached FILE_SETUP phase, not after
 * an invocation from that owner. Only reached setup owners are written. */
typedef struct {
  shell_flow_umask_bits_t setup[SHELL_DEP_MAX_NODES];
} shell_flow_umask_setup_index_t;

/* The graph must be the unchanged CFG of dep, and commands its reached
 * command phases from entry. Start with the graph's enforced entry umask,
 * or unknown when not supplied. A known setter
 * transfers on raw success, never at setup. An opaque possible mutation
 * forgets facts at invocation. A scoped return restores the guarantees
 * saved before its child's body. Intersect guarantees at joins, without
 * enumerating concrete paths or values. An optional order is an acyclic order
 * of the entry closure. Without it, use a bounded worklist. Output must be
 * disjoint; no heap. setup can be NULL when setup facts are not requested.
 * Both projections use one propagation. */
void shell_flow_umask_index_build(const shell_dep_graph_t *dep,
                                  const shell_flow_graph_t *graph,
                                  const shell_flow_command_index_t *commands,
                                  const shell_flow_order_t *order,
                                  shell_flow_umask_index_t *out,
                                  shell_flow_umask_setup_index_t *setup)
    SHELL_NONNULL(1, 2, 3, 5);

typedef enum {
  SHELL_FLOW_TIME_NONE,
  SHELL_FLOW_TIME_FOREGROUND,
  SHELL_FLOW_TIME_LAUNCH,
  SHELL_FLOW_TIME_JOIN_ALL,
  /* In an acyclic declared schedule, join only the latest modeled launch.
   * Cyclic schedule queries conservatively charge an all-join instead. */
  SHELL_FLOW_TIME_JOIN_LATEST,
  /* On a DAG, units is the earlier exact launch point. The caller must
   * prove that instance on every route to the join. Cyclic/invalid
   * requests conservatively charge an all-join. */
  SHELL_FLOW_TIME_JOIN_NAMED,
  /* Select one of two proved launches; units packs their 16-bit point
   * IDs. Their maximum bounds the wait, not proof both terminated. */
  SHELL_FLOW_TIME_JOIN_PAIR,

} shell_flow_time_kind_t;

typedef struct {
  uint32_t units; /* Declared duration, or exact named launch point. */
  shell_flow_time_kind_t kind;
} shell_flow_time_event_t;

typedef struct {
  uint64_t units;
  uint16_t point; /* Observed point attaining the bound, or NO_POINT. */
} shell_flow_time_bound_t;

/* Exact maximum under a declared independent-worker model on an acyclic
 * schedule: a foreground event advances the parent clock; a launch
 * contributes its earliest start plus its declared duration; an all-join
 * waits for the latest prior task. Maxima across alternative paths do not
 * sum time spent in mutually exclusive lanes. The mask selects observation
 * points in the rooted schedule; each observation includes outstanding
 * workers. The event array is indexed by the graph's points. Units never
 * measure runtime, waiting overhead, resource contention, or hidden work.
 * O(V+E) time and O(V) scratch; the graph is not changed. */
shell_flow_time_bound_t shell_flow_time_bound_ordered(
    const shell_flow_graph_t *graph, const shell_flow_order_t *order,
    const shell_flow_time_event_t *events,
    const shell_flow_point_set_t *observed) SHELL_NONNULL(1, 2, 3, 4);

/* Same declared maximum on a shared DAG or SCC schedule. An observable
 * positive-time cycle yields UINT64_MAX; zero-cost loops and launch-only
 * cycles do not serially charge work that can overlap. No per-walk limit or
 * unrolling: both schedules take O(V+E) time and O(V) scratch. */
shell_flow_time_bound_t shell_flow_time_bound(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_time_event_t *events,
    const shell_flow_point_set_t *observed) SHELL_NONNULL(1, 2, 3, 4);

/* Observe only the parent clock on the same schedule. Outstanding
 * worker completion contributes at a declared join, not at every
 * observation. Points observe their post-event parent clock; select an
 * untimed milestone to read the clock at arrival. */
shell_flow_time_bound_t shell_flow_time_bound_parent(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_time_event_t *events,
    const shell_flow_point_set_t *observed) SHELL_NONNULL(1, 2, 3, 4);

#define SHELL_FLOW_MIXED_ORIGIN (UINT16_MAX - 1u)

/* Most recent selected barrier on every modeled route to each point
 * (before processing the point itself). The start identifies the initial
 * epoch. Different incoming origins join to MIXED_ORIGIN; unreachable
 * points are NO_POINT. A reached barrier sets an exact origin again.
 * Use the shared full schedule rooted at start, including cycles. The
 * caller supplies point_count output slots, separate from the inputs.
 * O(V+E) time and O(V) scratch; no per-point origin sets or unrolling. */
void shell_flow_barrier_origin_index(const shell_flow_graph_t *graph,
                                     const shell_flow_schedule_t *schedule,
                                     uint16_t start,
                                     const shell_flow_point_set_t *barriers,
                                     uint16_t *origins)
    SHELL_NONNULL(1, 2, 4, 5);

/* A complete reaching-origin cover with at most two alternatives.
 * Each 16-bit lane stores one plus its point ID in increasing order.
 * Zero means not reached, UINT32_MAX means a larger/unproved cover.
 * The entry is also an origin; callers must opt in to counting it. */
void shell_flow_barrier_origin_cover_index(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    uint16_t start, const shell_flow_point_set_t *barriers, uint32_t *origins)
    SHELL_NONNULL(1, 2, 4, 5);

/* Before each point, identify one reaching successful capture store for
 * this scalar, or NO_POINT. An attempted assignment, possible clobber,
 * mixed origins, and a scope transition cannot supply a saved capture.
 * graph must use the exact capture continuation and matching schedule. */
void shell_flow_saved_capture_origins(const shell_dep_graph_t *dep,
                                      const shell_flow_graph_t *graph,
                                      const shell_flow_schedule_t *schedule,
                                      const char *name, size_t length,
                                      uint16_t *origins)
    SHELL_NONNULL(1, 2, 3, 4, 6);

/* Up to two complete qualifying capture origins, packed like the barrier
 * index above. Zero includes any non-capture origin, incomplete cover,
 * unreached point, or possible overwrite. Keep same-scalar colors distinct. */
void shell_flow_saved_capture_cover(const shell_dep_graph_t *dep,
                                    const shell_flow_graph_t *graph,
                                    const shell_flow_schedule_t *schedule,
                                    const char *name, size_t length,
                                    uint32_t *origins)
    SHELL_NONNULL(1, 2, 3, 4, 6);

/* With include_copy, also accept independently admitted whole-scalar
 * stores. The caller must still check the source at the store point; this
 * cover certifies identity of the write, not the value it read. */
void shell_flow_saved_scalar_store_cover(const shell_dep_graph_t *dep,
                                         const shell_flow_graph_t *graph,
                                         const shell_flow_schedule_t *schedule,
                                         const char *name, size_t length,
                                         uint32_t *origins, bool include_copy)
    SHELL_NONNULL(1, 2, 3, 4, 6);
bool shell_flow_scalar_copy_source(const shell_dep_graph_t *dep,
                                   const shell_flow_point_t *point,
                                   const char **name, size_t *length)
    SHELL_NONNULL(1, 2, 3, 4);

/* Most recent reached operation that may define or invalidate the parent
 * match register, before each point. A unique regex-origin point supplies
 * its owner's capture slot observation. Entry, mixed, and opaque
 * predecessors do not supply a capture. Child-owned points expose no parent
 * proof and isolated child writes do not replace the parent register.
 * Borrow the full schedule; caller supplies point_count slots. Does not
 * infer aliases saved before another regex. */
void shell_flow_decimal_capture_origins(const shell_dep_graph_t *dep,
                                        const shell_flow_graph_t *flow,
                                        const shell_flow_schedule_t *schedule,
                                        uint16_t *origins)
    SHELL_NONNULL(1, 2, 3, 4);

/* Match-register agreement, ignoring source occurrence identity only when
 * incoming successful capture recipes have identical literal subject and
 * pattern. A returned representative classifies bytes/recipe; it need not
 * itself execute on any particular route. Other barriers stay distinct,
 * and mixed, entry, child and opaque readings remain unproved. */
void shell_flow_decimal_capture_agreement(const shell_dep_graph_t *dep,
                                          const shell_flow_graph_t *flow,
                                          const shell_flow_schedule_t *schedule,
                                          uint16_t *representatives)
    SHELL_NONNULL(1, 2, 3, 4);

typedef struct {
  uint8_t owner; /* Capture predicate owner, or SHELL_FLOW_NO_OWNER. */
  uint8_t slot;
} shell_flow_capture_source_t;

/* Successful stores of the same captured slot can agree at a merge:
 * each supplies the match register observed at that store, not at the
 * later consumer. Name is a
 * borrowed plain scalar identifier, and register_origins is the unchanged
 * point index for this graph. Mixed, clobbered, failure, and out-of-scope
 * routes provide no source. Writes point_count entries; uses one shared
 * schedule, linear transient memory, and no policy-dependent graph. */
void shell_flow_saved_decimal_capture_sources(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule, const uint16_t *register_origins,
    const char *name, size_t length, shell_flow_capture_source_t *out)
    SHELL_NONNULL(1, 2, 3, 4, 5, 7);

typedef struct {
  uint8_t document;       /* ENVVAR target store; NO_OWNER when unavailable. */
  uint8_t value_document; /* Literal whose bytes reached that store. */
  shell_flow_owner_set_t live;
} shell_flow_entry_scalar_index_t;

/* Borrow the one admitted, known initial literal store and project where
 * its value survives on every incoming route to an invocation. Joins
 * reject mixed origins; opaque scopes/setup/possible writes cannot supply
 * a proof. No expansion or value copying is performed here. */
void shell_flow_entry_scalar_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, shell_flow_entry_scalar_index_t *out)
    SHELL_NONNULL(1, 2, 3, 4, 5);

/* Project the last literal store of a selected name in the entry prefix.
 * Unselected stores do not erase it; later possible writes still do.
 * No document is returned when the name has no admitted prefix store. */
void shell_flow_entry_scalar_named_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, const char *name, size_t length,
    shell_flow_entry_scalar_index_t *out) SHELL_NONNULL(1, 2, 3, 4, 5, 7);

/* Demand-built source interning and exact writer requests. Reuse this
 * immutable catalogue across all selected names in one graph evaluation;
 * no per-name rendering or second byte-class table is required. */
typedef struct {
  /* Sparse owner-to-assignment document incidence for certified export
   * attribute builtins. Each document belongs to its actual source
   * operand. IDs are biased by one; zero ends the borrowed list. */
  uint8_t export_head[SHELL_DEP_MAX_NODES], export_next[SHELL_DEP_MAX_NODES];
  uint8_t representatives[SHELL_DEP_MAX_NODES];
  shell_dep_printf_assignment_request_t writes[SHELL_DEP_MAX_NODES];
  shell_flow_owner_set_t bound_printf;
  shell_flow_owner_set_t assigned_read_failures, getopts_terminal_failures,
      fresh_getopts; /* Exact values on raw failure only. */
  /* Implicit OPTARG gets one value-class token per actual certified fresh
   * parser outcome, never source bytes invented for a second destination. */
  uint8_t getopts_optarg[SHELL_DEP_MAX_NODES];
  /* The independently selected parent parser's decimal OPTIND output.
   * Temporary invocation-local cursor stores never publish this lane. */
  uint8_t getopts_optind[SHELL_DEP_MAX_NODES];
  shell_flow_owner_set_t getopts_parent_cursor;
  shell_dep_printf_scalar_ref_t copies[SHELL_DEP_MAX_NODES];
  shell_dep_scalar_equality_witness_t equalities[SHELL_DEP_MAX_NODES];
  shell_dep_scalar_comparison_t peer_equalities[SHELL_DEP_MAX_NODES];
  uint8_t
      materialized_slot[SHELL_DEP_MAX_NODES]; /* Shared byte class slot + 1. */
  void *materialized; /* Compact demand-owned immutable value classes. */
  shell_dep_printf_scalar_ref_t target[2u * SHELL_DEP_MAX_NODES];
  uint16_t target_count;
  bool target_overflow;
  shell_flow_owner_set_t unset_writers, nullish_observers, multi_read_success,
      multi_read_assigned_failures, multi_read_unsplit;
  /* Sparse actual target occurrences from one decoded finite read record.
   * Entries carry scalar value-class/presence tokens, not launch IDs. */
  /* Unique passive temporary IFS RHS documents selected for actual
   * deferred scalar-value materialization at the read invocation. */
  uint8_t read_dynamic_ifs[SHELL_DEP_MAX_NODES];
  uint16_t read_fact_start[SHELL_DEP_MAX_NODES], read_fact_count;
  uint8_t read_fact_width[SHELL_DEP_MAX_NODES], read_value_count;
  /* IDs above the actual graph node census are catalog-only byte classes,
   * never source occurrences or ownership facts. The legacy graph-only
   * byte decoder must not receive them. */
  void *read_facts;
  /* Complete census of admitted direct copy operands, independent of
   * whether their current bytes can be resolved. */
  shell_dep_printf_scalar_ref_t copy_source[SHELL_DEP_MAX_NODES];
  uint8_t copy_source_count;
  bool copy_source_overflow;
  /* Optional borrowed name-fragment spans, indexed by actual assignment
   * document (not its possibly equal materialized value class). */
  uint8_t contributor_slot[SHELL_DEP_MAX_NODES], contributor_count;
  void *contributors;

} shell_flow_literal_scalar_catalog_t;

void shell_flow_literal_scalar_catalog_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    shell_flow_literal_scalar_catalog_t *catalog) SHELL_NONNULL(1, 2, 3);

/* The caller covers the baseline source census. Additional composed RHS
 * rendering and reaching-name traversals debit remaining before work.
 * False reports a work-budget miss; the partially built catalog is still
 * valid for destruction, but must not be used as a complete evaluation. */
bool shell_flow_literal_scalar_catalog_build_limited(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    shell_flow_literal_scalar_catalog_t *catalog, uint32_t *remaining)
    SHELL_NONNULL(1, 2, 3, 4);

/* Destroy after all named queries; borrowed value bytes remain valid until
 * destruction. A new build requires a fresh or destroyed catalogue. */
void shell_flow_literal_scalar_catalog_destroy(
    shell_flow_literal_scalar_catalog_t *catalog) SHELL_NONNULL(1);
bool shell_flow_literal_scalar_catalog_bytes(
    const shell_flow_literal_scalar_catalog_t *catalog, uint8_t source,
    const char **bytes, size_t *length) SHELL_NONNULL(1, 3, 4);

/* Borrow a direct copy's incoming source bytes at its actual successful
 * store point or certified pre-printf invocation. No byte class is allocated
 * for the alias. The caller supplies the additional work budget and observes
 * whether it was hit. */
bool shell_flow_literal_scalar_document_copy_bytes(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_literal_scalar_catalog_t *catalog, uint8_t document,
    const char **bytes, size_t *length, uint32_t *remaining, bool *limited)
    SHELL_NONNULL(1, 2, 4, 6, 7, 8, 9);

/* Borrow the selected final assignment operand of the actual export
 * invocation. Duplicate earlier operands do not supply the final value. */
bool shell_flow_literal_scalar_catalog_export_operand_bytes(
    const shell_dep_graph_t *dep,
    const shell_flow_literal_scalar_catalog_t *catalog, uint8_t owner,
    uint32_t operand, const char **bytes, size_t *length)
    SHELL_NONNULL(1, 2, 5, 6);

/* Actual approved printf writer request from the same reaching catalog;
 * its payload can remain opaque. The name borrows immutable bytes. */
bool shell_flow_literal_scalar_catalog_printf_target(
    const shell_flow_literal_scalar_catalog_t *catalog, uint8_t owner,
    const char **name, size_t *length) SHELL_NONNULL(1, 3, 4);

/* False means this projection has no modeled producer for the name;
 * avoid scheduling a reaching-value query for such a scalar. */
bool shell_flow_literal_scalar_catalog_has_target(
    const shell_flow_literal_scalar_catalog_t *catalog, const char *name,
    size_t length) SHELL_NONNULL(1, 2);

/* False excludes a modeled direct copy from that name in this exact
 * projection, not an arbitrary unmodeled data dependency. */
bool shell_flow_literal_scalar_catalog_has_copy_source(
    const shell_flow_literal_scalar_catalog_t *catalog, const char *name,
    size_t length) SHELL_NONNULL(1, 2);

void shell_flow_literal_scalar_origin_with_catalog(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule,
    const shell_flow_literal_scalar_catalog_t *catalog, const char *name,
    size_t length, uint8_t sources[SHELL_DEP_MAX_NODES])
    SHELL_NONNULL(1, 2, 3, 4, 5, 6, 8);

/* The enclosing-setup census must come from the same parent graph's
 * scoped builder. A non-NULL census additionally admits simple launches
 * inside modeled same-shell compounds without enclosing setup. NULL keeps
 * the root-launch-only admission; no child execution is asserted. */
void shell_flow_literal_scalar_origin_scoped(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule,
    const shell_flow_literal_scalar_catalog_t *catalog, const char *name,
    size_t length, const shell_flow_owner_set_t *enclosing_setup,
    uint8_t sources[SHELL_DEP_MAX_NODES]) SHELL_NONNULL(1, 2, 3, 4, 5, 6, 9);

/* Observe set literal source IDs and separately proved unset bindings on
 * the same reaching-name lane. An unset bit is never an empty set value;
 * an opaque set bit proves presence but never actual bytes; nonempty is
 * a distinct set bit when every modeled arrival has nonempty bytes. A nullish
 * bit cannot distinguish unset from a set empty scalar; set_empty proves
 * empty bytes and specific set state without inventing a source document.
 * Mixed, unmodeled, or missing observations establish neither. */
void shell_flow_literal_scalar_binding_scoped(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule,
    const shell_flow_literal_scalar_catalog_t *catalog, const char *name,
    size_t length, const shell_flow_owner_set_t *enclosing_setup,
    uint8_t sources[SHELL_DEP_MAX_NODES], shell_flow_owner_set_t *unset,
    shell_flow_owner_set_t *set_opaque, shell_flow_owner_set_t *set_nonempty,
    shell_flow_owner_set_t *nullish, shell_flow_owner_set_t *set_empty,
    uint8_t byte_counts[SHELL_DEP_MAX_NODES])
    SHELL_NONNULL(1, 2, 3, 4, 5, 6, 9);
/* At each invocation, prove the selected scalar's value was copied from
 * the supplied ordinary protected name, directly or through a bounded chain
 * of admitted successful scalar copies on every represented incoming route.
 * Equality of bytes is not origin. A missing owner means no proof, not
 * proof of independence. Admitted parent launch observations use the same
 * optional enclosing-setup census as the exact scalar value projection. The
 * same admitted synchronous external cohort snapshots can retain this origin.
 * The caller separately admits the argv field. */
void shell_flow_scalar_copy_origin_with_catalog(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule,
    const shell_flow_literal_scalar_catalog_t *catalog, const char *name,
    size_t length, const char *protected_name, size_t protected_length,
    const shell_flow_owner_set_t *enclosing_setup, shell_flow_owner_set_t *out)
    SHELL_NONNULL(1, 2, 3, 4, 5, 6, 8, 11);

/* Exact literal value source for a selected ordinary scalar at each
 * reached parent invocation or passive local predicate. A parent-only
 * projection also supplies admitted simple root launches with no setup:
 * these are inherited scalar snapshots, not child invocation facts. A
 * launch-only synchronous pipeline similarly admits simple root external
 * members with only certified scalar-transparent descriptor setup. Source is a
 * retained literal ENVVAR document
 * or an independently certified literal Bash printf -v, complete own
 * inline read or captured stdout producer. Equal
 * decoded values share one representative, not a store identity. */
void shell_flow_literal_scalar_origin_index(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, const char *name, size_t length,
    uint8_t documents[SHELL_DEP_MAX_NODES]) SHELL_NONNULL(1, 2, 3, 4, 5, 7);

/* Read a source ID returned by the exact literal scalar projection. This
 * reads the same decoded value without interpreting any external command. */
bool shell_flow_literal_scalar_source_bytes(const shell_dep_graph_t *dep,
                                            uint8_t source, char *bytes,
                                            size_t capacity, size_t *length)
    SHELL_NONNULL(1, 3, 5);

/* Arrival disposition for the EXIT pseudo-signal at each covered parent
 * invocation. Under the dependency graph's startup contract the entry
 * disposition is default. Explicit edits transfer at raw success, never at
 * redirect setup or aggregate completion. A missing, child-local or
 * conflicting arrival remains unproved. Arrays are indexed by dep owner. */
typedef struct {
  uint8_t before[SHELL_DEP_MAX_NODES];
} shell_flow_exit_trap_index_t;

void shell_flow_exit_trap_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_command_index_t *commands,
    shell_flow_exit_trap_index_t *out) SHELL_NONNULL(1, 2, 3, 4, 5);

typedef struct {
  shell_flow_point_set_t all_success, last_success, may_have_retired;
  shell_flow_point_set_t saved_success; /* Candidate until provenance agrees. */
  /* Optional acyclic same-parent source proof indexed by wait owner.
   * Saved and direct last-child requests may share this provenance.
   * Nonzero is the exact launch owner plus one, never a PID value. */
  uint8_t named_launch[SHELL_DEP_MAX_NODES];
  /* Complete two-candidate selection cover. Source ownership alone
   * does not establish termination on a successful return. */
  uint8_t pair_launch[2][SHELL_DEP_MAX_NODES];
  shell_flow_owner_set_t pair_termination; /* Forced or no-monitor profile. */
  /* Ordered force-wait pairs report their last operand's status.
   * Raw success guarantees only the final selected termination; earlier
   * operands may have retired, but receive no credit. */
  shell_flow_owner_set_t ordered_pairs;

} shell_flow_wait_termination_index_t;

/* Project the reached parent raw-success ports of certified whole-set or
 * last-child waits. Setup failure, nonzero return, a different wait shape,
 * or an opaque invocation cannot discharge a pending launch, but a reached
 * uncertain operation can invalidate certainty that a launch remains pending.
 * A certified rejected request never selects a job and loses no certainty.
 * Separate output from the unchanged parent graph and its reached phases. */
void shell_flow_wait_termination_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_command_index_t *commands,
    shell_flow_wait_termination_index_t *out) SHELL_NONNULL(1, 2, 3, 4);

/* Overapproximated outstanding selected launches along every parent prefix.
 * must is a subset of may. Credit a successful all-child wait as clearing
 * the bound, or a successful last-child wait as removing one only when a
 * selected most-recent child is still definitely pending. A repeated wait
 * cannot also remove another child; opaque calls/failures forget only the
 * retirement credit. Return an abstract crossing point or NO_POINT.
 * Use the exact parent graph, its rooted schedule and matching wait index.
 * With acyclic named-source proofs, up to 64 older selected launches
 * retain independent must-pending bits until a matching raw success.
 * Linear DAG transfer; cyclic work per point is bounded by the uint8 limit,
 * with linear scratch and no identity or path-set enumeration. This is not
 * a runtime observation of concurrency or termination. */
uint16_t shell_flow_pending_launch_limit(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule, const shell_flow_owner_set_t *must,
    const shell_flow_owner_set_t *may,
    const shell_flow_wait_termination_index_t *waits, uint8_t limit)
    SHELL_NONNULL(1, 2, 3, 4, 5, 6);

typedef struct {
  /* Indexed by the wait owner. NO_OWNER means unproved or not selected. */
  uint8_t owner[SHELL_DEP_MAX_NODES];
  /* An exact saved capture is also the latest launch instance. Only
   * populated on acyclic schedules, where owner equality implies instance
   * equality. Does not itself prove the launch is still pending. */
  shell_flow_owner_set_t saved_is_latest;
} shell_flow_last_job_wait_index_t;

/* At a certified foreground Bash wait "$!", identify the dependency owner
 * of the last parent async launch when every modeled incoming route agrees
 * on it and the invocation census excludes opaque current-shell callbacks.
 * Use the unchanged parent CFG of dep, its reached command phases,
 * an optional schedule of the entry closure, and separate output storage.
 * This is a source owner, not a numeric PID, occurrence count, liveness
 * or successful reaping. A repeated wait does not clear $!. O(points +
 * edges) with linear scratch and no heap; no propagation if unused. */
void shell_flow_last_job_wait_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule,
    shell_flow_last_job_wait_index_t *out) SHELL_NONNULL(1, 2, 3, 5);

/* Project one saved child's value origin in the parent frame at each
 * point of an acyclic parent continuation. NO_OWNER means unproved.
 * This is a parent scalar history, not a proof of the ownership or
 * current local value inside a child command. A caller may use it at
 * the entry of a certified isolated scope, before local mutation. */
bool shell_flow_saved_child_values(const shell_dep_graph_t *dep,
                                   const shell_flow_graph_t *graph,
                                   const shell_flow_command_index_t *commands,
                                   const shell_flow_schedule_t *schedule,
                                   const char *name, size_t length,
                                   uint8_t *owners)
    SHELL_NONNULL(1, 2, 3, 4, 5, 7);

typedef struct {
  shell_dep_wait_result_request_t request;
  /* Corresponding source launch owners, or NO_OWNER where unproved.
   * A raw last PID uses element zero. These are not retirement credits. */
  uint8_t owners[2];
  /* A requested role equals the latest same-shell launch instance at
   * invocation. Like owners, this is not a pending or termination proof. */
  uint8_t latest_mask;
} shell_flow_wait_result_candidates_t;

/* Work on one reached INVOKE point in the unchanged parent CFG and its
 * matching command census and schedule rooted at entry. Borrow request
 * operands on true; no exact candidate is proved on cyclic schedules.
 * Candidate identity comes from a same-shell launch and successful
 * reaching capture, not liveness, assignability or the return's winner.
 * Up to two demand projections, each linear in the graph with linear
 * scratch. Leave out unchanged when there is no certified result form. */
bool shell_flow_wait_result_candidate_owners(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, uint16_t invocation,
    shell_flow_wait_result_candidates_t *out) SHELL_NONNULL(1, 2, 3, 4, 6);

/* Same parent source proof for a complete ordered or next-job pair,
 * including forms without a result variable. Leave outputs unchanged
 * when the request shape is not certified. No retirement is inferred. */
bool shell_flow_wait_pair_owners(const shell_dep_graph_t *dep,
                                 const shell_flow_graph_t *graph,
                                 const shell_flow_command_index_t *commands,
                                 const shell_flow_schedule_t *schedule,
                                 uint16_t invocation,
                                 shell_flow_wait_result_candidates_t *out,
                                 bool *next_job)
    SHELL_NONNULL(1, 2, 3, 4, 6, 7);

/* Points whose incoming value for this wait's result scalar was freshly
 * assigned by this exact raw successful return on every route reaching
 * them. Setup failure, nonzero returns and later possible writes cannot
 * generate it. This proves provenance, not which candidate was selected.
 * The reached raw-success port lives in the same parent CFG and rooted
 * schedule. Cyclic schedules produce no proof. O(points + edges) time,
 * linear scratch, no per-scalar table retained. Return false for a port
 * without a certified selector or an unsupported schedule. */
bool shell_flow_wait_fresh_result_region(const shell_dep_graph_t *dep,
                                         const shell_flow_graph_t *graph,
                                         const shell_flow_schedule_t *schedule,
                                         uint16_t success,
                                         shell_flow_point_set_t *fresh)
    SHELL_NONNULL(1, 2, 3, 5);

enum {
  SHELL_FLOW_WAIT_CANDIDATE_FIRST = 1u << 0,
  SHELL_FLOW_WAIT_CANDIDATE_SECOND = 1u << 1,
  SHELL_FLOW_WAIT_UNQUALIFIED = 1u << 2,
};

/* Project incoming result alternatives before each point of the same
 * acyclic parent CFG. INVOCATION and SUCCESS identify the selected wait's
 * reached INVOKE and raw-success ports. An unqualified route has no fresh
 * result from that port; zero excludes a point in this projection only.
 * On unequal tests against a still-identical saved operand, exclude that
 * candidate. Exclude the other candidate on equality only where a route
 * has proved inequality of both incoming captured values. Distinct source
 * owners alone do not prove distinct runtime PIDs. Supply point_count
 * separate output slots; outputs are usable
 * on true. O(points + edges) time and linear scratch on demand. */
bool shell_flow_wait_result_routes(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, uint16_t invocation,
    uint16_t success, shell_flow_wait_result_candidates_t *candidates,
    uint8_t *routes) SHELL_NONNULL(1, 2, 3, 4, 7, 8);

typedef struct {
  /* Bitset of exact option configurations: bit n denotes enable mask n.
   * Zero excludes the invocation in this projection. Only structurally
   * reached owners are written. */
  uint8_t launch[SHELL_DEP_MAX_NODES];
} shell_flow_editor_state_index_t;

/* Track editor option values immediately before a reached invocation.
 * Entry uses only caller-enforced values retained in the dependency graph.
 * A reached certified write transfers on either raw
 * return; failed setup does not transfer. Restore the parent at child
 * scope exits and do not export a pipeline member's local writes. Opaque
 * current-shell invocations forget both options. This is a conservative
 * projection over the same reached flow. Exact quiet query returns can
 * exclude launches from this projection without changing the shared graph.
 * dep and graph are the unchanged result pair, commands is their phase
 * index, schedule is optional and belongs to the entry closure, and out
 * is separate. O(point count) working memory, no heap allocation. */
void shell_flow_editor_state_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, shell_flow_editor_state_index_t *out)
    SHELL_NONNULL(1, 2, 3, 5);

/* Demand-project one named scalar for supported wait -- "$name" forms.
 * The exact sole assignment captures the last handle only on success.
 * Later launches do not replace the scalar. Opaque scalar writes lose
 * the proof; an isolated child cannot consume the parent's wait handle.
 * Same rooted graph, schedule, disjointness and source-owner-only
 * guarantees as the direct query. No per-name table is retained. */
void shell_flow_saved_job_wait_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, const char *name, size_t length,
    shell_flow_last_job_wait_index_t *out) SHELL_NONNULL(1, 2, 3, 5, 7);

/* As above with a reusable schedule for the full entry closure. NULL
 * uses the worklist without requiring a schedule build. A cyclic schedule
 * solves each component to convergence before processing its
 * successors; it does not collapse points with different transfers. */
void shell_flow_umask_index_build_scheduled(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, shell_flow_umask_index_t *out,
    shell_flow_umask_setup_index_t *setup) SHELL_NONNULL(1, 2, 3, 5);

/* A finite cover contains one or two distinct encoded masks (value plus
 * one), or two zeros when not established. A cover represents possible
 * masks, not a claim that both values are realized at runtime. */
typedef struct {
  uint16_t first, second;
} shell_flow_umask_cover_t;

typedef struct {
  shell_flow_umask_cover_t launch[SHELL_DEP_MAX_NODES];
  shell_flow_umask_cover_t setup[SHELL_DEP_MAX_NODES];
} shell_flow_umask_cover_index_t;

/* Optional exact covers use the same flow state and transfer function as
 * the projected bit guarantees. Materialize setup covers only when setup
 * facts are requested. More than two values or any opaque alternative
 * discards the cover and leaves the ordinary per-bit proof. A later
 * transfer can reconstruct a two-value cover when only one bit remains
 * unknown, without reopening the earlier branch history. */
void shell_flow_umask_index_build_covered(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, shell_flow_umask_index_t *out,
    shell_flow_umask_setup_index_t *setup,
    shell_flow_umask_cover_index_t *covers) SHELL_NONNULL(1, 2, 3, 5, 7);

/* Project the same incoming mask of a certified pipeline onto its external
 * members and certified asynchronous launch atoms, without representing child
 * return or original setup. */
void shell_flow_umask_index_build_launches(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule,
    const shell_flow_point_set_t *cohort_reached, shell_flow_umask_index_t *out,
    shell_flow_umask_cover_index_t *covers) SHELL_NONNULL(1, 2, 3, 4, 5, 6);

/* Bounds are in the selected resource's units plus one: seconds for CPU,
 * counts for NOFILE/NPROC/SIGPENDING, bytes for MSGQUEUE, a priority level
 * for RTPRIO, microseconds for RTTIME, Bash's raw scheduling-priority
 * limit for NICE (not a process niceness), and KiB for the other byte-size
 * resources, including CORE/FSIZE under the fixed Bash contract.
 * Unknown upper is UINT32_MAX (the same endpoint as infinity). UINT32_MAX as a
 * lower endpoint proves an unlimited resource, distinct from an unknown
 * range. Two zero fields mean the owner has no reached invocation. */
typedef struct {
  uint32_t lower, upper;
} shell_flow_resource_limit_range_t;

typedef shell_flow_resource_limit_range_t shell_flow_soft_limit_range_t;

typedef struct {
  shell_flow_soft_limit_range_t launch[SHELL_DEP_MAX_NODES];
} shell_flow_soft_limit_index_t;

/* A bit indexed by the resource enum marks supplied entry evidence or a
 * reachable raw success whose exact transfer can establish an endpoint.
 * Compute once per shared
 * entry closure. A missing bit means every reached launch stays unknown
 * for that resource, not that it is absent or unconstrained at runtime. */
uint32_t shell_flow_soft_limit_seed_mask(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands) SHELL_NONNULL(1, 2, 3);

/* Schedule and command phases are the same entry closure of graph.
 * seeds is the seed mask from the same dep, graph and command phases.
 * resource selects one resource (not COUNT). Entry is unknown except for
 * supplied caller bounds. A single literal setter's raw success establishes
 * a value; its raw failure keeps the prior bound unless a mixed report
 * queue can fail after that setter. A bounded child soft-only setter uses the
 * same transfer inside its scope; either scoped return restores the parent. An
 * unsupported invocation can change a bound even on failure. A certified
 * single-resource request with an unresolved value affects that resource
 * only on raw success. A certified finite hard cap narrows the possible
 * soft range on raw success without overwriting a smaller known value. */
void shell_flow_soft_limit_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, uint32_t seeds,
    shell_flow_soft_limit_resource_t resource,
    shell_flow_soft_limit_index_t *out) SHELL_NONNULL(1, 2, 3, 4, 7);

typedef struct {
  shell_flow_soft_limit_range_t setup[SHELL_DEP_MAX_NODES];
} shell_flow_soft_limit_setup_index_t;

/* Project any requested caller-owned per-owner arrays in one flow pass.
 * Each non-NULL span holds dep->node_count entries, disjoint from all other
 * storage, and at least one span is supplied. Owners unreached in this
 * resource projection receive zero; the shared graph is unchanged.
 * Hard bounds describe the same resource in the same units as soft bounds.
 * FSIZE does not certify hard endpoints.
 * Setup still precedes the call's own resource mutation. Graph, phases,
 * seeds and schedule meet the same contract as the soft-only index. */
void shell_flow_resource_limit_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, uint32_t seeds,
    shell_flow_soft_limit_resource_t resource,
    shell_flow_resource_limit_range_t *soft_launch,
    shell_flow_resource_limit_range_t *hard_launch,
    shell_flow_resource_limit_range_t *soft_setup) SHELL_NONNULL(1, 2, 3, 4);

enum {
  SHELL_FLOW_RESOURCE_BELOW_HARD = 1u,
  SHELL_FLOW_RESOURCE_AT_HARD = 2u,
  SHELL_FLOW_RESOURCE_RELATION_EITHER = 3u,
};

/* Optional relationship projection for modern resources. Each byte is
 * a set of possible comparisons between soft and hard at launch. Zero
 * means unreachable; EITHER includes lack of exact evidence. Requests
 * for FSIZE get no relationship proof. The non-NULL relation
 * span and optional numeric spans have the same size and aliasing contract
 * as shell_flow_resource_limit_index_build. All use one flow pass. */
void shell_flow_resource_limit_index_build_relational(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, uint32_t seeds,
    shell_flow_soft_limit_resource_t resource,
    shell_flow_resource_limit_range_t *soft_launch,
    shell_flow_resource_limit_range_t *hard_launch,
    shell_flow_resource_limit_range_t *soft_setup, uint8_t *relation_launch)
    SHELL_NONNULL(1, 2, 3, 4, 10);

/* Select launch and original pathname-setup outputs independently while
 * running the resource transfer once. The numeric and relation spans use
 * the storage contract above. Hard setup is available for resources with
 * modeled hard limits; a preceding soft value does not prove that cap. */
typedef struct {
  shell_flow_resource_limit_range_t *soft_launch, *hard_launch;
  shell_flow_resource_limit_range_t *soft_setup, *hard_setup;
  uint8_t *relation_launch, *relation_setup;
  /* Optional numeric headroom (hard minus soft) for ordered-count
   * resources. Finite gaps are encoded plus one; UINT32_MAX is infinite
   * when proved as a lower bound. Unlimited soft has zero headroom.
   * Unknown or unsupported gaps use [1, UINT32_MAX]. A zero upper bound
   * means unreached. Each requested span has dep->node_count entries. */
  shell_flow_resource_limit_range_t *headroom_launch, *headroom_setup;
  /* Optional forward closure for this same graph and schedule. When
   * supplied, project the inherited launch state to reached certified
   * external cohort owners, without adding setup or raw phases. */
  const shell_flow_point_set_t *launch_cohort_reached;
  /* Opt into the already indexed parent launch points, not child phases. */
  bool include_async_launch;
} shell_flow_resource_limit_outputs_t;

void shell_flow_resource_limit_index_build_outputs(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, uint32_t seeds,
    shell_flow_soft_limit_resource_t resource,
    const shell_flow_resource_limit_outputs_t *outputs)
    SHELL_NONNULL(1, 2, 3, 4, 7);

/* The same transfer and schedule, also projecting the inherited bound
 * at each reached FILE_SETUP phase into optional caller storage. The
 * command's own setter cannot establish the bound for its redirections. */
void shell_flow_soft_limit_index_build_phases(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, uint32_t seeds,
    shell_flow_soft_limit_resource_t resource,
    shell_flow_soft_limit_index_t *out,
    shell_flow_soft_limit_setup_index_t *setup) SHELL_NONNULL(1, 2, 3, 4, 7);

/* Original CPU-only entry point retains the same transfer semantics. */
typedef shell_flow_soft_limit_range_t shell_flow_cpu_limit_range_t;
typedef shell_flow_soft_limit_index_t shell_flow_cpu_limit_index_t;

void shell_flow_cpu_limit_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, shell_flow_cpu_limit_index_t *out)
    SHELL_NONNULL(1, 2, 3, 4, 5);

/* Presence of one ordinary scalar name in a direct external launch.
 * Both bits mean neither presence nor absence is established. These facts
 * describe names, never values, and exclude command-local assignments. */
typedef enum {
  SHELL_FLOW_ENV_ABSENT = 1u,
  SHELL_FLOW_ENV_PRESENT = 2u,
  SHELL_FLOW_ENV_UNKNOWN = 3u,
} shell_flow_env_presence_t;

typedef struct {
  uint8_t launch[SHELL_DEP_MAX_NODES]; /* shell_flow_env_presence_t */
} shell_flow_env_index_t;

/* dep, graph and commands are the corresponding unchanged dependency graph,
 * CFG and reached phase index. name is a nonempty immutable logical name.
 * A non-NULL order must be a complete acyclic order of the entry closure.
 * out is separate storage and is replaced; there is no heap allocation.
 * Definite results apply to modeled external launches and certified
 * current-shell export observations, excluding temporary assignments.
 * A certified exec -c replacement has an empty launch environment;
 * this is not the environment used to look up its target. */
void shell_flow_env_index_build(const shell_dep_graph_t *dep,
                                const shell_flow_graph_t *graph,
                                const shell_flow_command_index_t *commands,
                                const shell_flow_order_t *order,
                                const char *name, size_t length,
                                shell_flow_env_index_t *out)
    SHELL_NONNULL(1, 2, 3, 5, 7);

/* As above with a reusable schedule for the full entry closure. NULL
 * keeps the worklist fallback. Cyclic schedules preserve the individual
 * entry and successful-return transfers rather than joining entire loops. */
void shell_flow_env_index_build_scheduled(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, const char *name, size_t length,
    shell_flow_env_index_t *out) SHELL_NONNULL(1, 2, 3, 5, 7);

/* Bounded interned literals for one environment name. A capacity miss
 * keeps presence but not its exact value. Offsets and lengths index the
 * pool; returned value spans are borrowed until the next build. */
#define SHELL_FLOW_ENV_VALUE_BYTES 4096u
#define SHELL_FLOW_ENV_LITERAL_BYTES 256u
#define SHELL_FLOW_ENV_ALTERNATIVE_COUNT 4u
typedef struct {
  uint32_t alternatives[SHELL_DEP_MAX_NODES];
  uint8_t value_count;
  uint16_t used;
  uint16_t offset[SHELL_DEP_MAX_NODES], length[SHELL_DEP_MAX_NODES];
  char values[SHELL_FLOW_ENV_VALUE_BYTES];
} shell_flow_env_value_index_t;

/* Same graph, name, schedule and lifetime contract as the presence index.
 * Foreground observations require a certified external launch or report.
 * A reached parent async point exposes the incoming parent state only,
 * not any child effect or command-local prefix.
 * Each query takes a valid depgraph owner and corresponding built index. */
void shell_flow_env_value_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, const char *name, size_t length,
    shell_flow_env_value_index_t *out) SHELL_NONNULL(1, 2, 3, 5, 7);
/* As above, but observe incoming exports at a certified synchronous exec
 * before local prefixes and before exec may clear the child's environment.
 * Other owners remain unknown. This does not resolve executable lookup,
 * attest shell-local variables, or apply an authored PATH search policy. */
void shell_flow_env_exec_entry_value_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, const char *name, size_t length,
    shell_flow_env_value_index_t *out) SHELL_NONNULL(1, 2, 3, 5, 7);
/* A caller may reuse its exact ordinary scalar index for source reads
 * of certified assignment operands. The callback observes the same graph
 * at the invocation (before builtin writes) and borrows immutable bytes;
 * the environment index copies only selected finite values into its pool.
 * A false result leaves the value opaque. No request is made for an
 * unrelated name or an unproved operand. */
typedef bool (*shell_flow_env_scalar_value_fn)(const char *name, size_t length,
                                               uint8_t owner,
                                               const char **value,
                                               size_t *value_length,
                                               void *context);
void shell_flow_env_bound_value_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, const char *name, size_t length,
    shell_flow_env_scalar_value_fn lookup, void *context, bool exec_entry,
    shell_flow_env_value_index_t *out) SHELL_NONNULL(1, 2, 3, 5, 7, 10);

/* Borrow an actual selected store's materialized bytes in the same graph.
 * A standalone store supplies its document (or actual printf writer owner)
 * and UINT32_MAX operand. An
 * export supplies SHELL_FLOW_NO_OWNER document and its actual operand
 * index. Neither request implies export membership or a successful return. */
typedef bool (*shell_flow_env_document_value_fn)(
    uint8_t owner, uint8_t document, uint32_t operand, const char **value,
    size_t *value_length, void *context);
void shell_flow_env_bound_value_index_build_with_documents(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, const char *name, size_t length,
    shell_flow_env_scalar_value_fn lookup, void *context, bool exec_entry,
    shell_flow_env_value_index_t *out,
    shell_flow_env_document_value_fn document_value)
    SHELL_NONNULL(1, 2, 3, 5, 7, 10);

/* Optional actual ordinary writer name at this graph's invocation.
 * A false result does not prove that any name is out of the write set. */
typedef bool (*shell_flow_env_writer_target_fn)(uint8_t owner,
                                                const char **name,
                                                size_t *length, void *context);
void shell_flow_env_bound_value_index_build_with_writer_targets(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, const char *name, size_t length,
    shell_flow_env_scalar_value_fn lookup, void *context, bool exec_entry,
    shell_flow_env_value_index_t *out,
    shell_flow_env_document_value_fn document_value,
    shell_flow_env_writer_target_fn writer_target)
    SHELL_NONNULL(1, 2, 3, 5, 7, 10, 11);

/* Presence-only projection shares dynamic writer ownership with the
 * exact value variant, without allocating a literal export value pool. */
void shell_flow_env_index_build_scheduled_with_writer_targets(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, const char *name, size_t length,
    shell_flow_env_index_t *out, shell_flow_env_writer_target_fn writer_target,
    void *context) SHELL_NONNULL(1, 2, 3, 5, 7, 8);

shell_flow_env_presence_t
shell_flow_env_value_presence(const shell_flow_env_value_index_t *index,
                              uint8_t owner) SHELL_NONNULL(1);
bool shell_flow_env_known_value(const shell_flow_env_value_index_t *index,
                                uint8_t owner, const char **value,
                                size_t *length) SHELL_NONNULL(1, 3, 4);

typedef struct {
  const char *data;
  size_t length;
} shell_flow_env_literal_t;

typedef struct {
  shell_flow_env_literal_t literals[SHELL_FLOW_ENV_ALTERNATIVE_COUNT];
  uint8_t count;
  bool may_be_absent, opaque_value;
} shell_flow_env_alternatives_t;

/* A small exhaustive set of known values, plus separate grades for possible
 * absence and opaque present values. Exceeding bounded literal capacity
 * loses exact values, not the proof of unconditional presence. The spans
 * borrow the corresponding unchanged index. */
shell_flow_env_alternatives_t
shell_flow_env_value_alternatives(const shell_flow_env_value_index_t *index,
                                  uint8_t owner) SHELL_NONNULL(1);

/* Positive provenance in a completed lowered scalar journal. Bits name
 * Shellsplit's existing variable indices, not values or environment slots. */
typedef struct {
  uint64_t inherited;
  uint16_t assignment;
  uint16_t sorted_slot; /* Build workspace within this record's alignment. */
} shell_flow_scalar_origin_event_t;

typedef struct {
  const shell_dep_graph_t *dep;
  const shell_flow_scalar_origin_event_t *events;
  uint64_t copied_variables;
  const char *names[SHELL_MAX_GROUPS];
  uint32_t lengths[SHELL_MAX_GROUPS];
  uint16_t offsets[SHELL_MAX_GROUPS + 1u];
  uint8_t sorted[SHELL_MAX_GROUPS];
  uint8_t name_count;
} shell_flow_scalar_origin_index_t;

/* Build from a successful, unchanged SAIR graph. events holds
 * scalar_assignment_count caller-owned entries (NULL is allowed only when
 * there are no assignments). The events and dep stay live and unchanged
 * until this index is retired. An entry-only graph needs no event buffer.
 * Storage must not overlap. It is linear in reached assignments, with bounded
 * per-variable scratch and no journal-sized auxiliary table. The journal
 * already represents selected branches and reached iterations in execution
 * order; this is not a join across unresolved control flow. Ordinary
 * byte-copy occurrences are read from the validated word observations.
 * Default expressions contribute only when the reached binding proves
 * that the input, rather than the fallback operand, was selected. A
 * successful required expansion, an established identity transform, or
 * a slice proved to retain bytes can contribute. A nonempty exact field
 * from a whole removal-only fragment can also contribute; a literal
 * affix is not evidence that the fragment retained anything.
 * Failed required checks do not
 * supply command arguments. A linked for-list observation contributes
 * before any body write.
 * Other writes clear positive evidence, not the possibility of other
 * origins. No second source interpretation or runtime byte comparison. */
void shell_flow_scalar_origin_build(const shell_dep_graph_t *dep,
                                    shell_flow_scalar_origin_event_t *events,
                                    shell_flow_scalar_origin_index_t *out)
    SHELL_NONNULL(1, 3);

/* Find an existing variable by exact logical spelling. Zero means no index
 * for that name, not absence at runtime. */
uint64_t
shell_flow_scalar_origin_bit(const shell_flow_scalar_origin_index_t *index,
                             const char *name, size_t length)
    SHELL_NONNULL(1, 2);

/* Positive transitive copy origins at the specified occurrence ordinal.
 * variable is a single nonzero bit returned by origin_bit for this index.
 * A zero result is not a proof of independence. A later write cannot
 * change a previously observed occurrence's answer. */
uint64_t
shell_flow_scalar_origin_before(const shell_flow_scalar_origin_index_t *index,
                                uint64_t variable, uint32_t ordinal)
    SHELL_NONNULL(1);

/* Borrow one command's observation range without allocating an owner
 * directory. Reopening resets both the word cursor and history memo. owner is a
 * command node in the graph borrowed by index. The initialized view must be
 * used with that same immutable index and graph. */
enum { SHELL_FLOW_SCALAR_ORIGIN_HISTORY_CELLS = 4 };
typedef struct {
  uint16_t first, end, cursor;
  uint8_t owner, last_token;
  /* Small ordinal-local memo. Zero key is empty; a hit may have no event. */
  uint16_t history_slot[SHELL_FLOW_SCALAR_ORIGIN_HISTORY_CELLS];
  uint8_t history_key[SHELL_FLOW_SCALAR_ORIGIN_HISTORY_CELLS];
} shell_flow_scalar_origin_view_t;

void shell_flow_scalar_origin_open(
    const shell_flow_scalar_origin_index_t *index, uint32_t owner,
    shell_flow_scalar_origin_view_t *view) SHELL_NONNULL(1, 3);

/* Query a lexical non-command token in the view's command. The caller has
 * verified that it contributes one field. False leaves origins untouched
 * (no exact observation); true replaces origins, which may be zero. The
 * private cursor advances for in-order queries and restarts for earlier
 * tokens. Do not share a mutable view across concurrent evaluations. */
bool shell_flow_scalar_origin_view_argument(
    const shell_flow_scalar_origin_index_t *index,
    shell_flow_scalar_origin_view_t *view, uint32_t token, uint64_t *origins)
    SHELL_NONNULL(1, 2, 4);

/* Positive origins of a single exact argument word in the same journal.
 * owner is a command node in the index graph; token names a valid non-command
 * word. The caller has verified the word contributes exactly one field.
 * False means no exact observation was found and does not change origins.
 * True replaces origins (zero is not proof of independence). Uses ordinal
 * search and the command's observation range, with no new index or storage. */
bool shell_flow_scalar_origin_argument(
    const shell_flow_scalar_origin_index_t *index, uint32_t owner,
    uint32_t token, uint64_t *origins) SHELL_NONNULL(1, 4);

/* Compute entry reachability for the chosen start, without a callback.
 * start is a valid point in a graph with valid successor IDs and at most
 * SHELL_FLOW_MAX_POINTS points. out replaces its previous contents and
 * must not overlap graph. Only IDs in the graph are defined in the result.
 * O(reached edges + points) time, no heap allocation. */
void shell_flow_forward_index(const shell_flow_graph_t *graph, uint16_t start,
                              shell_flow_point_set_t *out) SHELL_NONNULL(1, 3);

/* Index points reachable from any root after removing all cut points.
 * Roots and cuts are initialized sets for the same graph as the forward
 * index; any root in cuts is ignored. out must not overlap any input.
 * This handles disconnected and cyclic graphs in O(points + edges) time
 * with no heap allocation. It reports graph paths, not runtime feasibility. */
void shell_flow_forward_cut_index(const shell_flow_graph_t *graph,
                                  const shell_flow_point_set_t *roots,
                                  const shell_flow_point_set_t *cuts,
                                  shell_flow_point_set_t *out)
    SHELL_NONNULL(1, 2, 3, 4);

typedef struct {
  shell_flow_owner_set_t fresh_batches;
  shell_flow_owner_set_t rejected_before_scan;
} shell_flow_getopts_index_t;

/* Both projections use one parser-request census and closure. A certified
 * rejection before scanning is not a fresh batch and does not start one. */
void shell_flow_getopts_index_build(const shell_dep_graph_t *dep,
                                    const shell_flow_graph_t *flow,
                                    const shell_flow_point_set_t *reached,
                                    shell_flow_getopts_index_t *out)
    SHELL_NONNULL(1, 2, 3, 4);

typedef struct {
  uint8_t owner, skipped;
  /* Independent actual cardinality, UINT8_MAX when unproved. */
  uint8_t count;
  /* Independent bounds of the demand-owned frame if count is not exact.
   * UINT8_MAX maximum means unbounded/unproved, not an actual argv cap. */
  uint8_t minimum;
  /* A single reached raw-success replacement port, plus its current
   * offset, can prove unchanged fields without proving their bytes.
   * Zero identity is unknown. This is not a literal value owner. */
  uint16_t identity;
  uint8_t identity_skipped, maximum;
} shell_flow_positional_frame_t;

static inline unsigned
shell_flow_positional_minimum(shell_flow_positional_frame_t frame) {
  return frame.count == UINT8_MAX ? frame.minimum : frame.count;
}
static inline unsigned
shell_flow_positional_maximum(shell_flow_positional_frame_t frame) {
  return frame.count == UINT8_MAX ? frame.maximum : frame.count;
}

/* An exact actual literal positional value frame reaching each invocation
 * in this represented parent region. This is a demand-only exact frame,
 * not a proof of the entry argv, cursor freshness or current function
 * activation. Different replacement occurrences can use one representative only
 * if every remaining field agrees by exact decoded bytes. The representative is
 * not a proof of which store executed. Different actual vectors may still
 * prove the same remaining count independently. Opaque or cyclic histories
 * remain unproved. */
void shell_flow_positional_frames(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    shell_flow_positional_frame_t frames[SHELL_DEP_MAX_NODES])
    SHELL_NONNULL(1, 2, 3, 4);

bool shell_flow_positional_frames_limited(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    shell_flow_positional_frame_t frames[SHELL_DEP_MAX_NODES],
    uint32_t *remaining) SHELL_NONNULL(1, 2, 3, 4, 5);

/* Demand one present indexed field at the selected invocation. A backward
 * bounded traversal retains only requested positional indices. On differing
 * whole vectors, all actual stores must still supply identical decoded bytes
 * at the requested position (including shifts). Missing positions, cycles,
 * opaque mutations and conflicts leave known false. False returns a work
 * budget exhaustion; output bytes are unpublished unless known is true. */
bool shell_flow_positional_field_limited(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule, uint8_t owner, unsigned index,
    char *destination, size_t capacity, size_t *written, bool *known,
    uint32_t *remaining) SHELL_NONNULL(1, 2, 3, 6, 8, 9, 10);

/* Reuse the same reached frame cardinalities when a selected replacement
 * includes protected whole-vector splices. No second retained frame index. */
bool shell_flow_positional_field_with_frames_limited(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner, unsigned index,
    char *destination, size_t capacity, size_t *written, bool *known,
    uint32_t *remaining) SHELL_NONNULL(1, 2, 3, 7, 9, 10, 11);

/* Identify getopts batches reached only with a fresh cursor. Resets on
 * alternate paths can jointly cover a merge. Supply the full reached set.
 * One forward closure uses O(points + owners) temporary space. */
void shell_flow_getopts_fresh_batches(const shell_dep_graph_t *dep,
                                      const shell_flow_graph_t *flow,
                                      const shell_flow_point_set_t *reached,
                                      shell_flow_owner_set_t *out)
    SHELL_NONNULL(1, 2, 3, 4);

/* Decide a lowest-target cut query from the roots alone when possible.
 * True sets witness to the least uncut target if it is already a root, or
 * NO_POINT when there are no uncut targets. False leaves witness unchanged
 * and requires a reachability query. NULL cuts describes the uncut graph.
 * No graph traversal or retained data. */
bool shell_flow_cut_root_witness(const shell_flow_graph_t *graph,
                                 const shell_flow_point_set_t *roots,
                                 const shell_flow_point_set_t *cuts,
                                 const shell_flow_point_set_t *targets,
                                 uint16_t *witness) SHELL_NONNULL(1, 2, 4, 5);

/* Each lane marks source points whose successor at that ordinal is removed.
 * A mark at a point without that successor has no effect. Cutting an edge
 * does not remove its source, or its destination by some other route. */
typedef struct {
  shell_flow_point_set_t edge[2];
} shell_flow_edge_cuts_t;

/* Accumulate the outgoing cut edges on which the indexed observation
 * ran and guarantees only selected metadata outcomes. A combined body
 * result can contribute both possibilities, but an edge that may bypass
 * the probe cannot establish an outcome. No setup or pipeline result
 * masquerades as an indexed observation edge. Return true if a lane
 * qualifies, independent of any previous contents of cuts. */
bool shell_flow_file_observation_cuts(const shell_dep_cmd_t *cmd,
                                      const shell_dep_edge_t *observation,
                                      const shell_flow_graph_t *flow,
                                      uint16_t at, uint8_t outcomes,
                                      shell_flow_edge_cuts_t *cuts)
    SHELL_NONNULL(1, 2, 3, 6);

/* Add reached completion edges that establish the selected normal result
 * mask, for the supplied pipeline heads. Unlike continuation_roots, a
 * shared success/failure edge cannot prove one of the outcomes alone.
 * Graph, reached, status index, and heads have the same contract as
 * shell_flow_pipeline_continuation_roots. out is initialized and disjoint;
 * return true when an eligible edge matched, even if it was already set.
 * Only selected indexed completion ports are enumerated. */
bool shell_flow_pipeline_continuation_cuts(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_pipeline_status_index_t *index,
    const shell_flow_owner_set_t *heads, uint8_t return_mask,
    shell_flow_edge_cuts_t *out) SHELL_NONNULL(1, 2, 3, 4, 6);

/* Add completion edges proving both a selected member phase and a
 * selected normal result. A shared incoming completion port is eligible
 * only when every predecessor establishes that phase: a raw failure
 * must not be confused with failed setup, and a shared passive setup
 * route establishes neither setup outcome. This is intentionally more
 * restrictive than the possible phase-continuation roots. reverse is
 * the unchanged incoming adjacency for graph; other inputs and output
 * initialization follow the phase roots and normal cuts APIs. */
bool shell_flow_pipeline_phase_continuation_cuts(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_reverse_t *reverse, const shell_flow_owner_set_t *owners,
    shell_flow_pipeline_phase_t phase, uint8_t return_mask,
    shell_flow_edge_cuts_t *out) SHELL_NONNULL(1, 2, 3, 4, 5, 8);

/* Add completion edges proving the requested raw body result of selected
 * passive tails. The first body port is separate from failure of that
 * tail's own setup; other members' phases do not affect the tail under
 * the modeled non-pipefail executor. This does not select upstream
 * bodies, invoked commands, or redirect-only members. body_status is one
 * raw SUCCESS or FAILURE, before whole-pipeline inversion. dep, graph,
 * reached and index are the unchanged inputs and result of the entry
 * status census. owners contains original dependency owner IDs; out is
 * initialized, disjoint, and augmented. Only selected ports are examined.
 * Returns whether at least one edge was selected. */
bool shell_flow_pipeline_passive_tail_cuts(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_point_set_t *reached,
    const shell_flow_pipeline_status_index_t *index,
    const shell_flow_owner_set_t *owners, uint8_t body_status,
    shell_flow_edge_cuts_t *out) SHELL_NONNULL(1, 2, 3, 4, 5, 7);

/* Like the passive-tail cuts, also accepting selected upstream passive
 * members. An upstream result can prove a cut only when its intrinsic
 * truth establishes the requested raw outcome, independently of the
 * effective pipeline status. Its own setup must have succeeded. */
bool shell_flow_pipeline_passive_body_cuts(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_point_set_t *reached,
    const shell_flow_pipeline_status_index_t *index,
    const shell_flow_owner_set_t *owners, uint8_t body_status,
    shell_flow_edge_cuts_t *out) SHELL_NONNULL(1, 2, 3, 4, 5, 7);

/* Add possible normal continuation roots conditional on a selected passive
 * tail actually returning body_status. A shared success/failure edge
 * contributes its destination but does not prove that result. Other
 * inputs have the passive-tail cuts contract. out is an initialized
 * disjoint point set and is augmented, not replaced. */
bool shell_flow_pipeline_passive_tail_roots(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_point_set_t *reached,
    const shell_flow_pipeline_status_index_t *index,
    const shell_flow_owner_set_t *owners, uint8_t body_status,
    shell_flow_point_set_t *out) SHELL_NONNULL(1, 2, 3, 4, 5, 7);

/* As parent_distinct_route_witness, but the portion between the two
 * launches must avoid all cut edges. Use the original uncut entry closure:
 * a launch after a cut can still seed a later pair. cuts describes the
 * same unchanged graph and does not overlap witness. NULL means no cuts. */
bool shell_flow_parent_distinct_route_witness_cut(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_owner_set_t *first, const shell_flow_owner_set_t *second,
    const shell_flow_edge_cuts_t *cuts, uint8_t witness[2])
    SHELL_NONNULL(1, 2, 3, 4, 6);

/* Identical query with a borrowed owner-to-async-point index. For every
 * owner selected by either role, launch_points[owner] is its unique launch
 * point in graph, or NO_POINT if none. The indexed launch may be unreached;
 * only the uncut reached closure can seed a pair. The index and output
 * must not overlap. This avoids scanning unrelated control points per role. */
bool shell_flow_parent_distinct_route_witness_indexed(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_owner_set_t *first, const shell_flow_owner_set_t *second,
    const uint16_t *launch_points, const shell_flow_edge_cuts_t *cuts,
    uint8_t witness[2]) SHELL_NONNULL(1, 2, 3, 4, 5, 7);

typedef enum {
  SHELL_FLOW_PAIR_ABSENT,
  SHELL_FLOW_PAIR_FOUND,
  SHELL_FLOW_PAIR_BUDGET_EXHAUSTED,
} shell_flow_pair_search_t;

/* Same indexed query, charging one unit per selected seed examined and
 * worklist point popped, against the shared remaining allowance across
 * both directions. Exhaustion is not evidence that no pair exists.
 * witness changes only on FOUND. No heap storage. */
shell_flow_pair_search_t shell_flow_parent_distinct_route_search_indexed(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_owner_set_t *first, const shell_flow_owner_set_t *second,
    const uint16_t *launch_points, const shell_flow_edge_cuts_t *cuts,
    uint32_t *remaining, uint8_t witness[2]) SHELL_NONNULL(1, 2, 3, 4, 5, 7, 8);
/* Partition selected parent launches into connected components
 * of possible co-occurrence on a walk. Launch points and order must
 * come from the same complete rooted graph. Each pair across components
 * is excluded; membership within one component is not a pairwise proof.
 * Optional points cut all outgoing edges. The reached launch census
 * remains the original one, so roots after a cut can still seed cohorts.
 * Returns zero if no owner is selected or an owner lacks a unique reached
 * launch point. The cyclic case uses reverse closure and visits each live
 * point at most once in forward propagation. Scratch is linear. */
unsigned shell_flow_parent_launch_cohorts(
    const shell_flow_graph_t *flow, const shell_flow_schedule_t *schedule,
    const shell_flow_owner_set_t *selected, const shell_flow_point_set_t *cuts,
    uint8_t cohort[SHELL_DEP_MAX_NODES]) SHELL_NONNULL(1, 2, 3, 5);

/* Conservative access screen: after a selected launch, a later writer or
 * reader must have a role compatible with the earlier launch. Same-owner
 * revisits can keep this screen open. Meter selected owners examined and
 * actual walk points; exhaustion, unlike ABSENT, cannot exclude a pair. */
shell_flow_pair_search_t shell_flow_parent_access_screen_metered(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_owner_set_t *writers,
    const shell_flow_owner_set_t *readers, const uint16_t *launch_points,
    uint32_t *remaining) SHELL_NONNULL(1, 2, 3, 4, 5, 6);

/* Rooted closure charged by actual visited points. With reverse == NULL,
 * follow forward edges; otherwise use the supplied exact incoming index.
 * NULL cuts means all edges. True means closure is complete; on false,
 * every marked point still has a witnessed path, but an unmarked point
 * proves nothing. Points discovered from already visited edges can be
 * marked before being charged; the root itself is always marked. Exact
 * exhaustion on the last point succeeds. Incoming-index construction is
 * not charged. */
bool shell_flow_point_closure_metered(
    const shell_flow_graph_t *graph, const shell_flow_reverse_t *reverse,
    uint16_t start, const shell_flow_edge_cuts_t *cuts, uint32_t *remaining,
    shell_flow_point_set_t *out) SHELL_NONNULL(1, 5, 6);

/* Same graph, initialized sets, non-overlap and bounds as point cuts above.
 * All roots remain initially reachable, regardless of outgoing cuts. */
void shell_flow_forward_edge_cut_index(const shell_flow_graph_t *graph,
                                       const shell_flow_point_set_t *roots,
                                       const shell_flow_edge_cuts_t *cuts,
                                       shell_flow_point_set_t *out)
    SHELL_NONNULL(1, 2, 3, 4);

/* Positive-length reachability on the original successor lanes with a
 * supplied edge cut. A cut at start also filters the seed edges; in
 * particular start == target requires a surviving cycle. The initialized
 * cuts and both point IDs belong to the unchanged graph. No heap storage. */
bool shell_flow_reaches_after_edge_cut(const shell_flow_graph_t *graph,
                                       uint16_t start, uint16_t target,
                                       const shell_flow_edge_cuts_t *cuts)
    SHELL_NONNULL(1, 4);

/* Reverse reachability with the existing incoming adjacency and cuts
 * over the original successor lanes. Graph, original reverse index,
 * roots and disjoint output follow shell_flow_reverse_index. Every
 * valid root is included; use shell_flow_reverse_cut_index for point cuts. */
void shell_flow_reverse_edge_cut_index(const shell_flow_graph_t *graph,
                                       const shell_flow_reverse_t *index,
                                       const uint16_t *roots,
                                       uint16_t root_count,
                                       const shell_flow_edge_cuts_t *cuts,
                                       shell_flow_point_set_t *out)
    SHELL_NONNULL(1, 2, 3, 5, 6);

/* Index points from which a root is reachable after removing every point in
 * cuts (including any roots in cuts). out replaces its previous contents.
 * graph, index and roots have the same topology and root preconditions as
 * shell_flow_walk_reverse. cuts is an initialized set for this graph. out must
 * not overlap any input. Only IDs in the graph are defined in the result.
 *
 * One backward traversal answers all starting-point queries for this root
 * and cut set. No allocations or callbacks; time is O(points + reached edges
 * + root_count). Reachability is in the graph, not from its designated entry
 * or necessarily at runtime. A root not removed belongs to the result even
 * with no incoming edge. */
void shell_flow_reverse_cut_index(const shell_flow_graph_t *graph,
                                  const shell_flow_reverse_t *index,
                                  const uint16_t *roots, uint16_t root_count,
                                  const shell_flow_point_set_t *cuts,
                                  shell_flow_point_set_t *out)
    SHELL_NONNULL(1, 2, 3, 5, 6);

/* The uncut backward closure, with the same graph, index, roots and
 * output contract as shell_flow_reverse_cut_index. Useful for repeated
 * membership queries such as whether a phase can reach a modeled exit. */
void shell_flow_reverse_index(const shell_flow_graph_t *graph,
                              const shell_flow_reverse_t *index,
                              const uint16_t *roots, uint16_t root_count,
                              shell_flow_point_set_t *out)
    SHELL_NONNULL(1, 2, 3, 5);

/* Extend an existing backward closure on the same unchanged uncut graph
 * and reverse index by additional roots. closed must be empty or a complete
 * uncut backward closure, not a cut query or an arbitrary point set.
 * Existing members are not revisited; new membership is their union with
 * the backward closure of the supplied roots. */
void shell_flow_reverse_extend(const shell_flow_graph_t *graph,
                               const shell_flow_reverse_t *index,
                               const uint16_t *roots, uint16_t root_count,
                               shell_flow_point_set_t *closed)
    SHELL_NONNULL(1, 2, 3, 5);

/* Extend a complete backward closure on the same graph with the same
 * unchanged original-ordinal edge cuts. Do not mix cut topologies or extend
 * a point-cut closure. The original reverse index is still borrowed. */
void shell_flow_reverse_edge_cut_extend(const shell_flow_graph_t *graph,
                                        const shell_flow_reverse_t *index,
                                        const uint16_t *roots,
                                        uint16_t root_count,
                                        const shell_flow_edge_cuts_t *cuts,
                                        shell_flow_point_set_t *closed)
    SHELL_NONNULL(1, 2, 3, 5, 6);

/* Project backward completion within a supplied point universe. Only
 * selected roots and predecessor points in universe are visited. cuts may
 * be NULL (unchanged edges); otherwise use original successor ordinals.
 * If extend is true, out is already closed on these same unchanged inputs
 * for a subset of the roots; otherwise its prior contents are replaced.
 * With a forward entry closure as universe this is the entry-reachable
 * portion of backward completion, without walking detached predecessors. */
void shell_flow_reverse_project(const shell_flow_graph_t *graph,
                                const shell_flow_reverse_t *index,
                                const uint16_t *roots, uint16_t root_count,
                                const shell_flow_point_set_t *universe,
                                const shell_flow_edge_cuts_t *cuts, bool extend,
                                shell_flow_point_set_t *out)
    SHELL_NONNULL(1, 2, 3, 5, 8);

/* Find any observation whose own nonzero label can reach an exit without
 * passing a point stopping that label. Both arrays have point_count entries
 * in 0..label_count (at most UINT8_MAX); zero means no observation/stop.
 * Stops apply at the point itself, including exits and observations. A
 * zero-length path at an unblocked exit counts. The returned point is a
 * witness in the supplied graph, not a runtime feasibility assertion.
 *
 * order is an acyclic order of a rooted closure of graph; observations
 * outside that closure do not participate. exits is an initialized point set
 * for graph. Returns SHELL_FLOW_NO_POINT if no obligation can bypass its
 * matching stop. Time O((points + edges) * ceil(label_count / 64)), no heap. */
uint16_t shell_flow_label_exit_bypass_ordered(
    const shell_flow_graph_t *graph, const shell_flow_order_t *order,
    const shell_flow_point_set_t *exits, const uint8_t *observe,
    const uint8_t *stop, uint8_t label_count) SHELL_NONNULL(1, 2, 3, 4, 5);

/* The same label/exit query over an arbitrary graph, including cycles.
 * reverse indexes this exact graph. To restrict observation to a rooted
 * closure, set observe to zero outside it. Each bit can enter a point's
 * state at most once per plane; no recursion or heap allocation. */
uint16_t shell_flow_label_exit_bypass(const shell_flow_graph_t *graph,
                                      const shell_flow_reverse_t *reverse,
                                      const shell_flow_point_set_t *exits,
                                      const uint8_t *observe,
                                      const uint8_t *stop, uint8_t label_count)
    SHELL_NONNULL(1, 2, 3, 4, 5);

/* Component-scheduled exit bypass on the intended root's closure.
 * reverse must belong to graph, and index describes its unchanged topology.
 * Observations and exits outside the closure do not participate. Incoming
 * edges stay in the closure, and only intra-component transfers can
 * reactivate a point in the worklist. Each label enters a point's state at
 * most once; no allocation or recursion. */
uint16_t shell_flow_label_exit_bypass_components(
    const shell_flow_graph_t *graph, const shell_flow_reverse_t *reverse,
    const shell_flow_components_t *index, const shell_flow_point_set_t *exits,
    const uint8_t *observe, const uint8_t *stop, uint8_t label_count)
    SHELL_NONNULL(1, 2, 3, 4, 5, 6);

/* Like label_exit_bypass, but test each obligation after the stop at its
 * own observation point. Subsequent visits to that point apply the stop.
 * A completing observation with no continuation can still witness a
 * zero-length path. Borrow the optional schedule for this exact closure;
 * reverse is needed unless an acyclic schedule is provided. */
uint16_t shell_flow_label_exit_after_stop(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_reverse_t *reverse, const shell_flow_point_set_t *exits,
    const uint8_t *observe, const uint8_t *stop, uint8_t label_count)
    SHELL_NONNULL(1, 4, 5, 6);

/* Encode a nonzero label in a plane starting at first_label (nonzero).
 * Labels outside it have no bit. A plane may end at label 255. */
static inline uint64_t shell_flow_label_bit(uint8_t label,
                                            unsigned first_label) {
  unsigned offset = (unsigned)label - first_label;
  return offset < 64u ? UINT64_C(1) << offset : 0;
}

/* Bits for labels through label_count, with 1 <= first_label <= label_count. */
static inline uint64_t shell_flow_label_plane(unsigned first_label,
                                              uint8_t label_count) {
  unsigned width = (unsigned)label_count - first_label + 1u;
  return width >= 64u ? UINT64_MAX : (UINT64_C(1) << width) - 1u;
}

/* Stale-version witness for one plane of up to 64 dense labels. The
 * arrays seeds, observe and barrier have point_count entries; a seed bit
 * generates the corresponding label. A barrier removes its own label
 * after generation and before observation. Observe/barrier labels outside
 * first_label..first_label+63, or zero, contribute no bit. first_label is
 * nonzero. A retained observation of its own bit is a graph-path witness,
 * not a runtime assertion. Only the rooted closure in order participates.
 * order must be acyclic and no input is changed. O(points + edges), no heap. */
uint16_t shell_flow_label_barrier_ordered(
    const shell_flow_graph_t *graph, const shell_flow_order_t *order,
    const uint64_t *seeds, const uint8_t *observe, const uint8_t *barrier,
    uint8_t first_label) SHELL_NONNULL(1, 2, 3, 4, 5);

/* Same plane semantics scheduled by the strong components of the
 * intended root's closure. Inter-component transfers happen in one forward
 * pass; only edges within a component can put a processed point back on the
 * worklist. Each bit can enter a point's incoming state at most once.
 * The unchanged index belongs to graph. No recursion or allocation. */
uint16_t shell_flow_label_barrier_components(
    const shell_flow_graph_t *graph, const shell_flow_components_t *index,
    const uint64_t *seeds, const uint8_t *observe, const uint8_t *barrier,
    uint8_t first_label) SHELL_NONNULL(1, 2, 3, 4, 5);

/* Same plane semantics on arbitrary topology. reached is the full
 * forward closure of a root in graph. Seeds outside it are ignored.
 * Transfers are monotone, each point has at most one queued occurrence,
 * and every bit can enter a point's incoming state at most once. */
uint16_t shell_flow_label_barrier(const shell_flow_graph_t *graph,
                                  const shell_flow_point_set_t *reached,
                                  const uint64_t *seeds, const uint8_t *observe,
                                  const uint8_t *barrier, uint8_t first_label)
    SHELL_NONNULL(1, 2, 3, 4, 5);

/* All-key clear at each selected point before observing its incoming
 * labels. Uses the caller's existing rooted schedule, without a dense
 * array of masks or rebuilding a per-cut graph. Other transfer, storage
 * and witness rules are identical to the labelled-barrier queries. */
uint16_t shell_flow_label_barrier_cut_schedule(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const uint64_t *seeds, const uint8_t *observe,
    const shell_flow_point_set_t *cuts, uint8_t first_label)
    SHELL_NONNULL(1, 2, 3, 4, 5);

/* One plane of labelled edge cuts. Bits correspond to the same nonzero
 * first_label as seeds and observations. Slot order is exactly the
 * source point's outgoing successor order. Only existing slots are read. */
typedef struct {
  uint64_t successor[2];
} shell_flow_edge_mask_t;

/* A label is removed on the selected edge, not at either endpoint. At a
 * point observe the incoming bits joined with its seeds before any cuts.
 * The schedule describes the intended root's full closure in this graph;
 * seed and edge_cut spans have point_count entries. With NULL offsets
 * observe has one label per point; otherwise offsets has point_count + 1
 * entries delimiting sorted-by-point slices of the logical observations.
 * Return the matching observation index (point ID without offsets), or
 * SHELL_FLOW_NO_POINT. The caller owns all inputs; no heap or recursion. */
uint16_t shell_flow_mask_edge_barrier(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const uint64_t *seeds, const uint16_t *offsets, const uint8_t *observe,
    const shell_flow_edge_mask_t *edge_cut, uint8_t first_label)
    SHELL_NONNULL(1, 2, 3, 5, 6);

/* Same seeded edge-barrier query, observing one selected point. The
 * observation slots belong to a compact vector of label_count entries,
 * none to another point. Returns an index into that vector or NO_POINT.
 * The DAG walk can stop at the target, and the SCC walk cannot use seeds
 * or edges strictly downstream of its component. */
uint16_t shell_flow_mask_edge_barrier_at(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const uint64_t *seeds, uint16_t target, const uint8_t *observe,
    uint16_t label_count, const shell_flow_edge_mask_t *edge_cut,
    uint8_t first_label) SHELL_NONNULL(1, 2, 3, 5, 7);

/* Find a point that can be the second distinct nonzero label on a route
 * from start, or NO_POINT if no such route exists. labels has one value
 * per point, in 0..253; zero means this point consumes no label. IDs and
 * topology follow the same preconditions as the dominator index. This is
 * exact for the supplied graph, including cycles, not a feasibility claim
 * about an overapproximated graph. O(points + edges), no heap allocation. */
uint16_t shell_flow_label_conflict(const shell_flow_graph_t *graph,
                                   uint16_t start, const uint8_t *labels)
    SHELL_NONNULL(1, 3);

/* Same query with a previously built acyclic order of the intended root's
 * full closure. The order belongs to graph and starts with that root.
 * Labels follow the same contract. Visits each point once, without
 * carrying reachability through empty histories or using a worklist.
 * Witness selection need not match the ordinary traversal's order. */
uint16_t shell_flow_label_conflict_ordered(const shell_flow_graph_t *graph,
                                           const shell_flow_order_t *order,
                                           const uint8_t *labels)
    SHELL_NONNULL(1, 2, 3);

/* Same query with a component index of a full forward closure containing
 * start. Only paths from start contribute; any actual second-label witness
 * may be returned. A sparse component may transfer its aggregate
 * ingress history directly to the exits without iterating local edges.
 * The index and graph must remain unchanged. */
uint16_t shell_flow_label_conflict_components(
    const shell_flow_graph_t *graph, const shell_flow_components_t *index,
    uint16_t start, const uint8_t *labels) SHELL_NONNULL(1, 2, 4);

typedef struct {
  uint16_t immediate[SHELL_FLOW_MAX_POINTS];
  uint16_t preorder[SHELL_FLOW_MAX_POINTS];
  uint16_t subtree_end[SHELL_FLOW_MAX_POINTS];
} shell_flow_dominators_t;

/* Build the dominator tree rooted at start without allocating. The graph
 * must have 1..SHELL_FLOW_MAX_POINTS points with at most two successors per
 * point, each naming a point in the graph. Only topology is read. start
 * must name a point. out must not overlap graph. Build takes O(V + E log V)
 * time and O(V + E) temporary space; the graph need not be acyclic.
 *
 * The result covers the graph as built, not just feasible script paths.
 * Unreachable points cannot establish a dominance proof. */
void shell_flow_dominators_build(const shell_flow_graph_t *graph,
                                 uint16_t start, shell_flow_dominators_t *out)
    SHELL_NONNULL(1, 3);

/* As above, borrowing the incoming adjacency already built for this exact
 * unchanged topology. Use this entry point when another analysis needs that
 * adjacency too, or when building trees from more than one root. No storage
 * is retained from graph or reverse; out must not overlap either. */
void shell_flow_dominators_build_indexed(const shell_flow_graph_t *graph,
                                         const shell_flow_reverse_t *reverse,
                                         uint16_t start,
                                         shell_flow_dominators_t *out)
    SHELL_NONNULL(1, 2, 4);

/* Build an exit-relative postdominator tree using the existing reversed
 * adjacency. The nonempty roots span names the completion points, with the
 * same bounds and ownership as shell_flow_walk_reverse. The virtual exit
 * has no public ID. A point whose only immediate postdominator is virtual
 * reports NO_POINT, as does a point unable to reach any supplied exit.
 *
 * With this index, reachable means "can reach a supplied completion point",
 * and dominates(a, b) means all modeled paths from b to such a point pass
 * through a. This does not rule out nontermination or prove runtime
 * feasibility. Neither the graph nor its reverse adjacency is copied or
 * retained. out must not overlap graph, reverse, or roots. */
void shell_flow_postdominators_build(const shell_flow_graph_t *graph,
                                     const shell_flow_reverse_t *reverse,
                                     const uint16_t *roots, uint16_t root_count,
                                     shell_flow_dominators_t *out)
    SHELL_NONNULL(1, 2, 3, 5);

/* Query a result built for these point IDs. All take constant time. The
 * start and unreachable points have no immediate dominator. A reachable
 * point dominates itself. */
static inline SHELL_NONNULL(1) bool shell_flow_reachable(
    const shell_flow_dominators_t *index, uint16_t point) {
  return index->preorder[point] != 0;
}

static inline SHELL_NONNULL(1) uint16_t
    shell_flow_immediate_dominator(const shell_flow_dominators_t *index,
                                   uint16_t point) {
  return index->immediate[point];
}

static inline SHELL_NONNULL(1) bool shell_flow_dominates(
    const shell_flow_dominators_t *index, uint16_t dominator, uint16_t point) {
  uint16_t a = index->preorder[dominator], b = index->preorder[point];
  return a != 0 && a <= b && b < index->subtree_end[dominator];
}

/* Return a reached point that can add the third distinct nonzero label
 * on one modeled walk, or NO_POINT. Graph is unchanged, start is a valid
 * point, and labels is a separate point_count-byte array. Any nonzero byte
 * is a label; revisiting it does not spend the budget. The result is a
 * possible graph witness, not a feasible or inevitable execution claim.
 * Fixed-size monotone summaries require O(points + edges) time and
 * O(points) storage, even with cycles. No heap storage is needed. */
uint16_t shell_flow_label_third_distinct(const shell_flow_graph_t *graph,
                                         uint16_t start, const uint8_t *labels)
    SHELL_NONNULL(1, 3);

/* Same two-target query using an existing acyclic order of the intended
 * root’s full reached subgraph. Graph and order must be unchanged and refer
 * to the same topology. Every reached point is transferred exactly once
 * unless the query finds a witness sooner. An empty history needs no
 * successor joins. The witness need not match the worklist’s order. */
uint16_t shell_flow_label_third_distinct_ordered(
    const shell_flow_graph_t *graph, const shell_flow_order_t *order,
    const uint8_t *labels) SHELL_NONNULL(1, 2, 3);

/* Component-scheduled third-distinct query. The index is a full forward
 * closure containing start, which need not be its root. Only paths from
 * start contribute. The ordinary path summary is shared: it converges
 * locally, or transfers in one step when all possible histories through
 * the component can include its labels without going over budget.
 * A point walk can locate an exact witness when the summary cannot.
 * Disjoint paths do not add to each other's count.
 * No heap storage; O(points + edges), including cyclic components. */
uint16_t shell_flow_label_third_distinct_components(
    const shell_flow_graph_t *graph, const shell_flow_components_t *index,
    uint16_t start, const uint8_t *labels) SHELL_NONNULL(1, 2, 4);

/* Return the point that can add the fourth distinct nonzero label on one
 * modeled walk. The immutable schedule is for graph's complete closure
 * from start, and labels has point_count bytes. Independent alternatives
 * do not combine, and repeats of a label do not spend the bound. Linear
 * time and space in points and edges; no allocation or product graph. */
uint16_t shell_flow_label_fourth_distinct(const shell_flow_graph_t *graph,
                                          const shell_flow_schedule_t *schedule,
                                          uint16_t start, const uint8_t *labels)
    SHELL_NONNULL(1, 2, 4);

/* Retry query using an acyclic order of the intended root's closure.
 * labels is a separate point_count-byte array, with zero meaning no
 * observation. Returns any model witness or NO_POINT. No allocations. */
uint16_t shell_flow_label_repeat_ordered(const shell_flow_graph_t *graph,
                                         const shell_flow_order_t *order,
                                         const uint8_t *labels)
    SHELL_NONNULL(1, 2, 3);

/* Retry query using existing strongly connected components of the intended
 * root's full forward closure. labels is a separate point_count-byte array;
 * zero means no observation. A label in a cyclic component can repeat even
 * with no other occurrence. Otherwise at most four linear 64-label passes
 * over the condensation suffice. Returns a model witness or NO_POINT. */
uint16_t shell_flow_label_repeat_components(
    const shell_flow_graph_t *graph, const shell_flow_components_t *index,
    const uint8_t *labels) SHELL_NONNULL(1, 2, 3);

/* Like the scheduled repeat queries above, but return the third
 * occurrence of one label on a single modeled walk. Histories test
 * thresholds separately; arrivals on different routes do not add visits.
 * A reached cyclic component with a selected label can witness any finite
 * bound. The order or component index belongs to the intended unchanged
 * root closure, and labels has point_count bytes. No heap storage. */
uint16_t shell_flow_label_third_occurrence_ordered(
    const shell_flow_graph_t *graph, const shell_flow_order_t *order,
    const uint8_t *labels) SHELL_NONNULL(1, 2, 3);
uint16_t shell_flow_label_third_occurrence_components(
    const shell_flow_graph_t *graph, const shell_flow_components_t *index,
    const uint8_t *labels) SHELL_NONNULL(1, 2, 3);

/* Shared bound for the scheduled occurrence query. */
#define SHELL_FLOW_MAX_ATTEMPT_LIMIT 8u

/* Return a modeled witness that observes its nonzero label more than limit
 * times on one walk, or NO_POINT. The immutable schedule belongs to graph
 * and covers the intended root's full forward closure. labels has
 * graph->point_count bytes; use zero at points that do not count.
 * limit is in [1, SHELL_FLOW_MAX_ATTEMPT_LIMIT]. A reached labeled cycle
 * witnesses any finite limit. No allocation; at most four passes over the
 * scheduled points and edges, each using up to limit packed history planes.
 * This is a graph fact, not a proof of runtime route feasibility. */
uint16_t shell_flow_label_attempt_limit(const shell_flow_graph_t *graph,
                                        const shell_flow_schedule_t *schedule,
                                        const uint8_t *labels, uint8_t limit)
    SHELL_NONNULL(1, 2, 3);

/* As above, with weights[point] concrete occurrences of that point's
 * label. A zero weight or zero label contributes nothing. weights is an
 * immutable point_count-byte array; the schedule and limit contracts are
 * unchanged. Multiple occurrences may cross the bound at one graph point.
 * An observed positive weight in a reached cycle is repeatable. */
uint16_t shell_flow_weighted_label_attempt_limit(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const uint8_t *labels, const uint8_t *weights, uint8_t limit)
    SHELL_NONNULL(1, 2, 3, 4);

/* As above for unit observations stored in point order. offsets is a
 * nondecreasing point_count+1 array starting at zero; for point p,
 * labels[offsets[p]..offsets[p+1]) are independent label observations.
 * Repeated labels at p count separately. labels has offsets[point_count]
 * readable bytes (zero labels are ignored). Schedule and limit contracts
 * are unchanged. Returns an observation index, not its owning point,
 * or SHELL_FLOW_NO_POINT. A reached cyclic component can repeat any
 * selected observation in it. The graph itself remains unchanged. */
uint16_t shell_flow_sparse_label_attempt_limit(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const uint16_t *offsets, const uint8_t *labels, uint8_t limit)
    SHELL_NONNULL(1, 2, 3, 4);

/* Combine a sparse observation layout with a per-observation weight.
 * A point may carry independent counts for several keys. Equal keys at
 * the same point sum; different keys do not share capacity. Zero label
 * or weight contributes nothing. Return the original observation index. */
uint16_t shell_flow_sparse_weighted_label_attempt_limit(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const uint16_t *offsets, const uint8_t *labels, const uint8_t *weights,
    uint8_t limit) SHELL_NONNULL(1, 2, 3, 4, 5);

/* Weighted bounds on the retained closure after removing outgoing reset
 * edges. Reset successors are still reachable but start with no history
 * from the cut edge. NULL resets selects the ordinary schedule. */
uint16_t shell_flow_sparse_weighted_label_attempt_limit_on_schedule(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_edge_cuts_t *resets, const uint16_t *offsets,
    const uint8_t *labels, const uint8_t *weights, uint8_t limit)
    SHELL_NONNULL(1, 2, 4, 5, 6);

/* The same sparse bound with unresolved key observations. Zero still
 * contributes nothing. SHELL_FLOW_ANY_ATTEMPT_KEY contributes once to
 * each key's possible count, including an otherwise unobserved key.
 * Known distinct keys do not count against one another. A crossing
 * means some modeled route exceeds the bound for a possible identity,
 * not that an unresolved observation names any particular key. */
enum { SHELL_FLOW_ANY_ATTEMPT_KEY = UINT8_MAX };

/* Weighted sparse capacity when one observation may belong to any key,
 * including an otherwise unobserved one. An unresolved alternative to
 * a known observation is supplied once, not as two contributions. */
uint16_t shell_flow_sparse_weighted_key_attempt_limit_on_schedule(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_edge_cuts_t *resets, const uint16_t *offsets,
    const uint8_t *keys, const uint8_t *weights, uint8_t limit)
    SHELL_NONNULL(1, 2, 4, 5, 6);
uint16_t shell_flow_sparse_weighted_key_selective_limit_ordered(
    const shell_flow_graph_t *graph, const shell_flow_order_t *order,
    const shell_flow_edge_cuts_t *resets, const uint16_t (*key_cuts)[2],
    const uint16_t *offsets, const uint8_t *keys, const uint8_t *weights,
    uint8_t limit) SHELL_NONNULL(1, 2, 4, 5, 6, 7);

/* Same weighted selective query using an existing phase-qualified owner
 * projection: selected outgoing lanes borrow their source command's key
 * pair, and every other lane has no selective reset. Whole-route resets
 * still apply independently before the per-key transfer. NULL weights
 * count each observation once. */
uint16_t shell_flow_sparse_weighted_owner_key_selective_limit_ordered(
    const shell_flow_graph_t *graph, const shell_flow_order_t *order,
    const shell_flow_edge_cuts_t *resets,
    const shell_flow_edge_cuts_t *selected, const uint16_t *owner_keys,
    const uint16_t *offsets, const uint8_t *keys, const uint8_t *weights,
    uint8_t limit) SHELL_NONNULL(1, 2, 4, 5, 6, 7);

uint16_t shell_flow_sparse_key_attempt_limit(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const uint16_t *offsets, const uint8_t *keys, uint8_t limit)
    SHELL_NONNULL(1, 2, 3, 4);

/* Bound each key within an interval between outgoing reset edges.
 * The retained schedule is prepared from the original rooted closure with
 * shell_flow_schedule_build_between_resets. Reset successors keep their
 * observations, but inherit no counts through the cut lane. Pass NULL
 * resets with the ordinary schedule. Same key and 1..8 cap contract as
 * sparse_key_attempt_limit; no duplicate adjacency or per-key graph. */
uint16_t shell_flow_sparse_key_attempt_limit_with_reset_schedule(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_edge_cuts_t *resets, const uint16_t *offsets,
    const uint8_t *keys, uint8_t limit) SHELL_NONNULL(1, 2, 4, 5);

/* Acyclic fast path for selective resets. order is a topological order
 * of the rooted graph before these additional cuts, or with only its
 * all-key reset edges removed. Each edge kills the lanes named by its two
 * packed bytes (low and high, zero means none);
 * the independent wildcard family is never named by a selective reset.
 * Supply labels 0 (none) or 1..253, and a cap from 1 to 8. Uses the same
 * packed histories as sparse_key_attempt_limit. */
uint16_t shell_flow_sparse_key_selective_limit_ordered(
    const shell_flow_graph_t *graph, const shell_flow_order_t *order,
    const shell_flow_edge_cuts_t *resets, const uint16_t (*key_cuts)[2],
    const uint16_t *offsets, const uint8_t *keys, uint8_t limit)
    SHELL_NONNULL(1, 2, 4, 5, 6);

/* Split sparse key observations for a selective-reset query on cycles.
 * Preserve original observation indices in packed (zeroing only families
 * needing selective schedules). The wildcard stays in the packed query,
 * including its fresh-family lane, and also contributes to each listed
 * selective family. Input uses the sparse key and edge-label contracts
 * above. packed needs offsets[point_count] bytes; it may alias keys. */
typedef struct {
  uint8_t selective[SHELL_FLOW_ANY_ATTEMPT_KEY - 1u];
  uint8_t selective_count;
  bool any_packed, wildcard;
} shell_flow_key_partition_t;
void shell_flow_partition_selective_keys(const shell_flow_graph_t *graph,
                                         const uint16_t (*key_cuts)[2],
                                         const uint16_t *offsets,
                                         const uint8_t *keys, uint8_t *packed,
                                         shell_flow_key_partition_t *result)
    SHELL_NONNULL(1, 2, 3, 4, 5, 6);

/* As above, restricted to the reached points of components, with a
 * nonzero bound at most SHELL_FLOW_MAX_ATTEMPT_LIMIT. Use the existing
 * component schedule with at most the shared reset edges removed, never
 * a per-key schedule. Skip selective families whose total weight, even
 * with unknown keys, cannot cross; positive cyclic weight may repeat.
 * any_packed is false if the same bound excludes every uncut family and
 * the independent wildcard lane, even when packed has observations.
 * NULL weights mean one per observation. Scratch is fixed per key. */
void shell_flow_partition_selective_keys_for_limit(
    const shell_flow_graph_t *graph, const shell_flow_components_t *components,
    const uint16_t (*key_cuts)[2], const uint16_t *offsets, const uint8_t *keys,
    const uint8_t *weights, uint8_t limit, uint8_t *packed,
    shell_flow_key_partition_t *result) SHELL_NONNULL(1, 2, 3, 4, 5, 8, 9);

/* Same partition with selective lanes borrowing packed source-owner pairs. */
void shell_flow_partition_owner_selective_keys_for_limit(
    const shell_flow_graph_t *graph, const shell_flow_components_t *components,
    const shell_flow_edge_cuts_t *selected, const uint16_t *owner_keys,
    const uint16_t *offsets, const uint8_t *keys, const uint8_t *weights,
    uint8_t limit, uint8_t *packed, shell_flow_key_partition_t *result)
    SHELL_NONNULL(1, 2, 3, 4, 5, 6, 9, 10);

/* Test one key family under shared resets and an additional reset on
 * each edge whose low or high byte equals key. Zero means no keyed reset;
 * 255 is reserved for unknown observations, never a reset label. Branches
 * keep independent histories, and a reset clears history but not reachability.
 * When include_unresolved is true, count each wildcard as one possible
 * occurrence of this key. completion_live optionally restricts the bound
 * to prefixes extending to the desired exits in the original graph; it
 * must be their backward closure before resets. Neither excluded branches
 * nor resets make an originally reached live point unavailable as a start.
 * Return the crossing index in the original sparse array, or NO_POINT.
 * Time is linear in points, edges and observations, independent of cap;
 * scratch is linear in points, without materializing another graph. */
uint16_t shell_flow_sparse_key_family_interval_limit(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_edge_cuts_t *resets, const uint16_t (*reset_keys)[2],
    const uint16_t *offsets, const uint8_t *keys, uint8_t key, uint8_t limit,
    bool include_unresolved, const shell_flow_point_set_t *completion_live)
    SHELL_NONNULL(1, 2, 4, 5, 6);

/* Weighted family intervals use the same cuts and return an original
 * observation index. Zero weights are ignored. The weighted query takes
 * the ordinary packed bound (1..SHELL_FLOW_MAX_ATTEMPT_LIMIT). */
uint16_t shell_flow_sparse_weighted_family_interval_limit(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_edge_cuts_t *resets, const uint16_t (*reset_keys)[2],
    const uint16_t *offsets, const uint8_t *keys, const uint8_t *weights,
    uint8_t key, uint8_t limit, bool include_unresolved,
    const shell_flow_point_set_t *completion_live)
    SHELL_NONNULL(1, 2, 4, 5, 6, 7);

/* Test the given family prefix in caller order, returning the first
 * crossing or NO_POINT and the number of families visited. A small
 * per-batch cache shares schedules across families with identical exact
 * cut topology, but not count histories or witness identities.
 * NULL weights mean one per observation; otherwise use the weighted bound.
 * Borrow families[0..family_count), with original graph/reset lifetimes.
 * Scratch stays linear in points, regardless of family count. */
uint16_t shell_flow_sparse_family_interval_limit_batch(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_edge_cuts_t *resets, const uint16_t (*reset_keys)[2],
    const uint16_t *offsets, const uint8_t *keys, const uint8_t *weights,
    const uint8_t *families, unsigned family_count, uint8_t limit,
    bool include_unresolved, const shell_flow_point_set_t *completion_live,
    unsigned *tested) SHELL_NONNULL(1, 2, 4, 5, 6, 8, 13);

/* Same family order and witness as the batch query. Decrement remaining
 * for projection, comparisons, schedule builds, and witness selection.
 * False reports budget exhaustion, not absence; witness is NO_POINT on
 * exhaustion. A complete absence or crossing returns true. */
bool shell_flow_sparse_family_interval_limit_metered(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_edge_cuts_t *resets, const uint16_t (*reset_keys)[2],
    const uint16_t *offsets, const uint8_t *keys, const uint8_t *weights,
    const uint8_t *families, unsigned family_count, uint8_t limit,
    bool include_unresolved, const shell_flow_point_set_t *completion_live,
    uint32_t *remaining, uint16_t *witness)
    SHELL_NONNULL(1, 2, 4, 5, 6, 8, 13, 14);

/* Same metered cyclic-family query without a dense per-edge key copy.
 * The selected raw lanes and owner key pairs are the same projection
 * supplied to shell_flow_sparse_weighted_owner_key_selective_limit_ordered.
 * Whole-route cuts remain separate. */
bool shell_flow_sparse_owner_family_interval_limit_metered(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_edge_cuts_t *resets,
    const shell_flow_edge_cuts_t *selected, const uint16_t *owner_keys,
    const uint16_t *offsets, const uint8_t *keys, const uint8_t *weights,
    const uint8_t *families, unsigned family_count, uint8_t limit,
    bool include_unresolved, const shell_flow_point_set_t *completion_live,
    uint32_t *remaining, uint16_t *witness)
    SHELL_NONNULL(1, 2, 4, 5, 6, 7, 9, 14, 15);

/* Acyclic weighted intervals propagate packed pre-reset histories. Supply
 * the retained topological order (all reached points) when global resets
 * are present. No graph or schedule is constructed for individual keys. */
uint16_t shell_flow_sparse_weighted_selective_limit_ordered(
    const shell_flow_graph_t *graph, const shell_flow_order_t *order,
    const shell_flow_edge_cuts_t *resets, const uint16_t (*key_cuts)[2],
    const uint16_t *offsets, const uint8_t *keys, const uint8_t *weights,
    uint8_t limit) SHELL_NONNULL(1, 2, 4, 5, 6, 7);

/* Single-budget sparse layout: each entry in offsets' ranges contributes
 * one attempt to a common cap. Return a crossing witness on a modeled walk,
 * or SHELL_FLOW_NO_POINT. Schedule/offsets follow sparse_label_attempt_limit;
 * the common cap may be any nonzero uint8_t. Use a reached cycle for an
 * unbounded witness; otherwise a max-count sweep over the DAG or its SCC
 * condensation uses O(points + edges) time and one byte per point of scratch,
 * independent of the requested limit. */
uint16_t shell_flow_sparse_total_attempt_limit(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const uint16_t *offsets, uint8_t limit) SHELL_NONNULL(1, 2, 3);

/* The same cap, restricted to paths that can complete at selected roots.
 * completion_live is the backward closure of the desired completion points
 * on the same graph as schedule. An unmodeled or infeasible runtime route
 * cannot be inferred. No additional storage is needed by the sweep. */
uint16_t shell_flow_sparse_total_attempt_limit_to_completion(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const uint16_t *offsets, uint8_t limit,
    const shell_flow_point_set_t *completion_live) SHELL_NONNULL(1, 2, 3, 5);

/* Bound the largest count between reset edges reachable from the original
 * root, or since entry if no reset has occurred. Each reset clears all
 * preceding observations without excluding its successor from the query.
 * reached is the original uncut forward closure; both reset lanes use
 * original successor order. Offsets and limit follow the sparse total
 * query. A positive repeatable cycle that contains no reset crosses any
 * bound. Linear time and scratch space; graph and adjacency stay borrowed. */
uint16_t shell_flow_sparse_total_attempt_limit_between_resets(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_edge_cuts_t *resets, const uint16_t *offsets,
    uint8_t limit) SHELL_NONNULL(1, 2, 3, 4);

/* Prepare the retained topology once for several interval budgets.
 * Reuse only with the same graph, original closure, and unchanged reset
 * lanes. The schedule owns no graph or reset storage. */
void shell_flow_schedule_build_between_resets(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_edge_cuts_t *resets, shell_flow_schedule_t *out)
    SHELL_NONNULL(1, 2, 3, 4);

/* Apply another sparse count to the exact retained schedule above. */
uint16_t shell_flow_sparse_total_attempt_limit_with_reset_schedule(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_edge_cuts_t *resets, const uint16_t *offsets,
    uint8_t limit) SHELL_NONNULL(1, 2, 3, 4);

/* Combine a retained schedule (or an ordinary schedule if resets is
 * NULL) with a backward closure computed on the original, uncut graph.
 * A prefix can qualify even if reaching its selected exit crosses a reset. */
uint16_t shell_flow_sparse_total_attempt_limit_on_schedule(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_edge_cuts_t *resets, const uint16_t *offsets,
    uint8_t limit, const shell_flow_point_set_t *completion_live)
    SHELL_NONNULL(1, 2, 4);

/* Compute the first crossing witness for each cap 0..255, or
 * SHELL_FLOW_NO_POINT for bounds that cannot be exceeded. The schedule
 * must match the reset lanes, or the unfiltered graph if resets is NULL.
 * An optional completion closure follows limit_on_schedule.
 * Identical witnesses to the separate cap queries; one retained sweep,
 * O(points + edges + 256) time and caller-owned 256-entry result storage. */
void shell_flow_sparse_total_attempt_frontier(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_edge_cuts_t *resets, const uint16_t *offsets,
    const shell_flow_point_set_t *completion_live, uint16_t out[UINT8_MAX + 1u])
    SHELL_NONNULL(1, 2, 4, 6);

typedef struct {
  bool reached;
  uint16_t minimum, maximum;
} shell_flow_visit_count_range_t;

/* Extremal observed point visits along finite walks from start to any
 * selected exit, inclusive. must is a subset of may; each member counts
 * one encounter. UINT16_MAX maximum means an observable cycle can reach
 * a selected exit. Infinite walks which never reach an exit are not
 * compared. Supply the schedule of this exact unfiltered root closure,
 * initialized bitsets, and separate output. O(points + edges) time and
 * scratch, no allocation; the existing SCC partition is reused. */
void shell_flow_visit_count_range(
    const shell_flow_graph_t *graph, uint16_t start,
    const shell_flow_schedule_t *schedule, const shell_flow_point_set_t *must,
    const shell_flow_point_set_t *may, const shell_flow_point_set_t *exits,
    shell_flow_visit_count_range_t *out) SHELL_NONNULL(1, 3, 4, 5, 6, 7);

/* Compare the ordered observation words of all finite walks ending at
 * the selected targets. Zero label means a silent point. Nonzero labels
 * are caller-assigned equivalence classes. Completion_live is the
 * backward closure of the given targets on this topology; the schedule
 * covers the entry closure. Empty target coverage is vacuous agreement.
 * Observable cycles on a completed walk make lengths disagree; a
 * silent cycle cannot itself create an observation. O(points + edges)
 * time and scratch; no trace enumeration or retained path copies. */
bool shell_flow_observation_trace_agrees(
    const shell_flow_graph_t *graph, uint16_t start,
    const shell_flow_schedule_t *schedule, const uint8_t *labels,
    const shell_flow_point_set_t *exits,
    const shell_flow_point_set_t *completion_live) SHELL_NONNULL(1, 3, 4, 5, 6);

/* Return a reached witness to an absent or repeated required label on
 * a completed walk. Each point has one label in 0..64 (0 is silent).
 * Required bits cover exactly the domain the caller wants checked;
 * other labels are ignored. Both live sets must match the rooted schedule
 * and exits. Empty completion coverage is vacuous. Uses two projections
 * of the same sparse mask engine, without enumerating label subsets. */
uint16_t
shell_flow_exact_once_witness(const shell_flow_graph_t *graph, uint16_t start,
                              const shell_flow_schedule_t *schedule,
                              const uint8_t *labels, uint64_t required,
                              const shell_flow_point_set_t *reached,
                              const shell_flow_point_set_t *exits,
                              const shell_flow_point_set_t *completion_live)
    SHELL_NONNULL(1, 3, 4, 6, 7, 8);

/* Exact-once within each interval ending at a selected checkpoint.
 * Visits at the checkpoint count in the closing interval; its outgoing
 * edges start with a fresh manifest. A suffix with no further checkpoint
 * is not counted. Live sets are the entry and checkpoint closures. */
uint16_t shell_flow_exact_once_checkpoint_witness(
    const shell_flow_graph_t *graph, uint16_t start,
    const shell_flow_schedule_t *schedule, const uint8_t *labels,
    uint64_t required, const shell_flow_point_set_t *reached,
    const shell_flow_point_set_t *checkpoints,
    const shell_flow_point_set_t *checkpoint_live)
    SHELL_NONNULL(1, 3, 4, 6, 7, 8);

/* Like visit_count_range, excluding the final encounter of the selected
 * checkpoint. Earlier encounters of the same or another checkpoint still
 * count. A visited zero-length prefix at start has count zero. */
void shell_flow_prefix_count_range(const shell_flow_graph_t *graph,
                                   uint16_t start,
                                   const shell_flow_schedule_t *schedule,
                                   const shell_flow_point_set_t *must,
                                   const shell_flow_point_set_t *may,
                                   const shell_flow_point_set_t *checkpoints,
                                   shell_flow_visit_count_range_t *out)
    SHELL_NONNULL(1, 3, 4, 5, 6, 7);

/* Same sparse layout and result index as sparse_label_attempt_limit,
 * but bound the count of distinct labels per walk. Repeated observations
 * of one label count once. Unrelated paths do not share their key sets.
 * Use limit 1, 2 or 3 and a schedule for the unchanged graph's full closure
 * from start. Nonzero labels are in 1..253. No heap storage or graph
 * expansion; the dense and sparse forms use the same route summaries. */
uint16_t shell_flow_sparse_distinct_limit(const shell_flow_graph_t *graph,
                                          const shell_flow_schedule_t *schedule,
                                          uint16_t start,
                                          const uint16_t *offsets,
                                          const uint8_t *labels, uint8_t limit)
    SHELL_NONNULL(1, 2, 4, 5);

/* Bound distinct keys inside each interval of an original rooted graph.
 * The schedule retains all originally reached points with the reset
 * edges removed. Each reset successor stays reachable with empty
 * evidence; history is never joined across a cut. As above, cap is 1..3
 * and the witness indexes the original sparse stream. */
uint16_t shell_flow_sparse_distinct_limit_on_schedule(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    uint16_t start, const shell_flow_edge_cuts_t *resets,
    const uint16_t *offsets, const uint8_t *labels, uint8_t limit)
    SHELL_NONNULL(1, 2, 5, 6);

/* Sparse observation layout as sparse_label_attempt_limit. Return the
 * observation index whose label can reach a modeled exit without a matching
 * stop, or NO_POINT. stop is a point_count-byte array (zero is no stop).
 * Nonzero observation and stop labels are in 1..label_count. Exits and
 * schedule refer to the unchanged graph and the intended forward closure.
 * Supply its reverse graph when cyclic; reverse is unused and may be NULL
 * for an acyclic schedule. A matching stop cuts at its own point. */
uint16_t shell_flow_sparse_label_exit_bypass(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_reverse_t *reverse, const shell_flow_point_set_t *exits,
    const uint16_t *offsets, const uint8_t *observe, const uint8_t *stop,
    uint8_t label_count) SHELL_NONNULL(1, 2, 4, 5, 6, 7);

/* Project the labels actually present in a dense or flattened sparse
 * observation stream into four aligned 64-bit planes. Zero is not a
 * label. One projection can serve several single-plane barrier queries
 * against the same immutable observations. */
typedef struct {
  uint64_t bits[4];
} shell_flow_observed_label_planes_t;
void shell_flow_observed_label_planes(const uint8_t *labels, uint16_t count,
                                      shell_flow_observed_label_planes_t *out)
    SHELL_NONNULL(1, 3);

/* Same mask bypass and after-stop observation order as the functions
 * below. observed is the previously projected plane for the unchanged
 * observation layout. A label absent from this mask is not queried.
 * first_label is aligned (1, 65, 129 or 193); a zero mask skips the walk. */
uint16_t shell_flow_mask_exit_observed(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_reverse_t *reverse, const shell_flow_point_set_t *exits,
    const uint16_t *offsets, const uint8_t *observe, const uint64_t *stop,
    uint8_t first_label, uint64_t observed, bool after_stop)
    SHELL_NONNULL(1, 2, 4, 6, 7);

/* Project the barrier of a selected control-flow point from its existing
 * command-owner ID. The owner_masks table is indexed by the graph's owner
 * IDs (SHELL_DEP_MAX_NODES entries); only selected command phases read it.
 * Unselected phases of the same command have no barrier. Observation plane
 * and before/after-stop semantics are identical to mask_exit_observed. */
uint16_t shell_flow_owner_mask_exit_observed(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_reverse_t *reverse, const shell_flow_point_set_t *exits,
    const uint16_t *offsets, const uint8_t *observe,
    const shell_flow_point_set_t *selected, const uint64_t *owner_masks,
    uint8_t first_label, uint64_t observed, bool after_stop)
    SHELL_NONNULL(1, 2, 4, 6, 7, 8);

/* Same sparse exit bypass restricted to one aligned plane. first_label is
 * 1, 65, 129 or 193 and no greater than label_count. Bit k in stop[point]
 * cuts label first_label+k at that point. Each point has one initialized
 * mask, and observations in other planes do not participate. */
uint16_t shell_flow_sparse_mask_exit_bypass(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_reverse_t *reverse, const shell_flow_point_set_t *exits,
    const uint16_t *offsets, const uint8_t *observe, const uint64_t *stop,
    uint8_t first_label, uint8_t label_count) SHELL_NONNULL(1, 2, 4, 5, 6, 7);

/* Test immediately after the point's mask. A NULL offsets span selects
 * dense one-label-per-point observations; otherwise use sparse layout. The
 * point's own stop does not satisfy its observation. The mask and aligned-label
 * contract is the same as sparse_mask_exit. */
uint16_t shell_flow_mask_exit_after_stop(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_reverse_t *reverse, const shell_flow_point_set_t *exits,
    const uint16_t *offsets, const uint8_t *observe, const uint64_t *stop,
    uint8_t first_label, uint8_t label_count) SHELL_NONNULL(1, 2, 4, 6, 7);

/* Forward form of the sparse observation query. Use the same seed planes,
 * barrier and first-label rules as shell_flow_label_barrier, with offsets
 * and observation layout as sparse_label_attempt_limit. The schedule covers
 * the intended forward closure. Return an observation index whose label
 * reaches its point from a seed without a matching barrier, or NO_POINT.
 * A matching barrier blocks at its own point, before observation. */
uint16_t shell_flow_sparse_label_barrier(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const uint64_t *seeds, const uint16_t *offsets, const uint8_t *observe,
    const uint8_t *barrier, uint8_t first_label)
    SHELL_NONNULL(1, 2, 3, 4, 5, 6);

/* Same sparse query with one barrier mask per point. Bit k cuts label
 * first_label+k at the point, before observation, so one raw completion
 * can witness several independent identities. Masks borrow point_count
 * initialized entries for this exact schedule and graph. */
uint16_t shell_flow_sparse_mask_barrier(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const uint64_t *seeds, const uint16_t *offsets, const uint8_t *observe,
    const uint64_t *barrier, uint8_t first_label)
    SHELL_NONNULL(1, 2, 3, 4, 5, 6);

/* Project observations and barriers directly from one bit mask per
 * point. Return the first modeled observation point which sees any seeded
 * bit that survived the barriers, or NO_POINT. Arrays have point_count
 * initialized entries; masks share their own 0..63 namespace. This is the
 * same scheduled propagation as the sparse barrier, with no expanded
 * label entries for observations that require many bits at once. A NULL
 * barrier supplies the empty barrier everywhere. */
uint16_t shell_flow_mask_barrier_witness(const shell_flow_graph_t *graph,
                                         const shell_flow_schedule_t *schedule,
                                         const uint64_t *seeds,
                                         const uint64_t *observe,
                                         const uint64_t *barrier)
    SHELL_NONNULL(1, 2, 3, 4);

typedef struct {
  uint64_t always, at_selected;
  /* Required only for a nonzero at_selected mask. */
  const shell_flow_point_set_t *selected;
} shell_flow_state_observation_t;

/* Project a caller-authored finite protocol onto the shared rooted
 * schedule. Each point borrows either one input-to-output row table or
 * NULL for identity; table[state] is the possible output mask, possibly
 * zero to end that modeled route. Every non-identity table has a row for
 * all states reachable at that point, and every bit denotes a state in the
 * same 0..63 namespace. No transition is inferred from utility names.
 * Return a point whose post-transition mask intersects the always mask
 * or, at a selected point, its additional observation mask. Return
 * NO_POINT. Initial is the pre-transition mask at start. The schedule
 * covers the forward closure of start. Scratch is linear in points, no
 * path enumeration; cyclic propagation discovers each output bit once. */
uint16_t shell_flow_state_violation(const shell_flow_graph_t *graph,
                                    const shell_flow_schedule_t *schedule,
                                    uint16_t start, uint64_t initial,
                                    shell_flow_state_observation_t observe,
                                    const uint64_t *const *transitions)
    SHELL_NONNULL(1, 2, 6);

typedef enum {
  SHELL_FLOW_REVERSIBLE_IDENTITY,
  SHELL_FLOW_REVERSIBLE_MUTATE,
  SHELL_FLOW_REVERSIBLE_RESTORE,
} shell_flow_reversible_event_t;

/* A small projection of the common finite-state transfer. The service
 * starts unchanged; authored mutations may depart, while a separately
 * proved restore resets the entry-state obligation. Inspect selected
 * observations after each point (snapshot-success points and exits);
 * the caller provides already qualified events and exact capture facts. */
uint16_t shell_flow_reversible_state_witness(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    uint16_t start, const uint8_t *events,
    const shell_flow_point_set_t *observations) SHELL_NONNULL(1, 2, 4, 5);

/* Check ordered push/pop keys in the shared forward schedule. Events
 * encode 0 (identity), 1..63 (push) or 65..127 (pop of event - 64).
 * At most 62 distinct reached nonempty stacks are interned. An unmodeled
 * key, capacity exhaustion or unequal pop yields a conservative witness;
 * selected checkpoints require the empty stack on every incoming route. */
/* As below, but meter actual nonempty stack-state transitions. A limit
 * exhaustion is an incomplete proof, distinct from a modeled violation. */
uint16_t shell_flow_stack_violation_metered(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    uint16_t start, const uint8_t *events,
    const shell_flow_point_set_t *observe, uint32_t limit, uint32_t *units,
    bool *exhausted) SHELL_NONNULL(1, 2, 4, 5, 7, 8);

uint16_t shell_flow_stack_violation(const shell_flow_graph_t *graph,
                                    const shell_flow_schedule_t *schedule,
                                    uint16_t start, const uint8_t *events,
                                    const shell_flow_point_set_t *observe)
    SHELL_NONNULL(1, 2, 4, 5);

/* Same forward sparse query with masks held by command owner. Only a
 * selected raw phase may read the owner mask; the same owner's ordinary
 * invocation and other return phase keep the existing incoming facts. */
uint16_t shell_flow_sparse_owner_mask_barrier(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const uint64_t *seeds, const uint16_t *offsets, const uint8_t *observe,
    const shell_flow_point_set_t *selected, const uint64_t *owner_masks,
    uint8_t first_label) SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7);

/* Return a reached point that can observe its nonzero label for the
 * second time on one graph walk, or NO_POINT. A nonempty cycle can repeat
 * even a label with only one point. reached and order must be the full
 * closure and its order for the same root in graph. labels has point_count
 * bytes (zero means no observation). At most four linear label-plane
 * passes follow a linear component build on cyclic graphs or a label
 * census on DAGs. No heap storage is needed. The result is a model witness,
 * not a claim that the corresponding script route is feasible. */
uint16_t shell_flow_label_repeat(const shell_flow_graph_t *graph,
                                 const shell_flow_point_set_t *reached,
                                 const shell_flow_order_t *order,
                                 const uint8_t *labels)
    SHELL_NONNULL(1, 2, 3, 4);

#ifdef __cplusplus
}
#endif

#endif
