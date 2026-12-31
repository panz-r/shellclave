#ifndef SHELL_REACHED_POSITIONAL_INTERNAL_H
#define SHELL_REACHED_POSITIONAL_INTERNAL_H

#include "shell_depgraph_internal.h"
#include "shell_flow.h"

/* A bounded operation-owned cache of actual remaining positional vectors.
 * Rows are immutable and may be borrowed by both command and effect policy
 * consumers. No graph owner or application expansion record is modified. */
typedef struct shell_reached_vector_row shell_reached_vector_row_t;
typedef struct {
  shell_reached_vector_row_t *rows;
  size_t bytes;
} shell_reached_vector_cache_t;

const shell_dep_word_value_t *shell_reached_vector_materialize(
    const shell_dep_graph_t *dep, shell_flow_positional_frame_t frame,
    shell_reached_vector_cache_t *cache, uint32_t *remaining, bool *limited)
    SHELL_NONNULL(1, 3, 4, 5);
/* Materialize only a certified actual split result; it is not quoted source
 * and may not borrow a quote-protected arena row with identical payload. */
const shell_dep_word_value_t *shell_reached_split_scalar_materialize(
    const char *bytes, size_t length, const char *ifs, size_t ifs_length,
    shell_dep_entry_character_mode_t mode, shell_reached_vector_cache_t *cache,
    uint32_t *remaining, bool *limited) SHELL_NONNULL(1, 3, 6, 7, 8);
/* An optional already-owned named catalog can supply actual selected
 * replacement operands. The callback receives the original input owner,
 * never the eventual command's later named binding. Catalog construction
 * itself calls the no-binding positional lane, avoiding recursion. */
typedef shell_word_scalar_binding_t (*shell_reached_positional_named_lookup_fn)(
    uint8_t owner, const char *name, size_t width, const char **value,
    size_t *length, uint32_t *remaining, bool *limited, void *context);
/* Optional named input provider permits exact selected split-set cardinality
 * without adding bytes or mutable state to the graph. The no-provider flow
 * census remains conservative while building the scalar catalog itself. */
bool shell_reached_positional_frames_bound_limited(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    shell_flow_positional_frame_t frames[SHELL_DEP_MAX_NODES],
    uint32_t *remaining, shell_reached_positional_named_lookup_fn lookup,
    void *context) SHELL_NONNULL(1, 2, 3, 4, 5);
const shell_dep_word_value_t *shell_reached_split_bound_scalar_materialize(
    uint8_t owner, shell_word_scalar_binding_t binding, const char *bytes,
    size_t length, shell_dep_entry_character_mode_t mode,
    shell_reached_positional_named_lookup_fn lookup, void *context,
    shell_reached_vector_cache_t *cache, uint32_t *remaining, bool *limited)
    SHELL_NONNULL(6, 8, 9, 10);
/* Actual bare $@/$* argument expansion with a proved input vector and IFS.
 * Empty IFS retains boundaries between nonempty original positions. */
const shell_dep_word_value_t *shell_reached_split_frame_materialize(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner,
    shell_flow_positional_frame_t frame, shell_reached_vector_cache_t *cache,
    uint32_t *remaining, bool *limited,
    shell_reached_positional_named_lookup_fn lookup, void *context)
    SHELL_NONNULL(1, 2, 3, 7, 8, 9, 10);
const shell_dep_word_value_t *shell_reached_split_named_materialize(
    uint8_t owner, const char *name, size_t width,
    shell_dep_entry_character_mode_t mode,
    shell_reached_positional_named_lookup_fn lookup, void *context,
    shell_reached_vector_cache_t *cache, uint32_t *remaining, bool *limited)
    SHELL_NONNULL(2, 5, 7, 8, 9);
bool shell_reached_positional_field_with_bindings_limited(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner, unsigned index,
    char *destination, size_t capacity, size_t *written, bool *known,
    uint32_t *remaining, shell_reached_positional_named_lookup_fn lookup,
    void *context) SHELL_NONNULL(1, 2, 3, 7, 9, 10, 11);
/* Completed quoted scalar (or selected successful store), not a vector
 * member: an absent position can contribute the empty scalar. */
bool shell_reached_positional_scalar_with_bindings_limited(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner, unsigned index,
    char *destination, size_t capacity, size_t *written, bool *known,
    uint32_t *remaining, shell_reached_positional_named_lookup_fn lookup,
    void *context) SHELL_NONNULL(1, 2, 3, 7, 9, 10, 11);
/* A selected field may have a common exact byte count without common bytes.
 * This query does not expose a fabricated representative. */
bool shell_reached_positional_field_extent_limited(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner, unsigned index,
    size_t *written, bool *known, uint32_t *remaining,
    shell_reached_positional_named_lookup_fn lookup, void *context)
    SHELL_NONNULL(1, 2, 3, 7, 8, 9);
typedef bool (*shell_reached_positional_pair_project_fn)(
    const char *left, size_t left_length, const char *right,
    size_t right_length, size_t *value, void *context);
/* Correlate two coordinates on each actual literal replacement route. The
 * index delta is invariant through shifts; one demand mask per flow point
 * suffices, not a Cartesian product of reaching values. */
bool shell_reached_positional_pair_project_limited(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner, unsigned left,
    unsigned right, size_t *value, bool *known, uint32_t *remaining,
    shell_reached_positional_pair_project_fn project, void *context,
    shell_reached_positional_named_lookup_fn lookup, void *lookup_context)
    SHELL_NONNULL(1, 2, 3, 8, 9, 10, 11);
typedef bool (*shell_reached_positional_project_fn)(const char *bytes,
                                                    size_t length,
                                                    size_t *value,
                                                    void *context);
/* Demand one common policy-neutral projection over every actual source
 * value. Exact bytes need not agree, and no fabricated bytes leave the query.
 */
bool shell_reached_positional_field_project_limited(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner, unsigned index,
    size_t *value, bool *known, uint32_t *remaining,
    shell_reached_positional_project_fn project, void *project_context,
    shell_reached_positional_named_lookup_fn lookup, void *lookup_context)
    SHELL_NONNULL(1, 2, 3, 7, 8, 9, 10);
bool shell_reached_positional_field_nonempty_limited(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner, unsigned index,
    bool *nonempty, bool *known, uint32_t *remaining,
    shell_reached_positional_named_lookup_fn lookup, void *context)
    SHELL_NONNULL(1, 2, 3, 7, 8, 9);
/* A selected span is relative to the actual incoming frame, not the
 * source setter. Measure the join using the IFS at the same occurrence. */
bool shell_reached_positional_join_extent_limited(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner,
    shell_flow_positional_frame_t span, size_t *written, bool *known,
    uint32_t *remaining, shell_reached_positional_named_lookup_fn lookup,
    void *context) SHELL_NONNULL(1, 2, 3, 7, 8, 9);
/* Demand all fields only for an actually selected complete vector. The
 * independently certified count bounds the sparse exact-field queries. */
const shell_dep_word_value_t *shell_reached_selected_vector_materialize(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner,
    shell_flow_positional_frame_t frame, shell_reached_vector_cache_t *cache,
    uint32_t *remaining, bool *limited) SHELL_NONNULL(1, 2, 3, 4, 7, 8, 9);
const shell_dep_word_value_t *shell_reached_selected_vector_materialize_bound(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner,
    shell_flow_positional_frame_t frame, shell_reached_vector_cache_t *cache,
    uint32_t *remaining, bool *limited,
    shell_reached_positional_named_lookup_fn lookup, void *context)
    SHELL_NONNULL(1, 2, 3, 4, 7, 8, 9);
const shell_dep_word_value_t *shell_reached_affixed_vector_materialize(
    const shell_dep_graph_t *dep, shell_flow_positional_frame_t frame,
    const shell_word_positional_affix_t *affix,
    shell_reached_vector_cache_t *cache, uint32_t *remaining, bool *limited)
    SHELL_NONNULL(1, 3, 4, 5, 6);
const shell_dep_word_value_t *shell_reached_affixed_value_materialize(
    const shell_dep_word_value_t *base,
    const shell_word_positional_affix_t *affix,
    shell_reached_vector_cache_t *cache, uint32_t *remaining, bool *limited)
    SHELL_NONNULL(2, 3, 4, 5);
const shell_dep_word_value_t *shell_reached_repeated_vector_materialize(
    const shell_dep_graph_t *dep, shell_flow_positional_frame_t frame,
    unsigned repetitions, shell_reached_vector_cache_t *cache,
    uint32_t *remaining, bool *limited) SHELL_NONNULL(1, 4, 5, 6);
const shell_dep_word_value_t *shell_reached_repeated_value_materialize(
    const shell_dep_word_value_t *base, unsigned repetitions,
    shell_reached_vector_cache_t *cache, uint32_t *remaining, bool *limited)
    SHELL_NONNULL(3, 4, 5);
void shell_reached_vector_destroy(shell_reached_vector_cache_t *cache)
    SHELL_NONNULL(1);

typedef struct shell_reached_scalar_argument shell_reached_scalar_argument_t;
/* The selected actual logical vector retains its source token even when
 * it contributes zero fields. These sparse occurrence records borrow the
 * same immutable value arena as complete vectors and ordinary scalars. */
bool shell_reached_argument_record(
    shell_reached_vector_cache_t *cache,
    shell_reached_scalar_argument_t *map[SHELL_DEP_MAX_NODES], uint8_t owner,
    unsigned token, const shell_dep_word_value_t *value) SHELL_NONNULL(1, 2, 5);
const shell_dep_word_value_t *shell_reached_argument_lookup(
    shell_reached_scalar_argument_t *const map[SHELL_DEP_MAX_NODES],
    uint8_t owner, unsigned token) SHELL_NONNULL(1);
void shell_reached_argument_map_clear(
    shell_reached_vector_cache_t *cache,
    shell_reached_scalar_argument_t *map[SHELL_DEP_MAX_NODES])
    SHELL_NONNULL(1, 2);
/* Map a logical field of a repeated protected positional vector back to
 * its one or two original coordinates. A one-element vector repeats that
 * one field; adjacent nontrivial vectors concatenate only their edges. */
bool shell_reached_positional_repeated_field(unsigned count,
                                             unsigned repetitions,
                                             unsigned selected, unsigned *first,
                                             unsigned *second, unsigned *copies)
    SHELL_NONNULL(4, 5, 6);
bool shell_reached_positional_slice_frame(shell_flow_positional_frame_t *frame,
                                          shell_word_positional_slice_t slice)
    SHELL_NONNULL(1);

typedef struct {
  const shell_dep_graph_t *dep;
  bool ready;
  shell_flow_positional_frame_t frames[SHELL_DEP_MAX_NODES];
  const shell_dep_word_value_t *values[SHELL_DEP_MAX_NODES];
  shell_reached_scalar_argument_t *scalars[SHELL_DEP_MAX_NODES];
  shell_reached_vector_cache_t cache;
  /* Optional ordinary reaching named-value catalog, only needed by a
   * selected multi-field join. Effects may borrow this same catalog. */
  shell_flow_literal_scalar_catalog_t *literal_catalog;
  struct shell_reached_name_row *named[2];
  unsigned recent;
  bool frames_ready;
} shell_reached_positional_arguments_t;

/* Prepare ordinary CFG facts only when an unresolved whole quoted vector
 * occurs. Caller-supplied concrete/lowered records always win. On resource
 * exhaustion return false without claiming a completed projection. */
bool shell_reached_positional_prepare(
    const shell_dep_graph_t *dep, const shell_command_arguments_t *arguments,
    shell_reached_positional_arguments_t *out, uint32_t *remaining)
    SHELL_NONNULL(1, 3, 4);
/* Join a certified frame with independently known actual separator bytes.
 * Caller owns capacity and the budget; separator may be NULL only if empty. */
bool shell_reached_positional_join(const shell_dep_graph_t *dep,
                                   shell_flow_positional_frame_t frame,
                                   const char *separator,
                                   size_t separator_width, char *out,
                                   size_t capacity, size_t *written,
                                   uint32_t *remaining, bool *limited)
    SHELL_NONNULL(1, 5, 7, 8, 9);
bool shell_reached_positional_join_selected(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner,
    shell_flow_positional_frame_t frame, const char *separator,
    size_t separator_width, char *out, size_t capacity, size_t *written,
    uint32_t *remaining, bool *limited)
    SHELL_NONNULL(1, 2, 3, 4, 9, 11, 12, 13);
bool shell_reached_positional_join_selected_bound(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner,
    shell_flow_positional_frame_t frame, const char *separator,
    size_t separator_width, char *out, size_t capacity, size_t *written,
    uint32_t *remaining, bool *limited,
    shell_reached_positional_named_lookup_fn lookup, void *context)
    SHELL_NONNULL(1, 2, 3, 4, 9, 11, 12, 13);
/* Shared demand-owned named value lookup for command and effect policy.
 * The view and supplied CFG describe the same ordinary parent region.
 * A two-row cache avoids retaining a dense name-by-occurrence table. */
shell_word_scalar_binding_t shell_reached_named_binding(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule,
    shell_reached_positional_arguments_t *view, const char *name, size_t width,
    uint8_t owner, const char **value, size_t *length, uint32_t *remaining,
    bool *limited) SHELL_NONNULL(1, 2, 3, 4, 5, 6, 9, 10, 11, 12);
void shell_reached_positional_destroy(
    shell_reached_positional_arguments_t *view) SHELL_NONNULL(1);
const shell_dep_word_value_t *
shell_reached_positional_lookup(const shell_dep_node_t *node, uint32_t token,
                                void *context) SHELL_NONNULL(1, 3);

#endif
