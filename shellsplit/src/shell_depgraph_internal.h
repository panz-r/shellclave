#ifndef SHELL_DEPGRAPH_INTERNAL_H
#define SHELL_DEPGRAPH_INTERNAL_H

#include "shell_depgraph.h"
#include "shell_tokenizer.h"

#include "shell_arithmetic_internal.h"
#include "shell_expand_internal.h"
#include "shell_tokenizer_full_internal.h"

#include "shell_word_internal.h"

/* Bind one independently evaluated header expression to its immutable
 * actual source frame. A blank expression owns the full header span but
 * has no fabricated command occurrence or scalar read. */
bool shell_dep_arithmetic_for_phase_marker(
    const char *source, size_t length, size_t owner,
    shell_arithmetic_for_phase_t phase, uint32_t ordinal,
    shell_arithmetic_lookup_fn lookup, void *context,
    shell_sair_operation_t *op, shell_arithmetic_for_result_t *result)
    SHELL_NONNULL(1, 6, 8, 9);

/* Exact ordered lexical read inventory of an admitted arithmetic-for phase.
 * Old destinations of read-modify-write expressions are real reads; plain
 * assignments do not read their destination. Short-circuit forms are not
 * admitted by this inventory. Records borrow the original source bytes. */
bool shell_dep_arithmetic_for_phase_reads(const char *source, size_t length,
                                          size_t owner,
                                          shell_arithmetic_for_phase_t phase,
                                          uint32_t ordinal,
                                          shell_sair_operation_t *reads,
                                          unsigned capacity, unsigned *count)
    SHELL_NONNULL(1, 6, 8);

/* Bind the actual written decimal value to the exact source header field
 * and its ordered scalar assignment. A pure or blank phase cannot store. */
bool shell_dep_arithmetic_for_store_marker(
    const char *source, size_t length, const shell_sair_operation_t *phase,
    const shell_arithmetic_for_result_t *result, uint32_t assignment,
    const shell_dep_scalar_assignment_t *event, shell_sair_operation_t *out)
    SHELL_NONNULL(1, 3, 4, 6, 7);

/* Independent semantic replay checks the phase source, ordinal, truth and
 * actual write presence, plus every ordered source-owned read. No caller
 * state changes until all of these proofs agree. */
bool shell_dep_arithmetic_for_phase_replay(
    const char *source, size_t length, size_t owner,
    shell_arithmetic_for_phase_t role, uint32_t ordinal,
    shell_arithmetic_lookup_fn lookup, void *context,
    const shell_sair_operation_t *phase, const shell_sair_operation_t *reads,
    unsigned count, shell_arithmetic_for_result_t *result)
    SHELL_NONNULL(1, 6, 8, 11);

/* Publish only a completed body of the owned arithmetic-for activation.
 * The caller has independently proved the body status and transfer; the
 * header controller cannot substitute an expression truth for either. */
bool shell_dep_arithmetic_for_body_marker(
    const shell_loop_span_t *span, shell_arithmetic_for_control_t *control,
    shell_arithmetic_for_body_transfer_t transfer, uint16_t raw,
    uint32_t ordinal, shell_sair_operation_t *out) SHELL_NONNULL(1, 2, 6);
bool shell_dep_arithmetic_for_body_replay(
    const shell_loop_span_t *span, shell_arithmetic_for_control_t *control,
    shell_arithmetic_for_body_transfer_t transfer, uint16_t raw,
    uint32_t ordinal, const shell_sair_operation_t *op) SHELL_NONNULL(1, 2, 6);

/* Immutable source-borrowed inventory of one exact ordinary indexed-array
 * literal request. Keys are sorted actual defined indices, not a dense
 * cardinality. A duplicate literal key retains only its last source value.
 * This request does not establish a caller variable's array attributes. */
typedef struct {
  uint64_t key;
  uint32_t key_offset, key_length; /* UINT32_MAX means actual implicit index */
  uint32_t value_offset, value_length;
  char derived_key[20]; /* canonical bytes only for an implicit index */
} shell_dep_sparse_literal_entry_t;
typedef struct {
  const char *name;
  uint32_t name_length, count, source_length;
  shell_dep_sparse_literal_entry_t entries[SHELL_DEP_MAX_TOKENS];
} shell_dep_sparse_literal_array_t;
/* Implicit indices advance from the most recent assignment, not the
 * greatest defined key. Explicit and derived indices share one inventory. */
bool shell_dep_sparse_literal_array_parse(const char *source, size_t length,
                                          shell_dep_sparse_literal_array_t *out)
    SHELL_NONNULL(1, 3);

typedef enum {
  SHELL_DEP_SPARSE_VALUE_UNKNOWN,
  SHELL_DEP_SPARSE_VALUE_ABSENT,
  SHELL_DEP_SPARSE_VALUE_PRESENT
} shell_dep_sparse_value_state_t;
/* Lookup one actual nonnegative subscript in the same source-borrowed
 * literal inventory. Absence and a set empty value are distinct. A buffer
 * limit or mismatched source is unknown, never an absent element. */
shell_dep_sparse_value_state_t
shell_dep_sparse_literal_value(const char *source, size_t length,
                               const shell_dep_sparse_literal_array_t *array,
                               uint64_t key, char *bytes, size_t capacity,
                               size_t *written) SHELL_NONNULL(1, 3, 7);

/* Actual sorted key vector: each exact canonical decimal source key is
 * one field, including keys whose assigned element is empty. No dense
 * index range or cardinality-derived placeholder is materialized. */
bool shell_dep_sparse_literal_keys(
    const char *source, size_t length,
    const shell_dep_sparse_literal_array_t *array,
    shell_dep_word_value_t *fields, unsigned capacity, unsigned *count)
    SHELL_NONNULL(1, 3, 6);

typedef enum {
  SHELL_DEP_SPARSE_REFERENCE_ELEMENT,
  SHELL_DEP_SPARSE_REFERENCE_KEYS,
  SHELL_DEP_SPARSE_REFERENCE_COUNT
} shell_dep_sparse_reference_kind_t;
typedef struct {
  shell_dep_sparse_reference_kind_t kind;
  const char *name, *index_name;
  uint32_t name_length, index_name_length;
  uint64_t literal_index;
  bool negative_literal;
} shell_dep_sparse_reference_t;
/* Parse one exact braced indexed-array reference, not a string assembled
 * from parameter values. Only an ordinary scalar index name or canonical
 * signed decimal index is admitted (a negative index is relative to the
 * actual greatest populated key, not cardinality). Quoting belongs to the
 * caller. */
bool shell_dep_sparse_reference(const char *source, size_t length,
                                shell_dep_sparse_reference_t *out)
    SHELL_NONNULL(1, 3);

/* Evaluate a separately parsed reference against the actual immutable
 * indexed inventory. Cardinality and element selection are different
 * roles. The index lookup returns the incoming exact numeric scalar; a
 * failed lookup is not an implicit zero or an absent element. */
shell_dep_sparse_value_state_t shell_dep_sparse_literal_scalar_reference(
    const char *array_source, size_t array_length,
    const shell_dep_sparse_literal_array_t *array,
    const shell_dep_sparse_reference_t *reference,
    shell_arithmetic_lookup_fn lookup, void *context, char *bytes,
    size_t capacity, size_t *written) SHELL_NONNULL(1, 3, 4, 5, 9);

/* Bind one literal request to its source and ordinal, independently of
 * whether the caller has certified a mutable ordinary indexed target. */
bool shell_dep_sparse_array_marker(const char *source, size_t length,
                                   size_t offset, size_t width,
                                   uint32_t ordinal,
                                   shell_sair_operation_t *out,
                                   shell_dep_sparse_literal_array_t *array)
    SHELL_NONNULL(1, 6, 7);
bool shell_dep_sparse_array_marker_replay(
    const char *source, size_t length, uint32_t ordinal,
    const shell_sair_operation_t *op, shell_dep_sparse_literal_array_t *array)
    SHELL_NONNULL(1, 4, 5);

/* Exact arithmetic comparison against the actual array cardinality. No
 * textual replacement is made in the shell program and count is not a
 * dense subscript bound. Only a pure independently resolved numeric left
 * operand and the selected canonical array count on the right qualify. */
bool shell_dep_sparse_literal_count_condition(
    const char *source, size_t length,
    const shell_dep_sparse_literal_array_t *array,
    shell_arithmetic_lookup_fn lookup, void *context, bool *truth)
    SHELL_NONNULL(1, 3, 4, 6);

/* Exact first standalone literal array declaration span. The received
 * word scanner owns parentheses and quotes; a following command/pipeline
 * cannot be mistaken for part of the array or its successful completion. */
bool shell_dep_sparse_array_source_prefix(
    const char *source, size_t length, size_t *start, size_t *end, size_t *next,
    shell_dep_sparse_literal_array_t *array) SHELL_NONNULL(1, 3, 4, 5, 6);

/* The count selector is typed array evidence, not an ordinary scalar
 * read. Only actual pure numeric left-operand reads enter this inventory,
 * with their original absolute source coordinates. */
bool shell_dep_sparse_literal_count_reads(
    const char *source, size_t length, size_t offset, size_t width,
    const shell_dep_sparse_literal_array_t *array, uint32_t ordinal,
    shell_sair_operation_t *reads, unsigned capacity, unsigned *count)
    SHELL_NONNULL(1, 5, 7, 9);

/* The same source-owned phase marker may borrow a separately proved array
 * cardinality for its selected comparison, not a fabricated scalar. */
bool shell_dep_sparse_arithmetic_for_phase_marker(
    const char *source, size_t length, size_t owner,
    shell_arithmetic_for_phase_t phase, uint32_t ordinal,
    shell_arithmetic_lookup_fn lookup, void *context,
    shell_sair_operation_t *op, shell_arithmetic_for_result_t *result,
    const shell_dep_sparse_literal_array_t *array) SHELL_NONNULL(1, 6, 8, 9);

/* Exact selected array key from the actual incoming numeric scalar or
 * literal subscript. Presence is a property of the inventory, not inferred
 * from nonempty bytes or cardinality. */
bool shell_dep_sparse_literal_select_key(
    const shell_dep_sparse_literal_array_t *array,
    const shell_dep_sparse_reference_t *reference,
    shell_arithmetic_lookup_fn lookup, void *context, uint64_t *key,
    unsigned *entry, bool *present) SHELL_NONNULL(1, 2, 3, 5, 6, 7);
bool shell_dep_sparse_element_marker(
    const char *source, size_t length, size_t offset, size_t width,
    uint32_t ordinal, const shell_dep_sparse_literal_array_t *array,
    shell_arithmetic_lookup_fn lookup, void *context,
    shell_sair_operation_t *out) SHELL_NONNULL(1, 6, 7, 9);

/* Static ordinary -v destination and complete passive data-field grammar.
 * The bound variant borrows exact incoming bytes from the caller and uses
 * the same literal format replay as constant assignment/stdout. */
bool shell_dep_printf_passive_assignment_request(
    const shell_dep_graph_t *graph, uint32_t owner,
    shell_dep_printf_assignment_request_t *request) SHELL_NONNULL(1, 3);
/* Attached quote-protected dynamic -v request with a static data-only
 * format and passive fields. The borrowed name is the source scalar, not
 * the destination until a caller establishes its actual ordinary name. */
/* Exact implicit ordinary REPLY request, not any explicit target list. */
shell_dep_read_scalar_effect_t
shell_dep_read_implicit_reply_effect(const shell_dep_cmd_t *cmd)
    SHELL_NONNULL(1);
/* Actual complete static ordinary read destination occurrences. The
 * index borrows argv slots; no scalar value or raw outcome is inferred. */
typedef struct {
  uint16_t count;
  uint8_t tokens[SHELL_DEP_MAX_TOKENS];
  bool implicit;
} shell_dep_read_target_index_t;
bool shell_dep_read_static_target_index(const shell_dep_cmd_t *cmd,
                                        shell_dep_read_target_index_t *out)
    SHELL_NONNULL(1, 2);
/* An ordinary actual target selected after the first named target. */
bool shell_dep_read_later_target(const shell_dep_cmd_t *cmd, const char *name,
                                 size_t width) SHELL_NONNULL(1, 2);

/* One bounded exact record from an independently established literal
 * byte stream. The caller owns the stream identity and its current offset.
 * Success advances exactly the consumed input, including a terminating
 * delimiter or discarded escape bytes; EOF is a completed failed read,
 * not an unsupported transfer. No file or descriptor claim is made. */
typedef struct {
  size_t next, length;
  bool terminated;
} shell_dep_literal_read_step_t;
bool shell_dep_literal_read_step(const char *input, size_t length,
                                 size_t offset, uint8_t delimiter, bool raw,
                                 char *bytes, size_t capacity,
                                 shell_dep_literal_read_step_t *out)
    SHELL_NONNULL(1, 6, 8);

/* Selected exact read record framing, including an independently
 * established character mode and optional positive or zero -n/-N count.
 * A zero count succeeds without consuming a byte. A count-limited
 * failure at EOF still retains the complete assigned partial value. */
typedef struct {
  uint32_t count;
  uint8_t delimiter, character_mode;
  bool raw, count_selected, ignore_delimiter;
} shell_dep_literal_read_request_t;
bool shell_dep_literal_read_counted_step(
    const char *input, size_t length, size_t offset,
    const shell_dep_literal_read_request_t *request, char *bytes,
    size_t capacity, shell_dep_literal_read_step_t *out)
    SHELL_NONNULL(1, 4, 5, 7);

/* Project a consumed record into the actual selected target occurrences,
 * without copying its payload per field. The supplied IFS bytes and target
 * inventory must be independently established; implicit REPLY is unsplit.
 * On failure neither the cursor witness nor the field result is changed. */
bool shell_dep_literal_read_fields_step(
    const char *input, size_t length, size_t offset, uint8_t delimiter,
    bool raw, const char *ifs, size_t ifs_length,
    const shell_dep_read_target_index_t *targets,
    shell_dep_literal_read_step_t *step, shell_dep_read_literal_fields_t *out)
    SHELL_NONNULL(1, 6, 8, 9, 10);

/* Decode the literal option prefix of a direct read on a separately
 * established default-input stream. The caller has already selected the
 * option words and ordinary target list. Explicit descriptor selection
 * is not a default-stream proof. Reuses the graph read framing grammar. */
bool shell_dep_literal_read_request_decode(
    const char *const *words, const uint32_t *lengths, unsigned count,
    uint8_t character_mode, shell_dep_literal_read_request_t *out)
    SHELL_NONNULL(1, 2, 5);

/* The bounded immutable byte stream of an independently owned literal
 * inline input. The existing document visitor owns here-string final LF,
 * here-document tab stripping and quote semantics. This is a byte
 * materialization only, not a proof of open/delivery or cursor ownership. */
bool shell_dep_literal_stream_materialize(const shell_dep_doc_t *doc,
                                          char *bytes, size_t capacity,
                                          size_t *written)
    SHELL_NONNULL(1, 2, 4);

/* Exact trailing compound here-string extent for the default-input
 * finite-stream lane. This lexical witness owns only the operand, and
 * refuses additional redirects, pipelines, background and list connectors
 * that would change the scope. It does not admit a compound yet. */
typedef struct {
  size_t operator_start, operand_start, operand_end;
} shell_dep_literal_stream_source_t;
bool shell_dep_literal_stream_source(const char *source, size_t length,
                                     size_t compound_end,
                                     shell_dep_literal_stream_source_t *out)
    SHELL_NONNULL(1, 4);

/* Source-owned direct read request for the finite-stream lowering lane.
 * The initial lane requires an explicit empty temporary IFS and one
 * ordinary literal target or implicit REPLY. No redirect, wrapper, option
 * expansion, descriptor selection or assignment is inferred here. */
typedef struct {
  shell_dep_literal_read_request_t framing;
  const char *target;
  size_t target_length;
  unsigned target_token;
  bool implicit;
} shell_dep_literal_read_guard_request_t;
bool shell_dep_literal_read_guard_request(
    const char *source, size_t length, uint8_t character_mode,
    shell_dep_literal_read_guard_request_t *out) SHELL_NONNULL(1, 4);

/* Field projection of the same selected counted frame. Exact-count
 * read (-N) bypasses IFS rather than pretending its separator is empty
 * globally. More than one explicit target is not admitted on that lane
 * until its actual assignment semantics are independently established. */
bool shell_dep_literal_read_counted_fields_step(
    const char *input, size_t length, size_t offset,
    const shell_dep_literal_read_request_t *request, const char *ifs,
    size_t ifs_length, const shell_dep_read_target_index_t *targets,
    shell_dep_literal_read_step_t *step, shell_dep_read_literal_fields_t *out)
    SHELL_NONNULL(1, 4, 5, 7, 8, 9);

/* Actual source-certified ordinary getopts destination, not parser
 * freshness, a successful scan, OPTARG, or the special OPTIND cursor. */
bool shell_dep_getopts_ordinary_target(const shell_dep_cmd_t *cmd,
                                       const char **name, size_t *width)
    SHELL_NONNULL(1, 2, 3);
/* Actual data-word position (zero-based) and next option-byte offset
 * (one-based after the hyphen). This is not a source token or OPTIND
 * assignment. A caller must separately establish the real parser frame. */
typedef struct {
  uint8_t argument;
  uint16_t offset;
} shell_dep_getopts_cursor_t;

/* One selected scan result under an independently proved fresh cursor.
 * A bounded complete argument can be retained; presence and length remain
 * independent of exact bytes for an opaque or larger actual OPTARG role. The
 * raw return remains independent of setup. */
typedef struct {
  shell_dep_printf_assignment_request_t target;
  shell_dep_getopts_cursor_t next;
  unsigned char option;
  uint8_t raw_return;
  bool optarg_present, optarg_length_known, optarg_bytes_known;
  char optarg_bytes[256];
  size_t optarg_length;
} shell_dep_getopts_fresh_result_t;
/* A literal nonnegative shift amount; successful shift consumes exactly
 * this many positions, while a failed request leaves the vector intact. */
bool shell_dep_literal_positional_shift(const shell_dep_cmd_t *cmd,
                                        unsigned *count) SHELL_NONNULL(1, 2);
/* A successful explicit set -- may also forward whole protected positional
 * lists. fixed counts scalar fields, vectors counts independently forwarded
 * whole "$@" occurrences; slices counts bounded vector slices and affixed
 * vector words. Actual incoming count is a separate CFG fact. */
/* Indexed positional character counts are not ordinary named bindings. */
/* Compare an independently certified length count in the guard's units. */
uint8_t
shell_dep_scalar_length_range_return(const shell_dep_scalar_length_test_t *test,
                                     uint64_t lower, uint64_t upper)
    SHELL_NONNULL(1);
uint8_t
shell_dep_scalar_length_count_return(const shell_dep_scalar_length_test_t *test,
                                     uint64_t count) SHELL_NONNULL(1);
typedef struct {
  unsigned index;
  const char *literal;
  size_t literal_length;
  bool equal_on_success;
} shell_dep_positional_string_test_t;
typedef struct {
  const char *name;
  size_t name_length;
  unsigned index;
  bool positional_left, equal_on_success;
} shell_dep_mixed_scalar_pair_t;
/* Actual named/positional string equality, never a conditional pattern. */
bool shell_dep_mixed_scalar_string_pair(const shell_dep_cmd_t *cmd,
                                        shell_dep_mixed_scalar_pair_t *out)
    SHELL_NONNULL(1, 2);
/* Only empty/nonempty and literal comparison, never pattern matching. */
bool shell_dep_mixed_scalar_numeric_pair(const shell_dep_cmd_t *cmd,
                                         shell_dep_scalar_numeric_test_t *out,
                                         unsigned *index)
    SHELL_NONNULL(1, 2, 3);
bool shell_dep_positional_numeric_pair(const shell_dep_cmd_t *cmd,
                                       shell_dep_scalar_numeric_test_t *out,
                                       unsigned indices[2])
    SHELL_NONNULL(1, 2, 3);
uint8_t shell_dep_bound_positional_numeric_pair_return(
    const shell_dep_scalar_numeric_test_t *test, const char *left,
    size_t left_length, const char *right, size_t right_length)
    SHELL_NONNULL(1, 2, 4);
bool shell_dep_positional_numeric_test(const shell_dep_cmd_t *cmd,
                                       shell_dep_scalar_numeric_test_t *out,
                                       unsigned *index) SHELL_NONNULL(1, 2, 3);
bool shell_dep_positional_string_pair(const shell_dep_cmd_t *cmd,
                                      unsigned indices[2],
                                      bool *equal_on_success)
    SHELL_NONNULL(1, 2, 3);
bool shell_dep_positional_string_test(const shell_dep_cmd_t *cmd,
                                      shell_dep_positional_string_test_t *out)
    SHELL_NONNULL(1, 2);
bool shell_dep_positional_presence_test(const shell_dep_cmd_t *cmd,
                                        unsigned *index, bool *set_on_success)
    SHELL_NONNULL(1, 2, 3);
bool shell_dep_positional_length_pair(const shell_dep_cmd_t *cmd,
                                      shell_dep_scalar_length_test_t *out,
                                      unsigned indices[2])
    SHELL_NONNULL(1, 2, 3);
bool shell_dep_positional_length_pair_outcomes(
    const shell_dep_scalar_length_test_t *test, const char *left, size_t ln,
    const char *right, size_t rn, shell_dep_scalar_length_outcomes_t *out)
    SHELL_NONNULL(1, 2, 4, 6);
bool shell_dep_positional_length_test(const shell_dep_cmd_t *cmd,
                                      shell_dep_scalar_length_test_t *out,
                                      unsigned *index) SHELL_NONNULL(1, 2, 3);
bool shell_dep_positional_set_shape(const shell_dep_cmd_t *cmd, unsigned *fixed,
                                    unsigned *vectors, unsigned *slices)
    SHELL_NONNULL(1, 2, 3, 4);

/* Exact literal positional replacement, with the first actual data
 * occurrence (possibly equal to token_count for an empty vector).
 * Scope/reachability and cursor freshness are separate caller proofs. */
bool shell_dep_literal_positional_set(const shell_dep_cmd_t *cmd,
                                      unsigned *first) SHELL_NONNULL(1, 2);
bool shell_dep_getopts_fresh_positional_result(
    const shell_dep_cmd_t *cmd, const shell_dep_cmd_t *setter, unsigned skipped,
    shell_dep_getopts_fresh_result_t *out) SHELL_NONNULL(1, 2, 4);

/* Explicit post-destination argv with whole protected positional splices
 * and independently single-field data. Fixed and vector contributions
 * never stand in for the actual reached count. */
bool shell_dep_getopts_explicit_vector_data(const shell_dep_cmd_t *cmd,
                                            unsigned *first, unsigned *fixed,
                                            unsigned *vectors)
    SHELL_NONNULL(1, 2, 3, 4);

/* An independent actual positional count establishes each logical field's
 * existence even if its value cannot be decoded. A selected read reports
 * exact bytes only; it never creates fake source syntax or a fake argument. */
typedef bool (*shell_dep_getopts_data_read_fn)(unsigned index, char *bytes,
                                               size_t capacity, size_t *written,
                                               void *context);
/* read_optstring supplies a dynamic option string. Pass NULL for a literal
 * option string decoded directly from cmd. */
bool shell_dep_getopts_reached_result_at(
    const shell_dep_cmd_t *cmd, unsigned count,
    shell_dep_getopts_data_read_fn read,
    shell_dep_getopts_data_read_fn read_optstring, void *context,
    shell_dep_getopts_cursor_t cursor, shell_dep_getopts_fresh_result_t *out)
    SHELL_NONNULL(1, 3, 7);

/* Exact cursor for a separately owned parser activation. Reset does
 * not claim any data until a reached getopts binds an immutable actual
 * vector identity. A failed parse step can still advance an end marker.
 * Unsupported transfer leaves both cursor and output unchanged. As above,
 * optstring may be NULL for a literal option string. */
typedef struct {
  shell_dep_getopts_cursor_t next;
  const void *data_identity;
  bool known;
} shell_dep_getopts_activation_cursor_t;
void shell_dep_getopts_activation_reset(
    shell_dep_getopts_activation_cursor_t *cursor) SHELL_NONNULL(1);
bool shell_dep_getopts_activation_step(
    shell_dep_getopts_activation_cursor_t *cursor, const void *identity,
    const shell_dep_cmd_t *cmd, unsigned count,
    shell_dep_getopts_data_read_fn read,
    shell_dep_getopts_data_read_fn optstring, void *context,
    shell_dep_getopts_fresh_result_t *out) SHELL_NONNULL(1, 2, 3, 5, 8);

/* Explicit local OPTIND=1 owns both the displayed argument index and
 * the hidden byte offset. Save once for the owning activation; repeated
 * local reset in that same activation must not overwrite the caller delta.
 * OPTARG and the ordinary destination are distinct bindings, not restored
 * as a side effect of leaving this cursor scope. */
typedef struct {
  shell_dep_getopts_activation_cursor_t saved;
  bool active;
} shell_dep_getopts_activation_scope_t;
void shell_dep_getopts_activation_local_reset(
    shell_dep_getopts_activation_cursor_t *cursor,
    shell_dep_getopts_activation_scope_t *scope) SHELL_NONNULL(1, 2);
bool shell_dep_getopts_activation_local_restore(
    shell_dep_getopts_activation_cursor_t *cursor,
    shell_dep_getopts_activation_scope_t *scope) SHELL_NONNULL(1, 2);
/* A different actual vector may be selected at an argument boundary;
 * the hidden cluster offset never transfers to unrelated bytes. A new
 * shorter exact vector corrects a boundary cursor to its actual end. */
bool shell_dep_getopts_activation_boundary_rebind(
    shell_dep_getopts_activation_cursor_t *cursor, const void *identity,
    unsigned count) SHELL_NONNULL(1, 2);
bool shell_dep_getopts_activation_index(
    const shell_dep_getopts_activation_cursor_t *cursor, unsigned *optind)
    SHELL_NONNULL(1, 2);

/* The direct source-owned parent getopts request, evaluated over the
 * supplied actual positional frame. The caller still owns lexical
 * reachability, activation, readonly and status/assignment publication.
 * This narrower request neither creates a command node nor admits
 * explicit operand data or an isolated invocation. */
bool shell_dep_getopts_activation_source_step(
    shell_dep_getopts_activation_cursor_t *cursor, const void *identity,
    const char *source, size_t length, unsigned count,
    shell_dep_getopts_data_read_fn read,
    shell_dep_getopts_data_read_fn optstring, void *context,
    shell_dep_getopts_fresh_result_t *out) SHELL_NONNULL(1, 2, 3, 6, 7, 9);

/* One complete selected parser transfer, projected into its distinct
 * ordinary destination, OPTARG binding (unset differs from empty),
 * displayed OPTIND and raw status. Bytes borrow the reached result.
 * An opaque OPTARG is not an exact scalar assignment witness. */
typedef struct {
  const char *target, *optarg;
  size_t target_length, optarg_length;
  unsigned optind;
  unsigned char option;
  uint16_t raw_status;
  bool optarg_present;
} shell_dep_getopts_assignment_projection_t;
bool shell_dep_getopts_assignment_projection(
    const shell_dep_getopts_activation_cursor_t *cursor,
    const shell_dep_getopts_fresh_result_t *result,
    shell_dep_getopts_assignment_projection_t *out) SHELL_NONNULL(1, 2, 3);

/* Borrow one actual immutable positional frame without materializing
 * another argv. Exact selected fields are copied only on demand; an
 * opaque field retains its cardinality but supplies no invented bytes.
 * The caller owns the source request, cursor scope and frame identity. */
bool shell_dep_getopts_actual_vector_step(
    shell_dep_getopts_activation_cursor_t *cursor, const void *identity,
    const char *source, size_t length, const shell_dep_word_value_t *fields,
    unsigned count, shell_dep_getopts_fresh_result_t *out)
    SHELL_NONNULL(1, 2, 3, 7);

/* One separately selected actual optstring field from the same
 * reached source request. Its source token is certified independently
 * of the actual positional data cursor. The field is data, never new
 * option/target syntax. Opaque optstrings remain unsupported. */
bool shell_dep_getopts_actual_vector_bound_step(
    shell_dep_getopts_activation_cursor_t *cursor, const void *identity,
    const char *source, size_t length, const shell_dep_word_value_t *fields,
    unsigned count, unsigned optstring_token,
    const shell_dep_word_value_t *optstring,
    shell_dep_getopts_fresh_result_t *out) SHELL_NONNULL(1, 2, 3, 9);

/* Source and activation ownership of a localized parser cursor. The
 * first actual direct local OPTIND=1 owns the saved caller state; another
 * direct reset in that activation does not replace the first source
 * witness. Restoring has no command-status effect. This is a semantic
 * witness, not source admission. */
typedef struct {
  shell_dep_getopts_activation_scope_t scope;
  size_t owner, reset_offset, reset_length;
} shell_dep_getopts_source_scope_t;
bool shell_dep_getopts_source_local_reset(
    shell_dep_getopts_activation_cursor_t *cursor,
    shell_dep_getopts_source_scope_t *scope, const char *source,
    size_t source_length, size_t owner, size_t offset, size_t length)
    SHELL_NONNULL(1, 2, 3);
bool shell_dep_getopts_source_local_restore(
    shell_dep_getopts_activation_cursor_t *cursor,
    shell_dep_getopts_source_scope_t *scope, size_t owner, size_t offset,
    size_t length) SHELL_NONNULL(1, 2);

/* Build and independently replay the exact source-owned local parser
 * state marker. Owner is the actual activation's definition coordinate;
 * the owning ordinal is supplied by its caller. No graph admission is
 * implied by a successful marker check. */
bool shell_dep_getopts_scope_marker(
    shell_dep_getopts_activation_cursor_t *cursor,
    shell_dep_getopts_source_scope_t *scope, const char *source,
    size_t source_length, shell_sair_operation_kind_t kind, uint32_t ordinal,
    size_t owner, size_t offset, size_t length, shell_sair_operation_t *out)
    SHELL_NONNULL(1, 2, 3, 10);
bool shell_dep_getopts_scope_marker_replay(
    shell_dep_getopts_activation_cursor_t *cursor,
    shell_dep_getopts_source_scope_t *scope, const char *source,
    size_t source_length, uint32_t ordinal, size_t owner,
    const shell_sair_operation_t *op) SHELL_NONNULL(1, 2, 3, 7);

/* Exact step marker for a reached parent command. Output OPTARG bytes
 * borrow the separately supplied result; the caller owns result storage
 * and independently publishes the option and raw status. Replay checks
 * the actual frame, cursor advance, complete OPTARG and raw command byte
 * before changing the cursor. */
/* An independently resolved optstring may supply the already selected
 * source role, never new options, target or parser data. */
bool shell_dep_getopts_bound_step_marker(
    shell_dep_getopts_activation_cursor_t *cursor, const void *identity,
    const char *source, size_t source_length, size_t offset, size_t length,
    const shell_dep_word_value_t *fields, unsigned count,
    unsigned optstring_token, const shell_dep_word_value_t *optstring,
    uint32_t ordinal, shell_sair_operation_t *out,
    shell_dep_getopts_fresh_result_t *result) SHELL_NONNULL(1, 2, 3, 12, 13);
bool shell_dep_getopts_bound_step_marker_replay(
    shell_dep_getopts_activation_cursor_t *cursor, const void *identity,
    const char *source, size_t source_length,
    const shell_dep_word_value_t *fields, unsigned count,
    unsigned optstring_token, const shell_dep_word_value_t *optstring,
    uint32_t ordinal, uint16_t raw_status, const shell_sair_operation_t *op,
    shell_dep_getopts_fresh_result_t *result) SHELL_NONNULL(1, 2, 3, 11, 12);
bool shell_dep_getopts_step_marker(
    shell_dep_getopts_activation_cursor_t *cursor, const void *identity,
    const char *source, size_t source_length, size_t offset, size_t length,
    const shell_dep_word_value_t *fields, unsigned count, uint32_t ordinal,
    shell_sair_operation_t *out, shell_dep_getopts_fresh_result_t *result)
    SHELL_NONNULL(1, 2, 3, 10, 11);
bool shell_dep_getopts_step_marker_replay(
    shell_dep_getopts_activation_cursor_t *cursor, const void *identity,
    const char *source, size_t source_length,
    const shell_dep_word_value_t *fields, unsigned count, uint32_t ordinal,
    uint16_t raw_status, const shell_sair_operation_t *op,
    shell_dep_getopts_fresh_result_t *result) SHELL_NONNULL(1, 2, 3, 9, 10);

typedef enum {
  SHELL_GETOPTS_STORE_OPTION = 1,
  SHELL_GETOPTS_STORE_OPTARG = 2
} shell_dep_getopts_store_role_t;
/* Check one assignment against the already independently replayed step and
 * its selected actual value. Source, ordinal and assignment identity
 * must all agree. An unset OPTARG is a NULL exact binding, not empty. */
bool shell_dep_getopts_store_marker(
    const shell_sair_operation_t *step,
    const shell_dep_getopts_assignment_projection_t *assigned,
    shell_dep_getopts_store_role_t role, uint32_t assignment,
    const shell_dep_scalar_assignment_t *event, shell_sair_operation_t *out)
    SHELL_NONNULL(1, 2, 5, 6);
bool shell_dep_getopts_store_marker_matches(
    const shell_sair_operation_t *step,
    const shell_dep_getopts_assignment_projection_t *assigned,
    shell_dep_getopts_store_role_t role, uint32_t assignment,
    const shell_dep_scalar_assignment_t *event,
    const shell_sair_operation_t *op) SHELL_NONNULL(1, 2, 5, 6);

/* Direct parent getopts with a nonempty independently certified literal
 * explicit data vector. The immutable source span is the cursor data
 * identity; only selected argument words are decoded on demand.
 * A changed source occurrence or dynamic data cannot inherit this cursor. */
bool shell_dep_getopts_explicit_literal_step(
    shell_dep_getopts_activation_cursor_t *cursor, const char *source,
    size_t length, shell_dep_getopts_fresh_result_t *out)
    SHELL_NONNULL(1, 2, 4);

/* A bounded actual literal option-parser batch view. It borrows the
 * optstring and actual data fields, independently of destination spelling,
 * parser cursor, and raw return. NULL data means no published view. */
typedef struct {
  const shell_dep_cmd_t *head, *data;
  uint8_t optstring, first, count, form;
} shell_dep_getopts_literal_batch_t;

bool shell_dep_getopts_literal_batch(const shell_dep_cmd_t *cmd,
                                     const shell_dep_cmd_t *setter,
                                     unsigned skipped,
                                     shell_dep_getopts_literal_batch_t *out,
                                     uint32_t *remaining, bool *limited)
    SHELL_NONNULL(1, 4, 5, 6);
/* Compare exactly the already traversed portion of two literal data
 * frames. At a new argument boundary the unvisited suffix may differ;
 * inside a cluster the actual current word must also agree. */
bool shell_dep_getopts_literal_cursor_compatible(
    const shell_dep_getopts_literal_batch_t *previous,
    const shell_dep_getopts_literal_batch_t *next,
    shell_dep_getopts_cursor_t cursor, uint32_t *remaining, bool *limited)
    SHELL_NONNULL(1, 2, 4, 5);

/* Cursor continuity depends on the actual data vector, not on the
 * optstring used to interpret the next selected byte. */
bool shell_dep_getopts_literal_data_same(
    const shell_dep_getopts_literal_batch_t *left,
    const shell_dep_getopts_literal_batch_t *right, uint32_t *remaining,
    bool *limited) SHELL_NONNULL(1, 2, 3, 4);
bool shell_dep_getopts_literal_batch_same(
    const shell_dep_getopts_literal_batch_t *left,
    const shell_dep_getopts_literal_batch_t *right, uint32_t *remaining,
    bool *limited) SHELL_NONNULL(1, 2, 3, 4);

/* One exact literal parser step at a separately certified data cursor.
 * NULL setter selects explicit argv; otherwise setter/skipped name the
 * actual positional frame. This API never discovers cursor freshness. */
bool shell_dep_getopts_literal_result_at(const shell_dep_cmd_t *cmd,
                                         const shell_dep_cmd_t *setter,
                                         unsigned skipped,
                                         shell_dep_getopts_cursor_t cursor,
                                         shell_dep_getopts_fresh_result_t *out)
    SHELL_NONNULL(1, 5);

bool shell_dep_getopts_fresh_literal_result(
    const shell_dep_cmd_t *cmd, shell_dep_getopts_fresh_result_t *out)
    SHELL_NONNULL(1, 2);
bool shell_dep_getopts_fresh_bound_result(
    const shell_dep_cmd_t *cmd, shell_dep_getopts_fresh_result_t *out,
    shell_word_scalar_binding_lookup_fn binding, void *context,
    shell_dep_entry_character_mode_t characters) SHELL_NONNULL(1, 2, 3);

bool shell_dep_printf_dynamic_assignment_source(
    const shell_dep_graph_t *graph, uint32_t owner,
    shell_dep_printf_scalar_ref_t *source) SHELL_NONNULL(1, 3);

/* A known dynamic request may be a pure %s copy. The source below is
 * its data field, never the parameter choosing the destination name. */
/* Plain unmodified %s cycles with non-escaping literal format bytes and
 * passive quoted named fragments. Every actual data field is used; none
 * can terminate output or become a format. Return zero for unproved shape
 * or a source-reference census exceeding its bounded capacity. */
size_t shell_dep_printf_plain_data_references(
    const shell_dep_graph_t *graph, uint32_t owner,
    shell_dep_printf_scalar_ref_t out[SHELL_DEP_PRINTF_MAX_SCALARS])
    SHELL_NONNULL(1, 3);

bool shell_dep_printf_dynamic_copy_source(const shell_dep_graph_t *graph,
                                          uint32_t owner,
                                          shell_dep_printf_scalar_ref_t *source)
    SHELL_NONNULL(1, 3);

bool shell_dep_printf_resolved_dynamic_assignment_request(
    const shell_dep_graph_t *graph, uint32_t owner,
    shell_dep_printf_assignment_request_t *request,
    shell_word_scalar_lookup_fn lookup, void *context) SHELL_NONNULL(1, 3, 4);

bool shell_dep_printf_bound_assignment_bytes(
    const shell_dep_graph_t *graph, uint32_t owner,
    shell_dep_printf_assignment_request_t *request, char *bytes,
    size_t capacity, size_t *length, shell_word_scalar_lookup_fn lookup,
    void *context) SHELL_NONNULL(1, 3, 4, 6, 7);

/* Report provisional raw named contributors of an actual emitted bare %s
 * operand. A null reference set denotes bounded census overflow. Callers
 * may publish the observations only after the complete rendering passes. */
typedef void (*shell_dep_printf_field_contributors_fn)(
    uint32_t token, const shell_word_reference_set_t *refs, void *context);
bool shell_dep_printf_bound_assignment_bytes_with_contributors(
    const shell_dep_graph_t *graph, uint32_t owner,
    shell_dep_printf_assignment_request_t *request, char *bytes,
    size_t capacity, size_t *length, shell_word_scalar_lookup_fn lookup,
    void *context, shell_dep_printf_field_contributors_fn contributors,
    void *contributor_context) SHELL_NONNULL(1, 3, 4, 6, 7);

/* Typed incoming binding variant: the selected data fallback may know
 * an ordinary source is unset without mistaking it for set empty bytes. */
bool shell_dep_printf_bound_assignment_binding_bytes(
    const shell_dep_graph_t *graph, uint32_t owner,
    shell_dep_printf_assignment_request_t *request, char *bytes,
    size_t capacity, size_t *length,
    shell_word_scalar_binding_lookup_fn binding, void *context,
    shell_dep_printf_field_contributors_fn contributors,
    void *contributor_context) SHELL_NONNULL(1, 3, 4, 6, 7);

/* Passive source read incidence in a certified export assignment. */
bool shell_dep_env_reads_scalar(const shell_dep_cmd_t *cmd, const char *name,
                                size_t length) SHELL_NONNULL(1, 2);

typedef struct {
  shell_dep_word_value_t word;
  size_t source_start, source_end;
} shell_dep_for_binding_t;

#define DEP_EXECUTION_EVENT_CAPACITY (SHELL_MAX_GROUPS + SHELL_MAX_SUBCOMMANDS)
#define DEP_FOR_ITERATION_LIMIT 16
#define DEP_SCRIPT_UNROLL_LIMIT 64

typedef struct {
  uint32_t owner, start;
} dep_ordered_owner_t;

typedef struct {
  const char *name;
  size_t name_length;
  const shell_dep_for_binding_t *bindings;
  size_t binding_count;
  size_t body_start, body_length;
  shell_parse_result_t body;
  /* Body execution order is shared by all iterations. A lexical owner is
   * a group index or SHELL_MAX_GROUPS plus the owning command range index. */
  dep_ordered_owner_t events[DEP_EXECUTION_EVENT_CAPACITY];
  uint32_t previous[DEP_EXECUTION_EVENT_CAPACITY];
  uint16_t connector[DEP_EXECUTION_EVENT_CAPACITY];
  uint32_t event_count;
} shell_dep_for_plan_t;

typedef struct {
  uint32_t id, previous;
  uint32_t owner;
  uint16_t connector;
  size_t source_start;
} shell_dep_for_event_t;

/* Address one occurrence without expanding the body table. Iteration and
 * event are valid indices in a successful plan. IDs belong to this loop.
 * previous identifies the same-scope predecessor in this iteration, or
 * UINT32_MAX when there is none. The source position still indexes the
 * original script. Compound entries and simple commands keep their distinct
 * lexical owners. */
shell_dep_for_event_t shell_dep_for_event_at(const shell_dep_for_plan_t *plan,
                                             size_t iteration, uint32_t event)
    SHELL_NONNULL(1);

struct shell_analysis_argument;
typedef struct {
  const struct shell_analysis_argument *entries;
  size_t count;
} shell_analysis_argument_view_t;

typedef struct {
  shell_analysis_argument_view_t view;
  shell_dep_word_resolver_t resolver;
  /* Only the lowered, independently proved pure predicate may retain its
   * data-role grammar instead of reinterpreting unknown argv bytes. */
  bool preserve_test_grammar;
  /* Only the lowered, independently qualified printf store can supply a
   * resolved separate destination role. It borrows the actual word view. */
  const char *printf_target;
  size_t printf_target_length;
  const char *source_end;
  const void *arithmetic_view;
  bool arithmetic_store;
  const char *arithmetic_source;
  size_t arithmetic_source_length;
} shell_dep_for_arguments_t;

/* Use a word's original source pointer to find its occurrence-local value.
 * NULL denotes a word with no value supplied by lowering. An abstract value
 * has one field but no resolved bytes or netargv; never decode it as empty. */
const shell_dep_word_value_t *
shell_analysis_argument_lookup(const shell_analysis_argument_view_t *view,
                               const char *word) SHELL_NONNULL(1, 2);

/* Check the actual argument records before rendering an exact sequence. */
typedef struct {
  const char *source;
  size_t length;
  shell_analysis_argument_view_t arguments;
  /* Pre-negation truth, only supplied for abstract predicate segments. */
  shell_conditional_truth_t predicate_truth;
} shell_analysis_segment_t;

/* Shell analysis IR (SAIR): ordered command segments and their concrete or
 * abstract arguments after source lowering, for subsequent static analysis. The
 * bounded-loop and literal-if lowering supplies these segments to graph
 * construction and retains them for policy and anomaly analysis. */
typedef struct shell_analysis_ir {
  size_t count;
  /* Whole-source features when the bounded fast range table was full. */
  uint32_t source_features;
  bool has_abstract_arguments;
  /* Same immutable ordered sequence published by the graph. Command segments
   * retain their existing one-based ordinal contract. */
  const shell_sair_operation_t *operations;
  size_t operation_count;
  /* A nonzero graph node execution_ordinal indexes this array, one-based. */
  shell_analysis_segment_t segments[DEP_SCRIPT_UNROLL_LIMIT];
} shell_analysis_ir_t;

/* Borrow proven argument values from the analysis that built the graph.
 * A lowered command must use its occurrence's view: different occurrences
 * can share source pointers. No view is available for a bare retained graph.
 * The command and token index belong to the same analysis. */
typedef struct {
  const shell_expand_cache_t *cache;
  const shell_analysis_ir_t *ir;
  /* Optional evaluation-owned exact values discovered after lowering.
   * The original supplied concrete record always wins. The overlay borrows
   * the same occurrence and must retain returned records until evaluation
   * completes; it never invents pathname or literal source provenance. */
  const shell_dep_word_value_t *(*reached)(const shell_dep_node_t *node,
                                           uint32_t token, void *context);
  void *reached_context;
} shell_command_arguments_t;

static inline SHELL_NONNULL(1) const shell_dep_word_value_t
    *shell_command_argument_value(const shell_dep_node_t *node,
                                  const shell_command_arguments_t *arguments,
                                  uint32_t token) {
  if (!arguments)
    return NULL;
  const char *word = node->cmd.tokens[token];
  const shell_dep_word_value_t *value =
      node->execution_ordinal
          ? arguments->ir
                ? shell_analysis_argument_lookup(
                      &arguments->ir->segments[node->execution_ordinal - 1]
                           .arguments,
                      word)
                : NULL
      : arguments->cache ? shell_expand_lookup(arguments->cache, word)
                         : NULL;
  if ((!value || (!value->resolved && !value->abstract_kind)) &&
      arguments->reached) {
    const shell_dep_word_value_t *actual =
        arguments->reached(node, token, arguments->reached_context);
    if (actual)
      return actual;
  }
  return value;
}

/* With a successful exact-argv certificate for this invocation, resolve
 * an occurrence's field count from the argument view. A static word that
 * contributed no expansion record contributed exactly one field. This is
 * not an estimate for unresolved argv. Zero-field records stay zero. */
static inline size_t
shell_command_certified_field_count(const shell_dep_word_value_t *value) {
  return value && value->resolved ? value->count : 1u;
}

/* Forward index of the source token that owns a logical argv field. It
 * borrows the same occurrence's lowered words as the exact argv proof. */
typedef struct {
  const shell_dep_word_value_t *value;
  size_t first, end;
  uint32_t token;
} shell_command_field_cursor_t;

static inline shell_command_field_cursor_t shell_command_field_cursor(void) {
  /* argv[0] is the certified direct command head, not an operand. */
  const shell_command_field_cursor_t cursor = {NULL, 1u, 1u, 0u};
  return cursor;
}

typedef enum {
  SHELL_FIELD_EXHAUSTED = 0,
  SHELL_FIELD_FOUND,
  SHELL_FIELD_BUDGET,
} shell_command_field_seek_t;

/* The caller supplies an exact command frame with one direct head field.
 * Query nonzero field positions in nondecreasing order on the same node
 * and argument view. The optional argument view follows the same contract
 * as shell_command_argument_value. A non-NULL meter spends one unit per
 * advanced source token, not per logical field. On budget exhaustion the
 * cursor can resume at the same requested position. On success
 * [first,end) belongs to token. */
static inline SHELL_NONNULL(1, 4) shell_command_field_seek_t
    shell_command_seek_certified_field_metered(
        const shell_dep_node_t *node,
        const shell_command_arguments_t *arguments, size_t position,
        shell_command_field_cursor_t *cursor, uint32_t *remaining) {
  while (position >= cursor->end) {
    if (cursor->token + 1u >= node->cmd.token_count)
      return SHELL_FIELD_EXHAUSTED;
    if (remaining) {
      if (!*remaining)
        return SHELL_FIELD_BUDGET;
      --*remaining;
    }
    ++cursor->token;
    cursor->value =
        shell_command_argument_value(node, arguments, cursor->token);
    cursor->first = cursor->end;
    cursor->end += shell_command_certified_field_count(cursor->value);
  }
  return SHELL_FIELD_FOUND;
}

static inline SHELL_NONNULL(1, 4) bool shell_command_seek_certified_field(
    const shell_dep_node_t *node, const shell_command_arguments_t *arguments,
    size_t position, shell_command_field_cursor_t *cursor) {
  return shell_command_seek_certified_field_metered(
             node, arguments, position, cursor, NULL) == SHELL_FIELD_FOUND;
}

/* Return the first command offset for a candidate loop script, length for other
 * source, including empty input. This dispatch check does not admit syntax. */
size_t shell_analysis_loop_start(const char *source, size_t length)
    SHELL_NONNULL(1);

/* Prepare an occurrence-local argument resolver for a literal loop body
 * consisting of simple external commands or supported nonmutating builtins.
 * The caller establishes the iteration's ordinary scalar binding and any
 * default-IFS proof under the standard executor lookup contract. The prepared
 * body and source are unchanged. Normal graph admission still applies.
 * Values and entries borrow source-operation scratch, which outlives the graph.
 * Keep the result at its original address while the resolver is in use.
 * Requests refer to words in this body. Failure publishes no resolver. */
shell_dep_error_t shell_dep_for_prepare_arguments(
    const char *source, const shell_dep_for_plan_t *plan, size_t iteration,
    bool default_ifs, shell_dep_for_arguments_t *arguments)
    SHELL_NONNULL(1, 2, 5);

/* Prepare the assignments for a qualified explicit for-list span. Source and
 * span are the unchanged inputs and result of the strict span collector.
 * The caller owns an active source operation with scratch, and keeps source
 * and the returned scratch allocations alive until analysis completes. Body
 * offsets index the original body slice at source + body_start. Analyze the
 * body in binding order. The binding index identifies each occurrence of a
 * source command. The caller applies each assignment to its incoming shell
 * state, including its variable attributes, before interpreting that body.
 *
 * This step accepts literal lists and ordinary identifier spellings. A body
 * must be independently frameable (in particular, its heredoc data must be
 * inside the body). Nested loops are outside this subset. Preparation orders
 * the body once. It rejects iterations beyond DEP_FOR_ITERATION_LIMIT or
 * expanded body events beyond DEP_SCRIPT_UNROLL_LIMIT with
 * SHELL_DEP_EUNMODELED. Analysis of the resulting occurrences also draws from
 * the enclosing work budget. Failure leaves no usable plan. */
shell_dep_error_t shell_dep_for_prepare(const char *source,
                                        const shell_loop_span_t *span,
                                        shell_dep_for_plan_t *plan)
    SHELL_NONNULL(1, 2, 3);

struct dep_for_flow;
struct dep_route_journal;
struct dep_domain_collection;
typedef shell_dep_error_t (*dep_for_body_fn)(
    const shell_dep_for_plan_t *plan, size_t iteration,
    struct dep_for_flow *flow, const struct dep_domain_collection *pins,
    void *context);

/* Analyze each iteration of a prepared body for an ordinary assignable scalar.
 * The scheduler establishes the target's attributes on every reaching path and
 * handles compound setup and restoration. flow supplies the entry landing state
 * and receives the joined exit state. It has matching outcome masks for
 * descriptors and CWD. The body replaces both projections, keeps their masks
 * in agreement, and links pins as parents at collection points.
 * parent_pins may be NULL. The body receives context unchanged, including
 * NULL if it accepts it. On failure the flow remains intact and the caller
 * discards body output. Source offsets fit the graph's 32-bit representation.
 */
shell_dep_error_t
shell_dep_for_walk(const char *source, const shell_dep_for_plan_t *plan,
                   struct dep_for_flow *flow, struct dep_route_journal *journal,
                   const struct dep_domain_collection *parent_pins,
                   dep_for_body_fn body, void *context)
    SHELL_NONNULL(1, 2, 3, 4, 6);

/* The public supplied-fast parse contract also applies to this resolver path.
 * NULL fast requests direct parsing. NULL resolver leaves non-lowered words
 * unresolved. Optional unresolved_paths is writable for SHELL_DEP_MAX_NODES
 * bytes, outside the graph, workspace, resolver value entries and borrowed
 * payloads. It receives one boolean per retained graph node: an active pathname
 * expansion owned by that CMD/GROUP remained unresolved. Nested pathname
 * expansions retain their semantic owner even when a resolved containing word
 * or failed open removes the final byte-flow edge. Child joins and compaction
 * preserve these facts; unused entries are zero. Optional ir receives the
 * lowered segments on successful graph construction and is empty when no
 * lowering applies or construction fails. Its storage is distinct from the
 * other arguments. Its segments borrow the source and retained graph workspace.
 * Lowered words use their resolved values and bypass the application resolver.
 */
shell_dep_error_t shell_dep_graph_parse_with_fast_resolver(
    const char *cmd, size_t cmd_len, const char *initial_cwd,
    const shell_dep_limits_t *limits, const shell_parse_result_t *fast,
    shell_dep_graph_t *out, const shell_dep_word_resolver_t *resolver,
    uint8_t *unresolved_paths, shell_analysis_ir_t *ir) SHELL_NONNULL(1, 6);

/* Build a source-only graph and exact IR for anomaly rendering. opening
 * must be the offset below cmd_len returned by shell_analysis_loop_start
 * for this immutable source. The graph and IR borrow the source and retained
 * graph workspace under the same rules as the resolver path above. */
shell_dep_error_t
shell_dep_graph_parse_loop_ir(const char *cmd, size_t cmd_len, size_t opening,
                              const shell_dep_limits_t *limits,
                              shell_dep_graph_t *out, shell_analysis_ir_t *ir)
    SHELL_NONNULL(1, 4, 5, 6);

/* Entry-state graph construction and the corresponding exact IR share one
 * planner. Optional ir borrows the retained graph arena and is empty on
 * failure. All public entry-scalar preconditions apply. */
shell_dep_error_t shell_dep_graph_parse_abstract_entry_ir(
    const char *cmd, size_t cmd_len, const char *initial_cwd,
    const shell_dep_limits_t *limits, const shell_dep_entry_scalar_t *entry,
    size_t entry_count, shell_dep_graph_t *out, shell_analysis_ir_t *ir)
    SHELL_NONNULL(1, 7);

shell_dep_error_t shell_dep_graph_parse_entry_ir(
    const char *cmd, size_t cmd_len, const char *initial_cwd,
    const shell_dep_limits_t *limits, const shell_dep_entry_scalar_t *entry,
    size_t entry_count, shell_dep_graph_t *out, shell_analysis_ir_t *ir)
    SHELL_NONNULL(1, 7);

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

/* Compare FILE documents from this graph using the lexical classes used by
 * the launch publisher. Different original opens can be in one class;
 * unresolved aliases never prove equality or inequality. */
uint8_t shell_dep_launch_file_relation(const shell_dep_graph_t *graph,
                                       const shell_dep_doc_t *a,
                                       const shell_dep_doc_t *b)
    SHELL_NONNULL(1, 2, 3);

#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
bool shellsplit_test_composed_emission_contract(void);
bool shellsplit_test_loop_word_cache_cutoff_contract(void);
bool shellsplit_test_case_pattern_cutoff_contract(void);
bool shellsplit_test_guard_program_transactions(void);
bool shellsplit_test_cwd_cutoff_contract(void);
bool shellsplit_test_route_intern_cutoff_contract(void);
bool shellsplit_test_stream_inventory_cutoff_contract(void);
bool shellsplit_test_external_publication_order(void);
bool shellsplit_test_route_join_cutoff_contract(void);
bool shellsplit_test_preparation_cutoff_contract(void);
bool shellsplit_test_guard_domain_cutoff_contract(void);
bool shellsplit_test_capture_transaction_contract(void);
bool shellsplit_test_observation_transaction_contract(void);
/* Exercise descriptor and CWD analysis with a zero- or two-binding plan.
 * Workspace is exclusively borrowed as for the other route contracts below. */
bool shellsplit_test_for_flow_contract(void *workspace, const char *source,
                                       const shell_dep_for_plan_t *plan)
    SHELL_NONNULL(1, 2, 3);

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
bool shellsplit_test_weak_named_close_contract(void *workspace, unsigned test)
    SHELL_NONNULL(1);
bool shellsplit_test_live_alias_contract(void *workspace, unsigned test)
    SHELL_NONNULL(1);
bool shellsplit_test_private_reuse_contract(void *workspace, unsigned test)
    SHELL_NONNULL(1);
bool shellsplit_test_slot_restriction_contract(void *workspace, unsigned test)
    SHELL_NONNULL(1);
bool shellsplit_test_conditional_holder_contract(void *workspace, unsigned test)
    SHELL_NONNULL(1);
bool shellsplit_test_selector_reuse_contract(void *workspace, unsigned test)
    SHELL_NONNULL(1);
bool shellsplit_test_private_refinement_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_private_copy_contract(void *workspace) SHELL_NONNULL(1);
bool shellsplit_test_conditional_save_join_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_shared_guard_cleanup_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_allocation_rank_contract(void *workspace, unsigned test)
    SHELL_NONNULL(1);
bool shellsplit_test_indirect_retirement_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_named_scratch_copy_contract(void *workspace)
    SHELL_NONNULL(1);
bool shellsplit_test_scratch_copy_contract(void *workspace) SHELL_NONNULL(1);
bool shellsplit_test_weak_retire_contract(void *workspace) SHELL_NONNULL(1);
bool shellsplit_test_process_scratch_close_contract(void *workspace)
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
