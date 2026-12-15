#ifndef SHELL_PROCESSOR_INTERNAL_H
#define SHELL_PROCESSOR_INTERNAL_H

#include "shell_processor.h"
#include "shell_word_view_internal.h"

/* The actual shell word excludes operator-owned punctuation (notably the &
 * in <& and >&) and inline trivia. Completeness is lexical, not a claim that
 * the operand evaluates to a valid descriptor or pathname. In lexical mode,
 * start == end means no operand word has begun; a nonempty incomplete span
 * instead contains an unfinished word. Missing operands belong to the list
 * grammar, not expansion recovery. */
typedef struct {
  uint32_t start, end;
  bool complete;
  /* Operations still to be visited for this redirect, including this one. */
  unsigned remaining_operations;
} shell_redirect_word_t;

/* Visit a preframed redirect list using the processor's shared classifier.
 * lexical permits unresolved dynamic duplication operands, retained with
 * target_fd=NONE and their original operand span. Semantic consumers reject
 * those cases instead. visitor and context are required and live throughout.
 * Nonlexical callers supply complete, preframed operand words; only the
 * received-draft boundary diagnoses unfinished words here.
 * found distinguishes a redirect from ordinary following source. A resource
 * failure stops further callbacks and is returned in the processor status
 * domain. Earlier callbacks may already have run; discard their results if
 * the complete visit fails. */
typedef shell_process_status_t (*shell_redirect_visitor_t)(
    void *context, const shell_group_io_op_t *op,
    const shell_redirect_word_t *word);
shell_process_status_t
shell_process_visit_redirects(const char *input, uint32_t start, uint32_t end,
                              uint16_t group_index, bool lexical,
                              shell_redirect_visitor_t visitor, void *context,
                              bool *found) SHELL_NONNULL(1, 6, 7, 8);

/* Private borrowed-token view used by single-buffer netsequence producers.
 * The caller frees command/token arrays with shell_commands_free(); token
 * text borrows the immutable source. Every returned record is nonempty, with
 * all tokens inside its declared source span; compound tails do not create
 * separate structural records. Source and
 * output destinations are required; limits may be NULL for defaults. Only
 * max_group_io_ops applies here, to immediate-list group metadata. Borrowed
 * source spans are not returned strings: byte limits are enforced by the
 * producer that renders these records into owned output. */
shell_process_status_t
shell_processed_commands_parse(const char *command_line, size_t command_length,
                               const shell_process_limits_t *limits,
                               shell_command_t **commands, size_t *count)
    SHELL_NONNULL(1, 4, 5);

/* Ordered owned anomaly-analysis view of every supported executable simple
 * command plus each argv-less structural stage that still needs an explicit
 * anomaly boundary. The latter includes redirect-only commands and empty
 * Bash `time` pipelines, as well as arithmetic and conditional commands. Public
 * netsequence builders represent these stages with their anomaly-only empty
 * argv[0] sentinel, never as a policy subject. Nested command and process
 * substitutions precede their enclosing command; siblings retain source order.
 * This deterministic analysis order is intentionally not a runtime scheduling
 * claim for pipeline members. The entry boundary checks the complete root's
 * byte domain, syntax and supported semantics once; collection constructs
 * borrowed nested body records without revalidating their descendants. Resource
 * limits and allocation failures remain checked during construction. Source
 * storage stays immutable until return. The collector supplies at most
 * SHELL_MAX_SUBCOMMANDS entries. Renderers borrow this unchanged count and
 * the corresponding commands array. */
typedef struct {
  shell_command_t *commands;
  size_t count;
} shell_anomaly_stages_t;

shell_process_status_t
shell_anomaly_stages_parse(const char *command_line, size_t command_length,
                           const shell_process_limits_t *limits,
                           shell_anomaly_stages_t *stages) SHELL_NONNULL(1, 4);

/* Construct the same owned stages after complete semantic graph acceptance.
 * The caller has successfully constructed a nontruncated graph from exactly
 * these immutable source bytes, including contextual read-option validation.
 * No byte, grammar, or supported-semantics validation is repeated here.
 * Construction still checks resource limits and allocation failures. stages
 * must be empty; it remains empty on failure. Source stays alive and unchanged
 * until the stages are freed. This is not valid for a partial/error graph.
 * source_limits optionally borrows source scratch for this collection;
 * only its workspace fields apply, with the ordinary non-aliasing contract. */
shell_process_status_t shell_anomaly_stages_collect_prevalidated(
    const char *command_line, size_t command_length,
    const shell_process_limits_t *limits, const shell_limits_t *source_limits,
    shell_anomaly_stages_t *stages) SHELL_NONNULL(1, 5);

/* Scope a retained stage's word traversal, even when its collecting operation
 * has ended. The returned flag is paired with end on every exit. End captures
 * resource errors before releasing the scope. Empty stages need no scope. */
bool shell_stage_source_operation_begin(const shell_command_t *stage)
    SHELL_NONNULL(1);
shell_process_status_t
shell_stage_source_operation_end(bool active, shell_process_status_t status);

/* Render a collected, unchanged stage view without reparsing its source.
 * Stages and their borrowed source remain live throughout rendering. Output
 * buffers are distinct and empty, and remain empty on failure; count is zero
 * on failure. limits may be NULL for defaults. Encoded byte limits apply to
 * each output; the collector has already enforced the group-I/O budget.
 * Executable-name decoding and empty-executable rejection remain renderer
 * operations. The paired form publishes both outputs atomically. For nested
 * words requiring scratch for delimiter or subscript facts, keep the root
 * source operation and its borrowed arena active through collection AND
 * rendering; the public builders and gate orchestration establish this
 * lifetime. Both renderers reject source-work or scratch exhaustion before
 * publishing a result. */
shell_process_status_t shell_build_command_netseq_from_stages(
    const shell_anomaly_stages_t *stages, const shell_process_limits_t *limits,
    shell_netstring_buffer_t *sequence, size_t *subcommand_count)
    SHELL_NONNULL(1, 3, 4);
shell_process_status_t shell_build_anomaly_netseqs_from_stages(
    const shell_anomaly_stages_t *stages, const shell_process_limits_t *limits,
    shell_netstring_buffer_t *command, shell_netstring_buffer_t *type,
    size_t *subcommand_count) SHELL_NONNULL(1, 3, 4, 5);

struct shell_analysis_ir;
/* Collect and render the shell analysis IR of a complete graph.
 * Its segments borrow unchanged source and retained graph scratch.
 * source_limits optionally supplies distinct lexical scratch. limits applies
 * to each encoded sequence. At least one output is required. Each supplied
 * output follows the paired renderer contract. Abstract predicate argv has
 * no concrete anomaly signature: return EABSTRACT with empty outputs. */
shell_process_status_t shell_build_anomaly_netseqs_from_ir(
    const struct shell_analysis_ir *ir, const shell_limits_t *source_limits,
    const shell_process_limits_t *limits, shell_netstring_buffer_t *command,
    shell_netstring_buffer_t *type, size_t *subcommand_count)
    SHELL_NONNULL(1, 6);
void shell_anomaly_stages_free(shell_anomaly_stages_t *stages);

/* Validate that complete source is representable by Shellsplit's semantic
 * command model. `parsed` is optional; when supplied it receives the strict
 * fast-parser result used for validation. Empty or unrepresentable source
 * lengths return EINPUT before source traversal. Valid source with no command
 * range (whitespace, comments, escaped line endings) returns
 * SHELL_PROCESS_BLANK, so
 * SHELL_PROCESS_OK guarantees at least one range. The flat API uses this model
 * for complete compound groups, then retains its intentionally tolerant
 * lexical fallback for incomplete parenthesized input. */
shell_process_status_t shell_process_validate_supported_source(
    const char *command_line, size_t command_length,
    shell_parse_result_t *parsed) SHELL_NONNULL(1);

/* Return the storage needed for a NUL-terminated legacy adapter result.
 * Canonical buffers themselves are length-delimited, but their C-string
 * wrappers must reject SIZE_MAX rather than letting a trailing `+ 1` wrap. */
shell_process_status_t
shell_process_cstring_allocation_size(size_t content_length,
                                      size_t *allocation_size) SHELL_NONNULL(2);

/* Classify a fully static duplication operand after shell quote decoding.
 * This private helper is shared by the processed-command and dependency-graph
 * layers so `>&\"7\"`, `>&$'7'`, and `>&\"-\"` retain Bash descriptor
 * semantics instead of being confused with legacy combined-output paths.
 * A final source move suffix is interpreted before prefix quote decoding;
 * MOVE_INVALID means that suffix selected move grammar with an empty or
 * nonnumeric static source. It is a known setup failure, never a pathname.
 * Source bytes are already admitted and the isolated word is immutable;
 * length zero represents a missing word. INVALID retains decoding and
 * descriptor-overflow rejection. */
typedef enum {
  SHELL_PROCESS_FD_TARGET_PATH,
  SHELL_PROCESS_FD_TARGET_FD,
  SHELL_PROCESS_FD_TARGET_CLOSE,
  SHELL_PROCESS_FD_TARGET_MOVE,
  SHELL_PROCESS_FD_TARGET_MOVE_INVALID,
  SHELL_PROCESS_FD_TARGET_INVALID,
} shell_process_fd_target_t;

shell_process_fd_target_t
shell_process_classify_static_fd_target(const char *text, size_t length,
                                        uint32_t *fd) SHELL_NONNULL(1, 3);

/* Bash overloads `>&word`: an ordinary pathname redirects both stdout and
 * stderr, while a descriptor or `-` duplicates/closes stdout only. Keep this
 * conservative classifier shared by group metadata and the depgraph. Direct
 * process substitutions are pathnames in either direction. A decoded literal
 * byte other than a digit or `-` proves that every expansion result is a
 * pathname; otherwise unresolved words which could evaluate to either form
 * are unsupported. The immutable isolated operand spelling has already passed
 * source byte admission; length zero denotes a missing operand. Operand syntax
 * and supported forms are checked here. */
typedef enum {
  SHELL_PROCESS_LEGACY_REDIRECT_PATH,
  SHELL_PROCESS_LEGACY_REDIRECT_DUPLICATION,
  SHELL_PROCESS_LEGACY_REDIRECT_UNSUPPORTED,
} shell_process_legacy_redirect_target_t;

shell_process_legacy_redirect_target_t
shell_process_classify_legacy_output_target(const char *text, size_t length)
    SHELL_NONNULL(1);

/* Canonical word projection of the shared lexical cursor. The compatibility
 * token's type remains its first fragment's diagnostic type; use the full view
 * for lexical roles and fragment facts. */
typedef shell_lex_word_iterator_t shell_processed_word_iterator_t;

/* command, when non-NULL, outlives iteration and remains unchanged. */
void shell_processed_word_iterator_init(
    shell_processed_word_iterator_t *iterator, const shell_command_t *command)
    SHELL_NONNULL(1);
bool shell_processed_word_iterator_next(
    shell_processed_word_iterator_t *iterator, shell_token_t *word)
    SHELL_NONNULL(1, 2);
/* Iterate argv words: the lexical words after any leading assignments, which
 * shell_processed_word_iterator_*() alone still yields. Same requirements as
 * shell_processed_word_iterator_init(). */
void shell_processed_argv_iterator_init(
    shell_processed_word_iterator_t *iterator, const shell_command_t *command)
    SHELL_NONNULL(1, 2);
/* Full view, with the same word/argv filtering as the token projection. */
bool shell_processed_word_view_next(shell_processed_word_iterator_t *iterator,
                                    shell_lex_word_view_t *word)
    SHELL_NONNULL(1, 2);
/* Count of argv words, so zero for a command of only redirects or
 * assignments. */
size_t shell_processed_command_word_count(const shell_command_t *command)
    SHELL_NONNULL(1);
/* Conservative query: true also when resource exhaustion prevents proving
 * the absence of shell features. A standalone call owns its temporary state. */
bool shell_processed_command_has_dangerous_features(
    const shell_command_t *command, bool has_pipe_input) SHELL_NONNULL(1);
bool shell_processed_command_has_pipe_output(const shell_command_t *command)
    SHELL_NONNULL(1);
#endif
