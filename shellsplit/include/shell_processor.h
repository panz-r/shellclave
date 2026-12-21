#ifndef SHELL_PROCESSOR_H
#define SHELL_PROCESSOR_H

#include "shell_contract.h"

#include "shell_netstring.h"
#include "shell_tokenizer_full.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Parsed shell command metadata, including original text and tokenized details.
 */
typedef struct {
  /* Owned text for this flattened command stage. Structural pipeline
   * prefixes and enclosing group delimiters may be absent; this is diagnostic
   * source, not a command string that callers can safely reparse. */
  const char *original_command;
  shell_command_kind_t kind;
  /* Conditional spans borrow original_command, with its owned lifetime.
   * Other command kinds leave these fields zero. */
  const char *conditional_expression;
  size_t conditional_expression_length;
  const char *conditional_operands[2];
  size_t conditional_operand_lengths[2];
  /* One/two for a single primary; compound expressions use zero and NONE.
   * conditional_expression retains the complete expression in either case. */
  uint8_t conditional_operand_count;
  shell_conditional_predicate_t conditional_predicate;
  bool conditional_negated; /* Parity of lexical ! operators. */
  /* Arithmetic content borrows original_command, excluding its delimiters.
   * Other command kinds leave these fields zero. Empty expressions are valid.
   */
  const char *arithmetic_expression;
  size_t arithmetic_expression_length;
  // Token text points into original_command, and positions are relative to it.
  shell_token_t *shell_tokens; // Shell operators and redirections
  size_t shell_token_count;    // Number of shell tokens
  /* Complete lexical argument words, not expanded argv. Empty process words
   * remain here; canonical rendering omits them and removes empty process
   * fragments in surviving words. Quoted empty arguments are preserved.
   * command_token_count therefore does not establish canonical argv presence.
   */
  shell_token_t *command_tokens;
  size_t command_token_count;
  /* The first assignment_prefix_count command_tokens are the `name=value` and
   * `name+=value` assignments that precede the command name (with any wholly
   * elided process words among them); zero when there are none. They change
   * the command's environment or shell variables and are never argv: netargv
   * rendering starts after them, and a command that has them reports
   * shell_command_info_has_dangerous_features(). A command with only
   * assignments has no argv, like a redirect-only command. */
  size_t assignment_prefix_count;
  bool has_pipe_input;                // Has pipe input (| or |&)
  bool has_pipe_output;               // Has pipe output (| or |&)
  shell_pipe_mode_t pipe_output_mode; // stdout or stdout+stderr pipe output
  uint32_t pipeline_negation_count;   // Every leading `!` pipeline modifier
  bool pipeline_negated;              // Effective odd-count status inversion
  /* Bash's reserved `time` prefix is structural and never enters
   * command_tokens. The selected reporting mode is copied to every simple
   * member of the local syntactic pipeline. A modifier on a compound group
   * remains group metadata rather than being attributed to every enclosed
   * command. */
  shell_pipeline_time_mode_t pipeline_time_mode;
  bool has_redirections;      // Has any redirections
  bool has_error_redirection; // Has stderr redirection (2>, &>, or &>>)
} shell_command_info_t;

/* `shell_group_io_op_t` has no concrete descriptor when it describes a list
 * relation. A Bash `{name}OPword` redirect instead allocates a descriptor at
 * execution time, so its identity is dynamic but must remain distinct from
 * that no-descriptor state. `fd_name_*` retains the allocation spelling, so
 * callers must not use this sentinel as a unique descriptor identity. */
#define SHELL_PROCESS_FD_NONE UINT32_MAX
#define SHELL_PROCESS_FD_NAMED (UINT32_MAX - 1u)

/* One source-order I/O or execution-list operation attached to a complete
 * compound group rather than any one of its enclosed simple commands.
 * Descriptor duplication and close semantics are order-sensitive: consumers
 * that model descriptor routing must apply consecutive operations in this
 * order. When the same `|` or `|&` spelling contributes a relation to both
 * adjacent groups, its output relation precedes its input relation. */
typedef enum {
  SHELL_GROUP_IO_READ_FILE,
  SHELL_GROUP_IO_WRITE_FILE,
  SHELL_GROUP_IO_APPEND_FILE,
  SHELL_GROUP_IO_HEREDOC,
  SHELL_GROUP_IO_HERESTRING,
  SHELL_GROUP_IO_DUP_FD,
  SHELL_GROUP_IO_CLOSE_FD,
  SHELL_GROUP_IO_PIPE_INPUT,
  SHELL_GROUP_IO_PIPE_OUTPUT,
  SHELL_GROUP_IO_BACKGROUND,
  /* `<>word` opens one descriptor for both input and output. */
  SHELL_GROUP_IO_READ_WRITE_FILE,
  /* `< <(command)` supplies dynamic input from a process substitution. */
  SHELL_GROUP_IO_PROCESS_SUB_IN,
  /* `> >(command)` or `>> >(command)` sends output to a process substitution.
   */
  SHELL_GROUP_IO_PROCESS_SUB_OUT,
  /* `<> <(command)` supplies dynamic input through the read side. */
  SHELL_GROUP_IO_PROCESS_SUB_RW_IN,
  /* `<> >(command)` delivers writes through the write side. */
  SHELL_GROUP_IO_PROCESS_SUB_RW_OUT,
  /* A cross-direction redirect such as `< >(command)` or `> <(command)`
   * evaluates the nested process but establishes no modeled byte route between
   * the group descriptor and that process. */
  SHELL_GROUP_IO_PROCESS_SUB_UNROUTED,
  /* Bash `|&` joins stderr to stdout after local group redirections. */
  SHELL_GROUP_IO_PIPE_OUTPUT_STDERR,
  /* Bash n>&m- / n<&m- copies m into n, then closes m on success. */
  SHELL_GROUP_IO_MOVE_FD,
  /* A static duplication operand which Bash rejects during redirect setup. */
  SHELL_GROUP_IO_FAILED_REDIRECT,
} shell_group_io_kind_t;

/** Source-relative metadata for one group-owned I/O operation. `source_*`
 * covers the complete operator and operand; `operand_*` isolates the operand
 * and excludes deferred heredoc body data. `fd` is the effective numeric file
 * descriptor, SHELL_PROCESS_FD_NAMED for a dynamic Bash `{name}` descriptor,
 * or SHELL_PROCESS_FD_NONE for a non-descriptor list relation. For a named
 * descriptor, `fd_name_start..fd_name_end` covers its `{name}` source
 * spelling. `target_fd` is meaningful for DUP_FD and MOVE_FD. A
 * symbolic duplication target such as `>&"$fd"` has target_fd NONE and
 * `target_name_start..target_name_end` covering the bare variable name.
 * MOVE_FD retains one logical operation: copy target_fd (or target_name)
 * into fd, then close the source only after successful duplication. The
 * graph models scope restoration; consumers must not substitute an ordinary
 * independently scoped CLOSE_FD. FAILED_REDIRECT retains a syntactically
 * complete static operand whose descriptor setup fails; its body and later
 * redirects do not execute. Explicit descriptor values are limited to INT_MAX.
 * A combined `&>` or `&>>` redirect has two same-span operations, ordered fd
 * 1 then fd 2. Process-substitution kinds retain
 * the complete `<(command)` or `>(command)` operand, rather than representing
 * it as a file. The caller retains the source input while inspecting these
 * spans. Concatenated operands such as `<(command)suffix` use FILE kinds;
 * only a whole-operand process substitution uses a PROCESS_SUB kind. The
 * caller must not infer a direct stream route from a substitution substring in
 * a FILE operand. PROCESS_SUB_UNROUTED retains valid process-substitution
 * syntax that has no direct byte relation in the graph. The read/write
 * process-substitution kinds identify the operand's known stream direction
 * without representing it as a filesystem path. */
typedef struct {
  uint16_t group_index;
  uint32_t source_start;
  uint32_t source_end;
  uint32_t operand_start;
  uint32_t operand_end;
  uint32_t fd;
  uint32_t target_fd;
  uint32_t fd_name_start;
  uint32_t fd_name_end;
  uint32_t target_name_start;
  uint32_t target_name_end;
  shell_group_io_kind_t kind;
} shell_group_io_op_t;

/** Owned canonical command result with the structural group descriptors from
 * the same source command. `commands` has one entry per retained executable
 * simple-command range, arithmetic command or conditional command; each group's
 * first_command and command_count index this array, not the source fast-parser
 * ranges. For an empty group, first_command is the number of retained commands
 * preceding its source interval (possibly command_count at the end of the
 * collection). A statically argv-less operation, such as `>output` or a stage
 * made entirely of empty process words (`<() >()`), has no
 * `shell_command_info_t` entry. Quoted empty words remain arguments; runtime
 * expansions are not evaluated to decide presence. Use the dependency graph or
 * paired anomaly netsequences (an empty raw record paired with a typed record
 * containing empty argv[0]) when every structural source stage is needed.
 * `commands` is NULL exactly when `command_count` is zero. This array alone is
 * not an authorization-complete view of the source. Group-attached I/O and
 * external pipeline state are represented by ordered `group_io_ops`, never
 * attributed to the final enclosed command. Several operations may share a
 * group index and preserve source order; paired pipeline relations with the
 * same source span are output then input. Group indexes refer to `groups`,
 * whose source spans remain authoritative. */
typedef struct {
  shell_command_info_t *commands;
  size_t command_count;
  shell_group_t *groups;
  size_t group_count;
  shell_group_io_op_t *group_io_ops;
  size_t group_io_op_count;
  /* Case clause indices and group intervals use the parser's source order.
   * Each clause's command interval indexes the retained commands here. */
  shell_case_clause_t *case_clauses;
  size_t case_clause_count;
} shell_processed_commands_t;

typedef enum {
  SHELL_PROCESS_OK = 0,
  SHELL_PROCESS_EINPUT,
  SHELL_PROCESS_EPARSE,
  SHELL_PROCESS_ENOMEM,
  SHELL_PROCESS_EOVERFLOW,
  SHELL_PROCESS_EOUTPUT_LIMIT,
  /* The source is valid but blank: only whitespace, comments and escaped line
   * endings, or also empty for shell_process_command(). It has no command
   * record to return, which is not a parse error. Outputs are cleared exactly
   * as for a failure. The structured APIs report zero-length input as
   * SHELL_PROCESS_EINPUT. */
  SHELL_PROCESS_BLANK,
  /* Exact anomaly rendering is unavailable for abstract SAIR argv. */
  SHELL_PROCESS_EABSTRACT,
  /* Recognized builtin behavior or a graph-backed sequence is unmodeled. */
  SHELL_PROCESS_EUNMODELED
} shell_process_status_t;

/* Limits apply to each returned string, aggregate output, and compound-group
 * operation metadata of one call. A NULL limits pointer means unbounded
 * output. Sizes exclude the terminating NUL. `max_group_io_ops == 0` leaves
 * group-operation metadata unbounded, preserving existing initializers.
 * Byte limits measure returned text or canonical encoded output, not borrowed
 * source spans or intermediate tokens. Each anomaly netsequence independently
 * observes the byte limits; its group-operation budget covers all collected
 * execution bodies together, including nested substitutions and expanded
 * heredoc bodies. APIs returning only the immediate list's command/group
 * records charge only that list's group-operation metadata. */
typedef struct {
  size_t max_string_bytes;
  size_t max_total_bytes;
  size_t max_group_io_ops;
} shell_process_limits_t;

/**
 * Process exactly `command_length` shell-source bytes with proper separation.
 *
 * Separates shell logic from command arguments. On
 * success, returned command metadata owns all text it refers to and remains
 * valid independently of command_line. Use shell_render_netargv_buffer() for
 * the canonical processed-subcommand representation. Arithmetic entries have
 * kind ARITHMETIC, no command tokens and their owned expression view.
 * Conditional entries likewise retain owned expression/operand views without
 * argv. This legacy flat API retains every lexical simple-command record,
 * including a valid argv-less redirect-only operation with command_token_count
 * == 0 and wholly elided process-word stages with nonzero lexical token counts.
 * Their empty rendering is diagnostic metadata, not an executable netargv or
 * policy input. The structured API omits those records, while paired anomaly
 * netsequences retain their explicit empty-stage sentinel for callers that need
 * every stage.
 *
 * For a complete supported compound group, it uses the structured group model
 * to omit group-owned redirect operands from returned text while retaining
 * their redirection flags on the final member with a surviving argument;
 * independent argv-less stages remain explicit. A complete compound with
 * no lexical command records succeeds with NULL and zero outputs.
 * It otherwise retains the full tokenizer's tolerant lexical handling for
 * incomplete parenthesized source, but rejects impossible list-operator chains
 * just like the structured APIs. shell_process_commands() requires a complete
 * form it can model. Recognized unsupported declaration attributes (array,
 * nameref, integer or readonly) and static shopt mutations return
 * SHELL_PROCESS_EUNMODELED after strict syntax validation. Loops, `select`,
 * `coproc`, and function declarations, shell-semantic array assignments,
 * references and element targets (including `printf -v name[0]` and `read -a
 * name`), and unmodeled current-shell forms
 * (`mapfile`/`readarray`, `wait -p`, `pushd`/`popd`, and dynamic or mutating
 * arithmetic expansions) return SHELL_PROCESS_EPARSE. Other unmodeled Bash
 * forms (wider `[[ … ]]` predicates, dynamic/mutating arithmetic commands,
 * locale quotes `$"…"`, and case
 * fall-through `;&` / `;;&`) also return SHELL_PROCESS_EPARSE. Supported
 * compound groups are brace, subshell, `if`, and static-pattern `case` groups.
 * They contain
 * simple-command lists, pipelines, and nested supported groups. Callers must
 * not infer support for the other control compounds from group support. Blank
 * source returns SHELL_PROCESS_BLANK. On failure or blank source, writable
 * outputs are set to NULL and zero.
 */
shell_process_status_t
shell_process_command(const char *command_line, size_t command_length,
                      const shell_process_limits_t *limits,
                      shell_command_info_t **command_infos,
                      size_t *command_count) SHELL_NONNULL(1, 4, 5);

/** Process supported canonical command records and return the complete
 * brace, subshell, `if`, and `case` descriptors from the same source. The fixed
 * semantic model accepts at most SHELL_MAX_SUBCOMMANDS ranges and returns
 * SHELL_PROCESS_EOUTPUT_LIMIT beyond that capacity or when bounded syntax
 * analysis cannot finish. Syntax-analysis stops supply no qualified output.
 * Group contents may be simple-command lists, pipelines, and nested groups.
 * Redirect-only simple
 * operations are omitted from `result->commands` as documented on
 * shell_processed_commands_t. Unsupported constructs use the status codes
 * described above. Valid blank source (whitespace, comments, escaped line
 * endings) has no command record and returns SHELL_PROCESS_BLANK, not a parse
 * error. Zero-length input or a length above UINT32_MAX returns
 * SHELL_PROCESS_EINPUT before source traversal.
 * The result owns all returned storage and is cleared on failure or blank. */
shell_process_status_t
shell_process_commands(const char *command_line, size_t command_length,
                       const shell_process_limits_t *limits,
                       shell_processed_commands_t *result) SHELL_NONNULL(1, 4);

/** Release a result returned by shell_process_commands(). Safe with NULL. */
void shell_processed_commands_free(shell_processed_commands_t *result);

/**
 * Free shell_command_info_t values and associated owned allocations.
 * Safe to call with a NULL pointer.
 */
void shell_command_infos_free(shell_command_info_t *infos, size_t count);

/* Receives one decoded byte from an already-isolated shell word. Returning
 * false stops traversal successfully after the current byte. The callback
 * observes syntactic decoding only, including elision of statically empty
 * process-substitution fragments. It does not execute substitutions or
 * evaluate parameter expansion, globbing, or other runtime shell semantics. */
typedef bool (*shell_decoded_word_visitor_t)(unsigned char byte,
                                             size_t decoded_offset,
                                             void *context);

/** Visit the decoded payload of one already-isolated shell word, assembling
 * quote fragments, eligible escapes, and Bash ANSI-C quotes. This is not shell
 * tokenization: callers must isolate the word before calling it. `visitor` may
 * be NULL to measure only. `decoded_length` is required and receives the
 * number of bytes delivered; when the visitor stops traversal it is the
 * delivered prefix length; on any other failure it is 0. Locale translation
 * quotes ($"...") return SHELL_PROCESS_EPARSE. Non-ASCII ANSI-C
 * Unicode escapes (`\u` / `\U`) return SHELL_PROCESS_EPARSE: their bytes depend
 * on the execution locale, which is not part of the supported shell contract.
 * ASCII Unicode and byte escapes remain supported; literal non-ASCII bytes are
 * not restricted. A word that ends inside a quote has no value, as in Bash
 * where it is a syntax error: it returns SHELL_PROCESS_EPARSE, unless the
 * visitor stops traversal first. A final unquoted backslash is a literal byte.
 * The status carries no detail; shell_parse_draft() on the word names the
 * missing quote (need) and where the word began (incomplete_at). Statically
 * empty process substitutions contribute no bytes (`a<()b` decodes to `ab`);
 * nonempty substitutions, parameter-matching patterns, substring expressions
 * and braced parameter expansions inside double quotes retain source spelling,
 * including their internal quotation. A zero-length decoded payload
 * does not determine argv presence: quoted empty fragments preserve an
 * argument, unlike an unquoted wholly elided process word. */
shell_process_status_t
shell_visit_decoded_word(const char *text, size_t length,
                         shell_decoded_word_visitor_t visitor, void *context,
                         size_t *decoded_length) SHELL_NONNULL(1, 5);

/** Visit a complete generic word only when its value is statically determined.
 * Quote removal, escapes, and ANSI-C quotes are decoded, and statically empty
 * process-substitution fragments are elided. Unlike the binary decoded-word
 * helpers, this visitor observes Bash's effective value: the first decoded NUL
 * discards the remainder of that ANSI-C fragment, and later fragments resume.
 * Parameter, command, arithmetic,
 * glob, brace, nonempty process, and tilde expansion make the word non-static.
 * A static zero-length payload does not determine whether argv retains the
 * word; quoted empty fragments preserve an argument. This context-free helper
 * does not classify assignment-shaped argument/FILE-operand expansion (e.g.
 * Bash's `name=~`); semantic consumers
 * must establish the word's expansion context separately. Returns false for
 * a dynamic, malformed, invalid, or unsupported word even when the visitor
 * would stop before the problematic fragment. The full value is established
 * before calling the visitor. The visitor and decoded_length have the same
 * successful-prefix and optional measurement semantics as above. */
bool shell_visit_static_word(const char *text, size_t length,
                             shell_decoded_word_visitor_t visitor,
                             void *context, size_t *decoded_length)
    SHELL_NONNULL(1, 5);

/** Measure the decoded payload of one already-isolated shell word, assembling
 * quote fragments and escapes, with the empty process-fragment elision
 * described by shell_visit_decoded_word(). This is not shell tokenization:
 * callers must isolate the word before calling it. */
shell_process_status_t shell_measure_decoded_word(const char *text,
                                                  size_t length,
                                                  size_t *decoded_length)
    SHELL_NONNULL(1, 3);

/** Write the decoded payload of one already-isolated shell word into caller
 * storage. The destination is a byte buffer, not a C string; it must provide
 * at least the length returned by shell_measure_decoded_word(). Decoding and
 * empty process-fragment elision match shell_visit_decoded_word(). */
shell_process_status_t
shell_write_decoded_word(const char *text, size_t length, char *destination,
                         size_t destination_size, size_t *written)
    SHELL_NONNULL(1, 3, 5);

/** Measure one isolated shell word for canonical argv. Ordinary shell quotes
 * and escapes are removed, and statically empty process-substitution fragments
 * contribute no bytes. ANSI-C values stop at their first decoded NUL within
 * each fragment; subsequent fragments still contribute bytes. Nonempty
 * executable substitutions and arithmetic
 * fragments retain their exact source spelling so they remain inspectable and
 * syntactically unambiguous. Measuring zero bytes does not determine argv
 * presence; quoted empty fragments still preserve an argument. */
shell_process_status_t shell_measure_processed_word(const char *text,
                                                    size_t length,
                                                    size_t *processed_length)
    SHELL_NONNULL(1, 3);

/** Write one word measured by shell_measure_processed_word(). The destination
 * is a byte buffer, not a C string. Empty process-fragment elision matches the
 * measure operation. */
shell_process_status_t
shell_write_processed_word(const char *text, size_t length, char *destination,
                           size_t destination_size, size_t *written)
    SHELL_NONNULL(1, 3, 5);

/** Decode one already-isolated shell word into an owned, NUL-terminated byte
 * buffer, assembling quote fragments and escapes and eliding statically empty
 * process fragments as described by shell_visit_decoded_word(). The payload may
 * itself contain NUL bytes, so consumers must use `decoded_length` rather
 * than C-string operations to inspect it. Prefer the measure/write pair when
 * the decoded bytes will be written directly into another representation. */
shell_process_status_t shell_decode_word(const char *text, size_t length,
                                         char **decoded, size_t *decoded_length)
    SHELL_NONNULL(1, 3, 4);

/** Return the bytes required to encode one command's already-processed
 * arguments as concatenated canonical netstrings, excluding the terminating
 * NUL. */
shell_process_status_t shell_measure_netargv(const shell_command_info_t *info,
                                             size_t *netargv_length)
    SHELL_NONNULL(1, 2);

/** Write one command's canonical netargv into caller storage. `destination`
 * must provide the measured encoded length plus one byte for the terminating
 * NUL. `written` excludes that NUL. On failure no partial netargv is exposed.
 */
shell_process_status_t
shell_write_netargv(const shell_command_info_t *info, char *destination,
                    size_t destination_size, size_t *written)
    SHELL_NONNULL(1, 2, 4);

/** Encode one command's already-processed arguments as concatenated canonical
 * netstrings in owned byte storage. Payloads, including those decoded from
 * standalone decoded-word helpers, may contain NUL. Source-derived ANSI-C
 * fragments use Bash's fragment-local truncation. `buffer` must
 * be empty (initialized to {0} or released with shell_netstring_buffer_free())
 * and is empty on failure.
 * Empty initialized output storage is a caller precondition. Release
 * a successful result with shell_netstring_buffer_free() before reusing it as
 * an output argument. */
shell_process_status_t shell_render_netargv_buffer(
    const shell_command_info_t *info, const shell_process_limits_t *limits,
    shell_netstring_buffer_t *buffer) SHELL_NONNULL(1, 3);

/**
 * Check if a command uses shell operators, pipeline timing/negation,
 * redirections, enclosing groups, or execution-bearing substitutions that
 * require shell-aware handling. Structural modifiers count even when their
 * lexical prefix tokens have been removed from the processed command. This
 * describes one retained command, not omitted compounds or the complete
 * source list; use shell_process_commands() for compound metadata.
 */
bool shell_command_info_has_dangerous_features(const shell_command_info_t *info)
    SHELL_NONNULL(1);

#ifdef __cplusplus
}
#endif

#endif // SHELL_PROCESSOR_H
