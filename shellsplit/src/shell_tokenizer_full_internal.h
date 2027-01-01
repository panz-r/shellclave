#ifndef SHELL_TOKENIZER_FULL_INTERNAL_H
#define SHELL_TOKENIZER_FULL_INTERNAL_H

#include "shell_source_lexical_internal.h"
#include "shell_tokenizer_full.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Root-list heredoc framing shared by the fast tokenizer and dependency
 * construction. The end includes the delimiter line; body_end excludes it.
 * Incomplete frames retain the opaque body through EOF. Features are optional.
 * False includes shared resource exhaustion. Retained spans/features then
 * are diagnostic only; callers propagate the shared resource error.
 */
typedef struct {
  uint32_t start, end, operator_position, features, body_end;
  bool complete;
} shell_heredoc_body_span_t;

bool shell_tokenizer_collect_heredoc_body_spans(
    const char *cmd, uint32_t length, shell_heredoc_body_span_t *spans,
    uint32_t capacity, uint32_t *span_count, bool collect_features,
    uint32_t feature_mode, uint32_t *combined_features) SHELL_NONNULL(1, 3, 5);

/* combined_features may be NULL. With NULL, an unquoted body's detected
 * features are stored in its span, for the walk that reaches it. Otherwise
 * they go only into *combined_features at collection time, so a document
 * body counts for the command whether or not a later walk reaches its
 * span; the span then keeps feature_mode alone. Read only when
 * collect_features is true. */

/* Private bits in the existing iterator byte; no additional public state.
 * Assignment eligibility survives prefix assignments and leading redirects,
 * unlike reserved-word eligibility. Declaration operands have their own role.
 */
enum {
  LEXICAL_TIME_ALLOWED = 1,
  LEXICAL_TIME_P_ALLOWED = 2,
  LEXICAL_TIME_DASH_ALLOWED = 4,
  LEXICAL_PREVIOUS_PIPE = 8,
  LEXICAL_ASSIGNMENT_ALLOWED = 16,
  LEXICAL_DECLARATION_OPERANDS = 32,
  /* Bash reads a `NAME[...]` command word whole only while no redirect has
   * followed an assignment word: `>f a[;] x` and `x=1 a[;] x` do, but
   * `x=1 >f a[;] x` does not. These two bits track that, separately from the
   * assignment eligibility above, which survives redirects. */
  LEXICAL_ASSIGNED = 64,
  LEXICAL_SUBSCRIPT_BLOCKED = 128,
  LEXICAL_TIME_MASK = 15,
};

/* Private modes of lexical_case_phase. The pending-command mode holds a
 * source offset instead of a case-data extent; no public layout changes. */
enum {
  LEXICAL_CASE_NONE,
  LEXICAL_CASE_HEADER,
  LEXICAL_CASE_ARM,
  LEXICAL_CASE_PATTERN,
  LEXICAL_PENDING_COMMAND,
  LEXICAL_PENDING_COPROC_BODY,
  LEXICAL_PENDING_COPROC_INDEXED_ARGUMENT,
  LEXICAL_PENDING_FUNCTION_BODY,
  LEXICAL_PENDING_FUNCTION_DECLARATOR,
};

bool shell_tokenizer_pending_command(const shell_tokenizer_state_t *state)
    SHELL_NONNULL(1);

/* A leading redirect preserves the pending contextual command word only
 * when no earlier assignment blocked that lexical role. */
static inline SHELL_NONNULL(1) bool shell_tokenizer_contextual_prefix(
    const shell_tokenizer_state_t *state) {
  return (state->lexical_prefix &
          (LEXICAL_ASSIGNMENT_ALLOWED | LEXICAL_SUBSCRIPT_BLOCKED)) ==
         LEXICAL_ASSIGNMENT_ALLOWED;
}

/* Features of a framed executable substitution body, including its
 * executable children. Source is a borrowed immutable span within the current
 * checked source operation. Uses the same grammar-aware feature walk as fast
 * ranges; operand text must not be passed as a command body. */
uint32_t shell_tokenizer_body_features(const char *input, size_t length)
    SHELL_NONNULL(1);

/* Same walk with literal conditional extglob syntax excluded from the
 * pattern bits. Active comparison patterns and executable children remain. */
uint32_t shell_tokenizer_active_body_features(const char *input, size_t length)
    SHELL_NONNULL(1);

/* Initialize iteration over a domain-checked immutable source span. The
 * caller has excluded embedded NUL and invalid shell source bytes. This is
 * initialization, not another syntax or caller-correspondence boundary. */
void shell_tokenizer_init_prechecked(shell_tokenizer_state_t *state,
                                     const char *input, size_t input_length)
    SHELL_NONNULL(1, 2);

/* Internal lexical step for consumers that own case grammar boundaries.
 * Unlike the public iterator, it leaves case header/arm framing to the caller.
 * Do not mix the two iteration modes on the same state. */
bool shell_tokenizer_next_unstructured(shell_tokenizer_state_t *state,
                                       shell_token_t *token)
    SHELL_NONNULL(1, 2);

/* Classify a parser-produced token from its own lexical provenance. Skipped
 * comments cannot quote an emitted LF, and escaped physical continuations do
 * not quote structural operators. A heredoc remains structural even when
 * its delimiter carries quote or escape metadata. */
bool shell_token_is_literal(const shell_token_t *token) SHELL_NONNULL(1);

/* Borrow the expression of a lexer-produced complete ARITHMETIC token or a
 * complete/incomplete ARITHMETIC_COMMAND token. complete is the lexer's
 * framing fact, not semantic support; it is true for ARITHMETIC tokens. An
 * incomplete command token includes its full received tail. Source stays
 * immutable and live. Output destinations are distinct and do not alias the
 * token or its source. Only delimiter trivia
 * is inspected: no balancing, allocation or correspondence check is repeated.
 * On resource refusal, returns an empty view at token->start; the enclosing
 * operation must propagate its sticky resource status before using the view.
 */
void shell_tokenizer_arithmetic_content(const shell_token_t *token,
                                        bool complete, const char **content,
                                        size_t *content_length)
    SHELL_NONNULL(1, 3, 4);

typedef enum {
  ARRAY_WORD_NONE,
  ARRAY_WORD_INDEXED,
  ARRAY_WORD_COMPOUND,
  ARRAY_WORD_UNCLASSIFIED,
} array_word_t;

/* Classify an assignment-shaped word in its lexical role. A leading
 * unresolved candidate cannot commit its interior as list syntax. end
 * receives the assignment prefix end or compound opener on a match. */
array_word_t shell_tokenizer_array_assignment_probe(const char *input,
                                                    size_t length, size_t start,
                                                    bool leading, size_t *end)
    SHELL_NONNULL(1, 5);

/* Complete-word extent beginning at a parser-produced word token. An array
 * assignment token owns its balanced subscript/prefix or compound body;
 * scan only adjacent value fragments, never reinterpret those owned bytes.
 * False means an unfinished word. source is the token's immutable source. */
bool shell_tokenizer_word_end(const char *source, size_t length,
                              const shell_token_t *token, size_t *end)
    SHELL_NONNULL(1, 3, 4);

/* Construct bounded fast ranges for a supported, syntax-validated immutable
 * list within the current source operation. This is the metadata counterpart
 * of prevalidated token construction, used for operational group-I/O limits.
 * The caller supplies the root boundary's complete/diagnostic guarantee;
 * range/group capacities and representation limits are still enforced. A
 * temporary traversal allocation failure returns SHELL_ENOMEM with the same
 * empty error result as shell_parse_fast. Shared resource exhaustion returns
 * SHELL_ETRUNC with empty metadata, as at the public boundary. */
shell_error_t shell_parse_prevalidated(const char *input, size_t input_length,
                                       const shell_limits_t *limits,
                                       shell_parse_result_t *result)
    SHELL_NONNULL(1, 4);

typedef enum {
  SHELL_CONTROL_SYNTAX_NONE = 0,
  SHELL_CONTROL_SYNTAX_COMPLETE,
  SHELL_CONTROL_SYNTAX_INCOMPLETE,
  /* A control prefix that permissive range collection can retain. */
  SHELL_CONTROL_SYNTAX_PREFIX,
  SHELL_CONTROL_SYNTAX_INVALID,
} shell_control_syntax_t;

/* Lexer-aware control-flow classification of this command list only. Nested
 * expansion bodies remain opaque; the syntax/semantic expansion traversal
 * owns their independent classification. Do not recursively rescan them here.
 * Reserved words are recognized only in command positions. NULL is no source
 * and returns NONE. */
shell_control_syntax_t shell_tokenizer_control_syntax(const char *input,
                                                      size_t input_length);

/* True when all received case boundaries are framed and the control walk
 * is complete, independently of unfinished non-control syntax. Requires
 * a source span already admitted by the diagnostic syntax validator. */
bool shell_tokenizer_closed_case_control(const char *input, size_t length)
    SHELL_NONNULL(1);

/* Whole-source validation boundary: reject embedded NUL and prohibited
 * control/DEL bytes, then qualify high bytes by their source domain. Ordinary
 * word, comment and heredoc data admit them; code domains stay restricted.
 * A successful root check
 * is reused by contained immutable spans for the current source operation;
 * unrelated spans still receive their own byte check. NULL is rejected.
 * Validate the shell list operators exposed by the lexer. This is deliberately
 * narrower than complete shell grammar validation: it rejects impossible
 * operator chains while retaining the tokenizer's diagnostic tolerance for an
 * unfinished parenthesized group. These Boolean predicates also return false
 * on syntax or source-scratch exhaustion. Callers needing the resource outcome
 * use shell_tokenizer_syntax_status(); an enclosing source operation can still
 * distinguish scratch exhaustion through shell_source_scratch_exhausted(). */
bool shell_tokenizer_list_syntax_valid(const char *input, size_t input_length);

/* Whole-source byte-domain and strict syntax boundary for a complete one-shot
 * shell command, with the same byte-validation guarantees and NULL rejection
 * as the diagnostic list validator above. This also rejects unfinished quotes,
 * expansions, groups, arithmetic, and here-documents. */
bool shell_tokenizer_complete_syntax_valid(const char *input,
                                           size_t input_length);

/* Same validation boundary and diagnostic/strict acceptance as above. Return
 * SHELL_ETRUNC when bounded syntax analysis cannot finish and SHELL_ENOMEM
 * when temporary traversal storage cannot be allocated; neither qualifies a
 * prefix. SHELL_EPARSE remains coarse rejection, not a Bash-invalid proof.
 * NULL input is accepted for rejection. No second diagnostic parse is needed.
 */
shell_error_t shell_tokenizer_syntax_status(const char *input,
                                            size_t input_length,
                                            bool require_complete);

/* Grammar-only admission for a closed raw process child. The caller has
 * already admitted the containing immutable source's byte domain. Returns
 * SHELL_OK or SHELL_EPARSE for the grammar, SHELL_ETRUNC when bounded syntax
 * analysis cannot finish and SHELL_ENOMEM when temporary traversal storage
 * cannot be allocated. */
shell_error_t shell_tokenizer_closed_process_syntax_status(const char *input,
                                                           size_t length,
                                                           size_t nesting_depth)
    SHELL_NONNULL(1);

/* Check received child grammar after unsupported draft projection. EPARSE
 * remains a coarse rejection, not a proof of invalid Bash syntax. */
shell_error_t shell_tokenizer_received_child_fallback(const char *input,
                                                      size_t length,
                                                      size_t depth)
    SHELL_NONNULL(1);

/* Exact source-coordinate partition of a received arithmetic-for
 * expression. Empty initialization, condition, and update fields retain
 * their own boundaries. This does not yet admit their semantic effects. */
typedef struct {
  size_t starts[3], lengths[3];
} shell_arithmetic_for_fields_t;

bool shell_tokenizer_arithmetic_for_fields(const char *input, size_t length,
                                           shell_arithmetic_for_fields_t *out)
    SHELL_NONNULL(1, 3);

/* Immutable absolute source coordinates of a received arithmetic-for
 * header. The complete word/parenthesis frame and exactly two field
 * separators are required; this inventory does not admit its body or
 * certify an arithmetic expression. */
typedef struct {
  size_t header_start, header_end;
  shell_arithmetic_for_fields_t fields;
} shell_arithmetic_for_source_t;
bool shell_tokenizer_arithmetic_for_source(const char *source, size_t length,
                                           size_t for_start,
                                           shell_arithmetic_for_source_t *out)
    SHELL_NONNULL(1, 4);

typedef enum {
  SHELL_LOOP_FOR_LIST,
  SHELL_LOOP_WHILE,
  SHELL_LOOP_UNTIL,
  SHELL_LOOP_IF, /* SAIR compound collection only */
  SHELL_LOOP_CASE,
  SHELL_LOOP_CASE_ARM,
  SHELL_LOOP_BRACE,
  SHELL_LOOP_CHILD,    /* Activation-only synchronous subshell. */
  SHELL_LOOP_FUNCTION, /* declaration in the private SAIR source inventory */
  SHELL_LOOP_FOR_ARITHMETIC, /* private header/body inventory, not admission */
} shell_loop_kind_t;

typedef struct {
  size_t start, end; /* opening keyword through done, excluding redirects */
  size_t name_start, name_end;
  size_t words_start, words_end; /* after in, before the list separator */
  size_t body_start, body_end;   /* after do, before done */
  size_t literal_word_count;     /* meaningful only for a literal list */
  bool literal;
  shell_loop_kind_t kind;
  size_t guard_start,
      guard_end; /* while/until/if guard or exact arithmetic-for header */
  size_t else_start, else_end; /* after else to before fi; zero if absent */
  bool has_elif;      /* else list contains a synthetic if beginning at elif */
  size_t elif_parent; /* parent span index plus one; zero for real if */
  /* End of the first direct transfer in a loop body or then list, if any.
   * Only the SAIR collector records this candidate; lowering still admits
   * the entire reached prefix and the transfer command itself. */
  size_t continue_end, break_end;
  size_t else_continue_end, else_break_end; /* direct transfers in else */
  size_t case_parent;    /* owning case span index + 1 for an arm */
  bool case_terminated;  /* explicit ;; or final esac */
  bool case_fallthrough; /* explicit ;& (not ;;&) */
  bool case_retest;      /* explicit ;;& */
} shell_loop_span_t;

/* Collect for-list and while/until spans in source order during
 * strict syntax validation. Offsets refer to input. This walk includes
 * nested compounds in the same list. Substitutions have separate lists and
 * are validated without contributing records here. A literal list has one
 * value per source word after quote removal. An explicit empty list has no
 * values. A missing in leaves words_start zero and implies "$@".
 * Lists that require expansion still have spans but are marked nonliteral.
 * These spans do not establish that the name is assignable or that the
 * body can be evaluated. A heredoc may have data beyond the body span.
 *
 * spans provides capacity records (NULL if capacity is zero), and count
 * points to separate writable storage. Failure, including SHELL_ETRUNC on
 * insufficient capacity or SHELL_ENOMEM for traversal storage, sets count to
 * zero and qualifies no records. */
shell_error_t shell_tokenizer_loop_spans(const char *input, size_t input_length,
                                         shell_loop_span_t *spans,
                                         size_t capacity, size_t *count)
    SHELL_NONNULL(1, 5);

/* SAIR variant of the same strict walk, also collecting if spans and
 * direct loop-body transfer candidates. For an if, body_start/body_end
 * delimit the then list; else_start (when nonzero)
 * starts the else list and guard_end ends the condition. Each elif is a
 * synthetic if spanning that keyword through the shared fi; its parent
 * has_elif marks an else list containing that span (including the fi).
 * A break or continue command in a subshell returns SHELL_EINPUT even
 * in a skipped list. The ordinary loop collector
 * does not include these additional records. has_heredoc receives whether
 * a declaration in this list owns deferred body bytes; those may cross a
 * lowering boundary. The output follows the loop collector's storage and
 * capacity contract; has_heredoc is separate writable storage. On failure
 * it is false and no spans are qualified. */
shell_error_t
shell_tokenizer_analysis_spans(const char *input, size_t input_length,
                               shell_loop_span_t *spans, size_t capacity,
                               size_t *count, bool *has_heredoc,
                               bool collect_cases) SHELL_NONNULL(1, 5, 6);

/* Same storage and failure contract as analysis_spans, with cases and
 * synchronous parenthesized groups. Never reports substitution bodies. */
shell_error_t shell_tokenizer_activation_spans(const char *input, size_t length,
                                               shell_loop_span_t *spans,
                                               size_t capacity, size_t *count,
                                               bool *doc)
    SHELL_NONNULL(1, 5, 6);
/* Find the next word in a qualified explicit for-list span. cursor starts
 * at words_start or the preceding word's end. At the end of the list,
 * including a trailing comment, start and end both equal words_end. Framing
 * failure returns false; callers propagate source-work exhaustion separately.
 */
bool shell_tokenizer_for_list_word(const char *input, size_t words_end,
                                   size_t cursor, size_t *start, size_t *end)
    SHELL_NONNULL(1, 4, 5);

/* Identify a leading pipeline-modifier span that belongs to a directly timed
 * or negated compound command. The returned half-open span excludes the `{`,
 * `(`, or `if` opener. This internal bridge lets C++ differential tests use
 * the same source grammar without including C-only scanner helpers. */
bool shell_tokenizer_compound_prefix_span(const char *input,
                                          size_t input_length, size_t start,
                                          size_t *prefix_end);

typedef struct {
  bool closed_group;
  bool unmodeled;
} shell_tokenize_details_t;

/* Semantic tokenizer boundary. Unlike the public diagnostic tokenizer, this
 * rejects syntax outside Shellclave's supported one-shot command model. Set
 * require_complete for consumers which cannot use an unfinished diagnostic
 * prefix; allow_initial_time is false for a slice known to begin after `|` or
 * `|&`. Validation precedes allocation and is performed with the selected
 * grammar policy rather than by a second caller-side scan. On success,
 * optional details->closed_group reports a closing compound delimiter,
 * including a compound with no retained command records. On EPARSE,
 * details->unmodeled distinguishes recognized unsupported builtins. A
 * temporary traversal allocation failure returns SHELL_TOKENIZE_ENOMEM,
 * with NULL and 0 outputs. */
shell_tokenize_status_t shell_tokenize_supported_commands(
    const char *input, size_t input_length, bool allow_initial_time,
    bool require_complete, shell_command_t **commands, size_t *command_count,
    shell_tokenize_details_t *details) SHELL_NONNULL(1, 5, 6);

/* Construct borrowed records from a supported, syntax-validated immutable
 * list (or nested executable body) within the current source operation. The
 * caller already validated its byte domain and selected complete/diagnostic
 * grammar policy. This performs lexical construction, not recursive source
 * validation. Outputs are required storage; allocation or shared resource
 * failures clear them and return ENOMEM or EOVERFLOW, respectively. */
typedef struct {
  size_t group_start, start, end;
} shell_tokenized_case_selector_t;

typedef struct {
  shell_tokenized_case_selector_t items[SHELL_MAX_GROUPS];
  size_t closing_ends[SHELL_MAX_GROUPS];
  uint32_t count, closing_count;
} shell_tokenized_compound_events_t;

/* A complete-grammar cursor gives case headers and arm boundaries their
 * structural roles while retaining ordinary lexer tokens for each body.
 * words is an optional, caller-zeroed destination for skipped arm and selector
 * spans. A step can report both when an arm begins with a nested case.
 * Received pattern or selector spans may also be reported when no token is
 * returned, so syntax consumers inspect words before handling EOF. */
typedef struct {
  bool enabled, saw_case, failed, invalid, closed_case, case_terminator;
  size_t depth;
  bool arm_pending;
  shell_tokenized_compound_events_t *selectors;
} shell_tokenizer_case_cursor_t;

typedef struct {
  size_t start, length;
} shell_tokenizer_case_word_span_t;

typedef struct {
  shell_tokenizer_case_word_span_t header, patterns, selector;
} shell_tokenizer_case_words_t;

bool shell_tokenizer_next_case_structured(shell_tokenizer_state_t *state,
                                          shell_tokenizer_case_cursor_t *cursor,
                                          shell_token_t *token,
                                          shell_tokenizer_case_words_t *words)
    SHELL_NONNULL(1, 2, 3);

/* structure_case selects supported case grammar. selectors can be NULL;
 * otherwise it is an empty destination for source-ordered case selector spans
 * and compound closing delimiters (including braces, subshells and if).
 * On success, optional closed_group reports a closing delimiter even when
 * no flattened command is retained.
 */
shell_tokenize_status_t shell_tokenize_prevalidated_commands(
    const char *input, size_t input_length, bool allow_initial_time,
    shell_command_t **commands, size_t *command_count, bool structure_case,
    shell_tokenized_compound_events_t *selectors, bool *closed_group)
    SHELL_NONNULL(1, 4, 5);

/* Report an unescaped parameter expansion anywhere within one lexical token.
 * This includes a variable adjacent to literal word fragments, such as
 * `--limit=${count}`, without treating that one shell word as several argv
 * entries. The token is required and came from the tokenizer. */
bool shell_tokenizer_token_has_variable(const shell_token_t *token)
    SHELL_NONNULL(1);

/* Tokens borrowing one source buffer belong to the same logical shell word
 * when physically adjacent or separated only by escaped line endings. token
 * is required; end is the preceding fragment's end offset in that source. */
static inline SHELL_NONNULL(1) bool shell_tokenizer_token_continues_word(
    const shell_token_t *token, size_t end) {
  if (end == token->position)
    return true;
  if (end > token->position)
    return false;
  size_t gap = token->position - end;
  const char *text = token->start - gap;
  return shell_source_skip_escaped_line_endings(text, gap, 0) == gap &&
         !shell_source_work_exhausted();
}

static inline bool
shell_tokenizer_has_unsupported_control(const char *input,
                                        size_t input_length) {
  return shell_tokenizer_control_syntax(input, input_length) !=
         SHELL_CONTROL_SYNTAX_NONE;
}

/* Resume after separately framed case grammar. end is an offset in the
 * tokenizer's source, at a body start or just after esac. */
void shell_tokenizer_case_boundary(shell_tokenizer_state_t *tokenizer,
                                   size_t end, bool starts_body)
    SHELL_NONNULL(1);

#endif
