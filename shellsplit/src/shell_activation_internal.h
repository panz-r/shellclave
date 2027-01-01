#ifndef SHELL_ACTIVATION_INTERNAL_H
#define SHELL_ACTIVATION_INTERNAL_H
#include "shell_activation.h"
#include "shell_arithmetic_internal.h"
#include "shell_conditional_internal.h"
#include "shell_tokenizer_full_internal.h"

/* Typed operand roles. Expansion is deliberately independent of the
 * source admission grammar. An indexed scalar requires actual presence;
 * a vector beyond the frame can instead have zero fields. */
typedef enum {
  ACT_LITERAL,
  ACT_CALC,
  ACT_PRODUCT,
  ACT_AUTO_KEY,
  ACT_COMPOSED, /* One bounded expression in the instruction arena. */
  ACT_CASE_LENGTH,
  ACT_CASE_SLICE,
  ACT_CASE_TRIM,
  ACT_CASE_REPLACE,
  ACT_CASE_FOLD,
  ACT_CASE_ARITH,
  ACT_PATHNAME,
  ACT_INDEX,
  ACT_WINDOW, /* Pure offset and optional length before vector expansion. */
  ACT_VECTOR,
  ACT_ITERATOR,
  ACT_MATCH,
  ACT_NAMED,
  ACT_CHOICE,
  ACT_RESULT,
  ACT_SCAN_INDEX,
  ACT_COUNT,
  ACT_MEMBER,
  ACT_KEYS,
  ACT_VALUES,
  ACT_ELEMENT,
  ACT_SIZE
} act_role_t;
typedef struct {
  act_role_t role;
  shell_source_span_t fallback;
  bool nonempty, alternate, conditional;
  shell_source_span_t replacement;
  act_role_t other;
  int other_index;
  shell_source_span_t bytes;
  int index;
  bool limited;
  unsigned length;
} act_word_t;
typedef struct {
  unsigned count;
  shell_source_span_t fields[SHELL_ACT_ARGS];
} act_values_t;
shell_dep_error_t act_expand(const act_word_t *words, unsigned count,
                             shell_act_args_t args,
                             const shell_source_span_t *iterator,
                             act_values_t *out) SHELL_NONNULL(1, 5);

typedef struct {
  shell_act_glob_t events[SHELL_ACT_ARGS];
  unsigned count;
  unsigned char suppliers[SHELL_ACT_ARGS];
  shell_act_match_ref_t matches[SHELL_ACT_ARGS];
  shell_act_row_ref_t rows[SHELL_ACT_ARGS];
} act_trace_t;
typedef struct {
  unsigned definition;
  act_values_t values;
  bool replaced;
  unsigned offset, entry_count;
  act_trace_t trace;
  bool tested;
} act_frame_t;
typedef struct {
  unsigned depth;
  act_frame_t frames[SHELL_SAIR_MAX_ACTIVE_FUNCTIONS];
} act_stack_t;
/* Calls are bounded both structurally and by descent against the nearest
 * matching live definition (including mutual recursion). Sibling calls
 * after unwind do not share a descent obligation. */
shell_dep_error_t act_enter(act_stack_t *stack, unsigned definition,
                            const act_values_t *values, bool tested)
    SHELL_NONNULL(1, 3);
void act_leave(act_stack_t *stack) SHELL_NONNULL(1);

typedef enum { ACT_ALWAYS, ACT_AND, ACT_OR } act_link_t;
typedef struct {
  bool run, tested;
} act_context_t;
/* Left-associative links inspect the previous reached status. Prefix
 * positions are tested regardless of which suffix later executes. */
act_context_t act_context(act_link_t incoming, act_link_t following,
                          bool inherited, unsigned char previous);
typedef enum {
  ACT_FALLTHROUGH,
  ACT_RETURN,
  ACT_ABORT,
  ACT_TERMINATE,
  ACT_HANDOFF,
  ACT_IMAGE_ERROR,
  ACT_BLOCKED,
  ACT_BREAKING,
  ACT_CONTINUING
} act_exit_t;
typedef struct {
  unsigned char byte;
  act_exit_t reason;
  unsigned levels, producer, forwarded, compared;
  unsigned matched; /* Direct reached match only, not compound truth. */
  unsigned parsed;
  bool cursor_preserved; /* At call unwind only. */
  unsigned joined;       /* Token supplying this exact byte, zero for none. */
} act_completion_t;
act_completion_t act_complete(unsigned char raw, bool errexit, bool tested,
                              bool returning);

/* A bounded, source-backed instruction arena. Child ranges are half-open;
 * incoming is the list connector owned by the current instruction. All
 * indices and field spans are established by lowering, not by the model. */
enum {
  ACT_FILES = SHELL_ACT_FILES,
  ACT_OPS = 96,
  ACT_WORDS = 192,
  ACT_CHILDREN = 8,
  ACT_STEPS = 512
};
typedef enum {
  ACT_REQUEST,
  ACT_GROUP,
  ACT_CHILD,
  ACT_PIPELINE,
  ACT_PIPE_OPTION,
  ACT_PIPE_QUERY,
  ACT_EXEC_OPTION,
  ACT_INCLUDE,
  ACT_PATH,
  ACT_LOCAL_PATH,
  ACT_GLOB_SET,
  ACT_GLOB_CLEAR,
  ACT_GLOB_TEST,
  ACT_LOCAL_FLAGS,
  ACT_FIXED,
  ACT_CALL,
  ACT_TRAP,
  ACT_ARRAY_BUILD,
  ACT_ARRAY_MERGE,
  ACT_ARRAY_LOCAL,
  ACT_ARRAY_WRITE,
  ACT_ARRAY_ERASE,
  ACT_ASSIGN,
  ACT_BATCH,
  ACT_READ_ARRAY,
  ACT_RECORD,
  ACT_CAPTURE_PRINT,
  ACT_CAPTURE_PWD,
  ACT_PRINT_STREAM,
  ACT_PERSIST,
  ACT_CD,
  ACT_RESET_PARSER,
  ACT_OPTIONS,
  ACT_MASK,
  ACT_MASK_CAPTURE,
  ACT_PWD,
  ACT_TRANSIENT,
  ACT_PRINT_SET,
  ACT_SHADOW,
  ACT_LOCAL,
  ACT_ATTRIBUTE,
  ACT_UNSET,
  ACT_DUP_WRITER,
  ACT_MOVE_WRITER,
  ACT_WRITER,
  ACT_CLOSE_WRITER,
  ACT_DRAIN,
  ACT_SAVE_JOB,
  ACT_WAIT,
  ACT_TERMINATE_LAST,
  ACT_TERMINATE_BYTE,
  ACT_TERMINATE_VALUE,
  ACT_RETURN_BYTE,
  ACT_RETURN_VALUE,
  ACT_IF,
  ACT_CASE,
  ACT_ARM,
  ACT_COUNTED,
  ACT_FOR,
  ACT_WHILE,
  ACT_UNTIL,
  ACT_LIST,
  ACT_BREAK,
  ACT_CONTINUE,
  ACT_REPLACE,
  ACT_SHIFT,
  ACT_SHIFT_OPTIONS,
  ACT_LOCALE,
  ACT_LENGTH,
  ACT_ARG_LENGTH,
  ACT_LET,
  ACT_NUMBER,
  ACT_ARITY,
  ACT_ARITY_COMPARE,
  ACT_CONDITION,
  ACT_TEST,
  ACT_RETURN_LAST
} act_kind_t;
typedef enum { ACT_OPEN, ACT_DUP, ACT_MOVE, ACT_CLOSE } act_redir_kind_t;
typedef struct {
  act_redir_kind_t kind;
  bool both;
  unsigned dst, src;
  shell_act_access_t mode;
  act_word_t target;
  shell_source_span_t site;
} act_redir_t;
enum { ACT_ARM_STOP, ACT_ARM_FORCE, ACT_ARM_RETEST };
typedef struct {
  act_kind_t kind;
  act_link_t incoming;
  shell_source_span_t wait_name;
  bool next_job;
  shell_source_span_t site, head;
  shell_source_span_t argv_zero;
  bool handoff, empty_environment, expand_image, end_options;
  bool declare_capture;
  shell_source_span_t capture;
  bool stage_count, stage_reverse;
  shell_record_reader_t reader; /* ACT_RECORD only. */
  unsigned input_fd;
  unsigned stage_index; /* One plus direct PIPESTATUS subscript. */
  unsigned first_action, actions;
  unsigned words, count, definition, end, then_start, else_start;
  shell_source_span_t descriptor_source;
  bool pipe_both;
  bool background, negated, override_path, exporting, status_subject,
      arity_subject;
  shell_source_span_t environment_name;
  act_word_t prefix;
  unsigned char value;
} act_op_t;
typedef struct {
  shell_source_span_t site, name, value, format;
  unsigned depth, owner, ordinal;
  uint64_t lost;
  bool missing;
  bool exported;
} act_write_t;
typedef struct {
  const char *source;
  shell_source_span_t site;
  const shell_act_fd_t *output;
  const shell_act_bytes_t *bytes;
  shell_act_args_t actual;
  unsigned ordinal;
  const shell_act_row_ref_t
      *rows; /* Borrowed parallel to actual, or NULL for non-printf output. */
} act_print_t;
/* One reached array installation, prior to notifying individual rows. */
typedef struct {
  shell_source_span_t target, site;
  unsigned feed, ordinal, scope, depth, first, count, population;
  bool split;
} act_fill_t;
typedef struct {
  bool discarded;   /* One skipped interval; carries no field provenance. */
  bool split_array; /* Actual read -a fields, not fixed target slots. */
  bool partial; /* Unterminated bulk item, independent of builtin success. */
  shell_source_span_t target; /* Writable array name, absent on scalar read. */
  unsigned bulk; /* First input event in this fill, zero on scalar read. */
  const shell_act_record_t *record;
  shell_source_span_t site;
  unsigned feed, origin, identity, ordinal, fd;
  const shell_act_iteration_t *iteration;
} act_record_event_t;
/* One reached primary, after updating the register. Bank spans
 * remain stable, including across nested calls. Group length zero
 * denotes a failed match, independent of Boolean negation. */
typedef struct {
  shell_source_span_t pattern, subject, whole, group;
  shell_act_row_ref_t row;
  shell_act_match_ref_t parent;
  unsigned identity, activation, iteration, child, worker, ordinal;
} act_match_event_t;
/* Synchronous position transition. Both vectors are borrowed
 * until the callback returns. Failed shifts leave the view unchanged. */
typedef struct {
  const shell_act_call_t *call;
  shell_act_args_t before, after;
  shell_source_span_t site;
  unsigned amount, offset;
  unsigned char raw;
  bool replace, replaced;
} act_position_t;
struct act_registration;
typedef struct {
  const char *source;
  /* Definition ranges precede the root entry point. */
  unsigned entry, definitions, root_end;
  shell_dep_error_t (*on_match)(void *, const char *,
                                const act_match_event_t *);
  void (*on_fill)(void *, const act_fill_t *);
  void (*on_record)(void *, const act_record_event_t *);
  shell_dep_error_t (*on_terminal)(void *, const shell_act_request_t *);
  shell_dep_error_t (*on_persist)(void *, const shell_act_request_t *);
  void (*on_print)(void *, const act_print_t *);
  shell_dep_error_t (*on_install)(void *, const shell_act_install_t *,
                                  const struct act_registration *);
  void (*on_write)(void *, const char *, const act_write_t *);
  const shell_act_descent_t *descent;
  shell_source_span_t counter_array;
  shell_source_span_t counter_name;
  const shell_act_numbers_t *numbers;
  const shell_source_span_t *exit_pool;
  unsigned exit_pool_count;
  size_t bank_size;
  bool handoffs;
  const shell_act_navigation_t *location;
  shell_act_image_fn image_outcomes;
  void *image_context;
  unsigned (*choose_directory)(void *, unsigned);
  shell_dep_error_t (*on_directory)(void *, const shell_act_request_t *);
  const shell_source_span_t *mask_spellings;
  unsigned spelling_count;
  shell_dep_error_t (*on_counter)(void *, const shell_act_iteration_t *,
                                  shell_arithmetic_for_phase_t,
                                  const shell_arithmetic_for_result_t *,
                                  unsigned);
  shell_dep_error_t (*on_mask)(void *, unsigned, shell_source_span_t, unsigned);
  const shell_act_parser_t *parser;
  shell_dep_error_t (*on_scan)(void *, const char *,
                               const shell_act_parse_event_t *,
                               const shell_act_call_t *);
  shell_dep_error_t (*on_position)(void *, const act_position_t *);
  void (*on_shift)(void *, const shell_act_call_t *, unsigned, unsigned, bool,
                   shell_source_span_t, unsigned);
  const shell_product_table_t *products;
  bool collecting; /* Discovery only; never execute unresolved product indices.
                    */
  bool uses_matches;
  bool uses_parser;
  bool uses_mask;
  unsigned entry_mask; /* Encoded as value + 1; zero disables tracking. */
  bool uses_cd;
  bool uses_next;
  bool conditions;
  bool scalar_output;
  shell_source_span_t array_indices;
  bool needs_keys;
  bool indexed_arrays;
  bool subshells, has_children, braces;
  const shell_act_args_t *positionals;
  void (*on_remaining)(void *, const char *, shell_act_args_t, unsigned);
  bool extended_loops, case_dispatch, pipefail, foreground_pipes, choices,
      results;
  void (*stage_scope)(
      void *, const shell_act_stage_t *); /* NULL stage ends the scope. */
  shell_dep_error_t (*before_pipeline)(void *, const shell_act_pipeline_t *);
  shell_dep_error_t (*on_pipeline)(void *, const shell_act_pipeline_t *);
  void (*on_branch)(void *, const shell_act_decision_t *, unsigned,
                    act_completion_t);
  /* One completion per visited arm, before any subsequent retest.
   * No completion on blocked paths. */
  void (*on_arm_end)(void *, const shell_act_case_t *, unsigned,
                     act_completion_t);
  void (*on_case_end)(void *, const shell_act_case_t *, unsigned);
  unsigned case_probe_limit;
  unsigned lexical_loops; /* Lowering only, reset at definition boundaries. */
  const shell_act_directory_t *directory;
  unsigned options;
  bool single_input, uses_patterns;
  void (*on_options)(void *, shell_source_span_t, unsigned, unsigned);
  const shell_act_initial_t *initial;
  unsigned initial_count;
  /* Optional synchronous observation in the same context as the
   * external model. Called only on an actual activation. */
  void (*on_call)(void *, shell_source_span_t, shell_source_span_t, unsigned);
  void (*on_binding)(void *, const char *, const shell_act_call_t *,
                     const shell_act_child_t *, shell_source_span_t, unsigned);
  shell_dep_error_t (*on_enter)(void *, const char *, const shell_act_call_t *);
  shell_dep_error_t (*on_unwind)(void *, const char *, const shell_act_call_t *,
                                 act_completion_t, shell_act_args_t,
                                 shell_source_span_t, unsigned, unsigned, bool);
  /* Called after a completed body, including a nonlocal transfer.
   * A blocked or unproved body supplies no completion evidence. */
  void (*on_list)(void *, const char *, const shell_act_iteration_t *,
                  unsigned);
  void (*on_pass)(void *, const shell_act_iteration_t *, unsigned, unsigned,
                  act_completion_t);
  const shell_act_search_t *search;
  const shell_act_file_t *files;
  unsigned file_count;
  struct {
    unsigned begin, end;
  } ranges[ACT_FILES];
  struct {
    shell_source_span_t name;
    unsigned begin, end;
  } defs[SHELL_SAIR_MAX_ACTIVE_FUNCTIONS];
  const shell_act_io_t *io; /* NULL without descriptor analysis. */
  unsigned (*choose_job)(
      void *,
      unsigned); /* Optional zero-based rank within a nonempty eligible set. */
  unsigned (*choose_image)(void *,
                           unsigned); /* Rank among feasible outcomes. */
  bool (*choose_open)(void *); /* Optional finite exploration callback. */
  shell_dep_error_t (*on_open)(void *, const shell_act_open_t *, bool);
  /* Successful submissions and completed wait boundaries. Tokens are
   * one-based, retired bits index token-1. No join on blocked wait. */
  void (*on_fork)(void *, unsigned, shell_source_span_t, unsigned);
  void (*on_retire)(void *, const char *, const shell_act_join_t *, unsigned);
  void (*on_join)(void *, uint32_t, shell_source_span_t, unsigned);
  void *observer; /* Borrowed setup consumer state when on_open is set. */
  act_redir_t redirect[ACT_WORDS];
  unsigned redirects;
  unsigned nodes;
  shell_condition_node_t predicates[ACT_OPS];
  act_op_t ops[ACT_OPS];
  unsigned count;
  act_word_t words[ACT_WORDS];
  unsigned used;
  bool errexit, uses_jobs, uses_locale, uses_exit, uses_read;
  shell_source_span_t coprocess;
  unsigned character_mode;
} act_program_t;
shell_dep_error_t act_analyze(const act_program_t *program,
                              shell_act_model_fn model, void *context,
                              shell_act_report_t *out) SHELL_NONNULL(1, 2, 4);

/* Decode only one complete word. Literal values are source substrings,
 * not quote-containing token spellings. Empty iterator means no binding. */
bool act_operand(const char *source, shell_source_span_t word,
                 shell_source_span_t iterator, act_word_t *out)
    SHELL_NONNULL(1, 4);

/* Decode a single lexical request and its right connector. The
 * enclosing owner remains responsible for complete list coverage. */
typedef struct {
  shell_source_span_t head, site;
  act_word_t words[SHELL_ACT_ARGS];
  unsigned count, after;
  shell_source_span_t capture;
  bool save, assign, local, override_path, exporting;
  shell_source_span_t environment_name;
  act_word_t prefix;
  act_link_t next;
  bool pipe_next, merge;
  bool background;
  shell_source_span_t wait_name;
  bool next_job;
} act_request_t;
shell_dep_error_t act_request(const char *source, unsigned start, unsigned end,
                              shell_source_span_t iterator, act_request_t *out)
    SHELL_NONNULL(1, 5);

typedef struct {
  shell_loop_span_t spans[SHELL_MAX_GROUPS];
  size_t count;
  unsigned root, functions[SHELL_SAIR_MAX_ACTIVE_FUNCTIONS], definitions;
  bool errexit;
} act_inventory_t;
/* Complete source eligibility, independent of body request lowering. */
shell_dep_error_t act_inventory(const char *source, size_t length,
                                act_inventory_t *out) SHELL_NONNULL(1, 3);

/* A private compiled plan owns structural indices, never source bytes.
 * Only expose a program on complete lowering. */
shell_dep_error_t act_compile(const char *source, size_t length,
                              act_program_t *out) SHELL_NONNULL(1, 3);

/* Job tokens are one-based submission identities, never PID values.
 * A completed worker can remain unjoined. Tokens are never recycled. */
enum { ACT_JOBS = 32 };
typedef enum {
  ACT_BIND_BYTES,
  ACT_BIND_ARRAY,
  ACT_BIND_RESULT,
  ACT_BIND_UNSET,
  ACT_BIND_JOB,
  ACT_BIND_WRITER
} act_binding_kind_t;
typedef struct {
  shell_source_span_t name, value;
  act_binding_kind_t kind;
  uint16_t parsed; /* Event identity, zero without parser evidence. */
  bool argument;
  bool latent; /* A bare export does not establish absence at entry. */
  shell_act_match_ref_t match;
  shell_act_row_ref_t row;
  unsigned char supplier;  /* One plus external capture ordinal. */
  shell_act_glob_t origin; /* Zero pattern length for ordinary bytes. */
  bool exported; /* Attribute of the destination in this dynamic scope. */
  unsigned scope;
  union {
    unsigned token;
    struct {
      unsigned char byte;
      unsigned source, stage, pipeline, joined;
      bool width;
    } result;
  };
} act_binding_t;
/* A bounded, sorted sparse map. Numbers and canonical source spellings
 * stay together. No allocation proportional to the largest key. */
typedef struct {
  unsigned number;
  shell_source_span_t key, value;
  shell_act_row_ref_t row;
  unsigned char
      supplier; /* One plus producing request, zero without direct transfer. */
  shell_act_match_ref_t match;
  unsigned version;
} act_cell_t;
typedef struct {
  unsigned count;
  act_cell_t cells[SHELL_ACT_ARGS];
} act_array_t;

typedef struct {
  shell_act_scan_pos_t pos;
  shell_source_span_t cluster;
  unsigned owner;
  shell_act_parse_event_t event;
} option_cursor_t;
typedef struct {
  unsigned identity;
  shell_source_span_t pattern, group[2];
} act_match_state_t;
enum { ACT_ARRAYS = 8 };
typedef struct {
  shell_source_span_t cwd;
  unsigned creation; /* Mask + 1; zero if untracked. */
  const shell_product_table_t *products;
  const act_program_t *numeric_program; /* Live arithmetic operand context. */
  unsigned numeric_mode;
  unsigned char numeric_status;
  act_match_state_t rematch;
  option_cursor_t scanner;
  const shell_act_parser_t *parser;
  unsigned array_count, array_clock;
  act_array_t arrays[ACT_ARRAYS];
  uint32_t live, completed;
  /* One named regular-input drain. Bits denote distinct parent writer
   * descriptors, not variables which happen to contain their numbers.
   * The initial writer always owns bit zero. */
  struct {
    shell_source_span_t name;
    unsigned child, issued;
    uint32_t writers;
    unsigned char completion;
  } pipe;
  const shell_act_initial_t *initial;
  unsigned initial_count;
  act_binding_t saved[ACT_OPS];
  unsigned bindings;
  unsigned issued, peak;
  unsigned char status[ACT_JOBS];
  shell_source_span_t sites[ACT_JOBS];
} act_jobs_t;
shell_dep_error_t act_launch(act_jobs_t *jobs, shell_source_span_t site,
                             unsigned *token) SHELL_NONNULL(1, 3);
shell_dep_error_t act_finish(act_jobs_t *jobs, unsigned token,
                             unsigned char raw) SHELL_NONNULL(1);

/* Empty source selector denotes $!. Explicit names are ordinary
 * mutable scalars certified by the entry profile. Saving an alias copies
 * the token, not a reference to the source variable. */
shell_dep_error_t act_select_job(const act_jobs_t *jobs, const char *source,
                                 shell_source_span_t selector, unsigned *out)
    SHELL_NONNULL(1, 2, 4);
shell_dep_error_t act_save_job(act_jobs_t *jobs, const char *source,
                               shell_source_span_t name,
                               shell_source_span_t selector)
    SHELL_NONNULL(1, 2);

/* Under uninterrupted wait with no monitor mode or PID recycling,
 * a nonzero child status still retires that child. No operands joins
 * all and returns zero. Repeated/stale handles remain unproved. */
shell_dep_error_t act_join(act_jobs_t *jobs, const char *source,
                           const shell_source_span_t *selectors, unsigned count,
                           unsigned char *raw) SHELL_NONNULL(1, 2, 5);

/* Single typed name table. All names and exact byte values borrow the
 * immutable program source. A missing entry is unknown, never set-empty.
 * A lookup is borrowed only until the next store or scope change. */
const act_binding_t *act_lookup(const act_jobs_t *state, const char *s,
                                shell_source_span_t name) SHELL_NONNULL(1, 2);
shell_dep_error_t act_store(act_jobs_t *state, const char *s,
                            act_binding_t binding) SHELL_NONNULL(1, 2);

/* Resolve ordinary names at use, then apply the same scalar/vector plan
 * as a positional-only request. No conversion of PID values to bytes. */
shell_dep_error_t act_expand_bound(const act_jobs_t *state, const char *source,
                                   const act_word_t *words, unsigned count,
                                   shell_act_args_t args,
                                   const shell_source_span_t *iterator,
                                   act_values_t *out) SHELL_NONNULL(1, 2, 3, 7);

/* A local declaration pushes a shadow only once per frame. Writes from
 * nested functions update the nearest visible binding. Unwind preserves
 * unrelated global writes even if created after the local declaration. */
shell_dep_error_t act_declare(act_jobs_t *state, const char *s,
                              act_binding_t binding, unsigned depth)
    SHELL_NONNULL(1, 2);
void act_unbind(act_jobs_t *state, unsigned depth) SHELL_NONNULL(1);

/* A length comparison has two possible interpretations when the entry
 * locale is not fixed. Agreement on the relation is sufficient even
 * when the measured sizes differ. */
typedef enum { ACT_LT, ACT_LE, ACT_EQ, ACT_NE, ACT_GE, ACT_GT } act_compare_t;
typedef struct {
  shell_source_span_t name;
  unsigned limit;
  act_compare_t op;
} act_length_t;
shell_dep_error_t act_length_test(const act_jobs_t *state, const char *s,
                                  const act_length_t *test, unsigned mode,
                                  unsigned char *raw) SHELL_NONNULL(1, 2, 3, 5);

/* Shared entry checks for deterministic and alternative-outcome runs. */
shell_dep_error_t act_prepare(const char *source, size_t length,
                              const shell_act_entry_t *entry,
                              act_program_t *out) SHELL_NONNULL(1, 3, 4);

/* A single direct action word with one data field. The plan retains
 * the two expansion times; no shell text is synthesized or executed. */
typedef enum {
  ACT_EXIT_DEFAULT,
  ACT_EXIT_CAPTURE,
  ACT_EXIT_LOOKUP,
  ACT_EXIT_IGNORE,
  ACT_EXIT_LIST,
  ACT_EXIT_LITERAL
} act_action_kind_t;
typedef struct {
  act_action_kind_t kind;
  bool protected_value; /* Entire capture enclosed by literal single quotes. */
  shell_source_span_t command, name, site;
} act_action_t;
bool act_action_decode(const char *source, shell_source_span_t word,
                       act_action_t *out) SHELL_NONNULL(1, 3);

typedef struct act_registration {
  act_action_t action;
  shell_source_span_t registered;
  shell_act_glob_t origin;
  bool known;
  shell_act_match_ref_t match;
  shell_act_row_ref_t row;
  unsigned char supplier;
  unsigned position;
  const act_word_t *window; /* Borrow a late vector plan through termination. */
  bool status;
  unsigned source;
} act_registration_t;
/* A deferred action may be registered before its name has an ordinary
 * value. It still needs exact field evidence at the reached exit. */
shell_dep_error_t act_register(const act_jobs_t *state, const char *s,
                               const act_action_t *action,
                               act_registration_t *out)
    SHELL_NONNULL(1, 2, 3, 4);
shell_dep_error_t act_exit_field(const act_jobs_t *state, const char *s,
                                 const act_registration_t *registration,
                                 shell_source_span_t *out)
    SHELL_NONNULL(1, 2, 3, 4);

/* Snapshots of a descriptor number do not duplicate the writer. Closing
 * one endpoint invalidates every spelling for it, without closing aliases
 * created by a real descriptor duplicate. */
shell_dep_error_t act_writer_bind(act_jobs_t *state, const char *s,
                                  shell_source_span_t name, unsigned token)
    SHELL_NONNULL(1, 2);
shell_dep_error_t act_writer_select(const act_jobs_t *state, const char *s,
                                    shell_source_span_t name, unsigned *token)
    SHELL_NONNULL(1, 2, 4);

/* Descriptor actions under successful setup. Destination is the
 * variable receiving the newly allocated descriptor, not a close of
 * whatever descriptor it previously named. */
shell_dep_error_t act_writer_duplicate(act_jobs_t *state, const char *s,
                                       shell_source_span_t dst,
                                       shell_source_span_t src, bool move)
    SHELL_NONNULL(1, 2);
shell_dep_error_t act_writer_close(act_jobs_t *state, const char *s,
                                   shell_source_span_t name)
    SHELL_NONNULL(1, 2);

/* The named PID is stable only while the original drain cannot have
 * completed. Explicit saved handles remain valid after the final close. */
shell_dep_error_t act_drain_start(act_jobs_t *state, shell_source_span_t name,
                                  shell_source_span_t site,
                                  unsigned char after_eof) SHELL_NONNULL(1);
bool act_drain_pid(const act_jobs_t *state, const char *source,
                   shell_source_span_t name) SHELL_NONNULL(1, 2);
shell_dep_error_t act_drain_capture(act_jobs_t *state, const char *source,
                                    shell_source_span_t name,
                                    shell_source_span_t pid)
    SHELL_NONNULL(1, 2);

/* A blocked result has no status byte. An operandless barrier does
 * not claim a retirement order among the other submitted workers. */
shell_dep_error_t act_wait_boundary(act_jobs_t *jobs, const char *source,
                                    const shell_source_span_t *selectors,
                                    unsigned count, act_completion_t *out)
    SHELL_NONNULL(1, 2, 5);

/* A single direct child request inside the tokenizer-owned coprocess
 * brace. The declaration, command and continuation have independent
 * source spans. No argument expansion is performed by this scanner. */
typedef struct {
  shell_source_span_t name, site;
  act_request_t child;
  unsigned next;
} act_drain_header_t;
shell_dep_error_t act_drain_header(const char *source, unsigned start,
                                   unsigned end, const shell_loop_span_t *brace,
                                   act_drain_header_t *out)
    SHELL_NONNULL(1, 4, 5);

/* Source roles only. Bind the exact named writer subscript or one
 * persistent exec close. Other descriptor operations remain unknown. */
shell_dep_error_t act_writer_statement(const char *source, unsigned start,
                                       unsigned end, shell_source_span_t owner,
                                       act_op_t *op, unsigned *after)
    SHELL_NONNULL(1, 5, 6);

shell_dep_error_t act_read_index(const char *source, shell_source_span_t path,
                                 const shell_act_file_t *files, unsigned count,
                                 unsigned *out) SHELL_NONNULL(1, 5);

shell_dep_error_t act_bank_check(const char *source, size_t size,
                                 const shell_act_file_t *files, unsigned count)
    SHELL_NONNULL(1);

/* Takes a validated bank. Discard the whole program on refusal. */
shell_dep_error_t act_bank_compile(act_program_t *program,
                                   const shell_act_file_t *files,
                                   unsigned count) SHELL_NONNULL(1);

const shell_act_candidate_t *act_candidate(const shell_act_search_t *search,
                                           const char *name, size_t length)
    SHELL_NONNULL(1, 2);

shell_dep_error_t act_resolve(const shell_act_search_t *search,
                              const char *head, size_t length, uint64_t *out)
    SHELL_NONNULL(1, 2, 4);

shell_dep_error_t act_initial_check(const char *s, size_t size,
                                    const shell_act_initial_t *seed,
                                    unsigned count) SHELL_NONNULL(1, 3);

shell_dep_error_t act_export(act_jobs_t *state, const char *source,
                             shell_source_span_t name, bool enabled)
    SHELL_NONNULL(1, 2);

shell_dep_error_t act_directory_check(const char *source, size_t size,
                                      const shell_act_directory_t *dir)
    SHELL_NONNULL(1, 3);

shell_dep_error_t act_component(const char *source, shell_source_span_t pattern,
                                shell_source_span_t name, bool *match)
    SHELL_NONNULL(1, 4);

/* A nonempty admitted pattern, validated directory and disjoint output. */
shell_dep_error_t act_matches(const char *source, shell_source_span_t pattern,
                              const shell_act_directory_t *dir, bool dot,
                              act_values_t *out) SHELL_NONNULL(1, 3, 5);

shell_act_glob_action_t act_glob_finish(shell_source_span_t word,
                                        unsigned options, act_values_t *fields)
    SHELL_NONNULL(3);

shell_dep_error_t act_glob_word(const char *source, shell_source_span_t word,
                                const shell_act_directory_t *dir,
                                unsigned options, act_values_t *out,
                                shell_act_glob_t *event)
    SHELL_NONNULL(1, 3, 5, 6);

typedef struct {
  unsigned char suppliers[SHELL_ACT_ARGS];
  act_values_t values;
  shell_act_glob_t events[SHELL_ACT_ARGS];
  unsigned used;
  bool failed;
  shell_act_match_ref_t matches[SHELL_ACT_ARGS];
  shell_act_row_ref_t rows[SHELL_ACT_ARGS];
} act_globs_t;
shell_dep_error_t act_glob_args(const char *source, const act_jobs_t *state,
                                const act_word_t *words, unsigned count,
                                shell_act_args_t args,
                                const shell_source_span_t *iterator,
                                const shell_act_directory_t *dir,
                                unsigned options, const act_frame_t *frame,
                                act_globs_t *out) SHELL_NONNULL(1, 2, 3, 10);

bool act_pattern_word(const char *source, shell_source_span_t word)
    SHELL_NONNULL(1);

shell_dep_error_t act_project_globs(const act_trace_t *trace, unsigned first,
                                    unsigned count, unsigned word,
                                    act_globs_t *out) SHELL_NONNULL(1, 5);

/* Uses the count from the already successful expansion. */
shell_dep_error_t act_forward(const act_trace_t *trace, unsigned offset,
                              act_word_t word, shell_act_args_t args,
                              unsigned width, unsigned position,
                              act_globs_t *out) SHELL_NONNULL(1, 7);

shell_dep_error_t act_locate(const char *s, shell_source_span_t word,
                             const shell_act_directory_t *dir,
                             shell_act_directory_t *out, unsigned *skip)
    SHELL_NONNULL(1, 3, 4, 5);

/* Compile a tokenizer-owned half-open list before body lowering.
 * Only the published arena prefix is live on refusal. */
shell_dep_error_t act_list_words(act_program_t *program, unsigned at,
                                 unsigned end, bool positional, act_op_t *owner)
    SHELL_NONNULL(1, 5);

/* The vector contains the actual fields, with no closing delimiter. */
shell_dep_error_t act_predicate(const char *s, const shell_source_span_t *v,
                                unsigned count, unsigned char *raw)
    SHELL_NONNULL(1, 2, 4);

shell_dep_error_t act_status_operand(const char *source,
                                     shell_source_span_t span,
                                     unsigned char *out) SHELL_NONNULL(1, 3);

/* Borrow the selected value, not its mutable binding. */
typedef struct {
  const char *bytes;
  size_t length;
  char decimal[3];
  const act_jobs_t *bindings;
  shell_act_args_t positional;
  unsigned char live_status;
  unsigned *probes; /* Optional cumulative budget counter. */
  unsigned mode;
} act_subject_t;
shell_dep_error_t act_subject(const char *s, const act_jobs_t *state,
                              const act_word_t *word, shell_act_args_t args,
                              act_subject_t *out) SHELL_NONNULL(1, 2, 3, 5);

/* out must remain at its address for the duration of dispatch. */
void act_status_subject(unsigned char status, act_subject_t *out)
    SHELL_NONNULL(2);

/* The tokenizer has framed one arm from first pattern through ')'. */
shell_dep_error_t act_clause(const char *s, shell_source_span_t patterns,
                             const act_subject_t *subject, bool *hit)
    SHELL_NONNULL(1, 3, 4);

/* Traverses only direct arms of one lowered case owner. end denotes no match.
 */
shell_dep_error_t act_next_arm(const act_program_t *p, unsigned at,
                               unsigned end, const act_subject_t *subject,
                               unsigned *out) SHELL_NONNULL(1, 4, 5);

/* A direct CASE_ARM span in the original immutable tokenizer input. */
shell_dep_error_t act_arm_header(const char *s, const shell_loop_span_t *span,
                                 act_op_t *out) SHELL_NONNULL(1, 2, 3);

shell_dep_error_t act_selector(act_program_t *p, shell_source_span_t selector,
                               bool positional, act_op_t *op)
    SHELL_NONNULL(1, 4);

shell_dep_error_t act_fd_seed(unsigned read_mask, unsigned write_mask,
                              shell_act_fds_t *out) SHELL_NONNULL(3);

/* Internal descriptor indices have already been range checked. */
bool act_fd_dup(shell_act_fds_t *f, unsigned dst, unsigned src)
    SHELL_NONNULL(1);

void act_fd_close(shell_act_fds_t *f, unsigned dst) SHELL_NONNULL(1);
/* Move operands must be distinct. */
bool act_fd_move(shell_act_fds_t *f, unsigned dst, unsigned src)
    SHELL_NONNULL(1);

void act_fd_open(shell_act_fds_t *f, unsigned dst, shell_act_access_t mode,
                 shell_source_span_t path, unsigned serial) SHELL_NONNULL(1);

shell_dep_error_t act_fd_target(const act_jobs_t *jobs, const char *s,
                                act_word_t word, shell_act_args_t args,
                                shell_source_span_t *out)
    SHELL_NONNULL(1, 2, 5);

shell_dep_error_t act_try_open(shell_act_fds_t *f, const shell_act_io_t *io,
                               const shell_act_open_t *q, bool *ok)
    SHELL_NONNULL(1, 2, 3, 4);

shell_dep_error_t act_setup(const act_program_t *p, const act_op_t *op,
                            const act_jobs_t *jobs, shell_act_args_t args,
                            shell_act_report_t *report, shell_act_fds_t *f,
                            unsigned worker, bool *ok)
    SHELL_NONNULL(1, 2, 3, 5, 6, 8);

bool act_fd_prefix(const char *s, unsigned at, unsigned end, unsigned *pos,
                   unsigned *dst) SHELL_NONNULL(1, 4, 5);

bool act_fd_parse(const char *s, unsigned start, unsigned end, act_redir_t *out,
                  unsigned *after) SHELL_NONNULL(1, 4, 5);

bool act_input_redirect(const act_program_t *p, const act_op_t *op)
    SHELL_NONNULL(1, 2);

/* Nonempty complete vector in lexical order, before negation. */
unsigned char act_pipe_result(const unsigned char *v, unsigned n, bool pipefail)
    SHELL_NONNULL(1);

/* One-based dynamic run, zero-based stage in a bounded group. */
void act_pipe_bind(shell_act_fds_t *fds, unsigned run, unsigned at,
                   unsigned count) SHELL_NONNULL(1);

unsigned act_pipe_mask(const shell_act_fds_t *fds, unsigned link, bool read)
    SHELL_NONNULL(1);

typedef shell_act_pipeline_t act_pipe_run_t;
void act_pipe_finish(act_pipe_run_t *run) SHELL_NONNULL(1);

shell_dep_error_t act_pipe_shape(const act_program_t *p, unsigned begin,
                                 unsigned end) SHELL_NONNULL(1);

shell_dep_error_t act_pipe_scalar(const shell_act_pipeline_t *run, int index,
                                  bool count, unsigned char *out)
    SHELL_NONNULL(1, 4);

bool act_pipe_link(const char *s, unsigned pos, unsigned end, bool *both,
                   unsigned *after) SHELL_NONNULL(1, 4, 5);

shell_dep_error_t act_pipe_group(act_program_t *p, unsigned first,
                                 act_link_t incoming, bool negated)
    SHELL_NONNULL(1);

shell_dep_error_t act_presence(const act_jobs_t *jobs, const char *s,
                               act_word_t ref, shell_act_args_t args,
                               bool nonempty, bool *present)
    SHELL_NONNULL(1, 2, 6);

shell_dep_error_t act_choose(const act_jobs_t *jobs, const char *s,
                             act_word_t choice, shell_act_args_t args,
                             act_word_t *out) SHELL_NONNULL(1, 2, 5);

bool act_choice_decode(const char *s, shell_source_span_t word, act_word_t *out)
    SHELL_NONNULL(1, 3);

/* Fresh completed pipeline only. Width has no producing request. */
typedef struct {
  unsigned pipeline, stage, source;
  unsigned char byte;
} act_member_t;
shell_dep_error_t act_member(const shell_act_pipeline_t *, bool, unsigned, bool,
                             bool, act_member_t *) SHELL_NONNULL(1, 6);

shell_dep_error_t act_array_put(act_array_t *, const char *,
                                shell_source_span_t, shell_source_span_t)
    SHELL_NONNULL(1, 2);

/* A NULL hit on success proves a hole, not an empty stored element. */
shell_dep_error_t act_array_find(const act_array_t *, const char *,
                                 shell_source_span_t, const act_cell_t **)
    SHELL_NONNULL(1, 2, 4);

/* Arrays have stable slot IDs, not indices into the compacted binding table. */
shell_dep_error_t act_array_install(act_jobs_t *, const char *,
                                    shell_source_span_t, const act_array_t *)
    SHELL_NONNULL(1, 2, 4);
const act_array_t *act_array_get(const act_jobs_t *, const char *,
                                 shell_source_span_t) SHELL_NONNULL(1, 2);

shell_dep_error_t act_element(const act_jobs_t *, const char *, act_word_t,
                              shell_act_args_t, const act_cell_t **)
    SHELL_NONNULL(1, 2, 5);

/* Each plan entry is a pair of words: explicit key, scalar value. */
shell_dep_error_t act_array_build(act_jobs_t *, const act_program_t *,
                                  const act_op_t *, shell_act_args_t,
                                  const act_frame_t *, unsigned)
    SHELL_NONNULL(1, 2, 3);

/* after equals start for a non-array statement. No partial plan on error. */
shell_dep_error_t act_array_compile(act_program_t *, unsigned, unsigned,
                                    act_link_t, unsigned *) SHELL_NONNULL(1, 5);

/* Quoted or bare scalar subject where splitting is suppressed.
 * Callers must still exclude vector-valued roles. */
bool act_array_subject(const char *, shell_source_span_t, act_word_t *)
    SHELL_NONNULL(1, 3);
bool act_array_word(const char *, shell_source_span_t, act_word_t *)
    SHELL_NONNULL(1, 3);

bool act_array_target(const char *, shell_source_span_t, act_word_t *)
    SHELL_NONNULL(1, 3);

shell_dep_error_t act_array_erase(act_jobs_t *, const char *, act_word_t,
                                  shell_act_args_t) SHELL_NONNULL(1, 2);

/* Drop the specified slot immediately before its binding is discarded. */
void act_array_release(act_jobs_t *, unsigned) SHELL_NONNULL(1);

/* Borrowed until a write to the array store. */
typedef struct {
  const act_cell_t *cells;
  unsigned count, population;
} act_window_t;
shell_dep_error_t act_array_window(const act_jobs_t *, const char *, act_word_t,
                                   act_window_t *) SHELL_NONNULL(1, 2, 4);

shell_dep_error_t act_match_decimal(act_jobs_t *, shell_act_report_t *,
                                    const char *,
                                    const shell_conditional_primary_t *, bool,
                                    bool *, const shell_source_span_t *)
    SHELL_NONNULL(1, 2, 3, 4, 6);

bool act_match_word(const char *, shell_source_span_t, bool, act_word_t *)
    SHELL_NONNULL(1, 4);

static inline SHELL_NONNULL(1) shell_act_match_ref_t
    act_match_origin(const act_jobs_t *state, unsigned group) {
  if (!state->rematch.group[group].length)
    return (shell_act_match_ref_t){0};
  return (shell_act_match_ref_t){state->rematch.identity, group,
                                 state->rematch.pattern};
}

static inline SHELL_NONNULL(1, 2) shell_source_span_t
    act_match_value(const act_jobs_t *state, const act_word_t *word) {
  shell_source_span_t group = state->rematch.group[word->index];
  return word->conditional && ((group.length != 0) == word->alternate)
             ? word->fallback
             : group;
}
static inline SHELL_NONNULL(1, 2) shell_act_match_ref_t
    act_match_ref(const act_jobs_t *state, const act_word_t *word,
                  unsigned offset) {
  if (word->alternate)
    return (shell_act_match_ref_t){0};
  return act_match_origin(state, (unsigned)word->index + offset);
}

/* A decoded, reached invocation. No dynamic payload is cached in the program.
 */
typedef struct {
  shell_act_batch_plan_t batch;
  shell_source_span_t head;
  bool columns; /* One read occurrence, one identity per physical row. */
  unsigned prior_events;
  unsigned batch_origin, input_fd;
} act_batch_spec_t;
shell_dep_error_t act_batch_parse(const char *, const shell_source_span_t *,
                                  unsigned, act_batch_spec_t *)
    SHELL_NONNULL(1, 2, 4);
shell_dep_error_t act_batch_store(act_jobs_t *, const act_program_t *,
                                  const act_batch_spec_t *,
                                  const shell_act_batch_t *)
    SHELL_NONNULL(1, 2, 3, 4);
/* Exact ordinary array identifiers and canonical unsigned decimal.
 * Both operate on a proposed bank span; neither evaluates expressions. */
/* Canonical generated key; n is in [0,SHELL_ACT_ARGS). */
static inline shell_source_span_t act_index_word(unsigned base, unsigned n) {
  return (shell_source_span_t){base + n + (n > 10 ? n - 10 : 0),
                               n < 10 ? 1u : 2u};
}
bool act_array_name(const char *, shell_source_span_t) SHELL_NONNULL(1);
bool act_array_number(const char *, shell_source_span_t, unsigned *)
    SHELL_NONNULL(1, 3);

/* Resolve once. origin borrows the selected cell until mutation, or
 * is NULL for an omitted element or selected replacement. */
shell_dep_error_t act_project_cell(const act_jobs_t *, const char *, act_word_t,
                                   shell_act_args_t, shell_source_span_t *,
                                   const act_cell_t **)
    SHELL_NONNULL(1, 2, 5, 6);

enum { ACT_CASE_BYTES = 256 };
/* Compile one preframed compound selector. Borrow the instruction
 * arena through dispatch. Render into an independent ACT_CASE_BYTES buffer. */
shell_dep_error_t act_case_parts(act_program_t *, shell_source_span_t, bool,
                                 act_op_t *) SHELL_NONNULL(1, 4);
shell_dep_error_t act_case_render(const act_program_t *, unsigned, unsigned,
                                  const act_subject_t *, char *, size_t *)
    SHELL_NONNULL(1, 4, 5, 6);

/* Unwrapped braced choice inside a double-quoted word. */
bool act_choice_part(const char *, shell_source_span_t, act_word_t *)
    SHELL_NONNULL(1, 3);

/* Full activation lowering with late evaluated protected arm parts. */
shell_dep_error_t act_lower_arm(act_program_t *, const shell_loop_span_t *,
                                bool, act_op_t *) SHELL_NONNULL(1, 2, 4);

typedef struct {
  shell_act_args_t args;
  unsigned char byte;
  unsigned mode;
} act_number_frame_t;
/* Resolve a single reached phase over ordinary frame bindings. */
shell_dep_error_t
act_number_eval(const act_program_t *, act_jobs_t *, shell_source_span_t,
                shell_arithmetic_for_phase_t, act_number_frame_t,
                shell_arithmetic_for_result_t *) SHELL_NONNULL(1, 2, 6);

shell_dep_error_t act_number_span(const shell_act_numbers_t *, int64_t,
                                  shell_source_span_t *) SHELL_NONNULL(1, 3);

/* Pure arithmetic as a single quote-protected actual field. */
shell_dep_error_t act_number_field(const act_jobs_t *, shell_act_args_t,
                                   shell_source_span_t, shell_source_span_t *)
    SHELL_NONNULL(1, 4);

void act_counter_sample(const act_jobs_t *, const char *,
                        shell_act_iteration_t *) SHELL_NONNULL(1, 2, 3);

/* Whole, quoted vectors only. Resolve against the live frame. */
bool act_window_word(const char *, shell_source_span_t, act_word_t *)
    SHELL_NONNULL(1, 3);
shell_dep_error_t act_number_window(const act_jobs_t *, shell_act_args_t,
                                    const act_word_t *, act_word_t *)
    SHELL_NONNULL(1, 3, 4);

/* Pure arithmetic subscript candidate. Requires numeric profile. */
bool act_computed_target(const char *, shell_source_span_t, act_word_t *)
    SHELL_NONNULL(1, 3);

/* Whole arithmetic expansion; unquoted only in an assignment. */
bool act_number_word(const char *, shell_source_span_t, bool, act_word_t *)
    SHELL_NONNULL(1, 4);
#endif
