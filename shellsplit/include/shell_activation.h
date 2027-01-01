#ifndef SHELL_ACTIVATION_H
#define SHELL_ACTIVATION_H
#include "shell_product.h"
#include "shell_records.h"
#include "shell_source.h"
#ifdef __cplusplus
extern "C" {
#endif

/* A dense signed interval of canonical decimal spellings. Spans
 * borrow the synthetic suffix of the unchanged source bank. Values
 * are data, never original argument origins or trusted source text. */
enum { SHELL_ACT_NUMBERS = 1024 };
typedef struct {
  int64_t first;
  unsigned count, base, used;
  const shell_source_span_t *values;
} shell_act_numbers_t;
/* Append count consecutive integers starting at first to bank[base:].
 * Require bank writable through capacity and count disjoint span slots.
 * Keep the returned table, slots and bank unchanged through analysis.
 * Only publish out on success; scratch and suffix may have been written.
 * Zero count, interval overflow and inadequate capacity are refused. */
shell_dep_error_t
shell_act_prepare_numbers(char *bank, unsigned base, size_t capacity,
                          int64_t first, unsigned count,
                          shell_source_span_t *slots, shell_act_numbers_t *out)
    SHELL_NONNULL(1, 6, 7);
/* Exact fields are half-open byte spans in a single immutable source.
 * Storage for source and spans is borrowed through the last use. No
 * quoting syntax, invented separators or NUL terminators are part of
 * these values. The empty vector is distinct from one empty argument. */
enum { SHELL_ACT_ARGS = 16, SHELL_ACT_EVENTS = 128, SHELL_ACT_FILES = 16 };
typedef struct {
  const shell_source_span_t *fields;
  unsigned count;
} shell_act_args_t;
/* One source-backed Bash read from a declared immutable bank span. start and
 * next are relative cursor offsets; assigned fields are absolute bank
 * spans in destination order. Failure at EOF still supplies values.
 * The bank and reader are borrowed, out is disjoint and unchanged on
 * refusal. Only contiguous source-backed projections are certified. */
typedef struct {
  unsigned start, next, count;
  unsigned char status;
  shell_source_span_t fields[SHELL_ACT_ARGS];
} shell_act_record_t;
shell_dep_error_t shell_act_scan(const char *bank, size_t size,
                                 shell_source_span_t input, unsigned offset,
                                 const shell_record_reader_t *reader,
                                 shell_act_record_t *out)
    SHELL_NONNULL(1, 5, 6);
/* Bash positional slices omit $0 here. Positive offsets are one-based,
 * negative offsets count from one beyond the last argument. Unsupported
 * parameters leave out unchanged. An omitted extent selects the tail. */
shell_dep_error_t shell_act_slice(shell_act_args_t args, int offset,
                                  bool limited, unsigned length,
                                  shell_act_args_t *out) SHELL_NONNULL(5);

/* Compact evidence for one assigned field. identity is the one-based
 * read occurrence, column the one-based target slot. Zero is no proof. */
typedef struct {
  uint16_t identity;
  unsigned char column;
} shell_act_row_ref_t;
typedef struct shell_act_environment shell_act_environment_t;
/* One additional stable directory spelling ending in '/'. Each
 * complete returned path (prefix plus basename) must already occur in
 * the bank. Distinct directory spellings require their own evidence. */
typedef struct {
  shell_source_span_t prefix;
  const shell_source_span_t *names;
  unsigned count;
} shell_act_location_t;
/* Complete immutable listing, strictly increasing in byte order.
 * Each entry borrows one span in the source bank. Omit . and ..
 * but include hidden entries. NULL names only for an empty listing.
 * Stability and completeness are supplied facts, not runtime checks. */
typedef struct {
  const shell_source_span_t *names;
  unsigned count;
  const shell_act_location_t *locations;
  unsigned location_count; /* NULL for zero. */
} shell_act_directory_t;
enum {
  SHELL_ACT_NULL = 1,
  SHELL_ACT_FAIL = 2,
  SHELL_ACT_DOT = 4,
  SHELL_ACT_OFF = 8
};
typedef enum {
  SHELL_ACT_MATCHED,
  SHELL_ACT_RETAINED,
  SHELL_ACT_OMITTED,
  SHELL_ACT_FAILED,
  SHELL_ACT_DISABLED
} shell_act_glob_action_t;
/* Distinguish how many entries matched from how many fields were
 * delivered. first is zero-based among data arguments; word is the
 * one-based operand word. Empty expansions retain a boundary. */
typedef struct {
  shell_source_span_t pattern;
  unsigned first, word, options, matches, count;
  unsigned original; /* Original match count before forwarding or slicing. */
  shell_act_glob_action_t action;
} shell_act_glob_t;
/* One callback-borrowed chain per active iteration. id and owner are
 * route-local, one-based dynamic identities. pass counts from one at
 * the current owner. Only list loops have a nonempty name and an item
 * snapshot. The current variable may already hold different bytes. */
typedef struct shell_act_iteration {
  const struct shell_act_iteration *outer;
  shell_source_span_t site, name, item;
  unsigned owner, pass, id;
  unsigned extent; /* Original field count for list loops. */
  /* For a single direct array vector only. Always the expansion-time
   * pair, even after overwrite or deletion. Empty array name otherwise. */
  shell_source_span_t array, subscript, element;
  bool by_key;
  unsigned population; /* Before slicing. */
  unsigned
      cell_version; /* Only meaningful within this dynamic shell lineage. */
  bool guard;       /* Prospective pass only. id is zero on guard probes. */
  /* Arithmetic for only. The optional single initializer destination
   * names a sampled binding, not a proof of monotonic progress. index
   * and counter_value are valid only when measured. Never use pass
   * ordinal as an arithmetic value. */
  bool counted, measured;
  shell_source_span_t counter, counter_value;
  int64_t index;
  unsigned counter_scope;
  /* Previous arithmetic body entry, not the value after the body. */
  int64_t previous_index;
  bool previous_measured;
  unsigned guard_writes;   /* Arithmetic stores in the entering guard. */
  unsigned advance_writes; /* Previous advance, zero on first pass. */
  bool counter_touched; /* Observed writes to the entry binding in this body. */
  /* Arithmetic owner entry arguments, excluding $0, before any
   * shifts. Borrow only while traversing the active iteration. */
  shell_act_args_t invocation;
  /* Optional watched array cell at the nonnegative entry index.
   * A missing cell is distinct from a present empty value. */
  shell_source_span_t watched_array, watched_cell;
  /* Sparse domain population at initialization and stability at guard
   * probes. No index-sized bitmap or copy of the cell vector. */
  unsigned watched_population;
  bool domain_known, domain_stable;
  unsigned watched_version;
  bool present;
  /* Arithmetic body owner; zeros at submission root. */
  unsigned activation, child, worker;
} shell_act_iteration_t;
/* Callback-lifetime dynamic case context. The same frozen subject
 * backs all arm visits for a dispatch. An unconditional fall-through
 * is not a pattern match. Identity and entry are one-based. */
typedef struct shell_act_case {
  const struct shell_act_case *outer;
  shell_source_span_t site, arm;
  const char *subject;
  size_t length;
  unsigned identity, entry;
  /* One plus the direct external request ordinal supplying incoming.
   * Zero after negation, compound results or any intervening write. */
  unsigned pipeline, stage,
      stage_producer; /* Direct PIPESTATUS selector only:
                       * one-based group, member and external request. Zero for
                       * absent evidence. */
  unsigned producer;
  /* One-based raw source carried unchanged across modeled boundaries.
   * Unlike producer, includes transitively forwarded results. */
  unsigned forwarded;
  /* Optional captured scalar subject, independent of incoming $?.
   * saved_source is one plus the proven raw external ordinal, else zero. */
  bool saved_subject;
  unsigned saved_source;
  /* Saved pipeline identity and one-based stage. A width observation
   * has no stage and is not a saved status. */
  unsigned saved_pipeline, saved_stage;
  bool saved_width;
  unsigned char saved_byte;
  unsigned char incoming;
  unsigned joined; /* Token supplying this direct or stored selector, never
                      inferred by equal status. */
  unsigned parsed_option,
      parsed_argument; /* Supplying getopts event,
                        * for an exact option or OPTARG subject respectively. */
  unsigned matched;    /* Exact match identity for a saved or direct subject. */
  bool status_subject, forced;
  /* True only on a fresh match following ;;&. Forced entry does
   * not test its arm, including after a prior retest. */
  bool retested;
  shell_source_span_t previous_arm; /* Empty on first entry. */
  /* Exact header through ')' of the last tested hit and of
   * the running arm. They can differ throughout a ;& chain. */
  shell_source_span_t selected_header, current_header;
  /* Live owner at selection, not at a later handler invocation.
   * Zero denotes root activation, parent shell or foreground. */
  unsigned activation, child, worker;
  /* Innermost loop at dispatch. NULL outside a loop. Borrow only
   * during the callback; a guard is not a committed list pass. */
  const shell_act_iteration_t *iteration;
} shell_act_case_t;
/* A capture is expanded at registration. A lookup is expanded at
 * shell termination. A literal belongs to neither binding phase.
 * registered is meaningful only with known. All spans borrow the bank. */
typedef enum {
  SHELL_ACT_EXIT_LITERAL,
  SHELL_ACT_EXIT_EARLY,
  SHELL_ACT_EXIT_LATE
} shell_act_exit_phase_t;
typedef struct {
  shell_act_exit_phase_t phase;
  shell_source_span_t name, registered;
  bool known;
  unsigned position; /* One-based positional coordinate, zero otherwise. */
  /* Direct array projection only. key identifies the actual sparse
   * slot, not the ordinal in the returned vector. */
  shell_source_span_t array, key;
  bool by_key;
  bool synthetic, status; /* Computed field; status marks an exact byte. */
  unsigned result_source; /* One plus unmodified external ordinal or zero. */
} shell_act_exit_field_t;
typedef enum {
  SHELL_ACT_TRAP_INSTALL,
  SHELL_ACT_TRAP_IGNORE,
  SHELL_ACT_TRAP_RESET
} shell_act_trap_kind_t;
/* The actual reached write. No borrowed pointers to an unwound frame.
 * Word masks select source operands before vector expansion; bit zero
 * is the first data word. Serial and step are one-based; requests
 * counts prior requests, not a byte offset. */
typedef struct {
  shell_act_trap_kind_t kind;
  shell_source_span_t site, command, cwd;
  unsigned serial, step, requests, activation, depth, pass, dispatch, arm;
  unsigned words, captured, late, vectors;
  unsigned mask;
  bool mask_known;
} shell_act_install_t;
typedef enum {
  SHELL_ACT_INHERITED,
  SHELL_ACT_INPUT,
  SHELL_ACT_TRUNCATE,
  SHELL_ACT_APPEND,
  SHELL_ACT_UPDATE,
  SHELL_ACT_PIPE,
  SHELL_ACT_ASYNC_NULL /* Implicit stdin, no pathname open witness. */
} shell_act_access_t;
enum { SHELL_ACT_FDS = 10, SHELL_ACT_STAGES = 8 };
/* Descriptor state at callback time does not imply a read or write.
 * Origin zero denotes a closed descriptor. Origins 1 through 10 denote
 * independent inherited handles. Higher values identify handles within
 * one route, not filesystem objects. */
typedef struct {
  unsigned origin;
  unsigned creation; /* Open-time mask plus one, zero if unavailable. */
  unsigned link; /* Nonzero for pipe ends only. Equal link does not mean equal
                    handle. */
  shell_source_span_t
      cwd; /* Open-time base retained across moves and duplicates. */
  shell_source_span_t path; /* Actual filename bytes, only for opens. */
  shell_act_access_t mode;
  bool readable, writable;
} shell_act_fd_t;
typedef struct {
  shell_act_fd_t slot[SHELL_ACT_FDS];
} shell_act_fds_t;
/* A finite, stable stream. Empty path means inherited descriptor fd;
 * otherwise match the exact input-open name (absolute with a certified
 * cwd, using the unmodified relative suffix). Bytes and names borrow
 * the same bank. Distinct opens need not have distinct bytes. */
typedef struct {
  shell_source_span_t path, bytes;
  unsigned fd;
  unsigned offset; /* Initial inherited byte offset. Zero for path opens. */
  bool seekable;   /* Reliable rewind to offset zero when declared. */
} shell_act_feed_t;
/* Select one unambiguous immutable input fact. Only a readable
 * inherited handle or regular input open qualifies. count zero may
 * use NULL feeds. Output is the zero-based fact index on success. */
shell_dep_error_t shell_act_feed(const char *bank, size_t size,
                                 const shell_act_feed_t *feeds, unsigned count,
                                 const shell_act_fd_t *handle, unsigned *index)
    SHELL_NONNULL(1, 5, 6);
/* Borrow stable, complete feed declarations. Require blocking, error-free
 * finite inputs, no writers, buffering surprises or outside consumers.
 * Use ordinary synchronous IO only. Every model must describe all
 * consumption explicitly; leave offsets unchanged for inert programs. */
typedef struct {
  const shell_act_feed_t *feeds;
  unsigned count;
  /* Absent evidence does not imply default whitespace. Borrow exact
   * entry bytes; temporary IFS applies to that read only. */
  bool known_ifs;
  shell_record_bytes_t ifs;
  /* Optional exact bank spelling of REPLY for targetless read. */
  /* Opt in to mapfile/readarray with indexed_arrays. Borrow exactly
   * "0123456789101112131415" in the bank for synthetic indices.
   * Ordinary writable named arrays, no callbacks or traps. Require
   * regular stable input, error-free positioning and no outside reads. */
  shell_source_span_t
      mapfile; /* Optional bank spelling MAPFILE for omitted targets. */
  shell_source_span_t array_indices;
  shell_source_span_t reply;
} shell_act_inputs_t;
typedef struct shell_act_cursor shell_act_cursor_t;
typedef struct {
  unsigned feed, origin, start, next;
  bool short_read;
  bool exhausted; /* No bytes after next. */
} shell_act_take_t;
/* Synchronous regular-file premise. Resolve each reached open in
 * order. Return OK with success set only for a guaranteed outcome,
 * or EUNMODELED. No filesystem calls or implicit successful opens.
 * The source and spans are borrowed for this call. Serial is the
 * one-based attempt number across the route, including failed opens. */
typedef struct {
  const char *source;
  bool mask_known;
  unsigned mask;           /* Before this open, not after a setter. */
  shell_source_span_t cwd; /* Effective directory before the open. */
  shell_source_span_t site, path;
  shell_act_access_t mode;
  unsigned dst, serial;
  unsigned worker,
      next_request; /* Zero-based request boundary, not a launch. */
  uint32_t live;
  shell_source_span_t launch; /* Dynamic submission site, absent in parent. */
} shell_act_open_t;
typedef struct {
  /* Optional stable domain selector. True declares BOTH success
   * and ordinary failure feasible independently at this occurrence.
   * Only exhaustive policy exploration may choose between them;
   * false uses resolve. Neither callback may depend on replay order. */
  bool (*either)(const shell_act_open_t *, void *);
  /* Also enables source-backed read in this profile. Ordinary writable explicit
   * targets only; options are decoded by the finite record planner.
   * A failed setup performs no read. No builtin read errors other than EOF. */
  const shell_act_inputs_t *inputs; /* NULL disables finite input tracking. */
  /* Enable bounded builtin printf to writable stdout. Assumes complete
   * successful delivery without write errors or observers mutating shell state.
   * No override or tracing. */
  bool print_stream;
  bool persist;          /* Bare redirections and commandless exec on fds 0..9.
                          * Bash-private descriptors must be disjoint; no asynchronous fd
                          * changes. Successful setup updates the current shell. Failed
                          * setup restores the handles, not filesystem effects of earlier
                          * opens. */
  unsigned action_limit; /* Optional smaller route budget, default 512. */
  unsigned read_mask, write_mask; /* Independent inherited descriptors 0..9. */
  shell_dep_error_t (*resolve)(const shell_act_open_t *, bool *,
                               void *); /* NULL: unknown. */
  void *context;                        /* Optional resolver storage. */
} shell_act_io_t;
/* Borrowed during one request. Stage number and dynamic group
 * identity are one-based. Order is lexical, not a happens-before edge. */
typedef struct {
  shell_source_span_t site;
  unsigned identity, number, count;
  bool pipefail, negated;
} shell_act_stage_t;
/* Synchronous shells in one route. Parent NULL denotes creation in the
 * outer shell. All pointers borrow storage only during the callback. */
typedef struct shell_act_child {
  const struct shell_act_child *parent;
  unsigned identity, depth, activation;
  shell_source_span_t site;
  bool tested;
} shell_act_child_t;
/* Optional ranking certificate for one definition (exact source
 * name span). Each activation must supply a canonical unsigned
 * decimal field (one-based, at most UINT32_MAX). Recursive entries
 * must decrease it strictly against the nearest still-live entry.
 * Other definitions retain ordinary arity descent. No depth extension. */
typedef struct {
  shell_source_span_t definition;
  unsigned field;
  /* Optional second one-based coordinate. May reset only on
   * strict primary descent. Both fields must always be present. */
  unsigned minor;
} shell_act_descent_t;
/* Synchronous dynamic call chain, innermost first. Borrowed only for
 * this callback. No synthetic root; unwound EXIT contexts have no chain. */
typedef struct shell_act_call {
  const struct shell_act_call *caller;
  bool mask_known;
  unsigned mask;           /* Active mask at invocation, if tracked. */
  shell_source_span_t cwd; /* Directory on this activation's entry. */
  shell_act_args_t
      entry; /* Original expanded arguments, never the shifted view. */
  shell_source_span_t site, name;
  unsigned identity;
  bool tested;
  unsigned worker; /* Submission token, zero for foreground calls. */
  unsigned depth;  /* One-based live storage slot. */
  const shell_act_child_t *shell; /* At entry, before any nested fork. */
  bool errexit; /* Effective in this body, after inherited suppression. */
  /* After the call's own setup, before nested redirections. NULL
   * without IO. Borrow for the same lifetime as this call record. */
  const shell_act_fds_t *fds;
  bool ranked;
  unsigned rank;       /* Valid with ranked, fixed at entry. */
  unsigned minor_rank; /* Zero without a secondary coordinate. */
  /* View at the call edge, before the callee can shift or replace
   * its own arguments. Borrowed only within this dynamic chain. */
  shell_act_args_t calling_args;
  unsigned char incoming;   /* Exposed shell status on invocation. */
  unsigned incoming_source; /* Forwarded request ordinal plus one, or zero. */
  const shell_act_iteration_t
      *iteration; /* Borrowed enclosing body, NULL outside loops. */
} shell_act_call_t;
/* Reached condition bodies. The decision keeps the actual guard's
 * completion, not the current $? inside the body. Probe commands
 * cannot claim a decision still in progress. Borrow during callback. */
typedef struct shell_act_decision {
  const struct shell_act_decision *outer;
  shell_source_span_t site;
  unsigned identity, producer; /* One plus forwarded request ordinal or zero. */
  unsigned char status;
  unsigned
      joined; /* Exact worker status that supplied this guard, else zero. */
  unsigned compared;  /* One plus external ordinal in a valid binary test
                       * with one externally attributed operand. Not a raw
                       * forwarded result. */
  bool positive;      /* True when the guard returned zero. */
  unsigned matched;   /* Direct regex guard, not inferred from equal status. */
  unsigned parsed;    /* Direct parser guard, even when negated. */
  unsigned iteration; /* Body ID for while or until; zero for if. */
} shell_act_decision_t;
/* During a single external substitution, the model must supply both
 * a raw result and complete stdout bytes, even on failure. Set known
 * and address the immutable bank. No implied output for an empty span
 * unless explicitly known. The destination is callback-lifetime. */
typedef struct {
  bool known;
  shell_source_span_t bytes;
} shell_act_output_t;
/* A completed foreground wait. Tokens are one-based submission identities,
never process numbers. Bit i denotes token i+1. A bare wait retires
the set but supplies no particular worker's status. */
typedef struct {
  shell_source_span_t site;
  uint32_t retired;
  unsigned owner;
  unsigned char raw;
  bool next;
  uint32_t
      eligible; /* For wait -n only: actual selectable set before retirement. */
  shell_source_span_t
      destination; /* Empty when no -p assignment was requested. */
} shell_act_join_t;
/* Actual getopts coordinates, both one-based. offset is the byte
 * position after the leading dash (one at a fresh boundary). */
typedef struct {
  unsigned index, offset;
} shell_act_scan_pos_t;
typedef enum {
  SHELL_ACT_FLAG,
  SHELL_ACT_ATTACHED,
  SHELL_ACT_SEPARATE,
  SHELL_ACT_UNKNOWN_OPTION,
  SHELL_ACT_MISSING_VALUE,
  SHELL_ACT_STOP,
  SHELL_ACT_MARKER
} shell_act_option_kind_t;
typedef struct {
  /* UNKNOWN and MISSING are successful parser returns, not end. */
  shell_act_option_kind_t kind;
  shell_source_span_t next_field; /* Unconsumed data after a stop or marker. */
  bool remaining;          /* Distinguish an empty operand from no operand. */
  unsigned argument_field; /* One-based actual field or zero if absent. */
  shell_act_scan_pos_t before, after;
  unsigned char option, raw; /* End is 1, parser diagnostics return 0. */
  shell_source_span_t letter, argument; /* Original input occurrences.
                                         * End has no letter. An empty present
                                         * argument still has an occurrence. */
  bool present, marker; /* OPTARG assigned; consumed an explicit --. */
} shell_act_option_t;
/* A completed step in this activation, independent of later stores.
 * identity counts completed scans, including end probes. Incoming
 * is before correction for a shorter frame. */
typedef struct {
  shell_act_option_t step;
  shell_act_scan_pos_t incoming;
  shell_source_span_t site, spec, target;
  shell_source_span_t
      control;                         /* Dash and consumed cluster prefix, or
                                        * the two-byte end marker. Excludes an attached argument. */
  shell_source_span_t control_pattern; /* Original pattern if known. */
  unsigned identity, activation, worker, child, extent;
  unsigned ordinal;  /* Number of external requests before this scan. */
  bool entry_vector; /* Still scanning the original activation positions. */
  bool explicit_data;
} shell_act_parse_event_t;
/* Fresh OPTIND=1, no pending cluster, ordinary writable OPTARG
 * and option destinations, disabled localvar_inherit and no traps
 * on writes. Supply immutable bank spellings of OPTARG and ?.
 * Treat diagnostics as unobserved, not stdout data. */
typedef struct {
  shell_source_span_t optarg, question;
  /* Optional synthetic bank spelling "1234567891011121314151617"
   * for exact index expansion. Not input provenance. */
  shell_source_span_t indices;
} shell_act_parser_t;
/* Exact, untransformed match origin. Identity is one-based in this
 * route, including missed attempts. Group 0 denotes the whole match.
 * Pattern borrows the submitted source bank. Zero identity is no proof. */
typedef struct {
  unsigned identity, group;
  shell_source_span_t pattern;
} shell_act_match_ref_t;
/* The provider receives only a reached request. The source and argv
 * borrow immutable storage for this callback. Supply a known raw byte
 * under an explicit invocation contract, or return EUNMODELED. This
 * interface never invokes the requested program. */
typedef struct {
  const char *source;
  const shell_act_parse_event_t
      *parsed; /* Latest scan of this activation and shell, or NULL. Borrow only
                  for callback. */
  bool masks_output_status; /* Local/export declaration, not bare assignment. */
  /* Optional callback-lifetime array parallel to args. One plus
   * supplying external ordinal for proven capture forwarding only.
   * Zero or no array is no evidence, not proof of unrelatedness. */
  const shell_act_match_ref_t
      *matches; /* Parallel to args or NULL; borrow only during callback. */
  const shell_product_table_t *products; /* Borrowed, or NULL if disabled. */
  const shell_act_row_ref_t *rows; /* Borrowed parallel to args or NULL. */
  const unsigned char *suppliers;
  shell_act_cursor_t *cursor; /* Borrow only for this direct model call. */
  shell_act_output_t *output; /* NULL outside command substitution. */
  bool mask_known;
  unsigned mask;           /* Effective at launch when known. */
  shell_source_span_t cwd; /* Effective at request, empty without location. */
  shell_source_span_t site, command; /* command is actual argv[0]. */
  shell_source_span_t image; /* For exec -a only: actual lookup spelling. */
  const shell_act_fds_t
      *fds; /* Borrowed during callback, NULL outside IO profile. */
  shell_act_args_t args;
  unsigned ordinal, depth;
  const shell_act_child_t *child;   /* NULL outside explicit subshells. */
  const shell_act_call_t *call;     /* NULL without a live call. */
  const shell_act_stage_t *stage;   /* NULL outside a foreground pipeline. */
  const shell_act_case_t *dispatch; /* NULL outside case execution. */
  const shell_act_decision_t *decision;   /* NULL outside selected bodies. */
  const shell_act_iteration_t *iteration; /* NULL outside active loops. */
  /* Borrowed trace of direct or positionally forwarded expansions,
   * never an inference from matching field text. */
  const shell_act_glob_t *globs;
  unsigned glob_count;
  const shell_act_environment_t *environment; /* Borrow only inside callback. */
  uint64_t executable;     /* Zero only outside the optional search profile. */
  unsigned character_mode; /* Effective at this request. */
  /* Worker is zero in the parent. Bit worker-1 identifies a launch in
   * the live set. Source order is a submission order, not scheduling. */
  const shell_act_join_t *join; /* Latest completed parent wait. NULL before a
                                   wait or inside a worker. */
  unsigned worker;
  shell_source_span_t launch; /* Parent submission site for a worker request. */
  uint32_t live;
  unsigned activation; /* Zero at root, otherwise the dynamic call identity. */
  bool tested;
  bool empty_environment; /* exec -c: no inherited or prefixed exports. */
  bool handoff; /* A successful exec; model supplies successor status. */
  bool drain;   /* Raw provider byte describes completion after EOF only. */
  /* Callback-lifetime evidence parallel to args on EXIT requests. */
  const shell_act_install_t
      *installation; /* Only at EXIT; callback lifetime. */
  const shell_act_exit_field_t *exit_fields;
  /* For a named first field only: separate registration snapshot and actual
   * execution argument. */
  bool exit_action, captured, registered_known;
  shell_source_span_t action_name, registered;
  unsigned char incoming_exit;
} shell_act_request_t;
/* Consume up to count bytes, reporting the cursor range and whether
 * EOF prevented full delivery. Cursor belongs to this synchronous request.
 * Feed index is zero-based. Refusal leaves out and cursor unchanged. */
shell_dep_error_t shell_act_take(const shell_act_request_t *request,
                                 unsigned fd, unsigned count,
                                 shell_act_take_t *out) SHELL_NONNULL(1, 4);
/* Like shell_act_take, in physical records with one byte delimiter.
 * Includes a final nonempty unterminated record. */
shell_dep_error_t shell_act_take_records(const shell_act_request_t *request,
                                         unsigned fd, unsigned count,
                                         unsigned char delimiter,
                                         shell_act_take_t *out)
    SHELL_NONNULL(1, 5);
/* Model a rewind request. On OK, changed says whether the feed
 * supports it; a refused seek leaves its offset untouched. */
shell_dep_error_t shell_act_rewind(const shell_act_request_t *request,
                                   unsigned fd, bool *changed)
    SHELL_NONNULL(1, 3);
/* Query an exact ordinary name at this request. On OK, present
 * distinguishes absence from empty. Value is meaningful only if
 * present. No ambient process environment is consulted. */
shell_dep_error_t
shell_act_environment(const shell_act_request_t *request, const char *name,
                      size_t length, bool *present, shell_source_span_t *value)
    SHELL_NONNULL(1, 2, 4, 5);
typedef shell_dep_error_t (*shell_act_model_fn)(
    const shell_act_request_t *request, unsigned char *raw, void *context);
/* Encode actual fields directly. A short capacity reports the required
 * byte count without changing the destination (NULL at zero capacity).
 * Source, field storage, output bytes and size result are disjoint. */
shell_dep_error_t shell_act_netargv(const shell_act_request_t *request,
                                    char *bytes, size_t capacity,
                                    size_t *written) SHELL_NONNULL(1, 4);

enum {
  SHELL_ACT_FIXED_TRUE = 1,
  SHELL_ACT_FIXED_FALSE = 2,
  SHELL_ACT_FIXED_COLON = 4
};
/* Last completed group only. Bit j denotes stage j+1. requests
 * holds one-based request ordinals, zero for failed setup or builtins. */
typedef struct {
  shell_source_span_t site;
  unsigned identity, count, failures, setup_failed, requests[SHELL_ACT_STAGES];
  unsigned selected; /* One-based member supplying raw, before inversion. */
  unsigned readers[SHELL_ACT_STAGES],
      writers[SHELL_ACT_STAGES]; /* Final
                                  * descriptor masks for incoming/outgoing
                                  * links. Zero on failed setup. */
  unsigned char bytes[SHELL_ACT_STAGES], raw, exposed;
  unsigned
      image_failed;  /* No successor request, unlike a nonzero image status. */
  unsigned handoffs; /* Bit j for a stage whose shell was replaced. */
  bool negated, pipefail, masked;
} shell_act_pipeline_t;
/* Summary of a fully proved finite route. aborted is a shell exit,
 * not simply a nonzero final byte. Unresolved reached requests never
 * manufacture successful completion. */
typedef struct {
  shell_act_pipeline_t last_pipeline; /* Only if pipelines is nonzero. */
  unsigned masked_pipelines;
  unsigned prints; /* Successfully formatted stdout events. */
  uint64_t printed_bytes;
  unsigned captures;       /* Completed simple scalar substitutions. */
  uint64_t captured_bytes; /* Before newline removal. */
  uint64_t trimmed;        /* Total terminal LFs removed, not characters. */
  /* Actual builtin read completions including empty EOF, with
   * physical input consumed and raw failure count. */
  unsigned batches, batch_rows; /* Successful bulk reads and stored records. */

  unsigned input_events; /* Monotone read identities shared with bulk rows.
                          * Empty batches contribute one EOF boundary. Limit 512
                          * per route. */
  unsigned record_reads, record_failures;
  uint64_t record_bytes;
  unsigned requests, steps, calls, peak_depth;
  /* Synchronous child shells only. Counts exclude skipped groups. */
  unsigned children, peak_children;
  /* Child termination modes before caller negation or errexit. */
  unsigned capture_handoffs; /* Replacements confined to substitutions. */
  unsigned child_handoffs;   /* Replaced explicit subshells, not root exits. */
  unsigned child_exits, child_aborts, child_returns;
  unsigned pipelines,
      stages; /* Reached foreground groups and attempted leaves. */
  unsigned actions;
  shell_source_span_t failed_action; /* First failed setup, if any. */
  unsigned opens, setup_failures;    /* Attempted opens and failed setups. */
  unsigned dispatches, arms, forced_arms, probes;
  /* Dynamic loop executions include reached zero-pass owners. Iterations
   * count actual body entries, even those ending in immediate transfer. */
  unsigned number_writes; /* Reached arithmetic stores, not assignments of their
                             results. */
  unsigned loops, iterations, guard_visits;
  unsigned decisions; /* Includes implicit empty else, excludes terminating loop
                         tests. */
  unsigned
      fixed_used; /* Reached true, false and colon; not arbitrary builtins. */
  shell_source_span_t fixed_site[3]; /* First site indexed by bit number. */
  /* Bit j and first_read[j] identify a reached bank entry, not a
   * lexical mention. Site offsets are in the same source bank. */
  uint32_t read_set;
  shell_source_span_t first_read[SHELL_ACT_FILES];
  unsigned reads; /* Successful source bindings, not external requests. */
  unsigned joins;
  shell_act_join_t last_join; /* Valid when joins is nonzero. */
  uint32_t worker_handoffs;   /* Bit token-1 for each replaced worker. */
  unsigned launches, peak_pending;
  uint32_t pending;
  unsigned char status;
  bool aborted;
  unsigned glob_options; /* Parent options at the last reached boundary. */
  uint32_t worker_glob_failures; /* Worker identity bits, not parent abort. */
  unsigned child_glob_failures;
  shell_source_span_t child_failed_glob; /* First child failure only. */
  bool glob_failed;
  shell_source_span_t failed_glob; /* Expansion, not a launch. */
  /* A modeled EOF dependency can stop analysis at a blocking wait.
   * When blocked, status is unavailable, the later list and EXIT
   * action were not reached, and pending describes the join boundary. */
  bool blocked;
  shell_source_span_t wait_site;
  unsigned writers;
  /* Successful root process replacement. status then describes the
   * replacement's eventual byte, never a resumed shell status. */
  bool mask_known;
  unsigned mask; /* Final parent mask when known. */
  unsigned mask_changes, mask_failures;
  unsigned stopped_on_data; /* End probes with at least one remaining field. */
  unsigned unknown_options, missing_values, end_markers;
  unsigned match_attempts,
      match_hits;            /* Reached primaries, including children. */
  unsigned scans, scan_ends; /* Include failed end probes, not setup failure. */
  shell_act_scan_pos_t cursor; /* Root at completion, zero without parser. */
  unsigned directory_changes, directory_failures; /* Actual cd results. */
  unsigned failed_boundary; /* Requests preceding the first image error. */
  unsigned image_failures;  /* Attempts, not external requests. */
  shell_source_span_t failed_image; /* First failed site. */
  bool fatal_image; /* Root terminated at exec, not errexit or explicit exit. */
  bool replaced;
  shell_source_span_t cwd; /* Root directory at completion, empty if unknown. */
  unsigned
      replacement;    /* One plus request ordinal, zero without replacement. */
  bool explicit_exit; /* A reached exit, independent of failure inside EXIT. */
  /* Distinguish an explicit ignored EXIT disposition from default.
   * Count reached writes, not merely lexical trap statements. */
  unsigned action_writes;
  bool action_ignored;
  bool action_ran;
  unsigned char before_action, action_raw;
} shell_act_report_t;

/* Trusted, stable successful read of exactly body at absolute path.
 * Both spans refer to the caller's immutable source bank. Nonzero opaque
 * identities denote an object and its particular content version, not
 * a pathname digest. No filesystem operation is performed. */
typedef struct {
  shell_source_span_t path, body;
  uint64_t object, version;
} shell_act_file_t;
/* Strictly increasing, bytewise ordered absolute names, unique and
 * immutable through analysis. A zero identity attests a definite miss;
 * missing entries are unknown. Nonzero identifies a stable successful
 * executable resolution, not merely a basename. No aliases, hashing
 * overrides, ignored executables, fallback interpreters or changes to
 * these facts, including changes by concurrent jobs. All byte strings
 * are NUL-free; candidate storage may be NULL for an empty table. */
typedef struct {
  const char *name;
  size_t length;
  uint64_t identity;
} shell_act_candidate_t;
typedef struct {
  const shell_act_candidate_t *candidates;
  size_t count;
  const char *path;
  size_t length;
  /* Optional canonical, stable absolute CWD, no final slash except
   * root. Zero length means unavailable. */
  const char *directory;
  size_t directory_length;
} shell_act_search_t;
/* One initial ordinary, writable scalar. Absent is explicit evidence
 * of no binding; an empty value is still a binding. Each byte span
 * belongs to the immutable bank, not a second value table. */
typedef struct {
  shell_source_span_t name, value;
  bool exported, absent;
} shell_act_initial_t;
/* Stable, caller-certified image outcomes after successful setup.
 * The callback borrows the source, complete invocation site and actual
 * lookup spelling (not argv[0]). No disk probes. Return zero if no
 * contract covers this context. NOT_FOUND means a bare name missed during PATH
 * search (127), not a missing path or loader. UNUSABLE means a resolved
 * directory rejected by Bash (126), not arbitrary permission or format errors.
 * Other failure modes are unsupported. No program or fallback interpreter ran.
 * Excludes signals and models no diagnostic bytes. */
enum {
  SHELL_ACT_REPLACED = 1,
  SHELL_ACT_UNUSABLE = 2,
  SHELL_ACT_NOT_FOUND = 4
};
typedef unsigned (*shell_act_image_fn)(const char *, shell_source_span_t,
                                       shell_source_span_t, void *);
/* Logical working directory in the immutable source bank. Must name
 * the actual canonical absolute entry directory, with no trailing slash
 * except root. No physical alias or containment claim. */
typedef struct {
  shell_source_span_t cwd;
  /* To read PWD or OLDPWD, supply ordinary writable, present initial
   * bindings, with PWD matching cwd. No shadowing or unsetting these
   * bookkeeping names or defining CDPATH in this profile. */
  /* Exact ordinary cd domain for this source, old cwd and expanded
   * operand. Return a mask of SHELL_ACT_CD_OK and SHELL_ACT_CD_FAIL. Both
   * means independently feasible at each visit (zero
   * without a proof). Write a canonical bank span on success. No
   * CDPATH search, cdspell, cdable_vars, symlink or logical/physical
   * divergence, output, or side effects beyond directory bookkeeping.
   * The answer must be stable; context is optional borrowed storage. */
  unsigned (*change)(const char *, shell_source_span_t, shell_source_span_t,
                     shell_source_span_t *, void *);
  void *context;
} shell_act_navigation_t;
enum { SHELL_ACT_CD_OK = 1, SHELL_ACT_CD_FAIL = 2 };
/* Opt-in static evaluation of bounded activation sources, not execution
 * permission or general graph admission. Start in the documented clean
 * noninteractive Bash profile, errexit off unless the source prefix sets
 * it. No aliases, traps, shell startup effects, or outside functions.
 * Builtins are enabled. All admitted definitions and for bindings must
 * be writable and ordinary. Every remaining request must resolve to the
 * modeled external program with normal completion and without changing
 * shell state. Reached requests require an explicit outcome.
 *
 * The provider is synchronous. Observations are provisional until OK.
 * Source and report are disjoint, source is immutable, report unchanged
 * on refusal. Only the reserved public entry point checks source syntax. */
typedef struct {
  /* Opt in to bounded arithmetic commands over ordinary writable
   * scalar names. Supply the unchanged table from shell_act_prepare_numbers
   * on this bank. Nounset off; no integer attributes, namerefs or hooks.
   * Missing, opaque and recursively evaluated operands cannot certify
   * a command. Data-class analysis refuses this profile. */
  /* Optional ordinary name in the bank. Override the inferred
   * initializer for every counted loop, including empty initializers. */
  /* Optional indexed array name to project beside the counter.
   * Requires indexed_arrays and a modeled map on body entry. */
  const shell_act_descent_t
      *descent; /* Optional, borrowed for this analysis. */
  shell_source_span_t counter_array;
  shell_source_span_t counter_name;
  const shell_act_numbers_t *numbers;
  bool clean_entry, ordinary_bindings;
  const shell_act_parser_t *parser; /* NULL disables activation getopts. */
  /* Opt into the Bash mask builtin with exact nine permission bits.
   * No ACL, actual file permission or creation claim. */
  bool track_mask;
  unsigned initial_mask;
  /* Optional borrowed canonical spellings for $(umask) queries.
   * Each span is one output without the final newline. Require a
   * unique exact match. These are synthetic data, not earlier stores. */
  const shell_source_span_t *mask_spellings;
  unsigned spelling_count;
  const shell_act_navigation_t
      *location; /* Optional. Overrides search.directory. */
  /* Optional borrowed descriptor profile. Require independent inherited
   * handles with the stated capabilities, 0..2 initially open, all low
   * descriptors inheritable, normal successful save/restore, close and
   * duplication of live handles, no internal descriptor conflicts.
   * Noclobber off. Resolver covers only ordinary files (no magic names,
   * devices, FIFOs or shell-specific paths), with no other shell-visible
   * effects. With fixed_jobs, require successful asynchronous null input setup
   * and resolver outcomes stable under concurrent launches. Stable lookup,
   * inventory and external result premises must account for all prior opens. No
   * shell diagnostic bytes are modeled. */
  const shell_act_io_t *io;
  /* Opt in to bounded loop lowering. While and until guards are tested.
   * Explicit for lists are expanded once before iteration. Each elif
   * guard executes only after the preceding guards fail. The default profile
   * remains unchanged. Unsupported transfers and exhausted budgets never imply
   * success. */
  /* Opt-in bounded [[ ]] predicates. Ordinary mutable scalars, nounset and
   * nocasematch off. No alias, command or arithmetic side effects. */
  /* With conditions: opt in to single decimal-group ERE matches.
   * Require ordinary global BASH_REMATCH, initially unset, no shadows,
   * hooks or competing writers. C/POSIX character mode must also
   * certify C/POSIX collation for ranges. Unsupported is not a miss. */
  bool decimal_matches;
  bool conditions;
  /* With numbers: also admit arithmetic for headers. Each reached
   * phase consumes a step. Only a completed body contributes status;
   * no iteration is a successful loop. */
  bool extended_loops;
  /* Opt-in whole quoted default and alternate expansions over ordinary
   * scalars or positive positional indices. Root positional list empty unless
   * supplied, nounset off. Only an explicit unset or absence premise proves
   * missing. Fallback is a single literal or simple reference, never shell
   * code. */
  bool parameter_choices;
  /* Opt in to typed saved result operands. Ordinary scalar storage
   * only. Unsupported conversions (including unbacked argv bytes)
   * refuse the route rather than synthesizing a source span. */
  /* Opt in to ordinary local declarations without an initializer.
   * Require localvar_inherit off, nounset off, no namerefs, arrays or
   * special attributes for declared names. */
  /* Also selects bounded printf -v. Only ordinary writable scalar
   * destinations; assume successful internal buffer allocation. */
  /* Includes a single successful printf in an assignment substitution.
   * Successful pipe, child creation and complete output delivery required.
   * No general command language or shell mutation inside the substitution. */
  /* Also allow a single directly modeled external producer (no IO
   * profile). Supply exact, NUL-free output via the request. Model a
   * successful substitution environment and normal completion. */
  bool scalar_output;
  bool saved_results;
  /* Opt-in ordinary indexed arrays with initially absent, writable,
   * non-exported names. No special attributes, tracing, asynchronous
   * jobs or inherited array variables. Explicit canonical decimal
   * indices only. Nounset off; supported vectors are whole quoted words.
   * Includes literal default and alternate branches on individual cells.
   * Includes local -a with explicit initializer. At most eight live slots with
   * SHELL_ACT_ARGS populated cells each. */
  /* Optional table made by shell_product_prepare for this same
   * unchanged bank. Require braceexpand enabled, literal source sites
   * in that bank and no other facts occupying the generated suffix.
   * Set bank_size to table.used. Missing or unsupported sites refuse. */
  const shell_product_table_t *products;
  /* Optional bank spelling 0123456789101112131415 for generated
   * keys in compound array assignments. Synthetic, not source syntax.
   * Explicit indexed stores do not require this span. */
  shell_source_span_t array_indices;
  bool indexed_arrays;
  /* Optional borrowed initial positional vector (excluding $0), not
   * source syntax. Each field must address the immutable source bank;
   * count zero admits NULL fields. Nounset off. No implicit function
   * activation. Without this profile root arguments start empty. */
  const shell_act_args_t *positionals;
  /* Opt-in foreground ( list ) with successful child creation and
   * normal wait. No asynchronous jobs or traps.
   * Pathname expansion uses the same stable directory premise.
   * Source files may be read inside a child under the bank contract.
   * External effects remain in the same submission. Shell state does
   * not flow back. At most eight simultaneously live children. */
  bool subshells;
  /* Opt-in same-shell brace groups and compound list redirections
   * (with IO). No implicit function frame. */
  bool brace_groups;
  /* Opt-in foreground simple pipelines, up to SHELL_ACT_STAGES. Requires
   * IO, no job control, lastpipe off, successful pipe creation and all
   * members completing normally. Model outcomes for the actual plumbing
   * including any peer effects. Enumeration is not execution order.
   * No background groups, shell-changing stages or nested stage bodies. */
  bool foreground_pipes, pipefail; /* Initial pipefail when enabled. */
  /* Opt-in case statements over one resolved scalar or status byte.
   * Require default case options (nounset off, case-sensitive, extglob
   * disabled). Unsupported or ambiguous reached matches refuse the proof. */
  /* Composed subjects use at most 256 bytes per active dispatch.
   * Expanded bytes never become source or a direct status witness. */
  bool case_dispatch;
  unsigned case_probe_limit; /* Optional smaller per-route cap; default 512. */
  /* Optional complete fixed CWD inventory in the bank. LC_ALL=C,
   * ordinary byte ordering, globskipdots, no GLOBIGNORE, GLOBSORT
   * overrides, extglob, globstar or nocaseglob. Use SHELL_ACT_* bits
   * for nullglob, failglob, dotglob and noglob. A failglob abort is
   * admitted only for a single noninteractive input unit. */
  const shell_act_directory_t *directory;
  unsigned glob_options;
  /* Optional trusted projection of ordinary entry scalars. Borrow the
   * unique names and their bank storage through the query. A zero count
   * needs no array. Unlisted names have no environment evidence.
   * Command-local ordinary assignments require a tracked name. */
  const shell_act_initial_t *initial;
  unsigned initial_count;
  /* Optional stable search catalog. path is the initial PATH value;
   * an empty PATH cannot resolve a bare name. No implicit CWD search.
   * PATH must be ordinary and writable. Admitted writes take effect
   * immediately; the old search hit cannot outlive a PATH assignment. */
  const shell_act_search_t *search;
  /* Optional bank. Source points at bank_size immutable bytes; only
   * its first length bytes are the submitted script. Files borrow spans
   * through the query. A zero count needs no table or extra storage.
   * Every binding must hold throughout all modeled routes, including
   * concurrent effects. Root positionals start empty unless supplied.
   * Source and dot require exact absolute paths. Each body is lowered
   * once and evaluated in current scope, including on failure. Unsupported
   * bodies or reached missing bindings refuse the proof. Only direct
   * noninteractive reads, no startup hooks, BASH_ENV or return traps. */
  const shell_act_file_t *files;
  unsigned file_count;
  size_t bank_size;
  /* No inherited jobs or monitor mode. All launches succeed, child
   * identities remain stable without recycling and joins complete
   * uninterrupted. Credits represent unjoined work, not wall time. */
  /* With fixed_jobs, opt into foreground function waits and wait -n. All
  unjoined submitted jobs remain eligible until selected. Any eligible member
  may be next; no competing consumers, timeout, lost status or signal delivery.
  Do not enable on an executor that cannot ensure these premises. */
  bool next_jobs;
  /* Opt into noninteractive external exec, initially with execfail off.
   * NULL image_outcomes asserts success after successful setup. Otherwise
   * supply the complete nonempty mask of independently feasible outcomes.
   * Direct analysis refuses multiple outcomes. The model describes only
   * successful images. Failure contracts exclude command-local prefixes. */
  bool handoffs;
  shell_act_image_fn image_outcomes;
  void *image_context; /* Optional borrowed callback data. */
  bool fixed_jobs;
  /* In addition to fixed_jobs, require successful named coprocess
   * creation and descriptor actions, fresh ordinary name/PID storage,
   * no descriptor recycling, no other writers, no output backpressure,
   * automatic descriptors distinct from the admitted fixed 3..9,
   * and a declared reader which waits for stdin EOF. A blocked report
   * has no completed status. No OS descriptors are opened by analysis. */
  bool fixed_drain;
  /* Opt in only when LC_ALL is writable, the requested C/POSIX or
   * C.UTF-8 locale exists, and the executor permits shell locale
   * changes. This models Bash interpretation, not external behavior. */
  bool mutable_locale;
  /* No inherited EXIT action. The modeled action is a single direct
   * external request on shell termination, not an arbitrary script. */
  /* Optional canonical bank fragments for computed action fields,
   * strictly increasing in byte order (shorter prefix first). At most
   * 256 entries of up to 256 NUL-free bytes. Borrow through analysis.
   * Synthetic data only, disjoint from scripts, origins and products.
   * Without exact spelling, the reached request remains unknown. */
  const shell_source_span_t *exit_pool;
  unsigned exit_pool_count;
  bool exit_actions;
  /* SHELL_DEP_ENTRY_CHARACTERS_*; zero means both interpretations
   * must agree on each reached test. */
  unsigned character_mode;
} shell_act_entry_t;
shell_dep_error_t shell_act_analyze(const char *source, size_t length,
                                    const shell_act_entry_t *entry,
                                    shell_act_model_fn model, void *context,
                                    shell_act_report_t *report)
    SHELL_NONNULL(1, 3, 4, 6);

/* During a request, visit must be its array iteration or an active
 * array ancestor. True iff the binding still names the same unmodified
 * cell in this shell. Not a physical identity check. */
bool shell_act_cell_current(const shell_act_request_t *request,
                            const shell_act_iteration_t *visit)
    SHELL_NONNULL(1, 2);

/* Validate the output span against an immutable byte bank of size bytes.
 * Project the Bash command-substitution value and number of discarded
 * terminal LF bytes into disjoint destinations. Refuse NUL-bearing output.
 * On refusal neither destination is changed. */
shell_dep_error_t shell_act_capture(const char *bank, size_t size,
                                    shell_source_span_t bytes,
                                    shell_source_span_t *value, unsigned *lost)
    SHELL_NONNULL(1, 4, 5);

/* Format and expanded operands (no command name or options), borrowed
from a NUL-free argv in bank. Byte string result is not NUL terminated.
No write success is implied. Out disjoint and unchanged on refusal. */
enum { SHELL_ACT_BYTES = 4096 };
typedef struct {
  unsigned length;
  unsigned cycles, missing, consumed; /* Actual operands exclude the format. */
  unsigned char
      status; /* Raw builtin result, not a delivery guarantee. Invalid empty
                 numbers write zero and fail. Diagnostics excluded. */
  unsigned
      end[SHELL_ACT_ARGS]; /* Exclusive end per pass, including cancellation. */
  unsigned char supplied[SHELL_ACT_ARGS]; /* Actual operand count per pass,
                                             including width/precision,
                                             excluding implicit defaults. */
  bool cancelled; /* %b operand suppressed all following output. */
  char bytes[SHELL_ACT_BYTES];
} shell_act_bytes_t;
shell_dep_error_t shell_act_format(const char *bank, size_t size,
                                   shell_act_args_t args,
                                   shell_act_bytes_t *out) SHELL_NONNULL(1, 4);

/* During a request only, resolve a nonempty ordinary scalar name
against the shell's live bindings. A job identity remains a token
after retirement; no invented PID bytes. No change on refusal. */
shell_dep_error_t shell_act_job_binding(const shell_act_request_t *request,
                                        const char *name, size_t length,
                                        unsigned *token) SHELL_NONNULL(1, 2, 4);

/* Apply a single actual umask operand after option processing.
 * Borrow length bytes (no embedded NUL). before is the nine permission
 * bits. Outputs are disjoint, unchanged on refusal. On a certified
 * numeric error, return raw 1 and preserve before. */
shell_dep_error_t shell_act_umask(const char *text, size_t length,
                                  unsigned before, unsigned *after,
                                  unsigned char *raw) SHELL_NONNULL(1, 4, 5);

/* Apply one step to a certified current vector and cursor. All fields
 * and header spans borrow disjoint-from-out, in-bounds, NUL-free bytes
 * in bank. Empty vectors may use NULL fields. Use an ordinary writable
 * identifier and a plain ASCII alphanumeric/colon optstring. No rereading
 * source syntax from data. No mutation of out on refusal. */
shell_dep_error_t
shell_act_option_step(const char *bank, shell_source_span_t spec,
                      shell_source_span_t name, shell_act_args_t data,
                      shell_act_scan_pos_t pos, shell_act_option_t *out)
    SHELL_NONNULL(1, 6);

/* Semantic input to a finite mapfile/readarray operation. A zero
 * limit reads to EOF. A NUL separator cannot be stored in a shell
 * variable and is removed even without trim. */
typedef struct {
  unsigned skip; /* Consume up to this many records before applying limit. */
  unsigned limit;
  unsigned char delimiter;
  bool trim;
} shell_act_batch_plan_t;
/* Each field borrows the immutable bank, in assignment order.
 * next is relative to input; terminated bit i identifies a consumed
 * delimiter, whether or not included in values[i]. Exact EOF means
 * no bytes left, not that an additional read has occurred. */
typedef struct {
  shell_source_span_t values[SHELL_ACT_ARGS];
  unsigned skipped, first; /* Actual skipped count and post-skip cursor. */
  unsigned count, next;
  uint32_t terminated;
  bool exhausted;
} shell_act_batch_t;
/* Validate a proposed bank range and cursor, leaving disjoint out
 * unchanged on refusal. Require stable, blocking, error-free input.
 * A non-delimiter embedded NUL is outside this projection. */
shell_dep_error_t shell_act_batch(const char *bank, size_t size,
                                  shell_source_span_t input, unsigned offset,
                                  const shell_act_batch_plan_t *plan,
                                  shell_act_batch_t *out)
    SHELL_NONNULL(1, 5, 6);

/* One bounded read -r -a, with explicit IFS and ordinary input as
 * for shell_act_scan. Ignore reader.target_count. Exact-count -N is
 * not admitted. Keep raw EOF status even with nonempty assignments.
 * The bank and reader are borrowed; out is disjoint and unchanged
 * on refusal. Zero fields and one empty field are distinct. */
shell_dep_error_t
shell_act_scan_array(const char *bank, size_t size, shell_source_span_t input,
                     unsigned offset, const shell_record_reader_t *reader,
                     shell_act_record_t *out) SHELL_NONNULL(1, 5, 6);

/* Optional discovery for one primary submission. Supply the same
 * syntax profile as analysis, with products NULL. The bank contains
 * length script bytes, then any stable facts through bank_size (zero
 * defaults to length). No evaluation callbacks are invoked.
 * Provide slots disjoint scratch records and capacity bytes of bank.
 * On success borrow out and set entry.products and entry.bank_size
 * to out and out->used for analysis. On failure only scratch may
 * change. Secondary sourced files require explicit site registration.
 * Discovery is not evidence that execution or all effects are modeled. */
shell_dep_error_t shell_act_prepare_products(
    char *bank, size_t length, size_t capacity, const shell_act_entry_t *entry,
    shell_product_t *scratch, unsigned slots, shell_product_table_t *out)
    SHELL_NONNULL(1, 4, 5, 7);

/* visit belongs to this request's active iteration chain. True
 * for the same dynamic binding and numeric value at this request,
 * not proof that no write intervened. */
bool shell_act_counter_current(const shell_act_request_t *request,
                               const shell_act_iteration_t *visit)
    SHELL_NONNULL(1, 2);

/* During callback, visit is an active counted ancestor. Tests the
 * expansion-time watched cell version, never just value equality. */
bool shell_act_counter_cell_current(const shell_act_request_t *,
                                    const shell_act_iteration_t *)
    SHELL_NONNULL(1, 2);
#ifdef __cplusplus
}
#endif
#endif
