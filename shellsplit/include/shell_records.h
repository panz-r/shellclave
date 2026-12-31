#ifndef SHELL_RECORDS_H
#define SHELL_RECORDS_H
#include "shell_depgraph.h"
#ifdef __cplusplus
extern "C" {
#endif

/* Finite input is an explicit application premise: immutable bytes, successful
 * setup, blocking reads to EOF without errors. No path is opened by analysis.
 * Pointers borrow the complete byte span for the lifetime of every derived
 * view. A nonempty span requires data. Outputs are disjoint from inputs and
 * unchanged on error unless noted. Lengths are bytes, not C string lengths. */
typedef struct {
  const char *data;
  size_t length;
} shell_record_bytes_t;
enum { SHELL_RECORD_LIMIT = 64, SHELL_RECORD_INPUT_LIMIT = 65536 };
typedef enum {
  SHELL_RECORD_OK,
  SHELL_RECORD_UNKNOWN,
  SHELL_RECORD_LIMITED
} shell_record_status_t;
/* Each end is exclusive and includes its delimiter, if any. Record zero
 * starts at zero; all subsequent records start at the preceding end. */
typedef struct {
  shell_record_bytes_t input;
  size_t end[SHELL_RECORD_LIMIT];
  unsigned count;
  unsigned char delimiter;
  bool partial;
} shell_record_domain_t;
shell_record_status_t shell_record_domain(shell_record_bytes_t input,
                                          unsigned char delimiter,
                                          shell_record_domain_t *out)
    SHELL_NONNULL(3);

/* The table owns offsets, not bytes. Start zeroed. Each open allocates a
 * distinct identity even for identical source bytes. Descriptor slots
 * contain one-based identities; zero means unavailable. Open identities
 * are stable for the table lifetime and are not recycled on close. */
enum { SHELL_RECORD_DESCRIPTORS = 10, SHELL_RECORD_OPENS = 16 };
typedef struct {
  shell_record_bytes_t input;
  size_t offset;
  shell_record_bytes_t path; /* Empty for inline or anonymous inputs. */
} shell_record_open_t;
typedef struct {
  shell_record_open_t opens[SHELL_RECORD_OPENS];
  unsigned count;
  unsigned fd[SHELL_RECORD_DESCRIPTORS];
} shell_record_table_t;
shell_record_status_t shell_record_open(shell_record_table_t *table,
                                        unsigned fd, shell_record_bytes_t input)
    SHELL_NONNULL(1);
shell_record_status_t shell_record_duplicate(shell_record_table_t *table,
                                             unsigned dst, unsigned src,
                                             bool move) SHELL_NONNULL(1);
shell_record_status_t shell_record_close(shell_record_table_t *table,
                                         unsigned fd) SHELL_NONNULL(1);

/* One completed read, including a failed EOF assignment. begin/end
 * delimit consumed input, not decoded payload. A failed transfer of the
 * analysis itself publishes neither an offset nor an observation. */
typedef struct {
  unsigned identity;
  size_t begin, end;
  unsigned char status;
  shell_dep_read_literal_fields_t assigned;
} shell_record_read_t;
shell_record_status_t shell_record_read(shell_record_table_t *table,
                                        unsigned fd, unsigned char delimiter,
                                        shell_record_read_t *out)
    SHELL_NONNULL(1, 4);

/* Positional target numbers are zero-based; zero targets means implicit
 * REPLY. The separator alphabet is explicit (empty is not default IFS).
 * Quote removal and field splitting share the record decoder. */
typedef struct {
  unsigned target_count;
  shell_record_bytes_t ifs;
  unsigned char delimiter, character_mode;
  bool raw;
  /* -n stops on the selected delimiter or count; -N ignores delimiters
   * and bypasses IFS. Both count characters in the declared entry mode.
   * An explicit zero count succeeds without advancing. */
  bool counted, exact;
  uint32_t count;
} shell_record_reader_t;
shell_record_status_t shell_record_assign(shell_record_table_t *table,
                                          unsigned fd,
                                          const shell_record_reader_t *reader,
                                          shell_record_read_t *out)
    SHELL_NONNULL(1, 3, 4);

/* The actual raw read status is not the status of an OR-list. With
 * recover=true, test the selected assigned field only on read failure.
 * Field zero is also the implicit REPLY slot. */
typedef struct {
  bool recover;
  unsigned field;
} shell_record_guard_t;
typedef struct {
  unsigned char status;
  bool tested, enter;
} shell_record_branch_t;
shell_record_status_t shell_record_branch(const shell_record_read_t *read,
                                          shell_record_guard_t guard,
                                          shell_record_branch_t *out)
    SHELL_NONNULL(1, 3);

/* A new open has its own cursor even for the same immutable bytes.
 * A local duplicate snapshots the identity at that point in the list.
 * Zero identity in a resolved route denotes a private, fresh open. */
typedef enum {
  SHELL_RECORD_DUP,
  SHELL_RECORD_MOVE,
  SHELL_RECORD_CLOSE,
  SHELL_RECORD_FRESH
} shell_record_redirect_kind_t;
typedef struct {
  shell_record_redirect_kind_t kind;
  unsigned dst, src;
  shell_record_bytes_t input, path;
} shell_record_redirect_t;
typedef struct {
  unsigned identity;
  shell_record_bytes_t input;
  size_t offset;
} shell_record_route_t;
/* actions may be NULL for an empty list. A closed or unavailable
 * selected descriptor cannot certify a read, not even empty EOF. */
shell_record_status_t
shell_record_route(const shell_record_table_t *table, unsigned fd,
                   const shell_record_redirect_t *actions, size_t count,
                   shell_record_route_t *out) SHELL_NONNULL(1, 5);

/* Consume up to the declared number of physical records, including a
 * nonempty unterminated tail. A fresh route is discarded at command exit.
 * Only actual shared input mutates the caller cursor. No tool defaults or
 * raw process status are inferred from the consumption contract. */
typedef struct {
  unsigned identity, records;
  size_t begin, end;
  bool short_input, partial;
} shell_record_consumption_t;
shell_record_status_t
shell_record_consume(shell_record_table_t *table, unsigned fd,
                     const shell_record_redirect_t *actions, size_t count,
                     unsigned char delimiter, unsigned demand,
                     shell_record_consumption_t *out) SHELL_NONNULL(1, 7);

/* Declared physical byte reads may end inside the next record. In this
 * mode records and partial are not projected; use begin/end only. */
shell_record_status_t
shell_record_consume_bytes(shell_record_table_t *table, unsigned fd,
                           const shell_record_redirect_t *actions, size_t count,
                           size_t demand, shell_record_consumption_t *out)
    SHELL_NONNULL(1, 6);
/* Locate an exact physical record by raw extent. A prefix, suffix,
 * continuation spanning records, or empty terminal EOF is not one. */
bool shell_record_identify(const shell_record_domain_t *domain, size_t begin,
                           size_t end, unsigned *index) SHELL_NONNULL(1, 4);

/* One modeled body request per taken guard. The callback sees only reached
 * iterations. It supplies explicit raw status evidence, or leaves known
 * false: a later guard failure does not supply a missing body result.
 * Analysis assumes normal continuation (no implicit errexit or traps).
 * Callback data expires on return. Observations before a later failure
 * are provisional. Callbacks perform static analysis, never execution. */
typedef struct {
  bool known;
  unsigned char byte;
} shell_record_result_t;
typedef enum {
  SHELL_RECORD_PASSIVE,
  SHELL_RECORD_TAKE_RECORDS,
  SHELL_RECORD_TAKE_BYTES
} shell_record_demand_t;
/* A reached direct break/continue is successful even when an earlier
 * body request failed. RETURN carries the supplied function result and
 * propagates, rather than becoming an ordinary completed loop. */
typedef enum {
  SHELL_RECORD_NEXT,
  SHELL_RECORD_BREAK,
  SHELL_RECORD_CONTINUE,
  SHELL_RECORD_RETURN
} shell_record_transfer_t;
typedef struct {
  shell_record_transfer_t transfer;
  shell_record_result_t result;
  /* Redirect list borrows stable analysis storage until walk returns.
   * The default is an explicitly passive body. Private opens are fresh
   * on each invocation, not appended to the parent open inventory. */
  shell_record_demand_t mode;
  unsigned fd, demand;
  unsigned char delimiter;
  const shell_record_redirect_t *actions;
  size_t action_count;
} shell_record_effect_t;
typedef shell_record_status_t (*shell_record_body_fn)(
    unsigned ordinal, const shell_record_read_t *read,
    const shell_record_branch_t *branch, shell_record_effect_t *effect,
    void *context);
typedef struct {
  shell_record_reader_t reader;
  shell_record_guard_t guard;
  unsigned fd;
} shell_record_loop_t;
typedef struct {
  unsigned iterations, guards;
  size_t shared_bytes, private_bytes;
  unsigned short_reads;
  shell_record_transfer_t exit; /* NEXT denotes guard termination. */
  shell_record_read_t last;
  shell_record_branch_t branch;
  shell_record_result_t result;
} shell_record_summary_t;
/* On success commit all cursor changes, including the terminal read. On
 * refusal do not modify either caller object. Ordinals start at zero. */
shell_record_status_t
shell_record_walk(shell_record_table_t *table, const shell_record_loop_t *loop,
                  shell_record_body_fn body, void *context,
                  shell_record_summary_t *out) SHELL_NONNULL(1, 2, 3, 5);

/* Compare guard visits with the entire selected open, including records
 * preceding an incoming nonzero cursor. An interior fragment or a read
 * spanning multiple records is not a one-to-one match. Bit i represents
 * physical record i; zero records require zero visits. */
typedef struct {
  shell_record_summary_t summary;
  uint64_t visited, missing, overlap;
  unsigned unaligned;
  unsigned records;
  bool partial;
} shell_record_coverage_t;
shell_record_status_t
shell_record_cover(shell_record_table_t *table, const shell_record_loop_t *loop,
                   unsigned char delimiter, shell_record_body_fn body,
                   void *context, shell_record_coverage_t *out)
    SHELL_NONNULL(1, 2, 4, 6);

/* Explain the first missing record without storing an input copy or an
 * iteration log. The summary distinguishes terminal assignment from
 * worker consumption, and partial overlap from a complete skipped read.
 * Query a domain built over the same original input and delimiter. */
typedef enum {
  SHELL_RECORD_NO_GAP,
  SHELL_RECORD_STOPPED_GUARD,
  SHELL_RECORD_PARTIAL_OVERLAP,
  SHELL_RECORD_NOT_VISITED
} shell_record_gap_t;
typedef struct {
  shell_record_gap_t kind;
  unsigned index;
  size_t begin, end;
  bool unterminated;
} shell_record_witness_t;
shell_record_witness_t
shell_record_first_gap(const shell_record_domain_t *domain,
                       const shell_record_coverage_t *coverage)
    SHELL_NONNULL(1, 2);

/* Lexical evidence only. A single foreground while with a trailing
 * input request, no prefixes or nested compounds. Slices borrow source
 * and omit list terminators. No command, pathname or status is inferred. */
typedef struct {
  shell_record_bytes_t guard, body, tail;
} shell_record_frame_t;
shell_record_status_t shell_record_frame(const char *source, size_t length,
                                         shell_record_frame_t *out)
    SHELL_NONNULL(1, 3);

/* A file fact describes a successful fresh open, not pathname equality
 * with another descriptor. Spellings are exact; supplied bytes are not
 * inferred from source. Duplicate claims for a selected path are ambiguous.
 * The file array may be NULL at count zero. */
typedef struct {
  shell_record_bytes_t path, input;
} shell_record_file_t;
shell_record_status_t shell_record_bind_file(shell_record_bytes_t tail,
                                             const shell_record_file_t *files,
                                             size_t count,
                                             shell_record_redirect_t *out)
    SHELL_NONNULL(4);

/* Frozen Bash entry premises: read resolves to the builtin; no traps,
 * aliases, errexit or implicit scope changes. Named destinations must
 * be ordinary mutable scalars, without case conversion, nameref or
 * integer attributes. IFS is an exact entry value, not assumed default. */
typedef struct {
  bool ordinary_targets, known_ifs;
  shell_record_bytes_t ifs;
  unsigned char character_mode;
} shell_record_entry_t;
typedef struct {
  shell_record_loop_t loop; /* -u is bound to the compound open, never inferred
                               from its path. */
  /* In assignment order, including shadowed occurrences. The implicit
   * REPLY occupies slot zero even though target_count is zero. */
  shell_record_bytes_t targets[SHELL_DEP_MAX_TOKENS];
  bool temporary_ifs;
} shell_record_guard_plan_t;
/* Complete direct guard word list. Target and separator spans borrow
 * the caller's source/entry. No caller-supplied success is assumed. */
shell_record_status_t shell_record_guard_plan(shell_record_bytes_t guard,
                                              const shell_record_entry_t *entry,
                                              shell_record_guard_plan_t *out)
    SHELL_NONNULL(2, 3);

/* The head is a request spelling, not a resolution or effect. A single
 * quoted scalar parameter must designate the exact read destination.
 * A later policy must independently identify the invocation. */
typedef struct {
  shell_record_bytes_t command, operand, redirects;
  bool marker; /* Literal -- argument, not a claim about tool parsing. */
  unsigned field;
  /* Direct terminal transfer, resolved to the enabled Bash builtin.
   * The request's own status and consumption remain observable. */
  shell_record_transfer_t transfer;
  bool conditional, on_success; /* && versus || on the request itself */
} shell_record_command_t;
shell_record_status_t
shell_record_command(shell_record_bytes_t body,
                     const shell_record_guard_plan_t *plan,
                     shell_record_command_t *out) SHELL_NONNULL(2, 3);

/* Parse an entire command input tail, never just a recognized prefix.
 * Lists and paths borrow source and facts. /dev/null is not presumed
 * empty by pathname: supply an explicit empty byte fact. */
typedef struct {
  shell_record_redirect_t actions[SHELL_DEP_MAX_TOKENS];
  unsigned count;
} shell_record_redirects_t;
shell_record_status_t shell_record_redirects(shell_record_bytes_t tail,
                                             const shell_record_file_t *files,
                                             size_t count,
                                             shell_record_redirects_t *out)
    SHELL_NONNULL(4);

/* Separate opt-in finite-input analysis. No change to ordinary graph
 * admission. The application attests the exact body command spelling
 * resolves to an external invocation, cannot alter shell bindings, and
 * the supplied regular input opens and descriptor setup succeed.
 * Nothing here authorizes running a script. All spans in a prepared
 * program borrow immutable source and entry facts through the last use. */
typedef struct {
  shell_record_entry_t entry;
  shell_record_bytes_t external;
  const shell_record_file_t *files;
  size_t file_count;
  /* Optional disjoint scratch for one trailing literal here-string. May
   * be overwritten during preparation even on refusal. On success keep
   * immutable until the prepared program's last use. No implicit file fact. */
  char *inline_storage;
  size_t inline_capacity;
} shell_record_inputs_t;
typedef struct {
  shell_record_guard_plan_t guard;
  shell_record_command_t command;
  /* Compound redirections persist across iterations. The guard index
   * identifies the selected open, not necessarily descriptor zero. */
  shell_record_table_t initial;
  unsigned guard_open;
  /* Bits 0..9: modeled input descriptors sharing the guard's original
   * open after the command redirections. No read is implied. */
  uint16_t shared_inputs;
  shell_record_redirects_t redirects;
} shell_record_program_t;
shell_record_status_t shell_record_prepare(const char *source, size_t length,
                                           const shell_record_inputs_t *inputs,
                                           shell_record_program_t *out)
    SHELL_NONNULL(1, 3, 4);

/* One reached external request. The observer supplies only its declared
 * input consumption and optional raw outcome, never source control flow,
 * target selection, or descriptor topology. Return UNKNOWN for unmodeled
 * invocation forms. Observations are borrowed, provisional and read-only. */
typedef struct {
  unsigned ordinal;
  shell_record_bytes_t command, argument;
  bool marker; /* An actual intervening -- field. */
  const shell_record_read_t *read;
  const shell_record_branch_t *branch;
} shell_record_request_t;
typedef struct {
  shell_record_demand_t mode;
  unsigned demand;
  unsigned input_fd; /* Selected source of an active request; default stdin. */
  unsigned char delimiter;
  shell_record_result_t result;
} shell_record_contract_t;
typedef shell_record_status_t (*shell_record_model_fn)(
    const shell_record_request_t *request, shell_record_contract_t *contract,
    void *context);
/* Analyze a prepared program from a fresh open. Physical coverage uses
 * the requested delimiter, independent of the guard's selected framing. */
shell_record_status_t
shell_record_analyze(const shell_record_program_t *program,
                     unsigned char delimiter, shell_record_model_fn model,
                     void *context, shell_record_coverage_t *out)
    SHELL_NONNULL(1, 3, 5);

/* Serialize a reached request into canonical netargv, without reparsing
 * payload bytes as shell syntax. Supply disjoint storage (NULL only for
 * zero capacity). LIMITED reports the required capacity in written and
 * leaves storage untouched. */
shell_record_status_t
shell_record_netargv(const shell_record_request_t *request, char *buffer,
                     size_t capacity, size_t *written) SHELL_NONNULL(1, 4);
#ifdef __cplusplus
}
#endif
#endif
