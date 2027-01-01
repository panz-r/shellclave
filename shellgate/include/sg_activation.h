#ifndef SG_ACTIVATION_H
#define SG_ACTIVATION_H
#include "shell_activation.h"
#include "shellgate.h"
#ifdef __cplusplus
extern "C" {
#endif

/* A set of exact unsigned result bytes. Bit b%64 in word b/64
 * denotes b; an empty set supplies no outcome proof. */
typedef struct {
  uint64_t bits[4];
} sg_act_outcomes_t;
typedef enum {
  SG_ACT_NO_FLOW,
  SG_ACT_PRODUCE,
  SG_ACT_CONSUME,
  SG_ACT_INVALIDATE /* Forget even on raw failure. */
} sg_act_flow_role_t;
/* Each stable borrowed trie is an explicit external-resolution and
 * outcome premise for precisely the matched argv. Matching forms must
 * agree. A positive key is the actual one-based data field, not a
 * lexical token number. Zero means no key. No implicit default form. */
typedef enum {
  SG_ACT_OTHER,
  SG_ACT_SAVE,
  SG_ACT_RESTORE,
  SG_ACT_PREPARE,
  SG_ACT_USE,
  SG_ACT_JOB,
  SG_ACT_ACQUIRE,
  SG_ACT_RELEASE,
  SG_ACT_PAYLOAD,
  SG_ACT_EXIT_FIELD,
  SG_ACT_DRAIN
} sg_act_role_t;
/* A form-specific, immutable traversal relation. Given the exact
 * absolute start, targets enumerates ALL additional file keys reached,
 * including outside that start. No implicit subtree or filesystem
 * enumeration. Include the start as a direct role if it is accessed.
 * All arrays borrowed for evaluation, NULL only when count is zero. */
typedef struct {
  sg_effect_operand_bytes_t start;
  const sg_effect_operand_bytes_t *targets;
  size_t count;
  bool complete;
} sg_act_tree_t;
typedef struct {
  unsigned field, operations;
  const sg_act_tree_t *trees;
  size_t count;
} sg_act_walk_t;
/* Complete additional direct file accesses. Bits use the same actual
 * fields as write_fields; roles may overlap. Non-NULL requires
 * writes_known, including for no writes. Share one immutable contract
 * between overlapping matches; NULL makes no completeness claim. */
typedef struct {
  uint16_t reads, metadata, removals;
  const sg_act_walk_t *walk; /* NULL for no traversal. */
} sg_act_access_t;
/* A nonzero author-defined effect family and one-based actual field
 * together identify an attempt key. The field must be nonempty.
 * Overlapping forms must share the same immutable declaration. */
typedef struct {
  uint64_t family;
  unsigned field;
  /* Optional stable domain and one-based deduplication token. Specify
   * both or neither. An empty field is not a deduplication guarantee. */
  uint64_t domain;
  unsigned token;
  bool idempotent; /* Exempt this attempt, not future invocations. */
} sg_act_attempt_t;
typedef struct sg_act_settings sg_act_settings_t;

enum { SG_ACT_FIRST_HIT = 1, SG_ACT_RETEST_HIT = 2, SG_ACT_FORCED_ENTRY = 4 };
typedef struct {
  /* Optional exact owner, otherwise every visited case. Minimum counts
   * accepted handler attempts in this arm only. Zero maximum is unbounded. */
  shell_source_span_t owner;
  unsigned minimum, maximum;
  /* Optional exact running header and entry mask. Zero selects
   * all kinds. Matched retests are distinct from initial hits. */
  shell_source_span_t header;
  unsigned kinds;
  /* Optional borrowed credit set and minimum credited completions.
   * The attempt bound is independent of credited returns. */
  const sg_act_outcomes_t *accepted;
  unsigned minimum_credit;
  /* The first nonzero direct handler must supply the unchanged arm
   * completion. A negation or coincident equal byte cannot qualify.
   * Delegated outcomes cannot stand in for shell status. */
  bool propagate_failure;
  /* Nonempty: borrow this exact sequence of handler labels for
   * each selected arm. Attempt order counts wrapper before helper. */
  const uint64_t *sequence;
  unsigned steps;
  /* Compare the actual nonempty declared keys of all eligible
   * handlers within each selected arm. Reset even on a retest. */
  bool one_key;
  /* Bounds on selected entries per completed dispatch. A missed
   * pattern list supplies zero, not a vacuous per-arm success.
   * Zero upper bound disables the ceiling. */
  unsigned least_visits, most_visits;
  /* For selected second and subsequent entries, require the
   * previous executed arm's result (empty body yields zero). */
  const sg_act_outcomes_t *after;
  /* Nonzero additionally requires the previous arm's returned
   * status to be supplied by this declared direct request family.
   * May be forwarded through a function. Never inferred by value. */
  uint64_t prior_family;
} sg_act_arm_rule_t;
/* A selected handler requires an active case and an exact subject
 * in this borrowed set. Empty set permits no subject. Byte storage
 * may be NULL only for an empty value. */
typedef struct {
  const sg_effect_operand_bytes_t *subjects;
  size_t count;
  shell_source_span_t owner; /* Optional nonempty exact case span. */
  unsigned member;           /* Nonzero requires a direct external PIPESTATUS
                              * selector of this one-based stage. Setup failure is not a
                              * request. */
  bool producer_key;         /* Compare handler key to the actual supplying
                              * external stage key. Both declarations are required. */
  /* Require a saved unmodified external result; builtins and explicit
   * literal statuses are not producers. */
  bool saved_external;
  /* Read member, producer key and discharge identity from a saved
   * stage result instead of a direct selector. No width or setup-only
   * result qualifies. */
  bool saved_member;
  bool matched_only; /* Disallow entry by ;& even for an admissible subject. */
  bool same_key; /* Exact declared field, not the current selector binding. */
  /* First pattern selection only, not a later retest or fallthrough.
   * A nonempty predecessor requires the exact preceding executed arm. */
  bool initial_only;
  shell_source_span_t predecessor;
  /* Optional exact headers, excluding any opening parenthesis.
   * A forced body does not replace the header that actually matched. */
  shell_source_span_t selected_header, current_header;
  /* Constrain dynamic execution: nested calls retain the shell but
   * not the activation. A worker or pipeline stage is not its parent. */
  bool same_activation, same_shell;
  /* Require this same live list pass and the declared nonempty
   * handler key equal to the list's frozen item, not the current binding. */
  bool loop_item;
  /* Nonzero requires a raw status supplied directly by a reached
   * request in this declared family. A literal byte is not evidence.
   * Compare the handler key with that request when source_key is set. */
  uint64_t source_family;
  bool source_key;
  /* With source_family: select an unmodified stored byte instead
   * of direct $?, or permit transitive forwarding through list results.
   * These are distinct proof modes. */
  bool stored_source, forwarded_source;
  /* Require the supplying request to be latest in submission order
   * for its family. With source_key, ignore other proved keys. */
  bool latest_source;
  /* With source_family, spend this request's one-shot eligibility
   * on the first permitted attempt, even across distinct dispatches. */
  bool consume_source;
  /* With source_family, retain invocation and committed loop
   * occurrence identity from the producer through selection. */
  bool local_source, pass_source;
  /* Optional exact raw outcomes that retire a required_family
   * obligation. An attempt can still consume one-shot eligibility. */
  const sg_act_outcomes_t *credit;
  uint64_t label; /* Policy-authored protocol step, not a command ID. */
} sg_act_handler_t;
/* Bit i addresses final descriptor i (0..9). Unset bits impose no
 * condition. A grant describes a capability, never actual byte use. */
typedef struct {
  unsigned readable, writable, closed;
  /* For each selected inherited origin, allowed_slots[origin-1]
   * bounds every alias, including copies through temporary handles.
   * Zero permits no surviving slot. Does not require presence. */
  unsigned restrict_inherited, allowed_slots[SHELL_ACT_FDS];
  /* Exact ordinary open modes, not generic read/write capability.
   * Unclassified inherited origins do not satisfy either requirement. */
  unsigned append_file, input_file;
  /* Each selected writable open must have excluded these permission
   * bits at open time. Inherited handles lack this proof. */
  unsigned protected_files, masked_at_open;
  /* Require the exact same live description as on entry to the
   * innermost active function. No entry snapshot gives UNKNOWN. */
  unsigned call_entry;
  /* Nonzero entry j requires the original inherited descriptor
   * numbered entry[j]-1 to occupy final slot j. */
  unsigned inherited[SHELL_ACT_FDS];
  /* Require one live description across selected slots. With exact_share
   * no other slot may alias it. Equal path bytes do not establish this. */
  unsigned share;
  bool exact_share;
  unsigned exclude_writes; /* Require readable file distinct from all direct
                              write fields. */
  unsigned protect_inputs; /* Require readable file names with no prior
                              truncation in submission order. */
  bool protect_reads;      /* No earlier successful truncating open of a direct
                            * declared read key in submission order. Not physical
                            * file identity. */
  unsigned same_key; /* Each marked file must equal the lexical key operand. */
  unsigned distinct_files; /* Require pairwise distinct lexical file names. */
  unsigned separate;       /* Require live, pairwise distinct descriptions. */
  unsigned explicit_input; /* Require readable file or implicit worker null. */
  unsigned
      forbidden_origins; /* Inherited numbers forbidden in ANY final slot. */
} sg_act_channels_t;
/* Declared emitted classes on output_fd and excluded input classes
 * on input_fd. One-based fields, zero defaults to stdout and stdin.
 * The classes are author-defined facts, not inferred from tool names. */
typedef struct {
  uint64_t emits, reject;
  sg_effect_operand_bytes_t
      environment_key; /* Nonempty name replaces the field selector. No implicit
                          default. */
  bool match_key;      /* Compare exact selected values on connected inputs. */
  uint64_t forward;    /* Input classes relayed on the declared output. */
  bool early_close, cancellable; /* A pipe reader may stop before EOF. */
  uint64_t require; /* All required classes must arrive on the selected link. */
  unsigned output_fd, input_fd;
} sg_act_stream_t;
/* A class is an application-defined bit, not an inference about
 * content. Marks label supplying byte ranges in the immutable source
 * bank, not variable names or all occurrences of equal text.
 * Provide a complete projection for the protected classes. */
typedef struct {
  shell_source_span_t span;
  uint64_t classes;
} sg_act_mark_t;
/* Borrow a canonical absolute file key in the common lexical CWD.
 * Equal names merge their masks. No physical alias evidence. */
typedef struct {
  sg_effect_operand_bytes_t path;
  uint64_t supplies; /* Content classes on declared reads. */
  uint64_t deny;
} sg_act_data_file_t;
typedef struct {
  /* Borrow up to SG_EFFECT_MAX_RULES nonoverlapping ranges with
   * strictly increasing starts. Empty marks select only an exact
   * empty anchor. NULL is allowed for an empty table. */
  bool include_patterns; /* Also label delivered fields by the
                          * originating glob expression where expansion metadata
                          * is present. */
  uint64_t deny_input_path,
      deny_output_path; /* Open-name origins, not file contents. */
  uint64_t
      deny_inherited[SHELL_ACT_FDS]; /* Indexed by the ORIGINAL descriptor. */
  const sg_act_data_file_t *files; /* Complete monitored set; NULL if empty. */
  size_t file_count;
  uint64_t
      supplies[SHELL_ACT_FDS]; /* Content by inherited origin, not access. */
  const sg_act_mark_t *marks;
  size_t count;
  /* For generated fields, borrow the same table as the activation
   * entry and mark only original bank bytes. A deny sees the union
   * of selected spans; REQUIRE needs coverage of each contributing byte. */
  const shell_product_table_t *products;
} sg_act_data_t;
/* Uses the matched settings grammar, not a second option table.
 * For these roles a dash-led argument before stop must be modeled. */
typedef struct {
  unsigned code_position; /* One-based required data operand per segment; zero
                             disables. */
  uint64_t after_stop;    /* Selected ordinary operands need an unconsumed hard
                             marker. */
  unsigned operand_outputs,
      code_outputs; /* Output fd masks for positional
                     * data and consumed code option values, respectively. */
  bool one_code;    /* Exactly one option-supplied or positional code
                     * value per transfer segment. Fixed code_fields are separate.
                     */
  uint64_t deny_control;
} sg_act_roles_t;
/* Exact monitored launch names. A present empty export is not
 * absence. Missing entry evidence cannot discharge a requirement. */
typedef struct {
  sg_effect_operand_bytes_t name;
  uint64_t deny;
  unsigned outputs; /* Possible emission descriptors for this exported value. */
  bool forbid_present;
} sg_act_data_env_t;
/* A possible direct emission, not a byte count. Pipe classes use
 * the stream namespace: may reach a forbidden sink but never prove
 * a required supplier. One actual low
 * descriptor. Fields are a bitmap of actual argument dependencies. */
typedef struct {
  uint16_t fields;
  uint16_t file_fields; /* Subset of declared direct file reads. */
  unsigned inputs; /* Declared input fd mask contributing to this emission. */
  unsigned fd;
  uint64_t emits;
} sg_act_data_output_t;
/* Per-form data destinations. Empty contract explicitly selects
 * no data. Borrow all declarations and marks throughout analysis. */
typedef struct {
  uint64_t deny_head, deny_code;
  uint16_t code_fields;        /* Bit j selects data argument j+1. */
  const sg_act_roles_t *roles; /* Optional semantic option/data checks. */
  const sg_act_data_env_t *environment; /* Borrowed array, NULL if empty. */
  size_t environment_count;
  const sg_act_data_output_t *outputs; /* Borrowed array, NULL if empty. */
  size_t output_count;
  uint16_t bodies; /* File-content operands, subset of declared direct reads. */
  uint64_t deny_body;
  uint64_t require_head, require_code; /* All these classes must cover
                                        * every supplying byte. A pattern mark
                                        * alone never grants trust. */
  uint64_t deny_argv;
} sg_act_data_form_t;
/* Direct checkpoint roles use the submitted record order, not
 * numerical sorting. ACK names a unique first-column key, checks all
 * rows through it at the attempt and retires only on raw success.
 * SEAL checks the entire manifest without a key and requires unique
 * occurrence accounting. All checkpoint roles require success_only and a
 * sequential history. */
typedef enum {
  SG_ACT_CHECK_NONE,
  /* A REVISE attempt forgets that unique record even on failure.
   * Already retired work must not be revised. */
  SG_ACT_CHECK_REVISE,
  /* A dependent request needs an already retired unique record.
   * It cannot retire the record itself. */
  SG_ACT_CHECK_USE,
  SG_ACT_CHECK_ACK,
  SG_ACT_CHECK_SEAL
} sg_act_checkpoint_t;
/* A separate policy volume of up to 64 distinct entry tokens.
 * Each operation reads one token then writes one token, low to high
 * unless backward. Require original for entry-origin reads; tokens
 * identify provenance, not byte inequality or physical storage. */
typedef struct {
  unsigned from, to, length;
  bool backward, original;
  /* Exact prefix completed on noncommitting results. */
  unsigned failed_count;
  /* Freeze the current source slice before this transfer. */
  bool snapshot;
} sg_act_copy_t;
/* Require the indicated destination slice to carry the corresponding
 * entry tokens of source. Offsets are zero-based; count may be zero. */
typedef struct {
  unsigned source, destination, count;
} sg_act_slice_t;
/* One exact operand mapping into an atomic service change. */
typedef struct {
  sg_effect_operand_bytes_t name;
  uint64_t set, clear;
  /* Checked before any operand commits. */
  uint64_t need, forbid;
  uint64_t flush; /* Persist the corresponding committed cells. */
  /* Nonzero labels identify exclusive resource groups per request. */
  uint64_t exclusive;
  uint64_t retain, release; /* Same commit as the other fields. */
  /* At most one move across the form and all selected items. */
  const sg_act_copy_t *copy;
} sg_act_item_t;
/* Time units are policy-defined. Supply a complete upper bound per
 * direct request including any helper. Shell-only actions are free.
 * These are bounds under the declared model, not measured durations. */
typedef struct {
  uint32_t duration;
  /* Optional explicit duration when the raw result is nonzero. */
  bool separate_failure;
  uint32_t failure_duration;
  /* Absolute completion deadline for each reached occurrence. */
  bool deadline;
  uint64_t due;
  /* Earliest start under a fixed release schedule, in window units. */
  uint32_t release;
  /* Resource units reserved for this invocation. */
  uint32_t units;
} sg_act_cost_t;
typedef struct {
  /* Dedicated workers launch immediately; waits retire only selected
   * workers. The bound includes pending work even without a wait. */
  uint64_t limit;
  /* Opt into simultaneous stages with end-to-end bounds including
   * any blocking. Otherwise pipeline timing is unmodeled. */
  bool simultaneous;
  /* Sum request durations even when they overlap. */
  bool bound_work;
  uint64_t work_limit;
  /* Serialize this overhead before each ordinary worker starts. */
  uint32_t submission;
  /* Fixed post-wait overhead only if a job was retired. */
  uint32_t barrier;
  /* Reserve each unjoined worker's peak plus the current foreground
   * demand. This is a conservative capacity rule, not a schedule. */
  bool bound_units;
  uint64_t capacity;
} sg_act_window_t;
/* Ordered, synchronous builtin stdout events, not final filesystem
contents or all effects. Requires io.print_stream. Borrow exact.length
binary bytes until evaluation completes; NULL data disables comparison. */
typedef struct {
  sg_effect_operand_bytes_t exact;
  sg_effect_operand_bytes_t path; /* Nonempty: only this exact open name. */
  unsigned
      inherited; /* Optional union with path. Bit i selects inherited fd i. */
  bool append_only; /* Demand append mode on every selected event. */
  bool shared_open; /* Compare open identities, never backing objects. */
  bool count_events;
  unsigned events; /* Exact call count at route exit. */
  bool limit_bytes;
  uint64_t max_bytes; /* Across all selected calls on the route. */
  bool one_record;
  unsigned char
      delimiter;      /* Exactly one terminal separator per selected call. */
  bool whole_records; /* No unterminated partial record at exit. */
  bool count_records;
  uint64_t records; /* Exact delimiter count, excluding any tail. */
  bool bound_record;
  uint64_t max_record;   /* Payload bytes, delimiter excluded. */
  bool nonempty;         /* Reject zero-length completed records. */
  bool exact_arity;      /* Neither defaulted nor ignored arguments. */
  uint64_t deny_format;  /* Forbidden marks on the actual format. */
  uint64_t deny_operand; /* All consumed operands, including width and
                            precision, not just emitted bytes. */
  bool external; /* Include synchronous direct tool stdout. Every reached form
                    requires exact output, including explicit silence. Format,
                    operand and arity constraints remain builtin-only. */
  unsigned columns;
  unsigned char separator; /* Nonzero columns: exact delimited width, require a
                              terminated final row and a distinct separator. */
  uint64_t required_columns; /* Bit j demands payload in column j+1. Requires
                                columns 1..64. */
  unsigned supplied; /* Nonzero: require exactly this many actual operands per
                        builtin printf pass. */
  bool row_cycles;   /* Each builtin printf cycle uses supplied fields from one
                        actual read of rule.queue. Defaults cannot count. */
  bool source_columns;  /* With row_cycles: consume all actual array
                         * columns exactly once in order. Padded scalar reads do
                         * not qualify. */
  bool sweep;           /* With row_cycles: require exactly one complete,
                         * successful printf pass per physical queue record in order. */
  bool exact_row_bytes; /* With row_cycles: byte-for-byte match to
                         * the issuing row including its actual delimiter, if
                         * any. */
  bool frame_cycles;    /* Builtins: require exactly one terminated record per
                           actual format pass. */
} sg_act_transcript_t;
/* Policy over successfully materialized scalar outputs, not arbitrary
 * shell assignments. Names and values borrow the source bank. */
typedef struct {
  bool local_only; /* Require current function ownership. */
  /* Nonempty demands this exact destination. */
  sg_effect_operand_bytes_t destination;
  bool private_only; /* Destination must not be exported at write time. */
  bool limited;
  size_t max_bytes; /* Per materialized value. */
  /* Reuse rule data marks; nonzero requires data. */
  uint64_t deny_format;
  uint64_t deny_value; /* Same mark table, after rendering. */
  bool lossless;       /* No newline removal by substitution. */
  bool forbid_masking; /* Reject nonzero external results masked by a
                          declaration. */
  /* Sum over all actual substitutions, before trimming. */
  bool bound_capture;
  uint64_t capture_limit;
  bool complete_format; /* No defaulted string or precision slots. */
} sg_act_scalar_write_t;
/* Borrow immutable service declarations throughout analysis. Each bit
 * denotes one independent policy fact, not a shell or filesystem fact.
 * Preconditions hold on entry even if the request fails. Disjoint set
 * and clear masks commit together on raw success, before shell negation. */
typedef struct {
  uint64_t need, forbid, set, clear;
  /* Optional complete committing raw byte set; NULL selects zero. */
  const sg_act_outcomes_t *commits;
  /* Disjoint replacement on all noncommitting outcomes. */
  uint64_t failure_set, failure_clear;
  /* On commit copy these post-update bits to durable storage. */
  uint64_t flush;
  /* Optional exact probe: return the first declared alternative when
   * every probe bit is set and the second otherwise. Requires exactly
   * two different form results; never an independent choice. */
  uint64_t probe;
  /* Copy the indicated entry bits after ordinary commit, before flush. */
  uint64_t reset;
  /* Optional strictly increasing bytewise table. field is one-based.
   * A missing operand or unknown value gives no transition proof. */
  const sg_act_item_t *items;
  size_t item_count;
  unsigned field;
  /* Extend mapping through the last actual field. */
  bool suffix;
  /* Disjoint updates to retention on commit. */
  uint64_t retain, release;
  /* Required durable inputs before attempting this operation. */
  uint64_t persisted;
  /* Optional ordered move on commit. NULL leaves the volume alone. */
  const sg_act_copy_t *copy;
  /* Optional source-origin obligation at attempt, even on failure. */
  const sg_act_slice_t *read_slice;
  /* Committing non-copy replacements after any ordered move.
   * These blocks no longer carry an entry token. */
  uint64_t overwrite;
  /* Persist selected post-commit block identities, independent of
   * the ordinary fact flush. Both planes start with entry tokens. */
  uint64_t flush_blocks;
} sg_act_change_t;
/* Each active trigger requires every dependency and excludes each
 * conflict. Checked on the committed map with no intermediate state. */
typedef struct {
  uint64_t trigger, requires_all, conflicts;
} sg_act_relation_t;
typedef struct {
  uint64_t initial;
  /* At every completed exit, demand all required and no forbidden bits. */
  uint64_t required, forbidden;
  /* Restore these entry facts on normal completion, even nonzero. */
  uint64_t restore;
  const sg_act_relation_t *relations; /* NULL for zero count. */
  size_t relation_count;
  /* Optional 64-entry vector indexed by fact bit. Sum over active
   * entries must equal total after every service command. */
  const uint32_t *weights;
  uint64_t total;
  /* Nonzero quorum counts only eligible active members. */
  uint64_t eligible;
  unsigned quorum;
  /* Crash invariants use only durable state after each command. */
  uint64_t durable;
  const sg_act_relation_t *recovery; /* NULL for zero count. */
  size_t recovery_count;
  /* On normal completion these bits must equal durable state. */
  uint64_t synced;
  /* If nonempty replace initial with this finite domain (1..256).
   * Durable entry stays common. More than one row requires paths. */
  const uint64_t *worlds;
  unsigned world_count;
  /* Optional 64-entry dependency graph: bit i needs dependencies[i].
   * Check the complete reachable set including retained roots. */
  const uint64_t *dependencies;
  uint64_t roots;
  /* Also require all currently retained payloads durable. Requires
   * dependencies; retention itself is an immediate policy promise. */
  bool durable_backing;
  /* Include entry even when no service change is reached. */
  bool check_entry;
  /* Required on zero result only. On nonzero, compare rollback bits
   * against this route's entry, including early exits. */
  uint64_t publish, rollback;
  const sg_act_slice_t *final_slice; /* Optional completed-route contract. */
  /* While any of these durable flags are active, require the given
   * crash-surviving slice after each command, not just at exit. */
  uint64_t published;
  const sg_act_slice_t *recover_slice;
} sg_act_service_t;
/* Borrow a complete, unambiguous mapping for reached raw bytes. */
typedef struct {
  sg_act_outcomes_t statuses;
  shell_source_span_t bytes;
} sg_act_output_case_t;
/* Direct stdout only. Surround the selected payload with exact borrowed bytes.
 */
typedef struct {
  sg_effect_operand_bytes_t prefix, suffix;
  /* Optional 256-entry binary mapping. NULL data means identity; non-NULL empty
   * deletes. No recursive substitution or affix transformation. */
  const sg_effect_operand_bytes_t *map;
  /* When nonzero, take this many consecutive actual fields starting at
   * output.field. */
  unsigned columns;
  sg_effect_operand_bytes_t separator;
  bool repeat; /* Repeat columns-sized groups through the final operand, framing
                  each group. */
} sg_act_encoder_t;
/* Exact stdout of the corresponding admitted form, covering all raw
 * results unless explicitly partitioned. Source-bank span is borrowed. */
typedef struct {
  shell_source_span_t bytes;
  /* Optional independent stdout on every nonzero result. */
  bool separate_failure;
  shell_source_span_t failure;
  /* Nonzero projects this one-based argument unchanged instead of
   * bytes. Cannot combine with separate_failure. */
  unsigned field;
  /* When supplied, replace the fixed output. One matching row
   * required. Mutually exclusive with other selectors. */
  const sg_act_output_case_t *cases;
  size_t case_count;
  /* When nonzero, emit bytes if all selected live facts hold before
   * commit, otherwise emit alternate. Sequential service scope only. */
  uint64_t when;
  shell_source_span_t alternate;
  /* Optional exact launch environment projection. On proven absence
   * require absent_known and emit alternate. No implicit default. */
  sg_effect_operand_bytes_t environment;
  bool absent_known;
  uint64_t family; /* Nonzero capture contract identity. */
  const sg_act_encoder_t
      *encode; /* NULL for identity; not valid for capture. */
} sg_act_output_t;
/* Direct commands only. Require a proven external capture of the
 * nonzero family at this one-based argument. */
typedef struct {
  uint64_t family;
  unsigned field;
  const sg_act_outcomes_t *accepted; /* Optional producer result set. */
  bool same_key; /* Compare direct form keys at capture and use. */
  /* Require the latest captured family result (same key if requested).
   * Restrict to sequential captures; a failed refresh also supersedes. */
  bool latest;
  bool same_pass; /* Same nonzero innermost iteration identity. */
  bool same_call; /* Same nonzero dynamic activation, worker and shell. */
} sg_act_receipt_t;
/* Explicit direct tool consumption. A zero count is inert. */
typedef struct {
  unsigned fd, count;
  /* Count physical records, including a nonempty unterminated tail. */
  bool records;
  unsigned char delimiter;
  bool require_full; /* Insufficient bytes or records are a violation. */
  bool check_start;
  unsigned start; /* Required pre-consumption byte position. */
  bool separate_failure;
  unsigned failure_count; /* Nonzero result demand. */
  bool rewind;            /* Require seekability and reset before consuming. */
  bool require_end;       /* No residual bytes after this request. */
} sg_act_consume_t;
/* Select one zero-based finite feed, including rows preceding any
 * inherited offset. Count exact physical intervals, not equal text.
 * Pure EOF does not count. Includes a nonempty unterminated tail. */
typedef struct {
  unsigned feed;
  unsigned char delimiter;
  unsigned array_width; /* Nonzero: require exactly this many supplied
                         * fields from read -a on every nonempty read interval,
                         * including EOF tails. Named assignments with padded
                         * slots do not suffice. */
  bool forbid_skip; /* Disallow actual -s consumption, not unused options. */
  sg_effect_operand_bytes_t destination; /* Nonempty: require bulk
                                          * assignment to this exact ordinary
                                          * array, including empty fills. */
  unsigned input_descriptor; /* Optional one plus the effective -u fd. */
  bool settle_before_fill;   /* Prior selected rows due at a new bulk read, not
                                between its members. */
  bool local_array;          /* Every observed fill of this feed must bind in
                              * the current function, not in a caller or the root. */
  unsigned max_fill, max_population; /* Nonzero caps on newly assigned cells and
                                        all resident cells respectively. */
  bool fresh_array; /* Require all resident members to come from this fill. */
  unsigned first_index; /* Nonzero: require this one-based origin for nonempty
                           writes. */
  uint64_t target_classes; /* Full coverage of each resolved array name.
                              Requires rule.data. */
  bool require_reads;
  bool aligned;      /* Forbid a nonempty interval not equal to one record. */
  bool unique_reads; /* Include reopens and rewinds of this feed. */
  bool guard_only; /* Declared external reads must not spend any queue bytes. */
  bool single_open; /* All nonempty read visits share an origin. */
  bool complete;    /* Demand dispatch credit for every physical row. */
  bool unique;      /* One credited dispatch per row. */
  bool ordered;     /* No earlier uncredited row at dispatch. */
  bool bound_attempts;
  unsigned attempts; /* Per physical record. */
  bool retire_once; /* No re-dispatch of a retired row or backward/repeated ACK.
                     */
  bool retire_on_success; /* All rows retired at zero shell exit. */
  bool bound_window;
  unsigned window;         /* Distinct read but unretired rows. */
  bool settle_before_read; /* Prior whole rows credited before the next read,
                              even EOF. */
  bool journal; /* At successful exit require the entire selected transcript to
                   equal the immutable queue. Requires stream.external. Byte
                   equality is independent of delivery identity. */
  bool journal_ack; /* Require the exact inclusive byte prefix before every ACK
                       attempt, even if the request fails. Requires
                       stream.external. */
} sg_act_queue_t;
typedef enum {
  SG_ACT_ROW_DELIVER,
  SG_ACT_ROW_ACK,
  SG_ACT_ROW_REVISE,
  SG_ACT_ROW_SEAL
} sg_act_row_action_t;
/* One-based actual field and optional one-based source column.
 * A delivery needs a whole physical read from rule.queue. */
typedef struct {
  unsigned field, column;
  const sg_act_outcomes_t *credit; /* NULL credits every attempt. */
  /* Match actual source coordinates, not bytes alone. payload omits
   * one terminal queue delimiter. physical includes it. */
  bool payload, physical;
  /* Optional stride repeats this delivery through the actual tail.
   * Require complete records. Peer is absolute on the first record
   * and advances in parallel. Incompatible with logging or seal. */
  unsigned stride;
  bool latest_fill; /* Same most recent mapfile or read -a, any member. */
  bool after_print; /* Require an earlier selected row_cycles pass
                     * on the identical read occurrence. Not proof of durable
                     * writes. */
  unsigned peer, peer_column; /* Optional second field from this very read. */
  bool terminated; /* Require raw read success, not just a true guard. */
  bool latest;     /* Most recent read of this feed, including empty EOF. */
  bool guard_pass; /* Exact innermost while/until guard to body. */
  /* ACK checks the inclusive prefix on attempt and retires only on
   * raw zero. Set delivery credit explicitly for success-only handlers. */
  /* REVISE spends any unretired credit even on raw failure. */
  /* SEAL selects a reconciliation request (no row field). Requires
   * unique delivery accounting and checks coverage before this request. */
  sg_act_row_action_t action;
  bool logged; /* Require direct output.field to select this delivery field and
                  emit exactly one selected, independently framed record on
                  attempt. */
  bool verbatim; /* Requires logged. Compare the entire selected output with the
                    original physical interval, including its delimiter. */
} sg_act_delivery_t;
/* A nonzero label identifies one visible event class. Matching
forms must borrow the same immutable projection. */
typedef struct {
  uint64_t label;
  uint16_t fields; /* Bit j selects actual argument j+1. Missing required
                      positions refuse comparison. */
  unsigned suffix; /* Also include this one-based argument through the end. A
                      boundary just past the end is valid. */
  bool raw;        /* Include the chosen raw result on every visible request. */
  const unsigned char *classes; /* Borrow 256 result labels instead of raw. */
  sg_effect_operand_bytes_t
      environment; /* Nonempty: one exact inherited or local launch name. */
  const sg_act_outcomes_t *visible; /* NULL observes all attempts, otherwise
                                       only matching results. */
  bool executable;      /* Needs a proved search identity, not a basename. */
  unsigned descriptors; /* Bit i selects final access and path or inherited
                           channel. */
  bool aliases; /* Include within-request alias classes of selected descriptors.
                 */
  uint16_t entry_fields; /* Bit j observes the innermost active call's original
                            j+1 argument. */
  bool pass_key;     /* Observe the innermost list iteration's original item. */
  bool dispatch;     /* Include actual selector and forced-vs-matched entry. */
  bool mask;         /* Observe the exact launch mask. */
  bool directory;    /* Include actual canonical cwd, not the fallback. */
  bool call_context; /* Name, caller test context and effective errexit of the
                        active call. */
} sg_act_public_t;
typedef struct {
  shell_source_span_t key;
  uint64_t facts;
} sg_act_seed_t;
/* A bounded, route-local resource protocol. Keys are nonempty actual
field bytes, not filesystem identities. Direct synchronous forms only.
All reached forms need explicit declarations. An unkeyed form checks need and
forbid on every encountered resource. Zero is inert. Other action fields require
a key. No external semantics are inferred. */
typedef struct {
  uint64_t initial; /* Initial facts for each encountered key. */
  uint64_t required,
      forbidden; /* Per-key obligations at every completed exit. */
  const sg_act_seed_t
      *seeds; /* Borrowed, distinct nonempty source-bank keys with exact initial
                 facts. NULL for zero count. */
  unsigned seed_count;
  bool closed; /* Every keyed request must reference a seed or invoice key. */
  uint64_t publish, rollback; /* Require publish bits at zero exit; forbid
                                 rollback bits on nonzero. */
  uint64_t
      restore; /* Match these bits to each key's own entry state on failure. */
  const sg_act_relation_t *relations; /* Per-key post-step implications;
                                         borrowed, NULL when empty. */
  size_t relation_count;
  bool limit_distinct;
  unsigned distinct; /* Count actual targeted keys, even on failure. */
  const shell_act_args_t
      *invoice; /* Optional full multiset of nonempty source-bank keys.
                   Duplicates are independent expected units. */
  bool settle;  /* Exact invoice at successful exit, even with no checkpoint. */
  bool no_excess;    /* Apply invoice bounds at every update. */
  bool require_seal; /* Successful completion needs a raw-zero reconciliation
                        after the last change. */
  bool freeze;       /* No posting or reversal attempt follows a successful
                        reconciliation. */
  bool compensate;   /* On nonzero exit require zero credited units per key. */
  bool limit_outstanding;
  uint64_t outstanding; /* Maximum outstanding units, not number of keys. */
  bool limit_attempts;
  unsigned attempts; /* Per key across all counted roles. */
  bool limit_operations;
  unsigned operations; /* Per-key ceiling on distinct family/token pairs plus
                          each untagged counted request. */
  bool stop_on_commit; /* Reject a further attempt with a committed token. */
  bool finish_tokens;  /* At raw-zero shell completion require an accepted
                          attempt for every token. */
  bool limit_pending;
  unsigned pending;  /* Peak failed tokens without a committing retry. */
  bool revoke_opens; /* Requires IO. Unequivocal writable setup invalidates an
                        equal key, even if a later setup fails. No alias
                        inference. */
  uint64_t retained; /* Keys carrying any of these bits require a live
                        derivation after each transition and at exit. */
} sg_act_ledger_t;
/* Borrow a second resource contract. Use a one-based field that
resolves to a distinct nonempty key. Both keys count as targeted. */
typedef struct {
  unsigned field;
  uint64_t need, forbid;
  uint64_t set,
      clear; /* Atomic with the primary commit. No peer update on noncommit. */
  bool derive; /* Issuing a primary revision requires a current peer revision.
                  Its issuing occurrence must still be live when using the
                  derived result. */
} sg_act_peer_t;
/* A producer replaces the previous proof even on failure. Only a
committing producer establishes a revision. Consumers compare a nonempty
one-based field on attempt; equality is lexical, not a byte-content proof. */
typedef struct {
  unsigned field;
  bool issue;
  bool spend, success_only; /* Consumer invalidates on attempt or, with
                               success_only, on commit. */
  bool mandatory;  /* Producer requires a committing use before replacement or
                      exit. */
  bool local_call; /* Producer lives only through the issuing activation and its
                      descendants. */
  bool local_pass; /* Producer expires at innermost iteration boundary. No guard
                      probe credit. */
  bool same_shell; /* Consumer requires the actual producer shell context. */
  bool guarded;    /* Consumer's immediate decision must forward this producer's
                      raw result. */
} sg_act_revision_t;
typedef struct {
  uint64_t need, forbid; /* Checked on attempt. */
  uint64_t set, clear;   /* Disjoint updates on raw zero. */
  const sg_act_outcomes_t
      *commits; /* NULL selects zero; otherwise the exact committing set. */
  uint64_t failure_set, failure_clear; /* Disjoint updates on noncommit. */
  unsigned add;   /* Credited units on commit, requires invoice and key. */
  bool reconcile; /* Unkeyed barrier checks exact multiplicity on attempt. */
  unsigned
      reverse;    /* On commit subtract existing units; cannot mix with add. */
  unsigned units; /* One-based canonical positive decimal multiplier, at most
                     UINT32_MAX. */
  bool counted;   /* Spend one attempt regardless of the raw result. */
  unsigned token;
  uint64_t family;  /* Optional one-based nonempty token and nonzero namespace.
                       Require a counted role. */
  unsigned payload; /* One-based exact data field. Every reuse must agree on
                       presence and bytes. */
  const sg_act_outcomes_t *retry_after; /* On reuse only, require the preceding
                                           raw byte of this token. */
  bool once; /* For a declared idempotent posting, credit invoice units only on
                the first commit for this token. All protocol and attempt checks
                still run. */
  const sg_act_revision_t *revision; /* Optional borrowed receipt contract. */
  bool revoke,
      commit_only; /* Invalidate the selected resource revision on attempt or
                      only on commit. Cannot issue in the same step. */
  const sg_act_peer_t *peer; /* Optional second key read at the same attempt. */
} sg_act_resource_t;
/* Each selected worker has one explicitly keyed SG_ACT_JOB command.
A direct foreground collector requires the latest wait to identify
that worker and checks the actual nonempty key. Keys are byte labels,
not file identities. No modeled job is inferred from a program name. */
typedef struct {
  bool next_only; /* Require wait -n rather than a named wait. */
  const sg_act_outcomes_t
      *accepted; /* Optional allowed status set for the wait owner. */
  const sg_act_outcomes_t
      *produced; /* Optional accepted raw command results inside the worker. */
  bool once;     /* At most one qualifying collector per dynamic worker. */
  const sg_act_outcomes_t
      *credit; /* NULL credits every attempt after key and status checks. */
  bool require_result; /* Every retired selected job must supply an individual
                          wait result. Combine with require_join for all
                          submissions. */
  bool complete;    /* Each reported job satisfying accepted and produced needs
                       credit by exit. */
  bool before_next; /* All eligible results handled before another completed
                       wait, including no-child. */
  bool limit_backlog;
  unsigned backlog; /* Maximum reported results awaiting credit. */
  bool by_guard; /* Use the immediate branch's exact wait result instead of the
                    latest wait. */
  bool by_case;  /* Require an exact direct or saved wait result in the current
                    case. Mutually exclusive with by_guard. */
  sg_effect_operand_bytes_t
      handle; /* Optional nonempty variable name selects its reported token,
                 instead of latest, guard or case. */
  sg_effect_operand_bytes_t destination; /* Require that the supplying wait
                                            assigned this exact name. */
  bool ordered; /* Require all older selected jobs credited before this credit.
                 */
} sg_act_reap_t;
/* Total transitions over 1..64 states, numbered from zero. The table
is borrowed immutable through evaluation. Every next state must be in range. */
typedef struct {
  unsigned count;
  const unsigned char *next;
  const unsigned char
      *observe; /* Optional count labels observed by this operation on its entry
                   state. Require invariance to reordering. */
  uint64_t domain; /* Zero denotes all states. Otherwise the author attests this
                      invariant set, shared by interacting operations and closed
                      under each. */
} sg_act_map_t;
/* A complete direct invocation model for one atomic operation on an
exact nonempty form.key. A nonzero family selects an independent
resource namespace. On raw zero the mathematical integer update is
x -> scale*x + offset, otherwise identity. Zero family declares no
operation. No tool behavior is inferred. Borrow through evaluation. */
/* One atomic flags update. Observe the selected prior bits, then
replace disjoint set and clear masks. */
typedef struct {
  uint64_t set, clear, read;
} sg_act_flags_t;
/* Immutable strictly increasing bytewise keys. Each row selects a
complete direct update; nested value selection is unsupported. */
typedef struct {
  sg_effect_operand_bytes_t key;
  const struct sg_act_update *update;
} sg_act_variant_t;
typedef struct sg_act_update {
  uint64_t family;
  int32_t scale, offset;
  unsigned value; /* Nonzero replaces offset with this one-based canonical
                     signed decimal int32 field. */
  const sg_act_outcomes_t
      *commits; /* NULL selects zero. Noncommitting attempts are identities. */
  const sg_act_map_t
      *map; /* Replaces affine parameters; require them all zero. */
  const struct sg_act_update
      *otherwise; /* Optional noncommit transformation in the same family.
                     Cannot nest or select statuses. */
  const sg_act_flags_t *flags; /* Alternative to both map and affine. */
  unsigned partition; /* Optional nonempty second key field. Use the same key
                         arity across a family. */
  unsigned selector;
  const sg_act_variant_t *variants;
  size_t count; /* Optional one-based data field and borrowed sorted table.
                   Select before the raw outcome. */
  bool suffix;  /* Apply the same update independently to all distinct fields
                   from form.key onward. Reject duplicates and empty keys. */
} sg_act_update_t;
/* Check possible overlap until a proved join. The comparison covers
final state under both serializations, not return values, intermediate
visibility, OS scheduling or atomicity itself. */
typedef struct {
  bool exclusive; /* Reject even commuting same-key operations. */
  bool limit_width;
  unsigned width; /* Count distinct potential concurrent owners per key,
                     including the foreground. */
} sg_act_parallel_t;
/* A lexical location constraint; root is an immutable canonical
 * absolute name. descendants includes the root itself. */
typedef struct {
  sg_effect_operand_bytes_t root;
  bool descendants;
} sg_act_place_t;
/* Nine-bit creation mask bounds. required bits must be masked;
 * forbidden bits must remain clear. This never establishes actual
 * permissions or that any resource is created. */
typedef struct {
  unsigned required, forbidden;
} sg_act_mask_t;
/* Under an authored ordinary new-file creation contract without default
 * ACLs, later permission changes or internal mask changes. fields must
 * be a nonempty subset of declared writes. NULL where selects all. */
typedef struct {
  uint16_t fields;
  unsigned requested, required, forbidden;
  const sg_act_place_t *where;
} sg_act_create_t;
/* Direct foreground parent scans, excluding pipelines, jobs and explicit
 * child shells. An empty definition selects root and all function owners.
 * Select an exact definition name span to check only that function. */
typedef struct {
  shell_source_span_t definition;
  bool fresh; /* First reached scan in each activation starts at (1,1). */
  /* Nonempty strings select exact expanded bytes, not lexical tokens. */
  sg_effect_operand_bytes_t grammar, destination;
  bool positional; /* Require actual positional fallback. */
  bool reject_unknown, reject_missing;
  /* Require a consumed -- before a nonempty operand suffix.
   * End at exact exhaustion needs no marker. */
  bool delimited;
  bool require_visit; /* With a definition, require a scan in every
                       * matching parent call. Otherwise require a root scan. */
  bool exhaust;       /* Each visited activation must end its scan sequence
                       * with a raw end probe. A break or early return is not that
                       * probe. */
  /* Require a matching direct event for every selected successful
   * option, before another scan in this activation or its return.
   * Positions are unsigned option bytes; NULL demands none. */
  const sg_act_outcomes_t *demand;
  bool single; /* At most one accepted handler per parser event. */
  const sg_act_outcomes_t
      *once; /* Selected option bytes may occur once
              * per activation, including visits after a reset. */
  /* Source classes require a complete rule.data projection. */
  uint64_t deny_control; /* Dash, selected option prefix and -- only. */
  uint64_t require_grammar,
      require_destination; /* Every byte must
                            * have all required classes, not merely intersect
                            * one mark. */
  bool entry_vector; /* Require original unshifted, unreplaced positions. */
  /* For each terminal scan require the original frame and a single
   * matching successful shift of its consumed prefix when nonempty.
   * Pair with exhaust to reject a missing terminal scan. */
  bool retire;
  const sg_act_outcomes_t *required; /* All selected bytes must be
                                      * returned in each visited activation, not
                                      * just somewhere in the route. */
} sg_act_parser_rule_t;
/* All reached primaries, including children. Select by exact ERE
 * or all if empty. Count hits independently of negation; zero
 * maximum disables the upper bound. Borrow through evaluation. */
typedef struct {
  sg_effect_operand_bytes_t pattern;
  /* Retain at most SHELL_ACT_EVENTS successes per route. Overflow is unknown.
   */
  bool single; /* At most one qualifying consumption per selected success. */
  bool require_all; /* All selected successes need consumption on each
                     * completed route, including early exit. A blocked prefix
                     * is not an exit. */
  bool fifo;        /* First uses must retire the oldest outstanding success. */
  bool before_next; /* Prior selected success must be consumed before a new
                       selected probe, even a miss. */
  uint64_t require_pattern,
      require_subject; /* Entire reached inputs must carry these data classes,
                          even on failure. */
  bool before_return;  /* On a normal function return, all successes produced by
                          that activation must already be paid. */
  unsigned minimum, maximum;
} sg_act_matches_t;
/* A borrowed direct-form constraint. Field is one-based after
 * expansion, group is 0 for the entire match or 1 for the subgroup.
 * No origin certificate (including an equal literal) fails REQUIRE. */
typedef struct {
  sg_effect_operand_bytes_t pattern; /* Exact ERE; length zero permits any. */
  shell_source_span_t
      occurrence; /* Optional pattern site, not matched bytes. */
  bool selected, first,
      latest;       /* Require rule.matches membership; first
                     * and latest are relative to selected successes so far. */
  bool same_frame;  /* Same call, worker and synchronous shell as selected
                       producer. */
  bool active_pass; /* Producer's innermost iteration must still be active. */
  /* A live direct guard or an innermost non-forced case on that
   * dynamic capture. Equal subjects and unrelated guards never count. */
  bool guarded, dispatched;
  unsigned
      mate; /* Optional one-based field requiring the other group
             * of this very match, not a byte-compatible independent match. */
  const sg_act_outcomes_t *accepted;  /* Optional borrowed set of raw
                                       * statuses that settle a hit. Origin
                                       * checks apply even on failure. */
  uint64_t deny_bytes, require_bytes; /* Actual consumed slice: reject overlap,
                                         require full coverage. */
  unsigned subject_field; /* One-based, require same source span as the selected
                             match input, not just its matching part. */
  unsigned column, row_peer; /* Optional required subject read column and
                                one-based peer field from the same read. */
  sg_effect_operand_bytes_t validated; /* If nonempty, require a
                                        * later selected successful ERE on this
                                        * exact producer and group. */
  /* On an approved helper these coordinates are relative to its own head.
   * Outcome-filtered settlement requires a unique nested status. */
  /* Nonzero stride repeats the field contract through the end of
   * actual argv. Each record must be complete. Peer, subject and mate
   * coordinates advance by the same stride. */
  unsigned stride;
  unsigned field, group;
} sg_act_match_use_t;
/* After the invocation trie matches, partition the actual arguments
 * from one-based first through count-footer into nonempty fixed-width
 * records. Match each complete record against the borrowed tuple trie,
 * using its first field as the trie head, with no synthetic command.
 * Zero first or width is an invalid contract. */
typedef struct {
  /* Additional trie over the ordered variable alternatives of all
   * fields in each record. Fixed text is checked only by allowed.
   * Requires complete product occurrences, never a separator split. */
  const st_policy_t *axes;
  bool unique; /* Compare byte vectors within this invocation, not source ranks.
                */
  bool full_products; /* Entire window must consist of complete
                       * products in source-rank order, no partial or literal
                       * substitutes. */
  bool consecutive;   /* Within each record, require successive ranks
                       * of one source product. Independent of full window
                       * coverage. */
  /* One-based axis in each tuple's leading field. A range uses
   * its entire spelling as evidence. Literal affixes do not count. */
  unsigned axis;
  uint64_t deny_axis, require_axis;
  /* One-based axis selected independently in each tuple field.
   * Require equal alternative ordinals even if the bytes repeat. */
  unsigned zip_axis;
  bool revise; /* Invalidate the selected claim on attempt, including
                * failure. Retired ranks are never revisable. */
  unsigned first, width, footer;
  const st_policy_t *allowed;
  /* With claim, test earlier settlement instead of adding credit.
   * Checked on the attempt. Temporal claims are synchronous only. */
  bool dependent;
  bool acknowledge; /* Require all emitted ranks through this one
                     * on attempt, retire that inclusive prefix only on raw
                     * zero. */
  unsigned claim;   /* One-based column within each tuple to charge against
                       rule.product. */
} sg_act_tuples_t;
/* One static source site, one route-wide inventory, even when
 * reached repeatedly. Null ranks create no demand. Credit refers to
 * observed command fields, not external execution or persistence. */
typedef struct {
  shell_source_span_t word;
  bool complete;
  const sg_act_outcomes_t *accepted; /* NULL accepts every raw result. */
  bool once;         /* No second accepted use of the same rank. */
  unsigned attempts; /* Optional nonzero cap, includes failed uses. */
  bool ordered; /* No first settlement before every earlier emitted rank. */
  bool current_pass;  /* Exact item of the innermost active list. For a key loop
                         select its paired value. */
  bool live_cell;     /* Require current array generation, not merely a list
                         snapshot. */
  unsigned subscript; /* Optional one-based actual field with the corresponding
                         key. */
  unsigned
      entry_slot; /* One-based argument on entry to the innermost function. */
  bool immutable,
      close_success; /* Reject reclaims or old ACKs after retirement; require
                        full retirement at successful exit, respectively. */
  unsigned limit_axis,
      max_per_choice; /* Optional one-based axis and nonzero cap on distinct
                         targeted ranks per alternative, including failures. */
  bool bound_pending;
  unsigned pending_limit; /* Peak distinct claimed ranks not yet retired. */
} sg_act_product_rule_t;
struct sg_act_companion {
  bool dispatched, by_argument; /* Innermost case must match this option
                                 * destination (or its OPTARG with by_argument),
                                 * not forced entry. */
  bool guarded; /* Inside a decision on this direct getopts result. */
  const sg_act_outcomes_t *accepted; /* NULL accepts any raw handler
                                      * outcome. Other attempts leave the
                                      * obligation available for retry. */
  unsigned char option;
  bool argument, same_source; /* Require actual OPTARG bytes at the
                               * declared key. same_source also requires its
                               * exact source span. */
};
typedef struct sg_act_companion sg_act_companion_t;
typedef struct sg_act_helper sg_act_helper_t;
typedef struct {
  /* NULL declares no nested invocation; otherwise a single successful
   * direct helper launch with the argv suffix unchanged. Parent raw
   * status and effects remain separate. Share identical declarations. */
  const sg_act_helper_t *helper;
  const sg_act_access_t *access;
  /* Borrow a complete immutable settings model when required. An
   * explicit zero model denotes a form outside the monitored family. */
  const sg_act_settings_t *settings;
  /* True for forms whose own directly expanded operands are destructive.
   * For wrappers the direct scope ends at the child head. The child
   * owns later operands, including omissions immediately after its head.
   * Unmarked forms are explicitly outside this scope. */
  bool destructive, empty_safe,
      dash_sensitive; /* Also exclude leading-dash matches. */
  /* A one-based actual -- field known by the matched grammar to
   * end option processing. Never accept a pattern-produced delimiter. */
  unsigned marker;
  unsigned footer; /* Final actual fields reserved for non-pattern data. */
  unsigned pattern_limit; /* Optional nonzero cap per word. */
  bool require_pattern;   /* A direct expansion occurrence, even if omitted. */
  const sg_act_attempt_t *attempt; /* NULL declares no selected effect. */
  /* NULL denotes an inert form. Direct foreground changes only;
   * no inferred ordering for concurrent or wrapped changes. */
  const sg_act_change_t *change;
  const sg_act_public_t
      *expose; /* Borrowed; NULL omits this request from paired observations. */
  const sg_act_resource_t
      *resource; /* Borrow through evaluation; NULL without a ledger. */
  /* Match only successful process replacement requests. raw/outcomes
   * describe the new image, never an exec builtin return. An exec -a
   * contract must select both the actual argv and a nonzero executable. */
  bool handoff;
  /* Nonzero: require all arguments starting at this one-based data
   * field to preserve the original suffix of a terminal option scan.
   * The suffix may be empty; source occurrences, not only bytes, count. */
  bool product_seal; /* Require all emitted ranks before this attempt. */
  const sg_act_tuples_t *tuples;       /* Optional borrowed record policy. */
  const sg_act_match_use_t *match_use; /* NULL without a capture requirement. */
  unsigned parser_tail;
  const sg_act_companion_t *companion; /* Optional borrowed option handler. */
  const sg_act_create_t *create;       /* Borrowed direct creation guarantee. */
  const sg_act_mask_t *mask;           /* Optional borrowed launch condition. */
  const sg_act_place_t *place;         /* Borrowed direct launch constraint. */
  bool account;        /* Direct accounting event, not an exec. */
  bool revoke_account; /* Invalidate on attempt. Match by bytes under a keyed
                          transfer contract. */
  bool collect; /* Foreground keyed completion handler. Requires rule.reap. */
  const sg_act_update_t
      *update; /* Required on all reached forms with parallel. */
  const sg_act_delivery_t *delivery; /* NULL without a delivery. */
  const sg_act_consume_t *consume;   /* Required under IO inputs. */
  const sg_act_receipt_t *receipt;   /* NULL without a use condition. */
  const sg_act_output_t *output;     /* NULL provides no capture evidence. */
  const sg_act_cost_t *cost; /* Required by a window, zero is explicit. */
  bool decision_event;       /* Direct request selected for branch checking. */
  sg_act_checkpoint_t checkpoint; /* Mutually exclusive with input_event. */
  bool input_event; /* Direct request references submitted input. */
  bool frame_event; /* Select the direct command for call-local checks. */
  bool pass_event;  /* Select an actual occurrence for pass-local policy. */
  const st_policy_t *shape;
  /* Optional identity restriction; zero means this contract applies
   * to every resolution of these precise arguments. */
  uint64_t executable;
  sg_act_role_t role;
  unsigned key;
  unsigned char raw;
  /* Two possible bytes at each reached occurrence. A single-route
   * query refuses a genuine alternative; use sg_act_paths for all. */
  bool alternative;
  unsigned char other;
  /* Bit i denotes actual data argument i+1. A known empty write set
   * is an explicit declaration, not the absence of a description.
   * For a worker proof every reached form needs complete evidence. */
  bool writes_known;
  uint16_t write_fields;
  /* Optional borrowed exact domain replaces raw/other. Do not mix
   * with alternative. Overlapping forms must agree on every member. */
  const sg_act_outcomes_t *outcomes;
  sg_act_flow_role_t flow_role;
  const sg_act_stream_t *stream;     /* Borrow through evaluation. */
  const sg_act_channels_t *channels; /* Borrow through evaluation. */
  const sg_act_data_form_t *data;
  const sg_act_handler_t *handler; /* NULL for non-handlers. */
  bool result_fence;      /* Direct publication requires all prior demanded
                           * results settled before this request can supply any
                           * credit. */
  uint64_t result_family; /* Nonzero labels this direct request's result. */
} sg_act_form_t;
/* field is the one-based actual helper head. Borrow an independent
 * stable catalog and nonempty set of SG_ACT_OTHER contracts. Helper
 * outcome does not establish wrapper outcome. No nested wrappers.
 * The search directory is also the helper's certified CWD; a missing
 * value cannot establish a relative target from the parent's CWD. */
struct sg_act_helper {
  /* Opt in only when all combinations of the helper and wrapper
   * result domains are feasible. Otherwise no Cartesian product is assumed. */
  bool independent_outcomes;
  /* True only when the wrapper preserves the entire tracked projection. */
  unsigned
      close_channels; /* With same_channels: exact closures after copying. */
  /* Exactly one proof when the helper needs a mask. Replacement
   * overrides the incoming value without changing the caller. */
  bool inherit_mask, set_mask;
  unsigned child_mask;
  bool same_channels; /* Explicit preservation of the complete low fd table. */
  bool same_environment;
  unsigned field;
  const shell_act_search_t *search;
  const sg_act_form_t *forms;
  size_t count;
};
typedef struct {
  sg_act_role_t role;
  unsigned char raw;
  bool keyed, alternative;
  unsigned key_field; /* One-based, zero without a key. */
  unsigned char other;
  shell_source_span_t key;
  bool writes_known;
  uint16_t write_fields;
  const sg_act_access_t *access;
  const sg_act_helper_t *helper;
  const sg_act_settings_t *settings;
  bool destructive, empty_safe,
      dash_sensitive; /* Also exclude leading-dash matches. */
  /* A one-based actual -- field known by the matched grammar to
   * end option processing. Never accept a pattern-produced delimiter. */
  unsigned marker;
  unsigned footer; /* Final actual fields reserved for non-pattern data. */
  unsigned pattern_limit; /* Optional nonzero cap per word. */
  bool require_pattern;   /* A direct expansion occurrence, even if omitted. */
  const sg_act_attempt_t *attempt; /* NULL declares no selected effect. */
  /* NULL denotes an inert form. Direct foreground changes only;
   * no inferred ordering for concurrent or wrapped changes. */
  const sg_act_change_t *change;
  const sg_act_public_t
      *expose; /* Borrowed; NULL omits this request from paired observations. */
  const sg_act_resource_t
      *resource; /* Borrow through evaluation; NULL without a ledger. */
  /* Match only successful process replacement requests. raw/outcomes
   * describe the new image, never an exec builtin return. An exec -a
   * contract must select both the actual argv and a nonzero executable. */
  bool handoff;
  /* Nonzero: require all arguments starting at this one-based data
   * field to preserve the original suffix of a terminal option scan.
   * The suffix may be empty; source occurrences, not only bytes, count. */
  bool product_seal; /* Require all emitted ranks before this attempt. */
  const sg_act_tuples_t *tuples;       /* Optional borrowed record policy. */
  const sg_act_match_use_t *match_use; /* NULL without a capture requirement. */
  unsigned parser_tail;
  const sg_act_companion_t *companion; /* Optional borrowed option handler. */
  const sg_act_create_t *create;       /* Borrowed direct creation guarantee. */
  const sg_act_mask_t *mask;           /* Optional borrowed launch condition. */
  const sg_act_place_t *place;         /* Borrowed direct launch constraint. */
  bool account;        /* Direct accounting event, not an exec. */
  bool revoke_account; /* Invalidate on attempt. Match by bytes under a keyed
                          transfer contract. */
  bool collect; /* Foreground keyed completion handler. Requires rule.reap. */
  const sg_act_update_t
      *update; /* Required on all reached forms with parallel. */
  const sg_act_delivery_t *delivery; /* NULL without a delivery. */
  const sg_act_consume_t *consume;   /* Required under IO inputs. */
  const sg_act_receipt_t *receipt;   /* NULL without a use condition. */
  const sg_act_output_t *output;     /* NULL provides no capture evidence. */
  const sg_act_cost_t *cost; /* Required by a window, zero is explicit. */
  bool decision_event;       /* Direct request selected for branch checking. */
  sg_act_checkpoint_t checkpoint; /* Mutually exclusive with input_event. */
  bool input_event; /* Direct request references submitted input. */
  bool frame_event; /* Select the direct command for call-local checks. */
  bool pass_event;
  /* With a domain, raw and other are just the first two members.
   * width is the number of possible results, never a status byte. */
  const sg_act_outcomes_t *outcomes;
  unsigned width;
  sg_act_flow_role_t flow_role;
  const sg_act_stream_t *stream;     /* Borrow through evaluation. */
  const sg_act_channels_t *channels; /* Borrow through evaluation. */
  const sg_act_data_form_t *data;
  const sg_act_handler_t *handler; /* NULL for non-handlers. */
  bool result_fence;      /* Direct publication requires all prior demanded
                           * results settled before this request can supply any
                           * credit. */
  uint64_t result_family; /* Nonzero labels this direct request's result. */
} sg_act_selection_t;
/* On success the key span borrows the reached request's source. */
shell_dep_error_t sg_act_select(const shell_act_request_t *request,
                                const sg_act_form_t *forms, size_t count,
                                sg_act_selection_t *out) SHELL_NONNULL(1, 2, 4);

/* Policy-authored independent setting axes. A mask bit writes one
 * axis. Unknown overwrites previous knowledge; a known zero is off.
 * Unmentioned axes survive. No program-specific meaning is implied. */
typedef struct {
  uint32_t mask, on, unknown;
} sg_act_delta_t;
/* Immutable exact byte mappings. Every nonempty table is borrowed
 * through the query, as are all referenced byte strings. Unlisted
 * inputs may affect any axis in footprint, never fewer by default. */
typedef struct {
  sg_effect_operand_bytes_t key;
  sg_act_delta_t delta;
} sg_act_choice_t;
typedef struct {
  const sg_act_choice_t *choices;
  size_t count;
  uint32_t footprint;
  /* Optional exhaustive alternatives for every unlisted input.
   * A zero count retains the opaque footprint, not an empty write. */
  const sg_act_delta_t *fallback;
  size_t fallback_count;
} sg_act_values_t;
/* One exact option spelling (including dash). Its delta is written
 * into the explicit layer when the option occurs. */
typedef struct {
  sg_effect_operand_bytes_t word;
  /* Non-NULL consumes the next actual argument as data. Mapped writes
   * follow the fixed delta and are subject to the same precedence. */
  const sg_act_values_t *values;
  /* Also admit name=value, preserving an empty tail as an actual
   * value. Never match a prefix without its delimiter. */
  bool code_value; /* The consumed value is a code operand. */
  bool equals;
  bool bare; /* Exact bare spelling uses only delta; never consume the next
                field. */
  /* Clear earlier writes in this layer before applying this option.
   * Cleared axes fall through to the next effective layer. */
  uint32_t clear;
  bool configuration; /* Select config instead of the explicit layer. */
  sg_act_delta_t delta;
} sg_act_option_t;
/* A reached exported value supplies the lookup key. Declared absence
 * leaves the lower setting unchanged. A missing premise invalidates
 * only the mapper's declared footprint. */
typedef struct {
  sg_effect_operand_bytes_t name;
  const sg_act_values_t *values;
  sg_act_delta_t absent; /* Optional explicit update on known absence. */
  bool empty_skips;      /* Empty is inert, not the absent branch. */
  bool configuration;    /* Map the environment key to config-layer writes. */
} sg_act_env_setting_t;
typedef struct {
  uint32_t when_on, when_off, require_on, require_off;
} sg_act_condition_t;
/* A complete per-invocation model for the matched trie. Only axes
 * selected by the requirements matter. Absence of a needed value
 * is not a known disabled setting. No live service guarantee. */
struct sg_act_settings {
  /* Additional independent implications, checked together on each
   * transfer. Borrow the array for evaluation, NULL for zero count.
   * A proved failure remains a witness even if another is unknown. */
  const sg_act_condition_t *clauses;
  size_t clause_count;
  sg_act_delta_t defaults;
  /* Preserve the first explicit write on these axes, including
   * unknown writes. An explicit clear reopens only its own axes. */
  uint32_t first_option;
  /* Incompatible writes make the invocation unmodeled, not a
   * successful last-write override. Applies within the chosen layer. */
  uint32_t reject_conflict;
  /* A nonempty grammar processes all dash-led fields except lone '-'.
   * Ordinary data does not stop scanning. No implicit options. */
  unsigned skip, footer; /* Non-option fields before and after the grammar. */
  /* A single dash introduces one-byte members declared as -X;
   * double-dash words still use whole-option matching. */
  /* Optional independent-transfer marker; each nonempty parse
   * segment must satisfy the requirements. Values consume it as data. */
  sg_effect_operand_bytes_t segment;
  /* Axes retaining their layer state across boundaries, including
   * clears. Other axes restart from this invocation's initial layers. */
  uint32_t global_config, global_options;
  bool cluster;
  bool stop_at_data;              /* Includes empty operands and a lone dash. */
  sg_effect_operand_bytes_t stop; /* Optional nonempty hard marker. */
  const sg_act_option_t *options;
  size_t option_count;
  /* Trusted projections at this invocation. Default order, low to
   * high: defaults, inherited, config, options. First mask swaps the
   * middle two; second puts config above everything on selected axes. */
  sg_act_delta_t inherited, config;
  /* Ordered, later bindings overwrite earlier ones. Borrow array, names
   * and required value maps through evaluation. Zero count needs none. */
  const sg_act_env_setting_t *environment;
  size_t environment_count;
  /* Optional map for a required one-based profile operand. */
  const sg_act_values_t *profile;
  unsigned profile_field;
  /* Select the nth data operand in each option window (one-based),
   * excluding switches, their consumed values and the hard marker.
   * Its mapped config overlays earlier config before precedence. */
  const sg_act_values_t *data_profile;
  unsigned data_index;
  uint32_t env_above_config, config_above_options;
  /* Implication: if all guard bits have the stated polarity, apply
   * the requirements. Unknown guard and failed consequent is unknown. */
  uint32_t when_on, when_off;
  uint32_t require_on, require_off;
};
/* A lexical workspace grant belongs to the exact parent launch site in
 * the submitted source, not a callee spelling, nested operation or
 * scheduler PID. Keep the same immutable source and grant set together. */
typedef struct {
  shell_source_span_t launch;
  sg_effect_operand_bytes_t root;
} sg_act_workspace_t;

enum {
  SG_ACT_READ = 1,
  SG_ACT_WRITE = 2,
  SG_ACT_METADATA = 4,
  SG_ACT_REMOVE = 8,
  SG_ACT_APPEND = 16 /* Append opens only. WRITE also grants append. */
};
/* Borrow canonical absolute roots through the query. A permission
 * applies only to strict descendants. Independent grants may combine. */
typedef struct {
  sg_effect_operand_bytes_t root;
  unsigned operations;
  bool exact; /* Match only the root itself instead of descendants. */
} sg_act_grant_t;
typedef struct {
  uint64_t wrapper, helper;
} sg_act_pair_t;
typedef struct {
  const sg_act_grant_t *grants;
  size_t count;
} sg_act_scope_t;
/* Exact pair, not independent sets of objects and versions. */
typedef struct {
  uint64_t object, version;
} sg_act_version_t;
/* Arithmetic for only. Empty site selects every reached counted
 * loop. Otherwise use the exact source span through done. Each
 * successful guard must supply an exact numeric binding. Optional
 * name is an additional assertion, not a way to skip other loops. */
typedef struct {
  shell_source_span_t site;
  sg_effect_operand_bytes_t name;
  bool bounded;
  int64_t low, high; /* Inclusive body-entry range. */
  /* First value per dynamic owner and exact signed progression.
   * Progress compares body-entry values across continue and fallthrough. */
  bool start_at, stride;
  int64_t start, step;
  /* trip_limit is per dynamic loop, including broke or returned
   * passes. Require at least one entry on each reached instance;
   * require_site also rejects an entirely unreached site. */
  unsigned trip_limit;
  bool require_body, require_site;
  /* Exhaustion excludes breaks and outward transfers, but permits
   * a local continue. finish_at additionally checks the false probe
   * after any guard mutation, including the zero-trip case. */
  bool exhaust, finish_at;
  int64_t finish;
  bool pure_guard; /* Includes the failed terminating condition. */
  /* Each reached advance must consist of one store to the
   * observed counter, with an exact delta since body entry. */
  bool exact_advance;
  int64_t advance;
  bool preserve_body; /* No observed store to the entry binding, even if
                         restored. */
  /* pass_event selects a request. Descendants may traverse nested
   * loops. Exclusive excludes selected requests outside this owner.
   * Key uses body-entry bytes; current additionally checks the live
   * binding in the shell that launched the request. */
  bool descendants, exclusive, key_is_counter, current;
  /* Compare one actual request field to the owner's unshifted
   * invocation at the zero-based counter coordinate. one_based starts
   * at 1 instead. origin additionally requires supplying-span equality. */
  unsigned input_field;
  bool one_based, origin;
  /* Require the actual field to come from a populated watched cell
   * at body entry. origin also checks its exact byte range. */
  unsigned cell_field;
  bool current_cell; /* Same watched sparse cell version at use. */
  bool same_activation,
      same_shell; /* Constrain selected pass_event requests. */
  /* Limits apply to pass_event attempts and accepted completions
   * within each selected body. NULL credit accepts any raw result. */
  unsigned attempts, minimum_credit;
  const sg_act_outcomes_t *credit;
  /* Nonnull: subsequent attempts require an allowed last raw byte
   * and the same nonempty declared key. stop_on_credit closes the pass
   * to later attempts after any credited outcome. */
  const sg_act_outcomes_t *retry_after;
  bool stop_on_credit;
  /* The first nonzero direct pass event must be the forwarded
   * source of that body's status. Delegated results do not qualify. */
  bool forward_failure;
  /* Required ledger facts on the entry counter key at body
   * close, before pass-local expiry. A missing row is not evidence. */
  uint64_t settled_facts;
  /* Require exactly one body per original positional, in order
   * (or reverse), with credited input_field work and natural exhaustion. */
  bool sweep, reverse_sweep;
  /* Strictly increasing, complete walk of the initialized sparse
   * domain. Requires cell_field credit and version checks at use.
   * Reject changed domain at any probe, including termination. */
  bool sparse_sweep;
  /* Committed service state required at each taken guard, and
   * bits that must match that exact snapshot on every body exit. */
  uint64_t ready, forbidden, restore_state;
} sg_act_counter_t;
/* One exact loop site in the same immutable source bank. A dynamic
 * body entry starts fresh evidence. Guard probes are not body entries.
 * Synchronous callees in the same active body inherit that identity. */
typedef struct {
  shell_source_span_t site;
  bool bounded;
  unsigned maximum;
  unsigned minimum;     /* Per entered body; no debt for a zero-trip loop. */
  bool same_item;       /* Require an actual key on a list iteration. */
  bool descendants;     /* Charge nested work to the nearest selected owner. */
  bool success_minimum; /* Minimum counts raw successes. Max always counts
                           attempts. */
  bool require_entry;   /* Require at least one completed selected body. */
  bool exclusive;       /* Selected requests must be inside the body. */
  bool fresh_prepare; /* With prepared, no credit crosses this pass boundary. */
  bool isolate_stack; /* With lifo, saves and restores must have the same pass
                         owner. */
  bool balance_body;  /* With lifo, require all local saves closed at body exit.
                       */
  /* One-based actual command field, matched against the frozen
   * element paired with this array iteration. Zero disables. */
  unsigned element_field;
  /* Optional paired subscript field. Require the exact supplying
   * range on either selected field with cell_origin. */
  unsigned subscript_field;
  bool cell_origin;
  /* A nonempty array name requires a complete single-vector traversal
   * of that exact name at the selected site, including zero-trip loops.
   * Use require_entry to reject a wholly empty or unreached loop. */
  sg_effect_operand_bytes_t whole_array;
  /* Each selected request requires the original cell to remain
   * current, even if a replacement would carry the same value bytes. */
  bool current_cell;
  /* With a success-only input rule, check all contiguous completed
   * work for retirement at this pass boundary, including transfers. */
  bool settle_prefix;
} sg_act_pass_t;
/* One declared producer/consumer relation per rule. The most recent
 * reached producer in this worker must have returned an accepted raw
 * status. Negation or a successful enclosing list cannot mint evidence. */
typedef struct {
  sg_act_outcomes_t accepted;
  bool keyed;   /* Group by nonempty actual key bytes in addition to worker. */
  bool lexical; /* With keyed: canonical absolute file keys or relative
                 * suffixes anchored at the event's directory. No aliases. */
  bool single_use; /* A reached consumer exhausts its predecessor. */
  bool on_success; /* Consume only on raw zero, but check every attempt. */
  /* Every accepted producer needs a qualifying handler before another
   * write to its slot or route end. Does not require single_use. */
  bool require_handler;
  /* With require_handler: settle before leaving the producing activation
   * (or the selected owner_name invocation); root still uses route end. */
  bool before_unwind;
  /* A peer, returned function or the root cannot lend function authority. */
  bool live_owner;
  /* Nonempty: confine both endpoints to one nearest invocation of
   * the named function. Borrow name bytes throughout evaluation. */
  sg_effect_operand_bytes_t owner_name;
  /* With keyed and owner_name, require this one-based entry field at
   * both endpoints. Missing fields are policy failures. Zero disables.
   * Lexical owner fields are resolved at invocation, never at use. */
  unsigned owner_field;
  /* Disallow evidence crossing an explicit child shell boundary in
   * either direction. Output invalidation still crosses that boundary. */
  bool same_shell;
  bool same_activation; /* Check dynamic invocation, not definition. */
  bool same_pass; /* Both requests must be inside one innermost loop body. */
  bool invalidate_outputs; /* IO output attempts invalidate the current worker
                              slot. With keyed, compare exact field bytes, not
                              aliases. */
  /* Like dispatched, but permit proved raw forwarding. If both are
   * requested the direct constraint still applies. */
  bool forwarded_dispatch;
  /* Require the consumer inside a case selected by a stored result of
   * precisely this producer. Does not imply the selector was direct. */
  bool saved_dispatch;
  /* Require the current body guard to have forwarded this exact
   * producer. The accepted byte set still applies independently. */
  bool guarded;
  /* Require a valid binary test of this producer's result. The
   * selected side is explicit, and accepted still constrains raw bytes. */
  bool compared, negative_side;
  /* Optional exact enclosing decision span for guarded flow. */
  shell_source_span_t guard_site;
  bool dispatched; /* Consumer in a case on the producer's direct raw byte. */
} sg_act_flow_t;
/* A successful shell open, not proof of child execution or bytes written.
 * Borrow a canonical absolute file path. Mode is INPUT, TRUNCATE, APPEND
 * or UPDATE. Optional nonempty site selects the redirection itself. */
typedef struct {
  sg_effect_operand_bytes_t path;
  shell_act_access_t mode;
  shell_source_span_t site;
} sg_act_required_open_t;
/* Borrow rows*width bytes, packed row-major. Exact feasible external and fixed
 * builtin status vectors for each reached invocation, independent across
 * invocations. Each member must belong to its own form's domain.
 * No setup failures or missing stages may be filled from the table. */
typedef struct {
  const unsigned char *bytes;
  unsigned rows, width;
  shell_source_span_t site; /* Exact owner when used in tables. */
} sg_act_joint_t;
/* A reached pipeline requires this borrowed contract. External stage
 * forms describe the actual plumbing. Normal completion, no unmodeled
 * concurrent effects. No sequential policy credit between siblings.
 * Independent alternatives require explicit Cartesian feasibility. */
typedef struct {
  bool wired; /* Require stdout and stdin on every link, including fixed stages.
               */
  bool no_diagnostics; /* No retained stderr to an open reader. */
  bool unique_ends;    /* Only standard input and output may hold link ends. */
  bool check_streams;  /* Demand explicit flow declarations for every external
                          stage. */
  const sg_act_joint_t
      *joint; /* Optional complete tuples instead of independence. */
  const sg_act_joint_t
      *tables; /* Nonempty closed site map, instead of joint. */
  size_t table_count;
  unsigned handle_member; /* If nonzero, selected external results
                           * require an eligible handler on the exact member's
                           * status case. */
  sg_act_outcomes_t handle_bytes;
  bool disjoint_writes;  /* Compare direct declared writes and output opens
                            within each group. */
  bool exclusive_access; /* Direct reads and opens may share only with
                          * other reads. Metadata, removal and writes are
                          * mutations. Unmodeled direct operations or traversals
                          * refuse proof. */
  bool independent;
  unsigned preserve; /* Nonzero: one-based member whose failures must emerge
                        unchanged. */
  bool no_mask;      /* Forbid a zero group result when any member failed. */
  bool require_pipefail; /* Check before any stage, even for an all-zero run. */
} sg_act_pipeline_rule_t;
/* Observe the invocation's own positionals. A child shell using
 * a copy or a temporary source frame does not modify the parent. */
typedef struct {
  bool immutable; /* Reject even equal replacement, not shift 0 or a failed
                     shift. */
  /* Every reached shift must consume a positive prefix successfully.
   * Keep at least reserve entries after a transaction, including set. */
  bool advance;
  unsigned reserve;
  /* A replacement must discard a nonempty prefix without reordering
   * the rest. The frame's same_origin flag also checks supplying spans. */
  bool suffix_only;
  /* Borrow a trie over function name and each successfully removed
   * prefix. Replacement requires suffix_only so removal is unambiguous. */
  const st_policy_t *retired;
  /* Borrow a trie over function name and each new vector committed
   * by a successful transaction, not just the remaining vector at exit. */
  const st_policy_t *checkpoint;
  /* Nonzero caps per activation. Count all attempted transactions,
   * original fields removed by shifts and all replacement bytes installed. */
  unsigned transactions, shifted_limit;
  uint64_t installed_limit;
  /* Consume the original vector in order: each selected event
   * attempts the next uncredited field. Advance on an accepted raw
   * result (default zero). Never discard an uncredited field. Use
   * suffix_only with replacements. same_origin checks ranges too. */
  bool acknowledged;
  const sg_act_outcomes_t *credit;
  /* With acknowledged: cap outstanding credits (zero disables)
   * and optionally settle every credit even on nonzero returns. */
  unsigned pending_limit;
  bool settle;
  /* With acknowledged: require the whole original vector
   * retired on normal zero return. A nonzero may retain a suffix. */
  bool finish_success;
  /* With acknowledged: nonzero attempt limit per field. A
   * retry also needs an eligible preceding raw byte if supplied.
   * Duplicate field bytes do not share counters. */
  unsigned attempts;
  const sg_act_outcomes_t *retry;
  /* Every actually removed nonempty key needs this entire
   * fact mask at retirement. Replacements require suffix_only. */
  uint64_t retired_facts;
  /* With acknowledged, use the whole nonempty data suffix
   * starting at this one-based argument instead of one key. An
   * accepted raw outcome credits the entire batch atomically. */
  unsigned batch_from;
  /* With batch_from: a retry must repeat the same width.
   * Original-coordinate and optional supplier checks still apply. */
  bool fixed_retry;
  /* With acknowledged, retire only on a complete credit
   * boundary. Multiple intact groups may be retired together. */
  bool whole_batches;
  /* With acknowledged and finish_success: transfer the exact
   * unretired suffix once to the next selected recursive frame, after
   * settling all pending credits. Parent work then stops. Only a
   * successful child can cover that suffix on parent success. */
  bool delegate_suffix;
} sg_act_cursor_t;
/* Per actual activation of the exact definition name span in this
 * immutable source. Setup failures do not enter a function. */
typedef struct {
  shell_source_span_t definition;
  /* When supplied, require a normal return in the given byte set.
   * Shell exit and errexit abort cannot discharge this contract. */
  const sg_act_outcomes_t *returns;
  /* Optional borrowed trie over function name and expanded entry argv. */
  const st_policy_t *arguments;
  /* Exact immediate calling definition span, or length zero for no
   * active function. This does not imply execution in the root process. */
  bool check_caller;
  shell_source_span_t caller;
  /* Optional trie over name and actual remaining fields just before
   * normal function completion. An abrupt exit cannot qualify. */
  const st_policy_t *remaining;
  /* Require the actual entry context, not merely a set -e prefix. */
  bool require_errexit, require_tested;
  /* Route-wide demand and optional hard ceiling on actual activations.
   * A blocked route cannot establish a missing future entry. */
  unsigned minimum_calls, maximum_calls;
  bool limit_calls;
  /* Per invocation, direct selected commands only. Every attempt
   * spends the upper budget. Optionally require raw success for credit. */
  unsigned minimum_events, maximum_events;
  bool bound_events, success_only;
  /* Include synchronous callee requests up to the nearest matching
   * invocation. With confined, also forbid selected requests outside it. */
  bool descendants, confined;
  /* Nonzero: bind each selected event key to the nonempty one-based
   * entry field. With same_origin require the same supplying source range
   * in addition to byte equality. Not filesystem identity. */
  unsigned entry_field;
  bool same_origin;
  /* Require normal completion forwarding the most recent selected
   * event, not an earlier event, a negation or a fabricated literal. */
  bool forward_last;
  /* No zero completion after any selected nonzero raw outcome.
   * Does not treat a retry or tested context as handling that failure. */
  bool no_mask;
  /* Selected commands must run in the same shell context as the
   * invocation. No nested forks or pipeline members. */
  bool same_shell;
  /* One-based first data field of an exact forwarded entry vector.
   * No suffix allowed. same_origin applies to each member, including
   * empty fields. All entry arguments must be present in order. */
  unsigned forward_from;
  /* Exactly one selected attempt per entry argument, in order, by
   * actual key (empty allowed). same_origin additionally checks spans.
   * Concurrent stage ordering is not proof of traversal. */
  bool ordered_sweep;
  /* Alternative to ordered_sweep: require ordered keys, advance on
   * raw success only, allow retry of the same item. A nonzero normal
   * return can leave a suffix. Zero requires the whole vector. */
  bool successful_prefix;
  /* Low descriptor mask. Selected requests must retain each indicated
   * entry origin in the same slot (including a closed slot). Requires IO. */
  unsigned preserve_fds;
  /* A normal zero completion requires successful setup throughout
   * the dynamic body, including nested calls, groups and pipeline stages.
   * Failed setup of the call itself never enters the body. */
  bool no_masked_setup;
  /* Nonempty ordinary scalar name (not PATH, LC_ALL, job or descriptor
   * state). Any assignment, unset, export change or loop store inside
   * this invocation must stay local to it or a descendant. A separate
   * synchronous child cannot write back to the parent. */
  sg_effect_operand_bytes_t local_name;
  /* On normal return compare modeled glob flags, pipefail and
   * character mode after local restoration. This does not forbid
   * temporary changes and does not compare unmodeled shell state. */
  bool restore_options;
  bool restore_parser;    /* Require the same cursor on normal return,
                           * including offset and owner in a partial cluster. */
  bool restore_mask;      /* Require known, equal masks on normal return. */
  bool restore_directory; /* Compare canonical names on normal returns. */
  /* One-based first live caller argument to forward, in order
   * through the end. same_origin applies. Requires a dynamic caller. */
  unsigned caller_suffix;
  /* Check the shell byte at body entry. require_source also
   * requires an actual forwarded request (not a synthesized status). */
  const sg_act_outcomes_t *incoming;
  bool require_source;
  /* Bind a one-based entry argument to the nearest arithmetic
   * body index. Optional loop_site requires its exact source owner. */
  unsigned counter_field;
  shell_source_span_t loop_site;
  /* One-based nonempty entry field that must differ from every
   * still-live invocation of this definition, even across helpers. */
  unsigned distinct_key;
  /* Each nested selected activation must receive the preceding
   * selected entry vector minus this many leading fields. same_origin
   * also binds equal arguments to their supplying spans. */
  unsigned drop_prefix;
  /* Nonzero caps across live selected invocations. Count empty
   * fields but measure data bytes without terminators. Siblings release
   * their charges on return; equal occurrences are charged separately. */
  unsigned live_fields;
  uint64_t live_bytes;
  /* Require a single-coordinate ranked invocation. Every nonzero
   * rank delegates exactly once to rank minus one before normal return;
   * rank zero is a leaf. Intervening helper definitions are transparent. */
  bool countdown;
  /* Before every recursive entry, require this many credited
   * frame events since the preceding delegation in its immediate
   * selected ancestor. No sibling reuse and no credit from a child. */
  unsigned before_descent;
  /* Every returning recursive child opens a restoration obligation.
   * It must receive fresh credit in the parent before another descent
   * or parent completion. A pre-call event cannot settle it. */
  bool restore_child;
  /* The first nonzero nested return must be forwarded through
   * each selected ancestor by actual request identity, not byte alone. */
  bool propagate_child;
  /* Require these ledger facts on the ancestor's original
   * entry_field key at the start and end of nested delegation.
   * Only boundary evidence, not continuous protection. */
  uint64_t protect_descent;
  /* On nonzero return or abrupt termination require entry bits
   * restored in the indicated committed and persistent projections. */
  uint64_t rollback, rollback_durable;
  /* Check the last modeled state at each normal zero return,
   * not after the caller has had a chance to finish the operation. */
  uint64_t published, persisted, retired_state;
  /* Independent nonzero caps on elapsed model time on this
   * execution lane and aggregate declared work during this activation.
   * Requires a window. Neither proves external completion. */
  uint64_t elapsed_limit, work_limit;
  /* Classify the last selected raw byte with accepted (NULL
   * means all). Optional return sets distinguish accepted, rejected and
   * absent work. A checked class requires a normal return. */
  const sg_act_outcomes_t *accepted, *after_accept, *after_reject,
      *without_event;
  const sg_act_cursor_t *cursor; /* Optional borrowed positional contract. */
} sg_act_frame_t;
/* A selected direct effect must reference one original argument by
 * its declared key, including empty arguments. Require the exact
 * supplying span too with same_origin. Source ranges are not file IDs. */
typedef struct {
  bool same_origin;
  /* Consume one previously unspent occurrence per request. With
   * complete, require a bijection on each completed route. */
  bool unique, complete;
  /* Consecutive fields per submitted record, compared against the
   * actual command starting at its key. Zero denotes a scalar. */
  unsigned record_width;
  /* Accept only the next unclaimed record. Submission order alone
   * cannot qualify a worker or pipe member. With success_only,
   * validate all attempts but advance only on a zero raw result. */
  bool ordered, success_only;
  /* With ordered: require the actual root vector at completion to
   * equal the unprocessed suffix. Includes explicit exit, replacement and
   * errexit. */
  bool resume_suffix;
  /* Require each ACK to move past the preceding successful frontier.
   * A failed attempt may be retried at the same target. */
  bool advancing;
  /* With success_only, require successful retirement through the last
   * contiguous completion on every modeled exit, not past a gap. */
  bool retire_prefix;
  /* Bound attempts charged to each record, not successes. Duplicate
   * keys use the same matching order as occurrence accounting. Revision
   * never resets the attempt budget. */
  bool bound_attempts;
  unsigned max_attempts;
} sg_act_input_t;
/* Restrict each selected request to a reached if/elif or while/until
 * body. Optional exact owner span; zero length selects innermost.
 * The borrowed result set qualifies the guard completion, not the
 * outcome of the selected command. NULL accepts any guard byte. */
typedef struct {
  shell_source_span_t owner;
  const sg_act_outcomes_t *statuses;
  /* Each qualifying decision requires a selected request. Includes
   * a failed if without else, and early transfers. A terminating
   * loop guard has no selected body. Blocked is not completion. */
  bool require_event;
  /* A selected event must carry the same declared key as the raw
   * guard request, or the sole externally attributed comparison
   * operand when comparison is enabled. Missing key models are unknown. */
  bool producer_key, comparison;
  /* Optional additional borrowed domain on the actual source result,
   * independent of the test outcome. No source is not an exclusion. */
  const sg_act_outcomes_t *source_statuses;
  /* Count successful events for the minimum only. When enabled the
   * ceiling charges every attempt, including unsuccessful retries. */
  bool successful, limit_attempts;
  unsigned attempts;
  /* Alternative to successful handler credit: a failed selected
   * event may supply the branch's exact nonzero result. The latest
   * selected event must itself have failed. A break, continue, literal
   * replacement or later coincidentally equal status cannot qualify. */
  bool propagate_failure;
} sg_act_branch_t;
/* Root shell only. Worker, stage, substitution and child-shell events
 * cannot supply the accounting proof. Borrow through evaluation. */
typedef struct {
  bool accounted; /* Require the latest direct account event to succeed. */
  /* Actual nonempty keys. same_source also requires the same source
   * span, not just equal bytes. Neither is a physical file identity. */
  bool same_key, same_source;
  /* Require an actual shared dynamic owner, not two top-level events
   * or a coincidentally equal definition or iteration number. */
  bool same_call, same_pass;
  /* Borrow an optional set of terminal bytes for which only a
   * successful root replacement is acceptable. */
  const sg_act_outcomes_t *required;
  /* With service, check the pre-image before applying the successor's
   * declared transition. durable additionally requires persisted bits. */
  uint64_t ready, durable, forbidden;
  /* Check before the successor acts, not after teardown. No outstanding
   * local workers, pending reap handlers or parent saves under the
   * corresponding enabled analyses. */
  bool quiescent;
  /* Include every attempted image, even children and failures recovered
   * by execfail. A redirection error is not an image attempt; use
   * require_setup separately for it. */
  bool require_launch;
} sg_act_transfer_t;
/* Applies to each reached write, including a registration superseded
 * before shell exit. No appeal to unreachable syntax. */
typedef struct {
  bool forbid_reset, forbid_ignore, forbid_replace;
  unsigned write_limit; /* Optional nonzero cap, includes reset and ignore. */
  /* Optional separately borrowed tries. heads sees only argv[0].
   * frozen sees the complete registration-time vector; requiring this
   * view excludes every deferred operand, even one of equal value. */
  const st_policy_t *heads, *frozen;
  /* Bit i addresses data word i+1 at installation. Missing words
   * cannot satisfy a requirement. declared_width zero means any. */
  uint16_t must_capture, must_defer, must_literal;
  unsigned declared_width;
  bool scalar_words;
  /* With rule.data, forbid marked input at early interpolation
   * even if a later registration overwrites the command. */
  uint64_t deny_capture;
  /* Optional exact installing command span. Scope tests refer to
   * registration, not the environment observed on shell termination. */
  shell_source_span_t site;
  bool root_only, in_call, in_pass, in_case;
  /* On completed routes require execution for these pre-action
   * shell bytes. Without an action, use the actual terminal byte.
   * Optional credited set constrains raw action outcomes independently. */
  const sg_act_outcomes_t *required, *credited;
  bool only_required;
  /* Actual one-based argv data coordinates after vector splicing.
   * stable requires a known registration snapshot and unchanged bytes.
   * late_only additionally requires a deferred operand at each bit. */
  uint16_t stable, late_only;
  /* Compare actual execution context to the winning installation.
   * Require tracked exact values on both sides. */
  bool same_mask, same_directory;
  /* Nonzero requires rule.ledger. Every outstanding key carrying
   * these facts needs the EXIT request's declared primary key and
   * the selected bits cleared by its actual declared outcome. Explicit
   * ordinary cleanup before exit can remove demand. No disk claim. */
  uint64_t protect;
  /* Allow the same cleanup to discharge a second outstanding key
   * through its explicit peer field, never an arbitrary other operand. */
  bool cover_peer;
  /* Each protected key must be supplied by an early capture,
   * not a literal or a late lookup with coincidentally equal bytes. */
  bool frozen_cleanup;
  /* With protect, name one or two data words as cleanup pledges.
   * They must be fixed, nonempty coordinates before any vector.
   * On every reached trap write, all outstanding keys must still
   * be covered. This is separate from effects at actual termination. */
  uint16_t pledge;
  /* Also check immediately after each ordinary ledger transition,
   * including noncommitting failure updates. Requires pledge. */
  bool prearmed;
  /* On execution every selected cleanup operand must be due.
   * Requires pledge. An unneeded request is not an allowed no-op. */
  bool due_only;
  /* With pledge, require the executed resource contract to use
   * exactly these primary and optional peer positions. Repeated
   * pledges for one key are not independent coverage. */
  bool exact_pledge;
  /* Check all outstanding keys at normal call returns and/or
   * completed passes, including break and continue. Both need pledge. */
  bool before_return, before_pass;
  /* Every outstanding resource at action entry must have a live
   * ledger revision issued strictly before the winning installation.
   * No comparison of physical files is implied. */
  bool after_revision;
  /* Optional upper bound on distinct live protected keys after
   * each declared transition, independent of the final balance. */
  unsigned live_limit;
  /* With pledge, require coverage before each subsequent ordinary
   * request. Unlike prearmed, allow a trap directly after creation. */
  bool before_next;
  /* Require SG_ACT_EXIT_FIELD exactly at direct EXIT requests.
   * Helper contracts cannot claim this role for the wrapper. */
  bool dedicated;
  /* With a one-based status field, require an unmodified result
   * from this direct request family. Literal decimal bytes never count. */
  unsigned status_field;
  uint64_t status_family;
  /* With status_family, compare actual producer and receipt keys.
   * latest_result excludes a newer family occurrence, restricted to
   * the same key if keyed_result is enabled. */
  bool keyed_result, latest_result;
} sg_act_exit_rule_t;
/* A bounded source proof, not a general command permission. Missing
 * outcomes, unsupported syntax and exhausted budgets yield UNKNOWN.
 * Form array, tries, source and entry remain immutable during the call.
 * The first violation retains a source location and a dynamic ordinal;
 * end-of-route obligations point at the outstanding request. */
typedef struct {
  uint64_t id;
  /* Borrow through evaluation. Empty grants forbid every source read. */
  const sg_act_place_t *changes;         /* Borrow a constraint on each reached
                                            successful cd, including child changes. */
  const sg_act_place_t *final_directory; /* Root at exit or handoff. */
  bool workspace_changes; /* Each worker cd must remain in its launch root or
                             below. */
  /* Every successful shell open capable of creation, even when
   * a later setup operation prevents the intended command. */
  const sg_act_mask_t *open_mask;
  const sg_act_mask_t
      *always_mask; /* Entry and every successful setter in every shell. */
  const sg_act_place_t *protected_open; /* Optional path filter for open_mask.
    Compare the complete resolved name using the open-time base. */
  /* Optional borrowed strictly increasing initial masks (1..256
   * entries). Replace the tracked seed independently of service worlds.
   * Direct evaluation requires a singleton. */
  const unsigned *initial_masks;
  unsigned mask_count;
  const sg_act_product_rule_t *product; /* Optional borrowed inventory. */
  const sg_act_matches_t *matches;      /* Optional reached-match contract. */
  const sg_act_parser_rule_t *parser;   /* Optional borrowed parser contract. */
  bool check_sources;
  const sg_act_transfer_t *transfer; /* Optional root handoff contract. */
  /* Optional external-tool scope. Borrow a strictly increasing set
   * of nonzero approved identities through evaluation. Missing search
   * evidence is unknown. A matched command trie alone never suffices. */
  bool check_tools;
  const sg_act_pipeline_rule_t *pipeline; /* NULL refuses reached groups. */
  /* Borrow an optional invariant on every successful commandless
   * exec redirection, including inside children. No argument selectors.
   * Requires io.persist. Failed setups create no committed snapshot. */
  const sg_act_channels_t *persistent;
  /* Terminal root table: the image's launch view on replacement;
   * otherwise the shell view after list evaluation. No argv predicates
   * or active-call requirements. Not an observation of fd use. */
  const sg_act_channels_t *terminal;
  bool check_channels; /* Demand explicit channels on every reached form. */
  const sg_act_data_t
      *data; /* Non-NULL demands a data contract for each reached form. */
  bool check_handlers; /* Apply handler declarations to direct and delegated
                            forms. */
  const sg_act_ledger_t
      *ledger; /* NULL disables tracking and allocation. One scratch table per
                  enabled walk, not per route. */
  const sg_act_flow_t *flow; /* Optional borrowed relation. */
  /* Count attempts, not raw successes, across this one reached route.
   * Worker requests count in submission order, not scheduling order. */
  bool check_attempts;
  /* With check_attempts, budget distinct family/key pairs, including
   * idempotent ones. Explicit zero permits no selected target. */
  bool bound_distinct;
  unsigned distinct_limit;
  const sg_act_pass_t *pass; /* Optional borrowed iteration rule. */
  /* Require every destructive pathname word to have real matches.
   * Only a matched empty_safe form may
   * accept omissions. A proved expansion failure does not launch a tool. */
  bool check_globs;
  unsigned match_budget; /* Optional nonzero cap per destructive invocation. */
  /* Forbidden enabled modes at entry or after a reached change,
   * including changes inside workers. Applies to a declared profile. */
  unsigned forbidden_glob_options;
  bool check_settings; /* Demand explicit models on every reached form. */
  /* Closed set of allowed identity pairs for all declared helper forms.
   * Borrow through evaluation. No field or grant is inferred from names. */
  bool check_helpers;
  /* Independent helper grants. A parent-wide check_access on a
   * wrapper requires checking its child too. Witness fields for
   * helper effects are one-based relative to the helper's argv. */
  bool check_helper_access;
  const sg_act_grant_t *helper_grants;
  size_t helper_grant_count;
  /* Optional borrowed array parallel to pairs. For checked helper
   * access, replace the common grants with the unique pair's grants,
   * including its traversal effects. Duplicate matches are ambiguous. */
  const sg_act_scope_t *pair_scopes;
  const sg_act_pair_t *pairs;
  size_t pair_count;
  /* Borrow exact definition name spans in this same immutable source.
   * A call-site spelling, even with equal bytes, cannot grant a body. */
  bool check_functions;
  const sg_act_transcript_t *stream;  /* NULL disables stream checking. */
  const sg_act_scalar_write_t *write; /* NULL disables output policy. */
  const sg_act_queue_t *queue;     /* NULL without a physical record policy. */
  const sg_act_window_t *window;   /* NULL disables timing. */
  const sg_act_service_t *service; /* NULL disables state analysis. */
  const sg_act_branch_t *branch;   /* Optional borrowed branch rule. */
  const sg_act_input_t *input;     /* Optional borrowed root obligation. */
  const sg_act_frame_t *frame;     /* Optional borrowed function contract. */
  /* Scope only true, false and colon. Use SHELL_ACT_FIXED_* bits. */
  bool check_fixed;
  unsigned fixed_allowed;
  const shell_source_span_t *functions;
  size_t function_count;
  const uint64_t *tools;
  size_t tool_count;
  const sg_act_version_t *versions;
  size_t version_count;
  const sg_act_form_t *forms;
  size_t count;
  /* Restoration is local to each worker and its synchronous calls. */
  bool lifo;
  /* Require complete declared writes for every reached external
   * worker request. Compare lexical file keys in a common immutable
   * absolute CWD (required for relative outputs). Covers invocation
   * effects even on raw failure. With IO, includes attempted worker file
   * outputs before dispatch. No physical alias or symlink proof. */
  bool disjoint_outputs;
  sg_effect_operand_bytes_t
      cwd; /* Fallback only when the direct launch has no certified location.
              Helpers retain their own directory contract. */
  /* Demand a unique matching grant for each worker write. Targets must
   * be strict lexical descendants; this does not prove runtime containment
   * or govern unmodeled reads. Borrow workspaces through the query.
   * A zero-length set cannot grant a write. */
  bool workspace_outputs;
  /* Require the complete access declaration on every worker request,
   * checking read, write, removal and metadata fields against the same
   * owner. Strict lexical descendants only, not physical containment. */
  bool workspace_access;
  /* Closed direct-file footprint for every external form, including
   * failed invocations. Empty grants allow no declared access. */
  /* Under the IO profile this includes requested file opens, even
   * when setup fails or the descriptor is replaced before launch. */
  bool check_access;
  const sg_act_required_open_t
      *required_open; /* Optional per-route obligation. */
  bool
      bound_outputs; /* Count distinct lexical write-open attempts per route. */
  unsigned output_limit; /* Includes failed opens, not descriptor copies. */
  bool require_setup; /* Demand IO evidence and reject failed redirections. */
  const sg_act_grant_t *grants;
  size_t grant_count;
  const sg_act_workspace_t *workspaces;
  size_t workspace_count;
  /* A DRAIN form requires the dedicated coprocess owner and supplies
   * the result only after EOF. Require the parent to release every
   * writer before joining that worker. A blocked witness has no exit
   * byte and cannot contribute to a complete outcome set. */
  bool close_before_join;
  /* An optional stronger obligation: a reached drain must also be
   * joined. Final closure by process teardown is not a join. */
  bool join_drains;
  /* A matching EXIT_FIELD form must observe the named captured
   * scalar as its actual selected payload at shell exit. Equal bytes
   * from a deferred read are not proof of registration-time binding.
   * Borrow the nonempty name for the duration of evaluation. */
  bool require_exit_capture;
  /* Optional stronger obligations for that same action. Nonzero
   * expected_length compares the captured field with immutable authored
   * bytes even when another batch was active at registration. */
  const char *expected_exit;
  size_t expected_length;
  bool require_exit_success;
  const char *exit_name;
  size_t exit_name_length;
  /* SG_ACT_PAYLOAD selects a one-based field. Count bytes delivered,
   * not characters, quoting, or the canonical transport overhead. */
  bool bound_payload;
  size_t payload_limit;
  /* Blocking exclusive lock requests in background workers. Successful
   * acquisitions remain held until successful release or worker exit.
   * Jobs without a proved intervening join may overlap. Cycles indicate
   * potential conflicting order, not proof of deadlock or scheduler behavior.
   */
  bool lock_order;
  /* A matched job counts its enclosing asynchronous submission once,
   * not each request and not each lexical source site. */
  bool bound_pending;
  const sg_act_parallel_t *parallel; /* Optional borrowed overlap policy. */
  const sg_act_reap_t *reap; /* Borrowed, NULL disables completion checks. */
  bool require_join;         /* Include actual errexit and empty final lists. */
  unsigned pending_limit;
  /* A failed preparation invalidates prior credit. No sibling or child
   * call may supply the parent activation's evidence. Explicit child
   * shells begin with independent credit even inside a function. */
  bool prepared;
  /* When enabled with prepared, require the most recent preparation to
   * refer to this actual nonempty key. A use may consume the credit. */
  bool same_prepared_key, consume_preparation;
  /* Off: count requests. On: only raw success mutates the selected
   * side of the stack. Unsuccessful restores leave their credit live. */
  bool successful_save, successful_restore;
  bool single_handler; /* With check_handlers, at most one per dispatch. */
  /* With check_handlers, a nonempty case span requires an eligible
   * handler per completed visit, including early exits and no match. */
  shell_source_span_t required_case;
  /* Optional borrowed filter for required_case. A non-status selector
   * does not prove that the declared partition was handled. */
  const sg_act_outcomes_t *required_statuses;
  /* With required_statuses, require a saved status selector instead
   * of direct $?; the intervening command is not the selected result. */
  bool saved_partition;
  /* Nonzero with check_handlers requires a family-qualified handler
   * for each matching direct request on every completed submission.
   * Optional borrowed demand set filters raw results. */
  uint64_t required_family;
  const sg_act_outcomes_t *demand_results;
  /* For required_family, a new attempt on the same declared key
   * must not overtake an outstanding result. Checked before any
   * handler credit from the new attempt. */
  bool settle_before_repeat;
  /* Require all direct required_family results produced by a call
   * to be settled before its normal return, including return N. */
  bool settle_before_return;
  /* No credited retirement past an earlier outstanding result.
   * Non-demanded bytes and uncredited attempts do not advance order. */
  bool ordered_results;
  /* Optional positive ceiling at each completed producer, not
   * just at submission exit. */
  unsigned result_limit;
  const sg_act_arm_rule_t *arms;       /* Optional borrowed per-arm contract. */
  const sg_act_exit_rule_t *exit_rule; /* Optional borrowed action policy. */
  const sg_act_counter_t *counter; /* Optional borrowed arithmetic contract. */
} sg_act_rule_t;
typedef enum {
  SG_ACT_CLEAR,
  SG_ACT_QUEUE_ARITY,
  SG_ACT_QUEUE_PAYLOAD,
  SG_ACT_QUEUE_WIDTH,
  SG_ACT_QUEUE_DISCARD,
  SG_ACT_QUEUE_TARGET,
  SG_ACT_QUEUE_FILL,
  SG_ACT_QUEUE_REFILL,
  SG_ACT_QUEUE_SCOPE,
  SG_ACT_QUEUE_CAPACITY,
  SG_ACT_QUEUE_RETAINED,
  SG_ACT_QUEUE_AUTHORITY,
  SG_ACT_QUEUE_UNPRINTED,
  SG_ACT_QUEUE_UNSETTLED,
  SG_ACT_QUEUE_SEAL,
  SG_ACT_QUEUE_WINDOW,
  SG_ACT_QUEUE_UNRETIRED,
  SG_ACT_QUEUE_REPLAY,
  SG_ACT_QUEUE_RETIRED,
  SG_ACT_QUEUE_GAP,
  SG_ACT_QUEUE_ATTEMPTS,
  SG_ACT_QUEUE_PASS,
  SG_ACT_QUEUE_STALE,
  SG_ACT_QUEUE_PARTIAL,
  SG_ACT_QUEUE_PAIR,
  SG_ACT_QUEUE_ORDER,
  SG_ACT_QUEUE_DUPLICATE,
  SG_ACT_QUEUE_MISSING,
  SG_ACT_QUEUE_COLUMN,
  SG_ACT_QUEUE_LOG,
  SG_ACT_QUEUE_BYTES,
  SG_ACT_QUEUE_JOURNAL,
  SG_ACT_QUEUE_PREFIX,
  SG_ACT_QUEUE_SOURCE,
  SG_ACT_QUEUE_REOPEN,
  SG_ACT_QUEUE_DRAIN,
  SG_ACT_QUEUE_REREAD,
  SG_ACT_QUEUE_FRAGMENT,
  SG_ACT_QUEUE_SKIP,
  SG_ACT_CONSUME_TAIL,
  SG_ACT_CONSUME_SEEK,
  SG_ACT_CONSUME_START,
  SG_ACT_CONSUME_SHORT,
  SG_ACT_RECEIPT_CALL,
  SG_ACT_RECEIPT_PASS,
  SG_ACT_RECEIPT_STALE,
  SG_ACT_RECEIPT_KEY,
  SG_ACT_RECEIPT_STATUS,
  SG_ACT_RECEIPT_ORIGIN,
  SG_ACT_STREAM_MODE,
  SG_ACT_STREAM_REOPEN,
  SG_ACT_STREAM_COUNT,
  SG_ACT_STREAM_LIMIT,
  SG_ACT_STREAM_FRAME,
  SG_ACT_STREAM_TAIL,
  SG_ACT_STREAM_ROWS,
  SG_ACT_STREAM_WIDTH,
  SG_ACT_STREAM_EMPTY,
  SG_ACT_STREAM_ROW,
  SG_ACT_STREAM_COLUMN,
  SG_ACT_STREAM_SWEEP,
  SG_ACT_STREAM_ROW_BYTES,
  SG_ACT_STREAM_ARITY,
  SG_ACT_STREAM_FORMAT,
  SG_ACT_STREAM_OPERAND,
  SG_ACT_STREAM_COLUMNS,
  SG_ACT_STREAM_BLANK,
  SG_ACT_STREAM_CYCLE,
  SG_ACT_TRANSCRIPT,
  SG_ACT_WRITE_ARGUMENT,
  SG_ACT_WRITE_BUDGET,
  SG_ACT_WRITE_MASKED,
  SG_ACT_WRITE_TRIM,
  SG_ACT_WRITE_VALUE,
  SG_ACT_WRITE_FORMAT,
  SG_ACT_WRITE_SIZE,
  SG_ACT_WRITE_EXPORTED,
  SG_ACT_WRITE_NAME,
  SG_ACT_WRITE_ESCAPE,
  SG_ACT_SERVICE_DISK,
  SG_ACT_SERVICE_SLICE,
  SG_ACT_SERVICE_CLOBBER,
  SG_ACT_CAPACITY,
  SG_ACT_WORK,
  SG_ACT_DEADLINE,
  SG_ACT_WINDOW,
  SG_ACT_SERVICE_UNFLUSHED,
  SG_ACT_SERVICE_ROLLBACK,
  SG_ACT_SERVICE_PUBLISH,
  SG_ACT_SERVICE_BACKING,
  SG_ACT_SERVICE_MISSING,
  SG_ACT_SERVICE_DUPLICATE,
  SG_ACT_SERVICE_DIRTY,
  SG_ACT_SERVICE_CRASH,
  SG_ACT_SERVICE_QUORUM,
  SG_ACT_SERVICE_TOTAL,
  SG_ACT_SERVICE_CONFLICT,
  SG_ACT_SERVICE_RESTORE,
  SG_ACT_SERVICE_EXIT,
  SG_ACT_SERVICE_PRE,
  SG_ACT_DATA_ARITY,
  SG_ACT_DATA_TRUST,
  SG_ACT_DATA_BODY,
  SG_ACT_DATA_OUTPUT,
  SG_ACT_DATA_OPEN,
  SG_ACT_DATA_ENV,
  SG_ACT_DATA_BOUNDARY,
  SG_ACT_DATA_CONTROL,
  SG_ACT_DATA_CODE,
  SG_ACT_DATA_HEAD,
  SG_ACT_DATA_ARGV,
  SG_ACT_PIPE_OPTION,
  SG_ACT_PIPE_MASK,
  SG_ACT_PIPE_BYTE,
  SG_ACT_PIPE_CONFLICT,
  SG_ACT_PIPE_PENDING,
  SG_ACT_PIPE_KEY,
  SG_ACT_PIPE_CANCEL,
  SG_ACT_PIPE_SUPPLIER,
  SG_ACT_PIPE_FLOW,
  SG_ACT_PIPE_ALIAS,
  SG_ACT_PIPE_DIAGNOSTIC,
  SG_ACT_PIPE_WIRING,
  SG_ACT_SETUP,
  SG_ACT_OPEN_LIMIT,
  SG_ACT_MISSING_OPEN,
  SG_ACT_CHANNEL,
  SG_ACT_CLOBBER,
  SG_ACT_HANDLER,
  SG_ACT_EXTRA_HANDLER,
  SG_ACT_RESULT_PEAK,
  SG_ACT_RESULT_FENCE,
  SG_ACT_ARM_MASKED,
  SG_ACT_ARM_SEQUENCE,
  SG_ACT_ARM_KEY,
  SG_ACT_ARM_COVERAGE,
  SG_ACT_ARM_TRANSITION,
  SG_ACT_RESULT_ORDER,
  SG_ACT_MISSING_HANDLER,
  SG_ACT_RESOURCE_BARRIER,
  SG_ACT_RESOURCE_EXIT,
  SG_ACT_RESOURCE_DOMAIN,
  SG_ACT_RESOURCE_INVARIANT,
  SG_ACT_RESOURCE_DISTINCT,
  SG_ACT_RESOURCE_INVOICE,
  SG_ACT_RESOURCE_UNDERFLOW,
  SG_ACT_RESOURCE_EXCESS,
  SG_ACT_RESOURCE_SEAL,
  SG_ACT_RESOURCE_FROZEN,
  SG_ACT_RESOURCE_COMPENSATE,
  SG_ACT_RESOURCE_EXPOSURE,
  SG_ACT_RESOURCE_RETRY,
  SG_ACT_RESOURCE_TOKEN,
  SG_ACT_RESOURCE_PAYLOAD,
  SG_ACT_RESOURCE_OPERATIONS,
  SG_ACT_RESOURCE_REPLAY,
  SG_ACT_RESOURCE_UNRESOLVED,
  SG_ACT_RESOURCE_RETRY_STATUS,
  SG_ACT_RESOURCE_PENDING,
  SG_ACT_RESOURCE_VERSION,
  SG_ACT_RESOURCE_UNUSED,
  SG_ACT_RESOURCE_SCOPE,
  SG_ACT_RESOURCE_SHELL,
  SG_ACT_RESOURCE_GUARD,
  SG_ACT_RESOURCE_PEER,
  SG_ACT_RESOURCE_ALIAS,
  SG_ACT_RESOURCE_ANCESTOR,
  SG_ACT_RESOURCE_RETENTION,
  SG_ACT_RESOURCE_PRECONDITION,
  SG_ACT_FLOW_MISSING,
  SG_ACT_FLOW_DISPATCH,
  SG_ACT_FLOW_SCOPE,
  SG_ACT_FLOW_UNHANDLED,
  SG_ACT_FLOW_STATUS,
  SG_ACT_RETRY,
  SG_ACT_DISTINCT_LIMIT,
  SG_ACT_PASS_LIMIT,
  SG_ACT_PASS_ABSENT,
  SG_ACT_PASS_STACK,
  SG_ACT_PASS_BALANCE,
  SG_ACT_PASS_OUTSIDE,
  SG_ACT_PASS_MISSING,
  SG_ACT_PASS_KEY,
  SG_ACT_PASS_STALE,
  SG_ACT_COUNTER_RANGE,
  SG_ACT_COUNTER_NAME,
  SG_ACT_COUNTER_PROGRESS,
  SG_ACT_COUNTER_TRIPS,
  SG_ACT_COUNTER_EARLY,
  SG_ACT_COUNTER_FINAL,
  SG_ACT_COUNTER_GUARD,
  SG_ACT_COUNTER_ADVANCE,
  SG_ACT_COUNTER_OVERWRITE,
  SG_ACT_COUNTER_OUTSIDE,
  SG_ACT_COUNTER_KEY,
  SG_ACT_COUNTER_STALE,
  SG_ACT_COUNTER_INPUT,
  SG_ACT_COUNTER_CELL,
  SG_ACT_COUNTER_REVISED,
  SG_ACT_COUNTER_SCOPE,
  SG_ACT_COUNTER_CREDIT,
  SG_ACT_COUNTER_LIMIT,
  SG_ACT_COUNTER_RETRY,
  SG_ACT_COUNTER_MASKED,
  SG_ACT_COUNTER_UNSETTLED,
  SG_ACT_COUNTER_SWEEP,
  SG_ACT_COUNTER_SPARSE,
  SG_ACT_COUNTER_STATE,
  SG_ACT_PASS_DOMAIN,
  SG_ACT_PASS_ELEMENT,
  SG_ACT_SOURCE_VERSION,
  SG_ACT_TOOL,
  SG_ACT_SETTINGS,
  SG_ACT_UNMATCHED,
  SG_ACT_PATTERN_MISSING,
  SG_ACT_PATTERN_LIMIT,
  SG_ACT_PATTERN_OPTION,
  SG_ACT_PATTERN_WINDOW,
  SG_ACT_GLOB_MODE,
  SG_ACT_HELPER,
  SG_ACT_FUNCTION,
  SG_ACT_FRAME_RESULT,
  SG_ACT_INPUT_KEY,
  SG_ACT_INPUT_GAP,
  SG_ACT_INPUT_UNCONFIRMED,
  SG_ACT_INPUT_ATTEMPTS,
  SG_ACT_INPUT_RETIRED,
  SG_ACT_INPUT_PENDING,
  SG_ACT_INPUT_ROLLBACK,
  SG_ACT_BRANCH_SCOPE,
  SG_ACT_BRANCH_LIMIT,
  SG_ACT_BRANCH_KEY,
  SG_ACT_BRANCH_MISSING,
  SG_ACT_INPUT_SUFFIX,
  SG_ACT_INPUT_ORDER,
  SG_ACT_INPUT_SHAPE,
  SG_ACT_INPUT_REPEAT,
  SG_ACT_INPUT_MISSING,
  SG_ACT_FRAME_PARSER,
  SG_ACT_FRAME_MASK,
  SG_ACT_FRAME_DIRECTORY,
  SG_ACT_FRAME_OPTIONS,
  SG_ACT_FRAME_STORE,
  SG_ACT_FRAME_SETUP,
  SG_ACT_FRAME_HANDLE,
  SG_ACT_FRAME_INPUT,
  SG_ACT_FRAME_REMAINDER,
  SG_ACT_FRAME_CALLER,
  SG_ACT_FRAME_CONTEXT,
  SG_ACT_FRAME_COUNT,
  SG_ACT_FRAME_EVENTS,
  SG_ACT_FRAME_MASKED,
  SG_ACT_FRAME_FORWARD,
  SG_ACT_FRAME_KEY,
  SG_ACT_FRAME_ORDER,
  SG_ACT_FRAME_VECTOR,
  SG_ACT_FRAME_SUFFIX,
  SG_ACT_FRAME_INCOMING,
  SG_ACT_FRAME_LOOP,
  SG_ACT_FRAME_REENTRY,
  SG_ACT_FRAME_DROP,
  SG_ACT_FRAME_PRESSURE,
  SG_ACT_FRAME_CHAIN,
  SG_ACT_FRAME_UNCREDITED,
  SG_ACT_FRAME_RESTORE,
  SG_ACT_FRAME_CHILD_RESULT,
  SG_ACT_FRAME_PROTECTION,
  SG_ACT_FRAME_ROLLBACK,
  SG_ACT_FRAME_PUBLISH,
  SG_ACT_FRAME_TIME,
  SG_ACT_FRAME_PARTITION,
  SG_ACT_FRAME_MUTATED,
  SG_ACT_FRAME_STALL,
  SG_ACT_FRAME_SPLICE,
  SG_ACT_FRAME_BATCH,
  SG_ACT_FRAME_CHECKPOINT,
  SG_ACT_FRAME_CHURN,
  SG_ACT_FRAME_SKIP,
  SG_ACT_FRAME_BACKLOG,
  SG_ACT_FRAME_PARTIAL,
  SG_ACT_FRAME_RETRY,
  SG_ACT_FRAME_RETIRE_FACTS,
  SG_ACT_FRAME_VECTOR_BATCH,
  SG_ACT_FRAME_RETRY_WIDTH,
  SG_ACT_FRAME_SPLIT,
  SG_ACT_FRAME_DELEGATE,
  SG_ACT_FRAME_ESCAPE,
  SG_ACT_FIXED_BUILTIN,
  SG_ACT_EXIT_VALUE,
  SG_ACT_EXIT_FAILED,
  SG_ACT_CREATE_MODE,
  SG_ACT_MASK,
  SG_ACT_PARSER_UNKNOWN,
  SG_ACT_PARSER_MISSING,
  SG_ACT_PARSER_BOUNDARY,
  SG_ACT_OPTION_ARGUMENT,
  SG_ACT_OPTION_DUPLICATE,
  SG_ACT_OPTION_GUARD,
  SG_ACT_OPTION_DISPATCH,
  SG_ACT_OPTION_REPEATED,
  SG_ACT_OPTION_HANDLER,
  SG_ACT_OPTION_OMITTED,
  SG_ACT_PARSER_INCOMPLETE,
  SG_ACT_PARSER_SKIPPED,
  SG_ACT_CAPTURE_BUDGET,
  SG_ACT_CAPTURE_ORDER,
  SG_ACT_CAPTURE_FRAME,
  SG_ACT_CAPTURE_PASS,
  SG_ACT_CAPTURE_CONTROL,
  SG_ACT_CAPTURE_PAIR,
  SG_ACT_CAPTURE_REUSED,
  SG_ACT_CAPTURE_UNUSED,
  SG_ACT_CAPTURE_FIFO,
  SG_ACT_CAPTURE_OUTSTANDING,
  SG_ACT_CAPTURE_CLASS,
  SG_ACT_CAPTURE_SUBJECT,
  SG_ACT_CAPTURE_ROW,
  SG_ACT_CAPTURE_VALIDATION,
  SG_ACT_CAPTURE_RETURN,
  SG_ACT_PRODUCT_MISSING,
  SG_ACT_PRODUCT_ORIGIN,
  SG_ACT_PRODUCT_RETRY,
  SG_ACT_PRODUCT_REPEAT,
  SG_ACT_PRODUCT_ORDER,
  SG_ACT_PRODUCT_PASS,
  SG_ACT_PRODUCT_CELL,
  SG_ACT_PRODUCT_FRAME,
  SG_ACT_PRODUCT_DEPENDENCY,
  SG_ACT_PRODUCT_GAP,
  SG_ACT_PRODUCT_RETIRED,
  SG_ACT_PRODUCT_OPEN,
  SG_ACT_PRODUCT_FANOUT,
  SG_ACT_PRODUCT_REVISION,
  SG_ACT_PRODUCT_SEAL,
  SG_ACT_PRODUCT_CAPACITY,
  SG_ACT_TUPLE_WIDTH,
  SG_ACT_TUPLE_DENIED,
  SG_ACT_TUPLE_AXES,
  SG_ACT_TUPLE_DUPLICATE,
  SG_ACT_TUPLE_WINDOW,
  SG_ACT_TUPLE_SPLICE,
  SG_ACT_TUPLE_AUTHORITY,
  SG_ACT_TUPLE_ZIP,
  SG_ACT_CAPTURE_PRODUCER,
  SG_ACT_CAPTURE_REQUIRED,
  SG_ACT_PARSER_CLASS,
  SG_ACT_PARSER_SHIFT,
  SG_ACT_PARSER_SUFFIX,
  SG_ACT_PARSER_REQUIRED,
  SG_ACT_PARSER_FORM,
  SG_ACT_PARSER_STALE,
  SG_ACT_DIRECTORY,
  SG_ACT_TRANSFER_BUSY,
  SG_ACT_TRANSFER_STATE,
  SG_ACT_TRANSFER_FAILED,
  SG_ACT_TRANSFER_ABSENT,
  SG_ACT_TRANSFER_SCOPE,
  SG_ACT_TRANSFER_KEY,
  SG_ACT_TRANSFER_ACCOUNT,
  SG_ACT_EXIT_WRITE,
  SG_ACT_EXIT_UNCOVERED,
  SG_ACT_EXIT_EXCESS,
  SG_ACT_EXIT_PEAK,
  SG_ACT_EXIT_MISSING,
  SG_ACT_EXIT_BINDING,
  SG_ACT_PAYLOAD_LIMIT,
  SG_ACT_UNJOINED_DRAIN,
  SG_ACT_RETAINED_WRITER,
  SG_ACT_WORKSPACE_ESCAPE,
  SG_ACT_ACCESS,
  SG_ACT_OUTPUT_CONFLICT,
  SG_ACT_UNDERFLOW,
  SG_ACT_ORDER,
  SG_ACT_UNPREPARED,
  SG_ACT_LOCK_OWNERSHIP,
  SG_ACT_LOCK_CYCLE,
  SG_ACT_REAP_SOURCE,
  SG_ACT_REAP_KEY,
  SG_ACT_REAP_STATUS,
  SG_ACT_REAP_PRODUCER,
  SG_ACT_REAP_REUSED,
  SG_ACT_REAP_DISCARDED,
  SG_ACT_REAP_MISSING,
  SG_ACT_REAP_OVERWRITTEN,
  SG_ACT_REAP_BACKLOG,
  SG_ACT_REAP_DESTINATION,
  SG_ACT_REAP_ORDER,
  SG_ACT_PARALLEL_WIDTH,
  SG_ACT_PARALLEL_ORDER,
  SG_ACT_JOB_LIMIT,
  SG_ACT_MISSING_JOIN,
  SG_ACT_UNBALANCED
} sg_act_finding_t;
typedef struct {
  uint64_t id;
  sg_effect_status_t status;
  shell_dep_error_t analysis;
  uint64_t work;       /* Sum of reached request bounds. */
  uint64_t peak_units; /* With bound_units only. */
  uint64_t elapsed;    /* Route makespan under declared upper bounds. */
  unsigned block;      /* One plus first block witness, zero if absent. */
  shell_source_span_t
      write_name;         /* Resolved destination at first output violation. */
  unsigned stream_origin; /* First selected open when shared_open. */
  unsigned cycle;         /* One-based offending format pass when available. */
  unsigned emissions;     /* Selected calls, including zero bytes. */
  bool partial_record;    /* Nonempty unterminated suffix. */
  uint64_t records;       /* Selected terminators, not calls. */
  uint64_t longest_record,
      tail_bytes;        /* Payload lengths, including partial suffix. */
  uint64_t emitted;      /* Selected byte count. */
  uint64_t consumed;     /* External bytes across direct declared demands. */
  unsigned peak_rows;    /* Maximum outstanding rows with bound_window. */
  uint64_t acknowledged; /* Cumulative retired physical rows. */
  uint64_t delivered;    /* Physical queue rows sent to selected tools. */
  unsigned supplied_columns; /* Offending width for QUEUE_ARITY. */
  uint64_t discarded_bytes;  /* Selected feed, not assignment credit. */
  uint64_t skipped_rows;     /* Whole discarded rows. Never settlement. */
  unsigned peak_fill, peak_population; /* Independent reached maxima. */
  uint64_t rendered_rows; /* Successful row-owned printf passes, not delivery
                             credit. */
  unsigned fills;     /* Completed selected array writes, including empty. */
  uint64_t read_rows; /* Bit i is a matching physical record read. */
  unsigned row;       /* One plus queue witness index, zero when unavailable. */
  uint64_t entry_state; /* Route-local volatile snapshot. */
  uint64_t durable;     /* Surviving service facts. */
  uint64_t retained;    /* Current roots, not all available data. */
  uint64_t missing;     /* Unavailable closure at first retention violation. */
  uint64_t state;       /* Last committed service bits on this route. */
  sg_act_finding_t finding;
  unsigned
      handlers; /* Number of eligible direct and delegated handler events. */
  unsigned selected_arms; /* Completed visits selected by rule.arms. */
  unsigned pending_results, peak_results; /* Demanded family only. */
  unsigned dispatch_id; /* Zero for a handler outside a selected dispatch. */
  unsigned char prior_status; /* SG_ACT_FLOW_STATUS, with other_ordinal. */
  unsigned attempts, distinct_attempts;
  unsigned peak_pending, retired_fields,
      position_edits; /* Selected cursor work. */
  unsigned selected_calls;
  uint32_t retired_mask; /* Low bits through the last successful frontier. */
  unsigned gap_field;    /* One plus first unprocessed input field, if any. */
  uint32_t input_mask;   /* Claimed entry positions, low bit first. */
  unsigned
      frame_id; /* One-based failing activation; ordinal is id minus one. */
  unsigned char frame_status; /* Raw completion for result findings. */
  unsigned counted_loops, peak_trips;
  unsigned counted_bodies, counter_owner, counter_pass; /* Pass within owner. */
  int64_t counter_value;         /* First measured violation. */
  unsigned completed_passes;     /* Only at the selected site. */
  unsigned pass_id, peak_events; /* One-based violation id and observed peak. */
  shell_source_span_t pattern;   /* Offending pathname word. */
  uint32_t setting_bits;         /* Known violated axes at the witness. */
  uint64_t helper;     /* With executable, identifies a refused helper pair. */
  uint64_t executable; /* Disallowed external identity for SG_ACT_TOOL. */
  unsigned ordinal;
  shell_source_span_t site;
  unsigned peak_cleanup; /* Maximum live protected keys after a request. */
  unsigned resources;    /* Distinct keys encountered. */
  shell_source_span_t
      resource_key;       /* First resource violation, source-bank span. */
  uint64_t resource_bits; /* Missing or forbidden facts at that witness. */
  unsigned targeted;      /* Distinct resources reached by keyed attempts. */
  uint64_t expected_units, posted_units; /* At first invoice witness. */
  uint64_t outstanding,
      peak_outstanding;   /* Across credited invoice quantities. */
  unsigned peak_attempts; /* Largest counted retry history for a key. */
  unsigned peak_operations;
  shell_source_span_t resource_token; /* First unsettled token. */
  unsigned pending_tokens, peak_pending_tokens;
  shell_source_span_t revision; /* Previously attested revision at mismatch. */
  unsigned peak_saved, peak_selected;
  size_t largest_payload;
  unsigned payloads;
  unsigned target; /* One-based closure witness; zero for direct fields. */
  unsigned fd;     /* Final descriptor at a channel witness. */
  unsigned projected_mode; /* Requested permissions less masked bits. */
  unsigned observed_mask;  /* At a mask violation. */
  shell_source_span_t
      offending_option; /* Actual byte, not the diagnostic marker. */
  unsigned selected_hits, selected_misses; /* Dynamic occurrences, not sites. */
  unsigned
      consumed_hits; /* Distinct selected successes with an accepted use. */
  unsigned rejected_uses;   /* Valid origin, non-settling status. */
  uint64_t attempted_ranks; /* Includes uncredited outcomes. */
  uint64_t
      retired_ranks; /* Inclusive acknowledged prefix, excluding null ranks. */
  unsigned peak_ranks; /* Maximum outstanding distinct ranks. */
  uint64_t required_ranks, claimed_ranks; /* Bit j names raw rank j. */
  unsigned product_rank;                  /* First problematic rank plus one. */
  unsigned checked_tuples,
      tuple_field; /* Reached checks and first offending one-based field. */
  unsigned capture_uses;    /* Reached fields with a proven capture. */
  unsigned handled_options; /* Distinct demanded scans handled. */
  sg_act_outcomes_t
      option_bytes; /* Selected option results, excluding end probes. */
  unsigned selected_scans,
      parser_batches;     /* Actual probes and distinct activations. */
  unsigned matched_opens; /* Successful required-open matches. */
  unsigned pipeline_id,
      member; /* One-based group and member at a pipeline witness. */
  uint64_t stream_classes;
  unsigned other_member;      /* Peer member at a pipeline conflict. */
  uint64_t classes;           /* Forbidden bits or missing trust bits. */
  unsigned data_field;        /* One-based actual field or zero for non-argument
                                 evidence. */
  shell_source_span_t origin; /* Reached value, not its expansion spelling. */
  unsigned data_name; /* One-based environment declaration at a witness. */
  unsigned segment;   /* One-based grammar segment at a code-count violation. */
  unsigned output_keys; /* Only with bound_outputs. */
  unsigned open_serial; /* One-based setup witness; on clobber, identifies the
                           prior open. */
  unsigned denied; /* Missing operation bits at the first access witness. */
  unsigned other_ordinal; /* Earlier lock edge or conflicting write. */
  unsigned output_count,
      output_field; /* Distinct keys and one-based witness. */
  uint32_t reported,
      discarded; /* Selected retirements with and without a result byte. */
  uint32_t due;  /* Individually reported and eligible but not yet handled. */
  unsigned peak_backlog;
  unsigned overlaps; /* Compared same-key operation pairs. */
  unsigned prior_worker,
      current_worker;  /* At order witness; zero for parent. */
  unsigned peak_width; /* Maximum projected update concurrency for one key. */
  uint32_t collected; /* Bit i denotes a matching handler for submission i+1. */
  unsigned joined_worker; /* One-based worker at a completion violation, zero if
                             absent. */
  uint32_t pending_selected;
  shell_act_report_t report;
} sg_act_result_t;
sg_act_result_t sg_act_evaluate(const char *source, size_t length,
                                const shell_act_entry_t *entry,
                                const sg_act_rule_t *rule)
    SHELL_NONNULL(1, 3, 4);

/* Exhaustive for the supplied independent finite outcome choices, not
 * unstated external outcomes. A witnessed violation stops the walk.
 * Only NO_MATCH certifies every route. Never returns an arbitrary route's
 * raw status as the aggregate. Limit is 256 routes and 2^22 form visits. */
typedef struct {
  sg_effect_status_t status;
  shell_dep_error_t analysis;
  unsigned routes;
  /* Valid only when complete. Bit b%64 of plane b/64 records byte b.
   * Normal completion with a nonzero status is not automatic exit.
   * A truncated route tree or an early witness publishes no partial
   * sets as a complete result. Bounds count actual requests per route. */
  bool complete;
  uint64_t normal[4], aborted[4], fatal_image[4],
      replaced[4]; /* Disjoint termination kinds, not disjoint byte values. */
  /* All completed groups, independent of the final shell byte. Sets
   * are projections, not a reconstruction of feasible status tuples. */
  sg_act_outcomes_t pipeline_raw, pipeline_exposed;
  unsigned min_pipelines, max_pipelines, min_masked, max_masked;
  unsigned min_targeted, max_targeted, max_pending_tokens;
  uint64_t min_outstanding, max_outstanding,
      max_exposure; /* Independent ledger extrema over complete walks. */
  uint32_t may_pending, must_pending; /* Dynamic submission positions, not PIDs.
                                         Complete walks only. */
  uint32_t may_collected, must_collected, may_due, must_due;
  unsigned max_backlog; /* Complete walks, dynamic submission positions. */
  unsigned min_overlaps, max_overlaps,
      max_width; /* Same-key update pairs and peak owner count on complete
                    walks. */
  unsigned min_requests, max_requests, peak_pending;
  /* Exact terminal mask sets by zero status, ordinary nonzero or
   * errexit. Replacement contributes its successor byte. Valid only
   * on complete walks with tracked creation masks. */
  bool masks_known;
  uint64_t zero_masks[8], nonzero_masks[8], abort_masks[8];
  /* Valid on complete route sets. These are byte projections, not
   * an assurance about visit order or per-call multiplicity. */
  sg_act_outcomes_t may_options, must_options;
  /* Complete routes only. Outstanding is computed on each route,
   * never by subtracting extrema from different alternatives. */
  unsigned min_hits, max_hits, min_settled, max_settled, min_unsettled_hits,
      max_unsettled_hits;
  unsigned min_scans, max_scans, min_handled, max_handled;
  unsigned min_moves, max_moves, max_move_failures; /* All shells. */
  shell_source_span_t final_cwd; /* Canonical root spelling when all complete
                                    paths agree, otherwise empty. */
  /* Valid only on complete enumeration. Status sets are separate
   * projections of routes with actual actions, never a Cartesian proof. */
  sg_act_outcomes_t before_exit, exit_returns;
  unsigned min_action_writes, max_action_writes, min_cleanup_peak,
      max_cleanup_peak;
  bool any_exit_action, all_exit_action;
  unsigned min_dispatches, max_dispatches, min_arms, max_arms, max_forced;
  /* Unions and intersections of final entry-position masks. Valid
   * only when complete; correlations still require a single route. */
  /* Independent service projections, valid only when complete. */
  uint64_t may_live, must_live, may_durable, must_durable;
  uint64_t min_elapsed,
      max_elapsed; /* Extrema of route bounds, not actual times. */
  uint64_t min_bytes, max_bytes, min_records,
      max_records;            /* Selected transcript, complete walks only. */
  uint64_t may_ack, must_ack; /* Only on complete walks. */
  uint64_t may_deliver,
      must_deliver; /* Credited physical rows on complete walks. */
  /* Valid only for complete route sets. Peak resident size includes
   * retained siblings at the moment of each reached bulk write. */
  unsigned min_fills, max_fills, min_peak_population, max_peak_population;
  /* Route-wide product projections. Ranks name occurrences, not
   * values. Only valid for a complete alternative domain. */
  uint64_t may_attempt_ranks, must_attempt_ranks, may_claim_ranks,
      must_claim_ranks, may_retire_ranks, must_retire_ranks;
  /* Independent extrema across completed route enumeration, not
   * evidence that the high bounds occur together on a single path. */
  /* Independent bounds across complete routes: dynamic owners,
   * total taken guards and the largest single-owner trip count. */
  unsigned min_counted_loops, max_counted_loops, min_counted_bodies,
      max_counted_bodies, min_peak_trips, max_peak_trips;
  /* Complete routes only. Entry counts and the union of each
   * selected invocation's normal and abrupt body outcomes, separately.
   * These are not paired with the final shell byte. */
  unsigned min_selected_calls, max_selected_calls;
  sg_act_outcomes_t frame_normal, frame_abrupt;
  /* Complete routes only. Peak simultaneous unretired field
   * credits, total credited retirements and transaction attempts. */
  unsigned min_peak_pending, max_peak_pending, min_retired_fields,
      max_retired_fields, min_position_edits, max_position_edits;
  unsigned min_handlers, max_handlers, min_selected_arms, max_selected_arms,
      min_peak_results, max_peak_results;
  unsigned min_peak_ranks, max_peak_ranks;
  uint64_t may_render, must_render, may_skip, must_skip;
  uint64_t may_read, must_read; /* Physical queue rows, only when complete. */
  uint32_t may_process, must_process, may_retire, must_retire;
  sg_act_result_t witness;
} sg_act_paths_t;
sg_act_paths_t sg_act_paths(const char *source, size_t length,
                            const shell_act_entry_t *entry,
                            const sg_act_rule_t *rule) SHELL_NONNULL(1, 3, 4);

/* Inputs and all nested data are borrowed immutable for the comparison.
Caller pairs public inputs. Compares sets of ordered projections, not
probabilities, scheduling, or a full noninterference guarantee. Both
ordinary policy walks must complete and be clear. A violated ordinary
rule, missing model, unsupported concurrency or budget exhaustion gives UNKNOWN.
NO_MATCH certifies the selected relation (default equality). MATCH refutes it.
*/
typedef struct {
  const char *source;
  size_t length;
  const shell_act_entry_t *entry;
  const sg_act_rule_t *rule;
} sg_act_world_t;
typedef struct {
  size_t budget;     /* Bytes per world; zero selects 1 MiB maximum. */
  bool refinement;   /* Only require left projections to occur on right. */
  bool invariant;    /* Require all routes in both worlds to agree. Overrides
                        refinement. */
  bool multiplicity; /* Count enumerated outcome paths per projection. */
  bool result;       /* Include the final shell byte. */
  bool termination;  /* Abort, explicit exit, replacement and expansion failure
                        flags. */
  bool elapsed;      /* Compare upper bounds under a declared window. */
  uint64_t
      initial; /* Keep these service entry bits correlated with each trace. */
  uint64_t live, durable; /* Selected final service fact masks. */
  uint64_t transitions;   /* Record only changes to these visible volatile bits,
                             before and after each operation. */
  /* Observe selected parser steps in occurrence order, including raw
   * end results, option roles and cursor coordinates. Arguments add
   * length-framed bytes, separate from presence. Requires rule.parser. */
  /* Compare selected attempts in order. Include exact ERE and hit
   * or miss independent of negation. match_values adds length-framed
   * subgroup bytes, not the entire subject. Both require rule.matches. */
  /* Selected queue only. Observe load boundaries and actual field
   * counts; input_values also compares distinct length-framed assigned
   * fields. No raw bank coordinates in either observation. */
  bool fill_shapes, input_values;
  /* Ordered successful-origin product actions: compare role, rank
   * and raw command result. product_values also includes actual bytes.
   * Both require rule.product. */
  bool product_steps, product_values;
  bool match_steps, match_values;
  bool parser_steps, parser_values;
  bool open_context; /* Include certified cwd and mask on selected opens. */
  unsigned opens;    /* Destination descriptor mask for ordered open attempts,
                        modes, paths and success. */
  bool output;   /* Include each emission selected by rule.stream, binary and
                    length framed. */
  bool coalesce; /* With output, ignore empty writes and join adjacent visible
                    chunks within one route. */
  bool shape; /* Terminal selected byte count, record count and partial suffix
                 length. */
  bool
      reads; /* Compare queue feed read positions, descriptor and raw status. */
  uint64_t queue_rows; /* Selected final delivery and acknowledgement bits. */
  uint64_t resource_facts; /* Project the sparse, byte-sorted map of nonzero
                              selected ledger facts at exit. */
  bool posted; /* Include nonzero final posted balances in the same canonical
                  keyed projection. Requires invoice. */
  bool private_workers; /* Allow hidden worker requests when only the parent is
                           observable. No visible worker requests or worker open
                           projections. No wall-clock claim. */
  bool completions;     /* Requires reap. Project each individually reported
                           selected key and wait status together in parent
                           observation order. Bare wait supplies no key. */
  /* Require rule.arms. Compare selected arm entry kind, attempts,
   * credits and completion in execution order; close each owner even
   * after zero hits. arm_subjects adds exact frozen bytes at close.
   * No comparison across private worker schedules. */
  bool arm_steps, arm_subjects;
  /* Require required_family. Compare demanded results on creation
   * and retirement in order. result_keys adds actual nonempty producer
   * keys. Observation is not defined with private worker schedules. */
  bool result_steps, result_keys;
  /* With exit_rule: project every mutation in order including reset
   * or ignore. Compare head and word layout, not source offsets.
   * install_values also observes each literal or frozen value. */
  bool install_steps, install_values;
  /* Project actual terminal request, entry status, action result
   * and expanded phase vector. exit_values includes exact data fields.
   * Requires exit_rule; unlike install_steps ignores replaced plans. */
  bool exit_steps, exit_values;
  /* Require exit_rule.protect. After each declared resource request
   * compare the count of live protected keys. cleanup_keys also
   * compares the sorted keys and protected masks, not row indices. */
  bool cleanup_steps, cleanup_keys;
  /* Header control schedule (phase and guard decision) and optional
   * measured post-phase values, including the final failed condition. */
  bool counter_steps, counter_values;
  /* Compare body transfers, depth and result byte at actual close.
   * Work additionally reveals the per-body attempts and credited count. */
  bool counter_exits, counter_work;
  /* Ordered pass-event outcomes (including delegated work) and
   * optional actual declared key bytes. Missing keys cannot compare equal. */
  bool counter_outcomes, counter_keys;
  /* Selected call boundaries: depth, tested context, incoming
   * status and arity. Values add exact field boundaries and bytes. */
  bool frame_steps, frame_values;
  /* Compare unwind kind, return byte and remaining width.
   * Optionally include the live suffix, even on abrupt unwind. */
  bool frame_returns, frame_remainders;
  /* Requires a frame cursor. Observe operation, amount, status,
   * prior offset and widths. Optional values reveal both vectors. */
  bool cursor_steps, cursor_values;
} sg_act_view_t;
typedef struct {
  sg_effect_status_t status;
  shell_dep_error_t analysis;
  unsigned left, right; /* Route counts. */
  unsigned left_unique,
      right_unique;     /* Distinct projections, not probabilities. */
  unsigned side, route; /* First unmatched projection: 1 left or 2 right, and
                           one-based walk ordinal. */
  unsigned peer; /* Invariant witness: a contrasting route in the same world. */
} sg_act_difference_t;
sg_act_difference_t sg_act_compare(const sg_act_world_t *left,
                                   const sg_act_world_t *right,
                                   const sg_act_view_t *view)
    SHELL_NONNULL(1, 2, 3);
#ifdef __cplusplus
}
#endif
#endif
