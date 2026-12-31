/*
 * shellgate.h - Shell command policy gate
 *
 * Evaluates shell commands with Shellsplit parsing and Shelltype policies.
 * Result strings reference the caller-provided output buffer; result arrays
 * have fixed capacities.
 *
 * Threads: a gate is not synchronized, so use each gate from one thread at a
 * time. Distinct gates may evaluate concurrently, including gates that share
 * installed stable policies, which support concurrent logical readers
 * (see shelltype.h).
 */

#ifndef SHELLGATE_H
#define SHELLGATE_H

#include "shell_contract.h"
#include "shell_depgraph.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* shelltype provides suggestion and token-variant result types. */
#include "sg_anomaly.h"
#include "shell_expand.h"
#include "shell_tokenizer.h"
#include "shelltype.h"

#ifdef __cplusplus
extern "C" {
#endif

/* --- CONSTANTS --- */

#define SG_MAX_SUBCOMMAND_RESULTS 64

/* Feature flags that cause immediate rejection by default.
 * These are the same bits as SHELL_FEAT_* in shell_tokenizer.h. */
#define SG_REJECT_MASK_DEFAULT                                                 \
  ((1u << 3) | /* ARITH        */                                              \
   (1u << 4) | /* HEREDOC      */                                              \
   (1u << 5) | /* HERESTRING   */                                              \
   (1u << 8) | /* CONDITIONALS */                                              \
   (1u << 9) | /* CASE         */                                              \
   (1u << 20)) /* FUNCTION     */

/* Ensure SG_REJECT_MASK_DEFAULT bits match SHELL_FEAT_* in shell_tokenizer.h */
#ifdef __cplusplus
#define SG_STATIC_ASSERT static_assert
#else
#define SG_STATIC_ASSERT _Static_assert
#endif
SG_STATIC_ASSERT((SG_REJECT_MASK_DEFAULT & SHELL_FEAT_ARITH) != 0,
                 "ARITH bit mismatch");
SG_STATIC_ASSERT((SG_REJECT_MASK_DEFAULT & SHELL_FEAT_HEREDOC) != 0,
                 "HEREDOC bit mismatch");
SG_STATIC_ASSERT((SG_REJECT_MASK_DEFAULT & SHELL_FEAT_HERESTRING) != 0,
                 "HERESTRING bit mismatch");
SG_STATIC_ASSERT((SG_REJECT_MASK_DEFAULT & SHELL_FEAT_CONDITIONALS) != 0,
                 "CONDITIONALS bit mismatch");
SG_STATIC_ASSERT((SG_REJECT_MASK_DEFAULT & SHELL_FEAT_CASE) != 0,
                 "CASE bit mismatch");
SG_STATIC_ASSERT((SG_REJECT_MASK_DEFAULT & SHELL_FEAT_IF) == 0,
                 "IF is modeled and allowed by default");
SG_STATIC_ASSERT(SG_REJECT_MASK_DEFAULT ==
                     (SHELL_FEAT_ARITH | SHELL_FEAT_HEREDOC |
                      SHELL_FEAT_HERESTRING | SHELL_FEAT_CONDITIONALS |
                      SHELL_FEAT_CASE | SHELL_FEAT_FUNCTION),
                 "the default mask holds exactly these features");
#undef SG_STATIC_ASSERT

/* Baseline capacity for diagnostic-only buffers. A successful evaluation also
 * needs the bounded depgraph workspace in the same caller buffer; use
 * sg_gate_evaluate_size_hint() to size ordinary evaluation buffers. */
#define SG_DIAGNOSTIC_BUF_MIN 8192

/* --- TYPES --- */

typedef enum {
  SG_OK = 0,
  /* The source is valid but blank: whitespace, comments and escaped line
   * endings only, so it has no command to evaluate. This is not an error. */
  SG_BLANK = 1,
  SG_ERR_INVALID = -1,
  SG_ERR_MEMORY = -2,
  SG_ERR_PARSE = -3,
  SG_ERR_TRUNC = -4,
  SG_ERR_IO = -5,
  SG_ERR_EXPAND = -6,
  /* The dependency graph cannot describe every requirement for running the
   * source safely (SHELL_DEP_EUNMODELED). The verdict is SG_VERDICT_REJECT. */
  SG_ERR_UNMODELED = -7,
} sg_error_t;

/* Outcomes. A policy is installed with one of the policy outcomes:
 *   ALLOW, AUDIT, DISCOURAGE, REVIEW, NEEDS_REASON, DENY, DENY_ESCALATE.
 * The gate itself also produces REJECT (the source cannot be evaluated),
 * UNDETERMINED (no policy matched, or evaluation could not complete). The
 * intended meanings, which the application carries out:
 *   AUDIT           permitted; the application records the command.
 *   DISCOURAGE      a weak allow: advise the agent not to run it. It is not a
 *                   denial, and the agent may proceed if it persists.
 *   REVIEW          a reviewer decides.
 *   NEEDS_REASON    denied until the reason to run it has been explained and
 *                   audited.
 *   DENY            denied.
 *   DENY_ESCALATE   harder than DENY: stop the agent and escalate to its
 *                   parent agent or the user.
 * The library gives an outcome no behavior beyond its place in the order
 * below.
 *
 * A gate gives each subcommand one result per output (see OUTPUTS AND
 * OVERRIDES); a gate that declares none has one output, the most restrictive
 * outcome among the policies the subcommand matched. A subcommand's scalar
 * verdict is the most restrictive of its outputs, and a command's output is
 * its most restrictive subcommand's, with the scalar again the most restrictive
 * output. From most to least restrictive:
 *   REJECT, DENY_ESCALATE, DENY, NEEDS_REASON, REVIEW, UNDETERMINED,
 *   DISCOURAGE, AUDIT, ALLOW.
 * ALLOW, AUDIT and DISCOURAGE are the permitting outcomes: none of them is a
 * denial, and a command whose subcommands all permit is itself permitted.
 * The policies that matched stay visible through
 * sg_subcommand_result_t.matched_policies, and the diagnostic of a discouraged
 * subcommand through its reject_reason.
 *
 * A verdict is what the policies decided. What must hold for the input to run
 * as analyzed is separate: the `requirements` of a result, which Shellsplit
 * states and the gate passes on unchanged. A verdict never absorbs them. */
typedef enum {
  SG_VERDICT_ALLOW = 0,
  SG_VERDICT_DENY = 1,
  SG_VERDICT_REJECT = 2,
  SG_VERDICT_UNDETERMINED = 3,
  SG_VERDICT_REVIEW = 4,
  SG_VERDICT_AUDIT = 5,
  SG_VERDICT_NEEDS_REASON = 6,
  SG_VERDICT_DISCOURAGE = 7,
  SG_VERDICT_DENY_ESCALATE = 8,
} sg_verdict_t;

typedef enum {
  SG_EFFECT_EDITOR_SCOPE_CURRENT = 0,
  SG_EFFECT_EDITOR_SCOPE_CHILD,
  SG_EFFECT_EDITOR_SCOPE_ALL,
} sg_effect_editor_scope_t;

/* Effect policies match represented graph occurrences, not arbitrary utility
 * semantics. FILE_READ is a modeled file-to-owner byte route. FILE_OUTPUT
 * includes output routes and output opens even if later replaced. NONAPPEND
 * excludes append, but does not assert O_TRUNC (e.g. a read/write open).
 * PIPE binds a direct graph pipe edge, not transitive reachability. */
typedef enum {
  SG_EFFECT_NONE = 0, /* An absent second clause; never a first clause. */
  SG_EFFECT_FILE_READ,
  SG_EFFECT_FILE_OUTPUT,
  SG_EFFECT_FILE_OUTPUT_NONAPPEND,
  SG_EFFECT_PIPE,
  /* Roles declared by policy, not observed network or filesystem effects.
   * Each requires an operand model. The same utility can have multiple
   * supported forms; the library does not assign roles to any utility.
   * Optional path selects an exact lexical target, a protected tree or its
   * outside via file_path_match. Parent components do not establish which
   * side of a tree boundary the requested operand may name. */
  SG_EFFECT_REQUEST_BODY_FILE,
  SG_EFFECT_PERMISSION_TARGET,
  /* COMMAND is a represented simple invocation. ASYNC_COMMAND tests the
   * retained background marker of a CMD (including inherited async scope).
   * Lexical CMD nodes may be retained even in an unreachable branch.
   * Neither kind asserts runtime reachability or process lifetime. */
  SG_EFFECT_COMMAND,
  SG_EFFECT_ASYNC_COMMAND,
  /* Compare the command's known absolute lexical CWD to path, exactly.
   * An unknown or relative initial CWD is unknown, not a mismatch. */
  SG_EFFECT_CWD_IS,
  SG_EFFECT_CWD_IS_NOT,
  /* A numeric auxiliary slot in the modeled launch carries the exact
   * lexical FILE path. Set auxiliary_open_modes to narrow the original
   * redirect modes or auxiliary_descriptor to select one slot. LACKS is its
   * negation within fd 3–9, not a claim about all runtime descriptors. Use
   * REQUIRE with LACKS to restrict on both a proven handoff and unavailable
   * proof. For retained graphs, enable shell_dep_limits_t.capture_launch_fds.
   * Without coverage the test is unknown; no syscall or byte use is inferred.
   */
  SG_EFFECT_AUX_FD_HAS_FILE,
  SG_EFFECT_AUX_FD_LACKS_FILE,
  /* Explicit assignment of environment_name to a direct external command
   * selected by owner_policy (required). This only matches positive prefix
   * evidence. It does not prove that the name is absent from another
   * launch, nor does it test any value or inherited environment. */
  SG_EFFECT_COMMAND_ENV_PREFIX,
  /* REQUIRE or DENY_IF. For a command selected by owner_policy and the operand
   * model's command, require this exact explicit destination operand.
   * Choose owner_policy to cover all relevant invocation forms, even forms
   * outside the (usually narrower) shape policy that can prove the operand.
   * Candidates that may invoke the modeled command but have no proven
   * destination remain unknown. DENY_IF only matches a witnessed differing
   * value in the admitted operand. No URI parsing, network or config lookup,
   * redirects, runtime endpoint, or executable identity is inferred.
   * Shellsplit's certified flow prunes unreachable invocations when
   * available; otherwise retained command occurrences are considered. */
  SG_EFFECT_COMMAND_DESTINATION_IS,
  /* A declared lexical file operand, not an observed file effect. A
   * restriction may match a selected command naming a protected path.
   * Cleanup clauses either name the same absolute lexical path or both
   * omit it to match each created identity against its own cleanup. The
   * single-file budget omits the path. Each clause requires an owner policy
   * and operand model. */
  SG_EFFECT_COMMAND_FILE_OPERAND,
  /* Positive descriptor routes from the producer's fd 1 or 2 to the
   * selected consumer's fd 0. No claim about other routes or actual
   * byte emission. Like PIPE, these admit an optional peer policy. */
  SG_EFFECT_PIPE_STDOUT_TO_STDIN,
  SG_EFFECT_PIPE_STDERR_TO_STDIN,
  /* A retained route from any inherited descriptor to the selected
   * command's fd 0. This can rule out capability in unattended jobs, but
   * does not claim that the descriptor is a terminal or that bytes are
   * read. Missing evidence is not proof of an explicit input source. */
  SG_EFFECT_INHERITED_STDIN,
  /* REQUIRE only. A selected command must name the configured absolute
   * lexical identity in its declared operand. This checks a requested
   * path, not filesystem containment, archive contents or real I/O. */
  SG_EFFECT_COMMAND_FILE_IS,
  /* Unary REQUIRE or DENY_IF for an exact literal NAME=value in the
   * selected command's rightmost certified explicit prefix. REQUIRE
   * needs that literal; DENY_IF matches only a proven different literal.
   * Missing, appended or opaque values do not prove a mismatch. Neither
   * action inspects inherited values. REQUIRE_PIPE_ENV_LITERAL uses a
   * pair of these clauses on connected endpoints. */
  SG_EFFECT_COMMAND_ENV_LITERAL,
  /* Unary REQUIRE or DENY_IF with an owner policy. An accepted fd-0
   * binding at a selected launch is an explicit pathname, document, pipe,
   * or a modeled null source. Inheritance and no read access do not qualify;
   * missing evidence or mixed qualifying and nonqualifying alternatives is
   * unknown. REQUIRE needs proof; DENY_IF restricts only when all
   * represented routes are disallowed. Conventional aliases may still name
   * inherited input.
   * For retained graphs, enable capture_launch_stdin. This does not resolve
   * filesystem aliases, establish terminal identity, or infer utility behavior.
   */
  SG_EFFECT_COMMAND_STDIN_EXPLICIT,
  /* REQUIRE only. Prove the selected logical argument is in a declared
   * data-bearing form: either an attached value with operand_prefix, or
   * an argument immediately preceded by the exact argument_marker field.
   * The shape policy must certify that this utility form treats that
   * placement as data (not, for example, a marker consumed as an option
   * value). No utility grammar or data provenance is inferred. */
  SG_EFFECT_COMMAND_ARG_IS_DATA,
  /* Unary REQUIRE or DENY_IF. Grade the exact number of final argv fields
   * contributed
   * by one parser command word. The model's argument/from_end identifies
   * that SOURCE word, not a flattened argv index. The shape and owner
   * policies still see the final argv, including when that word disappears.
   * DENY_IF matches only a proved out-of-range count. With literal_fallback,
   * listed fields retain their argv positions; without pathname evidence
   * they contribute anywhere from zero to their full count. Fields that
   * excluded pathname expansion always count. Certified matches count,
   * all-retained results discount listed fields exactly, and mixed
   * results tighten the bounds without identifying individual positions.
   * Optional data_window_marker
   * adds a placement obligation: all contributions from the selected word
   * must start in the admitted data window. Scan from argv[1] with the
   * independent value-option declarations, not from the source word index.
   * If the word erases, its insertion point must still be in the data window.
   * No filesystem query is performed.
   */
  SG_EFFECT_COMMAND_WORD_FIELDS,
  /* Unary REQUIRE or DENY_IF. REQUIRE proves all required umask bits
   * set and all forbidden umask bits clear on every modeled route to a
   * selected launch. DENY_IF matches only a proven selected launch with
   * a particular required bit known clear or forbidden bit known set.
   * Neither determines the requested mode, existing permissions, or
   * external utility behavior.
   */
  SG_EFFECT_COMMAND_UMASK,
  /* Unary REQUIRE or DENY_IF, with the same bit proofs as COMMAND_UMASK
   * at a represented output pathname open before setup. Optional path and
   * setup_file_path_match selects the lexical scope; optional owner_policy
   * narrows command owners. Includes append and an open whose binding is later
   * replaced. Excludes reads, descriptor copies and byte routes with no open. A
   * compound owner has no argv and cannot prove an owner-policy match. No
   * actual creation, filesystem identity or file mode is asserted. For retained
   * graphs request capture_output_opens; byte-only evidence cannot prove
   * a DENY_IF finding or discharge a REQUIRE. */
  SG_EFFECT_FILE_SETUP_UMASK,
  /* Unary REQUIRE or DENY_IF. REQUIRE needs proof of absence for a
   * selected direct invocation; DENY_IF needs proof of presence.
   * An active command-local prefix can prove presence even with an opaque
   * value. Without a prefix, use the modeled incoming export state for a
   * certified external launch. Unknown state or selection does not match
   * DENY_IF. For retained graphs, request capture_launch_env to include
   * inherited facts. No value or downstream process behavior is inferred. With
   * JOIN_OWNER, an optional same-owner COMMAND_OUTPUT_FILE_IN_TREE or
   * COMMAND_OUTPUT_ROUTES clause limits the check to a represented output
   * descriptor and route. A PIPE_STDOUT_TO_STDIN or PIPE_STDERR_TO_STDIN
   * second clause instead selects a represented route to its peer_policy
   * and omits the second owner_policy. The first owner policy defines the
   * producer; this does not claim that it reports or reads the variable.
   */
  SG_EFFECT_COMMAND_ENV_ABSENT,
  /* A nonempty logical argv operand supplies a byte key. The owner
   * policy selects commands; the shape policy certifies how to extract
   * the key. Keys are not filenames and imply no runtime contract. */
  SG_EFFECT_COMMAND_KEY,
  SG_EFFECT_COMMAND_RETRY_KEY = SG_EFFECT_COMMAND_KEY,
  /* Unary REQUIRE or DENY_IF with an owner policy. Check represented
   * post-setup fd-0 binding classes against allowed_stdin_routes. The
   * inherited and no-read classes are opt-in. As for STDIN_EXPLICIT,
   * capture_launch_stdin is required on retained graphs. This checks
   * binding classes, not the file identity, pipe producer, successful
   * launch, or what bytes a utility actually reads. */
  /* JOIN_OWNER can use these fd-0 classes as the same-owner scope of
   * an argv provenance rule. This selects launch bindings, not actual input
   * reads or proof that an inherited fd is a terminal. */
  SG_EFFECT_COMMAND_STDIN_ROUTES,
  /* REQUIRE only. owner_policy selects the consumer; peer_policy selects
   * the producer. Require definite pipe input and a retained direct
   * route from pipe_producer_descriptor (0 defaults to stdout, 1 is stdout,
   * 2 is stderr). Stdout has matching local pipe pairs; stderr needs a
   * retained edge whose consumer has the definite original local pair. A
   * detached, compound, nonstandard or unresolved producer does not
   * prove the prerequisite. For retained graphs, capture_launch_stdin is
   * required. This does not exclude stderr or claim actual byte provenance;
   * use a separate stream-isolation rule when needed. */
  SG_EFFECT_COMMAND_STDIN_PIPE_FROM,
  /* Name profile for REQUIRE_PIPE_ENV_PRECEDENCE (first clause) or
   * REQUIRE_SETTING_WITH_ENV_FALLBACK (second clause). Use one to four
   * distinct variable names, separated by colons when there are several. */
  SG_EFFECT_COMMAND_ENV_PRECEDENCE,
  /* Unary REQUIRE or DENY_IF for a declared file operand. path is a
   * canonical absolute lexical root without parent components. REQUIRE
   * needs an identity equal to that root or a component-wise descendant;
   * DENY_IF matches only a proven outside identity. Identities containing
   * a parent component or having no absolute proof stay unknown.
   * This checks the requested lexical operand, not on-disk containment,
   * filesystem identity, permissions, symlinks or utility behavior. */
  SG_EFFECT_COMMAND_FILE_IN_TREE,
  /* Unary DENY_IF or RESTRICT_ON_MATCH, or a REQUIRE_PRIOR_SUCCESS
   * target, the first clause of REQUIRE_CLEANUP_ATTEMPT, or an output
   * attempt or distinct-target budget subject. A retained output pathname open
   * at a reached descriptor-setup phase, not a byte route or proof that
   * the open actually runs or succeeds. The NONAPPEND form excludes
   * append opens. Source evaluation requests output-open capture; retained
   * callers must request capture_output_opens. A byte-only candidate or
   * uncertified setup is unknown, never a proved finding. An optional
   * path and file_path_match select a lexical scope. DENY_IF and
   * RESTRICT_ON_MATCH may set setup_path_at_open_cwd to select a
   * canonical relative scope at the original open, without rebasing it
   * at a later launch. INPUT_OPEN and OUTPUT_OPEN_TRUNCATE share this. */
  SG_EFFECT_OUTPUT_OPEN,
  SG_EFFECT_OUTPUT_OPEN_NONAPPEND,
  /* A captured pathname setup requesting truncation (> / >| / &>).
   * Neither append nor read-write qualifies. Use DENY_IF for proved
   * matches, or RESTRICT_ON_MATCH to review an uncertain match.
   * May be unary, or join OWNER|FILE to a COMMAND_FILE_OPERAND declared
   * as input by its policy, or to COMMAND_STDIN_FILE_IN_TREE for the
   * selected post-setup stdin file. COMMAND_STDIN_FILE_IN_CWD_TREE can
   * instead scope that stdin path to the invocation's own lexical workspace.
   * COMMAND_AUX_FILE_IN_TREE can select one surviving auxiliary file and
   * optional original open modes; this establishes a capability, not a read.
   * COMMAND_FILE_TAIL instead declares every field of a nonempty logical
   * suffix as input; one proved matching field suffices.
   * The paired form detects a command's own
   * requested truncating setup of that same lexical pathname, before the
   * invocation. Finite stdin alternatives prove disjointness only when
   * no scoped alternative equals the open. With missing capture the
   * review form is UNKNOWN and no
   * proof-only match is made. Neither a successful open nor filesystem
   * identity is established.
   * Prior-return prerequisites can also select this setup, including
   * a proved pipeline result or an exact lexical metadata observation.
   * Appending and read/write setup remain outside that requirement. */
  SG_EFFECT_OUTPUT_OPEN_TRUNCATE,
  /* Unary REQUIRE or DENY_IF with an owner policy. Every modeled
   * launch must keep stdout and stderr on separate write routes (or have
   * no writable binding on one of them). Shared sink is a violation; mixed
   * routes, distinct inherited descriptors, or unavailable capture are
   * unproved. For retained graphs, request capture_launch_output_relation. This
   * is a routing and lexical pathname claim, not a byte, file-identity, or
   * downstream behavior guarantee.
   * DENY_IF restricts only on proved sharing; REQUIRE also restricts
   * when separation cannot be proved. */
  SG_EFFECT_COMMAND_OUTPUTS_SEPARATE,
  /* Unary REQUIRE. A declared logical argv operand must be one exact
   * field of a literal source word, including isolated quote removal and
   * literal escapes. Select the code-bearing (or other protected) operand
   * through the owner and shape policies. A value obtained by variable or
   * command expansion is not certified just because its bytes are known
   * or equal to an allowed literal. Missing, unsupported or unresolved
   * origin is unproved. Use the command policy to restrict the literal's
   * content separately; this does not establish that its contents are safe.
   * Unary DENY_IF instead matches a proved scalar expansion, a certified
   * pathname match, or an exact field from a whole command substitution or
   * arithmetic expansion. Unadmitted and opaque words are not findings. */
  /* With JOIN_OWNER, REQUIRE and DENY_IF can scope the literal operand
   * or suffix check to an observed pipe or output sink. DENY_IF needs
   * both a proved scope match and a proved nonliteral field. A
   * COMMAND_STDIN_PIPE_FROM second clause selects the same invocation
   * and a producer policy; the pipe does not establish argv provenance.
   * COMMAND_STDIN_FILE_IN_TREE, COMMAND_OUTPUT_FILE_IN_TREE, their
   * CWD-relative forms, or COMMAND_OUTPUT_ROUTES scope the requirement to
   * a selected surviving binding of the same owner. CWD scopes anchor the
   * root at invocation; the binding retains its original open location.
   * Request launch stdin or launch output
   * capture for retained graphs. No command reads or emission are inferred. */
  SG_EFFECT_COMMAND_ARG_SOURCE_LITERAL,
  /* Unary REQUIRE or DENY_IF with a declared invocation owner. Check the
   * inclusive inherited soft CPU range [minimum_soft_limit,
   * maximum_cpu_seconds]. REQUIRE needs proof of containment; DENY_IF
   * matches only when the represented bound proves an out-of-range limit.
   * Unknown entry, mixed routes, or opaque changes do not prove a violation.
   * This is not an elapsed-time deadline, process-tree CPU accounting,
   * or an observed OS limit. The same proof grades apply to other inherited
   * soft-limit kinds. */
  SG_EFFECT_COMMAND_CPU_SOFT_LIMIT,
  /* Unary DENY_IF matches a selected exact argv field from a bare simple
   * protected_parameter reference or from one complete word of quoted
   * simple scalar references and literal bytes that uses that name.
   * For a bare reference, each contributed field retains that dependency.
   * REQUIRE additionally refuses unproved origins; a source literal passes.
   * Another scalar name does not prove independence from the protected
   * parameter. With REQUIRE or DENY_IF and JOIN_OWNER, a
   * PIPE_STDOUT_TO_STDIN or PIPE_STDERR_TO_STDIN second clause (consumer
   * peer_policy only) selects the producer on that represented route.
   * The producer shape declares the operand role; no emission is inferred.
   * COMMAND_OUTPUT_FILE_IN_TREE may instead select fd 1 or 2 of the same
   * invocation after successful setup; use the same owner policy on both
   * clauses. Request launch output capture for retained graphs. A replaced
   * setup open does not select this role. Mixed or missing routes remain
   * unproved, and a final binding does not imply emission.
   * Literal affixes
   * and concatenated quotes around direct double-quoted references are
   * admitted when the selected source word contributes a single exact
   * field. Unsupported fragments and other dynamic origins stay unproved.
   * In completed bounded scalar lowering with exact argument evidence, the
   * shared journal can also prove ancestry through ordinary copied fragments
   * in modeled assignments and through exact resolved argument words, even
   * when a plain fragment is unquoted. Default and required expressions
   * contribute only when a known binding selects its value. Recognized
   * identity transforms and slices proved to retain bytes carry that
   * origin. For a whole removal-only word, a nonempty exact result also
   * proves retained bytes. Neither literal affixes nor replacement text
   * suffice for that proof. A consumed exact
   * for-list field inherits from its earlier snapshot, not the current
   * value of its source variable in the loop body. An unmodeled write or
   * origin does not prove independence. No runtime bytes or arbitrary value
   * routes are inferred.
   * Retained graphs request capture_launch_env for export-assignment
   * data origin; absent capture cannot establish that source transfer.
   */
  SG_EFFECT_COMMAND_ARG_NO_PROTECTED_PARAMETER,
  /* Unary REQUIRE. A declared direct invocation shape identifies the first
   * logical field of a helper argv. Apply peer_policy to the exact suffix,
   * including that field as argv[0]. A rejected suffix matches a violation;
   * an unproved shape or missing suffix does not pass. This does not resolve
   * an executable, assert wrapper behavior, launch anything or attribute
   * caller redirects to the declared helper. An optional argument_marker
   * finds the helper after a declared option window starting at argument.
   * As for ARG_TAIL_AFTER_MARKER, a spelling consumed by a value-taking
   * option is not a marker. The offset is measured from argv start. */
  /* With JOIN_OWNER, as second clause of COMMAND_ENV_ABSENT or
   * COMMAND_ENV_EFFECTIVE_LITERAL, the admitted helper suffix is a scope
   * for the wrapper's launch environment. Both clauses use the same
   * owner_policy. An excluded helper is outside scope; an unresolved
   * suffix cannot prove that the wrapper is outside it. This does not
   * infer which environment the helper receives. */
  /* The same scope may narrow a typed inherited soft resource-limit
   * requirement to wrappers with an admitted helper. This is the limit
   * at the wrapper's shell launch, not its later child or process tree. */
  /* Also applies to COMMAND_UMASK on the wrapper's launch. It does not
   * scope an earlier file setup or prove a mask inside the helper. */
  SG_EFFECT_COMMAND_ARGV_TAIL,
  /* Unary REQUIRE or DENY_IF. In the admitted direct argv form, scan from the
   * declared fixed logical argument index to the end. The last field
   * starting with operand_prefix must have the exact setting_value after
   * its prefix. A missing setting or any empty assignment is unproved.
   * The shape policy must certify that matching fields really are
   * last-wins assignments, not data, values of other options or words
   * after an option terminator. No defaults, configuration or external
   * command behavior are inferred. DENY_IF restricts only a proved mismatch;
   * REQUIRE also restricts absent or unresolved settings. The same grades
   * apply to the other declared setting predicates. */
  SG_EFFECT_COMMAND_LAST_SETTING_IS,
  /* Unary REQUIRE. A selected invocation must explicitly request an
   * absolute executable pathname strictly under the canonical lexical root
   * in path. Use the statically selected effective command, including
   * certified command/exec forms; a builtin or relative/bare name is not
   * an absolute executable request. Dynamic heads, opaque wrappers and
   * parent components cannot establish this proof. No PATH resolution,
   * filesystem identity or executable-content verification is implied. */
  SG_EFFECT_COMMAND_EXECUTABLE_REQUEST_IN_TREE,
  /* Unary REQUIRE with a declared invocation owner. Prove an inherited
   * soft open-descriptor limit no higher than maximum_open_descriptors on
   * all modeled routes. This is the inherited limit, not a count of open
   * descriptors, a promise of available slots or an observed OS limit. */
  SG_EFFECT_COMMAND_NOFILE_SOFT_LIMIT,
  /* Unary REQUIRE. In the admitted direct argv form, every logical field
   * from operand_model->argument through the end is a requested root.
   * Require at least one nonempty field and prove each is lexically in path
   * (the canonical absolute policy root, inclusive). The shape policy owns
   * option grammar. A path_window_marker can locate the nonempty suffix
   * after declared value-taking options instead of using a fixed index.
   * Relative targets use the invocation CWD. Unknown paths or parent components
   * do not pass. This does not prove traversal behavior or file containment. */
  SG_EFFECT_COMMAND_PATH_TAIL_IN_TREE,
  /* With either disjoint background output action or as the first clause of
   * REQUIRE_FILE_OPERAND_BELOW_ROOT. The admitted direct shape declares
   * all fields from a fixed logical argument index to the end as file
   * operands, except any path_footer_fields explicitly reserved by this
   * clause. The selected data must contain at least one field. A
   * path_window_marker may locate the suffix, including when its role
   * uses a separately selected root. No operand prefixes, sentinels, or
   * from_end selection. Route budgets may use this selector alone or as
   * the declared role of a combined pathname-open budget. Every supplied
   * path is a separate attempt, but equal lexical identities spend only
   * one distinct-target slot. An unresolved tail or exhaustion of the
   * bounded work allowance cannot establish a passing budget.
   * Normally path-free in route budgets and joins. A unary or binary
   * metadata prerequisite may instead select one exact lexical member;
   * other suffix paths are outside that single prerequisite's scope. */
  SG_EFFECT_COMMAND_FILE_TAIL,
  /* Unary REQUIRE. Prove an inherited soft process-limit value no higher
   * than maximum_processes. This is a configured numeric bound, not a count
   * of running processes or a result from the live kernel. */
  SG_EFFECT_COMMAND_NPROC_SOFT_LIMIT,
  /* Unary REQUIRE or DENY_IF. Grade a nonempty ASCII decimal operand
   * against [minimum_decimal, maximum_decimal], inclusive. DENY_IF
   * needs a proved out-of-range decimal, not a syntax or shape miss.
   * Leading zeroes are allowed. Signs, suffixes, and missing or unresolved
   * values are unproved. The operand model may strip a declared prefix.
   * Units and interpretation belong to the policy, not the evaluator. */
  SG_EFFECT_COMMAND_DECIMAL_IN_RANGE,
  /* Unary REQUIRE or DENY_IF. One independently declared operand must
   * exclude forbidden_operand_byte after expansion and prefix removal.
   * For example, scope the rule to an encoder's raw record form rather
   * than assuming its escaping behavior. This checks represented operand
   * bytes, not source spelling or bytes emitted at runtime. */
  SG_EFFECT_COMMAND_ARG_NO_BYTE,
  /* Unary REQUIRE or DENY_IF. Exact decoded bytes of one declared operand,
   * excluding its authored prefix, must fit the inclusive byte interval.
   * Empty is a real length; missing or opaque is not zero. Neither UTF-8
   * code points nor the shell's locale-sensitive \${#value} are consulted. */
  SG_EFFECT_COMMAND_ARG_BYTE_COUNT,
  /* Unary REQUIRE. A selected launch needs an inherited soft virtual memory
   * bound no greater than maximum_virtual_memory_kib on all modeled routes.
   * Units are KiB under the fixed Bash contract. */
  SG_EFFECT_COMMAND_AS_SOFT_LIMIT,
  /* Unary REQUIRE. A selected launch needs an inherited soft stack size
   * bound no greater than maximum_stack_kib on all modeled routes.
   * Units are KiB under the fixed Bash contract. */
  SG_EFFECT_COMMAND_STACK_SOFT_LIMIT,
  /* Unary REQUIRE. A selected launch needs an inherited soft data segment
   * bound no greater than maximum_data_segment_kib on all modeled routes.
   * Units are KiB under the fixed Bash contract. */
  SG_EFFECT_COMMAND_DATA_SOFT_LIMIT,
  /* Unary REQUIRE. A selected launch needs an inherited soft core-file size
   * bound no greater than maximum_core_file_kib on all modeled routes.
   * Units are KiB under the fixed Bash contract. */
  SG_EFFECT_COMMAND_CORE_SOFT_LIMIT,
  /* Unary REQUIRE. A selected launch needs an inherited soft file size
   * bound no greater than maximum_file_size_kib on all modeled routes.
   * Units are KiB under the fixed Bash contract. */
  SG_EFFECT_COMMAND_FSIZE_SOFT_LIMIT,
  /* Unary REQUIRE or DENY_IF: compare NAME=value against the modeled
   * launch environment. A command-local assignment overrides inherited
   * state even when its value is unknown. A proved absent name does not
   * meet this requirement; only certified external launches inherit facts.
   * Like ENV_LITERAL, the policy value may be empty.
   * With JOIN_OWNER, an optional second PIPE_STDOUT_TO_STDIN or
   * PIPE_STDERR_TO_STDIN filters the producer of a represented direct pipe.
   * Leave the pipe clause's owner_policy unset and optionally select the
   * receiver with peer_policy. The same producer scope applies to prefix-only
   * literal and effective precedence checks; an output path is not a pipe.
   * For checks at the receiving launch, use COMMAND_STDIN_PIPE_FROM instead,
   * sharing the first clause's owner_policy and selecting the producer with
   * peer_policy. The same incoming scope can test environment absence. */
  SG_EFFECT_COMMAND_ENV_EFFECTIVE_LITERAL,
  /* Unary REQUIRE or DENY_IF. environment_precedence encodes one to four
   * distinct colon-separated names, then '=' and a nonempty exact value.
   * Check the highest-priority nonempty known launch value. Proven absent
   * and literal empty settings fall through; an unknown setting or no
   * selected setting leaves the requirement unproved. Local assignments
   * shadow inherited facts. Retained graphs need capture_launch_env for
   * inherited facts; this is a declared convention, not a utility model. */
  SG_EFFECT_COMMAND_ENV_EFFECTIVE_PRECEDENCE,
  /* Like ARG_SOURCE_LITERAL, for every contributed logical field from
   * the model's fixed argument index through argv's end. The suffix must
   * be nonempty. The admitted shape declares the suffix's role. */
  SG_EFFECT_COMMAND_ARG_TAIL_SOURCE_LITERAL,
  /* Like ARG_NO_PROTECTED_PARAMETER, over a nonempty logical argv suffix.
   * Any proved reference violates the requirement; an unknown word does
   * not hide another word's proof. Erased words contribute no fields.
   * With a pipe owner join, the shape declares the suffix relevant to
   * that route. STDIN_PIPE_FROM selects a receiver by its declared producer
   * and descriptor lane. The same bounded scalar copy proof applies. */
  SG_EFFECT_COMMAND_ARG_TAIL_NO_PROTECTED_PARAMETER,
  /* Like EXECUTABLE_REQUEST_IN_TREE, also accept an explicit relative
   * pathname (which must contain '/') against a proved absolute invocation
   * CWD. A bare PATH search, parent components, unknown CWD or an unresolved
   * effective command cannot establish lexical containment. */
  SG_EFFECT_COMMAND_EXPLICIT_EXECUTABLE_PATH_IN_TREE,
  /* Compare the proved absolute invocation CWD with a canonical lexical
   * tree, including its root. Unknown CWD or unresolved parent components
   * do not establish a match. No filesystem identity is implied. */
  SG_EFFECT_CWD_IN_TREE,
  /* Proven complement of CWD_IN_TREE. Unknown remains unknown; DENY_IF
   * can distinguish a proved escape from incomplete analysis. */
  SG_EFFECT_CWD_OUTSIDE_TREE,
  /* Unary REQUIRE or DENY_IF. environment_assignment encodes a declared
   * path-list NAME=canonical-absolute-root. By default, every colon-separated
   * entry of the effective launch value must be an explicit, canonical absolute
   * directory spelling in that lexical tree, including the root. Reject
   * empty entries; no implicit launch CWD, executable identity or command
   * lookup behavior is inferred. An opaque local assignment still shadows
   * inheritance. The policy author owns the meaning of the named variable.
   * For a fixed-root list, workspace_root_precedence selects
   * environment_precedence as NAME:NAME=roots. The first present
   * value supplies the whole list; empty or malformed values do not fall
   * through, and an opaque higher-priority winner stays unknown.
   * Path-list requirements can scope the wrapper's launch environment to an
   * independently admitted helper or a retained direct pipe endpoint with
   * JOIN_OWNER. The check is not a claim about a child's later environment. */
  SG_EFFECT_COMMAND_ENV_PATH_LIST_IN_TREE,
  /* Unary REQUIRE or DENY_IF, or the explicit half of a
   * setting-with-environment fallback. In the admitted shape, the last
   * selected marker wins. The operand model supplies distinct
   * accepting_marker and rejecting_marker fields. Only their proved absence
   * permits an environment fallback; setting_value then names the required
   * logical fallback bytes. Declared short clusters admit single-letter
   * markers before a value-taking member; otherwise match whole argv fields.
   * The shape owns option positions and delimiters. */
  SG_EFFECT_COMMAND_LAST_MARKER_IS,
  /* Unary REQUIRE or DENY_IF, or explicit half of a setting-with-environment
   * fallback. In the admitted shape, an exact setting_option argv word
   * owns the following nonempty field. The last owned value must equal
   * setting_value. A consumed word is data even if it equals the option.
   * Incomplete or ambiguous representations cannot select a fallback. */
  SG_EFFECT_COMMAND_LAST_OPTION_VALUE_IS,
  /* Unary REQUIRE or DENY_IF. Like LAST_SETTING_IS, but setting_value contains
   * one to eight nonempty, length-framed allowed values (netstrings).
   * Only the last explicit assignment is compared against the set.
   * Missing, empty or ambiguous assignments cannot discharge the rule. */
  SG_EFFECT_COMMAND_LAST_SETTING_IN_SET,
  /* Unary REQUIRE or DENY_IF. In the admitted direct argv shape, no exact field
   * from operand_model->argument through the end may equal the declared
   * operand_prefix marker. With declared short clusters a single-letter
   * marker is also forbidden before a value-taking member. The shape owns
   * option-versus-data roles. A proved empty suffix passes; an inexact
   * frame or shape miss does not. */
  SG_EFFECT_COMMAND_MARKER_ABSENT,
  /* A represented fd-2 byte route to a lexical file, not a setup open.
   * Scope by exact lexical path, tree or bounded root union, including
   * the complementary tree scopes. setup_path_at_open_cwd uses the
   * represented file's original directory, not the later emitting command.
   * path_open_modes may select original write-open modes on that same
   * route; it does not behave as an independent test of the launch fd.
   * In a protected-parameter REQUIRE with JOIN_OWNER, select diagnostic
   * routes of the same owner without assuming any bytes are emitted.
   * A setup failure can retain a diagnostic byte route to an earlier
   * binding even when the successful launch would replace it. */
  SG_EFFECT_STDERR_FILE_ROUTE,
  /* Unary REQUIRE or DENY_IF as for COMMAND_FILE_IN_TREE, but take
   * the root from the same invocation's modeled CWD. Omit path. The
   * root must be known, absolute and canonical; the declared operand
   * must have a lexical identity with no unresolved parent component.
   * Equality with the root counts as inside. No runtime aliases or
   * proof that the utility stays in the working directory is implied. */
  SG_EFFECT_COMMAND_FILE_IN_CWD_TREE,
  /* Unary REQUIRE or DENY_IF. Require the exact explicit lexical
   * executable request in path, not every request in a directory.
   * A slash-bearing relative request can use a proved absolute CWD.
   * Bare lookup, builtin-only dispatch and directory spellings are
   * proved not to make this request; unresolved operands are unknown.
   * This neither resolves PATH nor verifies executable identity. */
  SG_EFFECT_COMMAND_EXPLICIT_EXECUTABLE_PATH_IS,
  /* A represented fd-2 output route to any inherited descriptor,
   * including redirected stderr on inherited stdout. No path, owner
   * requirement beyond the optional ordinary selector, or peer policy.
   * For protected-parameter REQUIRE with JOIN_OWNER this scopes the
   * diagnostic check to inherited sinks. No claim about logging or
   * the eventual destination of that descriptor. */
  SG_EFFECT_STDERR_INHERITED_ROUTE,
  /* Unary REQUIRE. In the admitted invocation shape, the exact marker
   * immediately before the declared fixed logical tail must introduce
   * all remaining fields as data. The tail has at least one field;
   * an expansion may contribute several. The policy author certifies
   * the marker is not an option value or a marker-shaped data field. */
  SG_EFFECT_COMMAND_ARG_TAIL_IS_DATA,
  /* Like COMMAND_PATH_TAIL_IN_TREE using the invocation's own
   * canonical absolute CWD as the root. Omit path. REQUIRE needs
   * proof for every requested target; DENY_IF finds only a proved
   * member outside the root. The suffix must be nonempty and its
   * shape policy must certify all the fields as requested paths. */
  SG_EFFECT_COMMAND_PATH_TAIL_IN_CWD_TREE,
  /* Unary REQUIRE or DENY_IF. Select the same effective, highest-priority
   * nonempty known value as ENV_EFFECTIVE_PRECEDENCE, but represent the
   * allowed values after '=' as one to eight nonempty netstrings. A missing
   * or unresolved winner does not prove a mismatch.
   * A modeled branch can supply different accepted values. Absence and
   * an empty value may fall through to the next name; opaque choices do
   * not pass. This does not infer correlations among different names. */
  SG_EFFECT_COMMAND_ENV_EFFECTIVE_PRECEDENCE_IN_SET,
  /* Unary DENY_IF or RESTRICT_ON_MATCH, or a target of
   * REQUIRE_PRIOR_SUCCESS, FRESH_FILE_CAPTURED, CLEANUP_ATTEMPT or a
   * file target/attempt budget. An input-capable
   * pathname open
   * at a reached setup phase, including an open whose binding is later
   * replaced; not a claim that data was read. Optional path and
   * file_path_match select a lexical scope. Retained graphs need
   * capture_input_opens. A compound owner cannot prove an argv match. */
  SG_EFFECT_INPUT_OPEN,
  /* Unary REQUIRE or DENY_IF, or the input side of an OUTPUT_OPEN_TRUNCATE
   * join. REQUIRE needs every possible post-setup binding to name a file
   * under path (including the root). DENY_IF restricts only when the file
   * binding is certain and every represented alternative is outside.
   * A non-file, opaque or mixed binding does not prove a violation.
   * Request capture_launch_stdin on
   * retained graphs. This does not resolve filesystem aliases.
   * For file-target or attempt budgets, each matching final binding counts
   * at invocation, per concrete lexical key inside the configured tree.
   * This is separate from budgeting pathname open attempts. */
  SG_EFFECT_COMMAND_STDIN_FILE_IN_TREE,
  /* Unary REQUIRE or DENY_IF. Compare the retained fd-0 file bindings with one
   * policy-declared file operand. The shape identifies that operand;
   * both identities use their own represented CWD. Omit path, and
   * request capture_launch_stdin on retained graphs. An unknown binding,
   * shape, or lexical identity does not pass. This does not claim that
   * the invocation reads the operand or the descriptor. */
  SG_EFFECT_COMMAND_STDIN_FILE_IS_OPERAND,
  /* Unary REQUIRE or DENY_IF. At a represented output pathname open,
   * test the inherited file-size soft bound against the inclusive interval
   * [minimum_setup_file_size_kib, maximum_file_size_kib]. Optional path and
   * setup_file_path_match selects the lexical scope; owner_policy selects the
   * setup owner. The owner's own ulimit cannot discharge setup. DENY_IF
   * observes only a proved disjoint interval. On retained graphs, request
   * capture_output_opens; this is not the actual file size. */
  SG_EFFECT_FILE_SETUP_FSIZE_SOFT_LIMIT,
  /* The auxiliary FD predicates over a canonical absolute lexical tree,
   * not one exact file. A known matching binding is a witness even if
   * another slot is unresolved. To require the absence of all matches,
   * use LACKS with REQUIRE; unresolved slots cannot establish absence. */
  SG_EFFECT_AUX_FD_HAS_FILE_IN_TREE,
  SG_EFFECT_AUX_FD_LACKS_FILE_IN_TREE,
  /* Unary REQUIRE or DENY_IF. Grade the lexical tree of path for the
   * surviving write binding on output_descriptor 1 or 2 as for
   * COMMAND_STDIN_FILE_IN_TREE. A setup open alone is not a write binding.
   * Request capture_launch_output_files on a retained graph. No output,
   * runtime file identity, or containment through symlinks is established.
   * For file-target or attempt budgets, count matching final bindings at
   * invocation, keyed by lexical pathname as for the stdin selector. */
  SG_EFFECT_COMMAND_OUTPUT_FILE_IN_TREE,
  /* Unary REQUIRE, or explicit half of a setting-with-environment
   * fallback. In the admitted shape, both an exact setting_option followed
   * by a nonempty value and setting_option=value update the same setting.
   * Last occurrence wins across both spellings. A separate value is data
   * even when it resembles either form. An incomplete explicit occurrence
   * cannot fall through. setting_value holds one to eight nonempty
   * netstrings; declare the full option grammar in shape_policy. */
  SG_EFFECT_COMMAND_LAST_OPTION_IN_SET,
  /* First clause for a file target or attempt budget, same-key prior
   * return, or cleanup obligation. Include both
   * captured input and output pathname setups in the same lexical scope,
   * counting a read-write redirect once. Configure an exact path, tree,
   * absolute root union, their tree complements, or no path. Optional
   * declared operands join by JOIN_FILE as for directional budgets; a
   * total counts one qualifying occurrence across alternative CWDs.
   * Retained graphs need the directions selected by path_open_modes.
   * A final stdin/output file-in-tree role may also join by JOIN_FILE.
   * Each matching launch binding counts at invocation as a separate
   * attempt, regardless of which open supplied it. Mode filters still
   * apply only to the pathname-open phase. */
  SG_EFFECT_PATHNAME_OPEN_BUDGET,
  /* Unary REQUIRE or DENY_IF. One declared file operand is the workspace
   * root: require the invocation's lexical CWD to be in that tree, including
   * equality. Omit path. A proved outside CWD matches DENY_IF; an unresolved
   * root/working directory or parent components do not prove a mismatch.
   * This neither resolves filesystem identity nor constrains a utility's
   * later working directory. */
  SG_EFFECT_COMMAND_CWD_IN_OPERAND_TREE,
  /* Unary REQUIRE or DENY_IF. Compare stdout or stderr's retained final write
   * documents with a policy-declared file operand. Select fd 1 or 2, omit path,
   * and request capture_launch_output_files on a retained graph. All retained
   * alternatives must agree to prove equality or inequality. A setup open,
   * an uncertain binding or lexical identity, and a non-file sink cannot
   * discharge this requirement. This does not claim that bytes are written. An
   * optional required_output_file_modes mask also checks the surviving original
   * TRUNCATE, APPEND or READ_WRITE mode; a replaced open does not satisfy it.
   */
  /* A source-provenance rule with JOIN_OWNER can use this or
   * STDIN_FILE_IS_OPERAND/AUX_FD_FILE_IS_OPERAND as a positive scope on the
   * same owner. The shape and matching lexical binding must be established
   * independently from the first clause's provenance observation. */
  SG_EFFECT_COMMAND_OUTPUT_FILE_IS_OPERAND,
  /* Unary REQUIRE. The selected fd 1 or 2 must be supplied by an
   * append-mode pathname redirect on every modeled alternative. The
   * filenames may differ unless an optional exact lexical path limits
   * the destination. This checks the surviving launch binding, not other
   * opens of the path, actual writes, or runtime file identity. Request
   * capture_launch_output_files on a retained graph. */
  SG_EFFECT_COMMAND_OUTPUT_APPEND,
  /* Unary REQUIRE or DENY_IF. For a selected launch, forbid the same
   * represented lexical file on fd 0 and output_descriptor (1 or 2),
   * including append and read-write output. An optional path limits
   * same-file conflicts to that lexical tree, absolute by default or
   * relative to the invocation with scope_path_at_command_cwd. Request both
   * launch stdin and launch output files on retained graphs. Captured
   * input/output opens enable a shared directory-lane proof when both
   * bindings came from this launch's setup. A known absence of a file
   * on either side suffices; independent alternatives must be disjoint
   * across both sets. Unresolved pairs do
   * not prove disjointness. This is separate
   * from checking pathname opens and does not resolve runtime aliases.
   * DENY_IF requires a proved lexical match; REQUIRE needs proof of
   * disjointness. */
  SG_EFFECT_COMMAND_STDIN_OUTPUT_FILES_DISTINCT,
  /* Unary REQUIRE or DENY_IF. At a selected external launch, the effective
   * value of environment_name must name a canonical absolute lexical root
   * containing its CWD. A local assignment supersedes inherited export.
   * Known absence or invalid spelling does not supply a workspace. Unknown
   * export or CWD cannot prove compliance or a mismatch. For retained
   * graphs, request capture_launch_env. Does not resolve filesystem aliases
   * or prove that the utility respects this setting. */
  SG_EFFECT_COMMAND_CWD_IN_ENV_TREE,
  /* Unary REQUIRE or DENY_IF. One policy-declared file operand must be
   * inside the canonical lexical root named by environment_name at this
   * launch. Resolve the operand's relative path using its represented CWD.
   * Capture inherited launch environment on retained graphs. Unknown roots
   * or operands cannot prove containment; no runtime identity is inferred. */
  SG_EFFECT_COMMAND_FILE_IN_ENV_TREE,
  /* Same workspace root, for the represented final file binding of fd 1
   * or 2 rather than an argv operand. Also request capture_launch_output_files
   * on retained graphs. Compare all bounded pathname alternatives when
   * a common target is unavailable. This does not observe bytes or
   * other setup opens. */
  SG_EFFECT_COMMAND_OUTPUT_FILE_IN_ENV_TREE,
  /* Same effective workspace contract for the represented fd-0 read
   * binding. Request launch environment and stdin capture on a retained
   * graph. A complete bounded set of file alternatives suffices if each
   * path is inside every possible declared root. Unresolved or correlated
   * alternatives without a universal proof do not pass. */
  SG_EFFECT_COMMAND_STDIN_FILE_IN_ENV_TREE,
  /* Unary REQUIRE or DENY_IF. Every element of a declared nonempty
   * filename suffix must be inside the launch root named by environment_name.
   * Select the same fixed or marker-located suffix as COMMAND_FILE_TAIL. For
   * retained graphs, request capture_launch_env. The comparison is lexical; it
   * does not resolve traversal or other utility behavior. */
  SG_EFFECT_COMMAND_FILE_TAIL_IN_ENV_TREE,
  /* Unary REQUIRE or DENY_IF. Grade the post-setup routes for fd 1 or
   * 2 against allowed_output_routes, a nonzero subset of
   * SHELL_DEP_LAUNCH_WRITE_EXPLICIT | SHELL_DEP_LAUNCH_WRITE_INHERITED.
   * Inheritance is opt-in and does not establish a terminal, file, or other
   * identity at the inherited boundary. REQUIRE needs proof; DENY_IF
   * restricts only when all represented routes are disallowed.
   * Request capture_launch_output_files on retained graphs. A pipe
   * classification is not proof of a consumer, or of any bytes sent. When
   * joined by owner to a protected parameter clause, the matched final route
   * class selects the observation. It does not assert any emitted bytes or
   * identify the destination. */
  SG_EFFECT_COMMAND_OUTPUT_ROUTES,
  /* Unary REQUIRE or DENY_IF. Use the invocation's canonical absolute lexical
   * working directory as the root for fd 0 or the selected output_descriptor
   * (1 or 2), with no literal path. Every retained alternative must name a
   * file inside that root. An inherited pathname retains its original
   * setup CWD, even after a later cd. Request the corresponding launch
   * capture; this is not runtime filesystem containment. DENY_IF only
   * rejects proved outside-tree bindings and does not require a file.
   * REQUIRE rejects both missing file evidence and unknown containment.
   * May also replace the corresponding fixed-tree binding role in a
   * same-path route rule. A reached non-file or provably outside binding
   * supplies no lexical key; an uncertain selected binding is unproved. */
  SG_EFFECT_COMMAND_STDIN_FILE_IN_CWD_TREE,
  SG_EFFECT_COMMAND_OUTPUT_FILE_IN_CWD_TREE,
  /* Select a background simple-command class via owner_policy and limit
   * its captured pathname census to path, using file_path_match. A
   * tree-union mode selects one to eight framed absolute roots. The
   * scope can select one or both valid roles of a captured background
   * disjointness requirement; outside-scope opens are not compared.
   * If selecting an original descriptor explicitly, path may be omitted. */
  /* A relative tree union frames each root relative to the original
   * open directory; a later launch directory never supplies its anchor. */
  SG_EFFECT_BACKGROUND_OPEN_IN_SCOPE,
  /* Unary REQUIRE or DENY_IF at a certified operand-free Bash export
   * listing (export, declare -x, or typeset -x) selected by owner_policy.
   * Require that environment_name be absent from the inherited export state. A
   * temporary prefix is not itself an inherited export. REQUIRE restricts an
   * unresolved state; DENY_IF needs proved presence. With JOIN_OWNER, an
   * optional COMMAND_OUTPUT_FILE_IN_TREE or COMMAND_OUTPUT_ROUTES second clause
   * on fd 1 and the same owner policy selects the listing's surviving output
   * boundary. A route set does not establish a specific recipient. Replaced
   * setup opens do not qualify. No assertion about emitted bytes,
   * filesystem aliases, or other forms of environment reporting. */
  SG_EFFECT_EXPORT_REPORT_ENV_ABSENT,
  /* Second clause of a layered declared setting only. The profile is
   * NAME:NAME=literal-default. A terminal '=' declares an empty default.
   * The authored default participates only when every higher setting on
   * that alternative is proved absent
   * or empty. No executable config or runtime defaults are inferred. */
  SG_EFFECT_COMMAND_ENV_PRECEDENCE_DEFAULT,
  /* As ENV_PATH_LIST_IN_TREE, but NAME= is followed by one to eight
   * canonical roots framed as netstrings. Every entry needs membership
   * in at least one approved tree. For either fixed-root path-list kind,
   * relative_environment_root also admits explicit canonical relative
   * entries (including dot), under each represented invocation CWD.
   * path_tail_common_root requires one approved tree per possible list.
   * Both fixed-root kinds support path_tail_strict and depth bounds.
   * Empty list entries never qualify. This checks directory requests,
   * not executable search, symlinks, or existence. */
  SG_EFFECT_COMMAND_ENV_PATH_LIST_IN_TREES,
  /* Unary REQUIRE or DENY_IF. Grade an explicit absolute or CWD-relative
   * executable request against the effective canonical absolute root
   * named by environment_name. The request must be strictly below that
   * root. Capture launch env on retained graphs. A bare name is not an
   * explicit path, and no executable lookup or identity is inferred. */
  SG_EFFECT_COMMAND_EXECUTABLE_REQUEST_IN_ENV_TREE,
  /* Like LAST_OPTION_IN_SET for one declared short option: -xVALUE
   * and -x VALUE supply the same setting. The shape owns positional roles
   * and must exclude flag bundles whose other meaning competes with this
   * attached spelling. No utility grammar is guessed. */
  SG_EFFECT_COMMAND_LAST_SHORT_OPTION_IN_SET,
  /* Layered setting fallback in NAME:NAME[:NAME...] order. Unlike
   * ENV_PRECEDENCE, a present empty value wins and is compared in its own
   * right. Only proved absence skips a name; opaque values remain unknown. */
  SG_EFFECT_COMMAND_ENV_PRECEDENCE_KEEP_EMPTY,
  /* Unary REQUIRE or DENY_IF. Start the authored option window at a
   * fixed logical argument index. Its first exact argument_marker must
   * be the delimiter and have at least one following data field.
   * Optional setting_option and setting_short_alias name a declared
   * value-taking option. Its separate value is skipped even if it equals
   * the marker; attached values occupy only their own field. The shape
   * must certify all other options and data spellings in this window. */
  SG_EFFECT_COMMAND_ARG_TAIL_AFTER_MARKER,
  /* Unary REQUIRE or DENY_IF for the last declared option in an admitted
   * direct invocation. Both --option VALUE and --option=VALUE are allowed.
   * A primary one-letter short option instead admits -x VALUE and -xVALUE
   * without declaring a long name or short alias. The admitted shape owns
   * option clustering and placement. Check exact decimal bytes against the
   * inclusive bounds, not a guessed tool default, and do not treat a consumed
   * value as another option. May select a declared environment/default fallback
   * when no explicit option is present. The same interval grades that value. */
  SG_EFFECT_COMMAND_LAST_OPTION_DECIMAL_RANGE,
  /* Unary REQUIRE or DENY_IF: all selected surviving auxiliary pathname
   * capabilities must be in path, or in the invocation's proved canonical
   * CWD when path is omitted. Descriptor/open-mode selectors work as for
   * AUX_FD_LACKS_FILE_IN_TREE. No selected file is acceptable, a proved
   * outside pathname violates, and an unresolved selected slot is unknown.
   * Retained graphs need capture_launch_fds. No actual read or filesystem
   * containment is inferred. */
  SG_EFFECT_AUX_FD_FILES_IN_TREE,
  /* Unary REQUIRE or DENY_IF: inherited Bash -l soft limit in KiB.
   * Like COMMAND_CPU_SOFT_LIMIT, check the inclusive configured interval;
   * this is a bound, not a count of pages actually locked. */
  SG_EFFECT_COMMAND_MEMLOCK_SOFT_LIMIT,
  /* Unary REQUIRE or DENY_IF: no final logical field from the declared fixed
   * index may begin with the supplied nonempty operand_prefix. This supports
   * data positions in shapes without an option terminator. With an explicit
   * argument_marker, begin after that independent delimiter instead; use
   * window_value_options for separate value-taking flags and data_window_offset
   * to skip known leading data fields in that window. A proved empty whole
   * suffix passes, but a missing delimiter does not. Unresolved argv or shape
   * is unknown. The shape owns the utility's actual option grammar. */
  SG_EFFECT_COMMAND_ARG_TAIL_NO_PREFIX,
  /* Unary REQUIRE or DENY_IF: grade the total number of exact fields
   * contributed by all source words from a fixed parser word index onward.
   * Useful for two optional patterns whose combined suffix must not be empty.
   * The command shape sees final argv. By default this counts even retained
   * literal glob spellings. Optional literal_fallback is a netstring set
   * of nonempty possible fallback fields. Count unlisted fields exactly,
   * and use a range for listed fields unless pathname evidence certifies
   * their eligibility or bounds it more tightly. REQUIRE needs containment
   * of the resulting range; DENY_IF needs disjointness. An
   * erased suffix contributes zero. Optional source_spelling is a netstring set
   * of raw source word spellings within the suffix. Count only their
   * contributed fields, so a separate literal or another word cannot satisfy
   * the selected pattern's minimum. With data_window_marker, every selected
   * word's contribution or zero-width insertion point must be in the admitted
   * data window. Unselected words still take their argv positions but cannot
   * satisfy the field count. This does not evaluate patterns. */
  SG_EFFECT_COMMAND_SOURCE_TAIL_FIELDS,
  /* Unary REQUIRE or DENY_IF: a surviving append-only output binding on
   * output_descriptor (1 or 2), with every represented pathname in path.
   * If path is omitted, use the invocation's canonical lexical CWD.
   * REQUIRE needs a file and proves both mode and scope; DENY_IF needs
   * a proved violation. Request capture_launch_output_files. This does
   * not establish runtime file identity or any bytes written. */
  SG_EFFECT_COMMAND_OUTPUT_APPEND_IN_TREE,
  /* Unary REQUIRE or DENY_IF: interpret the exact effective launch value
   * of environment_name as a colon-separated canonical absolute path list.
   * Check each entry against the invocation's own canonical lexical CWD.
   * No empty entries or ambient lookup are inferred. Request capture_launch_env
   * for inherited values. Unknown CWD or unresolved values do not prove
   * containment or escape; the policy does not resolve any executable. */
  SG_EFFECT_COMMAND_ENV_PATH_LIST_IN_CWD_TREE,
  /* Unary launch constraints on the inherited Bash -q soft limit in bytes
   * and the -i soft limit as a pending-signal count. Neither measures used
   * queue space or observed kernel state. */
  SG_EFFECT_COMMAND_MSGQUEUE_SOFT_LIMIT,
  SG_EFFECT_COMMAND_SIGPENDING_SOFT_LIMIT,
  /* PATHNAME_OPEN_BUDGET, scoped to each represented setup owner's lexical
   * working tree. A declared operand joins in its own invocation's lexical
   * working tree; a retained binding keeps the identity of the original
   * open. Omit file_path_match and path for the entire CWD tree, or supply
   * one canonical relative subtree such as "logs/archive". For total path
   * attempts and cleanup/freshness, IN_TREES or OUTSIDE_TREES accepts a
   * netstring list of bounded canonical relative roots. Declared argument tails
   * may deduplicate within each invocation; no shared identity across launches
   * is implied. Unknown CWD cannot prove an event outside the scope. */
  SG_EFFECT_PATHNAME_OPEN_BUDGET_IN_CWD_TREE,
  /* Unary REQUIRE or DENY_IF: count file-bearing slots among the tracked
   * auxiliary descriptors (or the selected slot). A duplicate descriptor
   * counts separately. An optional canonical path scopes the original files
   * to that lexical tree; omit it for every file. Mode filters still apply.
   * Each unresolved slot can contribute at most one possible file. REQUIRE
   * needs the whole count range inside the declared interval; DENY_IF needs
   * a disjoint range. Retained graphs need capture_launch_fds. No claim is
   * made about inherited non-file descriptors, runtime aliases or I/O. */
  SG_EFFECT_AUX_FD_FILE_COUNT,
  /* Unary REQUIRE or DENY_IF: stdout and stderr must not name the same
   * lexical file at the selected launch, even if separately opened.
   * A definitely non-file side discharges this lexical check. Independent
   * path alternatives must agree on every possible pair to produce a
   * definite verdict. Request capture_launch_output_files for retained
   * graphs. This is separate from shell descriptor sharing and does not
   * establish filesystem identity or what either descriptor will emit. An
   * optional path scopes conflicts as for COMMAND_STDIN_OUTPUT_FILES_DISTINCT.
   */
  SG_EFFECT_COMMAND_STDOUT_STDERR_FILES_DISTINCT,
  /* Like ENV_PATH_LIST_IN_CWD_TREE, also accept explicitly spelled CWD
   * (.) or canonical relative entries anchored at that known launch CWD.
   * A leading ./ is permitted. Empty components, repeated separators and
   * parent components still do not pass. This is a declared lexical path
   * list, not executable search, symlink resolution or a utility contract. */
  SG_EFFECT_COMMAND_ENV_WORKSPACE_PATH_LIST,
  /* Unary TOTAL_PATH_ATTEMPTS selector. Count each selected auxiliary file
   * slot at each reached invocation, not the setup opens or actual I/O.
   * Optional lexical path tree, original open modes and one numeric slot
   * filter the same launch evidence as AUX_FD_FILE_COUNT. Unknown slots can
   * contribute at most one possible capability per launch. Request capture
   * on retained graphs for more than this pessimistic bound. */
  SG_EFFECT_AUX_FD_FILE_SLOT,
  /* Separate inherited Bash soft limits: -r is a real-time priority level,
   * -R is real-time execution time in microseconds. Neither attests to
   * successful scheduling, total CPU usage or elapsed wall-clock time. */
  SG_EFFECT_COMMAND_RTPRIO_SOFT_LIMIT,
  SG_EFFECT_COMMAND_RTTIME_SOFT_LIMIT,
  /* Unary REQUIRE or DENY_IF: a selected explicit executable request must
   * be strictly inside at least one root in the effective environment_name
   * colon list. Like EXECUTABLE_REQUEST_IN_ENV_TREE, this does not evaluate
   * PATH, aliases or file identity. Every list entry must be nonempty and
   * canonical; opt in to CWD-relative entries with relative_environment_root.
   * Inherited values require retained launch-environment capture. */
  SG_EFFECT_COMMAND_EXECUTABLE_REQUEST_IN_ENV_PATH_LIST,
  /* Unary REQUIRE or DENY_IF: a policy-declared mode argument is one to
   * four octal digits. Require required_mode_bits and reject bits outside
   * allowed_mode_bits. An optional PERMISSION_TARGET second clause with
   * JOIN_OWNER scopes the check to a distinct named path operand on the
   * same invocation. No utility grammar or actual permissions are inferred. */
  SG_EFFECT_COMMAND_OCTAL_MODE_MASK,
  /* A complete declared argv target suffix for the OCTAL_MODE_MASK
   * requirement. Every member is interpreted as a requested pathname;
   * any in-scope member selects the request. This does not inspect modes
   * on disk, nor follow links or imply a recursive effect.
   * An optional path_window_marker locates targets after declared options,
   * without treating an option value as a permission target. */
  SG_EFFECT_PERMISSION_TARGET_TAIL,
  /* Like FILE_TAIL_IN_ENV_TREE, but each requested field may be inside
   * any of up to eight roots in one effective colon-separated value.
   * Check every field against each complete possible value separately;
   * never combine roots from mutually exclusive launch values. Empty
   * entries are invalid and unproved roots stay unknown. The same
   * relative_environment_root option and lexical-only limits apply. */
  SG_EFFECT_COMMAND_FILE_TAIL_IN_ENV_PATH_LIST,
  /* A single policy-declared file operand must fit a root in every
   * possible complete effective list. The operand model may select a
   * prefixed value; list grammar is identical to FILE_TAIL_IN_ENV_PATH_LIST. */
  SG_EFFECT_COMMAND_FILE_IN_ENV_PATH_LIST,
  /* Restrict the surviving file binding of fd 0 or the selected output fd
   * to the effective root list. An earlier open that no longer supplies the
   * selected fd does not qualify. Only represented lexical paths are tested. */
  SG_EFFECT_COMMAND_STDIN_FILE_IN_ENV_PATH_LIST,
  SG_EFFECT_COMMAND_OUTPUT_FILE_IN_ENV_PATH_LIST,
  /* The proven launch CWD must be at or below a root in every possible
   * complete effective list. This does not resolve a physical directory.
   * Environment workspace rules can scope their subject to a represented
   * direct producer/receiver pipe using an owner join and peer policy. */
  SG_EFFECT_COMMAND_CWD_IN_ENV_PATH_LIST,
  /* Every selected surviving auxiliary pathname capability must fit the
   * complete effective root list. No selected file discharges the check.
   * Select slots and original modes as for AUX_FD_FILES_IN_TREE. Retained
   * graphs need both launch-fd and launch-environment capture. */
  SG_EFFECT_AUX_FD_FILES_IN_ENV_PATH_LIST,
  /* The selected stdout/stderr binding must be a lexical file in the
   * effective root list and must have been opened in append mode. The
   * joined mode and path evidence are graded separately. */
  SG_EFFECT_COMMAND_OUTPUT_APPEND_IN_ENV_PATH_LIST,
  /* Second role of REQUIRE_EQUAL_COMMAND_KEYS. Locate and match the
   * declared helper suffix as for COMMAND_ARGV_TAIL, then select its
   * helper_key_argument (relative to helper argv[0]). The outer key must
   * be before the helper. Either role of a byte-key prior-success,
   * prior-failure or prior-return rule can select this key. The observed
   * phase belongs to the admitted wrapper, not the helper. As the first
   * role of a proof-only command key
   * budget, select the wrapper occurrence by the admitted helper key.
   * Background declared access with JOIN_FILE interprets a selected key
   * as a lexical pathname of the wrapper's declared role. It must be
   * absolute unless helper_file_relative_to_invocation is set. No runtime
   * lock, helper execution or filesystem identity is proved. */
  SG_EFFECT_COMMAND_HELPER_KEY,
  /* Unary REQUIRE. First match the exact declared helper argv via
   * peer_policy. Then inspect every field from helper_path_argument
   * through its end, stripping the optional helper_path_prefix. Require
   * canonical absolute paths in path's lexical tree. This does not use or
   * claim the helper's runtime CWD, or attribute caller redirects to it.
   * helper_window_marker optionally locates helper argv after an exact
   * delimiter not consumed by a policy-declared value-taking option. */
  /* A background declared-access role may also select this helper suffix
   * (or its IN_TREES/OUTSIDE_TREES variant) and compare only included
   * paths. Unary strict-descendant and depth requirements don't apply to
   * those roles. No concurrency or actual file use is established. */
  /* Also a cleanup-attempt witness role for an original captured open or
   * a declared creator pathname. An admitted helper tail selects a lexical
   * key only if every modeled directory lane contains that target.
   * The witness is the wrapper's invocation or selected successful return,
   * not proof that the helper ran or removed a file. Prior-return and
   * captured-input freshness rules may also use this as a verifier or
   * producer role; the observed raw return belongs to the wrapper. A separate
   * invalidator may select a helper tail too: any possible write matters
   * even when the wrapper later returns failure. */
  SG_EFFECT_COMMAND_HELPER_FILE_TAIL_IN_TREE,
  /* The helper file-tree selectors also accept proof-only DENY_IF.
   * A known out-of-scope field violates the policy only after the wrapper,
   * helper and selected target position are established. A different helper,
   * absent field or unproved pathname is not an out-of-scope request. */
  /* The same independently admitted helper and lexical root, but inspect
   * only the declared helper_path_argument. Later helper fields may be
   * non-path data if admitted by peer_policy. In total path-attempt rules,
   * only this single field can contribute at the selected wrapper phase. */
  SG_EFFECT_COMMAND_HELPER_FILE_IN_TREE,
  /* Unary REQUIRE or DENY_IF: prove the admitted helper's helper_value_argument
   * is an exact nonempty decimal in [minimum_decimal, maximum_decimal]. Strip
   * helper_value_prefix if present. If helper_data_marker is set,
   * helper_value_argument starts the helper option scan and the field
   * after the marker is the decimal request. This constrains a request,
   * not runtime enforcement. */
  SG_EFFECT_COMMAND_HELPER_DECIMAL_IN_RANGE,
  /* Unary REQUIRE: the independently admitted helper's argv[0] must be
   * an explicit absolute executable request strictly inside path after
   * normalizing redundant slash and dot components. Parent components stay
   * unknown; a directory-only request cannot qualify. Use a fixed helper
   * offset or helper_window_marker. With launch_root_union,
   * path contains a framed union of absolute canonical roots. With the
   * explicit helper_file_relative_to_invocation contract, a pathname
   * request can instead be anchored at each covered launch directory.
   * This neither resolves the executable nor allows search-only names. */
  SG_EFFECT_COMMAND_HELPER_EXECUTABLE_IN_TREE,
  /* Unary REQUIRE or DENY_IF: no selected auxiliary pathname capability
   * names the same lexical file as fd auxiliary_peer_descriptor (0–2).
   * Auxiliary slot and mode selectors apply. A known non-file side is
   * disjoint. Retained graphs need both relevant launch captures. */
  SG_EFFECT_AUX_FD_STDIO_FILES_DISTINCT,
  /* Unary REQUIRE: the independently admitted helper argv suffix must
   * not include a field derived from the protected Bash parameter.
   * Fixed or marked helper location is certified on the wrapper's exact
   * logical argv. A wrapper-only option value is not part of this suffix.
   * With helper_value_argument nonzero, protect only that exact logical
   * field. Zero checks the entire helper argv, including its head.
   * With helper_data_marker, the nonzero position instead begins the
   * option scan and the first field after that marker is protected.
   * No claim about runtime environment or helper output is implied. */
  /* With JOIN_OWNER, REQUIRE may scope this and the helper data-tail
   * form to an observed pipe or stderr sink. The observed descriptor
   * belongs to the outer invocation; only the declared helper argument
   * is tested, and emission by the helper is not inferred. */
  /* DENY_IF is proof-only: without the admitted helper shape, exact
   * source selection, and witnessed protected origin there is no match.
   * In contrast, REQUIRE can reject an unproved or excluded helper form.
   * JOIN_OWNER may select the same wrapper's observed descriptor route;
   * this neither observes execution of the helper nor proves emission. */
  SG_EFFECT_COMMAND_HELPER_NO_PROTECTED_PARAMETER,
  /* Unary REQUIRE: the independently admitted helper's two path roles
   * must request different canonical files in the same lexical parent.
   * Both requests must be absolute unless the helper declares
   * helper_file_relative_to_invocation. An optional path bounds that parent.
   * With helper_data_marker the source stays fixed and the destination follows
   * the helper's separately declared option window. This proves neither actual
   * file type nor atomic replacement. */
  SG_EFFECT_COMMAND_HELPER_SIBLING_FILES,
  /* Unary REQUIRE: the independently admitted helper's declared target
   * (helper_second_path_argument) must be strictly below its declared
   * root (helper_path_argument). Without the relative invocation CWD
   * contract, both are canonical absolute requests.
   * An optional path also bounds the declared root. No actual traversal
   * or interpretation of runtime links is inferred.
   * The optional enclosing path may use launch_root_union. An optional
   * maximum_path_tail_depth is measured from the selected helper root.
   * In total path-attempt rules the selected target must meet this same
   * declared root constraint to contribute a proved occurrence. */
  SG_EFFECT_COMMAND_HELPER_TARGET_BELOW_ROOT,
  /* Unary REQUIRE or DENY_IF: the selected auxiliary_descriptor must retain a
   * pathname capability matching the command's declared file operand.
   * auxiliary_open_modes may additionally restrict the original mode.
   * Binding identity uses the original open CWD, and the operand uses
   * the invocation CWD. Retained graphs need capture_launch_fds. */
  SG_EFFECT_AUX_FD_FILE_IS_OPERAND,
  /* Unary REQUIRE or DENY_IF: check every exact declared target from
   * helper_second_path_argument to the end of the admitted helper argv.
   * path_footer_fields leaves that many final logical fields to the
   * admitted shape but outside the target suffix. The suffix must still
   * be nonempty and start after helper_path_argument. Every target
   * must be strictly below that one canonical lexical root. An unresolved
   * target cannot discharge REQUIRE. For either helper root/target form
   * DENY_IF reports only a proved conflict with the selected helper or its
   * path constraint at a modeled invocation. Total path-attempt rules
   * can instead count these scoped requests. Background access rules can
   * compare only those scoped targets against another owner’s declared or
   * captured paths. No traversal is simulated. */
  SG_EFFECT_COMMAND_HELPER_TARGET_TAIL_BELOW_ROOT,
  /* Unary REQUIRE or DENY_IF: selected auxiliary pathname capabilities
   * must not alias the selected peer auxiliary fd (3–9). A zero
   * auxiliary_descriptor selects every other tracked auxiliary fd.
   * auxiliary_open_modes filters that side, not the peer. A known non-file
   * side is disjoint. Retained graphs need capture_launch_fds. */
  SG_EFFECT_AUX_FD_PEER_FILES_DISTINCT,
  /* Unary REQUIRE or DENY_IF: the selected output must be a lexical file
   * inside path, or inside the invocation CWD if path is omitted, with an
   * original open mode in required_output_file_modes. This grades the
   * surviving binding, not preceding opens or bytes written. */
  /* A source-provenance rule with JOIN_OWNER can use this as its
   * same-owner output scope. Both the selected lexical path and the
   * original open mode must match; an earlier replaced open is not in scope. */
  SG_EFFECT_COMMAND_OUTPUT_FILE_MODE_IN_TREE,
  /* Unary REQUIRE or DENY_IF: select original output open modes and
   * require the surviving pathname to fit the effective workspace root
   * list. The launch's declared environment precedence applies. */
  SG_EFFECT_COMMAND_OUTPUT_FILE_MODE_IN_ENV_PATH_LIST,
  /* Require an explicit lexical executable request equal to the selected
   * effective environment value. Optional relative forms use the known
   * launch CWD. This compares a request, not the executable actually
   * resolved or run. REQUIRE and proof-only DENY_IF are supported. */
  SG_EFFECT_COMMAND_EXECUTABLE_REQUEST_IS_ENV_PATH,

  /* REQUIRE or DENY_IF: match an effective lexical pathname (not a tree)
   * against one declared operand or the surviving file at fd 0, 1 or 2.
   * Environment value precedence and relative-CWD opt-in apply. Retained
   * binding alternatives must agree; this does not assert file I/O. */
  SG_EFFECT_COMMAND_FILE_IS_ENV_PATH,
  SG_EFFECT_COMMAND_STDIN_FILE_IS_ENV_PATH,
  SG_EFFECT_COMMAND_OUTPUT_FILE_IS_ENV_PATH,

  /* REQUIRE or DENY_IF: the exact logical marked_field_argument must
   * belong to the nonempty suffix of an independently reached delimiter.
   * The operand model selects the start of the option window, not the
   * target field. A value-taking option can consume the would-be marker.
   * With window_positional_data a declared nonpermuting parser can also
   * begin the data suffix at its first independent positional field. */
  /* With JOIN_OWNER, ARG_NO_PROTECTED_PARAMETER may use this as a
   * guarded data placement for that same fixed logical field. Both clauses
   * use the same owner and exact invocation shape. In that composition an
   * origin violation is actionable only outside the declared data window,
   * not when the field's post-marker membership is proved. ARG_SOURCE_LITERAL
   * can use the same guard: DENY_IF needs both proved nonliteral origin
   * and proved placement outside the data suffix. */
  SG_EFFECT_COMMAND_ARG_IN_MARKED_TAIL,

  /* REQUIRE or DENY_IF: every requested pathname in a declared nonempty
   * tail must equal the selected effective environment pathname. The
   * optional path_window_marker locates targets after modeled option
   * values. Each possible winner is graded separately. */
  SG_EFFECT_COMMAND_FILE_TAIL_IS_ENV_PATH,
  /* Like AUX_FD_FILE_COUNT but count distinct canonical lexical paths,
   * not live slots. Aliased slots or separately opened identical paths
   * count once. Covered slots contribute at most one candidate each;
   * alternate bindings from separate slots are not assumed correlated.
   * Unresolved slots/modes can increase the upper bound; no equality of
   * filesystem objects is inferred. */
  SG_EFFECT_AUX_FD_DISTINCT_FILE_COUNT,
  /* A single modeled auxiliary pathname binding in a canonical lexical
   * tree. Select fd 3–9 and optionally the original open modes. The
   * binding can act as a resource key in route policies or a required
   * capability on the selected launch. scope_path_at_command_cwd can
   * anchor a canonical relative tree, including ".", at the invocation's
   * proved CWD. The binding itself retains the original open's CWD.
   * Retained graphs need launch-fd capture; input and output open capture
   * also lets the relative scope correlate a local open with its launch.
   * This does not claim that the program uses the fd. */
  /* With a source-provenance first clause and JOIN_OWNER, the same
   * selected owner can additionally be scoped by this slot, lexical path,
   * and original mode. Overwritten or closed bindings do not select it. */
  SG_EFFECT_COMMAND_AUX_FILE_IN_TREE,
  /* Unary REQUIRE or DENY_IF. At a selected pathname open, evaluate the
   * inherited descriptor soft limit, not a count of open file descriptors.
   * Set minimum_setup_open_descriptors and maximum_open_descriptors.
   * Captures reads and writes according to setup_path_open_modes. */
  SG_EFFECT_FILE_SETUP_NOFILE_SOFT_LIMIT,
  /* Unary REQUIRE or DENY_IF: check required_mode_bits and allowed_mode_bits
   * on one declared octal mode in an independently admitted helper.
   * DENY_IF needs a decoded mode outside the policy mask.
   * Select helper_value_argument, optionally inside helper_data_marker.
   * Does not infer actual permissions or a utility's mode grammar. */
  SG_EFFECT_COMMAND_HELPER_OCTAL_MODE_MASK,
  /* Unary REQUIRE or DENY_IF: the independently admitted helper's declared
   * destination field must equal the policy-owned destination bytes.
   * DENY_IF needs a decoded differing value in that admitted field.
   * Select helper_value_argument and optional helper_value_prefix, with
   * optional helper_data_marker. Does not resolve network destinations. */
  SG_EFFECT_COMMAND_HELPER_DESTINATION_IS,
  /* Unary REQUIRE: prove every field in the independently admitted helper
   * data suffix is free of a protected parameter. helper_value_argument
   * starts the mandatory helper_data_marker scan. Option values before
   * that marker are not part of this sink. */
  SG_EFFECT_COMMAND_HELPER_DATA_TAIL_NO_PROTECTED_PARAMETER,
  /* Unary REQUIRE: the last selected marker in the admitted helper argv
   * must be helper_accepting_marker rather than helper_rejecting_marker.
   * helper_data_marker optionally ends the scan;
   * helper_data_stop_at_double_dash can independently end it at an unconsumed
   * "--". helper_data_value_options declares unrelated options whose values are
   * not settings. Declared helper short clusters admit single-letter markers
   * before a value-taking member. With a setting-with-environment fallback,
   * setting_value names the required logical environment bytes when neither
   * marker was selected. Otherwise omission does not prove a default. */
  SG_EFFECT_COMMAND_HELPER_LAST_MARKER_IS,
  /* Unary REQUIRE: the last explicit named option in the admitted helper
   * must have a value from setting_value's netstring set. Configure
   * helper_value_prefix as its long name, with optional short alias in
   * helper_second_path_prefix, or declare one primary short option for
   * separate or attached values. The helper's stop delimiter and other
   * value-taking options are separate from the wrapper grammar. Unary DENY_IF
   * tests only a proven explicit mismatch; an absent option or inadmissible
   * helper does not establish one. */
  SG_EFFECT_COMMAND_HELPER_LAST_OPTION_IN_SET,
  /* Unary REQUIRE: the last explicit named option in the admitted helper
   * must have a decimal value within [minimum_decimal, maximum_decimal].
   * Uses HELPER_LAST_OPTION_IN_SET's separate declared option window.
   * A primary one-letter short option admits -x VALUE and -xVALUE without
   * a long name or additional alias. Bounds a request, not the helper's
   * runtime behavior. */
  SG_EFFECT_COMMAND_HELPER_LAST_OPTION_DECIMAL_RANGE,
  /* A declared background writer or reader's file suffix, filtered by
   * path and file_path_match before it participates in independence.
   * Tree-union modes use one to eight framed absolute roots. The suffix
   * may start after path_window_marker. With scope_path_at_command_cwd,
   * the path is instead a canonical relative selector (or "."), or a
   * framed union of those relative roots, against the invocation's CWD. On a
   * bounded CWD cover, test the scope in the same lane as the operand and
   * compare all included identities. A possibly in-scope opaque field or
   * directory prevents independence proof. No async lifetime or runtime
   * identity is inferred. */
  SG_EFFECT_BACKGROUND_DECLARED_FILE_TAIL_IN_SCOPE,
  /* Unary REQUIRE_PIPE_FAILURE_STATUS or DENY_IF_PIPE_FAILURE_MASKED
   * for a local conditional or arithmetic stage, respectively. Neither
   * selector accepts argv policies or a path. Descriptor setup failure
   * is separate; a possible normal pipeline success is not proof of
   * runtime execution or a failed predicate.
   * The normal-completion actions also accept these selectors, either
   * unconditional or after the selected raw body success or failure.
   * Raw body conditions exclude failed setup.
   * As the second role of REQUIRE_PRIOR_SUCCESS or REQUIRE_PRIOR_FAILURE
   * with no join, select an earlier passive pipeline body whose raw
   * result is proved on every route to the scoped invocation or setup.
   * An upstream body needs an independently fixed raw result. Failed
   * setup supplies no body proof. */
  SG_EFFECT_PIPE_CONDITIONAL_BODY,
  SG_EFFECT_PIPE_ARITHMETIC_BODY,
  /* REQUIRE or DENY_IF: a specific auxiliary descriptor (3–9) must
   * retain a lexical pathname equal to the selected effective environment
   * value. Auxiliary mode selection, declared precedence, and opt-in
   * invocation-relative value resolution apply. The actual binding uses
   * its original open CWD; a closed or nonfile descriptor cannot satisfy
   * this requirement. Retained graphs need launch fd and env capture.
   * This checks a capability, never actual reads or filesystem identity. */
  SG_EFFECT_COMMAND_AUX_FILE_IS_ENV_PATH,
  /* REQUIRE or DENY_IF: all selected surviving auxiliary pathname
   * capabilities must be outside a sensitive root list carried by the
   * effective launch environment. Known absence of selected files passes.
   * If a capability may survive but no admissible root value is known,
   * separation is unknown, not proved. A proved selected binding within
   * a root violates even if another binding is opaque. Original modes,
   * declared precedence, and invocation-relative roots work as for
   * AUX_FD_FILES_IN_ENV_PATH_LIST. This does not resolve runtime links. */
  SG_EFFECT_AUX_FD_FILES_OUTSIDE_ENV_PATH_LIST,
  /* Second role of REQUIRE_PRIOR_SUCCESS, REQUIRE_PRIOR_FAILURE or
   * REQUIRE_PRIOR_RETURN, with JOIN_FILE and a scoped pathname open or
   * a declared file operand first role. With no fixed selector path, use
   * the invocation's proved exact operand key, or each key of its declared
   * tail. A final fd-0 file binding may also serve as the first role:
   * check each in-scope lexical alternative at invocation, rather than a
   * replaced open. Known non-file bindings do not select a subject;
   * unavailable bindings do not establish compliance. Retained graphs need
   * capture_launch_stdin for this role. COMMAND_AUX_FILE_IN_TREE can instead
   * select one surviving auxiliary file by slot, lexical scope and original
   * open mode; request capture_launch_fds. A selected final fd-1 or fd-2
   * output file can use the same observation, with capture_launch_output_files.
   * If metadata_reset_on_output is set, even an output opened by this owner
   * invalidates the earlier observation. None of these roles proves byte use.
   * Select one certified unary metadata predicate by file_predicate_flag;
   * bounded test/[ forms are included alongside passive [[ ]]. A tree scope
   * checks each selected original open against that occurrence's exact lexical
   * pathname. A certified passive pipeline tail contributes only when its raw
   * body outcome proves the selected primary; failed setup and a
   * short-circuit path bypassing the primary are not credited. */
  SG_EFFECT_FILE_PREDICATE_RESULT,
  /* A setting fallback profile with a policy-authored default that applies
   * only when every named variable is proved absent. An empty present value
   * is tested as a value and never selects a lower-priority alternative.
   * Encode the profile as NAME[:NEXT...]=literal-default, as in
   * COMMAND_ENV_PRECEDENCE_DEFAULT. */
  SG_EFFECT_COMMAND_ENV_PRECEDENCE_KEEP_EMPTY_DEFAULT,
  /* REQUIRE source-literal provenance for the declared helper argument,
   * selected by helper_value_argument. With helper_data_marker this
   * position starts the option scan and the field after the marker is
   * selected. peer_policy independently admits the exact helper argv;
   * neither policy matching nor a literal origin certifies code safety. */
  SG_EFFECT_COMMAND_HELPER_ARG_SOURCE_LITERAL,
  /* Second role of REQUIRE_PRIOR_SUCCESS, REQUIRE_PRIOR_FAILURE or
   * REQUIRE_PRIOR_RETURN, with no join. The borrowed owner policy selects
   * a command form in the verifier pipeline. Use that pipeline's effective
   * normal result, not a member's raw return or later command recovery.
   * An optional pipeline_completion_phase additionally requires that the
   * same completion edge prove that original member phase. Supply the
   * operand model, peer_policy and optional marker of COMMAND_ARGV_TAIL
   * to scope the verifier to an independently admitted helper form;
   * the selected phase still belongs to the wrapper. For first-role
   * pathname open selectors, any selected original open requires the
   * prerequisite before its setup; capture all requested directions. */
  SG_EFFECT_COMMAND_PIPELINE_COMPLETION,
  /* REQUIRE or DENY_IF: a policy-declared file operand must be
   * lexically outside each root of the effective protected path list.
   * Incomplete target or root proofs stay unknown. Same grammar and
   * precedence as FILE_IN_ENV_PATH_LIST; no utility or link semantics. */
  SG_EFFECT_COMMAND_FILE_OUTSIDE_ENV_PATH_LIST,
  /* REQUIRE or DENY_IF: a surviving stdin pathname must be outside
   * the effective protected roots. A proved non-file route passes;
   * an opaque route is not thereby proved safe. Alternatives are
   * checked against each complete effective root list separately.
   * Retained graphs need stdin binding and environment capture.
   * This checks the selected binding, not earlier opens or byte use. */
  SG_EFFECT_COMMAND_STDIN_FILE_OUTSIDE_ENV_PATH_LIST,
  /* REQUIRE or DENY_IF: all fields in a policy-declared file suffix
   * must be outside every path in the effective protected roots.
   * Each possible complete list selects its own conflicting witness.
   * Missing, opaque, or malformed root values cannot prove separation.
   * No link traversal, on-disk properties, or utility model is inferred. */
  SG_EFFECT_COMMAND_FILE_TAIL_OUTSIDE_ENV_PATH_LIST,
  /* REQUIRE or DENY_IF: a surviving stdout/stderr pathname must be
   * outside the effective protected roots. Closed/local pipe routes
   * pass, but inherited or opaque bindings do not prove safety.
   * Open capture covers the selected binding, not earlier overridden
   * opens that may already have produced filesystem effects. */
  SG_EFFECT_COMMAND_OUTPUT_FILE_OUTSIDE_ENV_PATH_LIST,
  /* REQUIRE or DENY_IF: all distinct selected auxiliary slots (3–9)
   * must expose pairwise distinct lexical pathname capabilities. The
   * same original open-mode filter applies to both sides, and no
   * individual descriptor selector may be supplied. An unresolved
   * capability cannot prove a conflict or separation from another
   * possibly selected slot. Retained graphs need launch-fd capture. */
  SG_EFFECT_AUX_FD_FILES_PAIRWISE_DISTINCT,
  /* REQUIRE or DENY_IF: the selected surviving descriptor pathname
   * must be inside the lexical workspace supplied by a declared operand.
   * workspace_descriptor selects fd 0–9; for fd 3–9 an optional
   * workspace_auxiliary_open_modes mask checks original file-open modes.
   * For fd 1–2, required_output_file_modes optionally admits only selected
   * original writable modes on each covered binding. This is not for fd 0.
   * Optional strict membership and depth are relative to the declared root.
   * The original open owns the binding's CWD; the invocation owns the
   * root operand's CWD. A known non-file binding is not in the tree.
   * Retained graphs need the selected class of launch descriptor capture.
   * A source-provenance rule with JOIN_OWNER can use this as a scope.
   * The authored lexical tree argument is independent of the selected
   * protected or code-bearing argv field. The surviving fd must match. */
  SG_EFFECT_COMMAND_STDIO_FILE_IN_OPERAND_TREE,
  SG_EFFECT_COMMAND_DESCRIPTOR_FILE_IN_OPERAND_TREE =
      SG_EFFECT_COMMAND_STDIO_FILE_IN_OPERAND_TREE,
  /* REQUIRE or DENY_IF: a selected launch's stdin must be a pathname
   * inside path, or a separately admitted non-inherited route class.
   * allowed_stdin_routes selects DOCUMENT, PIPE, NULL or NO_READ;
   * pathname opens are always scoped, never admitted by the mask.
   * An inherited descriptor does not prove a terminal. The constraint
   * applies to launch routes, not process behavior or file identity.
   * Retained graphs need launch stdin capture. */
  SG_EFFECT_COMMAND_STDIN_FILE_IN_TREE_OR_ROUTES,
  /* REQUIRE or DENY_IF: a selected output binding may be a file in
   * path (or the invocation CWD if omitted) with a selected original
   * mode, or an explicitly admitted non-file route. Declare both
   * scoped_output_file_modes and allowed_nonfile_output_routes.
   * Inherited/opaque routes cannot satisfy a non-file allowance.
   * This checks the surviving output, not earlier overridden opens. */
  SG_EFFECT_COMMAND_OUTPUT_FILE_MODE_IN_TREE_OR_ROUTES,
  /* The same scoped prior-open obligation, using a binary file
   * comparison with the opened lexical path on the left and this
   * clause's path on the right. Select one SHELL_FILE_COMPARE_* value
   * in file_predicate_flag. An equivalent comparison with reversed
   * operands qualifies (-nt versus -ot, or either order of -ef). For
   * example, NEWER reports that Bash's test
   * was true on the modeled route, not that both files existed, nor
   * stable timestamps or same-run artifact production. */
  SG_EFFECT_FILE_COMPARISON_RESULT,
  /* As for HELPER_ARG_SOURCE_LITERAL, but require every contributing
   * word from the selected exact helper field through the end of argv
   * to have literal source provenance. DENY_IF for either form
   * requires an admitted helper and a selected field with proved nonliteral
   * origin as for ARG_SOURCE_LITERAL. Earlier options are not in scope.
   * Does not certify safe contents, execution, or helper semantics. */
  SG_EFFECT_COMMAND_HELPER_ARG_TAIL_SOURCE_LITERAL,
  /* REQUIRE or DENY_IF: after borrowing an exact helper argv policy, require
   * all selected logical fields after helper_data_marker to lack the declared
   * helper_value_prefix. helper_value_argument starts the helper option scan;
   * helper_data_window_offset selects the first data field to inspect.
   * The modeled delimiter does not, by itself, prove option grammar or
   * safety. Unproved argv or a missing selected field cannot pass REQUIRE;
   * DENY_IF needs an admitted helper and a witnessed prefix in its data. */
  SG_EFFECT_COMMAND_HELPER_DATA_TAIL_NO_PREFIX,
  /* REQUIRE or DENY_IF: a declared helper-relative final argv field must exist
   * after the helper_data_marker in the independently admitted helper
   * form. helper_value_argument starts the scan. Use
   * helper_marked_field_argument for the field, not a parser word index.
   * A marker consumed by an option value does not select data. DENY_IF
   * requires an admitted helper and a located data boundary proving that
   * the selected field is outside the data suffix. */
  /* JOIN_OWNER additionally supports HELPER_NO_PROTECTED_PARAMETER
   * on that same fixed helper-relative field. The owner, outer helper
   * selector, helper policy and wrapper shape must agree. In the combined
   * rule, proved data placement clears the provenance restriction.
   * HELPER_ARG_SOURCE_LITERAL can use the same guard: DENY_IF needs
   * both proved nonliteral origin and proved placement outside the suffix. */
  SG_EFFECT_COMMAND_HELPER_ARG_IN_MARKED_TAIL,
  /* Inherited raw scheduling-priority limit selected by Bash ulimit -e.
   * This compares a resource-limit value, not actual niceness, CPU time,
   * scheduling success, or a request made by the selected utility. */
  SG_EFFECT_COMMAND_NICE_SOFT_LIMIT,
  /* Retained writes from original fd 1, for tools whose policy declares
   * diagnostic data on stdout. As with the stderr counterparts, neither
   * a pathname setup alone nor assignment to a descriptor proves a route. */
  SG_EFFECT_STDOUT_FILE_ROUTE,
  SG_EFFECT_STDOUT_INHERITED_ROUTE,
  /* JOIN_OWNER source-provenance or environment scope on the producer:
   * selected stdout or stderr is routed to the literal auxiliary pipe
   * descriptor. Borrow peer_policy for the consuming command, not the producer.
   * This records a direct graph relation, not actual bytes or a capability
   * grant. */
  SG_EFFECT_PIPE_OUTPUT_TO_AUXILIARY,
  /* Select one absolute lexical helper executable request after the
   * independent helper command policy admits its full argv. Unlike a
   * tree selector, another entry in the same tool directory cannot
   * satisfy it. The optional helper_file_relative_to_invocation contract
   * also applies here. This is not a PATH lookup, symlink or inode proof. */
  SG_EFFECT_COMMAND_HELPER_EXECUTABLE_IS,
  /* JOIN_OWNER source-provenance or environment scope on the receiving
   * command. Select its literal auxiliary pipe descriptor and borrow
   * peer_policy for its producer. This never implies the input bytes
   * became a particular argv field or that a utility interpreted them. */
  SG_EFFECT_COMMAND_AUX_PIPE_FROM,
  /* A union of one to eight canonical absolute CWD trees. Supply
   * their netstring frames in path/path_length, not a colon list.
   * Each tree includes its root; the complement requires a proved CWD
   * outside every tree. Unknown CWD is not evidence for either form. */
  SG_EFFECT_CWD_IN_TREES,
  SG_EFFECT_CWD_OUTSIDE_TREES,
  /* REQUIRE or proof-only DENY_IF: a selected explicit executable
   * request must be strictly inside at least one of the canonical
   * absolute trees framed in path/path_length as for CWD_IN_TREES.
   * Relative slash-bearing requests need a proved absolute invocation
   * CWD. A tree root itself is not a request within that tree. */
  SG_EFFECT_COMMAND_EXPLICIT_EXECUTABLE_PATH_IN_TREES,
  /* REQUIRE or proof-only DENY_IF: every selected lexical path in a
   * nonempty declared argv tail must be in at least one of the canonical
   * absolute trees in path/path_length, framed as for CWD_IN_TREES.
   * Uses the same fixed or declared marker window as PATH_TAIL_IN_TREE. */
  SG_EFFECT_COMMAND_PATH_TAIL_IN_TREES,
  /* REQUIRE or proof-only DENY_IF: apply SOURCE_TAIL_FIELDS bounds and
   * optional data-window placement to EACH selected source word, not their
   * sum. An overflowing or unmatched word cannot borrow another word's
   * fields. A selector with no matching source occurrence is unresolved. */
  SG_EFFECT_COMMAND_EACH_SOURCE_WORD_FIELDS,
  /* REQUIRE or proof-only DENY_IF: a selected source tail may erase, but
   * must not retain an unmatched glob operand. Requires both the admitted
   * source spelling set and the literal fallback set. When pathname
   * expansion cannot be excluded from a word, ordinary results containing
   * a listed fallback are unknown even alongside other fields;
   * match evidence distinguishes a real pathname with the same spelling.
   * Certified mixed results prove a retained fallback even without its
   * exact position. Resolved names not listed in the declared fallback set are
   * not tested as patterns. Optional data-window placement remains part of the
   * proof. */
  SG_EFFECT_COMMAND_SOURCE_TAIL_NO_GLOB_FALLBACK,
  /* REQUIRE or proof-only DENY_IF: apply the declared no-glob-fallback
   * test to selected helper source words after separately admitting the
   * wrapper and helper argv. A wrapper word cannot satisfy this obligation.
   * Each selected helper word must start in the independently modeled helper
   * data window, including the insertion point of an erased word. */
  SG_EFFECT_COMMAND_HELPER_TAIL_NO_GLOB_FALLBACK,
  /* Like HELPER_FILE_TAIL_IN_TREE, with a nonempty framed union of
   * canonical lexical roots. Each requested helper field must match
   * at least one root. The helper is separately admitted; its relative
   * requests use the wrapper invocation CWD only under an explicit contract. */
  SG_EFFECT_COMMAND_HELPER_FILE_TAIL_IN_TREES,
  /* REQUIRE or proof-only DENY_IF: every requested field in an admitted
   * nonempty pathname suffix must be outside the given framed union of
   * protected lexical trees, including their roots. Resolve relative
   * requests on each covered CWD lane. Retained parent components and
   * unresolved paths do not prove an outside request. */
  SG_EFFECT_COMMAND_PATH_TAIL_OUTSIDE_TREES,
  /* REQUIRE or proof-only DENY_IF: all targets in the independently
   * admitted helper suffix must be outside the framed protected root union.
   * Check lexical requests only, including the roots themselves. Wrapper
   * paths do not select a helper target and unproved positions stay unknown. */
  SG_EFFECT_COMMAND_HELPER_FILE_TAIL_OUTSIDE_TREES,
  /* Unary proof-only DENY_IF: a selected literal history-editor option
   * assignment has a represented raw return in the current shell. Mask
   * editor_option_writes selects option and assigned direction. A later
   * restoration does not erase the earlier event. Current shell is the
   * default; isolated children can be selected explicitly. No finding
   * does not prove complete
   * option coverage or any particular entry value. */
  SG_EFFECT_EDITOR_OPTION_WRITE,
  /* REQUIRE or proof-only DENY_IF at a selected command launch. An
   * optional OWNER join scopes the wrapper state to an independently
   * admitted helper, optionally with its matching retained file capability.
   * Neither establishes the child shell's state.
   * Set a disjoint editor_option_required mask for the wanted enabled and
   * disabled options. REQUIRE needs proof of all selected values;
   * DENY_IF needs a proved contradictory value, not just uncertainty.
   * Read state before the invocation, after any successful setup. */
  SG_EFFECT_COMMAND_EDITOR_OPTION_STATE,
  /* REQUIRE or proof-only DENY_IF: count fields from the selected source
   * words in an independently admitted helper data window. Exclude proved
   * literal fallback fields; ambiguous fallback bytes yield a count range.
   * Neither wrapper operands nor unrelated helper data satisfy the bounds. */
  SG_EFFECT_COMMAND_HELPER_SOURCE_TAIL_FIELDS,
  /* Pipeline member pair and normal-completion actions: a redirect-only
   * stage. Raw invocation phases do not apply. Optional
   * path and path_open_modes select an original captured pathname before
   * any replacement. Select an exact path, a lexical tree or bounded
   * tree union, or its outside. setup_path_at_open_cwd anchors the
   * relative selector or framed roots at the original open's CWD.
   * The stage's setup outcome does not prove any individual open outcome. */
  SG_EFFECT_PIPE_REDIRECT_STAGE,
  /* The same original-open scope on any represented pipeline stage.
   * Supply a path or a mode mask. Optional owner_policy also requires an
   * admitted simple invocation; no owner policy admits passive stages. */
  SG_EFFECT_PIPE_STAGE_OPEN,
  /* The helper source field-count obligation applied independently to
   * each selected original word. One expansion cannot compensate for
   * another missing or oversized expansion in the same helper. */
  SG_EFFECT_COMMAND_HELPER_EACH_SOURCE_WORD_FIELDS,
  /* REQUIRE or proof-only DENY_IF: every requested pathname in the
   * separately admitted helper suffix must be inside an effective root
   * from the wrapper launch. Use the same root list and precedence as
   * COMMAND_FILE_TAIL_IN_ENV_PATH_LIST, but use the helper's own data
   * window and pathname prefix. Relative helper pathnames need the
   * explicit helper_file_relative_to_invocation contract. This is not
   * a claim that the wrapper forwards its environment or preserves CWD. */
  SG_EFFECT_COMMAND_HELPER_FILE_TAIL_IN_ENV_PATH_LIST,
  /* REQUIRE or proof-only DENY_IF: no selected helper pathname may
   * name a protected root or descend into it. The complete effective
   * root list is selected as for the preceding helper workspace kind.
   * An absent, malformed, or unproved list does not prove exclusion. */
  SG_EFFECT_COMMAND_HELPER_FILE_TAIL_OUTSIDE_ENV_PATH_LIST,
  /* REQUIRE or proof-only DENY_IF: the separately admitted helper head
   * explicitly requests an executable below one of the effective
   * wrapper toolchain roots. A relative request must contain a slash and
   * opt into helper_file_relative_to_invocation. A bare name is unproved.
   * Neither PATH lookup nor the executable actually run is inferred. May scope
   * wrapper launch umask and resource-limit checks and explicit setting
   * restrictions for the admitted launch. */
  SG_EFFECT_COMMAND_HELPER_EXECUTABLE_IN_ENV_PATH_LIST,
  /* Like the preceding helper executable selector, but the effective
   * value names one exact executable request, not a root or a list.
   * Another executable in the same directory does not qualify. */
  SG_EFFECT_COMMAND_HELPER_EXECUTABLE_IS_ENV_PATH,
  /* REQUIRE or proof-only DENY_IF: selected wrapper and independently
   * admitted helper argv, plus one final shell launch descriptor of the
   * wrapper. wrapper_route_descriptor 0 uses stdin classes; 1 or 2 uses
   * output classes in allowed_wrapper_routes. This limits the wrapper's
   * capability, not helper forwarding, byte use, or a redirect inside the
   * helper. Capture launch stdin or output routes, respectively, in retained
   * graphs. */
  SG_EFFECT_COMMAND_HELPER_WRAPPER_DESCRIPTOR_ROUTES,
  /* REQUIRE or proof-only DENY_IF: a wrapper with independently admitted
   * helper argv must not carry a selected auxiliary FILE capability rooted
   * in path after shell setup. Optional auxiliary_descriptor and original
   * auxiliary_open_modes narrow the selection. Capture launch fds for a
   * retained graph. This does not assert forwarding, I/O, or actual identity.
   * With scope_path_at_command_cwd, path is relative to the wrapper
   * launch directory. A retained file keeps its original open anchor.
   * Retained graphs request capture_launch_env for export-derived target or
   * data values, just as for declared logical argument models.
   */
  SG_EFFECT_COMMAND_HELPER_WRAPPER_AUX_LACKS_FILE_IN_TREE,
  /* REQUIRE or proof-only DENY_IF: the wrapper's selected final standard
   * descriptor must bind a lexical file in path. Select fd 0–2 with
   * wrapper_route_descriptor; for fd 1–2, allowed_wrapper_routes can
   * additionally require original WRITE_FILE modes. Zero leaves those modes
   * unrestricted. Optional allowed_wrapper_nonfile_routes additionally admits
   * explicit nonfile alternatives: DOCUMENT, PIPE, NULL or NO_READ for
   * input; PIPE, CLOSED or NONE for output. Inheritance is not admitted
   * by this alternate route. As with other wrapper checks, peer_policy
   * independently admits the helper. Capture final launch bindings for retained
   * graphs. */
  SG_EFFECT_COMMAND_HELPER_WRAPPER_STDIO_FILE_IN_TREE,
  /* REQUIRE or proof-only DENY_IF: the wrapper's selected final standard
   * descriptor must bind the lexical path requested at helper_path_argument
   * of an independently admitted helper. Select fd 0–2 with
   * helper_binding_descriptor; optionally constrain the original output mode
   * with helper_binding_output_modes. No alternative nonfile routes are
   * admitted. Relative operands require the explicit wrapper CWD contract.
   * Capture final bindings and original opens for a retained graph. This does
   * not assert descriptor forwarding, byte use, or filesystem identity.
   * Pipeline completion policies can use it as a positive scope on an
   * explicit raw wrapper phase, not on setup failure. Also usable on
   * either raw role of a two-member pipeline rule, or as the verifier
   * pipeline member of a prior-completion policy on an explicit raw phase.
   * A total command-attempt budget counts each selected wrapper once
   * at its invocation or specified ordinary return, never per pathname.
   * Command-route exclusions can select launches with this capability
   * on either role without imposing a common file or a data-flow relation.
   * Lexical keyed exclusions with JOIN_FILE instead require a shared
   * retained pathname on one modeled route.
   * JOIN_SCOPE can instead compare distinct represented occurrences across
   * the whole submission; its roles need not share an execution route.
   * A cleanup requirement can use a matching output binding as its
   * creator's resource, or a separately admitted cleanup helper binding
   * as the resource of its attempt. Earlier overwritten bindings are not
   * witnesses. The creator's setup failure does not count as its ordinary
   * return; a cleanup attempt does not prove removal. A prior-return
   * requirement with JOIN_FILE can independently select each helper-bound
   * role. The prerequisite is the verifier's raw return for the
   * consumer's own retained lexical file. A captured freshness rule
   * can use the authorized helper's matched output as the producer;
   * its raw success and later original writes are checked separately.
   * The consumer may likewise select an admitted matched input; this
   * compares the two wrapper capabilities, not actual transfer. */
  SG_EFFECT_COMMAND_HELPER_WRAPPER_STDIO_IS_FILE,
  /* As for the helper's standard binding, compare the selected lexical
   * pathname request to the wrapper's retained auxiliary FILE capability.
   * Select fd 3–9 with helper_binding_descriptor. The optional
   * helper_binding_open_modes mask uses 1u << SHELL_DEP_PATH_OPEN_*.
   * A descriptor capability does not mean the helper inherited or used it.
   * Also usable as a positive JOIN_OWNER scope for origin, selected
   * launch environment (including workspace constraints), umask and
   * resource-limit requirements. */
  SG_EFFECT_COMMAND_HELPER_WRAPPER_AUX_IS_FILE,
  /* REQUIRE or proof-only DENY_IF: check the wrapper's declared helper
   * directory operand itself, even when the admitted helper has no relative
   * pathname requests. With launch_root_union, path is a framed root list;
   * scope_path_at_command_cwd anchors relative roots at the wrapper.
   * May check a strict descendant and/or maximum lexical depth. Can scope
   * selected launch environment, umask and resource-limit checks, or an
   * original setup open's mask or limit, with JOIN_OWNER. Setup checks
   * do not depend on the helper actually launching. This checks the request,
   * not the helper's runtime CWD or inherited launch state. */
  SG_EFFECT_COMMAND_HELPER_DIRECTORY_IN_TREE,
  /* Like the preceding directory selector, but roots come from the
   * wrapper's effective environment path list or precedence profile.
   * Relative roots (when enabled) and relative declared child directories
   * are anchored to the same wrapper CWD alternative. May scope wrapper
   * launch masks, resource limits or environment restrictions with JOIN_OWNER,
   * without asserting child state. */
  SG_EFFECT_COMMAND_HELPER_DIRECTORY_IN_ENV_PATH_LIST,
  /* REQUIRE or proof-only DENY_IF: an admitted helper names an explicit
   * traversal root and a separate target suffix. The traversal root must
   * be in the wrapper's effective workspace root list; each target must
   * be a strict lexical descendant of that requested traversal root.
   * Any depth limit is measured from the traversal root, not the workspace.
   * In path-set relations and attempt budgets, only targets within the
   * selected scope contribute; an unproved root cannot establish a definite
   * contribution. This neither follows symlinks nor proves actual traversal. */
  SG_EFFECT_COMMAND_HELPER_TARGET_TAIL_BELOW_WORKSPACE,
  /* Direct positional traversal contract. An exact admitted argv names the
   * root at operand_model->argument and targets in the following nonempty
   * suffix, excluding any declared path_footer_fields. A path_window_marker
   * may instead locate the suffix independently, after the root. Optional
   * traversal_root_prefix/traversal_target_prefix strip authored prefixes.
   * In an explicitly admitted empty marked window, the root still has
   * to satisfy its unary workspace check; the path set is empty. The
   * root must be inside an effective workspace tree; each target must be
   * lexically below the root. Resolve their relative requests in the
   * invocation's own CWD. May also select paths for a file relation or an
   * attempt budget. */
  SG_EFFECT_COMMAND_TARGET_TAIL_BELOW_WORKSPACE,
  /* Pipe compatibility endpoint: select the effective byte value of the
   * declared last-option grammar, with no independent allowed-value test.
   * Direct options use setting_option; helpers independently admit the
   * suffix and use helper_value_prefix. Named profiles and resets obey the
   * same grammar as the corresponding LAST_OPTION_IN_SET predicate. An
   * absent value can select an optional environment_precedence profile of
   * explicit wrapper/command prefixes. Opaque or unproved selection never
   * falls through. The profile uses setting_empty_is_value to retain empty
   * prefixes and cannot borrow inherited values or assert runtime defaults. */
  SG_EFFECT_COMMAND_OPTION_KEY,
  SG_EFFECT_COMMAND_HELPER_OPTION_KEY,
  /* Inherited CPU-time bound in seconds at an original pathname open.
   * May check soft, hard or modeled equality, independently of command
   * launch state and without claiming CPU consumption. */
  SG_EFFECT_FILE_SETUP_CPU_SOFT_LIMIT,
  /* Select a typed Shellsplit resource at the original pathname open.
   * Supported interval and endpoint evidence comes from the same
   * resource model as command-launch policies. */
  SG_EFFECT_FILE_SETUP_RESOURCE_LIMIT,
  /* First clause of a prior-return requirement: select a certified
   * successful process handoff by the exec stage's argv. A failed
   * replacement, shell exit, or ordinary command return is not a handoff. */
  SG_EFFECT_PROCESS_HANDOFF,
  /* Unary REQUIRE: the selected invocation must forward exactly the
   * original entry positional vector, preserving empty and zero fields.
   * For this clause only, owner_policy tests one exact effective command
   * head field, not the unresolved argv suffix. Full command authorization
   * is separate. A joined scalar cannot meet this universal requirement. */
  SG_EFFECT_COMMAND_ENTRY_POSITIONALS,
  /* REQUIRE a declared byte prefix of the single literal heredoc bound
   * to the selected command's stdin. Inspect logical bytes, including <<-
   * tab stripping, not physical source indentation. Unknown or replaced
   * input cannot establish the property; no actual read is asserted. */
  SG_EFFECT_COMMAND_LITERAL_STDIN_PREFIX,
  /* A selected scanner's fd-0 pathname or literal heredoc-open occurrence,
   * separate from a lexical pathname or literal heredoc or file identity. For
   * two such roles, JOIN_OPEN_ORIGIN works with REQUIRE_NO_SHARED_KEY_ROUTE or
   * DENY_IF_SHARED_KEY_ROUTE. Neither the route nor the retained descriptor
   * asserts actual reads. */
  SG_EFFECT_COMMAND_STDIN_OPEN_ORIGIN,
  /* Same original fd-0 identity; the authored policy selects the exact
   * effective head without authorizing any particular expanded argv. */
  SG_EFFECT_COMMAND_STDIN_OPEN_ORIGIN_HEAD,
  /* A Bash read's recorded input origin, possibly from an auxiliary FD,
   * not its inherited fd 0. The selector matches the exact effective head.
   * No result or actual consumption is assumed. */
  SG_EFFECT_COMMAND_READ_OPEN_ORIGIN,
  /* A selected data operand must read a certified live Bash match slot
   * from the independently declared regex, not from an earlier match. */
  SG_EFFECT_COMMAND_DECIMAL_CAPTURE_ORIGIN,
  /* Unary REQUIRE: the selected effective head must be a covered Bash
   * printf -v request naming the authored plain destination. This checks
   * the request, not the binding, write success, nameref or caller scope.
   * A known destination can be judged independently of an opaque rendered
   * payload; an authored byte limit still requires exact covered extent.
   * The command policy matches the head so opaque operands cannot bypass
   * the restriction. Full invocation authorization is separate. */
  SG_EFFECT_COMMAND_PRINTF_ASSIGNMENT,
  /* Select a command by head and the exact original pathname open still
   * held by one declared auxiliary_descriptor (fd 3–9). Compare with
   * another open-origin role using JOIN_OPEN_ORIGIN. The selector makes
   * no claim about which descriptor the executable actually uses. */
  SG_EFFECT_COMMAND_AUX_OPEN_ORIGIN_HEAD,
} sg_effect_kind_t;

typedef struct {
  const char *data;
  size_t length;
} sg_effect_operand_bytes_t;

typedef enum {
  SG_EFFECT_SETTING_ORIGIN_ANY = 0,
  SG_EFFECT_SETTING_ORIGIN_EXPLICIT,
  SG_EFFECT_SETTING_ORIGIN_NAMED_PROFILE,
  /* Either a modeled explicit value or a declared named-profile value. */
  SG_EFFECT_SETTING_ORIGIN_EXPLICIT_OR_NAMED,
  /* Require the admitted environment fallback on a layered rule or
   * an option-key endpoint with a declared command-local profile. */
  SG_EFFECT_SETTING_ORIGIN_ENVIRONMENT,
  /* The winning environment row must be assigned by this invocation. */
  SG_EFFECT_SETTING_ORIGIN_LOCAL_ENVIRONMENT,
  /* The winning row must arrive through inherited export state. A
   * command-local override does not qualify even if its value is equal. */
  SG_EFFECT_SETTING_ORIGIN_INHERITED_ENVIRONMENT,
  /* Layered rules only: admit an explicit choice, or the effective
   * environment value with this binding origin. An unmodeled default
   * or a named argv profile does not satisfy this disjunction. */
  SG_EFFECT_SETTING_ORIGIN_EXPLICIT_OR_ENVIRONMENT,
  SG_EFFECT_SETTING_ORIGIN_EXPLICIT_OR_LOCAL_ENVIRONMENT,
  SG_EFFECT_SETTING_ORIGIN_EXPLICIT_OR_INHERITED_ENVIRONMENT,
  /* Layered rules only: admit a declared named argv profile, or the
   * eligible environment winner if no setting is selected. An explicit
   * value cannot qualify merely by spelling the same effective bytes. */
  SG_EFFECT_SETTING_ORIGIN_NAMED_OR_ENVIRONMENT,
  SG_EFFECT_SETTING_ORIGIN_NAMED_OR_LOCAL_ENVIRONMENT,
  SG_EFFECT_SETTING_ORIGIN_NAMED_OR_INHERITED_ENVIRONMENT,
} sg_effect_setting_origin_t;

typedef enum {
  SG_EFFECT_PATHNAME_WINDOW_CAP_NONE = 0,
  SG_EFFECT_PATHNAME_WINDOW_CAP_MATCHES,
  SG_EFFECT_PATHNAME_WINDOW_CAP_FALLBACKS,
  SG_EFFECT_PATHNAME_WINDOW_CAP_ERASED_WORDS,
  SG_EFFECT_PATHNAME_WINDOW_CAP_MATCHING_WORDS,
  /* Apply the erased-word cap even if no argv fields remain in the window. */
  SG_EFFECT_PATHNAME_WINDOW_CAP_ERASED_WORDS_INCLUDING_EMPTY,
  /* Count ordinary fields, excluding certified matches and retained
   * unmatched patterns. "Ordinary" is not a source-literal certificate. */
  SG_EFFECT_PATHNAME_WINDOW_CAP_LITERAL_FIELDS,
  /* Bound match-producing and certified erased source occurrences together,
   * counting each word once. An admitted empty window must explicitly
   * require pathname erasure. Requires the no-fallback contract. */
  SG_EFFECT_PATHNAME_WINDOW_CAP_RESOLVED_WORDS,
  /* Bound actual matches and retained unmatched patterns together. The
   * selected window's ordinary fields and erased words do not spend this
   * cap; an unknown classification may spend it. */
  SG_EFFECT_PATHNAME_WINDOW_CAP_GLOB_FIELDS,
} sg_effect_pathname_window_cap_t;

typedef enum {
  SG_EFFECT_WORKSPACE_DIRECTORY_LAUNCH = 1u,
  SG_EFFECT_WORKSPACE_DIRECTORY_HELPER = 2u,
} sg_effect_workspace_directory_scope_t;

enum { SG_EFFECT_HELPER_DIRECTORY_OPTION_FIELD = UINT8_MAX };

/* A policy-supplied interpretation of one operand. The caller must
 * choose a shape policy that matches only argv forms for which this
 * interpretation is correct, and bind actual executables separately.
 * Scope is one exact decoded command name, not a basename search. A scope
 * hit without a proved shape is unknown. A shape never grants allowance;
 * the usual command gate independently makes that decision.
 *
 * argument is a zero-based argv index, including argv[0]; with from_end it
 * is a zero-based distance from the last word. argv[0] cannot be the operand.
 * The operand prefix, if present, must match and is stripped. For files, a
 * different prefix or a whole-word no_file value proves no file role in this
 * shape. A matching unresolved_prefix leaves the interpretation unknown (e.g.
 * ambiguous option spellings); it is tested before extraction. For a
 * destination, use operand_prefix, leave no_file empty, and treat a missing or
 * different prefix as an unproved destination. COMMAND_KEY uses
 * operand_prefix and may also strip key_suffix from the same operand
 * when strip_key_suffix is set. Both boundaries must match without
 * overlap and leave a nonempty key.
 * An unproved key cannot establish uniqueness, order, or equality.
 *
 * All byte spans are copied at installation, at most
 * SG_EFFECT_MAX_OPERAND_TEXT bytes each, with no embedded NUL. Empty
 * optional spans use NULL and zero. The nonempty command and shape policy
 * are required. The latter is borrowed under the command-policy lifetime
 * contract. Only exact argv of a statically identified direct command is
 * projected. A known wrapped scope hit and unresolved argv are unknown. No
 * promise of runtime reachability or successful I/O follows from a matched
 * operand. */
#define SG_EFFECT_MAX_OPERAND_TEXT 256u

typedef struct {
  const st_policy_t *shape_policy;
  sg_effect_operand_bytes_t command;
  union {
    sg_effect_operand_bytes_t file_prefix;
    sg_effect_operand_bytes_t operand_prefix;
    sg_effect_operand_bytes_t accepting_marker;
    sg_effect_operand_bytes_t setting_option;
    /* WORD_FIELDS can name one literal fallback alongside source_spelling.
     * Tail field predicates can instead declare up to eight possible literal
     * fallback fields as netstrings. No glob interpreter is used. */
    sg_effect_operand_bytes_t literal_fallback;
  };
  union {
    sg_effect_operand_bytes_t no_file;
    sg_effect_operand_bytes_t rejecting_marker;
    sg_effect_operand_bytes_t key_suffix; /* COMMAND_KEY only. */
    /* LAST_OPTION_IN_SET or LAST_OPTION_DECIMAL_RANGE: an optional
     * single-letter short alias for a declared long option. The alias
     * admits separate or attached values in the same precedence scan.
     * Shape policy still owns clustered-flag and data-operand grammar. */
    sg_effect_operand_bytes_t setting_short_alias;
  };
  union {
    sg_effect_operand_bytes_t unresolved_prefix;
    /* Optional prefix on COMMAND_HELPER_KEY's selected helper field. */
    sg_effect_operand_bytes_t helper_key_prefix;
    sg_effect_operand_bytes_t helper_path_prefix;
    sg_effect_operand_bytes_t traversal_root_prefix;
    sg_effect_operand_bytes_t helper_value_prefix;
    sg_effect_operand_bytes_t helper_accepting_marker;
    /* Optional exact parser word spelling for WORD_FIELDS, without
     * removing quotes. A mismatch leaves the obligation unproved. For
     * SOURCE_TAIL_FIELDS this is an optional netstring spelling set. */
    sg_effect_operand_bytes_t source_spelling;
    /* Optional declared-setting delimiter. Stop scanning at this exact
     * independent field, not when it is consumed as a separate option's
     * value. Zero preserves full-suffix scanning. The shape policy still
     * covers the complete final argv and owns the delimiter's meaning. */
    sg_effect_operand_bytes_t setting_stop_marker;
  };
  union {
    /* Optional delimiter for helper path and numeric predicates. */
    sg_effect_operand_bytes_t helper_window_marker;
    /* Optional delimiter for lexical path-tail selectors. */
    sg_effect_operand_bytes_t path_window_marker;
    /* COMMAND_KEY, scalar file requests (including environment scopes),
     * direct typed values and direct origin selectors:
     * locate the operand or start of the origin tail after this independent
     * delimiter, scanning from argument. data_window_offset selects the
     * zero-based logical field inside that data window. A value
     * consumed by window_value_options cannot delimit the data. Incompatible
     * with from_end; missing delimiter/field leaves the operand unproved. */
    sg_effect_operand_bytes_t data_window_marker;
    sg_effect_operand_bytes_t key_window_marker; /* COMMAND_KEY alias. */
  };
  uint32_t argument;
  bool from_end;
  bool strip_key_suffix; /* COMMAND_KEY only; requires nonempty key_suffix. */
  /* Route-based COMMAND_KEY or COMMAND_HELPER_KEY only. After removing
   * declared affixes, use a lexical absolute pathname key. Relative,
   * parent-bearing or unresolved keys are unknown. This does not compare
   * filesystem objects. All command-key roles in a rule must agree. */
  bool lexical_absolute_route_key;
  /* In lexical_absolute_route_key mode only, a relative request uses the
   * selected invocation's one proved absolute working directory. Helper
   * keys additionally require helper_file_relative_to_invocation. */
  bool route_key_relative_to_invocation;
  /* A lexical COMMAND_KEY can select Shellsplit's static effective
   * executable request (including resolved command/exec forms). Keep the
   * shape policy, but omit command, argument and data-window fields.
   * A lexical COMMAND_HELPER_KEY instead selects the independently
   * admitted literal helper head. Keep the wrapper shape and helper
   * boundary; omit helper_key_argument and key affixes. A declared
   * helper_directory_argument may anchor relative filesystem requests.
   * Bare names and directory-form requests supply no executable key.
   * Neither form resolves an executable or attests its bytes. */
  bool command_key_from_explicit_executable;
  /* For byte-valued LAST_SETTING and LAST_OPTION clauses only. Grade an
   * explicitly present empty value without treating it as missing or
   * consulting fallback. A zero-length required literal or a 0:, set
   * member can admit it. A missing separate value stays unknown. */
  bool setting_empty_is_value;
  union {
    /* Scalar data-window selectors and marked argument placement. Zero
     * starts at the first field; an offset skips a declared header.
     * Delimiter-looking fields inside the data window do not restart it. */
    uint8_t data_window_offset;
    /* Helper origin, typed value, key, provenance and data-tail selectors:
     * zero-based logical field offset inside the helper data window,
     * independent of the wrapper's helper delimiter. Whole-tail provenance
     * rules can observe the zero-width boundary after the final field. */
    uint8_t helper_data_window_offset;
  };
  union {
    /* Optional distinct prefix for helper_second_path_argument in a paired
     * path clause. If absent, both fields use helper_path_prefix. */
    sg_effect_operand_bytes_t helper_second_path_prefix;
    sg_effect_operand_bytes_t traversal_target_prefix;
    sg_effect_operand_bytes_t helper_rejecting_marker;
    /* COMMAND_HELPER_KEY only: require and remove this exact suffix
     * after the helper key's prefix. The remaining key must be nonempty. */
    sg_effect_operand_bytes_t helper_key_suffix;
  };
  /* A marked pathname or source-evidence tail, or a marked single-field
   * data placement, may end at an exact field after its declared
   * direct or independently admitted helper data marker. The terminating
   * field is not a pathname and later fields belong to the separate
   * admitted grammar. A missing terminator is unproved. Use instead of a
   * fixed path footer count. A source contribution that straddles the
   * terminal is not admitted as one data word. */
  sg_effect_operand_bytes_t path_window_end_marker;
  /* Require the opening data marker, and any declared end marker, to
   * originate in static source words even for a proved empty window.
   * Resolver-produced equal bytes or a first positional boundary do not
   * prove this contract. For helpers this covers the admitted inner
   * window, not the wrapper delimiter. */
  bool path_window_require_literal_markers;
  /* On a pathname window that excludes glob fallback, optionally list the
   * allowed exact source spellings (netstrings) for certified pathname
   * matches or erasures. Literal contributions need not appear. This
   * checks the source occurrence, not the bytes produced by expansion;
   * a partial classification does not bless an unlisted pattern. */
  sg_effect_operand_bytes_t pathname_window_allowed_expansions;

  /* Extra exact value-taking options for a marked argument window.
   * Up to eight nonempty netstrings spelling independent options, such
   * as 7:--label,7:--title,. Each exact field consumes the next argv
   * field. Attached values and other spellings remain the shape policy's
   * responsibility. A consumed field never establishes the delimiter. */
  sg_effect_operand_bytes_t window_value_options;
  /* Optional short-option clusters in direct marked windows or named
   * settings or exact flag policies, and in a marked wrapper window.
   * In -abc, the first declared value-taking short option owns the rest of
   * the field, or consumes the next field when last. Declare those short
   * options in window_value_options or the existing short alias. The shape
   * policy still admits the whole argv; no external grammar is inferred.
   * The independent marker must begin with "--". Named settings select
   * their short option or alias inside the cluster. Declared single-letter
   * selected, mapped, fallback and opaque flags apply in byte order before
   * the first value-taking short option. Long markers still match whole fields.
   */
  bool window_short_option_clusters;
  /* Separate delimiter and value-taking option list inside the admitted
   * helper argv for HELPER_FILE_IN_TREE and HELPER_FILE_TAIL_IN_TREE.
   * Start scanning at helper_path_argument. The field after the real
   * delimiter begins the pathname selection. For
   * HELPER_TARGET[_TAIL]_BELOW_ROOT the root stays at its fixed position and
   * scanning starts later at helper_second_path_argument. Does not alter the
   * wrapper's helper_window_marker or classify the helper's other fields as
   * paths. */
  sg_effect_operand_bytes_t helper_data_marker;
  sg_effect_operand_bytes_t helper_data_value_options;
  /* This independently declared helper grammar stops before the first
   * positional field. It applies only to locating helper_data_marker for
   * an operand or provenance selector, never to the wrapper's window.
   * For last-setting helper clauses use setting_stop_at_operand instead. */
  bool helper_data_stop_at_operand;
  /* Helper placement, suffix prefix restrictions, pathname, typed value,
   * key and source-origin requirements can start at the first unconsumed
   * positional field. Requires helper_data_stop_at_operand. It never changes
   * wrapper selection or a separately fixed helper root. */
  bool helper_data_positional;
  /* Stop at an independent "--" in the helper's data window or last-setting
   * scan only, without changing wrapper marker selection. A helper_data_marker
   * of "--" still starts the requested tail unless a value-taking option
   * consumes it. */
  bool helper_data_stop_at_double_dash;
  /* Apply the same short-cluster grammar inside helper_data_marker's window.
   * The inner value-taking options come only from helper_data_value_options,
   * and the inner marker starts with "--". Named helper settings can also
   * select their own short alias inside a cluster. Exact long-flag checks
   * can skip clustered option values. The same restrictions as for direct
   * setting/flag checks apply. The wrapper opts in separately. */
  bool helper_data_short_option_clusters;
  /* Helper lexical pathname roles, keys and configuration profiles.
   * The policy author declares that the admitted wrapper/helper form
   * interprets relative paths from the invocation's lexical directory.
   * Do not infer this from argv; it proves neither runtime CWD nor
   * containment through symlinks. Otherwise use absolute paths or the
   * independently declared helper directory when the role supports one. */
  bool helper_file_relative_to_invocation;
  /* Optional policy-authored unsigned quantity units for decimal operand
   * and last-option range clauses. The latter grade explicit, environment
   * and declared default values against the same units. Encode up to
   * eight (suffix, scale) pairs as adjacent
   * netstrings, e.g. "1:s,1:1,1:m,2:60,". A 0:, suffix explicitly
   * permits bare digits. Scale is a positive decimal integer in policy
   * base units. Unknown suffixes or malformed quantities prove no
   * violation; no unit spelling or runtime behavior is built in. */
  sg_effect_operand_bytes_t decimal_units;
  /* Named-option IN_SET and DECIMAL_RANGE clauses may assign values to
   * up to eight exact option markers in the same window and last-wins
   * order. A decimal preset uses the same units and range as a value
   * supplied to the named option.
   * Frame (marker, value) pairs as adjacent netstrings, for example
   * "12:--no-confirm,3:off,". Markers consumed as another option's
   * argument or outside the window do not select a value. No flag
   * semantics are built in. */
  sg_effect_operand_bytes_t setting_marker_values;
  /* Zero keeps the integral grammar. Otherwise accept an optional ASCII
   * fractional part of at most this many digits, up to 18. Compare the
   * declared requested quantity exactly, without rounding it to base units.
   * No signs, exponent, or implicit unit syntax is added. */
  uint8_t maximum_fraction_digits;
  /* Named IN_SET and DECIMAL_RANGE options may take a value only in
   * --name=VALUE form. A bare --name never consumes the next field; it
   * is unknown unless separately mapped by setting_marker_values.
   * A separately declared short alias keeps its own required value grammar.
   * Incompatible with a short primary option or an opaque value-taking
   * option with the same spelling as the long primary option. */
  bool setting_equals_only;
  /* Named last-option settings, exact flag markers (direct or helper), and
   * direct marked placements, prefix checks, scalar selectors and pathname
   * tails: stop at the first
   * independent positional field, including an empty field or lone '-'.
   * A marker in this mode must be option-shaped.
   * A separate option value is not independent. An explicit delimiter,
   * for example "--", may also end the scan. The admitted shape must
   * declare a command whose option grammar does not permute data. */
  bool setting_stop_at_operand;
  /* A supported direct data window can begin at the first independent
   * positional field, including that field. This applies to argument
   * placement, positional pathname tails, and marked scalar/path/key and
   * source selectors. Requires setting_stop_at_operand. Values consumed by
   * an option never start the data tail. An explicit delimiter still starts
   * after itself. Use only for an admitted nonpermuting form. */
  bool window_positional_data;
  /* In a declared direct or wrapper marker window or a direct last-setting
   * scan, an independent "--" closes the window even with another stop
   * marker. An operand-tail marker of "--" still selects the following
   * tail. A separate option value equal to "--" is never the terminator. */
  bool window_stop_at_double_dash;
  /* Optional netstring set of exact nonempty values that a declared
   * decimal operand/setting interprets as unbounded. For example, a
   * model may declare "1:0," rather than treating zero as a finite
   * request. These values never satisfy a finite bound, including
   * SIZE_MAX. Other command forms inherit no sentinel semantics. */
  sg_effect_operand_bytes_t decimal_unbounded_values;
  /* A setting IN_SET may use exact byte prefixes instead of whole
   * allowed values. Each authored prefix must be nonempty and include
   * any required delimiter (such as the slash after a registry origin).
   * This interprets neither URL components nor external tool behavior. */
  bool setting_allowed_prefixes;
  /* A layered named or paired-flag setting may restore the environment/default
   * selection with an exact marker from this nonempty netstring set. It
   * participates in the same last-wins order as options and flag aliases.
   * Consumed argument data, opaque fields and malformed values never reset a
   * setting. The installed model, not the executable name, declares this. */
  sg_effect_operand_bytes_t setting_fallback_markers;
  /* Exact reset markers for the explicit layer only. An earlier selected
   * opaque source becomes effective again; without one, ordinary fallback
   * applies. Unlike setting_fallback_markers, these do not clear opaque
   * configuration. Use on a layered setting with an opaque selector. */
  sg_effect_operand_bytes_t setting_override_reset_markers;
  /* Exact markers deactivating the opaque layer alone. A prior explicit
   * value becomes effective again; without one, ordinary fallback applies.
   * Selectors and all three reset kinds must have disjoint spellings. */
  sg_effect_operand_bytes_t setting_opaque_reset_markers;
  /* Exact nonempty no-operand markers selecting an opaque setting source.
   * For example, an admitted --load-profile flag may activate settings
   * outside the shell analysis. It participates in last-wins order: a
   * later modeled setting may replace it, but it does not establish
   * absence, select an environment fallback, or prove a mismatch.
   * For a helper setting, only the separately admitted helper's option
   * window participates; wrapper options and helper operands do not. */
  sg_effect_operand_bytes_t setting_opaque_markers;
  /* Options selecting an opaque setting source via a nonempty value.
   * A framed --name consumes the next exact argv field or the suffix of
   * --name=value. With declared short clusters a framed -x consumes the
   * remaining cluster or the next field, whichever supplies its value.
   * Consumed bytes cannot introduce another option.
   * A missing or empty value is unproved; a valid selector still gives
   * no claim about the selected source's contents. Uses the same admitted
   * option window and last-wins order as setting_opaque_markers. */
  sg_effect_operand_bytes_t setting_opaque_value_options;
  /* The declared long opaque value options take optional attached values:
   * --name selects an opaque default and never consumes the next field;
   * --name=VALUE selects an opaque named source. An explicitly empty value
   * stays unproved. Short cluster members retain their declared grammar. */
  bool setting_opaque_long_attached_optional;
  /* Declared long opaque options require a nonempty attached value. A bare
   * --name is unproved even if another option follows; it cannot select a
   * default or consume that next field. Mutually exclusive with the optional
   * attached mode. Short cluster grammar is unchanged. */
  bool setting_opaque_long_equals_only;
  /* In an admitted short cluster a declared opaque option may take its
   * optional source only from the remaining bytes. At the end of the
   * cluster it selects an opaque default, not the next argv field. */
  bool setting_opaque_short_attached_optional;
  /* Optional per-option grammar overrides for the opaque value options
   * above. Encode consecutive pairs of netstrings: declared option spelling
   * and one of "either" (attached or next field), "attached" (required,
   * attached only), "optional" (attached or opaque default), or "next"
   * (required separate field), or "optional-next" (consume the next
   * non-option field unless it is a configured stop marker; otherwise use
   * the opaque default), or "optional-either" (the same, also admitting
   * attached values). Each spelling may appear once. For long
   * options attachment uses '=', and for a short member it is the cluster
   * remainder. This doesn't interpret opaque configuration content. */
  sg_effect_operand_bytes_t setting_opaque_value_grammars;
  /* Optional policy-declared values of selected configuration profiles.
   * Each consecutive triple of netstrings is (declared opaque selector,
   * exact profile operand, exact effective value). A zero-width operand
   * normally names a no-operand opaque flag or an omitted optional value. To
   * declare an explicitly empty operand instead, suffix the value-taking
   * selector in the triple with '=' and use a zero-width operand. This applies
   * only to argument forms admitted by the selector's grammar and never matches
   * an omission. A zero-width effective value says this profile contributes no
   * setting; only the configuration layer clears (or keeps its prior value in
   * overlay mode). With setting_empty_is_value, prefix the selector with '='
   * to instead install a present empty value. For example, '=--config='
   * identifies an explicitly empty operand which contributes an empty value.
   * Prefix the selector with '!' (before an optional '=' prefix) when
   * an admitted profile also clears the preceding explicit choice. Later
   * explicit values still obey the configured precedence. An unproved
   * occurrence of such a selector cannot preserve the earlier choice.
   * Prefix a zero-contribution row with '~' (or '!~' after the explicit
   * reset prefix) to clear the prior configuration layer even in overlay
   * mode. A plain zero-contribution row remains a no-op in overlay mode.
   * A reset row selected through typed environment fallback is not an
   * omission that may expose the next profile.
   * After any reset, empty-value, and pathname-form prefixes, '+' limits
   * a row to an argv selector and '@' limits it to a typed environment
   * request. Unqualified rows accept both. Disjoint channels can declare
   * different values for the same key; the wrong channel stays opaque.
   * An undeclared profile remains opaque. Short flags in
   * admitted clusters are evaluated in order. This does not inspect any file.
   */
  sg_effect_operand_bytes_t setting_named_profile_values;
  /* Optional netstring pairs (value-taking alias, canonical selector).
   * Share the canonical selector's profile declarations, including explicit
   * empty or omitted values, without changing how either spelling consumes
   * argv. Sources cannot name their own profiles or be alias targets. */
  sg_effect_operand_bytes_t setting_named_profile_aliases;
  /* Use named profile declarations only when the option field and any
   * separate selector field are source literal, not expanded bytes.
   * Otherwise the selected configuration layer stays opaque. */
  bool setting_named_profile_require_literal;
  /* Require the profile option control itself to be literal, without
   * forcing a separately resolved pathname or profile label to be literal.
   * For dynamic attached values, the control prefix must be plain source
   * bytes in a one-field word. A synthesized control leaves the layer opaque.
   */
  bool setting_named_profile_require_literal_control;
  /* Each nonempty named profile operand denotes a canonical absolute lexical
   * pathname. A direct relative request uses its modeled CWD; a helper uses
   * its independently declared directory operand, not a guessed wrapper
   * CWD. Covered alternatives are checked independently. Omissions and
   * explicitly empty operands retain their existing grammar. Before a row's
   * selector, after any existing reset/value prefixes, put '^' to require an
   * absolute request or '%' to require a relative request for that nonempty
   * path. Raw spelling is checked before crediting the canonical row, including
   * for typed environment profile requests. A different form stays opaque.
   * A selector/path pair may have disjoint absolute and relative rows with
   * different values. An unqualified row overlaps both and must stand alone.
   * Authored rows do not prove file contents, existence, identity or symlink
   * behavior. */
  bool setting_named_profile_lexical_path;
  /* Instead of last-wins between the explicit and opaque layers, declare
   * that any valid explicit value outranks opaque configuration regardless
   * of argv order. A selected opaque source still blocks environment
   * fallback when no explicit value exists. A declared fallback marker
   * clears both selections; precedence applies only to explicit values
   * and opaque selectors after the most recent unconsumed reset. */
  bool setting_explicit_over_opaque;
  /* Conversely, an active opaque source owns the setting regardless of
   * a later explicit request. An opaque-only reset exposes any retained
   * explicit value, while a full reset clears both. No content or default
   * is inferred for an opaque source. Mutually exclusive with the flag
   * above; only for an admitted model declaring an opaque selector. */
  bool setting_opaque_over_explicit;
  /* In an overlay-style configuration grammar, a declared profile that
   * contributes no value leaves the preceding configuration selection
   * untouched. Without this flag it clears that layer. An unknown profile
   * is not a no-op; explicit reset markers still clear what they declare. */
  bool setting_named_profiles_overlay;
  /* Require the selected explicit setting to originate in literal argv
   * fields. A separate option and value must both be literal. Applies to
   * declared value-bearing flags as well as attached and split values.
   * Nonliteral selected values are unproved, not absent; later explicit
   * selections and the declared resets still take effect. Independent
   * configuration selectors use setting_named_profile_require_literal. */
  bool setting_explicit_require_literal;
  /* Require the option control spelling to be source literal, while a
   * split or attached setting value may be computed. A dynamic attached
   * word must have a literal plain prefix through the value-taking option
   * (including "=" for a long option) and contribute exactly one field.
   * Expanded controls stay unproved and do not expose fallback. */
  bool setting_explicit_require_control_literal;
  /* The first declared explicit request owns this layer until an authored
   * explicit-layer reset. Later occurrences still obey the option grammar
   * but do not replace the first choice or its unknown evidence. An
   * ignored occurrence does not outrank a later configuration source. */
  bool setting_first_explicit_wins;
  /* The first contributing configuration request, including an opaque
   * one, owns that layer until an authored standalone configuration or full
   * reset. Later selectors are consumed by the grammar but their profile
   * rows cannot replace the selection or apply row-local resets. An omitted
   * value does not acquire the layer. Explicit and environment precedence
   * are otherwise unchanged. */
  bool setting_first_configuration_wins;
  /* Require an eligible declared argv profile row for every configuration
   * request, not just the winning one. A consumed data field is not a request.
   * Neither precedence nor a later reset certifies an undeclared request. */
  bool setting_requires_declared_argv_profiles;
  /* Optionally restrict every parsed argv profile request to specific
   * declared rows (bit zero is row one), independent of the winner.
   * Zero leaves every declared row eligible. An unresolved row cannot
   * establish membership; a proved different row violates the contract,
   * even when a preceding independently parsed request was unresolved.
   * For lexical pathname profiles, a proved relative suffix can exclude
   * all eligible rows without establishing an absolute launch directory. */
  uint8_t setting_allowed_requested_profile_rows;
  /* Require source-literal fields for selected setting grammar controls:
   * stop boundaries, resets, opaque option selectors and skipped value
   * options. The payload consumed by a skip is not itself a control.
   * Expanded controls leave the whole option projection unproved. This
   * is separate from checking the selected explicit or profile value. */
  bool setting_controls_require_literal;
} sg_effect_operand_model_t;
/* Source evaluation retains the export-assignment source census for declared
 * operand models. A borrowed graph must request capture_launch_env when
 * adjudicating logical arguments supplied by those assignments. */

typedef enum {
  SG_EFFECT_PATH_EXACT = 0,
  SG_EFFECT_PATH_IN_TREE,
  SG_EFFECT_PATH_OUTSIDE_TREE,
  /* Unary captured pathname opens can use one to eight framed canonical
   * absolute roots, as for CWD_IN_TREES. The complement requires a
   * represented absolute path outside every root. */
  SG_EFFECT_PATH_IN_TREES,
  SG_EFFECT_PATH_OUTSIDE_TREES,
} sg_effect_path_match_t;

/* Scope of the original pathname open, not which command duplicated it. */
typedef enum {
  SG_EFFECT_AUX_OPEN_ANY = 0,
  SG_EFFECT_AUX_OPEN_AT_COMMAND,
  SG_EFFECT_AUX_OPEN_ELSEWHERE
} sg_effect_aux_open_origin_t;

/* Provenance of admitted helper arguments that select wrapper bindings. */
typedef enum {
  SG_EFFECT_HELPER_BINDING_LITERAL_DESCRIPTOR = 1u << 0,
  SG_EFFECT_HELPER_BINDING_LITERAL_PATH = 1u << 1,
} sg_effect_helper_binding_literal_t;

typedef enum {
  SG_EFFECT_STANDARD_PATH_ANY = 0,
  SG_EFFECT_STANDARD_PATH_REQUESTED,
  SG_EFFECT_STANDARD_PATH_NOT_REQUESTED,
} sg_effect_standard_path_request_t;

typedef enum {
  SG_EFFECT_PATH_LIST_REQUEST_ANY = 0,
  SG_EFFECT_PATH_LIST_REQUEST_BARE,
  SG_EFFECT_PATH_LIST_REQUEST_EXPLICIT,
  SG_EFFECT_PATH_LIST_REQUEST_ABSOLUTE,
  SG_EFFECT_PATH_LIST_REQUEST_RELATIVE,
} sg_effect_path_list_request_t;

typedef struct {
  sg_effect_kind_t kind;
  union {
    /* COMMAND_UMASK and FILE_SETUP_UMASK: disjoint bit masks in 0000..0777.
     * At least one mask must be nonzero. */
    uint16_t required_umask;
    /* Inclusive seconds for COMMAND_CPU_SOFT_LIMIT, zero is a bound. */
    uint32_t maximum_cpu_seconds;
    /* Inclusive process limit for COMMAND_NPROC_SOFT_LIMIT. */
    uint32_t maximum_processes;
    uint32_t maximum_virtual_memory_kib;  /* Inclusive KiB for AS. */
    uint32_t maximum_stack_kib;           /* Inclusive KiB for STACK. */
    uint32_t maximum_data_segment_kib;    /* Inclusive KiB for DATA. */
    uint32_t maximum_core_file_kib;       /* Inclusive KiB for CORE. */
    uint32_t maximum_message_queue_bytes; /* Inclusive bytes for MSGQUEUE. */
    uint32_t maximum_pending_signals;     /* Inclusive count for SIGPENDING. */
    uint32_t maximum_realtime_priority;   /* Inclusive level for RTPRIO. */
    uint32_t maximum_realtime_microseconds; /* Inclusive usec for RTTIME. */
    uint32_t maximum_nice_limit;            /* Inclusive raw Bash -e value. */
    uint32_t maximum_file_size_kib;         /* Inclusive KiB for FSIZE. */
    uint32_t maximum_open_descriptors;      /* Inclusive count for NOFILE. */
    /* Common numeric view of the resource-specific maximums. */
    uint32_t maximum_soft_limit;
    /* COMMAND_HELPER_KEY only: nonzero index within the helper argv,
     * or start of its option scan when helper_data_marker is set. */
    uint32_t helper_key_argument;
    uint32_t helper_path_argument; /* Positive offset from the helper head. */
    /* Helper-relative argument, or for a single-field helper origin guard
     * with marked_field_from_end, distance from the admitted helper argv's
     * last field. Tail guards and helper-local marker scans retain their
     * existing forward coordinates. */
    uint32_t helper_value_argument;
    /* Final argv index, or a zero-based distance from its last field
     * when marked_field_from_end is set. Neither form selects argv[0]. */
    uint32_t marked_field_argument;
    /* One SHELL_DEP_EDGE_FLAG_FILE_TEST_* bit for FILE_PREDICATE_RESULT,
     * or one SHELL_FILE_COMPARE_* value for FILE_COMPARISON_RESULT. */
    uint32_t file_predicate_flag;
    /* Nonempty subset of explicit, inherited and no-read stdin classes. */
    uint16_t allowed_stdin_routes;
    uint16_t output_descriptor;    /* fd 1 or 2 for output predicates. */
    uint16_t workspace_descriptor; /* fd 0–9 for
                                      DESCRIPTOR_FILE_IN_OPERAND_TREE. */
    /* AUX_FD_* only. Zero selects every open; otherwise use a bit
     * union of 1u << SHELL_DEP_PATH_OPEN_{READ,APPEND,TRUNCATE,READ_WRITE}.
     * Unclassified opens cannot prove that they lack a selected mode. */
    uint8_t auxiliary_open_modes;
    /* sg_effect_path_match_t for retained file reads, outputs and opens.
     * Tree modes require a canonical absolute root without parent
     * components. Unknown identities and retained parent components
     * are unknown in either tree mode. Exact matching is the default.
     * This is lexical membership, not on-disk containment. */
    uint16_t file_path_match;
  };
  uint16_t forbidden_umask;
  /* Also permit a bounded exact cover to prove a violation when every
   * possible mask fails but its conflicting bit may differ by route. */
  bool umask_cover_violations;
  /* Wrapper standard-descriptor policy fields. */
  uint8_t wrapper_route_descriptor; /* fd 0–2. */
  uint8_t allowed_wrapper_routes;   /* Nonempty input or output classes. */
  uint8_t allowed_wrapper_nonfile_routes; /* Scoped path-or-route only. */
  /* sg_effect_path_match_t for file setup attributes. A tree union
   * frames one to eight canonical roots. With setup_path_at_open_cwd,
   * those roots are relative to the original open. Zero is exact.
   * Separate from numeric bounds above. */
  union {
    /* SG_EFFECT_EDITOR_OPTION_WRITE only; sg_effect_editor_scope_t. */
    uint8_t editor_option_scope;
    uint8_t setup_file_path_match;
    uint8_t minimum_auxiliary_files; /* Inclusive for auxiliary file counts. */
    uint8_t helper_second_path_argument; /* Positive helper-relative index. */
    uint8_t helper_binding_descriptor;   /* Helper operand binding: fixed fd. */
    /* Positive helper-relative index, or a zero-based distance from its
     * last field when marked_field_from_end is set. */
    uint8_t helper_marked_field_argument;
    /* For helper source glob/count rules: a positive parser word index in
     * the wrapper source, before expansion; zero selects by spelling only.
     * With marked_field_from_end this is instead a distance from the last
     * source word, including zero for the last word. The selected occurrence
     * must also match source_spelling. */
    uint8_t helper_glob_source_word;
  };
  /* FSIZE and umask accept APPEND, TRUNCATE and READ_WRITE at setup.
   * NOFILE also accepts READ. Zero selects all applicable modes. */
  union {
    uint8_t setup_path_open_modes;
    uint8_t
        helper_binding_output_modes;   /* Optional original WRITE_FILE bits. */
    uint8_t helper_binding_open_modes; /* Original auxiliary pathname modes. */
    uint8_t maximum_auxiliary_files; /* Inclusive for auxiliary file counts. */
    /* Nonempty enable/disable mask using SHELL_EDITOR_* bits and shift. */
    uint8_t editor_option_writes;
    uint8_t editor_option_required; /* For COMMAND_EDITOR_OPTION_STATE. */
  };
  /* Producer descriptor for STDIN_PIPE_FROM and the first clause of a
   * paired pipe environment or key rule: 0 or 1 for stdout, 2 for stderr.
   * The consumer defaults to stdin. */
  union {
    /* SG_EFFECT_EDITOR_OPTION_WRITE only. Select the builtin's raw
     * success or failure with SHELL_STATUS_* bits, or zero for either.
     * List negation is not a change to the original return phase. */
    uint8_t editor_option_return_mask;
    uint8_t pipe_producer_descriptor;
    uint8_t auxiliary_peer_descriptor; /* For AUX_FD_*_FILES_DISTINCT. */
  };
  /* For effective environment checks of one surviving file descriptor,
   * interpret relative values at that pathname's original open directory
   * instead of the selected command's launch directory. Requires
   * relative_environment_root. The effective value still belongs to
   * the launch; it need not have been set at the original open. */
  bool workspace_root_at_original_open;
  /* In an effective helper directory, pathname, or executable check, anchor
   * relative environment root entries at the independently declared helper
   * directory, not the wrapper CWD. Values still come from the wrapper's
   * effective environment; absolute roots are unchanged. */
  bool helper_environment_root_at_declared_directory;
  /* For positive effective workspace CWD, declared pathname, retained
   * binding, executable and fixed launch search-list requests, require a
   * command-local assignment to supply the winning value. This does not select
   * the FILE open's provenance; an earlier open may supply the checked
   * pathname. Neither an earlier export nor an ambient value can discharge the
   * requirement. In a precedence list, a local later name cannot override an
   * earlier one. For unary workspace pathname attempt budgets, a known
   * invocation with no eligible local winner is outside the counted scope. */
  bool workspace_root_requires_command_assignment;
  /* On positive direct or helper workspace checks, workspace pathname
   * budgets, parent workspace scopes for pending jobs or completion, and
   * fixed launch search lists, select carried export state rather than a
   * command-local assignment. Exec setup has its own entry-export rules. An
   * equal local override is not inherited. A known local winner contributes
   * zero to such a budget and does not expose a lower-priority inherited value.
   * Unknown eligible values stay unresolved; an approved empty tail needs no
   * root by itself. */
  bool workspace_root_requires_inherited_export;

  /* For *_IN_ENV_TREE launch predicates only. A canonical relative root
   * (or .) in the named effective value can be anchored at the invocation's
   * proved CWD. Without a known CWD, a direct or independently admitted
   * helper executable may still compare a parent-free relative request
   * with an effective root at the same declared anchor. An absolute spelling
   * is not inferred; unresolved parents are not accepted as a declaration. */
  union {
    bool relative_environment_root;
    /* On supported standard-descriptor file-in-tree clauses (including
     * unary checks, declared background access roles and independently
     * admitted wrapper/helper forms), path carries
     * one to eight framed canonical roots instead of one lexical root.
     * With scope_path_at_command_cwd, every framed root is relative to the
     * selected invocation's proved directory. Checks the surviving binding,
     * not earlier opens or later helper effects. Fixed-tree single pathname
     * roles also accept absolute unions. Helper executable and directory
     * requests accept absolute or explicitly wrapper-relative root unions. */
    bool launch_root_union;
  };
  /* For FSIZE, NOFILE and umask, path is a canonical relative selector
   * anchored at the original open's proved absolute CWD. "." is the CWD
   * itself. Otherwise these selectors keep the absolute-path contract. */
  /* Explicit executable root lists also accept invocation-relative roots.
   * A parent-free relative request can be compared in that same anchor
   * even when its absolute spelling is unknown. A helper executable list
   * needs the wrapper's CWD contract. This is not a filesystem check. */
  /* PATH_TAIL_{IN,OUTSIDE}_TREES and unary HELPER_FILE_TAIL_{IN,OUTSIDE}_TREES
   * may instead frame canonical relative roots, checked in the same CWD
   * lane as their fields. A helper must declare the invocation-CWD contract.
   * Helper attempt budgets use that same per-field scope. */
  /* BACKGROUND_OPEN_IN_SCOPE also accepts this for each captured open. */
  union {
    /* Also applies to selected pipeline setup-status, prior outcomes,
     * and captured-open cleanup/freshness. A relative scope yields one
     * resolved lexical key per occurrence, not a single relative key. */
    bool setup_path_at_open_cwd;
    bool scope_path_at_command_cwd; /* Declared tail or retained file scope. */
    /* SG_EFFECT_EDITOR_OPTION_WRITE only. Require proof that a selected
     * value changes on every modeled entry to this invocation rather than
     * just detecting its assignment. Unknown entry values are not proof. */
    bool editor_option_requires_change;
  };
  /* For an environment workspace rule, use environment_precedence
   * instead of environment_name. The first present
   * variable supplies the complete root or root list. An empty present value is
   * invalid, not a fallback; an opaque first possible winner stays unknown. */
  bool workspace_root_precedence;
  /* Positive workspace list predicates for CWD, declared paths, retained
   * files, and traversal roles: use this one-based root-list member. Zero
   * keeps union semantics. The full list grammar must be valid; a valid
   * shorter list has no eligible root. Only the selected root requires
   * CWD resolution. This selects an authored role, not a search order. */
  uint8_t workspace_root_position;
  /* On CWD_IN_ENV_PATH_LIST, use its deepest lexical containing root,
   * rather than a fixed slot or an existential match. Background pending
   * budgets and qualified completion selectors can use this root as their
   * key. A direct FILE_TAIL_IN_ENV_PATH_LIST per-workspace pathname budget
   * may also choose its invocation/checkpoint key by CWD. A direct
   * TARGET_TAIL_BELOW_WORKSPACE can require the declared traversal root
   * to use the launch's workspace rather than selecting its own. Its
   * helper counterpart selects from the admitted helper directory, not
   * the wrapper's CWD. A standalone checkpoint still selects from its
   * own CWD; relative root declarations at that checkpoint use that CWD.
   * For these tails depth and strictness constrain the path roles, not
   * the CWD used to choose. Equal-depth roots keep authored order;
   * an unrepresented CWD cannot prove ownership. */
  bool workspace_cwd_most_specific_root;
  /* For ARG_IN_MARKED_TAIL, HELPER_ARG_IN_MARKED_TAIL and single-field
   * helper origin guards, count the selected final argument from the
   * end. A joined origin and placement must use the same boundary and
   * distance. Helper-local marker discovery still scans forward. Helper
   * source glob/count rules instead count parser words (see their selector). */
  bool marked_field_from_end;
  /* On COMMAND_PATH_TAIL_IN_{TREE,TREES,CWD_TREE} and
   * COMMAND_FILE_TAIL_IN_ENV_{TREE,PATH_LIST}, and the helper file tail
   * tree selectors, require each request to be
   * a strict lexical descendant of at least one applicable root.
   * A root by itself does not satisfy its own tree. Also supported by
   * fixed-tree declared single pathnames and effective-environment
   * membership for CWD, declared operands and retained standard or
   * selected auxiliary files, and descriptor membership under a declared
   * workspace operand. */
  bool path_tail_strict;
  /* On positive fixed or effective root-list tail requirements and
   * AUX_FD_FILES_IN_ENV_PATH_LIST, every selected pathname on one modeled
   * route must share a containing root. Other routes may
   * use a different approved root. Strict membership and depth still
   * apply to each request relative to that root. */
  bool path_tail_common_root;
  /* On unary direct or admitted-helper effective workspace tails, each
   * requested path belongs to its most-specific lexical containing root,
   * with authored order breaking ties. All selected paths must have the
   * same owner, including a declared traversal root, selected directories,
   * retained descriptor paths,
   * and original setup opens. A broader root cannot substitute when the owning
   * root fails strictness or depth. Unanchored competitors leave ownership
   * uncertain. This is not on-disk containment. */
  bool path_tail_common_most_specific_workspace;
  /* On direct or independently admitted helper effective root-list tails
   * with path_tail_common_root, include surviving auxiliary file slots
   * selected by auxiliary_descriptor/open_modes. Traversal tails use the
   * traversal_workspace_auxiliary_* selectors; those capabilities
   * share the workspace root, not the traversal target's depth and strictness.
   * Original opening directories are independent of argv and helper
   * execution directories. Missing capture is not an empty set. */
  bool path_tail_include_auxiliary_files;
  /* Add surviving standard file bindings to the same common-root proof,
   * for descriptors selected by bits 0–2. Proved local non-file routes
   * add no pathname. Unknown or ambient bindings do not prove containment. */
  uint8_t path_tail_workspace_stdio;
  /* Require each selected surviving file capability in the common-root
   * check to have been opened at this launcher or independently earlier.
   * Uses SG_EFFECT_AUX_OPEN_*; zero leaves origin unconstrained. This
   * grades origin, not scope membership, and never qualifies setup-only
   * attempts or claims actual file use by a helper. */
  uint8_t path_tail_workspace_binding_origin;

  /* Add selected local pathname setup attempts to the common-root proof,
   * even when a later redirection replaces or closes the binding. Mask
   * uses 1u << SHELL_DEP_PATH_OPEN_*; zero adds no attempts. This selects
   * the invocation's own shell setup, not an external helper's opens. */
  uint8_t path_tail_workspace_setup_modes;

  /* On positive effective root-list tails with a common root, include
   * the launch directory, the separate declared helper directory, or
   * both in the same workspace proof. For a traversal tail, the directory
   * must share the workspace that contains its declared traversal root;
   * targets must still satisfy their independent traversal-relative check.
   * The helper selection requires its own directory operand. Target
   * depth/strictness does not apply to these directories. */
  uint8_t
      path_tail_workspace_directories; /* sg_effect_workspace_directory_scope_t
                                          bits. */
  /* Include the independently admitted helper's explicit executable
   * pathname in the common workspace proof, even for an empty target tail.
   * Relative requests need the declared helper or invocation directory.
   * Bare names stay unproved; this does not assert lookup or a file identity.
   */
  bool path_tail_workspace_include_helper_executable;

  /* On an unscoped fixed ENV_PATH_LIST_IN_TREES common-root rule, require
   * the selected explicit executable request to be a strict lexical
   * descendant of the same approved root as the whole list on that lane.
   * The list is still a launch value unless path_list_at_exec_setup is
   * selected. This neither performs lookup nor binds executable identity. */
  bool path_list_binds_executable;
  /* For a fixed ENV_PATH_LIST rule, check a setting before a certified
   * exec replacement, even when -c clears the child. A common-root list
   * may also bind the explicit request or its directory to that setup
   * value. This does not resolve or attest the target. */
  bool path_list_at_exec_setup;
  /* Optional shell_dep_exec_environment_t requirement for the certified
   * replacement. Zero leaves the child environment form unconstrained.
   * This compares Bash's clear/preserve request, not the target's actual
   * subsequent environment or execution. */
  uint8_t path_list_exec_environment;
  /* Admit a proved incoming export when there is no explicit local setting.
   * The command's own assignment, even opaque, shadows the incoming export. */
  bool path_list_exec_accepts_entry_export;
  /* Admit only a proved incoming export for exec setup. Even an equal
   * command-local assignment fails this origin requirement. Mutually
   * exclusive with accepting either a local value or an incoming export. */
  bool path_list_exec_requires_entry_export;
  /* Also require a list entry to equal the explicit executable request's
   * lexical parent directory on that same launch lane. Requires
   * path_list_binds_executable. This does not resolve a bare command name
   * or assert that the search would find or execute that file. */
  bool path_list_includes_executable_directory;
  /* Require the executable's containing directory at this one-based
   * position of the effective list, not merely somewhere in it.
   * Zero leaves the position unconstrained. Requires the directory and
   * explicit executable checks; this does not assert runtime lookup. */
  uint8_t path_list_executable_directory_position;
  /* Require the bound executable's exact directory in the absolute
   * prefix of the list, before the first CWD-dependent fallback (including
   * an admitted empty component). Other absolute directories may precede
   * it. When a position is selected, that slot must be in the prefix.
   * This checks the declared list, not which image the shell would run. */
  bool path_list_executable_precedes_relative;
  /* Require the bound executable directory before all entries in these
   * framed absolute lexical subtrees. An entry cannot be its own preceding
   * witness. A relative entry with an unproved anchor can be a possible
   * competitor. The list is copied on install and says nothing about lookup. */
  sg_effect_operand_bytes_t path_list_executable_before_subtrees;
  /* Also treat directories ending in an authored complete-component
   * suffix as competitors, regardless of which approved root supplies
   * them. A framed relative suffix is not a substring or glob. The
   * same executable directory may not be its own competing entry. */
  sg_effect_operand_bytes_t path_list_executable_before_directory_suffixes;

  /* On fixed environment search lists and executable-request environment
   * lists admitting relative entries, interpret a zero-width component as the
   * modeled launch CWD, or the declared helper anchor when selected. An
   * assigned empty value supplies one component. Components keep their
   * original position and must meet the same root, order and depth checks.
   * An absent variable does not contribute a component. This is a declared
   * list grammar and does not attest executable lookup. */
  bool path_list_empty_component_is_cwd;
  /* Fixed search lists admitting empty components only. If nonzero,
   * allow a raw zero-width component only at these first eight slots
   * (bit zero is first). The required mask also demands those slots
   * exist and contain an empty component. An explicit "." is not an
   * empty component even when both anchor to the same directory. */
  uint8_t path_list_allowed_empty_slots;
  uint8_t path_list_required_empty_slots;

  /* Inclusive cardinality for a fixed environment search-list policy.
   * Zero disables the corresponding endpoint. Count authored directory
   * components, not distinct filesystem directories or approved trees.
   * An admitted empty component occupies one slot, even if its CWD
   * cannot be proved. Neither endpoint infers executable lookup. */
  uint16_t path_list_minimum_components;
  uint16_t path_list_maximum_components;

  /* Require pairwise different lexical directories in a fixed search list.
   * For this proof, author a maximum of at most eight components.
   * Raw spelling differences do not distinguish relative and absolute
   * aliases on the same CWD lane. Filesystem aliases remain out of scope. */
  bool path_list_requires_distinct_components;

  /* For fixed search lists, constrain the lexical form of selected
   * components before joining them to a launch directory. Bit zero denotes
   * the first component. Masks are disjoint, and a requested position must
   * exist. An admitted empty component is treated as relative. This does
   * not establish an absolute or relative runtime lookup result. */
  uint8_t path_list_absolute_components;
  uint8_t path_list_relative_components;

  /* On ENV_PATH_LIST_IN_TREES instead of path_tail_common_root:
   * classify each requested directory by its first containing approved
   * tree. Require the resulting indices to be nondecreasing. Overlapping
   * trees use authored order, not an inferred filesystem lookup order. */
  bool path_list_preserves_root_order;
  /* Optional mask of authored ENV_PATH_LIST_IN_TREES roots that must
   * each be represented by at least one requested directory. Bit zero
   * denotes the first root. One entry credits its first containing root
   * only, even when roots overlap. Each launch CWD lane is checked
   * separately. Cannot be combined with path_tail_common_root. */
  uint8_t path_list_required_roots;
  /* On ENV_PATH_LIST_IN_TREES, a nonzero mask at any of the first eight
   * original positions requires that component and at least one of its
   * selected approved roots. Unlike root-order classification, overlapping
   * roots may satisfy a position without consuming a different first root.
   * Zero places no additional constraint; not for a common-root policy. */
  uint8_t path_list_position_allowed_roots[8];
  /* On fixed search lists, require each represented directory to end in
   * these whole lexical components (for example "release/bin"). Relative
   * entries and authored empty components use their own launch CWD lane.
   * Copied on install; does not assert filesystem identity or lookup. */
  sg_effect_operand_bytes_t path_list_directory_suffix;
  /* Fixed search lists can additionally assign different canonical directory
   * suffixes to the first eight positions. Each frame is one position; an
   * empty frame leaves that slot unconstrained. A nonempty frame requires
   * the corresponding component to exist. Copied on install. */
  sg_effect_operand_bytes_t path_list_position_directory_suffixes;
  /* On unary scoped pathname tails with a declared path_window_marker, or
   * with a separately admitted helper_data_marker,
   * permit exactly zero targets in the located data window of an admitted
   * argv. Use only if this invocation does not have a default target.
   * Missing/consumed delimiters, missing offsets or missing footer fields
   * are not empty tails. Use an independent source-word policy to require
   * proof of why an occurrence contributed no targets. A declared
   * traversal root still has to satisfy its own scope with zero targets. */
  bool path_tail_allow_empty;
  /* On an explicitly empty direct or admitted helper pathname window
   * with a fixed, invocation-relative or declared traversal root, require
   * a certified pathname erasure at the exact logical data boundary.
   * Merely omitting the target or supplying ordinary empty expansion
   * bytes leaves the role unproved. It says nothing about matched paths. */
  bool path_tail_empty_requires_glob_erasure;
  /* Alternative empty-window contract: a valid declared boundary must
   * have no source word contributing or disappearing at the empty target
   * slot. Even a certified zero-field glob is not a deliberate omission. */
  bool path_tail_empty_requires_no_source_words;

  /* On unary pathname-tail checks or workspace traversal budgets, require
   * targets to be source literals, quote-protected, or certified free of
   * retained pathname fallbacks. Only the declared data window contributes.
   * A budget counts no definite attempts from an unproved window and
   * cannot treat it as a complete upper bound. May be combined with the
   * separate certified empty-window requirement. */
  bool path_tail_requires_no_glob_fallback;
  /* In addition, each selected pathname field must be a certified real
   * match. A known literal or fallback inside the target window fails;
   * a sibling literal outside it is not part of this proof. */
  bool path_tail_requires_pathname_matches;
  /* Admit a nonempty target only when its source is a static literal or
   * the selected field is a certified pathname match. A resolved scalar
   * or a literal sibling produced by a dynamic word is not a source
   * literal. Unclassified output remains unknown. */
  bool path_tail_requires_literal_or_pathname_match;
  /* Also require every zero-field expansion in the selected window to
   * carry an exact pathname-erasure certificate, even when other words
   * still supply targets. Requires no_glob_fallback and, if allowing an
   * empty window, empty_requires_glob_erasure. Erasures outside the
   * selected window do not count. */
  bool path_tail_requires_all_erasures_certified;
  /* Minimum number of certified actual pathname matches in the selected
   * nonempty window. Zero disables this check. Literal siblings and
   * retained patterns do not contribute to the minimum. Independently
   * require no fallback, or cap fallbacks, if the policy forbids them.
   * Positions outside the window do not count. Empty windows must be
   * separately admitted by certified erasure or no source words. */
  uint16_t path_tail_minimum_pathname_matches;
  /* Require this many distinct source-word occurrences to each contribute
   * a pathname match within the selected nonempty window. Multiple matches
   * from one occurrence contribute one. Zero disables the requirement. */
  uint16_t path_tail_minimum_matching_words;
  /* Require this many distinct source words to supply a certified match
   * inside the window or a certified zero-field pathname erasure at its
   * boundary. Retained patterns and ordinary fields do not qualify. Unlike
   * the matching-only minimum this also applies to an admitted empty
   * window. Requires no_glob_fallback, and an empty window needs the
   * explicit glob-erasure contract. */
  uint16_t path_tail_minimum_resolved_pathname_words;
  /* Require each allowed expansion spelling to occur in this window as
   * an actual match-producing word or a certified zero-field erasure.
   * Repeating one spelling cannot supply another mandatory source word.
   * Requires pathname_window_allowed_expansions in the operand model. */
  bool path_tail_requires_each_allowed_expansion;
  /* Bound each allowed spelling to one contributing source occurrence.
   * Count both certified matches and erasures, not the number of fields
   * produced. May be combined with requires_each to require exactly one
   * of each spelling. A repeat with incomplete evidence remains unknown. */
  bool path_tail_requires_unique_allowed_expansions;
  /* Require the exact source spellings of certified pathname attempts to
   * appear in declaration order, including erased words on the window
   * boundary and any admitted retained fallback. Repeated spellings use
   * their first declared row. This does not order fields within one word
   * or give unrelated literal operands a role. */
  bool path_tail_preserves_expansion_order;
  /* Select authored spelling rows that must produce a pathname match or
   * must erase: bit zero is the first allowed spelling. An erasure cannot
   * supply a match requirement, nor can a match supply an erasure. Masks
   * are disjoint; unresolved classification stays unproved. */
  uint8_t path_tail_required_matching_expansions;
  uint8_t path_tail_required_erased_expansions;
  /* Exceptions to no_glob_fallback, indexed by authored expansion spelling.
   * Only certified retained fields from those rows may be admitted. Their
   * path scope is still checked, and a retained word does not credit a
   * required match or erasure. Unclassified output remains unproved. */
  uint8_t path_tail_allowed_retained_expansions;
  /* Bound the number of retained unmatched fields per admitted spelling.
   * Zero disables the row limit; one excludes its retained fields. Only
   * fields in the selected window count, independent of actual matches. */
  uint16_t path_tail_expansion_fallback_maximum_plus_one[8];
  /* Minimum certified retained fields per admitted spelling. A match,
   * erasure, or literal with the same bytes provides no credit. Required
   * retained fields do not excuse the independent lexical target checks. */
  uint16_t path_tail_expansion_fallback_minimum[8];
  /* Quantitative shape by authored spelling row: total actual matched
   * fields inside the located window, summed over its occurrences.
   * Zero minimum has no effect; maximum_plus_one of one forbids matches
   * and zero disables that upper bound. Erasures contribute no fields. */
  struct {
    uint16_t minimum, maximum_plus_one;
  } path_tail_expansion_match_bounds[8];
  /* Bound distinct source occurrences of each authored spelling in the
   * selected window. A word contributes once for any certified match or
   * retained fallback in the window, or for certified erasure at its
   * boundary; ordinary fields do not count. A multi-field word is one
   * occurrence. This neither admits fallback nor replaces target limits. */
  struct {
    uint16_t minimum, maximum_plus_one; /* Zero upper denotes no cap. */
  } path_tail_expansion_occurrence_bounds[8];
  /* Bound certified zero-field pathname erasures by authored spelling.
   * Each erased occurrence counts once, including at a proved empty
   * window boundary. Resolved matches, retained fallbacks and ordinary
   * fields do not count. An unclassified zero-field occurrence remains
   * possible, not a certified erasure. */
  struct {
    uint16_t minimum, maximum_plus_one; /* Zero upper denotes no cap. */
  } path_tail_expansion_erasure_bounds[8];
  /* Cap one class of fields in the same declared nonempty window, or count
   * source words that erased or contributed a pathname match there. A zero
   * cap excludes only the specified class.
   * Incomplete classification remains unknown unless the certified bounds
   * decide the cap. With ERASED_WORDS_INCLUDING_EMPTY, also bound an empty
   * window admitted by certified erasure; other caps leave it independent.
   * This does not cap distinct files over routes. */
  uint16_t path_tail_pathname_cap;
  uint8_t path_tail_pathname_cap_kind; /* sg_effect_pathname_window_cap_t. */

  /* On unary declared traversal policies or workspace traversal budgets,
   * require the root itself to be an independent source-literal argv
   * field, including for a proved zero-target window. An unproved root
   * supplies neither a complete upper bound nor a definite excess for
   * that invocation. This does not certify targets or replace the root's
   * separate lexical scope check. */
  bool traversal_root_requires_source_literal;
  /* Require the authored attached option prefix on the root's selected
   * field to be unquoted literal source. The root payload can be a single
   * resolved expansion; an expansion that synthesizes the option itself
   * cannot qualify. This does not discover an option or change its slot. */
  bool traversal_root_requires_literal_prefix;
  /* Alternatively require the declared root to be the only field from
   * one source word certified as a genuine pathname match. This excludes
   * retained fallbacks, literals, and multiple fields from the same
   * expansion. The root must still pass its lexical workspace check. */
  bool traversal_root_requires_single_pathname_match;
  /* Optional framed exact source spellings for that certified root match,
   * distinct from the allowlist on target-window source words. The plan
   * owns the bytes; matching expanded pathname text does not qualify. */
  sg_effect_operand_bytes_t traversal_root_allowed_expansions;
  /* On direct/helper last-option set, range and paired-flag conditions, require
   * the winning selection to come from this declared origin as well as pass the
   * value comparison. A reset or shadowed selection is not evidence. On a
   * layered rule the environment origins require a value from the stated
   * profile, without a modeled default. ENVIRONMENT also applies to an
   * option-key endpoint with a declared command-local fallback profile. Other
   * nonzero origins do not admit environment fallback. */
  uint8_t setting_value_origin; /* sg_effect_setting_origin_t. */
  /* With a named-profile accepting origin, optionally require this
   * one-based row if a named profile supplies the winning value. Aliases name
   * the same canonical row; equal bytes supplied by a different row do not
   * qualify. With an environment-only origin and typed layered fallback,
   * applies instead to the named row selected by the winning environment
   * value; a directly compared fallback value cannot qualify. Zero accepts
   * any row. This does not read a config file. */
  uint8_t setting_required_named_row;
  /* Alternative to a single required row: bit zero selects row one,
   * bit one row two, etc. Applicable to the same named-profile origins.
   * Zero disables the set restriction; the two selectors cannot mix. */
  uint8_t setting_allowed_named_rows;

  /* Helper pathname, file-binding, executable or pathname-selected
   * setting requirements, and eligible helper pathname budgets: a
   * nonzero exact wrapper argv index before the independently admitted
   * helper head. The policy author declares that this operand is the
   * helper's canonical absolute directory. Resolve its relative requests
   * there without changing the wrapper's CWD or opens. Relative roots
   * declared in policy or read from the wrapper environment still use
   * the wrapper's own CWD. Mutually
   * exclusive with helper_file_relative_to_invocation. This is lexical
   * evidence, not proof of runtime behavior or executable lookup.
   * For a split or independently parsed attached option, use
   * SG_EFFECT_HELPER_DIRECTORY_OPTION_FIELD to select its actual resolved
   * field instead of a fixed index. A dynamically selected pathname-profile
   * directory must come from a single-field source word; fallback reuses
   * that admitted contribution. */
  uint8_t helper_directory_argument;
  /* Optional exact attached option prefix on the independently declared
   * directory field, such as "--cwd=". The remaining bytes provide the
   * canonical directory request. Copy on install; no command is implied. */
  sg_effect_operand_bytes_t helper_directory_prefix;
  /* Alternatively bind the directory field to the first independently
   * occurring literal long option declared in the outer value-taking
   * grammar. The decoded payload can still come from expansion. A field
   * consumed as data by another option cannot qualify as this control. */
  sg_effect_operand_bytes_t helper_directory_split_option;
  /* Use the last independently parsed split directory option instead of
   * the first. Only set this for wrappers whose authored grammar declares
   * last occurrence precedence. The declared field must be that winner. */
  bool helper_directory_split_option_uses_last;
  /* Also admit the same exact long control with an attached value.
   * A split and an attached occurrence compete in one authored order;
   * the winning control must be independently parsed and source literal. */
  bool helper_directory_option_accepts_attached;
  /* Require the attached option prefix itself to be unquoted literal source
   * at the start of a single contributing argv word. Its directory value
   * may still be an independently resolved expansion. Accepts a plain short
   * option or a long option with "=". Effective equal bytes are insufficient.
   */
  bool helper_directory_prefix_requires_literal;
  /* Also require that the literal attached long option occur as an
   * independent control in the outer grammar, not as another option's
   * payload. A prior split occurrence of the same option prevents this
   * first-control contract from selecting a later attached spelling. */
  bool helper_directory_prefix_requires_independent_option;
  /* On helper directory, executable and pathname-selected setting
   * selectors, and unary effective helper pathname tails, require it to
   * be an independent source-literal argv field.
   * Equal bytes from expansion do not establish this provenance. */
  bool helper_directory_require_source_literal;
  /* Also admit a canonical relative directory operand, including for
   * eligible helper pathname budgets and background access roles.
   * Project relative requests
   * in each known wrapper CWD lane before joining the verdicts. Effective
   * environment roots and redirections retain the wrapper's own anchors.
   * This neither changes the process directory nor proves on-disk identity. */
  bool helper_directory_relative_to_wrapper;
  /* On helper executable request selectors and a helper executable in a
   * common workspace proof, require that the independently
   * admitted helper head come from a static source word. Exact expanded
   * bytes alone do not prove executable provenance, even if they name the
   * same allowed lexical path. This does not certify runtime lookup. */
  bool helper_executable_require_source_literal;
  /* On HELPER_WRAPPER_AUX_IS_FILE, nonzero selects a distinct positional
   * field in the admitted helper argv as one decimal fd 3–9. Set
   * helper_binding_descriptor to zero. Unary checks, keyed prior-return
   * roles and supported completion selectors use the wrapper's retained
   * capability, not a presumed read, remapping or child behavior. Numbered
   * read or write roles can also join distinct background owners when the
   * policy declares compatible original open modes. */
  /* A unary HELPER_WRAPPER_STDIO_IS_FILE rule may instead select one
   * decimal standard fd 0–2 using this same field. Capture both input and
   * output bindings as needed; an output-mode requirement excludes fd 0.
   * This form does not assign a fixed read/write role for temporal joins. */
  uint8_t helper_binding_descriptor_argument;
  /* Optional exact attached option prefix in that descriptor argument
   * (for example, "--fd=" or "-F"). Its only suffix is the one admitted
   * descriptor digit. Empty preserves the positional digit grammar.
   * The installed rule owns the prefix, not any utility behavior. */
  sg_effect_operand_bytes_t helper_binding_descriptor_prefix;
  /* Require the chosen numbered descriptor or pathname operand (or both)
   * to come from an independent source-literal field after selecting the
   * admitted helper and any declared data marker. Equal expanded bytes
   * cannot establish the same binding proof. Descriptor provenance
   * requires a descriptor argument, not a policy-fixed fd. */
  uint8_t helper_binding_source_literals; /* sg_effect_helper_binding_literal_t
                                             bits */
  /* HELPER_WRAPPER_AUX_IS_FILE may also require the selected
   * retained pathname open to belong to the wrapper itself. An alias
   * of its own open qualifies; an inherited open does not. This says
   * nothing about a new inode, child use or the effects of setup. */
  bool helper_binding_require_local_open;
  /* sg_effect_aux_open_origin_t for helper standard or auxiliary pathname
   * bindings, including keyed prior-return roles, or a file-only
   * HELPER_WRAPPER_STDIO_FILE_IN_TREE. Retained graphs need the
   * corresponding original-open capture. ELSEWHERE requires a
   * pre-opened capability from another represented setup; AT_COMMAND
   * requires the wrapper's own open. Mutually exclusive with
   * helper_binding_require_local_open. */
  uint8_t helper_binding_open_origin;
  /* sg_effect_aux_open_origin_t for unary descriptor-to-operand or
   * environment workspace policy. Match pathname, mode and origin together.
   * A descriptor copy
   * does not make an inherited open local. Ambiguous origin does not
   * satisfy either grade. */
  union {
    uint8_t auxiliary_operand_open_origin;    /* AUX_FD_FILE_IS_OPERAND. */
    uint8_t workspace_descriptor_open_origin; /* Operand or environment
                                                 workspace. */
  };
  /* For a marked helper setting or helper option key, require the
   * outer wrapper delimiter itself to be an independent source-literal
   * field. The helper's setting controls have their own distinct origin
   * rules. Expanded delimiter bytes do not prove this boundary. */
  bool helper_setting_require_literal_boundary;
  /* On a command or helper key in a pipe comparison or keyed pending
   * budget, require the selected key field to be a source-literal argv
   * occurrence. Expanded equal bytes do not establish this contract. */
  union {
    bool pipe_key_require_source_literal;
    bool background_key_require_source_literal;
  };
  /* On an option key endpoint, compare the nonempty name of the winning
   * declared configuration profile instead of its projected setting value.
   * An explicit option, opaque profile, anonymous flag or empty selector
   * supplies no name. A typed environment fallback may also supply the
   * profile name. Cannot use lexical-directory comparison.
   * Matching policy labels say nothing about actual configuration files. */
  bool pipe_option_key_named_profile;
  /* On a lexical-directory pipe comparison, interpret relative setting
   * keys in this independently admitted helper's declared directory.
   * Applies to the selected option or its declared environment fallback.
   * An unproved helper directory gives no relative key. Absolute keys
   * do not depend on it. No actual chdir or filesystem identity is proved. */
  bool pipe_key_uses_helper_directory;
  /* Type an option-key endpoint's environment fallback as a named
   * profile request in this one-based opaque option vocabulary. Decode
   * only the actual precedence winner. Unknown and empty noncontributing
   * profiles do not expose a lower source. Zero compares raw bytes. */
  uint8_t pipe_option_key_environment_profile;
  /* Alternative to one uniform option: type each declared environment
   * name separately, in precedence order. A zero entry compares that
   * winner's raw value. A named-profile key or row selection cannot be
   * supplied by a raw winner. Trailing unused entries remain zero. */
  uint8_t pipe_option_key_environment_profile_by_name[4];

  /* A shell_flow_soft_limit_resource_t for FILE_SETUP_RESOURCE_LIMIT.
   * CPU is index zero; other selectors leave this field zero. */
  uint8_t setup_limit_resource;
  /* Select the inherited hard bound, not the soft operating limit.
   * A modeled resource must actually track a hard endpoint; FSIZE
   * does not. Interval units are those of the selected resource. */
  bool resource_hard_limit;
  /* Also require the soft bound to equal its hard endpoint at the
   * selected launch or pathname setup. Only ordered-count resources
   * supply this relation. This does not claim that the process cannot
   * change its hard cap or that it consumed the bounded resource. */
  union {
    bool resource_soft_equals_hard;
    bool cpu_soft_equals_hard; /* Retained spelling for CPU callers. */
  };
  /* Alternatively require a strictly lower soft endpoint at the selected
   * launch or original pathname setup, using the same ordered resource
   * relation. Equal endpoints disprove it; mixed possible relations are
   * unproved. Mutually exclusive with resource_soft_equals_hard. */
  bool resource_soft_below_hard;
  /* For ordered-count resources, require at least this much modeled
   * headroom (hard minus soft) in the resource's units at the same launch
   * or open. An unlimited hard endpoint over a finite soft one qualifies;
   * an unlimited soft endpoint does not. Zero disables this independent
   * check. Mutually exclusive with the two relation-only requests. */
  uint32_t minimum_resource_headroom;
  /* Complementary inclusive upper bound on the same modeled headroom.
   * Zero disables the upper bound; use resource_soft_equals_hard to
   * require exactly zero. Nonzero endpoints form one interval. An
   * infinite gap cannot establish a finite upper bound. */
  uint32_t maximum_resource_headroom;
  /* For STDOUT/STDERR_INHERITED_ROUTE only: a bit per original inherited
   * descriptor number 0–9, or zero to match any inherited destination.
   * Select the boundary endpoint after duplication, not the local
   * execution descriptor. This does not distinguish underlying OS files. */
  uint16_t inherited_output_destinations;
  /* For source-word field bounds and workspace traversal attempt budgets, count
   * only fields certified as actual pathname matches. Unknown expansion
   * provenance contributes a range; static or quote-protected source words,
   * confirmed erasure, and all-unmatched fallback contribute zero. Use instead
   * of a literal_fallback list. This does not certify the matched paths. */
  bool count_only_pathname_matches;
  /* For source-word bounds and workspace traversal attempt budgets,
   * count retained unmatched patterns instead of matches or literals.
   * Exact positions are known; unclassified provenance contributes a range.
   * Incompatible with match-only counting, a literal_fallback list,
   * or a traversal window that excludes retained fallbacks. */
  bool count_only_pathname_fallbacks;
  /* For source-word field bounds or workspace traversal budgets, count
   * ordinary fields rather than pathname matches or retained patterns. An
   * unclassified source word contributes a range. Do not combine with
   * another evidence metric or a literal_fallback list. */
  bool count_only_literal_fields;
  /* Unary workspace traversal route budgets: count source words erased by
   * pathname expansion, including those in an admitted empty target window.
   * Each erased word is one occurrence, not a path or a filesystem effect.
   * Lower bounds use certified erasures only, while an uncertified zero-field
   * word is possible. Only the invocation's declared root determines
   * workspace scope. A separate target-window source contract must be
   * established before the erasures count as proved attempts. Failure
   * or uncertainty in that contract cannot authorize an upper bound.
   * Incompatible with field metrics, path deduplication and separate
   * target-path scope. */
  bool count_only_pathname_erasures;
  /* Workspace traversal route budgets with a field-class filter:
   * each source word contributes at most one, if it supplies
   * an in-scope field of the chosen class. Counted fields outside the
   * resolved window or workspace cannot qualify the word. A positional
   * mask or a sufficient bounded census can prove attribution. Does not
   * count erased words; incompatible with lexical path deduplication. */
  bool count_pathname_contributing_words;
  /* NO_GLOB_FALLBACK selectors only, instead of literal_fallback. A
   * selected nonempty contribution must be certified as pathname matches,
   * ordinary literal fields, or their mixture with no retained unmatched
   * pattern. Ordinary expansion bytes alone are unknown; a
   * statically excluded pathname expansion cannot supply that evidence.
   * An exact erased
   * contribution is still admissible, distinct from a missing occurrence. */
  bool source_require_pathname_evidence;
  /* In addition, every field of a selected nonempty source occurrence
   * must be certified as a pathname match, with no literal siblings.
   * Unclassified fields are unknown. The occurrence and erasure flags
   * still independently decide whether empty contributions qualify. */
  bool source_require_pathname_matches;
  /* Additionally require that a zero-width contribution be certified as
   * pathname erasure. Otherwise a generic empty expansion is unknown.
   * Only valid with source_require_pathname_evidence; does not by itself
   * require that the selected source occurrence exists or that it matched. */
  bool source_require_pathname_erasure;
  /* Helper source-word guards only: the admitted helper shape declares
   * a positional data suffix at helper_path_argument. No inner delimiter
   * or option scanning is implied. A suffix may start at exact argv end. */
  bool helper_source_positional_tail;
  /* Marked direct and helper source-word or field-placement guards: reserve
   * this many final
   * logical fields outside the data window. A selected contribution must
   * fit wholly before this footer, without splitting any expansion.
   * For direct declared, scoped (including environment-rooted), background
   * declared, or helper pathname-tail selectors, exclude those logical
   * fields from the path role. The shape still matches the complete argv;
   * an insufficient footer or missing pathname tail is unproved unless
   * the selector explicitly admits an exact empty tail. */
  union {
    uint8_t source_footer_fields;
    uint8_t helper_glob_footer_fields;
    uint8_t path_footer_fields;
  };
  /* On pathname windows with a nonzero fixed footer, require each
   * reserved field to come from an independent source-literal word.
   * Expanded data cannot silently occupy a reserved control position.
   * This neither matches the footer's content nor proves its runtime use. */
  bool path_tail_requires_literal_footer;
  /* A source word contributing any target field must contribute all its
   * fields inside the declared data window. This does not require independent
   * source words for every target or forbid a separately produced footer. */
  bool path_tail_requires_whole_source_words;
  /* Direct or helper source-word guards: require a selected lexical
   * occurrence in the proved window. A missing occurrence is distinct
   * from a selected word that erased, or unavailable argv evidence. */
  union {
    bool source_require_occurrence;
    bool helper_require_source_occurrence;
  };
  /* On the same selectors as path_tail_strict and executable tree requests
   * (fixed or effective roots, direct or admitted helper), an optional
   * inclusive lexical depth measured from a root that actually contains the
   * target. Zero is unbounded, a root itself has depth zero, and an immediate
   * child has depth one. This does not constrain on-disk traversal. */
  uint16_t maximum_path_tail_depth;
  /* For traversal workspace capability filters, the auxiliary selection
   * is separate from the helper argv coordinate. Zero selects every
   * tracked fd or original mode, respectively. */
  uint8_t traversal_workspace_auxiliary_descriptor;
  uint8_t traversal_workspace_auxiliary_open_modes;
  /* On executable tree requests or a search list bound to an explicit
   * executable, require this exact canonical root-relative pathname. A
   * bound list must also fit inside a root satisfying the suffix. Installed
   * rules own these bytes; no executable lookup is inferred. */
  sg_effect_operand_bytes_t executable_root_suffix;
  /* For executable requests checked against an effective environment root
   * list, require the covering root at this one-based position. Zero accepts
   * any covering root. All entries must still form a valid declaration.
   * Position is about policy-authored roots, not OS executable lookup. */
  uint8_t executable_environment_root_position;
  /* On direct executable requests or fixed search-directory lists,
   * optional bits indexed by SHELL_DEP_COMMAND_{DIRECT,SEARCH,EXEC}.
   * Select the final resolved Bash wrapper before the command request.
   * Zero preserves the ordinary behavior. This is not a classification
   * of earlier wrappers and does not identify a runtime executable. */
  uint8_t executable_request_wrappers;
  /* On the same selectors, optionally require or exclude a literal -p
   * on that resolved wrapper. This does not claim that a search occurred. */
  uint8_t executable_standard_path_request;
  /* On a direct executable request, fixed search-directory list, or
   * independently admitted helper executable, constrain the request's
   * lexical form before anchoring it. For direct commands the effective
   * Bash argv head excludes any exec -a display name; for a helper its
   * admitted argv head excludes the wrapper's name and options.
   * Bare names qualify only for unbound lists. No lookup is inferred. */
  union {
    uint8_t path_list_executable_request; /* Retained list-policy name. */
    uint8_t executable_request_form;      /* sg_effect_path_list_request_t. */
  };
  /* On a declared traversal root, require an absolute or relative request
   * after the authored option prefix and before CWD anchoring. Relative
   * includes a single directory component. Equal normalized targets do
   * not establish this origin. Zero leaves the request form unconstrained. */
  uint8_t traversal_root_request_form; /* SG_EFFECT_PATH_LIST_REQUEST_* */
  /* On unary traversal rules, qualify every selected target request before
   * lexical normalization. The authored target prefix is not part of the
   * pathname. A proved empty window has no target to qualify. */
  uint8_t traversal_target_request_form; /* SG_EFFECT_PATH_LIST_REQUEST_* */
  /* Require the authored attached prefix on each selected target to
   * come from its own unquoted literal source word. A single resolved
   * payload can remain dynamic. Targets outside the selected window,
   * and an admitted empty window, supply no claim about this prefix. */
  bool traversal_target_requires_literal_prefix;
  /* On declared traversal policies only: independently bound the root
   * declaration relative to its containing approved root or workspace.
   * Zero places no root-depth bound. Target depth is measured from the
   * declared traversal root, never from the approved containing root. */
  uint16_t maximum_traversal_root_depth;
  /* Independently require the declared traversal root this many lexical
   * components below a containing approved root. Zero leaves the minimum
   * unbounded. Both endpoints and any common-root requirement must use
   * the same candidate root. This is not a bound on the target suffix. */
  uint16_t minimum_traversal_root_depth;
  /* On declared traversal policies, independently require this minimum
   * number of lexical components below the declared root for each target.
   * Zero preserves the strict-descendant requirement. The maximum, when
   * set, is maximum_path_tail_depth. No physical traversal is inferred. */
  uint16_t minimum_traversal_target_depth;
  /* On unary declared traversal tails, require pairwise distinct canonical
   * lexical targets in each admitted direct or helper directory lane.
   * Expanded aliases do not count as different paths. An unresolved
   * target cannot prove distinctness; this does not assert file identity. */
  bool traversal_requires_distinct_targets;
  /* On the same selectors, disallow duplicate targets and any target
   * that is a lexical ancestor of another target in that launch lane.
   * Similar component spellings are not overlap. No symlink or actual
   * traversal-time identity is inferred. */
  bool traversal_requires_nonoverlapping_targets;
  /* Framed canonical paths relative to the invocation's declared traversal
   * root. Exclude both descendants and ancestors of protected subtrees:
   * requesting an enclosing directory cannot certify protection for an
   * enclosed path. "." protects the whole declared root. Copied on install. */
  sg_effect_operand_bytes_t traversal_excluded_subtrees;
  /* Copied canonical root-relative subtree frames. Each target must be
   * inside at least one frame when the union is present; "." admits all
   * otherwise-valid descendants. This is not a filesystem containment check. */
  sg_effect_operand_bytes_t traversal_allowed_subtrees;
  /* Each selected allowed frame must receive at least one requested target.
   * Bit zero is the first frame; when frames overlap, only the first receives
   * credit. An unresolved target cannot supply proof of required coverage. */
  uint8_t traversal_required_target_subtrees;
  /* Independent occurrence ceilings for the eight allowed frames (zero
   * leaves a frame uncapped). Repeating an argument spends another slot.
   * The first matching frame owns the target, as for required coverage. */
  uint16_t traversal_subtree_maximum_targets[8];
  /* Independently cap the number of distinct canonical targets per zone,
   * rather than occurrences. Zero is uncapped. Repeated lexical aliases
   * cost one slot within the same launch lane. This cannot identify files
   * across symlinks or replacement. */
  uint16_t traversal_subtree_maximum_distinct_targets[8];
  /* Qualify the exact spelling of each target in selected authored zones
   * before CWD anchoring. Bit zero denotes the first allowed frame. The
   * masks must be disjoint; the first matching frame owns each target.
   * A modeled option prefix is removed before checking the request form. */
  uint8_t traversal_absolute_target_subtrees;
  uint8_t traversal_relative_target_subtrees;
  /* Independent depth bands measured from each first matching frame, not
   * from the declared traversal root. A frame itself has depth zero; an
   * immediate child has depth one. Zero maximum_plus_one is unbounded.
   * For ".", depth is measured from the traversal root. Lexical only. */
  struct {
    uint16_t minimum, maximum_plus_one;
  } traversal_subtree_target_depth[8];
  /* Disallow selecting the containing approved root itself. Another
   * approved ancestor may prove strict containment. Lexical only. */
  bool traversal_root_strict;

  union {
    /* Receiving fd (3 through SHELL_DEP_FD_MAX) for PIPE_OUTPUT_TO_AUXILIARY.
     */
    uint32_t pipe_receiver_descriptor;
    /* Pipeline original-open scope: numeric open descriptor plus one
     * (zero is unrestricted). Later descriptor copies do not change it. */
    uint32_t pipeline_open_descriptor_plus_one;
    /* BACKGROUND_OPEN_IN_SCOPE: the captured FILE open's original
     * descriptor plus one, not a later retained binding. Zero is any. */
    uint32_t background_open_descriptor_plus_one;
    /* For captured open findings, pathname attempt budgets, prior return
     * requirements, cleanup/freshness, pipeline setup status, and setup
     * umask or resource-limit requirements, select the original numeric fd
     * plus one. Later descriptor copies or replacement do
     * not change this selector. A single open is still counted once even when
     * several edges represent it. */
    uint32_t original_open_descriptor_plus_one;
  };
  /* Absolute lexical identity without terminating NUL. Optional for file
   * effects and required for the CWD and FD predicates.
   * Neither comparison nor normalization consults the filesystem.
   * Other kinds that take a byte span name it below. */
  union {
    const char *path;
    /* Exact Bash identifier, copied at install for COMMAND_ENV_PREFIX
     * COMMAND_ENV_ABSENT and COMMAND_CWD_IN_ENV_TREE. */
    const char *environment_name;
    /* Exact Bash identifier, copied at install for the protected-parameter
     * source predicates. */
    const char *protected_parameter;
    /* Colon-separated distinct Bash identifiers, highest priority first.
     * EFFECTIVE_PRECEDENCE appends '=' and the required nonempty value;
     * its IN_SET variant frames each allowed value after '='. Each name
     * and individual value are bounded by SG_EFFECT_MAX_OPERAND_TEXT.
     * Copied on install. */
    const char *environment_precedence;
    /* Exact nonempty operand value, copied at install for DESTINATION_IS. */
    const char *destination;
    /* Exact required value for COMMAND_LAST_SETTING_IS; normally nonempty. */
    const char *setting_value;
    /* Exact preceding argv field for ARG_IS_DATA; otherwise set
     * operand_prefix on the model for its attached-value form. */
    const char *argument_marker;
    /* Inclusive field-count bounds for WORD_FIELDS. Zero is a count. */
    size_t minimum_fields;
    size_t minimum_decimal;
    size_t minimum_operand_bytes;
    size_t required_mode_bits;
    /* Logical NAME, '=', and literal value bytes, copied at installation.
     * Each component is bounded by SG_EFFECT_MAX_OPERAND_TEXT. The value
     * may be empty. No shell quotation is applied. */
    const char *environment_assignment;
  };
  union {
    size_t path_length;
    size_t environment_name_length;
    size_t protected_parameter_length;
    size_t environment_precedence_length;
    size_t destination_length;
    size_t setting_value_length;
    size_t argument_marker_length;
    /* SIZE_MAX means no upper bound for WORD_FIELDS. */
    size_t maximum_fields;
    size_t maximum_decimal;
    size_t maximum_operand_bytes;
    size_t allowed_mode_bits;
    /* Inclusive lower bound for COMMAND_*_SOFT_LIMIT. Zero preserves an
     * upper-bound-only rule. REQUIRE needs the modeled range contained
     * in the interval; DENY_IF contributes only a proved disjoint range.
     * This is not a measurement of current usage or kernel headroom. */
    size_t minimum_soft_limit;
    size_t environment_assignment_length;
  };
  /* Optional borrowed Shelltype policies. Owner is the selected command,
   * file effect owner, or producer of a PIPE edge. Peer selects the
   * consumer for PIPE edges, the producer for STDIN_PIPE_FROM, or the
   * helper argv policy for COMMAND_ARGV_TAIL.
   * Matches exact argv (not wrapper-stripped). Source evaluation can use
   * proven expansion fields; a bare graph cannot recover those fields.
   * Non-command endpoints or unresolved argv are undecidable. */
  const st_policy_t *owner_policy;
  const st_policy_t *peer_policy;
  /* Required only for operand roles, otherwise NULL. Copied at install. */
  const sg_effect_operand_model_t *operand_model;
  uint8_t scoped_output_file_modes; /* Nonempty launch WRITE_FILE subset. */
  uint8_t allowed_nonfile_output_routes; /* PIPE, CLOSED or NONE. */
  union {
    /* Inclusive lower bound for pathname setup limits. */
    uint32_t minimum_setup_file_size_kib;
    uint32_t minimum_setup_open_descriptors;
    uint32_t minimum_setup_soft_limit;
    /* Zero selects all tracked auxiliary descriptors; or choose fd 3–9. */
    uint8_t auxiliary_descriptor;
    /* PATHNAME_OPEN_BUDGET, its CWD-tree variant and
     * BACKGROUND_OPEN_IN_SCOPE. Zero selects
     * every original mode;
     * otherwise use bits 1u << SHELL_DEP_PATH_OPEN_{READ,APPEND,
     * TRUNCATE,READ_WRITE}. Declared argv roles are separate attempts
     * and are not filtered by shell redirect modes. */
    /* For INPUT_OPEN or OUTPUT_OPEN findings, route budgets, prior
     * return requirements, and pipeline setup masking, intersect the
     * scope with its original read/write modes. Other direct-open actions
     * do not use this field. */
    uint16_t path_open_modes;
    /* Subset described by COMMAND_OUTPUT_ROUTES, for that kind only. */
    uint16_t allowed_output_routes;
    /* Allowed SHELL_DEP_LAUNCH_WRITE_FILE bits. For
     * COMMAND_OUTPUT_FILE_IS_OPERAND zero imposes no mode test;
     * COMMAND_OUTPUT_FILE_MODE_IN_{TREE,ENV_PATH_LIST} require modes. */
    uint16_t required_output_file_modes;
    /* Optional 1u << SHELL_DEP_PATH_OPEN_* mask for fd 3–9 only. */
    uint16_t workspace_auxiliary_open_modes;
  };
  /* Nonempty raw bytes for COMMAND_LITERAL_STDIN_PREFIX, copied at install.
   * May contain line breaks and tabs; comparison is byte-exact. */
  sg_effect_operand_bytes_t literal_stdin_prefix;
  /* COMMAND_PRINTF_ASSIGNMENT only: exact ordinary destination spelling. */
  sg_effect_operand_bytes_t printf_assignment_target;
  /* Optional byte cap on the conditional rendered value, not characters,
   * assignability or the size of the variable after Bash type conversion.
   * An enabled zero limit admits only a proved empty rendering. */
  uint32_t printf_assignment_max_bytes;
  bool printf_assignment_limit_bytes;
  /* Require an explicit parenthesized subshell enclosing this invocation.
   * Does not classify function-local bindings, pipeline isolation, or an
   * assignment's effects on external state. */
  bool printf_assignment_require_subshell;
  /* Require a source-certified successful write to the current function
   * activation's own named local. A caller-owned local or a global fails.
   * An opaque destination or unmodeled scope does not fulfill REQUIRE. */
  bool printf_assignment_require_own_local;
  /* COMMAND_DECIMAL_CAPTURE_ORIGIN only. The exact source regex is copied
   * at install. Select an ordinary one-based argv ordinal after the
   * direct head; preceding operands must each occupy one field. The
   * argument may read the slot directly or an unchanged quoted scalar
   * saved from it. Slot zero is the whole match; one is the decimal run. */
  sg_effect_operand_bytes_t decimal_capture_pattern;
  /* Optional exact literal subject of that occurrence, copied at install.
   * Another receipt can share the regex without supplying this capture. */
  sg_effect_operand_bytes_t decimal_capture_subject;
  /* Optional exact value of the selected half-open match slot, copied at
   * install. This is separate from matching the producer's regex/subject:
   * the correct receipt may still carry an unapproved region or account. */
  sg_effect_operand_bytes_t decimal_capture_value;
  /* Opt into matching equivalent capture recipes across routes without
   * asserting one producing occurrence. Distinct subjects or patterns
   * never agree merely because their selected bytes happen to match. */
  bool decimal_capture_allow_agreement;
  uint8_t decimal_capture_argument, decimal_capture_slot;
  /* Nonzero delimiter byte, for COMMAND_ARG_NO_BYTE only. */
  uint8_t forbidden_operand_byte;
} sg_effect_clause_t;

typedef enum {
  SG_EFFECT_JOIN_OWNER = 1u << 0,
  SG_EFFECT_JOIN_FILE = 1u << 1,
  SG_EFFECT_JOIN_PEER_TO_OWNER = 1u << 2,
  /* Two represented occurrences anywhere in this graph. Not a claim that
   * they share a feasible runtime path. Exclusive of the keyed join flags. */
  SG_EFFECT_JOIN_SCOPE = 1u << 3,
  /* DENY_IF or a same-invocation pair requirement. With two
   * COMMAND_FILE_OPERAND clauses. Join distinct
   * resolved argv slots of the same invocation in one command census.
   * May be combined with JOIN_FILE to match equal lexical identities. */
  SG_EFFECT_JOIN_OPERANDS = 1u << 4,
  /* Exclusive ordered join: first OUTPUT_OPEN_TRUNCATE, then INPUT_OPEN
   * in the same original setup, for DENY_IF or RESTRICT_ON_MATCH. An
   * earlier truncation may be effective even if the second open fails
   * before invocation. This checks order, not actual filesystem outcome. */
  SG_EFFECT_JOIN_SETUP_BEFORE = 1u << 5,
  /* Join two selected stdin pathnames on the same original open event
   * along a modeled route. Distinct opens of one path do not match. */
  SG_EFFECT_JOIN_OPEN_ORIGIN = 1u << 6,
} sg_effect_join_t;

typedef enum {
  SG_EFFECT_RESTRICT_ON_MATCH = 0, /* Legacy: unknown contributes REVIEW. */
  SG_EFFECT_DENY_IF,               /* Apply outcome only on proven match. */
  /* For one command property selected by owner_policy:
   * require a proven predicate for each represented applicable command.
   * An unresolved selection can violate it unless the predicate is proven.
   * Unknown carries the configured outcome, not the legacy REVIEW fallback.
   * A requirement does not fail for lack of applicable commands. */
  SG_EFFECT_REQUIRE,
  /* first/second are COMMAND clauses with borrowed owner policies for the
   * target and verifier respectively; join must be zero. Before any
   * represented target, require a prior successful invocation matching
   * the verifier policy on every modeled route to that target. Shellsplit's
   * shell_flow_graph_build defines the admitted foreground control shapes
   * and the setup failures it models. Status inversion affects the route,
   * not whether the verifier itself succeeded. A missing proof contributes
   * the configured outcome with UNKNOWN status. No applicable target
   * contributes nothing. This is a static condition on reaching the target,
   * not a runtime guarantee or executable identity check.
   * An OUTPUT_OPEN[_NONAPPEND] first clause tests routes to descriptor
   * setup, before the owning invocation or compound body. Its optional
   * owner policy filters the setup owner. Possible in-scope opens with
   * no modeled phase are unproved. Without retained output-open capture
   * the rule contributes UNKNOWN even when no edge can be reported.
   * INPUT_OPEN works with its corresponding input capture. For same-path
   * verification, select OUTPUT_OPEN[_NONAPPEND] or INPUT_OPEN unscoped,
   * at an exact lexical path, inside a tree, or outside a tree; second
   * is a path-free COMMAND_FILE_OPERAND and join is JOIN_FILE. Each
   * possible open needs earlier raw verifier success for its lexical
   * path on every modeled route to setup. An exact selector instead
   * binds the single requested key even for a possible match: what an
   * unresolved operand actually names is not inferred. Missing capture,
   * unmodeled setup, or unresolved identity in a multi-path scope stays
   * unproved; unresolved verifier operands do not establish success.
   * The verifier can instead select a final stdin/output file-in-tree
   * binding with JOIN_FILE. Its common binding keys its raw success; a
   * different open later replaced at that verifier does not count.
   * A path-free COMMAND_FILE_OPERAND invalidator can make an earlier
   * verification stale before a later open; see invalidator below.
   * Alternatively both clauses are COMMAND_KEY, with no join. Every
   * selected invocation of the first command must follow a raw successful
   * return from the second with the same declared byte key on each modeled
   * route. An optional COMMAND_KEY invalidator requires a new successful
   * verifier after any possible same-key invalidating attempt. A missing key,
   * unsupported route or possible bypass leaves the requirement unproved.
   * Two path-free COMMAND_FILE_OPERAND clauses with JOIN_FILE use the
   * same prerequisite at invocation, but normalize each role in its
   * own modeled CWD. A path-free COMMAND_FILE_OPERAND invalidator can
   * reset a possible matching identity. Shell output opens are not implicit
   * invalidators for the prerequisite. This compares declared operands,
   * not runtime identity, contents or artifact versions.
   * For COMMAND_STDIN_FILE_IN_TREE or COMMAND_OUTPUT_FILE_IN_TREE first,
   * observe the final lexical binding at invocation, after descriptor
   * setup. With JOIN_FILE, the second clause declares either a path-free
   * verifier operand or a final stdin/output file-in-tree role. The latter
   * can also verify a path-free operand target; it observes the verifier's
   * successful return and common binding, not what the verifier read or
   * wrote. An optional invalidator remains a path-free declared operand.
   * Request the corresponding launch capture on retained graphs. This
   * is separate from checking verification before an earlier open.
   * For an INPUT_OPEN or OUTPUT_OPEN selector, a path-free verifier
   * COMMAND_FILE_TAIL declares that raw success verifies every exact
   * member of the admitted suffix. An unknown member supplies no proof
   * for an identity; known members remain usable on that success route.
   * For same-path invocation verification, either role can declare a
   * COMMAND_FILE_TAIL. The observer needs earlier raw success for each
   * named member. A selected auxiliary launch binding can supply the
   * exact lexical path instead of a declared member on either side.
   * A path-free declared batch invalidator resets all its possible
   * members, while ordinary captured shell writes do not. */
  /* A FILE_PREDICATE_RESULT second role instead requires a modeled
   * positive underlying metadata test of the same requested lexical
   * pathname before exact INPUT_OPEN or OUTPUT_OPEN[_NONAPPEND] setup.
   * For a relative open selector the key is anchored at the original
   * setup's proved CWD, independent of the observation's own CWD.
   * FILE_COMPARISON_RESULT can also anchor its relative baseline at
   * that same setup CWD, by setting setup_path_at_open_cwd on both roles.
   * For REQUIRE_PRIOR_FAILURE use the underlying false result; for
   * REQUIRE_PRIOR_RETURN either result suffices. Negation changes its
   * route, not the underlying result. This proves an observation on
   * each modeled route, not continuing truth or runtime file identity. */
  SG_EFFECT_REQUIRE_PRIOR_SUCCESS,
  /* first describes creation, second cleanup. For COMMAND_FILE_OPERAND,
   * join must be JOIN_FILE. After a matched creator's successful return,
   * every route to a modeled
   * exit must encounter an invocation matching the cleanup clause. The
   * owner policies select relevant forms; the shape policies certify the
   * operands. With neither path configured, the proof uses the resolved
   * lexical operands as per-resource keys; an exhausted key arena leaves
   * the proof unknown. An unknown creator, unsupported flow, or possible bypass
   * contributes UNKNOWN and the configured outcome. This tests an attempt
   * for an exact lexical path, not deletion success, filesystem identity,
   * cleanup after a failed creator, or unmodeled runtime termination.
   * With INPUT_OPEN or OUTPUT_OPEN[_NONAPPEND] first and
   * COMMAND_FILE_OPERAND second,
   * JOIN_FILE is required. Set the exact path on the open selector; the
   * cleanup role can omit it or repeat the identical path. For unscoped,
   * inside-tree or outside-tree selectors, omit the cleanup path so each
   * captured key has its own cleanup obligation. A possible open creates the
   * obligation at setup, including modeled setup failures: an earlier redirect
   * may have opened the file before failure. This does not prove opening,
   * creation or removal. Missing corresponding retained open capture, an
   * unmodeled candidate, or an unresolved selected key in a multi-path scope
   * is UNKNOWN.
   * Unresolved cleanup operands cannot discharge known keys. Alternatively both
   * clauses are COMMAND_KEY or COMMAND_HELPER_KEY, including a mix and
   * without a join. Every modeled exit route after raw creation success
   * must pass a later cleanup invocation of the same declared byte key.
   * For a helper key, creation and cleanup phases belong to the wrapper.
   * Unresolved cleanup operands cannot discharge a known obligation. Command
   * keys are bytes unless explicitly declared lexical. With a finite CWD cover
   * for a relative creator, require an exact cleanup for every covered key on
   * every selected modeled exit. This does not prove existence or removal.
   * With JOIN_FILE, a cleanup command can name its key by a common
   * final stdin/output file-in-tree binding instead of a declared argv operand.
   * For cleanup after successful creation, the creator may also name its
   * key by a final binding, distinct from its original pathname opens.
   * For captured opens, a path-free COMMAND_FILE_TAIL cleanup can discharge
   * the corresponding obligation for every known member at the chosen
   * invocation or raw-success phase. A lexical command creator may also
   * select that batch cleanup; its own return is not a later cleanup.
   * Unknown members do not prove cleanup. */
  SG_EFFECT_REQUIRE_CLEANUP_ATTEMPT,
  /* One COMMAND_FILE_OPERAND clause, no path, second clause, or join.
   * On each modeled route, selected invocations may name at most one
   * distinct absolute lexical file identity. Repeated attempts for the
   * same identity count once; alternatives in separate branches are not
   * combined into one route. An abstract conflict, unresolved operand or
   * unsupported flow with a possible subject yields UNKNOWN and the
   * configured outcome. This neither proves deletion nor resolves aliases.
   * A bounded lexical identity workspace can also leave the result unknown.
   * For INPUT_OPEN or OUTPUT_OPEN[_NONAPPEND], use a unary lexical scope:
   * count distinct captured pathname identities at their setup points.
   * Repeated opens of one path count once and alternative routes do not
   * spend each other's budget. This includes possible opens before a later
   * setup failure without proving the opens occurred. Source evaluation
   * requests capture; missing retained capture, uncertified setup, or
   * unresolved selected identity contributes UNKNOWN. A fixed exact
   * selector names at most one possible identity within that scope.
   * A path-free COMMAND_FILE_OPERAND second clause with JOIN_FILE
   * includes declared command targets in the first clause's exact, tree,
   * outside-tree or unrestricted lexical scope. Its attempt is counted
   * only if invoked. A final stdin or output pathname clause instead
   * counts uses of that binding. Its finite lexical alternatives can prove
   * an upper bound without proving an execution order or runtime identity. */
  SG_EFFECT_REQUIRE_SINGLE_FILE_TARGET,
  /* first consumes the declared file, second produces it on raw successful
   * return. Both are COMMAND_FILE_OPERAND and join is JOIN_FILE. Configure
   * the same exact lexical path in both clauses, or omit both to use each
   * consumer's resolved lexical identity. Require a valid producer on every
   * modeled route to the selected consumer. A possible write with no later
   * producer, unsupported flow or a missing proof uses the configured UNKNOWN
   * outcome. This is provenance of the policy-declared lexical operand under
   * the model, not verification of file contents, executable identity or
   * effects of undeclared tools. */
  SG_EFFECT_REQUIRE_FRESH_FILE,
  /* Both clauses are COMMAND_ENV_LITERAL with no join. Require each
   * selected endpoint's own declared NAME=value on each
   * represented direct pipe from the selected producer descriptor to stdin.
   * The clauses' owner policies
   * select producer and consumer, respectively. The rule does not require
   * a pipe to exist, infer an inherited value, or compare actual locale
   * semantics. Missing proof carries the configured UNKNOWN outcome. */
  SG_EFFECT_REQUIRE_PIPE_ENV_LITERAL,
  /* Both clauses are COMMAND_ENV_PREFIX with no join. Each role declares
   * its own environment name; identical names share one prefix row.
   * On selected producer-descriptor-to-stdin pairs, require equal nonempty
   * literal prefix values or compatibility by authored value classes.
   * Empty, inherited or unresolved values do not establish agreement.
   * This compares bytes, not runtime locale or collation behavior. */
  SG_EFFECT_REQUIRE_PIPE_ENV_EQUAL,
  /* One COMMAND_FILE_OPERAND clause without a second clause or join. On
   * each modeled route require at most one selected invocation per absolute
   * lexical file identity. An optional path limits the rule to that identity.
   * Different identities do not count as retries. Select only invocations for
   * which repeated attempts are prohibited; the gate does not infer a utility's
   * idempotence. Possible repetition, unresolved operands or unsupported flow
   * with a possible subject contribute UNKNOWN and the configured outcome. This
   * checks attempts, not success, filesystem aliases or a runtime deduplication
   * contract. */
  SG_EFFECT_REQUIRE_NO_FILE_RETRY,
  /* One COMMAND or COMMAND_KEY clause with an owner policy; no
   * second clause or join. Allow at most one attempt per modeled route
   * in the selected command class, or per modeled key when specified.
   * The writer defines identity; operation success and runtime
   * deduplication are not inferred. Unresolved subjects or keys and
   * possible repetitions are UNKNOWN. */
  SG_EFFECT_REQUIRE_NO_COMMAND_RETRY,
  /* Same clause and proof rules as SINGLE_FILE_TARGET, with a budget of
   * two distinct declared absolute lexical file targets per modeled route. */
  SG_EFFECT_REQUIRE_AT_MOST_TWO_FILE_TARGETS,
  /* One PIPE_STDOUT_TO_STDIN clause with both command policies; no second
   * clause or join. For each selected direct command pair with a represented
   * stdout or stderr pipe to the consumer's stdin, require stdout and
   * exclude stderr. This scopes the rule to represented direct standard
   * stream routes, not every pair of selected commands. Lack of a direct
   * pipe, a compound endpoint, other descriptors and transitive paths do
   * not establish a subject. No assertion about content or co-execution. */
  SG_EFFECT_REQUIRE_PIPE_STDOUT_ONLY,
  /* Two COMMAND_KEY or COMMAND_HELPER_KEY clauses (including a mix), no
   * join or invalidator. A helper key labels the wrapper invocation.
   * Require that a modeled route cannot encounter distinct events matching the
   * two roles with the same declared byte key, in either order. The same
   * invocation event cannot pair with itself, even if it matches both
   * roles. Reaching an invocation counts regardless of its subsequent
   * exit status. A possible pair (including unresolved keys), or an
   * unsupported flow with a possible common identity, contributes UNKNOWN
   * with the configured outcome. This is per route and analysis unit, not
   * the graph-wide scope join and not a claim about actual utility effects.
   * For lexical roles use JOIN_FILE. Each side may declare a path-free
   * COMMAND_FILE_OPERAND, a COMMAND_FILE_TAIL containing all its selected
   * fields, or a final file binding in a lexical tree
   * (COMMAND_STDIN_FILE_IN_TREE or COMMAND_OUTPUT_FILE_IN_TREE). Request
   * the corresponding launch captures on retained graphs. Compare absolute
   * lexical identities from each occurrence's CWD. Unresolved paths,
   * including parent components, may coincide with the other role.
   * This neither resolves aliases on disk nor tests file contents.
   * Finite binding sets can exclude any shared lexical key before checking
   * route order; overlap does not by itself prove co-execution. */
  SG_EFFECT_REQUIRE_NO_SHARED_KEY_ROUTE,
  /* Two COMMAND_KEY or COMMAND_HELPER_KEY clauses (including a mix), no
   * join: consumer first, producer second. Helper roles select the containing
   * wrapper; use its status and declare its possible writes explicitly.
   * Each modeled route to a selected consumer must have a successful
   * same-key producer after the last possible change of that key.
   * A producer attempt may change the key even when it fails; only a raw
   * successful return restores proof. An optional byte-key invalidator
   * can declare additional changes. Unresolved change keys may affect any
   * key. File opens and undeclared commands do not change this declared
   * byte-key state. Missing proof gives the configured UNKNOWN outcome.
   * This compares keys within one modeled unit, not contents, filesystem
   * identity, actual utility effects or externally stored versions. */
  SG_EFFECT_REQUIRE_FRESH_KEY,
  /* A unary COMMAND, COMMAND_KEY or COMMAND_FILE_OPERAND selector.
   * Permit at most two attempts per identity on every modeled route:
   * one class for COMMAND, exact bytes for COMMAND_KEY, and a lexical
   * path for COMMAND_FILE_OPERAND (an optional path narrows selection).
   * Distinct alternatives or identities do not share attempts. A reached
   * invocation counts even if it fails; setup alone does not. A possible
   * third attempt, unresolved selector or unsupported flow with a possible
   * subject contributes UNKNOWN with the configured outcome. This is not a
   * guarantee of successful retry, deduplication, or actual effects. */
  SG_EFFECT_REQUIRE_AT_MOST_TWO_ATTEMPTS,
  /* First: COMMAND_ENV_PRECEDENCE (or KEEP_EMPTY) with 1–4 ordered
   * names and the producer policy. Second: COMMAND borrows that profile,
   * or a precedence clause selects its own order and empty-value mode.
   * The two profiles can use at most four distinct names. Compare selected
   * explicit values on represented producer-descriptor-to-stdin pairs.
   * Present empty values advance by default and win with KEEP_EMPTY.
   * Missing, appended or opaque values block proof at that endpoint.
   * This neither requires a pipe nor inspects inherited or utility state. */
  SG_EFFECT_REQUIRE_PIPE_ENV_PRECEDENCE,
  /* Unary COMMAND with a command policy, or COMMAND_ARGV_TAIL selecting
   * an independently admitted wrapper/helper form; no join or invalidator.
   * For modeled synchronous pipeline invocations, require that a reached
   * raw failure cannot be followed by successful completion of the same
   * pipeline. Include modeled negation; ignore subsequent list recovery.
   * A possible masked failure or an uncertified possible direct member
   * contributes UNKNOWN. This does not set pipefail or check setup
   * failure, nested compound members, or the final script exit code. */
  SG_EFFECT_REQUIRE_PIPE_FAILURE_STATUS,

  /* Same unary COMMAND selector shape as REQUIRE_PIPE_FAILURE_STATUS,
   * but for a reached descriptor setup that fails before invocation.
   * Check that its pipeline cannot report success on that route.
   * An uncertified possible direct member with explicit setup remains
   * UNKNOWN. This does not check raw returns, commandless stages, or
   * whether a particular pathname open actually completes. */
  /* Alternatively declare a path-scoped INPUT_OPEN, OUTPUT_OPEN or
   * PATHNAME_OPEN_BUDGET role. A supplied owner policy selects invoked
   * command shapes; with no owner policy, select passive stages only
   * (predicate, arithmetic, or redirect-only). The budget selector can
   * select multiple pathname modes or use its CWD-tree variant, with no
   * path needed for the entire tree. The failure belongs to the stage's setup;
   * this does not identify which redirect failed. The proof-only action accepts
   * the same selector. Borrowed graphs need the corresponding open capture. */
  SG_EFFECT_REQUIRE_PIPE_SETUP_FAILURE_STATUS,

  /* Same unary command scopes as the corresponding REQUIRE actions, but
   * report MATCH only if the selector matches and the represented failure
   * can complete its pipeline only with success. A possible-only mask,
   * unknown selector or uncertified shape is not a finding under these
   * actions. MATCH is a conditional modeled fact, not evidence that
   * a command fails or that the pipeline completes at runtime. */
  SG_EFFECT_DENY_IF_PIPE_FAILURE_MASKED,
  SG_EFFECT_DENY_IF_PIPE_SETUP_FAILURE_MASKED,

  /* Same selectors, modeled attempts and UNKNOWN handling as
   * AT_MOST_TWO_ATTEMPTS, with the rule's explicit max_attempts per
   * identity on each modeled route. Also accepts a unary OUTPUT_OPEN
   * or OUTPUT_OPEN_NONAPPEND. Restrict to an exact path, select a lexical
   * tree or its outside, or omit the path to select all captured opens.
   * Each distinct lexical identity has its own budget. In a multi-path
   * scope an unresolved candidate path cannot establish a passing budget.
   * Each applicable captured pathname open counts at setup, even when
   * another binding replaces it or a later redirect fails. A single
   * setup can count more than once. Possible matching opens are counted
   * conservatively; copies/closes do not add opens. Missing retained
   * output capture or a possible open without modeled setup is UNKNOWN.
   * Source evaluation requests capture. This bounds modeled attempts,
   * not runtime open success or actual file identity.
   * For INPUT_OPEN or OUTPUT_OPEN[_NONAPPEND], an optional path-free
   * COMMAND_FILE_OPERAND
   * second clause with JOIN_FILE includes declared command attempts in
   * the open selector's lexical scope, grouped by that same path. A
   * possible command match with an unknown multi-path key cannot pass.
   * A setup and its later selected invocation are separate attempts;
   * a failed setup does not count an invocation that it prevented.
   * A unary COMMAND_HELPER_KEY instead bounds wrapper attempts grouped by
   * the declared helper key. Unknown keys may coincide with any other key,
   * but an explicitly excluded helper does not spend the budget. A selected
   * return phase is that of the wrapper, not of the helper. */
  SG_EFFECT_REQUIRE_BOUNDED_ATTEMPTS,

  /* Same operand roles, joins and optional invalidator as REQUIRE_FRESH_FILE.
   * In addition, require Shellsplit output-open capture for any possible
   * selected consumer. Source evaluation requests capture; retained graphs
   * must have capture_output_opens. A byte route alone can omit opens whose
   * descriptor was replaced or closed. A possible captured open on the
   * same lexical path may invalidate freshness at setup even when a later
   * redirect fails. An INPUT_OPEN first clause instead consumes at setup;
   * scope it by path if needed and use a path-free COMMAND_FILE_OPERAND
   * or a final COMMAND_OUTPUT_FILE_IN_TREE role as producer, joined by
   * JOIN_FILE. Request both input and output open capture, and final output
   * capture for a final binding producer.
   * Output setup at the same modeled phase is conservatively a possible
   * clobber. A failed producer attempt may also invalidate the key.
   * No selected consumer needs no proof. This does not
   * establish actual file contents, open success or filesystem identity.
   * With COMMAND_STDIN_FILE_IN_TREE first, the selected invocation's final
   * read binding supplies the lexical key instead. Capture launch stdin
   * and output opens on retained graphs. The proof observes invocation,
   * not the time of any earlier open or the runtime file object.
   * A selected auxiliary binding can be a declared producer or consumer
   * role. The original open mode may be restricted, but the model does not
   * assert a read or a write through the descriptor.
   * A path-free declared consumer or the final stdin role may select
   * COMMAND_OUTPUT_FILE_IN_TREE as its second clause. A successful
   * producer needs the matching final write binding on the selected
   * descriptor, not merely an earlier open of that pathname. The
   * launch output binding must be captured on retained graphs.
   * For INPUT_OPEN, a COMMAND_FILE_TAIL producer establishes every exact
   * declared output on raw success and potentially clobbers those outputs on
   * any attempt. An unresolved member can clobber any key but cannot prove
   * that key was produced. The same producer can supply a declared
   * invocation operand, a final stdin binding, or every member of a
   * declared invocation tail. A tail observer may also use a single
   * declared producer or a surviving output binding. These observer roles
   * test freshness at invocation, after any captured setup writes. To restrict
   * the consumer by its own lexical workspace, use
   * PATHNAME_OPEN_BUDGET_IN_CWD_TREE and select only the READ open mode.
   * Captured writes still invalidate its key. */
  SG_EFFECT_REQUIRE_FRESH_FILE_CAPTURED,

  /* Unary, path-free COMMAND_FILE_OPERAND declares one output operand;
   * COMMAND_FILE_TAIL declares a nonempty output set per selected
   * background-marked simple command. Repeated paths within one owner
   * do not conflict. Require distinct
   * absolute lexical identities across distinct represented owners.
   * At most one possible owner is vacuously disjoint. With two or more,
   * unresolved paths (including parent components) cannot prove
   * disjointness. A known duplicate matches even if another pair is
   * unresolved. Includes represented commands in alternative branches;
   * does not establish simultaneous execution, complete write sets,
   * process lifetime, or runtime file identity. */
  SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_OUTPUTS,

  /* JOIN_OPERANDS only. Two path-free COMMAND_FILE_OPERAND declarations
   * name the same command and borrow the same owner policy. Its selected
   * invocations require distinct resolved argv slots and distinct absolute
   * lexical identities. Missing shapes, fields or absolute path evidence,
   * and identities containing parent components, cannot prove compliance.
   * This neither resolves aliases on disk nor verifies effects of a tool. */
  SG_EFFECT_REQUIRE_DISTINCT_FILE_OPERANDS,

  /* Same selectors and JOIN_OPERANDS as REQUIRE_DISTINCT_FILE_OPERANDS,
   * but first is the requested target and second is its workspace root.
   * Require a strict lexical descendant, not the root itself. Both paths
   * are interpreted in the selected command's modeled CWD; a prefix is
   * not a component match. Unknown paths or parent components do not
   * establish containment. The command policy must independently restrict
   * admissible roots. For a first clause of kind COMMAND_FILE_TAIL, require
   * a nonempty target suffix, all strictly below the same invocation's
   * root. The root has a fixed logical index, without prefixes or
   * sentinels, and shares the same shape policy. It must precede the suffix
   * directly, or precede a declared option window whose path_window_marker
   * determines where the suffix begins. No filesystem or child-scope
   * guarantee. */
  SG_EFFECT_REQUIRE_FILE_OPERAND_BELOW_ROOT,

  /* JOIN_OPERANDS only. Two COMMAND_KEY roles name the same command and
   * borrow the same owner policy. Require separate logical fields and
   * exact equality of the nonempty selected keys after stripping each
   * declared prefix. Unknown keys cannot pass. This can bind a declared
   * lock key to a declared update key, but does not assert lock ownership,
   * acquisition, or filesystem identity. With COMMAND_HELPER_KEY as
   * second role, the exact helper must also match its declared policy.
   * If both roles select helper keys, both must admit the same exact
   * helper suffix and select distinct logical fields within it. */
  SG_EFFECT_REQUIRE_EQUAL_COMMAND_KEYS,

  /* Same selectors as REQUIRE_DISJOINT_BACKGROUND_OUTPUTS, also considering
   * shell-owned FILE opens on those background simple-command owners
   * (including redirects that are later replaced). With multiple possible
   * owners, require captured opens and complete bounded setup evidence;
   * absent or unproved candidate paths do not establish disjointness.
   * A unary COMMAND selector with an owner policy checks shell-owned
   * output opens only; no command-owned outputs are inferred or checked.
   * The scope excludes any claim of actual timing, success or file identity. */
  SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_OUTPUTS_CAPTURED,

  /* First is a guarded LAST_SETTING or LAST_MARKER predicate; second
   * is COMMAND_ENV_PRECEDENCE, COMMAND_ENV_PRECEDENCE_DEFAULT,
   * COMMAND_ENV_PRECEDENCE_KEEP_EMPTY, or
   * COMMAND_ENV_PRECEDENCE_KEEP_EMPTY_DEFAULT with the same owner_policy, no
   * join or invalidator. Only exact argv in the declared direct invocation
   * shape can prove the explicit option is absent and consult the environment.
   * The helper setting forms may be the first clause if the policy declares
   * that the admitted wrapper passes the named environment settings to that
   * exact helper form. An unadmitted helper cannot consult the wrapper's
   * environment. Nonempty explicit assignments take priority; empty or
   * unresolved assignments never fall through. Check the selected environment
   * value against the same required bytes or finite set. Skip proved absent or
   * empty higher-priority names unless the policy distinguishes a present empty
   * value with KEEP_EMPTY. DENY_IF with this same clause pair restricts only a
   * proved mismatch after the same precedence scan. It does not restrict
   * missing or opaque settings or a helper outside the declared grammar.
   * Retained graphs need capture_launch_env for inherited proof. No utility
   * configuration, runtime defaults or actual behavior is inferred.
   */
  SG_EFFECT_REQUIRE_SETTING_WITH_ENV_FALLBACK,

  /* Same COMMAND_FILE_OPERAND or COMMAND_KEY clauses as
   * REQUIRE_CLEANUP_ATTEMPT. Start a cleanup obligation after every
   * reached raw creator return, including nonzero. A later same-key
   * invocation must cover each modeled exit route; creator setup failure
   * does not seed it. Use this when a failed creator might leave a
   * resource behind. Does not assert any creation or removal occurred.
   * COMMAND_STDIN_FILE_IN_TREE or COMMAND_OUTPUT_FILE_IN_TREE can select
   * the first role's live lexical file binding instead. Declare the
   * cleanup's path-free FILE_OPERAND and use JOIN_FILE. Capture that
   * launch binding on retained graphs. For cleanup from descriptor
   * setup instead, use REQUIRE_CLEANUP_ATTEMPT with an open selector.
   * For a command creator, COMMAND_FILE_TAIL selects a batch of lexical
   * targets. Every selected member carries its own obligation on the same
   * return phase. A single or batch cleanup role may discharge them. */
  SG_EFFECT_REQUIRE_CLEANUP_AFTER_CREATOR_RETURN,

  /* Two COMMAND or independently scoped COMMAND_ARGV_TAIL clauses
   * with borrowed owner policies, no join or invalidator. Require that
   * no modeled route visits distinct
   * invocations matching both command classes in either order. Possible
   * matches count, but an invocation does not pair with itself. This is
   * the key-free variant of NO_SHARED_KEY_ROUTE; separate modeled
   * alternatives do not violate it. Unsupported flow with both roles
   * possibly present is UNKNOWN. For submission-wide exclusion even
   * across alternatives use JOIN_SCOPE instead. A declared helper
   * class selects the containing wrapper; it makes no claim of the
   * helper's actual execution. */
  SG_EFFECT_REQUIRE_DISJOINT_COMMAND_ROUTES,

  /* Same selectors as REQUIRE_DISTINCT_FILE_OPERANDS, also require a
   * shared lexical parent directory. The root itself has no parent.
   * Useful for a requested staged replacement within one directory;
   * this does not prove a rename, file type, actual identity or atomicity. */
  SG_EFFECT_REQUIRE_SIBLING_FILE_OPERANDS,

  /* Three distinct identities per modeled walk, with the same selectors
   * and proof requirements as AT_MOST_TWO_FILE_TARGETS. This includes
   * captured setup opens and their optional declared filename role. */
  SG_EFFECT_REQUIRE_AT_MOST_THREE_FILE_TARGETS,

  /* Unary COMMAND with owner policy. Require the selected represented
   * background owners' captured pathname outputs to be disjoint from
   * any other selected owner's captured inputs or outputs. Read/read
   * and the same owner's read/write are not conflicts. Request both
   * input and output open capture on retained graphs. This is a lexical
   * setup check, not a claim about program I/O or runtime concurrency.
   * BACKGROUND_OPEN_IN_SCOPE selects the same command class and scopes
   * both directions of pathname evidence to a configured lexical region. */
  SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_PATH_ACCESS,

  /* Proof-only counterpart to REQUIRE_FILE_OPERAND_BELOW_ROOT, with the
   * same operand-pair and nonempty tail shapes. A reached, selected
   * target equal to the root or lexically outside it is a violation.
   * Unproved paths, roles or reachability do not establish an escape. */
  SG_EFFECT_DENY_IF_FILE_OPERAND_NOT_BELOW_ROOT,

  /* Proof-only counterpart to REQUIRE_EQUAL_COMMAND_KEYS. Two separate
   * selected fields on a modeled reachable invocation must resolve to
   * different declared bytes. An admitted helper may supply the second
   * field. Unknown keys, absent helper roles or unproved reachability do
   * not prove a mismatch. Neither action attests to actual lock ownership. */
  SG_EFFECT_DENY_IF_COMMAND_KEYS_DIFFER,

  /* Proof-only counterpart to REQUIRE_PIPE_ENV_LITERAL. On a represented
   * selected stdout-to-stdin edge, deny a proved conflicting literal on
   * either endpoint. Unknown prefixes or endpoint selection do not prove
   * a conflict. An unproved other endpoint cannot erase a proved conflict. */
  SG_EFFECT_DENY_IF_PIPE_ENV_LITERAL_MISMATCH,

  /* For a captured pathname-open budget, a declared file operand or tail,
   * or a selected final stdin/output binding, count all selected attempts on
   * one modeled route, across identities. A live descriptor counts at
   * most once per reached invocation, not once per candidate pathname.
   * Replaced setup opens do not add to a binding-only budget.
   * Repeated paths still count; mutually exclusive branches do not add.
   * max_attempts may use the wider SG_EFFECT_MAX_TOTAL_ATTEMPTS bound.
   * Optional mixed command roles work as for BOUNDED_ATTEMPTS. A reached
   * candidate with an unknown pathname may count against the common cap if its
   * multiplicity is bounded, without claiming an identity or proven membership.
   * Unsupported setup or an unresolved-length suffix cannot discharge the
   * obligation. This does not measure runtime I/O. A fixed-tree, union or
   * complement helper file tail can instead select declared attempts after
   * independent helper admission, alone or combined with a PATHNAME_OPEN_BUDGET
   * selector. Its declared invocation or raw-return phase is the wrapper's. */
  SG_EFFECT_REQUIRE_TOTAL_PATH_ATTEMPTS,

  /* Proof-only compatibility check for explicit pipe endpoint settings.
   * Accept either REQUIRE_PIPE_ENV_EQUAL's role-specific prefix pair or
   * REQUIRE_PIPE_ENV_PRECEDENCE's profiles and optional value classes.
   * Only a proved incompatibility of the two known effective prefix
   * values restricts the route. Inheritance and unresolved winners
   * do not establish incompatibility. */
  SG_EFFECT_DENY_IF_PIPE_ENV_INCOMPATIBLE,

  /* With JOIN_FILE, select independent write and read roles. Each can
   * declare a path-free operand or operand tail. Writes can instead use
   * a final output-file binding; reads can use a final stdin-file binding.
   * In those forms the binding's lexical scope applies and surviving
   * file capture is needed on retained graphs. Finite file binding sets
   * prove independence only when no in-scope candidate collides. Known
   * local nonfile alternatives do not contribute a lexical path; inherited
   * or unresolved bindings are not such exclusions.
   * A helper-backed standard descriptor can select either role by the
   * matching admitted helper pathname, fd 0 for reads or 1–2 for writes.
   * A helper-backed auxiliary descriptor must declare original open
   * modes compatible with that role; a bare capability carries no
   * direction. Neither asserts the helper actually accessed the file.
   * A possible overlap need not occur. A supported standalone
   * asynchronous launch may also select an auxiliary binding, with explicit
   * read or write modes appropriate to the declared role. Mixed selectors work
   * in the CAPTURED_READS and CAPTURED_WRITES actions as well. A possible
   * unresolved conflict cannot discharge the rule. No actual I/O,
   * concurrent execution or filesystem identity is inferred. */
  SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_DECLARED_ACCESS,

  /* Unary COMMAND with an owner policy or COMMAND_ARGV_TAIL with a
   * separately admitted helper. Bound matching invocations on one modeled
   * route without a common resource key. A helper form counts its containing
   * wrapper. Each reached possible match counts once unless a raw-return
   * phase is explicitly selected. Setup failure does not count as an
   * invocation; unsupported flow cannot establish a passing cap. No actual
   * retries, idempotency, external effects or results are inferred. */
  SG_EFFECT_REQUIRE_TOTAL_COMMAND_ATTEMPTS,

  /* As for DECLARED_ACCESS, but second selects original shell read opens
   * of a different background owner. Use COMMAND or BACKGROUND_OPEN_IN_SCOPE
   * for an optional lexical read scope. Replaced opens still count, and
   * missing input-open coverage does not prove independence. */
  SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_CAPTURED_READS,

  /* With JOIN_FILE, first selects original shell write opens via COMMAND
   * or BACKGROUND_OPEN_IN_SCOPE; second declares reads via a path-free
   * COMMAND_FILE_OPERAND or COMMAND_FILE_TAIL. The scoped write set is
   * compared with itself and with the declared reads of distinct background
   * owners. A possible unresolved overlap cannot prove independence. */
  SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_CAPTURED_WRITES,

  /* Two COMMAND_FILE_OPERAND declarations on the same invocation, with
   * JOIN_OPERANDS. Each path declares its role's own canonical absolute
   * root. The operands must be distinct logical fields naming strict
   * descendants with the same nonempty lexical subpath. Unproved operand
   * paths do not discharge the requirement.
   * Alternatively choose a final COMMAND_STDIN_FILE_IN_TREE or
   * COMMAND_OUTPUT_FILE_IN_TREE second role, with JOIN_OWNER | JOIN_FILE.
   * For that form, path on each side still sets its own root. Every
   * represented final binding must match; missing capture stays unknown.
   * Useful for a staging and publication tree mirror. This is not a
   * guarantee of atomic replacement, file identity, or actual effects. */
  SG_EFFECT_REQUIRE_MATCHING_RELATIVE_FILE_OPERANDS,

  /* With JOIN_FILE, select original captured writes and reads through
   * independent COMMAND, BACKGROUND_OPEN_IN_SCOPE or COMMAND_ARGV_TAIL
   * clauses. A helper form gates the wrapper's original opens, not
   * whether it or its helper actually executes. Distinct
   * selected writers may not overlap, and no selected reader may overlap
   * another owner's write. On a bounded original-open CWD cover, compare
   * each candidate in its own scope; a shared key is certain only when
   * all lanes select it. Retained graphs need both open captures.
   * Neither the overlap nor its absence proves concurrent execution. */
  SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_CAPTURED_ACCESS,

  /* Proof-only companion to REQUIRE_DISJOINT_COMMAND_ROUTES. A
   * represented walk must visit both exactly matched command classes,
   * in either order. Unproved selectors and unsupported flow do not
   * certify a shared route. This is a CFG walk, not a runtime prediction. */
  SG_EFFECT_DENY_IF_SHARED_COMMAND_ROUTE,

  /* Proof-only same-route conflict for two declared byte key roles
   * (COMMAND_KEY or COMMAND_HELPER_KEY), or two lexical file roles (a path-free
   * COMMAND_FILE_OPERAND, a declared COMMAND_FILE_TAIL, or one surviving
   * stdin/output binding per role). A matching exact byte key or canonical
   * lexical pathname must be witnessed at two invocations on one modeled walk.
   * Alternatives without one common identity do not certify a conflict. No
   * filesystem identity is inferred. */
  SG_EFFECT_DENY_IF_SHARED_KEY_ROUTE,

  /* Require a prior raw return (success or failure) of the second
   * selected command on every modeled route to the first invocation
   * or captured pathname open. An open is checked at its setup, not
   * at a later command return. Setup failure, group exit, and a pipeline's
   * aggregate status are not returns from the selected command. For a
   * same-key prerequisite, use two COMMAND_KEY clauses, or path-free file
   * operands joined by JOIN_FILE. A declared pathname suffix can check
   * more than one fallback target or contribute more than one key.
   * Either command can select its surviving file binding. A captured open
   * can use a lexical argument, argument suffix, or surviving descriptor on
   * the returning command as its verifier. No join is needed for command roles.
   */
  SG_EFFECT_REQUIRE_PRIOR_RETURN,

  /* Allow a fallback invocation or captured pathname open only after a
   * selected command has returned failure on every modeled route to it.
   * Raw failure is distinct from failure to set up or start that command,
   * inversion of its status, and an aggregate pipeline result. Same-key
   * command keys or lexical file operands work as for PRIOR_RETURN. */
  SG_EFFECT_REQUIRE_PRIOR_FAILURE,

  /* Use the total command-attempt budget but act only on a modeled walk
   * exceeding it with exactly matched command invocations. Unproved
   * argv or an unsupported CFG are not evidence of an excess. The
   * optional completion selector limits which modeled walks count. */
  SG_EFFECT_DENY_IF_TOTAL_COMMAND_ATTEMPTS_EXCEED,

  /* Act on a modeled walk with more proven pathname argument attempts
   * than the cap. Accepts a unary declared file operand, file suffix,
   * selected auxiliary file slots, or a scoped surviving file binding.
   * A finite set of alternative bindings contributes one request only if
   * every alternative qualifies. Unresolved operands and slots are not counted.
   * Repetitions count separately; a slot is a capability rather than a claim
   * that the child opened or used the file. Also accepts a unary captured
   * open selector; count original opens on a modeled completed setup
   * route, including setup-only owners, not merely when setup begins.
   * An unscoped total needs no identity for a proved pathname argument or
   * completed open. Scope membership and optional invocation deduplication
   * still require their lexical evidence. A path-free declared operand or
   * suffix can share the captured scope and budget. A selected retained
   * binding can also share the total at invocation or raw completion,
   * only when every admitted alternative binds a file in scope. This
   * is not a claim that the program accessed any bytes. */
  SG_EFFECT_DENY_IF_TOTAL_PATH_ATTEMPTS_EXCEED,

  /* Act on a modeled walk exceeding the cap for one proved lexical key.
   * Select a unary declared file operand or file suffix. Different keys
   * get independent budgets; uncertain identities never count. Captured
   * opens may share this per-key cap with declared arguments in their scope;
   * as for the total proof action, setup must reach a completion port. */
  SG_EFFECT_DENY_IF_PATH_ATTEMPTS_PER_KEY_EXCEED,

  /* Act when some modeled route includes more than max_attempts distinct
   * proven lexical targets (cap 1 through 3). Uses the same selectors and
   * completion scope as PATH_ATTEMPTS_PER_KEY_EXCEED, but repetitions of
   * one key never spend the budget twice. */
  SG_EFFECT_DENY_IF_DISTINCT_PATH_TARGETS_EXCEED,

  /* Act when one exact declared COMMAND_KEY exceeds the per-key attempt
   * cap on a modeled walk. Compare logical argument bytes, not pathnames;
   * an unproved key contributes nothing. Supports attempt_exits.
   * A COMMAND_HELPER_KEY may instead label the admitted wrapper occurrence.
   * Selected success/failure phases refer to that wrapper, not its helper. */
  SG_EFFECT_DENY_IF_COMMAND_KEY_ATTEMPTS_EXCEED,

  /* Like CLEANUP_AFTER_CREATOR_RETURN, but only a raw failure seeds the
   * obligation. A route that only sees a successful return or a failure
   * before invocation has no obligation from that creator. */
  SG_EFFECT_REQUIRE_CLEANUP_AFTER_CREATOR_FAILURE,

  /* Unary COMMAND, COMMAND_ARGV_TAIL with a separately admitted helper,
   * or a passive conditional/arithmetic stage: require every modeled
   * normal completion of its pipeline to
   * report success.
   * Includes the pipeline's own inversion and setup failure. Later list
   * recovery is irrelevant. Unmodeled completion remains unknown, and a
   * represented but unreachable run contributes nothing. A helper selector
   * limits which wrapper is observed; the return is still the wrapper's. */
  SG_EFFECT_REQUIRE_PIPELINE_NORMAL_SUCCESS,
  /* The same clause, but restrict only an admitted stage with a proved
   * failure-only aggregate result. No runtime outcome is predicted. */
  SG_EFFECT_DENY_IF_PIPELINE_NORMAL_FAILURE,

  /* Require the selected stage's pipeline to report a normal failure,
   * for example before relying on a check to block a recovery route.
   * Inversion belongs to the pipeline. Later recovery does not count. */
  SG_EFFECT_REQUIRE_PIPELINE_NORMAL_FAILURE,
  /* The same selector, but restrict only an admitted stage with a
   * success-only aggregate result. A mixed or unmodeled result is not proof. */
  SG_EFFECT_DENY_IF_PIPELINE_NORMAL_SUCCESS,

  /* For distinct selected members of the same certified synchronous run,
   * a raw failure of the first must not coexist with a raw success of
   * the second. "First" and "second" are source order, not scheduling.
   * Each clause is COMMAND or COMMAND_ARGV_TAIL with its own owner policy,
   * or a passive conditional/arithmetic body selector. A helper selector
   * observes the selected wrapper's phase, not execution of its helper. Default
   * or AFTER_RAW_FAILURE conditions on the first member's raw failure;
   * AFTER_SETUP_FAILURE instead requires failed setup before that body or
   * command. The second member selects raw success unless
   * pipeline_peer_raw_return or a pipeline_peer_phases mask explicitly selects
   * other phases. Match only joint outcomes compatible with normal pipeline
   * completion, not a later recovery or a different pipeline. A possible-only
   * pair or uncertified membership is UNKNOWN. */
  SG_EFFECT_REQUIRE_PIPE_MEMBER_FAILURE_STATUS,
  /* Restrict only when the selected result of the second member is
   * established on the modeled completions of the first's failure. */
  SG_EFFECT_DENY_IF_PIPE_MEMBER_FAILURE_MASKED,

  /* Proof-only budget for distinct exact COMMAND_KEY or COMMAND_HELPER_KEY
   * values on one modeled route. max_attempts is 1 through 3. Repeated
   * values count once; unresolved keys contribute nothing to this lower
   * bound. Supports wrapper return phases and selected completion classes. */
  SG_EFFECT_DENY_IF_DISTINCT_COMMAND_KEYS_EXCEED,

  /* The same route budget accepts COMMAND_KEY or path-free
   * COMMAND_FILE_OPERAND. No second clause, join or invalidator.
   * For COMMAND_KEY, count distinct exact logical argument keys among
   * reached selected invocations on each modeled route. Returns do not
   * determine whether an attempt counts. Alternative branches do not
   * spend each other's budget; repeated keys count once. Unresolved keys,
   * unsupported flow with a possible subject, or an over-budget modeled
   * route contribute UNKNOWN. Keys are exact bytes by default. A declared
   * lexical route key may contribute a finite CWD cover to an upper bound;
   * possible alternatives never supply proof-only excess. */
  /* Require one distinct peer with a proved selected outcome on every
   * compatible completion of an explicitly selected trigger phase.
   * Position is relative source order within one certified run, not a
   * causal sequence. Unknown membership or a possible-only peer cannot
   * discharge the obligation. */
  SG_EFFECT_REQUIRE_PIPE_MEMBER_PHASE_WITNESS,

  /* Compare policy-authored byte keys at both ends of a represented pipe.
   * Select each exact command or admitted helper with COMMAND_KEY or
   * COMMAND_HELPER_KEY, or choose the winning declared option value with
   * COMMAND_OPTION_KEY or COMMAND_HELPER_OPTION_KEY. One endpoint may
   * instead select a nonempty
   * explicit prefix using COMMAND_ENV_PREFIX, or an ordered profile
   * using COMMAND_ENV_PRECEDENCE (optionally KEEP_EMPTY). Neither can
   * borrow a missing value from the inherited environment. Default
   * compatibility is byte equality; optional pipe_environment_classes or pairs
   * declare additional relations. By default the receiver is stdin. Set
   * pipe_receiver_descriptor on the second clause to compare a retained
   * auxiliary pipe binding. Unknown endpoint keys do not discharge REQUIRE or
   * prove incompatibility. This neither requires a pipe nor asserts actual
   * settings or data flow. */
  SG_EFFECT_REQUIRE_PIPE_KEY_COMPATIBILITY,
  SG_EFFECT_DENY_IF_PIPE_KEYS_INCOMPATIBLE,

  /* Unary COMMAND, lexical or workspace CWD, or admitted ARGV_TAIL selector:
   * every selected asynchronous launch that can reach a selected parent
   * completion must cross an authored completion barrier after the launch.
   * cleanup_exits selects modeled sinks; zero selects all. File-specific
   * barriers cannot discharge this whole-launch obligation. Unsupported parent
   * coverage remains unknown; this proves neither termination nor the behavior
   * of descendants. Both whole-launch rules also accept an admitted ARGV_TAIL
   * with a same-owner CWD or workspace CWD selector as second (JOIN_OWNER).
   */
  SG_EFFECT_REQUIRE_BACKGROUND_JOIN_AT_COMPLETION,
  /* Unary COMMAND, lexical or workspace CWD, or admitted ARGV_TAIL selector:
   * cap selected asynchronous launches since entry or the last whole-launch
   * completion barrier. max_attempts is 1..255. Without a barrier clause this
   * caps total selected launches. Optional attempt_exits bounds only prefixes
   * extendible to those modeled exits. This is a conservative interval count,
   * not measured concurrency. COMMAND_KEY and COMMAND_HELPER_KEY instead
   * apply max_attempts (1..8) independently per declared key between joins.
   * A keyed rule may also join a second same-owner CWD or workspace CWD
   * selector. Ambiguous scope does not become a proved key observation.
   * With a separate COMMAND_KEY or COMMAND_HELPER_KEY completion selector,
   * its admitted raw return resets only the exactly matching declared key,
   * not every job. An unresolved reset key leaves a possible crossing
   * without establishing definite excess. This is not a runtime job handle.
   * Unresolved identities cannot prove a cap satisfied or identify a job. */
  SG_EFFECT_REQUIRE_BACKGROUND_PENDING_LIMIT,

  /* Before reaching the first COMMAND, require a guard proving the
   * selected raw byte of the separately selected second COMMAND. A raw
   * success return itself establishes byte zero. A nonzero Boolean
   * return does not establish a particular nonzero byte. The author
   * assigns the interpretation of prior_status_byte (0..255). */
  SG_EFFECT_REQUIRE_PRIOR_EXACT_STATUS,

  /* Require every possible child of each selected wait request to have
   * an exact modeled parent-shell launch that matches the producer policy.
   * Covers one source or a complete ordered or next-job pair.
   * Both clauses are COMMAND: the first selects the resolved wait head
   * alone, the second tests each candidate's full launch argv. This does
   * not establish child status, completion, or runtime PID uniqueness. */
  SG_EFFECT_REQUIRE_WAIT_LAUNCH_SOURCE,

  /* A selected Bash printf stdout producer feeding a selected consumer
   * directly must supply every slot of each fixed-width string cycle
   * without a bare %b value stopping the formatter early.
   * Both clauses are COMMAND full-argv selectors. The authored width
   * must match the supported format. It does not check escaping of
   * record delimiters, stream completion, or external implementations. */
  SG_EFFECT_REQUIRE_COMPLETE_PRINTF_CYCLES,

  /* For a represented direct stdout-to-stdin route, require an approved
   * producer when the receiving command is selected. first is the
   * selecting receiver's COMMAND; second is the approved producer's
   * COMMAND. A standalone receiver or replaced stdin is outside this
   * rule. An uncertain producer on a selected route cannot pass.
   * Example: select preview --close and admit only producer invocations
   * declared safe under early close. No drain or cancellation is observed. */
  SG_EFFECT_REQUIRE_PIPE_PRODUCER_IF_RECEIVER,

  /* For the first COMMAND's selected effective head, require an exact
   * literal field at path_word_argument and the second COMMAND's
   * independent full-argv permission for that path request. Whole process
   * substitution operands do not qualify, even on platforms exposing a
   * path such as /dev/fd/N. No claim about the filesystem object itself. */
  SG_EFFECT_REQUIRE_APPROVED_LITERAL_PATH_WORD,

  /* Positive loss finding only: a selected constant Bash printf producer's
   * final newline run is shortened by a selected known printf replay of
   * its command capture. first selects complete producer argv; second
   * selects the receiver's effective head. Inline quoted captures and simple
   * one-assignment relays are supported; reintroduced LF bytes count.
   * Other output routes, external summaries and byte delivery are not proved.
   */
  SG_EFFECT_DENY_IF_CAPTURE_SHORTENS_NEWLINE_RUN,

  /* Require at least one argument and permit every exact field using a
   * separate one-field policy. The first COMMAND selects the effective
   * head; the second COMMAND receives each field alone. Known literal
   * brace products are enumerated, not zipped. Unknown or absent argument
   * evidence cannot prove compliance. This does not assign operand roles
   * or infer the external command's behavior. */
  SG_EFFECT_REQUIRE_EACH_ARGUMENT_ADMITTED,

  /* Require one invariant count of selected COMMAND invocations over the
   * complete modeled walks to any normal or terminated exit. Selection
   * uses the full argv policy. Unmodeled candidates or different possible
   * counts are unproved. This compares counts, not event identity/order,
   * status, timing, infinite paths or general information flow. */
  SG_EFFECT_REQUIRE_INVARIANT_INVOCATION_COUNT,

  /* Compare ordered selected COMMAND_KEY invocation events at completed
   * routes, not just their number. Each key is the authored observable
   * byte label; unselected work is silent. Equal keys are equivalent
   * observations only under that policy declaration. This is not a
   * comparison of runtime side effects or timing. */
  SG_EFFECT_REQUIRE_INVARIANT_INVOCATION_TRACE,

  /* Separate declared COMMAND_KEY roles must not share a possible equal
   * key between background launches on one modeled parent route. Keys
   * are byte identities, not paths or process handles. Foreground
   * invocations are outside this action; a missing parent model cannot
   * prove separation. Optional background_keys_credit_wait_all credits a
   * successful same-shell wait -f without job operands. */
  SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_KEYS,

  /* For two declared COMMAND_KEY background roles, require their
   * authored exact-integer counter updates to commute if they can address
   * the same key on one parent route. The contract is stated by the
   * policy, not inferred from utility names. It assumes successful atomic
   * application and observes final counter value only, not intermediate
   * state, errors, service behavior or actual concurrency. */
  SG_EFFECT_REQUIRE_COMMUTING_BACKGROUND_UPDATES,

  /* As for constant counter updates, but each command class declares a
   * complete deterministic finite-state map. Two same-key background
   * roles need separation only if their two serializations can differ.
   * Compares final authored state only, not intermediate visibility. */
  SG_EFFECT_REQUIRE_COMMUTING_BACKGROUND_STATE_MAPS,

  /* Bound selected COMMAND launches still outstanding in the parent
   * scope on every modeled prefix (max_attempts 1..255). Credit an ordinary
   * successful wait -f of all children, or one decrement for successful
   * wait -f "$!" when that selected most-recent child is still definitely
   * pending. Repeated waits never pay down another launch. No claim about
   * actual concurrent processes or waits for opaque numeric values.
   * A force-wait on a saved handle can also qualify when its captured
   * instance still equals the latest launch on every incoming route. */
  SG_EFFECT_REQUIRE_BACKGROUND_OUTSTANDING_LIMIT,

  /* Require an admitted same-object ordered copy not to overwrite its
   * unread source. first.owner_policy selects the command head; the second
   * selects the exact invocation form.
   * The rule author declares one read followed by one write per unit.
   * No filesystem identity, buffering or progress is inferred. */
  SG_EFFECT_REQUIRE_ORDERED_COPY,

  /* Require an exact multiplicity of the first command role at every
   * reached invocation of the second, excluding the checkpoint itself.
   * Each selected attempt contributes one unit unless raw success is
   * requested. Independent rules describe a finite manifest. */
  SG_EFFECT_REQUIRE_PRIOR_MULTIPLICITY,

  /* Bound a pending interval to 1..64 exact decimal offsets. A selected
   * acknowledgment requires a selected handler raw success for each offset
   * from pending_first through its requested offset. The policy's command
   * contracts associate operands with actions; this is not broker state. */
  SG_EFFECT_REQUIRE_HANDLED_PENDING_PREFIX,

  /* Require a selected prune key to be a known catalogue ID outside the
   * transitive closure of the declared initial roots and, if a second
   * COMMAND_KEY selects retentions, those possibly completed before that
   * prune. Protects requested IDs, not runtime catalogue integrity. */
  SG_EFFECT_REQUIRE_SAFE_CATALOGUE_PRUNE,

  /* Require each modeled commit of a bounded, policy-authored protocol
   * to stay out of its forbidden states. first selects the command scope;
   * each in-scope command must match at least one event and at most one
   * per phase. The protocol is a conservative model, not service discovery. */
  SG_EFFECT_REQUIRE_PROTOCOL_INVARIANT,

  /* Bound declared work on the parent continuation under an independent
   * worker model. first selects the timed tasks; every reached task must
   * have exactly one duration declaration. This is not a wall-clock limit. A
   * second COMMAND selector instead observes arrival at each matching
   * foreground milestone. Its deadline uses the parent clock, not an
   * outstanding independent worker's eventual completion. */
  SG_EFFECT_REQUIRE_MODELED_TIME_BOUND,

  /* Require a common lock order for potentially reached selected worker
   * launches. first selects the worker scope; second independently admits
   * the invocation contract for blocking, nested, nonreentrant locks.
   * Cycles in this conservative union are unproved, not actual deadlocks. */
  SG_EFFECT_REQUIRE_GLOBAL_LOCK_ORDER,

  /* Require an atomic single-write record contract when selected writers
   * can overlap on one shell-created pipe to a selected reader. first
   * selects writers, second readers; the record form and bound are authored.
   * Stderr must be separately routed, so unknown diagnostic writes cannot
   * insert bytes into the declared record stream. No runtime enforcement. */
  SG_EFFECT_REQUIRE_ATOMIC_PIPE_RECORDS,

  /* On modeled paths after a selected Bash read can assign while returning
   * failure, require a separate recovery invocation before another such
   * reader or completion. first is an effective-head selector; second
   * selects the recovery invocation. This neither asserts nonempty bytes
   * nor requires recovery from setup failure. */
  SG_EFFECT_REQUIRE_ASSIGNED_READ_RECOVERY,

  /* One authored blocking FIFO at an exact absolute pathname. first is
   * INPUT_OPEN, second OUTPUT_OPEN_TRUNCATE or OUTPUT_OPEN for either
   * truncating or appending write-only opens. Read-write is not a credited
   * peer. Both carry independent command-form policies and the same
   * exact path. Count up to eight
   * unmatched async opens at any prefix. An opposite async open can
   * pair; an opposite foreground setup must pair before its body.
   * Completion or a wait that may select an unmatched endpoint cannot
   * pass. A directly named last child, guarded saved handle or exact
   * forced two-candidate request can be ruled out if all its possible
   * source launches belong to neither declared role.
   * Same-shell branches can carry
   * alternative peer counts independently.
   * Only acyclic parent continuations are checked in this form.
   * A matching pathname does not determine file type or peer identity;
   * the rule author supplies the existing FIFO/no external peer contract. */
  SG_EFFECT_REQUIRE_FIFO_RENDEZVOUS,

  /* Require logical restores to pop exactly the most recent saved key.
   * first/second are independent COMMAND_KEY save/restore selectors with
   * declared invocation-time effects. Start and finish with an empty
   * stack. The bounded proof can intern up to 62 actually reached nonempty
   * stacks, regardless of the depth or number of unused combinations.
   * Underflow, exhaustion, unknown keys and non-LIFO order cannot pass.
   * The rule does not infer a utility's behavior from its spelling. */
  SG_EFFECT_REQUIRE_LIFO_RESTORE,

  /* Before every modeled completion, dispatch each declared identifier
   * exactly once. first selects the invocation and its COMMAND_KEY.
   * Different dispatch keys may be visited in any order; a missing,
   * repeated, phantom or unproved ID cannot satisfy the manifest. An optional
   * second COMMAND selects repeatable checkpoints. Its successful raw return
   * checks the preceding interval and resets the manifest for the next one. In
   * checkpoint mode trailing work is not checked at shell exit. */
  SG_EFFECT_REQUIRE_EXACT_DISPATCH_IDS,

  /* Require each selected consumer COMMAND to follow a fresh successful
   * next-job result from an approved producer COMMAND. The bounded proof
   * uses one selected wait in a closed parent launch cohort, with source
   * PID captures and passive guards. The rule author supplies the clean
   * owning-shell context, with no jobs inherited from outside this unit.
   * This checks dispatch to a declared source, not output bytes, file
   * contents, elapsed time or whether a wait can succeed. */
  SG_EFFECT_REQUIRE_WAIT_RESULT_SOURCE,

  /* A selected Bash getopts batch must observe a successful OPTIND=1
   * store with no intervening cursor-consuming or opaque event on every
   * modeled route. The COMMAND trie selects batch-start requests, not
   * every iteration in the same batch. A certified pre-scan usage
   * rejection starts no batch. Explicit literal arguments and
   * implicit positional inputs share the cursor proof; the latter supplies
   * no evidence of argument count or content. Neither form predicts an
   * option, scanner success, or behavior in an unmodeled function frame. */
  SG_EFFECT_REQUIRE_FRESH_GETOPTS_BATCH,

  /* At each selected same-shell forced wait for all children, one exact
   * owned child, or an exact two-candidate cover, require that no selected
   * parent pathname writer or copied alias is still held.
   * first selects OUTPUT_OPEN (including append and read-write) or
   * OUTPUT_OPEN_TRUNCATE at one exact absolute pathname, with optional
   * original auxiliary descriptor or open-mode filters and a command
   * policy; second selects the Bash wait invocation with a separate
   * command policy. Unknown persistent descriptor effects cannot pass.
   * The writer cohort is authored, not inferred from pathname identity.
   * No claim about child-held descriptors, readers, file type, or runtime
   * EOF. This is the parent-side release prerequisite for a declared drain. */
  SG_EFFECT_REQUIRE_PARENT_WRITER_RELEASE,

  /* Require the selected COMMAND's status context, including a tested
   * enclosing compound. Without modeled context, satisfaction is unknown.
   * Neither action claims the script enabled errexit or handles failure. */
  SG_EFFECT_REQUIRE_TESTED_COMMAND,
  SG_EFFECT_REQUIRE_UNTESTED_COMMAND,

  /* Require the selected COMMAND to reach parent invocation with this
   * disposition of Bash's EXIT pseudo-signal. A missing/mixed proof is
   * unknown. Neither action runs a callback or establishes cleanup. */
  SG_EFFECT_REQUIRE_DEFAULT_EXIT_TRAP,
  SG_EFFECT_REQUIRE_IGNORED_EXIT_TRAP,

  /* Require an authored service mutation to restore its original value.
   * first selects exact mutation invocations. second selects a restore
   * head taking one whole quoted saved scalar. The snapshot getter is
   * separately declared. A nonselected command is not evidence about the
   * service; the policy author must cover all its modeled mutations. */
  SG_EFFECT_REQUIRE_SNAPSHOT_RESTORATION,

  /* A COMMAND_HELPER_KEY labels a wrapper invocation for the same
   * route-local distinct-byte-key caps. Do not mix keys from exclusive
   * alternatives or treat several calls with one key as distinct. */
  SG_EFFECT_REQUIRE_SINGLE_KEY = SG_EFFECT_REQUIRE_SINGLE_FILE_TARGET,
  SG_EFFECT_REQUIRE_AT_MOST_TWO_KEYS =
      SG_EFFECT_REQUIRE_AT_MOST_TWO_FILE_TARGETS,
} sg_effect_action_t;

/* Modeled completion classes for cleanup obligations. The terminated sink
 * combines explicit exit/replacement routes without asserting their status. */
typedef enum {
  SG_EFFECT_CLEANUP_EXIT_SUCCESS = 1u << 0,
  SG_EFFECT_CLEANUP_EXIT_FAILURE = 1u << 1,
  SG_EFFECT_CLEANUP_EXIT_TERMINATED = 1u << 2,
  SG_EFFECT_CLEANUP_EXIT_ALL = (1u << 3) - 1u,
} sg_effect_cleanup_exit_t;

typedef enum {
  SG_EFFECT_COMMAND_BUDGET_INVOCATION = 0,
  SG_EFFECT_COMMAND_BUDGET_RAW_SUCCESS,
  SG_EFFECT_COMMAND_BUDGET_RAW_FAILURE,
} sg_effect_command_budget_phase_t;

typedef enum {
  SG_EFFECT_PIPELINE_ANY_NORMAL_COMPLETION,
  SG_EFFECT_PIPELINE_AFTER_RAW_SUCCESS,
  SG_EFFECT_PIPELINE_AFTER_RAW_FAILURE,
  SG_EFFECT_PIPELINE_AFTER_SETUP_SUCCESS,
  SG_EFFECT_PIPELINE_AFTER_SETUP_FAILURE,
  /* Either ordinary invocation result, never a failed setup. */
  SG_EFFECT_PIPELINE_AFTER_RAW_RETURN,
} sg_effect_pipeline_completion_phase_t;

enum {
  SG_EFFECT_PIPE_PEER_RAW_SUCCESS = 1u,
  SG_EFFECT_PIPE_PEER_RAW_FAILURE = 2u,
  SG_EFFECT_PIPE_PEER_SETUP_FAILURE = 4u,
  SG_EFFECT_PIPE_PEER_REDIRECT_SUCCESS = 8u,
  SG_EFFECT_PIPE_PEER_ALL = 15u,
};

typedef enum {
  SG_EFFECT_BACKGROUND_COMPLETION_RAW_SUCCESS = 1u,
  SG_EFFECT_BACKGROUND_COMPLETION_RAW_FAILURE = 2u,
  SG_EFFECT_BACKGROUND_COMPLETION_ANY_RETURN = 3u,
} sg_effect_background_completion_phase_t;

typedef enum {
  SG_EFFECT_PIPE_PEER_LATER,
  SG_EFFECT_PIPE_PEER_EARLIER,
  SG_EFFECT_PIPE_PEER_NEXT,
  SG_EFFECT_PIPE_PEER_PREVIOUS,
} sg_effect_pipeline_peer_order_t;

typedef enum {
  SG_EFFECT_COUNTER_NONE,
  SG_EFFECT_COUNTER_ADD,
  SG_EFFECT_COUNTER_SET,
} sg_effect_counter_update_kind_t;

typedef struct {
  sg_effect_counter_update_kind_t kind;
  int64_t value;
} sg_effect_counter_update_t;

typedef enum {
  SG_EFFECT_COPY_NONE,
  SG_EFFECT_COPY_FORWARD,
  SG_EFFECT_COPY_BACKWARD,
} sg_effect_copy_direction_t;

typedef struct {
  sg_effect_copy_direction_t direction;
  /* Logical argv positions after argv[0]; each is an unsigned decimal. */
  uint8_t from, to, count;
} sg_effect_ordered_copy_t;

typedef struct {
  /* Exactly count ordered netstrings, with unique nonempty byte IDs. */
  sg_effect_operand_bytes_t ids;
  /* count masks; bit i denotes an immediate dependency on ids[i].
   * Installation copies the IDs and consumes these masks to compute closure. */
  const uint64_t *dependencies;
  uint64_t roots; /* Initially retained IDs; may be zero. */
  uint8_t count;  /* 1..64 */
} sg_effect_retention_catalogue_t;

typedef enum {
  SG_EFFECT_PROTOCOL_DEFAULT_PHASE,
  SG_EFFECT_PROTOCOL_INVOCATION,
  SG_EFFECT_PROTOCOL_RAW_SUCCESS,
  SG_EFFECT_PROTOCOL_RAW_FAILURE,
} sg_effect_protocol_phase_t;

typedef struct {
  const st_policy_t *selector; /* Borrowed immutable command policy. */
  const uint64_t *next; /* One nonempty possible-state mask per input state. */
  /* Default inherits the protocol-wide phase, otherwise use this phase. */
  sg_effect_protocol_phase_t phase;
} sg_effect_protocol_event_t;

typedef struct {
  /* Installation owns a copy of the entries and transition rows, but
   * borrows each selector as it would a clause's command policy. */
  const sg_effect_protocol_event_t *events;
  uint64_t initial, forbidden;
  /* Separately forbid these states at modeled normal success/failure exits.
   * Temporary excursions are allowed if not in the ordinary forbidden mask.
   * Nonreturning handoffs and abnormal termination do not visit these exits. */
  uint64_t normal_exit_forbidden;
  /* Also apply normal_exit_forbidden to the combined termination sink.
   * This can protect explicit exit paths, but also observes handoffs. */
  bool include_termination;
  uint8_t state_count, event_count; /* 1..64 states, 1..32 events. */
  /* Otherwise commit on invocation. When true, raw failure has no modeled
   * state effects; that is an author's contract, not inferred semantics. */
  bool raw_success;
} sg_effect_protocol_t;

typedef struct {
  const st_policy_t *selector; /* Borrowed immutable command policy. */
  uint32_t units;
} sg_effect_timed_task_t;

typedef struct {
  /* 1..32 declarations; table copied when installed. One unit scale per
   * rule. Tasks outside first's scope and execution overhead are not timed. */
  const sg_effect_timed_task_t *tasks;
  uint64_t maximum;
  uint8_t task_count;
  /* Select timed task membership from the exact effective head.
   * Each declared task still matches its independent full argv policy. */
  bool scope_head_only;
} sg_effect_timing_t;

typedef struct {
  uint64_t id;
  sg_effect_clause_t first, second;
  /* A second clause requires a join between distinct witnesses. OWNER joins
   * both owners; FILE joins lexical FILE identities; PEER_TO_OWNER joins
   * the first pipe consumer to the second owner. Keyed flags are conjunctive.
   * SCOPE checks representation in one graph without a common key.
   * For FILE_SETUP_UMASK and FILE_SETUP_*_SOFT_LIMIT, OWNER may scope the
   * original open to the same wrapper selected by a second COMMAND_ARGV_TAIL
   * clause; both roles borrow the same owner policy. The open's setup
   * state, not the helper's launch state, supplies the observed attribute.
   * Environment workspace requirements may use the same OWNER selector:
   * the joined property is the wrapper's launch environment and lexical
   * path, not an assertion about a helper's later directory or effects.
   * REQUIRE_PRIOR_SUCCESS uses the second clause as a verifier, while
   * REQUIRE_NO_SHARED_KEY_ROUTE compares its two declared roles directly.
   * REQUIRE_SETTING_WITH_ENV_FALLBACK reads the second clause at the
   * first clause's command owner, not a joined witness. */
  uint32_t join;
  /* A non-promoting floor: REVIEW, NEEDS_REASON, DENY, or DENY_ESCALATE.
   * The action states how predicate truth contributes that floor. */
  sg_verdict_t outcome;
  sg_effect_action_t action;
  /* Optional for REQUIRE_FRESH_FILE[_CAPTURED], REQUIRE_FRESH_KEY or
   * REQUIRE_PRIOR_SUCCESS with declared lexical file or byte keys.
   * For file freshness this is a COMMAND_FILE_OPERAND clause
   * declaring a possible rewrite, removal or replacement. Leave its path
   * and length unset. It inherits the path from first when configured;
   * otherwise its lexical key is compared to the consumer's inferred key.
   * Any reached possible match invalidates at invocation, including a
   * failing invocation. This neither asserts damage nor interprets an
   * undeclared utility.
   * For same-path REQUIRE_PRIOR_SUCCESS use a path-free
   * COMMAND_FILE_OPERAND. A possible attempted change resets only the
   * matching lexical key, or all keys when its operand is unresolved.
   * Its own redirections precede this reset. Only subsequent raw verifier
   * success of the same key can re-establish proof. This does not track
   * file contents, and opens are not implicit invalidators for this rule.
   * For same-path captured setup verification or captured input freshness,
   * a path-free COMMAND_FILE_TAIL invalidator can reset every declared
   * member of one admitted argument suffix. An opaque field may reset any
   * key. The attempt still starts at invocation, after shell setup.
   * A COMMAND_OUTPUT_FILE_IN_TREE invalidator can instead select a final
   * output descriptor and lexical scope for the writer, including when
   * the prerequisite is a failure or either raw return. It resets proof
   * on possible invocation, not merely on opening a replaced binding.
   * For a prior metadata observation, either observed lexical operand can
   * be invalidated by that declared binding, including a comparison baseline.
   * Use metadata_reset_on_output separately to also cover captured setup
   * opens that did not survive to invocation.
   * An auxiliary binding can be an invalidator with explicit writable open
   * modes. On retained graphs use capture_launch_output_files or
   * capture_launch_fds, respectively.
   * For REQUIRE_FRESH_KEY or keyed PRIOR_SUCCESS, PRIOR_FAILURE, or
   * PRIOR_RETURN, use invalidator
   * with a COMMAND_KEY clause. Exact keys reset only their matching
   * verification; an unresolved possible key can reset any. The attempted
   * invocation resets proof before its successor phases, even if it fails;
   * setup failure does not. A later raw verifier success can establish proof
   * again. Installation copies the clause and model/text; policies remain
   * borrowed. For a FILE_PREDICATE_RESULT or FILE_COMPARISON_RESULT
   * prerequisite, a path-free COMMAND_FILE_OPERAND or COMMAND_FILE_TAIL
   * invalidator requires a new observation after each possible mutation of the
   * checked pathname (either operand of a comparison). It does not guard
   * unmodeled filesystem effects.
   * For same-file prerequisites, an independently admitted helper target
   * window can also reset the matching lexical keys. Unknown root membership
   * does not widen a resolved target to unrelated keys; an unresolved target
   * identity may invalidate any key. A possible target cannot prove a return
   * barrier. Phases belong to the wrapper, not to an inferred child.
   * NULL leaves the rule without an additional invalidator. */
  /* A byte-key prior-return prerequisite can also select an admitted
   * wrapper by its helper key as an invalidator. Only the matching key
   * is invalidated when known, and wrapper setup failure does not count
   * as a wrapper invocation. */
  union {
    const sg_effect_clause_t *invalidating_write;
    const sg_effect_clause_t *invalidator;
  };
  /* BOUNDED_ATTEMPTS accepts 1 through SG_EFFECT_MAX_ATTEMPTS;
   * TOTAL_PATH_ATTEMPTS and TOTAL_COMMAND_ATTEMPTS accept 1 through
   * SG_EFFECT_MAX_TOTAL_ATTEMPTS. Proof-only attempts use the corresponding
   * limits; DENY_IF_DISTINCT_PATH_TARGETS_EXCEED accepts 1 through 3.
   * BACKGROUND_PENDING_LIMIT accepts 1 through UINT8_MAX.
   * Ignored for other actions. */
  union {
    unsigned max_attempts;
    /* Optional inclusive number of lexical components below the declared
     * root for either operand-below-root action. Zero leaves depth
     * unbounded. Only requested operands, not utility traversal, are
     * constrained. A normalized immediate child has depth one. */
    unsigned maximum_operand_depth;
  };
  /* Only the two cleanup actions use this switch. Instead of cutting a
   * route at a selected cleanup invocation, cut it at that invocation's
   * raw successful return. A possible failed cleanup or setup is still
   * an uncovered route unless a later selected cleanup succeeds. This
   * proves the modeled status, not deletion or actual runtime effects. */
  bool cleanup_requires_success;
  /* Optional subset of sg_effect_cleanup_exit_t. Zero selects all
   * modeled completions. A normal-status-only rule intentionally does
   * not cover explicit termination; include TERMINATED to cover it. */
  union {
    uint8_t cleanup_exits;
    /* Optional completion classes for BOUNDED_ATTEMPTS, TOTAL_PATH_ATTEMPTS
     * TOTAL_COMMAND_ATTEMPTS or BACKGROUND_PENDING_LIMIT, using
     * sg_effect_cleanup_exit_t bits. Zero
     * still bounds every prefix, including paths that cannot complete. */
    uint8_t attempt_exits;
    /* Optional completion classes for same-route exclusion of command
     * classes, byte keys or lexical paths and for background disjointness
     * with parent routes enabled. Count only pairs that can extend to one
     * of these modeled exits. Zero includes every prefix. A background
     * completion boundary can separate the launches, not erase their
     * uncut suffix to a selected exit. */
    uint8_t route_conflict_exits;
    uint8_t key_route_exits; /* Alias for byte-key callers. */
    /* Same completion scope for distinct-target caps. Different branches
     * only spend the same budget when one modeled route contains both. */
    /* LIFO restore: restrict only the exit balance check to these
     * classes. Wrong pops remain forbidden on every modeled prefix and
     * explicit checkpoint balance applies in all exit classes. */
    uint8_t budget_exits;
  };
  /* Either total pathname budget with a declared COMMAND_FILE_TAIL, alone
   * or with pathname opens. Within each invocation count each proved lexical
   * key at most once. An upper-bound requirement still counts unproved fields
   * individually if their multiplicity is bounded; a lower-bound proof
   * excludes them. Separate invocations and opens still count
   * separately, even for the same key. No runtime file identity is implied. */
  bool distinct_invocation_paths;
  /* Optional occurrence phase for total or bounded budgets on COMMAND,
   * per-key budgets on COMMAND_KEY, and the command side of attempt or
   * distinct-target budgets on declared file operands/suffixes. Captured opens
   * in a mixed budget are not filtered by the command's raw return; proof-only
   * budgets witness those opens after successful setup. Zero counts invocation.
   * Other values count the chosen raw return, never an inverted or pipeline
   * status or a failed setup. In a bounded COMMAND_KEY rule on raw returns,
   * one unresolved key contributes to each key's possible count; it does
   * not make an otherwise short route exceed the cap on its own.
   * Completion filters still apply separately. */
  /* For keyed freshness or prior-return rules, and declared argv
   * invalidators of a prior file-metadata observation, the author can
   * assert a mutation only on raw success. Inversion or list recovery
   * is not success of this command. Producer attempts and separately
   * captured pathname opens still invalidate at invocation or setup. */
  bool invalidator_requires_success;
  uint8_t command_budget_phase; /* sg_effect_command_budget_phase_t */
  /* Total pathname attempt budgets and distinct pathname stream
   * caps may reset their history on ordinary raw returns of a separately
   * admitted synchronous checkpoint command.
   * Select SG_EFFECT_BACKGROUND_COMPLETION_RAW_* bits; zero defaults to
   * success. A compound status, failed setup, pipeline member or
   * isolated/background return supplies no checkpoint. Count resets on
   * outgoing edges, preserving reachability and original exit selection.
   * No actual cleanup or state restoration is inferred. */
  const st_policy_t *pathname_budget_checkpoint;
  uint8_t pathname_budget_checkpoint_phases;
  /* Optional mask of logical argv argument positions 1..63 that must
   * all be independent source-literal fields on this checkpoint.
   * Expanded equal bytes do not certify its authored counting boundary. */
  uint64_t pathname_budget_checkpoint_literal_argv;
  /* A unary total workspace pathname budget with workspace_root_position
   * or a direct tail with workspace_cwd_most_specific_root:
   * check the bound independently for each represented lexical workspace
   * on a route, rather than sharing a global count. Use a cap in the
   * bounded per-key range. Finite covered workspace alternatives retain
   * separate upper counts within the shared sparse evidence bound. Aggregating
   * proved charges from different invocations requires one identified root. One
   * invocation alone can prove excess if it exceeds the bound for every
   * represented selected root. A bounded unknown workspace may spend its
   * maximum in any one workspace, without also adding a known alternative.
   * These roots do not identify runtime filesystem objects. A checkpoint
   * resets all workspaces by default. Per-invocation path deduplication
   * operates inside each covered workspace without merging across launches. */
  bool pathname_budget_per_workspace;
  /* Instead, a checkpoint resets only its own selected lexical root,
   * projected from the same declared root list/position at its launch.
   * For a proof of excess, include possible same-root resets; to prove
   * compliance, credit only a guaranteed same-root reset. This is a
   * counting boundary, not a claim about state or cleanup. */
  bool pathname_budget_checkpoint_per_workspace;
  /* Optional exact argv position (argv[0] is the command) of the
   * checkpoint's declared directory instead of its effective root-list
   * entry. It uses the checkpoint's own lexical launch directory. An
   * unproved slot cannot clear an upper-bound history. */
  uint8_t pathname_budget_checkpoint_workspace_argument;
  bool pathname_budget_checkpoint_workspace_require_source_literal;
  /* Require the declared root operand to equal the checkpoint's own
   * selected effective workspace in the same represented CWD lane.
   * Without this option the operand selects the workspace independently.
   * Unknown agreement never clears a required upper-bound history. */
  bool pathname_budget_checkpoint_workspace_requires_effective_root;
  /* Alternatively authorize a strict descendant of the checkpoint's own
   * selected effective workspace. The represented directory lane is shared
   * by both operands. This is a lexical contract, not on-disk containment. */
  bool pathname_budget_checkpoint_workspace_requires_descendant;
  /* Optional exact leading bytes on that argv field, such as --workspace=.
   * Only the remaining nonempty lexical path can reset a workspace.
   * The argument and its prefix belong to the independently admitted
   * checkpoint invocation, not the command whose count is reset. */
  sg_effect_operand_bytes_t pathname_budget_checkpoint_workspace_prefix;
  /* Require the declared attached control to be the unquoted prefix of
   * one contributing source word. Its pathname suffix may be resolved
   * separately. A value that synthesizes the control grants no cut. */
  bool pathname_budget_checkpoint_workspace_prefix_requires_literal;
  /* Optional for a pipe equality or precedence policy. A sequence of up to four
   * netstrings, each containing one to eight netstring values. Empty is
   * permitted when at least one endpoint uses a KEEP_EMPTY precedence profile.
   * Values cannot repeat across or within classes. Both explicitly
   * selected endpoint values must belong to the same declared class.
   * With no classes the rule compares the selected values byte for byte.
   * The text is copied at installation; no utility semantics are implied. */
  sg_effect_operand_bytes_t pipe_environment_classes;
  /* Alternative to equivalence classes for compatibility rules: up to
   * eight ordered (producer value, consumer value) pairs, framed as
   * consecutive netstrings. The table authorizes listed directions only;
   * neither reversal, reflexivity nor transitivity is inferred. An empty value
   * is valid only on an endpoint that uses a KEEP_EMPTY precedence profile.
   * Values are the selected literal prefixes, not runtime collation semantics.
   */
  sg_effect_operand_bytes_t pipe_environment_pairs;
  /* Ordered pipe environment compatibility or a represented pipe key with
   * declared environment fallback. Opt into modeled export state for names
   * without a local assignment. An explicit selected option takes priority;
   * an opaque option or local setting cannot borrow a lower value. A typed
   * fallback decodes the actual winning name in its authored vocabulary.
   * Retained graphs need capture_launch_env. Missing coverage stays unknown. */
  bool pipe_environment_include_inherited;
  /* Ordered pipe environment compatibility with inherited capture. A
   * selected nonempty winner must come from the specified source in
   * each role (producer bit 0, consumer bit 1). Masks are disjoint.
   * For KEEP_EMPTY, an empty winner still has a source. The origin of
   * an unselected fallback row does not qualify or exclude the winner. */
  uint8_t pipe_environment_local_roles;
  uint8_t pipe_environment_inherited_roles;
  /* Layered setting rules: interpret a winning environment value as a
   * profile operand of this one-based authored opaque option, rather than
   * comparing it as the effective setting itself. The option comes from
   * first.operand_model->setting_opaque_value_options. A relative helper
   * profile pathname uses the admitted helper's declared directory only.
   * Missing names still use ordinary precedence/defaults. An unlisted or
   * valueless profile stays unknown and does not skip to another name.
   * An explicit KEEP_EMPTY value uses the empty-operand row. */
  uint8_t environment_fallback_profile_option;
  /* Permit a declared environment-selected profile that contributes no
   * value to fall through to the next name/default. An opaque profile,
   * explicit reset, or present empty setting is never an omission. */
  bool environment_fallback_profile_skip_absent;
  /* Alternative to one uniform profile option: type each precedence
   * name separately, in declaration order. Zero compares the effective
   * environment value directly; a nonzero entry selects that authored
   * opaque option's profile table. Trailing unused entries are zero.
   * The declaration's default stays an effective setting, not a profile. */
  uint8_t environment_fallback_profile_by_name[4];
  /* An environment-origin layered setting can require the contributing
   * value to come from this one-based precedence name. A shadowing name
   * does not qualify just because its value agrees. Authored noncontributing
   * profiles fall through normally; zero accepts any winning name. */
  uint8_t setting_required_environment_row;
  /* Alternative to the single required environment precedence row.
   * Bit zero is the first declared name. This qualifies the actual
   * winner, never the first eligible substitute. Do not mix selectors. */
  uint8_t setting_allowed_environment_rows;

  /* On pipe-key compatibility, compare directory requests after lexical
   * normalization rather than opaque bytes or a relation table. Relative
   * requests use that endpoint's represented launch CWD, unless a helper
   * endpoint explicitly uses its declared helper directory. Every
   * covered pairing must agree. An unknown relative base supplies no
   * equality, but a complete canonical suffix can prove disjointness.
   * Parent components and empty keys remain unproved. No file identity
   * is asserted. */
  bool pipe_key_lexical_directory;

  /* A proof-only background rule restricts only on a modeled, proved
   * violation: a same-path conflict, an unjoined launch on a selected exit,
   * or a pending limit exceeded by admitted launches with proved keys.
   * Incomplete coverage or a possible crossing does not trigger it.
   * No claim of actual concurrency is made. */
  union {
    bool background_conflict_proof_only;
    bool background_pending_proof_only;
    bool background_join_proof_only;
  };
  /* With a pending limit and a canonical workspace selected
   * from the environment, count separately for each workspace rather
   * than across all admitted launches. Use COMMAND_CWD_IN_ENV_TREE or
   * COMMAND_CWD_IN_ENV_PATH_LIST with workspace_root_position to select
   * one explicit list entry. COMMAND_HELPER_DIRECTORY_IN_ENV_PATH_LIST
   * selects the independently admitted helper directory instead of the
   * wrapper's CWD, for either launch or completion. Either directory-list
   * selector can use workspace_cwd_most_specific_root instead of a slot.
   * Other list entries are not substitutes. Selectors may use the declared
   * environment precedence order
   * and may anchor a relative root in its own covered launch directory.
   * Only absence lets a later name win; opaque values stay possible.
   * A launch or a selected completion can require the winner to be
   * command-local or inherited. A higher-priority winner from the wrong
   * origin does not fall through to a lower-priority source.
   * With an ARGV_TAIL wrapper/helper selector and JOIN_OWNER, the
   * second selector supplies this workspace on that same parent launch.
   * When the workspace is the admitted helper's directory, both roles
   * must select the same wrapper window; each helper policy must admit
   * the selected argv. This does not assert runtime directory or status.
   * Each covered launch CWD must be in that workspace for a proved
   * launch. Ambiguous workspaces contribute only possible counts. Cap
   * 1..8; a whole-launch completion still resets every workspace. */
  bool background_pending_by_workspace;
  /* Background disjointness rules only. Exclude a conflict when the
   * supported parent continuation excludes a pair of selected owners
   * (at least one writer) on every modeled route. Unsupported
   * graphs keep represented-scope comparisons.
   * Neither conclusion establishes runtime job lifetime. */
  bool background_use_parent_routes;
  /* Optional borrowed parent-scope completion policy for two-role
   * declared or captured background access rules using parent routes, or
   * the whole-launch background completion obligation.
   * The policy author asserts that the designated raw outcomes of a
   * selected synchronous invocation complete all preceding selected
   * background accesses in that parent. Failed setup, skipped, isolated,
   * unrepresented and possibly selected invocations supply no cut.
   * No Bash job-control or external-program behavior is inferred. */
  const st_policy_t *background_completion_policy;
  /* Alternative to background_completion_policy: an independently
   * admitted wrapper/helper selector or, for a bound-file cut, a direct
   * SG_EFFECT_COMMAND_FILE_OPERAND selector. A workspace pending cap can
   * choose a scalar or positional workspace CWD selector here to complete
   * only its own modeled workspace, using that selector's independently
   * declared environment name and position at the completion invocation.
   * A direct declared file operand can instead name the workspace exactly
   * in the completion's own lexical launch directory. An unresolved
   * operand cannot clear a proved upper count on another workspace. Only
   * the original command's selected raw outcomes certify completion per the
   * same authored contract. Selector data is copied at installation; command
   * policies are borrowed. */
  const sg_effect_clause_t *background_completion_selector;
  /* Explicit union of SG_EFFECT_BACKGROUND_COMPLETION_RAW_* outcomes.
   * Zero retains the success-only contract. A raw failure may count when
   * the declared invocation reports failure after joining; setup failures
   * and the result of compound negation are not raw command results. */
  uint8_t background_completion_phases;
  /* In addition to the authored completion selector, require a certified
   * same-shell Bash termination wait with no job operands and a raw
   * success: -f, or ordinary wait under the fixed no-job-control profile.
   * This
   * does not authorize a cut after a failed, partial or isolated wait,
   * and the authored contract must still cover the selected accesses. */
  bool background_completion_requires_wait_all;

  /* Optional nonzero logical argv position at the independently admitted
   * completion invocation. Cut only when that field is source literal,
   * for example a literal completion-mode switch. An equally spelled
   * expanded or missing field cannot certify completion. */
  uint8_t background_completion_literal_argument;
  /* Optional netstring union of canonical absolute lexical CWD trees.
   * A completion can cut a route only if every represented launch CWD
   * belongs to this union. Unknown or partially covered CWDs are not
   * completion evidence. The list is copied at installation. */
  sg_effect_operand_bytes_t background_completion_cwd_trees;
  /* Optional environment name whose effective absolute lexical directory
   * must contain the completion invocation's CWD. A command-local
   * assignment overrides inherited values. All covered values and
   * directories must pass; absent or opaque roots certify no cut.
   * The name is copied at installation. */
  sg_effect_operand_bytes_t background_completion_workspace_name;
  /* Interpret the workspace name above as an ordered colon list of
   * environment names. Only absence lets a later name win; an empty,
   * opaque, or invalid higher-priority value cannot certify a cut. */
  bool background_completion_workspace_precedence;
  /* Require the winning completion workspace to come from an assignment
   * on that invocation. A prior export or a shadowed local assignment
   * does not authorize a completion cut. Requires a workspace name. */
  bool background_completion_workspace_requires_local;
  /* Alternatively require the winning workspace to arrive through inherited
   * export state. A command-local assignment with identical bytes cannot
   * supply this cut. Requires a workspace name; mutually exclusive with
   * background_completion_workspace_requires_local. */
  bool background_completion_workspace_requires_inherited;

  /* With ordered workspace names, only winners from these positions can
   * qualify a completion. Bit zero denotes the first authored name, and
   * zero accepts any winner. A disallowed winner cannot fall through. */
  uint8_t background_completion_workspace_rows;

  /* Optional canonical absolute lexical key limiting what the authored
   * completion contract joins. Only a conflict for this exact key can
   * use the cut. Unresolved accesses and other keys keep uncut routes.
   * The key is copied at installation. No runtime file identity is implied. */
  sg_effect_operand_bytes_t background_completion_file;
  /* Framed canonical absolute trees whose keys a completion never joins.
   * Subtract these lexical regions from any authored completion contract,
   * including CWD, environment, and admitted operand scopes. An unknown
   * key cannot prove it is outside the excluded trees. Copied on install. */
  sg_effect_operand_bytes_t background_completion_excluded_file_trees;
  /* Treat background_completion_file as a canonical lexical root for an
   * authored subtree join. Each known conflicting key must be strictly
   * below that root. Unknown paths or adjacent prefix spellings never
   * use the cut. Incompatible with background_completion_bound_file. */
  bool background_completion_file_tree;
  /* With a fixed tree cut, interpret background_completion_file as
   * up to eight framed canonical absolute roots. One root must cover the
   * key and its depth band together. Keys in the gaps, excluded trees,
   * and unresolved identities remain uncut. */
  bool background_completion_file_tree_union;
  /* For fixed, CWD, workspace, or bound lexical completion trees, limit
   * the key's relative component depth in each possible root. Zero is
   * unbounded. A deeper key retains its uncut route in that root. */
  uint16_t background_completion_file_tree_maximum_depth;
  /* Require at least this many components below each admitted root.
   * Zero retains the strict-descendant default. A nearer administrative
   * path does not borrow a deeper completion contract. */
  uint16_t background_completion_file_tree_minimum_depth;
  /* Scope each admitted completion to known keys strictly below that
   * invocation's covered absolute working directory. Every covered
   * directory must contain the key. Unresolved or disjoint directories
   * certify nothing. Incompatible with a fixed or bound file scope. */
  bool background_completion_at_cwd_tree;
  /* Scope completion to strict descendants of the effective absolute
   * directory named by background_completion_workspace_name. The
   * completion CWD must be covered as usual, and every possible root must
   * cover the access. Environment values are read at completion, not at
   * earlier background launches. Mutually exclusive with other file scopes. */
  bool background_completion_at_workspace_tree;
  /* Alternative to a separate workspace name: the independently admitted
   * completion selector supplies its own selected workspace, including
   * a positional or most-specific root from a declared list. A helper
   * selector uses its admitted directory, not wrapper CWD. The cut is
   * limited to represented strict descendants of every covered root;
   * possible-only roots never establish a definite cut. */
  bool background_completion_at_selected_workspace_tree;
  /* Alternative to a fixed file key: join only the single lexical file
   * selected by the completion invocation's declared pathname operand
   * or retained helper file binding, including a declared descriptor operand.
   * A missing, ambiguous or unknown original pathname certifies no cut. */
  bool background_completion_bound_file;
  /* Use the independently admitted direct pathname operand or retained
   * helper binding as a lexical directory request rather than an exact
   * completion key. Requires the bound-file selector; nested alternatives
   * contribute only their shared subtree. A retained open keeps its
   * original directory. This asserts neither a directory nor file state. */
  bool background_completion_bound_subtree;

  /* For the two pipeline normal-completion actions only. Select the
   * original stage's raw return or descriptor setup outcome; the
   * compared status is still its enclosing pipeline's normal result.
   * Zero places no phase condition. */
  uint8_t pipeline_completion_phase; /* sg_effect_pipeline_completion_phase_t */
  /* Pipeline member pair actions only: observe either raw peer result,
   * rather than only success. A peer can return after doing work even on
   * failure; failed peer setup still is not an ordinary result. */
  bool pipeline_peer_raw_return;
  /* Pipeline member pair actions only: an explicit union of
   * SG_EFFECT_PIPE_PEER_* outcomes. Zero keeps the legacy selection.
   * An explicit mask cannot be combined with pipeline_peer_raw_return. */
  uint8_t pipeline_peer_phases;
  /* Pipeline member pair actions only: an explicit union of the same
   * phase bits for the first member. Zero keeps the legacy raw-failure
   * or setup-failure trigger. Do not mix with pipeline_completion_phase. */
  uint8_t pipeline_trigger_phases;
  /* Pipeline member pair actions only: require a common completion with
   * one of these SHELL_STATUS_* outcomes. Zero includes both. This tests
   * the aggregate after pipeline negation, not later list recovery. */
  uint8_t pipeline_pair_outcomes;
  /* Pipeline member pair actions only. Choose the peer's relative source
   * position, never a temporal order. NEXT/PREVIOUS require adjacent
   * original stages; an incomplete run cannot prove adjacency. */
  uint8_t pipeline_peer_order; /* sg_effect_pipeline_peer_order_t */
  /* For metadata prerequisites of declared file operands/tails, input
   * opens or final launch pathnames: also invalidate either observed pathname
   * on represented shell output opens or file routes. Opens count before
   * completion, even if a later setup action fails. A conflicting output in the
   * input's own setup blocks proof without assuming an ordering inside that
   * setup phase. Requires output-open capture on retained graphs. This is
   * lexical and does not infer actual writes or runtime identity. */
  bool metadata_reset_on_output;
  /* Optional original mode mask (1u << SHELL_DEP_PATH_OPEN_*) and
   * original descriptor number plus one. With either selector, the reset
   * is scoped to the matching explicit pathname setup opens, including
   * opens subsequently closed or overwritten. A surviving output route
   * alone is not an original open. Zero leaves that dimension unrestricted. */
  uint8_t metadata_reset_output_modes;
  uint32_t metadata_reset_output_descriptor_plus_one;
  /* Equal/different same-invocation command keys only. Interpret each
   * selected key as an absolute lexical pathname after stripping authored
   * prefixes/suffixes. Relative keys are unknown by default. Parent
   * components and unavailable keys remain unknown. No runtime file
   * identity is inferred. */
  bool command_keys_are_absolute_paths;
  /* In lexical path mode, also interpret relative keys in each modeled
   * directory of the selected invocation. Any helper key model must
   * separately declare helper_file_relative_to_invocation. A split verdict
   * across directory alternatives is unknown. This does not claim lock
   * acquisition or a wrapper's effective runtime CWD. */
  bool command_keys_at_invocation_cwd;
  /* Require a source-literal field at every selected logical argv
   * position of the same completion invocation. Bit zero is reserved.
   * If specified, background_completion_literal_argument adds one position.
   * A missing or opaque field cannot certify a completion cut. */
  uint64_t background_completion_literal_argv;
  uint8_t prior_status_byte; /* SG_EFFECT_REQUIRE_PRIOR_EXACT_STATUS only. */
  /* A later possible invocation selected by the same producer policy
   * invalidates the older observation on that route. Otherwise any
   * qualifying prior observation is sufficient. */
  bool prior_status_latest;
  /* With latest enabled, failed setup also invalidates the old witness,
   * even when the new producer never reaches invocation. */
  bool prior_status_latest_setup;
  /* 1..SHELL_DEP_MAX_TOKENS for REQUIRE_COMPLETE_PRINTF_CYCLES only. */
  uint8_t printf_cycle_width;
  /* One-based position after the resolved head for the approved literal
   * pathname rule. Other actions must leave it zero. */
  uint8_t path_word_argument;
  /* Applies only to REQUIRE_COMMUTING_BACKGROUND_UPDATES. Slots correspond
   * to first and second; ADD translates by value, SET replaces with value.
   * Each matched invocation asserts the declared constant transition. */
  sg_effect_counter_update_t counter_update[2];
  /* COMMUTING_BACKGROUND_STATE_MAPS only. 1..16 states numbered from
   * zero; nibble i stores the next state for input i. Unused bits must
   * be zero. The two maps correspond to first and second. */
  uint64_t background_state_map[2];
  uint8_t background_state_count;
  /* Retire all earlier keys only on the ordinary success of a certified
   * same-shell wait -f without job operands. Background key exclusion
   * and commutation only. Setup failure, nonzero return, a specific job
   * wait, a child-shell wait or a skipped branch does not cut the route. */
  bool background_keys_credit_wait_all;
  /* REQUIRE_ORDERED_COPY only. Use separate trie-selected rules for
   * different layouts/directions; unlisted forms convey no contract. */
  sg_effect_ordered_copy_t ordered_copy;
  /* REQUIRE_PRIOR_MULTIPLICITY only. Zero requires no prior contribution. */
  uint16_t prior_multiplicity;
  bool prior_multiplicity_raw_success;
  /* REQUIRE_HANDLED_PENDING_PREFIX only; first is the handler COMMAND_KEY,
   * second is the acknowledgment COMMAND_KEY. */
  size_t pending_first;
  uint8_t pending_count;
  /* SAFE_CATALOGUE_PRUNE only. first selects the prune COMMAND_KEY. */
  sg_effect_retention_catalogue_t retention_catalogue;
  /* REQUIRE_PROTOCOL_INVARIANT only. first selects command membership. */
  sg_effect_protocol_t protocol;
  /* REQUIRE_MODELED_TIME_BOUND only. A certified successful force-wait
   * for an exact latest launch charges just that worker on acyclic paths.
   * Other waits can charge an all-join. Neither observes actual reaping. */
  sg_effect_timing_t timing;
  /* REQUIRE_GLOBAL_LOCK_ORDER only. One-based first logical argv field and
   * consecutive lock count (2..8). Every earlier lock remains held until
   * the worker completes; keys are exact byte identities, not paths. */
  uint8_t first_lock_argument, lock_argument_count;
  /* Split possible co-occurrence at certified exact parent wait-all
   * successes. Separate routes may hit different successful barriers. */
  bool lock_order_credit_wait_all;
  /* ATOMIC_PIPE_RECORDS only. The admitted form promises one blocking
   * write per record of no more than maximum_record_bytes. pipe_atomic_bytes
   * is a caller-supplied platform/executor assumption, never a measurement. */
  const st_policy_t *atomic_record_form;
  /* In closed-cohort mode every potential stdout author for the selected
   * modeled pipe must have the complete record form or a separate exact
   * silent assertion. Retained non-stdout edges into the selected stream
   * are not part of this dialect and cannot pass. Outside this mode an
   * unrelated command is not assumed to be a record writer. */
  const st_policy_t *atomic_record_silent_form;
  bool atomic_record_closed_cohort;
  uint32_t maximum_record_bytes, pipe_atomic_bytes;
  /* EXACT_DISPATCH_IDS only. 1..64 distinct nonempty byte IDs as a
   * strict netstring list. The compiled rule takes a private copy. */
  sg_effect_operand_bytes_t exact_dispatch_ids;
  uint8_t exact_dispatch_count;
  /* Instead of authoring a byte-ID list, require the actual defined keys of
   * this named source-certified immutable indexed array. The independently
   * selected nonempty command field must be a whole exact element read;
   * equal values at different keys remain distinct. Invocation only, no
   * checkpoint mode or runtime array inference. Mutually exclusive with
   * exact_dispatch_ids and exact_dispatch_count. */
  sg_effect_operand_bytes_t exact_dispatch_array;
  /* LIFO_RESTORE only. Save and restore phases independently default to
   * invocation. A raw-success effect does not credit failed setup or an
   * attempted call that returned failure; the converse applies to
   * raw-failure effects. All effects remain caller-declared contracts. */
  sg_effect_protocol_phase_t restore_phase[2];
  /* SNAPSHOT_RESTORATION only: independently select the exact getter
   * invocation whose captured output is the modeled entry value and
   * that does not change it.
   * A successful capture of that output starts the snapshot. Restoration
   * ordinarily needs raw success; opt in to an invocation-time guarantee
   * only if the declared restore has that effect as soon as invoked. */
  const st_policy_t *snapshot_getter;
  /* Author guarantee for the admitted getter when its direct capture
   * starts the script in the pristine parent state. Neither an ordinary
   * command allow nor expected output bytes implies this guarantee. */
  bool snapshot_getter_returns_success;
  /* Optional closed-service inventory: all reached non-mutation,
   * non-restore commands must match this nonmutating command policy,
   * including capture producers outside the declared getter form.
   * Certified explicit Bash exit is transparent to this service state. */
  const st_policy_t *snapshot_passive;

  /* cleanup_exits selects completion observations (default all). Getter
   * observations stay required even before an unselected completion. */
  /* Optional complete invocation skeleton. The policy matches the direct
   * head followed by every literal argv field in order, omitting exactly
   * the designated whole quoted snapshot operand. Its position is one-based
   * after the head. Without this contract, the snapshot must be the sole
   * argument. Neither form proves unsupported expansions yield one field.
   * Certified local descriptor setup is separate: its failure does not
   * invoke the restore executor or clear the modeled service mutation. */
  const st_policy_t *snapshot_restore_skeleton;
  uint8_t snapshot_restore_scalar_slot;
  /* Author guarantee that a selected setter changes the modeled service
   * only on raw success, with no mutation on failure. The default treats
   * every reached invocation as a possible mutation. */
  bool snapshot_mutation_on_success;
  bool snapshot_restore_on_invocation;
  /* LIFO_RESTORE or SNAPSHOT_RESTORATION: optionally require balanced
   * state at a selected command checkpoint as well as at selected exits.
   * Snapshot restoration selects the effective command head; the
   * phase is independent of the restore itself. */
  const st_policy_t *restore_checkpoint;
  sg_effect_protocol_phase_t restore_checkpoint_phase;
  /* INVARIANT_INVOCATION_TRACE and EXACT_DISPATCH_IDS only. Select the
   * observed command phase; default is invocation. budget_exits selects
   * the completion classes (zero means all). Raw success does not count
   * setup failures or an attempted invocation that returned failure. */
  sg_effect_protocol_phase_t observation_phase;
  /* ASSIGNED_READ_RECOVERY only. Match the recovery policy on its exact
   * effective head when the declared behavior covers unresolved operands. */
  bool read_recovery_head_only;
  /* REQUIRE_FRESH_GETOPTS_BATCH only. Select the resolved command head
   * instead of requiring a resolved data argv, for example when an intact
   * quoted positional vector feeds a certified parser. Choosing getopts
   * as a head selects all its reached invocations, not a particular batch. */
  bool getopts_batch_head_only;
  /* Select the first reached matching getopts in each actual source-lowered
   * function activation, rather than treating every loop iteration as a new
   * batch. Require its incoming cursor to be at argument one, byte one.
   * Optional second COMMAND selects a companion invocation in that same
   * activation. Activations with no selected parser are outside this rule. */
  bool getopts_batch_per_activation;

  /* Select a writer-release wait by its resolved Bash head. The effect
   * checker independently requires an exact force-wait request, and
   * proves the source launch for a selective wait. */
  bool parent_writer_wait_head_only;
  /* ASSIGNED_READ_RECOVERY with read_recovery_head_only. A handler must
   * pass exactly the same assigned scalar as one whole quoted operand.
   * A passive test on that unchanged scalar may discharge its proved
   * empty lane. Opaque intervening stages cannot prove preservation. */
  bool read_recovery_preserve_scalar;
  /* Optional one-based source argv position after the direct recovery
   * head. When set, other recovery operands must be static single fields.
   * Zero retains the sole-operand contract. */
  uint8_t read_recovery_scalar_argument;
  /* ASSIGNED_READ_RECOVERY with scalar preservation. The caller excludes
   * I/O errors and interruption while a local literal source is delivered
   * to EOF, including an independently verified one-stage Bash printf input.
   * Only a proved complete frame or an exact empty EOF assignment can
   * waive the scalar recovery obligation. No pathname content is assumed. */
  bool read_recovery_assume_inline_delivery;
  /* Also require each recovery invocation to be the first consumer of an
   * eligible assigned-only raw failure. A setup failure or continuation
   * after another invocation cannot supply that failure's record. */
  bool read_recovery_require_assigned_origin;
} sg_effect_rule_t;

#define SG_EFFECT_MAX_ATTEMPTS 8u
#define SG_EFFECT_MAX_TOTAL_ATTEMPTS UINT8_MAX
#define SG_EFFECT_MAX_RULES 8192u
#define SG_EFFECT_MAX_PATH 4096u

typedef enum {
  SG_EFFECT_NOT_EVALUATED = 0,
  SG_EFFECT_NO_MATCH,
  SG_EFFECT_MATCH,   /* Proven finding, not a must-execute assertion. */
  SG_EFFECT_UNKNOWN, /* Possible; not enough information to establish it. */
} sg_effect_status_t;

typedef struct {
  sg_effect_status_t status;
  sg_verdict_t verdict; /* Meaningful only for MATCH or UNKNOWN. */
  uint64_t rule_id;     /* The contributing rule for MATCH or UNKNOWN. */
  /* Witness indices in the evaluated graph. For node predicates the owner
   * identifies the command and its edge index is UINT32_MAX. An absent
   * second clause has both second indices set to UINT32_MAX. Indices are
   * meaningful only for MATCH or UNKNOWN; source evaluation's graph is
   * internal, so its indices are diagnostic only. */
  uint32_t first_edge, second_edge;
  uint32_t first_owner, second_owner;
} sg_effect_result_t;

/* How evaluation stops early. The modes act on each subcommand's scalar
 * verdict (or on whether it matched any policy). */
typedef enum {
  SG_STOP_FIRST_FAIL = 0,
  SG_STOP_FIRST_PASS = 1, /* stops after first subcommand matching any policy */
  SG_STOP_FIRST_ALLOW = 2, /* stops after first ALLOW verdict */
  SG_STOP_FIRST_DENY = 3,  /* stops after first DENY verdict */
  /* Stops after the first subcommand whose verdict equals the outcome chosen
   * with sg_gate_set_stop_outcome() (default ALLOW). */
  SG_STOP_FIRST_OUTCOME = 4,
  SG_EVAL_ALL = 5,
} sg_stop_mode_t;

/* One output of the gate: a verdict, and the policy whose outcome produced it.
 * A gate has as many outputs as the caller declared (see sg_gate_add_output),
 * so its verdict can be one value or several dimensions. */
#define SG_MAX_OUTPUTS 8
typedef struct {
  sg_verdict_t verdict;
  /* Index of the policy that decided it (see sg_gate_policy_at), or UINT32_MAX
   * when no policy applied or the verdict is gate-produced (REJECT, a floor).
   */
  uint32_t policy;
  /* The deciding policy's user pointer (st_policy_user_data) as it was when the
   * call evaluated, so the application's own record is at hand without the gate
   * or the index; NULL when there is no deciding policy or none was set. It is
   * never interpreted by the library. */
  void *user_data;
} sg_output_t;

/* Per-subcommand result: lightweight, pointers into output buffer. */
typedef struct {
  /* True when at least one installed policy matched this subcommand. */
  bool matches;
  /* The most restrictive of `outputs`: a one-value summary. */
  sg_verdict_t verdict;
  /* The user pointer (see sg_output_t.user_data) of the policy that decided
   * `verdict`, when exactly one output is the most restrictive. If several
   * outputs tie, no single policy decided it: NULL. A gate with one output
   * always has one. The scalar is only a summary; the chain behind it is in
   * `outputs`. */
  void *deciding_user_data;
  /* One result per gate output, in the order they were declared; one for a
   * gate that declared none. See OUTPUTS AND OVERRIDES. */
  sg_output_t outputs[SG_MAX_OUTPUTS];
  uint32_t output_count;
  /* Bit i is set when the policy at index i (see sg_gate_policy_at) matched,
   * so `matches` is `matched_policies != 0`. Every installed policy is
   * evaluated: an earlier match never hides a later one, and overrides do not
   * remove a match from this mask. Indexes are stable until
   * sg_gate_remove_policy. A successful evaluation with no matches is
   * not an error. More than ST_MAX_CMD_TOKENS argv records (including the
   * command name) cause SG_ERR_PARSE. Allocation failure causes
   * SG_ERR_MEMORY. Both leave every output UNDETERMINED. */
  uint32_t matched_policies;
  /* Readable diagnostic display only. It is lossy and must never be parsed. */
  const char *display_command;
  /* Canonical argv used for policy evaluation and all programmatic handling.
   * This is authoritative. Both pointers refer into the caller buffer. */
  const char *netargv;
  size_t netargv_length;
  /* SG_EXPANSION_UNRESOLVED_* bits for this command and inherited group I/O:
   * policy may still match processed source, not fully expanded runtime values.
   * Protected semantic operands also count, independently of rendering.
   * Resolving a containing word does not resolve nested file-substitution
   * operands. Reached pathname expansions count even if the open then fails.
   */
  uint32_t unresolved_expansion_flags;
  const char *reject_reason;

  /* Direct I/O plus I/O owned by an enclosing compound group. write_count also
   * includes output-file setup that the shell performs before a later redirect
   * replaces that descriptor. These are effective evaluation context counts,
   * not claims of direct command byte-flow edges. Inherited boundary FD routes
   * are not explicit redirect effects and do not contribute to these counts. */
  uint32_t write_count;
  uint32_t read_count;
  /* Includes each distinct scalar name assigned by a bounded loop before
   * this command. External commands inherit those values for variables
   * exported on entry to the script. */
  uint32_t env_count;
  /* What Shellsplit states must hold for this command to run as analyzed,
   * passed on unchanged: the union of the edge flags
   * SHELL_DEP_EDGE_FLAG_SUBST_SHELL_WORD (a route delivers runtime-generated
   * word content directly to this command or to an enclosing compound group
   * that it may inherit; the content must be inspected in its receiving role)
   * and SHELL_DEP_EDGE_FLAG_REQUIRED, which a subcommand does not carry: see
   * sg_result_t.requirements. A dynamic FILE-name route alone selects I/O
   * topology and sets nothing. Empty when nothing is outstanding. */
  uint32_t requirements;
  /* True when any represented dynamic substitution route reaches this command
   * or an enclosing compound group. This includes FILE names supplied by
   * substitution routes, ordinary process-substitution I/O, and setup-only
   * input redirects such as `exec {fd}< <(producer)` or `< <(producer)`.
   * Output setup is source-only
   * and marks its downstream substitution consumer instead. Setup is topology
   * only: it does not by itself state a requirement or claim code execution or
   * risk. */
  bool has_dynamic_substitution_io;
  /* Structural relationships, group membership, background execution, and
   * pipeline timing belong to Shellsplit's dependency graph, not this policy
   * result. Applications needing topology use Shellsplit directly. */
} sg_subcommand_result_t;

/* Outcome of the deferred anomaly-model update for one completed evaluation.
 * SG_OK describes evaluation and policy handling; inspect this field when a
 * caller needs to know whether the evaluated sample actually entered the
 * anomaly model. Resource failures intentionally remain non-fatal to normal
 * gate evaluation, but are observable here. */
typedef enum {
  SG_ANOMALY_UPDATE_NOT_ATTEMPTED = 0,
  SG_ANOMALY_UPDATE_APPLIED,
  SG_ANOMALY_UPDATE_SKIPPED_DETECTED,
  SG_ANOMALY_UPDATE_SKIPPED_VERDICT,
  SG_ANOMALY_UPDATE_REJECTED_LIMIT,
  SG_ANOMALY_UPDATE_FAILED_MEMORY,
  SG_ANOMALY_UPDATE_FAILED_FORMAT,
} sg_anomaly_update_t;

/* Top-level evaluation result: metadata + pointer array into buffer.
 */
typedef struct {
  /* The most restrictive of `outputs`: a one-value summary. */
  sg_verdict_t verdict;
  /* The user pointer (see sg_output_t.user_data) of the policy that decided
   * `verdict`, when exactly one output is the most restrictive. If several
   * outputs tie, no single policy decided it: NULL. A gate with one output
   * always has one. The scalar is only a summary; the chain behind it is in
   * `outputs`. */
  void *deciding_user_data;
  /* One result per gate output, in the order they were declared (one for a
   * gate that declared none). Each is the most restrictive of that output over
   * the subcommands, floored by the graph-wide effect outcome if present. */
  sg_output_t outputs[SG_MAX_OUTPUTS];
  uint32_t output_count;
  const char *deny_reason;

  /* For bounded loops, each reached command occurrence has its own policy
   * result in execution order. This includes every evaluated while, until,
   * if or elif guard command, even the one that ends a loop, and each
   * reached break or continue. Allowing a body command such as echo does
   * not authorize break. These occurrences also form anomaly stages.
   * Skipped commands contribute no rows or stages. An explicitly empty
   * for list contributes none. */
  sg_subcommand_result_t subcommands[SG_MAX_SUBCOMMAND_RESULTS];
  uint32_t subcommand_count;

  const char *suggestions[2];
  uint32_t suggestion_count;

  const char *deny_suggestions[2];
  uint32_t deny_suggestion_count;

  uint32_t attention_index;
  bool truncated;
  bool subcommand_truncated;
  /* True when the configured stop mode deliberately left parsed
   * subcommands unevaluated. The argv contribution then describes only the
   * evaluated prefix, but an effect floor still covers the full graph. This
   * is distinct from capacity or output truncation. */
  bool short_circuited;

  /* What Shellsplit states must hold for the input to run as analyzed, passed
   * on unchanged from the dependency graph and not recomputed here: the union
   * over all its edges of SHELL_DEP_EDGE_FLAG_SUBST_SHELL_WORD (runtime-
   * generated word content, to be inspected in its receiving role) and
   * SHELL_DEP_EDGE_FLAG_REQUIRED (a redirection open that must succeed, which
   * the application checks or provides before running). It covers edges whose
   * endpoints were not retained in the bounded result prefix. The routes and
   * edges behind each flag are in Shellsplit's graph; applications read them
   * there. Empty when nothing is outstanding. A verdict holds only while these
   * are satisfied: the gate never folds them into it. */
  uint32_t requirements;
  /* True when any represented dynamic substitution I/O path exists, including
   * FILE names supplied by substitution routes and process-substitution
   * descriptor setup/routes whose endpoint was not retained in the bounded
   * result prefix. A FILE name that is only an unresolved parameter sets
   * `unresolved_expansion_flags`, not this flag. This is not a risk
   * classification. */
  bool has_dynamic_substitution_io;
  /* Aggregate unresolved argv/path/conditional/arithmetic information over the
   * retained constructed graph, including group-owned I/O and commands omitted
   * by policy early-stop or output truncation, including nested pathname
   * expansions whose final I/O edge disappeared after a failed open.
   * Independent of rendering. A truncated graph covers only retained metadata;
   * failures before graph construction completes do not provide complete
   * expansion information. */
  uint32_t unresolved_expansion_flags;

  /* Anomaly detection */
  /*
   * anomaly_score: bits per anomaly stage (higher = more anomalous).
   *                 Stages include supported nested command, backtick,
   *                 process, and heredoc-body substitutions in Shellsplit's
   *                 deterministic child-before-parent analysis order.
   * Unresolved conditional arithmetic can be scored as a lexical stage
   *                 sequence; it blocks policy allowance and model/history
   *                 updates until resolved.
   *                 This is distinct from subcommand_count, which
   *                 describes policy-evaluable graph commands. A redirect-only
   *                 simple command is one anomaly stage even though it has no
   *                 policy-evaluable argv; a structural empty Bash `time`
   *                 pipeline is also one anomaly stage, without implying I/O.
   *                 0.0 for sequences with fewer than
   *                 three stages.
   *                 INFINITY if model cannot score (e.g., empty model).
   *
   * anomaly_detected: true if anomaly_score is finite and above threshold.
   *                    Always false for sequences with < 3 stages.
   *
   * anomaly_score_raw:  score from the raw command-name model (bits/stage).
   * anomaly_score_type: score from the type-sequence model (bits/stage).
   *                      0.0 if the type model is disabled, or if either the
   *                      raw or type sequence has < 3 aligned entries.
   */
  bool anomaly_detected;
  double anomaly_score;
  double anomaly_score_raw;
  double anomaly_score_type;
  /* See sg_anomaly_update_t. Defaults to NOT_ATTEMPTED when anomaly learning
   * is disabled, no canonical stages exist, or evaluation did not complete. */
  sg_anomaly_update_t anomaly_update;
  /* The shared source-size work allowance was exhausted. The verdict is
   * UNDETERMINED and the API returns SG_ERR_TRUNC. */
  bool work_limit_exceeded;
  /* Graph-wide effect finding, independent of the argv stop mode. A
   * contributing effect floors every gate output and never grants allowance. */
  sg_effect_result_t effect;
} sg_result_t;

typedef enum {
  SG_DECIDING_POLICY_NONE = 0,
  SG_DECIDING_POLICY_COMMAND,
  SG_DECIDING_POLICY_EFFECT,
} sg_deciding_policy_kind_t;

typedef struct {
  sg_deciding_policy_kind_t kind;
  union {
    uint32_t command_policy_index; /* Gate index at evaluation time. */
    uint64_t effect_rule_id; /* Caller-supplied rule ID, including zero. */
  };
} sg_deciding_policy_t;

/* One policy that contributed the returned scalar verdict, not a tracing
 * facility or a complete explanation. Supply a result initialized by
 * sg_gate_evaluate. In a tie, prefer the first command-policy output at the
 * returned verdict, otherwise use the matching-strength effect rule. An UNKNOWN
 * effect that actually supplied the configured restriction can contribute;
 * consult result->effect.status before describing it as a proven match.
 * NONE means no policy produced the verdict (e.g. a parser rejection or
 * an unmatched command). Indices refer to the unchanged gate configuration
 * used for evaluation; removal can renumber command policies. With
 * short_circuited set, command-policy evidence covers only the evaluated
 * prefix. No reevaluation,
 * allocation, or change to the legacy deciding_user_data tie behavior. */
sg_deciding_policy_t sg_result_deciding_policy(const sg_result_t *result)
    SHELL_NONNULL(1);

typedef struct sg_gate sg_gate_t;

/* Replace the gate's effect-rule set. Installation validates and compiles the
 * supplied records in memory before replacing the old plan. A zero count
 * clears the set (rules may then be NULL). Rule IDs must be unique. At most
 * SG_EFFECT_MAX_RULES records; path spans have at most SG_EFFECT_MAX_PATH
 * bytes, must be absolute normalized lexical identities, and are copied.
 * The referenced command policies are borrowed: keep them stable and alive
 * until all borrowing plans and evaluations finish. Do not lend a policy
 * owned by a gate operation that can free or replace it. Gate configuration
 * and evaluation require the same external serialization as other gate APIs.
 * On error the installed plan is unchanged. */
sg_error_t sg_gate_set_effect_rules(sg_gate_t *gate,
                                    const sg_effect_rule_t *rules, size_t count)
    SHELL_NONNULL(1);

/* Evaluate only the installed effect plan, without reparsing or changing
 * anomaly state. The caller supplies the original, unmodified graph and its
 * analysis status; a non-OK analysis or truncated graph contributes no
 * evaluated result and returns a gate error. Keep source/workspace borrows
 * live through this call. For graph requirements read the supplied graph
 * separately. For graphs with function definitions, effect selectors
 * use exact and abstract arguments from the semantic journal. Other graphs
 * expose only static retained tokens to command selectors.
 * Output must not overlap graph storage. Exceeding the
 * reference plan's 2^22 graph-candidate visit limit returns SG_ERR_TRUNC, not
 * NO_MATCH.
 */
sg_error_t sg_gate_evaluate_effects(const sg_gate_t *gate,
                                    const shell_dep_graph_t *graph,
                                    shell_dep_error_t analysis_status,
                                    sg_effect_result_t *out)
    SHELL_NONNULL(1, 2, 4);

enum {
  SG_EXPANSION_UNRESOLVED_ARGV = 1u << 0,
  SG_EXPANSION_UNRESOLVED_PATH = 1u << 1,
  /* An expanded conditional string remains unresolved, independently of argv.
   */
  SG_EXPANSION_UNRESOLVED_CONDITION = 1u << 2,
  /* Numeric conditional contents may introduce unmodeled arithmetic effects.
   * This blocks ALLOW until a pure dependency-resolved value is supplied. */
  SG_EXPANSION_UNRESOLVED_ARITHMETIC = 1u << 3,
  /* The case selector remains unresolved even if it has no body commands. */
  SG_EXPANSION_UNRESOLVED_CASE = 1u << 4,
  /* Several arms or the no-match continuation may be selected. */
  SG_EXPANSION_CASE_SELECTION_APPROXIMATE = 1u << 5,
  /* Case completion lost directory or route-correlation precision. */
  SG_EXPANSION_CASE_JOIN_IMPRECISE = 1u << 6,
};

/* --- LIFECYCLE --- */

sg_gate_t *sg_gate_new(void);
void sg_gate_free(sg_gate_t *gate);

/* Create a gate with supplied allow/deny policies instead of empty policies.
 * Owned inputs are distinct, exclusively caller-owned objects. Ownership
 * transfers only on success; on allocation failure the caller still owns both.
 * Borrowed inputs remain owned by the application (or another gate), which
 * must keep them alive until all borrowing gates detach and readers finish.
 * Installed policies are logically immutable: do not mutate, load, compact,
 * clear or free them. Evaluation can warm caches and update statistics.
 * Policies need not share a context; each policy retains its own context. */
sg_gate_t *sg_gate_new_with_policies_owned(st_policy_t *allow,
                                           st_policy_t *deny)
    SHELL_NONNULL(1, 2);
sg_gate_t *sg_gate_new_with_policies_borrowed(const st_policy_t *allow,
                                              const st_policy_t *deny)
    SHELL_NONNULL(1, 2);

/* Replace one policy without allocating or copying its rules. Owned setters
 * transfer exclusive ownership of a caller-owned replacement to this gate;
 * the replacement must not have another owner. Existing borrowed views do
 * not prevent ownership transfer, provided their lifetime remains valid.
 * Borrowed setters retain only a logical read-only view of a policy owned by
 * the application or another gate. That owner must keep the policy alive
 * until all borrowers detach and all readers and borrowed views finish.
 * The retired policy is freed only if this gate owned it. Neither kind of
 * replacement may alias an owned policy destroyed by this operation. Before
 * destroying the retired policy, detach every gate borrowing it and finish
 * its readers and borrowed views.
 * Serialize replacement/destruction against evaluation of this gate. Build
 * replacements with Shelltype before installation, never through these views.
 * These caller lifetime/ownership requirements are not checked at runtime. */
void sg_gate_set_allow_policy_owned(sg_gate_t *gate, st_policy_t *policy)
    SHELL_NONNULL(1, 2);
void sg_gate_set_deny_policy_owned(sg_gate_t *gate, st_policy_t *policy)
    SHELL_NONNULL(1, 2);
void sg_gate_set_allow_policy_borrowed(sg_gate_t *gate,
                                       const st_policy_t *policy)
    SHELL_NONNULL(1, 2);
void sg_gate_set_deny_policy_borrowed(sg_gate_t *gate,
                                      const st_policy_t *policy)
    SHELL_NONNULL(1, 2);

/* Borrow the installed logical read-only policy. Never mutate or free it.
 * Its gate association expires at replacement or gate destruction; an owned
 * retired policy is destroyed then. Shared policy statistics are aggregate,
 * not per gate. Use Shelltype directly for evaluation, inspection and save. */
const st_policy_t *sg_gate_allow_policy_borrowed(const sg_gate_t *gate)
    SHELL_NONNULL(1);
const st_policy_t *sg_gate_deny_policy_borrowed(const sg_gate_t *gate)
    SHELL_NONNULL(1);

/* --- POLICY LIST --- */

/* A gate holds an ordered list of policies, each installed with an outcome.
 * Index 0 is the allow policy and index 1 the deny policy: they always exist,
 * carry outcomes ALLOW and DENY, and are the ones replaced by the setters
 * above. Policies added below follow from index 2 in installation order.
 * Every policy is evaluated against every subcommand. Suggestions come from
 * indexes 0 and 1 only. A policy may be installed in several gates by
 * borrowing it, and the same policy may appear more than once.
 *
 * Ownership and lifetime follow the rules above: an owned policy is
 * exclusively the gate's and is freed with it or on removal; a borrowed one
 * must outlive every gate and reader that uses it and is never mutated while
 * installed. Neither is checked at runtime.
 *
 * outcome must be one of ALLOW, AUDIT, DISCOURAGE, REVIEW, NEEDS_REASON,
 * DENY, DENY_ESCALATE; any other value is SG_ERR_INVALID. A gate holds at
 * most SG_MAX_POLICIES; adding beyond that is SG_ERR_INVALID. On any error the
 * gate is unchanged and the caller still owns an owned policy. */
#define SG_MAX_POLICIES 16

sg_error_t sg_gate_add_policy_owned(sg_gate_t *gate, st_policy_t *policy,
                                    sg_verdict_t outcome) SHELL_NONNULL(1, 2);
sg_error_t sg_gate_add_policy_borrowed(sg_gate_t *gate,
                                       const st_policy_t *policy,
                                       sg_verdict_t outcome)
    SHELL_NONNULL(1, 2);

/* Remove the policy at index, which must satisfy 2 <= index < count: the allow
 * and deny policies are replaced, not removed. Later policies move down one
 * index, so matched_policies bits of earlier results no longer name them.
 * An owned policy is freed. Serialize against evaluation of this gate. */
void sg_gate_remove_policy(sg_gate_t *gate, uint32_t index) SHELL_NONNULL(1);

uint32_t sg_gate_policy_count(const sg_gate_t *gate) SHELL_NONNULL(1);

/* The installed policy at index, which must be < sg_gate_policy_count(). Never
 * mutate or free it. `outcome` is optional and receives the installed outcome.
 * The policy's user pointer (st_policy_user_data) is the application's link
 * from a matched index to its own data. */
const st_policy_t *sg_gate_policy_at(const sg_gate_t *gate, uint32_t index,
                                     sg_verdict_t *outcome) SHELL_NONNULL(1);

/* --- OUTPUTS AND OVERRIDES ---
 *
 * The caller chooses what a gate answers. Each declared output is one result
 * per subcommand, so a gate can give one verdict or a vector of them, one per
 * dimension.
 *
 * A relation "a overrides b" is its own object: a stands in front of b. It
 * connects two installed policies and is added with one call; the same two
 * policies may be related again by another relation. An output is rooted at a
 * policy and names the relations that make up its chain, so the same policies
 * can appear in many outputs with different continuations, and a relation can
 * be shared by several outputs.
 *
 * An output is its root's outcome when the root matched. When the root did not
 * match, it cannot override anything, and the output is what the policies it
 * stands in front of deliver: the output's relations from that policy are
 * tried in the order they were created, depth first, and the first policy that
 * matched decides. A chain a->b->c therefore reads as "first matching of a, b,
 * c". When nothing along the relations matched, the output is UNDETERMINED.
 * Each policy is visited once per output, so a cycle is harmless: with
 * relations a->b and b->a, an output rooted at a is a overriding b and one
 * rooted at b is b overriding a, two results.
 *
 * Relations matter only to the outputs that name them. A gate that declares no
 * outputs has one output, the most restrictive of all matches.
 * `result.verdict` and `subcommand.verdict` project the vector down to a scalar
 * as the most restrictive output; callers that use several dimensions read
 * `outputs`.
 *
 * The library cannot check that an overrider is really more specific than
 * what it overrides: one that is too broad lets its outcome replace a stricter
 * one.
 *
 * Policy and relation indexes are positions in their lists. Removing a policy
 * removes the relations that name it, drops the outputs rooted at it, and
 * renumbers the rest. */
#define SG_MAX_RELATIONS 64

/* Add the relation "the policy at `overrider` overrides the policy at
 * `overridden`" and store its id in `relation`. Returns SG_ERR_INVALID,
 * changing nothing, if either is not an installed policy, they are the same, or
 * SG_MAX_RELATIONS relations exist. */
sg_error_t sg_gate_add_override(sg_gate_t *gate, uint32_t overrider,
                                uint32_t overridden, uint32_t *relation)
    SHELL_NONNULL(1, 4);

/* The relation with id `relation`, which must be below
 * sg_gate_relation_count(). */
uint32_t sg_gate_relation_count(const sg_gate_t *gate) SHELL_NONNULL(1);
void sg_gate_relation_at(const sg_gate_t *gate, uint32_t relation,
                         uint32_t *overrider, uint32_t *overridden)
    SHELL_NONNULL(1, 3, 4);

/* Declare an output rooted at the policy at `root`, after the ones already
 * declared, that follows the `relation_count` relations whose ids are listed in
 * `relations`; `relations` may be NULL when the count is 0. The same root may
 * appear in several outputs. At most SG_MAX_OUTPUTS. Returns SG_ERR_INVALID,
 * changing nothing, for a root that is not installed, an id that is not a
 * relation, or when the outputs are full. */
sg_error_t sg_gate_add_output(sg_gate_t *gate, uint32_t root,
                              const uint32_t *relations,
                              uint32_t relation_count) SHELL_NONNULL(1);

/* The number of declared outputs, 0 for the implicit single output. */
uint32_t sg_gate_output_count(const sg_gate_t *gate) SHELL_NONNULL(1);

/* Remove every declared output, or every relation (which empties the relation
 * lists of the outputs). */
void sg_gate_clear_outputs(sg_gate_t *gate) SHELL_NONNULL(1);
void sg_gate_clear_overrides(sg_gate_t *gate) SHELL_NONNULL(1);

/* --- ANOMALY DETECTION CONFIGURATION --- */

/*
 * Enable statistical anomaly detection on the gate.
 *
 * Creates paired empty anomaly models using `config`. A NULL config selects
 * sg_anomaly_config_default(). Scores are stored in sg_result_t by
 * sg_gate_evaluate. Successful replacement clears calibration observations;
 * the configured adaptive window and k-factor are retained. The fixed
 * threshold is used during adaptive warm-up, in the current score units
 * (bits/stage for weighted scoring, log-odds for ready Bayesian scoring).
 * Returns SG_ERR_INVALID for an invalid threshold or
 * explicit config, and SG_ERR_MEMORY on allocation failure.
 */
sg_error_t sg_gate_enable_anomaly(sg_gate_t *gate, double threshold,
                                  const sg_anomaly_config_t *config)
    SHELL_NONNULL(1);

/* Disable anomaly detection.  Frees the model. */
void sg_gate_disable_anomaly(sg_gate_t *gate) SHELL_NONNULL(1);

/*
 * Set update mode for anomaly learning.
 *
 * If `update_only_on_allow` is true, the model is only updated when
 * the overall verdict is SG_VERDICT_ALLOW and the result states no
 * `requirements`: a command with something still to inspect or provide is not
 * yet approved (not on deny/reject, nor on a pending requirement).
 * Default: false (model is updated on every sg_gate_evaluate call
 * regardless of verdict, as long as anomaly_detected is false).
 */
sg_error_t sg_gate_set_anomaly_update_mode(sg_gate_t *gate,
                                           bool update_only_on_allow)
    SHELL_NONNULL(1);

/*
 * Set whether to skip learning from anomalous stages.
 * If `skip` is true, the model is NOT updated when
 * `anomaly_detected` is true (score exceeds threshold), even if
 * the verdict is ALLOW.  This prevents poisoning the model with
 * suspicious stages.
 * Default: true (skip anomalous stages).
 */
sg_error_t sg_gate_set_anomaly_skip_on_detected(sg_gate_t *gate, bool skip)
    SHELL_NONNULL(1);

/*
 * Set weights for hybrid anomaly scoring.
 *
 * In weighted mode, including Bayesian warm-up, the combined score is:
 *   combined = weight_raw * score_raw + weight_type * score_type
 *
 * Weights must be finite, non-negative, and sum to 1.0.
 * Default: weight_raw=0.5, weight_type=0.5.
 *
 * To disable the type model, set weight_type=0.0 and weight_raw=1.0.
 * To use only the type model, set weight_raw=0.0 and weight_type=1.0.
 * Ready Bayesian scoring always combines both component log-odds and does
 * not use these weights. Changing weights resets adaptive observations only
 * when weighted scoring is currently effective; identical weights are a
 * no-op. Component distributions and model learning are preserved.
 */
sg_error_t sg_gate_set_anomaly_weights(sg_gate_t *gate, double weight_raw,
                                       double weight_type) SHELL_NONNULL(1);

/* Combination mode for raw and type anomaly scores.
 *
 * SG_ANOMALY_COMBINE_WEIGHTED (default):
 *   combined = w_raw * score_raw + w_type * score_type
 *   Scores in bits/stage; threshold is compared directly.
 *
 * SG_ANOMALY_COMBINE_BAYESIAN:
 *   Each model's score is converted to a log-odds ratio using an empirical
 *   CDF built from observed normal scores, then combined by summation in
 *   log-odds space. Higher combined values are more anomalous. Falls back to
 *   WEIGHTED until enough normal scores have been observed
 *   (the current adaptive window size, or 128 if adaptive is off).
 *   Readiness follows current settings, independent of setter order. The
 *   transition to ready Bayesian scoring clears the weighted adaptive window;
 *   log-odds calibration starts on the next successfully evaluated sample.
 */
typedef enum {
  SG_ANOMALY_COMBINE_WEIGHTED = 0,
  SG_ANOMALY_COMBINE_BAYESIAN = 1
} sg_anomaly_combine_mode_t;

/* Read-only result from scoring paired canonical anomaly sequences. */
typedef struct {
  double combined_score;
  double raw_score;
  double type_score;
  bool detected;
  size_t stage_count;
} sg_anomaly_sequence_score_t;

/* Set the score combination method. Default: WEIGHTED. Switching between
 * effective weighted and ready Bayesian scoring clears adaptive observations
 * and restarts fixed-threshold warm-up. Existing component distributions are
 * retained. Selecting the same effective regime does not reset calibration.
 * Allocation failure preserves the previous mode and all observations.
 * The gate pointer is required. */
sg_error_t sg_gate_set_anomaly_combine_mode(sg_gate_t *gate,
                                            sg_anomaly_combine_mode_t mode)
    SHELL_NONNULL(1);

/* Score matching outer netstring sequences using the gate's configured raw
 * and type models. This does not update either model, adaptive thresholds,
 * Bayesian histograms, or caches. Both sequences must be canonical and have
 * the same number of execution-stage records. */
sg_error_t sg_gate_score_anomaly_netseq(
    const sg_gate_t *gate, const char *raw_netseq, size_t raw_length,
    const char *type_netseq, size_t type_length,
    sg_anomaly_sequence_score_t *out) SHELL_NONNULL(1, 2, 4, 6);

/*
 * Enable or disable adaptive threshold mode.
 *
 * When adaptive=true:
 *   - A rolling window of `window_size` scores from non-anomalous stages
 *     is maintained.
 *   - The threshold is computed as mean + k * stddev of the window.
 *   - Until the window is full, the fixed threshold (from
 * sg_gate_enable_anomaly) is used as fallback.
 *   - Every successful enable/resize starts a fresh window. Bayesian
 *     component distributions are retained, and their readiness immediately
 *     uses the new window size.
 *
 * When adaptive=false:
 *   - Reverts to the fixed threshold.
 *   - Frees the window buffer.
 *   - Bayesian warm-up requires 128 normal observations, regardless of the
 *     previous adaptive window size.
 *
 * Returns SG_ERR_INVALID if adaptive=true and
 * window_size==0. Returns SG_ERR_MEMORY if buffer allocation fails, preserving
 * the previous window, readiness and observations.
 */
sg_error_t sg_gate_set_anomaly_adaptive(sg_gate_t *gate, bool adaptive,
                                        size_t window_size) SHELL_NONNULL(1);

/*
 * Set the k multiplier for the adaptive threshold (default 3.0).
 * Threshold = mean + k * stddev.
 *
 * Only meaningful when adaptive threshold is enabled.
 * Returns SG_ERR_INVALID if k is not finite or k < 0.
 */
sg_error_t sg_gate_set_anomaly_k_factor(sg_gate_t *gate, double k)
    SHELL_NONNULL(1);

/*
 * Set the type sequence cache size (default 0 = disabled).
 *
 * When cache_size > 0, an LRU cache stores type sequences for recently
 * evaluated command sources, avoiding recomputation by the paired anomaly
 * builder on repeated sources. The cache evicts the least-recently-used entry
 * when full.
 *
 * Call before or after sg_gate_enable_anomaly. Setting cache_size=0
 * frees the cache.
 *
 * Returns SG_ERR_INVALID if cache_size > 8192.
 * Returns SG_ERR_MEMORY if allocation fails.
 */
sg_error_t sg_gate_set_anomaly_cache_size(sg_gate_t *gate, size_t cache_size)
    SHELL_NONNULL(1);

/*
 * Atomically save the raw and type anomaly models as one versioned bundle.
 * The v2 bundle is intentionally not compatible with standalone sg_anomaly
 * files or the former `{path}_type` sidecar convention.
 * Existing regular files retain their mode; symlinks are replaced rather than
 * followed, and other file types are rejected. Failures before replacement
 * preserve the destination. A parent-directory synchronization failure can
 * report an error after the complete bundle is installed.
 * Filesystem-valid basenames need no extra room for a temporary suffix.
 * The complete save pathname, including NUL, must fit PATH_MAX; longer
 * spellings return SG_ERR_IO with errno ENAMETOOLONG before creating a file.
 * Permission and special mode bits are applied after serialization, subject
 * to OS permission rules; ownership is not copied. Temporary files remain
 * private until then.
 * Concurrent saves to the same path require external synchronization.
 */
sg_error_t sg_gate_save_anomaly_model(const sg_gate_t *gate, const char *path)
    SHELL_NONNULL(1, 2);

/*
 * Transactionally load both anomaly models from a gate bundle. Existing
 * models, calibration, and type-sequence cache are preserved on every failure.
 * The payload is read once into staging streams; its framing and checksum are
 * verified before either model is parsed or published. The checksum covers
 * exactly the staged bytes, not a separate read of a potentially changing file.
 * In-place changes may be rejected or leave an already-staged valid snapshot;
 * loading does not synchronize concurrent writers.
 * Successful loading clears adaptive observations, Bayesian component
 * distributions, and type-sequence cache entries; reusable storage and all
 * configured options are retained. Fixed-threshold warm-up
 * resumes for the loaded models. Returns SG_ERR_PARSE for malformed
 * or incompatible bundles, SG_ERR_MEMORY for allocation failure, and
 * SG_ERR_IO for filesystem failure.
 */
sg_error_t sg_gate_load_anomaly_model(sg_gate_t *gate, const char *path)
    SHELL_NONNULL(1, 2);

/*
 * Returns true if an anomaly model has had an allocation failure. This is a
 * sticky diagnostic; a failed, rolled-back update does not disable future
 * learning. Inspect sg_result_t.anomaly_update for the current evaluation.
 */
bool sg_gate_anomaly_had_error(const sg_gate_t *gate) SHELL_NONNULL(1);

/* Borrow the component models for direct read-only anomaly API operations.
 * NULL means disabled. Never mutate or free these models. Successful enable,
 * load, disable or gate destruction invalidates the handles; failed replacement
 * preserves them. Evaluation may learn in place. Serialize access against gate
 * evaluation, model replacement and destruction. */
const sg_anomaly_model_t *
sg_gate_anomaly_raw_model_borrowed(const sg_gate_t *gate) SHELL_NONNULL(1);
const sg_anomaly_model_t *
sg_gate_anomaly_type_model_borrowed(const sg_gate_t *gate) SHELL_NONNULL(1);

/* --- CONFIGURATION --- */

/*
 * Strict mode (enabled by default): the parser rejects malformed syntax,
 * including unclosed quotes and parameter expansions, and prohibited source
 * bytes. Comments, ordinary word literals and heredoc data admit high bytes
 * under scoped rules; executable children establish independent word contexts.
 * Arithmetic and selectors retain restricted code bytes. The executor fixes
 * LC_ALL to C/POSIX or UTF-8 as specified in the startup contract.
 * Literal NUL, DEL, and prohibited control bytes remain invalid.
 *
 * This is always enabled for security hardening.  Permissive mode
 * (strict_mode=false) is not exposed publicly.
 * `sg_gate_set_cwd()` returns SG_ERR_TRUNC and preserves the previous value
 * when `cwd` does not fit the gate's fixed storage.
 */

sg_error_t sg_gate_set_cwd(sg_gate_t *gate, const char *cwd)
    SHELL_NONNULL(1, 2);
/* For raw source evaluation, borrow the caller's enforced entry bounds.
 * Keep the snapshot immutable and alive until detached or the gate is
 * freed and all borrowed evaluations have finished. NULL detaches it.
 * Configuration changes require the same caller synchronization as other
 * gate settings. This does not set OS limits, and does not replace the
 * assumptions retained in a graph supplied to sg_gate_evaluate_effects. */
void sg_gate_set_entry_resource_limits(
    sg_gate_t *gate, const shell_dep_entry_resource_limits_t *entry)
    SHELL_NONNULL(1);
/* For raw source only, copy the exact caller-enforced umask plus one
 * (0000..0777), or zero to clear the assumption. Out-of-range values are
 * rejected without changing configuration. Does not call umask(2), or
 * replace the assumption retained by a supplied dependency graph. */
sg_error_t sg_gate_set_entry_umask(sg_gate_t *gate, uint16_t encoded_umask)
    SHELL_NONNULL(1);
/* For raw source only, copy caller-enforced SHELL_EDITOR_* enable and
 * disable lanes. Zero clears them. Conflicting or undefined lanes are
 * rejected without changing configuration. Does not change shell state
 * or override entry assumptions in a caller-supplied graph. */
sg_error_t sg_gate_set_entry_editor_options(sg_gate_t *gate, uint8_t lanes)
    SHELL_NONNULL(1);
/* Raw-source evaluation only: apply the fixed-errexit graph projection
 * when the caller enforces that Bash setting for the entire execution.
 * Does not enable Bash options or overwrite an unchanged supplied graph. */
void sg_gate_set_entry_fixed_errexit(sg_gate_t *gate, bool enabled)
    SHELL_NONNULL(1);
/* Raw-source evaluation only: the caller enforces disabled job control
 * throughout execution. Ordinary waits then qualify as termination waits.
 * Does not change Bash settings or override a caller-supplied graph. */
void sg_gate_set_entry_fixed_no_monitor(sg_gate_t *gate, bool enabled)
    SHELL_NONNULL(1);

/* Caller asserts localvar_inherit is disabled throughout. Does not
 * authorize shell option mutations or infer variable attributes. */
void sg_gate_set_entry_fixed_no_localvar_inherit(sg_gate_t *gate, bool enabled)
    SHELL_NONNULL(1);
/* Raw-source evaluation only: caller establishes a fresh Bash option parser
 * cursor (OPTIND=1 with no hidden partial-cluster progress) at script entry.
 * Does not perform a reset or overwrite an independently supplied graph. */
void sg_gate_set_entry_fresh_getopts_cursor(sg_gate_t *gate, bool enabled)
    SHELL_NONNULL(1);
/* Raw-source evaluation only: executor attests a mutable ordinary indexed
 * target for the source's first literal array assignment. No array contents
 * are assumed and no caller variable is mutated by this setter. */
void sg_gate_set_entry_plain_indexed_array_target(sg_gate_t *gate, bool enabled)
    SHELL_NONNULL(1);
/* Opt into borrowing exact reached operand observations from a completed
 * SAIR root loop in graph-only effect queries. Default off preserves the
 * historical graph-only boundary. Does not create observations or imply
 * arbitrary expansion, execution or provenance coverage. */
void sg_gate_set_retain_sair_arguments(sg_gate_t *gate, bool enabled)
    SHELL_NONNULL(1);
/* Raw-source evaluation only: certify an executor-enforced LC_ALL character
 * mode. EITHER clears the premise. Does not change Bash or host locale and
 * never overrides the mode of a supplied dependency graph. */
sg_error_t sg_gate_set_entry_character_mode(
    sg_gate_t *gate, shell_dep_entry_character_mode_t mode) SHELL_NONNULL(1);
sg_error_t sg_gate_set_reject_mask(sg_gate_t *gate, uint32_t mask)
    SHELL_NONNULL(1);
sg_error_t sg_gate_set_stop_mode(sg_gate_t *gate, sg_stop_mode_t mode)
    SHELL_NONNULL(1);
/* The outcome SG_STOP_FIRST_OUTCOME stops on; a policy outcome as above, else
 * SG_ERR_INVALID and no change. */
sg_error_t sg_gate_set_stop_outcome(sg_gate_t *gate, sg_verdict_t outcome)
    SHELL_NONNULL(1);
sg_error_t sg_gate_set_suggestions(sg_gate_t *gate, bool enabled)
    SHELL_NONNULL(1);

/* Uses Shellsplit's public resolution contract. NULL fn disables resolution;
 * user_ctx is optional application state. Returned payloads must stay immutable
 * until sg_gate_evaluate() returns; its private graph does not escape that
 * call. Results are reused for graph construction and policy evaluation, with
 * at most one query per eligible word. Resolution never discharges SUBST
 * inspection. */
sg_error_t sg_gate_set_expand_word_netargv(sg_gate_t *gate,
                                           shell_expand_word_netargv_fn fn,
                                           void *user_ctx) SHELL_NONNULL(1);

/* --- EVALUATION --- */

/*
 * Evaluate a raw command string against the loaded policy.
 *
 * `cmd` / `cmd_len` : raw command bytes to evaluate. They need not be
 *   null-terminated, but embedded NUL bytes are rejected.
 *
 * `buf` / `buf_size` : caller-owned evaluation buffer. Evaluations that reach
 *   dependency-graph construction reserve a private aligned tail as bounded
 *   workspace, and their result strings (command texts, reject reasons, and
 *   suggestions) are packed into the remaining prefix. Parse errors,
 *   unsupported-feature rejections, and workspace-unavailable diagnostics
 *   occur before that reservation and may use the complete buffer. No result
 *   pointer refers to private workspace when it is reserved. Resolved paths
 *   may extend private scratch/identity storage into the prefix before result
 *   rendering; a larger buffer supplies both that storage and result space.
 *   `buf` must remain valid while reading `sg_result_t` string fields. Use
 *   sg_gate_evaluate_size_hint() for ordinary successful evaluations. `cmd`,
 *   `buf`, and `out` must occupy non-overlapping storage: command bytes are
 *   borrowed during rendering, `buf` is writable result/workspace storage,
 *   and `out` is writable metadata. This non-overlap requirement is a caller
 *   precondition and is not checked at runtime.
 *
 * Evaluation models the documented Bash subset and clean noninteractive
 * startup state in shell_depgraph.h and the Shellsplit README; it is not an
 * executor-neutral shell interpretation. Execution must honor that contract,
 * including privileged Bash startup with POSIXLY_CORRECT absent,
 * BASH_COMPAT/BASH_XTRACEFD cleared, all three variables then made readonly,
 * LC_ALL fixed to C/POSIX or UTF-8 and made readonly, and no
 * imported/shadowing functions, startup aliases or traps.
 * The library does not execute commands or choose the application's executor.
 * A result with a nonzero `requirements` carries what Shellsplit says must
 * hold: the caller must satisfy each, such as the dynamic-content inspection
 * of a substitution, before execution under that same model. An allowing
 * verdict is not authorization of runtime-generated content or of an open that
 * has yet to succeed.
 *
 * A syntactically valid redirect-only command, such as `>output`, has no argv
 * and therefore cannot be evaluated by the argv policy model. It returns
 * `SG_OK` with `SG_VERDICT_UNDETERMINED` and a diagnostic `deny_reason`; it
 * never inherits authorization from an adjacent command.
 *
 * Valid blank source (whitespace, comments, escaped line endings; zero-length
 * input is SG_ERR_INVALID) has no command to evaluate. It returns SG_BLANK with
 * no subcommands and the vacuous verdict SG_VERDICT_ALLOW, so a caller that
 * reads only the verdict is unaffected, while one that authorizes execution on
 * SG_OK sees the distinct status.
 *
 * Returns SG_OK on success, SG_ERR_PARSE for malformed input or a policy
 * argv exceeding ST_MAX_CMD_TOKENS after expansion, SG_ERR_EXPAND
 * when an expansion callback fails or returns malformed canonical data,
 * SG_ERR_MEMORY if the evaluation buffer cannot also hold the bounded
 * depgraph workspace or resolved-path analysis storage, or SG_ERR_TRUNC
 * if the output buffer, subcommand array, parser or dependency graph
 * runs out of space. Partial results remain valid. Parser exhaustion sets
 * `subcommand_truncated` with an UNDETERMINED verdict. If no range was
 * qualified, the result has no subcommands. Otherwise it contains the
 * retained prefix with partial, UNDETERMINED rows.
 * Returns SG_ERR_UNMODELED, with verdict
 * SG_VERDICT_REJECT, when the source parses but the dependency model cannot
 * capture every requirement for running it safely, and
 * SG_ERR_INVALID for invalid source (empty, over UINT32_MAX bytes or with a
 * NUL byte) or buffer sizes.
 * The error code reports the primary failure: `truncated` independently
 * reports incomplete result or diagnostic rendering, so it can also be true
 * with SG_ERR_EXPAND when its failure diagnostic cannot fit, or SG_ERR_MEMORY
 * when even the workspace-unavailable diagnostic cannot fit. SG_ERR_TRUNC
 * always sets `truncated`. A truncated result leaves the verdict
 * SG_VERDICT_UNDETERMINED and changes neither anomaly-model learning nor
 * adaptive/CDF calibration. If result strings did not fit, the caller can
 * grow the buffer and retry without counting the source record twice.
 * A larger buffer cannot remedy `subcommand_truncated` or
 * `work_limit_exceeded`. In particular, a loop that exceeds the fixed
 * dependency graph capacity sets `subcommand_truncated` and publishes no
 * partial loop results, even if it stays within the 64-stage limit.
 *
 * After argument validation initializes `out`, any fatal operational failure
 * also leaves its verdict SG_VERDICT_UNDETERMINED; this includes workspace,
 * expansion, canonical-sequence, and anomaly-model failures. A malformed or
 * unsupported source command intentionally remains SG_VERDICT_REJECT. Some
 * internal canonical failures share SG_ERR_PARSE with source parse failures,
 * so callers must use the result verdict rather than treating that status
 * alone as an authorization decision.
 *
 * Early-stop modes preserve their prefix verdict. When parsed subcommands
 * remain unevaluated, `short_circuited` is true; callers authorizing the whole
 * input must require it to be false.
 */
sg_error_t sg_gate_evaluate(sg_gate_t *gate, const char *cmd, size_t cmd_len,
                            char *buf, size_t buf_size, sg_result_t *out)
    SHELL_NONNULL(1, 2, 4, 6);

/*
 * Return a recommended initial evaluation-buffer size for a command of
 * `cmd_len` bytes. The estimate includes storage for lowered loop results and
 * the aligned bounded workspace: persistent expansion metadata plus depgraph,
 * retained source storage for ENV-read names, source-sized path decoding and
 * identity comparison scratch, and source scratch for anomaly analysis.
 * Retained names stay valid while subsequent analysis reuses graph storage.
 * Expansion callbacks can require additional workspace for resolved path bytes
 * as well as result-prefix space. Large loop bindings reused across many
 * commands can also require additional result-prefix space.
 */
size_t sg_gate_evaluate_size_hint(size_t cmd_len);

/* --- RESULT HELPERS --- */

const char *sg_verdict_name(sg_verdict_t v);

#ifdef __cplusplus
}
#endif

#endif /* SHELLGATE_H */
