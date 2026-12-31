/*
 * shell_depgraph.h - Abstract Command Dependency Graph (ACDG)
 *
 * Zero-copy bounded-memory parser that builds a coarse-grained
 * command dependency graph from shell command strings.
 *
 * Consumes the output of the fast tokenizer (shell_parse_fast).
 * Produces a linearized graph of execution and data-resource nodes with
 * directed/undirected edges. Control relations form a DAG; byte relations
 * need not. Compound groups are first-class
 * execution endpoints: their redirects and external pipes connect to the
 * GROUP node, while GROUP edges express containment rather than I/O.
 *
 * Design principles:
 * - Zero-copy: tokens point into original input string
 * - Bounded memory: caller provides output buffer with limits
 * - Temporary traversal frames can use heap storage
 */

#ifndef SHELL_DEPGRAPH_H
#define SHELL_DEPGRAPH_H

#include "shell_contract.h"
#include "shell_expand.h"

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "shell_tokenizer.h"

#ifdef __cplusplus
extern "C" {
#endif

/* --- CONSTANTS AND LIMITS --- */

#define SHELL_DEP_LAUNCH_FD_FIRST 3u
#define SHELL_DEP_LAUNCH_FD_COUNT 7u
#define SHELL_DEP_LAUNCH_FILE_UNKNOWN UINT16_C(0)
#define SHELL_DEP_LAUNCH_FILE_NONE UINT16_MAX

/* Possible fd-0 read bindings at a modeled launch, not observed reads.
 * Zero means no capture. UNKNOWN means some presented bindings cannot be
 * classified. FILE denotes a modeled pathname open, not a regular file. */
typedef enum {
  SHELL_DEP_LAUNCH_STDIN_FILE = 1u << 0,
  SHELL_DEP_LAUNCH_STDIN_DOCUMENT = 1u << 1,
  SHELL_DEP_LAUNCH_STDIN_PIPE = 1u << 2,
  SHELL_DEP_LAUNCH_STDIN_NULL = 1u << 3,
  SHELL_DEP_LAUNCH_STDIN_INHERITED = 1u << 4,
  SHELL_DEP_LAUNCH_STDIN_NO_READ = 1u << 5,
  SHELL_DEP_LAUNCH_STDIN_UNKNOWN = 1u << 6,
  /* The modeled non-inherited, readable route classes. */
  SHELL_DEP_LAUNCH_STDIN_EXPLICIT =
      SHELL_DEP_LAUNCH_STDIN_FILE | SHELL_DEP_LAUNCH_STDIN_DOCUMENT |
      SHELL_DEP_LAUNCH_STDIN_PIPE | SHELL_DEP_LAUNCH_STDIN_NULL,
  SHELL_DEP_LAUNCH_STDIN_ALL = (1u << 7) - 1u,
} shell_dep_launch_stdin_t;

/* Possible relations between the fd-1 and fd-2 output bindings at a
 * modeled launch. Zero means no capture. Separate is a statement about
 * modeled routes (including lexical pathname identity), not actual
 * filesystem identity or utility output. An absent write route on either
 * descriptor cannot carry shared output. */
typedef enum {
  SHELL_DEP_LAUNCH_OUTPUT_SHARED = 1u << 0,
  SHELL_DEP_LAUNCH_OUTPUT_SEPARATE = 1u << 1,
  SHELL_DEP_LAUNCH_OUTPUT_UNKNOWN = 1u << 2,
  SHELL_DEP_LAUNCH_OUTPUT_ALL = (1u << 3) - 1u,
} shell_dep_launch_output_relation_t;

/* Soft-limit transfer on the admitted caller-shell invocation.
 * A finite value is in the tagged resource’s units plus one,
 * established only on raw success, as is literal infinity.
 * Zero leaves the limit unchanged. An unknown value with one resource tag
 * affects that resource on raw success of a certified setter. A mixed
 * report/write queue can also have run that setter before a raw failure.
 * COUNT tags a resource-write mask in value. It describes an opaque
 * invocation that may partially apply, even on raw failure. All bits set
 * means the possible writes are not limited to known selected resources.
 */
#define SHELL_DEP_SOFT_LIMIT_NONE UINT32_C(0)
#define SHELL_DEP_SOFT_LIMIT_UNKNOWN UINT32_MAX
#define SHELL_DEP_SOFT_LIMIT_MAX (UINT32_MAX - UINT32_C(2))
/* Resource identity is shared by graph producers, flow queries and policy.
 * COUNT is not a queryable resource; its transfer represents opaque writes
 * to selected resources. A zero value means no transfer. */
typedef enum {
  SHELL_FLOW_SOFT_LIMIT_CPU,
  SHELL_FLOW_SOFT_LIMIT_NOFILE,
  SHELL_FLOW_SOFT_LIMIT_NPROC,
  SHELL_FLOW_SOFT_LIMIT_AS,
  SHELL_FLOW_SOFT_LIMIT_STACK,
  SHELL_FLOW_SOFT_LIMIT_DATA,
  SHELL_FLOW_SOFT_LIMIT_CORE,
  SHELL_FLOW_SOFT_LIMIT_FSIZE,
  SHELL_FLOW_SOFT_LIMIT_MEMLOCK,
  SHELL_FLOW_SOFT_LIMIT_MSGQUEUE,
  SHELL_FLOW_SOFT_LIMIT_SIGPENDING,
  SHELL_FLOW_SOFT_LIMIT_RTPRIO,
  SHELL_FLOW_SOFT_LIMIT_RTTIME,
  SHELL_FLOW_SOFT_LIMIT_NICE, /* Raw Bash -e scheduling priority limit. */
  SHELL_FLOW_SOFT_LIMIT_COUNT,
} shell_flow_soft_limit_resource_t;

/* Whether this resource has paired soft/hard transfers in the pinned
 * Bash model. NOFILE uses an unscaled descriptor count: successful hard
 * changes preserve the soft count and require soft <= hard, and copying
 * either endpoint is defined. FSIZE remains on the soft-only model.
 * The resource must be a queryable tag, not COUNT. */
static inline bool
shell_dep_resource_tracks_hard(shell_flow_soft_limit_resource_t resource) {
  return resource != SHELL_FLOW_SOFT_LIMIT_FSIZE;
}

/* These finite requests have unit granularity and cannot cross the
 * untouched endpoint of a one-sided setting. The same relation holds
 * for each write in a complete homogeneous numeric queue. MSGQUEUE values
 * are bytes and SIGPENDING values are counts; neither rounds an endpoint
 * into the displayed units of a scaled size limit. */
static inline bool
shell_dep_resource_ordered_counts(shell_flow_soft_limit_resource_t resource) {
  return resource == SHELL_FLOW_SOFT_LIMIT_CPU ||
         resource == SHELL_FLOW_SOFT_LIMIT_NOFILE ||
         resource == SHELL_FLOW_SOFT_LIMIT_NPROC ||
         resource == SHELL_FLOW_SOFT_LIMIT_MSGQUEUE ||
         resource == SHELL_FLOW_SOFT_LIMIT_SIGPENDING;
}

/* Trusted bounds on the caller shell at entry, indexed by resource. A
 * positive element is a bound in the same units plus one as a transfer.
 * Zero supplies no evidence for that endpoint; UINT32_MAX means infinity.
 * The caller must enforce every supplied bound before running the script
 * and supply jointly consistent lower and upper endpoints, including
 * soft <= hard. FSIZE does not use the hard rows. The graph does not read
 * kernel limits or infer them from policy. */
typedef struct {
  uint32_t soft_upper[SHELL_FLOW_SOFT_LIMIT_COUNT];
  uint32_t hard_upper[SHELL_FLOW_SOFT_LIMIT_COUNT];
  uint32_t soft_lower[SHELL_FLOW_SOFT_LIMIT_COUNT];
  uint32_t hard_lower[SHELL_FLOW_SOFT_LIMIT_COUNT];
} shell_dep_entry_resource_limits_t;

/* Two decoded writes to distinct ordered-count resources can share
 * one retained transfer without expanding every command node. The same
 * setter mode applies to both. */
enum { SHELL_DEP_SOFT_LIMIT_PAIR = SHELL_FLOW_SOFT_LIMIT_COUNT + 1u };

typedef struct {
  /* Encoded amount, a footprint for COUNT, or CPU (low 24 bits) and
   * the low eight bits of NOFILE (high eight bits) for PAIR. Both values
   * encode finite amount-plus-one (or a saturated lower bound), with
   * three reserved codes for soft, hard and unlimited. */
  uint32_t value;
  uint8_t resource;
  /* Distinguish exact infinity on raw success from an opaque UNKNOWN amount
   * without reducing the encoding's largest finite amount. */
  bool unlimited : 1;
  /* A finite hard-only update caps the existing soft range on raw success;
   * it does not assign that amount as the new soft bound. */
  bool caps_soft : 1;
  /* Copying a getrlimit resource's hard bound to its soft bound retains
   * the incoming minimum on success, without proving a finite maximum. */
  bool raises_soft : 1;
  /* A recognised modern backend changes its hard bound on raw success.
   * For caps_soft the soft bound itself is not assigned. */
  bool writes_hard : 1;
  /* Hard-bound update equal to the incoming soft bound. */
  bool hard_from_soft : 1;
  /* A queued report can fail after the setter (including output failure).
   * Raw failure joins the incoming and post-write ranges; setup never writes.
   */
  bool may_write_on_failure : 1;
  /* For a bounded COUNT footprint, every selected operation uses -S only.
   * Tracked hard limits then survive even a partially applied queue. */
  bool soft_only_footprint : 1;
  /* On raw failure an earlier, different write in the same resource
   * queue may have applied. The final amount is certified only on raw
   * success; a soft-only prefix still preserves the hard limit. */
  bool opaque_prefix_on_failure : 1;
  /* For a complete finite ordered-count queue: largest soft or joint
   * request, or smallest hard-only request, plus one. For a varying
   * ordered queue (opaque_prefix_on_failure), zero means its encoded
   * extremum exceeds UINT16_MAX; retain that lower bound, not an exact
   * endpoint. Otherwise zero supplies no separate extremum. */
  /* For SHELL_DEP_SOFT_LIMIT_PAIR this holds the upper sixteen bits
   * of the NOFILE amount. CPU and NOFILE each have exactly one write. */
  uint16_t cpu_queue_extreme; /* Historical member name. */
} shell_dep_soft_limit_transfer_t;

#define SHELL_DEP_CPU_LIMIT_NONE SHELL_DEP_SOFT_LIMIT_NONE
#define SHELL_DEP_CPU_LIMIT_UNKNOWN SHELL_DEP_SOFT_LIMIT_UNKNOWN
#define SHELL_DEP_CPU_LIMIT_MAX_SECONDS SHELL_DEP_SOFT_LIMIT_MAX

#define SHELL_DEP_MAX_NODES 128
#define SHELL_DEP_MAX_EDGES 256
/* Fixed per-command token capacity, including preparation of assignment
 * prefixes and redirection syntax. It is not a final expanded argc limit. */
#define SHELL_DEP_MAX_TOKENS 48
#define SHELL_DEP_MAX_HEREDOCS 8
#define SHELL_DEP_CWD_BUF_SIZE 16384 /* 16KB buffer for unique CWD strings */
/* An edge endpoint has no applicable file descriptor. */
#define SHELL_DEP_FD_NONE UINT32_MAX
/* A Bash `{name}OPword` redirect uses a shell-managed descriptor whose numeric
 * value is only known at execution time. The graph records its logical name
 * alongside this sentinel; callers must not treat the sentinel as a unique
 * descriptor identity. */
#define SHELL_DEP_FD_NAMED (UINT32_MAX - 1u)
/* Shell io_number values are bounded by the implementation's signed fd
 * domain. Keeping this below SHELL_DEP_FD_NONE makes the sentinel unambiguous.
 */
#define SHELL_DEP_FD_MAX ((uint32_t)INT_MAX)

/* CWD buffer must accommodate at least one PATH_MAX-sized path */
#if defined(PATH_MAX) && PATH_MAX > SHELL_DEP_CWD_BUF_SIZE
#error "SHELL_DEP_CWD_BUF_SIZE must be >= PATH_MAX"
#endif

/* --- TYPE DEFINITIONS --- */

typedef enum {
  SHELL_DEP_OK = 0,
  SHELL_DEP_EINPUT = -1,
  SHELL_DEP_ETRUNC = -2,
  /* Coarse syntax or unsupported/unclassified semantic failure. This alone
   * does not establish a Bash syntax error. shell_parse_draft() supplies the
   * source-level classification; COMPLETE still permits semantic rejection. */
  SHELL_DEP_EPARSE = -3,
  /* Dependency-analysis workspace was absent, misaligned, or too small, or a
   * source-scratch reservation overflowed. Workspace supports compound-group
   * descriptor snapshots, descriptor-route resolution and source analysis,
   * including compiled conditional programs, pattern evaluation and
   * builtin-test programs. This status also covers failure to allocate
   * temporary traversal frames. */
  SHELL_DEP_EWORKSPACE = -4,
  /* The expansion callback failed or returned malformed canonical bytes. */
  SHELL_DEP_EEXPAND = -5,
  /* No dependency graph captures every requirement for a safe run of the
   * input, although its syntax may be valid (syntax classification is
   * independent of this result). An application must not run it. A returned
   * graph is a guarantee: it captures the input's semantics, and given the
   * requirements it states, no shell-level error occurs at runtime. Inputs
   * the graph cannot represent that way return this code; the represented
   * set grows conservatively.
   *
   * The executor contract: the input starts with descriptors 0, 1 and 2 open
   * as the conventional stdin (readable), stdout and stderr, and every other
   * descriptor closed. These conventional stream roles do not exclude other
   * access capabilities of inherited resources after explicit duplication.
   * Every descriptor a redirection copies or moves from, or
   * `read -u` reads, must exist on every path reaching that use. Where only a
   * failed redirection open can leave it missing, that open becomes a
   * requirement (SHELL_DEP_EDGE_FLAG_REQUIRED on its edges); a failure the
   * input handles, as with `exec 3<file || exit`, needs none. Any other path
   * without it is unmodeled: a conditional open, an earlier close, or a
   * `{name}` variable which may hold no descriptor. A reached operation which
   * always fails, such as an open of an empty pathname or a statically empty
   * command name, is unmodeled too. So is a reached `read` which may report an
   * error: an invalid, missing or unresolved option operand or target name, or
   * a counting read from a descriptor which may lack read access. End of input,
   * a timeout and a zero-count read are ordinary outcomes. An `exec` close
   * which may close one of Bash's own saved descriptors is unmodeled too: Bash
   * would then fail to restore them. Redirection targets are always
   * representable. */
  SHELL_DEP_EUNMODELED = -6,
} shell_dep_error_t;

typedef enum {
  SHELL_DEP_STATUS_OK = 0,
  SHELL_DEP_STATUS_TRUNCATED = 1 << 0,
  SHELL_DEP_STATUS_ERROR = 1 << 1,
  /* Arithmetic may interpret unknown variable/expansion contents as code.
   * The graph retains visible dependencies but has incomplete semantic
   * coverage, including potentially executing nested substitutions in redirect
   * and optimized file-read operands. State-derived facts beyond that boundary
   * are not qualified; later primaries in the same conditional withhold
   * filesystem observations and truth/presence proofs too. */
  SHELL_DEP_STATUS_UNRESOLVED_ARITHMETIC = 1 << 2,
  /* Work limit exhaustion returns ETRUNC with no retained graph. */
  SHELL_DEP_STATUS_WORK_LIMIT = 1 << 3,
  /* Complete dependency graph with unknown bytes in one or more
   * pure predicate operands. */
  SHELL_DEP_STATUS_ABSTRACT_ARGV = 1 << 4,
  /* A reached case selector is represented in the SAIR operation sequence,
   * not as a synthetic command or CMD-to-ENV edge. Inspect the sequence as
   * well as nodes/edges when evaluating scalar dependencies. */
  SHELL_DEP_STATUS_SAIR_CASE = 1 << 5,
  /* One or more non-command selector values have unknown bytes. Reached
   * dispatch is proved; this alone does not preclude a concrete command
   * argv signature. Inspect the operation sequence for value precision. */
  SHELL_DEP_STATUS_SAIR_ABSTRACT_VALUE = 1 << 6,
} shell_dep_status_t;

typedef enum {
  SHELL_NODE_CMD = 0,
  SHELL_NODE_DOC,
  SHELL_NODE_GROUP, /* Compound-command execution endpoint and container. */
  /* Non-executable collector for a dynamically produced substitution stream.
   * Its incoming WRITE edges identify producer descriptors; its outgoing
   * SUBST edge identifies the shell execution context that consumes it. */
  SHELL_NODE_ENDPOINT,
  /* Shell-owned Bash `time` operation for one pipeline. */
  SHELL_NODE_TIME,
  /* A descriptor inherited when the complete submitted command starts. The
   * executor contract (SHELL_DEP_EUNMODELED) opens only 0, 1 and 2. */
  SHELL_NODE_FD,
  SHELL_NODE_FILE_COMPARISON,
} shell_dep_node_type_t;

typedef enum {
  SHELL_DOC_FILE = 0,
  SHELL_DOC_HEREDOC = 1,
  SHELL_DOC_HERESTRING = 2,
  SHELL_DOC_ENVVAR = 3,
} shell_dep_doc_kind_t;

typedef enum {
  SHELL_DEP_DOC_FLAG_NONE = 0,
  /* `value` is a physical `<<-` source span. Use the content helpers to
   * obtain the tab-stripped logical bytes. */
  SHELL_DEP_DOC_FLAG_HEREDOC_STRIP_TABS = 1 << 0,
  /* The FILE pathname is dynamic, for example through parameter or command
   * expansion. `path` retains source spelling. Successful resolution to one
   * nonempty pathname clears DYNAMIC_NAME and sets RESOLVED_PATH, supplying it
   * in value/value_len. This applies to redirection targets, Bash `$(<word)`
   * file-command substitutions, path-looking arguments and filesystem predicate
   * operands. A resolved-empty binary comparison operand retains DYNAMIC_NAME
   * and has no file identity; its comparison's empty_operands bit records
   * certainty, and the operand does not contribute unresolved-path output. */
  SHELL_DEP_DOC_FLAG_DYNAMIC_NAME = 1 << 1,
  /* The heredoc delimiter was quoted and its body is literal. */
  SHELL_DEP_DOC_FLAG_HEREDOC_LITERAL = 1 << 2,
  /* A document is evaluated during redirection setup but retains no effective
   * byte-use or persistent named-descriptor route. A transient FILE
   * document retains its FD_OPEN setup edge without claiming byte flow.
   * Heredoc and here-string documents likewise retain reached FD_OPEN setup
   * when no effective byte use remains, including a zero-count read. A named
   * setup is non-transient only while the final persistent descriptor table
   * still routes that name to the document; a later persistent close or rebind
   * leaves the historical FD_OPEN edge as setup evidence and marks its document
   * transient. */
  SHELL_DEP_DOC_FLAG_TRANSIENT = 1 << 3,
  /* An ENVVAR document records `name+=value`, not `name=value`. Its value
   * span is the appended source fragment, not the resulting variable value. */
  SHELL_DEP_DOC_FLAG_ENVVAR_APPEND = 1 << 4,
  /* The FILE node retains the original path spelling and borrows a decoded,
   * nonempty NUL-free pathname in value/value_len. Use these bytes directly
   * as a pathname. Resolution can come from an expansion resolver or a
   * literal for-loop binding. */
  SHELL_DEP_DOC_FLAG_RESOLVED_PATH = 1 << 5,
  /* A reached redirect or file-command-substitution FILE operand was
   * statically empty after quote removal, or its resolved expansion yielded
   * zero/multiple words or an empty pathname. No file is opened: redirection
   * setup fails, or the file command substitution fails in its child.
   * Source-only parsers also emit this flag. Unreached operands retain their
   * spelling without this flag. Binary file comparisons record empty paths
   * in shell_dep_file_comparison_t.empty_operands instead. */
  SHELL_DEP_DOC_FLAG_EXPANSION_FAILED = 1 << 6,
  /* Bash-supplied resource, not an explicit source redirection. For FILE,
   * path/path_len borrow a library-owned immutable canonical pathname for
   * the graph lifetime; do not expand or quote-remove it. Other spans and
   * CWD fields are empty. Currently used for asynchronous stdin /dev/null;
   * its READ edges do not describe an explicit required redirection open. */
  SHELL_DEP_DOC_FLAG_IMPLICIT = 1 << 7,
} shell_dep_doc_flags_t;

typedef enum {
  SHELL_EDGE_READ = 0,
  SHELL_EDGE_WRITE = 1,
  SHELL_EDGE_APPEND = 2,
  SHELL_EDGE_PIPE = 3,
  /* Possible pathname argument of a simple command, represented only by a
   * FILE document and excluding its first surviving argv word. Prefix
   * assignments, redirects and elided words do not advance that position;
   * quoted empty words do. Wrapper targets remain arguments of their outer
   * command. ARG is an undirected association, not a byte-use edge or
   * executable-identity declaration. */
  SHELL_EDGE_ARG = 4,
  SHELL_EDGE_ENV = 5,
  SHELL_EDGE_SUBST = 6,
  SHELL_EDGE_SEQ = 7,
  SHELL_EDGE_AND = 8,
  SHELL_EDGE_OR = 9,
  SHELL_EDGE_CWD = 10,
  SHELL_EDGE_BACKGROUND = 11,
  SHELL_EDGE_GROUP = 12,
  /* A setup-time redirection binds a descriptor without claiming command-byte
   * flow. It represents named descriptors and ordinary numeric descriptors
   * whose route is later replaced or closed, as well as setup-only process
   * redirects on null commands or descriptor-only exec. Direction preserves
   * file-to-FD (`<`), FD-to-file (`>`/`>>`), both (`<>`), or a process endpoint
   * for numeric and named descriptors. `< <(producer)` and `> >(consumer)`
   * install descriptors without body-byte transfer. A later actual use can
   * materialize the corresponding byte-flow edge. */
  SHELL_EDGE_FD_OPEN = 13,
  /* An explicit `>&-` / `<&-` close or a successful move's source close,
   * including Bash `{name}` and persistent numeric `exec` descriptors. The
   * edge records that source-order setup transition without a byte route. */
  SHELL_EDGE_FD_CLOSE = 14,
  /* TIME node to the command/group endpoint that roots the measured
   * pipeline. This is structural, not a byte-flow edge. */
  SHELL_EDGE_TIME = 15,
  /* A possible filesystem metadata query, directed from CMD to FILE, with
   * no descriptor. This is not a file-content read. Its flags identify one
   * or more possible tests; uncertain builtin argument roles can produce
   * conservative alternatives. The FILE retains pathname and CWD facts. */
  SHELL_EDGE_FILE_TEST = 16,
  /* CMD -> FILE_COMPARISON -> ordered FILE operands. Metadata observations
   * are descriptor-free and separate from content reads. */
  SHELL_EDGE_FILE_COMPARE,
  SHELL_EDGE_FILE_LEFT,
  SHELL_EDGE_FILE_RIGHT,
} shell_dep_edge_type_t;

typedef enum {
  SHELL_DIR_FORWARD = 0,
  SHELL_DIR_BIDIR = 1,
  SHELL_DIR_UNDIR = 2,
} shell_dep_edge_dir_t;

typedef enum {
  SHELL_DEP_EDGE_FLAG_NONE = 0,
  /* This SUBST edge supplies bytes that the shell incorporates into a word
   * for a command argument or conditional string operand. A caller can submit
   * that later content to a separate Shellgate inspection. Other SUBST edges
   * model dynamic descriptor routing, such as process substitution, and must
   * not be treated as shell word evaluation. */
  SHELL_DEP_EDGE_FLAG_SUBST_SHELL_WORD = 1 << 0,
  /* This SUBST edge supplies a FILE document's runtime pathname. The value
   * affects I/O topology but is not itself command-word content for a later
   * Shellgate inspection. The dependency remains when expansion changes the
   * receiving FILE DOC from DYNAMIC_NAME to RESOLVED_PATH or EXPANSION_FAILED,
   * or establishes a known-empty binary comparison operand.
   */
  SHELL_DEP_EDGE_FLAG_SUBST_DYNAMIC_NAME = 1 << 1,
  /* A setup-only FD_OPEN output binding used Bash/POSIX append mode (`>>` or
   * `&>>`). Absence of this flag does not imply truncation: a read-write
   * open also has a non-append output binding. */
  SHELL_DEP_EDGE_FLAG_FD_OPEN_APPEND = 1 << 2,
  /* A setup-only FD_OPEN binding duplicates another descriptor rather than
   * opening a document. Its source and target can be numeric or Bash named
   * descriptors. Numeric self-duplication is a no-op, not a setup edge. */
  SHELL_DEP_EDGE_FLAG_FD_OPEN_DUP = 1 << 3,
  /* ENVVAR -> CMD scalar read, including shell-local variables, currently
   * modeled for conditional expressions and the test/[ builtins. The document
   * has a logical name and NULL/zero value, never an assignment. This records
   * a conservative direct dependency, including scalar reads in positional/
   * special parameter operands and static nameref-attribute queries; it does
   * not establish export, presence, unconditional execution or a complete
   * recursive value. */
  SHELL_DEP_EDGE_FLAG_ENV_READ = 1 << 23,
  /* An active explicit prefix on a statically identified external command,
   * direct, selected by Bash command, or replacing the shell through a
   * certified environment-preserving exec. On launch it assigns the named
   * environment entry. It does not record inherited exports or prove the
   * launch or value. */
  SHELL_DEP_EDGE_FLAG_ENV_PREFIX = UINT32_C(1) << 25,
  /* Active scalar prefix for a certified clearing exec. The assignment is
   * an input to Bash's exec setup, not an entry of the replacement
   * environment. Like ENV_PREFIX, it makes no exact-value assertion. */
  SHELL_DEP_EDGE_FLAG_ENV_EXEC_SETUP = UINT32_C(1) << 30,
  /* The redirection open this edge records must succeed for a safe run: a
   * later descriptor use depends on it. An application must check or provide
   * the resource (for example, that the file exists and can be opened in this
   * mode) before running the input. Without such requirements a returned
   * graph would not describe every possible shell-level failure. */
  SHELL_DEP_EDGE_FLAG_REQUIRED = UINT32_C(1) << 24,
  /* FILE_TEST flags identify metadata predicates. SYMLINK inspects the link;
   * all other predicates follow it. Flags may be combined for uncertain
   * operator roles. NONEMPTY tests whether the size is greater than zero.
   * READABLE/WRITABLE/EXECUTABLE query effective access; EXECUTABLE includes
   * directory search. OWNED_BY_USER/GROUP compare effective UID/GID.
   * MODIFIED_SINCE_READ compares modification time > access time, including
   * subsecond fields. These checks do not imply byte transfer or execution. */
  SHELL_DEP_EDGE_FLAG_FILE_TEST_EXISTS = 1 << 4,
  SHELL_DEP_EDGE_FLAG_FILE_TEST_REGULAR = 1 << 5,
  SHELL_DEP_EDGE_FLAG_FILE_TEST_DIRECTORY = 1 << 6,
  SHELL_DEP_EDGE_FLAG_FILE_TEST_SYMLINK = 1 << 7,
  SHELL_DEP_EDGE_FLAG_FILE_TEST_NONEMPTY = 1 << 8,
  SHELL_DEP_EDGE_FLAG_FILE_TEST_BLOCK = 1 << 9,
  SHELL_DEP_EDGE_FLAG_FILE_TEST_CHARACTER = 1 << 10,
  SHELL_DEP_EDGE_FLAG_FILE_TEST_FIFO = 1 << 11,
  SHELL_DEP_EDGE_FLAG_FILE_TEST_SOCKET = 1 << 12,
  SHELL_DEP_EDGE_FLAG_FILE_TEST_READABLE = UINT32_C(1) << 13,
  SHELL_DEP_EDGE_FLAG_FILE_TEST_WRITABLE = UINT32_C(1) << 14,
  SHELL_DEP_EDGE_FLAG_FILE_TEST_EXECUTABLE = UINT32_C(1) << 15,
  SHELL_DEP_EDGE_FLAG_FILE_TEST_SETUID = UINT32_C(1) << 16,
  SHELL_DEP_EDGE_FLAG_FILE_TEST_SETGID = UINT32_C(1) << 17,
  SHELL_DEP_EDGE_FLAG_FILE_TEST_STICKY = UINT32_C(1) << 18,
  SHELL_DEP_EDGE_FLAG_FILE_TEST_OWNED_BY_USER = UINT32_C(1) << 19,
  SHELL_DEP_EDGE_FLAG_FILE_TEST_OWNED_BY_GROUP = UINT32_C(1) << 20,
  SHELL_DEP_EDGE_FLAG_FILE_TEST_MODIFIED_SINCE_READ = UINT32_C(1) << 21,
  /* A covered compound [[ ]] body or bounded literal test/[ grammar proves
   * this particular FILE_TEST or FILE_COMPARE has the indicated truth on
   * a raw body outcome.
   * Neither field is evidence on failed setup or an unevaluated body.
   * These bits do not change the predicate kind or describe file state
   * outside the observed operation. */
  SHELL_DEP_EDGE_FLAG_METADATA_TRUE_ON_SUCCESS = UINT32_C(1) << 26,
  SHELL_DEP_EDGE_FLAG_METADATA_FALSE_ON_SUCCESS = UINT32_C(1) << 27,
  SHELL_DEP_EDGE_FLAG_METADATA_TRUE_ON_FAILURE = UINT32_C(1) << 28,
  SHELL_DEP_EDGE_FLAG_METADATA_FALSE_ON_FAILURE = UINT32_C(1) << 29,
  SHELL_DEP_EDGE_FLAG_METADATA_LANES = UINT32_C(15) << 26,
} shell_dep_edge_flags_t;

typedef enum {
  SHELL_DEP_ENTRY_CHARACTERS_EITHER,
  SHELL_DEP_ENTRY_CHARACTERS_C_POSIX,
  SHELL_DEP_ENTRY_CHARACTERS_UTF8,
} shell_dep_entry_character_mode_t;

/**
 * Limits for depgraph parsing.
 * Set cwd_buf_size to 0 to use the default SHELL_DEP_CWD_BUF_SIZE (16384).
 * The actual buffer in shell_dep_graph_t is always SHELL_DEP_CWD_BUF_SIZE
 * bytes; cwd_buf_size in limits bounds the retained normalized CWD pool.
 * Values from 2 through the buffer maximum are valid, and a larger value is
 * clamped to the maximum. A value of 1 is rejected because even the
 * NUL-terminated root path cannot fit; 0 selects the default. `workspace` is
 * caller-owned storage for parsing, predicate analysis and descriptor routes.
 * Logical ENV_READ names, pathnames resolved from literal loop bindings, and
 * the scalar assignment table and its spans can borrow its source-analysis
 * tail. Keep that storage valid and unchanged while using the borrowed data,
 * or copy it before reusing the workspace. Insufficient caller arena capacity
 * returns EWORKSPACE.
 * The workspace need not be initialized or cleared before parsing. Bytes beyond
 * shell_dep_workspace_size()'s fixed prefix serve as source scratch for
 * delimiter normalization, non-evicting subscript boundaries, compiled
 * conditional programs (even simple literal expressions), pattern evaluation
 * and compiled builtin-test programs.
 * shell_source_workspace_size(command_length, &bytes) gives the extra
 * capacity for ordinary source analysis. A bounded literal loop can require
 * additional scratch for assignments and per-iteration expansion results.
 * Insufficient source scratch can cause EWORKSPACE even without heredocs.
 * The fixed prefix includes the operation's lexical index, independent of
 * parsing performed by application expansion callbacks, and temporary state
 * for reconstructing inherited descriptor routes at compound-group expansion
 * points. Obtain the fixed graph-state
 * size and alignment with shell_dep_workspace_size() and
 * shell_dep_workspace_alignment(). The limits object, command and initial-CWD
 * inputs, writable workspace, and shell_dep_graph_t output must have storage
 * and lifetimes appropriate to their roles; no writable span may overlap a
 * borrowed input or another writable object. A NULL, misaligned, or undersized
 * workspace causes (for nonempty executable source, including cd)
 * SHELL_DEP_EWORKSPACE. Heap traversal storage cannot substitute for the
 * required workspace. Storage aliasing is
 * invalid API use and is not checked at runtime.
 */
typedef struct {
  uint32_t max_nodes;
  uint32_t max_edges;
  uint32_t max_tokens_per_cmd; /* Graph token budget, capped at 48. */
  uint32_t cwd_buf_size;       /* 0 = use default SHELL_DEP_CWD_BUF_SIZE */
  void *workspace;
  size_t workspace_size;
  /* Retain bounded per-command launch bindings; ordinary graphs omit them. */
  bool capture_launch_fds;
  /* Request post-setup fd-0 bindings for modeled launches. Certified
   * builtin invocations may also retain pathname input bindings, which
   * are capabilities and not proofs of byte reads. */
  bool capture_launch_stdin;
  /* Retain output FILE opens even when their byte use also has an edge. */
  bool capture_output_opens;
  /* Retain bounded scoped exports and their launch certificates. */
  bool capture_launch_env;
  /* Retain the fd-1/fd-2 relation from the same post-setup route journal. */
  bool capture_launch_output_relation;
  /* Retain input pathname opens even if their byte route is replaced.
   * Includes the input half of read-write opens, not here-documents. */
  bool capture_input_opens;
  /* Retain common post-setup lexical write targets for descriptors 1 and 2. */
  bool capture_launch_output_files;
  /* Optional immutable entry limits, borrowed by the successful graph.
   * Keep the object alive and unchanged through every graph use. */
  const shell_dep_entry_resource_limits_t *entry_resource_limits;
  /* Enforced exact entry umask plus one (0000..0777), or zero if unknown.
   * The executor, not the parser, is responsible for setting this mask. */
  uint16_t entry_umask;
  /* Known entry values in disjoint SHELL_EDITOR_* enable/disable lanes.
   * Zero is unknown. The executor must establish every supplied value. */
  uint8_t entry_editor_options;
  /* With capture_launch_fds, opt into complete two-file auxiliary covers.
   * Otherwise launch_files retains its original single-file encoding. */
  bool capture_launch_fd_covers;
  /* Retain certified pipeline launch shape without collecting scoped export
   * transfers. The full environment capture also enables this shape. */
  bool capture_launch_pipeline;
  /* The caller enforces Bash errexit at entry and throughout execution.
   * This assertion never admits set -e or any other option mutation. */
  bool entry_fixed_errexit;
  /* Optional caller-enforced frozen LC_ALL mode, not a locale mutation. */
  uint8_t entry_character_mode; /* shell_dep_entry_character_mode_t */
  /* The executor guarantees that Bash job control is disabled throughout.
   * This assertion does not apply or authorize a shell option mutation. */
  bool entry_fixed_no_monitor;
  /* The caller enforces Bash localvar_inherit disabled throughout analysis
   * and execution. This is not permission to change shopt from source. */
  bool entry_fixed_no_localvar_inherit;
  /* Executor establishes an initial OPTIND=1 and a reset hidden option byte
   * cursor. A displayed value alone is not this premise. Later reached
   * getopts updates the cursor; this is not a frozen option. */
  bool entry_fresh_getopts_cursor;
  /* Executor attests the source's literal indexed-array assignment target
   * begins mutable, ordinary, with no associative/nameref/integer/readonly
   * attributes. No array content or values are assumed at entry. */
  bool entry_plain_indexed_array_target;
} shell_dep_limits_t;

static const shell_dep_limits_t SHELL_DEP_LIMITS_DEFAULT = {
    SHELL_DEP_MAX_NODES,
    SHELL_DEP_MAX_EDGES,
    SHELL_DEP_MAX_TOKENS,
    0, /* cwd_buf_size: use default 16384 */
    NULL,
    0,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    NULL,
    0,
    0,
    false,
    false,
    false,
    SHELL_DEP_ENTRY_CHARACTERS_EITHER,
    false,
    false,
    false,
    false};

/**
 * Get human-readable error string for depgraph error code.
 * @param err  Error code from shell_dep_error_t enum
 * @return     Static string, never NULL
 */
const char *shell_dep_error_string(shell_dep_error_t err);

/** Return the alignment required by caller-owned depgraph workspace storage. */
size_t shell_dep_workspace_alignment(void);

/**
 * Return the fixed temporary workspace for lexical indexing, graph state and
 * descriptor-route resolution. Additional source-analysis scratch can share
 * its tail, as described by shell_dep_limits_t. `limits` may be NULL; the
 * current fixed-capacity implementation returns the same maximum size for every
 * valid limits configuration. The size is independent of command text, so
 * callers can reuse one buffer across evaluations. `workspace_size` is required
 * and receives the size; the current fixed-capacity sizing operation always
 * succeeds.
 */
bool shell_dep_workspace_size(const shell_dep_limits_t *limits,
                              size_t *workspace_size) SHELL_NONNULL(2);

/**
 * Fixed-size buffer for unique CWD strings.
 * CWDs are deduplicated and referenced by offset.
 * Bounded by SHELL_DEP_CWD_BUF_SIZE (16384 bytes).
 */
typedef struct {
  char data[SHELL_DEP_CWD_BUF_SIZE];
  size_t len;
} shell_dep_cwd_buf_t;

typedef enum {
  SHELL_DEP_COMMAND_DIRECT = 0,
  SHELL_DEP_COMMAND_SEARCH = 1,  /* `command` executes the target. */
  SHELL_DEP_COMMAND_BUILTIN = 2, /* `builtin` requires a shell builtin. */
  SHELL_DEP_COMMAND_EXEC = 3, /* `exec` replaces the shell with its target. */
} shell_dep_command_wrapper_t;

typedef enum {
  SHELL_DEP_EXEC_ENV_UNPROVED = 0,
  SHELL_DEP_EXEC_ENV_PRESERVED,
  SHELL_DEP_EXEC_ENV_CLEARED,
} shell_dep_exec_environment_t;

/* Expression truth before redirection/setup failures. UNKNOWN retains both
 * return outcomes; ZERO means failure and NONZERO means success. */
typedef enum {
  SHELL_ARITHMETIC_UNKNOWN = 0,
  SHELL_ARITHMETIC_ZERO,
  SHELL_ARITHMETIC_NONZERO,
} shell_arithmetic_truth_t;

/* Predicate truth before redirect/setup or expansion failure. */
typedef enum {
  SHELL_CONDITIONAL_UNKNOWN = 0,
  SHELL_CONDITIONAL_FALSE,
  SHELL_CONDITIONAL_TRUE,
} shell_conditional_truth_t;

/* Synchronous pipeline status publication. NONE is an ordinary owner;
 * UNSUPPORTED marks a syntactic pipeline member without a flow certificate.
 * A certified run has a head, zero or more middle members, and one tail
 * carrying its whole normal result, after pipeline negation. The marks refer
 * to command publication order, not to byte-flow edges or pipe endpoints.
 * A SIMPLE owner in a certified run denotes its modeled invocation unless
 * it has the redirect-only certificate. */
typedef enum {
  SHELL_DEP_PIPE_STATUS_NONE,
  SHELL_DEP_PIPE_STATUS_UNSUPPORTED,
  SHELL_DEP_PIPE_STATUS_HEAD,
  SHELL_DEP_PIPE_STATUS_MIDDLE,
  SHELL_DEP_PIPE_STATUS_SUCCESS,
  SHELL_DEP_PIPE_STATUS_FAILURE,
  SHELL_DEP_PIPE_STATUS_EITHER,
} shell_dep_pipeline_status_t;

/**
 * CMD node - an isolated shell command
 *
 * Tokens are zero-copy pointers into the original input string. Wholly elided
 * empty process-substitution words are omitted; surviving concatenated words
 * retain their source spelling (for example a<()b, whose static value is ab).
 * Quoted empty arguments survive. This expansion does not reopen the lexical
 * assignment-prefix or reserved-word positions.
 * cwd_offset is the offset into graph->cwd_buf.data for the resolved working
 * directory. Arithmetic and conditional commands have no argv tokens; their
 * spans borrow the original immutable input just as simple-command tokens do.
 */
/* Whether a command consumes its standard input as shell code, decided by
 * the reference Bash's invocation grammar for an executed `bash` (or `rbash`,
 * by name or path): no `-c` command string, and either `-s` or no script-file
 * operand once option processing ends. Option errors, `--help` and
 * `--version` (also `-help` and `-version` during long-option scanning) exit
 * before reading. Only the reference Bash is modeled: any other shell
 * interpreter name, a dynamic command name, or a dynamic word
 * while Bash still scans options is UNKNOWN, as is a static option word longer
 * than the 32 bytes examined, although such a word may in fact be an option
 * error. An opaque --rcfile/--init-file operand proved to consume one argv
 * entry does not prevent later options from disabling or replacing it.
 * Conventional script-file aliases for fd 0 (/dev/stdin, /dev/fd/0,
 * /proc/self/fd/0 and Linux /proc/thread-self/fd/0), including
 * repeated-slash and standalone-dot path spellings, are UNKNOWN too, as are
 * relative forms that may resolve to those paths under the executor's CWD.
 * An explicit possibly nonempty PATH assignment or builtin write can also
 * make Bash's bare script operands "stdin" and "0" UNKNOWN through its
 * script-file search. Substitutions in later prefix assignment values may
 * inherit earlier temporary assignments, even before the command executes.
 * This does not resolve the ambient PATH or arbitrary filesystem aliases.
 * Paths of up to 32 decoded bytes that reduce lexically through parent
 * components to a possible descriptor alias also yield UNKNOWN, unless the
 * terminal path syntax requires a directory. Longer static paths containing
 * a complete parent component and ending in `stdin` or `0` are conservatively
 * UNKNOWN under the same directory restriction.
 * These aliases may make Bash parse inherited stdin, depending on filesystem
 * and descriptor state. Relative startup filenames such as "stdin" and
 * "./0" can also become descriptor aliases in the future Bash CWD. An explicit
 * non-login --rcfile or --init-file naming such an alias, or a filename
 * beginning with a tilde Bash may expand itself, likewise leaves
 * stdin-code consumption UNKNOWN when startup can read the rcfile. This
 * includes interactive non-POSIX invocations and the noninteractive -c
 * remote-shell startup path (whose executor/environment facts are unknown).
 * A preceding BASH_ENV assignment that can name such a source also makes
 * noninteractive stdin-code consumption UNKNOWN. In interactive POSIX mode an
 * explicit ENV assignment has the analogous effect. Inherited POSIXLY_CORRECT
 * can select this mode even without --posix or a sh invocation alias, so a
 * source-selected ENV startup alias is conservatively UNKNOWN for an
 * interactive Bash command. A known sh invocation instead excludes BASH_ENV and
 * the Bash-specific rcfile. A known su invocation in login mode likewise
 * excludes noninteractive BASH_ENV. These names follow Bash's invocation
 * basename rules, including a login hyphen introduced by exec -l. Privileged
 * mode suppresses these environment startup variables; exec -c clears the
 * inherited environment before starting the replacement. A retained earlier
 * `export`, `declare -x`, or `typeset -x` (including bundled/quote-removed
 * declaration flags such as `-gx`) can establish those variables for a later
 * Bash command as well. The command's own last scalar prefix assignment
 * supersedes a retained earlier export for that variable. An inherited export
 * attribute is also possible when source writes these variables; this does not
 * classify an untouched ambient startup filename. The export attribute can
 * survive a later scalar assignment, `declare`/`typeset` assignment without
 * `-x` or `+x`, `printf`, `getopts`, or `read`; a later write can invalidate a
 * previously safe startup-file value. A command-local prefix shadows ordinary
 * read and declaration writes; a declaration that promotes a prefix may instead
 * export its retained value. Quoted and escaped builtin export operands are
 * also recognized after quote removal. Since Bash re-expands a stored
 * BASH_ENV/ENV filename at startup, even a literal, quote-removed value
 * containing parameter/command substitution syntax, a leading tilde, or
 * an escaped newline may
 * acquire an fd-zero spelling. Such values are likewise UNKNOWN. Since
 * reachability and runtime environment effects are not proven, such a
 * possibility makes the later command UNKNOWN rather than a definite NONE.
 * Unforced noexec and string-dump modes reading main stdin are UNKNOWN:
 * automatic interactivity can clear noexec. The classification does not
 * prove that a particular descriptor is not a terminal.
 * Unforced --pretty-print is UNKNOWN: it can be disabled by automatic
 * interactivity, and startup files can execute before pretty-print mode
 * takes effect. Other commands are NONE. This fact does not follow external
 * wrappers such as `env` or `sudo`. */
typedef enum {
  SHELL_DEP_STDIN_CODE_NONE = 0,
  /* Reads commands from standard input and executes them. */
  SHELL_DEP_STDIN_CODE_EXECUTES,
  /* Reads standard input as code without executing it (`-n`, `-D`,
   * `--dump-strings`, `--dump-po-strings`). */
  SHELL_DEP_STDIN_CODE_PARSES,
  SHELL_DEP_STDIN_CODE_UNKNOWN,
} shell_dep_stdin_code_t;

typedef enum {
  SHELL_DEP_SHELL_EXIT_NONE = 0,
  SHELL_DEP_SHELL_EXIT_MAY,
  SHELL_DEP_SHELL_EXIT_MUST,
  SHELL_DEP_SHELL_EXIT_CHILD_SUCCESS,
  SHELL_DEP_SHELL_EXIT_CHILD_FAILURE,
  /* The exact builtin has no status operand. The child's incoming lane
   * determines the exit; the retained recipe alone asserts no value. */
  SHELL_DEP_SHELL_EXIT_CHILD_INCOMING,
} shell_dep_shell_exit_t;

/* Positive certificate for an ordinary invocation's possible raw returns.
 * EITHER certifies an invocation whose truth is not established; UNPROVED
 * does not certify the invocation or its returning outcomes. */
typedef enum {
  SHELL_DEP_RETURN_UNPROVED = 0,
  SHELL_DEP_RETURN_SUCCESS,
  SHELL_DEP_RETURN_FAILURE,
  SHELL_DEP_RETURN_EITHER,
} shell_dep_return_status_t;

/* The magnitude of a single literal test/[ metadata orientation.
 * Sign denotes whether the raw result is the primary's own truth or its
 * opposite. Zero has no primary observation certificate. */
enum {
  SHELL_DEP_TEST_FILE_UNARY = 1,
  SHELL_DEP_TEST_FILE_COMPARISON = 2,
  /* A covered conditional can prove the metadata result on just one of
   * its body outcomes. Add one of these to the unsigned primary kind. */
  SHELL_DEP_TEST_FILE_SUCCESS_ONLY = 2,
  SHELL_DEP_TEST_FILE_FAILURE_ONLY = 4,
  /* Standalone compound body: the indicated raw outcome requires every
   * retained literal metadata primary to have run and returned the
   * selected truth. The signed value selects the body's raw lane. */
  SHELL_DEP_TEST_FILE_ALL_TRUE = 7,
  SHELL_DEP_TEST_FILE_ALL_FALSE = 8,
};

/* Current-shell umask effect of a certified reached builtin invocation.
 * A precise transfer contains disjoint forced-set and forced-clear bits.
 * Untouched bits keep their incoming values. A copy transfer may also
 * refer to permission bits in another class of the incoming mask, or
 * condition an execute bit on whether the incoming mode grants execution.
 * Apply on raw success, or on either raw return when a subsequent report
 * can fail after the mask has already changed. */
enum {
  SHELL_DEP_UMASK_NONE = 0, /* No modeled mutation. */
  SHELL_DEP_UMASK_UNKNOWN,  /* May mutate; no precise transition. */
  SHELL_DEP_UMASK_BITS = 0777u,
  SHELL_DEP_UMASK_CLEAR_SHIFT = 16,
  SHELL_DEP_UMASK_TRANSFER = 1u << (SHELL_DEP_UMASK_CLEAR_SHIFT + 9),
  SHELL_DEP_UMASK_COPY = 1u << 27,
  SHELL_DEP_UMASK_REPORT = 1u << 28,
};

/* Invocation environment behavior in the supported current-shell CFG.
 * Zero leaves inherited-export facts unproved across invocation. With an
 * operation tag, nonzero length bits cache a single operand's name length;
 * zero length bits certify a bounded list. BARE marks an ordinary unset
 * without a mode option. EXPORT_MODE marks an export operation with an
 * initial attribute option. END_OPTIONS records one consumed -- delimiter
 * between the builtin's mode and its bounded scalar operands.
 * With no high operation tag, INDEXED instead retains the first operand
 * offset (after all option words and any delimiter) in the length bits.
 * The bounded operand list then has no cached single-operand length. */
enum {
  SHELL_DEP_ENV_OPAQUE = 0,
  SHELL_DEP_ENV_PRESERVE,
  SHELL_DEP_ENV_EXTERNAL,
  /* A certified cd may change PWD/OLDPWD; no other export is written. */
  SHELL_DEP_ENV_CWD,
  /* A certified operand-free Bash export listing, not a mutation.
   * Published even when inherited environment transfer capture is off. */
  SHELL_DEP_ENV_EXPORT_REPORT,
  SHELL_DEP_ENV_NAME_BITS = (1u << 14) - 1u,
  SHELL_DEP_ENV_BARE = 1u << 13,
  SHELL_DEP_ENV_EXPORT_MODE = SHELL_DEP_ENV_BARE,
  SHELL_DEP_ENV_END_OPTIONS = 1u << 12,
  SHELL_DEP_ENV_LENGTH_BITS = SHELL_DEP_ENV_END_OPTIONS - 1u,
  SHELL_DEP_ENV_INDEXED = SHELL_DEP_ENV_BARE,
  SHELL_DEP_ENV_INDEXED_REMOVE = SHELL_DEP_ENV_END_OPTIONS,
  SHELL_DEP_ENV_EXPORT = 1u << 14,
  SHELL_DEP_ENV_REMOVE_EXPORT = 2u << 14,
  SHELL_DEP_ENV_UNSET = 3u << 14,
};

typedef enum {
  SHELL_DEP_IF_LIST_NONE = 0,
  SHELL_DEP_IF_LIST_CONDITION,
  SHELL_DEP_IF_LIST_THEN,
  SHELL_DEP_IF_LIST_ELSE,
  SHELL_DEP_STATUS_CASE_EXCLUDED, /* Owner in an unselected literal arm. */
  /* OR with the zero-based previous body head, for each subsequent head. */
  SHELL_DEP_STATUS_CASE_PREVIOUS = 0x80,
} shell_dep_if_list_entry_t;

typedef enum {
  SHELL_DEP_AUX_EDIT_NONE,
  SHELL_DEP_AUX_EDIT_CLOSE,
  SHELL_DEP_AUX_EDIT_COPY,
  SHELL_DEP_AUX_EDIT_MOVE,
  SHELL_DEP_AUX_EDIT_REBIND,
  SHELL_DEP_AUX_EDIT_PRESERVE, /* Copy or move from a literal slot to itself. */
} shell_dep_aux_edit_kind_t;

typedef struct {
  shell_command_kind_t kind;
  /* Borrowed CONDITIONAL spans in source/expansion order, separate from argv.
   * Unary filesystem operands have FILE documents linked by FILE_TEST;
   * binary comparisons link ordered FILE operands through FILE_COMPARISON
   * nodes. Empty unary paths are false; binary empty operands follow their
   * operator's rules. Other filesystem truth remains unknown. Predicate truth
   * includes lexical negation. EQUAL and
   * NOT_EQUAL compare literal strings; STRING_LESS and STRING_GREATER use
   * executor collation, with false proved only for equal valid text before
   * negation. PATTERN_MATCH and PATTERN_NOT_MATCH use static RHS patterns
   * with active stars and question marks, or bracket sets in a static RHS of
   * at most 65 decoded bytes. Explicit members and outer literals may be
   * non-NUL ASCII or complete strict UTF-8 scalar encodings with uniform
   * protection within each encoding. Non-ASCII literal range endpoints
   * are admitted, but non-ASCII nested symbols are not. Locale-dependent
   * Unicode escape decoding and malformed UTF-8 in the pattern remain
   * unsupported. A set may contain ranges with non-NUL
   * ASCII or strict UTF-8 literal endpoints in either order and an unprotected
   * range hyphen. Control and structural ASCII endpoints (including
   * '[', ']', '-' and '\') and shell word delimiters must be protected. Ranges
   * may occur alongside literal members, unprotected named character classes
   * and equivalence classes, in optionally negated sets. Collating symbols and
   * equivalence classes admit unprotected single ASCII alphanumeric
   * characters or punctuation from !#$%*+,-./:=?@^_{}~, and the fixed
   * Bash portable character names and aliases mapping to non-NUL ASCII
   * (e.g. space, tab, hyphen-minus, DEL). Direct bracket bytes, quotes,
   * escapes, blanks and shell delimiters remain excluded from single-byte
   * nested symbol spellings; use the corresponding supported portable name.
   * A supported collating symbol is a literal character member or a range
   * endpoint. Endpoint order and membership depend on effective executor
   * collation; Bash ignores a range reversed in that order. Equivalence
   * classes retain locale-dependent membership and cannot be range endpoints.
   * NUL symbols are unsupported.
   * Supported class names
   * are alnum, alpha, ascii, blank, cntrl, digit, graph, lower, print, punct,
   * space, upper, word and xdigit.
   * Chained ranges sharing an endpoint, ranges with unprotected structural or
   * control endpoints, unknown class names,
   * character classes or equivalence classes as range endpoints, and other
   * collating/equivalence symbol spellings are unsupported.
   * Patterns with locale-dependent sets or sets containing non-ASCII members
   * can prove non-match only if replacing each such set with one
   * unconstrained character cannot match
   * in either executor character mode; locale membership, collation and
   * globasciiranges are not assumed.
   * Control members (including DEL) must be quoted or escaped.
   * Source-byte admission is unchanged.
   * Word delimiters and syntax characters must be protected as required by
   * the word grammar; decoded backslashes are literal members. Outside a
   * supported range, hyphens must be protected or at a member-list edge.
   * An unprotected ! or ^ as the first decoded byte after the opening
   * bracket negates a set; protected
   * leading and subsequent markers are literal members. A closing bracket
   * is a member when protected or first in the member list after any
   * negation; later unprotected closing brackets terminate the set. Opening
   * brackets, ':', '.' and '=' inside sets are literal members, except that
   * an unprotected inner '[' followed by an unprotected ':', '.' or '='
   * introduces a nested construct; only complete supported character classes,
   * equivalence classes and collating symbols with unprotected decoded
   * spelling are admitted. A trailing unmatched opener is literal if no
   * active closing bracket follows it or the last active closing bracket
   * is its first member (after optional negation). Subsequent active
   * stars/questions retain their wildcard meaning. This subset excludes
   * active hyphens and incomplete nested special openers; failed complete-set
   * compilation does not fall back to literal matching. The no-set path is
   * unchanged.
   * Question marks outside sets and sets themselves consume one executor
   * character; truth is unknown when byte and UTF-8 matching disagree or a
   * decoded span is malformed UTF-8 on those character-sensitive paths.
   * VARIABLE_SET queries
   * scalar presence from execution state, independently of string length or
   * descriptor access;
   * a static name needs no expansion callback. OPTION_SET tests a decoded
   * set -o name: unknown names are false before negation. A recognized
   * option is known only when the executor profile supplies its state. This
   * query has no filesystem or implicit
   * variable-read dependency. VARIABLE_NAMEREF queries the named variable's
   * nameref attribute (not its target), using an ENV_READ observation of the
   * decoded static scalar name. Its truth remains unknown and neither outcome
   * implies a scalar-presence fact. POSITIONAL_SET queries a static decimal
   * parameter index: zero is present, positive indices have unknown truth.
   * It retains the operand span without an ENV_READ or expansion obligation.
   * nocasematch must be disabled. */
  const char *conditional_expression;
  uint32_t conditional_expression_length;
  const char *conditional_operands[2];
  uint32_t conditional_operand_lengths[2];
  /* Single-primary summaries: one unary operand or two comparison operands.
   * Compound expressions use NONE and zero operands; their full borrowed
   * expression and aggregate truth remain available. Grouping/negation of
   * one primary retains the summary. */
  uint8_t conditional_operand_count;
  shell_conditional_predicate_t conditional_predicate;
  /* First and one-past-last byte in the literal subject for slots 0 and
   * 1. Zeroed on a miss or on a command with no certified capture. */
  uint8_t conditional_capture_bounds[4];
  bool conditional_negated; /* Single-primary ! parity; false for compounds. */
  shell_conditional_truth_t conditional_truth;
  /* A reached expanded operand remains unknown. Unknown collation or option
   * state of known operands does not set this expansion flag. Static -v and
   * -R primaries do not expand their names. */
  bool conditional_unresolved;
  /* Arithmetic interpretation lacks a dependency-resolved pure value.
   * A single numeric primary with this flag has unknown truth; a compound
   * condition can have a known aggregate result. */
  bool conditional_arithmetic_unresolved;
  /* A source-literal compound can return a Boolean status on every
   * represented route, independently of whether that status is known.
   * Covers predicate evaluation only, not pathname setup or file identity. */
  bool conditional_status_covered;
  const char *arithmetic_expression; /* Borrowed content for ARITHMETIC. */
  uint32_t arithmetic_expression_length;
  shell_arithmetic_truth_t arithmetic_truth;
  bool
      has_redirections; /* Explicit setup for any kind, including unused copies.
                         */
  /* A certified foreground stage may combine pathname opens, literal
   * inputs and local descriptor operations on descriptors 0 through 9.
   * Pathname opens support input, output, append and read-write access.
   * Combined output and append bind descriptors 1 and 2 to one open file.
   * Literal inputs and pathname opens replace prior bindings in source
   * order. A copy or move requires a compatible earlier binding. A move
   * closes its source. Closing a slot leaves other aliases intact.
   * Setup failure precedes body evaluation. Negation inverts simple command
   * failure but leaves a local compound predicate's setup failure intact.
   * This bit covers only setup. Imported and lowered commands lack it. */
  bool status_file_redirections;
  /* Source certificate for one read duplication in a direct shared-shell
   * command. Sources 3–9 are literal, UINT8_MAX means fd 0 duplicated
   * onto itself, and zero means unproved. Target zero is stdin and
   * targets 3–9 are auxiliary. An independently captured original FILE
   * route is still needed for CFG admission. */
  uint8_t status_stdin_copy_fd;
  uint8_t status_input_copy_target;
  /* Opt-in output capture certificate for a standalone background simple
   * command with bounded literal pathname setup: output opens plus one
   * (combined output counts twice); zero means unproved. Certifiable local
   * descriptor copies, moves, closes and literal inline input do not
   * increment the count. Compare it to the retained open census before
   * proving completeness. This is not a foreground phase or a fact about
   * inherited or group descriptors. */
  uint16_t status_background_path_opens;
  /* Independent input-open capture on the same supported setup: the
   * number of FILE input opens plus one, including read-write, excluding
   * inline input. Zero means no complete pathname-input certificate. */
  uint8_t status_background_path_reads;
  /* Raw outcomes of a certified direct exit or exec replacement, after
   * invocation. MAY retains ordinary failure; MUST has no ordinary return.
   * CHILD_* ends the nearest synchronous isolated shell, not the current
   * submission, and is not an ordinary return of the exit builtin.
   * Setup failure and inversion are separate. NONE is not proof of return. */
  uint8_t status_shell_exit;
  uint8_t status_pipeline; /* shell_dep_pipeline_status_t */
  /* Raw ordinary outcomes of a certified Bash builtin if invoked, before
   * ! inversion. Does not cover redirects, expansion or shell exit.
   * Imported/lowered commands do not export this fact. */
  uint8_t status_builtin_return; /* shell_dep_return_status_t */
  /* A single literal file-metadata primary determines a certified test/[
   * raw result, including in an admitted pipeline, or a covered compound
   * [[ ]] body result. Signed SHELL_DEP_TEST_FILE_* denotes same/opposite
   * truth before leading !. An added *_ONLY offset restricts the evidence
   * to that raw outcome. Signed ALL_TRUE and ALL_FALSE use a positive
   * success or negative failure body outcome instead of a single primary.
   * Neither certificate is an on-disk fact. */
  int8_t status_file_test_polarity;
  /* A foreground stage made solely of certified pathname and descriptor setup.
   * There is no assignment, argument evaluation, or command invocation.
   * Commandless pipeline redirects to fd 0 are not certified: Bash may detach
   * setup from the pipeline member’s status. */
  bool status_redirect_only;
  /* Static invocation environment certificate. A single-operand mutation
   * retains the identifier length. A child mutation is local to that
   * synchronous scope; only a raw successful return proves the update. */
  uint16_t status_env;
  /* Disjoint enable/disable masks from a certified literal shopt write,
   * or the queried quiet option mask at SHELL_EDITOR_QUERY_SHIFT.
   * A diagnosed invalid name does not undo other writes. Transfers and
   * tests apply to raw returns, never failed setup, and are scope local.
   * Zero is no certificate, not a claim about entry state. */
  uint8_t status_editor_options;
  /* Packed original mode sets for each launch_output_alternatives slot.
   * Read via shell_dep_launch_path_modes; no mode is recorded when the
   * lexical cover is uncollected or incomplete. */
  uint8_t launch_output_path_modes[2];
  /* Borrowed surviving source-word occurrences in nonoverlapping source order.
   */
  const char *tokens[SHELL_DEP_MAX_TOKENS];
  uint32_t token_lens[SHELL_DEP_MAX_TOKENS];
  uint32_t token_count;
  /* Applies to the current shell, not its isolated children. Imported and
   * lowered owners carry no transition into the enclosing analysis unit. */
  uint32_t status_umask;
  shell_dep_soft_limit_transfer_t status_soft_limit;
  /* Only the opt-in abstract predicate entry APIs sets these fields. Each
   * bit indexes tokens[] (not an expanded or synthetic argv). Both masks
   * are disjoint, exclude bit zero, and establish exactly one argument:
   * PRESENT may be empty; NONEMPTY has at least one byte. No concrete bytes
   * or ARG pathname identity are asserted for these pure predicate operands.
   * Their source and ENV_READ dependencies remain retained. */
  uint64_t abstract_present_args;
  uint64_t abstract_nonempty_args;
  /* Proved builtin predicate truth before pipeline negation, for commands
   * with abstract arguments. UNKNOWN for all other commands. */
  shell_conditional_truth_t abstract_predicate_truth;
  /* Index in tokens of the statically known command executed by this simple
   * command, after `command`/`builtin` wrappers and any static `exec` target.
   * `effective_command_known` is false for dynamic, absent, or inspection-only
   * `command -v/-V` targets, and for an unresolved `exec` target.
   * The wrapper kind describes only the final wrapper before that target.
   * For a known target, DIRECT denotes token zero; a wrapper denotes a
   * later token.
   * When unknown, the token index is zero and the wrapper is DIRECT. */
  uint32_t effective_command_token;
  bool effective_command_known;
  /* The final resolved `command` wrapper explicitly requests the standard
   * search path via -p. False for other, unknown or inspection-only forms.
   * This says nothing about which executable is found. */
  bool effective_command_standard_path_requested;
  /* Environment supplied to a resolved exec replacement, not the environment
   * used by Bash to find the executable. Zero outside a proved exec form. */
  uint8_t effective_exec_environment; /* shell_dep_exec_environment_t */
  /* A certified external target of a resolved command wrapper or a direct
   * lookup in a subshell, with literal argv and supported local setup. This
   * does not identify a runtime executable. If invoked it can return either
   * status. On a pipeline member it describes only this launch, not the
   * aggregate result. Import and argv truncation discard it. */
  bool status_search_return;
  shell_dep_command_wrapper_t effective_command_wrapper;
  uint32_t cwd_offset;   /* Offset into graph->cwd_buf.data */
  uint16_t group_depth;  /* Enclosing command-group nesting depth */
  uint8_t group_kinds;   /* shell_group_kind_t bitset of enclosing groups */
  bool backgrounded : 1; /* Stage of an async list or its compound body. */
  /* Starts and ends its own simple asynchronous unit in the parent
   * continuation, independently of whether child argv is known. An
   * inherited background member never gets this bit. */
  bool status_async_atom : 1;
  /* A sole plain scalar assignment reads $! in the owning shell.
   * Its existing ENVVAR occurrence holds the target name and RHS.
   * This certifies the request, not writability or the PID value. */
  bool status_last_job_capture : 1;
  /* A sole plain scalar assignment requests an ordinary named scalar.
   * In parent job flow this may carry an already proved saved PID. */
  bool status_job_handle_copy : 1;
  /* Parent control-flow proof: a quoted saved child selector is always a
   * positive PID when reached in option position, so it cannot be a flag.
   * No actual PID value, completion or eligibility is asserted. */
  bool status_wait_numeric_operand : 1;
  /* A source-certified member of a synchronous launch cohort containing
   * multiple external candidates and optionally certified passive, fixed
   * Bash, or descriptor-only stages. Only external members
   * expose a launch environment; no member gets a raw
   * return from this aggregate. Opt-in launch environment capture. */
  bool status_pipeline_launch_cohort : 1;
  /* Exact sole close, copy, move or pathname rebind of literal auxiliary
   * slots by a certified parent exec, including same-shell list arms.
   * A sole same-slot copy or move preserves even a closed slot and has no
   * FD transition. For edits, consult the original FD edges for operands;
   * setup can fail before their mutation. */
  uint8_t status_persistent_single_aux_edit : 3;
  /* A certified parent redirection setup can install persistent bindings.
   * Temporary numbered redirects and isolated child setup do not set it.
   * The bit grants no knowledge of the operation sequence or its outcome. */
  bool status_persistent_parent_setup : 1;
  /* No represented route enters this occurrence for expansion or setup.
   * Published by the same scoped execution analysis that suppresses its
   * dependency effects. False is not a reachability proof; source-only,
   * partial and independently imported analyses may leave this unset. */
  bool execution_excluded : 1;
  /* A definite modeled stdout pipe cannot also receive any retained
   * stderr write route. False includes missing proof, not just aliasing. */
  bool stdout_pipe_stderr_separate : 1;
  /* The selected inline read uses its own original fd-0 setup, not an
   * inherited input cursor. Published with read_input_origin_document. */
  bool read_input_origin_local : 1;
  /* A sole assignment-only literal OPTIND=1 requests a restart.
   * This identifies the write, not whether raw assignment succeeded. */
  bool status_optind_reset : 1;
  /* A sole assignment-only store from a fixed Bash match-register slot.
   * The attached ENVVAR occurrence retains its target and original RHS. */
  bool status_decimal_capture_save : 1;
  /* Every leading `!` belongs to this pipeline. The boolean is the effective
   * odd-count status inversion after all members have run. */
  uint32_t pipeline_negation_count;
  bool pipeline_negated;
  /* Bash `time` mode for this command's local syntactic pipeline, or
   * SHELL_PIPE_TIME_NONE. Timing applied to an enclosing compound is retained
   * on that GROUP node instead. */
  shell_pipeline_time_mode_t pipeline_time_mode;
  /* Stable ownership of the effective timing operation. Zero means none;
   * otherwise this is the owning TIME node index plus one. The biased form
   * keeps zero-initialized public graph values valid. */
  uint32_t pipeline_time_id;
  /* Static lexical CWD shared by all modeled paths reaching this expansion.
   * cd success installs its destination; pre-change failure preserves entry.
   * Reporting/physical failures may follow a directory change and join those
   * possibilities rather than claiming that nonzero status means no change.
   * Thus cd /path && command can be known, while cd /path; command joins both
   * outcomes. Argumentless cd can also report after CDPATH lookup of a relative
   * HOME; its failure does not prove entry CWD or PWD/OLDPWD unchanged.
   * Logical cd can retry a noncanonical path after the logical destination
   * fails. A parent component cancelling a component of the operand can
   * therefore select a different physical directory and remains unknown. A
   * relative leading parent followed by a name can likewise resolve through
   * the physical parent of the incoming CWD.
   * Dynamic HOME/CDPATH/physical resolution remains unknown. The
   * offset is not an authoritative path unless cwd_known is true. */
  bool cwd_known;
  bool cwd_absolute; /* False when CWD is rooted at a relative initial path */
  /* If nonzero, cwd_offset and cwd_alternate - 1 name exactly the
   * represented absolute alternatives. This is a covering set, not a proof
   * that both routes are feasible. Consumers needing a single path still
   * require cwd_known. Neither path proves filesystem identity. */
  uint16_t cwd_alternate;
  /* For opt-in external launches: after successful setup and
   * at successful exec, one-based FILE document index in each numeric
   * auxiliary slot. Includes direct invocations and locally certified
   * command searches in supported scopes, including inside pipelines whose
   * aggregate control flow is not modeled. Also covers explicitly redirected
   * direct standalone asynchronous launches, without a lifetime claim.
   * NONE proves no script-established
   * FILE binding for that slot; UNKNOWN indicates uncollected or ambiguous
   * state. A representative may cover distinct ordinary pathname opens
   * whose lexical identities and original modes agree. It is not proof
   * of one original setup occurrence. An open in either direction can
   * qualify, but is not a byte use.
   * Entries do not include close-on-exec saves or describe process startup
   * outside the executor contract. The first implementation covers fd 3–9. */
  /* Only with capture_launch_fd_covers may a slot pack two one-based
   * documents (low byte first), both of the same original open mode.
   * Use shell_dep_auxiliary_launch_file() for the single-file view or
   * shell_dep_auxiliary_launch_cover() for the complete alternatives. */
  uint16_t launch_files[SHELL_DEP_LAUNCH_FD_COUNT];
  /* Bit i is set only when all represented routes for launch_files[i]
   * originate at this command's own pathname open or, respectively, at
   * another executable setup occurrence. A descriptor copy does not change
   * its original open. Neither bit proves an origin for a mixed or unknown
   * slot. These masks do not assert file identity, freshness or I/O. */
  uint8_t launch_file_open_local;
  uint8_t launch_file_open_elsewhere;
  /* Subset of collected auxiliary slots with one exact original open
   * across all retained routes, even through descriptor copies. */
  uint8_t launch_file_open_exact;

  /* The same definite original-open grades for standard descriptors.
   * Bit n describes fd n, including when several represented pathname
   * opens share the same origin grade. A nonfile or unknown lane prevents
   * either proof. The actual pathname is checked separately. */
  uint8_t launch_stdio_file_open_local;
  uint8_t launch_stdio_file_open_elsewhere;
  /* One-based FILE representative of every modeled fd-0 read route.
   * Distinct setup documents may supply the same ordinary absolute lexical
   * path. Zero includes different paths, unresolved or non-file bindings,
   * and unavailable capture. Published with capture_launch_stdin;
   * neither a common open occurrence nor an assertion about bytes. This
   * includes explicitly redirected direct standalone async children, without
   * a lifetime claim. */
  uint16_t launch_stdin_file;
  /* Up to two FILE indices among read bindings, packed like output
   * alternatives. Other known binding classes remain in launch_stdin_routes.
   * For all-FILE proof check that mask, not the presence of a candidate. */
  uint16_t launch_stdin_alternatives;
  /* Two slots for fd 1 and fd 2, respectively. Values use the same
   * one-based document, NONE, and UNKNOWN encoding as launch_files.
   * For capture_launch_output_files, covers modeled external launches
   * and certified builtin emitters. Explicitly redirected standalone async
   * external children can also supply pathname bindings. A representative can
   * denote several ordinary opens with the same absolute lexical identity. It
   * is not evidence that they are one setup, have one mode, or transfer bytes.
   */
  uint16_t launch_output_files[2];
  /* Optional bounded lexical coverage when write routes name different
   * documents. Each word packs up to two one-based FILE indices in bytes.
   * Zero has no recorded FILE candidate; UINT16_MAX leaves the FILE subset
   * unproved (opaque or beyond capacity). Known nonfile routes have no
   * candidate and remain in launch_output_modes. This is a union, not
   * simultaneous writes; a common representative still requires all FILE. */
  uint16_t launch_output_alternatives[2];
  /* Per-descriptor union of write-open requests and non-file route classes.
   * Zero means unavailable capture. These grades are independent of
   * lexical equality: the same path can have different modes. */
  uint8_t launch_output_modes[2];
  /* For a modeled Bash read, common original document of its feasible
   * selected input routes (biased by one). This may be an auxiliary FD,
   * distinct from launch_stdin_origin_document. No identity for mixed,
   * inherited, or unproved sources, and no assertion that bytes arrived. */
  uint8_t read_input_origin_document;
  /* Independent raw outcomes for the selected builtin read, not the
   * aggregate list status or whether an assigned value is nonempty. */
  uint8_t read_outcomes;
  /* Known selected-input IFS alphabet from the route journal. 8..15
   * encode whitespace subsets (space/tab/LF in the low three bits);
   * bit 7 encodes one nonwhitespace ASCII delimiter in the low 7 bits.
   * Zero is unknown, not empty IFS. */
  uint8_t read_ifs_shape;
  /* Source argv index after the effective read head of a sole ordinary
   * assignment target. Zero includes default REPLY, multiple or dynamic
   * targets, and temporary bindings restored before the next stage. */
  uint8_t read_plain_target_argument;
  /* One-based single producer of the read's own process-substitution
   * input on the selected numeric fd. No guarantee about bytes or EOF. */
  uint8_t read_input_local_process_source;
  /* Union of modeled post-setup fd-0 bindings for these launches. Zero
   * means unavailable capture, not a closed descriptor. This does not certify
   * that the command launches, reads fd 0, or cannot open a terminal itself. */
  uint8_t launch_stdin_routes;
  /* Exact original pathname-open or literal heredoc document, plus one,
   * when every captured read route at fd 0 uses that same occurrence.
   * Unlike the lexical FILE representative, distinct opens of the same
   * spelling never merge here. Zero denotes no unique captured origin.
   * This is not a process-local FD number, inode or runtime open handle. */
  uint8_t launch_stdin_origin_document;
  /* Relation between modeled write bindings, not observed writes. Also
   * collected for certified builtin emitters; no external launch
   * or output contents are implied by this field. */
  uint8_t launch_output_relation;
  /* Every retained fd-1 route excludes a modeled shell pipeline. False
   * includes unresolved or mixed alternatives as well as a definite pipe.
   * This says nothing about runtime file aliases or inherited OS pipes. */
  bool stdout_no_modeled_pipe;
  /* A certified if-list or case-flow marker. Zero means no marker. */
  uint8_t if_status_entry;
  /* Effective fd-0 and fd-1 pipeline endpoint pairs after redirects and
   * descriptor copies. Both fields in a pair are UINT32_MAX when no single
   * pipeline binding is proved. This does not by itself exclude a pipe. Group
   * endpoints remain intact rather than inventing additional PIPE edges. A
   * replaced peer can leave a route to a terminal endpoint; join these pairs to
   * a final PIPE edge before claiming command-to-command byte flow. Each
   * retained endpoint pair belongs to one syntactic containment scope and
   * shares its pipeline negation count. A definite pipe binding does not
   * simultaneously name a FILE or inherited boundary byte route at that fd. */
  uint32_t pipe_stdin_source;
  uint32_t pipe_stdin_target;
  uint32_t pipe_stdout_source;
  uint32_t pipe_stdout_target;
  /* Whether the executed command reads its standard input as shell code. */
  shell_dep_stdin_code_t stdin_code;
} shell_dep_cmd_t;

enum {
  SHELL_DEP_READ_SUCCESS = 1u << 0,
  SHELL_DEP_READ_ASSIGNED_FAILURE = 1u << 1,
  SHELL_DEP_READ_UNASSIGNED_FAILURE = 1u << 2,
  SHELL_DEP_READ_UNPROVED = 1u << 3,
  SHELL_DEP_READ_ALL = (1u << 4) - 1u,
};

/* Select the same provenance record specifically for a literal heredoc.
 * A pathname request is never an assertion about its eventual bytes. */
static inline SHELL_NONNULL(1) uint8_t
    shell_dep_launch_literal_stdin(const shell_dep_cmd_t *cmd) {
  return cmd->launch_stdin_routes == SHELL_DEP_LAUNCH_STDIN_DOCUMENT
             ? cmd->launch_stdin_origin_document
             : 0u;
}

/* A cohort may also retain local Bash status or descriptor-only stages.
 * Only external candidates can consume the parent launch environment. */
static inline SHELL_NONNULL(1) bool shell_dep_pipeline_cohort_external(
    const shell_dep_cmd_t *command) {
  return command->status_pipeline_launch_cohort &&
         command->kind == SHELL_COMMAND_SIMPLE &&
         !command->status_builtin_return && !command->status_redirect_only;
}

typedef struct {
  const char *start; /* Opening group delimiter in the original input */
  uint32_t length;   /* Complete group span, including delimiters */
  uint32_t parent;   /* Parent group node, or UINT32_MAX */
  uint8_t kind;      /* shell_group_kind_t */
  /* Number of immediate stages in a certified foreground if, brace,
   * isolated subshell or case body list (excluding unselected case members).
   * Zero is uncertified unless status_case_empty.
   * Member entry markers and control
   * edges describe status composition for the separate control-flow tier. */
  uint8_t status_stage_count;
  /* A certified foreground compound may set up static pathname opens,
   * literal inputs and compatible local descriptor operations.
   * Documents and pathname opens may rebind a descriptor without changing
   * existing aliases.
   * Failed setup skips condition and body without undoing earlier opens. */
  bool status_file_redirections;
  /* A certified case can return success without executing any body
   * (before !). A nonzero stage count also permits entering its list. */
  bool status_case_empty;
  uint32_t pipeline_negation_count;
  /* Effective odd-count inversion for this compound pipeline member. */
  bool pipeline_negated;
  /* Number of nonempty lists in a certified case. Empty success and
   * pre-dispatch file setup are independent. */
  uint8_t status_case_body_count;
  /* A literal continuation executes an empty action after its final
   * nonempty body. Neither normal return bypasses that success. */
  bool status_case_trailing_empty;
  /* The nonempty case lists execute in sequence, not as alternatives. */
  bool status_case_ordered;
  /* In the certified mixed-entry case, each nonfinal body falls through
   * to the next; that body is also a possible direct entry. */
  bool status_case_optional_fallthrough;
  uint8_t status_case_optional_prefix; /* Bodies before the forced suffix. */
  /* Effective timing mode for this compound's local syntactic pipeline. A
   * later compound member inherits the mode without becoming a direct timing
   * target; only an incoming TIME edge identifies the CMD/GROUP carrying the
   * reserved prefix. Enclosed CMD nodes keep their own local timing metadata.
   */
  shell_pipeline_time_mode_t pipeline_time_mode;
  /* Effective TIME owner, encoded as its node index plus one; zero means no
   * timing operation. Unlike the incoming TIME edge, this also associates
   * later syntactic pipeline members whose byte route may be redirected. */
  uint32_t pipeline_time_id;
  /* Case selector spelling borrows source. The flags describe an executing
   * selector without a resolved value and dispatch with multiple outcomes. */
  const char *case_selector;
  uint32_t case_selector_length;
  bool case_selector_unresolved;
  /* One unmodified incoming status expansion ($? or its braced/quoted
   * forms), not a named scalar or a case with a computed selector. The
   * numeric result is not established by this source certificate. */
  bool case_reads_incoming_status;
  /* A canonical decimal selector pattern, encoded as byte plus one. The
   * other edge is a miss or one certified terminal wildcard fallback.
   * Zero leaves a more general selector unpartitioned. */
  uint16_t case_status_literal;
  /* Optional second distinct exact status before the terminal wildcard. */
  uint16_t case_status_secondary;
  uint8_t case_status_empty_exact; /* One-based empty exact arm, if any. */
  bool case_selection_approximate;
  /* Joining completions discarded a known directory or exceeded the route
   * correlation bound. The graph retains conservative effects. */
  bool case_join_imprecise;
  /* A certified if-list or case-flow marker. */
  uint8_t if_status_entry;
} shell_dep_group_t;

/**
 * Dynamic substitution-stream collector.
 *
 * An ENDPOINT normally has incoming WRITE edges and outgoing SUBST edges.
 * A collector supplying an ordinary process-substitution word (unflagged
 * SUBST with no target descriptor) has a WRITE producer and exactly one
 * consumer, distinct from each producer. Numeric descriptor fan-out and
 * disconnected raw process pipes follow their separate topology below.
 * The parser may also use internal endpoint forms: a terminal pipe whose
 * reader was replaced by a later redirect has only incoming PIPE edges, and
 * a process-substitution pipe can retain only readers or only writers.
 * Numeric reads use SUBST and writes use WRITE, including both for `<>`;
 * persistent/named descriptors retain FD_OPEN setup until a later use adds
 * byte flow. No edge invents a producer/consumer in the disconnected child.
 * Descriptor ownership is carried by those edges, avoiding a second, ambiguous
 * descriptor field on the endpoint itself. `reserved` is internal parser
 * state; callers must treat it as opaque.
 */
typedef struct {
  uint8_t reserved;
} shell_dep_endpoint_t;

/** Full-command I/O boundary resource. `number` is the original inherited
 * descriptor, not a mutable shell-local slot or an OS file identity. One node
 * is shared by all retained uses of that number, including recursive scopes.
 * READ/WRITE edges carry the local execution descriptor on their execution
 * side and SHELL_DEP_FD_NONE on this resource side. These are available routes,
 * not predictions that an executable actually reads or writes bytes. The
 * boundary is not an internal pipe, control relation, or substitution bridge.
 * Different inherited numbers are not presumed to name distinct OS objects.
 */
typedef struct {
  uint32_t number;
} shell_dep_fd_t;

/** Effective destination class for Bash's shell-owned timing report. */
typedef enum {
  /* The report leaves the command through a WRITE edge to an inherited FD
   * node. report_target_fd is that node's inherited descriptor number. */
  SHELL_TIME_REPORT_EXTERNAL = 0,
  /* One outgoing WRITE, APPEND, PIPE, or SUBST edge identifies an internal
   * destination (not an inherited FD boundary). */
  SHELL_TIME_REPORT_GRAPH,
  /* The effective report descriptor is closed. */
  SHELL_TIME_REPORT_CLOSED,
  /* The descriptor exists, but has no write-capable route (for example,
   * after `exec 2<input`), or the timing operation is provably unreachable
   * and produces no report. This is distinct from an explicit close. */
  SHELL_TIME_REPORT_UNAVAILABLE,
  /* The route could not be retained. Valid only on a truncated graph. */
  SHELL_TIME_REPORT_UNKNOWN,
  /* Two or more destinations or descriptor aliases are retained, including
   * runtime-dependent alternatives. Inspect
   * report_route_flags, report_external_fds, and every outgoing WRITE,
   * APPEND, PIPE, or SUBST report edge. */
  SHELL_TIME_REPORT_MULTIPLE,
} shell_dep_time_report_route_t;

typedef enum {
  SHELL_TIME_REPORT_ROUTE_NONE = 0,
  SHELL_TIME_REPORT_ROUTE_EXTERNAL = 1 << 0,
  SHELL_TIME_REPORT_ROUTE_GRAPH = 1 << 1,
  SHELL_TIME_REPORT_ROUTE_CLOSED = 1 << 2,
  SHELL_TIME_REPORT_ROUTE_UNAVAILABLE = 1 << 3,
  SHELL_TIME_REPORT_ROUTE_UNKNOWN = 1 << 4,
} shell_dep_time_report_route_flags_t;

/* Conditional descriptor lists can leave a timing report routed through more
 * than one inherited descriptor. This bounded public list is exact unless the
 * graph is marked truncated. */
#define SHELL_DEP_TIME_MAX_EXTERNAL_FDS 16

/** Bash `time` pipeline metadata. The source span covers the measured
 * pipeline (without requiring callers to reconstruct the reserved prefix).
 * Exactly one TIME edge targets the directly measured CMD or GROUP, whose
 * pipeline_time_mode equals mode. Every retained member of that syntactic
 * pipeline identifies this node through pipeline_time_id even when descriptor
 * redirection means there is no corresponding command-to-command PIPE edge.
 * A directly timed compound is owned by its GROUP node; flattened inner CMD
 * nodes retain only their own local timing and never inherit that direct TIME
 * edge.
 * Construction assigns that relation from the parser's pipeline ranges;
 * callers can validate its retained graph topology, but cannot reconstruct
 * source pipeline membership from routed edges alone.
 * The timing report is produced by the shell on report_fd. Its effective
 * destination is explicit. A deterministic destination retains the compact
 * report_route/report_target_fd summary. MULTIPLE uses report_route_flags,
 * every outgoing WRITE/APPEND/PIPE/SUBST edge, and report_external_fds to
 * retain all statically possible destinations. External list entries are
 * derived from retained WRITE-to-FD edges, not an alternative routing model.
 * CLOSED contributes a flag but
 * no edge.
 * CLOSED means an explicit close; UNAVAILABLE means the effective descriptor
 * lacks a write-capable route. UNKNOWN remains reserved for capacity
 * truncation. */
typedef struct {
  const char *start;
  uint32_t length;
  shell_pipeline_time_mode_t mode;
  uint32_t report_fd;
  uint32_t report_target_fd;
  shell_dep_time_report_route_t report_route;
  uint32_t report_route_flags;
  uint32_t report_external_fd_count;
  uint32_t report_external_fds[SHELL_DEP_TIME_MAX_EXTERNAL_FDS];
} shell_dep_time_t;

/* Requested operation of a single lexical pathname redirect. This is
 * not a runtime access or successful truncation. NONE is used for other
 * document occurrences (operands, implicit resources, substitutions) or
 * when no pathname-open mode has been recorded. */
typedef enum {
  SHELL_DEP_PATH_OPEN_NONE = 0,
  SHELL_DEP_PATH_OPEN_READ,
  SHELL_DEP_PATH_OPEN_TRUNCATE,
  SHELL_DEP_PATH_OPEN_APPEND,
  SHELL_DEP_PATH_OPEN_READ_WRITE,
} shell_dep_path_open_mode_t;

enum {
  SHELL_DEP_LAUNCH_WRITE_UNKNOWN = 1u << SHELL_DEP_PATH_OPEN_NONE,
  SHELL_DEP_LAUNCH_WRITE_CLOSED = 1u << SHELL_DEP_PATH_OPEN_READ,
  SHELL_DEP_LAUNCH_WRITE_TRUNCATE = 1u << SHELL_DEP_PATH_OPEN_TRUNCATE,
  SHELL_DEP_LAUNCH_WRITE_APPEND = 1u << SHELL_DEP_PATH_OPEN_APPEND,
  SHELL_DEP_LAUNCH_WRITE_READ_WRITE = 1u << SHELL_DEP_PATH_OPEN_READ_WRITE,
  SHELL_DEP_LAUNCH_WRITE_NONE = 1u << (SHELL_DEP_PATH_OPEN_READ_WRITE + 1u),
  SHELL_DEP_LAUNCH_WRITE_PIPE = 1u << (SHELL_DEP_PATH_OPEN_READ_WRITE + 2u),
  SHELL_DEP_LAUNCH_WRITE_INHERITED = 1u
                                     << (SHELL_DEP_PATH_OPEN_READ_WRITE + 3u),
  SHELL_DEP_LAUNCH_WRITE_FILE = SHELL_DEP_LAUNCH_WRITE_TRUNCATE |
                                SHELL_DEP_LAUNCH_WRITE_APPEND |
                                SHELL_DEP_LAUNCH_WRITE_READ_WRITE,
  SHELL_DEP_LAUNCH_WRITE_EXPLICIT = SHELL_DEP_LAUNCH_WRITE_FILE |
                                    SHELL_DEP_LAUNCH_WRITE_PIPE |
                                    SHELL_DEP_LAUNCH_WRITE_CLOSED,
  SHELL_DEP_LAUNCH_WRITE_ALL =
      SHELL_DEP_LAUNCH_WRITE_EXPLICIT | SHELL_DEP_LAUNCH_WRITE_UNKNOWN |
      SHELL_DEP_LAUNCH_WRITE_NONE | SHELL_DEP_LAUNCH_WRITE_INHERITED,

};

/* lane 0 or 1 selects stdout or stderr; slot 0 or 1 selects the low or
 * high document byte. Returns the original modes contributing to that
 * retained lexical path, not whether the command ever writes to it. */
static inline SHELL_NONNULL(1) uint8_t
    shell_dep_launch_path_modes(const shell_dep_cmd_t *cmd, unsigned lane,
                                unsigned slot) {
  return (uint8_t)(((cmd->launch_output_path_modes[lane] >> (3u * slot)) & 7u)
                   << SHELL_DEP_PATH_OPEN_TRUNCATE);
}

/* slot is a numeric auxiliary descriptor minus SHELL_DEP_LAUNCH_FD_FIRST.
 * The single-file view keeps UNKNOWN for alternate documents; the cover
 * additionally returns two packed one-based documents when retained.
 * Both views preserve NONE and UNKNOWN sentinels. */
static inline SHELL_NONNULL(1) uint16_t
    shell_dep_auxiliary_launch_cover(const shell_dep_cmd_t *cmd,
                                     unsigned slot) {
  return cmd->launch_files[slot];
}

static inline SHELL_NONNULL(1) uint16_t
    shell_dep_auxiliary_launch_file(const shell_dep_cmd_t *cmd, unsigned slot) {
  uint16_t cover = shell_dep_auxiliary_launch_cover(cmd, slot);
  return cover != SHELL_DEP_LAUNCH_FILE_NONE && cover >> 8
             ? SHELL_DEP_LAUNCH_FILE_UNKNOWN
             : cover;
}

/* One biased original FILE-open node, not a lexical representative or a
 * runtime descriptor. Zero includes absent and unresolved identities. */
static inline SHELL_NONNULL(1) uint8_t
    shell_dep_auxiliary_launch_open_origin(const shell_dep_cmd_t *cmd,
                                           unsigned slot) {
  return slot < SHELL_DEP_LAUNCH_FD_COUNT &&
                 (cmd->launch_file_open_exact & (1u << slot))
             ? (uint8_t)cmd->launch_files[slot]
             : 0u;
}

/**
 * DOC node - a data artifact
 *
 * Fields are used according to kind:
 *   FILE:      path/path_len (source); RESOLVED_PATH uses value/value_len
 *              for the separately borrowed decoded pathname; IMPLICIT uses
 *              a library-owned immutable canonical path, not shell source
 *   HEREDOC:   name/name_len (borrowed delimiter display span),
 *              value/value_len (source content)
 *   HERESTRING: value/value_len (nonempty source spelling of the operand;
 *               a quoted empty word still has a nonempty spelling; an
 *               expandable word can receive incoming SUBST edges before
 *               its READ edge supplies owner)
 *   ENVVAR:    name/name_len, value/value_len (borrowed assignment spelling;
 *              ENVVAR_APPEND distinguishes `+=` from `=`); ENV_READ uses a
 *              logical name and NULL/zero value instead of an assignment
 *
 * Fields ordinarily borrow source spans. ENV_READ names can instead borrow
 * the caller's graph workspace; preserve it until those names are no longer
 * used, or copy the logical names before reusing the workspace.
 * An internal expansion-aware graph's
 * RESOLVED_PATH value instead borrows its resolver's decoded payload for the
 * lifetime of that graph. IMPLICIT paths are library-owned and valid for the
 * graph lifetime; no resolver callback or quote removal applies to them.
 * Heredoc delimiter matching applies shell quote
 * removal, but `name` is not a decoded value: one enclosing homogeneous
 * `'...'` or `"..."` pair is elided for display, while mixed-quote,
 * backslash, and ANSI-C spellings retain their source span. Other `value`
 * fields preserve physical source bytes; for `<<-`, use
 * shell_dep_doc_content_length() and
 * shell_dep_doc_write_content() to obtain logical tab-stripped content. Source
 * line boundaries use LF; carriage returns remain significant in both
 * delimiter words and content bytes.
 * An ENVVAR assignment's name and value spans belong to one contiguous source
 * word; its `=` or `+=` delimiter lies between them and can contain escaped
 * line continuations. Quoting can cross that delimiter, so use
 * shell_dep_doc_env_name_length/write for the logical identifier rather than
 * comparing `name` directly.
 */
typedef struct {
  shell_dep_doc_kind_t kind;
  const char *path;
  uint32_t path_len;
  /* FILE path interpretation uses the execution CWD at the operand's
   * expansion point. cwd_absolute distinguishes a real absolute CWD from a
   * relative initial base whose modeled path may look absolute. Unknown CWD
   * or dynamic names cannot establish a static file identity. Other document
   * kinds and IMPLICIT absolute FILE documents leave these fields unused. */
  uint32_t cwd_offset;
  bool cwd_known;
  bool cwd_absolute;
  /* A captured pathname may be based on two covered absolute CWDs.
   * Nonzero denotes the second pool offset plus one; cwd_known stays false.
   * The original open owns this cover, not a later descriptor consumer. */
  uint16_t cwd_alternate;
  const char *name;
  uint32_t name_len;
  const char *value;
  uint32_t value_len;
  uint8_t flags; /* shell_dep_doc_flags_t */
  /* One source occurrence, shared by every descriptor edge for the open. */
  uint8_t path_open_mode; /* shell_dep_path_open_mode_t */
} shell_dep_doc_t;

typedef enum {
  SHELL_FILE_COMPARE_NEWER = 1u,
  SHELL_FILE_COMPARE_OLDER = 2u,
  SHELL_FILE_COMPARE_SAME = 4u,
} shell_dep_file_comparison_kind_t;

/* The equivalent predicate after swapping the two Bash operands. The
 * caller supplies one comparison kind, not a set of alternatives. This
 * preserves the missing-file semantics of -nt/-ot, not just timestamp
 * order; it does not resolve either operand. */
static inline shell_dep_file_comparison_kind_t
shell_dep_file_comparison_swapped(shell_dep_file_comparison_kind_t kind) {
  switch (kind) {
  case SHELL_FILE_COMPARE_NEWER:
    return SHELL_FILE_COMPARE_OLDER;
  case SHELL_FILE_COMPARE_OLDER:
    return SHELL_FILE_COMPARE_NEWER;
  case SHELL_FILE_COMPARE_SAME:
    return SHELL_FILE_COMPARE_SAME;
  }
  return kind;
}

/* One possible binary metadata observation. FILE_COMPARE connects its CMD
 * owner; FILE_LEFT and FILE_RIGHT connect distinct FILE operand occurrences
 * in order, even when both path spellings are equal. Empty operand
 * documents retain their spelling, even when no filesystem lookup is needed.
 * Known empty paths set empty_operands, not the FILE document's
 * SHELL_DEP_DOC_FLAG_EXPANSION_FAILED flag.
 * A resolved-empty dynamic operand retains DYNAMIC_NAME and has no file
 * identity; its empty_operands bit records certainty, so it does not contribute
 * unresolved-path output. Other operand flags follow the owning command's
 * expansion context: wildcard/brace spellings are literal in [[ ... ]].
 * Several bits denote alternative dynamic builtin operator interpretations. */
typedef struct {
  uint8_t predicates;
  uint8_t empty_operands; /* Bit 0 left, bit 1 right: known empty pathname. */
} shell_dep_file_comparison_t;

typedef struct {
  shell_dep_node_type_t type;
  /* One-based occurrence of a source node in a bounded execution expansion.
   * Zero means the source node executes at most once in this graph. Repeated
   * occurrences borrow the same source spans but remain distinct nodes. */
  uint32_t execution_ordinal;
  union {
    shell_dep_cmd_t cmd;
    shell_dep_doc_t doc;
    shell_dep_group_t group;
    shell_dep_endpoint_t endpoint;
    shell_dep_time_t time;
    shell_dep_fd_t fd;
    shell_dep_file_comparison_t file_comparison;
  };
} shell_dep_node_t;

typedef struct {
  uint32_t from;
  uint32_t to;
  shell_dep_edge_type_t type;
  shell_dep_edge_dir_t dir;
  uint32_t flags; /* shell_dep_edge_flags_t */
  /* Descriptor pair for byte routes and setup bindings. FILE_TEST, binary
   * comparison relations and other descriptor-free relations use
   * SHELL_DEP_FD_NONE on both sides. Use it on
   * the non-descriptor side: DOC→owner READ is none→fd, owner→DOC WRITE is
   * fd→none, and PIPE is fd→fd. Shell-word and dynamic-FILE-name SUBST edges
   * terminate at none; an unflagged process-substitution route can instead
   * carry the redirected outer descriptor as its target fd. */
  uint32_t source_fd;
  uint32_t target_fd;
  /* Non-NULL only when the matching descriptor is SHELL_DEP_FD_NAMED. The
   * span is its source spelling without `{}`, `$`, or quote bytes; its
   * logical identity removes escaped physical line endings under Shellsplit's
   * normal source rules. It borrows `cmd`, just like node tokens and document
   * paths. */
  const char *source_fd_name;
  uint32_t source_fd_name_len;
  const char *target_fd_name;
  uint32_t target_fd_name_len;
} shell_dep_edge_t;

/* Scalar assignment from a for binding or a lowered assignment word.
 * The decoded name and value are byte spans in the graph workspace. An
 * empty value has a non-NULL span of length zero. Only a source-certified
 * local restoration or declaration-only binding may use NULL with length
 * zero to establish absence.
 * All assignments to a name share one index.
 * Under the modeled shell options, an assignment preserves the variable's
 * export attribute. Later child processes receive the updated value if the
 * variable was exported on entry. */
typedef struct {
  const char *name;
  const char *value;
  uint32_t name_len;
  uint32_t value_len;
  uint32_t variable_index; /* Less than SHELL_MAX_GROUPS */
  uint32_t before_ordinal;
} shell_dep_scalar_assignment_t;

/* Abstract entry facts constrain the same ordinary scalar domain. EXACT
 * retains the original byte-span convention; the other kinds require NULL
 * value and zero length, except EXCLUDES kinds which carry one excluded
 * nonempty literal and optional additional distinct exclusions. No abstract
 * fact supplies a substitute byte string. */
typedef enum {
  SHELL_DEP_SCALAR_EXACT = 0, /* Known bytes, or explicitly absent. */
  SHELL_DEP_SCALAR_PRESENT,   /* Set, contents (including empty) unknown. */
  SHELL_DEP_SCALAR_NONEMPTY,  /* Set and nonempty, contents unknown. */
  SHELL_DEP_SCALAR_NULLISH,   /* Either absent or set to the empty string. */
  SHELL_DEP_SCALAR_EXCLUDES, /* Set, not equal to the supplied nonempty literal.
                              */
  SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, /* Set, nonempty, not equal to literal. */
} shell_dep_scalar_fact_kind_t;

/* The first excluded literal retains the value/value_len convention. Extra
 * exclusions are inline spans, all distinct, nonempty and NUL-free. */
#define SHELL_DEP_SCALAR_MAX_EXCLUSIONS 4u
typedef struct {
  const char *value;
  uint32_t value_len;
} shell_dep_scalar_literal_t;

/* An application-proved scalar fact at the shell entry boundary (after
 * shell startup), not a script assignment. name and value are byte spans.
 * For EXACT, NULL with value_len == 0 explicitly establishes absence; a
 * non-NULL zero-length value establishes a set but empty scalar. For other
 * kinds, value must be NULL and value_len zero, except EXCLUDES and
 * NONEMPTY_EXCLUDES: value/value_len specify a nonempty excluded literal,
 * NOT the scalar bytes. Only exclusion kinds admit additional exclusions.
 * All structures must be zero-initialized or fully initialized; the spans
 * are borrowed and immutable for the graph lifetime. Omitted names are UNKNOWN,
 * never implicitly unset. Only ordinary scalar identifiers are admitted.
 * LANG, LANGUAGE and all LC_ names are excluded from entry facts and
 * lowered assignments, including loop bindings. Variable
 * attributes and shell startup effects are not inferred. */
typedef struct {
  const char *name;
  const char *value;
  uint32_t name_len;
  uint32_t value_len;
  shell_dep_scalar_fact_kind_t kind; /* Zero preserves exact fact semantics. */
  uint32_t additional_exclusion_count;
  shell_dep_scalar_literal_t
      additional_exclusions[SHELL_DEP_SCALAR_MAX_EXCLUSIONS - 1u];
} shell_dep_entry_scalar_t;

/* Ordered static-analysis observations, not executable instructions. The
 * original command-segment ordinals and graph topology are unchanged.
 * Operations are in bounded lowering order. Pipeline stage order is source
 * order, not a claim of runtime scheduling; predicate reads mirror the
 * graph observation inventory rather than an instruction-level chronology.
 * An ordinal identifies the next command segment, or the final ordinal + 1
 * after the last segment. */
#define SHELL_SAIR_MAX_OPERATIONS 8192u
#define SHELL_SAIR_MAX_ACTIVE_FUNCTIONS 8u
#define SHELL_SAIR_NO_SELECTION UINT32_MAX

typedef enum {
  SHELL_SAIR_SCALAR_READ = 1,
  SHELL_SAIR_SCALAR_ASSIGNMENT,
  SHELL_SAIR_VALUE_COMPOSITION,
  SHELL_SAIR_COMMAND_OCCURRENCE,
  SHELL_SAIR_PREDICATE_EVALUATION,
  SHELL_SAIR_CASE_SELECTION,
  SHELL_SAIR_BRANCH_SELECTION,
  SHELL_SAIR_LOOP_TRANSFER,
  /* A complete actual positional-vector expansion at a for-list header.
   * index is field cardinality, including zero; subsequent exact field
   * observations retain original source coordinates and order. */
  SHELL_SAIR_POSITIONAL_LIST,
  /* A reached function declaration installs its source identity. The
   * declaration does not execute the body; index is its source start,
   * detail is one plus the exact raw result (successful declaration). */
  SHELL_SAIR_FUNCTION_DEFINITION,
  /* Call/return markers own activation boundaries without inventing an
   * external execution node. index names the reached declaration's offset;
   * CALL detail is actual argument count, RETURN detail is encoded raw status.
   */
  SHELL_SAIR_FUNCTION_CALL,
  SHELL_SAIR_FUNCTION_RETURN,
  /* Explicit reached return builtin at its own source coordinates; index
   * names the activation's declaration and detail is one plus raw byte. */
  SHELL_SAIR_FUNCTION_RETURN_REQUEST,
  /* A sole tested function activation supplies a guard truth after its
   * lexical pipeline negation; index is the reached call source offset. */
  SHELL_SAIR_FUNCTION_PREDICATE,
  /* One complete mixed for-list snapshot. index counts actual fields
   * contributed by all lexical words, including zero-field vectors. */
  SHELL_SAIR_POSITIONAL_MIXED_LIST,
  /* A reached compound's completed aggregate byte, distinct from its
   * guard predicate and the raw byte of any command inside its body.
   * index is the compound source start; detail is one plus the byte, or
   * zero when the aggregate is unknown. */
  SHELL_SAIR_COMPOUND_RESULT,
  /* A standalone inverted function invocation. The preceding RETURN
   * retains its raw byte. index is the exact lexical negation count;
   * detail is the completed aggregate status encoding. */
  SHELL_SAIR_FUNCTION_STATUS,
  /* A named local declaration saves one preexisting exact binding.
   * SAVE index is the variable slot; detail is the declaration assignment
   * index. RESTORE index is the restoring assignment index; detail is one
   * plus the owning declaration assignment index. Its source is the local
   * declaration operand, not a second invocation of the declaration. */
  SHELL_SAIR_LOCAL_SAVE,
  SHELL_SAIR_LOCAL_RESTORE,
  /* A second declaration of the same named binding in this activation.
   * Coordinates and indices match LOCAL_SAVE, but no new saved delta
   * exists and the original restoration owner is unchanged. */
  SHELL_SAIR_LOCAL_REDECLARE,
  /* A complete declaration-operand expansion snapshot, before any named
   * binding change. index is operand count; detail is first assignment index.
   * Nonempty RHS observations carry their forward assignment links. */
  SHELL_SAIR_LOCAL_BATCH,
  /* A declaration without RHS that preserves a proved binding state.
   * It completes the local builtin, not a byte-producing assignment. */
  SHELL_SAIR_LOCAL_BINDING,
  /* Successful bounded printf -v state transfer. The preceding command
   * occurrence retains actual argv; index names the resulting assignment.
   * Source is the real invocation, not an invented shell assignment word. */
  SHELL_SAIR_PRINTF_STORE,
  /* One actual expanded argv vector for a single source operand. index
   * is field count (zero permitted), value is canonical netargv bytes.
   * Unlike scalar composition this never invents a one-field join. */
  SHELL_SAIR_ARGUMENT_VECTOR,
  /* One independently resolved ordinary arithmetic write, immediately
   * after the actual command. index is its scalar assignment; detail is
   * the encoded raw command result, not the written scalar's truth. */
  SHELL_SAIR_ARITHMETIC_STORE,
  /* Source-owned local parser-cursor reset and matching activation unwind.
   * Neither represents a child command. Reset publishes raw success;
   * restoring the hidden cursor does not publish a command status. */
  SHELL_SAIR_GETOPTS_LOCAL_RESET,
  SHELL_SAIR_GETOPTS_LOCAL_RESTORE,
  /* Completed parent getopts cursor transfer. index is the reached
   * command ordinal; detail packs the next argument and byte offset.
   * value is the exact selected OPTARG binding, absent or set, not the
   * ordinary option destination or the raw command status. */
  SHELL_SAIR_GETOPTS_STEP,
  /* One selected ordinary destination or OPTARG assignment of that step.
   * index is its scalar assignment; detail distinguishes the actual
   * option write from the optional-argument binding (including unset). */
  SHELL_SAIR_GETOPTS_STORE,
  /* A reached exact standalone OPTIND=1 assignment to a cursor already
   * owned by this activation. This does not save another caller cursor. */
  SHELL_SAIR_GETOPTS_RESTART,
  /* A reached arithmetic-for header phase at the actual source header.
   * index is the lexical for owner; detail encodes phase, empty, truth and
   * write presence, not a command return. Separate store records own bytes. */
  SHELL_SAIR_ARITHMETIC_FOR_PHASE,
  /* One independently checked actual scalar store of a reached header
   * expression. index is its scalar assignment; detail is the header phase
   * tag, not command status. Source is the exact expression field. */
  SHELL_SAIR_ARITHMETIC_FOR_STORE,
  /* Independently completed actual arithmetic-for body, with transfer and
   * compact completed body byte kept separate from header expression truth. */
  SHELL_SAIR_ARITHMETIC_FOR_BODY_RESULT,
  /* A source-owned whole indexed-array literal replacement. index is the
   * actual name width; detail is distinct populated cardinality. The exact
   * sparse key/value inventory is reborrowed from this immutable source. */
  SHELL_SAIR_SPARSE_ARRAY_REPLACE,
  /* A complete actual defined-subscript vector in one quoted for-list
   * source word. index is its cardinality; following exact field snapshots
   * keep this source role rather than pretending to be positional slots. */
  SHELL_SAIR_SPARSE_ARRAY_KEYS,
  /* A whole quoted actual indexed-array element operand, not a byte-copy
   * scalar read. index contains the low 32 bits of the selected key, detail
   * the high 31 bits plus bit 31 for presence. A missing key is retained as
   * such, even when its quoted value is exactly empty. */
  SHELL_SAIR_SPARSE_ARRAY_ELEMENT_READ,
} shell_sair_operation_kind_t;

typedef enum {
  SHELL_SAIR_VALUE_NONE = 0,
  SHELL_SAIR_VALUE_EXACT,
  SHELL_SAIR_VALUE_PRESENT,
  SHELL_SAIR_VALUE_NONEMPTY,
} shell_sair_value_kind_t;

typedef enum {
  SHELL_SAIR_TRANSFER_BREAK = 1,
  SHELL_SAIR_TRANSFER_CONTINUE,
} shell_sair_transfer_kind_t;

/* SCALAR_READ detail describes when an ordinary expansion retains bytes
 * from the scalar. Zero records a read with no copy certificate. The
 * conditional kinds still require proof of the binding at the observation. */
typedef enum {
  SHELL_SAIR_READ_COPY = 1u,
  SHELL_SAIR_READ_COPY_IF_SET,
  SHELL_SAIR_READ_COPY_IF_NONEMPTY,
  /* A sole fragment emits only retained scalar bytes. Its owning exact
   * composition must be nonempty before this read contributes an origin. */
  SHELL_SAIR_READ_COPY_IF_OUTPUT,
} shell_sair_read_detail_t;

/* A scalar assignment record that also completes a reached assignment-only
 * command. Earlier words in that command retain the incoming status; a
 * for-list binding is not itself a completed command. */
#define SHELL_SAIR_ASSIGNMENT_COMMAND_END 1u

typedef struct {
  shell_sair_operation_kind_t kind;
  uint32_t before_ordinal;
  uint32_t source_offset, source_length; /* within graph.sair_source */
  /* SCALAR_ASSIGNMENT: assignment index; detail is zero or
   * SHELL_SAIR_ASSIGNMENT_COMMAND_END. COMMAND_OCCURRENCE: graph node ID;
   * COMMAND_OCCURRENCE detail is zero when no exact raw return is supplied,
   * otherwise one plus the certified raw status byte of that invocation.
   * PREDICATE_EVALUATION: final guard segment ordinal (detail is the
   * post-negation truth); CASE_SELECTION: first selected arm header offset
   * (subsequent ;& bodies follow without retesting; ;;& resumes pattern
   * matching using the original selector, not a fresh scalar read);
   * BRANCH_SELECTION: selected list start; LOOP_TRANSFER: owning loop
   * keyword offset (detail is shell_sair_transfer_kind_t). Case and branch
   * use SHELL_SAIR_NO_SELECTION for no selected list. Otherwise index/detail
   * are zero except for the following word observations.
   * POSITIONAL_LIST index is its complete proved field count; no value
   * bytes are attached to the marker itself.
   * SCALAR_READ detail is shell_sair_read_detail_t or zero. A nonzero
   * index is the one-based fragment number for an eligible scalar transform
   * (counting all dynamic fragments, including non-read fragments). It
   * contributes an origin only if that bit is proven by its composition,
   * independently of any literal, generated or other scalar bytes.
   * SCALAR_READ uses value/value_len for the
   * logical name, not contents; predicate reads mirror graph ENV_READ and
   * never carry copy evidence.
   * VALUE_COMPOSITION records the derived value or its precision. Its
   * index is a mask of fragments proved to copy nonempty scalar bytes
   * (bit zero corresponds to fragment one). Its detail is one plus the
   * assignment index for a consumed dynamic for-list snapshot, otherwise zero.
   * The observation precedes the binding; neither the observed bytes nor the
   * scalar state are duplicated. PRESENT denotes one known-cardinality value
   * with unknown bytes (possibly empty), NONEMPTY adds a proof that its length
   * is positive. */
  uint32_t index, detail;
  shell_sair_value_kind_t value_kind;
  const char *value;
  uint32_t value_len;
} shell_sair_operation_t;

typedef struct {
  shell_dep_node_t nodes[SHELL_DEP_MAX_NODES];
  uint32_t node_count;
  shell_dep_edge_t edges[SHELL_DEP_MAX_EDGES];
  uint32_t edge_count;
  uint32_t status;
  shell_dep_cwd_buf_t cwd_buf; /* Fixed 16KB buffer for unique CWD strings */
  /* Assignments in execution order. Before each command, apply the
   * entries with before_ordinal <= the node's execution_ordinal, keeping
   * the last value per name. The complete array gives the assignments
   * through script exit. NULL when there are no assignments. */
  const shell_dep_scalar_assignment_t *scalar_assignments;
  uint32_t scalar_assignment_count;
  /* Entry assumptions, distinct from effects of the script. Borrow the
   * immutable caller array and its spans for the graph lifetime. Entry facts
   * occupy variable indices [0, entry_scalar_count); later assignments to
   * the same names reuse those indices. Empty for ordinary entry points. */
  const shell_dep_entry_scalar_t *entry_scalars;
  uint32_t entry_scalar_count;
  /* Borrowed SAIR operation sequence for successful bounded lowering. The
   * source and caller workspace must remain immutable and alive. Scalar reads
   * in non-command operations (including for headers and case selectors) are
   * dependencies in this sequence, not command-argv observations. The sequence
   * can be nonempty even when there are no reached commands. A successful
   * empty lowering retains its source with NULL operations and zero count. */
  const char *sair_source;
  uint32_t sair_source_len;
  const shell_sair_operation_t *sair_operations;
  uint32_t sair_operation_count;
  /* Caller-enforced entry assumptions, not effects produced by the script.
   * NULL means entry limits were not supplied. Borrow as in parse limits. */
  const shell_dep_entry_resource_limits_t *entry_resource_limits;
  /* Successful source graph retained output setup independently of bytes. */
  bool output_opens_captured;
  /* Successful source graph also retained input setup independently. */
  bool input_opens_captured;
  /* The caller's encoded entry umask copied from parse limits. */
  uint16_t entry_umask;
  /* Entry option values retained from the successful source parse. */
  uint8_t entry_editor_options;
  /* Immutable caller assertion, copied only on successful source parse. */
  bool entry_fixed_errexit;
  uint8_t entry_character_mode;
  bool entry_fixed_no_monitor;
  bool entry_fixed_no_localvar_inherit;
  /* Executor establishes an initial OPTIND=1 and a reset hidden option byte
   * cursor. A displayed value alone is not this premise. Later reached
   * getopts updates the cursor; this is not a frozen option. */
  bool entry_fresh_getopts_cursor;
  /* Executor attests the source's literal indexed-array assignment target
   * begins mutable, ordinary, with no associative/nameref/integer/readonly
   * attributes. No array content or values are assumed at entry. */
  bool entry_plain_indexed_array_target;
} shell_dep_graph_t;

/**
 * Validation result - checked by shell_dep_graph_validate
 */
#define SHELL_DEP_MAX_VALIDATE_ERRORS 16

typedef struct {
  bool valid;
  uint32_t error_count;
  struct {
    uint32_t edge_idx;
    char msg[96];
  } errors[SHELL_DEP_MAX_VALIDATE_ERRORS];
} shell_dep_graph_validation_t;

/* --- API --- */

/* Classify the entire operand suffix of one static direct or
 * command-search invocation, not the syntax of an arbitrary argument. A
 * positive result has exactly one authored word after the effective
 * executable and that word denotes the current positional frame. This
 * does not bind that frame to entry, or imply an exact output length. */
shell_positional_word_t shell_dep_positional_tail(const shell_dep_node_t *node)
    SHELL_NONNULL(1);

/* Compact edge IDs ordered by the original graph. Slot zero is stdout,
 * slot one stderr. The two ordered spans grow from opposite ends of the
 * same array: an edge belongs to at most one stream. */
typedef struct {
  uint16_t ids[SHELL_DEP_MAX_EDGES];
  uint16_t count[2];
} shell_dep_pipe_streams_t;

/* stream is 0 or 1 and index is less than count[stream]. */
static inline SHELL_NONNULL(1) uint16_t
    shell_dep_pipe_stream_edge(const shell_dep_pipe_streams_t *streams,
                               unsigned stream, unsigned index) {
  return streams->ids[stream ? SHELL_DEP_MAX_EDGES - 1u - index : index];
}

/* Project a complete, validated retained graph without reconstructing
 * syntax or interpreting a utility. Index only direct standard-stream PIPE
 * edges whose endpoints are named simple CMDs. This is post-setup topology,
 * not invocation reachability, byte provenance, or a scheduler.
 * graph and out do not overlap. The index borrows edge IDs, not pointers. */
void shell_dep_pipe_streams_build(const shell_dep_graph_t *graph,
                                  shell_dep_pipe_streams_t *out)
    SHELL_NONNULL(1, 2);

/* Project the same positive direct stream edges for this literal
 * receiving descriptor instead of stdin. target_fd is numeric and not a
 * synthetic named-descriptor sentinel. A different local descriptor on
 * the same owner is a different relation, even if it aliases the pipe.
 * Output spans retain the graph's edge order and the same ownership. */
void shell_dep_pipe_streams_build_to_fd(const shell_dep_graph_t *graph,
                                        uint32_t target_fd,
                                        shell_dep_pipe_streams_t *out)
    SHELL_NONNULL(1, 3);

/* Demand-built auxiliary-only receiver index. Occurrences are indexed once,
 * by literal target descriptor and original standard output stream; the
 * actual descriptor number does not size any allocation or array. */
#define SHELL_DEP_PIPE_RECEIVER_BUCKETS 64u
typedef struct {
  uint16_t heads[SHELL_DEP_PIPE_RECEIVER_BUCKETS];
  uint16_t next[SHELL_DEP_MAX_EDGES];
} shell_dep_pipe_receivers_t;

/* Same graph/ownership contract as pipe_streams_build. Retain numeric
 * receiving fds >= 3, using one link per edge and preserving graph order. */
void shell_dep_pipe_receivers_build(const shell_dep_graph_t *graph,
                                    shell_dep_pipe_receivers_t *out)
    SHELL_NONNULL(1, 2);

/* Use target_fd in [3, SHELL_DEP_FD_MAX], source_fd 1 or 2. Returns
 * an opaque cursor; hold this selector and the unchanged graph/index for
 * subsequent calls to pipe_receivers_next. */
uint16_t shell_dep_pipe_receivers_begin(const shell_dep_pipe_receivers_t *index,
                                        uint32_t target_fd, unsigned source_fd)
    SHELL_NONNULL(1);

/* Return the next selected edge or graph->edge_count if exhausted.
 * The caller supplies the cursor obtained by begin or a previous next.
 * Hash hits are candidates only; original edge endpoints remain authoritative.
 */
uint32_t shell_dep_pipe_receivers_next(const shell_dep_graph_t *graph,
                                       const shell_dep_pipe_receivers_t *index,
                                       uint32_t target_fd, unsigned source_fd,
                                       uint16_t *cursor) SHELL_NONNULL(1, 2, 5);

/* For each named simple consumer, store the lowest retained stdout-to-stdin
 * edge ID plus one if the edge joins both definite local pipe pairs to their
 * own original direct endpoints. Otherwise store zero. out has
 * SHELL_DEP_MAX_NODES entries, disjoint from the complete graph and its
 * unchanged streams index. This is a binding witness, not exclusive byte
 * provenance or proof that either endpoint runs. O(nodes + stdout edges). */
void shell_dep_pipe_direct_stdin_sources(
    const shell_dep_graph_t *graph, const shell_dep_pipe_streams_t *streams,
    uint16_t *out) SHELL_NONNULL(1, 2, 3);

/* Project the selected producer stream, source_fd is 1 or 2. Stderr lacks
 * a second local pair; instead require a retained fd-2 edge into the
 * consumer's definite original direct pipe. The other preconditions and
 * the edge-plus-one representation are the same as for stdout. */
void shell_dep_pipe_direct_stdin_sources_for_fd(
    const shell_dep_graph_t *graph, const shell_dep_pipe_streams_t *streams,
    unsigned source_fd, uint16_t *out) SHELL_NONNULL(1, 2, 4);

/* Require the unchanged graph and its streams index. mate references
 * SHELL_DEP_MAX_EDGES writable uint16_t slots and overlaps neither input.
 * For each indexed edge, zero means no opposite stream on that directed
 * pair; otherwise mate is the earliest opposite graph edge ID plus one.
 * Other slots are unspecified. Build in O(V+E), without allocations. */
void shell_dep_pipe_stream_mates(const shell_dep_graph_t *graph,
                                 const shell_dep_pipe_streams_t *streams,
                                 uint16_t *mate) SHELL_NONNULL(1, 2, 3);

/**
 * Parse a shell command into a dependency graph.
 *
 * Pointers in the output graph (tokens, paths, names, values) reference the
 * original `cmd` string, except where a field's own contract says otherwise.
 * The caller must ensure `cmd` remains valid and unmodified for the lifetime
 * of the graph. The scalar assignment table and its decoded spans borrow
 * caller workspace, which must stay alive and unmodified while in use.
 *
 * Subshell parsing is internally limited to 16 levels (defense-in-depth).
 * Returns SHELL_DEP_EPARSE when that limit is exceeded.
 * Returns SHELL_DEP_ETRUNC and sets SHELL_DEP_STATUS_TRUNCATED when a caller
 * limit or fixed parser limit prevents the complete graph from being stored.
 * A capacity stop may retain a consistent partial graph. If construction or
 * descriptor resolution cannot complete safely, counts and CWD storage length
 * are cleared instead; the status remains TRUNCATED, never ERROR.
 * Syntax-analysis exhaustion supplies no qualified prefix and returns this
 * same truncation outcome with empty counts and CWD storage.
 * SHELL_DEP_OK can carry SHELL_DEP_STATUS_UNRESOLVED_ARITHMETIC: direct
 * dependencies and later syntax are retained, but semantic effect coverage
 * and downstream execution-state proofs are not complete.
 * On input or parse errors, writable output counts are cleared and
 * SHELL_DEP_STATUS_ERROR is set.
 *
 * The graph models simple-command lists, pipelines, and brace, subshell,
 * `if`, and `case` groups. Case dispatch tests static patterns in source
 * order. Alternatives accept literals and an active star. Separated stars
 * and active question marks use up to 256 projected bytes; bracket patterns
 * use the bounded scalar subset (65 projected bytes). Explicit ASCII members,
 * the portable digit class and portable collating symbols are supported.
 * Additional standalone named classes use required membership and
 * empty-selector proofs, not arbitrary locale nonmembership. A single
 * explicit UTF-8 set can retain compatible ASCII members in both modes.
 * Positive extglob groups can be sequenced or nested within 128 source
 * bytes and four group levels, with ordinary wildcards, explicit ASCII or
 * UTF-8 set members, and portable collating symbols. Composed named
 * classes use required witnesses; simple alphanumeric ranges contribute
 * only possible matches, independent of executor collation. A single
 * outer negative group may have static literal affixes. The executor must have
 * extglob enabled for that syntax. A known selector's dispatch must agree in
 * C/POSIX and UTF-8 modes.
 * `;&` enters the following arm and `;;&` resumes testing the original
 * selector when the continuation can be proved. `;;` exits regardless
 * of body status. A selected empty arm or a case with no match succeeds.
 * Dynamic patterns and proofs requiring arbitrary locale membership
 * or range membership are outside the ordinary graph's subset.
 * The same bounded extglob subset is available on the static right operand
 * of `[[ == ]]` and `[[ != ]]` without an extglob startup requirement.
 * Ambiguous character-mode results leave both conditional paths possible.
 * The CASE group reports unresolved selectors, uncertain selection, and
 * precision lost at completion joins. Retained lexical commands remain
 * available independently of their effects.
 * Bash's reserved `time` prefix produces one TIME node and structural TIME
 * edge to the measured pipeline root. `report_fd` identifies the shell-owned
 * timing report descriptor; a distinct WRITE, APPEND, PIPE, or substitution
 * edge records a concrete report route. Path-dependent routes use
 * SHELL_TIME_REPORT_MULTIPLE without discarding alternatives. The TIME edge
 * itself does not claim byte flow.
 * Proven unreachable stages retain syntax and structural relationships, but
 * have no effective assignment, descriptor setup, byte-flow, or substitution
 * effects. Runtime-unknown branches retain possible effects; this is not
 * runtime execution or general builtin evaluation. Unreachable timing nodes
 * retain their TIME topology with an unavailable report route. Malformed and
 * unsupported syntax is rejected even in unreachable stages.
 * Runtime-dependent redirect setup adds possible failure to a proved command
 * or compound outcome, never success before negation. A statically known
 * descriptor failure (including a statically empty filename) preserves
 * argument and assignment-value expansions,
 * which precede a simple command's redirects even when their words appear
 * later in the source. It also preserves earlier redirect operand expansions
 * and setup, but suppresses later redirect operands and the command or
 * compound body. A
 * compound's setup failure bypasses its negation and retains its entry
 * directory rather than a directory reached by its body; a simple command's
 * returning setup failure is negated normally.
 * An argv-less command normally returns its last executed substitution status
 * (success when none ran). Bash instead runs its redirect setup in a child
 * when any redirect targets fd 0 or a named FD, including self-duplication and
 * later redirects. Successful child setup returns success independently of
 * substitution status. Redirect expansion errors fail that child, while
 * assignment-value errors still affect the parent. Parent assignments remain
 * visible, but the child's descriptor allocations and changes do not persist.
 * Unquoted named-FD duplication operands follow the current shell's IFS.
 * A proved all-decimal separator set produces a known setup failure. Partial
 * or unresolved decimal splitting returns SHELL_DEP_EPARSE rather than
 * guessing a numeric descriptor. Double-quoted `$name` / `${name}` operands
 * bypass splitting and retain their ordinary binding contract. IFS changes
 * follow the same outcome and scope lifetime as descriptor bindings.
 * Bash descriptor moves (`n>&m-` / `n<&m-`) copy the binding as a whole and
 * close m only after successful duplication. Self-moves are no-ops, including
 * on a closed numeric descriptor. A trailing source dash outside a completed
 * quoted fragment selects move syntax (`3-`, `"3"-`, `3\\-`); a quoted
 * whole `"3-"` is instead an ordinary word, which is a legacy pathname for
 * bare `>&word` and a setup failure with an explicit destination descriptor.
 * Exact allocated-descriptor references such as `${fd}-` and `"$fd"-` are
 * supported; general runtime descriptor evaluation remains unsupported.
 * If known IFS splitting removes every digit from an unquoted reference,
 * its literal suffix yields `-` and closes the destination instead. Partial
 * or unresolved decimal splitting remains unsupported; quoted references
 * bypass splitting.
 * Numeric moves save their source close for restoration only if the
 * destination was already open. A newly allocated named destination also
 * saves it. Otherwise the source close survives an ordinary command or a
 * compound, and even a later redirect failure, unless an earlier temporary
 * redirect had already saved that source. Saved source closes are restored
 * even when a later redirect fails by copying that locally closed source.
 * Successful descriptor-only exec
 * keeps both effects. Named variables keep their value; their physical slot
 * is closed and may be reused. Setup uses existing FD_OPEN duplication and
 * FD_CLOSE edges, while byte-flow edges use the resulting effective routes.
 * Temporary undo runs in reverse registration order, restoring from each
 * live physical save and disposing it after successful restoration. Later
 * allocations, closes, or moves can reuse or overwrite those slots.
 * Descriptor-only exec discards ordinary undo but restores overwritten
 * shell-owned scratch descriptors. A failed restoration stops that undo list:
 * its target remains unchanged, and older saves remain live. This does not
 * change the command body's status or prevent independent enclosing scopes from
 * performing their own cleanup. Conditional named bindings retain their
 * associated physical/private slot and resource together; byte-flow
 * alternatives are united only after resolving each association in its own
 * execution version. A later redirect or redirect-operand substitution may
 * use a save created earlier in that setup; ordinary argument substitutions
 * run before setup and cannot see it. Direct external-command setup creates
 * no undo saves, but can use saves inherited from an active enclosing group.
 * Runtime dispatch retains separate builtin and external setup versions,
 * including each version's scratch allocations and setup failures. Argv-less
 * fd 0/named-FD setup likewise creates no undo saves in its child. Returning
 * outcomes and timing reports preserve these versions through publication;
 * ordinary argv expansions still precede both setup variants.
 * Failed setup uses ordinary numeric undo in current-shell setup, including on
 * descriptor-only exec. It reads the live saves from that reached prefix, so
 * a closed save can stop restoration and leave an earlier temporary route
 * installed. Timing reports exclude successful cleanup when setup never
 * reached the body. Byte-flow edges also include shell-owned setup/undo
 * diagnostics, including parameter/arithmetic expansion and known
 * readonly-assignment errors: their CMD/GROUP
 * owner and source fd 2 identify the stderr capability at the failure point,
 * before cleanup or later redirects. Such an edge does not imply that the
 * command body executed. Diagnostics can feed a substitution, pipe, file, or
 * inherited descriptor; closed/read-only stderr emits no bytes.
 * Argument/RHS expansion diagnostics use entry stderr; redirect operands and
 * expandable here-documents use stderr after preceding redirects, before the
 * current redirect and before cleanup. Expansion failure syntax retains a
 * possible diagnostic route without evaluating variable or arithmetic values.
 * Optimized `$(<word)` and supported legacy backtick file readers also
 * retain possible open/read diagnostics,
 * even when pathname resolution removes their stdout content flow. Those
 * diagnostics use the enclosing expansion phase's stderr; the read failure
 * remains local to the substitution. Resolving a pathname does not prove I/O
 * success or remove these possible routes.
 * Assignment errors use pre-redirection stderr. A failing argv-less readonly
 * assignment prevents its redirects, while a readonly executable prefix may
 * still execute the command. Rejected temporary prefixes skip their RHS;
 * assignment-only and export forms expand it before rejection. Failed
 * assignments retain syntax but do not contribute effective ENV edges.
 * Dispatch depends on argv after expansion, not syntactic command words.
 * When every command word can disappear, both assignment-only and executable
 * alternatives remain possible: rejected RHS substitutions are retained only
 * on the former, without terminating the latter's continuation. A quoted empty
 * scalar word is an argv entry; an unquoted expansion or quoted "$@" can
 * instead produce no entries. Empty process fragments produce no pathname;
 * wholly unquoted empty-process words disappear before command/wrapper and
 * builtin-argument selection. Quoted name enumeration with * and defaulted
 * positional lists (-/:-) retain at least one entry. Quoted positional-list
 * error operators (?/:?) either retain an entry or abort expansion; an abort is
 * not an assignment-only dispatch. These presence proofs do not imply exactly
 * one argument or resolve command identity. Successful argv-less stages have no
 * default body streams; their explicit setup and pipeline connections remain
 * represented. Possible filesystem and implicit asynchronous-stdin open
 * failures retain diagnostic alternatives without asserting that the open
 * actually failed. Completed named allocations can survive a later setup
 * failure. Descriptor existence is tracked separately from read/write
 * capability: duplicating a live read-only FD succeeds even though subsequent
 * writes, including timing reports, are unavailable. CWD tracking follows
 * execution outcomes. A statically recognized current-shell cd is an ordinary
 * CMD node with a CWD self-edge, including through command/builtin wrappers;
 * callers need not reconstruct directory changes from its argv. Its words
 * and redirects use the incoming CWD, before its transition is committed:
 * unreachable transitions leave it unchanged. A conditional brace body tracks
 * its own executing-path directory; its continuation keeps a known CWD only
 * when paths reaching that continuation agree. Terminated paths do not
 * contribute; input-unit abort paths retain their directory when recovery
 * reaches a later complete input unit. A supported static absolute `cd` can
 * restore a known directory after an ambiguous or dynamic transition. No
 * filesystem success is inferred beyond the existing lexical cd model.
 * Subshells, background stages, pipelines and substitutions never export CWD
 * changes. Skipped descriptor-duplication operands retain nested substitution
 * syntax without inventing a FILE resource or an effective
 * descriptor/substitution edge. Active runtime-expanded duplication targets
 * remain unsupported. Recognized unsupported declaration attributes (array,
 * nameref, integer or readonly) and static shopt mutations return
 * SHELL_DEP_EUNMODELED after strict syntax validation. Loops, `select`,
 * `coproc`, function declarations, array assignments, references and element
 * targets, and unmodeled current-shell forms
 * (`mapfile`/`readarray`, `wait -p`, Readline-enabled `read -e`/`-E`, and
 * mutating arithmetic expansions) return SHELL_DEP_EPARSE, as do active
 * parameter-assignment operators (=/:=), prompt transformations
 * (`${value@P}`), and actual indirect dereferences (`${!ref}`). These can
 * mutate bindings or evaluate value data as shell syntax without a modeled
 * runtime source. Ordinary expansion and prefix-name enumeration do not
 * perform that re-evaluation and remain supported. The same rejection applies
 * to `test`/`[` -v array-variable lookups and unresolved lookup operands.
 * Quoting such a target does not disable its subscript evaluation. Safe dynamic
 * operator roles retain grammar alternatives and captured argument values
 * refine them before body evaluation. Every possible lookup must satisfy the
 * scalar-name restrictions, and expression argument cardinality must be known.
 * Static scalar queries and non-evaluating string/file predicates are
 * supported. Declaration operands recognize assignments after quote removal and
 * empty process-fragment elision. Scalar writes invalidate the same named
 * bindings as plain spellings; integer/protected/readonly restrictions still
 * apply. ENVVAR names retain their raw spans and decode through the name
 * accessors. This does not change lexical command-prefix assignment
 * recognition. A successful whole-variable unset of a resettable predefined
 * Bash getter, integer, or array is retained in the path-local execution
 * journal. Later writes in that shell and its descendants are ordinary scalar
 * writes. Command, backtick, and process substitutions inherit the path's
 * capability mask, separately from physical descriptor imports. Child-local
 * changes do not publish into their parent. A conditional unset, a child-shell
 * unset observed from its parent, or a join which can retain the original
 * predefined binding does not establish that proof. Automatically recreated,
 * unset-rejected, readonly, and executor-frozen variables never acquire it.
 * This is shell-state semantics, not a source-only tokenizer decision.
 * `getopts` likewise rejects integer/protected or runtime-expanded destinations
 * and unknown operand cardinality before its target. Quoted runtime optstrings
 * must leave every possible target position safe (including an expanded --).
 * Ordinary scalar destinations and static invalid-target error paths remain
 * supported. These checks belong to the shared source-semantics boundary, not
 * descriptor-route validation.
 * Unmodeled Bash `[[ …
 * ]]`,
 * dynamic or mutating arithmetic commands, `$"…"`, and `;&` / `;;&` forms
 * are also rejected. Surviving
 * non-ASCII ANSI-C Unicode escapes are also rejected because their bytes
 * depend on an unmodeled execution locale. Escapes discarded after a decoded
 * NUL do not contribute a locale requirement. ASCII Unicode escapes and byte
 * escapes remain supported.
 * Active legacy backtick bodies requiring Bash's escape-layer removal return
 * SHELL_DEP_EPARSE: raw borrowed spans cannot model their decoded nested
 * source. This covers escapes before $, backticks, backslashes, and newlines,
 * plus double quotes under enclosing double quoting. Ordinary backticks and
 * escapes whose slash survives into the nested shell remain supported; quoted
 * literal backticks are data. Use $(...) for nested substitutions without this
 * layer.
 *
 * Command, backtick, process, and Bash file-command substitutions are
 * represented as dynamic I/O: direct SHELL_EDGE_SUBST edges when one
 * execution endpoint or FILE document supplies the stream, or
 * WRITE→ENDPOINT→SUBST paths when several producers or descriptor routing
 * must be retained. Unquoted heredoc bodies receive the same command and
 * backtick-substitution analysis; quoted delimiters keep their body literal.
 * SUBST marks runtime-generated topology;
 * `SHELL_DEP_EDGE_FLAG_SUBST_SHELL_WORD` identifies the subset where bytes
 * become shell-word content and callers may submit it to a later Shellgate
 * pass. `SHELL_DEP_EDGE_FLAG_SUBST_DYNAMIC_NAME` instead supplies a FILE
 * document pathname and must not request that inspection. Unflagged SUBST
 * edges are dynamic descriptor routes. Neither kind by itself means that a
 * receiving program executes those bytes: process
 * substitution is ordinary I/O, while an interpreter such as `sh` reading that
 * descriptor as source is application-level semantics. A process substitution
 * used as an ordinary word is not itself a redirect:
 * `<(producer)` retains a producer-to-command SUBST relation with no target
 * descriptor, while `>(consumer)` retains the nested command graph without
 * claiming that the outer program writes a particular descriptor to it.
 * In a redirect operand, a matching pair establishes the descriptor route:
 * `< <(producer)` supplies the redirect fd and `> >(consumer)` receives it.
 * This direct route requires the whole operand to be one process substitution.
 * If a named-FD process substitution's nested command redirects away that
 * inherited stream, its internal ENDPOINT retains the FD_OPEN setup without
 * inventing byte flow; a later exact `$name` descriptor use materializes the
 * actual SUBST or WRITE edge. If a replacement redirect removes the last
 * consumer of a process-input pipe, its remaining producers retain a
 * one-sided process-pipe ENDPOINT, not a transfer to the replaced descriptor.
 * Composite operands such as `prefix<(producer)` retain a dynamic FILE document
 * and the nested commands, without inventing a stream route or treating their
 * stdout as pathname bytes. Command substitutions within that filename still
 * supply pathname bytes through SUBST_DYNAMIC_NAME edges.
 * A cross-direction pair such as `< >(consumer)` or `> <(producer)` still
 * installs a pipe descriptor and retains the nested graph. It establishes no
 * byte transfer between those peers: they share a resource with two readers
 * or two writers. `<>` installs both read and write capabilities on the same
 * ENDPOINT, independently of which side the nested command exposes. Its
 * default descriptor is fd 0. Every installation replaces the previous
 * descriptor, including cross-direction pairs and disconnected child streams.
 *
 * READ, WRITE, APPEND, and PIPE edges model the effective descriptor bindings
 * after redirections, descriptor duplication, and descriptor closes have
 * been applied in source order. A recursive substitution contributes an
 * inherited-stream relation only while its relevant descriptor still refers
 * to the original inherited fd; a close or duplication from another fd does
 * not fabricate a SUBST edge. A replaced document remains as a DOC syntax
 * artifact without a stale byte-flow edge. A replaced FILE document retains
 * its FD_OPEN setup-time descriptor binding and carries
 * SHELL_DEP_DOC_FLAG_TRANSIENT when no effective route remains. Replaced
 * heredoc and here-string documents likewise retain their FD_OPEN setup,
 * including input installed but not consumed by a modelled builtin. An
 * expandable document retains its setup-time SUBST flow as well.
 *
 * Bash named descriptors (`{name}>file`) retain the bare descriptor name on
 * their FD_OPEN, FD_CLOSE, and affected routing edges. A whole redirection
 * operand `$name` or `${name}` may reuse that descriptor. Their names use the
 * same source normalization as parsing: only backslash-LF is erased. CR stays
 * significant, including before LF, so it cannot join an identifier across a
 * physical line. General parameter expansion is intentionally not interpreted
 * as a descriptor reference. An unknown, closed, reassigned, or syntactically
 * composite named reference is an error rather than a guessed route, except
 * that a proven physical self-duplication/move is a no-op even on a closed
 * slot. Its variable binding must still be established and unchanged. With
 * Bash's default `varredir_close` behavior, a current-shell builtin and a
 * non-isolated brace-group redirect tail retain an open named binding in that
 * shell. External-command redirects run in a child: neither named allocations
 * nor unsaved move-source closes change its parent. Static dispatch uses the
 * default Bash builtin set and the effective command/builtin wrapper;
 * unresolved dispatch retains both compatible execution scopes. A reached
 * builtin wrapper fixes current-shell redirect setup even when an inner command
 * wrapper selects an external executable. Rebinding a descriptor variable does
 * not close its earlier allocations; their physical slots remain available to
 * numeric uses. Temporary redirects restore the state at their first
 * modification, including allocations made earlier in the same setup list.
 * Redirect-only and assignment-only commands do not retain named allocations.
 * Subshell groups and groups executing as a pipeline member or background job
 * retain bindings only in their private execution scope. A local
 * pipeline/background command never publishes its mutations into an enclosing
 * private group. A conditional unset or reassignment invalidates the binding
 * proof for later unconditional uses; an explicit reallocation in the same
 * lexical group or after returning to an enclosing group establishes a new
 * binding. Reallocation of an orphaned descriptor variable only after entering
 * a deeper compound is rejected until its physical-slot alternatives can remain
 * correlated across that boundary. Repeated unsets do not close the orphaned
 * physical descriptor or change the scope where it was orphaned; only a
 * successful supported reallocation clears that state. Leading assignments on a
 * command are temporary: they do not replace a visible descriptor-variable
 * binding while that command's redirects or nested substitutions expand.
 * Opening a named file/document route first consumes Bash's lowest free
 * descriptor for the resource, then allocates the retained named descriptor
 * at or above fd 10. Consequently, a temporarily closed fd 10 is reused by
 * the named descriptor only when some lower descriptor can hold the resource;
 * runtime-dependent inherited low-descriptor occupancy is retained as route
 * alternatives. Named duplication needs no temporary resource descriptor.
 * Assignment-only scalar names follow shell lexical spelling, so `f\\\nd=value`
 * and `fd+=value` still identify `fd`. A non-`exec` close is local, whereas
 * `exec` persists a close. Commands that mutate shell option state through
 * `set` or `shopt` are rejected, except literal writes to the history
 * editor switches histreedit and histverify under the clean noninteractive
 * executor. The switches' query results do not assume an initial value.
 * Statically recognized
 * current-shell metaprogramming builtins (`eval`, `.`, `source`, `trap`,
 * `alias`, `unalias`, `fc`, `let`, `enable`, `compgen`, `complete`, `compopt`,
 * and `bind`), are rejected outside explicitly supported forms. The inert
 * `trap -- '' EXIT` and `trap -- - EXIT` requests only change the EXIT
 * disposition; they do not install a callback or change pipeline scope. The
 * executor is the pinned Bash 5.3.20 reference, not an arbitrary Bash version,
 * and must start in the documented clean noninteractive state. Start
 * it with `POSIXLY_CORRECT` absent (not merely empty), clear `BASH_COMPAT` and
 * `BASH_XTRACEFD`, then make all three variables readonly before evaluating
 * submitted source. Set LC_ALL to C/POSIX or an installed UTF-8 locale before
 * launching Bash and make it readonly in trusted startup. The parser uses
 * byte-oriented syntax under this fixed contract, independently of the
 * embedding application's locale. Analysis does not change that locale.
 * `bash -p -c ...` is the
 * supported basis: privileged mode ignores `BASH_ENV`, `BASHOPTS`, and
 * `SHELLOPTS`, and declines imported shell functions that could shadow a
 * modelled builtin such as `exec`. An equivalent launcher must establish the
 * same option and command-lookup state before source validation, including
 * nocasematch, pipefail, noglob, nullglob and failglob disabled, braceexpand
 * and interactive-comments enabled, ordinary non-login and non-restricted
 * startup, no startup aliases or traps, no disabled
 * or shadowed modelled builtins. A literal set request preserving a
 * documented fixed option may be certified as a no-change operation.
 * The contract also requires a frozen `POSIXLY_CORRECT`, `BASH_COMPAT`,
 * `BASH_XTRACEFD`, and `LC_ALL`. A runtime-expanded command word is
 * intentionally not promoted to one of these builtin roles.
 * Completion and Readline can expand input data as shell source or execute
 * registered callbacks even in a fresh noninteractive shell with terminal
 * input. Ordinary `read` remains supported; e/E bytes used as option operands
 * or variable names are not Readline selectors. Their effective roles are
 * validated against captured entry values after redirect setup, not a union
 * of all syntactically possible roles. Earlier option/descriptor failures
 * terminate that path before later selectors can activate.
 * Recursive analysis inherits known-empty scalar facts independently of
 * descriptor routing, including variables which have never named an FD.
 * Builtin `read` uses only its selected readable input: fd 0 by default, or
 * the last valid `-u` operand, validated in option order after redirect setup.
 * Static decimal operands and exact tracked `$fd`/`${fd}` references are
 * supported (including attached and quoted forms). Named argument values are
 * captured before redirects can reallocate their variables. Assignment RHS
 * substitutions see preceding prefix assignments, including temporary ones;
 * ordinary argv expands before those temporary assignments. Bash redirection
 * expansion and IFS splitting retain the separate shell binding table.
 * Unquoted names
 * require incoming IFS not to split digits. Other runtime descriptor values
 * are unsupported, not ordinary-data resolver requests. Timeout-zero polling,
 * zero character counts, and pre-input validation failures have no byte READ.
 * Unknown numeric count/timeout operands also retain early invalid-number
 * failures; later options cannot repair them or add descriptor proofs to them.
 * Invalid literal identifier prefixes survive dynamic target expansions;
 * captured-empty values also refine invalid suffixes. An invalid first target
 * fails before input, later errors retain only earlier assignments, and
 * timeout-zero polling bypasses target validation.
 * Whole-word and attached signed scalar operands retain separate numeric
 * facts; known allocation digits with a minus sign fail before input. Integer
 * leading zeroes preserve that sign and exact descriptor identity; a captured
 * empty fragment leaves the literal numeric operand, published with its
 * numeric FD rather than the empty variable's name. Negative
 * nonzero integer prefixes also prove failure across unknown suffixes. Invalid
 * integer literal suffixes prove failure for a single argument too; timeouts
 * and unresolved splitting do not share that deletion-closed rule. A
 * completed timeout conversion (six fractional digits plus the seventh
 * character's rounding decision) retains its result across later fragments;
 * incomplete/general concatenations retain unknown wrapping/rounding behavior.
 * An expansion ends leading-tilde recognition. Single-argument target proofs
 * recognize scalar identifiers and a conservative NAME[...] envelope; invalid
 * literal suffixes cannot be repaired by an opaque fragment. A process path
 * can occur inside a dynamically formed subscript, so '/' alone does not prove
 * failure. Explicit array targets remain unsupported. Unquoted splitting and
 * list expansion do not establish a single-target proof.
 * Their child effects remain visible even when read fails. Pathnames used as
 * prompt/delimiter data are not target errors. Known-empty scalar
 * fragments select their prepared literal target identity, not an arbitrary
 * variable write. Arithmetic targets are unsupported only if assignment is
 * reachable after option and descriptor validation.
 * Every reached -u validates existence and refines its continuation; failure
 * from EOF, polling, targets or later options is not a proof of absence.
 * Temporary redirects are restored before returning those facts. Private
 * scopes may return observations of unchanged inherited descriptors, never
 * evidence derived from child-installed pipes or descriptors.
 * This includes synchronous command/backtick substitutions: their predicates
 * retain imported argument value classes and allocation identity, paired with
 * their returning status even on failures before FD validation. Child capture
 * pipes cannot prove parent descriptor availability. Named dependencies are
 * captured lazily from immutable imported-entry anchors and memoized per
 * version/role, including unknowns; child entry does not scan sibling names.
 * Conditional substitutions keep a skipped path with its prior status. All
 * substitutions within one conditional operand share its decision; nested
 * operands cannot execute on a skipped parent. Descriptor proofs use immutable
 * imported facts and branch-local changes, never a representative routing
 * table. Ordinary and file-optimized substitutions supersede status without
 * erasing earlier observations. Empty or blank substitutions (space, tab, LF
 * and erased backslash-LF continuations), and comment-only $(), preserve the
 * current command's preceding substitution status; comment-only backticks
 * return success. A new assignment-only command starts with success, not the
 * previous command's status. Success of an ordinary enclosing executable does
 * not imply that a substitution succeeded. Comments end at LF; CR, VT and FF
 * outside comments are not blank. Nonblank bodies which cannot produce retained
 * commands are rejected, never modeled as empty success. Numeric argument
 * captures and phase status are command-local; deferred I/O retains its
 * pre-cleanup immutable snapshot. Exported predicates are interned by complete
 * meaning, not by status alone. Nonmutating executables without descriptor
 * setup discard private substitution outcome distinctions at their continuation
 * boundary. Read target/REPLY/IFS writes remain paired with the paths that
 * assign them; a successful poll does not inherit writes from a failing
 * nonpolling path. Unused input redirects retain setup, not consumption;
 * process-input SUBST is ordinary I/O without SUBST_SHELL_WORD. Temporary high
 * descriptor saves remain observable when explicitly selected with `-u`.
 * Conditional parameter operands retain creation and no-creation alternatives
 * for their process-substitution descriptors. Substitutions in one operand
 * share its execution decision, and nested operands respect their parent.
 * Unobserved temporary descriptors retain graph effects without enumerating
 * independent guard combinations. Descriptor observation is scoped to the
 * command/compound lifetime, including nested uses and escaping aliases. Timing
 * alone does not require physical identities. Incoming standard-FD occupancy
 * uses the actual phase snapshot, including scope restoration and reopening;
 * historical closes outside this lifetime do not enable tracking. Occupancy of
 * fds 0..63 is kept per descriptor (whether each may be free, and whether it
 * may be open), separately for each combination of the inherited and current
 * low-interval (0..9) cases, without enumerating inherited descriptor tables.
 * Moved and retained pipe ends, named allocations and temporary descriptor
 * saves take every place Bash's lowest-free search allows under it, including
 * the first-two-free and high-slot-search conditions and low-slot
 * availability. An allocation with several possible places binds its
 * descriptor to all of them, each place keeping its prior contents on the
 * paths where the descriptor went elsewhere; it never adds a version per
 * place. Relations between descriptors (that two allocations took the same
 * place, or how many descriptors are free) are not kept, so routes depending
 * on them are a sound superset of the runtime routes. Results are exact when
 * every allocation has one possible place. Versions split only by the
 * inherited low-interval case, when that case changes a later observable
 * place. Existence observations restrict a version; opens/closes change it.
 * Named, save and pipe identities in fd 0..63 survive closes, reuse, undo,
 * and recursive imports. Named variables retain their selected numeric value
 * after close. The existing conservative observed/private tail model applies
 * above that range. Imported aliases of one
 * selected descriptor share one child-local slot; closing either alias affects
 * both in that child, not its parent bindings. Child reads can still advance
 * shared open-file descriptions. The graph models possible provenance, not byte
 * availability or predicted EOF. Cleanup releases the selected descriptor;
 * explicit descriptor changes remain. Descriptor-sensitive builtin outcomes
 * keep their selected versions through connectors, even when the builtin has no
 * redirects. Private pipeline/group outcomes select their own parent-entry
 * alternatives without publishing child mutations. Forking a compound closes
 * the invoking shell's original process-substitution ends; the child inherits
 * those FDs, and explicit duplicates survive the parent's cleanup. Later
 * pipeline stages inherit that post-cleanup parent table, not the preceding
 * child's mutations. Process expansions inside parameter words likewise
 * preserve original-pipe fallback onto a closed standard stream.
 * Empty/comment-only process substitutions create no pathname: inside
 * $(<word) they produce execution failure, not a parse error or a pipe.
 * Captured values can resolve competing option/FD roles which source-only
 * consumers conservatively reject, and identify invalid numeric/empty targets
 * even after `--`. Invalid first targets fail before input; invalid later
 * targets retain possible input and preceding writes, then fail. Timeout-zero
 * classification includes Bash's whole-part wrapping and validated conversion
 * to unsigned seconds.
 * Stable scalar unsets can establish empty captured values. Automatically
 * updated variables such as $_ retain unknown captures, even after unset:
 * `unset _; : 1; read -n"$_" value <<<payload` must retain possible input.
 * Bulk scalar writes invalidate named bindings in each immutable execution
 * version, not physical descriptors. Prepared temporary-prefix exclusions and
 * setup-failure restoration preserve their own incoming bindings; no global
 * observation-inventory or mutation-history scan is required per write.
 *
 * Shell builtin roles use a static quote-removed spelling: `e'x'ec` and
 * `com'mand' -p e'x'ec` have the same descriptor semantics as their plain
 * forms. A word with runtime expansion is never promoted into a builtin or
 * descriptor-variable role. An `exec` invocation without a command operand,
 * including one with scalar assignment or standard `exec` option prefixes,
 * carries named and numeric bindings through brace groups and into each
 * inheriting child execution scope. Numeric setup such
 * as `exec 3>file`, `exec 4>&3`, and `exec 3>&-` is represented by setup
 * edges; it is not byte flow until a later command uses it as an active
 * standard stream, duplicates it onto one, or explicitly redirects another
 * auxiliary descriptor to it. Child scopes inherit a snapshot but never
 * export their changes. A descriptor setup can cross a direct, unambiguous `&&`
 * success continuation, because that right-hand command runs only after the
 * setup succeeded; it never promotes into the ordinary persistent table or
 * across `||`/mixed conditional joins. A nested expansion in an ordinary
 * command word sees the descriptor state before that simple command's redirect
 * list. An expansion in a redirect operand, process substitution, or
 * here-string operand, or expandable heredoc instead sees only the preceding
 * redirects in that list. Known setup failure suppresses later redirect
 * expansion effects, including parameter/arithmetic failures without a nested
 * command substitution; it does not suppress earlier argv/RHS expansions.
 * Conditional read/write route alternatives retain
 * their original resources across these recursive snapshots, including the
 * path-local close-on-exec property of active saved descriptors. Child-shell
 * exec overwrite/close operations use that inherited lifetime, not merely
 * the saved bytes' provenance. Byte-flow uses
 * are emitted only from the final effective descriptor state, not from
 * aliases subsequently replaced or closed; earlier input redirects can still
 * feed a substitution evaluated in a later operand. Recursive joins reserve
 * those imported edges before copying child topology, and return truncation
 * when the bounded capacity is exhausted. Builtins that may rewrite descriptor
 * variables do so after their own redirects have expanded and taken effect;
 * their mutations invalidate affected bindings for later commands, or every
 * named binding when the target is dynamic. An assignment-only command can
 * instead change a descriptor variable before expanding its redirect operand.
 *
 * Subshell extraction tracks simple single/double quotes and odd/even
 * backslash escapes while finding delimiters. It is not a complete shell
 * grammar; malformed structures are rejected instead of being represented as
 * a partial graph. For valid input that reaches descriptor-route resolution,
 * `limits` must provide the caller-owned workspace described by
 * shell_dep_limits_t; otherwise this returns SHELL_DEP_EWORKSPACE with `out`
 * cleared. `initial_cwd` is a borrowed NUL-terminated path; NULL selects
 * `"."`, and an empty string denotes an empty relative base, not `/`.
 * Borrowed inputs and limits must remain alive and unchanged throughout
 * the call. They must not overlap `out` or the workspace, and those two
 * writable objects must not overlap each other. Violating these storage
 * preconditions is invalid API use and is not checked at runtime.
 * Parsing errors that are detected before route resolution do not require
 * workspace.
 * Source-only analysis selects bounded loop lowering when the first
 * compound is a `for`, `while` or `until` loop, including a loop at the
 * start of a brace group. Stable simple commands may precede that loop,
 * separate compounds or follow the last compound.
 * A simple command with arguments outside a guard or pipeline may end
 * in file redirects (<, >, >>, 2>, 2>>), one per descriptor. Combined output
 * (&>, &>> or >& with a static pathname) occupies both output descriptors.
 * An output file redirect may be followed immediately by 2>&1 or 1>&2
 * to copy the new route to the other stream. Each target must resolve to
 * one pathname.
 * Brace groups preserve bindings and loop targets. Subshell groups and
 * redirects on the group itself are unsupported. Analysis returns
 * SHELL_DEP_EUNMODELED for break
 * and continue in subshells even in skipped branches and even when the
 * target loop is local to the subshell.
 * Assignment-only commands bind ordinary scalars from left to right.
 * Loop analysis tracks readonly declarations with bare names or scalar
 * assignments. A reached assignment or for binding to a marked name
 * returns SHELL_DEP_EPARSE, taking precedence over the declaration's
 * SHELL_DEP_EUNMODELED result.
 * Values may combine literal braces, glob characters and quoted text with bare
 * parameter and arithmetic expansions. Assignments preserve empty
 * values and spaces.
 * Appends, subscripts and assignments preceding a command name are
 * unsupported.
 * Entry-aware analysis selects lowering even without a loop.
 * Explicit `for NAME in` lists may include words proved to yield one
 * field from the pre-loop state.
 * An explicitly empty list skips the body without assigning NAME. An
 * omitted in clause depends on "$@" and returns SHELL_DEP_EUNMODELED.
 * Command-free successful lowerings retain their scalar history, if any.
 * Guards in `while`, `until`, `if` and `elif` may be sequential lists
 * ending in `true`, `false`, `:` or a supported `test` or `[` expression
 * with a provable result. Pure guards may join these commands with
 * && and ||. Only reached stages run.
 * A [[ ... ]] stage alone or in an AND-OR list must have a definite
 * truth value and no unresolved arithmetic. String and numeric primaries
 * may read known scalars. Only reached operands are resolved in compound
 * expressions.
 * A sequential guard may negate its final command. Each iteration of a
 * `while` or `until` loop must reach a `break` or assign a scalar through
 * a `for` binding or an assignment-only command. The next guard evaluation
 * uses the updated state. Every reached guard and termination must be proved
 * within the existing visit and stage bounds. Reached branches can transfer
 * control with `break` or `continue`. A static positive decimal level
 * selects the corresponding enclosing loop, counting from one.
 * Reached commands must preserve parent shell state. A word may concatenate
 * literal text and up to 16 expansion fragments under ordinary quoting,
 * including locale-invariant ANSI-C fragments. Known scalars support literal
 * default and alternate operands, length and substring operations, and
 * shortest or longest prefix and suffix removal. Literal selection operands
 * may include =, !, *, ?, [, ], #, ;, &, |, < and >, literal linefeeds,
 * carriage returns, vertical tabs, formfeeds and high bytes; these bytes are
 * data inside the operand, subject to the field-cardinality proof. Escaped line
 * endings may precede the braced name and separate the admitted operator
 * bytes; embedded operand continuations
 * remain outside the literal operand grammar. Bounded operands may contain
 * checked constant arithmetic expansions. In assignments and for lists,
 * an arithmetic expansion may also read one exact scalar once if its
 * value evaluates without further reads. Mutations remain unsupported.
 * Combinations with bracket or tilde bytes are excluded from this projection.
 * Explicitly quoted braces are literal operand bytes, not brace expansion.
 * Error operators ? and :? are admitted in compositions only when their error
 * branch is impossible. Non-ASCII lengths and slices are exact only when their
 * character counts or byte boundaries are proved invariant across C/POSIX and
 * UTF-8 locales. ASCII anchors and conservative character-count bounds suffice
 * for some such proofs, even on malformed byte sequences. A strictly valid
 * UTF-8 span also gives its exact UTF-8 character count as a locale-independent
 * lower bound, with the byte count as the upper bound. Substrings of
 * strictly valid UTF-8 may also compare the complete byte-mode and UTF-8
 * results, including equal output at different offsets. Both must be total
 * and yield identical bytes. Malformed spans keep the invariant-boundary
 * rules.
 * Trim patterns use admitted ASCII literals (including spaces, tabs,
 * linefeeds, carriage returns, vertical tabs, formfeeds and selected
 * punctuation), stars, question marks and explicit
 * bracket sets, including ! or ^ negation, literal * and ? members, literal
 * opening brackets (excluding nested bracket constructs), initial literal
 * closing brackets, parentheses, literal tilde set members and edge hyphens.
 * Patterns of strictly valid UTF-8 literal runs, stars, question marks
 * and explicit ASCII sets can also trim strictly valid exact UTF-8 values.
 * Character-sensitive patterns require agreement of the selected removal
 * boundary in both executor modes for an exact result. Non-ASCII
 * wildcard trims remain exact-only; literal-only UTF-8 trims may also
 * participate in abstract nullness proofs. Active extended-glob introducers
 * are excluded.
 * Protected trim fragments match literally, including stars,
 * question marks and brackets.
 * Wildcard trims are limited to 65 logical bytes. Active ranges, character
 * classes, escapes and expanded patterns (other than proved constant decimal
 * fragments described above) are excluded. ASCII literals, stars
 * and positive ASCII sets can trim known non-ASCII values. Character-sensitive
 * atoms (question marks and negated sets) also admit known one-byte character
 * boundaries, fixed-width trims contained in an ASCII anchor, or a proved
 * impossible match width or anchored mismatch. A shortest trim can also select
 * a match wholly in its anchored ASCII run, including patterns with interior
 * stars. A longest trim can erase the whole value if a wildcard block of stars
 * and question marks has sufficient character count between proved ASCII
 * flanks. On strictly valid UTF-8 input a character-sensitive trim may
 * also compare the selected byte-mode and UTF-8-mode removal boundaries;
 * exact lowering requires agreement. Malformed spans do not use that
 * two-interpretation proof. Longest all-star and one-question-plus-star
 * trims produce the exact empty value for every present scalar, including
 * abstract input.
 * A shortest prefix trim can omit its trailing stars, and a shortest suffix
 * trim its leading stars, before establishing the core matching boundary.
 * Literal replacement admits first, all, prefix and suffix
 * matches against a known value using ASCII literal patterns or strictly
 * valid UTF-8 literal patterns on strictly valid exact UTF-8 input.
 * Nonempty literal patterns have at most 64 bytes. Bounded wildcard
 * patterns follow the rules below. Replacement text may be empty. A word can
 * replace up to 64 disjoint matches. Literal operands may include selected
 * punctuation, spaces, tabs, linefeeds, carriage returns, vertical tabs
 * and formfeeds. Replacement text may also contain literal glob characters
 * and high bytes. A literal & is admitted in patterns and protected
 * replacement fragments. Unprotected replacement ampersands remain
 * excluded. Unquoted replacement requires all retained and
 * emitted bytes to be inert, not the bytes removed by the replacement.
 * Substring indices are pure, checked constant arithmetic with magnitude at
 * most UINT32_MAX; parenthesized constant ternaries are admitted. A colon
 * outside arithmetic parentheses separates the offset and length; ungrouped
 * ternaries are excluded. An omitted offset with
 * a length separator, or an explicitly empty length, denotes arithmetic zero.
 * Spaces and tabs may surround an index. A signed offset requires whitespace
 * after the colon. A negative length marks an endpoint
 * relative to the end of the original value.
 * Outside assignments and for lists, arithmetic expansion requires a
 * constant signed 64-bit value with no variable reads or writes. Unprotected
 * bytes must be inert under default IFS and pathname expansion (extended
 * globbing must be disabled). Expansion-produced non-NUL bytes other than
 * space, tab, newline, *, ? and [ are field-inert under C/POSIX and UTF-8,
 * including controls, backslashes, closing brackets and malformed high-byte
 * spans. This does not assert a character count. Literal source affixes also
 * admit high bytes, interior #, ] and tildes proved inactive by whole-word
 * scanning; active source globs and brace expansion remain excluded. An
 * unquoted result must contain at least one byte. Skipped lists still undergo
 * syntax checks. A simple command in a compound body may end in one << with a
 * quoted delimiter. A single pipe to a command with plain literal words may
 * follow the delimiter on the same line. The literal body and
 * closing delimiter must fit inside the same list. Deferred bodies crossing
 * compound boundaries remain unsupported. Analysis starts with Bash's default
 * IFS and inherited standard descriptors. SEQ edges join the lowered command
 * segments, including executed guards and loop transfers. Compound exit-status
 * consumers remain outside the lowered subset. A script requiring more than 16
 * iterations per invocation of a list-based `for` loop, more than 64 visits to
 * one lexical loop across enclosing iterations, or more than 64 lowered command
 * stages returns SHELL_DEP_EUNMODELED. The shared compound span inventory, work
 * and graph limits still apply and can return SHELL_DEP_ETRUNC. A script can
 * exceed the fixed graph capacity of 128 nodes or 256 edges before reaching the
 * stage limit. For example, 48 commands with two distinct file arguments each
 * require at least 144 nodes. A loop graph is published only on success.
 * Resolved path arguments may borrow bytes from the workspace. Keep the
 * workspace alive and do not reuse it while reading those bytes.
 *
 * Cost. Descriptor analysis is one forward interpretation over the execution
 * events, on one persistent state: hash-consed Patricia maps keyed by 32-bit
 * (descriptor, facet) keys, where a missing key means the executor contract.
 * An event costs O((k + 1) log K) for the k keys it reads or writes among K
 * live keys; a merge costs O(d log K) for the d keys that differ, with path
 * versions bounded per state; a child expansion starts from its parent's
 * checkpoint state in O(1) and pays only for what it uses; publication visits
 * each owner's own uses. A literal loop repeats analysis of its body up to the
 * fixed iteration and event limits under one source work budget. The
 * analysis is O(n log n + m) in the source size n and initial CWD spelling
 * length m; initial CWD normalization does not consume the source work
 * budget.
 * The scaling families in shellsplit/tests/depgraph_flow_test.c enforce this
 * per construct.
 */
shell_dep_error_t
shell_dep_graph_parse(const char *cmd, size_t cmd_len, const char *initial_cwd,
                      const shell_dep_limits_t *limits, shell_dep_graph_t *out)
    SHELL_NONNULL(1, 5);

/* Opt in to bounded SAIR analysis with explicit entry scalar facts. This
 * admits stable simple-command lists and their mixtures with explicit for,
 * while/until and if/elif/else compounds within the limits for loop lowering.
 * This entry-aware path admits literal case alternatives and patterns with one
 * active star after collapsing adjacent stars. Extended static patterns
 * (up to 256 source bytes and 65 decoded bytes) may mix active stars, question
 * marks, explicit ASCII bracket sets (including ! or ^ negation) and quoted or
 * escaped literal fragments. Bracket members are explicit non-NUL ASCII bytes;
 * literal opening brackets outside nested bracket constructs, initial closing
 * brackets and protected or edge-position hyphens are supported. Evaluated
 * active ranges, classes and collating elements are not.
 * Exact matching with ASCII literals, stars and positive ASCII sets supports
 * non-ASCII subjects under the C/POSIX or UTF-8 executor contract. A single
 * active star with non-ASCII literal anchors also admits an exact subject
 * when both anchors and the subject are strictly valid UTF-8 (the literal
 * byte boundaries then agree in both locale modes). The bounded extended
 * grammar also admits multiple stars and ASCII sets between strictly
 * valid UTF-8 literal runs, including quote-aware and constant-arithmetic
 * compositions, with the same exact-subject restriction. Question marks
 * and negated ASCII sets may coexist with these literal runs when the
 * byte-mode and UTF-8-mode dispatch agree; literal characters are matched
 * as complete UTF-8 units in the latter mode. Reached patterns
 * reject locale-dependent ANSI-C Unicode escapes, including in the literal
 * and single-star fast path; explicit invariant byte escapes remain admitted.
 * For question marks and negated sets, an invariant match may use proved
 * one-byte character units or a minimum width exceeding the subject bytes;
 * otherwise strictly valid exact UTF-8 subjects can use two-mode agreement.
 * Abstract matching uses the bounded symbolic character model.
 * The first matching arm wins,
 * and the final arm may omit `;;`. Unconditional ;& and deterministic ;;&
 * are admitted; retests use the original selector and must have one proved
 * next arm (or no match) for every represented state if the retest is reached.
 * The path prefix is proved before arm bodies. An unresolved retest suffix
 * is admissible only if traversal proves a loop transfer (possibly nested)
 * leaves the case before that retest; journal validation independently
 * requires the transfer. Reached patterns may also contain checked pure
 * constant arithmetic expansions in the bounded extended-pattern grammar;
 * decimal output retains its original quote protection. Locale-invariant
 * ANSI-C literal fragments can be mixed with these arithmetic patterns;
 * their decoded bytes remain protected. Other reached
 * dynamic patterns remain unsupported. After
 * a proved match, subsequent patterns that are not evaluated may include
 * bounded static ranges/classes, admitted ordinary scalar transformations
 * and supported pure arithmetic syntax, including ordinary read-only scalar
 * names and unresolved or erroneous arithmetic results. Quote-protected
 * parentheses, active tilde spelling and ANSI-C literal fragments (including
 * locale-dependent escapes) are admitted on skipped paths without evaluating
 * them. No entry value or scalar read is needed for a skipped pattern. The
 * full syntax pass is still required; command/process substitutions,
 * arithmetic mutations and unsupported extended-glob syntax remain outside
 * this subset.
 * The caller must disable `nocasematch`. Case selectors expand
 * without field splitting or pathname expansion. Inert literal tilde affixes
 * are admitted only when whole-word source scanning excludes active tilde
 * expansion. Uncertain selection returns
 * SHELL_DEP_EUNMODELED. The retained SAIR operation sequence includes scalar
 * reads and case selection even when the selected arm is empty or no arm
 * matches. Source-only loop lowering admits case only with an exact selector.
 * Command anomaly
 * signatures continue to describe command occurrences, not SAIR operations.
 * Exceeding SHELL_SAIR_MAX_OPERATIONS returns SHELL_DEP_EUNMODELED without
 * publishing a partial graph.
 * entry_count <= SHELL_MAX_GROUPS (currently 64); distinct names only. NULL
 * array is valid iff count is zero. Facts describe the shell-visible entry
 * state, not the raw host environment; no getenv(), environment import, or
 * startup execution is performed. As for lowering without supplied entry facts,
 * the caller must establish the executor contract (ordinary scalar variables,
 * default IFS, stable command lookup, extended globbing disabled and no
 * unmodeled shell option/trap effects). A reached guard must have a proved
 * outcome. Counted scalar tests can compare signed decimal operands and
 * evaluate quoted default, alternate, trim, replacement and substring
 * expansions. A literal empty unanchored replacement pattern leaves a present
 * scalar unchanged; an anchored empty pattern inserts once at its specified
 * edge, including on an empty scalar. In global mode a leading slash is a
 * literal pattern byte, so slash deletion/replacement is distinct from an empty
 * unanchored pattern. Selection and replacement data may contain literal
 * parentheses. A tilde following an identifier byte is inert. Operand
 * continuations are removed before matching. Changed projections are
 * limited to 256 bytes. Selection and error operands
 * may concatenate literal runs and double-quoted literal fragments. Trim
 * and replacement operands may also concatenate single-quoted fragments:
 * wildcard and slash bytes in protected matching patterns, and explicitly
 * quoted replacement ampersands, are data, not matching operators. Literal
 * operand fragments may also use bounded nonempty ANSI-C quotes with
 * locale-invariant bytes. NUL, internal quote-marker bytes, locale-dependent
 * escapes and physical continuations inside those fragments are excluded.
 * Mixed trim and replacement patterns may contain protected literal
 * fragments (including strictly valid UTF-8 literal runs), active
 * stars/questions and explicit ASCII bracket sets. Normalize protected
 * set members when the bounded grammar can represent them. Protected glob
 * initiators outside sets become singleton sets. The proof template is
 * bounded to 65 bytes. Active ranges, locale classes, non-ASCII members
 * and empty mixed set fragments remain unsupported, as do empty quote
 * fragments in mixed wildcard replacement patterns. Quoted empty literal
 * replacement patterns follow the existing empty-pattern rules. Wildcard
 * replacement selects the longest match at the first viable position (or the
 * longest anchored match). Global nonnullable matches are disjoint and inserted
 * bytes are not rescanned. An all-star pattern replaces a present scalar
 * once, even when empty or known only to be present. Stars with exactly
 * one question mark replace the entire nonempty scalar once and leave an
 * empty scalar unchanged. A present scalar thus has at most two outputs,
 * which coincide for deletion. Other exact wildcard matches require ASCII
 * or strictly valid UTF-8 input. The fast path requires identical match
 * spans in C/POSIX and UTF-8. Paired plans may instead prove an identical
 * emitted word or a common predicate or case decision without publishing
 * locale-specific values. The 64-match limit and source-work budget apply.
 * An unprotected anchor exposed by leading empty quotes, a continuation
 * inside a single-quoted operand, and context-dependent single quotes in
 * selection operands remain unsupported. Mixed selection operands also
 * exclude empty quote fragments (which can retain a quoted-null marker
 * in unquoted case selectors). Bounded literal escape pairs are admitted
 * in selection/error operands only when invariant in both surrounding
 * quote contexts (dollar, backtick, quote, backslash, and a closing brace
 * outside an explicit inner quote). In matching/replacement operands,
 * escapes may also protect literal wildcard bytes, pattern separators and
 * anchors, or replacement ampersands. Single-quoted matching/replacement
 * data may contain literal dollar and backslash bytes; raw backticks remain
 * excluded. Decoded bytes are data, not rescanned expansion syntax. Nested
 * operand expansions other than proved-total constant arithmetic, context-
 * dependent escape processing, unprotected replacement ampersands and active
 * tilde expansion remain unsupported. Constant arithmetic projection in an
 * matching/replacement operand containing a bracket introducer requires
 * digit-only results; selection/error operands may also contain signed
 * constant results in bracket-shaped data. The ordinary pattern grammar
 * still excludes active ranges and locale classes.
 * Unquoted fields are checked after substitution.
 * Quoted error operators are admitted only when entry or current scalar facts
 * prove expansion totality. Bounded recursive tests admit pure scalar groups
 * and Boolean predicates with static operators and presence-query names.
 * Resolved data operands must be single fields with no test-operator role. The
 * grammar admits at most 4096 bytes of source argv. Missing ordinary argument
 * values fail closed unless every represented scalar state yields the same
 * bytes and field count. PRESENT selects ${name+word}. NONEMPTY also selects
 * ${name:+word}. NULLISH selects ${name:-word},
 * ${name:+word} (empty), or ${name-} (empty). A known-present zero-length
 * substring and a longest trim whose pattern consists only of stars yield
 * empty. For a composition with up to three uncertain scalar names, a bounded
 * category projection (absent, empty, nonempty) can also prove one common
 * exact field across every feasible tuple (at most 27). This uses at most
 * 4096 source word bytes and 256 output bytes; nonempty inputs remain
 * abstract. The
 * original field-cardinality and expansion-totality checks still apply.
 * Presence guards use PRESENT, NONEMPTY and their exclusion kinds as
 * proofs of presence, while
 * NULLISH may represent absence. An EXACT result determines the reached
 * commands and their bytes from the supplied entry facts, which may describe
 * several entry states. Explicitly absent variables may be used with the
 * supported default/alternate operators, not direct expansion or substring,
 * length, trim or replacement operators. A loop assignment replaces the fact.
 * The combined number of entry names and reached assigned names is bounded by
 * SHELL_MAX_GROUPS. An explicit for list may contain words proved to yield one
 * field, evaluated against the state before any iteration assignment. Values,
 * work and output remain workspace/budget limited. Only complete successful
 * graphs borrow entry_scalars; on failure the pointer and count are cleared. Do
 * not use a graph with entry assumptions for a different entry state. Existing
 * source-only entry points do not consume these facts; they retain their
 * unknown-entry behavior. All other graph storage, source, and executor
 * preconditions apply. */
shell_dep_error_t shell_dep_graph_parse_with_entry_scalars(
    const char *cmd, size_t cmd_len, const char *initial_cwd,
    const shell_dep_limits_t *limits, const shell_dep_entry_scalar_t *entry,
    size_t entry_count, shell_dep_graph_t *out) SHELL_NONNULL(1, 7);

/* Opt in to dependency analysis with partially known pure predicate operands.
 * The exact entry API remains unchanged. This API can establish the reached
 * commands, argument cardinality and actual predicate/file effects when
 * a stable pure test/[ grammar and unique Boolean outcome are proved for
 * double-quoted ordinary scalar references and literal default/alternate
 * operators, including compositions of up to 16 total fragments. Each
 * fragment must be safe over all represented states, or exactly resolved
 * (including constant, pure arithmetic). Ordinary literal gaps may use
 * mixed single/double quoting, escapes and erased continuations, including
 * protected non-ASCII bytes. A projected category proof also admits
 * locale-invariant ANSI-C literal fragments beside quoted scalar references.
 * Continued scalar identifiers can borrow an existing binding's logical name
 * for abstract proofs; an omitted fact is not assumed absent.
 * The bounded single-parameter decoded proof
 * retains complete affixes of at most 32 bytes each; a projected category
 * proof can instead retain bounded anchors and a minimum byte length.
 * Nonempty literal insertions at an empty anchored replacement pattern
 * contribute a known prefix or suffix, preserving the underlying present
 * scalar as an unknown middle rather than substituting a concrete value.
 * Unknown command-argument contributions in the decoded proof must be
 * double quoted; case selectors may use unquoted scalar contributions.
 * Every fragment must still establish totality and one field, and a
 * partial predicate projection must exclude operator spellings.
 * Unrecognized expansion introducers are not literal gaps. A known-present
 * unchanged scalar can be compared with
 * itself (including identical affixes) or a literal it excludes. Literal
 * affixes also establish disjoint strings and minimum lengths; uncertain
 * literal alternate selectors and nullish non-colon defaults have a finite
 * two-value domain. Identical literal transformations preserve correlation
 * even without entry facts, including identical total composed expressions.
 * Abstract scalar lengths are canonical decimal strings and exclude zero
 * when the scalar is known nonempty. For present scalars, constant slices
 * with nonnegative lengths retain sound character-count bounds. A negative
 * endpoint is also admitted for a negative start when the endpoint
 * magnitude does not exceed the start magnitude (out-of-range starts
 * return empty), or for offset zero and endpoint -1 on nonempty input.
 * Equal negative start/endpoint magnitudes produce exact empty output;
 * otherwise a negative start yields a bounded character count. Zero-offset
 * unbounded slices, empty/shortest all-star trims and identity replacements
 * (including finite singleton patterns replaced by their sole member)
 * preserve the scalar's identity and exclusions. Nondeleting
 * literal and admitted wildcard replacements preserve nonemptiness;
 * fixed-width literal or small positive bracket-set trims and single-match
 * deleting replacements do so if every possible full match is excluded by
 * a nonempty entry fact. A finite positive-set replacement can contribute
 * its complete finite necessary empty-input language to correlation proofs.
 * Fixed-width UTF-8 literal/positive-set trims (including shortest trims
 * with free-end stars removed) and literal UTF-8 replacement patterns can
 * use these nullness proofs: complete removal requires a finite full-match
 * input (or positive repetitions for global deletion). Exact matching on
 * malformed inputs remains separately restricted. Global deletion needs a
 * stronger proof. Total admitted trims and deleting
 * replacements retain identity even when their result's nullness is unknown. A
 * composition of total transforms of the same scalar can prove nonemptiness
 * when their necessary nonempty-input languages for empty output are disjoint:
 * literal single/anchored removals require the whole literal, fixed-width
 * finite trims require membership in their complete finite pattern language,
 * and global literal deletions require positive repetitions of the removed
 * literal. Admitted ASCII wildcard single/anchored deletions require a
 * full match, and global deletions require a positive concatenation of
 * complete matches (possibly of different widths). These are necessary
 * languages, not assertions about greedy match order. Different generators
 * with no common positive repetition cannot both erase the same nonempty
 * scalar. For other wildcard trims, matching the entire input is necessary
 * for empty output. A finite ASCII input candidate can be checked with the
 * actual shortest/longest trim rule or the repeated pattern language.
 * Symbolic trim and repetition languages can be proved disjoint by a
 * bounded product of pattern automata over byte classes. Sensitive atoms
 * conservatively allow extra non-ASCII bytes: matching and substring
 * character segmentation need not agree on malformed multibyte input.
 * Each automaton has at most 64 states. An optional joint product of up
 * to eight symbolic/repetition languages examines at most 128 reached
 * subset tuples. For character-insensitive ASCII shortest trims, the
 * product excludes inputs with a matching proper anchored prefix/suffix;
 * for character-sensitive trims it subtracts only matches of entirely
 * ASCII proper anchored prefixes/suffixes, retaining the conservative
 * full-match approximation for other boundaries. Pairwise overlap need
 * not imply a common input. Positive-
 * width constant slices with a nonzero offset have a necessary upper
 * character-count bound for empty output (offset for a forward start,
 * offset minus one for a negative start). A product can impose such a
 * bound up to 65, counting ASCII bytes and starts of non-ASCII runs as a
 * locale-invariant lower bound. If a necessary language or the joint
 * product has a complete finite ASCII inventory of up to four nonempty
 * values of at most 65 bytes each, all its members can be checked against
 * actual trim selection, the other necessary languages and input exclusions.
 * An accepting cycle, live non-ASCII class or exceeded resource bound
 * cannot establish a finite inventory. A same-scalar subgroup can prove
 * the whole word nonempty even when other fragments read unrelated scalars,
 * provided that subgroup's original input is proved nonempty. A bounded
 * category-wise analysis correlates absence,
 * empty and nonempty states of the same scalar across pure predicates and
 * within composed words, including comparisons with empty middles and known
 * affixes. Different scalar names are not correlated. Where an admitted
 * operand has a proved exact output for a scalar category, the predicate
 * proof can use those bytes for that category only. This includes a bounded
 * composed finite selector (up to three scalar axes, 27 outputs of 256
 * bytes each) and category-specific default or transform results. Partial grids
 * may refine a separately proved total word without assuming the remaining
 * outputs are exact; a tuple can prove nonemptiness without exact bytes.
 * Total composed words can additionally establish disjoint initial/final
 * byte runs (up to 32 bytes per end) and a lower byte-length bound for a
 * tuple from its resolved fragments and nonempty unknown fragments. These
 * strengthen literal comparisons and ASCII-anchored case proofs without
 * assuming that concatenated byte lengths are character counts.
 * Signed-decimal comparisons in the admitted pure grammar may consume an
 * abstract operand if its output is exact in every feasible tuple, or if
 * it is a scalar length with only magnitude-preserving literal affixes
 * (leading ASCII whitespace, optional sign and zero padding, trailing
 * ASCII whitespace). The length domain is nonnegative, positive for a
 * nonempty scalar, and bounded by INTMAX_MAX. Exact non-ASCII input bytes
 * additionally bound the character count above by the byte length and below
 * by the number of ASCII bytes plus maximal non-ASCII runs (or the exact
 * UTF-8 character count for a strictly valid span), without selecting an
 * executor locale. Strictly valid UTF-8 exact input also gives a two-value
 * domain, correlated by the one executor locale across every operand.
 * Bounded compositions (up to 256 output bytes per mode) may use two
 * complete word plans in temporary predicate proofs, including strictly
 * valid UTF-8 length, substring and trim contributions. Both plans must
 * establish totality and preserve the admitted predicate argument roles.
 * A joint projection can additionally combine the two modes with up to
 * two uncertain scalar axes (nine category tuples). Every feasible mode
 * and tuple must establish totality and one field. An abstract slot may
 * retain mode-specific byte affixes and minimum byte length instead of
 * exact bytes, provided every unresolved fragment is independently total
 * and every predicate slot excludes operator spellings. Predicate operands
 * retain the shared locale and scalar-category choices. Different words
 * remain abstract; only equal complete exact fields across all feasible
 * combinations may use exact lowering, even if fragment bytes differ.
 * Unknown input still uses the ordinary abstract domains; it is never
 * replaced by a representative value for either locale. A substring's
 * character-count upper bound can exclude a literal with a greater conservative
 * character lower bound, not merely an oversized ASCII literal. Identical
 * current scalar lengths with the same sign compare numerically equal,
 * regardless of padding. Within each feasible scalar-category tuple, a bounded
 * order partition of up to three lengths splits their domains at comparison
 * literals and range endpoints. At most 512 cell/rank combinations are
 * examined; the ranks preserve all possible weak orders, not concrete input
 * values. This permits correlated Boolean comparisons, including canonical
 * length string equalities with fixed affixes, while leaving unresolved
 * predicates conservative. Argument errors remain errors. Longer grouped and
 * recursive predicates may consume abstract data proved disjoint from every
 * test operator spelling; the pure grammar and total expansion must still be
 * established. For such proved pure predicates, dependency extraction retains
 * the established grammar rather than redispatching unknown data as operators.
 * These proofs do not materialize unknown bytes or assume presence when
 * the fact is missing. Finite selectors compare all feasible pairs, correlating
 * choices for the same scalar. A default fallback is included in exclusion
 * proofs. For a single literal or small fixed-width positive bracket-set trim
 * (including shortest trims with free-end stars removed),
 * first or anchored literal or finite positive-set replacement (including
 * deletion), or a nondeleting global literal or small finite positive-set
 * replacement, bounded output
 * preimages (including non-ASCII bytes) can be excluded using the input
 * scalar facts. Strictly valid UTF-8 literal matching patterns and finite
 * positive ASCII sets with UTF-8 literal runs are admitted too. Byte-mode
 * replay filters only ASCII-pattern or strictly valid UTF-8 candidates;
 * otherwise retain every necessary candidate. Global inversion rechecks
 * nonoverlapping match order where replay is valid and has a 4096-visit
 * cap. First and anchored replacements replay the entire finite set
 * to reject candidates that select the wrong match. Global inversion
 * enumerates unchanged bytes and each complete matching member together,
 * then replays the union's nonoverlapping matching rule where safe. Any
 * capacity or work failure abandons the proof. An empty anchored pattern
 * inserts at the edge and has no unchanged-target alternative. If the
 * complete replacement cannot occur at a legal output position, only the
 * unchanged target can be a preimage. Global replacement of a question mark
 * or an explicit set requires a tiling by complete replacements and
 * unchanged nonmatching bytes. High bytes may remain unchanged.
 * A longest trim of ASCII literals, stars and explicit ASCII sets or
 * question marks may invert a nonempty output when its fixed free-end
 * portion could extend any successful removal into that output. Negated
 * sets and question marks require an ASCII target for this proof. The
 * only possible input is then the unchanged target, and only if no
 * anchored nonempty match removes part of it. Other targets need a
 * different proof.
 * For ASCII wildcard replacements, no unchanged run before the first
 * match or between global matches may contain a complete match.
 * Leading and trailing stars can force a match against an edge of the
 * scalar. An incompatible replacement at that edge leaves only the unchanged
 * target as a candidate. For ASCII patterns and copied remainders, reject
 * candidates that admit a longer or earlier match, even for deletion.
 * A positive-width zero-offset slice has an exact input preimage when
 * the output's byte count is shorter than its character width. A slice
 * excludes nonempty targets of incompatible character width using the
 * conservative lower and upper character-count bounds.
 * This proof admits at most four distinct nonempty inputs of at most 65
 * bytes each, plus the empty input category. Larger or infinite preimages
 * give no such proof. Literal affixes may surround the transformed value.
 * Up to 16 identical total parameter fragments (or equivalent direct reads)
 * within a 4096-byte word may be compared as repetitions of one stable byte
 * sequence with literal gaps. Resolved scalar or constant arithmetic
 * contributions and quote-decoded literal gaps may also form complete
 * slots of up to 32 bytes each; the normalized proof template is bounded
 * to 4096 bytes and borrows only proof-lifetime scratch. A comparison can
 * derive a unique repeated
 * contribution or exclude the literal if no such contribution exists.
 * Input exclusions, transform inverses, and the contribution's nullness,
 * finite-output, decimal and character-count constraints apply to that
 * contribution, not to the entire repeated composition. Different admitted
 * identity/default/error-operator spellings may share a repeated contribution
 * on the nonempty input category ONLY; absent and empty states are
 * independently accounted for and every reached expansion must be total.
 * Two total words sharing one stable contribution can also be compared
 * by their literal slots and a byte-length equation. Equal occurrence
 * counts with aligned slots can prove identity or contradiction; unequal
 * counts constrain the contribution to one width. For widths up to 65
 * bytes, byte-position equality can prove a contradiction or derive a
 * unique necessary contribution. A literal byte inventory can prove
 * disjointness even with unaligned slots or a larger necessary width;
 * equal byte inventories do not establish equality. Necessary contributions
 * are checked against the existing abstract
 * constraints and finite transform inverses. This does not decide general
 * word equations, and unknown scalar bytes are never materialized as input.
 * Partial operands are restricted to the
 * final command of a sequential guard. Longer recursive expressions admit
 * complete finite domains with non-operator output bytes, preserving
 * the source-static grammar including grouping. Otherwise they admit only
 * one abstract final -n/-z or right-hand string comparison operand without
 * grouping. A predicate correlates at most three scalar axes (27 tuples).
 * Earlier guard commands require concrete argv. No unknown
 * bytes are substituted. SHELL_DEP_STATUS_ABSTRACT_ARGV distinguishes such
 * results with unknown operand bytes. The per-command masks above identify the
 * unavailable argument bytes (including any heuristic pathname-shaped data).
 * No concrete anomaly signature is available for those graphs. Abstract
 * case selectors (including inert unquoted compositions, which do not split
 * or glob) may retain unknown bytes when earlier patterns are excluded
 * or when all feasible finite values select the same arm or all miss. A
 * simple finite selector has at most two values; a composed selector may
 * have up to 27 category-specific values, each at most 256 bytes. The two
 * locale-specific word projections can similarly prove agreement of first
 * matching arms, matching each projected word in its own executor mode.
 * A joint locale/category projection uses the same rule for every feasible
 * tuple and mode with exact bytes; abstract slots require invariant matching
 * from their byte constraints and established ASCII anchors.
 * Malformed UTF-8 output requires an invariant match proof in UTF-8 mode.
 * Differing projected words are never published as exact. For
 * unknown strings, ASCII affixes and a guaranteed middle character can prove
 * that
 * a wildcard matches every feasible value or none. A positive decimal
 * length has a nonzero first digit. A partial selector projection may
 * combine exact and abstract tuple proofs when all select the same arm.
 * A bounded symbolic pattern-union proof can establish coverage or
 * disjointness of a whole arm (up to 64 pattern NFA states and 128 reachable
 * subsets). For ASCII literal, positive ASCII set and star patterns, known
 * non-ASCII affix bytes may map to the OTHER symbol; character-sensitive
 * patterns still require ASCII affixes in this proof. Canonical decimal
 * lengths and single-character substring
 * bounds can constrain its language. For any bounded substring, its middle
 * cannot contain more ASCII bytes than the character bound, irrespective
 * of possible malformed-input matching. Required ASCII literals and
 * positive sets can therefore prove nonmatches; for bounds of 2..8 the
 * union proof also tracks ASCII consumption, leaving non-ASCII units
 * unrestricted. With non-ASCII affixes the byte-language path also uses
 * that counter for a one-character middle bound. A small positive bracket
 * pattern with at most SHELL_DEP_SCALAR_MAX_EXCLUSIONS distinct literal
 * products can be ruled out by the existing literal exclusions, including
 * patterns with valid UTF-8 literal runs and positive ASCII sets. An
 * unrestricted wildcard is not a finite literal exclusion. For a strictly valid
 * UTF-8 exact selector, byte-mode and UTF-8-mode case dispatch may also
 * prove the same first matching arm (or no match), even when individual
 * character-sensitive alternatives differ between the modes.
 * SHELL_DEP_STATUS_SAIR_ABSTRACT_VALUE marks those
 * non-command values, not abstract argv. Command-only signatures can
 * still be concrete. All entry
 * fact, workspace, failure and executor contracts of the exact API apply. */
shell_dep_error_t shell_dep_graph_parse_with_abstract_predicates(
    const char *cmd, size_t cmd_len, const char *initial_cwd,
    const shell_dep_limits_t *limits, const shell_dep_entry_scalar_t *entry,
    size_t entry_count, shell_dep_graph_t *out) SHELL_NONNULL(1, 7);

typedef enum {
  SHELL_DEP_ENTRY_NONE = 0, /* No successful analysis. */
  SHELL_DEP_ENTRY_EXACT, /* Exact command sequence under the supplied facts. */
  SHELL_DEP_ENTRY_SOURCE_ONLY, /* Ordinary, fact-independent graph. */
  SHELL_DEP_ENTRY_ABSTRACT,    /* Unknown argv or case-selector bytes. */
} shell_dep_entry_analysis_t;

/* Explicit fallback for applications that can consume ordinary conditional
 * dependency graphs as well as exact sequences of lowered commands. First try
 * the entry-state API. Only EPARSE/EUNMODELED permit a second, source-only
 * analysis, sharing the work budget. Invalid facts and resource exhaustion
 * never trigger fallback. On SOURCE_ONLY, all supplied entry assumptions have
 * been discarded; the graph has the ordinary source-only contract, not an exact
 * argv or reached sequence guarantee. It may retain alternative branches and
 * unresolved dependencies; consumers must account for those (or reject the
 * result). Unknown-dependent loops may still fail closed: this does not merge
 * traces or fabricate a concrete value for an unknown variable. No partial
 * graph is published on failure, and *analysis remains NONE. All input,
 * workspace and borrowing preconditions of the entry-state API apply; analysis
 * is distinct writable output storage. */
shell_dep_error_t shell_dep_graph_parse_entry_or_source(
    const char *cmd, size_t cmd_len, const char *initial_cwd,
    const shell_dep_limits_t *limits, const shell_dep_entry_scalar_t *entry,
    size_t entry_count, shell_dep_graph_t *out,
    shell_dep_entry_analysis_t *analysis) SHELL_NONNULL(1, 7, 8);

/* Same transactional fallback contract as entry_or_source, but also permits
 * SHELL_DEP_ENTRY_ABSTRACT when operand bytes are unknown. */
shell_dep_error_t shell_dep_graph_parse_abstract_entry_or_source(
    const char *cmd, size_t cmd_len, const char *initial_cwd,
    const shell_dep_limits_t *limits, const shell_dep_entry_scalar_t *entry,
    size_t entry_count, shell_dep_graph_t *out,
    shell_dep_entry_analysis_t *analysis) SHELL_NONNULL(1, 7, 8);

/* Exhaustive single-scalar entry partition: separate exact graphs for
 * absent, empty and nonempty states (in that order), omitting states
 * excluded by the supplied fact. An existing exact fact is preserved.
 * Other entry facts are unchanged. Nonempty is an abstract fact, not a
 * fabricated value; any unproved argument or branch fails the whole call.
 * All attempts share the work budget. On failure every graph is empty and
 * *case_count is zero; no source-only fallback or partial set is published.
 * Each used limits[i] must supply its own nonoverlapping caller workspace.
 * Output storage must not overlap input, workspace or other output storage.
 * Source, names, exact values, cases and all used arenas must remain alive
 * and immutable while any resulting graph is used. Do not move cases:
 * each graph borrows its own facts array. Nothing is executed, and no
 * storage becomes the library's: graphs and facts are caller-owned output.
 * Building them takes temporary traversal frames, which may use heap
 * storage; a failed allocation is SHELL_DEP_EWORKSPACE. */
#define SHELL_DEP_ENTRY_MAX_PARTITIONS 3u

typedef struct {
  shell_dep_entry_scalar_t facts[SHELL_MAX_GROUPS];
  shell_dep_graph_t graph;
} shell_dep_entry_partition_t;

shell_dep_error_t shell_dep_graph_parse_entry_partition(
    const char *cmd, size_t cmd_len, const char *initial_cwd,
    const shell_dep_limits_t limits[SHELL_DEP_ENTRY_MAX_PARTITIONS],
    const shell_dep_entry_scalar_t *entry, size_t entry_count, const char *name,
    uint32_t name_len,
    shell_dep_entry_partition_t cases[SHELL_DEP_ENTRY_MAX_PARTITIONS],
    size_t *case_count) SHELL_NONNULL(1, 4, 7, 9, 10);

/* Two-axis exhaustive entry partition. The two distinct ordinary scalar
 * names are partitioned by the same absent/empty/nonempty refinement rules
 * as the single-axis API. Return the Cartesian product (first key changes
 * slowest). At most nine exact alternatives. Every
 * alternative must succeed. All nine output slots must be writable and are
 * empty on failure, even if some alternatives succeeded first. Only the
 * used limits slots require valid, distinct workspaces. All lifetime,
 * aliasing, shared-work-budget and fact preconditions above apply. */
#define SHELL_DEP_ENTRY_PAIR_MAX_PARTITIONS 9u

typedef struct {
  const char *name;
  uint32_t name_len;
} shell_dep_entry_partition_key_t;

shell_dep_error_t shell_dep_graph_parse_entry_partition_pair(
    const char *cmd, size_t cmd_len, const char *initial_cwd,
    const shell_dep_limits_t limits[SHELL_DEP_ENTRY_PAIR_MAX_PARTITIONS],
    const shell_dep_entry_scalar_t *entry, size_t entry_count,
    const shell_dep_entry_partition_key_t keys[2],
    shell_dep_entry_partition_t cases[SHELL_DEP_ENTRY_PAIR_MAX_PARTITIONS],
    size_t *case_count) SHELL_NONNULL(1, 4, 7, 8, 9);

/* Opt-in partition variants: every alternative must establish reached
 * commands and dependencies. Individual graphs may carry
 * SHELL_DEP_STATUS_ABSTRACT_ARGV.
 * The result is exhaustive under the supplied facts, not an exact argv trace
 * where that bit is set. The exact partition APIs retain their old contracts.
 * No source-only fallback, no partial set on failure. */
shell_dep_error_t shell_dep_graph_parse_abstract_entry_partition(
    const char *cmd, size_t cmd_len, const char *initial_cwd,
    const shell_dep_limits_t limits[SHELL_DEP_ENTRY_MAX_PARTITIONS],
    const shell_dep_entry_scalar_t *entry, size_t entry_count, const char *name,
    uint32_t name_len,
    shell_dep_entry_partition_t cases[SHELL_DEP_ENTRY_MAX_PARTITIONS],
    size_t *case_count) SHELL_NONNULL(1, 4, 7, 9, 10);

shell_dep_error_t shell_dep_graph_parse_abstract_entry_partition_pair(
    const char *cmd, size_t cmd_len, const char *initial_cwd,
    const shell_dep_limits_t limits[SHELL_DEP_ENTRY_PAIR_MAX_PARTITIONS],
    const shell_dep_entry_scalar_t *entry, size_t entry_count,
    const shell_dep_entry_partition_key_t keys[2],
    shell_dep_entry_partition_t cases[SHELL_DEP_ENTRY_PAIR_MAX_PARTITIONS],
    size_t *case_count) SHELL_NONNULL(1, 4, 7, 8, 9);

/* Refine one ordinary scalar by a caller-supplied nonempty literal. Return
 * disjoint alternatives in order: absent, empty, exactly literal, nonempty
 * except literal (omit impossible states). Abstract argv is permitted; the
 * same transactional, shared-budget, arena and lifetime contract as the
 * other partition APIs applies. The literal is a required borrowed byte
 * span and must remain live and immutable while any result borrows it.
 * Retain existing exclusions and return SHELL_DEP_EUNMODELED if the union
 * exceeds SHELL_DEP_SCALAR_MAX_EXCLUSIONS.
 * This API does not discover literals or prove the absence of nounset. */
#define SHELL_DEP_ENTRY_EQUALITY_MAX_PARTITIONS 4u
shell_dep_error_t shell_dep_graph_parse_abstract_entry_equality_partition(
    const char *cmd, size_t cmd_len, const char *initial_cwd,
    const shell_dep_limits_t limits[SHELL_DEP_ENTRY_EQUALITY_MAX_PARTITIONS],
    const shell_dep_entry_scalar_t *entry, size_t entry_count, const char *name,
    uint32_t name_len, const char *literal, uint32_t literal_len,
    shell_dep_entry_partition_t cases[SHELL_DEP_ENTRY_EQUALITY_MAX_PARTITIONS],
    size_t *case_count) SHELL_NONNULL(1, 4, 7, 9, 11, 12);

/* Refine one scalar against 1..SHELL_DEP_SCALAR_MAX_EXCLUSIONS distinct
 * nonempty literals. Return absent, empty, each feasible exact literal in
 * caller order, then the remaining nonempty values, omitting impossible
 * states. Existing exclusions constrain every alternative; a residual
 * requiring more than the bounded number of exclusions fails closed.
 * All output slots are writable; only used limits slots require arenas.
 * Same transactional/lifetime contract as equality_partition. */
#define SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS                                   \
  (SHELL_DEP_SCALAR_MAX_EXCLUSIONS + 3u)
shell_dep_error_t shell_dep_graph_parse_abstract_entry_value_partition(
    const char *cmd, size_t cmd_len, const char *initial_cwd,
    const shell_dep_limits_t limits[SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS],
    const shell_dep_entry_scalar_t *entry, size_t entry_count, const char *name,
    uint32_t name_len, const shell_dep_scalar_literal_t *literals,
    size_t literal_count,
    shell_dep_entry_partition_t cases[SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS],
    size_t *case_count) SHELL_NONNULL(1, 4, 7, 9, 11, 12);

/* Discover comparison hints for one caller-selected ordinary scalar from
 * the final test/[ command in qualified if/elif/while/until guards. Supports
 * direct quoted references, identity transforms, literal default operators and
 * error operators (identity on the nonempty axis only; each partition must
 * independently prove totality) with context-admitted affixes, including
 * bounded complete decoded
 * single-parameter affixes, either operand orientation, and admitted
 * recursive pure test templates. Unary string predicates, comparisons with
 * an empty string, and empty literal case patterns can discover the full-match
 * literal of a literal trim or single-match deleting replacement as a hint
 * (including admitted UTF-8 literals via necessary empty-input conditions),
 * or every member of a small fixed-width positive bracket-set trim,
 * including the fixed-width core of a shortest trim with free-end stars.
 * A bounded equality or finite literal case pattern can additionally
 * discover the preimages of an admitted literal or finite positive-set trim,
 * single-match literal or small finite positive-set replacement (including
 * anchored and deleting forms), nondeleting global literal or small
 * finite positive-set replacement
 * (including valid UTF-8 literal
 * matching patterns and fixed-width UTF-8 trims; the inventory can retain
 * additional necessary candidates on malformed input), a longest ASCII
 * wildcard trim with an established extension witness in its nonempty output,
 * or a zero-offset bounded slice shorter than its width. Repeated stable
 * parameter reads with literal gaps can first invert the repetition to obtain
 * the unique contribution, then use the same input inverse. Gap-free
 * compositions can also supply empty-output hints: one finite necessary
 * nonempty input language of a removal suffices, including literal UTF-8
 * necessary languages, even when another contribution has an infinite wildcard,
 * repetition or bounded-character-count empty-input language. A bounded joint
 * symbolic product may also supply a complete finite ASCII inventory
 * even when no individual language supplies one. Only common members
 * of the retained necessary languages are needed.
 * Disjoint necessary languages on the same axis need no nonempty hint. Mixed
 * identity/default/error-operator repetitions are inverted only for nonempty
 * inputs. A continued parameter name can match the caller's logical key
 * without a pre-existing scalar binding; that match supplies no value fact.
 * Abstract proofs likewise retain a decoded logical name in scratch when
 * no binding exists, so repeated continued/contiguous names share an axis
 * without assuming the scalar absent.
 * An equality or inequality between two admitted repeated/single scalar
 * words can also discover a unique necessary contribution by a bounded
 * word equation, including complete slots resolved from entry facts,
 * constant arithmetic or decoded literal data. On the nonempty input category,
 * equivalent identity expansions share the same contribution; otherwise the
 * parameter spellings must agree. Such hints are optional; every residual graph
 * must independently prove its reached branches.
 * The opposite operand may also supply a resolved value from the caller's
 * entry facts, checked constant arithmetic, or a complete bounded category
 * projection of an explicitly supplied scalar or the other requested axis.
 * A single open parameter surrounded by resolved contributions may use its
 * complete decoded affixes (at most 32 bytes per end) for inverse equality,
 * case-selection, nullness, and word-equation hints. The abstract proof
 * retains that parameter's own input constraints and re-resolves the affixes
 * against current bindings. Complete decoded ANSI-C literal slots and
 * mixed quoted single-contribution words may also enter the bounded word
 * equation proof, using the same invariant decoding and totality checks.
 * Entry-derived hints are not assumed stable across assignments: each
 * resulting graph must prove its current guards. After an unsuccessful
 * lowering, an optional lexical pass may also discover hints using exact
 * values from explicit for-list words, including independently resolved
 * compositions and two nested lexical loops. At most 16 such candidate
 * binding views are tried per axis. These temporary bindings do not prove
 * that a loop is reached, that a word is an actual iteration value, or that
 * the value survives a transfer or later assignment. The original entry
 * facts still define the partition domain; every graph independently proves
 * its reached scalar history. Unknown list values are never replaced with
 * representative strings.
 * If those optional lexical hints do not suffice, restart from the original
 * category domains and collect hints at an unresolved reached predicate,
 * initial case selection or reached ;;& retest. For case matching, find the
 * first arm that prevents a unique choice within the current search suffix;
 * inspect only that arm's patterns. This optional prefix proof shares the
 * work budget and does not replace full-source admission. Retest hints use
 * the scalar bindings at the original selector evaluation, preserved in a
 * private compound-frame snapshot, even if an arm rebinds those names.
 * A loop transfer that leaves the case before the unresolved retest does not
 * request a hint for it. A still-open entry axis at the relevant evaluation
 * may be refined, but an overwritten exact binding cannot request an entry
 * refinement for itself. Every retry must
 * add a distinct nonempty hint within the existing exclusion bound; all
 * attempts share the source-work budget. Hints are copied or source-backed
 * before the failed construction's arena is reused. Discarding earlier
 * optional hints does not remove any original caller constraint. The
 * original domain is rebuilt and every alternative must lower from scratch.
 * This is not a general path-sensitive analysis or a proof of an unresolved
 * guard or retest. Unsupported syntax, expansion errors, unresolved choices
 * and resource failures remain failures when no complete proof is possible.
 * Only complete preimage inventories of at most
 * four distinct nonempty inputs of at most 65 bytes each are used as hints;
 * the empty category is already separate. Discovered input values may be
 * synthesized and use the same arena lifetime as decoded hints below.
 * Star-free case patterns with small positive bracket sets and literal
 * affixes may also supply their complete finite literal products (at most
 * SHELL_DEP_SCALAR_MAX_EXCLUSIONS). Larger products, negated sets and
 * unbounded wildcard languages are not such hints. Case selectors need not
 * be quoted. Comparison bytes borrow a contiguous source span when available;
 * otherwise a decoded hint of at most 65 bytes is copied into each used
 * case's own workspace, outside its graph construction area. Up to 65 bytes
 * per retained synthesized exclusion or exact value may therefore be needed
 * in addition to the graph's normal workspace. Ordinary empty comparisons
 * use the existing category partition.
 * Hints may come from unreachable or rebound guards. They only subdivide
 * the original domain; each alternative still requires a complete analysis.
 * No hint is a branch proof. Unrecognized syntax is not assumed irrelevant;
 * if any resulting alternative cannot be analyzed, fail transactionally.
 * Deduplicate hints and respect existing exclusions.
 * Stop retaining hints when the exclusion domain is full: the residual
 * still includes every omitted value and must independently lower, or the
 * entire partition fails. Exact and NULLISH facts require no discovery.
 * Same workspace, lifetime and shared-budget contract as value_partition.
 * With no discovered literals, use the absent/empty/nonempty partition. */
shell_dep_error_t shell_dep_graph_parse_abstract_entry_auto_partition(
    const char *cmd, size_t cmd_len, const char *initial_cwd,
    const shell_dep_limits_t limits[SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS],
    const shell_dep_entry_scalar_t *entry, size_t entry_count, const char *name,
    uint32_t name_len,
    shell_dep_entry_partition_t cases[SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS],
    size_t *case_count) SHELL_NONNULL(1, 4, 7, 9, 10);

/* Discover comparison hints first independently for two distinct scalar keys.
 * If the initial Cartesian lowering is unmodeled, up to two bounded discovery
 * retries can use the other axis's exact hints and then its feasible categories
 * as temporary facts. If those do not suffice, the bounded explicit for-list
 * hint pass described above may also be tried. An unsuccessful lexical
 * inventory (including one exceeding capacity) may be replaced by the
 * reached-decision refinement pass described above. All returned graphs
 * still refine the original entry domain; no temporary fact is assumed to
 * hold in another partition. Resource failures are not retried. Return the
 * exhaustive Cartesian product (first key is the major axis), subject to
 * the same per-axis exclusion bound and a total of 16 alternatives.
 * A larger necessary product is unmodeled, never truncated to a subset. The
 * same work, workspace, source lifetime, and atomic publication contract apply.
 */
#define SHELL_DEP_ENTRY_AUTO_PAIR_MAX_PARTITIONS 16u
shell_dep_error_t shell_dep_graph_parse_abstract_entry_auto_partition_pair(
    const char *cmd, size_t cmd_len, const char *initial_cwd,
    const shell_dep_limits_t limits[SHELL_DEP_ENTRY_AUTO_PAIR_MAX_PARTITIONS],
    const shell_dep_entry_scalar_t *entry, size_t entry_count,
    const shell_dep_entry_partition_key_t keys[2],
    shell_dep_entry_partition_t cases[SHELL_DEP_ENTRY_AUTO_PAIR_MAX_PARTITIONS],
    size_t *case_count) SHELL_NONNULL(1, 4, 7, 8, 9);

/* Build from the unchanged strict result of shell_parse_fast(), or the
 * qualified prefix result of shell_parse_draft(). cmd and cmd_len must be
 * exactly the immutable source span described by fast. Supplying different
 * source bytes or edited metadata is invalid API use; no correspondence
 * check or second fast parse is performed. Successful supplied results also
 * establish byte admission, which graph construction does not repeat. Error
 * and truncated results retain their ordinary handling. When the lexical
 * range table fills, graph construction can validate and lower a complete
 * bounded loop without relying on the retained prefix for byte admission.
 * Graph construction still checks
 * supported semantics and its resource limits. Borrowed source must outlive
 * the graph, and fast and out must be distinct. NULL fast requests ordinary
 * shell_dep_graph_parse() behavior. Other source/workspace contracts above
 * apply, including error and truncation handling. */
shell_dep_error_t shell_dep_graph_parse_with_fast(
    const char *cmd, size_t cmd_len, const char *initial_cwd,
    const shell_dep_limits_t *limits, const shell_parse_result_t *fast,
    shell_dep_graph_t *out) SHELL_NONNULL(1, 6);

/* Size the caller workspace for graph construction with word resolution.
 * Uses shell_dep_workspace_alignment(). NULL limits selects defaults. Returns
 * false and clears size on arithmetic overflow; no source bytes are inspected.
 * The extra reservation includes bounded metadata, a source-offset index and
 * shell_source_workspace_size() bytes for source-analysis scratch, including
 * compiled conditional programs, pattern evaluation and builtin-test programs.
 * Source and expansion payloads otherwise remain borrowed. */
bool shell_dep_resolved_workspace_size(size_t command_length,
                                       const shell_dep_limits_t *limits,
                                       size_t *workspace_size) SHELL_NONNULL(3);

/* Construct a graph using application-supplied canonical whole-word values.
 * The ordinary graph source/CWD/limits/output contracts apply. Workspace must
 * meet shell_dep_resolved_workspace_size(), including with a NULL callback
 * (which leaves dynamic words unresolved). context is optional application
 * state. Each eligible dynamic source word is queried at most once, in analysis
 * order, not runtime scheduling order. Source syntax is validated before any
 * callback; callback effects themselves cannot be rolled back.
 *
 * Callback payloads are borrowed by resolved FILE documents: keep them alive
 * and immutable for the graph lifetime, not just until this function returns.
 * No expansion is executed or reparsed as shell source. SUBST inspection
 * obligations are retained. Malformed/failed values return SHELL_DEP_EEXPAND
 * with an empty error graph. Truncation retains normal partial-graph handling.
 *
 * Optional unresolved_paths references SHELL_DEP_MAX_NODES writable bytes,
 * distinct from inputs, output and workspace. It receives one flag per retained
 * node for unresolved active pathname expansion, including filesystem-predicate
 * operands and removed byte-flow edges. Predicate paths are marked only when
 * a retained grammar alternative can select the check. Flags survive output
 * truncation for retained owners. Unused bytes and all flags on errors other
 * than truncation are zero. */
shell_dep_error_t shell_dep_graph_parse_resolved(
    const char *cmd, size_t cmd_len, const char *initial_cwd,
    const shell_dep_limits_t *limits, shell_dep_graph_t *out,
    shell_expand_word_netargv_fn expand, void *context,
    uint8_t *unresolved_paths) SHELL_NONNULL(1, 5);

/* True for a certified, foreground Bash wait -f invocation with no job
 * operands in this shell. A successful ordinary return is separate from
 * setup failure or interruption. This does not identify any runtime job
 * or imply that descendants of waited jobs have stopped. */
bool shell_dep_wait_all_termination_request(const shell_dep_cmd_t *cmd)
    SHELL_NONNULL(1);

/* One quoted $! argument of a certified wait in the foreground owning
 * shell, optionally with -f and --. This identifies a request for the
 * last launch's handle, not a held handle or a successful wait.
 * -n, including a supported result-writing form, must have only this
 * exact candidate. A bare next-job
 * wait or a candidate list does not identify a source owner. */
bool shell_dep_wait_last_job_request(const shell_dep_cmd_t *cmd)
    SHELL_NONNULL(1);

/* A covered wait in its owning shell, with a single quoted named scalar
 * operand after -- or at a certified numeric option position. Borrow
 * the exact scalar name on true. The decoded
 * request does not certify that the variable holds a waitable child PID. */
bool shell_dep_wait_named_job_request(const shell_dep_cmd_t *cmd,
                                      const char **name, size_t *length)
    SHELL_NONNULL(1, 2, 3);

typedef struct {
  const char *name;
  size_t length;
} shell_dep_wait_scalar_t;

typedef struct {
  shell_dep_wait_scalar_t result;
  shell_dep_wait_scalar_t named[2];
  uint8_t named_count;
  bool last_pid;
  bool force;
} shell_dep_wait_result_request_t;

/* Borrow the plain result variable and requested candidates from a
 * certified wait in its foreground owning shell. last_pid means one
 * direct quoted $!; named_count lists one or two operand slots, where
 * a NULL name denotes a direct quoted $! in a pair.
 * When both are absent, all explicitly supplied selectors are empty.
 * A request does not prove eligibility, a fresh result, or retirement.
 * Leave out undisturbed when this shape is not certified. */
bool shell_dep_wait_parent_result_request(const shell_dep_cmd_t *cmd,
                                          shell_dep_wait_result_request_t *out)
    SHELL_NONNULL(1, 2);

/* A complete two-operand wait request uses the existing result selector
 * representation. With no -p result operand, result.name is NULL. The
 * next_job flag distinguishes selecting one candidate from attempting
 * the operands sequentially. Both require an explicit option boundary
 * before the named words, or a certified numeric first operand. A NULL
 * name in either of the two operand slots
 * means a direct quoted $! in that operand position.
 * No child identity or termination is asserted. */
bool shell_dep_wait_parent_pair_request(const shell_dep_cmd_t *cmd,
                                        shell_dep_wait_result_request_t *out,
                                        bool *next_job) SHELL_NONNULL(1, 2, 3);

typedef struct {
  size_t bytes;
  size_t trailing_newlines;
} shell_dep_text_extent_t;

typedef struct {
  const char *name; /* Borrowed literal source spelling. */
  size_t name_length;
} shell_dep_printf_assignment_request_t;

/* A canonical resolved Bash printf -v request with a contiguous plain
 * destination, optionally enclosed in one quote pair.
 * Also accepts unresolved whole quoted scalar data when the format uses
 * only bare %s and constant runs. No proof of payload, storage binding,
 * assignability or runtime success. On false leave out unchanged. */
bool shell_dep_printf_assignment_request(
    const shell_dep_graph_t *graph, uint32_t owner,
    shell_dep_printf_assignment_request_t *out) SHELL_NONNULL(1, 3);

typedef struct {
  const char *name; /* Borrowed literal source spelling. */
  size_t name_length;
  shell_dep_text_extent_t rendered;
} shell_dep_printf_literal_assignment_t;

/* A canonical resolved Bash printf -v plain-name request with a literal
 * format and covered literal arguments. The rendered summary is conditional:
 * it is not stdout, nor proof that the destination exists, is writable,
 * is not a nameref, or belongs to any particular scope. On false out is
 * unchanged. graph and its source are unchanged and out is separate. */
bool shell_dep_printf_literal_assignment(
    const shell_dep_graph_t *graph, uint32_t owner,
    shell_dep_printf_literal_assignment_t *out) SHELL_NONNULL(1, 3);

/* Optional bounded materialization of the same conditional -v request,
 * including repeated format cycles and significant trailing newlines.
 * All argv must be static; NUL, unsupported formats and overflow refuse.
 * On false all outputs remain unchanged. No storage binding is asserted. */
bool shell_dep_printf_literal_assignment_bytes(
    const shell_dep_graph_t *graph, uint32_t owner,
    shell_dep_printf_assignment_request_t *request, char *bytes,
    size_t capacity, size_t *length) SHELL_NONNULL(1, 3, 4, 6);

typedef enum {
  SHELL_DEP_EXIT_TRAP_UNPROVED = 0,
  SHELL_DEP_EXIT_TRAP_DEFAULT,
  SHELL_DEP_EXIT_TRAP_IGNORED,
} shell_dep_exit_trap_t;

/* A certified Bash request to reset or ignore EXIT. This is the requested
 * change on successful invocation, not the pre-invocation state. The caller
 * supplies a command from a validated graph. Other registry operations do
 * not establish an edit. */
shell_dep_exit_trap_t shell_dep_exit_trap_edit(const shell_dep_cmd_t *cmd)
    SHELL_NONNULL(1);

/* Single inspection for consumers needing both facts. Returns true for a
 * certified plain request; when the literal recipe is complete, also
 * publishes its rendered extent. Unresolved data never yields zero as a
 * stand-in for a known extent. On false all outputs remain unchanged. */
bool shell_dep_printf_assignment_evidence(
    const shell_dep_graph_t *graph, uint32_t owner,
    shell_dep_printf_literal_assignment_t *out, bool *extent_known)
    SHELL_NONNULL(1, 3, 4);

/* The caller establishes the exact non-NUL scalar bytes at this
 * invocation. One or more whole quoted reads in data slots borrow that
 * value directly. An attached -v operand may use the same scalar if its
 * bytes form an ordinary identifier; the published name then borrows value.
 * The request and rendered extent remain separate from storage binding. */
bool shell_dep_printf_bound_assignment_evidence(
    const shell_dep_graph_t *graph, uint32_t owner, const char *name,
    size_t name_length, const char *value, size_t value_length,
    shell_dep_printf_literal_assignment_t *out, bool *extent_known)
    SHELL_NONNULL(1, 3, 5, 7, 8);
/* A bounded source-name census, independent of the two-row demand cache. */
enum { SHELL_DEP_PRINTF_MAX_SCALARS = 8 };

typedef struct {
  const char *name, *value;
  size_t name_length, value_length;
} shell_dep_printf_scalar_t;

/* As for single-scalar evidence, except independent target and data names
 * may have distinct certified values. Duplicate names are not admitted. */
bool shell_dep_printf_bound_assignment_values(
    const shell_dep_graph_t *graph, uint32_t owner,
    const shell_dep_printf_scalar_t *scalars, size_t count,
    shell_dep_printf_literal_assignment_t *out, bool *extent_known)
    SHELL_NONNULL(1, 3, 5, 6);

/* Select the plain scalar needed by the supported -v shape. A dynamic
 * destination takes priority over payload precision; a literal destination
 * accepts one common name across whole quoted data fields. */
bool shell_dep_printf_assignment_scalar_reference(
    const shell_dep_graph_t *graph, uint32_t owner, const char **name,
    size_t *length) SHELL_NONNULL(1, 3, 4);
typedef struct {
  const char *name;
  size_t length;
} shell_dep_printf_scalar_ref_t;

/* A literal target and bare %s of one quoted ordinary scalar. This
 * identifies a copy request, not the current source value, assignability,
 * or successful storage. On false outputs remain unchanged. */
bool shell_dep_printf_scalar_copy_request(
    const shell_dep_graph_t *graph, uint32_t owner,
    shell_dep_printf_assignment_request_t *destination,
    shell_dep_printf_scalar_ref_t *source) SHELL_NONNULL(1, 3, 4);

/* Fetch the first bounded distinct set of references, with a dynamic
 * destination first. The renderer still validates every actual read, so
 * omitted names cannot turn an unknown extent into a known one. */
size_t shell_dep_printf_assignment_scalar_references(
    const shell_dep_graph_t *graph, uint32_t owner,
    shell_dep_printf_scalar_ref_t out[SHELL_DEP_PRINTF_MAX_SCALARS])
    SHELL_NONNULL(1, 3);

/* Conditional stdout extent for a covered Bash printf with literal text,
 * %%, escapes, and repeated finite cycles of literal bare %s fields.
 * A bare %b is covered only when its decoded input has no backslash.
 * An unsupplied string field emits no bytes and remains unsupplied in
 * argv proofs. Constant format fragments are summarized once.
 * No inferred output for external commands, variable formats, NUL or
 * unresolved escapes, fields, option or operand expansions.
 * The summary says nothing about whether an invocation or write succeeds. */
bool shell_dep_printf_literal_extent(const shell_dep_graph_t *graph,
                                     uint32_t owner,
                                     shell_dep_text_extent_t *out)
    SHELL_NONNULL(1, 3);

/* Conditional extent of a covered Bash literal stdout emitter:
 * shell_dep_printf_literal_extent or an option-free, backslash-free
 * literal Bash echo. No claim about launch, write, or delivery. */
bool shell_dep_literal_stdout_extent(const shell_dep_graph_t *graph,
                                     uint32_t owner,
                                     shell_dep_text_extent_t *out)
    SHELL_NONNULL(1, 3);

/* Bounded NUL-free exact literal stdout bytes from the same registered
 * Bash printf/echo recipes. Conditional on the modeled emitter; no write,
 * capture or runtime delivery success follows. On false outputs unchanged. */
bool shell_dep_literal_stdout_bytes(const shell_dep_graph_t *graph,
                                    uint32_t owner, char *bytes,
                                    size_t capacity, size_t *length)
    SHELL_NONNULL(1, 3, 5);

/* Pure Bash capture transfer for an already-known NUL-free byte extent.
 * The entire final run of LF bytes is removed. */
bool shell_dep_capture_trim_text_extent(shell_dep_text_extent_t source,
                                        shell_dep_text_extent_t *captured)
    SHELL_NONNULL(2);

/* Sparse predecessor-independent facts for a direct, assignment-only
 * capture followed immediately by one ordinary sequence successor.
 * O(nodes + edges), immutable input and separate output required. */
typedef struct {
  uint8_t assignment[SHELL_DEP_MAX_NODES];
  uint8_t next[SHELL_DEP_MAX_NODES];
} shell_dep_capture_relay_index_t;

void shell_dep_capture_relay_index_build(const shell_dep_graph_t *graph,
                                         shell_dep_capture_relay_index_t *out)
    SHELL_NONNULL(1, 2);

/* A whole substitution assigned to one plain scalar, with only the
 * represented direct literal-argv producer in its source span. The
 * selected SUBST edge still supplies the producer and assignment owners.
 * This proves the binding's shape, not bytes, success, or later liveness. */
bool shell_dep_single_capture_assignment(
    const shell_dep_graph_t *graph,
    const shell_dep_capture_relay_index_t *index, uint32_t edge_id,
    uint8_t *document) SHELL_NONNULL(1, 2, 4);

/* Demand-built by assignment owner. One plus each node ID; zero means
 * no proof (the producer byte can also mark an ambiguous occurrence).
 * Build once for consumers needing to join exact capture requests with
 * reaching stores. No state, command behavior, or bytes are inferred. */
typedef struct {
  uint8_t producer[SHELL_DEP_MAX_NODES];
  uint8_t document[SHELL_DEP_MAX_NODES];
} shell_dep_capture_assignment_index_t;
void shell_dep_capture_assignment_index_build(
    const shell_dep_graph_t *graph, shell_dep_capture_assignment_index_t *out)
    SHELL_NONNULL(1, 2);

typedef struct {
  uint8_t receiver;
  size_t appended_newlines;
  size_t prefix_final_newlines; /* Reach the suffix only for empty captures. */
} shell_dep_printf_capture_replay_t;

/* A direct command capture is replayed by a known Bash printf of one
 * quoted captured field. The capture must be the last supplied bare %s
 * operand of one complete cycle. Earlier fields are literal prefix data;
 * after the capture the format can emit only LF bytes. Also accept an unchanged
 * whole scalar received through a sole assignment and its next ordinary
 * sequence successor after any proved top-level passive : or true stages.
 * Reject collectors, pathname captures, process substitutions, and composed
 * data words. On true this identifies the replay request and suffix, not
 * whether it runs or reaches any file. Out is unchanged on false. */
bool shell_dep_printf_capture_replay(
    const shell_dep_graph_t *graph,
    const shell_dep_capture_relay_index_t *index, uint32_t edge_id,
    shell_dep_printf_capture_replay_t *out) SHELL_NONNULL(1, 2, 4);

typedef struct {
  uint32_t
      fields; /* Bare %s, %c or %b conversions per repeatable format cycle. */
  uint32_t supplied; /* Exactly one effective field per counted operand. */
  uint32_t missing;  /* In the last cycle, including an initial empty call. */
  bool stopped;      /* A supplied bare %b operand can stop the whole cycle. */
} shell_dep_printf_string_cycle_t;

/* A certified Bash printf stdout form and an exact positive-width cycle
 * of bare %s, %c or %b slots with fixed format text, including %% and
 * covered escapes. Optional -- is not data. Every reached %b operand must
 * establish whether it stops output. Missing fields count implicit args
 * separately. This does not inspect record delimiters or runtime I/O. */
bool shell_dep_printf_string_cycle(const shell_dep_graph_t *graph,
                                   uint32_t owner,
                                   shell_dep_printf_string_cycle_t *out)
    SHELL_NONNULL(1, 3);

typedef enum {
  SHELL_DEP_PATH_WORD_UNKNOWN,
  SHELL_DEP_PATH_WORD_LITERAL,
  SHELL_DEP_PATH_WORD_PROCESS_READ,
  SHELL_DEP_PATH_WORD_PROCESS_WRITE,
} shell_dep_path_word_origin_t;

/* Classify one logical argument after the effective command, using a complete
 * ordinary source graph. Preceding words must each contribute one field.
 * Literal is a nonempty fixed word, not a regular-file or seekability proof.
 * PROCESS_READ/WRITE means the entire word is one nonempty Bash process
 * substitution of that direction, not a filename that happens to look like
 * /dev/fd/N. No runtime path, launch or descriptor lifetime is asserted. */
shell_dep_path_word_origin_t
shell_dep_command_path_word_origin(const shell_dep_graph_t *graph,
                                   uint32_t owner, uint32_t argument)
    SHELL_NONNULL(1);

/* Borrow the contiguous name from the selected Bash read's exact
 * source argv. This identifies the assignment destination, not whether
 * the call assigned it, what bytes it received, or its later value. */
bool shell_dep_read_plain_target(const shell_dep_cmd_t *cmd, const char **name,
                                 size_t *length) SHELL_NONNULL(1, 2, 3);
/* The complete static target list determines possible scalar replacement,
 * including implicit REPLY, independently of exact data or return status. */
typedef enum {
  SHELL_DEP_READ_SCALAR_NOT_PARENT,
  SHELL_DEP_READ_SCALAR_OPAQUE,
  SHELL_DEP_READ_SCALAR_NONE,
  SHELL_DEP_READ_SCALAR_REPLACE,
  SHELL_DEP_READ_SCALAR_EMPTY, /* Selected zero count, on raw success only. */
} shell_dep_read_scalar_effect_t;
shell_dep_read_scalar_effect_t
shell_dep_read_scalar_effect(const shell_dep_cmd_t *cmd, const char *name,
                             size_t length) SHELL_NONNULL(1, 2);

/* A complete ordinary zero-count read, with no polling or later count
 * override. After a successful invocation it stores empty bytes, without
 * proving any input consumption or successful descriptor setup. */
bool shell_dep_read_zero_count_target(const shell_dep_graph_t *graph,
                                      uint32_t owner, const char **name,
                                      size_t *length) SHELL_NONNULL(1, 3, 4);
/* A bounded Bash builtin invocation can preserve a selected scalar while
 * returning its own status. No descriptor setup, wrappers that replace
 * the shell, scope transition, or unproved argv writes are certified. */
bool shell_dep_literal_builtin_preserves_scalar(const shell_dep_cmd_t *cmd,
                                                const char *name, size_t length)
    SHELL_NONNULL(1, 2);

/* Existing ordered local descriptor setup with no scalar mutation.
 * Certifies setup transparency, not successful setup or raw invocation. */
bool shell_dep_literal_setup_preserves_scalars(const shell_dep_cmd_t *cmd)
    SHELL_NONNULL(1);

typedef struct {
  size_t bytes; /* Supplied raw bytes before the first LF, excluding it. */
  bool newline;
} shell_dep_text_first_line_t;

typedef struct {
  size_t bytes;    /* Payload after modeled read escapes, before IFS. */
  bool terminated; /* Delimiter or certified count completed the frame. */
} shell_dep_text_first_record_t;

/* A certified read of its own newly opened literal inline input.
 * Non-raw records process escapes and line continuations through
 * the same character-count and delimiter transfer.
 * The default LF or an explicitly admitted single ASCII delimiter frames
 * the first record. A positive -n can finish it at a character count;
 * -N ignores the delimiter. Counts accept ASCII under either mode, raw
 * bytes under attested C/POSIX and strictly valid UTF-8 under an attested
 * UTF-8 locale. Bytes are before IFS processing and depend on delivery. */
bool shell_dep_read_local_inline_record(const shell_dep_graph_t *graph,
                                        uint32_t owner,
                                        shell_dep_text_first_record_t *out)
    SHELL_NONNULL(1, 3);

enum { SHELL_DEP_READ_LITERAL_BYTES = 256 };
typedef struct {
  uint16_t offset, length;
  uint8_t target_token; /* UINT8_MAX designates implicit REPLY. */
} shell_dep_read_literal_field_t;
typedef struct {
  char bytes[SHELL_DEP_READ_LITERAL_BYTES];
  shell_dep_read_literal_field_t fields[SHELL_DEP_MAX_TOKENS];
  uint8_t count;
  bool complete;
} shell_dep_read_literal_fields_t;

/* A single bounded actual inline or process-input frame, with independently
 * certified literal IFS or an unsplit request. Each field borrows a slice
 * of the one decoded record, in target assignment order (including empty
 * values and repeated target occurrences). This conditional frame is not
 * evidence of delivery, assignment success, or absence of I/O errors.
 * On false the output is unchanged. */
bool shell_dep_read_local_literal_fields(const shell_dep_graph_t *graph,
                                         uint32_t owner,
                                         shell_dep_read_literal_fields_t *out)
    SHELL_NONNULL(1, 3);

typedef struct {
  const char *name;
  size_t name_length;
  bool complete; /* Delimiter or count, rather than EOF, framed the value. */
} shell_dep_read_literal_value_t;

/* Select the surviving first destination and value from a complete
 * field projection of this same command. Later duplicates do not borrow
 * the first field. Outputs are unchanged on false. */
bool shell_dep_read_literal_fields_primary(
    const shell_dep_cmd_t *cmd, const shell_dep_read_literal_fields_t *fields,
    shell_dep_read_literal_value_t *out, char *bytes, size_t capacity,
    size_t *length) SHELL_NONNULL(1, 2, 3, 4, 6);

/* Conditional bounded scalar bytes of an own literal inline read, only
 * with a separately certified literal IFS prefix or unsplit request. Uses the
 * identical escape and delimiter/count stream as the framing query. This does
 * not assert actual delivery, a read status, assignability or the absence of
 * I/O errors. On false outputs remain unchanged. */
bool shell_dep_read_local_inline_value(const shell_dep_graph_t *graph,
                                       uint32_t owner,
                                       shell_dep_read_literal_value_t *out,
                                       char *bytes, size_t capacity,
                                       size_t *length)
    SHELL_NONNULL(1, 3, 4, 6);

/* A certified, single-target Bash read -r of its own newly opened literal
 * inline input with LF framing. Report its first framed line,
 * before IFS processing, conditional on setup and delivery. A group or
 * inherited open may already have been read; its origin is not a cursor.
 * Never describes a pathname's contents or an actual read status. Use an
 * unchanged, complete dependency graph and a valid owner index. */
bool shell_dep_read_local_inline_line(const shell_dep_graph_t *graph,
                                      uint32_t owner,
                                      shell_dep_text_first_line_t *out)
    SHELL_NONNULL(1, 3);

/* Framing of a supported Bash printf's literal stdout.
 * This uses the same decoder as literal extent; no assertion that stdout
 * connects to a reader or delivers its bytes or EOF. */
bool shell_dep_printf_literal_first_line(const shell_dep_graph_t *graph,
                                         uint32_t owner,
                                         shell_dep_text_first_line_t *out)
    SHELL_NONNULL(1, 3);

/* A single-target read -r whose own selected numeric process input has
 * one covered Bash printf or option-free, backslash-free literal Bash echo.
 * Relate the first source line
 * to this descriptor before IFS processing. A compound producer, alias from
 * another open, external command or unresolved format is not evidence.
 * This assumes delivery and producer completion; no actual EOF is observed. */
bool shell_dep_read_local_process_line(const shell_dep_graph_t *graph,
                                       uint32_t owner,
                                       shell_dep_text_first_line_t *out)
    SHELL_NONNULL(1, 3);
/* The same local producer and delivery assumptions, with the selected
 * record delimiter and positive count when proved. Counted UTF-8 output
 * uses a fully framed supported printf cycle or a literal option-free echo,
 * with the same strict character decoder as inline input. Non-raw records
 * stream through the same escape decoder as inline input. */
/* Exact bounded scalar frame, conditional on delivery from the independently
 * certified own process-substitution literal producer, with certified IFS or an
 * unsplit request. */
bool shell_dep_read_local_process_value(const shell_dep_graph_t *graph,
                                        uint32_t owner,
                                        shell_dep_read_literal_value_t *out,
                                        char *bytes, size_t capacity,
                                        size_t *length)
    SHELL_NONNULL(1, 3, 4, 6);

bool shell_dep_read_local_process_record(const shell_dep_graph_t *graph,
                                         uint32_t owner,
                                         shell_dep_text_first_record_t *out)
    SHELL_NONNULL(1, 3);

typedef struct {
  const char *name;
  size_t name_length;
  /* Raw predicate lane for an empty value, before either inversion.
   * UNPROVED for comparisons against a nonempty literal. */
  shell_dep_return_status_t empty_return;
} shell_dep_scalar_string_test_t;

/* The right-hand variable in a reversed comparison must be fully quoted
 * to distinguish string equality from Bash pattern matching. */
bool shell_dep_scalar_string_test(const shell_dep_cmd_t *cmd,
                                  shell_dep_scalar_string_test_t *out)
    SHELL_NONNULL(1, 2);

typedef struct {
  const char *name;
  size_t name_length;
  bool equal_on_success;
} shell_dep_scalar_equality_witness_t;

/* A counted ordinary test/[ comparison or certified literal string [[ ]]
 * predicate against one plain scalar. The designated raw return establishes
 * the exact nonempty scalar bytes. Empty literals cannot distinguish unset
 * from a set empty scalar. Active conditional patterns, setup, arithmetic
 * operands and compound grammar are excluded. On failure no output proof is
 * published; scratch may be modified. */
bool shell_dep_scalar_equality_witness_bytes(
    const shell_dep_cmd_t *cmd, shell_dep_scalar_equality_witness_t *test,
    char *bytes, size_t capacity, size_t *written) SHELL_NONNULL(1, 2, 3, 5);

typedef enum {
  SHELL_DEP_CAPTURE_UNPROVED,
  SHELL_DEP_CAPTURE_CLEARED,
  SHELL_DEP_CAPTURE_SET,
} shell_dep_capture_state_t;

/* The action on BASH_REMATCH if this exact conditional occurrence executes.
 * A miss clears both slots, even if the predicate was negated. SET borrows
 * an exact nonempty source span for slot zero or one; all other results
 * leave the outputs unchanged. This is not a reaching-register query. */
shell_dep_capture_state_t
shell_dep_decimal_capture_slot(const shell_dep_cmd_t *cmd, unsigned slot,
                               const char **value, size_t *length)
    SHELL_NONNULL(1, 3, 4);

/* Borrow the contiguous literal subject of a known decimal capture, without
 * the enclosing source quote pair. cmd comes from an admitted graph.
 * No name expansion, byte scan or allocation. */
bool shell_dep_decimal_capture_subject(const shell_dep_cmd_t *cmd,
                                       const char **value, size_t *length)
    SHELL_NONNULL(1, 2, 3);

/* Borrow the named operand of a certified passive scalar string test.
 * Only plain references and supported literal comparisons qualify. The
 * certificate classifies the operation, not the current scalar value. */
bool shell_dep_scalar_string_test_name(const shell_dep_cmd_t *cmd,
                                       const char **name, size_t *length)
    SHELL_NONNULL(1, 2, 3);

typedef struct {
  const char *left, *right;
  size_t left_length, right_length;
  bool unequal;
} shell_dep_scalar_comparison_t;

/* A passive comparison of two plain scalar or latest-child references.
 * A NULL operand name and zero width represents the current $! role.
 * The right reference
 * must be fully quoted so its value is not interpreted as a Bash pattern.
 * The borrowed names identify operands, not their current bytes or the
 * outcome; conditional and enclosing pipeline inversions are separate. */
bool shell_dep_scalar_string_comparison(const shell_dep_cmd_t *cmd,
                                        shell_dep_scalar_comparison_t *out)
    SHELL_NONNULL(1, 2);

typedef struct {
  const char *name;
  size_t name_length;
  const char *peer;
  size_t peer_length;
  intmax_t bound;
  shell_conditional_predicate_t predicate;
  bool scalar_on_left, negated;
} shell_dep_scalar_numeric_test_t;

/* A counted test/[ comparison of one ordinary fully quoted scalar with
 * a literal integer. Bash test uses signed decimal, not shell arithmetic.
 * The raw result is refined only when the reaching scalar is a valid integer.
 */
bool shell_dep_scalar_numeric_test(const shell_dep_cmd_t *cmd,
                                   shell_dep_scalar_numeric_test_t *out)
    SHELL_NONNULL(1, 2);
uint8_t shell_dep_bound_scalar_numeric_return(
    const shell_dep_scalar_numeric_test_t *test, const char *value,
    size_t length) SHELL_NONNULL(1, 2);

/* Both operands of a counted numeric comparison can be exact reaching
 * scalars. The recipe's name is the left operand, peer is the right. */
uint8_t shell_dep_bound_scalar_numeric_pair_return(
    const shell_dep_scalar_numeric_test_t *test, const char *left,
    size_t left_length, const char *right, size_t right_length)
    SHELL_NONNULL(1, 2, 4);

/* A source-certified scalar or status observer whose predicate itself
 * cannot write scalar state. Any physical setup is assessed separately. */
/* Static ordinary scalar presence, with the primary's own negation
 * applied but not the surrounding pipeline inversion. */
bool shell_dep_scalar_presence_test(const shell_dep_cmd_t *cmd,
                                    const char **name, size_t *length,
                                    bool *set_on_success)
    SHELL_NONNULL(1, 2, 3, 4);
bool shell_dep_flow_passive_scalar_predicate(const shell_dep_cmd_t *cmd)
    SHELL_NONNULL(1);

typedef struct {
  const char *name;
  size_t name_length;
  uint64_t limit;
  shell_conditional_predicate_t predicate;
  bool length_on_left;
  bool negated;
} shell_dep_scalar_length_test_t;

/* A passive [[ or (( comparison of the Bash character count of one
 * ordinary named scalar and a nonnegative literal arithmetic bound.
 * Borrow the name. Does not determine its value, locale, binding type
 * or runtime outcome. The enclosing pipeline's inversion is separate. */
bool shell_dep_scalar_length_test(const shell_dep_cmd_t *cmd,
                                  shell_dep_scalar_length_test_t *out)
    SHELL_NONNULL(1, 2);
/* Raw outcome that uniquely implies zero length, before negation.
 * An ordinary upper bound covering nonempty values proves no empty lane. */
uint8_t
shell_dep_scalar_length_empty_return(const shell_dep_scalar_length_test_t *test)
    SHELL_NONNULL(1);

typedef struct {
  uint8_t c_posix;
  uint8_t utf8;
} shell_dep_scalar_length_outcomes_t;

/* Evaluate one certified length observation on caller-provided exact bytes.
 * Keep C/POSIX byte counting and UTF-8 character counting separate; malformed
 * UTF-8 keeps both outcomes for that lane. These masks already include the
 * [[ condition's internal negation, not an enclosing pipeline inversion.
 * This does not resolve a scalar or assume either executor locale. */
bool shell_dep_scalar_length_outcomes(
    const shell_dep_scalar_length_test_t *test, const char *value,
    size_t length, shell_dep_scalar_length_outcomes_t *out)
    SHELL_NONNULL(1, 2, 4);

typedef enum {
  SHELL_DEP_WAIT_NOT_OWNING,
  SHELL_DEP_WAIT_OTHER,
  SHELL_DEP_WAIT_ALL_TERMINATION,
  SHELL_DEP_WAIT_LAST_TERMINATION,
  SHELL_DEP_WAIT_SAVED_TERMINATION,
  SHELL_DEP_WAIT_REJECTED, /* Certified failure before selecting any job. */
} shell_dep_wait_termination_t;

/* Classify an exact parent wait request. Only -f of all children or -f of
 * one exact quoted $! or option-safe quoted scalar has a termination
 * selector. A scalar selector still needs a reaching capture proof.
 * Neither a request nor its raw failure proves a job was retired. */
shell_dep_wait_termination_t
shell_dep_wait_termination(const shell_dep_cmd_t *cmd) SHELL_NONNULL(1);

/* Same selector proof with the executor's immutable no-job-control
 * assertion. Bash ordinary wait then waits for termination as well.
 * Raw failure never qualifies; no actual child status is inferred. */
shell_dep_wait_termination_t
shell_dep_wait_termination_profile(const shell_dep_cmd_t *cmd, bool no_monitor)
    SHELL_NONNULL(1);

typedef enum {
  SHELL_DEP_GETOPTS_NOT_PARENT,
  SHELL_DEP_GETOPTS_UNPROVED,
  SHELL_DEP_GETOPTS_REJECTED_BEFORE_SCAN,
  SHELL_DEP_GETOPTS_POSITIONAL,
  SHELL_DEP_GETOPTS_EXPLICIT,
} shell_dep_getopts_form_t;

/* Classify the request, not the current cursor or the scanner's return.
 * A covered literal optstring and a plain destination are required. The
 * positional form may be implicit or use exactly one whole quoted vector
 * as the sole data tail. Explicit data fields may also be pure reads of
 * whole quoted plain scalars. No argument contents or results are inferred. */
shell_dep_getopts_form_t shell_dep_getopts_form(const shell_dep_cmd_t *cmd)
    SHELL_NONNULL(1);

/* Actual output ownership, not a cursor or exact assigned-byte proof.
 * Ordinary destination replacement differs from the implicit OPTARG
 * unset/assignment and special OPTIND update. A pre-scan rejection has
 * no data-phase writes. */
typedef enum {
  SHELL_DEP_GETOPTS_SCALAR_NOT_PARENT,
  SHELL_DEP_GETOPTS_SCALAR_OPAQUE,
  SHELL_DEP_GETOPTS_SCALAR_NONE,
  SHELL_DEP_GETOPTS_SCALAR_REPLACE,
} shell_dep_getopts_scalar_effect_t;
shell_dep_getopts_scalar_effect_t
shell_dep_getopts_scalar_effect(const shell_dep_cmd_t *cmd, const char *name,
                                size_t length) SHELL_NONNULL(1, 2);

const char *shell_dep_edge_type_name(shell_dep_edge_type_t type);
const char *shell_dep_node_type_name(shell_dep_node_type_t type);
const char *shell_dep_doc_kind_name(shell_dep_doc_kind_t kind);

typedef bool (*shell_dep_doc_content_visitor_t)(const char *bytes,
                                                size_t length, void *context);

/* Enumerate a bounded literal brace product of one actual source argument,
 * from a complete ordinary source graph. The executor's default enabled
 * braceexpand contract applies. Alternatives are simple nonempty ASCII
 * atoms; quoted, nested, ranged, or otherwise dynamic words are not
 * handled. Visit in Bash order, once per field including duplicates. An
 * unsupported shape calls no visitor; a false visitor stops immediately.
 * On success field_count (if non-NULL) counts occurrences. Borrowed field
 * bytes expire after callback. No callback executes the script. */
bool shell_dep_visit_literal_brace_argument(
    const shell_dep_graph_t *graph, uint32_t owner, uint32_t token,
    shell_dep_doc_content_visitor_t visit, void *context, size_t *field_count)
    SHELL_NONNULL(1, 4);

/* Visit contiguous nonempty spans of the logical value in order, without
 * copying. Spans borrow the original document. Literal heredocs are exact
 * with the declared leading-tab transformation; expandable documents are
 * still only source templates. No visit for empty content. False means
 * invalid document metadata or the callback stopped the walk. */
bool shell_dep_doc_visit_content(const shell_dep_doc_t *doc,
                                 shell_dep_doc_content_visitor_t visitor,
                                 void *context) SHELL_NONNULL(1, 2);

/** Visit exact supplied bytes of a literal inline input. A quoted heredoc
 * uses its logical tab-stripped content. A literal here-string contributes
 * its decoded word and one additional LF, even for an empty word. Other
 * documents, expansions, malformed source, or a stopped visitor return
 * false; previously visited bytes must then be discarded. Chunks are
 * usable only during the callback. This is setup payload, not a cursor or
 * proof that a command read the data. */
bool shell_dep_doc_visit_literal_input(const shell_dep_doc_t *doc,
                                       shell_dep_doc_content_visitor_t visitor,
                                       void *context) SHELL_NONNULL(1, 2);

/** Measure document content without allocating. Heredoc spans include every
 * body byte before the closing delimiter line, including the final LF when
 * present. For a literal heredoc this is its exact payload; `<<-` removes
 * leading tabs from each body line. Expandable bodies remain unevaluated
 * source templates, not claims about expanded runtime bytes. Empty bodies
 * have zero length; carriage returns are never normalized. */
bool shell_dep_doc_content_length(const shell_dep_doc_t *doc,
                                  size_t *content_length) SHELL_NONNULL(1, 2);

/** Write the logical value bytes of a document into caller storage. Measure
 * first; on failure `written` is zero and no partial content is exposed. A
 * NULL destination is accepted only for empty logical content. The destination
 * must not overlap the document's borrowed value span; this caller precondition
 * is not checked at runtime. */
bool shell_dep_doc_write_content(const shell_dep_doc_t *doc, char *destination,
                                 size_t destination_size, size_t *written)
    SHELL_NONNULL(1, 4);

/** Measure or write an ENVVAR document's logical identifier. Assignment names
 * are quote-removed; ENV_READ names are already logical bytes. The write
 * API is failure-atomic and does not add a NUL terminator. Other document
 * kinds, malformed assignment spans, and invalid ENV_READ identifiers or
 * absent-value metadata are rejected. Assignment spans are checked for a
 * single source word within the bounded word-verification budget. The
 * destination must not overlap borrowed name/assignment storage, including
 * its value; this caller precondition is not checked at runtime. */
bool shell_dep_doc_env_name_length(const shell_dep_doc_t *doc,
                                   size_t *name_length) SHELL_NONNULL(1, 2);
bool shell_dep_doc_write_env_name(const shell_dep_doc_t *doc, char *destination,
                                  size_t destination_size, size_t *written)
    SHELL_NONNULL(1, 2, 4);
/** Compare an ENVVAR document's logical identifier without materializing it. */
bool shell_dep_doc_env_name_equals(const shell_dep_doc_t *doc, const char *name,
                                   size_t name_length) SHELL_NONNULL(1, 2);

/** Copy a certified ENV_PREFIX document's context-independent literal RHS.
 * The document must come from a validated ENV_PREFIX or ENV_EXEC_SETUP edge.
 * Appends, expansion, and unsupported assignment contexts are not literals. On
 * success written excludes the terminator (none is stored); on failure written
 * is zero, and destination may contain a partial value. destination must not
 * overlap the document's borrowed source bytes. This reads one assignment, not
 * the effective environment after other writes. */
bool shell_dep_doc_write_literal_prefix(const shell_dep_doc_t *doc,
                                        char *destination, size_t capacity,
                                        size_t *written) SHELL_NONNULL(1, 2, 4);

/** Exact bytes of an admitted ordinary scalar assignment. Context-independent
 * literal and pure constant arithmetic RHS forms are supported, without
 * identifying computed source as a source literal. The caller separately
 * proves the assignment's scope and successful store; buffer contract is
 * the same as the literal-prefix writer. */
bool shell_dep_doc_write_exact_scalar_value(const shell_dep_doc_t *doc,
                                            char *destination, size_t capacity,
                                            size_t *written)
    SHELL_NONNULL(1, 2, 4);

/** Facts about a FILE document's lexical path identity, written together so a
 * caller cannot use the bytes without the facts that qualify them. */
typedef struct {
  /** Identity length in bytes, excluding the trailing NUL. */
  size_t length;
  /** True for an actual absolute identity; false for one rooted at a relative
   * initial CWD. Compare it along with the identity bytes. */
  bool absolute;
  /** True when the path ends with a separator or its final component is `.`.
   * The identity bytes drop that suffix, but the lookup requires a directory
   * and follows a final symlink, so `file`, `file/` and `file/.` share one
   * identity yet are different lookups. Identity equality is deliberately
   * unchanged: it stays a safe over-approximation of "may name the same
   * file". Parent components are not considered. */
  bool requires_directory;
  /** True when a preserved component is exactly `..`, including one in
   * the recorded CWD prefix. Dots within longer names do not count. */
  bool has_parent_component;
} shell_dep_file_identity_t;

/** Write a static FILE document's lexical path identity into caller storage.
 * The result combines the document's recorded execution CWD with its decoded
 * path, then removes redundant separators and single-dot components. Parent
 * components remain lexical: collapsing `link/..` would be unsound when
 * `link` is a symlink. It does not resolve symlinks or inspect the filesystem.
 * The document's dynamic-path classification is authoritative. Unresolved or
 * failed expansions and relative paths with an unknown CWD return false;
 * callback-resolved nonempty paths use their decoded value without
 * reinterpreting it as shell syntax. Known-empty comparison operands have no
 * file identity and return false, including resolved-empty dynamic operands
 * whose certainty is recorded in the comparison's empty_operands bits.
 * On failure `*identity` is zeroed and the destination is unchanged.
 * The caller supplies consistent graph/document metadata: when cwd_known is
 * true, cwd_offset references an installed, complete NUL-terminated entry in
 * the graph's CWD pool. Metadata and source spans remain immutable during
 * the call; destination and `*identity` must not overlap their storage. This
 * function tests path availability and capacity for the normalized identity
 * including its terminating NUL, not graph integrity. Rendering does not
 * consume an enclosing source-analysis operation's work allowance.
 * Use shell_dep_graph_validate() if validating an externally supplied graph. */
bool shell_dep_doc_file_identity_write(const shell_dep_graph_t *graph,
                                       const shell_dep_doc_t *doc,
                                       char *destination,
                                       size_t destination_size,
                                       shell_dep_file_identity_t *identity)
    SHELL_NONNULL(1, 2, 3, 5);

/**
 * Dump graph to FILE* for debugging.
 */
void shell_dep_graph_dump(const shell_dep_graph_t *g, FILE *fp)
    SHELL_NONNULL(1, 2);

/**
 * Validate graph integrity:
 * - Node, edge, command-token, and CWD-pool counts fit their fixed storage;
 *   CWD pool entries are unique, even when unreferenced or truncated.
 * - All edge from/to within node_count bounds
 * - Node and edge types, containment parentage, directions, and descriptor
 *   fields consistent with their documented graph roles
 *   (PIPE/SEQ/AND/OR require CMD/GROUP endpoints; SUBST additionally permits
 *    ENDPOINT and DOC(FILE) sources and DOC(HEREDOC/HERESTRING) targets; READ
 * requires DOC→CMD/GROUP, WRITE/APPEND require an execution endpoint→DOC or
 * ENDPOINT, ENV requires DOC→CMD, ARG requires CMD↔DOC(FILE); FILE_TEST
 * requires CMD→DOC(FILE), predicate flags, and no source or target descriptor.
 * Each FILE_COMPARISON has exactly one incoming FILE_COMPARE from a CMD and
 * one outgoing FILE_LEFT and FILE_RIGHT to FILE documents. These relations
 * have no descriptors or flags; kind and empty-operand bits belong to the node.
 * Each argument, unary filesystem observation, and comparison operand has its
 * own FILE document, even for equal path spellings. FILE operands cannot
 * be transient redirection documents, even when the graph is truncated.
 * Comparison operand source spans are ordered and disjoint (one dynamic
 * simple-command word may supply both operands). Complete retained test/[
 * argv establishes the source span of each of its filesystem observations.
 * Even under truncation an observation cannot partially overlap a retained
 * argv word. A retained ARG pathname follows
 * the first argv word and a retained test operand follows the effective
 * command word when available, including under truncation. A retained
 * operand stays within its retained containing group and ends before or at
 * the first retained list or syntactic pipe successor.
 * Explicit opened FILE documents, unowned literal FILE documents in complete
 * graphs, all HEREDOC and HERESTRING documents, and valued assignments
 * represent distinct source starts.
 * Nonempty simple commands, expression commands,
 * and groups have distinct first argv, expression, or opener occurrences.
 * Within the bounded word-verification budget, each retained argv, opened
 * FILE, ARG pathname, and HERESTRING span contains one complete source word.
 * A file-reading command substitution
 * occurrence has at most one outgoing SUBST edge and no separate
 * descriptor setup or byte-flow route. A single-primary conditional with a
 * filesystem observation has
 * unknown truth unless a binary operand is known empty. An ARG document uses
 * its command's CWD facts, cannot also be a file-open or content-flow
 * resource, and in a nontruncated graph its pathname spelling matches a
 * retained argv word after the first. Static ARG documents consume distinct
 * retained argument occurrences; an unresolved ARG cannot duplicate a retained
 * physical argv occurrence, even if a different word has equal spelling.
 * An ARG pathname cannot partially overlap a retained argv word, including
 * under truncation.
 *
 * Lowered command targets, scalar names and list connectors must
 * belong to the admitted loop subset. Lowering admits one field per argument
 * and no unresolved ARG documents. A whole scalar reference must agree with
 * the latest assignment at that execution ordinal, including whether the
 * assigned value requires an ARG observation. An unquoted argument of a lowered
 * command must retain one nonempty field under the admitted inert-byte rules.
 * Composed words in lowered commands must use admitted fragments and known
 * bindings, with ARG presence and resolved bytes matching the decoded
 * composition. Static pathname arguments also require their ARG observations in
 * lowered commands.
 *
 * A resolved dynamic word may supply multiple pathname
 * fields, but cannot also retain an unresolved ARG for that same physical
 * occurrence. Resolved ARG values satisfy the same decoded pathname heuristic
 * as retained unresolved argument spellings. Ordinary FILE
 * documents used by ARG,
 * descriptor routes, or file-reading substitutions retain unresolved
 * dynamic-name classification unless resolved; ordinary FILE paths marked
 * dynamic or resolved have dynamic source spellings. An unowned FILE
 * document cannot claim a dynamic name when its spelling is static in both
 * ordinary and conditional word contexts. A redundant resolved value of
 * such a spelling must match its decoded value. A spelling dynamic in both
 * contexts requires dynamic or resolved metadata even without an owner.
 * Unowned explicit FILE spans in complete graphs represent one shell word.
 * Conditional filesystem
 * operands preserve their own dynamic expansion classification; any redundant
 * resolved value of a static operand must equal its decoded spelling, including
 * modeled test/[ operands. A static predicate operand cannot claim
 * DYNAMIC_NAME. Simple-command predicate observations with fully static
 * retained argv agree with the modeled test/[ grammar within the bounded
 * verification budget and consume distinct operand occurrences of each
 * observation kind. A retained static unary operand or comparison left
 * operand cannot supply duplicate observations of its kind, even when full
 * grammar replay is unavailable. They
 * belong to a modeled test/[ builtin; only truncation
 * permits a missing effective target. A retained static wrapper prefix must
 * agree with that owner.
 * Retained delimiter spellings that establish quoting (including an empty
 * delimiter) require a literal HEREDOC body. FILE documents receiving
 * dynamic-name substitution bytes, here-strings and expandable heredocs
 * receiving shell-word substitution bytes contain executable substitutions
 * in their respective expansion contexts. A complete simple command or
 * conditional without redirections or possible assignment expansions needs
 * an executable substitution in its retained argv or operand spans to receive
 * shell-word substitution bytes; a file-reading shortcut belongs inside a
 * consuming retained source word or expression in such a complete command.
 * Compound operands must be potentially reached within the bounded
 * retained-expression verification budget. A
 * descriptor-free unflagged SUBST into such a command requires an input
 * process-substitution word. A known effective
 * command has no dynamic expansion syntax. With complete retained argv, its
 * wrapper and index agree with a statically established target; complete
 * retained argv cannot conceal a statically established execution target.
 * A claimed exec target must agree with the retained wrapper/option prefix
 * even under truncation, and a builtin-only target must be a modeled builtin.
 * Definite stdin shell-code consumption requires a
 * known Bash target in a nontruncated graph and agrees with the Bash
 * invocation grammar. Definite absence of stdin shell-code consumption also
 * agrees with the modeled
 * classifier; a dynamic target or an unmodeled shell interpreter cannot
 * establish NONE. Even under truncation, a retained Bash prefix that rules out
 * reading shell code from stdin precludes a positive consumption claim,
 * regardless of whether the effective target summary is retained. A retained
 * dynamic target or static unmodeled interpreter still cannot establish NONE.
 * Once retained Bash option processing ends, a positive consumption claim
 * must agree with the established mode and explicit stdin selection precludes
 * NONE. A retained nonexecuting wrapper precludes positive consumption.
 * A provable
 * literal arithmetic result, unary or binary string truth, static pattern
 * match, known-empty unary filesystem operand, invalid literal terminal
 * descriptor, or checked numeric comparison agrees with its retained expression
 * facts. A definite compound truth agrees with any bounded static proof
 * respecting short-circuit evaluation, including decisive right operands
 * after a literal runtime-dependent Boolean predicate. A decoded literal
 * terminal descriptor with unknown runtime state
 * cannot establish definite truth. A supported
 * literal numeric operand outside the checked proof domain cannot establish
 * definite comparison truth. Literal nonempty filesystem operands do not
 * establish definite truth without the decisive empty-operand facts. In a
 * nontruncated graph a simple command with no argv words has stdin_code NONE. A
 * statically empty FILE pathname cannot supply setup or content flow; it may be
 * retained as an unreached or comparison operand. A nonempty literal pathname
 * cannot claim EXPANSION_FAILED. Single-primary conditional summaries must
 * agree with their FILE_TEST or FILE_COMPARISON relations, including the
 * borrowed operand spans. Within the bounded verification budget, compound
 * filesystem observations match distinct, potentially reached primaries by
 * predicate and operand span. Conditional summaries agree with the expression's
 * grammar, including negation and operands. Conditional operand spans are
 * ordered and contained in the borrowed expression; only numeric or compound
 * conditions may carry an
 * arithmetic coverage barrier. Static nonnumeric single-primary operands cannot
 * claim unresolved expansion, and fully proved literal numeric operands cannot
 * claim an arithmetic coverage barrier or unresolved expansion. Compound
 * coverage barriers require potentially reached operands that can establish
 * the corresponding uncertainty within the bounded verification budget.
 * In a complete compound expression, unresolved expansion requires an
 * arithmetic barrier if every potentially reached unresolved expansion is
 * numeric.
 * ENV_READ documents have logical identifiers and one ENV_READ edge.
 * A truncated graph may omit the edge. For conditional commands, the
 * observations correspond to parameter expansions, numeric operand
 * references and presence lookups in potentially reached primaries.
 * Recompiling retained test/[ argv identifies its presence lookups within
 * the verification budget. An isolated compound presence predicate on
 * distinct ordinary scalar names requires its complete read inventory.
 * Case-group observations agree with references in the retained selector.
 * Complete ordinary simple commands whose retained effective target is
 * known and differs from export require literal pathname ARG observations.
 * This includes wrapper targets, skipped stages and stages with redirects.
 * Bounded static proofs also require filesystem and parameter observations
 * for an isolated redirect-free command or the unpiped foreground entry of a
 * flat, substitution-free redirect-free list. A sole redirect-free timed
 * command without substitutions or assignments retains its initial external
 * fd-2 report route. Only the initial CWD identity may have an empty spelling
 * in a complete graph.
 * A retained assignment precedes its owner's argv or belongs to a modeled
 * export argument. A retained list predecessor cannot intervene between a
 * prefix assignment and its owner; a prefix cannot overlap or precede
 * that predecessor's last retained argv word or compound span. An assignment
 * ends before or at the retained list successor's first source occurrence.
 * Retained syntactic pipe neighbors impose the same assignment boundaries.
 * A retained containing group bounds the assignment source span. An
 * assignment overlapping retained argv must occupy a complete export argument
 * after its target. Under truncation, target or assignment metadata may be
 * missing, but retained static wrapper/target prefixes still constrain
 * assignment ownership.
 * A command that opens a
 * document requires explicit redirection metadata, and FILE setup agrees with
 * that command's CWD facts. Explicit FILE and HERESTRING setup stays within
 * retained group and neighboring stage boundaries, cannot overlap argv,
 * and follows any group or expression body. These source checks apply to
 * FD_OPEN, since later byte routes can use another command's open document.
 * In a complete graph an explicit FILE, HERESTRING or HEREDOC with descriptor
 * byte routes but no separate FD_OPEN must have at least one route consistent
 * with its original opening owner; other routes may be inherited. A group-free
 * complete graph
 * with implicit asynchronous input retains at least one backgrounded CMD.
 * When retained source excludes nested execution, every implicit async input
 * route targets a backgrounded stage.
 * Document setup edges belong to a single execution
 * owner, and a document's setup and byte-use edges agree on REQUIRED.
 * Read-write setup binds the same descriptor in both
 * directions, with at most one setup per direction; combined output setup
 * instead binds fd 1 and fd 2 and has no input setup. An append-only opening
 * has neither non-append output nor read access. For descriptor-only exec with
 * complete setup (including modeled wrappers and options), effective access
 * agrees with the retained open directions.
 * Process-substitution setup, including a
 * direct producer-to-execution binding, requires redirection metadata on its
 * CMD owner. Numeric FILE, HEREDOC, and HERESTRING setup without effective
 * byte use (including timing reports) is marked TRANSIENT in a nontruncated
 * graph.
 * FD_OPEN is a forward setup binding: execution→DOC for output, DOC→execution
 * for input, execution→ENDPOINT for process-substitution output, or
 * execution/ENDPOINT→execution for descriptor routing. An internal retained
 * process-substitution endpoint may have only FD_OPEN setup, or one-sided
 * SUBST/WRITE uses, without a connected peer stream; SUBST reads can use
 * numeric or named descriptors. An expansion collector supplying word content
 * or a filename has at least one byte producer, no FD_OPEN setup edges, and
 * exactly one consumer. A process-word collector likewise has no FD_OPEN
 * setup edges. FD_OPEN also permits a
 * same-owner execution descriptor duplication. A CMD without explicit
 * redirects can retain the implicit |& duplication for persistent exec;
 * a retained static non-exec target, definite replacement exec or expression
 * command contradicts it.
 * FD_CLOSE is a same-owner
 * CMD/GROUP setup transition with a source descriptor and no target; TIME is
 * a descriptor-free structural edge from one TIME node to the directly timed
 * CMD/GROUP endpoint. A TIME node may additionally originate WRITE/APPEND to a
 * DOC/ENDPOINT, PIPE to a CMD/GROUP/ENDPOINT, or SUBST to a substitution
 * consumer for its shell-owned report.
 * Effective timing owners must identify that TIME node. Retained source spans
 * of local pipeline members lie within their retained TIME span, including
 * under truncation. TIME nodes represent distinct measured source occurrences;
 * a retained list connector cannot join members of the same timing operation.
 * A measured span cannot extend into a retained list successor's source
 * occurrence. Only the direct target may receive a list connector, and no
 * retained member may precede the direct target in source order or in a
 * retained syntactic pipe endpoint pair.
 * Only a graph marked truncated may retain timed metadata
 * without its owner or report route.
 * CMD/GROUP pipeline_negated must equal the parity of pipeline_negation_count,
 * including in a truncated graph. A GROUP span retains opening and closing
 * delimiters matching its kind. Retained command group depth and kinds
 * include the ancestry established by retained containment even under
 * truncation; depth zero has no kind bits, positive depth has at least one,
 * and the number of distinct kinds cannot exceed the depth. SEQ, AND, OR, PIPE,
 * BACKGROUND, and GROUP edges together form an acyclic control/containment
 * topology, including retained syntactic pipe pairs without a byte-flow edge.
 * A retained BACKGROUND edge from a CMD requires that CMD to be
 * backgrounded even under truncation. A GROUP with a retained BACKGROUND
 * successor also requires inherited background state in its commands.
 * A retained execution endpoint has at
 * most one incoming SEQ/AND/OR/BACKGROUND list connector (routed PIPE edges do
 * not count toward the limit). A list connector stays within one lexical
 * container. Even under truncation it cannot connect endpoints with two
 * different retained immediate containers. List connectors and effective pipe
 * endpoint pairs proceed in source order when both occurrences are retained.
 * A successor starts at or after the end of its predecessor's last retained
 * argv, expression, or group span. Retained pipe pairs agree on containment
 * (when both containers are retained),
 * negation count, timing mode and retained timing owner, and, for two CMD
 * stages, background state. A retained list connector cannot leave the
 * producer or enter the consumer of such a syntactic pipe pair. Each stage
 * has at most one distinct retained syntactic predecessor and successor.
 * Multiple descriptor bindings may identify the same pair. A definite
 * fd-0/1 pipe binding excludes retained nonpipe document or inherited FD
 * byte routes at that descriptor, including under truncation. A local pipe
 * binding on a CMD without explicit redirects also excludes a process-
 * substitution byte route on the same standard descriptor. A routed PIPE
 * edge from CMD fd 1 to CMD fd 0 must agree with both endpoint pairs when both
 * are retained and definite. A local pipe pair and its effective fd-1 to
 * fd-0 flow also require the unredirected peer's binding in a complete
 * graph. Neither endpoint may claim the opposite end as its effective
 * standard input/output. A direct list connector excludes a PIPE route
 * between its unredirected simple command endpoints in a complete graph.
 * In a complete flat graph of static redirect-free simple commands, a
 * command-to-command PIPE requires both local bindings and a consumer fd 0;
 * stderr cannot simultaneously have external and pipe byte routes. Inherited
 * byte routes preserve their descriptor identity, and implicit asynchronous
 * input uses fd 0. Timing reports cannot claim closed or internal routes or
 * a different inherited descriptor; a sole timed command cannot claim an
 * unavailable report. Definite local bindings between two reached external
 * stages require their stdout-to-stdin PIPE edge in this flat static case.
 * Known CWD identities agree when no CWD transition is retained; reached
 * stages also agree on whether their CWD is known. The immediate AND/OR
 * successor of a statically decisive first unpiped foreground stage cannot
 * retain byte flow or a CWD transition when provably skipped. Its timing
 * report must be unavailable, whereas a timed stage with retained body
 * flow cannot have an exclusively unavailable report. These flat proofs
 * also cover graphs with argument-only FILE docs: those documents do not
 * install descriptors.
 * An endpoint also has at most one
 * outgoing list connector, except that distinct AND and OR successors can
 * represent an if condition's alternatives. An AND/OR pair requires a
 * retained if container or missing containment under truncation.
 * Shell-word and dynamic-name SUBST edges form a
 * separate acyclic expansion ancestry relation, including capture producers,
 * group containment, and directly timed targets; unflagged process-substitution
 * routes are not ancestry edges but cannot connect an execution endpoint
 * directly to itself. Direct process-substitution setup and descriptor input
 * routes between execution endpoints cannot connect members of the same
 * retained list component in a complete graph. Direct word captures (including
 * descriptor- free process words and their collector producers) must agree with
 * retained consuming source spans when those establish ancestry. A direct file
 * capture used for filename selection agrees with the consuming document's CWD
 * facts. For inline input, a direct file capture agrees with the unique
 * retained command opening owner when that owner establishes its CWD. A
 * conditional word capture must agree with a potentially reached primary
 * operand. Direct ENV_READ edges to a case selector, retained test/[ arguments,
 * a terminal or option operand, or numeric conditional operands available for
 * static analysis cannot outnumber corresponding logical identifier references
 * when static analysis proves those counts. Persistent descriptor-only exec has
 * no body byte reads or non-stderr body writes, including PIPE and
 * descriptor-bearing SUBST routes; independently collected setup diagnostics
 * remain possible. In complete graphs, an unredirected argv-less simple command
 * has no default FD byte reads or non-stderr FD byte writes. A statically
 * identified, unredirected root-level simple command (other than read) does not
 * publish auxiliary descriptor byte routes. An elided file or inline-input
 * setup with an ordinary retained opening command cannot supply another
 * execution stage in its retained list component. Separate setups, including
 * potentially persistent named allocations, are not covered by that last check.
 * An arithmetic or conditional command reads no stdin and writes no stdout: its
 * only byte output is the stderr diagnostics of its own expansion, and an
 * arithmetic command, which is literal-only, reads no variable. A CWD edge is
 * the self-edge of a simple cd (not an exec target). A retained static wrapper
 * prefix must agree with that target even under truncation. In a complete
 * graph, ordinary body byte flow on an unredirected static current-shell cd
 * requires its CWD edge. Effective READ,
 * WRITE, APPEND, PIPE, and SUBST routes are unique by edge identity; repeated
 * setup transitions need not be unique. Retained local timing members share the
 * direct target's immediate containment scope and pipeline negation count.
 * Under truncation, scope or target metadata may be missing, and retained
 * metadata must agree. Complete arithmetic-coverage status has a retained CMD
 * owner. Unresolved string/pattern, terminal, unary filesystem, and numeric
 * primaries have unknown truth. An unresolved numeric primary in a complete
 * graph also retains its arithmetic coverage barrier.
 * This is the validation boundary for malformed numeric graph metadata; the
 * graph itself must address valid shell_dep_graph_t storage. It does not prove
 * that retained source pointers address readable spans: source-storage sizes
 * and lifetimes remain caller preconditions for graph consumers.
 * For lowered commands, every ARG document identifies its actual retained token
 * occurrence, and every path-like argument has exactly one such document.
 * Resolved path bytes must agree with the ordered scalar assignment table;
 * all dynamic arguments of lowered commands must belong to the supported scalar
 * grammar. This does not independently reconstruct the original source or prove
 * that the published assignment table itself is faithful to that source. This
 * public validator checks graph topology. Exact membership of every later
 * pipeline stage is source grammar, not recoverable from PIPE edges after
 * descriptor routing. A pipe route cannot connect commands in the same list
 * component, including stages whose redirects replace their local bindings.
 * Construction derives membership from the parser-produced ranges; an unchanged
 * parse and its matching immutable source are caller preconditions, not
 * independently revalidated input. In the complete flat static subset with no
 * redirects, the first command agrees with the initial CWD. A direct unnegated
 * absolute-path cd success continuation agrees with its decoded logical target
 * when fallback is excluded within the word-verification bound. Static direct
 * external stages retain their list/pipeline connectivity. Unconditional
 * external pipelines and asynchronous lists retain the standard stream
 * routes. Reached asynchronous pipeline entries and unpiped stages retain
 * both modeled input alternatives. In static substitution-free brace and
 * subshell groups without descriptor operands, source intervals establish
 * immediate containment, including nesting and sibling groups. Validation
 * preserves an enclosing source operation's work budget and scratch.
 */
shell_dep_graph_validation_t
shell_dep_graph_validate(const shell_dep_graph_t *g) SHELL_NONNULL(1);

#ifdef __cplusplus
}
#endif

#endif /* SHELL_DEPGRAPH_H */
