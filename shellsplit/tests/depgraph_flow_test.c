/* How descriptors and redirects flow through compound commands, as the
 * dependency-graph analysis decides it, and how that analysis scales. Each flow
 * section is a base case with a table of variants (see variant_table.h): a row
 * states the status of the analysis and the decisions, edges or reads it must
 * reach. The decision events keep a variant honest: a change that makes it stop
 * reaching the decision it was built for fails the row instead of passing
 * quietly. Sections: merging versions of the state, allocation of named
 * descriptors, the failure of a read, the lists of an if, who owns a redirect
 * on a group, how far an exec reaches around a group, where the output of a
 * substitution goes, and the growth of the analysis with nesting and chaining.
 */
#include "../src/shell_depgraph_internal.h"
#include "../src/shell_processor_internal.h"
#include "../src/shell_source_runtime_internal.h"
#include "depgraph_test_workspace.h"
#include "graph_fixture.h"
#include "shell_depgraph.h"
#include "shell_sequence.h"
#include "test_source_scans.h"
#include "variant_table.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* --- flow --- */
static int flow_failures;

#define FLOW_CHECK(condition)                                                  \
  do {                                                                         \
    if (!(condition)) {                                                        \
      fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition);     \
      flow_failures++;                                                         \
    }                                                                          \
  } while (0)
#define CHECK(condition) FLOW_CHECK(condition)

#define EV(kind, outcome) ((uint16_t)((kind) * 32 + (outcome)))
#define MAX_EVENTS 4
#define MAX_SLOTS 7
#define MAX_TOKENS 6

typedef struct {
  const char *name; /* what this variant changes in the base */
  unsigned depth;
  const char *slot[MAX_SLOTS]; /* in the template's slot order */
  shell_dep_error_t status;
  uint16_t must[MAX_EVENTS];     /* decisions the analysis must take */
  uint16_t must_not[MAX_EVENTS]; /* decisions it must not take; 0 = none */
  /* Graph oracle, checked when reads is not NULL: for each cat command in
   * order, '1' when a file document is read into it, else '0'; and whether
   * any open is a requirement of a safe run. */
  const char *reads;
  unsigned required;
  /* Edge tokens that must be present or absent in the graph, see edge_token. */
  const char *have[MAX_TOKENS];
  const char *lack[MAX_TOKENS];
} flow_variant_t;

enum { flow_REQ_ANY, flow_REQ_NO, flow_REQ_YES };
#define NO_GRAPH NULL, flow_REQ_ANY, {0}, {0}

typedef struct {
  const char *name, *base;
  const char *slot_name[MAX_SLOTS];
  const flow_variant_t *variants;
  size_t count;
} flow_template_t;

#define WIDEN EV(SHELLSPLIT_TRACE_WIDEN, 1)
#define APART_ROOTS EV(SHELLSPLIT_TRACE_MERGE, 3)
#define REFUSED EV(SHELLSPLIT_TRACE_UNMODELED, 1)
#define VIEWS(n) EV(SHELLSPLIT_TRACE_ALLOC_VIEWS, n)
#define MODES(n) EV(SHELLSPLIT_TRACE_ALLOC_MODES, n)

/* fan-out of versions.
 * Base: depth independent two-armed ifs, each arm leaving descriptor 2# open
 * for reading or for writing, then a read that observes each descriptor's
 * access. Versions that differ in access outcome cannot be merged, so the
 * state carries 2^depth of them, past the limit at depth 4, where the least
 * lossy pair is joined (widening). Slots: wrapper open, wrapper close, arm A,
 * arm B, observation. */
static const char *const flow_fanout_base =
    "@OPEN@{REP}if test -n \"$c#\"; then @A@; else @B@; fi; {/REP}"
    "{REP}@OBSERVE@; {/REP}@CLOSE@";

#define ARM_READ "exec 2#<a"
#define ARM_WRITE "exec 2#>b"
#define ARM_CLOSE "exec 2#<&-"
#define OBS_READ "read -u2# x || :"
#define OBS_CAT "cat <&2# || :"
#define OBS_NONE ":"
#define W_NONE "", ""
#define W_GROUP "{ ", "}"
#define W_THEN "if test -n \"$w\"; then ", "fi"
#define W_SUBSHELL "( ", ")"

/* Columns: name, depth, {wrapper open, wrapper close, arm A, arm B,
 * observation}, status, decisions it must take, decisions it must not take. */
// clang-format off
static const flow_variant_t flow_fanout[] = {
  /* The base case. */
  {"base: depth 4, read or write, observed by read", 4,
   {W_NONE, ARM_READ, ARM_WRITE, OBS_READ}, SHELL_DEP_OK,
   {WIDEN, APART_ROOTS}, {0}, NO_GRAPH},

  /* Depth: 2^3 = 8 versions fit, 2^4 do not. */
  {"depth 1", 1, {W_NONE, ARM_READ, ARM_WRITE, OBS_READ}, SHELL_DEP_OK,
   {APART_ROOTS}, {WIDEN}, NO_GRAPH},
  {"depth 3, the last that fits", 3,
   {W_NONE, ARM_READ, ARM_WRITE, OBS_READ}, SHELL_DEP_OK,
   {APART_ROOTS}, {WIDEN}, NO_GRAPH},
  {"depth 6", 6, {W_NONE, ARM_READ, ARM_WRITE, OBS_READ}, SHELL_DEP_OK,
   {WIDEN}, {0}, NO_GRAPH},

  /* The arms must differ in access for the versions to stay apart. */
  {"arms with the same access", 4,
   {W_NONE, ARM_READ, "exec 2#<c", OBS_READ}, SHELL_DEP_OK,
   {0}, {WIDEN, APART_ROOTS}, NO_GRAPH},
  {"read or close", 4, {W_NONE, ARM_READ, ARM_CLOSE, OBS_READ}, SHELL_DEP_OK,
   {WIDEN}, {0}, NO_GRAPH},
  {"read or nothing", 4, {W_NONE, ARM_READ, ":", OBS_READ}, SHELL_DEP_OK,
   {WIDEN}, {0}, NO_GRAPH},

  /* The observation must read the access. */
  {"no observation", 4, {W_NONE, ARM_READ, ARM_WRITE, OBS_NONE},
   SHELL_DEP_OK, {0}, {WIDEN, APART_ROOTS}, NO_GRAPH},
  {"observed by cat on a writable descriptor", 4,
   {W_NONE, ARM_READ, ARM_WRITE, OBS_CAT}, SHELL_DEP_OK,
   {0}, {WIDEN}, NO_GRAPH},

  /* A read of a descriptor closed on one path is refused, not widened. */
  {"cat on a descriptor closed in one arm", 4,
   {W_NONE, ARM_READ, ARM_CLOSE, OBS_CAT}, SHELL_DEP_EUNMODELED,
   {REFUSED}, {WIDEN}, NO_GRAPH},

  /* The same base inside other constructs. */
  {"inside a group", 4, {W_GROUP, ARM_READ, ARM_WRITE, OBS_READ},
   SHELL_DEP_OK, {WIDEN}, {0}, NO_GRAPH},
  {"inside a then list", 4, {W_THEN, ARM_READ, ARM_WRITE, OBS_READ},
   SHELL_DEP_OK, {WIDEN}, {0}, NO_GRAPH},
  {"inside a subshell", 4, {W_SUBSHELL, ARM_READ, ARM_WRITE, OBS_READ},
   SHELL_DEP_OK, {WIDEN}, {0}, NO_GRAPH},
};
// clang-format on

/* named allocation under an uncertain low-descriptor interval.
 * Descriptors 3 to 9 are closed by contract, so only a conditional open of
 * them makes the lowest free descriptor uncertain. An allocation then runs on
 * views of the state, one per low-interval case; when a later operation can
 * tell the allocated descriptors apart (a named close), the views also follow
 * the inherited case, and a second independent change adds one more. Slots:
 * three conditional changes, the allocation, its use. */
static const char *const flow_allocation_base = "@C1@@C2@@C3@@ALLOC@; @USE@";

#define OPEN_LOW                                                               \
  "if test -n \"$c0\"; then exec 3<>/dev/null 4<>/dev/null 5<>/dev/null "      \
  "6<>/dev/null 7<>/dev/null 8<>/dev/null 9<>/dev/null; fi; "
#define CLOSE_3 "if test -n \"$c1\"; then exec 3<&-; fi; "
#define CLOSE_9 "if test -n \"$c2\"; then exec 9<&-; fi; "
#define ALLOC_EXEC "exec {fd}<<<x"
#define ALLOC_BUILTIN ": {fd}<<<x"
#define USE_CLOSE "exec {fd}>&-"
#define USE_CAT "cat <&$fd"
#define USE_SECOND "exec {g}<<<y; exec {fd}>&-"

/* Columns: name, depth (unused), {change 1, change 2, change 3, allocation,
 * use}, status, decisions it must take, decisions it must not take. */
// clang-format off
static const flow_variant_t flow_allocation[] = {
  /* The base case. */
  {"base: two changes, named close", 0,
   {OPEN_LOW, CLOSE_3, "", ALLOC_EXEC, USE_CLOSE}, SHELL_DEP_OK,
   {VIEWS(11), MODES(1), MODES(2)}, {0}, NO_GRAPH},

  /* The low interval's uncertainty. */
  {"no change: the interval is certain", 0,
   {"", "", "", ALLOC_EXEC, USE_CLOSE}, SHELL_DEP_OK,
   {MODES(1)}, {VIEWS(2), VIEWS(10), VIEWS(11)}, NO_GRAPH},
  {"one change", 0, {OPEN_LOW, "", "", ALLOC_EXEC, USE_CLOSE}, SHELL_DEP_OK,
   {VIEWS(10), MODES(1), MODES(2)}, {VIEWS(11)}, NO_GRAPH},
  {"closing a descriptor that is closed adds nothing", 0,
   {"", CLOSE_3, "", ALLOC_EXEC, USE_CLOSE}, SHELL_DEP_OK,
   {MODES(1)}, {VIEWS(2), VIEWS(10), VIEWS(11)}, NO_GRAPH},
  {"a third change adds no view", 0,
   {OPEN_LOW, CLOSE_3, CLOSE_9, ALLOC_EXEC, USE_CLOSE}, SHELL_DEP_OK,
   {VIEWS(11)}, {0}, NO_GRAPH},

  /* What can tell the allocated descriptors apart. */
  {"used by cat only: views follow the low case, not the origin", 0,
   {OPEN_LOW, CLOSE_3, "", ALLOC_EXEC, USE_CAT}, SHELL_DEP_OK,
   {VIEWS(2)}, {VIEWS(10), VIEWS(11), MODES(1), MODES(2)}, NO_GRAPH},
  {"not used", 0, {OPEN_LOW, CLOSE_3, "", ALLOC_EXEC, ":"}, SHELL_DEP_OK,
   {VIEWS(2)}, {VIEWS(10), VIEWS(11), MODES(1), MODES(2)}, NO_GRAPH},
  {"a second allocation beside the first", 0,
   {OPEN_LOW, CLOSE_3, "", ALLOC_EXEC, USE_SECOND}, SHELL_DEP_OK,
   {VIEWS(2), VIEWS(10), VIEWS(11), MODES(1)}, {0}, NO_GRAPH},

  /* The allocating operation. */
  {"allocated by a builtin's redirection", 0,
   {OPEN_LOW, CLOSE_3, "", ALLOC_BUILTIN, USE_CLOSE}, SHELL_DEP_OK,
   {VIEWS(11), MODES(1), MODES(2)}, {0}, NO_GRAPH},
};
// clang-format on

/* the failure of a read.
 * Base: a read of a descriptor that may be missing, placed in a context. The
 * read then fails with an error Bash reports, which the graph models only
 * where the script handles it: the read ends a condition list, which the if
 * consumes, or the read, or the group or if it ends, is the left side of && or
 * ||, or is negated. A read in the middle of a list, or ending a then or else
 * list of an if nothing consumes, or piped or backgrounded, is refused. The
 * conditions are not constant, so no list is skipped as dead code. Slots: the
 * text before the read, the text after it. */
static const char *const flow_read_base = "@BEFORE@read -u9 x@AFTER@";

#define COND "test -n \"$c\""
#define NOT_HANDLED EV(SHELLSPLIT_TRACE_UNMODELED, 5)

/* Columns: name, depth (unused), {before, after}, status, decisions it must
 * take, decisions it must not take. */
// clang-format off
static const flow_variant_t flow_read_failure[] = {
  /* The read ends the list an if consumes. */
  {"condition of an if", 0, {"if ", "; then :; fi"}, SHELL_DEP_OK,
   {0}, {NOT_HANDLED}, NO_GRAPH},
  {"condition of an elif", 0,
   {"if " COND "; then :; elif ", "; then :; fi"}, SHELL_DEP_OK,
   {0}, {NOT_HANDLED}, NO_GRAPH},
  {"condition of a nested if", 0,
   {"if " COND "; then if ", "; then :; fi; fi"}, SHELL_DEP_OK,
   {0}, {NOT_HANDLED}, NO_GRAPH},
  {"condition that is a group", 0, {"if { ", "; }; then :; fi"},
   SHELL_DEP_OK, {0}, {NOT_HANDLED}, NO_GRAPH},

  {"condition followed by a group in the then list", 0,
   {"if ", "; then { :; }; fi"}, SHELL_DEP_OK, {0}, {NOT_HANDLED}, NO_GRAPH},
  {"condition followed by a subshell in the then list", 0,
   {"if ", "; then ( : ); fi"}, SHELL_DEP_OK, {0}, {NOT_HANDLED}, NO_GRAPH},
  {"elif condition followed by a group", 0,
   {"if " COND "; then :; elif ", "; then { :; }; fi"}, SHELL_DEP_OK,
   {0}, {NOT_HANDLED}, NO_GRAPH},
  /* The read's own here-string body lies within its span. */
  {"condition with a here-string", 0, {"if ", " <<<y; then :; fi"},
   SHELL_DEP_OK, {0}, {NOT_HANDLED}, NO_GRAPH},
  {"condition with a here-string, group in the then list", 0,
   {"if ", " <<<y; then { :; }; fi"}, SHELL_DEP_OK, {0}, {NOT_HANDLED}, NO_GRAPH},
  {"then list ends with a here-string read", 0,
   {"if " COND "; then ", " <<<y; fi"}, SHELL_DEP_EUNMODELED,
   {NOT_HANDLED}, {0}, NO_GRAPH},
  {"here-string read followed by ||", 0, {"", " <<<y || :"}, SHELL_DEP_OK,
   {0}, {NOT_HANDLED}, NO_GRAPH},

  /* The read is not the last of its list or group. */
  {"condition list continues", 0, {"if ", "; :; then :; fi"},
   SHELL_DEP_EUNMODELED, {NOT_HANDLED}, {0}, NO_GRAPH},
  {"elif condition list continues", 0,
   {"if " COND "; then :; elif ", "; :; then :; fi"}, SHELL_DEP_EUNMODELED,
   {NOT_HANDLED}, {0}, NO_GRAPH},
  {"condition group continues", 0, {"if { ", "; :; }; then :; fi"},
   SHELL_DEP_EUNMODELED, {NOT_HANDLED}, {0}, NO_GRAPH},
  {"then list continues", 0, {"if " COND "; then ", "; :; fi"},
   SHELL_DEP_EUNMODELED, {NOT_HANDLED}, {0}, NO_GRAPH},
  {"else list continues", 0, {"if " COND "; then :; else ", "; :; fi"},
   SHELL_DEP_EUNMODELED, {NOT_HANDLED}, {0}, NO_GRAPH},
  {"group continues", 0, {"{ ", "; :; }"}, SHELL_DEP_EUNMODELED,
   {NOT_HANDLED}, {0}, NO_GRAPH},
  {"group continues, then ||", 0, {"{ ", "; :; } || :"}, SHELL_DEP_EUNMODELED,
   {NOT_HANDLED}, {0}, NO_GRAPH},
  {"subshell continues", 0, {"( ", "; :; )"}, SHELL_DEP_EUNMODELED,
   {NOT_HANDLED}, {0}, NO_GRAPH},

  /* The read ends a then or else list, which ends the if. */
  {"ends a then list", 0, {"if " COND "; then ", "; fi"},
   SHELL_DEP_EUNMODELED, {NOT_HANDLED}, {0}, NO_GRAPH},
  {"ends an else list", 0, {"if " COND "; then :; else ", "; fi"},
   SHELL_DEP_EUNMODELED, {NOT_HANDLED}, {0}, NO_GRAPH},
  {"ends the else list of an elif chain", 0,
   {"if " COND "; then :; elif " COND "; then :; else ", "; fi"},
   SHELL_DEP_EUNMODELED, {NOT_HANDLED}, {0}, NO_GRAPH},
  {"ends a group ending a then list", 0, {"if " COND "; then { ", "; }; fi"},
   SHELL_DEP_EUNMODELED, {NOT_HANDLED}, {0}, NO_GRAPH},
  {"ends a then list of a nested if", 0,
   {"if " COND "; then if " COND "; then ", "; fi; fi"}, SHELL_DEP_EUNMODELED,
   {NOT_HANDLED}, {0}, NO_GRAPH},

  /* The if is handled by what follows it. */
  {"then list, if followed by &&", 0,
   {"if " COND "; then ", "; else :; fi && :"}, SHELL_DEP_OK,
   {0}, {NOT_HANDLED}, NO_GRAPH},
  {"else list, if followed by ||", 0,
   {"if " COND "; then :; else ", "; fi || :"}, SHELL_DEP_OK,
   {0}, {NOT_HANDLED}, NO_GRAPH},
  {"group in a then list, if followed by ||", 0,
   {"if " COND "; then { ", "; }; fi || :"}, SHELL_DEP_OK,
   {0}, {NOT_HANDLED}, NO_GRAPH},
  {"nested then list, if followed by &&", 0,
   {"if " COND "; then if " COND "; then ", "; fi; fi && :"}, SHELL_DEP_OK,
   {0}, {NOT_HANDLED}, NO_GRAPH},
  {"negated if", 0, {"! if " COND "; then ", "; fi"}, SHELL_DEP_OK,
   {0}, {NOT_HANDLED}, NO_GRAPH},

  /* The read itself. */
  {"the read alone", 0, {"", ""}, SHELL_DEP_EUNMODELED, {NOT_HANDLED}, {0}, NO_GRAPH},
  {"the read followed by ||", 0, {"", " || :"}, SHELL_DEP_OK,
   {0}, {NOT_HANDLED}, NO_GRAPH},
  {"piped", 0, {"", " | cat"}, SHELL_DEP_EUNMODELED, {NOT_HANDLED}, {0}, NO_GRAPH},
  {"backgrounded", 0, {"", " &"}, SHELL_DEP_EUNMODELED, {NOT_HANDLED}, {0}, NO_GRAPH},
  {"group piped", 0, {"{ ", "; } | cat"}, SHELL_DEP_EUNMODELED,
   {NOT_HANDLED}, {0}, NO_GRAPH},
  {"group backgrounded", 0, {"{ ", "; } &"}, SHELL_DEP_EUNMODELED,
   {NOT_HANDLED}, {0}, NO_GRAPH},
  {"if piped", 0, {"if " COND "; then ", "; fi | cat"}, SHELL_DEP_EUNMODELED,
   {NOT_HANDLED}, {0}, NO_GRAPH},

  /* Negation consumes the status of a whole list, not of one pipeline member:
   * a pipeline's status is its last member's. */
  {"negated", 0, {"! ", ""}, SHELL_DEP_OK, {0}, {NOT_HANDLED}, NO_GRAPH},
  {"negated group", 0, {"! { ", "; }"}, SHELL_DEP_OK,
   {0}, {NOT_HANDLED}, NO_GRAPH},
  {"negated, piped", 0, {"! ", " | cat"}, SHELL_DEP_EUNMODELED,
   {NOT_HANDLED}, {0}, NO_GRAPH},
  {"negated group, piped", 0, {"! { ", "; } | cat"}, SHELL_DEP_EUNMODELED,
   {NOT_HANDLED}, {0}, NO_GRAPH},
  {"negated if, piped", 0, {"! if " COND "; then ", "; fi | cat"},
   SHELL_DEP_EUNMODELED, {NOT_HANDLED}, {0}, NO_GRAPH},
  {"negated, backgrounded", 0, {"! ", " &"}, SHELL_DEP_EUNMODELED,
   {NOT_HANDLED}, {0}, NO_GRAPH},
  {"negated, then &&", 0, {"! ", " && :"}, SHELL_DEP_OK,
   {0}, {NOT_HANDLED}, NO_GRAPH},
  {"last member of a negated pipeline", 0, {"! cat | ", ""}, SHELL_DEP_OK,
   {0}, {NOT_HANDLED}, NO_GRAPH},
};
// clang-format on

/* where the descriptor state of an if goes.
 * Base: a condition that opens a descriptor, then, elif and else lists that
 * read it or not, and a read after fi. Each list starts from the outcome of
 * its condition that can reach it, and the lists that finish join at fi, so
 * which command reads the file, whether the open is a requirement of a safe
 * run, and whether the code after fi may read the descriptor all follow from
 * the arms. An exit leaves only the other arms' state after fi. Slots: text
 * before the if, the condition, the then list, an elif part, an else part,
 * the text after fi. */
static const char *const flow_if_base =
    "@PRE@if @COND@; then @THEN@; @ELIF@@ELSE@fi; @AFTER@";

#define IF_THEN_PARKED EV(SHELLSPLIT_TRACE_IF, 0)
#define IF_THEN_ALWAYS EV(SHELLSPLIT_TRACE_IF, 1)
#define IF_ELSE_RESUMES EV(SHELLSPLIT_TRACE_IF, 2)
#define IF_FINISH_NO_ELSE EV(SHELLSPLIT_TRACE_IF, 3)
#define IF_FINISH EV(SHELLSPLIT_TRACE_IF, 4)
#define TEST_C "test -n \"$c\""
#define OPEN_F "exec 3<f"
#define READ_3 "cat <&3"

/* Columns: name, depth (unused), {pre, condition, then, elif part, else part,
 * after}, status, decisions it must take, decisions it must not take, which
 * cat commands read the file, whether an open is a requirement. */
// clang-format off
static const flow_variant_t flow_if_sections[] = {
  /* The base case. */
  {"base: the condition opens; then, else and after fi read", 0,
   {"", OPEN_F, READ_3, "", "else " READ_3 "; ", READ_3}, SHELL_DEP_OK,
   {IF_THEN_PARKED, IF_ELSE_RESUMES, IF_FINISH}, {IF_FINISH_NO_ELSE},
   "101", flow_REQ_YES, {0}, {0}},

  /* Which list sees what the condition opened. */
  {"then reads, nothing else", 0,
   {"", OPEN_F, READ_3, "", "", ":"}, SHELL_DEP_OK,
   {IF_THEN_PARKED, IF_FINISH_NO_ELSE}, {IF_ELSE_RESUMES},
   "1", flow_REQ_NO, {0}, {0}},
  {"then and else read: the else sees the failed open", 0,
   {"", OPEN_F, READ_3, "", "else " READ_3 "; ", ":"}, SHELL_DEP_OK,
   {IF_ELSE_RESUMES}, {IF_FINISH_NO_ELSE},
   "10", flow_REQ_YES, {0}, {0}},
  {"read after fi makes the open a requirement", 0,
   {"", OPEN_F, ":", "", "else :; ", READ_3}, SHELL_DEP_OK,
   {IF_FINISH}, {0},
   "1", flow_REQ_YES, {0}, {0}},

  /* A list that exits leaves only the other lists' state after fi. */
  {"else exits", 0,
   {"", OPEN_F, ":", "", "else exit 1; ", READ_3}, SHELL_DEP_OK,
   {IF_FINISH}, {0},
   "1", flow_REQ_NO, {0}, {0}},
  {"negated condition, then exits", 0,
   {"", "! " OPEN_F, "exit 1", "", "", READ_3}, SHELL_DEP_OK,
   {IF_THEN_PARKED}, {IF_ELSE_RESUMES},
   "1", flow_REQ_NO, {0}, {0}},
  {"then exits, open after", 0,
   {"", TEST_C, "exit 1", "", "", OPEN_F "; " READ_3}, SHELL_DEP_OK,
   {IF_THEN_PARKED}, {0},
   "1", flow_REQ_YES, {0}, {0}},
  {"then opens, else exits", 0,
   {"", TEST_C, OPEN_F, "", "else exit 1; ", READ_3}, SHELL_DEP_OK,
   {IF_FINISH}, {0},
   "1", flow_REQ_YES, {0}, {0}},

  /* The list that runs on a failed condition. */
  {"negated condition: the failure list reads", 0,
   {"", "! " OPEN_F, READ_3, "", "", ":"}, SHELL_DEP_OK,
   {IF_THEN_PARKED}, {0},
   "0", flow_REQ_YES, {0}, {0}},

  /* A descriptor set in only some lists is unknown after fi. */
  {"then opens, no else", 0,
   {"", TEST_C, OPEN_F, "", "", READ_3}, SHELL_DEP_EUNMODELED,
   {IF_FINISH_NO_ELSE}, {0}, NO_GRAPH},
  {"elif chain without else", 0,
   {"", TEST_C, OPEN_F, "elif test -n \"$d\"; then exec 3<g; ", "", READ_3},
   SHELL_DEP_EUNMODELED,
   {IF_ELSE_RESUMES, IF_FINISH_NO_ELSE}, {0}, NO_GRAPH},
  {"then closes", 0,
   {OPEN_F "; ", TEST_C, "exec 3<&-", "", "", READ_3}, SHELL_DEP_EUNMODELED,
   {IF_FINISH_NO_ELSE}, {0}, NO_GRAPH},
  {"both lists close", 0,
   {OPEN_F "; ", TEST_C, "exec 3<&-", "", "else exec 3<&-; ", READ_3},
   SHELL_DEP_EUNMODELED,
   {IF_FINISH}, {IF_FINISH_NO_ELSE}, NO_GRAPH},

  /* Every list sets it. */
  {"both lists open", 0,
   {"", TEST_C, OPEN_F, "", "else exec 3<g; ", READ_3}, SHELL_DEP_OK,
   {IF_FINISH}, {0},
   "1", flow_REQ_YES, {0}, {0}},
  {"elif chain, every list opens", 0,
   {"", TEST_C, OPEN_F, "elif test -n \"$d\"; then exec 3<g; ",
    "else exec 3<h; ", READ_3}, SHELL_DEP_OK,
   {IF_ELSE_RESUMES, IF_FINISH}, {0},
   "1", flow_REQ_YES, {0}, {0}},

  /* A condition in an elif. */
  {"elif condition opens, read in its list", 0,
   {"", TEST_C, ":", "elif " OPEN_F "; then " READ_3 "; ", "", ":"},
   SHELL_DEP_OK,
   {IF_ELSE_RESUMES}, {0},
   "1", flow_REQ_NO, {0}, {0}},
  {"elif condition opens, read in the else", 0,
   {"", TEST_C, ":", "elif " OPEN_F "; then :; ", "else " READ_3 "; ", ":"},
   SHELL_DEP_OK,
   {IF_ELSE_RESUMES, IF_FINISH}, {0},
   "0", flow_REQ_YES, {0}, {0}},

  /* A condition that cannot fail has no failure to park. */
  {"the condition closes and the list reads", 0,
   {OPEN_F "; ", "exec 3<&-", READ_3, "", "", ":"}, SHELL_DEP_EUNMODELED,
   {IF_THEN_ALWAYS}, {IF_THEN_PARKED}, NO_GRAPH},

  /* Condition lists. */
  {"and-list condition", 0,
   {"", OPEN_F " && exec 4<g", READ_3 " <&4", "", "", ":"}, SHELL_DEP_OK,
   {IF_THEN_PARKED}, {0},
   "1", flow_REQ_NO, {0}, {0}},
  {"and-list condition, read the second after fi", 0,
   {"", OPEN_F " && exec 4<g", ":", "", "", "cat <&4"}, SHELL_DEP_EUNMODELED,
   {IF_FINISH_NO_ELSE}, {0}, NO_GRAPH},
  {"or-list condition", 0,
   {"", OPEN_F " || exec 3<g", READ_3, "", "", ":"}, SHELL_DEP_OK,
   {IF_THEN_PARKED}, {0},
   "1", flow_REQ_NO, {0}, {0}},

  /* Nesting. */
  {"nested if opens in both lists", 0,
   {"", TEST_C,
    "if test -n \"$d\"; then exec 3<f; else exec 3<g; fi; " READ_3, "", "",
    ":"},
   SHELL_DEP_OK,
   {IF_FINISH}, {0},
   "1", flow_REQ_YES, {0}, {0}},
  {"nested if opens in one list, read outside", 0,
   {"", TEST_C, "if test -n \"$d\"; then exec 3<f; fi", "", "", READ_3},
   SHELL_DEP_EUNMODELED,
   {IF_FINISH_NO_ELSE}, {0}, NO_GRAPH},
};
// clang-format on

/* who owns a redirect on a group.
 * Base: a pipe into a brace group that has its own stdin, stdout and stderr
 * redirects, around two commands of which one overrides its stdin. A redirect
 * on a group belongs to the group, so the group's redirected descriptors
 * replace what the pipe or the terminal would give it, the commands inside
 * inherit them, and a command's own redirect replaces the group's for that
 * command only. Each row changes one thing and states the edges that appear
 * or disappear. Slots: text before the group, its opening, its body, its
 * closing, the stdin redirect, the output redirects, text after. */
static const char *const flow_group_base =
    "@PRE@@OPEN@@BODY@@CLOSE@@IN@@OUT@@POST@";

#define G_BRACE "{ ", "; }"
#define G_SUBSHELL "( ", " )"
#define G_IF "if :; then ", "; fi"
#define PIPE_IN "./src | "
#define BODY_OVERRIDE "cat < inner; cat"
#define IN_FILE " < outer"
#define OUT_LOG " > log 2>&1"
#define PIPED_SRC "./src[1]>end[0]:|"

/* Columns: name, depth (unused), {before, open, body, close, stdin redirect,
 * output redirects, after}, status, then the unused event and graph-oracle
 * columns (NO_GRAPH), then edges that must be present and edges that must be
 * absent. */
// clang-format off
static const flow_variant_t flow_group_ownership[] = {
  /* The base case: the group's redirects replace the pipe and the terminal. */
  {"base: pipe in, group redirects, inner override", 0,
   {PIPE_IN, G_BRACE, BODY_OVERRIDE, IN_FILE, OUT_LOG}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"file:outer>{}[0]:R", "file:inner>cat[0]:R", "{}[1]>file:log:W",
    "{}[2]>file:log:W", PIPED_SRC},
   {"./src[1]>{}[0]:|"}},

  /* The stdin of the group. */
  {"no stdin redirect: the pipe feeds the group", 0,
   {PIPE_IN, G_BRACE, BODY_OVERRIDE, "", OUT_LOG}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"./src[1]>{}[0]:|"},
   {"file:outer>{}[0]:R", PIPED_SRC}},
  {"stdin from a here-string", 0,
   {PIPE_IN, G_BRACE, BODY_OVERRIDE, " <<<text", OUT_LOG}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"str>{}[0]:R", PIPED_SRC},
   {"file:outer>{}[0]:R", "./src[1]>{}[0]:|"}},
  {"stdin opened for reading and writing", 0,
   {PIPE_IN, G_BRACE, BODY_OVERRIDE, " <> rw", OUT_LOG}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"file:rw>{}[0]:R", "{}[0]>file:rw:W"},
   {"./src[1]>{}[0]:|"}},
  {"no pipe in", 0,
   {"", G_BRACE, BODY_OVERRIDE, IN_FILE, OUT_LOG}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"file:outer>{}[0]:R"},
   {PIPED_SRC, "./src[1]>{}[0]:|"}},

  /* A command's own redirect replaces the group's for that command only. */
  {"no inner override", 0,
   {PIPE_IN, G_BRACE, "cat; cat", IN_FILE, OUT_LOG}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"file:outer>{}[0]:R"},
   {"file:inner>cat[0]:R"}},
  {"the inner command also redirects its output", 0,
   {PIPE_IN, G_BRACE, "cat < inner > innerout; cat", IN_FILE, OUT_LOG},
   SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"file:inner>cat[0]:R", "cat[1]>file:innerout:W", "{}[1]>file:log:W"},
   {"cat[1]>file:log:W"}},

  /* The output of the group. */
  {"output appended", 0,
   {PIPE_IN, G_BRACE, BODY_OVERRIDE, IN_FILE, " >> log 2>&1"}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"{}[1]>file:log:A", "{}[2]>file:log:A"},
   {"{}[1]>file:log:W"}},
  {"stdout forced, stderr untouched", 0,
   {PIPE_IN, G_BRACE, BODY_OVERRIDE, IN_FILE, " >| log"}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"{}[1]>file:log:W"},
   {"{}[2]>file:log:W"}},
  {"stderr joined to the inherited stdout", 0,
   {PIPE_IN, G_BRACE, BODY_OVERRIDE, IN_FILE, " 2>&1"}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"{}[1]>fd:W", "{}[2]>fd:W"},
   {"{}[1]>file:log:W", "{}[2]>file:log:W"}},
  {"no output redirects, no stdin redirect", 0,
   {PIPE_IN, G_BRACE, BODY_OVERRIDE, "", ""}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"./src[1]>{}[0]:|", "{}[1]>fd:W"},
   {"{}[1]>file:log:W", "file:outer>{}[0]:R"}},
  {"the group's stdout is piped on, but it is redirected", 0,
   {PIPE_IN, G_BRACE, BODY_OVERRIDE, IN_FILE, OUT_LOG " | ./sink"},
   SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"{}[1]>file:log:W"},
   {"{}[1]>./sink[0]:|"}},
  {"the group's stdout is piped on", 0,
   {PIPE_IN, G_BRACE, BODY_OVERRIDE, IN_FILE, " | ./sink"}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"{}[1]>./sink[0]:|"},
   {"{}[1]>file:log:W"}},

  /* A named descriptor opened on the group is not its stdin. */
  {"named open: the pipe still feeds the group", 0,
   {PIPE_IN, G_BRACE, "cat", " {fd}< in", ""}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"./src[1]>{}[0]:|", "file:in>{}[n]:O"},
   {"file:in>{}[0]:R"}},
  {"named open beside a stdin redirect", 0,
   {PIPE_IN, G_BRACE, "cat", " < in", " {fd}> out"}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"file:in>{}[0]:R", PIPED_SRC, "{}[n]>file:out:O"},
   {"./src[1]>{}[0]:|"}},

  /* The same ownership for other compound commands. */
  {"a subshell", 0,
   {PIPE_IN, G_SUBSHELL, BODY_OVERRIDE, IN_FILE, OUT_LOG}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"file:outer>()[0]:R", "()[1]>file:log:W", "file:inner>cat[0]:R"},
   {"file:outer>{}[0]:R"}},
  {"an if", 0,
   {PIPE_IN, G_IF, BODY_OVERRIDE, IN_FILE, OUT_LOG}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"file:outer>if[0]:R", "if[1]>file:log:W", "file:inner>cat[0]:R"},
   {"file:outer>{}[0]:R"}},
};
// clang-format on

/* how far an exec or a redirect around a group reaches.
 * Base: a brace group that opens descriptor 3, then a read of it. A brace
 * group runs in the shell, so what it opens stays open after it; a subshell, a
 * pipeline member or a background job runs in a copy, so it does not; and a
 * redirect on a group lasts only while the group runs. What a group closes
 * stays closed. Slots: the group's opening and closing, its body, its
 * redirect with the terminator of the group, the text after it. */
static const char *const flow_scope_base = "@OPEN@@BODY@@CLOSE@@REDIR@@AFTER@";

#define READ_FD3 "cat <&3"

/* Columns: name, depth (unused), {open, close, body, redirect, after}, status,
 * unused event and graph-oracle columns, edges present, edges absent. */
// clang-format off
static const flow_variant_t flow_group_scope[] = {
  {"base: a brace group's exec lasts", 0,
   {G_BRACE, "exec 3<f", "; ", READ_FD3}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"file:f>cat[0]:R"}, {0}},
  {"the group is also redirected", 0,
   {G_BRACE, "exec 3<f", " 2>&1; ", READ_FD3}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"file:f>cat[0]:R"}, {0}},
  {"an if with a certain condition", 0,
   {"if :; then ", "; fi", "exec 3<f", "; ", READ_FD3}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"file:f>cat[0]:R"}, {0}},
  {"the read runs after && on the group", 0,
   {G_BRACE, "exec 3<f", " && " READ_FD3 "; ", ":"}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"file:f>cat[0]:R"}, {0}},

  /* A copy of the shell does not leave its descriptors behind. */
  {"a subshell's exec is lost", 0,
   {G_SUBSHELL, "exec 3<f", "; ", READ_FD3}, SHELL_DEP_EUNMODELED,
   {0}, {0}, NULL, flow_REQ_ANY, {0}, {0}},
  {"a pipeline member's exec is lost", 0,
   {G_BRACE, "exec 3<f", " | cat; ", READ_FD3}, SHELL_DEP_EUNMODELED,
   {0}, {0}, NULL, flow_REQ_ANY, {0}, {0}},
  {"a background group's exec is lost", 0,
   {G_BRACE, "exec 3<f", " & ", READ_FD3}, SHELL_DEP_EUNMODELED,
   {0}, {0}, NULL, flow_REQ_ANY, {0}, {0}},

  /* A redirect on a group is temporary, and a close lasts. */
  {"a redirect on the group is undone", 0,
   {G_BRACE, "cat", " 3< a; ", READ_FD3}, SHELL_DEP_EUNMODELED,
   {0}, {0}, NULL, flow_REQ_ANY, {0}, {0}},
  {"a close inside the group lasts", 0,
   {G_BRACE, "exec 3<f; exec 3<&-", "; ", READ_FD3}, SHELL_DEP_EUNMODELED,
   {0}, {0}, NULL, flow_REQ_ANY, {0}, {0}},
};
// clang-format on

/* where the output of a substitution goes.
 * Base: a command with a command substitution as an argument. The substituted
 * command's output is the argument's text, not terminal output, so it reaches
 * its consumer through a substitution edge; the substitution runs in the
 * shell's own context, so a redirect on the consumer does not reach it; and a
 * here-string, here-document or process substitution consumes the output as
 * its content. Slots: the group's opening, the command up to the
 * substitution, the substitution, the rest of the command, the group's
 * closing with its redirect. */
static const char *const flow_subst_base = "@OPEN@@CMD@@SUBST@@REST@@CLOSE@";

/* Columns: name, depth (unused), {open, close, command, substitution, rest},
 * status, unused event and graph-oracle columns, edges present, edges
 * absent. */
// clang-format off
static const flow_variant_t flow_substitution[] = {
  {"base: an argument", 0,
   {"", "", "echo ", "$(cat a)", ""}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"cat[1]>echo:S", "fd>cat[0]:R"}, {"cat[1]>fd:W"}},
  {"the substitution reads its own file", 0,
   {"", "", "echo ", "$(cat < a)", ""}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"cat[1]>echo:S", "file:a>cat[0]:R"}, {"fd>cat[0]:R"}},
  {"a redirect on the consumer does not reach it", 0,
   {"", "", "echo ", "$(cat)", " < in"}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"file:in>echo[0]:R", "fd>cat[0]:R"}, {"file:in>cat[0]:R"}},
  {"nested substitutions chain", 0,
   {"", "", "echo ", "$(echo $(cat a))", ""}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"cat[1]>echo:S", "echo[1]>echo:S"}, {"cat[1]>fd:W"}},
  {"two substitutions", 0,
   {"", "", "diff ", "<(cat a) <(cat b)", ""}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"cat[1]>diff:S"}, {"cat[1]>fd:W"}},

  /* The output becomes the content of a document. */
  {"a here-string", 0,
   {"", "", "cat <<<", "$(cat a)", ""}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"cat[1]>str:S", "str>cat[0]:R"}, {0}},
  {"a here-document body", 0,
   {"", "", "cat <<EOF\n", "$(cat a)", "\nEOF\n"}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"cat[1]>here:S", "here>cat[0]:R"}, {0}},

  /* A process substitution. */
  {"a process substitution as input", 0,
   {"", "", "cat < ", "<(cat a)", ""}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"cat[1]>cat[0]:S"}, {0}},
  {"a process substitution as output", 0,
   {"", "", "cat > ", ">(tee out)", ""}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"cat[1]>end:W", "end>tee[0]:S"}, {"cat[1]>fd:W"}},

  /* A process substitution bound to a descriptor. */
  {"bound to a numbered descriptor", 0,
   {"", "", "exec 3< ", "<(cat a)", "; cat <&3"}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"cat[1]>exec[3]:O", "cat[1]>cat[0]:S"}, {0}},
  {"bound to a named descriptor", 0,
   {"", "", "exec {fd}< ", "<(cat a)", "; cat <&$fd"}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"cat[1]>exec[n]:O"}, {0}},
  {"read before the descriptor is bound", 0,
   {"", "", "cat <&3 3< ", "<(cat a)", ""}, SHELL_DEP_EUNMODELED,
   {0}, {0}, NULL, flow_REQ_ANY, {0}, {0}},

  /* The content of a document. */
  {"a here-document keeps its text", 0,
   {"", "", "cat <<EOF\n", "hello", "\nEOF\n"}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY, {"doc:here:hello\n"}, {0}},
  {"a tab-stripping here-document drops leading tabs", 0,
   {"", "", "cat <<-EOF\n\t", "hello", "\n\tEOF\n"}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"doc:here:hello\n"}, {"doc:here:\thello\n"}},
  {"a here-document with a quoted delimiter is literal", 0,
   {"", "", "cat <<'EOF'\n", "$x", "\nEOF\n"}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY, {"doc:here:$x\n"}, {0}},
  {"a here-string keeps its word", 0,
   {"", "", "cat <<< ", "\"two words\"", ""}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY, {"doc:str:\"two words\""}, {0}},

  /* Around a group. */
  {"in a redirected group", 0,
   {"{ ", "; } > out", "echo ", "$(cat a)", ""}, SHELL_DEP_OK,
   {0}, {0}, NULL, flow_REQ_ANY,
   {"cat[1]>echo:S", "{}[1]>file:out:W"}, {"cat[1]>file:out:W"}},
};
// clang-format on

static const flow_template_t flow_templates[] = {
    {"fan-out",
     flow_fanout_base,
     {"OPEN", "CLOSE", "A", "B", "OBSERVE"},
     flow_fanout,
     sizeof(flow_fanout) / sizeof(flow_fanout[0])},
    {"allocation",
     flow_allocation_base,
     {"C1", "C2", "C3", "ALLOC", "USE"},
     flow_allocation,
     sizeof(flow_allocation) / sizeof(flow_allocation[0])},
    {"read failure",
     flow_read_base,
     {"BEFORE", "AFTER"},
     flow_read_failure,
     sizeof(flow_read_failure) / sizeof(flow_read_failure[0])},
    {"if sections",
     flow_if_base,
     {"PRE", "COND", "THEN", "ELIF", "ELSE", "AFTER"},
     flow_if_sections,
     sizeof(flow_if_sections) / sizeof(flow_if_sections[0])},
    {"group ownership",
     flow_group_base,
     {"PRE", "OPEN", "CLOSE", "BODY", "IN", "OUT", "POST"},
     flow_group_ownership,
     sizeof(flow_group_ownership) / sizeof(flow_group_ownership[0])},
    {"group scope",
     flow_scope_base,
     {"OPEN", "CLOSE", "BODY", "REDIR", "AFTER"},
     flow_group_scope,
     sizeof(flow_group_scope) / sizeof(flow_group_scope[0])},
    {"substitution",
     flow_subst_base,
     {"OPEN", "CLOSE", "CMD", "SUBST", "REST"},
     flow_substitution,
     sizeof(flow_substitution) / sizeof(flow_substitution[0])},
};

static bool flow_recorded(uint16_t event) {
  uint16_t events[512];
  size_t n = shellsplit_test_trace_events(events, 512);
  for (size_t i = 0; i < n && i < 512; i++)
    if (events[i] == event)
      return true;
  return false;
}

/* A node as it appears in an edge token: a file by its path, a here-document
 * or here-string by kind, a group by its delimiters, a command by its first
 * word, and the inherited descriptors as fd. */
static void flow_node_label(const shell_dep_graph_t *g, uint32_t n, char *out,
                            size_t capacity) {
  const shell_dep_node_t *node = &g->nodes[n];
  if (node->type == SHELL_NODE_DOC) {
    if (node->doc.kind == SHELL_DOC_FILE)
      snprintf(out, capacity, "file:%.*s", (int)node->doc.path_len,
               node->doc.path);
    else
      snprintf(out, capacity, "%s",
               node->doc.kind == SHELL_DOC_HEREDOC ? "here" : "str");
  } else if (node->type == SHELL_NODE_GROUP) {
    snprintf(out, capacity, "%s",
             node->group.kind == SHELL_GROUP_BRACE      ? "{}"
             : node->group.kind == SHELL_GROUP_SUBSHELL ? "()"
                                                        : "if");
  } else if (node->type == SHELL_NODE_ENDPOINT) {
    snprintf(out, capacity, "end");
  } else if (node->type == SHELL_NODE_FD) {
    snprintf(out, capacity, "fd");
  } else if (node->type == SHELL_NODE_CMD && node->cmd.token_count) {
    snprintf(out, capacity, "%.*s", (int)node->cmd.token_lens[0],
             node->cmd.tokens[0]);
  } else {
    snprintf(out, capacity, "?");
  }
}

/* The token of a read, write, append or pipe edge: from[fd]>to[fd]:kind, with
 * kind R, W, A, | (pipe), O (open), C (close) or S (substitution) and an fd
 * only where the edge names one, [n] for a named descriptor. False for other
 * edges. */
static bool flow_edge_token(const shell_dep_graph_t *g,
                            const shell_dep_edge_t *edge, char *out,
                            size_t capacity) {
  if (edge->type != SHELL_EDGE_READ && edge->type != SHELL_EDGE_WRITE &&
      edge->type != SHELL_EDGE_APPEND && edge->type != SHELL_EDGE_PIPE &&
      edge->type != SHELL_EDGE_FD_OPEN && edge->type != SHELL_EDGE_FD_CLOSE &&
      edge->type != SHELL_EDGE_SUBST)
    return false;
  char from[64], to[64], source_fd[16] = "", target_fd[16] = "";
  flow_node_label(g, edge->from, from, sizeof(from));
  flow_node_label(g, edge->to, to, sizeof(to));
  if (edge->source_fd == SHELL_DEP_FD_NAMED)
    snprintf(source_fd, sizeof(source_fd), "[n]");
  else if (edge->source_fd != SHELL_DEP_FD_NONE)
    snprintf(source_fd, sizeof(source_fd), "[%u]", (unsigned)edge->source_fd);
  if (edge->target_fd == SHELL_DEP_FD_NAMED)
    snprintf(target_fd, sizeof(target_fd), "[n]");
  else if (edge->target_fd != SHELL_DEP_FD_NONE)
    snprintf(target_fd, sizeof(target_fd), "[%u]", (unsigned)edge->target_fd);
  snprintf(out, capacity, "%s%s>%s%s:%c", from, source_fd, to, target_fd,
           edge->type == SHELL_EDGE_READ       ? 'R'
           : edge->type == SHELL_EDGE_WRITE    ? 'W'
           : edge->type == SHELL_EDGE_APPEND   ? 'A'
           : edge->type == SHELL_EDGE_FD_OPEN  ? 'O'
           : edge->type == SHELL_EDGE_FD_CLOSE ? 'C'
           : edge->type == SHELL_EDGE_SUBST    ? 'S'
                                               : '|');
  return true;
}

/* A document token, "doc:here:text" or "doc:str:text": whether a here-document
 * or here-string node has exactly this content, after the delimiter's
 * tab stripping. */
static bool flow_has_document(const shell_dep_graph_t *g, const char *token) {
  const char *kind = token + 4, *text = strchr(kind, ':') + 1;
  size_t kind_size = (size_t)(text - 1 - kind);
  shell_dep_doc_kind_t wanted = strncmp(kind, "here", kind_size) == 0
                                    ? SHELL_DOC_HEREDOC
                                    : SHELL_DOC_HERESTRING;
  for (uint32_t n = 0; n < g->node_count; n++) {
    const shell_dep_node_t *node = &g->nodes[n];
    char content[256];
    size_t length = 0, written = 0;
    if (node->type == SHELL_NODE_DOC && node->doc.kind == wanted &&
        shell_dep_doc_content_length(&node->doc, &length) &&
        length == strlen(text) && length < sizeof(content) &&
        shell_dep_doc_write_content(&node->doc, content, sizeof(content),
                                    &written) &&
        written == length && memcmp(content, text, length) == 0)
      return true;
  }
  return false;
}

static bool flow_has_edge(const shell_dep_graph_t *g, const char *token) {
  if (strncmp(token, "doc:", 4) == 0)
    return flow_has_document(g, token);
  for (uint32_t e = 0; e < g->edge_count; e++) {
    char buffer[200];
    if (flow_edge_token(g, &g->edges[e], buffer, sizeof(buffer)) &&
        strcmp(buffer, token) == 0)
      return true;
  }
  return false;
}

/* For each cat command in node order, whether a file document is read into
 * it; returns the number of cat commands. */
static size_t flow_cat_reads(const shell_dep_graph_t *g, char *reads,
                             size_t capacity, bool *required) {
  size_t cats = 0;
  *required = false;
  for (uint32_t n = 0; n < g->node_count && cats + 1 < capacity; n++) {
    const shell_dep_node_t *node = &g->nodes[n];
    if (node->type != SHELL_NODE_CMD || node->cmd.token_count == 0 ||
        node->cmd.token_lens[0] != 3 || memcmp(node->cmd.tokens[0], "cat", 3))
      continue;
    reads[cats] = '0';
    for (uint32_t e = 0; e < g->edge_count; e++)
      if (g->edges[e].type == SHELL_EDGE_READ && g->edges[e].to == n &&
          g->nodes[g->edges[e].from].type == SHELL_NODE_DOC)
        reads[cats] = '1';
    cats++;
  }
  for (uint32_t e = 0; e < g->edge_count; e++)
    *required |= (g->edges[e].flags & SHELL_DEP_EDGE_FLAG_REQUIRED) != 0;
  reads[cats] = 0;
  return cats;
}

static void flow_run_template(const flow_template_t *t) {
  for (size_t i = 0; i < t->count; i++) {
    const flow_variant_t *v = &t->variants[i];
    slot_t slots[MAX_SLOTS];
    size_t slot_count = 0;
    for (; slot_count < MAX_SLOTS && t->slot_name[slot_count]; slot_count++)
      slots[slot_count] =
          (slot_t){t->slot_name[slot_count],
                   v->slot[slot_count] ? v->slot[slot_count] : ""};
    char source[4096];
    size_t length = 0;
    CHECK(variant_expand(t->base, slots, slot_count, v->depth, -1, source,
                         sizeof(source), &length));
    static shell_dep_graph_t graph;
    memset(&graph, 0, sizeof(graph));
    shellsplit_test_trace_reset();
    shell_dep_error_t status =
        shell_dep_graph_parse(source, length, "/", NULL, &graph);
    const char *why = status == v->status ? NULL : "status";
    for (size_t e = 0; !why && e < MAX_EVENTS; e++) {
      if (v->must[e] && !flow_recorded(v->must[e]))
        why = "a required decision was not taken";
      else if (v->must_not[e] && flow_recorded(v->must_not[e]))
        why = "a forbidden decision was taken";
    }
    if (!why && status == SHELL_DEP_OK &&
        !shell_dep_graph_validate(&graph).valid)
      why = "the graph is not valid";
    for (size_t k = 0; !why && status == SHELL_DEP_OK && k < MAX_TOKENS; k++) {
      if (v->have[k] && !flow_has_edge(&graph, v->have[k]))
        why = v->have[k];
      else if (v->lack[k] && flow_has_edge(&graph, v->lack[k]))
        why = v->lack[k];
    }
    if (!why && status == SHELL_DEP_OK && v->reads) {
      char reads[32];
      bool required = false;
      size_t cats = flow_cat_reads(&graph, reads, sizeof(reads), &required);
      if (cats != strlen(v->reads) || memcmp(reads, v->reads, cats) != 0)
        why = "which commands read the file";
      else if (v->required != flow_REQ_ANY &&
               required != (v->required == flow_REQ_YES))
        why = "whether an open is a requirement";
    }
    bool ok = !why;
    if (!ok) {
      fprintf(stderr, "FAIL %s / %s: %s (status %d, expected %d)\n  %s\n",
              t->name, v->name, why, (int)status, (int)v->status, source);
      flow_failures++;
    }
  }
}

static int run_flow(int argc, char **argv) {
  (void)argc;
  (void)argv;
  for (size_t i = 0; i < sizeof(flow_templates) / sizeof(flow_templates[0]);
       i++)
    flow_run_template(&flow_templates[i]);
  if (flow_failures) {
    fprintf(stderr, "depgraph flow: %d failed\n", flow_failures);
    return 1;
  }
  printf("depgraph flow passed\n");
  return 0;
}
#undef CHECK
#undef EV
#undef MAX_EVENTS
#undef MAX_SLOTS
#undef MAX_TOKENS
#undef NO_GRAPH
#undef WIDEN
#undef APART_ROOTS
#undef REFUSED
#undef VIEWS
#undef MODES
#undef ARM_READ
#undef ARM_WRITE
#undef ARM_CLOSE
#undef OBS_READ
#undef OBS_CAT
#undef OBS_NONE
#undef W_NONE
#undef W_GROUP
#undef W_THEN
#undef W_SUBSHELL
#undef OPEN_LOW
#undef CLOSE_3
#undef CLOSE_9
#undef ALLOC_EXEC
#undef ALLOC_BUILTIN
#undef USE_CLOSE
#undef USE_CAT
#undef USE_SECOND
#undef COND
#undef NOT_HANDLED
#undef IF_THEN_PARKED
#undef IF_THEN_ALWAYS
#undef IF_ELSE_RESUMES
#undef IF_FINISH_NO_ELSE
#undef IF_FINISH
#undef TEST_C
#undef OPEN_F
#undef READ_3
#undef G_BRACE
#undef G_SUBSHELL
#undef G_IF
#undef PIPE_IN
#undef BODY_OVERRIDE
#undef IN_FILE
#undef OUT_LOG
#undef PIPED_SRC
#undef READ_FD3

/* --- scaling (from fd_scaling_test.c) --- */
/* Scaling suite for the descriptor analysis.
 *
 * Each family repeats one unit n times, n = 4, 8, 16, 32 up to the largest
 * size that fits the graph capacity, and parses the source. Its work is all
 * counted metadata work, including persistent-map steps, so a cost hidden in
 * any analysis structure shows. Two bounds hold per family:
 * - work(2n) / work(n) <= 2.2 * bytes(2n) / bytes(n);
 * - work(n) <= C * n * log2(n), with C fixed per family.
 * Every parse must succeed: work measured after a capacity stop says nothing
 * about the analysis. */
#define CHECK(condition)                                                       \
  do {                                                                         \
    if (!(condition)) {                                                        \
      fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition);          \
      exit(EXIT_FAILURE);                                                      \
    }                                                                          \
  } while (0)

#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
typedef struct {
  const char *name;
  const char *prefix;
  /* printf format taking the unit's index once, as %1$u. */
  const char *unit;
  const char *suffix;
  /* Largest n within the graph capacity. */
  unsigned maximum;
  /* C: the measured worst work / (n log2 n), plus a quarter, rounded. */
  size_t constant;
  /* Closes each unit's opening, once per unit, after the suffix. */
  const char *closer;
} scaling_family_t;

static const scaling_family_t scaling_families[] = {
    {"opens x substitutions", "",
     "exec {f%1$u}<input || exit; true \"$(read -u\"$f%1$u\" -n0 v)\"; ", "",
     16, 1600, NULL},
    {"opens x redirecting commands", "",
     "exec {f%1$u}<input || exit; cat <&\"$f%1$u\" >out%1$u; ", "", 16, 1600,
     NULL},
    {"substitutions touching no descriptor", "exec {f}<input || exit; ",
     "v%1$u=$(true); ", "", 32, 500, NULL},
    {"nested substitutions", "", "echo \"$(", "", 8, 200, ")\""},
    {"branch ladders over named descriptors", "",
     "choice && exec {f%1$u}>a%1$u || exec {f%1$u}>b%1$u; ", "", 16, 1150,
     NULL},
    {"groups with save and restore", "", "{ echo x; } >out%1$u 2>&1; ", "", 32,
     2500, NULL},
    {"named allocations", "", "exec {f%1$u}>out%1$u; ", "", 32, 500, NULL},
    {"pipelines", "", "printf x | cat >out%1$u; ", "", 32, 600, NULL},
    {"process substitutions", "", "cat <(printf x) >out%1$u; ", "", 32, 420,
     NULL},
    {"here-documents", "", "cat <<EOF >out%1$u\nx\nEOF\n", "", 8, 400, NULL},
    {"if ladders over named descriptors", "",
     "if choice; then exec {f%1$u}>a%1$u; else exec {f%1$u}>b%1$u; fi; ", "", 8,
     1180, NULL},
    {"nested ifs over named descriptors", "",
     "if choice; then exec {f%1$u}>a%1$u; else ", "true; ", 8, 720, "fi; "},
    {"nested ifs over one descriptor", "exec 3>base || exit; ",
     "if choice; then exec 3>a%1$u || exit; else ", "true; ", 8, 700, "fi; "},
    {"nested ifs over duplicated named descriptors", "",
     "if choice; then exec {f%1$u}>&2; else ", "true; ", 16, 1550, "fi; "},
    {"nested ifs over duplicated numbered descriptors", "",
     "if choice; then exec 3>&2 || exit; else ", "true; ", 16, 310, "fi; "},
    {"elif chains over named descriptors", "if choice; then :; ",
     "elif choice%1$u; then exec {f%1$u}>a%1$u; ", "else :; fi", 8, 650, NULL},
    {"if chains over one descriptor", "exec 3>base || exit; ",
     "if choice; then exec 3>a%1$u || exit; fi; ", "", 8, 660, NULL},
};

/* The nested families close what their units opened. */
static size_t scaling_append_suffix(char *source, size_t used, size_t capacity,
                                    const scaling_family_t *family,
                                    unsigned count) {
  size_t length = strlen(family->suffix);
  CHECK(used + length < capacity);
  memcpy(source + used, family->suffix, length + 1);
  used += length;
  length = family->closer ? strlen(family->closer) : 0;
  for (unsigned i = 0; i < count; i++) {
    CHECK(used + length < capacity);
    if (length)
      memcpy(source + used, family->closer, length);
    used += length;
  }
  source[used] = '\0';
  return used;
}

static size_t scaling_total_work(void) {
  size_t work = 0;
  for (unsigned kind = 0; kind < SHELLSPLIT_TEST_WORK_COUNT; kind++)
    work +=
        shellsplit_test_metadata_work((shellsplit_test_metadata_kind_t)kind);
  return work;
}

static unsigned scaling_log2_ceiling(unsigned n) {
  unsigned bits = 0;
  while ((1u << bits) < n)
    bits++;
  return bits;
}

static void scaling_check_families(void) {
  shellsplit_graph_fixture_t fixture;
  CHECK(shellsplit_graph_fixture_init(&fixture, SHELLSPLIT_FIXTURE_FIXED, 0, 1,
                                      false, 0));
  shell_dep_limits_t limits = fixture.limits;
  shell_dep_graph_t *graph = fixture.graph[0];
  bool report = getenv("FD_SCALING_REPORT") != NULL;
  for (size_t f = 0; f < sizeof(scaling_families) / sizeof(scaling_families[0]);
       f++) {
    const scaling_family_t *family = &scaling_families[f];
    size_t previous_work = 0, previous_bytes = 0, worst = 0;
    for (unsigned count = 4; count <= family->maximum; count *= 2) {
      static char source[16384];
      size_t used = strlen(family->prefix);
      memcpy(source, family->prefix, used);
      for (unsigned i = 0; i < count; i++) {
        int n = snprintf(source + used, sizeof(source) - used, family->unit, i);
        CHECK(n > 0 && (size_t)n < sizeof(source) - used);
        used += (size_t)n;
      }
      used = scaling_append_suffix(source, used, sizeof(source), family, count);
      shellsplit_test_source_scan_reset();
      shell_dep_error_t status =
          shell_dep_graph_parse(source, used, "/", &limits, graph);
      size_t work = scaling_total_work();
      size_t bound = (size_t)count * scaling_log2_ceiling(count);
      if (report || status != SHELL_DEP_OK)
        fprintf(
            stderr,
            "%-40s n=%2u bytes=%5zu status=%d work=%zu (%.1f per n log n)\n",
            family->name, count, used, status, work,
            (double)work / (double)bound);
      CHECK(status == SHELL_DEP_OK && shell_dep_graph_validate(graph).valid);
      if (previous_work) {
        /* work / previous <= 2.2 * used / previous_bytes, in integers. */
        bool ratio = work * previous_bytes * 10 <= 22 * used * previous_work;
        if (!ratio)
          fprintf(stderr, "%s: n=%u work %zu after %zu, bytes %zu after %zu\n",
                  family->name, count, work, previous_work, used,
                  previous_bytes);
        CHECK(ratio);
      }
      if (work > worst * bound)
        worst = (work + bound - 1) / bound;
      previous_work = work;
      previous_bytes = used;
    }
    if (family->constant) {
      if (worst > family->constant)
        fprintf(stderr, "%s: needs C=%zu, budget %zu\n", family->name, worst,
                family->constant);
      CHECK(worst <= family->constant);
    } else if (report)
      fprintf(stderr, "%s: C=%zu\n", family->name, worst);
  }
  shellsplit_graph_fixture_destroy(&fixture);
}

/* Count actual CWD index work, not just descriptor metadata. Sequential
 * distinct directories and recursive imports both used to rescan the entire
 * pool. Use fixed-length spellings so a byte comparison has bounded cost. */
static void scaling_check_cwd_index(void) {
  shellsplit_graph_fixture_t fixture;
  CHECK(shellsplit_graph_fixture_init(&fixture, SHELLSPLIT_FIXTURE_FIXED, 0, 1,
                                      false, 0));
  static const char *const units[] = {"cd /d%03u; ",
                                      "echo \"$(cd /d%03u && echo ./x)\"; "};
  for (unsigned family = 0; family < 2; ++family) {
    size_t previous = 0;
    for (unsigned count = 4; count <= (family ? 16u : 32u); count *= 2) {
      char source[4096];
      size_t used = 0;
      for (unsigned i = 0; i < count; ++i) {
        int bytes =
            snprintf(source + used, sizeof(source) - used, units[family], i);
        CHECK(bytes > 0 && (size_t)bytes < sizeof(source) - used);
        used += (size_t)bytes;
      }
      shellsplit_test_source_scan_reset();
      shell_dep_graph_t *graph = fixture.graph[0];
      CHECK(shell_dep_graph_parse(source, used, "/", &fixture.limits, graph) ==
            SHELL_DEP_OK);
      CHECK(shell_dep_graph_validate(graph).valid);
      CHECK(graph->cwd_buf.len == sizeof("/") + count * sizeof("/d000"));
      size_t work =
          shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_CWD_INDEX);
      if (getenv("FD_SCALING_REPORT"))
        fprintf(stderr, "cwd index family=%u n=%u work=%zu\n", family, count,
                work);
      CHECK(work > 0 && work <= 16 * count * scaling_log2_ceiling(count));
      if (previous)
        CHECK(work * 10 <= 30 * previous);
      previous = work;
    }
  }
  shellsplit_graph_fixture_destroy(&fixture);
}

/* Each nested command uses the same enclosing file through a private import.
 * These are distinct public edges, so a linear dedup scan is quadratic. */
static void scaling_check_import_edge_index(void) {
  shellsplit_graph_fixture_t fixture;
  CHECK(shellsplit_graph_fixture_init(&fixture, SHELLSPLIT_FIXTURE_FIXED, 0, 1,
                                      false, 0));
  size_t previous = 0;
  for (unsigned count = 4; count <= 32; count *= 2) {
    char source[2048] = "exec 3>out; echo \"$(";
    for (unsigned i = 0; i < count; ++i)
      strcat(source, "echo x >&3; ");
    strcat(source, ")\"");
    shellsplit_test_source_scan_reset();
    shell_dep_graph_t *graph = fixture.graph[0];
    CHECK(shell_dep_graph_parse(source, strlen(source), "/", &fixture.limits,
                                graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(graph).valid);
    size_t work =
        shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_IMPORT_EDGE_INDEX);
    if (getenv("FD_SCALING_REPORT"))
      fprintf(stderr, "import edge index n=%u work=%zu\n", count, work);
    CHECK(work >= count && work <= 8 * count * scaling_log2_ceiling(count));
    if (previous)
      CHECK(work * 10 <= 30 * previous);
    previous = work;
  }
  shellsplit_graph_fixture_destroy(&fixture);
}

static void scaling_check_loops(void) {
  static const struct {
    const char *prefix, *unit, *body, *closer, *suffix;
    unsigned first, last;
  } families[] = {
      {"", "for x in one; do ", "echo \"$x z\"; ", "done; ", "", 4, 32},
      {"while false; do case x in\n", "a|b) :;;\n", "", "", "esac; done", 64,
       512},
  };
  shellsplit_graph_fixture_t fixture;
  if (!shellsplit_graph_fixture_init(&fixture, SHELLSPLIT_FIXTURE_SOURCE, 8192,
                                     1, false, 0)) {
    CHECK(false);
    return;
  }
  for (size_t f = 0; f < sizeof(families) / sizeof(*families); ++f) {
    size_t previous = 0;
    for (unsigned count = families[f].first; count <= families[f].last;
         count *= 2) {
      char source[8192];
      char *cursor = source;
      const char *parts[] = {families[f].prefix, families[f].unit,
                             families[f].body, families[f].closer,
                             families[f].suffix};
      unsigned repeats[] = {1, count, 1, count, 1};
      for (size_t p = 0; p < sizeof(parts) / sizeof(*parts); ++p) {
        size_t bytes = strlen(parts[p]);
        for (unsigned i = 0; i < repeats[p]; ++i) {
          memcpy(cursor, parts[p], bytes);
          cursor += bytes;
        }
      }
      size_t length = (size_t)(cursor - source);
      shellsplit_test_source_scan_reset();
      shell_dep_graph_t *graph = fixture.graph[0];
      shell_dep_error_t status =
          shell_dep_graph_parse(source, length, "/", &fixture.limits, graph);
      size_t work = shellsplit_test_source_scan_work() + scaling_total_work();
      if (getenv("FD_SCALING_REPORT") || status != SHELL_DEP_OK)
        fprintf(stderr, "loop family %zu n=%u status=%d work=%zu\n", f, count,
                status, work);
      CHECK(status == SHELL_DEP_OK && shell_dep_graph_validate(graph).valid);
      unsigned commands = 0;
      for (uint32_t i = 0; i < graph->node_count; ++i)
        commands += graph->nodes[i].type == SHELL_NODE_CMD;
      CHECK(commands == 1);
      CHECK(work > 0);
      if (previous)
        CHECK(work * 10 <= previous * 30);
      previous = work;
    }
  }
  shellsplit_graph_fixture_destroy(&fixture);
}

/* The join of versions is a union of persistent maps: nested conditionals
 * that each write a descriptor of their own join the version holding every
 * write inside with the entry version at every level. A join that walked the
 * keys its two versions differ in would cost the writes inside it each time,
 * quadratic in the depth; the union costs the node pairs the two sides do not
 * share, so doubling the depth doubles the work up to a logarithm. The depth
 * is not bounded by the graph capacity here, since the hook builds versions
 * directly. */
static void scaling_check_nested_join(void) {
  shellsplit_graph_fixture_t fixture;
  CHECK(shellsplit_graph_fixture_init(&fixture, SHELLSPLIT_FIXTURE_FIXED, 0, 1,
                                      false, 0));
  bool report = getenv("FD_SCALING_REPORT") != NULL;
  size_t previous = 0;
  for (unsigned depth = 32; depth <= 256; depth *= 2) {
    shellsplit_test_source_scan_reset();
    CHECK(
        shellsplit_test_nested_join_contract(fixture.limits.workspace, depth));
    size_t work = scaling_total_work();
    size_t bound = (size_t)depth * scaling_log2_ceiling(depth);
    if (report)
      fprintf(stderr, "nested joins depth=%3u work=%zu (%.1f per n log n)\n",
              depth, work, (double)work / (double)bound);
    /* Quadratic work would quadruple; n log n grows by at most 2.5x. */
    if (previous)
      CHECK(work * 10 <= 25 * previous);
    CHECK(work <= 400 * bound);
    previous = work;
  }
  /* And through the exact merge, which must factor every level into one
   * version, deciding its exactness from a memoized fold. */
  previous = 0;
  for (unsigned depth = 32; depth <= 256; depth *= 2) {
    shellsplit_test_source_scan_reset();
    CHECK(
        shellsplit_test_nested_merge_contract(fixture.limits.workspace, depth));
    size_t work = scaling_total_work();
    size_t bound = (size_t)depth * scaling_log2_ceiling(depth);
    if (report)
      fprintf(stderr, "nested merges depth=%3u work=%zu (%.1f per n log n)\n",
              depth, work, (double)work / (double)bound);
    if (previous)
      CHECK(work * 10 <= 25 * previous);
    CHECK(work <= 400 * bound);
    previous = work;
  }
  shellsplit_graph_fixture_destroy(&fixture);
}
#endif

static int run_scaling(int argc, char **argv) {
  (void)argc;
  (void)argv;
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  scaling_check_families();
  scaling_check_nested_join();
  scaling_check_cwd_index();
  scaling_check_import_edge_index();
  scaling_check_loops();
#endif
  puts("fd scaling tests passed");
  return EXIT_SUCCESS;
}
#undef CHECK

#define CHECK(condition) FLOW_CHECK(condition)

static void check_for_plan_values(void) {
  static const char source[] =
      "for f in /tmp/divrr_baseline.log /tmp/divrr_fixed.log; do "
      "echo \"== $f\"; sed -n '/^failures:$/,$p' $f | grep -E \"^    [a-z]\" | "
      "sort -u; done";
  static const char *const values[] = {"/tmp/divrr_baseline.log",
                                       "/tmp/divrr_fixed.log"};
  shell_loop_span_t span;
  size_t count;
  shell_source_operation_begin(source, sizeof(source) - 1);
  shell_dep_for_plan_t plan;
  shell_error_t parsed =
      shell_tokenizer_loop_spans(source, sizeof(source) - 1, &span, 1, &count);
  CHECK(parsed == SHELL_OK && count == 1);
  if (parsed == SHELL_OK && count == 1) {
    shell_dep_error_t prepared = shell_dep_for_prepare(source, &span, &plan);
    CHECK(prepared == SHELL_DEP_OK);
    if (prepared == SHELL_DEP_OK) {
      CHECK(plan.name_length == 1 && plan.name[0] == 'f');
      CHECK(plan.binding_count == 2 && plan.body.count == 4);
      if (plan.binding_count == 2) {
        for (size_t i = 0; i < 2; ++i) {
          const shell_dep_for_binding_t *value = &plan.bindings[i];
          size_t length = strlen(values[i]);
          CHECK(value->word.first_length == length &&
                memcmp(value->word.first, values[i], length) == 0);
          CHECK(value->source_end - value->source_start == length &&
                memcmp(source + value->source_start, values[i], length) == 0);
        }
      }
      CHECK(source + plan.body_start + plan.body.cmds[0].start ==
            strstr(source, "echo"));
      CHECK(plan.body.cmds[2].type == SHELL_TYPE_PIPELINE);
      CHECK(plan.body.cmds[3].type == SHELL_TYPE_PIPELINE);
      CHECK(plan.event_count == 4);
      if (plan.binding_count == 2 && plan.event_count == 4) {
        static const char *const commands[] = {"echo", "sed", "grep", "sort"};
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
        size_t body_scans = shellsplit_test_source_scan_work();
#endif
        for (uint32_t iteration = 0; iteration < 2; ++iteration)
          for (uint32_t i = 0; i < 4; ++i) {
            shell_dep_for_event_t event =
                shell_dep_for_event_at(&plan, iteration, i);
            CHECK(event.id == iteration * 4 + i);
            CHECK(event.previous == (i ? event.id - 1 : UINT32_MAX));
            CHECK(source + event.source_start == strstr(source, commands[i]));
            CHECK(event.owner == SHELL_MAX_GROUPS + i);
            CHECK((event.connector == SHELL_TYPE_PIPELINE) == (i >= 2));
          }
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
        CHECK(shellsplit_test_source_scan_work() == body_scans);
#endif
      }
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
      shell_dep_limits_t limits;
      bool workspace = shellsplit_test_dep_limits(NULL, &limits);
      CHECK(workspace);
      if (workspace)
        CHECK(
            shellsplit_test_for_flow_contract(limits.workspace, source, &plan));
#endif
    }

    size_t mark = shell_source_scratch_mark();
    shell_source_work_limit(2 * (span.body_end - span.body_start + 1) - 1);
    CHECK(shell_dep_for_prepare(source, &span, &plan) == SHELL_DEP_ETRUNC);
    CHECK(shell_source_work_exhausted());
    CHECK(plan.binding_count == 0 && plan.bindings == NULL &&
          plan.event_count == 0);
    CHECK(shell_source_scratch_mark() == mark);
  }
  shell_source_operation_end();
}

static void check_for_plan_admission(void) {
  static const struct {
    const char *source;
    shell_dep_error_t error;
    size_t value_count;
  } cases[] = {
      {"for f; do cat never; done", SHELL_DEP_EUNMODELED, 0},
      {"for f do cat never; done", SHELL_DEP_EUNMODELED, 0},
      {"for f;\ndo cat never; done", SHELL_DEP_EUNMODELED, 0},
      {"for f in; do :; done", SHELL_DEP_OK, 0},
      {"for fo\\\no in '' a\\ b $'a\\0b'c; do :; done", SHELL_DEP_OK, 3},
      {"for f in \"$mode\"; do :; done", SHELL_DEP_EPARSE, 0},
      {"for 'f' in a; do :; done", SHELL_DEP_EPARSE, 0},
      {"for \232 in a; do :; done", SHELL_DEP_EPARSE, 0},
      {"for f in a; do for g in b; do :; done; done", SHELL_DEP_EPARSE, 0},
      {"for f in a; do cat <<EOF; done\ndata\nEOF\n", SHELL_DEP_EPARSE, 0},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    shell_source_operation_begin(source, length);
    shell_loop_span_t spans[2];
    size_t count;
    shell_dep_for_plan_t plan;
    shell_error_t parsed =
        shell_tokenizer_loop_spans(source, length, spans, 2, &count);
    CHECK(parsed == SHELL_OK && count > 0);
    if (parsed == SHELL_OK && count > 0) {
      shell_dep_error_t prepared = shell_dep_for_prepare(source, spans, &plan);
      CHECK(prepared == cases[i].error);
      CHECK(plan.binding_count == cases[i].value_count);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
      if (prepared == SHELL_DEP_OK && plan.binding_count == 0) {
        shell_dep_limits_t limits;
        bool workspace = shellsplit_test_dep_limits(NULL, &limits);
        CHECK(workspace);
        if (workspace)
          CHECK(shellsplit_test_for_flow_contract(limits.workspace, source,
                                                  &plan));
      }
#endif
      if (prepared == SHELL_DEP_OK && plan.binding_count == 3) {
        CHECK(plan.name_length == 3 && memcmp(plan.name, "foo", 3) == 0);
        CHECK(plan.bindings[0].word.first_length == 0);
        CHECK(plan.bindings[1].word.first_length == 3 &&
              memcmp(plan.bindings[1].word.first, "a b", 3) == 0);
        CHECK(plan.bindings[2].word.first_length == 2 &&
              memcmp(plan.bindings[2].word.first, "ac", 2) == 0);
      }
    }
    shell_source_operation_end();
  }
}

static void check_for_event_order(void) {
  static const char source[] =
      "for f in a b; do if test x; then echo a; else echo b; fi >out; done";
  shell_loop_span_t span;
  size_t count;
  shell_source_operation_begin(source, sizeof(source) - 1);
  shell_error_t parsed =
      shell_tokenizer_loop_spans(source, sizeof(source) - 1, &span, 1, &count);
  CHECK(parsed == SHELL_OK && count == 1);
  if (parsed == SHELL_OK && count == 1) {
    shell_dep_for_plan_t plan;
    shell_dep_error_t prepared = shell_dep_for_prepare(source, &span, &plan);
    CHECK(prepared == SHELL_DEP_OK);
    if (prepared == SHELL_DEP_OK) {
      /* The redirect is owned by the compound, and the else list follows
       * the condition within this iteration. */
      CHECK(plan.binding_count == 2 && plan.event_count == 4);
      if (plan.binding_count == 2 && plan.event_count == 4) {
        shell_dep_for_event_t group = shell_dep_for_event_at(&plan, 1, 0);
        shell_dep_for_event_t condition = shell_dep_for_event_at(&plan, 1, 1);
        shell_dep_for_event_t then = shell_dep_for_event_at(&plan, 1, 2);
        shell_dep_for_event_t otherwise = shell_dep_for_event_at(&plan, 1, 3);
        CHECK(group.owner == 0 && group.previous == UINT32_MAX);
        CHECK(source + group.source_start == strstr(source, "if test"));
        CHECK(condition.previous == UINT32_MAX);
        CHECK(then.previous == condition.id &&
              otherwise.previous == condition.id);
      }
    }
  }
  shell_source_operation_end();
}

static void check_for_event_capacity(void) {
  static const char prefix[] = "for f in";
  static const struct {
    size_t words, events;
    shell_dep_error_t expected;
  } cases[] = {
      {16, 1, SHELL_DEP_OK},         {17, 1, SHELL_DEP_EUNMODELED},
      {16, 4, SHELL_DEP_OK},         {13, 5, SHELL_DEP_EUNMODELED},
      {11, 6, SHELL_DEP_EUNMODELED},
  };
  char source[256];
  unsigned char scratch[DEP_EXECUTION_EVENT_CAPACITY *
                        (sizeof(shell_dep_for_binding_t) + 8)];
  for (size_t test = 0; test < sizeof(cases) / sizeof(*cases); ++test) {
    const size_t words = cases[test].words;
    const size_t events = cases[test].events;
    size_t length = sizeof(prefix) - 1;
    memcpy(source, prefix, length);
    for (size_t i = 0; i < words; ++i) {
      source[length++] = ' ';
      source[length++] = 'x';
    }
    memcpy(source + length, "; do", 4);
    length += 4;
    for (size_t i = 0; i < events; ++i) {
      memcpy(source + length, " echo;", 6);
      length += 6;
    }
    memcpy(source + length, " done", 5);
    length += 5;

    shell_source_operation_begin(source, length);
    shell_source_workspace_scope_t workspace;
    shell_source_workspace_begin(&workspace, source, length, scratch,
                                 sizeof(scratch));
    shell_loop_span_t span;
    size_t count;
    shell_error_t parsed =
        shell_tokenizer_loop_spans(source, length, &span, 1, &count);
    CHECK(parsed == SHELL_OK && count == 1);
    if (parsed == SHELL_OK && count == 1) {
      shell_dep_for_plan_t plan;
      shell_dep_error_t prepared = shell_dep_for_prepare(source, &span, &plan);
      CHECK(prepared == cases[test].expected);
      CHECK(!shell_source_work_exhausted());
      if (prepared == SHELL_DEP_OK) {
        CHECK(plan.binding_count == words && plan.event_count == events);
        shell_dep_for_event_t last = shell_dep_for_event_at(
            &plan, plan.binding_count - 1, plan.event_count - 1);
        CHECK(last.id == words * events - 1);
        CHECK(last.previous == (events == 1 ? UINT32_MAX : last.id - 1));
      } else {
        CHECK(plan.binding_count == 0 && plan.event_count == 0);
      }
    }
    shell_source_workspace_end(&workspace);
    shell_source_operation_end();

    shell_parse_result_t fast;
    const shell_limits_t strict = {.max_subcommands = SHELL_MAX_SUBCOMMANDS,
                                   .strict_mode = true};
    parsed = shell_parse_fast(source, length, &strict, &fast);
    CHECK(parsed == SHELL_OK && fast.count > 0 &&
          (fast.cmds[0].features & SHELL_FEAT_LOOPS));
    if (parsed != SHELL_OK)
      continue;

    shell_dep_limits_t limits;
    if (!shellsplit_test_dep_limits(NULL, &limits)) {
      CHECK(false);
      continue;
    }
    shell_dep_graph_t graph;
    uint8_t unresolved[SHELL_DEP_MAX_NODES];
    shell_analysis_ir_t ir;
    shell_dep_error_t status = shell_dep_graph_parse_with_fast_resolver(
        source, length, "/tmp", &limits, &fast, &graph, NULL, unresolved, &ir);
    CHECK(status == cases[test].expected);
    if (status == SHELL_DEP_OK) {
      size_t commands = 0;
      for (uint32_t i = 0; i < graph.node_count; ++i) {
        CHECK(graph.nodes[i].type != SHELL_NODE_GROUP);
        commands += graph.nodes[i].type == SHELL_NODE_CMD;
      }
      CHECK(commands == words * events && ir.count == words);
      CHECK(shell_dep_graph_validate(&graph).valid);
    } else {
      CHECK(graph.node_count == 0 && graph.edge_count == 0 &&
            graph.cwd_buf.len == 0 && graph.status == SHELL_DEP_STATUS_ERROR);
      CHECK(ir.count == 0 && ir.segments[0].source == NULL);
    }
  }
}

static void check_for_iteration_arguments(void) {
  static const char source[] =
      "for f in /tmp/divrr_baseline.log /tmp/divrr_fixed.log; do "
      "echo \"== $f\"; sed -n '/^failures:$/,$p' $f | grep -E \"^    [a-z]\" | "
      "sort -u; done";
  static const char *const paths[] = {"/tmp/divrr_baseline.log",
                                      "/tmp/divrr_fixed.log"};
  unsigned char scratch[16384];
  shell_source_operation_begin(source, sizeof(source) - 1);
  shell_source_workspace_scope_t workspace;
  shell_source_workspace_begin(&workspace, source, sizeof(source) - 1, scratch,
                               sizeof(scratch));
  shell_loop_span_t span;
  shell_dep_for_plan_t plan;
  size_t count;
  shell_error_t parsed =
      shell_tokenizer_loop_spans(source, sizeof(source) - 1, &span, 1, &count);
  CHECK(parsed == SHELL_OK && count == 1);
  shell_dep_limits_t limits;
  bool storage = shellsplit_test_dep_limits(NULL, &limits);
  CHECK(storage);
  if (parsed == SHELL_OK && count == 1 && storage) {
    shell_dep_error_t prepared = shell_dep_for_prepare(source, &span, &plan);
    CHECK(prepared == SHELL_DEP_OK);
    if (prepared == SHELL_DEP_OK) {
      shell_dep_for_arguments_t arguments;
      CHECK(shell_dep_for_prepare_arguments(source, &plan, 0, false,
                                            &arguments) == SHELL_DEP_EPARSE);
      CHECK(arguments.resolver.expand == NULL);
      for (size_t i = 0; i < plan.binding_count && i < 2; ++i) {
        size_t mark = shell_source_scratch_mark();
        shell_dep_error_t status =
            shell_dep_for_prepare_arguments(source, &plan, i, true, &arguments);
        CHECK(status == SHELL_DEP_OK && arguments.view.count == 2);
        if (status == SHELL_DEP_OK) {
          shell_dep_graph_t graph;
          uint8_t unresolved[SHELL_DEP_MAX_NODES];
          status = shell_dep_graph_parse_with_fast_resolver(
              source + plan.body_start, plan.body_length, "/tmp", &limits,
              &plan.body, &graph, &arguments.resolver, unresolved, NULL);
          CHECK(status == SHELL_DEP_OK);
          if (status == SHELL_DEP_OK) {
            CHECK(shell_dep_graph_validate(&graph).valid);
            unsigned paths_seen = 0, labels_seen = 0;
            size_t len = strlen(paths[i]);
            for (uint32_t j = 0; j < graph.node_count; ++j) {
              const shell_dep_node_t *node = &graph.nodes[j];
              if (node->type != SHELL_NODE_DOC ||
                  !(node->doc.flags & SHELL_DEP_DOC_FLAG_RESOLVED_PATH))
                continue;
              if (node->doc.value_len == len &&
                  memcmp(node->doc.value, paths[i], len) == 0)
                paths_seen++;
              if (node->doc.value_len == len + 3 &&
                  memcmp(node->doc.value, "== ", 3) == 0 &&
                  memcmp(node->doc.value + 3, paths[i], len) == 0)
                labels_seen++;
            }
            CHECK(paths_seen == 1 && labels_seen == 1);
          }
        }
        shell_source_scratch_release(mark);
      }
      size_t mark = shell_source_scratch_mark();
      shell_source_work_limit(0);
      CHECK(shell_dep_for_prepare_arguments(source, &plan, 0, true,
                                            &arguments) == SHELL_DEP_ETRUNC);
      CHECK(arguments.resolver.expand == NULL && arguments.view.count == 0);
      CHECK(shell_source_scratch_mark() == mark);
    }
  }
  shell_source_workspace_end(&workspace);
  shell_source_operation_end();
}

static void check_unlowered_document_ordinals(void) {
  static const char source[] = "X=1 cat <<<seed; [[ -e probe ]]; [[ a -nt b ]]";
  shell_dep_graph_t graph;
  for (uint32_t i = 0; i < SHELL_DEP_MAX_NODES; ++i)
    graph.nodes[i].execution_ordinal = UINT32_MAX;
  shell_dep_error_t status =
      shell_dep_graph_parse(source, sizeof(source) - 1, "/tmp", NULL, &graph);
  CHECK(status == SHELL_DEP_OK);
  if (status != SHELL_DEP_OK)
    return;
  unsigned documents = 0;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    const shell_dep_node_t *node = &graph.nodes[i];
    if (node->type == SHELL_NODE_DOC) {
      CHECK(node->execution_ordinal == 0);
      documents++;
    }
  }
  CHECK(documents == 5);
  CHECK(shell_dep_graph_validate(&graph).valid);
}

static void check_standalone_for_graph(void) {
  static const char source[] =
      "# logs\nfor f in /tmp/divrr_baseline.log /tmp/divrr_fixed.log; do "
      "echo \"== $f\"; sed -n '/^failures:$/,$p' $f | grep -E \"^    [a-z]\" | "
      "sort -u; done; # finished\n";
  static const char *const paths[] = {"/tmp/divrr_baseline.log",
                                      "/tmp/divrr_fixed.log"};
  shell_dep_graph_t graph;
  shell_dep_error_t status =
      shell_dep_graph_parse(source, sizeof(source) - 1, "/tmp", NULL, &graph);
  CHECK(status == SHELL_DEP_OK);
  if (status == SHELL_DEP_OK) {
    shell_dep_graph_validation_t validation = shell_dep_graph_validate(&graph);
    if (!validation.valid)
      for (uint32_t i = 0; i < validation.error_count; ++i)
        fprintf(stderr, "%s\n", validation.errors[i].msg);
    CHECK(validation.valid);
    unsigned commands[2] = {0}, files[2] = {0}, pipes[2] = {0};
    unsigned bridges = 0;
    for (uint32_t i = 0; i < graph.node_count; ++i) {
      const shell_dep_node_t *node = &graph.nodes[i];
      CHECK(node->type != SHELL_NODE_GROUP);
      if (node->type == SHELL_NODE_CMD) {
        uint32_t ordinal = node->execution_ordinal;
        CHECK(ordinal == 1 || ordinal == 2);
        if (ordinal == 1 || ordinal == 2)
          commands[ordinal - 1]++;
      }
    }
    for (uint32_t i = 0; i < graph.edge_count; ++i) {
      const shell_dep_edge_t *edge = &graph.edges[i];
      const shell_dep_node_t *from = &graph.nodes[edge->from],
                             *to = &graph.nodes[edge->to];
      if (from->type != SHELL_NODE_CMD || !from->execution_ordinal ||
          from->execution_ordinal > 2)
        continue;
      uint32_t iteration = from->execution_ordinal - 1;
      if (edge->type == SHELL_EDGE_PIPE) {
        CHECK(to->type == SHELL_NODE_CMD &&
              to->execution_ordinal == from->execution_ordinal);
        pipes[iteration]++;
      }
      if (edge->type == SHELL_EDGE_SEQ && to->type == SHELL_NODE_CMD &&
          from->execution_ordinal == 1 && to->execution_ordinal == 2)
        bridges++;
      if (edge->type == SHELL_EDGE_ARG && to->type == SHELL_NODE_DOC &&
          to->doc.flags & SHELL_DEP_DOC_FLAG_RESOLVED_PATH &&
          to->doc.value_len == strlen(paths[iteration]) &&
          memcmp(to->doc.value, paths[iteration], to->doc.value_len) == 0) {
        CHECK(to->execution_ordinal == from->execution_ordinal);
        files[iteration]++;
      }
      CHECK(edge->type != SHELL_EDGE_GROUP);
    }
    CHECK(commands[0] == 4 && commands[1] == 4);
    CHECK(files[0] == 1 && files[1] == 1);
    CHECK(pipes[0] == 2 && pipes[1] == 2);
    CHECK(bridges == 1);
  }
  shell_parse_result_t fast;
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  shell_error_t parsed =
      shell_parse_fast(source, sizeof(source) - 1, &strict, &fast);
  CHECK(parsed == SHELL_OK);
  if (parsed == SHELL_OK) {
    status = shell_dep_graph_parse_with_fast(source, sizeof(source) - 1, "/tmp",
                                             NULL, &fast, &graph);
    CHECK(status == SHELL_DEP_OK);
    if (status == SHELL_DEP_OK)
      CHECK(shell_dep_graph_validate(&graph).valid);
  }
  shell_dep_limits_t resolved_limits;
  uint8_t unresolved[SHELL_DEP_MAX_NODES];
  CHECK(shellsplit_test_dep_limits(NULL, &resolved_limits));
  status = shell_dep_graph_parse_resolved(source, sizeof(source) - 1, "/tmp",
                                          &resolved_limits, &graph, NULL, NULL,
                                          unresolved);
  CHECK(status == SHELL_DEP_OK);
  if (status == SHELL_DEP_OK)
    CHECK(shell_dep_graph_validate(&graph).valid);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.max_nodes = 6;
  CHECK(shell_dep_graph_parse(source, sizeof(source) - 1, "/tmp", &limits,
                              &graph) == SHELL_DEP_ETRUNC);
  CHECK(graph.node_count == 0 && graph.edge_count == 0);

  static const char *const unsupported[] = {
      "for x in a; do { for y in b; do echo \"$y\"; done; } >out; done",
      "for x in a; do ( for y in b; do echo \"$y\"; done ); done",
      "> out; for x in a; do echo \"$x\"; done",
      "for x in a; do :; done; > out; for y in b; do echo \"$y\"; done",
      "for f in *.txt; do echo \"$f\"; done > out",
      "for f in a; do cd /tmp; done",
      "for f in a; do :; done >output",
      "for f in a; do read f; done",
  };
  for (size_t i = 0; i < sizeof(unsupported) / sizeof(*unsupported); ++i) {
    CHECK(shell_dep_graph_parse(unsupported[i], strlen(unsupported[i]), "/tmp",
                                NULL, &graph) == SHELL_DEP_EUNMODELED);
    CHECK(graph.node_count == 0 && graph.edge_count == 0);
    shell_netstring_buffer_t raw = {0}, typed = {0};
    size_t count = SIZE_MAX;
    CHECK(shell_build_anomaly_netseqs_buffer(
              unsupported[i], strlen(unsupported[i]), NULL, &raw, &typed,
              &count) == SHELL_PROCESS_EUNMODELED);
    CHECK(!raw.data && !typed.data && count == 0);
    shell_netstring_buffer_free(&raw);
    shell_netstring_buffer_free(&typed);
  }
  static const char ordinary[] = "echo a; echo b\necho c";
  shellsplit_test_source_scan_reset();
  CHECK(shell_dep_graph_parse(ordinary, sizeof(ordinary) - 1, "/tmp", NULL,
                              &graph) == SHELL_DEP_OK);
  CHECK(!graph.sair_source && !shellsplit_test_metadata_work(
                                  SHELLSPLIT_TEST_WORK_LOOP_DISPATCH_LEXER));
  static const char quoted[] = "echo 'a; for x in b; do :; done'";
  shell_parse_result_t quoted_fast;
  const shell_limits_t quoted_limits = {
      .max_subcommands = SHELL_MAX_SUBCOMMANDS, .strict_mode = true};
  CHECK(shell_parse_fast(quoted, sizeof(quoted) - 1, &quoted_limits,
                         &quoted_fast) == SHELL_OK);
  shellsplit_test_source_scan_reset();
  CHECK(shell_dep_graph_parse_with_fast(quoted, sizeof(quoted) - 1, "/tmp",
                                        NULL, &quoted_fast,
                                        &graph) == SHELL_DEP_OK);
  CHECK(!graph.sair_source && !shellsplit_test_metadata_work(
                                  SHELLSPLIT_TEST_WORK_LOOP_DISPATCH_LEXER));
  static const char later[] = "false; for f in a; do :; done";
  shellsplit_test_source_scan_reset();
  CHECK(shell_dep_graph_parse(later, sizeof(later) - 1, "/tmp", NULL, &graph) ==
        SHELL_DEP_OK);
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_LOOP_DISPATCH_LEXER) == 1);
  CHECK(graph.sair_source == later && shell_dep_graph_validate(&graph).valid);
  shellsplit_test_source_scan_reset();
  shell_netstring_buffer_t later_sequence = {0};
  size_t later_count = 0;
  CHECK(shell_build_command_netseq_buffer(later, sizeof(later) - 1, NULL,
                                          &later_sequence,
                                          &later_count) == SHELL_PROCESS_OK);
  CHECK(later_count == 2 && shellsplit_test_metadata_work(
                                SHELLSPLIT_TEST_WORK_LOOP_DISPATCH_LEXER) == 1);
  shell_netstring_buffer_free(&later_sequence);

  static const char empty_list[] = "for f in; do :; done";
  CHECK(shell_dep_graph_parse(empty_list, sizeof(empty_list) - 1, "/tmp", NULL,
                              &graph) == SHELL_DEP_OK);
  CHECK(!graph.node_count && !graph.edge_count && !graph.sair_operation_count);
  CHECK(graph.sair_source == empty_list &&
        shell_dep_graph_validate(&graph).valid);

  static const char repeated_path[] =
      "for f in a b; do cat /tmp/repeated; done";
  status = shell_dep_graph_parse(repeated_path, sizeof(repeated_path) - 1,
                                 "/tmp", NULL, &graph);
  CHECK(status == SHELL_DEP_OK);
  if (status == SHELL_DEP_OK) {
    shell_dep_graph_validation_t validation = shell_dep_graph_validate(&graph);
    if (!validation.valid)
      for (uint32_t i = 0; i < validation.error_count; ++i)
        fprintf(stderr, "%s\n", validation.errors[i].msg);
    CHECK(validation.valid);
  }
}

static void check_for_anomaly_stages(void) {
  static const char source[] =
      "for f in /tmp/input label; do for opt in -n '*'; do "
      "cat \"$f\" \"$opt\" | sort -u; done; done";
  static const char raw_expected[] =
      "3:cat,4:sort,3:cat,4:sort,3:cat,4:sort,3:cat,4:sort,";
  static const char typed_expected[] =
      "17:3:cat,2:AP,3:OPT,,13:4:sort,3:OPT,,"
      "17:3:cat,2:AP,3:STR,,13:4:sort,3:OPT,,"
      "18:3:cat,3:STR,3:OPT,,13:4:sort,3:OPT,,"
      "18:3:cat,3:STR,3:STR,,13:4:sort,3:OPT,,";
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  shell_parse_result_t fast;
  shell_dep_limits_t limits;
  if (!shellsplit_test_dep_limits(NULL, &limits) ||
      shell_parse_fast(source, sizeof(source) - 1, &strict, &fast) !=
          SHELL_OK) {
    CHECK(false);
    return;
  }
  shell_dep_graph_t graph;
  uint8_t unresolved[SHELL_DEP_MAX_NODES];
  shell_analysis_ir_t ir;
  shell_dep_error_t parsed = shell_dep_graph_parse_with_fast_resolver(
      source, sizeof(source) - 1, "/tmp", &limits, &fast, &graph, NULL,
      unresolved, &ir);
  CHECK(parsed == SHELL_DEP_OK);
  if (parsed != SHELL_DEP_OK)
    return;
  shell_netstring_buffer_t raw = {0}, typed = {0};
  size_t count = 0;
  shell_source_operation_begin(source, sizeof(source) - 1);
  shell_process_status_t status = shell_build_anomaly_netseqs_from_ir(
      &ir, NULL, NULL, &raw, &typed, &count);
  CHECK(status == SHELL_PROCESS_OK && count == 8);
  if (status == SHELL_PROCESS_OK) {
    CHECK(raw.length == sizeof(raw_expected) - 1 &&
          memcmp(raw.data, raw_expected, raw.length) == 0);
    CHECK(typed.length == sizeof(typed_expected) - 1 &&
          memcmp(typed.data, typed_expected, typed.length) == 0);
  }
  shell_netstring_buffer_free(&raw);
  shell_netstring_buffer_free(&typed);
  shell_source_operation_end();

  CHECK(shell_build_anomaly_netseqs_buffer(source, sizeof(source) - 1, NULL,
                                           &raw, &typed,
                                           &count) == SHELL_PROCESS_OK);
  CHECK(count == 8 && raw.length == sizeof(raw_expected) - 1 &&
        typed.length == sizeof(typed_expected) - 1 &&
        !memcmp(raw.data, raw_expected, raw.length) &&
        !memcmp(typed.data, typed_expected, typed.length));
  shell_netstring_buffer_free(&raw);
  shell_netstring_buffer_free(&typed);
  CHECK(shell_build_command_netseq_buffer(source, sizeof(source) - 1, NULL,
                                          &raw, &count) == SHELL_PROCESS_OK);
  CHECK(count == 8 && raw.length == sizeof(raw_expected) - 1 &&
        !memcmp(raw.data, raw_expected, raw.length));
  shell_netstring_buffer_free(&raw);
  CHECK(shell_build_type_netseq_buffer(source, sizeof(source) - 1, NULL, &typed,
                                       &count) == SHELL_PROCESS_OK);
  CHECK(count == 8 && typed.length == sizeof(typed_expected) - 1 &&
        !memcmp(typed.data, typed_expected, typed.length));
  shell_netstring_buffer_free(&typed);
  const shell_process_limits_t small = {.max_string_bytes = 4,
                                        .max_total_bytes = 4};
  CHECK(shell_build_anomaly_netseqs_buffer(source, sizeof(source) - 1, &small,
                                           &raw, &typed, &count) ==
        SHELL_PROCESS_EOUTPUT_LIMIT);
  CHECK(!count && !raw.data && !typed.data);
}

static void check_loop_recovery_and_workspace(void) {
  static const char outer[] =
      "for i in a b c d; do for j in a b c d e f g h i j k l m n o p; do ";
  static const char inner[] = "for k in x; do ";
  static const char tail[] = " done;";
  char source[1024];
  char *cursor = source;
  memcpy(cursor, outer, sizeof(outer) - 1);
  cursor += sizeof(outer) - 1;
  for (size_t i = 0; i < 30; ++i) {
    memcpy(cursor, inner, sizeof(inner) - 1);
    cursor += sizeof(inner) - 1;
  }
  char *body = cursor;
  memcpy(cursor, "echo ok;", 8);
  cursor += 8;
  for (size_t i = 0; i < 32; ++i) {
    memcpy(cursor, tail, sizeof(tail) - 1);
    cursor += sizeof(tail) - 1;
  }
  size_t length = (size_t)(cursor - source);
  shell_limits_t strict = SHELL_LIMITS_DEFAULT;
  strict.strict_mode = true;
  shell_parse_result_t fast;
  CHECK(shell_parse_fast(source, length, &strict, &fast) == SHELL_ETRUNC &&
        fast.count == SHELL_MAX_SUBCOMMANDS);
  shell_dep_limits_t limits;
  bool storage = shellsplit_test_dep_limits(NULL, &limits);
  CHECK(storage);
  if (storage) {
    shell_dep_graph_t graph;
    shell_dep_error_t status = shell_dep_graph_parse_with_fast(
        source, length, "/tmp", &limits, &fast, &graph);
    CHECK(status == SHELL_DEP_OK);
    if (status == SHELL_DEP_OK) {
      CHECK(shell_dep_graph_validate(&graph).valid);
      uint32_t stages = 0;
      for (uint32_t i = 0; i < graph.node_count; ++i)
        if (graph.nodes[i].type == SHELL_NODE_CMD)
          CHECK(graph.nodes[i].execution_ordinal == ++stages);
      CHECK(stages == 64);
    }

    memcpy(body, "echo $n;", 8);
    CHECK(shell_parse_fast(source, length, &strict, &fast) == SHELL_ETRUNC &&
          fast.count == SHELL_MAX_SUBCOMMANDS);
    CHECK(shell_dep_graph_parse(source, length, "/tmp", &limits, &graph) ==
          SHELL_DEP_EPARSE);
    CHECK(shell_dep_graph_parse_with_fast(source, length, "/tmp", &limits,
                                          &fast, &graph) == SHELL_DEP_EPARSE);
    CHECK(!graph.node_count && !graph.edge_count &&
          graph.status == SHELL_DEP_STATUS_ERROR);
  }

#define DENSE_LOOP_BODY                                                        \
  "for value in 0123456789abcdef0123456789abcdef; do "                         \
  "for i in a b c d; do for j in a b c d e f g h i j k l m n o p; "            \
  "do echo"
#define FOUR_ARGS " \"$value\" \"$value\" \"$value\" \"$value\""
#define FOUR_AFFIXED_ARGS " \"$value z\" \"z $value\" \"$value z\" \"z $value\""
  static const char *const dense[] = {
      DENSE_LOOP_BODY FOUR_ARGS FOUR_ARGS FOUR_ARGS FOUR_ARGS
      "; done; done; done",
      DENSE_LOOP_BODY FOUR_AFFIXED_ARGS FOUR_AFFIXED_ARGS
          FOUR_AFFIXED_ARGS FOUR_AFFIXED_ARGS "; done; done; done"};
#undef DENSE_LOOP_BODY
#undef FOUR_ARGS
#undef FOUR_AFFIXED_ARGS
  for (size_t i = 0; i < sizeof(dense) / sizeof(*dense); ++i) {
    shell_netstring_buffer_t raw = {0}, typed = {0};
    size_t count = 0;
    CHECK(shell_build_anomaly_netseqs_buffer(dense[i], strlen(dense[i]), NULL,
                                             &raw, &typed,
                                             &count) == SHELL_PROCESS_OK);
    CHECK(count == 64 && raw.length == 64 * 7 && typed.length > raw.length);
    shell_netstring_buffer_free(&raw);
    shell_netstring_buffer_free(&typed);
  }
}

static void check_nested_for_graph(void) {
#define SIXTEEN_STAGE_LOOP                                                     \
  "for i in a b c d e f g h i j k l m n o p; do echo \"$i\"; done\n"
  static const char sequential[] = SIXTEEN_STAGE_LOOP SIXTEEN_STAGE_LOOP
      SIXTEEN_STAGE_LOOP SIXTEEN_STAGE_LOOP;
  static const char sequential_over[] = SIXTEEN_STAGE_LOOP SIXTEEN_STAGE_LOOP
      SIXTEEN_STAGE_LOOP SIXTEEN_STAGE_LOOP "for i in a; do echo \"$i\"; done";
#undef SIXTEEN_STAGE_LOOP
  static const char at_limit[] =
      "for i in a b c d; do for j in a b c d e f g h; do echo \"$i\"; done; "
      "for k in a b c d e f g h; do echo \"$k\"; done; done";
  static const char over_limit[] =
      "for i in a b c d; do for j in a b c d e f g h; do echo \"$i\"; done; "
      "for k in a b c d e f g h; do echo \"$k\"; done; echo after; done";
  static const char graph_source[] =
      "for i in /tmp/a /tmp/b; do for j in x; do for k in -u; do "
      "cat \"$i\" | sort \"$k\"; done; done; done";
  static const struct {
    const char *source;
    shell_dep_error_t status;
    size_t commands, pipes;
  } cases[] = {
      {sequential, SHELL_DEP_OK, 64, 0},
      {sequential_over, SHELL_DEP_EUNMODELED, 0, 0},
      {at_limit, SHELL_DEP_OK, 64, 0},
      {over_limit, SHELL_DEP_EUNMODELED, 0, 0},
      {graph_source, SHELL_DEP_OK, 4, 2},
      {"for i in a; do for j in x; do echo \"$j\"; done >output; done",
       SHELL_DEP_EUNMODELED, 0, 0},
      {"for i in a; do for j in x; do echo \"$j\"; done && echo after; done",
       SHELL_DEP_EUNMODELED, 0, 0},
  };
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    const char *source = cases[i].source;
    graph.node_count = graph.edge_count = UINT32_MAX;
    shell_dep_error_t status =
        shell_dep_graph_parse(source, strlen(source), "/tmp", NULL, &graph);
    CHECK(status == cases[i].status);
    if (status != SHELL_DEP_OK) {
      CHECK(!graph.node_count && !graph.edge_count);
      continue;
    }
    CHECK(shell_dep_graph_validate(&graph).valid);
    size_t commands = 0, pipes = 0, sequence = 0, paths = 0;
    for (uint32_t j = 0; j < graph.node_count; ++j) {
      const shell_dep_node_t *node = &graph.nodes[j];
      CHECK(node->type != SHELL_NODE_GROUP);
      commands += node->type == SHELL_NODE_CMD;
      if (node->type == SHELL_NODE_DOC &&
          (node->doc.flags & SHELL_DEP_DOC_FLAG_RESOLVED_PATH)) {
        const char *expected = paths == 0 ? "/tmp/a" : "/tmp/b";
        CHECK(node->doc.value_len == strlen(expected) &&
              memcmp(node->doc.value, expected, node->doc.value_len) == 0);
        paths++;
      }
    }
    for (uint32_t j = 0; j < graph.edge_count; ++j) {
      pipes += graph.edges[j].type == SHELL_EDGE_PIPE;
      sequence += graph.edges[j].type == SHELL_EDGE_SEQ;
      CHECK(graph.edges[j].type != SHELL_EDGE_GROUP);
    }
    CHECK(commands == cases[i].commands && pipes == cases[i].pipes);
    CHECK(sequence + pipes + 1 == commands);
    CHECK(paths == cases[i].pipes);
  }
}

static void check_guarded_loop_graph(void) {
#define MIXED_LOOP_AT_LIMIT                                                    \
  "for f in a b c d e f g h i j k l m n o p; do "                              \
  "while true; do echo \"$f\"; echo \"$f\"; break; done; done"
  static const struct {
    const char *source;
    shell_dep_error_t status;
    size_t commands;
  } cases[] = {
      {"while false; do echo skipped; done", SHELL_DEP_OK, 1},
      {"until true; do echo skipped; done", SHELL_DEP_OK, 1},
      {"while true; do echo reached; break; done", SHELL_DEP_OK, 3},
      {"while true; do break; done", SHELL_DEP_OK, 2},
      {"until false\ndo echo reached\nbreak\ndone", SHELL_DEP_OK, 3},
      {"while true; do for f in a b; do echo \"$f\"; done; break; done",
       SHELL_DEP_OK, 4},
      {"while false; do while true; do echo skipped; done; done; "
       "until true; do echo skipped; done",
       SHELL_DEP_OK, 2},
      {MIXED_LOOP_AT_LIMIT, SHELL_DEP_OK, 64},
      {MIXED_LOOP_AT_LIMIT "; until true; do echo skipped; done",
       SHELL_DEP_EUNMODELED, 0},
      {"while true; do echo forever; done", SHELL_DEP_EUNMODELED, 0},
      {"while test -e path; do break; done", SHELL_DEP_EUNMODELED, 0},
      {"until false; do echo x | break; done", SHELL_DEP_EUNMODELED, 0},
      {"while true; do break 2; done", SHELL_DEP_EUNMODELED, 0},
  };
#undef MIXED_LOOP_AT_LIMIT
  shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    const char *source = cases[i].source;
    graph.node_count = graph.edge_count = UINT32_MAX;
    shell_dep_error_t status =
        shell_dep_graph_parse(source, strlen(source), "/tmp", NULL, &graph);
    if (status != cases[i].status)
      fprintf(stderr, "%s: %s\n", source, shell_dep_error_string(status));
    CHECK(status == cases[i].status);
    if (status != SHELL_DEP_OK) {
      CHECK(!graph.node_count && !graph.edge_count);
      continue;
    }
    CHECK(shell_dep_graph_validate(&graph).valid);
    size_t commands = 0, sequence = 0;
    for (uint32_t j = 0; j < graph.node_count; ++j) {
      CHECK(graph.nodes[j].type != SHELL_NODE_GROUP);
      commands += graph.nodes[j].type == SHELL_NODE_CMD;
    }
    for (uint32_t j = 0; j < graph.edge_count; ++j)
      sequence += graph.edges[j].type == SHELL_EDGE_SEQ;
    CHECK(commands == cases[i].commands && sequence + 1 == commands);
  }
  static const char *const unsupported[] = {
      "while true; do break & done",
      "while true; do false && break; done",
      "while true; do break; done >output",
      "while true; do break; done | cat",
      "while false; do echo no && ; done",
  };
  for (size_t i = 0; i < sizeof(unsupported) / sizeof(*unsupported); ++i) {
    const char *source = unsupported[i];
    CHECK(shell_dep_graph_parse(source, strlen(source), "/tmp", NULL, &graph) !=
          SHELL_DEP_OK);
    CHECK(!graph.node_count && !graph.edge_count);
  }

  static const char *const invalid[] = {
      "while false; do ( ); done",
      "while false; do time (); done",
      "while false; do time -p (); done",
      "while false; do time -- (); done",
      "until true; do (\n); done",
      "while false; do if true; then ( ); fi; done",
  };
  const shell_limits_t strict = {.max_subcommands = SHELL_MAX_SUBCOMMANDS,
                                 .strict_mode = true};
  for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
    const char *source = invalid[i];
    shell_parse_result_t fast;
    CHECK(shell_parse_fast(source, strlen(source), &strict, &fast) ==
          SHELL_EPARSE);
    CHECK(shell_dep_graph_parse(source, strlen(source), "/tmp", NULL, &graph) ==
          SHELL_DEP_EPARSE);
    CHECK(!graph.node_count && !graph.edge_count && !graph.scalar_assignments);
  }
  static const char function[] = "while false; do helper() { :; }; done";
  shell_parse_result_t fast;
  CHECK(shell_parse_fast(function, sizeof(function) - 1, &strict, &fast) ==
        SHELL_OK);
}

static void check_loop_scalar_assignments(void) {
  static const char source[] =
      "while false; do for SAMPLE in skipped; do :; done; done; "
      "for SAMPLE in one two; do /usr/bin/printenv SAMPLE; "
      "for SAMPLE in inner; do /usr/bin/printenv SAMPLE; done; "
      "/usr/bin/printenv SAMPLE; done; "
      "for OTHER in ''; do /usr/bin/printenv SAMPLE; done";
  static const struct {
    const char *name, *value;
    uint32_t ordinal, variable;
  } expected[] = {{"SAMPLE", "one", 2, 0},
                  {"SAMPLE", "inner", 3, 0},
                  {"SAMPLE", "two", 5, 0},
                  {"SAMPLE", "inner", 6, 0},
                  {"OTHER", "", 8, 1}};
  shell_dep_graph_t graph;
  shell_dep_error_t status =
      shell_dep_graph_parse(source, sizeof(source) - 1, "/tmp", NULL, &graph);
  CHECK(status == SHELL_DEP_OK);
  if (status != SHELL_DEP_OK)
    return;
  CHECK(shell_dep_graph_validate(&graph).valid);
  CHECK(graph.scalar_assignment_count == sizeof(expected) / sizeof(*expected));
  if (graph.scalar_assignment_count == sizeof(expected) / sizeof(*expected)) {
    for (uint32_t i = 0; i < graph.scalar_assignment_count; ++i) {
      const shell_dep_scalar_assignment_t *assignment =
          &graph.scalar_assignments[i];
      CHECK(assignment->before_ordinal == expected[i].ordinal);
      CHECK(assignment->variable_index == expected[i].variable);
      CHECK(assignment->name_len == strlen(expected[i].name) &&
            !memcmp(assignment->name, expected[i].name, assignment->name_len));
      CHECK(
          assignment->value_len == strlen(expected[i].value) &&
          !memcmp(assignment->value, expected[i].value, assignment->value_len));
    }
  }
  CHECK(shell_dep_graph_parse(":", 1, "/tmp", NULL, &graph) == SHELL_DEP_OK);
  CHECK(!graph.scalar_assignment_count && !graph.scalar_assignments);
}

static void check_for_argument_boundaries(void) {
  static const struct {
    const char *source;
    bool default_ifs;
    shell_dep_error_t expected;
  } cases[] = {
      {"for f in 'a b'; do echo \"prefix ${f} suffix\"; done", false,
       SHELL_DEP_OK},
      {"for f in ''; do echo \"$f\"; done", false, SHELL_DEP_OK},
      {"for f in 'a b'; do echo $f; done", true, SHELL_DEP_EPARSE},
      {"for f in '*'; do echo $f; done", true, SHELL_DEP_EPARSE},
      {"for f in a; do echo \"${f:-other}\"; done", true, SHELL_DEP_OK},
      {"for f in a; do echo \"$f$g\"; done", true, SHELL_DEP_EPARSE},
      {"for f in a; do f=b; echo \"$f\"; done", true, SHELL_DEP_EUNMODELED},
      {"for f in a; do read f; echo \"$f\"; done", true, SHELL_DEP_EUNMODELED},
      {"for f in a; do echo \"$f\" >out; done", true, SHELL_DEP_EUNMODELED},
      {"for _ in a; do echo \"$_\"; done", true, SHELL_DEP_EPARSE},
  };
  unsigned char scratch[8192];
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    shell_source_operation_begin(source, length);
    shell_source_workspace_scope_t workspace;
    shell_source_workspace_begin(&workspace, source, length, scratch,
                                 sizeof(scratch));
    shell_loop_span_t span;
    size_t count;
    shell_error_t parsed =
        shell_tokenizer_loop_spans(source, length, &span, 1, &count);
    CHECK(parsed == SHELL_OK && count == 1);
    if (parsed == SHELL_OK && count == 1) {
      shell_dep_for_plan_t plan;
      shell_dep_error_t prepared = shell_dep_for_prepare(source, &span, &plan);
      CHECK(prepared == SHELL_DEP_OK);
      if (prepared == SHELL_DEP_OK) {
        shell_dep_for_arguments_t arguments;
        shell_dep_error_t status = shell_dep_for_prepare_arguments(
            source, &plan, 0, cases[i].default_ifs, &arguments);
        CHECK(status == cases[i].expected);
        if (status == SHELL_DEP_OK) {
          CHECK(arguments.view.count == 1 && arguments.resolver.expand != NULL);
          if (plan.bindings[0].word.first_length == 0 &&
              arguments.resolver.expand) {
            const char *word = strstr(source, "\"$f\"");
            shell_dep_expand_request_t request = {
                .word = word,
                .word_length = 4,
                .purpose = SHELL_EXPAND_WORD_ARGUMENT,
                .eligible = true};
            const shell_dep_word_value_t *value =
                arguments.resolver.expand(&request, arguments.resolver.context);
            CHECK(value && value->resolved && value->count == 1 &&
                  value->first_length == 0 && value->length == 3 &&
                  memcmp(value->netargv, "0:,", 3) == 0);
          }
        } else {
          CHECK(arguments.view.count == 0 && arguments.resolver.expand == NULL);
        }
      }
    }
    shell_source_workspace_end(&workspace);
    shell_source_operation_end();
  }
}

/* Repeated bare references to a prepared immutable binding need not scan its
 * complete value. Restrict the work budget only after preparation, so it
 * measures argument reuse rather than decoding the source list. */
static void check_for_binding_reuse_work(void) {
  static char source[32768];
  static unsigned char scratch[262144];
  size_t end = sizeof("for x in ") - 1;
  memcpy(source, "for x in ", end);
  memset(source + end, 'a', 16384);
  end += 16384;
  const char body[] = "; do echo $x $x $x $x; done";
  memcpy(source + end, body, sizeof(body));
  end += sizeof(body) - 1;
  shell_source_operation_begin(source, end);
  shell_source_workspace_scope_t workspace;
  shell_source_workspace_begin(&workspace, source, end, scratch,
                               sizeof(scratch));
  shell_loop_span_t span;
  size_t count;
  shell_dep_for_plan_t plan;
  bool prepared =
      shell_tokenizer_loop_spans(source, end, &span, 1, &count) == SHELL_OK &&
      count == 1 && shell_dep_for_prepare(source, &span, &plan) == SHELL_DEP_OK;
  CHECK(prepared);
  if (prepared) {
    shell_source_work_limit(4096);
    shell_dep_for_arguments_t arguments;
    CHECK(shell_dep_for_prepare_arguments(source, &plan, 0, true, &arguments) ==
          SHELL_DEP_OK);
    CHECK(!shell_source_work_exhausted());
  }
  shell_source_workspace_end(&workspace);
  shell_source_operation_end();
}

/* Loop admission must distinguish unsupported shell-state changes and
 * capacity exhaustion, and publish neither an IR nor a partial graph. */
static void check_loop_admission_effects_and_capacity(void) {
  static const char *const unsupported[] = {
      "for HISTFILESIZE in 1; do :; done",
      "for EXECIGNORE in /bin/cat; do cat; done",
      "for BASH_ARGV0 in changed; do :; done",
  };
  shell_dep_limits_t limits;
  CHECK(shellsplit_test_dep_limits(NULL, &limits));
  shell_dep_graph_t graph;
  shell_analysis_ir_t ir;
  for (size_t i = 0; i < sizeof(unsupported) / sizeof(*unsupported); ++i) {
    const char *source = unsupported[i];
    CHECK(shell_dep_graph_parse_with_fast_resolver(
              source, strlen(source), "/tmp", &limits, NULL, &graph, NULL, NULL,
              &ir) == SHELL_DEP_EPARSE);
    CHECK(!graph.node_count && !graph.edge_count && !ir.count &&
          !graph.scalar_assignment_count && !graph.scalar_assignments);
  }
  /* An unreachable special assignment has no shell-side effect. */
  const char dead[] = "while false; do for HISTFILESIZE in 1; do :; done; done";
  CHECK(shell_dep_graph_parse(dead, sizeof(dead) - 1, "/tmp", &limits,
                              &graph) == SHELL_DEP_OK);
  CHECK(!graph.scalar_assignment_count &&
        shell_dep_graph_validate(&graph).valid);

  char source[256] = "for i in a; do echo";
  size_t end = strlen(source);
  for (size_t n = 1; n < SHELL_DEP_MAX_TOKENS; ++n) {
    memcpy(source + end, " a", 2);
    end += 2;
  }
  memcpy(source + end, "; done", 7);
  CHECK(shell_dep_graph_parse_with_fast_resolver(source, end + 6, "/tmp",
                                                 &limits, NULL, &graph, NULL,
                                                 NULL, &ir) == SHELL_DEP_OK);
  CHECK(ir.count == 1 && shell_dep_graph_validate(&graph).valid);
  memcpy(source + end, " a; done", 9);
  CHECK(shell_dep_graph_parse_with_fast_resolver(
            source, end + 8, "/tmp", &limits, NULL, &graph, NULL, NULL, &ir) ==
        SHELL_DEP_ETRUNC);
  CHECK(graph.status == SHELL_DEP_STATUS_TRUNCATED && !graph.node_count &&
        !graph.edge_count && !ir.count && !graph.scalar_assignments);
  shell_netstring_buffer_t raw = {0}, typed = {0};
  size_t count = 0;
  CHECK(shell_build_anomaly_netseqs_buffer(source, end + 8, NULL, &raw, &typed,
                                           &count) ==
        SHELL_PROCESS_EOUTPUT_LIMIT);
  CHECK(!count && !raw.data && !typed.data);
  shell_netstring_buffer_free(&raw);
  shell_netstring_buffer_free(&typed);
}

/* Distinct affixes defeat the value cache's deduplication: the long binding
 * must be retained for each argument. The allocating anomaly adapter must
 * grow its ordinary source arena rather than lose an admissible script. */
static void check_loop_anomaly_amplified_values(void) {
  enum { stages = 24, payload = 20000 };
  char source[payload + stages * 1024 + 100];
  char *cursor = source;
  cursor += sprintf(cursor, "for v in '");
  memset(cursor, 'a', payload);
  cursor += payload;
  cursor += sprintf(cursor, "'; do ");
  for (unsigned c = 0; c < stages; ++c) {
    cursor += sprintf(cursor, "echo");
    for (unsigned a = 0; a < SHELL_DEP_MAX_TOKENS - 1; ++a)
      cursor += sprintf(cursor, " \"p%u_%u$v\"", c, a);
    cursor += sprintf(cursor, "; ");
  }
  cursor += sprintf(cursor, "done");
  size_t length = (size_t)(cursor - source);
  shell_dep_limits_t limits;
  CHECK(shellsplit_test_dep_limits(NULL, &limits));
  shell_dep_graph_t graph;
  size_t graph_size, source_size;
  CHECK(shell_dep_workspace_size(&limits, &graph_size));
  CHECK(shell_source_workspace_size(length, &source_size));
  shell_dep_limits_t small = limits;
  small.workspace_size = graph_size + source_size;
  CHECK(shell_dep_graph_parse(source, length, "/tmp", &small, &graph) ==
        SHELL_DEP_EWORKSPACE);
  CHECK(!graph.node_count && !graph.edge_count && !graph.scalar_assignments);
  CHECK(shell_dep_graph_parse(source, length, "/tmp", &limits, &graph) ==
        SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);

  shell_netstring_buffer_t raw = {0}, typed = {0};
  size_t count = 0;
  CHECK(shell_build_anomaly_netseqs_buffer(source, length, NULL, &raw, &typed,
                                           &count) == SHELL_PROCESS_OK);
  CHECK(count == stages && raw.length == stages * 7 &&
        typed.length == stages * 294);
  if (count == stages && raw.length == stages * 7 &&
      typed.length == stages * 294) {
    for (unsigned c = 0; c < stages; ++c) {
      CHECK(!memcmp(raw.data + c * 7, "4:echo,", 7));
      const unsigned char *record = typed.data + c * 294;
      CHECK(!memcmp(record, "289:4:echo,", 11));
      for (unsigned a = 0; a < SHELL_DEP_MAX_TOKENS - 1; ++a)
        CHECK(!memcmp(record + 11 + a * 6, "3:STR,", 6));
      CHECK(record[293] == ',');
    }
  }
  shell_netstring_buffer_free(&raw);
  shell_netstring_buffer_free(&typed);
}

static void check_sair_compound_spans(void) {
  static const char source[] =
      "for i in a; do if false; then for x in b; do :; done; "
      "else if true; then :; fi; fi; :; done";
  shell_loop_span_t spans[4];
  size_t count = 0;
  bool heredoc = true;
  CHECK(shell_tokenizer_analysis_spans(source, sizeof(source) - 1, spans, 4,
                                       &count, &heredoc, false) == SHELL_OK);
  CHECK(count == 4 && !heredoc);
  if (count == 4) {
    CHECK(spans[0].kind == SHELL_LOOP_FOR_LIST);
    CHECK(spans[1].kind == SHELL_LOOP_IF && !spans[1].has_elif);
    CHECK(spans[1].guard_start == (size_t)(strstr(source, " false") - source));
    CHECK(spans[1].guard_end == (size_t)(strstr(source, "then") - source));
    CHECK(spans[1].body_end == (size_t)(strstr(source, "else") - source));
    CHECK(spans[1].else_start == spans[1].body_end + 4);
    CHECK(spans[1].else_end == (size_t)(strstr(source, "fi; fi") - source) + 4);
    CHECK(spans[2].kind == SHELL_LOOP_FOR_LIST);
    CHECK(spans[3].kind == SHELL_LOOP_IF && !spans[3].else_start);
  }
  CHECK(shell_tokenizer_analysis_spans(source, sizeof(source) - 1, spans, 3,
                                       &count, &heredoc,
                                       false) == SHELL_ETRUNC);
  CHECK(!count && !heredoc);
  CHECK(shell_tokenizer_loop_spans(source, sizeof(source) - 1, spans, 4,
                                   &count) == SHELL_OK);
  CHECK(count == 2);

  shell_dep_limits_t limits;
  if (!shellsplit_test_dep_limits(NULL, &limits)) {
    CHECK(false);
    return;
  }
  shell_dep_graph_t graph;
  shell_analysis_ir_t ir;
  CHECK(shell_dep_graph_parse_with_fast_resolver(
            source, sizeof(source) - 1, "/tmp", &limits, NULL, &graph, NULL,
            NULL, &ir) == SHELL_DEP_OK);
  CHECK(ir.count == 4 && graph.scalar_assignment_count == 1 &&
        shell_dep_graph_validate(&graph).valid);
  static const char document[] =
      "for i in a; do if false; then cat <<EOF; fi;\n"
      "cat document\nEOF\ncat reached; done";
  CHECK(shell_dep_graph_parse_with_fast_resolver(
            document, sizeof(document) - 1, "/tmp", &limits, NULL, &graph, NULL,
            NULL, &ir) == SHELL_DEP_EUNMODELED);
  CHECK(!ir.count && !graph.node_count && !graph.edge_count);
}

static void check_sair_continue_cut(void) {
  static const char source[] =
      "for i in a; do if false; then continue; fi; "
      "for x in b; do :; done; echo continue; continue; :; done";
  shell_loop_span_t spans[3];
  size_t count = 0;
  bool heredoc;
  CHECK(shell_tokenizer_analysis_spans(source, sizeof(source) - 1, spans, 3,
                                       &count, &heredoc, false) == SHELL_OK);
  CHECK(count == 3 && !heredoc);
  if (count == 3) {
    CHECK(spans[0].continue_end ==
          (size_t)(strstr(source, "continue; :; done") - source) + 8);
    CHECK(!spans[2].continue_end);
  }
  CHECK(shell_tokenizer_loop_spans(source, sizeof(source) - 1, spans, 3,
                                   &count) == SHELL_OK);
  CHECK(count == 2 && !spans[0].continue_end);
}

/* Compare the occurrence-local values and the actual graph/anomaly projection
 * with a hand-enumerated sequence of reached stages. Never execute the input.
 */
static void check_sair_increment_projection(void) {
  static const char source[] =
      "for base in src tests; do if false; then for never in bad; do "
      "cat never; done; else for stem in main util; do cat \"$base/$stem.c\"; "
      "done; fi; continue; cat unreachable; done";
  static const char *const paths[] = {"src/main.c", "src/util.c",
                                      "tests/main.c", "tests/util.c"};
  static const char raw_expected[] =
      "5:false,3:cat,3:cat,8:continue,5:false,3:cat,3:cat,8:continue,";
  static const char projection[] =
      "false; cat src/main.c; cat src/util.c; continue; "
      "false; cat tests/main.c; cat tests/util.c; continue";
  shell_dep_limits_t limits;
  if (!shellsplit_test_dep_limits(NULL, &limits)) {
    CHECK(false);
    return;
  }
  shell_parse_result_t fast;
  const shell_limits_t strict = {.max_subcommands = SHELL_MAX_SUBCOMMANDS,
                                 .strict_mode = true};
  CHECK(shell_parse_fast(source, sizeof(source) - 1, &strict, &fast) ==
        SHELL_OK);
  shell_dep_graph_t graph;
  shell_analysis_ir_t ir;
  shell_dep_error_t status = shell_dep_graph_parse_with_fast_resolver(
      source, sizeof(source) - 1, "/tmp", &limits, &fast, &graph, NULL, NULL,
      &ir);
  CHECK(status == SHELL_DEP_OK);
  if (status != SHELL_DEP_OK)
    return;
  CHECK(ir.count == 8 && graph.scalar_assignment_count == 6);
  CHECK(shell_dep_graph_validate(&graph).valid);
  size_t commands = 0, args = 0, files = 0, seq = 0;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    const shell_dep_node_t *node = &graph.nodes[i];
    if (node->type != SHELL_NODE_CMD)
      continue;
    commands++;
    if (!node->execution_ordinal || node->execution_ordinal > ir.count) {
      CHECK(false);
      continue;
    }
    const shell_analysis_segment_t *segment =
        &ir.segments[node->execution_ordinal - 1];
    CHECK(node->cmd.tokens[0] >= segment->source &&
          node->cmd.tokens[0] < segment->source + segment->length);
    if (node->cmd.token_count == 2) {
      const shell_dep_word_value_t *value = shell_analysis_argument_lookup(
          &segment->arguments, node->cmd.tokens[1]);
      CHECK(value && args < 4);
      if (value && args < 4) {
        CHECK(value->resolved && value->dynamic && value->count == 1);
        CHECK(value->first_length == strlen(paths[args]) &&
              !memcmp(value->first, paths[args], value->first_length));
      }
      args++;
    }
  }
  for (uint32_t i = 0; i < graph.edge_count; ++i) {
    const shell_dep_edge_t *edge = &graph.edges[i];
    const shell_dep_node_t *from = &graph.nodes[edge->from];
    const shell_dep_node_t *to = &graph.nodes[edge->to];
    seq += edge->type == SHELL_EDGE_SEQ;
    if (edge->type == SHELL_EDGE_ARG && from->type == SHELL_NODE_CMD &&
        to->type == SHELL_NODE_DOC &&
        (to->doc.flags & SHELL_DEP_DOC_FLAG_RESOLVED_PATH)) {
      CHECK(files < 4);
      if (files < 4)
        CHECK(to->doc.value_len == strlen(paths[files]) &&
              !memcmp(to->doc.value, paths[files], to->doc.value_len));
      CHECK(from->execution_ordinal == to->execution_ordinal);
      files++;
    }
  }
  CHECK(commands == 8 && args == 4 && files == 4 && seq == 7);
  for (uint32_t i = 0; i < graph.scalar_assignment_count; ++i) {
    const shell_dep_scalar_assignment_t *assignment =
        &graph.scalar_assignments[i];
    CHECK(assignment->name_len == 4 && (!memcmp(assignment->name, "base", 4) ||
                                        !memcmp(assignment->name, "stem", 4)));
  }
  shell_netstring_buffer_t raw = {0}, typed = {0}, direct = {0}, types = {0};
  size_t count = 0, direct_count = 0;
  shell_source_operation_begin(source, sizeof(source) - 1);
  CHECK(shell_build_anomaly_netseqs_from_ir(&ir, NULL, NULL, &raw, &typed,
                                            &count) == SHELL_PROCESS_OK);
  shell_source_operation_end();
  CHECK(count == 8 && raw.length == sizeof(raw_expected) - 1 &&
        !memcmp(raw.data, raw_expected, raw.length));
  CHECK(shell_build_anomaly_netseqs_buffer(source, sizeof(source) - 1, NULL,
                                           &direct, &types,
                                           &direct_count) == SHELL_PROCESS_OK);
  CHECK(count == 8 && count == direct_count && raw.data && direct.data &&
        typed.data && types.data && raw.length == direct.length &&
        typed.length == types.length &&
        !memcmp(raw.data, direct.data, raw.length) &&
        !memcmp(typed.data, types.data, typed.length));
  shell_netstring_buffer_free(&direct);
  shell_netstring_buffer_free(&types);
  CHECK(shell_build_anomaly_netseqs_buffer(projection, sizeof(projection) - 1,
                                           NULL, &direct, &types,
                                           &direct_count) == SHELL_PROCESS_OK);
  CHECK(count == 8 && count == direct_count && raw.data && direct.data &&
        typed.data && types.data && raw.length == direct.length &&
        typed.length == types.length &&
        !memcmp(raw.data, direct.data, raw.length) &&
        !memcmp(typed.data, types.data, typed.length));
  shell_netstring_buffer_free(&raw);
  shell_netstring_buffer_free(&typed);
  shell_netstring_buffer_free(&direct);
  shell_netstring_buffer_free(&types);

  limits.max_nodes = 1;
  CHECK(shell_dep_graph_parse_with_fast_resolver(
            source, sizeof(source) - 1, "/tmp", &limits, &fast, &graph, NULL,
            NULL, &ir) == SHELL_DEP_ETRUNC);
  CHECK(!graph.node_count && !graph.edge_count && !graph.scalar_assignments &&
        !ir.count);
}

static void check_sair_composed_values(void) {
  static const char source[] =
      "for a in '' 'a b' '$literal'; do for b in '*' z; do "
      "echo \"pre:${a}\\$-${b}${a}:post\"; done; done";
  static const char *const expected[] = {"pre:$-*:post",
                                         "pre:$-z:post",
                                         "pre:a b$-*a b:post",
                                         "pre:a b$-za b:post",
                                         "pre:$literal$-*$literal:post",
                                         "pre:$literal$-z$literal:post"};
  shell_dep_limits_t limits;
  if (!shellsplit_test_dep_limits(NULL, &limits)) {
    CHECK(false);
    return;
  }
  shell_dep_graph_t graph;
  shell_analysis_ir_t ir;
  CHECK(shell_dep_graph_parse_with_fast_resolver(
            source, sizeof(source) - 1, "/tmp", &limits, NULL, &graph, NULL,
            NULL, &ir) == SHELL_DEP_OK);
  CHECK(ir.count == 6 && shell_dep_graph_validate(&graph).valid);
  const char *word = strstr(source, "\"pre:");
  for (size_t i = 0; i < ir.count && i < 6; ++i) {
    const shell_dep_word_value_t *value =
        shell_analysis_argument_lookup(&ir.segments[i].arguments, word);
    CHECK(value && value->count == 1);
    if (value)
      CHECK(value->first_length == strlen(expected[i]) &&
            !memcmp(value->first, expected[i], value->first_length));
  }
  /* A cache hit must not depend on unrelated changing variables. */
  static const char repeated[] =
      "for a in X; do for unused in 1 2; do echo \"${a}${a}\"; done; done";
  CHECK(shell_dep_graph_parse_with_fast_resolver(
            repeated, sizeof(repeated) - 1, "/tmp", &limits, NULL, &graph, NULL,
            NULL, &ir) == SHELL_DEP_OK);
  CHECK(ir.count == 2);
  if (ir.count == 2) {
    word = strstr(repeated, "\"${a}");
    const shell_dep_word_value_t *a =
        shell_analysis_argument_lookup(&ir.segments[0].arguments, word);
    const shell_dep_word_value_t *b =
        shell_analysis_argument_lookup(&ir.segments[1].arguments, word);
    CHECK(a && a == b && a->first_length == 2 && !memcmp(a->first, "XX", 2));
  }
  char bound[256] = "for i in a; do echo \"";
  size_t end = strlen(bound);
  for (size_t i = 0; i < 16; ++i) {
    memcpy(bound + end, "${i}", 4);
    end += 4;
  }
  memcpy(bound + end, "\"; done", 8);
  CHECK(shell_dep_graph_parse(bound, end + 7, "/tmp", &limits, &graph) ==
        SHELL_DEP_OK);
  memcpy(bound + end, "${i}\"; done", 12);
  CHECK(shell_dep_graph_parse(bound, end + 11, "/tmp", &limits, &graph) ==
        SHELL_DEP_EUNMODELED);
  CHECK(!graph.node_count && !graph.edge_count && !graph.scalar_assignments);
}

static void check_sair_control_boundaries(void) {
  static const struct {
    const char *source;
    size_t commands, assignments;
  } ok[] = {
      {"for i in a b; do if true; then break; fi; cat no; done", 2, 1},
      {"for i in a b; do if false; then break; else continue; fi; cat no; done",
       4, 2},
      {"while true; do if false; then :; elif :; then break; fi; cat no; done",
       4, 0},
      {"until false; do if true; then break; fi; cat no; done", 3, 0},
      {"for i in a; do if true extra; then :; fi; done", 2, 1},
      {"for i in a; do if \"tr\"ue \"p/$i\"; then cat \"p/\"$i; fi; done", 2,
       1},
      {"for i in a; do echo \"$i\"\"$i\"; done", 1, 1},
      {"for i in a; do :; done; echo after", 2, 1},
      {"for i in a; do :; done; echo middle; for j in b; do :; done", 3, 2},
      {"for i in; do cat never; done; cat reached", 1, 0},
      {"for i in a b; do echo break; cat reached; done", 4, 2},
      {"for i in a b; do cat reached; break; cat never; done", 2, 1},
      {"for i in a; do if false; then cat never; elif :; then cat reached; "
       "else cat never; fi; done",
       3, 1},
      {"for i in a b; do cat p/${i}/${i}.c; done", 2, 2},
      {"for i in a b; do echo \"$i\"; continue; cat no; done", 4, 2},
      {"for i in a; do continue; for z in b; do cat no; done; done", 1, 1},
      {"for i in a; do continue; { cat no; }; done", 1, 1},
      {"for i in a; do continue # comment\n cat no; done", 1, 1},
      {"for i in a; do conti\\\nnue; cat no; done", 1, 1},
      {"for i in a; do if false; then cat no; fi; cat yes; done", 2, 1},
      {"for i in a; do if true; then if false; then cat no; else cat yes; "
       "fi; else for z in b; do :; done; fi; done",
       3, 1},
      {"for i in a b; do for z in c d; do echo \"$i$z\"; continue; cat no; "
       "done; echo \"$i/$z\"; done",
       10, 6},
      {"for i in a; do if true; then :; fi; done; if false; then :; else :; fi",
       4, 1},
      {"for i in a; do if false; then for PATH in never; do :; done; "
       "else :; fi; done",
       2, 1},
      {"for i in a b c d e f g h i j k l m n o p; do "
       "if true; then :; fi; :; continue; :; done",
       64, 16},
  };
  static const char *const rejected[] = {
      "for i in a; do if test -e path; then :; fi; done",
      "for i in a; do if true $(echo x); then :; fi; done",
      "for i in a; do if true >out; then :; fi; done",
      "for i in a; do if true & then :; fi; done",
      "for i in a; do if false; then :; elif test -e path; then :; fi; done",
      "for i in a; do if true; then :; fi >out; done",
      "for i in a; do if true; then :; fi | cat; done",
      "for i in a; do if false; then :; fi && cat yes; done",
      "for i in a; do if true; then :; fi & cat yes; done",
      "for i in a; do if true; then :; else ( ); fi; done",
      "for i in a; do if true; then continue; fi | cat; done",
      "for i in a; do if true; then break; fi >out; done",
      "for i in a; do if true; then continue; fi && cat no; done",
      "while true; do if true; then continue; fi; break; done",
      "for i in a; do if true; then break; fi; echo && ; done",
      "for i in a; do continue 2; done",
      "for i in a; do continue >out; done",
      "for i in a; do continue & cat yes; done",
      "for i in a; do continue | cat; done",
      "for i in a; do cat | continue; done",
      "for i in a; do false || continue; done",
      "for i in a; do continue && cat yes; done",
      "for i in a; do { continue; } >out; cat yes; done",
      "for i in a; do continue; echo x && ; done",
      "for i in a; do echo \"$i$unknown\"; done",
      "for i in 'a b'; do echo $i$i; done",
      "for i in 'a b'; do echo \"p/\"$i; done",
      "for i in a; do echo \"$i${i:=other}\"; done",
      "for i in a; do echo \"$i$(true)\"; done",
      /* The apparent continue is opaque here-document data, not a transfer. */
      "for i in a; do if false; then cat <<EOF; fi;\ncontinue\nEOF\ncat "
      "reached; done",
      "for i in a; do while false; do cat <<EOF; done;\ncontinue\nEOF\ncat "
      "reached; done",
      "for i in a b c d e f g h i j k l m n o p; do "
      "if true; then :; fi; :; continue; :; done; while false; do :; done",
  };
  shell_dep_graph_t graph;
  shell_dep_limits_t limits;
  if (!shellsplit_test_dep_limits(NULL, &limits)) {
    CHECK(false);
    return;
  }
  shell_analysis_ir_t ir;
  for (size_t i = 0; i < sizeof(ok) / sizeof(*ok); ++i) {
    shell_dep_error_t status = shell_dep_graph_parse(
        ok[i].source, strlen(ok[i].source), "/tmp", &limits, &graph);
    if (status != SHELL_DEP_OK)
      fprintf(stderr, "SAIR accepted case %zu: %s (%s)\n", i, ok[i].source,
              shell_dep_error_string(status));
    CHECK(status == SHELL_DEP_OK);
    if (status != SHELL_DEP_OK)
      continue;
    size_t commands = 0;
    for (uint32_t n = 0; n < graph.node_count; ++n)
      commands += graph.nodes[n].type == SHELL_NODE_CMD;
    CHECK(commands == ok[i].commands &&
          graph.scalar_assignment_count == ok[i].assignments &&
          shell_dep_graph_validate(&graph).valid);
  }
  for (size_t i = 0; i < sizeof(rejected) / sizeof(*rejected); ++i) {
    shell_dep_error_t status = shell_dep_graph_parse_with_fast_resolver(
        rejected[i], strlen(rejected[i]), "/tmp", &limits, NULL, &graph, NULL,
        NULL, &ir);
    if (status == SHELL_DEP_OK)
      fprintf(stderr, "SAIR rejected case %zu accepted: %s\n", i, rejected[i]);
    CHECK(status != SHELL_DEP_OK && !graph.node_count && !graph.edge_count &&
          !graph.scalar_assignments && !ir.count);
  }
  /* A skipped suffix may exhaust the fast lexical range table, but it does
   * not consume the budget for lowered stages. Whole-source features still
   * reach policy. */
  char source[1024] = "for i in a; do continue; ";
  size_t end = strlen(source);
  for (size_t i = 0; i < SHELL_MAX_SUBCOMMANDS + 2; ++i) {
    memcpy(source + end, ":; ", 3);
    end += 3;
  }
  static const char suffix[] = "if false; then :; fi; done";
  memcpy(source + end, suffix, sizeof(suffix));
  end += sizeof(suffix) - 1;
  shell_parse_result_t fast;
  const shell_limits_t strict = {.max_subcommands = SHELL_MAX_SUBCOMMANDS,
                                 .strict_mode = true};
  CHECK(shell_parse_fast(source, end, &strict, &fast) == SHELL_ETRUNC);
  CHECK(shell_dep_graph_parse_with_fast_resolver(source, end, "/tmp", &limits,
                                                 &fast, &graph, NULL, NULL,
                                                 &ir) == SHELL_DEP_OK);
  CHECK(ir.count == 1 && (ir.source_features & SHELL_FEAT_IF) &&
        (ir.source_features & SHELL_FEAT_LOOPS) &&
        shell_dep_graph_validate(&graph).valid);
}

static void check_background_input_open_census(void) {
  static shell_dep_graph_t graph;
  static const char source[] = "worker_fixture <in/a <in/b 3<>in/c >out &";
  for (unsigned i = 0; i < 4; ++i) {
    shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
    limits.capture_input_opens = (i & 1u) != 0;
    limits.capture_output_opens = (i & 2u) != 0;
    CHECK(shell_dep_graph_parse(source, sizeof source - 1, "/tmp", &limits,
                                &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    unsigned owners = 0, reads = 0;
    for (unsigned j = 0; j < graph.node_count; ++j) {
      const shell_dep_node_t *node = &graph.nodes[j];
      if (node->type == SHELL_NODE_CMD && node->cmd.backgrounded) {
        ++owners;
        CHECK(node->cmd.status_background_path_reads ==
              (limits.capture_input_opens ? 4u : 0u));
        CHECK(node->cmd.status_background_path_opens ==
              (limits.capture_output_opens ? 3u : 0u));
      }
    }
    for (unsigned j = 0; j < graph.edge_count; ++j) {
      const shell_dep_edge_t *edge = &graph.edges[j];
      if (edge->type == SHELL_EDGE_FD_OPEN &&
          graph.nodes[edge->from].type == SHELL_NODE_DOC)
        ++reads;
    }
    CHECK(owners == 1);
    if (limits.capture_input_opens)
      CHECK(reads == 3);
  }
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_input_opens = true;
  static const char inline_input[] = "worker_fixture <in/a <<<nothing &";
  CHECK(shell_dep_graph_parse(inline_input, sizeof inline_input - 1, "/tmp",
                              &limits, &graph) == SHELL_DEP_OK);
  unsigned owners = 0;
  for (unsigned j = 0; j < graph.node_count; ++j)
    if (graph.nodes[j].type == SHELL_NODE_CMD &&
        graph.nodes[j].cmd.backgrounded) {
      ++owners;
      CHECK(graph.nodes[j].cmd.status_background_path_reads == 2);
    }
  CHECK(owners == 1 && shell_dep_graph_validate(&graph).valid);
}

#undef CHECK

int main(int argc, char **argv) {
  int status = 0;
  check_background_input_open_census();
  check_for_plan_values();
  check_for_plan_admission();
  check_for_event_order();
  check_for_event_capacity();
  check_for_iteration_arguments();
  check_for_argument_boundaries();
  check_for_binding_reuse_work();
  check_unlowered_document_ordinals();
  check_standalone_for_graph();
  check_nested_for_graph();
  check_guarded_loop_graph();
  check_loop_scalar_assignments();
  check_for_anomaly_stages();
  check_loop_recovery_and_workspace();
  check_loop_admission_effects_and_capacity();
  check_loop_anomaly_amplified_values();
  check_sair_compound_spans();
  check_sair_continue_cut();
  check_sair_increment_projection();
  check_sair_composed_values();
  check_sair_control_boundaries();
  status |= run_flow(argc, argv);
  status |= run_scaling(argc, argv);
  return status != 0;
}
