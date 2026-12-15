/* The traversal stack must be where a public call found it. Every walker
 * pushes its frames on that one stack and rewinds to its own mark on each
 * exit, including exits taken because a frame could not be allocated. A mark
 * left above the caller's means storage is still held after the call: later
 * calls then reuse blocks that something still reads, or a parse silently
 * keeps memory it should have released. The records a walk takes to defer
 * work are held the same way: a call releases all of them before it returns.
 * Storage held inside an operation that a call suspends and isolates from its
 * caller is not visible to these marks; the sanitizer build covers that. */
/* Dependency construction needs a caller-owned workspace; the adapter lends
 * its test storage where the call passes default limits. */
#include "depgraph_test_workspace.h"
#include "shell_abstract.h"
#include "shell_depgraph.h"
#include "shell_expand_internal.h"
#include "shell_processor.h"
#include "shell_processor_internal.h"
#include "shell_semantics_internal.h"
#include "shell_sequence.h"
#include "shell_source.h"
#include "shell_source_admission_internal.h"
#include "shell_source_internal.h"
#include "shell_source_runtime_internal.h"
#include "shell_tokenizer.h"
#include "shell_tokenizer_full.h"
#include "shell_tokenizer_full_internal.h"
#include "shell_transform.h"
#include "test_allocator.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned failures;

static bool same_records(shell_source_record_mark_t a,
                         shell_source_record_mark_t b) {
  return a.end == b.end && a.block == b.block && a.used == b.used;
}

/* A failed push is an exit like any other: the caller must still unwind. */
static void check(const char *api, const char *source, int failed_at,
                  shell_source_stack_mark_t before,
                  shell_source_record_mark_t owned) {
  shell_source_stack_mark_t after = shell_source_stack_mark();
  shell_source_record_mark_t records = shell_source_record_mark();
  if (after.block == before.block && after.used == before.used &&
      same_records(records, owned))
    return;
  fprintf(stderr,
          "%s:%d: %s left the traversal stack or its records above their "
          "marks: {%p, %zu} became {%p, %zu}, records {%zu, %p, %zu} became "
          "{%zu, %p, %zu}%s%s",
          __FILE__, __LINE__, api, (void *)before.block, before.used,
          (void *)after.block, after.used, owned.end, (void *)owned.block,
          owned.used, records.end, (void *)records.block, records.used,
          failed_at ? " at allocation " : "", source);
  if (failed_at)
    fprintf(stderr, " (failing allocation %d)\n", failed_at);
  ++failures;
}

/* An entry's frame buffer holds 16 KiB, then chained heap blocks. A push
 * can fail only when it needs a new block, so an injected failure reaches a
 * walker only when the stack is full where that walker pushes. Padding is
 * pushed outside any operation, so it takes a block of its own and the call
 * under test starts in that block's spare room instead of its frame buffer.
 * Several padding depths move the boundary, letting a failure land on
 * frames that an empty stack would take in the frame buffer. The small
 * walkers (feature, metadata and validation worklists, test expressions,
 * document words) always fit a block tail and are not reached this way. */
static const size_t padding_sizes[] = {0, 15900, 16400, 20000, 24000, 32000};
static bool padding_pushed;
static shell_source_stack_mark_t padding_base;

/* Pushes the padding and returns the stack top above it: the mark a call
 * must leave. A padding frame that could not be pushed leaves the call
 * unpadded, with the same requirement. */
static shell_source_stack_mark_t push_padding(size_t padding) {
  padding_base = shell_source_stack_mark();
  padding_pushed = padding && shell_source_stack_push(padding, 16) != NULL;
  return shell_source_stack_mark();
}

static void release_padding(void) {
  if (padding_pushed)
    shell_source_stack_rewind(padding_base);
  padding_pushed = false;
}

/* Calls one entry, plain and then with each of its allocations failing in
 * turn, and checks the stack after every call. */
#define BALANCED(api, call, allow_failure, padding)                            \
  do {                                                                         \
    shell_source_stack_mark_t padded = push_padding(padding);                  \
    shell_source_record_mark_t owned = shell_source_record_mark();             \
    (void)(call);                                                              \
    /* Checked before the padding goes: releasing it would hide a leak. */     \
    check(api, source, 0, padded, owned);                                      \
    release_padding();                                                         \
    if (allow_failure) {                                                       \
      shellsplit_test_alloc_reset();                                           \
      padded = push_padding(padding);                                          \
      (void)(call);                                                            \
      check(api, source, 0, padded, owned);                                    \
      release_padding();                                                       \
      size_t allocations = shellsplit_test_alloc_count();                      \
      shellsplit_test_alloc_reset();                                           \
      for (size_t fail_at = 1; fail_at <= allocations; ++fail_at) {            \
        shellsplit_test_alloc_fail_at(fail_at);                                \
        padded = push_padding(padding);                                        \
        (void)(call);                                                          \
        check(api, source, (int)fail_at, padded, owned);                       \
        release_padding();                                                     \
        shellsplit_test_alloc_reset();                                         \
      }                                                                        \
    }                                                                          \
  } while (0)

/* A construct nested in command substitutions: the enclosing scan and
 * collector frames fill the frame buffer, so the inner walkers (test
 * expression, arithmetic, documents, words, control compounds) take heap
 * blocks for their own frames. */
#define NESTING 24
static const char *const nested_bodies[] = {
    "[[ ( a == b ) && ( ! c || ( d ) ) ]]",
    "(( 1 + (2 * (3 - (4 / (5 % 6)))) ))",
    "echo $(( 1 + 2 * 3 ))",
    "cat <<'Q'\n$( ( echo deep ) )\nQ",
    "cat <<EOF > out 2>&1 <<'Y'\n$(echo body)\nEOF\nb\nY",
    "echo \"${value:-$(printf fallback)}\" ${x#a*[b]?}",
    "a=(x y) b[c]=d; echo $b[c]",
    "echo a > b 2>&1 < c |& cat; cat <&-; exec 3>&1",
    "f() { echo x; }; for i in a b; do case $i in a) echo A;; esac; done",
    "while read -r l; do echo \"$l\"; done < in",
    "echo a\\ b c\\\nd 'q' \"$x\"",
    "echo `unterminated",
};
static char nested[sizeof(nested_bodies) / sizeof(nested_bodies[0])]
                  [4 * NESTING + 128];

static void build_nested(void) {
  for (size_t i = 0; i < sizeof(nested_bodies) / sizeof(nested_bodies[0]);
       i++) {
    size_t length = 0;
    for (unsigned d = 0; d < NESTING; d++) {
      memcpy(nested[i] + length, "$( ", 3);
      length += 3;
    }
    length += (size_t)snprintf(nested[i] + length, 128, "%s", nested_bodies[i]);
    for (unsigned d = 0; d < NESTING; d++) {
      memcpy(nested[i] + length, " )", 2);
      length += 2;
    }
    nested[i][length] = '\0';
  }
}

/* One wide enough that the tasks its walkers defer outgrow the frame buffer:
 * every substitution of the list queues tasks that stay queued until the walk
 * runs them. Their records then take blocks of their own, and frames lose the
 * room the records hold. */
#define WIDE 300
static char wide[10 * WIDE + 16];

static void build_wide(void) {
  size_t length = (size_t)snprintf(wide, sizeof wide, "echo");
  for (unsigned i = 0; i < WIDE; i++) {
    memcpy(wide + length, " $(echo x)", 10);
    length += 10;
  }
  wide[length] = '\0';
}

/* Graphs nested three deep whose innermost is a list: a node limit or a
 * failed allocation cuts that graph first, and the sibling after it then
 * starts on the storage its walk used. */
static const char *const nested_graphs[] = {
    "echo \"$(echo \"$(cat a; cat b; cat c; cat d; cat e)\" \"$(cat g)\")\"",
    "cat <(cat <(cat <(cat a; cat b; cat c; cat d; cat e)))",
    ("echo \"$(cd /outer && printf outer \"$(cd /inner && printf inner "
     "\"$(cd /deep && cat ./x)\")\" \"$(cat ./c)\")\""),
};

static shell_dep_graph_t graph;
static shell_parse_result_t parsed;
static shell_source_result_t draft;

/* Calls whose results are released by the library on every exit. */
static void run_released(const char *source, size_t length, size_t padding) {
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  limits.strict_mode = true;
  BALANCED("shell_parse_fast",
           shell_parse_fast(source, length, &limits, &parsed), true, padding);
  BALANCED("shell_parse_draft", shell_parse_draft(source, length, NULL, &draft),
           true, padding);
  BALANCED("shell_tokenizer_syntax_status",
           shell_tokenizer_syntax_status(source, length, true), true, padding);
  BALANCED("shell_source_bytes_status",
           shell_source_bytes_status(source, length), true, padding);
  BALANCED("shell_dep_graph_parse",
           shell_dep_graph_parse(source, length, "/", NULL, &graph), true,
           padding);
}

/* Calls that hand ownership to the caller, so they run without a failing
 * allocation: their own tests cover what a failure leaves behind. */
static void run_owned(const char *source, size_t length, size_t padding) {
  shell_command_t *commands = NULL;
  size_t count = 0;
  static shell_processed_commands_t processed;
  BALANCED("shell_tokenize_commands",
           shell_tokenize_commands(source, length, &commands, &count), false,
           padding);
  shell_commands_free(commands, count);
  BALANCED("shell_process_commands",
           shell_process_commands(source, length, NULL, &processed), false,
           padding);
  shell_processed_commands_free(&processed);
}

static const char *const sources[] = {
    /* Flat words, every expansion kind, and array assignment prefixes. */
    "cat",
    "echo x",
    "echo 'a b' \"c $d\" `e` $(f) <(g) >(h)",
    "a[1 + 2]=b a=(y 2)",
    "var=( [0]=$'a' [1]=$\"b\" \"c d\" )",
    "declare -a arr=( x y )",
    "echo $x[0] ${x[1]}",
    /* Documents: quoting kinds, strip-tabs, FIFO bodies, and documents
     * declared inside a substitution, whose delimiters are printed. */
    "cat <<'EOF'\nhi\nEOF\n",
    "cat <<\"EOF\"\nhi\nEOF\n",
    "cat <<-EOF\n\thi\nEOF",
    "cat <<EOF > out 2>&1 <<'Y'\na\nEOF\nb\nY",
    "echo \"$(cat <<'DD'\nhi\nDD\n)$(<file)\"",
    "echo $(cat <<EOF\n$(echo body)\nEOF\n)",
    "cat <<EOF\n$(echo <<'X'\nq\nX\n)\nEOF",
    /* Redirects on compound commands, where the redirect suspends the stage
     * that scans it. */
    "{ cat; } 3>&1 4>&2 <<'E'\nx\nE",
    "( echo $(cat <<'Q'\n$( ( echo deep ) )\nQ\n) )",
    "exec {fd}< <(printf payload); echo \"$(read -u \"$fd\" value)\"",
    /* Compound commands, loops, case, functions and pipelines. */
    "if true; then echo a; elif false; then echo 日本''if; else echo c; fi",
    ("for x in '$literal'; do if true; then cat p/\"$x\"; echo \"$x\"''; "
     "break; fi; done"),
    "while read -r line; do echo \"$line\"; done <<'E'\n1\n2\nE",
    "case $x in a) echo A;; (b|c) echo B;; *) echo C;; esac",
    "f() { echo x; }",
    "time ( echo a; echo b ) |& cat",
    "! true && false || echo ok",
    "coproc cat",
    ": ; : | : ; : & :",
    /* Expressions. */
    "[[ -n @(${value:-$(printf x)}) && ( '' && $(<skip) ) ]]",
    "(( 1 + 2 * 3 ))",
    "echo $(( $(echo 1) + 2 ))",
    /* Nesting at the executable limit: each level parks its frames. */
    "echo ${v:-$(echo ${v:-$(echo ${v:-$(echo ${v:-$(echo body)})})})}",
    /* Unfinished and invalid source, which leaves through other exits. */
    "echo \"unterminated",
    "echo $(unterminated",
    "cat <<EOF\nno delimiter",
    "echo $'a\\nb' $\"bad",
    "a=(",
    /* Unfinished children whose draft collector queues validation tasks from
     * inside its own frames. */
    "$($([[ \"$()\" ]])$([[ \"$()\" ]])$(e",
    /* High bytes, which take the byte-admission walk, in code and in data. */
    "echo 日本語 > ファイル",
    "cat <<'E'\n日本語\nE\n",
    "echo a\\ b c\\\nd",
};

/* One deep enough that its walkers outgrow the frame buffer and take heap
 * blocks: the graph lowers an arithmetic command through the arithmetic
 * walker, one frame per nesting level. Failing one of those allocations must
 * reach the public caller as that call's resource outcome, never as a verdict
 * about the source, and the result must be empty. */
static char arithmetic_nesting[4 * 60 + 16];

static void build_arithmetic_nesting(void) {
  size_t length =
      (size_t)snprintf(arithmetic_nesting, sizeof(arithmetic_nesting), "(( ");
  for (unsigned i = 0; i < 60; i++)
    arithmetic_nesting[length++] = '(';
  arithmetic_nesting[length++] = '7';
  for (unsigned i = 0; i < 60; i++)
    arithmetic_nesting[length++] = ')';
  memcpy(arithmetic_nesting + length, " ))", 4);
}

static char conditional_nesting[4 * 60 + 16];

static void build_conditional_nesting(void) {
  size_t length =
      (size_t)snprintf(conditional_nesting, sizeof(conditional_nesting), "[[ ");
  for (unsigned i = 0; i < 60; i++)
    conditional_nesting[length++] = '(';
  conditional_nesting[length++] = 'x';
  for (unsigned i = 0; i < 60; i++)
    conditional_nesting[length++] = ')';
  memcpy(conditional_nesting + length, " ]]", 4);
}

static void atomic(const char *api, bool ok) {
  if (!ok) {
    fprintf(stderr,
            "%s: a failed allocation did not reach the caller as that "
            "call's empty resource result\n",
            api);
    ++failures;
  }
}

/* Each public call allocates for its own reasons, so each is swept over the
 * allocations it makes itself. The failing call's result is `outcome`;
 * release frees what a call may have published, which is nothing when it
 * failed. A failure message names `label` as the source. */
#define ATOMIC_SWEEP(api, label, call, release, resource, empty)               \
  do {                                                                         \
    shellsplit_test_alloc_reset();                                             \
    __typeof__(call) outcome = (call);                                         \
    (void)outcome;                                                             \
    release;                                                                   \
    size_t allocations = shellsplit_test_alloc_count();                        \
    shellsplit_test_alloc_reset();                                             \
    for (size_t fail_at = 1; fail_at <= allocations; ++fail_at) {              \
      shell_source_stack_mark_t before = shell_source_stack_mark();            \
      shell_source_record_mark_t owned = shell_source_record_mark();           \
      shellsplit_test_alloc_fail_at(fail_at);                                  \
      outcome = (call);                                                        \
      atomic(api, (resource) && (empty));                                      \
      check(api, label, (int)fail_at, before, owned);                          \
      release;                                                                 \
      shellsplit_test_alloc_reset();                                           \
    }                                                                          \
  } while (0)

/* Each assignment starts a fresh metadata walk during list validation.
 * The first scans every element. The second stops at the first quoted
 * operand with another operand and the array cursor still pending. */
static void test_metadata_record_reuse(void) {
  static const char unit[] = "a=(x) b=(${v:-\"x\"}${w:-\"y\"} z) ";
  static char source[256 * (sizeof unit - 1) + 1];
  for (size_t i = 0; i < sizeof source - 1; i += sizeof unit - 1)
    memcpy(source + i, unit, sizeof unit - 1);
  size_t length = sizeof source - 1;
  shellsplit_test_alloc_reset();
  shell_error_t status = shell_tokenizer_syntax_status(source, length, true);
  size_t allocations = shellsplit_test_alloc_count();
  shellsplit_test_alloc_reset();
  if (status != SHELL_OK || allocations) {
    fprintf(stderr, "array metadata: status=%d allocations=%zu\n", (int)status,
            allocations);
    ++failures;
  }

  /* Feature detection queues all the array values before visiting them.
   * Those tasks must survive metadata reuse and may need heap blocks. */
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  limits.strict_mode = true;
  status = shell_parse_fast(source, length, &limits, &parsed);
  if (status != SHELL_OK || parsed.count != 1 ||
      !(parsed.cmds[0].features & SHELL_FEAT_ARRAY) ||
      !(parsed.cmds[0].features & SHELL_FEAT_VARS)) {
    fprintf(stderr,
            "missing array or parameter features in repeated assignments\n");
    ++failures;
  }
  ATOMIC_SWEEP("shell_parse_fast of repeated assignments", source,
               shell_parse_fast(source, length, &limits, &parsed), (void)0,
               outcome == SHELL_ENOMEM,
               parsed.status == SHELL_STATUS_ERROR && parsed.count == 0 &&
                   parsed.group_count == 0);
}

/* Tokenize first so the transform must allocate its own traversal blocks
 * when it scans the quoted substitution and its nested heredoc delimiter. */
static void test_transform_allocation_failures(void) {
  enum { depth = 40 };
  static const char open[] = "$(echo ";
  char delimiter[depth * sizeof open + 2];
  size_t n = 0;
  for (size_t i = 0; i < depth; ++i) {
    memcpy(delimiter + n, open, sizeof open - 1);
    n += sizeof open - 1;
  }
  delimiter[n++] = '7';
  memset(delimiter + n, ')', depth);
  delimiter[n + depth] = '\0';
  char source[2 * sizeof delimiter + 32];
  size_t length = (size_t)snprintf(source, sizeof source,
                                   "echo \"z$(cat <<%s\nbody\n%s\n)\"",
                                   delimiter, delimiter);
  shell_command_t *commands = NULL;
  size_t count = 0;
  if (shell_tokenize_commands(source, length, &commands, &count) !=
          SHELL_TOKENIZE_OK ||
      count != 1) {
    fprintf(stderr, "expected one command with a nested heredoc delimiter\n");
    ++failures;
    shell_commands_free(commands, count);
    return;
  }
  shell_transformed_command_t *result = NULL;
  atomic("shell_transform_command plain",
         shell_transform_command(commands, NULL, &result) ==
                 SHELL_TRANSFORM_OK &&
             result != NULL);
  shell_transformed_command_free(result);
  result = NULL;
  ATOMIC_SWEEP("shell_transform_command", source,
               shell_transform_command(commands, NULL, &result),
               (shell_transformed_command_free(result), result = NULL),
               outcome == SHELL_TRANSFORM_ENOMEM, !result);
  shell_commands_free(commands, count);

  shell_transformed_command_t **list = NULL;
  count = 0;
  atomic("shell_transform_command_line plain",
         shell_transform_command_line(source, length, NULL, &list, &count) ==
                 SHELL_TRANSFORM_OK &&
             count == 1 && list && list[0]);
  shell_transformed_command_list_free(list, count);
  list = NULL;
  count = 0;
  ATOMIC_SWEEP(
      "shell_transform_command_line", source,
      shell_transform_command_line(source, length, NULL, &list, &count),
      (shell_transformed_command_list_free(list, count), list = NULL,
       count = 0),
      outcome == SHELL_TRANSFORM_ENOMEM, !list && count == 0);
}

static void test_loop_anomaly_allocation_failures(void) {
  static const char source[] = "for f in x y; do echo \"$f\"; done";
  size_t allocations = 0, largest = 0;
  for (size_t fail_at = 0; fail_at <= allocations; ++fail_at) {
    shell_netstring_buffer_t raw = {0}, typed = {0};
    size_t count = 0;
    shell_source_stack_mark_t before = shell_source_stack_mark();
    shell_source_record_mark_t owned = shell_source_record_mark();
    shellsplit_test_alloc_fail_at(fail_at);
    shell_process_status_t status = shell_build_anomaly_netseqs_buffer(
        source, sizeof source - 1, NULL, &raw, &typed, &count);
    check("loop anomaly sequences", source, (int)fail_at, before, owned);
    if (!fail_at) {
      allocations = shellsplit_test_alloc_count();
      largest = shellsplit_test_alloc_max_request();
      atomic("loop anomaly sequences plain", status == SHELL_PROCESS_OK &&
                                                 count == 2 && raw.length &&
                                                 typed.length && allocations);
    } else {
      atomic("loop anomaly sequences", status == SHELL_PROCESS_ENOMEM &&
                                           !count && !raw.data && !raw.length &&
                                           !typed.data && !typed.length);
      /* The initial graph workspace fits this loop. A failed traversal
       * allocation cannot be remedied by enlarging it. */
      if (shellsplit_test_alloc_max_request() > largest) {
        fprintf(stderr, "loop workspace grew after allocation %zu failed\n",
                fail_at);
        ++failures;
      }
    }
    shell_netstring_buffer_free(&raw);
    shell_netstring_buffer_free(&typed);
    shellsplit_test_alloc_reset();
  }
}

/* Exercise the public allocating tokenizer's own output allocations, not
 * just the nested arithmetic traversal covered by the generic sweep below.
 * Token-vector growth, successor records, compound tails, heredoc storage
 * and diagnostic recovery must all fail atomically and leave the next
 * independent tokenization usable. */
static void test_tokenizer_output_allocation_failures(void) {
  static const struct {
    const char *source;
    size_t records;
  } cases[] = {
      {"echo a b c d e f g h i j k l m n o p q r s t u v w x y z; echo end", 2},
      {"{ :; } >f; echo end", 2},
      {"echo first; case x in a) ;; esac; echo last", 2},
      {"{ case x in esac; } >a >b; :", 1},
      {"echo before; (echo prefix", 2},
      {"cat <<EOF <<B\nx\nEOF\ny\nB\n", 1},
      {"echo $(echo `echo hi`); [[ x == x ]]", 2},
      {"for x in a b; do echo \"$x\"; done; echo end", 4},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    const char *source = cases[i].source;
    size_t length = strlen(source);
    shell_command_t *commands = NULL;
    size_t count = 0;
    shellsplit_test_alloc_reset();
    shell_tokenize_status_t status =
        shell_tokenize_commands(source, length, &commands, &count);
    size_t allocations = shellsplit_test_alloc_count();
    bool baseline = status == SHELL_TOKENIZE_OK && commands &&
                    count == cases[i].records && allocations != 0;
    shell_commands_free(commands, count);
    atomic("shell_tokenize_commands output allocation baseline", baseline);
    if (!baseline)
      continue;
    for (size_t fail_at = 1; fail_at <= allocations; ++fail_at) {
      commands = NULL;
      count = SIZE_MAX;
      shell_source_stack_mark_t before = shell_source_stack_mark();
      shell_source_record_mark_t owned = shell_source_record_mark();
      shellsplit_test_alloc_fail_at(fail_at);
      status = shell_tokenize_commands(source, length, &commands, &count);
      atomic("shell_tokenize_commands output allocation",
             status == SHELL_TOKENIZE_ENOMEM && !commands && !count);
      check("shell_tokenize_commands", source, (int)fail_at, before, owned);
      shell_commands_free(commands, count);
      shellsplit_test_alloc_reset();
      commands = NULL;
      count = 0;
      status = shell_tokenize_commands(source, length, &commands, &count);
      atomic("shell_tokenize_commands after failed allocation",
             status == SHELL_TOKENIZE_OK && commands &&
                 count == cases[i].records);
      check("shell_tokenize_commands recovery", source, 0, before, owned);
      shell_commands_free(commands, count);
    }
  }
  shellsplit_test_alloc_reset();
}

/* Work exhaustion can happen during fill-pass lookahead, not only while
 * counting records. Sweep the cutoffs rather than tying the test to today's
 * scanner charges. An allocation failure before a work stop remains ENOMEM;
 * no new allocation is needed once the stop has been detected. */
static void test_tokenizer_work_stops_before_successor_allocation(void) {
  static const char *sources[] = {
      "{ :; } >f; echo end",
      "echo a b c d e f g h i j k l m n o p q r s t u v w x y z; echo end",
  };
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    const char *source = sources[i];
    size_t length = strlen(source);
    bool finished = false;
    for (size_t budget = 0; budget < 8192; ++budget) {
      shell_command_t *commands = NULL;
      size_t count = 0;
      shellsplit_test_alloc_reset();
      shell_source_work_begin(length);
      shell_source_work_limit(budget);
      shell_tokenize_status_t status =
          shell_tokenize_commands(source, length, &commands, &count);
      finished = !shell_source_work_exhausted();
      size_t after = shellsplit_test_alloc_after_resource_failure();
      size_t allocations = shellsplit_test_alloc_count();
      shell_source_work_end();
      atomic("tokenizer stops allocating at a work limit", !after);
      atomic("tokenizer work-limit result",
             finished
                 ? status == SHELL_TOKENIZE_OK && count == 2
                 : status == SHELL_TOKENIZE_EOVERFLOW && !commands && !count);
      shell_commands_free(commands, count);
      if (!finished) {
        /* An allocation just past the last pre-stop allocation must not
         * change EOVERFLOW into ENOMEM. */
        shellsplit_test_alloc_fail_at(allocations - after + 1);
        shell_source_work_begin(length);
        shell_source_work_limit(budget);
        commands = NULL;
        count = 0;
        status = shell_tokenize_commands(source, length, &commands, &count);
        atomic("tokenizer work-limit precedence",
               status == SHELL_TOKENIZE_EOVERFLOW && !commands && !count);
        shell_source_work_end();
        shell_commands_free(commands, count);
      }
      if (finished)
        break;
    }
    atomic("tokenizer work sweep reaches completion", finished);
  }
  shellsplit_test_alloc_reset();
}

/* The snapshot setup used to allocate after group-execution discovery had
 * exhausted work. Exercise that boundary and the earlier loop dispatch and
 * argument replay stops with the same real source. */
static void test_graph_work_stop_precedence(void) {
  static const char source[] = "for x in a b; do echo \"$x\"; done; echo end";
  const size_t length = sizeof(source) - 1;
  const size_t budgets[] = {85, 3606, 4302};
  for (size_t i = 0; i < sizeof(budgets) / sizeof(budgets[0]); ++i) {
    size_t allocations = 0;
    for (unsigned attempt = 0; attempt < 2; ++attempt) {
      shell_netstring_buffer_t raw = {0}, typed = {0};
      size_t count = 0;
      shellsplit_test_alloc_fail_at(attempt ? allocations + 1 : 0);
      shell_source_work_begin(length);
      shell_source_work_limit(budgets[i]);
      shell_process_status_t status = shell_build_anomaly_netseqs_buffer(
          source, length, NULL, &raw, &typed, &count);
      size_t after = shellsplit_test_alloc_after_resource_failure();
      allocations = shellsplit_test_alloc_count() - after;
      atomic("graph-backed work-limit precedence",
             shell_source_work_exhausted() &&
                 status == SHELL_PROCESS_EOUTPUT_LIMIT && !raw.data &&
                 !typed.data && !count && !after);
      shell_source_work_end();
      shell_netstring_buffer_free(&raw);
      shell_netstring_buffer_free(&typed);
    }
  }
  shellsplit_test_alloc_reset();
}

/* Sorting observable descriptors is another charged phase between group
 * execution discovery and allocation of the descriptor snapshot. Cover both
 * graph-backed public sequence entry points, not merely the graph itself. */
static void test_descriptor_inventory_work_stop(void) {
  static const struct {
    const char *source;
    size_t budget;
    bool entry;
  } cases[] = {
      {"for x in a b; do echo \"$x\"; done; echo end", 3666, false},
      {"for x in a b; do cat p/a; done", 2174, false},
      {"for x in a b; do echo \"$x\"; done; echo end", 3666, true},
      {"case x in *) echo a;; esac", 2324, true},
      {"echo $((1+2))", 1817, true},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    size_t length = strlen(cases[i].source), before = 0;
    for (unsigned attempt = 0; attempt < 2; ++attempt) {
      shell_netstring_buffer_t raw = {0}, typed = {0};
      size_t count = 0;
      shellsplit_test_alloc_fail_at(attempt ? before + 1 : 0);
      shell_source_work_begin(length);
      shell_source_work_limit(cases[i].budget);
      shell_process_status_t status =
          cases[i].entry
              ? shell_build_anomaly_netseqs_with_entry_scalars(
                    cases[i].source, length, NULL, NULL, 0, &raw, &typed,
                    &count)
              : shell_build_anomaly_netseqs_buffer(cases[i].source, length,
                                                   NULL, &raw, &typed, &count);
      size_t after = shellsplit_test_alloc_after_resource_failure();
      before = shellsplit_test_alloc_count() - after;
      atomic("descriptor inventory stop precedes snapshot allocation",
             shell_source_work_exhausted() && !after &&
                 status == SHELL_PROCESS_EOUTPUT_LIMIT && !raw.data &&
                 !typed.data && !count);
      shell_source_work_end();
      shell_netstring_buffer_free(&raw);
      shell_netstring_buffer_free(&typed);
    }
  }
  shellsplit_test_alloc_reset();
}

/* Tighten work at every possible byte of the continued opener, not just at
 * the outer operation entry. An executable child must never receive a bogus
 * source interval. The paired adapter must still publish nothing on refusal. */
static void test_continued_substitution_work_stops(void) {
  static const char *const cases[] = {
      "echo $\\\n(echo hi)",     "echo $((1+ $\\\n(echo hi)))",
      "echo $(\\\n(1+2))",       "cat <\\\n(echo hi)",
      "echo \"$\\\n(echo hi)\"", "cat <<EOF\n$\\\n(echo hi)\nEOF\n",
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    size_t length = strlen(cases[i]);
    char *source = malloc(length); /* Deliberately no terminating NUL. */
    if (!source) {
      atomic("continued substitution fixture allocation", false);
      return;
    }
    memcpy(source, cases[i], length);
    shell_source_stack_mark_t mark = shell_source_stack_mark();
    shell_source_record_mark_t records = shell_source_record_mark();
    /* Derive the endpoint from this renderer so changes in work accounting
     * cannot turn a refusal fixture into a successful request. */
    shell_netstring_buffer_t expected_raw = {0}, expected_typed = {0};
    size_t expected_count = 0;
    shell_source_work_begin(length);
    size_t initial = shell_source_limits_save().work_remaining;
    shell_process_status_t result = shell_build_anomaly_netseqs_buffer(
        source, length, NULL, &expected_raw, &expected_typed, &expected_count);
    size_t work = initial - shell_source_limits_save().work_remaining;
    shell_source_work_end();
    if (i == 1) {
      /* A command substitution in arithmetic reaches the unsupported
       * expression boundary once enough work is available. */
      atomic("arithmetic substitution baseline",
             result == SHELL_PROCESS_EPARSE && work && !expected_count &&
                 !expected_raw.data && !expected_typed.data);
    } else {
      atomic("continued substitution baseline",
             result == SHELL_PROCESS_OK && work && expected_count);
    }
    shell_netstring_buffer_free(&expected_raw);
    shell_netstring_buffer_free(&expected_typed);
    for (size_t budget = 0; budget < work; ++budget) {
      shell_netstring_buffer_t raw = {0}, typed = {0};
      size_t count = 0;
      shellsplit_test_alloc_reset();
      shell_source_work_begin(length);
      shell_source_work_limit(budget);
      shell_process_status_t status = shell_build_anomaly_netseqs_buffer(
          source, length, NULL, &raw, &typed, &count);
      atomic("continued substitution work refusal is atomic",
             shell_source_work_exhausted() &&
                 status == SHELL_PROCESS_EOUTPUT_LIMIT && !raw.data &&
                 !typed.data && !count &&
                 !shellsplit_test_alloc_after_resource_failure());
      shell_source_work_end();
      shell_netstring_buffer_free(&raw);
      shell_netstring_buffer_free(&typed);
      check("continued substitution", cases[i], 0, mark, records);
    }
    free(source);
  }
  shellsplit_test_alloc_reset();
}

/* Replay the exact-length source views under every budget near the
 * continued-opener failure, including the byte-admission-only walker. */
static void test_abstraction_and_draft_work_stops(void) {
  static const char *const scripts[] = {
      "echo $\\\n(echo hi)",        "echo $\\\n(echo \303\251)",
      "echo <\\\n(echo hi)",        "echo $(\\\n(1+2))",
      "echo \"$X-$\\\n(echo hi)\"",
  };
  static shell_source_result_t draft;
  for (size_t i = 0; i < sizeof(scripts) / sizeof(scripts[0]); ++i) {
    size_t length = strlen(scripts[i]);
    char *source = malloc(length);
    if (!source) {
      atomic("exact-length fixture allocation", false);
      return;
    }
    memcpy(source, scripts[i], length);
    shell_source_stack_mark_t mark = shell_source_stack_mark();
    shell_source_record_mark_t records = shell_source_record_mark();
    /* Sweep the whole short prefix instead of binding a test to an exact
     * work-accounting implementation. ASan can detect an invalid read even
     * if the final public return code happens to be correct. */
    for (size_t budget = 0; budget <= 3200; ++budget) {
      shell_abstract_command_t *abstraction = NULL;
      shellsplit_test_alloc_reset();
      shell_source_work_begin(length);
      shell_source_work_limit(budget);
      shell_abstract_status_t status =
          shell_abstract_command_parse(source, length, &abstraction);
      if (shell_source_work_exhausted())
        atomic("abstraction work refusal is atomic",
               status == SHELL_ABSTRACT_EOVERFLOW && !abstraction &&
                   !shellsplit_test_alloc_after_resource_failure());
      shell_source_work_end();
      shell_abstract_command_free(abstraction);
      check("abstraction", scripts[i], 0, mark, records);

      shell_source_work_begin(length);
      shell_source_work_limit(budget);
      shell_source_status_t draft_status =
          shell_parse_draft(source, length, NULL, &draft);
      if (shell_source_work_exhausted())
        atomic("draft work refusal", draft_status == SHELL_SOURCE_TRUNCATED);
      shell_source_work_end();
      check("draft", scripts[i], 0, mark, records);

      if (i == 1) {
        shell_source_operation_begin(source, length);
        shell_source_work_limit(budget);
        shell_source_status_t admission =
            shell_source_bytes_status(source, length);
        if (shell_source_work_exhausted())
          atomic("byte-admission work refusal",
                 admission == SHELL_SOURCE_TRUNCATED);
        shell_source_operation_end();
        check("byte admission", scripts[i], 0, mark, records);
      }
    }
    free(source);
  }
  shellsplit_test_alloc_reset();
}

/* The failed construction is already determined at the first missing owned
 * field; do not allocate another field or enter its detail decoder. */
static void test_abstraction_stops_at_failed_allocation(void) {
  static const char *const scripts[] = {
      "echo /foo",      "echo /p/$X/q/$Y/z",  "echo $(echo hi)",
      "echo \"$X-$Y\"", "echo a$(echo hi)$X", "echo /foo; echo /bar",
  };
  for (size_t i = 0; i < sizeof(scripts) / sizeof(scripts[0]); ++i) {
    const char *source = scripts[i];
    size_t length = strlen(source);
    shell_abstract_command_t *out = NULL;
    shellsplit_test_alloc_reset();
    shell_abstract_status_t status =
        shell_abstract_command_parse(source, length, &out);
    size_t allocations = shellsplit_test_alloc_count();
    atomic("abstraction allocation fixture",
           status == SHELL_ABSTRACT_OK && out);
    shell_abstract_command_free(out);
    for (size_t fail = 1; fail <= allocations; ++fail) {
      out = NULL;
      shellsplit_test_alloc_fail_at(fail);
      status = shell_abstract_command_parse(source, length, &out);
      atomic("abstraction refuses at first failed allocation",
             status == SHELL_ABSTRACT_ENOMEM && !out &&
                 shellsplit_test_alloc_count() == fail);
      shell_abstract_command_free(out);
    }
  }
  shellsplit_test_alloc_reset();
}

/* The delimiter printer and the diagnostic tokenizer must not turn a
 * continuation replay's work-stop sentinel into a usable source offset.
 * Exact-length allocations make even a one-byte overread visible to ASan. */
static void test_heredoc_and_parameter_work_boundaries(void) {
  static const char *const scripts[] = {
      "cat <<$\\\n(echo hi)",      "cat <<$\\\n{foo}",
      "cat <<$\\\n[1+2]",          "cat <<$(echo hi)",
      "echo a$\\\n{x:-'y",         "echo $\\\n{x:-\"y",
      "echo \"${a:-$\\\n'foo'}\"", "echo $(cat <<$\\\n(echo hi)\n$(echo hi)\n)",
      "echo $(cat <<'E'\nE\n)",
  };
  static shell_source_result_t draft;
  for (size_t i = 0; i < sizeof(scripts) / sizeof(scripts[0]); ++i) {
    size_t length = strlen(scripts[i]);
    char *source = malloc(length);
    if (!source) {
      atomic("exact-length heredoc fixture", false);
      return;
    }
    memcpy(source, scripts[i], length);
    shell_source_stack_mark_t mark = shell_source_stack_mark();
    shell_source_record_mark_t records = shell_source_record_mark();
    for (size_t budget = 0; budget <= 1200; ++budget) {
      shell_source_work_begin(length);
      shell_source_work_limit(budget);
      shell_source_status_t status =
          shell_parse_draft(source, length, NULL, &draft);
      if (shell_source_work_exhausted())
        atomic("heredoc/parameter draft work refusal",
               status == SHELL_SOURCE_TRUNCATED);
      shell_source_work_end();
      check("heredoc/parameter draft", scripts[i], 0, mark, records);
    }
    free(source);
  }

  static const char *const fragments[] = {
      "$\\\n(echo hi)",
      "$\\\n{foo}",
      "$\\\n[1+2]",
      "<\\\n(echo hi)",
  };
  for (size_t i = 0; i < sizeof(fragments) / sizeof(fragments[0]); ++i) {
    size_t length = strlen(fragments[i]);
    char *source = malloc(length);
    if (!source) {
      atomic("exact-length fragment fixture", false);
      return;
    }
    memcpy(source, fragments[i], length);
    for (size_t budget = 0; budget <= 256; ++budget) {
      shell_source_operation_begin(source, length);
      shell_source_work_limit(budget);
      shell_source_stack_mark_t mark = shell_source_stack_mark();
      shell_source_record_mark_t records = shell_source_record_mark();
      size_t scratch = shell_source_scratch_mark(), position = 0;
      shell_source_heredoc_word_status_t status =
          shell_source_heredoc_fragment(source, length, &position);
      atomic("literal fragment extent stays within source",
             position <= length &&
                 (shell_source_resource_error() == SHELL_OK ||
                  status != SHELL_HEREDOC_WORD_COMPLETE) &&
                 scratch == shell_source_scratch_mark());
      check("literal fragment", fragments[i], 0, mark, records);
      shell_source_operation_end();
    }
    free(source);
  }
}

/* The scheduled delimiter scanner may finish the literal word before its
 * final descriptor-prefix probe runs out of work. The probe's refusal is
 * not evidence that the spelling is a complete ordinary word. */
static void test_heredoc_word_completion_refusal(void) {
  static const char *const words[] = {
      "{a}>x", "{abc[1]}>x", "{a}\\\n>x", "{a}\\\n> x", "{a[1]}\\\n>x",
  };
  for (size_t i = 0; i < sizeof(words) / sizeof(words[0]); ++i) {
    size_t length = strlen(words[i]);
    for (size_t budget = 0; budget <= 128; ++budget) {
      shell_source_operation_begin(words[i], length);
      shell_source_work_limit(budget);
      shell_source_stack_mark_t mark = shell_source_stack_mark();
      shell_source_record_mark_t records = shell_source_record_mark();
      size_t after = SIZE_MAX;
      shell_source_scan_step_t status = shell_source_scan_frames(
          words[i], length, 0, &after, SHELL_SCAN_HEREDOC_WORD);
      if (shell_source_resource_error() != SHELL_OK)
        atomic("stopped heredoc word publishes no boundary",
               status == SHELL_SCAN_INCOMPLETE && after == SIZE_MAX);
      check("scheduled heredoc word", words[i], 0, mark, records);
      shell_source_operation_end();
    }
  }
}

static void test_parameter_replay_cursor_bounds(void) {
  static const char *const words[] = {
      "$\\\n{a}",
      "$\\\n{a:-\\'x",
      "\"${a:-$\\\n'foo'}\"",
      "\"${a:-$\\\n'abc'}\"",
  };
  for (size_t i = 0; i < sizeof(words) / sizeof(words[0]); ++i) {
    size_t length = strlen(words[i]);
    for (size_t budget = 0; budget <= 128; ++budget) {
      shell_source_operation_begin(words[i], length);
      shell_source_work_limit(budget);
      shell_source_substitution_scan_t scan = {0};
      size_t start = 0, after = 0;
      shell_source_substitution_kind_t kind;
      shell_source_scan_status_t status;
      do {
        status = shell_source_next_word_expansion(words[i], length, &scan,
                                                  &start, &after, &kind);
        atomic("expansion cursor remains inside source",
               scan.position <= length);
      } while (status == SHELL_SOURCE_SCAN_FOUND);
      shell_source_operation_end();
    }
  }
}

/* A failed fill owns neither a descriptor nor scratch bytes. In particular,
 * an ANSI-C translation interrupted in its second pass cannot leave a
 * partially initialized delimiter available for a printer retry. */
static void test_flat_heredoc_preparation_atomicity(void) {
  static const char *const words[] = {
      "'EOF'",
      "$'\\x45OF'",
      "E\\\nOF",
      "\"EOF\"",
  };
  for (size_t i = 0; i < sizeof(words) / sizeof(words[0]); ++i) {
    size_t length = strlen(words[i]);
    shell_source_pending_heredoc_t pending = {words[i], length, false};
    for (size_t budget = 0; budget <= 128; ++budget) {
      shell_source_operation_begin(words[i], length);
      shell_source_work_limit(budget);
      size_t mark = shell_source_scratch_mark();
      shell_source_heredoc_delimiter_t delimiter = {0};
      bool ok = shell_source_prepare_flat_heredoc(&pending, &delimiter);
      if (!ok)
        atomic("flat delimiter preparation is failure atomic",
               !delimiter.bytes && !delimiter.length && !delimiter.quoted &&
                   shell_source_scratch_mark() == mark);
      else
        atomic("flat delimiter normalization",
               shell_source_resource_error() == SHELL_OK &&
                   delimiter.length == 3 && !memcmp(delimiter.bytes, "EOF", 3));
      shell_source_scratch_release(mark);
      shell_source_operation_end();
    }
  }
}

/* The declaration probe and operand recognizer are also called directly,
 * without the outer tokenizer's final resource check. Neither may publish
 * a successful boundary if its own continuation/classification work stops. */
static void test_declaration_and_operand_refusals(void) {
  static const char *const delimiters[] = {
      "{a}>x", "123>x", "{abc[1]}>x", "abc", "abc\\\n>z", "{a[1]}\\\n>x",
  };
  for (size_t i = 0; i < sizeof(delimiters) / sizeof(delimiters[0]); ++i) {
    size_t length = strlen(delimiters[i]);
    for (size_t budget = 0; budget < 200; ++budget) {
      shell_source_operation_begin(delimiters[i], length);
      shell_source_work_limit(budget);
      shell_source_stack_mark_t frames = shell_source_stack_mark();
      shell_source_record_mark_t records = shell_source_record_mark();
      size_t position = 0;
      shell_source_pending_heredoc_t pending = {0};
      shell_source_heredoc_word_status_t status =
          shell_source_probe_heredoc_delimiter(delimiters[i], length, &position,
                                               &pending);
      if (shell_source_resource_error() != SHELL_OK)
        atomic("declaration probe does not complete after refusal",
               status != SHELL_HEREDOC_WORD_COMPLETE && position == 0);
      check("declaration probe", delimiters[i], 0, frames, records);
      shell_source_operation_end();
    }
  }
  static const char *const operators[] = {
      ":-\\\nword", "#\\\n#foo", "-\\\nfoo", "/\\\n/foo", "@\\\nQ",
  };
  for (size_t i = 0; i < sizeof(operators) / sizeof(operators[0]); ++i) {
    size_t length = strlen(operators[i]);
    for (size_t budget = 0; budget < 50; ++budget) {
      shell_source_operation_begin(operators[i], length);
      shell_source_work_limit(budget);
      size_t operand = SIZE_MAX;
      bool ok = shell_source_parameter_word_operator(operators[i], length, 0,
                                                     &operand);
      if (shell_source_resource_error() != SHELL_OK)
        atomic("operand probe does not complete after refusal",
               !ok && operand == SIZE_MAX);
      else if (ok)
        atomic("operand boundary is contained", operand <= length);
      shell_source_operation_end();
    }
  }
}

/* The failed declaration may still produce an ordinary diagnostic token,
 * but only if the optional dash was successfully recognized. Exercise the
 * retry with an exact-length source object and every small work budget. */
static void test_heredoc_dash_token_bounds(void) {
  static const char *const cases[] = {
      "cat <<\\\n-#comment", "cat <<\\\n-{fd}>x", "cat <<\\\n-123>x",
      "cat <<\\\n-$\"abc\"", "cat <<\\\n-;",      "cat <<-#comment",
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    size_t length = strlen(cases[i]);
    char *source = malloc(length);
    if (!source) {
      atomic("dash fixture allocation", false);
      return;
    }
    memcpy(source, cases[i], length);
    for (size_t budget = 0; budget < 500; ++budget) {
      shell_source_work_begin(length);
      shell_source_work_limit(budget);
      shell_tokenizer_state_t state;
      shell_tokenizer_init_prechecked(&state, source, length);
      shell_token_t token;
      while (shell_tokenizer_next(&state, &token)) {
        atomic("heredoc token extent stays within source",
               token.position <= length &&
                   token.length <= length - token.position &&
                   token.start == source + token.position);
        atomic("heredoc token cursor stays within source",
               state.position <= length);
      }
      atomic("refused heredoc cursor stays within source",
             state.position <= length);
      shell_source_work_end();
    }
    free(source);
  }
}

static void test_unrepresentable_storage_requests(void) {
  for (unsigned record = 0; record < 2; ++record) {
    shell_source_operation_begin("x", 1);
    shell_source_stack_mark_t frames = shell_source_stack_mark();
    shell_source_record_mark_t records = shell_source_record_walk();
    shellsplit_test_alloc_reset();
    void *p = record ? shell_source_record_push(SIZE_MAX, 16)
                     : shell_source_stack_push(SIZE_MAX, 16);
    atomic("unrepresentable block is a capacity refusal",
           !p && shell_source_resource_error() == SHELL_ETRUNC &&
               shellsplit_test_alloc_count() == 0);
    check("unrepresentable block", "x", 0, frames, records);
    shell_source_stack_rewind(frames);
    shell_source_record_release(records);
    shell_source_operation_end();
    shellsplit_test_alloc_reset();
  }
}

static void test_scratch_array_overflow(void) {
  shell_source_operation_begin("x", 1);
  size_t mark = shell_source_scratch_mark();
  atomic("unrepresentable array preserves scratch",
         !shell_source_scratch_take_array(SIZE_MAX, 2, 2) &&
             shell_source_scratch_mark() == mark &&
             shell_source_resource_error() == SHELL_ETRUNC);
  shell_source_operation_end();
}

static void test_storage_work_refusal(void) {
  /* Without inline frames, a push needs its own heap block. The work stop
   * must win even if that block's allocation would also fail. Records are
   * deliberately different: deferred syntax validation may need to record a
   * later work refusal before replaying earlier children. */
  for (unsigned fail = 0; fail < 2; ++fail) {
    shellsplit_test_alloc_fail_at(fail);
    shell_source_operation_begin("x", 1);
    shell_source_stack_mark_t mark = shell_source_stack_mark();
    shell_source_limits_t limits = shell_source_limits_save();
    shell_source_work_fail();
    void *pushed = shell_source_stack_push(64, 16);
    atomic("work stop prevents new traversal frames",
           !pushed && shell_source_resource_error() == SHELL_ETRUNC &&
               shellsplit_test_alloc_count() == 0);
    shell_source_stack_rewind(mark);
    shell_source_limits_restore(limits);
    shellsplit_test_alloc_reset();
    shell_source_operation_end();
  }
}

/* A wide ordinary command list creates one stage per command. The collector
 * can grow its owned stage vector geometrically rather than once per stage. */
static void test_anomaly_stage_vector_growth(void) {
  enum { STAGES = 64 };
  char source[STAGES * 3];
  size_t length = 0;
  for (size_t i = 0; i < STAGES; ++i) {
    memcpy(source + length, ":; ", 3);
    length += 3;
  }
  shell_anomaly_stages_t stages = {0};
  shellsplit_test_alloc_reset();
  shell_process_status_t status =
      shell_anomaly_stages_parse(source, length, NULL, &stages);
  size_t allocations = shellsplit_test_alloc_count();
  atomic("wide anomaly vector grows geometrically",
         status == SHELL_PROCESS_OK && stages.count == STAGES &&
             allocations < STAGES + STAGES / 2);
  shell_anomaly_stages_free(&stages);
  for (size_t fail = 1; fail <= allocations; ++fail) {
    shellsplit_test_alloc_fail_at(fail);
    status = shell_anomaly_stages_parse(source, length, NULL, &stages);
    atomic("wide anomaly vector allocation failure is atomic",
           status == SHELL_PROCESS_ENOMEM && !stages.commands && !stages.count);
    shell_anomaly_stages_free(&stages);
  }
  shellsplit_test_alloc_reset();
}

static void test_group_io_allocation_budget(void) {
  enum { REDIRECTS = 64 };
  char source[sizeof("{ :; }") + REDIRECTS * 3] = "{ :; }";
  size_t length = strlen(source);
  for (size_t i = 0; i < REDIRECTS; ++i) {
    memcpy(source + length, " >f", 3);
    length += 3;
  }
  shell_process_limits_t limits = {
      .max_string_bytes = SIZE_MAX,
      .max_total_bytes = SIZE_MAX,
      .max_group_io_ops = REDIRECTS,
  };
  shell_processed_commands_t result = {0};
  shellsplit_test_alloc_reset();
  shell_process_status_t status =
      shell_process_commands(source, length, &limits, &result);
  size_t allocations = shellsplit_test_alloc_count();
  atomic("group I/O geometric reservation",
         status == SHELL_PROCESS_OK && result.group_io_op_count == REDIRECTS &&
             allocations < REDIRECTS);
  shell_processed_commands_free(&result);
  for (size_t i = 1; i <= allocations; ++i) {
    shellsplit_test_alloc_fail_at(i);
    status = shell_process_commands(source, length, &limits, &result);
    atomic("group I/O reservation failure is atomic",
           status == SHELL_PROCESS_ENOMEM && !result.group_io_ops &&
               !result.group_io_op_count && !result.commands && !result.groups);
    shell_processed_commands_free(&result);
  }
  /* The borrowed view charges the budget but returns no group I/O vector. */
  shell_command_t *commands = NULL;
  size_t count = 0;
  shellsplit_test_alloc_reset();
  status =
      shell_processed_commands_parse(source, length, NULL, &commands, &count);
  size_t unbounded = shellsplit_test_alloc_count();
  atomic("borrowed group I/O baseline", status == SHELL_PROCESS_OK && count);
  shell_commands_free(commands, count);
  for (size_t cap = REDIRECTS - 1; cap <= REDIRECTS; ++cap) {
    limits.max_group_io_ops = cap;
    commands = NULL;
    count = 0;
    shellsplit_test_alloc_reset();
    status = shell_processed_commands_parse(source, length, &limits, &commands,
                                            &count);
    atomic("count-only group I/O needs no metadata allocation",
           shellsplit_test_alloc_count() <= unbounded &&
               (cap == REDIRECTS ? status == SHELL_PROCESS_OK && count
                                 : status == SHELL_PROCESS_EOUTPUT_LIMIT &&
                                       !commands && !count));
    shell_commands_free(commands, count);
  }
  /* Both substitutions own one redirect. One grant is not an unlimited
   * second grant, nor should counting the second redirect allocate a row. */
  static const char nested_source[] =
      "echo \"$( { :; } >a )\" \"$( { :; } >b )\"";
  limits.max_group_io_ops = 1;
  shell_netstring_buffer_t raw = {0}, typed = {0};
  shellsplit_test_alloc_reset();
  status = shell_build_anomaly_netseqs_buffer(
      nested_source, sizeof(nested_source) - 1, &limits, &raw, &typed, &count);
  atomic("exhausted nested group budget remains exhausted",
         status == SHELL_PROCESS_EOUTPUT_LIMIT && !raw.data && !typed.data &&
             !count);
  shellsplit_test_alloc_reset();
  limits.max_group_io_ops = 2;
  status = shell_build_anomaly_netseqs_buffer(
      nested_source, sizeof(nested_source) - 1, &limits, &raw, &typed, &count);
  atomic("exact nested group budget succeeds",
         status == SHELL_PROCESS_OK && count == 3 && raw.data && typed.data);
  shell_netstring_buffer_free(&raw);
  shell_netstring_buffer_free(&typed);
  shellsplit_test_alloc_reset();
}

static void test_allocation_failures_are_atomic(void) {
  const char *source = arithmetic_nesting;
  size_t length = strlen(source);
  shell_limits_t limits = SHELL_LIMITS_DEFAULT;
  limits.strict_mode = true;
  atomic("shell_parse_fast plain",
         shell_parse_fast(source, length, &limits, &parsed) == SHELL_OK &&
             parsed.count == 1);
  /* A traversal block of the arithmetic walker is among the graph's. */
  shellsplit_test_alloc_reset();
  shell_dep_error_t plain =
      shell_dep_graph_parse(source, length, "/", NULL, &graph);
  size_t allocations = shellsplit_test_alloc_count();
  shellsplit_test_alloc_reset();
  atomic("shell_dep_graph_parse plain", plain == SHELL_DEP_OK);
  atomic("arithmetic nesting allocates traversal blocks", allocations != 0);
  shell_command_t *commands = NULL;
  size_t count = 0;
  atomic("shell_tokenize_commands plain",
         shell_tokenize_commands(source, length, &commands, &count) ==
                 SHELL_TOKENIZE_OK &&
             count == 1);
  shell_commands_free(commands, count);
  static shell_processed_commands_t processed;
  atomic("shell_process_commands plain",
         shell_process_commands(source, length, NULL, &processed) ==
                 SHELL_PROCESS_OK &&
             processed.command_count == 1);
  shell_processed_commands_free(&processed);

  /* A grouped conditional is re-parsed for its test program on the way to
   * the graph; a parse without traversal storage must not be compiled. */
  const char *conditional = conditional_nesting;
  size_t conditional_length = strlen(conditional);
  shellsplit_test_alloc_reset();
  shell_dep_error_t conditional_plain =
      shell_dep_graph_parse(conditional, conditional_length, "/", NULL, &graph);
  size_t conditional_allocations = shellsplit_test_alloc_count();
  shellsplit_test_alloc_reset();
  atomic("conditional nesting plain", conditional_plain == SHELL_DEP_OK);
  atomic("conditional nesting allocates traversal blocks",
         conditional_allocations != 0);
  shell_source_record_mark_t owned = shell_source_record_mark();
  for (size_t fail_at = 1; fail_at <= conditional_allocations; ++fail_at) {
    shell_source_stack_mark_t before = shell_source_stack_mark();
    shellsplit_test_alloc_fail_at(fail_at);
    shell_dep_error_t outcome = shell_dep_graph_parse(
        conditional, conditional_length, "/", NULL, &graph);
    atomic("shell_dep_graph_parse of conditional nesting",
           outcome == SHELL_DEP_EWORKSPACE && graph.node_count == 0);
    check("shell_dep_graph_parse of conditional nesting", conditional,
          (int)fail_at, before, owned);
    shellsplit_test_alloc_reset();
  }
  ATOMIC_SWEEP("shell_parse_fast", arithmetic_nesting,
               shell_parse_fast(source, length, &limits, &parsed), (void)0,
               outcome == SHELL_ENOMEM,
               parsed.status == SHELL_STATUS_ERROR && parsed.count == 0 &&
                   parsed.group_count == 0);
  ATOMIC_SWEEP("shell_dep_graph_parse", arithmetic_nesting,
               shell_dep_graph_parse(source, length, "/", NULL, &graph),
               (void)0, outcome == SHELL_DEP_EWORKSPACE,
               graph.node_count == 0 && graph.edge_count == 0);
  commands = NULL;
  count = 0;
  ATOMIC_SWEEP(
      "shell_tokenize_commands", arithmetic_nesting,
      shell_tokenize_commands(source, length, &commands, &count),
      (shell_commands_free(commands, count), commands = NULL, count = 0),
      outcome == SHELL_TOKENIZE_ENOMEM, !commands && !count);
  static shell_processed_commands_t failed;
  ATOMIC_SWEEP("shell_process_commands", arithmetic_nesting,
               shell_process_commands(source, length, NULL, &failed),
               shell_processed_commands_free(&failed),
               outcome == SHELL_PROCESS_ENOMEM,
               !failed.commands && failed.command_count == 0);
  /* A nested graph's walk has its frames live when a failure inside it
   * lands. Nothing of it or of the sibling after it may be published. */
  for (size_t i = 0; i < sizeof(nested_graphs) / sizeof(nested_graphs[0]);
       i++) {
    const char *nested_source = nested_graphs[i];
    ATOMIC_SWEEP("shell_dep_graph_parse of a nested graph", nested_source,
                 shell_dep_graph_parse(nested_source, strlen(nested_source),
                                       "/", NULL, &graph),
                 (void)0, outcome == SHELL_DEP_EWORKSPACE,
                 graph.node_count == 0 && graph.edge_count == 0);
  }
}

/* The preflight answers NO_FINDING only for a scan that ran to its end. A
 * traversal allocation failing inside the scan must not read as "supported".
 * The scan's task frames fit an entry's frame buffer. Padding takes a block
 * of its own, which holds no task frame, so they need blocks too; nest
 * substitutions deeply enough that
 * the lexical frames after them outgrow the spare room in those blocks: the
 * block they then need is the only allocation whose failure stops the scan
 * between its tasks, where no task of its own reports it. */
#define PREFLIGHT_NESTING 12
static char preflight_source[9 * PREFLIGHT_NESTING + 16];

static void build_preflight_source(void) {
  size_t length =
      (size_t)snprintf(preflight_source, sizeof(preflight_source), "echo ");
  for (unsigned i = 0; i < PREFLIGHT_NESTING; i++) {
    memcpy(preflight_source + length, "$(echo ", 7);
    length += 7;
  }
  preflight_source[length++] = 'x';
  for (unsigned i = 0; i < PREFLIGHT_NESTING; i++)
    preflight_source[length++] = ')';
  preflight_source[length] = '\0';
}

static void test_semantic_preflight_fails_closed(void) {
  const char *source = preflight_source;
  size_t length = strlen(source);
  atomic("shell_tokenizer_semantic_preflight plain",
         shell_tokenizer_semantic_preflight(source, length) ==
             SHELL_SEMANTIC_PREFLIGHT_NO_FINDING);
  push_padding(15900);
  shellsplit_test_alloc_reset();
  (void)shell_tokenizer_semantic_preflight(source, length);
  size_t allocations = shellsplit_test_alloc_count();
  shellsplit_test_alloc_reset();
  release_padding();
  atomic("the semantic scan allocates traversal storage", allocations != 0);
  unsigned disturbed = 0;
  shell_source_record_mark_t owned = shell_source_record_mark();
  for (size_t fail_at = 1; fail_at <= allocations; ++fail_at) {
    shell_source_stack_mark_t padded = push_padding(15900);
    shellsplit_test_alloc_fail_at(fail_at);
    shell_semantic_preflight_t preflight =
        shell_tokenizer_semantic_preflight(source, length);
    check("shell_tokenizer_semantic_preflight", source, (int)fail_at, padded,
          owned);
    release_padding();
    shellsplit_test_alloc_reset();
    if (preflight == SHELL_SEMANTIC_PREFLIGHT_NO_FINDING)
      continue;
    ++disturbed;
    atomic("shell_tokenizer_semantic_preflight under a failed allocation",
           preflight == SHELL_SEMANTIC_PREFLIGHT_NEEDS_GRAMMAR);
  }
  /* Without a disturbed scan the loop above proved nothing. */
  atomic("a failed traversal allocation reaches the semantic scan",
         disturbed != 0);
}

/* The traversal stack is a list of buffers. Its first node is the frame
 * buffer a top-level entry declares; frames that no longer fit go to heap
 * blocks chained after it, and a rewind back into the frame buffer makes
 * later pushes use it again. A nested entry reserves no buffer of its own. */
static void test_frame_buffer_list(void) {
  SHELL_SOURCE_INLINE_STORAGE(storage);
  void *frame[24];
  shell_source_stack_mark_t before[24];
  size_t on_stack = 0;
  SHELL_SOURCE_OPERATION_BEGIN(storage, "echo x", 6);
  /* Sixteen 1 KiB frames fill the buffer; the rest take blocks. */
  for (size_t i = 0; i < 24; i++) {
    before[i] = shell_source_stack_mark();
    frame[i] = shell_source_stack_push(1024, 16);
    atomic("a frame is pushed", frame[i] != NULL);
    /* Only the frame buffer has no block; a heap address has no order
     * relative to the array. */
    on_stack += shell_source_stack_mark().block == NULL;
  }
  atomic("the frame buffer takes the frames that fit",
         on_stack == SHELL_SOURCE_INLINE_STACK / 1024);
  atomic("further frames take a heap block",
         shell_source_stack_mark().block != NULL);
  /* Back in the frame buffer, pushes use it again, then the same blocks. */
  atomic("the mark lies in the frame buffer", !before[2].block);
  shell_source_stack_rewind(before[2]);
  for (size_t i = 2; i < 24; i++) {
    void *again = shell_source_stack_push(1024, 16);
    atomic("a rewound frame's place is taken again", again == frame[i]);
  }
  shell_source_stack_rewind(before[0]);
  {
    SHELL_SOURCE_INLINE_STORAGE(nested);
    atomic("a nested entry reserves one word",
           sizeof nested == sizeof(max_align_t));
    atomic("a nested entry begins",
           SHELL_SOURCE_OPERATION_BEGIN_OWNED(nested, "echo y", 6) == SHELL_OK);
    void *shared = shell_source_stack_push(8, 16);
    atomic("a nested entry shares the frame buffer", shared == storage);
    shell_source_operation_end();
  }
  shell_source_stack_rewind(before[0]);
  shell_source_operation_end();
}

/* Records are traversal storage that no rewind releases. A walk that defers
 * work queues a record from inside a nested walk, which then rewinds past
 * it: frames that later take the walk's place must leave the record alone.
 * A nested walk also keeps its records until the outermost walk ends, so a
 * task queued for an outer walk from inside a nested one outlives the
 * nested walk as well. */
static void test_records_outlive_frames(void) {
  SHELL_SOURCE_INLINE_STORAGE(storage);
  SHELL_SOURCE_OPERATION_BEGIN(storage, "echo x", 6);
  shell_source_record_mark_t none = shell_source_record_mark();
  atomic("an operation starts without records",
         none.end == sizeof storage && !none.block && !none.used);

  /* The nested walk: frames, a record queued from inside them, a rewind. */
  shell_source_stack_mark_t walk = shell_source_stack_mark();
  for (size_t i = 0; i < 4; i++)
    atomic("a frame of the walk is pushed",
           shell_source_stack_push(1024, 16) != NULL);
  shell_source_stack_mark_t deep = shell_source_stack_mark();
  shell_source_record_mark_t outer = shell_source_record_walk();
  unsigned char *task = shell_source_record_push(64, 16);
  atomic("a record is pushed", task != NULL);
  if (!task) {
    shell_source_operation_end();
    return;
  }
  memset(task, 0x5A, 64);
  shell_source_stack_mark_t after = shell_source_stack_mark();
  atomic("a record takes no frame place",
         after.block == deep.block && after.used == deep.used);
  atomic("a record takes the frame buffer's other end",
         shell_source_record_mark().end == sizeof storage - 64);
  shell_source_stack_rewind(walk);

  /* Frames over the walk's place, filled with another pattern. Sixteen fill
   * the frame buffer; the record holds 64 bytes of it, so the sixteenth
   * takes a block. */
  size_t in_buffer = 0;
  for (size_t i = 0; i < SHELL_SOURCE_INLINE_STACK / 1024; i++) {
    unsigned char *frame = shell_source_stack_push(1024, 16);
    atomic("a frame is pushed over the walk", frame != NULL);
    if (!frame)
      break;
    memset(frame, 0xA5, 1024);
    in_buffer += shell_source_stack_mark().block == NULL;
  }
  atomic("frames stop short of a record", in_buffer == 15);
  bool intact = true;
  for (size_t i = 0; i < 64; i++)
    intact &= task[i] == 0x5A;
  atomic("a record survives the frames over the walk that queued it", intact);
  /* The frames are in a block now; the room they left in the frame buffer
   * still takes records. */
  atomic("a record above frames in blocks stays in the frame buffer",
         shell_source_record_push(64, 16) != NULL &&
             !shell_source_record_mark().block &&
             shell_source_record_mark().end == sizeof storage - 128);
  shell_source_stack_rewind(walk);

  /* With the frame buffer free of frames, records fill it down to its start
   * before they take a block of their own. */
  shellsplit_test_alloc_reset();
  size_t filled = 0;
  while (!shell_source_record_mark().block && filled <= sizeof storage / 64) {
    atomic("a record is pushed", shell_source_record_push(64, 16) != NULL);
    filled++;
  }
  atomic("records fill the frame buffer before they take a block",
         filled == sizeof storage / 64 - 1);
  atomic("the record block is the only allocation",
         shellsplit_test_alloc_count() == 1);

  /* A nested walk takes a record too large for the block in use, and the
   * outer walk queues one from inside it. */
  shell_source_stack_block_t *small_block = shell_source_record_mark().block;
  shell_source_record_mark_t nested = shell_source_record_walk();
  atomic("a record too large for the block in use takes another",
         shell_source_record_push(4100, 16) != NULL &&
             shellsplit_test_alloc_count() == 2);
  shell_source_stack_block_t *large_block = shell_source_record_mark().block;
  atomic("the larger record takes a block of its own",
         large_block != small_block);
  unsigned char *queued = shell_source_record_push(64, 16);
  atomic("the outer walk queues a record from inside the nested one",
         queued != NULL && shellsplit_test_alloc_count() == 2);
  if (queued)
    memset(queued, 0x3C, 64);
  shell_source_record_mark_t held = shell_source_record_mark();
  shell_source_record_release(nested);
  atomic("a nested walk keeps the records taken inside it",
         same_records(shell_source_record_mark(), held));
  intact = true;
  if (queued)
    for (size_t i = 0; i < 64; i++)
      intact &= queued[i] == 0x3C;
  atomic("the record queued for the outer walk is whole after the nested "
         "walk ends",
         intact);
  shell_source_record_release(outer);
  atomic("the outermost walk's release restores its mark",
         same_records(shell_source_record_mark(), outer));

  /* The blocks stay for the next walk. Its records fill the frame buffer
   * again before they need a block, and they then take the blocks the
   * earlier walks left, in order. */
  shell_source_record_mark_t later = shell_source_record_walk();
  bool refilled = true;
  for (size_t i = 0; i < outer.end / 64; i++)
    refilled &= shell_source_record_push(64, 16) != NULL;
  atomic("the next walk's records fill the frame buffer again",
         refilled && shell_source_record_mark().end == 0 &&
             !shell_source_record_mark().block &&
             shellsplit_test_alloc_count() == 2);
  atomic("a record past the frame buffer takes the first block an earlier "
         "walk left",
         shell_source_record_push(64, 16) != NULL &&
             shell_source_record_mark().block == small_block &&
             shellsplit_test_alloc_count() == 2);
  size_t in_block = 0;
  while (shell_source_record_mark().block == small_block &&
         in_block < sizeof storage / 64) {
    atomic("a record is pushed", shell_source_record_push(64, 16) != NULL);
    in_block++;
  }
  atomic("records fill that block before they take the second one an "
         "earlier walk left",
         in_block > 0 && shell_source_record_mark().block == large_block &&
             shellsplit_test_alloc_count() == 2);
  shell_source_record_release(later);
  atomic("a walk outside other walks releases its records",
         same_records(shell_source_record_mark(), outer));
  shell_source_stack_rewind(walk);
  shell_source_operation_end();
  atomic("an operation's records end with it",
         same_records(shell_source_record_mark(),
                      (shell_source_record_mark_t){0, NULL, 0}));

  /* A record block that cannot be allocated fails like a frame that cannot
   * be pushed: no storage, and a failure that stays with the operation. */
  SHELL_SOURCE_OPERATION_BEGIN(storage, "echo x", 6);
  for (size_t i = 0; i < SHELL_SOURCE_INLINE_STACK / 1024; i++)
    atomic("a frame fills the frame buffer",
           shell_source_stack_push(1024, 16) != NULL);
  shell_source_record_mark_t full = shell_source_record_mark();
  shellsplit_test_alloc_fail_at(1);
  atomic("a record whose block cannot be allocated returns no storage",
         shell_source_record_push(64, 16) == NULL);
  atomic("the failed record leaves the records as they were",
         same_records(shell_source_record_mark(), full));
  atomic("the failed record fails the operation",
         shell_source_allocation_failed());
  shellsplit_test_alloc_reset();
  shell_source_stack_rewind(walk);
  shell_source_operation_end();

  /* Outside an operation there is no frame buffer and nothing to keep a
   * block: a record takes one and its walk's release gives it back. */
  shell_source_record_mark_t outside = shell_source_record_walk();
  shellsplit_test_alloc_reset();
  atomic("a record outside an operation takes a block",
         shell_source_record_push(64, 16) != NULL &&
             shell_source_record_mark().block != NULL &&
             shellsplit_test_alloc_count() == 1);
  atomic("a record outside an operation takes a block of its own",
         shell_source_record_push(8192, 16) != NULL &&
             shellsplit_test_alloc_count() == 2);
  shell_source_record_release(outside);
  atomic("a release outside an operation gives the blocks back",
         same_records(shell_source_record_mark(), outside));
}

/* One-shot allocator failures are sticky for a source operation. Restoring
 * speculative limits cannot revive a failed traversal or consume more arena
 * storage. Cleanup, then a fresh operation, must still work. */
static void test_sticky_storage_failure(void) {
  static const char source[] = "echo x";
  for (unsigned record = 0; record < 2; ++record) {
    SHELL_SOURCE_INLINE_STORAGE(storage);
    SHELL_SOURCE_OPERATION_BEGIN(storage, source, sizeof(source) - 1);
    shell_source_stack_mark_t frames = shell_source_stack_mark();
    shell_source_record_mark_t records = shell_source_record_walk();
    size_t scratch = shell_source_scratch_mark();
    shell_source_limits_t before = shell_source_limits_save();
    size_t large = SHELL_SOURCE_INLINE_STACK + 1;
    shellsplit_test_alloc_fail_at(1);
    void *failed = record ? shell_source_record_push(large, 1)
                          : shell_source_stack_push(large, 1);
    atomic("the traversal spill fails", failed == NULL);
    shell_source_limits_restore(before);
    atomic("the allocation failure survives speculative limit replay",
           shell_source_resource_error() == SHELL_ENOMEM);
    atomic("no new frame after an allocation failure",
           shell_source_stack_push(large, 1) == NULL);
    atomic("no inline frame after an allocation failure",
           shell_source_stack_push(1, 1) == NULL);
    atomic("no new record after an allocation failure",
           shell_source_record_push(large, 1) == NULL);
    atomic("no inline record after an allocation failure",
           shell_source_record_push(1, 1) == NULL);
    atomic("no scratch after an allocation failure",
           shell_source_scratch_take(1) == NULL &&
               shell_source_scratch_mark() == scratch);
    atomic("no allocation after a sticky allocation failure",
           shellsplit_test_alloc_count() == 1 &&
               !shellsplit_test_alloc_after_resource_failure());
    check("sticky failure", source, 1, frames, records);
    shell_source_stack_rewind(frames);
    shell_source_record_release(records);
    shell_source_operation_end();
    shellsplit_test_alloc_reset();
    SHELL_SOURCE_OPERATION_BEGIN(storage, source, sizeof(source) - 1);
    frames = shell_source_stack_mark();
    atomic("fresh operation can reserve a frame",
           shell_source_stack_push(1, 1) != NULL);
    shell_source_stack_rewind(frames);
    shell_source_operation_end();
  }
}

typedef void (*held_call_t)(const char *source, size_t length);

static void held_features(const char *source, size_t length) {
  (void)shell_tokenizer_body_features(source, length);
}

static void held_syntax(const char *source, size_t length) {
  (void)shell_tokenizer_syntax_status(source, length, 1);
}

static void held_tokenize(const char *source, size_t length) {
  shell_command_t *commands = NULL;
  size_t count = 0;
  (void)shell_tokenize_commands(source, length, &commands, &count);
  shell_commands_free(commands, count);
}

/* Every node limit of a graph: from none of its nodes to all of them. */
static void held_node_limits(const char *source, size_t length) {
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  (void)shell_dep_graph_parse(source, length, "/", &limits, &graph);
  uint32_t full = graph.node_count;
  for (uint32_t limit = 0; limit <= full; limit++) {
    limits.max_nodes = limit;
    (void)shell_dep_graph_parse(source, length, "/", &limits, &graph);
  }
}

/* The walkers that defer work must release the records they took, also when
 * an allocation fails inside them. Inside a caller's operation that shows
 * after the call; an operation of the call's own resets its records when it
 * ends, which would hide a record a walker kept. */
static void run_held(const char *api, held_call_t call, const char *source,
                     size_t length) {
  size_t allocations = 0;
  for (size_t fail_at = 0; fail_at == 0 || fail_at <= allocations; ++fail_at) {
    SHELL_SOURCE_INLINE_STORAGE(storage);
    shellsplit_test_alloc_reset();
    shellsplit_test_alloc_fail_at(fail_at);
    /* The operation's own allocation can be the one that fails. */
    if (SHELL_SOURCE_OPERATION_BEGIN_OWNED(storage, source, length) != SHELL_OK)
      continue;
    shell_source_stack_mark_t before = shell_source_stack_mark();
    shell_source_record_mark_t owned = shell_source_record_mark();
    call(source, length);
    check(api, source, (int)fail_at, before, owned);
    shell_source_operation_end();
    if (!fail_at)
      allocations = shellsplit_test_alloc_count();
  }
  shellsplit_test_alloc_reset();
}

static void run_held_all(const char *source, size_t length) {
  run_held("shell_tokenizer_body_features", held_features, source, length);
  run_held("shell_tokenizer_syntax_status", held_syntax, source, length);
  run_held("shell_tokenize_commands", held_tokenize, source, length);
}

static void test_public_calls_leave_the_stack(void) {
  build_arithmetic_nesting();
  for (size_t p = 0; p < sizeof(padding_sizes) / sizeof(padding_sizes[0]);
       ++p) {
    run_released(arithmetic_nesting, strlen(arithmetic_nesting),
                 padding_sizes[p]);
    run_owned(arithmetic_nesting, strlen(arithmetic_nesting), padding_sizes[p]);
  }
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i)
    run_held_all(sources[i], strlen(sources[i]));
  for (size_t i = 0; i < sizeof(nested) / sizeof(nested[0]); ++i)
    run_held_all(nested[i], strlen(nested[i]));
  run_held_all(wide, strlen(wide));
  for (size_t i = 0; i < sizeof(nested_graphs) / sizeof(nested_graphs[0]);
       i++) {
    run_held_all(nested_graphs[i], strlen(nested_graphs[i]));
    run_held("shell_dep_graph_parse under node limits", held_node_limits,
             nested_graphs[i], strlen(nested_graphs[i]));
  }
  for (size_t p = 0; p < sizeof(padding_sizes) / sizeof(padding_sizes[0]);
       ++p) {
    size_t padding = padding_sizes[p];
    for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
      const char *source = sources[i];
      size_t length = strlen(source);
      run_released(source, length, padding);
      run_owned(source, length, padding);
    }
    for (size_t i = 0; i < sizeof(nested) / sizeof(nested[0]); ++i) {
      const char *source = nested[i];
      size_t length = strlen(source);
      run_released(source, length, padding);
      run_owned(source, length, padding);
    }
    run_released(wide, strlen(wide), padding);
    run_owned(wide, strlen(wide), padding);
    for (size_t i = 0; i < sizeof(nested_graphs) / sizeof(nested_graphs[0]);
         i++) {
      run_released(nested_graphs[i], strlen(nested_graphs[i]), padding);
      run_owned(nested_graphs[i], strlen(nested_graphs[i]), padding);
    }
  }
}

/* A scan stopped by its work budget is not a completed redirect or a
 * definite classification of an empty process fragment. */
static void test_interrupted_redirect_and_process_probes(void) {
  static const char *const redirects[] = {
      ">a x",         ">a \\\nx",      ">a >b x",     ">a \\\n",
      ">a >\\\nb",    "  >a |\\\n& x", ">a |\\\n| x", ">a |   x",
      ">$(echo x) x", ">a$(echo x) x", "&\\\n>x",     "echo a \\\nx",
  };
  for (size_t j = 0; j < sizeof(redirects) / sizeof(redirects[0]); ++j) {
    const char *s = redirects[j];
    size_t n = strlen(s);
    for (size_t budget = 0; budget < 500; ++budget) {
      shell_source_operation_begin(s, n);
      shell_source_work_limit(budget);
      bool list = shell_source_redirect_list_before_group(s, 0, n);
      if (shell_source_resource_error() != SHELL_OK)
        atomic("interrupted redirect list", !list);
      shell_source_operation_end();
      shell_source_operation_begin(s, n);
      shell_source_work_limit(budget);
      shell_source_compound_tail_t tail =
          shell_source_parse_compound_tail(s, n, 0);
      if (shell_source_resource_error() != SHELL_OK)
        atomic("interrupted compound tail",
               !tail.redirect_end && !tail.next_stage && !tail.has_pipeline &&
                   tail.pipe_mode == SHELL_PIPE_MODE_NONE);
      shell_source_operation_end();
      shell_source_operation_begin(s, n);
      shell_source_work_limit(budget);
      size_t after = shell_source_skip_redirect(s, 0, n);
      atomic("redirect extent contained", after <= n);
      if (shell_source_resource_error() != SHELL_OK)
        atomic("interrupted redirect extent", !after);
      shell_source_operation_end();
    }
  }
  static const char combined[] = "&\\\n>x";
  for (size_t budget = 0; budget < 20; ++budget) {
    shell_source_operation_begin(combined, sizeof(combined) - 1);
    shell_source_work_limit(budget);
    size_t after;
    bool duplicate;
    shell_token_type_t type = shell_source_redirect_operator(
        combined, sizeof(combined) - 1, 0, &after, &duplicate);
    atomic("combined output extent contained", after < sizeof(combined));
    if (shell_source_resource_error() != SHELL_OK)
      atomic("combined output replay refusal",
             type == SHELL_TOKEN_END && !after);
    shell_source_operation_end();
  }
  static const char *const processes[] = {
      "<(   )", "<\\\n(   )", "x<( # comment\n )", "x<(   )z", "<(\\\n)",
  };
  for (size_t j = 0; j < sizeof(processes) / sizeof(processes[0]); ++j) {
    const char *s = processes[j];
    for (size_t budget = 0; budget < 100; ++budget) {
      shell_source_operation_begin(s, strlen(s));
      shell_source_work_limit(budget);
      atomic("empty process substitution does not execute",
             !shell_source_word_has_executable_substitution(s, strlen(s)));
      shell_source_operation_end();
    }
  }
  static const char normal[] = ">a |& x";
  shell_source_operation_begin(normal, sizeof(normal) - 1);
  shell_source_compound_tail_t tail =
      shell_source_parse_compound_tail(normal, sizeof(normal) - 1, 0);
  atomic("ordinary redirect and pipeline retained",
         tail.redirect_end == 2 && tail.has_pipeline && tail.next_stage == 6);
  shell_source_operation_end();
}

static shell_expand_status_t
refusing_expansion(const shell_expand_word_request_t *request,
                   const char **netargv, size_t *length, void *context) {
  (void)request;
  size_t *calls = context;
  ++*calls;
  *netargv = *calls == 1 ? "bad" : "1:q,";
  *length = *calls == 1 ? 3 : 4;
  return SHELL_EXPAND_RESOLVED;
}

static void test_expansion_cache_refusal_and_layout(void) {
  static const char source[] = "echo $x $y";
  size_t n = sizeof(source) - 1, size = 0;
  if (!shell_expand_cache_size(n, &size)) {
    atomic("cache measurement", false);
    return;
  }
  size += shell_dep_workspace_alignment();
  void *workspace = malloc(size);
  if (!workspace) {
    atomic("cache test workspace", false);
    return;
  }
  shell_expand_cache_t cache;
  void *tail = NULL;
  size_t tail_size = 0, calls = 0;
  bool initialized =
      shell_expand_cache_init(refusing_expansion, &calls, source, n, false,
                              workspace, size, &cache, &tail, &tail_size);
  atomic("cache layout", initialized);
  if (initialized) {
    atomic("cache tail aligned and contained",
           (uintptr_t)tail % shell_dep_workspace_alignment() == 0 &&
               (char *)tail >= (char *)workspace &&
               (char *)tail + tail_size == (char *)workspace + size);
    shell_dep_expand_request_t request = {
        .word = source + 5,
        .word_length = 2,
        .owner = source,
        .owner_length = n,
        .purpose = SHELL_EXPAND_WORD_ARGUMENT,
        .eligible = true,
    };
    shell_source_operation_begin(source, n);
    atomic("malformed expansion rejected",
           !shell_expand_resolve(&request, &cache) &&
               cache.error == SHELL_DEP_EEXPAND && !cache.count && calls == 1);
    request.word = source + 8;
    atomic("refused cache does not resume application resolution",
           !shell_expand_resolve(&request, &cache) &&
               cache.error == SHELL_DEP_EEXPAND && !cache.count && calls == 1);
    shell_source_operation_end();
    /* The failure is sticky only within one evaluation. A fresh cache
     * explicitly retries and retains its successful immutable entry. */
    calls = 1;
    initialized =
        shell_expand_cache_init(refusing_expansion, &calls, source, n, false,
                                workspace, size, &cache, &tail, &tail_size);
    atomic("cache explicit retry initialization", initialized);
    if (initialized) {
      shell_source_operation_begin(source, n);
      const shell_dep_word_value_t *value =
          shell_expand_resolve(&request, &cache);
      atomic("fresh cache resolves and reuses a successful value",
             value && value->resolved && value->first_length == 1 &&
                 value->first[0] == 'q' && cache.count == 1 &&
                 cache.error == SHELL_DEP_OK &&
                 shell_expand_lookup(&cache, request.word) == value &&
                 shell_expand_resolve(&request, &cache) == value && calls == 2);
      shell_source_operation_end();
    }
  }
  /* Internal sizing contract hardening, not a script-sized input. */
  size_t measured = 17;
  atomic("overflowed cache measurement refused",
         !shell_expand_cache_size(SIZE_MAX, &measured) && !measured);
  atomic("undersized cache layout refused",
         !shell_expand_cache_init(NULL, NULL, source, n, false, workspace, 1,
                                  &cache, &tail, &tail_size));
  free(workspace);
}

static void test_transform_original_budget_preflight(void) {
  static const char source[] = "echo abc";
  shell_command_t *commands = NULL;
  size_t count = 0;
  if (shell_tokenize_commands(source, sizeof(source) - 1, &commands, &count) !=
          SHELL_TOKENIZE_OK ||
      count != 1) {
    atomic("transform fixture", false);
    shell_commands_free(commands, count);
    return;
  }
  shell_transform_limits_t limits = {SIZE_MAX, 0};
  shell_transformed_command_t *result = NULL;
  shellsplit_test_alloc_reset();
  shell_transform_status_t status =
      shell_transform_command(commands, &limits, &result);
  atomic("impossible original budget avoids construction",
         status == SHELL_TRANSFORM_EOUTPUT_LIMIT && !result &&
             !shellsplit_test_alloc_count());
  shell_transformed_command_free(result);
  result = NULL;
  shellsplit_test_alloc_fail_at(1);
  status = shell_transform_command(commands, &limits, &result);
  atomic("impossible original budget precedes allocation failure",
         status == SHELL_TRANSFORM_EOUTPUT_LIMIT && !result &&
             !shellsplit_test_alloc_count());
  shell_transformed_command_free(result);
  shellsplit_test_alloc_reset();
  shell_commands_free(commands, count);
}

/* Resource refusal is neither a complete lexical extent nor a diagnostic
 * recovery element. Repeated probes use independent operations so a cached
 * success cannot hide the exact work boundary under test. */
static void test_interrupted_word_and_array_probes(void) {
  static const char *const words[] = {
      "<\\\n(x)",  ">\\\n(x)",  "<\\\nfoo", ">\\\nfoo",
      "a<\\\n(x)", "x>\\\n(x)", "$\\\n[1]",
  };
  for (size_t j = 0; j < sizeof(words) / sizeof(words[0]); ++j) {
    const char *s = words[j];
    size_t n = strlen(s);
    for (size_t budget = 0; budget < 100; ++budget) {
      shell_source_operation_begin(s, n);
      shell_source_work_limit(budget);
      size_t after = SIZE_MAX;
      bool complete = shell_source_skip_shell_word(s, n, 0, &after);
      if (shell_source_resource_error() != SHELL_OK)
        atomic("interrupted word extent not published",
               !complete && after == SIZE_MAX);
      else if (complete)
        atomic("complete word extent contained", after <= n);
      shell_source_operation_end();
    }
  }
  static const char *const arrays[] = {
      "[a b]=foo [c]=x", "[a]=\\\nx",  "[a]=foo", "foo\\\nbar", "abc ",
      "[a]\\\n=x",       "[a]+\\\n=x",
  };
  for (size_t j = 0; j < sizeof(arrays) / sizeof(arrays[0]); ++j) {
    const char *s = arrays[j];
    size_t n = strlen(s);
    for (size_t budget = 0; budget < 200; ++budget) {
      shell_source_operation_begin(s, n);
      shell_source_work_limit(budget);
      shell_source_array_elements_t it = {0};
      shell_source_array_element_t element = {SIZE_MAX, SIZE_MAX, SIZE_MAX,
                                              false};
      bool complete = shell_source_next_array_element(s, n, &it, &element);
      if (shell_source_resource_error() != SHELL_OK)
        atomic("interrupted array element is transactional",
               !complete && it.position == 0 && element.start == SIZE_MAX &&
                   element.value == SIZE_MAX && element.end == SIZE_MAX &&
                   !element.word);
      else if (complete)
        atomic("complete array element extent contained",
               element.start <= element.value && element.value <= element.end &&
                   element.end <= n && it.position == element.end &&
                   it.position > 0);
      shell_source_operation_end();
    }
  }
  static const char *const assignments[] = {
      "a[1]=\\\n(x)", "a[1]=\\\nx", "a[1]\\\n=x",
      "a[1]+\\\n=x",  "a=\\\nx",    "a=\\\n(x)",
  };
  for (size_t j = 0; j < sizeof(assignments) / sizeof(assignments[0]); ++j) {
    const char *s = assignments[j];
    size_t n = strlen(s);
    for (size_t budget = 0; budget < 200; ++budget) {
      shell_source_operation_begin(s, n);
      shell_source_work_limit(budget);
      size_t end = SIZE_MAX;
      array_word_t array =
          shell_tokenizer_array_assignment_probe(s, n, 0, true, &end);
      if (shell_source_resource_error() != SHELL_OK)
        atomic("interrupted array assignment not classified",
               array == ARRAY_WORD_NONE && end == SIZE_MAX);
      shell_source_operation_end();
      shell_source_operation_begin(s, n);
      shell_source_work_limit(budget);
      bool assignment = false;
      end = SIZE_MAX;
      shell_source_prefix_word_status_t status =
          shell_source_frame_prefix_word(s, n, 0, &end, &assignment);
      if (shell_source_resource_error() != SHELL_OK)
        atomic("interrupted prefix word not published",
               status != SHELL_SOURCE_PREFIX_WORD_COMPLETE && !assignment &&
                   end == SIZE_MAX);
      shell_source_operation_end();
    }
  }
  static const char *const selectors[] = {
      "#?\\\n}", "#?}", "!\\\nx}", "x\\\n}", "\\\nx}", "#\\\n}",
  };
  for (size_t j = 0; j < sizeof(selectors) / sizeof(selectors[0]); ++j) {
    const char *s = selectors[j];
    size_t n = strlen(s);
    for (size_t budget = 0; budget < 50; ++budget) {
      shell_source_operation_begin(s, n);
      shell_source_work_limit(budget);
      size_t after = 0;
      bool indirect, length_operator;
      shell_source_parameter_status_t status = shell_source_skip_parameter_head(
          s, n, 0, &after, &indirect, &length_operator);
      atomic("parameter head extent contained", after <= n);
      if (shell_source_resource_error() != SHELL_OK)
        atomic("interrupted parameter head is a refusal",
               status == SHELL_SOURCE_PARAMETER_MALFORMED);
      shell_source_operation_end();
    }
  }
  static const char *const files[] = {
      "<x\\\n;",
      "<file # comment",
      "<file; # comment",
      "0<file\\\n",
  };
  for (size_t j = 0; j < sizeof(files) / sizeof(files[0]); ++j) {
    const char *s = files[j];
    size_t n = strlen(s);
    for (size_t budget = 0; budget < 100; ++budget) {
      shell_source_operation_begin(s, n);
      shell_source_work_limit(budget);
      size_t start = SIZE_MAX, end = SIZE_MAX;
      bool file = shell_source_file_substitution(s, n, &start, &end);
      if (shell_source_resource_error() != SHELL_OK)
        atomic("interrupted file substitution not classified",
               !file && start == SIZE_MAX && end == SIZE_MAX);
      shell_source_operation_end();
    }
  }

  /* A complete-source final backslash can be recovered, but not after the
   * initial scan was interrupted. In particular its empty clipped prefix
   * costs no work and must not hide a refusal. */
  static const char lone_backslash[] = "\\";
  for (size_t budget = 0; budget < 10; ++budget) {
    shell_source_operation_begin(lone_backslash, 1);
    shell_source_work_limit(budget);
    size_t after = SIZE_MAX;
    bool complete =
        shell_source_skip_complete_shell_word(lone_backslash, 1, 0, &after);
    if (shell_source_work_exhausted())
      atomic("interrupted final backslash recovery not published",
             !complete && after == SIZE_MAX);
    else
      atomic("complete-source backslash recovery retained",
             complete && after == 1);
    shell_source_operation_end();
  }

  /* Successful results and genuine malformed-element recovery must survive. */
  const char *s = assignments[0];
  shell_source_operation_begin(s, strlen(s));
  size_t end = 0;
  atomic("ordinary indexed compound assignment",
         shell_tokenizer_array_assignment_probe(s, strlen(s), 0, true, &end) ==
                 ARRAY_WORD_COMPOUND &&
             end == 7);
  shell_source_operation_end();
  s = assignments[4];
  shell_source_operation_begin(s, strlen(s));
  bool assignment = false;
  atomic("ordinary prefix assignment",
         shell_source_frame_prefix_word(s, strlen(s), 0, &end, &assignment) ==
                 SHELL_SOURCE_PREFIX_WORD_COMPLETE &&
             assignment && end == strlen(s));
  shell_source_operation_end();
  s = arrays[0];
  shell_source_operation_begin(s, strlen(s));
  shell_source_array_elements_t it = {0};
  shell_source_array_element_t element;
  atomic("ordinary indexed array element",
         shell_source_next_array_element(s, strlen(s), &it, &element) &&
             element.word && element.value == 6 && element.end == 9);
  atomic("next indexed array element",
         shell_source_next_array_element(s, strlen(s), &it, &element) &&
             element.word && element.end == strlen(s));
  shell_source_operation_end();
  s = "[unfinished";
  shell_source_operation_begin(s, strlen(s));
  it.position = 0;
  atomic("genuine array recovery element retained",
         shell_source_next_array_element(s, strlen(s), &it, &element) &&
             !element.word && element.end == strlen(s) &&
             shell_source_resource_error() == SHELL_OK);
  shell_source_operation_end();
  s = selectors[0];
  shell_source_operation_begin(s, strlen(s));
  bool indirect, length_operator;
  atomic("special parameter length selector retained",
         shell_source_skip_parameter_head(s, strlen(s), 0, &end, &indirect,
                                          &length_operator) ==
                 SHELL_SOURCE_PARAMETER_COMPLETE &&
             length_operator && !indirect);
  shell_source_operation_end();
  s = files[0];
  shell_source_operation_begin(s, strlen(s));
  size_t start = 0;
  atomic("ordinary file substitution retained",
         shell_source_file_substitution(s, strlen(s), &start, &end) &&
             start == 1 && end == 4);
  shell_source_operation_end();
}

/* The scheduler receives a concrete child opener, not a cursor obtained by
 * replaying recognition after the source work budget has expired. */
static void test_legacy_arithmetic_child_opener(void) {
  static const char *const sources[] = {"$\\\n[1]", "$(($\\\n[1]))"};
  for (size_t j = 0; j < sizeof(sources) / sizeof(sources[0]); ++j) {
    const char *s = sources[j];
    size_t n = strlen(s);
    bool reached = false;
    for (size_t budget = 0; budget < 100; ++budget) {
      shell_source_operation_begin(s, n);
      shell_source_work_limit(budget);
      shell_source_scan_frame_t frame = {.kind = j ? SHELL_SCAN_ARITHMETIC
                                                   : SHELL_SCAN_WORD,
                                         .cursor = j ? 3 : 0,
                                         .depth = 1,
                                         .child_start = SIZE_MAX};
      size_t after = 0;
      shell_source_scan_step_t step =
          j ? shell_source_scan_arithmetic_frame(s, n, &frame, &after)
            : shell_source_scan_word_frame(s, n, &frame, false, &after);
      if (step == SHELL_SCAN_ARRAY) {
        atomic("legacy arithmetic child starts at recognized bracket",
               frame.child_start < n && s[frame.child_start] == '[' &&
                   !shell_source_work_exhausted());
        reached |= frame.child_start < n && s[frame.child_start] == '[';
      }
      shell_source_operation_end();
    }
    atomic("legacy arithmetic framing remains reachable", reached);
  }
}

/* These helpers distinguish successful recognition (including a negative
 * expansion classification) from resource refusal. Use fresh operations so
 * previously cached boundaries cannot hide an interrupted lookahead. */
static void test_interrupted_header_probes(void) {
  static const char *const negators[] = {"!\\\nx", "!<\\\n(x)", "!>\\\n(x)"};
  static const char *const expansions[] = {"$\\\n(x)", "$\\\n{a}", "$\\\n[1]",
                                           "$\\\nfoo"};
  static const char *const identifiers[] = {"a\\\nx", "a\\\n[1]"};
  static const char *const selectors[] = {"x<\\\n", "x<\\\n(x)", "x>\\\n"};
  static const char *const documents[] = {"<<EOF\nhi\nEOF\n", "<<EOF\nhi\nEO",
                                          "<<EOF\nhi\nEOF"};
  for (size_t budget = 0; budget < 300; ++budget) {
    for (size_t j = 0; j < sizeof(negators) / sizeof(*negators); ++j) {
      const char *s = negators[j];
      shell_source_operation_begin(s, strlen(s));
      shell_source_work_limit(budget);
      size_t after = 0;
      bool ok = shell_source_match_pipeline_negator(s, strlen(s), 0, &after);
      if (shell_source_work_exhausted())
        atomic("negator refusal leaves boundary unchanged", !ok && !after);
      shell_source_operation_end();
    }
    for (size_t j = 0; j < sizeof(expansions) / sizeof(*expansions); ++j) {
      const char *s = expansions[j];
      shell_source_operation_begin(s, strlen(s));
      shell_source_work_limit(budget);
      size_t after = 0;
      bool recognized = false;
      bool ok = shell_source_skip_double_quote_expansion(s, strlen(s), 0,
                                                         &recognized, &after);
      if (shell_source_work_exhausted())
        atomic("interrupted quoted opener is not ordinary text", !ok);
      shell_source_operation_end();
    }
    for (size_t j = 0; j < sizeof(identifiers) / sizeof(*identifiers); ++j) {
      const char *s = identifiers[j];
      shell_source_operation_begin(s, strlen(s));
      shell_source_work_limit(budget);
      size_t end = shell_source_prefix_identifier_end(s, strlen(s), 0);
      if (shell_source_work_exhausted())
        atomic("identifier refusal returns initial position", end == 0);
      shell_source_operation_end();
    }
    for (size_t j = 0; j < sizeof(selectors) / sizeof(*selectors); ++j) {
      const char *s = selectors[j];
      shell_source_operation_begin(s, strlen(s));
      shell_source_work_limit(budget);
      shell_source_case_header_t header = {0};
      shell_source_case_header_status_t status =
          shell_source_case_read_selector(s, strlen(s), 0, &header);
      if (shell_source_work_exhausted())
        atomic("interrupted case selector is not complete",
               status != SHELL_SOURCE_CASE_COMPLETE &&
                   !header.selector_complete);
      shell_source_operation_end();
    }
    for (size_t j = 0; j < sizeof(documents) / sizeof(*documents); ++j) {
      const char *s = documents[j];
      shell_source_operation_begin(s, strlen(s));
      shell_source_work_limit(budget);
      size_t after = 0;
      bool complete = false;
      bool ok = shell_source_skip_heredoc_sequence(s, strlen(s), 0, &after,
                                                   &complete);
      if (shell_source_work_exhausted())
        atomic("interrupted document framing is refused", !ok && !complete);
      shell_source_operation_end();
    }
  }
  /* Resource-free controls must still distinguish complete, incomplete, and
   * negative recognition, rather than unconditionally refusing the fixture. */
  const char *s = "!\\\n echo";
  shell_source_operation_begin(s, strlen(s));
  size_t after = 0;
  atomic("ordinary pipeline negator remains recognized",
         shell_source_match_pipeline_negator(s, strlen(s), 0, &after) &&
             after == 1);
  shell_source_operation_end();
  s = expansions[3];
  shell_source_operation_begin(s, strlen(s));
  bool recognized = true;
  atomic("ordinary dollar text remains a negative expansion match",
         shell_source_skip_double_quote_expansion(s, strlen(s), 0, &recognized,
                                                  &after) &&
             !recognized);
  shell_source_operation_end();
  s = identifiers[1];
  shell_source_operation_begin(s, strlen(s));
  atomic("identifier retains its logical boundary",
         shell_source_prefix_identifier_end(s, strlen(s), 0) == 3);
  shell_source_operation_end();
  s = "x in";
  shell_source_operation_begin(s, strlen(s));
  shell_source_case_header_t header = {0};
  atomic("complete selector remains complete",
         shell_source_case_read_selector(s, strlen(s), 0, &header) ==
                 SHELL_SOURCE_CASE_COMPLETE &&
             header.selector_complete && header.selector_end == 1);
  shell_source_operation_end();
  for (size_t j = 0; j < sizeof(documents) / sizeof(*documents); ++j) {
    s = documents[j];
    shell_source_operation_begin(s, strlen(s));
    bool complete = false;
    atomic("genuine received document framing retained",
           shell_source_skip_heredoc_sequence(s, strlen(s), 0, &after,
                                              &complete) &&
               complete == (j != 1) && after == strlen(s));
    shell_source_operation_end();
  }
}

/* The original spelling alone may exceed the cap before workspace sizing,
 * and original token copies count separately in the aggregate output. */
static void test_transform_mandatory_output_preflight(void) {
  static const struct {
    const char *source;
    size_t total;
  } cases[] = {{"echo abc", 8}, {"echo '[['", 0}, {"echo '<<'", 0}};
  for (size_t j = 0; j < sizeof(cases) / sizeof(*cases); ++j) {
    const char *s = cases[j].source;
    shell_command_t *commands = NULL;
    size_t count = 0;
    if (shell_tokenize_commands(s, strlen(s), &commands, &count) !=
            SHELL_TOKENIZE_OK ||
        count != 1) {
      atomic("mandatory output fixture tokenized", false);
      shell_commands_free(commands, count);
      continue;
    }
    shell_transform_limits_t limits = {SIZE_MAX, cases[j].total};
    for (size_t fail = 0; fail <= 1; ++fail) {
      shellsplit_test_alloc_reset();
      if (fail)
        shellsplit_test_alloc_fail_at(fail);
      shell_transformed_command_t *out = NULL;
      shell_transform_status_t status =
          shell_transform_command(commands, &limits, &out);
      atomic("mandatory output cap precedes allocation",
             status == SHELL_TRANSFORM_EOUTPUT_LIMIT && !out &&
                 !shellsplit_test_alloc_count());
      shell_transformed_command_free(out);
    }
    shellsplit_test_alloc_reset();
    shell_transformed_command_t *out = NULL;
    atomic("valid transform succeeds after cap refusal",
           shell_transform_command(commands, NULL, &out) ==
                   SHELL_TRANSFORM_OK &&
               out && !strcmp(out->original_command, s));
    shell_transformed_command_free(out);
    shell_commands_free(commands, count);
  }
}

/* An interrupted case/coprocess lookahead must not establish a grammar
 * decision. These tests use fresh operations at each work boundary. */
static void test_interrupted_case_and_coproc_headers(void) {
  static const char *const keywords[] = {"in\\\nx", "in<\\\n(x)", "i\\\nn\\\n",
                                         "in\\\n", "in\\\n<"};
  static const char *const arms[] = {"esac\\\nx", "es\\\nac", "(  x)",
                                     "(\\\nx)", "  x)"};
  static const char *const patterns[] = {"x|\\\ny)", "x|  y)", "x<\\\n",
                                         "x<\\\n(y)"};
  static const char *const coprocs[] = {"name a[1]\\\nx", "name a[1]\\\n+=x",
                                        "name a[1]\\\n", "name a[1]+\\\n=x"};
  for (size_t budget = 0; budget < 300; ++budget) {
    for (size_t i = 0; i < sizeof(keywords) / sizeof(*keywords); ++i) {
      const char *s = keywords[i];
      shell_source_operation_begin(s, strlen(s));
      shell_source_work_limit(budget);
      shell_source_case_header_t header = {.end = strlen(s)};
      shell_source_case_header_status_t status =
          shell_source_case_read_in(s, strlen(s), 0, &header);
      if (shell_source_work_exhausted())
        atomic("interrupted in probe is not a syntax decision",
               status == SHELL_SOURCE_CASE_INCOMPLETE &&
                   header.end == strlen(s));
      shell_source_operation_end();
    }
    for (size_t i = 0; i < sizeof(arms) / sizeof(*arms); ++i) {
      const char *s = arms[i];
      shell_source_operation_begin(s, strlen(s));
      shell_source_work_limit(budget);
      shell_source_case_arm_t arm;
      shell_source_case_arm_boundary_t status =
          shell_source_case_arm_begin(s, strlen(s), 0, &arm);
      if (shell_source_work_exhausted())
        atomic("interrupted case arm cannot request a pattern",
               status == SHELL_SOURCE_CASE_ARM_INCOMPLETE);
      shell_source_operation_end();
    }
    for (size_t i = 0; i < sizeof(patterns) / sizeof(*patterns); ++i) {
      const char *s = patterns[i];
      shell_source_operation_begin(s, strlen(s));
      shell_source_work_limit(budget);
      shell_source_case_arm_t arm = {.end = strlen(s)};
      size_t next = 0;
      shell_source_case_arm_boundary_t status =
          shell_source_case_pattern_end(s, strlen(s), 0, 1, &arm, &next);
      if (shell_source_work_exhausted())
        atomic("interrupted alternative cannot publish next pattern",
               status == SHELL_SOURCE_CASE_ARM_INCOMPLETE && next == SIZE_MAX &&
                   arm.end == strlen(s));
      shell_source_operation_end();
    }
    for (size_t i = 0; i < sizeof(coprocs) / sizeof(*coprocs); ++i) {
      const char *s = coprocs[i];
      shell_source_operation_begin(s, strlen(s));
      shell_source_work_limit(budget);
      size_t start = shell_source_coproc_body_after_name(s, strlen(s), 0, 4);
      if (shell_source_work_exhausted())
        atomic("refused coprocess header does not establish a body", !start);
      shell_source_operation_end();
    }
  }
  const char *s = "i\\\nn ";
  shell_source_operation_begin(s, strlen(s));
  shell_source_case_header_t header = {0};
  atomic("completed in keyword remains recognized",
         shell_source_case_read_in(s, strlen(s), 0, &header) ==
                 SHELL_SOURCE_CASE_COMPLETE &&
             header.end == 4);
  shell_source_operation_end();
  s = "in\\\nx";
  shell_source_operation_begin(s, strlen(s));
  atomic("genuinely invalid in keyword remains invalid",
         shell_source_case_read_in(s, strlen(s), 0, &header) ==
             SHELL_SOURCE_CASE_INVALID);
  shell_source_operation_end();
  s = "(  x)";
  shell_source_operation_begin(s, strlen(s));
  shell_source_case_arm_t arm;
  atomic("ordinary case arm retains first pattern",
         shell_source_case_arm_begin(s, strlen(s), 0, &arm) ==
                 SHELL_SOURCE_CASE_ARM_UNFRAMED &&
             arm.patterns_start == 3);
  shell_source_operation_end();
  s = "x|\\\ny)";
  shell_source_operation_begin(s, strlen(s));
  size_t next;
  atomic("ordinary alternative retains next pattern",
         shell_source_case_pattern_end(s, strlen(s), 0, 1, &arm, &next) ==
                 SHELL_SOURCE_CASE_ARM_UNFRAMED &&
             next == 4);
  shell_source_operation_end();
  s = "name a[1]\\\n=x";
  shell_source_operation_begin(s, strlen(s));
  atomic("valid contextual coprocess operand remains recognized",
         shell_source_coproc_body_after_name(s, strlen(s), 0, 4) == 5);
  shell_source_operation_end();
}

/* Fail allocations that are unnecessary once the transformed token or
 * actual display is known to exceed the output budget. */
static void test_transform_projection_limits(void) {
  static const struct {
    const char *source;
    size_t max_string, max_total, allocations;
  } cases[] = {{"echo $x", 8, SIZE_MAX, 4},
               {"echo x$x", 9, SIZE_MAX, 4},
               {"echo $x", 9, SIZE_MAX, 6},
               {"echo abc", SIZE_MAX, 29, 5}};
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
    const char *s = cases[i].source;
    shell_command_t *commands = NULL;
    size_t count = 0;
    shellsplit_test_alloc_reset();
    if (shell_tokenize_commands(s, strlen(s), &commands, &count) !=
            SHELL_TOKENIZE_OK ||
        count != 1) {
      atomic("projection fixture tokenized", false);
      shell_commands_free(commands, count);
      continue;
    }
    shell_transform_limits_t limits = {cases[i].max_string, cases[i].max_total};
    for (size_t fail = 0; fail <= 1; ++fail) {
      shellsplit_test_alloc_reset();
      if (fail)
        shellsplit_test_alloc_fail_at(cases[i].allocations + 1);
      shell_transformed_command_t *out = NULL;
      shell_transform_status_t status =
          shell_transform_command(commands, &limits, &out);
      atomic("projection refuses before excess output allocation",
             status == SHELL_TRANSFORM_EOUTPUT_LIMIT && !out &&
                 shellsplit_test_alloc_count() == cases[i].allocations);
      shell_transformed_command_free(out);
    }
    shellsplit_test_alloc_reset();
    shell_transformed_command_t *out = NULL;
    atomic("projection succeeds with sufficient budget",
           shell_transform_command(commands, NULL, &out) ==
                   SHELL_TRANSFORM_OK &&
               out);
    shell_transformed_command_free(out);
    shell_commands_free(commands, count);
  }
  /* The measured display upper bound includes removed continuations. An
   * upper bound larger than the cap is not proof of an oversized result. */
  const char *s = "echo a\\\nb";
  shell_command_t *commands = NULL;
  size_t count = 0;
  shellsplit_test_alloc_reset();
  if (shell_tokenize_commands(s, strlen(s), &commands, &count) ==
          SHELL_TOKENIZE_OK &&
      count == 1) {
    shell_transform_limits_t exact = {SIZE_MAX, 32};
    /* Original command: 9 bytes; both token inventories: 16 bytes;
     * actual display: 7 bytes. */
    shell_transformed_command_t *out = NULL;
    atomic("normalized display fits exact aggregate budget",
           shell_transform_command(commands, &exact, &out) ==
                   SHELL_TRANSFORM_OK &&
               out && !strcmp(out->display_text, "echo ab"));
    shell_transformed_command_free(out);
    --exact.max_total_bytes;
    out = NULL;
    atomic("normalized display rejects one-byte-short aggregate budget",
           shell_transform_command(commands, &exact, &out) ==
                   SHELL_TRANSFORM_EOUTPUT_LIMIT &&
               !out);
    shell_transformed_command_free(out);
  } else {
    atomic("normalized display fixture tokenized", false);
  }
  shell_commands_free(commands, count);
  shellsplit_test_alloc_reset();
}

/* Complete syntax is still checked first, but mandatory output for all
 * commands should be accounted for before allocating their result vector. */
static void test_transform_list_output_preflight(void) {
  const char *s = "echo a; echo b";
  shell_command_t *commands = NULL;
  size_t count = 0;
  shellsplit_test_alloc_reset();
  shell_tokenize_status_t tokenized = shell_tokenize_supported_commands(
      s, strlen(s), true, true, &commands, &count, NULL);
  size_t token_allocations = shellsplit_test_alloc_count();
  atomic("list output fixture tokenized",
         tokenized == SHELL_TOKENIZE_OK && count == 2);
  shell_commands_free(commands, count);
  shell_transform_limits_t limits = {SIZE_MAX, 21};
  for (size_t fail = 0; fail <= 1; ++fail) {
    shellsplit_test_alloc_reset();
    if (fail)
      shellsplit_test_alloc_fail_at(token_allocations + 1);
    shell_transformed_command_t **out = NULL;
    count = 0;
    shell_transform_status_t status =
        shell_transform_command_line(s, strlen(s), &limits, &out, &count);
    atomic("impossible list budget precedes output allocation",
           status == SHELL_TRANSFORM_EOUTPUT_LIMIT && !out && count == 0 &&
               shellsplit_test_alloc_count() == token_allocations);
    shell_transformed_command_list_free(out, count);
  }
  shellsplit_test_alloc_reset();
  shell_transformed_command_t **out = NULL;
  count = 0;
  limits.max_total_bytes = 49;
  atomic("list exact budget preserves both commands",
         shell_transform_command_line(s, strlen(s), &limits, &out, &count) ==
                 SHELL_TRANSFORM_OK &&
             count == 2 && out && !strcmp(out[0]->display_text, "echo a ;") &&
             !strcmp(out[1]->display_text, "echo b"));
  shell_transformed_command_list_free(out, count);
  shellsplit_test_alloc_reset();
}

/* Exercise refusals on the final transition as well as earlier lookahead. */
static void test_glob_and_parameter_completion_refusal(void) {
  static const char *globs[] = {"[a]",    "[ab]",    "[[:alpha:]]",
                                "[a'c']", "[a@(x)]", "[a]\\\nx",
                                "[x[ab]", "[a\\\nb]"};
  static const char *parameters[] = {"${x:-a}\\\n",   "${x#y}\\\n",
                                     "${x//a/b}\\\n", "${x}\\\n",
                                     "${x:-'a'}\\\n", "${x:1}\\\n"};
  static const char *selectors[] = {"x[1]}", "x[a+b]}", "x[$(echo a)]}",
                                    "x[\\\na]}", "#x[1]}"};
  static const char *fragments[] = {"\\\n",     "\\\nx", "'a'", "\\x",
                                    "$\\\n(x)", "[a]",   "$x"};
  for (size_t budget = 0; budget < 250; ++budget) {
    for (size_t i = 0; i < sizeof(globs) / sizeof(*globs); ++i) {
      const char *s = globs[i];
      shell_source_operation_begin(s, strlen(s));
      shell_source_work_limit(budget);
      shell_source_glob_probe_t probe =
          shell_source_probe_glob_bracket(s, strlen(s), 0);
      atomic("glob completion requires successful work",
             !shell_source_work_exhausted() || !probe.complete);
      shell_source_operation_end();
    }
    for (size_t i = 0; i < sizeof(parameters) / sizeof(*parameters); ++i) {
      const char *s = parameters[i];
      size_t after = SIZE_MAX;
      shell_source_operation_begin(s, strlen(s));
      shell_source_work_limit(budget);
      shell_source_parameter_frame_t status =
          shell_source_frame_parameter_expansion(s, strlen(s), 0, &after);
      atomic("parameter closure requires successful work",
             !shell_source_work_exhausted() ||
                 status == SHELL_SOURCE_PARAMETER_FRAME_INCOMPLETE);
      shell_source_operation_end();
    }
    for (size_t i = 0; i < sizeof(selectors) / sizeof(*selectors); ++i) {
      const char *s = selectors[i];
      size_t after = SIZE_MAX;
      shell_source_operation_begin(s, strlen(s));
      shell_source_work_limit(budget);
      shell_source_parameter_status_t status =
          shell_source_frame_parameter_selector(s, strlen(s), 0, &after);
      atomic("subscript refusal is not incomplete received syntax",
             !shell_source_work_exhausted() ||
                 (status == SHELL_SOURCE_PARAMETER_MALFORMED &&
                  after == SIZE_MAX));
      shell_source_operation_end();
    }
    for (size_t i = 0; i < sizeof(fragments) / sizeof(*fragments); ++i) {
      const char *s = fragments[i];
      size_t cursor = 0;
      char quote = 0;
      shell_source_glob_scan_t brackets = {0};
      shell_source_operation_begin(s, strlen(s));
      shell_source_work_limit(budget);
      bool ok = shell_source_glob_fragment_step(s, strlen(s), &cursor, &quote,
                                                &brackets);
      atomic("glob fragment reports refusal",
             !shell_source_work_exhausted() || !ok);
      shell_source_operation_end();
    }
  }
  const char *s = "${x:-a}\\\n";
  size_t after = SIZE_MAX;
  shell_source_operation_begin(s, strlen(s));
  atomic("parameter closure does not consume following continuation",
         shell_source_frame_parameter_expansion(s, strlen(s), 0, &after) ==
                 SHELL_SOURCE_PARAMETER_FRAME_COMPLETE &&
             after == 7);
  shell_source_operation_end();
}

static void test_heredoc_scratch_refusal_and_filtered_events(void) {
  static const char *docs[] = {"<<'EOF'\na\nEOF\n",
                               "<<$(echo hi)\na\n$(echo hi)\n",
                               "<<$'EOF'\na\nEOF\n"};
  for (size_t i = 0; i < sizeof(docs) / sizeof(*docs); ++i) {
    const char *s = docs[i];
    for (size_t capacity = 0; capacity < 16; ++capacity) {
      max_align_t arena[2];
      shell_source_workspace_scope_t ws;
      size_t after = SIZE_MAX;
      bool complete = true;
      shell_source_operation_begin(s, strlen(s));
      shell_source_workspace_begin_retained(&ws, s, strlen(s), arena, capacity);
      bool ok = shell_source_skip_heredoc_sequence(s, strlen(s), 0, &after,
                                                   &complete);
      atomic("heredoc framing refuses exhausted scratch",
             shell_source_resource_error() == SHELL_OK || !ok);
      shell_source_workspace_end(&ws);
      shell_source_operation_end();
    }
  }
  static const char *words[] = {"$((1+2))", "${x:1:2}", "$((1+2))$(echo hi)",
                                "${x:1:2}$(echo hi)"};
  for (size_t i = 0; i < sizeof(words) / sizeof(*words); ++i) {
    const char *s = words[i];
    size_t start = SIZE_MAX, after = SIZE_MAX;
    shell_source_substitution_kind_t kind = SHELL_SOURCE_SUBST_BACKTICK;
    shell_source_substitution_scan_t scan = {0};
    shell_source_operation_begin(s, strlen(s));
    shell_source_scan_status_t status =
        shell_source_next_executable_substitution(s, strlen(s), &scan, &start,
                                                  &after, &kind);
    if (i < 2) {
      atomic("filtered expansions do not publish event fields",
             status == SHELL_SOURCE_SCAN_DONE && start == SIZE_MAX &&
                 after == SIZE_MAX && kind == SHELL_SOURCE_SUBST_BACKTICK);
    } else {
      atomic("filtered expansions preserve subsequent executable event",
             status == SHELL_SOURCE_SCAN_FOUND && start == 8 &&
                 after == strlen(s) && kind == SHELL_SOURCE_SUBST_COMMAND);
    }
    shell_source_operation_end();
  }
}

static void test_wrapper_and_function_refusals(void) {
  static const char *names[] = {"command", "builtin"};
  static const char *words[] = {"--",      "-p",   "-v",     "builtin",
                                "command", "echo", "-\\\np", "-\\\nv"};
  static const char *functions[] = {"f( \\\n) { :; }", "f ( \\\n) { :; }"};
  for (size_t budget = 0; budget < 300; ++budget) {
    for (size_t i = 0; i < sizeof(names) / sizeof(*names); ++i) {
      const char *s = names[i];
      shell_source_wrapper_state_t state = {0};
      shell_source_operation_begin(s, strlen(s));
      shell_source_work_limit(budget);
      shell_source_wrapper_step_t step =
          shell_source_wrapper_start(&state, s, strlen(s));
      atomic("wrapper start does not publish an unproved static target",
             !shell_source_work_exhausted() ||
                 (step == SHELL_SOURCE_WRAPPER_DYNAMIC_TARGET &&
                  state.kind == SHELL_SOURCE_WRAPPER_NONE));
      if (!shell_source_work_exhausted())
        atomic("wrapper recognition retains known wrapper",
               step == SHELL_SOURCE_WRAPPER_MORE && state.options &&
                   state.kind == (i == 0 ? SHELL_SOURCE_WRAPPER_COMMAND
                                         : SHELL_SOURCE_WRAPPER_BUILTIN));
      shell_source_operation_end();
    }
    for (size_t i = 0; i < sizeof(words) / sizeof(*words); ++i) {
      const char *s = words[i];
      shell_source_wrapper_state_t state = {.kind =
                                                SHELL_SOURCE_WRAPPER_COMMAND,
                                            .options = true,
                                            .exec_persistent = true};
      shell_source_operation_begin(s, strlen(s));
      shell_source_work_limit(budget);
      shell_source_wrapper_step_t step =
          shell_source_wrapper_consume(&state, s, strlen(s));
      atomic("wrapper continuation does not resolve a refused target",
             !shell_source_work_exhausted() ||
                 (step == SHELL_SOURCE_WRAPPER_DYNAMIC_TARGET &&
                  state.kind == SHELL_SOURCE_WRAPPER_NONE));
      if (!shell_source_work_exhausted()) {
        shell_source_wrapper_step_t expected =
            i == 2 || i == 7 ? SHELL_SOURCE_WRAPPER_NONEXECUTING
            : i == 5         ? SHELL_SOURCE_WRAPPER_STATIC_TARGET
                             : SHELL_SOURCE_WRAPPER_MORE;
        atomic("wrapper continuation retains established classification",
               step == expected);
      }
      shell_source_operation_end();
    }
    for (size_t i = 0; i < sizeof(functions) / sizeof(*functions); ++i) {
      const char *s = functions[i];
      shell_source_operation_begin(s, strlen(s));
      shell_source_work_limit(budget);
      size_t body = shell_source_function_body_after_name(s, strlen(s), 1);
      atomic("refused function declarator is not a subshell body",
             shell_source_work_exhausted()
                 ? body == strlen(s)
                 : body == (size_t)(strchr(s, '{') - s));
      shell_source_operation_end();
    }
  }
}

static void test_arithmetic_and_cached_opener_refusals(void) {
  const char *s = "(\\\n(1))";
  size_t n = strlen(s);
  for (size_t budget = 0; budget < 150; ++budget) {
    size_t content = SIZE_MAX, end = SIZE_MAX, after = SIZE_MAX;
    shell_source_operation_begin(s, n);
    shell_source_work_limit(budget);
    shell_arithmetic_frame_t status =
        shell_source_arithmetic_command(s, n, 0, &content, &end, &after);
    atomic("arithmetic opener refusal is not a negative grammar decision",
           shell_source_work_exhausted()
               ? status == SHELL_ARITHMETIC_FRAME_INCOMPLETE &&
                     content <= end && end <= after && after <= n
               : status == SHELL_ARITHMETIC_FRAME_COMPLETE && content == 4 &&
                     end == 5 && after == n);
    shell_source_operation_end();

    shell_source_scan_frame_t frame = {0};
    shell_source_operation_begin(s, n);
    shell_source_stack_mark_t mark = shell_source_stack_mark();
    shell_source_work_limit(budget);
    after = SIZE_MAX;
    shell_source_scan_step_t step = shell_source_scan_arithmetic_command_frame(
        s, n, &frame, true, false, &after);
    atomic("arithmetic child opener refusal is not a non-opener",
           !shell_source_work_exhausted() || step != SHELL_SCAN_NO_ARITHMETIC);
    shell_source_stack_rewind(mark);
    shell_source_operation_end();
  }
  s = "x\\\n(a)";
  n = strlen(s);
  for (size_t budget = 0; budget < 20; ++budget) {
    size_t after = SIZE_MAX;
    shell_source_operation_begin(s, n);
    atomic("warm parentheses cache",
           shell_source_find_balanced_parentheses(s, n, 3, &after) &&
               after == n);
    shell_source_work_limit(budget);
    after = SIZE_MAX;
    bool ok = shell_source_find_balanced_parentheses(s, n, 3, &after);
    atomic("refused cache-key lookup cannot publish a cached extent",
           shell_source_work_exhausted() ? !ok && after == SIZE_MAX
                                         : ok && after == n);
    shell_source_operation_end();
  }
}

static void test_ansi_opener_refusal(void) {
  const char s[] = "$\\\n'a'";
  shell_source_operation_begin(s, sizeof(s) - 1);
  shell_source_work_limit(0);
  atomic("continued ANSI opener refuses exhausted work",
         !shell_source_ansi_quote_has_encoded_syntax(s, 0, sizeof(s) - 1,
                                                     sizeof(s) - 2, false) &&
             shell_source_work_exhausted());
  shell_source_operation_end();
}

int main(void) {
  build_arithmetic_nesting();
  build_conditional_nesting();
  build_preflight_source();
  build_nested();
  build_wide();
  test_public_calls_leave_the_stack();
  test_semantic_preflight_fails_closed();
  test_frame_buffer_list();
  test_records_outlive_frames();
  test_sticky_storage_failure();
  test_metadata_record_reuse();
  test_transform_allocation_failures();
  test_loop_anomaly_allocation_failures();
  test_allocation_failures_are_atomic();
  test_tokenizer_output_allocation_failures();
  test_tokenizer_work_stops_before_successor_allocation();
  test_graph_work_stop_precedence();
  test_descriptor_inventory_work_stop();
  test_continued_substitution_work_stops();
  test_abstraction_and_draft_work_stops();
  test_abstraction_stops_at_failed_allocation();
  test_heredoc_and_parameter_work_boundaries();
  test_heredoc_word_completion_refusal();
  test_parameter_replay_cursor_bounds();
  test_flat_heredoc_preparation_atomicity();
  test_declaration_and_operand_refusals();
  test_heredoc_dash_token_bounds();
  test_unrepresentable_storage_requests();
  test_scratch_array_overflow();
  test_interrupted_redirect_and_process_probes();
  test_expansion_cache_refusal_and_layout();
  test_transform_original_budget_preflight();
  test_interrupted_word_and_array_probes();
  test_legacy_arithmetic_child_opener();
  test_interrupted_header_probes();
  test_transform_mandatory_output_preflight();
  test_interrupted_case_and_coproc_headers();
  test_transform_projection_limits();
  test_transform_list_output_preflight();
  test_glob_and_parameter_completion_refusal();
  test_wrapper_and_function_refusals();
  test_arithmetic_and_cached_opener_refusals();
  test_ansi_opener_refusal();
  test_heredoc_scratch_refusal_and_filtered_events();
  test_storage_work_refusal();
  test_anomaly_stage_vector_growth();
  test_group_io_allocation_budget();
  if (failures) {
    fprintf(stderr, "%u traversal stack checks failed\n", failures);
    return EXIT_FAILURE;
  }
  printf("traversal stack balance and allocation-failure tests passed "
         "(%zu sources)\n",
         sizeof(sources) / sizeof(sources[0]) +
             sizeof(nested) / sizeof(nested[0]) + 1 +
             sizeof(nested_graphs) / sizeof(nested_graphs[0]));
  return EXIT_SUCCESS;
}
