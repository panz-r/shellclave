<p align="center">
  <img src="shellclave_logo.png" alt="Shellclave logo" width="320">
</p>

# Shellclave

Shellclave is a C11 toolkit for **analyzing and classifying shell commands**.
It identifies commands and their dependencies, matches their arguments against
policy rules, and reports modeled I/O routes, unresolved expansions, and
statistical anomalies. See the [supported shell model](#supported-shell-model)
for the reference Bash version and syntax coverage.

An application screening commands from an AI agent can use Shellclave to
classify a proposed command, inspect its file and substitution dependencies,
and decide whether to run it, request review, or refuse it. The application
owns execution and its security controls.

Submitted source is the entire input supplied for one evaluation. It can contain
lists, pipelines, groups, and nested substitutions. Policy rules match individual
command argument sequences within that input.

For example, with an allow rule `git status --short` and a deny rule
`git reset --hard`:

| Submitted source | Policy classification |
|---|---|
| `git status --short` | `ALLOW` |
| `git reset --hard` | `DENY` |
| `git log --oneline` | `UNDETERMINED`: no matching rule |

Shellsplit analyzes the source and constructs command and I/O relationships.
Shelltype matches argument sequences against policy rules. Shellgate combines
these operations with optional anomaly scoring.

## Security model and limitations

Check the return code, `truncated`, and `short_circuited` before using the
verdict for a whole-input decision.
Check `requirements` and `unresolved_expansion_flags` even when the verdict is
`ALLOW`. Verdict names abbreviate the public `SG_VERDICT_*` constants.

The [policy coverage rules](#what-policy-rules-cover) define which commands
participate.

In argument position, a shell word can expand to zero or more arguments.
`has_dynamic_substitution_io` reports the presence of dynamic substitution
routes, including process-substitution streams and pathnames supplied by
substitutions. When substitution bytes become shell-word content,
`SHELL_DEP_EDGE_FLAG_SUBST_SHELL_WORD` in `requirements` marks the inspection
requirement. `SHELL_DEP_EDGE_FLAG_REQUIRED` marks a redirection open that must
succeed. A pathname left unresolved by a parameter is reported through
`unresolved_expansion_flags`.

| Result or condition | Application action |
|---|---|
| `SG_OK` and `ALLOW` | Check completeness, unresolved values, and application-specific requirements |
| Nonzero `requirements` | Before executing, inspect generated shell-word content in its receiving context and ensure each required redirection can be opened. Use Shellsplit's graph to locate the routes and edges |
| `AUDIT` | Permitted like `ALLOW`; record the command |
| `DISCOURAGE` | Advise the agent against running the command. Permit execution if it persists. `reject_reason` carries the advice, and `matched_policies` identifies the matching policies |
| `REVIEW` | Have a reviewer decide |
| `NEEDS_REASON` | Refuse until the reason to run it has been explained and audited |
| `DENY` | Refuse according to the explicit deny-policy match |
| `DENY_ESCALATE` | Refuse execution, stop the agent, and escalate to its parent agent or the user |
| `REJECT` | Refuse execution because the source is malformed, uses unsupported semantics, or contains a feature prohibited by the gate configuration |
| `UNDETERMINED` | Defer execution until the cause is resolved |
| Any evaluation error | Withhold authorization; diagnose the error or retry within resource limits |
| `truncated` or `short_circuited` | Treat the result as incomplete for a full-command decision |
| Nonzero `unresolved_expansion_flags` | Resolve the relevant values or apply an explicit application rule for uncertainty |

Use `SG_EVAL_ALL` for full-input policy evaluation. When a configured stop
mode leaves subcommands unevaluated, the verdict covers only the evaluated
prefix.
Policy matching may use processed source spelling for unresolved arguments.
Unresolved redirect pathnames affect I/O analysis. Check
`unresolved_expansion_flags` when unresolved values affect the application's
decision.

Scalar-presence queries such as `[[ -v CONFIG ]]` can remain UNKNOWN with no
unresolved-expansion flag. Applications requiring presence certainty inspect
Shellsplit's `conditional_truth` and the possible continuations in its graph.
Filesystem predicates can likewise remain UNKNOWN. FILE_TEST edges and
FILE_COMPARISON nodes identify possible metadata checks for separate application
authorization.

Numeric conditions retain direct shell-variable reads as ENV dependencies.
Unknown variable contents can introduce further arithmetic interpretation.
`SG_EXPANSION_UNRESOLVED_ARITHMETIC` yields `UNDETERMINED` unless a stricter
verdict takes precedence.
Applications may supply dependency-resolved pure values through the arithmetic
resolver purpose or apply an explicit exact-source approval rule. Shellsplit's
`SHELL_DEP_STATUS_UNRESOLVED_ARITHMETIC` marks incomplete semantic coverage.
The graph retains later command syntax. Downstream state and effect analysis
remains incomplete.

### What policy rules cover

Each retained command with an argument sequence is an argv-policy subject.
The command name is `argv[0]`, so a command without operands still receives
matching. Builtins and external programs are both subjects. Prefix assignments
and redirections are separate from the matched arguments; Shellsplit models
their effects alongside the command.

| Submitted source | Argv-policy coverage | Separate analysis |
|---|---|---|
| `whoami` | One subject: `whoami` | Command I/O routes |
| `git status --short >report.txt` | One subject: `git status --short` | File setup and stdout routing |
| `VALUE=example git status --short` | One subject: `git status --short` | Prefix assignment effects |
| `>report.txt` | No subject; `UNDETERMINED` | Redirection setup |
| `VALUE=example` | No subject; `UNDETERMINED` | Shell-state assignment |
| `# comment` | No subject; `ALLOW`, status `SG_BLANK` | No command or shell-state effects |
| `[[ -n word ]]` | No subject; `ALLOW` when the feature filter permits conditional commands | String truth and substitution dependencies |
| `[[ -v CONFIG ]]` | No subject; `ALLOW` when the feature filter permits conditional commands | Scalar presence; an empty assigned value is set |
| `[[ -f config.json ]]` | No subject; `ALLOW` when the feature filter permits conditional commands | Possible filesystem metadata check |
| `test -v CONFIG` / `[ -v CONFIG ]` | Ordinary argv-policy subject | Presence and compound-test outcomes refine continuations |
| `[[ "$mode" == "release" ]]` | No subject; `ALLOW` when the feature filter permits conditional commands | Exact comparison; unresolved values and substitutions |
| `[[ "$mode" == release-"$arch" ]]` | No subject; `ALLOW` when the feature filter permits conditional commands | Literal composition; quoted expansion results remain literal |
| `[[ "$file" == *.txt ]]` | No subject; `ALLOW` when the feature filter permits conditional commands and globs | Static star pattern; unresolved left value |
| `(( 2 + 3 ))` | No subject; `ALLOW` when the feature filter permits arithmetic | Expression truth and status |
| `(( 1 )) >report.txt` | No subject; `UNDETERMINED` when the feature filter permits arithmetic | File setup; no stdout byte flow |
| `cd /tmp` | One subject: `cd /tmp`; requires a matching rule | CWD changes and command I/O |
| `echo "$(whoami)"` | Two subjects: `echo` with its argument, and `whoami` | Generated shell-word content and substitution routes |

Groups organize their contained subjects. Supported command, backtick, and
process substitutions contribute nested command subjects as well as dependency
routes. Bash's `$(<file)` shortcut instead contributes a file-content route
without an inner argv command. Matching a producer's arguments leaves its
generated content subject to the receiving context's inspection requirements.

An assignment-only or redirect-only operation leaves policy coverage
undetermined even alongside an allowed command; an explicit deny or rejection
still takes precedence. Assignment and redirection effects require authorization
beyond argv matching.

### I/O effects and additional signals

Policy matching and I/O authorization are separate decisions:
`git status --short >report.txt` has the same command arguments as the plain
form. The redirection can create or truncate `report.txt` during setup, even
when the command produces no output. The graph represents reached setup effects
and possible output routes. Applications enforcing file access rules inspect
Shellsplit's graph directly.

For that command, the graph contains these relationships:

```text
FD(0) --READ(target_fd=0)--> CMD[git status --short]
CMD[git status --short] --WRITE(source_fd=1)--> FILE[report.txt]
CMD[git status --short] --WRITE(source_fd=2)--> FD(2)
```

`FD(n)` represents file descriptor `n` inherited at the start of the submitted
source. These edges describe possible byte-flow routes. Program behavior
determines whether bytes travel.
Obtain these facts through Shellsplit's
[`shell_depgraph.h`](shellsplit/include/shell_depgraph.h)
interfaces, using the same source and initial CWD. Use
`shell_dep_graph_parse_resolved()` when supplying word-resolution facts, keeping
those facts consistent with policy evaluation. The
[graph guide](shellsplit/README.md#graph-io-and-state-facts) distinguishes byte
routes from setup effects, including overwritten redirects.

Anomaly scores measure how unusual the analyzed sequence of execution stages
is relative to the learned model. The sequence includes simple commands in
lists and nested substitutions, plus redirect-only operations, arithmetic and
conditional commands, and empty timed pipelines. It differs from runtime
scheduling and from the set of commands eligible for argv-policy evaluation.
Applications can use higher scores to prioritize review.

Execution must use the pinned Bash version with the documented startup state.
The [security model](SECURITY.md) defines executor preparation, substitution
inspection, filesystem responsibilities, and pre-1.0 deployment guidance.

## Supported shell model

The reference executor is **Bash 5.3.20**, pinned in
`scripts/reference-bash.sha256`. The analysis assumes that the application
executes the submitted source in a fresh, noninteractive shell. CI and
pre-push verification use that same reference.

| Area | Current analysis support |
|---|---|
| Composition | Lists, `&&`, `\|\|`, pipelines including `\|&`, `!`, `time`, background execution, bounded `for` loops over word lists that resolve to one field per word, statically terminating `while`/`until` loops with provable guards, `if`/`elif`/`else` constructs, ordered `case` dispatch (static literals, wildcards, provable `;&`/`;;&` continuations, and some bounded bracket expressions and extglobs), literal-only `(( expression ))` commands, compound `[[ … ]]` conditions with string, presence, filesystem, shell-option (`-o`), static nameref-attribute (`-R`), and static pattern predicates (including some bounded extglobs), and compound `test`/`[` expressions |
| Groups and I/O | Brace and subshell groups, redirects, descriptor copies, moves and closes, named file descriptors, heredocs and here-strings |
| Expansions | Quoting, parameters, substitutions, globs/extglob, arithmetic restricted to numeric literals and operators with bounded nesting |
| Unsupported constructs | All other loop forms, `select`, `coproc`, functions, arrays, wider `[[ … ]]` predicates, dynamic or mutating arithmetic, and unsupported builtin forms |
| Runtime uncertainty | Represents multiple possible outcomes and reports unresolved arguments, paths, conditional strings, and case selectors |

Shellgate's default rejection mask additionally rejects arithmetic, conditional
commands, heredocs, here-strings, and `case` syntax. An application may adjust
that mask for supported constructs; unsupported semantics still cause rejection.
Extglob syntax requires enabling `extglob` at executor startup before Bash
parses the command, except on the right of `[[ == ]]` and `[[ != ]]`.

Ordinary word content retains non-ASCII bytes in unquoted, escaped, and quoted
fragments, including ANSI-C quotes and filenames. For example, `cat résumé.txt`
and `printf '%s\n' $'日本\t語'` are supported. ANSI-C quotes preserve literal
bytes alongside supported escapes; `\u` and `\U` escapes producing non-ASCII
values before truncation remain unsupported. A decoded NUL ends that ANSI-C
fragment's value: `pre$'a\0b'post` becomes `preapost`, and `$'\0'` in an
argument position supplies an empty argument. Double-quoted parameter defaults
and alternates with decoded NUL remain semantically unsupported, including
those nested inside pattern operands.
Word values and offsets remain byte-based without normalization. Token
classification uses fixed byte rules, independent of the application's locale,
while pattern matching checks both C/POSIX and UTF-8 modes where character
width matters. The executor uses a fixed C/POSIX or UTF-8 locale, established
through the [startup contract](SECURITY.md#executor-startup).
Shellsplit preserves the comment bytes and source offsets in
`cat résumé.txt # 説明`.

Updates to the reference Bash version include conformance tests and the
required model adaptations.

## Build and install

Library consumers need CMake 3.20+, a C11 compiler, a C++11 compiler, pthreads,
and libm.
Dependencies are pinned submodules; initialize them when cloning.

```sh
git clone --recurse-submodules https://github.com/panz-r/shellclave.git
cd shellclave
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_TESTING=OFF -DSHELLCLAVE_BUILD_TOOLS=OFF
cmake --build build --parallel 2
cmake --install build --prefix "$PWD/install"
```

With submodules available locally, this build needs neither reference Bash nor
network access. For an existing clone, run
`git submodule update --init --recursive` to obtain missing dependencies.

Using the installed package:

```cmake
find_package(Shellclave CONFIG REQUIRED)
target_link_libraries(example PRIVATE Shellclave::shellgate)
```

Pass `-DCMAKE_PREFIX_PATH=/path/to/install` when configuring the application.
To include Shellclave in a parent CMake project, use
`add_subdirectory(path/to/shellclave)` and the same target names. Set
`BUILD_TESTING=OFF` before adding the subdirectory for a library-only build.
The other targets are `Shellclave::shellsplit` and `Shellclave::shelltype`.

Contributor builds prepare the pinned reference and run conformance tests;
see [Contributing](CONTRIBUTING.md).

## Gate example: inspect evaluation results

The [example program](examples/gate_policy.c) builds an allow policy and a deny
policy, then reports verdicts and analysis diagnostics for ten inputs.

The rule strings use CPL, Shelltype's human-readable policy notation for argument
sequences. Bare words specify literal arguments, and `*` matches exactly one
argument of any type. Shelltype interprets CPL patterns; Bash interprets the
submitted shell source. See [CPL syntax](docs/canonical-formats.md#netpattern-and-cpl)
for the full policy notation.

The Git policies match complete argument sequences. A `for` loop with 17
literal values exceeds the 16-iteration analysis limit. Matching `echo` and
`whoami` policies do not suppress reports of unresolved values or required
substitution inspection.

Build and run [the example](examples/gate_policy.c):

```sh
cmake -S . -B build -DBUILD_TESTING=OFF -DSHELLCLAVE_BUILD_TOOLS=ON
cmake --build build --target shellclave_gate_example --parallel 2
./build/shellclave_gate_example
```

Example output:

```text
git status --short: argv policy ALLOW
git reset --hard: argv policy DENY
git log --oneline: argv policy UNDETERMINED
for item in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17; do echo "$item"; done: evaluation failed (-7)
echo "$(whoami)": argv policy ALLOW; substitution inspection required; unresolved argv; dynamic substitution I/O present
echo "$VALUE": argv policy ALLOW; unresolved argv
echo ok >"$OUT": argv policy ALLOW; unresolved pathname
git status --short >report.txt: argv policy ALLOW
echo "$(whoami)" >"$OUT": argv policy ALLOW; substitution inspection required; unresolved argv; unresolved pathname; dynamic substitution I/O present
echo ok < <(whoami): argv policy ALLOW; dynamic substitution I/O present
```

The redirected `git status` command receives `ALLOW` because its arguments match
the policy. Creating or truncating `report.txt` requires separate application
authorization before execution.

In `echo ok < <(whoami)`, Shellgate matches the nested `whoami` command. The
graph routes its output to `echo`'s standard input. In
`echo "$(whoami)" >"$OUT"`, the application must both inspect the generated
shell-word content and address the unresolved pathname.

The result-reporting excerpt below checks errors before accessing metadata and
marks incomplete coverage before presenting the reported verdict. The complete
source includes policy construction, the `sg_gate_evaluate()` calls, and result
buffer cleanup.

<!-- gate-example:start -->
```c
/* Report policy and independent conditions; application authorization is
 * separate. On error, result storage need not contain initialized metadata. */
static SHELL_NONNULL(1, 2, 4) void report_analysis(FILE *output,
                                                   const char *source,
                                                   sg_error_t error,
                                                   const sg_result_t *result) {
  fprintf(output, "%s: ", source);
  /* Blank source has no subject and a vacuous ALLOW; it is not a failure. */
  if (error != SG_OK && error != SG_BLANK) {
    fprintf(output, "evaluation failed (%d)\n", error);
    return;
  }
  if (result->truncated || result->short_circuited)
    fputs("incomplete evaluation; reported ", output);
  fprintf(output, "argv policy %s", sg_verdict_name(result->verdict));
  if (result->requirements & SHELL_DEP_EDGE_FLAG_SUBST_SHELL_WORD)
    fputs("; substitution inspection required", output);
  if (result->requirements & SHELL_DEP_EDGE_FLAG_REQUIRED)
    fputs("; redirection open required", output);
  if (result->unresolved_expansion_flags & SG_EXPANSION_UNRESOLVED_ARGV)
    fputs("; unresolved argv", output);
  if (result->unresolved_expansion_flags & SG_EXPANSION_UNRESOLVED_PATH)
    fputs("; unresolved pathname", output);
  if (result->unresolved_expansion_flags & SG_EXPANSION_UNRESOLVED_CONDITION)
    fputs("; unresolved condition", output);
  if (result->unresolved_expansion_flags & SG_EXPANSION_UNRESOLVED_ARITHMETIC)
    fputs("; unresolved arithmetic", output);
  if (result->has_dynamic_substitution_io)
    fputs("; dynamic substitution I/O present", output);
  fputc('\n', output);
}
```
<!-- gate-example:end -->

Check the return code before interpreting result metadata. If evaluation failed
because the supplied buffer was too small, enlarge it within application limits
and retry. Exceeding a fixed parser or graph limit requires reducing or refusing
the input. Failed evaluations retain their error status even when diagnostic
text also overflows.

Result-string pointers refer to storage in the caller-provided evaluation
buffer. Read or copy the strings before freeing or reusing that buffer. The
public headers specify ownership, supported inputs, and concurrency requirements.

## Component interfaces

Use Shellsplit's [typed source admission](shellsplit/README.md#classifying-input-before-dispatch)
to distinguish invalid syntax, incomplete input, unsupported analysis, and
resource exhaustion. The [compiled example](examples/source_admission.c) shows
how to report those outcomes. `SHELL_SOURCE_UNSUPPORTED` leaves Bash syntax
unclassified. Execution permission remains an application decision.

| Component | Main interfaces | Reference |
|---|---|---|
| Shellsplit | Bounded parsing, retained drafts, canonical arguments, dependency graphs, word-resolution callbacks | [Shellsplit guide](shellsplit/README.md) |
| Shelltype | Argument type classification, pattern learning, policy construction, matching and persistence | [Public API](shelltype/include/shelltype.h) |
| Shellgate | Combined evaluation, policy verdicts, advisory findings, anomaly integration | [Public API](shellgate/include/shellgate.h) |
| Anomaly API | Models, scoring, calibration and persistence | [Anomaly guide](shellgate/docs/ANOMALY.md) |

A gate holds an ordered list of policies, each installed with an
outcome (`ALLOW`, `AUDIT`, `DISCOURAGE`, `REVIEW`, `NEEDS_REASON`, `DENY`,
`DENY_ESCALATE`). The gate evaluates every installed policy for each subcommand
it reaches. A gate with no declared outputs returns the most restrictive
matching outcome.
The library orders outcomes. The application decides how to act on them.
An explicitly configured relation (`sg_gate_add_override`) lets one policy
override another. Each declared output (`sg_gate_add_output`) starts at a root
policy and uses the outcome of the first matching policy in a depth-first
traversal of its configured relations. The same policies can form different
chains in different outputs. Each output takes its most restrictive verdict
across the subcommands. The scalar `verdict` is the most restrictive output.

Netstrings encode byte payloads with explicit lengths. A netargv concatenates
one netstring per argument. A netsequence concatenates outer netstrings; in an
argv sequence, each outer payload is one complete netargv. Use
`shell_build_netargv_sequence_buffer()` for that representation. The anomaly
builders instead produce executable-name or typed execution-stage payloads.
See [Canonical formats](docs/canonical-formats.md) for each variant.

Canonical describes the encoding; argument values can still contain unresolved
source spelling. Shelltype accepts explicit-length views of canonical argument
data. `display_command` and other display strings are human-readable diagnostics.
Use `netargv` and `netargv_length` for programmatic argument handling.

Treat installed policy rules as immutable. Build an updated policy through
Shelltype, then install it as a replacement. Gates can own policies or borrow
policies shared by several gates. The owner must keep a shared policy alive
until every borrowing gate has detached and every reader has finished using it.

## Further reading

- [Security model and vulnerability reporting](SECURITY.md)
- [Contributor builds and verification](CONTRIBUTING.md)
- [Dependencies and licenses](THIRD_PARTY.md)
