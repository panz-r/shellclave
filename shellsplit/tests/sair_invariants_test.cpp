#include "sair_invariants.h"

namespace {
using namespace sair_test;

bool expect_status(const std::string &source, const shell_dep_limits_t &limits,
                   shell_dep_error_t expected, size_t stages = 0,
                   bool exhaust_work = false) {
  shell_dep_graph_t graph;
  shell_analysis_ir_t ir;
  uint8_t unresolved[SHELL_DEP_MAX_NODES];
  memset(&graph, 0xa5, sizeof(graph));
  memset(&ir, 0xa5, sizeof(ir));
  memset(unresolved, 0xa5, sizeof(unresolved));
  if (exhaust_work) {
    shell_source_operation_begin(source.data(), source.size());
    shell_source_work_limit(0);
  }
  auto status = shell_dep_graph_parse_with_fast_resolver(
      source.data(), source.size(), "/workspace", &limits, nullptr, &graph,
      nullptr, unresolved, &ir);
  if (exhaust_work)
    shell_source_operation_end();
  if (status != expected) {
    fprintf(stderr, "expected %s, got %s\n", shell_dep_error_string(expected),
            shell_dep_error_string(status));
    return fail("boundary status", source);
  }
  if (!shellsplit_test_depgraph_invariants(source.data(), source.size(), status,
                                           &graph, &limits))
    return fail("boundary graph", source);
  if (status != SHELL_DEP_OK)
    return empty_failure(graph, ir, unresolved) ||
           fail("boundary failure publication", source);
  size_t actual;
  sequences derived;
  return (inspect_ir(source.data(), source.size(), graph, ir, actual) &&
          actual == stages &&
          anomaly_agreement(source, ir, stages, true, derived)) ||
         fail("boundary stage count or anomaly agreement", source);
}

std::string stage_loop(unsigned iterations, unsigned stages) {
  std::string script = "for x in";
  for (unsigned i = 0; i < iterations; ++i)
    script += " " + std::to_string(i);
  script += "; do ";
  for (unsigned i = 0; i < stages; ++i)
    script += ":; ";
  return script + "done";
}

bool boundaries(arena &workspace) {
  auto at_limit = stage_loop(16, 4);
  auto below = stage_loop(9, 7);
  auto above = at_limit + "; while false; do :; done";
  auto iterations = stage_loop(17, 1);
  shell_dep_limits_t limits;
  if (!workspace.limits(above.size() + 256, limits))
    return false;
  if (!expect_status(below, limits, SHELL_DEP_OK, 63) ||
      !expect_status(at_limit, limits, SHELL_DEP_OK, 64) ||
      !expect_status(above, limits, SHELL_DEP_EUNMODELED) ||
      !expect_status(iterations, limits, SHELL_DEP_EUNMODELED))
    return false;
  const std::string small = "for x in a b; do cat \"p/$x\"; done";
  auto constrained = limits;
  size_t required;
  if (!shell_dep_workspace_size(&limits, &required))
    return false;
  constrained.workspace_size = required - 1;
  if (!expect_status(small, constrained, SHELL_DEP_EWORKSPACE))
    return false;
  constrained = limits;
  constrained.max_tokens_per_cmd = 1;
  if (!expect_status(small, constrained, SHELL_DEP_ETRUNC))
    return false;
  constrained = limits;
  constrained.cwd_buf_size = 1;
  if (!expect_status(small, constrained, SHELL_DEP_EINPUT) ||
      !expect_status(small, limits, SHELL_DEP_ETRUNC, 0, true))
    return false;
  const std::string late = "for x in a b; do cat \"p/$x\"; done; "
                           "for y in c; do echo \"$unbound\"; done";
  if (!expect_status(late, limits, SHELL_DEP_EPARSE))
    return false;
  const std::string malformed = "for x in a; do continue; echo && ; done";
  if (!expect_status(malformed, limits, SHELL_DEP_EPARSE))
    return false;
  return true;
}

/* The external graph validator is a separate admission boundary. Start with
 * a genuine one-assignment graph and replace only the assignment name. This
 * keeps the borrowed byte spans and index/ordinal relationships valid while
 * testing the exact special-name rule, not arbitrary malformed pointers. */
bool admission(arena &workspace) {
  struct candidate {
    const char *name;
    bool accepted;
  };
  static const candidate cases[] = {
      {"x", true},
      {"PATH2", true},
      {"_sair", true},
      {"HISTFILESIZE_suffix", true},
      {"IFS", false},
      {"PATH", false},
      {"BASH_ENV", false},
      {"ENV", false},
      {"EXECIGNORE", false},
      {"HISTFILESIZE", false},
      {"BASH_ARGV0", false},
      {"RANDOM", false},
      {"SECONDS", false},
      {"SRANDOM", false},
      {"OPTIND", false},
      {"HISTCMD", false},
      {"POSIXLY_CORRECT", false},
      {"BASH_COMPAT", false},
      {"BASH_XTRACEFD", false},
      {"LC_ALL", false},
      {"UID", false},
      {"EUID", false},
      {"PPID", false},
      {"SHELLOPTS", false},
      {"BASHOPTS", false},
      {"BASH_VERSINFO", false},
      {"EPOCHSECONDS", false},
      {"EPOCHREALTIME", false},
      {"BASH_MONOSECONDS", false},
      {"BASH_COMMAND", false},
      {"BASHPID", false},
      {"BASH_SUBSHELL", false},
      {"LINENO", false},
      {"BASH_ARGC", false},
      {"BASH_ARGV", false},
      {"BASH_LINENO", false},
      {"BASH_SOURCE", false},
      {"DIRSTACK", false},
      {"FUNCNAME", false},
      {"GROUPS", false},
      {"PIPESTATUS", false},
      {"BASH_ALIASES", false},
      {"BASH_CMDS", false},
      {"BASH_REMATCH", false},
      {"_", false},
  };
  const std::string source = "for x in a; do :; done";
  shell_dep_limits_t limits;
  if (!workspace.limits(256, limits))
    return false;
  shell_dep_graph_t graph;
  for (const auto &item : cases) {
    if (shell_dep_graph_parse(source.data(), source.size(), "/workspace",
                              &limits, &graph) != SHELL_DEP_OK ||
        graph.scalar_assignment_count != 1 ||
        !shell_dep_graph_validate(&graph).valid)
      return fail("admission fixture", source);
    auto modified = graph.scalar_assignments[0];
    modified.name = item.name;
    modified.name_len = static_cast<uint32_t>(strlen(item.name));
    graph.scalar_assignments = &modified;
    bool validator = shell_dep_graph_validate(&graph).valid;
    std::string script = std::string("for ") + item.name + " in a; do :; done";
    shell_analysis_ir_t ir;
    uint8_t unresolved[SHELL_DEP_MAX_NODES];
    auto status = shell_dep_graph_parse_with_fast_resolver(
        script.data(), script.size(), "/workspace", &limits, nullptr, &graph,
        nullptr, unresolved, &ir);
    bool constructor = status == SHELL_DEP_OK;
    if (constructor != item.accepted || validator != constructor ||
        (constructor && !shell_dep_graph_validate(&graph).valid) ||
        (!constructor && !empty_failure(graph, ir, unresolved)))
      return fail("constructor/validator scalar admission", script);
  }
  return true;
}

bool extra_words(arena &workspace) {
  // Exercise bare references, braced references, an empty argument, escaped
  // literals, cross-segment rebinding, and a final inner binding that survives.
  example ex;
  ex.source = "for x in a b; do echo $x ${x} \"$x\" \"pre\\$-${x}\\q\"; "
              "for y in ''; do echo \"$y\" \"$x$y\"; done; done";
  for (auto v : {std::string("a"), std::string("b")}) {
    ex.assign("x", v);
    ex.command({"echo", v, v, v, "pre$-" + v + "\\q"});
    ex.assign("y", "");
    ex.command({"echo", "", v});
  }
  return generated(ex, workspace, true);
}
bool next_boundaries(arena &workspace) {
  // Empty list does not overwrite the outer binding; a reached inner break
  // changes only its own loop. The selected elif skips all later guards.
  example ex;
  ex.source = "for x in a b; do for x in; do cat never; done; "
              "for y in c d; do if false; then cat never; elif :; then "
              "cat p/${x}/${y}; else cat never; fi; break; cat never; done; "
              "echo \"$x\"; done; cat \"p/$y\"";
  ex.transfer = true;
  for (const auto &v : {std::string("a"), std::string("b")}) {
    ex.assign("x", v);
    ex.assign("y", "c");
    ex.command({"false"});
    ex.command({":"});
    ex.command({"cat", "p/" + v + "/c"});
    ex.command({"break"});
    ex.command({"echo", v});
  }
  ex.command({"cat", "p/c"});
  if (!generated(ex, workspace, true))
    return false;

  // Only reached guards require a proof. A skipped elif may contain an
  // unknown condition, but its source must still be syntactically valid.
  example dead;
  dead.source = "for x in a; do if :; then cat p/${x}; "
                "elif test -e unknown; then cat never; fi; done";
  dead.assign("x", "a");
  dead.command({":"});
  dead.command({"cat", "p/a"});
  if (!generated(dead, workspace, true))
    return false;

  // A list whose only loop has zero visits needs a real following stage.
  example empty;
  empty.source = "for x in; do cat never; done; cat reached";
  empty.command({"cat", "reached"});
  if (!generated(empty, workspace, true))
    return false;

  // Both entering guarded-loop forms, plus nested direct break ownership.
  example until;
  until.source = "until false; do for x in a b; do break; cat never; done; "
                 "cat p/${x}; break; cat never; done; echo \"$x\"";
  until.transfer = true;
  until.command({"false"});
  until.assign("x", "a");
  until.command({"break"});
  until.command({"cat", "p/a"});
  until.command({"break"});
  until.command({"echo", "a"});
  if (!generated(until, workspace, true))
    return false;

  // Early break reduces actual stage visits, not the maximum list length.
  auto limited = stage_loop(16, 5);
  limited.insert(limited.find("done"), "break; cat never; ");
  shell_dep_limits_t limits;
  if (!workspace.limits(2048, limits) ||
      !expect_status(limited, limits, SHELL_DEP_OK, 6))
    return false;

  // A selected nested branch transfers to the nearest enclosing loop.
  example conditional;
  conditional.source = "for x in a b; do if false; then :; elif true; then "
                       "if :; then break; fi; fi; cat never; done; echo \"$x\"";
  conditional.transfer = true;
  conditional.assign("x", "a");
  conditional.command({"false"});
  conditional.command({"true"});
  conditional.command({":"});
  conditional.command({"break"});
  conditional.command({"echo", "a"});
  if (!generated(conditional, workspace, true))
    return false;

  example guarded_exit;
  guarded_exit.source = "until false; do if false; then continue; else break; "
                        "fi; cat never; done; cat reached";
  guarded_exit.transfer = true;
  guarded_exit.command({"false"});
  guarded_exit.command({"false"});
  guarded_exit.command({"break"});
  guarded_exit.command({"cat", "reached"});
  if (!generated(guarded_exit, workspace, true))
    return false;

  // Actual reached stage count, not the hypothetical full iteration count.
  auto selected = stage_loop(16, 5);
  selected.insert(selected.find("done"),
                  "if true; then break; fi; cat never; ");
  if (!expect_status(selected, limits, SHELL_DEP_OK, 7))
    return false;
  std::string exact = "for x in a b c d e f g h i j k l m n o p; do "
                      ":; :; if true; then continue; fi; cat never; done";
  if (!expect_status(exact, limits, SHELL_DEP_OK, 64) ||
      !expect_status(exact + "; :", limits, SHELL_DEP_EUNMODELED))
    return false;

  example parameters;
  parameters.source = "for x in '' a; do cat \"${x:-p/a}\" \"${x-p/a}\" "
                      "\"${x:+p/b}\" \"${x+p/b}\" \"${x:-}\" \"${x+}\"; done";
  parameters.assign("x", "");
  parameters.command({"cat", "p/a", "", "", "p/b", "", ""});
  parameters.assign("x", "a");
  parameters.command({"cat", "a", "a", "p/b", "p/b", "a", ""});
  if (!generated(parameters, workspace, true))
    return false;
  example selected_operand;
  selected_operand.source = "for x in 'a b'; do cat ${x:+p/a}; done";
  selected_operand.assign("x", "a b");
  selected_operand.command({"cat", "p/a"});
  if (!generated(selected_operand, workspace, true))
    return false;
  example negated;
  negated.source = "for x in a b; do if true; ! true; then cat never; "
                   "else ! ! cat \"$x\"; fi; done";
  for (const std::string v : {"a", "b"}) {
    negated.assign("x", v);
    negated.command({"true"});
    negated.command({"true"}, false, false, 1);
    negated.command({"cat", v}, false, false, 2);
  }
  if (!generated(negated, workspace, true))
    return false;
  example level_one;
  level_one.source =
      "while ! false; do \"break\" 1; cat never; done; echo tail";
  level_one.transfer = true;
  level_one.command({"false"}, false, false, 1);
  level_one.command({"break", "1"});
  level_one.command({"echo", "tail"});
  if (!generated(level_one, workspace, true))
    return false;

  // Edge cases independent of the generated transform family: empty,
  // beyond-end, zero-length and clamped slices, plus empty literal patterns.
  example transforms;
  transforms.source = "for x in 'p/a.txt' ''; do \"cat\" \"${#x}\" \"${x:0}\" "
                      "\"${x:1:99}\" \"${x:4294967295}\" \"${x:0:0}\" "
                      "\"${x#p/}\" \"${x%%.txt}\" \"${x#}\" \"${x%}\"; done";
  transforms.assign("x", "p/a.txt");
  transforms.command({"cat", "7", "p/a.txt", "/a.txt", "", "", "a.txt", "p/a",
                      "p/a.txt", "p/a.txt"});
  transforms.assign("x", "");
  transforms.command({"cat", "0", "", "", "", "", "", "", "", ""});
  if (!generated(transforms, workspace, true))
    return false;
  example arithmetic;
  arithmetic.source = "for x in a b; do cat \"p/$((3+$((2*4))))/$x\"; "
                      "echo \"$((-9223372036854775807-1))\"; done";
  for (const std::string v : {"a", "b"}) {
    arithmetic.assign("x", v);
    arithmetic.command({"cat", "p/11/" + v});
    arithmetic.command({"echo", "-9223372036854775808"});
  }
  if (!generated(arithmetic, workspace, true))
    return false;
  // Scalar and constant arithmetic fragments share the same 16-slot budget.
  example fragment_limit;
  fragment_limit.source = "for x in a; do cat \"p/";
  std::string expected = "p/";
  for (unsigned i = 0; i < 8; ++i) {
    fragment_limit.source += "${#x}$((2))";
    expected += "12";
  }
  fragment_limit.source += "\"; done";
  fragment_limit.assign("x", "a");
  fragment_limit.command({"cat", expected});
  if (!generated(fragment_limit, workspace, true))
    return false;
  auto too_many = fragment_limit.source;
  too_many.insert(too_many.rfind('"'), "$((3))");
  if (!expect_status(too_many, limits, SHELL_DEP_EUNMODELED))
    return false;

  example numeric_transfer;
  numeric_transfer.source = "for x in a b; do for y in c d; do break '+0001'; "
                            "cat never; done; continue 01; cat never; done";
  numeric_transfer.transfer = true;
  for (const std::string v : {"a", "b"}) {
    numeric_transfer.assign("x", v);
    numeric_transfer.assign("y", "c");
    numeric_transfer.command({"break", "+0001"});
    numeric_transfer.command({"continue", "01"});
  }
  if (!generated(numeric_transfer, workspace, true))
    return false;

  const char *rejected[] = {
      "for x in a; do cat \"${#unknown}\"; done",
      "for x in $'\\xff'; do cat \"${#x}\"; done",
      "for x in $'\\xff'; do cat \"${x:0}\"; done",
      "for x in $'\\xff'; do cat \"${x#a}\"; done",
      "for x in a; do cat \"${x:01}\"; done",
      "for x in a; do cat \"${x:1:01}\"; done",
      "for x in a; do cat \"${x:4294967296}\"; done",
      "for x in a; do cat \"${x: -1}\"; done",
      "for x in a; do cat \"${x:0:-1}\"; done",
      "for x in a; do cat \"${x:0:1+1}\"; done",
      "for x in a; do cat \"${x:x=1}\"; done",
      "for x in a; do cat \"${x##*}\"; done",
      "for x in a; do cat \"${x%?}\"; done",
      "for x in a; do cat \"${x#${x}}\"; done",
      "for x in a; do cat ${x:1}; done",
      "for x in 'a b'; do cat ${x:0}; done",
      "for x in '*'; do cat ${x:0}; done",
      "for x in a; do echo $((x)); done",
      "for x in a; do echo $((x=1)); done",
      "for x in a; do echo $((1/0)); done",
      "for x in a; do echo $((9223372036854775807+1)); done",
      "for x in a; do echo $((1?2:$((1/0)))); done",
      "for x in a; do \"cd\" /tmp; done",
      "for x in a; do \"read\" x; done",
      "for x in cat; do \"$x\" file; done",
      "for x in a; do '' file; done",
      "for x in a; do 'cat file'; done",
      "for x in a; do break +0; done",
      "for x in a; do continue 02; done",
      "for x in a; do continue 1x; done",
      "for x in a; do break 01 1; done",
      "for x in a; do cat \"${unknown:-p/a}\"; done",
      "for x in a; do cat \"${x:=p/a}\"; done",
      "for x in a; do cat \"${x:?p/a}\"; done",
      "for x in a; do cat \"${x:-$(echo a)}\"; done",
      "for x in a; do cat \"${x:-$x}\"; done",
      "for x in a; do cat \"${x:-a b}\"; done",
      "for x in a; do cat ${x:+*}; done",
      "for x in ''; do cat ${x:+p/a}; done",
      "for x in a; do cat ${x:+}; done",
      "for x in a; do \"break\" 0; done",
      "for x in 1; do continue \"$x\"; done",
      "for x in a; do ! break; done",
      "for x in a; do if : && true; then :; fi; done",
      "for x in a; do if : | true; then :; fi; done",
      "for x in a; do if ! : | cat; then :; fi; done",
      "for x in a; do if echo >out; true; then :; fi; done",
      "for x in a; do if : & true; then :; fi; done",
      "for x in a; do if read x; true; then :; fi; done",
      "while ! false; do :; done",
      "for x in a; do :; done && cat yes",
      "for x in a; do :; done | cat",
      "for x in a; do :; done >file",
      "for x in a; do :; done & cat yes",
      "for x in a; do :; done; cd /tmp",
      "for x in; do cat never; done; cat \"$x\"",
      "for x in a b; do break 2; done",
      "for x in a b; do : | break; cat yes; done",
      "for x in a b; do break | cat; cat yes; done",
      "for x in a b; do false || break; cat yes; done",
      "for x in a b; do if :; then break; fi && cat yes; done",
      "while :; do break & cat yes; done",
      "while :; do break; echo && ; done",
      "for x in a; do if false; then :; elif test -e file; then :; fi; done",
      "for x in a; do if :; then :; elif false; then echo && ; fi; done",
      "for x in 'a b'; do cat p/${x}; done",
      "for x in '*'; do cat p/${x}; done",
      "for x in ''; do cat $x$x; done",
      "for x in a; do cat p/${x}*; done",
      "for x in 'a b'; do cat \"p/\"$x; done",
      "for x in a; do cat p/${x}/${missing}; done",
      "for x in a; do if true; then break; fi | cat; done",
      "for x in a; do if true; then break; fi; echo && ; done",
      "while true; do if true; then continue; fi; break; done",
      "for x in a; do if true $(echo x); then :; fi; done",
      "for x in a; do if true >out; then :; fi; done",
      "for x in a; do cat $'p/'$x; done",
  };
  for (const char *source : rejected) {
    shell_dep_graph_t graph;
    shell_analysis_ir_t ir;
    uint8_t unresolved[SHELL_DEP_MAX_NODES];
    memset(&graph, 0xa5, sizeof(graph));
    memset(&ir, 0xa5, sizeof(ir));
    memset(unresolved, 0xa5, sizeof(unresolved));
    auto status = shell_dep_graph_parse_with_fast_resolver(
        source, strlen(source), "/workspace", &limits, nullptr, &graph, nullptr,
        unresolved, &ir);
    if (status == SHELL_DEP_OK || !empty_failure(graph, ir, unresolved))
      return fail("new admission boundary", source);
  }
  return true;
}
} // namespace

int main() {
  sair_test::arena workspace;
  if (!boundaries(workspace) || !admission(workspace) ||
      !extra_words(workspace) || !next_boundaries(workspace))
    return 1;
  for (unsigned form = 0; form < 256; ++form) {
    auto ex = sair_test::generate(static_cast<uint8_t>(form),
                                  static_cast<uint8_t>(form),
                                  static_cast<uint8_t>(form % 9));
    auto next = sair_test::generate_next(static_cast<uint8_t>(form),
                                         static_cast<uint8_t>(form),
                                         static_cast<uint8_t>(form % 9));
    auto transfers = sair_test::generate_transfers(
        static_cast<uint8_t>(form), static_cast<uint8_t>(form),
        static_cast<uint8_t>(form % 9));
    auto parameters = sair_test::generate_parameters(
        static_cast<uint8_t>(form), static_cast<uint8_t>(form),
        static_cast<uint8_t>(form % 9));
    auto transforms = sair_test::generate_transforms(
        static_cast<uint8_t>(form), static_cast<uint8_t>(form),
        static_cast<uint8_t>(form % 9));
    if (!sair_test::generated(transforms, workspace, true) ||
        !sair_test::generated(parameters, workspace, true) ||
        !sair_test::generated(transfers, workspace, true) ||
        !sair_test::generated(ex, workspace, true) ||
        !sair_test::generated(next, workspace, true)) {
      fprintf(stderr, "generated selector %u\n", form);
      return 1;
    }
  }
  puts("SAIR invariants: PASS (1280 generated cases and fixed boundaries)");
  return 0;
}
