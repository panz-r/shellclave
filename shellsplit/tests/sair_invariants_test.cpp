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
} // namespace

int main() {
  sair_test::arena workspace;
  if (!boundaries(workspace) || !admission(workspace) ||
      !extra_words(workspace))
    return 1;
  for (unsigned form = 0; form < 256; ++form) {
    auto ex = sair_test::generate(static_cast<uint8_t>(form),
                                  static_cast<uint8_t>(form),
                                  static_cast<uint8_t>(form % 9));
    if (!sair_test::generated(ex, workspace, true)) {
      fprintf(stderr, "generated selector %u\n", form);
      return 1;
    }
  }
  puts("SAIR invariants: PASS (256 generated cases and fixed boundaries)");
  return 0;
}
