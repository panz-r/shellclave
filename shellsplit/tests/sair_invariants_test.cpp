#include "sair_invariants.h"

namespace {
using namespace sair_test;

bool dynamic_terminal_option_guards(arena &workspace) {
  shell_dep_graph_t graph;
  const struct {
    const char *expression;
    const char *value;
    bool enters, modeled;
    unsigned reads = 1;
    shell_dep_scalar_fact_kind_t kind = SHELL_DEP_SCALAR_EXACT;
  } cases[] = {
      {R"(-t "$x")", "not-a-fd", false, true},
      {R"(-o "$x")", "shellclave_no_such_option", false, true},
      {R"(! -t "$x")", "not-a-fd", true, true},
      {"-z $x", "", true, true},
      {"-n $x", "", false, true},
      {"! -n $x", "", true, true},
      {"-t $x", "", false, true},
      {"-o $x", "", false, true},
      {"\"pre\\\nfix\"${x} == \"prefixone two\"", "one two", true, true, 1},
      {"${x}=ready == 'one two=ready'", "one two", true, true, 1},
      {"räksmörgås-${x} == 'räksmörgås-one two'", "one two", true, true, 1},
      {"'tag=;#'${x} == 'tag=;#one two'", "one two", true, true, 1},
      {"\"price \\$ \"${x} == 'price $ one two'", "one two", true, true, 1},
      {"'path\\ '${x} == 'path\\ one two'", "one two", true, true, 1},
      {"'price $ '${x} == 'price $ one two'", "one two", true, true, 1},
      {"'räksmörgås '${x} == 'räksmörgås one two'", "one two", true, true, 1},
      {"${x}\"${x}\\q\" == \"one twoone two\\q\"", "one two", true, true, 2},
      {"\"pre\t${x}\"${x} == \"pre\tone twoone two\"", "one two", true, true,
       2},
      {"\"it's ${x}\"${x} == \"it's one twoone two\"", "one two", true, true,
       2},
      {"${x}\"${x}\\\npost\" == \"one twoone twopost\"", "one two", true, true,
       2},
      {"\"pre\\\n${x}\"${x} == \"preone twoone two\"", "one two", true, true,
       2},
      {R"("tag=;#${x}"${x} == "tag=;#one twoone two")", "one two", true, true,
       2},
      {R"("pre\`${x}"${x} == "pre\`one twoone two")", "one two", true, true, 2},
      {R"("pre\\${x}"${x} == "pre\\one twoone two")", "one two", true, true, 2},
      {R"("pre\$${x}"${x} == "pre\$one twoone two")", "one two", true, true, 2},
      {R"("pre\"${x}"${x} == "pre\"one twoone two")", "one two", true, true, 2},
      {R"(${x}"${x}\`post" == "one twoone two\`post")", "one two", true, true,
       2},
      {R"(${x}"${x}\\post" == "one twoone two\\post")", "one two", true, true,
       2},
      {R"(${x}"${x}\$y" == "one twoone two\$y")", "one two", true, true, 2},
      {R"(${x}"${x}\"post" == "one twoone two\"post")", "one two", true, true,
       2},
      {R"("räksmörgås ${x}"${x} == "räksmörgås one twoone two")", "one two",
       true, true, 2},
      {R"("${x} / ${x}"${x} == "one two / one twoone two")", "one two", true,
       true, 3},
      {R"("${x} post"${x} == "one two postone two")", "one two", true, true, 2},
      {R"("pre ${x}"${x} == "pre one twoone two")", "one two", true, true, 2},
      {R"("${x:+selected}"${x} == "selectedone two")", "one two", true, true,
       2},
      {R"("${x:-fallback}"${x} == "one twoone two")", "one two", true, true, 2},
      {R"("${#x}"${x} == "7one two")", "one two", true, true, 2},
      {R"(pre${#x}${x} == "pre7one two")", "one two", true, true, 2},
      {R"("${x}${x}"${x} == "one twoone twoone two")", "one two", true, true,
       3},
      {R"(pre${x:+selected}${x} == "preselectedone two")", "one two", true,
       true, 2},
      {R"(pre${x+selected}${x} == "preselectedone two")", "one two", true, true,
       2},
      {R"(pre${x:-fallback} == "preone two")", "one two", true, true},
      {R"(pre${x-fallback} == "preone two")", "one two", true, true},
      {R"(pre$'\x20'${x} == "pre one two")", "one two", true, true},
      {R"(${x}$'\x2a' == "one two*")", "one two", true, true},
      {R"(pre\ ${x} == "pre one two")", "one two", true, true},
      {R"(${x}\ post == "one two post")", "one two", true, true},
      {R"('pre word'${x} == "pre wordone two")", "one two", true, true},
      {R"("pre *"${x} == "pre *one two")", "one two", true, true},
      {R"(pre${x:-two words} == 'pretwo words')", "", true, true},
      {R"(pre${x:-$other} == 'pretwo words')", "", false, false},
      {R"(tag%${x}^ == 'tag%one two^')", "one two", true, true},
      {R"(tag%${other}^ == 'tag%one two^')", "one two", false, false},
      {R"("pre\\\\${x}"${x} == 'pre\\one twoone two')", "one two", true, true,
       2},
      {R"("pre\\\\${x}"${other} == 'pre\\one twoone two')", "one two", false,
       false},
      {"'left\fright'${x} == 'left\frightone two'", "one two", true, true},
      {"\"left\v${x}\"${x} == 'left\vone twoone two'", "one two", true, true,
       2},
      {R"(tag*${x}? == 'tag*one two?')", "one two", true, true},
      {R"([tag]${x} == '[tag]one two')", "one two", true, true},
      {R"(tag*${other}? == 'tag*one two?')", "one two", false, false},
      {R"(pre${x:-"new * tag"} == 'prenew * tag')", "", true, true},
      {R"(pre${x:+"new * tag"} == 'prenew * tag')", "one two", true, true},
      {R"(pre${x:-"new $other"} == 'prenew * tag')", "", false, false},
      {R"("pre\\\"${x}"${x} == 'pre\"one twoone two')", "one two", true, true,
       2},
      {R"("pre\\\"${x}"${other} == 'pre\"one twoone two')", "one two", false,
       false},
      {R"(\é${x} == 'éone two')", "one two", true, true},
      {R"(\é${other} == 'éone two')", "one two", false, false},
      {R"(tag#${x} == 'tag#one two')", "one two", true, true},
      {R"(tag#${other} == 'tag#one two')", "one two", false, false},
      {R"({${x}} == '{one two}')", "one two", true, true},
      {R"({${other}} == '{one two}')", "one two", false, false},
      {R"("pre\q${x}"${x} == 'pre\qone twoone two')", "one two", true, true, 2},
      {R"("pre\q${x}"${other} == 'pre\qone twoone two')", "one two", false,
       false},
      {R"("pre${x:+new * tag}"${x} == 'prenew * tagone two')", "one two", true,
       true, 2},
      {R"("pre${x:+new ${other}}"${x} == 'prenew * tagone two')", "one two",
       false, false},
      {R"(tag~${x} == 'tag~one two')", "one two", true, true},
      {R"(tag~${other} == 'tag~one two')", "one two", false, false},
      {R"(tag!${x} == 'tag!one two')", "one two", true, true},
      {R"(tag!${other} == 'tag!one two')", "one two", false, false},
      {R"("pre${x:-new * tag}"${x} == 'preone twoone two')", "one two", true,
       true, 2},
      {R"("pre${x:-new ${other}}"${x} == 'prenew')", "", false, false},
      {R"(-e ${x}""${x})", "", false, true, 2},
      {R"(! -d "${x}"''${x})", "", true, true, 2},
      {R"(-e ${x}""${x})", "ordinary", false, false},
      {R"("${x}"${x} == "one twoone two")", "one two", true, true, 2},
      {R"(${x}"${x}" == "***" )", "**", false, true, 2},
      {R"(pre\*${x} == "pre*one two")", "one two", true, true},
      {R"(pre${x}\? == "preone two?")", "one two", true, true},
      {R"(a/${x}:b == "a/one two:b")", "one two", true, true},
      {R"(a@${x},b == "a@one two,b")", "one two", true, true},
      {R"(pre""${x}''post == "preone twopost")", "one two", true, true},
      {R"(-z ${x}""${x})", "", true, true, 2},
      {"-f ${x}${x}", "", false, true, 2},
      {"-e $''${x}", "", false, true, 1},
      {"-e ${x:-}", nullptr, false, true},
      {R"(${x#src/} == 'one two')", "src/one two", true, true},
      {R"(${x%.txt} == 'one two')", "one two.txt", true, true},
      {R"(${x#src?} == 'one two')", "src/one two", true, true},
      {R"(${x%?} == 'one two')", "one two!", true, true},
      {R"(${x%?} == 'one two')", "one twoé", false, false},
      {R"(${x/.old/.new} == 'one two.new')", "one two.old", true, true},
      {R"(${x//old/new} == 'new new')", "old old", true, true},
      {R"(${x//[ab]/X} == 'XX cd')", "ab cd", true, true},
      {R"(${x/a?/zz} == 'zz cd')", "ab cd", true, true},
      {R"(${x/?/X} == 'X note')", "é note", false, false},
      {R"(! -t ${x#fd=})", "fd=not a number", true, true},
      {R"('backtick `'${x} == 'backtick `one two')", "one two", true, true},
      {R"(pre\;${x}\& == 'pre;one two&')", "one two", true, true},
      {R"(pre\(${x}\) == 'pre(one two)')", "one two", true, true},
      {R"('~^%'"${x}" == '~^%one two')", "one two", true, true},
      {R"("~^%${x}"${x} == "~^%one twoone two")", "one two", true, true, 2},
      {"'left\nright'${x} == 'left\nrightone two'", "one two", true, true},
      {"\"left\n${x}\"${x} == 'left\none twoone two'", "one two", true, true,
       2},
      {R"(\{${x}\} == '{one two}')", "one two", true, true},
      {R"(\!\#${x}\~ == '!#one two~')", "one two", true, true},
      {R"(\a${x}\2 == 'aone two2')", "one two", true, true},
      {"'left\rright'${x} == 'left\rrightone two'", "one two", true, true},
      {R"sc('pre"'${x} == 'pre"one two')sc", "one two", true, true},
      {R"(pre\$${x} == 'pre$one two')", "one two", true, true},
      {R"sc(pre\"${x} == 'pre"one two')sc", "one two", true, true},
      {R"("pre\q"${x} == 'pre\qone two')", "one two", true, true},
      {R"("\\"${x} == '\one two')", "one two", true, true},
      {"pre\\\n${x} == 'preone two'", "one two", true, true},
      {"${x}\\\npost == 'one twopost'", "one two", true, true},
      {R"(${x#prefix} -eq 5)", "prefix2 + 3", true, true},
      {R"(5 -ne ${x/%x/})", "2 + 3x", false, true},
      {R"(${x#prefix} -eq 0)", "prefix1 / 0", false, false},
      {R"('<'${x}'>' == '<one two>')", "one two", true, true},
      {R"("a|${x}&b" == 'a|one two&b')", "one two", true, true},
      {R"('('${x}')' == '(one two)')", "one two", true, true},
      {R"("{${x}}" == '{one two}')", "one two", true, true},
      {R"('pre!'${x} == 'pre!one two')", "one two", true, true},
      {R"("pre!${x}" != 'pre!one two')", "one two", false, true},
      {R"(-t ${x#fd=})", "fd=0", false, false},
      {R"(! -t ${x//bad/no})", "bad fd", true, true},
      {R"(! -o ${x/x/no})", "x option", true, true},
      {R"(-o ${x#name=})", "name=nounset", false, false},
      {R"(! -o ${x#name=})", "name=bad option", true, true},
      {R"(dir\/${x}\+v == 'dir/one two+v')", "one two", true, true},
      {R"(name\=${x}\:v != 'name=one two:v')", "one two", false, true},
      {"'pre\tx'${x} == 'pre\txone two'", "one two", true, true},
      {"\"pre\tx\"${x} != 'pre\txone two'", "one two", false, true},
      {"-e ${x:-note}", nullptr, false, false},
      {"-e ${x+note}", nullptr, false, true},
      {"-e ${x:+}", nullptr, false, true, 1, SHELL_DEP_SCALAR_NONEMPTY},
      {"-e ${x:+note}", nullptr, false, false, 1, SHELL_DEP_SCALAR_NONEMPTY},
      {"-e ${x##src*}", "src/tree", false, true},
      {"-e ${x%[ab][bc]}", "ac", false, true},
      {"-e ${x#src*}", "src/tree", false, false},
      {"-e ${x%[ab][bc]}", "aac", false, false},
      {"-e ${x#?*}", "", false, true},
      {"-e ${x%[ab]}", "", false, true},
      {"-e ${x#?*}", "ab", false, false},
      {"-e ${x#note}", "", false, true},
      {"-e ${x%%note}", "", false, true},
      {"-e ${x#}", "", false, true},
      {"-e ${x#note}", "note", false, true},
      {"-e ${x#note}", "notebook", false, false},
      {"-e ${x/a?c/}", "abc", false, true},
      {"-e ${x/a?c/}", "zabc", false, false},
      {"-e ${x/#a?c/}", "abc", false, true},
      {"-e ${x/%a?c/}", "abc", false, true},
      {"-e ${x/%a?c/}", "zabc", false, false},
      {"-e ${x//[ab]?/}", "axbyaq", false, true},
      {"-e ${x//a?/}", "axzay", false, false},
      {"-e ${x//ab*/}", "abab", false, true},
      {"-e ${x/*/}", nullptr, false, true, 1, SHELL_DEP_SCALAR_PRESENT},
      {"-e ${x//*?*/}", nullptr, false, true, 1, SHELL_DEP_SCALAR_NONEMPTY},
      {"-e ${x/*??*/}", nullptr, false, false, 1, SHELL_DEP_SCALAR_PRESENT},
      {"-e ${x/*/}", nullptr, false, false, 1, SHELL_DEP_SCALAR_NULLISH},
      {"-e ${x/?/}", "", false, true},
      {"-e ${x//[ab]/}", "", false, true},
      {"-e ${x/*/fallback}", "", false, false},
      {"-e ${x/note/fallback}", "", false, true},
      {"-e ${x//note/fallback}", "", false, true},
      {"-e ${x/#note/fallback}", "", false, true},
      {"-e ${x/note/fallback}", "note", false, false},
      {"-e ${x//ab/}", "abab", false, true},
      {"-e ${x//aa/}", "aaaaaa", false, true},
      {"-e ${x//aa/}", "aaaaa", false, false},
      {"-e ${x//ab/}", "abac", false, false},
      {"-e ${x/ab/}", "abab", false, false},
      {"-e ${x/note/}", "note", false, true},
      {"-e ${x/note/}", "notebook", false, false},
      {"-e ${x+dir/note}", nullptr, false, true},
      {"-e ${x:+dir/note}", "", false, true},
      {"-e ${x-dir/note}", "", false, true},
      {"-e ${x:-dir/note}", "", false, false},
      {"-e ${x:+dir/note}", nullptr, false, true, 1, SHELL_DEP_SCALAR_NULLISH},
      {"-e ${x:+dir/note}", nullptr, false, false, 1, SHELL_DEP_SCALAR_PRESENT},
      {"-e ${x##*?*}", nullptr, false, true, 1, SHELL_DEP_SCALAR_NONEMPTY},
      {"-e ${x%%**?}", nullptr, false, true, 1, SHELL_DEP_SCALAR_PRESENT},
      {"-e ${x##*??*}", nullptr, false, false, 1, SHELL_DEP_SCALAR_PRESENT},
      {"-e ${x##*}", nullptr, false, true, 1, SHELL_DEP_SCALAR_NONEMPTY},
      {"-e ${x##*}", nullptr, false, false, 1, SHELL_DEP_SCALAR_NULLISH},
      {"-e ${x#*}", nullptr, false, false, 1, SHELL_DEP_SCALAR_NONEMPTY},
      {"-e ${x:+}", nullptr, false, true, 1, SHELL_DEP_SCALAR_NULLISH},
      {"-e ${x##?*}", nullptr, false, true, 1, SHELL_DEP_SCALAR_PRESENT},
      {"-e ${x%%*?}", nullptr, false, true, 1, SHELL_DEP_SCALAR_PRESENT},
      {"-e ${x##??}", nullptr, false, false, 1, SHELL_DEP_SCALAR_PRESENT},
      {"-e ${x##*}", "ordinary", false, true, 1, SHELL_DEP_SCALAR_EXACT},
      {"-e ${x##*}", nullptr, false, false, 1, SHELL_DEP_SCALAR_EXACT},
      {"-e ${x##*}", nullptr, false, true, 1, SHELL_DEP_SCALAR_PRESENT},
      {"-e ${x%%*}", nullptr, false, true, 1, SHELL_DEP_SCALAR_PRESENT},
      {"-e ${x#*}", nullptr, false, false, 1, SHELL_DEP_SCALAR_PRESENT},
      {"-e ${x-}", nullptr, false, true, 1, SHELL_DEP_SCALAR_NULLISH},
      {"-e ${x-note}", nullptr, false, false, 1, SHELL_DEP_SCALAR_NULLISH},
      {"-e ${x:+}", nullptr, false, true, 1, SHELL_DEP_SCALAR_PRESENT},
      {"-e ${x:+selected}", nullptr, false, true, 1, SHELL_DEP_SCALAR_NULLISH},
      {"-e ${x:+selected}", nullptr, false, false, 1, SHELL_DEP_SCALAR_PRESENT},
      {"-e ${x+}", nullptr, false, true, 1, SHELL_DEP_SCALAR_PRESENT},
      {"-e ${x-fallback}", nullptr, false, false, 1, SHELL_DEP_SCALAR_PRESENT},
      {"-e ${x:-}", nullptr, false, true, 1, SHELL_DEP_SCALAR_NULLISH},
      {"-e $x", nullptr, false, false, 1, SHELL_DEP_SCALAR_NULLISH},
      {"-e $'a'${x}", "", false, false, 1},
      {"-e \"${x:+}\"", "file", false, true, 1},
      {"-e \"${x:-}\"", "", false, true, 1},
      {"-e ${x:+selected}", "", false, true, 1},
      {"-e ${x-fallback}", "", false, true, 1},
      {"-e ${x:-}${x:+}", "", false, true, 2},
      {"-e ${x:+}", "file", false, true, 1},
      {"-e ${x:-}", "", false, true, 1},
      {"! -d ${x}${x}", "", true, true, 2},
      {"-f ${x}${x}", "ordinary", false, false},
      {"1${x} -eq 15", "2 + 3", true, true},
      {"15 -gt 1${x}", "2 + 3", false, true},
      {"-o pre${x}post", "one two", false, true},
      {"-t pre${x}post", "one two", false, true},
      {"! -t pre${x}post", "one two", true, true},
      {R"("preone twopost" < pre${x}post)", "one two", false, true},
      {R"(! "preone twopost" > pre${x}post)", "one two", true, true},
      {"-o $x", "unknown option", false, true},
      {"-t $x", "not a descriptor", false, true},
      {"! -o $x", "unknown option", true, true},
      {"$x -eq 15", "12 + 3", true, true},
      {"15 -eq $x", "12 + 3", true, true},
      {"$x -gt 15", "12 + 3", false, true},
      {"$x == ''", "", true, true},
      {"$x != literal", "", true, true},
      {"$x == *", "", true, true},
      {"$x == ?", "", false, true},
      {"-n $x", "one two", true, true},
      {"-z $x", "*", false, true},
      {R"($x == "one two")", "one two", true, true},
      {R"($x == "*")", "*", true, true},
      {R"($x == "?")", "*", false, true},
      {R"("one two" < $x)", "one two", false, true},
      {R"(! "one two" > $x)", "one two", true, true},
      {R"("one two" < $x)", "other words", false, false},
      {"'' > $x", "", false, true},
      {R"(${x}${x} == 'one twoone two')", "one two", true, true, 2},
      {"-z ${x}${x}", "", true, true, 2},
      {R"(${x}${x} == '**')", "*", true, true, 2},
      {R"(${x}${unknown} == 'one two')", "one two", false, false},
      {R"(pre${x}post == 'preone twopost')", "one two", true, true},
      {R"(${x}._${x} == '*._*')", "*", true, true, 2},
      {R"(-n pre${x}post)", "", true, true},
      {R"(pre${unknown}post == prepost)", "", false, false},
      {R"(-t "$x")", "0", false, false},
      {R"(-o "$x")", "nounset", false, false},
  };
  for (const auto &fixture : cases) {
    const std::string source = std::string("if [[ ") + fixture.expression +
                               " ]]; then echo selected; else echo other; fi";
    shell_dep_limits_t limits;
    if (!workspace.limits(source.size(), limits))
      return fail("conditional workspace", source);
    const shell_dep_entry_scalar_t entry = {
        "x",
        fixture.value,
        1,
        fixture.value ? static_cast<uint32_t>(strlen(fixture.value)) : 0,
        fixture.kind,
        0,
        {}};
    auto status = shell_dep_graph_parse_with_entry_scalars(
        source.data(), source.size(), "/workspace", &limits, &entry, 1, &graph);
    if (!fixture.modeled) {
      if (status != SHELL_DEP_EUNMODELED || graph.sair_operation_count)
        return fail("runtime-dependent conditional must stay unmodeled",
                    source);
      continue;
    }
    if (status != SHELL_DEP_OK || !shell_dep_graph_validate(&graph).valid ||
        graph.sair_operation_count != 4 + fixture.reads)
      return fail("conditional graph must validate", source);
    unsigned reads = 0, guards = 0, arms = 0;
    for (uint32_t i = 0; i < graph.edge_count; ++i) {
      const auto &edge = graph.edges[i];
      if (edge.type == SHELL_EDGE_FILE_TEST ||
          edge.type == SHELL_EDGE_FILE_COMPARE)
        return fail("conditional has unexpected filesystem observation",
                    source);
      reads += edge.type == SHELL_EDGE_ENV &&
               edge.flags == SHELL_DEP_EDGE_FLAG_ENV_READ;
    }
    const char *arm = fixture.enters ? "selected" : "other";
    for (uint32_t i = 0; i < graph.node_count; ++i) {
      if (graph.nodes[i].type != SHELL_NODE_CMD)
        continue;
      const auto &cmd = graph.nodes[i].cmd;
      if (cmd.kind == SHELL_COMMAND_CONDITIONAL) {
        if (cmd.conditional_truth !=
            (fixture.enters ? SHELL_CONDITIONAL_TRUE : SHELL_CONDITIONAL_FALSE))
          return fail("incorrect resolved conditional truth", source);
        ++guards;
      } else if (cmd.token_count == 2 && cmd.token_lens[1] == strlen(arm) &&
                 !memcmp(cmd.tokens[1], arm, cmd.token_lens[1])) {
        ++arms;
      } else {
        return fail("unexpected conditional arm retained", source);
      }
    }
    if (reads != fixture.reads || guards != 1 || arms != 1)
      return fail("incorrect resolved conditional dependencies", source);
  }
  return true;
}

bool lowered_compound_file_guards(arena &workspace) {
  const struct {
    const char *expression;
    unsigned compares;
    bool enters;
    unsigned reads = 0;
    const char *entry_value = "";
    const char *resolved = nullptr;
  } fixtures[] = {
      {"'' -nt $x", 1, false, 1, "dir/note", "dir/note"},
      {"$x -nt ''", 3, false, 1, "dir/note"},
      {R"('' -nt "$x")", 1, false, 1, "dir/my note", "dir/my note"},
      {"'' -nt $x", 1, false, 1, "dir/my note", "dir/my note"},
      {"'' -nt $x", 1, false, 1, "räksmörgås.txt", "räksmörgås.txt"},
      {R"('' -nt "$x")", 1, false, 1, "dir/file[1]*", "dir/file[1]*"},
      {R"("$x" -nt '')", 3, false, 1, "dir/file[1]*"},
      {R"(x && '' -nt "$x")", 1, false, 1, "dir/my note", "dir/my note"},
      {R"(x || '' -nt "$x")", 0, true, 0, "dir/my note"},
      {R"(x && "$x" -nt '')", 3, false, 1, "dir/my note"},
      {"'' -nt ${x#src/}", 1, false, 1, "src/file", "file"},
      {"'' -nt ${x%.txt}", 1, false, 1, "dir/file.txt", "dir/file"},
      {"'' -nt ${x##src?}", 1, false, 1, "srcXfile", "file"},
      {"'' -nt ${x%?}", 3, false, 1, "fileé"},
      {"'' -nt ${x/.old/.new}", 1, false, 1, "dir/file.old", "dir/file.new"},
      {"'' -nt ${x//aa/b}", 1, false, 1, "aaaa", "bb"},
      {"'' -nt ${x//[ab]/}", 1, false, 1, "dir/abc", "dir/c"},
      {"'' -nt ${x/?/}", 3, false, 1, "éfile"},
      {"'' -nt ${x//[ab]/X}", 1, false, 1, "dir/abc", "dir/XXc"},
      {"'' -nt ${x/a?/zz}", 1, false, 1, "dir/abc", "dir/zzc"},
      {"'' -nt ${x/?/X}", 3, false, 1, "éfile"},
      {"'' -nt ${x/?/$unknown}", 3, false, 1, "file"},
      {R"('' -nt $'dir\057'${x})", 1, false, 1, "note", "dir/note"},
      {R"('' -nt ${x}$'\056txt')", 1, false, 1, "note", "note.txt"},
      {R"('' -nt $'dir\012'${x})", 3, false, 1, "note"},
      {R"('' -nt $'dir\t'${x})", 1, false, 1, "note", "dir\tnote"},
      {R"('' -nt ${x}$'\ttxt')", 1, false, 1, "note", "note\ttxt"},
      {R"('' -nt dir\t${x})", 3, false, 1, "note"},
      {R"('' -nt $'dir\u002f'${x})", 1, false, 1, "note", "dir/note"},
      {R"('' -nt ${x}$'\u002etxt')", 1, false, 1, "note", "note.txt"},
      {R"('' -nt $'dir\u00e9'${x})", 3, false, 1, "note"},
      {R"('' -nt dir\/${x}\+v)", 1, false, 1, "note", "dir/note+v"},
      {R"('' -nt name\=${x}\:v)", 1, false, 1, "note", "name=note:v"},
      {R"('' -nt "dir\/${x}")", 3, false, 1, "note"},
      {R"('' -nt $'dir\U0000002f'${x})", 1, false, 1, "note", "dir/note"},
      {R"('' -nt ${x}$'\U0000002etxt')", 1, false, 1, "note", "note.txt"},
      {R"('' -nt $'dir\U000000e9'${x})", 3, false, 1, "note"},
      {R"('' -nt $'dir\x9'${x})", 1, false, 1, "note", "dir\tnote"},
      {R"('' -nt ${x}$'\x9note')", 1, false, 1, "leaf", "leaf\tnote"},
      {R"('' -nt $'dir\xa'${x})", 3, false, 1, "note"},
      {R"('' -nt $'dir\57'${x})", 1, false, 1, "note", "dir/note"},
      {R"('' -nt ${x}$'\56txt')", 1, false, 1, "note", "note.txt"},
      {R"('' -nt $'dir\12'${x})", 3, false, 1, "note"},
      {"'' -nt ${x:-fallback}", 1, false, 1, "dir/note", "dir/note"},
      {"'' -nt ${x-fallback}", 1, false, 1, "dir/note", "dir/note"},
      {"'' -nt ${x:-fallback}", 1, false, 1, "", "fallback"},
      {"${x:-fallback} -nt ''", 3, false, 1},
      {R"('' -nt "${x:-fallback}")", 1, false, 1, "dir/my note", "dir/my note"},
      {R"("${x:-fallback}" -nt '')", 3, false, 1, "dir/my note"},
      {"'' -nt $x", 1, false, 1, "mail+tag@host:part=1",
       "mail+tag@host:part=1"},
      {"'' -nt ${x+chosen}", 1, false, 1, "", "chosen"},
      {"'' -nt ${x:+chosen}", 1, false, 1, "file", "chosen"},
      {"${x:+chosen} -nt ''", 3, false, 1, "file"},
      {"'' -nt ${x:-dir/file.txt}", 1, false, 1, "", "dir/file.txt"},
      {"'' -nt ${x:-$unknown}", 3, false, 1},
      {"'' -nt ${x}${x}", 1, false, 2, "note", "notenote"},
      {"'' -nt ${x}${unknown}", 3, false, 2, "note"},
      {"'' -nt dir/${x}.txt", 1, false, 1, "note", "dir/note.txt"},
      {"dir/${x}.txt -nt ''", 3, false, 1, "note"},
      {R"('' -nt 'my dir/'${x})", 1, false, 1, "note", "my dir/note"},
      {R"('my dir/'${x} -nt '')", 3, false, 1, "note"},
      {"'' -nt dir/${x:-fallback}.txt", 1, false, 1, "", "dir/fallback.txt"},
      {"dir/${x:-fallback}.txt -nt ''", 3, false, 1, ""},
      {"'' -nt dir/${x:+ready}.txt", 1, false, 1, "present", "dir/ready.txt"},
      {"'' -nt dir/${x:+ready}.txt", 1, false, 1, "", "dir/.txt"},
      {"'' -nt dir/${#x}.txt", 1, false, 1, "one two", "dir/7.txt"},
      {"'' -nt dir/${#x}.txt", 3, false, 1, "é"},
      {R"('' -nt my\ dir/${x})", 1, false, 1, "note", "my dir/note"},
      {R"(my\ dir/${x} -nt '')", 3, false, 1, "note"},
      {"'' -nt \"pre\\\nfix\"${x}", 1, false, 1, "note", "prefixnote"},
      {"\"pre\\\nfix\"${x} -nt ''", 3, false, 1, "note"},
      {"'' -nt base/${x:-fallback/file}.txt", 1, false, 1, "",
       "base/fallback/file.txt"},
      {"'' -nt base/${x:-fallback/file}.txt", 1, false, 1, "note",
       "base/note.txt"},
      {"'' -nt base/${x:+ready/file}.txt", 1, false, 1, "present",
       "base/ready/file.txt"},
      {"'' -nt base/${x:+ready/file}.txt", 1, false, 1, "", "base/.txt"},
      {R"('' -nt $'dir/'${x})", 1, false, 1, "note", "dir/note"},
      {R"($'dir/'${x} -nt '')", 3, false, 1, "note"},
      {R"('' -nt dir/\[${x}\])", 1, false, 1, "note", "dir/[note]"},
      {R"(dir/\[${x}\] -nt '')", 3, false, 1, "note"},
      {"'' -nt dir/${x:-mail+tag@host:part=1}", 1, false, 1, "",
       "dir/mail+tag@host:part=1"},
      {"dir/${x:-mail+tag@host:part=1} -nt ''", 3, false, 1, ""},
      {R"('' -nt $'dir\x2f'${x})", 1, false, 1, "note", "dir/note"},
      {R"($'dir\x2f'${x} -nt '')", 3, false, 1, "note"},
      {R"('' -nt $'dir\x0a'${x})", 3, false, 1, "note"},
      {R"('' -nt ${x:-"my note"})", 1, false, 1, "", "my note"},
      {R"('' -nt ${x:-"my note"})", 1, false, 1, "given", "given"},
      {R"(${x:-"my note"} -nt '')", 3, false, 1, ""},
      {"'' -nt $x", 1, false, 1, "dir/my\tnote", "dir/my\tnote"},
      {"'' -nt $x", 1, false, 1, "dir/a#b%20", "dir/a#b%20"},
      {"$x -nt ''", 3, false, 1, "dir/a#b%20"},
      {"$x -nt ''", 3, false, 1, "dir/my\tnote"},
      {"x || '' -ef /left", 0, true},
      {"x && '' -ef /left", 1, false},
      {"'' -nt /left || /right -ot ''", 2, false},
      {"x && /left -nt ''", 3, false},
      {"x || $x -ef /left", 0, true},
      {"x && $x -ef /left", 1, false, 1},
      {"$x -nt /left || /right -ot $x", 2, false, 2},
      {"x && /left -nt $x", 3, false, 1},
      {"x && $unknown -ef /left", 3, false},
      {"x && ${x}${x} -ef /left", 1, false, 2},
      {"x && /left -nt ${x}${x}", 3, false, 2},
  };
  for (const auto &fixture : fixtures) {
    const std::string source = std::string("if [[ ") + fixture.expression +
                               " ]]; then echo selected; else echo other; fi";
    shell_dep_limits_t limits;
    if (!workspace.limits(source.size(), limits))
      return fail("compound file workspace", source);
    shell_dep_graph_t graph;
    const shell_dep_entry_scalar_t entry = {
        "x",
        fixture.entry_value,
        1,
        static_cast<uint32_t>(strlen(fixture.entry_value)),
        SHELL_DEP_SCALAR_EXACT,
        0,
        {}};
    auto status = shell_dep_graph_parse_with_entry_scalars(
        source.data(), source.size(), "/workspace", &limits, &entry, 1, &graph);
    if (fixture.compares == 3) {
      if (status != SHELL_DEP_EUNMODELED || graph.sair_operation_count)
        return fail("indeterminate compound file guard was lowered", source);
      continue;
    }
    if (status != SHELL_DEP_OK ||
        graph.sair_operation_count != 4 + fixture.reads ||
        !shell_dep_graph_validate(&graph).valid)
      return fail("compound file graph must validate", source);
    unsigned comparisons = 0, paths = 0, guards = 0, arms = 0, reads = 0;
    for (uint32_t i = 0; i < graph.edge_count; ++i)
      reads += graph.edges[i].type == SHELL_EDGE_ENV &&
               graph.edges[i].flags == SHELL_DEP_EDGE_FLAG_ENV_READ;
    const char *arm = fixture.enters ? "selected" : "other";
    for (uint32_t i = 0; i < graph.node_count; ++i) {
      const auto &node = graph.nodes[i];
      if (node.type == SHELL_NODE_FILE_COMPARISON) {
        if (node.execution_ordinal != 1)
          return fail("compound file ordinal", source);
        ++comparisons;
      } else if (node.type == SHELL_NODE_DOC &&
                 node.doc.kind == SHELL_DOC_FILE) {
        if (node.doc.flags & SHELL_DEP_DOC_FLAG_RESOLVED_PATH) {
          if (!fixture.resolved ||
              node.doc.value_len != strlen(fixture.resolved) ||
              memcmp(node.doc.value, fixture.resolved, node.doc.value_len))
            return fail("wrong exact nonempty comparison pathname", source);
          ++paths;
        } else {
          paths += node.doc.path_len && node.doc.path[0] == '/';
        }
      } else if (node.type == SHELL_NODE_CMD) {
        if (node.cmd.kind == SHELL_COMMAND_CONDITIONAL &&
            node.cmd.conditional_truth == (fixture.enters
                                               ? SHELL_CONDITIONAL_TRUE
                                               : SHELL_CONDITIONAL_FALSE))
          ++guards;
        else if (node.cmd.token_count == 2 &&
                 node.cmd.token_lens[1] == strlen(arm) &&
                 !memcmp(node.cmd.tokens[1], arm, node.cmd.token_lens[1]))
          ++arms;
        else
          return fail("wrong compound guard branch", source);
      }
    }
    if (comparisons != fixture.compares || paths != fixture.compares ||
        guards != 1 || arms != 1 || reads != fixture.reads)
      return fail("wrong reached compound file observation set", source);
  }
  return true;
}

bool lowered_empty_binary_file_guards(arena &workspace) {
  const struct {
    const char *expression;
    unsigned kind;
    bool negated;
    unsigned empty_operands;
    unsigned reads = 0;
  } fixtures[] = {
      {"'' -nt ''", SHELL_FILE_COMPARE_NEWER, false, 3},
      {R"('' -ot "")", SHELL_FILE_COMPARE_OLDER, false, 3},
      {"'' -ef ''", SHELL_FILE_COMPARE_SAME, false, 3},
      {"'' -nt /fixture", SHELL_FILE_COMPARE_NEWER, false, 1},
      {"/fixture -ot ''", SHELL_FILE_COMPARE_OLDER, false, 2},
      {"'' -ef /fixture", SHELL_FILE_COMPARE_SAME, false, 1},
      {"/fixture -ef ''", SHELL_FILE_COMPARE_SAME, false, 2},
      {"! '' -nt /fixture", SHELL_FILE_COMPARE_NEWER, true, 1},
      {"/fixture -nt ''", 0, false, 0},
      {"'' -ot /fixture", 0, false, 0},
      {"/left -ef /right", 0, false, 0},
      {"! '' -ef ''", SHELL_FILE_COMPARE_SAME, true, 3},
      {"/left -ef /right || x", 0, false, 0},
      {R"("$x" -nt /fixture)", SHELL_FILE_COMPARE_NEWER, false, 1, 1},
      {R"(/fixture -ot "$x")", SHELL_FILE_COMPARE_OLDER, false, 2, 1},
      {R"(! /fixture -ef "$x")", SHELL_FILE_COMPARE_SAME, true, 2, 1},
      {R"("$x" -ef "$x")", SHELL_FILE_COMPARE_SAME, false, 3, 2},
      {"$x -nt /fixture", SHELL_FILE_COMPARE_NEWER, false, 1, 1},
      {"/fixture -ot ${x}", SHELL_FILE_COMPARE_OLDER, false, 2, 1},
      {"! /fixture -ef $x", SHELL_FILE_COMPARE_SAME, true, 2, 1},
      {"/fixture -nt $x", 0, false, 0, 1},
      {R"(/fixture -nt "$x")", 0, false, 0, 1},
      {R"(/fixture -ef "$unknown")", 0, false, 0},
  };
  for (const auto &fixture : fixtures) {
    const std::string source = std::string("if [[ ") + fixture.expression +
                               " ]]; then echo selected; else echo other; fi";
    shell_dep_limits_t limits;
    if (!workspace.limits(source.size(), limits))
      return fail("empty binary file workspace", source);
    shell_dep_graph_t graph;
    const shell_dep_entry_scalar_t empty = {
        "x", "", 1, 0, SHELL_DEP_SCALAR_EXACT, 0, {}};
    auto status = shell_dep_graph_parse_with_entry_scalars(
        source.data(), source.size(), "/workspace", &limits,
        fixture.reads ? &empty : nullptr, fixture.reads ? 1 : 0, &graph);
    if (!fixture.kind) {
      if (status != SHELL_DEP_EUNMODELED || graph.sair_operation_count)
        return fail("out-of-subset binary file guard was lowered", source);
      continue;
    }
    if (status != SHELL_DEP_OK ||
        graph.sair_operation_count != 4 + fixture.reads ||
        !shell_dep_graph_validate(&graph).valid)
      return fail("empty binary file graph must validate", source);
    unsigned comparisons = 0, guards = 0, arms = 0;
    const char *arm = fixture.negated ? "selected" : "other";
    for (uint32_t i = 0; i < graph.node_count; ++i) {
      const auto &node = graph.nodes[i];
      if (node.type == SHELL_NODE_FILE_COMPARISON) {
        if (node.execution_ordinal != 1 ||
            node.file_comparison.predicates != fixture.kind ||
            node.file_comparison.empty_operands != fixture.empty_operands)
          return fail("wrong binary file operand facts", source);
        ++comparisons;
      } else if (node.type == SHELL_NODE_CMD) {
        if (node.cmd.kind == SHELL_COMMAND_CONDITIONAL &&
            node.cmd.conditional_truth == (fixture.negated
                                               ? SHELL_CONDITIONAL_TRUE
                                               : SHELL_CONDITIONAL_FALSE))
          ++guards;
        else if (node.cmd.token_count == 2 &&
                 node.cmd.token_lens[1] == strlen(arm) &&
                 !memcmp(node.cmd.tokens[1], arm, node.cmd.token_lens[1]))
          ++arms;
        else
          return fail("wrong binary file guard branch", source);
      }
    }
    unsigned file_edges = 0, fixture_paths = 0, env_reads = 0;
    for (uint32_t i = 0; i < graph.edge_count; ++i) {
      const auto &edge = graph.edges[i];
      env_reads += edge.type == SHELL_EDGE_ENV &&
                   edge.flags == SHELL_DEP_EDGE_FLAG_ENV_READ;
      if (edge.type == SHELL_EDGE_FILE_COMPARE ||
          edge.type == SHELL_EDGE_FILE_LEFT ||
          edge.type == SHELL_EDGE_FILE_RIGHT)
        ++file_edges;
      if (edge.type == SHELL_EDGE_FILE_LEFT ||
          edge.type == SHELL_EDGE_FILE_RIGHT) {
        const auto &doc = graph.nodes[edge.to].doc;
        if (doc.path_len == 8 && !memcmp(doc.path, "/fixture", 8))
          ++fixture_paths;
      }
    }
    if (comparisons != 1 || guards != 1 || arms != 1 || file_edges != 3 ||
        env_reads != fixture.reads ||
        fixture_paths != static_cast<unsigned>(fixture.empty_operands != 3))
      return fail("lost binary file comparison topology", source);
  }
  return true;
}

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
  if (!expect_status(R"(n=20; while [ "$n" != 0 ]; do n=$((n - 1)); done)",
                     limits, SHELL_DEP_OK, 21) ||
      !expect_status(R"(n=17; until [ "$n" = 0 ]; do n=$((n - 1)); done)",
                     limits, SHELL_DEP_OK, 18))
    return false;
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
  if (!expect_status("for f in; do cat never; done", limits, SHELL_DEP_OK, 0) ||
      !expect_status("echo a; \\\nfor x in a; do echo \"$x\"; done", limits,
                     SHELL_DEP_OK, 2) ||
      !expect_status("echo start; for f in a; do echo \"$f\"; done", limits,
                     SHELL_DEP_OK, 2) ||
      !expect_status("echo start\n# loop\nuntil true; do :; done", limits,
                     SHELL_DEP_OK, 2))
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
      {"GLOBIGNORE", false},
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
      {"LANG", false},
      {"LANGUAGE", false},
      {"LANG2", true},
      {"LC", true},
      {"LC_ALL", false},
      {"LC_CTYPE", false},
      {"LC_COLLATE", false},
      {"LC_OTHER", false},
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
  shell_dep_limits_t limits;
  if (!workspace.limits(256, limits))
    return false;
  shell_dep_graph_t graph;
  for (const auto &item : cases) {
    std::string source =
        "for " + std::string(strlen(item.name), 'x') + " in a; do :; done";
    if (shell_dep_graph_parse(source.data(), source.size(), "/workspace",
                              &limits, &graph) != SHELL_DEP_OK ||
        graph.scalar_assignment_count != 1 ||
        !shell_dep_graph_validate(&graph).valid)
      return fail("admission fixture", source);
    auto modified = graph.scalar_assignments[0];
    // Keep source provenance consistent so the admission rule, rather than
    // a mismatching operation name, is the property under test.
    memcpy(&source[4], item.name, strlen(item.name));
    modified.name = source.data() + 4;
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
  if (!generated(ex, workspace, true))
    return false;

  example shared;
  shared.source =
      R"(for x in a b; do for x in "" c; do echo "[$x]"; done; echo "<$x>"; done)";
  for (const char *outer : {"a", "b"}) {
    shared.assign("x", outer);
    shared.assign("x", "");
    shared.command({"echo", "[]"});
    shared.assign("x", "c");
    shared.command({"echo", "[c]"});
    shared.command({"echo", "<c>"});
  }
  if (!generated(shared, workspace, true))
    return false;

  // Physical line continuations do not change a scalar identifier. Use two
  // equal-length names to exercise logical byte ordering in the binding AVL
  // tree, as well as a shorter name and both argument-resolution paths.
  example continued;
  continued.source =
      "for item in a b; do for itam in c; do for i in d; do "
      "cat $it\\\nem ${i\\\ntam} \"$\\\nitem\" \"${\\\nitam}suffix\" "
      "\"p/${it\\\nem}/${it\\\nam}/$i\" \"$\\\n{item\\\n}\"; "
      "done; done; done";
  for (const std::string v : {"a", "b"}) {
    continued.assign("item", v);
    continued.assign("itam", "c");
    continued.assign("i", "d");
    continued.command({"cat", v, "c", v, "csuffix", "p/" + v + "/c/d", v});
  }
  if (!generated(continued, workspace, true))
    return false;
  // Continuation removal is not a license to invent a binding or interpret
  // special parameters as ordinary scalar names.
  shell_dep_limits_t limits;
  if (!workspace.limits(256, limits))
    return false;
  for (const char *script : {R"(for f in a; do t="$1"; done)",
                             R"(for f in a; do t="$unknown"; done)",
                             R"sh(for f in a; do t="$(cmd)"; done)sh",
                             R"(for f in "$unknown"; do :; done)",
                             R"(while test -n "$unknown"; do break; done)",
                             R"(while [[ -n "$unknown" ]]; do break; done)"})
    if (!expect_status(script, limits, SHELL_DEP_EUNMODELED))
      return false;
  return expect_status(R"(for f in a; do echo "$unknown"; done)", limits,
                       SHELL_DEP_EPARSE) &&
         expect_status("for item in a; do cat \"$it\\\nunknown\"; done", limits,
                       SHELL_DEP_EPARSE) &&
         expect_status("for item in a; do cat \"$\\\n?\"; done", limits,
                       SHELL_DEP_EPARSE);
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

  const std::string delimiter(300, 'D');
  const std::string document =
      "cat <<" + delimiter + "\nfor x in y; do :; done\n" + delimiter + "\n";
  sequences stages;
  if (standalone(document, nullptr, stages) != SHELL_PROCESS_OK ||
      !stages.matches_argv({{"cat"}}))
    return fail("loop inside long-delimiter heredoc", document);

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

  for (bool stop : {false, true}) {
    const std::string source =
        std::string("for f in a b; do cat <<'EOF'\n$f; continue\nEOF\n") +
        (stop ? "break; done" : "done");
    shell_dep_graph_t graph;
    if (shell_dep_graph_parse(source.data(), source.size(), "/workspace",
                              &limits, &graph) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid)
      return fail("literal loop heredoc", source);
    unsigned reads = 0;
    for (uint32_t e = 0; e < graph.edge_count; e++) {
      const auto &edge = graph.edges[e];
      auto &node = graph.nodes[edge.from];
      if (edge.type != SHELL_EDGE_READ || node.type != SHELL_NODE_DOC)
        continue;
      if (node.doc.kind != SHELL_DOC_HEREDOC ||
          node.doc.flags != SHELL_DEP_DOC_FLAG_HEREDOC_LITERAL ||
          std::string(node.doc.value, node.doc.value_len) != "$f; continue\n" ||
          edge.target_fd != 0)
        return fail("loop heredoc contents", source);
      ++reads;
    }
    sequences seq;
    if (reads != (stop ? 1u : 2u) ||
        standalone(source, nullptr, seq) != SHELL_PROCESS_OK ||
        !seq.matches_argv({{"cat"}, {stop ? "break" : "cat"}}))
      return fail("loop heredoc stages", source);
  }

  for (const std::string source :
       {"for x in a; do cat <<'EOF' | wc -c\nbody\nEOF\ndone",
        "for x in a; do if false; then :; else cat <<'EOF' | wc "
        "-c\nbody\nEOF\nfi; done",
        "for x in a; do case x in x) cat <<'EOF' | wc -c\nbody\nEOF\n;;\nesac; "
        "done",
        "{ cat <<'EOF'\nbody\nEOF\n}",
        "if false; then :; elif true; then cat <<'EOF'\nbody\nEOF\nfi",
        "case x in x) cat <<'EOF'\nbody\nEOF\n;;\nesac",
        "for x in a; do cat <<'EOF'\nEOF\ndone",
        "for x in a; do cat <<''\n\ndone",
        "if false; then :; else cat <<'EOF'\nbody\nEOF\nfi",
        "for x in a; do if false; then :; else cat <<'EOF'\nbody\nEOF\nfi; "
        "echo hi; done"}) {
    shell_dep_graph_t graph;
    if (shell_dep_graph_parse_with_entry_scalars(source.data(), source.size(),
                                                 "/workspace", &limits, nullptr,
                                                 0, &graph) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid)
      return fail("compound heredoc", source);
    unsigned reads = 0, pipes = 0;
    for (uint32_t e = 0; e < graph.edge_count; ++e) {
      const auto &edge = graph.edges[e];
      const auto &node = graph.nodes[edge.from];
      if (edge.type == SHELL_EDGE_PIPE && node.type == SHELL_NODE_CMD &&
          graph.nodes[edge.to].type == SHELL_NODE_CMD &&
          node.cmd.token_count == 1 &&
          graph.nodes[edge.to].cmd.token_count == 2)
        ++pipes;
      if (edge.type == SHELL_EDGE_READ && node.type == SHELL_NODE_DOC &&
          node.doc.kind == SHELL_DOC_HEREDOC &&
          node.doc.flags == SHELL_DEP_DOC_FLAG_HEREDOC_LITERAL &&
          edge.target_fd == 0 &&
          (source.find("body") == std::string::npos
               ? node.doc.value_len == 0
               : std::string(node.doc.value, node.doc.value_len) == "body\n"))
        ++reads;
    }
    if (reads != 1 || pipes != (source.find("| wc") != std::string::npos))
      return fail("compound heredoc read", source);
  }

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

  example skip;
  skip.source =
      R"(for x in a b; do if test "$x" = a; then echo one; elif test "$x" = b; then continue; fi; echo tail; done)";
  skip.transfer = true;
  skip.assign("x", "a");
  skip.command({"test", "a", "=", "a"});
  skip.command({"echo", "one"});
  skip.command({"echo", "tail"});
  skip.assign("x", "b");
  skip.command({"test", "b", "=", "a"});
  skip.command({"test", "b", "=", "b"});
  skip.command({"continue"});
  skip.reads = {{0, "x"}, {3, "x"}, {4, "x"}};
  if (!generated(skip, workspace, true))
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
  example pipeline;
  pipeline.source = R"(echo hi | cat; for x in a; do echo "$x"; done)";
  pipeline.command({"echo", "hi"});
  pipeline.command({"cat"}, true);
  pipeline.assign("x", "a");
  pipeline.command({"echo", "a"});
  example prefix;
  prefix.source = R"(! true; for x in a; do echo "$x"; done)";
  prefix.command({"true"}, false, false, 1);
  prefix.assign("x", "a");
  prefix.command({"echo", "a"});
  if (!generated(pipeline, workspace, true) || !generated(prefix, workspace))
    return false;

  for (bool stop : {false, true}) {
    example outer;
    const std::string action = stop ? "break" : "continue";
    outer.source = R"(for x in a b; do for y in 1 2; do echo "$x"; )" + action +
                   " 2; done; echo skipped; done; echo end";
    outer.transfer = true;
    for (const char *v : {"a", "b"}) {
      outer.assign("x", v);
      outer.assign("y", "1");
      outer.command({"echo", v});
      outer.command({action, "2"});
      if (stop)
        break;
    }
    outer.command({"echo", "end"});
    if (!generated(outer, workspace, true))
      return false;
  }

  for (const std::string op : {">", ">>", "<", "2>", "2>>", "&>", "&>>", ">&"})
    for (bool dynamic : {false, true}) {
      if (dynamic && op == ">&")
        continue;
      example redirect;
      redirect.source = "for f in a b; do echo hi " + op +
                        (dynamic ? " \"$f\"" : " out") + "; done";
      for (const char *v : {"a", "b"}) {
        redirect.assign("f", v);
        redirect.command({"echo", "hi"});
        redirect.literal += " " + op + " " + (dynamic ? v : "out");
      }
      if (!generated(redirect, workspace, true))
        return false;
    }
  for (const std::string op : {">", ">>", "2>", "2>>"}) {
    example shared;
    std::string dup = op[0] == '2' ? " 1>&2" : " 2>&1";
    shared.source =
        "for f in a; do echo hi " + op + R"( "$f")" + dup + "; done";
    shared.assign("f", "a");
    shared.command({"echo", "hi"});
    shared.literal += " " + op + " a" + dup;
    if (!generated(shared, workspace, true))
      return false;
  }
  for (const std::string source :
       {"for f in a; do echo hi > out 2>&1; done",
        "for f in a; do echo hi 2> err 1>&2; done",
        "for f in a; do time echo hi 2> err 1>&2; done"}) {
    shell_dep_graph_t graph;
    if (shell_dep_graph_parse(source.data(), source.size(), "/workspace",
                              &limits, &graph) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid)
      return fail("file duplication", source);
    unsigned files = 0, outputs = 0, reports = 0;
    for (uint32_t n = 0; n < graph.node_count; n++)
      if (graph.nodes[n].type == SHELL_NODE_DOC &&
          graph.nodes[n].doc.kind == SHELL_DOC_FILE)
        ++files;
      else if (graph.nodes[n].type == SHELL_NODE_TIME) {
        const auto &timer = graph.nodes[n].time;
        if (timer.report_route != SHELL_TIME_REPORT_EXTERNAL ||
            timer.report_target_fd != 2)
          return fail("time report route", source);
        ++reports;
      }
    if (reports != (source.find("time ") != std::string::npos))
      return fail("time report count", source);
    for (uint32_t e = 0; e < graph.edge_count; e++) {
      const auto &edge = graph.edges[e];
      if (edge.type == SHELL_EDGE_WRITE &&
          graph.nodes[edge.to].type == SHELL_NODE_DOC) {
        if (edge.source_fd == 1 || edge.source_fd == 2)
          outputs |= 1u << edge.source_fd;
      }
    }
    if (files != 1 || outputs != 6)
      return fail("shared output file", source);
  }
  for (bool dynamic : {false, true}) {
    example files;
    files.source =
        dynamic
            ? R"(for f in a b; do echo hi 2> "$f.err" < "$f.in" >> "$f"; done)"
            : "for f in a b; do echo hi > out 2> err; done";
    for (const std::string v : {"a", "b"}) {
      files.assign("f", v);
      files.command({"echo", "hi"});
      files.literal += dynamic ? " 2> " + v + ".err < " + v + ".in >> " + v
                               : " > out 2> err";
    }
    if (!generated(files, workspace, true))
      return false;
  }
  for (const std::string source :
       {R"(e=err; f=out; for x in a; do echo hi >"$f" 2>"$e"; done)",
        R"(for f in a; do echo hi >"$f" <"$f"; done)"}) {
    shell_dep_graph_t graph;
    if (shell_dep_graph_parse(source.data(), source.size(), "/workspace",
                              &limits, &graph) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid)
      return fail("redirect order", source);
    std::vector<size_t> offsets;
    for (uint32_t j = 0; j < graph.sair_operation_count; j++) {
      const auto &op = graph.sair_operations[j];
      if (op.kind == SHELL_SAIR_VALUE_COMPOSITION &&
          op.source_offset > source.find('>'))
        offsets.push_back(op.source_offset);
    }
    if (offsets != std::vector<size_t>{source.find('"'), source.rfind('"') - 3})
      return fail("redirect composition order", source);
  }
  example redirected;
  redirected.source =
      R"(for f in a b; do t="$f"; echo hi > "$t"; echo hi >> "$t"; done)";
  for (const std::string v : {"a", "b"}) {
    redirected.assign("f", v);
    redirected.assign("t", v);
    for (const std::string op : {">", ">>"}) {
      redirected.command({"echo", "hi"});
      redirected.literal += " " + op + " " + v;
    }
  }
  if (!generated(redirected, workspace, true))
    return false;

  example overwritten;
  overwritten.source = R"(for x in a b; do x=z; echo "$x"; done; echo "$x")";
  for (const char *v : {"a", "b"}) {
    overwritten.assign("x", v);
    overwritten.assign("x", "z");
    overwritten.command({"echo", "z"});
  }
  overwritten.command({"echo", "z"});
  if (!generated(overwritten, workspace, true))
    return false;

  example braces;
  braces.source =
      R"({ for x in a b; do { for y in c; do echo "$y"; done; last="$x"; break; }; echo skipped; done; }; echo "$last")";
  braces.transfer = true;
  braces.assign("x", "a");
  braces.assign("y", "c");
  braces.command({"echo", "c"});
  braces.assign("last", "a");
  braces.command({"break"});
  braces.command({"echo", "a"});
  if (!generated(braces, workspace, true))
    return false;
  example resume;
  resume.source = "for i in a; do { continue; }; cat skipped; done";
  resume.transfer = true;
  resume.assign("i", "a");
  resume.command({"continue"});
  if (!generated(resume, workspace, true))
    return false;
  for (bool inner_while : {false, true}) {
    example exit_both;
    exit_both.source =
        std::string("for a in 1 2; do ") +
        (inner_while ? "while true" : "for b in 1") +
        "; do if true; then break 2; fi; done; echo skipped; done";
    exit_both.transfer = true;
    exit_both.assign("a", "1");
    if (inner_while)
      exit_both.command({"true"});
    else
      exit_both.assign("b", "1");
    exit_both.command({"true"});
    exit_both.command({"break", "2"});
    if (!generated(exit_both, workspace))
      return false;
  }

  for (bool enter : {false, true}) {
    example skipped;
    skipped.source = enter ? R"(while true || test -n "$x"; do break; done)"
                           : R"(while false && test -n "$x"; do :; done)";
    skipped.command({enter ? "true" : "false"});
    if (enter) {
      skipped.transfer = true;
      skipped.command({"break"});
    }
    if (!generated(skipped, workspace))
      return false;
  }

  example chain;
  chain.source =
      R"(for x in a b; do if test "$x" = a && true || false; then echo one; fi; done)";
  chain.assign("x", "a");
  chain.command({"test", "a", "=", "a"});
  chain.command({"true"});
  chain.command({"echo", "one"});
  chain.assign("x", "b");
  chain.command({"test", "b", "=", "a"});
  chain.command({"false"});
  chain.reads = {{0, "x"}, {3, "x"}};
  if (!generated(chain, workspace, true))
    return false;
  example assigned;
  assigned.source =
      R"(count=0; for f in a b; do last="$f"; done; final="$last"; echo "$count" "$final")";
  assigned.assign("count", "0");
  for (const char *v : {"a", "b"}) {
    assigned.assign("f", v);
    assigned.assign("last", v);
  }
  assigned.assign("final", "b");
  assigned.command({"echo", "0", "b"});
  if (!generated(assigned, workspace, true))
    return false;

  example dispatch;
  dispatch.source =
      R"(for x in a b; do case "$x" in a) echo first;; *) echo last;; esac; done)";
  dispatch.assign("x", "a");
  dispatch.command({"echo", "first"});
  dispatch.assign("x", "b");
  dispatch.command({"echo", "last"});
  if (!generated(dispatch, workspace, true))
    return false;

  example timed;
  timed.source = R"(for x in a b; do time -p echo "$x"; done)";
  for (const char *v : {"a", "b"}) {
    timed.assign("x", v);
    timed.command({"echo", v});
  }
  timed.literal = "time -p echo a; time -p echo b";
  if (!generated(timed, workspace, true))
    return false;

  example assignment_braces;
  assignment_braces.source = R"(x={a,b}; for i in a; do echo "$x"; done)";
  assignment_braces.assign("x", "{a,b}");
  assignment_braces.assign("i", "a");
  assignment_braces.command({"echo", "{a,b}"});
  if (!generated(assignment_braces, workspace, true))
    return false;

  example timed_output;
  timed_output.source = "for f in a; do time echo hi > out; done";
  timed_output.assign("f", "a");
  timed_output.command({"echo", "hi"});
  timed_output.literal = "time echo hi > out";
  if (!generated(timed_output, workspace, true))
    return false;

  example inverted;
  inverted.source = "for x in a; do ! echo hi | cat; done";
  inverted.assign("x", "a");
  inverted.command({"echo", "hi"}, false, false, 1);
  inverted.command({"cat"}, true);
  inverted.negations.back() = 1; // Both stages belong to the negated pipeline.
  if (!generated(inverted, workspace, true))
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

  // These previously rejected local bindings now have a locale-invariant
  // length, identity slice and literal trim. Keep them as positive checks.
  for (const char *source : {"for x in $'\\xff'; do cat \"${#x}\"; done",
                             "for x in $'\\xff'; do cat \"${x:0}\"; done",
                             "for x in $'\\xff'; do cat \"${x#a}\"; done"})
    if (!expect_status(source, limits, SHELL_DEP_OK, 1))
      return false;

  // ! : fails, so neither true nor the branch body runs.
  if (!expect_status("for x in a; do if ! : && true; then :; fi; done", limits,
                     SHELL_DEP_OK, 1))
    return false;

  const char *rejected[] = {
      "for x in a; do cat \"${#unknown}\"; done",
      "for x in a; do cat \"${x:08}\"; done",
      "for x in a; do cat \"${x:1:08}\"; done",
      "for x in a; do cat \"${x:4294967296}\"; done",
      "for x in a; do cat \"${x: -08}\"; done",
      "for x in a; do cat \"${x:1:-1}\"; done",
      "for x in a; do cat \"${x:0:1/0}\"; done",
      "for x in a; do cat \"${x:x=1}\"; done",
      "for x in a; do cat \"${x##a[0-9]c}\"; done",
      "for x in a; do cat \"${x%[[:alpha:]]}\"; done",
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
      "for x in ''; do cat \"${x:?p/a}\"; done",
      "for x in a; do cat \"${x:-$(echo a)}\"; done",
      "for x in a; do cat \"${x:-$x}\"; done",
      "for x in ''; do cat ${x:-a b}; done",
      "for x in a; do cat ${x:+*}; done",
      "for x in ''; do cat ${x:+p/a}; done",
      "for x in a; do cat ${x:+}; done",
      "for x in a; do \"break\" 0; done",
      "for x in 1; do continue \"$x\"; done",
      R"(for x in a; do case "$unknown" in *) echo no;; esac; done)",
      "for x in a; do y=1 echo hi; done",
      "for x in a; do echo hi >out >err; done",
      "for x in a; do echo hi 2>&3; done",
      "for x in a; do echo hi &>out 2>err; done",
      "for x in a; do echo hi 3>&1; done",
      "for x in a; do echo hi >out 1>&2; done",
      "for x in a; do echo hi 2>&1 >out; done",
      "for x in a; do echo hi >out 2>&1 | cat; done",
      "for x in a; do echo hi >out 2>&1 2>err; done",
      "for x in a; do echo x; done && echo d",
      "for x in a; do ( break; ); done",
      R"(for x in a; do ( y=1 ); echo "$y"; done)",
      "n=08; for x in a; do n=$((n-1)); done",
      "n=1; for x in a; do n=$((n++)); done",
      "n=m; for x in a; do n=$((n-1)); done",
      "for x in a; do cat <<EOF\n$x\nEOF\ndone",
      "for x in a; do cat <<-'EOF'\nhi\nEOF\ndone",
      "for x in a; do cat <<'EOF'; done\nhi\nEOF\n",
      "for x in a; do cd sub/../other; done",
      "for x in a; do declare -a a; done",
      "x=~; for f in a; do echo ok; done",
      "x=a:~; for f in a; do echo ok; done",
      R"(while read -r line; do echo "$line"; done < file)",
      "for x in a; do y+=a; done",
      "for x in a; do y[0]=1; done",
      "for x in a; do ! break; done",
      "for x in a; do if : | true; then :; fi; done",
      "for x in a; do if ! : | cat; then :; fi; done",
      "for x in a; do if echo >out; true; then :; fi; done",
      "for x in a; do if : & true; then :; fi; done",
      "for x in a; do if read x; true; then :; fi; done",
      R"(for x in 'a b'; do y=$x; echo $x; done)",
      "LANG=C.UTF-8; for f in a; do :; done",
      "for f in a; do LC_CTYPE=C; done",
      R"(while [[ -n x && -n "$unknown" ]]; do break; done)",
      "while [[ count -gt 0 ]]; do break; done",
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
      "for x in a; do cat $'\\u00e9/'$x; done",
  };
  for (const std::string source :
       {"for x in a; do if false; then ( break; ); fi; done",
        "for x in; do ( bre\\\nak ); done", "for x in; do ( \"br\"eak ); done",
        "for x in a; do ( for g in b; do break; done ); done",
        "for x in; do ( 'continue' ); done"})
    if (!expect_status(source, limits, SHELL_DEP_EUNMODELED, 0))
      return false;
  if (!expect_status("for x in; do ( echo break ); done", limits, SHELL_DEP_OK))
    return false;
  for (const std::string source :
       {"for x in a; do readonly r=1; r=2; done",
        R"(for x in a b; do readonly r; if test "$x" = b; then r=2; fi; done)",
        R"(for x in a; do readonly r="$x"; r=2; done)",
        "for x in a; do readonly a b; b=1; done",
        R"(q='a*'; for x in a; do readonly r=$q"x"; r=1; done)",
        "for x in a; do readonly r=1; r=$unknown; done",
        "readonly r=1; for r in a; do :; done",
        "for x in a; do readonly r; r=2; done",
        "for x in a b; do readonly x; done"})
    if (!expect_status(source, limits, SHELL_DEP_EPARSE))
      return false;
  if (!expect_status("for x in a; do readonly r=1; done", limits,
                     SHELL_DEP_EUNMODELED))
    return false;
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
/* The public entry API must never equate a missing fact with a known unset
 * scalar. Exercise its graph-only contract independently of the IR renderer. */
bool entry_boundaries(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(4096, limits))
    return false;
  const shell_dep_entry_scalar_t facts[] = {
      {"MODE", "build", 4, 5, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"EMPTY", "", 5, 0, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"ABSENT", nullptr, 6, 0, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"x", "initial", 1, 7, SHELL_DEP_SCALAR_EXACT, 0, {}}};
  shell_dep_graph_t graph;
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *entry, size_t count,
                   shell_dep_error_t expected,
                   const std::vector<std::string> &paths,
                   const shell_dep_limits_t &caps) {
    memset(&graph, 0xa5, sizeof(graph));
    auto status = shell_dep_graph_parse_with_entry_scalars(
        source.data(), source.size(), "/workspace", &caps, entry, count,
        &graph);
    if (status != expected)
      return fail(shell_dep_error_string(status), source);
    if (!shellsplit_test_depgraph_invariants(source.data(), source.size(),
                                             status, &graph, &caps))
      return fail("entry graph invariant", source);
    if (status != SHELL_DEP_OK)
      return (!graph.node_count && !graph.edge_count && !graph.cwd_buf.len &&
              !graph.entry_scalars && !graph.entry_scalar_count &&
              !graph.scalar_assignments && !graph.scalar_assignment_count) ||
             fail("entry failure publication", source);
    if (graph.entry_scalars != entry || graph.entry_scalar_count != count)
      return fail("entry assumptions not retained", source);
    std::vector<std::string> actual;
    for (uint32_t n = 0; n < graph.node_count; ++n) {
      const auto &node = graph.nodes[n];
      if (node.type != SHELL_NODE_DOC || node.doc.kind != SHELL_DOC_FILE)
        continue;
      char buf[512];
      shell_dep_file_identity_t identity;
      if (!shell_dep_doc_file_identity_write(&graph, &node.doc, buf,
                                             sizeof(buf), &identity))
        return fail("entry dependency identity", source);
      actual.emplace_back(buf, identity.length);
    }
    auto want = paths;
    std::sort(actual.begin(), actual.end());
    std::sort(want.begin(), want.end());
    return actual == want || fail("entry selected paths", source);
  };
  for (const char *blank : {" \t\n", "# comment\n", "#!/bin/bash\n", "\\\n"}) {
    sequences output;
    if (!parse(blank, facts, 4, SHELL_DEP_OK, {}, limits) || graph.node_count ||
        shell_build_anomaly_netseqs_with_entry_scalars(
            blank, strlen(blank), nullptr, facts, 4, &output.raw, &output.typed,
            &output.count) != SHELL_PROCESS_BLANK ||
        !output.empty())
      return fail("blank entry analysis", blank);
  }
  for (const char *implicit :
       {"for f; do cat never; done", "for f do cat never; done",
        "for f;\ndo cat never; done"})
    if (!expect_status(implicit, limits, SHELL_DEP_EUNMODELED) ||
        !parse(implicit, facts, 4, SHELL_DEP_EUNMODELED, {}, limits))
      return false;
  const std::string choice = "if test \"$MODE\" = build; then cat \"p/$MODE\"; "
                             "else cat p/fallback; fi";
  if (!parse(choice, facts, 4, SHELL_DEP_OK, {"/workspace/p/build"}, limits) ||
      graph.scalar_assignment_count != 0)
    return false;
  auto alternative = facts[0];
  alternative.value = "other";
  if (!parse(choice, &alternative, 1, SHELL_DEP_OK, {"/workspace/p/fallback"},
             limits) ||
      !parse(choice, nullptr, 0, SHELL_DEP_EUNMODELED, {}, limits) ||
      !parse(choice, facts + 1, 3, SHELL_DEP_EUNMODELED, {}, limits))
    return false;
  const std::string shadow =
      "if test \"$x\" = initial; then cat \"p/$x\"; fi; "
      "for x in a b; do cat \"p/$x\"; done; cat \"p/$x\"";
  if (!parse(shadow, facts, 4, SHELL_DEP_OK,
             {"/workspace/p/initial", "/workspace/p/a", "/workspace/p/b",
              "/workspace/p/b"},
             limits) ||
      graph.scalar_assignment_count != 2 ||
      graph.scalar_assignments[0].variable_index != 3 ||
      graph.scalar_assignments[1].variable_index != 3)
    return false;
  // Retained entry metadata must not validate against a different value when
  // the graph still contains a path resolved from the original fact.
  shell_dep_entry_scalar_t changed[4];
  memcpy(changed, facts, sizeof(facts));
  changed[3].value = "altered";
  graph.entry_scalars = changed;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("validator accepted stale entry-resolved path", shadow);
  graph.entry_scalars = facts;
  auto assignment = graph.scalar_assignments[0];
  assignment.variable_index = 0;
  graph.scalar_assignments = &assignment;
  graph.scalar_assignment_count = 1;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("validator accepted conflicting entry index", shadow);
  const std::string defaults =
      "if test -z \"$EMPTY\"; then cat "
      "\"p/${ABSENT-default}\" \"p/${EMPTY-default}empty\" "
      "\"p/${ABSENT+set}absent\" \"p/${EMPTY+set}\" "
      "\"p/${ABSENT:-fallback}\" \"p/${EMPTY:-fallback}\" "
      "\"p/${ABSENT:+set}absent\" \"p/${EMPTY:+set}empty\"; fi";
  if (!parse(defaults, facts, 4, SHELL_DEP_OK,
             {"/workspace/p/default", "/workspace/p/empty",
              "/workspace/p/absent", "/workspace/p/set",
              "/workspace/p/fallback", "/workspace/p/fallback",
              "/workspace/p/absent", "/workspace/p/empty"},
             limits))
    return false;
  // Omitted facts cannot select default operators; known absence is not a
  // license to assume direct expansion is safe under nounset.
  if (!parse("if true; then cat \"p/${UNKNOWN-default}\"; fi", facts, 4,
             SHELL_DEP_EPARSE, {}, limits) ||
      !parse("if test \"$ABSENT\"; then cat p/never; fi", facts, 4,
             SHELL_DEP_EUNMODELED, {}, limits) ||
      !parse("if test -n \"$MODE\"; then cat p/yes; elif test -n \"$UNKNOWN\"; "
             "then cat p/no; fi",
             facts, 4, SHELL_DEP_OK, {"/workspace/p/yes"}, limits) ||
      !parse("for x in a; do if test \"$x\" = a; then cat \"p/$x\"; fi; done",
             nullptr, 0, SHELL_DEP_OK, {"/workspace/p/a"}, limits))
    return false;
  const shell_dep_entry_scalar_t bad[] = {
      {"1x", "a", 2, 1, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"LANG", "C", 4, 1, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"LC_CTYPE", "C", 8, 1, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"PATH", "a", 4, 1, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"IFS", "a", 3, 1, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"RANDOM", "1", 6, 1, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"x", nullptr, 1, 1, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"x", "a\0b", 1, 3, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {nullptr, "a", 1, 1, SHELL_DEP_SCALAR_EXACT, 0, {}}};
  for (const auto &fact : bad)
    if (!parse(choice, &fact, 1, SHELL_DEP_EINPUT, {}, limits))
      return false;
  const shell_dep_entry_scalar_t duplicate[] = {
      {"x", "a", 1, 1, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"x", "b", 1, 1, SHELL_DEP_SCALAR_EXACT, 0, {}}};
  if (!parse(choice, duplicate, 2, SHELL_DEP_EINPUT, {}, limits) ||
      !parse(choice, facts, 0, SHELL_DEP_EINPUT, {}, limits) ||
      !parse(choice, nullptr, 1, SHELL_DEP_EINPUT, {}, limits) ||
      !parse(choice, facts, SHELL_MAX_GROUPS + 1, SHELL_DEP_EINPUT, {}, limits))
    return false;
  auto tiny = limits;
  tiny.max_nodes = 1;
  if (!parse(choice, facts, 4, SHELL_DEP_ETRUNC, {}, tiny))
    return false;
  tiny = limits;
  tiny.max_edges = 1;
  if (!parse(choice, facts, 4, SHELL_DEP_ETRUNC, {}, tiny))
    return false;
  tiny = limits;
  tiny.workspace_size = 1;
  return parse(choice, facts, 4, SHELL_DEP_EWORKSPACE, {}, tiny);
}

bool branch_boundaries(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(4096, limits))
    return false;
  const std::string exact =
      "for x in a b c d e f g h i j k l m n o p; do "
      "if test \"$x\" = a; then :; :; else :; fi; :; done";
  // 16 guards, 17 branch stages and 16 tail stages = 49 reached stages.
  std::string limit = exact;
  for (unsigned i = 0; i < 15; ++i)
    limit += "; :";
  if (!expect_status(exact, limits, SHELL_DEP_OK, 49) ||
      !expect_status(limit, limits, SHELL_DEP_OK, 64) ||
      !expect_status(limit + "; :", limits, SHELL_DEP_EUNMODELED))
    return false;
  if (!expect_status("for x in a b; do if test \"$unknown\"; then cat p/a; "
                     "else cat p/b; fi; done",
                     limits, SHELL_DEP_EUNMODELED) ||
      !expect_status("for x in a b; do if test -e \"$x\"; then :; fi; done",
                     limits, SHELL_DEP_EUNMODELED))
    return false;
  example ex;
  ex.source = "for x in a b; do if test \"$x\" = a; then :; "
              "elif test \"$x\" = b; then cat \"p/$x\"; fi; done";
  ex.assign("x", "a");
  ex.reads.emplace_back(0, "x");
  ex.command({"test", "a", "=", "a"});
  ex.command({":"});
  ex.assign("x", "b");
  ex.reads.emplace_back(2, "x");
  ex.command({"test", "b", "=", "a"});
  ex.reads.emplace_back(3, "x");
  ex.command({"test", "b", "=", "b"});
  ex.command({"cat", "p/b"});
  if (!generated(ex, workspace, true))
    return false;
  // Removing the observation and its edge leaves a structurally plausible
  // graph. The validator must still reconstruct the missing read from argv.
  const std::string read = "for x in a; do if test -n \"$x\"; then :; fi; done";
  shell_dep_graph_t graph;
  if (shell_dep_graph_parse(read.data(), read.size(), "/workspace", &limits,
                            &graph) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("lowered scalar read fixture", read);
  uint32_t removed = UINT32_MAX;
  for (uint32_t n = 0; n < graph.node_count; ++n)
    if (graph.nodes[n].type == SHELL_NODE_DOC &&
        graph.nodes[n].doc.kind == SHELL_DOC_ENVVAR) {
      removed = n;
      break;
    }
  if (removed == UINT32_MAX)
    return fail("missing fixture read", read);
  for (uint32_t e = 0; e < graph.edge_count;) {
    auto &edge = graph.edges[e];
    if (edge.from == removed || edge.to == removed) {
      graph.edges[e] = graph.edges[--graph.edge_count];
      continue;
    }
    if (edge.from > removed)
      --edge.from;
    if (edge.to > removed)
      --edge.to;
    ++e;
  }
  for (uint32_t n = removed; n + 1 < graph.node_count; ++n)
    graph.nodes[n] = graph.nodes[n + 1];
  --graph.node_count;
  return !shell_dep_graph_validate(&graph).valid ||
         fail("validator accepted missing scalar read for a lowered command",
              read);
}

/* Entry-state consumers must agree on exact output, while source fallback
 * must retain uncertainty and never expose an exact execution sequence. */
bool entry_extensions(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(4096, limits))
    return false;
  const shell_dep_entry_scalar_t facts[] = {
      {"MODE", "build", 4, 5, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"EMPTY", "", 5, 0, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"ABSENT", nullptr, 6, 0, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"x", "initial", 1, 7, SHELL_DEP_SCALAR_EXACT, 0, {}}};
  shell_dep_graph_t graph;
  shell_analysis_ir_t ir;
  const std::string source =
      "cat \"p/$MODE\"; if test -v EMPTY; then "
      "for x in new \"$x\" \"$EMPTY\"; do cat \"p/$x\"; done; fi; "
      "if [ ! -v ABSENT ]; then cat \"p/${UNKNOWN:+}end\"; fi";
  auto status =
      shell_dep_graph_parse_entry_ir(source.data(), source.size(), "/workspace",
                                     &limits, facts, 4, &graph, &ir);
  projection lowered;
  size_t stages;
  const std::vector<std::vector<std::string>> expected = {
      {"cat", "p/build"}, {"test", "-v", "EMPTY"},
      {"cat", "p/new"},   {"cat", "p/initial"},
      {"cat", "p/"},      {"[", "!", "-v", "ABSENT", "]"},
      {"cat", "p/end"}};
  const std::vector<std::pair<size_t, std::string>> reads = {{1, "EMPTY"},
                                                             {5, "ABSENT"}};
  if (status != SHELL_DEP_OK ||
      !shellsplit_test_depgraph_invariants(source.data(), source.size(), status,
                                           &graph, &limits) ||
      !inspect_ir(source.data(), source.size(), graph, ir, stages) ||
      !project(graph, &ir, lowered) || lowered.argv != expected ||
      lowered.reads != reads || stages != expected.size() ||
      graph.scalar_assignment_count != 3 || graph.entry_scalars != facts ||
      graph.entry_scalar_count != 4)
    return fail("entry header snapshot/presence", source);
  sequences a, b;
  if (from_ir(source.data(), source.size(), ir, nullptr, a) !=
          SHELL_PROCESS_OK ||
      shell_build_anomaly_netseqs_with_entry_scalars(
          source.data(), source.size(), nullptr, facts, 4, &b.raw, &b.typed,
          &b.count) != SHELL_PROCESS_OK ||
      !a.matches_argv(expected) || !a.same(b))
    return fail("entry anomaly agreement", source);
  // Changing a presence observation's name while preserving its type, edge,
  // count and storage must not validate.
  bool changed = false;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    auto &node = graph.nodes[i];
    if (node.type == SHELL_NODE_DOC && node.doc.kind == SHELL_DOC_ENVVAR &&
        node.doc.name_len == 5 && !memcmp(node.doc.name, "EMPTY", 5)) {
      node.doc.name = "OTHER";
      changed = true;
      break;
    }
  }
  if (!changed || shell_dep_graph_validate(&graph).valid)
    return fail("presence observation validation", source);
  if (!arbitrary(
          R"(for x in a b; do if [[ "$x" == a ]]; then echo yes; fi; done)",
          "/workspace", limits))
    return false;
  const shell_dep_entry_scalar_t number = {
      "x", "12", 1, 2, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const struct {
    const char *expression;
    bool enters;
  } guards[] = {{"-n literal", true},
                {"2 -gt 1", true},
                {R"("$x" == 1*)", true},
                {R"("$x" -gt 10)", true},
                {R"("$x" -lt 10)", false},
                {"-z x && count -gt 0", false},
                {"-t not-a-fd", false},
                {"-o shellclave_no_such_option", false},
                {"-v 0", true},
                {"-e ''", false},
                {R"(-f "")", false},
                {"! -d ''", true}};
  for (const auto &guard : guards) {
    const std::string script =
        std::string("while [[ ") + guard.expression + " ]]; do break; done";
    bool enters = guard.enters;
    static constexpr char signature[] = "8:0:,2:CT,,";
    size_t reached;
    sequences result;
    if (shell_dep_graph_parse_entry_ir(script.data(), script.size(),
                                       "/workspace", &limits, &number, 1,
                                       &graph, &ir) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid ||
        (graph.status & SHELL_DEP_STATUS_UNRESOLVED_ARITHMETIC) ||
        graph.nodes[0].cmd.kind != SHELL_COMMAND_CONDITIONAL ||
        graph.nodes[0].cmd.conditional_truth !=
            (enters ? SHELL_CONDITIONAL_TRUE : SHELL_CONDITIONAL_FALSE) ||
        from_ir(script.data(), script.size(), ir, nullptr, result) !=
            SHELL_PROCESS_OK ||
        !inspect_ir(script.data(), script.size(), graph, ir, reached) ||
        reached != (enters ? 2u : 1u) || !result.valid(reached) ||
        result.typed.length < sizeof(signature) - 1 ||
        memcmp(result.typed.data, signature, sizeof(signature) - 1))
      return fail("conditional loop guard", script);
    graph.nodes[0].cmd.conditional_truth =
        enters ? SHELL_CONDITIONAL_FALSE : SHELL_CONDITIONAL_TRUE;
    if (shell_dep_graph_validate(&graph).valid)
      return fail("inverted conditional guard", script);
    for (uint32_t edge = 0; edge < graph.edge_count; ++edge)
      if (graph.edges[edge].type == SHELL_EDGE_FILE_TEST)
        return fail("unexpected filesystem observation in guard", script);
  }
  for (const char *expression :
       {"-t 0", "-o nounset", "-v 1", "-e /fixture", R"(-f "$unknown")"}) {
    const std::string script =
        std::string("while [[ ") + expression + " ]]; do break; done";
    if (!expect_status(script, limits, SHELL_DEP_EUNMODELED))
      return false;
  }
  const struct {
    const char *initial;
    std::string script;
    std::vector<std::vector<std::string>> argv;
  } loops[] = {
      {"ab",
       R"(while [[ -n "$x" ]] && test -z ""; do break; done)",
       {{}, {"test", "-z", ""}, {"break"}}},
      {"ab",
       R"(while false || [[ -z "$x" ]] && [[ -n "$unknown" ]]; do :; done)",
       {{"false"}, {}}},
      {"ab",
       R"(while [[ -z "$x" ]] || [[ -n "$x" ]]; do break; done)",
       {{}, {}, {"break"}}},
      {"ab",
       R"(y=1; while [[ -n "$x" && "$y" -gt 0 && "$x" == a* ]]; do break; done)",
       {{}, {"break"}}},
      {"ab", R"(while [[ -z "$x" && -n "$unknown" ]]; do :; done)", {{}}},
      {"ab",
       R"(while [[ ! -z "$x" || "$unknown" -lt 0 ]]; do break; done)",
       {{}, {"break"}}},
      {"",
       R"(x=a*b y=a?b z=[ab]; echo "$x" "$y" "$z")",
       {{"echo", "a*b", "a?b", "[ab]"}}},
      {"",
       R"(n=3; for f in a b; do n=$((n-1)); echo "$n"; done)",
       {{"echo", "2"}, {"echo", "1"}}},
      {"3",
       R"sh(while test "$x" -gt 0; do for x in "$((x-1))"; do echo "$x"; done; done)sh",
       {{"test", "3", "-gt", "0"},
        {"echo", "2"},
        {"test", "2", "-gt", "0"},
        {"echo", "1"},
        {"test", "1", "-gt", "0"},
        {"echo", "0"},
        {"test", "0", "-gt", "0"}}},
      {"b",
       R"(y=*$x z=$x* q=$x"*" a="$x"-a b=*"$x" c=$((2+3))$x; echo "$y" "$z" "$q" "$a" "$b" "$c")",
       {{"echo", "*b", "b*", "b*", "b-a", "*b", "5b"}}},
      {"-5", R"(y=$((x-1)); echo "$y")", {{"echo", "-6"}}},
      {" 5 ", R"(y=$((x-1)); echo "$y")", {{"echo", "4"}}},
      {"+7", R"(y=$((x-1)); echo "$y")", {{"echo", "6"}}},
      {"", R"(y=$((x-1)); echo "$y")", {{"echo", "-1"}}},
      {"2#101", R"(y=$((x-1)); echo "$y")", {{"echo", "4"}}},
      {"010", R"(y=$((x-1)); echo "$y")", {{"echo", "7"}}},
      {"0x10", R"(y=$((x-1)); echo "$y")", {{"echo", "15"}}},
      {"a *", R"(y=$x; echo "$y")", {{"echo", "a *"}}},
      {"", R"(y=$x; echo "$y")", {{"echo", ""}}},
      {"ab",
       R"(while [[ -n "$x" ]]; do echo "$x"; x=${x#?}; done)",
       {{}, {"echo", "ab"}, {}, {"echo", "b"}, {}}},
      {"21",
       R"(while [[ "$x" -gt 0 ]]; do echo "$x"; x="${x#?}"; done)",
       {{}, {"echo", "21"}, {}, {"echo", "1"}, {}}},
      {"ab", R"(until [[ -z "$x" ]]; do x="${x#?}"; done)", {{}, {}, {}}},
      {"e",
       R"(echo "$x"; for x in a; do echo "$x"; done; echo "$x")",
       {{"echo", "e"}, {"echo", "a"}, {"echo", "a"}}},
      {"ab",
       R"(until test -z "$x"; do for x in ""; do :; done; continue; done)",
       {{"test", "-z", "ab"}, {":"}, {"continue"}, {"test", "-z", ""}}},
      {"ab",
       R"(while test -n "$x"; do for x in "${x#?}"; do :; done; done)",
       {{"test", "-n", "ab"},
        {":"},
        {"test", "-n", "b"},
        {":"},
        {"test", "-n", ""}}},
      {"ab",
       R"(while test -n "$x"; do x="${x#?}"; done)",
       {{"test", "-n", "ab"}, {"test", "-n", "b"}, {"test", "-n", ""}}},
      {"ab",
       R"(p=ab; if [[ $x == "$p" ]]; then echo yes; else echo no; fi)",
       {{}, {"echo", "yes"}}},
      {"a*",
       R"(p='a*'; if [[ "$x" == "$p" ]]; then echo yes; else echo no; fi)",
       {{}, {"echo", "yes"}}},
      {"ab",
       R"(p='a*'; if [[ $x == "$p" ]]; then echo yes; else echo no; fi)",
       {{}, {"echo", "no"}}},
      {"ab", R"(x=1; echo "$x")", {{"echo", "1"}}},
      {"e", "for x in; do echo never; done", {}}};
  for (const auto &loop : loops) {
    const shell_dep_entry_scalar_t x = {
        "x",
        loop.initial,
        1,
        static_cast<uint32_t>(strlen(loop.initial)),
        SHELL_DEP_SCALAR_EXACT,
        0,
        {}};
    const auto &script = loop.script;
    projection actual;
    sequences output;
    if (shell_dep_graph_parse_entry_ir(script.data(), script.size(),
                                       "/workspace", &limits, &x, 1, &graph,
                                       &ir) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid ||
        !inspect_ir(script.data(), script.size(), graph, ir, stages) ||
        !project(graph, &ir, actual) || actual.argv != loop.argv ||
        shell_build_anomaly_netseqs_with_entry_scalars(
            script.data(), script.size(), nullptr, &x, 1, &output.raw,
            &output.typed, &output.count) != SHELL_PROCESS_OK ||
        !output.matches_argv(loop.argv))
      return fail("entry loop arguments and stages", script);
  }
  shell_dep_entry_analysis_t analysis;
  const std::string choice =
      "if test \"$MODE\" = build; then cat p/build; else cat p/test; fi";
  auto fallback = [&](const std::string &script,
                      const shell_dep_entry_scalar_t *entry, size_t count,
                      const shell_dep_limits_t &caps, shell_dep_error_t want,
                      shell_dep_entry_analysis_t kind) {
    memset(&graph, 0xa5, sizeof(graph));
    analysis = SHELL_DEP_ENTRY_EXACT;
    auto result = shell_dep_graph_parse_entry_or_source(
        script.data(), script.size(), "/workspace", &caps, entry, count, &graph,
        &analysis);
    if (result != want || analysis != kind) {
      fprintf(stderr, "fallback: expected %s/%d, got %s/%d\n",
              shell_dep_error_string(want), kind,
              shell_dep_error_string(result), analysis);
      return fail("entry fallback status", script);
    }
    if (result != SHELL_DEP_OK)
      return (!graph.node_count && !graph.edge_count && !graph.entry_scalars &&
              !graph.entry_scalar_count && !graph.scalar_assignments &&
              !graph.scalar_assignment_count && !graph.cwd_buf.len) ||
             fail("entry fallback publication", script);
    if (!shellsplit_test_depgraph_invariants(script.data(), script.size(),
                                             result, &graph, &caps))
      return fail("entry fallback graph", script);
    if (kind == SHELL_DEP_ENTRY_SOURCE_ONLY) {
      if (graph.entry_scalars || graph.entry_scalar_count ||
          graph.scalar_assignment_count)
        return fail("source fallback retained exact facts", script);
      for (uint32_t i = 0; i < graph.node_count; ++i)
        if (graph.nodes[i].execution_ordinal)
          return fail("ordinary conditional acquired an execution ordinal",
                      script);
    }
    return true;
  };
  if (!fallback(choice, facts, 4, limits, SHELL_DEP_OK,
                SHELL_DEP_ENTRY_EXACT) ||
      !fallback(choice, facts + 1, 3, limits, SHELL_DEP_OK,
                SHELL_DEP_ENTRY_SOURCE_ONLY))
    return false;
  std::vector<std::string> paths;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    const auto &node = graph.nodes[i];
    if (node.type != SHELL_NODE_DOC || node.doc.kind != SHELL_DOC_FILE)
      continue;
    char path[512];
    shell_dep_file_identity_t identity;
    if (!shell_dep_doc_file_identity_write(&graph, &node.doc, path,
                                           sizeof(path), &identity))
      return fail("source fallback path", choice);
    paths.emplace_back(path, identity.length);
  }
  std::sort(paths.begin(), paths.end());
  if (paths !=
      std::vector<std::string>{"/workspace/p/build", "/workspace/p/test"})
    return fail("source fallback omitted branch", choice);
  auto tiny = limits;
  tiny.max_nodes = 1;
  if (!fallback(choice, facts, 4, tiny, SHELL_DEP_ETRUNC,
                SHELL_DEP_ENTRY_NONE) ||
      !fallback(choice, facts + 1, 3, tiny, SHELL_DEP_ETRUNC,
                SHELL_DEP_ENTRY_NONE))
    return false;
  const shell_dep_entry_scalar_t bad = {
      "IFS", "x", 3, 1, SHELL_DEP_SCALAR_EXACT, 0, {}};
  if (!fallback(choice, &bad, 1, limits, SHELL_DEP_EINPUT,
                SHELL_DEP_ENTRY_NONE) ||
      !fallback("for x in a; do if test -v UNKNOWN; then :; fi; done", nullptr,
                0, limits, SHELL_DEP_EUNMODELED, SHELL_DEP_ENTRY_NONE))
    return false;
  sequences failed;
  static const char invalid[] = "echo \0";
  if (shell_build_anomaly_netseqs_with_entry_scalars(
          invalid, sizeof(invalid) - 1, nullptr, facts, 4, &failed.raw,
          &failed.typed, &failed.count) != SHELL_PROCESS_EINPUT ||
      !failed.empty())
    return fail("invalid entry bytes", choice);
  if (shell_build_anomaly_netseqs_with_entry_scalars(
          choice.data(), choice.size(), nullptr, nullptr, 0, &failed.raw,
          &failed.typed, &failed.count) != SHELL_PROCESS_EUNMODELED ||
      !failed.empty() ||
      shell_build_anomaly_netseqs_with_entry_scalars(
          choice.data(), choice.size(), nullptr, &bad, 1, &failed.raw,
          &failed.typed, &failed.count) != SHELL_PROCESS_EINPUT ||
      !failed.empty())
    return fail("entry anomaly failure", choice);
  shell_process_limits_t output = {1, 1, SIZE_MAX};
  if (shell_build_anomaly_netseqs_with_entry_scalars(
          choice.data(), choice.size(), &output, facts, 4, &failed.raw,
          &failed.typed, &failed.count) != SHELL_PROCESS_EOUTPUT_LIMIT ||
      !failed.empty())
    return fail("entry anomaly capacity failure", choice);
  const std::string unsafe[] = {
      "for x in $UNKNOWN; do :; done", "for x in $EMPTY; do :; done",
      "cat ${UNKNOWN+}", "cat \"${UNKNOWN-default}\"", "cat \"$ABSENT\""};
  for (const auto &script : unsafe) {
    status = shell_dep_graph_parse_entry_ir(script.data(), script.size(),
                                            "/workspace", &limits, facts, 4,
                                            &graph, &ir);
    if (status == SHELL_DEP_OK || graph.node_count || graph.edge_count ||
        ir.count)
      return fail("unsafe entry expansion admitted", script);
  }
  return true;
}

bool abstract_boundaries(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(4096, limits))
    return false;
  shell_dep_graph_t graph;
  shell_analysis_ir_t ir;
  const shell_dep_entry_scalar_t facts[] = {
      {"P", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}},
      {"N", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}},
      {"Z", nullptr, 1, 0, SHELL_DEP_SCALAR_NULLISH, 0, {}}};
  auto exact = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *entry, size_t count,
                   const std::vector<std::vector<std::string>> &expected) {
    size_t stages;
    projection observed;
    return (shell_dep_graph_parse_entry_ir(source.data(), source.size(),
                                           "/workspace", &limits, entry, count,
                                           &graph, &ir) == SHELL_DEP_OK &&
            shellsplit_test_depgraph_invariants(
                source.data(), source.size(), SHELL_DEP_OK, &graph, &limits) &&
            inspect_ir(source.data(), source.size(), graph, ir, stages) &&
            project(graph, &ir, observed) && observed.argv == expected &&
            stages == expected.size()) ||
           fail("abstract exact selection", source);
  };
  const std::string composed =
      "cat p/${P+present}/${N:+nonempty}/${Z:-fallback} \"${Z:+never}\" "
      "\"${Z-}\" \"${P:4294967295:0}\" \"${N:0:0}\" \"${P:+}\"";
  if (!exact(composed, facts, 3,
             {{"cat", "p/present/nonempty/fallback", "", "", "", "", ""}}))
    return false;
  // The graph validator must re-prove the selected bytes under the retained
  // fact kind; a null pointer is not interchangeable with exact absence.
  shell_dep_entry_scalar_t changed[3];
  memcpy(changed, facts, sizeof(changed));
  changed[1].kind = SHELL_DEP_SCALAR_PRESENT;
  graph.entry_scalars = changed;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("validator accepted weakened nonempty fact", composed);
  changed[1] = facts[1];
  changed[0].kind = SHELL_DEP_SCALAR_EXACT;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("validator accepted absent instead of present fact", composed);
  changed[0] = facts[0];
  changed[2].value = "";
  if (shell_dep_graph_validate(&graph).valid)
    return fail("validator accepted abstract fact with concrete bytes",
                composed);
  // The abstract kind is replaced by a reached assignment and survives an
  // empty list without creating a fictitious assignment to the entry name.
  if (!exact("for P in; do :; done; if [ -v 'P' ]; then cat p/${P+yes}; fi; "
             "for P in concrete; do cat \"p/$P\"; done; cat \"p/$P\"",
             facts, 3,
             {{"[", "-v", "P", "]"},
              {"cat", "p/yes"},
              {"cat", "p/concrete"},
              {"cat", "p/concrete"}}) ||
      graph.scalar_assignment_count != 1 ||
      graph.scalar_assignments[0].variable_index != 0)
    return false;
  // Abstract information must never be rendered as fake argv, and a
  // possibly empty unquoted word must not be forced into one empty field.
  const std::string unsafe[] = {
      "cat \"$P\"",
      "cat \"$N\"",
      "cat \"$Z\"",
      "cat \"${P:+yes}\"",
      "cat \"${P:-fallback}\"",
      "cat \"${Z-default}\"",
      "cat \"${Z+yes}\"",
      "cat \"${#N}\"",
      "cat \"${Z:0:0}\"",
      "cat ${Z:+never}",
      "cat ${P:0:0}",
      "if test -n \"$N\"; then cat p/yes; fi",
      "for x in \"$P\"; do :; done",
      "for x in a; do if test -v Z; then :; fi; done"};
  for (const auto &source : unsafe) {
    memset(&graph, 0xa5, sizeof(graph));
    memset(&ir, 0xa5, sizeof(ir));
    uint8_t unused[SHELL_DEP_MAX_NODES] = {};
    auto status = shell_dep_graph_parse_entry_ir(source.data(), source.size(),
                                                 "/workspace", &limits, facts,
                                                 3, &graph, &ir);
    if (status == SHELL_DEP_OK || !empty_failure(graph, ir, unused))
      return fail("abstract unknown rendered as exact", source);
    sequences failed;
    if (shell_build_anomaly_netseqs_with_entry_scalars(
            source.data(), source.size(), nullptr, facts, 3, &failed.raw,
            &failed.typed, &failed.count) != (status == SHELL_DEP_EUNMODELED
                                                  ? SHELL_PROCESS_EUNMODELED
                                                  : SHELL_PROCESS_EPARSE) ||
        !failed.empty())
      return fail("abstract anomaly published uncertain sequence", source);
  }
  // The fallback discards the facts. An unknown presence guard retains
  // both branches and no invented execution order, not a chosen absence branch.
  const std::string choice =
      "if test -v Z; then cat p/set; else cat p/unset; fi";
  shell_dep_entry_analysis_t analysis = SHELL_DEP_ENTRY_NONE;
  if (shell_dep_graph_parse_entry_or_source(
          choice.data(), choice.size(), "/workspace", &limits, facts, 3, &graph,
          &analysis) != SHELL_DEP_OK ||
      analysis != SHELL_DEP_ENTRY_SOURCE_ONLY || graph.entry_scalar_count ||
      graph.entry_scalars || !shell_dep_graph_validate(&graph).valid)
    return fail("nullish presence fallback classification", choice);
  std::vector<std::string> paths;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    const auto &node = graph.nodes[i];
    if (node.execution_ordinal)
      return fail("fallback invented a lowered sequence", choice);
    if (node.type != SHELL_NODE_DOC || node.doc.kind != SHELL_DOC_FILE)
      continue;
    char path[512];
    shell_dep_file_identity_t identity;
    if (!shell_dep_doc_file_identity_write(&graph, &node.doc, path,
                                           sizeof(path), &identity))
      return fail("abstract fallback path", choice);
    paths.emplace_back(path, identity.length);
  }
  std::sort(paths.begin(), paths.end());
  if (paths !=
      std::vector<std::string>{"/workspace/p/set", "/workspace/p/unset"})
    return fail("abstract fallback omitted possible branch", choice);
  // Ordinary fallback must retain the literal presence observation as
  // well as both possible branches. The extra read used for lowered tests is
  // unnecessary here.
  size_t presence_reads = 0;
  for (uint32_t e = 0; e < graph.edge_count; ++e) {
    const auto &edge = graph.edges[e];
    if (edge.type != SHELL_EDGE_ENV ||
        edge.flags != SHELL_DEP_EDGE_FLAG_ENV_READ)
      continue;
    const auto &doc = graph.nodes[edge.from].doc;
    if (doc.kind != SHELL_DOC_ENVVAR || doc.name_len != 1 || doc.name[0] != 'Z')
      return fail("wrong fallback presence observation", choice);
    ++presence_reads;
  }
  if (presence_reads != 1)
    return fail("missing fallback presence observation", choice);
  // Direct counted tests also require an exact matching observation at the
  // validation boundary. Do not confuse a binary comparison with -v lookup.
  for (const std::string &read :
       {std::string("test -v MODE"), std::string("[ ! -v 'MODE' ]"),
        std::string("test -v = MODE")}) {
    if (shell_dep_graph_parse(read.data(), read.size(), "/workspace", &limits,
                              &graph) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid)
      return fail("source presence fixture", read);
    uint32_t removed = UINT32_MAX;
    for (uint32_t e = 0; e < graph.edge_count; ++e) {
      const auto &edge = graph.edges[e];
      if (edge.type == SHELL_EDGE_ENV &&
          edge.flags == SHELL_DEP_EDGE_FLAG_ENV_READ) {
        if (removed != UINT32_MAX)
          return fail("duplicate presence observation", read);
        removed = edge.from;
      }
    }
    if (read == "test -v = MODE") {
      if (removed != UINT32_MAX)
        return fail("binary test mistaken for presence", read);
      continue;
    }
    if (removed == UINT32_MAX)
      return fail("source presence not observed", read);
    auto &doc = graph.nodes[removed].doc;
    if (doc.name_len != 4 || memcmp(doc.name, "MODE", 4))
      return fail("incorrect decoded presence name", read);
    const char *name = doc.name;
    doc.name = "NOPE";
    if (shell_dep_graph_validate(&graph).valid)
      return fail("validator accepted wrong source presence name", read);
    doc.name = name;
    for (uint32_t e = 0; e < graph.edge_count;) {
      auto &edge = graph.edges[e];
      if (edge.from == removed || edge.to == removed) {
        graph.edges[e] = graph.edges[--graph.edge_count];
        continue;
      }
      if (edge.from > removed)
        --edge.from;
      if (edge.to > removed)
        --edge.to;
      ++e;
    }
    for (uint32_t n = removed; n + 1 < graph.node_count; ++n)
      graph.nodes[n] = graph.nodes[n + 1];
    --graph.node_count;
    if (shell_dep_graph_validate(&graph).valid)
      return fail("validator accepted missing source presence", read);
  }
  // Invalid abstract facts and frozen/special names must not fall back.
  const shell_dep_entry_scalar_t bad[] = {
      {"P", "", 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}},
      {"N", nullptr, 1, 1, SHELL_DEP_SCALAR_NONEMPTY, 0, {}},
      {"Z", "a", 1, 1, SHELL_DEP_SCALAR_NULLISH, 0, {}},
      {"GLOBIGNORE", nullptr, 10, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}}};
  for (const auto &fact : bad) {
    memset(&graph, 0xa5, sizeof(graph));
    analysis = SHELL_DEP_ENTRY_EXACT;
    if (shell_dep_graph_parse_entry_or_source(
            choice.data(), choice.size(), "/workspace", &limits, &fact, 1,
            &graph, &analysis) != SHELL_DEP_EINPUT ||
        analysis != SHELL_DEP_ENTRY_NONE || graph.node_count ||
        graph.edge_count || graph.entry_scalars || graph.entry_scalar_count ||
        graph.scalar_assignments || graph.scalar_assignment_count ||
        graph.cwd_buf.len)
      return fail("invalid abstract fact fell back", choice);
  }
  return true;
}

bool entry_partitions() {
  constexpr size_t capacity = SHELL_DEP_ENTRY_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t limits[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(4096, limits[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  const std::string source =
      "for x in a b; do if test -v MODE; then "
      "cat \"set/$x/${MODE:+custom}\"; else cat \"unset/$x\"; fi; done";
  const std::vector<std::vector<std::string>> expected = {
      {"/workspace/unset/a", "/workspace/unset/b"},
      {"/workspace/set/a", "/workspace/set/b"},
      {"/workspace/set/a/custom", "/workspace/set/b/custom"}};
  auto empty = [&]() {
    for (const auto &item : cases) {
      const auto &g = item.graph;
      if (g.node_count || g.edge_count || g.cwd_buf.len || g.entry_scalars ||
          g.entry_scalar_count || g.scalar_assignments ||
          g.scalar_assignment_count)
        return false;
    }
    return true;
  };
  auto run = [&](const std::string &script,
                 const shell_dep_entry_scalar_t *facts, size_t fact_count,
                 const char *name, const shell_dep_limits_t *caps,
                 shell_dep_error_t wanted, std::vector<unsigned> selected) {
    memset(cases.data(), 0xa5, cases.size() * sizeof(cases[0]));
    size_t count = SIZE_MAX;
    auto status = shell_dep_graph_parse_entry_partition(
        script.data(), script.size(), "/workspace", caps, facts, fact_count,
        name, strlen(name), cases.data(), &count);
    if (status != wanted || count != selected.size()) {
      fprintf(stderr, "partition expected %s/%zu got %s/%zu\n",
              shell_dep_error_string(wanted), selected.size(),
              shell_dep_error_string(status), count);
      return fail("partition publication", script);
    }
    if (wanted != SHELL_DEP_OK)
      return empty() || fail("partial partition published", script);
    for (size_t i = 0; i < count; ++i) {
      const auto &item = cases[i];
      const auto &g = item.graph;
      if (g.entry_scalars != item.facts || !g.entry_scalar_count ||
          !shell_dep_graph_validate(&g).valid || g.scalar_assignment_count != 2)
        return fail("partition borrowed facts or validation", script);
      const auto &fact = item.facts[g.entry_scalar_count - 1];
      unsigned category = fact.kind == SHELL_DEP_SCALAR_NONEMPTY ? 2
                          : !fact.value                          ? 0
                          : fact.value_len                       ? 2
                                                                 : 1;
      if (category != selected[i])
        return fail("partition refinement", script);
      std::vector<std::string> paths;
      size_t commands = 0, reads = 0;
      for (uint32_t n = 0; n < g.node_count; ++n) {
        const auto &node = g.nodes[n];
        if (node.type == SHELL_NODE_CMD) {
          if (!node.execution_ordinal)
            return fail("partition invented source fallback", script);
          ++commands;
        }
        if (node.type != SHELL_NODE_DOC)
          continue;
        if (node.doc.kind == SHELL_DOC_ENVVAR && node.doc.name_len == 4 &&
            !memcmp(node.doc.name, "MODE", 4))
          ++reads;
        if (node.doc.kind != SHELL_DOC_FILE)
          continue;
        char path[512];
        shell_dep_file_identity_t identity;
        if (!shell_dep_doc_file_identity_write(&g, &node.doc, path,
                                               sizeof(path), &identity))
          return fail("partition path identity", script);
        paths.emplace_back(path, identity.length);
      }
      std::sort(paths.begin(), paths.end());
      if (paths != expected[category] || commands != 4 || reads != 2)
        return fail("partition mixed incompatible traces", script);
    }
    for (size_t i = count; i < capacity; ++i)
      if (cases[i].graph.node_count || cases[i].graph.entry_scalars)
        return fail("unused partition published", script);
    return true;
  };
  if (!run(source, nullptr, 0, "MODE", limits, SHELL_DEP_OK, {0, 1, 2}))
    return false;
  const shell_dep_entry_scalar_t entry[] = {
      {"OTHER", "keep", 5, 4, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"MODE", nullptr, 4, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}},
      {"MODE", nullptr, 4, 0, SHELL_DEP_SCALAR_NULLISH, 0, {}},
      {"MODE", nullptr, 4, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}},
      {"MODE", "known", 4, 5, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"MODE", "", 4, 0, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"MODE", nullptr, 4, 0, SHELL_DEP_SCALAR_EXACT, 0, {}}};
  if (!run(source, entry, 2, "MODE", limits, SHELL_DEP_OK, {1, 2}) ||
      cases[0].facts[0].value != entry[0].value ||
      !run(source, entry + 2, 1, "MODE", limits, SHELL_DEP_OK, {0, 1}) ||
      !run(source, entry + 3, 1, "MODE", limits, SHELL_DEP_OK, {2}) ||
      !run(source, entry + 4, 1, "MODE", limits, SHELL_DEP_OK, {2}) ||
      cases[0].facts[0].value != entry[4].value ||
      !run(source, entry + 5, 1, "MODE", limits, SHELL_DEP_OK, {1}) ||
      !run(source, entry + 6, 1, "MODE", limits, SHELL_DEP_OK, {0}))
    return false;
  // Concrete refinements of the nonempty category need not be provided to
  // the abstract analysis. Check whitespace and glob metacharacters too.
  for (const char *v : {"private value", "*", "$literal", "é"}) {
    shell_dep_entry_scalar_t witness = {
        "MODE", v, 4, static_cast<uint32_t>(strlen(v)), SHELL_DEP_SCALAR_EXACT,
        0,      {}};
    if (!run(source, &witness, 1, "MODE", limits, SHELL_DEP_OK, {2}) ||
        cases[0].facts[0].value != v)
      return false;
  }
  // The absent and empty alternatives are admitted but the nonempty
  // alternative cannot resolve arbitrary bytes; nothing may be published.
  const std::string late =
      "if test -v MODE; then cat \"p/$MODE\"; else cat p/absent; fi";
  size_t count = 42;
  auto status = shell_dep_graph_parse_entry_partition(
      late.data(), late.size(), "/workspace", limits, nullptr, 0, "MODE", 4,
      cases.data(), &count);
  if (status == SHELL_DEP_OK || count || !empty())
    return fail("late partition failure", late);
  if (!run(source, entry + 1, 2, "MODE", limits, SHELL_DEP_EINPUT, {}) ||
      !run(source, nullptr, 0, "PATH", limits, SHELL_DEP_EINPUT, {}))
    return false;
  auto saved = limits[1];
  limits[1].max_nodes = 1;
  if (!run(source, nullptr, 0, "MODE", limits, SHELL_DEP_ETRUNC, {}))
    return false;
  limits[1] = saved;
  shell_source_operation_begin(source.data(), source.size());
  shell_source_work_limit(0);
  bool limited = run(source, nullptr, 0, "MODE", limits, SHELL_DEP_ETRUNC, {});
  shell_source_operation_end();
  return limited;
}

bool signed_and_numeric(arena &workspace) {
  example slices;
  slices.source = "for x in abcde; do cat \"p/${x: -2}\" \"p/${x:2:-1}\" "
                  "\"p/${x: +1:+2}\" \"p/${x: -9:-1}\" \"p/${x: -0}\" "
                  "\"p/${x: -2:1}\" \"p/${x:5:-0}\"; done";
  slices.assign("x", "abcde");
  slices.command({"cat", "p/de", "p/cd", "p/bc", "p/", "p/abcde", "p/d", "p/"});
  if (!generated(slices, workspace, true))
    return false;
  struct predicate {
    const char *op;
    bool less, equal, greater;
  };
  const predicate predicates[] = {
      {"-eq", false, true, false}, {"-ne", true, false, true},
      {"-lt", true, false, false}, {"-le", true, true, false},
      {"-gt", false, false, true}, {"-ge", false, true, true}};
  for (const auto &predicate : predicates) {
    for (bool bracket : {false, true}) {
      example ex;
      ex.source = "for x in '-1' '  +00 ' 2; do if ";
      ex.source += bracket ? "[ " : "test ";
      ex.source += std::string("\"$x\" ") + predicate.op + " 0" +
                   (bracket ? " ]" : "") +
                   "; then cat p/yes; else cat p/no; fi; done";
      for (unsigned i = 0; i < 3; ++i) {
        std::string v = i == 0 ? "-1" : i == 1 ? "  +00 " : "2";
        bool reached = i == 0   ? predicate.less
                       : i == 1 ? predicate.equal
                                : predicate.greater;
        ex.assign("x", v);
        ex.reads.emplace_back(ex.argv.size(), "x");
        std::vector<std::string> argv = {bracket ? "[" : "test", v,
                                         predicate.op, "0"};
        if (bracket)
          argv.emplace_back("]");
        ex.command(argv);
        ex.command({"cat", reached ? "p/yes" : "p/no"});
      }
      if (!generated(ex, workspace, true))
        return false;
    }
  }
  for (bool empty : {false, true}) {
    example ex;
    const std::string op = empty ? "-z" : "-n";
    ex.source = "for x in a '' ')'; do if test '(' " + op +
                " \"$x\" ')'; then cat p/yes; else cat p/no; fi; done";
    for (const std::string v : {"a", "", ")"}) {
      ex.assign("x", v);
      ex.reads.emplace_back(ex.argv.size(), "x");
      ex.command({"test", "(", op, v, ")"});
      ex.command({"cat", v.empty() == empty ? "p/yes" : "p/no"});
    }
    if (!generated(ex, workspace, true))
      return false;
  }
  shell_dep_limits_t limits;
  if (!workspace.limits(4096, limits))
    return false;
  for (const std::string v : {"x", "9223372036854775808", "1+1", "1 2"})
    if (!expect_status("for x in " + quote(v) +
                           "; do if test \"$x\" -eq 0; "
                           "then :; else :; fi; done",
                       limits, SHELL_DEP_EUNMODELED))
      return false;
  return true;
}

bool fallback_presence(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(4096, limits))
    return false;
  struct fixture {
    const char *guard;
    std::vector<std::string> reads;
    shell_dep_entry_analysis_t analysis = SHELL_DEP_ENTRY_SOURCE_ONLY;
  };
  const fixture fixtures[] = {
      {"command test -v MODE", {"MODE"}},
      {"builtin [ -v MODE ]", {"MODE"}},
      {"test -v MODE >p/log", {"MODE"}},
      {"[[ -v 'MODE' ]]", {"MODE"}},
      {"[[ -v MODE && -v OTHER ]]", {"MODE", "OTHER"}},
      {"[[ -v MODE || -v OTHER ]]", {"MODE", "OTHER"}},
      {"[[ a == a || -v MODE ]]", {}},
      {"[[ a != a && -v MODE ]]", {}},
      {"test -v PATH", {"PATH"}},
      {"test -v RANDOM", {"RANDOM"}},
      {"test -v MO\"DE\"", {"MODE"}},
      {"test -v MODE -a -n yes", {"MODE"}},
      {"test -v MODE -a -v OTHER", {"MODE", "OTHER"}},
      {"test -v MODE -o -v OTHER", {"MODE", "OTHER"}},
      {"test -v MODE -a -v MODE", {"MODE", "MODE"}},
      {"command test -v MODE -a -v OTHER", {"MODE", "OTHER"}},
      {"test -v MODE -o -v OTHER >p/log", {"MODE", "OTHER"}},
      {"[[ \"$MODE\" = build ]]", {"MODE"}},
      {"[[ -n \"$MODE\" ]]", {"MODE"}},
      {"[[ \"$MODE\" ]]", {"MODE"}},
      {"[[ \"$MODE\" == \"$OTHER\" ]]", {"MODE", "OTHER"}},
      {"[[ \"$MODE\" == prod* ]]", {"MODE"}},
      {"[[ -e \"$MODE\" ]]", {"MODE"}},
      {"[[ \"$MODE\" -nt \"$OTHER\" ]]", {"MODE", "OTHER"}},
      {"[[ \"$MODE\" == build && -v OTHER ]]", {"MODE", "OTHER"}},
      {"[[ a == a || -n \"$MODE\" ]]", {}, SHELL_DEP_ENTRY_EXACT},
      {"[[ a == a || -n \"$MODE\" || -v OTHER ]]", {}},
      {"[[ a != a && -e \"$MODE\" ]]", {}},
      {"[[ \"$MODE\" == '$OTHER' ]]", {"MODE"}}};
  shell_dep_graph_t graph;
  for (const auto &fixture : fixtures) {
    std::string source = std::string("if ") + fixture.guard +
                         "; then cat p/yes; else cat p/no; fi";
    shell_dep_entry_analysis_t analysis;
    if (shell_dep_graph_parse_entry_or_source(
            source.data(), source.size(), "/workspace", &limits, nullptr, 0,
            &graph, &analysis) != SHELL_DEP_OK ||
        analysis != fixture.analysis || !shell_dep_graph_validate(&graph).valid)
      return fail("presence fallback fixture", source);
    std::vector<std::string> reads;
    uint32_t document = UINT32_MAX;
    for (uint32_t e = 0; e < graph.edge_count; ++e) {
      const auto &edge = graph.edges[e];
      if (edge.type == SHELL_EDGE_ENV &&
          edge.flags == SHELL_DEP_EDGE_FLAG_ENV_READ) {
        document = edge.from;
        const auto &doc = graph.nodes[document].doc;
        reads.emplace_back(doc.name, doc.name_len);
      }
    }
    auto expected = fixture.reads;
    std::sort(expected.begin(), expected.end());
    std::sort(reads.begin(), reads.end());
    if (reads != expected)
      return fail("fallback presence omitted or invented", source);
    if (document != UINT32_MAX) {
      auto &doc = graph.nodes[document].doc;
      doc.name = "INVALID_WITNESS";
      doc.name_len = 15;
      if (shell_dep_graph_validate(&graph).valid)
        return fail("validator accepted forged fallback presence read", source);
    }
  }
  // Remove a read and its document together, so no orphan-node check can
  // accidentally stand in for the bounded observation-completeness proof.
  for (const std::string source :
       {"test -v MODE -a -v MODE", "[[ \"$MODE\" == \"$OTHER\" ]]",
        "[[ -e \"$MODE\" ]]"}) {
    if (shell_dep_graph_parse(source.data(), source.size(), "/workspace",
                              &limits, &graph) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid)
      return fail("isolated read fixture", source);
    uint32_t removed = UINT32_MAX;
    for (uint32_t e = 0; e < graph.edge_count; ++e)
      if (graph.edges[e].flags == SHELL_DEP_EDGE_FLAG_ENV_READ) {
        removed = graph.edges[e].from;
        for (uint32_t k = e; k + 1 < graph.edge_count; ++k)
          graph.edges[k] = graph.edges[k + 1];
        --graph.edge_count;
        break;
      }
    if (removed == UINT32_MAX)
      return fail("missing read fixture", source);
    for (uint32_t e = 0; e < graph.edge_count; ++e) {
      if (graph.edges[e].from > removed)
        --graph.edges[e].from;
      if (graph.edges[e].to > removed)
        --graph.edges[e].to;
    }
    for (uint32_t n = removed; n + 1 < graph.node_count; ++n)
      graph.nodes[n] = graph.nodes[n + 1];
    --graph.node_count;
    if (shell_dep_graph_validate(&graph).valid)
      return fail("validator accepted missing isolated read", source);
  }
  return true;
}

bool static_predicate_rejections(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(4096, limits))
    return false;
  for (const std::string guard :
       {"test -v A -a -v B", "test -v A -o -v B", "test yes -o 2 -eq invalid",
        "test '' -a 2 -eq invalid", "test yes -o -e p/file",
        "test '(' a -o '!' ')'", "test '(' '(' -o a ')'",
        "test '(' a -o -a ')'"}) {
    const std::string source =
        "if " + guard + "; then cat p/yes; else cat p/no; fi";
    shell_dep_graph_t graph;
    memset(&graph, 0xa5, sizeof(graph));
    auto status = shell_dep_graph_parse_with_entry_scalars(
        source.data(), source.size(), "/workspace", &limits, nullptr, 0,
        &graph);
    if (status != SHELL_DEP_EUNMODELED || graph.node_count ||
        graph.edge_count || graph.entry_scalars || graph.scalar_assignments)
      return fail("unproved static predicate admitted", source);
  }
  // Data spelling alone must not produce an ENV read.
  const std::string data = "test '-v' = MODE";
  shell_dep_graph_t graph;
  if (shell_dep_graph_parse(data.data(), data.size(), "/workspace", &limits,
                            &graph) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("predicate operand is data", data);
  for (uint32_t e = 0; e < graph.edge_count; ++e)
    if (graph.edges[e].flags == SHELL_DEP_EDGE_FLAG_ENV_READ)
      return fail("invented presence lookup from data", data);
  return true;
}

bool entry_partition_pairs() {
  constexpr size_t capacity = SHELL_DEP_ENTRY_PAIR_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t limits[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(4096, limits[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  shell_dep_entry_partition_key_t keys[2] = {{"MODE", 4}, {"REGION", 6}};
  const std::string source =
      "for x in a b; do if test -v MODE -a -v REGION; then "
      "cat \"p/both/$x/m${MODE:+1}r${REGION:+1}\"; else "
      "cat \"p/other/$x/m${MODE+1}r${REGION+1}\"; fi; done";
  auto category = [](const shell_dep_entry_scalar_t &f) -> unsigned {
    return f.kind == SHELL_DEP_SCALAR_NONEMPTY ? 2
           : !f.value                          ? 0
           : f.value_len                       ? 2
                                               : 1;
  };
  auto run = [&](const std::string &script,
                 const shell_dep_entry_scalar_t *facts, size_t fact_count,
                 shell_dep_error_t wanted,
                 const std::vector<unsigned> &expected,
                 bool transformed = false) {
    memset(cases.data(), 0xa5, cases.size() * sizeof(cases[0]));
    size_t count = SIZE_MAX;
    auto status = shell_dep_graph_parse_entry_partition_pair(
        script.data(), script.size(), "/workspace", limits, facts, fact_count,
        keys, cases.data(), &count);
    if (status != wanted || count != expected.size()) {
      fprintf(stderr, "pair partition: expected %s/%zu got %s/%zu\n",
              shell_dep_error_string(wanted), expected.size(),
              shell_dep_error_string(status), count);
      return fail("pair publication", script);
    }
    for (size_t i = count; i < capacity; ++i) {
      const auto &g = cases[i].graph;
      if (g.node_count || g.edge_count || g.cwd_buf.len || g.entry_scalars ||
          g.entry_scalar_count || g.scalar_assignments ||
          g.scalar_assignment_count)
        return fail("partial or unused pair published", script);
    }
    for (size_t i = 0; i < count; ++i) {
      const auto &g = cases[i].graph;
      if (!shell_dep_graph_validate(&g).valid ||
          g.entry_scalars != cases[i].facts || g.scalar_assignment_count != 2)
        return fail("pair graph or borrowing", script);
      unsigned a = 3, b = 3;
      for (size_t j = 0; j < g.entry_scalar_count; ++j) {
        const auto &f = g.entry_scalars[j];
        if (std::string(f.name, f.name_len) == "MODE")
          a = category(f);
        if (std::string(f.name, f.name_len) == "REGION")
          b = category(f);
        if (std::string(f.name, f.name_len) == "KEEP" &&
            (!f.value || std::string(f.value, f.value_len) != "keep"))
          return fail("unrelated pair fact changed", script);
      }
      if (a > 2 || b > 2 || 3 * a + b != expected[i])
        return fail("pair refinement or order", script);
      bool both = transformed ? a == 2 && b != 0 : a && b;
      std::vector<std::string> paths, wanted_paths;
      for (const char *x : {"a", "b"}) {
        std::string path = both ? "/workspace/p/both/" : "/workspace/p/other/";
        path += x;
        path += "/m";
        if (both ? a == 2 : a != 0)
          path += '1';
        path += 'r';
        if (both ? b == 2 : b != 0)
          path += '1';
        wanted_paths.push_back(path);
      }
      size_t commands = 0, reads = 0;
      for (uint32_t n = 0; n < g.node_count; ++n) {
        const auto &node = g.nodes[n];
        if (node.type == SHELL_NODE_CMD) {
          if (!node.execution_ordinal)
            return fail("pair source-only graph", script);
          ++commands;
        }
        if (node.type != SHELL_NODE_DOC)
          continue;
        if (node.doc.kind == SHELL_DOC_ENVVAR)
          ++reads;
        if (node.doc.kind != SHELL_DOC_FILE)
          continue;
        char path[512];
        shell_dep_file_identity_t identity;
        if (!shell_dep_doc_file_identity_write(&g, &node.doc, path,
                                               sizeof(path), &identity))
          return fail("pair path identity", script);
        paths.emplace_back(path, identity.length);
      }
      std::sort(paths.begin(), paths.end());
      if (paths != wanted_paths || commands != 4 || reads != 4)
        return fail("pair mixed alternative traces", script);
    }
    return true;
  };
  if (!run(source, nullptr, 0, SHELL_DEP_OK, {0, 1, 2, 3, 4, 5, 6, 7, 8}))
    return false;
  const std::string transformed =
      "for x in a b; do if test \"${MODE:+build}\" = build -a -v REGION; then "
      "cat \"p/both/$x/m${MODE:+1}r${REGION:+1}\"; else "
      "cat \"p/other/$x/m${MODE+1}r${REGION+1}\"; fi; done";
  if (!run(transformed, nullptr, 0, SHELL_DEP_OK, {0, 1, 2, 3, 4, 5, 6, 7, 8},
           true))
    return false;
  const shell_dep_entry_scalar_t facts[] = {
      {"KEEP", "keep", 4, 4, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"MODE", nullptr, 4, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}},
      {"REGION", nullptr, 6, 0, SHELL_DEP_SCALAR_NULLISH, 0, {}}};
  if (!run(source, facts, 3, SHELL_DEP_OK, {3, 4, 6, 7}) ||
      !run(source, facts, 2, SHELL_DEP_OK, {3, 4, 5, 6, 7, 8}))
    return false;
  for (const char *v : {"private value", "*", "$literal", "é"}) {
    shell_dep_entry_scalar_t witness[] = {
        {"MODE",
         v,
         4,
         static_cast<uint32_t>(strlen(v)),
         SHELL_DEP_SCALAR_EXACT,
         0,
         {}},
        {"REGION", "", 6, 0, SHELL_DEP_SCALAR_EXACT, 0, {}}};
    if (!run(source, witness, 2, SHELL_DEP_OK, {7}) ||
        cases[0].facts[0].value != v)
      return false;
  }
  const std::string late =
      "if test -v MODE -a -v REGION; then cat \"p/$REGION\"; "
      "else cat p/none; fi";
  size_t count = 42;
  auto status = shell_dep_graph_parse_entry_partition_pair(
      late.data(), late.size(), "/workspace", limits, nullptr, 0, keys,
      cases.data(), &count);
  if (status == SHELL_DEP_OK || count)
    return fail("late pair failure", late);
  for (const auto &item : cases)
    if (item.graph.node_count || item.graph.edge_count ||
        item.graph.entry_scalars)
      return fail("partial pair after late failure", late);
  auto saved = limits[8];
  limits[8].max_nodes = 1;
  if (!run(source, nullptr, 0, SHELL_DEP_ETRUNC, {}))
    return false;
  limits[8] = saved;
  shell_source_operation_begin(source.data(), source.size());
  shell_source_work_limit(0);
  bool limited = run(source, nullptr, 0, SHELL_DEP_ETRUNC, {});
  shell_source_operation_end();
  keys[1] = keys[0];
  return limited && run(source, nullptr, 0, SHELL_DEP_EINPUT, {});
}

bool transformed_entry_guards(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(4096, limits))
    return false;
  shell_dep_graph_t graph;
  shell_analysis_ir_t ir;
  struct fixture {
    const char *expression;
    shell_dep_scalar_fact_kind_t kind;
    const char *value;
    const char *selected;
  };
  const fixture fixtures[] = {
      {"${MODE-default}", SHELL_DEP_SCALAR_EXACT, nullptr, "default"},
      {"${MODE-default}", SHELL_DEP_SCALAR_EXACT, "", ""},
      {"${MODE:-default}", SHELL_DEP_SCALAR_NULLISH, nullptr, "default"},
      {"${MODE+yes}", SHELL_DEP_SCALAR_PRESENT, nullptr, "yes"},
      {"${MODE:+yes}", SHELL_DEP_SCALAR_NONEMPTY, nullptr, "yes"},
      {"${MODE:+yes}", SHELL_DEP_SCALAR_NULLISH, nullptr, ""},
      {"${MODE##*}", SHELL_DEP_SCALAR_PRESENT, nullptr, ""},
      {"${MODE%%*}", SHELL_DEP_SCALAR_NONEMPTY, nullptr, ""},
      {"${MODE##*/}", SHELL_DEP_SCALAR_EXACT, "a/b/c", "c"},
      {"${MODE%%.*}", SHELL_DEP_SCALAR_EXACT, "a.b.c", "a"},
      {"${MODE##*}", SHELL_DEP_SCALAR_EXACT, "\xc3\xa9", ""},
      {"${MODE##**}", SHELL_DEP_SCALAR_PRESENT, nullptr, ""},
      {"${MODE%%***}", SHELL_DEP_SCALAR_NONEMPTY, nullptr, ""},
      {"${MODE##**}", SHELL_DEP_SCALAR_EXACT, "\xc3\xa9", ""},
      {"${MODE##*/*/}", SHELL_DEP_SCALAR_EXACT, "a/b/c", "c"},
      {"${MODE#?}", SHELL_DEP_SCALAR_EXACT, "abc", "bc"},
      {"${MODE%%[ab]*}", SHELL_DEP_SCALAR_EXACT, "xaaba", "x"},
      {"${MODE%[!z]}", SHELL_DEP_SCALAR_EXACT, "abc", "ab"},
      {"${MODE%%[^a]*}", SHELL_DEP_SCALAR_EXACT, "baobab", ""},
      {"${MODE%[^a]}", SHELL_DEP_SCALAR_EXACT, "ab", "a"},
      {"${MODE#[^a]?}", SHELL_DEP_SCALAR_EXACT, "bob", "b"},
      {"${MODE#[^a]?}", SHELL_DEP_SCALAR_EXACT, "ab", "ab"},
      {"${MODE//aba/X}", SHELL_DEP_SCALAR_EXACT, "ababa", "Xba"},
      {"${MODE/a/q}", SHELL_DEP_SCALAR_EXACT, "aaba", "qaba"},
      {"${MODE//a/q}", SHELL_DEP_SCALAR_EXACT, "aaba", "qqbq"},
      {"${MODE/#a/p/q}", SHELL_DEP_SCALAR_EXACT, "aaba", "p/qaba"},
      {"${MODE/%a/q}", SHELL_DEP_SCALAR_EXACT, "aaba", "aabq"},
      {"${MODE//aa}", SHELL_DEP_SCALAR_EXACT, "aaaaa", "a"},
      {"${MODE: 1 : 2 }", SHELL_DEP_SCALAR_EXACT, "abcde", "bc"}};
  for (const auto &f : fixtures) {
    shell_dep_entry_scalar_t fact = {
        "MODE", f.value,
        4,      static_cast<uint32_t>(f.value ? strlen(f.value) : 0),
        f.kind, 0,
        {}};
    const std::string source = std::string("if test -n \"") + f.expression +
                               "\"; then cat p/yes; else cat p/no; fi";
    projection actual;
    size_t stages;
    const std::vector<std::vector<std::string>> expected = {
        {"test", "-n", f.selected}, {"cat", *f.selected ? "p/yes" : "p/no"}};
    if (shell_dep_graph_parse_entry_ir(source.data(), source.size(),
                                       "/workspace", &limits, &fact, 1, &graph,
                                       &ir) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid ||
        !inspect_ir(source.data(), source.size(), graph, ir, stages) ||
        !project(graph, &ir, actual) || actual.argv != expected ||
        stages != 2 ||
        actual.reads !=
            std::vector<std::pair<size_t, std::string>>{{0, "MODE"}})
      return fail("transformed entry guard", source);
    sequences derived, standalone;
    if (from_ir(source.data(), source.size(), ir, nullptr, derived) !=
            SHELL_PROCESS_OK ||
        shell_build_anomaly_netseqs_with_entry_scalars(
            source.data(), source.size(), nullptr, &fact, 1, &standalone.raw,
            &standalone.typed, &standalone.count) != SHELL_PROCESS_OK ||
        !derived.same(standalone) || !derived.matches_argv(expected))
      return fail("transformed entry guard anomaly", source);
  }
  for (const std::string expression :
       {"${MODE-default}", "${MODE:-default}", "${MODE+yes}", "${MODE:+yes}",
        "${MODE##*/}", "${MODE//a/b}", "${MODE##*/[ab]*}", "${MODE#?}",
        "${MODE: 1 : 2 }"}) {
    const std::string source =
        "if test -n \"" + expression + "\"; then cat p/yes; else cat p/no; fi";
    shell_dep_entry_analysis_t analysis = SHELL_DEP_ENTRY_NONE;
    if (shell_dep_graph_parse_entry_or_source(
            source.data(), source.size(), "/workspace", &limits, nullptr, 0,
            &graph, &analysis) != SHELL_DEP_OK ||
        analysis != SHELL_DEP_ENTRY_SOURCE_ONLY ||
        !shell_dep_graph_validate(&graph).valid || graph.entry_scalars ||
        graph.scalar_assignments)
      return fail("unknown transformed guard fallback", source);
    bool yes = false, no = false;
    unsigned reads = 0;
    for (uint32_t n = 0; n < graph.node_count; ++n) {
      const auto &node = graph.nodes[n];
      if (node.execution_ordinal)
        return fail("fallback invented replay", source);
      if (node.type == SHELL_NODE_DOC && node.doc.kind == SHELL_DOC_FILE) {
        yes |= node.doc.path_len == 5 && !memcmp(node.doc.path, "p/yes", 5);
        no |= node.doc.path_len == 4 && !memcmp(node.doc.path, "p/no", 4);
      }
    }
    for (uint32_t e = 0; e < graph.edge_count; ++e)
      if (graph.edges[e].flags == SHELL_DEP_EDGE_FLAG_ENV_READ) {
        const auto &doc = graph.nodes[graph.edges[e].from].doc;
        if (doc.name_len != 4 || memcmp(doc.name, "MODE", 4))
          return fail("unknown transformed guard read identity", source);
        ++reads;
      }
    if (!yes || !no || reads != 1)
      return fail("unknown transformed guard coverage", source);
  }
  // More complicated pattern or operand syntax and unknown lookup targets
  // are not admitted by the new cardinality proof.
  for (const std::string source :
       {"for x in a; do cat \"${x#[a-z]}\"; done",
        "for x in a; do cat \"${x#[[:alpha:]]}\"; done",
        "for x in a; do cat \"${x/a/&}\"; done",
        "for x in a; do cat \"${x/[a-z]/z}\"; done",
        "for x in a; do cat \"${x/a/$x}\"; done",
        "for x in a; do if test -v \"${x:-MODE}\"; then :; fi; done",
        "if test -n \"${MODE:-$(echo a)}\"; then :; fi",
        "if test -n \"${MODE:=a}\"; then :; fi"}) {
    auto status = shell_dep_graph_parse_with_entry_scalars(
        source.data(), source.size(), "/workspace", &limits, nullptr, 0,
        &graph);
    if (status == SHELL_DEP_OK || graph.node_count || graph.edge_count ||
        graph.entry_scalars || graph.scalar_assignments)
      return fail("unsafe transform admission", source);
  }
  return true;
}

bool compound_read_mutations(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(4096, limits))
    return false;
  shell_dep_graph_t graph;
  const std::string source = "[[ -v MODE && -v REGION ]]";
  auto parse = [&]() {
    return shell_dep_graph_parse(source.data(), source.size(), "/workspace",
                                 &limits, &graph) == SHELL_DEP_OK &&
           shell_dep_graph_validate(&graph).valid;
  };
  if (!parse())
    return fail("compound read fixture", source);
  uint32_t removed = UINT32_MAX;
  for (uint32_t e = 0; e < graph.edge_count; ++e) {
    if (graph.edges[e].flags != SHELL_DEP_EDGE_FLAG_ENV_READ)
      continue;
    removed = graph.edges[e].from;
    memmove(graph.edges + e, graph.edges + e + 1,
            (--graph.edge_count - e) * sizeof(graph.edges[0]));
    break;
  }
  if (removed == UINT32_MAX)
    return fail("compound read missing fixture", source);
  memmove(graph.nodes + removed, graph.nodes + removed + 1,
          (--graph.node_count - removed) * sizeof(graph.nodes[0]));
  for (uint32_t e = 0; e < graph.edge_count; ++e) {
    if (graph.edges[e].from > removed)
      --graph.edges[e].from;
    if (graph.edges[e].to > removed)
      --graph.edges[e].to;
  }
  if (shell_dep_graph_validate(&graph).valid || !parse())
    return fail("missing compound presence read", source);
  for (uint32_t e = 0; e < graph.edge_count; ++e)
    if (graph.edges[e].flags == SHELL_DEP_EDGE_FLAG_ENV_READ) {
      auto &doc = graph.nodes[graph.edges[e].from].doc;
      doc.name = "MODE";
      doc.name_len = 4;
    }
  if (shell_dep_graph_validate(&graph).valid)
    return fail("duplicate compound presence read", source);
  // Correlated presence and fixed special-variable presence can prune the
  // potential source reads. Do not require the independent-name inventory.
  for (const std::string script :
       {"[[ -v X && ! -v X && -v Y ]]", "[[ -v UID || -v Y ]]",
        "[[ a == a || -v Y ]]"})
    if (shell_dep_graph_parse(script.data(), script.size(), "/workspace",
                              &limits, &graph) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid)
      return fail("correlated compound read reachability", script);
  return true;
}

// Direct argument expansion occurs before test interprets its operands.
// This lower-bound read inventory remains provable even if the expanded
// builtin grammar (including potential presence predicates) is uncertain.
bool test_argument_read_mutations(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(4096, limits))
    return false;
  shell_dep_graph_t graph;
  for (const std::string source :
       {"test -n \"$MODE\"", "test \"$MODE\" = build", "[ -z \"$MODE\" ]",
        "test \"$MODE\" = \"$REGION\"", "command test -n \"$MODE\"",
        "test -n \"${MODE:-a}\"", "test \"$MODE\" = a -a -n yes",
        "test \"$MODE\" = a -a -v REGION", "test \"$MODE\" = \"$MODE\"",
        "test -n \"${MODE//a/b}\"", "test -n \"${MODE##*[ab]?}\"",
        "[[ -n \"$MODE\" && -n \"$REGION\" ]]",
        "[[ \"$MODE\" = production || -v REGION ]]",
        "[[ -v MODE && -n \"$REGION\" ]]",
        "[[ \"$MODE\" = \"$REGION\" && a == a ]]",
        "[[ -e \"$MODE\" && -v REGION ]]"}) {
    if (shell_dep_graph_parse(source.data(), source.size(), "/workspace",
                              &limits, &graph) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid)
      return fail("argument read fixture", source);
    uint32_t removed = UINT32_MAX;
    for (uint32_t e = 0; e < graph.edge_count; ++e) {
      if (graph.edges[e].flags != SHELL_DEP_EDGE_FLAG_ENV_READ)
        continue;
      removed = graph.edges[e].from;
      memmove(graph.edges + e, graph.edges + e + 1,
              (--graph.edge_count - e) * sizeof(graph.edges[0]));
      break;
    }
    if (removed == UINT32_MAX)
      return fail("argument read missing fixture", source);
    memmove(graph.nodes + removed, graph.nodes + removed + 1,
            (--graph.node_count - removed) * sizeof(graph.nodes[0]));
    for (uint32_t e = 0; e < graph.edge_count; ++e) {
      if (graph.edges[e].from > removed)
        --graph.edges[e].from;
      if (graph.edges[e].to > removed)
        --graph.edges[e].to;
    }
    if (shell_dep_graph_validate(&graph).valid)
      return fail("missing argument parameter read", source);
  }
  return true;
}

// Exact and abstract entry facts can resolve recursive data operands without
// changing the grammar. Unknown data still takes source-only fallback.
bool dynamic_entry_guards(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(4096, limits))
    return false;
  shell_dep_graph_t graph;
  shell_analysis_ir_t ir;
  struct fixture {
    const char *guard, *value, *selected;
    shell_dep_scalar_fact_kind_t kind;
    std::vector<std::string> argv;
    std::vector<std::pair<size_t, std::string>> reads;
  };
  const fixture cases[] = {
      {"test \"$MODE\" = build -a -v REGION",
       "build",
       "p/yes",
       SHELL_DEP_SCALAR_EXACT,
       {"test", "build", "=", "build", "-a", "-v", "REGION"},
       {{0, "MODE"}, {0, "REGION"}}},
      {"test \"$MODE\" = build -a -v REGION",
       "dev",
       "p/no",
       SHELL_DEP_SCALAR_EXACT,
       {"test", "dev", "=", "build", "-a", "-v", "REGION"},
       {{0, "MODE"}, {0, "REGION"}}},
      {"[ '(' \"${MODE: -2}\" = ld ')' ]",
       "build",
       "p/yes",
       SHELL_DEP_SCALAR_EXACT,
       {"[", "(", "ld", "=", "ld", ")", "]"},
       {{0, "MODE"}}},
      {"test -z \"${MODE:17:0}\" -a -v REGION",
       nullptr,
       "p/yes",
       SHELL_DEP_SCALAR_PRESENT,
       {"test", "-z", "", "-a", "-v", "REGION"},
       {{0, "MODE"}, {0, "REGION"}}},
      {"test -n \"${MODE:+configured}\" -a -v REGION",
       nullptr,
       "p/yes",
       SHELL_DEP_SCALAR_NONEMPTY,
       {"test", "-n", "configured", "-a", "-v", "REGION"},
       {{0, "MODE"}, {0, "REGION"}}},
      {"test -n \"${MODE:-build}\" -a -v REGION",
       nullptr,
       "p/yes",
       SHELL_DEP_SCALAR_NULLISH,
       {"test", "-n", "build", "-a", "-v", "REGION"},
       {{0, "MODE"}, {0, "REGION"}}},
      {"test \"${MODE:0:-1}\" = buil",
       "build",
       "p/yes",
       SHELL_DEP_SCALAR_EXACT,
       {"test", "buil", "=", "buil"},
       {{0, "MODE"}}},
  };
  for (const auto &f : cases) {
    const std::string source =
        std::string("if ") + f.guard + "; then cat p/yes; else cat p/no; fi";
    shell_dep_entry_scalar_t facts[] = {
        {"MODE",
         f.value,
         4,
         static_cast<uint32_t>(f.value ? strlen(f.value) : 0),
         f.kind,
         0,
         {}},
        {"REGION", nullptr, 6, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}}};
    size_t stages;
    projection actual;
    const std::vector<std::vector<std::string>> expected = {
        f.argv, {"cat", f.selected}};
    if (shell_dep_graph_parse_entry_ir(source.data(), source.size(),
                                       "/workspace", &limits, facts, 2, &graph,
                                       &ir) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid ||
        !inspect_ir(source.data(), source.size(), graph, ir, stages) ||
        stages != 2 || !project(graph, &ir, actual) ||
        actual.argv != expected || actual.reads != f.reads)
      return fail("dynamic recursive entry predicate", source);
    sequences derived, standalone;
    if (from_ir(source.data(), source.size(), ir, nullptr, derived) !=
            SHELL_PROCESS_OK ||
        shell_build_anomaly_netseqs_with_entry_scalars(
            source.data(), source.size(), nullptr, facts, 2, &standalone.raw,
            &standalone.typed, &standalone.count) != SHELL_PROCESS_OK ||
        !derived.same(standalone) || !derived.matches_argv(expected))
      return fail("dynamic entry predicate anomaly agreement", source);
  }
  for (const std::string guard :
       {"test -n \"${MODE:1}\"", "test -n \"${MODE: -2:1}\"",
        "test -n \"${MODE:0:-1}\"", "test \"${MODE: +1:+2}\" = b"}) {
    const std::string source =
        "if " + guard + "; then cat p/yes; else cat p/no; fi";
    shell_dep_entry_analysis_t analysis = SHELL_DEP_ENTRY_NONE;
    if (shell_dep_graph_parse_entry_or_source(
            source.data(), source.size(), "/workspace", &limits, nullptr, 0,
            &graph, &analysis) != SHELL_DEP_OK ||
        analysis != SHELL_DEP_ENTRY_SOURCE_ONLY ||
        !shell_dep_graph_validate(&graph).valid || graph.entry_scalars ||
        graph.scalar_assignments)
      return fail("unknown slice guard fallback", source);
    bool yes = false, no = false;
    unsigned reads = 0;
    for (uint32_t n = 0; n < graph.node_count; ++n) {
      const auto &node = graph.nodes[n];
      if (node.execution_ordinal)
        return fail("fallback invented replay", source);
      if (node.type == SHELL_NODE_DOC && node.doc.kind == SHELL_DOC_FILE) {
        yes |= node.doc.path_len == 5 && !memcmp(node.doc.path, "p/yes", 5);
        no |= node.doc.path_len == 4 && !memcmp(node.doc.path, "p/no", 4);
      }
    }
    for (uint32_t e = 0; e < graph.edge_count; ++e)
      if (graph.edges[e].flags == SHELL_DEP_EDGE_FLAG_ENV_READ) {
        const auto &doc = graph.nodes[graph.edges[e].from].doc;
        if (doc.name_len != 4 || memcmp(doc.name, "MODE", 4))
          return fail("fallback slice read identity", source);
        ++reads;
      }
    if (!yes || !no || reads != 1)
      return fail("unknown slice coverage", source);
  }
  // The new recursive slice is not allowed to use resolved data to choose
  // an operator, a delimiter or a presence-query target. Even if the actual
  // expression could be evaluated, it falls outside this grammar proof.
  for (const std::string guard :
       {"test '(' \"$MODE\" ')'", "test \"$MODE\" = a -a yes",
        "test -v \"$MODE\" -a yes", "test yes \"$MODE\" yes -a yes"}) {
    for (const char *v : {"!", ")", "-a", "-v", "="}) {
      const std::string source =
          "if " + guard + "; then cat p/yes; else cat p/no; fi";
      shell_dep_entry_scalar_t fact = {"MODE",
                                       v,
                                       4,
                                       static_cast<uint32_t>(strlen(v)),
                                       SHELL_DEP_SCALAR_EXACT,
                                       0,
                                       {}};
      if (shell_dep_graph_parse_entry_ir(source.data(), source.size(),
                                         "/workspace", &limits, &fact, 1,
                                         &graph, &ir) == SHELL_DEP_OK ||
          graph.node_count || graph.edge_count || graph.entry_scalars ||
          ir.count)
        return fail("operator-like dynamic data admitted", source);
    }
  }
  for (const std::string guard :
       {"test -v \"$MODE\" -a yes", "test yes \"$MODE\" yes -a yes",
        "test -n \"${MODE:1/0}\"", "test -n \"${MODE:08}\"",
        "test -n \"${MODE:2:-4}\""}) {
    const std::string source =
        "if " + guard + "; then cat p/yes; else cat p/no; fi";
    shell_dep_entry_scalar_t fact = {
        "MODE", "build", 4, 5, SHELL_DEP_SCALAR_EXACT, 0, {}};
    if (shell_dep_graph_parse_entry_ir(source.data(), source.size(),
                                       "/workspace", &limits, &fact, 1, &graph,
                                       &ir) == SHELL_DEP_OK ||
        graph.node_count || graph.edge_count || graph.entry_scalars || ir.count)
      return fail("unsafe recursive or slice grammar admitted", source);
  }
  // A genuine graph for a role-free data word must not validate after its
  // retained scalar fact changes the same occurrence into an operator.
  const std::string source =
      "if test '(' \"$MODE\" ')'; then cat p/yes; else cat p/no; fi";
  shell_dep_entry_scalar_t fact = {"MODE", "a", 4, 1, SHELL_DEP_SCALAR_EXACT,
                                   0,      {}};
  if (shell_dep_graph_parse_entry_ir(source.data(), source.size(), "/workspace",
                                     &limits, &fact, 1, &graph,
                                     &ir) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("dynamic grammar mutation fixture", source);
  auto changed = fact;
  changed.value = ")";
  graph.entry_scalars = &changed;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("validator accepted role-changing scalar", source);
  return true;
}

bool replacement_limits(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(4096, limits))
    return false;
  const std::string a64(64, 'a'), a65(65, 'a'), a32(32, 'a');
  auto script = [](const std::string &v, const std::string &word) {
    return "for x in " + quote(v) + "; do cat \"p/" + word + "\"; done";
  };
  if (!expect_status(script(a64, "${x//a/b}"), limits, SHELL_DEP_OK, 1) ||
      !expect_status(script(a65, "${x//a/b}"), limits, SHELL_DEP_EUNMODELED) ||
      !expect_status(script(a32, "${x//a/b}${x//a/c}"), limits, SHELL_DEP_OK,
                     1) ||
      !expect_status(script(a32 + "a", "${x//a/b}${x//a/c}"), limits,
                     SHELL_DEP_EUNMODELED) ||
      !expect_status("for x in a; do cat ${x/a}; done", limits,
                     SHELL_DEP_EPARSE) ||
      !expect_status("for x in a; do cat p/${x/a}; done", limits, SHELL_DEP_OK,
                     1))
    return false;
  // Match inventory is part of the proof, not a cached trusted output.
  const std::string source = "for x in aaba; do cat \"p/${x//a/b}\"; done";
  shell_dep_graph_t graph;
  if (shell_dep_graph_parse(source.data(), source.size(), "/workspace", &limits,
                            &graph) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("replacement mutation fixture", source);
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    auto &node = graph.nodes[i];
    if (node.type == SHELL_NODE_DOC && node.doc.kind == SHELL_DOC_FILE &&
        node.doc.value) {
      node.doc.value = "p/aaaa";
      node.doc.value_len = 6;
      return !shell_dep_graph_validate(&graph).valid ||
             fail("stale replaced path accepted", source);
    }
  }
  return fail("replacement mutation missing document", source);
}

bool partial_predicate_boundaries(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(4096, limits))
    return false;
  const shell_dep_entry_scalar_t facts[] = {
      {"TOKEN", nullptr, 5, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}},
      {"PROJECT", nullptr, 7, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}},
      {"UNKNOWN_VALUE", nullptr, 13, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}},
      {"NULLISH", nullptr, 7, 0, SHELL_DEP_SCALAR_NULLISH, 0, {}},
      {"ABSENT", nullptr, 6, 0, SHELL_DEP_SCALAR_EXACT, 0, {}}};
  shell_dep_graph_t graph;
  shell_analysis_ir_t ir;
  auto empty = [&]() {
    return !graph.node_count && !graph.edge_count && !graph.cwd_buf.len &&
           !graph.entry_scalars && !graph.entry_scalar_count &&
           !graph.scalar_assignments && !graph.scalar_assignment_count &&
           !(graph.status & SHELL_DEP_STATUS_ABSTRACT_ARGV) && !ir.count &&
           !ir.source_features && !ir.has_abstract_arguments;
  };
  auto reject = [&](const std::string &source, const shell_dep_limits_t &caps,
                    bool work = false) {
    memset(&graph, 0xa5, sizeof(graph));
    memset(&ir, 0xa5, sizeof(ir));
    if (work) {
      shell_source_operation_begin(source.data(), source.size());
      shell_source_work_limit(0);
    }
    auto status = shell_dep_graph_parse_abstract_entry_ir(
        source.data(), source.size(), "/workspace", &caps, facts, 5, &graph,
        &ir);
    if (work)
      shell_source_operation_end();
    return (status != SHELL_DEP_OK && empty() &&
            (!work || status == SHELL_DEP_ETRUNC)) ||
           fail("unsafe partial replay or publication", source);
  };
  auto branch = [](const std::string &guard) {
    return "if " + guard + "; then cat p/yes; else cat p/no; fi";
  };
  // In the first expression TOKEN may be '=', '-eq', '-nt', etc. Bash
  // interprets the second word as a binary operator in the general grammar.
  for (const char *guard :
       {"test -n \"$TOKEN\" -a -v PROJECT", "test '(' \"$TOKEN\" ')'",
        "test -n \"$UNKNOWN_VALUE\"", "test -n \"$NULLISH\"",
        "test -n \"$ABSENT\"", "test -n \"$MISSING\"", "test -n $TOKEN",
        "test -e \"$TOKEN\"", "test -t \"$TOKEN\"", "test \"$TOKEN\" -eq 1",
        "test -v \"$TOKEN\"", "test x \"$TOKEN\" y", "test \"$TOKEN\" = x",
        "test -n \"$TOKEN\"; true", "test -n \"$TOKEN\" | cat"})
    if (!reject(branch(guard), limits))
      return false;
  const std::string late = "if test -n \"$TOKEN\"; then cat \"$TOKEN\"; fi";
  if (!reject(late, limits) || !reject("test -n \"$TOKEN\"", limits) ||
      !reject("cat \"$TOKEN\"", limits))
    return false;
  const std::string source =
      "for file in a b; do " + branch("test -n \"$TOKEN\"") + "; done";
  auto caps = limits;
  caps.max_nodes = 1;
  if (!reject(source, caps))
    return false;
  caps = limits;
  caps.max_edges = 1;
  if (!reject(source, caps))
    return false;
  caps = limits;
  caps.max_tokens_per_cmd = 1;
  if (!reject(source, caps))
    return false;
  caps = limits;
  size_t required;
  if (!shell_dep_workspace_size(&caps, &required))
    return false;
  caps.workspace_size = required - 1;
  if (!reject(source, caps) || !reject(source, limits, true))
    return false;

  auto parse = [&](const std::string &script,
                   const shell_dep_entry_scalar_t *entry, size_t count) {
    return shell_dep_graph_parse_abstract_entry_ir(
               script.data(), script.size(), "/workspace", &limits, entry,
               count, &graph, &ir) == SHELL_DEP_OK &&
           shell_dep_graph_validate(&graph).valid;
  };
  if (!parse(source, facts, 5))
    return fail("abstract mutation fixture", source);
  uint32_t first = UINT32_MAX;
  for (uint32_t n = 0; n < graph.node_count; ++n)
    if (graph.nodes[n].type == SHELL_NODE_CMD &&
        graph.nodes[n].cmd.abstract_nonempty_args) {
      first = n;
      break;
    }
  if (first == UINT32_MAX)
    return fail("missing abstract fixture", source);
  auto &cmd = graph.nodes[first].cmd;
  const auto original = cmd;
  cmd.abstract_predicate_truth = SHELL_CONDITIONAL_FALSE;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("forged predicate outcome accepted", source);
  cmd = original;
  cmd.abstract_nonempty_args |= 1;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("abstract command name accepted", source);
  cmd = original;
  cmd.abstract_present_args = cmd.abstract_nonempty_args;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("overlapping masks accepted", source);
  cmd = original;
  cmd.abstract_present_args = cmd.abstract_nonempty_args;
  cmd.abstract_nonempty_args = 0;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("weakened abstract kind accepted", source);
  cmd = original;
  cmd.abstract_nonempty_args = 0;
  cmd.abstract_predicate_truth = SHELL_CONDITIONAL_UNKNOWN;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("removed partial operand accepted", source);
  cmd = original;
  graph.status &= ~SHELL_DEP_STATUS_ABSTRACT_ARGV;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("missing graph precision flag accepted", source);
  graph.status |= SHELL_DEP_STATUS_ABSTRACT_ARGV;
  shell_dep_entry_scalar_t changed[5];
  memcpy(changed, facts, sizeof(changed));
  changed[0].kind = SHELL_DEP_SCALAR_PRESENT;
  graph.entry_scalars = changed;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("weakened entry fact accepted", source);
  changed[0] = {"TOKEN", "private", 5, 7, SHELL_DEP_SCALAR_EXACT, 0, {}};
  if (shell_dep_graph_validate(&graph).valid)
    return fail("stale abstract kind accepted after refinement", source);
  graph.entry_scalars = facts;
  bool removed = false;
  for (uint32_t e = 0; e < graph.edge_count; ++e) {
    const auto &edge = graph.edges[e];
    if (edge.to == first && edge.type == SHELL_EDGE_ENV &&
        edge.flags == SHELL_DEP_EDGE_FLAG_ENV_READ) {
      auto saved = edge;
      graph.edges[e] = graph.edges[--graph.edge_count];
      if (shell_dep_graph_validate(&graph).valid)
        return fail("missing abstract scalar read accepted", source);
      graph.edges[graph.edge_count++] = graph.edges[e];
      graph.edges[e] = saved;
      removed = true;
      break;
    }
  }
  if (!removed || !shell_dep_graph_validate(&graph).valid)
    return fail("abstract read fixture", source);

  const std::string rebound =
      "if test -n \"$TOKEN\"; then cat p/first; fi; "
      "for TOKEN in ''; do if test -z \"$TOKEN\"; then cat p/empty; fi; done";
  if (!parse(rebound, facts, 5) || ir.count != 4 ||
      !ir.has_abstract_arguments ||
      ir.segments[0].predicate_truth != SHELL_CONDITIONAL_TRUE ||
      ir.segments[2].predicate_truth != SHELL_CONDITIONAL_UNKNOWN)
    return fail("partial fact survives rebinding", rebound);
  std::vector<std::string> paths;
  if (!predicate_paths(graph, paths) ||
      paths !=
          std::vector<std::string>{"/workspace/p/empty", "/workspace/p/first"})
    return fail("rebound dependency paths", rebound);

  shell_dep_entry_analysis_t analysis = SHELL_DEP_ENTRY_NONE;
  const std::string simple = branch("test -n \"$TOKEN\"");
  auto fallback = [&](const shell_dep_entry_scalar_t *entry, size_t count,
                      shell_dep_entry_analysis_t expected,
                      const std::vector<std::string> &wanted) {
    paths.clear();
    if (shell_dep_graph_parse_abstract_entry_or_source(
            simple.data(), simple.size(), "/workspace", &limits, entry, count,
            &graph, &analysis) != SHELL_DEP_OK ||
        analysis != expected || !shell_dep_graph_validate(&graph).valid ||
        !predicate_paths(graph, paths) || paths != wanted)
      return fail("abstract/exact/source classification", simple);
    if (expected == SHELL_DEP_ENTRY_SOURCE_ONLY) {
      if (graph.entry_scalars || graph.scalar_assignments ||
          graph.status != SHELL_DEP_STATUS_OK)
        return fail("fallback retained speculative facts", simple);
      for (uint32_t n = 0; n < graph.node_count; ++n)
        if (graph.nodes[n].execution_ordinal)
          return fail("fallback invented replay", simple);
    }
    return true;
  };
  const shell_dep_entry_scalar_t exact = {
      "TOKEN", "private", 5, 7, SHELL_DEP_SCALAR_EXACT, 0, {}};
  if (!fallback(facts, 5, SHELL_DEP_ENTRY_ABSTRACT, {"/workspace/p/yes"}) ||
      !fallback(&exact, 1, SHELL_DEP_ENTRY_EXACT, {"/workspace/p/yes"}) ||
      !fallback(nullptr, 0, SHELL_DEP_ENTRY_SOURCE_ONLY,
                {"/workspace/p/no", "/workspace/p/yes"}))
    return false;
  shell_dep_entry_scalar_t invalid = facts[0];
  invalid.value = "invalid";
  if (shell_dep_graph_parse_abstract_entry_or_source(
          simple.data(), simple.size(), "/workspace", &limits, &invalid, 1,
          &graph, &analysis) != SHELL_DEP_EINPUT ||
      analysis != SHELL_DEP_ENTRY_NONE || graph.node_count)
    return fail("invalid abstract facts triggered fallback", simple);
  caps = limits;
  caps.max_nodes = 1;
  if (shell_dep_graph_parse_abstract_entry_or_source(
          simple.data(), simple.size(), "/workspace", &caps, facts, 5, &graph,
          &analysis) == SHELL_DEP_OK ||
      analysis != SHELL_DEP_ENTRY_NONE || graph.node_count)
    return fail("resource exhaustion triggered fallback", simple);
  sequences seq;
  seq.count = 42;
  return (shell_build_anomaly_netseqs_with_entry_scalars(
              simple.data(), simple.size(), nullptr, facts, 5, &seq.raw,
              &seq.typed, &seq.count) != SHELL_PROCESS_OK &&
          seq.empty()) ||
         fail("exact anomaly API published partial signature", simple);
}

bool partial_predicate_partitions() {
  constexpr size_t capacity = SHELL_DEP_ENTRY_PAIR_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t limits[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(4096, limits[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  shell_dep_entry_partition_key_t keys[2] = {{"TOKEN", 5}, {"PROJECT", 7}};
  const std::string source =
      "for file in a b; do if test -v TOKEN; then "
      "if test -v PROJECT -a -n \"$TOKEN\"; then cat \"authenticated/$file\"; "
      "else cat \"anonymous/$file\"; fi; else cat \"absent/$file\"; fi; done";
  size_t count = 42;
  auto empty = [&]() {
    for (const auto &item : cases) {
      const auto &g = item.graph;
      if (g.node_count || g.edge_count || g.entry_scalars ||
          g.scalar_assignments || g.cwd_buf.len ||
          (g.status & SHELL_DEP_STATUS_ABSTRACT_ARGV))
        return false;
    }
    return true;
  };
  auto pair = [&](const std::string &script, const shell_dep_limits_t *caps,
                  const shell_dep_entry_scalar_t *facts, size_t fact_count) {
    memset(cases.data(), 0xa5, cases.size() * sizeof(cases[0]));
    count = 42;
    return shell_dep_graph_parse_abstract_entry_partition_pair(
        script.data(), script.size(), "/workspace", caps, facts, fact_count,
        keys, cases.data(), &count);
  };
  auto check = [&](const shell_dep_graph_t &g, unsigned a, unsigned b) {
    const bool partial = a == 2;
    std::string branch = !a            ? "absent"
                         : a == 2 && b ? "authenticated"
                                       : "anonymous";
    std::vector<std::string> paths;
    return shell_dep_graph_validate(&g).valid &&
           g.status == (partial ? SHELL_DEP_STATUS_ABSTRACT_ARGV
                                : SHELL_DEP_STATUS_OK) &&
           predicate_paths(g, paths) &&
           paths == std::vector<std::string>{"/workspace/" + branch + "/a",
                                             "/workspace/" + branch + "/b"};
  };
  if (pair(source, limits, nullptr, 0) != SHELL_DEP_OK || count != capacity)
    return fail("partial pair did not cover all alternatives", source);
  for (size_t n = 0; n < count; ++n) {
    const auto &item = cases[n];
    auto category = [](const shell_dep_entry_scalar_t &f) -> unsigned {
      return f.kind == SHELL_DEP_SCALAR_NONEMPTY ? 2
             : !f.value                          ? 0
             : f.value_len                       ? 2
                                                 : 1;
    };
    if (item.graph.entry_scalars != item.facts ||
        item.graph.entry_scalar_count != 2 ||
        category(item.facts[0]) != n / 3 || category(item.facts[1]) != n % 3 ||
        !check(item.graph, n / 3, n % 3))
      return fail("partial pair mixed traces", source);
  }
  const shell_dep_entry_scalar_t project = {
      "PROJECT", nullptr, 7, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  if (pair(source, limits, &project, 1) != SHELL_DEP_OK || count != 6)
    return fail("partial pair refinement product", source);
  for (size_t n = 0; n < count; ++n)
    if (!check(cases[n].graph, n / 2, n % 2 + 1))
      return fail("partial reduced pair", source);
  // Single-axis API uses the same proof with a fixed fact on the other axis.
  if (shell_dep_graph_parse_abstract_entry_partition(
          source.data(), source.size(), "/workspace", limits, &project, 1,
          "TOKEN", 5, cases.data(), &count) != SHELL_DEP_OK ||
      count != 3)
    return fail("partial single partition", source);
  for (size_t n = 0; n < count; ++n)
    if (!check(cases[n].graph, n, 1))
      return fail("partial single trace", source);
  if (shell_dep_graph_parse_entry_partition_pair(
          source.data(), source.size(), "/workspace", limits, nullptr, 0, keys,
          cases.data(), &count) == SHELL_DEP_OK ||
      count || !empty())
    return fail("old partition API accepted abstract alternative", source);
  const std::string late =
      "if test -v TOKEN; then cat \"$TOKEN\"; else cat p/absent; fi";
  if (pair(late, limits, nullptr, 0) == SHELL_DEP_OK || count || !empty())
    return fail("partial pair published incomplete alternatives", late);
  shell_dep_limits_t caps[capacity];
  memcpy(caps, limits, sizeof(caps));
  caps[8].max_nodes = 1;
  if (pair(source, caps, nullptr, 0) != SHELL_DEP_ETRUNC || count || !empty())
    return fail("partial pair late capacity publication", source);
  return true;
}

bool refined_predicate_boundaries(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(4096, limits))
    return false;
  shell_dep_graph_t graph;
  shell_analysis_ir_t ir;
  shell_dep_entry_scalar_t facts[] = {
      {"MODE", "build", 4, 5, SHELL_DEP_SCALAR_EXCLUDES, 0, {}},
      {"OTHER", "build", 5, 5, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 0, {}},
      {"PROJECT", nullptr, 7, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}}};
  auto branch = [](const std::string &guard) {
    return "if " + guard + "; then cat p/yes; else cat p/no; fi";
  };
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *entry, size_t count) {
    return shell_dep_graph_parse_abstract_entry_ir(source.data(), source.size(),
                                                   "/workspace", &limits, entry,
                                                   count, &graph, &ir);
  };
  auto empty = [&]() {
    return !graph.node_count && !graph.edge_count && !graph.cwd_buf.len &&
           !graph.entry_scalars && !graph.scalar_assignments && !ir.count &&
           !ir.has_abstract_arguments &&
           !(graph.status & SHELL_DEP_STATUS_ABSTRACT_ARGV);
  };
  for (const char *guard :
       {"test \"$MODE\" = \"$OTHER\"", "test \"$MODE\" = other",
        "test -n \"$MODE\"", "test -n \"$MODE\" -a -v PROJECT",
        "test -n \"p/$MISSING\"", "test \"p/$MODE\" = p/other",
        "test \"${MODE:-other}\" = \"$MODE\"",
        "test -n \"${MISSING:-x}\" -a -v PROJECT", "test -n \"$OTHER\"; true",
        "cat \"$MODE\"; test -n \"$OTHER\"", "test -n \"${MODE:-$(echo x)}\"",
        "test -n \"${MISSING:=fallback}\"",
        "test -n \"${MISSING:?fallback}\""}) {
    const std::string source = branch(guard);
    if (parse(source, facts, 3) == SHELL_DEP_OK || !empty())
      return fail("unproved refinement published", source);
  }
  if (parse("cat \"$MODE\"", facts, 3) == SHELL_DEP_OK || !empty())
    return fail("exclusion treated as concrete bytes", "cat \"$MODE\"");
  const std::string source = branch("test \"$MODE\" = build");
  if (parse(source, facts, 3) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("exclusion mutation fixture", source);
  std::vector<std::string> paths;
  if (!predicate_paths(graph, paths) ||
      paths != std::vector<std::string>{"/workspace/p/no"})
    return fail("exclusion outcome", source);
  const auto original = facts[0];
  facts[0].value = "other";
  if (shell_dep_graph_validate(&graph).valid)
    return fail("stale exclusion proof accepted", source);
  facts[0] = {"MODE", nullptr, 4, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  if (shell_dep_graph_validate(&graph).valid)
    return fail("weakened exclusion proof accepted", source);
  facts[0] = original;
  if (!shell_dep_graph_validate(&graph).valid)
    return fail("restored exclusion proof rejected", source);
  const std::string rebound = source + "; for MODE in build; do " +
                              branch("test \"$MODE\" = build") + "; done";
  paths.clear();
  if (parse(rebound, facts, 3) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid || ir.count != 4 ||
      ir.segments[0].predicate_truth != SHELL_CONDITIONAL_FALSE ||
      ir.segments[2].predicate_truth != SHELL_CONDITIONAL_UNKNOWN ||
      !predicate_paths(graph, paths) ||
      paths != std::vector<std::string>{"/workspace/p/no", "/workspace/p/yes"})
    return fail("exclusion survives script rebinding", rebound);
  // New facts also participate in old exact, value-independent selectors.
  const std::string selected = "cat p/${OTHER:+configured}/${MODE+present}";
  if (parse(selected, facts, 3) != SHELL_DEP_OK ||
      graph.status != SHELL_DEP_STATUS_OK || ir.has_abstract_arguments ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("exclusion category lost", selected);
  paths.clear();
  if (!predicate_paths(graph, paths) ||
      paths != std::vector<std::string>{"/workspace/p/configured/present"})
    return fail("exclusion selector projection", selected);
  shell_dep_entry_analysis_t analysis;
  auto fallback = [&](const std::string &script,
                      const shell_dep_entry_scalar_t *entry, size_t count,
                      shell_dep_entry_analysis_t expected,
                      std::vector<std::string> wanted) {
    paths.clear();
    return (shell_dep_graph_parse_abstract_entry_or_source(
                script.data(), script.size(), "/workspace", &limits, entry,
                count, &graph, &analysis) == SHELL_DEP_OK &&
            analysis == expected && shell_dep_graph_validate(&graph).valid &&
            predicate_paths(graph, paths) && paths == wanted) ||
           fail("refined fallback classification", script);
  };
  if (!fallback(source, nullptr, 0, SHELL_DEP_ENTRY_SOURCE_ONLY,
                {"/workspace/p/no", "/workspace/p/yes"}) ||
      !fallback(source, facts, 3, SHELL_DEP_ENTRY_ABSTRACT,
                {"/workspace/p/no"}) ||
      !fallback(branch("test -n \"${MISSING:-fallback}\""), nullptr, 0,
                SHELL_DEP_ENTRY_ABSTRACT, {"/workspace/p/yes"}))
    return false;
  // Validate fact shape and reject an empty or missing excluded literal.
  for (auto invalid :
       {shell_dep_entry_scalar_t{
            "MODE", "", 4, 0, SHELL_DEP_SCALAR_EXCLUDES, 0, {}},
        shell_dep_entry_scalar_t{
            "MODE", nullptr, 4, 0, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 0, {}},
        shell_dep_entry_scalar_t{
            "MODE", "a\0b", 4, 3, SHELL_DEP_SCALAR_EXCLUDES, 0, {}}}) {
    if (parse(source, &invalid, 1) != SHELL_DEP_EINPUT || !empty())
      return fail("invalid exclusion fact", source);
  }
  return true;
}

bool equality_partitions() {
  constexpr size_t capacity = SHELL_DEP_ENTRY_EQUALITY_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t limits[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(4096, limits[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  const std::string source = "for file in a b; do if test -v MODE; then "
                             "if test \"$MODE\" = build; then cat "
                             "\"build/$file\"; else cat \"other/$file\"; fi; "
                             "else cat \"absent/$file\"; fi; done";
  const shell_dep_entry_scalar_t keep = {
      "KEEP", "keep", 4, 4, SHELL_DEP_SCALAR_EXACT, 0, {}};
  size_t count = 42;
  auto empty = [&]() {
    for (const auto &item : cases) {
      const auto &g = item.graph;
      if (g.node_count || g.edge_count || g.cwd_buf.len || g.entry_scalars ||
          g.scalar_assignments || (g.status & SHELL_DEP_STATUS_ABSTRACT_ARGV))
        return false;
    }
    return true;
  };
  auto partition = [&](const std::string &script,
                       const shell_dep_limits_t *caps,
                       const shell_dep_entry_scalar_t *entry, size_t n,
                       const char *literal = "build", uint32_t length = 5) {
    memset(cases.data(), 0xa5, cases.size() * sizeof(cases[0]));
    count = 42;
    return shell_dep_graph_parse_abstract_entry_equality_partition(
        script.data(), script.size(), "/workspace", caps, entry, n, "MODE", 4,
        literal, length, cases.data(), &count);
  };
  auto check = [&](size_t i, const char *name, bool abstract) {
    const auto &item = cases[i];
    const auto &g = item.graph;
    std::vector<std::string> paths;
    return g.entry_scalars == item.facts &&
           shell_dep_graph_validate(&g).valid &&
           g.status == (abstract ? SHELL_DEP_STATUS_ABSTRACT_ARGV
                                 : SHELL_DEP_STATUS_OK) &&
           predicate_paths(g, paths) &&
           paths == std::vector<std::string>{
                        std::string("/workspace/") + name + "/a",
                        std::string("/workspace/") + name + "/b"};
  };
  if (partition(source, limits, &keep, 1) != SHELL_DEP_OK || count != 4 ||
      !check(0, "absent", false) || !check(1, "other", false) ||
      !check(2, "build", false) || !check(3, "other", true))
    return fail("equality partition incomplete or mixed alternatives", source);
  for (size_t i = 0; i < count; ++i) {
    const auto &item = cases[i];
    const auto &f = item.facts[1];
    if (item.graph.entry_scalar_count != 2 ||
        std::string(item.facts[0].value, item.facts[0].value_len) != "keep" ||
        std::string(f.name, f.name_len) != "MODE" ||
        (i == 0   ? f.kind != SHELL_DEP_SCALAR_EXACT || f.value
         : i == 1 ? f.kind != SHELL_DEP_SCALAR_EXACT || !f.value || f.value_len
         : i == 2 ? f.kind != SHELL_DEP_SCALAR_EXACT || !f.value ||
                        std::string(f.value, f.value_len) != "build"
                  : f.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES || !f.value ||
                        std::string(f.value, f.value_len) != "build"))
      return fail("equality partition fact inventory", source);
  }
  const shell_dep_entry_scalar_t restrictions[] = {
      {"MODE", nullptr, 4, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}},
      {"MODE", nullptr, 4, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}},
      {"MODE", nullptr, 4, 0, SHELL_DEP_SCALAR_NULLISH, 0, {}},
      {"MODE", "build", 4, 5, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"MODE", "other", 4, 5, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"MODE", "build", 4, 5, SHELL_DEP_SCALAR_EXCLUDES, 0, {}},
      {"MODE", "build", 4, 5, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 0, {}}};
  const size_t counts[] = {3, 2, 2, 1, 1, 2, 1};
  const char *expected[][3] = {{"other", "build", "other"},
                               {"build", "other"},
                               {"absent", "other"},
                               {"build"},
                               {"other"},
                               {"other", "other"},
                               {"other"}};
  for (size_t j = 0; j < sizeof(counts) / sizeof(counts[0]); ++j) {
    if (partition(source, limits, &restrictions[j], 1) != SHELL_DEP_OK ||
        count != counts[j])
      return fail("equality partition ignores existing fact", source);
    for (size_t i = 0; i < count; ++i)
      if (!check(i, expected[j][i],
                 i + 1 == count && (j == 0 || j == 1 || j >= 5)))
        return fail("equality partition refinement path", source);
  }
  // Old category partition must retain the exclusion instead of weakening
  // the nonempty alternative back to unconstrained NONEMPTY.
  if (shell_dep_graph_parse_abstract_entry_partition(
          source.data(), source.size(), "/workspace", limits, &restrictions[5],
          1, "MODE", 4, cases.data(), &count) != SHELL_DEP_OK ||
      count != 2 || !check(0, "other", false) || !check(1, "other", true) ||
      cases[1].facts[0].kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES)
    return fail("category partition dropped exclusion", source);
  if (partition(source, limits, &restrictions[5], 1, "other", 5) !=
          SHELL_DEP_OK ||
      count != 3 || !check(0, "other", false) || !check(1, "other", false) ||
      !check(2, "other", true) ||
      cases[2].facts[0].additional_exclusion_count != 1 ||
      std::string(cases[2].facts[0].additional_exclusions[0].value,
                  cases[2].facts[0].additional_exclusions[0].value_len) !=
          "other")
    return fail("second equality refinement lost exclusion", source);
  if (partition(source, limits, nullptr, 0, "", 0) != SHELL_DEP_EINPUT ||
      count || !empty() ||
      partition(source, limits, nullptr, 0, "a\0b", 3) != SHELL_DEP_EINPUT ||
      count || !empty())
    return fail("invalid partition literal", source);
  const std::string unguarded =
      "if test \"$MODE\" = build; then cat p/yes; else cat p/no; fi";
  if (partition(unguarded, limits, nullptr, 0) == SHELL_DEP_OK || count ||
      !empty())
    return fail("equality partition assumed absence safe under nounset",
                unguarded);
  const std::string late =
      "if test -v MODE; then if test \"$MODE\" = build; then cat p/yes; "
      "else cat \"$MODE\"; fi; else cat p/absent; fi";
  if (partition(late, limits, nullptr, 0) == SHELL_DEP_OK || count || !empty())
    return fail("late equality alternative published partial set", late);
  shell_dep_limits_t caps[capacity];
  memcpy(caps, limits, sizeof(caps));
  caps[3].max_nodes = 1;
  if (partition(source, caps, nullptr, 0) != SHELL_DEP_ETRUNC || count ||
      !empty())
    return fail("equality partition late node exhaustion", source);
  return true;
}

bool finite_value_partitions() {
  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t limits[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(4096, limits[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  const shell_dep_scalar_literal_t literals[] = {
      {"build", 5}, {"test", 4}, {"dev", 3}, {"stage", 5}};
  const std::string source =
      "for file in a b; do "
      "if test \"${MODE:-default}\" = build; then cat \"build/$file\"; "
      "elif test \"${MODE:-default}\" = test; then cat \"test/$file\"; "
      "elif test \"${MODE:-default}\" = dev; then cat \"dev/$file\"; "
      "elif test \"${MODE:-default}\" = stage; then cat \"stage/$file\"; "
      "else cat \"other/$file\"; fi; done";
  size_t count = 42;
  auto empty = [&]() {
    for (const auto &item : cases) {
      const auto &g = item.graph;
      if (g.node_count || g.edge_count || g.cwd_buf.len || g.entry_scalars ||
          g.scalar_assignments || g.entry_scalar_count ||
          g.scalar_assignment_count ||
          (g.status & SHELL_DEP_STATUS_ABSTRACT_ARGV))
        return false;
      for (const auto &f : item.facts)
        if (f.name || f.value || f.additional_exclusion_count)
          return false;
    }
    return true;
  };
  auto partition = [&](const std::string &script,
                       const shell_dep_limits_t *caps,
                       const shell_dep_entry_scalar_t *facts, size_t n,
                       const shell_dep_scalar_literal_t *values, size_t m) {
    memset(cases.data(), 0xa5, cases.size() * sizeof(cases[0]));
    count = 42;
    return shell_dep_graph_parse_abstract_entry_value_partition(
        script.data(), script.size(), "/workspace", caps, facts, n, "MODE", 4,
        values, m, cases.data(), &count);
  };
  auto check = [&](size_t i, const char *branch, bool abstract) {
    const auto &item = cases[i];
    const auto &g = item.graph;
    std::vector<std::string> paths;
    return g.entry_scalars == item.facts &&
           shell_dep_graph_validate(&g).valid &&
           g.status == (abstract ? SHELL_DEP_STATUS_ABSTRACT_ARGV
                                 : SHELL_DEP_STATUS_OK) &&
           predicate_paths(g, paths) &&
           paths == std::vector<std::string>{
                        std::string("/workspace/") + branch + "/a",
                        std::string("/workspace/") + branch + "/b"};
  };
  const shell_dep_entry_scalar_t keep = {
      "KEEP", "secret", 4, 6, SHELL_DEP_SCALAR_EXACT, 0, {}};
  if (partition(source, limits, &keep, 1, literals, 4) != SHELL_DEP_OK ||
      count != capacity)
    return fail("finite partition incomplete", source);
  const char *expected[] = {"other", "other", "build", "test",
                            "dev",   "stage", "other"};
  for (size_t i = 0; i < count; ++i) {
    if (!check(i, expected[i], i == count - 1) ||
        cases[i].graph.entry_scalar_count != 2 ||
        std::string(cases[i].facts[0].value, cases[i].facts[0].value_len) !=
            "secret")
      return fail("finite partition mixed trace or lost fact", source);
  }
  const auto &residual = cases[capacity - 1].facts[1];
  if (residual.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES ||
      residual.additional_exclusion_count != 3 ||
      std::string(residual.value, residual.value_len) != "build")
    return fail("finite residual fact", source);
  for (size_t j = 0; j < residual.additional_exclusion_count; ++j)
    if (std::string(residual.additional_exclusions[j].value,
                    residual.additional_exclusions[j].value_len) !=
        std::string(literals[j + 1].value, literals[j + 1].value_len))
      return fail("finite residual order", source);
  // The old category API must retain every excluded literal in its
  // nonempty alternative, not just the first one.
  shell_dep_entry_scalar_t all_excluded = residual;
  all_excluded.kind = SHELL_DEP_SCALAR_EXCLUDES;
  if (shell_dep_graph_parse_abstract_entry_partition(
          source.data(), source.size(), "/workspace", limits, &all_excluded, 1,
          "MODE", 4, cases.data(), &count) != SHELL_DEP_OK ||
      count != 2 || !check(0, "other", false) || !check(1, "other", true) ||
      cases[1].facts[0].additional_exclusion_count != 3)
    return fail("category partition dropped multiple exclusions", source);
  // Existing exclusion sets narrow the feasible literal alternatives.
  shell_dep_entry_scalar_t excluded = {
      "MODE", "build", 4, 5, SHELL_DEP_SCALAR_EXCLUDES, 1, {{"dev", 3}}};
  if (partition(source, limits, &excluded, 1, literals, 4) != SHELL_DEP_OK ||
      count != 4 || !check(0, "other", false) || !check(1, "test", false) ||
      !check(2, "stage", false) || !check(3, "other", true) ||
      cases[3].facts[0].additional_exclusion_count != 3)
    return fail("finite partition ignores existing exclusions", source);
  shell_dep_entry_scalar_t exact = {"MODE", "dev", 4, 3, SHELL_DEP_SCALAR_EXACT,
                                    0,      {}};
  if (partition(source, limits, &exact, 1, literals, 4) != SHELL_DEP_OK ||
      count != 1 || !check(0, "dev", false))
    return fail("finite partition widened exact fact", source);
  // A residual outside the bounded domain cannot be silently widened.
  const shell_dep_entry_scalar_t extra = {
      "MODE", "legacy", 4, 6, SHELL_DEP_SCALAR_EXCLUDES, 0, {}};
  if (partition(source, limits, &extra, 1, literals, 4) !=
          SHELL_DEP_EUNMODELED ||
      count || !empty())
    return fail("finite partition exclusion limit", source);
  const shell_dep_scalar_literal_t duplicates[] = {{"build", 5}, {"build", 5}};
  const shell_dep_scalar_literal_t invalid[] = {{"a\0b", 3}};
  if (partition(source, limits, nullptr, 0, duplicates, 2) !=
          SHELL_DEP_EINPUT ||
      count || !empty() ||
      partition(source, limits, nullptr, 0, invalid, 1) != SHELL_DEP_EINPUT ||
      count || !empty() ||
      partition(source, limits, nullptr, 0, literals, 0) != SHELL_DEP_EINPUT ||
      count || !empty())
    return fail("invalid finite literals", source);
  shell_source_operation_begin(source.data(), source.size());
  shell_source_work_limit(0);
  auto limited = partition(source, limits, nullptr, 0, literals, 4);
  shell_source_operation_end();
  if (limited != SHELL_DEP_ETRUNC || count || !empty())
    return fail("finite partition work exhaustion", source);
  shell_dep_limits_t caps[capacity];
  memcpy(caps, limits, sizeof(caps));
  caps[capacity - 1].max_nodes = 1;
  if (partition(source, caps, nullptr, 0, literals, 4) != SHELL_DEP_ETRUNC ||
      count || !empty())
    return fail("finite partition late resource failure", source);
  const std::string late = "if test \"${MODE:-default}\" = build; then cat "
                           "p/yes; else cat \"${MODE:-default}\"; fi";
  if (partition(late, limits, nullptr, 0, literals, 4) == SHELL_DEP_OK ||
      count || !empty())
    return fail("finite partition late semantic failure", late);
  // The retained fact list is part of the proof, not a set of invented argv.
  arena workspace;
  shell_dep_limits_t single;
  const std::string proof = "if test \"${MODE:-fallback}\" != test; then cat "
                            "p/yes; else cat p/no; fi";
  if (!workspace.limits(4096, single))
    return false;
  shell_dep_graph_t graph;
  shell_dep_entry_scalar_t fact = {
      "MODE", "build", 4, 5, SHELL_DEP_SCALAR_EXCLUDES, 1, {{"test", 4}}};
  auto parse = [&](const std::string &script,
                   const shell_dep_entry_scalar_t *entry) {
    return shell_dep_graph_parse_with_abstract_predicates(
        script.data(), script.size(), "/workspace", &single, entry,
        entry ? 1 : 0, &graph);
  };
  if (parse(proof, &fact) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("multiple exclusion proof", proof);
  fact.additional_exclusions[0] = {"other", 5};
  if (shell_dep_graph_validate(&graph).valid)
    return fail("forged exclusion accepted", proof);
  fact.additional_exclusions[0] = {"test", 4};
  if (shell_dep_graph_parse_with_entry_scalars(proof.data(), proof.size(),
                                               "/workspace", &single, &fact, 1,
                                               &graph) == SHELL_DEP_OK ||
      graph.node_count || graph.edge_count || graph.entry_scalars)
    return fail("exact entry API admitted finite abstract proof", proof);
  const std::string assignment =
      "for MODE in test; do if test \"$MODE\" = test; then cat p/yes; fi; done";
  std::vector<std::string> paths;
  if (parse(assignment, &fact) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid ||
      graph.status != SHELL_DEP_STATUS_OK || !predicate_paths(graph, paths) ||
      paths != std::vector<std::string>{"/workspace/p/yes"})
    return fail("exclusion survived assignment", assignment);
  for (auto bad :
       {shell_dep_entry_scalar_t{"MODE",
                                 "build",
                                 4,
                                 5,
                                 SHELL_DEP_SCALAR_EXCLUDES,
                                 1,
                                 {{"build", 5}}},
        shell_dep_entry_scalar_t{
            "MODE", "build", 4, 5, SHELL_DEP_SCALAR_EXCLUDES, 1, {{"a\0b", 3}}},
        shell_dep_entry_scalar_t{
            "MODE", "build", 4, 5, SHELL_DEP_SCALAR_EXCLUDES, 4, {}},
        shell_dep_entry_scalar_t{
            "MODE", "build", 4, 5, SHELL_DEP_SCALAR_EXACT, 1, {{"test", 4}}}}) {
    if (parse(proof, &bad) != SHELL_DEP_EINPUT || graph.node_count ||
        graph.edge_count || graph.entry_scalars)
      return fail("invalid additional exclusion", proof);
  }
  const char *uncertain[] = {"test \"${MODE:-test}\" != test",
                             "test \"${UNKNOWN:+enabled}\" = enabled",
                             "test \"${UNKNOWN+enabled}\" != ''",
                             "test \"p/$MODE\" = p/other",
                             "test \"p/$MODE\" = \"p/$UNKNOWN\""};
  for (const char *guard : uncertain) {
    std::string script =
        std::string("if ") + guard + "; then cat p/yes; else cat p/no; fi";
    if (parse(script, &fact) == SHELL_DEP_OK || graph.node_count ||
        graph.edge_count || graph.entry_scalars)
      return fail("uncertain finite predicate admitted", script);
  }
  // Unknown ENV remains unknown. The source-only path must retain both
  // possible literal paths for a genuinely undecidable finite selector.
  const std::string fallback = "if test \"${UNKNOWN:+enabled}\" = enabled; "
                               "then cat p/yes; else cat p/no; fi";
  shell_dep_entry_analysis_t analysis;
  paths.clear();
  if (shell_dep_graph_parse_abstract_entry_or_source(
          fallback.data(), fallback.size(), "/workspace", &single, nullptr, 0,
          &graph, &analysis) != SHELL_DEP_OK ||
      analysis != SHELL_DEP_ENTRY_SOURCE_ONLY ||
      !shell_dep_graph_validate(&graph).valid ||
      !predicate_paths(graph, paths) ||
      paths != std::vector<std::string>{"/workspace/p/no", "/workspace/p/yes"})
    return fail("finite selector unknown fallback", fallback);
  return true;
}

bool automatic_value_partitions() {
  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t limits[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(4096, limits[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  size_t count;
  auto empty = [&]() {
    for (const auto &item : cases) {
      const auto &g = item.graph;
      if (g.node_count || g.edge_count || g.cwd_buf.len || g.entry_scalars ||
          g.scalar_assignments || g.entry_scalar_count ||
          g.scalar_assignment_count ||
          (g.status & SHELL_DEP_STATUS_ABSTRACT_ARGV))
        return false;
      for (const auto &f : item.facts)
        if (f.name || f.value || f.additional_exclusion_count)
          return false;
    }
    return true;
  };
  auto partition = [&](const std::string &source,
                       const shell_dep_entry_scalar_t *facts, size_t n,
                       const shell_dep_limits_t *caps = nullptr,
                       const char *name = "MODE") {
    memset(cases.data(), 0xa5, cases.size() * sizeof(cases[0]));
    count = 42;
    return shell_dep_graph_parse_abstract_entry_auto_partition(
        source.data(), source.size(), "/workspace", caps ? caps : limits, facts,
        n, name, static_cast<uint32_t>(strlen(name)), cases.data(), &count);
  };
  auto paths_are = [&](size_t i, const std::vector<std::string> &expected) {
    const auto &item = cases[i];
    const auto &g = item.graph;
    std::vector<std::string> paths;
    return g.entry_scalars == item.facts &&
           shell_dep_graph_validate(&g).valid && predicate_paths(g, paths) &&
           paths == expected;
  };
  auto literal_is = [&](const shell_dep_scalar_literal_t &literal,
                        const std::string &source, const char *value) {
    // All newly discovered fact bytes must borrow immutable SOURCE, not
    // grammar scratch or another alternative's workspace.
    uintptr_t begin = reinterpret_cast<uintptr_t>(source.data());
    uintptr_t at = reinterpret_cast<uintptr_t>(literal.value);
    return at >= begin && at <= begin + source.size() &&
           literal.value_len <= begin + source.size() - at &&
           std::string(literal.value, literal.value_len) == value;
  };
  // Four distinct values, including inverse affixes, a reversed comparison,
  // sequential guard, brackets, recursive guard, and a duplicate literal.
  const std::string source =
      "for file in a b; do "
      "if :; test \"${MODE:-default}\" = build; then cat \"build/$file\"; "
      "elif [ 'p/test/s' = \"p/${MODE-default}/s\" ]; then cat \"test/$file\"; "
      "elif test -v KEEP -a dev = \"${MODE:-default}\"; then cat "
      "\"dev/$file\"; "
      "elif ! test \"${MODE:-default}\" != 'stage'; then cat \"stage/$file\"; "
      "elif test \"${MODE:-default}\" = 'build'; then cat never; "
      "else cat \"other/$file\"; fi; done";
  const shell_dep_entry_scalar_t keep = {
      "KEEP", nullptr, 4, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  if (partition(source, &keep, 1) != SHELL_DEP_OK || count != capacity)
    return fail("automatic partition incomplete", source);
  const char *expected[] = {"other", "other", "build", "test",
                            "dev",   "stage", "other"};
  for (size_t i = 0; i < count; ++i) {
    std::string prefix = std::string("/workspace/") + expected[i];
    if (!paths_are(i, {prefix + "/a", prefix + "/b"}) ||
        cases[i].graph.entry_scalar_count != 2 ||
        cases[i].facts[0].kind != SHELL_DEP_SCALAR_PRESENT)
      return fail("automatic partition reached dependencies", source);
    if (i >= 2 && i <= 5 &&
        !literal_is({cases[i].facts[1].value, cases[i].facts[1].value_len},
                    source, expected[i]))
      return fail("automatic partition did not retain source literal", source);
  }
  const auto &residual = cases[capacity - 1].facts[1];
  if (residual.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES ||
      residual.additional_exclusion_count != 3 ||
      !(cases[capacity - 1].graph.status & SHELL_DEP_STATUS_ABSTRACT_ARGV) ||
      !literal_is({residual.value, residual.value_len}, source, "build"))
    return fail("automatic partition residual domain", source);
  for (size_t i = 0; i < 3; ++i)
    if (!literal_is(residual.additional_exclusions[i], source, expected[i + 3]))
      return fail("automatic partition residual exclusions", source);
  // Existing exclusions reduce the inferred domain. An unrelated fact is
  // preserved, and an exact/nullish fact needs no new literal subdivisions.
  shell_dep_entry_scalar_t supplied[] = {
      keep,
      {"MODE", "build", 4, 5, SHELL_DEP_SCALAR_EXCLUDES, 1, {{"dev", 3}}}};
  if (partition(source, supplied, 2) != SHELL_DEP_OK || count != 4 ||
      !paths_are(0, {"/workspace/other/a", "/workspace/other/b"}) ||
      !paths_are(1, {"/workspace/test/a", "/workspace/test/b"}) ||
      !paths_are(2, {"/workspace/stage/a", "/workspace/stage/b"}) ||
      !paths_are(3, {"/workspace/other/a", "/workspace/other/b"}) ||
      cases[3].facts[1].additional_exclusion_count != 3)
    return fail("automatic partition existing constraints", source);
  supplied[1] = {"MODE", "dev", 4, 3, SHELL_DEP_SCALAR_EXACT, 0, {}};
  if (partition(source, supplied, 2) != SHELL_DEP_OK || count != 1 ||
      !paths_are(0, {"/workspace/dev/a", "/workspace/dev/b"}))
    return fail("auto exact fact", source);
  supplied[1] = {"MODE", nullptr, 4, 0, SHELL_DEP_SCALAR_NULLISH, 0, {}};
  if (partition(source, supplied, 2) != SHELL_DEP_OK || count != 2 ||
      !paths_are(0, {"/workspace/other/a", "/workspace/other/b"}) ||
      !paths_are(1, {"/workspace/other/a", "/workspace/other/b"}))
    return fail("auto nullish fact", source);
  // An empty comparison needs only the base category split. Literal-looking
  // data in echo arguments is not a guard or a discovered equality.
  const std::string category =
      "echo 'test \"$MODE\" = unused'; if test -z \"${MODE-default}\"; then "
      "cat p/empty; else cat p/other; fi";
  if (partition(category, nullptr, 0) != SHELL_DEP_OK || count != 3 ||
      cases[2].facts[0].kind != SHELL_DEP_SCALAR_NONEMPTY)
    return fail("automatic category fallback", category);
  const std::string quoted = "if test \"${MODE:-default}\" = 'build env'; then "
                             "cat p/build; else cat p/other; fi";
  if (partition(quoted, nullptr, 0) != SHELL_DEP_OK || count != 4 ||
      !literal_is({cases[2].facts[0].value, cases[2].facts[0].value_len},
                  quoted, "build env") ||
      !paths_are(2, {"/workspace/p/build"}) ||
      !paths_are(3, {"/workspace/p/other"}))
    return fail("automatic quoted comparison literal", quoted);
  const std::string guarded_loop =
      "while test \"${MODE:-default}\" = build; do cat p/build; break; done; "
      "until test \"${MODE:-default}\" != stage; do cat p/stage; break; done";
  if (partition(guarded_loop, nullptr, 0) != SHELL_DEP_OK || count != 5 ||
      !paths_are(2, {"/workspace/p/build"}) ||
      !paths_are(3, {"/workspace/p/stage"}))
    return fail("automatic while/until discovery", guarded_loop);
  // No accidental literal extraction from ordinary argv. Malformed source,
  // unrepresentable residuals and unknown expansions all fail transactionally.
  std::string too_many;
  for (int i = 0; i < 5; ++i)
    too_many += "if test \"${MODE:-default}\" = v" + std::to_string(i) +
                "; then :; fi; ";
  if (partition(too_many, nullptr, 0) != SHELL_DEP_EUNMODELED || count ||
      !empty())
    return fail("auto partition overflow", too_many);
  const std::string late = "if test \"${MODE:-default}\" = build; then cat "
                           "p/yes; else cat \"${MODE:-default}\"; fi";
  if (partition(late, nullptr, 0) == SHELL_DEP_OK || count || !empty())
    return fail("auto partial publication", late);
  const std::string no_nounset_proof =
      "if test \"$MODE\" = build; then cat p/yes; else cat p/no; fi";
  if (partition(no_nounset_proof, nullptr, 0) == SHELL_DEP_OK || count ||
      !empty())
    return fail("auto assumes absent direct expansion", no_nounset_proof);
  const std::string invalid =
      "if test \"${MODE:-default}\" = build; then cat p/yes";
  if (partition(invalid, nullptr, 0) == SHELL_DEP_OK || count || !empty())
    return fail("auto invalid syntax", invalid);
  if (partition(quoted, nullptr, 0, nullptr, "PATH") != SHELL_DEP_EINPUT ||
      count || !empty())
    return fail("auto special key", quoted);
  shell_dep_limits_t caps[capacity];
  memcpy(caps, limits, sizeof(caps));
  caps[3].max_nodes = 1;
  if (partition(quoted, nullptr, 0, caps) != SHELL_DEP_ETRUNC || count ||
      !empty())
    return fail("auto late capacity failure", quoted);
  shell_source_operation_begin(source.data(), source.size());
  shell_source_work_limit(0);
  auto limited = partition(source, &keep, 1);
  shell_source_operation_end();
  if (limited != SHELL_DEP_ETRUNC || count || !empty())
    return fail("auto shared work budget", source);
  // A finite selector's two possible outcomes must not be independently
  // collapsed, nor may presence be confused with nonemptiness.
  const char *uncertain[] = {"test \"a${X:+b}\" != \"${X:+a}b\"",
                             "test \"a${X:+a}\" = \"${Y:+a}a\"",
                             "test \"a${X+a}\" = \"${X:+a}a\"",
                             "test \"${X:-fallback}\" = \"${X-fallback}\""};
  shell_dep_graph_t graph;
  for (const char *guard : uncertain) {
    const std::string script =
        std::string("if ") + guard + "; then cat p/yes; else cat p/no; fi";
    if (shell_dep_graph_parse_with_abstract_predicates(
            script.data(), script.size(), "/workspace", &limits[0], nullptr, 0,
            &graph) == SHELL_DEP_OK ||
        graph.node_count || graph.edge_count)
      return fail("unsound selector correlation", script);
  }
  return true;
}

bool automatic_pair_partitions() {
  constexpr size_t capacity = SHELL_DEP_ENTRY_AUTO_PAIR_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t limits[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(4096, limits[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  size_t count = 0;
  shell_dep_entry_partition_key_t keys[2] = {{"MODE", 4}, {"REGION", 6}};
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *facts, size_t n,
                   const shell_dep_limits_t *caps = nullptr) {
    memset(cases.data(), 0xa5, cases.size() * sizeof(cases[0]));
    count = 42;
    return shell_dep_graph_parse_abstract_entry_auto_partition_pair(
        source.data(), source.size(), "/workspace", caps ? caps : limits, facts,
        n, keys, cases.data(), &count);
  };
  auto empty = [&]() {
    for (const auto &item : cases) {
      const auto &g = item.graph;
      if (g.node_count || g.edge_count || g.cwd_buf.len || g.entry_scalars ||
          g.scalar_assignments || g.entry_scalar_count ||
          g.scalar_assignment_count ||
          (g.status & SHELL_DEP_STATUS_ABSTRACT_ARGV))
        return false;
      for (const auto &f : item.facts)
        if (f.name || f.value || f.additional_exclusion_count)
          return false;
    }
    return true;
  };
  const std::string source =
      "for file in a b; do "
      "if test \"${MODE:-default}\" = build; then "
      "if test \"${REGION:-default}\" = eu; then cat \"build/eu/$file\"; else "
      "cat \"build/other/$file\"; fi; "
      "else if test \"${REGION:-default}\" = eu; then cat \"other/eu/$file\"; "
      "else cat \"other/other/$file\"; fi; fi; done";
  auto category = [](const shell_dep_entry_scalar_t &f, const char *literal,
                     size_t rank) {
    if (rank == 0)
      return f.kind == SHELL_DEP_SCALAR_EXACT && !f.value && !f.value_len;
    if (rank == 1)
      return f.kind == SHELL_DEP_SCALAR_EXACT && f.value && !f.value_len;
    if (rank == 2)
      return f.kind == SHELL_DEP_SCALAR_EXACT && f.value &&
             std::string(f.value, f.value_len) == literal;
    return f.kind == SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES && f.value &&
           std::string(f.value, f.value_len) == literal &&
           !f.additional_exclusion_count;
  };
  auto path = [&](size_t i, const char *mode, const char *region) {
    const auto &g = cases[i].graph;
    std::vector<std::string> paths;
    std::string prefix = std::string("/workspace/") + mode + "/" + region;
    return g.entry_scalars == cases[i].facts && g.entry_scalar_count == 2 &&
           shell_dep_graph_validate(&g).valid && predicate_paths(g, paths) &&
           paths == std::vector<std::string>{prefix + "/a", prefix + "/b"};
  };
  if (parse(source, nullptr, 0) != SHELL_DEP_OK || count != capacity)
    return fail("automatic pair product", source);
  for (size_t i = 0; i < count; ++i) {
    const auto &item = cases[i];
    size_t m = i / 4, r = i % 4;
    if (!category(item.facts[0], "build", m) ||
        !category(item.facts[1], "eu", r) ||
        !path(i, m == 2 ? "build" : "other", r == 2 ? "eu" : "other") ||
        !!(item.graph.status & SHELL_DEP_STATUS_ABSTRACT_ARGV) !=
            (m == 3 || r == 3))
      return fail("automatic pair correlation", source);
    for (size_t axis = 0; axis < 2; ++axis) {
      if ((axis ? r : m) < 2)
        continue;
      uintptr_t start = reinterpret_cast<uintptr_t>(source.data());
      uintptr_t at = reinterpret_cast<uintptr_t>(item.facts[axis].value);
      if (at < start || at > start + source.size() ||
          item.facts[axis].value_len > start + source.size() - at)
        return fail("automatic pair hint lifetime", source);
    }
  }
  shell_dep_entry_scalar_t mode = {
      "MODE", "build", 4, 5, SHELL_DEP_SCALAR_EXACT, 0, {}};
  if (parse(source, &mode, 1) != SHELL_DEP_OK || count != 4)
    return fail("automatic pair known first axis", source);
  for (size_t i = 0; i < count; ++i)
    if (!path(i, "build", i == 2 ? "eu" : "other"))
      return fail("automatic pair reduced paths", source);
  mode.kind = SHELL_DEP_SCALAR_EXCLUDES;
  if (parse(source, &mode, 1) != SHELL_DEP_OK || count != 8)
    return fail("automatic pair existing exclusion", source);
  for (size_t i = 0; i < count; ++i)
    if (!path(i, "other", i % 4 == 2 ? "eu" : "other"))
      return fail("automatic pair excluded paths", source);
  const std::string too_many =
      "if test \"${MODE:-default}\" = test; then :; fi; " + source;
  if (parse(too_many, nullptr, 0) != SHELL_DEP_EUNMODELED || count || !empty())
    return fail("automatic pair product limit", too_many);
  shell_dep_limits_t caps[capacity];
  memcpy(caps, limits, sizeof(caps));
  caps[capacity - 1].max_nodes = 1;
  if (parse(source, nullptr, 0, caps) != SHELL_DEP_ETRUNC || count || !empty())
    return fail("automatic pair late capacity failure", source);
  keys[1] = keys[0];
  if (parse(source, nullptr, 0) != SHELL_DEP_EINPUT || count || !empty())
    return fail("automatic pair duplicate keys", source);
  keys[1] = {"REGION", 6};
  const std::string late = source + "; cat \"${REGION:-default}\"";
  if (parse(late, nullptr, 0) == SHELL_DEP_OK || count || !empty())
    return fail("automatic pair partial semantic result", late);
  return true;
}

bool correlated_state_boundaries(arena &workspace) {
  const std::string source =
      "if test -n \"$X$Y\"; then cat p/yes; else cat p/no; fi";
  shell_dep_limits_t limits;
  if (!workspace.limits(4096, limits))
    return false;
  shell_dep_entry_scalar_t facts[] = {
      {"X", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}},
      {"Y", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}}};
  shell_dep_graph_t graph;
  auto parse = [&](const std::string &script,
                   const shell_dep_entry_scalar_t *entry, size_t count) {
    return shell_dep_graph_parse_with_abstract_predicates(
        script.data(), script.size(), "/workspace", &limits, entry, count,
        &graph);
  };
  if (parse(source, facts, 2) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("composed operand admission", source);
  facts[0].kind = SHELL_DEP_SCALAR_PRESENT;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("weakened composed operand proof", source);
  if (parse(source, facts, 2) == SHELL_DEP_OK || graph.node_count ||
      graph.edge_count)
    return fail("unknown composed nonemptiness", source);
  if (parse("if test -n \"$X/$Y\"; then :; fi", facts, 1) == SHELL_DEP_OK ||
      graph.node_count)
    return fail("unknown direct expansion in composition", source);
  std::string many = "if test -n \"/";
  for (int i = 0; i < 17; ++i)
    many += "${X}";
  many += "\"; then :; fi";
  if (parse(many, facts, 2) == SHELL_DEP_OK || graph.node_count)
    return fail("abstract composition fragment bound", many);
  const char *uncertain[] = {
      "test \"a${X+b}\" != \"${Y:+a}\"", "test \"${X+a}\" != \"${X-a}\"",
      "test -v X -o enabled = \"${X:+enabled}\"", "test -v X -a -v Y"};
  for (const char *guard : uncertain) {
    std::string script =
        std::string("if ") + guard + "; then cat p/yes; else cat p/no; fi";
    if (parse(script, nullptr, 0) == SHELL_DEP_OK || graph.node_count ||
        graph.edge_count)
      return fail("uncertain cross-category proof", script);
  }
  return true;
}

bool case_operations(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(4096, limits))
    return false;
  const std::string source = "for file in a b; do case \"${MODE:-default}\" in "
                             "build) cat \"build/$file\" ;; "
                             "test|dev) cat \"development/$file\" ;; *) cat "
                             "\"other/$file\" ;; esac; done";
  shell_dep_entry_scalar_t fact = {
      "MODE", "build", 4, 5, SHELL_DEP_SCALAR_EXACT, 0, {}};
  shell_dep_graph_t graph;
  shell_analysis_ir_t ir;
  auto parse = [&](const std::string &script,
                   const shell_dep_entry_scalar_t *entry = nullptr,
                   size_t count = 0, const shell_dep_limits_t *caps = nullptr) {
    memset(&graph, 0xa5, sizeof(graph));
    memset(&ir, 0xa5, sizeof(ir));
    return shell_dep_graph_parse_abstract_entry_ir(
        script.data(), script.size(), "/workspace", caps ? caps : &limits,
        entry, count, &graph, &ir);
  };
  auto empty = [&]() {
    uint8_t unresolved[SHELL_DEP_MAX_NODES] = {};
    return empty_failure(graph, ir, unresolved);
  };
  if (parse(source, &fact, 1) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("case operation baseline", source);
  const auto *original = graph.sair_operations;
  uint32_t original_count = graph.sair_operation_count;
  std::vector<shell_sair_operation_t> ops(original, original + original_count);
  graph.sair_operations = ops.data();
  size_t selected = 0;
  while (selected < ops.size() &&
         ops[selected].kind != SHELL_SAIR_CASE_SELECTION)
    ++selected;
  if (selected < 2 || selected + 1 == ops.size())
    return fail("case operation fixture", source);
  auto old = ops[selected];
  ops[selected].index = static_cast<uint32_t>(source.find("*)"));
  if (shell_dep_graph_validate(&graph).valid)
    return fail("forged case arm accepted", source);
  ops[selected] = old;
  old = ops[selected - 1];
  ops[selected - 1].value = "other";
  if (shell_dep_graph_validate(&graph).valid)
    return fail("forged selector bytes accepted", source);
  ops[selected - 1] = old;
  old = ops[selected - 2];
  ops[selected - 2].value = "NOPE";
  if (shell_dep_graph_validate(&graph).valid)
    return fail("forged selector read accepted", source);
  ops[selected - 2] = old;
  ops.erase(ops.begin() + selected - 2);
  graph.sair_operations = ops.data();
  --graph.sair_operation_count;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("missing selector read accepted", source);
  ops.assign(original, original + original_count);
  graph.sair_operations = ops.data();
  graph.sair_operation_count = original_count;
  old = ops[selected + 1];
  ops[selected + 1].index = SHELL_SAIR_NO_SELECTION;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("forged branch selection accepted", source);
  ops[selected + 1] = old;
  graph.sair_operations = original;
  if (!shell_dep_graph_validate(&graph).valid)
    return fail("restored case operations", source);
  if (parse(source) == SHELL_DEP_OK || !empty())
    return fail("unknown case invented selection", source);
  shell_dep_limits_t tiny = limits;
  tiny.max_nodes = 1;
  if (parse(source, &fact, 1, &tiny) != SHELL_DEP_ETRUNC || !empty())
    return fail("case graph capacity transaction", source);
  const std::string no_match =
      "case \"$MODE\" in other) cat p/unreachable ;; esac";
  if (parse(no_match, &fact, 1) != SHELL_DEP_OK || graph.node_count ||
      graph.edge_count || ir.count || graph.sair_operation_count != 4 ||
      graph.sair_operations[2].index != SHELL_SAIR_NO_SELECTION ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("case no-match retained effects", no_match);
  const std::string empty_arm =
      "case \"$MODE\" in build) ;; *) cat p/unreachable ;; esac";
  if (parse(empty_arm, &fact, 1) != SHELL_DEP_OK || graph.node_count ||
      ir.count || graph.sair_operations[2].index == SHELL_SAIR_NO_SELECTION ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("case selected empty arm", empty_arm);
  const std::string nested = "for x in a b; do case \"$x\" in a) if true; then "
                             "continue; fi; cat p/unreachable ;; "
                             "*) case \"$MODE\" in build) cat p/yes ;; *) cat "
                             "p/unreachable ;; esac ;; esac; cat p/tail; done";
  std::vector<std::string> paths;
  if (parse(nested, &fact, 1) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid ||
      !predicate_paths(graph, paths) ||
      paths !=
          std::vector<std::string>{"/workspace/p/tail", "/workspace/p/yes"})
    return fail("nested case/if transfer", nested);
  unsigned predicate = 0, transfer = 0;
  for (size_t i = 0; i < ir.operation_count; ++i) {
    const auto &op = ir.operations[i];
    predicate += op.kind == SHELL_SAIR_PREDICATE_EVALUATION;
    transfer += op.kind == SHELL_SAIR_LOOP_TRANSFER;
    if (op.kind == SHELL_SAIR_LOOP_TRANSFER &&
        (op.index != 0 || op.detail != SHELL_SAIR_TRANSFER_CONTINUE))
      return fail("nested case transfer owner", nested);
  }
  if (predicate != 1 || transfer != 1)
    return fail("predicate/transfer operation census", nested);
  const std::string broken =
      "for x in a b; do case \"$x\" in a) break ;; *) cat p/unreachable ;; "
      "esac; cat p/unreachable; done; cat p/after";
  paths.clear();
  if (parse(broken) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid ||
      !predicate_paths(graph, paths) ||
      paths != std::vector<std::string>{"/workspace/p/after"})
    return fail("case break target", broken);
  const std::string quoted =
      "case '*' in \"*\") cat p/literal ;; *) cat p/other ;; esac";
  paths.clear();
  if (parse(quoted) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid ||
      !predicate_paths(graph, paths) ||
      paths != std::vector<std::string>{"/workspace/p/literal"})
    return fail("quoted star is literal", quoted);
  const char *rejected[] = {
      "case \"$MODE\" in build) cat p/a ;;& $PATTERN) cat p/b ;; esac",
      "case \"$MODE\" in [a-z]) cat p/a ;; *) cat p/b ;; esac",
      "case \"$MODE\" in [[:ascii:]]) cat p/a ;; *) cat p/b ;; esac",
      "case \"$MODE\" in $PATTERN) cat p/a ;; *) cat p/b ;; esac",
      "case \"$MODE\" in build) : ;; *) if true; then : ;; esac",
      "case \"$MODE\" in build) : ;; esac > p/out",
      "case \"$MODE\" in build) : ;; esac | cat",
      "case \"$MODE\" in build) : ;; esac && cat p/out",
      "case \"$MODE\" in build) : ;; esac &",
      "case \"$(echo build)\" in build) : ;; esac"};
  for (const char *raw : rejected) {
    const std::string script(raw);
    if (parse(script, &fact, 1) == SHELL_DEP_OK || !empty())
      return fail("unsupported case accepted", script);
  }
  const std::string uncertain = "case \"${MODE:-default}\" in build) cat "
                                "p/build ;; *) cat p/other ;; esac";
  shell_dep_entry_analysis_t analysis;
  paths.clear();
  if (shell_dep_graph_parse_abstract_entry_or_source(
          uncertain.data(), uncertain.size(), "/workspace", &limits, nullptr, 0,
          &graph, &analysis) != SHELL_DEP_OK ||
      analysis != SHELL_DEP_ENTRY_SOURCE_ONLY || graph.sair_operations ||
      graph.sair_operation_count || !shell_dep_graph_validate(&graph).valid ||
      !predicate_paths(graph, paths) ||
      paths !=
          std::vector<std::string>{"/workspace/p/build", "/workspace/p/other"})
    return fail("unknown case source fallback", uncertain);
  bool observed_mode = false;
  for (uint32_t e = 0; e < graph.edge_count; ++e) {
    const auto &edge = graph.edges[e];
    if (edge.type == SHELL_EDGE_ENV &&
        edge.flags == SHELL_DEP_EDGE_FLAG_ENV_READ) {
      const auto &doc = graph.nodes[edge.from].doc;
      observed_mode |= doc.name_len == 4 && !memcmp(doc.name, "MODE", 4);
    }
  }
  if (!observed_mode)
    return fail("fallback case lost selector read", uncertain);
  shell_dep_entry_scalar_t excluded = {
      "MODE", "build", 4, 5, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 0, {}};
  paths.clear();
  if (shell_dep_graph_parse_abstract_entry_or_source(
          uncertain.data(), uncertain.size(), "/workspace", &limits, &excluded,
          1, &graph, &analysis) != SHELL_DEP_OK ||
      analysis != SHELL_DEP_ENTRY_ABSTRACT ||
      graph.status !=
          (SHELL_DEP_STATUS_SAIR_CASE | SHELL_DEP_STATUS_SAIR_ABSTRACT_VALUE) ||
      !shell_dep_graph_validate(&graph).valid ||
      !predicate_paths(graph, paths) ||
      paths != std::vector<std::string>{"/workspace/p/other"})
    return fail("abstract non-command classification", uncertain);
  graph.status &= ~SHELL_DEP_STATUS_SAIR_ABSTRACT_VALUE;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("missing abstract selector flag", uncertain);
  // The graph for a literal selector cannot silently change its last byte.
  const std::string fixed =
      "case build in build) cat p/yes ;; *) cat p/no ;; esac";
  if (parse(fixed) != SHELL_DEP_OK || !shell_dep_graph_validate(&graph).valid)
    return fail("static case", fixed);
  ops.assign(graph.sair_operations,
             graph.sair_operations + graph.sair_operation_count);
  graph.sair_operations = ops.data();
  ops[0].value = "builx";
  if (shell_dep_graph_validate(&graph).valid)
    return fail("forged static selector", fixed);
  return true;
}

bool extended_case_dispatch(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(4096, limits))
    return false;
  shell_dep_graph_t graph;
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *facts = nullptr,
                   size_t count = 0) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, facts, count,
        &graph);
  };
  struct example {
    const char *source, *value, *path;
  };
  constexpr char initial_close[] =
      R"(case "$MODE" in []a]) cat p/yes ;; *) cat p/no ;; esac)";
  constexpr char final_hyphen[] =
      R"(case "$MODE" in [a-]) cat p/yes ;; *) cat p/no ;; esac)";
  constexpr char negated_hyphen[] =
      R"(case "$MODE" in [^a-]) cat p/yes ;; *) cat p/no ;; esac)";
  const example examples[] = {
      {initial_close, "]", "p/yes"},
      {initial_close, "a", "p/yes"},
      {initial_close, "b", "p/no"},
      {initial_close, "-", "p/no"},
      {final_hyphen, "]", "p/no"},
      {final_hyphen, "a", "p/yes"},
      {final_hyphen, "b", "p/no"},
      {final_hyphen, "-", "p/yes"},
      {negated_hyphen, "]", "p/yes"},
      {negated_hyphen, "a", "p/no"},
      {negated_hyphen, "b", "p/yes"},
      {negated_hyphen, "-", "p/no"},
      {"case \"$MODE\" in a*?*[bc]) cat p/yes ;; *) cat p/no ;; esac", "axc",
       "p/yes"},
      {"case \"$MODE\" in a*?*[bc]) cat p/yes ;; *) cat p/no ;; esac", "ac",
       "p/no"},
      {"case \"$MODE\" in ?) cat p/no ;; *) cat p/yes ;; esac", "", "p/yes"},
      {"case \"$MODE\" in b*) cat p/yes ;; *) cat p/no ;; esac", "build",
       "p/yes"},
      {"case \"$MODE\" in *ild) cat p/yes ;; *) cat p/no ;; esac", "build",
       "p/yes"},
      {"case \"$MODE\" in b*d) cat p/yes ;; *) cat p/no ;; esac", "bd",
       "p/yes"},
      {"case \"$MODE\" in b*d) cat p/yes ;; *) cat p/no ;; esac", "badx",
       "p/no"},
      {"case \"$MODE\" in b**d) cat p/yes ;; *) cat p/no ;; esac", "build",
       "p/yes"},
      {"case \"$MODE\" in *) cat p/yes ;; build) cat p/no ;; esac", "build",
       "p/yes"},
      {"case \"$MODE\" in build|*) cat p/yes ;; esac", "other", "p/yes"},
      {"case \"$MODE\" in build) cat p/no ;; *) cat p/yes; esac", "other",
       "p/yes"},
      {"case \"$MODE\" in build) cat p/yes; esac", "build", "p/yes"},
      {"case $MODE in 'a b') cat p/yes ;; *) cat p/no ;; esac", "a b", "p/yes"},
      {"case $MODE in '*') cat p/yes ;; *) cat p/no ;; esac", "*", "p/yes"},
      {"case $MODE in '') cat p/yes ;; *) cat p/no ;; esac", "", "p/yes"},
      {"case p/${MODE} in 'p/a b') cat p/yes ;; *) cat p/no ;; esac", "a b",
       "p/yes"},
      {"case \"${UNKNOWN:+enabled}\" in ''|enabled) cat p/yes ;; *) cat p/no "
       ";; esac",
       nullptr, "p/yes"},
      {"case ${UNKNOWN:+enabled} in ''|enabled) cat p/yes ;; *) cat p/no "
       ";; esac",
       nullptr, "p/yes"},
      {"case \"p/${UNKNOWN+enabled}\" in p/*) cat p/yes ;; *) cat p/no ;; esac",
       nullptr, "p/yes"},
      {"case \"${UNKNOWN:+enabled}\" in **|no) cat p/yes ;; esac", nullptr,
       "p/yes"},
      {"case \"${UNKNOWN:+enabled}\" in other) cat p/no ;; esac", nullptr,
       nullptr},
  };
  for (const auto &ex : examples) {
    std::string source(ex.source);
    shell_dep_entry_scalar_t fact = {
        "MODE",
        ex.value,
        4,
        ex.value ? static_cast<uint32_t>(strlen(ex.value)) : 0,
        SHELL_DEP_SCALAR_EXACT,
        0,
        {}};
    if (parse(source, ex.value ? &fact : nullptr, ex.value ? 1 : 0) !=
            SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid)
      return fail("extended case parse/validation", source);
    std::vector<std::string> paths;
    if (!predicate_paths(graph, paths) ||
        (ex.path
             ? paths != std::vector<std::string>{std::string("/workspace/") +
                                                 ex.path}
             : !paths.empty()))
      return fail("extended case path projection", source);
    if (!ex.value && (!(graph.status & SHELL_DEP_STATUS_SAIR_ABSTRACT_VALUE) ||
                      (graph.status & SHELL_DEP_STATUS_ABSTRACT_ARGV)))
      return fail("finite case selector precision", source);
  }
  // Unknown literal exclusions are not wildcard-language exclusions. Nor may
  // we choose an arm when the two finite selector results dispatch differently.
  const std::string wildcard =
      "case \"$MODE\" in b*) cat p/yes ;; *) cat p/no ;; esac";
  shell_dep_entry_scalar_t fact = {
      "MODE", "build", 4, 5, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 0, {}};
  if (parse(wildcard, &fact, 1) == SHELL_DEP_OK || graph.node_count ||
      graph.sair_operation_count)
    return fail("invented wildcard disjointness", wildcard);
  const std::string split = "case \"${UNKNOWN:+enabled}\" in '') cat p/yes ;; "
                            "enabled) cat p/no ;; esac";
  if (parse(split) == SHELL_DEP_OK || graph.node_count ||
      graph.sair_operation_count)
    return fail("finite selector chose inconsistent arms", split);
  const std::string bad = "case x in [a-z]) cat p/no ;; *) cat p/yes ;; esac";
  if (parse(bad) == SHELL_DEP_OK || graph.node_count ||
      graph.sair_operation_count)
    return fail("unsupported reached pattern accepted", bad);
  // Ordinary argv admission must not inherit the case-only no-splitting rule.
  const std::string unsafe = "cat $MODE";
  fact = {"MODE", "a b", 4, 3, SHELL_DEP_SCALAR_EXACT, 0, {}};
  if (parse(unsafe, &fact, 1) == SHELL_DEP_OK || graph.node_count ||
      graph.sair_operation_count)
    return fail("case context escaped into argv", unsafe);
  return true;
}

bool retained_case_operations(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(4096, limits))
    return false;
  shell_dep_graph_t graph;
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *facts = nullptr,
                   size_t count = 0) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, facts, count,
        &graph);
  };
  shell_dep_entry_scalar_t fact;
  const std::string source = "for x in a; do if test \"$x\" = a; then cat "
                             "\"p/$x\"; else cat p/no; fi; "
                             "for y in b; do continue; done; done";
  if (parse(source) != SHELL_DEP_OK || !shell_dep_graph_validate(&graph).valid)
    return fail("operation sequence mutation fixture", source);
  const auto *original = graph.sair_operations;
  const uint32_t count = graph.sair_operation_count;
  std::vector<shell_sair_operation_t> pristine(original, original + count), ops;
  auto rejected = [&](const std::vector<shell_sair_operation_t> &candidate) {
    graph.sair_operations = candidate.data();
    graph.sair_operation_count = static_cast<uint32_t>(candidate.size());
    return !shell_dep_graph_validate(&graph).valid;
  };
  unsigned mutations = 0;
  for (size_t i = 0; i < pristine.size(); ++i) {
    const auto &op = pristine[i];
    ops = pristine;
    switch (op.kind) {
    case SHELL_SAIR_SCALAR_READ:
      ops.erase(ops.begin() + i);
      if (!rejected(ops))
        return fail("missing command read accepted", source);
      ops = pristine;
      ops[i].value = "z";
      ops[i].value_len = 1;
      if (!rejected(ops))
        return fail("renamed command read accepted", source);
      mutations += 2;
      break;
    case SHELL_SAIR_VALUE_COMPOSITION:
      ops.erase(ops.begin() + i);
      if (!rejected(ops))
        return fail("missing command composition accepted", source);
      ++mutations;
      break;
    case SHELL_SAIR_PREDICATE_EVALUATION:
      ops[i].detail = SHELL_CONDITIONAL_FALSE;
      if (!rejected(ops))
        return fail("forged exact predicate truth accepted", source);
      ++mutations;
      break;
    case SHELL_SAIR_BRANCH_SELECTION:
      ops[i].index = SHELL_SAIR_NO_SELECTION;
      if (!rejected(ops))
        return fail("forged branch selection accepted", source);
      ++mutations;
      break;
    case SHELL_SAIR_LOOP_TRANSFER:
      ops[i].index = 0;
      if (!rejected(ops))
        return fail("transfer retargeted to outer loop", source);
      ops = pristine;
      ops.erase(ops.begin() + i);
      if (!rejected(ops))
        return fail("missing transfer accepted", source);
      mutations += 2;
      break;
    default:
      break;
    }
  }
  graph.sair_operations = original;
  graph.sair_operation_count = count;
  if (mutations != 10 || !shell_dep_graph_validate(&graph).valid)
    return fail("operation sequence mutation census", source);
  // The header's scalar read exists independently of command argv.
  const std::string header = "for x in \"$MODE\"; do cat p/yes; done";
  fact = {"MODE", "build", 4, 5, SHELL_DEP_SCALAR_EXACT, 0, {}};
  if (parse(header, &fact, 1) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid ||
      graph.sair_operations[0].kind != SHELL_SAIR_SCALAR_READ)
    return fail("header read fixture", header);
  ops.assign(graph.sair_operations + 1,
             graph.sair_operations + graph.sair_operation_count);
  if (!rejected(ops))
    return fail("missing header read accepted", header);
  return true;
}

/* Operation ownership mutations. Retain the graph and its
 * source, changing only the externally supplied operation inventory. */
bool operation_ownership(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(4096, limits))
    return false;
  shell_dep_graph_t graph;
  const std::string source =
      "for x in a; do if true; then cat p/yes; else cat p/no; fi; done; echo x";
  auto parse = [&](const std::string &text) {
    return shell_dep_graph_parse_with_abstract_predicates(
        text.data(), text.size(), "/workspace", &limits, nullptr, 0, &graph);
  };
  if (parse(source) != SHELL_DEP_OK || !shell_dep_graph_validate(&graph).valid)
    return fail("journal ownership fixture", source);
  const auto *original = graph.sair_operations;
  const uint32_t count = graph.sair_operation_count;
  std::vector<shell_sair_operation_t> pristine(original, original + count), ops;
  auto rejected = [&]() {
    graph.sair_operations = ops.data();
    graph.sair_operation_count = static_cast<uint32_t>(ops.size());
    bool result = !shell_dep_graph_validate(&graph).valid;
    graph.sair_operations = original;
    graph.sair_operation_count = count;
    return result;
  };
  for (const auto &op : pristine)
    if (op.kind != SHELL_SAIR_PREDICATE_EVALUATION &&
        op.kind != SHELL_SAIR_BRANCH_SELECTION)
      ops.push_back(op);
  if (!rejected())
    return fail("removed predicate/branch history accepted", source);
  ops = pristine;
  for (auto &op : ops)
    if (op.kind == SHELL_SAIR_SCALAR_ASSIGNMENT) {
      op.source_offset = static_cast<uint32_t>(source.size() - 1);
      break;
    }
  if (!rejected())
    return fail("assignment at unrelated word accepted", source);
  ops = pristine;
  shell_sair_operation_t orphan = {};
  orphan.kind = SHELL_SAIR_SCALAR_READ;
  orphan.before_ordinal = pristine.back().before_ordinal + 1;
  orphan.source_offset = static_cast<uint32_t>(source.size() - 1);
  orphan.source_length = 1;
  orphan.value = "Z";
  orphan.value_len = 1;
  ops.push_back(orphan);
  if (!rejected())
    return fail("unowned scalar read accepted", source);
  ops.back().kind = SHELL_SAIR_VALUE_COMPOSITION;
  ops.back().value_kind = SHELL_SAIR_VALUE_EXACT;
  ops.back().value = "x";
  if (!rejected())
    return fail("unowned composition accepted", source);
  if (!shell_dep_graph_validate(&graph).valid)
    return fail("restored journal", source);
  // Reached guards need their selection even when no body runs and the
  // predicate is the final command.
  const std::string tail = "if false; then cat p/no; fi";
  if (parse(tail) != SHELL_DEP_OK || !shell_dep_graph_validate(&graph).valid)
    return fail("empty branch journal fixture", tail);
  ops.clear();
  for (uint32_t j = 0; j < graph.sair_operation_count; ++j)
    if (graph.sair_operations[j].kind != SHELL_SAIR_PREDICATE_EVALUATION &&
        graph.sair_operations[j].kind != SHELL_SAIR_BRANCH_SELECTION)
      ops.push_back(graph.sair_operations[j]);
  graph.sair_operations = ops.data();
  graph.sair_operation_count = ops.size();
  if (shell_dep_graph_validate(&graph).valid)
    return fail("missing final branch history", tail);
  // A dynamic list snapshot is ordered and complete before its first
  // assignment.
  const std::string header =
      "for x in a; do for y in \"$x\" p; do :; done; done";
  if (parse(header) != SHELL_DEP_OK || !shell_dep_graph_validate(&graph).valid)
    return fail("header snapshot fixture", header);
  ops.assign(graph.sair_operations,
             graph.sair_operations + graph.sair_operation_count);
  for (auto it = ops.begin(); it != ops.end(); ++it) {
    if (it->kind == SHELL_SAIR_VALUE_COMPOSITION && it->value_len == 1 &&
        it->value[0] == 'p') {
      ops.erase(it);
      break;
    }
  }
  graph.sair_operations = ops.data();
  graph.sair_operation_count = ops.size();
  if (shell_dep_graph_validate(&graph).valid)
    return fail("incomplete header snapshot accepted", header);
  return true;
}

/* Exercise entry facts and journal replay at the same admission boundary. */
bool additional_sair_boundaries(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_graph_t graph;
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *facts = nullptr,
                   size_t count = 0) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, facts, count,
        &graph);
  };
  auto valid = [&]() { return shell_dep_graph_validate(&graph).valid; };
  /* A break does not relax the constructor's bound on the complete list.
   * Replace padding with more words without moving any source pointers. */
  std::string list = "for x in a" + std::string(32, ' ') + "; do break; done";
  if (parse(list) != SHELL_DEP_OK || !valid())
    return fail("literal list limit fixture", list);
  for (size_t i = 11; i < 42; i += 2)
    list[i] = 'a';
  if (valid() || parse(list) != SHELL_DEP_EUNMODELED)
    return fail("oversize literal list accepted after break", list);

  const shell_dep_entry_scalar_t entry = {
      "x", "a:b+v,@%^", 1, 9, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const std::string empty = "for y in; do cat p/unreachable; done";
  if (parse(empty, &entry, 1) != SHELL_DEP_OK || !valid() || graph.node_count ||
      graph.edge_count || graph.sair_operations || graph.sair_operation_count ||
      graph.sair_source != empty.data() || graph.entry_scalar_count != 1)
    return fail("empty iteration source-only lowering", empty);
  const std::string assignment_only =
      "for y in a b; do for z in; do cat p/unreachable; done; done";
  if (parse(assignment_only, &entry, 1) != SHELL_DEP_OK || !valid() ||
      graph.node_count || graph.edge_count ||
      graph.scalar_assignment_count != 2 || graph.sair_operation_count != 2 ||
      graph.scalar_assignments[1].value_len != 1 ||
      graph.scalar_assignments[1].value[0] != 'b')
    return fail("command-free scalar history", assignment_only);
  struct word_fixture {
    const char *source, *expected;
  };
  const word_fixture words[] = {
      {"for y in $x; do echo \"$y\"; done", "a:b+v,@%^"},
      {"for y in prefix:$x; do echo \"$y\"; done", "prefix:a:b+v,@%^"},
      {"for y in a; do echo $x; done", "a:b+v,@%^"},
      {"for y in a; do echo prefix:$x; done", "prefix:a:b+v,@%^"},
  };
  for (const auto &f : words) {
    const std::string source = f.source;
    if (parse(source, &entry, 1) != SHELL_DEP_OK || !valid())
      return fail("inert exact field admission", f.source);
    bool found = false;
    for (uint32_t i = 0; i < graph.sair_operation_count; ++i) {
      const auto &op = graph.sair_operations[i];
      found |= op.kind == SHELL_SAIR_VALUE_COMPOSITION &&
               op.value_kind == SHELL_SAIR_VALUE_EXACT &&
               std::string(op.value, op.value_len) == f.expected;
    }
    if (!found)
      return fail("inert exact field bytes", f.source);
    if (parse(source) == SHELL_DEP_OK || graph.sair_operation_count)
      return fail("unknown scalar invented a field", f.source);
  }
  /* Command position is a separate admission path from argv data. These
   * names contain no active expansion, assignment, or reserved-word syntax. */
  const char *names[] = {"tool:v2", "pkg+tool", "./tool@v2"};
  for (const char *name : names) {
    const std::string source =
        std::string("for y in a; do ") + name + " \"$y\"; done";
    if (parse(source) != SHELL_DEP_OK || !valid())
      return fail("stable punctuation command name", source);
    unsigned commands = 0;
    for (uint32_t n = 0; n < graph.node_count; ++n) {
      const auto &node = graph.nodes[n];
      if (node.type != SHELL_NODE_CMD)
        continue;
      ++commands;
      if (!node.cmd.token_count ||
          std::string(node.cmd.tokens[0], node.cmd.token_lens[0]) != name)
        return fail("stable command identity", source);
    }
    if (commands != 1)
      return fail("stable command occurrence count", source);
  }
  const shell_dep_entry_scalar_t plain = {
      "x", "a", 1, 1, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const word_fixture selectors[] = {
      {"case $x* in 'a*') cat p/yes;; *) cat p/no;; esac", "a*"},
      {"case $x{a,b} in 'a{a,b}') cat p/yes;; *) cat p/no;; esac", "a{a,b}"},
      {"case $x=foo in 'a=foo') cat p/yes;; *) cat p/no;; esac", "a=foo"},
  };
  for (const auto &f : selectors) {
    const std::string source = f.source;
    std::vector<std::string> paths;
    if (parse(source, &plain, 1) != SHELL_DEP_OK || !valid() ||
        !predicate_paths(graph, paths) ||
        paths != std::vector<std::string>{"/workspace/p/yes"})
      return fail("case composition context", f.source);
    bool found = false;
    for (uint32_t i = 0; i < graph.sair_operation_count; ++i) {
      const auto &op = graph.sair_operations[i];
      found |= op.kind == SHELL_SAIR_VALUE_COMPOSITION &&
               op.value_kind == SHELL_SAIR_VALUE_EXACT &&
               std::string(op.value, op.value_len) == f.expected;
    }
    if (!found)
      return fail("case composition bytes", f.source);
  }
  const char *unsafe[] = {"for y in $x*; do :; done",
                          "for y in $x{a,b}; do :; done"};
  for (const char *source : unsafe)
    if (parse(source, &plain, 1) == SHELL_DEP_OK || graph.sair_operation_count)
      return fail("case-only punctuation leaked into for list", source);
  return true;
}

bool dynamic_empty_file_guards(arena &workspace) {
  shell_dep_graph_t graph;
  const struct {
    const char *expression;
    const char *value;
    bool enters, modeled;
  } cases[] = {
      {R"(-e "$x")", "", false, true},
      {R"(-f "$x")", "", false, true},
      {R"(! -d "$x")", "", true, true},
      {"-e $x", "", false, true},
      {"-f ${x}", "", false, true},
      {"! -d $x", "", true, true},
      {"-f $x", "fixture", false, false},
      {"-e $unknown", "", false, false},
      {R"(-f "$x")", "fixture", false, false},
      {R"(! -d "$x")", "fixture", false, false},
  };
  for (const auto &fixture : cases) {
    const std::string source = std::string("if [[ ") + fixture.expression +
                               " ]]; then echo selected; else echo other; fi";
    shell_dep_limits_t limits;
    if (!workspace.limits(source.size(), limits))
      return fail("conditional workspace", source);
    const shell_dep_entry_scalar_t entry = {
        "x",
        fixture.value,
        1,
        static_cast<uint32_t>(strlen(fixture.value)),
        SHELL_DEP_SCALAR_EXACT,
        0,
        {}};
    auto status = shell_dep_graph_parse_with_entry_scalars(
        source.data(), source.size(), "/workspace", &limits, &entry, 1, &graph);
    if (!fixture.modeled) {
      if (status != SHELL_DEP_EUNMODELED || graph.sair_operation_count)
        return fail("runtime-dependent conditional must stay unmodeled",
                    source);
      continue;
    }
    if (status != SHELL_DEP_OK || !shell_dep_graph_validate(&graph).valid ||
        graph.sair_operation_count != 5)
      return fail("conditional graph must validate", source);
    unsigned reads = 0, guards = 0, arms = 0;
    for (uint32_t i = 0; i < graph.edge_count; ++i) {
      const auto &edge = graph.edges[i];
      if (edge.type == SHELL_EDGE_FILE_TEST ||
          edge.type == SHELL_EDGE_FILE_COMPARE)
        return fail("conditional has unexpected filesystem observation",
                    source);
      reads += edge.type == SHELL_EDGE_ENV &&
               edge.flags == SHELL_DEP_EDGE_FLAG_ENV_READ;
    }
    const char *arm = fixture.enters ? "selected" : "other";
    for (uint32_t i = 0; i < graph.node_count; ++i) {
      if (graph.nodes[i].type != SHELL_NODE_CMD)
        continue;
      const auto &cmd = graph.nodes[i].cmd;
      if (cmd.kind == SHELL_COMMAND_CONDITIONAL) {
        if (cmd.conditional_truth !=
            (fixture.enters ? SHELL_CONDITIONAL_TRUE : SHELL_CONDITIONAL_FALSE))
          return fail("incorrect resolved conditional truth", source);
        ++guards;
      } else if (cmd.token_count == 2 && cmd.token_lens[1] == strlen(arm) &&
                 !memcmp(cmd.tokens[1], arm, cmd.token_lens[1])) {
        ++arms;
      } else {
        return fail("unexpected conditional arm retained", source);
      }
    }
    if (reads != 1 || guards != 1 || arms != 1)
      return fail("incorrect resolved conditional dependencies", source);
  }
  return true;
}

bool unconditional_case_fallthrough(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_graph_t graph;
  const shell_dep_entry_scalar_t fact = {"x", "a", 1, 1, SHELL_DEP_SCALAR_EXACT,
                                         0,   {}};
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *entry = nullptr) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, entry,
        entry ? 1 : 0, &graph);
  };
  struct fixture {
    const char *source;
    std::vector<std::string> paths;
  };
  const fixture cases[] = {
      {"case $x in a) cat p/a ;& b) cat p/b ;& c) cat p/c ;; *) cat p/no;; "
       "esac",
       {"/workspace/p/a", "/workspace/p/b", "/workspace/p/c"}},
      {"case $x in a) ;& b) case b in b) cat p/b;; esac ;& c) cat p/c;; esac",
       {"/workspace/p/b", "/workspace/p/c"}},
      {"case $x in a) cat p/a ;\\\n& b) cat p/b;; esac",
       {"/workspace/p/a", "/workspace/p/b"}},
      {"case $x in a) cat p/a ;& esac", {"/workspace/p/a"}},
      {"for y in a b; do case $y in a) continue ;& b) cat p/b;; esac; done",
       {"/workspace/p/b"}},
      {"for y in a b; do case $y in a) break ;& b) cat p/no;; esac; done; cat "
       "p/after",
       {"/workspace/p/after"}},
  };
  for (const auto &f : cases) {
    const std::string source = f.source;
    std::vector<std::string> paths;
    if (parse(source, &fact) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid ||
        !predicate_paths(graph, paths) || paths != f.paths)
      return fail("deterministic unconditional fallthrough", f.source);
  }
  const std::string unknown =
      "case $x in a) cat p/a ;& b) cat p/b;; *) cat p/other;; esac";
  if (parse(unknown) == SHELL_DEP_OK || graph.sair_operation_count ||
      graph.node_count)
    return fail("unknown selector invented fallthrough", unknown);
  shell_dep_entry_analysis_t analysis;
  auto fallback = shell_dep_graph_parse_abstract_entry_or_source(
      unknown.data(), unknown.size(), "/workspace", &limits, nullptr, 0, &graph,
      &analysis);
  if (fallback == SHELL_DEP_OK) {
    std::vector<std::string> possible;
    if (analysis != SHELL_DEP_ENTRY_SOURCE_ONLY || graph.sair_operation_count ||
        !shell_dep_graph_validate(&graph).valid ||
        !predicate_paths(graph, possible) ||
        possible != std::vector<std::string>{"/workspace/p/a", "/workspace/p/b",
                                             "/workspace/p/other"})
      return fail("incomplete source-only fallthrough coverage", unknown);
  } else if (analysis != SHELL_DEP_ENTRY_NONE || graph.node_count ||
             graph.edge_count || graph.sair_operation_count) {
    return fail("unknown fallthrough partial publication", unknown);
  }
  std::string invariant = "case ${x:+a} in *) cat p/a ;& b) cat p/b;; esac";
  std::vector<std::string> paths;
  if (parse(invariant) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid ||
      !predicate_paths(graph, paths) ||
      paths != std::vector<std::string>{"/workspace/p/a", "/workspace/p/b"})
    return fail("unknown-env invariant fallthrough", invariant);
  /* A complete graph for ;; is not a complete graph for ;&. The mutated
   * source has identical span sizes, so local checks cannot hide omissions. */
  std::string mutation = "case a in a) cat p/a ;; b) cat p/b;; esac";
  if (parse(mutation) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("fallthrough omission fixture", mutation);
  mutation[mutation.find(";;") + 1] = '&';
  if (shell_dep_graph_validate(&graph).valid)
    return fail("missing forced fallthrough arm", mutation);
  return true;
}

/* Exercise new SAIR admissions with exact, abstract and missing entry facts.
 * Positive cases check independent validation and path occurrences;
 * failure cases must never publish a partial specialized graph. */
bool deterministic_retests_and_scalar_extensions(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_graph_t graph;
  const shell_dep_entry_scalar_t a = {"x", "a", 1, 1, SHELL_DEP_SCALAR_EXACT,
                                      0,   {}};
  const shell_dep_entry_scalar_t b = {"x", "b", 1, 1, SHELL_DEP_SCALAR_EXACT,
                                      0,   {}};
  const shell_dep_entry_scalar_t empty = {"x", "", 1, 0, SHELL_DEP_SCALAR_EXACT,
                                          0,   {}};
  const shell_dep_entry_scalar_t absent = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t present = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  const shell_dep_entry_scalar_t nonempty = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
  const shell_dep_entry_scalar_t abc = {
      "x", "abcdef", 1, 6, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t punctuation = {
      "x", "p/a=b;\"$!{}", 1, 11, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t glob = {
      "x", "p/*", 1, 3, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t spaces = {
      "x", "p/a b", 1, 5, SHELL_DEP_SCALAR_EXACT, 0, {}};
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *entry = nullptr) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, entry,
        entry ? 1 : 0, &graph);
  };
  struct fixture {
    const char *source;
    const shell_dep_entry_scalar_t *entry;
    std::vector<std::string> paths;
  };
  const fixture positives[] = {
      // Retest the original selector, even after scalar assignments.
      {"case \"$x\" in a) cat p/a ;;& b) cat p/no;; a) cat p/b;; esac",
       &a,
       {"/workspace/p/a", "/workspace/p/b"}},
      {"case \"$x\" in a) for x in b; do :; done ;;& a) cat p/yes;; b) cat "
       "p/no;; esac",
       &a,
       {"/workspace/p/yes"}},
      {"for x in a b; do case \"$x\" in *) cat p/first ;;& a) cat p/a;; b) cat "
       "p/b;; esac; done",
       nullptr,
       {"/workspace/p/a", "/workspace/p/b", "/workspace/p/first",
        "/workspace/p/first"}},
      {"case a in a) cat p/a ;;& a) ;& b) case c in c) cat p/b;; esac ;;& a) "
       "cat p/c;; esac",
       nullptr,
       {"/workspace/p/a", "/workspace/p/b", "/workspace/p/c"}},
      {"for x in a b; do case $x in a) continue ;;& a) cat p/no;; b) cat p/b;; "
       "esac; done",
       nullptr,
       {"/workspace/p/b"}},
      {"case a in a) cat p/a ;;& b) cat p/no;; esac",
       nullptr,
       {"/workspace/p/a"}},
      {"case a in a) cat p/a ;;& esac", nullptr, {"/workspace/p/a"}},
      {"case a in a) cat p/a ;;\\\n& a) cat p/b;; esac",
       nullptr,
       {"/workspace/p/a", "/workspace/p/b"}},
      {"case ${x:+a} in *) cat p/a ;;& a|'') cat p/b;; esac",
       nullptr,
       {"/workspace/p/a", "/workspace/p/b"}},
      // Error operators: prove that the diagnostic/abort is unreachable.
      {"case \"${x:?required}\" in a) cat p/yes;; esac",
       &a,
       {"/workspace/p/yes"}},
      {"case \"${x?required}\" in '') cat p/yes;; esac",
       &empty,
       {"/workspace/p/yes"}},
      {"case \"${x?required}\" in *) cat p/yes;; esac",
       &present,
       {"/workspace/p/yes"}},
      {"case \"${x:?required}\" in ?*) cat p/yes;; esac",
       &nonempty,
       {"/workspace/p/yes"}},
      // Literal default/alternate operands are data, not token separators.
      {"case \"${x:-p/a b}\" in 'p/a b') cat p/yes;; esac",
       &absent,
       {"/workspace/p/yes"}},
      {"case ${x:+a:b+v,@%^} in a:b+v,@%^) cat p/yes;; esac",
       &a,
       {"/workspace/p/yes"}},
      {"if test \"${x:-a b}\" = 'a b'; then cat p/yes; fi",
       &absent,
       {"/workspace/p/yes"}},
      // Case-specific unquoted affixes: no field splitting or pathname
      // expansion.
      {"case $x* in *\"*\") cat p/yes;; *) cat p/no;; esac",
       &present,
       {"/workspace/p/yes"}},
      {"case ${x-}* in *\"*\") cat p/yes;; *) cat p/no;; esac",
       nullptr,
       {"/workspace/p/yes"}},
      {"case ${x-}{a,b} in *'{a,b}') cat p/yes;; *) cat p/no;; esac",
       nullptr,
       {"/workspace/p/yes"}},
      // Expanded punctuation is not reinterpreted as shell source.
      {"for y in $x; do cat \"$y\"; done",
       &punctuation,
       {"/workspace/p/a=b;\"$!{}"}},
      // Checked arithmetic substring indices, including octal constants.
      {"case \"${x:1+1:2}\" in cd) cat p/yes;; esac",
       &abc,
       {"/workspace/p/yes"}},
      {"if test \"${x:1+1:2}\" = cd; then cat p/yes; fi",
       &abc,
       {"/workspace/p/yes"}},
      {"case \"${x:01:2}\" in bc) cat p/yes;; esac",
       &abc,
       {"/workspace/p/yes"}},
      {"case \"${x: -(1+1)}\" in ef) cat p/yes;; esac",
       &abc,
       {"/workspace/p/yes"}},
      // ANSI-C fragments use the same locale-independent decoding as literal
      // words.
      {"case $'a\\x3a'\"$x\" in a:b) cat p/yes;; esac",
       &b,
       {"/workspace/p/yes"}},
      {"for y in $'p/'\"$x\"$'\\x3aend'; do cat \"$y\"; done",
       &a,
       {"/workspace/p/a:end"}},
  };
  for (const auto &f : positives) {
    const std::string script = f.source;
    std::vector<std::string> paths;
    if (parse(script, f.entry) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid ||
        !predicate_paths(graph, paths) || paths != f.paths)
      return fail("round three positive SAIR extension", f.source);
  }
  const fixture negatives[] = {
      {"case ${x:+a} in *) cat p/a ;;& a) cat p/b;; '') cat p/c;; esac",
       nullptr,
       {}},
      {"case \"${x:?required}\" in *) cat p/no;; esac", nullptr, {}},
      {"case \"${x:?required}\" in *) cat p/no;; esac", &present, {}},
      {"case \"${x:?required}\" in *) cat p/no;; esac", &empty, {}},
      {"case \"${x?required}\" in *) cat p/no;; esac", &absent, {}},
      {"case \"${x:?$(cat p/error)}\" in *) cat p/no;; esac", &a, {}},
      {"for y in ${x:-p/a b}; do cat \"$y\"; done", &absent, {}},
      {"for y in $x; do cat \"$y\"; done", &glob, {}},
      {"for y in $x; do cat \"$y\"; done", &spaces, {}},
      {"for y in $x; do cat \"$y\"; done", &empty, {}},
      {"for y in ${x-}*; do cat \"$y\"; done", nullptr, {}},
      {"case \"${x:1/0}\" in *) cat p/no;; esac", &abc, {}},
      {"case \"${x:y=1}\" in *) cat p/no;; esac", &abc, {}},
      {"case \"${x:0:1?2:3}\" in *) cat p/no;; esac", &abc, {}},
      {"case $'\\u00e9'\"$x\" in *) cat p/no;; esac", &a, {}},
  };
  for (const auto &f : negatives) {
    const std::string script = f.source;
    if (parse(script, f.entry) == SHELL_DEP_OK || graph.node_count ||
        graph.edge_count || graph.sair_operation_count)
      return fail("round three unsafe specialization", f.source);
  }

  // Mutation with unchanged physical source offsets: a valid terminating
  // graph cannot omit the command required by a newly introduced retest.
  std::string source = "case a in a) cat p/a;;  a) cat p/b;; esac";
  if (parse(source) != SHELL_DEP_OK || !shell_dep_graph_validate(&graph).valid)
    return fail("retest omission fixture", source);
  const size_t terminator = source.find(";;");
  source[terminator + 2] = '&';
  if (shell_dep_graph_validate(&graph).valid)
    return fail("missing retest command", source);
  if (parse(source) != SHELL_DEP_OK || !shell_dep_graph_validate(&graph).valid)
    return fail("retest extra command fixture", source);
  source[terminator + 2] = ' ';
  if (shell_dep_graph_validate(&graph).valid)
    return fail("spurious retest command", source);
  return true;
}

/* Exercise the scalar syntax slice at both construction and independent
 * replay. These fixtures deliberately include unknown, abstract, absent,
 * and exact entry states, and check resolved dependency paths. */
bool scalar_transform_and_transfer_extensions(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_graph_t graph;
  const shell_dep_entry_scalar_t abc = {
      "x", "abcdef", 1, 6, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t a = {"x", "a", 1, 1, SHELL_DEP_SCALAR_EXACT,
                                      0,   {}};
  const shell_dep_entry_scalar_t b = {"x", "b", 1, 1, SHELL_DEP_SCALAR_EXACT,
                                      0,   {}};
  const shell_dep_entry_scalar_t present = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  const shell_dep_entry_scalar_t nonempty = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
  const shell_dep_entry_scalar_t absent = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t empty = {"x", "", 1, 0, SHELL_DEP_SCALAR_EXACT,
                                          0,   {}};
  const shell_dep_entry_scalar_t colon = {
      "x", "p:a", 1, 3, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t path = {
      "x", "p/a", 1, 3, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t spaces = {
      "x", "p/a b", 1, 5, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t more_spaces = {
      "x", "p/a b c", 1, 7, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t hyphen = {
      "x", "-bc", 1, 3, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t closing = {
      "x", "]bc", 1, 3, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t excluded_colon = {
      "x", "p:", 1, 2, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 0, {}};
  const shell_dep_entry_scalar_t excluded_set = {
      "x", "-", 1, 1, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 1, {{"a", 1}}};
  const shell_dep_entry_scalar_t mode = {
      "MODE", "build", 4, 5, SHELL_DEP_SCALAR_EXACT, 0, {}};
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *entry = nullptr) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, entry,
        entry ? 1 : 0, &graph);
  };
  struct fixture {
    const char *source;
    const shell_dep_entry_scalar_t *entry;
    const char *path;
  };
  const fixture positives[] = {
      // Omitted arithmetic bounds: empty length is zero, not unbounded.
      {"case \"${x::2}\" in ab) cat p/yes;; *) cat p/no;; esac", &abc, "p/yes"},
      {"case \"${x:1:}\" in '') cat p/yes;; *) cat p/no;; esac", &abc, "p/yes"},
      {"case \"${x::}\" in '') cat p/yes;; *) cat p/no;; esac", &present,
       "p/yes"},
      {"if test -z \"${x:1:}\"; then cat p/yes; else cat p/no; fi", &present,
       "p/yes"},
      {"if test \"${x::2}\" = ab; then cat p/yes; else cat p/no; fi", &abc,
       "p/yes"},
      // Prefix/suffix trims and finite inverse proofs over literal punctuation.
      {"case \"${x#p:}\" in a) cat p/yes;; *) cat p/no;; esac", &colon,
       "p/yes"},
      {"case \"${x%:a}\" in p) cat p/yes;; *) cat p/no;; esac", &colon,
       "p/yes"},
      {"case \"${x% b}\" in p/a) cat p/yes;; *) cat p/no;; esac", &spaces,
       "p/yes"},
      {"if test -n \"${x#p:}\"; then cat p/yes; else cat p/no; fi",
       &excluded_colon, "p/yes"},
      // Replacement data is never reinterpreted as syntax. Check the actual
      // result for field splitting, including match-free and removed spaces.
      {"case \"${x/:/_}\" in p_a) cat p/yes;; *) cat p/no;; esac", &colon,
       "p/yes"},
      {"case \"${x/a/a b}\" in 'a b') cat p/yes;; *) cat p/no;; esac", &a,
       "p/yes"},
      {"for y in ${x// /_}; do cat \"$y\"; done", &spaces, "p/a_b"},
      {"for y in ${x/z/a b}; do cat \"$y\"; done", &path, "p/a"},
      {"for y in a; do cat ${x// /_}; done", &spaces, "p/a_b"},
      {"if test \"${x/:/_}\" = p_a; then cat p/yes; else cat p/no; fi", &colon,
       "p/yes"},
      // Explicit sets with ^-negation, edge hyphens, initial closing brackets.
      {"case \"${x#[^b]}\" in bcdef) cat p/yes;; *) cat p/no;; esac", &abc,
       "p/yes"},
      {"case \"${x#[-a]}\" in bc) cat p/yes;; *) cat p/no;; esac", &hyphen,
       "p/yes"},
      {"case \"${x#[]a]}\" in bc) cat p/yes;; *) cat p/no;; esac", &closing,
       "p/yes"},
      {"if test -n \"${x#[-a]}\"; then cat p/yes; else cat p/no; fi",
       &excluded_set, "p/yes"},
      {"case \"${x#[^a]}\" in *) cat p/yes;; esac", &present, "p/yes"},
      // Preserve source offsets but look up the logical, continued name.
      {"case \"${MO\\\nDE:-fallback}\" in build) cat p/yes;; *) cat p/no;; "
       "esac",
       &mode, "p/yes"},
      {"if test \"${MO\\\nDE:-fallback}\" = build; then cat p/yes; else cat "
       "p/no; fi",
       &mode, "p/yes"},
      {"case \"${#MO\\\nDE}\" in 5) cat p/yes;; *) cat p/no;; esac", &mode,
       "p/yes"},
      // '=' and '!' are literal affixes, not command grammar or glob syntax.
      {"for y in p/a=$x; do cat \"$y\"; done", &b, "p/a=b"},
      {"for y in a; do cat p/a!$x; done", &b, "p/a!b"},
      {"case ${x-}! in *'!') cat p/yes;; *) cat p/no;; esac", nullptr, "p/yes"},
      // A retest following a direct transfer is unreachable even if its
      // outcome would depend on the unknown input. The tail must stay dead.
      {"for y in a; do case ${x:+b} in *) break ;;& b) cat p/no;; esac; cat "
       "p/dead; done; cat p/yes",
       nullptr, "p/yes"},
      {"for y in a b; do case ${x:+b} in *) continue ;;& b) cat p/no;; esac; "
       "cat p/dead; done; cat p/yes",
       &present, "p/yes"},
  };
  for (const auto &f : positives) {
    const std::string source = f.source;
    std::vector<std::string> paths;
    if (parse(source, f.entry) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid ||
        !predicate_paths(graph, paths) ||
        paths != std::vector<std::string>{std::string("/workspace/") + f.path})
      return fail("round four positive SAIR extension", source);
    if (f.entry == &mode) {
      unsigned reads = 0;
      for (uint32_t i = 0; i < graph.sair_operation_count; ++i) {
        const auto &op = graph.sair_operations[i];
        if (op.kind == SHELL_SAIR_SCALAR_READ) {
          ++reads;
          if (std::string(op.value, op.value_len) != "MODE")
            return fail("continued transform lost logical name", source);
        }
      }
      if (reads != 1)
        return fail("continued transform read inventory", source);
    }
  }
  const fixture negatives[] = {
      {"case \"${x:}\" in *) cat p/no;; esac", &abc, nullptr},
      {"case \"${x::}\" in *) cat p/no;; esac", nullptr, nullptr},
      {"case \"${x:1:}\" in *) cat p/no;; esac", &absent, nullptr},
      {"case \"${x::1/0}\" in *) cat p/no;; esac", &abc, nullptr},
      {"case \"${x::y=1}\" in *) cat p/no;; esac", &abc, nullptr},
      {"case \"${x#[a-z]}\" in *) cat p/no;; esac", &abc, nullptr},
      {"case \"${x#[[:alpha:]]}\" in *) cat p/no;; esac", &abc, nullptr},
      {"case \"${x/a*[a-z]/x}\" in *) cat p/no;; esac", &abc, nullptr},
      {"case \"${x/a/&}\" in *) cat p/no;; esac", &abc, nullptr},
      {"for y in ${x/a/a b}; do cat \"$y\"; done", &a, nullptr},
      {"for y in ${x/ /_}; do cat \"$y\"; done", &more_spaces, nullptr},
      {"for y in p/a=$x; do cat \"$y\"; done", nullptr, nullptr},
      {"for y in p/a!$x; do cat \"$y\"; done", nullptr, nullptr},
      {"for y in a; do case ${x:+b} in *) : ;;& b) cat p/no;; esac; done",
       nullptr, nullptr},
      {"if test -n \"${x#p:}\"; then cat p/yes; else cat p/no; fi", &nonempty,
       nullptr},
      {"if test -n \"${x#[-a]}\"; then cat p/yes; else cat p/no; fi", &nonempty,
       nullptr},
  };
  for (const auto &f : negatives) {
    const std::string source = f.source;
    if (parse(source, f.entry) == SHELL_DEP_OK || graph.node_count ||
        graph.edge_count || graph.sair_operation_count)
      return fail("round four unsafe specialization", source);
  }
  // The unresolved suffix is not equivalent to a proven empty path.
  // Source-only fallback must either retain all possible dependencies or
  // fail without publishing a specialized partial graph.
  const std::string unresolved =
      "for y in a; do case ${x:+b} in *) : ;;& b) cat p/maybe;; esac; "
      "done; cat p/after";
  shell_dep_entry_analysis_t analysis = SHELL_DEP_ENTRY_NONE;
  auto fallback = shell_dep_graph_parse_abstract_entry_or_source(
      unresolved.data(), unresolved.size(), "/workspace", &limits, nullptr, 0,
      &graph, &analysis);
  if (fallback == SHELL_DEP_OK) {
    std::vector<std::string> paths;
    if (analysis != SHELL_DEP_ENTRY_SOURCE_ONLY || graph.sair_operation_count ||
        graph.entry_scalar_count || graph.scalar_assignment_count ||
        !shell_dep_graph_validate(&graph).valid ||
        !predicate_paths(graph, paths) ||
        paths != std::vector<std::string>{"/workspace/p/maybe",
                                          "/workspace/p/after"})
      return fail("unknown retest incomplete source fallback", unresolved);
  } else if (analysis != SHELL_DEP_ENTRY_NONE || graph.node_count ||
             graph.edge_count || graph.sair_operation_count ||
             graph.entry_scalar_count || graph.scalar_assignment_count) {
    return fail("unknown retest partial publication", unresolved);
  }
  // Refine the unknown input of the transfer fixture: every concrete state
  // must still reach only the tail, and publish the same transfer count.
  const std::string control =
      "for y in a b; do case ${x:+b} in *) continue ;;& b) cat p/no;; esac; "
      "cat p/dead; done; cat p/yes";
  for (const auto *fact :
       {static_cast<const shell_dep_entry_scalar_t *>(nullptr), &absent, &empty,
        &a, &b, &present, &nonempty}) {
    std::vector<std::string> paths;
    if (parse(control, fact) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid ||
        !predicate_paths(graph, paths) ||
        paths != std::vector<std::string>{"/workspace/p/yes"})
      return fail("retest transfer entry refinement", control);
    unsigned transfers = 0;
    for (uint32_t i = 0; i < graph.sair_operation_count; ++i)
      transfers += graph.sair_operations[i].kind == SHELL_SAIR_LOOP_TRANSFER;
    if (transfers != 2)
      return fail("retest transfer occurrence count", control);
  }
  // A changed transfer cannot certify an otherwise ambiguous retest.
  std::string mutation = "for y in a; do case ${x:+b} in *) break ;;& b) cat "
                         "p/no;; esac; done; cat p/yes";
  if (parse(mutation) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("transfer retest mutation fixture", mutation);
  memcpy(&mutation[mutation.find("break")], ":    ", 5);
  if (shell_dep_graph_validate(&graph).valid)
    return fail("retained path survived removal of loop transfer", mutation);
  // Coordinated value/assignment mutation: a replacement that now emits
  // splitting whitespace cannot retain one for-list field.
  mutation = "for y in ${x// /_}; do :; done";
  if (parse(mutation, &spaces) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid ||
      graph.scalar_assignment_count != 1)
    return fail("replacement field mutation fixture", mutation);
  std::vector<shell_sair_operation_t> ops(graph.sair_operations,
                                          graph.sair_operations +
                                              graph.sair_operation_count);
  std::vector<shell_dep_scalar_assignment_t> assignments(
      graph.scalar_assignments,
      graph.scalar_assignments + graph.scalar_assignment_count);
  mutation[mutation.find("_}")] = ' ';
  unsigned replaced = 0;
  for (auto &op : ops) {
    if (op.kind == SHELL_SAIR_VALUE_COMPOSITION ||
        op.kind == SHELL_SAIR_SCALAR_ASSIGNMENT) {
      op.value = spaces.value;
      op.value_len = spaces.value_len;
      ++replaced;
    }
  }
  assignments[0].value = spaces.value;
  assignments[0].value_len = spaces.value_len;
  graph.sair_operations = ops.data();
  graph.scalar_assignments = assignments.data();
  if (replaced != 2 || shell_dep_graph_validate(&graph).valid)
    return fail("replacement splitting field accepted by validator", mutation);
  return true;
}

/* Round five: exact and abstract entry facts, with independent journal
 * validation at the newly admitted syntax boundaries. */
bool guarded_retests_and_entry_word_extensions(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_graph_t graph;
  const shell_dep_entry_scalar_t a = {"x", "a", 1, 1, SHELL_DEP_SCALAR_EXACT,
                                      0,   {}};
  const shell_dep_entry_scalar_t abc = {
      "x", "abcdef", 1, 6, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t aaa = {
      "x", "aaa", 1, 3, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t empty = {"x", "", 1, 0, SHELL_DEP_SCALAR_EXACT,
                                          0,   {}};
  const shell_dep_entry_scalar_t absent = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t present = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  const shell_dep_entry_scalar_t nonempty = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
  const shell_dep_entry_scalar_t nullish = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_NULLISH, 0, {}};
  const shell_dep_entry_scalar_t path = {
      "x", "p/a", 1, 3, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t utf8 = {
      "x", "p/\xc3\xa9", 1, 4, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t chinese = {
      "x", "\xe4\xb8\xad", 1, 3, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t malformed = {
      "x", "p/\xff", 1, 3, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t split = {
      "x", "p/\xc3\xa9 b", 1, 6, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t glob = {
      "x", "p/\xc3\xa9*", 1, 5, SHELL_DEP_SCALAR_EXACT, 0, {}};
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *entry = nullptr) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, entry,
        entry ? 1 : 0, &graph);
  };
  struct fixture {
    const char *source;
    const shell_dep_entry_scalar_t *entry;
    const char *path;
  };
  const fixture positives[] = {
      // A nested, proved transfer can cut off an ambiguous retest. An inner
      // loop's own break must not cut off the enclosing case (below).
      {"for y in a; do case ${x:+b} in *) if true; then break; fi ;;& b) cat "
       "p/no;; esac; done; cat p/yes",
       nullptr, "p/yes"},
      {"for y in a b; do case ${x:+b} in *) if false; then :; else continue; "
       "fi ;;& b) cat p/no;; esac; cat p/dead; done; cat p/yes",
       &present, "p/yes"},
      {"for y in a; do case ${x:+b} in *) case a in a) break;; esac ;;& b) cat "
       "p/no;; esac; done; cat p/yes",
       nullptr, "p/yes"},
      {"for y in a; do case ${x:+b} in *) ;& b) if true; then break; fi ;;& b) "
       "cat p/no;; esac; done; cat p/yes",
       nullptr, "p/yes"},
      // Syntactic one-field admission is not proof of total expansion.
      {"if test \"${x?required}\" = a; then cat p/yes; else cat p/no; fi", &a,
       "p/yes"},
      {"if [ \"${x:?required}\" = a ]; then cat p/yes; else cat p/no; fi", &a,
       "p/yes"},
      {"if test -z \"${x?required}\"; then cat p/yes; else cat p/no; fi",
       &empty, "p/yes"},
      {"if test -n \"${x:?required}\"; then cat p/yes; else cat p/no; fi",
       &nonempty, "p/yes"},
      {"if test \"${x?required}\" = \"${x?required}\"; then cat p/yes; else "
       "cat p/no; fi",
       &present, "p/yes"},
      // Literal operand data may be syntax in another context. In an
      // unquoted field the actual selected output still must be inert.
      {"case \"${x:-p/a=b!}\" in 'p/a=b!') cat p/yes;; *) cat p/no;; esac",
       &nullish, "p/yes"},
      {"case \"${x:-p/[a]}\" in 'p/[a]') cat p/yes;; *) cat p/no;; esac",
       &absent, "p/yes"},
      {"case ${x:+[a]} in ''|'[a]') cat p/yes;; *) cat p/no;; esac", nullptr,
       "p/yes"},
      {"for y in ${x:-p/*}; do cat \"$y\"; done", &path, "p/a"},
      {"for y in ${x:-p/a=b!}; do cat \"$y\"; done", &empty, "p/a=b!"},
      {"if test \"${x:-a?}\" = 'a?'; then cat p/yes; else cat p/no; fi",
       &absent, "p/yes"},
      // Logical source framing, retaining physical spans and logical names.
      {"case \"${\\\nx:-a}\" in a) cat p/yes;; *) cat p/no;; esac", &a,
       "p/yes"},
      {"case \"$\\\n{x:-a}\" in a) cat p/yes;; *) cat p/no;; esac", &empty,
       "p/yes"},
      {"case \"${x:\\\n-a}\" in a) cat p/yes;; *) cat p/no;; esac", &empty,
       "p/yes"},
      {"case \"${x#\\\n#a*}\" in '') cat p/yes;; *) cat p/no;; esac", &abc,
       "p/yes"},
      {"case \"${#\\\nx}\" in 6) cat p/yes;; *) cat p/no;; esac", &abc,
       "p/yes"},
      {"case \"${x/\\\n/a/b}\" in bbb) cat p/yes;; *) cat p/no;; esac", &aaa,
       "p/yes"},
      {"if test \"${\\\nx:\\\n-a}\" = a; then cat p/yes; else cat p/no; fi",
       &empty, "p/yes"},
      // Arithmetic colons inside parenthesized ternaries are not separators.
      {"case \"${x:(1?2:0):2}\" in cd) cat p/yes;; *) cat p/no;; esac", &abc,
       "p/yes"},
      {"if test \"${x:1:(0?1:2)}\" = bc; then cat p/yes; else cat p/no; fi",
       &abc, "p/yes"},
      {"case \"${x:(0?1/0:2):2}\" in cd) cat p/yes;; *) cat p/no;; esac", &abc,
       "p/yes"},
      {"case \"${x:(0?1:2):(1?2:3)}\" in cd) cat p/yes;; *) cat p/no;; esac",
       &abc, "p/yes"},
      {"if test -z \"${x:1:(1?0:2)}\"; then cat p/yes; else cat p/no; fi",
       &present, "p/yes"},
      // High bytes from an expansion are neither IFS bytes nor glob syntax
      // under C/POSIX or UTF-8. Do not claim a locale character count.
      {"for y in $x; do cat \"$y\"; done", &utf8, "p/\xc3\xa9"},
      {"for y in p/$x; do cat \"$y\"; done", &chinese, "p/\xe4\xb8\xad"},
      {"for y in a; do cat $x; done", &utf8, "p/\xc3\xa9"},
      {"for y in $x; do cat \"$y\"; done", &malformed, "p/\xff"},
      // A literal case-word tilde is admitted only after the whole-word
      // source scan excludes active tilde expansion.
      {"case ${x-}~ in *'~') cat p/yes;; *) cat p/no;; esac", nullptr, "p/yes"},
      {"case p~/$x in 'p~/a') cat p/yes;; *) cat p/no;; esac", &a, "p/yes"},
      {"case ~\"\"/$x in '~/a') cat p/yes;; *) cat p/no;; esac", &a, "p/yes"},
  };
  for (const auto &f : positives) {
    const std::string source = f.source;
    std::vector<std::string> paths;
    if (parse(source, f.entry) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid ||
        !predicate_paths(graph, paths) ||
        paths != std::vector<std::string>{std::string("/workspace/") + f.path})
      return fail("round five positive SAIR extension", source);
    if (source.find("\\\n") != std::string::npos) {
      unsigned reads = 0;
      for (uint32_t i = 0; i < graph.sair_operation_count; ++i) {
        const auto &op = graph.sair_operations[i];
        if (op.kind == SHELL_SAIR_SCALAR_READ) {
          ++reads;
          if (std::string(op.value, op.value_len) != "x" ||
              op.source_offset + op.source_length > source.size() ||
              source.substr(op.source_offset, op.source_length).find("\\\n") ==
                  std::string::npos)
            return fail("continued transform read name/span", source);
        }
      }
      if (reads != 1)
        return fail("continued transform read census", source);
    }
  }
  const fixture negatives[] = {
      {"for y in a; do case ${x:+b} in *) if false; then break; fi ;;& b) cat "
       "p/no;; esac; done",
       nullptr, nullptr},
      {"for y in a; do case ${x:+b} in *) for z in a; do break; done ;;& b) "
       "cat p/no;; esac; done",
       nullptr, nullptr},
      {"case ${x:+b} in *) if true; then :; fi ;;& b) cat p/no;; esac", nullptr,
       nullptr},
      {"if test -n \"${x:?required}\"; then cat p/no; fi", nullptr, nullptr},
      {"if test -n \"${x:?required}\"; then cat p/no; fi", &present, nullptr},
      {"if test -n \"${x:?required}\"; then cat p/no; fi", &empty, nullptr},
      {"if test -z \"${x?required}\"; then cat p/no; fi", &absent, nullptr},
      {"if test a = a -o \"${x:?required}\" = b; then cat p/no; fi", nullptr,
       nullptr},
      {"if test a = a -o \"${x:?required}\" = b; then cat p/no; fi", &present,
       nullptr},
      {"if test \"${x:?$(cat p/error)}\" = a; then cat p/no; fi", &a, nullptr},
      {"for y in ${x:-p/*}; do :; done", &empty, nullptr},
      {"for y in ${x:-p/[a]}; do :; done", &absent, nullptr},
      {"for y in ${x:+p/?}; do :; done", &nonempty, nullptr},
      {"case ${x:+[a]} in '[a]') cat p/a;; *) cat p/b;; esac", nullptr,
       nullptr},
      {"case \"${\\\nx:=a}\" in *) cat p/no;; esac", &absent, nullptr},
      {"case \"${x:\\\n?required}\" in *) cat p/no;; esac", &absent, nullptr},
      {"case \"${x:-a\\\n$y}\" in *) cat p/no;; esac", &absent, nullptr},
      {"case \"${x:(1?2/0:0):2}\" in *) cat p/no;; esac", &abc, nullptr},
      {"case \"${x:(1?y:0):2}\" in *) cat p/no;; esac", &abc, nullptr},
      {"case \"${x:(0?y=1:2):2}\" in *) cat p/no;; esac", &abc, nullptr},
      {"case \"${x:1?2:0:2}\" in *) cat p/no;; esac", &abc, nullptr},
      {"if test -z \"${x:1:(1?0:2)}\"; then cat p/no; fi", nullptr, nullptr},
      {"for y in $x; do :; done", &split, nullptr},
      {"for y in $x; do :; done", &glob, nullptr},
      {"for y in $x; do :; done", nullptr, nullptr},
      {"case ~/$x in *) cat p/no;; esac", &a, nullptr},
      {"case ~/\"\"$x in *) cat p/no;; esac", &a, nullptr},
      {"case p=~/$x in *) cat p/no;; esac", &a, nullptr},
      {"case p=a:~/$x in *) cat p/no;; esac", &a, nullptr},
      {"case ~/${x-} in *) cat p/no;; esac", nullptr, nullptr},
  };
  for (const auto &f : negatives) {
    const std::string source = f.source;
    if (parse(source, f.entry) == SHELL_DEP_OK || graph.node_count ||
        graph.edge_count || graph.sair_operation_count ||
        graph.entry_scalar_count || graph.scalar_assignment_count)
      return fail("round five unsafe specialization", source);
  }
  // Every refinement of the missing input must reach the same tail after
  // the nested transfer, and retain exactly one transfer occurrence.
  const std::string nested =
      "for y in a; do case ${x:+b} in *) if true; then break; fi ;;& "
      "b) cat p/no;; esac; done; cat p/yes";
  for (const auto *fact :
       {static_cast<const shell_dep_entry_scalar_t *>(nullptr), &absent, &empty,
        &a, &present, &nonempty, &nullish}) {
    std::vector<std::string> paths;
    if (parse(nested, fact) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid ||
        !predicate_paths(graph, paths) ||
        paths != std::vector<std::string>{"/workspace/p/yes"})
      return fail("nested retest entry refinement", nested);
    unsigned transfers = 0;
    for (uint32_t i = 0; i < graph.sair_operation_count; ++i)
      transfers += graph.sair_operations[i].kind == SHELL_SAIR_LOOP_TRANSFER;
    if (transfers != 1)
      return fail("nested retest transfer census", nested);
  }
  // A definite predicate outcome does not prove that expansion succeeds.
  // A source-only fallback must be labeled as such or fail atomically.
  const std::string unresolved =
      "if test -n \"${x:?required}\"; then cat p/yes; else cat p/no; fi";
  shell_dep_entry_analysis_t analysis = SHELL_DEP_ENTRY_NONE;
  auto fallback = shell_dep_graph_parse_abstract_entry_or_source(
      unresolved.data(), unresolved.size(), "/workspace", &limits, nullptr, 0,
      &graph, &analysis);
  if (fallback == SHELL_DEP_OK) {
    std::vector<std::string> paths;
    if (analysis != SHELL_DEP_ENTRY_SOURCE_ONLY || graph.entry_scalar_count ||
        graph.sair_operation_count || !shell_dep_graph_validate(&graph).valid ||
        !predicate_paths(graph, paths) ||
        paths !=
            std::vector<std::string>{"/workspace/p/no", "/workspace/p/yes"})
      return fail("unknown error-operator fallback", unresolved);
  } else if (analysis != SHELL_DEP_ENTRY_NONE || graph.node_count ||
             graph.edge_count || graph.sair_operation_count ||
             graph.entry_scalar_count)
    return fail("unknown error-operator partial publication", unresolved);
  // A source mutation with an unresolved, reached retest cannot validate
  // merely because the prefix is still internally consistent. Conversely,
  // a transfer out of the case really does make that retest unreachable.
  for (bool transfer : {false, true}) {
    std::string mutation =
        std::string("for y in a; do case ${x:+b} in *) if true; then ") +
        (transfer ? "break" : ":") +
        "; fi ;;  b) cat p/no;; esac; done; cat p/yes";
    if (parse(mutation) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid)
      return fail("retest prefix mutation fixture", mutation);
    mutation[mutation.find(";;  b") + 2] = '&';
    if (shell_dep_graph_validate(&graph).valid != transfer)
      return fail("retest prefix validation requires escaping transfer",
                  mutation);
  }
  // Keep the original claimed selector bytes and spans, but turn a
  // canceled tilde prefix into an active HOME expansion.
  std::string mutation =
      "case ~\"\"/$x in '~/a') cat p/yes;; *) cat p/no;; esac";
  if (parse(mutation, &a) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("tilde mutation fixture", mutation);
  memcpy(&mutation[mutation.find("~\"\"/")], "~/\"\"", 4);
  if (shell_dep_graph_validate(&graph).valid)
    return fail("active tilde retained as literal", mutation);
  // Weaken an entry fact on a retained abstract predicate. Its truth
  // proof alone is not enough: totality must be reconstructed too.
  auto weakened = nonempty;
  if (parse(unresolved, &weakened) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("error operator entry mutation fixture", unresolved);
  weakened.kind = SHELL_DEP_SCALAR_PRESENT;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("potential expansion error accepted by validator", unresolved);
  // Change the literal fallback and corresponding recorded values together.
  // The graph is still locally consistent but the iteration can now glob.
  mutation = "for y in ${x:-p/a}; do :; done";
  if (parse(mutation, &absent) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid ||
      graph.scalar_assignment_count != 1)
    return fail("alternate glob mutation fixture", mutation);
  std::vector<shell_sair_operation_t> ops(graph.sair_operations,
                                          graph.sair_operations +
                                              graph.sair_operation_count);
  std::vector<shell_dep_scalar_assignment_t> assignments(
      graph.scalar_assignments,
      graph.scalar_assignments + graph.scalar_assignment_count);
  mutation[mutation.find("p/a") + 2] = '*';
  unsigned replaced = 0;
  for (auto &op : ops) {
    if (op.kind == SHELL_SAIR_VALUE_COMPOSITION ||
        op.kind == SHELL_SAIR_SCALAR_ASSIGNMENT) {
      op.value = "p/*";
      op.value_len = 3;
      ++replaced;
    }
  }
  assignments[0].value = "p/*";
  assignments[0].value_len = 3;
  graph.sair_operations = ops.data();
  graph.scalar_assignments = assignments.data();
  if (replaced != 2 || shell_dep_graph_validate(&graph).valid)
    return fail("alternate glob retained as one field", mutation);
  return true;
}

/* Round six: distinguish source syntax, emitted bytes and unreachable
 * pattern evaluations. Every admitted graph must validate independently. */
bool inert_fields_and_skipped_case_patterns(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_graph_t graph;
  const shell_dep_entry_scalar_t a = {"x", "a", 1, 1, SHELL_DEP_SCALAR_EXACT,
                                      0,   {}};
  const shell_dep_entry_scalar_t absent = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t empty = {"x", "", 1, 0, SHELL_DEP_SCALAR_EXACT,
                                          0,   {}};
  const shell_dep_entry_scalar_t present = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  const shell_dep_entry_scalar_t nonempty = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
  const shell_dep_entry_scalar_t path = {
      "x", "p/a", 1, 3, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t bracket = {
      "x", "[a", 1, 2, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t open = {"x", "[", 1, 1, SHELL_DEP_SCALAR_EXACT,
                                         0,   {}};
  const shell_dep_entry_scalar_t excluded = {
      "x", "[", 1, 1, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 0, {}};
  const shell_dep_entry_scalar_t controls = {
      "x", "p/a\r\v\f\x01\x7f", 1, 8, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t slash = {
      "x", "p/a\\b]", 1, 6, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t glob = {
      "x", "p/a\\*", 1, 5, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t split = {
      "x", "p/a\t", 1, 4, SHELL_DEP_SCALAR_EXACT, 0, {}};
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *entry = nullptr) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, entry,
        entry ? 1 : 0, &graph);
  };
  struct fixture {
    const char *source;
    const shell_dep_entry_scalar_t *entry;
    const char *path;
  };
  const fixture positives[] = {
      // Literal operand punctuation is data inside the expansion, not a
      // command connector, redirect, or comment in the surrounding list.
      {"case \"${x:-#a}\" in '#a') cat p/yes;; *) cat p/no;; esac", &absent,
       "p/yes"},
      {"case \"${x:-a;&|<>}\" in 'a;&|<>') cat p/yes;; *) cat p/no;; esac",
       &empty, "p/yes"},
      {"case ${x:+a;&|<>} in ''|'a;&|<>') cat p/yes;; *) cat p/no;; esac",
       nullptr, "p/yes"},
      {"if test \"${x:-a;&|<>}\" = 'a;&|<>'; then cat p/yes; else cat p/no; fi",
       &absent, "p/yes"},
      {"for y in ${x:-p/a#b}; do cat \"$y\"; done", &empty, "p/a#b"},
      // Wildcards in literal replacement text do not participate in the
      // matching pattern; only emitted unquoted output must be field-inert.
      {"case \"${x/a/*?[]#}\" in '*?[]#') cat p/yes;; *) cat p/no;; esac", &a,
       "p/yes"},
      {"if test \"${x/a/*?[]#}\" = '*?[]#'; then cat p/yes; else cat p/no; fi",
       &a, "p/yes"},
      {"for y in ${x/z/*}; do cat \"$y\"; done", &path, "p/a"},
      {"for y in ${x/a/a]}; do cat \"$y\"; done", &path, "p/a]"},
      {"if test -n \"${x/a/*}\"; then cat p/yes; else cat p/no; fi", &nonempty,
       "p/yes"},
      // An opening bracket is a literal member, not the start of a
      // nested bracket construct unless followed by :, . or =.
      {"case \"${x#[[]}\" in a) cat p/yes;; *) cat p/no;; esac", &bracket,
       "p/yes"},
      {"case \"${x#[[]*}\" in a) cat p/yes;; *) cat p/no;; esac", &bracket,
       "p/yes"},
      {"case \"$x\" in [[]) cat p/yes;; *) cat p/no;; esac", &open, "p/yes"},
      {"case ${x:+[} in ''|[[]) cat p/yes;; *) cat p/no;; esac", nullptr,
       "p/yes"},
      {"if test -n \"${x#[[]}\"; then cat p/yes; else cat p/no; fi", &excluded,
       "p/yes"},
      // A raw tilde is only admitted if the complete word cancels or
      // never starts its expansion. Source glob and brace syntax remain out.
      {"for y in p~/$x; do cat \"$y\"; done", &a, "p~/a"},
      {"for y in p/${x}~; do cat \"$y\"; done", &a, "p/a~"},
      {"for y in a; do cat p~/$x; done", &a, "p~/a"},
      // A closing bracket cannot initiate a glob. An interior # is not
      // a comment, and a high source byte contributes its original byte.
      {"for y in p/#$x; do cat \"$y\"; done", &a, "p/#a"},
      {"for y in p/]$x; do cat \"$y\"; done", &a, "p/]a"},
      {"case ${x-}# in *'#') cat p/yes;; *) cat p/no;; esac", nullptr, "p/yes"},
      {"for y in p/\xc3\xa9$x; do cat \"$y\"; done", &a,
       "p/\xc3\xa9"
       "a"},
      {"for y in p/\xff$x; do cat \"$y\"; done", &a,
       "p/\xff"
       "a"},
      // Expansion-produced controls, backslashes and ] are data, not
      // source escapes; only the default IFS bytes and glob syntax matter.
      {"for y in $x; do cat \"$y\"; done", &controls, "p/a\r\v\f\x01\x7f"},
      {"for y in $x; do cat \"$y\"; done", &slash, "p/a\\b]"},
      {"for y in a; do cat $x; done", &slash, "p/a\\b]"},
      // Logical unknown name: empty alternate is constant on all states.
      {"case \"${MO\\\nDE:+}\" in '') cat p/yes;; *) cat p/no;; esac", nullptr,
       "p/yes"},
      {"case \"${MO\\\nDE+}\" in '') cat p/yes;; *) cat p/no;; esac", nullptr,
       "p/yes"},
      // A matched arm suppresses expansion/matching of subsequent patterns,
      // including a later alternative of that same arm.
      {"case ${x-} in *) cat p/yes;; [a-z]) cat p/no;; esac", nullptr, "p/yes"},
      {"case ${x-} in *) cat p/yes;; [[:ascii:]]) cat p/no;; esac", nullptr,
       "p/yes"},
      {"case ${x-} in *) cat p/yes;; \"$y\"?*) cat p/no;; esac", nullptr,
       "p/yes"},
      {"case ${x-} in *|\"$y\") cat p/yes;; esac", nullptr, "p/yes"},
      {"case ${x-} in *|[a-z]) cat p/yes;; esac", nullptr, "p/yes"},
      {"case ${x-} in *) ;& \"$y\") cat p/yes;; esac", nullptr, "p/yes"},
      {"case ${x-} in *) ;& [a-z]) cat p/yes;; esac", nullptr, "p/yes"},
      {"for y in a; do case ${x-} in *) if true; then break; fi ;;& \"$z\") "
       "cat p/no;; esac; done; cat p/yes",
       nullptr, "p/yes"},
  };
  for (const auto &f : positives) {
    const std::string source = f.source;
    std::vector<std::string> paths;
    if (parse(source, f.entry) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid ||
        !predicate_paths(graph, paths) ||
        paths != std::vector<std::string>{std::string("/workspace/") + f.path})
      return fail("round six positive SAIR extension", source);
    unsigned mode_reads = 0;
    for (uint32_t i = 0; i < graph.sair_operation_count; ++i) {
      const auto &op = graph.sair_operations[i];
      if (op.kind != SHELL_SAIR_SCALAR_READ)
        continue;
      const std::string name(op.value, op.value_len);
      if (name == "MODE") {
        ++mode_reads;
        if (source.substr(op.source_offset, op.source_length).find("\\\n") ==
            std::string::npos)
          return fail("continued alternate physical source span", source);
      }
      if ((source.find("\"$y\")") != std::string::npos && name == "y") ||
          (source.find("\"$z\")") != std::string::npos && name == "z"))
        return fail("skipped pattern reported as a scalar read", source);
    }
    if (source.find("MO\\\nDE") != std::string::npos && mode_reads != 1)
      return fail("continued alternate logical read census", source);
  }
  const fixture negatives[] = {
      {"case \"${x:-$(cat p/no)}\" in *) :;; esac", &absent, nullptr},
      {"case \"${x:-a:~}\" in *) :;; esac", &absent, nullptr},
      {"for y in ${x/a/*}; do :; done", &path, nullptr},
      {"for y in ${x/a/a?}; do :; done", &path, nullptr},
      {"for y in ${x/a/a[b]}; do :; done", &path, nullptr},
      {"case \"${x/a/&}\" in *) :;; esac", &a, nullptr},
      {"case \"${x/a*[a-z]/x}\" in *) :;; esac", &a, nullptr},
      {"case \"${x#[[:alpha:]]}\" in *) :;; esac", &bracket, nullptr},
      {"case \"${x#[[.a.]]}\" in *) :;; esac", &bracket, nullptr},
      {"case \"${x#[[=a=]]}\" in *) :;; esac", &bracket, nullptr},
      {"case \"${x#[a-z]}\" in *) :;; esac", &bracket, nullptr},
      {"for y in ~/$x; do :; done", &a, nullptr},
      {"for y in p=~/$x; do :; done", &a, nullptr},
      {"for y in p=a:~/$x; do :; done", &a, nullptr},
      {"for y in p~/$x*; do :; done", &a, nullptr},
      {"for y in p/[$x]; do :; done", &a, nullptr},
      {"for y in p/\xc3\xa9$x*; do :; done", &a, nullptr},
      {"for y in $x; do :; done", &glob, nullptr},
      {"for y in $x; do :; done", &split, nullptr},
      {"case \"${I\\\nFS:+}\" in '') :;; esac", nullptr, nullptr},
      {"case \"${MO\\\nDE:+a}\" in a) :;; *) cat p/no;; esac", nullptr,
       nullptr},
      {"case ${x-} in \"$y\"|*) :;; esac", nullptr, nullptr},
      {"case ${x-} in [a-z]) :;; *) :;; esac", nullptr, nullptr},
      {"case ${x-} in *) :;;& \"$y\") :;; esac", nullptr, nullptr},
      {"case ${x-} in *) :;; +(a)?) :;; esac", nullptr, nullptr},
      {"case ${x-} in *) :;; $(cat p/no)) :;; esac", nullptr, nullptr},
      {"case ${x-} in *) :;; ${bad) :;; esac", nullptr, nullptr},
  };
  for (const auto &f : negatives) {
    const std::string source = f.source;
    if (parse(source, f.entry) == SHELL_DEP_OK || graph.node_count ||
        graph.edge_count || graph.sair_operation_count ||
        graph.scalar_assignment_count || graph.entry_scalar_count)
      return fail("round six unsafe specialization", source);
  }
  // Refine the unknown selector and require identical observations. A
  // skipped pattern does not need an entry fact even under nounset.
  const std::string skipped = "case ${x-} in *|\"$y\") cat p/yes;; esac";
  for (const auto *fact :
       {static_cast<const shell_dep_entry_scalar_t *>(nullptr), &absent, &empty,
        &a, &present, &nonempty}) {
    std::vector<std::string> paths;
    if (parse(skipped, fact) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid ||
        !predicate_paths(graph, paths) ||
        paths != std::vector<std::string>{"/workspace/p/yes"})
      return fail("skipped pattern entry refinement", skipped);
  }
  // An unknown selector that can choose different arms must not become
  // deterministic merely because one later pattern can be skipped.
  const std::string uncertain =
      "case ${x:+a} in a) cat p/a;; *) cat p/b;; \"$y\") cat p/c;; esac";
  if (parse(uncertain) == SHELL_DEP_OK || graph.node_count ||
      graph.edge_count || graph.sair_operation_count ||
      graph.entry_scalar_count)
    return fail("ambiguous selection became deterministic", uncertain);
  shell_dep_entry_analysis_t analysis;
  const auto status = shell_dep_graph_parse_abstract_entry_or_source(
      uncertain.data(), uncertain.size(), "/workspace", &limits, nullptr, 0,
      &graph, &analysis);
  if (status == SHELL_DEP_OK) {
    std::vector<std::string> paths;
    if (analysis != SHELL_DEP_ENTRY_SOURCE_ONLY || graph.sair_operation_count ||
        graph.entry_scalar_count || !shell_dep_graph_validate(&graph).valid ||
        !predicate_paths(graph, paths) ||
        std::find(paths.begin(), paths.end(), "/workspace/p/a") ==
            paths.end() ||
        std::find(paths.begin(), paths.end(), "/workspace/p/b") == paths.end())
      return fail("ambiguous selection lost possible dependencies", uncertain);
  } else if (graph.node_count || graph.edge_count ||
             graph.sair_operation_count || graph.scalar_assignment_count ||
             graph.entry_scalar_count) {
    return fail("ambiguous selection published a partial graph", uncertain);
  }
  // Changing a terminator may make an unsupported pattern reachable. The
  // unchanged source offsets and command records cannot prove this retest.
  std::string mutation =
      "case ${x-} in *) cat p/yes ;;  \"$y\") cat p/no;; esac";
  if (parse(mutation) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("skipped pattern mutation fixture", mutation);
  mutation[mutation.find(";;  ") + 2] = '&';
  if (shell_dep_graph_validate(&graph).valid)
    return fail("reached dynamic retest accepted", mutation);
  // A canceled tilde prefix must not become an active one while keeping
  // its previously claimed literal iteration value.
  mutation = "for y in ~\"\"/$x; do :; done";
  if (parse(mutation, &a) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("argument tilde mutation fixture", mutation);
  memcpy(&mutation[mutation.find("~\"\"/")], "~/\"\"", 4);
  if (shell_dep_graph_validate(&graph).valid)
    return fail("active argument tilde retained as literal", mutation);
  // A new replacement wildcard is safe only when not emitted, or quoted.
  // Mutate both assignment and composition to keep them locally consistent.
  mutation = "for y in ${x/a/a}; do :; done";
  if (parse(mutation, &path) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid ||
      graph.scalar_assignment_count != 1)
    return fail("replacement wildcard mutation fixture", mutation);
  std::vector<shell_sair_operation_t> ops(graph.sair_operations,
                                          graph.sair_operations +
                                              graph.sair_operation_count);
  std::vector<shell_dep_scalar_assignment_t> assignments(
      graph.scalar_assignments,
      graph.scalar_assignments + graph.scalar_assignment_count);
  mutation[mutation.find("/a}") + 1] = '*';
  unsigned replaced = 0;
  for (auto &op : ops) {
    if (op.kind == SHELL_SAIR_VALUE_COMPOSITION ||
        op.kind == SHELL_SAIR_SCALAR_ASSIGNMENT) {
      op.value = "p/*";
      op.value_len = 3;
      ++replaced;
    }
  }
  assignments[0].value = "p/*";
  assignments[0].value_len = 3;
  graph.sair_operations = ops.data();
  graph.scalar_assignments = assignments.data();
  if (replaced != 2 || shell_dep_graph_validate(&graph).valid)
    return fail("emitted wildcard accepted as an exact field", mutation);
  return true;
}

/* Round seven: logical identity, unreachable evaluations and literal data
 * must agree at construction and independent journal validation. */
bool continued_abstract_names_and_literal_transforms(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_graph_t graph;
  const shell_dep_entry_scalar_t empty = {"x", "", 1, 0, SHELL_DEP_SCALAR_EXACT,
                                          0,   {}};
  const shell_dep_entry_scalar_t absent = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t a = {"x", "a", 1, 1, SHELL_DEP_SCALAR_EXACT,
                                      0,   {}};
  const shell_dep_entry_scalar_t amp = {"x", "&b", 1, 2, SHELL_DEP_SCALAR_EXACT,
                                        0,   {}};
  const shell_dep_entry_scalar_t semicolon = {
      "x", ";a", 1, 2, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t bracket = {
      "x", "]a", 1, 2, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t star = {
      "x", "*a", 1, 2, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t question = {
      "x", "a?", 1, 2, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t multiline = {
      "x", "a\nbc", 1, 4, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t present = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  const shell_dep_entry_scalar_t nonempty = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
  const shell_dep_entry_scalar_t excludes = {
      "x", "a", 1, 1, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 0, {}};
  const shell_dep_entry_scalar_t no_star = {
      "x", "*", 1, 1, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 0, {}};
  const shell_dep_entry_scalar_t no_wildcards = {
      "x", "*", 1, 1, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 1, {{"?", 1}}};
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *entry = nullptr) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, entry,
        entry ? 1 : 0, &graph);
  };
  struct fixture {
    const char *source;
    const shell_dep_entry_scalar_t *entry;
    const char *path;
  };
  const fixture positives[] = {
      // A continued spelling borrows the known logical name, never a
      // temporary decoded buffer or a made-up value for an omitted fact.
      {"if test -n \"${x\\\n}\"; then cat p/yes; else cat p/no; fi", &nonempty,
       "p/yes"},
      {"case \"${x\\\n}\" in *) cat p/yes;; esac", &present, "p/yes"},
      {"if test \"${x\\\n}\" = \"$x\"; then cat p/yes; else cat p/no; fi",
       &present, "p/yes"},
      {"case \"${x\\\n:+a}\" in ''|a) cat p/yes;; esac", &present, "p/yes"},
      {"if test \"${x\\\n}\" != a; then cat p/yes; else cat p/no; fi",
       &excludes, "p/yes"},
      // Selection operands are literal bytes, including newlines and high
      // bytes. A category proof must cover all feasible initial states.
      {"case \"${x:-\xc3\xa5}\" in \xc3\xa5) cat p/yes;; *) cat p/no;; esac",
       &empty, "p/yes"},
      {"case ${x:+\xc3\xa5} in ''|\xc3\xa5) cat p/yes;; esac", nullptr,
       "p/yes"},
      {"case ${x:+a\nb} in ''|$'a\\nb') cat p/yes;; esac", nullptr, "p/yes"},
      {"case \"${x:-a\nb}\" in $'a\\nb') cat p/yes;; *) cat p/no;; esac",
       &absent, "p/yes"},
      {"if test \"${x:-a\nb}\" = $'a\\nb'; then cat p/yes; else cat p/no; fi",
       &empty, "p/yes"},
      {"for y in ${x:-p/\xc3\xa9}; do cat \"$y\"; done", &empty, "p/\xc3\xa9"},
      {"case \"${x:-\xff}\" in $'\\xff') cat p/yes;; *) cat p/no;; esac",
       &empty, "p/yes"},
      // Replacement data has different semantics from its ASCII matching
      // pattern; ampersand in replacement text remains excluded.
      {"case \"${x/a/;|<>}\" in ';|<>') cat p/yes;; *) cat p/no;; esac", &a,
       "p/yes"},
      {"case \"${x/a/\xc3\xa5}\" in \xc3\xa5) cat p/yes;; *) cat p/no;; esac",
       &a, "p/yes"},
      {"case \"${x/a/a\nb}\" in $'a\\nb') cat p/yes;; *) cat p/no;; esac", &a,
       "p/yes"},
      {"if test \"${x/a/\xc3\xa5}\" = \xc3\xa5; then cat p/yes; else cat p/no; "
       "fi",
       &a, "p/yes"},
      {"for y in ${x/a/p/\xc3\xa9;}; do cat \"$y\"; done", &a, "p/\xc3\xa9;"},
      // Ordinary ASCII pattern punctuation is literal, including & and ].
      {"case \"${x/&/a}\" in ab) cat p/yes;; *) cat p/no;; esac", &amp,
       "p/yes"},
      {"case \"${x#;}\" in a) cat p/yes;; *) cat p/no;; esac", &semicolon,
       "p/yes"},
      {"case \"${x#]}\" in a) cat p/yes;; *) cat p/no;; esac", &bracket,
       "p/yes"},
      {"case \"${x/]/b}\" in ba) cat p/yes;; *) cat p/no;; esac", &bracket,
       "p/yes"},
      {"case \"${x#a\nb}\" in c) cat p/yes;; *) cat p/no;; esac", &multiline,
       "p/yes"},
      // An active star and a literal star inside an explicit set are not
      // interchangeable. Longest fixed-width trims retain finite inverses.
      {"case \"${x#[*?]}\" in a) cat p/yes;; *) cat p/no;; esac", &star,
       "p/yes"},
      {"case \"${x%%[*?]}\" in a) cat p/yes;; *) cat p/no;; esac", &question,
       "p/yes"},
      {"if test -n \"${x##[*]}\"; then cat p/yes; else cat p/no; fi", &no_star,
       "p/yes"},
      {"if test -n \"${x%%[*?]}\"; then cat p/yes; else cat p/no; fi",
       &no_wildcards, "p/yes"},
      // Neither a skipped error operator nor a skipped constant arithmetic
      // fragment evaluates, and no skipped scalar read is published.
      {"case ${x-} in *|\"${y:?required}\") cat p/yes;; esac", nullptr,
       "p/yes"},
      {"case ${x-} in *) ;& \"${y:(1?2:0)}\") cat p/yes;; esac", nullptr,
       "p/yes"},
      {"case ${x-} in *|\"$((1+2))\") cat p/yes;; esac", nullptr, "p/yes"},
      {"case ${x-} in *) ;& \"$((0?1/0:2))\") cat p/yes;; esac", nullptr,
       "p/yes"},
      // ANSI-C syntax itself protects its literal contribution, but does
      // not protect an adjacent unquoted unknown parameter contribution.
      {"if test -n $'p/'\"${x-}\"; then cat p/yes; else cat p/no; fi", nullptr,
       "p/yes"},
      {"if test -n \"${x-}\"$'p/'; then cat p/yes; else cat p/no; fi", nullptr,
       "p/yes"},
      {"if test -n $' \\t'\"${x-}\"; then cat p/yes; else cat p/no; fi",
       nullptr, "p/yes"},
  };
  for (const auto &f : positives) {
    const std::string source = f.source;
    std::vector<std::string> paths;
    if (parse(source, f.entry) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid ||
        !predicate_paths(graph, paths) ||
        paths != std::vector<std::string>{std::string("/workspace/") + f.path})
      return fail("round seven positive SAIR extension", source);
    unsigned continued_reads = 0;
    for (uint32_t i = 0; i < graph.sair_operation_count; ++i) {
      const auto &op = graph.sair_operations[i];
      if (op.kind != SHELL_SAIR_SCALAR_READ)
        continue;
      const std::string name(op.value, op.value_len);
      if (source.find("case ${x-} in") == 0 && name == "y")
        return fail("skipped transform reported a scalar read", source);
      if (source.substr(op.source_offset, op.source_length).find("\\\n") !=
          std::string::npos) {
        if (name != "x")
          return fail("continued scalar read has a physical name", source);
        ++continued_reads;
      }
    }
    if (source.find("${x\\\n") != std::string::npos) {
      const unsigned expected_reads =
          source.find(" = \"$x\"") == std::string::npos ? 1 : 2;
      if (continued_reads != expected_reads)
        return fail("continued scalar read census", source);
    }
  }
  const fixture negatives[] = {
      {"if test -n \"${x\\\n}\"; then cat p/yes; else cat p/no; fi", nullptr,
       nullptr},
      {"if test -n \"${x\\\n}\"; then cat p/yes; else cat p/no; fi", &present,
       nullptr},
      {"if test \"${x\\\n}\" = \"$y\"; then cat p/yes; else cat p/no; fi",
       &present, nullptr},
      {"case ${x:+\xc3\xa5} in \xc3\xa5) cat p/yes;; *) cat p/no;; esac",
       nullptr, nullptr},
      {"for y in ${x:-p/a\nb}; do :; done", &empty, nullptr},
      {"for y in ${x/a/a\nb}; do :; done", &a, nullptr},
      {"case \"${x/a/&}\" in *) :;; esac", &a, nullptr},
      {"case \"${x/a/a&b}\" in *) :;; esac", &a, nullptr},
      {"case \"${x#[a-z]}\" in *) :;; esac", &a, nullptr},
      {"if test -n \"${x##[?]}\"; then cat p/yes; else cat p/no; fi", &no_star,
       nullptr},
      {"case \"${x:?\xc3\xa5}\" in *) :;; esac", nullptr, nullptr},
      {"case ${x-} in \"${y:?required}\"|*) :;; esac", nullptr, nullptr},
      {"case ${x-} in \"$((1+2))\") :;; *) :;; esac", nullptr, nullptr},
      {"case ${x-} in *) :;;& \"${y:?required}\") :;; esac", nullptr, nullptr},
      {"case ${x-} in *|\"${y:=a}\") :;; esac", nullptr, nullptr},
      {"case ${x-} in *) :;;& \"$((y+1))\") :;; esac", nullptr, nullptr},
      {"case ${x-} in *|\"$((y=1))\") :;; esac", nullptr, nullptr},
      {"case ${x-} in *) :;;& \"$((1/0))\") :;; esac", nullptr, nullptr},
      {"case ${x-} in *|\"$(cat p/no)\") :;; esac", nullptr, nullptr},
      {"if test -n $''\"${x-}\"; then cat p/yes; else cat p/no; fi", nullptr,
       nullptr},
      {"if test -n $'p/'${x-}; then cat p/yes; else cat p/no; fi", nullptr,
       nullptr},
      {"if test -n \"${x-}\"$'!'; then cat p/yes; else cat p/no; fi", nullptr,
       nullptr},
  };
  for (const auto &f : negatives) {
    const std::string source = f.source;
    if (parse(source, f.entry) == SHELL_DEP_OK || graph.node_count ||
        graph.edge_count || graph.sair_operation_count ||
        graph.scalar_assignment_count || graph.entry_scalar_count)
      return fail("round seven unsafe specialization", source);
  }
  // Refine a genuinely omitted environment fact to each representative
  // category. The proof and its dependency observations must persist.
  const std::string invariant =
      "case ${x:+a\nb} in ''|$'a\\nb') cat p/yes;; esac";
  for (const auto *fact :
       {static_cast<const shell_dep_entry_scalar_t *>(nullptr), &absent, &empty,
        &a, &present, &nonempty}) {
    std::vector<std::string> paths;
    if (parse(invariant, fact) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid ||
        !predicate_paths(graph, paths) ||
        paths != std::vector<std::string>{"/workspace/p/yes"})
      return fail("multiline alternate refinement", invariant);
  }
  // Weaken the abstract fact while retaining the external graph's proof.
  std::string mutation =
      "if test -n \"${x\\\n}\"; then cat p/yes; else cat p/no; fi";
  if (parse(mutation, &nonempty) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("continued proof mutation fixture", mutation);
  graph.entry_scalars = &present;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("continued proof accepted with weakened fact", mutation);
  // A finite inverse for literal [*] cannot prove nonemptiness after the
  // pattern changes to [?] with the same source and journal framing.
  mutation = "if test -n \"${x##[*]}\"; then cat p/yes; else cat p/no; fi";
  if (parse(mutation, &no_star) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("literal set mutation fixture", mutation);
  mutation[mutation.find("[*]") + 1] = '?';
  if (shell_dep_graph_validate(&graph).valid)
    return fail("different literal set accepted with old exclusion", mutation);
  // A skipped transformation is not necessarily safe to evaluate; turn
  // the earlier arm's terminator into a retest without moving offsets.
  mutation =
      "case ${x-} in *) cat p/yes ;;  \"${y:?required}\") cat p/no;; esac";
  if (parse(mutation) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("skipped transform mutation fixture", mutation);
  mutation[mutation.find(";;  ") + 2] = '&';
  if (shell_dep_graph_validate(&graph).valid)
    return fail("reached error operator accepted after retest mutation",
                mutation);
  return true;
}

/* Round eight: prove newly admitted patterns and transformations without
 * consulting the host environment or pretending an omitted fact is unset. */
bool empty_patterns_and_constant_case_patterns(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_graph_t graph;
  const shell_dep_entry_scalar_t empty = {"x", "", 1, 0, SHELL_DEP_SCALAR_EXACT,
                                          0,   {}};
  const shell_dep_entry_scalar_t absent = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t a = {"x", "a", 1, 1, SHELL_DEP_SCALAR_EXACT,
                                      0,   {}};
  const shell_dep_entry_scalar_t slash = {
      "x", "p/z/z", 1, 5, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t two = {"x", "2", 1, 1, SHELL_DEP_SCALAR_EXACT,
                                        0,   {}};
  const shell_dep_entry_scalar_t tilde = {
      "x", "a~b", 1, 3, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t utf8 = {"x",
                                         "\xc3\xa9"
                                         "a\xc3\xa5",
                                         1,
                                         5,
                                         SHELL_DEP_SCALAR_EXACT,
                                         0,
                                         {}};
  const shell_dep_entry_scalar_t utf8_short = {
      "x", "\xc3\xa9", 1, 2, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t malformed = {
      "x", "\xc3\xa9\xff", 1, 3, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const shell_dep_entry_scalar_t present = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  const shell_dep_entry_scalar_t nonempty = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
  const shell_dep_entry_scalar_t nullish = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_NULLISH, 0, {}};
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *entry = nullptr) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, entry,
        entry ? 1 : 0, &graph);
  };
  struct fixture {
    const char *source;
    const shell_dep_entry_scalar_t *entry;
    const char *path;
  };
  const fixture positives[] = {
      // Empty unanchored patterns are identities, including global mode.
      {"case \"${x/}\" in a) cat p/yes;; esac", &a, "p/yes"},
      {"case \"${x//}\" in a) cat p/yes;; esac", &a, "p/yes"},
      {"case \"${x///z}\" in a) cat p/yes;; esac", &a, "p/yes"},
      {"case \"${x///z}\" in '') cat p/yes;; esac", &empty, "p/yes"},
      {"if test \"${x/}\" = \"$x\"; then cat p/yes; else cat p/no; fi",
       &present, "p/yes"},
      {"if test \"${x//}\" = \"$x\"; then cat p/yes; else cat p/no; fi",
       &present, "p/yes"},
      {"for y in p/${x//}; do cat \"$y\"; done", &a, "p/a"},
      // The slash immediately after global mode belongs to the pattern.
      // It is not the separator of a zero-width global replacement.
      {"case \"${x///}\" in pzz) cat p/yes;; esac", &slash, "p/yes"},
      {"case \"${x///z}\" in p) cat p/yes;; esac", &slash, "p/yes"},
      {"case \"${x///z/w}\" in pww) cat p/yes;; esac", &slash, "p/yes"},
      {"case \"${x////_}\" in p_z_z) cat p/yes;; esac", &slash, "p/yes"},
      {"if test \"${x/////}\" = \"$x\"; then cat p/yes; else cat p/no; fi",
       &present, "p/yes"},
      {"for y in p/${x///z/w}; do cat \"$y\"; done", &slash, "p/pww"},
      // An anchored empty pattern inserts once, even on an empty scalar.
      {"case \"${x/#/p/}\" in p/a) cat p/yes;; esac", &a, "p/yes"},
      {"case \"${x/%/.txt}\" in a.txt) cat p/yes;; esac", &a, "p/yes"},
      {"case \"${x/#/a}\" in a) cat p/yes;; esac", &empty, "p/yes"},
      {"case \"${x/%/a}\" in a) cat p/yes;; esac", &empty, "p/yes"},
      {"if test -n \"${x/#/p/}\"; then cat p/yes; else cat p/no; fi", &present,
       "p/yes"},
      {"if test -z \"${x/%/a}\"; then cat p/no; else cat p/yes; fi", &present,
       "p/yes"},
      {"for y in ${x/#/p/}; do cat \"$y\"; done", &a, "p/a"},
      {"if test \"${x/#/}\" = \"$x\"; then cat p/yes; else cat p/no; fi",
       &present, "p/yes"},
      // Pure arithmetic patterns do not depend on the current scalar state.
      {"case \"$x\" in \"$((1+1))\") cat p/yes;; *) cat p/no;; esac", &two,
       "p/yes"},
      {"case \"$x\" in $((1+1))) cat p/yes;; *) cat p/no;; esac", &two,
       "p/yes"},
      {"case \"$x\" in $((1))*) cat p/no;; $((1+1))*) cat p/yes;; esac", &two,
       "p/yes"},
      {"case ${x:+2} in ''|$((1+1))) cat p/yes;; esac", nullptr, "p/yes"},
      {"case ${x-} in \"$((1+2))\"|*) cat p/yes;; esac", nullptr, "p/yes"},
      {"case \"$x\" in *) for x in a; do :; done ;;& $((1+1))) cat p/yes;; *) "
       "cat p/no;; esac",
       &two, "p/yes"},
      // A trailing continuation does not require a copied logical name or
      // an existing binding when the ordinary unknown domain is sufficient.
      {"case ${x\\\n:+a} in ''|a) cat p/yes;; esac", nullptr, "p/yes"},
      {"case ${x\\\n\\\n:+a} in ''|a) cat p/yes;; esac", nullptr, "p/yes"},
      {"if test -n \"${x\\\n-}a\"; then cat p/yes; else cat p/no; fi", nullptr,
       "p/yes"},
      // Tilde is admitted only at a proved inert interior position.
      {"case ${x:+a~b} in ''|a~b) cat p/yes;; esac", nullptr, "p/yes"},
      {"case \"${x:-p~/a}\" in p~/a) cat p/yes;; esac", &empty, "p/yes"},
      {"case \"${x#a~}\" in b) cat p/yes;; esac", &tilde, "p/yes"},
      {"case \"${x/a~/p/}\" in p/b) cat p/yes;; esac", &tilde, "p/yes"},
      {"for y in ${x/a/p~}; do cat \"p/$y\"; done", &a, "p/p~"},
      // Parentheses within the literal value operand are not command syntax.
      {"case ${x:+a(b)} in ''|'a(b)') cat p/yes;; esac", nullptr, "p/yes"},
      {"case \"${x/a/a(b)}\" in 'a(b)') cat p/yes;; esac", &a, "p/yes"},
      {"for y in ${x:-p/a(b)}; do cat \"$y\"; done", &empty, "p/a(b)"},
      // Valid UTF-8 literal anchors have invariant byte boundaries. An
      // overlapping prefix and suffix still cannot match one short subject.
      {"case \"$x\" in \xc3\xa9*) cat p/yes;; *) cat p/no;; esac", &utf8,
       "p/yes"},
      {"case \"$x\" in *\xc3\xa5) cat p/yes;; *) cat p/no;; esac", &utf8,
       "p/yes"},
      {"case \"$x\" in \xc3\xa9*\xc3\xa5) cat p/yes;; *) cat p/no;; esac",
       &utf8, "p/yes"},
      {"case \"$x\" in \xc3\xa9*\xc3\xa9) cat p/no;; *) cat p/yes;; esac",
       &utf8_short, "p/yes"},
      {"case \"$x\" in \xc3\xa9*) cat p/no;; *) cat p/yes;; esac", &a, "p/yes"},
      {"case ${x:+\xc3\xa9} in ''|\xc3\xa9*) cat p/yes;; esac", nullptr,
       "p/yes"},
  };
  for (const auto &f : positives) {
    const std::string source = f.source;
    std::vector<std::string> paths;
    if (parse(source, f.entry) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid ||
        !predicate_paths(graph, paths) ||
        paths != std::vector<std::string>{std::string("/workspace/") + f.path})
      return fail("round eight positive SAIR extension", source);
    if (source.find("${x\\\n") != std::string::npos) {
      unsigned reads = 0;
      for (uint32_t i = 0; i < graph.sair_operation_count; ++i) {
        const auto &op = graph.sair_operations[i];
        if (op.kind == SHELL_SAIR_SCALAR_READ) {
          if (std::string(op.value, op.value_len) != "x" ||
              source.substr(op.source_offset, op.source_length).find("\\\n") ==
                  std::string::npos)
            return fail("continued unknown read name or source span", source);
          ++reads;
        }
      }
      if (reads != 1)
        return fail("continued unknown read census", source);
    }
  }
  const fixture negatives[] = {
      {"case \"${x/}\" in *) :;; esac", nullptr, nullptr},
      {"case \"${x///z}\" in *) :;; esac", &absent, nullptr},
      {"case \"${x/#/p}\" in *) :;; esac", nullptr, nullptr},
      {"case \"${x/%/p}\" in *) :;; esac", &absent, nullptr},
      {"if test -n \"${x/#/}\"; then :; else cat p/no; fi", &present, nullptr},
      {"for y in ${x///p}; do :; done", &empty, nullptr},
      {"for y in p/${x///a*[a-z]}; do :; done", &a, nullptr},
      {"case \"${x///[a-z]}\" in *) :;; esac", &slash, nullptr},
      {"if test \"${x///z}\" = \"$x\"; then cat p/a; else cat p/b; fi",
       &present, nullptr},
      {"for y in ${x/#/p/*}; do :; done", &a, nullptr},
      {"for y in ${x/%/a b}; do :; done", &a, nullptr},
      {"case \"$x\" in $((y+1))) :;; *) :;; esac", &two, nullptr},
      {"case \"$x\" in $((1/0))) :;; *) :;; esac", &two, nullptr},
      {"case \"$x\" in $((y=1))) :;; *) :;; esac", &two, nullptr},
      {"case \"$x\" in $((9223372036854775807+1))) :;; *) :;; esac", &two,
       nullptr},
      {"case ${x-} in $((1+1))) cat p/a;; *) cat p/b;; esac", nullptr, nullptr},
      {"case ${x\\\n:+a} in a) cat p/a;; *) cat p/b;; esac", nullptr, nullptr},
      {"for y in ${x:-~}; do :; done", &empty, nullptr},
      {"case \"${x#a:~}\" in *) :;; esac", &tilde, nullptr},
      {"case \"${x/a/~}\" in *) :;; esac", &a, nullptr},
      {"case \"${x/a:~/z}\" in *) :;; esac", &a, nullptr},
      {"case \"${x/a/$(cat p/no)}\" in *) :;; esac", &a, nullptr},
      {"case \"${x#@(a)}\" in *) :;; esac", &a, nullptr},
      {"case \"$x\" in \xc3\xa9*) :;; *) :;; esac", &malformed, nullptr},
      {"case \"$x\" in \xff*) :;; *) :;; esac", &utf8, nullptr},
  };
  for (const auto &f : negatives) {
    const std::string source = f.source;
    if (parse(source, f.entry) == SHELL_DEP_OK || graph.node_count ||
        graph.edge_count || graph.sair_operation_count ||
        graph.scalar_assignment_count || graph.entry_scalar_count)
      return fail("round eight unsafe specialization", source);
  }
  // Refining an omitted entry fact cannot change a proven branch.
  for (const char *invariant :
       {"case ${x:+2} in ''|$((1+1))) cat p/yes;; esac",
        "case ${x\\\n:+a} in ''|a) cat p/yes;; esac",
        "case ${x:+a(b)} in ''|'a(b)') cat p/yes;; esac"}) {
    for (const auto *fact :
         {static_cast<const shell_dep_entry_scalar_t *>(nullptr), &absent,
          &empty, &a, &present, &nonempty, &nullish}) {
      std::vector<std::string> paths;
      if (parse(invariant, fact) != SHELL_DEP_OK ||
          !shell_dep_graph_validate(&graph).valid ||
          !predicate_paths(graph, paths) ||
          paths != std::vector<std::string>{"/workspace/p/yes"})
        return fail("round eight entry refinement", invariant);
    }
  }
  // The graph validator must rederive changed pattern and insertion semantics.
  std::string mutation =
      "case \"$x\" in $((1+1))) cat p/yes;; *) cat p/no;; esac";
  if (parse(mutation, &two) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("arithmetic pattern mutation fixture", mutation);
  mutation[mutation.find("1+1") + 2] = '2';
  if (shell_dep_graph_validate(&graph).valid)
    return fail("stale constant arithmetic pattern accepted", mutation);
  mutation = "case \"${x///z}\" in p) cat p/yes;; *) cat p/no;; esac";
  if (parse(mutation, &slash) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("slash replacement mutation fixture", mutation);
  mutation[mutation.find("///") + 1] = '#';
  if (shell_dep_graph_validate(&graph).valid)
    return fail("anchored insertion accepted as slash deletion", mutation);
  mutation = "if test -n \"${x/#/p}\"; then cat p/yes; else cat p/no; fi";
  if (parse(mutation, &present) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("insertion fact mutation fixture", mutation);
  graph.entry_scalars = &nullish;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("insertion accepted with possibly absent input", mutation);
  mutation = "case \"$x\" in \xc3\xa9*) cat p/yes;; *) cat p/no;; esac";
  if (parse(mutation, &utf8) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("UTF-8 pattern mutation fixture", mutation);
  mutation[mutation.find("\xc3\xa9") + 1] = '\xb6';
  if (shell_dep_graph_validate(&graph).valid)
    return fail("stale UTF-8 pattern selection accepted", mutation);
  mutation = "case ${x\\\n:+a} in ''|a) cat p/yes;; esac";
  if (parse(mutation) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("continued unknown mutation fixture", mutation);
  mutation[mutation.find(":+") + 1] = '-';
  if (shell_dep_graph_validate(&graph).valid)
    return fail("continued unknown selector accepted with different operator",
                mutation);
  return true;
}

bool bounded_slice_and_utf8_star_patterns(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_graph_t graph{};
  auto exact = [](const char *value) {
    return shell_dep_entry_scalar_t{"x",
                                    value,
                                    1,
                                    value ? static_cast<uint32_t>(strlen(value))
                                          : 0,
                                    SHELL_DEP_SCALAR_EXACT,
                                    0,
                                    {}};
  };
  const shell_dep_entry_scalar_t present = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  const shell_dep_entry_scalar_t nonempty = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
  const shell_dep_entry_scalar_t nullish = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_NULLISH, 0, {}};
  const auto absent = exact(nullptr), empty = exact("");
  const auto a = exact("a"), aa = exact("aa"), aaa = exact("aaa");
  const auto utf8 = exact("éaé"), longer = exact("éaéaé");
  const auto malformed = exact("\xc3\xa9\xff"), cr = exact("\ra");
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *fact) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, fact, fact ? 1 : 0,
        &graph);
  };
  auto path = [](const shell_dep_graph_t &g, const std::string &expected) {
    std::vector<std::string> paths;
    return shell_dep_graph_validate(&g).valid && predicate_paths(g, paths) &&
           paths == std::vector<std::string>{"/workspace/" + expected};
  };
  struct fixture {
    const char *source;
    const shell_dep_entry_scalar_t *fact;
    const char *expected;
  };
  const fixture positives[] = {
      // Strict UTF-8 literal runs are boundaries in both locale modes.
      {R"SAIR(case "${x#é*}" in aé) cat p/yes;; *) cat p/no;; esac)SAIR", &utf8,
       "p/yes"},
      {R"SAIR(case "${x##é*}" in '') cat p/yes;; *) cat p/no;; esac)SAIR",
       &utf8, "p/yes"},
      {R"SAIR(case "${x%*é}" in éa) cat p/yes;; *) cat p/no;; esac)SAIR", &utf8,
       "p/yes"},
      {R"SAIR(case "${x%%*é}" in '') cat p/yes;; *) cat p/no;; esac)SAIR",
       &utf8, "p/yes"},
      {R"SAIR(case "${x#é*é}" in aé) cat p/yes;; *) cat p/no;; esac)SAIR",
       &longer, "p/yes"},
      {R"SAIR(case "${x%%é*é}" in '') cat p/yes;; *) cat p/no;; esac)SAIR",
       &longer, "p/yes"},
      {R"SAIR(case "${x#é*a*é}" in aé) cat p/yes;; *) cat p/no;; esac)SAIR",
       &longer, "p/yes"},
      {R"SAIR(for y in p/${x#é*}; do cat "$y"; done)SAIR", &utf8, "p/aé"},
      {R"SAIR(case "$x" in é*a*é) cat p/yes;; *) cat p/no;; esac)SAIR", &utf8,
       "p/yes"},
      {R"SAIR(case "$x" in é*b*é) cat p/no;; *) cat p/yes;; esac)SAIR", &utf8,
       "p/yes"},
      {R"SAIR(case ${x:+éaå} in ''|é*a*å) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr, "p/yes"},
      // A slice bound is not a byte bound; only count mandatory ASCII atoms.
      {R"SAIR(case "${x:0:2}" in aaa*) cat p/no;; *) cat p/yes;; esac)SAIR",
       &present, "p/yes"},
      {R"SAIR(case "${x:0:2}" in *a*a*a*) cat p/no;; *) cat p/yes;; esac)SAIR",
       &present, "p/yes"},
      {R"SAIR(case "${x:0:2}" in [ab][ab][ab]*) cat p/no;; *) cat p/yes;; esac)SAIR",
       &present, "p/yes"},
      {R"SAIR(case "p/${x:0:2}" in p/aaa*) cat p/no;; *) cat p/yes;; esac)SAIR",
       &present, "p/yes"},
      {R"SAIR(case "${x:0:20}" in aaaaaaaaaaaaaaaaaaaaa*) cat p/no;; *) cat p/yes;; esac)SAIR",
       &present, "p/yes"},
      // No individual pattern covers the whole domain. The union covers
      // every string except those beginning with at least three ASCII a's.
      {R"SAIR(case "${x:0:2}" in ''|[!a]*|a|a[!a]*|aa|aa[!a]*) cat p/yes;; *) cat p/no;; esac)SAIR",
       &present, "p/yes"},
      {R"SAIR(case "p/${x:0:2}" in p/|p/[!a]*|p/a|p/a[!a]*|p/aa|p/aa[!a]*) cat p/yes;; *) cat p/no;; esac)SAIR",
       &present, "p/yes"},
      // A negative start can leave fewer characters than the requested length.
      {R"SAIR(case "${x: -2:20}" in aaa*) cat p/no;; *) cat p/yes;; esac)SAIR",
       &present, "p/yes"},
      {R"SAIR(case "${x: -3:20}" in *a*a*a*a*) cat p/no;; *) cat p/yes;; esac)SAIR",
       &present, "p/yes"},
      // The two transforms cannot simultaneously produce empty on a
      // nonempty input: their necessary empty-input languages are disjoint.
      {R"SAIR(if test -n "${x: -3:-1}${x##aaa*}"; then cat p/yes; else cat p/no; fi)SAIR",
       &nonempty, "p/yes"},
      {R"SAIR(if test -n "${x:0:-1}${x##aa*}"; then cat p/yes; else cat p/no; fi)SAIR",
       &nonempty, "p/yes"},
      {R"SAIR(case "${x: -3:-1}${x##aaa*}" in ?*) cat p/yes;; *) cat p/no;; esac)SAIR",
       &nonempty, "p/yes"},
      // Quote protection, not raw parentheses, determines skipped admission.
      {R"SAIR(case ${x-} in *|"(${y:?required})") cat p/yes;; esac)SAIR",
       nullptr, "p/yes"},
      {R"SAIR(case ${x-} in *) ;& "(${y:1:2})") cat p/yes;; esac)SAIR", nullptr,
       "p/yes"},
      {R"SAIR(case ${x-} in *|\(${y}\)) cat p/yes;; esac)SAIR", nullptr,
       "p/yes"},
      // CR, VT and FF are not default-IFS separators.
      {"case ${x:+a\rb} in ''|$'a\\rb') cat p/yes;; *) cat p/no;; esac",
       nullptr, "p/yes"},
      {"case ${x:+a\vb} in ''|$'a\\vb') cat p/yes;; *) cat p/no;; esac",
       nullptr, "p/yes"},
      {"case ${x:+a\fb} in ''|$'a\\fb') cat p/yes;; *) cat p/no;; esac",
       nullptr, "p/yes"},
      {"case \"${x/a/a\vb}\" in $'a\\vb') cat p/yes;; *) cat p/no;; esac", &a,
       "p/yes"},
      {"case \"${x#\r}\" in a) cat p/yes;; *) cat p/no;; esac", &cr, "p/yes"},
      {"for y in ${x:-p/a\rb}; do cat \"$y\"; done", &empty, "p/a\rb"},
  };
  for (const auto &f : positives) {
    const std::string source = f.source;
    if (parse(source, f.fact) != SHELL_DEP_OK || !path(graph, f.expected))
      return fail("bounded slice or literal star extension", source);
    if (source.find("${y") != std::string::npos) {
      for (uint32_t i = 0; i < graph.sair_operation_count; ++i) {
        const auto &op = graph.sair_operations[i];
        if (op.kind == SHELL_SAIR_SCALAR_READ &&
            std::string(op.value, op.value_len) == "y")
          return fail("skipped parenthesized pattern read", source);
      }
    }
  }
  const fixture negatives[] = {
      {R"SAIR(case "${x#é*}" in *) :;; esac)SAIR", &malformed, nullptr},
      {R"SAIR(case "${x##é*}" in *) :;; esac)SAIR", &present, nullptr},
      {R"SAIR(case "${x#é[é]}" in *) :;; esac)SAIR", &utf8, nullptr},
      {R"SAIR(case "${x#é[!é]}" in *) :;; esac)SAIR", &utf8, nullptr},
      {R"SAIR(case "$x" in é*a*é) :;; *) :;; esac)SAIR", &malformed, nullptr},
      {R"SAIR(case "$x" in é*a*é) cat p/a;; *) cat p/b;; esac)SAIR", &present,
       nullptr},
      {R"SAIR(case "${x:0:2}" in aa*) cat p/a;; *) cat p/b;; esac)SAIR",
       &present, nullptr},
      {R"SAIR(case "${x:0:2}" in ???*) cat p/a;; *) cat p/b;; esac)SAIR",
       &present, nullptr},
      {R"SAIR(case "${x:0:2}" in ''|?|??) cat p/a;; *) cat p/b;; esac)SAIR",
       &present, nullptr},
      {R"SAIR(case "${x:0:3}" in ''|[!a]*|a|a[!a]*|aa|aa[!a]*) cat p/a;; *) cat p/b;; esac)SAIR",
       &present, nullptr},
      {R"SAIR(case "${x:0:2}" in ''|[!a]*|a|a[!a]*|aa[!a]*) cat p/a;; *) cat p/b;; esac)SAIR",
       &present, nullptr},
      {R"SAIR(case "${x:0:2}" in aaa*) cat p/a;; *) cat p/b;; esac)SAIR",
       nullptr, nullptr},
      {R"SAIR(case "${x: -3:20}" in aaa*) cat p/a;; *) cat p/b;; esac)SAIR",
       &present, nullptr},
      {R"SAIR(if test -n "${x: -3:-1}${x##aaa*}"; then cat p/a; else cat p/b; fi)SAIR",
       &present, nullptr},
      {R"SAIR(if test -n "${x: -3:-1}${x##aa*}"; then cat p/a; else cat p/b; fi)SAIR",
       &nonempty, nullptr},
      {R"SAIR(if test -n "${x: -3:-3}${x##aaa*}"; then cat p/a; else cat p/b; fi)SAIR",
       &nonempty, nullptr},
      {R"SAIR(if test -n "${x:0:-1}${x##aa*}"; then cat p/a; else cat p/b; fi)SAIR",
       &present, nullptr},
      {R"SAIR(case ${x-} in *) cat p/a ;;& "(${y:?required})") cat p/b;; esac)SAIR",
       nullptr, nullptr},
      {R"SAIR(case ${x-} in *|"($(cat p/no))") cat p/yes;; esac)SAIR", nullptr,
       nullptr},
      {R"SAIR(case ${x-} in *|@(${y})) cat p/yes;; esac)SAIR", nullptr,
       nullptr},
      {"case ${x:+a\rb} in ''|a) cat p/a;; *) cat p/b;; esac", nullptr,
       nullptr},
  };
  for (const auto &f : negatives) {
    const std::string source = f.source;
    if (parse(source, f.fact) == SHELL_DEP_OK || graph.node_count ||
        graph.edge_count || graph.sair_operation_count ||
        graph.scalar_assignment_count || graph.entry_scalar_count)
      return fail("unsafe bounded slice or pattern specialization", source);
  }
  // Refine abstract facts without changing the observation proved for
  // every concrete state. Include valid and malformed multibyte values.
  for (const size_t index : {11u, 12u, 13u, 16u, 17u, 18u}) {
    const std::string source = positives[index].source;
    for (const auto *fact : {&empty, &a, &aa, &aaa, &utf8, &malformed}) {
      const auto status = parse(source, fact);
      // The exact matcher may be conservative on malformed strings. It
      // must not contradict a universal abstract proof when admitted.
      if ((status == SHELL_DEP_OK && !path(graph, "p/yes")) ||
          (status != SHELL_DEP_OK && fact != &malformed))
        return fail("bounded slice refinement", source);
    }
  }
  for (const size_t index : {10u, 26u, 27u, 28u}) {
    const std::string source = positives[index].source;
    for (const auto *fact :
         {&absent, &empty, &a, &present, &nonempty, &nullish})
      if (parse(source, fact) != SHELL_DEP_OK || !path(graph, "p/yes"))
        return fail("unknown scalar refinement", source);
  }
  // Independent replay must reject changed bounds, pattern anchors and
  // entry facts instead of trusting a formerly valid command sequence.
  struct mutation_fixture {
    size_t index;
    const char *from, *to;
  };
  const mutation_fixture mutations[] = {
      {8, "é*a*é", "é*b*é"},  {11, ":0:2", ":0:3"}, {16, ":0:2", ":0:3"},
      {18, "-2:20", "-3:20"}, {20, "aaa*", "aa**"}, {26, "a\rb", "a\vb"},
  };
  for (const auto &m : mutations) {
    const auto &f = positives[m.index];
    std::string source = f.source;
    if (parse(source, f.fact) != SHELL_DEP_OK || !path(graph, f.expected))
      return fail("bounded slice mutation setup", source);
    const size_t at = source.find(m.from);
    if (at == std::string::npos || strlen(m.from) != strlen(m.to))
      return false;
    memcpy(&source[at], m.to, strlen(m.to));
    if (shell_dep_graph_validate(&graph).valid)
      return fail("stale bounded slice or literal pattern accepted", source);
  }
  // Weaken NONEMPTY to PRESENT: the two empty results now have an
  // additional common input, the empty scalar.
  std::string source = positives[20].source;
  if (parse(source, &nonempty) != SHELL_DEP_OK || !path(graph, "p/yes"))
    return fail("negative endpoint fact mutation setup", source);
  graph.entry_scalars = &present;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("negative endpoint proof survived weaker fact", source);
  source =
      R"SAIR(case ${x-} in *) cat p/yes;; "(${y:?required})") cat p/no;; esac)SAIR";
  if (parse(source, nullptr) != SHELL_DEP_OK || !path(graph, "p/yes"))
    return fail("skipped pattern mutation setup", source);
  memcpy(&source[source.find(";; ")], ";;&", 3);
  if (shell_dep_graph_validate(&graph).valid)
    return fail("now-reached parenthesized pattern accepted", source);
  // A complete automatic partition, with the absent input guarded rather
  // than substituted with an empty value, must also exploit the proof.
  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t caps[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(8192, caps[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  source =
      R"SAIR(if test -v x; then if test -n "${x: -3:-1}${x##aaa*}"; then cat p/yes; else cat p/empty; fi; else cat p/absent; fi)SAIR";
  size_t count = 0;
  if (shell_dep_graph_parse_abstract_entry_auto_partition(
          source.data(), source.size(), "/workspace", caps, nullptr, 0, "x", 1,
          cases.data(), &count) != SHELL_DEP_OK ||
      count != 3 || !path(cases[0].graph, "p/absent") ||
      !path(cases[1].graph, "p/empty") || !path(cases[2].graph, "p/yes"))
    return fail("negative endpoint automatic partition", source);
  return true;
}

bool symbolic_insertions_and_literal_patterns(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_graph_t graph{};
  auto exact = [](const char *name, const char *value) {
    return shell_dep_entry_scalar_t{name,
                                    value,
                                    1,
                                    value ? static_cast<uint32_t>(strlen(value))
                                          : 0,
                                    SHELL_DEP_SCALAR_EXACT,
                                    0,
                                    {}};
  };
  const shell_dep_entry_scalar_t present[] = {
      {"x", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}},
      {"y", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}}};
  const shell_dep_entry_scalar_t nonempty = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
  const shell_dep_entry_scalar_t excludes = {
      "x", "a", 1, 1, SHELL_DEP_SCALAR_EXCLUDES, 0, {}};
  const shell_dep_entry_scalar_t nonempty_excludes = {
      "x", "a", 1, 1, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 0, {}};
  const auto absent = exact("x", nullptr), empty = exact("x", "");
  const auto a = exact("x", "a"), ab = exact("x", "ab");
  const auto paren = exact("x", "(a"), tilde = exact("x", "~b");
  const auto bracket = exact("x", "["), punctuation = exact("x", "p#?a");
  const auto a2 = exact("x", "a2"), star2 = exact("x", "*2");
  const auto utf8 = exact("x", "éaé"), utf8_suffix = exact("x", "aå");
  const auto malformed = exact("x", "\xc3\xa9\xff");
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *facts, size_t count) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, facts, count,
        &graph);
  };
  auto path = [](const shell_dep_graph_t &g, const std::string &expected) {
    std::vector<std::string> paths;
    return shell_dep_graph_validate(&g).valid && predicate_paths(g, paths) &&
           paths == std::vector<std::string>{"/workspace/" + expected};
  };
  struct fixture {
    const char *source;
    const shell_dep_entry_scalar_t *facts;
    size_t count;
    const char *expected;
  };
  const fixture positives[] = {
      // Insertion contributes a known run, not a representative input.
      {R"SAIR(case "${x/#/p/}" in p/*) cat p/yes;; *) cat p/no;; esac)SAIR",
       present, 1, "p/yes"},
      {R"SAIR(case ${x/#/p/} in p/*) cat p/yes;; *) cat p/no;; esac)SAIR",
       present, 1, "p/yes"},
      {R"SAIR(case "${x/%/.txt}" in *.txt) cat p/yes;; *) cat p/no;; esac)SAIR",
       present, 1, "p/yes"},
      {R"SAIR(case "${x/#/p/}${y-}" in p/*) cat p/yes;; *) cat p/no;; esac)SAIR",
       present, 1, "p/yes"},
      {R"SAIR(case "${x/#/p/}${y/%/.txt}" in p/*.txt) cat p/yes;; *) cat p/no;; esac)SAIR",
       present, 2, "p/yes"},
      {R"SAIR(case "${x/#/p/}" in p/?*) cat p/yes;; *) cat p/no;; esac)SAIR",
       &nonempty, 1, "p/yes"},
      {R"SAIR(if test "${x/#/prefix}" != pre; then cat p/yes; else cat p/no; fi)SAIR",
       present, 1, "p/yes"},
      // An anchored empty-pattern insertion has one possible preimage.
      {R"SAIR(if test "${x/#/p/}" != p/a; then cat p/yes; else cat p/no; fi)SAIR",
       &nonempty_excludes, 1, "p/yes"},
      {R"SAIR(if test "${x/%/.txt}" != a.txt; then cat p/yes; else cat p/no; fi)SAIR",
       &excludes, 1, "p/yes"},
      {R"SAIR(case "${x/%/.txt}" in a.txt) cat p/no;; *) cat p/yes;; esac)SAIR",
       &nonempty_excludes, 1, "p/yes"},
      {R"SAIR(if test "${x/#/p/}" != p/; then cat p/yes; else cat p/no; fi)SAIR",
       &nonempty, 1, "p/yes"},
      // Relative endpoint cannot precede a valid negative start when
      // its magnitude is <= the start magnitude. Outside starts are empty.
      {R"SAIR(if test -z "${x: -1:-1}"; then cat p/yes; else cat p/no; fi)SAIR",
       present, 1, "p/yes"},
      {R"SAIR(for y in "p/${x: -2:-2}a"; do cat "$y"; done)SAIR", present, 1,
       "p/a"},
      {R"SAIR(case "${x: -2:-1}" in ''|?) cat p/yes;; *) cat p/no;; esac)SAIR",
       present, 1, "p/yes"},
      {R"SAIR(case "${x: -2:-1}" in ??*) cat p/no;; *) cat p/yes;; esac)SAIR",
       present, 1, "p/yes"},
      {R"SAIR(if test -n "p/${x:0:-1}"; then cat p/yes; else cat p/no; fi)SAIR",
       &nonempty, 1, "p/yes"},
      // Literal UTF-8 patterns, on a strictly valid exact subject.
      {R"SAIR(case "${x#é}" in aé) cat p/yes;; *) cat p/no;; esac)SAIR", &utf8,
       1, "p/yes"},
      {R"SAIR(case "${x%å}" in a) cat p/yes;; *) cat p/no;; esac)SAIR",
       &utf8_suffix, 1, "p/yes"},
      {R"SAIR(case "${x#é}" in a) cat p/yes;; *) cat p/no;; esac)SAIR", &a, 1,
       "p/yes"},
      {R"SAIR(case "${x/é/b}" in baé) cat p/yes;; *) cat p/no;; esac)SAIR",
       &utf8, 1, "p/yes"},
      {R"SAIR(for y in ${x//é/b}; do cat "p/$y"; done)SAIR", &utf8, 1, "p/bab"},
      {R"SAIR(case "${x/%é/b}" in éab) cat p/yes;; *) cat p/no;; esac)SAIR",
       &utf8, 1, "p/yes"},
      // Literal parentheses and tilde members in admitted operand patterns.
      {R"SAIR(case "${x#(}" in a) cat p/yes;; *) cat p/no;; esac)SAIR", &paren,
       1, "p/yes"},
      {R"SAIR(case "${x/(/b}" in ba) cat p/yes;; *) cat p/no;; esac)SAIR",
       &paren, 1, "p/yes"},
      {R"SAIR(case "${x#[(]}" in a) cat p/yes;; *) cat p/no;; esac)SAIR",
       &paren, 1, "p/yes"},
      {R"SAIR(case "${x#[a~]}" in b) cat p/yes;; *) cat p/no;; esac)SAIR",
       &tilde, 1, "p/yes"},
      {R"SAIR(case "${x#[!~]}" in b) cat p/yes;; *) cat p/no;; esac)SAIR", &ab,
       1, "p/yes"},
      // Quote-aware bracket members and literal punctuation in extended
      // patterns, and protected ANSI-C fragments mixed with arithmetic.
      {R"SAIR(case "$x" in ['a'[]) cat p/yes;; *) cat p/no;; esac)SAIR",
       &bracket, 1, "p/yes"},
      {R"SAIR(case ${x:+[} in ''|['a'[]) cat p/yes;; esac)SAIR", nullptr, 0,
       "p/yes"},
      {R"SAIR(case "$x" in p#'?'?) cat p/yes;; *) cat p/no;; esac)SAIR",
       &punctuation, 1, "p/yes"},
      {R"SAIR(case "$x" in $'a'"$((1+1))") cat p/yes;; *) cat p/no;; esac)SAIR",
       &a2, 1, "p/yes"},
      {R"SAIR(case ${x:+a2} in ''|$'a'$((1+1))) cat p/yes;; esac)SAIR", nullptr,
       0, "p/yes"},
      {R"SAIR(case "$x" in $'\x2a'$((1+1))) cat p/yes;; *) cat p/no;; esac)SAIR",
       &star2, 1, "p/yes"},
      {R"SAIR(case "$x" in $'\x2a'$((1+1))) cat p/no;; *) cat p/yes;; esac)SAIR",
       &a2, 1, "p/yes"},
  };
  for (const auto &f : positives) {
    const std::string source = f.source;
    if (parse(source, f.facts, f.count) != SHELL_DEP_OK ||
        !path(graph, f.expected))
      return fail("symbolic insertion or extended pattern", source);
  }
  const fixture negatives[] = {
      {R"SAIR(case "${x/#/p/}" in p/*) cat p/yes;; esac)SAIR", nullptr, 0,
       nullptr},
      {R"SAIR(case "${x/%/.txt}" in *.txt) cat p/yes;; esac)SAIR", &absent, 1,
       nullptr},
      {R"SAIR(case "${x/#/p/}" in p/a) cat p/a;; *) cat p/b;; esac)SAIR",
       present, 1, nullptr},
      {R"SAIR(case "${x/#/p/}" in p/?*) cat p/a;; *) cat p/b;; esac)SAIR",
       present, 1, nullptr},
      {R"SAIR(if test "${x/#/p/}" != p/; then cat p/a; else cat p/b; fi)SAIR",
       present, 1, nullptr},
      {R"SAIR(for y in ${x/#/p/*}; do :; done)SAIR", &a, 1, nullptr},
      {R"SAIR(case "${x: -1:-1}" in *) :;; esac)SAIR", nullptr, 0, nullptr},
      {R"SAIR(case "${x:0:-1}" in *) :;; esac)SAIR", present, 1, nullptr},
      {R"SAIR(case "${x: -1:-2}" in *) :;; esac)SAIR", present, 1, nullptr},
      {R"SAIR(case "${x:1:-1}" in *) :;; esac)SAIR", &nonempty, 1, nullptr},
      {R"SAIR(case "${x: -2:-1}" in '') cat p/a;; *) cat p/b;; esac)SAIR",
       present, 1, nullptr},
      {R"SAIR(case "${x#é}" in a) :;; *) :;; esac)SAIR", present, 1, nullptr},
      {R"SAIR(case "${x/é/a}" in a) :;; *) :;; esac)SAIR", present, 1, nullptr},
      {R"SAIR(case "${x#é}" in *) :;; esac)SAIR", &malformed, 1, nullptr},
      {R"SAIR(case "${x/é/a}" in *) :;; esac)SAIR", &malformed, 1, nullptr},
      {R"SAIR(case "${x#é[é]}" in *) :;; esac)SAIR", &utf8, 1, nullptr},
      {R"SAIR(case "${x/é*[a-z]/a}" in *) :;; esac)SAIR", &utf8, 1, nullptr},
      {R"SAIR(case "${x#@(a)}" in *) :;; esac)SAIR", &a, 1, nullptr},
      {R"SAIR(case "${x/@(a)/b}" in *) :;; esac)SAIR", &a, 1, nullptr},
      {R"SAIR(case "$x" in $'a'$((y+1))) :;; *) :;; esac)SAIR", &a2, 1,
       nullptr},
      {R"SAIR(case "$x" in $'a'$((1/0))) :;; *) :;; esac)SAIR", &a2, 1,
       nullptr},
      {R"SAIR(case "$x" in $'\u00e9'$((1+1))) :;; *) :;; esac)SAIR", &a2, 1,
       nullptr},
      {R"SAIR(case "$x" in ['a'[:digit:]]) :;; *) :;; esac)SAIR", &a, 1,
       nullptr},
  };
  for (const auto &f : negatives) {
    const std::string source = f.source;
    if (parse(source, f.facts, f.count) == SHELL_DEP_OK || graph.node_count ||
        graph.edge_count || graph.sair_operation_count ||
        graph.scalar_assignment_count || graph.entry_scalar_count)
      return fail("unsafe symbolic insertion or pattern specialization",
                  source);
  }
  // Refine abstract facts and verify the same dependency without filling
  // unknown input bytes into the original journal.
  for (const char *source :
       {positives[0].source, positives[2].source, positives[11].source,
        positives[13].source, positives[14].source}) {
    for (const auto *fact : {&empty, &a, &ab, &utf8, &utf8_suffix}) {
      const std::string text = source;
      if (parse(text, fact, 1) != SHELL_DEP_OK || !path(graph, "p/yes"))
        return fail("symbolic insertion/slice refinement", text);
    }
  }
  // Re-derive semantics from the retained immutable source at validation.
  // The externally mutated source is deliberately the same size.
  std::string mutation = positives[0].source;
  if (parse(mutation, present, 1) != SHELL_DEP_OK || !path(graph, "p/yes"))
    return fail("insertion anchor mutation fixture", mutation);
  mutation[mutation.find("/#/p") + 3] = 'q';
  if (shell_dep_graph_validate(&graph).valid)
    return fail("stale insertion anchor", mutation);
  mutation = positives[7].source;
  if (parse(mutation, &nonempty_excludes, 1) != SHELL_DEP_OK ||
      !path(graph, "p/yes"))
    return fail("insertion inverse mutation fixture", mutation);
  graph.entry_scalars = &nonempty;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("insertion preimage survives exclusion removal", mutation);
  mutation = positives[11].source;
  if (parse(mutation, present, 1) != SHELL_DEP_OK || !path(graph, "p/yes"))
    return fail("negative slice mutation fixture", mutation);
  mutation[mutation.find(":-1") + 2] = '2';
  if (shell_dep_graph_validate(&graph).valid)
    return fail("negative slice error ignored", mutation);
  mutation = positives[16].source;
  if (parse(mutation, &utf8, 1) != SHELL_DEP_OK || !path(graph, "p/yes"))
    return fail("UTF-8 trim mutation fixture", mutation);
  mutation[mutation.find("é") + 1] = '\xb6';
  if (shell_dep_graph_validate(&graph).valid)
    return fail("stale UTF-8 trim", mutation);
  mutation = positives[30].source;
  if (parse(mutation, &a2, 1) != SHELL_DEP_OK || !path(graph, "p/yes"))
    return fail("mixed arithmetic pattern mutation fixture", mutation);
  mutation[mutation.find("$'a'") + 2] = 'b';
  if (shell_dep_graph_validate(&graph).valid)
    return fail("stale ANSI-C arithmetic pattern", mutation);
  // Automatic partitions retain the unique inverse as an exact case, and
  // prove the residual nonempty exclusion instead of claiming unknown is
  // absent.
  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t caps[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(8192, caps[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  for (const char *expr : {R"SAIR(test "${x/#/p/}" = p/a)SAIR",
                           R"SAIR(test "${x/%/.txt}" = a.txt)SAIR"}) {
    const std::string source =
        "if test -v x; then if " + std::string(expr) +
        "; then cat p/yes; else cat p/no; fi; else cat p/absent; fi";
    size_t count = 0;
    if (shell_dep_graph_parse_abstract_entry_auto_partition(
            source.data(), source.size(), "/workspace", caps, nullptr, 0, "x",
            1, cases.data(), &count) != SHELL_DEP_OK ||
        count != 4 || !path(cases[0].graph, "p/absent") ||
        !path(cases[1].graph, "p/no") || !path(cases[2].graph, "p/yes") ||
        !path(cases[3].graph, "p/no") ||
        cases[2].facts[0].kind != SHELL_DEP_SCALAR_EXACT ||
        std::string(cases[2].facts[0].value, cases[2].facts[0].value_len) !=
            "a" ||
        cases[3].facts[0].kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES ||
        std::string(cases[3].facts[0].value, cases[3].facts[0].value_len) !=
            "a")
      return fail("anchored insertion automatic preimage partition", source);
  }
  return true;
}

/* A for-list snapshot cannot reinterpret active expansion syntax as a
 * literal case selector. Keep all source spans and assignment references
 * live, and change the retained values together so that ownership and
 * value-equality checks alone cannot reject the external journal. */
bool snapshot_expansion_context(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(4096, limits))
    return false;
  const shell_dep_entry_scalar_t fact = {"x", "a", 1, 1, SHELL_DEP_SCALAR_EXACT,
                                         0,   {}};
  struct fixture {
    const char *literal, *dynamic;
  };
  const fixture cases[] = {
      {"'***'", "*****"}, {"'abc'", "a?bcd"},     {"'abc'", "[abc]"},
      {"'a,b'", "{a,b}"}, {"'1.2.3'", "{1..3}x"},
  };
  for (const auto &f : cases) {
    std::string source =
        std::string("for y in \"$x\" ") + f.literal + "; do :; done";
    const size_t offset = source.find(f.literal);
    const size_t length = strlen(f.dynamic);
    if (offset == std::string::npos || strlen(f.literal) != length)
      return fail("snapshot mutation framing", source);
    shell_dep_graph_t graph;
    if (shell_dep_graph_parse_with_abstract_predicates(
            source.data(), source.size(), "/workspace", &limits, &fact, 1,
            &graph) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid ||
        graph.scalar_assignment_count != 2)
      return fail("snapshot expansion fixture", source);
    std::vector<shell_sair_operation_t> ops(graph.sair_operations,
                                            graph.sair_operations +
                                                graph.sair_operation_count);
    std::vector<shell_dep_scalar_assignment_t> assignments(
        graph.scalar_assignments,
        graph.scalar_assignments + graph.scalar_assignment_count);
    memcpy(&source[offset], f.dynamic, length);
    unsigned replaced = 0;
    for (auto &op : ops) {
      if ((op.kind == SHELL_SAIR_VALUE_COMPOSITION &&
           op.source_offset == offset) ||
          (op.kind == SHELL_SAIR_SCALAR_ASSIGNMENT && op.index == 1)) {
        op.value = f.dynamic;
        op.value_len = static_cast<uint32_t>(length);
        ++replaced;
      }
    }
    assignments[1].value = f.dynamic;
    assignments[1].value_len = static_cast<uint32_t>(length);
    graph.sair_operations = ops.data();
    graph.scalar_assignments = assignments.data();
    if (replaced != 2 || shell_dep_graph_validate(&graph).valid)
      return fail("active expansion accepted in exact for snapshot", source);
    if (shell_dep_graph_parse_with_abstract_predicates(
            source.data(), source.size(), "/workspace", &limits, &fact, 1,
            &graph) != SHELL_DEP_EUNMODELED)
      return fail("active expansion constructor admission", source);
  }
  /* The identical spellings are literal in case selectors. Do not ban
   * them globally to repair the for-list context. */
  for (const auto &f : cases) {
    const std::string source =
        std::string("case ") + f.dynamic + " in *) : ;; esac";
    shell_dep_graph_t graph;
    if (shell_dep_graph_parse_with_abstract_predicates(
            source.data(), source.size(), "/workspace", &limits, nullptr, 0,
            &graph) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid)
      return fail("literal case selector expansion context", source);
  }
  return true;
}

/* The source is still immutable during validation. Each negative fixture
 * describes a separate externally supplied journal with live borrowed spans.
 * Check lexical multiplicity and order as well as local value/owner checks. */
bool source_journal_validation(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(4096, limits))
    return false;
  shell_dep_graph_t graph;
  std::vector<shell_sair_operation_t> pristine, ops;
  std::vector<shell_dep_scalar_assignment_t> assignments;
  auto parse = [&](const std::string &source) {
    if (shell_dep_graph_parse_with_abstract_predicates(
            source.data(), source.size(), "/workspace", &limits, nullptr, 0,
            &graph) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid || !graph.sair_operation_count)
      return false;
    pristine.assign(graph.sair_operations,
                    graph.sair_operations + graph.sair_operation_count);
    ops = pristine;
    assignments.clear();
    if (graph.scalar_assignment_count)
      assignments.assign(graph.scalar_assignments,
                         graph.scalar_assignments +
                             graph.scalar_assignment_count);
    return true;
  };
  auto rejected = [&]() {
    const auto *old_ops = graph.sair_operations;
    const auto *old_assignments = graph.scalar_assignments;
    uint32_t old_count = graph.sair_operation_count;
    graph.sair_operations = ops.data();
    graph.sair_operation_count = static_cast<uint32_t>(ops.size());
    if (!assignments.empty())
      graph.scalar_assignments = assignments.data();
    bool result = !shell_dep_graph_validate(&graph).valid;
    graph.sair_operations = old_ops;
    graph.sair_operation_count = old_count;
    graph.scalar_assignments = old_assignments;
    return result;
  };
  const std::string siblings = "case x in x) ;; esac; case y in y) ;; esac";
  if (!parse(siblings) || ops.size() != 6)
    return fail("sibling case fixture", siblings);
  ops.resize(3);
  if (!rejected())
    return fail("missing reached case", siblings);
  ops = pristine;
  std::rotate(ops.begin(), ops.begin() + 3, ops.end());
  if (!rejected())
    return fail("reversed sibling cases", siblings);
  const std::string single = "case x in x) ;; esac";
  if (!parse(single) || ops.size() != 3)
    return fail("single case fixture", single);
  ops.insert(ops.end(), pristine.begin(), pristine.end());
  if (!rejected())
    return fail("duplicate single case", single);
  const std::string repeated = "for x in a b; do case x in x) ;; esac; done";
  if (!parse(repeated) || ops.size() != 8)
    return fail("repeated empty case fixture", repeated);
  ops.erase(ops.begin() + 1, ops.begin() + 4);
  if (!rejected())
    return fail("missing case in first iteration", repeated);
  ops = pristine;
  std::rotate(ops.begin() + 1, ops.begin() + 4, ops.end());
  if (!rejected())
    return fail("both case visits in second iteration", repeated);
  const std::string case_ordinal = ":; case x in x) ;; esac; :";
  if (!parse(case_ordinal) || ops.size() != 5)
    return fail("case ordinal fixture", case_ordinal);
  for (auto &op : ops)
    if (op.kind != SHELL_SAIR_COMMAND_OCCURRENCE)
      op.before_ordinal = 1;
  if (!rejected())
    return fail("case retroactive ordinal", case_ordinal);
  const std::string assignment_ordinal = ":; for x in a; do :; done";
  if (!parse(assignment_ordinal) || ops.size() != 3 || assignments.size() != 1)
    return fail("assignment ordinal fixture", assignment_ordinal);
  ops[1].before_ordinal = assignments[0].before_ordinal = 1;
  if (!rejected())
    return fail("assignment retroactive ordinal", assignment_ordinal);
  const std::string iterations = "for x in a b; do :; done";
  if (!parse(iterations) || ops.size() != 4 || assignments.size() != 2)
    return fail("iteration order fixture", iterations);
  std::swap(ops[1], ops[2]);
  ops[1].before_ordinal = assignments[1].before_ordinal = 1;
  if (!rejected())
    return fail("assignment advanced ahead of first body", iterations);
  /* Model an external graph with valid source-backed argv, but a guard whose
   * truth is not established by the supported fixed-status/pure-test rules. */
  std::string guard = "if true; then :; fi";
  if (!parse(guard))
    return fail("guard proof fixture", guard);
  memcpy(&guard[3], "echo", 4);
  if (!rejected())
    return fail("unproved guard truth accepted", guard);
  std::string negation = "if ! true; then :; else :; fi";
  if (!parse(negation))
    return fail("negated guard fixture", negation);
  negation[3] = ' ';
  if (!rejected())
    return fail("guard negation not present in source", negation);
  std::string guard_pipe = "if :; true; then :; fi";
  if (!parse(guard_pipe))
    return fail("sequential guard fixture", guard_pipe);
  guard_pipe[4] = '|';
  if (!rejected())
    return fail("unsupported pipeline guard", guard_pipe);
  std::string body_pipe = "for x in a; do echo a; cat; done";
  if (!parse(body_pipe))
    return fail("sequential body fixture", body_pipe);
  body_pipe[body_pipe.find("a; cat") + 1] = '|';
  if (!rejected())
    return fail("pipe presented as sequential commands", body_pipe);
  const std::string hidden_case = ":; case x in x) ;; esac; :";
  if (!parse(hidden_case))
    return fail("case publication fixture", hidden_case);
  ops.erase(std::remove_if(ops.begin(), ops.end(),
                           [](const shell_sair_operation_t &op) {
                             return op.kind != SHELL_SAIR_COMMAND_OCCURRENCE;
                           }),
            ops.end());
  graph.status &= ~SHELL_DEP_STATUS_SAIR_CASE;
  if (!rejected())
    return fail("reached case hidden by status flag", hidden_case);
  /* The second semicolon is a logical byte, not necessarily adjacent in
   * physical source. Both fallthrough terminators are context-sensitive. */
  const std::string continued = "case x in x) : ;\\\n; esac";
  if (!parse(continued) || ops.size() != 4 ||
      ops.back().kind != SHELL_SAIR_COMMAND_OCCURRENCE)
    return fail("continued case terminator", continued);
  /* A graph built with a caller-provided larger workspace must remain
   * admissible with the validator's fixed scratch storage. The dynamic
   * operand is retained and independently checked before proving the guard. */
  const std::string large_value(70000, 'x');
  const std::string large_guard =
      "if test \"${X}a\" = z; then :; else :; fi #" + std::string(2000, 'x');
  const shell_dep_entry_scalar_t fact = {
      "X",
      large_value.data(),
      1,
      static_cast<uint32_t>(large_value.size()),
      SHELL_DEP_SCALAR_EXACT,
      0,
      {}};
  if (shell_dep_graph_parse_with_abstract_predicates(
          large_guard.data(), large_guard.size(), "/workspace", &limits, &fact,
          1, &graph) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("large exact guard validation", large_guard);
  const char *fallthrough[] = {"case x in x) : ;\\\n;& y) : ;; esac"};
  for (const char *source : fallthrough)
    if (shell_dep_graph_parse_with_abstract_predicates(
            source, strlen(source), "/workspace", &limits, nullptr, 0,
            &graph) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid)
      return fail("continued retest rejected", source);
  return true;
}

bool loop_history_validation(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(4096, limits))
    return false;
  shell_dep_graph_t graph;
  auto parse = [&](const std::string &source) {
    return shell_dep_graph_parse_with_abstract_predicates(
               source.data(), source.size(), "/workspace", &limits, nullptr, 0,
               &graph) == SHELL_DEP_OK &&
           shell_dep_graph_validate(&graph).valid;
  };
  const std::string header =
      "for x in a; do for y in \"$x\" p; do :; done; done";
  if (!parse(header))
    return fail("loop history fixture", header);
  const auto *original_ops = graph.sair_operations;
  const auto *original_assignments = graph.scalar_assignments;
  auto op_count = graph.sair_operation_count;
  const auto assignment_count = graph.scalar_assignment_count;
  if (assignment_count != 3)
    return fail("loop history assignment census", header);
  std::vector<shell_sair_operation_t> pristine(original_ops,
                                               original_ops + op_count),
      ops;
  std::vector<shell_dep_scalar_assignment_t> assignments(
      original_assignments,
      original_assignments + graph.scalar_assignment_count);
  auto rejected = [&]() {
    graph.sair_operations = ops.data();
    graph.sair_operation_count = ops.size();
    graph.scalar_assignments = assignments.data();
    graph.scalar_assignment_count = assignments.size();
    bool result = !shell_dep_graph_validate(&graph).valid;
    graph.sair_operations = original_ops;
    graph.sair_operation_count = op_count;
    graph.scalar_assignments = original_assignments;
    graph.scalar_assignment_count = assignment_count;
    return result;
  };
  for (const auto &op : pristine)
    if (op.kind != SHELL_SAIR_SCALAR_READ &&
        op.kind != SHELL_SAIR_VALUE_COMPOSITION)
      ops.push_back(op);
  if (!rejected())
    return fail("entire dynamic snapshot missing", header);
  ops = pristine;
  assignments[2].value = "q";
  for (auto &op : ops)
    if (op.kind == SHELL_SAIR_SCALAR_ASSIGNMENT && op.index == 2)
      op.value = "q";
  if (!rejected())
    return fail("forged later dynamic assignment", header);
  ops = pristine;
  assignments[2].value = "p";
  assignments[0].value = "z";
  assignments[1].value = "z";
  for (auto &op : ops) {
    if (op.kind == SHELL_SAIR_SCALAR_ASSIGNMENT && op.index < 2)
      op.value = "z";
    if (op.kind == SHELL_SAIR_VALUE_COMPOSITION && op.value_len == 1 &&
        op.value[0] == 'a')
      op.value = "z";
  }
  if (!rejected())
    return fail("coordinated forged literal assignment", header);
  ops = pristine;
  assignments.assign(original_assignments, original_assignments + 3);
  assignments.pop_back();
  ops.erase(std::remove_if(ops.begin(), ops.end(),
                           [](const shell_sair_operation_t &op) {
                             return op.kind == SHELL_SAIR_SCALAR_ASSIGNMENT &&
                                    op.index == 2;
                           }),
            ops.end());
  if (!rejected())
    return fail("incomplete loop assignment history", header);
  if (!shell_dep_graph_validate(&graph).valid)
    return fail("restored loop history", header);
  const std::string constant_body = "for x in a b; do :; done";
  if (!parse(constant_body))
    return fail("constant loop body fixture", constant_body);
  ops.clear();
  for (uint32_t j = 0; j < graph.sair_operation_count; ++j)
    if (graph.sair_operations[j].kind != SHELL_SAIR_SCALAR_ASSIGNMENT)
      ops.push_back(graph.sair_operations[j]);
  graph.sair_operations = ops.data();
  graph.sair_operation_count = ops.size();
  graph.scalar_assignments = nullptr;
  graph.scalar_assignment_count = 0;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("loop body without assignments", constant_body);
  // Fresh visits, repeated values, zero-command bodies, and early breaks
  // must not be mistaken for missing snapshot values.
  const char *valid[] = {
      "for x in a b; do for y in \"$x\" p; do :; done; done",
      "for x in a a; do for y in \"$x\" \"$x\"; do break; done; done",
      "for x in a b; do for x in \"$x\" p; do continue; done; done",
      "for x in a b; do case \"$x\" in a) ;; b) ;; esac; done",
      "for x in a b; do for y in; do :; done; done; :",
      "for x in a b; do if true; then break; fi; done; :",
  };
  for (const char *text : valid)
    if (!parse(text))
      return fail("valid loop history", text);
  return true;
}

bool abstract_wildcard_boundaries(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(4096, limits))
    return false;
  shell_dep_graph_t graph;
  shell_dep_entry_scalar_t fact = {
      "MODE", nullptr, 4, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
  auto parse = [&](const std::string &source) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, &fact, 1, &graph);
  };
  const char *uncertain[] = {
      "case \"$MODE\" in ?*?) cat p/yes ;; *) cat p/no ;; esac",
      "case \"p/$MODE\" in p/*x) cat p/yes ;; *) cat p/no ;; esac",
      "case \"$MODE\" in b*) cat p/yes ;; *) cat p/no ;; esac",
      "case \"$MODE\" in [!a]*) cat p/yes ;; *) cat p/no ;; esac",
      "case \"${#MODE}\" in 1*) cat p/yes ;; *) cat p/no ;; esac",
  };
  for (const char *text : uncertain)
    if (parse(text) == SHELL_DEP_OK || graph.node_count ||
        graph.sair_operation_count)
      return fail("unsound abstract wildcard proof", text);
  const std::string required =
      "case \"$MODE\" in ?*) cat p/yes ;; *) cat p/no ;; esac";
  if (parse(required) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("wildcard refinement fixture", required);
  fact.kind = SHELL_DEP_SCALAR_PRESENT;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("weakened wildcard fact accepted", required);
  if (parse(required) == SHELL_DEP_OK || graph.node_count ||
      graph.sair_operation_count)
    return fail("unknown emptiness selected nonempty arm", required);
  const std::string split =
      "case \"$MODE\" in '') cat p/empty ;; ?*) cat p/nonempty ;; esac";
  if (parse(split) == SHELL_DEP_OK || graph.node_count ||
      graph.sair_operation_count)
    return fail("inconsistent abstract arm union", split);
  const std::string no_match =
      "case \"src/$MODE\" in build/*) cat p/no ;; esac";
  if (parse(no_match) != SHELL_DEP_OK || graph.node_count ||
      !graph.sair_operation_count || !shell_dep_graph_validate(&graph).valid)
    return fail("abstract wildcard no-match", no_match);
  // If the wildcard depends on unknown contents, preserve the ordinary
  // source-only alternative graph and the selector observation.
  const std::string unknown =
      "case \"$MODE\" in b*) cat p/yes ;; *) cat p/no ;; esac";
  shell_dep_entry_analysis_t analysis;
  std::vector<std::string> paths;
  if (shell_dep_graph_parse_abstract_entry_or_source(
          unknown.data(), unknown.size(), "/workspace", &limits, nullptr, 0,
          &graph, &analysis) != SHELL_DEP_OK ||
      analysis != SHELL_DEP_ENTRY_SOURCE_ONLY || graph.sair_operation_count ||
      !shell_dep_graph_validate(&graph).valid ||
      !predicate_paths(graph, paths) ||
      paths != std::vector<std::string>{"/workspace/p/no", "/workspace/p/yes"})
    return fail("unknown wildcard source fallback", unknown);
  bool observed = false;
  for (uint32_t i = 0; i < graph.edge_count; ++i) {
    const auto &edge = graph.edges[i];
    if (edge.type == SHELL_EDGE_ENV &&
        edge.flags == SHELL_DEP_EDGE_FLAG_ENV_READ) {
      const auto &doc = graph.nodes[edge.from].doc;
      observed |= doc.name_len == 4 && !memcmp(doc.name, "MODE", 4);
    }
  }
  if (!observed)
    return fail("unknown wildcard fallback lost selector read", unknown);
  return true;
}

bool automatic_case_partitions() {
  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t limits[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(4096, limits[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  size_t count;
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *facts = nullptr,
                   size_t n = 0, const shell_dep_limits_t *caps = nullptr) {
    memset(cases.data(), 0xa5, sizeof(cases[0]) * cases.size());
    count = 42;
    return shell_dep_graph_parse_abstract_entry_auto_partition(
        source.data(), source.size(), "/workspace", caps ? caps : limits, facts,
        n, "MODE", 4, cases.data(), &count);
  };
  auto empty = [&]() {
    for (const auto &item : cases)
      if (item.graph.node_count || item.graph.edge_count ||
          item.graph.sair_operations || item.graph.sair_operation_count ||
          item.graph.entry_scalars || item.graph.scalar_assignments)
        return false;
    return true;
  };
  const std::string source = "for file in a b; do case \"${MODE:-default}\" in "
                             "build) cat \"build/$file\" ;; "
                             "test|dev) cat \"development/$file\" ;; *) cat "
                             "\"other/$file\" ;; esac; done";
  if (parse(source) != SHELL_DEP_OK || count != 6)
    return fail("automatic case partitions", source);
  const char *literals[] = {"build", "test", "dev"};
  for (size_t i = 0; i < count; ++i) {
    const auto &fact = cases[i].facts[0];
    const auto &g = cases[i].graph;
    const std::string branch = i == 2             ? "build"
                               : i == 3 || i == 4 ? "development"
                                                  : "other";
    std::vector<std::string> paths;
    if (!shell_dep_graph_validate(&g).valid ||
        g.status != (SHELL_DEP_STATUS_SAIR_CASE |
                     (i == 5 ? SHELL_DEP_STATUS_SAIR_ABSTRACT_VALUE : 0)) ||
        !predicate_paths(g, paths) ||
        paths != std::vector<std::string>{"/workspace/" + branch + "/a",
                                          "/workspace/" + branch + "/b"})
      return fail("case partition reached paths", source);
    if (i == 0   ? (fact.value != nullptr)
        : i == 1 ? (!fact.value || fact.value_len)
        : i < 5  ? (fact.kind != SHELL_DEP_SCALAR_EXACT ||
                   std::string(fact.value, fact.value_len) != literals[i - 2])
                 : (fact.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES ||
                   fact.additional_exclusion_count != 2 ||
                   std::string(fact.value, fact.value_len) != literals[0] ||
                   std::string(fact.additional_exclusions[0].value,
                                fact.additional_exclusions[0].value_len) !=
                       literals[1] ||
                   std::string(fact.additional_exclusions[1].value,
                                fact.additional_exclusions[1].value_len) !=
                       literals[2]))
      return fail("case exhaustive partition facts", source);
    unsigned seen = 0;
    for (uint32_t j = 0; j < g.sair_operation_count; ++j) {
      const auto &op = g.sair_operations[j];
      if (op.kind != SHELL_SAIR_CASE_SELECTION)
        continue;
      ++seen;
      if (!j ||
          g.sair_operations[j - 1].value_kind !=
              (i == 5 ? SHELL_SAIR_VALUE_NONEMPTY : SHELL_SAIR_VALUE_EXACT))
        return fail("case partition selector precision", source);
    }
    if (seen != 2)
      return fail("case partition correlation", source);
  }
  const std::string affix =
      "case \"p/${MODE:-default}/s\" in 'p/build/s'|'p/test/s') cat p/yes ;; "
      "*) cat p/no ;; esac";
  if (parse(affix) != SHELL_DEP_OK || count != 5 ||
      std::string(cases[2].facts[0].value, cases[2].facts[0].value_len) !=
          "build" ||
      std::string(cases[3].facts[0].value, cases[3].facts[0].value_len) !=
          "test")
    return fail("case inverse affix discovery", affix);
  const std::string unquoted = "for file in a b; do case p/${MODE:-default}/s "
                               "in 'p/build/s'|'p/test/s') cat \"yes/$file\" "
                               ";; *) cat \"no/$file\" ;; esac; done";
  if (parse(unquoted) != SHELL_DEP_OK || count != 5 ||
      std::string(cases[2].facts[0].value, cases[2].facts[0].value_len) !=
          "build" ||
      std::string(cases[3].facts[0].value, cases[3].facts[0].value_len) !=
          "test")
    return fail("unquoted selector discovery", unquoted);
  for (size_t i = 0; i < count; ++i) {
    std::vector<std::string> paths;
    std::string family = i == 2 || i == 3 ? "yes" : "no";
    if (!shell_dep_graph_validate(&cases[i].graph).valid ||
        !predicate_paths(cases[i].graph, paths) ||
        paths != std::vector<std::string>{"/workspace/" + family + "/a",
                                          "/workspace/" + family + "/b"})
      return fail("unquoted partition projection", unquoted);
  }
  // A pattern language is not a literal exclusion. The residual category
  // can still match a wildcard, so automatic refinement must fail closed.
  const std::string wildcard =
      "case ${MODE:-default} in build) : ;; a*b*c) : ;; *) : ;; esac";
  if (parse(wildcard) == SHELL_DEP_OK || count || !empty())
    return fail("wildcard treated as equality constraint", wildcard);
  // The wildcard must cover the entire residual partition.
  const std::string anchored =
      "for file in a b; do case \"p/${MODE:-default}\" in p/build) cat "
      "\"build/$file\" ;; "
      "p/*) cat \"other/$file\" ;; *) cat p/unreachable ;; esac; done";
  if (parse(anchored) != SHELL_DEP_OK || count != 4)
    return fail("automatic partition with wildcard residual", anchored);
  for (size_t i = 0; i < count; ++i) {
    const std::string family = i == 2 ? "build" : "other";
    std::vector<std::string> paths;
    const auto &g = cases[i].graph;
    if (!shell_dep_graph_validate(&g).valid ||
        g.status != (SHELL_DEP_STATUS_SAIR_CASE |
                     (i == 3 ? SHELL_DEP_STATUS_SAIR_ABSTRACT_VALUE : 0)) ||
        !predicate_paths(g, paths) ||
        paths != std::vector<std::string>{"/workspace/" + family + "/a",
                                          "/workspace/" + family + "/b"})
      return fail("wildcard residual partition projection", anchored);
  }
  if (cases[3].facts[0].kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES ||
      std::string(cases[3].facts[0].value, cases[3].facts[0].value_len) !=
          "build")
    return fail("wildcard residual lost exclusion", anchored);
  const std::string late = source + "; cat \"${MODE:-default}\"";
  if (parse(late) == SHELL_DEP_OK || count || !empty())
    return fail("case partition late semantic failure", late);
  shell_dep_limits_t caps[capacity];
  memcpy(caps, limits, sizeof(caps));
  caps[5].max_nodes = 1;
  if (parse(source, nullptr, 0, caps) != SHELL_DEP_ETRUNC || count || !empty())
    return fail("case partition late capacity failure", source);
  const std::string too_many =
      "case \"${MODE:-default}\" in a|b|c|d|e) : ;; *) : ;; esac";
  if (parse(too_many) != SHELL_DEP_EUNMODELED || count || !empty())
    return fail("case partition exclusion bound", too_many);
  return true;
}

/* Unknown facts must not become invented bytes. Exercise the new proof
 * domains against concrete representatives, including operator-shaped data,
 * and require independent validation for every published graph. */
bool unknown_compositions_and_repeated_guards(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_graph_t graph;
  const shell_dep_entry_scalar_t present = {
      "X", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  const shell_dep_entry_scalar_t nonempty = {
      "X", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
  const shell_dep_entry_scalar_t exact = {
      "X", "abc", 1, 3, SHELL_DEP_SCALAR_EXACT, 0, {}};
  auto branch = [](const std::string &guard, bool truth = true) {
    return "if " + guard + "; then cat p/" + (truth ? "yes" : "no") +
           "; else cat p/" + (truth ? "no" : "yes") + "; fi";
  };
  auto parse = [&](const std::string &script,
                   const shell_dep_entry_scalar_t *facts, size_t count) {
    return shell_dep_graph_parse_with_abstract_predicates(
        script.data(), script.size(), "/workspace", &limits, facts, count,
        &graph);
  };
  auto check = [&](const std::string &script,
                   const shell_dep_entry_scalar_t *facts, size_t count,
                   bool abstract, unsigned predicates = 0) {
    if (parse(script, facts, count) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid)
      return fail("unknown composition/repeated guard admission", script);
    bool yes = false, no = false, unknown = false;
    unsigned evaluations = 0;
    for (uint32_t i = 0; i < graph.sair_operation_count; ++i) {
      const auto &op = graph.sair_operations[i];
      if (op.kind == SHELL_SAIR_COMMAND_OCCURRENCE) {
        std::string cmd(script.data() + op.source_offset, op.source_length);
        yes |= cmd == "cat p/yes";
        no |= cmd == "cat p/no";
      } else if (op.kind == SHELL_SAIR_PREDICATE_EVALUATION) {
        ++evaluations;
      } else if (op.kind == SHELL_SAIR_VALUE_COMPOSITION &&
                 (op.value_kind == SHELL_SAIR_VALUE_PRESENT ||
                  op.value_kind == SHELL_SAIR_VALUE_NONEMPTY)) {
        if (op.value || op.value_len)
          return fail("invented abstract bytes", script);
        unknown = true;
      }
    }
    return (yes && !no && abstract == unknown &&
            (!predicates || evaluations == predicates)) ||
           fail("wrong reached commands or precision", script);
  };
  struct fixture {
    std::string script;
    const shell_dep_entry_scalar_t *fact;
  };
  const fixture fixtures[] = {
      {branch("test -n \"${X:-a}${Y:-b}\""), nullptr},
      {branch("test -n \"${X:1:1}${Y-}\""), &exact},
      {"case ${X:-a}${Y:-b} in ?*) cat p/yes;; *) cat p/no;; esac", nullptr},
      {branch("test -n \"label: ${X-}\""), nullptr},
      {branch("test \"port: ${X-}\" = bad", false), nullptr},
      {branch("test \"${X-a}${Y+b}\" = \"${X-a}${Y+b}\""), nullptr},
      {branch("test \"${#X}\" = bogus", false), &present},
      {branch("test \"${#X}\" = 01", false), &present},
      {branch("test \"${#X}\" = 0", false), &nonempty},
      {"case \"${X-} / ${Y-}\" in ?*) cat p/yes;; *) cat p/no;; esac", nullptr},
  };
  const char *samples[] = {nullptr, "", "a", "-n", "=", "a b", "*"};
  for (const auto &f : fixtures) {
    if (!check(f.script, f.fact, f.fact ? 1 : 0, true))
      return false;
    for (const char *x : samples) {
      if (f.fact &&
          ((f.fact->kind == SHELL_DEP_SCALAR_PRESENT && !x) ||
           (f.fact->kind == SHELL_DEP_SCALAR_NONEMPTY && (!x || !*x))))
        continue;
      if (f.fact && f.fact->kind == SHELL_DEP_SCALAR_EXACT)
        x = f.fact->value;
      for (const char *y : samples) {
        const shell_dep_entry_scalar_t facts[] = {
            {"X",
             x,
             1,
             x ? static_cast<uint32_t>(strlen(x)) : 0,
             SHELL_DEP_SCALAR_EXACT,
             0,
             {}},
            {"Y",
             y,
             1,
             y ? static_cast<uint32_t>(strlen(y)) : 0,
             SHELL_DEP_SCALAR_EXACT,
             0,
             {}}};
        if (!check(f.script, facts, 2, false))
          return false;
      }
      if (f.fact && f.fact->kind == SHELL_DEP_SCALAR_EXACT)
        break;
    }
  }
  auto reject = [&](const std::string &script,
                    const shell_dep_entry_scalar_t *facts = nullptr) {
    return (parse(script, facts, facts ? 1 : 0) != SHELL_DEP_OK &&
            !graph.node_count && !graph.edge_count && !graph.sair_operations &&
            !graph.sair_operation_count && !graph.scalar_assignments &&
            !graph.entry_scalars) ||
           fail("unsafe unknown proof", script);
  };
  for (const auto &script :
       {branch("test -n \"${X-}${Y-}\""), branch("test -n \"p${X}${Y-}\""),
        branch("test -n \"p${X:=a}${Y-}\""), branch("test -n ${X:-a}${Y:-b}"),
        branch("test \"${X-a}${Y+b}\" = \"${X-a}${Y+c}\""),
        std::string("case ${X-}${Y-} in ?*) cat p/yes;; *) cat p/no;; esac"),
        std::string("while true; do for X in a; do :; done; done; cat p/no")})
    if (!reject(script))
      return false;
  if (!reject(branch("test \"${#X}\" = 0"), &present) ||
      !reject(branch("test -n \"p${#X}${Y-}\"")))
    return false;
  // The precision proof is tied to the caller's entry assumptions.
  auto weakened = nonempty;
  const std::string length = branch("test \"${#X}\" = 0", false);
  if (!check(length, &weakened, 1, true))
    return false;
  weakened.kind = SHELL_DEP_SCALAR_PRESENT;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("weakened length proof accepted", length);

  // Explicit fallback may retain both arms, but may not claim an exact
  // reached sequence or borrow discarded entry assumptions.
  const std::string ambiguous = branch("test -n \"${X-}${Y-}\"");
  shell_dep_entry_analysis_t analysis;
  if (shell_dep_graph_parse_abstract_entry_or_source(
          ambiguous.data(), ambiguous.size(), "/workspace", &limits, nullptr, 0,
          &graph, &analysis) != SHELL_DEP_OK ||
      analysis != SHELL_DEP_ENTRY_SOURCE_ONLY || graph.sair_operations ||
      graph.sair_operation_count || graph.entry_scalars ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("unknown composition fallback", ambiguous);
  const std::string ambiguous_loop =
      "while test -n \"${X-}\"; do for X in ''; do :; done; done; cat p/yes";
  if (shell_dep_graph_parse_abstract_entry_or_source(
          ambiguous_loop.data(), ambiguous_loop.size(), "/workspace", &limits,
          nullptr, 0, &graph, &analysis) == SHELL_DEP_OK ||
      analysis != SHELL_DEP_ENTRY_NONE || graph.node_count ||
      graph.edge_count || graph.sair_operations || graph.entry_scalars)
    return fail("unknown loop fallback publication", ambiguous_loop);
  const std::string state_loop =
      "while test -n \"$X\"; do for X in ''; do :; done; done; cat p/yes";
  if (!check(state_loop, &nonempty, 1, true, 2))
    return false;
  const std::string prefix = "for X in a; do :; done; ";
  const std::string tail = "; cat p/yes";
  for (const auto &script :
       {prefix + "while test \"$X\" = a; do for X in b; do :; done; done" +
            tail,
        prefix + "until test \"$X\" = b; do for X in b; do :; done; done" +
            tail,
        prefix +
            "while test \"$X\" = a; do for X in b; do :; done; continue; done" +
            tail})
    if (!check(script, nullptr, 0, false, 2))
      return false;
  const std::string multiple =
      prefix +
      "while test \"$X\" != c; do if test \"$X\" = a; then "
      "for X in b; do :; done; else for X in c; do :; done; fi; done" +
      tail;
  if (!check(multiple, nullptr, 0, false, 5))
    return false;
  if (!reject("while test -n \"${X-}\"; do for X in ''; do :; done; done" +
              tail))
    return false;
  // The documented limit counts source argv bytes, not resolved entry bytes.
  for (size_t n : {4088u, 4089u, 70000u}) {
    std::string script =
        branch("test '" + std::string(n, 'x') + "' = z", false);
    if (!workspace.limits(script.size() + 8192, limits))
      return false;
    if (n == 4088 ? !check(script, nullptr, 0, false) : !reject(script))
      return false;
  }
  return true;
}

/* Transform proofs are properties of the entire represented domain, not
 * concrete witnesses. Check admission, selected commands, publication and
 * independent validation against each representative exact state. */
bool abstract_transform_partitions(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_graph_t graph;
  const shell_dep_entry_scalar_t present = {
      "X", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  const shell_dep_entry_scalar_t nonempty = {
      "X", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
  const shell_dep_entry_scalar_t excluded = {
      "X", "abc", 1, 3, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 0, {}};
  auto branch = [](const std::string &guard, bool truth = true) {
    return "if " + guard + "; then cat p/" + (truth ? "yes" : "no") +
           "; else cat p/" + (truth ? "no" : "yes") + "; fi";
  };
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *fact) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, fact, fact ? 1 : 0,
        &graph);
  };
  auto selected = [](const std::string &source, const shell_dep_graph_t &g,
                     const char *expected) {
    unsigned commands = 0;
    for (uint32_t i = 0; i < g.sair_operation_count; ++i) {
      const auto &op = g.sair_operations[i];
      if (op.kind != SHELL_SAIR_COMMAND_OCCURRENCE)
        continue;
      std::string cmd(source.data() + op.source_offset, op.source_length);
      if (cmd.compare(0, 6, "cat p/") != 0)
        continue;
      if (cmd != expected)
        return false;
      ++commands;
    }
    return commands == 1 && shell_dep_graph_validate(&g).valid;
  };
  struct fixture {
    std::string source;
    const shell_dep_entry_scalar_t *fact;
  };
  const fixture fixtures[] = {
      {branch("test \"${X:0}\" = \"$X\""), &present},
      {branch("test -n \"${X:0:2}\""), &nonempty},
      {branch("test -n \"${X: -1}\""), &nonempty},
      {branch("test \"${X:2:1}\" = ab", false), &present},
      {branch("test \"${X#*}\" = \"$X\""), &present},
      {branch("test \"${X%**}\" = \"$X\""), &present},
      {branch("test \"${X%%}\" = \"$X\""), &present},
      {branch("test -n \"${X##abc}\""), &excluded},
      {branch("test -n \"${X%abc}\""), &excluded},
      {branch("test -n \"${X//a/b}\""), &nonempty},
      {branch("test -n \"${X/#a/b}\""), &nonempty},
      {branch("test \"${X//a/a}\" = \"$X\""), &present},
      {branch("test \"${X:0:1}\" = \"${X:0:1}\""), &present},
      {"case \"${X:0:1}\" in ?) cat p/yes;; *) cat p/no;; esac", &nonempty},
      {"case \"${X:0:1}\" in ??*) cat p/no;; *) cat p/yes;; esac", &present},
      {"case \"p${X: -1}q\" in p?q) cat p/yes;; *) cat p/no;; esac", &nonempty},
  };
  const char *samples[] = {"",   "a", "abc", "abca", "zabc", "zz",
                           "-n", "=", "a b", "*",    "\n"};
  for (const auto &f : fixtures) {
    if (parse(f.source, f.fact) != SHELL_DEP_OK ||
        !selected(f.source, graph, "cat p/yes"))
      return fail("abstract transform proof", f.source);
    bool abstract = false;
    for (uint32_t i = 0; i < graph.sair_operation_count; ++i) {
      const auto &op = graph.sair_operations[i];
      if (op.kind == SHELL_SAIR_VALUE_COMPOSITION &&
          (op.value_kind == SHELL_SAIR_VALUE_PRESENT ||
           op.value_kind == SHELL_SAIR_VALUE_NONEMPTY)) {
        if (op.value || op.value_len)
          return fail("invented transform bytes", f.source);
        abstract = true;
      }
    }
    if (!abstract)
      return fail("missing abstract transform", f.source);
    for (const char *sample : samples) {
      if ((!*sample && f.fact->kind != SHELL_DEP_SCALAR_PRESENT) ||
          (f.fact->kind == SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES &&
           !strcmp(sample, "abc")))
        continue;
      const shell_dep_entry_scalar_t exact = {
          "X",
          sample,
          1,
          static_cast<uint32_t>(strlen(sample)),
          SHELL_DEP_SCALAR_EXACT,
          0,
          {}};
      if (parse(f.source, &exact) != SHELL_DEP_OK ||
          !selected(f.source, graph, "cat p/yes"))
        return fail("concrete transform disagrees", f.source);
    }
  }
  const fixture unsafe[] = {
      // A malformed UTF-8 byte beside a valid multibyte character can
      // make Bash match this two-character slice bytewise (>=3 bytes).
      {"case \"${X:0:2}\" in ???*) cat p/no;; *) cat p/yes;; esac", &present},
      {branch("test -n \"${X:0:1}\""), nullptr},
      {branch("test -n \"${X:0:1}\""), &present},
      {branch("test -n \"${X:2:1}\""), &nonempty},
      {branch("test -n \"${X:0:-1}\""), &nonempty},
      {branch("test \"${X:0:1}\" = \"${X:1:1}\""), &nonempty},
      {branch("test \"${X/a/b}\" = \"${X/a/c}\""), &present},
      {branch("test -n \"${X//a/}\""), &nonempty},
      {branch("test -n \"${X##abc}\""), &nonempty},
      {branch("test -n \"${X##a*}\""), &excluded},
      {branch("test -n ${X:0:1}"), &nonempty},
      {"case \"${X:0:1}\" in ?) cat p/yes;; *) cat p/no;; esac", &present},
  };
  for (const auto &f : unsafe)
    if (parse(f.source, f.fact) == SHELL_DEP_OK || graph.node_count ||
        graph.edge_count || graph.sair_operations ||
        graph.sair_operation_count || graph.entry_scalars ||
        graph.scalar_assignments)
      return fail("unsafe transform admission", f.source);

  // The graph borrows the entry assumptions. Weakening one must invalidate
  // the retained proof, not silently change the reached command sequence.
  auto weakened = excluded;
  const std::string trim = branch("test -n \"${X##abc}\"");
  if (parse(trim, &weakened) != SHELL_DEP_OK ||
      !selected(trim, graph, "cat p/yes"))
    return fail("trim weakening fixture", trim);
  weakened = nonempty;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("trim proof survived exclusion removal", trim);
  weakened = nonempty;
  const std::string slice =
      "case \"${X:0:1}\" in ?) cat p/yes;; *) cat p/no;; esac";
  if (parse(slice, &weakened) != SHELL_DEP_OK ||
      !selected(slice, graph, "cat p/yes"))
    return fail("slice weakening fixture", slice);
  weakened = present;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("slice proof survived nullness weakening", slice);

  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t caps[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(4096, caps[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  struct partition_fixture {
    std::string source;
    const char *paths[4];
  };
  const partition_fixture partitions[] = {
      {branch("test \"label: ${X-}\" = 'label: abc'"),
       {"cat p/no", "cat p/no", "cat p/yes", "cat p/no"}},
      {"if test -v X; then " + branch("test \"${X:0}\" = abc") +
           "; else cat p/absent; fi",
       {"cat p/absent", "cat p/no", "cat p/yes", "cat p/no"}},
      {"if test -v X; then " + branch("test -n \"${X##abc}\"") +
           "; else cat p/absent; fi",
       {"cat p/absent", "cat p/no", "cat p/no", "cat p/yes"}},
  };
  for (const auto &f : partitions) {
    size_t count = 0;
    if (shell_dep_graph_parse_abstract_entry_auto_partition(
            f.source.data(), f.source.size(), "/workspace", caps, nullptr, 0,
            "X", 1, cases.data(), &count) != SHELL_DEP_OK ||
        count != 4)
      return fail("automatic transform partition", f.source);
    for (size_t i = 0; i < count; ++i) {
      const auto &item = cases[i];
      const auto &fact = item.facts[0];
      if (item.graph.entry_scalars != item.facts ||
          !selected(f.source, item.graph, f.paths[i]) ||
          fact.kind != (i == 3 ? SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES
                               : SHELL_DEP_SCALAR_EXACT) ||
          (i == 0   ? fact.value != nullptr
           : i == 1 ? !fact.value || fact.value_len != 0
                    : !fact.value || fact.value_len != 3 ||
                          memcmp(fact.value, "abc", 3)))
        return fail("incorrect transform partition refinement", f.source);
      if (i >= 2) {
        uintptr_t begin = reinterpret_cast<uintptr_t>(f.source.data());
        uintptr_t at = reinterpret_cast<uintptr_t>(fact.value);
        if (at < begin || at > begin + f.source.size() ||
            fact.value_len > begin + f.source.size() - at)
          return fail("transform partition hint not source-backed", f.source);
      }
    }
  }
  // Discovery does not grant presence: an unguarded transform must fail
  // for the absent alternative, and cannot publish the remaining cases.
  const std::string absent = branch("test -n \"${X##abc}\"");
  size_t count = 42;
  if (shell_dep_graph_parse_abstract_entry_auto_partition(
          absent.data(), absent.size(), "/workspace", caps, nullptr, 0, "X", 1,
          cases.data(), &count) == SHELL_DEP_OK ||
      count)
    return fail("transform partition assumed absence safe", absent);
  for (const auto &item : cases)
    if (item.graph.node_count || item.graph.edge_count ||
        item.graph.sair_operations || item.graph.entry_scalars ||
        item.graph.scalar_assignments)
      return fail("partial transform partition published", absent);
  return true;
}

/* Category-wise proof joins preserve unknown bytes and can discover finite
 * entry boundaries through nullness-producing transformations. */
bool correlated_nullness_partitions(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_graph_t graph;
  const shell_dep_entry_scalar_t present = {
      "X", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  const shell_dep_entry_scalar_t nullish = {
      "X", nullptr, 1, 0, SHELL_DEP_SCALAR_NULLISH, 0, {}};
  const shell_dep_entry_scalar_t excluded = {
      "X", "abc", 1, 3, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 0, {}};
  auto branch = [](const char *guard) {
    return std::string("if ") + guard + "; then cat p/yes; else cat p/no; fi";
  };
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *fact) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, fact, fact ? 1 : 0,
        &graph);
  };
  auto selected = [](const std::string &source, const shell_dep_graph_t &g,
                     const char *path) {
    if (!shell_dep_graph_validate(&g).valid)
      return false;
    unsigned paths = 0;
    for (uint32_t i = 0; i < g.sair_operation_count; ++i) {
      const auto &op = g.sair_operations[i];
      if (op.kind == SHELL_SAIR_COMMAND_OCCURRENCE &&
          source.compare(op.source_offset, 6, "cat p/") == 0) {
        if (source.compare(op.source_offset, op.source_length, path) != 0)
          return false;
        ++paths;
      }
    }
    return paths == 1;
  };
  struct fixture {
    std::string source;
    const shell_dep_entry_scalar_t *fact;
    const char *selected;
  };
  const fixture positive[] = {
      {branch("test -n \"${X+yes}${X-no}\""), nullptr, "cat p/yes"},
      {branch("test -z \"${X+yes}${X-no}\""), nullptr, "cat p/no"},
      {branch("test \"${X+yes}\" -o \"${X-no}\""), nullptr, "cat p/yes"},
      {branch("test \"${X+yes}\" -o \"${X-no}\""), &nullish, "cat p/yes"},
      {branch("test -v X -o -n \"${X-no}\""), nullptr, "cat p/yes"},
      {branch("test -v X -o '' != \"${X-no}\""), nullptr, "cat p/yes"},
      {branch("test -v X -o prefix: = \"prefix:${X-}\""), nullptr, "cat p/yes"},
      {branch("test -v X -o prefix: = \"prefix:${X-}${X:+x}\""), nullptr,
       "cat p/yes"},
      {branch("test -n \"${X:+yes}${X:-no}\""), nullptr, "cat p/yes"},
      {branch("test \"${X#abc}\" = \"${X#abc}\""), &present, "cat p/yes"},
      {branch("test \"${X%%a*}\" = \"${X%%a*}\""), &present, "cat p/yes"},
      {branch("test \"${X//a/}\" = \"${X//a/}\""), &present, "cat p/yes"},
      {branch("test -n \"${X/abc/}\""), &excluded, "cat p/yes"},
      {branch("test -n \"${X/#abc/}\""), &excluded, "cat p/yes"},
      {branch("test -n \"${X/%abc/}\""), &excluded, "cat p/yes"},
      {branch("test -n \"$((1+2))${X-}\""), nullptr, "cat p/yes"},
      {branch("test -n \"${X-}$((1+2))\""), nullptr, "cat p/yes"},
      {"case \"${X+yes}${X-no}\" in ?*) cat p/yes;; *) cat p/no;; esac",
       nullptr, "cat p/yes"},
      {"case \"$((1+2))${X-}\" in ?*) cat p/yes;; *) cat p/no;; esac", nullptr,
       "cat p/yes"},
  };
  const char *values[] = {nullptr,  "",  "a",   "abc", "aabc",
                          "abcabc", "z", "x y", "a/b"};
  for (const auto &f : positive) {
    if (parse(f.source, f.fact) != SHELL_DEP_OK ||
        !selected(f.source, graph, f.selected))
      return fail("category-wise abstract proof", f.source);
    bool abstract = false;
    for (uint32_t i = 0; i < graph.sair_operation_count; ++i) {
      const auto &op = graph.sair_operations[i];
      if (op.kind == SHELL_SAIR_VALUE_COMPOSITION &&
          (op.value_kind == SHELL_SAIR_VALUE_PRESENT ||
           op.value_kind == SHELL_SAIR_VALUE_NONEMPTY)) {
        if (op.value || op.value_len)
          return fail("category proof fabricated bytes", f.source);
        abstract = true;
      }
    }
    if (!abstract)
      return fail("category proof lost abstract metadata", f.source);
    for (const char *value : values) {
      if (f.fact == &present && !value)
        continue;
      if (f.fact == &nullish && value && *value)
        continue;
      if (f.fact == &excluded && (!value || !*value || !strcmp(value, "abc")))
        continue;
      const shell_dep_entry_scalar_t exact = {
          "X",
          value,
          1,
          value ? static_cast<uint32_t>(strlen(value)) : 0,
          SHELL_DEP_SCALAR_EXACT,
          0,
          {}};
      if (parse(f.source, &exact) != SHELL_DEP_OK ||
          !selected(f.source, graph, f.selected))
        return fail("category proof concrete refinement", f.source);
    }
  }
  const fixture uncertain[] = {
      {branch("test -n \"${X+yes}${Y-no}\""), nullptr, nullptr},
      {branch("test -v X -o prefix: = \"prefix:${X-}${Y:+x}\""), nullptr,
       nullptr},
      {branch("test \"${X-}${X-}\" = \"${X-}\""), nullptr, nullptr},
      {branch("test \"${X-}${X-}\" = \"${X-}${X+a}\""), nullptr, nullptr},
      {branch("test -n \"${X//abc/}\""), &excluded, nullptr},
      {branch("test -n \"${X#abc}\""), &present, nullptr},
      {branch("test \"${X#abc}\" = \"${X##abc}\""), nullptr, nullptr},
      {branch("test -n \"$((1/0))${X-}\""), nullptr, nullptr},
      {branch("test -n \"$((X=1))${X-}\""), nullptr, nullptr},
      {branch("test -n \"${X#abc}${X:+yes}\""), &present, nullptr},
  };
  for (const auto &f : uncertain)
    if (parse(f.source, f.fact) == SHELL_DEP_OK || graph.node_count ||
        graph.edge_count || graph.sair_operations || graph.entry_scalars ||
        graph.scalar_assignments)
      return fail("uncertain category proof admitted", f.source);

  auto weakened = excluded;
  const std::string deletion = branch("test -n \"${X/abc/}\"");
  if (parse(deletion, &weakened) != SHELL_DEP_OK ||
      !selected(deletion, graph, "cat p/yes"))
    return fail("deletion weakening fixture", deletion);
  weakened.kind = SHELL_DEP_SCALAR_NONEMPTY;
  weakened.value = nullptr;
  weakened.value_len = 0;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("deletion proof survived exclusion removal", deletion);

  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t caps[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(4096, caps[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  const std::string inners[] = {
      branch("test \"${X##abc}\" = ''"),
      "case ${X%abc} in '') cat p/yes;; *) cat p/no;; esac",
      branch("test yes -a -z \"${X##abc}\""),
      branch("test -z \"${X/abc/}\""),
      "case \"${X/#abc/}\" in '') cat p/yes;; *) cat p/no;; esac",
  };
  auto outer = [](const std::string &inner) {
    return "if test -v X; then " + inner + "; else cat p/absent; fi";
  };
  for (const auto &inner : inners) {
    const std::string source = outer(inner);
    size_t count = 0;
    if (shell_dep_graph_parse_abstract_entry_auto_partition(
            source.data(), source.size(), "/workspace", caps, nullptr, 0, "X",
            1, cases.data(), &count) != SHELL_DEP_OK ||
        count != 4)
      return fail("automatic nullness partition", source);
    const char *paths[] = {"cat p/absent", "cat p/yes", "cat p/yes",
                           "cat p/no"};
    for (size_t i = 0; i < count; ++i) {
      const auto &item = cases[i];
      const auto &fact = item.facts[0];
      if (item.graph.entry_scalars != item.facts ||
          !selected(source, item.graph, paths[i]) ||
          fact.kind != (i == 3 ? SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES
                               : SHELL_DEP_SCALAR_EXACT) ||
          (i == 0   ? fact.value != nullptr
           : i == 1 ? !fact.value || fact.value_len != 0
                    : !fact.value || fact.value_len != 3 ||
                          memcmp(fact.value, "abc", 3)))
        return fail("incorrect nullness partition refinement", source);
    }
  }
  // Excluding one literal cannot cover global deletion, and the absence
  // partition must not assume a direct transform is total under nounset.
  for (const auto &source : {outer(branch("test -z \"${X//abc/}\"")),
                             branch("test -z \"${X/abc/}\"")}) {
    size_t count = 42;
    if (shell_dep_graph_parse_abstract_entry_auto_partition(
            source.data(), source.size(), "/workspace", caps, nullptr, 0, "X",
            1, cases.data(), &count) == SHELL_DEP_OK ||
        count)
      return fail("unsafe automatic nullness partition", source);
    for (const auto &item : cases)
      if (item.graph.node_count || item.graph.edge_count ||
          item.graph.sair_operations || item.graph.entry_scalars ||
          item.graph.scalar_assignments)
        return fail("partial nullness partition published", source);
  }
  return true;
}

/* Exact category outputs are proofs about the whole input category, not
 * representative nonempty ENV strings. Cover new string/numeric proofs,
 * finite case dispatch, exact field lowering and rebinding. */
bool category_value_projections(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_graph_t graph;
  const shell_dep_entry_scalar_t present = {
      "X", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  const shell_dep_entry_scalar_t excluded = {
      "X", "abc", 1, 3, SHELL_DEP_SCALAR_EXCLUDES, 0, {}};
  const shell_dep_entry_scalar_t nullish = {
      "X", nullptr, 1, 0, SHELL_DEP_SCALAR_NULLISH, 0, {}};
  auto branch = [](const char *guard) {
    return std::string("if ") + guard + "; then cat p/yes; else cat p/no; fi";
  };
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *fact, bool abstract) {
    return abstract ? shell_dep_graph_parse_with_abstract_predicates(
                          source.data(), source.size(), "/workspace", &limits,
                          fact, fact ? 1 : 0, &graph)
                    : shell_dep_graph_parse_with_entry_scalars(
                          source.data(), source.size(), "/workspace", &limits,
                          fact, fact ? 1 : 0, &graph);
  };
  auto paths_are = [&](const std::vector<std::string> &wanted) {
    std::vector<std::string> paths;
    return shell_dep_graph_validate(&graph).valid &&
           predicate_paths(graph, paths) && paths == wanted;
  };
  struct fixture {
    std::string source;
    const shell_dep_entry_scalar_t *fact;
  };
  const fixture positive[] = {
      {branch("test \"${X+a}${X:+b}\" != z"), nullptr},
      {branch("test \"${X+a}${X:+a}\" = \"${X:+a}${X+a}\""), nullptr},
      {branch("test -v X -o z = \"${X-z}\""), nullptr},
      {branch("test -v X -o 3z = \"$((1+2))${X-z}\""), nullptr},
      {branch("test \"${#X}\" != \"${X:+00}\""), &present},
      {branch("test \"$X\" != \"a${X:+bc}\""), &excluded},
      {branch("test \"1${X:+2}\" -ge 1"), nullptr},
      {branch("test \"1${X:+2}\" -lt \"20${Y:+3}\""), nullptr},
      {branch("test \"1${X:+2}\" -eq \"1${X:+2}\""), nullptr},
      {"case \"${X+a}${X:+b}\" in ''|a|ab) cat p/yes;; *) cat p/no;; esac",
       nullptr},
      {"case \"${X+a}${X:+b}\" in ''|a|a?) cat p/yes;; *) cat p/no;; esac",
       nullptr},
      {"case \"${X+a}${X:+b}\" in z) cat p/no;; esac; cat p/yes", nullptr},
  };
  for (const auto &f : positive) {
    if (parse(f.source, f.fact, true) != SHELL_DEP_OK ||
        !paths_are({"/workspace/p/yes"}))
      return fail("category exact output proof", f.source);
    bool abstract_value = false;
    for (uint32_t i = 0; i < graph.sair_operation_count; ++i) {
      const auto &op = graph.sair_operations[i];
      if (op.kind == SHELL_SAIR_VALUE_COMPOSITION &&
          op.value_kind != SHELL_SAIR_VALUE_EXACT) {
        if (op.value || op.value_len)
          return fail("category proof fabricated operand bytes", f.source);
        abstract_value = true;
      }
    }
    if (!abstract_value)
      return fail("category proof lost abstract publication", f.source);
    // Compare the selected path with concrete refinements. These are
    // separate graph constructions, not representative inputs to the proof.
    for (const char *x : {static_cast<const char *>(nullptr), "", "a", "abc",
                          "abcabc", "x y", "12", "00"}) {
      if ((f.fact == &present && !x) ||
          (f.fact == &excluded && (!x || !strcmp(x, "abc"))))
        continue;
      const shell_dep_entry_scalar_t facts[] = {
          {"X",
           x,
           1,
           x ? static_cast<uint32_t>(strlen(x)) : 0,
           SHELL_DEP_SCALAR_EXACT,
           0,
           {}},
          {"Y", "", 1, 0, SHELL_DEP_SCALAR_EXACT, 0, {}}};
      for (const char *y : {static_cast<const char *>(nullptr), "", "v"}) {
        auto concrete = std::vector<shell_dep_entry_scalar_t>(facts, facts + 2);
        concrete[1].value = y;
        concrete[1].value_len = y ? static_cast<uint32_t>(strlen(y)) : 0;
        if (shell_dep_graph_parse_with_entry_scalars(
                f.source.data(), f.source.size(), "/workspace", &limits,
                concrete.data(), concrete.size(), &graph) != SHELL_DEP_OK ||
            !paths_are({"/workspace/p/yes"}))
          return fail("category proof concrete refinement", f.source);
      }
    }
  }
  // The concrete wildcard evaluator intentionally declines non-ASCII
  // strings. Preserve the earlier universal abstract wildcard proof.
  const shell_dep_entry_scalar_t unicode = {
      "X", "\xc3\xa9", 1, 2, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const std::string universal =
      "case \"${X}${Y+foo}\" in ?*) cat p/yes;; *) cat p/no;; esac";
  if (parse(universal, &unicode, true) != SHELL_DEP_OK ||
      !paths_are({"/workspace/p/yes"}))
    return fail("finite projection lost abstract wildcard proof", universal);

  const fixture uncertain[] = {
      {branch("test \"${X+a}${X:+b}\" = a"), nullptr},
      {branch("test \"${X+a}${X:+a}\" = \"${Y:+a}${Y+a}\""), nullptr},
      {branch("test -v X -o z = \"${X-y}\""), nullptr},
      {branch("test \"${X:+2}\" -ge 0"), nullptr},  // empty is not numeric
      {branch("test \"1${X:+x}\" -ge 0"), nullptr}, // possible invalid integer
      {branch("test \"1${X:+2}\" -gt 3"), nullptr},
      {branch("test \"1${X:+2}\" -eq \"1${Y:+2}\""), nullptr},
      {branch("test \"${#X}\" != \"${X:+00}\""), nullptr}, // possible nounset
      {"case \"${X+a}${X:+b}\" in a) cat p/yes;; *) cat p/no;; esac", nullptr},
      {"cat \"p/${X+foo}${X-foo}\"", nullptr},
      {"cat ${X+}${X-}", &nullish}, // no unquoted field
  };
  for (const auto &f : uncertain)
    if (parse(f.source, f.fact, true) == SHELL_DEP_OK || graph.node_count ||
        graph.edge_count || graph.sair_operations || graph.entry_scalars ||
        graph.scalar_assignments)
      return fail("uncertain category output admitted", f.source);

  // Unknown ENV must not become one arbitrarily selected reached trace.
  // Source fallback publishes no journal/entry assumptions; an explicit
  // partition may instead retain three independently exact field graphs.
  shell_dep_entry_analysis_t analysis;
  const std::string ambiguous = branch("test \"${X+a}${X:+b}\" = a");
  if (shell_dep_graph_parse_abstract_entry_or_source(
          ambiguous.data(), ambiguous.size(), "/workspace", &limits, nullptr, 0,
          &graph, &analysis) != SHELL_DEP_OK ||
      analysis != SHELL_DEP_ENTRY_SOURCE_ONLY || graph.sair_operations ||
      graph.sair_operation_count || graph.entry_scalars ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("finite category source fallback", ambiguous);
  constexpr size_t capacity = SHELL_DEP_ENTRY_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t caps[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(4096, caps[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  size_t count = 0;
  const std::string finite = "cat \"p/${X+a}${X:+b}/file\"";
  if (parse(finite, nullptr, false) == SHELL_DEP_OK ||
      shell_dep_graph_parse_entry_partition(
          finite.data(), finite.size(), "/workspace", caps, nullptr, 0, "X", 1,
          cases.data(), &count) != SHELL_DEP_OK ||
      count != capacity)
    return fail("finite field partition", finite);
  const char *wanted[] = {"/workspace/p/file", "/workspace/p/a/file",
                          "/workspace/p/ab/file"};
  for (size_t i = 0; i < count; ++i) {
    const auto &item = cases[i];
    std::vector<std::string> paths;
    if (item.graph.entry_scalars != item.facts ||
        !shell_dep_graph_validate(&item.graph).valid ||
        !predicate_paths(item.graph, paths) ||
        paths != std::vector<std::string>{wanted[i]})
      return fail("finite field partition path", finite);
  }

  struct exact_fixture {
    std::string source;
    std::vector<std::string> paths;
  };
  const exact_fixture exact[] = {
      {"cat \"p/${X+foo}${X-foo}\"", {"/workspace/p/foo"}},
      {"cat p/${X+foo}${X-foo}", {"/workspace/p/foo"}},
      {"for Z in \"${X+foo}${X-foo}\"; do cat \"p/$Z\"; done",
       {"/workspace/p/foo"}},
      {"case ${X+foo}${X-foo} in foo) cat p/yes;; *) cat p/no;; esac",
       {"/workspace/p/yes"}},
      {"for Y in a b; do cat \"p/${X+foo}${X-foo}/$Y\"; done",
       {"/workspace/p/foo/a", "/workspace/p/foo/b"}},
      {"for Y in a b; do cat \"p/${X+foo}${X-foo}\"; "
       "for X in z; do :; done; done",
       {"/workspace/p/foo", "/workspace/p/fooz"}},
  };
  for (const auto &f : exact) {
    if (parse(f.source, &nullish, false) != SHELL_DEP_OK ||
        !paths_are(f.paths) ||
        (graph.status & (SHELL_DEP_STATUS_ABSTRACT_ARGV |
                         SHELL_DEP_STATUS_SAIR_ABSTRACT_VALUE)))
      return fail("common exact category field", f.source);
    for (const char *x : {static_cast<const char *>(nullptr), ""}) {
      const shell_dep_entry_scalar_t concrete = {
          "X", x, 1, 0, SHELL_DEP_SCALAR_EXACT, 0, {}};
      if (parse(f.source, &concrete, false) != SHELL_DEP_OK ||
          !paths_are(f.paths))
        return fail("common field concrete refinement", f.source);
    }
  }
  // The graph borrows the fact: a weakened retained assumption must not
  // validate an output or predicate no longer proved for the entire domain.
  auto weakened = nullish;
  if (parse(exact[0].source, &weakened, false) != SHELL_DEP_OK ||
      !paths_are(exact[0].paths))
    return fail("common field weakening fixture", exact[0].source);
  weakened.kind = SHELL_DEP_SCALAR_PRESENT;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("common field survived weakened fact", exact[0].source);
  weakened = excluded;
  if (parse(positive[5].source, &weakened, true) != SHELL_DEP_OK ||
      !paths_are({"/workspace/p/yes"}))
    return fail("projected exclusion fixture", positive[5].source);
  weakened.kind = SHELL_DEP_SCALAR_PRESENT;
  weakened.value = nullptr;
  weakened.value_len = 0;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("projected equality survived exclusion removal",
                positive[5].source);

  // The finite output proof has an explicit bound. No truncated field or
  // partial graph may be published after that bound is exceeded.
  for (size_t n : {256u, 257u}) {
    std::string literal(n, 'a');
    std::string source = "for Z in \"${X+" + literal + "}${X-" + literal +
                         "}\"; do cat \"p/$Z\"; done";
    if (n == 256) {
      if (parse(source, &nullish, false) != SHELL_DEP_OK ||
          !paths_are({"/workspace/p/" + literal}))
        return fail("category output at byte bound", source);
    } else if (parse(source, &nullish, false) == SHELL_DEP_OK ||
               graph.node_count || graph.edge_count || graph.sair_operations ||
               graph.entry_scalars)
      return fail("category output beyond byte bound", source);
  }
  return true;
}

/* A complete finite output grid correlates axes by scalar name, not by
 * fragment order. Unknown input bytes must never be published as exact. */
bool multi_axis_category_projections(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_graph_t graph;
  auto branch = [](const char *guard) {
    return std::string("if ") + guard + "; then cat p/yes; else cat p/no; fi";
  };
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *facts, size_t count,
                   bool abstract) {
    return abstract ? shell_dep_graph_parse_with_abstract_predicates(
                          source.data(), source.size(), "/workspace", &limits,
                          facts, count, &graph)
                    : shell_dep_graph_parse_with_entry_scalars(
                          source.data(), source.size(), "/workspace", &limits,
                          facts, count, &graph);
  };
  auto paths_are = [&](const std::vector<std::string> &wanted) {
    std::vector<std::string> paths;
    return shell_dep_graph_validate(&graph).valid &&
           predicate_paths(graph, paths) && paths == wanted;
  };
  auto unpublished = [&]() {
    return !graph.node_count && !graph.edge_count && !graph.sair_operations &&
           !graph.entry_scalars && !graph.scalar_assignments;
  };
  const std::string positive[] = {
      branch("test \"${X+a}${Y+b}\" != z"),
      branch("test \"${X+a}${Y+a}\" = \"${Y+a}${X+a}\""),
      branch("test \"1${X:+2}${Y:+3}\" -ge 1"),
      "case \"${X+a}${Y+b}\" in ''|a|b|ab) cat p/yes;; *) cat p/no;; esac",
      "case ${X+a}${Y+b} in ''|a|b|ab) cat p/yes;; *) cat p/no;; esac",
      branch("test -z \"${X+a}\" -o -n \"${X+a}\""),
      branch("test \"${X+a}${Y+b}\" != z -a \"${Y+b}${X+a}\" != z"),
      branch("test -v X -o \"${X+a}${Y+b}\" != a"),
      branch("test \\( \"${X+a}\" = \"${X+a}\" \\)"),
      branch("test ! \"1${X:+2}\" -lt 1"),
      branch("[ ! \"1${X:+2}${Y:+3}\" -lt 1 ]"),
      branch("test \"${X+a}${Y+b}\" != \"${Y+b}${Z+a}z\""),
  };
  for (const auto &source : positive) {
    if (parse(source, nullptr, 0, true) != SHELL_DEP_OK ||
        !paths_are({"/workspace/p/yes"}))
      return fail("multi-axis category proof", source);
    bool abstract_value = false;
    for (uint32_t i = 0; i < graph.sair_operation_count; ++i) {
      const auto &op = graph.sair_operations[i];
      if (op.kind == SHELL_SAIR_VALUE_COMPOSITION &&
          op.value_kind != SHELL_SAIR_VALUE_EXACT) {
        if (op.value || op.value_len)
          return fail("multi-axis invented bytes", source);
        abstract_value = true;
      }
    }
    if (!abstract_value)
      return fail("multi-axis lost abstract value", source);
    for (const char *x : {static_cast<const char *>(nullptr), "", "-n"})
      for (const char *y : {static_cast<const char *>(nullptr), "", " x y "})
        for (const char *z : {static_cast<const char *>(nullptr), "", "v"}) {
          const shell_dep_entry_scalar_t facts[] = {
              {"X",
               x,
               1,
               x ? static_cast<uint32_t>(strlen(x)) : 0,
               SHELL_DEP_SCALAR_EXACT,
               0,
               {}},
              {"Y",
               y,
               1,
               y ? static_cast<uint32_t>(strlen(y)) : 0,
               SHELL_DEP_SCALAR_EXACT,
               0,
               {}},
              {"Z",
               z,
               1,
               z ? static_cast<uint32_t>(strlen(z)) : 0,
               SHELL_DEP_SCALAR_EXACT,
               0,
               {}}};
          if (parse(source, facts, 3, false) != SHELL_DEP_OK ||
              !paths_are({"/workspace/p/yes"}))
            return fail("multi-axis concrete refinement", source);
        }
  }
  const std::string uncertain[] = {
      branch("test \"${X+a}${Y+b}\" = ab"),
      branch("test \"${X+a}${Y+b}\" = \"${Y+b}${X+a}\""),
      branch("test \"${X+a}${Y+a}\" = \"${X+a}${Z+a}\""),
      branch("test \"1${X:+2}${Y:+x}\" -ge 1"),
      branch("test \"${X:+2}${Y:+3}\" -ge 0"),
      branch("test ${X+a}${Y+b} != z"),
      branch("test -z \"${X+a}\" -o -n \"${X+-a}\""),
      branch("test \"${X+a}${Y+b}${Z+c}${W+d}\" != z"),
      "case \"${X+a}${Y+b}\" in a) cat p/yes;; *) cat p/no;; esac",
  };
  for (const auto &source : uncertain)
    if (parse(source, nullptr, 0, true) == SHELL_DEP_OK || !unpublished())
      return fail("multi-axis uncertainty or incompatible edges", source);

  shell_dep_entry_scalar_t nullish[] = {
      {"X", nullptr, 1, 0, SHELL_DEP_SCALAR_NULLISH, 0, {}},
      {"Y", nullptr, 1, 0, SHELL_DEP_SCALAR_NULLISH, 0, {}}};
  // Previously these proved pure guards had to reject the ordinary
  // builder's incompatible file-test edges. Retain the proved grammar.
  const std::string compatible =
      branch("test \"${X:+x}${Y:+y}$((1+2))\" != \"${Y+b}${Z+a}\" -a 0");
  const std::string incompatible =
      branch("test \"${Y+a}${X+a}\" = \"${X+a}p${Y+b}\" -a z");
  auto no_file_predicates = [&]() {
    for (uint32_t e = 0; e < graph.edge_count; ++e)
      if (graph.edges[e].type >= SHELL_EDGE_FILE_TEST &&
          graph.edges[e].type <= SHELL_EDGE_FILE_RIGHT)
        return false;
    return true;
  };
  if (parse(compatible, nullptr, 0, true) != SHELL_DEP_OK ||
      !paths_are({"/workspace/p/yes"}) || !no_file_predicates())
    return fail("proved pure finite grammar", compatible);
  if (parse(incompatible, nullish, 1, true) != SHELL_DEP_OK ||
      !paths_are({"/workspace/p/no"}) || !no_file_predicates())
    return fail("proved pure mixed grammar", incompatible);
  struct exact_fixture {
    std::string source;
    std::vector<std::string> paths;
  };
  const exact_fixture exact[] = {
      {"cat \"p/${X+a}${X-a}${Y+b}${Y-b}\"", {"/workspace/p/ab"}},
      {"cat p/${X+a}${X-a}${Y+b}${Y-b}", {"/workspace/p/ab"}},
      {"for Z in \"${X+a}${X-a}${Y+b}${Y-b}\"; do cat \"p/$Z\"; done",
       {"/workspace/p/ab"}},
      {"case ${X+a}${X-a}${Y+b}${Y-b} in ab) cat p/yes;; *) cat p/no;; esac",
       {"/workspace/p/yes"}},
      {"for Z in a b; do cat \"p/${X+a}${X-a}${Y+b}${Y-b}\"; "
       "for Y in z; do :; done; done",
       {"/workspace/p/ab", "/workspace/p/abz"}},
      {branch("test \"${X+a}${X-a}${Y+b}${Y-b}\" = ab"), {"/workspace/p/yes"}},
  };
  for (const auto &f : exact) {
    if (parse(f.source, nullish, 2, false) != SHELL_DEP_OK ||
        !paths_are(f.paths) ||
        (graph.status & (SHELL_DEP_STATUS_ABSTRACT_ARGV |
                         SHELL_DEP_STATUS_SAIR_ABSTRACT_VALUE)))
      return fail("multi-axis common exact output", f.source);
    for (const char *x : {static_cast<const char *>(nullptr), ""})
      for (const char *y : {static_cast<const char *>(nullptr), ""}) {
        const shell_dep_entry_scalar_t facts[] = {
            {"X", x, 1, 0, SHELL_DEP_SCALAR_EXACT, 0, {}},
            {"Y", y, 1, 0, SHELL_DEP_SCALAR_EXACT, 0, {}}};
        if (parse(f.source, facts, 2, false) != SHELL_DEP_OK ||
            !paths_are(f.paths))
          return fail("multi-axis exact concrete refinement", f.source);
      }
  }
  if (parse(exact[0].source, nullish, 2, false) != SHELL_DEP_OK ||
      !paths_are(exact[0].paths))
    return fail("multi-axis weakening fixture", exact[0].source);
  nullish[1].kind = SHELL_DEP_SCALAR_PRESENT;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("multi-axis common field survived weakening", exact[0].source);
  nullish[1].kind = SHELL_DEP_SCALAR_NULLISH;
  const std::string ordered = "cat \"p/${X+a}${Y+b}${X-a}${Y-b}\"";
  if (parse(ordered, nullish, 2, false) == SHELL_DEP_OK || !unpublished())
    return fail("multi-axis nonconstant field admitted", ordered);
  for (size_t n : {128u, 129u}) {
    std::string a(128, 'a'), b(n, 'b');
    std::string source = "for Z in \"${X+" + a + "}${X-" + a + "}${Y+" + b +
                         "}${Y-" + b + "}\"; do cat \"p/$Z\"; done";
    if (n == 128) {
      if (parse(source, nullish, 2, false) != SHELL_DEP_OK ||
          !paths_are({"/workspace/p/" + a + b}))
        return fail("multi-axis output at byte bound", source);
    } else if (parse(source, nullish, 2, false) == SHELL_DEP_OK ||
               !unpublished())
      return fail("multi-axis output beyond byte bound", source);
  }
  shell_dep_entry_analysis_t analysis;
  if (shell_dep_graph_parse_abstract_entry_or_source(
          uncertain[0].data(), uncertain[0].size(), "/workspace", &limits,
          nullptr, 0, &graph, &analysis) != SHELL_DEP_OK ||
      analysis != SHELL_DEP_ENTRY_SOURCE_ONLY || graph.sair_operations ||
      graph.entry_scalars || !shell_dep_graph_validate(&graph).valid)
    return fail("multi-axis unknown entry fallback", uncertain[0]);

  // Existing pair partition API must still cover every feasible tuple
  // without merging mutually exclusive resource observations.
  constexpr size_t capacity = SHELL_DEP_ENTRY_PAIR_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t caps[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(4096, caps[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  shell_dep_entry_partition_key_t keys[2] = {{"X", 1}, {"Y", 1}};
  size_t count = 0;
  const std::string finite = "cat \"p/x${X+a}${X:+b}/y${Y+c}${Y:+d}/file\"";
  if (parse(finite, nullptr, 0, false) == SHELL_DEP_OK ||
      shell_dep_graph_parse_entry_partition_pair(
          finite.data(), finite.size(), "/workspace", caps, nullptr, 0, keys,
          cases.data(), &count) != SHELL_DEP_OK ||
      count != capacity)
    return fail("multi-axis finite partition", finite);
  unsigned seen = 0;
  const char *xs[] = {"x", "xa", "xab"};
  const char *ys[] = {"y", "yc", "ycd"};
  for (size_t i = 0; i < count; ++i) {
    const auto &item = cases[i];
    unsigned x = 3, y = 3;
    for (size_t j = 0; j < item.graph.entry_scalar_count; ++j) {
      const auto &fact = item.graph.entry_scalars[j];
      unsigned cat = fact.kind == SHELL_DEP_SCALAR_NONEMPTY ? 2
                     : !fact.value                          ? 0
                     : fact.value_len                       ? 2
                                                            : 1;
      if (std::string(fact.name, fact.name_len) == "X")
        x = cat;
      if (std::string(fact.name, fact.name_len) == "Y")
        y = cat;
    }
    std::vector<std::string> paths;
    if (x >= 3 || y >= 3 || (seen & (1u << (x + 3 * y))) ||
        item.graph.entry_scalars != item.facts ||
        !shell_dep_graph_validate(&item.graph).valid ||
        !predicate_paths(item.graph, paths) ||
        paths != std::vector<std::string>{std::string("/workspace/p/") + xs[x] +
                                          "/" + ys[y] + "/file"})
      return fail("multi-axis partition coverage and paths", finite);
    seen |= 1u << (x + 3 * y);
  }
  if (seen != 511u)
    return fail("multi-axis missing feasible tuple", finite);
  return true;
}

/* Category projections with three axes and with only partly exact outputs.
 * Each feasible input state is considered; an unresolved tuple is not
 * discarded and a nonempty input never acquires a representative value. */
bool partial_joint_projections(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_graph_t graph;
  auto branch = [](const char *guard) {
    return std::string("if ") + guard + "; then cat p/yes; else cat p/no; fi";
  };
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *facts, size_t count,
                   bool abstract = true) {
    return abstract ? shell_dep_graph_parse_with_abstract_predicates(
                          source.data(), source.size(), "/workspace", &limits,
                          facts, count, &graph)
                    : shell_dep_graph_parse_with_entry_scalars(
                          source.data(), source.size(), "/workspace", &limits,
                          facts, count, &graph);
  };
  auto paths_are = [&](const std::vector<std::string> &wanted) {
    std::vector<std::string> paths;
    return shell_dep_graph_validate(&graph).valid &&
           predicate_paths(graph, paths) && paths == wanted;
  };
  auto unpublished = [&]() {
    return !graph.node_count && !graph.edge_count && !graph.sair_operations &&
           !graph.entry_scalars && !graph.scalar_assignments;
  };
  const std::string positive[] = {
      branch("test \"${X+a}${Y+b}${Z+c}\" != z"),
      branch("test \"${X+a}${Y+a}${Z+a}\" = \"${Z+a}${Y+a}${X+a}\""),
      branch("test \"1${X:+2}${Y:+3}${Z:+4}\" -ge 1"),
      "case \"${X+a}${Y+b}${Z+c}\" in ''|a|b|c|ab|ac|bc|abc) cat p/yes;; *) "
      "cat p/no;; esac",
      branch("test -v X -o z != \"${X-q}${Y+a}\""),
      branch("test -v X -o z != \"${X-q}${Y+a}${Z+b}\""),
      branch("test -v X -o -n \"${X-q}${Y-}\""),
      branch("test -v X -o -n \"${X-q}${Y-a}${Z-b}\""),
  };
  const char *values[] = {nullptr, "", "a", "v", " x y ", "\xff"};
  for (const auto &source : positive) {
    if (parse(source, nullptr, 0) != SHELL_DEP_OK ||
        !paths_are({"/workspace/p/yes"}))
      return fail("partial joint category proof", source);
    bool abstract_value = false;
    for (uint32_t i = 0; i < graph.sair_operation_count; ++i) {
      const auto &op = graph.sair_operations[i];
      if (op.kind == SHELL_SAIR_VALUE_COMPOSITION &&
          op.value_kind != SHELL_SAIR_VALUE_EXACT) {
        if (op.value || op.value_len)
          return fail("partial joint invented value", source);
        abstract_value = true;
      }
    }
    if (!abstract_value)
      return fail("partial joint missing abstract value", source);
    for (const char *x : values)
      for (const char *y : values)
        for (const char *z : values) {
          const shell_dep_entry_scalar_t facts[] = {
              {"X",
               x,
               1,
               x ? static_cast<uint32_t>(strlen(x)) : 0,
               SHELL_DEP_SCALAR_EXACT,
               0,
               {}},
              {"Y",
               y,
               1,
               y ? static_cast<uint32_t>(strlen(y)) : 0,
               SHELL_DEP_SCALAR_EXACT,
               0,
               {}},
              {"Z",
               z,
               1,
               z ? static_cast<uint32_t>(strlen(z)) : 0,
               SHELL_DEP_SCALAR_EXACT,
               0,
               {}}};
          if (parse(source, facts, 3) != SHELL_DEP_OK ||
              !paths_are({"/workspace/p/yes"}))
            return fail("partial joint concrete refinement", source);
        }
  }
  shell_dep_entry_scalar_t x = {"X", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT,
                                0,   {}};
  const std::string length = branch("test \"${#X}\" != \"${X:+0}\"");
  const std::string length_case =
      "case \"${#X}\" in 0|[123456789]*) cat p/yes;; *) cat p/no;; esac";
  for (const auto &source : {length, length_case}) {
    if (parse(source, &x, 1) != SHELL_DEP_OK ||
        !paths_are({"/workspace/p/yes"}))
      return fail("category-refined positive length", source);
  }
  const std::string positive_length =
      "case \"${#X}\" in [123456789]*) cat p/yes;; *) cat p/no;; esac";
  x.kind = SHELL_DEP_SCALAR_NONEMPTY;
  if (parse(positive_length, &x, 1) != SHELL_DEP_OK ||
      !paths_are({"/workspace/p/yes"}))
    return fail("positive decimal case", positive_length);
  x.kind = SHELL_DEP_SCALAR_PRESENT;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("positive decimal case survives weakening", positive_length);
  if (parse(positive_length, &x, 1) == SHELL_DEP_OK || !unpublished())
    return fail("uncertain decimal case admitted", positive_length);
  const std::string uncertain[] = {
      branch("test \"${X+a}${Y+b}${Z+c}\" = abc"),
      branch("test \"${X+a}${Y+b}${Z+c}${W+d}\" != z"),
      branch("test \"${X+a}${Y+b}${Z+c}\" = \"${Z+c}${Y+b}${X+a}\""),
      branch("test \"1${X:+2}${Y:+3}${Z:+x}\" -ge 1"),
      branch("test -v X -o -n \"${X-}${Y-}\""),
      branch("test -v X -o -n \"${X-q}${Y}${Z-b}\""),
      branch("test -v X -o z != \"${X-z}${Y+a}${Z+b}\""),
      branch("test -v X -o 1 -le \"1${X-q}${Y-}\""),
      "case \"${X+a}${Y+b}${Z+c}\" in abc) cat p/yes;; *) cat p/no;; esac",
  };
  for (const auto &source : uncertain)
    if (parse(source, nullptr, 0) == SHELL_DEP_OK || !unpublished())
      return fail("partial joint uncertainty or error admitted", source);
  shell_dep_entry_scalar_t nullish[] = {
      {"X", nullptr, 1, 0, SHELL_DEP_SCALAR_NULLISH, 0, {}},
      {"Y", nullptr, 1, 0, SHELL_DEP_SCALAR_NULLISH, 0, {}},
      {"Z", nullptr, 1, 0, SHELL_DEP_SCALAR_NULLISH, 0, {}}};
  const std::string value = "${X+a}${X-a}${Y+b}${Y-b}${Z+c}${Z-c}";
  const std::string command = "cat \"p/" + value + "\"";
  const std::string exact[] = {
      command,
      "cat p/" + value,
      "for W in \"" + value + "\"; do cat \"p/$W\"; done",
  };
  for (const auto &source : exact)
    if (parse(source, nullish, 3, false) != SHELL_DEP_OK ||
        !paths_are({"/workspace/p/abc"}) ||
        (graph.status & (SHELL_DEP_STATUS_ABSTRACT_ARGV |
                         SHELL_DEP_STATUS_SAIR_ABSTRACT_VALUE)))
      return fail("three-axis common exact field", source);
  const std::string case_source =
      "case " + value + " in abc) cat p/yes;; *) cat p/no;; esac";
  if (parse(case_source, nullish, 3, false) != SHELL_DEP_OK ||
      !paths_are({"/workspace/p/yes"}))
    return fail("three-axis common exact selector", case_source);
  const std::string rebind =
      "for W in a b; do " + command + "; for Z in z; do :; done; done";
  if (parse(rebind, nullish, 3, false) != SHELL_DEP_OK ||
      !paths_are({"/workspace/p/abc", "/workspace/p/abcz"}))
    return fail("three-axis rebinding", rebind);
  if (parse(command, nullish, 3, false) != SHELL_DEP_OK)
    return fail("three-axis weakening fixture", command);
  nullish[2].kind = SHELL_DEP_SCALAR_PRESENT;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("three-axis common field survives weakening", command);
  shell_dep_entry_analysis_t analysis;
  if (shell_dep_graph_parse_abstract_entry_or_source(
          uncertain[0].data(), uncertain[0].size(), "/workspace", &limits,
          nullptr, 0, &graph, &analysis) != SHELL_DEP_OK ||
      analysis != SHELL_DEP_ENTRY_SOURCE_ONLY || graph.sair_operations ||
      graph.entry_scalars || !shell_dep_graph_validate(&graph).valid)
    return fail("three-axis source fallback", uncertain[0]);
  return true;
}

/* Category-specific anchors and byte lower bounds constrain unknown output
 * bytes. These fixtures were not admitted by the previous finite grid. */
bool category_affix_projections(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_graph_t graph;
  auto branch = [](const char *guard) {
    return std::string("if ") + guard + "; then cat p/yes; else cat p/no; fi";
  };
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *facts, size_t count) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, facts, count,
        &graph);
  };
  auto yes = [&]() {
    std::vector<std::string> paths;
    return shell_dep_graph_validate(&graph).valid &&
           predicate_paths(graph, paths) &&
           paths == std::vector<std::string>{"/workspace/p/yes"};
  };
  auto empty = [&]() {
    return !graph.node_count && !graph.edge_count && !graph.entry_scalars &&
           !graph.scalar_assignments && !graph.sair_operations;
  };
  const std::string positive[] = {
      branch("test -v X -o z != \"${X-q}${Y-}\""),
      branch("test -v X -o z != \"${Y-}${X-q}\""),
      branch("test \"${X+a}${X-a}${Y-}\" != \"${X+b}${X-b}${Z-}\""),
      branch("test \" $((1+2))${X-}\" != ' 4'"),
      branch("test \"${X:-a}${Y:-b}\" != z"),
      branch("test \"${X:-a}${Y:-b}${Z:-c}\" != ab"),
      "case \"${X+a}${X-b}${Y-}\" in a*|b*) cat p/yes;; *) cat p/no;; esac",
      "case \"${Y-}${X-b}${X+a}\" in *a|*b) cat p/yes;; *) cat p/no;; esac",
      "case \"${X+a}${X-b}${Y-}/tail\" in a*/tail|b*/tail) cat p/yes;; *) cat "
      "p/no;; esac",
      "case \"${X+a}${X-b}${Y-}\" in z*) cat p/no;; *) cat p/yes;; esac",
      "case ${X+a}${X-b}${Y-}${Z-} in a*|b*) cat p/yes;; *) cat p/no;; esac",
      "case \"${X:-a}${Y:-b}\" in a) cat p/no;; *) cat p/yes;; esac",
  };
  for (const auto &source : positive) {
    if (parse(source, nullptr, 0) != SHELL_DEP_OK || !yes())
      return fail("category affix or byte lower bound", source);
    bool abstract_value = false;
    for (uint32_t i = 0; i < graph.sair_operation_count; ++i) {
      const auto &op = graph.sair_operations[i];
      if (op.kind == SHELL_SAIR_VALUE_COMPOSITION &&
          op.value_kind != SHELL_SAIR_VALUE_EXACT) {
        if (op.value || op.value_len)
          return fail("affix invented value", source);
        abstract_value = true;
      }
    }
    if (!abstract_value)
      return fail("affix lost abstract value", source);
    /* The exact planner deliberately rejects non-ASCII wildcard operands.
     * Compare admitted concrete refinements on the supported ASCII domain. */
    const char *values[] = {nullptr, "", "a", "b", "z", "a b"};
    for (const char *x : values)
      for (const char *y : values)
        for (const char *z : values) {
          const shell_dep_entry_scalar_t facts[] = {
              {"X",
               x,
               1,
               x ? static_cast<uint32_t>(strlen(x)) : 0,
               SHELL_DEP_SCALAR_EXACT,
               0,
               {}},
              {"Y",
               y,
               1,
               y ? static_cast<uint32_t>(strlen(y)) : 0,
               SHELL_DEP_SCALAR_EXACT,
               0,
               {}},
              {"Z",
               z,
               1,
               z ? static_cast<uint32_t>(strlen(z)) : 0,
               SHELL_DEP_SCALAR_EXACT,
               0,
               {}}};
          if (parse(source, facts, 3) != SHELL_DEP_OK || !yes())
            return fail("category affix concrete refinement", source);
        }
  }
  shell_dep_entry_scalar_t fact = {"X", nullptr, 1, 0, SHELL_DEP_SCALAR_NULLISH,
                                   0,   {}};
  auto source = branch("test \"${Y-}${X+a}${X-a}\" != \"${Z-}${X+b}${X-b}\"");
  if (parse(source, &fact, 1) != SHELL_DEP_OK || !yes())
    return fail("disjoint projected suffixes", source);
  fact.kind = SHELL_DEP_SCALAR_PRESENT;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("projected suffix survives weakening", source);
  fact = {"A", "a", 1, 1, SHELL_DEP_SCALAR_EXACT, 0, {}};
  const std::string exact_anchors[] = {
      branch("test \"${A}${X-}\" != q"),
      branch("test \"${X-}${A/a/b}\" != a"),
      "case \"${A/a/b}${X-}\" in b*) cat p/yes;; *) cat p/no;; esac",
  };
  for (const auto &script : exact_anchors)
    if (parse(script, &fact, 1) != SHELL_DEP_OK || !yes())
      return fail("anchor from known entry value", script);
  fact = {"A", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  if (shell_dep_graph_validate(&graph).valid)
    return fail("known anchor survives weakening", exact_anchors[2]);
  fact = {"Y", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
  const std::string nonempty[] = {
      branch("test \"${X+a}${X-a}${Y}\" != a"),
      branch("test \"${Y}${X+a}${X-a}\" != a"),
      "case \"${X+a}${X-b}${Z-}${Y}\" in a?*|b?*) cat p/yes;; *) cat p/no;; "
      "esac",
  };
  for (const auto &script : nonempty)
    if (parse(script, &fact, 1) != SHELL_DEP_OK || !yes())
      return fail("nonempty unknown middle or interior byte bound", script);
  fact.kind = SHELL_DEP_SCALAR_PRESENT;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("nonempty middle survives weakening", nonempty[2]);
  const std::string uncertain[] = {
      branch("test -v X -o q != \"${X-q}${Y-}\""),
      branch("test -v X -o q != \"${Y-}${X-q}\""),
      branch("test -v X -o z != \"${X-q}${Y}\""),
      branch("test -v X -o z != \"${X-q}$((1/0))${Y-}\""),
      branch("test -v X -o z != ${X-q}${Y-}"),
      branch("test \"${X:-a}${Y:-b}\" != ab"),
      "case \"${X+a}${X-b}${Y-}\" in ab*) cat p/no;; a*|b*) cat p/yes;; *) cat "
      "p/no;; esac",
      "case \"${X+a}${X-b}${Y-}\" in a*) cat p/yes;; b*) cat p/no;; esac",
      "case \"${X+a}${X-b}${Y-}/tail\" in a*/tail|b*/wrong) cat p/yes;; *) cat "
      "p/no;; esac",
      "case \"${X+a}${X-b}${Y-}\" in a?*|b?*) cat p/yes;; *) cat p/no;; esac",
      /* C3 and A9 in independent values concatenate into one UTF-8 character.
       * Two bytes never establish two wildcard characters. */
      "case \"${X:-a}${Y:-b}\" in ?) cat p/no;; *) cat p/yes;; esac",
  };
  for (const auto &script : uncertain)
    if (parse(script, nullptr, 0) == SHELL_DEP_OK || !empty())
      return fail("category affix uncertainty or error admitted", script);
  /* Capped anchors are not complete values. The last byte of a long known
   * initial run cannot be compared at the wrong offset. */
  const std::string run(32, 'a');
  source = "if test -v X -o " + run + "q != \"${X-" + run +
           "q}${Y-}\"; then cat p/yes; else cat p/no; fi";
  if (parse(source, nullptr, 0) == SHELL_DEP_OK || !empty())
    return fail("long prefix uncertainty admitted", source);
  source = "case \"${X+a}${X-b}" + run +
           "${Y-}\" in a*|b*) cat p/yes;; *) cat p/no;; esac";
  if (parse(source, nullptr, 0) != SHELL_DEP_OK || !yes())
    return fail("truncated known initial run", source);
  shell_dep_entry_analysis_t analysis;
  if (shell_dep_graph_parse_abstract_entry_or_source(
          uncertain[0].data(), uncertain[0].size(), "/workspace", &limits,
          nullptr, 0, &graph, &analysis) != SHELL_DEP_OK ||
      analysis != SHELL_DEP_ENTRY_SOURCE_ONLY || graph.sair_operations ||
      graph.entry_scalars || !shell_dep_graph_validate(&graph).valid)
    return fail("uncertain anchor source fallback", uncertain[0]);
  return true;
}

/* The arms below require language inclusion or disjointness rather than
 * one individually universal wildcard. No representative ENV bytes are
 * substituted for the unknown middle. */
bool case_language_proofs(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_graph_t graph;
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *facts = nullptr,
                   size_t count = 0) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, facts, count,
        &graph);
  };
  auto path = [&](const char *name) {
    std::vector<std::string> paths;
    return shell_dep_graph_validate(&graph).valid &&
           predicate_paths(graph, paths) &&
           paths ==
               std::vector<std::string>{std::string("/workspace/p/") + name};
  };
  auto empty = [&]() {
    return !graph.node_count && !graph.edge_count && !graph.entry_scalars &&
           !graph.scalar_assignments && !graph.sair_operations;
  };
  const std::string unknown[] = {
      "case \"${X-}\" in ''|[a]*|[!a]*) cat p/yes;; *) cat p/no;; esac",
      "case \"${X:-a}\" in [a]*|[!a]*) cat p/yes;; *) cat p/no;; esac",
      "case \"a${X-}b\" in ab|a[ab]*b|a[!ab]*b) cat p/yes;; *) cat p/no;; esac",
      "case \"${X-}\" in ''|?|??*) cat p/yes;; *) cat p/no;; esac",
      "case \"${X-}\" in ''|*a*|*[!a]*) cat p/yes;; *) cat p/no;; esac",
      "case ${X+a}${Y-b}${Z-} in ''|[ab]*|[!ab]*) cat p/yes;; *) cat p/no;; "
      "esac",
  };
  for (const auto &source : unknown) {
    if (parse(source) != SHELL_DEP_OK || !path("yes"))
      return fail("abstract case language coverage", source);
    bool abstract_value = false;
    for (uint32_t i = 0; i < graph.sair_operation_count; ++i) {
      const auto &op = graph.sair_operations[i];
      if (op.kind == SHELL_SAIR_VALUE_COMPOSITION &&
          op.value_kind != SHELL_SAIR_VALUE_EXACT) {
        if (op.value || op.value_len)
          return fail("case language invented bytes", source);
        abstract_value = true;
      }
    }
    if (!abstract_value)
      return fail("case language lost abstract observation", source);
    const char *values[] = {nullptr, "", "a", "b", "ab", "z", "a b", "-n"};
    for (const char *x : values)
      for (const char *y : values)
        for (const char *z : values) {
          const shell_dep_entry_scalar_t facts[] = {
              {"X",
               x,
               1,
               x ? static_cast<uint32_t>(strlen(x)) : 0,
               SHELL_DEP_SCALAR_EXACT,
               0,
               {}},
              {"Y",
               y,
               1,
               y ? static_cast<uint32_t>(strlen(y)) : 0,
               SHELL_DEP_SCALAR_EXACT,
               0,
               {}},
              {"Z",
               z,
               1,
               z ? static_cast<uint32_t>(strlen(z)) : 0,
               SHELL_DEP_SCALAR_EXACT,
               0,
               {}}};
          if (parse(source, facts, 3) != SHELL_DEP_OK || !path("yes"))
            return fail("case language concrete refinement", source);
        }
  }
  shell_dep_entry_scalar_t fact = {"X", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT,
                                   0,   {}};
  const std::string present[] = {
      "case \"${#X}\" in *[!0123456789]*) cat p/no;; *) cat p/yes;; esac",
      "case \"${#X}\" in 0|[1234]*|[56789]*) cat p/yes;; *) cat p/no;; esac",
      "case \"${#X}\" in *[02468]|*[13579]) cat p/yes;; *) cat p/no;; esac",
      "case \"${#X}\" in *[!0123456789]*|0?*) cat p/no;; *) cat p/yes;; esac",
      "case \"${X:0:1}\" in ''|[a]|[!a]) cat p/yes;; *) cat p/no;; esac",
      "case \"a${X:0:1}b\" in *c*d*) cat p/no;; *) cat p/yes;; esac",
      "case \"${#X}\" in 0|[123456789][0123456789]*|[123456789]) cat p/yes;; "
      "*) cat p/no;; esac",
  };
  for (const auto &source : present) {
    if (parse(source, &fact, 1) != SHELL_DEP_OK || !path("yes"))
      return fail("decimal or single-character case language", source);
    for (const char *v : {"", "a", "b", "cd", "a b", "0123456789"}) {
      shell_dep_entry_scalar_t exact = {
          "X", v, 1, static_cast<uint32_t>(strlen(v)), SHELL_DEP_SCALAR_EXACT,
          0,   {}};
      if (parse(source, &exact, 1) != SHELL_DEP_OK || !path("yes"))
        return fail("decimal or slice concrete refinement", source);
    }
  }
  const std::string nonempty =
      "case \"$X\" in [a]*|[!a]*) cat p/yes;; *) cat p/no;; esac";
  fact.kind = SHELL_DEP_SCALAR_NONEMPTY;
  if (parse(nonempty, &fact, 1) != SHELL_DEP_OK || !path("yes"))
    return fail("nonempty union", nonempty);
  fact.kind = SHELL_DEP_SCALAR_PRESENT;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("case union survives weakening", nonempty);
  const std::string uncertain[] = {
      "case \"${X-}\" in [a]*|[!a]*) cat p/yes;; *) cat p/no;; esac",
      "case \"${X-}\" in ''|[a]*|[b]*) cat p/yes;; *) cat p/no;; esac",
      "case \"${X-}\" in [a]*) cat p/no;; ''|[a]*|[!a]*) cat p/yes;; esac",
      "case \"${X-}\" in ''|[a]*) cat p/yes;; [!a]*) cat p/no;; esac",
      "case \"${X-}\" in ''|[a]*|[!a]*|\"$Y\") cat p/yes;; *) cat p/no;; esac",
  };
  for (const auto &source : uncertain)
    if (parse(source) == SHELL_DEP_OK || !empty())
      return fail("ambiguous or unsupported case language admitted", source);
  const std::string uncertain_present[] = {
      "case \"${#X}\" in *0*) cat p/no;; *) cat p/yes;; esac",
      "case \"${#X}\" in 0|[1234]*) cat p/yes;; *) cat p/no;; esac",
      "case \"${X:0:1}\" in [a]|[!a]) cat p/yes;; *) cat p/no;; esac",
      /* Mixed malformed and valid UTF-8 bytes can invalidate a wildcard
       * upper bound for a slice longer than one character. */
      ("case \"${X:0:2}\" in ''|[a]|[!a]|?"
       "?) cat p/yes;; *) cat p/no;; esac"),
  };
  for (const auto &source : uncertain_present)
    if (parse(source, &fact, 1) == SHELL_DEP_OK || !empty())
      return fail("incomplete case language or unsafe character bound", source);
  /* The union uses 7 states, plus the extra literal's length + 1.
   * Exhausting the optional NFA capacity must not prove coverage. */
  auto bounded = [](size_t n) {
    return "case \"${X-}\" in ''|[a]*|[!a]*|" + std::string(n, 'q') +
           ") cat p/yes;; *) cat p/no;; esac";
  };
  auto source = bounded(56);
  if (parse(source) != SHELL_DEP_OK || !path("yes"))
    return fail("64-state case language", source);
  source = bounded(57);
  if (parse(source) == SHELL_DEP_OK || !empty())
    return fail("case language state cap", source);
  shell_dep_entry_analysis_t analysis;
  /* Ordinary case now admits these sets; ambiguity permits source-only
   * fallback but must never publish an exact SAIR graph. */
  if (shell_dep_graph_parse_abstract_entry_or_source(
          uncertain[0].data(), uncertain[0].size(), "/workspace", &limits,
          nullptr, 0, &graph, &analysis) != SHELL_DEP_OK ||
      analysis != SHELL_DEP_ENTRY_SOURCE_ONLY || graph.sair_operations ||
      graph.entry_scalars || !shell_dep_graph_validate(&graph).valid)
    return fail("ambiguous extended union fallback", uncertain[0]);
  source = "case \"${X-}\" in a*|b*) cat p/yes;; *) cat p/no;; esac";
  if (shell_dep_graph_parse_abstract_entry_or_source(
          source.data(), source.size(), "/workspace", &limits, nullptr, 0,
          &graph, &analysis) != SHELL_DEP_OK ||
      analysis != SHELL_DEP_ENTRY_SOURCE_ONLY || graph.sair_operations ||
      graph.entry_scalars || !shell_dep_graph_validate(&graph).valid)
    return fail("ambiguous simple union fallback", source);
  return true;
}

/* Finite positive bracket languages can consume existing literal
 * exclusions, and one-character alternatives are source-backed hints. */
bool finite_bracket_partitions(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_graph_t graph;
  shell_dep_entry_scalar_t fact = {
      "X", "a", 1, 1, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 1, {{"b", 1}}};
  auto parse = [&](const std::string &source) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, &fact, 1, &graph);
  };
  auto yes = [](const shell_dep_graph_t &g, const char *branch) {
    std::vector<std::string> paths;
    return shell_dep_graph_validate(&g).valid && predicate_paths(g, paths) &&
           paths ==
               std::vector<std::string>{std::string("/workspace/p/") + branch};
  };
  const std::string single =
      "case \"$X\" in [ab]) cat p/no;; *) cat p/yes;; esac";
  const std::string affix =
      "case \"p/$X/s\" in p/[ab]/s) cat p/no;; *) cat p/yes;; esac";
  for (const auto *source : {&single, &affix})
    if (parse(*source) != SHELL_DEP_OK || !yes(graph, "yes"))
      return fail("finite bracket exclusions", *source);
  fact.additional_exclusion_count = 0;
  if (shell_dep_graph_validate(&graph).valid || parse(single) == SHELL_DEP_OK ||
      graph.sair_operations)
    return fail("finite bracket exclusion weakening", single);
  fact = {"X",
          "ac",
          1,
          2,
          SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES,
          3,
          {{"ad", 2}, {"bc", 2}, {"bd", 2}}};
  const std::string product =
      "case \"$X\" in [ab][cd]) cat p/no;; *) cat p/yes;; esac";
  if (parse(product) != SHELL_DEP_OK || !yes(graph, "yes"))
    return fail("finite bracket Cartesian product", product);
  fact.additional_exclusion_count = 2;
  if (shell_dep_graph_validate(&graph).valid || parse(product) == SHELL_DEP_OK)
    return fail("finite bracket product incomplete exclusions", product);
  fact = {"X", "a", 1, 1, SHELL_DEP_SCALAR_EXCLUDES, 1, {{"b", 1}}};
  const std::string fallback =
      "case \"${X:-a}\" in [ab]) cat p/no;; *) cat p/yes;; esac";
  if (parse(fallback) == SHELL_DEP_OK || graph.sair_operations)
    return fail("excluded literal reintroduced by default", fallback);

  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t caps[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(4096, caps[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  size_t count;
  auto partition = [&](const std::string &source) {
    return shell_dep_graph_parse_abstract_entry_auto_partition(
        source.data(), source.size(), "/workspace", caps, nullptr, 0, "X", 1,
        cases.data(), &count);
  };
  const std::string finite = "case ${X-} in [ab]) cat p/first;; [cd]) cat "
                             "p/second;; *) cat p/other;; esac";
  if (partition(finite) != SHELL_DEP_OK || count != capacity)
    return fail("automatic bracket-set partition", finite);
  for (size_t i = 0; i < count; ++i) {
    const auto &f = cases[i].facts[0];
    if (!yes(cases[i].graph, i == 2 || i == 3   ? "first"
                             : i == 4 || i == 5 ? "second"
                                                : "other") ||
        (i == 0   ? f.value != nullptr
         : i == 1 ? !f.value || f.value_len != 0
         : i < 6  ? f.kind != SHELL_DEP_SCALAR_EXACT || f.value_len != 1 ||
                       f.value[0] != "abcd"[i - 2]
                 : f.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES ||
                       f.value_len != 1 || f.value[0] != 'a' ||
                       f.additional_exclusion_count != 3))
      return fail("exhaustive bracket partition facts", finite);
    if (i == 6)
      for (size_t j = 0; j < 3; ++j)
        if (f.additional_exclusions[j].value_len != 1 ||
            f.additional_exclusions[j].value[0] != "bcd"[j])
          return fail("bracket residual exclusions", finite);
  }
  const std::string duplicate =
      "case \"${X:-a}\" in [aaaaab]) cat p/yes;; *) cat p/no;; esac";
  if (partition(duplicate) != SHELL_DEP_OK || count != 5)
    return fail("bracket partition deduplication", duplicate);
  for (size_t i = 0; i < count; ++i)
    if (!yes(cases[i].graph, i == 4 ? "no" : "yes"))
      return fail("bracket partition default semantics", duplicate);
  /* A class too large to represent is not a discovery hint. If an arm is
   * nevertheless proved independently, keep the ordinary category split. */
  const std::string broad = "case ${X-} in [abcde]|*) cat p/yes;; esac";
  if (partition(broad) != SHELL_DEP_OK || count != 3)
    return fail("oversized optional bracket hint", broad);
  for (size_t i = 0; i < count; ++i)
    if (!yes(cases[i].graph, "yes"))
      return fail("oversized hint coverage", broad);
  const std::string incomplete[] = {
      "case ${X-} in [abcde]) cat p/yes;; *) cat p/no;; esac",
      "case ${X-} in [ab]*) cat p/yes;; *) cat p/no;; esac",
      "case ${X-} in [!ab]) cat p/yes;; *) cat p/no;; esac",
  };
  for (const auto &source : incomplete) {
    if (partition(source) == SHELL_DEP_OK || count)
      return fail("unrepresentable bracket partition", source);
    for (const auto &item : cases)
      if (item.graph.node_count || item.graph.sair_operations ||
          item.graph.entry_scalars || item.graph.scalar_assignments)
        return fail("partial bracket partition publication", source);
  }
  return true;
}

/* Static pattern projection must retain protection of individual bytes,
 * and all entry categories must still agree on the first selected arm. */
bool quoted_case_patterns(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_graph_t graph;
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *facts = nullptr,
                   size_t count = 0) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, facts, count,
        &graph);
  };
  auto path = [](const shell_dep_graph_t &g, const char *branch) {
    std::vector<std::string> paths;
    return shell_dep_graph_validate(&g).valid && predicate_paths(g, paths) &&
           paths ==
               std::vector<std::string>{std::string("/workspace/p/") + branch};
  };
  const struct {
    const char *source, *value;
  } positives[] = {
      {R"SAIR(case "$X" in 'p/'*a*'b') cat p/yes;; *) cat p/no;; esac)SAIR",
       "p/xaYb"},
      {R"SAIR(case "$X" in "a b"?*) cat p/yes;; *) cat p/no;; esac)SAIR",
       "a bx"},
      {R"SAIR(case "$X" in \*?*) cat p/yes;; *) cat p/no;; esac)SAIR", "*a"},
      {R"SAIR(case "$X" in \[?*\]) cat p/yes;; *) cat p/no;; esac)SAIR",
       "[ab]"},
      {R"SAIR(case "$X" in ['a'b]?) cat p/yes;; *) cat p/no;; esac)SAIR", "ax"},
      {R"SAIR(case "$X" in a*''?*b) cat p/yes;; *) cat p/no;; esac)SAIR",
       "axb"},
      {R"SAIR(case "$X" in $'\x61'?*) cat p/yes;; *) cat p/no;; esac)SAIR",
       "ab"},
      {R"SAIR(case "$X" in key:*?*) cat p/yes;; *) cat p/no;; esac)SAIR",
       "key:x"},
      {R"SAIR(case "$X" in a\ b?*) cat p/yes;; *) cat p/no;; esac)SAIR",
       "a bx"},
      {R"SAIR(case "$X" in '\'?*) cat p/yes;; *) cat p/no;; esac)SAIR", "\\a"},
      {R"SAIR(case "a b${X-}" in "a b"?*|"a b") cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr},
      {R"SAIR(case "${X-}" in ''|['a']*|[!'a']*) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr},
      {R"SAIR(case "*${X-}" in \*|\*?*) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr},
      {R"SAIR(case "[${X-}]" in \[\]|\[?*\]) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr},
      {R"SAIR(case "a${X-}" in $'\x61'|$'\x61'?*) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr},
      {R"SAIR(case "key:${X-}" in key:|key:?*) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr},
      {R"SAIR(case "a b${X-}" in a\ b|a\ b?*) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr},
      {R"SAIR(case "a b${X-}c" in "a b"*?*c|"a b"c) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr},
      {R"SAIR(case "$X" in [^a]?) cat p/yes;; *) cat p/no;; esac)SAIR", "bx"},
      {R"SAIR(case "${X-}" in ''|[a]*|[^a]*) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr},
      {R"SAIR(case "$X" in a*\
?*b) cat p/yes;; *) cat p/no;; esac)SAIR",
       "axb"},
      {R"SAIR(case "$X" in [a\
b]?) cat p/yes;; *) cat p/no;; esac)SAIR",
       "bx"},
      {R"SAIR(case "$X" in '?'?*) cat p/yes;; *) cat p/no;; esac)SAIR", "?a"},
      {R"SAIR(case "$X" in [a\b]?) cat p/yes;; *) cat p/no;; esac)SAIR", "bx"},
  };
  for (const auto &ex : positives) {
    shell_dep_entry_scalar_t fact = {
        "X",
        ex.value,
        1,
        ex.value ? static_cast<uint32_t>(strlen(ex.value)) : 0,
        SHELL_DEP_SCALAR_EXACT,
        0,
        {}};
    if (parse(ex.source, ex.value ? &fact : nullptr, ex.value ? 1 : 0) !=
            SHELL_DEP_OK ||
        !path(graph, "yes"))
      return fail("quote-aware case pattern", ex.source);
  }
  /* Quoted and escaped wildcard bytes are literal, not additional active
   * wildcard operators. Compare both a match and an exact nonmatch. */
  const struct {
    const char *source, *value;
  } nonmatches[] = {
      {R"SAIR(case "$X" in \*?*) cat p/no;; *) cat p/yes;; esac)SAIR", "ab"},
      {R"SAIR(case "$X" in '?'?*) cat p/no;; *) cat p/yes;; esac)SAIR", "ab"},
      {R"SAIR(case "$X" in \[?*\]) cat p/no;; *) cat p/yes;; esac)SAIR", "abc"},
      {R"SAIR(case "$X" in [^a]?) cat p/no;; *) cat p/yes;; esac)SAIR", "ax"},
      {R"SAIR(case "$X" in ['a'b]?) cat p/no;; *) cat p/yes;; esac)SAIR", "cx"},
  };
  for (const auto &ex : nonmatches) {
    shell_dep_entry_scalar_t fact = {"X",
                                     ex.value,
                                     1,
                                     static_cast<uint32_t>(strlen(ex.value)),
                                     SHELL_DEP_SCALAR_EXACT,
                                     0,
                                     {}};
    if (parse(ex.source, &fact, 1) != SHELL_DEP_OK || !path(graph, "yes"))
      return fail("protected pattern nonmatch", ex.source);
  }
  const std::string proof =
      R"SAIR(case "*${X}" in \*?*) cat p/yes;; *) cat p/no;; esac)SAIR";
  shell_dep_entry_scalar_t fact = {
      "X", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
  if (parse(proof, &fact, 1) != SHELL_DEP_OK || !path(graph, "yes"))
    return fail("protected prefix with unknown middle", proof);
  fact.kind = SHELL_DEP_SCALAR_PRESENT;
  if (shell_dep_graph_validate(&graph).valid ||
      parse(proof, &fact, 1) == SHELL_DEP_OK || graph.sair_operations)
    return fail("weakened protected wildcard proof", proof);
  const char *uncertain[] = {
      R"SAIR(case "${X-}" in \*?*) cat p/yes;; *) cat p/no;; esac)SAIR",
      R"SAIR(case "${X-}" in ['a']*) cat p/no;; ''|['a']*|[^a]*) cat p/yes;; esac)SAIR",
      R"SAIR(case "${X-}" in "$Y"?*) cat p/no;; *) cat p/yes;; esac)SAIR",
      R"SAIR(case "${X-}" in ['a'-z]?) cat p/no;; *) cat p/yes;; esac)SAIR",
      R"SAIR(case "${X-}" in [[:alpha:]]?) cat p/no;; *) cat p/yes;; esac)SAIR",
      R"SAIR(case "${X-}" in *) cat p/yes;; +(a)?) cat p/no;; esac)SAIR",
      R"SAIR(case "${X-}" in [a-b-c]?) cat p/no;; *) cat p/yes;; esac)SAIR",
  };
  for (const char *source : uncertain)
    if (parse(source) == SHELL_DEP_OK || graph.node_count || graph.edge_count ||
        graph.sair_operations || graph.entry_scalars)
      return fail("uncertain or unsupported quoted pattern", source);
  /* Keep the 65-decoded-byte extended bound, independent of quote delimiters.
   */
  auto bounded = [](size_t n) {
    return "case \"${X-}\" in '" + std::string(n, 'a') +
           "'?*) cat p/no;; *) cat p/yes;; esac";
  };
  fact = {"X", "z", 1, 1, SHELL_DEP_SCALAR_EXACT, 0, {}};
  auto source = bounded(61);
  if (parse(source, &fact, 1) != SHELL_DEP_OK || !path(graph, "yes"))
    return fail("65-byte quote-aware pattern", source);
  source = bounded(63);
  if (parse(source, &fact, 1) != SHELL_DEP_OK || !path(graph, "yes"))
    return fail("65-decoded-byte quote-aware pattern", source);
  source = bounded(64);
  if (parse(source, &fact, 1) == SHELL_DEP_OK || graph.sair_operations)
    return fail("66-decoded-byte quote-aware pattern", source);

  /* Partition hints from decoded members must refer to immutable source,
   * and the residual domain must exclude every exact matching byte. */
  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t caps[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(4096, caps[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  size_t count;
  auto partition = [&](const std::string &script) {
    return shell_dep_graph_parse_abstract_entry_auto_partition(
        script.data(), script.size(), "/workspace", caps, nullptr, 0, "X", 1,
        cases.data(), &count);
  };
  const std::string partitions[] = {
      R"SAIR(case ${X-} in ['a'b]) cat p/yes;; *) cat p/no;; esac)SAIR",
      R"SAIR(case ${X-} in [a\b]) cat p/yes;; *) cat p/no;; esac)SAIR",
      "case ${X-} in [a\\\nb]) cat p/yes;; *) cat p/no;; esac",
  };
  for (const auto &script : partitions) {
    if (partition(script) != SHELL_DEP_OK || count != 5)
      return fail("quoted bracket auto partition", script);
    for (size_t i = 0; i < count; ++i) {
      const auto &f = cases[i].facts[0];
      if (!path(cases[i].graph, i == 2 || i == 3 ? "yes" : "no"))
        return fail("quoted bracket partition path", script);
      if (i >= 2 &&
          (!f.value || f.value_len != 1 || f.value[0] != (i == 3 ? 'b' : 'a') ||
           reinterpret_cast<uintptr_t>(f.value) <
               reinterpret_cast<uintptr_t>(script.data()) ||
           reinterpret_cast<uintptr_t>(f.value) >=
               reinterpret_cast<uintptr_t>(script.data() + script.size())))
        return fail("partition hint not source-backed", script);
      if (i == 4 && (f.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES ||
                     f.additional_exclusion_count != 1 ||
                     f.additional_exclusions[0].value_len != 1 ||
                     f.additional_exclusions[0].value[0] != 'b'))
        return fail("quoted bracket residual domain", script);
    }
  }
  const std::string literal_partitions[] = {
      R"SAIR(case ${X-} in abc'') cat p/yes;; *) cat p/no;; esac)SAIR",
      R"SAIR(case ${X-} in \abc) cat p/yes;; *) cat p/no;; esac)SAIR",
      R"SAIR(case ${X-} in $'abc') cat p/yes;; *) cat p/no;; esac)SAIR",
      R"SAIR(if test "${X-}" = abc''; then cat p/yes; else cat p/no; fi)SAIR",
      R"SAIR(if test "${X-}" = \abc; then cat p/yes; else cat p/no; fi)SAIR",
  };
  for (const auto &script : literal_partitions) {
    if (partition(script) != SHELL_DEP_OK || count != 4)
      return fail("decoded literal auto partition", script);
    for (size_t i = 0; i < count; ++i) {
      if (!path(cases[i].graph, i == 2 ? "yes" : "no"))
        return fail("decoded literal partition path", script);
      const auto &f = cases[i].facts[0];
      if (i >= 2 &&
          (!f.value || f.value_len != 3 || memcmp(f.value, "abc", 3) ||
           reinterpret_cast<uintptr_t>(f.value) <
               reinterpret_cast<uintptr_t>(script.data()) ||
           reinterpret_cast<uintptr_t>(f.value) + 3 >
               reinterpret_cast<uintptr_t>(script.data() + script.size())))
        return fail("decoded literal partition lifetime", script);
    }
    if (cases[3].facts[0].kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES)
      return fail("decoded literal residual domain", script);
  }
  /* A byte decoded from ANSI-C syntax need not exist in source. The
   * new discovery path retains such a hint in each case's own arena. */
  source =
      R"SAIR(case ${X-} in [$'\x61'b]) cat p/yes;; *) cat p/no;; esac)SAIR";
  if (partition(source) != SHELL_DEP_OK || count != 5)
    return fail("synthetic bracket partition", source);
  for (size_t i = 0; i < count; ++i)
    if (!path(cases[i].graph, i == 2 || i == 3 ? "yes" : "no"))
      return fail("synthetic bracket partition path", source);

  return true;
}

/* Explicit literal bracket punctuation and ASCII-anchored wildcard
 * matching are independent of exact ENV encoding. Character-sensitive
 * wildcard matching remains deliberately restricted. */
bool literal_brackets_and_encoded_selectors(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_graph_t graph;
  auto path = [&](const char *branch) {
    std::vector<std::string> paths;
    return shell_dep_graph_validate(&graph).valid &&
           predicate_paths(graph, paths) &&
           paths ==
               std::vector<std::string>{std::string("/workspace/p/") + branch};
  };
  auto source = [](const char *pattern) {
    return std::string("case \"$X\" in ") + pattern +
           ") cat p/yes;; *) cat p/no;; esac";
  };
  auto parse = [&](const std::string &script, const char *value) {
    shell_dep_entry_scalar_t f = {"X",
                                  value,
                                  1,
                                  static_cast<uint32_t>(strlen(value)),
                                  SHELL_DEP_SCALAR_EXACT,
                                  0,
                                  {}};
    // Validate before the borrowed fact leaves scope.
    auto status = shell_dep_graph_parse_with_abstract_predicates(
        script.data(), script.size(), "/workspace", &limits, &f, 1, &graph);
    if (status != SHELL_DEP_OK)
      return -1;
    return path("yes") ? 1 : path("no") ? 0 : -2;
  };
  struct fixture {
    const char *pattern, *match, *miss;
  };
  const fixture fixtures[] = {
      {"[-a]", "-", "b"},
      {"[a-]", "-", "b"},
      {R"([a\-b])", "-", "c"},
      {"[a'-'b]", "-", "c"},
      {"[!a-]", "b", "-"},
      {"[]a]", "]", "b"},
      {"[!]a]", "b", "]"},
      {R"([\]a])", "]", "b"},
      {R"([\[a])", "[", "]"},
      {"[*?]", "*", "a"},
      {"[' 'a]", " ", "b"},
      {R"([a\ b])", " ", "c"},
      {"[a!^]", "!", "b"},
      {"[^a-]", "b", "-"},
      {R"([\^a])", "^", "b"},
      {"['$'a]", "$", "b"},
      {R"(['\'a])", "\\", "b"},
      {"a*", "a\xc3\xa9", "\xc3\xa9"},
      {"*b",
       "\xc3\xa9"
       "b",
       "\xc3\xa9"
       "a"},
      {"a*b*",
       "a\xc3\xa9"
       "b",
       "a\xc3\xa9"
       "c"},
      {"[ab]*b*",
       "a\x82"
       "b",
       "a\x82"
       "c"},
      {"*[ab]*",
       "\xdb\x91"
       "a",
       "\xdb\x91"},
      {"[ab]", "a", "\xc3\xa9"},
      {"?", "\xff",
       "\xff"
       "a"},
      {"[!a]", "\xc3", "a"},
      {"?a?",
       "\xc3"
       "a"
       "\x80",
       "\xff"},
      {"???", "abc", "é"},
      {"?*", "é", ""},
      {"a?*z", "aéz", "béz"},
      {"a*[!a]c", "aébc", "aéba"},
      {"b?*", "bé", "aé"},
      {"*?b", "éb", "éz"},
      {"??", "ab", "aéz"},
      {"??*?", "aéz", "ab"},
  };
  for (const auto &f : fixtures) {
    auto script = source(f.pattern);
    if (parse(script, f.match) != 1 || parse(script, f.miss) != 0)
      return fail("literal bracket or ASCII anchored exact case", script);
  }
  const char *unknown[] = {
      "case \"${X-}\" in ''|[-a]*|[!-a]*) cat p/yes;; *) cat p/no;; esac",
      "case \"${X-}\" in ''|[]a]*|[!]a]*) cat p/yes;; *) cat p/no;; esac",
      "case \"${X-}\" in ''|[*?]*|[!*?]*) cat p/yes;; *) cat p/no;; esac",
      "case \"${X-}\" in ''|[' 'a]*|[!' 'a]*) cat p/yes;; *) cat p/no;; esac",
  };
  for (const char *script : unknown)
    if (shell_dep_graph_parse_with_abstract_predicates(
            script, strlen(script), "/workspace", &limits, nullptr, 0,
            &graph) != SHELL_DEP_OK ||
        !path("yes"))
      return fail("literal punctuation bracket union", script);
  for (const char *pattern :
       {"[a-z]", "[[:alpha:]]", "[[.a.]]", "[a--]", "a??*", "a?"}) {
    auto script = source(pattern);
    if (parse(script, "a\xc3\xa9") != -1 || graph.sair_operations)
      return fail("unsupported range or character-sensitive non-ASCII case",
                  script);
  }
  return true;
}

/* Discovery may establish literal values that cannot borrow their source
 * spelling. Each partition must own its synthesized bytes in its own
 * immutable workspace, including every exclusion in the residual domain. */
bool synthesized_entry_partitions() {
  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t caps[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(4096, caps[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  size_t count;
  auto parse = [&](const std::string &script,
                   const shell_dep_limits_t *limits) {
    return shell_dep_graph_parse_abstract_entry_auto_partition(
        script.data(), script.size(), "/workspace", limits, nullptr, 0, "X", 1,
        cases.data(), &count);
  };
  auto path = [](const shell_dep_graph_t &g, const char *branch) {
    std::vector<std::string> paths;
    return shell_dep_graph_validate(&g).valid && predicate_paths(g, paths) &&
           paths ==
               std::vector<std::string>{std::string("/workspace/p/") + branch};
  };
  auto retained = [&](size_t i, const std::string &script, const char *bytes,
                      size_t length, const std::string &expected) {
    if (!bytes || length != expected.size() ||
        std::string(bytes, length) != expected)
      return false;
    auto at = reinterpret_cast<uintptr_t>(bytes);
    auto source = reinterpret_cast<uintptr_t>(script.data());
    auto arena = reinterpret_cast<uintptr_t>(caps[i].workspace);
    auto in = [&](uintptr_t start, size_t size) {
      return at >= start && at - start <= size && length <= size - (at - start);
    };
    return in(source, script.size()) || in(arena, caps[i].workspace_size);
  };
  struct fixture {
    std::string script;
    std::vector<std::string> values;
  };
  const fixture fixtures[] = {
      {R"SAIR(case ${X-} in [ab][cd]) cat p/yes;; *) cat p/no;; esac)SAIR",
       {"ac", "bc", "ad", "bd"}},
      {R"SAIR(case "p/${X-}/s" in p/[ab]/s) cat p/yes;; *) cat p/no;; esac)SAIR",
       {"a", "b"}},
      {R"SAIR(case ${X-} in a[bc]) cat p/yes;; *) cat p/no;; esac)SAIR",
       {"ab", "ac"}},
      {R"SAIR(case ${X-} in [*?]) cat p/yes;; *) cat p/no;; esac)SAIR",
       {"*", "?"}},
      {R"SAIR(case ${X-} in [' 'a]) cat p/yes;; *) cat p/no;; esac)SAIR",
       {" ", "a"}},
      {R"SAIR(case ${X-} in []a]) cat p/yes;; *) cat p/no;; esac)SAIR",
       {"]", "a"}},
      {R"SAIR(case ${X-} in [$'\x61'b]) cat p/yes;; *) cat p/no;; esac)SAIR",
       {"a", "b"}},
      {R"SAIR(case ${X-} in a"b"c) cat p/yes;; *) cat p/no;; esac)SAIR",
       {"abc"}},
      {R"SAIR(case ${X-} in $'\x61') cat p/yes;; *) cat p/no;; esac)SAIR",
       {"a"}},
      {R"SAIR(if test "${X-}" = $'\x61'; then cat p/yes; else cat p/no; fi)SAIR",
       {"a"}},
      {R"SAIR(if test "p/${X-}/s" = 'p/'a"b"'/s'; then cat p/yes; else cat p/no; fi)SAIR",
       {"ab"}},
      {R"SAIR(if test "${X-}" = a'b'c; then cat p/yes; else cat p/no; fi)SAIR",
       {"abc"}},
  };
  for (const auto &f : fixtures) {
    if (parse(f.script, caps) != SHELL_DEP_OK || count != f.values.size() + 3)
      return fail("synthesized literal partition", f.script);
    for (size_t i = 0; i < count; ++i) {
      const auto &fact = cases[i].facts[0];
      bool match = i >= 2 && i < count - 1;
      if (!path(cases[i].graph, match ? "yes" : "no"))
        return fail("synthesized partition path", f.script);
      if (i == 0 ? fact.kind != SHELL_DEP_SCALAR_EXACT || fact.value ||
                       fact.value_len
          : i == 1 ? fact.kind != SHELL_DEP_SCALAR_EXACT || !fact.value ||
                         fact.value_len
          : match ? fact.kind != SHELL_DEP_SCALAR_EXACT ||
                        !retained(i, f.script, fact.value, fact.value_len,
                                  f.values[i - 2])
                  : fact.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES ||
                        !retained(i, f.script, fact.value, fact.value_len,
                                  f.values[0]) ||
                        fact.additional_exclusion_count != f.values.size() - 1)
        return fail("synthesized partition domain or lifetime", f.script);
      if (i == count - 1)
        for (size_t j = 0; j < fact.additional_exclusion_count; ++j)
          if (!retained(i, f.script, fact.additional_exclusions[j].value,
                        fact.additional_exclusions[j].value_len,
                        f.values[j + 1]))
            return fail("synthesized residual exclusion lifetime", f.script);
    }
    /* Removing the residual exclusion must invalidate the branch proof. */
    auto &residual = cases[count - 1].facts[0];
    residual.kind = SHELL_DEP_SCALAR_NONEMPTY;
    residual.value = nullptr;
    residual.value_len = 0;
    residual.additional_exclusion_count = 0;
    if (shell_dep_graph_validate(&cases[count - 1].graph).valid)
      return fail("synthesized residual fact weakened", f.script);
  }
  /* Decoded literals that cannot borrow contiguous source are bounded
   * independently of the already supported longer source-backed hints. */
  auto synthesized_word = [](size_t n) {
    std::string script = "case ${X-} in ";
    for (size_t j = 0; j < n; ++j)
      script += "'a'";
    return script + ") cat p/yes;; *) cat p/no;; esac";
  };
  auto bounded = synthesized_word(65);
  if (parse(bounded, caps) != SHELL_DEP_OK || count != 4 ||
      !path(cases[2].graph, "yes") || !path(cases[3].graph, "no") ||
      !retained(2, bounded, cases[2].facts[0].value,
                cases[2].facts[0].value_len, std::string(65, 'a')))
    return fail("65-byte synthesized literal bound", bounded);
  bounded = synthesized_word(66);
  if (parse(bounded, caps) == SHELL_DEP_OK || count)
    return fail("66-byte synthesized literal bound", bounded);
  const std::string oversized =
      "case ${X-} in [abc][de]) cat p/yes;; *) cat p/no;; esac";
  if (parse(oversized, caps) == SHELL_DEP_OK || count)
    return fail("oversized finite product partition", oversized);
  auto small = caps[0];
  if (!shell_dep_workspace_size(&small, &small.workspace_size))
    return false;
  shell_dep_limits_t limited[capacity];
  memcpy(limited, caps, sizeof(limited));
  limited[capacity - 1] = small;
  // Use that case's own non-overlapping workspace even on failure.
  limited[capacity - 1].workspace = caps[capacity - 1].workspace;
  if (parse(fixtures[0].script, limited) != SHELL_DEP_EWORKSPACE || count)
    return fail("synthesized residual workspace exhaustion",
                fixtures[0].script);
  for (const auto &item : cases)
    if (item.graph.node_count || item.graph.sair_operations ||
        item.graph.entry_scalars || item.facts[0].name || item.facts[0].value)
      return fail("partial synthesized partition publication",
                  fixtures[0].script);
  return true;
}

/* The two discovery inventories have independent temporary storage. A
 * graph in the paired product may need synthesized facts on both axes. */
bool synthesized_pair_partitions() {
  constexpr size_t capacity = SHELL_DEP_ENTRY_AUTO_PAIR_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t limits[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(4096, limits[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  shell_dep_entry_partition_key_t keys[2] = {{"X", 1}, {"Y", 1}};
  const std::string source =
      R"SAIR(if test "${X-}" = $'\x61'; then cat p/xa; else cat p/xother; fi; )SAIR"
      R"SAIR(case ${Y-} in b"c") cat p/yb;; *) cat p/yother;; esac)SAIR";
  size_t count = 0;
  if (shell_dep_graph_parse_abstract_entry_auto_partition_pair(
          source.data(), source.size(), "/workspace", limits, nullptr, 0, keys,
          cases.data(), &count) != SHELL_DEP_OK ||
      count != capacity)
    return fail("synthesized paired entry product", source);
  for (size_t i = 0; i < count; ++i) {
    auto &item = cases[i];
    const size_t ranks[] = {i / 4, i % 4};
    std::vector<std::string> paths;
    if (!shell_dep_graph_validate(&item.graph).valid ||
        !predicate_paths(item.graph, paths) ||
        paths != std::vector<std::string>{
                     ranks[0] == 2 ? "/workspace/p/xa" : "/workspace/p/xother",
                     ranks[1] == 2 ? "/workspace/p/yb" : "/workspace/p/yother"})
      return fail("synthesized paired graph", source);
    for (size_t axis = 0; axis < 2; ++axis) {
      const auto &f = item.facts[axis];
      if (ranks[axis] < 2) {
        if (f.kind != SHELL_DEP_SCALAR_EXACT || f.value_len ||
            (f.value != nullptr) != (ranks[axis] == 1))
          return fail("paired absent/empty facts", source);
        continue;
      }
      auto at = reinterpret_cast<uintptr_t>(f.value);
      auto begin = reinterpret_cast<uintptr_t>(limits[i].workspace);
      if (!f.value ||
          std::string(f.value, f.value_len) != (axis ? "bc" : "a") ||
          at < begin || at - begin > limits[i].workspace_size ||
          f.value_len > limits[i].workspace_size - (at - begin) ||
          f.kind != (ranks[axis] == 2 ? SHELL_DEP_SCALAR_EXACT
                                      : SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES))
        return fail("paired synthesized fact lifetime", source);
    }
  }
  return true;
}

/* Discover complete literal preimages, not only values copied from the
 * comparison. All nonempty matches are retained as exact alternatives;
 * the infinite residual is proved using exclusions on the INPUT scalar. */
bool literal_transform_preimages() {
  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t caps[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(4096, caps[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  size_t count = 0;
  auto parse = [&](const std::string &script,
                   const shell_dep_limits_t *limits) {
    return shell_dep_graph_parse_abstract_entry_auto_partition(
        script.data(), script.size(), "/workspace", limits, nullptr, 0, "X", 1,
        cases.data(), &count);
  };
  auto guard = [](const std::string &predicate) {
    return "if test -v X; then if " + predicate +
           "; then cat p/yes; else cat p/no; fi; else cat p/absent; fi";
  };
  auto path = [](const shell_dep_graph_t &g, const char *branch) {
    std::vector<std::string> paths;
    return shell_dep_graph_validate(&g).valid && predicate_paths(g, paths) &&
           paths ==
               std::vector<std::string>{std::string("/workspace/p/") + branch};
  };
  struct fixture {
    std::string script;
    std::vector<std::string> values;
    bool empty_matches;
  };
  const fixture fixtures[] = {
      // Longest wildcard inverses: an extendible remaining target cannot
      // follow a nonempty removal. The only possible input is unchanged.
      {guard(R"SAIR(test "${X##prod*}" = dev)SAIR"), {"dev"}, false},
      {guard(R"SAIR(test "${X%%*prod}" = dev)SAIR"), {"dev"}, false},
      {guard(R"SAIR(test "${X##a*b}" = xb)SAIR"), {"xb"}, false},
      {guard(R"SAIR(test "${X%%a*b}" = ax)SAIR"), {"ax"}, false},
      {guard(R"SAIR(test "${X##*a}" = ba)SAIR"), {}, false},
      {guard(R"SAIR(test "${X%%a*}" = ab)SAIR"), {}, false},
      {guard(R"SAIR(test "${X##a*b}" = ab)SAIR"), {}, false},
      {guard(R"SAIR(test "${X%%a*b}" = ab)SAIR"), {}, false},
      {guard(R"SAIR(test "${X##[ab]*}" = z)SAIR"), {"z"}, false},
      {guard(R"SAIR(test "${X%%*[ab]}" = z)SAIR"), {"z"}, false},
      {guard(R"SAIR(test "${X##a*[bc]}" = xb)SAIR"), {"xb"}, false},
      {guard(R"SAIR(test "${X%%[bc]*a}" = bx)SAIR"), {"bx"}, false},
      {guard(R"SAIR(test "${X##a*}" = a)SAIR"), {}, false},
      {guard(R"SAIR(test "${X##[!a]*}" = z)SAIR"), {}, false},
      {guard(R"SAIR(test "${X%%*a}" = a)SAIR"), {}, false},
      {guard(R"SAIR(test "${X##a*}" = 'é')SAIR"), {"é"}, false},
      {guard(R"SAIR(test "${X%%*a}" = $'\xc3')SAIR"), {"\xc3"}, false},
      {guard(R"SAIR(test "p/${X##a*}/s" = p/z/s)SAIR"), {"z"}, false},
      {guard(R"SAIR(test "${X##a*}:${X##a*}" = z:z)SAIR"), {"z"}, false},
      {R"SAIR(if test -v X; then case "${X##a*}" in [bc]) cat p/yes;; *) cat p/no;; esac; else cat p/absent; fi)SAIR",
       {"b", "c"},
       false},
      {guard(R"SAIR(test "${X#pre}" = tail)SAIR"), {"tail", "pretail"}, false},
      {guard(R"SAIR(test "${X%%end}" = tail)SAIR"), {"tail", "tailend"}, false},
      {guard(R"SAIR(test "${X/a/b}" = b)SAIR"), {"b", "a"}, false},
      {guard(R"SAIR(test "${X/#a/b}" = bc)SAIR"), {"bc", "ac"}, false},
      {guard(R"SAIR(test "${X/%a/b}" = cb)SAIR"), {"cb", "ca"}, false},
      {guard(R"SAIR(test "${X/a/}" = b)SAIR"), {"b", "ab", "ba"}, false},
      {guard(R"SAIR(test "${X//a/b}" = bb)SAIR"),
       {"bb", "ab", "ba", "aa"},
       false},
      {R"SAIR(if test -v X; then case ${X#p} in [ab]) cat p/yes;; *) cat p/no;; esac; else cat p/absent; fi)SAIR",
       {"a", "pa", "b", "pb"},
       false},
      {guard(R"SAIR(test "p/${X#a}/s" = 'p//s')SAIR"), {"a"}, true},
      {guard(R"SAIR(test "${X/a/b}" = ab)SAIR"), {}, false},
      /* Candidate at offset 1 would have an earlier match. A real first
       * match at offset 0 can leave a second occurrence unchanged. */
      {guard(R"SAIR(test "${X/aa/b}" = ba)SAIR"), {"ba", "aaa"}, false},
      /* The unchanged branch cannot leave a prefix that must be removed. */
      {guard(R"SAIR(test "${X#a}" = a)SAIR"), {"aa"}, false},
      {guard(R"SAIR(test "${X//a/b}" = a)SAIR"), {}, false},
      {guard(R"SAIR(test "p/${X/#a/b}/s" = 'p/bc/s')SAIR"),
       {"bc", "ac"},
       false},
      /* Global replacements may contract, expand, or preserve byte width.
       * The inverse must replay the original nonoverlapping match order. */
      {guard(R"SAIR(test "${X//aa/b}" = b)SAIR"), {"b", "aa"}, false},
      {guard(R"SAIR(test "${X//a/bc}" = bc)SAIR"), {"bc", "a"}, false},
      {guard(R"SAIR(test "${X//ab/cd}" = cdcd)SAIR"),
       {"cdcd", "cdab", "abcd", "abab"},
       false},
      {guard(R"SAIR(test "${X//aa/b}" = ba)SAIR"), {"ba", "aaa"}, false},
      {guard(R"SAIR(test "${X//ab/ba}" = ba)SAIR"), {"ba", "ab"}, false},
      {guard(R"SAIR(test "${X//a/}" = a)SAIR"), {}, false},
      {guard(R"SAIR(test "${X//a/bb}" = a)SAIR"), {}, false},
      {guard(R"SAIR(test "${X//a/b}" = bbba)SAIR"), {}, false},
      {guard(R"SAIR(test "${X//a/ab}" = ab)SAIR"), {"a"}, false},
      /* A short ASCII prefix slice fixes the entire input; a nonempty
       * negative-offset slice cannot produce a shorter ASCII value. */
      {guard(R"SAIR(test "${X:0:2}" = a)SAIR"), {"a"}, false},
      {guard(R"SAIR(test "${X: -2}" = a)SAIR"), {}, false},
      {guard(R"SAIR(test "${X: -3:2}" = a)SAIR"), {}, false},
      {R"SAIR(if test -v X; then case "${X:0:2}" in [ab]) cat p/yes;; *) cat p/no;; esac; else cat p/absent; fi)SAIR",
       {"a", "b"},
       false},
      {R"SAIR(if test -v X; then case "${X//aa/b}" in [bc]) cat p/yes;; *) cat p/no;; esac; else cat p/absent; fi)SAIR",
       {"b", "aa", "c"},
       false},
      {guard(R"SAIR(test "p/${X:0:3}/s" = 'p/ab/s')SAIR"), {"ab"}, false},
      /* ASCII transforms preserve non-ASCII bytes, not character counts.
       * In particular deleting a can join two malformed UTF-8 fragments. */
      {guard(R"SAIR(test "${X#a}" = 'é')SAIR"), {"é", "aé"}, false},
      {guard(R"SAIR(test "${X%a}" = 'é')SAIR"), {"é", "éa"}, false},
      {guard(R"SAIR(test "${X/a/}" = 'é')SAIR"),
       {"é", "aé",
        "\xc3"
        "a"
        "\xa9",
        "éa"},
       false},
      {guard(R"SAIR(test "${X/a/b}" = 'bé')SAIR"), {"bé", "aé"}, false},
      {guard(R"SAIR(test "${X/#a/b}" = 'bé')SAIR"), {"bé", "aé"}, false},
      {guard(R"SAIR(test "${X/%a/b}" = 'éb')SAIR"), {"éb", "éa"}, false},
      {guard(R"SAIR(test "${X//aa/b}" = 'bé')SAIR"), {"bé", "aaé"}, false},
      {guard(R"SAIR(test "${X//a/}" = 'aé')SAIR"), {}, false},
      {guard(R"SAIR(test "${X:0:3}" = 'é')SAIR"), {"é"}, false},
      {guard(R"SAIR(test "${X:0:1}" = 'aé')SAIR"), {}, false},
      {guard(R"SAIR(test "${X: -3}" = 'é')SAIR"), {}, false},
      {guard(R"SAIR(test "${X: -1}" = 'aé')SAIR"), {}, false},
      {guard(R"SAIR(test "${X:0:2}" = $'\xc3')SAIR"), {"\xc3"}, false},
      {guard(R"SAIR(test "p/${X#a}:${X#a}/s" = 'p/é:é/s')SAIR"),
       {"é", "aé"},
       false},
      {R"SAIR(if test -v X; then case "${X%a}" in 'é') cat p/yes;; *) cat p/no;; esac; else cat p/absent; fi)SAIR",
       {"é", "éa"},
       false},
      /* Fixed-width positive sets share one anchored match width. A
       * target matching any member cannot be an unchanged input. */
      {guard(R"SAIR(test "${X#[ab]}" = z)SAIR"), {"z", "az", "bz"}, false},
      {guard(R"SAIR(test "${X##[ab]}" = a)SAIR"), {"aa", "ba"}, false},
      {guard(R"SAIR(test "${X%[ab]}" = z)SAIR"), {"z", "za", "zb"}, false},
      {guard(R"SAIR(test "${X%%[ab]}" = b)SAIR"), {"ba", "bb"}, false},
      {guard(R"SAIR(test "${X#[ab][cd]}" = ac)SAIR"),
       {"acac", "bcac", "adac", "bdac"},
       false},
      {guard(R"SAIR(test "${X#[aaab]}" = 'é')SAIR"), {"é", "aé", "bé"}, false},
      {guard(R"SAIR(test "p/${X#[ab]}/s" = 'p/z/s')SAIR"),
       {"z", "az", "bz"},
       false},
      {guard(R"SAIR(test "${X#[ab]}:${X#[ab]}" = 'z:z')SAIR"),
       {"z", "az", "bz"},
       false},
      {R"SAIR(if test -v X; then case "${X#[ab]}" in z) cat p/yes;; *) cat p/no;; esac; else cat p/absent; fi)SAIR",
       {"z", "az", "bz"},
       false},
      {guard(R"SAIR(test -z "${X#[ab]}")SAIR"), {"a", "b"}, true},
      {guard(R"SAIR(test "${X%[ab][cd]}" = '')SAIR"),
       {"ac", "bc", "ad", "bd"},
       true},
      {R"SAIR(if test -v X; then case "${X#[ab]}" in '') cat p/yes;; *) cat p/no;; esac; else cat p/absent; fi)SAIR",
       {"a", "b"},
       true},
      {guard(R"SAIR(test -z "${X#[ab]}${X%[bc]}")SAIR"), {"b"}, true},
      {guard(R"SAIR(test -z "${X#[ab]}${X%[bc]}${X#[ac]}")SAIR"), {}, true},
      {guard(R"SAIR(test -z "${X#[ab]}${X//b/}")SAIR"), {"b"}, true},
      {guard(R"SAIR(test -z "${X#[ab]}${X%[cd]}")SAIR"), {}, true},
      {guard(R"SAIR(test -z "${X#[ab]}${X//c/}")SAIR"), {}, true},
      {guard(R"SAIR(test -z "${X#[ab]}${X%c}")SAIR"), {}, true},
  };
  auto retained = [&](size_t i, const shell_dep_scalar_literal_t &literal,
                      const std::string &expected) {
    auto at = reinterpret_cast<uintptr_t>(literal.value);
    auto begin = reinterpret_cast<uintptr_t>(caps[i].workspace);
    return literal.value_len == expected.size() && literal.value &&
           at >= begin && at - begin <= caps[i].workspace_size &&
           literal.value_len <= caps[i].workspace_size - (at - begin) &&
           std::string(literal.value, literal.value_len) == expected;
  };
  for (const auto &f : fixtures) {
    if (parse(f.script, caps) != SHELL_DEP_OK || count != f.values.size() + 3 ||
        !path(cases[0].graph, "absent") ||
        !path(cases[1].graph, f.empty_matches ? "yes" : "no"))
      return fail("literal transform preimage partition", f.script);
    if (cases[0].facts[0].kind != SHELL_DEP_SCALAR_EXACT ||
        cases[0].facts[0].value || cases[0].facts[0].value_len ||
        cases[1].facts[0].kind != SHELL_DEP_SCALAR_EXACT ||
        !cases[1].facts[0].value || cases[1].facts[0].value_len)
      return fail("literal transform absent/empty categories", f.script);
    for (size_t j = 0; j < f.values.size(); ++j) {
      const auto &fact = cases[j + 2].facts[0];
      if (fact.kind != SHELL_DEP_SCALAR_EXACT ||
          !retained(j + 2, {fact.value, fact.value_len}, f.values[j]) ||
          !path(cases[j + 2].graph, "yes"))
        return fail("literal transform exact preimage", f.script);
    }
    auto &residual = cases[count - 1].facts[0];
    if (!path(cases[count - 1].graph, "no"))
      return fail("literal transform infinite residual", f.script);
    if (f.values.empty()) {
      if (residual.kind != SHELL_DEP_SCALAR_NONEMPTY)
        return fail("impossible transformed literal residual", f.script);
      continue;
    }
    if (residual.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES ||
        residual.additional_exclusion_count + 1 != f.values.size() ||
        !retained(count - 1, {residual.value, residual.value_len}, f.values[0]))
      return fail("literal transform exclusion inventory", f.script);
    for (size_t j = 1; j < f.values.size(); ++j)
      if (!retained(count - 1, residual.additional_exclusions[j - 1],
                    f.values[j]))
        return fail("literal transform exclusion lifetime", f.script);
    /* Remove each necessary exclusion separately. Keeping a well-formed
     * but weaker entry fact must invalidate the formerly selected arm. */
    auto saved = residual;
    for (size_t remove = 0; remove < f.values.size(); ++remove) {
      residual = {};
      residual.name = saved.name;
      residual.name_len = saved.name_len;
      residual.kind = SHELL_DEP_SCALAR_NONEMPTY;
      for (size_t j = 0; j < f.values.size(); ++j) {
        if (j == remove)
          continue;
        auto value =
            j ? saved.additional_exclusions[j - 1]
              : shell_dep_scalar_literal_t{saved.value, saved.value_len};
        if (residual.kind == SHELL_DEP_SCALAR_NONEMPTY) {
          residual.kind = SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES;
          residual.value = value.value;
          residual.value_len = value.value_len;
        } else
          residual
              .additional_exclusions[residual.additional_exclusion_count++] =
              value;
      }
      if (shell_dep_graph_validate(&cases[count - 1].graph).valid)
        return fail("literal transform residual weakened", f.script);
    }
    residual = saved;
  }
  /* Infinite or oversized preimages are not truncated to four witnesses. */
  const std::string rejected[] = {
      // When no extension witness exists, the longest trim may have
      // arbitrarily many preimages. Empty outputs also need other proofs.
      guard(R"SAIR(test "${X##*a}" = b)SAIR"),
      guard(R"SAIR(test "${X%%a*}" = b)SAIR"),
      guard(R"SAIR(test "${X##a*b}" = x)SAIR"),
      guard(R"SAIR(test "${X##a*}" = '')SAIR"),
      guard(R"SAIR(test "${X##[!a]*}" = 'é')SAIR"),
      guard(R"SAIR(test "${X//a/}" = b)SAIR"),
      guard(R"SAIR(test "${X//aa/b}" = bbb)SAIR"),
      guard(R"SAIR(test "${X//ab/cd}" = cdcdcd)SAIR"),
      guard(R"SAIR(test "${X//ab/}" = b)SAIR"),
      guard(R"SAIR(test "${X:0:2}" = ab)SAIR"),
      guard(R"SAIR(test "${X: -2}" = ab)SAIR"),
      guard(R"SAIR(test "${X: -3:2}" = ab)SAIR"),
      guard(R"SAIR(test "${X: -2}" = '')SAIR"),
      guard(R"SAIR(test "${X:0:2}" = $'\xc3\xa9')SAIR"),
      guard(R"SAIR(test "${X: -1}" = 'é')SAIR"),
      guard(R"SAIR(test "${X/a/}" = 'éé')SAIR"),
      guard(R"SAIR(test "${X//a/}" = 'é')SAIR"),
      guard(R"SAIR(test "${X//a/b}" = bbb)SAIR"),
      guard(R"SAIR(test "${X/a/}" = bbbb)SAIR"),
      guard(R"SAIR(test "${X#[ab][cd]}" = z)SAIR"),
      guard(R"SAIR(test "${X#[abcde]}" = '')SAIR"),
      guard(R"SAIR(test "${X#[!a]}" = z)SAIR"),
      guard(R"SAIR(test "${X#*[ab]}" = z)SAIR"),
      guard(R"SAIR(test "${X#*a}" = b)SAIR"),
      R"SAIR(if test "${X/a/b}" = b; then cat p/yes; else cat p/no; fi)SAIR",
  };
  for (const auto &script : rejected) {
    if (parse(script, caps) != SHELL_DEP_EUNMODELED || count)
      return fail("unsupported literal transform preimage", script);
    for (const auto &item : cases)
      if (item.graph.node_count || item.graph.sair_operation_count)
        return fail("partial literal transform partition", script);
  }
  auto bounded = guard("test \"${X#a}\" = " + std::string(64, 'b'));
  if (parse(bounded, caps) != SHELL_DEP_OK || count != 5 ||
      !path(cases[count - 1].graph, "no"))
    return fail("65-byte preimage bound", bounded);
  bounded = guard("test \"${X#a}\" = " + std::string(65, 'b'));
  if (parse(bounded, caps) != SHELL_DEP_EUNMODELED || count)
    return fail("66-byte preimage rejected", bounded);
  bounded = guard("test \"${X//aa/b}\" = b" + std::string(63, 'z'));
  if (parse(bounded, caps) != SHELL_DEP_OK || count != 5 ||
      !path(cases[count - 1].graph, "no"))
    return fail("65-byte global preimage bound", bounded);
  bounded = guard("test \"${X//aa/b}\" = b" + std::string(64, 'z'));
  if (parse(bounded, caps) != SHELL_DEP_EUNMODELED || count)
    return fail("66-byte global preimage rejected", bounded);
  return true;
}

/* Correlate repeated total scalar reads in a single word, not independent
 * unknown strings. Validate every exact alternative and the infinite residual
 * domain, then remove each required exclusion from the retained facts. */
bool repeated_scalar_preimages(arena &workspace) {
  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t caps[capacity], single;
  if (!workspace.limits(4096, single))
    return false;
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(4096, caps[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  size_t count = 0;
  auto parse = [&](const std::string &script,
                   const shell_dep_entry_scalar_t *entry = nullptr) {
    return shell_dep_graph_parse_abstract_entry_auto_partition(
        script.data(), script.size(), "/workspace", caps, entry, entry ? 1 : 0,
        "X", 1, cases.data(), &count);
  };
  auto predicate = [](const std::string &p) {
    return "if " + p + "; then cat p/yes; else cat p/no; fi";
  };
  auto guard = [](const std::string &body) {
    return "if test -v X; then " + body + "; else cat p/absent; fi";
  };
  auto path = [](const shell_dep_graph_t &g, const char *branch) {
    std::vector<std::string> paths;
    return shell_dep_graph_validate(&g).valid && predicate_paths(g, paths) &&
           paths ==
               std::vector<std::string>{std::string("/workspace/p/") + branch};
  };
  struct fixture {
    std::string script;
    std::vector<std::string> values;
    const char *absent;
    bool empty_matches;
  };
  const fixture fixtures[] = {
      {predicate(R"SAIR(test "${X-}:${X-}" = 'a:b')SAIR"), {}, "no", false},
      {predicate(R"SAIR(test "p/${X-}:${X-}/s" = 'p/a:b/s')SAIR"),
       {},
       "no",
       false},
      {predicate(R"SAIR(test "${X-}:${X-}" = 'a-a')SAIR"), {}, "no", false},
      {predicate(R"SAIR(test "${X-}:${X-}" = 'a:a')SAIR"), {"a"}, "no", false},
      {predicate(R"SAIR(test "${X-}${X-}${X-}" = aaa)SAIR"),
       {"a"},
       "no",
       false},
      {predicate(R"SAIR(test "${X-a}${X-a}" = aa)SAIR"), {"a"}, "yes", false},
      {predicate(R"SAIR(test "${X:-a}${X:-a}" = aa)SAIR"), {"a"}, "yes", true},
      {guard(predicate(R"SAIR(test "$X:$X" = 'a:a')SAIR")),
       {"a"},
       "absent",
       false},
      {guard(predicate(R"SAIR(test "$X:${X}" = 'a:a')SAIR")),
       {"a"},
       "absent",
       false},
      {guard(predicate(R"SAIR(test "${X#a}:${X#a}" = 'b:b')SAIR")),
       {"b", "ab"},
       "absent",
       false},
      {guard(predicate(R"SAIR(test "${X/a/b}:${X/a/b}" = 'b:b')SAIR")),
       {"b", "a"},
       "absent",
       false},
      {guard(predicate(R"SAIR(test "${X//aa/b}${X//aa/b}" = bb)SAIR")),
       {"b", "aa"},
       "absent",
       false},
      {guard(predicate(R"SAIR(test "${X:0:2}:${X:0:2}" = 'a:a')SAIR")),
       {"a"},
       "absent",
       false},
      {guard(predicate(R"SAIR(test "${X:0:2}:${X:0:2}" = 'a:b')SAIR")),
       {},
       "absent",
       false},
      {R"SAIR(case ${X-}${X-} in aa|bb) cat p/yes;; *) cat p/no;; esac)SAIR",
       {"a", "b"},
       "no",
       false},
      {guard(
           R"SAIR(case "${X#a}${X#a}" in [ab][ab]) cat p/yes;; *) cat p/no;; esac)SAIR"),
       {"aa", "b", "ab"},
       "absent",
       false},
      {guard(predicate(R"SAIR(test -z "${X#a}${X#a}")SAIR")),
       {"a"},
       "absent",
       true},
      {guard(predicate(R"SAIR(test "${X/a/}${X/a/}" = '')SAIR")),
       {"a"},
       "absent",
       true},
      {guard(
           R"SAIR(case "${X#a}${X#a}" in '') cat p/yes;; *) cat p/no;; esac)SAIR"),
       {"a"},
       "absent",
       true},
      {predicate(R"SAIR(test "${X-}${X-}" = abc)SAIR"), {}, "no", false},
      {guard(predicate(R"SAIR(test "${#X}:${#X}" = '1:2')SAIR")),
       {},
       "absent",
       false},
      {R"SAIR(case ${X-}/${X-} in a/b) cat p/yes;; *) cat p/no;; esac)SAIR",
       {},
       "no",
       false},
  };
  for (const auto &f : fixtures) {
    if (parse(f.script) != SHELL_DEP_OK || count != f.values.size() + 3 ||
        !path(cases[0].graph, f.absent) ||
        !path(cases[1].graph, f.empty_matches ? "yes" : "no") ||
        !path(cases[count - 1].graph, "no"))
      return fail("repeated scalar preimage partition", f.script);
    if (cases[0].facts[0].kind != SHELL_DEP_SCALAR_EXACT ||
        cases[0].facts[0].value || cases[0].facts[0].value_len ||
        cases[1].facts[0].kind != SHELL_DEP_SCALAR_EXACT ||
        !cases[1].facts[0].value || cases[1].facts[0].value_len)
      return fail("repeated scalar absent/empty categories", f.script);
    auto matches = [](shell_dep_scalar_literal_t actual,
                      const std::string &expected) {
      return actual.value && actual.value_len == expected.size() &&
             std::string(actual.value, actual.value_len) == expected;
    };
    for (size_t j = 0; j < f.values.size(); ++j) {
      const auto &fact = cases[j + 2].facts[0];
      if (fact.kind != SHELL_DEP_SCALAR_EXACT ||
          !matches({fact.value, fact.value_len}, f.values[j]) ||
          !path(cases[j + 2].graph, "yes"))
        return fail("repeated scalar exact preimage", f.script);
    }
    auto &residual = cases[count - 1].facts[0];
    if (f.values.empty()) {
      if (residual.kind != SHELL_DEP_SCALAR_NONEMPTY)
        return fail("repeated scalar impossible output", f.script);
      continue;
    }
    if (residual.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES ||
        residual.additional_exclusion_count + 1 != f.values.size() ||
        !matches({residual.value, residual.value_len}, f.values[0]))
      return fail("repeated scalar residual exclusion", f.script);
    for (size_t j = 1; j < f.values.size(); ++j)
      if (!matches(residual.additional_exclusions[j - 1], f.values[j]))
        return fail("repeated scalar additional exclusion", f.script);
    auto saved = residual;
    for (size_t remove = 0; remove < f.values.size(); ++remove) {
      residual = {};
      residual.name = saved.name;
      residual.name_len = saved.name_len;
      residual.kind = SHELL_DEP_SCALAR_NONEMPTY;
      for (size_t j = 0; j < f.values.size(); ++j) {
        if (j == remove)
          continue;
        auto value =
            j ? saved.additional_exclusions[j - 1]
              : shell_dep_scalar_literal_t{saved.value, saved.value_len};
        if (residual.kind == SHELL_DEP_SCALAR_NONEMPTY) {
          residual.kind = SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES;
          residual.value = value.value;
          residual.value_len = value.value_len;
        } else
          residual
              .additional_exclusions[residual.additional_exclusion_count++] =
              value;
      }
      if (shell_dep_graph_validate(&cases[count - 1].graph).valid)
        return fail("repeated scalar residual weakened", f.script);
    }
    residual = saved;
  }
  /* A shape contradiction can be proved without entry partitioning. */
  shell_dep_graph_t graph{};
  const std::string impossible = fixtures[0].script;
  if (shell_dep_graph_parse_with_abstract_predicates(
          impossible.data(), impossible.size(), "/workspace", &single, nullptr,
          0, &graph) != SHELL_DEP_OK ||
      !path(graph, "no"))
    return fail("repeated scalar unknown input", impossible);
  const std::string ambiguous = fixtures[3].script;
  shell_dep_entry_analysis_t analysis;
  if (shell_dep_graph_parse_abstract_entry_or_source(
          ambiguous.data(), ambiguous.size(), "/workspace", &single, nullptr, 0,
          &graph, &analysis) != SHELL_DEP_OK ||
      analysis != SHELL_DEP_ENTRY_SOURCE_ONLY || graph.sair_operation_count ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("repeated scalar source fallback", ambiguous);
  /* Different scalars or nonidentity transformations cannot be treated
   * as repeated reads of the same stable contribution. Mixed defaults now
   * have a separate nonempty-category proof. Infinite inverses remain unknown.
   */
  const std::string rejected[] = {
      predicate(R"SAIR(test "${X-}:${Y-}" = 'a:b')SAIR"),
      guard(predicate(R"SAIR(test "${X#a}:${X#b}" = 'a:b')SAIR")),
      guard(predicate(R"SAIR(test "${X:0:2}:${X:0:2}" = 'ab:ab')SAIR")),
      guard(predicate(R"SAIR(test -z "${X//a/}${X//a/}")SAIR")),
      predicate(R"SAIR(test "$X:$X" = 'a:a')SAIR"),
  };
  for (const auto &script : rejected) {
    if (parse(script) != SHELL_DEP_EUNMODELED || count)
      return fail("unsupported repeated scalar inverse", script);
    for (const auto &item : cases)
      if (item.graph.node_count || item.graph.sair_operation_count)
        return fail("partial repeated scalar partition", script);
  }
  std::string word;
  for (unsigned i = 0; i < 16; ++i)
    word += "${X-}";
  auto bounded = predicate("test \"" + word + "\" = " + std::string(16, 'a'));
  if (parse(bounded) != SHELL_DEP_OK || count != 4 ||
      !path(cases[2].graph, "yes") || !path(cases[3].graph, "no"))
    return fail("16 repeated reads boundary", bounded);
  word += "${X-}";
  bounded = predicate("test \"" + word + "\" = " + std::string(17, 'a'));
  if (parse(bounded) != SHELL_DEP_EUNMODELED || count)
    return fail("17 repeated reads boundary", bounded);
  /* Discovery hints are optional refinements, not an exhaustive list of
   * all possible values. Unreachable comparisons and exhaustive pattern
   * unions need not fail when discovery fills the exclusion inventory. */
  const std::string unreachable =
      R"SAIR(if false; then if test "${X-}" = a; then :; fi; if test "${X-}" = b; then :; fi; if test "${X-}" = c; then :; fi; if test "${X-}" = d; then :; fi; if test "${X-}" = e; then :; fi; fi; cat p/yes)SAIR";
  const std::string covering =
      R"SAIR(case "${X-}" in a|b|c|d|e|*) cat p/yes;; esac)SAIR";
  for (const auto &script : {unreachable, covering}) {
    if (parse(script) != SHELL_DEP_OK || count != 7)
      return fail("optional hint capacity", script);
    for (size_t j = 0; j < count; ++j)
      if (!path(cases[j].graph, "yes"))
        return fail("optional hint residual coverage", script);
    const auto &fact = cases[count - 1].facts[0];
    if (fact.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES ||
        fact.additional_exclusion_count != 3 ||
        std::string(fact.value, fact.value_len) != "a" ||
        std::string(fact.additional_exclusions[2].value,
                    fact.additional_exclusions[2].value_len) != "d")
      return fail("optional hint residual inventory", script);
  }
  /* Existing exclusions use capacity too. The residual must retain the
   * caller's original exclusion and every retained new split. */
  const shell_dep_entry_scalar_t supplied = {
      "X", "z", 1, 1, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 0, {}};
  if (shell_dep_graph_parse_abstract_entry_auto_partition(
          covering.data(), covering.size(), "/workspace", caps, &supplied, 1,
          "X", 1, cases.data(), &count) != SHELL_DEP_OK ||
      count != 4)
    return fail("optional hint capacity with existing exclusion", covering);
  for (size_t j = 0; j < count; ++j)
    if (!path(cases[j].graph, "yes"))
      return fail("optional hint supplied residual coverage", covering);
  const auto &fact = cases[count - 1].facts[0];
  if (fact.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES ||
      fact.additional_exclusion_count != 3 ||
      std::string(fact.value, fact.value_len) != "z")
    return fail("optional hint lost original exclusion", covering);
  /* Omitting a hint is safe only when the residual analysis still proves
   * the trace. Here X=e and other residual inputs take different arms. */
  const std::string ambiguous_case =
      R"SAIR(case "${X-}" in a|b|c|d|e) cat p/yes;; *) cat p/no;; esac)SAIR";
  if (parse(ambiguous_case) != SHELL_DEP_EUNMODELED || count)
    return fail("optional hint omitted reachable alternative", ambiguous_case);
  for (const auto &item : cases)
    if (item.graph.node_count || item.graph.sair_operation_count)
      return fail("partial optional hint partition", ambiguous_case);

  /* More hints than available slots can occur in an unreachable guard.
   * Keeping only bounded hints remains exhaustive: omitted inputs belong
   * to the residual. Conversely five reached equality decisions must fail. */
  std::string decisions;
  for (char c = 'a'; c <= 'e'; ++c)
    decisions += "if test \"${X-}\" = " + std::string(1, c) + "; then :; fi; ";
  std::string dead = "if false; then " + decisions + "fi; cat p/no";
  if (parse(dead) != SHELL_DEP_OK || count != capacity)
    return fail("optional unreachable hints overflow", dead);
  for (size_t i = 0; i < count; ++i)
    if (!path(cases[i].graph, "no"))
      return fail("optional hint residual coverage", dead);
  shell_dep_entry_scalar_t excluded = {"X",
                                       "a",
                                       1,
                                       1,
                                       SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES,
                                       3,
                                       {{"b", 1}, {"c", 1}, {"d", 1}}};
  if (parse(dead, &excluded) != SHELL_DEP_OK || count != 1 ||
      !path(cases[0].graph, "no") ||
      cases[0].facts[0].additional_exclusion_count != 3)
    return fail("existing exclusions fill hint domain", dead);
  if (parse(decisions) != SHELL_DEP_EUNMODELED || count)
    return fail("omitted reached hint remains unproved", decisions);
  return true;
}

/* Word equations relate two complete abstract words to the same stable
 * byte contribution. A fixed solution is a necessary value, not a witness. */
bool relational_word_equations(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(4096, limits))
    return false;
  const shell_dep_entry_scalar_t present = {
      "X", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  const shell_dep_entry_scalar_t nonempty = {
      "X", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
  const shell_dep_entry_scalar_t excluded = {
      "X", "ab", 1, 2, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 0, {}};
  const shell_dep_entry_scalar_t trim_excluded = {
      "X", "b", 1, 1, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 1, {{"ab", 2}}};
  auto predicate = [](const std::string &p) {
    return "if " + p + "; then cat p/yes; else cat p/no; fi";
  };
  auto path = [](const shell_dep_graph_t &g, const char *branch) {
    std::vector<std::string> paths;
    return shell_dep_graph_validate(&g).valid && predicate_paths(g, paths) &&
           paths ==
               std::vector<std::string>{std::string("/workspace/p/") + branch};
  };
  auto parse = [&](const std::string &script,
                   const shell_dep_entry_scalar_t *fact, shell_dep_graph_t &g) {
    return shell_dep_graph_parse_with_abstract_predicates(
        script.data(), script.size(), "/workspace", &limits, fact, fact ? 1 : 0,
        &g);
  };
  struct fixture {
    const char *p;
    const shell_dep_entry_scalar_t *fact;
  };
  const fixture positive[] = {
      {R"SAIR(test "${X-}${X-}" != "${X-}:${X-}")SAIR", nullptr},
      {R"SAIR(test "${X-}:${X-}" != "${X-}-${X-}")SAIR", nullptr},
      {R"SAIR(test "$X:$X" = "${X}:${X}")SAIR", &present},
      {R"SAIR(test "$X:$X" = "${X:-a}:${X:-a}")SAIR", &nonempty},
      {R"SAIR(test "${X-}a${X-}" != "${X-}")SAIR", nullptr},
      {R"SAIR(test "${X-}${X-}${X-}" != "a${X-}")SAIR", nullptr},
      {R"SAIR(test "${X-}a${X-}" != "bb${X-}")SAIR", nullptr},
      {R"SAIR(test "${X-}${X-}" != "a${X-}b")SAIR", nullptr},
      {R"SAIR(test "${X-}${X-}" != "ab${X-}")SAIR", &excluded},
      {R"SAIR(test "${X}${X}" != "$X")SAIR", &nonempty},
      {R"SAIR(test "${X#a}${X#a}" != "b${X#a}")SAIR", &trim_excluded},
      {R"SAIR(test "${#X}${#X}" != "${#X}")SAIR", &present},
  };
  shell_dep_graph_t graph{};
  for (const auto &f : positive) {
    auto script = predicate(f.p);
    if (parse(script, f.fact, graph) != SHELL_DEP_OK || !path(graph, "yes"))
      return fail("relational equation proof", script);
  }
  /* The fixed contribution is constrained by ALL inverse preimages. */
  auto script = predicate(positive[10].p);
  shell_dep_entry_scalar_t weakened = trim_excluded;
  if (parse(script, &weakened, graph) != SHELL_DEP_OK || !path(graph, "yes"))
    return fail("relational inverse fixture", script);
  auto *retained = const_cast<shell_dep_entry_scalar_t *>(graph.entry_scalars);
  const auto saved = *retained;
  retained->additional_exclusion_count = 0;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("relational inverse weakened", script);
  *retained = saved;
  retained->value = "ab";
  retained->value_len = 2;
  retained->additional_exclusion_count = 0;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("relational inverse other exclusion weakened", script);
  *retained = saved;
  /* Exact entry values must agree with the abstract inverse. */
  auto exact_source = predicate(R"SAIR(test "${X-}${X-}" = "a${X-}")SAIR");
  for (const char *value : {static_cast<const char *>(nullptr), "", "a", "b"}) {
    shell_dep_entry_scalar_t exact = {
        "X",
        value,
        1,
        value ? static_cast<uint32_t>(strlen(value)) : 0u,
        SHELL_DEP_SCALAR_EXACT,
        0,
        {}};
    if (parse(exact_source, &exact, graph) != SHELL_DEP_OK ||
        !path(graph, value && !strcmp(value, "a") ? "yes" : "no"))
      return fail("relational equation exact refinement", exact_source);
  }
  /* Nonempty is essential to equating the different default spellings. */
  script = predicate(positive[3].p);
  weakened = nonempty;
  if (parse(script, &weakened, graph) != SHELL_DEP_OK || !path(graph, "yes"))
    return fail("relational default identity fixture", script);
  retained = const_cast<shell_dep_entry_scalar_t *>(graph.entry_scalars);
  *retained = present;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("relational default identity weakened", script);
  *retained = nonempty;
  /* The byte-width cap limits precision, not the admitted scalar length. */
  for (size_t width : {65u, 66u}) {
    std::string value(width, 'a');
    auto source = predicate("test \"${X-}${X-}\" != \"${X-}" + value + "\"");
    shell_dep_entry_scalar_t exclude = {"X",
                                        value.data(),
                                        1,
                                        static_cast<uint32_t>(width),
                                        SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES,
                                        0,
                                        {}};
    auto status = parse(source, &exclude, graph);
    if (width == 65 ? status != SHELL_DEP_OK || !path(graph, "yes")
                    : status != SHELL_DEP_EUNMODELED || graph.node_count ||
                          graph.sair_operation_count)
      return fail("relational equation width boundary", source);
  }
  const fixture negative[] = {
      {R"SAIR(test "${X-}${X-}" = "${X-}")SAIR", nullptr},
      {R"SAIR(test "${X-}${X-}" != "${X-}a")SAIR", nullptr},
      {R"SAIR(test "${X-}${Y-}" != "${X-}")SAIR", nullptr},
      {R"SAIR(test "${X#a}${X#a}" != "b${X#b}")SAIR", &present},
      {R"SAIR(test "$X:$X" = "${X:-a}:${X:-a}")SAIR", &present},
      {R"SAIR(test "a${X-}" = "${X-}a")SAIR", nullptr},
      {R"SAIR(test "${X-}${X-}" != "ab${X-}")SAIR", &nonempty},
  };
  for (const auto &f : negative) {
    auto source = predicate(f.p);
    if (parse(source, f.fact, graph) != SHELL_DEP_EUNMODELED ||
        graph.node_count || graph.sair_operation_count)
      return fail("ambiguous relational equation", source);
  }
  auto ambiguous = predicate(negative[0].p);
  shell_dep_entry_analysis_t analysis;
  if (shell_dep_graph_parse_abstract_entry_or_source(
          ambiguous.data(), ambiguous.size(), "/workspace", &limits, nullptr, 0,
          &graph, &analysis) != SHELL_DEP_OK ||
      analysis != SHELL_DEP_ENTRY_SOURCE_ONLY || graph.sair_operation_count ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("relational equation source fallback", ambiguous);

  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t caps[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(4096, caps[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  struct partition_fixture {
    const char *p;
    std::vector<std::string> values;
    bool empty_matches, guard;
  };
  const partition_fixture partitions[] = {
      {R"SAIR(test "${X-}${X-}" = "${X-}")SAIR", {}, true, false},
      {R"SAIR(test "${X-}${X-}" = "a${X-}")SAIR", {"a"}, false, false},
      {R"SAIR(test "${X-}${X-}" = "a${X-}a")SAIR", {"aa"}, false, false},
      {R"SAIR(test "${X#a}${X#a}" = "b${X#a}")SAIR", {"b", "ab"}, false, true},
      {R"SAIR(test "${X/a/b}${X/a/b}" = "b${X/a/b}")SAIR",
       {"b", "a"},
       false,
       true},
      {R"SAIR(test "${X:0:2}${X:0:2}" = "a${X:0:2}")SAIR", {"a"}, false, true},
      {R"SAIR(test "${X-}${X-}" = "${X:-a}a")SAIR", {"a"}, false, false},
  };
  for (const auto &f : partitions) {
    auto source = predicate(f.p);
    if (f.guard)
      source = "if test -v X; then " + source + "; else cat p/absent; fi";
    size_t count = 0;
    if (shell_dep_graph_parse_abstract_entry_auto_partition(
            source.data(), source.size(), "/workspace", caps, nullptr, 0, "X",
            1, cases.data(), &count) != SHELL_DEP_OK ||
        count != f.values.size() + 3 ||
        !path(cases[0].graph, f.guard           ? "absent"
                              : f.empty_matches ? "yes"
                                                : "no") ||
        !path(cases[1].graph, f.empty_matches ? "yes" : "no") ||
        !path(cases[count - 1].graph, "no"))
      return fail("relational equation partition", source);
    for (size_t j = 0; j < f.values.size(); ++j) {
      const auto &fact = cases[j + 2].facts[0];
      if (fact.kind != SHELL_DEP_SCALAR_EXACT || !fact.value ||
          std::string(fact.value, fact.value_len) != f.values[j] ||
          !path(cases[j + 2].graph, "yes"))
        return fail("relational equation partition value", source);
    }
    auto &residual = cases[count - 1].facts[0];
    if (!f.values.empty()) {
      if (residual.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES ||
          residual.additional_exclusion_count + 1 != f.values.size())
        return fail("relational equation residual inventory", source);
      auto old = residual;
      residual = nonempty;
      if (shell_dep_graph_validate(&cases[count - 1].graph).valid)
        return fail("relational equation residual weakened", source);
      residual = old;
    }
  }
  /* A width reaching the substring limit has an infinite inverse. */
  auto infinite =
      "if test -v X; then " +
      predicate(R"SAIR(test "${X:0:1}${X:0:1}" = "a${X:0:1}")SAIR") +
      "; else cat p/absent; fi";
  size_t count = 0;
  if (shell_dep_graph_parse_abstract_entry_auto_partition(
          infinite.data(), infinite.size(), "/workspace", caps, nullptr, 0, "X",
          1, cases.data(), &count) != SHELL_DEP_EUNMODELED ||
      count)
    return fail("infinite relational inverse", infinite);
  for (const auto &item : cases)
    if (item.graph.node_count || item.graph.sair_operation_count)
      return fail("partial relational partition", infinite);
  return true;
}

/* Keep the one-contribution domain through repetition, and intersect
 * necessary empty-input languages of different stable transformations. */
bool relational_contribution_domains(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(4096, limits))
    return false;
  const shell_dep_entry_scalar_t present = {
      "X", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  const shell_dep_entry_scalar_t nonempty = {
      "X", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
  const shell_dep_entry_scalar_t excluded = {
      "X", "a", 1, 1, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 0, {}};
  auto predicate = [](const std::string &p) {
    return "if " + p + "; then cat p/yes; else cat p/no; fi";
  };
  auto guarded = [&](const std::string &p) {
    return "if test -v X; then " + predicate(p) + "; else cat p/absent; fi";
  };
  auto path = [](const shell_dep_graph_t &g, const char *branch) {
    std::vector<std::string> paths;
    return shell_dep_graph_validate(&g).valid && predicate_paths(g, paths) &&
           paths ==
               std::vector<std::string>{std::string("/workspace/p/") + branch};
  };
  shell_dep_graph_t graph{};
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *fact, size_t count = 1u) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, fact,
        fact ? count : 0u, &graph);
  };
  struct fixture {
    std::string p;
    const shell_dep_entry_scalar_t *fact;
  };
  const std::string long_value(130, 'a');
  const std::string wrong = std::string(65, 'a') + "b" + std::string(64, 'a');
  const std::string long_repeat =
      "\"${X+" + long_value + "}${X+" + long_value + "}\"";
  const fixture positive[] = {
      {R"SAIR(test "${X-}a${X-}" != "b${X-}${X-}")SAIR", nullptr},
      {R"SAIR(test "a${X-}bc${X-}" != "a${X-}${X-}bd")SAIR", nullptr},
      /* Derived width 67: the literal inventory has odd counts of both
       * a and b, although the total length equation is integral. */
      {"test \"${X-}${X-}${X-}\" != \"${X-}" + std::string(67, 'a') +
           std::string(67, 'b') + "\"",
       nullptr},
      {R"SAIR(test "${#X}${#X}" != aa)SAIR", &present},
      {R"SAIR(test "${#X}:${#X}" != 01:01)SAIR", &present},
      {R"SAIR(test "${#X}${#X}" != 00)SAIR", &nonempty},
      {R"SAIR(test "${X:1:1}${X:1:1}" != abab)SAIR", &present},
      {"test " + long_repeat + " != " + wrong + wrong, nullptr},
      {R"SAIR(test "${X-a}:${X-b}" != a:c)SAIR", nullptr},
      {R"SAIR(test "${X:-a}:${X-b}" != b:a)SAIR", nullptr},
      {R"SAIR(test "${X:-a}:${X:0}" = "$X:${X#*}")SAIR", &nonempty},
      {R"SAIR(test "$X:${X:0}" = "${X-a}:${X#*}")SAIR", &present},
      {R"SAIR(test "${X-a}${X:-b}" != aa)SAIR", &excluded},
      {R"SAIR(test -n "${X#a}${X%b}")SAIR", &nonempty},
      {R"SAIR(test -n "${X/a/}${X#b}")SAIR", &nonempty},
      {R"SAIR(test -n "${X//a/}${X//b/}")SAIR", &nonempty},
      {R"SAIR(test -n "${X//ab/}${X//ba/}")SAIR", &nonempty},
      {R"SAIR(test -n "${X#aab}${X//a/}")SAIR", &nonempty},
      {R"SAIR(test -n "${X//ab/}${X%ababa}")SAIR", &nonempty},
      {R"SAIR(test -n "${X#a}${X%a}${X//b/}")SAIR", &nonempty},
  };
  for (const auto &f : positive) {
    auto source = predicate(f.p);
    if (parse(source, f.fact) != SHELL_DEP_OK || !path(graph, "yes"))
      return fail("relational contribution proof", source);
  }
  /* The same constraints apply to case selectors and their first-match
   * finite literal patterns, not only to test/[ predicates. */
  const fixture case_fixtures[] = {
      {R"SAIR(case "${X#a}${X%b}" in '') cat p/no ;; *) cat p/yes ;; esac)SAIR",
       &nonempty},
      {R"SAIR(case "${#X}${#X}" in aa|bbbb) cat p/no ;; *) cat p/yes ;; esac)SAIR",
       &present},
      {R"SAIR(case "${X-a}${X-b}" in ac) cat p/no ;; *) cat p/yes ;; esac)SAIR",
       nullptr},
  };
  for (const auto &f : case_fixtures)
    if (parse(f.p, f.fact) != SHELL_DEP_OK || !path(graph, "yes"))
      return fail("relational contribution case", f.p);
  /* Required presence/nullness and exclusion information cannot disappear
   * from the retained graph. The original source remains unchanged. */
  for (unsigned index : {5u, 10u, 12u, 13u, 15u, 16u}) {
    auto source = predicate(positive[index].p);
    auto fact = *positive[index].fact;
    if (parse(source, &fact) != SHELL_DEP_OK || !path(graph, "yes"))
      return fail("relational contribution mutation fixture", source);
    auto *retained =
        const_cast<shell_dep_entry_scalar_t *>(graph.entry_scalars);
    auto saved = *retained;
    *retained = index == 12 ? nonempty : present;
    if (shell_dep_graph_validate(&graph).valid)
      return fail("relational contribution weakened fact", source);
    *retained = saved;
  }
  const fixture negative[] = {
      {R"SAIR(test "${X-a}:${X-b}" != a:b)SAIR", nullptr},
      {R"SAIR(test "${X-a}:${X-b}" = "${X-a}:${X-a}")SAIR", nullptr},
      {R"SAIR(test "${X:-a}:${X:0}" = "$X:${X#*}")SAIR", &present},
      {R"SAIR(test "${X-a}${X:-b}" != aa)SAIR", &nonempty},
      {R"SAIR(test -n "${X//a/}${X//aa/}")SAIR", &nonempty},
      {R"SAIR(test -n "${X//ab/}${X//abab/}")SAIR", &nonempty},
      {R"SAIR(test -n "${X#aa}${X//a/}")SAIR", &nonempty},
      {R"SAIR(test -n "${X#a}${Y-b}")SAIR", &nonempty},
      {R"SAIR(test "a${X-}" = "${X-}a")SAIR", nullptr},
      {R"SAIR(test "${#X}${#X}" != 00)SAIR", &present},
      {R"SAIR(test "${X:1:1}${X:1:1}" != "éé")SAIR", &present},
      {"test " + long_repeat + " != " + long_value + long_value, nullptr},
      {"test \"${X-}${X-}${X-}\" != \"${X-}" + std::string(134, 'a') + "\"",
       nullptr},
      {R"SAIR(test -n "${X//a/}${X//b/}")SAIR", nullptr},
  };
  for (const auto &f : negative) {
    auto source = predicate(f.p);
    if (parse(source, f.fact) != SHELL_DEP_EUNMODELED || graph.node_count ||
        graph.sair_operation_count)
      return fail("ambiguous contribution domain", source);
  }
  auto y = nonempty;
  y.name = "Y";
  shell_dep_entry_scalar_t pair[] = {nonempty, y};
  auto separate = predicate(R"SAIR(test -n "${X#a}${Y#b}")SAIR");
  if (parse(separate, pair, 2) != SHELL_DEP_EUNMODELED || graph.node_count ||
      graph.sair_operation_count)
    return fail("different scalar empty preimages", separate);
  /* Exact absent/empty values are still evaluated separately, not equated
   * through the nonempty-only mixed identity template. */
  auto exact_source = predicate(R"SAIR(test "${X-a}:${X-b}" = a:b)SAIR");
  for (const char *v : {static_cast<const char *>(nullptr), "", "a", "a:b"}) {
    shell_dep_entry_scalar_t exact = {"X",
                                      v,
                                      1,
                                      v ? static_cast<uint32_t>(strlen(v)) : 0u,
                                      SHELL_DEP_SCALAR_EXACT,
                                      0,
                                      {}};
    if (parse(exact_source, &exact) != SHELL_DEP_OK ||
        !path(graph, v ? "no" : "yes"))
      return fail("mixed identity exact categories", exact_source);
  }
  shell_dep_entry_analysis_t analysis;
  if (shell_dep_graph_parse_abstract_entry_or_source(
          exact_source.data(), exact_source.size(), "/workspace", &limits,
          nullptr, 0, &graph, &analysis) != SHELL_DEP_OK ||
      analysis != SHELL_DEP_ENTRY_SOURCE_ONLY || graph.sair_operation_count ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("mixed identity source fallback", exact_source);

  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t caps[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(4096, caps[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  struct partition_fixture {
    std::string source, value;
    const char *absent, *empty;
  };
  const partition_fixture partitions[] = {
      {predicate(R"SAIR(test "${X-a}:${X-b}" = a:b)SAIR"), "", "yes", "no"},
      {predicate(R"SAIR(test "${X-a}${X:-b}" = aa)SAIR"), "a", "no", "no"},
      {predicate(R"SAIR(test "${X-a}${X:-b}" = "a${X-}")SAIR"), "a", "no",
       "no"},
      {guarded(R"SAIR(test -z "${X#a}${X%a}")SAIR"), "a", "absent", "yes"},
      {guarded(R"SAIR(test -z "${X#a}${X%b}")SAIR"), "", "absent", "yes"},
      {guarded(R"SAIR(test -z "${X//a/}${X#aa}")SAIR"), "aa", "absent", "yes"},
      {guarded(R"SAIR(test -z "${X//a/}${X//b/}")SAIR"), "", "absent", "yes"},
      {R"SAIR(if test -v X; then case "${X#a}${X%a}" in '') cat p/yes ;; *) cat p/no ;; esac; else cat p/absent; fi)SAIR",
       "a", "absent", "yes"},
  };
  for (const auto &f : partitions) {
    size_t count = 0;
    bool fixed = !f.value.empty();
    if (shell_dep_graph_parse_abstract_entry_auto_partition(
            f.source.data(), f.source.size(), "/workspace", caps, nullptr, 0,
            "X", 1, cases.data(), &count) != SHELL_DEP_OK ||
        count != (fixed ? 4u : 3u) || !path(cases[0].graph, f.absent) ||
        !path(cases[1].graph, f.empty) || !path(cases[count - 1].graph, "no"))
      return fail("mixed contribution partition", f.source);
    auto &residual = cases[count - 1].facts[0];
    if (fixed) {
      const auto &fact = cases[2].facts[0];
      if (fact.kind != SHELL_DEP_SCALAR_EXACT || !fact.value ||
          std::string(fact.value, fact.value_len) != f.value ||
          residual.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES ||
          std::string(residual.value, residual.value_len) != f.value ||
          !path(cases[2].graph, "yes"))
        return fail("mixed contribution partition literal", f.source);
      auto saved = residual;
      residual = nonempty;
      if (shell_dep_graph_validate(&cases[count - 1].graph).valid)
        return fail("mixed contribution residual weakened", f.source);
      residual = saved;
    } else if (residual.kind != SHELL_DEP_SCALAR_NONEMPTY)
      return fail("unexpected finite hint for disjoint empty languages",
                  f.source);
  }
  /* Commuting generators have an infinite shared empty-input language;
   * the automatic finite-literal partition cannot claim to cover it. */
  auto infinite = guarded(R"SAIR(test -z "${X//a/}${X//aa/}")SAIR");
  size_t count = 0;
  if (shell_dep_graph_parse_abstract_entry_auto_partition(
          infinite.data(), infinite.size(), "/workspace", caps, nullptr, 0, "X",
          1, cases.data(), &count) != SHELL_DEP_EUNMODELED ||
      count)
    return fail("infinite shared empty-input language", infinite);
  for (const auto &item : cases)
    if (item.graph.node_count || item.graph.sair_operation_count)
      return fail("partial mixed contribution partition", infinite);
  return true;
}

/* Infinite decimal domains are not finite category witnesses. The
 * magnitude and grammar proofs must survive exact graph validation. */
bool abstract_integer_and_data_domains(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(4096, limits))
    return false;
  shell_dep_entry_scalar_t present = {
      "X", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  shell_dep_entry_scalar_t nonempty = {
      "X", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
  shell_dep_entry_scalar_t exact_utf8 = {
      "X", "\xc3\xa9", 1, 2, SHELL_DEP_SCALAR_EXACT, 0, {}};
  shell_dep_entry_scalar_t exact_bad = {
      "X", "\xc3", 1, 1, SHELL_DEP_SCALAR_EXACT, 0, {}};
  shell_dep_entry_scalar_t pair[] = {nonempty, present};
  pair[1].name = "Y";
  shell_dep_entry_scalar_t exact_pair[] = {
      exact_utf8, {"Y", "abc", 1, 3, SHELL_DEP_SCALAR_EXACT, 0, {}}};
  shell_dep_graph_t graph{};
  auto predicate = [](const std::string &p) {
    return "if " + p + "; then cat p/yes; else cat p/no; fi";
  };
  auto path = [](const shell_dep_graph_t &g, const char *branch) {
    std::vector<std::string> paths;
    return shell_dep_graph_validate(&g).valid && predicate_paths(g, paths) &&
           paths ==
               std::vector<std::string>{std::string("/workspace/p/") + branch};
  };
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *facts, size_t count) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, facts, count,
        &graph);
  };
  struct fixture {
    std::string predicate;
    const shell_dep_entry_scalar_t *facts;
    size_t count;
    const char *branch;
  };
  const fixture positive[] = {
      {R"SAIR(test "${#X}" -ge 0)SAIR", &present, 1, "yes"},
      {R"SAIR(test "${#X}" -gt 0)SAIR", &nonempty, 1, "yes"},
      {R"SAIR(test "${#X}" -ne -1)SAIR", &present, 1, "yes"},
      {R"SAIR(test "-${#X}" -lt 0)SAIR", &nonempty, 1, "yes"},
      {R"SAIR(test "+00${#X}" -eq "${#X}")SAIR", &present, 1, "yes"},
      {R"SAIR(test "  -00${#X} " -le 0)SAIR", &present, 1, "yes"},
      {R"SAIR(test "${#X}" -eq "${#X}")SAIR", &present, 1, "yes"},
      {R"SAIR(test "${#X}" -gt "-${#Y}")SAIR", pair, 2, "yes"},
      {R"SAIR(test "${#X}" -gt "-1${Y:+0}")SAIR", &present, 1, "yes"},
      {R"SAIR(test ! "${#X}" -lt 0)SAIR", &present, 1, "yes"},
      {R"SAIR(test \( "${#X}" -ge 0 \))SAIR", &present, 1, "yes"},
      {R"SAIR([ \( "${#X}" -ge 0 \) ])SAIR", &present, 1, "yes"},
      {R"SAIR(test "${#X}" -ge 0 -a "-${#X}" -le 0)SAIR", &present, 1, "yes"},
      {R"SAIR(test "${#X}" -eq 0 -o "${#X}" -gt 0)SAIR", &present, 1, "yes"},
      {R"SAIR(test -n "p/${X-}" -a -n "q/${X-}")SAIR", nullptr, 0, "yes"},
      {R"SAIR(test \( "p/${X-}" != q \))SAIR", nullptr, 0, "yes"},
      {R"SAIR(test "${X-}abcd" != a -a "${X-}abcd" != b)SAIR", nullptr, 0,
       "yes"},
      /* Three copies cannot equal any nonempty test operator spelling. */
      {R"SAIR(test "${X-}${X-}${X-}" != z -a yes)SAIR", nullptr, 0, "yes"},
      {"test \"${#X}\" != " + std::to_string(INTMAX_MAX) + "0", &present, 1,
       "yes"},
      {R"SAIR(test "${#X}" -le 2)SAIR", &exact_utf8, 1, "yes"},
      {R"SAIR(test "${#X}" -eq 3)SAIR", &exact_utf8, 1, "no"},
      {R"SAIR(test "${#X}" != 3)SAIR", &exact_utf8, 1, "yes"},
      {R"SAIR(test "${#X}${#X}" != 33)SAIR", &exact_utf8, 1, "yes"},
      {R"SAIR(test "${#X}" -lt "${#Y}")SAIR", exact_pair, 2, "yes"},
      {R"SAIR(test "${#X}" -eq 1)SAIR", &exact_bad, 1, "yes"},
  };
  for (const auto &f : positive) {
    auto source = predicate(f.predicate);
    if (parse(source, f.facts, f.count) != SHELL_DEP_OK ||
        !path(graph, f.branch))
      return fail("abstract integer or data domain", source);
    bool abstract_value = false;
    for (size_t i = 0; i < graph.sair_operation_count; ++i) {
      const auto &op = graph.sair_operations[i];
      if (op.kind == SHELL_SAIR_VALUE_COMPOSITION &&
          (op.value_kind == SHELL_SAIR_VALUE_PRESENT ||
           op.value_kind == SHELL_SAIR_VALUE_NONEMPTY)) {
        if (op.value || op.value_len)
          return fail("abstract numeric bytes fabricated", source);
        abstract_value = true;
      }
    }
    /* A single malformed byte now has an exact length in both locale
     * families. Do not require the weaker abstract result for that case. */
    if (abstract_value == (f.facts == &exact_bad))
      return fail("incorrect length precision", source);
  }
  /* A known byte count does not choose between C and UTF-8 character counts. */
  const fixture negative[] = {
      {R"SAIR(test "${#X}" -eq 1)SAIR", &exact_utf8, 1, ""},
      {R"SAIR(test "${#X}" -eq 0)SAIR", &present, 1, ""},
      {R"SAIR(test "${#X}" -ge 0)SAIR", nullptr, 0, ""},
      {R"SAIR(test "${#X}" -gt invalid)SAIR", &present, 1, ""},
      {R"SAIR(test "1${#X}" -gt 0)SAIR", &nonempty, 1, ""},
      {R"SAIR(test "${#X}0" -gt 0)SAIR", &nonempty, 1, ""},
      {R"SAIR(test "${#X}${#X}" -gt 0)SAIR", &nonempty, 1, ""},
      {R"SAIR(test "${#X}" -gt "${#Y}")SAIR", pair, 2, ""},
      {R"SAIR(test -n "${X-}" -a -n p)SAIR", nullptr, 0, ""},
      /* Two equal copies can be ==, changing the counted grammar. */
      {R"SAIR(test "${X-}${X-}" != z -a yes)SAIR", nullptr, 0, ""},
      {R"SAIR(test -v "p${X-}" -o yes)SAIR", nullptr, 0, ""},
  };
  for (const auto &f : negative) {
    auto source = predicate(f.predicate);
    if (parse(source, f.facts, f.count) != SHELL_DEP_EUNMODELED ||
        graph.node_count || graph.sair_operation_count)
      return fail("ambiguous numeric or operator domain", source);
  }
  const std::string case_source =
      R"SAIR(case "${#X}" in 3) cat p/no ;; *) cat p/yes ;; esac)SAIR";
  if (parse(case_source, &exact_utf8, 1) != SHELL_DEP_OK || !path(graph, "yes"))
    return fail("known byte bound case", case_source);
  const std::string loop =
      R"SAIR(while test "${#X}" -gt 0; do for X in ''; do :; done; done; cat p/yes)SAIR";
  if (parse(loop, &nonempty, 1) != SHELL_DEP_OK || !path(graph, "yes"))
    return fail("numeric length loop termination", loop);
  unsigned guards = 0;
  for (size_t i = 0; i < graph.sair_operation_count; ++i)
    if (graph.sair_operations[i].kind == SHELL_SAIR_PREDICATE_EVALUATION)
      ++guards;
  if (guards != 2)
    return fail("numeric length repeated guard count", loop);

  /* These facts are application assumptions, not inferred bytes. Revalidate
   * external graphs after weakening the necessary retained assumption. */
  auto source = predicate(R"SAIR(test "${#X}" -gt 0)SAIR");
  auto fact = nonempty;
  if (parse(source, &fact, 1) != SHELL_DEP_OK || !path(graph, "yes"))
    return fail("numeric mutation fixture", source);
  fact = present;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("numeric weakened presence", source);
  source = predicate(R"SAIR(test "${#X}" -le 2)SAIR");
  fact = exact_utf8;
  if (parse(source, &fact, 1) != SHELL_DEP_OK || !path(graph, "yes"))
    return fail("length upper bound mutation fixture", source);
  fact.value = "\xc3\xa9\xc3\xa9\xc3\xa9";
  fact.value_len = 6;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("changed exact length bound", source);

  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t caps[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(4096, caps[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  const std::string partition = "if test -v X; then " +
                                predicate(R"SAIR(test "${#X}" -eq 0)SAIR") +
                                "; else cat p/absent; fi";
  size_t count = 0;
  if (shell_dep_graph_parse_abstract_entry_auto_partition(
          partition.data(), partition.size(), "/workspace", caps, nullptr, 0,
          "X", 1, cases.data(), &count) != SHELL_DEP_OK ||
      count != 3 || !path(cases[0].graph, "absent") ||
      !path(cases[1].graph, "yes") || !path(cases[2].graph, "no") ||
      cases[0].facts[0].kind != SHELL_DEP_SCALAR_EXACT ||
      cases[0].facts[0].value ||
      cases[1].facts[0].kind != SHELL_DEP_SCALAR_EXACT ||
      !cases[1].facts[0].value || cases[1].facts[0].value_len ||
      cases[2].facts[0].kind != SHELL_DEP_SCALAR_NONEMPTY)
    return fail("numeric length exhaustive entry partition", partition);
  source = predicate(R"SAIR(test "${#X}" -eq 0)SAIR");
  shell_dep_entry_analysis_t analysis;
  if (shell_dep_graph_parse_abstract_entry_or_source(
          source.data(), source.size(), "/workspace", &limits, &present, 1,
          &graph, &analysis) != SHELL_DEP_OK ||
      analysis != SHELL_DEP_ENTRY_SOURCE_ONLY || graph.sair_operation_count ||
      graph.entry_scalar_count || !shell_dep_graph_validate(&graph).valid)
    return fail("numeric ambiguous source fallback", source);
  return true;
}

bool relational_length_orders(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_entry_scalar_t present[] = {
      {"X", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}},
      {"Y", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}},
      {"Z", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}}};
  shell_dep_entry_scalar_t nonempty[] = {present[0], present[1], present[2]};
  for (auto &fact : nonempty)
    fact.kind = SHELL_DEP_SCALAR_NONEMPTY;
  shell_dep_entry_scalar_t utf8 = {
      "X", "\xc3\xa9", 1, 2, SHELL_DEP_SCALAR_EXACT, 0, {}};
  shell_dep_entry_scalar_t mixed = {
      "X", "a\xc3\xa9z", 1, 4, SHELL_DEP_SCALAR_EXACT, 0, {}};
  shell_dep_entry_scalar_t malformed = {"X",
                                        "\xc3"
                                        "a"
                                        "\x80"
                                        "b",
                                        1,
                                        4,
                                        SHELL_DEP_SCALAR_EXACT,
                                        0,
                                        {}};
  shell_dep_graph_t graph{};
  auto script = [](const std::string &guard) {
    return "if " + guard + "; then cat p/yes; else cat p/no; fi";
  };
  auto path = [](const shell_dep_graph_t &g, const char *branch) {
    std::vector<std::string> paths;
    return shell_dep_graph_validate(&g).valid && predicate_paths(g, paths) &&
           paths ==
               std::vector<std::string>{std::string("/workspace/p/") + branch};
  };
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *facts, size_t count) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, facts, count,
        &graph);
  };
  struct fixture {
    const char *guard;
    const shell_dep_entry_scalar_t *facts;
    size_t count;
    const char *branch;
    bool check_presence_read = false;
  };
  const fixture positive[] = {
      {R"SAIR(test "${#X}" -le 3 -o "${#X}" -gt 3)SAIR", present, 1, "yes"},
      {R"SAIR(test "${#X}" -ge 5 -a "${#X}" -lt 5)SAIR", present, 1, "no"},
      {R"SAIR(test "${#X}" -lt 3 -o "${#X}" -eq 3 -o "${#X}" -gt 3)SAIR",
       present, 1, "yes"},
      {R"SAIR(test "+00${#X}" -ge 4 -o "-${#X}" -gt -4)SAIR", present, 1,
       "yes"},
      {R"SAIR(test "${#X}" -lt "${#Y}" -o "${#X}" -ge "${#Y}")SAIR", present, 2,
       "yes"},
      {R"SAIR(test "${#X}" -lt "${#Y}" -a "${#Y}" -lt "${#Z}" -a "${#Z}" -le "${#X}")SAIR",
       nonempty, 3, "no"},
      {R"SAIR(test "${#X}" -ne "${#Y}" -o "${#Y}" -ne "${#Z}" -o "${#X}" -eq "${#Z}")SAIR",
       present, 3, "yes"},
      {R"SAIR(test "-${#X}" -le "-${#Y}" -o "${#X}" -lt "${#Y}")SAIR", present,
       2, "yes"},
      {R"SAIR(test "${#X}" -gt "1${Y:+0}" -o "${#X}" -le "1${Y:+0}")SAIR",
       present, 1, "yes"},
      {R"SAIR(test "${#X}" = 3 -o "${#X}" -ne 3)SAIR", present, 1, "yes"},
      {R"SAIR(test "length:${#X}" != length:3 -o "${#X}" -eq 3)SAIR", present,
       1, "yes"},
      {R"SAIR(test "len:${#X}" != "len:${#Y}" -o "${#X}" -eq "${#Y}")SAIR",
       present, 2, "yes"},
      {R"SAIR(test "0${#X}" = 03 -o "${#X}" -ne 3)SAIR", present, 1, "yes"},
      {R"SAIR(test "${#X}" -lt 2 -o "${#X}" -eq 2)SAIR", &utf8, 1, "yes"},
      {R"SAIR(test "${#X}" = 3 -o "${#X}" -ge 4 -o "${#X}" -lt 3)SAIR", present,
       1, "yes"},
      {R"SAIR(test "${#X}" -ge 3)SAIR", &mixed, 1, "yes"},
      {R"SAIR(test "${#X}" != 2)SAIR", &mixed, 1, "yes"},
      {R"SAIR(test "${#X}${#X}" != 22)SAIR", &mixed, 1, "yes"},
      {R"SAIR(test "${#X}" -eq 4)SAIR", &malformed, 1, "yes"},
      {R"SAIR(test -v Z -o "${#X}" -lt "${#Y}" -o "${#X}" -ge "${#Y}")SAIR",
       present, 2, "yes", true},
  };
  for (const auto &f : positive) {
    const auto source = script(f.guard);
    if (parse(source, f.facts, f.count) != SHELL_DEP_OK ||
        !path(graph, f.branch))
      return fail("relational length order", source);
    bool abstract_value = false;
    for (uint32_t i = 0; i < graph.sair_operation_count; ++i) {
      const auto &op = graph.sair_operations[i];
      if (op.kind == SHELL_SAIR_VALUE_COMPOSITION &&
          (op.value_kind == SHELL_SAIR_VALUE_PRESENT ||
           op.value_kind == SHELL_SAIR_VALUE_NONEMPTY)) {
        if (op.value || op.value_len)
          return fail("length order fabricated bytes", source);
        abstract_value = true;
      }
    }
    /* Isolated non-ASCII bytes cannot reduce the character count. */
    if (abstract_value == (f.facts == &malformed))
      return fail("incorrect length-order precision", source);
    unsigned zreads = 0;
    for (uint32_t e = 0; e < graph.edge_count; ++e) {
      const auto &edge = graph.edges[e];
      if (edge.type >= SHELL_EDGE_FILE_TEST &&
          edge.type <= SHELL_EDGE_FILE_RIGHT)
        return fail("pure length grammar introduced a file test", source);
      if (f.check_presence_read && edge.type == SHELL_EDGE_ENV &&
          edge.flags == SHELL_DEP_EDGE_FLAG_ENV_READ) {
        const auto &doc = graph.nodes[edge.from].doc;
        if (doc.kind == SHELL_DOC_ENVVAR && doc.name_len == 1 &&
            doc.name[0] == 'Z')
          ++zreads;
      }
    }
    if (f.check_presence_read && zreads != 1)
      return fail("pure grammar lost literal presence read", source);
  }
  const fixture negative[] = {
      {R"SAIR(test "${#X}" -gt 3 -a "${#X}" -le 4)SAIR", present, 1, ""},
      {R"SAIR(test "${#X}" -lt "${#Y}" -o "${#X}" -gt "${#Y}")SAIR", present, 2,
       ""},
      {R"SAIR(test "${#X}" -ge 3 -o "${#X}" -lt bad)SAIR", present, 1, ""},
      {R"SAIR(test "${#X}" -gt "${Y:+0}" -o "${#X}" -le "${Y:+0}")SAIR",
       present, 1, ""},
      {R"SAIR(test "${#X}" -lt 3 -o "${#X}" -gt 3)SAIR", present, 1, ""},
      {R"SAIR(test "${#X}" = "${#Y}" -o "${#X}" -gt "${#Y}")SAIR", present, 2,
       ""},
      {R"SAIR(test "${#X}" = 03 -o "${#X}" -ne 3)SAIR", present, 1, ""},
      {R"SAIR(test "${#X}" -eq 3)SAIR", &mixed, 1, ""},
      // Above the optional cell/rank visit bound, retain uncertainty.
      {R"SAIR(test "${#X}" -lt 2 -o "${#X}" -ge 2 -o "${#Y}" -eq 4 -o "${#Z}" -eq 6)SAIR",
       nonempty, 3, ""},
      {R"SAIR(test "${#X}" -lt 3 -o "${#X}" -ge 3)SAIR", nullptr, 0, ""},
  };
  for (const auto &f : negative) {
    const auto source = script(f.guard);
    if (parse(source, f.facts, f.count) != SHELL_DEP_EUNMODELED ||
        graph.node_count || graph.edge_count || graph.sair_operation_count)
      return fail("uncertain or invalid length order", source);
  }
  const std::string case_source =
      R"SAIR(case "${#X}" in 2) cat p/no ;; *) cat p/yes ;; esac)SAIR";
  if (parse(case_source, &mixed, 1) != SHELL_DEP_OK || !path(graph, "yes"))
    return fail("exact input lower character bound in case", case_source);
  const std::string loop =
      R"SAIR(while test "${#X}" -gt 0 -a \( "${#X}" -lt 3 -o "${#X}" -ge 3 \); do for X in ''; do :; done; done; cat p/yes)SAIR";
  if (parse(loop, nonempty, 1) != SHELL_DEP_OK || !path(graph, "yes"))
    return fail("relational length loop", loop);
  unsigned guards = 0;
  for (uint32_t i = 0; i < graph.sair_operation_count; ++i)
    guards += graph.sair_operations[i].kind == SHELL_SAIR_PREDICATE_EVALUATION;
  if (guards != 2)
    return fail("relational length loop guard visits", loop);
  auto fact = mixed;
  auto source = script(R"SAIR(test "${#X}" -ge 3)SAIR");
  if (parse(source, &fact, 1) != SHELL_DEP_OK || !path(graph, "yes"))
    return fail("length lower bound mutation fixture", source);
  fact = utf8;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("changed exact lower bound", source);
  source = script(R"SAIR(test "${#X}" -lt 2 -o "${#X}" -eq 2)SAIR");
  fact = utf8;
  if (parse(source, &fact, 1) != SHELL_DEP_OK || !path(graph, "yes"))
    return fail("length order mutation fixture", source);
  fact = present[0];
  if (shell_dep_graph_validate(&graph).valid)
    return fail("weakened length order bound", source);
  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t caps[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(4096, caps[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  const std::string partition =
      "if test -v X; then " +
      script(R"SAIR(test "${#X}" -le 3 -o "${#X}" -gt 3)SAIR") +
      "; else cat p/absent; fi";
  size_t count = 0;
  if (shell_dep_graph_parse_abstract_entry_auto_partition(
          partition.data(), partition.size(), "/workspace", caps, nullptr, 0,
          "X", 1, cases.data(), &count) != SHELL_DEP_OK ||
      count != 3 || !path(cases[0].graph, "absent") ||
      !path(cases[1].graph, "yes") || !path(cases[2].graph, "yes"))
    return fail("relational length exhaustive entry partition", partition);
  source = script(R"SAIR(test "${#X}" -lt 3 -o "${#X}" -gt 3)SAIR");
  shell_dep_entry_analysis_t analysis;
  if (shell_dep_graph_parse_abstract_entry_or_source(
          source.data(), source.size(), "/workspace", &limits, present, 1,
          &graph, &analysis) != SHELL_DEP_OK ||
      analysis != SHELL_DEP_ENTRY_SOURCE_ONLY || graph.sair_operation_count ||
      graph.entry_scalar_count || !shell_dep_graph_validate(&graph).valid)
    return fail("relational length ambiguous source fallback", source);
  return true;
}

/* Exact ENV bytes do not necessarily establish character boundaries. Use
 * only locale-invariant trims, replacements and anchored slices, and verify
 * the actual retained assignment and composition (not just branch truth). */
bool locale_independent_entry_transforms(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_graph_t graph{};
  shell_dep_entry_scalar_t fact = {"X", nullptr, 1, 0, SHELL_DEP_SCALAR_EXACT,
                                   0,   {}};
  auto parse = [&](const std::string &source, const std::string &input) {
    fact.value = input.data();
    fact.value_len = static_cast<uint32_t>(input.size());
    return shell_dep_graph_parse_with_entry_scalars(
        source.data(), source.size(), "/workspace", &limits, &fact, 1, &graph);
  };
  struct fixture {
    std::string input, expansion, expected;
  };
  const fixture positive[] = {
      // Strict UTF-8 and byte matching agree on the removal boundary.
      // Neither interpretation is used as an arbitrary input witness.
      {"éa", "${X#*?a}", ""},
      {"aé", "${X%a?*}", ""},
      {"éaé", "${X#*?a}", "é"},
      {"éaé", "${X%a?*}", "é"},
      {"éaé", "${X##*?a?*}", ""},
      {"éa", "${X#?*a}", ""},
      {"éaé", "${X#*?b}", "éaé"},
      {"éaé", "${X%a?b*}", "éaé"},
      {"éaé", "${X#*[!a]a}", "é"},
      {"éabz", "${X##?*a?}", "z"},
      {"éé", "${X##??*}", ""},
      {"éé", "${X: -2:-2}", ""},
      // Both character interpretations yield the same bytes at distinct
      // offsets, even though no invariant character boundary is known.
      {"éaaaa", "${X:3:1}", "a"},
      {"éaaaa", "${X:4:1}", "a"},
      {"aaaaé", "${X: -4:1}", "a"},
      {"aaaaé", "${X: -3:1}", "a"},
      {"aaaaé", "${X: -4:-2}", "aa"},
      {"éaa", "${X:2:1}", "a"},
      {"aéz", "${X#a}", "éz"},
      {"aéz", "${X%z}", "aé"},
      {"aéz", "${X##a*}", ""},
      {"aéz", "${X%%*z}", ""},
      {"aéabéz", "${X##a*b*}", ""},
      {"aéabéz", "${X#[ab]*b}", "éz"},
      {"aéabéz", "${X%[ab]*z}", "aéa"},
      {"aéaz", "${X/a/b}", "béaz"},
      {"aéaz", "${X//a/b}", "bébz"},
      {"aéaz", "${X/#a/b}", "béaz"},
      {"aéaz", "${X/%z/b}", "aéab"},
      {"\xc3"
       "a"
       "\xa9",
       "${X/a/}", "é"},
      {"aéz", "${X:0}", "aéz"},
      {"aéz", "${X:0:1}", "a"},
      {"aéz", "${X:1}", "éz"},
      {"aéz", "${X: -1}", "z"},
      {"aéz", "${X:0:-1}", "aé"},
      {"aéz", "${X:1:-1}", "é"},
      {"aéz", "${X:1:100}", "éz"},
      {"aéz", "${X:100}", ""},
      {"aéz", "${X:4}", ""},
      {"aéz", "${X: -100:-1}", ""},
      {"aéz", "${X: -1:-1}", ""},
      {"é", "${X:0:2}", "é"},
      {"\xc3"
       "a"
       "\x80"
       "b",
       "${#X}", "4"},
      {"\xc3"
       "a"
       "\x80"
       "b",
       "${X:1:2}",
       "a"
       "\x80"},
      {"\xc3", "${#X}", "1"},
      {"é" + std::string(64, 'a'), "${X//a/b}", "é" + std::string(64, 'b')},
      {"aéz", "${X#?}", "éz"},
      {"aéz", "${X#?*}", "éz"},
      {"aéz", "${X%*?}", "aé"},
      {"aéz", "${X#[!z]**}", "éz"},
      {"aéz", "${X%**[!a]}", "aé"},
      {"abé", "${X#a?*}", "é"},
      {"aéz", "${X%?}", "aé"},
      {"aéz", "${X#[!b]}", "éz"},
      {"aéz", "${X%%[!z]}", "aéz"},
      {"abé", "${X##a?}", "é"},
      {"éab", "${X%%?b}", "é"},
      {"é", "${X#???}", "é"},
      {"\xff", "${X#?}", ""},
      {"\xc3"
       "a"
       "\x80",
       "${X%[!b]}",
       "\xc3"
       "a"},
      // Sensitive patterns with locale-invariant matches or boundaries.
      {"aéz", "${X##?*}", ""},
      {"aéz", "${X%%*?}", ""},
      {"aéz", "${X##??*?}", ""},
      {"aéz", "${X%%?*??}", ""},
      {"é", "${X##???*}", "é"},
      {"é", "${X%%*???}", "é"},
      {"aéz", "${X#b?}", "aéz"},
      {"aéz", "${X%?b}", "aéz"},
      {"abéz", "${X#*?b}", "éz"},
      {"aébc", "${X%b?*}", "aé"},
      {"abéz", "${X##a?*z}", ""},
      {"aébc", "${X%%a*[!a]c}", ""},
      {"aéz", "${X##a?*z}", ""},
      {"aéz", "${X%%a*?z}", ""},
  };
  for (const auto &f : positive) {
    const std::string word = "\"" + f.expansion + "\"";
    const std::string source = "for Z in " + word + "; do :; done";
    if (parse(source, f.input) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid ||
        graph.status & (SHELL_DEP_STATUS_ABSTRACT_ARGV |
                        SHELL_DEP_STATUS_SAIR_ABSTRACT_VALUE) ||
        graph.scalar_assignment_count != 1)
      return fail("locale-independent exact header", source);
    const auto &assignment = graph.scalar_assignments[0];
    if (!assignment.value ||
        std::string(assignment.value, assignment.value_len) != f.expected)
      return fail("locale-independent exact assignment bytes", source);
    unsigned compositions = 0;
    for (uint32_t j = 0; j < graph.sair_operation_count; ++j) {
      const auto &op = graph.sair_operations[j];
      if (op.kind == SHELL_SAIR_VALUE_COMPOSITION &&
          source.compare(op.source_offset, op.source_length, word) == 0) {
        if (op.value_kind != SHELL_SAIR_VALUE_EXACT || !op.value ||
            std::string(op.value, op.value_len) != f.expected)
          return fail("locale-independent exact journal bytes", source);
        ++compositions;
      }
    }
    if (compositions != 1)
      return fail("locale-independent composition occurrence", source);
  }
  const fixture negative[] = {
      {"éa", "${X##?a}", ""},
      {"aé", "${X%%a?}", ""},
      {"\xc0\xaf", "${X#*?}", ""},
      {"\xed\xa0\x80", "${X#*?}", ""},
      {"\xf4\x90\x80\x80", "${X#*?}", ""},
      {"aéz", "${X:1:1}", ""},
      {"aéz", "${X: -2}", ""},
      {"aéz", "${X: -4}", ""},
      {"aéz", "${X:2:-2}", ""},
      {"aéz", "${X:3:-1}", ""},
      {"é", "${X:1:-1}", ""},
      {"é", "${#X}", ""},
      {"é", "${X#?}", ""},
      {"é", "${X#?*}", ""},
      {"aéz", "${X#??*}", ""},
      {"é", "${X%[!a]}", ""},
      {"é" + std::string(65, 'a'), "${X//a/b}", ""},
      {"aéz", "${X#??}", ""},
      {"aéz", "${X%??}", ""},
      {"é", "${X##??*}", ""},
      {"aéz", "${X##a??*z}", ""},
      {"aéz", "${X#*??}", ""},
  };
  for (const auto &f : negative) {
    const std::string source = "for Z in \"" + f.expansion + "\"; do :; done";
    if (parse(source, f.input) == SHELL_DEP_OK || graph.node_count ||
        graph.edge_count || graph.sair_operation_count ||
        graph.scalar_assignment_count)
      return fail("ambiguous or oversized locale-dependent header", source);
  }
  // Individual alternatives may depend on the locale, while the first
  // selected arm is invariant. Compare the whole dispatch, not a union
  // of individual possible matches across inconsistent interpretations.
  struct case_fixture {
    const char *input, *pattern, *branch;
  };
  const case_fixture case_positive[] = {
      {"é", "?|??", "yes"},    {"éé", "??|????", "yes"},
      {"éa", "?a|??a", "yes"}, {"éa", "a?|a??", "no"},
      {"éé", "???", "no"},     {"éaé", "*?a?*", "yes"},
      {"éaé", "*?b?*", "no"},  {"é", "[!a]|[!a][!a]", "yes"},
  };
  for (const auto &f : case_positive) {
    const std::string source = "case \"$X\" in " + std::string(f.pattern) +
                               ") cat p/yes;; *) cat p/no;; esac";
    std::vector<std::string> paths;
    const std::string input = f.input;
    if (parse(source, input) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid ||
        !predicate_paths(graph, paths) ||
        paths !=
            std::vector<std::string>{std::string("/workspace/p/") + f.branch})
      return fail("byte/UTF-8 case dispatch agreement", source);
  }
  const std::string split_case =
      R"SAIR(case "$X" in ?) cat p/yes;; ??) cat p/no;; esac)SAIR";
  const std::string one = "é", two = "éé", malformed = "\xc0\xaf";
  if (parse(split_case, one) == SHELL_DEP_OK || graph.sair_operation_count)
    return fail("locale-dependent first case arm", split_case);
  const std::string union_case =
      R"SAIR(case "$X" in ?|??) cat p/yes;; *) cat p/no;; esac)SAIR";
  if (parse(union_case, malformed) == SHELL_DEP_OK ||
      graph.sair_operation_count)
    return fail("malformed UTF-8 cannot use strict matching", union_case);
  if (parse(union_case, one) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("locale-invariant arm union", union_case);
  fact.value = two.data();
  fact.value_len = static_cast<uint32_t>(two.size());
  if (shell_dep_graph_validate(&graph).valid)
    return fail("locale-invariant arm union lost input proof", union_case);
  // Valid UTF-8 counts each codepoint, not one character per high-byte run.
  const std::string length_guard =
      R"SAIR(if test "${#X}" -ge 2; then cat p/yes; else cat p/no; fi)SAIR";
  fact.value = two.data();
  fact.value_len = static_cast<uint32_t>(two.size());
  std::vector<std::string> length_paths;
  if (shell_dep_graph_parse_with_abstract_predicates(
          length_guard.data(), length_guard.size(), "/workspace", &limits,
          &fact, 1, &graph) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid ||
      !predicate_paths(graph, length_paths) ||
      length_paths != std::vector<std::string>{"/workspace/p/yes"})
    return fail("strict UTF-8 length lower bound", length_guard);
  fact.value = one.data();
  fact.value_len = static_cast<uint32_t>(one.size());
  if (shell_dep_graph_validate(&graph).valid)
    return fail("strict UTF-8 length assumption weakened", length_guard);
  // The result is exact for every *present* scalar, even when its bytes
  // are unknown. Presence is still necessary under the nounset contract.
  for (const char *expansion :
       {"${X##?*}", "${X%%*?}", "${X##*?*}", "${X%%?**}"}) {
    const std::string script =
        "for Z in \"" + std::string(expansion) + "\"; do :; done";
    fact = {"X", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
    if (shell_dep_graph_parse_with_abstract_predicates(
            script.data(), script.size(), "/workspace", &limits, &fact, 1,
            &graph) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid ||
        graph.scalar_assignment_count != 1 ||
        graph.scalar_assignments[0].value_len ||
        (graph.status & SHELL_DEP_STATUS_ABSTRACT_ARGV))
      return fail("universal longest wildcard trim", script);
    fact.kind = SHELL_DEP_SCALAR_NULLISH;
    if (shell_dep_graph_validate(&graph).valid)
      return fail("universal trim lost presence requirement", script);
    if (shell_dep_graph_parse_with_abstract_predicates(
            script.data(), script.size(), "/workspace", &limits, nullptr, 0,
            &graph) == SHELL_DEP_OK ||
        graph.sair_operation_count)
      return fail("universal trim assumed unknown presence", script);
  }
  fact.kind = SHELL_DEP_SCALAR_EXACT;
  const std::string value = "aéz", changed = "béz";
  const std::string source =
      R"SAIR(for Z in "${X#a}"; do cat "p/$Z"; done)SAIR";
  std::vector<std::string> paths;
  if (parse(source, value) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid ||
      !predicate_paths(graph, paths) ||
      paths != std::vector<std::string>{"/workspace/p/éz"})
    return fail("locale-independent dependency identity", source);
  /* An external graph's formerly exact composition is not valid under a
   * different exact assumption, even when the new value has the same size. */
  fact.value = changed.data();
  if (shell_dep_graph_validate(&graph).valid)
    return fail("locale-independent composition provenance", source);
  const std::string mixed =
      R"SAIR(if test "${X%z}${Y-}" != z; then cat p/yes; else cat p/no; fi)SAIR";
  fact.value = value.data();
  paths.clear();
  if (shell_dep_graph_parse_with_abstract_predicates(
          mixed.data(), mixed.size(), "/workspace", &limits, &fact, 1,
          &graph) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid ||
      !predicate_paths(graph, paths) ||
      paths != std::vector<std::string>{"/workspace/p/yes"})
    return fail("locale-independent exact fragment in unknown composition",
                mixed);
  const std::string uncertain =
      R"SAIR(if test "${X#a}" = 'éz'; then cat p/yes; else cat p/no; fi)SAIR";
  if (shell_dep_graph_parse_with_abstract_predicates(
          uncertain.data(), uncertain.size(), "/workspace", &limits, nullptr, 0,
          &graph) == SHELL_DEP_OK ||
      graph.sair_operation_count)
    return fail("unknown ENV must not borrow a concrete transform", uncertain);
  shell_dep_entry_scalar_t present = {
      "X", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  shell_dep_entry_analysis_t analysis;
  if (shell_dep_graph_parse_abstract_entry_or_source(
          uncertain.data(), uncertain.size(), "/workspace", &limits, &present,
          1, &graph, &analysis) != SHELL_DEP_OK ||
      analysis != SHELL_DEP_ENTRY_SOURCE_ONLY || graph.sair_operation_count ||
      graph.entry_scalar_count || !shell_dep_graph_validate(&graph).valid)
    return fail("ambiguous non-ASCII transform fallback", uncertain);
  return true;
}

/* Empty-output languages are necessary input domains, not representative
 * values. Intersect them only for the same stable scalar. A shortest trim
 * with free-end stars also admits the exact inverse of its fixed-width core. */
bool symbolic_trim_intersections(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_graph_t graph{};
  shell_dep_entry_scalar_t fact = {
      "X", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
  auto predicate = [](const std::string &word, bool nonempty) {
    return std::string("if test ") + (nonempty ? "-n" : "-z") + " \"" + word +
           "\"; then cat p/yes; else cat p/no; fi";
  };
  auto path = [](const shell_dep_graph_t &g, const char *branch) {
    std::vector<std::string> paths;
    return shell_dep_graph_validate(&g).valid && predicate_paths(g, paths) &&
           paths ==
               std::vector<std::string>{std::string("/workspace/p/") + branch};
  };
  auto parse = [&](const std::string &source) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, &fact, 1, &graph);
  };
  const char *disjoint[] = {
      "${X##a*}${X##b*}",
      "${X%%*a}${X%%*b}",
      "${X##[!a]*}${X##a*}",
      "${X##[ab]*}${X%%[cd]*}",
      "${X##a*}${X//b/}",
      "${X%%*a}${X//ab/}",
      "${X#a*}${X#abc}",
      "${X##a*}${X#b}",
      "${X#?}${X#ab}",
      "${X#[!a]}${X#a}",
      "${X#[abcde]}${X#z}",
      "${X#[abcde]}${X#[fghij]}",
      "${X:2}${X#abc}",
      "${X: -2}${X#abc}",
      "${X:1}${X//ab/}",
      "${X:1}${X##ab*}",
      "${X#?}${X#[ab][cd]}",
      "${X: -2}${X#[ab][cd]}",
      "${X##a*}${X%[bc]}",
      // Pairwise overlaps do not establish a common input.
      "${X##[ab]*}${X##[bc]*}${X##[ac]*}",
      "${X##[!a]*}${X##[!b]*}${X##[ab]*}",
      "${X%%*[ab]}${X%%*[bc]}${X%%*[ac]}",
      "${X##[abc]*}${X##[abd]*}${X##[acd]*}${X##[bcd]*}",
      // Exact shortest-match languages exclude an earlier successful trim.
      "${X#*a}${X##aa*}",
      "${X%a*}${X%%*aa}",
      "${X#*[ab]}${X//ab/}",
      "${X%[ab]*}${X//ab/}",
      "${X#*a}${X//a/}${X//aa/}",
      "${X#*ab}${X//abab/}",
      // A proved proper ASCII match is enough even for sensitive patterns.
      "${X#*?}${X##aa*}",
      "${X%?*}${X%%*aa}",
      "${X#*[!a]}${X##bb*}",
      "${X%[!a]*}${X%%*bb}",
      "${X#*a?}${X//abab/}",
      "${X%?a*}${X//baba/}",
      "${X#*?}${X//ab/}",
      "${X%?*}${X//ab/}",
      "${X#*?}${Y-}${X##aa*}",
      // Every four-language subset overlaps, but all five do not.
      "${X##[abcd]*}${X##[abce]*}${X##[abde]*}${X##[acde]*}${X##[bcde]*}",
      "${X##a*}${Y-}${X##b*}",
      "${Y-}${X##[ab]*}${X##[bc]*}${X##[ac]*}",
      "${X#a}${Y-}${X#b}",
  };
  for (const char *word : disjoint) {
    const auto source = predicate(word, true);
    fact.kind = SHELL_DEP_SCALAR_NONEMPTY;
    if (parse(source) != SHELL_DEP_OK || !path(graph, "yes"))
      return fail("symbolic empty-language disjointness", source);
    bool abstract = false;
    for (uint32_t i = 0; i < graph.sair_operation_count; ++i) {
      const auto &op = graph.sair_operations[i];
      if (op.kind == SHELL_SAIR_VALUE_COMPOSITION &&
          op.value_kind == SHELL_SAIR_VALUE_NONEMPTY) {
        if (op.value || op.value_len)
          return fail("fabricated symbolic composition bytes", source);
        abstract = true;
      }
    }
    if (!abstract)
      return fail("missing symbolic nonempty composition", source);
    fact.kind = SHELL_DEP_SCALAR_PRESENT;
    if (shell_dep_graph_validate(&graph).valid ||
        parse(source) == SHELL_DEP_OK || graph.node_count ||
        graph.sair_operation_count)
      return fail("symbolic proof survived weakened nullness", source);
  }
  fact.kind = SHELL_DEP_SCALAR_NONEMPTY;
  const std::string uncertain[] = {
      "${X##a*}${X%%*b}",       // ab can satisfy both full patterns
      "${X##a*}${X//a/}",       // a+ can satisfy both
      "${X##[!a]*}${X##[!b]*}", // c can satisfy both
      "${X:1}${X#[ab]}",        // a can be erased by both
      "${X: -2}${X#a}",         // a can be erased by both
      "${X#?}${X#??}",          // do not assume common character segmentation
      "${X:1}${X##?*}",         // high-byte input cannot be finitely enumerated
      "${X##[abc]*}${X##[bcd]*}${X##[abc]*}", // overlapping infinite product
      "${X:5}${X//a/}",        // finite but too many distinct inputs
      "${X#*a}${X##b*}",       // ba is a counterexample; infinitely many others
      "${X#*a}${X%a*}",        // a is a counterexample
      "${X#*?}${X//a/}",       // a is a counterexample; sensitive match remains
                               // conservative
      "${X##a*}${Y-}${X##a*}", // a remains a counterexample
      "${Y-}${X##a*}${X%%*b}", // ab remains a counterexample
      "${X##a" + std::string(32, '?') + "*}${X##a" + std::string(33, '?') +
          "*}", // byte-lift machine capacity
  };
  for (const auto &word : uncertain) {
    const auto source = predicate(word, true);
    if (parse(source) == SHELL_DEP_OK || graph.node_count ||
        graph.sair_operation_count)
      return fail("overlapping or unproved symbolic languages", source);
  }
  shell_dep_entry_scalar_t pair[] = {fact, fact};
  pair[1].name = "Y";
  const auto independent = predicate("${X##a*}${Y##b*}", true);
  if (shell_dep_graph_parse_with_abstract_predicates(
          independent.data(), independent.size(), "/workspace", &limits, pair,
          2, &graph) == SHELL_DEP_OK ||
      graph.sair_operation_count)
    return fail("symbolic languages correlated independent names", independent);

  // The empty-output proof may use a same-name subgroup even when another
  // present scalar is itself transformed and can independently erase bytes.
  pair[1].kind = SHELL_DEP_SCALAR_PRESENT;
  for (const char *word :
       {"${X##a*}${Y#a}${X##b*}", "${Y#a}${X#a}${X#b}",
        "${X##a*}${Y//a/}${X##b*}", "${X##[ab]*}${Y#?}${X##[bc]*}${X##[ac]*}",
        "${X#*a}${Y#a}${X##aa*}", "${Y#a}${X%a*}${X%%*aa}"}) {
    auto source = predicate(word, true);
    pair[0].kind = SHELL_DEP_SCALAR_NONEMPTY;
    if (shell_dep_graph_parse_with_abstract_predicates(
            source.data(), source.size(), "/workspace", &limits, pair, 2,
            &graph) != SHELL_DEP_OK ||
        !path(graph, "yes"))
      return fail("same-scalar subgroup with independent transformation",
                  source);
    pair[0].kind = SHELL_DEP_SCALAR_PRESENT;
    if (shell_dep_graph_validate(&graph).valid ||
        shell_dep_graph_parse_with_abstract_predicates(
            source.data(), source.size(), "/workspace", &limits, pair, 2,
            &graph) == SHELL_DEP_OK ||
        graph.sair_operation_count)
      return fail("subgroup survived weakened input fact", source);
  }
  pair[0].kind = SHELL_DEP_SCALAR_NONEMPTY;
  const auto overlap = predicate("${X##a*}${Y#a}${X%%*b}", true);
  if (shell_dep_graph_parse_with_abstract_predicates(
          overlap.data(), overlap.size(), "/workspace", &limits, pair, 2,
          &graph) == SHELL_DEP_OK ||
      graph.sair_operation_count)
    return fail("overlapping subgroup admitted", overlap);

  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t caps[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(8192, caps[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  auto guarded = [](const std::string &s) {
    return "if test -v X; then " + s + "; else cat p/absent; fi";
  };
  auto equality = [](const std::string &word, const std::string &value) {
    return "if test \"" + word + "\" = '" + value +
           "'; then cat p/yes; else cat p/no; fi";
  };
  struct fixture {
    std::string source;
    std::vector<std::string> values;
    const char *empty;
  };
  // All proper sub-intersections contain a first character; the entire
  // product does not. Exercise the new eight-language bound and the
  // transactional failure beyond it, without increasing the literal cap.
  auto missing_member = [](size_t n) {
    const std::string alphabet = std::string("abcdefghi").substr(0, n);
    std::string word;
    for (size_t i = 0; i < n; ++i)
      word += "${X##[" + alphabet.substr(0, i) + alphabet.substr(i + 1) + "]*}";
    return word;
  };
  const fixture partitions[] = {
      {guarded(predicate(missing_member(6), false)), {}, "yes"},
      {guarded(predicate(missing_member(7), false)), {}, "yes"},
      {guarded(predicate(missing_member(8), false)), {}, "yes"},
      {guarded(equality("${X#a*}", "z")), {"az", "z"}, "no"},
      {guarded(equality("${X#a**}", "a")), {"aa"}, "no"},
      {guarded(equality("${X%*a}", "z")), {"z", "za"}, "no"},
      {guarded(equality("${X%**a}", "é")), {"é", "éa"}, "no"},
      {guarded(equality("${X#[ab]*}", "z")), {"az", "bz", "z"}, "no"},
      {guarded(equality("${X%*[ab]}", "z")), {"z", "za", "zb"}, "no"},
      {guarded(equality("${X#[ab][cd]*}", "ac")),
       {"acac", "adac", "bcac", "bdac"},
       "no"},
      {guarded(equality("p/${X#a*}/s", "p/z/s")), {"az", "z"}, "no"},
      {guarded(equality("${X#[ab]*}:${X#[ab]*}", "z:z")),
       {"az", "bz", "z"},
       "no"},
      {guarded(predicate("${X##a*}${X##b*}", false)), {}, "yes"},
      {guarded(predicate("${X%%*a}${X//ab/}", false)), {}, "yes"},
      {guarded(predicate("${X:1}${X##ab*}", false)), {}, "yes"},
      {guarded(predicate("${X##a*}${X#[ab]}", false)), {"a"}, "yes"},
      // The exact shortest-match intersection can be finite although the
      // corresponding full-match intersection contains infinitely many inputs.
      {guarded(predicate("${X#*a}${X//a/}", false)), {"a"}, "yes"},
      {guarded(predicate("${X%a*}${X//a/}", false)), {"a"}, "yes"},
      {guarded(predicate("${X#*ab}${X//ab/}", false)), {"ab"}, "yes"},
      {guarded(predicate("${X%ab*}${X//ab/}", false)), {"ab"}, "yes"},
      {guarded(predicate("${X#*a}${X##aa*}", false)), {}, "yes"},
      {guarded(predicate("${X%a*}${X%%*aa}", false)), {}, "yes"},
      {guarded(predicate("${X#*ab}${X##ab*}", false)), {"ab"}, "yes"},
      {guarded(predicate("${X#*a}${X%a*}", false)), {"a"}, "yes"},
      {guarded(predicate("${X#*ab}${X%ab*}", false)), {"ab"}, "yes"},
      {guarded(predicate("${X#*[ab]}${X//ab/}", false)), {}, "yes"},
      {guarded(predicate("${X%[ab]*}${X//ab/}", false)), {}, "yes"},
      {guarded(predicate("${X#*a}${X##[ab]*}${X%%*a}${X//a/}", false)),
       {"a"},
       "yes"},
      {guarded(predicate(
           "${X##[abcd]*}${X##[abce]*}${X##[abde]*}${X##[acde]*}${X##[bcde]*}",
           false)),
       {},
       "yes"},
      {guarded(predicate("${X#*a}${X//a/}${X//aa/}", false)), {}, "yes"},
      {guarded(predicate("${X#*a}${X##a*}${X%%*a}", false)), {"a"}, "yes"},
      {guarded(predicate("${X#*a}${X##a*}${X##[ab]*}${X##[ac]*}${X##[ad]*}",
                         false)),
       {"a"},
       "yes"},
      {guarded(predicate("${X#*ab}${X##ab*}${X%%*ab}", false)), {"ab"}, "yes"},
      {guarded(predicate("${X#*ab}${X//abab/}", false)), {}, "yes"},
      {guarded(predicate("${X#*[ab]}${X%[ab]*}", false)), {"a", "b"}, "yes"},
      // Sensitive shortest matches subtract only established ASCII matches.
      {guarded(predicate("${X#*?}${X//a/}", false)), {"a"}, "yes"},
      {guarded(predicate("${X%?*}${X//a/}", false)), {"a"}, "yes"},
      {guarded(predicate("${X#*[!b]}${X//a/}", false)), {"a"}, "yes"},
      {guarded(predicate("${X%[!b]*}${X//a/}", false)), {"a"}, "yes"},
      {guarded(predicate("${X#*a?}${X//ab/}", false)), {"ab"}, "yes"},
      {guarded(predicate("${X%?a*}${X//ba/}", false)), {"ba"}, "yes"},
      {guarded(predicate("${X#*?}${X##a*}", false)), {"a"}, "yes"},
      {guarded(predicate("${X%?*}${X%%*a}", false)), {"a"}, "yes"},
      {guarded(predicate("${X#*?}${X##a*}${X%%*a}", false)), {"a"}, "yes"},
      {guarded(predicate("${X%?*}${X##a*}${X%%*a}", false)), {"a"}, "yes"},
      {guarded(
           "case \"${X#*?}${X//a/}\" in '') cat p/yes ;; *) cat p/no ;; esac"),
       {"a"},
       "yes"},
      {guarded(
           "case \"${X#*a}${X//a/}\" in '') cat p/yes ;; *) cat p/no ;; esac"),
       {"a"},
       "yes"},
      {guarded(predicate("${X##[ab]*}${X##[bc]*}${X##[ac]*}", false)),
       {},
       "yes"},
      {guarded(predicate("${X##[!a]*}${X##[!b]*}${X##[ab]*}", false)),
       {},
       "yes"},
      {guarded(predicate("${X%%*[ab]}${X%%*[bc]}${X%%*[ac]}", false)),
       {},
       "yes"},
      {guarded(predicate("${X##[abc]*}${X##[abd]*}${X##[acd]*}${X##[bcd]*}",
                         false)),
       {},
       "yes"},
      {guarded(predicate("${X#[abcde]}${X#[cdefg]}", false)),
       {"c", "d", "e"},
       "yes"},
      {guarded(predicate("${X#[abcde]}${X#[efghi]}", false)), {"e"}, "yes"},
      {guarded(predicate("${X#[abcde]}${X#[cdefg]}${X#[abefg]}", false)),
       {"e"},
       "yes"},
      {guarded(predicate("${X:4}${X//ab/}", false)), {"ab", "abab"}, "yes"},
      {guarded(predicate("${X: -5}${X//ab/}", false)), {"ab", "abab"}, "yes"},
      {guarded(predicate("${X:1}${X##[ab]*}${X%%*a}", false)), {"a"}, "yes"},
      {guarded(predicate("${X:2}${X##ab*}", false)), {"ab"}, "yes"},
      {guarded(predicate("${X:2}${X##a*}${X%%*b}", false)), {"ab"}, "yes"},
      {guarded(predicate("${X: -3}${X##a*}${X%%*b}", false)), {"ab"}, "yes"},
      {guarded(predicate("${X:1}${X##[abcde]*}${X##[defgh]*}", false)),
       {"d", "e"},
       "yes"},
      {guarded(predicate("${X:2}${X//a/}", false)), {"a", "aa"}, "yes"},
      {guarded(predicate("${X:4}${X//ab/}${X##a*}", false)),
       {"ab", "abab"},
       "yes"},
      {guarded(predicate("${X#*a}${X:2}${X##a*}", false)), {"a"}, "yes"},
      {guarded(
           "case \"${X:2}${X//a/}\" in '') cat p/yes ;; *) cat p/no ;; esac"),
       {"a", "aa"},
       "yes"},
      {guarded(predicate("${X#?}${X#[ab][cd]}", false)), {}, "yes"},
      {guarded(predicate("${X: -2}${X#[ab][cd]}", false)), {}, "yes"},
      {guarded("case \"${X##a*}${X#[ab]}\" in '') cat p/yes ;; *) cat p/no ;; "
               "esac"),
       {"a"},
       "yes"},
  };
  auto partition = [&](const std::string &source, size_t *count) {
    return shell_dep_graph_parse_abstract_entry_auto_partition(
        source.data(), source.size(), "/workspace", caps, nullptr, 0, "X", 1,
        cases.data(), count);
  };
  for (const auto &f : partitions) {
    size_t count = 0;
    if (partition(f.source, &count) != SHELL_DEP_OK ||
        count != f.values.size() + 3 || !path(cases[0].graph, "absent") ||
        !path(cases[1].graph, f.empty) || !path(cases[count - 1].graph, "no"))
      return fail("symbolic trim exhaustive partition", f.source);
    std::vector<std::string> actual;
    for (size_t i = 2; i + 1 < count; ++i) {
      const auto &v = cases[i].facts[0];
      if (v.kind != SHELL_DEP_SCALAR_EXACT || !v.value ||
          !path(cases[i].graph, "yes"))
        return fail("symbolic partition exact alternative", f.source);
      actual.emplace_back(v.value, v.value_len);
    }
    auto expected = f.values;
    std::sort(expected.begin(), expected.end());
    std::sort(actual.begin(), actual.end());
    if (actual != expected)
      return fail("symbolic partition input inventory", f.source);
    auto &residual = cases[count - 1].facts[0];
    if (expected.empty()) {
      if (residual.kind != SHELL_DEP_SCALAR_NONEMPTY)
        return fail("unnecessary symbolic partition exclusion", f.source);
    } else {
      if (residual.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES ||
          residual.additional_exclusion_count + 1u != expected.size())
        return fail("symbolic residual inventory", f.source);
      const auto saved = residual;
      std::vector<shell_dep_scalar_literal_t> exclusions{
          {saved.value, saved.value_len}};
      for (size_t j = 0; j < saved.additional_exclusion_count; ++j)
        exclusions.push_back(saved.additional_exclusions[j]);
      for (size_t omitted = 0; omitted < exclusions.size(); ++omitted) {
        residual = fact;
        for (size_t j = 0; j < exclusions.size(); ++j) {
          if (j == omitted)
            continue;
          if (residual.kind == SHELL_DEP_SCALAR_NONEMPTY) {
            residual.kind = SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES;
            residual.value = exclusions[j].value;
            residual.value_len = exclusions[j].value_len;
          } else {
            residual
                .additional_exclusions[residual.additional_exclusion_count++] =
                exclusions[j];
          }
        }
        if (shell_dep_graph_validate(&cases[count - 1].graph).valid)
          return fail("symbolic residual survived exclusion removal", f.source);
      }
      residual = saved;
      if (!shell_dep_graph_validate(&cases[count - 1].graph).valid)
        return fail("restored symbolic residual", f.source);
    }
  }
  for (const auto &source :
       {guarded(predicate(missing_member(9), false)),
        guarded(predicate("${X##a*}", false)),
        guarded(equality("${X#*a}", "z")),
        guarded(predicate("${X##a*}${X%%*b}", false)),
        guarded(predicate("${X#*a}${X##b*}", false)),
        guarded(predicate("${X#*[abcde]}${X%[abcde]*}", false)),
        guarded(predicate("${X#*?}${X%?*}", false)),
        guarded(predicate("${X#*?}${X##[!a]*}", false)),
        guarded(predicate("${X:1}${X##?*}", false)),
        guarded(predicate("${X:5}${X//a/}", false)),
        guarded(predicate("${X##[abc]*}${X##[bcd]*}${X##[abc]*}", false)),
        guarded(equality("${X#[ab][cd]*}", "z"))}) {
    size_t count = 42;
    if (partition(source, &count) == SHELL_DEP_OK || count)
      return fail("infinite or oversized symbolic partition admitted", source);
    for (const auto &item : cases)
      if (item.graph.node_count || item.graph.edge_count ||
          item.graph.sair_operation_count)
        return fail("partial symbolic partition publication", source);
  }
  return true;
}

/* Exact input bytes can leave a two-value length domain. Every length in
 * a predicate uses the same executor mode; unknown scalars remain unknown.
 * These tests inspect the published graph and never execute submitted source.
 */
bool locale_length_domains(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  const shell_dep_entry_scalar_t known[] = {
      {"X", "éé", 1, 4, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"Y", "漢", 1, 3, SHELL_DEP_SCALAR_EXACT, 0, {}}};
  const shell_dep_entry_scalar_t present = {
      "X", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  shell_dep_graph_t graph{};
  auto predicate = [](const std::string &p) {
    return "if " + p + "; then cat p/yes; else cat p/no; fi";
  };
  auto path = [](const shell_dep_graph_t &g, const char *branch) {
    std::vector<std::string> paths;
    return shell_dep_graph_validate(&g).valid && predicate_paths(g, paths) &&
           paths ==
               std::vector<std::string>{std::string("/workspace/p/") + branch};
  };
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *facts, size_t count) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, facts, count,
        &graph);
  };
  struct fixture {
    const char *predicate;
    size_t facts;
    const char *branch;
  };
  const fixture positive[] = {
      {R"SAIR(test "${#X}" -ne 3)SAIR", 1, "yes"},
      {R"SAIR(test "${#X}" -eq 3)SAIR", 1, "no"},
      {R"SAIR(test "${#X}" != 3)SAIR", 1, "yes"},
      {R"SAIR(test "-${#X}" -ne -3)SAIR", 1, "yes"},
      {R"SAIR(test "${#X}:${#X}" != 3:3)SAIR", 1, "yes"},
      {R"SAIR(test "1${#X}" -gt 10)SAIR", 1, "yes"},
      {R"SAIR(test "${#X}${#X}" -gt 20)SAIR", 1, "yes"},
      {R"SAIR(test "${#X}" -gt "${#Y}")SAIR", 2, "yes"},
      {R"SAIR(test "${#X}" != "${#Y}")SAIR", 2, "yes"},
      {R"SAIR(test "${#X}" = 2 -o "${#Y}" = 3)SAIR", 2, "yes"},
      {R"SAIR(test "${#X}" -ne "3${Y:+0}")SAIR", 1, "yes"},
  };
  for (const auto &f : positive) {
    const auto source = predicate(f.predicate);
    if (parse(source, known, f.facts) != SHELL_DEP_OK || !path(graph, f.branch))
      return fail("locale-correlated length predicate", source);
    bool abstract_value = false;
    for (size_t i = 0; i < graph.sair_operation_count; ++i) {
      const auto &op = graph.sair_operations[i];
      if (op.kind == SHELL_SAIR_VALUE_COMPOSITION &&
          (op.value_kind == SHELL_SAIR_VALUE_NONEMPTY ||
           op.value_kind == SHELL_SAIR_VALUE_PRESENT)) {
        if (op.value || op.value_len)
          return fail("locale-specific bytes escaped proof storage", source);
        abstract_value = true;
      }
    }
    if (!abstract_value)
      return fail("locale-dependent value incorrectly exact", source);
  }
  for (
      const auto &p :
      {R"SAIR(case "${#X}" in 2|4) cat p/yes ;; *) cat p/no ;; esac)SAIR",
       R"SAIR(case "${#X}" in 3|5) cat p/no ;; *) cat p/yes ;; esac)SAIR",
       R"SAIR(case "${#X}:${#X}" in 2:2|4:4) cat p/yes ;; *) cat p/no ;; esac)SAIR",
       R"SAIR(case "len:${#X}" in len:2|len:4) cat p/yes ;; *) cat p/no ;; esac)SAIR"}) {
    std::string source = p;
    if (parse(source, known, 1) != SHELL_DEP_OK || !path(graph, "yes") ||
        !(graph.status & SHELL_DEP_STATUS_SAIR_ABSTRACT_VALUE))
      return fail("locale-correlated length selector", source);
  }
  /* Unknown bytes can still exclude literals that require more characters
   * than the substring. A multibyte character alone is not excluded. */
  for (
      const auto &source :
      {predicate(R"SAIR(test "${X:1:1}" != éé)SAIR"),
       std::string(
           R"SAIR(case "${X:1:1}" in éé) cat p/no ;; *) cat p/yes ;; esac)SAIR")}) {
    if (parse(source, &present, 1) != SHELL_DEP_OK || !path(graph, "yes"))
      return fail("abstract non-ASCII substring lower bound", source);
  }
  auto reject = [&](const std::string &source,
                    const shell_dep_entry_scalar_t *facts, size_t count) {
    return parse(source, facts, count) != SHELL_DEP_OK && !graph.node_count &&
           !graph.sair_operation_count;
  };
  for (const auto &f :
       {fixture{R"SAIR(test "${#X}" -eq 2)SAIR", 1, ""},
        fixture{R"SAIR(test "${#X}" = 2 -o "${#Y}" = 1)SAIR", 2, ""},
        fixture{R"SAIR(test "${#X}${#X}" -gt 30)SAIR", 1, ""},
        fixture{R"SAIR(test "${#X}" -eq "2${Y:+0}")SAIR", 1, ""},
        fixture{R"SAIR(test "${#X}x" -gt 0)SAIR", 1, ""}}) {
    const auto source = predicate(f.predicate);
    if (!reject(source, known, f.facts))
      return fail("ambiguous or erroneous locale length predicate", source);
  }
  const std::string ambiguous_case =
      R"SAIR(case "${#X}" in 2) cat p/yes ;; 4) cat p/no ;; esac)SAIR";
  if (!reject(ambiguous_case, known, 1) ||
      !reject(predicate(R"SAIR(test "${X:1:1}" != é)SAIR"), &present, 1) ||
      !reject(predicate(R"SAIR(test "${#X}" -ne 3)SAIR"), &present, 1) ||
      !reject(predicate(R"SAIR(test "${#X}" -ne 3)SAIR"), nullptr, 0))
    return fail("weaker or ambiguous locale domain admitted", ambiguous_case);
  auto malformed = known[0];
  malformed.value = "\xc3\xa9\xc3";
  malformed.value_len = 3;
  if (!reject(predicate(R"SAIR(test "${#X}" -ne 2)SAIR"), &malformed, 1))
    return fail("malformed span received strict two-mode proof", "");
  if (INTMAX_MAX == INT64_MAX) {
    auto overflow = known[0];
    overflow.value = "éééé";
    overflow.value_len = 8;
    const auto source =
        predicate(R"SAIR(test "922337203685477580${#X}" -gt 0)SAIR");
    if (!reject(source, &overflow, 1))
      return fail("one-mode numeric overflow admitted", source);
  }

  /* Admission must not survive a change from the exact two-mode domain to
   * a wider fact, or a different exact input that changes the branch. */
  auto fact = known[0];
  auto source = predicate(R"SAIR(test "${#X}" -ne 3)SAIR");
  if (parse(source, &fact, 1) != SHELL_DEP_OK || !path(graph, "yes"))
    return fail("locale-domain mutation setup", source);
  fact = present;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("locale-domain proof survived weakening", source);
  fact = known[0];
  if (!shell_dep_graph_validate(&graph).valid)
    return fail("locale-domain proof failed after restoration", source);
  fact.value = "abc";
  fact.value_len = 3;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("locale-domain proof survived changed input", source);

  /* The same bound establishes an exhaustive unknown-ENV partition. */
  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t caps[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(8192, caps[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  source = "if test -v X; then " +
           predicate(R"SAIR(test "${X:1:1}" != éé)SAIR") +
           "; else cat p/absent; fi";
  size_t count = 0;
  if (shell_dep_graph_parse_abstract_entry_auto_partition(
          source.data(), source.size(), "/workspace", caps, nullptr, 0, "X", 1,
          cases.data(), &count) != SHELL_DEP_OK ||
      count != 3 || !path(cases[0].graph, "absent") ||
      !path(cases[1].graph, "yes") || !path(cases[2].graph, "yes"))
    return fail("unknown-ENV substring partition", source);
  source = predicate(R"SAIR(test "${#X}" -ne 3)SAIR");
  shell_dep_entry_analysis_t analysis;
  if (shell_dep_graph_parse_abstract_entry_or_source(
          source.data(), source.size(), "/workspace", &limits, &present, 1,
          &graph, &analysis) != SHELL_DEP_OK ||
      analysis != SHELL_DEP_ENTRY_SOURCE_ONLY || graph.sair_operation_count ||
      graph.entry_scalar_count || !shell_dep_graph_validate(&graph).valid)
    return fail("unknown length fallback", source);
  return true;
}

/* The complete field can depend on the executor character mode even when
 * its input bytes are exact. Keep that mode shared between transformations,
 * predicates and case matching. Only common output bytes escape the proof. */
bool locale_transform_domains(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  const shell_dep_entry_scalar_t known[] = {
      {"X", "éé", 1, 4, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"Y", "ééé", 1, 6, SHELL_DEP_SCALAR_EXACT, 0, {}}};
  shell_dep_graph_t graph{};
  auto predicate = [](const std::string &p) {
    return "if " + p + "; then cat p/yes; else cat p/no; fi";
  };
  auto path = [](const shell_dep_graph_t &g, const char *branch) {
    std::vector<std::string> paths;
    return shell_dep_graph_validate(&g).valid && predicate_paths(g, paths) &&
           paths ==
               std::vector<std::string>{std::string("/workspace/p/") + branch};
  };
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *facts, size_t count) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, facts, count,
        &graph);
  };
  auto reject = [&](const std::string &source,
                    const shell_dep_entry_scalar_t *facts, size_t count) {
    return parse(source, facts, count) != SHELL_DEP_OK && !graph.node_count &&
           !graph.sair_operation_count;
  };
  struct fixture {
    const char *predicate;
    size_t facts;
  };
  for (const auto &f :
       {fixture{R"SAIR(test -n "${X:0:1}")SAIR", 1},
        fixture{R"SAIR(test "${X:0:1}" != z)SAIR", 1},
        fixture{R"SAIR(test "${X#?}" != z)SAIR", 1},
        fixture{R"SAIR(test "${X%?}" != z)SAIR", 1},
        fixture{R"SAIR(test "${X##??}" != z)SAIR", 1},
        fixture{R"SAIR(test "${X%%??}" != z)SAIR", 1},
        fixture{R"SAIR(test "${X: -1}" != z)SAIR", 1},
        fixture{R"SAIR(test "${X:0:-1}" != z)SAIR", 1},
        fixture{R"SAIR(test "${X:0:1}${X:0:1}" != z)SAIR", 1},
        fixture{R"SAIR(test "${X#?}:${#X}" != z)SAIR", 1},
        fixture{R"SAIR(test "${X:0:1}" = "${Y:0:1}")SAIR", 2},
        fixture{R"SAIR(test "${X:0:1}" = "${X:0:1}")SAIR", 1},
        fixture{R"SAIR(test -n "${X:0:1}" -a -n "p/${Y-}")SAIR", 1},
        fixture{R"SAIR(test "${X:0:1}${Y:0:1}" != z)SAIR", 2},
        fixture{R"SAIR(test "${X:0:1}${Y:0:1}" = "${Y:0:1}${X:0:1}")SAIR", 2},
        fixture{R"SAIR(test "${X:0:1}${X/a/b}$((1+2))" != z)SAIR", 1}}) {
    const auto source = predicate(f.predicate);
    if (parse(source, known, f.facts) != SHELL_DEP_OK || !path(graph, "yes"))
      return fail("locale-dependent transform predicate", source);
    bool abstract_value = false;
    for (size_t i = 0; i < graph.sair_operation_count; ++i) {
      const auto &op = graph.sair_operations[i];
      if (op.kind == SHELL_SAIR_VALUE_COMPOSITION &&
          (op.value_kind == SHELL_SAIR_VALUE_NONEMPTY ||
           op.value_kind == SHELL_SAIR_VALUE_PRESENT)) {
        if (op.value || op.value_len)
          return fail("locale proof bytes escaped temporary storage", source);
        abstract_value = true;
      }
    }
    if (!abstract_value)
      return fail("differing locale words published as exact", source);
  }
  for (
      const char *source :
      {R"SAIR(case "${X:0:1}" in ?) cat p/yes ;; *) cat p/no ;; esac)SAIR",
       R"SAIR(case ${X:0:1} in ?) cat p/yes ;; *) cat p/no ;; esac)SAIR",
       R"SAIR(case "${X#?}" in ?|???) cat p/yes ;; *) cat p/no ;; esac)SAIR"}) {
    if (parse(source, known, 1) != SHELL_DEP_OK || !path(graph, "yes") ||
        !(graph.status & SHELL_DEP_STATUS_SAIR_ABSTRACT_VALUE))
      return fail("locale-correlated transform selector", source);
  }
  auto numeric = known[0];
  numeric.value = "é12";
  numeric.value_len = 4;
  auto source = predicate(R"SAIR(test "${X:2:1}" -ge 1)SAIR");
  if (parse(source, &numeric, 1) != SHELL_DEP_OK || !path(graph, "yes") ||
      !reject(predicate(R"SAIR(test "${X:2:1}" -eq 1)SAIR"), &numeric, 1) ||
      !reject(predicate(R"SAIR(test "${X:1:1}" -ge 0)SAIR"), &numeric, 1))
    return fail("locale transform numeric proof or error", source);

  auto fact = known[0];
  source = predicate(R"SAIR(test -n "${X:0:1}")SAIR");
  if (parse(source, &fact, 1) != SHELL_DEP_OK || !path(graph, "yes"))
    return fail("locale transform mutation setup", source);
  const shell_dep_entry_scalar_t present = {
      "X", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  fact = present;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("locale transform survived weakened input", source);
  fact = known[0];
  if (!shell_dep_graph_validate(&graph).valid)
    return fail("restored locale transform rejected", source);
  fact.value = "";
  fact.value_len = 0;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("locale transform survived changed input", source);

  /* Do not assume one mode, an absent input, a grammar-changing word,
   * or a successful substring when one interpretation has an error. */
  fact = known[0];
  if (!reject(predicate(R"SAIR(test "${X:0:1}" = é)SAIR"), &fact, 1) ||
      !reject(
          R"SAIR(case "${X#?}" in ?) cat p/yes ;; ???) cat p/no ;; esac)SAIR",
          &fact, 1) ||
      !reject(predicate(R"SAIR(test "${X:0:1}" != "${Y-}")SAIR"), &fact, 1))
    return fail("ambiguous locale transform admitted", "");
  fact.value = "é";
  fact.value_len = 2;
  if (!reject(predicate(R"SAIR(test -z "${X:1:-1}")SAIR"), &fact, 1))
    return fail("one-mode substring error admitted", "");
  fact.value = "é-n";
  fact.value_len = 4;
  if (!reject(predicate(R"SAIR(test -n "${X:1}" -a yes)SAIR"), &fact, 1))
    return fail("one-mode operator output admitted", "");
  fact.value = "\xc3\xa9\xc3";
  fact.value_len = 3;
  if (!reject(predicate(R"SAIR(test "${X:0:1}" != z)SAIR"), &fact, 1))
    return fail("malformed input received strict mode proof", "");

  /* Whole-word equality can recover exact fields without claiming that
   * their individual parameter fragments have invariant byte results. */
  fact.value = "é";
  fact.value_len = 2;
  for (const char *script :
       {R"SAIR(for Z in "${X:0:1}${X:1:1}"; do cat "p/$Z"; done)SAIR",
        R"SAIR(for Z in "${X:0:1}${X#?}"; do cat "p/$Z"; done)SAIR"}) {
    if (shell_dep_graph_parse_with_entry_scalars(script, strlen(script),
                                                 "/workspace", &limits, &fact,
                                                 1, &graph) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid ||
        graph.scalar_assignment_count != 1 ||
        graph.scalar_assignments[0].value_len != 2 ||
        memcmp(graph.scalar_assignments[0].value, "é", 2))
      return fail("common locale composition exact assignment", script);
  }
  for (const char *script : {R"SAIR(cat "p/${X:0:1}${X:1:1}")SAIR",
                             R"SAIR(cat "p/${X:0:1}${X:1:1}${Y:+}")SAIR"}) {
    if (parse(script, &fact, 1) != SHELL_DEP_OK || !path(graph, "é") ||
        (graph.status & SHELL_DEP_STATUS_ABSTRACT_ARGV))
      return fail("common locale composition exact dependency", script);
  }
  source =
      R"SAIR(case "${X:0:1}${X:1:1}" in é) cat p/yes ;; *) cat p/no ;; esac)SAIR";
  if (parse(source, &fact, 1) != SHELL_DEP_OK || !path(graph, "yes") ||
      (graph.status & SHELL_DEP_STATUS_SAIR_ABSTRACT_VALUE))
    return fail("common locale composition exact selector", source);
  source = predicate("test \"${X:0:1}" + std::string(254, 'q') + "\" != z");
  if (parse(source, &fact, 1) != SHELL_DEP_OK || !path(graph, "yes") ||
      !reject(predicate("test \"${X:0:1}" + std::string(255, 'q') + "\" != z"),
              &fact, 1))
    return fail("locale output capacity boundary", source);
  source = R"SAIR(for Z in "${X:0:1}"; do :; done)SAIR";
  if (shell_dep_graph_parse_with_entry_scalars(source.data(), source.size(),
                                               "/workspace", &limits, &fact, 1,
                                               &graph) == SHELL_DEP_OK ||
      graph.node_count || graph.sair_operation_count)
    return fail("different locale words published as exact assignment", source);

  /* Retain every unknown Y state, with X exact. No witness for Y's
   * nonempty state is used to prove the reached dependency. */
  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t caps[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(8192, caps[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  fact = known[0];
  source = "if test -n \"${X:0:1}\" -a -n \"p/${Y-}\"; then "
           "if test -n \"${Y-}\"; then cat p/yes; else cat p/no; fi; "
           "else cat p/bad; fi";
  size_t count = 0;
  if (shell_dep_graph_parse_abstract_entry_auto_partition(
          source.data(), source.size(), "/workspace", caps, &fact, 1, "Y", 1,
          cases.data(), &count) != SHELL_DEP_OK ||
      count != 3 || !path(cases[0].graph, "no") ||
      !path(cases[1].graph, "no") || !path(cases[2].graph, "yes"))
    return fail("mixed exact/unknown locale partition", source);
  source = predicate(R"SAIR(test -n "${X:0:1}")SAIR");
  shell_dep_entry_analysis_t analysis;
  if (shell_dep_graph_parse_abstract_entry_or_source(
          source.data(), source.size(), "/workspace", &limits, &present, 1,
          &graph, &analysis) != SHELL_DEP_OK ||
      analysis != SHELL_DEP_ENTRY_SOURCE_ONLY || graph.sair_operation_count ||
      graph.entry_scalar_count || !shell_dep_graph_validate(&graph).valid)
    return fail("unknown locale transform fallback", source);
  return true;
}

bool locale_category_domains(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_entry_scalar_t facts[] = {
      {"X", "é", 1, 2, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"Y", nullptr, 1, 0, SHELL_DEP_SCALAR_NULLISH, 0, {}}};
  shell_dep_graph_t graph{};
  auto predicate = [](const std::string &p) {
    return "if " + p + "; then cat p/yes; else cat p/no; fi";
  };
  auto paths = [](const shell_dep_graph_t &g,
                  const std::vector<std::string> &expected) {
    std::vector<std::string> actual;
    return shell_dep_graph_validate(&g).valid && predicate_paths(g, actual) &&
           actual == expected;
  };
  auto parse = [&](const std::string &source, size_t count = 1u) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, facts, count,
        &graph);
  };
  auto reject = [&](const std::string &source, size_t count = 1u) {
    return parse(source, count) != SHELL_DEP_OK && !graph.node_count &&
           !graph.sair_operation_count && !graph.entry_scalar_count;
  };
  struct fixture {
    const char *expression;
    const char *path;
  };
  for (const auto &f :
       {fixture{R"SAIR(test -n "${X:0:1}${Y+a}")SAIR", "yes"},
        fixture{R"SAIR(test "${#X}${Y:+0}" -ne 3)SAIR", "yes"},
        fixture{R"SAIR(test "${#X}${Y:+0}" -ge 1)SAIR", "yes"},
        fixture{R"SAIR(test "${X:0:1}${Y+a}" = "${X:0:1}${Y+a}")SAIR", "yes"},
        fixture{R"SAIR(test "${#X}${Y+a}${Z+b}" != z)SAIR", "yes"},
        fixture{R"SAIR(test "${#X}${Y+a}${Z+a}" = "${#X}${Z+a}${Y+a}")SAIR",
                "yes"},
        fixture{R"SAIR(test -v Y -o "${#X}${Y+a}" != 3)SAIR", "yes"},
        fixture{R"SAIR(test -n "${X:0:1}${Y+a}" -a -n "${X:0:1}${Z+b}")SAIR",
                "yes"},
        fixture{R"SAIR(test "${#X}${Y:+0}" -ne 3 -a "${#X}${Z:+1}" -ge 1)SAIR",
                "yes"},
        fixture{R"SAIR(test "${#X}${Y+a}" = z)SAIR", "no"},
        fixture{R"SAIR(test "${#X}${Y+a}" = "${#X}${Y+b}" -a -v Y)SAIR", "no"},
        fixture{R"SAIR(test "${#X}${Y+a}" = "${#X}${Y+b}" -o -v Y)SAIR", "yes"},
        fixture{R"SAIR(test "${X:0:1}${Y+a}" = "${X:0:1}" -o -v Y)SAIR",
                "yes"}}) {
    const auto source = predicate(f.expression);
    if (parse(source) != SHELL_DEP_OK ||
        !paths(graph, {std::string("/workspace/p/") + f.path}))
      return fail("joint locale/category predicate", source);
    bool abstract_value = false;
    for (size_t i = 0; i < graph.sair_operation_count; ++i) {
      const auto &op = graph.sair_operations[i];
      if (op.kind == SHELL_SAIR_VALUE_COMPOSITION &&
          (op.value_kind == SHELL_SAIR_VALUE_NONEMPTY ||
           op.value_kind == SHELL_SAIR_VALUE_PRESENT)) {
        if (op.value || op.value_len)
          return fail("joint projection escaped as exact bytes", source);
        abstract_value = true;
      }
    }
    if (!abstract_value)
      return fail("different projected values were published as exact", source);
  }
  for (
      const char *source :
      {R"SAIR(case "${X:0:1}${Y+a}" in ?|?a) cat p/yes ;; *) cat p/no ;; esac)SAIR",
       R"SAIR(case ${X:0:1}${Y+a} in ?|?a) cat p/yes ;; *) cat p/no ;; esac)SAIR",
       R"SAIR(case "${#X}${Y+a}${Z+b}" in 1|2|1a|2a|1b|2b|1ab|2ab) cat p/yes ;; *) cat p/no ;; esac)SAIR",
       R"SAIR(case "${#X}${Y+a}" in 1|2|1a|2a) cat p/yes ;; *) cat p/no ;; esac)SAIR"}) {
    if (parse(source) != SHELL_DEP_OK || !paths(graph, {"/workspace/p/yes"}) ||
        !(graph.status & SHELL_DEP_STATUS_SAIR_ABSTRACT_VALUE))
      return fail("joint locale/category selector", source);
  }
  auto source = predicate(R"SAIR(test "${#X}${Y:+0}" -ne 3)SAIR");
  if (parse(source) != SHELL_DEP_OK || !paths(graph, {"/workspace/p/yes"}))
    return fail("joint projection mutation setup", source);
  const auto saved = facts[0];
  facts[0].value = "abc";
  facts[0].value_len = 3;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("joint projection survived changed exact input", source);
  facts[0] = saved;
  if (!shell_dep_graph_validate(&graph).valid)
    return fail("restored joint projection rejected", source);
  for (const char *expr : {R"SAIR(test "${#X}${Y+a}" != "${#X}${Y+b}")SAIR",
                           R"SAIR(test "${#X}${Y+a}" = "${#X}${Z+a}")SAIR",
                           R"SAIR(test "${#X}${Y:+x}" -gt 0)SAIR",
                           R"SAIR(test "${X:0:1}${Y+a}" = é)SAIR",
                           R"SAIR(test -n "${X:1:-1}${Y+a}")SAIR",
                           R"SAIR(test -n "${X:0:1}${Y}")SAIR",
                           R"SAIR(test -n "${X:0:1}${Y+a}${Z+b}${W+c}")SAIR"})
    if (!reject(predicate(expr)))
      return fail("ambiguous, erroneous or oversized joint projection", expr);
  if (!reject(
          R"SAIR(case "${X:0:1}${Y+a}" in ?) cat p/yes ;; ?a) cat p/no ;; esac)SAIR"))
    return fail("joint projection selected different arms", "");
  facts[0].value = "é-n";
  facts[0].value_len = 4;
  if (!reject(predicate(R"SAIR(test -n "${X:1}${Y+a}" -a yes)SAIR")))
    return fail("one-mode category operator introduced", "");
  facts[0] = saved;
  source =
      predicate("test \"${X:0:1}${Y+a}" + std::string(253, 'q') + "\" != z");
  if (parse(source) != SHELL_DEP_OK || !paths(graph, {"/workspace/p/yes"}) ||
      !reject(predicate("test \"${X:0:1}${Y+a}" + std::string(254, 'q') +
                        "\" != z")))
    return fail("joint projection 256/257-byte boundary", source);

  /* The complete output, not each constituent, agrees in both modes and
   * both NULLISH categories. Only the exact common value is published. */
  for (
      const char *script :
      {R"SAIR(for Z in "${X:0:1}${X:1:1}${Y+a}${Y-a}"; do cat "p/$Z"; done)SAIR",
       R"SAIR(for Z in "${X:0:1}${X#?}${Y+a}${Y-a}${W:+}"; do cat "p/$Z"; done)SAIR"}) {
    if (shell_dep_graph_parse_with_entry_scalars(script, strlen(script),
                                                 "/workspace", &limits, facts,
                                                 2, &graph) != SHELL_DEP_OK ||
        !paths(graph, {"/workspace/p/éa"}) ||
        graph.scalar_assignment_count != 1 ||
        graph.scalar_assignments[0].value_len != 3 ||
        memcmp(graph.scalar_assignments[0].value, "éa", 3))
      return fail("joint exact header", script);
  }
  source = R"SAIR(cat "p/${X:0:1}${X:1:1}${Y+a}${Y-a}")SAIR";
  if (parse(source, 2) != SHELL_DEP_OK || !paths(graph, {"/workspace/p/éa"}) ||
      (graph.status & SHELL_DEP_STATUS_ABSTRACT_ARGV))
    return fail("joint exact argument", source);
  facts[1].kind = SHELL_DEP_SCALAR_PRESENT;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("joint exact argument survived weakened NULLISH input", source);
  facts[1].kind = SHELL_DEP_SCALAR_NULLISH;
  if (!shell_dep_graph_validate(&graph).valid)
    return fail("restored joint exact argument rejected", source);
  source =
      R"SAIR(case "${X:0:1}${X:1:1}${Y+a}${Y-a}" in éa) cat p/yes ;; *) cat p/no ;; esac)SAIR";
  if (parse(source, 2) != SHELL_DEP_OK || !paths(graph, {"/workspace/p/yes"}) ||
      (graph.status & SHELL_DEP_STATUS_SAIR_ABSTRACT_VALUE))
    return fail("joint exact selector", source);
  source =
      R"SAIR(for W in a b; do cat "p/${X:0:1}${X:1:1}${Y+a}${Y-a}"; for Y in z; do :; done; done)SAIR";
  if (parse(source, 2) != SHELL_DEP_OK ||
      !paths(graph, {"/workspace/p/éa", "/workspace/p/éaz"}))
    return fail("joint exact argument after rebinding", source);

  /* Partition Y but keep Z completely unknown, even within a word whose
   * X contribution varies by locale. All residual states remain covered. */
  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t caps[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(8192, caps[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  source =
      R"SAIR(if test "${#X}${Y+a}${Z+b}" != z; then if test -n "${Y-}"; then cat p/yes; else cat p/no; fi; else cat p/bad; fi)SAIR";
  size_t count = 0;
  if (shell_dep_graph_parse_abstract_entry_auto_partition(
          source.data(), source.size(), "/workspace", caps, facts, 1, "Y", 1,
          cases.data(), &count) != SHELL_DEP_OK ||
      count != 3 || !paths(cases[0].graph, {"/workspace/p/no"}) ||
      !paths(cases[1].graph, {"/workspace/p/no"}) ||
      !paths(cases[2].graph, {"/workspace/p/yes"}))
    return fail("joint projection automatic partition", source);
  source = predicate(R"SAIR(test "${#X}${Y+a}" = 1a)SAIR");
  shell_dep_entry_analysis_t analysis;
  if (shell_dep_graph_parse_abstract_entry_or_source(
          source.data(), source.size(), "/workspace", &limits, facts, 1, &graph,
          &analysis) != SHELL_DEP_OK ||
      analysis != SHELL_DEP_ENTRY_SOURCE_ONLY || graph.sair_operation_count ||
      graph.entry_scalar_count || !shell_dep_graph_validate(&graph).valid)
    return fail("ambiguous joint projection fallback", source);
  return true;
}

bool partial_locale_category_domains(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_entry_scalar_t facts[] = {
      {"X", "é", 1, 2, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"Y", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}}};
  shell_dep_graph_t graph{};
  auto predicate = [](const std::string &p) {
    return "if " + p + "; then cat p/yes; else cat p/no; fi";
  };
  auto paths = [](const shell_dep_graph_t &g,
                  const std::vector<std::string> &expected) {
    std::vector<std::string> actual;
    return shell_dep_graph_validate(&g).valid && predicate_paths(g, actual) &&
           actual == expected;
  };
  auto input = [&](const char *bytes) {
    facts[0].value = bytes;
    facts[0].value_len = static_cast<uint32_t>(strlen(bytes));
  };
  auto parse = [&](const std::string &source, size_t count = 1u) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, facts, count,
        &graph);
  };
  auto reject = [&](const std::string &source, size_t count = 1u) {
    return parse(source, count) != SHELL_DEP_OK && !graph.node_count &&
           !graph.sair_operation_count && !graph.entry_scalar_count;
  };
  auto abstract_values = [](const shell_dep_graph_t &g) {
    bool found = false;
    for (size_t i = 0; i < g.sair_operation_count; ++i) {
      const auto &op = g.sair_operations[i];
      if (op.kind == SHELL_SAIR_VALUE_COMPOSITION &&
          (op.value_kind == SHELL_SAIR_VALUE_NONEMPTY ||
           op.value_kind == SHELL_SAIR_VALUE_PRESENT)) {
        if (op.value || op.value_len)
          return false;
        found = true;
      }
    }
    return found;
  };
  struct fixture {
    const char *x;
    const char *expression;
    const char *path;
  };
  for (
      const auto &f :
      {fixture{"é", R"SAIR(test -n "${X:0:1}${Y-}")SAIR", "yes"},
       fixture{"é", R"SAIR(test "${X:0:1}${Y-}" != z)SAIR", "yes"},
       fixture{"é", R"SAIR(test "${Y-}${X:0:1}" != z)SAIR", "yes"},
       fixture{"é", R"SAIR(test "${X:0:1}${Y:-a}${Z:-b}" != é)SAIR", "yes"},
       fixture{"éab", R"SAIR(test "${X:2:1}${Y-}" != "${X:3:1}z${Z-}")SAIR",
               "yes"},
       fixture{"é", R"SAIR(test "${X:0:1}${Y-}" = "${X:0:1}${Y-}")SAIR", "yes"},
       fixture{"é", R"SAIR(test -v Y -o "${X:0:1}${Y-a}" = "${X:0:1}a")SAIR",
               "yes"},
       fixture{
           "é",
           R"SAIR(test -v Y -o "${X:0:1}${Y-a}${Z+b}" = "${X:0:1}a${Z+b}")SAIR",
           "yes"},
       fixture{"éé", R"SAIR(test -n "${X#?}${Y-}" -a -n "${X%?}${Z-}")SAIR",
               "yes"},
       fixture{"é", R"SAIR(test "${X:0:1}${Y-}" = z)SAIR", "no"},
       fixture{"é", R"SAIR(test "${X:0:1}${Y-}" != "${X:0:1}${Y-}")SAIR", "no"},
       fixture{"éab", R"SAIR(test -v Y -o "${X:2:1}${Y-}" = "${X:2:1}")SAIR",
               "yes"}}) {
    input(f.x);
    const auto source = predicate(f.expression);
    if (parse(source) != SHELL_DEP_OK ||
        !paths(graph, {std::string("/workspace/p/") + f.path}) ||
        !abstract_values(graph))
      return fail("partial locale/category predicate", source);
  }
  for (
      const auto &f :
      {fixture{
           "éab",
           R"SAIR(case "${X:2:1}${Y-}" in a*|b*) cat p/yes ;; *) cat p/no ;; esac)SAIR",
           "yes"},
       fixture{
           "éab",
           R"SAIR(case ${X:2:1}${Y-} in a*|b*) cat p/yes ;; *) cat p/no ;; esac)SAIR",
           "yes"},
       fixture{
           "éab",
           R"SAIR(case "${Y-}${X:2:1}" in *a|*b) cat p/yes ;; *) cat p/no ;; esac)SAIR",
           "yes"},
       fixture{
           "é",
           R"SAIR(case "${X:0:1}${Y-}" in ?*) cat p/yes ;; *) cat p/no ;; esac)SAIR",
           "yes"},
       fixture{
           "éab",
           R"SAIR(case "${X:2:1}${Y-}" in z*) cat p/no ;; a*|b*) cat p/yes ;; esac)SAIR",
           "yes"},
       fixture{
           "é",
           R"SAIR(case "${X:0:1}${Y-}" in z) cat p/no ;; *) cat p/yes ;; esac)SAIR",
           "yes"}}) {
    input(f.x);
    const std::string source = f.expression;
    if (parse(source) != SHELL_DEP_OK ||
        !paths(graph, {std::string("/workspace/p/") + f.path}) ||
        !abstract_values(graph))
      return fail("partial locale/category case", source);
  }
  input("é");
  for (const char *expression :
       {R"SAIR(test "${X:0:1}${Y-}" = é)SAIR",
        R"SAIR(test "${X:0:1}${Y-}" = "${X:0:1}${Z-}")SAIR",
        R"SAIR(test -n "${X:0:1}${Y}")SAIR",
        R"SAIR(test -n "${X:1:-1}${Y-}")SAIR",
        R"SAIR(test -n "${X:0:1}${Y-}$((1/0))")SAIR",
        R"SAIR(test -n "${X:0:1}${Y-}${Z-}${W-}")SAIR"})
    if (!reject(predicate(expression)))
      return fail("partial joint proof accepted ambiguous/error/boundary",
                  expression);
  if (!reject(
          R"SAIR(case "${X:0:1}${Y-}" in ?) cat p/yes ;; *) cat p/no ;; esac)SAIR"))
    return fail("unknown middle counted as one character", "");
  input("éab");
  if (!reject(
          R"SAIR(case "${X:2:1}${Y-}" in a*) cat p/yes ;; b*) cat p/no ;; esac)SAIR") ||
      !reject(
          R"SAIR(case "${X:2:1}${Y-}" in ab*) cat p/no ;; a*|b*) cat p/yes ;; esac)SAIR"))
    return fail("partial joint case lost first-match uncertainty", "");
  input("é12");
  if (!reject(predicate(R"SAIR(test "${X:2:1}${Y-}" -gt 0)SAIR")))
    return fail("partial joint word accepted as an integer", "");
  input("é-n");
  if (!reject(predicate(R"SAIR(test -n "${X:1}${Y-}" -a yes)SAIR")))
    return fail("partial joint word may become test operator", "");

  input("é");
  auto source = predicate(R"SAIR(test -n "${X:0:1}${Y-}")SAIR");
  if (!reject(source, 0) || parse(source) != SHELL_DEP_OK ||
      !paths(graph, {"/workspace/p/yes"}))
    return fail("partial joint proof must retain exact input", source);
  auto saved = facts[0];
  facts[0].kind = SHELL_DEP_SCALAR_PRESENT;
  facts[0].value = nullptr;
  facts[0].value_len = 0;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("partial joint proof survived weakened X", source);
  facts[0] = saved;
  if (!shell_dep_graph_validate(&graph).valid)
    return fail("restored partial joint proof rejected", source);

  source = predicate(R"SAIR(test "${X:0:1}${Y-}" != "${X:0:1}")SAIR");
  if (parse(source, 2) != SHELL_DEP_OK || !paths(graph, {"/workspace/p/yes"}))
    return fail("partial joint minimum byte count", source);
  facts[1].kind = SHELL_DEP_SCALAR_PRESENT;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("partial joint proof survived weakened Y", source);
  facts[1].kind = SHELL_DEP_SCALAR_NONEMPTY;
  if (!shell_dep_graph_validate(&graph).valid)
    return fail("restored partial joint minimum rejected", source);
  source =
      R"SAIR(while test "${X:0:1}${Y-}" != "${X:0:1}"; do for Y in ''; do :; done; done; cat p/yes)SAIR";
  if (parse(source, 2) != SHELL_DEP_OK || !paths(graph, {"/workspace/p/yes"}))
    return fail("partial joint guard after scalar rebinding", source);
  unsigned visits = 0;
  for (size_t i = 0; i < graph.sair_operation_count; ++i)
    visits += graph.sair_operations[i].kind == SHELL_SAIR_PREDICATE_EVALUATION;
  if (visits != 2)
    return fail("partial joint loop guard visit count", source);

  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t caps[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(8192, caps[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  source =
      R"SAIR(if test -n "${X:0:1}${Y-}${Z-}"; then if test -n "${Y-}"; then cat p/yes; else cat p/no; fi; else cat p/bad; fi)SAIR";
  size_t count = 0;
  if (shell_dep_graph_parse_abstract_entry_auto_partition(
          source.data(), source.size(), "/workspace", caps, facts, 1, "Y", 1,
          cases.data(), &count) != SHELL_DEP_OK ||
      count != 3 || !paths(cases[0].graph, {"/workspace/p/no"}) ||
      !paths(cases[1].graph, {"/workspace/p/no"}) ||
      !paths(cases[2].graph, {"/workspace/p/yes"}))
    return fail("partial joint automatic partition", source);
  source = predicate(R"SAIR(test "${X:0:1}${Y-}" = é)SAIR");
  shell_dep_entry_analysis_t analysis;
  if (shell_dep_graph_parse_abstract_entry_or_source(
          source.data(), source.size(), "/workspace", &limits, facts, 1, &graph,
          &analysis) != SHELL_DEP_OK ||
      analysis != SHELL_DEP_ENTRY_SOURCE_ONLY || graph.sair_operation_count ||
      graph.entry_scalar_count || !shell_dep_graph_validate(&graph).valid)
    return fail("ambiguous partial joint fallback", source);
  return true;
}

/* The abstract path must use the same literal projection as the exact
 * planner, but must never equate a decoded anchor with unknown data. */
bool decoded_abstract_affixes(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_entry_scalar_t present = {
      "X", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  shell_dep_entry_scalar_t nonempty = present;
  nonempty.kind = SHELL_DEP_SCALAR_NONEMPTY;
  shell_dep_entry_scalar_t exact = {"X", "é", 1, 2, SHELL_DEP_SCALAR_EXACT,
                                    0,   {}};
  shell_dep_graph_t graph{};
  auto predicate = [](const std::string &p) {
    return "if " + p + "; then cat p/yes; else cat p/no; fi";
  };
  auto guarded = [&](const std::string &p) {
    return "if test -v X; then " + predicate(p) + "; else cat p/absent; fi";
  };
  auto path = [](const shell_dep_graph_t &g, const std::string &p) {
    std::vector<std::string> paths;
    return shell_dep_graph_validate(&g).valid && predicate_paths(g, paths) &&
           paths == std::vector<std::string>{"/workspace/p/" + p};
  };
  auto parse = [&](const std::string &s, const shell_dep_entry_scalar_t *f) {
    return shell_dep_graph_parse_with_abstract_predicates(
        s.data(), s.size(), "/workspace", &limits, f, f ? 1u : 0u, &graph);
  };
  struct fixture {
    std::string expression;
    const shell_dep_entry_scalar_t *fact;
    const char *selected;
  };
  const fixture predicates[] = {
      {R"SAIR(test -n p"${X-}")SAIR", nullptr, "yes"},
      {R"SAIR(test -n "${X-}"s)SAIR", nullptr, "yes"},
      {R"SAIR(test 'a b'"${X-}" != a)SAIR", nullptr, "yes"},
      {R"SAIR(test "\"${X-}" != z)SAIR", nullptr, "yes"},
      {R"SAIR(test "${X-}\$" != z)SAIR", nullptr, "yes"},
      {R"SAIR(test "${X-}\`" != z)SAIR", nullptr, "yes"},
      {R"SAIR(test "${X-}\\" != z)SAIR", nullptr, "yes"},
      {R"SAIR(test "é${X-}" != z)SAIR", nullptr, "yes"},
      {R"SAIR(test "${X-}é" = z)SAIR", nullptr, "no"},
      {"test \"p\\\n${X-}\" != z", nullptr, "yes"},
      {R"SAIR(test "${X-}"' : '"${Y-}" != z)SAIR", nullptr, "yes"},
      {R"SAIR(test a"${X-}"'b'"${Y-}" != c"${Z-}")SAIR", nullptr, "yes"},
      {R"SAIR(test -v X -o p"${X-a}"'b'"${Y+b}" = "pa"'b'"${Y+b}")SAIR",
       nullptr, "yes"},
      {R"SAIR(test p"${#X}" != p0)SAIR", &nonempty, "yes"},
      {R"SAIR(test '00'"${#X}" -ge 0)SAIR", &present, "yes"},
      {R"SAIR(test '+'"${#X}" -ge 0)SAIR", &present, "yes"},
      {R"SAIR(test -n p"${X:0:1}""${Y-}")SAIR", &exact, "yes"},
      {R"SAIR(test p"${X:0:1}""${Y-}" != z)SAIR", &exact, "yes"},
      {R"SAIR(test "${Y-}"'x'"${X:0:1}" != z)SAIR", &exact, "yes"},
      {R"SAIR(test p"${X+a}" != z)SAIR", nullptr, "yes"},
  };
  for (const auto &f : predicates) {
    const auto source = predicate(f.expression);
    if (parse(source, f.fact) != SHELL_DEP_OK || !path(graph, f.selected))
      return fail("decoded abstract predicate", source);
    bool abstract = false;
    for (size_t i = 0; i < graph.sair_operation_count; ++i) {
      const auto &op = graph.sair_operations[i];
      if (op.kind == SHELL_SAIR_VALUE_COMPOSITION &&
          op.value_kind != SHELL_SAIR_VALUE_EXACT) {
        if (op.value || op.value_len)
          return fail("decoded abstract bytes fabricated", source);
        abstract = true;
      }
    }
    if (!abstract)
      return fail("decoded unknown word lost its abstraction", source);
  }
  for (
      const auto &f :
      {fixture{
           R"SAIR(case p"${X-}" in p*) cat p/yes ;; *) cat p/no ;; esac)SAIR",
           nullptr, "yes"},
       fixture{
           R"SAIR(case "${X-}"s in *s) cat p/yes ;; *) cat p/no ;; esac)SAIR",
           nullptr, "yes"},
       fixture{
           R"SAIR(case "${X-}"'x'${Y-} in ?*) cat p/yes ;; *) cat p/no ;; esac)SAIR",
           nullptr, "yes"},
       fixture{
           R"SAIR(case "${X-}"'x'"${Y-}" in ?*) cat p/yes ;; *) cat p/no ;; esac)SAIR",
           nullptr, "yes"},
       fixture{
           R"SAIR(case p"${X:0:1}""${Y-}" in p?*) cat p/yes ;; *) cat p/no ;; esac)SAIR",
           &exact, "yes"}}) {
    if (parse(f.expression, f.fact) != SHELL_DEP_OK ||
        !path(graph, f.selected) ||
        !(graph.status & SHELL_DEP_STATUS_SAIR_ABSTRACT_VALUE))
      return fail("decoded abstract selector", f.expression);
  }
  for (const auto &f :
       {fixture{R"SAIR(test p"${X-}" = p)SAIR", nullptr, ""},
        fixture{R"SAIR(test -n p"${X}")SAIR", nullptr, ""},
        fixture{R"SAIR(test -n "${X-}"p${Y-})SAIR", nullptr, ""},
        fixture{R"SAIR(test -n "${X-}"*)SAIR", nullptr, ""},
        fixture{R"SAIR(test -n "${X-}"''"${Y-}" -a yes)SAIR", nullptr, ""},
        fixture{R"SAIR(test '00'"${#X}" -eq 0)SAIR", &present, ""},
        fixture{R"SAIR(test -n p"${X:1:-1}""${Y-}")SAIR", &exact, ""},
        fixture{R"SAIR(test -n p"${X-}""${Y-}$((1/0))")SAIR", nullptr, ""}}) {
    auto source = predicate(f.expression);
    if (parse(source, f.fact) == SHELL_DEP_OK || graph.node_count ||
        graph.sair_operation_count || graph.entry_scalar_count)
      return fail("decoded ambiguous/erroneous operand admitted", source);
  }
  auto source = predicate(R"SAIR(test p"${#X}" != p0)SAIR");
  if (parse(source, &nonempty) != SHELL_DEP_OK || !path(graph, "yes"))
    return fail("decoded length mutation setup", source);
  nonempty.kind = SHELL_DEP_SCALAR_PRESENT;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("decoded proof survived weakened entry fact", source);
  nonempty.kind = SHELL_DEP_SCALAR_NONEMPTY;
  if (!shell_dep_graph_validate(&graph).valid)
    return fail("restored decoded proof rejected", source);
  source =
      R"SAIR(while test p"${X-}" != p; do for X in ''; do :; done; done; cat p/yes)SAIR";
  if (parse(source, &nonempty) != SHELL_DEP_OK || !path(graph, "yes"))
    return fail("decoded guard after rebinding", source);
  unsigned visits = 0;
  for (size_t i = 0; i < graph.sair_operation_count; ++i)
    visits += graph.sair_operations[i].kind == SHELL_SAIR_PREDICATE_EVALUATION;
  if (visits != 2)
    return fail("decoded guard visit count", source);

  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t caps[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(8192, caps[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  struct partition_fixture {
    std::string source;
    std::vector<std::string> literals;
    const char *absent, *empty;
  };
  const partition_fixture partitions[] = {
      {predicate(R"SAIR(test p"${X-}"s = pabs)SAIR"), {"ab"}, "no", "no"},
      {predicate(R"SAIR(test 'a b'"${X-}" = 'a bx')SAIR"), {"x"}, "no", "no"},
      {predicate(R"SAIR(test "é${X-}" = éabc)SAIR"), {"abc"}, "no", "no"},
      {predicate(R"SAIR(test "${X-}\$" = 'abc$')SAIR"), {"abc"}, "no", "no"},
      {R"SAIR(case p"${X-}"s in pabs) cat p/yes ;; *) cat p/no ;; esac)SAIR",
       {"ab"},
       "no",
       "no"},
      {guarded(R"SAIR(test p"${X#a}"s = pbs)SAIR"),
       {"b", "ab"},
       "absent",
       "no"},
      {guarded(R"SAIR(test -z "${X#a}"'')SAIR"), {"a"}, "absent", "yes"},
      {guarded(R"SAIR(test '0'"${#X}" -eq 0)SAIR"), {}, "absent", "yes"},
  };
  for (const auto &f : partitions) {
    size_t count = 0;
    if (shell_dep_graph_parse_abstract_entry_auto_partition(
            f.source.data(), f.source.size(), "/workspace", caps, nullptr, 0,
            "X", 1, cases.data(), &count) != SHELL_DEP_OK ||
        count != f.literals.size() + 3 || !path(cases[0].graph, f.absent) ||
        !path(cases[1].graph, f.empty) || !path(cases[count - 1].graph, "no"))
      return fail("decoded affix exhaustive partition", f.source);
    for (size_t i = 0; i < f.literals.size(); ++i) {
      const auto &fact = cases[i + 2].facts[0];
      if (fact.kind != SHELL_DEP_SCALAR_EXACT || !fact.value ||
          std::string(fact.value, fact.value_len) != f.literals[i] ||
          !path(cases[i + 2].graph, "yes"))
        return fail("decoded affix exact partition literal", f.source);
    }
    auto &residual = cases[count - 1].facts[0];
    if (f.literals.empty()) {
      if (residual.kind != SHELL_DEP_SCALAR_NONEMPTY)
        return fail("unexpected decoded hint", f.source);
      continue;
    }
    if (residual.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES ||
        residual.additional_exclusion_count + 1 != f.literals.size() ||
        std::string(residual.value, residual.value_len) != f.literals[0])
      return fail("decoded residual exclusions", f.source);
    for (size_t i = 1; i < f.literals.size(); ++i)
      if (std::string(residual.additional_exclusions[i - 1].value,
                      residual.additional_exclusions[i - 1].value_len) !=
          f.literals[i])
        return fail("decoded residual exclusion bytes", f.source);
    auto saved = residual;
    residual = nonempty;
    if (shell_dep_graph_validate(&cases[count - 1].graph).valid)
      return fail("decoded residual survived exclusion removal", f.source);
    residual = saved;
    if (!shell_dep_graph_validate(&cases[count - 1].graph).valid)
      return fail("restored decoded residual rejected", f.source);
  }
  source = predicate(R"SAIR(test p"${X-}" = p)SAIR");
  shell_dep_entry_analysis_t analysis;
  if (shell_dep_graph_parse_abstract_entry_or_source(
          source.data(), source.size(), "/workspace", &limits, nullptr, 0,
          &graph, &analysis) != SHELL_DEP_OK ||
      analysis != SHELL_DEP_ENTRY_SOURCE_ONLY || graph.sair_operation_count ||
      graph.entry_scalar_count || !shell_dep_graph_validate(&graph).valid)
    return fail("decoded ambiguous source-only fallback", source);
  return true;
}

bool error_identity_partitions_and_utf8_patterns(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_graph_t graph{};
  auto exact = [](const char *name, const char *value) {
    return shell_dep_entry_scalar_t{name,
                                    value,
                                    static_cast<uint32_t>(strlen(name)),
                                    value ? static_cast<uint32_t>(strlen(value))
                                          : 0,
                                    SHELL_DEP_SCALAR_EXACT,
                                    0,
                                    {}};
  };
  const shell_dep_entry_scalar_t present = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  const shell_dep_entry_scalar_t nonempty = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
  const shell_dep_entry_scalar_t excluded = {
      "x", "a", 1, 1, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 0, {}};
  const auto absent = exact("x", nullptr), empty = exact("x", "");
  const auto a = exact("x", "a"), b = exact("x", "b");
  const auto utf8 = exact("x", "éaé"), arithmetic = exact("x", "é2é");
  const auto malformed = exact("x", "éa\xff");
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *fact) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, fact, fact ? 1 : 0,
        &graph);
  };
  auto path = [](const shell_dep_graph_t &g, const char *expected) {
    std::vector<std::string> paths;
    return shell_dep_graph_validate(&g).valid && predicate_paths(g, paths) &&
           paths == std::vector<std::string>{std::string("/workspace/p/") +
                                             expected};
  };
  struct fixture {
    const char *source;
    const shell_dep_entry_scalar_t *fact;
    const char *expected;
  };
  const fixture positives[] = {
      // A total error expansion is an identity on the nonempty category.
      {R"SAIR(if test "${x?required}${x}" = ab; then cat p/yes; else cat p/no; fi)SAIR",
       &nonempty, "no"},
      {R"SAIR(if test "${x:?required}${x}" = aa; then cat p/yes; else cat p/no; fi)SAIR",
       &excluded, "no"},
      {R"SAIR(if test "$x${x:?required}" = ab; then cat p/yes; else cat p/no; fi)SAIR",
       &nonempty, "no"},
      // Positive ASCII sets consume one byte in either locale mode.
      {R"SAIR(case "${x#é[ab]*}" in é) cat p/yes;; *) cat p/no;; esac)SAIR",
       &utf8, "yes"},
      {R"SAIR(case "${x%%[ab]*é}" in é) cat p/yes;; *) cat p/no;; esac)SAIR",
       &utf8, "yes"},
      {R"SAIR(case "$x" in é[ab]*é) cat p/yes;; *) cat p/no;; esac)SAIR", &utf8,
       "yes"},
      {R"SAIR(case "$x" in é[bc]*é) cat p/no;; *) cat p/yes;; esac)SAIR", &utf8,
       "yes"},
      {R"SAIR(case ${x:+éaé} in ''|é[ab]*é) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr, "yes"},
      // Quote-aware literal runs, including invariant ANSI-C byte escapes.
      {R"SAIR(case "$x" in é*"a"*é) cat p/yes;; *) cat p/no;; esac)SAIR", &utf8,
       "yes"},
      {R"SAIR(case "$x" in $'\xc3\xa9'*a*é) cat p/yes;; *) cat p/no;; esac)SAIR",
       &utf8, "yes"},
      {R"SAIR(case "$x" in é*$((1+1))*é) cat p/yes;; *) cat p/no;; esac)SAIR",
       &arithmetic, "yes"},
      {R"SAIR(case ${x:+é2é} in ''|é*$((1+1))*é) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr, "yes"},
      // Skipping is not matching. A protected parenthesis is not extglob.
      {R"SAIR(case ${x-} in *|"("[a-z]")") cat p/yes;; esac)SAIR", nullptr,
       "yes"},
      {R"SAIR(case ${x-} in *) ;& "("[a-z]")") cat p/yes;; esac)SAIR", nullptr,
       "yes"},
      {R"SAIR(case ${x-} in *|$'a'"${y:?required}") cat p/yes;; esac)SAIR",
       nullptr, "yes"},
      {R"SAIR(case ${x-} in *) ;& $'a'"${y:?required}") cat p/yes;; esac)SAIR",
       nullptr, "yes"},
      // The corrected fast path still accepts explicit byte escapes.
      {R"SAIR(case "$x" in $'\xc3\xa9'*) cat p/yes;; *) cat p/no;; esac)SAIR",
       &utf8, "yes"},
  };
  for (const auto &f : positives) {
    const std::string source = f.source;
    if (parse(source, f.fact) != SHELL_DEP_OK || !path(graph, f.expected))
      return fail("round 11 admitted proof", source);
    if (source.find("${y") != std::string::npos)
      for (uint32_t i = 0; i < graph.sair_operation_count; ++i) {
        const auto &op = graph.sair_operations[i];
        if (op.kind == SHELL_SAIR_SCALAR_READ && op.value_len == 1 &&
            op.value[0] == 'y')
          return fail("skipped ANSI-C pattern scalar read", source);
      }
  }
  const fixture negatives[] = {
      // An error operator is not total on missing or insufficient facts.
      {positives[0].source, nullptr, nullptr},
      {positives[1].source, &present, nullptr},
      {positives[1].source, &nonempty, nullptr},
      {positives[1].source, &empty, nullptr},
      {positives[3].source, &malformed, nullptr},
      {positives[3].source, &present, nullptr},
      {positives[5].source, &malformed, nullptr},
      // A negated ASCII set alongside UTF-8 literals is now admitted when
      // both modes agree. This last set consumes é only in UTF-8 mode.
      {R"SAIR(case "$x" in éa[!b]) cat p/yes;; *) cat p/no;; esac)SAIR", &utf8,
       nullptr},
      {R"SAIR(case "$x" in é[é]*é) cat p/yes;; *) cat p/no;; esac)SAIR", &utf8,
       nullptr},
      {R"SAIR(case "$x" in é*"a"*é) cat p/yes;; *) cat p/no;; esac)SAIR",
       &malformed, nullptr},
      {R"SAIR(case "$x" in $'\u00e9'*) cat p/yes;; *) cat p/no;; esac)SAIR",
       &utf8, nullptr},
      {R"SAIR(case "$x" in $'\u00e9'*a*) cat p/yes;; *) cat p/no;; esac)SAIR",
       &utf8, nullptr},
      {R"SAIR(case "$x" in $'\U000000e9'*) cat p/yes;; *) cat p/no;; esac)SAIR",
       &utf8, nullptr},
      {R"SAIR(case "$x" in $'\u00e9'*) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr, nullptr},
      {R"SAIR(case ${x-} in *) cat p/yes ;;& "("[a-z]")") cat p/no;; esac)SAIR",
       nullptr, nullptr},
      {R"SAIR(case ${x-} in *) cat p/yes ;;& $'a'"${y:?required}") cat p/no;; esac)SAIR",
       nullptr, nullptr},
      {R"SAIR(case ${x-} in *|$'a'"$(cat p/no)") cat p/yes;; esac)SAIR",
       nullptr, nullptr},
      {R"SAIR(case ${x-} in *|@("a")) cat p/yes;; esac)SAIR", nullptr, nullptr},
  };
  for (const auto &f : negatives) {
    const std::string source = f.source;
    if (parse(source, f.fact) == SHELL_DEP_OK || graph.node_count ||
        graph.edge_count || graph.sair_operation_count ||
        graph.scalar_assignment_count || graph.entry_scalar_count)
      return fail("round 11 unsafe specialization", source);
  }
  // Refine wholly unknown selectors. Their dependency must remain fixed.
  for (size_t i : {7u, 11u, 12u, 13u, 14u, 15u}) {
    const std::string source = positives[i].source;
    for (const auto *fact :
         {&absent, &empty, &a, &b, &utf8, &malformed, &present, &nonempty})
      if (parse(source, fact) != SHELL_DEP_OK || !path(graph, "yes"))
        return fail("round 11 unknown environment refinement", source);
  }
  // A byte-escaped, fixed UTF-8 prefix can become locale-dependent while
  // retaining the same source span. The old journal must not validate.
  std::string source = positives[16].source;
  if (parse(source, &utf8) != SHELL_DEP_OK || !path(graph, "yes"))
    return fail("Unicode case mutation setup", source);
  const std::string fixed = R"SAIR($'\xc3\xa9')SAIR";
  const std::string varying = R"SAIR($'\u00e9''')SAIR";
  const size_t at = source.find(fixed);
  if (at == std::string::npos || fixed.size() != varying.size())
    return false;
  memcpy(&source[at], varying.data(), varying.size());
  if (shell_dep_graph_validate(&graph).valid)
    return fail("locale-dependent case accepted by journal replay", source);
  source = positives[1].source;
  if (parse(source, &excluded) != SHELL_DEP_OK || !path(graph, "no"))
    return fail("error identity mutation setup", source);
  graph.entry_scalars = &nonempty;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("error identity survived exclusion removal", source);
  source =
      R"SAIR(case ${x-} in *) cat p/yes;; $'a'"${y:?required}") cat p/no;; esac)SAIR";
  if (parse(source, nullptr) != SHELL_DEP_OK || !path(graph, "yes"))
    return fail("skipped ANSI-C mutation setup", source);
  memcpy(&source[source.find(";; ")], ";;&", 3);
  if (shell_dep_graph_validate(&graph).valid)
    return fail("now-reached ANSI-C pattern accepted", source);
  source = positives[5].source;
  if (parse(source, &utf8) != SHELL_DEP_OK || !path(graph, "yes"))
    return fail("UTF-8 set mutation setup", source);
  memcpy(&source[source.find("[ab]")], "[bc]", 4);
  if (shell_dep_graph_validate(&graph).valid)
    return fail("stale UTF-8 set proof", source);

  // Discover exhaustive partitions, not just the successful exact hint.
  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t caps[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(8192, caps[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  struct partition_fixture {
    const char *source, *name, *absent, *empty;
  };
  const partition_fixture partitions[] = {
      {R"SAIR(if test -v x; then if test "${x?required}" = a; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       "x", "absent", "no"},
      {R"SAIR(if test -n "${x-}"; then if test "${x:?required}" = a; then cat p/yes; else cat p/no; fi; else cat p/empty; fi)SAIR",
       "x", "empty", "empty"},
      {R"SAIR(if test -n "${x-}"; then if test "${x:?required}${x}" = aa; then cat p/yes; else cat p/no; fi; else cat p/empty; fi)SAIR",
       "x", "empty", "empty"},
      {"if test -v MODE; then if test \"${MO\\\nDE}\" = a; then cat p/yes; "
       "else cat p/no; fi; else cat p/absent; fi",
       "MODE", "absent", "no"},
      {"case ${MO\\\nDE-} in a) cat p/yes;; *) cat p/no;; esac", "MODE", "no",
       "no"},
      {"case ${MO\\\nDE-}${MODE-} in aa) cat p/yes;; *) cat p/no;; esac",
       "MODE", "no", "no"},
  };
  for (const auto &f : partitions) {
    source = f.source;
    size_t count = 0;
    if (shell_dep_graph_parse_abstract_entry_auto_partition(
            source.data(), source.size(), "/workspace", caps, nullptr, 0,
            f.name, strlen(f.name), cases.data(), &count) != SHELL_DEP_OK ||
        count != 4 || !path(cases[0].graph, f.absent) ||
        !path(cases[1].graph, f.empty) || !path(cases[2].graph, "yes") ||
        !path(cases[3].graph, "no"))
      return fail("round 11 exhaustive automatic partition", source);
    const auto &hint = cases[2].facts[0];
    auto &residual = cases[3].facts[0];
    if (hint.kind != SHELL_DEP_SCALAR_EXACT || hint.value_len != 1 ||
        hint.value[0] != 'a' ||
        residual.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES ||
        residual.value_len != 1 || residual.value[0] != 'a' ||
        residual.additional_exclusion_count)
      return fail("round 11 automatic partition inventory", source);
    const auto saved = residual;
    residual.kind = SHELL_DEP_SCALAR_NONEMPTY;
    residual.value = nullptr;
    residual.value_len = 0;
    if (shell_dep_graph_validate(&cases[3].graph).valid)
      return fail("round 11 residual accepted without exclusion", source);
    residual = saved;
    if (!shell_dep_graph_validate(&cases[3].graph).valid)
      return fail("round 11 restored residual rejected", source);
  }
  // Discovery cannot make a failing expansion total. Publish no partial
  // partition when the absent or empty category reaches an error operator.
  for (
      const char *raw :
      {R"SAIR(if test "${x?required}" = a; then cat p/yes; else cat p/no; fi)SAIR",
       R"SAIR(if test -v x; then if test "${x:?required}" = a; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR"}) {
    source = raw;
    size_t count = 99;
    if (shell_dep_graph_parse_abstract_entry_auto_partition(
            source.data(), source.size(), "/workspace", caps, nullptr, 0, "x",
            1, cases.data(), &count) == SHELL_DEP_OK ||
        count)
      return fail("round 11 partial partition publication", source);
    for (const auto &item : cases)
      if (item.graph.node_count || item.graph.sair_operation_count ||
          item.graph.entry_scalar_count)
        return fail("round 11 failed partition graph retained", source);
  }
  return true;
}

bool utf8_abstract_nullness_and_skipped_patterns(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_graph_t graph{};
  auto exact = [](const char *value) {
    return shell_dep_entry_scalar_t{"x",
                                    value,
                                    1,
                                    value ? static_cast<uint32_t>(strlen(value))
                                          : 0,
                                    SHELL_DEP_SCALAR_EXACT,
                                    0,
                                    {}};
  };
  const shell_dep_entry_scalar_t present = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  const shell_dep_entry_scalar_t nonempty = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
  const shell_dep_entry_scalar_t excluded = {
      "x", "é", 1, 2, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 0, {}};
  const auto absent = exact(nullptr), empty = exact("");
  const auto e = exact("é"), ee = exact("éé"), a = exact("a");
  const auto malformed = exact("\xff"), mixed = exact("é\xff"),
             aa = exact("aa");
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *fact) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, fact, fact ? 1 : 0,
        &graph);
  };
  auto path = [](const shell_dep_graph_t &g, const char *expected) {
    std::vector<std::string> paths;
    return shell_dep_graph_validate(&g).valid && predicate_paths(g, paths) &&
           paths == std::vector<std::string>{std::string("/workspace/p/") +
                                             expected};
  };
  struct fixture {
    const char *source;
    const shell_dep_entry_scalar_t *fact;
    const char *expected;
  };
  const fixture positives[] = {
      // A literal UTF-8 trim can erase a nonempty value only if the
      // entire input is that literal. Exact malformed matching is not needed.
      {R"SAIR(if test -n "${x#é}"; then cat p/yes; else cat p/no; fi)SAIR",
       &excluded, "yes"},
      {R"SAIR(if test -n "${x%%é}"; then cat p/yes; else cat p/no; fi)SAIR",
       &excluded, "yes"},
      {R"SAIR(case "${x#é}" in *) cat p/yes;; esac)SAIR", &present, "yes"},
      {R"SAIR(if test -n "${x#é}${x%å}"; then cat p/yes; else cat p/no; fi)SAIR",
       &nonempty, "yes"},
      // Replacement preserves nonemptiness unless it can delete the input.
      {R"SAIR(if test -n "${x//é/b}"; then cat p/yes; else cat p/no; fi)SAIR",
       &nonempty, "yes"},
      {R"SAIR(if test "${x//é/é}" = "$x"; then cat p/yes; else cat p/no; fi)SAIR",
       &present, "yes"},
      {R"SAIR(if test -n "${x/é/}"; then cat p/yes; else cat p/no; fi)SAIR",
       &excluded, "yes"},
      {R"SAIR(if test -n "${x//é/}${x//å/}"; then cat p/yes; else cat p/no; fi)SAIR",
       &nonempty, "yes"},
      // Only ASCII-insensitive patterns use the byte-affix machine.
      {R"SAIR(case "é${x-}" in a*) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr, "no"},
      {R"SAIR(case "${x-}é" in *a) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr, "no"},
      {R"SAIR(case "éa${x-}" in *[ab]*) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr, "yes"},
      {R"SAIR(case "é${x:0:1}" in *aa*) cat p/yes;; *) cat p/no;; esac)SAIR",
       &present, "no"},
      {R"SAIR(case "é${x:0:2}" in *aaa*) cat p/yes;; *) cat p/no;; esac)SAIR",
       &present, "no"},
      {R"SAIR(case "é${x-}" in a*|b*) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr, "no"},
      {R"SAIR(case "${x-}aé" in *a*) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr, "yes"},
      // In each of these the skipped word has no runtime value or read.
      {R"SAIR(case ${x-} in *|~) cat p/yes;; esac)SAIR", nullptr, "yes"},
      {R"SAIR(case ${x-} in *) ;& ~/${y:?required}) cat p/yes;; esac)SAIR",
       nullptr, "yes"},
      {R"SAIR(case ${x-} in *|$'\u00e9'"${y:?required}") cat p/yes;; esac)SAIR",
       nullptr, "yes"},
      {R"SAIR(case ${x-} in *|"$((1/0))") cat p/yes;; esac)SAIR", nullptr,
       "yes"},
      {R"SAIR(case ${x-} in *|"$((y+1))") cat p/yes;; esac)SAIR", nullptr,
       "yes"},
      {R"SAIR(case ${x-} in *) ;& "$((y+1))") cat p/yes;; esac)SAIR", nullptr,
       "yes"},
  };
  for (const auto &f : positives) {
    const std::string source = f.source;
    if (parse(source, f.fact) != SHELL_DEP_OK || !path(graph, f.expected))
      return fail("round 12 admitted proof", source);
    if (source.find("${y") != std::string::npos ||
        source.find("$((y") != std::string::npos ||
        source.find('~') != std::string::npos)
      for (uint32_t i = 0; i < graph.sair_operation_count; ++i) {
        const auto &op = graph.sair_operations[i];
        if (op.kind == SHELL_SAIR_SCALAR_READ &&
            (op.value_len != 1 || op.value[0] != 'x'))
          return fail("round 12 skipped pattern read", source);
      }
  }
  const fixture negatives[] = {
      {positives[0].source, &nonempty, nullptr},
      {positives[0].source, &present, nullptr},
      {positives[0].source, nullptr, nullptr},
      {positives[2].source, &malformed, nullptr},
      {positives[3].source, &present, nullptr},
      {positives[4].source, &present, nullptr},
      {positives[5].source, nullptr, nullptr},
      {positives[6].source, &nonempty, nullptr},
      {positives[7].source, &present, nullptr},
      // A single exclusion cannot rule out every positive repetition.
      {R"SAIR(if test -n "${x//é/}"; then cat p/yes; else cat p/no; fi)SAIR",
       &excluded, nullptr},
      // Do not mistake the byte length of a UTF-8 literal for its character
      // count. With x=é, both terms can be empty in UTF-8 mode.
      {R"SAIR(if test -n "${x#é}${x: -2}"; then cat p/yes; else cat p/no; fi)SAIR",
       &nonempty, nullptr},
      {R"SAIR(if test -n "${x//é/}${x: -2}"; then cat p/yes; else cat p/no; fi)SAIR",
       &nonempty, nullptr},
      {R"SAIR(case "${x##é*}" in *) cat p/yes;; esac)SAIR", &present, nullptr},
      {R"SAIR(case "${x/é/b}" in *) cat p/yes;; esac)SAIR", &mixed, nullptr},
      {R"SAIR(case "é${x-}" in ??) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr, nullptr},
      {R"SAIR(case "é${x-}" in *a*) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr, nullptr},
      {R"SAIR(case "é${x:0:2}" in *aa*) cat p/yes;; *) cat p/no;; esac)SAIR",
       &present, nullptr},
      {R"SAIR(case ${x-} in ~) cat p/yes;; *) cat p/no;; esac)SAIR", nullptr,
       nullptr},
      {R"SAIR(case ${x-} in *) cat p/yes;;& ~/${y:?required}) cat p/no;; esac)SAIR",
       nullptr, nullptr},
      {R"SAIR(case ${x-} in *) cat p/yes;;& $'\u00e9'"${y:?required}") cat p/no;; esac)SAIR",
       nullptr, nullptr},
      {R"SAIR(case ${x-} in *) cat p/yes;;& "$((1/0))") cat p/no;; esac)SAIR",
       nullptr, nullptr},
      {R"SAIR(case ${x-} in *) cat p/yes;;& "$((y+1))") cat p/no;; esac)SAIR",
       nullptr, nullptr},
      {R"SAIR(case ${x-} in *|"$((y=1))") cat p/yes;; esac)SAIR", nullptr,
       nullptr},
      {R"SAIR(case ${x-} in *|"$((++y))") cat p/yes;; esac)SAIR", nullptr,
       nullptr},
      {R"SAIR(case ${x-} in *|"${y:=a}") cat p/yes;; esac)SAIR", nullptr,
       nullptr},
      {R"SAIR(case ${x-} in *|"$(cat p/no)") cat p/yes;; esac)SAIR", nullptr,
       nullptr},
  };
  for (const auto &f : negatives) {
    const std::string source = f.source;
    if (parse(source, f.fact) == SHELL_DEP_OK || graph.node_count ||
        graph.edge_count || graph.sair_operation_count ||
        graph.scalar_assignment_count || graph.entry_scalar_count)
      return fail("round 12 unsafe specialization", source);
  }
  // Refine wholly unknown case selectors, including malformed bytes.
  for (size_t i : {8u, 9u, 10u, 13u, 14u, 15u, 16u, 17u, 18u, 19u, 20u}) {
    const std::string source = positives[i].source;
    for (const auto *fact : {&absent, &empty, &e, &ee, &a, &malformed, &mixed,
                             &aa, &present, &nonempty})
      if (parse(source, fact) != SHELL_DEP_OK ||
          !path(graph, positives[i].expected))
        return fail("round 12 unknown entry refinement", source);
  }
  // Mutate retained facts, pattern anchors and the ASCII substring bound.
  std::string source = positives[0].source;
  if (parse(source, &excluded) != SHELL_DEP_OK || !path(graph, "yes"))
    return fail("UTF-8 trim exclusion mutation setup", source);
  graph.entry_scalars = &nonempty;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("UTF-8 trim survived removal of exclusion", source);
  source = positives[6].source;
  if (parse(source, &excluded) != SHELL_DEP_OK || !path(graph, "yes"))
    return fail("UTF-8 replacement exclusion mutation setup", source);
  graph.entry_scalars = &nonempty;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("UTF-8 replacement survived removal of exclusion", source);
  source = positives[7].source;
  if (parse(source, &nonempty) != SHELL_DEP_OK || !path(graph, "yes"))
    return fail("UTF-8 deletion correlation mutation setup", source);
  memcpy(&source[source.find("å")], "é", 2);
  if (shell_dep_graph_validate(&graph).valid)
    return fail("stale UTF-8 deletion disjointness", source);
  source = positives[8].source;
  if (parse(source, nullptr) != SHELL_DEP_OK || !path(graph, "no"))
    return fail("non-ASCII affix mutation setup", source);
  memcpy(&source[source.find("é")], "ab", 2);
  if (shell_dep_graph_validate(&graph).valid)
    return fail("stale non-ASCII affix proof", source);
  source = positives[11].source;
  if (parse(source, &present) != SHELL_DEP_OK || !path(graph, "no"))
    return fail("non-ASCII bounded affix mutation setup", source);
  source[source.find(":0:1") + 3] = '2';
  if (shell_dep_graph_validate(&graph).valid)
    return fail("stale ASCII substring bound", source);
  // Retest changes make formerly skipped patterns reachable. Replay must
  // not reuse the original proof even though the source span is unchanged.
  for (const char *pattern :
       {"~", R"SAIR($'\u00e9'"${y:?required}")SAIR", R"SAIR("$((1/0))")SAIR",
        R"SAIR("$((y+1))")SAIR"}) {
    source = std::string("case ${x-} in *) cat p/yes;; ") + pattern +
             ") cat p/no;; esac";
    if (parse(source, nullptr) != SHELL_DEP_OK || !path(graph, "yes"))
      return fail("skipped pattern mutation setup", source);
    memcpy(&source[source.find(";; ")], ";;&", 3);
    if (shell_dep_graph_validate(&graph).valid)
      return fail("now-reached unsupported pattern accepted", source);
  }
  // A finite necessary empty-input language can discover an exhaustive
  // entry partition without claiming an exact matcher on malformed inputs.
  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t caps[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(8192, caps[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  const char *partition_sources[] = {
      R"SAIR(if test -v x; then if test -z "${x#é}"; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
      R"SAIR(if test -v x; then if test -z "${x/é/}"; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
      R"SAIR(if test -v x; then if test -z "${x#é}${x%é}"; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
      R"SAIR(if test -v x; then if test -z "${x#é}${x/é/}"; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
      R"SAIR(if test -v x; then case "${x#é}" in '') cat p/yes;; *) cat p/no;; esac; else cat p/absent; fi)SAIR",
  };
  for (const char *raw : partition_sources) {
    source = raw;
    size_t count = 0;
    if (shell_dep_graph_parse_abstract_entry_auto_partition(
            source.data(), source.size(), "/workspace", caps, nullptr, 0, "x",
            1, cases.data(), &count) != SHELL_DEP_OK ||
        count != 4 || !path(cases[0].graph, "absent") ||
        !path(cases[1].graph, "yes") || !path(cases[2].graph, "yes") ||
        !path(cases[3].graph, "no"))
      return fail("round 12 exhaustive UTF-8 partition", source);
    const auto &hint = cases[2].facts[0];
    auto &residual = cases[3].facts[0];
    if (hint.kind != SHELL_DEP_SCALAR_EXACT || hint.value_len != 2 ||
        memcmp(hint.value, "é", 2) ||
        residual.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES ||
        residual.value_len != 2 || memcmp(residual.value, "é", 2) ||
        residual.additional_exclusion_count)
      return fail("round 12 UTF-8 partition inventory", source);
    const auto saved = residual;
    residual.kind = SHELL_DEP_SCALAR_NONEMPTY;
    residual.value = nullptr;
    residual.value_len = 0;
    if (shell_dep_graph_validate(&cases[3].graph).valid)
      return fail("round 12 UTF-8 residual survived exclusion removal", source);
    residual = saved;
    if (!shell_dep_graph_validate(&cases[3].graph).valid)
      return fail("round 12 restored UTF-8 residual rejected", source);
  }
  source =
      R"SAIR(if test -v x; then if test -n "${x#é}${x%å}"; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR";
  size_t count = 0;
  if (shell_dep_graph_parse_abstract_entry_auto_partition(
          source.data(), source.size(), "/workspace", caps, nullptr, 0, "x", 1,
          cases.data(), &count) != SHELL_DEP_OK ||
      count != 3 || !path(cases[0].graph, "absent") ||
      !path(cases[1].graph, "no") || !path(cases[2].graph, "yes") ||
      cases[2].facts[0].kind != SHELL_DEP_SCALAR_NONEMPTY)
    return fail("round 12 correlated UTF-8 partition", source);
  // Global deletion can erase arbitrarily many repetitions; one literal
  // exclusion is not an exhaustive partition for that predicate.
  source =
      R"SAIR(if test -v x; then if test -z "${x//é/}"; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR";
  count = 99;
  if (shell_dep_graph_parse_abstract_entry_auto_partition(
          source.data(), source.size(), "/workspace", caps, nullptr, 0, "x", 1,
          cases.data(), &count) == SHELL_DEP_OK ||
      count)
    return fail("round 12 incomplete repetition partition published", source);
  for (const auto &item : cases)
    if (item.graph.node_count || item.graph.sair_operation_count ||
        item.graph.entry_scalar_count)
      return fail("round 12 failed partition retained graph", source);
  return true;
}

bool utf8_finite_inverses_and_unknown_continued_names(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  shell_dep_graph_t graph{};
  const shell_dep_entry_scalar_t present = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  const shell_dep_entry_scalar_t nonempty = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
  auto exclusion = [](const char *first, const char *second = nullptr) {
    shell_dep_entry_scalar_t fact = {"x",
                                     first,
                                     1,
                                     static_cast<uint32_t>(strlen(first)),
                                     SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES,
                                     0,
                                     {}};
    if (second) {
      fact.additional_exclusion_count = 1;
      fact.additional_exclusions[0] = {second,
                                       static_cast<uint32_t>(strlen(second))};
    }
    return fact;
  };
  const auto not_e = exclusion("é"), not_ee = exclusion("éé");
  const auto not_b = exclusion("b"), not_b_e = exclusion("b", "é");
  const auto not_ea = exclusion("éa"), not_ea_eb = exclusion("éa", "éb");
  const shell_dep_entry_scalar_t malformed = {
      "x", "\xc3\xa9\xff", 1, 3, SHELL_DEP_SCALAR_EXACT, 0, {}};
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *fact) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, fact, fact ? 1 : 0,
        &graph);
  };
  auto path = [](const shell_dep_graph_t &g, const char *expected) {
    std::vector<std::string> paths;
    return shell_dep_graph_validate(&g).valid && predicate_paths(g, paths) &&
           paths == std::vector<std::string>{std::string("/workspace/p/") +
                                             expected};
  };
  struct fixture {
    const char *source;
    const shell_dep_entry_scalar_t *fact;
    const char *expected;
  };
  const fixture positives[] = {
      // Fixed-width UTF-8 literal trim preimages, including nonempty output.
      {R"SAIR(if test "${x#é}" = é; then cat p/yes; else cat p/no; fi)SAIR",
       &not_ee, "no"},
      {R"SAIR(if test "${x%é}" = é; then cat p/yes; else cat p/no; fi)SAIR",
       &not_ee, "no"},
      // First, anchored and global literal replacement use different inverses.
      {R"SAIR(if test "${x/é/b}" = b; then cat p/yes; else cat p/no; fi)SAIR",
       &not_b_e, "no"},
      {R"SAIR(if test "${x/#é/b}" = b; then cat p/yes; else cat p/no; fi)SAIR",
       &not_b_e, "no"},
      {R"SAIR(if test "${x/%é/b}" = b; then cat p/yes; else cat p/no; fi)SAIR",
       &not_b_e, "no"},
      {R"SAIR(if test "${x//é/b}" = b; then cat p/yes; else cat p/no; fi)SAIR",
       &not_b_e, "no"},
      {R"SAIR(if test "${x//é/b}" = é; then cat p/yes; else cat p/no; fi)SAIR",
       &present, "no"},
      // A shortest free-end star cannot increase the necessary trim width.
      {R"SAIR(if test -n "${x#é*}"; then cat p/yes; else cat p/no; fi)SAIR",
       &not_e, "yes"},
      {R"SAIR(if test -n "${x%*é}"; then cat p/yes; else cat p/no; fi)SAIR",
       &not_e, "yes"},
      // All members, not just one of the finite set, must be excluded.
      {R"SAIR(if test -n "${x#é[ab]}"; then cat p/yes; else cat p/no; fi)SAIR",
       &not_ea_eb, "yes"},
      {R"SAIR(if test -n "${x%%é[ab]}"; then cat p/yes; else cat p/no; fi)SAIR",
       &not_ea_eb, "yes"},
      {R"SAIR(case ${x-} in é[ab]) cat p/yes;; *) cat p/no;; esac)SAIR",
       &not_ea_eb, "no"},
      {R"SAIR(case "é${x-}" in a[b]) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr, "no"},
      // With no binding, the continued spelling identifies the same unknown
      // axis as the contiguous spelling. It is not treated as an absent fact.
      {"case ${MO\\\nDE:+a} in ''|a) cat p/yes;; esac", nullptr, "yes"},
      {"case \"${MO\\\nDE:+a}${MODE:+b}\" in ''|ab) cat p/yes;; *) cat p/no;; "
       "esac",
       nullptr, "yes"},
      {"if test \"${MO\\\nDE:+a}${MODE:+b}\" != a; then cat p/yes; else cat "
       "p/no; fi",
       nullptr, "yes"},
  };
  for (const auto &f : positives) {
    const std::string source = f.source;
    if (parse(source, f.fact) != SHELL_DEP_OK || !path(graph, f.expected))
      return fail("round 13 admitted proof", source);
    if (source.find("MO\\\nDE") != std::string::npos) {
      unsigned reads = 0;
      for (size_t i = 0; i < graph.sair_operation_count; ++i) {
        const auto &op = graph.sair_operations[i];
        if (op.kind == SHELL_SAIR_SCALAR_READ) {
          ++reads;
          if (op.value_len != 4 || memcmp(op.value, "MODE", 4))
            return fail("round 13 logical continued name", source);
        }
      }
      if (!reads)
        return fail("round 13 missing continued-name read", source);
    }
  }
  const fixture negatives[] = {
      {positives[0].source, &nonempty, nullptr},
      {positives[1].source, &present, nullptr},
      {positives[2].source, &not_b, nullptr},
      {positives[3].source, &not_b, nullptr},
      {positives[4].source, &not_b, nullptr},
      {positives[5].source, &not_b, nullptr},
      {positives[6].source, nullptr, nullptr},
      {positives[7].source, &nonempty, nullptr},
      {positives[8].source, &nonempty, nullptr},
      {positives[9].source, &not_ea, nullptr},
      {positives[10].source, &not_ea, nullptr},
      {positives[11].source, &not_ea, nullptr},
      {R"SAIR(case "${x##é*}" in *) cat p/yes;; esac)SAIR", &present, nullptr},
      {R"SAIR(case "${x#é*}" in *) cat p/yes;; esac)SAIR", &malformed, nullptr},
      {R"SAIR(if test -n "${x//é/}"; then cat p/yes; else cat p/no; fi)SAIR",
       &not_e, nullptr},
      {"case ${MO\\\nDE} in *) cat p/yes;; esac", nullptr, nullptr},
      {"case \"${MO\\\nDE:+a}${MODX:+b}\" in ''|ab) cat p/yes;; *) cat p/no;; "
       "esac",
       nullptr, nullptr},
      {"case ${BA\\\nSHOPTS:+a} in ''|a) cat p/yes;; esac", nullptr, nullptr},
  };
  for (const auto &f : negatives) {
    const std::string source = f.source;
    if (parse(source, f.fact) == SHELL_DEP_OK || graph.node_count ||
        graph.edge_count || graph.sair_operation_count ||
        graph.scalar_assignment_count || graph.entry_scalar_count)
      return fail("round 13 unsafe specialization", source);
  }
  // Refine wholly unknown logical names under all entry categories.
  const shell_dep_entry_scalar_t refinements[] = {
      {"MODE", nullptr, 4, 0, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"MODE", "", 4, 0, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"MODE", "é", 4, 2, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"MODE", "\xff", 4, 1, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"MODE", nullptr, 4, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}},
      {"MODE", nullptr, 4, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}},
      {"MODE", nullptr, 4, 0, SHELL_DEP_SCALAR_NULLISH, 0, {}},
  };
  for (size_t i : {13u, 14u, 15u}) {
    const std::string source = positives[i].source;
    for (const auto &fact : refinements)
      if (parse(source, &fact) != SHELL_DEP_OK || !path(graph, "yes"))
        return fail("round 13 continued-name refinement", source);
  }
  for (size_t i : {0u, 2u, 3u, 4u, 5u, 7u, 9u, 11u}) {
    std::string source = positives[i].source;
    if (parse(source, positives[i].fact) != SHELL_DEP_OK ||
        !path(graph, positives[i].expected))
      return fail("round 13 inverse mutation setup", source);
    graph.entry_scalars = &nonempty;
    if (shell_dep_graph_validate(&graph).valid)
      return fail("round 13 proof survived exclusion removal", source);
  }
  std::string source = positives[14].source;
  if (parse(source, nullptr) != SHELL_DEP_OK || !path(graph, "yes"))
    return fail("round 13 name mutation setup", source);
  source[source.find("MODE:+b") + 3] = 'X';
  if (shell_dep_graph_validate(&graph).valid)
    return fail("round 13 unrelated name reused stale correlation", source);

  // Automatic partitions cover absent, empty, every necessary nonempty
  // preimage and the complement; independently validate each graph.
  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t caps[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(8192, caps[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  struct partition_fixture {
    const char *condition;
    std::vector<std::string> hints;
    const char *empty_path;
  };
  const partition_fixture partitions[] = {
      {R"SAIR(test "${x#é}" = é)SAIR", {"éé"}, "no"},
      {R"SAIR(test "${x%é}" = é)SAIR", {"éé"}, "no"},
      {R"SAIR(test "${x/é/b}" = b)SAIR", {"b", "é"}, "no"},
      {R"SAIR(test "${x/#é/b}" = b)SAIR", {"b", "é"}, "no"},
      {R"SAIR(test "${x/%é/b}" = b)SAIR", {"b", "é"}, "no"},
      {R"SAIR(test "${x//é/b}" = bb)SAIR", {"bb", "bé", "éb", "éé"}, "no"},
      {R"SAIR(test "${x#é*}" = é)SAIR", {"éé"}, "no"},
      {R"SAIR(test "${x%*é}" = é)SAIR", {"éé"}, "no"},
      {R"SAIR(test -z "${x#é[ab]}")SAIR", {"éa", "éb"}, "yes"},
      {R"SAIR(test -z "${x%%é[ab]}")SAIR", {"éa", "éb"}, "yes"},
  };
  auto check_partition = [&](const std::vector<std::string> &hints,
                             const char *empty_path) {
    size_t count = 0;
    if (shell_dep_graph_parse_abstract_entry_auto_partition(
            source.data(), source.size(), "/workspace", caps, nullptr, 0, "x",
            1, cases.data(), &count) != SHELL_DEP_OK ||
        count != hints.size() + 3 || !path(cases[0].graph, "absent") ||
        !path(cases[1].graph, empty_path) ||
        !path(cases[count - 1].graph, "no"))
      return false;
    std::vector<std::string> actual;
    for (size_t i = 2; i + 1 < count; ++i) {
      const auto &f = cases[i].facts[0];
      if (f.kind != SHELL_DEP_SCALAR_EXACT || !path(cases[i].graph, "yes"))
        return false;
      actual.emplace_back(f.value, f.value_len);
    }
    auto expected = hints;
    std::sort(expected.begin(), expected.end());
    std::sort(actual.begin(), actual.end());
    if (actual != expected)
      return false;
    auto &residual = cases[count - 1].facts[0];
    if (residual.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES ||
        residual.additional_exclusion_count + 1u != hints.size())
      return false;
    actual = {std::string(residual.value, residual.value_len)};
    for (size_t i = 0; i < residual.additional_exclusion_count; ++i) {
      const auto &v = residual.additional_exclusions[i];
      actual.emplace_back(v.value, v.value_len);
    }
    std::sort(actual.begin(), actual.end());
    if (actual != expected)
      return false;
    const auto saved = residual;
    // Every exclusion is necessary for these fixtures. Remove just one.
    if (residual.additional_exclusion_count) {
      --residual.additional_exclusion_count;
      residual.additional_exclusions[residual.additional_exclusion_count] = {};
    } else
      residual = nonempty;
    bool stale = shell_dep_graph_validate(&cases[count - 1].graph).valid;
    residual = saved;
    return !stale && shell_dep_graph_validate(&cases[count - 1].graph).valid;
  };
  for (const auto &f : partitions) {
    source = std::string("if test -v x; then if ") + f.condition +
             "; then cat p/yes; else cat p/no; fi; else cat p/absent; fi";
    if (!check_partition(f.hints, f.empty_path))
      return fail("round 13 complete inverse partition", source);
  }
  source =
      R"SAIR(if test -v x; then case "$x" in é[ab]) cat p/yes;; *) cat p/no;; esac; else cat p/absent; fi)SAIR";
  if (!check_partition({"éa", "éb"}, "no"))
    return fail("round 13 finite UTF-8 case partition", source);
  // Both infinite preimages and finite sets exceeding the public bound
  // must fail without publishing a partial partition inventory.
  for (const char *condition :
       {R"SAIR(test -z "${x//é/}")SAIR", R"SAIR(test "${x//é/b}" = bbb)SAIR"}) {
    source = std::string("if test -v x; then if ") + condition +
             "; then cat p/yes; else cat p/no; fi; else cat p/absent; fi";
    size_t count = 99;
    if (shell_dep_graph_parse_abstract_entry_auto_partition(
            source.data(), source.size(), "/workspace", caps, nullptr, 0, "x",
            1, cases.data(), &count) == SHELL_DEP_OK ||
        count)
      return fail("round 13 incomplete inverse partition published", source);
    for (const auto &item : cases)
      if (item.graph.node_count || item.graph.sair_operation_count ||
          item.graph.entry_scalar_count)
        return fail("round 13 failed inverse retained graph", source);
  }
  return true;
}

bool entry_aware_partition_discovery(arena &workspace) {
  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t limits[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(8192, limits[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  const auto exact = [](const char *name, const char *value) {
    return shell_dep_entry_scalar_t{name,
                                    value,
                                    (uint32_t)strlen(name),
                                    value ? (uint32_t)strlen(value) : 0u,
                                    SHELL_DEP_SCALAR_EXACT,
                                    0,
                                    {}};
  };
  const shell_dep_entry_scalar_t
      y_a = exact("y", "a"),
      y_b = exact("y", "b"), y_empty = exact("y", ""), y_p = exact("y", "p"),
      y_q = exact("y", "q"), y_abcd = exact("y", "abcd"),
      y_utf8 = exact("y", "éa"), y_absent = exact("y", nullptr),
      y_nullish = {"y", nullptr, 1, 0, SHELL_DEP_SCALAR_NULLISH, 0, {}},
      y_present = {"y", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}},
      y_nonempty = {"y", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
  const shell_dep_entry_scalar_t x_nonempty = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
  auto path = [](const shell_dep_graph_t &g, const char *branch) {
    std::vector<std::string> paths;
    return shell_dep_graph_validate(&g).valid && predicate_paths(g, paths) &&
           paths ==
               std::vector<std::string>{std::string("/workspace/p/") + branch};
  };
  auto guard = [](const char *condition) {
    return std::string("if test -v x; then if ") + condition +
           "; then cat p/yes; else cat p/no; fi; else cat p/absent; fi";
  };
  size_t count = 0;
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *fact) {
    count = 99;
    memset(cases.data(), 0xa5, cases.size() * sizeof(cases[0]));
    return shell_dep_graph_parse_abstract_entry_auto_partition(
        source.data(), source.size(), "/workspace", limits, fact, fact ? 1 : 0,
        "x", 1, cases.data(), &count);
  };
  auto empty = [&]() {
    for (const auto &item : cases)
      if (item.graph.node_count || item.graph.edge_count ||
          item.graph.sair_operations || item.graph.entry_scalars ||
          item.graph.scalar_assignments || item.facts[0].name)
        return false;
    return true;
  };
  struct fixture {
    const char *condition;
    const shell_dep_entry_scalar_t *fact;
    std::vector<std::string> hints;
    const char *empty_path;
    bool unequal;
  };
  const fixture positives[] = {
      {R"SAIR(test "${x-}" = "$y")SAIR", &y_a, {"a"}, "no", false},
      {R"SAIR(test "$y" != "${x-}")SAIR", &y_a, {"a"}, "yes", true},
      {R"SAIR(test "${x#p}" = "p/$y")SAIR", &y_a, {"pp/a"}, "no", false},
      {R"SAIR(test "${x#p}" = "$y")SAIR", &y_empty, {"p"}, "yes", false},
      {R"SAIR(test "${x-}" = "${y:-a}")SAIR", &y_nullish, {"a"}, "no", false},
      {R"SAIR(test "${x-}" = "${y-a}")SAIR", &y_absent, {"a"}, "no", false},
      {R"SAIR(test "${x-}" = "${y+a}")SAIR", &y_present, {"a"}, "no", false},
      {R"SAIR(test "${x-}" = "${y:+a}")SAIR", &y_nonempty, {"a"}, "no", false},
      {R"SAIR(test "${x-}" = "$((1+1))")SAIR", nullptr, {"2"}, "no", false},
      {R"SAIR(test "${x-}" = "${#y}")SAIR", &y_abcd, {"4"}, "no", false},
      {R"SAIR(test "${x-}" = "${y:1:2}")SAIR", &y_abcd, {"bc"}, "no", false},
      {R"SAIR(test "${x-}" = "${y/é/b}")SAIR", &y_utf8, {"ba"}, "no", false},
      {R"SAIR(test "${x-}" = "${y:?required}")SAIR", &y_a, {"a"}, "no", false},
      {R"SAIR(test "$y${x-}" = pa)SAIR", &y_p, {"a"}, "no", false},
      {R"SAIR(test "${x-}$y" = ap)SAIR", &y_p, {"a"}, "no", false},
      {R"SAIR(test "$y${x#p}" = qa)SAIR", &y_q, {"a", "pa"}, "no", false},
      {R"SAIR(test "${x-}$((1+1))" = a2)SAIR", nullptr, {"a"}, "no", false},
      {R"SAIR(test "${x-}${y:-p}" = ap)SAIR", &y_nullish, {"a"}, "no", false},
      {R"SAIR(test "${x-}${x-}" = "$y${x-}")SAIR", &y_a, {"a"}, "no", false},
  };
  auto check_partition = [&](const std::string &source, const fixture &f) {
    size_t slot = f.fact ? 1 : 0;
    if (parse(source, f.fact) != SHELL_DEP_OK || count != f.hints.size() + 3 ||
        !path(cases[0].graph, "absent") ||
        !path(cases[1].graph, f.empty_path) ||
        !path(cases[count - 1].graph, f.unequal ? "yes" : "no"))
      return false;
    std::vector<std::string> actual;
    for (size_t i = 0; i < count; ++i) {
      const auto &item = cases[i];
      if (item.graph.entry_scalars != item.facts ||
          item.graph.entry_scalar_count != slot + 1)
        return false;
      if (f.fact && (item.facts[0].name != f.fact->name ||
                     item.facts[0].value != f.fact->value ||
                     item.facts[0].kind != f.fact->kind))
        return false;
      const auto &axis = item.facts[slot];
      if (i == 0 ? axis.kind != SHELL_DEP_SCALAR_EXACT || axis.value != nullptr
          : i == 1 ? axis.kind != SHELL_DEP_SCALAR_EXACT || !axis.value ||
                         axis.value_len
          : i + 1 == count
              ? axis.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES
              : axis.kind != SHELL_DEP_SCALAR_EXACT || !axis.value_len)
        return false;
      if (i >= 2 && i + 1 < count) {
        if (!path(item.graph, f.unequal ? "no" : "yes"))
          return false;
        actual.emplace_back(axis.value, axis.value_len);
      }
    }
    auto hints = f.hints;
    std::sort(actual.begin(), actual.end());
    std::sort(hints.begin(), hints.end());
    if (actual != hints)
      return false;
    auto &residual = cases[count - 1].facts[slot];
    actual = {std::string(residual.value, residual.value_len)};
    for (size_t i = 0; i < residual.additional_exclusion_count; ++i) {
      const auto &l = residual.additional_exclusions[i];
      actual.emplace_back(l.value, l.value_len);
    }
    std::sort(actual.begin(), actual.end());
    if (actual != hints)
      return false;
    const auto saved = residual;
    residual = x_nonempty;
    bool stale = shell_dep_graph_validate(&cases[count - 1].graph).valid;
    residual = saved;
    return !stale && shell_dep_graph_validate(&cases[count - 1].graph).valid;
  };
  for (const auto &f : positives) {
    const std::string source = guard(f.condition);
    if (!check_partition(source, f))
      return fail("round 14 entry-aware comparison partition", source);
  }
  const std::string rebound =
      "for y in b; do " + guard(positives[0].condition) + "; done";
  if (parse(rebound, &y_a) != SHELL_DEP_OK || count != 5 ||
      !path(cases[0].graph, "absent") || !path(cases[1].graph, "no") ||
      !path(cases[2].graph, "no") || !path(cases[3].graph, "yes") ||
      !path(cases[4].graph, "no"))
    return fail("rebound comparison with an absent branch", rebound);
  // The actual current binding, not the discovery-time entry fact, controls
  // the reached graph. Unresolved or failing comparisons must fail closed.
  for (const auto &f :
       std::vector<std::pair<std::string, const shell_dep_entry_scalar_t *>>{
           {guard(R"SAIR(test "${x-}" = "$y")SAIR"), &y_present},
           {guard(R"SAIR(test "${x-}" = "${y:?required}")SAIR"), &y_absent},
           {guard(R"SAIR(test "${x-}" = "${#y}")SAIR"), &y_utf8},
           {guard(R"SAIR(test "${x-}" = "$((1/0))")SAIR"), nullptr},
           {guard(R"SAIR(test "${x-}" = "$((z+1))")SAIR"), nullptr}}) {
    if (parse(f.first, f.second) == SHELL_DEP_OK || count || !empty())
      return fail("round 14 incomplete partition publication", f.first);
  }
  std::string source = guard(positives[0].condition);
  if (parse(source, &y_a) != SHELL_DEP_OK || count != 4)
    return fail("round 14 entry mutation setup", source);
  cases[count - 1].facts[0] = y_b;
  if (shell_dep_graph_validate(&cases[count - 1].graph).valid)
    return fail("round 14 validator trusted discovery-time comparator", source);
  cases[count - 1].facts[0] = y_a;
  if (!shell_dep_graph_validate(&cases[count - 1].graph).valid)
    return fail("round 14 restored comparator proof", source);
  source =
      R"SAIR(if test -v x; then case "${x#p}$y" in aq) cat p/yes;; *) cat p/no;; esac; else cat p/absent; fi)SAIR";
  if (!check_partition(source, {nullptr, &y_q, {"a", "pa"}, "no", false}))
    return fail("round 14 resolved case-selector suffix", source);
  cases[2].facts[0] = y_b;
  if (shell_dep_graph_validate(&cases[2].graph).valid)
    return fail("round 14 stale case affix", source);

  // Direct use of the refined abstract constraint, without discovery.
  shell_dep_limits_t cap;
  if (!workspace.limits(8192, cap))
    return false;
  shell_dep_graph_t graph{};
  shell_dep_entry_scalar_t facts[] = {
      {"x", "a", 1, 1, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 0, {}}, y_p};
  source =
      R"SAIR(if test "$y${x-}" = pa; then cat p/yes; else cat p/no; fi)SAIR";
  auto direct = [&]() {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &cap, facts, 2, &graph);
  };
  if (direct() != SHELL_DEP_OK || !path(graph, "no"))
    return fail("round 14 direct resolved-affix exclusion", source);
  const auto saved = facts[0];
  facts[0] = x_nonempty;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("round 14 direct affix survived exclusion removal", source);
  facts[0] = saved;

  // Peer-axis finite outputs. The partition remains a full Cartesian
  // product; evaluating a peer expression supplies hints, not a witness.
  constexpr size_t pair_capacity = SHELL_DEP_ENTRY_AUTO_PAIR_MAX_PARTITIONS;
  arena pair_arenas[pair_capacity];
  shell_dep_limits_t pair_limits[pair_capacity];
  for (size_t i = 0; i < pair_capacity; ++i)
    if (!pair_arenas[i].limits(8192, pair_limits[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> pairs(pair_capacity);
  const shell_dep_entry_partition_key_t keys[] = {{"x", 1}, {"y", 1}};
  auto pair_parse = [&](const shell_dep_entry_scalar_t *fact = nullptr) {
    count = 99;
    memset(pairs.data(), 0xa5, pairs.size() * sizeof(pairs[0]));
    return shell_dep_graph_parse_abstract_entry_auto_partition_pair(
        source.data(), source.size(), "/workspace", pair_limits, fact,
        fact ? 1 : 0, keys, pairs.data(), &count);
  };
  source =
      R"SAIR(if test "${x-}" = "${y:+a}"; then cat p/yes; else cat p/no; fi)SAIR";
  if (pair_parse() != SHELL_DEP_OK || count != 12)
    return fail("round 14 unknown peer axis", source);
  for (size_t i = 0; i < count; ++i) {
    size_t x = i / 3, y = i % 3;
    if (!path(pairs[i].graph,
              (x < 2 && y < 2) || (x == 2 && y == 2) ? "yes" : "no"))
      return fail("round 14 peer category correlation", source);
  }
  if (pair_parse(&y_present) != SHELL_DEP_OK || count != 8)
    return fail("round 14 partially known peer axis", source);
  for (size_t i = 0; i < count; ++i)
    if (!path(pairs[i].graph,
              (i / 2 < 2 && i % 2 == 0) || (i / 2 == 2 && i % 2 == 1) ? "yes"
                                                                      : "no"))
      return fail("round 14 present peer category correlation", source);
  source =
      R"SAIR(if test "${x-}" = "${y+a}${y:+b}"; then cat p/yes; else cat p/no; fi)SAIR";
  if (pair_parse() != SHELL_DEP_OK || count != 15)
    return fail("round 14 two finite peer hints", source);
  for (size_t i = 0; i < count; ++i) {
    size_t x = i / 3, y = i % 3;
    if (!path(pairs[i].graph,
              (x < 2 && y == 0) || (x == 2 && y == 1) || (x == 3 && y == 2)
                  ? "yes"
                  : "no"))
      return fail("round 14 finite peer alternatives", source);
  }
  // Both axes still need every residual. A product above 16 and an
  // unbounded peer value must not publish incomplete results.
  for (
      const char *text :
      {R"SAIR(if test "${x-}" = "p${y+a}${y:+b}"; then cat p/yes; else cat p/no; fi)SAIR",
       R"SAIR(if test "${x-}" = "${y-}"; then cat p/yes; else cat p/no; fi)SAIR"}) {
    source = text;
    if (pair_parse() == SHELL_DEP_OK || count)
      return fail("round 14 pair product fail closed", source);
    for (const auto &item : pairs)
      if (item.graph.node_count || item.graph.sair_operations ||
          item.graph.entry_scalars || item.facts[0].name)
        return fail("round 14 pair retained partial result", source);
  }
  return true;
}

bool resolved_repetitions_and_character_patterns(arena &workspace) {
  shell_dep_limits_t limits;
  if (!workspace.limits(8192, limits))
    return false;
  auto exact = [](const char *name, const char *value) {
    return shell_dep_entry_scalar_t{name,
                                    value,
                                    (uint32_t)strlen(name),
                                    value ? (uint32_t)strlen(value) : 0u,
                                    SHELL_DEP_SCALAR_EXACT,
                                    0,
                                    {}};
  };
  const auto yp = exact("y", "p"), ya = exact("y", "a"), ye = exact("y", ""),
             yq = exact("y", "q"), xa = exact("x", "éaé"),
             xx = exact("x", "éé"), malformed = exact("x", "é\xff"),
             three = exact("x", "€a€"), four = exact("x", "😀a😀");
  const shell_dep_entry_scalar_t nonempty = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
  const shell_dep_entry_scalar_t present = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  auto path = [](const shell_dep_graph_t &g, const char *branch) {
    std::vector<std::string> paths;
    return shell_dep_graph_validate(&g).valid && predicate_paths(g, paths) &&
           paths ==
               std::vector<std::string>{std::string("/workspace/p/") + branch};
  };
  auto guard = [](const char *condition) {
    return std::string("if ") + condition +
           "; then cat p/yes; else cat p/no; fi";
  };
  shell_dep_graph_t graph{};
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *facts, size_t count) {
    return shell_dep_graph_parse_with_abstract_predicates(
        source.data(), source.size(), "/workspace", &limits, facts, count,
        &graph);
  };
  auto cleared = [](const shell_dep_graph_t &g) {
    return !g.node_count && !g.edge_count && !g.sair_operations &&
           !g.sair_source && !g.scalar_assignments && !g.entry_scalars;
  };
  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t caps[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(8192, caps[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  size_t count = 0;
  auto partition = [&](const std::string &source,
                       const shell_dep_entry_scalar_t *fact) {
    count = 99;
    memset(cases.data(), 0xa5, cases.size() * sizeof(cases[0]));
    return shell_dep_graph_parse_abstract_entry_auto_partition(
        source.data(), source.size(), "/workspace", caps, fact, fact ? 1 : 0,
        "x", 1, cases.data(), &count);
  };
  struct partition_fixture {
    const char *condition;
    const shell_dep_entry_scalar_t *fact;
    std::vector<std::string> values;
    const char *empty_branch;
  };
  const partition_fixture fixtures[] = {
      {R"SAIR(test "$y${x-}${x-}" = paa)SAIR", &yp, {"a"}, "no"},
      {R"SAIR(test "${x-}${x-}$y" = aap)SAIR", &yp, {"a"}, "no"},
      {R"SAIR(test "${x-}$y${x-}" = apa)SAIR", &yp, {"a"}, "no"},
      {R"SAIR(test "${x-}$((1+1))${x-}" = a2a)SAIR", nullptr, {"a"}, "no"},
      {R"SAIR(test $'p'"${x-}${x-}" = paa)SAIR", nullptr, {"a"}, "no"},
      {R"SAIR(test "${x-}"'p'"${x-}" = apa)SAIR", nullptr, {"a"}, "no"},
      {R"SAIR(test "${x-}"$'\x70'"${x-}" = apa)SAIR", nullptr, {"a"}, "no"},
      {R"SAIR(test "${x#p}$y${x#p}" = apa)SAIR", &yp, {"a", "pa"}, "no"},
      {R"SAIR(test "${x#p}${y-}${x#p}" = aa)SAIR", &ye, {"a", "pa"}, "no"},
      {R"SAIR(test "${x-}$y${x-}" = "${x-}${x-}${x-}")SAIR", &ya, {"a"}, "no"},
      {R"SAIR(test "${x#p}$y${x#p}" = "${x#p}${x#p}${x#p}")SAIR",
       &ya,
       {"a", "pa"},
       "no"},
      {R"SAIR(test -z "${x#p}"''"${x#p}")SAIR", nullptr, {"p"}, "yes"},
  };
  auto check = [&](const std::string &source, const partition_fixture &f) {
    size_t slot = f.fact ? 1u : 0u;
    if (partition(source, f.fact) != SHELL_DEP_OK ||
        count != f.values.size() + 3 || !path(cases[0].graph, "absent") ||
        !path(cases[1].graph, f.empty_branch) ||
        !path(cases[count - 1].graph, "no"))
      return false;
    std::vector<std::string> actual;
    for (size_t i = 2; i + 1 < count; ++i) {
      const auto &fact = cases[i].facts[slot];
      if (fact.kind != SHELL_DEP_SCALAR_EXACT || !fact.value_len ||
          cases[i].graph.entry_scalars != cases[i].facts ||
          !path(cases[i].graph, "yes"))
        return false;
      actual.emplace_back(fact.value, fact.value_len);
    }
    auto hints = f.values;
    std::sort(actual.begin(), actual.end());
    std::sort(hints.begin(), hints.end());
    if (hints != actual)
      return false;
    auto &residual = cases[count - 1].facts[slot];
    if (residual.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES)
      return false;
    actual = {std::string(residual.value, residual.value_len)};
    for (size_t j = 0; j < residual.additional_exclusion_count; ++j) {
      const auto &e = residual.additional_exclusions[j];
      actual.emplace_back(e.value, e.value_len);
    }
    std::sort(actual.begin(), actual.end());
    if (hints != actual)
      return false;
    auto saved = residual;
    residual = nonempty;
    bool stale = shell_dep_graph_validate(&cases[count - 1].graph).valid;
    residual = saved;
    return !stale && path(cases[count - 1].graph, "no");
  };
  for (const auto &f : fixtures) {
    std::string source =
        "if test -v x; then " + guard(f.condition) + "; else cat p/absent; fi";
    if (!check(source, f))
      return fail("round 15 repeated input partition", source);
  }
  std::string source =
      R"SAIR(if test -v x; then case "${x-}$y${x-}" in apa) cat p/yes;; *) cat p/no;; esac; else cat p/absent; fi)SAIR";
  if (!check(source, {nullptr, &yp, {"a"}, "no"}))
    return fail("round 15 repeated case selector", source);
  cases[2].facts[0] = yq;
  if (shell_dep_graph_validate(&cases[2].graph).valid)
    return fail("round 15 stale resolved slot", source);
  cases[2].facts[0] = yp;
  if (!path(cases[2].graph, "yes"))
    return fail("round 15 restored slot", source);
  source =
      R"SAIR(if test -v x; then case ${x-}'p'${x-} in apa) cat p/yes;; *) cat p/no;; esac; else cat p/absent; fi)SAIR";
  if (!check(source, {nullptr, nullptr, {"a"}, "no"}))
    return fail("round 15 decoded case selector", source);

  // A fixed comparison can be impossible for every scalar, not merely
  // for the residual nonempty category. Refine the unknown input without
  // substituting a representative value into the abstract proof.
  const char *unknown_cases[] = {
      R"SAIR(test "${x-}"'p'"${x-}" = aqb)SAIR",
      R"SAIR(test "${x-}"$'\x70'"${x-}" = aqb)SAIR",
      R"SAIR(test "${x-}$((1+1))${x-}" = a2b)SAIR",
      R"SAIR(test $'p'"${x-}${x-}" = pabc)SAIR",
  };
  for (const char *condition : unknown_cases) {
    source = guard(condition);
    if (parse(source, nullptr, 0) != SHELL_DEP_OK || !path(graph, "no"))
      return fail("round 15 unknown repeated input proof", source);
    for (const char *value : {static_cast<const char *>(nullptr), "", "a", "b",
                              "ab", "é", "\xff"}) {
      auto fact = exact("x", value);
      if (parse(source, &fact, 1) != SHELL_DEP_OK || !path(graph, "no"))
        return fail("round 15 repeated input refinement", source);
    }
  }
  // Repeated direct reads and error operators share a value only on a
  // domain where each occurrence is total.
  source = guard(R"SAIR(test "${x:?required}"'p'"$x" = apb)SAIR");
  if (parse(source, &nonempty, 1) != SHELL_DEP_OK || !path(graph, "no"))
    return fail("round 15 mixed repeated identities", source);
  if (parse(source, &present, 1) == SHELL_DEP_OK || !cleared(graph))
    return fail("round 15 possible error expansion", source);
  source = "for y in a; do " + guard(R"SAIR(test "${x-}$y${x-}" = aaa)SAIR") +
           "; done";
  if (partition(source, &yp) != SHELL_DEP_OK || count != 4 ||
      !path(cases[2].graph, "yes") || !path(cases[3].graph, "no"))
    return fail("rebound repeated operand", source);
  for (const auto &f :
       std::vector<std::pair<std::string, const shell_dep_entry_scalar_t *>>{
           {guard(R"SAIR(test "${x-}$y${x-}" = apa)SAIR"), nullptr},
           {guard(R"SAIR(test "${x-}$((1/0))${x-}" = a2a)SAIR"), nullptr},
           {guard(R"SAIR(test "${x-}"$'\u00e9'"${x-}" = aéa)SAIR"), nullptr},
           {guard(R"SAIR(test "${x-}${x-}$y" = "${x-}${y}${x-}")SAIR"), &ya}}) {
    if (partition(f.first, f.second) == SHELL_DEP_OK || count)
      return fail("round 15 unresolved partition", f.first);
    for (const auto &item : cases)
      if (!cleared(item.graph) || item.facts[0].name)
        return fail("round 15 partial partition publication", f.first);
  }

  struct pattern_fixture {
    const char *source;
    const shell_dep_entry_scalar_t *fact;
    const char *branch;
  };
  const pattern_fixture patterns[] = {
      {R"SAIR(case "$x" in é?é) cat p/yes;; *) cat p/no;; esac)SAIR", &xa,
       "yes"},
      {R"SAIR(case "$x" in €?€) cat p/yes;; *) cat p/no;; esac)SAIR", &three,
       "yes"},
      {R"SAIR(case "$x" in 😀?😀) cat p/yes;; *) cat p/no;; esac)SAIR", &four,
       "yes"},
      {R"SAIR(case "$x" in é[!b]é) cat p/yes;; *) cat p/no;; esac)SAIR", &xa,
       "yes"},
      {R"SAIR(case "$x" in é[!a]*é) cat p/yes;; *) cat p/no;; esac)SAIR", &xa,
       "no"},
      {R"SAIR(case "$x" in é?|é??) cat p/yes;; *) cat p/no;; esac)SAIR", &xx,
       "yes"},
      {R"SAIR(case "$x" in "é"?*"é") cat p/yes;; *) cat p/no;; esac)SAIR", &xa,
       "yes"},
      {R"SAIR(case ${x:+éaé} in ''|é?é) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr, "yes"},
      {R"SAIR(case ${x:+éé} in ''|é?|é??) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr, "yes"},
      {R"SAIR(case "${x#é?}" in é) cat p/yes;; *) cat p/no;; esac)SAIR", &xa,
       "yes"},
      {R"SAIR(case "${x%?é}" in é) cat p/yes;; *) cat p/no;; esac)SAIR", &xa,
       "yes"},
      {R"SAIR(case "${x##é[!b]*}" in '') cat p/yes;; *) cat p/no;; esac)SAIR",
       &xa, "yes"},
      {R"SAIR(case "${x%%*[!b]é}" in '') cat p/yes;; *) cat p/no;; esac)SAIR",
       &xa, "yes"},
      {R"SAIR(case "${x#é?}" in é) cat p/yes;; *) cat p/no;; esac)SAIR", &xx,
       "no"},
      {R"SAIR(if test "${x#é?}" = "${x#é[!a]}"; then cat p/yes; else cat p/no; fi)SAIR",
       &xx, "yes"},
      {R"SAIR(case "$x" in é?) cat p/yes;; *) cat p/no;; esac)SAIR", &xx,
       nullptr},
      {R"SAIR(case "$x" in é[!a]) cat p/yes;; *) cat p/no;; esac)SAIR", &xx,
       nullptr},
      {R"SAIR(case "$x" in é?) cat p/yes;; *) cat p/no;; esac)SAIR", &malformed,
       nullptr},
      {R"SAIR(case ${x:+éé} in ''|é?) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr, nullptr},
      {R"SAIR(case "${x#é?}" in '') cat p/yes;; *) cat p/no;; esac)SAIR", &xx,
       nullptr},
      {R"SAIR(case "${x#é?}" in '') cat p/yes;; *) cat p/no;; esac)SAIR",
       &malformed, nullptr},
      {R"SAIR(case "$x" in é[é]*) cat p/yes;; *) cat p/no;; esac)SAIR", &xa,
       nullptr},
  };
  for (const auto &f : patterns) {
    source = f.source;
    auto status = parse(source, f.fact, f.fact ? 1 : 0);
    if (f.branch ? status != SHELL_DEP_OK || !path(graph, f.branch)
                 : status == SHELL_DEP_OK || !cleared(graph))
      return fail("round 15 character-sensitive literal pattern", source);
  }
  // Mutate the retained source in place, preserving offsets. The validator
  // must recompute both mode-specific matches and the selected trim boundary.
  source = patterns[0].source;
  if (parse(source, &xa, 1) != SHELL_DEP_OK || !path(graph, "yes"))
    return fail("round 15 pattern mutation setup", source);
  source[source.find('?')] = 'b';
  if (shell_dep_graph_validate(&graph).valid)
    return fail("round 15 stale literal pattern", source);
  source = patterns[5].source;
  if (parse(source, &xx, 1) != SHELL_DEP_OK || !path(graph, "yes"))
    return fail("round 15 mode mutation setup", source);
  size_t pos = source.find("??");
  source[pos] = source[pos + 1] = 'b';
  if (shell_dep_graph_validate(&graph).valid)
    return fail("round 15 lost byte-mode alternative", source);
  source = patterns[9].source;
  if (parse(source, &xa, 1) != SHELL_DEP_OK || !path(graph, "yes"))
    return fail("round 15 trim mutation setup", source);
  source[source.find('#')] = '%';
  if (shell_dep_graph_validate(&graph).valid)
    return fail("round 15 stale trim boundary", source);
  return true;
}

// Exercise peer-conditioned discovery with complete partition coverage, not
// merely the existence of an exact input that selects the desired branch.
bool peer_conditioned_partitions_and_decoded_equations() {
  constexpr size_t capacity = SHELL_DEP_ENTRY_AUTO_PAIR_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t limits[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(8192, limits[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  const shell_dep_entry_partition_key_t keys[] = {{"x", 1}, {"y", 1}};
  auto guard = [](const char *condition) {
    return std::string("if ") + condition +
           "; then cat p/yes; else cat p/no; fi";
  };
  auto path = [](const shell_dep_graph_t &g, const char *branch) {
    std::vector<std::string> paths;
    return shell_dep_graph_validate(&g).valid && predicate_paths(g, paths) &&
           paths ==
               std::vector<std::string>{std::string("/workspace/p/") + branch};
  };
  auto contains = [](const shell_dep_entry_scalar_t &f, const char *value) {
    if (f.kind == SHELL_DEP_SCALAR_EXACT)
      return value ? f.value &&
                         std::string(value) == std::string(f.value, f.value_len)
                   : !f.value;
    if (!value)
      return f.kind == SHELL_DEP_SCALAR_NULLISH;
    if (f.kind == SHELL_DEP_SCALAR_NULLISH)
      return !*value;
    if (!*value && (f.kind == SHELL_DEP_SCALAR_NONEMPTY ||
                    f.kind == SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES))
      return false;
    if (f.kind == SHELL_DEP_SCALAR_EXCLUDES ||
        f.kind == SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES) {
      std::string v(value);
      if (v == std::string(f.value, f.value_len))
        return false;
      for (size_t j = 0; j < f.additional_exclusion_count; ++j) {
        const auto &e = f.additional_exclusions[j];
        if (v == std::string(e.value, e.value_len))
          return false;
      }
    }
    return true;
  };
  struct fixture {
    std::string source;
    size_t count;
    unsigned mode;
  };
  const fixture fixtures[] = {
      {guard(R"SAIR(test "${y:+p}${x-}" = pa)SAIR"), 15, 0},
      {guard(R"SAIR(test "${x-}${y:+p}${x-}" = apa)SAIR"), 12, 1},
      {guard(R"SAIR(test "${x-}${y:+p}${x-}" = "${x-}${x-}${x-}")SAIR"), 12, 2},
      {"if test -v x; then " +
           guard(R"SAIR(test "${x#p}${y:+q}${x#p}" = aqa)SAIR") +
           "; else cat p/absent; fi",
       15, 3},
      {R"SAIR(case "${x-}${y:+p}${x-}" in apa) cat p/yes;; *) cat p/no;; esac)SAIR",
       12, 1},
      {"if test \"${y-}\" = a; then " +
           guard(R"SAIR(test "${x-}" = "$y")SAIR") + "; else cat p/other; fi",
       16, 4},
      {"if test \"${y-}\" = a; then " +
           guard(R"SAIR(test "${x-}" = "p/$y")SAIR") + "; else cat p/other; fi",
       16, 5},
      {R"SAIR(if test "${y-}" = p; then case "${x-}$y" in ap) cat p/yes;; *) cat p/no;; esac; else cat p/other; fi)SAIR",
       16, 6},
  };
  const char *values[] = {nullptr, "",  "a",  "p", "pa",
                          "p/a",   "b", "ab", "é", "\xff"};
  auto expected = [](unsigned mode, const char *x, const char *y) {
    std::string a = x ? x : "", b = y ? y : "";
    switch (mode) {
    case 0:
      return (b.empty() ? a : "p" + a) == "pa" ? "yes" : "no";
    case 1:
      return a + (b.empty() ? "" : "p") + a == "apa" ? "yes" : "no";
    case 2:
      return a + (b.empty() ? "" : "p") + a == a + a + a ? "yes" : "no";
    case 3: {
      if (!x)
        return "absent";
      if (!a.empty() && a[0] == 'p')
        a.erase(0, 1);
      return a + (b.empty() ? "" : "q") + a == "aqa" ? "yes" : "no";
    }
    case 4:
      return b != "a" ? "other" : a == b ? "yes" : "no";
    case 5:
      return b != "a" ? "other" : a == "p/" + b ? "yes" : "no";
    default:
      return b != "p" ? "other" : a + b == "ap" ? "yes" : "no";
    }
  };
  size_t count = 0;
  auto pair = [&](const std::string &source,
                  const shell_dep_entry_scalar_t *entry = nullptr,
                  size_t entry_count = 0) {
    count = 99;
    return shell_dep_graph_parse_abstract_entry_auto_partition_pair(
        source.data(), source.size(), "/workspace", limits, entry, entry_count,
        keys, cases.data(), &count);
  };
  auto cleared = [](const shell_dep_entry_partition_t &item) {
    const auto &g = item.graph;
    return !g.node_count && !g.edge_count && !g.sair_operations &&
           !g.sair_source && !g.scalar_assignments && !g.entry_scalars &&
           !item.facts[0].name;
  };
  for (const auto &f : fixtures) {
    if (pair(f.source) != SHELL_DEP_OK || count != f.count)
      return fail("round 16 peer-conditioned partition", f.source);
    for (size_t i = 0; i < count; ++i) {
      const auto &item = cases[i];
      if (item.graph.entry_scalars != item.facts ||
          item.graph.entry_scalar_count != 2 ||
          !shell_dep_graph_validate(&item.graph).valid)
        return fail("round 16 peer-conditioned validation", f.source);
    }
    for (const char *x : values)
      for (const char *y : values) {
        size_t matches = 0;
        for (size_t i = 0; i < count; ++i)
          if (contains(cases[i].facts[0], x) &&
              contains(cases[i].facts[1], y)) {
            ++matches;
            if (!path(cases[i].graph, expected(f.mode, x, y)))
              return fail("round 16 peer partition branch", f.source);
          }
        if (matches != 1)
          return fail("round 16 incomplete or overlapping partition", f.source);
      }
    // Any exclusion-based proof must be recomputed from the retained
    // facts. Weaken a residual x while keeping y's matching category.
    bool tested = false;
    for (size_t i = 0; i < count; ++i) {
      auto &item = cases[i];
      auto &x = item.facts[0];
      const auto &y = item.facts[1];
      if (x.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES ||
          !contains(y, f.mode == 6 ? "p" : "a"))
        continue;
      auto saved = x;
      x = {"x", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
      bool stale = shell_dep_graph_validate(&item.graph).valid;
      x = saved;
      if (stale || !shell_dep_graph_validate(&item.graph).valid)
        return fail("round 16 stale peer-conditioned exclusion", f.source);
      tested = true;
      break;
    }
    if (!tested)
      return fail("round 16 missing residual mutation", f.source);
    if (f.mode >= 4) {
      bool changed = false;
      for (size_t i = 0; i < count; ++i) {
        auto &item = cases[i];
        if (!contains(item.facts[0], f.mode == 5 ? "p/a" : "a") ||
            !contains(item.facts[1], f.mode == 6 ? "p" : "a"))
          continue;
        auto saved = item.facts[1];
        item.facts[1] = {"y", "b", 1, 1, SHELL_DEP_SCALAR_EXACT, 0, {}};
        bool stale = shell_dep_graph_validate(&item.graph).valid;
        item.facts[1] = saved;
        if (stale || !path(item.graph, "yes"))
          return fail("round 16 stale learned peer fact", f.source);
        changed = true;
        break;
      }
      if (!changed)
        return fail("round 16 missing learned peer mutation", f.source);
    }
  }
  // Respect an original caller constraint and non-axis fact ownership.
  const shell_dep_entry_scalar_t entry[] = {
      {"z", "safe", 1, 4, SHELL_DEP_SCALAR_EXACT, 0, {}},
      {"y", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}}};
  const auto &finite = fixtures[1];
  if (pair(finite.source, entry, 2) != SHELL_DEP_OK || count != 8)
    return fail("round 16 supplied peer presence", finite.source);
  for (size_t i = 0; i < count; ++i) {
    const auto &item = cases[i];
    if (item.graph.entry_scalar_count != 3 ||
        item.facts[0].value != entry[0].value ||
        (!item.facts[1].value &&
         item.facts[1].kind == SHELL_DEP_SCALAR_EXACT) ||
        !shell_dep_graph_validate(&item.graph).valid)
      return fail("round 16 retained caller facts", finite.source);
  }
  // No hint is a branch proof. A possible expansion error, arbitrary
  // unknown equality, or excessive Cartesian inventory must fail closed.
  for (const auto &source : std::vector<std::string>{
           guard(R"SAIR(test "${x-}${y:?required}${x-}" = apa)SAIR"),
           guard(R"SAIR(test "${x-}" = "${y-}")SAIR"),
           guard(R"SAIR(test "${y+p}${y:+q}${x-}" = pqa)SAIR")}) {
    if (pair(source) == SHELL_DEP_OK || count)
      return fail("round 16 unresolved peer domain", source);
    for (const auto &item : cases)
      if (!cleared(item))
        return fail("round 16 partial publication", source);
  }

  // A single unknown contribution separated from decoded literal slots
  // must retain the same inverse and equation relation as a quoted word.
  const std::string singles[] = {
      guard(R"SAIR(test $'p'"${x-}" = pa)SAIR"),
      guard(R"SAIR(test "${x-}"$'p' = ap)SAIR"),
      guard(R"SAIR(test "${x-}"'p' = "${x-}${x-}")SAIR"),
      guard(R"SAIR(test $'p'"${x-}" = "${x-}${x-}")SAIR"),
      guard(R"SAIR(test "${x-}"$'p' = "${x-}${x-}")SAIR"),
      R"SAIR(case $'p'"${x-}" in pa) cat p/yes;; *) cat p/no;; esac)SAIR"};
  for (size_t k = 0; k < sizeof(singles) / sizeof(*singles); ++k) {
    const auto &source = singles[k];
    const char *wanted = k >= 2 && k <= 4 ? "p" : "a";
    count = 99;
    if (shell_dep_graph_parse_abstract_entry_auto_partition(
            source.data(), source.size(), "/workspace", limits, nullptr, 0, "x",
            1, cases.data(), &count) != SHELL_DEP_OK ||
        count != 4)
      return fail("round 16 decoded single contribution partition", source);
    for (const char *value : values) {
      size_t matches = 0;
      for (size_t i = 0; i < count; ++i)
        if (contains(cases[i].facts[0], value)) {
          ++matches;
          if (!path(cases[i].graph,
                    value && !strcmp(value, wanted) ? "yes" : "no"))
            return fail("round 16 decoded equation branch", source);
        }
      if (matches != 1)
        return fail("round 16 decoded partition coverage", source);
    }
    auto saved = cases[count - 1].facts[0];
    cases[count - 1].facts[0] = {"x", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY,
                                 0,   {}};
    bool stale = shell_dep_graph_validate(&cases[count - 1].graph).valid;
    cases[count - 1].facts[0] = saved;
    if (stale || !shell_dep_graph_validate(&cases[count - 1].graph).valid)
      return fail("round 16 stale decoded equation", source);
  }
  for (const auto &source :
       std::vector<std::string>{guard(R"SAIR(test $'\u00e9'"${x-}" = éa)SAIR"),
                                guard(R"SAIR(test $'p'${x-} = pa)SAIR")}) {
    count = 99;
    if (shell_dep_graph_parse_abstract_entry_auto_partition(
            source.data(), source.size(), "/workspace", limits, nullptr, 0, "x",
            1, cases.data(), &count) == SHELL_DEP_OK ||
        count)
      return fail("round 16 unsafe decoded contribution", source);
    for (size_t i = 0; i < SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS; ++i)
      if (!cleared(cases[i]))
        return fail("round 16 decoded partial publication", source);
  }
  return true;
}

// Loop-derived discovery facts are optional inversion hints, not assumed
// effects. Compare ordered reached cat occurrences and exhaustive sampled
// coverage; the journal must still replay the real iteration bindings.
bool loop_conditioned_partitions() {
  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t limits[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(8192, limits[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  const shell_dep_entry_scalar_t ya = {"y", "a", 1, 1, SHELL_DEP_SCALAR_EXACT,
                                       0,   {}};
  const shell_dep_entry_scalar_t yp = {"y", "p", 1, 1, SHELL_DEP_SCALAR_EXACT,
                                       0,   {}};
  auto guard = [](const char *condition) {
    return std::string("if ") + condition +
           "; then cat p/yes; else cat p/no; fi";
  };
  const std::string equal = guard(R"SAIR(test "${x-}" = "$y")SAIR");
  struct fixture {
    std::string source;
    std::vector<std::string> hints;
    // One row per reached comparison; each row gives its matching inputs.
    std::vector<std::vector<std::string>> matching;
    const shell_dep_entry_scalar_t *entry = nullptr;
    bool presence = false;
  };
  const fixture fixtures[] = {
      {"for y in a; do " + equal + "; done", {"a"}, {{"a"}}},
      {"for y in a b; do " + equal + "; done", {"a", "b"}, {{"a"}, {"b"}}},
      {"for y in $'\\x61'; do " + equal + "; done", {"a"}, {{"a"}}},
      {"for y in \"$((1+1))\"; do " + equal + "; done", {"2"}, {{"2"}}},
      {"for y in a; do :; done; " + equal, {"a"}, {{"a"}}},
      {"for y in a b; do break; done; " + equal, {"a", "b"}, {{"a"}}},
      {"for y in a; do for z in b; do " +
           guard(R"SAIR(test "${x-}" = "$y$z")SAIR") + "; done; done",
       {"ab"},
       {{"ab"}}},
      {"for y in a; do for z in \"p/$y\"; do " +
           guard(R"SAIR(test "${x-}" = "$z")SAIR") + "; done; done",
       {"p/a"},
       {{"p/a"}}},
      {"for z in \"$y\"; do " + guard(R"SAIR(test "${x-}" = "$z")SAIR") +
           "; done",
       {"a"},
       {{"a"}},
       &ya},
      {R"SAIR(for y in a; do case "${x-}$y" in ba) cat p/yes;; *) cat p/no;; esac; done)SAIR",
       {"b"},
       {{"b"}}},
      {"for y in p; do " + guard(R"SAIR(test "${x-}$y${x-}" = apa)SAIR") +
           "; done",
       {"a"},
       {{"a"}}},
      {"for y in a; do " + guard(R"SAIR(test "${x-}$y" = "${x-}${x-}")SAIR") +
           "; done",
       {"a"},
       {{"a"}}},
      {"for y in a; do if test -v x; then " +
           guard(R"SAIR(test "${x#p}" = "$y")SAIR") +
           "; else cat p/absent; fi; done",
       {"a", "pa"},
       {{"a", "pa"}},
       nullptr,
       true},
      {"for y\\\ny in a; do " + guard(R"SAIR(test "${x-}" = "$yy")SAIR") +
           "; done",
       {"a"},
       {{"a"}}},
      // Earlier negative boundaries: an entry value may be rebound. Keep
      // the old hint as an extra split, but only the new binding selects yes.
      {"for y in b; do " + equal + "; done", {"a", "b"}, {{"b"}}, &ya},
      {"for y in a; do " + guard(R"SAIR(test "${x-}$y${x-}" = aaa)SAIR") +
           "; done",
       {"a"},
       {{"a"}},
       &yp},
  };
  auto contains = [](const shell_dep_entry_scalar_t &f, const char *value) {
    if (f.kind == SHELL_DEP_SCALAR_EXACT)
      return value ? f.value &&
                         std::string(value) == std::string(f.value, f.value_len)
                   : !f.value;
    if (!value || !*value || f.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES)
      return false;
    if (std::string(value) == std::string(f.value, f.value_len))
      return false;
    for (size_t i = 0; i < f.additional_exclusion_count; ++i) {
      const auto &e = f.additional_exclusions[i];
      if (std::string(value) == std::string(e.value, e.value_len))
        return false;
    }
    return true;
  };
  auto trace = [](const shell_dep_graph_t &g, std::vector<std::string> &out) {
    if (!shell_dep_graph_validate(&g).valid)
      return false;
    for (size_t i = 0; i < g.sair_operation_count; ++i) {
      const auto &op = g.sair_operations[i];
      if (op.kind != SHELL_SAIR_COMMAND_OCCURRENCE)
        continue;
      const auto &cmd = g.nodes[op.index].cmd;
      if (cmd.token_count == 2 &&
          std::string(cmd.tokens[0], cmd.token_lens[0]) == "cat")
        out.emplace_back(cmd.tokens[1], cmd.token_lens[1]);
    }
    return true;
  };
  size_t count = 0;
  auto partition = [&](const std::string &source,
                       const shell_dep_entry_scalar_t *entry) {
    count = 99;
    return shell_dep_graph_parse_abstract_entry_auto_partition(
        source.data(), source.size(), "/workspace", limits, entry,
        entry ? 1 : 0, "x", 1, cases.data(), &count);
  };
  const char *samples[] = {nullptr, "",  "a", "b",    "ab", "p/a", "pa",
                           "p",     "2", "é", "\xff", "\r", "a b"};
  for (const auto &f : fixtures) {
    size_t slot = f.entry ? 1 : 0;
    if (partition(f.source, f.entry) != SHELL_DEP_OK ||
        count != f.hints.size() + 3)
      return fail("round 17 loop-conditioned partition", f.source);
    std::vector<std::string> hints;
    for (size_t i = 0; i < count; ++i) {
      const auto &item = cases[i];
      if (item.graph.entry_scalars != item.facts ||
          item.graph.entry_scalar_count != slot + 1 ||
          !shell_dep_graph_validate(&item.graph).valid)
        return fail("round 17 loop-conditioned validation", f.source);
      // Loop-derived values are temporary during discovery. Every nonempty
      // retained split/exclusion must borrow the original source or this
      // graph's own arena, not the discovery stack or another case's arena.
      auto owns = [&](const char *bytes, size_t length) {
        auto inside = [&](const void *base, size_t size) {
          auto p = reinterpret_cast<uintptr_t>(bytes);
          auto start = reinterpret_cast<uintptr_t>(base);
          return p >= start && p - start <= size &&
                 length <= size - (p - start);
        };
        return !length || inside(f.source.data(), f.source.size()) ||
               inside(limits[i].workspace, limits[i].workspace_size);
      };
      const auto &fact = item.facts[slot];
      if (!owns(fact.value, fact.value_len))
        return fail("round 17 hint lifetime", f.source);
      for (size_t j = 0; j < fact.additional_exclusion_count; ++j) {
        const auto &e = fact.additional_exclusions[j];
        if (!owns(e.value, e.value_len))
          return fail("round 17 exclusion lifetime", f.source);
      }
      if (i >= 2 && i + 1 < count)
        hints.emplace_back(fact.value, fact.value_len);
    }
    std::sort(hints.begin(), hints.end());
    auto expected_hints = f.hints;
    std::sort(expected_hints.begin(), expected_hints.end());
    if (hints != expected_hints)
      return fail("round 17 loop-conditioned hint inventory", f.source);
    for (const char *value : samples) {
      std::vector<std::string> expected;
      if (!value && f.presence)
        expected = {"p/absent"};
      else
        for (const auto &row : f.matching) {
          std::string v = value ? value : "";
          expected.emplace_back(
              std::find(row.begin(), row.end(), v) != row.end() ? "p/yes"
                                                                : "p/no");
        }
      size_t matches = 0;
      for (size_t i = 0; i < count; ++i) {
        if (!contains(cases[i].facts[slot], value))
          continue;
        ++matches;
        std::vector<std::string> actual;
        if (!trace(cases[i].graph, actual) || actual != expected)
          return fail("round 17 ordered branch trace", f.source);
      }
      if (matches != 1)
        return fail("round 17 partition coverage", f.source);
    }
    auto &residual = cases[count - 1].facts[slot];
    const auto saved = residual;
    residual = {"x", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
    bool stale = shell_dep_graph_validate(&cases[count - 1].graph).valid;
    residual = saved;
    if (stale || !shell_dep_graph_validate(&cases[count - 1].graph).valid)
      return fail("round 17 stale exclusion", f.source);
  }
  // Discovery cannot make an unbound list word safe, invent a value for
  // an unknown comparator, or truncate five necessary exact alternatives.
  for (const auto &source : std::vector<std::string>{
           "for y in a b c d e; do " + equal + "; done",
           "for y in \"$z\"; do " + equal + "; done",
           "for y in a; do " + equal + "; done; " +
               guard(R"SAIR(test "${x-}" = "$z")SAIR"),
           "for y in; do :; done; " + equal,
           "for y in a; do " +
               guard(R"SAIR(test "${x-}" = "${z:?required}")SAIR") +
               "; done"}) {
    if (partition(source, nullptr) == SHELL_DEP_OK || count)
      return fail("round 17 incomplete partition", source);
    for (const auto &item : cases)
      if (item.graph.node_count || item.graph.edge_count ||
          item.graph.sair_operations || item.graph.scalar_assignments ||
          item.graph.entry_scalars || item.facts[0].name)
        return fail("round 17 partial publication", source);
  }
  // A requested peer axis can itself be overwritten by the loop. Its
  // original absent, empty and nonempty categories remain covered, even
  // though the reached comparison uses the loop's exact value.
  {
    constexpr size_t pair_capacity = SHELL_DEP_ENTRY_AUTO_PAIR_MAX_PARTITIONS;
    arena pair_arenas[pair_capacity];
    shell_dep_limits_t pair_limits[pair_capacity];
    for (size_t i = 0; i < pair_capacity; ++i)
      if (!pair_arenas[i].limits(8192, pair_limits[i]))
        return false;
    std::vector<shell_dep_entry_partition_t> pairs(pair_capacity);
    const shell_dep_entry_partition_key_t keys[] = {{"x", 1}, {"y", 1}};
    const std::string source = "for y in a; do " + equal + "; done";
    count = 99;
    if (shell_dep_graph_parse_abstract_entry_auto_partition_pair(
            source.data(), source.size(), "/workspace", pair_limits, nullptr, 0,
            keys, pairs.data(), &count) != SHELL_DEP_OK ||
        count != 12)
      return fail("round 17 overwritten peer partition", source);
    for (size_t i = 0; i < count; ++i) {
      std::vector<std::string> actual;
      const auto &item = pairs[i];
      const auto &peer = item.facts[1];
      bool peer_ok = i % 3 == 0
                         ? peer.kind == SHELL_DEP_SCALAR_EXACT && !peer.value
                     : i % 3 == 1 ? peer.kind == SHELL_DEP_SCALAR_EXACT &&
                                        peer.value && !peer.value_len
                                  : peer.kind == SHELL_DEP_SCALAR_NONEMPTY;
      if (!peer_ok || item.graph.entry_scalars != item.facts ||
          !trace(item.graph, actual) ||
          actual != std::vector<std::string>{i / 3 == 2 ? "p/yes" : "p/no"})
        return fail("round 17 overwritten peer trace", source);
    }
  }
  return true;
}

// A failed reached decision can request another partition hint from its
// current scalar bindings. Lexical discovery cannot in general reconstruct
// that state, and irrelevant lexical hints can consume the whole budget.
bool reached_refinement_partitions() {
  constexpr size_t capacity = SHELL_DEP_ENTRY_AUTO_PAIR_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t limits[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(8192, limits[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  const shell_dep_entry_partition_key_t keys[] = {{"x", 1}, {"y", 1}};
  auto guard = [](const char *condition) {
    return std::string("if ") + condition +
           "; then cat p/yes; else cat p/no; fi";
  };
  auto noise = [&](const char *name) {
    std::string out = "if false; then ";
    for (char c : std::string("abcd")) {
      std::string condition = std::string("test \"${") + name + "-}\" = " + c;
      out += guard(condition.c_str()) + "; ";
    }
    return out + "fi; ";
  };
  const std::string seq = "for y in a; do :; done; for z in b; do :; done; ";
  const std::string equal = guard(R"SAIR(test "${x-}" = "$y$z")SAIR");
  struct fixture {
    std::string source;
    std::vector<std::string> hints;
    // Each row is the full set of entry values selecting that comparison.
    std::vector<std::vector<std::string>> matching;
    bool presence = false;
    bool loop_guard = false;
  };
  const fixture fixtures[] = {
      {noise("x") + guard(R"SAIR(test "${x-}" = e)SAIR"), {"e"}, {{"e"}}},
      {noise("x") +
           R"SAIR(case "${x-}" in e) cat p/yes;; *) cat p/no;; esac)SAIR",
       {"e"},
       {{"e"}}},
      {noise("x") +
           R"SAIR(case "${x-}" in [ef]) cat p/yes;; *) cat p/no;; esac)SAIR",
       {"e", "f"},
       {{"e", "f"}}},
      {"for y in a; do for z in b; do for w in c; do " +
           guard(R"SAIR(test "${x-}" = "$y$z$w")SAIR") + "; done; done; done",
       {"abc"},
       {{"abc"}}},
      {seq + equal, {"ab"}, {{"ab"}}},
      {"for y in a; do :; done; for z in \"p/$y\"; do :; done; " +
           guard(R"SAIR(test "${x-}" = "$z")SAIR"),
       {"p/a"},
       {{"p/a"}}},
      {seq + "if test -v x; then " +
           guard(R"SAIR(test "${x#p}" = "$y$z")SAIR") +
           "; else cat p/absent; fi",
       {"ab", "pab"},
       {{"ab", "pab"}},
       true},
      {seq + guard(R"SAIR(test "${x-}$y$z" = "${x-}${x-}")SAIR"),
       {"ab"},
       {{"ab"}}},
      {seq +
           R"SAIR(case "${x-}$y$z" in cab) cat p/yes;; *) cat p/no;; esac)SAIR",
       {"c"},
       {{"c"}}},
      {seq + guard(R"SAIR(test "${x-}$y$z${x-}" = cabc)SAIR"), {"c"}, {{"c"}}},
      {noise("x") + guard(R"SAIR(test "${x-}" = e)SAIR") + "; " +
           guard(R"SAIR(test "${x-}" = f)SAIR"),
       {"e", "f"},
       {{"e"}, {"f"}}},
      {noise("x") +
           R"SAIR(while test "${x-}" = e; do cat p/yes; break; done; cat p/after)SAIR",
       {"e"},
       {{"e"}},
       false,
       true},
      {noise("x") +
           R"SAIR(until test "${x-}" != e; do cat p/yes; break; done; cat p/after)SAIR",
       {"e"},
       {{"e"}},
       false,
       true},
      {noise("x") +
           R"SAIR(if false; then cat p/other; elif test "${x-}" = e; then cat p/yes; else cat p/no; fi)SAIR",
       {"e"},
       {{"e"}}},
  };
  auto contains = [](const shell_dep_entry_scalar_t &f, const char *value) {
    if (f.kind == SHELL_DEP_SCALAR_EXACT)
      return value ? f.value &&
                         std::string(value) == std::string(f.value, f.value_len)
                   : !f.value;
    if (!value || !*value)
      return false;
    if (f.kind == SHELL_DEP_SCALAR_NONEMPTY)
      return true;
    if (f.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES ||
        std::string(value) == std::string(f.value, f.value_len))
      return false;
    for (size_t j = 0; j < f.additional_exclusion_count; ++j) {
      const auto &e = f.additional_exclusions[j];
      if (std::string(value) == std::string(e.value, e.value_len))
        return false;
    }
    return true;
  };
  auto trace = [](const shell_dep_graph_t &g) {
    std::vector<std::string> out;
    for (size_t i = 0; i < g.sair_operation_count; ++i) {
      const auto &op = g.sair_operations[i];
      if (op.kind != SHELL_SAIR_COMMAND_OCCURRENCE)
        continue;
      const auto &cmd = g.nodes[op.index].cmd;
      if (cmd.token_count == 2 &&
          std::string(cmd.tokens[0], cmd.token_lens[0]) == "cat")
        out.emplace_back(cmd.tokens[1], cmd.token_lens[1]);
    }
    return out;
  };
  size_t count = 0;
  auto partition = [&](const std::string &source, bool pair = false,
                       const shell_dep_entry_scalar_t *entry = nullptr) {
    count = 99;
    return pair ? shell_dep_graph_parse_abstract_entry_auto_partition_pair(
                      source.data(), source.size(), "/workspace", limits, entry,
                      entry ? 1 : 0, keys, cases.data(), &count)
                : shell_dep_graph_parse_abstract_entry_auto_partition(
                      source.data(), source.size(), "/workspace", limits, entry,
                      entry ? 1 : 0, "x", 1, cases.data(), &count);
  };
  auto validate = [&](const std::string &source, size_t axes) {
    for (size_t i = 0; i < count; ++i) {
      const auto &item = cases[i];
      if (item.graph.entry_scalars != item.facts ||
          item.graph.entry_scalar_count != axes ||
          !shell_dep_graph_validate(&item.graph).valid)
        return fail("round 18 reached-refinement validation", source);
      // Hints may come from a live loop binding or decoded composition in
      // a failed attempt. They must survive reuse of that attempt's arena.
      auto owns = [&](const char *p, size_t length) {
        auto inside = [&](const void *base, size_t size) {
          auto start = reinterpret_cast<uintptr_t>(base);
          auto addr = reinterpret_cast<uintptr_t>(p);
          return addr >= start && addr - start <= size &&
                 length <= size - (addr - start);
        };
        return !length || inside(source.data(), source.size()) ||
               inside(limits[i].workspace, limits[i].workspace_size);
      };
      for (size_t j = 0; j < axes; ++j) {
        const auto &f = item.facts[j];
        if (!owns(f.value, f.value_len))
          return fail("round 18 reached hint lifetime", source);
        for (size_t k = 0; k < f.additional_exclusion_count; ++k) {
          const auto &e = f.additional_exclusions[k];
          if (!owns(e.value, e.value_len))
            return fail("round 18 reached exclusion lifetime", source);
        }
      }
    }
    return true;
  };
  auto weaken = [&](size_t i) {
    auto &fact = cases[i].facts[0];
    if (fact.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES)
      return false;
    auto saved = fact;
    fact = {"x", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
    bool stale = shell_dep_graph_validate(&cases[i].graph).valid;
    fact = saved;
    return !stale && shell_dep_graph_validate(&cases[i].graph).valid;
  };
  const char *samples[] = {nullptr, "",     "a",  "b",   "c",   "d",
                           "e",     "f",    "ab", "abc", "p/a", "pab",
                           "é",     "\xff", "\r", "a b"};
  for (const auto &f : fixtures) {
    if (partition(f.source) != SHELL_DEP_OK || count != f.hints.size() + 3 ||
        !validate(f.source, 1))
      return fail("round 18 reached single partition", f.source);
    std::vector<std::string> hints;
    for (size_t i = 2; i + 1 < count; ++i)
      hints.emplace_back(cases[i].facts[0].value, cases[i].facts[0].value_len);
    auto expected_hints = f.hints;
    std::sort(hints.begin(), hints.end());
    std::sort(expected_hints.begin(), expected_hints.end());
    if (hints != expected_hints)
      return fail("round 18 reached hint inventory", f.source);
    for (const char *value : samples) {
      std::vector<std::string> expected;
      if (!value && f.presence)
        expected = {"p/absent"};
      else
        for (const auto &row : f.matching) {
          bool match = std::find(row.begin(), row.end(), value ? value : "") !=
                       row.end();
          if (match || !f.loop_guard)
            expected.emplace_back(match ? "p/yes" : "p/no");
        }
      if (f.loop_guard)
        expected.emplace_back("p/after");
      size_t matches = 0;
      for (size_t i = 0; i < count; ++i)
        if (contains(cases[i].facts[0], value)) {
          ++matches;
          if (trace(cases[i].graph) != expected)
            return fail("round 18 reached ordered trace", f.source);
        }
      if (matches != 1)
        return fail("round 18 reached single coverage", f.source);
    }
    if (!weaken(count - 1))
      return fail("round 18 reached stale exclusion", f.source);
  }
  struct pair_fixture {
    std::string source;
    size_t count;
    unsigned mode;
  };
  const pair_fixture pairs[] = {
      {"for z in p; do " + guard(R"SAIR(test "$z${y:+a}${x-}" = pab)SAIR") +
           "; done",
       15, 0},
      {noise("y") + guard(R"SAIR(test "${x-}" = a)SAIR"), 12, 1},
      // Former round 16 rejection: a rebound peer invalidates the original
      // lexical hints, but the reached comparison supplies the actual value.
      {"for y in b; do if test \"${y-}\" = a; then " +
           guard(R"SAIR(test "${x-}" = "p/$y")SAIR") +
           "; else cat p/other; fi; done; " +
           guard(R"SAIR(test "${x-}" = "$y")SAIR"),
       12, 2},
  };
  for (const auto &f : pairs) {
    if (partition(f.source, true) != SHELL_DEP_OK || count != f.count ||
        !validate(f.source, 2))
      return fail("round 18 reached pair partition", f.source);
    for (const char *x : samples)
      for (const char *y : samples) {
        std::vector<std::string> expected;
        std::string a = x ? x : "";
        bool match = f.mode == 0   ? a == (y && *y ? "b" : "ab")
                     : f.mode == 1 ? a == "a"
                                   : a == "b";
        if (f.mode == 2)
          expected.emplace_back("p/other");
        expected.emplace_back(match ? "p/yes" : "p/no");
        size_t matches = 0;
        for (size_t i = 0; i < count; ++i)
          if (contains(cases[i].facts[0], x) &&
              contains(cases[i].facts[1], y)) {
            ++matches;
            if (trace(cases[i].graph) != expected)
              return fail("round 18 reached pair trace", f.source);
          }
        if (matches != 1)
          return fail("round 18 reached pair coverage", f.source);
      }
    if (!weaken(count - 1))
      return fail("round 18 reached pair stale exclusion", f.source);
  }
  // Resetting optional hints must NOT reset an application's exclusion.
  const shell_dep_entry_scalar_t excluded = {
      "x", "a", 1, 1, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 0, {}};
  const std::string constrained = fixtures[0].source;
  if (partition(constrained, false, &excluded) != SHELL_DEP_OK || count != 2 ||
      !shell_dep_graph_validate(&cases[0].graph).valid ||
      !shell_dep_graph_validate(&cases[1].graph).valid ||
      !contains(cases[0].facts[0], "e") || contains(cases[1].facts[0], "a") ||
      contains(cases[1].facts[0], "e") || !contains(cases[1].facts[0], "f") ||
      trace(cases[0].graph) != std::vector<std::string>{"p/yes"} ||
      trace(cases[1].graph) != std::vector<std::string>{"p/no"} || !weaken(1))
    return fail("round 18 original exclusion preservation", constrained);
  // Reached discovery can repeat only with a new literal. A genuinely
  // unrepresentable inventory, unknown comparator or unsafe expansion must
  // never turn into a partial success.
  auto cleared = [&](size_t n) {
    if (count)
      return false;
    for (size_t i = 0; i < n; ++i) {
      const auto &item = cases[i];
      if (item.graph.node_count || item.graph.edge_count ||
          item.graph.sair_source || item.graph.sair_operations ||
          item.graph.scalar_assignments || item.graph.entry_scalars ||
          item.facts[0].name)
        return false;
    }
    return true;
  };
  std::string too_many;
  for (char c : std::string("efghi")) {
    std::string condition = std::string("test \"${x-}\" = ") + c;
    too_many += guard(condition.c_str()) + "; ";
  }
  for (const auto &source : std::vector<std::string>{
           noise("x") + too_many,
           noise("x") + guard(R"SAIR(test "${x-}" = "$z")SAIR"),
           noise("x") + guard(R"SAIR(test "${x:?required}" = e)SAIR"),
           noise("x") + guard(R"SAIR(test "${x-}" = e)SAIR") + "; cat \"$z\""})
    if (partition(source) == SHELL_DEP_OK ||
        !cleared(SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS))
      return fail("round 18 reached incomplete publication", source);
  const std::string pair_large = noise("x") +
                                 guard(R"SAIR(test "${x-}" = e)SAIR") + "; " +
                                 guard(R"SAIR(test "${y-}" = a)SAIR") + "; " +
                                 guard(R"SAIR(test "${y-}" = b)SAIR");
  if (partition(pair_large, true) == SHELL_DEP_OK || !cleared(capacity))
    return fail("round 18 reached pair capacity", pair_large);
  // Work exhaustion is a resource failure, not another refinement request.
  shell_source_operation_begin(constrained.data(), constrained.size());
  shell_source_work_limit(0);
  auto limited = partition(constrained);
  shell_source_operation_end();
  if (limited != SHELL_DEP_ETRUNC ||
      !cleared(SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS))
    return fail("round 18 reached shared work budget", constrained);
  return true;
}

// A reached ;;& search needs the original selector, not the current scalar
// table after its preceding arm. Demand-driven hints must preserve that
// distinction, and must not spend the partition inventory on later arms.
bool reached_retest_partitions() {
  constexpr size_t capacity = SHELL_DEP_ENTRY_AUTO_PAIR_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t limits[capacity];
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(8192, limits[i]))
      return false;
  std::vector<shell_dep_entry_partition_t> cases(capacity);
  const shell_dep_entry_partition_key_t keys[] = {{"x", 1}, {"y", 1}};
  const std::string noise = "if false; then if test \"${x-}\" = a; then :; fi; "
                            "if test \"${x-}\" = b; then :; fi; "
                            "if test \"${x-}\" = c; then :; fi; "
                            "if test \"${x-}\" = d; then :; fi; fi; ";
  struct fixture {
    std::string source;
    std::vector<std::string> hints;
    unsigned mode;
    bool pair = false;
  };
  const fixture fixtures[] = {
      {noise +
           R"SAIR(case "${x-}" in *) cat p/first ;;& e) cat p/yes;; *) cat p/no;; esac)SAIR",
       {"e"},
       0},
      {noise +
           R"SAIR(case "${x-}" in *) cat p/first ;;& e) cat p/yes;; esac; cat p/after)SAIR",
       {"e"},
       1},
      {noise +
           R"SAIR(case "${x-}" in *) cat p/first ;& z) cat p/forced ;;& e) cat p/yes;; *) cat p/no;; esac)SAIR",
       {"e"},
       2},
      {noise +
           R"SAIR(case "${x-}" in *) cat p/first ;;& [ef]) cat p/yes;; *) cat p/no;; esac)SAIR",
       {"e", "f"},
       3},
      {noise +
           R"SAIR(case "${x-}" in *) for x in z; do :; done; ;;& e) cat p/yes;; *) cat p/no;; esac; cat "p/$x")SAIR",
       {"e"},
       4},
      {noise +
           R"SAIR(for y in a; do :; done; case "${x-}$y" in *) for y in b; do :; done; ;;& ea) cat p/yes;; *) cat p/no;; esac; cat "p/$y")SAIR",
       {"e"},
       5},
      {noise +
           R"SAIR(case "${x-}" in *) cat p/first ;;& e) cat p/e ;;& f) cat p/f;; *) cat p/no;; esac)SAIR",
       {"e", "f"},
       6},
      {noise +
           R"SAIR(if test -v x; then case "${x#p}" in *) cat p/first ;;& e) cat p/yes;; *) cat p/no;; esac; else cat p/absent; fi)SAIR",
       {"e", "pe"},
       7},
      {noise +
           R"SAIR(case "${x-}${x-}" in *) cat p/first ;;& ee) cat p/yes;; *) cat p/no;; esac)SAIR",
       {"e"},
       0},
      {noise +
           R"SAIR(case "${x-}" in *) case a in a) cat p/nested;; esac ;;& e) cat p/yes;; *) cat p/no;; esac)SAIR",
       {"e"},
       8},
      {noise +
           R"SAIR(for y in a b; do case "${x-}$y" in *) cat p/first ;;& ea) cat p/yes;; eb) cat p/second;; *) cat p/no;; esac; done)SAIR",
       {"e"},
       9},
      {noise +
           R"SAIR(case "${x-}" in *) case "${x-}" in *) cat p/inner ;;& f) cat p/f;; *) cat p/notf;; esac ;;& e) cat p/e;; *) cat p/note;; esac)SAIR",
       {"e", "f"},
       10},
      {noise +
           R"SAIR(for t in a; do case "${x-}" in *) if test "${x-}" = e; then cat p/break; break; fi ;;& f) cat p/f;; *) cat p/no;; esac; done; cat p/after)SAIR",
       {"e", "f"},
       11},
      {noise +
           R"SAIR(for y in a; do :; done; case "${x-}$y" in *) for z in new; do :; done; for y in b; do :; done ;;& ea) cat p/yes;; *) cat p/no;; esac)SAIR",
       {"e"},
       12},
      {R"SAIR(case "${x-}" in e) cat p/yes;; *) cat p/no;; a) :;; b) :;; c) :;; d) :;; esac)SAIR",
       {"e"},
       12,
       true},
      {R"SAIR(case "${x-}" in *) cat p/first ;;& e) cat p/yes;; *) cat p/no;; a) :;; b) :;; c) :;; d) :;; esac)SAIR",
       {"e"},
       0,
       true},
      {noise +
           R"SAIR(case "${x-}${y:+p}" in *) cat p/first ;;& ep) cat p/yes;; *) cat p/no;; esac)SAIR",
       {"e", "ep"},
       13,
       true},
      {R"SAIR(case "${x-}" in e) cat p/e;; f) cat p/f;; *) cat p/no;; a) :;; b) :;; c) :;; esac)SAIR",
       {"e", "f"},
       14,
       true},
      {R"SAIR(case "${x-}${y:+p}" in *) for y in z; do :; done ;;& ep) cat p/yes;; *) cat p/no;; a) :;; b) :;; c) :;; d) :;; esac)SAIR",
       {"e", "ep"},
       15,
       true},
      // A nested break makes the retest unreachable. A later predicate
      // needs the fallback, but no hint from the skipped [abcd] is useful.
      {noise +
           R"SAIR(for t in a; do case "${x-}" in *) if true; then break; fi ;;& [abcd]) cat p/unreachable;; esac; done; if test "${x-}" = e; then cat p/yes; else cat p/no; fi)SAIR",
       {"e"},
       12},
  };
  auto contains = [](const shell_dep_entry_scalar_t &f, const char *value) {
    if (f.kind == SHELL_DEP_SCALAR_EXACT)
      return value ? f.value &&
                         std::string(value) == std::string(f.value, f.value_len)
                   : !f.value;
    if (!value || !*value)
      return false;
    if (f.kind == SHELL_DEP_SCALAR_NONEMPTY)
      return true;
    if (f.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES ||
        std::string(value) == std::string(f.value, f.value_len))
      return false;
    for (size_t j = 0; j < f.additional_exclusion_count; ++j) {
      const auto &e = f.additional_exclusions[j];
      if (std::string(value) == std::string(e.value, e.value_len))
        return false;
    }
    return true;
  };
  auto trace = [](const shell_dep_graph_t &g) -> std::vector<std::string> {
    std::vector<std::string> out;
    for (size_t i = 0; i < g.sair_operation_count; ++i) {
      const auto &op = g.sair_operations[i];
      if (op.kind != SHELL_SAIR_COMMAND_OCCURRENCE)
        continue;
      const auto &cmd = g.nodes[op.index].cmd;
      if (cmd.token_count != 2 ||
          std::string(cmd.tokens[0], cmd.token_lens[0]) != "cat")
        continue;
      // Tokens borrow raw source. Compare the resolved file identity in
      // command-occurrence order, including composed arguments after rebinds.
      size_t arguments = 0;
      for (size_t j = 0; j < g.edge_count; ++j) {
        const auto &edge = g.edges[j];
        if (edge.type != SHELL_EDGE_ARG ||
            (edge.from != op.index && edge.to != op.index))
          continue;
        const auto &doc = g.nodes[edge.from == op.index ? edge.to : edge.from];
        char path[512];
        shell_dep_file_identity_t identity;
        if (doc.type != SHELL_NODE_DOC || doc.doc.kind != SHELL_DOC_FILE ||
            !shell_dep_doc_file_identity_write(&g, &doc.doc, path, sizeof(path),
                                               &identity))
          return {"<invalid argument identity>"};
        std::string value(path, identity.length);
        if (value.compare(0, 11, "/workspace/") != 0)
          return {"<unexpected directory>"};
        out.push_back(value.substr(11));
        ++arguments;
      }
      if (arguments != 1)
        return {"<unexpected argument count>"};
    }
    return out;
  };
  auto expected = [](unsigned mode, const char *x,
                     const char *y) -> std::vector<std::string> {
    const std::string value = x ? x : "";
    const bool e = value == "e", f = value == "f";
    const char *branch = e ? "p/yes" : "p/no";
    switch (mode) {
    case 0:
      return {"p/first", branch};
    case 1:
      return e ? std::vector<std::string>{"p/first", "p/yes", "p/after"}
               : std::vector<std::string>{"p/first", "p/after"};
    case 2:
      return {"p/first", "p/forced", branch};
    case 3:
      return {"p/first", e || f ? "p/yes" : "p/no"};
    case 4:
      return {branch, "p/z"};
    case 5:
      return {branch, "p/b"};
    case 6:
      return e ? std::vector<std::string>{"p/first", "p/e", "p/no"}
               : std::vector<std::string>{"p/first", f ? "p/f" : "p/no"};
    case 7:
      return x ? std::vector<std::string>{"p/first",
                                          e || value == "pe" ? "p/yes" : "p/no"}
               : std::vector<std::string>{"p/absent"};
    case 8:
      return {"p/nested", branch};
    case 9:
      return {"p/first", branch, "p/first", e ? "p/second" : "p/no"};
    case 10:
      return {"p/inner", f ? "p/f" : "p/notf", e ? "p/e" : "p/note"};
    case 11:
      return {e ? "p/break" : f ? "p/f" : "p/no", "p/after"};
    case 12:
      return {branch};
    case 13:
      return {"p/first", value == (y && *y ? "e" : "ep") ? "p/yes" : "p/no"};
    case 14:
      return {e ? "p/e" : f ? "p/f" : "p/no"};
    default:
      return {value == (y && *y ? "e" : "ep") ? "p/yes" : "p/no"};
    }
  };
  size_t count = 0;
  auto partition = [&](const std::string &source, bool pair,
                       const shell_dep_entry_scalar_t *entry = nullptr) {
    count = 99;
    return pair ? shell_dep_graph_parse_abstract_entry_auto_partition_pair(
                      source.data(), source.size(), "/workspace", limits, entry,
                      entry ? 1 : 0, keys, cases.data(), &count)
                : shell_dep_graph_parse_abstract_entry_auto_partition(
                      source.data(), source.size(), "/workspace", limits, entry,
                      entry ? 1 : 0, "x", 1, cases.data(), &count);
  };
  const char *samples[] = {nullptr, "",   "a",  "b",  "c", "d",    "e",  "f",
                           "z",     "pe", "ep", "ee", "é", "\xff", "\r", "a b"};
  auto weaken = [&](shell_dep_entry_partition_t &item) {
    auto saved = item.facts[0];
    item.facts[0] = {"x", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
    bool stale = shell_dep_graph_validate(&item.graph).valid;
    item.facts[0] = saved;
    return !stale && shell_dep_graph_validate(&item.graph).valid;
  };
  for (const auto &f : fixtures) {
    if (partition(f.source, f.pair) != SHELL_DEP_OK ||
        count != (f.hints.size() + 3) * (f.pair ? 3 : 1))
      return fail("round 19 reached retest partition", f.source);
    std::vector<std::string> hints;
    bool tested = false;
    for (size_t i = 0; i < count; ++i) {
      auto &item = cases[i];
      const auto &g = item.graph;
      if (g.entry_scalars != item.facts ||
          g.entry_scalar_count != (f.pair ? 2 : 1) ||
          !shell_dep_graph_validate(&g).valid)
        return fail("round 19 reached retest validation", f.source);
      // Synthesized hints must outlive the selector snapshot and the
      // unsuccessful lowering that generated them.
      auto owns = [&](const char *p, size_t length) {
        auto inside = [&](const void *base, size_t size) {
          auto start = reinterpret_cast<uintptr_t>(base);
          auto addr = reinterpret_cast<uintptr_t>(p);
          return addr >= start && addr - start <= size &&
                 length <= size - (addr - start);
        };
        return !length || inside(f.source.data(), f.source.size()) ||
               inside(limits[i].workspace, limits[i].workspace_size);
      };
      for (size_t j = 0; j < g.entry_scalar_count; ++j) {
        const auto &fact = item.facts[j];
        if (!owns(fact.value, fact.value_len))
          return fail("round 19 retest hint lifetime", f.source);
        for (size_t k = 0; k < fact.additional_exclusion_count; ++k) {
          const auto &exclusion = fact.additional_exclusions[k];
          if (!owns(exclusion.value, exclusion.value_len))
            return fail("round 19 retest exclusion lifetime", f.source);
        }
      }
      const auto &x = item.facts[0];
      if (x.kind == SHELL_DEP_SCALAR_EXACT && x.value_len) {
        std::string hint(x.value, x.value_len);
        if (std::find(hints.begin(), hints.end(), hint) == hints.end())
          hints.push_back(hint);
      }
      if (x.kind == SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES && !tested) {
        if (!weaken(item))
          return fail("round 19 stale retest exclusion", f.source);
        tested = true;
      }
      if (f.mode == 4) {
        const size_t selector = f.source.find("${x-}\" in");
        size_t reads = 0;
        for (size_t j = 0; j < g.sair_operation_count; ++j) {
          const auto &op = g.sair_operations[j];
          if (op.kind == SHELL_SAIR_SCALAR_READ && op.source_offset == selector)
            ++reads;
        }
        if (reads != 1)
          return fail("round 19 original selector read inventory", f.source);
      }
    }
    auto wanted = f.hints;
    std::sort(hints.begin(), hints.end());
    std::sort(wanted.begin(), wanted.end());
    if (!tested || hints != wanted)
      return fail("round 19 retest hint inventory", f.source);
    for (const char *x : samples) {
      for (size_t j = 0; j < (f.pair ? sizeof(samples) / sizeof(*samples) : 1);
           ++j) {
        const char *y = samples[j];
        size_t matches = 0;
        for (size_t i = 0; i < count; ++i) {
          const auto &item = cases[i];
          if (!contains(item.facts[0], x) ||
              (f.pair && !contains(item.facts[1], y)))
            continue;
          ++matches;
          if (trace(item.graph) != expected(f.mode, x, y))
            return fail("round 19 retest ordered trace", f.source);
        }
        if (matches != 1)
          return fail("round 19 retest partition coverage", f.source);
      }
    }
  }
  // The retest's original x=e must survive rebinding x to z. Weaken the
  // retained graph's original entry fact, not its later assignment.
  const auto &rebound = fixtures[4].source;
  if (partition(rebound, false) != SHELL_DEP_OK || count != 4)
    return fail("round 19 rebound mutation setup", rebound);
  auto &selected = cases[2];
  auto saved = selected.facts[0];
  selected.facts[0] = {"x", "f", 1, 1, SHELL_DEP_SCALAR_EXACT, 0, {}};
  bool stale = shell_dep_graph_validate(&selected.graph).valid;
  selected.facts[0] = saved;
  if (stale || !shell_dep_graph_validate(&selected.graph).valid)
    return fail("round 19 stale original selector", rebound);
  // Mutate the external source at the retained validator boundary, leaving
  // the command journal unchanged. A now-terminated arm cannot retest.
  std::string source = fixtures[0].source;
  if (partition(source, false) != SHELL_DEP_OK || count != 4)
    return fail("round 19 retest terminator mutation setup", source);
  size_t terminator = source.find(";;&") + 2;
  source[terminator] = ' ';
  stale = shell_dep_graph_validate(&cases[2].graph).valid;
  source[terminator] = '&';
  if (stale || !shell_dep_graph_validate(&cases[2].graph).valid)
    return fail("round 19 stale retest terminator", source);
  const shell_dep_entry_scalar_t excluded = {
      "x", "a", 1, 1, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 0, {}};
  if (partition(source, false, &excluded) != SHELL_DEP_OK || count != 2 ||
      !contains(cases[0].facts[0], "e") || contains(cases[1].facts[0], "a") ||
      contains(cases[1].facts[0], "e") || !contains(cases[1].facts[0], "f") ||
      trace(cases[0].graph) != std::vector<std::string>{"p/first", "p/yes"} ||
      trace(cases[1].graph) != std::vector<std::string>{"p/first", "p/no"} ||
      !shell_dep_graph_validate(&cases[0].graph).valid || !weaken(cases[1]))
    return fail("round 19 original exclusion preservation", source);
  auto cleared = [&](size_t n) {
    if (count)
      return false;
    for (size_t i = 0; i < n; ++i) {
      const auto &item = cases[i];
      const auto &g = item.graph;
      if (g.node_count || g.edge_count || g.sair_source || g.sair_operations ||
          g.scalar_assignments || g.entry_scalars || item.facts[0].name)
        return false;
    }
    return true;
  };
  // Inverse discovery is not a proof of totality, a reached dynamic pattern,
  // a genuinely too-large domain, or an arbitrary wildcard language.
  for (
      const auto &invalid : std::vector<std::string>{
          noise +
              R"SAIR(case "${x-}" in *) : ;;& a|b|c|d|e) cat p/yes;; *) cat p/no;; esac)SAIR",
          noise +
              R"SAIR(case "${x-}" in *) : ;;& "$z") cat p/yes;; *) cat p/no;; esac)SAIR",
          noise +
              R"SAIR(case "${x-}" in *) : ;;& "${z:?required}") cat p/yes;; *) cat p/no;; esac)SAIR",
          noise +
              R"SAIR(case "$x" in *) : ;;& e) cat p/yes;; *) cat p/no;; esac)SAIR",
          noise +
              R"SAIR(case "${x-}" in *) : ;;& e*) cat p/yes;; *) cat p/no;; esac)SAIR",
          source + R"SAIR(; cat "$z")SAIR"})
    if (partition(invalid, false) == SHELL_DEP_OK ||
        !cleared(SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS))
      return fail("round 19 incomplete retest publication", invalid);
  const auto pair_large =
      noise +
      R"SAIR(case "${x-}" in *) : ;;& [ef]) cat p/yes;; *) cat p/no;; esac; if test "${y-}" = a; then cat p/peer; fi)SAIR";
  if (partition(pair_large, true) == SHELL_DEP_OK || !cleared(capacity))
    return fail("round 19 retest pair capacity", pair_large);
  shell_source_operation_begin(source.data(), source.size());
  shell_source_work_limit(0);
  auto limited = partition(source, false);
  shell_source_operation_end();
  if (limited != SHELL_DEP_ETRUNC ||
      !cleared(SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS))
    return fail("round 19 retest shared work budget", source);
  return true;
}

bool literal_operand_projections(arena &workspace) {
  shell_dep_limits_t limits;
  shell_dep_graph_t graph{};
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *fact) {
    graph = {};
    if (!workspace.limits(source.size() + 512, limits))
      return SHELL_DEP_EWORKSPACE;
    return shell_dep_graph_parse_abstract_entry_ir(
        source.data(), source.size(), "/workspace", &limits, fact, fact ? 1 : 0,
        &graph, nullptr);
  };
  const shell_dep_entry_scalar_t present = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  const shell_dep_entry_scalar_t nonempty = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
  const shell_dep_entry_scalar_t excludes = {
      "x", "*", 1, 1, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 0, {}};
  std::string prefix, decoded(24, 'a');
  for (size_t i = 0; i < 24; ++i)
    prefix += "'a'";
  const std::string long_pattern =
      "case \"$x\" in " + prefix + "?) cat p/yes;; *) cat p/no;; esac";
  struct fixture {
    std::string source;
    const char *exact;
    const shell_dep_entry_scalar_t *abstract = nullptr;
  };
  const fixture positives[] = {
      {"case ${x:+a\\\nb} in ''|ab) cat p/yes;; esac", nullptr},
      {"case \"${x:-a\\\nb}\" in ab) cat p/yes;; *) cat p/no;; esac", ""},
      {"case \"${x#p\\\nq}\" in a) cat p/yes;; *) cat p/no;; esac", "pqa"},
      {"case \"${x%p\\\nq}\" in a) cat p/yes;; *) cat p/no;; esac", "apq"},
      {"case \"${x/a\\\nb/z}\" in z) cat p/yes;; *) cat p/no;; esac", "ab"},
      {"case \"${x/a/b\\\nc}\" in bc) cat p/yes;; *) cat p/no;; esac", "a"},
      {R"SAIR(case "${x:-"a b"}" in 'a b') cat p/yes;; *) cat p/no;; esac)SAIR",
       ""},
      {R"SAIR(case ${x:-"a b"} in 'a b') cat p/yes;; *) cat p/no;; esac)SAIR",
       ""},
      {R"SAIR(case ${x:+"~"} in ''|'~') cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr},
      {R"SAIR(case ${x:+"a b"} in ''|'a b') cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr},
      {R"SAIR(if test "${x:+"a b"}" = "${x:+"a b"}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr},
      {R"SAIR(if test -n "${x:?"required"}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &nonempty},
      {R"SAIR(case "${x#"*"}" in a) cat p/yes;; *) cat p/no;; esac)SAIR", "*a"},
      {R"SAIR(case "${x##"*"}" in a) cat p/yes;; *) cat p/no;; esac)SAIR",
       "*a"},
      {R"SAIR(case "${x%"?"}" in a) cat p/yes;; *) cat p/no;; esac)SAIR", "a?"},
      {R"SAIR(if test -n "${x#"*"}${x%"?"}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &nonempty},
      {R"SAIR(if test -n "${x##"*"}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &excludes},
      {R"SAIR(case "${x/"*"/b}" in ba) cat p/yes;; *) cat p/no;; esac)SAIR",
       "*a"},
      {R"SAIR(case "${x//"*"/b}" in bb) cat p/yes;; *) cat p/no;; esac)SAIR",
       "**"},
      {R"SAIR(case "${x/#"*"/b}" in ba) cat p/yes;; *) cat p/no;; esac)SAIR",
       "*a"},
      {R"SAIR(if test "${x/"/"/b}" = ab; then cat p/yes; else cat p/no; fi)SAIR",
       "a/"},
      {R"SAIR(case "${x/"a/b"/z}" in z) cat p/yes;; *) cat p/no;; esac)SAIR",
       "a/b"},
      {R"SAIR(case "${x/a/"b c"}" in 'b c') cat p/yes;; *) cat p/no;; esac)SAIR",
       "a"},
      {R"SAIR(case "${x/a/"&"}" in '&') cat p/yes;; *) cat p/no;; esac)SAIR",
       "a"},
      {long_pattern, "aaaaaaaaaaaaaaaaaaaaaaaaa"},
  };
  auto fact_for = [](const char *v) {
    return shell_dep_entry_scalar_t{
        "x", v, 1, v ? (uint32_t)strlen(v) : 0, SHELL_DEP_SCALAR_EXACT, 0, {}};
  };
  auto paths_are = [&](const shell_dep_graph_t &g, const char *expected) {
    std::vector<std::string> paths;
    return predicate_paths(g, paths) &&
           paths ==
               std::vector<std::string>{std::string("/workspace/") + expected};
  };
  for (const auto &f : positives) {
    auto fact = fact_for(f.exact);
    if (parse(f.source, f.exact ? &fact : f.abstract) != SHELL_DEP_OK ||
        !graph.sair_source || !shell_dep_graph_validate(&graph).valid ||
        !paths_are(graph, "p/yes"))
      return fail("literal operand admission", f.source);
  }
  const fixture negatives[] = {
      {R"SAIR(if test -n "${x:?"required"}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &present},
      {R"SAIR(if test -n "${x:?"required"}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr},
      {R"SAIR(if test -n "${x##"*"}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &nonempty},
      {R"SAIR(if test -n "${x#"*"}${x%"?"}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &present},
      {"for t in ${x:-a\\\n b}; do cat \"$t\"; done", ""},
      {"for t in ${x/a/*}; do cat \"$t\"; done", "a"},
      {R"SAIR(case "${x:-"$y"}" in *) cat p/no;; esac)SAIR", ""},
      {R"SAIR(case "${x/a/&}" in *) cat p/no;; esac)SAIR", "a"},
      {R"SAIR(case "${x/""*/a}" in *) cat p/no;; esac)SAIR", "a"},
      {"case \"$x\" in " + std::string(257, 'a') + "?) cat p/yes;; esac", "a"},
  };
  for (const auto &f : negatives) {
    auto fact = fact_for(f.exact);
    if (parse(f.source, f.exact ? &fact : f.abstract) == SHELL_DEP_OK ||
        graph.node_count || graph.edge_count || graph.sair_source ||
        graph.sair_operations)
      return fail("unsupported operand publication", f.source);
  }
  // Source mutations must invalidate the decoded proof, not just its raw
  // spelling.
  struct mutation {
    std::string source;
    const char *value;
    std::string needle;
    size_t offset;
    char byte;
  };
  const mutation mutations[] = {
      {"case \"${x:-a\\\nb}\" in ab) cat p/yes;; *) cat p/no;; esac", "",
       "a\\\nb", 3, 'c'},
      {R"SAIR(case "${x#"*"}" in a) cat p/yes;; *) cat p/no;; esac)SAIR", "*a",
       "\"*\"", 1, '?'},
      {R"SAIR(case "${x/a/"&"}" in '&') cat p/yes;; *) cat p/no;; esac)SAIR",
       "a", "\"&\"", 1, '!'},
  };
  for (const auto &m : mutations) {
    std::string source = m.source;
    auto fact = fact_for(m.value);
    if (parse(source, &fact) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid)
      return fail("mutation setup", source);
    source[source.find(m.needle) + m.offset] = m.byte;
    if (shell_dep_graph_validate(&graph).valid)
      return fail("stale decoded operand", source);
  }
  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t partition_limits[capacity];
  shell_dep_entry_partition_t parts[capacity]{};
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(8192, partition_limits[i]))
      return false;
  struct partition_fixture {
    std::string source;
    std::vector<std::string> hints;
    bool empty_yes;
    bool absent_yes;
    bool has_absent;
  };
  const partition_fixture fixtures[] = {
      {"if test -v x; then if test -z \"${x%pq}${x#p\\\nq}\"; then cat p/yes; "
       "else cat p/no; fi; else cat p/absent; fi",
       {"pq"},
       true,
       false,
       true},
      {R"SAIR(if test -v x; then if test -z "${x#"*"}"; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"*"},
       true,
       false,
       true},
      {R"SAIR(if test -v x; then if test "${x/"*"/b}" = b; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"*", "b"},
       false,
       false,
       true},
      {R"SAIR(if test -v x; then if test "${x/a/"&"}" = "&"; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"a", "&"},
       false,
       false,
       true},
      {R"SAIR(case ${x:-"a b"} in 'a b') cat p/yes;; *) cat p/no;; esac)SAIR",
       {"a b"},
       true,
       true,
       false},
      {"case ${x-} in " + prefix + "[bc]) cat p/yes;; *) cat p/no;; esac",
       {decoded + "b", decoded + "c"},
       false,
       false,
       false},
  };
  for (const auto &f : fixtures) {
    size_t count = 0;
    if (shell_dep_graph_parse_abstract_entry_auto_partition(
            f.source.data(), f.source.size(), "/workspace", partition_limits,
            nullptr, 0, "x", 1, parts, &count) != SHELL_DEP_OK ||
        count != f.hints.size() + 3)
      return fail("automatic partition", f.source);
    std::vector<std::string> hints;
    for (size_t i = 0; i < count; ++i) {
      auto &item = parts[i];
      auto &fact = item.facts[0];
      auto owns = [&](const char *p, size_t n) {
        auto inside = [&](const void *base, size_t size) {
          auto start = reinterpret_cast<uintptr_t>(base),
               addr = reinterpret_cast<uintptr_t>(p);
          return addr >= start && addr - start <= size &&
                 n <= size - (addr - start);
        };
        return !n || inside(f.source.data(), f.source.size()) ||
               inside(partition_limits[i].workspace,
                      partition_limits[i].workspace_size);
      };
      if (!owns(fact.value, fact.value_len) ||
          !shell_dep_graph_validate(&item.graph).valid)
        return fail("partition lifetime/validation", f.source);
      for (size_t j = 0; j < fact.additional_exclusion_count; ++j)
        if (!owns(fact.additional_exclusions[j].value,
                  fact.additional_exclusions[j].value_len))
          return fail("exclusion lifetime", f.source);
      if (fact.kind == SHELL_DEP_SCALAR_EXACT) {
        const char *expected =
            !fact.value && f.has_absent ? "p/absent"
            : (fact.value_len || (fact.value ? f.empty_yes : f.absent_yes))
                ? "p/yes"
                : "p/no";
        if (!paths_are(item.graph, expected))
          return fail("exact partition branch", f.source);
        if (fact.value_len)
          hints.emplace_back(fact.value, fact.value_len);
      } else {
        if (fact.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES ||
            !paths_are(item.graph, "p/no"))
          return fail("residual partition branch", f.source);
        auto saved = fact;
        fact = nonempty;
        bool stale = shell_dep_graph_validate(&item.graph).valid;
        fact = saved;
        if (stale || !shell_dep_graph_validate(&item.graph).valid)
          return fail("residual exclusion mutation", f.source);
      }
    }
    auto wanted = f.hints;
    std::sort(wanted.begin(), wanted.end());
    std::sort(hints.begin(), hints.end());
    if (hints != wanted)
      return fail("literal inverse inventory", f.source);
  }
  return true;
}

bool mixed_literal_operands(arena &workspace) {
  shell_dep_limits_t limits;
  shell_dep_graph_t graph{};
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *fact) {
    graph = {};
    if (!workspace.limits(source.size() + 512, limits))
      return SHELL_DEP_EWORKSPACE;
    return shell_dep_graph_parse_abstract_entry_ir(
        source.data(), source.size(), "/workspace", &limits, fact, fact ? 1 : 0,
        &graph, nullptr);
  };
  const shell_dep_entry_scalar_t present = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  const shell_dep_entry_scalar_t nonempty = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
  const shell_dep_entry_scalar_t excludes = {
      "x", "*", 1, 1, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 0, {}};
  struct fixture {
    std::string source;
    const char *exact;
    const shell_dep_entry_scalar_t *abstract = nullptr;
  };
  const fixture positives[] = {
      {R"SAIR(case "${x#'*'}" in a) cat p/yes;; *) cat p/no;; esac)SAIR", "*a"},
      {R"SAIR(case ${x%'?'} in a) cat p/yes;; *) cat p/no;; esac)SAIR", "a?"},
      {R"SAIR(if test -n "${x##'*'}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &excludes},
      {R"SAIR(if test -n "${x#'*'}${x%'?'}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &nonempty},
      {R"SAIR(case "${x/'a/b'/z}" in z) cat p/yes;; *) cat p/no;; esac)SAIR",
       "a/b"},
      {R"SAIR(case ${x//'*'/b} in bb) cat p/yes;; *) cat p/no;; esac)SAIR",
       "**"},
      {R"SAIR(case "${x/a/'&'}" in '&') cat p/yes;; *) cat p/no;; esac)SAIR",
       "a"},
      {R"SAIR(case ${x/a/'&'} in '&') cat p/yes;; *) cat p/no;; esac)SAIR",
       "a"},
      {R"SAIR(case ${x:+p" q"r} in ''|'p qr') cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr},
      {R"SAIR(case "${x:-p" q"r}" in 'p qr') cat p/yes;; *) cat p/no;; esac)SAIR",
       ""},
      {R"SAIR(if test "${x:+p" q"r}" = "${x:+"p qr"}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr},
      {R"SAIR(if test -n "${x:?p" q"r}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &nonempty},
      {R"SAIR(case "${x#p"*"}" in a) cat p/yes;; *) cat p/no;; esac)SAIR",
       "p*a"},
      {R"SAIR(case "${x##p'*'}" in a) cat p/yes;; *) cat p/no;; esac)SAIR",
       "p*a"},
      {R"SAIR(case "${x%p"?"}" in a) cat p/yes;; *) cat p/no;; esac)SAIR",
       "ap?"},
      {R"SAIR(case "${x/p"*"/b}" in ba) cat p/yes;; *) cat p/no;; esac)SAIR",
       "p*a"},
      {R"SAIR(case "${x/p'/'q/z}" in z) cat p/yes;; *) cat p/no;; esac)SAIR",
       "p/q"},
      {R"SAIR(case "${x/a/p"&"q}" in 'p&q') cat p/yes;; *) cat p/no;; esac)SAIR",
       "a"},
      {R"SAIR(case "${x/a/p'&'q}" in 'p&q') cat p/yes;; *) cat p/no;; esac)SAIR",
       "a"},
      {R"SAIR(case "${x/a/'p'"&"q}" in 'p&q') cat p/yes;; *) cat p/no;; esac)SAIR",
       "a"},
      {R"SAIR(case "${x/#""/p}" in pa) cat p/yes;; *) cat p/no;; esac)SAIR",
       "a"},
      {R"SAIR(case "${x/%''/p}" in p) cat p/yes;; *) cat p/no;; esac)SAIR", ""},
      {R"SAIR(case "${x/""/p}" in a) cat p/yes;; *) cat p/no;; esac)SAIR", "a"},
      {R"SAIR(if test "${x//''/p}" = "$x"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &present},
      {R"SAIR(case "${x/#""/p}" in p*) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr, &present},
      {"case \"${x#p\\\n\"*\"}\" in a) cat p/yes;; *) cat p/no;; esac", "p*a"},
  };
  auto fact_for = [](const char *v) {
    return shell_dep_entry_scalar_t{
        "x", v, 1, v ? (uint32_t)strlen(v) : 0, SHELL_DEP_SCALAR_EXACT, 0, {}};
  };
  auto paths_are = [&](const shell_dep_graph_t &g, const char *expected) {
    std::vector<std::string> paths;
    return predicate_paths(g, paths) &&
           paths ==
               std::vector<std::string>{std::string("/workspace/") + expected};
  };
  for (const auto &f : positives) {
    auto fact = fact_for(f.exact);
    if (parse(f.source, f.exact ? &fact : f.abstract) != SHELL_DEP_OK ||
        !graph.sair_source || !shell_dep_graph_validate(&graph).valid ||
        !paths_are(graph, "p/yes"))
      return fail("round 21 literal operand admission", f.source);
  }
  const fixture negatives[] = {
      {R"SAIR(if test -n "${x:?p" q"r}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &present},
      {R"SAIR(if test -n "${x##'*'}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &nonempty},
      {R"SAIR(if test -n "${x#'*'}${x%'?'}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &present},
      {R"SAIR(case "${x#p"*"*[a-z]}" in *) cat p/no;; esac)SAIR", "p*a"},
      {R"SAIR(case "${x/p"*"*[a-z]/b}" in *) cat p/no;; esac)SAIR", "p*a"},
      {R"SAIR(case "${x/a/p"&"&}" in *) cat p/no;; esac)SAIR", "a"},
      {R"SAIR(case "${x:-p"$y"q}" in *) cat p/no;; esac)SAIR", ""},
      {R"SAIR(case "${x:-'a b'}" in *) cat p/no;; esac)SAIR", ""},
      {R"SAIR(for t in ${x/a/p" *"}; do cat "$t"; done)SAIR", "a"},
      {R"SAIR(case "${x/#""/p}" in *) cat p/no;; esac)SAIR", nullptr},
      {"case \"${x#'p\\\nq'}\" in *) cat p/no;; esac", "pq"},
      {R"SAIR(case "${x/a/p"&"~}" in *) cat p/no;; esac)SAIR", "a"},
      {R"SAIR(case "${x/''#a/z}" in *) cat p/no;; esac)SAIR", "a"},
      {R"SAIR(case "${x/""%a/z}" in *) cat p/no;; esac)SAIR", "a"},
      {R"SAIR(case ${x:+""a} in a) cat p/yes;; *) cat p/no;; esac)SAIR", "a"},
      {R"SAIR(case ${x:+p""q} in pq) cat p/yes;; *) cat p/no;; esac)SAIR", "a"},
  };
  for (const auto &f : negatives) {
    auto fact = fact_for(f.exact);
    if (parse(f.source, f.exact ? &fact : f.abstract) == SHELL_DEP_OK ||
        graph.node_count || graph.edge_count || graph.sair_source ||
        graph.sair_operations)
      return fail("round 21 unsupported operand publication", f.source);
  }
  // Source mutations must invalidate the decoded proof, not just its raw
  // spelling.
  struct mutation {
    std::string source;
    const char *value;
    std::string needle;
    size_t offset;
    char byte;
  };
  const mutation mutations[] = {
      {R"SAIR(case "${x#'*'}" in a) cat p/yes;; *) cat p/no;; esac)SAIR", "*a",
       "'*'", 1, '?'},
      {R"SAIR(case "${x/p'/'q/z}" in z) cat p/yes;; *) cat p/no;; esac)SAIR",
       "p/q", "'/'", 1, ':'},
      {R"SAIR(case "${x/a/p"&"q}" in 'p&q') cat p/yes;; *) cat p/no;; esac)SAIR",
       "a", "\"&\"", 1, '!'},
      {R"SAIR(case "${x/#""/p}" in pa) cat p/yes;; *) cat p/no;; esac)SAIR",
       "a", "#\"\"", 0, '%'},
      {R"SAIR(case "${x:-p" q"r}" in 'p qr') cat p/yes;; *) cat p/no;; esac)SAIR",
       "", "\" q\"", 2, 'z'},
  };
  for (const auto &m : mutations) {
    std::string source = m.source;
    auto fact = fact_for(m.value);
    if (parse(source, &fact) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid)
      return fail("round 21 mutation setup", source);
    source[source.find(m.needle) + m.offset] = m.byte;
    if (shell_dep_graph_validate(&graph).valid)
      return fail("round 21 stale decoded operand", source);
  }
  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t partition_limits[capacity];
  shell_dep_entry_partition_t parts[capacity]{};
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(8192, partition_limits[i]))
      return false;
  struct partition_fixture {
    std::string source;
    std::vector<std::string> hints;
    bool empty_yes;
    bool absent_yes;
    bool has_absent;
  };
  const partition_fixture fixtures[] = {
      {R"SAIR(if test -v x; then if test -z "${x#'*'}"; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"*"},
       true,
       false,
       true},
      {R"SAIR(if test -v x; then if test "${x/'a/b'/z}" = z; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"a/b", "z"},
       false,
       false,
       true},
      {R"SAIR(if test -v x; then if test "${x/a/'&'}" = '&'; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"a", "&"},
       false,
       false,
       true},
      {R"SAIR(case ${x:-p" q"r} in 'p qr') cat p/yes;; *) cat p/no;; esac)SAIR",
       {"p qr"},
       true,
       true,
       false},
      {R"SAIR(if test -v x; then if test -z "${x#p"*"}"; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"p*"},
       true,
       false,
       true},
      {R"SAIR(if test -v x; then if test "${x/p'*'/b}" = b; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"p*", "b"},
       false,
       false,
       true},
      {R"SAIR(if test -v x; then if test "${x/a/p"&"q}" = 'p&q'; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"a", "p&q"},
       false,
       false,
       true},
      {R"SAIR(if test -v x; then if test "${x/#""/p}" = pa; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"a"},
       false,
       false,
       true},
      {R"SAIR(if test -v x; then if test "${x/""/p}" = a; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"a"},
       false,
       false,
       true},
  };
  for (const auto &f : fixtures) {
    size_t count = 0;
    if (shell_dep_graph_parse_abstract_entry_auto_partition(
            f.source.data(), f.source.size(), "/workspace", partition_limits,
            nullptr, 0, "x", 1, parts, &count) != SHELL_DEP_OK ||
        count != f.hints.size() + 3)
      return fail("round 21 automatic partition", f.source);
    std::vector<std::string> hints;
    for (size_t i = 0; i < count; ++i) {
      auto &item = parts[i];
      auto &fact = item.facts[0];
      auto owns = [&](const char *p, size_t n) {
        auto inside = [&](const void *base, size_t size) {
          auto start = reinterpret_cast<uintptr_t>(base),
               addr = reinterpret_cast<uintptr_t>(p);
          return addr >= start && addr - start <= size &&
                 n <= size - (addr - start);
        };
        return !n || inside(f.source.data(), f.source.size()) ||
               inside(partition_limits[i].workspace,
                      partition_limits[i].workspace_size);
      };
      if (!owns(fact.value, fact.value_len) ||
          !shell_dep_graph_validate(&item.graph).valid)
        return fail("round 21 partition lifetime/validation", f.source);
      for (size_t j = 0; j < fact.additional_exclusion_count; ++j)
        if (!owns(fact.additional_exclusions[j].value,
                  fact.additional_exclusions[j].value_len))
          return fail("round 21 exclusion lifetime", f.source);
      if (fact.kind == SHELL_DEP_SCALAR_EXACT) {
        const char *expected =
            !fact.value && f.has_absent ? "p/absent"
            : (fact.value_len || (fact.value ? f.empty_yes : f.absent_yes))
                ? "p/yes"
                : "p/no";
        if (!paths_are(item.graph, expected))
          return fail("round 21 exact partition branch", f.source);
        if (fact.value_len)
          hints.emplace_back(fact.value, fact.value_len);
      } else {
        if (fact.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES ||
            !paths_are(item.graph, "p/no"))
          return fail("round 21 residual partition branch", f.source);
        auto saved = fact;
        fact = nonempty;
        bool stale = shell_dep_graph_validate(&item.graph).valid;
        fact = saved;
        if (stale || !shell_dep_graph_validate(&item.graph).valid)
          return fail("round 21 residual exclusion mutation", f.source);
      }
    }
    auto wanted = f.hints;
    std::sort(wanted.begin(), wanted.end());
    std::sort(hints.begin(), hints.end());
    if (hints != wanted)
      return fail("round 21 literal inverse inventory", f.source);
  }
  return true;
}

bool escaped_literal_operands(arena &workspace) {
  shell_dep_limits_t limits;
  shell_dep_graph_t graph{};
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *fact) {
    graph = {};
    if (!workspace.limits(source.size() + 512, limits))
      return SHELL_DEP_EWORKSPACE;
    return shell_dep_graph_parse_abstract_entry_ir(
        source.data(), source.size(), "/workspace", &limits, fact, fact ? 1 : 0,
        &graph, nullptr);
  };
  const shell_dep_entry_scalar_t present = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  const shell_dep_entry_scalar_t nonempty = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
  const shell_dep_entry_scalar_t excludes = {
      "x", "*", 1, 1, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 0, {}};
  struct fixture {
    std::string source;
    const char *exact;
    const shell_dep_entry_scalar_t *abstract = nullptr;
  };
  const fixture positives[] = {
      {R"SAIR(case "${x:+"\""}" in ''|'"') cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr},
      {R"SAIR(case ${x:+\$y} in ''|'$y') cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr},
      {R"SAIR(case ${x:+\`y} in ''|'`y') cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr},
      {R"SAIR(case "${x:+"p\"q"}" in ''|'p"q') cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr},
      {R"SAIR(case "${x:+"\\"}" in ''|'\') cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr},
      {R"SAIR(case ${x:+\}} in ''|\}) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr},
      {R"SAIR(case "${x:-\$y}" in '$y') cat p/yes;; *) cat p/no;; esac)SAIR",
       ""},
      {R"SAIR(if test -n "${x:?p\$q}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &nonempty},
      {R"SAIR(case "${x#\*}" in a) cat p/yes;; *) cat p/no;; esac)SAIR", "*a"},
      {R"SAIR(if test -n "${x##\*}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &excludes},
      {R"SAIR(if test -n "${x#\*}${x%\?}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &nonempty},
      {R"SAIR(case "${x#\$y}" in a) cat p/yes;; *) cat p/no;; esac)SAIR",
       "$ya"},
      {R"SAIR(case "${x#\`}" in a) cat p/yes;; *) cat p/no;; esac)SAIR", "`a"},
      {R"SAIR(case "${x#'$y'}" in a) cat p/yes;; *) cat p/no;; esac)SAIR",
       "$ya"},
      {R"SAIR(case "${x#'\'}" in a) cat p/yes;; *) cat p/no;; esac)SAIR",
       "\\a"},
      {R"SAIR(case "${x/\//b}" in abb) cat p/yes;; *) cat p/no;; esac)SAIR",
       "a/b"},
      {R"SAIR(case "${x//\//b}" in abb) cat p/yes;; *) cat p/no;; esac)SAIR",
       "a/b"},
      {R"SAIR(case "${x/\#a/b}" in pb) cat p/yes;; *) cat p/no;; esac)SAIR",
       "p#a"},
      {R"SAIR(case "${x/\%a/b}" in bp) cat p/yes;; *) cat p/no;; esac)SAIR",
       "%ap"},
      {R"SAIR(case "${x/a/\&}" in \&) cat p/yes;; *) cat p/no;; esac)SAIR",
       "a"},
      {R"SAIR(case "${x/a/\ }" in " ") cat p/yes;; *) cat p/no;; esac)SAIR",
       "a"},
      {R"SAIR(case "${x/a/\\}" in '\') cat p/yes;; *) cat p/no;; esac)SAIR",
       "a"},
      {R"SAIR(case "${x/a/'$y'}" in '$y') cat p/yes;; *) cat p/no;; esac)SAIR",
       "a"},
      {R"SAIR(case "${x/a/\`}" in '`') cat p/yes;; *) cat p/no;; esac)SAIR",
       "a"},
      {R"SAIR(case "${x/#\*/p}" in pa) cat p/yes;; *) cat p/no;; esac)SAIR",
       "*a"},
      {R"SAIR(case "${x/#"\$"/p}" in pa) cat p/yes;; *) cat p/no;; esac)SAIR",
       "$a"},
      {R"SAIR(case "${x/a/'\&'}" in '\&') cat p/yes;; *) cat p/no;; esac)SAIR",
       "a"},
  };
  auto fact_for = [](const char *v) {
    return shell_dep_entry_scalar_t{
        "x", v, 1, v ? (uint32_t)strlen(v) : 0, SHELL_DEP_SCALAR_EXACT, 0, {}};
  };
  auto paths_are = [&](const shell_dep_graph_t &g, const char *expected) {
    std::vector<std::string> paths;
    return predicate_paths(g, paths) &&
           paths ==
               std::vector<std::string>{std::string("/workspace/") + expected};
  };
  for (const auto &f : positives) {
    auto fact = fact_for(f.exact);
    if (parse(f.source, f.exact ? &fact : f.abstract) != SHELL_DEP_OK ||
        !graph.sair_source || !shell_dep_graph_validate(&graph).valid ||
        !paths_are(graph, "p/yes"))
      return fail("round 22 literal operand admission", f.source);
    for (size_t i = 0; i < graph.sair_operation_count; ++i) {
      const auto &op = graph.sair_operations[i];
      if (op.kind == SHELL_SAIR_SCALAR_READ && op.value_len == 1 &&
          op.value[0] == 'y')
        return fail("round 22 protected dollar is not a scalar read", f.source);
    }
  }
  const fixture negatives[] = {
      {R"SAIR(if test -n "${x:?p\$q}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &present},
      {R"SAIR(if test -n "${x##\*}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &nonempty},
      {R"SAIR(if test -n "${x#\*}${x%\?}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &present},
      {R"SAIR(case "${x:+\*}" in *) cat p/no;; esac)SAIR", "a"},
      {R"SAIR(case "${x:+"\}"}" in *) cat p/no;; esac)SAIR", "a"},
      {R"SAIR(case "${x#\**[a-z]}" in *) cat p/no;; esac)SAIR", "*a"},
      {R"SAIR(case "${x/\**[a-z]/b}" in *) cat p/no;; esac)SAIR", "*a"},
      {R"SAIR(case "${x/a/\\&}" in *) cat p/no;; esac)SAIR", "a"},
      {R"SAIR(case "${x/a/'`'}" in *) cat p/no;; esac)SAIR", "a"},
      {R"SAIR(for t in ${x/a/\ }; do cat "$t"; done)SAIR", "a"},
      {R"SAIR(for t in ${x/a/\*}; do cat "$t"; done)SAIR", "a"},
      {R"SAIR(case ${x:+\$y} in '$y') cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr},
  };
  for (const auto &f : negatives) {
    auto fact = fact_for(f.exact);
    if (parse(f.source, f.exact ? &fact : f.abstract) == SHELL_DEP_OK ||
        graph.node_count || graph.edge_count || graph.sair_source ||
        graph.sair_operations)
      return fail("round 22 unsupported operand publication", f.source);
  }
  // Decoded data may also reach exact file arguments. No expansion of a
  // retained dollar or backslash is invented by the graph constructor.
  const struct {
    const char *source, *value, *path;
  } fields[] = {
      {R"SAIR(for t in ${x:-p/\$y}; do cat "$t"; done)SAIR", "", "p/$y"},
      {R"SAIR(for t in ${x/a/p/\\b}; do cat "$t"; done)SAIR", "a", "p/\\b"},
      {R"SAIR(for t in "${x/a/p/\ }"; do cat "$t"; done)SAIR", "a", "p/ "},
  };
  for (const auto &f : fields) {
    std::string source = f.source;
    auto fact = fact_for(f.value);
    if (parse(source, &fact) != SHELL_DEP_OK || !graph.sair_source ||
        !shell_dep_graph_validate(&graph).valid || !paths_are(graph, f.path))
      return fail("round 22 escaped field identity", source);
  }
  // Source mutations must invalidate the decoded proof, not just its raw
  // spelling.
  struct mutation {
    std::string source;
    const char *value;
    std::string needle;
    size_t offset;
    char byte;
  };
  const mutation mutations[] = {
      {R"SAIR(case "${x:-\$y}" in '$y') cat p/yes;; *) cat p/no;; esac)SAIR",
       "", "\\$y", 2, 'z'},
      {R"SAIR(case "${x#\*}" in a) cat p/yes;; *) cat p/no;; esac)SAIR", "*a",
       "\\*", 1, '?'},
      {R"SAIR(case "${x/\//b}" in abb) cat p/yes;; *) cat p/no;; esac)SAIR",
       "a/b", "\\/", 1, '#'},
      {R"SAIR(case "${x/\#a/b}" in pb) cat p/yes;; *) cat p/no;; esac)SAIR",
       "p#a", "\\#", 1, '%'},
      {R"SAIR(case "${x/a/\&}" in \&) cat p/yes;; *) cat p/no;; esac)SAIR", "a",
       "/\\&", 2, '$'},
      {R"SAIR(case "${x#'$y'}" in a) cat p/yes;; *) cat p/no;; esac)SAIR",
       "$ya", "'$y'", 2, 'z'},
  };
  for (const auto &m : mutations) {
    std::string source = m.source;
    auto fact = fact_for(m.value);
    if (parse(source, &fact) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid)
      return fail("round 22 mutation setup", source);
    source[source.find(m.needle) + m.offset] = m.byte;
    if (shell_dep_graph_validate(&graph).valid)
      return fail("round 22 stale decoded operand", source);
  }
  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t partition_limits[capacity];
  shell_dep_entry_partition_t parts[capacity]{};
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(8192, partition_limits[i]))
      return false;
  struct partition_fixture {
    std::string source;
    std::vector<std::string> hints;
    bool empty_yes;
    bool absent_yes;
    bool has_absent;
  };
  const partition_fixture fixtures[] = {
      {R"SAIR(case ${x:-\$y} in '$y') cat p/yes;; *) cat p/no;; esac)SAIR",
       {"$y"},
       true,
       true,
       false},
      {R"SAIR(if test -v x; then if test -z "${x#\*}"; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"*"},
       true,
       false,
       true},
      {R"SAIR(if test -v x; then if test -z "${x#'$y'}"; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"$y"},
       true,
       false,
       true},
      {R"SAIR(if test -v x; then if test "${x/\//b}" = b; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"/", "b"},
       false,
       false,
       true},
      {R"SAIR(if test -v x; then if test "${x/\#a/b}" = b; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"#a", "b"},
       false,
       false,
       true},
      {R"SAIR(if test -v x; then if test "${x/a/\&}" = '&'; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"a", "&"},
       false,
       false,
       true},
      {R"SAIR(if test -v x; then if test "${x/a/'$y'}" = '$y'; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"a", "$y"},
       false,
       false,
       true},
      {R"SAIR(if test -v x; then if test -z "${x#'\'}"; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"\\"},
       true,
       false,
       true},
  };
  for (const auto &f : fixtures) {
    size_t count = 0;
    if (shell_dep_graph_parse_abstract_entry_auto_partition(
            f.source.data(), f.source.size(), "/workspace", partition_limits,
            nullptr, 0, "x", 1, parts, &count) != SHELL_DEP_OK ||
        count != f.hints.size() + 3)
      return fail("round 22 automatic partition", f.source);
    std::vector<std::string> hints;
    for (size_t i = 0; i < count; ++i) {
      auto &item = parts[i];
      auto &fact = item.facts[0];
      auto owns = [&](const char *p, size_t n) {
        auto inside = [&](const void *base, size_t size) {
          auto start = reinterpret_cast<uintptr_t>(base),
               addr = reinterpret_cast<uintptr_t>(p);
          return addr >= start && addr - start <= size &&
                 n <= size - (addr - start);
        };
        return !n || inside(f.source.data(), f.source.size()) ||
               inside(partition_limits[i].workspace,
                      partition_limits[i].workspace_size);
      };
      if (!owns(fact.value, fact.value_len) ||
          !shell_dep_graph_validate(&item.graph).valid)
        return fail("round 22 partition lifetime/validation", f.source);
      for (size_t j = 0; j < fact.additional_exclusion_count; ++j)
        if (!owns(fact.additional_exclusions[j].value,
                  fact.additional_exclusions[j].value_len))
          return fail("round 22 exclusion lifetime", f.source);
      if (fact.kind == SHELL_DEP_SCALAR_EXACT) {
        const char *expected =
            !fact.value && f.has_absent ? "p/absent"
            : (fact.value_len || (fact.value ? f.empty_yes : f.absent_yes))
                ? "p/yes"
                : "p/no";
        if (!paths_are(item.graph, expected))
          return fail("round 22 exact partition branch", f.source);
        if (fact.value_len)
          hints.emplace_back(fact.value, fact.value_len);
      } else {
        if (fact.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES ||
            !paths_are(item.graph, "p/no"))
          return fail("round 22 residual partition branch", f.source);
        auto saved = fact;
        fact = nonempty;
        bool stale = shell_dep_graph_validate(&item.graph).valid;
        fact = saved;
        if (stale || !shell_dep_graph_validate(&item.graph).valid)
          return fail("round 22 residual exclusion mutation", f.source);
      }
    }
    auto wanted = f.hints;
    std::sort(wanted.begin(), wanted.end());
    std::sort(hints.begin(), hints.end());
    if (hints != wanted)
      return fail("round 22 literal inverse inventory", f.source);
  }
  return true;
}

bool ansi_and_mixed_trim_operands(arena &workspace) {
  shell_dep_limits_t limits;
  shell_dep_graph_t graph{};
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *fact) {
    graph = {};
    if (!workspace.limits(source.size() + 512, limits))
      return SHELL_DEP_EWORKSPACE;
    return shell_dep_graph_parse_abstract_entry_ir(
        source.data(), source.size(), "/workspace", &limits, fact, fact ? 1 : 0,
        &graph, nullptr);
  };
  const shell_dep_entry_scalar_t present = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  const shell_dep_entry_scalar_t nonempty = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
  const shell_dep_entry_scalar_t excludes = {
      "x", "*", 1, 1, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 0, {}};
  struct fixture {
    std::string source;
    const char *exact;
    const shell_dep_entry_scalar_t *abstract = nullptr;
    const char *path = "p/yes";
  };
  auto fact_for = [](const char *v) {
    return shell_dep_entry_scalar_t{
        "x", v, 1, v ? (uint32_t)strlen(v) : 0, SHELL_DEP_SCALAR_EXACT, 0, {}};
  };
  auto paths_are = [&](const shell_dep_graph_t &g, const char *expected) {
    std::vector<std::string> paths;
    return predicate_paths(g, paths) &&
           paths ==
               std::vector<std::string>{std::string("/workspace/") + expected};
  };
  const fixture positives[] = {
      {R"SAIR(case ${x:+$'\x61'} in ''|a) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr},
      {R"SAIR(case "${x:+$'\n'}" in ''|$'\n') cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr},
      {R"SAIR(case "${x:+$'\x2a'}" in ''|'*') cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr},
      {R"SAIR(case "${x:+$'\xC3\xA9'}" in ''|é) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr},
      {R"SAIR(case "${x:+p$'\x61'}" in ''|pa) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr},
      {R"SAIR(case "${x:-$'\x61'}" in a) cat p/yes;; *) cat p/no;; esac)SAIR",
       ""},
      {R"SAIR(if test -n "${x:?$'required\x21'}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &nonempty},
      {R"SAIR(case "${x#$'\x2a'}" in a) cat p/yes;; *) cat p/no;; esac)SAIR",
       "*a"},
      {R"SAIR(case "${x%$'\x3f'}" in a) cat p/yes;; *) cat p/no;; esac)SAIR",
       "a?"},
      {R"SAIR(if test -n "${x##$'\x2a'}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &excludes},
      {R"SAIR(case "${x/$'\x2f'/b}" in abb) cat p/yes;; *) cat p/no;; esac)SAIR",
       "a/b"},
      {R"SAIR(case "${x//$'\x2f'/_}" in a_b_c) cat p/yes;; *) cat p/no;; esac)SAIR",
       "a/b/c"},
      {R"SAIR(case "${x/$'\x23a'/b}" in pb) cat p/yes;; *) cat p/no;; esac)SAIR",
       "p#a"},
      {R"SAIR(case "${x/a/$'\x26'}" in '&') cat p/yes;; *) cat p/no;; esac)SAIR",
       "a"},
      {R"SAIR(case "${x/a/p$'\x26'q}" in 'p&q') cat p/yes;; *) cat p/no;; esac)SAIR",
       "a"},
      {R"SAIR(case "${x#"p"*}" in a) cat p/yes;; *) cat p/no;; esac)SAIR",
       "pa"},
      {R"SAIR(case "${x##"p"*}" in '') cat p/yes;; *) cat p/no;; esac)SAIR",
       "pa"},
      {R"SAIR(case "${x%*"p"}" in a) cat p/yes;; *) cat p/no;; esac)SAIR",
       "ap"},
      {R"SAIR(case "${x#\**}" in a) cat p/yes;; *) cat p/no;; esac)SAIR", "*a"},
      {R"SAIR(case "${x#p"*"*}" in a) cat p/yes;; *) cat p/no;; esac)SAIR",
       "p*a"},
      {R"SAIR(case "${x##\**}" in '') cat p/yes;; *) cat p/no;; esac)SAIR",
       "*a"},
      {R"SAIR(case "${x#"["*}" in a) cat p/yes;; *) cat p/no;; esac)SAIR",
       "[a"},
      {R"SAIR(case "${x%*\?}" in a) cat p/yes;; *) cat p/no;; esac)SAIR", "a?"},
      {R"SAIR(case "${x#"p"?}" in a) cat p/yes;; *) cat p/no;; esac)SAIR",
       "pba"},
      {R"SAIR(case "${x#"p"["a"b]}" in '') cat p/yes;; *) cat p/no;; esac)SAIR",
       "pa"},
      {R"SAIR(case "${x#"p"[ab]}" in a) cat p/yes;; *) cat p/no;; esac)SAIR",
       "pba"},
      {R"SAIR(case "${x#"p"[!b]}" in a) cat p/yes;; *) cat p/no;; esac)SAIR",
       "pca"},
      {R"SAIR(case "${x##$'\x70'*}" in '') cat p/yes;; *) cat p/no;; esac)SAIR",
       "pa"},
      {R"SAIR(if test -n "${x#\**}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &excludes},
      {R"SAIR(if test -n "${x#\**}${x%*\?}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &nonempty},
      {R"SAIR(for t in ${x:-$'\x70'/a}; do cat "$t"; done)SAIR", "", nullptr,
       "p/a"},
      {R"SAIR(for t in "${x/a/$'p/\x26'}"; do cat "$t"; done)SAIR", "a",
       nullptr, "p/&"},
  };
  for (const auto &f : positives) {
    auto fact = fact_for(f.exact);
    if (parse(f.source, f.exact ? &fact : f.abstract) != SHELL_DEP_OK ||
        !graph.sair_source || !shell_dep_graph_validate(&graph).valid ||
        !paths_are(graph, f.path))
      return fail("round 23 ANSI-C and mixed trim admission", f.source);
  }
  const fixture negatives[] = {
      {R"SAIR(case "${x:+$'\u00e9'}" in *) cat p/no;; esac)SAIR", "a"},
      {R"SAIR(case "${x:+$'\x00a'}" in *) cat p/no;; esac)SAIR", "a"},
      {R"SAIR(case ${x:+$''a} in *) cat p/no;; esac)SAIR", "a"},
      {R"SAIR(case ${x:+$'\x01'} in *) cat p/no;; esac)SAIR", "a"},
      {R"SAIR(case "${x:+$'\x7f'}" in *) cat p/no;; esac)SAIR", "a"},
      {R"SAIR(if test -n "${x:?$'required'}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &present},
      {R"SAIR(if test -n "${x#\**}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &nonempty},
      {R"SAIR(if test -n "${x#\**}${x%*\?}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &present},
      {R"SAIR(case "${x#"p"[a-z]}" in *) cat p/no;; esac)SAIR", "pa"},
      {R"SAIR(case "${x#"p"["a"b-z]}" in *) cat p/no;; esac)SAIR", "pa"},
      {R"SAIR(case "${x#"p"@(a)}" in *) cat p/no;; esac)SAIR", "pa"},
      {R"SAIR(case "${x/\**[a-z]/b}" in *) cat p/no;; esac)SAIR", "*a"},
      {R"SAIR(for t in ${x:-$'a b'}; do cat "$t"; done)SAIR", ""},
      {R"SAIR(for t in ${x:-$'\x2a'}; do cat "$t"; done)SAIR", ""},
      {R"SAIR(case "${x/a/$'\x5c'&}" in *) cat p/no;; esac)SAIR", "a"},
  };
  for (const auto &f : negatives) {
    auto fact = fact_for(f.exact);
    if (parse(f.source, f.exact ? &fact : f.abstract) == SHELL_DEP_OK ||
        graph.node_count || graph.edge_count || graph.sair_source ||
        graph.sair_operations)
      return fail("round 23 unsupported operand publication", f.source);
  }
  const struct {
    const char *source, *value, *needle;
    size_t offset;
    char byte;
  } mutations[] = {
      {R"SAIR(case "${x#$'\x2a'}" in a) cat p/yes;; *) cat p/no;; esac)SAIR",
       "*a", "\\x2a", 3, 'b'},
      {R"SAIR(case "${x/$'\x2f'/b}" in abb) cat p/yes;; *) cat p/no;; esac)SAIR",
       "a/b", "\\x2f", 3, 'e'},
      {R"SAIR(case "${x/a/$'\x26'}" in '&') cat p/yes;; *) cat p/no;; esac)SAIR",
       "a", "\\x26", 3, '5'},
      {R"SAIR(case "${x#"p"*}" in a) cat p/yes;; *) cat p/no;; esac)SAIR", "pa",
       "\"p\"", 1, 'q'},
      {R"SAIR(case "${x#\**}" in a) cat p/yes;; *) cat p/no;; esac)SAIR", "*a",
       "\\**", 1, '?'},
      {R"SAIR(case "${x#"p"[ab]}" in a) cat p/yes;; *) cat p/no;; esac)SAIR",
       "pba", "[ab]", 2, 'c'},
  };
  for (const auto &m : mutations) {
    std::string source = m.source;
    auto fact = fact_for(m.value);
    if (parse(source, &fact) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid)
      return fail("round 23 mutation setup", source);
    source[source.find(m.needle) + m.offset] = m.byte;
    if (shell_dep_graph_validate(&graph).valid)
      return fail("round 23 stale operand proof", source);
  }
  // The decoder's retained storage must not escape into published entry facts.
  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t partition_limits[capacity];
  shell_dep_entry_partition_t parts[capacity]{};
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(8192, partition_limits[i]))
      return false;
  struct partition_fixture {
    std::string source;
    std::vector<std::string> hints;
    bool empty_yes;
  };
  const partition_fixture fixtures[] = {
      {R"SAIR(if test -v x; then if test "${x#$'\x2a'}" = a; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"a", "*a"},
       false},
      {R"SAIR(if test -v x; then if test "${x/$'\x2f'/b}" = b; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"/", "b"},
       false},
      {R"SAIR(if test -v x; then if test "${x/a/$'\x26'}" = '&'; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"a", "&"},
       false},
      {R"SAIR(if test -v x; then if test "${x#"p"*}" = a; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"a", "pa"},
       false},
      {R"SAIR(if test -v x; then if test -z "${x#"p"[ab]}"; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"pa", "pb"},
       true},
      {R"SAIR(if test -v x; then if test -z "${x#\**}"; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"*"},
       true},
  };
  for (const auto &f : fixtures) {
    size_t count = 0;
    if (shell_dep_graph_parse_abstract_entry_auto_partition(
            f.source.data(), f.source.size(), "/workspace", partition_limits,
            nullptr, 0, "x", 1, parts, &count) != SHELL_DEP_OK ||
        count != f.hints.size() + 3)
      return fail("round 23 automatic partition", f.source);
    std::vector<std::string> hints;
    for (size_t i = 0; i < count; ++i) {
      auto &item = parts[i];
      auto &fact = item.facts[0];
      auto owns = [&](const char *p, size_t n) {
        auto inside = [&](const void *base, size_t size) {
          auto start = reinterpret_cast<uintptr_t>(base),
               addr = reinterpret_cast<uintptr_t>(p);
          return addr >= start && addr - start <= size &&
                 n <= size - (addr - start);
        };
        return !n || inside(f.source.data(), f.source.size()) ||
               inside(partition_limits[i].workspace,
                      partition_limits[i].workspace_size);
      };
      if (!owns(fact.value, fact.value_len) ||
          !shell_dep_graph_validate(&item.graph).valid)
        return fail("round 23 partition lifetime/validation", f.source);
      for (size_t j = 0; j < fact.additional_exclusion_count; ++j)
        if (!owns(fact.additional_exclusions[j].value,
                  fact.additional_exclusions[j].value_len))
          return fail("round 23 exclusion lifetime", f.source);
      if (fact.kind == SHELL_DEP_SCALAR_EXACT) {
        const char *expected = !fact.value                       ? "p/absent"
                               : (fact.value_len || f.empty_yes) ? "p/yes"
                                                                 : "p/no";
        if (!paths_are(item.graph, expected))
          return fail("round 23 exact partition branch", f.source);
        if (fact.value_len)
          hints.emplace_back(fact.value, fact.value_len);
      } else {
        if (fact.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES ||
            !paths_are(item.graph, "p/no"))
          return fail("round 23 residual partition branch", f.source);
        auto saved = fact;
        fact = nonempty;
        bool stale = shell_dep_graph_validate(&item.graph).valid;
        fact = saved;
        if (stale || !shell_dep_graph_validate(&item.graph).valid)
          return fail("round 23 residual exclusion mutation", f.source);
      }
    }
    auto wanted = f.hints;
    std::sort(wanted.begin(), wanted.end());
    std::sort(hints.begin(), hints.end());
    if (hints != wanted)
      return fail("round 23 literal inverse inventory", f.source);
  }
  return true;
}

bool bounded_wildcard_replacements(arena &workspace) {
  shell_dep_limits_t limits;
  shell_dep_graph_t graph{};
  auto parse = [&](const std::string &source,
                   const shell_dep_entry_scalar_t *fact) {
    graph = {};
    if (!workspace.limits(source.size() + 512, limits))
      return SHELL_DEP_EWORKSPACE;
    return shell_dep_graph_parse_abstract_entry_ir(
        source.data(), source.size(), "/workspace", &limits, fact, fact ? 1 : 0,
        &graph, nullptr);
  };
  auto exact = [](const char *v) {
    return shell_dep_entry_scalar_t{
        "x", v, 1, v ? (uint32_t)strlen(v) : 0, SHELL_DEP_SCALAR_EXACT, 0, {}};
  };
  auto paths_are = [&](const shell_dep_graph_t &g,
                       const std::string &expected) {
    std::vector<std::string> paths;
    return predicate_paths(g, paths) &&
           paths == std::vector<std::string>{"/workspace/" + expected};
  };
  const shell_dep_entry_scalar_t present = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  const shell_dep_entry_scalar_t nonempty = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_NONEMPTY, 0, {}};
  const shell_dep_entry_scalar_t nullish = {
      "x", nullptr, 1, 0, SHELL_DEP_SCALAR_NULLISH, 0, {}};
  const shell_dep_entry_scalar_t excludes_pattern = {
      "x", "a*", 1, 2, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 0, {}};
  shell_dep_entry_scalar_t excludes = {
      "x", "a", 1, 1, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 1, {{"b", 1}}};
  const shell_dep_entry_scalar_t excludes_a = {
      "x", "a", 1, 1, SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES, 0, {}};
  struct fixture {
    std::string source;
    const char *value;
    const shell_dep_entry_scalar_t *abstract = nullptr;
    const char *path = "p/yes";
  };
  const fixture positives[] = {
      {R"SAIR(if test -n "${x/[ab]/}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &excludes},
      {R"SAIR(if test -n "${x/[ab]/}${x/#[cd]/}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &nonempty},
      {R"SAIR(case "${x/a*b/z}${x/a*b/y}" in zcyc) cat p/yes;; *) cat p/no;; esac)SAIR",
       "abbc"},
      {R"SAIR(case "${x/"a*b"/z}${x/a*b/y}" in abbcyc) cat p/yes;; *) cat p/no;; esac)SAIR",
       "abbc"},
      {R"SAIR(case "${x/a*b/z}${x/"a*b"/y}" in zcabbc) cat p/yes;; *) cat p/no;; esac)SAIR",
       "abbc"},
      {R"SAIR(case "${x/a*b/z}" in bzx) cat p/yes;; *) cat p/no;; esac)SAIR",
       "baabbx"},
      {R"SAIR(case "${x/a*b/z}" in z) cat p/yes;; *) cat p/no;; esac)SAIR",
       "abxab"},
      {R"SAIR(case "${x/a*b/z}" in ac) cat p/yes;; *) cat p/no;; esac)SAIR",
       "ac"},
      {R"SAIR(case "${x//a?/z}" in zza) cat p/yes;; *) cat p/no;; esac)SAIR",
       "abaca"},
      {R"SAIR(case "${x//[ab]/ab}" in abab) cat p/yes;; *) cat p/no;; esac)SAIR",
       "ab"},
      {R"SAIR(case "${x//[ab]/}" in c) cat p/yes;; *) cat p/no;; esac)SAIR",
       "abca"},
      {R"SAIR(case "${x/#a*/z}" in z) cat p/yes;; *) cat p/no;; esac)SAIR",
       "abc"},
      {R"SAIR(case "${x/#a*/z}" in ba) cat p/yes;; *) cat p/no;; esac)SAIR",
       "ba"},
      {R"SAIR(case "${x/%a*/z}" in cz) cat p/yes;; *) cat p/no;; esac)SAIR",
       "caaba"},
      {R"SAIR(case "${x/%*b/z}" in aabc) cat p/yes;; *) cat p/no;; esac)SAIR",
       "aabc"},
      {R"SAIR(case "${x//[!a]/z}" in azz) cat p/yes;; *) cat p/no;; esac)SAIR",
       "abc"},
      {R"SAIR(case "${x/\**/b}" in b) cat p/yes;; *) cat p/no;; esac)SAIR",
       "*a"},
      {R"SAIR(case "${x/p"*"*/b}" in b) cat p/yes;; *) cat p/no;; esac)SAIR",
       "p*a"},
      {R"SAIR(case "${x/"p"[ab]/z}" in za) cat p/yes;; *) cat p/no;; esac)SAIR",
       "pba"},
      {R"SAIR(case "${x/$'\x2a'*/b}" in b) cat p/yes;; *) cat p/no;; esac)SAIR",
       "*a"},
      {R"SAIR(case "${x/é*/b}" in ab) cat p/yes;; *) cat p/no;; esac)SAIR",
       "aéé"},
      {R"SAIR(case "${x/é?é/b}" in b) cat p/yes;; *) cat p/no;; esac)SAIR",
       "éaé"},
      {R"SAIR(case "${x//[ab]/z}" in ézé) cat p/yes;; *) cat p/no;; esac)SAIR",
       "éaé"},
      {R"SAIR(case "${x/*/z}" in z) cat p/yes;; *) cat p/no;; esac)SAIR", ""},
      {R"SAIR(case "${x//**/z}" in z) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr, &present},
      {R"SAIR(case "${x/#*/z}" in z) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr, &present},
      {R"SAIR(case "${x/%*/z}" in z) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr, &nonempty},
      {R"SAIR(if test -z "${x/*/}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &present},
      {R"SAIR(if test -n "${x//[ab]/z}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &nonempty},
      {R"SAIR(for t in ${x//[ ]/}; do cat "$t"; done)SAIR", "p/a b", nullptr,
       "p/ab"},
      {R"SAIR(for t in "${x/#p*/p/a b}"; do cat "$t"; done)SAIR", "prefix",
       nullptr, "p/a b"},
      {R"SAIR(for t in ${x/*/p/release}; do cat "$t"; done)SAIR", nullptr,
       &present, "p/release"},
      {R"SAIR(case "${x#"é"*}" in a) cat p/yes;; *) cat p/no;; esac)SAIR",
       "éa"},
      {R"SAIR(case "${x%%*'é'}" in '') cat p/yes;; *) cat p/no;; esac)SAIR",
       "aé"},
      {R"SAIR(case "${x#"é"[ab]}" in c) cat p/yes;; *) cat p/no;; esac)SAIR",
       "éac"},
      {R"SAIR(case "${x/"é"*/z}" in z) cat p/yes;; *) cat p/no;; esac)SAIR",
       "éa"},
      {R"SAIR(case "${x//"é"[ab]/z}" in zz) cat p/yes;; *) cat p/no;; esac)SAIR",
       "éaéb"},
      {R"SAIR(case "${x/$'\xc3\xa9'?/z}" in z) cat p/yes;; *) cat p/no;; esac)SAIR",
       "éa"},
      {R"SAIR(case "${x/?*/z}" in z) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr, &nonempty},
      {R"SAIR(case "${x//*?*/z}" in z) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr, &nonempty},
      {R"SAIR(case "${x/#*?/z}" in z) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr, &nonempty},
      {R"SAIR(case "${x/%?*/z}" in z) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr, &nonempty},
      {R"SAIR(case "${x/?*/z}" in '') cat p/yes;; *) cat p/no;; esac)SAIR", ""},
      {R"SAIR(case "${x/?*/z}" in z) cat p/yes;; *) cat p/no;; esac)SAIR",
       "\xff"},
      {R"SAIR(case "${x/*?*/}" in '') cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr, &present},
      {R"SAIR(if test -z "${x//*?/}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &present},
      {R"SAIR(case "${x/*?/z}" in ''|z) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr, &present},
      {R"SAIR(case "p${x/?*/z}q" in pq|pzq) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr, &present},
      {R"SAIR(if test "${x/*?/z}" = "${x:+z}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &present},
      {R"SAIR(if test "${x/?*/z}" != a; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &present},
      {R"SAIR(if test "${x//[a]/a}" = "$x"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &present},
      {R"SAIR(if test "${x/[aa]/a}" = "$x"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &present},
      {R"SAIR(if test "${x/#p[a]/pa}" = "$x"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &present},
      {R"SAIR(if test "${x/%[a]/a}" = a; then cat p/no; else cat p/yes; fi)SAIR",
       nullptr, &excludes_a},
      {R"SAIR(if test "${x//?/z}" = "${x//?/z}"; then cat p/yes; else cat p/no; fi)SAIR",
       "é"},
      {R"SAIR(if test "${x//?/z}" != q; then cat p/yes; else cat p/no; fi)SAIR",
       "é"},
      {R"SAIR(if test "${x/?/}" = "${x#?}"; then cat p/yes; else cat p/no; fi)SAIR",
       "éa"},
      {R"SAIR(case "${x//?/z}" in z|zz) cat p/yes;; *) cat p/no;; esac)SAIR",
       "é"},
      {R"SAIR(case "${x/?/z}" in z?|z) cat p/yes;; *) cat p/no;; esac)SAIR",
       "é"},
      {R"SAIR(for t in "p/${x//?/}"; do cat "$t"; done)SAIR", "é", nullptr,
       "p"},
      {R"SAIR(for t in "p/${x//?/}"; do cat "$t"; done)SAIR", "ééa", nullptr,
       "p"},
      {R"SAIR(if test "${x//[ab]/}" = a; then cat p/no; else cat p/yes; fi)SAIR",
       nullptr, &present},
      {R"SAIR(if test "${x//[ab]/z}" != a; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &present},
      {R"SAIR(if test "${x//[ab]/a}" != b; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &present},
  };
  for (const auto &f : positives) {
    auto fact = exact(f.value);
    if (parse(f.source, f.value ? &fact : f.abstract) != SHELL_DEP_OK ||
        !graph.sair_source || !shell_dep_graph_validate(&graph).valid ||
        !paths_are(graph, f.path))
      return fail("round 24 wildcard replacement", f.source);
  }
  const fixture negatives[] = {
      {R"SAIR(case "${x/*/z}" in *) cat p/no;; esac)SAIR", nullptr},
      {R"SAIR(case "${x/*/z}" in *) cat p/no;; esac)SAIR", nullptr, &nullish},
      {R"SAIR(case "${x//?/z}" in z) cat p/yes;; *) cat p/no;; esac)SAIR", "é"},
      {R"SAIR(case "${x/a*/z}" in *) cat p/no;; esac)SAIR", "\xff"},
      {R"SAIR(case "${x/[a-z]/z}" in *) cat p/no;; esac)SAIR", "a"},
      {R"SAIR(case "${x/@(a)/z}" in *) cat p/no;; esac)SAIR", "a"},
      {R"SAIR(case "${x/""a*/z}" in *) cat p/no;; esac)SAIR", "a"},
      {R"SAIR(case "${x/a*/&}" in *) cat p/no;; esac)SAIR", "a"},
      {R"SAIR(if test -n "${x/a*/}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &excludes_pattern},
      {R"SAIR(if test -n "${x//[ab]/}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &excludes},
      {R"SAIR(if test -n "${x//[ab]/z}"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &present},
      {R"SAIR(if test "${x/[ab]/"[ab]"}" = "$x"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &present},
      {R"SAIR(for t in ${x/a*/p/*}; do cat "$t"; done)SAIR", "abc"},
      {R"SAIR(for t in ${x/a*/p/a b}; do cat "$t"; done)SAIR", "abc"},
      {R"SAIR(for t in ${x/a*/}; do cat "$t"; done)SAIR", "abc"},
      {R"SAIR(case "${x/"é"*/z}" in *) cat p/no;; esac)SAIR", "\xff"},
      {R"SAIR(case "${x/$'\xc3'*$'\xa9'/z}" in *) cat p/no;; esac)SAIR", "é"},
      {R"SAIR(case "${x/"é"[a-z]/z}" in *) cat p/no;; esac)SAIR", "éa"},
      {R"SAIR(case "${x/?*/z}" in z) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr, &present},
      {R"SAIR(case "${x/?*/z}" in *) cat p/yes;; esac)SAIR", nullptr},
      {R"SAIR(case "${x/?*/}" in '') cat p/yes;; esac)SAIR", nullptr, &nullish},
      {R"SAIR(case "${x/??*/z}" in z) cat p/yes;; *) cat p/no;; esac)SAIR",
       nullptr, &nonempty},
      {R"SAIR(for t in ${x/?*/p/a b}; do cat "$t"; done)SAIR", nullptr,
       &nonempty},
      {R"SAIR(if test "${x//[ab]/a}" = "$x"; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &present},
      {R"SAIR(if test "${x//?/z}" = z; then cat p/yes; else cat p/no; fi)SAIR",
       "é"},
      {R"SAIR(case "${x//?/z}" in z) cat p/yes;; zz) cat p/no;; esac)SAIR",
       "é"},
      {R"SAIR(for t in "p/${x//?/z}"; do cat "$t"; done)SAIR", "é"},
      {R"SAIR(if test "${x//[ab]/a}" != a; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &present},
      {R"SAIR(if test "${x//p[ab]/}" != pa; then cat p/yes; else cat p/no; fi)SAIR",
       nullptr, &present},
  };
  for (const auto &f : negatives) {
    auto fact = exact(f.value);
    if (parse(f.source, f.value ? &fact : f.abstract) == SHELL_DEP_OK ||
        graph.node_count || graph.edge_count || graph.sair_source ||
        graph.sair_operations)
      return fail("round 24 unsupported wildcard publication", f.source);
  }
  // Variable-width matches share the existing per-word inventory limit.
  for (size_t count : {64u, 65u}) {
    std::string value(count, 'a');
    auto fact = exact(value.c_str());
    std::string source =
        R"SAIR(for t in "p/${x//[ab]/b}"; do cat "$t"; done)SAIR";
    auto status = parse(source, &fact);
    if ((count == 64 &&
         (status != SHELL_DEP_OK || !shell_dep_graph_validate(&graph).valid ||
          !paths_are(graph, "p/" + std::string(count, 'b')))) ||
        (count == 65 &&
         (status == SHELL_DEP_OK || graph.node_count || graph.sair_source)))
      return fail("round 24 match inventory capacity", source);
  }
  const struct {
    const char *source, *value, *needle;
    size_t offset;
    char byte;
  } mutations[] = {
      {R"SAIR(case "${x/a*b/z}" in bzx) cat p/yes;; *) cat p/no;; esac)SAIR",
       "baabbx", "a*b", 2, 'c'},
      {R"SAIR(case "${x//[ab]/z}" in zzc) cat p/yes;; *) cat p/no;; esac)SAIR",
       "abc", "[ab]", 2, 'c'},
      {R"SAIR(case "${x/#a*/z}" in z) cat p/yes;; *) cat p/no;; esac)SAIR",
       "abc", "a*", 0, 'b'},
      {R"SAIR(case "${x/\**/b}" in b) cat p/yes;; *) cat p/no;; esac)SAIR",
       "*a", "\\**", 1, '?'},
      {R"SAIR(case "${x/é?é/b}" in b) cat p/yes;; *) cat p/no;; esac)SAIR",
       "éaé", "?", 0, 'b'},
      {R"SAIR(case "${x/"é"*/z}" in z) cat p/yes;; *) cat p/no;; esac)SAIR",
       "éa", "*/z", 2, 'q'},
      {R"SAIR(case "${x//?/z}" in z|zz) cat p/yes;; *) cat p/no;; esac)SAIR",
       "é", "z|zz", 3, 'q'},
      {R"SAIR(if test "${x/?/}" = "${x#?}"; then cat p/yes; else cat p/no; fi)SAIR",
       "éa", "#?", 1, 'a'},
  };
  for (const auto &m : mutations) {
    std::string source = m.source;
    auto fact = exact(m.value);
    if (parse(source, &fact) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid)
      return fail("round 24 mutation setup", source);
    source[source.find(m.needle) + m.offset] = m.byte;
    if (shell_dep_graph_validate(&graph).valid)
      return fail("round 24 stale wildcard proof", source);
  }
  // The graph validator must reject a false abstract nonemptiness proof.
  std::string abstract_source =
      R"SAIR(if test -n "${x//[ab]/z}"; then cat p/yes; else cat p/no; fi)SAIR";
  if (parse(abstract_source, &nonempty) != SHELL_DEP_OK ||
      !shell_dep_graph_validate(&graph).valid)
    return fail("round 24 abstract mutation setup", abstract_source);
  graph.entry_scalars = &present;
  if (shell_dep_graph_validate(&graph).valid)
    return fail("round 24 weakened presence", abstract_source);

  {
    std::string source =
        R"SAIR(case "${x/?*/z}" in z) cat p/yes;; *) cat p/no;; esac)SAIR";
    if (parse(source, &nonempty) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid)
      return fail("round 25 abstract mutation setup", source);
    graph.entry_scalars = &present;
    if (shell_dep_graph_validate(&graph).valid)
      return fail("round 25 weakened nonempty", source);
  }
  {
    std::string source =
        R"SAIR(if test "${x//[a]/a}" = "$x"; then cat p/yes; else cat p/no; fi)SAIR";
    if (parse(source, &present) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid)
      return fail("round 25 singleton mutation setup", source);
    source[source.find("[a]") + 1] = 'b';
    if (shell_dep_graph_validate(&graph).valid)
      return fail("round 25 stale singleton identity", source);
  }
  {
    std::string source =
        R"SAIR(if test "${x//[ab]/z}" != a; then cat p/yes; else cat p/no; fi)SAIR";
    if (parse(source, &present) != SHELL_DEP_OK ||
        !shell_dep_graph_validate(&graph).valid)
      return fail("round 25 erased-byte mutation setup", source);
    source[source.find("/z}") + 1] = 'a';
    if (shell_dep_graph_validate(&graph).valid)
      return fail("round 25 erased-byte proof survived emitted member", source);
  }
  constexpr size_t capacity = SHELL_DEP_ENTRY_VALUE_MAX_PARTITIONS;
  arena arenas[capacity];
  shell_dep_limits_t partition_limits[capacity];
  shell_dep_entry_partition_t parts[capacity]{};
  for (size_t i = 0; i < capacity; ++i)
    if (!arenas[i].limits(8192, partition_limits[i]))
      return false;
  struct partition_fixture {
    std::string source;
    std::vector<std::string> hints;
    bool empty_yes;
    bool residual_yes = false;
  };
  const partition_fixture fixtures[] = {
      {R"SAIR(if test -v x; then if test "${x/[ab]/z}" = z; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"a", "b", "z"},
       false},
      {R"SAIR(if test -v x; then if test "${x/#[ab]/z}" = z; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"a", "b", "z"},
       false},
      {R"SAIR(if test -v x; then if test "${x/%[ab]/z}" = z; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"a", "b", "z"},
       false},
      {R"SAIR(if test -v x; then if test -z "${x/[ab]/}"; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"a", "b"},
       true},
      {R"SAIR(if test -v x; then if test -z "${x/#"p"[ab]/}"; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"pa", "pb"},
       true},
      {R"SAIR(if test -v x; then if test -z "${x/%[ab]/}"; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"a", "b"},
       true},
      {R"SAIR(if test -v x; then case "${x//*/z}" in z) cat p/yes;; *) cat p/no;; esac; else cat p/absent; fi)SAIR",
       {},
       true,
       true},
      {R"SAIR(if test -v x; then case "${x/*?/z}" in z) cat p/yes;; '') cat p/no;; esac; else cat p/absent; fi)SAIR",
       {},
       false,
       true},
      {R"SAIR(if test -v x; then if test "${x//[ab]/z}" = z; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"a", "b", "z"},
       false},
      {R"SAIR(if test -v x; then if test "${x//p[ab]/zz}" = zz; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"pa", "pb", "zz"},
       false},
      {R"SAIR(if test -v x; then if test "${x//[ab]/a}" = a; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"a", "b"},
       false},
      {R"SAIR(if test -v x; then if test "${x//[ab]/a}" = aa; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"aa", "ab", "ba", "bb"},
       false},
      {R"SAIR(if test -v x; then if test "${x//[a]/z}" = zz; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"aa", "az", "za", "zz"},
       false},
      {R"SAIR(if test -v x; then if test "${x//[ab]a/a}" = a; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"a", "aa", "ba"},
       false},
      {R"SAIR(if test -v x; then if test "${x//é[ab]/z}" = z; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       {"éa", "éb", "z"},
       false},
      {R"SAIR(if test -v x; then if test "${x//[ab]/}" = a; then cat p/no; else cat p/yes; fi; else cat p/absent; fi)SAIR",
       {},
       true,
       true},
  };
  for (const auto &f : fixtures) {
    size_t count = 0;
    if (shell_dep_graph_parse_abstract_entry_auto_partition(
            f.source.data(), f.source.size(), "/workspace", partition_limits,
            nullptr, 0, "x", 1, parts, &count) != SHELL_DEP_OK ||
        count != f.hints.size() + 3)
      return fail("round 24 automatic finite wildcard partition", f.source);
    std::vector<std::string> hints;
    for (size_t i = 0; i < count; ++i) {
      auto &item = parts[i];
      auto &fact = item.facts[0];
      auto owns = [&](const char *p, size_t n) {
        auto inside = [&](const void *base, size_t size) {
          auto start = reinterpret_cast<uintptr_t>(base),
               addr = reinterpret_cast<uintptr_t>(p);
          return addr >= start && addr - start <= size &&
                 n <= size - (addr - start);
        };
        return !n || inside(f.source.data(), f.source.size()) ||
               inside(partition_limits[i].workspace,
                      partition_limits[i].workspace_size);
      };
      if (!owns(fact.value, fact.value_len) ||
          !shell_dep_graph_validate(&item.graph).valid)
        return fail("round 24 partition validation/lifetime", f.source);
      for (size_t j = 0; j < fact.additional_exclusion_count; ++j)
        if (!owns(fact.additional_exclusions[j].value,
                  fact.additional_exclusions[j].value_len))
          return fail("round 24 exclusion lifetime", f.source);
      if (fact.kind == SHELL_DEP_SCALAR_EXACT) {
        const char *expected = !fact.value                       ? "p/absent"
                               : (fact.value_len || f.empty_yes) ? "p/yes"
                                                                 : "p/no";
        if (!paths_are(item.graph, expected))
          return fail("round 24 exact partition branch", f.source);
        if (fact.value_len)
          hints.emplace_back(fact.value, fact.value_len);
      } else {
        if (!paths_are(item.graph, f.residual_yes ? "p/yes" : "p/no"))
          return fail("round 24 residual branch", f.source);
        if (!f.hints.empty()) {
          if (fact.kind != SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES)
            return fail("round 24 residual domain", f.source);
          auto saved = fact;
          fact = nonempty;
          bool stale = shell_dep_graph_validate(&item.graph).valid;
          fact = saved;
          if (stale || !shell_dep_graph_validate(&item.graph).valid)
            return fail("round 24 residual exclusion mutation", f.source);
        }
      }
    }
    auto wanted = f.hints;
    std::sort(wanted.begin(), wanted.end());
    std::sort(hints.begin(), hints.end());
    if (hints != wanted)
      return fail("round 24 complete preimages", f.source);
  }
  // A finite inverse that exceeds the literal domain is not a partial proof.
  for (
      const std::string source :
      {R"SAIR(if test -v x; then if test "${x/[abcd]/z}" = z; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       R"SAIR(if test -v x; then if test "${x//[ab]/z}" = zz; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR",
       R"SAIR(if test -v x; then if test -z "${x//[ab]/}"; then cat p/yes; else cat p/no; fi; else cat p/absent; fi)SAIR"}) {
    size_t count = 99;
    if (shell_dep_graph_parse_abstract_entry_auto_partition(
            source.data(), source.size(), "/workspace", partition_limits,
            nullptr, 0, "x", 1, parts, &count) == SHELL_DEP_OK ||
        count)
      return fail("round 24 incomplete inverse publication", source);
    for (const auto &item : parts)
      if (item.graph.node_count || item.graph.sair_source ||
          item.graph.sair_operations)
        return fail("round 24 partial partition graph", source);
  }
  return true;
}

} // namespace

int main() {
  sair_test::arena workspace;
  if (!bounded_wildcard_replacements(workspace) ||
      !ansi_and_mixed_trim_operands(workspace) ||
      !escaped_literal_operands(workspace) ||
      !mixed_literal_operands(workspace) ||
      !literal_operand_projections(workspace) || !reached_retest_partitions() ||
      !reached_refinement_partitions() || !loop_conditioned_partitions() ||
      !peer_conditioned_partitions_and_decoded_equations() ||
      !resolved_repetitions_and_character_patterns(workspace) ||
      !entry_aware_partition_discovery(workspace) ||
      !utf8_finite_inverses_and_unknown_continued_names(workspace) ||
      !utf8_abstract_nullness_and_skipped_patterns(workspace) ||
      !error_identity_partitions_and_utf8_patterns(workspace) ||
      !boundaries(workspace) || !admission(workspace) ||
      !extra_words(workspace) || !next_boundaries(workspace) ||
      !branch_boundaries(workspace) || !entry_boundaries(workspace) ||
      !entry_extensions(workspace) || !abstract_boundaries(workspace) ||
      !entry_partitions() || !signed_and_numeric(workspace) ||
      !dynamic_terminal_option_guards(workspace) ||
      !lowered_compound_file_guards(workspace) ||
      !lowered_empty_binary_file_guards(workspace) ||
      !fallback_presence(workspace) ||
      !static_predicate_rejections(workspace) || !entry_partition_pairs() ||
      !transformed_entry_guards(workspace) ||
      !compound_read_mutations(workspace) || !dynamic_entry_guards(workspace) ||
      !test_argument_read_mutations(workspace) ||
      !dynamic_empty_file_guards(workspace) || !replacement_limits(workspace) ||
      !partial_predicate_boundaries(workspace) ||
      !partial_predicate_partitions() ||
      !refined_predicate_boundaries(workspace) || !equality_partitions() ||
      !finite_value_partitions() || !automatic_value_partitions() ||
      !automatic_pair_partitions() || !correlated_state_boundaries(workspace) ||
      !case_operations(workspace) || !extended_case_dispatch(workspace) ||
      !retained_case_operations(workspace) || !operation_ownership(workspace) ||
      !loop_history_validation(workspace) ||
      !source_journal_validation(workspace) ||
      !additional_sair_boundaries(workspace) ||
      !unconditional_case_fallthrough(workspace) ||
      !deterministic_retests_and_scalar_extensions(workspace) ||
      !scalar_transform_and_transfer_extensions(workspace) ||
      !guarded_retests_and_entry_word_extensions(workspace) ||
      !inert_fields_and_skipped_case_patterns(workspace) ||
      !continued_abstract_names_and_literal_transforms(workspace) ||
      !empty_patterns_and_constant_case_patterns(workspace) ||
      !symbolic_insertions_and_literal_patterns(workspace) ||
      !bounded_slice_and_utf8_star_patterns(workspace) ||
      !snapshot_expansion_context(workspace) ||
      !unknown_compositions_and_repeated_guards(workspace) ||
      !abstract_transform_partitions(workspace) ||
      !correlated_nullness_partitions(workspace) ||
      !category_value_projections(workspace) ||
      !multi_axis_category_projections(workspace) ||
      !partial_joint_projections(workspace) ||
      !category_affix_projections(workspace) ||
      !case_language_proofs(workspace) ||
      !finite_bracket_partitions(workspace) ||
      !quoted_case_patterns(workspace) ||
      !literal_brackets_and_encoded_selectors(workspace) ||
      !synthesized_entry_partitions() || !synthesized_pair_partitions() ||
      !literal_transform_preimages() || !repeated_scalar_preimages(workspace) ||
      !relational_word_equations(workspace) ||
      !relational_contribution_domains(workspace) ||
      !abstract_integer_and_data_domains(workspace) ||
      !relational_length_orders(workspace) ||
      !locale_length_domains(workspace) ||
      !locale_transform_domains(workspace) ||
      !locale_category_domains(workspace) ||
      !partial_locale_category_domains(workspace) ||
      !decoded_abstract_affixes(workspace) ||
      !locale_independent_entry_transforms(workspace) ||
      !symbolic_trim_intersections(workspace) ||
      !abstract_wildcard_boundaries(workspace) || !automatic_case_partitions())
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
    auto branches = sair_test::generate_scalar_branches(
        static_cast<uint8_t>(form), static_cast<uint8_t>(form),
        static_cast<uint8_t>(form % 9));
    auto headers = sair_test::generate_headers(static_cast<uint8_t>(form),
                                               static_cast<uint8_t>(form),
                                               static_cast<uint8_t>(form % 9));
    auto signed_numeric = sair_test::generate_signed_numeric(
        static_cast<uint8_t>(form), static_cast<uint8_t>(form),
        static_cast<uint8_t>(form % 9));
    auto stars = sair_test::generate_star_guards(
        static_cast<uint8_t>(form), static_cast<uint8_t>(form),
        static_cast<uint8_t>(form % 9));
    auto dynamic = sair_test::generate_dynamic_predicates(
        static_cast<uint8_t>(form), static_cast<uint8_t>(form),
        static_cast<uint8_t>(form % 9));
    auto wildcard_replacements =
        sair_test::generate_wildcard_replacements(static_cast<uint8_t>(form));
    auto patterns = sair_test::generate_pattern_replacements(
        static_cast<uint8_t>(form), static_cast<uint8_t>(form),
        static_cast<uint8_t>(form % 9));
    auto continued_names = sair_test::generate_continued_names(
        static_cast<uint8_t>(form), static_cast<uint8_t>(form),
        static_cast<uint8_t>(form % 9));
    if (!sair_test::implicit_list(next, workspace) ||
        !sair_test::general_case_lowering(static_cast<uint8_t>(form),
                                          static_cast<uint8_t>(form),
                                          workspace) ||
        !sair_test::abstract_wildcard_lowering(static_cast<uint8_t>(form),
                                               static_cast<uint8_t>(form),
                                               workspace) ||
        !sair_test::extended_case_lowering(
            static_cast<uint8_t>(form), static_cast<uint8_t>(form), workspace))
      return 1;
    if (!sair_test::literal_case_lowering(static_cast<uint8_t>(form),
                                          static_cast<uint8_t>(form >> 3),
                                          workspace) ||
        !sair_test::correlated_state_case(static_cast<uint8_t>(form),
                                          static_cast<uint8_t>(form),
                                          workspace) ||
        !sair_test::correlated_selector_case(static_cast<uint8_t>(form),
                                             static_cast<uint8_t>(form),
                                             workspace) ||
        !sair_test::finite_refinement_case(static_cast<uint8_t>(form),
                                           static_cast<uint8_t>(form),
                                           workspace) ||
        !sair_test::refined_predicate_case(static_cast<uint8_t>(form),
                                           static_cast<uint8_t>(form),
                                           workspace) ||
        !sair_test::abstract_predicate_case(static_cast<uint8_t>(form),
                                            static_cast<uint8_t>(form),
                                            workspace) ||
        !sair_test::generated(continued_names, workspace, true) ||
        !sair_test::generated(wildcard_replacements, workspace, true) ||
        !sair_test::generated(patterns, workspace, true) ||
        !sair_test::generated(dynamic, workspace, true) ||
        !sair_test::generated(signed_numeric, workspace, true) ||
        !sair_test::generated(stars, workspace, true) ||
        !sair_test::static_predicate_case(static_cast<uint8_t>(form),
                                          static_cast<uint8_t>(form),
                                          workspace) ||
        !sair_test::abstract_entry_case(static_cast<uint8_t>(form),
                                        static_cast<uint8_t>(form),
                                        workspace) ||
        !sair_test::generated(headers, workspace, true) ||
        !sair_test::generated(branches, workspace, true) ||
        !sair_test::generated(transforms, workspace, true) ||
        !sair_test::generated(parameters, workspace, true) ||
        !sair_test::generated(transfers, workspace, true) ||
        !sair_test::generated(ex, workspace, true) ||
        !sair_test::generated(next, workspace, true)) {
      fprintf(stderr, "generated selector %u\n", form);
      return 1;
    }
  }
  puts("SAIR invariants: PASS (5888 generated cases and fixed boundaries)");
  return 0;
}
