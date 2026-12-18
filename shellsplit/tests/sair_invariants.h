/* Independent, bounded SAIR test oracles shared by CTest and libFuzzer.
 * These compare observations, not the implementation's lowering plan or cache.
 * The literal counterpart is test input only; neither script is executed. */
#ifndef SHELLSPLIT_TEST_SAIR_INVARIANTS_H
#define SHELLSPLIT_TEST_SAIR_INVARIANTS_H

#include "shell_depgraph.h"
#include "shell_netstring.h"
#include "shell_sequence.h"
extern "C" {
#include "../src/shell_depgraph_internal.h"
#include "../src/shell_source_runtime_internal.h"
#include "sair_test_render.h"
}
#include "depgraph_invariants.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace sair_test {

inline bool fail(const char *reason, const std::string &source) {
  fprintf(stderr, "SAIR invariant: %s (source %zu bytes)\n", reason,
          source.size());
  fwrite(source.data(), 1, source.size(), stderr);
  fputc('\n', stderr);
  return false;
}

/* The caller can reuse this arena only after all borrowed graph/IR payloads
 * have been inspected or copied. Use a larger independent arena in tests
 * than the source-only hint; repeated values can amplify the required space. */
struct arena {
  std::vector<std::max_align_t> storage;

  bool limits(size_t length, shell_dep_limits_t &out) {
    out = SHELL_DEP_LIMITS_DEFAULT;
    size_t graph_bytes, source_bytes;
    if (!shell_dep_workspace_size(&out, &graph_bytes) ||
        !shell_source_workspace_size(length, &source_bytes) ||
        !shell_dep_workspace_alignment() ||
        shell_dep_workspace_alignment() > alignof(std::max_align_t) ||
        graph_bytes > SIZE_MAX - sizeof(std::max_align_t) ||
        source_bytes > (SIZE_MAX - graph_bytes - sizeof(std::max_align_t)) / 2)
      return false;
    size_t required = graph_bytes + 2 * source_bytes;
    storage.resize((required + sizeof(std::max_align_t) - 1) /
                   sizeof(std::max_align_t));
    out.workspace = storage.data();
    out.workspace_size = storage.size() * sizeof(std::max_align_t);
    return true;
  }
};

inline bool empty_failure(const shell_dep_graph_t &graph,
                          const shell_analysis_ir_t &ir,
                          const uint8_t *unresolved) {
  return graph.node_count == 0 && graph.edge_count == 0 &&
         graph.cwd_buf.len == 0 && !graph.scalar_assignments &&
         graph.scalar_assignment_count == 0 && !graph.entry_scalars &&
         graph.entry_scalar_count == 0 && !graph.sair_source &&
         !graph.sair_source_len && !graph.sair_operations &&
         !graph.sair_operation_count && !ir.operations && !ir.operation_count &&
         ir.count == 0 && ir.source_features == 0 &&
         !ir.has_abstract_arguments &&
         std::all_of(unresolved, unresolved + SHELL_DEP_MAX_NODES,
                     [](uint8_t b) { return b == 0; });
}

inline bool value_record(const shell_dep_word_value_t &value) {
  if (value.abstract_kind || !value.resolved || !value.dynamic ||
      value.count != 1 || !value.first || !value.netargv ||
      memchr(value.first, '\0', value.first_length))
    return false;
  shell_netstring_iter_t iter;
  shell_netstring_view_t field;
  return shell_netstring_iter_init(&iter, value.netargv, value.length) ==
             SHELL_NETSTRING_OK &&
         shell_netstring_iter_next(&iter, &field) == SHELL_NETSTRING_OK &&
         field.payload_length == value.first_length &&
         !memcmp(field.payload, value.first, value.first_length) &&
         shell_netstring_iter_next(&iter, &field) == SHELL_NETSTRING_DONE;
}

/* Small independent reference evaluator for the admitted scalar grammar.
 * It has no production lexer/cache dependency. Return zero for forms outside
 * this test oracle (notably physical continuations and arithmetic, which is
 * checked by separately enumerated generated cases), -1 for a recognized word
 * with wrong/missing
 * bytes, and 1 for agreement. Compare directly against the retained payload
 * so repeated large values do not require another expanded allocation. */
/* Independent candidate-length oracle. The general pattern matcher uses
 * memoized recursive choices for one entire candidate, not the production
 * streaming automaton or its reversed suffix traversal. */
inline bool trim_candidate(const std::string &candidate,
                           const std::string &pattern) {
  const size_t width = candidate.size() + 1;
  std::vector<int8_t> memo((pattern.size() + 1) * width, -1);
  auto match = [&](auto &&self, size_t p, size_t v) -> bool {
    auto &cached = memo[p * width + v];
    if (cached >= 0)
      return cached != 0;
    bool result = false;
    if (p == pattern.size())
      result = v == candidate.size();
    else if (pattern[p] == '*')
      result = self(self, p + 1, v) ||
               (v < candidate.size() && self(self, p, v + 1));
    else if (v < candidate.size()) {
      if (pattern[p] == '[') {
        size_t end = pattern.find(']', p + 1);
        if (end != std::string::npos) {
          size_t first = p + 1;
          bool negated = pattern[first] == '!';
          first += negated;
          bool member = pattern.substr(first, end - first).find(candidate[v]) !=
                        std::string::npos;
          result = member != negated && self(self, end + 1, v + 1);
        }
      } else
        result = (pattern[p] == '?' || pattern[p] == candidate[v]) &&
                 self(self, p + 1, v + 1);
    }
    cached = result;
    return result;
  };
  return match(match, 0, 0);
}

inline bool all_stars(const std::string &pattern) {
  return !pattern.empty() &&
         pattern.find_first_not_of('*') == std::string::npos;
}

inline std::string trim_reference(const std::string &value,
                                  const std::string &pattern, bool prefix,
                                  bool longest) {
  if (all_stars(pattern))
    return longest ? "" : value;
  auto star = pattern.find('*');
  bool general = pattern.find_first_of("?[") != std::string::npos ||
                 (star != std::string::npos &&
                  pattern.find('*', star + 1) != std::string::npos);
  if (!general && star == std::string::npos) {
    if (value.size() < pattern.size())
      return value;
    const size_t start = prefix ? 0 : value.size() - pattern.size();
    if (value.compare(start, pattern.size(), pattern) != 0)
      return value;
    return prefix ? value.substr(pattern.size()) : value.substr(0, start);
  }
  auto matches = [&](const std::string &candidate) {
    if (general)
      return trim_candidate(candidate, pattern);
    auto suffix = pattern.substr(star + 1);
    return candidate.size() >= pattern.size() - 1 &&
           candidate.compare(0, star, pattern, 0, star) == 0 &&
           candidate.compare(candidate.size() - suffix.size(), suffix.size(),
                             suffix) == 0;
  };
  bool found = false;
  size_t removed = 0;
  for (size_t n = 0; n <= value.size(); ++n) {
    if (matches(prefix ? value.substr(0, n) : value.substr(value.size() - n))) {
      found = true;
      removed = n;
      if (!longest)
        break;
    }
  }
  if (!found)
    return value;
  return prefix ? value.substr(removed)
                : value.substr(0, value.size() - removed);
}

/* The independent reference uses string find/replace on the evolving
 * result; advancing past inserted bytes makes global matches nonoverlapping
 * and never treats the inserted value as a fresh match. */
inline std::string replacement_reference(std::string value,
                                         const std::string &pattern,
                                         const std::string &replacement,
                                         char mode) {
  if (pattern.empty() || value.size() < pattern.size())
    return value;
  if (mode == '#' || mode == '%') {
    size_t pos = mode == '#' ? 0 : value.size() - pattern.size();
    if (!value.compare(pos, pattern.size(), pattern))
      value.replace(pos, pattern.size(), replacement);
    return value;
  }
  size_t pos = 0;
  while ((pos = value.find(pattern, pos)) != std::string::npos) {
    value.replace(pos, pattern.size(), replacement);
    if (mode != '/')
      break;
    pos += replacement.size();
  }
  return value;
}

/* Independent ASCII wildcard replacement oracle: enumerate candidate spans
 * in shell selection order, testing each complete candidate recursively.
 * Do not use the production streaming matcher or its match inventory. */
inline std::string
wildcard_replacement_reference(const std::string &value,
                               const std::string &pattern,
                               const std::string &replacement, char mode) {
  if (all_stars(pattern))
    return replacement;
  if (mode == '%') {
    for (size_t start = 0; start < value.size(); ++start)
      if (trim_candidate(value.substr(start), pattern))
        return value.substr(0, start) + replacement;
    return value;
  }
  std::string result;
  size_t cursor = 0;
  while (cursor < value.size()) {
    size_t width = value.size() - cursor;
    while (width && !trim_candidate(value.substr(cursor, width), pattern))
      --width;
    if (width) {
      result += replacement;
      cursor += width;
      if (mode != '/')
        break;
    } else {
      if (mode == '#')
        break;
      result += value[cursor++];
    }
  }
  return result + value.substr(cursor);
}

inline int scalar_word(const char *word, size_t length,
                       const shell_dep_scalar_assignment_t *const *state,
                       const shell_dep_scalar_fact_kind_t *kinds,
                       const shell_dep_word_value_t *value) {
  auto initial = [](unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
  };
  auto subsequent = [initial](unsigned char c) {
    return initial(c) || (c >= '0' && c <= '9');
  };
  const char continuation[] = {'\\', '\n'};
  if (!length ||
      std::search(word, word + length, continuation,
                  continuation + sizeof(continuation)) != word + length)
    return 0;
  char quoting = 0;
  bool quoted_word = false;
  size_t p = 0, end = length;
  auto plain = [subsequent](unsigned char c) {
    return subsequent(c) || c == '-' || c == '.' || c == '/';
  };
  bool parameter = false, equal = value != nullptr;
  size_t offset = 0;
  auto consume = [&](const char *bytes, size_t n) {
    if (!equal || n > value->first_length - offset ||
        memcmp(value->first + offset, bytes, n))
      equal = false;
    else
      offset += n;
  };
  while (p < end) {
    char c = word[p++];
    if (quoting == '\'') {
      if (c == '\'')
        quoting = 0;
      else
        consume(word + p - 1, 1);
      continue;
    }
    if ((!quoting && (c == '\'' || c == '"')) || (quoting == '"' && c == '"')) {
      if (quoting)
        quoting = 0;
      else {
        quoting = c;
        quoted_word = true;
      }
      continue;
    }
    if (c == '\\' && p < end) {
      if (!quoting || strchr("$`\"\\", word[p]))
        consume(word + p++, 1);
      else
        consume(word + p - 1, 1);
      continue;
    }
    if (c == '$' && p < end && (word[p] == '{' || initial(word[p]))) {
      bool braced = word[p] == '{';
      p += braced;
      bool measure = braced && p < end && word[p] == '#';
      p += measure;
      if (p == end || !initial(word[p]))
        return 0;
      size_t start = p++;
      while (p < end && subsequent(word[p]))
        ++p;
      size_t name_length = p - start;
      bool colon = false, bounded = false, longest = false;
      char op = measure ? 'L' : 0;
      size_t operand_start = p, operand_length = 0;
      size_t replacement_start = p, replacement_length = 0;
      char replacement_mode = 0;
      int64_t slice_start = 0, slice_length = 0;
      // Independent signed decimal conversion, with bounded magnitudes.
      auto index = [&](int64_t &n) {
        while (p < end && (word[p] == ' ' || word[p] == '\t'))
          ++p;
        bool minus = p < end && word[p] == '-';
        if (p < end && (minus || word[p] == '+'))
          ++p;
        size_t first = p;
        while (p < end && word[p] >= '0' && word[p] <= '9') {
          n = n * 10 + static_cast<unsigned>(word[p++] - '0');
          if (n > UINT32_MAX)
            return false;
        }
        if (minus)
          n = -n;
        bool valid = p != first && (p - first == 1 || word[first] != '0');
        while (p < end && (word[p] == ' ' || word[p] == '\t'))
          ++p;
        return valid;
      };
      if (braced) {
        if (p < end && word[p] != '}') {
          if (measure)
            return 0;
          colon = word[p] == ':';
          p += colon;
          if (p == end)
            return 0;
          if (colon && ((word[p] >= '0' && word[p] <= '9') || word[p] == ' ' ||
                        word[p] == '\t')) {
            op = 'S';
            if (!index(slice_start))
              return 0;
            if (p < end && word[p] == ':') {
              ++p;
              bounded = true;
              if (!index(slice_length))
                return 0;
            }
          } else {
            op = word[p++];
            if (!colon && (op == '#' || op == '%')) {
              if (p < end && word[p] == op) {
                longest = true;
                ++p;
              }
            } else if (!colon && op == '/') {
              op = 'R';
              if (p < end && strchr("/#%", word[p]))
                replacement_mode = word[p++];
              operand_start = p;
              while (p < end && word[p] != '/') {
                if (plain(word[p]) || word[p] == '*' || word[p] == '?')
                  ++p;
                else if (word[p] == '[') {
                  ++p;
                  if (p < end && word[p] == '!')
                    ++p;
                  size_t first = p;
                  while (p < end && plain(word[p]) && word[p] != '-' &&
                         word[p] != '/')
                    ++p;
                  if (p == first || p == end || word[p] != ']')
                    return 0;
                  ++p;
                } else
                  break;
              }
              operand_length = p - operand_start;
              if (!operand_length || operand_length > 64)
                return 0;
              if (p < end && word[p] == '/')
                ++p;
              replacement_start = p;
              while (p < end && plain(word[p]))
                ++p;
              replacement_length = p - replacement_start;
            } else if (op != '-' && op != '+') {
              return 0;
            }
            if (op != 'R') {
              operand_start = p;
              while (p < end) {
                bool trim = op == '#' || op == '%';
                if (trim && (word[p] == '*' || word[p] == '?'))
                  ++p;
                else if (trim && word[p] == '[') {
                  ++p;
                  if (p < end && word[p] == '!')
                    ++p;
                  size_t first = p;
                  while (p < end && plain(word[p]) && word[p] != '-')
                    ++p;
                  if (p == first || p == end || word[p] != ']')
                    return 0;
                  ++p;
                } else if (plain(word[p]))
                  ++p;
                else
                  break;
              }
              operand_length = p - operand_start;
            }
          }
        }
        if (p == end || word[p++] != '}')
          return 0;
      }
      parameter = true;
      const shell_dep_scalar_assignment_t *binding = nullptr;
      auto kind = SHELL_DEP_SCALAR_EXACT;
      for (size_t i = 0; i < SHELL_MAX_GROUPS; ++i)
        if (state[i] && state[i]->name_len == name_length &&
            !memcmp(state[i]->name, word + start, name_length)) {
          binding = state[i];
          kind = kinds[i];
          break;
        }
      if (!binding) {
        if (op == '+' && !operand_length)
          consume("", 0);
        else
          equal = false;
      } else if (kind != SHELL_DEP_SCALAR_EXACT) {
        // Independent three-way semantics: absent, empty, nonempty. For
        // each possible category compute the literal result, or flag it as
        // value-dependent. All categories must agree, not just a witness.
        unsigned possibilities = kind == SHELL_DEP_SCALAR_PRESENT    ? 6u
                                 : kind == SHELL_DEP_SCALAR_NONEMPTY ? 4u
                                 : kind == SHELL_DEP_SCALAR_NULLISH  ? 3u
                                                                     : 0u;
        std::string unanimous;
        bool first = true;
        for (unsigned category = 0; category < 3; ++category) {
          if (!(possibilities & (1u << category)))
            continue;
          bool set = category != 0, nonempty = category == 2;
          bool condition = colon ? nonempty : set;
          std::string selected;
          if (op == '+' || (op == '-' && !condition)) {
            if ((op == '+' && condition) || op == '-')
              selected.assign(word + operand_start, operand_length);
          } else if (set && op == 'R' &&
                     all_stars(
                         std::string(word + operand_start, operand_length))) {
            selected.assign(word + replacement_start, replacement_length);
          } else if (op == '-' && !nonempty) {
            // A selected original value is known empty in this category.
          } else if ((op == 'S' && set && bounded && !slice_length) ||
                     (set && (op == '#' || op == '%') && longest &&
                      all_stars(
                          std::string(word + operand_start, operand_length)))) {
            // Every character sequence has an empty zero-length slice or
            // is removed entirely by the longest all-matching pattern.
          } else {
            equal = false;
            break;
          }
          if (!first && selected != unanimous)
            equal = false;
          unanimous = selected;
          first = false;
        }
        if (first)
          equal = false;
        if (!quoting && !std::all_of(unanimous.begin(), unanimous.end(), plain))
          return 0;
        consume(unanimous.data(), unanimous.size());
      } else if (!binding->value) {
        if (op == '-')
          consume(word + operand_start, operand_length);
        else if (op == '+')
          consume("", 0);
        else
          equal = false;
      } else {
        const char *selected = binding->value;
        size_t selected_length = binding->value_len;
        std::string decimal;
        const bool present = !colon || binding->value_len != 0;
        if ((op == '-' && !present) || (op == '+' && present)) {
          selected = word + operand_start;
          selected_length = operand_length;
        } else if (op == '+') {
          selected_length = 0;
        } else if (op == 'L' || op == 'S' || op == '#' || op == '%' ||
                   op == 'R') {
          if (!((op == '#' || op == '%') && longest &&
                all_stars(std::string(word + operand_start, operand_length))) &&
              !std::all_of(selected, selected + selected_length,
                           [](unsigned char ch) { return ch < 128; }))
            return 0;
          if (op == 'L') {
            decimal = std::to_string(selected_length);
            selected = decimal.data();
            selected_length = decimal.size();
          } else if (op == 'S') {
            int64_t total = static_cast<int64_t>(selected_length);
            int64_t start = slice_start < 0 ? total + slice_start : slice_start;
            if (start < 0 || start > total) {
              selected_length = 0;
            } else {
              int64_t stop = !bounded ? total
                             : slice_length < 0
                                 ? total + slice_length
                                 : std::min(total, start + slice_length);
              if (stop < start)
                return -1;
              selected += start;
              selected_length = static_cast<size_t>(stop - start);
            }
          } else if (op == 'R') {
            if (selected_length > 512 || replacement_length > 512)
              return 0;
            std::string pattern(word + operand_start, operand_length);
            std::string repl(word + replacement_start, replacement_length);
            decimal = pattern.find_first_of("*?[") == std::string::npos
                          ? replacement_reference(
                                std::string(selected, selected_length), pattern,
                                repl, replacement_mode)
                          : wildcard_replacement_reference(
                                std::string(selected, selected_length), pattern,
                                repl, replacement_mode);
            selected = decimal.data();
            selected_length = decimal.size();
          } else {
            std::string pattern(word + operand_start, operand_length);
            if ((selected_length > 512 &&
                 pattern.find('*') != std::string::npos) ||
                (selected_length > 64 &&
                 (pattern.find_first_of("?[") != std::string::npos ||
                  std::count(pattern.begin(), pattern.end(), '*') > 1)))
              return 0;
            decimal = trim_reference(std::string(selected, selected_length),
                                     pattern, op == '#', longest);
            selected = decimal.data();
            selected_length = decimal.size();
          }
        }
        if (!quoting &&
            !std::all_of(selected, selected + selected_length, plain))
          return 0;
        consume(selected, selected_length);
      }
    } else {
      if ((!quoting && !plain(c)) || c == '`' ||
          (c == '$' && p < end && strchr("0123456789@*#?$!-([", word[p])))
        return 0;
      consume(word + p - 1, 1);
    }
  }
  return !parameter || quoting ? 0
         : equal && (quoted_word || offset != 0) &&
                 offset == value->first_length
             ? 1
             : -1;
}

/* Counts are checked by the existing independent graph invariant before this
 * runs. Every segment is used, every retained token belongs to its segment,
 * and every entry of its argument map is witnessed by an actual argv token.
 * For FILE arguments, the occurrence-local value must be the graph's value,
 * not a previous iteration's cache entry. */
inline bool inspect_ir(const char *source, size_t length,
                       const shell_dep_graph_t &graph,
                       const shell_analysis_ir_t &ir, size_t &stages) {
  stages = 0;
  if (ir.count > 64 || (!ir.count && (graph.node_count || graph.edge_count)))
    return false;
  size_t seen[64] = {}, entries[64] = {};
  const shell_dep_scalar_assignment_t *state[SHELL_MAX_GROUPS] = {};
  shell_dep_scalar_assignment_t entry[SHELL_MAX_GROUPS] = {};
  shell_dep_scalar_fact_kind_t kinds[SHELL_MAX_GROUPS] = {};
  if (graph.entry_scalar_count > SHELL_MAX_GROUPS)
    return false;
  for (size_t i = 0; i < graph.entry_scalar_count; ++i) {
    const auto &fact = graph.entry_scalars[i];
    entry[i].name = fact.name;
    entry[i].name_len = fact.name_len;
    entry[i].value = fact.value;
    entry[i].value_len = fact.value_len;
    state[i] = &entry[i];
    kinds[i] = fact.kind;
  }
  size_t next_assignment = 0;
  for (size_t s = 0; s < ir.count; ++s) {
    const auto &seg = ir.segments[s];
    if (!seg.source || !seg.length || seg.length > length ||
        !shellsplit_test_span_in_input(source, length, seg.source,
                                       static_cast<uint32_t>(seg.length)) ||
        seg.arguments.count > 64 * (SHELL_DEP_MAX_TOKENS - 1) ||
        (seg.arguments.count && !seg.arguments.entries))
      return false;
  }
  for (uint32_t n = 0; n < graph.node_count; ++n) {
    const auto &node = graph.nodes[n];
    if (node.type != SHELL_NODE_CMD)
      continue;
    if (!node.execution_ordinal || node.execution_ordinal > ir.count ||
        ++stages > 64)
      return false;
    size_t s = node.execution_ordinal - 1;
    while (next_assignment < graph.scalar_assignment_count &&
           graph.scalar_assignments[next_assignment].before_ordinal <=
               node.execution_ordinal) {
      const auto &assignment = graph.scalar_assignments[next_assignment++];
      state[assignment.variable_index] = &assignment;
      kinds[assignment.variable_index] = SHELL_DEP_SCALAR_EXACT;
    }
    ++seen[s];
    const auto &seg = ir.segments[s];
    // Compound conditions have no single-primary operand summary. Every
    // resolved word must start within the expression, even after a skip.
    if (node.cmd.kind == SHELL_COMMAND_CONDITIONAL &&
        !node.cmd.conditional_operand_count && seg.arguments.count) {
      const auto &cmd = node.cmd;
      if (!shellsplit_test_span_in_input(seg.source, seg.length,
                                         cmd.conditional_expression,
                                         cmd.conditional_expression_length))
        return false;
      for (uint32_t k = 0; k < cmd.conditional_expression_length; ++k) {
        const auto *value = shell_analysis_argument_lookup(
            &seg.arguments, cmd.conditional_expression + k);
        if (value) {
          if (!value_record(*value))
            return false;
          ++entries[s];
        }
      }
    }
    for (uint32_t k = 0; k < node.cmd.conditional_operand_count; k++) {
      const char *word = node.cmd.conditional_operands[k];
      uint32_t length = node.cmd.conditional_operand_lengths[k];
      if (!shellsplit_test_span_in_input(seg.source, seg.length, word, length))
        return false;
      const auto *value = shell_analysis_argument_lookup(&seg.arguments, word);
      if (value) {
        if (!value_record(*value) ||
            scalar_word(word, length, state, kinds, value) < 0)
          return false;
        ++entries[s];
      }
    }
    for (uint32_t t = 0; t < node.cmd.token_count; ++t) {
      if (!shellsplit_test_span_in_input(seg.source, seg.length,
                                         node.cmd.tokens[t],
                                         node.cmd.token_lens[t]))
        return false;
      const auto *value =
          shell_analysis_argument_lookup(&seg.arguments, node.cmd.tokens[t]);
      if (value) {
        if (!t || !value_record(*value))
          return false;
        ++entries[s];
      }
      if (t && scalar_word(node.cmd.tokens[t], node.cmd.token_lens[t], state,
                           kinds, value) < 0)
        return false;
    }
  }
  std::vector<bool> counted(graph.node_count);
  for (uint32_t e = 0; e < graph.edge_count; ++e) {
    const auto &edge = graph.edges[e];
    bool read = edge.type == SHELL_EDGE_READ;
    const auto &from = graph.nodes[read ? edge.to : edge.from];
    const auto &to = graph.nodes[read ? edge.from : edge.to];
    if ((edge.type != SHELL_EDGE_ARG && !read &&
         edge.type != SHELL_EDGE_WRITE && edge.type != SHELL_EDGE_APPEND) ||
        from.type != SHELL_NODE_CMD || to.type != SHELL_NODE_DOC ||
        to.doc.kind != SHELL_DOC_FILE ||
        !(to.doc.flags & SHELL_DEP_DOC_FLAG_RESOLVED_PATH))
      continue;
    if (edge.type != SHELL_EDGE_ARG && !counted[read ? edge.from : edge.to]) {
      counted[read ? edge.from : edge.to] = true;
      ++entries[from.execution_ordinal - 1];
    }
    const auto &view = ir.segments[from.execution_ordinal - 1].arguments;
    const auto *value = shell_analysis_argument_lookup(&view, to.doc.path);
    if (to.execution_ordinal != from.execution_ordinal || !value ||
        value->first_length != to.doc.value_len ||
        memcmp(value->first, to.doc.value, value->first_length))
      return false;
  }
  for (size_t s = 0; s < ir.count; ++s)
    if (!seen[s] || entries[s] != ir.segments[s].arguments.count)
      return false;
  return true;
}

struct sequences {
  shell_netstring_buffer_t raw = {}, typed = {};
  size_t count = 0;
  ~sequences() {
    shell_netstring_buffer_free(&raw);
    shell_netstring_buffer_free(&typed);
  }
  bool empty() const {
    return !count && !raw.data && !raw.length && !typed.data && !typed.length;
  }
  bool valid(size_t stages) const {
    size_t r = 0, t = 0;
    return count == stages && raw.data && typed.data &&
           shell_netstring_validate(raw.data, raw.length, &r) ==
               SHELL_NETSTRING_OK &&
           shell_netstring_validate(typed.data, typed.length, &t) ==
               SHELL_NETSTRING_OK &&
           r == count && t == count;
  }
  bool matches_argv(const std::vector<std::vector<std::string>> &argv) const {
    if (!valid(argv.size()))
      return false;
    shell_netstring_iter_t commands, types;
    shell_netstring_iter_init(&commands, raw.data, raw.length);
    shell_netstring_iter_init(&types, typed.data, typed.length);
    for (const auto &args : argv) {
      shell_netstring_view_t command, type, first;
      if (shell_netstring_iter_next(&commands, &command) !=
              SHELL_NETSTRING_OK ||
          shell_netstring_iter_next(&types, &type) != SHELL_NETSTRING_OK)
        return false;
      // An empty expected argv denotes a [[ ... ]] stage.
      if (args.empty()) {
        if (command.payload_length || type.payload_length != 8 ||
            memcmp(type.payload, "0:,2:CT,", 8))
          return false;
        continue;
      }
      if (command.payload_length != args[0].size() ||
          memcmp(command.payload, args[0].data(), args[0].size()))
        return false;
      size_t fields;
      shell_netstring_iter_t inner;
      if (shell_netstring_validate(type.payload, type.payload_length,
                                   &fields) != SHELL_NETSTRING_OK ||
          fields != args.size() ||
          shell_netstring_iter_init(&inner, type.payload,
                                    type.payload_length) !=
              SHELL_NETSTRING_OK ||
          shell_netstring_iter_next(&inner, &first) != SHELL_NETSTRING_OK ||
          first.payload_length != command.payload_length ||
          memcmp(first.payload, command.payload, command.payload_length))
        return false;
    }
    return true;
  }
  bool same(const sequences &other) const {
    return count == other.count && raw.length == other.raw.length &&
           typed.length == other.typed.length &&
           !memcmp(raw.data, other.raw.data, raw.length) &&
           !memcmp(typed.data, other.typed.data, typed.length);
  }
};

inline shell_process_status_t from_ir(const char *source, size_t length,
                                      const shell_analysis_ir_t &ir,
                                      const shell_process_limits_t *limits,
                                      sequences &result) {
  return shellsplit_test_render_sair(source, length, &ir, limits, &result.raw,
                                     &result.typed, &result.count);
}

inline shell_process_status_t standalone(const std::string &source,
                                         const shell_process_limits_t *limits,
                                         sequences &result) {
  return shell_build_anomaly_netseqs_buffer(source.data(), source.size(),
                                            limits, &result.raw, &result.typed,
                                            &result.count);
}

/* Allocating renderers have independent source and workspace budgets. In the
 * arbitrary-source path allow explicit resource exhaustion (never partial
 * publication); generated small scripts must succeed in both paths. */
inline bool anomaly_agreement(const std::string &source,
                              const shell_analysis_ir_t &ir, size_t stages,
                              bool require_success, sequences &derived) {
  sequences direct;
  auto a = from_ir(source.data(), source.size(), ir, nullptr, derived);
  auto b = standalone(source, nullptr, direct);
  auto valid = [stages, require_success](shell_process_status_t status,
                                         const sequences &result) {
    if (status == SHELL_PROCESS_OK)
      return result.valid(stages);
    return !require_success && result.empty() &&
           (status == SHELL_PROCESS_EOUTPUT_LIMIT ||
            status == SHELL_PROCESS_ENOMEM);
  };
  return valid(a, derived) && valid(b, direct) &&
         (a != SHELL_PROCESS_OK || b != SHELL_PROCESS_OK ||
          derived.same(direct));
}

/* Run once for arbitrary loop scripts, not for every graph capacity
 * variant. A failed lowering has no prefix semantics even on ETRUNC. */
inline bool arbitrary(const std::string &source, const char *cwd,
                      const shell_dep_limits_t &limits) {
  if (shell_analysis_loop_start(source.data(), source.size()) == source.size())
    return true;
  shell_dep_graph_t graph;
  shell_analysis_ir_t ir;
  uint8_t unresolved[SHELL_DEP_MAX_NODES];
  memset(&graph, 0xa5, sizeof(graph));
  memset(&ir, 0xa5, sizeof(ir));
  memset(unresolved, 0xa5, sizeof(unresolved));
  auto status = shell_dep_graph_parse_with_fast_resolver(
      source.data(), source.size(), cwd, &limits, nullptr, &graph, nullptr,
      unresolved, &ir);
  if (!shellsplit_test_depgraph_invariants(source.data(), source.size(), status,
                                           &graph, &limits))
    return fail("arbitrary graph invariants", source);
  if (status != SHELL_DEP_OK)
    return empty_failure(graph, ir, unresolved) ||
           fail("failed lowering published output", source);
  size_t stages;
  if (!inspect_ir(source.data(), source.size(), graph, ir, stages))
    return fail("IR occurrence/argument consistency", source);
  sequences derived;
  return anomaly_agreement(source, ir, stages, false, derived) ||
         fail("IR versus standalone anomaly output", source);
}

/* Source generation deliberately uses only single-quoted literal values and
 * ordinary known scalar references. The reference enumerator uses the original
 * C++ values, never parsed source, assignment metadata, or the SAIR resolver.
 */
inline std::string quote(const std::string &bytes) {
  std::string out = "'";
  for (char c : bytes)
    out += c == '\'' ? "'\\''" : std::string(1, c);
  return out + "'";
}

struct assignment {
  std::string name, value;
  size_t before_stage;
};
struct example {
  std::string source, literal;
  std::vector<std::vector<std::string>> argv;
  std::vector<assignment> assignments;
  std::vector<uint32_t> negations;
  std::vector<std::pair<size_t, std::string>> reads;
  // Literal argv loses parameter reads, but a literal -v still reads presence.
  std::vector<std::pair<size_t, std::string>> literal_reads;
  bool transfer = false;

  void assign(const std::string &name, const std::string &value) {
    assignments.push_back({name, value, argv.size()});
  }
  void command(std::vector<std::string> args, bool pipe = false,
               bool pipe_both = false, uint32_t negate = 0) {
    if (!literal.empty())
      literal += pipe_both ? " |& " : pipe ? " | " : "; ";
    for (uint32_t i = 0; i < negate; ++i)
      literal += "! ";
    negations.push_back(negate);
    literal += args[0];
    for (size_t i = 1; i < args.size(); ++i)
      literal += " " + quote(args[i]);
    argv.push_back(std::move(args));
  }
};

inline example generate(uint8_t form, uint8_t values, uint8_t counts) {
  static const char *const pool[] = {
      "a", "b", "", "a b", "$literal", "*", "a'b", "q\\z", "\"quoted\""};
  constexpr size_t nvalues = sizeof(pool) / sizeof(*pool);
  std::vector<std::string> outer, inner;
  for (unsigned i = 0; i < 1u + counts % 3; ++i)
    outer.emplace_back(pool[(values + (form & 1 ? 0 : i)) % nvalues]);
  for (unsigned i = 0; i < 1u + (counts / 3) % 3; ++i)
    inner.emplace_back(pool[(values / 9 + i + 1) % nvalues]);
  bool nested = form & 2, shadow = nested && (form & 4);
  bool branch = form & 8, truth = form & 16, pipeline = form & 32;
  bool repeat = form & 64, transfer = form & 128;
  // Keep the entire fixture comfortably below the 64-stage graph budget.
  if (nested && outer.size() * inner.size() > 6)
    inner.pop_back();
  const std::string name = shadow ? "x" : "y";
  example ex;
  ex.transfer = transfer;
  ex.source = "for x in";
  for (const auto &v : outer)
    ex.source += " " + quote(v);
  ex.source += "; do ";
  if (nested) {
    ex.source += "for " + name + " in";
    for (const auto &v : inner)
      ex.source += " " + quote(v);
    ex.source += "; do ";
  }
  std::string word =
      nested && !shadow ? "\"p/${x}/${y}-${x}\"" : "\"p/${x}-${x}\"";
  std::string body = "cat " + word;
  if (repeat)
    body += " " + word;
  if (pipeline)
    body += " | cat";
  body += "; ";
  if (branch)
    ex.source += truth ? "if true; then " + body + "else cat never; fi; "
                       : "if false; then cat never; else " + body + "fi; ";
  else
    ex.source += body;
  if (transfer)
    ex.source += "continue; cat skipped; ";
  if (nested)
    ex.source += "done; echo \"after:${x}\"; ";
  ex.source += "done";

  for (const auto &x : outer) {
    ex.assign("x", x);
    for (const auto &y : nested ? inner : std::vector<std::string>{x}) {
      if (nested)
        ex.assign(name, y);
      if (branch)
        ex.command({truth ? "true" : "false"});
      std::string current = shadow ? y : x;
      std::string path = nested && !shadow ? "p/" + x + "/" + y + "-" + x
                                           : "p/" + current + "-" + current;
      std::vector<std::string> args = {"cat", path};
      if (repeat)
        args.push_back(path);
      ex.command(std::move(args));
      if (pipeline)
        ex.command({"cat"}, true);
      if (transfer)
        ex.command({"continue"});
    }
    if (nested)
      ex.command({"echo", "after:" + (shadow ? inner.back() : x)});
  }
  return ex;
}

/* Insert physical continuations only at logical identifier boundaries.
 * The expected argv and assignments are generated from the logical names
 * and values, not from either parser's reported source spans. */
inline example generate_continued_names(uint8_t form, uint8_t values,
                                        uint8_t counts) {
  static const char *const pool[] = {"a", "p/b", "z-c", "", "a b", "*", "$x"};
  bool bare = form & 1;
  size_t nvalues = bare ? 3 : sizeof(pool) / sizeof(*pool);
  std::string first = pool[values % nvalues];
  std::string second = pool[(values + 1) % nvalues];
  std::string inner = pool[(values + 2) % nvalues];
  auto reference = [&](const std::string &name, bool braced, unsigned choice) {
    std::string word = braced ? "${" + name + "}" : "$" + name;
    size_t positions = word.size() - (braced ? 1 : 0);
    word.insert(1 + choice % positions, (form & 2) ? "\\\n\\\n" : "\\\n");
    return word;
  };
  std::string a = reference("item", form & 4, form >> 3);
  std::string b = reference("itam", form & 8, counts);
  std::string combined = "p/" + reference("item", true, counts >> 2) + "/" +
                         reference("itam", true, form) + ".c";
  auto field = [&](const std::string &word) {
    return bare ? word : "\"" + word + "\"";
  };
  example ex;
  ex.source = "for item in " + quote(first) + " " + quote(second) +
              "; do for itam in " + quote(inner) + "; do cat " + field(a) +
              " " + field(b) + " " + field(combined) + "; done; done";
  for (const auto &v : {first, second}) {
    ex.assign("item", v);
    ex.assign("itam", inner);
    ex.command({"cat", v, inner, "p/" + v + "/" + inner + ".c"});
  }
  return ex;
}

/* Independently enumerate the new bounded forms. Every generated source
 * starts with a literal for, and its expected visits are determined by the
 * selector, not by inspecting the lowerer's spans or assignment table. */
inline example generate_next(uint8_t form, uint8_t values, uint8_t counts) {
  static const char *const pool[] = {"a",   "b",      "",   "a-b",
                                     "q_z", "/tmp/p", "a.c"};
  constexpr size_t nvalues = sizeof(pool) / sizeof(*pool);
  std::vector<std::string> outer;
  for (unsigned i = 0; i < 1u + counts % 3; ++i)
    outer.emplace_back(pool[(values + i) % nvalues]);
  bool empty = form & 1, chain = form & 2, stop = form & 4;
  bool guarded = form & 8, unquoted = form & 16, pipe_both = form & 32;
  bool colon = form & 64, tail = form & 128;
  const std::string first_guard = colon ? ":" : "false";
  const std::string second_guard = values & 1 ? "true" : "false";
  const std::string word = unquoted ? "p/${x}/${x}.c" : "\"p/${x}/${x}.c\"";
  std::string command = "cat " + word + (pipe_both ? " |& cat; " : "; ");
  example ex;
  ex.transfer = stop || guarded;
  ex.source = "for x in";
  for (const auto &v : outer)
    ex.source += " " + quote(v);
  ex.source += "; do ";
  if (empty)
    ex.source += "for x in; do for y in never; do cat never; done; done; ";
  if (chain)
    ex.source += "if " + first_guard + "; then " + command + "elif " +
                 second_guard + "; then " + command + "elif :; then " +
                 command + "else cat never; fi; ";
  else
    ex.source += command;
  if (stop)
    ex.source += "break; cat never; ";
  ex.source += "done";
  if (tail)
    ex.source += "; echo \"$x\"";
  const bool until = values & 2;
  if (guarded) {
    ex.source += until ? "; until false" : "; while :";
    ex.source += "; do echo \"$x\"; break; cat never; done";
  }
  if (tail && guarded)
    ex.source += "; cat \"p/$x\"";
  size_t visits = stop ? 1 : outer.size();
  for (size_t i = 0; i < visits; ++i) {
    const auto &v = outer[i];
    ex.assign("x", v);
    if (chain) {
      ex.command({first_guard});
      if (!colon) {
        ex.command({second_guard});
        if (second_guard == "false")
          ex.command({":"});
      }
    }
    ex.command({"cat", "p/" + v + "/" + v + ".c"});
    if (pipe_both)
      ex.command({"cat"}, true, true);
    if (stop)
      ex.command({"break"});
  }
  const auto &last = outer[visits - 1];
  if (tail)
    ex.command({"echo", last});
  if (guarded) {
    ex.command({until ? "false" : ":"});
    ex.command({"echo", last});
    ex.command({"break"});
  }
  if (tail && guarded)
    ex.command({"cat", "p/" + last});
  // The value pool contains no semicolons. Change only list separators,
  // leaving the expected stages and assignments unchanged.
  if (values & 4)
    std::replace(ex.source.begin(), ex.source.end(), ';', '\n');
  return ex;
}

// Omit the explicit list while retaining the generated body. Without
// positional arguments the model cannot determine the iteration count.
inline bool implicit_list(const example &ex, arena &workspace) {
  std::string source = ex.source;
  constexpr size_t name_end = sizeof("for x") - 1;
  source.erase(name_end, source.find_first_of(";\n") - name_end);
  shell_dep_limits_t limits;
  if (!workspace.limits(source.size(), limits))
    return fail("implicit list workspace", source);
  shell_dep_graph_t graph;
  shell_analysis_ir_t ir;
  uint8_t unresolved[SHELL_DEP_MAX_NODES];
  auto status = shell_dep_graph_parse_with_fast_resolver(
      source.data(), source.size(), "/workspace", &limits, nullptr, &graph,
      nullptr, unresolved, &ir);
  sequences output;
  return (status == SHELL_DEP_EUNMODELED &&
          empty_failure(graph, ir, unresolved) &&
          standalone(source, nullptr, output) == SHELL_PROCESS_EUNMODELED &&
          output.empty()) ||
         fail("implicit positional list", source);
}

/* Selected branches may transfer to the enclosing loop. Enumerate reached
 * guards, assignments and commands from the construction choices, without
 * consulting tokenizer spans, scalar events or the production resolver. */
inline example generate_transfers(uint8_t form, uint8_t values,
                                  uint8_t counts) {
  static const char *const inert[] = {"a", "", "b.c", "a-b", "q_z"};
  static const char *const quoted[] = {"a b",      "",    "*",
                                       "$literal", "a'b", "q\\z"};
  bool stop = form & 1, transfer = form & 2, alternative = form & 4;
  bool nested = form & 8, unquoted = form & 16, tail = form & 32;
  bool elif = alternative && (form & 64), args = form & 128;
  std::vector<std::string> outer;
  for (unsigned i = 0; i < 1u + counts % 3; ++i)
    outer.emplace_back(unquoted ? inert[(values + i) % 5]
                                : quoted[(values + i) % 6]);
  std::string word = unquoted ? "\"p/\"${x}" : "p/\"$x\"";
  std::string guard = args ? "\"tr\"ue \"$x\"" : "true";
  example ex;
  ex.transfer = transfer;
  ex.source = "for x in";
  for (const auto &v : outer)
    ex.source += " " + quote(v);
  ex.source += "; do ";
  if (alternative)
    ex.source += "if false; then cat never; " +
                 (elif ? "elif " + guard + "; then " : "else ");
  else
    ex.source += "if " + guard + "; then ";
  if (nested)
    ex.source += "if :; then ";
  ex.source += "cat " + word + "; ";
  ex.source += unquoted ? "echo ${x}\"\"; " : "echo \"$x\"''; ";
  if (transfer)
    ex.source += stop ? "break; cat never; " : "continue; cat never; ";
  if (nested)
    ex.source += "fi; ";
  ex.source += "fi; cat reached; done";
  if (tail)
    ex.source += "; echo \"$x\"";
  size_t visits = transfer && stop ? 1 : outer.size();
  for (size_t i = 0; i < visits; ++i) {
    const auto &v = outer[i];
    ex.assign("x", v);
    if (alternative)
      ex.command({"false"});
    if (!alternative || elif) {
      if (args)
        ex.command({"true", v});
      else
        ex.command({"true"});
    }
    if (nested)
      ex.command({":"});
    ex.command({"cat", "p/" + v});
    ex.command({"echo", v});
    if (transfer)
      ex.command({stop ? "break" : "continue"});
    else
      ex.command({"cat", "reached"});
  }
  if (tail)
    ex.command({"echo", outer[visits - 1]});
  return ex;
}

/* The known-set parameter operators have separate null/empty semantics.
 * Construct the reference from the original values and the selected form,
 * without consulting the production fragment scanner or composition cache. */
inline example generate_parameters(uint8_t form, uint8_t values,
                                   uint8_t counts) {
  static const char *const ops[] = {":-", "-", ":+", "+"};
  static const char *const inert[] = {"", "a", "p/b", "q_z"};
  static const char *const quoted[] = {"",         "a b", "*",
                                       "$literal", "p/b", "a'b"};
  unsigned op = form & 3;
  bool unquoted = form & 4, repeated = form & 8, guard = form & 16;
  bool negate = form & 32, transfer = form & 64, stop = form & 128;
  std::vector<std::string> outer;
  for (unsigned i = 0; i < 1u + counts % 3; ++i)
    outer.emplace_back(unquoted ? inert[(values + i) % 4]
                                : quoted[(values + i) % 6]);
  example ex;
  ex.transfer = transfer;
  ex.source = "for x in";
  for (const auto &v : outer)
    ex.source += " " + quote(v);
  ex.source += "; do ";
  if (guard)
    ex.source += std::string("if echo \"guard/$x\"; ") +
                 (negate ? "! false" : "true") + "; then ";
  std::string parameter = "${x" + std::string(ops[op]) + "p/fallback}";
  std::string word = "p/" + parameter + (repeated ? "-${x}" : "");
  ex.source += (!guard && negate ? "! cat " : "cat ") +
               (unquoted ? word : "\"" + word + "\"") + "; ";
  if (transfer)
    ex.source +=
        stop ? "\"break\" '1'; cat never; " : "'continue' 1; cat never; ";
  if (guard)
    ex.source += "else cat never; fi; ";
  ex.source += "done; echo \"$x\"";
  size_t visits = transfer && stop ? 1 : outer.size();
  for (size_t i = 0; i < visits; ++i) {
    const auto &v = outer[i];
    ex.assign("x", v);
    if (guard) {
      ex.command({"echo", "guard/" + v});
      ex.command({negate ? "false" : "true"}, false, false, negate ? 1 : 0);
    }
    std::string selected = op == 0   ? (v.empty() ? "p/fallback" : v)
                           : op == 1 ? v
                           : op == 2 && v.empty() ? ""
                                                  : "p/fallback";
    ex.command({"cat", "p/" + selected + (repeated ? "-" + v : "")}, false,
               false, !guard && negate ? 1 : 0);
    if (transfer)
      ex.command({stop ? "break" : "continue", "1"});
  }
  ex.command({"echo", outer[visits - 1]});
  return ex;
}

/* Independently enumerate character counts, bounded slices, literal affix
 * removal and constant arithmetic. The generated inputs exercise cache reuse
 * across duplicate values and rebinding. Arithmetic expressions come from a
 * fixed table with separately specified results, not the production proof. */
inline example generate_transforms(uint8_t form, uint8_t values,
                                   uint8_t counts) {
  static const char *const inert[] = {"", "a", "p/a.txt", "p/p/q.txt", "q_z"};
  static const char *const quoted[] = {
      "", "p/a.txt", "a b", "*", "$literal", "a'b", "p/p/q.txt", "q_z"};
  static const char *const parameters[] = {
      "${#x}",    "${x:1}",    "${x:1:2}",   "${x#p/}",
      "${x##p/}", "${x%.txt}", "${x%%.txt}", "${x:9:0}"};
  static const struct {
    const char *expr, *result;
  } arithmetic[] = {
      {"2*3+1", "7"},
      {"-2*3", "-6"},
      {"1?2:3", "2"},
      {"0&&(1/0)", "0"},
      {"1||(1/0)", "1"},
      {"(9-4)*2", "10"},
      {"8#17", "15"},
      {"16#FF", "255"},
      {"9223372036854775807", "9223372036854775807"},
      {"-9223372036854775807-1", "-9223372036854775808"},
  };
  unsigned op = form & 7;
  bool unquoted = form & 8, composed = form & 16, quoted_command = form & 32;
  bool transfer = form & 64, stop = form & 128;
  auto number = arithmetic[(values / 3 + counts) %
                           (sizeof(arithmetic) / sizeof(*arithmetic))];
  std::vector<std::string> outer;
  for (unsigned i = 0; i < 1u + counts % 3; ++i) {
    unsigned j = values + (form & 128 ? 0 : i);
    outer.emplace_back(unquoted ? inert[j % 5] : quoted[j % 8]);
  }
  example ex;
  ex.transfer = transfer;
  ex.source = "for x in";
  for (const auto &v : outer)
    ex.source += " " + quote(v);
  ex.source += "; do ";
  std::string command = quoted_command ? "/bin/cat" : "cat";
  ex.source += quoted_command ? "/bin/'ca't " : "cat ";
  std::string word = std::string("p/") + parameters[op];
  if (composed)
    word += "-${#x}-$((" + std::string(number.expr) + "))";
  ex.source += (unquoted ? word : "\"" + word + "\"") + "; ";
  // Include a pure arithmetic word too, with no scalar binding in its key.
  ex.source += "echo $((" + std::string(number.expr) + ")); ";
  if (transfer)
    ex.source +=
        stop ? "break '+001'; cat never; " : "continue 0001; cat never; ";
  ex.source += "done; echo \"$x\"";
  size_t visits = transfer && stop ? 1 : outer.size();
  for (size_t i = 0; i < visits; ++i) {
    const auto &v = outer[i];
    ex.assign("x", v);
    std::string selected = v;
    switch (op) {
    case 0:
      selected = std::to_string(v.size());
      break;
    case 1:
      selected = v.empty() ? "" : v.substr(1);
      break;
    case 2:
      selected = v.empty() ? "" : v.substr(1, 2);
      break;
    case 3:
    case 4:
      if (v.compare(0, 2, "p/") == 0)
        selected = v.substr(2);
      break;
    case 5:
    case 6:
      if (v.size() >= 4 && v.compare(v.size() - 4, 4, ".txt") == 0)
        selected = v.substr(0, v.size() - 4);
      break;
    case 7:
      selected.clear();
      break;
    }
    ex.command({command, "p/" + selected +
                             (composed ? "-" + std::to_string(v.size()) + "-" +
                                             number.result
                                       : "")});
    ex.command({"echo", number.result});
    if (transfer)
      ex.command({stop ? "break" : "continue", stop ? "+001" : "0001"});
  }
  ex.command({"echo", outer[visits - 1]});
  return ex;
}

/* Cross-check shortest/longest prefix and suffix removal, plus counted
 * tests of the transformed bytes. The explicit list is independently built
 * from a candidate-length reference matcher, not the production planner. */
inline example generate_star_guards(uint8_t form, uint8_t values,
                                    uint8_t counts) {
  static const char *const patterns[] = {"*/", "/*", ".*", "a*b",
                                         "*",  "a*", "*b", "z*z"};
  static const char *const pool[] = {"",  "a/b/c", "a.b.c", "aababb",
                                     "b", "a",     "a b",   "a/*/b"};
  static const char *const ops[] = {"#", "##", "%", "%%"};
  static const char *const selects[] = {"-", ":-", "+", ":+"};
  unsigned op = form & 3, sel = (form >> 2) & 3;
  const char *pattern = patterns[(values / 3 + counts) % 8];
  bool bracket = form & 16, negate = form & 32;
  example ex;
  std::vector<std::string> items;
  ex.source = "for x in";
  for (unsigned i = 0; i < 1u + counts % 4; ++i) {
    items.emplace_back(pool[(values + (form & 128 ? 0 : i)) % 8]);
    ex.source += " " + quote(items.back());
  }
  std::string trim = std::string("${x") + ops[op] + pattern + "}";
  std::string selection = std::string("${x") + selects[sel] + "word}";
  ex.source += std::string("; do if ") + (negate ? "! " : "") +
               (bracket ? "[ " : "test ") + "-n \"" + selection + "\"" +
               (bracket ? " ]" : "") + "; then cat \"p/" + trim + "\"; " +
               "else cat \"q/" + trim + "\"; fi; done";
  for (const auto &v : items) {
    ex.assign("x", v);
    std::string selected = sel == 0   ? v
                           : sel == 1 ? (v.empty() ? "word" : v)
                           : sel == 2 ? "word"
                                      : (v.empty() ? "" : "word");
    ex.reads.emplace_back(ex.argv.size(), "x");
    std::vector<std::string> argv = {bracket ? "[" : "test", "-n", selected};
    if (bracket)
      argv.emplace_back("]");
    ex.command(argv, false, false, negate);
    ex.command(
        {"cat", std::string((!selected.empty() != negate) ? "p/" : "q/") +
                    trim_reference(v, pattern, op < 2, op & 1)});
  }
  return ex;
}

/* Compose two independently computed transforms and consume one in a guard.
 * Include adjacent stars, negated sets, no-match, deletion, overlapping
 * candidate matches and replacement text that contains the search pattern. */
inline example generate_pattern_replacements(uint8_t form, uint8_t values,
                                             uint8_t counts) {
  static const char *const patterns[] = {"?",    "*/*/",      "a*b*c", "[ab]",
                                         "[!a]", "[ab]*[bc]", "**",    "?*?"};
  static const char *const pool[] = {"",       "a/b/c", "aababa", "ababc",
                                     "main.c", "a b",   "a/*/b",  "aa"};
  static const char *const ops[] = {"#", "##", "%", "%%"};
  static const char *const replacements[] = {"", "q", "aa", "p/q"};
  static const char *const searches[] = {"a", "ab", ".c", "z"};
  unsigned op = form & 3;
  char mode = " /#%"[(form >> 2) & 3];
  if (mode == ' ')
    mode = 0;
  const char *pattern = patterns[(values / 3 + counts) % 8];
  const char *search = searches[(values >> 3) & 3];
  const char *replacement = replacements[(form >> 4) & 3];
  bool guard_replacement = form & 64;
  example ex;
  std::vector<std::string> items;
  ex.source = "for x in";
  for (unsigned i = 0; i < 1u + counts % 4; ++i) {
    items.emplace_back(pool[(values + (form & 128 ? 0 : i)) % 8]);
    ex.source += " " + quote(items.back());
  }
  std::string trim = std::string("${x") + ops[op] + pattern + "}";
  std::string replace = std::string("${x/") +
                        (mode ? std::string(1, mode) : "") + search + "/" +
                        replacement + "}";
  ex.source += "; do if test -n \"" + (guard_replacement ? replace : trim) +
               "\"; then cat \"p/" + trim + "-" + replace +
               "\"; else cat \"q/" + replace + "-" + trim + "\"; fi; done";
  for (const auto &v : items) {
    ex.assign("x", v);
    std::string trimmed = trim_reference(v, pattern, op < 2, op & 1);
    std::string replaced = replacement_reference(v, search, replacement, mode);
    std::string guard = guard_replacement ? replaced : trimmed;
    ex.reads.emplace_back(ex.argv.size(), "x");
    ex.command({"test", "-n", guard});
    ex.command({"cat", guard.empty() ? "q/" + replaced + "-" + trimmed
                                     : "p/" + trimmed + "-" + replaced});
  }
  return ex;
}

/* Cover first/anchored/global matching, whole-value replacement, greediness,
 * no-match, deletion and a replacement containing a matching byte. */
inline example generate_wildcard_replacements(uint8_t form) {
  static const char *const patterns[] = {"?",  "a*b", "[ab]", "[!a]",
                                         "a?", "*",   "**",   "[ab]*[bc]"};
  static const char *const replacements[] = {"", "z", "aa", "p/q"};
  static const char *const values[] = {"",    "a",   "aababa", "ababc",
                                       "a b", "a/b", "z",      "bbb"};
  char mode = " /#%"[(form >> 3) & 3];
  if (mode == ' ')
    mode = 0;
  std::string pattern = patterns[form & 7],
              replacement = replacements[(form >> 5) & 3];
  std::string word = std::string("${x/") + (mode ? std::string(1, mode) : "") +
                     pattern + "/" + replacement + "}";
  std::vector<std::string> items = {values[form % 8],
                                    values[(form / 8 + 3) % 8],
                                    values[(form / 32 + 5) % 8]};
  example ex;
  ex.source = "for x in";
  for (const auto &v : items)
    ex.source += " " + quote(v);
  ex.source += "; do if test -n \"" + word + "\"; then cat \"p/" + word +
               "\"; else cat p/empty; fi; done";
  for (const auto &v : items) {
    ex.assign("x", v);
    std::string result =
        wildcard_replacement_reference(v, pattern, replacement, mode);
    ex.reads.emplace_back(ex.argv.size(), "x");
    ex.command({"test", "-n", result});
    ex.command({"cat", result.empty() ? "p/empty" : "p/" + result});
  }
  return ex;
}

/* Independent truth tables for recursive predicates with resolved data.
 * The reference lists literal argv; direct presence reads remain present in
 * that projection, unlike parameter reads. Vary quoting, negation, rebinding
 * and signed slicing without calling the production predicate evaluator. */
inline example generate_dynamic_predicates(uint8_t form, uint8_t values,
                                           uint8_t counts) {
  static const char *const pool[] = {"a", "b", "", "a b", "a/b", "1", "0", "z"};
  static const char *const number_pool[] = {"-1", "0",   "1",   "2",
                                            "3",  "+01", "003", "10"};
  unsigned op = form & 7;
  bool bracket = form & 8, negate = form & 16, repeat = form & 32;
  bool slice = form & 64, negative = form & 128;
  example ex;
  std::vector<std::string> items;
  ex.source = "for x in";
  for (unsigned i = 0; i < 1u + counts % 4; ++i) {
    const unsigned value_index = (values + (repeat ? 0u : i)) % 8u;
    const char *const value = (op == 7 ? number_pool : pool)[value_index];
    items.emplace_back(value);
    ex.source += " " + quote(items.back());
  }
  std::string word = "\"$x\"";
  if (slice && op != 7)
    word = negative ? "\"${x: -1:1}\"" : "\"${x:1:2}\"";
  std::string guard;
  switch (op) {
  case 0:
    guard = word + " = a -a -n yes";
    break;
  case 1:
    guard = word + " = a -o " + word + " = b";
    break;
  case 2:
    guard = "'(' " + word + " ')'";
    break;
  case 3:
    guard = "'(' " + word + " = a ')'";
    break;
  case 4:
    guard = "! '(' " + word + " = a ')'";
    break;
  case 5:
    guard = "-v x -a " + word + " = a";
    break;
  case 6:
    guard = "-n " + word + " -o ''";
    break;
  default:
    guard = word + " -gt 0 -a " + word + " -lt 3";
    break;
  }
  ex.source += std::string("; do if ") + (negate ? "! " : "") +
               (bracket ? "[ " : "test ") + guard + (bracket ? " ]" : "") +
               "; then cat \"yes/$x\"; else cat \"no/$x\"; fi; done";
  for (const auto &v : items) {
    ex.assign("x", v);
    auto data = !slice || op == 7 ? v
                : negative        ? (v.empty() ? "" : v.substr(v.size() - 1))
                                  : (v.empty() ? "" : v.substr(1, 2));
    bool result = false;
    std::vector<std::string> args = {bracket ? "[" : "test"};
    std::vector<std::string> tail;
    auto occurrence = ex.argv.size();
    ex.reads.emplace_back(occurrence, "x");
    switch (op) {
    case 0:
      tail = {data, "=", "a", "-a", "-n", "yes"};
      result = data == "a";
      break;
    case 1:
      tail = {data, "=", "a", "-o", data, "=", "b"};
      ex.reads.emplace_back(occurrence, "x");
      result = data == "a" || data == "b";
      break;
    case 2:
      tail = {"(", data, ")"};
      result = !data.empty();
      break;
    case 3:
      tail = {"(", data, "=", "a", ")"};
      result = data == "a";
      break;
    case 4:
      tail = {"!", "(", data, "=", "a", ")"};
      result = data != "a";
      break;
    case 5:
      tail = {"-v", "x", "-a", data, "=", "a"};
      result = data == "a";
      ex.reads.emplace_back(occurrence, "x");
      ex.literal_reads.emplace_back(occurrence, "x");
      break;
    case 6:
      tail = {"-n", data, "-o", ""};
      result = !data.empty();
      break;
    default:
      tail = {data, "-gt", "0", "-a", data, "-lt", "3"};
      ex.reads.emplace_back(occurrence, "x");
      // Independent values, including leading-zero decimal spellings.
      result = data == "1" || data == "2" || data == "+01";
      break;
    }
    args.insert(args.end(), tail.begin(), tail.end());
    if (bracket)
      args.emplace_back("]");
    ex.command(std::move(args), false, false, negate);
    ex.command({"cat", std::string(result != negate ? "yes/" : "no/") + v});
  }
  return ex;
}

/* The branch reference enumerator compares its original values, not the
 * lowered state or a production test evaluator. Different visits may reach
 * different numbers of stages or end the enclosing loop. */
inline example generate_scalar_branches(uint8_t form, uint8_t values,
                                        uint8_t counts) {
  static const char *const pool[] = {"a", "b",  "",  "a b",
                                     "*", "-n", "=", "p/q"};
  std::vector<std::string> outer;
  for (unsigned i = 0; i < 2u + counts % 3; ++i)
    outer.emplace_back(pool[(values + i) % 8]);
  unsigned op = form % 8;
  bool bracket = form & 8, negated = form & 16;
  bool skip = form & 32, stop = form & 64, two = form & 128;
  example ex;
  ex.transfer = skip || stop;
  ex.source = "for x in";
  for (const auto &v : outer)
    ex.source += " " + quote(v);
  ex.source += "; do ";
  std::string rhs = two ? "$y" : "a";
  if (two)
    ex.source += "for y in a; do :; done; ";
  std::vector<std::string> words = {"\"$x\" = \"" + rhs + "\"",
                                    "\"$x\" == \"" + rhs + "\"",
                                    "\"$x\" != \"" + rhs + "\"",
                                    "-n \"$x\"",
                                    "-z \"$x\"",
                                    "\"$x\"",
                                    "",
                                    "\"$x\" = \"$x\""};
  std::string guard = bracket ? "[ " : "test ";
  guard += words[op];
  if (bracket)
    guard += " ]";
  ex.source += std::string("if ") + (negated ? "! " : "") + guard +
               "; then cat \"p/yes-$x\"; ";
  if (stop)
    ex.source += "break; ";
  else if (skip)
    ex.source += "continue; ";
  ex.source +=
      "else cat p/no; fi; echo \"p/tail-$x\"; done; echo \"p/final-$x\"";
  std::string last;
  for (const auto &v : outer) {
    last = v;
    ex.assign("x", v);
    if (two) {
      ex.assign("y", "a");
      ex.command({":"});
    }
    bool result = false;
    std::vector<std::string> args = {bracket ? "[" : "test"};
    const size_t occurrence = ex.argv.size();
    if (op != 6)
      ex.reads.emplace_back(occurrence, "x");
    if (op <= 2 || op == 7) {
      args.push_back(v);
      args.push_back(op == 1 ? "==" : op == 2 ? "!=" : "=");
      args.push_back(op == 7 ? v : "a");
      if (op == 7)
        ex.reads.emplace_back(occurrence, "x");
      else if (two)
        ex.reads.emplace_back(occurrence, "y");
      result = op == 7 || ((v == "a") != (op == 2));
    } else if (op != 6) {
      if (op == 3 || op == 4)
        args.push_back(op == 3 ? "-n" : "-z");
      args.push_back(v);
      result = (v.empty() == (op == 4));
    }
    if (bracket)
      args.push_back("]");
    ex.command(std::move(args), false, false, negated);
    if (result != negated) {
      ex.command({"cat", "p/yes-" + v});
      if (stop) {
        ex.command({"break"});
        break;
      }
      if (skip) {
        ex.command({"continue"});
        continue;
      }
    } else
      ex.command({"cat", "p/no"});
    ex.command({"echo", "p/tail-" + v});
  }
  ex.command({"echo", "p/final-" + last});
  return ex;
}

/* Independent fixed decimal witnesses and ordinary C++ slices. No use of
 * the production numeric evaluator or signed-index composition planner. */
inline example generate_signed_numeric(uint8_t form, uint8_t values,
                                       uint8_t counts) {
  static const char *const spellings[] = {"101", "010", "000",
                                          "123", "-12", "+01"};
  static const int numbers[] = {101, 10, 0, 123, -12, 1};
  static const char *const ops[] = {"-eq", "-ne", "-lt", "-le", "-gt", "-ge"};
  unsigned op = form % 6, rhs = (values / 6) % 6;
  bool bracket = form & 8, negate = form & 16;
  bool skip = form & 32, stop = form & 64;
  example ex;
  ex.transfer = skip || stop;
  ex.source = "for x in";
  std::vector<unsigned> selected;
  for (unsigned i = 0; i < 1u + counts % 4; ++i) {
    selected.push_back((values + i) % 6);
    ex.source += " " + quote(spellings[selected.back()]);
  }
  ex.source += std::string("; do if ") + (negate ? "! " : "") +
               (bracket ? "[ " : "test ") + "\"$x\" " + ops[op] + " " +
               quote(spellings[rhs]) + (bracket ? " ]" : "") +
               "; then cat \"p/${x: -2}\"; ";
  if (stop)
    ex.source += "break; ";
  else if (skip)
    ex.source += "continue; ";
  ex.source += "else cat \"q/${x:0:-1}\"; fi; cat \"r/${x: +1:+1}\"; done";
  for (unsigned i : selected) {
    std::string value = spellings[i];
    int a = numbers[i], b = numbers[rhs];
    const bool outcomes[] = {a == b, a != b, a<b, a <= b, a> b, a >= b};
    ex.assign("x", value);
    ex.reads.emplace_back(ex.argv.size(), "x");
    std::vector<std::string> argv = {bracket ? "[" : "test", value, ops[op],
                                     spellings[rhs]};
    if (bracket)
      argv.emplace_back("]");
    ex.command(argv, false, false, negate);
    if (outcomes[op] != negate) {
      ex.command({"cat", "p/" + value.substr(1)});
      if (stop) {
        ex.command({"break"});
        break;
      }
      if (skip) {
        ex.command({"continue"});
        continue;
      }
    } else
      ex.command({"cat", "q/" + value.substr(0, 2)});
    ex.command({"cat", "r/" + value.substr(1, 1)});
  }
  return ex;
}

/* Independently snapshot every inner header before assigning its target.
 * Include shadowing: the second header word must see the *old* binding.
 * Repeated lexical headers with different outer values exercise cache keys. */
inline example generate_headers(uint8_t form, uint8_t values, uint8_t counts) {
  static const char *const pool[] = {"a", "",    "b",  "a b",
                                     "*", "p/q", "-n", "!"};
  std::vector<std::string> outer;
  example ex;
  bool shadow = form & 1, reverse = form & 2, bracket = form & 4;
  unsigned op = (form >> 3) % 4;
  bool invert = form & 32;
  std::string name = shadow ? "x" : "y";
  ex.source = "for x in";
  for (unsigned i = 0; i < 1u + counts % 3; ++i) {
    outer.emplace_back(pool[(values + (form & 64 ? 0 : i)) % 8]);
    ex.source += " " + quote(outer.back());
  }
  ex.source += "; do for " + name + " in ";
  ex.source += reverse ? "\"p/$x\" \"$x\"" : "\"$x\" \"p/$x\"";
  std::string ref = "\"$" + name + "\"";
  std::string pred = op == 0   ? "! -z " + ref
                     : op == 1 ? ref + " -a yes"
                     : op == 2 ? ref + " -o ''"
                               : "! " + ref + " = p/a";
  ex.source += "; do if ";
  if (invert)
    ex.source += "! ";
  ex.source += (bracket ? "[ " : "test ") + pred + (bracket ? " ]" : "") +
               "; then cat \"r/$" + name +
               "\"; else cat p/empty; fi; done; done";
  for (const auto &v : outer) {
    ex.assign("x", v);
    std::vector<std::string> header = {v, "p/" + v};
    if (reverse)
      std::reverse(header.begin(), header.end());
    for (const auto &w : header) {
      ex.assign(name, w);
      std::vector<std::string> args = {bracket ? "[" : "test"};
      if (op == 0) {
        args.push_back("!");
        args.push_back("-z");
        args.push_back(w);
      }
      if (op == 1) {
        args.push_back(w);
        args.push_back("-a");
        args.push_back("yes");
      }
      if (op == 2) {
        args.push_back(w);
        args.push_back("-o");
        args.push_back("");
      }
      if (op == 3) {
        args.push_back("!");
        args.push_back(w);
        args.push_back("=");
        args.push_back("p/a");
      }
      if (bracket)
        args.push_back("]");
      ex.reads.emplace_back(ex.argv.size(), name);
      ex.command(std::move(args), false, false, invert);
      bool result = op == 3 ? w != "p/a" : !w.empty();
      ex.command({"cat", result != invert ? "r/" + w : "p/empty"});
    }
  }
  return ex;
}

/* Test-only normalization. Use ordered command occurrences, literal decoded
 * argv, and the complete multiset of typed edges between command occurrences,
 * canonical file identities and inherited descriptors. Node allocation order,
 * source spelling, and dynamic-versus-resolved provenance are not identities.
 * No unsupported node/edge is silently dropped. */
using relation = std::tuple<std::string, std::string, unsigned, unsigned,
                            uint32_t, uint32_t, uint32_t>;
struct projection {
  std::vector<std::vector<std::string>> argv;
  std::vector<relation> edges;
  std::vector<uint32_t> ordinals, negations;
  std::vector<std::pair<size_t, std::string>> reads;
};

inline bool project(const shell_dep_graph_t &graph,
                    const shell_analysis_ir_t *ir, projection &out) {
  if ((graph.status & SHELL_DEP_STATUS_ABSTRACT_ARGV) ||
      (ir && ir->has_abstract_arguments))
    return false;
  std::string keys[SHELL_DEP_MAX_NODES];
  size_t command_index[SHELL_DEP_MAX_NODES] = {};
  bool read_doc[SHELL_DEP_MAX_NODES] = {}, witnessed[SHELL_DEP_MAX_NODES] = {};
  for (uint32_t n = 0; n < graph.node_count; ++n) {
    const auto &node = graph.nodes[n];
    if (node.type == SHELL_NODE_CMD) {
      command_index[n] = out.argv.size();
      keys[n] = "cmd:" + std::to_string(out.argv.size());
      std::vector<std::string> args;
      for (uint32_t t = 0; t < node.cmd.token_count; ++t) {
        const auto *value =
            ir ? shell_analysis_argument_lookup(
                     &ir->segments[node.execution_ordinal - 1].arguments,
                     node.cmd.tokens[t])
               : nullptr;
        if (value) {
          if (!value->resolved || value->abstract_kind || !value->first)
            return false;
          args.emplace_back(value->first, value->first_length);
        } else {
          std::string bytes(node.cmd.token_lens[t] + 1, '\0');
          size_t written;
          if (shell_write_decoded_word(
                  node.cmd.tokens[t], node.cmd.token_lens[t], &bytes[0],
                  bytes.size(), &written) != SHELL_PROCESS_OK)
            return false;
          bytes.resize(written);
          args.push_back(std::move(bytes));
        }
      }
      out.argv.push_back(std::move(args));
      out.ordinals.push_back(node.execution_ordinal);
      out.negations.push_back(node.cmd.pipeline_negation_count);
    } else if (node.type == SHELL_NODE_TIME) {
      keys[n] = "time:" + std::to_string(node.time.mode);
    } else if (node.type == SHELL_NODE_FD) {
      keys[n] = "fd:" + std::to_string(node.fd.number);
    } else if (node.type == SHELL_NODE_DOC && node.doc.kind == SHELL_DOC_FILE) {
      char path[512];
      shell_dep_file_identity_t identity;
      if (!shell_dep_doc_file_identity_write(&graph, &node.doc, path,
                                             sizeof(path), &identity))
        return false;
      keys[n] = std::string(identity.absolute ? "absolute:" : "relative:") +
                (identity.requires_directory ? "dir:" : "file:") +
                std::string(path, identity.length);
    } else if (node.type == SHELL_NODE_DOC &&
               node.doc.kind == SHELL_DOC_ENVVAR && node.doc.name &&
               !node.doc.value) {
      read_doc[n] = true;
    } else {
      return false;
    }
  }
  for (uint32_t e = 0; e < graph.edge_count; ++e) {
    const auto &edge = graph.edges[e];
    if (edge.source_fd_name_len || edge.target_fd_name_len)
      return false;
    if (read_doc[edge.from] || read_doc[edge.to]) {
      if (!read_doc[edge.from] || witnessed[edge.from] ||
          graph.nodes[edge.to].type != SHELL_NODE_CMD ||
          edge.type != SHELL_EDGE_ENV ||
          edge.flags != SHELL_DEP_EDGE_FLAG_ENV_READ ||
          edge.dir != SHELL_DIR_FORWARD ||
          edge.source_fd != SHELL_DEP_FD_NONE ||
          edge.target_fd != SHELL_DEP_FD_NONE)
        return false;
      witnessed[edge.from] = true;
      const auto &doc = graph.nodes[edge.from].doc;
      out.reads.emplace_back(command_index[edge.to],
                             std::string(doc.name, doc.name_len));
      continue;
    }
    out.edges.emplace_back(keys[edge.from], keys[edge.to], edge.type, edge.dir,
                           edge.flags, edge.source_fd, edge.target_fd);
  }
  for (uint32_t n = 0; n < graph.node_count; ++n)
    if (read_doc[n] != witnessed[n])
      return false;
  std::sort(out.reads.begin(), out.reads.end());
  std::sort(out.edges.begin(), out.edges.end());
  return true;
}

inline bool assignment_log(const example &ex, const shell_dep_graph_t &graph,
                           const projection &observed) {
  if (graph.scalar_assignment_count != ex.assignments.size())
    return false;
  for (size_t i = 0; i < ex.assignments.size(); ++i) {
    const auto &actual = graph.scalar_assignments[i];
    const auto &expected = ex.assignments[i];
    uint32_t ordinal = expected.before_stage < observed.ordinals.size()
                           ? observed.ordinals[expected.before_stage]
                           : observed.ordinals.back() + 1;
    if (std::string(actual.name, actual.name_len) != expected.name ||
        std::string(actual.value, actual.value_len) != expected.value ||
        actual.before_ordinal != ordinal)
      return false;
    for (size_t j = 0; j < i; ++j)
      if ((ex.assignments[j].name == expected.name) !=
          (graph.scalar_assignments[j].variable_index == actual.variable_index))
        return false;
  }
  return true;
}

/* The generated inputs are small enough that resource failures are failures
 * of the oracle. With continue, compare exact reached argv and assignments,
 * but never pretend an out-of-loop continue is an equivalent shell program. */
inline bool generated(const example &ex, arena &workspace,
                      bool check_limits = false) {
  shell_dep_limits_t limits;
  if (!workspace.limits(std::max(ex.source.size(), ex.literal.size()), limits))
    return fail("workspace sizing", ex.source);
  shell_dep_graph_t graph;
  shell_analysis_ir_t ir;
  auto status = shell_dep_graph_parse_with_fast_resolver(
      ex.source.data(), ex.source.size(), "/workspace", &limits, nullptr,
      &graph, nullptr, nullptr, &ir);
  size_t stages;
  projection lowered;
  auto reads = ex.reads;
  std::sort(reads.begin(), reads.end());
  if (status != SHELL_DEP_OK ||
      !shellsplit_test_depgraph_invariants(ex.source.data(), ex.source.size(),
                                           status, &graph, &limits) ||
      !inspect_ir(ex.source.data(), ex.source.size(), graph, ir, stages) ||
      !project(graph, &ir, lowered) || lowered.argv != ex.argv ||
      lowered.negations != ex.negations || lowered.reads != reads ||
      !assignment_log(ex, graph, lowered))
    return fail("generated argv or assignment log", ex.source);
  const uint32_t nodes_required = graph.node_count;
  const uint32_t edges_required = graph.edge_count;
  sequences derived;
  if (!anomaly_agreement(ex.source, ir, stages, true, derived) ||
      !derived.matches_argv(ex.argv))
    return fail("generated anomaly agreement", ex.source);
  if (check_limits) {
    shell_process_limits_t tiny = {1, 1, SIZE_MAX};
    sequences a, b;
    if (from_ir(ex.source.data(), ex.source.size(), ir, &tiny, a) !=
            SHELL_PROCESS_EOUTPUT_LIMIT ||
        standalone(ex.source, &tiny, b) != SHELL_PROCESS_EOUTPUT_LIMIT ||
        !a.empty() || !b.empty())
      return fail("anomaly capacity failure is not atomic", ex.source);
  }
  // Copy observations before reusing graph scratch.
  if (!ex.transfer) {
    status = shell_dep_graph_parse(ex.literal.data(), ex.literal.size(),
                                   "/workspace", &limits, &graph);
    projection literal;
    if (status != SHELL_DEP_OK ||
        !shellsplit_test_depgraph_invariants(
            ex.literal.data(), ex.literal.size(), status, &graph, &limits) ||
        !project(graph, nullptr, literal) || literal.argv != ex.argv ||
        literal.negations != lowered.negations ||
        literal.edges != lowered.edges || literal.reads != ex.literal_reads)
      return fail("literal dependency projection differs", ex.source);
    // The typed anomaly signature is source-sensitive for literal quoted
    // words (STR) but classifies resolved values as data (e.g. RP). Only
    // compare executable sequence here; paired typed equality is required
    // for the two renderers of the *same* source above.
    sequences flat;
    if (standalone(ex.literal, nullptr, flat) != SHELL_PROCESS_OK ||
        !flat.valid(stages) || derived.raw.length != flat.raw.length ||
        memcmp(derived.raw.data, flat.raw.data, flat.raw.length))
      return fail("literal anomaly projection differs", ex.source);
  }
  if (check_limits) {
    // Tighten actual successful capacities by one, exercising late failure
    // (including after earlier segments have been appended).
    for (bool nodes : {true, false}) {
      auto limited = limits;
      if (nodes)
        limited.max_nodes = nodes_required - 1;
      else
        limited.max_edges = edges_required - 1;
      uint8_t unresolved[SHELL_DEP_MAX_NODES];
      memset(&ir, 0xa5, sizeof(ir));
      memset(&graph, 0xa5, sizeof(graph));
      memset(unresolved, 0xa5, sizeof(unresolved));
      status = shell_dep_graph_parse_with_fast_resolver(
          ex.source.data(), ex.source.size(), "/workspace", &limited, nullptr,
          &graph, nullptr, unresolved, &ir);
      if (status != SHELL_DEP_ETRUNC || !empty_failure(graph, ir, unresolved))
        return fail("graph capacity failure is not atomic", ex.source);
    }
  }
  return true;
}

/* An abstract exact result must be the same as all concrete refinements.
 * Generate presence/nullness choices, varying quote spellings, header
 * snapshots, repeated expansions, rebinding and guard positions. The
 * independently enumerated argv is checked for abstract AND concrete facts;
 * neither the shell nor production lowering supplies the expected result. */
inline bool abstract_entry_case(uint8_t form, uint8_t values,
                                arena &workspace) {
  auto kind = form % 3 == 0   ? SHELL_DEP_SCALAR_PRESENT
              : form % 3 == 1 ? SHELL_DEP_SCALAR_NONEMPTY
                              : SHELL_DEP_SCALAR_NULLISH;
  bool nullish = kind == SHELL_DEP_SCALAR_NULLISH;
  bool nonempty = kind == SHELL_DEP_SCALAR_NONEMPTY;
  std::string name = form & 4 ? "'X'" : form & 8 ? "\"X\"" : "X";
  std::string prefix = values & 1 ? "p/a" : "p/b";
  std::string selected = nullish ? "${X:-fallback}" : "${X+present}";
  std::string selected_value = nullish ? "fallback" : "present";
  std::string second = nullish    ? "${X:+never}"
                       : nonempty ? "${X:+nonempty}"
                                  : "${X:17:0}";
  std::string second_value = nonempty ? "nonempty" : "";
  std::string source;
  std::vector<std::vector<std::string>> expected;
  if (!nullish) {
    source = "if test -v " + name + "; then ";
    expected.push_back({"test", "-v", "X"});
  }
  std::string word = prefix + "/" + selected + "-" + second;
  std::string value = prefix + "/" + selected_value + "-" + second_value;
  if (form & 16) {
    source +=
        "for Y in \"" + word + "\" \"" + selected + "\"; do cat \"$Y\"; done";
    expected.push_back({"cat", value});
    expected.push_back({"cat", selected_value});
  } else {
    source += "cat \"" + word + "\" \"${X:+}\"";
    expected.push_back({"cat", value, ""});
  }
  if (!nullish)
    source += "; else cat never; fi";
  if (form & 32) {
    source += "; for X in rebound ''; do cat \"p/${X:-empty}\"; done";
    expected.push_back({"cat", "p/rebound"});
    expected.push_back({"cat", "p/empty"});
  }
  if (form & 64) {
    source += "; cat \"p/${X+}end\"";
    expected.push_back({"cat", "p/end"});
  }
  shell_dep_limits_t limits;
  if (!workspace.limits(source.size(), limits))
    return false;
  shell_dep_graph_t graph;
  shell_analysis_ir_t ir;
  projection observed;
  sequences abstract_seq;
  auto check = [&](const shell_dep_entry_scalar_t &fact, projection &out,
                   sequences &seq) {
    size_t stages;
    if (shell_dep_graph_parse_entry_ir(source.data(), source.size(),
                                       "/workspace", &limits, &fact, 1, &graph,
                                       &ir) != SHELL_DEP_OK ||
        !shellsplit_test_depgraph_invariants(source.data(), source.size(),
                                             SHELL_DEP_OK, &graph, &limits) ||
        !inspect_ir(source.data(), source.size(), graph, ir, stages) ||
        !project(graph, &ir, out) || out.argv != expected ||
        stages != expected.size() || graph.entry_scalars != &fact ||
        graph.entry_scalar_count != 1)
      return fail("abstract/refined argv and graph", source);
    sequences derived;
    return (from_ir(source.data(), source.size(), ir, nullptr, derived) ==
                SHELL_PROCESS_OK &&
            shell_build_anomaly_netseqs_with_entry_scalars(
                source.data(), source.size(), nullptr, &fact, 1, &seq.raw,
                &seq.typed, &seq.count) == SHELL_PROCESS_OK &&
            derived.same(seq) && seq.matches_argv(expected)) ||
           fail("abstract/refined anomaly agreement", source);
  };
  const shell_dep_entry_scalar_t abstract = {"X", nullptr, 1, 0, kind, 0, {}};
  if (!check(abstract, observed, abstract_seq))
    return false;
  // Include non-inert bytes to ensure that no refinement's contents are
  // accidentally substituted into a result proved independent of them.
  const char *witnesses[] = {nullptr, "",         "a",       "a b",
                             "*",     "$literal", "\xc3\xa9"};
  for (const char *bytes : witnesses) {
    if ((!bytes && !nullish) || (bytes && !*bytes && nonempty) ||
        (bytes && *bytes && nullish))
      continue;
    shell_dep_entry_scalar_t fact = {
        "X",
        bytes,
        1,
        static_cast<uint32_t>(bytes ? strlen(bytes) : 0),
        SHELL_DEP_SCALAR_EXACT,
        0,
        {}};
    projection refined;
    sequences concrete;
    if (!check(fact, refined, concrete) || observed.edges != refined.edges ||
        observed.reads != refined.reads ||
        observed.negations != refined.negations || !abstract_seq.same(concrete))
      return fail("abstract result differs from concrete refinement", source);
  }
  return true;
}

/* Pure string data in an abstract guard may be pathname-shaped, but the
 * predicate cannot itself access that pathname. Compare reached cat ARG
 * identities separately from heuristic ARG observations on concrete tests. */
inline bool predicate_paths(const shell_dep_graph_t &graph,
                            std::vector<std::string> &paths) {
  for (uint32_t e = 0; e < graph.edge_count; ++e) {
    const auto &edge = graph.edges[e];
    if (edge.type == SHELL_EDGE_FILE_TEST ||
        edge.type == SHELL_EDGE_FILE_COMPARE)
      return false;
    if (edge.type != SHELL_EDGE_ARG)
      continue;
    const auto &from = graph.nodes[edge.from];
    const auto &to = graph.nodes[edge.to];
    const auto &cmd = from.type == SHELL_NODE_CMD ? from : to;
    const auto &doc = from.type == SHELL_NODE_CMD ? to : from;
    if (cmd.type != SHELL_NODE_CMD || doc.type != SHELL_NODE_DOC ||
        doc.doc.kind != SHELL_DOC_FILE || !cmd.cmd.token_count)
      return false;
    if (std::string(cmd.cmd.tokens[0], cmd.cmd.token_lens[0]) != "cat")
      continue;
    char path[512];
    shell_dep_file_identity_t identity;
    if (!shell_dep_doc_file_identity_write(&graph, &doc.doc, path, sizeof(path),
                                           &identity))
      return false;
    paths.emplace_back(path, identity.length);
  }
  std::sort(paths.begin(), paths.end());
  return true;
}

/* Independent truth tables, not production evaluation or a dummy concrete
 * TOKEN. Every listed predicate has a fixed outcome for its fact domain.
 * Compare the retained one-field abstract record, command count, source
 * pointers, read multiplicity and pre-negation outcome. Refine the facts
 * with concrete witnesses, checking reached file dependencies separately. */
inline bool abstract_predicate_case(uint8_t form, uint8_t values,
                                    arena &workspace) {
  bool project_present = (values & 1) != 0, negate = (form & 16) != 0;
  bool truth = true, present_only = false;
  uint64_t mask = UINT64_C(1) << 2;
  unsigned token_reads = 1, project_reads = 0, mode_reads = 0, argc = 3;
  std::string guard;
  switch (form & 15) {
  case 0:
    guard = "test -n \"$TOKEN\"";
    break;
  case 1:
    guard = "test -z \"$TOKEN\"";
    truth = false;
    break;
  case 2:
    guard = "[ -z \"${TOKEN}\" ]";
    truth = false;
    argc = 4;
    break;
  case 3:
    guard = "test \"$TOKEN\"";
    mask = 2;
    argc = 2;
    break;
  case 4:
    guard = "test ! \"$TOKEN\"";
    truth = false;
    break;
  case 5:
    guard = "test \"$TOKEN\" != ''";
    mask = 2;
    argc = 4;
    break;
  case 6:
    guard = "test \"$TOKEN\" = ''";
    mask = 2;
    argc = 4;
    truth = false;
    break;
  case 7:
    guard = "test \"$TOKEN\" -a \"$TOKEN\"";
    mask = 10;
    argc = 4;
    token_reads = 2;
    break;
  case 8:
    guard = "test \"$TOKEN\" -o yes";
    mask = 2;
    argc = 4;
    present_only = true;
    break;
  case 9:
    guard = "test \"$TOKEN\" -a ''";
    mask = 2;
    argc = 4;
    truth = false;
    present_only = true;
    break;
  case 10:
    guard = "test -v PROJECT -a -n \"$TOKEN\"";
    mask = 32;
    argc = 6;
    truth = project_present;
    project_reads = 1;
    break;
  case 11:
    guard = "test -v PROJECT -o -z \"$TOKEN\"";
    mask = 32;
    argc = 6;
    truth = project_present;
    project_reads = 1;
    break;
  case 12:
    guard = "test -v PROJECT -o -n \"$TOKEN\"";
    mask = 32;
    argc = 6;
    project_present = true;
    present_only = true;
    project_reads = 1;
    break;
  case 13:
    guard = "test -v PROJECT -a \"$MODE\" = build -a -n \"$TOKEN\"";
    mask = 512;
    argc = 10;
    truth = project_present && (values & 2);
    project_reads = mode_reads = 1;
    break;
  case 14:
    guard = "[ '' != \"$TOKEN\" ]";
    mask = 8;
    argc = 5;
    break;
  default:
    guard = "test \"${TOKEN}\" -a yes";
    mask = 2;
    argc = 4;
    break;
  }
  if (negate)
    guard = "! " + guard;
  size_t iterations = 1 + ((values >> 2) % 3);
  std::string source = "for file in";
  std::vector<std::string> paths;
  std::string branch = truth != negate ? "authenticated/" : "anonymous/";
  for (size_t i = 0; i < iterations; ++i) {
    std::string name(1, char('a' + i));
    source += " " + name;
    paths.push_back("/workspace/" + branch + name);
  }
  source += "; do if " + guard +
            "; then cat \"authenticated/$file\"; "
            "else cat \"anonymous/$file\"; fi; done";
  shell_dep_entry_scalar_t facts[] = {
      {"TOKEN",
       nullptr,
       5,
       0,
       present_only ? SHELL_DEP_SCALAR_PRESENT : SHELL_DEP_SCALAR_NONEMPTY,
       0,
       {}},
      {"PROJECT",
       nullptr,
       7,
       0,
       project_present ? SHELL_DEP_SCALAR_PRESENT : SHELL_DEP_SCALAR_EXACT,
       0,
       {}},
      {"MODE",
       (values & 2) ? "build" : "other",
       4,
       5,
       SHELL_DEP_SCALAR_EXACT,
       0,
       {}}};
  shell_dep_limits_t limits;
  if (!workspace.limits(source.size(), limits))
    return false;
  shell_dep_graph_t graph;
  shell_analysis_ir_t ir;
  if (shell_dep_graph_parse_abstract_entry_ir(source.data(), source.size(),
                                              "/workspace", &limits, facts, 3,
                                              &graph, &ir) != SHELL_DEP_OK ||
      graph.status != SHELL_DEP_STATUS_ABSTRACT_ARGV ||
      !ir.has_abstract_arguments || ir.count != 2 * iterations ||
      graph.scalar_assignment_count != iterations ||
      !shellsplit_test_depgraph_invariants(source.data(), source.size(),
                                           SHELL_DEP_OK, &graph, &limits))
    return fail("abstract predicate construction", source);
  auto proof = truth ? SHELL_CONDITIONAL_TRUE : SHELL_CONDITIONAL_FALSE;
  unsigned guards = 0, cats = 0, reads_token = 0, reads_project = 0,
           reads_mode = 0;
  for (uint32_t n = 0; n < graph.node_count; ++n) {
    const auto &node = graph.nodes[n];
    if (node.type == SHELL_NODE_DOC && node.doc.kind == SHELL_DOC_ENVVAR) {
      std::string name(node.doc.name, node.doc.name_len);
      if (name == "TOKEN")
        ++reads_token;
      if (name == "PROJECT")
        ++reads_project;
      if (name == "MODE")
        ++reads_mode;
    }
    if (node.type != SHELL_NODE_CMD)
      continue;
    if (!node.execution_ordinal || node.execution_ordinal > ir.count)
      return fail("abstract ordinal", source);
    const auto &seg = ir.segments[node.execution_ordinal - 1];
    const auto &cmd = node.cmd;
    if (node.execution_ordinal & 1u) {
      ++guards;
      if (cmd.token_count != argc || cmd.abstract_predicate_truth != proof ||
          seg.predicate_truth != proof ||
          cmd.pipeline_negation_count != unsigned(negate) ||
          cmd.abstract_present_args != (present_only ? mask : 0) ||
          cmd.abstract_nonempty_args != (present_only ? 0 : mask))
        return fail("abstract predicate proof or masks", source);
      size_t entries = 0;
      for (uint32_t t = 0; t < cmd.token_count; ++t) {
        const auto *v =
            shell_analysis_argument_lookup(&seg.arguments, cmd.tokens[t]);
        if (v)
          ++entries;
        if (mask & (UINT64_C(1) << t)) {
          if (!v || v->abstract_kind != facts[0].kind || !v->dynamic ||
              v->resolved || v->count != 1 || v->first || v->netargv ||
              v->length || v->first_length)
            return fail("abstract value invented bytes or cardinality", source);
        } else if (v && !value_record(*v))
          return fail("abstract metadata leaked", source);
      }
      if (entries != seg.arguments.count)
        return fail("abstract argument map", source);
    } else {
      ++cats;
      if (cmd.abstract_present_args || cmd.abstract_nonempty_args ||
          cmd.abstract_predicate_truth != SHELL_CONDITIONAL_UNKNOWN ||
          seg.predicate_truth != SHELL_CONDITIONAL_UNKNOWN ||
          cmd.token_count != 2)
        return fail("abstract predicate metadata leaked to cat", source);
      const auto *v =
          shell_analysis_argument_lookup(&seg.arguments, cmd.tokens[1]);
      if (!v || !value_record(*v) ||
          std::string(v->first, v->first_length) != paths[cats - 1].substr(11))
        return fail("abstract branch argv", source);
    }
  }
  std::vector<std::string> observed;
  if (guards != iterations || cats != iterations ||
      reads_token != token_reads * iterations ||
      reads_project != project_reads * iterations ||
      reads_mode != mode_reads * iterations ||
      !predicate_paths(graph, observed) || observed != paths)
    return fail("abstract branch/read projection", source);
  sequences seq;
  seq.count = 42;
  if (from_ir(source.data(), source.size(), ir, nullptr, seq) !=
          SHELL_PROCESS_EABSTRACT ||
      !seq.empty())
    return fail("partial IR rendered a concrete signature", source);
  // Old entry-aware API still requires actual bytes. The new status cannot
  // accidentally authorize a concrete trace for its existing callers.
  if (shell_dep_graph_parse_entry_ir(source.data(), source.size(), "/workspace",
                                     &limits, facts, 3, &graph,
                                     &ir) == SHELL_DEP_OK ||
      graph.node_count || graph.edge_count || ir.count ||
      ir.has_abstract_arguments)
    return fail("exact entry API accepted partial argv", source);
  // Concrete refinements include non-inert bytes; operator-shaped data in
  // the recursive grammar can conservatively be rejected by the exact API.
  const char *witnesses[] = {"a", "a b", "/path", "*", "$literal", "é", ""};
  const auto abstract = facts[0];
  for (const char *bytes : witnesses) {
    if (!*bytes && !present_only)
      continue;
    facts[0] = {"TOKEN",
                bytes,
                5,
                static_cast<uint32_t>(strlen(bytes)),
                SHELL_DEP_SCALAR_EXACT,
                0,
                {}};
    observed.clear();
    if (shell_dep_graph_parse_abstract_entry_ir(source.data(), source.size(),
                                                "/workspace", &limits, facts, 3,
                                                &graph, &ir) != SHELL_DEP_OK ||
        graph.status != SHELL_DEP_STATUS_OK || ir.has_abstract_arguments ||
        ir.count != 2 * iterations || !shell_dep_graph_validate(&graph).valid ||
        !predicate_paths(graph, observed) || observed != paths)
      return fail("abstract result differs from concrete refinement", source);
  }
  facts[0] = abstract;
  return true;
}

/* Correlation/exclusion and abstract one-field proofs. Expected truth is
 * specified independently for each domain; concrete witnesses include data
 * that looks like test grammar. In the recursive slice a concrete operator
 * word can be conservatively rejected by the exact grammar-role check. */
inline bool refined_predicate_case(uint8_t form, uint8_t values,
                                   arena &workspace) {
  bool negate = (form & 16) != 0, truth = true, unknown = false, prefix = false;
  bool project_present = (values & 1) != 0;
  shell_dep_scalar_fact_kind_t kind = SHELL_DEP_SCALAR_PRESENT;
  uint64_t present = 0, nonempty = 0;
  unsigned reads = 1, project_reads = 0;
  std::string guard;
  switch (form & 15) {
  case 0:
    guard = "test \"$X\" = \"${X}\"";
    present = 10;
    reads = 2;
    break;
  case 1:
    guard = "test \"${X}\" != \"$X\"";
    present = 10;
    reads = 2;
    truth = false;
    break;
  case 2:
    guard = "test \"${X-fallback}\" = \"$X\"";
    present = 10;
    reads = 2;
    break;
  case 3:
    guard = "test \"${X:-fallback}\" = \"$X\"";
    kind = SHELL_DEP_SCALAR_NONEMPTY;
    nonempty = 10;
    reads = 2;
    break;
  case 4:
    guard = "test -n \"p/$X\"";
    nonempty = 4;
    break;
  case 5:
    guard = "[ -z \"${X}/tail\" ]";
    nonempty = 4;
    truth = false;
    break;
  case 6:
    guard = "test -n \"${X:-fallback}\"";
    nonempty = 4;
    break;
  case 7:
    guard = "test -n \"${X:-fallback}\"";
    unknown = true;
    nonempty = 4;
    break;
  case 8:
    guard = "test -z \"${X:-fallback}\"";
    unknown = true;
    nonempty = 4;
    truth = false;
    break;
  case 9:
    guard = "test \"$X\" = build";
    kind = SHELL_DEP_SCALAR_EXCLUDES;
    present = 2;
    truth = false;
    break;
  case 10:
    guard = "test build != \"$X\"";
    kind = SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES;
    nonempty = 8;
    break;
  case 11:
    guard = "test -v PROJECT -a build != \"$X\"";
    kind = SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES;
    nonempty = 64;
    truth = project_present;
    project_reads = 1;
    break;
  case 12:
    guard = "test -v PROJECT -o '' = \"$X\"";
    kind = SHELL_DEP_SCALAR_NONEMPTY;
    nonempty = 64;
    truth = project_present;
    project_reads = 1;
    break;
  case 13:
    guard = "test -n \"$X\"";
    kind = SHELL_DEP_SCALAR_NONEMPTY;
    nonempty = 4;
    prefix = true;
    break;
  case 14:
    guard = "test -n \"p/${X-default}\"";
    unknown = true;
    nonempty = 4;
    break;
  default:
    guard = "test \"${X:-}\" = \"$X\"";
    present = 10;
    reads = 2;
    break;
  }
  if (negate)
    guard = "! " + guard;
  if (prefix)
    guard = (values & 2 ? "echo p/check; " : "echo p/check\n# guard\n") + guard;
  size_t iterations = 1 + ((values >> 2) % 3);
  std::string source = "for file in";
  std::vector<std::string> paths;
  for (size_t i = 0; i < iterations; ++i) {
    std::string name(1, char('a' + i));
    source += " " + name;
    paths.push_back(std::string("/workspace/") +
                    (truth != negate ? "yes/" : "no/") + name);
  }
  source += "; do if " + guard +
            "; then cat \"yes/$file\"; else cat \"no/$file\"; fi; done";
  bool excluded = kind == SHELL_DEP_SCALAR_EXCLUDES ||
                  kind == SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES;
  shell_dep_entry_scalar_t facts[] = {
      {"PROJECT",
       nullptr,
       7,
       0,
       project_present ? SHELL_DEP_SCALAR_PRESENT : SHELL_DEP_SCALAR_EXACT,
       0,
       {}},
      {"X", excluded ? "build" : nullptr, 1, excluded ? 5u : 0u, kind, 0, {}}};
  shell_dep_limits_t limits;
  if (!workspace.limits(source.size(), limits))
    return false;
  shell_dep_graph_t graph;
  shell_analysis_ir_t ir;
  if (shell_dep_graph_parse_abstract_entry_ir(
          source.data(), source.size(), "/workspace", &limits, facts,
          unknown ? 1 : 2, &graph, &ir) != SHELL_DEP_OK ||
      graph.status != SHELL_DEP_STATUS_ABSTRACT_ARGV ||
      !ir.has_abstract_arguments || ir.count != (prefix ? 3 : 2) * iterations ||
      graph.scalar_assignment_count != iterations ||
      !shellsplit_test_depgraph_invariants(source.data(), source.size(),
                                           SHELL_DEP_OK, &graph, &limits))
    return fail("refined abstract predicate construction", source);
  unsigned guards = 0, cats = 0, checks = 0, read_x = 0, read_project = 0;
  auto wanted_truth = truth ? SHELL_CONDITIONAL_TRUE : SHELL_CONDITIONAL_FALSE;
  for (uint32_t n = 0; n < graph.node_count; ++n) {
    const auto &node = graph.nodes[n];
    if (node.type == SHELL_NODE_DOC && node.doc.kind == SHELL_DOC_ENVVAR) {
      std::string name(node.doc.name, node.doc.name_len);
      if (name == "X")
        ++read_x;
      if (name == "PROJECT")
        ++read_project;
    }
    if (node.type != SHELL_NODE_CMD)
      continue;
    const auto &cmd = node.cmd;
    if (!node.execution_ordinal || node.execution_ordinal > ir.count)
      return fail("refined ordinal", source);
    const auto &segment = ir.segments[node.execution_ordinal - 1];
    std::string command(cmd.tokens[0], cmd.token_lens[0]);
    if (command == "test" || command == "[") {
      ++guards;
      if (cmd.abstract_present_args != present ||
          cmd.abstract_nonempty_args != nonempty ||
          cmd.abstract_predicate_truth != wanted_truth ||
          segment.predicate_truth != wanted_truth ||
          cmd.pipeline_negation_count != unsigned(negate))
        return fail("refined predicate metadata", source);
      for (uint32_t t = 0; t < cmd.token_count; ++t) {
        uint64_t bit = UINT64_C(1) << t;
        const auto *v =
            shell_analysis_argument_lookup(&segment.arguments, cmd.tokens[t]);
        if ((present | nonempty) & bit) {
          auto expected = present & bit ? SHELL_DEP_SCALAR_PRESENT
                                        : SHELL_DEP_SCALAR_NONEMPTY;
          if (!v || v->abstract_kind != expected || v->resolved ||
              !v->dynamic || v->count != 1 || v->first || v->first_length ||
              v->netargv || v->length)
            return fail("refined operand invented bytes", source);
        }
      }
    } else {
      if (cmd.abstract_present_args || cmd.abstract_nonempty_args ||
          cmd.abstract_predicate_truth != SHELL_CONDITIONAL_UNKNOWN ||
          segment.predicate_truth != SHELL_CONDITIONAL_UNKNOWN)
        return fail("refined predicate metadata leaked", source);
      if (command == "cat")
        ++cats;
      else if (command == "echo")
        ++checks;
      else
        return fail("unexpected command", source);
    }
  }
  std::vector<std::string> observed;
  if (guards != iterations || cats != iterations ||
      checks != (prefix ? iterations : 0) || read_x != reads * iterations ||
      read_project != project_reads * iterations ||
      !predicate_paths(graph, observed) || observed != paths)
    return fail("refined dependency projection", source);
  sequences seq;
  if (from_ir(source.data(), source.size(), ir, nullptr, seq) !=
          SHELL_PROCESS_EABSTRACT ||
      !seq.empty())
    return fail("refined operand concrete rendering", source);
  const char *witnesses[] = {"",  "a",   "build", "a b", "*", "/etc/p",
                             "=", "-eq", "!",     ")",   "é", nullptr};
  for (const char *bytes : witnesses) {
    if (!bytes && !unknown)
      continue;
    if (bytes && !*bytes &&
        (kind == SHELL_DEP_SCALAR_NONEMPTY ||
         kind == SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES))
      continue;
    if (excluded && bytes && !strcmp(bytes, "build"))
      continue;
    facts[1] = {"X",
                bytes,
                1,
                bytes ? static_cast<uint32_t>(strlen(bytes)) : 0u,
                SHELL_DEP_SCALAR_EXACT,
                0,
                {}};
    observed.clear();
    auto status = shell_dep_graph_parse_entry_ir(source.data(), source.size(),
                                                 "/workspace", &limits, facts,
                                                 2, &graph, &ir);
    if (status != SHELL_DEP_OK && (form & 15) >= 11 && (form & 15) <= 12 &&
        bytes &&
        (!strcmp(bytes, "=") || !strcmp(bytes, "-eq") || !strcmp(bytes, "!") ||
         !strcmp(bytes, ")")))
      continue; // exact recursive grammar deliberately rejects role-looking
                // data
    if (status != SHELL_DEP_OK || graph.status != SHELL_DEP_STATUS_OK ||
        ir.has_abstract_arguments || !shell_dep_graph_validate(&graph).valid ||
        !predicate_paths(graph, observed) || observed != paths)
      return fail("refined abstract result disagrees with concrete witness",
                  source);
  }
  return true;
}

/* Independent truth tables for the additional source-static test grammar.
 * An unknown presence has two possible truths, not a synthetic string.
 * Test both concrete refinements when a Boolean expression is decisive. */
inline bool static_predicate_case(uint8_t form, uint8_t values,
                                  arena &workspace) {
  // Each entry fact is absent or present (possibly with unknown contents).
  bool a = values & 1, b = values & 2;
  shell_dep_entry_scalar_t facts[] = {
      {"A",
       nullptr,
       1,
       0,
       a ? SHELL_DEP_SCALAR_PRESENT : SHELL_DEP_SCALAR_EXACT,
       0,
       {}},
      {"B",
       nullptr,
       1,
       0,
       b ? SHELL_DEP_SCALAR_NONEMPTY : SHELL_DEP_SCALAR_EXACT,
       0,
       {}}};
  std::string name = form & 16 ? "A\"\"" : "A";
  std::string guard;
  std::vector<std::string> argv, reads;
  bool selected = false, unknown_b = false;
  switch (form & 7) {
  case 0:
    guard = "test '(' yes ')'";
    argv = {"test", "(", "yes", ")"};
    selected = true;
    break;
  case 1:
    guard = "test '(' 3 -gt 2 ')'";
    argv = {"test", "(", "3", "-gt", "2", ")"};
    selected = true;
    break;
  case 2:
    guard = "test ! '(' '' ')'";
    argv = {"test", "!", "(", "", ")"};
    selected = true;
    break;
  case 3:
    guard = "test -v " + name + " -a -v B";
    argv = {"test", "-v", "A", "-a", "-v", "B"};
    reads = {"A", "B"};
    selected = a && b;
    break;
  case 4:
    guard = "test -v " + name + " -o -v B";
    argv = {"test", "-v", "A", "-o", "-v", "B"};
    reads = {"A", "B"};
    selected = a || b;
    break;
  case 5:
    if (form & 32) {
      guard = "test -v A\"\"";
      argv = {"test", "-v", "A"};
      reads = {"A"};
      selected = a;
    } else {
      guard = "[ -v " + name + " -o yes ]";
      argv = {"[", "-v", "A", "-o", "yes", "]"};
      reads = {"A"};
      selected = true;
    }
    break;
  case 6:
    guard = "test -v B -a ''";
    argv = {"test", "-v", "B", "-a", ""};
    reads = {"B"};
    selected = false;
    unknown_b = true;
    break;
  default:
    guard = "test -v B -o yes";
    argv = {"test", "-v", "B", "-o", "yes"};
    reads = {"B"};
    selected = true;
    unknown_b = true;
    break;
  }
  // Omit B whenever the independent truth table proves the result does not
  // depend on its presence. This includes eager AND/OR with a literal term.
  unknown_b |= ((form & 7) == 3 && !a) || ((form & 7) == 4 && a);
  unsigned negate = !!(form & 8);
  if (negate)
    selected = !selected;
  example ex;
  ex.source = "for x in a b; do if " + std::string(negate ? "! " : "") + guard +
              "; then cat \"yes/$x\"; else cat \"no/$x\"; fi; done";
  for (const std::string x : {"a", "b"}) {
    ex.assign("x", x);
    for (const auto &name : reads)
      ex.reads.emplace_back(ex.argv.size(), name);
    ex.command(argv, false, false, negate);
    ex.command({"cat", std::string(selected ? "yes/" : "no/") + x});
  }
  std::sort(ex.reads.begin(), ex.reads.end());
  shell_dep_limits_t limits;
  if (!workspace.limits(ex.source.size(), limits))
    return false;
  auto check = [&](size_t fact_count, projection &out, sequences &seq) {
    shell_dep_graph_t graph;
    shell_analysis_ir_t ir;
    size_t stages;
    if (shell_dep_graph_parse_entry_ir(ex.source.data(), ex.source.size(),
                                       "/workspace", &limits, facts, fact_count,
                                       &graph, &ir) != SHELL_DEP_OK ||
        !shellsplit_test_depgraph_invariants(ex.source.data(), ex.source.size(),
                                             SHELL_DEP_OK, &graph, &limits) ||
        !inspect_ir(ex.source.data(), ex.source.size(), graph, ir, stages) ||
        !project(graph, &ir, out) || out.argv != ex.argv ||
        out.reads != ex.reads || out.negations != ex.negations ||
        !assignment_log(ex, graph, out))
      return fail("recursive scalar predicate truth table", ex.source);
    sequences derived;
    return (from_ir(ex.source.data(), ex.source.size(), ir, nullptr, derived) ==
                SHELL_PROCESS_OK &&
            shell_build_anomaly_netseqs_with_entry_scalars(
                ex.source.data(), ex.source.size(), nullptr, facts, fact_count,
                &seq.raw, &seq.typed, &seq.count) == SHELL_PROCESS_OK &&
            derived.same(seq) && seq.matches_argv(ex.argv)) ||
           fail("recursive predicate anomaly agreement", ex.source);
  };
  projection original;
  sequences seq;
  if (!check(unknown_b ? 1 : 2, original, seq))
    return false;
  if (unknown_b) {
    for (const char *v : {static_cast<const char *>(nullptr), "", "a b", "*"}) {
      facts[1] = {"B",
                  v,
                  1,
                  static_cast<uint32_t>(v ? strlen(v) : 0),
                  SHELL_DEP_SCALAR_EXACT,
                  0,
                  {}};
      projection refined;
      sequences concrete;
      if (!check(2, refined, concrete) || original.edges != refined.edges ||
          !seq.same(concrete))
        return fail("decisive predicate changes under concrete refinement",
                    ex.source);
    }
  }
  return true;
}

/* Independent finite-domain and affix relations. The expected truth below
 * follows from the indicated domain, not the production operand planner.
 * Concrete refinements include grammar-looking, whitespace and empty bytes. */
inline bool finite_refinement_case(uint8_t form, uint8_t values,
                                   arena &workspace) {
  shell_dep_scalar_fact_kind_t kind = SHELL_DEP_SCALAR_PRESENT;
  bool truth = true, unknown = false, excluded = false, multiple = false;
  std::string guard;
  switch (form & 15) {
  case 0:
    guard = "test \"p/$X/s\" = \"p/${X}/s\"";
    break;
  case 1:
    guard = "test \"p/$X/s\" != \"p/${X-default}/s\"";
    truth = false;
    break;
  case 2:
    guard = "test \"p/$X\" = q/file";
    truth = false;
    break;
  case 3:
    guard = "test q/file != \"$X/suffix\"";
    break;
  case 4:
    guard = "test \"p/$X\" != \"q/$Y\"";
    break;
  case 5:
    guard = "test \"$X/p\" = \"$Y/q\"";
    truth = false;
    break;
  case 6:
    guard = "test \"p/$X/s\" != p//s";
    kind = SHELL_DEP_SCALAR_NONEMPTY;
    break;
  case 7:
    guard = "test \"p/$X\" != p/build";
    excluded = true;
    break;
  case 8:
    guard = "test \"${X:-fallback}\" != build";
    excluded = true;
    break;
  case 9:
    guard = "test test != \"${X:-fallback}\"";
    excluded = multiple = true;
    break;
  case 10:
    guard = "test \"${X:+enabled}\" != disabled";
    unknown = true;
    break;
  case 11:
    guard = "test \"${X+enabled}\" = disabled";
    unknown = true;
    truth = false;
    break;
  case 12:
    guard = "test \"${X-fallback}\" != disabled";
    kind = SHELL_DEP_SCALAR_NULLISH;
    break;
  case 13:
    guard = "test \"p/${X:+enabled}\" != p/disabled";
    break;
  case 14:
    guard = "[ -n \"p/${X+enabled}\" ]";
    unknown = true;
    break;
  default:
    guard = "test \"$X\" != test";
    excluded = multiple = true;
    break;
  }
  if (excluded)
    kind = SHELL_DEP_SCALAR_EXCLUDES;
  bool negate = (form & 16) != 0;
  if (negate)
    guard = "! " + guard;
  const char *selected = truth != negate ? "yes" : "no";
  std::string source = "for file in";
  std::vector<std::string> paths;
  size_t iterations = 1 + (values % 3);
  for (size_t i = 0; i < iterations; ++i) {
    std::string file(1, char('a' + i));
    source += " " + file;
    paths.push_back(std::string("/workspace/") + selected + "/" + file);
  }
  source += "; do if " + guard +
            "; then cat \"yes/$file\"; else cat \"no/$file\"; fi; done";
  shell_dep_entry_scalar_t facts[2] = {};
  facts[0] = {"Y", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  facts[1] = {"X", excluded ? "build" : nullptr, 1, excluded ? 5u : 0u, kind, 0,
              {}};
  if (multiple) {
    facts[1].additional_exclusion_count = 1;
    facts[1].additional_exclusions[0] = {"test", 4};
  }
  shell_dep_limits_t limits;
  if (!workspace.limits(source.size(), limits))
    return false;
  shell_dep_graph_t graph;
  shell_analysis_ir_t ir;
  auto status = shell_dep_graph_parse_abstract_entry_ir(
      source.data(), source.size(), "/workspace", &limits, facts,
      unknown ? 1 : 2, &graph, &ir);
  if (status != SHELL_DEP_OK ||
      graph.status != SHELL_DEP_STATUS_ABSTRACT_ARGV ||
      !ir.has_abstract_arguments || ir.count != 2 * iterations ||
      !shellsplit_test_depgraph_invariants(source.data(), source.size(), status,
                                           &graph, &limits))
    return fail("finite refinement construction", source);
  unsigned guards = 0;
  for (uint32_t n = 0; n < graph.node_count; ++n) {
    const auto &node = graph.nodes[n];
    if (node.type != SHELL_NODE_CMD)
      continue;
    const auto &cmd = node.cmd;
    uint64_t abstract = cmd.abstract_present_args | cmd.abstract_nonempty_args;
    if (!abstract)
      continue;
    ++guards;
    if (!node.execution_ordinal || node.execution_ordinal > ir.count ||
        cmd.abstract_predicate_truth !=
            (truth ? SHELL_CONDITIONAL_TRUE : SHELL_CONDITIONAL_FALSE) ||
        cmd.pipeline_negation_count != unsigned(negate))
      return fail("finite proof metadata", source);
    const auto &seg = ir.segments[node.execution_ordinal - 1];
    for (uint32_t t = 0; t < cmd.token_count; ++t) {
      if (!(abstract & (UINT64_C(1) << t)))
        continue;
      const auto *v =
          shell_analysis_argument_lookup(&seg.arguments, cmd.tokens[t]);
      if (!v || v->resolved || !v->dynamic || v->count != 1 || v->first ||
          v->first_length || v->netargv || v->length || !v->abstract_kind)
        return fail("finite proof invented bytes", source);
    }
  }
  std::vector<std::string> actual;
  sequences seq;
  if (guards != iterations || !predicate_paths(graph, actual) ||
      actual != paths ||
      from_ir(source.data(), source.size(), ir, nullptr, seq) !=
          SHELL_PROCESS_EABSTRACT ||
      !seq.empty())
    return fail("finite proof dependency/anomaly projection", source);
  // Re-evaluate the script for admissible concrete values. The finite proof
  // must be valid even when data contains shell metacharacters or test
  // operators.
  const char *witnesses[] = {"",        "a",        "build", "test", "disabled",
                             "enabled", "fallback", "a b",   "*",    "=",
                             ")",       "é",        nullptr};
  for (const char *bytes : witnesses) {
    if ((!bytes && !unknown && kind != SHELL_DEP_SCALAR_NULLISH) ||
        (bytes && *bytes && kind == SHELL_DEP_SCALAR_NULLISH) ||
        (bytes && !*bytes && kind == SHELL_DEP_SCALAR_NONEMPTY) ||
        (excluded && bytes && !strcmp(bytes, "build")) ||
        (multiple && bytes && !strcmp(bytes, "test")))
      continue;
    const char *other = (values & 4) ? "q" : "";
    facts[0] = {"Y",
                other,
                1,
                static_cast<uint32_t>(strlen(other)),
                SHELL_DEP_SCALAR_EXACT,
                0,
                {}};
    facts[1] = {"X",
                bytes,
                1,
                bytes ? static_cast<uint32_t>(strlen(bytes)) : 0u,
                SHELL_DEP_SCALAR_EXACT,
                0,
                {}};
    status = shell_dep_graph_parse_entry_ir(source.data(), source.size(),
                                            "/workspace", &limits, facts, 2,
                                            &graph, &ir);
    actual.clear();
    if (status != SHELL_DEP_OK || graph.status != SHELL_DEP_STATUS_OK ||
        ir.has_abstract_arguments || !shell_dep_graph_validate(&graph).valid ||
        !predicate_paths(graph, actual) || actual != paths)
      return fail("finite proof disagrees with concrete refinement", source);
  }
  return true;
}

/* The expected truth is independent of the production relation evaluator.
 * Check reached paths and abstract IR, then refine both variables with
 * witnesses (including unset under a guarded parameter selection). */
inline bool correlated_selector_case(uint8_t form, uint8_t values,
                                     arena &workspace) {
  std::string guard;
  bool truth = true, y_present = false, x_nullish = false;
  switch (form & 15) {
  case 0:
    guard = "test \"${X:+enabled}\" = \"${X:+enabled}\"";
    break;
  case 1:
    guard = "test \"${X+enabled}\" = \"${X+enabled}\"";
    break;
  case 2:
    guard = "test \"${X:-fallback}\" = \"${X:-fallback}\"";
    break;
  case 3:
    guard = "test \"${X-fallback}\" = \"${X-fallback}\"";
    break;
  case 4:
    guard = "test \"a${X:+b}\" != \"${Y:+c}b\"";
    break;
  case 5:
    guard = "test \"p/$Y\" != \"p/$Y/s\"";
    y_present = true;
    break;
  case 6:
    guard = "test \"a${X:+a}\" = \"${X:+a}a\"";
    break;
  case 7:
    guard = "test \"p/${X:+a}\" != \"p/a${X:+/z}\"";
    break;
  case 8:
    guard = "[ \"a${X+a}\" != \"${X+a}a\" ]";
    truth = false;
    break;
  case 9:
    guard = "test \"p/${X-a}\" != \"p/a${X-/z}\"";
    x_nullish = true;
    break;
  case 10:
    guard = "test \"p/${X:-fallback}\" = \"p/${X:-fallback}/s\"";
    truth = false;
    break;
  case 11:
    guard = "test \"${X+enabled}\" != \"${X+enabled}\"";
    truth = false;
    break;
  case 12:
    guard = "test \"a${X:+b}\" = \"${Y:+c}b\"";
    truth = false;
    break;
  case 13:
    guard = "test \"a${X-a}\" = \"${X-a}a\"";
    x_nullish = true;
    break;
  case 14:
    guard = "test \"${X:-fallback}\" != \"${X:-fallback}\"";
    truth = false;
    break;
  default:
    guard = "test \"p/${Y-default}\" = \"p/$Y/s\"";
    truth = false;
    y_present = true;
    break;
  }
  bool negate = (form & 16) != 0;
  if (negate)
    guard = "! " + guard;
  const char *selected = truth != negate ? "yes" : "no";
  std::string source =
      "for file in a b; do if " + guard +
      "; then cat \"yes/$file\"; else cat \"no/$file\"; fi; done";
  std::vector<std::string> paths = {
      std::string("/workspace/") + selected + "/a",
      std::string("/workspace/") + selected + "/b"};
  shell_dep_entry_scalar_t facts[2] = {};
  size_t count = 0;
  if (y_present)
    facts[count++] = {"Y", nullptr, 1, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}};
  if (x_nullish)
    facts[count++] = {"X", nullptr, 1, 0, SHELL_DEP_SCALAR_NULLISH, 0, {}};
  shell_dep_limits_t limits;
  if (!workspace.limits(source.size(), limits))
    return false;
  shell_dep_graph_t graph;
  shell_analysis_ir_t ir;
  auto status = shell_dep_graph_parse_abstract_entry_ir(
      source.data(), source.size(), "/workspace", &limits,
      count ? facts : nullptr, count, &graph, &ir);
  std::vector<std::string> actual;
  if (status != SHELL_DEP_OK ||
      graph.status != SHELL_DEP_STATUS_ABSTRACT_ARGV ||
      !ir.has_abstract_arguments || ir.count != 4 ||
      !shellsplit_test_depgraph_invariants(source.data(), source.size(), status,
                                           &graph, &limits) ||
      !predicate_paths(graph, actual) || actual != paths)
    return fail("correlated selector graph", source);
  unsigned guards = 0;
  for (uint32_t n = 0; n < graph.node_count; ++n) {
    const auto &node = graph.nodes[n];
    if (node.type != SHELL_NODE_CMD)
      continue;
    const auto &cmd = node.cmd;
    uint64_t abstract = cmd.abstract_present_args | cmd.abstract_nonempty_args;
    if (!abstract)
      continue;
    ++guards;
    if (!node.execution_ordinal || node.execution_ordinal > ir.count ||
        cmd.abstract_predicate_truth !=
            (truth ? SHELL_CONDITIONAL_TRUE : SHELL_CONDITIONAL_FALSE) ||
        cmd.pipeline_negation_count != unsigned(negate))
      return fail("correlated selector proof metadata", source);
    const auto &segment = ir.segments[node.execution_ordinal - 1];
    for (uint32_t t = 0; t < cmd.token_count; ++t) {
      if (!(abstract & (UINT64_C(1) << t)))
        continue;
      const auto *v =
          shell_analysis_argument_lookup(&segment.arguments, cmd.tokens[t]);
      if (!v || v->resolved || !v->dynamic || v->count != 1 || v->first ||
          v->first_length || v->netargv || v->length || !v->abstract_kind)
        return fail("correlated selector invented bytes", source);
    }
  }
  sequences seq;
  if (guards != 2 ||
      from_ir(source.data(), source.size(), ir, nullptr, seq) !=
          SHELL_PROCESS_EABSTRACT ||
      !seq.empty())
    return fail("correlated selector anomaly contract", source);
  // Refine both independent scalar identities, including different choices
  // of unset, empty and nonempty. Rotate Y's witnesses with the fuzz byte.
  const char *witnesses[] = {nullptr, "",  "a", "b", "fallback",
                             "a b",   "*", "=", ")", "é"};
  constexpr size_t n = sizeof(witnesses) / sizeof(witnesses[0]);
  for (size_t i = 0; i < n; ++i) {
    const char *x = witnesses[i];
    if (x_nullish && x && *x)
      continue;
    const char *y = witnesses[(i + values) % n];
    if (y_present && !y)
      y = "";
    facts[0] = {"X",
                x,
                1,
                x ? static_cast<uint32_t>(strlen(x)) : 0u,
                SHELL_DEP_SCALAR_EXACT,
                0,
                {}};
    facts[1] = {"Y",
                y,
                1,
                y ? static_cast<uint32_t>(strlen(y)) : 0u,
                SHELL_DEP_SCALAR_EXACT,
                0,
                {}};
    status = shell_dep_graph_parse_entry_ir(source.data(), source.size(),
                                            "/workspace", &limits, facts, 2,
                                            &graph, &ir);
    actual.clear();
    if (status != SHELL_DEP_OK || graph.status != SHELL_DEP_STATUS_OK ||
        ir.has_abstract_arguments || !shell_dep_graph_validate(&graph).valid ||
        !predicate_paths(graph, actual) || actual != paths)
      return fail("correlated selector disagrees with concrete refinement",
                  source);
  }
  return true;
}

/* Each proof has an independently enumerated truth value. Exercise unknown
 * presence, mixed selector conditions, counted negation, and multi-fragment
 * nonemptiness, then compare against concrete scalar refinements. */
inline bool correlated_state_case(uint8_t form, uint8_t values,
                                  arena &workspace) {
  static const struct {
    const char *guard;
    int x, y;
    bool truth;
  } forms[] = {
      {"test -v X -o ! -v X", -1, -1, true},
      {"test -v X -a ! -v X", -1, -1, false},
      {"test -v X -o '' = \"${X+enabled}\"", -1, -1, true},
      {"test ! -v X -o enabled = \"${X+enabled}\"", -1, -1, true},
      {"test ! -v X -a enabled = \"${X+enabled}\"", -1, -1, false},
      {"test -v X -o '' = \"${X:+enabled}\"", -1, -1, true},
      {"test -v X -a enabled != \"${X+enabled}\"", -1, -1, false},
      {"test \"a${X+b}\" != \"${X:+a}\"", -1, -1, true},
      {"test \"${X+a}\" != \"${X-a}\"", 3, -1, true},
      {"test \"a${X+a}\" = \"a${X-a}\"", 3, -1, false},
      {"test ! \"$X\" = ''", 2, -1, true},
      {"test ! \"$X\" = \"$X\"", 1, -1, false},
      {"test -n \"$X/$Y\"", 1, 1, true},
      {"test \"$X$Y\" != ''", 2, 1, true},
      {"test -n \"${#X}\"", 1, -1, true},
      {"test \"${#X}\" = \"${#X}\"", 1, -1, true},
  };
  const auto &f = forms[form & 15u];
  bool negate = (form & 16u) != 0;
  std::string guard = (negate ? "! " : "") + std::string(f.guard);
  std::string source =
      "for file in a b; do if " + guard +
      "; then cat \"yes/$file\"; else cat \"no/$file\"; fi; done";
  const std::string prefix =
      f.truth != negate ? "/workspace/yes/" : "/workspace/no/";
  const std::vector<std::string> paths = {prefix + "a", prefix + "b"};
  shell_dep_entry_scalar_t facts[2] = {};
  size_t count = 0;
  if (f.x >= 0)
    facts[count++] = {
        "X", nullptr, 1, 0, static_cast<shell_dep_scalar_fact_kind_t>(f.x),
        0,   {}};
  if (f.y >= 0)
    facts[count++] = {
        "Y", nullptr, 1, 0, static_cast<shell_dep_scalar_fact_kind_t>(f.y),
        0,   {}};
  shell_dep_limits_t limits;
  if (!workspace.limits(source.size(), limits))
    return false;
  shell_dep_graph_t graph;
  shell_analysis_ir_t ir;
  auto status = shell_dep_graph_parse_abstract_entry_ir(
      source.data(), source.size(), "/workspace", &limits,
      count ? facts : nullptr, count, &graph, &ir);
  std::vector<std::string> actual;
  bool abstract = (form & 15u) >= 2;
  if (status != SHELL_DEP_OK ||
      graph.status !=
          (abstract ? SHELL_DEP_STATUS_ABSTRACT_ARGV : SHELL_DEP_STATUS_OK) ||
      ir.has_abstract_arguments != abstract || ir.count != 4 ||
      !shellsplit_test_depgraph_invariants(source.data(), source.size(), status,
                                           &graph, &limits) ||
      !predicate_paths(graph, actual) || actual != paths)
    return fail("correlated category graph", source);
  unsigned guards = 0;
  for (uint32_t n = 0; n < graph.node_count; ++n) {
    const auto &node = graph.nodes[n];
    if (node.type != SHELL_NODE_CMD)
      continue;
    const auto &cmd = node.cmd;
    uint64_t mask = cmd.abstract_present_args | cmd.abstract_nonempty_args;
    if (!mask)
      continue;
    ++guards;
    if (!node.execution_ordinal || node.execution_ordinal > ir.count ||
        cmd.abstract_predicate_truth !=
            (f.truth ? SHELL_CONDITIONAL_TRUE : SHELL_CONDITIONAL_FALSE) ||
        cmd.pipeline_negation_count != unsigned(negate))
      return fail("category proof metadata", source);
    const auto &segment = ir.segments[node.execution_ordinal - 1];
    for (uint32_t t = 0; t < cmd.token_count; ++t) {
      if (!(mask & (UINT64_C(1) << t)))
        continue;
      const auto *v =
          shell_analysis_argument_lookup(&segment.arguments, cmd.tokens[t]);
      if (!v || v->resolved || !v->dynamic || v->count != 1 || v->first ||
          v->first_length || v->netargv || v->length || !v->abstract_kind)
        return fail("category proof invented bytes", source);
    }
  }
  sequences seq;
  if (guards != (abstract ? 2u : 0u))
    return fail("category guard masks", source);
  if (abstract && (from_ir(source.data(), source.size(), ir, nullptr, seq) !=
                       SHELL_PROCESS_EABSTRACT ||
                   !seq.empty()))
    return fail("category proof concrete anomaly", source);
  // The concrete length evaluator still restricts character counts to ASCII;
  // abstract nonemptiness does not depend on a locale-specific count.
  const char *witnesses[] = {nullptr, "",  "a", "enabled", "a b",
                             "*",     "=", ")", "é"};
  constexpr size_t n = sizeof(witnesses) / sizeof(witnesses[0]);
  auto feasible = [](int kind, const char *value) {
    return kind < 0 || (kind == SHELL_DEP_SCALAR_PRESENT && value) ||
           (kind == SHELL_DEP_SCALAR_NONEMPTY && value && *value) ||
           (kind == SHELL_DEP_SCALAR_NULLISH && (!value || !*value));
  };
  for (size_t i = 0; i < n; ++i) {
    const char *x = witnesses[i];
    const char *y = witnesses[(i + values) % n];
    if (!feasible(f.x, x))
      continue;
    if (!feasible(f.y, y))
      y = "a";
    if ((form & 15u) >= 14 && i == n - 1)
      continue;
    facts[0] = {"X",
                x,
                1,
                x ? static_cast<uint32_t>(strlen(x)) : 0u,
                SHELL_DEP_SCALAR_EXACT,
                0,
                {}};
    facts[1] = {"Y",
                y,
                1,
                y ? static_cast<uint32_t>(strlen(y)) : 0u,
                SHELL_DEP_SCALAR_EXACT,
                0,
                {}};
    status = shell_dep_graph_parse_entry_ir(source.data(), source.size(),
                                            "/workspace", &limits, facts, 2,
                                            &graph, &ir);
    actual.clear();
    if (status != SHELL_DEP_OK || graph.status != SHELL_DEP_STATUS_OK ||
        ir.has_abstract_arguments || !shell_dep_graph_validate(&graph).valid ||
        !predicate_paths(graph, actual) || actual != paths)
      return fail("category proof disagrees with concrete refinement", source);
  }
  return true;
}

/* An independent finite-case oracle: the source uses one case selector per
 * iteration; the reference uses direct literal argv, not synthesized shell
 * predicate commands. Compare graph projection, operation order and IR. */
inline bool literal_case_lowering(uint8_t form, uint8_t values,
                                  arena &workspace) {
  static const char *const modes[] = {"build", "test", "dev", "other",
                                      "",      "*",    "a b", "-eq"};
  const char *mode = modes[values % 8];
  bool residual = (form & 32) != 0;
  bool inverse = (form & 1) != 0, optional_paren = (form & 2) != 0;
  bool repeat = (form & 4) != 0, transfer = (form & 8) != 0;
  bool defaulted = (form & 16) != 0;
  bool no_match = (form & 64) != 0, duplicate = (form & 128) != 0;
  std::string selector = defaulted ? "${MODE:-other}" : "$MODE";
  if (inverse)
    selector = "p/" + selector + "/s";
  auto literal = [&](const char *name) {
    return inverse ? std::string("p/") + name + "/s" : std::string(name);
  };
  auto pattern = [&](const char *name) {
    return std::string("'") + literal(name) + "'";
  };
  const std::string source =
      std::string("for file in a") + (repeat ? " b c" : " b") + "; do case \"" +
      selector + "\" in " + (optional_paren ? "(" : "") + pattern("build") +
      ") cat \"build/$file\"; " + (transfer ? "continue; " : "") + ";; " +
      pattern("test") + " | " + pattern("dev") +
      ") cat \"development/$file\" ;; " +
      (duplicate ? pattern("build") + ") cat p/unreachable ;; " : "") +
      (no_match ? "" : "*) cat \"other/$file\" ;; ") +
      "esac; cat \"tail/$file\"; done";
  shell_dep_entry_scalar_t fact = {"MODE",
                                   mode,
                                   4,
                                   static_cast<uint32_t>(strlen(mode)),
                                   SHELL_DEP_SCALAR_EXACT,
                                   0,
                                   {}};
  if (residual) {
    fact.kind = SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES;
    fact.value = "build";
    fact.value_len = 5;
    fact.additional_exclusion_count = 2;
    fact.additional_exclusions[0] = {"test", 4};
    fact.additional_exclusions[1] = {"dev", 3};
  }
  shell_dep_limits_t limits;
  if (!workspace.limits(source.size(), limits))
    return false;
  shell_dep_graph_t graph;
  shell_analysis_ir_t ir;
  auto status = shell_dep_graph_parse_abstract_entry_ir(
      source.data(), source.size(), "/workspace", &limits, &fact, 1, &graph,
      &ir);
  const std::string family = residual                 ? "other"
                             : !strcmp(mode, "build") ? "build"
                             : !strcmp(mode, "test") || !strcmp(mode, "dev")
                                 ? "development"
                                 : "other";
  if (status != SHELL_DEP_OK ||
      graph.status != (SHELL_DEP_STATUS_SAIR_CASE |
                       (residual ? SHELL_DEP_STATUS_SAIR_ABSTRACT_VALUE : 0)) ||
      !shellsplit_test_depgraph_invariants(source.data(), source.size(), status,
                                           &graph, &limits) ||
      ir.operations != graph.sair_operations ||
      ir.operation_count != graph.sair_operation_count ||
      ir.has_abstract_arguments || graph.sair_source != source.data() ||
      graph.sair_source_len != source.size())
    return fail("literal case graph/operation admission", source);
  std::vector<std::vector<std::string>> argv;
  std::vector<std::string> paths;
  size_t iterations = repeat ? 3 : 2;
  for (size_t j = 0; j < iterations; ++j) {
    std::string name(1, char('a' + j));
    if (!no_match || family != "other") {
      argv.push_back({"cat", family + "/" + name});
      paths.push_back("/workspace/" + family + "/" + name);
    }
    if (transfer && family == "build")
      argv.push_back({"continue"});
    else {
      argv.push_back({"cat", "tail/" + name});
      paths.push_back("/workspace/tail/" + name);
    }
  }
  std::sort(paths.begin(), paths.end());
  std::vector<std::string> observed;
  projection lowered;
  if (!predicate_paths(graph, observed) || observed != paths ||
      !project(graph, &ir, lowered) || lowered.argv != argv)
    return fail("case independent reached dependency projection", source);
  size_t cases = 0, reads = 0, assignments = 0, commands = 0, transfers = 0;
  const size_t header = source.find("case ");
  const size_t arm =
      family == "build"
          ? source.find(pattern("build"), header) - (optional_paren ? 1 : 0)
      : family == "development" ? source.find(pattern("test"), header)
                                : source.find("*)", header);
  for (size_t i = 0; i < ir.operation_count; ++i) {
    const auto &op = ir.operations[i];
    if (op.kind == SHELL_SAIR_SCALAR_ASSIGNMENT)
      ++assignments;
    if (op.kind == SHELL_SAIR_COMMAND_OCCURRENCE)
      ++commands;
    if (op.kind == SHELL_SAIR_LOOP_TRANSFER) {
      ++transfers;
      if (op.index != 0 || op.detail != SHELL_SAIR_TRANSFER_CONTINUE)
        return fail("case transfer owner", source);
    }
    if (op.kind == SHELL_SAIR_SCALAR_READ &&
        std::string(op.value, op.value_len) == "MODE")
      ++reads;
    if (op.kind != SHELL_SAIR_CASE_SELECTION)
      continue;
    ++cases;
    const uint32_t expected = no_match && family == "other"
                                  ? SHELL_SAIR_NO_SELECTION
                                  : static_cast<uint32_t>(arm);
    if (op.source_offset != header || op.index != expected || !i ||
        i + 1 >= ir.operation_count ||
        ir.operations[i + 1].kind != SHELL_SAIR_BRANCH_SELECTION ||
        ir.operations[i - 1].kind != SHELL_SAIR_VALUE_COMPOSITION)
      return fail("case selector/branch operations", source);
    const auto &value = ir.operations[i - 1];
    if (residual
            ? (value.value || value.value_len ||
               value.value_kind != SHELL_SAIR_VALUE_NONEMPTY)
            : (value.value_kind != SHELL_SAIR_VALUE_EXACT || !value.value ||
               std::string(value.value, value.value_len) !=
                   literal(defaulted && !*mode ? "other" : mode)))
      return fail("case selector precision", source);
  }
  if (cases != iterations || reads != iterations || assignments != iterations ||
      commands != argv.size() ||
      transfers != (transfer && family == "build" ? iterations : 0))
    return fail("case occurrence census", source);
  sequences derived;
  if (from_ir(source.data(), source.size(), ir, nullptr, derived) !=
          SHELL_PROCESS_OK ||
      !derived.matches_argv(argv))
    return fail("case command-only anomaly projection", source);
  if (!residual) {
    sequences independent;
    if (shell_build_anomaly_netseqs_with_entry_scalars(
            source.data(), source.size(), nullptr, &fact, 1, &independent.raw,
            &independent.typed, &independent.count) != SHELL_PROCESS_OK ||
        !derived.same(independent))
      return fail("case exact anomaly agreement", source);
  }
  return true;
}

/* Exercise case-only expansion rules, first-match wildcard dispatch and
 * finite selector proofs. Expected arm labels are computed independently
 * from a small explicit value family; never call the production matcher. */
inline bool extended_case_lowering(uint8_t form, uint8_t values,
                                   arena &workspace) {
  const char *modes[] = {"build", "bd", "d", "badx", "", "*", "a b", "-eq"};
  std::string mode = modes[values % 8];
  bool finite = (form & 8u) != 0, unquoted = (form & 16u) != 0 && !finite;
  bool implicit = (form & 32u) != 0, repeat = (form & 64u) != 0;
  bool first = (form & 128u) != 0;
  std::string selector = finite     ? "\"p/${MODE:+enabled}\""
                         : unquoted ? "$MODE"
                                    : "\"$MODE\"";
  std::string pattern, family;
  if (finite) {
    pattern = (form & 1u) ? "p/|p/enabled" : "p/*";
    family = "yes";
  } else {
    switch (form & 7u) {
    case 0:
      pattern = "b*";
      family = !mode.empty() && mode.front() == 'b' ? "yes" : "no";
      break;
    case 1:
      pattern = "*d";
      family = !mode.empty() && mode.back() == 'd' ? "yes" : "no";
      break;
    case 2:
      pattern = "b*d";
      family = mode.size() >= 2 && mode.front() == 'b' && mode.back() == 'd'
                   ? "yes"
                   : "no";
      break;
    case 3:
      pattern = "b**d";
      family = mode.size() >= 2 && mode.front() == 'b' && mode.back() == 'd'
                   ? "yes"
                   : "no";
      break;
    case 4:
      pattern = "''|'a b'";
      family = mode.empty() || mode == "a b" ? "yes" : "no";
      break;
    case 5:
      pattern = "'*'";
      family = mode == "*" ? "yes" : "no";
      break;
    case 6:
      pattern = "build|*";
      family = "yes";
      break;
    default:
      pattern = "**";
      family = "yes";
      break;
    }
  }
  // In the finite family a leading catch-all makes both results choose it.
  if (first)
    family = "first";
  std::string source = std::string("for file in a") + (repeat ? " b c" : " b") +
                       "; do case " + selector + " in " +
                       (first ? "*) cat \"first/$file\" ;; " : "") + pattern +
                       ") cat \"yes/$file\" ;; " + "*) cat \"no/$file\"" +
                       (implicit ? "; esac" : " ;; esac") + "; done";
  shell_dep_entry_scalar_t fact = {"MODE",
                                   mode.data(),
                                   4,
                                   static_cast<uint32_t>(mode.size()),
                                   SHELL_DEP_SCALAR_EXACT,
                                   0,
                                   {}};
  shell_dep_limits_t limits;
  if (!workspace.limits(source.size(), limits))
    return false;
  shell_dep_graph_t graph;
  shell_analysis_ir_t ir;
  auto status = shell_dep_graph_parse_abstract_entry_ir(
      source.data(), source.size(), "/workspace", &limits,
      finite ? nullptr : &fact, finite ? 0 : 1, &graph, &ir);
  if (status != SHELL_DEP_OK ||
      graph.status != (SHELL_DEP_STATUS_SAIR_CASE |
                       (finite ? SHELL_DEP_STATUS_SAIR_ABSTRACT_VALUE : 0)) ||
      !shellsplit_test_depgraph_invariants(source.data(), source.size(), status,
                                           &graph, &limits) ||
      ir.has_abstract_arguments)
    return fail("extended case admission", source);
  std::vector<std::vector<std::string>> argv;
  std::vector<std::string> paths;
  size_t iterations = repeat ? 3 : 2;
  for (size_t j = 0; j < iterations; ++j) {
    std::string path = family + "/" + char('a' + j);
    argv.push_back({"cat", path});
    paths.push_back("/workspace/" + path);
  }
  projection lowered;
  std::vector<std::string> observed;
  if (!project(graph, &ir, lowered) || lowered.argv != argv ||
      !predicate_paths(graph, observed) || observed != paths)
    return fail("extended case dependency projection", source);
  size_t cases = 0, reads = 0;
  for (size_t i = 0; i < ir.operation_count; ++i) {
    const auto &op = ir.operations[i];
    if (op.kind == SHELL_SAIR_SCALAR_READ &&
        std::string(op.value, op.value_len) == "MODE")
      ++reads;
    if (op.kind != SHELL_SAIR_CASE_SELECTION)
      continue;
    ++cases;
    if (!i || ir.operations[i - 1].kind != SHELL_SAIR_VALUE_COMPOSITION)
      return fail("extended case selector missing", source);
    const auto &value = ir.operations[i - 1];
    if (finite ? (value.value || value.value_len ||
                  value.value_kind != SHELL_SAIR_VALUE_NONEMPTY)
               : (value.value_kind != SHELL_SAIR_VALUE_EXACT ||
                  std::string(value.value, value.value_len) != mode))
      return fail("extended case selector precision", source);
  }
  if (cases != iterations || reads != iterations)
    return fail("extended case observation census", source);
  sequences signature;
  return (from_ir(source.data(), source.size(), ir, nullptr, signature) ==
              SHELL_PROCESS_OK &&
          signature.matches_argv(argv)) ||
         fail("extended case anomaly projection", source);
}

/* Whole-string case patterns use the independent recursive matcher above.
 * Include empty subjects (not the same as a successful zero-byte trim),
 * first-match ordering, and finite unknown selectors. */
inline bool general_case_lowering(uint8_t form, uint8_t values,
                                  arena &workspace) {
  const char *modes[] = {"",     "a",       "b",  "c",  "abc", "axbxxc",
                         "a.c",  "bb",      "ab", "*",  "a b", "ba",
                         "zbcx", "enabled", "bc", "-eq"};
  const char *patterns[] = {"a*b*c",      "?",    "[ab]",  "[!ab]",
                            "[ab]*[bc]?", "a?*c", "*a*b*", "?*?"};
  bool finite = (form & 8u) != 0, unquoted = (form & 16u) != 0;
  bool implicit = (form & 32u) != 0, early = (form & 64u) != 0;
  bool repeat = (form & 128u) != 0;
  std::string mode = modes[values % 16];
  std::string pattern = patterns[form & 7u];
  std::string selector = finite ? "${MODE:+enabled}" : "$MODE";
  if (!unquoted)
    selector = "\"" + selector + "\"";
  // In the finite case both possible results belong to the same arm.
  // A broad extended pattern is still evaluated for each finite value.
  std::string alternatives = finite ? "''|enabled|" + pattern : pattern;
  std::string family = early                                     ? "first"
                       : finite || trim_candidate(mode, pattern) ? "yes"
                                                                 : "no";
  std::string source =
      std::string("for file in a") + (repeat ? " b c" : " b") + "; do case " +
      selector + " in " + (early ? "*) cat \"first/$file\" ;; " : "") +
      alternatives + ") cat \"yes/$file\" ;; *) cat \"no/$file\"" +
      (implicit ? "; esac" : " ;; esac") + "; done";
  shell_dep_entry_scalar_t fact = {"MODE",
                                   mode.data(),
                                   4,
                                   static_cast<uint32_t>(mode.size()),
                                   SHELL_DEP_SCALAR_EXACT,
                                   0,
                                   {}};
  shell_dep_limits_t limits;
  if (!workspace.limits(source.size(), limits))
    return false;
  shell_dep_graph_t graph;
  shell_analysis_ir_t ir;
  auto status = shell_dep_graph_parse_abstract_entry_ir(
      source.data(), source.size(), "/workspace", &limits,
      finite ? nullptr : &fact, finite ? 0 : 1, &graph, &ir);
  if (status != SHELL_DEP_OK ||
      graph.status != (SHELL_DEP_STATUS_SAIR_CASE |
                       (finite ? SHELL_DEP_STATUS_SAIR_ABSTRACT_VALUE : 0)) ||
      !shellsplit_test_depgraph_invariants(source.data(), source.size(), status,
                                           &graph, &limits) ||
      ir.has_abstract_arguments)
    return fail("general case admission", source);
  std::vector<std::vector<std::string>> argv;
  std::vector<std::string> paths, observed;
  for (size_t j = 0; j < (repeat ? 3u : 2u); ++j) {
    std::string path = family + "/" + char('a' + j);
    argv.push_back({"cat", path});
    paths.push_back("/workspace/" + path);
  }
  projection lowered;
  if (!project(graph, &ir, lowered) || lowered.argv != argv ||
      !predicate_paths(graph, observed) || observed != paths)
    return fail("general case dependency projection", source);
  sequences signature;
  return (from_ir(source.data(), source.size(), ir, nullptr, signature) ==
              SHELL_PROCESS_OK &&
          signature.matches_argv(argv)) ||
         fail("general case anomaly projection", source);
}

/* Abstract wildcard inclusion and disjointness. The witness checks use the
 * independent recursive matcher; the production abstract proof is not used
 * to enumerate expected branches. All witnesses here are ASCII; the fixed
 * executor locale and non-ASCII cases are exercised by the Bash oracle. */
inline bool abstract_wildcard_lowering(uint8_t form, uint8_t values,
                                       arena &workspace) {
  struct example {
    const char *selector, *pattern, *prefix, *suffix;
    bool matches, nonempty, length, second, default_value;
  };
  static const example examples[] = {
      {"production/$MODE", "production/*", "production/", "", true, false,
       false, false, false},
      {"$MODE.c", "*.c", "", ".c", true, false, false, false, false},
      {"src/$MODE.c", "src/*.c", "src/", ".c", true, false, false, false,
       false},
      {"src/$MODE", "build/*", "src/", "", false, false, false, false, false},
      {"$MODE.c", "*.o", "", ".c", false, false, false, false, false},
      {"src/$MODE", "[st]r?/*", "src/", "", true, false, false, false, false},
      {"p/$MODE/s", "???", "p/", "/s", false, false, false, false, false},
      {"$MODE", "?*", "", "", true, true, false, false, false},
      {"$MODE", "''|?*", "", "", true, false, false, false, false},
      {"${#MODE}", "[0123456789]*", "", "", true, false, true, false, false},
      {"ab/$MODE/xy", "a*/*/x?", "ab/", "/xy", true, false, false, false,
       false},
      {"p/$MODE/$REGION/s", "p/*/s", "p/", "/s", true, false, false, true,
       false},
      {"p/${MODE:-fallback}", "p/?*", "p/", "", true, false, false, false,
       true},
      {"${#MODE}", "[!0123456789]*", "", "", false, false, true, false, false},
      {"ab/$MODE", "[!ab]*", "ab/", "", false, false, false, false, false},
      {"p/$MODE/s", "p/?*/s", "p/", "/s", true, true, false, false, false},
  };
  const auto &ex = examples[form & 15u];
  bool unquoted = (form & 16u) && !ex.second, repeat = (form & 32u) != 0;
  bool implicit = (form & 64u) != 0;
  // Only a guaranteed nonempty prefix can rule out this earlier arm.
  bool skip_earlier = (form & 128u) && *ex.prefix;
  std::string selector = ex.selector;
  if (!unquoted)
    selector = "\"" + selector + "\"";
  const std::string family = ex.matches ? "yes" : "no";
  std::string source =
      std::string("for file in a") + (repeat ? " b c" : " b") + "; do case " +
      selector + " in " + (skip_earlier ? "Z*) cat p/unreachable ;; " : "") +
      ex.pattern + ") cat \"yes/$file\" ;; *) cat \"no/$file\"" +
      (implicit ? "; esac" : " ;; esac") + "; done";
  shell_dep_entry_scalar_t facts[] = {
      {"MODE",
       nullptr,
       4,
       0,
       ex.nonempty ? SHELL_DEP_SCALAR_NONEMPTY : SHELL_DEP_SCALAR_PRESENT,
       0,
       {}},
      {"REGION", nullptr, 6, 0, SHELL_DEP_SCALAR_PRESENT, 0, {}}};
  size_t count = ex.default_value ? 0 : ex.second ? 2 : 1;
  shell_dep_limits_t limits;
  if (!workspace.limits(source.size(), limits))
    return false;
  shell_dep_graph_t graph;
  shell_analysis_ir_t ir;
  std::vector<std::vector<std::string>> argv;
  std::vector<std::string> paths;
  for (size_t j = 0; j < (repeat ? 3u : 2u); ++j) {
    std::string path = family + "/" + char('a' + j);
    argv.push_back({"cat", path});
    paths.push_back("/workspace/" + path);
  }
  auto check = [&](const shell_dep_entry_scalar_t *entry, size_t n,
                   bool abstract) {
    auto status = shell_dep_graph_parse_abstract_entry_ir(
        source.data(), source.size(), "/workspace", &limits, entry, n, &graph,
        &ir);
    if (status != SHELL_DEP_OK ||
        graph.status !=
            (SHELL_DEP_STATUS_SAIR_CASE |
             (abstract ? SHELL_DEP_STATUS_SAIR_ABSTRACT_VALUE : 0)) ||
        !shellsplit_test_depgraph_invariants(source.data(), source.size(),
                                             status, &graph, &limits) ||
        ir.has_abstract_arguments)
      return false;
    projection lowered;
    std::vector<std::string> observed;
    if (!project(graph, &ir, lowered) || lowered.argv != argv ||
        !predicate_paths(graph, observed) || observed != paths)
      return false;
    sequences signature;
    return from_ir(source.data(), source.size(), ir, nullptr, signature) ==
               SHELL_PROCESS_OK &&
           signature.matches_argv(argv);
  };
  if (!check(count ? facts : nullptr, count, true))
    return fail("abstract wildcard proof", source);
  static const char *const witnesses[] = {
      "",  "a",   "ab",  "a b",     "*", "?",  "[ab]", "a/b",
      "0", "-eq", "xyz", "enabled", "c", "p/", "aa",   "\t"};
  const char *value = witnesses[values % 16];
  if (ex.nonempty && !*value)
    value = "a";
  const char *other = witnesses[(values >> 4) % 16];
  bool absent = ex.default_value && (values & 128u);
  std::string middle = ex.length ? std::to_string(strlen(value))
                       : ex.default_value && (absent || !*value) ? "fallback"
                                                                 : value;
  if (ex.second)
    middle += std::string("/") + other;
  std::string subject = std::string(ex.prefix) + middle + ex.suffix;
  bool matches =
      !strcmp(ex.pattern, "''|?*") || trim_candidate(subject, ex.pattern);
  if (matches != ex.matches)
    return fail("wildcard concrete witness contradicted proof", source);
  facts[0] = {"MODE",
              absent ? nullptr : value,
              4,
              absent ? 0u : static_cast<uint32_t>(strlen(value)),
              SHELL_DEP_SCALAR_EXACT,
              0,
              {}};
  facts[1] = {"REGION",
              other,
              6,
              static_cast<uint32_t>(strlen(other)),
              SHELL_DEP_SCALAR_EXACT,
              0,
              {}};
  return check(facts, ex.second ? 2 : 1, false) ||
         fail("wildcard concrete refinement", source);
}

} // namespace sair_test
#endif
