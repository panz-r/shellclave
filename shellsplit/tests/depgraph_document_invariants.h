#ifndef SHELLSPLIT_TEST_DEPGRAPH_DOCUMENT_INVARIANTS_H
#define SHELLSPLIT_TEST_DEPGRAPH_DOCUMENT_INVARIANTS_H

#include "shell_depgraph.h"

#include <algorithm>
#include <cstring>
#include <vector>

/* Exercise public accessors on real, validated graph documents, without
 * constructing invalid borrowed spans or assuming dynamic paths resolve. */
namespace shellsplit_document_test {
constexpr char guard = '\x5a';

inline bool untouched(const std::vector<char> &bytes) {
  return std::all_of(bytes.begin(), bytes.end(),
                     [](char c) { return c == guard; });
}

inline bool identity_zero(const shell_dep_file_identity_t &id) {
  return id.length == 0 && !id.absolute && !id.requires_directory &&
         !id.has_parent_component;
}

inline bool file_identity(const shell_dep_graph_t &graph,
                          const shell_dep_doc_t &doc) {
  // Quote removal cannot grow a pathname beyond its physical source spelling.
  // Also allow for decoded resolver payloads and the entire retained CWD pool.
  const size_t capacity =
      static_cast<size_t>(doc.path_len) + doc.value_len + graph.cwd_buf.len + 2;
  std::vector<char> large(capacity + 1, guard);
  shell_dep_file_identity_t id = {1, true, true, true};
  bool known = shell_dep_doc_file_identity_write(&graph, &doc, large.data(),
                                                 capacity, &id);
  if (large.back() != guard)
    return false;
  if (!known)
    return identity_zero(id) && untouched(large);
  if (!id.length || id.length >= capacity || large[id.length] != '\0' ||
      memchr(large.data(), '\0', id.length) != nullptr)
    return false;

  // The compact writer must agree with the generous-capacity writer, even
  // when the unnormalized spelling would not fit in the exact-sized buffer.
  std::vector<char> exact(id.length + 2, guard);
  shell_dep_file_identity_t compact = {};
  if (!shell_dep_doc_file_identity_write(&graph, &doc, exact.data(),
                                         id.length + 1, &compact) ||
      compact.length != id.length || compact.absolute != id.absolute ||
      compact.requires_directory != id.requires_directory ||
      compact.has_parent_component != id.has_parent_component ||
      memcmp(exact.data(), large.data(), id.length + 1) != 0 ||
      exact.back() != guard)
    return false;

  std::fill(exact.begin(), exact.end(), guard);
  compact = {1, true, true, true};
  if (shell_dep_doc_file_identity_write(&graph, &doc, exact.data(), id.length,
                                        &compact) ||
      !identity_zero(compact) || !untouched(exact))
    return false;
  compact = {1, true, true, true};
  return !shell_dep_doc_file_identity_write(&graph, &doc, exact.data(), 0,
                                            &compact) &&
         identity_zero(compact) && untouched(exact);
}

inline bool content(const shell_dep_doc_t &doc) {
  // Independent line-oriented reference: only leading TAB bytes are removed,
  // and LF alone starts another line. Preserve CR, NUL and all other bytes.
  std::vector<char> expected;
  for (size_t begin = 0; begin < doc.value_len;) {
    size_t end = begin;
    while (end < doc.value_len && doc.value[end] != '\n')
      ++end;
    if (end < doc.value_len)
      ++end;
    size_t start = begin;
    if (doc.flags & SHELL_DEP_DOC_FLAG_HEREDOC_STRIP_TABS)
      while (start < end && doc.value[start] == '\t')
        ++start;
    expected.insert(expected.end(), doc.value + start, doc.value + end);
    begin = end;
  }
  size_t measured = SIZE_MAX;
  if (!shell_dep_doc_content_length(&doc, &measured) ||
      measured != expected.size())
    return false;
  std::vector<char> output(measured + 1, guard);
  size_t written = SIZE_MAX;
  if (!shell_dep_doc_write_content(&doc, output.data(), measured, &written) ||
      written != measured || output.back() != guard ||
      !std::equal(expected.begin(), expected.end(), output.begin()))
    return false;
  written = SIZE_MAX;
  if (shell_dep_doc_write_content(&doc, nullptr, measured, &written) !=
          (measured == 0) ||
      written != 0)
    return false;
  if (measured == 0)
    return true;
  std::fill(output.begin(), output.end(), guard);
  written = SIZE_MAX;
  return !shell_dep_doc_write_content(&doc, output.data(), measured - 1,
                                      &written) &&
         written == 0 && untouched(output);
}

inline bool env_name(const shell_dep_doc_t &doc) {
  size_t length = SIZE_MAX;
  if (!shell_dep_doc_env_name_length(&doc, &length) || length == 0 ||
      length > doc.name_len)
    return false;
  std::vector<char> name(length + 1, guard);
  size_t written = SIZE_MAX;
  if (!shell_dep_doc_write_env_name(&doc, name.data(), length, &written) ||
      written != length || name.back() != guard ||
      !shell_dep_doc_env_name_equals(&doc, name.data(), length) ||
      shell_dep_doc_env_name_equals(&doc, name.data(), length - 1) ||
      shell_dep_doc_env_name_equals(&doc, name.data(), length + 1))
    return false;
  if (!doc.value &&
      (length != doc.name_len || memcmp(name.data(), doc.name, length) != 0))
    return false;
  for (size_t i = 0; i < length; ++i) {
    char c = name[i];
    if (!(c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
          (i && c >= '0' && c <= '9')))
      return false;
  }
  name[0] = name[0] == 'A' ? 'B' : 'A';
  if (shell_dep_doc_env_name_equals(&doc, name.data(), length))
    return false;
  std::fill(name.begin(), name.end(), guard);
  written = SIZE_MAX;
  return !shell_dep_doc_write_env_name(&doc, name.data(), length - 1,
                                       &written) &&
         written == 0 && untouched(name);
}

inline bool graph_documents(const shell_dep_graph_t &graph) {
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    const auto &node = graph.nodes[i];
    if (node.type != SHELL_NODE_DOC)
      continue;
    const auto &doc = node.doc;
    switch (doc.kind) {
    case SHELL_DOC_FILE:
      if (!file_identity(graph, doc))
        return false;
      break;
    case SHELL_DOC_HEREDOC:
    case SHELL_DOC_HERESTRING:
      if (!content(doc))
        return false;
      break;
    case SHELL_DOC_ENVVAR:
      if (!env_name(doc))
        return false;
      break;
    default:
      break;
    }
  }
  return true;
}
} // namespace shellsplit_document_test

#endif
