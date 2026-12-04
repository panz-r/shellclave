#include "source_word_probe.h"

#include "../src/shell_source_internal.h"

bool fuzz_source_word_has_glob(const char *input, size_t length) {
  return shell_source_word_has_glob(input, length);
}

bool fuzz_source_word_parameter_name(const char *input, size_t length,
                                     const char **name, size_t *name_length) {
  return shell_source_word_parameter_name(input, length, name, name_length);
}

bool fuzz_source_substitution_boundary(const char *input, size_t length,
                                       size_t open, size_t *after) {
  shell_source_operation_begin(input, length);
  bool found =
      shell_source_find_balanced_parentheses(input, length, open, after);
  shell_source_operation_end();
  return found;
}

size_t fuzz_source_pipeline_prefix_end(const char *input, size_t length,
                                       size_t start) {
  shell_source_pipeline_prefix_t prefix =
      shell_source_parse_pipeline_prefix(input, start, length);
  return prefix.valid && prefix.has_modifier && prefix.prefix_start == start
             ? prefix.stage_start
             : start;
}

size_t fuzz_source_compound_redirect_end(const char *input, size_t length,
                                         size_t compound_end) {
  return shell_source_parse_compound_tail(input, length, compound_end)
      .redirect_end;
}

bool fuzz_source_compound_operator_at(const char *input, size_t length,
                                      size_t compound_end, size_t position) {
  shell_source_compound_tail_t tail =
      shell_source_parse_compound_tail(input, length, compound_end);
  if (tail.has_pipeline)
    return position >= tail.redirect_end && position < tail.next_stage &&
           position < length && input[position] == '|';
  size_t separator =
      shell_source_skip_inline_continuations(input, length, tail.redirect_end);
  return position == separator && position < length &&
         (input[position] == '\n' || input[position] == ';' ||
          input[position] == '&' || input[position] == '|');
}
