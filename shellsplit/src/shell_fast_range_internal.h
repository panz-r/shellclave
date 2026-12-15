#ifndef SHELL_FAST_RANGE_INTERNAL_H
#define SHELL_FAST_RANGE_INTERNAL_H

#include "shell_source_internal.h"

/* Trim only lexical separator whitespace from a fast-parser range. An
 * unquoted backslash makes horizontal whitespace part of the preceding word,
 * while a backslash plus a physical line ending disappears before token
 * recognition and may be removed with the surrounding separator trivia.
 * Each call walks only the discarded suffix (and at most one retained
 * backslash run), so the parser remains linear across disjoint ranges.
 * A refused scan preserves the original boundary; the enclosing operation
 * discards the result rather than treating partial trivia as a proven span. */
static inline SHELL_NONNULL(1) uint32_t
    shell_fast_range_trim_end(const char *cmd, uint32_t start, uint32_t end) {
  const uint32_t original_end = end;
  while (end > start && shell_source_space((unsigned char)cmd[end - 1])) {
    SHELL_SOURCE_PREFIX_SCAN(1);
    if (shell_source_work_exhausted())
      return original_end;
    unsigned char byte = (unsigned char)cmd[end - 1];
    if (byte == '\n') {
      size_t continued =
          shell_source_skip_inline_continuations_backward(cmd, end);
      if (shell_source_work_exhausted())
        return original_end;
      if (continued < end && continued >= start) {
        end = (uint32_t)continued;
        continue;
      }
    }

    uint32_t slash = end - 1;
    while (slash > start && cmd[slash - 1] == '\\') {
      SHELL_SOURCE_PREFIX_SCAN(1);
      if (shell_source_work_exhausted())
        return original_end;
      slash--;
    }
    if (((end - 1 - slash) & 1u) != 0)
      break;
    end--;
  }
  return end;
}

static inline SHELL_NONNULL(1) uint32_t
    shell_fast_range_trim_start(const char *cmd, uint32_t start, uint32_t end) {
  const uint32_t original_start = start;
  while (start < end && shell_source_space((unsigned char)cmd[start])) {
    SHELL_SOURCE_PREFIX_SCAN(1);
    if (shell_source_work_exhausted())
      return original_start;
    start++;
  }
  return start;
}

#endif
