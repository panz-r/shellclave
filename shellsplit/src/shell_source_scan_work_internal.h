#ifndef SHELL_SOURCE_SCAN_WORK_INTERNAL_H
#define SHELL_SOURCE_SCAN_WORK_INTERNAL_H

#include "shell_source_runtime_internal.h"

#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
#include "test_source_scans.h"
#define SHELL_SOURCE_PREFIX_SCAN(length)                                       \
  do {                                                                         \
    size_t units = (length);                                                   \
    shell_source_work_charge(units);                                           \
    shellsplit_test_source_scan_charge(units);                                 \
  } while (0)
#define SHELL_SOURCE_DELIMITER_SCAN(input, position)                           \
  do {                                                                         \
    shell_source_work_charge(1);                                               \
    shellsplit_test_delimiter_charge((input) + (position), 1);                 \
  } while (0)
#define SHELL_SOURCE_LINE_SCAN(length)                                         \
  do {                                                                         \
    size_t units = (length);                                                   \
    shell_source_work_charge(units);                                           \
    shellsplit_test_line_scan_charge(units);                                   \
  } while (0)
#else
#define SHELL_SOURCE_PREFIX_SCAN(length)                                       \
  ((void)shell_source_work_charge(length))
#define SHELL_SOURCE_DELIMITER_SCAN(input, position)                           \
  ((void)shell_source_work_charge(1))
#define SHELL_SOURCE_LINE_SCAN(length) ((void)shell_source_work_charge(length))
#endif

/* Count actual word-scanner transitions, including failed delimiter probes. */
#define SHELL_SOURCE_WORD_SCAN(length) SHELL_SOURCE_PREFIX_SCAN(length)

/* For a scanner that must stop immediately when this charge is refused. */
static inline bool shell_source_word_scan_ok(size_t units) {
  bool ok = shell_source_work_charge(units);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shellsplit_test_source_scan_charge(units);
#endif
  return ok;
}

#endif
