#ifndef SHELL_UMASK_INTERNAL_H
#define SHELL_UMASK_INTERNAL_H

#include "shell_depgraph.h"

/* In a copy transfer a three-bit selector describes each output bit.
 * Copies always refer to the same permission in the initial mask.
 * Preserve means the same bit, even if an earlier clause touched it. */
enum {
  SHELL_UMASK_KEEP = 0,
  SHELL_UMASK_FROM_OTHER,
  SHELL_UMASK_FROM_GROUP,
  SHELL_UMASK_FROM_USER,
  SHELL_UMASK_FORCE_SET,
  SHELL_UMASK_FORCE_CLEAR,
  /* These selectors read the initial execute permission disjunction. */
  SHELL_UMASK_CLEAR_IF_EXEC,
  SHELL_UMASK_SET_IF_EXEC,
  SHELL_UMASK_EXEC_BITS = 0111,
  SHELL_UMASK_SELECTOR_MASK = 7,
  SHELL_UMASK_SELECTOR_BITS = 3,
  SHELL_UMASK_PERMISSION_BITS = 3,
  SHELL_UMASK_BIT_COUNT = 9,
};

/* One expanded, NUL-free operand, after option processing. A bad
 * numeric operand sets invalid; unsupported transfer remains unknown. */
uint32_t shell_umask_operand(const char *text, size_t length, bool *invalid)
    SHELL_NONNULL(1, 3);
uint32_t shell_umask_transfer_bits(uint32_t effect, uint32_t before);
#endif
