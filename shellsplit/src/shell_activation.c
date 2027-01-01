#include "shell_activation_internal.h"
#include "shell_ascii.h"
#include "shell_netstring.h"
#include <string.h>

shell_dep_error_t shell_act_slice(shell_act_args_t args, int offset,
                                  bool limited, unsigned length,
                                  shell_act_args_t *out) {
  if (args.count > SHELL_ACT_ARGS)
    return SHELL_DEP_ETRUNC;
  if (!offset)
    return SHELL_DEP_EUNMODELED;
  int64_t first =
      offset > 0 ? (int64_t)offset - 1 : (int64_t)args.count + offset;
  if (first == -1)
    return SHELL_DEP_EUNMODELED; /* negative offset selected $0 */
  if (first < 0 || (uint64_t)first >= args.count || (limited && !length)) {
    *out = (shell_act_args_t){0};
    return SHELL_DEP_OK;
  }
  unsigned n = args.count - (unsigned)first;
  *out = (shell_act_args_t){args.fields + first,
                            limited && length < n ? length : n};
  return SHELL_DEP_OK;
}
