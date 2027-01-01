#include "shell_activation_internal.h"
#include "shell_builtin_internal.h"
#include "shell_scalar_pattern_internal.h"
#include <string.h>
shell_dep_error_t act_directory_check(const char *s, size_t size,
                                      const shell_act_directory_t *dir) {
  if (size > 65536u || dir->count > 1024u)
    return SHELL_DEP_ETRUNC;
  for (unsigned j = 0; j < dir->count; ++j) {
    shell_source_span_t n = dir->names[j];
    if (!n.length || n.start > size || n.length > size - n.start)
      return SHELL_DEP_EUNMODELED;
    const char *name = s + n.start;
    if (memchr(name, 0, n.length) || memchr(name, '/', n.length) ||
        (n.length == 1 && *name == '.') ||
        (n.length == 2 && !memcmp(name, "..", 2)))
      return SHELL_DEP_EUNMODELED;
    if (j) {
      shell_source_span_t prev = dir->names[j - 1];
      int cmp = memcmp(s + prev.start, name,
                       n.length < prev.length ? n.length : prev.length);
      if (cmp > 0 || (!cmp && prev.length >= n.length))
        return SHELL_DEP_EUNMODELED;
    }
  }
  return SHELL_DEP_OK;
}
/* Path transfers. */
