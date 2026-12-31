#include "shell_records.h"
#include "shell_depgraph_internal.h"
#include <string.h>

shell_record_status_t shell_record_domain(shell_record_bytes_t input,
                                          unsigned char delimiter,
                                          shell_record_domain_t *out) {
  if (input.length > SHELL_RECORD_INPUT_LIMIT)
    return SHELL_RECORD_LIMITED;
  shell_record_domain_t d = {.input = input, .delimiter = delimiter};
  size_t at = 0;
  while (at < input.length) {
    if (d.count == SHELL_RECORD_LIMIT)
      return SHELL_RECORD_LIMITED;
    const char *hit = memchr(input.data + at, delimiter, input.length - at);
    at = hit ? (size_t)(hit - input.data) + 1u : input.length;
    d.end[d.count++] = at;
    d.partial = !hit;
  }
  *out = d;
  return SHELL_RECORD_OK;
}
