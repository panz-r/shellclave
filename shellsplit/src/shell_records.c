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

shell_record_status_t shell_record_open(shell_record_table_t *table,
                                        unsigned fd,
                                        shell_record_bytes_t input) {
  if (fd >= SHELL_RECORD_DESCRIPTORS)
    return SHELL_RECORD_UNKNOWN;
  if (table->count == SHELL_RECORD_OPENS ||
      input.length > SHELL_RECORD_INPUT_LIMIT)
    return SHELL_RECORD_LIMITED;
  table->opens[table->count] = (shell_record_open_t){.input = input};
  table->fd[fd] = ++table->count;
  return SHELL_RECORD_OK;
}
shell_record_status_t shell_record_duplicate(shell_record_table_t *table,
                                             unsigned dst, unsigned src,
                                             bool move) {
  if (dst >= SHELL_RECORD_DESCRIPTORS || src >= SHELL_RECORD_DESCRIPTORS ||
      !table->fd[src] || (move && dst == src))
    return SHELL_RECORD_UNKNOWN;
  table->fd[dst] = table->fd[src];
  if (move)
    table->fd[src] = 0;
  return SHELL_RECORD_OK;
}
shell_record_status_t shell_record_close(shell_record_table_t *table,
                                         unsigned fd) {
  if (fd >= SHELL_RECORD_DESCRIPTORS)
    return SHELL_RECORD_UNKNOWN;
  table->fd[fd] = 0;
  return SHELL_RECORD_OK;
}
