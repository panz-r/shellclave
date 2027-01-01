#include "shell_activation_internal.h"
#include "shell_record_array_internal.h"
#include <string.h>

shell_dep_error_t shell_act_feed(const char *bank, size_t size,
                                 const shell_act_feed_t *feeds, unsigned count,
                                 const shell_act_fd_t *handle,
                                 unsigned *index) {
  if (count > SHELL_ACT_FILES || size > SHELL_RECORD_INPUT_LIMIT)
    return SHELL_DEP_ETRUNC;
  if (!handle->readable || !handle->origin ||
      (handle->mode != SHELL_ACT_INHERITED && handle->mode != SHELL_ACT_INPUT))
    return SHELL_DEP_EUNMODELED;
  shell_source_span_t path = handle->path;
  if (path.start > size || path.length > size - path.start)
    return SHELL_DEP_EUNMODELED;
  shell_source_span_t base = handle->cwd;
  if (base.start > size || base.length > size - base.start)
    return SHELL_DEP_EUNMODELED;
  bool relative = base.length && path.length && bank[path.start] != '/';
  unsigned prefix = relative ? base.length + (base.length != 1u) : 0;
  unsigned found = count;
  for (unsigned i = 0; i < count; i++) {
    const shell_act_feed_t *f = feeds + i;
    if (f->bytes.start > size || f->bytes.length > size - f->bytes.start ||
        f->path.start > size || f->path.length > size - f->path.start)
      return SHELL_DEP_EUNMODELED;
    if (f->path.length
            ? (handle->mode != SHELL_ACT_INPUT ||
               prefix + path.length != f->path.length ||
               (relative &&
                (memcmp(bank + base.start, bank + f->path.start, base.length) ||
                 (base.length != 1 &&
                  bank[f->path.start + base.length] != '/'))) ||
               memcmp(bank + path.start, bank + f->path.start + prefix,
                      path.length))
            : (handle->mode != SHELL_ACT_INHERITED ||
               f->fd != handle->origin - 1u))
      continue;
    if (found != count)
      return SHELL_DEP_EUNMODELED;
    found = i;
  }
  if (found == count)
    return SHELL_DEP_EUNMODELED;
  *index = found;
  return SHELL_DEP_OK;
}

shell_dep_error_t shell_act_scan(const char *bank, size_t size,
                                 shell_source_span_t input, unsigned offset,
                                 const shell_record_reader_t *reader,
                                 shell_act_record_t *out) {
  if (size > SHELL_RECORD_INPUT_LIMIT || reader->target_count > SHELL_ACT_ARGS)
    return SHELL_DEP_ETRUNC;
  if (input.start > size || input.length > size - input.start ||
      offset > input.length)
    return SHELL_DEP_EUNMODELED;
  const char *base = bank + input.start;
  shell_record_table_t table = {
      .count = 1,
      .fd = {1},
      .opens = {{.input = {base, input.length}, .offset = offset}}};
  shell_record_read_t decoded;
  shell_record_status_t status =
      shell_record_assign(&table, 0, reader, &decoded);
  if (status != SHELL_RECORD_OK)
    return status == SHELL_RECORD_LIMITED ? SHELL_DEP_ETRUNC
                                          : SHELL_DEP_EUNMODELED;
  shell_act_record_t row = {.start = offset,
                            .next = (unsigned)decoded.end,
                            .count = decoded.assigned.count,
                            .status = decoded.status};
  size_t taken = decoded.end - offset;
  if (taken && !reader->exact &&
      base[decoded.end - 1u] == (char)reader->delimiter)
    --taken;
  if (!reader->raw && memchr(base + offset, '\\', taken))
    return SHELL_DEP_EUNMODELED;
  if (memchr(base + offset, 0, taken))
    return SHELL_DEP_EUNMODELED;
  for (unsigned j = 0; j < row.count; ++j) {
    shell_dep_read_literal_field_t field = decoded.assigned.fields[j];
    if (field.offset > taken || field.length > taken - field.offset ||
        memcmp(base + offset + field.offset,
               decoded.assigned.bytes + field.offset, field.length))
      return SHELL_DEP_EUNMODELED;
    row.fields[j] = (shell_source_span_t){input.start + offset + field.offset,
                                          field.length};
  }
  *out = row;
  return SHELL_DEP_OK;
}
shell_dep_error_t shell_act_scan_array(const char *bank, size_t size,
                                       shell_source_span_t input,
                                       unsigned offset,
                                       const shell_record_reader_t *reader,
                                       shell_act_record_t *out) {
  if (!reader->raw || reader->exact ||
      reader->ifs.length > SHELL_RECORD_INPUT_LIMIT)
    return SHELL_DEP_EUNMODELED;
  shell_record_reader_t raw = *reader;
  raw.target_count = 0;
  raw.ifs = (shell_record_bytes_t){0};
  shell_act_record_t row;
  shell_dep_error_t st = shell_act_scan(bank, size, input, offset, &raw, &row);
  if (st)
    return st;
  shell_source_span_t full = row.fields[0];
  st = shell_dep_array_fields(bank + full.start, full.length,
                              reader->ifs.length ? reader->ifs.data : "",
                              reader->ifs.length, reader->character_mode,
                              SHELL_ACT_ARGS, row.fields, &row.count);
  if (st)
    return st;
  for (unsigned j = 0; j < row.count; ++j)
    row.fields[j].start += full.start;
  *out = row;
  return SHELL_DEP_OK;
}
