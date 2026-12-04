#include "shell_netstring.h"
#include "alloc.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static size_t decimal_digits(size_t value) {
  size_t digits = 1;
  while (value >= 10) {
    value /= 10;
    digits++;
  }
  return digits;
}

void shell_netstring_buffer_free(shell_netstring_buffer_t *buffer) {
  if (!buffer)
    return;
  free(buffer->data);
  buffer->data = NULL;
  buffer->length = 0;
}

shell_netstring_status_t shell_netstring_iter_init(shell_netstring_iter_t *iter,
                                                   const void *data,
                                                   size_t length) {
  if ((!data) && (length != 0))
    return SHELL_NETSTRING_EINPUT;
  iter->data = data;
  iter->length = length;
  iter->offset = 0;
  return SHELL_NETSTRING_OK;
}

shell_netstring_status_t
shell_netstring_iter_next(shell_netstring_iter_t *iter,
                          shell_netstring_view_t *view) {
  view->record = NULL;
  view->record_length = 0;
  view->payload = NULL;
  view->payload_length = 0;
  if (iter->offset == iter->length)
    return SHELL_NETSTRING_DONE;

  size_t start = iter->offset;
  size_t offset = start;
  if (iter->data[offset] < '0' || iter->data[offset] > '9')
    return SHELL_NETSTRING_EFORMAT;
  if (iter->data[offset] == '0' && offset + 1 < iter->length &&
      iter->data[offset + 1] >= '0' && iter->data[offset + 1] <= '9')
    return SHELL_NETSTRING_EFORMAT;

  size_t payload_length = 0;
  do {
    unsigned digit = (unsigned)(iter->data[offset] - '0');
    if (payload_length > (SIZE_MAX - digit) / 10)
      return SHELL_NETSTRING_EOVERFLOW;
    payload_length = payload_length * 10 + digit;
    offset++;
  } while (offset < iter->length && iter->data[offset] >= '0' &&
           iter->data[offset] <= '9');

  if (offset >= iter->length || iter->data[offset++] != ':')
    return SHELL_NETSTRING_EFORMAT;
  if (offset >= iter->length || payload_length >= iter->length - offset)
    return SHELL_NETSTRING_EFORMAT;
  if (iter->data[offset + payload_length] != ',')
    return SHELL_NETSTRING_EFORMAT;

  view->record = iter->data + start;
  view->record_length = offset + payload_length + 1 - start;
  view->payload = iter->data + offset;
  view->payload_length = payload_length;
  iter->offset = offset + payload_length + 1;
  return SHELL_NETSTRING_OK;
}

shell_netstring_status_t shell_netstring_validate(const void *data,
                                                  size_t length,
                                                  size_t *record_count) {
  if (record_count)
    *record_count = 0;
  shell_netstring_iter_t iter;
  shell_netstring_status_t status =
      shell_netstring_iter_init(&iter, data, length);
  if (status != SHELL_NETSTRING_OK)
    return status;
  shell_netstring_view_t view;
  size_t count = 0;
  /* Every record occupies at least the three bytes of `0:,`, so the count is
   * at most length / 3 and cannot overflow. */
  while ((status = shell_netstring_iter_next(&iter, &view)) ==
         SHELL_NETSTRING_OK)
    count++;
  if (status != SHELL_NETSTRING_DONE)
    return status;
  if (record_count)
    *record_count = count;
  return SHELL_NETSTRING_OK;
}

shell_netstring_status_t shell_netstring_encoded_length(size_t payload_length,
                                                        size_t *record_length) {
  size_t framing = decimal_digits(payload_length) + 2;
  if (payload_length > SIZE_MAX - framing)
    return SHELL_NETSTRING_EOVERFLOW;
  *record_length = payload_length + framing;
  return SHELL_NETSTRING_OK;
}

shell_netstring_status_t shell_netstring_write_prefix(void *record,
                                                      size_t record_capacity,
                                                      size_t payload_length,
                                                      size_t *prefix_length) {
  if (prefix_length)
    *prefix_length = 0;

  size_t length = decimal_digits(payload_length) + 1;
  if (record_capacity < length)
    return SHELL_NETSTRING_EOVERFLOW;
  unsigned char *out = record;
  size_t digits = length - 1;
  for (size_t i = digits; i != 0; i--) {
    out[i - 1] = (unsigned char)('0' + payload_length % 10);
    payload_length /= 10;
  }
  out[digits] = ':';
  if (prefix_length)
    *prefix_length = length;
  return SHELL_NETSTRING_OK;
}

shell_netstring_status_t
shell_netstring_write(void *record, size_t record_capacity, const void *payload,
                      size_t payload_length, size_t *written) {
  if (written)
    *written = 0;
  if ((!payload) && (payload_length != 0))
    return SHELL_NETSTRING_EINPUT;
  size_t needed = 0;
  shell_netstring_status_t status =
      shell_netstring_encoded_length(payload_length, &needed);
  if (status != SHELL_NETSTRING_OK)
    return status;
  if (record_capacity < needed)
    return SHELL_NETSTRING_EOVERFLOW;
  unsigned char *out = record;
  size_t prefix = 0;
  /* The capacity covers the whole record, which includes the shorter prefix,
   * so the prefix cannot fail. */
  (void)shell_netstring_write_prefix(out, record_capacity, payload_length,
                                     &prefix);
  if (payload_length)
    memcpy(out + prefix, payload, payload_length);
  out[needed - 1] = ',';
  if (written)
    *written = needed;
  return SHELL_NETSTRING_OK;
}

shell_netstring_status_t shell_netstring_read_stream(FILE *stream,
                                                     size_t max_record_length,
                                                     unsigned char **record,
                                                     size_t *record_length) {
  *record = NULL;
  *record_length = 0;

  int ch = fgetc(stream);
  if (ch == EOF)
    return ferror(stream) ? SHELL_NETSTRING_EIO : SHELL_NETSTRING_DONE;
  if (ch < '0' || ch > '9')
    return SHELL_NETSTRING_EFORMAT;
  /* Reject a non-canonical prefix at its second digit, and overflow at the
   * digit that causes it, so a hostile stream cannot make us consume an
   * unbounded run of digits. */
  bool leading_zero = ch == '0';
  size_t payload_length = 0;
  do {
    if (payload_length > (SIZE_MAX - (unsigned)(ch - '0')) / 10)
      return SHELL_NETSTRING_EOVERFLOW;
    payload_length = payload_length * 10 + (unsigned)(ch - '0');
    ch = fgetc(stream);
    if (leading_zero && ch >= '0' && ch <= '9')
      return SHELL_NETSTRING_EFORMAT;
  } while (ch >= '0' && ch <= '9');
  if (ch != ':')
    return ch == EOF && ferror(stream) ? SHELL_NETSTRING_EIO
                                       : SHELL_NETSTRING_EFORMAT;
  size_t total = 0;
  if (shell_netstring_encoded_length(payload_length, &total) !=
          SHELL_NETSTRING_OK ||
      total == SIZE_MAX || (max_record_length && total > max_record_length))
    return SHELL_NETSTRING_EOVERFLOW;
  /* A declared length is not evidence that the payload exists. Allocate a
   * bounded initial buffer and grow only after consuming actual bytes. Keep
   * space for both the comma and the convenience NUL at every step. */
  size_t capacity = total + 1 < 4096 ? total + 1 : 4096;
  unsigned char *out = malloc(capacity);
  if (!out)
    return SHELL_NETSTRING_ENOMEM;
  size_t used = 0;
  (void)shell_netstring_write_prefix(out, capacity, payload_length, &used);
  size_t remaining = payload_length;
  while (remaining) {
    if (used == capacity - 2) {
      size_t next = capacity > (total + 1) / 2 ? total + 1 : capacity * 2;
      unsigned char *grown = realloc(out, next);
      if (!grown) {
        free(out);
        return SHELL_NETSTRING_ENOMEM;
      }
      out = grown;
      capacity = next;
    }
    size_t chunk = capacity - used - 2;
    if (chunk > remaining)
      chunk = remaining;
    if (fread(out + used, 1, chunk, stream) != chunk) {
      free(out);
      return ferror(stream) ? SHELL_NETSTRING_EIO : SHELL_NETSTRING_EFORMAT;
    }
    used += chunk;
    remaining -= chunk;
  }
  ch = fgetc(stream);
  if (ch != ',') {
    free(out);
    return ch == EOF && ferror(stream) ? SHELL_NETSTRING_EIO
                                       : SHELL_NETSTRING_EFORMAT;
  }
  out[total - 1] = ',';
  out[total] = '\0';
  *record = out;
  *record_length = total;
  return SHELL_NETSTRING_OK;
}
