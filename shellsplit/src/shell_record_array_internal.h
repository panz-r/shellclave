#ifndef SHELL_RECORD_ARRAY_INTERNAL_H
#define SHELL_RECORD_ARRAY_INTERNAL_H
#include "shell_records.h"
#include "shell_source.h"
/* Entire unescaped, NUL-free bank record, at most
 * SHELL_DEP_READ_LITERAL_BYTES. Return only actual fields; unlike
 * named read the final cell never absorbs unsplit remainder. */
shell_dep_error_t shell_dep_array_fields(const char *, size_t, const char *,
                                         size_t, uint8_t, unsigned,
                                         shell_source_span_t *, unsigned *)
    SHELL_NONNULL(1, 3, 7, 8);

#endif
