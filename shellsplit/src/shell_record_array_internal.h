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

/* A non-NULL array output opts in to one literal -a destination.
 * The legacy guard reader cannot consume variable field counts. */
shell_record_status_t shell_record_activation_guard(
    shell_record_bytes_t, const shell_record_entry_t *,
    shell_record_guard_plan_t *, bool *) SHELL_NONNULL(2, 3);
#endif
