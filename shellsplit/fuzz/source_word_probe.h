#ifndef SHELLSPLIT_FUZZ_SOURCE_WORD_PROBE_H
#define SHELLSPLIT_FUZZ_SOURCE_WORD_PROBE_H

#include "shell_contract.h"
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Fuzzer access to word predicates that exist only as C inline functions in
 * shell_source_internal.h. That header is C-only, so it is compiled as C in
 * source_word_probe.c and the C++ fuzzer sees only these declarations. */
bool fuzz_source_word_has_glob(const char *input, size_t length);
bool fuzz_source_word_parameter_name(const char *input, size_t length,
                                     const char **name, size_t *name_length);
bool fuzz_source_substitution_boundary(const char *input, size_t length,
                                       size_t open, size_t *after);
/* Return the first stage byte for a complete pipeline modifier prefix, or
 * start if there is no prefix. The caller proves the stage's grammar role. */
size_t fuzz_source_pipeline_prefix_end(const char *input, size_t length,
                                       size_t start) SHELL_NONNULL(1);
/* compound_end is the end of a complete compound in this immutable source. */
size_t fuzz_source_compound_redirect_end(const char *input, size_t length,
                                         size_t compound_end) SHELL_NONNULL(1);
/* position is the start of a list or case-arm operator after that compound. */
bool fuzz_source_compound_operator_at(const char *input, size_t length,
                                      size_t compound_end, size_t position)
    SHELL_NONNULL(1);

#ifdef __cplusplus
}
#endif

#endif
