#ifndef SHELL_RECORDS_H
#define SHELL_RECORDS_H
#include "shell_depgraph.h"
#ifdef __cplusplus
extern "C" {
#endif

/* Finite input is an explicit application premise: immutable bytes, successful
 * setup, blocking reads to EOF without errors. No path is opened by analysis.
 * Pointers borrow the complete byte span for the lifetime of every derived
 * view. A nonempty span requires data. Outputs are disjoint from inputs and
 * unchanged on error unless noted. Lengths are bytes, not C string lengths. */
typedef struct {
  const char *data;
  size_t length;
} shell_record_bytes_t;
enum { SHELL_RECORD_LIMIT = 64, SHELL_RECORD_INPUT_LIMIT = 65536 };
typedef enum {
  SHELL_RECORD_OK,
  SHELL_RECORD_UNKNOWN,
  SHELL_RECORD_LIMITED
} shell_record_status_t;
/* Each end is exclusive and includes its delimiter, if any. Record zero
 * starts at zero; all subsequent records start at the preceding end. */
typedef struct {
  shell_record_bytes_t input;
  size_t end[SHELL_RECORD_LIMIT];
  unsigned count;
  unsigned char delimiter;
  bool partial;
} shell_record_domain_t;
shell_record_status_t shell_record_domain(shell_record_bytes_t input,
                                          unsigned char delimiter,
                                          shell_record_domain_t *out)
    SHELL_NONNULL(3);
#ifdef __cplusplus
}
#endif
#endif
