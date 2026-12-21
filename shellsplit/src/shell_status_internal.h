#ifndef SHELL_STATUS_INTERNAL_H
#define SHELL_STATUS_INTERNAL_H

#include <stdbool.h>
#include <stdint.h>

/* Returning statuses, independent of failure codes and shell termination. */
enum {
  SHELL_STATUS_SUCCESS = 1u << 0,
  SHELL_STATUS_FAILURE = 1u << 1,
  SHELL_STATUS_EITHER = SHELL_STATUS_SUCCESS | SHELL_STATUS_FAILURE,
};

/* Caller supplies only returning-status bits. The empty set stays empty. */
static inline uint8_t shell_status_invert(uint8_t status) {
  return ((status & SHELL_STATUS_SUCCESS) << 1u) |
         ((status & SHELL_STATUS_FAILURE) >> 1u);
}

typedef enum {
  SHELL_PIPEFAIL_OFF = 1u << 0,
  SHELL_PIPEFAIL_ON = 1u << 1,
  SHELL_PIPEFAIL_UNKNOWN = SHELL_PIPEFAIL_OFF | SHELL_PIPEFAIL_ON,
} shell_pipefail_t;

/* Use the identity SUCCESS before the first stage. Both arguments contain
 * returning possibilities only. Once a stage cannot return, no normal
 * completion of this product remains. Independent masks conservatively
 * approximate correlated stage outcomes. */
static inline uint8_t shell_status_pipeline_append(uint8_t all, uint8_t stage) {
  if (!all || !stage)
    return 0;
  return ((all & stage) & SHELL_STATUS_SUCCESS) |
         ((all | stage) & SHELL_STATUS_FAILURE);
}

/* last and all describe the same completed pipeline. pipefail selects the
 * last stage or the conjunction. Negation acts once, after selection. */
static inline uint8_t shell_status_pipeline_complete(uint8_t last, uint8_t all,
                                                     shell_pipefail_t pipefail,
                                                     bool negated) {
  if (!all)
    return 0;
  uint8_t status = (pipefail & SHELL_PIPEFAIL_OFF ? last : 0) |
                   (pipefail & SHELL_PIPEFAIL_ON ? all : 0);
  return negated ? shell_status_invert(status) : status;
}

#endif
