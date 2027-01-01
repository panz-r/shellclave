#ifndef SG_ACTIVATION_INTERNAL_H
#define SG_ACTIVATION_INTERNAL_H
#include "sg_activation.h"
#include "shell_activation_internal.h"
/* One edge group per actual request, not one node per potential pair.
 * Key spans borrow one immutable source. A held key is set only by
 * successful acquisition. The request itself precedes that success. */
typedef struct {
  uint32_t worker;
  uint64_t held, target;
  unsigned ordinal;
} sg_act_edge_t;
typedef struct {
  shell_source_span_t keys[64];
  unsigned count;
  uint64_t held[ACT_JOBS];
  sg_act_edge_t edges[SHELL_ACT_EVENTS];
  unsigned used;
} sg_act_order_t;
shell_dep_error_t sg_act_acquire(sg_act_order_t *order,
                                 const shell_act_request_t *r,
                                 shell_source_span_t key, unsigned char raw)
    SHELL_NONNULL(1, 2);
#endif
