#ifndef SG_RECORDS_H
#define SG_RECORDS_H
#include "shell_records.h"
#include "shellgate.h"
#ifdef __cplusplus
extern "C" {
#endif

/* An immutable borrowed command trie declares the exact invocation
 * forms to which one input and outcome contract applies. The selected
 * program's external identity is an independent application premise.
 * No declaration is an execution permission. Keep policies alive and
 * unchanged through evaluation. */
typedef struct {
  const st_policy_t *shape;
  shell_record_contract_t contract;
} sg_record_form_t;
/* On unsupported argv, missing membership or resource exhaustion, leave
 * out unchanged. Every selected invocation must have a matching form. */
shell_record_status_t sg_record_contract(const shell_record_request_t *request,
                                         const sg_record_form_t *form,
                                         shell_record_contract_t *out)
    SHELL_NONNULL(1, 2, 3);
#ifdef __cplusplus
}
#endif
#endif
