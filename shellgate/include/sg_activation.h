#ifndef SG_ACTIVATION_H
#define SG_ACTIVATION_H
#include "shell_activation.h"
#include "shellgate.h"
#ifdef __cplusplus
extern "C" {
#endif

/* Each stable borrowed trie is an explicit external-resolution and
 * outcome premise for precisely the matched argv. Matching forms must
 * agree. A positive key is the actual one-based data field, not a
 * lexical token number. Zero means no key. No implicit default form. */
typedef enum {
  SG_ACT_OTHER,
  SG_ACT_SAVE,
  SG_ACT_RESTORE,
  SG_ACT_PREPARE,
  SG_ACT_USE
} sg_act_role_t;
typedef struct {
  const st_policy_t *shape;
  sg_act_role_t role;
  unsigned key;
  unsigned char raw;
} sg_act_form_t;
typedef struct {
  sg_act_role_t role;
  unsigned char raw;
  bool keyed;
  shell_source_span_t key;
} sg_act_selection_t;
/* On success the key span borrows the reached request's source. */
shell_dep_error_t sg_act_select(const shell_act_request_t *request,
                                const sg_act_form_t *forms, size_t count,
                                sg_act_selection_t *out) SHELL_NONNULL(1, 2, 4);
#ifdef __cplusplus
}
#endif
#endif
