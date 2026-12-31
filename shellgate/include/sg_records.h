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

/* A bounded source effect query, independent of general graph admission.
 * NO_MATCH proves only this record obligation. MATCH is a witnessed
 * violation. UNKNOWN must block a require-proof rule, never authorize
 * execution. Analysis and cursor evidence refer to the supplied immutable
 * bytes, not a file identity assertion. The rule and inputs are borrowed. */
typedef struct {
  uint64_t id;
  sg_record_form_t form;
  /* Additional borrowed alternatives, NULL when count is zero. Matching
   * forms must agree on input behavior. Raw outcomes are joined rather
   * than selected by declaration order. */
  const sg_record_form_t *alternatives;
  size_t alternative_count;
  unsigned char delimiter;
  /* If nonempty, require the guard's actual open to use this exact
   * lexical path. The path of another descriptor does not suffice.
   * This is not a filesystem or symlink identity check. */
  shell_record_bytes_t required_input;
  /* Compare the actual quoted operand against original bytes excluding
   * exactly one physical terminator. IFS trimming, discarded NUL and
   * escape removal can change a payload without changing visit count. */
  bool require_original, require_nonempty;
  /* Invocation and declared successful completion are distinct. Missing
   * raw outcomes leave a success requirement unknown. */
  bool require_success;
  /* Forbid selected input capabilities at reached requests. The mask
   * covers the modeled input descriptors 0 through 9, not all process
   * resources and not proof that the worker actually reads anything. */
  uint16_t forbid_shared_inputs;
  /* Count delivered operand bytes (not characters, framing or command
   * bytes). An enabled zero limit admits only empty payloads. */
  bool bound_field, bound_total;
  size_t field_limit, total_limit;
  /* Optional canonical sequence of netstrings: one expected data field
   * per request in source execution order. An empty enabled manifest
   * requires no invocations. Equal bytes at different positions count
   * independently. Malformed input never certifies a match. */
  bool check_manifest;
  shell_record_bytes_t manifest;
} sg_record_rule_t;
typedef struct {
  sg_effect_status_t status;
  uint64_t rule_id;
  shell_record_status_t analysis; /* coverage is valid exactly when OK */
  shell_record_coverage_t coverage;
  /* Bits index reached invocations, not physical record numbers. */
  uint64_t changed, empty, failed, unresolved_status;
  size_t total_bytes, largest_field;
  uint64_t over_field, over_total;
  uint64_t unexpected;
  bool remaining, wrong_input;
  uint16_t exposed;
} sg_record_result_t;
sg_record_result_t sg_record_evaluate(const char *source, size_t length,
                                      const shell_record_inputs_t *inputs,
                                      const sg_record_rule_t *rule)
    SHELL_NONNULL(1, 3, 4);

/* Prepare once and evaluate a nonempty array of borrowed require-proof
 * rules. Each rule owns its consumption premises: cursor state is never
 * inherited from the preceding policy. A proved violation wins immediately;
 * otherwise the first unknown wins over clean results. Ties keep the first
 * contributor. On all-clean input return the first rule's observations.
 * Aggregate alternative probes and repeated byte scans are bounded.
 * Exhaustion is UNKNOWN, not a clean result. */
sg_record_result_t sg_record_evaluate_set(const char *source, size_t length,
                                          const shell_record_inputs_t *inputs,
                                          const sg_record_rule_t *rules,
                                          size_t count) SHELL_NONNULL(1, 3, 4);
#ifdef __cplusplus
}
#endif
#endif
