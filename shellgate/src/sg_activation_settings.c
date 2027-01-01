#include "sg_activation_internal.h"
#include <string.h>
void sg_act_overlay(sg_act_state_t *v, sg_act_delta_t d) {
  v->written |= d.mask;
  v->unknown = (v->unknown & ~d.mask) | (d.mask & d.unknown);
  v->on = (v->on & ~d.mask) | (d.on & d.mask & ~d.unknown);
}
static sg_act_delta_t selected(sg_act_state_t s, uint32_t mask) {
  return (sg_act_delta_t){s.written & mask, s.on, s.unknown};
}
sg_act_state_t sg_act_effective(const sg_act_layers_t *l, uint32_t env_last,
                                uint32_t config_last) {
  sg_act_state_t v = l->base;
  sg_act_overlay(&v, selected(l->inherited, ~env_last));
  sg_act_overlay(&v, selected(l->config, ~config_last));
  sg_act_overlay(&v, selected(l->inherited, env_last));
  sg_act_overlay(&v, selected(l->explicit_values, UINT32_MAX));
  sg_act_overlay(&v, selected(l->config, config_last));
  return v;
}
sg_effect_status_t sg_act_require(sg_act_state_t s, uint32_t on, uint32_t off,
                                  uint32_t *bad) {
  *bad = 0;
  if (on & off)
    return SG_EFFECT_UNKNOWN;
  uint32_t known = s.written & ~s.unknown;
  *bad = ((on & ~s.on) | (off & s.on)) & known;
  if (*bad)
    return SG_EFFECT_MATCH;
  return ((on | off) & ~known) ? SG_EFFECT_UNKNOWN : SG_EFFECT_NO_MATCH;
}
shell_dep_error_t sg_act_settings_eval(const sg_act_settings_t *spec,
                                       uint32_t *bad) {
  sg_act_layers_t l = {0};
  sg_act_overlay(&l.base, spec->defaults);
  sg_act_overlay(&l.inherited, spec->inherited);
  sg_act_overlay(&l.config, spec->config);
  sg_act_state_t v =
      sg_act_effective(&l, spec->env_above_config, spec->config_above_options);
  return sg_act_require(v, spec->require_on, spec->require_off, bad) ==
                 SG_EFFECT_UNKNOWN
             ? SHELL_DEP_EUNMODELED
             : SHELL_DEP_OK;
}
/* Setting transfers. */
