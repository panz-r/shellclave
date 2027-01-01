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
/* Setting transfers. */
