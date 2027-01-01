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
shell_dep_error_t sg_act_decode(const sg_act_values_t *map, const char *key,
                                size_t length, sg_act_delta_t *out) {
  if (map->count > SG_EFFECT_MAX_RULES)
    return SHELL_DEP_ETRUNC;
  const sg_act_choice_t *match = NULL;
  for (size_t i = 0; i < map->count; ++i) {
    const sg_act_choice_t *row = map->choices + i;
    if (row->key.length != length || memcmp(row->key.data, key, length))
      continue;
    if (match || (row->delta.mask & ~map->footprint))
      return SHELL_DEP_EUNMODELED;
    match = row;
  }
  if (match)
    *out = match->delta;
  else if (map->fallback_count) {
    if (map->fallback_count > SG_EFFECT_MAX_RULES)
      return SHELL_DEP_ETRUNC;
    sg_act_delta_t join = sg_act_consensus(map->fallback, map->fallback_count);
    if (join.mask & ~map->footprint)
      return SHELL_DEP_EUNMODELED;
    *out = join;
  } else
    *out = (sg_act_delta_t){.mask = map->footprint, .unknown = map->footprint};
  return SHELL_DEP_OK;
}
static sg_effect_status_t consequence(const sg_act_condition_t *spec,
                                      sg_act_state_t v, uint32_t *bad) {
  uint32_t conflict;
  sg_effect_status_t guard =
      sg_act_require(v, spec->when_on, spec->when_off, &conflict);
  *bad = 0;
  if (guard == SG_EFFECT_MATCH)
    return SG_EFFECT_NO_MATCH;
  sg_effect_status_t answer =
      sg_act_require(v, spec->require_on, spec->require_off, bad);
  if (guard == SG_EFFECT_UNKNOWN && answer != SG_EFFECT_NO_MATCH) {
    *bad = 0;
    return SG_EFFECT_UNKNOWN;
  }
  return answer;
}
static sg_effect_status_t obligation(const sg_act_settings_t *spec,
                                     sg_act_state_t v, uint32_t *bad) {
  sg_act_condition_t primary = {spec->when_on, spec->when_off, spec->require_on,
                                spec->require_off};
  bool unknown = consequence(&primary, v, bad) == SG_EFFECT_UNKNOWN;
  for (size_t i = 0; i < spec->clause_count; ++i) {
    uint32_t more;
    if (consequence(spec->clauses + i, v, &more) == SG_EFFECT_UNKNOWN)
      unknown = true;
    *bad |= more;
  }
  return *bad      ? SG_EFFECT_MATCH
         : unknown ? SG_EFFECT_UNKNOWN
                   : SG_EFFECT_NO_MATCH;
}
static void restart(sg_act_state_t *state, sg_act_state_t initial,
                    uint32_t keep) {
  sg_act_delta_t retained = selected(*state, keep);
  initial.written &= ~keep;
  initial.on &= ~keep;
  initial.unknown &= ~keep;
  sg_act_overlay(&initial, retained);
  *state = initial;
}
static bool charge(size_t *remaining, size_t cost) {
  if (cost > *remaining)
    return false;
  *remaining -= cost;
  return true;
}
static shell_dep_error_t lookup(size_t *remaining, const sg_act_values_t *map,
                                const char *key, size_t length,
                                sg_act_delta_t *out) {
  if (!charge(remaining, map->count) || !charge(remaining, map->fallback_count))
    return SHELL_DEP_ETRUNC;
  return sg_act_decode(map, key, length, out);
}
static shell_dep_error_t scan(const shell_act_request_t *r,
                              const sg_act_settings_t *spec, sg_act_layers_t *l,
                              uint32_t *bad, size_t *remaining,
                              sg_act_scan_t *positions) {
  sg_act_layers_t initial = *l;
  unsigned first = spec->skip, data = 0;
  bool stopped = false, indexed = false, hard = false;
  uint16_t slots[256] = {0};
  if (spec->option_count > SG_EFFECT_MAX_RULES)
    return SHELL_DEP_ETRUNC;
  if (spec->skip > r->args.count || spec->footer > r->args.count - spec->skip)
    return SHELL_DEP_EUNMODELED;
  unsigned end = r->args.count - spec->footer;
  for (unsigned i = spec->skip; i < end; ++i) {
    shell_source_span_t arg = r->args.fields[i];
    const char *word = r->source + arg.start;
    if (!stopped && spec->segment.length &&
        arg.length == spec->segment.length &&
        !memcmp(word, spec->segment.data, arg.length)) {
      if ((spec->data_profile && data < spec->data_index) || i == first ||
          i + 1 == end)
        return SHELL_DEP_EUNMODELED;
      sg_act_state_t v = sg_act_effective(l, spec->env_above_config,
                                          spec->config_above_options);
      uint32_t failed;
      if (obligation(spec, v, &failed) == SG_EFFECT_UNKNOWN)
        return SHELL_DEP_EUNMODELED;
      *bad |= failed;
      restart(&l->config, initial.config, spec->global_config);
      restart(&l->explicit_values, initial.explicit_values,
              spec->global_options);
      if (positions)
        positions->controls |= 1u << i;
      if (positions)
        positions->segments |= 1u << i;
      first = i + 1;
      data = 0;
      continue;
    }
    if (!stopped && spec->stop.length && spec->stop.length == arg.length &&
        !memcmp(word, spec->stop.data, arg.length)) {
      if (positions)
        positions->controls |= 1u << i;
      hard = true;
      stopped = true;
      continue;
    }
    if (stopped || arg.length < 2 || word[0] != '-') {
      if (spec->stop_at_data)
        stopped = true;
      if (positions)
        positions->operands |= 1u << i;
      if (positions && hard)
        positions->guarded |= 1u << i;
      ++data;
      if (spec->data_profile && data == spec->data_index) {
        sg_act_delta_t d;
        shell_dep_error_t st =
            lookup(remaining, spec->data_profile, word, arg.length, &d);
        if (st != SHELL_DEP_OK)
          return st;
        sg_act_overlay(&l->config, d);
      }
      continue;
    }
    if (positions)
      positions->controls |= 1u << i;
    bool cluster = spec->cluster && word[1] != '-';
    unsigned member = 1;
    do {
      if (!charge(remaining, cluster && indexed ? 1 : spec->option_count))
        return SHELL_DEP_ETRUNC;
      const sg_act_option_t *hit = NULL;
      if (cluster) {
        if (!indexed) {
          for (size_t k = 0; k < spec->option_count; ++k) {
            sg_effect_operand_bytes_t name = spec->options[k].word;
            if (name.length != 2 || name.data[0] != '-')
              continue;
            uint16_t *slot = slots + (unsigned char)name.data[1];
            *slot = *slot ? UINT16_MAX : (uint16_t)(k + 1);
          }
          indexed = true;
        }
        uint16_t position = slots[(unsigned char)word[member]];
        if (!position || position == UINT16_MAX)
          return SHELL_DEP_EUNMODELED;
        hit = spec->options + position - 1u;
      } else
        for (size_t k = 0; k < spec->option_count; ++k) {
          const sg_act_option_t *opt = spec->options + k;
          size_t n = opt->word.length;
          if (n > arg.length ||
              (n != arg.length &&
               (!opt->values || !opt->equals || word[n] != '=')) ||
              memcmp(word, opt->word.data, n))
            continue;
          if (hit)
            return SHELL_DEP_EUNMODELED;
          hit = opt;
        }
      if (!hit)
        return SHELL_DEP_EUNMODELED;
      sg_act_state_t *dest =
          hit->configuration ? &l->config : &l->explicit_values;
      dest->written &= ~hit->clear;
      dest->on &= ~hit->clear;
      dest->unknown &= ~hit->clear;
      uint32_t frozen =
          hit->configuration ? 0 : dest->written & spec->first_option;
      sg_act_state_t prior = *dest;
      sg_act_delta_t update = hit->delta;
      update.mask &= ~frozen;
      sg_act_overlay(dest, update);
      bool attached =
          cluster ? member + 1u < arg.length : hit->word.length != arg.length;
      if (hit->values && (!hit->bare || attached)) {
        shell_source_span_t value = arg;
        if (attached) {
          unsigned width =
              cluster ? member + 1u : (unsigned)hit->word.length + 1u;
          value.start += width;
          value.length -= width;
        } else {
          if (++i == end)
            return SHELL_DEP_EUNMODELED;
          value = r->args.fields[i];
        }
        if (positions) {
          if (attached)
            positions->attached |= 1u << i;
          if (hit->code_value)
            positions->code |= 1u << i;
          positions->values[i] = value;
        }
        sg_act_delta_t d;
        shell_dep_error_t st = lookup(
            remaining, hit->values, r->source + value.start, value.length, &d);
        if (st != SHELL_DEP_OK)
          return st;
        d.mask &= ~frozen;
        sg_act_overlay(dest, d);
        update.mask |= d.mask;
        if (cluster)
          member = arg.length;
      }
      uint32_t shared = spec->reject_conflict & prior.written & update.mask;
      if (shared & ((prior.on ^ dest->on) | prior.unknown | dest->unknown))
        return SHELL_DEP_EUNMODELED;
      if (frozen & spec->reject_conflict)
        return SHELL_DEP_EUNMODELED;
    } while (cluster && ++member < arg.length);
  }
  if (spec->data_profile && (!spec->data_index || data < spec->data_index))
    return SHELL_DEP_EUNMODELED;
  return SHELL_DEP_OK;
}
shell_dep_error_t sg_act_settings_eval(const shell_act_request_t *r,
                                       const sg_act_settings_t *spec,
                                       uint32_t *bad, size_t *remaining) {
  return sg_act_settings_project(r, spec, bad, remaining, NULL);
}
shell_dep_error_t sg_act_settings_project(const shell_act_request_t *r,
                                          const sg_act_settings_t *spec,
                                          uint32_t *bad, size_t *remaining,
                                          sg_act_scan_t *positions) {
  if (positions)
    *positions = (sg_act_scan_t){0};
  size_t local = 1u << 22;
  if (!remaining)
    remaining = &local;
  if (spec->clause_count > SHELL_ACT_EVENTS ||
      !charge(remaining, spec->clause_count * (r->args.count + 1u)))
    return SHELL_DEP_ETRUNC;
  sg_act_layers_t l = {0};
  sg_act_overlay(&l.base, spec->defaults);
  sg_act_overlay(&l.inherited, spec->inherited);
  sg_act_overlay(&l.config, spec->config);
  if (spec->environment_count > SHELL_ACT_EVENTS)
    return SHELL_DEP_ETRUNC;
  for (size_t i = 0; i < spec->environment_count; ++i) {
    const sg_act_env_setting_t *b = spec->environment + i;
    bool present = false;
    shell_source_span_t key;
    shell_dep_error_t st =
        shell_act_environment(r, b->name.data, b->name.length, &present, &key);
    uint32_t possible = b->values->footprint | b->absent.mask;
    sg_act_delta_t value = {.mask = possible, .unknown = possible};
    if (st == SHELL_DEP_OK) {
      if (!present)
        value = b->absent;
      else {
        if (!key.length && b->empty_skips)
          continue;
        st = lookup(remaining, b->values, r->source + key.start, key.length,
                    &value);
        if (st != SHELL_DEP_OK)
          return st;
      }
    } else if (st != SHELL_DEP_EUNMODELED)
      return st;
    sg_act_overlay(b->configuration ? &l.config : &l.inherited, value);
  }

  if (spec->profile) {
    if (!spec->profile_field || spec->profile_field > r->args.count)
      return SHELL_DEP_EUNMODELED;
    shell_source_span_t key = r->args.fields[spec->profile_field - 1];
    sg_act_delta_t d;
    shell_dep_error_t st =
        lookup(remaining, spec->profile, r->source + key.start, key.length, &d);
    if (st != SHELL_DEP_OK)
      return st;
    sg_act_overlay(&l.config, d);
  }
  uint32_t prior = 0;
  if (positions || spec->option_count || spec->segment.length ||
      spec->data_profile) {
    shell_dep_error_t st = scan(r, spec, &l, &prior, remaining, positions);
    if (st != SHELL_DEP_OK)
      return st;
  }
  sg_act_state_t v =
      sg_act_effective(&l, spec->env_above_config, spec->config_above_options);
  sg_effect_status_t result = obligation(spec, v, bad);
  *bad |= prior;
  return result == SG_EFFECT_UNKNOWN ? SHELL_DEP_EUNMODELED : SHELL_DEP_OK;
}
sg_act_delta_t sg_act_consensus(const sg_act_delta_t *values, size_t count) {
  uint32_t mask = 0, on = UINT32_MAX, off = UINT32_MAX;
  for (size_t j = 0; j < count; ++j) {
    const sg_act_delta_t *d = values + j;
    uint32_t known = d->mask & ~d->unknown;
    mask |= d->mask;
    on &= known & d->on;
    off &= known & ~d->on;
  }
  return (sg_act_delta_t){
      .mask = mask, .on = on & mask, .unknown = mask & ~(on | off)};
}
/* Setting transfers. */
