#include "sg_activation_internal.h"
#include "sg_lexical_internal.h"
#include "shell_activation_internal.h"
#include "shell_bits_internal.h"
#include <stdlib.h>
#include <string.h>

shell_dep_error_t sg_act_select(const shell_act_request_t *request,
                                const sg_act_form_t *forms, size_t count,
                                sg_act_selection_t *out) {
  if (count > SG_EFFECT_MAX_RULES)
    return SHELL_DEP_ETRUNC;
  char net[SG_EFFECT_MAX_PATH];
  size_t length;
  shell_dep_error_t status =
      shell_act_netargv(request, net, sizeof net, &length);
  if (status != SHELL_DEP_OK)
    return status;
  const sg_act_form_t *selected = NULL;
  for (size_t i = 0; i < count; ++i) {
    const sg_act_form_t *f = forms + i;
    if (request->image.length && !f->executable)
      continue;
    if (request->handoff != f->handoff)
      continue;
    if (f->executable && f->executable != request->executable)
      continue;
    if (!st_policy_may_match_command_head(
            f->shape, request->source + request->command.start,
            request->command.length))
      continue;
    bool matches;
    st_error_t e = st_policy_match_view(
        f->shape, (st_netargv_view_t){net, length}, &matches);
    if (e != ST_OK)
      return e == ST_ERR_LIMIT ? SHELL_DEP_ETRUNC : SHELL_DEP_EUNMODELED;
    if (!matches)
      continue;
    const sg_act_access_t *x = f->access;
    if (x && (!f->writes_known ||
              ((uint32_t)(x->reads | x->metadata | x->removals) >>
               request->args.count)))
      return SHELL_DEP_EUNMODELED;
    if ((f->outcomes && f->alternative) ||
        (!f->writes_known && f->write_fields) ||
        ((uint32_t)f->write_fields >> request->args.count) ||
        f->key > request->args.count ||
        (selected &&
         (f->revoke_account != selected->revoke_account ||
          f->product_seal != selected->product_seal ||
          f->tuples != selected->tuples ||
          f->match_use != selected->match_use ||
          f->parser_tail != selected->parser_tail ||
          f->companion != selected->companion ||
          f->create != selected->create || f->mask != selected->mask ||
          f->place != selected->place || f->account != selected->account ||
          f->update != selected->update || f->collect != selected->collect ||
          f->resource != selected->resource || f->expose != selected->expose ||
          f->data != selected->data || f->stream != selected->stream ||
          f->channels != selected->channels ||
          f->result_fence != selected->result_fence ||
          f->result_family != selected->result_family ||
          f->handler != selected->handler ||
          f->flow_role != selected->flow_role ||
          f->delivery != selected->delivery ||
          f->consume != selected->consume || f->receipt != selected->receipt ||
          f->output != selected->output || f->cost != selected->cost ||
          f->change != selected->change || f->attempt != selected->attempt ||
          f->decision_event != selected->decision_event ||
          f->checkpoint != selected->checkpoint ||
          f->input_event != selected->input_event ||
          f->frame_event != selected->frame_event ||
          f->pass_event != selected->pass_event ||
          f->footer != selected->footer || f->marker != selected->marker ||
          f->dash_sensitive != selected->dash_sensitive ||
          f->pattern_limit != selected->pattern_limit ||
          f->require_pattern != selected->require_pattern ||
          f->empty_safe != selected->empty_safe ||
          f->destructive != selected->destructive ||
          f->settings != selected->settings || f->helper != selected->helper ||
          f->access != selected->access ||
          f->writes_known != selected->writes_known ||
          f->write_fields != selected->write_fields ||
          f->role != selected->role || f->key != selected->key ||
          !!f->outcomes != !!selected->outcomes ||
          (f->outcomes ? memcmp(f->outcomes->bits, selected->outcomes->bits,
                                sizeof f->outcomes->bits) != 0
                       : (f->raw != selected->raw ||
                          f->alternative != selected->alternative ||
                          (f->alternative && f->other != selected->other))))))
      return SHELL_DEP_EUNMODELED;
    selected = f;
  }
  if (!selected || (selected->role == SG_ACT_DRAIN) != request->drain)
    return SHELL_DEP_EUNMODELED;
  sg_act_selection_t found = {.parser_tail = selected->parser_tail,
                              .product_seal = selected->product_seal,
                              .tuples = selected->tuples,
                              .match_use = selected->match_use,
                              .companion = selected->companion,
                              .create = selected->create,
                              .mask = selected->mask,
                              .revoke_account = selected->revoke_account,
                              .place = selected->place,
                              .account = selected->account,
                              .handoff = selected->handoff,
                              .resource = selected->resource,
                              .update = selected->update,
                              .collect = selected->collect,
                              .expose = selected->expose,
                              .data = selected->data,
                              .stream = selected->stream,
                              .channels = selected->channels,
                              .result_fence = selected->result_fence,
                              .result_family = selected->result_family,
                              .handler = selected->handler,
                              .flow_role = selected->flow_role,
                              .receipt = selected->receipt,
                              .output = selected->output,
                              .delivery = selected->delivery,
                              .consume = selected->consume,
                              .cost = selected->cost,
                              .change = selected->change,
                              .attempt = selected->attempt,
                              .decision_event = selected->decision_event,
                              .checkpoint = selected->checkpoint,
                              .input_event = selected->input_event,
                              .frame_event = selected->frame_event,
                              .pass_event = selected->pass_event,
                              .footer = selected->footer,
                              .marker = selected->marker,
                              .dash_sensitive = selected->dash_sensitive,
                              .pattern_limit = selected->pattern_limit,
                              .require_pattern = selected->require_pattern,
                              .empty_safe = selected->empty_safe,
                              .destructive = selected->destructive,
                              .settings = selected->settings,
                              .helper = selected->helper,
                              .access = selected->access,
                              .role = selected->role,
                              .writes_known = selected->writes_known,
                              .write_fields = selected->write_fields,
                              .raw = selected->raw,
                              .alternative = selected->alternative &&
                                             selected->raw != selected->other,
                              .other = selected->other,
                              .key_field = selected->key,
                              .keyed = selected->key != 0u};
  found.outcomes = selected->outcomes;
  found.width = found.alternative ? 2u : 1u;
  if (found.outcomes) {
    found.width = sg_act_cardinality(found.outcomes);
    if (!found.width)
      return SHELL_DEP_EUNMODELED;
    found.raw = sg_act_rank(found.outcomes, 0);
    found.alternative = found.width > 1;
    if (found.alternative)
      found.other = sg_act_rank(found.outcomes, 1);
  }
  if (found.keyed)
    found.key = request->args.fields[selected->key - 1u];
  *out = found;
  return SHELL_DEP_OK;
}

typedef struct {
  shell_source_span_t key, site;
  unsigned ordinal, previous, pass;
} saved_t;
typedef struct {
  uint64_t family;
  shell_source_span_t key;
  unsigned ordinal;
  uint64_t domain;
  shell_source_span_t token;
} attempt_t;
typedef struct {
  unsigned ordinal;
  unsigned char raw;
  bool known;
  unsigned worker;
  shell_source_span_t key;
  sg_effect_operand_bytes_t
      base; /* Borrowed, only for relative lexical keys. */
  bool pending;
  shell_source_span_t site;
  unsigned activation, owner, shell;
  unsigned iteration;
  bool delegated;
} evidence_t;
typedef struct {
  sg_trace_t *trace;
  const sg_act_rule_t *rule;
  const char *bank;
  size_t bank_size;
  const shell_act_args_t *inputs;
  sg_parallel_t *parallel;
  sg_ledger_t *ledger; /* NULL unless this rule tracks resources. */
  bool has_field;
  uint64_t separators;
  bool journal_diff;
  unsigned latest_read;
  struct {
    uint16_t owner, pass;
  } guard_reads[ACT_STEPS + 1];
  unsigned char row_attempts[SHELL_RECORD_LIMIT];
  unsigned active_fill; /* First event in the latest observed batch. */
  unsigned char source_width[ACT_STEPS + 1]; /* Zero means no array record. */
  uint64_t rendered_events[ACT_STEPS / 64u +
                           1u]; /* Dynamic read, not physical row. */
  unsigned queue_origin;
  bool read_failed[ACT_STEPS + 1];
  unsigned char row_number[ACT_STEPS + 1];
  const shell_record_domain_t *domain;
  uint32_t reserved[ACT_JOBS];
  unsigned char disk[64];
  unsigned char blocks[64];
  struct {
    uint64_t family;
    unsigned pass;
    unsigned call, worker, shell;
    unsigned char raw;
  } receipts[SHELL_ACT_EVENTS];
  uint64_t stage_units;
  uint64_t stage_end;
  uint64_t clock, finish[ACT_JOBS];
  bool concurrent_inputs;
  unsigned char input_attempts[SHELL_ACT_ARGS];
  const unsigned char *choices;
  unsigned short widths[2 * SHELL_ACT_EVENTS + 4 * ACT_STEPS + 2];
  uint64_t emitted[SHELL_ACT_STAGES];
  const sg_act_stream_t *streams[SHELL_ACT_STAGES];
  struct {
    const char *bytes;
    size_t length;
  } stream_keys[SHELL_ACT_STAGES];
  const sg_act_joint_t *joint;
  unsigned row;
  struct {
    shell_source_span_t key;
    bool known;
    shell_source_span_t site;
    unsigned char raw;
    uint64_t family;
    bool spent;
    unsigned activation, pass;
    bool due;
  } stage_keys[SHELL_ACT_EVENTS];
  unsigned
      pending_stage[SHELL_ACT_EVENTS]; /* Producer ordinal -> dynamic group. */
  struct {
    sg_act_path_t key;
    unsigned users, mutators;
  } peer[SHELL_ACT_EVENTS];
  const shell_act_stage_t *stage;
  unsigned peer_count;
  sg_act_outcomes_t frame_normal, frame_abrupt;
  sg_act_outcomes_t pipeline_raw, pipeline_exposed;
  unsigned decisions;
  size_t *remaining;
  /* Sorted by dynamic match identity, independent of interleaved misses. */
  act_match_event_t hits[SHELL_ACT_EVENTS];
  bool used_hit[SHELL_ACT_EVENTS];
  unsigned rank_attempts[SHELL_PRODUCT_FIELDS];
  unsigned fanout[SHELL_PRODUCT_SPANS];
  const shell_product_t *product_site;
  sg_act_result_t result;
  /* Provisional producer references local to the current request
   * and its possible helper. Finalize after their separate choices. */
  unsigned retiring[2];
  uint16_t arm_count[ACT_STEPS + 1];
  uint16_t arm_credits[ACT_STEPS + 1];
  unsigned credit_owner[2];
  uint16_t arm_failure[ACT_STEPS + 1], handler_request[2];
  shell_source_span_t arm_key[ACT_STEPS + 1];
  uint16_t visited[ACT_STEPS + 1];
  unsigned char prior_arm[ACT_STEPS + 1];
  unsigned prior_request[ACT_STEPS + 1];
  uint16_t handled[ACT_STEPS + 1];
  uint16_t branch_events[ACT_STEPS + 1], branch_attempts[ACT_STEPS + 1];
  uint16_t last_failure[ACT_STEPS + 1];
  evidence_t evidence[2 * SHELL_ACT_EVENTS];
  unsigned evidence_count;
  uint16_t counted_attempts[ACT_STEPS + 1], counted_credit[ACT_STEPS + 1];
  struct {
    shell_source_span_t key;
    unsigned char byte;
  } counter_retry[ACT_STEPS + 1];
  unsigned counter_failure[ACT_STEPS + 1];
  uint64_t counter_entry_state[ACT_STEPS + 1];
  uint16_t events[ACT_STEPS + 1], successes[ACT_STEPS + 1];
  saved_t stack[SHELL_ACT_EVENTS];
  attempt_t inventory[2 * SHELL_ACT_EVENTS];
  /* One pool for reached save occurrences, one head per submission.
   * Recursive calls in a worker share its stack, not the parent's. */
  unsigned used, top[ACT_JOBS + 1], depth[ACT_JOBS + 1];
  uint32_t jobs;
  uint32_t drain;
  shell_source_span_t pledged[2];
  unsigned pledges;
  unsigned requests_seen; /* End ordinal at non-request boundaries. */
  bool armed;
  bool exit_selected;
  sg_act_order_t order;
  sg_act_writes_t writes;
  struct {
    sg_act_path_t path;
    unsigned serial;
  } truncated[SHELL_ACT_EVENTS]; /* Sorted output keys, serial zero until
                                    truncated. */
  unsigned truncations;
  bool unknown_truncation;
  struct {
    shell_source_span_t site;
    unsigned ordinal;
    unsigned char status;
    bool next;
    shell_source_span_t destination;
  } launches[ACT_JOBS];
  struct {
    unsigned activation, pass, shell;
    bool prepared;
    shell_source_span_t key;
  } credit[ACT_JOBS + SHELL_SAIR_MAX_ACTIVE_FUNCTIONS + 1 + ACT_CHILDREN];
  struct {
    unsigned children;
    unsigned delegated_credit;
    bool restoring;
    unsigned restore_base;
    unsigned child_source;
    unsigned char child_error;
    uint64_t initial_live, initial_disk;
    uint64_t began, work_base;
    unsigned char last_raw;
    unsigned transactions, shifted;
    uint64_t installed;
    unsigned acknowledged, retired;
    unsigned cursor_attempts;
    unsigned char cursor_raw;
    unsigned retry_width;
    uint32_t boundaries;
    bool sealed, delegated_ok;
    unsigned events, credit, last, failed, progress;
    unsigned char first_error;
  } frames[SHELL_SAIR_MAX_ACTIVE_FUNCTIONS + 1];
  unsigned account; /* One plus last successful accounting ordinal. */
  shell_source_span_t account_key;
  unsigned account_call, account_pass;
  uint64_t parsed_calls[ACT_STEPS / 64 + 1]; /* Root is zero. */
  uint64_t partial_scans[ACT_STEPS / 64 + 1];
  struct {
    unsigned id, ordinal;
    shell_source_span_t site;
  } due_option[SHELL_SAIR_MAX_ACTIVE_FUNCTIONS + 1];
  uint64_t retired_scans[ACT_STEPS / 64];
  sg_act_outcomes_t parsed_bytes[SHELL_SAIR_MAX_ACTIVE_FUNCTIONS + 1];
  struct {
    unsigned scan, amount;
  } shift_due[SHELL_SAIR_MAX_ACTIVE_FUNCTIONS + 1];
} audit_t;
static void note(audit_t *a, sg_act_finding_t finding, shell_source_span_t site,
                 unsigned ordinal) {
  if (a->result.finding != SG_ACT_CLEAR)
    return;
  a->result.finding = finding;
  a->result.site = site;
  a->result.ordinal = ordinal;
}
static bool key_equal(const char *s, shell_source_span_t a,
                      shell_source_span_t b) {
  return a.length == b.length && !memcmp(s + a.start, s + b.start, a.length);
}
static unsigned lock_index(const sg_act_order_t *o, const char *s,
                           shell_source_span_t key);
static unsigned char path_byte(const sg_act_path_t *path, size_t i);
static shell_dep_error_t workspace_output(const sg_act_rule_t *rule,
                                          const shell_act_request_t *r,
                                          const sg_act_path_t *path,
                                          bool *inside) {
  if (rule->workspace_count > ACT_JOBS)
    return SHELL_DEP_ETRUNC;
  const sg_act_workspace_t *grant = NULL;
  for (size_t j = 0; j < rule->workspace_count; ++j) {
    const sg_act_workspace_t *g = rule->workspaces + j;
    if (g->launch.start != r->launch.start ||
        g->launch.length != r->launch.length)
      continue;
    if (grant)
      return SHELL_DEP_EUNMODELED;
    grant = g;
  }
  if (!grant || !grant->root.data ||
      !valid_path_components(grant->root.data, grant->root.length, true))
    return SHELL_DEP_EUNMODELED;
  size_t n = grant->root.length;
  *inside = path->length > n && (n == 1 || path_byte(path, n) == '/');
  for (size_t i = 0; *inside && i < n; ++i)
    if (path_byte(path, i) != (unsigned char)grant->root.data[i])
      *inside = false;
  return SHELL_DEP_OK;
}
static shell_dep_error_t access_grants(audit_t *a, const shell_act_request_t *r,
                                       const sg_act_path_t *path,
                                       unsigned field, unsigned required,
                                       const sg_act_grant_t *grants,
                                       size_t count) {
  if (count > SG_EFFECT_MAX_RULES)
    return SHELL_DEP_ETRUNC;
  for (size_t j = 0; j < count && required; ++j) {
    const sg_act_grant_t *g = grants + j;
    size_t n = g->root.length;
    if (a->remaining) {
      if (*a->remaining <= n)
        return SHELL_DEP_ETRUNC;
      *a->remaining -= n + 1;
    }
    if (!valid_path_components(g->root.data, n, true))
      return SHELL_DEP_EUNMODELED;
    if (g->exact ? path->length != n
                 : (path->length <= n || (n != 1 && path_byte(path, n) != '/')))
      continue;
    size_t i = 0;
    while (i < n && path_byte(path, i) == (unsigned char)g->root.data[i])
      ++i;
    if (i == n) {
      required &= ~g->operations;
      if (g->operations & SG_ACT_WRITE)
        required &= ~(unsigned)SG_ACT_APPEND;
    }
  }
  if (required && a->result.finding == SG_ACT_CLEAR) {
    note(a, SG_ACT_ACCESS, r->site, r->ordinal);
    a->result.output_field = field;
    a->result.denied = required;
  }
  return SHELL_DEP_OK;
}
static shell_dep_error_t flow_event(audit_t *, const shell_act_request_t *,
                                    const sg_act_selection_t *,
                                    const shell_act_search_t *);
/* Per-group lexical path index. A repeated key within one stage
 * is not a concurrency witness. */
static shell_dep_error_t peer_access(audit_t *a, bool mutation,
                                     const shell_act_stage_t *stage,
                                     const sg_act_path_t *key,
                                     shell_source_span_t site, unsigned ordinal,
                                     unsigned field) {
  unsigned bit = 1u << (stage->number - 1u);
  unsigned lo = 0, hi = a->peer_count;
  if (a->remaining) {
    if (*a->remaining < key->length)
      return SHELL_DEP_ETRUNC;
    *a->remaining -= key->length;
  }
  while (lo < hi) {
    unsigned mid = lo + (hi - lo) / 2;
    int cmp = sg_act_path_compare(key, &a->peer[mid].key);
    if (cmp < 0)
      hi = mid;
    else if (cmp > 0)
      lo = mid + 1;
    else {
      unsigned conflict =
          (mutation ? a->peer[mid].users : a->peer[mid].mutators) & ~bit;
      a->peer[mid].users |= bit;
      if (mutation)
        a->peer[mid].mutators |= bit;
      if (conflict && a->result.finding == SG_ACT_CLEAR) {
        note(a, SG_ACT_PIPE_CONFLICT, site, ordinal);
        a->result.pipeline_id = stage->identity;
        a->result.member = stage->number;
        a->result.other_member = shell_ctz64(conflict) + 1;
        a->result.output_field = field;
      }
      return SHELL_DEP_OK;
    }
  }
  if (a->peer_count == SHELL_ACT_EVENTS)
    return SHELL_DEP_ETRUNC;
  memmove(a->peer + lo + 1, a->peer + lo,
          (a->peer_count - lo) * sizeof *a->peer);
  a->peer[lo].key = *key;
  a->peer[lo].users = bit;
  a->peer[lo].mutators = mutation ? bit : 0;
  ++a->peer_count;
  return SHELL_DEP_OK;
}
static void stage_scope(void *opaque, const shell_act_stage_t *stage) {
  audit_t *a = opaque;
  a->stage = stage;
}
static SHELL_NONNULL(1, 2) shell_dep_error_t
    check_mask(audit_t *a, const sg_act_mask_t *limit, bool known,
               unsigned mask, shell_source_span_t site, unsigned ordinal) {
  if (!known || ((limit->required | limit->forbidden) & ~0777u) ||
      (limit->required & limit->forbidden))
    return SHELL_DEP_EUNMODELED;
  if (((limit->required & ~mask) || (limit->forbidden & mask)) &&
      a->result.finding == SG_ACT_CLEAR) {
    note(a, SG_ACT_MASK, site, ordinal);
    a->result.observed_mask = mask;
  }
  return SHELL_DEP_OK;
}
static SHELL_NONNULL(1, 2, 3) shell_dep_error_t
    place_match(const sg_act_place_t *q, const sg_act_path_t *path,
                bool *match) {
  size_t n = q->root.length;
  if (!n || !q->root.data || !valid_path_components(q->root.data, n, true))
    return SHELL_DEP_EUNMODELED;
  *match = path->length == n || (q->descendants && path->length > n &&
                                 (n == 1 || path_byte(path, n) == '/'));
  for (size_t i = 0; *match && i < n; i++)
    if (path_byte(path, i) != (unsigned char)q->root.data[i])
      *match = false;
  return SHELL_DEP_OK;
}
static SHELL_NONNULL(1, 2, 3) shell_dep_error_t
    check_create(audit_t *a, const shell_act_request_t *r,
                 const sg_act_selection_t *form,
                 sg_effect_operand_bytes_t cwd) {
  const sg_act_create_t *q = form->create;
  if (!q->fields || !form->writes_known || (q->fields & ~form->write_fields) ||
      ((q->requested | q->required | q->forbidden) & ~0777u) ||
      (q->required & q->forbidden))
    return SHELL_DEP_EUNMODELED;
  for (unsigned mask = q->fields; mask; mask &= mask - 1u) {
    unsigned j = shell_ctz64(mask);
    if (q->where) {
      sg_act_path_t path;
      bool match;
      if (!sg_act_path_resolve(r, j, cwd, &path))
        return SHELL_DEP_EUNMODELED;
      shell_dep_error_t st = place_match(q->where, &path, &match);
      if (st)
        return st;
      if (!match)
        continue;
    }
    if (!r->mask_known)
      return SHELL_DEP_EUNMODELED;
    unsigned mode = q->requested & ~r->mask;
    if (((mode & q->forbidden) || (q->required & ~mode)) &&
        a->result.finding == SG_ACT_CLEAR) {
      note(a, SG_ACT_CREATE_MODE, r->site, r->ordinal);
      a->result.output_field = j + 1;
      a->result.observed_mask = r->mask;
      a->result.projected_mode = mode;
    }
  }
  return SHELL_DEP_OK;
}
static shell_dep_error_t audit_mask(void *opaque, unsigned mask,
                                    shell_source_span_t site,
                                    unsigned ordinal) {
  audit_t *a = opaque;
  return check_mask(a, a->rule->always_mask, true, mask, site, ordinal);
}
static shell_dep_error_t audit_open(void *opaque, const shell_act_open_t *q,
                                    bool ok) {
  audit_t *a = opaque;
  const sg_act_rule_t *rule = a->rule;
  bool selected_open = rule->open_mask && ok && q->mode != SHELL_ACT_INPUT;
  if (selected_open && rule->protected_open) {
    shell_act_request_t key = {
        .source = q->source, .cwd = q->cwd, .args = {&q->path, 1}};
    sg_act_path_t path;
    if (!sg_act_path_resolve(&key, 0, rule->cwd, &path))
      return SHELL_DEP_EUNMODELED;
    shell_dep_error_t checked =
        place_match(rule->protected_open, &path, &selected_open);
    if (checked)
      return checked;
  }
  if (selected_open) {
    bool clear = a->result.finding == SG_ACT_CLEAR;
    shell_dep_error_t status = check_mask(a, rule->open_mask, q->mask_known,
                                          q->mask, q->site, q->next_request);
    if (status)
      return status;
    if (clear && a->result.finding == SG_ACT_MASK) {
      a->result.open_serial = q->serial;
      a->result.fd = q->dst;
    }
  }
  if (rule->ledger && rule->ledger->revoke_opens && ok &&
      q->mode != SHELL_ACT_INPUT) {
    if (q->worker || a->stage)
      return SHELL_DEP_EUNMODELED;
    sg_ledger_rewrite(a->ledger, q, &a->result);
  }
  if (a->trace && (a->trace->view->opens & (1u << q->dst))) {
    if (q->worker)
      return SHELL_DEP_EUNMODELED;
    if (a->trace->view->open_context) {
      if (!q->cwd.length || !q->mask_known)
        return SHELL_DEP_EUNMODELED;
      shell_dep_error_t ctx =
          sg_trace_put(a->trace, 44, q->source + q->cwd.start, q->cwd.length);
      if (!ctx)
        ctx = sg_trace_put(a->trace, 45, &q->mask, sizeof q->mask);
      if (ctx)
        return ctx;
    }
    unsigned state[] = {q->dst, q->mode, ok};
    shell_dep_error_t st = sg_trace_put(a->trace, 25, state, sizeof state);
    if (st)
      return st;
    st = sg_trace_put(a->trace, 26, q->source + q->path.start, q->path.length);
    if (st)
      return st;
  }
  if (rule->data && a->result.finding == SG_ACT_CLEAR) {
    uint64_t mask =
        q->mode == SHELL_ACT_INPUT ? 0 : rule->data->deny_output_path;
    if (q->mode == SHELL_ACT_INPUT || q->mode == SHELL_ACT_UPDATE)
      mask |= rule->data->deny_input_path;
    uint64_t bad = mask & sg_act_classes(rule->data, q->path);
    if (bad) {
      note(a, SG_ACT_DATA_OPEN, q->site, q->next_request);
      a->result.open_serial = q->serial;
      a->result.classes = bad;
      a->result.origin = q->path;
      a->result.fd = q->dst;
    }
  }
  bool truncates = ok && q->mode == SHELL_ACT_TRUNCATE && rule->check_channels;
  bool workspace =
      q->worker && (rule->workspace_access ||
                    (rule->workspace_outputs && q->mode != SHELL_ACT_INPUT));
  bool track =
      q->worker && rule->disjoint_outputs && q->mode != SHELL_ACT_INPUT;
  /* Reuse the lexical operand resolver, without dispatching a request
   * or treating the redirection target as part of the command argv. */
  shell_act_request_t view = {.cwd = q->cwd,
                              .source = q->source,
                              .site = q->site,
                              .worker = q->worker,
                              .live = q->live,
                              .launch = q->launch,
                              .ordinal = q->next_request,
                              .args = {&q->path, 1}};
  if (rule->flow && rule->flow->invalidate_outputs &&
      q->mode != SHELL_ACT_INPUT) {
    sg_act_selection_t invalid = {
        .flow_role = SG_ACT_INVALIDATE, .keyed = true, .key = q->path};
    shell_dep_error_t st = flow_event(a, &view, &invalid, NULL);
    if (st != SHELL_DEP_OK)
      return st;
  }
  const sg_act_required_open_t *need = rule->required_open;
  bool candidate =
      ok && need && need->mode == q->mode &&
      (!need->site.length || (need->site.start == q->site.start &&
                              need->site.length == q->site.length));
  bool peer = a->stage &&
              (rule->pipeline->exclusive_access ||
               (rule->pipeline->disjoint_writes && q->mode != SHELL_ACT_INPUT));
  bool budget = rule->bound_outputs && q->mode != SHELL_ACT_INPUT;
  if (!rule->check_access && !workspace && !track && !truncates && !budget &&
      !candidate && !peer)
    return SHELL_DEP_OK;
  sg_act_path_t path;
  if (!sg_act_path_resolve(&view, 0, rule->cwd, &path)) {
    if (rule->check_access || workspace || track || budget || candidate || peer)
      return SHELL_DEP_EUNMODELED;
    a->unknown_truncation = true;
    return SHELL_DEP_OK;
  }
  if (peer) {
    bool clear = a->result.finding == SG_ACT_CLEAR;
    shell_dep_error_t st = peer_access(a, q->mode != SHELL_ACT_INPUT, a->stage,
                                       &path, q->site, q->next_request, 0);
    if (st != SHELL_DEP_OK)
      return st;
    if (clear && a->result.finding == SG_ACT_PIPE_CONFLICT)
      a->result.open_serial = q->serial;
  }
  if (candidate) {
    sg_act_path_t wanted = {.field = need->path, .length = need->path.length};
    if (!sg_act_path_compare(&path, &wanted))
      ++a->result.matched_opens;
  }
  if (truncates || budget) {
    unsigned at = 0, limit = a->truncations;
    while (at < limit) {
      unsigned mid = at + (limit - at) / 2;
      if (sg_act_path_compare(&a->truncated[mid].path, &path) < 0)
        at = mid + 1;
      else
        limit = mid;
    }
    if (at == a->truncations ||
        sg_act_path_compare(&a->truncated[at].path, &path)) {
      if (a->truncations == SHELL_ACT_EVENTS)
        return SHELL_DEP_ETRUNC;
      memmove(a->truncated + at + 1, a->truncated + at,
              (a->truncations - at) * sizeof *a->truncated);
      ++a->truncations;
      a->truncated[at].path = path;
      a->truncated[at].serial = 0;
      if (budget && ++a->result.output_keys > rule->output_limit &&
          a->result.finding == SG_ACT_CLEAR) {
        note(a, SG_ACT_OPEN_LIMIT, q->site, q->next_request);
        a->result.open_serial = q->serial;
      }
    }
    if (truncates)
      a->truncated[at].serial = q->serial;
  }
  if (workspace) {
    bool inside;
    shell_dep_error_t status = workspace_output(rule, &view, &path, &inside);
    if (status != SHELL_DEP_OK)
      return status;
    if (!inside && a->result.finding == SG_ACT_CLEAR) {
      note(a, SG_ACT_WORKSPACE_ESCAPE, q->site, q->next_request);
      a->result.open_serial = q->serial;
    }
  }
  if (track) {
    bool conflict;
    unsigned prior;
    shell_dep_error_t write_status =
        sg_act_write(&a->writes, &path, &view, &conflict, &prior);
    if (write_status != SHELL_DEP_OK)
      return write_status;
    a->result.output_count = a->writes.count;
    if (conflict && a->result.finding == SG_ACT_CLEAR) {
      note(a, SG_ACT_OUTPUT_CONFLICT, q->site, q->next_request);
      a->result.other_ordinal = prior;
      a->result.open_serial = q->serial;
    }
  }
  if (!rule->check_access)
    return SHELL_DEP_OK;
  unsigned ops = q->mode == SHELL_ACT_APPEND   ? SG_ACT_APPEND
                 : q->mode == SHELL_ACT_INPUT  ? SG_ACT_READ
                 : q->mode == SHELL_ACT_UPDATE ? SG_ACT_READ | SG_ACT_WRITE
                                               : SG_ACT_WRITE;
  bool clear = a->result.finding == SG_ACT_CLEAR;
  shell_dep_error_t st =
      access_grants(a, &view, &path, 0, ops, rule->grants, rule->grant_count);
  if (clear && a->result.finding != SG_ACT_CLEAR)
    a->result.open_serial = q->serial;
  return st;
}
static shell_dep_error_t footprint(audit_t *a, const shell_act_request_t *r,
                                   sg_act_selection_t f,
                                   const sg_act_rule_t *scope) {
  shell_dep_error_t st;
  bool workspace = r->worker && scope->workspace_access;
  if (f.access && f.access->walk) {

    const sg_act_walk_t *walk = f.access->walk;
    const sg_act_tree_t *tree;
    st = sg_act_tree_select(r, walk, scope->cwd, &tree);
    if (st != SHELL_DEP_OK)
      return st;
    for (size_t i = 0; i < tree->count; ++i) {
      sg_effect_operand_bytes_t key = tree->targets[i];
      if (key.length <= 1 || !valid_path_components(key.data, key.length, true))
        return SHELL_DEP_EUNMODELED;
      sg_act_path_t path = {.field = key, .length = key.length};
      bool clear = a->result.finding == SG_ACT_CLEAR;
      if (a->remaining) {
        if (*a->remaining < key.length)
          return SHELL_DEP_ETRUNC;
        *a->remaining -= key.length;
      }
      if (scope->check_access) {
        st = access_grants(a, r, &path, walk->field, walk->operations,
                           scope->grants, scope->grant_count);
        if (st != SHELL_DEP_OK)
          return st;
      }
      if (workspace || (r->worker && scope->workspace_outputs &&
                        (walk->operations & SG_ACT_WRITE))) {
        bool inside;
        st = workspace_output(scope, r, &path, &inside);
        if (st != SHELL_DEP_OK)
          return st;
        if (!inside && a->result.finding == SG_ACT_CLEAR) {
          note(a, SG_ACT_WORKSPACE_ESCAPE, r->site, r->ordinal);
          a->result.output_field = walk->field;
        }
      }
      if (r->worker && scope->disjoint_outputs &&
          (walk->operations & SG_ACT_WRITE)) {
        bool conflict;
        unsigned prior;
        st = sg_act_write(&a->writes, &path, r, &conflict, &prior);
        if (st != SHELL_DEP_OK)
          return st;
        if (conflict && a->result.finding == SG_ACT_CLEAR) {
          note(a, SG_ACT_OUTPUT_CONFLICT, r->site, r->ordinal);
          a->result.output_field = walk->field;
          a->result.other_ordinal = prior;
        }
      }
      if (clear && a->result.finding != SG_ACT_CLEAR)
        a->result.target = (unsigned)i + 1u;
    }
  }
  if (scope->check_access || workspace ||
      (r->worker && (scope->disjoint_outputs || scope->workspace_outputs))) {
    if (!f.writes_known)
      return SHELL_DEP_EUNMODELED;
    uint32_t selected_fields = f.write_fields;
    if (workspace || scope->check_access) {
      if (!f.access)
        return SHELL_DEP_EUNMODELED;
      selected_fields |=
          f.access->reads | f.access->metadata | f.access->removals;
    }
    for (uint32_t bits = selected_fields; bits; bits &= bits - 1u) {
      unsigned index = shell_ctz64(bits);
      sg_act_path_t path;
      if (!sg_act_path_resolve(r, index, scope->cwd, &path))
        return SHELL_DEP_EUNMODELED;
      if (a->remaining) {
        if (*a->remaining < path.length)
          return SHELL_DEP_ETRUNC;
        *a->remaining -= path.length;
      }
      unsigned mask = 1u << index;
      if (scope->check_access) {
        unsigned ops = ((f.access->reads & mask) ? SG_ACT_READ : 0) |
                       ((f.write_fields & mask) ? SG_ACT_WRITE : 0) |
                       ((f.access->metadata & mask) ? SG_ACT_METADATA : 0) |
                       ((f.access->removals & mask) ? SG_ACT_REMOVE : 0);
        st = access_grants(a, r, &path, index + 1u, ops, scope->grants,
                           scope->grant_count);
        if (st != SHELL_DEP_OK)
          return st;
      }
      if (!r->worker)
        continue;
      if (workspace || (scope->workspace_outputs && (f.write_fields & mask))) {
        bool inside;
        st = workspace_output(scope, r, &path, &inside);
        if (st != SHELL_DEP_OK)
          return st;
        if (!inside && a->result.finding == SG_ACT_CLEAR) {
          note(a, SG_ACT_WORKSPACE_ESCAPE, r->site, r->ordinal);
          a->result.output_field = index + 1u;
        }
      }
      if (!scope->disjoint_outputs || !(f.write_fields & (1u << index)))
        continue;
      bool conflict;
      unsigned prior;
      st = sg_act_write(&a->writes, &path, r, &conflict, &prior);
      if (st != SHELL_DEP_OK)
        return st;
      if (conflict && a->result.finding == SG_ACT_CLEAR) {
        note(a, SG_ACT_OUTPUT_CONFLICT, r->site, r->ordinal);
        a->result.other_ordinal = prior;
        a->result.output_field = index + 1u;
      }
    }
    a->result.output_count = a->writes.count;
  }

  return SHELL_DEP_OK;
}
static shell_dep_error_t check_patterns(audit_t *a,
                                        const shell_act_request_t *r,
                                        const sg_act_selection_t *form,
                                        unsigned begin, unsigned end,
                                        uint64_t helper) {
  if (!a->rule->check_globs)
    return SHELL_DEP_OK;
  bool seen = false;
  unsigned total = 0;
  if (end <= begin || form->footer >= end - begin)
    return SHELL_DEP_EUNMODELED;
  if (form->marker) {
    if (form->marker >= end - begin - form->footer ||
        begin + form->marker > r->args.count)
      return SHELL_DEP_EUNMODELED;
    shell_source_span_t marker = r->args.fields[begin + form->marker - 1u];
    if (marker.length != 2 || memcmp(r->source + marker.start, "--", 2))
      return SHELL_DEP_EUNMODELED;
  }
  for (unsigned j = 0; j < r->glob_count; ++j) {
    const shell_act_glob_t *g = r->globs + j;
    if (g->count && g->first < begin && g->first + g->count > begin)
      return SHELL_DEP_EUNMODELED;
    if (g->first < begin || g->first >= end || !form->destructive)
      continue;
    seen = true;
    if (g->first + g->count > end - 1u - form->footer &&
        a->result.finding == SG_ACT_CLEAR) {
      note(a, SG_ACT_PATTERN_WINDOW, r->site, r->ordinal);
      a->result.pattern = g->pattern;
      a->result.helper = helper;
    }
    if (form->marker && g->first < begin + form->marker &&
        g->first + g->count >= begin + form->marker)
      return SHELL_DEP_EUNMODELED;
    if (form->dash_sensitive &&
        (!form->marker || g->first < begin + form->marker))
      for (unsigned k = 0; k < g->matches; ++k) {
        shell_source_span_t field = r->args.fields[g->first + k];
        if (field.length && r->source[field.start] == '-' &&
            a->result.finding == SG_ACT_CLEAR) {
          note(a, SG_ACT_PATTERN_OPTION, r->site, r->ordinal);
          a->result.output_field = g->first + k + 1u - begin;
          a->result.pattern = g->pattern;
          a->result.helper = helper;
        }
      }
    total += g->matches;
    if (((form->pattern_limit && g->matches > form->pattern_limit) ||
         (a->rule->match_budget && total > a->rule->match_budget)) &&
        a->result.finding == SG_ACT_CLEAR) {
      note(a, SG_ACT_PATTERN_LIMIT, r->site, r->ordinal);
      a->result.pattern = g->pattern;
      a->result.helper = helper;
    }
    if (g->action == SHELL_ACT_OMITTED && form->empty_safe)
      continue;
    if (g->action != SHELL_ACT_MATCHED && a->result.finding == SG_ACT_CLEAR) {
      note(a, SG_ACT_UNMATCHED, r->site, r->ordinal);
      a->result.pattern = g->pattern;
      a->result.helper = helper;
    }
  }
  if (form->destructive && form->require_pattern && !seen &&
      a->result.finding == SG_ACT_CLEAR) {
    note(a, SG_ACT_PATTERN_MISSING, r->site, r->ordinal);
    a->result.helper = helper;
  }
  return SHELL_DEP_OK;
}
static bool permits_byte(const sg_act_outcomes_t *, unsigned char);
static bool counter_site(const sg_act_counter_t *q,
                         const shell_act_iteration_t *v) {
  return !q->site.length ||
         (v->site.start == q->site.start && v->site.length == q->site.length);
}
static void counter_note(audit_t *a, const shell_act_iteration_t *v,
                         unsigned ordinal, unsigned pass,
                         sg_act_finding_t why) {
  if (a->result.finding != SG_ACT_CLEAR)
    return;
  note(a, why, v->site, ordinal);
  a->result.counter_owner = v->owner;
  a->result.counter_pass = pass;
  a->result.counter_value = v->index;
}
static shell_dep_error_t
counter_event(void *opaque, const shell_act_iteration_t *v,
              shell_arithmetic_for_phase_t phase,
              const shell_arithmetic_for_result_t *value, unsigned ordinal) {
  audit_t *a = opaque;
  const sg_act_counter_t *q = a->rule->counter;
  if (!counter_site(q, v))
    return SHELL_DEP_OK;
  if (phase == SHELL_ARITH_FOR_INITIALIZE)
    ++a->result.counted_loops;
  if (phase == SHELL_ARITH_FOR_CONDITION && !value->value && !v->pass &&
      q->require_body)
    counter_note(a, v, ordinal, 0, SG_ACT_COUNTER_TRIPS);
  if (phase == SHELL_ARITH_FOR_CONDITION && !value->value && q->finish_at) {
    if (!v->measured)
      return SHELL_DEP_EUNMODELED;
    if (v->index != q->finish)
      counter_note(a, v, ordinal, v->pass, SG_ACT_COUNTER_FINAL);
  }
  if (phase == SHELL_ARITH_FOR_CONDITION && q->pure_guard && v->guard_writes)
    counter_note(a, v, ordinal, v->pass + 1, SG_ACT_COUNTER_GUARD);
  if (phase == SHELL_ARITH_FOR_ADVANCE && q->exact_advance) {
    if (!v->previous_measured || !v->measured)
      return SHELL_DEP_EUNMODELED;
    if (v->advance_writes != 1 || !value->store ||
        value->update.name_length != v->counter.length ||
        memcmp(value->update.name, a->bank + v->counter.start,
               v->counter.length) ||
        (q->advance > 0 && v->previous_index > INT64_MAX - q->advance) ||
        (q->advance < 0 && v->previous_index < INT64_MIN - q->advance) ||
        v->index != v->previous_index + q->advance)
      counter_note(a, v, ordinal, v->pass, SG_ACT_COUNTER_ADVANCE);
  }
  if (q->sweep && phase == SHELL_ARITH_FOR_CONDITION) {
    unsigned count = v->invocation.count;
    if (!value->value) {
      if (v->pass != count)
        counter_note(a, v, ordinal, v->pass, SG_ACT_COUNTER_SWEEP);
    } else if (v->pass >= count || !v->measured ||
               v->index !=
                   (int64_t)(q->reverse_sweep ? count - 1 - v->pass : v->pass) +
                       q->one_based)
      counter_note(a, v, ordinal, v->pass + 1, SG_ACT_COUNTER_SWEEP);
  }
  if (q->sparse_sweep && phase == SHELL_ARITH_FOR_CONDITION) {
    if (!v->domain_known)
      return SHELL_DEP_EUNMODELED;
    if (!v->domain_stable ||
        (!value->value && v->pass != v->watched_population) ||
        (value->value && (v->pass >= v->watched_population ||
                          (v->pass && v->index <= v->previous_index))))
      counter_note(a, v, ordinal, v->pass + (value->value != 0),
                   SG_ACT_COUNTER_SPARSE);
  }
  if (a->trace &&
      (a->trace->view->counter_steps || a->trace->view->counter_values)) {
    unsigned char stamp[] = {(unsigned char)phase,
                             phase == SHELL_ARITH_FOR_CONDITION &&
                                 value->value};
    shell_dep_error_t err = sg_trace_put(a->trace, 71, stamp, sizeof stamp);
    if (err)
      return err;
    if (a->trace->view->counter_values) {
      if (!v->measured)
        return SHELL_DEP_EUNMODELED;
      err = sg_trace_put(a->trace, 72, &v->index, sizeof v->index);
      if (err)
        return err;
    }
  }
  if (phase != SHELL_ARITH_FOR_CONDITION || !value->value)
    return SHELL_DEP_OK;
  if (!v->measured)
    return SHELL_DEP_EUNMODELED;
  if (q->name.length &&
      (v->counter.length != q->name.length ||
       memcmp(a->bank + v->counter.start, q->name.data, q->name.length)))
    counter_note(a, v, ordinal, v->pass + 1, SG_ACT_COUNTER_NAME);
  if (q->bounded && (v->index < q->low || v->index > q->high))
    counter_note(a, v, ordinal, v->pass + 1, SG_ACT_COUNTER_RANGE);
  if (!v->pass && q->start_at && v->index != q->start)
    counter_note(a, v, ordinal, 1, SG_ACT_COUNTER_PROGRESS);
  if (v->pass && q->stride) {
    if (!v->previous_measured)
      return SHELL_DEP_EUNMODELED;
    if ((q->step > 0 && v->previous_index > INT64_MAX - q->step) ||
        (q->step < 0 && v->previous_index < INT64_MIN - q->step) ||
        v->index != v->previous_index + q->step)
      counter_note(a, v, ordinal, v->pass + 1, SG_ACT_COUNTER_PROGRESS);
  }
  if (v->pass + 1 > a->result.peak_trips)
    a->result.peak_trips = v->pass + 1;
  if (q->trip_limit && v->pass >= q->trip_limit)
    counter_note(a, v, ordinal, v->pass + 1, SG_ACT_COUNTER_TRIPS);
  if ((q->ready & ~a->result.state) || (q->forbidden & a->result.state))
    counter_note(a, v, ordinal, v->pass + 1, SG_ACT_COUNTER_STATE);
  if (q->restore_state)
    a->counter_entry_state[v->owner] = a->result.state;
  ++a->result.counted_bodies;
  return SHELL_DEP_OK;
}
static bool same_owner(const sg_act_pass_t *rule,
                       const shell_act_iteration_t *visit) {
  return visit->site.start == rule->site.start &&
         visit->site.length == rule->site.length;
}
static void audit_list(void *opaque, const char *s,
                       const shell_act_iteration_t *list, unsigned ordinal) {
  audit_t *a = opaque;
  const sg_act_pass_t *rule = a->rule->pass;
  sg_effect_operand_bytes_t name = rule->whole_array;
  if (same_owner(rule, list) && name.length &&
      (list->array.length != name.length ||
       memcmp(s + list->array.start, name.data, name.length) ||
       list->extent != list->population))
    note(a, SG_ACT_PASS_DOMAIN, list->site, ordinal);
}
static void settle(audit_t *a, unsigned ordinal) {
  uint32_t done = a->result.input_mask;
  uint32_t prefix = done & ~(done + 1u);
  uint32_t pending = prefix & ~a->result.retired_mask;
  if (pending && a->result.finding == SG_ACT_CLEAR) {
    unsigned j = shell_ctz64(pending);
    a->result.gap_field = j + 1u;
    note(a, SG_ACT_INPUT_PENDING, a->inputs->fields[j], ordinal);
  }
}
static void check_pledges(audit_t *, shell_source_span_t, unsigned);
static void close_pass(void *opaque, const shell_act_iteration_t *visit,
                       unsigned worker, unsigned ordinal,
                       act_completion_t completion) {
  (void)completion;
  audit_t *a = opaque;
  const sg_act_pass_t *rule = a->rule->pass;
  const sg_act_counter_t *counter = a->rule->counter;
  if (counter && visit->counted && counter_site(counter, visit) &&
      a->counted_credit[visit->id] < counter->minimum_credit)
    counter_note(a, visit, ordinal, visit->pass, SG_ACT_COUNTER_CREDIT);
  if (counter && visit->counted && counter_site(counter, visit) &&
      (counter->exhaust || counter->finish_at || counter->sweep ||
       counter->sparse_sweep) &&
      completion.reason != ACT_FALLTHROUGH &&
      !(completion.reason == ACT_CONTINUING && completion.levels == 1))
    counter_note(a, visit, ordinal, visit->pass, SG_ACT_COUNTER_EARLY);
  if (counter && visit->counted && counter_site(counter, visit) &&
      counter->forward_failure && a->counter_failure[visit->id] &&
      (!completion.byte ||
       completion.forwarded != a->counter_failure[visit->id]))
    counter_note(a, visit, ordinal, visit->pass, SG_ACT_COUNTER_MASKED);

  if (counter && visit->counted && counter_site(counter, visit) &&
      counter->settled_facts) {
    unsigned j = 0;
    for (; j < a->ledger->count; ++j) {
      const sg_resource_slot_t *row = a->ledger->rows + j;
      if (key_equal(a->bank, row->key, visit->counter_value) &&
          (row->facts & counter->settled_facts) == counter->settled_facts)
        break;
    }
    if (j == a->ledger->count)
      counter_note(a, visit, ordinal, visit->pass, SG_ACT_COUNTER_UNSETTLED);
  }

  if (counter && visit->counted && counter_site(counter, visit) &&
      ((a->counter_entry_state[visit->owner] ^ a->result.state) &
       counter->restore_state))
    counter_note(a, visit, ordinal, visit->pass, SG_ACT_COUNTER_STATE);
  if (counter && visit->counted && counter_site(counter, visit) && a->trace &&
      !a->trace->error) {
    const sg_act_view_t *view = a->trace->view;
    if (view->counter_exits) {
      unsigned stamp[] = {(unsigned)completion.reason, completion.levels,
                          completion.byte};
      a->trace->error = sg_trace_put(a->trace, 73, stamp, sizeof stamp);
    }
    if (!a->trace->error && view->counter_work) {
      unsigned stamp[] = {a->counted_attempts[visit->id],
                          a->counted_credit[visit->id]};
      a->trace->error = sg_trace_put(a->trace, 74, stamp, sizeof stamp);
    }
  }
  if (counter && counter->preserve_body && visit->counted &&
      counter_site(counter, visit) && visit->counter_touched)
    counter_note(a, visit, ordinal, visit->pass, SG_ACT_COUNTER_OVERWRITE);
  if (a->rule->exit_rule && a->rule->exit_rule->before_pass &&
      (completion.reason == ACT_FALLTHROUGH ||
       completion.reason == ACT_BREAKING ||
       completion.reason == ACT_CONTINUING))
    check_pledges(a, visit->site, ordinal);
  if (a->rule->ledger)
    sg_ledger_expire(a->ledger, 0, visit->id, visit->site, &a->result);
  if (!rule)
    return;
  if (same_owner(rule, visit)) {
    ++a->result.completed_passes;
    if (rule->settle_prefix && a->result.finding == SG_ACT_CLEAR) {
      settle(a, ordinal);
      if (a->result.finding != SG_ACT_CLEAR)
        a->result.pass_id = visit->id;
    }
    if (rule->whole_array.length &&
        (!visit->array.length ||
         (visit->pass < visit->extent && completion.reason != ACT_FALLTHROUGH &&
          !(completion.reason == ACT_CONTINUING && completion.levels == 1u))) &&
        a->result.finding == SG_ACT_CLEAR) {
      note(a, SG_ACT_PASS_DOMAIN, visit->site, ordinal);
      a->result.pass_id = visit->id;
    }
    if (rule->balance_body && a->top[worker] &&
        a->result.finding == SG_ACT_CLEAR) {
      const saved_t *top = &a->stack[a->top[worker] - 1u];
      if (top->pass == visit->id) {
        note(a, SG_ACT_PASS_BALANCE, top->site, top->ordinal);
        a->result.pass_id = visit->id;
      }
    }
  }
  unsigned count =
      rule->success_minimum ? a->successes[visit->id] : a->events[visit->id];
  if (same_owner(rule, visit) && count < rule->minimum &&
      a->result.finding == SG_ACT_CLEAR) {
    note(a, SG_ACT_PASS_MISSING, visit->site, ordinal);
    a->result.pass_id = visit->id;
  }
}
static unsigned selected_pass(const sg_act_pass_t *rule,
                              const shell_act_request_t *r) {
  const shell_act_iteration_t *v = r->iteration;
  while (v && !same_owner(rule, v))
    v = v->outer;
  return v ? v->id : 0;
}
static bool pass_field(const shell_act_request_t *r, unsigned n,
                       shell_source_span_t expected, bool origin) {
  if (!n)
    return true;
  if (n > r->args.count)
    return false;
  shell_source_span_t actual = r->args.fields[n - 1];
  return key_equal(r->source, expected, actual) &&
         (!origin || actual.start == expected.start);
}
static shell_dep_error_t counter_request(audit_t *a,
                                         const shell_act_request_t *owner,
                                         const shell_act_request_t *r,
                                         const sg_act_selection_t *f) {
  const sg_act_counter_t *q = a->rule->counter;
  const shell_act_iteration_t *v = owner->iteration;
  if (q->descendants)
    while (v && (!v->counted || !counter_site(q, v)))
      v = v->outer;
  if (!v || !v->counted || !counter_site(q, v)) {
    if (q->exclusive)
      note(a, SG_ACT_COUNTER_OUTSIDE, r->site, r->ordinal);
    return SHELL_DEP_OK;
  }
  if (q->input_field) {
    unsigned base = q->one_based ? 1u : 0u;
    if (v->index < (int64_t)base ||
        (uint64_t)v->index - base >= v->invocation.count ||
        !pass_field(r, q->input_field,
                    v->invocation.fields[(unsigned)v->index - base], q->origin))
      counter_note(a, v, r->ordinal, v->pass, SG_ACT_COUNTER_INPUT);
  }
  if (q->cell_field) {
    if (!v->watched_array.length)
      return SHELL_DEP_EUNMODELED;
    if (!v->present ||
        !pass_field(r, q->cell_field, v->watched_cell, q->origin))
      counter_note(a, v, r->ordinal, v->pass, SG_ACT_COUNTER_CELL);
  }
  if (q->current_cell) {
    if (!v->watched_array.length)
      return SHELL_DEP_EUNMODELED;
    if (!shell_act_counter_cell_current(owner, v))
      counter_note(a, v, r->ordinal, v->pass, SG_ACT_COUNTER_REVISED);
  }
  if ((q->same_activation && owner->activation != v->activation) ||
      (q->same_shell &&
       (owner->stage || owner->worker != v->worker ||
        (owner->child ? owner->child->identity : 0) != v->child)))
    counter_note(a, v, r->ordinal, v->pass, SG_ACT_COUNTER_SCOPE);
  if (q->credit && f->alternative)
    return SHELL_DEP_EUNMODELED;
  if (q->stop_on_credit && a->counted_credit[v->id])
    counter_note(a, v, r->ordinal, v->pass, SG_ACT_COUNTER_RETRY);
  if (q->retry_after) {
    if (!f->keyed || !f->key.length || f->alternative)
      return SHELL_DEP_EUNMODELED;
    if (a->counted_attempts[v->id] &&
        (!permits_byte(q->retry_after, a->counter_retry[v->id].byte) ||
         !key_equal(a->bank, a->counter_retry[v->id].key, f->key)))
      counter_note(a, v, r->ordinal, v->pass, SG_ACT_COUNTER_RETRY);
    a->counter_retry[v->id].key = f->key;
    a->counter_retry[v->id].byte = f->raw;
  }
  unsigned attempts = ++a->counted_attempts[v->id];
  if (q->attempts && attempts > q->attempts)
    counter_note(a, v, r->ordinal, v->pass, SG_ACT_COUNTER_LIMIT);
  if (permits_byte(q->credit, f->raw))
    ++a->counted_credit[v->id];
  if (q->forward_failure) {
    if (owner != r || f->alternative)
      return SHELL_DEP_EUNMODELED;
    if (f->raw && !a->counter_failure[v->id])
      a->counter_failure[v->id] = r->ordinal + 1;
  }
  if (a->trace &&
      (a->trace->view->counter_outcomes || a->trace->view->counter_keys)) {
    if (f->alternative)
      return SHELL_DEP_EUNMODELED;
    unsigned stamp[] = {v->pass, attempts, f->raw, owner != r};
    shell_dep_error_t err = sg_trace_put(a->trace, 75, stamp, sizeof stamp);
    if (err)
      return err;
    if (a->trace->view->counter_keys) {
      if (!f->keyed)
        return SHELL_DEP_EUNMODELED;
      err = sg_trace_put(a->trace, 76, a->bank + f->key.start, f->key.length);
      if (err)
        return err;
    }
  }
  if (q->key_is_counter && !f->keyed)
    return SHELL_DEP_EUNMODELED;
  if (q->key_is_counter && !key_equal(a->bank, v->counter_value, f->key))
    counter_note(a, v, r->ordinal, v->pass, SG_ACT_COUNTER_KEY);
  if (q->current && !shell_act_counter_current(owner, v))
    counter_note(a, v, r->ordinal, v->pass, SG_ACT_COUNTER_STALE);
  return SHELL_DEP_OK;
}
static shell_dep_error_t pass_event(audit_t *a,
                                    const shell_act_request_t *owner,
                                    const shell_act_request_t *r,
                                    const sg_act_selection_t *form) {
  const sg_act_pass_t *rule = a->rule->pass;
  const shell_act_iteration_t *visit = r->iteration;
  if (form->pass_event && a->rule->counter) {
    shell_dep_error_t st = counter_request(a, owner, r, form);
    if (st)
      return st;
  }
  if (!rule || !form->pass_event)
    return SHELL_DEP_OK;
  if (rule->descendants)
    while (visit && !same_owner(rule, visit))
      visit = visit->outer;
  if (!visit || visit->guard || !same_owner(rule, visit)) {
    if (rule->exclusive)
      note(a, SG_ACT_PASS_OUTSIDE, r->site, r->ordinal);
    return SHELL_DEP_OK;
  }
  if (rule->current_cell &&
      (!visit->array.length || !shell_act_cell_current(owner, visit)) &&
      a->result.finding == SG_ACT_CLEAR) {
    note(a, SG_ACT_PASS_STALE, r->site, r->ordinal);
    a->result.pass_id = visit->id;
  }
  if ((rule->element_field || rule->subscript_field) &&
      (!visit->array.length ||
       !pass_field(r, rule->element_field, visit->element, rule->cell_origin) ||
       !pass_field(r, rule->subscript_field, visit->subscript,
                   rule->cell_origin)) &&
      a->result.finding == SG_ACT_CLEAR) {
    note(a, SG_ACT_PASS_ELEMENT, r->site, r->ordinal);
    a->result.pass_id = visit->id;
  }
  if (rule->same_item) {
    if (!form->keyed || !visit->name.length)
      return SHELL_DEP_EUNMODELED;
    if (!key_equal(r->source, visit->item, form->key) &&
        a->result.finding == SG_ACT_CLEAR) {
      note(a, SG_ACT_PASS_KEY, r->site, r->ordinal);
      a->result.pass_id = visit->id;
    }
  }
  if (!form->raw)
    ++a->successes[visit->id];
  unsigned total = ++a->events[visit->id];
  if (total > a->result.peak_events)
    a->result.peak_events = total;
  if (rule->bounded && total > rule->maximum &&
      a->result.finding == SG_ACT_CLEAR) {
    note(a, SG_ACT_PASS_LIMIT, r->site, r->ordinal);
    a->result.pass_id = visit->id;
  }
  return SHELL_DEP_OK;
}
static int attempt_order(const char *s, attempt_t left, attempt_t right) {
  if (left.family != right.family)
    return left.family < right.family ? -1 : 1;
  if (left.key.length != right.key.length)
    return left.key.length < right.key.length ? -1 : 1;
  return memcmp(s + left.key.start, s + right.key.start, left.key.length);
}
static shell_dep_error_t record_attempt(audit_t *a,
                                        const shell_act_request_t *r,
                                        const sg_act_attempt_t *form) {
  if (!a->rule->check_attempts || !form)
    return SHELL_DEP_OK;
  if (!form->family || !form->field || form->field > r->args.count)
    return SHELL_DEP_EUNMODELED;
  attempt_t item = {.family = form->family,
                    .key = r->args.fields[form->field - 1],
                    .ordinal = r->ordinal};
  if (!item.key.length)
    return SHELL_DEP_EUNMODELED;
  if (form->domain || form->token) {
    if (!form->domain || !form->token || form->token > r->args.count)
      return SHELL_DEP_EUNMODELED;
    item.domain = form->domain;
    item.token = r->args.fields[form->token - 1];
    if (!item.token.length)
      return SHELL_DEP_EUNMODELED;
  }
  ++a->result.attempts;
  unsigned lo = 0, hi = a->result.distinct_attempts;
  while (lo < hi) {
    unsigned mid = lo + (hi - lo) / 2;
    int cmp = attempt_order(r->source, item, a->inventory[mid]);
    if (!cmp) {
      attempt_t *prior = a->inventory + mid;
      if (form->idempotent) {
        /* Any incompatible history destroys the common-token proof. */
        if (prior->domain != item.domain ||
            !key_equal(r->source, prior->token, item.token))
          prior->domain = 0;
        return SHELL_DEP_OK;
      }
      if (item.domain && item.domain == prior->domain &&
          key_equal(r->source, item.token, prior->token))
        return SHELL_DEP_OK;
      if (a->result.finding == SG_ACT_CLEAR) {
        note(a, SG_ACT_RETRY, r->site, r->ordinal);
        a->result.other_ordinal = a->inventory[mid].ordinal;
      }
      return SHELL_DEP_OK;
    }
    if (cmp < 0)
      hi = mid;
    else
      lo = mid + 1;
  }
  memmove(a->inventory + lo + 1, a->inventory + lo,
          (a->result.distinct_attempts - lo) * sizeof item);
  a->inventory[lo] = item;
  ++a->result.distinct_attempts;
  if (a->rule->bound_distinct &&
      a->result.distinct_attempts > a->rule->distinct_limit)
    note(a, SG_ACT_DISTINCT_LIMIT, r->site, r->ordinal);
  return SHELL_DEP_OK;
}
static const shell_act_decision_t *governing(const shell_act_request_t *r,
                                             shell_source_span_t site) {
  const shell_act_decision_t *d = r->decision;
  if (site.length)
    while (d && (d->site.start != site.start || d->site.length != site.length))
      d = d->outer;
  return d;
}
static bool owns_call(const shell_act_call_t *call, unsigned id) {
  for (; call; call = call->caller)
    if (call->identity == id)
      return true;
  return false;
}
static shell_dep_error_t flow_event(audit_t *a, const shell_act_request_t *r,
                                    const sg_act_selection_t *f,
                                    const shell_act_search_t *helper) {
  bool delegated = helper != NULL;
  const sg_act_flow_t *rule = a->rule->flow;
  if (rule && rule->owner_field && (!rule->owner_name.length || !rule->keyed))
    return SHELL_DEP_EUNMODELED;
  if (!rule || f->flow_role == SG_ACT_NO_FLOW)
    return SHELL_DEP_OK;
  if (rule->keyed && (!f->keyed || !f->key.length))
    return SHELL_DEP_EUNMODELED;
  shell_source_span_t key = rule->keyed ? f->key : (shell_source_span_t){0};
  sg_act_path_t wanted = {.field = {r->source + key.start, key.length},
                          .length = key.length};
  if (rule->lexical) {
    if (!rule->keyed)
      return SHELL_DEP_EUNMODELED;
    shell_act_request_t view = {
        .source = r->source, .cwd = r->cwd, .args = {&key, 1}};
    sg_effect_operand_bytes_t base =
        helper ? (sg_effect_operand_bytes_t){helper->directory,
                                             helper->directory_length}
               : a->rule->cwd;
    if (!sg_act_path_resolve(&view, 0, base, &wanted))
      return SHELL_DEP_EUNMODELED;
  }
  unsigned lo = 0, hi = a->evidence_count;
  bool equal = false;
  while (lo < hi) {
    unsigned mid = lo + (hi - lo) / 2u;
    const evidence_t *record = a->evidence + mid;
    sg_act_path_t known = {
        .base = record->base,
        .field = {r->source + record->key.start, record->key.length},
        .length = record->key.length + record->base.length +
                  (record->base.length > 1u)};
    int cmp = r->worker != record->worker
                  ? (r->worker < record->worker ? -1 : 1)
                  : sg_act_path_compare(&wanted, &known);
    if (!cmp) {
      lo = mid;
      equal = true;
      break;
    }
    if (cmp <= 0)
      hi = mid;
    else
      lo = mid + 1;
  }
  evidence_t *previous = a->evidence + lo;
  if (!equal) {
    if (f->flow_role == SG_ACT_INVALIDATE)
      return SHELL_DEP_OK;
    if (f->flow_role != SG_ACT_PRODUCE) {
      note(a, SG_ACT_FLOW_MISSING, r->site, r->ordinal);
      return SHELL_DEP_OK;
    }
    memmove(previous + 1, previous,
            (a->evidence_count - lo) * sizeof *previous);
    ++a->evidence_count;
    *previous = (evidence_t){0};
  }
  unsigned owner = 0;
  if (rule->owner_name.length && f->flow_role != SG_ACT_INVALIDATE) {
    const shell_act_call_t *frame = r->call;
    while (frame && (frame->name.length != rule->owner_name.length ||
                     memcmp(r->source + frame->name.start,
                            rule->owner_name.data, frame->name.length)))
      frame = frame->caller;
    if (!frame ||
        (f->flow_role == SG_ACT_CONSUME && previous->owner != frame->identity))
      note(a, SG_ACT_FLOW_SCOPE, r->site, r->ordinal);
    if (frame)
      owner = frame->identity;
    if (frame && rule->owner_field) {
      bool matches = rule->owner_field <= frame->entry.count;
      if (matches && rule->lexical) {
        shell_act_request_t view = {
            .source = r->source, .args = frame->entry, .cwd = frame->cwd};
        sg_act_path_t entry;
        if (!sg_act_path_resolve(&view, rule->owner_field - 1u, a->rule->cwd,
                                 &entry))
          return SHELL_DEP_EUNMODELED;
        matches = !sg_act_path_compare(&wanted, &entry);
      } else if (matches)
        matches = key_equal(r->source, key,
                            frame->entry.fields[rule->owner_field - 1u]);
      if (!matches)
        note(a, SG_ACT_FLOW_SCOPE, r->site, r->ordinal);
    }
  }
  const shell_act_decision_t *decision =
      (rule->guarded || rule->compared) ? governing(r, rule->guard_site) : NULL;
  if (f->flow_role != SG_ACT_CONSUME && previous->pending)
    note(a, SG_ACT_FLOW_UNHANDLED, previous->site, previous->ordinal);
  if (f->flow_role == SG_ACT_INVALIDATE) {
    previous->known = false;
    return SHELL_DEP_OK;
  }
  if (f->flow_role == SG_ACT_PRODUCE) {
    *previous = (evidence_t){.known = true,
                             .site = r->site,
                             .pending = rule->require_handler &&
                                        (rule->accepted.bits[f->raw / 64u] &
                                         (UINT64_C(1) << (f->raw % 64u))),
                             .worker = r->worker,
                             .key = key,
                             .ordinal = r->ordinal,
                             .raw = f->raw};
    previous->base = wanted.base;
    previous->delegated = delegated;
    previous->shell = r->child ? r->child->identity : 0;
    previous->owner = owner;
    previous->activation = r->activation;
    previous->iteration = r->iteration ? r->iteration->id : 0;
  } else if (!previous->known)
    note(a, SG_ACT_FLOW_MISSING, r->site, r->ordinal);
  else if (rule->saved_dispatch &&
           (previous->delegated || !r->dispatch ||
            !r->dispatch->saved_subject ||
            r->dispatch->saved_source != previous->ordinal + 1u)) {
    if (a->result.finding == SG_ACT_CLEAR)
      a->result.other_ordinal = previous->ordinal;
    note(a, SG_ACT_FLOW_DISPATCH, r->site, r->ordinal);
  } else if (rule->compared && (previous->delegated || !decision ||
                                decision->positive == rule->negative_side ||
                                decision->compared != previous->ordinal + 1u)) {
    if (a->result.finding == SG_ACT_CLEAR)
      a->result.other_ordinal = previous->ordinal;
    note(a, SG_ACT_FLOW_DISPATCH, r->site, r->ordinal);
  } else if (rule->guarded && (previous->delegated || !decision ||
                               decision->producer != previous->ordinal + 1u)) {
    if (a->result.finding == SG_ACT_CLEAR)
      a->result.other_ordinal = previous->ordinal;
    note(a, SG_ACT_FLOW_DISPATCH, r->site, r->ordinal);
  } else if (rule->forwarded_dispatch &&
             (previous->delegated || !r->dispatch ||
              !r->dispatch->status_subject ||
              r->dispatch->forwarded != previous->ordinal + 1u))
    note(a, SG_ACT_FLOW_DISPATCH, r->site, r->ordinal);
  else if (rule->dispatched &&
           (previous->delegated || !r->dispatch ||
            !r->dispatch->status_subject ||
            r->dispatch->producer != previous->ordinal + 1u))
    note(a, SG_ACT_FLOW_DISPATCH, r->site, r->ordinal);
  else if (rule->same_pass && (!r->iteration || !r->iteration->id ||
                               r->iteration->id != previous->iteration))
    note(a, SG_ACT_FLOW_SCOPE, r->site, r->ordinal);
  else if (rule->live_owner && !owns_call(r->call, previous->activation))
    note(a, SG_ACT_FLOW_SCOPE, r->site, r->ordinal);
  else if (rule->same_shell &&
           previous->shell != (r->child ? r->child->identity : 0u)) {
    if (a->result.finding == SG_ACT_CLEAR)
      a->result.other_ordinal = previous->ordinal;
    note(a, SG_ACT_FLOW_SCOPE, r->site, r->ordinal);
  } else if (rule->same_activation && previous->activation != r->activation)
    note(a, SG_ACT_FLOW_SCOPE, r->site, r->ordinal);
  else if (!(rule->accepted.bits[previous->raw / 64u] &
             (UINT64_C(1) << (previous->raw % 64u))) &&
           a->result.finding == SG_ACT_CLEAR) {
    note(a, SG_ACT_FLOW_STATUS, r->site, r->ordinal);
    a->result.prior_status = previous->raw;
    a->result.other_ordinal = previous->ordinal;
  }
  if (f->flow_role == SG_ACT_CONSUME && (!rule->on_success || !f->raw))
    previous->pending = false;
  if (f->flow_role == SG_ACT_CONSUME && rule->single_use &&
      (!rule->on_success || !f->raw))
    previous->known = false;
  return SHELL_DEP_OK;
}
static unsigned choose_rank(void *opaque, unsigned count) {
  audit_t *a = opaque;
  unsigned slot = a->decisions++;
  a->widths[slot] = (unsigned short)count;
  return a->choices[slot];
}
static bool choose_open(void *opaque) {
  audit_t *a = opaque;
  unsigned slot = a->decisions++;
  a->widths[slot] = 2;
  return a->choices[slot] == 0;
}
static shell_dep_error_t choose_result(audit_t *a, sg_act_selection_t *f) {
  if (!f->alternative)
    return SHELL_DEP_OK;
  if (!a->choices)
    return SHELL_DEP_EUNMODELED;
  unsigned slot = a->decisions++;
  a->widths[slot] = (unsigned short)f->width;
  unsigned rank = a->choices[slot];
  if (rank)
    f->raw = f->outcomes ? sg_act_rank(f->outcomes, rank) : f->other;
  f->alternative = false;
  return SHELL_DEP_OK;
}
static bool fd_path(const shell_act_request_t *r, const shell_act_fd_t *fd,
                    sg_effect_operand_bytes_t cwd, sg_act_path_t *out) {
  shell_act_request_t view = {
      .cwd = fd->cwd, .source = r->source, .args = {&fd->path, 1}};
  return sg_act_path_resolve(&view, 0, cwd, out);
}
static unsigned truncation(const audit_t *a, const sg_act_path_t *key) {
  unsigned low = 0, high = a->truncations;
  while (low < high) {
    unsigned mid = low + (high - low) / 2;
    int cmp = sg_act_path_compare(key, &a->truncated[mid].path);
    if (!cmp)
      return a->truncated[mid].serial;
    if (cmp < 0)
      high = mid;
    else
      low = mid + 1;
  }
  return 0;
}
static shell_dep_error_t check_channels(audit_t *a,
                                        const shell_act_request_t *r,
                                        const sg_act_selection_t *form) {
  const sg_act_channels_t *c = form->channels;
  if (!c || !r->fds || (c->protected_files >> SHELL_ACT_FDS) ||
      (c->masked_at_open & ~0777u) || (c->exact_share && !c->share) ||
      ((c->readable | c->writable | c->closed | c->forbidden_origins |
        c->explicit_input | c->separate | c->distinct_files | c->same_key |
        c->protect_inputs | c->exclude_writes | c->share) >>
       SHELL_ACT_FDS))
    return SHELL_DEP_EUNMODELED;
  if ((c->restrict_inherited | c->append_file | c->input_file |
       c->call_entry) >>
      SHELL_ACT_FDS)
    return SHELL_DEP_EUNMODELED;
  for (unsigned mask = c->restrict_inherited; mask; mask &= mask - 1u)
    if (c->allowed_slots[shell_ctz64(mask)] >> SHELL_ACT_FDS)
      return SHELL_DEP_EUNMODELED;
  if (c->protect_reads) {
    if (!form->access || (form->access->reads && a->unknown_truncation))
      return SHELL_DEP_EUNMODELED;
    for (unsigned mask = form->access->reads; mask; mask &= mask - 1u) {
      unsigned j = shell_ctz64(mask);
      sg_act_path_t key;
      if (!sg_act_path_resolve(r, j, a->rule->cwd, &key))
        return SHELL_DEP_EUNMODELED;
      unsigned serial = truncation(a, &key);
      if (serial && a->result.finding == SG_ACT_CLEAR) {
        note(a, SG_ACT_CLOBBER, r->site, r->ordinal);
        a->result.open_serial = serial;
        a->result.output_field = j + 1;
      }
    }
  }
  for (unsigned i = 0; i < SHELL_ACT_FDS; i++) {
    unsigned bit = 1u << i;
    const shell_act_fd_t *slot = r->fds->slot + i;
    bool bad = ((c->closed & bit) && slot->origin) ||
               ((c->readable & bit) && !slot->readable) ||
               ((c->writable & bit) && !slot->writable);
    if (((c->append_file & bit) && slot->mode != SHELL_ACT_APPEND) ||
        ((c->input_file & bit) && slot->mode != SHELL_ACT_INPUT))
      bad = true;
    if (c->inherited[i] > SHELL_ACT_FDS)
      return SHELL_DEP_EUNMODELED;
    if (c->inherited[i] && slot->origin != c->inherited[i])
      bad = true;
    if (c->call_entry & bit) {
      if (!r->call || !r->call->fds)
        return SHELL_DEP_EUNMODELED;
      if (!slot->origin || r->call->fds->slot[i].origin != slot->origin)
        bad = true;
    }
    if (c->protected_files & bit) {
      if (!slot->origin || !slot->writable)
        bad = true;
      else if (!slot->creation)
        return SHELL_DEP_EUNMODELED;
      else if (c->masked_at_open & ~(slot->creation - 1u))
        bad = true;
    }
    if (c->share) {
      unsigned expected = r->fds->slot[shell_ctz64(c->share)].origin;
      if (c->share & bit) {
        if (!expected || slot->origin != expected)
          bad = true;
      } else if (c->exact_share && expected && slot->origin == expected)
        bad = true;
    }
    if ((c->explicit_input & bit) &&
        (!slot->readable || slot->mode == SHELL_ACT_INHERITED))
      bad = true;
    if (slot->origin && slot->origin <= SHELL_ACT_FDS &&
        (c->forbidden_origins & (1u << (slot->origin - 1u))))
      bad = true;
    if (slot->origin && slot->origin <= SHELL_ACT_FDS &&
        (c->restrict_inherited & (1u << (slot->origin - 1))) &&
        !(c->allowed_slots[slot->origin - 1] & bit))
      bad = true;
    if (c->separate & bit) {
      if (!slot->origin)
        bad = true;
      for (unsigned j = 0; j < i; ++j)
        if ((c->separate & (1u << j)) && r->fds->slot[j].origin == slot->origin)
          bad = true;
    }
    if (c->distinct_files & bit) {
      if (!slot->path.length)
        bad = true;
      else {
        sg_act_path_t current;
        if (!fd_path(r, slot, a->rule->cwd, &current))
          return SHELL_DEP_EUNMODELED;
        for (unsigned j = 0; j < i; ++j) {
          const shell_act_fd_t *other = r->fds->slot + j;
          if (!(c->distinct_files & (1u << j)) || !other->path.length)
            continue;
          sg_act_path_t prior;
          if (!fd_path(r, other, a->rule->cwd, &prior))
            return SHELL_DEP_EUNMODELED;
          if (!sg_act_path_compare(&current, &prior))
            bad = true;
        }
      }
    }
    if (c->same_key & bit) {
      if (!form->keyed)
        return SHELL_DEP_EUNMODELED;
      if (!slot->path.length)
        bad = true;
      else {
        sg_act_path_t file, key;
        shell_act_fd_t selected = {.cwd = r->cwd, .path = form->key};
        if (!fd_path(r, slot, a->rule->cwd, &file) ||
            !fd_path(r, &selected, a->rule->cwd, &key))
          return SHELL_DEP_EUNMODELED;
        if (sg_act_path_compare(&file, &key))
          bad = true;
      }
    }
    if (c->protect_inputs & bit) {
      if (!slot->readable || !slot->path.length)
        bad = true;
      else {
        sg_act_path_t input;
        if (a->unknown_truncation || !fd_path(r, slot, a->rule->cwd, &input))
          return SHELL_DEP_EUNMODELED;
        unsigned serial = truncation(a, &input);
        if (serial && a->result.finding == SG_ACT_CLEAR) {
          note(a, SG_ACT_CLOBBER, r->site, r->ordinal);
          a->result.fd = i;
          a->result.open_serial = serial;
        }
      }
    }
    if (c->exclude_writes & bit) {
      if (!form->writes_known)
        return SHELL_DEP_EUNMODELED;
      if (!slot->readable || !slot->path.length)
        bad = true;
      else {
        sg_act_path_t input;
        if (!fd_path(r, slot, a->rule->cwd, &input))
          return SHELL_DEP_EUNMODELED;
        for (unsigned mask = form->write_fields; mask; mask &= mask - 1u) {
          unsigned j = shell_ctz64(mask);
          sg_act_path_t write;
          if (!sg_act_path_resolve(r, j, a->rule->cwd, &write))
            return SHELL_DEP_EUNMODELED;
          if (!sg_act_path_compare(&input, &write) &&
              a->result.finding == SG_ACT_CLEAR) {
            note(a, SG_ACT_CHANNEL, r->site, r->ordinal);
            a->result.fd = i;
            a->result.output_field = j + 1;
          }
        }
      }
    }
    if (bad && a->result.finding == SG_ACT_CLEAR) {
      note(a, SG_ACT_CHANNEL, r->site, r->ordinal);
      a->result.fd = i;
    }
  }
  return SHELL_DEP_OK;
}
static bool selected_case(const sg_act_arm_rule_t *, const shell_act_case_t *);
static shell_dep_error_t handler_event(audit_t *a, const shell_act_request_t *r,
                                       const sg_act_selection_t *form,
                                       bool delegated) {
  if (!a->rule->check_handlers || !form->handler)
    return SHELL_DEP_OK;
  const sg_act_handler_t *h = form->handler;
  if (h->count > SG_EFFECT_MAX_RULES)
    return SHELL_DEP_ETRUNC;
  const shell_act_case_t *visit = r->dispatch;
  if (h->owner.length)
    while (visit && (visit->site.start != h->owner.start ||
                     visit->site.length != h->owner.length))
      visit = visit->outer;
  bool allowed = false;
  if (visit && !(h->matched_only && visit->forced))
    for (size_t j = 0; j < h->count; ++j) {
      sg_effect_operand_bytes_t v = h->subjects[j];
      if (a->remaining) {
        size_t cost = v.length == visit->length ? v.length : 0;
        if (*a->remaining <= cost)
          return SHELL_DEP_ETRUNC;
        *a->remaining -= cost + 1;
      }
      if (v.length == visit->length &&
          (!v.length || !memcmp(v.data, visit->subject, v.length))) {
        allowed = true;
        break;
      }
    }
  if (allowed && h->initial_only && visit->entry != 1)
    allowed = false;
  if (allowed && h->predecessor.length &&
      (visit->previous_arm.start != h->predecessor.start ||
       visit->previous_arm.length != h->predecessor.length))
    allowed = false;
  if (allowed && h->selected_header.length &&
      (visit->selected_header.start != h->selected_header.start ||
       visit->selected_header.length != h->selected_header.length))
    allowed = false;
  if (allowed && h->current_header.length &&
      (visit->current_header.start != h->current_header.start ||
       visit->current_header.length != h->current_header.length))
    allowed = false;
  if (allowed && h->same_activation && visit->activation != r->activation)
    allowed = false;
  if (allowed && h->same_shell &&
      (r->stage || visit->worker != r->worker ||
       visit->child != (r->child ? r->child->identity : 0u)))
    allowed = false;
  if (allowed && h->loop_item) {
    const shell_act_iteration_t *v = visit->iteration;
    if (!v || v->guard || !v->extent || !v->id || r->iteration != v ||
        !v->item.length)
      allowed = false;
    else if (!form->keyed)
      return SHELL_DEP_EUNMODELED;
    else
      allowed = key_equal(r->source, form->key, v->item);
  }
  if (((h->credit || h->local_source || h->pass_source || h->consume_source ||
        h->latest_source || h->source_key || h->stored_source ||
        h->forwarded_source) &&
       !h->source_family) ||
      (h->stored_source && h->forwarded_source))
    return SHELL_DEP_EUNMODELED;
  unsigned witness = 0;
  if (allowed && h->source_family) {
    unsigned id =
        h->stored_source ? (visit->saved_subject ? visit->saved_source : 0)
        : visit->status_subject
            ? (h->forwarded_source ? visit->forwarded : visit->producer)
            : 0;
    if (!id || a->stage_keys[id - 1].family != h->source_family)
      allowed = false;
    else if (h->source_key) {
      if (!form->keyed || !a->stage_keys[id - 1].known)
        return SHELL_DEP_EUNMODELED;
      allowed = form->key.length &&
                key_equal(r->source, form->key, a->stage_keys[id - 1].key);
    }
    if (allowed && h->local_source &&
        a->stage_keys[id - 1].activation != visit->activation)
      allowed = false;
    if (allowed && h->pass_source &&
        (!visit->iteration || !visit->iteration->id ||
         a->stage_keys[id - 1].pass != visit->iteration->id))
      allowed = false;
    witness = id;
    if (allowed && h->consume_source && a->stage_keys[id - 1].spent)
      allowed = false;
    if (allowed && h->latest_source) {
      for (unsigned prior = id; prior < r->ordinal; ++prior) {
        if (a->stage_keys[prior].family != h->source_family)
          continue;
        if (h->source_key) {
          if (!a->stage_keys[prior].known)
            return SHELL_DEP_EUNMODELED;
          if (!key_equal(r->source, form->key, a->stage_keys[prior].key))
            continue;
        }
        allowed = false;
        break;
      }
    }
  }
  if (allowed && h->saved_external &&
      (!visit->saved_subject || !visit->saved_source))
    allowed = false;
  unsigned supplying = visit ? visit->stage_producer : 0;
  unsigned member = visit ? visit->stage : 0;
  if (allowed && h->saved_member) {
    member = visit->saved_stage;
    supplying = visit->saved_source;
    if (!member || !supplying)
      allowed = false;
  }
  if (allowed && h->member && (!supplying || member != h->member))
    allowed = false;
  if (allowed && h->producer_key) {
    if (!supplying)
      allowed = false;
    else {
      unsigned ordinal = supplying - 1;
      if (!form->keyed || !a->stage_keys[ordinal].known)
        return SHELL_DEP_EUNMODELED;
      allowed = key_equal(r->source, form->key, a->stage_keys[ordinal].key);
    }
  }
  if (allowed && h->same_key) {
    if (!form->keyed)
      return SHELL_DEP_EUNMODELED;
    allowed =
        visit->length == form->key.length &&
        !memcmp(visit->subject, r->source + form->key.start, visit->length);
  }
  if (allowed) {
    if (supplying)
      a->pending_stage[supplying - 1] = 0;
    if (h->consume_source)
      a->stage_keys[witness - 1].spent = true;
    if (witness)
      a->retiring[delegated ? 1 : 0] = witness;
    if (a->rule->arms && a->rule->arms->one_key &&
        selected_case(a->rule->arms, visit)) {
      if (!form->keyed)
        return SHELL_DEP_EUNMODELED;
      shell_source_span_t *first = a->arm_key + visit->identity;
      if (!form->key.length ||
          (first->length && !key_equal(r->source, *first, form->key))) {
        if (a->result.finding == SG_ACT_CLEAR) {
          note(a, SG_ACT_ARM_KEY, r->site, r->ordinal);
          a->result.dispatch_id = visit->identity;
        }
      } else
        *first = form->key;
    }
    const sg_act_arm_rule_t *policy = a->rule->arms;
    if (policy && policy->steps && selected_case(policy, visit) &&
        a->result.finding == SG_ACT_CLEAR) {
      unsigned step = a->arm_count[visit->identity];
      if (step >= policy->steps || !h->label ||
          policy->sequence[step] != h->label) {
        note(a, SG_ACT_ARM_SEQUENCE, r->site, r->ordinal);
        a->result.dispatch_id = visit->identity;
      }
    }
    if (a->rule->arms)
      ++a->arm_count[visit->identity];
    if (a->rule->arms && selected_case(a->rule->arms, visit)) {
      a->credit_owner[delegated ? 1 : 0] = visit->identity;
      a->handler_request[delegated ? 1 : 0] = (uint16_t)(r->ordinal + 1);
    }
    ++a->result.handlers;
    if (++a->handled[visit->identity] > 1 && a->rule->single_handler &&
        a->result.finding == SG_ACT_CLEAR) {
      note(a, SG_ACT_EXTRA_HANDLER, r->site, r->ordinal);
      a->result.dispatch_id = visit->identity;
      if (delegated)
        a->result.helper = r->executable;
    }
  }
  if (!allowed && a->result.finding == SG_ACT_CLEAR) {
    note(a, SG_ACT_HANDLER, r->site, r->ordinal);
    a->result.dispatch_id = visit ? visit->identity : 0;
    if (delegated)
      a->result.helper = r->executable;
  }
  return SHELL_DEP_OK;
}
static void pipe_note(audit_t *a, const shell_act_pipeline_t *run,
                      sg_act_finding_t finding, unsigned member) {
  if (a->result.finding != SG_ACT_CLEAR)
    return;
  note(a, finding, run->site,
       member && run->requests[member - 1] ? run->requests[member - 1] - 1u
                                           : 0);
  a->result.pipeline_id = run->identity;
  a->result.member = member;
}
static shell_dep_error_t close_pipeline(void *opaque,
                                        const shell_act_pipeline_t *run) {
  audit_t *a = opaque;
  const sg_act_pipeline_rule_t *rule = a->rule->pipeline;
  if (a->rule->window)
    a->clock = a->stage_end;
  a->pipeline_raw.bits[run->raw / 64u] |= UINT64_C(1) << (run->raw % 64u);
  a->pipeline_exposed.bits[run->exposed / 64u] |= UINT64_C(1)
                                                  << (run->exposed % 64u);
  if (rule->no_mask && run->masked && a->result.finding == SG_ACT_CLEAR) {
    unsigned j = shell_ctz64(run->failures);
    pipe_note(a, run, SG_ACT_PIPE_MASK, j + 1);
    a->result.prior_status = run->bytes[j];
  }
  if (rule->preserve > run->count)
    return SHELL_DEP_EUNMODELED;
  if (rule->preserve && a->result.finding == SG_ACT_CLEAR) {
    unsigned char status = run->bytes[rule->preserve - 1];
    if (status && status != run->exposed) {
      pipe_note(a, run, SG_ACT_PIPE_BYTE, rule->preserve);
      a->result.prior_status = status;
    }
  }
  uint64_t delivered = 0;
  for (unsigned j = 0; j + 1 < run->count; j++) {
    unsigned writes = run->writers[j], reads = run->readers[j + 1];
    if (rule->wired && (!(writes & 2u) || !(reads & 1u)))
      pipe_note(a, run, SG_ACT_PIPE_WIRING, j + 1);
    if (rule->no_diagnostics && reads && (writes & 4u) &&
        a->result.finding == SG_ACT_CLEAR) {
      pipe_note(a, run, SG_ACT_PIPE_DIAGNOSTIC, j + 1);
      a->result.fd = 2;
    }
    if (rule->unique_ends && ((writes & ~2u) || (reads & ~1u)) &&
        a->result.finding == SG_ACT_CLEAR) {
      bool writer = (writes & ~2u) != 0;
      pipe_note(a, run, SG_ACT_PIPE_ALIAS, j + (writer ? 1u : 2u));
      a->result.fd = shell_ctz64(writer ? writes & ~2u : reads & ~1u);
    }
    const sg_act_stream_t *src = a->streams[j], *sink = a->streams[j + 1];
    bool sends =
        src && (writes & (src->output_fd ? 1u << (src->output_fd - 1u) : 2u));
    bool receives =
        sink && (reads & (sink->input_fd ? 1u << (sink->input_fd - 1u) : 1u));
    delivered =
        sends && receives ? (src->emits | (src->forward & delivered)) : 0;
    uint64_t possible = delivered | (receives ? a->emitted[j] : 0);
    if (sink && (possible & sink->reject) &&
        a->result.finding == SG_ACT_CLEAR) {
      pipe_note(a, run, SG_ACT_PIPE_FLOW, j + 2);
      a->result.stream_classes = possible & sink->reject;
    }
    if (sink && sink->require &&
        (!sends || !receives || (delivered & sink->require) != sink->require))
      pipe_note(a, run, SG_ACT_PIPE_SUPPLIER, j + 2);
    if (receives && sink->early_close && (!sends || !src->cancellable))
      pipe_note(a, run, SG_ACT_PIPE_CANCEL, j + 2);
    if (sends && receives && sink->match_key) {
      if (!a->stream_keys[j].bytes || !a->stream_keys[j + 1].bytes)
        return SHELL_DEP_EUNMODELED;
      size_t n = a->stream_keys[j].length;
      if (n != a->stream_keys[j + 1].length ||
          memcmp(a->stream_keys[j].bytes, a->stream_keys[j + 1].bytes, n))
        pipe_note(a, run, SG_ACT_PIPE_KEY, j + 2);
    }
    /* Stream obligations. */
  }
  if (a->streams[0] && a->streams[0]->require)
    pipe_note(a, run, SG_ACT_PIPE_SUPPLIER, 1);
  if (a->joint) {
    if (run->setup_failed)
      return SHELL_DEP_EUNMODELED;
    for (unsigned j = 0; j < run->count; j++) {
      if (run->requests[j])
        continue;
      for (unsigned i = 0; i < a->joint->rows; i++)
        if (a->joint->bytes[i * run->count + j] != run->bytes[j])
          return SHELL_DEP_EUNMODELED;
    }
  }
  if (rule->handle_member) {
    if (rule->handle_member > run->count || !a->rule->check_handlers)
      return SHELL_DEP_EUNMODELED;
    unsigned j = rule->handle_member - 1, request = run->requests[j];
    unsigned char byte = run->bytes[j];
    if (request &&
        (rule->handle_bytes.bits[byte / 64u] & (UINT64_C(1) << (byte % 64u))))
      a->pending_stage[request - 1] = run->identity;
  }
  /* Stage outcome rules. */
  return SHELL_DEP_OK;
}
static shell_dep_error_t begin_pipeline(void *opaque,
                                        const shell_act_pipeline_t *run) {
  audit_t *a = opaque;
  if (a->rule->window) {
    if (!a->rule->window->simultaneous)
      return SHELL_DEP_EUNMODELED;
    a->stage_units = 0;
    a->stage_end = a->clock;
  }
  a->peer_count = 0;
  memset(a->emitted, 0, sizeof a->emitted);
  memset(a->streams, 0, sizeof a->streams);
  if (!a->rule->pipeline)
    return SHELL_DEP_EUNMODELED;
  a->joint = a->rule->pipeline->joint;
  const sg_act_pipeline_rule_t *policy = a->rule->pipeline;
  if (policy->table_count) {
    if (a->joint)
      return SHELL_DEP_EUNMODELED;
    if (policy->table_count > SG_EFFECT_MAX_RULES)
      return SHELL_DEP_ETRUNC;
    if (a->remaining) {
      if (*a->remaining < policy->table_count)
        return SHELL_DEP_ETRUNC;
      *a->remaining -= policy->table_count;
    }
    for (size_t i = 0; i < policy->table_count; i++) {
      const sg_act_joint_t *t = policy->tables + i;
      if (t->site.start == run->site.start &&
          t->site.length == run->site.length) {
        if (a->joint)
          return SHELL_DEP_EUNMODELED;
        a->joint = t;
      }
    }
    if (!a->joint)
      return SHELL_DEP_EUNMODELED;
  }
  a->row = 0;
  if (a->joint) {
    if (!a->joint->rows || a->joint->width != run->count ||
        a->rule->pipeline->independent)
      return SHELL_DEP_EUNMODELED;
    if (a->joint->rows > 256)
      return SHELL_DEP_ETRUNC;
    if (a->joint->rows > 1) {
      if (!a->choices)
        return SHELL_DEP_EUNMODELED;
      unsigned slot = a->decisions++;
      a->widths[slot] = (unsigned short)a->joint->rows;
      a->row = a->choices[slot];
    }
  }
  if (a->rule->pipeline->require_pipefail && !run->pipefail)
    pipe_note(a, run, SG_ACT_PIPE_OPTION, 0);
  return SHELL_DEP_OK;
}
static void data_note(audit_t *a, const shell_act_request_t *r,
                      sg_act_finding_t why, unsigned field,
                      shell_source_span_t value, uint64_t classes) {
  if (!classes || a->result.finding != SG_ACT_CLEAR)
    return;
  note(a, why, r->site, r->ordinal);
  a->result.classes = classes;
  a->result.origin = value;
  a->result.data_field = field;
}
static shell_dep_error_t data_file(audit_t *a, const sg_act_path_t *path,
                                   uint64_t *deny, uint64_t *supplies) {
  const sg_act_data_t *data = a->rule->data;
  if (data->file_count > SG_EFFECT_MAX_RULES)
    return SHELL_DEP_ETRUNC;
  *deny = *supplies = 0;
  for (size_t i = 0; i < data->file_count; i++) {
    const sg_act_data_file_t *f = data->files + i;
    if (a->remaining) {
      if (*a->remaining <= f->path.length)
        return SHELL_DEP_ETRUNC;
      *a->remaining -= f->path.length + 1;
    }
    sg_act_path_t key = {.field = f->path, .length = f->path.length};
    if (!sg_act_path_compare(path, &key)) {
      *deny |= f->deny;
      *supplies |= f->supplies;
    }
  }
  return SHELL_DEP_OK;
}
static shell_dep_error_t data_route(audit_t *a, const shell_act_request_t *r,
                                    unsigned fd, uint64_t classes,
                                    unsigned field,
                                    shell_source_span_t origin) {
  if (fd >= SHELL_ACT_FDS || !r->fds)
    return SHELL_DEP_EUNMODELED;
  const shell_act_fd_t *slot = r->fds->slot + fd;
  if (!slot->writable || !classes)
    return SHELL_DEP_OK;
  const sg_act_data_t *data = a->rule->data;
  uint64_t bad = 0;
  if (slot->mode == SHELL_ACT_INHERITED)
    bad = classes & data->deny_inherited[slot->origin - 1u];
  else if (data->file_count && slot->path.length) {
    sg_act_path_t path;
    uint64_t denied, unused;
    if (!fd_path(r, slot, a->rule->cwd, &path))
      return SHELL_DEP_EUNMODELED;
    shell_dep_error_t st = data_file(a, &path, &denied, &unused);
    if (st != SHELL_DEP_OK)
      return st;
    bad = denied & classes;
  }
  if (slot->mode == SHELL_ACT_PIPE) {
    if (!r->stage)
      return SHELL_DEP_EUNMODELED;
    a->emitted[r->stage->number - 1] |= classes;
  }
  if (bad && a->result.finding == SG_ACT_CLEAR) {
    data_note(a, r, SG_ACT_DATA_OUTPUT, field, origin, bad);
    a->result.fd = fd;
  }
  return SHELL_DEP_OK;
}
static void data_code(audit_t *a, const shell_act_request_t *r,
                      const sg_act_data_form_t *spec, unsigned field,
                      shell_source_span_t value, uint64_t tags) {
  data_note(a, r, SG_ACT_DATA_CODE, field, value, tags & spec->deny_code);
  if (spec->require_code)
    data_note(a, r, SG_ACT_DATA_TRUST, field, value,
              spec->require_code & ~sg_act_covered(a->rule->data, value));
}
static shell_dep_error_t data_event(audit_t *a, const shell_act_request_t *r,
                                    const sg_act_selection_t *form,
                                    const sg_act_projection_t *v) {
  const sg_act_data_form_t *spec = form->data;
  if (!spec)
    return SHELL_DEP_EUNMODELED;
  for (unsigned j = 0; j < r->args.count; j++)
    data_note(a, r, SG_ACT_DATA_ARGV, j + 1, r->args.fields[j],
              v->fields[j] & spec->deny_argv);
  if ((unsigned)spec->code_fields >> r->args.count)
    return SHELL_DEP_EUNMODELED;
  data_note(a, r, SG_ACT_DATA_HEAD, 0, r->command, v->head & spec->deny_head);
  if (spec->require_head)
    data_note(a, r, SG_ACT_DATA_TRUST, 0, r->command,
              spec->require_head & ~sg_act_covered(a->rule->data, r->command));
  for (unsigned bits = spec->code_fields; bits; bits &= bits - 1u) {
    unsigned j = shell_ctz64(bits);
    data_code(a, r, spec, j + 1, r->args.fields[j], v->fields[j]);
  }
  if (spec->roles) {
    if (!form->settings)
      return SHELL_DEP_EUNMODELED;
    sg_act_scan_t scan;
    uint32_t bad = 0;
    shell_dep_error_t st =
        sg_act_settings_project(r, form->settings, &bad, a->remaining, &scan);
    if (st != SHELL_DEP_OK)
      return st;
    if (a->rule->check_settings && bad && a->result.finding == SG_ACT_CLEAR) {
      note(a, SG_ACT_SETTINGS, r->site, r->ordinal);
      a->result.setting_bits = bad;
    }
    for (unsigned bits = scan.controls; bits; bits &= bits - 1u) {
      unsigned j = shell_ctz64(bits);
      shell_source_span_t prefix = r->args.fields[j];
      uint64_t tags = v->fields[j];
      if (scan.attached & (1u << j)) {
        prefix.length = scan.values[j].start - prefix.start;
        tags = v->patterns[j] | sg_act_classes(a->rule->data, prefix);
      }
      data_note(a, r, SG_ACT_DATA_CONTROL, j + 1, prefix,
                tags & spec->roles->deny_control);
    }
    for (unsigned bits = scan.code; bits; bits &= bits - 1u) {
      unsigned j = shell_ctz64(bits);
      uint64_t tags =
          v->patterns[j] | sg_act_classes(a->rule->data, scan.values[j]);
      data_code(a, r, spec, j + 1, scan.values[j], tags);
    }
    if (spec->roles->code_position || spec->roles->one_code) {
      unsigned pos = 0, selected = 0, segment = 1;
      for (unsigned j = 0; j <= r->args.count; j++) {
        if (j == r->args.count || (scan.segments & (1u << j))) {
          if (pos < spec->roles->code_position)
            return SHELL_DEP_EUNMODELED;
          if (spec->roles->one_code && selected != 1 &&
              a->result.finding == SG_ACT_CLEAR) {
            note(a, SG_ACT_DATA_ARITY, r->site, r->ordinal);
            a->result.segment = segment;
          }
          ++segment;
          pos = selected = 0;
          continue;
        }
        if (scan.code & (1u << j))
          ++selected;
        if ((scan.operands & (1u << j)) &&
            ++pos == spec->roles->code_position) {
          ++selected;
          data_code(a, r, spec, j + 1, r->args.fields[j], v->fields[j]);
        }
      }
    }
    for (unsigned bits = scan.operands & ~scan.guarded; bits;
         bits &= bits - 1u) {
      unsigned j = shell_ctz64(bits);
      data_note(a, r, SG_ACT_DATA_BOUNDARY, j + 1, r->args.fields[j],
                v->fields[j] & spec->roles->after_stop);
    }
    for (unsigned bits = scan.operands | scan.code; bits; bits &= bits - 1u) {
      unsigned j = shell_ctz64(bits);
      bool code = (scan.code & (1u << j)) != 0;
      shell_source_span_t value = code ? scan.values[j] : r->args.fields[j];
      uint64_t classes =
          code ? (v->patterns[j] | sg_act_classes(a->rule->data, value))
               : v->fields[j];
      unsigned mask =
          code ? spec->roles->code_outputs : spec->roles->operand_outputs;
      for (; mask; mask &= mask - 1u) {
        st = data_route(a, r, shell_ctz64(mask), classes, j + 1, value);
        if (st != SHELL_DEP_OK)
          return st;
      }
    }
  }
  if (spec->environment_count > SHELL_ACT_EVENTS)
    return SHELL_DEP_ETRUNC;
  for (size_t j = 0; j < spec->environment_count; j++) {
    const sg_act_data_env_t *env = spec->environment + j;
    bool present;
    shell_source_span_t value;
    shell_dep_error_t st = shell_act_environment(
        r, env->name.data, env->name.length, &present, &value);
    if (st != SHELL_DEP_OK)
      return st;
    if (!present)
      continue;
    uint64_t classes = sg_act_classes(a->rule->data, value);
    if ((env->forbid_present || (classes & env->deny)) &&
        a->result.finding == SG_ACT_CLEAR) {
      note(a, SG_ACT_DATA_ENV, r->site, r->ordinal);
      a->result.classes = classes & env->deny;
      a->result.origin = value;
      a->result.data_name = (unsigned)j + 1;
    }
    for (unsigned bits = env->outputs; bits; bits &= bits - 1u) {
      bool clear = a->result.finding == SG_ACT_CLEAR;
      st = data_route(a, r, shell_ctz64(bits), classes, 0, value);
      if (st != SHELL_DEP_OK)
        return st;
      if (clear && a->result.finding != SG_ACT_CLEAR)
        a->result.data_name = (unsigned)j + 1;
    }
  }
  if (spec->output_count > SHELL_ACT_EVENTS)
    return SHELL_DEP_ETRUNC;
  for (size_t i = 0; i < spec->output_count; i++) {
    const sg_act_data_output_t *flow = spec->outputs + i;
    if ((unsigned)flow->fields >> r->args.count)
      return SHELL_DEP_EUNMODELED;
    shell_dep_error_t st =
        data_route(a, r, flow->fd, flow->emits, 0, r->command);
    if (st != SHELL_DEP_OK)
      return st;
    for (unsigned mask = flow->fields; mask; mask &= mask - 1u) {
      unsigned j = shell_ctz64(mask);
      st = data_route(a, r, flow->fd, v->fields[j], j + 1, r->args.fields[j]);
      if (st != SHELL_DEP_OK)
        return st;
    }
    if (flow->inputs >> SHELL_ACT_FDS)
      return SHELL_DEP_EUNMODELED;
    for (unsigned mask = flow->inputs; mask; mask &= mask - 1u) {
      unsigned j = shell_ctz64(mask);
      const shell_act_fd_t *src = r->fds->slot + j;
      if (!src->readable)
        continue;
      uint64_t classes = 0;
      if (src->mode == SHELL_ACT_INHERITED)
        classes = a->rule->data->supplies[src->origin - 1u];
      else if (src->mode == SHELL_ACT_PIPE) {
        if (!r->stage || r->stage->number < 2)
          return SHELL_DEP_EUNMODELED;
        classes = a->emitted[r->stage->number - 2];
      } else if (src->path.length && a->rule->data->file_count) {
        sg_act_path_t path;
        uint64_t unused;
        if (!fd_path(r, src, a->rule->cwd, &path))
          return SHELL_DEP_EUNMODELED;
        st = data_file(a, &path, &unused, &classes);
        if (st != SHELL_DEP_OK)
          return st;
      }
      st = data_route(a, r, flow->fd, classes, 0, src->path);
      if (st != SHELL_DEP_OK)
        return st;
    }
    if (flow->file_fields &&
        (!form->access || (flow->file_fields & ~form->access->reads)))
      return SHELL_DEP_EUNMODELED;
    for (unsigned mask = flow->file_fields; mask; mask &= mask - 1u) {
      unsigned j = shell_ctz64(mask);
      sg_act_path_t path;
      uint64_t unused, classes;
      if (!sg_act_path_resolve(r, j, a->rule->cwd, &path))
        return SHELL_DEP_EUNMODELED;
      st = data_file(a, &path, &unused, &classes);
      if (st != SHELL_DEP_OK)
        return st;
      st = data_route(a, r, flow->fd, classes, j + 1, r->args.fields[j]);
      if (st != SHELL_DEP_OK)
        return st;
    }
    /* Output sources. */
  }
  if (spec->bodies && (!form->access || (spec->bodies & ~form->access->reads)))
    return SHELL_DEP_EUNMODELED;
  for (unsigned mask = spec->bodies; mask; mask &= mask - 1u) {
    unsigned j = shell_ctz64(mask);
    sg_act_path_t path;
    uint64_t unused, classes;
    if (!sg_act_path_resolve(r, j, a->rule->cwd, &path))
      return SHELL_DEP_EUNMODELED;
    shell_dep_error_t st = data_file(a, &path, &unused, &classes);
    if (st != SHELL_DEP_OK)
      return st;
    data_note(a, r, SG_ACT_DATA_BODY, j + 1, r->args.fields[j],
              classes & spec->deny_body);
  }
  /* Selected sinks. */
  return SHELL_DEP_OK;
}
static bool selected_frame(const sg_act_frame_t *, const shell_act_call_t *);
static void frame_note(audit_t *, const shell_act_call_t *, sg_act_finding_t,
                       unsigned char);
static bool branch_allowed(const audit_t *a, const sg_act_branch_t *q,
                           const shell_act_decision_t *d) {
  if (q->source_statuses) {
    unsigned id = q->comparison ? d->compared : d->producer;
    if (!id)
      return false;
    unsigned char b = a->stage_keys[id - 1u].raw;
    if (!(q->source_statuses->bits[b / 64u] & (UINT64_C(1) << (b % 64u))))
      return false;
  }
  return !q->statuses || (q->statuses->bits[d->status / 64u] &
                          (UINT64_C(1) << (d->status % 64u)));
}
static void close_branch(void *opaque, const shell_act_decision_t *d,
                         unsigned n, act_completion_t edge) {
  audit_t *a = opaque;
  const sg_act_branch_t *q = a->rule->branch;
  if (q->propagate_failure && edge.byte && edge.forwarded &&
      edge.forwarded == a->last_failure[d->identity])
    return;
  if (q->owner.length &&
      (d->site.start != q->owner.start || d->site.length != q->owner.length))
    return;
  if (q->require_event && q->source_statuses &&
      !(q->comparison ? d->compared : d->producer)) {
    note(a, SG_ACT_BRANCH_SCOPE, d->site, n);
    return;
  }
  if (q->require_event && branch_allowed(a, q, d) &&
      !a->branch_events[d->identity]) {
    if (a->result.finding == SG_ACT_CLEAR)
      a->result.prior_status = d->status;
    note(a, SG_ACT_BRANCH_MISSING, d->site, n);
  }
}
static shell_dep_error_t checkpoint(audit_t *a, const shell_act_request_t *r,
                                    const sg_act_selection_t *form) {
  const sg_act_input_t *q = a->rule->input;
  if (!q->success_only || !a->inputs || r->stage || r->worker ||
      a->concurrent_inputs || form->input_event)
    return SHELL_DEP_EUNMODELED;
  unsigned width = q->record_width ? q->record_width : 1u;
  if (width > SHELL_ACT_ARGS || a->inputs->count % width)
    return SHELL_DEP_EUNMODELED;
  if (form->checkpoint == SG_ACT_CHECK_SEAL) {
    if (!q->unique && !q->complete && !q->ordered)
      return SHELL_DEP_EUNMODELED;
    uint32_t full = (UINT32_C(1) << a->inputs->count) - 1u;
    uint32_t gaps = full & ~a->result.input_mask;
    if (gaps) {
      if (a->result.finding == SG_ACT_CLEAR)
        a->result.gap_field = shell_ctz64(gaps) + 1u;
      note(a, SG_ACT_INPUT_GAP, r->site, r->ordinal);
    } else if (!form->raw)
      a->result.retired_mask = full;
    return SHELL_DEP_OK;
  }
  if ((form->checkpoint != SG_ACT_CHECK_USE &&
       form->checkpoint != SG_ACT_CHECK_REVISE &&
       form->checkpoint != SG_ACT_CHECK_ACK) ||
      !form->keyed || !form->key.length)
    return SHELL_DEP_EUNMODELED;
  unsigned end = 0;
  for (unsigned j = 0; j < a->inputs->count; j += width) {
    shell_source_span_t key = a->inputs->fields[j];
    if (!key_equal(r->source, key, form->key))
      continue;
    if (end)
      return SHELL_DEP_EUNMODELED;
    end = j + width;
  }
  if (!end) {
    note(a, SG_ACT_INPUT_KEY, r->site, r->ordinal);
    return SHELL_DEP_OK;
  }
  if (form->checkpoint == SG_ACT_CHECK_USE) {
    uint32_t required = UINT32_C(1) << (end - 1u);
    if (!(required & a->result.retired_mask) &&
        a->result.finding == SG_ACT_CLEAR) {
      a->result.gap_field = end - width + 1u;
      note(a, SG_ACT_INPUT_UNCONFIRMED, r->site, r->ordinal);
    }
    return SHELL_DEP_OK;
  }
  if (form->checkpoint == SG_ACT_CHECK_REVISE) {
    uint32_t row = ((UINT32_C(1) << width) - 1u) << (end - width);
    if (row & a->result.retired_mask)
      note(a, SG_ACT_INPUT_RETIRED, r->site, r->ordinal);
    else
      a->result.input_mask &= ~row;
    return SHELL_DEP_OK;
  }
  uint32_t mask = (UINT32_C(1) << end) - 1u;
  if (q->advancing && !(mask & ~a->result.retired_mask)) {
    note(a, SG_ACT_INPUT_ROLLBACK, r->site, r->ordinal);
    return SHELL_DEP_OK;
  }
  uint32_t missing = mask & ~a->result.input_mask;
  if (missing) {
    if (a->result.finding == SG_ACT_CLEAR)
      a->result.gap_field = shell_ctz64(missing) + 1u;
    note(a, SG_ACT_INPUT_GAP, r->site, r->ordinal);
  } else if (!form->raw)
    a->result.retired_mask |= mask;
  return SHELL_DEP_OK;
}
static shell_dep_error_t input_event(audit_t *a, const shell_act_request_t *r,
                                     const sg_act_selection_t *form) {
  const sg_act_input_t *q = a->rule->input;
  if (!a->inputs || !form->keyed)
    return SHELL_DEP_EUNMODELED;
  unsigned width = q->record_width ? q->record_width : 1u;
  if (width > SHELL_ACT_ARGS)
    return SHELL_DEP_EUNMODELED;
  unsigned base = form->key_field - 1u;
  if (width > r->args.count - base || a->inputs->count % width) {
    note(a, SG_ACT_INPUT_SHAPE, r->site, r->ordinal);
    return SHELL_DEP_OK;
  }
  bool matched = false;
  for (unsigned j = 0; j < a->inputs->count; j += width) {
    bool hit = true;
    for (unsigned k = 0; k < width; ++k) {
      shell_source_span_t x = a->inputs->fields[j + k],
                          y = r->args.fields[base + k];
      if (!key_equal(r->source, x, y) ||
          (q->same_origin && x.start != y.start)) {
        hit = false;
        break;
      }
    }
    if (hit) {
      matched = true;
      uint32_t bit = ((UINT32_C(1) << width) - 1u) << j;
      if ((q->unique || q->complete || q->ordered) &&
          (a->result.input_mask & bit))
        continue;
      if (q->ordered && (r->worker || r->stage ||
                         a->result.input_mask != ((UINT32_C(1) << j) - 1u))) {
        note(a, SG_ACT_INPUT_ORDER, r->site, r->ordinal);
        return SHELL_DEP_OK;
      }
      if (q->bound_attempts && ++a->input_attempts[j] > q->max_attempts &&
          a->result.finding == SG_ACT_CLEAR) {
        a->result.gap_field = j + 1u;
        note(a, SG_ACT_INPUT_ATTEMPTS, r->site, r->ordinal);
      }
      if (!q->success_only || !form->raw)
        a->result.input_mask |= bit;
      return SHELL_DEP_OK;
    }
  }
  note(a, matched ? SG_ACT_INPUT_REPEAT : SG_ACT_INPUT_KEY, r->site,
       r->ordinal);
  return SHELL_DEP_OK;
}
static uint64_t backing(const uint64_t *deps, uint64_t roots) {
  uint64_t seen = 0;
  while (roots & ~seen) {
    unsigned i = shell_ctz64(roots & ~seen);
    seen |= UINT64_C(1) << i;
    roots |= deps[i];
  }
  return seen;
}
static shell_dep_error_t service_check(audit_t *a,
                                       const shell_act_request_t *r) {
  const sg_act_service_t *q = a->rule->service;
  if (a->remaining) {
    if (*a->remaining < q->relation_count ||
        *a->remaining - q->relation_count < q->recovery_count)
      return SHELL_DEP_ETRUNC;
    *a->remaining -= q->relation_count + q->recovery_count;
  }
  if ((q->published & a->result.durable) && q->recover_slice &&
      a->result.finding == SG_ACT_CLEAR) {
    const sg_act_slice_t *part = q->recover_slice;
    for (unsigned j = 0; j < part->count; j++) {
      if (a->disk[part->destination + j] != part->source + j) {
        a->result.block = part->destination + j + 1u;
        note(a, SG_ACT_SERVICE_DISK, r->site, r->ordinal);
        break;
      }
    }
  }
  if (q->dependencies && a->result.finding == SG_ACT_CLEAR) {
    uint64_t missing =
        backing(q->dependencies, a->result.retained) & ~a->result.state;
    if (missing) {
      a->result.missing = missing;
      note(a, SG_ACT_SERVICE_MISSING, r->site, r->ordinal);
    }
  }
  if (q->durable_backing && a->result.finding == SG_ACT_CLEAR) {
    if (!q->dependencies)
      return SHELL_DEP_EUNMODELED;
    uint64_t missing =
        backing(q->dependencies, a->result.retained) & ~a->result.durable;
    if (missing) {
      a->result.missing = missing;
      note(a, SG_ACT_SERVICE_BACKING, r->site, r->ordinal);
    }
  }
  if (q->recovery_count > SG_EFFECT_MAX_RULES)
    return SHELL_DEP_ETRUNC;
  for (size_t j = 0; j < q->recovery_count; ++j) {
    const sg_act_relation_t *link = q->recovery + j;
    uint64_t d = a->result.durable;
    if ((d & link->trigger) &&
        ((d & link->requires_all) != link->requires_all ||
         (d & link->conflicts))) {
      note(a, SG_ACT_SERVICE_CRASH, r->site, r->ordinal);
      break;
    }
  }
  if (q->quorum) {
    unsigned active = 0;
    for (uint64_t m = a->result.state & q->eligible; m; m &= m - 1u)
      ++active;
    if (active < q->quorum)
      note(a, SG_ACT_SERVICE_QUORUM, r->site, r->ordinal);
  }
  if (q->weights) {
    uint64_t sum = 0;
    for (uint64_t m = a->result.state; m; m &= m - 1u)
      sum += q->weights[shell_ctz64(m)];
    if (sum != q->total)
      note(a, SG_ACT_SERVICE_TOTAL, r->site, r->ordinal);
  }
  if (q->relation_count > SG_EFFECT_MAX_RULES)
    return SHELL_DEP_ETRUNC;
  for (size_t j = 0; j < q->relation_count; ++j) {
    const sg_act_relation_t *link = q->relations + j;
    uint64_t live = a->result.state;
    if ((live & link->trigger) &&
        ((live & link->requires_all) != link->requires_all ||
         (live & link->conflicts))) {
      note(a, SG_ACT_SERVICE_CONFLICT, r->site, r->ordinal);
      break;
    }
  }
  return SHELL_DEP_OK;
}
static const sg_act_item_t *service_item(const sg_act_change_t *x,
                                         const char *s,
                                         shell_source_span_t field) {
  size_t lo = 0, hi = x->item_count;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2u;
    const sg_act_item_t *it = x->items + mid;
    size_t n = field.length < it->name.length ? field.length : it->name.length;
    int order = n ? memcmp(s + field.start, it->name.data, n) : 0;
    if (!order && field.length == it->name.length)
      return it;
    if (order < 0 || (!order && field.length < it->name.length))
      hi = mid;
    else
      lo = mid + 1u;
  }
  return NULL;
}
static bool valid_slice(const sg_act_slice_t *part) {
  return part->count <= 64 && part->source <= 64u - part->count &&
         part->destination <= 64u - part->count;
}
static void check_slice(audit_t *a, const sg_act_slice_t *part,
                        shell_source_span_t site, unsigned ordinal) {
  for (unsigned j = 0; j < part->count; ++j) {
    if (a->blocks[part->destination + j] != part->source + j &&
        a->result.finding == SG_ACT_CLEAR) {
      a->result.block = part->destination + j + 1u;
      note(a, SG_ACT_SERVICE_SLICE, site, ordinal);
      break;
    }
  }
}
static shell_dep_error_t copy_blocks(audit_t *a, const shell_act_request_t *r,
                                     const sg_act_copy_t *op) {
  if (op->length > 64 || op->from > 64u - op->length ||
      op->to > 64u - op->length)
    return SHELL_DEP_EUNMODELED;
  unsigned char captured[64];
  if (op->snapshot)
    memcpy(captured, a->blocks + op->from, op->length);
  for (unsigned j = 0; j < op->length; j++) {
    unsigned offset = op->backward ? op->length - 1u - j : j;
    unsigned src = op->from + offset;
    unsigned char value = op->snapshot ? captured[offset] : a->blocks[src];
    if (op->original && value != src && a->result.finding == SG_ACT_CLEAR) {
      a->result.block = src + 1u;
      note(a, SG_ACT_SERVICE_CLOBBER, r->site, r->ordinal);
    }
    a->blocks[op->to + offset] = value;
  }
  return SHELL_DEP_OK;
}
static shell_dep_error_t service_event(audit_t *a, const shell_act_request_t *r,
                                       const sg_act_selection_t *form) {
  const sg_act_change_t *x = form->change;
  if (!x)
    return SHELL_DEP_OK;
  sg_act_change_t bound;
  if (x->items) {
    if (x->item_count > SG_EFFECT_MAX_RULES)
      return SHELL_DEP_ETRUNC;
    if (!x->field || x->field > r->args.count)
      return SHELL_DEP_EUNMODELED;
    bound = *x;
    uint64_t touched = 0;
    unsigned end = x->suffix ? r->args.count : x->field;
    for (unsigned j = x->field - 1u; j < end; ++j) {
      const sg_act_item_t *it = service_item(x, r->source, r->args.fields[j]);
      if (!it)
        return SHELL_DEP_EUNMODELED;
      bound.set |= it->set;
      bound.need |= it->need;
      bound.forbid |= it->forbid;
      bound.flush |= it->flush;
      if (touched & it->exclusive)
        note(a, SG_ACT_SERVICE_DUPLICATE, r->site, r->ordinal);
      touched |= it->exclusive;
      bound.retain |= it->retain;
      bound.release |= it->release;
      if (it->copy) {
        if (bound.copy)
          return SHELL_DEP_EUNMODELED;
        bound.copy = it->copy;
      }
      bound.clear |= it->clear;
    }
    x = &bound;
  }
  if (r->worker || r->stage || form->helper || (x->set & x->clear) ||
      (x->failure_set & x->failure_clear))
    return SHELL_DEP_EUNMODELED;
  if (x->read_slice) {
    if (!valid_slice(x->read_slice))
      return SHELL_DEP_EUNMODELED;
    check_slice(a, x->read_slice, r->site, r->ordinal);
  }
  uint64_t old = a->result.state;
  if ((a->result.durable & x->persisted) != x->persisted)
    note(a, SG_ACT_SERVICE_UNFLUSHED, r->site, r->ordinal);
  if ((old & x->need) != x->need || (old & x->forbid))
    note(a, SG_ACT_SERVICE_PRE, r->site, r->ordinal);
  if (x->commits ? (x->commits->bits[form->raw / 64u] &
                    (UINT64_C(1) << (form->raw % 64u)))
                 : !form->raw) {
    if (x->copy) {
      shell_dep_error_t st = copy_blocks(a, r, x->copy);
      if (st != SHELL_DEP_OK)
        return st;
    }
    for (uint64_t m = x->overwrite; m; m &= m - 1u)
      a->blocks[shell_ctz64(m)] = 64;
    for (uint64_t m = x->flush_blocks; m; m &= m - 1u) {
      unsigned i = shell_ctz64(m);
      a->disk[i] = a->blocks[i];
    }
    a->result.state = (old & ~x->clear) | x->set;
    a->result.state =
        (a->result.state & ~x->reset) | (a->result.entry_state & x->reset);
    if (x->retain & x->release)
      return SHELL_DEP_EUNMODELED;
    a->result.retained = (a->result.retained & ~x->release) | x->retain;
    a->result.durable =
        (a->result.durable & ~x->flush) | (a->result.state & x->flush);
  } else {
    if (x->copy && x->copy->failed_count) {
      sg_act_copy_t part = *x->copy;
      if (part.failed_count > part.length || part.length > 64 ||
          part.from > 64u - part.length || part.to > 64u - part.length)
        return SHELL_DEP_EUNMODELED;
      if (part.backward) {
        part.from += part.length - part.failed_count;
        part.to += part.length - part.failed_count;
      }
      part.length = part.failed_count;
      shell_dep_error_t st = copy_blocks(a, r, &part);
      if (st != SHELL_DEP_OK)
        return st;
    }
    a->result.state = (old & ~x->failure_clear) | x->failure_set;
  }
  return service_check(a, r);
}
static void fork_clock(void *opaque, unsigned token, shell_source_span_t site,
                       unsigned ordinal) {
  audit_t *a = opaque;
  a->clock += a->rule->window->submission;
  if (a->clock > a->result.elapsed)
    a->result.elapsed = a->clock;
  if (a->clock > a->rule->window->limit)
    note(a, SG_ACT_WINDOW, site, ordinal);
  a->finish[token - 1u] = a->clock;
}
static void join_clock(void *opaque, uint32_t retired, shell_source_span_t site,
                       unsigned ordinal) {
  if (!retired)
    return;
  audit_t *a = opaque;
  while (retired) {
    uint64_t t = a->finish[shell_ctz64(retired)];
    if (t > a->clock)
      a->clock = t;
    retired &= retired - 1u;
  }
  a->clock += a->rule->window->barrier;
  if (a->clock > a->result.elapsed)
    a->result.elapsed = a->clock;
  if (a->clock > a->rule->window->limit)
    note(a, SG_ACT_WINDOW, site, ordinal);
}
static shell_dep_error_t measure(audit_t *a, const shell_act_request_t *r,
                                 const sg_act_selection_t *form) {
  const sg_act_cost_t *cost = form->cost;
  if (!cost || r->drain)
    return SHELL_DEP_EUNMODELED;
  if (a->rule->window->bound_units) {
    if (r->worker && a->reserved[r->worker - 1u] < cost->units)
      a->reserved[r->worker - 1u] = cost->units;
    uint64_t units = r->worker ? 0 : cost->units;
    if (r->stage) {
      a->stage_units += cost->units;
      units = a->stage_units;
    }
    for (uint32_t m = r->live; m; m &= m - 1u)
      units += a->reserved[shell_ctz64(m)];
    if (units > a->result.peak_units)
      a->result.peak_units = units;
    if (units > a->rule->window->capacity)
      note(a, SG_ACT_CAPACITY, r->site, r->ordinal);
  }
  uint64_t *at = r->worker ? &a->finish[r->worker - 1u] : &a->clock;
  uint32_t ticks = form->raw && cost->separate_failure ? cost->failure_duration
                                                       : cost->duration;
  a->result.work += ticks;
  if (a->rule->window->bound_work &&
      a->result.work > a->rule->window->work_limit)
    note(a, SG_ACT_WORK, r->site, r->ordinal);
  uint64_t start = *at < cost->release ? cost->release : *at;
  uint64_t end = start + ticks;
  if (r->stage) {
    if (end > a->stage_end)
      a->stage_end = end;
  } else
    *at = end;
  if (cost->deadline && end > cost->due)
    note(a, SG_ACT_DEADLINE, r->site, r->ordinal);
  if (end > a->result.elapsed)
    a->result.elapsed = end;
  if (a->result.elapsed > a->rule->window->limit)
    note(a, SG_ACT_WINDOW, r->site, r->ordinal);
  return SHELL_DEP_OK;
}
static shell_dep_error_t use_receipt(audit_t *a, const shell_act_request_t *r,
                                     const sg_act_receipt_t *need) {
  if (!need->family || !need->field || need->field > r->args.count)
    return SHELL_DEP_EUNMODELED;
  unsigned id = r->suppliers ? r->suppliers[need->field - 1u] : 0;
  if (!id || a->receipts[id - 1u].family != need->family)
    note(a, SG_ACT_RECEIPT_ORIGIN, r->site, r->ordinal);
  else if (need->same_key &&
           (!a->stage_keys[id - 1u].known || !a->stage_keys[r->ordinal].known))
    return SHELL_DEP_EUNMODELED;
  else if (need->same_key && !key_equal(r->source, a->stage_keys[id - 1u].key,
                                        a->stage_keys[r->ordinal].key))
    note(a, SG_ACT_RECEIPT_KEY, r->site, r->ordinal);
  else if (need->accepted) {
    unsigned char byte = a->receipts[id - 1u].raw;
    if (!(need->accepted->bits[byte / 64u] & (UINT64_C(1) << (byte % 64u))) &&
        a->result.finding == SG_ACT_CLEAR) {
      a->result.prior_status = byte;
      a->result.other_ordinal = id - 1u;
      note(a, SG_ACT_RECEIPT_STATUS, r->site, r->ordinal);
    }
  }
  if (need->same_pass && id &&
      (!r->iteration || a->receipts[id - 1u].pass != r->iteration->id))
    note(a, SG_ACT_RECEIPT_PASS, r->site, r->ordinal);
  if (need->same_call && id &&
      (!r->activation || r->activation != a->receipts[id - 1u].call ||
       r->worker != a->receipts[id - 1u].worker ||
       (r->child ? r->child->identity : 0) != a->receipts[id - 1u].shell))
    note(a, SG_ACT_RECEIPT_CALL, r->site, r->ordinal);
  if (need->latest && id && a->result.finding == SG_ACT_CLEAR) {
    if (r->worker || r->stage)
      return SHELL_DEP_EUNMODELED;
    for (unsigned j = id; j < r->ordinal; ++j) {
      if (a->receipts[j].family != need->family)
        continue;
      if (a->receipts[j].worker)
        return SHELL_DEP_EUNMODELED;
      if (need->same_key) {
        if (!a->stage_keys[j].known)
          return SHELL_DEP_EUNMODELED;
        if (!key_equal(r->source, a->stage_keys[j].key,
                       a->stage_keys[id - 1u].key))
          continue;
      }
      a->result.other_ordinal = j;
      note(a, SG_ACT_RECEIPT_STALE, r->site, r->ordinal);
      break;
    }
  }
  return SHELL_DEP_OK;
}

static bool row_extent(const audit_t *a, const shell_act_request_t *r,
                       const sg_act_delivery_t *d, unsigned number) {
  const shell_record_domain_t *domain = a->domain;
  size_t at = number > 1 ? domain->end[number - 2] : 0,
         stop = domain->end[number - 1];
  bool terminated =
      (unsigned char)domain->input.data[stop - 1] == domain->delimiter;
  if (d->payload && terminated) {
    if (d->physical)
      return false;
    --stop;
  }
  shell_source_span_t field = r->args.fields[d->field - 1];
  return r->source + field.start == domain->input.data + at &&
         field.length == stop - at;
}
static shell_dep_error_t delivery_event(audit_t *a,
                                        const shell_act_request_t *r,
                                        const sg_act_selection_t *form) {
  const sg_act_delivery_t *d = form->delivery;
  if (d->after_print && (!a->rule->stream || !a->rule->stream->row_cycles ||
                         d->action == SG_ACT_ROW_SEAL))
    return SHELL_DEP_EUNMODELED;
  if (d->action == SG_ACT_ROW_SEAL) {
    if (!a->rule->queue || !a->rule->queue->unique || d->field || d->peer)
      return SHELL_DEP_EUNMODELED;
    for (unsigned j = 0; j < a->domain->count; ++j) {
      if (!(a->result.delivered & (UINT64_C(1) << j)) &&
          a->result.finding == SG_ACT_CLEAR) {
        a->result.row = j + 1u;
        note(a, SG_ACT_QUEUE_SEAL, r->site, r->ordinal);
        break;
      }
    }
    return SHELL_DEP_OK;
  }
  if (!a->rule->queue || !d->field || d->field > r->args.count)
    return SHELL_DEP_EUNMODELED;
  shell_act_row_ref_t ref =
      r->rows ? r->rows[d->field - 1u] : (shell_act_row_ref_t){0};
  unsigned number = r->rows ? a->row_number[ref.identity] : 0u;
  if (d->peer > r->args.count)
    return SHELL_DEP_EUNMODELED;
  if (d->peer && number) {
    shell_act_row_ref_t other = r->rows[d->peer - 1u];
    if (other.identity != ref.identity ||
        (d->peer_column && d->peer_column != other.column)) {
      note(a, SG_ACT_QUEUE_PAIR, r->site, r->ordinal);
      return SHELL_DEP_OK;
    }
  }
  if (!number)
    note(a, SG_ACT_QUEUE_SOURCE, r->site, r->ordinal);
  else if ((d->payload || d->physical) && !row_extent(a, r, d, number))
    note(a, SG_ACT_QUEUE_PAYLOAD, r->site, r->ordinal);
  else if (d->after_print && !(a->rendered_events[ref.identity / 64u] &
                               (UINT64_C(1) << (ref.identity % 64u))))
    note(a, SG_ACT_QUEUE_UNPRINTED, r->site, r->ordinal);
  else if (d->terminated && a->read_failed[ref.identity])
    note(a, SG_ACT_QUEUE_PARTIAL, r->site, r->ordinal);
  else if (d->latest_fill && (!a->active_fill || ref.identity < a->active_fill))
    note(a, SG_ACT_QUEUE_FILL, r->site, r->ordinal);
  else if (d->latest && ref.identity != a->latest_read)
    note(a, SG_ACT_QUEUE_STALE, r->site, r->ordinal);
  else if (d->guard_pass &&
           (!r->iteration || r->iteration->guard ||
            a->guard_reads[ref.identity].owner != r->iteration->owner ||
            a->guard_reads[ref.identity].pass != r->iteration->pass))
    note(a, SG_ACT_QUEUE_PASS, r->site, r->ordinal);
  else if (d->column && d->column != ref.column)
    note(a, SG_ACT_QUEUE_COLUMN, r->site, r->ordinal);
  else {
    if (d->action == SG_ACT_ROW_REVISE) {
      uint64_t target = UINT64_C(1) << (number - 1u);
      if (a->result.acknowledged & target)
        note(a, SG_ACT_QUEUE_RETIRED, r->site, r->ordinal);
      else
        a->result.delivered &= ~target;
      return SHELL_DEP_OK;
    }
    if (d->action == SG_ACT_ROW_ACK) {
      if (a->rule->queue->journal_ack &&
          (a->journal_diff ||
           a->result.emitted != a->domain->end[number - 1]) &&
          a->result.finding == SG_ACT_CLEAR) {
        a->result.row = number;
        note(a, SG_ACT_QUEUE_PREFIX, r->site, r->ordinal);
        return SHELL_DEP_OK;
      }
      uint64_t prefix = UINT64_MAX >> (64u - number);
      if (a->rule->queue->retire_once && !(prefix & ~a->result.acknowledged))
        note(a, SG_ACT_QUEUE_REPLAY, r->site, r->ordinal);
      uint64_t missing = prefix & ~a->result.delivered;
      if (missing) {
        if (a->result.finding == SG_ACT_CLEAR) {
          a->result.row = shell_ctz64(missing) + 1u;
          note(a, SG_ACT_QUEUE_GAP, r->site, r->ordinal);
        }
      } else if (!form->raw)
        a->result.acknowledged |= prefix;
      return SHELL_DEP_OK;
    }
    if (d->action != SG_ACT_ROW_DELIVER)
      return SHELL_DEP_EUNMODELED;
    if (a->rule->queue->retire_once &&
        (a->result.acknowledged & (UINT64_C(1) << (number - 1u))))
      note(a, SG_ACT_QUEUE_REPLAY, r->site, r->ordinal);
    if (a->rule->queue->bound_attempts &&
        ++a->row_attempts[number - 1u] > a->rule->queue->attempts &&
        a->result.finding == SG_ACT_CLEAR) {
      a->result.row = number;
      note(a, SG_ACT_QUEUE_ATTEMPTS, r->site, r->ordinal);
    }
    if (d->credit && !(d->credit->bits[form->raw / 64u] &
                       (UINT64_C(1) << (form->raw % 64u))))
      return SHELL_DEP_OK;
    uint64_t bit = UINT64_C(1) << (number - 1u);
    if (a->rule->queue->unique && (a->result.delivered & bit) &&
        a->result.finding == SG_ACT_CLEAR) {
      a->result.row = number;
      note(a, SG_ACT_QUEUE_DUPLICATE, r->site, r->ordinal);
    }
    if (a->rule->queue->ordered &&
        (a->result.delivered & (bit - 1u)) != bit - 1u &&
        a->result.finding == SG_ACT_CLEAR) {
      a->result.row = shell_ctz64((bit - 1u) & ~a->result.delivered) + 1u;
      note(a, SG_ACT_QUEUE_ORDER, r->site, r->ordinal);
    }
    a->result.delivered |= bit;
  }
  return SHELL_DEP_OK;
}
static shell_dep_error_t delivery_window(audit_t *a,
                                         const shell_act_request_t *r,
                                         const sg_act_selection_t *form) {
  const sg_act_delivery_t *d = form->delivery;
  if (!d->stride)
    return delivery_event(a, r, form);
  if (d->logged || d->action == SG_ACT_ROW_SEAL || !d->field ||
      d->peer > SHELL_ACT_ARGS)
    return SHELL_DEP_EUNMODELED;
  if (d->field > r->args.count || (r->args.count - d->field + 1u) % d->stride) {
    note(a, SG_ACT_QUEUE_WIDTH, r->site, r->ordinal);
    return SHELL_DEP_OK;
  }
  sg_act_delivery_t part = *d;
  sg_act_selection_t item = *form;
  item.delivery = &part;
  for (; part.field <= r->args.count; part.field += d->stride) {
    shell_dep_error_t st = delivery_event(a, r, &item);
    if (st)
      return st;
    if (part.peer)
      part.peer += d->stride;
  }
  return SHELL_DEP_OK;
}
static void audit_print(void *, const act_print_t *);
static SHELL_NONNULL(1) bool put_span(shell_act_bytes_t *out,
                                      sg_effect_operand_bytes_t part) {
  if (part.length > SHELL_ACT_BYTES - out->length)
    return false;
  if (part.length)
    memcpy(out->bytes + out->length, part.data, part.length);
  out->length += (unsigned)part.length;
  return true;
}
static SHELL_NONNULL(1, 2) bool encode_span(shell_act_bytes_t *out,
                                            const char *s, unsigned n,
                                            const sg_act_encoder_t *encoder) {
  if (!encoder || !encoder->map)
    return put_span(out, (sg_effect_operand_bytes_t){s, n});
  for (unsigned j = 0; j < n; ++j) {
    sg_effect_operand_bytes_t part = encoder->map[(unsigned char)s[j]];
    if (!part.data)
      part = (sg_effect_operand_bytes_t){s + j, 1};
    if (!put_span(out, part))
      return false;
  }
  return true;
}
static SHELL_NONNULL(1, 2, 4) shell_dep_error_t
    direct_print(audit_t *a, const shell_act_request_t *r,
                 shell_source_span_t span, const sg_act_output_t *spec,
                 const sg_act_delivery_t *delivery) {
  const sg_act_encoder_t *encode = spec->encode;
  if (span.start > a->bank_size || span.length > a->bank_size - span.start)
    return SHELL_DEP_EUNMODELED;
  if (span.length > SHELL_ACT_BYTES)
    return SHELL_DEP_ETRUNC;
  if (r->worker || r->stage || !r->fds || !r->fds->slot[1].writable)
    return SHELL_DEP_EUNMODELED;
  shell_act_bytes_t bytes = {0};
  if (encode && encode->repeat && (!spec->field || !encode->columns))
    return SHELL_DEP_EUNMODELED;
  unsigned cursor = spec->field;
  do {
    if (encode && !put_span(&bytes, encode->prefix))
      return SHELL_DEP_ETRUNC;
    if (encode && encode->columns) {
      if (!spec->field || encode->columns > r->args.count - cursor + 1u)
        return SHELL_DEP_EUNMODELED;
      for (unsigned j = 0; j < encode->columns; ++j) {
        if (j && !put_span(&bytes, encode->separator))
          return SHELL_DEP_ETRUNC;
        shell_source_span_t x = r->args.fields[cursor - 1 + j];
        if (!encode_span(&bytes, r->source + x.start, x.length, encode))
          return SHELL_DEP_ETRUNC;
      }
    } else if (!encode_span(&bytes, r->source + span.start, span.length,
                            encode))
      return SHELL_DEP_ETRUNC;
    if (encode && !put_span(&bytes, encode->suffix))
      return SHELL_DEP_ETRUNC;
    if (!encode || !encode->repeat)
      break;
    cursor += encode->columns;
  } while (cursor <= r->args.count);
  if (delivery && delivery->verbatim && r->rows &&
      a->result.finding == SG_ACT_CLEAR) {
    unsigned row = a->row_number[r->rows[delivery->field - 1].identity];
    if (row) {
      size_t start = row == 1 ? 0 : a->domain->end[row - 2],
             end = a->domain->end[row - 1];
      if (bytes.length != end - start ||
          memcmp(a->domain->input.data + start, bytes.bytes, bytes.length)) {
        a->result.row = row;
        note(a, SG_ACT_QUEUE_BYTES, r->site, r->ordinal);
      }
    }
  }
  audit_print(a, &(act_print_t){.source = r->source,
                                .site = r->site,
                                .output = &r->fds->slot[1],
                                .bytes = &bytes,
                                .ordinal = r->ordinal});
  return SHELL_DEP_OK;
}
static bool permits_byte(const sg_act_outcomes_t *set, unsigned char raw) {
  return !set || (set->bits[raw / 64u] & (UINT64_C(1) << (raw % 64u)));
}
static shell_dep_error_t observe_result(audit_t *a, unsigned ordinal,
                                        bool retired) {
  if (!a->trace ||
      (!a->trace->view->result_steps && !a->trace->view->result_keys))
    return SHELL_DEP_OK;
  unsigned char status = a->stage_keys[ordinal].raw;
  shell_dep_error_t st = sg_trace_put(a->trace, retired ? 60 : 59, &status, 1);
  if (st || !a->trace->view->result_keys)
    return st;
  shell_source_span_t key = a->stage_keys[ordinal].key;
  if (!a->stage_keys[ordinal].known || !key.length)
    return SHELL_DEP_EUNMODELED;
  return sg_trace_put(a->trace, 61, a->bank + key.start, key.length);
}
static shell_dep_error_t credit_handler(audit_t *a, const sg_act_selection_t *f,
                                        bool delegated) {
  unsigned slot = delegated ? 1u : 0u, id = a->retiring[slot];
  unsigned arm = a->credit_owner[slot];
  a->credit_owner[slot] = 0;
  if (arm) {
    if (a->rule->arms->propagate_failure) {
      if (delegated)
        return SHELL_DEP_EUNMODELED;
      if (f->raw && !a->arm_failure[arm])
        a->arm_failure[arm] = a->handler_request[slot];
    }
    const sg_act_outcomes_t *set = a->rule->arms->accepted;
    if (set && f->alternative)
      return SHELL_DEP_EUNMODELED;
    if (permits_byte(set, f->raw))
      ++a->arm_credits[arm];
  }
  a->retiring[slot] = 0;
  if (id && a->stage_keys[id - 1].due) {
    if (f->alternative && f->handler->credit)
      return SHELL_DEP_EUNMODELED;
    if (permits_byte(f->handler->credit, f->raw)) {
      if (a->rule->ordered_results)
        for (unsigned j = 0; j < id - 1; ++j)
          if (a->stage_keys[j].due && a->result.finding == SG_ACT_CLEAR) {
            note(a, SG_ACT_RESULT_ORDER, a->stage_keys[id - 1].site, id - 1);
            a->result.other_ordinal = j;
            break;
          }
      shell_dep_error_t observed = observe_result(a, id - 1, true);
      if (observed)
        return observed;
      --a->result.pending_results;
      a->stage_keys[id - 1].due = false;
    }
  }
  return SHELL_DEP_OK;
}
static void audit_retire(void *opaque, const char *s,
                         const shell_act_join_t *join, unsigned ordinal) {
  audit_t *a = opaque;
  const sg_act_reap_t *q = a->rule->reap;
  if (q->before_next && a->result.due && a->result.finding == SG_ACT_CLEAR) {
    a->result.joined_worker = shell_ctz64(a->result.due) + 1;
    note(a, SG_ACT_REAP_OVERWRITTEN, join->site, ordinal);
  }
  uint32_t selected = join->retired & a->jobs;
  uint32_t owner = join->owner ? UINT32_C(1) << (join->owner - 1u) : 0;
  if ((selected & owner) && permits_byte(q->accepted, join->raw) &&
      permits_byte(q->produced,
                   a->stage_keys[a->launches[join->owner - 1u].ordinal].raw))
    a->result.due |= owner;
  unsigned pending = 0;
  for (uint32_t m = a->result.due; m; m &= m - 1u)
    ++pending;
  if (pending > a->result.peak_backlog)
    a->result.peak_backlog = pending;
  if (q->limit_backlog && pending > q->backlog)
    note(a, SG_ACT_REAP_BACKLOG, join->site, ordinal);
  if (selected & owner) {
    if (a->trace && a->trace->view->completions && !a->trace->error) {
      unsigned src = a->launches[join->owner - 1].ordinal;
      shell_source_span_t key = a->stage_keys[src].key;
      a->trace->error = sg_trace_put(a->trace, 34, s + key.start, key.length);
      if (!a->trace->error)
        a->trace->error = sg_trace_put(a->trace, 35, &join->raw, 1);
    }
    a->launches[join->owner - 1].destination = join->destination;
    a->launches[join->owner - 1].status = join->raw;
    a->launches[join->owner - 1].next = join->next;
  }
  uint32_t lost = selected & ~owner;
  a->result.reported |= selected & owner;
  a->result.discarded |= lost;
  if (q->require_result && lost && a->result.finding == SG_ACT_CLEAR) {
    a->result.joined_worker = shell_ctz64(lost) + 1u;
    note(a, SG_ACT_REAP_DISCARDED, join->site, ordinal);
  }
}
static SHELL_NONNULL(1, 2, 3) shell_dep_error_t
    collect_job(audit_t *a, const shell_act_request_t *r,
                const sg_act_selection_t *f) {
  const sg_act_reap_t *q = a->rule->reap;
  if (!q || !f->keyed || !f->key.length || f->helper || r->stage || r->worker ||
      f->role == SG_ACT_JOB)
    return SHELL_DEP_EUNMODELED;
  if (q->handle.length && (q->by_case || q->by_guard))
    return SHELL_DEP_EUNMODELED;
  if (q->by_case && q->by_guard)
    return SHELL_DEP_EUNMODELED;
  const shell_act_join_t *join = r->join;
  unsigned token = join ? join->owner : 0;
  if (q->handle.length) {
    shell_dep_error_t st =
        shell_act_job_binding(r, q->handle.data, q->handle.length, &token);
    if (st)
      return st;
  }
  if (q->by_case)
    token = r->dispatch ? r->dispatch->joined : 0;
  if (q->by_guard)
    token = r->decision ? r->decision->joined : 0;
  uint32_t bit = token ? UINT32_C(1) << (token - 1) : 0;
  if (!(a->result.reported & bit) ||
      (q->next_only && !a->launches[token - 1].next)) {
    if (a->result.finding == SG_ACT_CLEAR)
      a->result.joined_worker = token;
    note(a, SG_ACT_REAP_SOURCE, r->site, r->ordinal);
    return SHELL_DEP_OK;
  }
  shell_source_span_t dst = a->launches[token - 1].destination;
  if (q->destination.length &&
      (dst.length != q->destination.length ||
       memcmp(r->source + dst.start, q->destination.data, dst.length))) {
    note(a, SG_ACT_REAP_DESTINATION, r->site, r->ordinal);
    return SHELL_DEP_OK;
  }
  unsigned src = a->launches[token - 1].ordinal;
  if (!key_equal(r->source, f->key, a->stage_keys[src].key)) {
    if (a->result.finding == SG_ACT_CLEAR) {
      a->result.joined_worker = token;
      a->result.other_ordinal = src;
    }
    note(a, SG_ACT_REAP_KEY, r->site, r->ordinal);
    return SHELL_DEP_OK;
  }
  unsigned char selected_status = a->launches[token - 1].status;
  if (!permits_byte(q->accepted, selected_status)) {
    if (a->result.finding == SG_ACT_CLEAR) {
      a->result.prior_status = selected_status;
      a->result.joined_worker = token;
    }
    note(a, SG_ACT_REAP_STATUS, r->site, r->ordinal);
    return SHELL_DEP_OK;
  }
  unsigned char produced = a->stage_keys[src].raw;
  if (q->produced && !(q->produced->bits[produced / 64u] &
                       (UINT64_C(1) << (produced % 64u)))) {
    if (a->result.finding == SG_ACT_CLEAR) {
      a->result.prior_status = produced;
      a->result.other_ordinal = src;
      a->result.joined_worker = token;
    }
    note(a, SG_ACT_REAP_PRODUCER, r->site, r->ordinal);
    return SHELL_DEP_OK;
  }
  if (q->credit &&
      !(q->credit->bits[f->raw / 64u] & (UINT64_C(1) << (f->raw % 64u))))
    return SHELL_DEP_OK;
  if (q->once && (a->result.collected & bit)) {
    if (a->result.finding == SG_ACT_CLEAR)
      a->result.joined_worker = token;
    note(a, SG_ACT_REAP_REUSED, r->site, r->ordinal);
    return SHELL_DEP_OK;
  }
  a->result.due &= ~bit;
  if (q->ordered) {
    uint32_t gap = (bit - 1u) & a->jobs & ~a->result.collected;
    if (gap) {
      if (a->result.finding == SG_ACT_CLEAR)
        a->result.joined_worker = shell_ctz64(gap) + 1;
      note(a, SG_ACT_REAP_ORDER, r->site, r->ordinal);
      return SHELL_DEP_OK;
    }
  }
  a->result.collected |= bit;
  return SHELL_DEP_OK;
}
static shell_dep_error_t audit_terminal(void *opaque,
                                        const shell_act_request_t *snapshot) {
  audit_t *a = opaque;
  sg_act_selection_t f = {.channels = a->rule->terminal};
  if (f.channels->call_entry)
    return SHELL_DEP_EUNMODELED;
  return check_channels(a, snapshot, &f);
}
static shell_dep_error_t audit_persist(void *opaque,
                                       const shell_act_request_t *snapshot) {
  audit_t *a = opaque;
  sg_act_selection_t f = {.channels = a->rule->persistent};
  if (f.channels->protect_inputs && (snapshot->worker || snapshot->stage))
    return SHELL_DEP_EUNMODELED;
  return check_channels(a, snapshot, &f);
}
static shell_dep_error_t transfer_event(audit_t *a,
                                        const shell_act_request_t *r,
                                        const sg_act_selection_t *f) {
  const sg_act_transfer_t *q = a->rule->transfer;
  if (r->worker || r->stage || r->output || r->child || r->exit_action)
    return SHELL_DEP_OK;
  if ((q->same_key || q->same_source) && (f->account || r->handoff) &&
      (!f->keyed || !f->key.length))
    return SHELL_DEP_EUNMODELED;
  if (f->revoke_account) {
    if (f->account || r->handoff)
      return SHELL_DEP_EUNMODELED;
    if (q->same_key || q->same_source) {
      if (!f->keyed || !f->key.length)
        return SHELL_DEP_EUNMODELED;
      if (a->account && key_equal(r->source, f->key, a->account_key))
        a->account = 0;
    } else
      a->account = 0;
  }
  if (f->account) {
    a->account_key = f->key;
    a->account_call = r->activation;
    a->account_pass = r->iteration ? r->iteration->id : 0;
    if (r->handoff)
      return SHELL_DEP_EUNMODELED;
    a->account = f->raw ? 0 : r->ordinal + 1;
  }
  if (!r->handoff)
    return SHELL_DEP_OK;
  if (q->quiescent && (r->live || a->result.due || a->top[0]))
    note(a, SG_ACT_TRANSFER_BUSY, r->site, r->ordinal);
  if (q->ready || q->durable || q->forbidden) {
    if (!a->rule->service)
      return SHELL_DEP_EUNMODELED;
    if ((q->ready & ~a->result.state) || (q->durable & ~a->result.durable) ||
        (q->forbidden & a->result.state))
      note(a, SG_ACT_TRANSFER_STATE, r->site, r->ordinal);
  }
  if ((q->accounted || q->same_key || q->same_source) && !a->account)
    note(a, SG_ACT_TRANSFER_ACCOUNT, r->site, r->ordinal);
  else if ((q->same_key || q->same_source) &&
           (!key_equal(r->source, f->key, a->account_key) ||
            (q->same_source && f->key.start != a->account_key.start)))
    note(a, SG_ACT_TRANSFER_KEY, r->site, r->ordinal);
  if ((q->same_call && (!r->activation || r->activation != a->account_call)) ||
      (q->same_pass && (!r->iteration || !a->account_pass ||
                        r->iteration->id != a->account_pass)))
    note(a, SG_ACT_TRANSFER_SCOPE, r->site, r->ordinal);
  return SHELL_DEP_OK;
}
static SHELL_NONNULL(1, 2, 4, 5) shell_dep_error_t
    check_place(audit_t *a, const char *s, shell_source_span_t dir,
                const sg_act_place_t *place, const shell_act_request_t *r) {
  size_t n = place->root.length;
  if (!dir.length || !n || !place->root.data ||
      !valid_path_components(place->root.data, n, true))
    return SHELL_DEP_EUNMODELED;
  const char *v = s + dir.start;
  if (dir.length < n || memcmp(v, place->root.data, n) ||
      (dir.length != n && (!place->descendants || (n != 1 && v[n] != '/'))))
    note(a, SG_ACT_DIRECTORY, r->site, r->ordinal);
  return SHELL_DEP_OK;
}
static shell_dep_error_t directory_visit(void *opaque,
                                         const shell_act_request_t *r) {
  audit_t *a = opaque;
  if (a->rule->workspace_changes && r->worker) {
    const sg_act_rule_t *q = a->rule;
    if (q->workspace_count > ACT_JOBS)
      return SHELL_DEP_ETRUNC;
    const sg_act_workspace_t *match = NULL;
    for (size_t j = 0; j < q->workspace_count; j++) {
      const sg_act_workspace_t *candidate = q->workspaces + j;
      if (candidate->launch.start != r->launch.start ||
          candidate->launch.length != r->launch.length)
        continue;
      if (match)
        return SHELL_DEP_EUNMODELED;
      match = candidate;
    }
    if (!match)
      return SHELL_DEP_EUNMODELED;
    sg_act_place_t place = {.root = match->root, .descendants = true};
    shell_dep_error_t st = check_place(a, r->source, r->cwd, &place, r);
    if (st)
      return st;
  }
  return a->rule->changes
             ? check_place(a, r->source, r->cwd, a->rule->changes, r)
             : SHELL_DEP_OK;
}
static bool parser_owner(const sg_act_parser_rule_t *q,
                         const shell_act_call_t *call) {
  return !q->definition.length ||
         (call && call->name.start == q->definition.start &&
          call->name.length == q->definition.length);
}
static shell_dep_error_t parser_visit(void *opaque, const char *s,
                                      const shell_act_parse_event_t *v,
                                      const shell_act_call_t *call) {
  (void)s;
  audit_t *a = opaque;
  const sg_act_parser_rule_t *q = a->rule->parser;
  if (v->worker || v->child || !parser_owner(q, call))
    return SHELL_DEP_OK;
  if (q->require_grammar || q->require_destination) {
    if (!a->rule->data)
      return SHELL_DEP_EUNMODELED;
    shell_source_span_t parts[] = {v->spec, v->target};
    uint64_t need[] = {q->require_grammar, q->require_destination};
    for (unsigned j = 0; j < 2; j++)
      if (need[j]) {
        uint64_t missing = need[j] & ~sg_act_covered(a->rule->data, parts[j]);
        if (missing && a->result.finding == SG_ACT_CLEAR) {
          note(a, SG_ACT_PARSER_CLASS, v->site, v->ordinal);
          a->result.origin = parts[j];
          a->result.classes = missing;
        }
      }
  }
  if (q->deny_control && v->control.length) {
    if (!a->rule->data)
      return SHELL_DEP_EUNMODELED;
    uint64_t bad = sg_act_classes(a->rule->data, v->control) & q->deny_control;
    shell_source_span_t origin = v->control;
    if (!bad && a->rule->data->include_patterns && v->control_pattern.length) {
      bad = sg_act_classes(a->rule->data, v->control_pattern) & q->deny_control;
      origin = v->control_pattern;
    }
    if (bad && a->result.finding == SG_ACT_CLEAR) {
      note(a, SG_ACT_PARSER_CLASS, v->site, v->ordinal);
      a->result.origin = origin;
      a->result.classes = bad;
    }
  }
  if (a->trace &&
      (a->trace->view->parser_steps || a->trace->view->parser_values)) {
    unsigned observation[] = {v->step.kind,         v->step.option,
                              v->step.raw,          v->step.present,
                              v->step.before.index, v->step.before.offset,
                              v->step.after.index,  v->step.after.offset};
    shell_dep_error_t st =
        sg_trace_put(a->trace, 46, observation, sizeof observation);
    if (!st && a->trace->view->parser_values && v->step.present)
      st = sg_trace_put(a->trace, 47, s + v->step.argument.start,
                        v->step.argument.length);
    if (st)
      return st;
  }
  unsigned k = v->activation / 64u;
  uint64_t bit = UINT64_C(1) << (v->activation % 64u);
  if ((q->grammar.length &&
       (q->grammar.length != v->spec.length ||
        memcmp(q->grammar.data, s + v->spec.start, v->spec.length))) ||
      (q->destination.length &&
       (q->destination.length != v->target.length ||
        memcmp(q->destination.data, s + v->target.start, v->target.length))) ||
      (q->positional && v->explicit_data) ||
      (q->entry_vector && !v->entry_vector))
    note(a, SG_ACT_PARSER_FORM, v->site, v->ordinal);
  bool unknown = q->reject_unknown && v->step.kind == SHELL_ACT_UNKNOWN_OPTION;
  bool missing = q->reject_missing && v->step.kind == SHELL_ACT_MISSING_VALUE;
  if ((unknown || missing) && a->result.finding == SG_ACT_CLEAR) {
    a->result.offending_option = v->step.letter;
    note(a, unknown ? SG_ACT_PARSER_UNKNOWN : SG_ACT_PARSER_MISSING, v->site,
         v->ordinal);
  }
  if (q->delimited && v->step.remaining && !v->step.marker)
    note(a, SG_ACT_PARSER_BOUNDARY, v->site, v->ordinal);
  if (v->step.raw)
    a->partial_scans[k] &= ~bit;
  else
    a->partial_scans[k] |= bit;
  unsigned depth = call ? call->depth : 0u;
  if (q->retire) {
    if (a->shift_due[depth].scan || (v->step.raw && !v->entry_vector))
      note(a, SG_ACT_PARSER_SHIFT, v->site, v->ordinal);
    if (v->step.raw && v->step.after.index > 1u) {
      a->shift_due[depth].scan = v->identity;
      a->shift_due[depth].amount = v->step.after.index - 1u;
    }
  }
  if (!v->step.raw) {
    unsigned j = v->step.option / 64u;
    uint64_t one = UINT64_C(1) << (v->step.option % 64u);
    if (q->once && permits_byte(q->once, v->step.option) &&
        (a->parsed_bytes[depth].bits[j] & one))
      note(a, SG_ACT_OPTION_REPEATED, v->site, v->ordinal);
    a->parsed_bytes[depth].bits[j] |= one;
    a->result.option_bytes.bits[j] |= one;
  }
  if (a->due_option[depth].id)
    note(a, SG_ACT_OPTION_OMITTED, a->due_option[depth].site,
         a->due_option[depth].ordinal);
  if (!v->step.raw && q->demand && permits_byte(q->demand, v->step.option)) {
    a->due_option[depth].id = v->identity;
    a->due_option[depth].site = v->site;
    a->due_option[depth].ordinal = v->ordinal;
  }
  ++a->result.selected_scans;
  if (!(a->parsed_calls[k] & bit)) {
    a->parsed_calls[k] |= bit;
    ++a->result.parser_batches;
    if (q->fresh && (v->incoming.index != 1u || v->incoming.offset != 1u))
      note(a, SG_ACT_PARSER_STALE, v->site, v->ordinal);
  }
  return SHELL_DEP_OK;
}
static void audit_shift(void *opaque, const shell_act_call_t *call,
                        unsigned scan, unsigned amount, bool original,
                        shell_source_span_t site, unsigned ordinal) {
  audit_t *a = opaque;
  unsigned depth = call ? call->depth : 0u;
  if (!a->shift_due[depth].scan)
    return;
  if (!original || a->shift_due[depth].scan != scan ||
      a->shift_due[depth].amount != amount)
    note(a, SG_ACT_PARSER_SHIFT, site, ordinal);
  a->shift_due[depth].scan = 0;
}
static shell_dep_error_t parser_suffix(audit_t *a, const shell_act_request_t *r,
                                       unsigned first) {
  const sg_act_parser_rule_t *q = a->rule->parser;
  if (!q)
    return SHELL_DEP_EUNMODELED;
  const shell_act_parse_event_t *v = r->parsed;
  const shell_act_args_t *frame = r->call ? &r->call->entry : a->inputs;
  bool ok = v && frame && v->entry_vector && v->step.raw && !r->worker &&
            !r->child && parser_owner(q, r->call) &&
            first - 1u <= r->args.count;
  if (ok) {
    unsigned start = v->step.after.index - 1u;
    ok = start <= frame->count &&
         frame->count - start == r->args.count - (first - 1u);
    for (unsigned j = start; ok && j < frame->count; j++) {
      shell_source_span_t x = frame->fields[j],
                          y = r->args.fields[first - 1u + j - start];
      ok = x.start == y.start && x.length == y.length;
    }
  }
  if (!ok)
    note(a, SG_ACT_PARSER_SUFFIX, r->site, r->ordinal);
  return SHELL_DEP_OK;
}
static shell_dep_error_t match_visit(void *opaque, const char *s,
                                     const act_match_event_t *v) {
  audit_t *a = opaque;
  const sg_act_matches_t *spec = a->rule->matches;
  if (spec->pattern.length &&
      (spec->pattern.length != v->pattern.length ||
       memcmp(spec->pattern.data, s + v->pattern.start, v->pattern.length)))
    return SHELL_DEP_OK;
  if (a->trace &&
      (a->trace->view->match_steps || a->trace->view->match_values)) {
    unsigned char success = v->group.length != 0;
    shell_dep_error_t st =
        sg_trace_put(a->trace, 48, s + v->pattern.start, v->pattern.length);
    if (!st)
      st = sg_trace_put(a->trace, 49, &success, 1);
    if (!st && success && a->trace->view->match_values)
      st = sg_trace_put(a->trace, 50, s + v->group.start, v->group.length);
    if (st)
      return st;
  }
  if (spec->before_next && a->result.selected_hits != a->result.consumed_hits &&
      a->result.finding == SG_ACT_CLEAR) {
    note(a, SG_ACT_CAPTURE_OUTSTANDING, v->pattern, v->ordinal);
    for (unsigned i = 0; i < a->result.selected_hits; i++)
      if (!a->used_hit[i]) {
        a->result.origin = a->hits[i].group;
        break;
      }
  }
  if (spec->require_pattern || spec->require_subject) {
    if (!a->rule->data)
      return SHELL_DEP_EUNMODELED;
    shell_source_span_t parts[] = {v->pattern, v->subject};
    uint64_t need[] = {spec->require_pattern, spec->require_subject};
    for (unsigned j = 0; j < 2; j++)
      if (need[j]) {
        uint64_t missing =
            need[j] &
            ~(parts[j].length ? sg_act_covered(a->rule->data, parts[j]) : 0);
        if (missing && a->result.finding == SG_ACT_CLEAR) {
          note(a, SG_ACT_CAPTURE_CLASS, v->pattern, v->ordinal);
          a->result.origin = parts[j];
          a->result.classes = missing;
        }
      }
  }
  if (!v->group.length) {
    ++a->result.selected_misses;
    return SHELL_DEP_OK;
  }
  if (a->result.selected_hits == SHELL_ACT_EVENTS)
    return SHELL_DEP_ETRUNC;
  a->hits[a->result.selected_hits] = *v;
  ++a->result.selected_hits;
  if (spec->maximum && a->result.selected_hits > spec->maximum)
    note(a, SG_ACT_CAPTURE_BUDGET, v->pattern, v->ordinal);
  return SHELL_DEP_OK;
}
static unsigned capture_index(const audit_t *a, unsigned identity) {
  unsigned lo = 0, hi = a->result.selected_hits;
  while (lo < hi) {
    unsigned mid = lo + (hi - lo) / 2u;
    if (a->hits[mid].identity < identity)
      lo = mid + 1;
    else
      hi = mid;
  }
  return lo < a->result.selected_hits && a->hits[lo].identity == identity
             ? lo
             : SHELL_ACT_EVENTS;
}
static shell_dep_error_t require_capture(audit_t *a,
                                         const shell_act_request_t *r,
                                         const sg_act_match_use_t *use,
                                         unsigned char raw) {
  if (!use->field || use->group > 1)
    return SHELL_DEP_EUNMODELED;
  const shell_act_match_ref_t *ref = r->matches && use->field <= r->args.count
                                         ? r->matches + use->field - 1
                                         : NULL;
  if (!ref || !ref->identity || ref->group != use->group) {
    note(a, SG_ACT_CAPTURE_REQUIRED, r->site, r->ordinal);
    return SHELL_DEP_OK;
  }
  if ((use->pattern.length &&
       (ref->pattern.length != use->pattern.length ||
        memcmp(r->source + ref->pattern.start, use->pattern.data,
               ref->pattern.length))) ||
      (use->occurrence.length &&
       (use->occurrence.start != ref->pattern.start ||
        use->occurrence.length != ref->pattern.length))) {
    if (a->result.finding == SG_ACT_CLEAR) {
      note(a, SG_ACT_CAPTURE_PRODUCER, r->site, r->ordinal);
      a->result.origin = ref->pattern;
    }
    return SHELL_DEP_OK;
  }
  const unsigned selected =
      a->rule->matches ? capture_index(a, ref->identity) : SHELL_ACT_EVENTS;
  if (use->selected || use->first || use->latest) {
    if (!a->rule->matches)
      return SHELL_DEP_EUNMODELED;
    unsigned idx = selected;
    if (idx == SHELL_ACT_EVENTS || (use->first && idx) ||
        (use->latest && idx + 1u != a->result.selected_hits)) {
      note(a, SG_ACT_CAPTURE_ORDER, r->site, r->ordinal);
      return SHELL_DEP_OK;
    }
  }
  if (use->same_frame) {
    if (!a->rule->matches)
      return SHELL_DEP_EUNMODELED;
    unsigned k = selected;
    if (k == SHELL_ACT_EVENTS || a->hits[k].activation != r->activation ||
        a->hits[k].worker != r->worker ||
        a->hits[k].child != (r->child ? r->child->identity : 0)) {
      note(a, SG_ACT_CAPTURE_FRAME, r->site, r->ordinal);
      return SHELL_DEP_OK;
    }
  }
  if (use->active_pass) {
    if (!a->rule->matches)
      return SHELL_DEP_EUNMODELED;
    unsigned k = selected;
    const shell_act_iteration_t *it = r->iteration;
    while (it && (k == SHELL_ACT_EVENTS || it->id != a->hits[k].iteration))
      it = it->outer;
    if (!it) {
      note(a, SG_ACT_CAPTURE_PASS, r->site, r->ordinal);
      return SHELL_DEP_OK;
    }
  }
  if (use->guarded) {
    const shell_act_decision_t *d = r->decision;
    while (d && d->matched != ref->identity)
      d = d->outer;
    if (!d) {
      note(a, SG_ACT_CAPTURE_CONTROL, r->site, r->ordinal);
      return SHELL_DEP_OK;
    }
  }
  if (use->dispatched && (!r->dispatch || r->dispatch->forced ||
                          r->dispatch->matched != ref->identity)) {
    note(a, SG_ACT_CAPTURE_CONTROL, r->site, r->ordinal);
    return SHELL_DEP_OK;
  }
  if (use->mate) {
    const shell_act_match_ref_t *mate =
        use->mate <= r->args.count ? r->matches + use->mate - 1 : NULL;
    if (!mate || mate->identity != ref->identity || mate->group == ref->group) {
      note(a, SG_ACT_CAPTURE_PAIR, r->site, r->ordinal);
      return SHELL_DEP_OK;
    }
  }
  if (use->deny_bytes || use->require_bytes) {
    if (!a->rule->data)
      return SHELL_DEP_EUNMODELED;
    shell_source_span_t value = r->args.fields[use->field - 1];
    uint64_t bad = (use->deny_bytes & sg_act_classes(a->rule->data, value)) |
                   (use->require_bytes & ~sg_act_covered(a->rule->data, value));
    if (bad) {
      if (a->result.finding == SG_ACT_CLEAR) {
        note(a, SG_ACT_CAPTURE_CLASS, r->site, r->ordinal);
        a->result.origin = value;
        a->result.classes = bad;
      }
      return SHELL_DEP_OK;
    }
  }
  if (use->subject_field) {
    if (!a->rule->matches)
      return SHELL_DEP_EUNMODELED;
    const shell_source_span_t *peer =
        use->subject_field <= r->args.count
            ? r->args.fields + use->subject_field - 1
            : NULL;
    if (!peer || selected == SHELL_ACT_EVENTS ||
        peer->start != a->hits[selected].subject.start ||
        peer->length != a->hits[selected].subject.length) {
      note(a, SG_ACT_CAPTURE_SUBJECT, r->site, r->ordinal);
      return SHELL_DEP_OK;
    }
  }
  if (use->column || use->row_peer) {
    if (!a->rule->matches)
      return SHELL_DEP_EUNMODELED;
    shell_act_row_ref_t row = selected < SHELL_ACT_EVENTS
                                  ? a->hits[selected].row
                                  : (shell_act_row_ref_t){0};
    if (!row.identity || (use->column && use->column != row.column) ||
        (use->row_peer &&
         (!r->rows || use->row_peer > r->args.count ||
          r->rows[use->row_peer - 1].identity != row.identity))) {
      note(a, SG_ACT_CAPTURE_ROW, r->site, r->ordinal);
      return SHELL_DEP_OK;
    }
  }
  if (use->validated.length) {
    if (!a->rule->matches)
      return SHELL_DEP_EUNMODELED;
    bool found = false;
    for (unsigned i = a->result.selected_hits; i;) {
      const act_match_event_t *v = &a->hits[--i];
      if (v->identity <= ref->identity)
        break;
      if (v->parent.identity == ref->identity &&
          v->parent.group == ref->group &&
          v->pattern.length == use->validated.length &&
          !memcmp(a->bank + v->pattern.start, use->validated.data,
                  v->pattern.length)) {
        found = true;
        break;
      }
    }
    if (!found) {
      note(a, SG_ACT_CAPTURE_VALIDATION, r->site, r->ordinal);
      return SHELL_DEP_OK;
    }
  }
  if (!permits_byte(use->accepted, raw)) {
    ++a->result.rejected_uses;
    return SHELL_DEP_OK;
  }
  if (a->rule->matches) {
    unsigned index = selected;
    if (index < SHELL_ACT_EVENTS) {
      if (!a->used_hit[index]) {
        if (a->rule->matches->fifo && index != a->result.consumed_hits) {
          if (a->result.finding == SG_ACT_CLEAR) {
            note(a, SG_ACT_CAPTURE_FIFO, r->site, r->ordinal);
            a->result.origin = a->hits[a->result.consumed_hits].group;
          }
        }
        a->used_hit[index] = true;
        ++a->result.consumed_hits;
      } else if (a->rule->matches->single)
        note(a, SG_ACT_CAPTURE_REUSED, r->site, r->ordinal);
    }
  }
  ++a->result.capture_uses;
  return SHELL_DEP_OK;
}
static shell_dep_error_t capture_batch(audit_t *a, const shell_act_request_t *r,
                                       const sg_act_match_use_t *use,
                                       unsigned char raw) {
  if (!use->stride)
    return require_capture(a, r, use, raw);
  if (!use->field || use->field > r->args.count ||
      use->stride > SHELL_ACT_ARGS ||
      (r->args.count - use->field + 1u) % use->stride) {
    note(a, SG_ACT_CAPTURE_REQUIRED, r->site, r->ordinal);
    return SHELL_DEP_OK;
  }
  if (use->row_peer > SHELL_ACT_ARGS || use->mate > SHELL_ACT_ARGS ||
      use->subject_field > SHELL_ACT_ARGS)
    return SHELL_DEP_EUNMODELED;
  sg_act_match_use_t slot = *use;
  for (; slot.field <= r->args.count; slot.field += use->stride) {
    shell_dep_error_t st = require_capture(a, r, &slot, raw);
    if (st)
      return st;
    if (slot.row_peer)
      slot.row_peer += use->stride;
    if (slot.mate)
      slot.mate += use->stride;
    if (slot.subject_field)
      slot.subject_field += use->stride;
  }
  return SHELL_DEP_OK;
}
static shell_dep_error_t companion_event(audit_t *a,
                                         const shell_act_request_t *r,
                                         const sg_act_selection_t *f) {
  const sg_act_parser_rule_t *q = a->rule->parser;
  if (!q)
    return SHELL_DEP_EUNMODELED;
  const shell_act_parse_event_t *v = r->parsed;
  if (!v || r->worker || r->child || !parser_owner(q, r->call) || v->step.raw ||
      v->step.option != f->companion->option) {
    note(a, SG_ACT_OPTION_HANDLER, r->site, r->ordinal);
    return SHELL_DEP_OK;
  }
  if (f->companion->argument || f->companion->same_source) {
    if (!f->keyed)
      return SHELL_DEP_EUNMODELED;
    if (!v->step.present || !key_equal(r->source, f->key, v->step.argument) ||
        (f->companion->same_source && f->key.start != v->step.argument.start)) {
      note(a, SG_ACT_OPTION_ARGUMENT, r->site, r->ordinal);
      return SHELL_DEP_OK;
    }
  }
  if (f->companion->dispatched || f->companion->by_argument) {
    const shell_act_case_t *arm = r->dispatch;
    if (!arm || arm->forced ||
        (f->companion->by_argument ? arm->parsed_argument
                                   : arm->parsed_option) != v->identity) {
      note(a, SG_ACT_OPTION_DISPATCH, r->site, r->ordinal);
      return SHELL_DEP_OK;
    }
  }
  if (f->companion->guarded) {
    const shell_act_decision_t *d = r->decision;
    while (d && d->parsed != v->identity)
      d = d->outer;
    if (!d) {
      note(a, SG_ACT_OPTION_GUARD, r->site, r->ordinal);
      return SHELL_DEP_OK;
    }
  }
  if (!permits_byte(f->companion->accepted, f->raw))
    return SHELL_DEP_OK;
  unsigned k = (v->identity - 1u) / 64u;
  uint64_t bit = UINT64_C(1) << ((v->identity - 1u) % 64u);
  if (q->single && (a->retired_scans[k] & bit))
    note(a, SG_ACT_OPTION_DUPLICATE, r->site, r->ordinal);
  a->retired_scans[k] |= bit;
  if (a->due_option[r->depth].id == v->identity) {
    a->due_option[r->depth].id = 0;
    ++a->result.handled_options;
  }
  return SHELL_DEP_OK;
}
static void tuple_note(audit_t *a, const shell_act_request_t *r,
                       sg_act_finding_t why, unsigned field) {
  if (a->result.finding != SG_ACT_CLEAR)
    return;
  note(a, why, r->site, r->ordinal);
  a->result.tuple_field = field;
  if (field && field <= r->args.count)
    a->result.origin = r->args.fields[field - 1u];
}
static shell_dep_error_t tuple_match(const char *s, shell_source_span_t first,
                                     shell_act_args_t rest,
                                     const st_policy_t *allowed, bool *ok) {
  char net[SG_EFFECT_MAX_PATH];
  size_t n;
  shell_act_request_t record = {.source = s, .command = first, .args = rest};
  shell_dep_error_t st = shell_act_netargv(&record, net, sizeof net, &n);
  if (st)
    return st;
  st_error_t err =
      st_policy_match_view(allowed, (st_netargv_view_t){net, n}, ok);
  return err == ST_OK          ? SHELL_DEP_OK
         : err == ST_ERR_LIMIT ? SHELL_DEP_ETRUNC
                               : SHELL_DEP_EUNMODELED;
}
static shell_dep_error_t tuple_axes(const shell_act_request_t *r, unsigned at,
                                    const sg_act_tuples_t *q, bool *ok) {
  shell_source_span_t fields[SHELL_ACT_ARGS];
  unsigned count = 0;
  *ok = false;
  for (unsigned j = 0; j < q->width; j++) {
    shell_product_source_t pieces[SHELL_PRODUCT_PIECES];
    shell_product_ref_t ref;
    shell_source_span_t field = r->args.fields[at + j];
    if (!r->products || !shell_product_find(r->products, field, &ref) ||
        !ref.whole)
      return SHELL_DEP_OK;
    unsigned n = shell_product_project(r->products, field, pieces);
    for (unsigned k = 0; k < n; k++)
      if (pieces[k].axis) {
        if (count == SHELL_ACT_ARGS)
          return SHELL_DEP_ETRUNC;
        fields[count++] = pieces[k].value;
      }
  }
  if (!count)
    return SHELL_DEP_OK;
  return tuple_match(r->source, fields[0],
                     (shell_act_args_t){fields + 1, count - 1u}, q->axes, ok);
}
static void product_begin(audit_t *a, const shell_act_entry_t *e) {
  if (!a->rule->product)
    return;
  const shell_product_t *p =
      shell_product_site(e->products, a->rule->product->word);
  a->product_site = p;
  for (unsigned j = 0; j < p->plan.count; ++j)
    if (p->offsets[j] != p->offsets[j + 1u])
      a->result.required_ranks |= UINT64_C(1) << j;
}
static void product_claim(audit_t *a, const shell_act_request_t *r,
                          unsigned field, unsigned char raw,
                          const sg_act_tuples_t *contract) {
  shell_product_ref_t ref;
  if (!r->products ||
      !shell_product_find(r->products, r->args.fields[field - 1], &ref) ||
      !ref.whole || ref.site != a->product_site) {
    tuple_note(a, r, SG_ACT_PRODUCT_ORIGIN, field);
    return;
  }
  if (a->rule->product->current_pass) {
    const shell_act_iteration_t *it = r->iteration;
    shell_source_span_t value = r->args.fields[field - 1];
    if (!it || !it->name.length || it->guard ||
        (it->by_key ? it->element.start : it->item.start) != value.start ||
        (it->by_key ? it->element.length : it->item.length) != value.length) {
      tuple_note(a, r, SG_ACT_PRODUCT_PASS, field);
      return;
    }
  }
  if (a->rule->product->live_cell || a->rule->product->subscript) {
    const shell_act_iteration_t *it = r->iteration;
    unsigned key = a->rule->product->subscript;
    shell_source_span_t value = r->args.fields[field - 1];
    if (!it || !it->array.length || it->guard ||
        it->element.start != value.start ||
        it->element.length != value.length ||
        (a->rule->product->live_cell && !shell_act_cell_current(r, it)) ||
        (key && (key > r->args.count || !key_equal(r->source, it->subscript,
                                                   r->args.fields[key - 1])))) {
      tuple_note(a, r, SG_ACT_PRODUCT_CELL, field);
      return;
    }
  }
  if (a->rule->product->entry_slot) {
    unsigned index = a->rule->product->entry_slot - 1u;
    shell_source_span_t value = r->args.fields[field - 1];
    if (!r->call || index >= r->call->entry.count ||
        r->call->entry.fields[index].start != value.start ||
        r->call->entry.fields[index].length != value.length) {
      tuple_note(a, r, SG_ACT_PRODUCT_FRAME, field);
      return;
    }
  }
  if (a->trace && !a->trace->error &&
      (a->trace->view->product_steps || a->trace->view->product_values)) {
    unsigned stamp[] = {ref.rank, contract->revise, contract->dependent,
                        contract->acknowledge, raw};
    a->trace->error = sg_trace_put(a->trace, 55, stamp, sizeof stamp);
    if (!a->trace->error && a->trace->view->product_values) {
      shell_source_span_t value = r->args.fields[field - 1u];
      a->trace->error =
          sg_trace_put(a->trace, 56, r->source + value.start, value.length);
    }
  }
  uint64_t bit = UINT64_C(1) << ref.rank;
  if (a->rule->product->immutable && !contract->dependent &&
      (a->result.retired_ranks & bit)) {
    tuple_note(a, r, SG_ACT_PRODUCT_RETIRED, field);
    return;
  }
  if (contract->revise) {
    if (a->result.retired_ranks & bit)
      tuple_note(a, r, SG_ACT_PRODUCT_REVISION, field);
    else
      a->result.claimed_ranks &= ~bit;
    return;
  }
  if (contract->acknowledge) {
    uint64_t prefix = (bit | (bit - 1u)) & a->result.required_ranks;
    uint64_t gap = prefix & ~a->result.claimed_ranks;
    if (gap) {
      if (a->result.finding == SG_ACT_CLEAR) {
        tuple_note(a, r, SG_ACT_PRODUCT_GAP, field);
        a->result.product_rank = shell_ctz64(gap) + 1u;
      }
    } else if (!raw)
      a->result.retired_ranks |= prefix;
    return;
  }
  if (contract->dependent) {
    if (!(a->result.claimed_ranks & bit) && a->result.finding == SG_ACT_CLEAR) {
      tuple_note(a, r, SG_ACT_PRODUCT_DEPENDENCY, field);
      a->result.product_rank = ref.rank + 1u;
    }
    return;
  }
  if (a->rule->product->attempts &&
      ++a->rank_attempts[ref.rank] > a->rule->product->attempts &&
      a->result.finding == SG_ACT_CLEAR) {
    tuple_note(a, r, SG_ACT_PRODUCT_RETRY, field);
    a->result.product_rank = ref.rank + 1u;
  }
  if (a->rule->product->limit_axis && !(a->result.attempted_ranks & bit)) {
    shell_product_source_t parts[SHELL_PRODUCT_PIECES];
    unsigned n = shell_product_project(r->products, r->args.fields[field - 1],
                                       parts),
             choice = 0;
    for (unsigned j = 0; j < n; ++j)
      if (parts[j].axis == a->rule->product->limit_axis)
        choice = parts[j].choice;
    if (!choice ||
        ++a->fanout[choice - 1u] > a->rule->product->max_per_choice) {
      if (a->result.finding == SG_ACT_CLEAR) {
        tuple_note(a, r, SG_ACT_PRODUCT_FANOUT, field);
        a->result.product_rank = ref.rank + 1u;
      }
    }
  }
  a->result.attempted_ranks |= bit;
  if (!permits_byte(a->rule->product->accepted, raw))
    return;
  if (a->rule->product->once && (a->result.claimed_ranks & bit) &&
      a->result.finding == SG_ACT_CLEAR) {
    tuple_note(a, r, SG_ACT_PRODUCT_REPEAT, field);
    a->result.product_rank = ref.rank + 1u;
  }
  uint64_t due =
      (bit - 1u) & a->result.required_ranks & ~a->result.claimed_ranks;
  if (a->rule->product->ordered && due && a->result.finding == SG_ACT_CLEAR) {
    tuple_note(a, r, SG_ACT_PRODUCT_ORDER, field);
    a->result.product_rank = shell_ctz64(due) + 1u;
  }
  a->result.claimed_ranks |= bit;
  unsigned pending =
      shell_popcount64(a->result.claimed_ranks & ~a->result.retired_ranks);
  if (pending > a->result.peak_ranks)
    a->result.peak_ranks = pending;
  if (a->rule->product->bound_pending &&
      pending > a->rule->product->pending_limit &&
      a->result.finding == SG_ACT_CLEAR) {
    tuple_note(a, r, SG_ACT_PRODUCT_CAPACITY, field);
    a->result.product_rank = ref.rank + 1u;
  }
}
static void axis_authority(audit_t *a, const shell_act_request_t *r,
                           unsigned at, const sg_act_tuples_t *q) {
  shell_product_source_t pieces[SHELL_PRODUCT_PIECES];
  shell_source_span_t value = r->args.fields[at];
  shell_product_ref_t ref;
  if (r->products && shell_product_find(r->products, value, &ref) &&
      ref.whole) {
    unsigned n = shell_product_project(r->products, value, pieces);
    for (unsigned i = 0; i < n; ++i)
      if (pieces[i].axis == q->axis) {
        shell_source_span_t src = pieces[i].bytes;
        uint64_t bad = (sg_act_classes(a->rule->data, src) & q->deny_axis) |
                       (q->require_axis & ~sg_act_covered(a->rule->data, src));
        if (!bad)
          return;
        if (a->result.finding == SG_ACT_CLEAR) {
          tuple_note(a, r, SG_ACT_TUPLE_AUTHORITY, at + 1u);
          a->result.origin = src;
          a->result.classes = bad;
          a->result.product_rank = ref.rank + 1u;
        }
        return;
      }
  }
  tuple_note(a, r, SG_ACT_TUPLE_AXES, at + 1u);
}
static shell_dep_error_t tuple_event(audit_t *a, const shell_act_request_t *r,
                                     const sg_act_tuples_t *q,
                                     unsigned char raw) {
  if ((q->dependent && !q->claim) || (q->claim && (r->worker || r->stage)))
    return SHELL_DEP_EUNMODELED;
  if (q->revise && (!q->claim || q->dependent || q->acknowledge))
    return SHELL_DEP_EUNMODELED;
  if (q->acknowledge && (!q->claim || q->dependent))
    return SHELL_DEP_EUNMODELED;
  if (q->claim && (!a->product_site || q->claim > q->width))
    return SHELL_DEP_EUNMODELED;
  if ((q->deny_axis || q->require_axis) && (!q->axis || !a->rule->data))
    return SHELL_DEP_EUNMODELED;
  if (!q->first || !q->width || !q->allowed)
    return SHELL_DEP_EUNMODELED;
  unsigned end = q->footer <= r->args.count ? r->args.count - q->footer : 0;
  if (end < q->first || (end - q->first + 1u) % q->width) {
    tuple_note(a, r, SG_ACT_TUPLE_WIDTH, q->first);
    return SHELL_DEP_OK;
  }
  if (q->full_products) {
    const shell_product_t *active = NULL;
    unsigned next = 0;
    for (unsigned j = q->first - 1u; j < end; ++j) {
      shell_product_ref_t ref;
      if (!r->products ||
          !shell_product_find(r->products, r->args.fields[j], &ref) ||
          !ref.whole || ref.rank != next || (active && active != ref.site)) {
        tuple_note(a, r, SG_ACT_TUPLE_WINDOW, j + 1u);
        break;
      }
      active = ref.site;
      if (++next == active->plan.count) {
        next = 0;
        active = NULL;
      }
    }
    if (active)
      tuple_note(a, r, SG_ACT_TUPLE_WINDOW, end);
  }
  for (unsigned at = q->first - 1u; at < end; at += q->width) {
    if (a->remaining) {
      if (!*a->remaining)
        return SHELL_DEP_ETRUNC;
      --*a->remaining;
    }
    bool ok;
    shell_dep_error_t st =
        tuple_match(r->source, r->args.fields[at],
                    (shell_act_args_t){r->args.fields + at + 1u, q->width - 1u},
                    q->allowed, &ok);
    if (st)
      return st;
    if (ok && q->axes) {
      bool allowed;
      st = tuple_axes(r, at, q, &allowed);
      if (st)
        return st;
      if (!allowed)
        tuple_note(a, r, SG_ACT_TUPLE_AXES, at + 1u);
    }
    if (q->unique)
      for (unsigned prior = q->first - 1u; prior < at; prior += q->width) {
        bool equal = true;
        for (unsigned k = 0; k < q->width; ++k)
          if (!key_equal(r->source, r->args.fields[prior + k],
                         r->args.fields[at + k])) {
            equal = false;
            break;
          }
        if (equal) {
          tuple_note(a, r, SG_ACT_TUPLE_DUPLICATE, at + 1u);
          break;
        }
      }
    if (q->consecutive) {
      shell_product_ref_t first_ref = {0};
      for (unsigned k = 0; k < q->width; ++k) {
        shell_product_ref_t ref;
        if (!r->products ||
            !shell_product_find(r->products, r->args.fields[at + k], &ref) ||
            !ref.whole ||
            (k &&
             (ref.site != first_ref.site || ref.rank != first_ref.rank + k))) {
          tuple_note(a, r, SG_ACT_TUPLE_SPLICE, at + k + 1u);
          break;
        }
        if (!k)
          first_ref = ref;
      }
    }
    if (ok && q->claim)
      product_claim(a, r, at + q->claim, raw, q);
    if (ok && (q->deny_axis || q->require_axis))
      axis_authority(a, r, at, q);
    if (q->zip_axis) {
      unsigned prior = 0;
      for (unsigned j = 0; j < q->width; ++j) {
        shell_product_ref_t ref;
        shell_source_span_t value = r->args.fields[at + j];
        unsigned choice = 0;
        if (r->products && shell_product_find(r->products, value, &ref) &&
            ref.whole) {
          shell_product_source_t pieces[SHELL_PRODUCT_PIECES];
          unsigned count = shell_product_project(r->products, value, pieces);
          for (unsigned k = 0; k < count; k++)
            if (pieces[k].axis == q->zip_axis)
              choice = pieces[k].choice;
        }
        if (!choice || (j && prior != choice)) {
          tuple_note(a, r, SG_ACT_TUPLE_ZIP, at + j + 1u);
          break;
        }
        prior = choice;
      }
    }
    ++a->result.checked_tuples;
    if (!ok)
      tuple_note(a, r, SG_ACT_TUPLE_DENIED, at + 1u);
  }
  return SHELL_DEP_OK;
}
static shell_dep_error_t seal_product(audit_t *a,
                                      const shell_act_request_t *r) {
  if (!a->product_site || r->worker || r->stage)
    return SHELL_DEP_EUNMODELED;
  uint64_t missing = a->result.required_ranks & ~a->result.claimed_ranks;
  if (missing && a->result.finding == SG_ACT_CLEAR) {
    unsigned rank = shell_ctz64(missing);
    note(a, SG_ACT_PRODUCT_SEAL, r->site, r->ordinal);
    a->result.product_rank = rank + 1u;
    const unsigned *offsets = a->product_site->offsets;
    a->result.origin =
        (shell_source_span_t){offsets[rank], offsets[rank + 1] - offsets[rank]};
  }
  return SHELL_DEP_OK;
}
/* One source of resource state: compare against the existing
 * ledger before the action, then check residual demand at completion. */
static void cleanup_gap(audit_t *a, const sg_resource_slot_t *row,
                        shell_source_span_t site, unsigned ordinal) {
  if (a->result.finding != SG_ACT_CLEAR)
    return;
  note(a, SG_ACT_EXIT_UNCOVERED, site, ordinal);
  a->result.resource_key = row->key;
  a->result.resource_bits = row->facts & a->rule->exit_rule->protect;
}
static void check_pledges(audit_t *a, shell_source_span_t site,
                          unsigned ordinal) {
  const sg_act_exit_rule_t *q = a->rule->exit_rule;
  for (unsigned j = 0; j < a->ledger->count; ++j) {
    const sg_resource_slot_t *row = a->ledger->rows + j;
    if (!(row->facts & q->protect))
      continue;
    unsigned k = 0;
    while (k < a->pledges && !key_equal(a->bank, a->pledged[k], row->key))
      ++k;
    if (k == a->pledges) {
      cleanup_gap(a, row, site, ordinal);
      return;
    }
  }
}
static void cleanup_due(audit_t *a, const shell_act_request_t *r,
                        const sg_act_selection_t *f) {
  const sg_act_exit_rule_t *q = a->rule->exit_rule;
  if (!q || !q->protect)
    return;
  for (unsigned j = 0; j < a->ledger->count; ++j) {
    const sg_resource_slot_t *row = a->ledger->rows + j;
    if (!(row->facts & q->protect))
      continue;
    if (r && q->after_revision &&
        (!row->revision.length || row->producer >= r->installation->requests)) {
      cleanup_gap(a, row, r->site, r->ordinal);
      break;
    }
    if (r && f->keyed &&
        (!q->frozen_cleanup ||
         r->exit_fields[f->key_field - 1].phase == SHELL_ACT_EXIT_EARLY) &&
        key_equal(a->bank, f->key, row->key))
      continue;
    if (r && q->cover_peer && f->resource && f->resource->peer) {
      unsigned field = f->resource->peer->field;
      if (field && field <= r->args.count &&
          (!q->frozen_cleanup ||
           r->exit_fields[field - 1].phase == SHELL_ACT_EXIT_EARLY) &&
          key_equal(a->bank, r->args.fields[field - 1], row->key))
        continue;
    }
    cleanup_gap(a, row, r ? r->site : row->key,
                r ? r->ordinal : a->result.report.requests);
    break;
  }
}
static shell_dep_error_t apply_request(const shell_act_request_t *r,
                                       unsigned char *raw, void *opaque) {
  audit_t *a = opaque;
  if (a->remaining) {
    if (*a->remaining < a->rule->count)
      return SHELL_DEP_ETRUNC;
    *a->remaining -= a->rule->count;
  }
  sg_act_selection_t f;
  a->requests_seen = r->ordinal + 1;
  if (a->rule->exit_rule && a->rule->exit_rule->before_next && !r->exit_action)
    check_pledges(a, r->site, r->ordinal);
  shell_dep_error_t st = sg_act_select(r, a->rule->forms, a->rule->count, &f);
  if (st != SHELL_DEP_OK)
    return st;
  if (a->rule->exit_rule && a->rule->exit_rule->dedicated &&
      ((f.role == SG_ACT_EXIT_FIELD) != r->exit_action))
    note(a, SG_ACT_EXIT_BINDING, r->site, r->ordinal);
  if (f.product_seal) {
    st = seal_product(a, r);
    if (st)
      return st;
  }
  if (f.create) {
    st = check_create(a, r, &f, a->rule->cwd);
    if (st)
      return st;
  }
  if (f.mask) {
    st = check_mask(a, f.mask, r->mask_known, r->mask, r->site, r->ordinal);
    if (st)
      return st;
  }
  if (f.place) {
    st = check_place(a, r->source, r->cwd, f.place, r);
    if (st)
      return st;
  }
  sg_act_projection_t projected;
  if (a->rule->data) {
    /* A computed spelling is not an interval of original input. */
    if (r->exit_action)
      for (unsigned j = 0; j < r->args.count; ++j)
        if (r->exit_fields[j].synthetic)
          return SHELL_DEP_EUNMODELED;
    sg_act_project(a->rule->data, r, &projected);
    st = data_event(a, r, &f, &projected);
    if (st != SHELL_DEP_OK)
      return st;
  }

  if ((a->rule->exit_rule && a->rule->exit_rule->status_field) ||
      a->rule->check_handlers || (a->rule->reap && f.role == SG_ACT_JOB) ||
      r->output || f.receipt || r->stage ||
      (a->rule->branch && a->rule->branch->producer_key)) {
    a->stage_keys[r->ordinal].activation = r->activation;
    a->stage_keys[r->ordinal].pass =
        r->iteration && !r->iteration->guard ? r->iteration->id : 0;
    a->stage_keys[r->ordinal].family = f.result_family;
    a->stage_keys[r->ordinal].site = r->site;
    a->stage_keys[r->ordinal].known = f.keyed;
    a->stage_keys[r->ordinal].key = f.key;
  }
  if (r->stage) {
    bool exclusive = a->rule->pipeline->exclusive_access;
    if (exclusive || a->rule->pipeline->disjoint_writes) {
      if (!f.writes_known || (exclusive && (!f.access || f.access->walk)))
        return SHELL_DEP_EUNMODELED;
      unsigned mutations = f.write_fields;
      if (exclusive)
        mutations |= f.access->metadata | f.access->removals;
      for (unsigned mask = mutations | (exclusive ? f.access->reads : 0u); mask;
           mask &= mask - 1u) {
        unsigned j = shell_ctz64(mask);
        sg_act_path_t key;
        if (!sg_act_path_resolve(r, j, a->rule->cwd, &key))
          return SHELL_DEP_EUNMODELED;
        st = peer_access(a, (mutations & (1u << j)) != 0, r->stage, &key,
                         r->site, r->ordinal, j + 1);
        if (st != SHELL_DEP_OK)
          return st;
      }
    }
    if (a->rule->pipeline->check_streams) {
      if (!f.stream || f.stream->output_fd > SHELL_ACT_FDS ||
          f.stream->input_fd > SHELL_ACT_FDS)
        return SHELL_DEP_EUNMODELED;
      a->streams[r->stage->number - 1] = f.stream;
      unsigned pos = r->stage->number - 1;
      if (a->rule->data) {
        unsigned input = f.stream->input_fd ? f.stream->input_fd - 1u : 0;
        unsigned output = f.stream->output_fd ? f.stream->output_fd - 1u : 1;
        const shell_act_fd_t *src = r->fds->slot + input,
                             *dest = r->fds->slot + output;
        if (dest->mode == SHELL_ACT_PIPE && dest->writable) {
          a->emitted[pos] |= f.stream->emits;
          if (pos && src->mode == SHELL_ACT_PIPE && src->readable)
            a->emitted[pos] |= a->emitted[pos - 1] & f.stream->forward;
        }
      }
      a->stream_keys[pos].bytes = f.keyed ? r->source + f.key.start : NULL;
      a->stream_keys[pos].length = f.key.length;
      sg_effect_operand_bytes_t name = f.stream->environment_key;
      if (name.length) {
        shell_source_span_t value;
        bool present;
        st = shell_act_environment(r, name.data, name.length, &present, &value);
        if (st != SHELL_DEP_OK)
          return st;
        a->stream_keys[pos].bytes = present ? r->source + value.start : NULL;
        a->stream_keys[pos].length = present ? value.length : 0;
      }
    }
    if (a->joint) {
      unsigned column = r->stage->number - 1;
      for (unsigned j = 0; j < a->joint->rows; j++) {
        unsigned char byte = a->joint->bytes[j * a->joint->width + column];
        if (f.outcomes ? !(f.outcomes->bits[byte / 64u] &
                           (UINT64_C(1) << (byte % 64u)))
                       : byte != f.raw && (!f.alternative || byte != f.other))
          return SHELL_DEP_EUNMODELED;
      }
      f.raw = a->joint->bytes[a->row * a->joint->width + column];
      f.alternative = false;
    }
    if (f.role != SG_ACT_OTHER || f.helper || f.flow_role != SG_ACT_NO_FLOW ||
        f.pass_event || f.attempt ||
        (f.alternative && !a->rule->pipeline->independent) ||
        (a->rule->check_channels && f.channels &&
         (f.channels->protect_reads || f.channels->protect_inputs)))
      return SHELL_DEP_EUNMODELED;
  }
  if (a->rule->check_channels) {
    st = check_channels(a, r, &f);
    if (st != SHELL_DEP_OK)
      return st;
  }
  if (a->rule->settle_before_repeat &&
      f.result_family == a->rule->required_family) {
    if (!f.keyed || !f.key.length)
      return SHELL_DEP_EUNMODELED;
    for (unsigned j = 0; j < r->ordinal; ++j)
      if (a->stage_keys[j].due &&
          key_equal(r->source, f.key, a->stage_keys[j].key)) {
        if (a->result.finding == SG_ACT_CLEAR) {
          note(a, SG_ACT_MISSING_HANDLER, r->site, r->ordinal);
          a->result.other_ordinal = j;
          a->result.prior_status = a->stage_keys[j].raw;
        }
        break;
      }
  }
  if (f.result_fence) {
    if (!a->rule->required_family)
      return SHELL_DEP_EUNMODELED;
    if (a->result.pending_results && a->result.finding == SG_ACT_CLEAR) {
      note(a, SG_ACT_RESULT_FENCE, r->site, r->ordinal);
      for (unsigned j = 0; j < r->ordinal; ++j)
        if (a->stage_keys[j].due) {
          a->result.other_ordinal = j;
          break;
        }
    }
  }
  st = handler_event(a, r, &f, false);
  if (st != SHELL_DEP_OK)
    return st;
  st = record_attempt(a, r, f.attempt);
  if (st != SHELL_DEP_OK)
    return st;
  st = check_patterns(a, r, &f, 0,
                      f.helper ? f.helper->field : r->args.count + 1u, 0);
  if (st != SHELL_DEP_OK)
    return st;
  if (a->rule->check_settings && !(a->rule->data && f.data->roles)) {
    if (!f.settings)
      return SHELL_DEP_EUNMODELED;
    uint32_t bad;
    st = sg_act_settings_eval(r, f.settings, &bad, a->remaining);
    if (st != SHELL_DEP_OK)
      return st;
    if (bad && a->result.finding == SG_ACT_CLEAR) {
      note(a, SG_ACT_SETTINGS, r->site, r->ordinal);
      a->result.setting_bits = bad;
    }
  }
  if (f.helper) {
    if (!a->rule->check_helpers || !r->executable ||
        (a->rule->check_access && !a->rule->check_helper_access))
      return SHELL_DEP_EUNMODELED;
    if (a->rule->pair_count > SG_EFFECT_MAX_RULES)
      return SHELL_DEP_ETRUNC;
    if (a->remaining) {
      if (*a->remaining < a->rule->pair_count ||
          *a->remaining - a->rule->pair_count < f.helper->count)
        return SHELL_DEP_ETRUNC;
      *a->remaining -= a->rule->pair_count + f.helper->count;
    }
    shell_act_request_t child;
    shell_act_fds_t forwarded;
    sg_act_selection_t nested;

    st = sg_act_helper_select(r, f.helper, &child, &nested);
    if (st == SHELL_DEP_OK && nested.product_seal)
      st = seal_product(a, r);
    if (st == SHELL_DEP_OK && nested.tuples && nested.tuples->claim && r->stage)
      return SHELL_DEP_EUNMODELED;
    if (st == SHELL_DEP_OK && nested.tuples && nested.tuples->acknowledge &&
        nested.width != 1u)
      return SHELL_DEP_EUNMODELED;
    if (st == SHELL_DEP_OK && nested.tuples) {
      bool clear = a->result.finding == SG_ACT_CLEAR;
      if (nested.tuples->claim && a->rule->product &&
          a->rule->product->accepted && nested.width != 1u)
        return SHELL_DEP_EUNMODELED;
      st = tuple_event(a, &child, nested.tuples, nested.raw);
      if (clear && a->result.finding != SG_ACT_CLEAR)
        a->result.helper = child.executable;
    }
    if (st == SHELL_DEP_OK && nested.match_use) {
      /* The parent's result domain cannot decide a nested outcome. */
      if (nested.match_use->accepted && nested.width != 1u)
        return SHELL_DEP_EUNMODELED;
      bool clear = a->result.finding == SG_ACT_CLEAR;
      st = capture_batch(a, &child, nested.match_use, nested.raw);
      if (clear && a->result.finding != SG_ACT_CLEAR)
        a->result.helper = child.executable;
    }
    if (st == SHELL_DEP_OK && nested.place) {
      sg_effect_operand_bytes_t dir = {f.helper->search->directory,
                                       f.helper->search->directory_length};
      if (!dir.data || !valid_path_components(dir.data, dir.length, true))
        return SHELL_DEP_EUNMODELED;
      sg_act_path_t path = {.field = dir, .length = dir.length};
      bool match;
      st = place_match(nested.place, &path, &match);
      if (!st && !match && a->result.finding == SG_ACT_CLEAR) {
        note(a, SG_ACT_DIRECTORY, r->site, r->ordinal);
        a->result.helper = child.executable;
      }
    }
    if (st == SHELL_DEP_OK && nested.create) {
      bool clear = a->result.finding == SG_ACT_CLEAR;
      st = check_create(
          a, &child, &nested,
          (sg_effect_operand_bytes_t){f.helper->search->directory,
                                      f.helper->search->directory_length});
      if (clear && a->result.finding == SG_ACT_CREATE_MODE)
        a->result.helper = child.executable;
    }
    if (st == SHELL_DEP_OK && nested.mask) {
      bool clear = a->result.finding == SG_ACT_CLEAR;
      st = check_mask(a, nested.mask, child.mask_known, child.mask, r->site,
                      r->ordinal);
      if (clear && a->result.finding == SG_ACT_MASK)
        a->result.helper = child.executable;
    }
    if (st == SHELL_DEP_OK && a->rule->service && nested.change)
      return SHELL_DEP_EUNMODELED;
    if (st != SHELL_DEP_OK)
      return st;
    if (a->rule->check_channels || a->rule->data) {
      unsigned mask = f.helper->close_channels;
      if (mask) {
        if (!child.fds || (mask >> SHELL_ACT_FDS))
          return SHELL_DEP_EUNMODELED;
        forwarded = *child.fds;
        for (; mask; mask &= mask - 1u)
          act_fd_close(&forwarded, shell_ctz64(mask));
        child.fds = &forwarded;
      }
    }
    if (a->rule->check_channels) {
      bool clear = a->result.finding == SG_ACT_CLEAR;
      st = check_channels(a, &child, &nested);
      if (st != SHELL_DEP_OK)
        return st;
      if (clear && a->result.finding != SG_ACT_CLEAR)
        a->result.helper = child.executable;
    }
    if (a->rule->data) {
      unsigned offset = f.helper->field;
      sg_act_projection_t delegated = {.head = projected.fields[offset - 1]};
      memcpy(delegated.fields, projected.fields + offset,
             child.args.count * sizeof *delegated.fields);
      memcpy(delegated.patterns, projected.patterns + offset,
             child.args.count * sizeof *delegated.patterns);
      bool clear = a->result.finding == SG_ACT_CLEAR;
      st = data_event(a, &child, &nested, &delegated);
      if (st != SHELL_DEP_OK)
        return st;
      if (clear && a->result.finding != SG_ACT_CLEAR)
        a->result.helper = child.executable;
    }
    if (a->rule->exit_rule && a->rule->exit_rule->dedicated &&
        nested.role == SG_ACT_EXIT_FIELD)
      note(a, SG_ACT_EXIT_BINDING, r->site, r->ordinal);
    if (nested.result_fence || nested.result_family)
      return SHELL_DEP_EUNMODELED;
    st = handler_event(a, &child, &nested, true);
    if (st != SHELL_DEP_OK)
      return st;
    if (f.helper->independent_outcomes) {
      st = choose_result(a, &nested);
      if (st != SHELL_DEP_OK)
        return st;
    }
    st = credit_handler(a, &nested, true);
    if (st)
      return st;
    if (a->rule->flow && nested.flow_role != SG_ACT_NO_FLOW) {
      if (nested.alternative)
        return SHELL_DEP_EUNMODELED;
      bool clear = a->result.finding == SG_ACT_CLEAR;
      st = flow_event(a, &child, &nested, f.helper->search);
      if (st != SHELL_DEP_OK)
        return st;
      if (clear && a->result.finding != SG_ACT_CLEAR)
        a->result.helper = child.executable;
    }
    if (a->rule->check_attempts && nested.attempt) {
      bool clear = a->result.finding == SG_ACT_CLEAR;
      st = record_attempt(a, &child, nested.attempt);
      if (st != SHELL_DEP_OK)
        return st;
      if (clear && a->result.finding != SG_ACT_CLEAR)
        a->result.helper = child.executable;
    }
    if ((a->rule->pass || a->rule->counter) && nested.pass_event) {
      if (nested.alternative && a->rule->pass &&
          a->rule->pass->success_minimum && (!nested.raw != !nested.other))
        return SHELL_DEP_EUNMODELED;
      st = pass_event(a, r, &child, &nested);
      if (st != SHELL_DEP_OK)
        return st;
    }
    st = check_patterns(a, r, &nested, f.helper->field, r->args.count + 1u,
                        child.executable);
    if (st != SHELL_DEP_OK)
      return st;
    if (a->rule->check_settings && !(a->rule->data && nested.data->roles)) {
      if (!nested.settings)
        return SHELL_DEP_EUNMODELED;
      uint32_t bad;
      st = sg_act_settings_eval(&child, nested.settings, &bad, a->remaining);
      if (st != SHELL_DEP_OK)
        return st;
      if (bad && a->result.finding == SG_ACT_CLEAR) {
        note(a, SG_ACT_SETTINGS, r->site, r->ordinal);
        a->result.setting_bits = bad;
        a->result.helper = child.executable;
      }
    }
    size_t j = 0;
    for (; j < a->rule->pair_count; ++j) {
      const sg_act_pair_t *pair = a->rule->pairs + j;
      if (pair->wrapper == r->executable && pair->helper == child.executable)
        break;
    }
    if (j == a->rule->pair_count && a->result.finding == SG_ACT_CLEAR) {
      note(a, SG_ACT_HELPER, r->site, r->ordinal);
      a->result.executable = r->executable;
      a->result.helper = child.executable;
    }
    if (a->rule->check_helper_access || r->worker) {
      sg_act_rule_t scope = *a->rule;
      scope.check_access = scope.check_helper_access;
      scope.cwd = (sg_effect_operand_bytes_t){
          f.helper->search->directory, f.helper->search->directory_length};
      scope.grants = scope.helper_grants;
      scope.grant_count = scope.helper_grant_count;
      if (scope.check_access && scope.pair_scopes && j < scope.pair_count) {
        for (size_t k = j + 1; k < scope.pair_count; ++k)
          if (scope.pairs[k].wrapper == r->executable &&
              scope.pairs[k].helper == child.executable)
            return SHELL_DEP_EUNMODELED;
        scope.grants = scope.pair_scopes[j].grants;
        scope.grant_count = scope.pair_scopes[j].count;
      }
      bool clear = a->result.finding == SG_ACT_CLEAR;
      st = footprint(a, &child, nested, &scope);
      if (st != SHELL_DEP_OK)
        return st;
      if (clear && a->result.finding != SG_ACT_CLEAR)
        a->result.helper = child.executable;
    }
  }
  uint64_t prior_state = a->result.state;
  if (a->rule->service && f.change && f.change->probe) {
    if (r->stage || r->worker || f.width != 2u || !f.alternative)
      return SHELL_DEP_EUNMODELED;
    if ((a->result.state & f.change->probe) != f.change->probe)
      f.raw = f.other;
    f.alternative = false;
  }
  st = choose_result(a, &f);
  if (st != SHELL_DEP_OK)
    return st;
  st = credit_handler(a, &f, false);
  if (st)
    return st;
  if (a->rule->required_family && f.result_family == a->rule->required_family &&
      permits_byte(a->rule->demand_results, f.raw)) {
    unsigned live = ++a->result.pending_results;
    if (live > a->result.peak_results)
      a->result.peak_results = live;
    if (a->rule->result_limit && live > a->rule->result_limit)
      note(a, SG_ACT_RESULT_PEAK, r->site, r->ordinal);
    a->stage_keys[r->ordinal].due = true;
    a->stage_keys[r->ordinal].raw = f.raw;
    st = observe_result(a, r->ordinal, false);
    if (st)
      return st;
  }
  if (a->rule->transfer) {
    st = transfer_event(a, r, &f);
    if (st)
      return st;
  }
  if (f.tuples) {
    st = tuple_event(a, r, f.tuples, f.raw);
    if (st)
      return st;
  }
  if (f.match_use) {
    st = capture_batch(a, r, f.match_use, f.raw);
    if (st)
      return st;
  }
  if (f.parser_tail) {
    st = parser_suffix(a, r, f.parser_tail);
    if (st)
      return st;
  }
  if (f.companion) {
    st = companion_event(a, r, &f);
    if (st)
      return st;
  }
  if (a->rule->parallel) {
    st = sg_parallel_apply(a->parallel, a->rule->parallel, r, &f, &a->result);
    if (st)
      return st;
  } else if (f.update)
    return SHELL_DEP_EUNMODELED;
  if (a->rule->ledger) {
    if (r->exit_action && a->rule->exit_rule &&
        a->rule->exit_rule->exact_pledge) {
      const sg_act_exit_rule_t *q = a->rule->exit_rule;
      unsigned mask = f.keyed ? 1u << (f.key_field - 1) : 0u;
      if (f.resource && f.resource->peer) {
        unsigned peer = f.resource->peer->field;
        if (!peer || peer > r->args.count || !q->cover_peer)
          return SHELL_DEP_EUNMODELED;
        mask |= 1u << (peer - 1);
      }
      if (mask != q->pledge)
        note(a, SG_ACT_EXIT_BINDING, r->site, r->ordinal);
    }
    if (r->exit_action && a->rule->exit_rule && a->rule->exit_rule->due_only) {
      for (unsigned k = 0; k < a->pledges; ++k) {
        unsigned j = 0;
        while (j < a->ledger->count &&
               (!(a->ledger->rows[j].facts & a->rule->exit_rule->protect) ||
                !key_equal(a->bank, a->pledged[k], a->ledger->rows[j].key)))
          ++j;
        if (j == a->ledger->count && a->result.finding == SG_ACT_CLEAR) {
          note(a, SG_ACT_EXIT_EXCESS, r->site, r->ordinal);
          a->result.resource_key = a->pledged[k];
        }
      }
    }
    if (r->exit_action)
      cleanup_due(a, r, &f);
    st = sg_ledger_apply(a->ledger, a->rule->ledger, r, &f, &a->result);
    if (st)
      return st;
    if (a->rule->exit_rule && a->rule->exit_rule->protect) {
      const sg_act_exit_rule_t *q = a->rule->exit_rule;
      unsigned live = 0;
      for (unsigned j = 0; j < a->ledger->count; ++j)
        live += (a->ledger->rows[j].facts & q->protect) != 0;
      if (a->trace &&
          (a->trace->view->cleanup_steps || a->trace->view->cleanup_keys)) {
        st = sg_trace_put(a->trace, 68, &live, sizeof live);
        if (st)
          return st;
        if (a->trace->view->cleanup_keys)
          for (unsigned i = 0; i < a->ledger->count; ++i) {
            const sg_resource_slot_t *row =
                a->ledger->rows + a->ledger->order[i];
            uint64_t visible = row->facts & q->protect;
            if (!visible)
              continue;
            st = sg_trace_put(a->trace, 69, a->bank + row->key.start,
                              row->key.length);
            if (st)
              return st;
            st = sg_trace_put(a->trace, 70, &visible, sizeof visible);
            if (st)
              return st;
          }
      }
      if (live > a->result.peak_cleanup)
        a->result.peak_cleanup = live;
      if (q->live_limit && live > q->live_limit)
        note(a, SG_ACT_EXIT_PEAK, r->site, r->ordinal);
    }
    if (a->rule->exit_rule && a->rule->exit_rule->prearmed && !r->exit_action)
      check_pledges(a, r->site, r->ordinal);
  } else if (f.resource)
    return SHELL_DEP_EUNMODELED;
  if (a->rule->check_tools) {
    if (!r->executable)
      return SHELL_DEP_EUNMODELED;
    size_t lo = 0, hi = a->rule->tool_count;
    while (lo < hi) {
      size_t mid = lo + (hi - lo) / 2;
      if (a->rule->tools[mid] < r->executable)
        lo = mid + 1;
      else
        hi = mid;
    }
    if (lo == a->rule->tool_count || a->rule->tools[lo] != r->executable) {
      if (a->result.finding == SG_ACT_CLEAR)
        a->result.executable = r->executable;
      note(a, SG_ACT_TOOL, r->site, r->ordinal);
    }
  }
  if (a->rule->branch && a->rule->branch->source_statuses)
    a->stage_keys[r->ordinal].raw = f.raw;
  if (a->rule->window) {
    st = measure(a, r, &f);
    if (st != SHELL_DEP_OK)
      return st;
  }
  if (a->rule->service) {
    st = service_event(a, r, &f);
    if (st != SHELL_DEP_OK)
      return st;
  }
  if (a->trace && a->trace->view->transitions) {
    uint64_t mask = a->trace->view->transitions;
    if ((prior_state ^ a->result.state) & mask) {
      uint64_t pair[] = {prior_state & mask, a->result.state & mask};
      st = sg_trace_put(a->trace, 24, pair, sizeof pair);
      if (st)
        return st;
    }
  }
  st = flow_event(a, r, &f, NULL);
  if (st != SHELL_DEP_OK)
    return st;
  st = pass_event(a, r, r, &f);
  if (st != SHELL_DEP_OK)
    return st;
  if (f.decision_event && a->rule->branch) {
    const sg_act_branch_t *q = a->rule->branch;
    const shell_act_decision_t *d = governing(r, q->owner);
    if (!d || !branch_allowed(a, q, d))
      note(a, SG_ACT_BRANCH_SCOPE, r->site, r->ordinal);
    else {
      if (q->producer_key) {
        unsigned src = q->comparison ? d->compared : d->producer;
        if (src && (!a->stage_keys[src - 1u].known || !f.keyed))
          return SHELL_DEP_EUNMODELED;
        if (!src || !key_equal(r->source, f.key, a->stage_keys[src - 1u].key)) {
          if (src && a->result.finding == SG_ACT_CLEAR)
            a->result.other_ordinal = src - 1u;
          note(a, SG_ACT_BRANCH_KEY, r->site, r->ordinal);
        }
      }
      if (q->propagate_failure)
        a->last_failure[d->identity] = f.raw ? (uint16_t)(r->ordinal + 1u) : 0;
      if (q->limit_attempts && ++a->branch_attempts[d->identity] > q->attempts)
        note(a, SG_ACT_BRANCH_LIMIT, r->site, r->ordinal);
      if ((!q->successful && !q->propagate_failure) || !f.raw)
        ++a->branch_events[d->identity];
    }
  }
  if (f.checkpoint && a->rule->input) {
    st = checkpoint(a, r, &f);
    if (st != SHELL_DEP_OK)
      return st;
  }
  if (f.input_event && a->rule->input) {
    if (r->stage || r->worker) {
      if (a->rule->input->retire_prefix ||
          (a->rule->pass && a->rule->pass->settle_prefix))
        return SHELL_DEP_EUNMODELED;
      a->concurrent_inputs = true;
    }
    st = input_event(a, r, &f);
    if (st != SHELL_DEP_OK)
      return st;
  }
  if (f.frame_event && a->rule->frame) {
    const sg_act_frame_t *contract = a->rule->frame;
    const shell_act_call_t *owner = r->call;
    while (owner && !selected_frame(contract, owner))
      owner = contract->descendants ? owner->caller : NULL;
    if (!owner) {
      if (contract->confined)
        note(a, SG_ACT_FRAME_ESCAPE, r->site, r->ordinal);
    } else {
      unsigned d = owner->depth;
      if (contract->same_shell && (r->stage || owner->shell != r->child))
        frame_note(a, owner, SG_ACT_FRAME_ESCAPE, f.raw);
      if (contract->preserve_fds) {
        if (!owner->fds || !r->fds || contract->preserve_fds >> SHELL_ACT_FDS)
          return SHELL_DEP_EUNMODELED;
        for (unsigned j = 0; j < SHELL_ACT_FDS; ++j)
          if ((contract->preserve_fds & (1u << j)) &&
              owner->fds->slot[j].origin != r->fds->slot[j].origin)
            frame_note(a, owner, SG_ACT_FRAME_HANDLE, f.raw);
      }
      if (a->frames[d].sealed)
        frame_note(a, owner, SG_ACT_FRAME_DELEGATE, f.raw);
      a->frames[d].last_raw = f.raw;
      if (contract->cursor && contract->cursor->acknowledged) {
        if (contract->cursor->fixed_retry) {
          unsigned first = contract->cursor->batch_from - 1;
          unsigned width = first < r->args.count ? r->args.count - first : 0;
          if (a->frames[d].cursor_attempts && width != a->frames[d].retry_width)
            frame_note(a, owner, SG_ACT_FRAME_RETRY_WIDTH, f.raw);
          a->frames[d].retry_width = width;
        }
        const sg_act_cursor_t *cursor = contract->cursor;
        if ((cursor->attempts &&
             a->frames[d].cursor_attempts >= cursor->attempts) ||
            (a->frames[d].cursor_attempts &&
             !permits_byte(cursor->retry, a->frames[d].cursor_raw)))
          frame_note(a, owner, SG_ACT_FRAME_RETRY, f.raw);
        a->frames[d].cursor_raw = f.raw;
        if (cursor->credit ? permits_byte(cursor->credit, f.raw) : !f.raw)
          a->frames[d].cursor_attempts = 0;
        else
          ++a->frames[d].cursor_attempts;
      }
      if (contract->cursor && contract->cursor->acknowledged) {
        const sg_act_cursor_t *q = contract->cursor;
        if ((!q->batch_from && !f.keyed) || f.alternative)
          return SHELL_DEP_EUNMODELED;
        unsigned j = a->frames[d].acknowledged;
        unsigned first = q->batch_from ? q->batch_from - 1 : 0;
        unsigned width =
            q->batch_from ? (first < r->args.count ? r->args.count - first : 0)
                          : 1;
        bool ok = !r->stage && r->child == owner->shell &&
                  r->worker == owner->worker && width &&
                  j <= owner->entry.count && width <= owner->entry.count - j;
        for (unsigned k = 0; ok && k < width; ++k) {
          shell_source_span_t got =
              q->batch_from ? r->args.fields[first + k] : f.key;
          shell_source_span_t expected = owner->entry.fields[j + k];
          ok = key_equal(r->source, got, expected) &&
               (!contract->same_origin || got.start == expected.start);
        }
        if (!ok)
          frame_note(a, owner,
                     q->batch_from ? SG_ACT_FRAME_VECTOR_BATCH
                                   : SG_ACT_FRAME_SKIP,
                     f.raw);
        else if (q->credit ? permits_byte(q->credit, f.raw) : !f.raw)
          a->frames[d].acknowledged += width;
      }
      if (contract->cursor && contract->cursor->pending_limit &&
          a->frames[d].acknowledged >
              a->frames[d].retired + (uint64_t)contract->cursor->pending_limit)
        frame_note(a, owner, SG_ACT_FRAME_BACKLOG, f.raw);
      if (contract->cursor && contract->cursor->whole_batches &&
          a->frames[d].acknowledged)
        a->frames[d].boundaries |= 1u << (a->frames[d].acknowledged - 1);
      if (contract->cursor && contract->cursor->acknowledged) {
        unsigned held = 0;
        for (const shell_act_call_t *x = owner; x; x = x->caller)
          if (selected_frame(contract, x) &&
              a->frames[x->depth].acknowledged > a->frames[x->depth].retired)
            held +=
                a->frames[x->depth].acknowledged - a->frames[x->depth].retired;
        if (held > a->result.peak_pending)
          a->result.peak_pending = held;
      }
      if (contract->forward_from) {
        unsigned base = contract->forward_from - 1u;
        bool ok =
            base <= r->args.count && r->args.count - base == owner->entry.count;
        for (unsigned j = 0; ok && j < owner->entry.count; ++j) {
          shell_source_span_t given = r->args.fields[base + j],
                              expected = owner->entry.fields[j];
          ok = key_equal(r->source, given, expected) &&
               (!contract->same_origin || given.start == expected.start);
        }
        if (!ok)
          frame_note(a, owner, SG_ACT_FRAME_VECTOR, f.raw);
      }
      if (contract->ordered_sweep || contract->successful_prefix) {
        if (contract->ordered_sweep && contract->successful_prefix)
          return SHELL_DEP_EUNMODELED;
        if (!f.keyed)
          return SHELL_DEP_EUNMODELED;
        unsigned at = contract->successful_prefix ? a->frames[d].progress
                                                  : a->frames[d].events;
        bool ok = !r->stage && at < owner->entry.count;
        if (ok) {
          shell_source_span_t item = owner->entry.fields[at];
          ok = key_equal(r->source, item, f.key) &&
               (!contract->same_origin || item.start == f.key.start);
        }
        if (!ok)
          frame_note(a, owner, SG_ACT_FRAME_ORDER, f.raw);
        else if (!f.raw)
          ++a->frames[d].progress;
      }
      if (contract->entry_field) {
        if (!f.keyed)
          return SHELL_DEP_EUNMODELED;
        bool ok = contract->entry_field <= owner->entry.count && f.key.length;
        if (ok) {
          shell_source_span_t key =
              owner->entry.fields[contract->entry_field - 1u];
          ok = key_equal(r->source, key, f.key) &&
               (!contract->same_origin || key.start == f.key.start);
        }
        if (!ok)
          frame_note(a, owner, SG_ACT_FRAME_KEY, f.raw);
      }
      if (f.raw && !a->frames[d].failed) {
        a->frames[d].failed = r->ordinal + 1u;
        a->frames[d].first_error = f.raw;
      }
      a->frames[d].last = r->ordinal + 1u;
      unsigned n = ++a->frames[d].events;
      if (contract->bound_events && n > contract->maximum_events)
        frame_note(a, owner, SG_ACT_FRAME_EVENTS, f.raw);
      if (!contract->success_only || !f.raw)
        ++a->frames[d].credit;
    }
  }
  if (f.delivery && f.delivery->verbatim && !f.delivery->logged)
    return SHELL_DEP_EUNMODELED;
  bool logged = f.delivery && f.delivery->logged;
  if (logged && (!a->rule->stream || !a->rule->stream->external ||
                 f.delivery->action != SG_ACT_ROW_DELIVER))
    return SHELL_DEP_EUNMODELED;
  if (f.delivery) {
    st = delivery_window(a, r, &f);
    if (st != SHELL_DEP_OK)
      return st;
  }
  if (f.receipt) {
    st = use_receipt(a, r, f.receipt);
    if (st != SHELL_DEP_OK)
      return st;
  }
  if (r->output && f.output) {
    a->receipts[r->ordinal].family = f.output->family;
    a->receipts[r->ordinal].pass = r->iteration ? r->iteration->id : 0;
    a->receipts[r->ordinal].call = r->activation;
    a->receipts[r->ordinal].worker = r->worker;
    a->receipts[r->ordinal].shell = r->child ? r->child->identity : 0;
    a->receipts[r->ordinal].raw = f.raw;
  }
  shell_act_output_t direct = {0};
  shell_act_output_t *destination =
      r->output                                      ? r->output
      : a->rule->stream && a->rule->stream->external ? &direct
                                                     : NULL;
  if (destination) {
    if (a->rule->write && a->rule->write->forbid_masking &&
        r->masks_output_status && f.raw && a->result.finding == SG_ACT_CLEAR) {
      a->result.prior_status = f.raw;
      note(a, SG_ACT_WRITE_MASKED, r->site, r->ordinal);
    }
    if (!f.output || f.helper || (r->output && f.output->encode))
      return SHELL_DEP_EUNMODELED;
    if (f.output->environment.length) {
      if (f.output->when || f.output->field || f.output->cases ||
          f.output->separate_failure)
        return SHELL_DEP_EUNMODELED;
      bool present;
      shell_source_span_t value;
      st =
          shell_act_environment(r, f.output->environment.data,
                                f.output->environment.length, &present, &value);
      if (st != SHELL_DEP_OK)
        return st;
      if (!present && !f.output->absent_known)
        return SHELL_DEP_EUNMODELED;
      *destination = (shell_act_output_t){
          .known = true, .bytes = present ? value : f.output->alternate};
    } else if (f.output->when) {
      if (!a->rule->service || r->stage || r->worker || f.output->field ||
          f.output->cases || f.output->separate_failure)
        return SHELL_DEP_EUNMODELED;
      *destination = (shell_act_output_t){
          .known = true,
          .bytes = (prior_state & f.output->when) == f.output->when
                       ? f.output->bytes
                       : f.output->alternate};
    } else if (f.output->cases) {
      if (f.output->field || f.output->separate_failure)
        return SHELL_DEP_EUNMODELED;
      if (f.output->case_count > 256)
        return SHELL_DEP_ETRUNC;
      for (size_t i = 0; i < f.output->case_count; ++i) {
        const sg_act_output_case_t *row = f.output->cases + i;
        if (!(row->statuses.bits[f.raw / 64u] & (UINT64_C(1) << (f.raw % 64u))))
          continue;
        if (destination->known)
          return SHELL_DEP_EUNMODELED;
        *destination = (shell_act_output_t){.known = true, .bytes = row->bytes};
      }
      if (!destination->known)
        return SHELL_DEP_EUNMODELED;
    } else if (f.output->field) {
      if (f.output->separate_failure || f.output->field > r->args.count)
        return SHELL_DEP_EUNMODELED;
      *destination = (shell_act_output_t){
          .known = true, .bytes = r->args.fields[f.output->field - 1u]};
    } else
      *destination = (shell_act_output_t){
          .known = true,
          .bytes = f.raw && f.output->separate_failure ? f.output->failure
                                                       : f.output->bytes};
  }
  if (direct.known) {
    uint64_t prior = a->result.records;
    unsigned calls = a->result.emissions;
    bool partial = a->result.partial_record;
    st = direct_print(a, r, direct.bytes, f.output, f.delivery);
    if (st)
      return st;
    if (logged &&
        (f.output->field != f.delivery->field || calls == a->result.emissions ||
         partial || a->result.partial_record || a->result.records != prior + 1))
      note(a, SG_ACT_QUEUE_LOG, r->site, r->ordinal);
  }
  if (r->cursor) {
    if (!f.consume || f.helper)
      return SHELL_DEP_EUNMODELED;
    unsigned count = f.raw && f.consume->separate_failure
                         ? f.consume->failure_count
                         : f.consume->count;
    if (f.consume->rewind) {
      bool changed;
      st = shell_act_rewind(r, f.consume->fd, &changed);
      if (st != SHELL_DEP_OK)
        return st;
      if (!changed)
        note(a, SG_ACT_CONSUME_SEEK, r->site, r->ordinal);
    }
    if (count || f.consume->check_start || f.consume->require_end) {
      shell_act_take_t used;
      st = f.consume->records
               ? shell_act_take_records(r, f.consume->fd, count,
                                        f.consume->delimiter, &used)
               : shell_act_take(r, f.consume->fd, count, &used);
      if (st != SHELL_DEP_OK)
        return st;
      if (f.consume->check_start && used.start != f.consume->start)
        note(a, SG_ACT_CONSUME_START, r->site, r->ordinal);
      if (f.consume->require_end && !used.exhausted)
        note(a, SG_ACT_CONSUME_TAIL, r->site, r->ordinal);
      if (f.consume->require_full && used.short_read)
        note(a, SG_ACT_CONSUME_SHORT, r->site, r->ordinal);
      if (a->rule->queue && a->rule->queue->guard_only &&
          used.feed == a->rule->queue->feed && used.next != used.start)
        note(a, SG_ACT_QUEUE_DRAIN, r->site, r->ordinal);
      a->result.consumed += used.next - used.start;
    }
  } else if (f.consume && (f.consume->require_end || f.consume->rewind ||
                           (f.consume->count || f.consume->separate_failure ||
                            f.consume->check_start)))
    return SHELL_DEP_EUNMODELED;
  if (a->trace) {
    if (r->stage || f.helper ||
        (r->worker && (!a->trace->view->private_workers || f.expose)))
      return SHELL_DEP_EUNMODELED;
    if (f.expose) {
      st = sg_trace_request(a->trace, r, &f);
      if (st)
        return st;
    }
  }
  *raw = f.raw;
  st = footprint(a, r, f, a->rule);
  if (st != SHELL_DEP_OK)
    return st;
  if (a->rule->exit_rule && r->exit_action) {
    const sg_act_exit_rule_t *q = a->rule->exit_rule;
    if (q->only_required && !permits_byte(q->required, r->incoming_exit))
      note(a, SG_ACT_EXIT_WRITE, r->site, r->ordinal);
    if (!permits_byte(q->credited, f.raw))
      note(a, SG_ACT_EXIT_FAILED, r->site, r->ordinal);
  }
  if (a->rule->exit_rule && r->exit_action) {
    const sg_act_exit_rule_t *q = a->rule->exit_rule;
    unsigned selected = q->stable | q->late_only;
    if (selected >> r->args.count)
      note(a, SG_ACT_EXIT_BINDING, r->site, r->ordinal);
    for (unsigned j = 0; j < r->args.count; ++j) {
      const shell_act_exit_field_t *x = r->exit_fields + j;
      if ((q->late_only & (1u << j)) && x->phase != SHELL_ACT_EXIT_LATE)
        note(a, SG_ACT_EXIT_BINDING, r->site, r->ordinal);
      if (q->stable & (1u << j)) {
        if (!x->known)
          return SHELL_DEP_EUNMODELED;
        if (!key_equal(r->source, x->registered, r->args.fields[j]))
          note(a, SG_ACT_EXIT_VALUE, r->site, r->ordinal);
      }
    }
  }
  if (a->rule->exit_rule && r->exit_action) {
    const sg_act_exit_rule_t *q = a->rule->exit_rule;
    const shell_act_install_t *t = r->installation;
    if ((q->same_mask && (!t->mask_known || !r->mask_known)) ||
        (q->same_directory && (!t->cwd.length || !r->cwd.length)))
      return SHELL_DEP_EUNMODELED;
    if ((q->same_mask && t->mask != r->mask) ||
        (q->same_directory && !key_equal(r->source, t->cwd, r->cwd)))
      note(a, SG_ACT_EXIT_VALUE, r->site, r->ordinal);
  }
  if (a->rule->exit_rule && a->rule->exit_rule->status_field &&
      r->exit_action) {
    const sg_act_exit_rule_t *q = a->rule->exit_rule;
    const shell_act_exit_field_t *x = q->status_field <= r->args.count
                                          ? r->exit_fields + q->status_field - 1
                                          : NULL;
    if (!x || !x->status || !x->result_source ||
        a->stage_keys[x->result_source - 1].family != q->status_family)
      note(a, SG_ACT_EXIT_BINDING, r->site, r->ordinal);
    else {
      unsigned src = x->result_source - 1;
      if (q->keyed_result) {
        if (!a->stage_keys[src].known || !f.keyed)
          return SHELL_DEP_EUNMODELED;
        if (!f.key.length || !key_equal(a->bank, f.key, a->stage_keys[src].key))
          note(a, SG_ACT_EXIT_BINDING, r->site, r->ordinal);
      }
      if (q->latest_result)
        for (unsigned j = src + 1; j < r->ordinal; ++j) {
          if (a->stage_keys[j].family != q->status_family)
            continue;
          if (q->keyed_result) {
            if (!a->stage_keys[j].known)
              return SHELL_DEP_EUNMODELED;
            if (!key_equal(a->bank, f.key, a->stage_keys[j].key))
              continue;
          }
          note(a, SG_ACT_EXIT_BINDING, r->site, r->ordinal);
          break;
        }
    }
  }
  if (r->exit_action && a->trace &&
      (a->trace->view->exit_steps || a->trace->view->exit_values)) {
    unsigned char header[2 + SHELL_ACT_ARGS] = {r->incoming_exit, f.raw};
    for (unsigned j = 0; j < r->args.count; ++j)
      header[2 + j] = (unsigned char)r->exit_fields[j].phase;
    st = sg_trace_put(a->trace, 65, header, 2u + r->args.count);
    if (st)
      return st;
    st = sg_trace_put(a->trace, 66, r->source + r->command.start,
                      r->command.length);
    if (st)
      return st;
    if (a->trace->view->exit_values)
      for (unsigned j = 0; j < r->args.count; ++j) {
        shell_source_span_t field = r->args.fields[j];
        st = sg_trace_put(a->trace, 67, r->source + field.start, field.length);
        if (st)
          return st;
      }
  }
  if (a->rule->require_exit_capture && r->exit_action) {
    if (f.role != SG_ACT_EXIT_FIELD || !f.keyed || !a->rule->exit_name_length)
      return SHELL_DEP_EUNMODELED;
    a->exit_selected = true;
    const shell_act_exit_field_t *x = r->exit_fields + f.key_field - 1;
    if (x->phase != SHELL_ACT_EXIT_EARLY || !x->known ||
        !key_equal(r->source, f.key, x->registered) ||
        x->name.length != a->rule->exit_name_length ||
        memcmp(r->source + x->name.start, a->rule->exit_name, x->name.length))
      note(a, SG_ACT_EXIT_BINDING, r->site, r->ordinal);
    else if (a->rule->expected_length &&
             (a->rule->expected_length != f.key.length ||
              memcmp(r->source + f.key.start, a->rule->expected_exit,
                     f.key.length)))
      note(a, SG_ACT_EXIT_VALUE, r->site, r->ordinal);
    else if (a->rule->require_exit_success && f.raw)
      note(a, SG_ACT_EXIT_FAILED, r->site, r->ordinal);
  }
  if (f.role == SG_ACT_PAYLOAD) {
    if (!f.keyed)
      return SHELL_DEP_EUNMODELED;
    ++a->result.payloads;
    if (f.key.length > a->result.largest_payload)
      a->result.largest_payload = f.key.length;
    if (a->rule->bound_payload && f.key.length > a->rule->payload_limit)
      note(a, SG_ACT_PAYLOAD_LIMIT, r->site, r->ordinal);
  }
  if (a->rule->lock_order && f.role == SG_ACT_RELEASE) {
    if (!r->worker || !f.keyed || !f.key.length)
      return SHELL_DEP_EUNMODELED;
    unsigned index = lock_index(&a->order, r->source, f.key);
    uint64_t *held = &a->order.held[r->worker - 1u];
    if (index == a->order.count || !(*held & (UINT64_C(1) << index)))
      note(a, SG_ACT_LOCK_OWNERSHIP, r->site, r->ordinal);
    else if (!f.raw)
      *held &= ~(UINT64_C(1) << index);
  }
  if (a->rule->lock_order && f.role == SG_ACT_ACQUIRE) {
    unsigned before = a->order.used;
    if (!f.keyed)
      return SHELL_DEP_EUNMODELED;
    st = sg_act_acquire(&a->order, r, f.key, f.raw);
    if (st != SHELL_DEP_OK)
      return st;
    unsigned other;
    if (a->result.finding == SG_ACT_CLEAR && before != a->order.used &&
        sg_act_closes_cycle(&a->order, r->live, &other)) {
      note(a, SG_ACT_LOCK_CYCLE, r->site, r->ordinal);
      a->result.other_ordinal = other;
    }
  }
  uint32_t worker_bit = r->worker ? UINT32_C(1) << (r->worker - 1u) : 0;
  if (worker_bit && r->drain) {
    a->drain = worker_bit;
    a->launches[r->worker - 1u].site = r->launch;
    a->launches[r->worker - 1u].ordinal = r->ordinal;
  }
  if (f.collect) {
    st = collect_job(a, r, &f);
    if (st)
      return st;
  }
  if (a->rule->reap && f.role == SG_ACT_JOB &&
      (!worker_bit || !f.keyed || !f.key.length || f.helper ||
       (a->jobs & worker_bit)))
    return SHELL_DEP_EUNMODELED;
  if (a->rule->reap && f.role == SG_ACT_JOB)
    a->stage_keys[r->ordinal].raw = f.raw;
  if (worker_bit && f.role == SG_ACT_JOB) {
    if (!(a->jobs & worker_bit)) {
      a->launches[r->worker - 1u].site = r->launch;
      a->launches[r->worker - 1u].ordinal = r->ordinal;
    }
    a->jobs |= worker_bit;
    uint32_t live = r->live & a->jobs;
    unsigned n = 0;
    while (live) {
      ++n;
      live &= live - 1u;
    }
    if (n > a->result.peak_selected)
      a->result.peak_selected = n;
    if (a->rule->bound_pending && n > a->rule->pending_limit)
      note(a, SG_ACT_JOB_LIMIT, r->site, r->ordinal);
  }
  if (a->rule->prepared) {
    unsigned d = r->depth ? ACT_JOBS + r->depth : r->worker;
    /* A function entered after the fork has its own live depth. Only
     * the inherited activation needs another slot per nested child. */
    unsigned shell = r->child ? r->child->identity : 0;
    if (r->child && r->child->activation == r->activation)
      d = ACT_JOBS + SHELL_SAIR_MAX_ACTIVE_FUNCTIONS + r->child->depth;
    unsigned pass = a->rule->pass && a->rule->pass->fresh_prepare
                        ? selected_pass(a->rule->pass, r)
                        : 0;
    if (a->credit[d].shell != shell ||
        a->credit[d].activation != r->activation || a->credit[d].pass != pass) {
      a->credit[d].shell = shell;
      a->credit[d].pass = pass;
      a->credit[d].activation = r->activation;
      a->credit[d].prepared = false;
    }
    if (a->rule->same_prepared_key &&
        (f.role == SG_ACT_PREPARE || f.role == SG_ACT_USE) &&
        (!f.keyed || !f.key.length))
      return SHELL_DEP_EUNMODELED;
    if (f.role == SG_ACT_PREPARE) {
      a->credit[d].prepared = !f.raw;
      a->credit[d].key = f.key;
    }
    if (f.role == SG_ACT_USE) {
      if (!a->credit[d].prepared ||
          (a->rule->same_prepared_key &&
           !key_equal(r->source, f.key, a->credit[d].key)))
        note(a, SG_ACT_UNPREPARED, r->site, r->ordinal);
      if (a->rule->consume_preparation)
        a->credit[d].prepared = false;
    }
  }
  if (a->rule->lifo && (f.role == SG_ACT_SAVE || f.role == SG_ACT_RESTORE)) {
    if (!f.keyed || !f.key.length)
      return SHELL_DEP_EUNMODELED;
    bool success_only = f.role == SG_ACT_SAVE ? a->rule->successful_save
                                              : a->rule->successful_restore;
    if (success_only && f.raw)
      return SHELL_DEP_OK;
    unsigned w = r->worker;
    unsigned owner = a->rule->pass && (a->rule->pass->isolate_stack ||
                                       a->rule->pass->balance_body)
                         ? selected_pass(a->rule->pass, r)
                         : 0;
    if (f.role == SG_ACT_SAVE) {
      a->stack[a->used] =
          (saved_t){f.key, r->site, r->ordinal, a->top[w], owner};
      a->top[w] = ++a->used;
      if (++a->depth[w] > a->result.peak_saved)
        a->result.peak_saved = a->depth[w];
    } else if (!a->top[w])
      note(a, SG_ACT_UNDERFLOW, r->site, r->ordinal);
    else {
      const saved_t *top = &a->stack[a->top[w] - 1u];
      if (top->pass != owner && a->rule->pass->isolate_stack &&
          a->result.finding == SG_ACT_CLEAR) {
        note(a, SG_ACT_PASS_STACK, r->site, r->ordinal);
        a->result.pass_id = owner;
        a->result.other_ordinal = top->ordinal;
      }
      if (!key_equal(r->source, f.key, top->key))
        note(a, SG_ACT_ORDER, r->site, r->ordinal);
      a->top[w] = top->previous;
      --a->depth[w];
    }
  }
  return SHELL_DEP_OK;
}
bool sg_act_sources(const shell_act_entry_t *entry, const sg_act_rule_t *rule,
                    const shell_act_report_t *report,
                    shell_source_span_t *site) {
  for (uint32_t pending = report->read_set; pending; pending &= pending - 1u) {
    unsigned j = shell_ctz64(pending);
    const shell_act_file_t *file = entry->files + j;
    size_t k = 0;
    while (k < rule->version_count &&
           (rule->versions[k].object != file->object ||
            rule->versions[k].version != file->version))
      ++k;
    if (k == rule->version_count) {
      *site = report->first_read[j];
      return false;
    }
  }
  return true;
}
static void audit_remaining(void *opaque, const char *s, shell_act_args_t left,
                            unsigned requests) {
  audit_t *a = opaque;
  const sg_act_input_t *q = a->rule->input;
  unsigned start = 0;
  while (start < a->inputs->count &&
         (a->result.input_mask & (UINT32_C(1) << start)))
    ++start;
  bool valid = q->ordered && left.count == a->inputs->count - start;
  for (unsigned j = 0; valid && j < left.count; ++j) {
    shell_source_span_t x = a->inputs->fields[start + j], y = left.fields[j];
    valid = key_equal(s, x, y) && (!q->same_origin || x.start == y.start);
  }
  if (!valid)
    note(a, SG_ACT_INPUT_SUFFIX,
         start < a->inputs->count ? a->inputs->fields[start]
                                  : (shell_source_span_t){0},
         requests);
}
static void parser_close(audit_t *a, const shell_act_call_t *call,
                         unsigned ordinal) {
  const sg_act_parser_rule_t *q = a->rule->parser;
  if (!q || (call && (call->worker || call->shell)) || !parser_owner(q, call))
    return;
  unsigned d = call ? call->depth : 0;
  if (a->shift_due[d].scan) {
    note(a, SG_ACT_PARSER_SHIFT, call ? call->site : (shell_source_span_t){0},
         ordinal);
    a->shift_due[d].scan = 0;
  }

  if (a->due_option[d].id) {
    note(a, SG_ACT_OPTION_OMITTED, a->due_option[d].site,
         a->due_option[d].ordinal);
    a->due_option[d].id = 0;
  }
  unsigned id = call ? call->identity : 0;
  if (q->exhaust && (a->partial_scans[id / 64u] & (UINT64_C(1) << (id % 64u))))
    note(a, SG_ACT_PARSER_INCOMPLETE,
         call ? call->site : (shell_source_span_t){0}, ordinal);
  bool seen = (a->parsed_calls[id / 64u] & (UINT64_C(1) << (id % 64u))) != 0;
  if (q->required && seen)
    for (unsigned j = 0; j < 4; j++)
      if (q->required->bits[j] & ~a->parsed_bytes[d].bits[j]) {
        note(a, SG_ACT_PARSER_REQUIRED,
             call ? call->site : (shell_source_span_t){0}, ordinal);
        break;
      }
  a->parsed_bytes[d] = (sg_act_outcomes_t){0};
  if (q->require_visit && !seen && (!!call == !!q->definition.length))
    note(a, SG_ACT_PARSER_SKIPPED, call ? call->site : (shell_source_span_t){0},
         ordinal);
}
static void finish_audit(audit_t *a, const shell_act_entry_t *entry) {
  if (!a->result.report.blocked)
    cleanup_due(a, NULL, NULL);
  if (a->rule->required_family && !a->result.report.blocked)
    for (unsigned j = 0; j < a->result.report.requests; ++j)
      if (a->stage_keys[j].due && a->result.finding == SG_ACT_CLEAR) {
        a->result.prior_status = a->stage_keys[j].raw;
        note(a, SG_ACT_MISSING_HANDLER, a->stage_keys[j].site, j);
        break;
      }
  if (a->rule->product && a->rule->product->close_success &&
      !a->result.report.blocked && !a->result.report.status &&
      a->result.finding == SG_ACT_CLEAR) {
    uint64_t due = a->result.required_ranks & ~a->result.retired_ranks;
    if (due) {
      note(a, SG_ACT_PRODUCT_OPEN, a->product_site->word,
           a->result.report.requests);
      a->result.product_rank = shell_ctz64(due) + 1u;
    }
  }
  if (a->rule->product && a->rule->product->complete &&
      !a->result.report.blocked && a->result.finding == SG_ACT_CLEAR) {
    uint64_t due = a->result.required_ranks & ~a->result.claimed_ranks;
    if (due) {
      unsigned k = shell_ctz64(due);
      const shell_product_t *p = a->product_site;
      note(a, SG_ACT_PRODUCT_MISSING, p->word, a->result.report.requests);
      a->result.product_rank = k + 1u;
      a->result.origin = (shell_source_span_t){
          p->offsets[k], p->offsets[k + 1] - p->offsets[k]};
    }
  }
  if (a->rule->matches && !a->result.report.blocked &&
      a->result.selected_hits < a->rule->matches->minimum)
    note(a, SG_ACT_CAPTURE_BUDGET, (shell_source_span_t){0},
         a->result.report.requests);
  if (a->rule->matches && a->rule->matches->require_all &&
      !a->result.report.blocked) {
    for (unsigned k = 0; k < a->result.selected_hits; ++k)
      if (!a->used_hit[k]) {
        if (a->result.finding == SG_ACT_CLEAR) {
          note(a, SG_ACT_CAPTURE_UNUSED, a->hits[k].pattern,
               a->hits[k].ordinal);
          a->result.origin = a->hits[k].group;
        }
        break;
      }
  }
  if (!a->result.report.blocked)
    parser_close(a, NULL, a->result.report.requests);
  if (a->rule->final_directory && !a->result.report.blocked) {
    shell_act_request_t terminal = {.ordinal = a->result.report.requests};
    shell_dep_error_t st = check_place(a, a->bank, a->result.report.cwd,
                                       a->rule->final_directory, &terminal);
    if (st) {
      a->result.status = SG_EFFECT_UNKNOWN;
      a->result.analysis = st;
      return;
    }
  }
  if (a->rule->transfer && a->rule->transfer->require_launch &&
      a->result.report.image_failures)
    note(a, SG_ACT_TRANSFER_FAILED, a->result.report.failed_image,
         a->result.report.failed_boundary);
  if (a->rule->transfer && a->rule->transfer->required &&
      !a->result.report.blocked && !a->result.report.replaced &&
      permits_byte(a->rule->transfer->required, a->result.report.status))
    note(a, SG_ACT_TRANSFER_ABSENT, (shell_source_span_t){0},
         a->result.report.requests);
  if (a->rule->ledger && !a->result.report.blocked)
    sg_ledger_finish(a->ledger, a->rule->ledger, &a->result);
  if (a->rule->stream && a->rule->stream->count_records &&
      a->result.records != a->rule->stream->records)
    note(a, SG_ACT_STREAM_ROWS, (shell_source_span_t){0},
         a->result.report.requests);
  if (a->rule->stream &&
      (a->rule->stream->whole_records || a->rule->stream->columns) &&
      a->result.partial_record)
    note(a, SG_ACT_STREAM_TAIL, (shell_source_span_t){0},
         a->result.report.requests);
  if (a->rule->stream && a->rule->stream->count_events &&
      a->result.emissions != a->rule->stream->events)
    note(a, SG_ACT_STREAM_COUNT, (shell_source_span_t){0},
         a->result.report.requests);
  if (a->rule->stream && a->rule->stream->exact.data &&
      a->result.emitted != a->rule->stream->exact.length)
    note(a, SG_ACT_TRANSCRIPT, (shell_source_span_t){0},
         a->result.report.requests);
  if (a->rule->queue && a->rule->queue->journal && !a->result.report.blocked &&
      !a->result.report.status &&
      (a->journal_diff || a->result.emitted != a->domain->input.length))
    note(a, SG_ACT_QUEUE_JOURNAL, (shell_source_span_t){0},
         a->result.report.requests);
  if (a->rule->queue && a->rule->queue->require_reads &&
      !a->result.report.blocked && a->result.finding == SG_ACT_CLEAR) {
    for (unsigned j = 0; j < a->domain->count; ++j) {
      if (!(a->result.read_rows & (UINT64_C(1) << j))) {
        a->result.row = j + 1u;
        note(a, SG_ACT_QUEUE_SKIP, (shell_source_span_t){0},
             a->result.report.requests);
        break;
      }
    }
  }
  if (a->rule->stream && a->rule->stream->sweep && !a->result.report.blocked &&
      a->result.finding == SG_ACT_CLEAR) {
    for (unsigned k = 0; k < a->domain->count; ++k)
      if (!(a->result.rendered_rows & (UINT64_C(1) << k))) {
        note(a, SG_ACT_STREAM_SWEEP, (shell_source_span_t){0},
             a->result.report.requests);
        a->result.row = k + 1u;
        break;
      }
  }
  if (a->rule->queue && a->rule->queue->complete && !a->result.report.blocked &&
      a->result.finding == SG_ACT_CLEAR) {
    for (unsigned j = 0; j < a->domain->count; ++j)
      if (!(a->result.delivered & (UINT64_C(1) << j))) {
        a->result.row = j + 1u;
        note(a, SG_ACT_QUEUE_MISSING, (shell_source_span_t){0},
             a->result.report.requests);
        break;
      }
  }
  if (a->rule->queue && a->rule->queue->retire_on_success &&
      !a->result.report.blocked && !a->result.report.status &&
      a->result.finding == SG_ACT_CLEAR) {
    for (unsigned j = 0; j < a->domain->count; ++j)
      if (!(a->result.acknowledged & (UINT64_C(1) << j))) {
        a->result.row = j + 1u;
        note(a, SG_ACT_QUEUE_UNRETIRED, (shell_source_span_t){0},
             a->result.report.requests);
        break;
      }
  }
  const sg_act_service_t *service = a->rule->service;
  if (service && !a->result.report.blocked &&
      ((a->result.state & service->required) != service->required ||
       (a->result.state & service->forbidden)))
    note(a, SG_ACT_SERVICE_EXIT, (shell_source_span_t){0},
         a->result.report.requests);
  if (service && !a->result.report.blocked && !a->result.report.aborted &&
      ((a->result.state ^ a->result.entry_state) & service->restore))
    note(a, SG_ACT_SERVICE_RESTORE, (shell_source_span_t){0},
         a->result.report.requests);
  if (service && !a->result.report.blocked && !a->result.report.aborted &&
      ((a->result.state ^ a->result.durable) & service->synced))
    note(a, SG_ACT_SERVICE_DIRTY, (shell_source_span_t){0},
         a->result.report.requests);
  if (service && !a->result.report.blocked) {
    if (!a->result.report.status) {
      if ((a->result.state & service->publish) != service->publish)
        note(a, SG_ACT_SERVICE_PUBLISH, (shell_source_span_t){0},
             a->result.report.requests);
    } else if ((a->result.state ^ a->result.entry_state) & service->rollback)
      note(a, SG_ACT_SERVICE_ROLLBACK, (shell_source_span_t){0},
           a->result.report.requests);
  }
  if (service && service->final_slice && !a->result.report.blocked)
    check_slice(a, service->final_slice, (shell_source_span_t){0},
                a->result.report.requests);
  if (a->rule->write && a->rule->write->bound_capture &&
      a->result.report.captured_bytes > a->rule->write->capture_limit)
    note(a, SG_ACT_WRITE_BUDGET, (shell_source_span_t){0},
         a->result.report.requests);
  if (a->rule->input && a->rule->input->record_width && a->inputs &&
      a->inputs->count % a->rule->input->record_width)
    note(a, SG_ACT_INPUT_SHAPE, (shell_source_span_t){0},
         a->result.report.requests);
  if (a->rule->input && a->rule->input->retire_prefix && a->inputs &&
      !a->result.report.blocked) {
    settle(a, a->result.report.requests);
  }
  if (a->rule->input && a->rule->input->complete && a->inputs &&
      !a->result.report.blocked) {
    for (unsigned j = 0; j < a->inputs->count; ++j)
      if (!(a->result.input_mask & (UINT32_C(1) << j))) {
        note(a, SG_ACT_INPUT_MISSING, a->inputs->fields[j],
             a->result.report.requests);
        break;
      }
  }
  if (a->rule->frame && !a->result.report.blocked &&
      a->result.selected_calls < a->rule->frame->minimum_calls)
    note(a, SG_ACT_FRAME_COUNT, a->rule->frame->definition,
         a->result.report.calls);
  shell_source_span_t site;
  if (a->rule->pipeline && a->rule->pipeline->handle_member) {
    for (unsigned j = 0; j < a->result.report.requests; j++) {
      if (!a->pending_stage[j] || a->result.finding != SG_ACT_CLEAR)
        continue;
      note(a, SG_ACT_PIPE_PENDING, a->stage_keys[j].site, j);
      a->result.pipeline_id = a->pending_stage[j];
      a->result.member = a->rule->pipeline->handle_member;
    }
  }
  if (a->rule->require_setup && a->result.report.setup_failures)
    note(a, SG_ACT_SETUP, a->result.report.failed_action,
         a->result.report.requests);
  if (a->rule->required_open && !a->result.matched_opens)
    note(a, SG_ACT_MISSING_OPEN, a->rule->required_open->site,
         a->result.report.requests);
  unsigned forbidden = a->result.report.fixed_used & ~a->rule->fixed_allowed;
  if (a->rule->check_fixed && forbidden) {
    note(a, SG_ACT_FIXED_BUILTIN,
         a->result.report.fixed_site[shell_ctz64(forbidden)], 0);
    a->result.status = SG_EFFECT_MATCH;
    return;
  }
  if (a->rule->check_sources &&
      !sg_act_sources(entry, a->rule, &a->result.report, &site)) {
    note(a, SG_ACT_SOURCE_VERSION, site, 0);
    a->result.status = SG_EFFECT_MATCH;
    return;
  }
  if (a->result.report.blocked) {
    if (a->rule->close_before_join || a->rule->join_drains) {
      note(a, SG_ACT_RETAINED_WRITER, a->result.report.wait_site,
           a->result.report.requests);
      a->result.status = SG_EFFECT_MATCH;
    } else
      a->result.status = SG_EFFECT_UNKNOWN;
    return;
  }
  if (a->rule->counter && a->rule->counter->require_site &&
      !a->result.counted_loops && !a->result.report.blocked)
    note(a, SG_ACT_COUNTER_TRIPS, a->rule->counter->site,
         a->result.report.requests);
  if (a->rule->pass && a->rule->pass->require_entry &&
      !a->result.completed_passes)
    note(a, SG_ACT_PASS_ABSENT, a->rule->pass->site, a->result.report.requests);
  for (unsigned i = 0; i < a->evidence_count; ++i)
    if (a->evidence[i].pending)
      note(a, SG_ACT_FLOW_UNHANDLED, a->evidence[i].site,
           a->evidence[i].ordinal);
  if (a->rule->join_drains && (a->drain & a->result.report.pending)) {
    unsigned i = shell_ctz64(a->drain);
    note(a, SG_ACT_UNJOINED_DRAIN, a->launches[i].site, a->launches[i].ordinal);
  }
  if (a->rule->exit_rule && a->rule->exit_rule->required &&
      !a->result.report.blocked && !a->result.report.action_ran &&
      permits_byte(a->rule->exit_rule->required, a->result.report.status))
    note(a, SG_ACT_EXIT_MISSING, (shell_source_span_t){0},
         a->result.report.requests);
  if (a->rule->require_exit_capture && !a->exit_selected)
    note(a, SG_ACT_EXIT_MISSING, (shell_source_span_t){0},
         a->result.report.requests);
  if (a->rule->reap && a->rule->reap->complete && a->result.due &&
      a->result.finding == SG_ACT_CLEAR) {
    unsigned j = shell_ctz64(a->result.due);
    a->result.joined_worker = j + 1;
    note(a, SG_ACT_REAP_MISSING, a->launches[j].site, a->launches[j].ordinal);
  }
  a->result.pending_selected = a->result.report.pending & a->jobs;
  if (a->rule->require_join && a->result.pending_selected) {
    unsigned i = 0;
    while (!(a->result.pending_selected & (UINT32_C(1) << i)))
      ++i;
    note(a, SG_ACT_MISSING_JOIN, a->launches[i].site, a->launches[i].ordinal);
  }
  for (unsigned w = 0; w <= a->result.report.launches; ++w)
    if (a->top[w]) {
      const saved_t *top = &a->stack[a->top[w] - 1u];
      note(a, SG_ACT_UNBALANCED, top->site, top->ordinal);
    }
  a->result.status =
      a->result.finding == SG_ACT_CLEAR ? SG_EFFECT_NO_MATCH : SG_EFFECT_MATCH;
}
static shell_dep_error_t audit_install(void *opaque,
                                       const shell_act_install_t *t,
                                       const act_registration_t *slots) {
  audit_t *a = opaque;
  const sg_act_exit_rule_t *q = a->rule->exit_rule;
  if ((q->forbid_reset && t->kind == SHELL_ACT_TRAP_RESET) ||
      (q->forbid_ignore && t->kind == SHELL_ACT_TRAP_IGNORE) ||
      (q->forbid_replace && a->armed && t->kind == SHELL_ACT_TRAP_INSTALL) ||
      (q->write_limit && t->serial > q->write_limit))
    note(a, SG_ACT_EXIT_WRITE, t->site, t->requests);
  if (t->kind == SHELL_ACT_TRAP_INSTALL) {
    shell_source_span_t fields[SHELL_ACT_ARGS];
    for (unsigned full = 0; full <= 1; ++full) {
      const st_policy_t *trie = full ? q->frozen : q->heads;
      if (!trie)
        continue;
      if (full && t->late) {
        note(a, SG_ACT_EXIT_BINDING, t->site, t->requests);
        break;
      }
      if (full)
        for (unsigned j = 0; j < t->words; ++j)
          fields[j] = slots[j].registered;
      shell_act_request_t r = {.source = a->bank,
                               .command = t->command,
                               .args = {fields, full ? t->words : 0}};
      char net[SG_EFFECT_MAX_PATH];
      size_t n;
      bool hit;
      shell_dep_error_t st = shell_act_netargv(&r, net, sizeof net, &n);
      if (st)
        return st;
      st_error_t err =
          st_policy_match_view(trie, (st_netargv_view_t){net, n}, &hit);
      if (err != ST_OK)
        return err == ST_ERR_LIMIT ? SHELL_DEP_ETRUNC : SHELL_DEP_EUNMODELED;
      if (!hit)
        note(a, SG_ACT_EXIT_VALUE, t->site, t->requests);
    }
  }
  if (t->kind == SHELL_ACT_TRAP_INSTALL) {
    unsigned fixed = ((1u << t->words) - 1u) & ~(t->captured | t->late);
    if ((q->declared_width && q->declared_width != t->words) ||
        (q->scalar_words && t->vectors) || (q->must_capture & ~t->captured) ||
        (q->must_defer & ~t->late) || (q->must_literal & ~fixed))
      note(a, SG_ACT_EXIT_BINDING, t->site, t->requests);
  }
  if (q->deny_capture)
    for (unsigned j = 0; j < t->words; ++j)
      if (t->captured & (1u << j)) {
        const act_registration_t *x = slots + j;
        if (x->status)
          return SHELL_DEP_EUNMODELED;
        uint64_t mask = sg_act_classes(a->rule->data, x->registered);
        if (a->rule->data->include_patterns && x->origin.pattern.length)
          mask |= sg_act_classes(a->rule->data, x->origin.pattern);
        if ((mask & q->deny_capture) && a->result.finding == SG_ACT_CLEAR) {
          note(a, SG_ACT_EXIT_BINDING, t->site, t->requests);
          a->result.origin = x->registered;
          a->result.classes = mask & q->deny_capture;
        }
      }
  if (t->kind == SHELL_ACT_TRAP_INSTALL &&
      ((q->site.length &&
        (q->site.start != t->site.start || q->site.length != t->site.length)) ||
       (q->root_only && t->activation) || (q->in_call && !t->activation) ||
       (q->in_pass && !t->pass) || (q->in_case && !t->dispatch)))
    note(a, SG_ACT_EXIT_WRITE, t->site, t->requests);
  if (q->pledge) {
    a->pledges = 0;
    if (t->kind == SHELL_ACT_TRAP_INSTALL) {
      for (unsigned bits = q->pledge; bits; bits &= bits - 1u) {
        unsigned j = shell_ctz64(bits);
        if (j >= t->words || (t->vectors & ((2u << j) - 1u)) ||
            (t->late & (1u << j)) || !slots[j].registered.length ||
            (q->frozen_cleanup && !(t->captured & (1u << j)))) {
          note(a, SG_ACT_EXIT_BINDING, t->site, t->requests);
          break;
        }
        if (q->exact_pledge && a->pledges &&
            key_equal(a->bank, a->pledged[0], slots[j].registered))
          note(a, SG_ACT_EXIT_BINDING, t->site, t->requests);
        a->pledged[a->pledges++] = slots[j].registered;
      }
    }
    check_pledges(a, t->site, t->requests);
  }
  if (a->trace &&
      (a->trace->view->install_steps || a->trace->view->install_values)) {
    unsigned stamp[] = {(unsigned)t->kind, t->words, t->captured, t->late,
                        t->vectors};
    shell_dep_error_t st = sg_trace_put(a->trace, 62, stamp, sizeof stamp);
    if (st)
      return st;
    if (t->kind == SHELL_ACT_TRAP_INSTALL) {
      st = sg_trace_put(a->trace, 63, a->bank + t->command.start,
                        t->command.length);
      if (st)
        return st;
      if (a->trace->view->install_values)
        for (unsigned j = 0; j < t->words; ++j)
          if (!(t->late & (1u << j))) {
            shell_source_span_t key = slots[j].registered;
            st = sg_trace_put(a->trace, 64, a->bank + key.start, key.length);
            if (st)
              return st;
          }
    }
  }
  a->armed = t->kind == SHELL_ACT_TRAP_INSTALL;
  return SHELL_DEP_OK;
}
static void audit_options(void *opaque, shell_source_span_t site,
                          unsigned options, unsigned step) {
  audit_t *a = opaque;
  if (options & a->rule->forbidden_glob_options)
    note(a, SG_ACT_GLOB_MODE, site, step);
}
static bool selected_case(const sg_act_arm_rule_t *q,
                          const shell_act_case_t *v) {
  unsigned kind = v->forced     ? SG_ACT_FORCED_ENTRY
                  : v->retested ? SG_ACT_RETEST_HIT
                                : SG_ACT_FIRST_HIT;
  if ((q->kinds && !(q->kinds & kind)) ||
      (q->header.length && (q->header.start != v->current_header.start ||
                            q->header.length != v->current_header.length)))
    return false;
  return !q->owner.length ||
         (q->owner.start == v->site.start && q->owner.length == v->site.length);
}
static void close_arm(void *opaque, const shell_act_case_t *v, unsigned ordinal,
                      act_completion_t end) {
  audit_t *a = opaque;
  const sg_act_arm_rule_t *q = a->rule->arms;
  unsigned id = v->identity, n = a->arm_count[id];
  unsigned failed = a->arm_failure[id];
  a->arm_failure[id] = 0;
  unsigned credit = a->arm_credits[id];
  a->arm_credits[id] = 0;
  a->arm_key[id] = (shell_source_span_t){0};
  a->arm_count[id] = 0;
  unsigned supplier = a->prior_request[id];
  a->prior_request[id] = end.forwarded;
  unsigned char prior = a->prior_arm[id];
  a->prior_arm[id] = end.byte;
  if (!selected_case(q, v) || a->result.finding != SG_ACT_CLEAR)
    return;
  if (v->entry > 1 &&
      (!permits_byte(q->after, prior) ||
       (q->prior_family && (!supplier || a->stage_keys[supplier - 1].family !=
                                             q->prior_family)))) {
    note(a, SG_ACT_ARM_TRANSITION, v->arm, ordinal);
    a->result.dispatch_id = id;
    a->result.prior_status = prior;
    return;
  }
  if (a->trace && !a->trace->error &&
      (a->trace->view->arm_steps || a->trace->view->arm_subjects)) {
    unsigned stamp[] = {v->forced     ? SG_ACT_FORCED_ENTRY
                        : v->retested ? SG_ACT_RETEST_HIT
                                      : SG_ACT_FIRST_HIT,
                        n, credit, (unsigned)end.reason, end.byte};
    a->trace->error = sg_trace_put(a->trace, 57, stamp, sizeof stamp);
  }
  ++a->result.selected_arms;
  ++a->visited[id];
  if (failed && end.forwarded != failed) {
    note(a, SG_ACT_ARM_MASKED, v->arm, ordinal);
    a->result.other_ordinal = failed - 1;
    a->result.dispatch_id = id;
    return;
  }
  if (q->steps && n != q->steps) {
    note(a, SG_ACT_ARM_SEQUENCE, v->arm, ordinal);
    a->result.dispatch_id = id;
    return;
  }
  if (n < q->minimum || credit < q->minimum_credit ||
      (q->maximum && n > q->maximum)) {
    note(a,
         n < q->minimum || credit < q->minimum_credit ? SG_ACT_MISSING_HANDLER
                                                      : SG_ACT_EXTRA_HANDLER,
         v->arm, ordinal);
    a->result.dispatch_id = id;
    a->result.prior_status = end.byte;
  }
}
static void close_case(void *opaque, const shell_act_case_t *visit,
                       unsigned ordinal) {
  audit_t *a = opaque;
  const sg_act_arm_rule_t *q = a->rule->arms;
  if (q && (!q->owner.length || (q->owner.start == visit->site.start &&
                                 q->owner.length == visit->site.length))) {
    if (a->trace && !a->trace->error &&
        (a->trace->view->arm_steps || a->trace->view->arm_subjects)) {
      a->trace->error =
          sg_trace_put(a->trace, 58, visit->subject,
                       a->trace->view->arm_subjects ? visit->length : 0);
    }
    unsigned n = a->visited[visit->identity];
    if ((n < q->least_visits || (q->most_visits && n > q->most_visits)) &&
        a->result.finding == SG_ACT_CLEAR) {
      note(a, SG_ACT_ARM_COVERAGE, visit->site, ordinal);
      a->result.dispatch_id = visit->identity;
    }
  }
  if (!a->rule->required_case.length)
    return;
  shell_source_span_t site = a->rule->required_case;
  if (site.start != visit->site.start || site.length != visit->site.length)
    return;
  const sg_act_outcomes_t *filter = a->rule->required_statuses;
  bool saved = filter && a->rule->saved_partition;
  bool eligible = saved ? visit->saved_subject : visit->status_subject;
  unsigned char status = saved ? visit->saved_byte : visit->incoming;
  if (filter && eligible &&
      !(filter->bits[status / 64u] & (UINT64_C(1) << (status % 64u))))
    return;
  if ((!a->handled[visit->identity] || (filter && !eligible)) &&
      a->result.finding == SG_ACT_CLEAR) {
    a->result.prior_status = status;
    note(a, SG_ACT_MISSING_HANDLER, site, ordinal);
    a->result.dispatch_id = visit->identity;
  }
}
static bool selected_frame(const sg_act_frame_t *rule,
                           const shell_act_call_t *call) {
  return rule && call->name.start == rule->definition.start &&
         call->name.length == rule->definition.length;
}
static void frame_note(audit_t *a, const shell_act_call_t *call,
                       sg_act_finding_t why, unsigned char status) {
  if (a->result.finding != SG_ACT_CLEAR)
    return;
  note(a, why, call->site, call->identity - 1u);
  a->result.frame_id = call->identity;
  a->result.frame_status = status;
}
static shell_dep_error_t frame_vector(audit_t *a, const char *source,
                                      const shell_act_call_t *call,
                                      shell_act_args_t args,
                                      const st_policy_t *shape,
                                      sg_act_finding_t why) {
  if (shape) {
    char bytes[SG_EFFECT_MAX_PATH];
    size_t n;
    shell_act_request_t view = {
        .source = source, .command = call->name, .args = args};
    shell_dep_error_t st = shell_act_netargv(&view, bytes, sizeof bytes, &n);
    if (st != SHELL_DEP_OK)
      return st;
    bool match;
    st_error_t err =
        st_policy_match_view(shape, (st_netargv_view_t){bytes, n}, &match);
    if (err != ST_OK)
      return err == ST_ERR_LIMIT ? SHELL_DEP_ETRUNC : SHELL_DEP_EUNMODELED;
    if (!match)
      frame_note(a, call, why, 0);
  }
  return SHELL_DEP_OK;
}
static void audit_print(void *opaque, const act_print_t *event) {
  audit_t *a = opaque;
  const sg_act_transcript_t *q = a->rule->stream;
  shell_source_span_t path = event->output->path;
  if (q->path.length || q->inherited) {
    bool selected = false;
    if (q->path.length) {
      const char *name = event->source + path.start;
      shell_source_span_t base = event->output->cwd;
      if (base.length && path.length && *name != '/') {
        size_t prefix = base.length + (base.length != 1u);
        selected =
            q->path.length == prefix + path.length &&
            !memcmp(q->path.data, event->source + base.start, base.length) &&
            (base.length == 1u || q->path.data[base.length] == '/') &&
            !memcmp(q->path.data + prefix, name, path.length);
      } else
        selected = path.length == q->path.length &&
                   !memcmp(q->path.data, name, path.length);
    }
    if (!selected && (event->output->mode != SHELL_ACT_INHERITED ||
                      !(q->inherited & (1u << (event->output->origin - 1u)))))
      return;
  }
  const shell_act_bytes_t *bytes = event->bytes;
  if (a->trace && a->trace->view->output && !a->trace->error)
    a->trace->error = sg_trace_put(a->trace, 27, bytes->bytes, bytes->length);
  if (q->append_only && event->output->mode != SHELL_ACT_APPEND)
    note(a, SG_ACT_STREAM_MODE, event->site, event->ordinal);
  if (q->shared_open) {
    if (!a->result.stream_origin)
      a->result.stream_origin = event->output->origin;
    else if (a->result.stream_origin != event->output->origin)
      note(a, SG_ACT_STREAM_REOPEN, event->site, event->ordinal);
  }
  ++a->result.emissions;
  if (q->one_record &&
      (!bytes->length ||
       (unsigned char)bytes->bytes[bytes->length - 1] != q->delimiter ||
       memchr(bytes->bytes, q->delimiter, bytes->length - 1)))
    note(a, SG_ACT_STREAM_FRAME, event->site, event->ordinal);
  if (bytes->length)
    a->result.partial_record =
        (unsigned char)bytes->bytes[bytes->length - 1] != q->delimiter;
  if (q->columns)
    for (unsigned j = 0; j < bytes->length; ++j) {
      unsigned char c = (unsigned char)bytes->bytes[j];
      if (q->required_columns) {
        if (c == q->separator || c == q->delimiter) {
          if (!a->has_field && a->separators < 64 &&
              (q->required_columns & (UINT64_C(1) << a->separators)))
            note(a, SG_ACT_STREAM_BLANK, event->site, event->ordinal);
          a->has_field = false;
        } else
          a->has_field = true;
      }
      if (c == q->delimiter) {
        if (a->separators != q->columns - 1u)
          note(a, SG_ACT_STREAM_COLUMNS, event->site, event->ordinal);
        a->separators = 0;
      } else if (c == q->separator)
        ++a->separators;
    }
  for (unsigned j = 0; j < bytes->length; ++j)
    if ((unsigned char)bytes->bytes[j] == q->delimiter) {
      if (q->nonempty && !a->result.tail_bytes)
        note(a, SG_ACT_STREAM_EMPTY, event->site, event->ordinal);
      ++a->result.records;
      a->result.tail_bytes = 0;
    } else if (++a->result.tail_bytes > a->result.longest_record)
      a->result.longest_record = a->result.tail_bytes;
  if (q->bound_record && a->result.longest_record > q->max_record)
    note(a, SG_ACT_STREAM_WIDTH, event->site, event->ordinal);
  if (event->actual.count && q->row_cycles) {
    unsigned at = 1;
    for (unsigned j = 0; j < bytes->cycles; ++j) {
      unsigned width = bytes->supplied[j];
      unsigned id = width ? event->rows[at].identity : 0;
      bool valid = a->row_number[id] && !bytes->cancelled;
      for (unsigned k = 0; k < width; k++)
        if (event->rows[at + k].identity != id)
          valid = false;
      if ((!valid || (bytes->missing && j + 1u == bytes->cycles)) &&
          a->result.finding == SG_ACT_CLEAR) {
        note(a, SG_ACT_STREAM_ROW, event->site, event->ordinal);
        a->result.cycle = j + 1u;
        break;
      }
      if (valid && q->source_columns) {
        bool ordered = width == a->source_width[id];
        for (unsigned k = 0; k < width; k++)
          if (event->rows[at + k].column != k + 1u)
            ordered = false;
        if (!ordered && a->result.finding == SG_ACT_CLEAR) {
          note(a, SG_ACT_STREAM_COLUMN, event->site, event->ordinal);
          a->result.cycle = j + 1u;
          break;
        }
      }
      if (valid && !bytes->status && !bytes->missing) {
        unsigned number = a->row_number[id];
        uint64_t bit = UINT64_C(1) << (number - 1u);
        if (q->sweep && a->result.rendered_rows != bit - 1u &&
            a->result.finding == SG_ACT_CLEAR) {
          note(a, SG_ACT_STREAM_SWEEP, event->site, event->ordinal);
          a->result.row = number;
          a->result.cycle = j + 1u;
        }
        a->rendered_events[id / 64u] |= UINT64_C(1) << (id % 64u);
        a->result.rendered_rows |= bit;
      } else if (q->sweep)
        note(a, SG_ACT_STREAM_SWEEP, event->site, event->ordinal);
      if (valid && q->exact_row_bytes) {
        unsigned index = a->row_number[id] - 1u;
        size_t from = index ? a->domain->end[index - 1u] : 0,
               to = a->domain->end[index];
        unsigned begin = j ? bytes->end[j - 1u] : 0, end = bytes->end[j];
        if ((to - from != end - begin ||
             memcmp(a->domain->input.data + from, bytes->bytes + begin,
                    to - from)) &&
            a->result.finding == SG_ACT_CLEAR) {
          note(a, SG_ACT_STREAM_ROW_BYTES, event->site, event->ordinal);
          a->result.row = index + 1u;
          a->result.cycle = j + 1u;
        }
      }
      at += width;
    }
  }
  if (event->actual.count && q->supplied) {
    for (unsigned j = 0; j < bytes->cycles; j++)
      if (bytes->supplied[j] != q->supplied &&
          a->result.finding == SG_ACT_CLEAR) {
        note(a, SG_ACT_STREAM_ARITY, event->site, event->ordinal);
        a->result.supplied_columns = bytes->supplied[j];
        a->result.cycle = j + 1u;
        break;
      }
  }
  if (event->actual.count && q->exact_arity &&
      (bytes->missing || bytes->consumed + 1 != event->actual.count))
    note(a, SG_ACT_STREAM_ARITY, event->site, event->ordinal);
  if (event->actual.count && q->deny_format &&
      (sg_act_classes(a->rule->data, event->actual.fields[0]) & q->deny_format))
    note(a, SG_ACT_STREAM_FORMAT, event->site, event->ordinal);
  if (q->deny_operand)
    for (unsigned j = 1; j <= bytes->consumed; ++j)
      if (sg_act_classes(a->rule->data, event->actual.fields[j]) &
          q->deny_operand) {
        note(a, SG_ACT_STREAM_OPERAND, event->site, event->ordinal);
        break;
      }
  if (event->actual.count && q->frame_cycles) {
    unsigned begin = 0;
    for (unsigned j = 0; j < bytes->cycles; ++j) {
      unsigned end = bytes->end[j];
      if (end == begin ||
          (unsigned char)bytes->bytes[end - 1] != q->delimiter ||
          memchr(bytes->bytes + begin, q->delimiter, end - begin - 1))
        note(a, SG_ACT_STREAM_CYCLE, event->site, event->ordinal);
      begin = end;
    }
  }
  uint64_t offset = a->result.emitted;
  if (a->rule->queue &&
      (a->rule->queue->journal || a->rule->queue->journal_ack) &&
      bytes->length) {
    shell_record_bytes_t input = a->domain->input;
    if (offset > input.length || bytes->length > input.length - offset ||
        memcmp(input.data + offset, bytes->bytes, bytes->length))
      a->journal_diff = true;
  }
  a->result.emitted += bytes->length;
  if (q->limit_bytes && a->result.emitted > q->max_bytes)
    note(a, SG_ACT_STREAM_LIMIT, event->site, event->ordinal);
  if (q->exact.data &&
      (offset > q->exact.length || bytes->length > q->exact.length - offset ||
       memcmp(q->exact.data + offset, bytes->bytes, bytes->length)))
    note(a, SG_ACT_TRANSCRIPT, event->site, event->ordinal);
}
static void audit_write(void *opaque, const char *s, const act_write_t *event) {
  audit_t *a = opaque;
  const sg_act_scalar_write_t *q = a->rule->write;
  if (a->result.finding != SG_ACT_CLEAR)
    return;
  if (q->destination.length &&
      (event->name.length != q->destination.length ||
       memcmp(s + event->name.start, q->destination.data,
              event->name.length))) {
    a->result.write_name = event->name;
    note(a, SG_ACT_WRITE_NAME, event->site, event->ordinal);
    return;
  }
  if (q->private_only && event->exported) {
    a->result.write_name = event->name;
    note(a, SG_ACT_WRITE_EXPORTED, event->site, event->ordinal);
    return;
  }
  if (q->limited && event->value.length > q->max_bytes) {
    a->result.write_name = event->name;
    note(a, SG_ACT_WRITE_SIZE, event->site, event->ordinal);
    return;
  }
  if (event->format.length && q->deny_format &&
      (sg_act_classes(a->rule->data, event->format) & q->deny_format)) {
    a->result.write_name = event->name;
    note(a, SG_ACT_WRITE_FORMAT, event->site, event->ordinal);
    return;
  }
  if (q->deny_value &&
      (sg_act_classes(a->rule->data, event->value) & q->deny_value)) {
    a->result.write_name = event->name;
    note(a, SG_ACT_WRITE_VALUE, event->site, event->ordinal);
    return;
  }
  if (q->lossless && event->lost) {
    a->result.write_name = event->name;
    note(a, SG_ACT_WRITE_TRIM, event->site, event->ordinal);
    return;
  }
  if (q->complete_format && event->missing) {
    a->result.write_name = event->name;
    note(a, SG_ACT_WRITE_ARGUMENT, event->site, event->ordinal);
    return;
  }
  if (q->local_only && (!event->depth || event->owner != event->depth)) {
    a->result.write_name = event->name;
    note(a, SG_ACT_WRITE_ESCAPE, event->site, event->ordinal);
  }
}
static void audit_binding(void *opaque, const char *s,
                          const shell_act_call_t *call,
                          const shell_act_child_t *shell,
                          shell_source_span_t name, unsigned depth) {
  audit_t *a = opaque;
  const sg_act_frame_t *frame = a->rule->frame;
  if (name.length != frame->local_name.length ||
      memcmp(s + name.start, frame->local_name.data, name.length))
    return;
  for (; call && call->shell == shell && call->depth > depth;
       call = call->caller)
    if (selected_frame(frame, call)) {
      frame_note(a, call, SG_ACT_FRAME_STORE, 0);
      break;
    }
}
static const shell_act_call_t *enclosing_frame(const sg_act_frame_t *f,
                                               const shell_act_call_t *call) {
  const shell_act_call_t *p = call->caller;
  while (p && !selected_frame(f, p))
    p = p->caller;
  return p;
}
static void check_delegation(audit_t *a, const shell_act_call_t *call) {
  const sg_act_frame_t *f = a->rule->frame;
  if (!f->protect_descent)
    return;
  const shell_act_call_t *x = enclosing_frame(f, call);
  if (!x)
    return;
  if (f->entry_field <= x->entry.count) {
    shell_source_span_t key = x->entry.fields[f->entry_field - 1];
    for (unsigned j = 0; key.length && j < a->ledger->count; ++j) {
      const sg_resource_slot_t *r = a->ledger->rows + j;
      if (key_equal(a->bank, key, r->key) &&
          (r->facts & f->protect_descent) == f->protect_descent)
        return;
    }
  }
  frame_note(a, x, SG_ACT_FRAME_PROTECTION, 0);
}
static shell_dep_error_t trace_vector(audit_t *, unsigned char,
                                      shell_act_args_t);
static shell_dep_error_t audit_position(void *opaque, const act_position_t *v) {
  audit_t *a = opaque;
  const sg_act_frame_t *f = a->rule->frame;
  if (!selected_frame(f, v->call) || !f->cursor)
    return SHELL_DEP_OK;
  if (a->frames[v->call->depth].sealed)
    frame_note(a, v->call, SG_ACT_FRAME_DELEGATE, v->raw);
  const sg_act_cursor_t *q = f->cursor;
  if ((q->advance && !v->replace && (v->raw || !v->amount)) ||
      v->after.count < q->reserve)
    frame_note(a, v->call, SG_ACT_FRAME_STALL, v->raw);
  if (q->suffix_only && v->replace) {
    bool ok = v->after.count < v->before.count;
    for (unsigned j = 0; ok && j < v->after.count; ++j) {
      shell_source_span_t x = v->after.fields[j],
                          y = v->before
                                  .fields[v->before.count - v->after.count + j];
      ok = key_equal(a->bank, x, y) && (!f->same_origin || x.start == y.start);
    }
    if (!ok)
      frame_note(a, v->call, SG_ACT_FRAME_SPLICE, 0);
  }
  if (q->retired && !v->raw) {
    if (v->replace && !q->suffix_only)
      return SHELL_DEP_EUNMODELED;
    if (v->after.count <= v->before.count) {
      shell_act_args_t prefix = {v->before.fields,
                                 v->before.count - v->after.count};
      shell_dep_error_t st = frame_vector(a, a->bank, v->call, prefix,
                                          q->retired, SG_ACT_FRAME_BATCH);
      if (st)
        return st;
    }
  }
  if (q->checkpoint && !v->raw) {
    shell_dep_error_t st = frame_vector(a, a->bank, v->call, v->after,
                                        q->checkpoint, SG_ACT_FRAME_CHECKPOINT);
    if (st)
      return st;
  }
  unsigned d = v->call->depth;
  ++a->frames[d].transactions;
  if (v->replace) {
    for (unsigned j = 0; j < v->after.count; ++j)
      a->frames[d].installed += v->after.fields[j].length;
  } else if (!v->raw)
    a->frames[d].shifted += v->amount;
  if ((q->transactions && a->frames[d].transactions > q->transactions) ||
      (q->shifted_limit && a->frames[d].shifted > q->shifted_limit) ||
      (q->installed_limit && a->frames[d].installed > q->installed_limit))
    frame_note(a, v->call, SG_ACT_FRAME_CHURN, v->raw);
  if (q->acknowledged && !v->raw) {
    if (v->replace && !q->suffix_only)
      return SHELL_DEP_EUNMODELED;
    if (v->after.count <= v->before.count)
      a->frames[d].retired += v->before.count - v->after.count;
    if (a->frames[d].retired > a->frames[d].acknowledged)
      frame_note(a, v->call, SG_ACT_FRAME_SKIP, 0);
  }
  if (q->retired_facts && !v->raw) {
    if (v->replace && !q->suffix_only)
      return SHELL_DEP_EUNMODELED;
    for (unsigned j = 0; j + v->after.count < v->before.count; ++j) {
      shell_source_span_t key = v->before.fields[j];
      unsigned k = 0;
      for (; k < a->ledger->count; ++k) {
        const sg_resource_slot_t *r = a->ledger->rows + k;
        if (key.length && key_equal(a->bank, key, r->key) &&
            (q->retired_facts & r->facts) == q->retired_facts)
          break;
      }
      if (k == a->ledger->count)
        frame_note(a, v->call, SG_ACT_FRAME_RETIRE_FACTS, 0);
    }
  }
  if (q->whole_batches && a->frames[d].retired &&
      a->frames[d].retired <= SHELL_ACT_ARGS &&
      !(a->frames[d].boundaries & (1u << (a->frames[d].retired - 1))))
    frame_note(a, v->call, SG_ACT_FRAME_SPLIT, 0);
  if (a->trace &&
      (a->trace->view->cursor_steps || a->trace->view->cursor_values)) {
    unsigned stamp[] = {d,         v->replace, v->replaced,     v->raw,
                        v->offset, v->amount,  v->before.count, v->after.count};
    shell_dep_error_t st = sg_trace_put(a->trace, 81, stamp, sizeof stamp);
    if (st)
      return st;
    if (a->trace->view->cursor_values) {
      st = trace_vector(a, 82, v->before);
      if (st)
        return st;
      st = trace_vector(a, 83, v->after);
      if (st)
        return st;
    }
  }
  ++a->result.position_edits;
  if (q->acknowledged && !v->raw && v->after.count < v->before.count &&
      a->frames[d].retired <= a->frames[d].acknowledged)
    a->result.retired_fields += v->before.count - v->after.count;
  if (q->immutable && (v->replace || (!v->raw && v->amount)))
    frame_note(a, v->call, SG_ACT_FRAME_MUTATED, v->raw);
  return SHELL_DEP_OK;
}
static shell_dep_error_t trace_vector(audit_t *a, unsigned char tag,
                                      shell_act_args_t args) {
  for (unsigned j = 0; j < args.count; ++j) {
    shell_source_span_t v = args.fields[j];
    shell_dep_error_t st =
        sg_trace_put(a->trace, tag, a->bank + v.start, v.length);
    if (st)
      return st;
  }
  return SHELL_DEP_OK;
}
static shell_dep_error_t start_call(void *opaque, const char *source,
                                    const shell_act_call_t *call) {
  audit_t *a = opaque;
  const sg_act_frame_t *f = a->rule->frame;
  if (!selected_frame(f, call))
    return SHELL_DEP_OK;
  if ((f->require_errexit && !call->errexit) ||
      (f->require_tested && !call->tested))
    frame_note(a, call, SG_ACT_FRAME_CONTEXT, 0);
  memset(&a->frames[call->depth], 0, sizeof a->frames[call->depth]);
  if (f->caller_suffix) {
    unsigned base = f->caller_suffix - 1;
    bool ok = call->caller && base <= call->calling_args.count &&
              call->entry.count == call->calling_args.count - base;
    for (unsigned j = 0; ok && j < call->entry.count; ++j) {
      shell_source_span_t x = call->entry.fields[j],
                          y = call->calling_args.fields[base + j];
      ok = key_equal(source, x, y) && (!f->same_origin || x.start == y.start);
    }
    if (!ok)
      frame_note(a, call, SG_ACT_FRAME_SUFFIX, 0);
  }
  if ((f->incoming && !permits_byte(f->incoming, call->incoming)) ||
      (f->require_source && !call->incoming_source))
    frame_note(a, call, SG_ACT_FRAME_INCOMING, call->incoming);
  if (f->counter_field || f->loop_site.length) {
    const shell_act_iteration_t *v = call->iteration;
    while (v && !v->counted)
      v = v->outer;
    if (!v ||
        (f->loop_site.length && (f->loop_site.start != v->site.start ||
                                 f->loop_site.length != v->site.length))) {
      frame_note(a, call, SG_ACT_FRAME_LOOP, 0);
    } else if (f->counter_field) {
      if (!v->measured)
        return SHELL_DEP_EUNMODELED;
      if (f->counter_field > call->entry.count ||
          !key_equal(source, v->counter_value,
                     call->entry.fields[f->counter_field - 1]))
        frame_note(a, call, SG_ACT_FRAME_LOOP, 0);
    }
  }
  if (f->distinct_key) {
    unsigned k = f->distinct_key - 1;
    if (k >= call->entry.count || !call->entry.fields[k].length) {
      frame_note(a, call, SG_ACT_FRAME_REENTRY, 0);
    } else
      for (const shell_act_call_t *x = enclosing_frame(f, call); x;
           x = enclosing_frame(f, x))
        if (k < x->entry.count &&
            key_equal(source, x->entry.fields[k], call->entry.fields[k])) {
          frame_note(a, call, SG_ACT_FRAME_REENTRY, 0);
          break;
        }
  }
  if (f->drop_prefix) {
    const shell_act_call_t *x = enclosing_frame(f, call);
    if (x) {
      unsigned k = f->drop_prefix;
      bool ok = k <= x->entry.count && call->entry.count == x->entry.count - k;
      for (unsigned j = 0; ok && j < call->entry.count; ++j) {
        shell_source_span_t given = call->entry.fields[j],
                            expected = x->entry.fields[j + k];
        ok = key_equal(source, given, expected) &&
             (!f->same_origin || given.start == expected.start);
      }
      if (!ok)
        frame_note(a, call, SG_ACT_FRAME_DROP, 0);
    }
  }
  if (f->live_fields || f->live_bytes) {
    unsigned fields = 0;
    uint64_t bytes = 0;
    for (const shell_act_call_t *x = call; x; x = enclosing_frame(f, x)) {
      fields += x->entry.count;
      for (unsigned j = 0; j < x->entry.count; ++j)
        bytes += x->entry.fields[j].length;
    }
    if ((f->live_fields && fields > f->live_fields) ||
        (f->live_bytes && bytes > f->live_bytes))
      frame_note(a, call, SG_ACT_FRAME_PRESSURE, 0);
  }
  if (f->countdown) {
    if (!call->ranked || call->minor_rank)
      return SHELL_DEP_EUNMODELED;
    const shell_act_call_t *x = enclosing_frame(f, call);
    if (x && (x->rank != call->rank + 1u || a->frames[x->depth].children))
      frame_note(a, call, SG_ACT_FRAME_CHAIN, 0);
  }
  {
    const shell_act_call_t *x = enclosing_frame(f, call);
    if (x)
      ++a->frames[x->depth].children;
  }
  if (f->before_descent) {
    const shell_act_call_t *x = enclosing_frame(f, call);
    if (x) {
      unsigned k = x->depth;
      if (a->frames[k].credit - a->frames[k].delegated_credit <
          f->before_descent)
        frame_note(a, x, SG_ACT_FRAME_UNCREDITED, 0);
      a->frames[k].delegated_credit = a->frames[k].credit;
    }
  }
  if (f->restore_child) {
    const shell_act_call_t *x = enclosing_frame(f, call);
    if (x && a->frames[x->depth].restoring &&
        a->frames[x->depth].credit == a->frames[x->depth].restore_base)
      frame_note(a, x, SG_ACT_FRAME_RESTORE, 0);
  }
  check_delegation(a, call);
  a->frames[call->depth].initial_live = a->result.state;
  a->frames[call->depth].initial_disk = a->result.durable;
  a->frames[call->depth].began =
      call->worker ? a->finish[call->worker - 1] : a->clock;
  a->frames[call->depth].work_base = a->result.work;
  if (f->cursor && f->cursor->delegate_suffix) {
    const shell_act_call_t *x = enclosing_frame(f, call);
    if (x) {
      unsigned d = x->depth, at = a->frames[d].retired;
      bool ok = !a->frames[d].sealed && x->shell == call->shell &&
                x->worker == call->worker && at == a->frames[d].acknowledged &&
                at < x->entry.count && call->entry.count == x->entry.count - at;
      for (unsigned j = 0; ok && j < call->entry.count; ++j) {
        shell_source_span_t given = call->entry.fields[j],
                            expected = x->entry.fields[j + at];
        ok = key_equal(source, given, expected) &&
             (!f->same_origin || given.start == expected.start);
      }
      if (!ok)
        frame_note(a, call, SG_ACT_FRAME_DELEGATE, 0);
      a->frames[d].sealed = true;
    }
  }
  if (a->trace &&
      (a->trace->view->frame_steps || a->trace->view->frame_values)) {
    unsigned stamp[] = {call->depth, call->tested, call->errexit,
                        call->incoming, call->entry.count};
    shell_dep_error_t st = sg_trace_put(a->trace, 77, stamp, sizeof stamp);
    if (st)
      return st;
    if (a->trace->view->frame_values) {
      st = trace_vector(a, 78, call->entry);
      if (st)
        return st;
    }
  }
  ++a->result.selected_calls;
  if (f->limit_calls && a->result.selected_calls > f->maximum_calls)
    frame_note(a, call, SG_ACT_FRAME_COUNT, 0);
  if (f->check_caller) {
    const shell_act_call_t *parent = call->caller;
    bool ok = parent ? (parent->name.length == f->caller.length &&
                        parent->name.start == f->caller.start)
                     : !f->caller.length;
    if (!ok)
      frame_note(a, call, SG_ACT_FRAME_CALLER, 0);
  }
  return frame_vector(a, source, call, call->entry, f->arguments,
                      SG_ACT_FRAME_INPUT);
}
static shell_dep_error_t
close_call(void *opaque, const char *source, const shell_act_call_t *call,
           act_completion_t completion, shell_act_args_t remaining,
           shell_source_span_t final_cwd, unsigned creation,
           unsigned setup_failures, bool restored) {
  audit_t *a = opaque;
  const sg_act_frame_t *frame = a->rule->frame;
  if (a->rule->settle_before_return && (completion.reason == ACT_RETURN ||
                                        completion.reason == ACT_FALLTHROUGH)) {
    for (unsigned j = 0; j < SHELL_ACT_EVENTS; ++j)
      if (a->stage_keys[j].due &&
          a->stage_keys[j].activation == call->identity &&
          a->result.finding == SG_ACT_CLEAR) {
        note(a, SG_ACT_MISSING_HANDLER, a->stage_keys[j].site, j);
        a->result.frame_id = call->identity;
        a->result.prior_status = a->stage_keys[j].raw;
        break;
      }
  }
  if (a->rule->matches && a->rule->matches->before_return &&
      (completion.reason == ACT_FALLTHROUGH ||
       completion.reason == ACT_RETURN)) {
    for (unsigned i = 0; i < a->result.selected_hits; i++)
      if (!a->used_hit[i] && a->hits[i].activation == call->identity &&
          a->hits[i].worker == call->worker &&
          a->hits[i].child == (call->shell ? call->shell->identity : 0)) {
        if (a->result.finding == SG_ACT_CLEAR) {
          note(a, SG_ACT_CAPTURE_RETURN, call->site, a->hits[i].ordinal);
          a->result.origin = a->hits[i].group;
        }
        break;
      }
  }
  parser_close(a, call, 0);
  if (selected_frame(frame, call) &&
      a->frames[call->depth].credit < frame->minimum_events)
    frame_note(a, call, SG_ACT_FRAME_EVENTS, completion.byte);
  if (selected_frame(frame, call) && frame->no_mask && !completion.byte &&
      a->frames[call->depth].failed && a->result.finding == SG_ACT_CLEAR) {
    a->result.other_ordinal = a->frames[call->depth].failed - 1u;
    a->result.prior_status = a->frames[call->depth].first_error;
    frame_note(a, call, SG_ACT_FRAME_MASKED, 0);
  }
  if (selected_frame(frame, call) && frame->countdown &&
      ((completion.reason != ACT_RETURN &&
        completion.reason != ACT_FALLTHROUGH) ||
       a->frames[call->depth].children != (unsigned)(call->rank != 0)))
    frame_note(a, call, SG_ACT_FRAME_CHAIN, completion.byte);
  if (selected_frame(frame, call)) {
    unsigned d = call->depth;
    (void)d;
    if (frame->restore_child) {
      if (a->frames[d].restoring &&
          a->frames[d].credit == a->frames[d].restore_base)
        frame_note(a, call, SG_ACT_FRAME_RESTORE, completion.byte);
      const shell_act_call_t *x = enclosing_frame(frame, call);
      if (x) {
        a->frames[x->depth].restoring = true;
        a->frames[x->depth].restore_base = a->frames[x->depth].credit;
      }
    }
  }
  if (selected_frame(frame, call)) {
    unsigned d = call->depth;
    (void)d;
    if (frame->propagate_child) {
      if (a->frames[d].child_error &&
          (!a->frames[d].child_source ||
           completion.forwarded != a->frames[d].child_source ||
           completion.byte != a->frames[d].child_error ||
           (completion.reason != ACT_RETURN &&
            completion.reason != ACT_FALLTHROUGH)))
        frame_note(a, call, SG_ACT_FRAME_CHILD_RESULT, completion.byte);
      const shell_act_call_t *x = enclosing_frame(frame, call);
      if (x && completion.byte && !a->frames[x->depth].child_error) {
        a->frames[x->depth].child_error = completion.byte;
        a->frames[x->depth].child_source = completion.forwarded;
      }
    }
  }
  if (selected_frame(frame, call)) {
    unsigned d = call->depth;
    (void)d;
    check_delegation(a, call);
  }
  if (selected_frame(frame, call)) {
    unsigned d = call->depth;
    (void)d;
    if ((completion.byte || (completion.reason != ACT_RETURN &&
                             completion.reason != ACT_FALLTHROUGH)) &&
        (((a->frames[d].initial_live ^ a->result.state) & frame->rollback) ||
         ((a->frames[d].initial_disk ^ a->result.durable) &
          frame->rollback_durable)))
      frame_note(a, call, SG_ACT_FRAME_ROLLBACK, completion.byte);
  }
  if (selected_frame(frame, call)) {
    unsigned d = call->depth;
    (void)d;
    if (!completion.byte &&
        (completion.reason == ACT_RETURN ||
         completion.reason == ACT_FALLTHROUGH) &&
        ((frame->published & ~a->result.state) ||
         (frame->persisted & ~a->result.durable) ||
         (frame->retired_state & a->result.state)))
      frame_note(a, call, SG_ACT_FRAME_PUBLISH, completion.byte);
  }
  if (selected_frame(frame, call)) {
    unsigned d = call->depth;
    (void)d;
    uint64_t end = call->worker ? a->finish[call->worker - 1] : a->clock;
    if ((frame->elapsed_limit &&
         end - a->frames[d].began > frame->elapsed_limit) ||
        (frame->work_limit &&
         a->result.work - a->frames[d].work_base > frame->work_limit))
      frame_note(a, call, SG_ACT_FRAME_TIME, completion.byte);
  }
  if (selected_frame(frame, call)) {
    unsigned d = call->depth;
    (void)d;
    const sg_act_outcomes_t *allowed =
        !a->frames[d].events ? frame->without_event
        : permits_byte(frame->accepted, a->frames[d].last_raw)
            ? frame->after_accept
            : frame->after_reject;
    if (allowed && ((completion.reason != ACT_RETURN &&
                     completion.reason != ACT_FALLTHROUGH) ||
                    !permits_byte(allowed, completion.byte)))
      frame_note(a, call, SG_ACT_FRAME_PARTITION, completion.byte);
  }
  if (selected_frame(frame, call)) {
    unsigned d = call->depth;
    (void)d;
    if (frame->cursor && frame->cursor->settle &&
        a->frames[d].retired != a->frames[d].acknowledged)
      frame_note(a, call, SG_ACT_FRAME_BACKLOG, completion.byte);
  }
  if (selected_frame(frame, call)) {
    unsigned d = call->depth;
    (void)d;
    if (frame->cursor && frame->cursor->finish_success && !completion.byte &&
        (completion.reason == ACT_RETURN ||
         completion.reason == ACT_FALLTHROUGH) &&
        !a->frames[d].delegated_ok && a->frames[d].retired != call->entry.count)
      frame_note(a, call, SG_ACT_FRAME_PARTIAL, 0);
  }
  if (selected_frame(frame, call)) {
    unsigned d = call->depth;
    (void)d;
    if (frame->cursor && frame->cursor->delegate_suffix && !completion.byte &&
        (completion.reason == ACT_RETURN ||
         completion.reason == ACT_FALLTHROUGH)) {
      const shell_act_call_t *x = enclosing_frame(frame, call);
      if (x)
        a->frames[x->depth].delegated_ok = true;
    }
  }
  if (selected_frame(frame, call)) {
    unsigned d = call->depth;
    (void)d;
    if (a->trace &&
        (a->trace->view->frame_returns || a->trace->view->frame_remainders)) {
      unsigned stamp[] = {call->depth, (unsigned)completion.reason,
                          completion.byte, remaining.count};
      shell_dep_error_t st = sg_trace_put(a->trace, 79, stamp, sizeof stamp);
      if (st)
        return st;
      if (a->trace->view->frame_remainders) {
        st = trace_vector(a, 80, remaining);
        if (st)
          return st;
      }
    }
  }
  if (selected_frame(frame, call)) {
    unsigned d = call->depth;
    (void)d;
    sg_act_outcomes_t *set =
        completion.reason == ACT_RETURN || completion.reason == ACT_FALLTHROUGH
            ? &a->frame_normal
            : &a->frame_abrupt;
    unsigned b = completion.byte;
    set->bits[b / 64u] |= UINT64_C(1) << (b % 64u);
  }
  if (selected_frame(frame, call) && frame->ordered_sweep &&
      a->frames[call->depth].events != call->entry.count)
    frame_note(a, call, SG_ACT_FRAME_ORDER, completion.byte);
  if (selected_frame(frame, call) && frame->successful_prefix &&
      ((completion.reason != ACT_RETURN &&
        completion.reason != ACT_FALLTHROUGH) ||
       (!completion.byte &&
        a->frames[call->depth].progress != call->entry.count)))
    frame_note(a, call, SG_ACT_FRAME_ORDER, completion.byte);
  if (selected_frame(frame, call) && frame->forward_last) {
    unsigned wanted = a->frames[call->depth].last;
    if (!wanted || wanted != completion.forwarded ||
        (completion.reason != ACT_RETURN &&
         completion.reason != ACT_FALLTHROUGH)) {
      if (a->result.finding == SG_ACT_CLEAR && wanted)
        a->result.other_ordinal = wanted - 1u;
      frame_note(a, call, SG_ACT_FRAME_FORWARD, completion.byte);
    }
  }
  if (selected_frame(frame, call) && frame->no_masked_setup && setup_failures &&
      !completion.byte &&
      (completion.reason == ACT_RETURN || completion.reason == ACT_FALLTHROUGH))
    frame_note(a, call, SG_ACT_FRAME_SETUP, 0);
  if (selected_frame(frame, call) && frame->restore_parser &&
      (completion.reason == ACT_RETURN ||
       completion.reason == ACT_FALLTHROUGH) &&
      !completion.cursor_preserved)
    frame_note(a, call, SG_ACT_FRAME_PARSER, completion.byte);
  if (selected_frame(frame, call) && frame->restore_mask &&
      (completion.reason == ACT_RETURN ||
       completion.reason == ACT_FALLTHROUGH)) {
    if (!call->mask_known || !creation)
      return SHELL_DEP_EUNMODELED;
    if (call->mask != creation - 1u)
      frame_note(a, call, SG_ACT_FRAME_MASK, completion.byte);
  }
  if (selected_frame(frame, call) && frame->restore_directory &&
      (completion.reason == ACT_RETURN ||
       completion.reason == ACT_FALLTHROUGH)) {
    if (!call->cwd.length || !final_cwd.length)
      return SHELL_DEP_EUNMODELED;
    if (!key_equal(source, call->cwd, final_cwd))
      frame_note(a, call, SG_ACT_FRAME_DIRECTORY, completion.byte);
  }
  if (selected_frame(frame, call) && frame->restore_options && !restored &&
      (completion.reason == ACT_RETURN || completion.reason == ACT_FALLTHROUGH))
    frame_note(a, call, SG_ACT_FRAME_OPTIONS, completion.byte);
  if (selected_frame(frame, call) && frame->returns) {
    unsigned char b = completion.byte;
    if ((completion.reason != ACT_RETURN &&
         completion.reason != ACT_FALLTHROUGH) ||
        !(frame->returns->bits[b / 64u] & (UINT64_C(1) << (b % 64u))))
      frame_note(a, call, SG_ACT_FRAME_RESULT, b);
  }
  const sg_act_flow_t *flow = a->rule->flow;
  if (selected_frame(frame, call) && frame->remaining) {
    if (completion.reason != ACT_RETURN && completion.reason != ACT_FALLTHROUGH)
      frame_note(a, call, SG_ACT_FRAME_REMAINDER, completion.byte);
    else {
      shell_dep_error_t st = frame_vector(
          a, source, call, remaining, frame->remaining, SG_ACT_FRAME_REMAINDER);
      if (st != SHELL_DEP_OK)
        return st;
    }
  }
  if (a->rule->exit_rule && a->rule->exit_rule->before_return &&
      (completion.reason == ACT_RETURN || completion.reason == ACT_FALLTHROUGH))
    check_pledges(a, call->site, a->requests_seen);
  if (a->rule->ledger)
    sg_ledger_expire(a->ledger, call->identity, 0, call->site, &a->result);
  if (!flow || !flow->before_unwind)
    return SHELL_DEP_OK;
  for (unsigned i = 0; i < a->evidence_count; ++i) {
    evidence_t *v = a->evidence + i;
    if (v->pending &&
        (flow->owner_name.length ? v->owner : v->activation) == call->identity)
      note(a, SG_ACT_FLOW_UNHANDLED, v->site, v->ordinal);
  }
  return SHELL_DEP_OK;
}
static void audit_function(void *opaque, shell_source_span_t site,
                           shell_source_span_t definition, unsigned ordinal) {
  audit_t *a = opaque;
  for (size_t i = 0; i < a->rule->function_count; ++i) {
    shell_source_span_t grant = a->rule->functions[i];
    if (grant.start == definition.start && grant.length == definition.length)
      return;
  }
  note(a, SG_ACT_FUNCTION, site, ordinal);
}
static SHELL_NONNULL(1, 2) shell_dep_error_t
    seed_mask(audit_t *a, act_program_t *p) {
  const sg_act_rule_t *q = a->rule;
  if (!q->mask_count)
    return SHELL_DEP_OK;
  if (!p->entry_mask || (!a->choices && q->mask_count > 1))
    return SHELL_DEP_EUNMODELED;
  if (q->mask_count > 256u)
    return SHELL_DEP_ETRUNC;
  for (unsigned j = 0; j < q->mask_count; j++)
    if (q->initial_masks[j] > 0777u ||
        (j && q->initial_masks[j] <= q->initial_masks[j - 1]))
      return SHELL_DEP_EUNMODELED;
  unsigned slot = q->mask_count > 1 ? choose_rank(a, q->mask_count) : 0;
  p->entry_mask = q->initial_masks[slot] + 1u;
  return SHELL_DEP_OK;
}
static shell_dep_error_t service_start(audit_t *a) {
  const sg_act_service_t *q = a->rule->service;
  if (!q)
    return SHELL_DEP_OK;
  if (q->final_slice && !valid_slice(q->final_slice))
    return SHELL_DEP_EUNMODELED;
  if (q->recover_slice && !valid_slice(q->recover_slice))
    return SHELL_DEP_EUNMODELED;
  if (q->world_count > 256)
    return SHELL_DEP_ETRUNC;
  if (q->world_count) {
    if (q->world_count > 1) {
      if (!a->choices)
        return SHELL_DEP_EUNMODELED;
      a->widths[a->decisions++] = (unsigned short)q->world_count;
    }
    a->result.state = q->worlds[a->choices ? a->choices[0] : 0];
  }
  a->result.retained = q->roots;
  for (unsigned i = 0; i < 64; i++)
    a->disk[i] = a->blocks[i] = (unsigned char)i;
  a->result.entry_state = a->result.state;
  if (q->check_entry)
    return service_check(a, &(shell_act_request_t){0});
  return SHELL_DEP_OK;
}
static void audit_fill(void *opaque, const act_fill_t *v) {
  audit_t *a = opaque;
  const sg_act_queue_t *q = a->rule->queue;
  if (v->feed != q->feed)
    return;
  if (a->trace &&
      (a->trace->view->fill_shapes || a->trace->view->input_values) &&
      !a->trace->error) {
    unsigned shape[] = {v->split, v->first, v->count, v->population};
    a->trace->error = sg_trace_put(a->trace, 52, shape, sizeof shape);
  }
  if (q->local_array && (!v->depth || v->depth != v->scope) &&
      a->result.finding == SG_ACT_CLEAR) {
    note(a, SG_ACT_QUEUE_SCOPE, v->site, v->ordinal);
    a->result.origin = v->target;
  }
  if (v->count > a->result.peak_fill)
    a->result.peak_fill = v->count;
  if (v->population > a->result.peak_population)
    a->result.peak_population = v->population;
  if ((q->max_fill && v->count > q->max_fill) ||
      (q->max_population && v->population > q->max_population))
    note(a, SG_ACT_QUEUE_CAPACITY, v->site, v->ordinal);
  if ((q->fresh_array && v->population != v->count) ||
      (q->first_index && v->count && v->first + 1u != q->first_index)) {
    if (a->result.finding == SG_ACT_CLEAR) {
      note(a, SG_ACT_QUEUE_RETAINED, v->site, v->ordinal);
      a->result.origin = v->target;
    }
  }
  if (q->target_classes) {
    uint64_t missing =
        q->target_classes & ~sg_act_covered(a->rule->data, v->target);
    if (missing && a->result.finding == SG_ACT_CLEAR) {
      note(a, SG_ACT_QUEUE_AUTHORITY, v->site, v->ordinal);
      a->result.classes = missing;
      a->result.origin = v->target;
    }
  }
  ++a->result.fills;
}
static void audit_record(void *opaque, const act_record_event_t *event) {
  audit_t *a = opaque;
  const sg_act_queue_t *q = a->rule->queue;
  const shell_act_record_t *r = event->record;
  if (q->feed != event->feed)
    return;
  if (r->start != r->next) {
    if (!a->queue_origin)
      a->queue_origin = event->origin;
    else if (q->single_open && a->queue_origin != event->origin)
      note(a, SG_ACT_QUEUE_REOPEN, event->site, event->ordinal);
  }
  if ((q->destination.length &&
       (event->target.length != q->destination.length ||
        memcmp(a->bank + event->target.start, q->destination.data,
               event->target.length))) ||
      (q->input_descriptor && q->input_descriptor != event->fd + 1u)) {
    if (a->result.finding == SG_ACT_CLEAR) {
      note(a, SG_ACT_QUEUE_TARGET, event->site, event->ordinal);
      a->result.origin = event->target;
    }
  }
  if (q->settle_before_fill && event->bulk && event->bulk != a->active_fill &&
      a->result.finding == SG_ACT_CLEAR) {
    uint64_t pending = a->result.read_rows & ~a->result.delivered;
    if (pending) {
      note(a, SG_ACT_QUEUE_REFILL, event->site, event->ordinal);
      a->result.row = shell_ctz64(pending) + 1u;
    }
  }
  a->active_fill = event->bulk;
  if (event->bulk && !event->discarded && a->trace &&
      (a->trace->view->fill_shapes || a->trace->view->input_values) &&
      !a->trace->error) {
    unsigned state[] = {r->status, r->count, event->partial};
    a->trace->error = sg_trace_put(a->trace, 53, state, sizeof state);
    if (a->trace->view->input_values)
      for (unsigned j = 0; j < r->count && !a->trace->error; j++) {
        shell_source_span_t field = r->fields[j];
        a->trace->error =
            sg_trace_put(a->trace, 54, a->bank + field.start, field.length);
      }
  }
  if (event->discarded) {
    size_t cursor = r->start;
    for (unsigned j = 0; j < a->domain->count; ++j) {
      size_t start = j ? a->domain->end[j - 1u] : 0, stop = a->domain->end[j];
      if (start < r->start || stop > r->next)
        continue;
      uint64_t bit = UINT64_C(1) << j;
      if (q->unique_reads &&
          ((a->result.read_rows | a->result.skipped_rows) & bit) &&
          a->result.finding == SG_ACT_CLEAR) {
        note(a, SG_ACT_QUEUE_REREAD, event->site, event->ordinal);
        a->result.row = j + 1u;
      }
      a->result.skipped_rows |= bit;
      if (start == cursor)
        cursor = stop;
    }
    if (q->aligned && cursor != r->next)
      note(a, SG_ACT_QUEUE_FRAGMENT, event->site, event->ordinal);
    a->result.discarded_bytes += r->next - r->start;
    if (q->forbid_skip)
      note(a, SG_ACT_QUEUE_DISCARD, event->site, event->ordinal);
    if (a->trace && a->trace->view->reads && !a->trace->error) {
      unsigned skip[] = {event->fd, r->start, r->next};
      a->trace->error = sg_trace_put(a->trace, 51, skip, sizeof skip);
    }
    return;
  }
  if (a->trace && a->trace->view->reads && !a->trace->error) {
    unsigned row[] = {event->fd, r->start, r->next, r->status};
    a->trace->error = sg_trace_put(a->trace, 29, row, sizeof row);
  }
  if (q->settle_before_read && a->result.finding == SG_ACT_CLEAR) {
    uint64_t due = a->result.read_rows & ~a->result.delivered;
    if (due) {
      a->result.row = shell_ctz64(due) + 1u;
      note(a, SG_ACT_QUEUE_UNSETTLED, event->site, event->ordinal);
    }
  }
  a->latest_read = event->identity;
  if (r->start == r->next)
    return;
  if (q->array_width && (!event->split_array || r->count != q->array_width) &&
      a->result.finding == SG_ACT_CLEAR) {
    note(a, SG_ACT_QUEUE_ARITY, event->site, event->ordinal);
    a->result.supplied_columns = r->count;
  }

  for (unsigned j = 0; j < a->domain->count; ++j) {
    if (a->domain->end[j] != r->next ||
        (j ? a->domain->end[j - 1u] : 0) != r->start)
      continue;
    if (q->unique_reads &&
        ((a->result.read_rows | a->result.skipped_rows) & (UINT64_C(1) << j)) &&
        a->result.finding == SG_ACT_CLEAR) {
      a->result.row = j + 1u;
      note(a, SG_ACT_QUEUE_REREAD, event->site, event->ordinal);
    }
    a->read_failed[event->identity] = event->partial || r->status != 0;
    if (event->iteration && event->iteration->guard) {
      a->guard_reads[event->identity].owner = (uint16_t)event->iteration->owner;
      a->guard_reads[event->identity].pass = (uint16_t)event->iteration->pass;
    }
    if (event->bulk)
      a->source_width[event->identity] = (unsigned char)r->count;
    a->row_number[event->identity] = (unsigned char)(j + 1u);
    a->result.read_rows |= UINT64_C(1) << j;
    if (q->bound_window) {
      unsigned count = 0;
      for (uint64_t m = a->result.read_rows & ~a->result.acknowledged; m;
           m &= m - 1u)
        ++count;
      if (count > a->result.peak_rows)
        a->result.peak_rows = count;
      if (count > q->window && a->result.finding == SG_ACT_CLEAR) {
        a->result.row = j + 1u;
        note(a, SG_ACT_QUEUE_WINDOW, event->site, event->ordinal);
      }
    }
    return;
  }
  if (q->aligned)
    note(a, SG_ACT_QUEUE_FRAGMENT, event->site, event->ordinal);
}
static shell_dep_error_t queue_prepare(act_program_t *p,
                                       const sg_act_queue_t *q,
                                       shell_record_domain_t *domain) {
  if (!p->io || !p->io->inputs || q->feed >= p->io->inputs->count)
    return SHELL_DEP_EUNMODELED;
  shell_source_span_t span = p->io->inputs->feeds[q->feed].bytes;
  if (span.start > p->bank_size || span.length > p->bank_size - span.start)
    return SHELL_DEP_EUNMODELED;
  shell_record_status_t status = shell_record_domain(
      (shell_record_bytes_t){p->source + span.start, span.length}, q->delimiter,
      domain);
  if (status != SHELL_RECORD_OK)
    return SHELL_DEP_ETRUNC;
  p->on_fill = audit_fill;
  p->on_record = audit_record;
  return SHELL_DEP_OK;
}

static bool missing_ledger(const sg_act_rule_t *rule) {
  if (rule->frame && rule->frame->cursor &&
      (rule->frame->cursor->delegate_suffix &&
       (!rule->frame->cursor->acknowledged ||
        !rule->frame->cursor->finish_success)))
    return true;
  if (rule->frame && rule->frame->cursor &&
      (rule->frame->cursor->whole_batches &&
       !rule->frame->cursor->acknowledged))
    return true;
  if (rule->frame && rule->frame->cursor &&
      (rule->frame->cursor->fixed_retry && !rule->frame->cursor->batch_from))
    return true;
  if (rule->frame && rule->frame->cursor &&
      (rule->frame->cursor->batch_from && !rule->frame->cursor->acknowledged))
    return true;
  if (rule->frame && rule->frame->cursor &&
      (rule->frame->cursor->retired_facts && !rule->ledger))
    return true;
  if (rule->frame && rule->frame->cursor &&
      ((rule->frame->cursor->attempts || rule->frame->cursor->retry) &&
       !rule->frame->cursor->acknowledged))
    return true;
  if (rule->frame && rule->frame->cursor &&
      (rule->frame->cursor->finish_success &&
       !rule->frame->cursor->acknowledged))
    return true;
  if (rule->frame && rule->frame->cursor &&
      ((rule->frame->cursor->pending_limit || rule->frame->cursor->settle) &&
       !rule->frame->cursor->acknowledged))
    return true;
  if (rule->frame && (rule->frame->elapsed_limit || rule->frame->work_limit) &&
      !rule->window)
    return true;
  if (rule->frame &&
      (rule->frame->published || rule->frame->persisted ||
       rule->frame->retired_state) &&
      !rule->service)
    return true;
  if (rule->frame && (rule->frame->rollback || rule->frame->rollback_durable) &&
      !rule->service)
    return true;
  if (rule->frame && rule->frame->protect_descent &&
      (!rule->ledger || !rule->frame->entry_field))
    return true;
  if (rule->counter &&
      ((rule->counter->ready || rule->counter->forbidden ||
        rule->counter->restore_state) &&
       (!rule->service || (rule->counter->ready & rule->counter->forbidden))))
    return true;
  if (rule->counter &&
      (rule->counter->sparse_sweep &&
       (!rule->counter->cell_field || !rule->counter->minimum_credit ||
        !rule->counter->current_cell)))
    return true;
  if (rule->counter &&
      ((rule->counter->sweep &&
        (!rule->counter->input_field || !rule->counter->minimum_credit)) ||
       (rule->counter->reverse_sweep && !rule->counter->sweep)))
    return true;
  if (rule->counter && (rule->counter->settled_facts && !rule->ledger))
    return true;
  if (rule->counter &&
      (rule->counter->bounded && rule->counter->high < rule->counter->low))
    return true;
  if (rule->exit_rule &&
      (rule->exit_rule->latest_result || rule->exit_rule->keyed_result) &&
      !rule->exit_rule->status_field)
    return true;
  if (rule->exit_rule &&
      (!!rule->exit_rule->status_field != !!rule->exit_rule->status_family ||
       rule->exit_rule->status_field > SHELL_ACT_ARGS))
    return true;
  if (rule->exit_rule && (rule->exit_rule->before_next) &&
      !rule->exit_rule->pledge)
    return true;
  if (rule->exit_rule && (rule->exit_rule->live_limit) &&
      !rule->exit_rule->protect)
    return true;
  if (rule->exit_rule && (rule->exit_rule->after_revision) &&
      !rule->exit_rule->protect)
    return true;
  if (rule->exit_rule &&
      (rule->exit_rule->before_return || rule->exit_rule->before_pass) &&
      !rule->exit_rule->pledge)
    return true;
  if (rule->exit_rule && (rule->exit_rule->exact_pledge) &&
      !rule->exit_rule->pledge)
    return true;
  if (rule->exit_rule && rule->exit_rule->due_only && !rule->exit_rule->pledge)
    return true;
  if (rule->exit_rule && rule->exit_rule->prearmed && !rule->exit_rule->pledge)
    return true;
  if (rule->exit_rule && shell_popcount64(rule->exit_rule->pledge) > 2)
    return true;
  if (rule->exit_rule && (rule->exit_rule->pledge) && !rule->exit_rule->protect)
    return true;
  if (rule->exit_rule && (rule->exit_rule->frozen_cleanup) &&
      !rule->exit_rule->protect)
    return true;
  if (rule->exit_rule && (rule->exit_rule->cover_peer) &&
      !rule->exit_rule->protect)
    return true;
  if (rule->exit_rule && rule->exit_rule->protect && !rule->ledger)
    return true;
  if (rule->exit_rule && rule->exit_rule->only_required &&
      !rule->exit_rule->required)
    return true;
  if (rule->exit_rule && rule->exit_rule->deny_capture && !rule->data)
    return true;
  if (rule->arms && rule->arms->most_visits &&
      rule->arms->least_visits > rule->arms->most_visits)
    return true;
  if (rule->arms && rule->arms->steps > 2u * SHELL_ACT_EVENTS)
    return true;
  if (rule->arms && (rule->arms->kinds & ~7u))
    return true;
  if (rule->arms &&
      (!rule->check_handlers ||
       (rule->arms->maximum && rule->arms->minimum > rule->arms->maximum)))
    return true;
  if (rule->result_limit && !rule->required_family)
    return true;
  if (rule->ordered_results && !rule->required_family)
    return true;
  if (rule->settle_before_return && !rule->required_family)
    return true;
  if (rule->settle_before_repeat && !rule->required_family)
    return true;
  if ((rule->required_family && !rule->check_handlers) ||
      (rule->demand_results && !rule->required_family))
    return true;
  if (rule->product &&
      (!!rule->product->limit_axis != !!rule->product->max_per_choice))
    return true;
  if (rule->queue && rule->queue->target_classes && !rule->data)
    return true;
  if (rule->queue && (rule->queue->journal || rule->queue->journal_ack) &&
      (!rule->stream || !rule->stream->external))
    return true;
  if (rule->stream && rule->stream->source_columns && !rule->stream->row_cycles)
    return true;
  if (rule->stream && rule->stream->sweep && !rule->stream->row_cycles)
    return true;
  if (rule->stream && rule->stream->exact_row_bytes &&
      !rule->stream->row_cycles)
    return true;
  if (rule->stream && rule->stream->row_cycles && !rule->queue)
    return true;
  if (rule->stream && rule->stream->required_columns) {
    unsigned n = rule->stream->columns;
    if (!n || n > 64 || (n < 64 && (rule->stream->required_columns >> n)))
      return true;
  }
  if (rule->stream && rule->stream->columns &&
      rule->stream->separator == rule->stream->delimiter)
    return true;
  if (rule->stream &&
      (rule->stream->deny_format || rule->stream->deny_operand) && !rule->data)
    return true;
  if (rule->write && (rule->write->deny_format || rule->write->deny_value) &&
      !rule->data)
    return true;
  return rule->pass && rule->pass->settle_prefix &&
         (!rule->input || !rule->input->success_only);
}
static SHELL_NONNULL(1, 3, 4) sg_act_result_t
    evaluate(const char *source, size_t length, const shell_act_entry_t *entry,
             const sg_act_rule_t *rule, sg_ledger_t *ledger,
             sg_parallel_t *parallel) {
  shell_record_domain_t domain;
  audit_t a = {.domain = &domain,
               .ledger = ledger,
               .parallel = parallel,
               .bank_size =
                   length > entry->bank_size ? length : entry->bank_size,
               .inputs = entry->positionals,
               .rule = rule,
               .result = {.id = rule->id,
                          .durable = rule->service ? rule->service->durable : 0,
                          .state = rule->service ? rule->service->initial : 0}};
  act_program_t p;
  shell_dep_error_t st =
      (rule->counter && (!entry->numbers || !entry->extended_loops)) ||
              (entry->numbers && rule->data) || missing_ledger(rule) ||
              (rule->product &&
               (!entry->products ||
                !shell_product_site(entry->products, rule->product->word))) ||
              (rule->data && rule->data->products != entry->products) ||
              (rule->frame && rule->frame->restore_parser && !entry->parser) ||
              (rule->matches && !entry->decimal_matches) ||
              (rule->parser && !entry->parser) ||
              (rule->protected_open && !rule->open_mask) ||
              ((rule->changes || rule->workspace_changes) &&
               !entry->location) ||
              (rule->persistent && (!entry->io || !entry->io->persist)) ||
              (rule->ledger && rule->ledger->revoke_opens && !entry->io) ||
              (rule->stream && (!entry->io || !entry->io->print_stream)) ||
              ((rule->open_mask || rule->terminal || rule->require_setup ||
                rule->required_open) &&
               !entry->io) ||
              (rule->input &&
               (!entry->positionals ||
                (rule->input->retire_prefix && !rule->input->success_only)))
          ? SHELL_DEP_EUNMODELED
          : act_prepare(source, length, entry, &p);
  if (st == SHELL_DEP_OK && rule->queue)
    st = queue_prepare(&p, rule->queue, &domain);
  if (st == SHELL_DEP_OK && rule->ledger)
    st =
        sg_ledger_begin(a.ledger, rule->ledger, source, a.bank_size, &a.result);
  if (st == SHELL_DEP_OK)
    st = service_start(&a);
  if (st == SHELL_DEP_OK)
    st = seed_mask(&a, &p);
  if (st == SHELL_DEP_OK && rule->data)
    st = sg_act_marks_check(
        rule->data, entry->bank_size > length ? entry->bank_size : length);
  if (st == SHELL_DEP_OK) {
    if (rule->window) {
      p.on_fork = fork_clock;
      p.on_join = join_clock;
    }
    p.stage_scope = stage_scope;
    p.before_pipeline = begin_pipeline;
    p.on_pipeline = close_pipeline;
    if (rule->persistent)
      p.on_persist = audit_persist;
    if (rule->terminal)
      p.on_terminal = audit_terminal;
    if (rule->changes || rule->workspace_changes)
      p.on_directory = directory_visit;
    product_begin(&a, entry);
    a.bank = source;
    if (rule->always_mask)
      p.on_mask = audit_mask;
    if (rule->matches)
      p.on_match = match_visit;
    if (rule->parser)
      p.on_scan = parser_visit;
    if (rule->parser && rule->parser->retire)
      p.on_shift = audit_shift;
    p.on_open = audit_open;
    if (rule->stream)
      p.on_print = audit_print;
    if (rule->reap)
      p.on_retire = audit_retire;
    p.observer = &a;
    if (rule->branch)
      p.on_branch = close_branch;
    if (rule->input && rule->input->resume_suffix)
      p.on_remaining = audit_remaining;
    if (rule->counter)
      p.on_counter = counter_event;
    if (rule->counter || rule->pass || rule->ledger)
      p.on_pass = close_pass;
    if (rule->pass && rule->pass->whole_array.length)
      p.on_list = audit_list;
    if (rule->arms)
      p.on_arm_end = close_arm;
    if (rule->check_handlers && (rule->required_case.length || rule->arms))
      p.on_case_end = close_case;
    if (rule->write)
      p.on_write = audit_write;
    if (rule->exit_rule)
      p.on_install = audit_install;
    if (rule->check_functions)
      p.on_call = audit_function;
    if (rule->settle_before_return || rule->parser || rule->matches ||
        rule->ledger || rule->frame ||
        (rule->flow && rule->flow->before_unwind))
      p.on_unwind = close_call;
    if (rule->frame) {
      p.on_enter = start_call;
      p.on_position = audit_position;
    }
    if (rule->frame && rule->frame->local_name.length)
      p.on_binding = audit_binding;
    if (rule->forbidden_glob_options) {
      if (!entry->directory)
        st = SHELL_DEP_EUNMODELED;
      else {
        p.on_options = audit_options;
        audit_options(&a, (shell_source_span_t){0}, entry->glob_options, 0);
      }
    }
    if (st == SHELL_DEP_OK)
      st = act_analyze(&p, apply_request, &a, &a.result.report);
  }
  if (st != SHELL_DEP_OK)
    return (sg_act_result_t){
        .id = rule->id, .status = SG_EFFECT_UNKNOWN, .analysis = st};
  finish_audit(&a, entry);
  return a.result;
}

static SHELL_NONNULL(1, 3, 4) sg_act_paths_t
    explore(const char *source, size_t length, const shell_act_entry_t *entry,
            const sg_act_rule_t *rule, sg_trace_t *trace, sg_ledger_t *ledger,
            sg_parallel_t *parallel) {
  sg_act_paths_t result = {.status = SG_EFFECT_UNKNOWN,
                           .analysis = SHELL_DEP_EUNMODELED};
  act_program_t p;
  if (trace && (trace->view->arm_steps || trace->view->arm_subjects) &&
      (!rule->arms || !entry->case_dispatch || entry->fixed_jobs))
    return result;
  if (trace && (trace->view->result_steps || trace->view->result_keys) &&
      (!rule->required_family || entry->fixed_jobs))
    return result;
  if (trace && (trace->view->install_steps || trace->view->install_values) &&
      (!rule->exit_rule || !entry->exit_actions))
    return result;
  if (trace && (trace->view->exit_steps || trace->view->exit_values) &&
      (!rule->exit_rule || !entry->exit_actions))
    return result;
  if (trace && (trace->view->cleanup_steps || trace->view->cleanup_keys) &&
      (!rule->exit_rule || !rule->exit_rule->protect))
    return result;
  if (trace && (trace->view->counter_steps || trace->view->counter_values) &&
      (!rule->counter || entry->fixed_jobs))
    return result;
  if (trace && (trace->view->counter_exits || trace->view->counter_work) &&
      (!rule->counter || entry->fixed_jobs))
    return result;
  if (trace && (trace->view->counter_outcomes || trace->view->counter_keys) &&
      (!rule->counter || entry->fixed_jobs))
    return result;
  if (trace && (trace->view->frame_steps || trace->view->frame_values) &&
      (!rule->frame || entry->fixed_jobs))
    return result;
  if (trace && (trace->view->frame_returns || trace->view->frame_remainders) &&
      (!rule->frame || entry->fixed_jobs))
    return result;
  if (trace && (trace->view->cursor_steps || trace->view->cursor_values) &&
      (!rule->frame || !rule->frame->cursor || entry->fixed_jobs))
    return result;
  if (trace && (trace->view->fill_shapes || trace->view->input_values) &&
      !rule->queue)
    return result;
  if (trace && (trace->view->product_steps || trace->view->product_values) &&
      !rule->product)
    return result;
  if (trace && (trace->view->match_steps || trace->view->match_values) &&
      !rule->matches)
    return result;
  if (trace && (trace->view->parser_steps || trace->view->parser_values) &&
      !rule->parser)
    return result;
  if ((rule->counter && (!entry->numbers || !entry->extended_loops)) ||
      (entry->numbers && rule->data) || missing_ledger(rule) ||
      (rule->product &&
       (!entry->products ||
        !shell_product_site(entry->products, rule->product->word))) ||
      (rule->data && rule->data->products != entry->products) ||
      (rule->frame && rule->frame->restore_parser && !entry->parser) ||
      (rule->matches && !entry->decimal_matches) ||
      (rule->parser && !entry->parser) ||
      (rule->protected_open && !rule->open_mask) ||
      ((rule->changes || rule->workspace_changes) && !entry->location) ||
      (rule->persistent && (!entry->io || !entry->io->persist)) ||
      (rule->ledger && rule->ledger->revoke_opens && !entry->io) ||
      (rule->stream && (!entry->io || !entry->io->print_stream)) ||
      ((rule->open_mask || rule->terminal || rule->require_setup ||
        rule->required_open) &&
       !entry->io) ||
      (rule->input && (!entry->positionals || (rule->input->retire_prefix &&
                                               !rule->input->success_only))))
    return result;
  shell_record_domain_t domain;
  result.analysis = act_prepare(source, length, entry, &p);
  if (result.analysis == SHELL_DEP_OK && rule->queue)
    result.analysis = queue_prepare(&p, rule->queue, &domain);
  if (result.analysis == SHELL_DEP_OK && rule->data)
    result.analysis = sg_act_marks_check(
        rule->data, entry->bank_size > length ? entry->bank_size : length);
  if (result.analysis != SHELL_DEP_OK)
    return result;
  if (rule->counter)
    p.on_counter = counter_event;
  if (rule->counter || rule->pass || rule->ledger)
    p.on_pass = close_pass;
  if (rule->pass && rule->pass->whole_array.length)
    p.on_list = audit_list;
  if (rule->arms)
    p.on_arm_end = close_arm;
  if (rule->check_handlers && (rule->required_case.length || rule->arms))
    p.on_case_end = close_case;
  if (rule->write)
    p.on_write = audit_write;
  if (rule->exit_rule)
    p.on_install = audit_install;
  if (rule->check_functions)
    p.on_call = audit_function;
  if (rule->settle_before_return || rule->parser || rule->matches ||
      rule->ledger || rule->frame || (rule->flow && rule->flow->before_unwind))
    p.on_unwind = close_call;
  if (rule->frame) {
    p.on_enter = start_call;
    p.on_position = audit_position;
  }
  if (rule->frame && rule->frame->local_name.length)
    p.on_binding = audit_binding;
  uint64_t normal[4] = {0}, aborted[4] = {0}, replaced[4] = {0},
           fatal_image[4] = {0};
  unsigned minimum = SHELL_ACT_EVENTS, maximum = 0, peak = 0;
  sg_act_outcomes_t frame_normal = {0}, frame_abrupt = {0};
  sg_act_outcomes_t pipe_raw = {0}, pipe_exposed = {0};
  uint64_t terminal_masks[3][8] = {{0}};
  unsigned min_moves = UINT32_MAX, max_moves = 0, max_failures = 0;
  shell_source_span_t consensus = {0};
  sg_act_outcomes_t may_options = {0},
                    must_options = {.bits = {UINT64_MAX, UINT64_MAX, UINT64_MAX,
                                             UINT64_MAX}};
  uint64_t may_attempt_ranks = 0, must_attempt_ranks = UINT64_MAX,
           may_claim_ranks = 0, must_claim_ranks = UINT64_MAX,
           may_retire_ranks = 0, must_retire_ranks = UINT64_MAX;
  unsigned min_counted_loops = UINT32_MAX, max_counted_loops = 0;
  unsigned min_counted_bodies = UINT32_MAX, max_counted_bodies = 0;
  unsigned min_peak_trips = UINT32_MAX, max_peak_trips = 0;
  unsigned min_selected_calls = UINT32_MAX, max_selected_calls = 0;
  unsigned min_peak_pending = UINT32_MAX, max_peak_pending = 0;
  unsigned min_retired_fields = UINT32_MAX, max_retired_fields = 0;
  unsigned min_position_edits = UINT32_MAX, max_position_edits = 0;
  unsigned min_handlers = UINT32_MAX, max_handlers = 0,
           min_selected_arms = UINT32_MAX, max_selected_arms = 0,
           min_peak_results = UINT32_MAX, max_peak_results = 0;
  unsigned min_peak_ranks = UINT32_MAX, max_peak_ranks = 0;
  unsigned min_hits = UINT32_MAX, max_hits = 0, min_settled = UINT32_MAX,
           max_settled = 0, min_unsettled_hits = UINT32_MAX,
           max_unsettled_hits = 0;
  unsigned min_scans = UINT32_MAX, max_scans = 0, min_handled = UINT32_MAX,
           max_handled = 0;
  bool first_dir = true;
  unsigned min_groups = UINT32_MAX, max_groups = 0, min_masked = UINT32_MAX,
           max_masked = 0;
  sg_act_outcomes_t before_exit = {{0}}, exit_returns = {{0}};
  unsigned min_action_writes = UINT32_MAX, max_action_writes = 0,
           min_cleanup_peak = UINT32_MAX, max_cleanup_peak = 0;
  bool any_action = false, all_action = true;
  unsigned min_dispatches = UINT32_MAX, max_dispatches = 0,
           min_arms = UINT32_MAX, max_arms = 0, max_forced = 0;
  unsigned char choices[2 * SHELL_ACT_EVENTS + 4 * ACT_STEPS + 2] = {0};
  uint32_t may_pending = 0, must_pending = UINT32_MAX;
  uint32_t may_collected = 0, must_collected = UINT32_MAX, may_due = 0,
           must_due = UINT32_MAX;
  unsigned max_backlog = 0;
  unsigned min_overlap = UINT32_MAX, max_overlap = 0, max_width = 0;
  uint64_t may_live = 0, must_live = UINT64_MAX, may_durable = 0,
           must_durable = UINT64_MAX;
  uint64_t min_elapsed = UINT64_MAX, max_elapsed = 0;
  unsigned min_keys = SHELL_ACT_EVENTS, max_keys = 0, max_pending = 0;
  uint64_t min_units = UINT64_MAX, max_units = 0, max_exposure = 0;
  uint64_t min_bytes = UINT64_MAX, max_bytes = 0, min_records = UINT64_MAX,
           max_records = 0;
  uint64_t may_ack = 0, must_ack = UINT64_MAX;
  uint64_t may_deliver = 0, must_deliver = UINT64_MAX;
  unsigned min_fills = UINT32_MAX, max_fills = 0, min_population = UINT32_MAX,
           max_population = 0;
  uint64_t may_render = 0, must_render = UINT64_MAX, may_skip = 0,
           must_skip = UINT64_MAX;
  uint64_t may_read = 0, must_read = UINT64_MAX;
  uint32_t may_process = 0, must_process = UINT32_MAX, may_retire = 0,
           must_retire = UINT32_MAX;
  size_t remaining = 1u << 22;
  for (;;) {
    if (parallel)
      parallel->count = 0;
    audit_t a = {
        .domain = &domain,
        .ledger = ledger,
        .parallel = parallel,
        .bank_size = length > entry->bank_size ? length : entry->bank_size,
        .inputs = entry->positionals,
        .rule = rule,
        .trace = trace,
        .choices = choices,
        .remaining = &remaining,
        .result = {.id = rule->id,
                   .durable = rule->service ? rule->service->durable : 0,
                   .state = rule->service ? rule->service->initial : 0}};
    if (rule->forbidden_glob_options) {
      if (!entry->directory) {
        result.analysis = SHELL_DEP_EUNMODELED;
        return result;
      }
      p.on_options = audit_options;
      audit_options(&a, (shell_source_span_t){0}, entry->glob_options, 0);
    }
    if (rule->window) {
      p.on_fork = fork_clock;
      p.on_join = join_clock;
    }
    p.stage_scope = stage_scope;
    p.before_pipeline = begin_pipeline;
    p.on_pipeline = close_pipeline;
    if (rule->persistent)
      p.on_persist = audit_persist;
    if (rule->terminal)
      p.on_terminal = audit_terminal;
    if (rule->changes || rule->workspace_changes)
      p.on_directory = directory_visit;
    product_begin(&a, entry);
    a.bank = source;
    if (rule->always_mask)
      p.on_mask = audit_mask;
    if (rule->matches)
      p.on_match = match_visit;
    if (rule->parser)
      p.on_scan = parser_visit;
    if (rule->parser && rule->parser->retire)
      p.on_shift = audit_shift;
    p.on_open = audit_open;
    if (rule->stream)
      p.on_print = audit_print;
    if (rule->reap)
      p.on_retire = audit_retire;
    p.observer = &a;
    if (rule->branch)
      p.on_branch = close_branch;
    if (rule->input && rule->input->resume_suffix)
      p.on_remaining = audit_remaining;
    p.choose_job = choose_rank;
    p.choose_directory = choose_rank;
    p.choose_image = choose_rank;
    p.choose_open = choose_open;
    if (rule->ledger) {
      result.analysis = sg_ledger_begin(a.ledger, rule->ledger, source,
                                        a.bank_size, &a.result);
      if (result.analysis)
        return result;
    }
    result.analysis = service_start(&a);
    if (!result.analysis)
      result.analysis = seed_mask(&a, &p);
    if (result.analysis != SHELL_DEP_OK)
      return result;
    result.analysis = act_analyze(&p, apply_request, &a, &a.result.report);
    if (result.analysis != SHELL_DEP_OK)
      return result;
    if (a.result.report.blocked) {
      finish_audit(&a, entry);
      result.status = a.result.status;
      result.witness = a.result;
      if (result.status == SG_EFFECT_UNKNOWN)
        result.analysis = SHELL_DEP_EUNMODELED;
      return result;
    }
    if (trace) {
      if (trace->view->resource_facts || trace->view->posted) {
        result.analysis = sg_ledger_project(a.ledger, source, trace);
        if (result.analysis)
          return result;
      }
      result.analysis = sg_trace_close(trace, &a.result);
      if (result.analysis)
        return result;
    }
    ++result.routes;
    if (a.result.targeted < min_keys)
      min_keys = a.result.targeted;
    if (a.result.targeted > max_keys)
      max_keys = a.result.targeted;
    if (a.result.peak_pending_tokens > max_pending)
      max_pending = a.result.peak_pending_tokens;
    if (a.result.outstanding < min_units)
      min_units = a.result.outstanding;
    if (a.result.outstanding > max_units)
      max_units = a.result.outstanding;
    if (a.result.peak_outstanding > max_exposure)
      max_exposure = a.result.peak_outstanding;
    may_pending |= a.result.report.pending;
    must_pending &= a.result.report.pending;
    may_collected |= a.result.collected;
    must_collected &= a.result.collected;
    may_due |= a.result.due;
    must_due &= a.result.due;
    if (a.result.peak_backlog > max_backlog)
      max_backlog = a.result.peak_backlog;
    if (a.result.overlaps < min_overlap)
      min_overlap = a.result.overlaps;
    if (a.result.overlaps > max_overlap)
      max_overlap = a.result.overlaps;
    if (a.result.peak_width > max_width)
      max_width = a.result.peak_width;
    may_live |= a.result.state;
    must_live &= a.result.state;
    may_durable |= a.result.durable;
    must_durable &= a.result.durable;
    if (a.result.elapsed < min_elapsed)
      min_elapsed = a.result.elapsed;
    if (a.result.elapsed > max_elapsed)
      max_elapsed = a.result.elapsed;
    if (a.result.emitted < min_bytes)
      min_bytes = a.result.emitted;
    if (a.result.emitted > max_bytes)
      max_bytes = a.result.emitted;
    if (a.result.records < min_records)
      min_records = a.result.records;
    if (a.result.records > max_records)
      max_records = a.result.records;
    may_ack |= a.result.acknowledged;
    must_ack &= a.result.acknowledged;
    may_deliver |= a.result.delivered;
    must_deliver &= a.result.delivered;
    if (a.result.fills < min_fills)
      min_fills = a.result.fills;
    if (a.result.fills > max_fills)
      max_fills = a.result.fills;
    if (a.result.peak_population < min_population)
      min_population = a.result.peak_population;
    if (a.result.peak_population > max_population)
      max_population = a.result.peak_population;
    may_render |= a.result.rendered_rows;
    must_render &= a.result.rendered_rows;
    may_skip |= a.result.skipped_rows;
    may_attempt_ranks |= a.result.attempted_ranks;
    must_attempt_ranks &= a.result.attempted_ranks;
    may_claim_ranks |= a.result.claimed_ranks;
    must_claim_ranks &= a.result.claimed_ranks;
    may_retire_ranks |= a.result.retired_ranks;
    must_retire_ranks &= a.result.retired_ranks;
    if (a.result.counted_loops < min_counted_loops)
      min_counted_loops = a.result.counted_loops;
    if (a.result.counted_loops > max_counted_loops)
      max_counted_loops = a.result.counted_loops;
    if (a.result.counted_bodies < min_counted_bodies)
      min_counted_bodies = a.result.counted_bodies;
    if (a.result.counted_bodies > max_counted_bodies)
      max_counted_bodies = a.result.counted_bodies;
    if (a.result.peak_trips < min_peak_trips)
      min_peak_trips = a.result.peak_trips;
    if (a.result.peak_trips > max_peak_trips)
      max_peak_trips = a.result.peak_trips;
    if (a.result.selected_calls < min_selected_calls)
      min_selected_calls = a.result.selected_calls;
    if (a.result.selected_calls > max_selected_calls)
      max_selected_calls = a.result.selected_calls;
    if (a.result.peak_pending < min_peak_pending)
      min_peak_pending = a.result.peak_pending;
    if (a.result.peak_pending > max_peak_pending)
      max_peak_pending = a.result.peak_pending;
    if (a.result.retired_fields < min_retired_fields)
      min_retired_fields = a.result.retired_fields;
    if (a.result.retired_fields > max_retired_fields)
      max_retired_fields = a.result.retired_fields;
    if (a.result.position_edits < min_position_edits)
      min_position_edits = a.result.position_edits;
    if (a.result.position_edits > max_position_edits)
      max_position_edits = a.result.position_edits;
    if (a.result.handlers < min_handlers)
      min_handlers = a.result.handlers;
    if (a.result.handlers > max_handlers)
      max_handlers = a.result.handlers;
    if (a.result.selected_arms < min_selected_arms)
      min_selected_arms = a.result.selected_arms;
    if (a.result.selected_arms > max_selected_arms)
      max_selected_arms = a.result.selected_arms;
    if (a.result.peak_results < min_peak_results)
      min_peak_results = a.result.peak_results;
    if (a.result.peak_results > max_peak_results)
      max_peak_results = a.result.peak_results;
    if (a.result.peak_ranks < min_peak_ranks)
      min_peak_ranks = a.result.peak_ranks;
    if (a.result.peak_ranks > max_peak_ranks)
      max_peak_ranks = a.result.peak_ranks;
    must_skip &= a.result.skipped_rows;
    may_read |= a.result.read_rows;
    must_read &= a.result.read_rows;
    may_process |= a.result.input_mask;
    must_process &= a.result.input_mask;
    may_retire |= a.result.retired_mask;
    must_retire &= a.result.retired_mask;
    const shell_act_report_t *report = &a.result.report;
    uint64_t *plane = report->fatal_image ? fatal_image
                      : report->replaced  ? replaced
                      : report->aborted   ? aborted
                                          : normal;
    plane[report->status / 64u] |= UINT64_C(1) << (report->status % 64u);
    for (unsigned j = 0; j < 4; j++) {
      frame_normal.bits[j] |= a.frame_normal.bits[j];
      frame_abrupt.bits[j] |= a.frame_abrupt.bits[j];
      pipe_raw.bits[j] |= a.pipeline_raw.bits[j];
      pipe_exposed.bits[j] |= a.pipeline_exposed.bits[j];
    }
    if (report->mask_known) {
      unsigned kind = report->aborted ? 2u : report->status ? 1u : 0u;
      terminal_masks[kind][report->mask / 64u] |= UINT64_C(1)
                                                  << (report->mask % 64u);
    }
    for (unsigned j = 0; j < 4; j++) {
      may_options.bits[j] |= a.result.option_bytes.bits[j];
      must_options.bits[j] &= a.result.option_bytes.bits[j];
    }
    unsigned hits = a.result.selected_hits, settled = a.result.consumed_hits,
             unsettled_hits = hits - settled;
    if (hits < min_hits)
      min_hits = hits;
    if (hits > max_hits)
      max_hits = hits;
    if (settled < min_settled)
      min_settled = settled;
    if (settled > max_settled)
      max_settled = settled;
    if (unsettled_hits < min_unsettled_hits)
      min_unsettled_hits = unsettled_hits;
    if (unsettled_hits > max_unsettled_hits)
      max_unsettled_hits = unsettled_hits;
    if (a.result.selected_scans < min_scans)
      min_scans = a.result.selected_scans;
    if (a.result.selected_scans > max_scans)
      max_scans = a.result.selected_scans;
    if (a.result.handled_options < min_handled)
      min_handled = a.result.handled_options;
    if (a.result.handled_options > max_handled)
      max_handled = a.result.handled_options;
    if (report->directory_changes < min_moves)
      min_moves = report->directory_changes;
    if (report->directory_changes > max_moves)
      max_moves = report->directory_changes;
    if (report->directory_failures > max_failures)
      max_failures = report->directory_failures;
    if (first_dir) {
      consensus = report->cwd;
      first_dir = false;
    } else if (consensus.length && !key_equal(source, consensus, report->cwd))
      consensus = (shell_source_span_t){0};
    if (report->pipelines < min_groups)
      min_groups = report->pipelines;
    if (report->pipelines > max_groups)
      max_groups = report->pipelines;
    if (report->masked_pipelines < min_masked)
      min_masked = report->masked_pipelines;
    if (report->masked_pipelines > max_masked)
      max_masked = report->masked_pipelines;
    if (report->action_ran) {
      any_action = true;
      unsigned byte = report->before_action;
      before_exit.bits[byte / 64u] |= UINT64_C(1) << (byte % 64u);
      byte = report->action_raw;
      exit_returns.bits[byte / 64u] |= UINT64_C(1) << (byte % 64u);
    } else
      all_action = false;
    if (report->action_writes < min_action_writes)
      min_action_writes = report->action_writes;
    if (report->action_writes > max_action_writes)
      max_action_writes = report->action_writes;
    if (a.result.peak_cleanup < min_cleanup_peak)
      min_cleanup_peak = a.result.peak_cleanup;
    if (a.result.peak_cleanup > max_cleanup_peak)
      max_cleanup_peak = a.result.peak_cleanup;
    if (report->dispatches < min_dispatches)
      min_dispatches = report->dispatches;
    if (report->dispatches > max_dispatches)
      max_dispatches = report->dispatches;
    if (report->arms < min_arms)
      min_arms = report->arms;
    if (report->arms > max_arms)
      max_arms = report->arms;
    if (report->forced_arms > max_forced)
      max_forced = report->forced_arms;
    if (report->requests < minimum)
      minimum = report->requests;
    if (report->requests > maximum)
      maximum = report->requests;
    if (report->peak_pending > peak)
      peak = report->peak_pending;
    finish_audit(&a, entry);
    if (a.result.status == SG_EFFECT_UNKNOWN) {
      result.analysis = a.result.analysis;
      return result;
    }
    if (a.result.status == SG_EFFECT_MATCH) {
      result.status = SG_EFFECT_MATCH;
      result.witness = a.result;
      return result;
    }
    /* Increment only the reached decision prefix. A changed choice can
     * suppress a suffix, or expose a longer one on the next replay. */
    unsigned n = a.decisions;
    while (n && (unsigned)choices[n - 1] + 1u == a.widths[n - 1])
      choices[--n] = 0;
    if (!n) {
      result.status = SG_EFFECT_NO_MATCH;
      result.complete = true;
      result.may_pending = may_pending;
      result.must_pending = must_pending;
      result.may_collected = may_collected;
      result.must_collected = must_collected;
      result.may_due = may_due;
      result.must_due = must_due;
      result.max_backlog = max_backlog;
      result.min_overlaps = min_overlap;
      result.max_overlaps = max_overlap;
      result.max_width = max_width;
      result.may_live = may_live;
      result.must_live = must_live;
      result.may_durable = may_durable;
      result.must_durable = must_durable;
      result.min_elapsed = min_elapsed;
      result.max_elapsed = max_elapsed;
      result.min_targeted = min_keys;
      result.max_targeted = max_keys;
      result.max_pending_tokens = max_pending;
      result.min_outstanding = min_units;
      result.max_outstanding = max_units;
      result.max_exposure = max_exposure;
      result.min_bytes = min_bytes;
      result.max_bytes = max_bytes;
      result.min_records = min_records;
      result.max_records = max_records;
      result.may_ack = may_ack;
      result.must_ack = must_ack;
      result.may_deliver = may_deliver;
      result.must_deliver = must_deliver;
      result.min_fills = min_fills;
      result.max_fills = max_fills;
      result.min_peak_population = min_population;
      result.max_peak_population = max_population;
      result.may_render = may_render;
      result.must_render = must_render;
      result.may_skip = may_skip;
      result.may_attempt_ranks = may_attempt_ranks;
      result.must_attempt_ranks = must_attempt_ranks;
      result.may_claim_ranks = may_claim_ranks;
      result.must_claim_ranks = must_claim_ranks;
      result.may_retire_ranks = may_retire_ranks;
      result.must_retire_ranks = must_retire_ranks;
      result.min_counted_loops = min_counted_loops;
      result.max_counted_loops = max_counted_loops;
      result.min_counted_bodies = min_counted_bodies;
      result.max_counted_bodies = max_counted_bodies;
      result.min_peak_trips = min_peak_trips;
      result.max_peak_trips = max_peak_trips;
      result.min_selected_calls = min_selected_calls;
      result.max_selected_calls = max_selected_calls;
      result.min_peak_pending = min_peak_pending;
      result.max_peak_pending = max_peak_pending;
      result.min_retired_fields = min_retired_fields;
      result.max_retired_fields = max_retired_fields;
      result.min_position_edits = min_position_edits;
      result.max_position_edits = max_position_edits;
      result.min_handlers = min_handlers;
      result.max_handlers = max_handlers;
      result.min_selected_arms = min_selected_arms;
      result.max_selected_arms = max_selected_arms;
      result.min_peak_results = min_peak_results;
      result.max_peak_results = max_peak_results;
      result.min_peak_ranks = min_peak_ranks;
      result.max_peak_ranks = max_peak_ranks;
      result.must_skip = must_skip;
      result.may_read = may_read;
      result.must_read = must_read;
      result.may_process = may_process;
      result.must_process = must_process;
      result.may_retire = may_retire;
      result.must_retire = must_retire;
      memcpy(result.fatal_image, fatal_image, sizeof fatal_image);
      memcpy(result.replaced, replaced, sizeof replaced);
      memcpy(result.normal, normal, sizeof normal);
      memcpy(result.aborted, aborted, sizeof aborted);
      result.before_exit = before_exit;
      result.exit_returns = exit_returns;
      result.any_exit_action = any_action;
      result.all_exit_action = all_action;
      result.min_action_writes = min_action_writes;
      result.max_action_writes = max_action_writes;
      result.min_cleanup_peak = min_cleanup_peak;
      result.max_cleanup_peak = max_cleanup_peak;
      result.min_dispatches = min_dispatches;
      result.masks_known = entry->track_mask;
      memcpy(result.zero_masks, terminal_masks[0], sizeof result.zero_masks);
      memcpy(result.nonzero_masks, terminal_masks[1],
             sizeof result.nonzero_masks);
      memcpy(result.abort_masks, terminal_masks[2], sizeof result.abort_masks);
      result.may_options = may_options;
      result.must_options = must_options;
      result.min_hits = min_hits;
      result.max_hits = max_hits;
      result.min_settled = min_settled;
      result.max_settled = max_settled;
      result.min_unsettled_hits = min_unsettled_hits;
      result.max_unsettled_hits = max_unsettled_hits;
      result.min_scans = min_scans;
      result.max_scans = max_scans;
      result.min_handled = min_handled;
      result.max_handled = max_handled;
      result.min_moves = min_moves;
      result.max_moves = max_moves;
      result.max_move_failures = max_failures;
      result.final_cwd = consensus;
      result.max_dispatches = max_dispatches;
      result.min_arms = min_arms;
      result.max_arms = max_arms;
      result.frame_normal = frame_normal;
      result.frame_abrupt = frame_abrupt;
      result.pipeline_raw = pipe_raw;
      result.pipeline_exposed = pipe_exposed;
      result.min_pipelines = min_groups;
      result.max_pipelines = max_groups;
      result.min_masked = min_masked;
      result.max_masked = max_masked;
      result.max_forced = max_forced;
      result.min_requests = minimum;
      result.max_requests = maximum;
      result.peak_pending = peak;
      return result;
    }
    if (result.routes == 256u) {
      result.analysis = SHELL_DEP_ETRUNC;
      return result;
    }
    ++choices[n - 1u];
  }
}

static unsigned lock_index(const sg_act_order_t *o, const char *s,
                           shell_source_span_t key) {
  for (unsigned j = 0; j < o->count; ++j)
    if (key_equal(s, o->keys[j], key))
      return j;
  return o->count;
}
shell_dep_error_t sg_act_acquire(sg_act_order_t *o,
                                 const shell_act_request_t *r,
                                 shell_source_span_t key, unsigned char raw) {
  if (!r->worker || !key.length)
    return SHELL_DEP_EUNMODELED;
  unsigned index = lock_index(o, r->source, key), w = r->worker - 1u;
  if (index == 64 || (o->held[w] && o->used == SHELL_ACT_EVENTS))
    return SHELL_DEP_ETRUNC;
  if (index == o->count)
    o->keys[o->count++] = key;
  uint64_t bit = UINT64_C(1) << index;
  if (o->held[w])
    o->edges[o->used++] =
        (sg_act_edge_t){UINT32_C(1) << w, o->held[w], bit, r->ordinal};
  if (!raw)
    o->held[w] |= bit;
  return SHELL_DEP_OK;
}

bool sg_act_closes_cycle(const sg_act_order_t *o, uint32_t live,
                         unsigned *other) {
  if (!o->used)
    return false;
  const sg_act_edge_t *last = &o->edges[o->used - 1u];
  if (!(last->worker & live))
    return false;
  if (last->held & last->target) {
    *other = last->ordinal;
    return true;
  }
  /* Paths starting at the new target. Track a second plane for paths
   * already crossing a worker boundary. Each key enters each plane at
   * most once, even in a cyclic older component. */
  uint64_t reached = last->target, cross = 0;
  unsigned witness[64] = {0};
  for (;;) {
    uint64_t previous = reached, old_cross = cross;
    for (unsigned i = 0; i + 1u < o->used; ++i) {
      const sg_act_edge_t *edge = o->edges + i;
      if (!(edge->worker & live) || !(edge->held & reached))
        continue;
      reached |= edge->target;
      if (edge->target & cross)
        continue;
      bool distinct = edge->worker != last->worker;
      uint64_t via = edge->held & cross;
      if (!distinct && !via)
        continue;
      unsigned at = (unsigned)shell_ctz64(edge->target);
      witness[at] = distinct ? edge->ordinal : witness[shell_ctz64(via)];
      cross |= edge->target;
      if (cross & last->held) {
        *other = witness[at];
        return true;
      }
    }
    if (reached == previous && cross == old_cross)
      return false;
  }
}

bool sg_act_output_path(const shell_act_request_t *r, unsigned index,
                        shell_source_span_t *out) {
  if (index >= r->args.count)
    return false;
  shell_source_span_t v = r->args.fields[index];
  if (v.length <= 1u ||
      !valid_path_components(r->source + v.start, v.length, true))
    return false;
  *out = v;
  return true;
}

bool sg_act_path_resolve(const shell_act_request_t *r, unsigned index,
                         sg_effect_operand_bytes_t cwd, sg_act_path_t *out) {
  if (index >= r->args.count)
    return false;
  if (r->cwd.length)
    cwd = (sg_effect_operand_bytes_t){r->source + r->cwd.start, r->cwd.length};
  shell_source_span_t field = r->args.fields[index];
  const char *path = r->source + field.start;
  if (!field.length || field.length > SG_EFFECT_MAX_PATH)
    return false;
  sg_act_path_t view = {.field = {path, field.length}, .length = field.length};
  if (path[0] == '/') {
    if (!sg_act_output_path(r, index, &field))
      return false;
  } else {
    if (!cwd.data || !valid_path_components(cwd.data, cwd.length, true) ||
        memchr(path, 0, field.length) ||
        !valid_path_suffix(path, field.length, 0, true))
      return false;
    view.base = cwd;
    view.length += cwd.length + (cwd.length != 1u);
    if (view.length > SG_EFFECT_MAX_PATH)
      return false;
  }
  *out = view;
  return true;
}
static unsigned char path_byte(const sg_act_path_t *path, size_t i) {
  if (!path->base.data)
    return (unsigned char)path->field.data[i];
  if (i < path->base.length)
    return (unsigned char)path->base.data[i];
  i -= path->base.length;
  if (path->base.length > 1u) {
    if (!i)
      return '/';
    --i;
  }
  return (unsigned char)path->field.data[i];
}
int sg_act_path_compare(const sg_act_path_t *a, const sg_act_path_t *b) {
  if (a->length != b->length)
    return a->length < b->length ? -1 : 1;
  if (a->base.data == b->base.data && a->base.length == b->base.length)
    return memcmp(a->field.data, b->field.data, a->field.length);
  for (size_t j = 0; j < a->length; ++j) {
    int cmp = (int)path_byte(a, j) - (int)path_byte(b, j);
    if (cmp)
      return cmp;
  }
  return 0;
}

shell_dep_error_t sg_act_write(sg_act_writes_t *set, const sg_act_path_t *path,
                               const shell_act_request_t *r, bool *conflict,
                               unsigned *prior) {
  if (!r->worker)
    return SHELL_DEP_EUNMODELED;
  unsigned lo = 0, hi = set->count;
  while (lo < hi) {
    unsigned mid = lo + (hi - lo) / 2u;
    int cmp = sg_act_path_compare(path, &set->keys[mid].path);
    if (cmp < 0)
      hi = mid;
    else if (cmp > 0)
      lo = mid + 1u;
    else {
      sg_act_write_t *old = set->keys + mid;
      *conflict = old->worker != r->worker &&
                  (r->live & (UINT32_C(1) << (old->worker - 1u)));
      *prior = old->ordinal;
      if (!*conflict && old->worker != r->worker) {
        old->worker = r->worker;
        old->ordinal = r->ordinal;
      }
      return SHELL_DEP_OK;
    }
  }
  if (set->count == SHELL_ACT_EVENTS)
    return SHELL_DEP_ETRUNC;
  memmove(set->keys + lo + 1u, set->keys + lo,
          (set->count - lo) * sizeof *set->keys);
  set->keys[lo] = (sg_act_write_t){*path, r->worker, r->ordinal};
  ++set->count;
  *conflict = false;
  return SHELL_DEP_OK;
}

shell_dep_error_t sg_act_tree_select(const shell_act_request_t *r,
                                     const sg_act_walk_t *walk,
                                     sg_effect_operand_bytes_t cwd,
                                     const sg_act_tree_t **out) {
  if (walk->count > SHELL_ACT_EVENTS)
    return SHELL_DEP_ETRUNC;
  sg_act_path_t start;
  if (!walk->field || !walk->operations || (walk->operations & ~15u) ||
      !sg_act_path_resolve(r, walk->field - 1u, cwd, &start))
    return SHELL_DEP_EUNMODELED;
  const sg_act_tree_t *match = NULL;
  for (size_t j = 0; j < walk->count; ++j) {
    const sg_act_tree_t *tree = walk->trees + j;
    sg_act_path_t key = {.field = tree->start, .length = tree->start.length};
    if (sg_act_path_compare(&start, &key))
      continue;
    if (match || !tree->complete)
      return SHELL_DEP_EUNMODELED;
    if (tree->count > SHELL_ACT_EVENTS)
      return SHELL_DEP_ETRUNC;
    match = tree;
  }
  if (!match)
    return SHELL_DEP_EUNMODELED;
  *out = match;
  return SHELL_DEP_OK;
}

shell_dep_error_t sg_act_child(const shell_act_request_t *parent,
                               unsigned field, shell_act_request_t *out) {
  if (!field || field > parent->args.count)
    return SHELL_DEP_EUNMODELED;
  shell_source_span_t head = parent->args.fields[field - 1u];
  if (!head.length)
    return SHELL_DEP_EUNMODELED;
  *out = (shell_act_request_t){
      .command = head,
      .decision = parent->decision,
      .iteration = parent->iteration,
      .dispatch = parent->dispatch,
      .source = parent->source,
      .site = parent->site,
      .ordinal = parent->ordinal,
      .products = parent->products,
      .matches = parent->matches ? parent->matches + field : NULL,
      .rows = parent->rows ? parent->rows + field : NULL,
      .args = {parent->args.fields + field, parent->args.count - field},
      .worker = parent->worker,
      .live = parent->live,
      .launch = parent->launch,
      .activation = parent->activation,
      .call = parent->call,
      .child = parent->child,
      .depth = parent->depth};
  return SHELL_DEP_OK;
}

shell_dep_error_t sg_act_helper_select(const shell_act_request_t *parent,
                                       const sg_act_helper_t *spec,
                                       shell_act_request_t *view,
                                       sg_act_selection_t *selection) {
  shell_act_request_t child;
  shell_dep_error_t st = sg_act_child(parent, spec->field, &child);
  if (st != SHELL_DEP_OK)
    return st;
  st = act_resolve(spec->search, child.source + child.command.start,
                   child.command.length, &child.executable);
  if (st != SHELL_DEP_OK)
    return st;
  sg_act_selection_t f;
  if (spec->inherit_mask && spec->set_mask)
    return SHELL_DEP_EUNMODELED;
  if (spec->set_mask) {
    if (spec->child_mask > 0777u)
      return SHELL_DEP_EUNMODELED;
    child.mask_known = true;
    child.mask = spec->child_mask;
  } else if (spec->inherit_mask) {
    child.mask_known = parent->mask_known;
    child.mask = parent->mask;
  }
  st = sg_act_select(&child, spec->forms, spec->count, &f);

  if (st != SHELL_DEP_OK)
    return st;
  if (f.parser_tail || f.companion || f.helper || f.receipt || f.delivery ||
      f.role != SG_ACT_OTHER)
    return SHELL_DEP_EUNMODELED;
  if (spec->same_channels)
    child.fds = parent->fds;
  if (spec->same_environment)
    child.environment = parent->environment;
  *view = child;
  *selection = f;
  return SHELL_DEP_OK;
}

unsigned sg_act_cardinality(const sg_act_outcomes_t *set) {
  unsigned n = 0;
  for (unsigned i = 0; i < 4; ++i)
    n += shell_popcount64(set->bits[i]);
  return n;
}
unsigned char sg_act_rank(const sg_act_outcomes_t *set, unsigned rank) {
  unsigned i = 0;
  while (i < 3) {
    unsigned n = shell_popcount64(set->bits[i]);
    if (rank < n)
      break;
    rank -= n;
    ++i;
  }
  uint64_t bits = set->bits[i];
  while (rank) {
    bits &= bits - 1;
    --rank;
  }
  return (unsigned char)(i * 64 + shell_ctz64(bits));
}

sg_act_paths_t sg_act_paths(const char *source, size_t length,
                            const shell_act_entry_t *entry,
                            const sg_act_rule_t *rule) {
  return sg_trace_walk(source, length, entry, rule, NULL);
}

sg_act_result_t sg_act_evaluate(const char *source, size_t length,
                                const shell_act_entry_t *entry,
                                const sg_act_rule_t *rule) {
  sg_ledger_t *ledger = rule->ledger ? malloc(sizeof *ledger) : NULL;
  if (rule->ledger && !ledger)
    return (sg_act_result_t){.id = rule->id,
                             .status = SG_EFFECT_UNKNOWN,
                             .analysis = SHELL_DEP_EWORKSPACE};
  sg_parallel_t *parallel = rule->parallel ? malloc(sizeof *parallel) : NULL;
  if (rule->parallel && !parallel) {
    free(ledger);
    return (sg_act_result_t){.id = rule->id,
                             .status = SG_EFFECT_UNKNOWN,
                             .analysis = SHELL_DEP_EWORKSPACE};
  }
  if (parallel)
    parallel->count = 0;
  sg_act_result_t out = evaluate(source, length, entry, rule, ledger, parallel);
  free(parallel);
  free(ledger);
  return out;
}
sg_act_paths_t sg_trace_walk(const char *source, size_t length,
                             const shell_act_entry_t *entry,
                             const sg_act_rule_t *rule, sg_trace_t *trace) {
  sg_ledger_t *ledger = rule->ledger ? malloc(sizeof *ledger) : NULL;
  if (rule->ledger && !ledger)
    return (sg_act_paths_t){.status = SG_EFFECT_UNKNOWN,
                            .analysis = SHELL_DEP_EWORKSPACE};
  sg_parallel_t *parallel = rule->parallel ? malloc(sizeof *parallel) : NULL;
  if (rule->parallel && !parallel) {
    free(ledger);
    return (sg_act_paths_t){.status = SG_EFFECT_UNKNOWN,
                            .analysis = SHELL_DEP_EWORKSPACE};
  }
  sg_act_paths_t out =
      explore(source, length, entry, rule, trace, ledger, parallel);
  free(parallel);
  free(ledger);
  return out;
}
