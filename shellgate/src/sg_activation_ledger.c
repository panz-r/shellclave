#include "sg_activation_internal.h"
#include <string.h>
static SHELL_NONNULL(1) int compare(const char *s, shell_source_span_t x,
                                    shell_source_span_t y) {
  size_t n = x.length < y.length ? x.length : y.length;
  int c = memcmp(s + x.start, s + y.start, n);
  return c ? c : (x.length > y.length) - (x.length < y.length);
}
static SHELL_NONNULL(1, 2, 5) shell_dep_error_t
    locate(sg_ledger_t *l, const char *s, shell_source_span_t key,
           uint64_t initial, sg_resource_slot_t **out) {
  if (!key.length)
    return SHELL_DEP_EUNMODELED;
  unsigned lo = 0, hi = l->count;
  while (lo < hi) {
    unsigned mid = lo + (hi - lo) / 2;
    sg_resource_slot_t *slot = l->rows + l->order[mid];
    int cmp = compare(s, slot->key, key);
    if (!cmp) {
      *out = slot;
      return SHELL_DEP_OK;
    }
    if (cmp < 0)
      lo = mid + 1;
    else
      hi = mid;
  }
  if (l->count == SHELL_ACT_EVENTS)
    return SHELL_DEP_ETRUNC;
  memmove(l->order + lo + 1, l->order + lo, l->count - lo);
  l->order[lo] = (unsigned char)l->count;
  *out = l->rows + l->count++;
  **out = (sg_resource_slot_t){.key = key, .facts = initial, .entry = initial};
  return SHELL_DEP_OK;
}
static SHELL_NONNULL(1, 2) void witness(sg_act_result_t *result,
                                        const shell_act_request_t *r,
                                        shell_source_span_t key,
                                        sg_act_finding_t why, uint64_t bits) {
  if (result->finding != SG_ACT_CLEAR)
    return;
  result->finding = why;
  result->site = r->site;
  result->ordinal = r->ordinal;
  result->resource_key = key;
  result->resource_bits = bits;
}
shell_dep_error_t sg_ledger_begin(sg_ledger_t *l, const sg_act_ledger_t *q,
                                  const char *s, size_t size,
                                  sg_act_result_t *result) {
  if ((q->settle || q->no_excess || q->require_seal || q->compensate) &&
      !q->invoice)
    return SHELL_DEP_EUNMODELED;
  /* Slots are initialized on insertion. No need to clear unused capacity
  between alternatives, but all live prefixes must start empty. */
  l->count = 0;
  l->token_count = 0;
  l->sealed = false;
  l->retained = q->retained;
  if (q->seed_count > SHELL_ACT_EVENTS)
    return SHELL_DEP_ETRUNC;
  for (unsigned j = 0; j < q->seed_count; ++j) {
    const sg_act_seed_t *seed = q->seeds + j;
    shell_source_span_t k = seed->key;
    if (k.start > size || k.length > size - k.start ||
        memchr(s + k.start, 0, k.length))
      return SHELL_DEP_EUNMODELED;
    sg_resource_slot_t *row;
    shell_dep_error_t st = locate(l, s, k, seed->facts, &row);
    if (st)
      return st;
    if (l->count != j + 1)
      return SHELL_DEP_EUNMODELED;
  }
  if (q->invoice) {
    if (q->invoice->count > SHELL_ACT_EVENTS)
      return SHELL_DEP_ETRUNC;
    for (unsigned j = 0; j < q->invoice->count; ++j) {
      shell_source_span_t k = q->invoice->fields[j];
      if (k.start > size || k.length > size - k.start ||
          memchr(s + k.start, 0, k.length))
        return SHELL_DEP_EUNMODELED;
      sg_resource_slot_t *row;
      shell_dep_error_t st = locate(l, s, k, q->initial, &row);
      if (st)
        return st;
      ++row->expected;
    }
  }
  result->resources = l->count;
  return SHELL_DEP_OK;
}
/* Walk only the requested chain. Version edges refer to older
requests, never to a later equal-valued reissue. */
static SHELL_NONNULL(1, 2) const sg_resource_slot_t *stale(
    const sg_ledger_t *l, const sg_resource_slot_t *row,
    const sg_resource_slot_t *replacing) {
  for (unsigned j = 0; j < l->count; ++j) {
    if (row == replacing || !row->revision.length)
      return row;
    if (!row->parent)
      return NULL;
    const sg_resource_slot_t *base = l->rows + row->parent - 1;
    if (base->producer != row->parent_ordinal)
      return base;
    row = base;
  }
  return row;
}
static SHELL_NONNULL(1, 2, 3) void retain(const sg_ledger_t *l,
                                          const shell_act_request_t *r,
                                          sg_act_result_t *result) {
  if (!l->retained || result->finding != SG_ACT_CLEAR)
    return;
  for (unsigned j = 0; j < l->count; ++j) {
    const sg_resource_slot_t *row = l->rows + j;
    if ((row->facts & l->retained) && stale(l, row, NULL)) {
      witness(result, r, row->key, SG_ACT_RESOURCE_RETENTION,
              row->facts & l->retained);
      return;
    }
  }
}
void sg_ledger_rewrite(sg_ledger_t *l, const shell_act_open_t *q,
                       sg_act_result_t *result) {
  for (unsigned j = 0; j < l->count; ++j) {
    sg_resource_slot_t *row = l->rows + j;
    if (!row->revision.length || compare(q->source, row->key, q->path))
      continue;
    if (row->pending) {
      const shell_act_request_t at = {.site = q->site,
                                      .ordinal = q->next_request};
      witness(result, &at, row->key, SG_ACT_RESOURCE_UNUSED, 0);
    }
    row->revision = (shell_source_span_t){0};
    const shell_act_request_t boundary = {.site = q->site,
                                          .ordinal = q->next_request};
    retain(l, &boundary, result);
    return;
  }
}
void sg_ledger_expire(sg_ledger_t *l, unsigned call, unsigned pass,
                      shell_source_span_t site, sg_act_result_t *result) {
  for (unsigned j = 0; j < l->count; ++j) {
    sg_resource_slot_t *row = l->rows + j;
    if (!(call && row->call == call) && !(pass && row->pass == pass))
      continue;
    if (row->pending) {
      const shell_act_request_t at = {.site = site, .ordinal = row->producer};
      witness(result, &at, row->key, SG_ACT_RESOURCE_SCOPE, 0);
    }
    row->revision = (shell_source_span_t){0};
    row->call = 0;
    row->pass = 0;
  }
  const shell_act_request_t boundary = {.site = site,
                                        .ordinal = result->report.requests};
  retain(l, &boundary, result);
}

shell_dep_error_t sg_ledger_project(const sg_ledger_t *l, const char *s,
                                    sg_trace_t *trace) {
  for (unsigned j = 0; j < l->count; ++j) {
    const sg_resource_slot_t *row = l->rows + l->order[j];
    uint64_t visible = row->facts & trace->view->resource_facts;
    if (!visible && !(trace->view->posted && row->posted))
      continue;
    shell_dep_error_t st =
        sg_trace_put(trace, 31, s + row->key.start, row->key.length);
    if (st)
      return st;
    if (trace->view->posted) {
      st = sg_trace_put(trace, 33, &row->posted, sizeof row->posted);
      if (st)
        return st;
    }
    st = sg_trace_put(trace, 32, &visible, sizeof visible);
    if (st)
      return st;
  }
  return SHELL_DEP_OK;
}
void sg_ledger_finish(const sg_ledger_t *l, const sg_act_ledger_t *q,
                      sg_act_result_t *result) {
  const shell_act_request_t end = {.ordinal = result->report.requests};
  retain(l, &end, result);
  if (q->finish_tokens && !result->report.status &&
      result->finding == SG_ACT_CLEAR) {
    for (unsigned j = 0; j < l->token_count; ++j) {
      const sg_resource_token_t *ticket = l->tokens + j;
      if (!ticket->committed) {
        result->resource_token = ticket->token;
        witness(result, &end, l->rows[ticket->owner].key,
                SG_ACT_RESOURCE_UNRESOLVED, 0);
        return;
      }
    }
  }
  if (q->require_seal && !result->report.status && !l->sealed)
    witness(result, &end, (shell_source_span_t){0}, SG_ACT_RESOURCE_SEAL, 0);
  for (unsigned i = 0; i < l->count; ++i) {
    const sg_resource_slot_t *row = l->rows + i;
    if (q->compensate && result->report.status && row->posted &&
        result->finding == SG_ACT_CLEAR) {
      witness(result, &end, row->key, SG_ACT_RESOURCE_COMPENSATE, 0);
      result->posted_units = row->posted;
      return;
    }
    if (row->pending && result->finding == SG_ACT_CLEAR) {
      result->revision = row->revision;
      result->other_ordinal = row->producer;
      witness(result, &end, row->key, SG_ACT_RESOURCE_UNUSED, 0);
      return;
    }
    if (q->settle && !result->report.status && row->posted != row->expected &&
        result->finding == SG_ACT_CLEAR) {
      witness(result, &end, row->key, SG_ACT_RESOURCE_INVOICE, 0);
      result->posted_units = row->posted;
      result->expected_units = row->expected;
      return;
    }
    uint64_t gap = (q->required & ~row->facts) | (q->forbidden & row->facts);
    gap |= result->report.status ? (q->rollback & row->facts)
                                 : (q->publish & ~row->facts);
    if (result->report.status)
      gap |= q->restore & (row->facts ^ row->entry);
    if (gap) {
      witness(result, &end, row->key, SG_ACT_RESOURCE_EXIT, gap);
      return;
    }
  }
}
static SHELL_NONNULL(1, 3) bool units(const shell_act_request_t *r,
                                      unsigned field, uint32_t *value) {
  if (field > r->args.count)
    return false;
  shell_source_span_t x = r->args.fields[field - 1];
  const char *v = r->source + x.start;
  if (!x.length || v[0] == '0')
    return false;
  uint32_t n = 0;
  for (unsigned i = 0; i < x.length; ++i) {
    unsigned d = (unsigned)(v[i] - '0');
    if (d > 9 || n > (UINT32_MAX - d) / 10u)
      return false;
    n = n * 10u + d;
  }
  *value = n;
  return true;
}
static SHELL_NONNULL(1, 2, 3, 5) shell_dep_error_t
    reserve_token(sg_ledger_t *l, const shell_act_request_t *r,
                  const sg_act_resource_t *x, unsigned owner,
                  sg_resource_token_t **out) {
  if (!x->family || !x->counted || x->token > r->args.count)
    return SHELL_DEP_EUNMODELED;
  shell_source_span_t key = r->args.fields[x->token - 1];
  if (!key.length)
    return SHELL_DEP_EUNMODELED;
  shell_source_span_t payload =
      x->payload ? r->args.fields[x->payload - 1] : (shell_source_span_t){0};
  unsigned lo = 0, hi = l->token_count;
  while (lo < hi) {
    unsigned mid = lo + (hi - lo) / 2;
    sg_resource_token_t *at = l->tokens + mid;
    int cmp = at->family < x->family   ? -1
              : at->family > x->family ? 1
                                       : compare(r->source, at->token, key);
    if (!cmp) {
      *out = at;
      return SHELL_DEP_OK;
    }
    if (cmp < 0)
      lo = mid + 1;
    else
      hi = mid;
  }
  if (l->token_count == SHELL_ACT_EVENTS)
    return SHELL_DEP_ETRUNC;
  sg_resource_token_t *pos = l->tokens + lo;
  memmove(pos + 1, pos, (l->token_count - lo) * sizeof *pos);
  ++l->token_count;
  *pos =
      (sg_resource_token_t){.token = key, .family = x->family, .owner = owner};
  pos->payload = payload;
  pos->bound = x->payload != 0;
  *out = pos;
  return SHELL_DEP_OK;
}
static SHELL_NONNULL(1, 2, 3, 4, 5) void target(const sg_ledger_t *l,
                                                const sg_act_ledger_t *q,
                                                const shell_act_request_t *r,
                                                sg_resource_slot_t *row,
                                                sg_act_result_t *result) {
  if (q->closed && !row->expected && row >= l->rows + q->seed_count)
    witness(result, r, row->key, SG_ACT_RESOURCE_DOMAIN, 0);
  result->resources = l->count;
  if (!row->touched) {
    row->touched = true;
    ++result->targeted;
    if (q->limit_distinct && result->targeted > q->distinct)
      witness(result, r, row->key, SG_ACT_RESOURCE_DISTINCT, 0);
  }
}
shell_dep_error_t sg_ledger_apply(sg_ledger_t *l, const sg_act_ledger_t *q,
                                  const shell_act_request_t *r,
                                  const sg_act_selection_t *form,
                                  sg_act_result_t *result) {
  const sg_act_resource_t *x = form->resource;
  if (!x || r->stage || r->worker || form->helper || (x->set & x->clear))
    return SHELL_DEP_EUNMODELED;
  if ((x->add && (!form->keyed || !q->invoice)) ||
      (x->reconcile && (form->keyed || !q->invoice)))
    return SHELL_DEP_EUNMODELED;
  if (x->reverse && (x->add || !form->keyed || !q->invoice))
    return SHELL_DEP_EUNMODELED;
  uint32_t multiplier = 1;
  if (x->units && (!(x->add || x->reverse) || !units(r, x->units, &multiplier)))
    return SHELL_DEP_EUNMODELED;
  uint64_t add = (uint64_t)x->add * multiplier,
           reverse = (uint64_t)x->reverse * multiplier;
  if ((x->counted) && !form->keyed)
    return SHELL_DEP_EUNMODELED;
  if (!!x->token != !!x->family || (x->token && !form->keyed))
    return SHELL_DEP_EUNMODELED;
  if (x->payload && (!x->token || x->payload > r->args.count))
    return SHELL_DEP_EUNMODELED;
  if (x->retry_after && !x->token)
    return SHELL_DEP_EUNMODELED;
  if (x->once && (!x->token || (!x->add && !x->reverse)))
    return SHELL_DEP_EUNMODELED;
  if (x->revision && !form->keyed)
    return SHELL_DEP_EUNMODELED;
  if ((x->commit_only && !x->revoke) ||
      (x->revoke && (!form->keyed || (x->revision && x->revision->issue))))
    return SHELL_DEP_EUNMODELED;
  if (x->peer &&
      (!form->keyed || !x->peer->field || x->peer->field > r->args.count))
    return SHELL_DEP_EUNMODELED;
  if (!form->keyed) {
    if (x->set || x->clear || x->commits || x->failure_set || x->failure_clear)
      return SHELL_DEP_EUNMODELED;
    for (unsigned j = 0; j < l->count; ++j) {
      const sg_resource_slot_t *v = l->rows + j;
      if (x->reconcile && v->posted != v->expected &&
          result->finding == SG_ACT_CLEAR) {
        witness(result, r, v->key, SG_ACT_RESOURCE_INVOICE, 0);
        result->expected_units = v->expected;
        result->posted_units = v->posted;
        break;
      }
      uint64_t gap = (x->need & ~v->facts) | (x->forbid & v->facts);
      if (gap) {
        witness(result, r, v->key, SG_ACT_RESOURCE_BARRIER, gap);
        break;
      }
    }
    if (x->reconcile && !form->raw)
      l->sealed = true;
    return SHELL_DEP_OK;
  }
  sg_resource_slot_t *row;
  shell_dep_error_t st = locate(l, r->source, form->key, q->initial, &row);
  if (st)
    return st;
  if (x->failure_set & x->failure_clear)
    return SHELL_DEP_EUNMODELED;
  target(l, q, r, row, result);
  sg_resource_slot_t *peer = NULL;
  if (x->peer) {
    if (x->peer->derive && (!x->revision || !x->revision->issue))
      return SHELL_DEP_EUNMODELED;
    if (x->peer->set & x->peer->clear)
      return SHELL_DEP_EUNMODELED;
    shell_source_span_t key = r->args.fields[x->peer->field - 1];
    st = locate(l, r->source, key, q->initial, &peer);
    if (st)
      return st;
    target(l, q, r, peer, result);
    if (peer == row)
      witness(result, r, key, SG_ACT_RESOURCE_ALIAS, 0);
    uint64_t missing =
        (x->peer->need & ~peer->facts) | (x->peer->forbid & peer->facts);
    if (missing)
      witness(result, r, peer->key, SG_ACT_RESOURCE_PEER, missing);
  }
  unsigned previous = l->token_count;
  sg_resource_token_t *token = NULL;
  if (x->token) {
    unsigned owner = (unsigned)(row - l->rows);
    st = reserve_token(l, r, x, owner, &token);
    if (st)
      return st;
    if (token->bound != !!x->payload ||
        (token->bound &&
         compare(r->source, token->payload, r->args.fields[x->payload - 1])))
      witness(result, r, row->key, SG_ACT_RESOURCE_PAYLOAD, 0);
    if (token->owner != owner)
      witness(result, r, row->key, SG_ACT_RESOURCE_TOKEN, 0);
  }
  if (x->counted) {
    if (!token || l->token_count != previous) {
      if (++row->operations > result->peak_operations)
        result->peak_operations = row->operations;
      if (q->limit_operations && row->operations > q->operations)
        witness(result, r, row->key, SG_ACT_RESOURCE_OPERATIONS, 0);
    }
    if (++row->attempts > result->peak_attempts)
      result->peak_attempts = row->attempts;
    if (q->limit_attempts && row->attempts > q->attempts)
      witness(result, r, row->key, SG_ACT_RESOURCE_RETRY, 0);
  }
  uint64_t bad = (x->need & ~row->facts) | (x->forbid & row->facts);
  if (bad)
    witness(result, r, row->key, SG_ACT_RESOURCE_PRECONDITION, bad);
  bool commits = x->commits ? (x->commits->bits[form->raw / 64u] &
                               (UINT64_C(1) << (form->raw % 64u))) != 0
                            : !form->raw;
  if (x->revision) {
    const sg_act_revision_t *v = x->revision;
    if ((v->success_only && !v->spend) || (v->issue && v->spend))
      return SHELL_DEP_EUNMODELED;
    if (!v->field || v->field > r->args.count)
      return SHELL_DEP_EUNMODELED;
    shell_source_span_t version = r->args.fields[v->field - 1];
    if (!version.length)
      return SHELL_DEP_EUNMODELED;
    if (v->local_call && (!v->issue || !r->activation))
      return SHELL_DEP_EUNMODELED;
    if (v->local_pass && (!v->issue || !r->iteration || !r->iteration->id ||
                          r->iteration->guard))
      return SHELL_DEP_EUNMODELED;
    if (v->same_shell && v->issue)
      return SHELL_DEP_EUNMODELED;
    if (v->guarded && v->issue)
      return SHELL_DEP_EUNMODELED;
    if (v->mandatory && !v->issue)
      return SHELL_DEP_EUNMODELED;
    if (v->issue) {
      if (row->pending)
        witness(result, r, row->key, SG_ACT_RESOURCE_UNUSED, 0);
      row->pending = commits && v->mandatory;
      row->revision = commits ? version : (shell_source_span_t){0};
      row->call = v->local_call ? r->activation : 0;
      row->pass = v->local_pass ? r->iteration->id : 0;
      row->shell = r->child ? r->child->identity : 0;
      row->parent = 0;
      if (peer && x->peer->derive) {
        const sg_resource_slot_t *lost = stale(l, peer, row);
        if (lost)
          witness(result, r, lost->key, SG_ACT_RESOURCE_ANCESTOR, 0);
        row->parent = (unsigned)(peer - l->rows) + 1;
        row->parent_ordinal = peer->producer;
      }
      row->producer = r->ordinal;
    } else if ((!row->revision.length ||
                compare(r->source, row->revision, version)) &&
               result->finding == SG_ACT_CLEAR) {
      result->revision = row->revision;
      result->other_ordinal = row->producer;
      witness(result, r, row->key, SG_ACT_RESOURCE_VERSION, 0);
    }
    if (!v->issue && row->parent) {
      const sg_resource_slot_t *base = stale(l, row, NULL);
      if (base)
        witness(result, r, base->key, SG_ACT_RESOURCE_ANCESTOR, 0);
    }
    if (v->same_shell && row->shell != (r->child ? r->child->identity : 0))
      witness(result, r, row->key, SG_ACT_RESOURCE_SHELL, 0);
    if (v->guarded &&
        (!r->decision || r->decision->producer != row->producer + 1u))
      witness(result, r, row->key, SG_ACT_RESOURCE_GUARD, 0);
    if (!v->issue && commits)
      row->pending = false;
    if (v->spend && (!v->success_only || commits))
      row->revision = (shell_source_span_t){0};
  }
  if (row->pending &&
      ((x->revoke && (!x->commit_only || commits)) || !row->revision.length))
    witness(result, r, row->key, SG_ACT_RESOURCE_UNUSED, 0);
  if (x->revoke && (!x->commit_only || commits))
    row->revision = (shell_source_span_t){0};
  if (token) {
    if (x->retry_after && l->token_count == previous &&
        !(x->retry_after->bits[token->previous / 64u] &
          (UINT64_C(1) << (token->previous % 64u))) &&
        result->finding == SG_ACT_CLEAR) {
      result->prior_status = token->previous;
      result->other_ordinal = token->ordinal;
      witness(result, r, row->key, SG_ACT_RESOURCE_RETRY_STATUS, 0);
    }
    token->ordinal = r->ordinal;
    token->previous = form->raw;
    if (l->token_count != previous) {
      token->once = x->once;
      token->add = add;
      token->reverse = reverse;
    } else if (x->once != token->once ||
               (x->once && (token->add != add || token->reverse != reverse)))
      return SHELL_DEP_EUNMODELED;
    if (x->once && token->committed) {
      add = 0;
      reverse = 0;
    }
    if (q->stop_on_commit && token->committed)
      witness(result, r, row->key, SG_ACT_RESOURCE_REPLAY, 0);
    if (l->token_count != previous) {
      if (!commits)
        ++result->pending_tokens;
    } else if (commits && !token->committed)
      --result->pending_tokens;
    if (result->pending_tokens > result->peak_pending_tokens)
      result->peak_pending_tokens = result->pending_tokens;
    if (q->limit_pending && result->pending_tokens > q->pending)
      witness(result, r, row->key, SG_ACT_RESOURCE_PENDING, 0);
    if (commits)
      token->committed = true;
  }
  if (q->freeze && l->sealed && (add || reverse))
    witness(result, r, row->key, SG_ACT_RESOURCE_FROZEN, 0);
  if (commits && (add || reverse))
    l->sealed = false;
  if (commits && reverse) {
    if (row->posted < reverse)
      witness(result, r, row->key, SG_ACT_RESOURCE_UNDERFLOW, 0);
    else {
      row->posted -= reverse;
      result->outstanding -= reverse;
    }
  }
  if (commits) {
    if (add > UINT64_MAX - row->posted)
      return SHELL_DEP_ETRUNC;
    if (add > UINT64_MAX - result->outstanding)
      return SHELL_DEP_ETRUNC;
    result->outstanding += add;
    if (result->outstanding > result->peak_outstanding)
      result->peak_outstanding = result->outstanding;
    if (q->limit_outstanding && result->outstanding > q->outstanding)
      witness(result, r, row->key, SG_ACT_RESOURCE_EXPOSURE, 0);
    row->posted += add;
  }
  if (q->no_excess && row->posted > row->expected &&
      result->finding == SG_ACT_CLEAR) {
    witness(result, r, row->key, SG_ACT_RESOURCE_EXCESS, 0);
    result->expected_units = row->expected;
    result->posted_units = row->posted;
  }
  if (commits)
    row->facts = (row->facts & ~x->clear) | x->set;
  else
    row->facts = (row->facts & ~x->failure_clear) | x->failure_set;
  if (commits && peer)
    peer->facts = (peer->facts & ~x->peer->clear) | x->peer->set;
  retain(l, r, result);
  if (q->relation_count > 64)
    return SHELL_DEP_ETRUNC;
  for (size_t j = 0; j < q->relation_count; ++j) {
    const sg_act_relation_t *rel = q->relations + j;
    if (peer && (peer->facts & rel->trigger) == rel->trigger) {
      uint64_t delta =
          (rel->requires_all & ~peer->facts) | (rel->conflicts & peer->facts);
      if (delta)
        witness(result, r, peer->key, SG_ACT_RESOURCE_INVARIANT, delta);
    }
    if ((row->facts & rel->trigger) != rel->trigger)
      continue;
    uint64_t gap =
        (rel->requires_all & ~row->facts) | (rel->conflicts & row->facts);
    if (gap) {
      witness(result, r, row->key, SG_ACT_RESOURCE_INVARIANT, gap);
      break;
    }
  }
  return SHELL_DEP_OK;
}